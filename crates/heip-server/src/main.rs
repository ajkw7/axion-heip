//! Minimal REST service over `heip-core`, for headless/remote execution.
//!
//! Deliberately hand-rolled routing over `tiny_http` (no async runtime,
//! no router crate) — every request is handled synchronously behind one
//! `Mutex<AppState>`, so this is a single-client-at-a-time demo service,
//! not a production-concurrency deployment. Contexts and ciphertexts live
//! in-process, keyed by integer IDs handed back to the caller; there is no
//! persistence or auth — anyone who can reach the port can use it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use heip_core::{Ciphertext, CkksParams, Context, ContextParams, Preset, SchemeKind};
use heip_ppml::{Activation, DenseLayer, LinearRegression, LogisticRegression, NeuralNet};
use serde_json::{json, Value};
use tiny_http::{Header, Method, Response, Server};

// Every numeric field below arrives as JSON from an untrusted HTTP
// request, so a bare `as u32`/`as usize`/`as i32` cast would silently
// wrap an out-of-range value into an unrelated small number instead of
// reporting it — e.g. a client sending `batch_size: 4294967304` would
// silently get `batch_size: 8` instead of a clear error. These make that
// failure explicit instead of a confusing downstream symptom.
fn u32_from_u64(v: u64, field: &str) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("'{field}' is too large (max {})", u32::MAX))
}
fn u32_from_usize(v: usize, field: &str) -> Result<u32, String> {
    u32::try_from(v).map_err(|_| format!("'{field}' is too large (max {})", u32::MAX))
}
fn usize_from_u64(v: u64, field: &str) -> Result<usize, String> {
    usize::try_from(v).map_err(|_| format!("'{field}' is too large"))
}
fn i32_from_i64(v: i64, field: &str) -> Result<i32, String> {
    i32::try_from(v).map_err(|_| format!("'{field}' is out of range (must fit in a 32-bit integer)"))
}

struct Project {
    id: u64,
    name: String,
    created_at_ms: u128,
}

struct ExperimentRecord {
    id: u64,
    project_id: Option<u64>,
    created_at_ms: u128,
    result: heip_experiment::pipeline::PipelineResult,
}

struct AppState {
    contexts: HashMap<u64, Context>,
    ciphertexts: HashMap<u64, Ciphertext>,
    next_context_id: u64,
    next_ciphertext_id: u64,
    projects: HashMap<u64, Project>,
    next_project_id: u64,
    experiments: HashMap<u64, ExperimentRecord>,
    next_experiment_id: u64,
}

impl AppState {
    fn new() -> Self {
        Self {
            contexts: HashMap::new(),
            ciphertexts: HashMap::new(),
            next_context_id: 1,
            next_ciphertext_id: 1,
            projects: HashMap::new(),
            next_project_id: 1,
            experiments: HashMap::new(),
            next_experiment_id: 1,
        }
    }
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis()
}

fn parse_scheme(s: &str) -> Result<SchemeKind, String> {
    match s.to_ascii_lowercase().as_str() {
        "ckks" => Ok(SchemeKind::Ckks),
        "bfv" => Ok(SchemeKind::Bfv),
        "bgv" => Ok(SchemeKind::Bgv),
        other => Err(format!("unknown scheme '{other}'")),
    }
}

fn parse_preset(s: &str) -> Result<Preset, String> {
    match s.to_ascii_lowercase().as_str() {
        "fast-demo" => Ok(Preset::FastDemo),
        "balanced" => Ok(Preset::Balanced),
        "deep-circuit" => Ok(Preset::DeepCircuit),
        "high-security" => Ok(Preset::HighSecurity),
        other => Err(format!("unknown preset '{other}'")),
    }
}

fn create_context(state: &mut AppState, body: &Value) -> Result<Value, String> {
    let scheme = parse_scheme(body["scheme"].as_str().unwrap_or("ckks"))?;
    let preset = parse_preset(body["preset"].as_str().unwrap_or("balanced"))?;

    // BFV/BGV have no `batch_size` in `IntSchemeParams` at all (their
    // batching is derived from the ring dimension, not user-settable
    // here), so silently accepting the field for those schemes would
    // let a caller believe it took effect when it never applied.
    if scheme != SchemeKind::Ckks && body.get("batch_size").is_some() {
        return Err("batch_size is only configurable for scheme=ckks; BFV/BGV batching is derived from the ring dimension".to_string());
    }
    let batch_size = u32_from_u64(body["batch_size"].as_u64().unwrap_or(8), "batch_size")?;

    let params = match scheme {
        SchemeKind::Ckks => ContextParams::Ckks(CkksParams { batch_size, ..preset.ckks() }),
        SchemeKind::Bfv => ContextParams::Bfv(preset.int_scheme()),
        SchemeKind::Bgv => ContextParams::Bgv(preset.int_scheme()),
    };
    let mut ctx = Context::new(params).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let id = state.next_context_id;
    state.next_context_id += 1;
    let est = ctx.estimate();
    state.contexts.insert(id, ctx);

    Ok(json!({
        "context_id": id,
        "ring_dimension": est.ring_dimension,
        "mult_depth": est.mult_depth,
        "security_bits": est.security_bits,
        "estimated_ciphertext_bytes": est.estimated_ciphertext_bytes,
    }))
}

fn gen_rotation_keys(state: &mut AppState, context_id: u64, body: &Value) -> Result<Value, String> {
    let ctx = state.contexts.get_mut(&context_id).ok_or("unknown context_id")?;
    let indices: Vec<i32> = body["indices"]
        .as_array()
        .ok_or("missing 'indices' array")?
        .iter()
        .map(|v| v.as_i64().ok_or_else(|| "indices must be integers".to_string()).and_then(|x| i32_from_i64(x, "indices")))
        .collect::<Result<_, _>>()?;
    ctx.gen_rotation_keys(&indices).map_err(|e| e.to_string())?;
    Ok(json!({ "ok": true }))
}

fn encrypt(state: &mut AppState, context_id: u64, body: &Value) -> Result<Value, String> {
    let ctx = state.contexts.get(&context_id).ok_or("unknown context_id")?;
    let values: Vec<f64> = body["values"]
        .as_array()
        .ok_or("missing 'values' array")?
        .iter()
        .map(|v| v.as_f64().ok_or("values must be numbers"))
        .collect::<Result<_, _>>()?;
    let ct = ctx.encrypt_real(&values).map_err(|e| e.to_string())?;

    let id = state.next_ciphertext_id;
    state.next_ciphertext_id += 1;
    let slots = ct.len();
    let level = ct.level();
    let size = ct.serialized_size().unwrap_or(0);
    state.ciphertexts.insert(id, ct);

    Ok(json!({ "ciphertext_id": id, "slots": slots, "level": level, "size_bytes": size }))
}

fn decrypt(state: &mut AppState, context_id: u64, body: &Value) -> Result<Value, String> {
    let ctx = state.contexts.get(&context_id).ok_or("unknown context_id")?;
    let ct_id = body["ciphertext_id"].as_u64().ok_or("missing 'ciphertext_id'")?;
    let ct = state.ciphertexts.get(&ct_id).ok_or("unknown ciphertext_id")?;
    let values = ctx.decrypt_real(ct).map_err(|e| e.to_string())?;
    Ok(json!({ "values": values }))
}

fn run_op(state: &mut AppState, context_id: u64, body: &Value) -> Result<Value, String> {
    let ctx = state.contexts.get(&context_id).ok_or("unknown context_id")?;
    let op = body["op"].as_str().ok_or("missing 'op'")?;
    let a_id = body["a"].as_u64().ok_or("missing 'a' (ciphertext_id)")?;

    let result = match op {
        "add" | "sub" | "mul" | "dot_product" => {
            let b_id = body["b"].as_u64().ok_or("missing 'b' (ciphertext_id) for a binary op")?;
            let a = state.ciphertexts.get(&a_id).ok_or("unknown ciphertext_id 'a'")?;
            let b = state.ciphertexts.get(&b_id).ok_or("unknown ciphertext_id 'b'")?;
            match op {
                "add" => ctx.add(a, b),
                "sub" => ctx.sub(a, b),
                "mul" => ctx.mul(a, b),
                "dot_product" => ctx.dot_product(a, b),
                _ => unreachable!(),
            }
        }
        "rotate" => {
            let index = i32_from_i64(body["index"].as_i64().ok_or("missing 'index' for rotate")?, "index")?;
            let a = state.ciphertexts.get(&a_id).ok_or("unknown ciphertext_id 'a'")?;
            ctx.rotate(a, index)
        }
        "mul_scalar" => {
            let scalar = body["scalar"].as_f64().ok_or("missing 'scalar' for mul_scalar")?;
            let a = state.ciphertexts.get(&a_id).ok_or("unknown ciphertext_id 'a'")?;
            ctx.mul_scalar_real(a, scalar)
        }
        other => return Err(format!("unknown op '{other}'")),
    }
    .map_err(|e| e.to_string())?;

    let id = state.next_ciphertext_id;
    state.next_ciphertext_id += 1;
    let level = result.level();
    let size = result.serialized_size().unwrap_or(0);
    state.ciphertexts.insert(id, result);

    Ok(json!({ "ciphertext_id": id, "level": level, "size_bytes": size }))
}

/// Runs one `heip_bench::run_sample` benchmark point server-side and
/// returns it as JSON — the primitive `heip distribute` (the controller
/// in crates/heip-cli/src/net.rs's distributed-experiments support) fans
/// benchmark-matrix jobs out to, over plain HTTP, across however many
/// `heip-server` worker processes are pointed at it.
fn run_bench(body: &Value) -> Result<Value, String> {
    let scheme = parse_scheme(body["scheme"].as_str().unwrap_or("ckks"))?;
    let preset = parse_preset(body["preset"].as_str().unwrap_or("balanced"))?;
    let vector_len = usize_from_u64(body["vector_len"].as_u64().unwrap_or(8), "vector_len")?;
    let iterations = u32_from_u64(body["iterations"].as_u64().unwrap_or(3), "iterations")?;

    let sample = heip_bench::run_sample(scheme, preset, vector_len, iterations).map_err(|e| e.to_string())?;
    serde_json::to_value(sample).map_err(|e| e.to_string())
}

// --- PPML demos ------------------------------------------------------------
//
// Fixed weights/features (not request-configurable) — these mirror exactly
// what heip-gui's Benchmark & PPML tab always ran in-process before this
// endpoint existed, kept identical so moving the GUI from Slint to a
// server-backed Tauri client (see crates/heip-gui) doesn't change what the
// three demo buttons actually show.

fn run_ppml_linear() -> Result<Value, String> {
    let model = LinearRegression::new(vec![0.5, -1.5, 2.0, 0.25], 1.0);
    let features = vec![2.0, 1.0, 0.5, 4.0];
    let plaintext_pred = model.predict_plaintext(&features);

    let mut ctx = Context::new(ContextParams::Ckks(Preset::Balanced.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_ct = model.predict_encrypted(&ctx, &x_ct).map_err(|e| e.to_string())?;
    let predict_ms = t.elapsed().as_secs_f64() * 1000.0;
    let encrypted_pred = ctx.decrypt_real(&result_ct).map_err(|e| e.to_string())?.first().copied().unwrap_or(f64::NAN);

    Ok(json!({
        "plaintext_prediction": plaintext_pred,
        "encrypted_prediction": encrypted_pred,
        "abs_error": (plaintext_pred - encrypted_pred).abs(),
        "encrypt_ms": encrypt_ms,
        "predict_ms": predict_ms,
        "plaintext_bytes": features.len() * 8,
        "ciphertext_bytes": x_ct.serialized_size().unwrap_or(0),
    }))
}

fn run_ppml_logistic() -> Result<Value, String> {
    let model = LogisticRegression::new(vec![0.4, -0.3, 0.6, 0.2], -0.1);
    let features = vec![1.0, 2.0, -0.5, 0.75];
    let plaintext_pred = model.predict_plaintext(&features);

    // DeepCircuit: dot product + 3-level sigmoid polynomial needs more
    // depth than Balanced provides.
    let mut ctx = Context::new(ContextParams::Ckks(Preset::DeepCircuit.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_ct = model.predict_encrypted(&ctx, &x_ct).map_err(|e| e.to_string())?;
    let predict_ms = t.elapsed().as_secs_f64() * 1000.0;
    let encrypted_pred = ctx.decrypt_real(&result_ct).map_err(|e| e.to_string())?.first().copied().unwrap_or(f64::NAN);

    Ok(json!({
        "plaintext_prediction": plaintext_pred,
        "encrypted_prediction": encrypted_pred,
        "abs_error": (plaintext_pred - encrypted_pred).abs(),
        "encrypt_ms": encrypt_ms,
        "predict_ms": predict_ms,
        "remaining_depth": ctx.remaining_depth(&result_ct),
    }))
}

fn run_ppml_nn() -> Result<Value, String> {
    let hidden = DenseLayer::new(
        vec![vec![0.6, -0.4, 0.2], vec![-0.3, 0.5, 0.1], vec![0.2, 0.2, -0.6]],
        vec![0.05, -0.1, 0.0],
        Activation::Sigmoid,
    );
    let output = DenseLayer::new(vec![vec![0.8, -0.7, 0.3]], vec![0.02], Activation::Linear);
    let net = NeuralNet::new(vec![hidden, output]);
    let features = vec![1.0, -0.5, 0.25];
    let plaintext_pred = net.predict_plaintext(&features);

    let mut ctx = Context::new(ContextParams::Ckks(Preset::DeepCircuit.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_cts = net.predict_encrypted(&ctx, &x_ct).map_err(|e| e.to_string())?;
    let predict_ms = t.elapsed().as_secs_f64() * 1000.0;

    let mut outputs = Vec::new();
    for (i, ct) in result_cts.iter().enumerate() {
        let dec = ctx.decrypt_real(ct).map_err(|e| e.to_string())?;
        let encrypted = dec.first().copied().unwrap_or(f64::NAN);
        let plaintext = plaintext_pred.get(i).copied().unwrap_or(f64::NAN);
        outputs.push(json!({
            "plaintext": plaintext,
            "encrypted": encrypted,
            "abs_error": (plaintext - encrypted).abs(),
            "remaining_depth": ctx.remaining_depth(ct),
        }));
    }

    Ok(json!({ "encrypt_ms": encrypt_ms, "predict_ms": predict_ms, "outputs": outputs }))
}

// --- Pipeline builder --------------------------------------------------

fn run_pipeline(body: &Value) -> Result<Value, String> {
    let ops: Vec<String> = body["ops"]
        .as_array()
        .ok_or("missing 'ops' array")?
        .iter()
        .map(|v| v.as_str().map(str::to_string).ok_or("ops must be strings"))
        .collect::<Result<_, _>>()?;
    if ops.is_empty() {
        return Err("pipeline is empty — add ops first".to_string());
    }

    // `ops.len()` is bounded by an HTTP request body (a client could send
    // an enormous array), so it goes through the same checked conversion
    // as every other request-derived number above. `slots` and the `as
    // f64`/`as u32` on it below are a hardcoded literal, not
    // request-derived, and always fit — those stay plain casts.
    let slots = 4usize;
    let mult_depth = u32_from_usize(ops.len(), "ops")?.checked_add(2).ok_or("pipeline has too many ops")?;
    #[allow(clippy::cast_possible_truncation)]
    let batch_size = slots as u32;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams { mult_depth, scale_mod_size: 50, batch_size, ..Default::default() }))
        .map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;
    ctx.gen_rotation_keys(&[1]).map_err(|e| e.to_string())?;

    #[allow(clippy::cast_precision_loss)]
    let values: Vec<f64> = (0..slots).map(|i| (i as f64 + 1.0) * 0.1).collect();
    let steps = heip_analysis::noise_lab::run(&ctx, &values, &ops).map_err(|e| e.to_string())?;

    let steps_json: Vec<Value> = steps
        .iter()
        .map(|s| {
            json!({
                "op": s.op,
                "level": s.level,
                "remaining_depth": s.remaining_depth,
                "ciphertext_size_bytes": s.ciphertext_size_bytes,
                "max_abs_error": s.max_abs_error,
                "max_rel_error": s.max_rel_error,
            })
        })
        .collect();

    Ok(json!({ "mult_depth": mult_depth, "steps": steps_json }))
}

// --- Project management -------------------------------------------------

fn create_project(state: &mut AppState, body: &Value) -> Result<Value, String> {
    let name = body["name"].as_str().ok_or("missing 'name'")?.to_string();
    let id = state.next_project_id;
    state.next_project_id += 1;
    state.projects.insert(id, Project { id, name: name.clone(), created_at_ms: now_ms() });
    Ok(json!({ "project_id": id, "name": name }))
}

fn list_projects(state: &AppState) -> Result<Value, String> {
    let projects: Vec<Value> = state.projects.values().map(|p| json!({ "project_id": p.id, "name": p.name, "created_at_ms": p.created_at_ms })).collect();
    Ok(json!({ "projects": projects }))
}

// --- Experiment lifecycle ------------------------------------------------
//
// Synchronous, not job-queue-plus-polling: the request blocks until the
// pipeline finishes and returns the full result directly. heip-server is
// explicitly a single-client-at-a-time demo service (see the module doc
// comment), and Group F's own measurements (10-200 sample pipelines
// finishing in 0.3-3.4s) make a background-job-with-polling pattern
// unnecessary complexity for what this actually needs to do. "Result
// streaming" specifically isn't implemented for the same reason — a
// synchronous response *is* the whole result, there's nothing to stream.

fn create_experiment(state: &mut AppState, body: &Value) -> Result<Value, String> {
    let project_id = body["project_id"].as_u64();
    if let Some(pid) = project_id {
        if !state.projects.contains_key(&pid) {
            return Err(format!("unknown project_id {pid}"));
        }
    }
    let num_samples = usize_from_u64(body["num_samples"].as_u64().unwrap_or(20), "num_samples")?;
    let num_features = usize_from_u64(body["num_features"].as_u64().unwrap_or(4), "num_features")?;
    let seed = body["seed"].as_u64().unwrap_or(42);
    let security_bits = body["security_bits"].as_u64().unwrap_or(128);
    let target_security = match security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        256 => heip_advisor::TargetSecurityBits::Bits256,
        other => return Err(format!("unsupported security_bits {other}")),
    };

    let config = heip_experiment::pipeline::PipelineConfig { num_samples, num_features, seed, target_security };
    let result = heip_experiment::pipeline::run_pipeline(&config).map_err(|e| e.to_string())?;

    let id = state.next_experiment_id;
    state.next_experiment_id += 1;
    let record_json = serde_json::to_value(&result).map_err(|e| e.to_string())?;
    state.experiments.insert(id, ExperimentRecord { id, project_id, created_at_ms: now_ms(), result });

    Ok(json!({ "experiment_id": id, "project_id": project_id, "status": "complete", "result": record_json }))
}

fn get_experiment(state: &AppState, id: u64) -> Result<Value, String> {
    let record = state.experiments.get(&id).ok_or("unknown experiment_id")?;
    Ok(json!({
        "experiment_id": record.id,
        "project_id": record.project_id,
        "created_at_ms": record.created_at_ms,
        "result": serde_json::to_value(&record.result).map_err(|e| e.to_string())?,
    }))
}

/// "Benchmark retrieval": list every experiment run so far (optionally
/// filtered to one project), newest first.
fn list_experiments(state: &AppState, project_id: Option<u64>) -> Result<Value, String> {
    let mut records: Vec<&ExperimentRecord> = state.experiments.values().filter(|r| project_id.is_none() || r.project_id == project_id).collect();
    records.sort_by_key(|r| std::cmp::Reverse(r.created_at_ms));
    let list: Vec<Value> = records.iter().map(|r| json!({ "experiment_id": r.id, "project_id": r.project_id, "created_at_ms": r.created_at_ms, "verified": r.result.verified })).collect();
    Ok(json!({ "experiments": list }))
}

/// "Report generation": a plain-text rendering of one experiment's
/// result, reusing `heip_experiment::pipeline::render_text` — the same
/// text `heip run-pipeline` prints, served as a report body instead.
fn get_experiment_report(state: &AppState, id: u64) -> Result<Value, String> {
    let record = state.experiments.get(&id).ok_or("unknown experiment_id")?;
    Ok(json!({ "experiment_id": record.id, "report_text": heip_experiment::pipeline::render_text(&record.result) }))
}

fn handle(state: &Mutex<AppState>, method: &Method, segments: &[&str], body: &Value) -> (u16, Value) {
    let mut state = state.lock().expect("state mutex poisoned");
    let result = match (method, segments) {
        (Method::Get, ["health"]) => Ok(json!({ "status": "ok" })),
        (Method::Post, ["bench"]) => run_bench(body),
        (Method::Post, ["contexts"]) => create_context(&mut state, body),
        (Method::Post, ["contexts", id, "rotation-keys"]) => {
            id.parse().map_err(|_| "invalid context id".to_string()).and_then(|id| gen_rotation_keys(&mut state, id, body))
        }
        (Method::Post, ["contexts", id, "encrypt"]) => {
            id.parse().map_err(|_| "invalid context id".to_string()).and_then(|id| encrypt(&mut state, id, body))
        }
        (Method::Post, ["contexts", id, "decrypt"]) => {
            id.parse().map_err(|_| "invalid context id".to_string()).and_then(|id| decrypt(&mut state, id, body))
        }
        (Method::Post, ["contexts", id, "op"]) => {
            id.parse().map_err(|_| "invalid context id".to_string()).and_then(|id| run_op(&mut state, id, body))
        }
        (Method::Post, ["ppml", "linear"]) => run_ppml_linear(),
        (Method::Post, ["ppml", "logistic"]) => run_ppml_logistic(),
        (Method::Post, ["ppml", "nn"]) => run_ppml_nn(),
        (Method::Post, ["pipeline", "run"]) => run_pipeline(body),
        (Method::Post, ["projects"]) => create_project(&mut state, body),
        (Method::Get, ["projects"]) => list_projects(&state),
        (Method::Post, ["experiments"]) => create_experiment(&mut state, body),
        (Method::Get, ["experiments"]) => list_experiments(&state, None),
        (Method::Get, ["projects", pid, "experiments"]) => pid.parse().map_err(|_| "invalid project id".to_string()).and_then(|pid| list_experiments(&state, Some(pid))),
        (Method::Get, ["experiments", id]) => id.parse().map_err(|_| "invalid experiment id".to_string()).and_then(|id| get_experiment(&state, id)),
        (Method::Get, ["experiments", id, "report"]) => id.parse().map_err(|_| "invalid experiment id".to_string()).and_then(|id| get_experiment_report(&state, id)),
        _ => {
            eprintln!("[heip-server] no route for {method:?} {segments:?}");
            Err("not found".to_string())
        }
    };
    match result {
        Ok(v) => (200, v),
        Err(e) if e == "not found" => (404, json!({ "error": e })),
        Err(e) => (400, json!({ "error": e })),
    }
}

fn main() {
    let port: u16 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(8787);
    let server = Server::http(("0.0.0.0", port)).expect("failed to bind HTTP server");
    let state = Mutex::new(AppState::new());
    println!("[heip-server] listening on 0.0.0.0:{port}");

    for mut request in server.incoming_requests() {
        let mut body_text = String::new();
        let _ = std::io::Read::read_to_string(request.as_reader(), &mut body_text);
        let body: Value = serde_json::from_str(&body_text).unwrap_or(Value::Null);

        let url = request.url().to_string();
        let segments: Vec<&str> = url.trim_matches('/').split('/').filter(|s| !s.is_empty()).collect();
        let method = request.method().clone();

        let (status, payload) = handle(&state, &method, &segments, &body);
        let response_body = payload.to_string();
        let header = Header::from_bytes(&b"Content-Type"[..], &b"application/json"[..]).expect("static header is valid");
        let response = Response::from_string(response_body).with_status_code(status).with_header(header);
        let _ = request.respond(response);
    }
}
