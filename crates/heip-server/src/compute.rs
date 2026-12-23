//! The part of the server that calls OpenFHE. It runs in a process of its own
//! (see `heip_worker`), which the server can kill when a call takes too long.
//!
//! One process serves either one context, whose keys and ciphertexts never leave
//! it, or a single request that makes its own keys. So stopping a call costs
//! that context and nothing else.

use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};

use heip_core::{Ciphertext, CkksParams, Context, ContextParams, Preset, SchemeKind};
use heip_ppml::{Activation, DenseLayer, LinearRegression, LogisticRegression, NeuralNet};
use serde_json::{json, Value};

// Limits on what one request may ask for. They keep memory and running time
// bounded.
pub const MAX_VECTOR_LEN: u64 = 32_768;
const MAX_ITERATIONS: u64 = 100;
pub const MAX_PIPELINE_OPS: usize = 16;
const MAX_SAMPLES: u64 = 200;
const MAX_FEATURES: u64 = 1024;

/// What the process keeps between requests.
#[derive(Default)]
pub struct Compute {
    context: Option<Context>,
    ciphertexts: HashMap<u64, Ciphertext>,
}

impl Compute {
    /// Carries out one request of the server, for instance
    /// `{ "do": "decrypt", "id": 5 }`. `body` is what the client sent. The reply
    /// is `{ "ok": ... }`, `{ "error": ... }` or `{ "panic": true }`.
    pub fn answer(&mut self, request: &Value) -> Value {
        match catch_unwind(AssertUnwindSafe(|| self.run(request))) {
            Ok(Ok(result)) => json!({ "ok": result }),
            Ok(Err(e)) => json!({ "error": e }),
            Err(_) => json!({ "panic": true }),
        }
    }

    fn run(&mut self, request: &Value) -> Result<Value, String> {
        let body = &request["body"];
        // The server chooses the IDs, so that it can log them beforehand.
        let id = || request["id"].as_u64().ok_or("missing id");
        match request["do"].as_str().unwrap_or_default() {
            "create" => self.create(body),
            "rotation_keys" => self.gen_rotation_keys(body),
            "encrypt" => self.encrypt(id()?, body),
            "decrypt" => self.decrypt(id()?),
            "op" => self.op(id()?, body),
            "forget" => {
                self.ciphertexts.remove(&id()?);
                Ok(json!({}))
            }
            "bench" => run_bench(body),
            "ppml/linear" => run_ppml_linear(),
            "ppml/logistic" => run_ppml_logistic(),
            "ppml/nn" => run_ppml_nn(),
            "pipeline/run" => run_pipeline(body),
            "experiments" => run_experiment(body),
            // Stand-ins for an OpenFHE call that never ends or crashes.
            #[cfg(test)]
            "spin" => loop {
                std::hint::spin_loop();
            },
            #[cfg(test)]
            "abort" => std::process::abort(),
            other => Err(format!("unknown request '{other}'")),
        }
    }

    fn context(&self) -> Result<&Context, String> {
        Ok(self.context.as_ref().ok_or("there is no context")?)
    }

    fn ciphertext(&self, id: u64, name: &str) -> Result<&Ciphertext, String> {
        self.ciphertexts
            .get(&id)
            .ok_or_else(|| format!("unknown {name}"))
    }

    fn create(&mut self, body: &Value) -> Result<Value, String> {
        let mut ctx = Context::new(context_params(body)?).map_err(|e| e.to_string())?;
        ctx.key_gen().map_err(|e| e.to_string())?;
        let est = ctx.estimate();
        self.context = Some(ctx);
        Ok(json!({
            "ring_dimension": est.ring_dimension,
            "mult_depth": est.mult_depth,
            "security_bits": est.security_bits,
            "estimated_ciphertext_bytes": est.estimated_ciphertext_bytes,
        }))
    }

    fn gen_rotation_keys(&mut self, body: &Value) -> Result<Value, String> {
        let indices = rotation_indices(body)?;
        self.context
            .as_mut()
            .ok_or("there is no context")?
            .gen_rotation_keys(&indices)
            .map_err(|e| e.to_string())?;
        Ok(json!({}))
    }

    fn encrypt(&mut self, id: u64, body: &Value) -> Result<Value, String> {
        let ctx = self.context()?;
        let ct = match ctx.scheme() {
            SchemeKind::Ckks => ctx.encrypt_real(&number_list(body, Value::as_f64, "numbers")?),
            SchemeKind::Bfv | SchemeKind::Bgv => {
                ctx.encrypt_int(&number_list(body, Value::as_i64, "integers for BFV/BGV")?)
            }
        }
        .map_err(|e| e.to_string())?;

        let slots = ct.len();
        let level = ct.level();
        let size = ct.serialized_size().unwrap_or(0);
        self.ciphertexts.insert(id, ct);

        Ok(json!({ "slots": slots, "level": level, "size_bytes": size }))
    }

    fn decrypt(&self, id: u64) -> Result<Value, String> {
        let ctx = self.context()?;
        let ct = self.ciphertext(id, "ciphertext_id")?;
        match ctx.scheme() {
            SchemeKind::Ckks => ctx
                .decrypt_real(ct)
                .map(|values| json!({ "values": values })),
            SchemeKind::Bfv | SchemeKind::Bgv => ctx
                .decrypt_int(ct)
                .map(|values| json!({ "values": values })),
        }
        .map_err(|e| e.to_string())
    }

    fn op(&mut self, id: u64, body: &Value) -> Result<Value, String> {
        let ctx = self.context()?;
        let op = body["op"].as_str().ok_or("missing 'op'")?;
        let a_id = body["a"].as_u64().ok_or("missing 'a' (ciphertext_id)")?;

        let result = match op {
            "add" | "sub" | "mul" | "dot_product" => {
                let b_id = body["b"]
                    .as_u64()
                    .ok_or("missing 'b' (ciphertext_id) for a binary op")?;
                let a = self.ciphertext(a_id, "ciphertext_id 'a'")?;
                let b = self.ciphertext(b_id, "ciphertext_id 'b'")?;
                match op {
                    "add" => ctx.add(a, b),
                    "sub" => ctx.sub(a, b),
                    "mul" => ctx.mul(a, b),
                    "dot_product" => ctx.dot_product(a, b),
                    _ => unreachable!(),
                }
            }
            "rotate" => {
                let index = rotation_index(
                    body["index"].as_i64().ok_or("missing 'index' for rotate")?,
                    "index",
                )?;
                let a = self.ciphertext(a_id, "ciphertext_id 'a'")?;
                ctx.rotate(a, index)
            }
            "mul_scalar" => {
                let scalar = &body["scalar"];
                let a = self.ciphertext(a_id, "ciphertext_id 'a'")?;
                match ctx.scheme() {
                    SchemeKind::Ckks => ctx.mul_scalar_real(
                        a,
                        scalar.as_f64().ok_or("missing 'scalar' for mul_scalar")?,
                    ),
                    SchemeKind::Bfv | SchemeKind::Bgv => ctx.mul_scalar_int(
                        a,
                        scalar
                            .as_i64()
                            .ok_or("mul_scalar needs an integer 'scalar' for BFV/BGV")?,
                    ),
                }
            }
            other => return Err(format!("unknown op '{other}'")),
        }
        .map_err(|e| e.to_string())?;

        let level = result.level();
        let size = result.serialized_size().unwrap_or(0);
        self.ciphertexts.insert(id, result);

        Ok(json!({ "level": level, "size_bytes": size }))
    }
}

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
    i32::try_from(v)
        .map_err(|_| format!("'{field}' is out of range (must fit in a 32-bit integer)"))
}

/// Checks a request value against its limit before any work is done with it.
fn bounded(v: u64, field: &str, min: u64, max: u64) -> Result<u64, String> {
    if (min..=max).contains(&v) {
        Ok(v)
    } else {
        Err(format!("'{field}' must be between {min} and {max}"))
    }
}

fn rotation_index(v: i64, field: &str) -> Result<i32, String> {
    let index = i32_from_i64(v, field)?;
    if u64::from(index.unsigned_abs()) > MAX_VECTOR_LEN {
        return Err(format!(
            "'{field}' must be between -{MAX_VECTOR_LEN} and {MAX_VECTOR_LEN}"
        ));
    }
    Ok(index)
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

/// The parameters a client asked for, checked. Costs next to nothing, so the
/// server also uses it to refuse bad requests before it logs a key generation.
pub fn context_params(body: &Value) -> Result<ContextParams, String> {
    let scheme = parse_scheme(body["scheme"].as_str().unwrap_or("ckks"))?;
    let preset = parse_preset(body["preset"].as_str().unwrap_or("balanced"))?;

    // BFV/BGV have no `batch_size` in `IntSchemeParams` at all (their
    // batching is derived from the ring dimension, not user-settable
    // here), so silently accepting the field for those schemes would
    // let a caller believe it took effect when it never applied.
    if scheme != SchemeKind::Ckks && body.get("batch_size").is_some() {
        return Err("batch_size is only configurable for scheme=ckks; BFV/BGV batching is derived from the ring dimension".to_string());
    }
    let batch_size = u32_from_u64(
        bounded(
            body["batch_size"].as_u64().unwrap_or(8),
            "batch_size",
            1,
            MAX_VECTOR_LEN,
        )?,
        "batch_size",
    )?;

    Ok(match scheme {
        SchemeKind::Ckks => ContextParams::Ckks(CkksParams {
            batch_size,
            ..preset.ckks()
        }),
        SchemeKind::Bfv => ContextParams::Bfv(preset.int_scheme()),
        SchemeKind::Bgv => ContextParams::Bgv(preset.int_scheme()),
    })
}

pub fn rotation_indices(body: &Value) -> Result<Vec<i32>, String> {
    body["indices"]
        .as_array()
        .ok_or("missing 'indices' array")?
        .iter()
        .map(|v| {
            v.as_i64()
                .ok_or_else(|| "indices must be integers".to_string())
                .and_then(|x| rotation_index(x, "indices"))
        })
        .collect()
}

fn number_list<T>(
    body: &Value,
    convert: impl Fn(&Value) -> Option<T>,
    expected: &str,
) -> Result<Vec<T>, String> {
    let values = body["values"].as_array().ok_or("missing 'values' array")?;
    bounded(values.len() as u64, "values", 1, MAX_VECTOR_LEN)
        .map_err(|e| format!("the number of {e}"))?;
    values
        .iter()
        .map(|v| convert(v).ok_or_else(|| format!("values must be {expected}")))
        .collect()
}

/// Runs one `heip_bench::run_sample` benchmark point server-side and
/// returns it as JSON — the primitive a distributed-experiments
/// controller fans benchmark-matrix jobs out to, over plain HTTP, across
/// however many `heip-server` worker processes are pointed at it.
fn run_bench(body: &Value) -> Result<Value, String> {
    let scheme = parse_scheme(body["scheme"].as_str().unwrap_or("ckks"))?;
    let preset = parse_preset(body["preset"].as_str().unwrap_or("balanced"))?;
    let vector_len = usize_from_u64(
        bounded(
            body["vector_len"].as_u64().unwrap_or(8),
            "vector_len",
            1,
            MAX_VECTOR_LEN,
        )?,
        "vector_len",
    )?;
    let iterations = u32_from_u64(
        bounded(
            body["iterations"].as_u64().unwrap_or(3),
            "iterations",
            1,
            MAX_ITERATIONS,
        )?,
        "iterations",
    )?;

    let sample = heip_bench::run_sample(scheme, preset, vector_len, iterations)
        .map_err(|e| e.to_string())?;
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

    let mut ctx =
        Context::new(ContextParams::Ckks(Preset::Balanced.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_ct = model
        .predict_encrypted(&ctx, &x_ct)
        .map_err(|e| e.to_string())?;
    let predict_ms = t.elapsed().as_secs_f64() * 1000.0;
    let encrypted_pred = ctx
        .decrypt_real(&result_ct)
        .map_err(|e| e.to_string())?
        .first()
        .copied()
        .unwrap_or(f64::NAN);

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
    let mut ctx =
        Context::new(ContextParams::Ckks(Preset::DeepCircuit.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_ct = model
        .predict_encrypted(&ctx, &x_ct)
        .map_err(|e| e.to_string())?;
    let predict_ms = t.elapsed().as_secs_f64() * 1000.0;
    let encrypted_pred = ctx
        .decrypt_real(&result_ct)
        .map_err(|e| e.to_string())?
        .first()
        .copied()
        .unwrap_or(f64::NAN);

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
        vec![
            vec![0.6, -0.4, 0.2],
            vec![-0.3, 0.5, 0.1],
            vec![0.2, 0.2, -0.6],
        ],
        vec![0.05, -0.1, 0.0],
        Activation::Sigmoid,
    );
    let output = DenseLayer::new(vec![vec![0.8, -0.7, 0.3]], vec![0.02], Activation::Linear);
    let net = NeuralNet::new(vec![hidden, output]);
    let features = vec![1.0, -0.5, 0.25];
    let plaintext_pred = net.predict_plaintext(&features);

    let mut ctx =
        Context::new(ContextParams::Ckks(Preset::DeepCircuit.ckks())).map_err(|e| e.to_string())?;
    ctx.key_gen().map_err(|e| e.to_string())?;

    let t = std::time::Instant::now();
    let x_ct = ctx.encrypt_real(&features).map_err(|e| e.to_string())?;
    let encrypt_ms = t.elapsed().as_secs_f64() * 1000.0;

    let t = std::time::Instant::now();
    let result_cts = net
        .predict_encrypted(&ctx, &x_ct)
        .map_err(|e| e.to_string())?;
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
    if ops.len() > MAX_PIPELINE_OPS {
        return Err(format!(
            "a pipeline can have at most {MAX_PIPELINE_OPS} ops"
        ));
    }

    // `ops.len()` comes from the request, so it goes through the same
    // checked conversion as every other request-derived number above. `slots` and the `as
    // f64`/`as u32` on it below are a hardcoded literal, not
    // request-derived, and always fit — those stay plain casts.
    let slots = 4usize;
    let mult_depth = u32_from_usize(ops.len(), "ops")?
        .checked_add(2)
        .ok_or("pipeline has too many ops")?;
    #[allow(clippy::cast_possible_truncation)]
    let batch_size = slots as u32;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth,
        scale_mod_size: 50,
        batch_size,
        ..Default::default()
    }))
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

fn run_experiment(body: &Value) -> Result<Value, String> {
    let num_samples = usize_from_u64(
        bounded(
            body["num_samples"].as_u64().unwrap_or(20),
            "num_samples",
            1,
            MAX_SAMPLES,
        )?,
        "num_samples",
    )?;
    let num_features = usize_from_u64(
        bounded(
            body["num_features"].as_u64().unwrap_or(4),
            "num_features",
            1,
            MAX_FEATURES,
        )?,
        "num_features",
    )?;
    let seed = body["seed"].as_u64().unwrap_or(42);
    let security_bits = body["security_bits"].as_u64().unwrap_or(128);
    let target_security = match security_bits {
        128 => heip_advisor::TargetSecurityBits::Bits128,
        192 => heip_advisor::TargetSecurityBits::Bits192,
        256 => heip_advisor::TargetSecurityBits::Bits256,
        other => return Err(format!("unsupported security_bits {other}")),
    };

    let config = heip_experiment::pipeline::PipelineConfig {
        num_samples,
        num_features,
        seed,
        target_security,
    };
    let result = heip_experiment::pipeline::run_pipeline(&config).map_err(|e| e.to_string())?;

    Ok(json!({
        "report_text": heip_experiment::pipeline::render_text(&result),
        "result": serde_json::to_value(&result).map_err(|e| e.to_string())?,
    }))
}
