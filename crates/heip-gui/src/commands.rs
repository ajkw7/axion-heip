//! Every `#[tauri::command]` the frontend (`ui/app.js`) calls, one per
//! backend-touching action from the app's four tabs. Direct port of the
//! callbacks the old Slint version wired up in `main()` — same log-line
//! formatting, same business rules — except each one now goes through
//! `backend.rs`'s HTTP calls to `heip-server` instead of touching an
//! in-process `heip_core::Context` directly.
//!
//! Every command resolves `Ok` even on a user-facing failure (bad vector
//! syntax, "encrypt both A and B first", etc.) — errors are reported as a
//! `"[error] ..."` log line in the same `log_lines` array a success would
//! use, exactly how the Slint version never used a separate error path
//! either. `Err` here is reserved for state the frontend truly can't
//! recover from (a poisoned state mutex).
//!
//! Fields read off a `heip-server` JSON response (`resp["level"]
//! .as_u64().unwrap_or_default()` and similar) are deliberately not
//! individually validated the way `heip-server`'s own request-body
//! parsing is (see the `u32_from_u64`-style helpers in
//! `crates/heip-server/src/main.rs`): that response is a same-repo,
//! versioned-together internal contract, not arbitrary external input —
//! a missing/malformed field there means a bug in this workspace to fix,
//! not a hostile payload to defend against.
//!
//! Every command below is `#[tauri::command(async)]`, not plain
//! `#[tauri::command]`: none of these are `async fn` (backend.rs's HTTP
//! calls are blocking `ureq`), and Tauri runs a non-async command
//! directly on the main thread unless told otherwise - the same thread
//! that pumps window messages. Without `(async)`, any of these blocking
//! long enough (a benchmark, a slow heip-server round-trip) froze the
//! whole window, Windows-drag included, for the duration.

// clippy::needless_pass_by_value fires on every #[tauri::command] here:
// `State<'_, T>` is taken by value because that's the exact signature
// shape Tauri's command macro pattern-matches on to inject managed state
// (a `&State<T>` parameter wouldn't be recognized), and `String`/`Vec<T>`
// argument types are owned because Tauri deserializes each IPC call's
// JSON payload fresh with no borrowed data to reference. Both are the
// idiomatic, correct shape for a Tauri command despite what a
// framework-unaware pedantic lint suggests.
#![allow(clippy::needless_pass_by_value)]

use serde_json::{json, Value};
use tauri::State;

use crate::backend::{self, SharedSession};

fn parse_vector(s: &str) -> Result<Vec<f64>, String> {
    let values: Result<Vec<f64>, String> = s
        .split(',')
        .map(|part| {
            let trimmed = part.trim();
            let v = trimmed.parse::<f64>().map_err(|e| format!("invalid number '{trimmed}': {e}"))?;
            if !v.is_finite() {
                return Err(format!("'{trimmed}' is not a finite number — CKKS encodes real values, not NaN/Infinity"));
            }
            Ok(v)
        })
        .collect();
    match &values {
        Ok(v) if v.is_empty() => Err("vector must have at least one value".to_string()),
        _ => values,
    }
}

fn fmt_f64_vec(values: &[f64]) -> String {
    use std::fmt::Write as _;
    let mut s = String::from("[");
    for (i, v) in values.iter().enumerate() {
        if i > 0 {
            s.push_str(", ");
        }
        let _ = write!(s, "{v:.4}");
    }
    s.push(']');
    s
}

fn err_result(line: impl Into<String>) -> Value {
    json!({ "log_lines": [format!("[error] {}", line.into())] })
}

fn lock<'a>(state: &'a State<'a, SharedSession>) -> std::sync::MutexGuard<'a, backend::SessionState> {
    state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[tauri::command(async)]
pub fn create_context(state: State<SharedSession>, preset: String) -> Value {
    match backend::create_context(&preset) {
        Ok(resp) => {
            let context_id = resp["context_id"].as_u64().unwrap_or_default();
            let info = format!(
                "scheme=Ckks  preset={preset}  ring_dim={}  mult_depth={}  security={}-bit  est. fresh ciphertext \u{2248} {} KB",
                resp["ring_dimension"].as_u64().unwrap_or_default(),
                resp["mult_depth"].as_u64().unwrap_or_default(),
                resp["security_bits"].as_u64().unwrap_or_default(),
                resp["estimated_ciphertext_bytes"].as_u64().unwrap_or_default() / 1024,
            );
            let mut s = lock(&state);
            s.context_id = Some(context_id);
            s.ct_a_id = None;
            s.ct_b_id = None;
            s.values_a = None;
            s.values_b = None;
            json!({
                "log_lines": [format!("[ok] context created — {info}")],
                "context_info": info,
                "context_ready": true,
                "can_compute": false,
                "ct_a_info": "(not encrypted)",
                "ct_b_info": "(not encrypted)",
            })
        }
        Err(e) => err_result(format!("failed to create context: {e}")),
    }
}

fn encrypt_slot(state: &State<SharedSession>, vector: &str, slot: char) -> Value {
    let values = match parse_vector(vector) {
        Ok(v) => v,
        Err(e) => return err_result(format!("vector {slot}: {e}")),
    };
    let Some(context_id) = lock(state).context_id else {
        return err_result("create a context first");
    };
    match backend::encrypt(context_id, &values) {
        Ok(resp) => {
            let ct_id = resp["ciphertext_id"].as_u64().unwrap_or_default();
            let info = format!(
                "{} slots, level={}, size\u{2248}{} B",
                resp["slots"].as_u64().unwrap_or_default(),
                resp["level"].as_u64().unwrap_or_default(),
                resp["size_bytes"].as_u64().unwrap_or_default()
            );
            let mut s = lock(state);
            if slot == 'A' {
                s.ct_a_id = Some(ct_id);
                s.values_a = Some(values);
            } else {
                s.ct_b_id = Some(ct_id);
                s.values_b = Some(values);
            }
            let ready = s.ct_a_id.is_some() && s.ct_b_id.is_some();
            drop(s);
            // `json!` doesn't support a runtime expression as a key, so the
            // ct_a_info/ct_b_info field name (which does depend on `slot`)
            // is set via index assignment instead of inline in the macro.
            let mut result = json!({
                "log_lines": [format!("[ok] encrypted {slot}: {info}")],
                "can_compute": ready,
            });
            result[if slot == 'A' { "ct_a_info" } else { "ct_b_info" }] = json!(info);
            result
        }
        Err(e) => err_result(format!("encrypt {slot} failed: {e}")),
    }
}

#[tauri::command(async)]
pub fn encrypt_a(state: State<SharedSession>, vector: String) -> Value {
    encrypt_slot(&state, &vector, 'A')
}

#[tauri::command(async)]
pub fn encrypt_b(state: State<SharedSession>, vector: String) -> Value {
    encrypt_slot(&state, &vector, 'B')
}

fn run_binary_op(state: &State<SharedSession>, op_name: &str, label: &str) -> Value {
    let (context_id, ct_a_id, ct_b_id, a, b) = {
        let s = lock(state);
        match (s.context_id, s.ct_a_id, s.ct_b_id, s.values_a.clone(), s.values_b.clone()) {
            (Some(c), Some(a), Some(b), Some(va), Some(vb)) => (c, a, b, va, vb),
            _ => return err_result("encrypt both A and B first"),
        }
    };
    if a.len() != b.len() {
        return err_result(format!("vector A ({} values) and B ({} values) must be the same length", a.len(), b.len()));
    }

    let op_resp = match backend::op(context_id, op_name, ct_a_id, Some(ct_b_id)) {
        Ok(r) => r,
        Err(e) => return err_result(format!("{label} failed: {e}")),
    };
    let result_id = op_resp["ciphertext_id"].as_u64().unwrap_or_default();
    let decoded = match backend::decrypt(context_id, result_id) {
        Ok(v) => v,
        Err(e) => return err_result(format!("{label} failed: {e}")),
    };

    if op_name == "dot_product" {
        let expected: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();
        let got = decoded.first().copied().unwrap_or(f64::NAN);
        let err = (got - expected).abs();
        json!({ "log_lines": [format!(
            "[ok] dot_product: {got:.4}  (plaintext: {expected:.4}, abs_error={err:.3e})  level={} size\u{2248}{} B",
            op_resp["level"].as_u64().unwrap_or_default(),
            op_resp["size_bytes"].as_u64().unwrap_or_default()
        )] })
    } else {
        let expected: Vec<f64> = match op_name {
            "add" => a.iter().zip(&b).map(|(x, y)| x + y).collect(),
            _ => a.iter().zip(&b).map(|(x, y)| x * y).collect(),
        };
        let max_abs_error = decoded.iter().zip(&expected).fold(0.0_f64, |m, (got, exp)| m.max((got - exp).abs()));
        json!({ "log_lines": [format!(
            "[ok] {op_name}: {}  (plaintext: {}, max_abs_error={max_abs_error:.3e})  level={} size\u{2248}{} B",
            fmt_f64_vec(&decoded),
            fmt_f64_vec(&expected),
            op_resp["level"].as_u64().unwrap_or_default(),
            op_resp["size_bytes"].as_u64().unwrap_or_default()
        )] })
    }
}

#[tauri::command(async)]
pub fn op_add(state: State<SharedSession>) -> Value {
    run_binary_op(&state, "add", "add")
}

#[tauri::command(async)]
pub fn op_mul(state: State<SharedSession>) -> Value {
    run_binary_op(&state, "mul", "mul")
}

#[tauri::command(async)]
pub fn op_dot(state: State<SharedSession>) -> Value {
    run_binary_op(&state, "dot_product", "dot_product")
}

#[tauri::command(async)]
pub fn run_benchmark(state: State<SharedSession>, vector_a: String, vector_b: String) -> Value {
    let Some(context_id) = lock(&state).context_id else {
        return err_result("create a context first");
    };
    let a = match parse_vector(&vector_a) {
        Ok(v) => v,
        Err(e) => return err_result(format!("vector A: {e}")),
    };
    let b = match parse_vector(&vector_b) {
        Ok(v) => v,
        Err(e) => return err_result(format!("vector B: {e}")),
    };
    if a.len() != b.len() {
        return err_result("vector A and B must be the same length");
    }

    let mut lines = vec!["[benchmark] encrypt x2, then time add / mul / dot_product\u{2026}".to_string()];

    let t = std::time::Instant::now();
    let (ct_a, ct_b) = match (backend::encrypt(context_id, &a), backend::encrypt(context_id, &b)) {
        (Ok(x), Ok(y)) => (x, y),
        (Err(e), _) | (_, Err(e)) => {
            lines.push(format!("[error] encrypt failed: {e}"));
            return json!({ "log_lines": lines });
        }
    };
    lines.push(format!("  encrypt x2: {:.2?}", t.elapsed()));
    let ct_a_id = ct_a["ciphertext_id"].as_u64().unwrap_or_default();
    let ct_b_id = ct_b["ciphertext_id"].as_u64().unwrap_or_default();

    let expected_add: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    let expected_mul: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    let expected_dot: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();

    for (op_name, expected_desc) in [("add", "add"), ("mul", "mul"), ("dot_product", "dot_product")] {
        let t = std::time::Instant::now();
        match backend::op(context_id, op_name, ct_a_id, Some(ct_b_id)).and_then(|r| {
            let id = r["ciphertext_id"].as_u64().unwrap_or_default();
            backend::decrypt(context_id, id)
        }) {
            Ok(decoded) => {
                let err = if op_name == "dot_product" {
                    (decoded.first().copied().unwrap_or(f64::NAN) - expected_dot).abs()
                } else {
                    let expected = if op_name == "add" { &expected_add } else { &expected_mul };
                    decoded.iter().zip(expected).fold(0.0_f64, |m, (got, exp)| m.max((got - exp).abs()))
                };
                lines.push(format!("  {expected_desc}: {:.2?}  max_abs_error={err:.3e}", t.elapsed()));
            }
            Err(e) => lines.push(format!("  {expected_desc}: failed: {e}")),
        }
    }

    lines.push("[benchmark] done.".to_string());
    json!({ "log_lines": lines })
}

fn ppml_result(section: &str, resp: Result<Value, String>) -> Value {
    match resp {
        Ok(r) => {
            let mut lines = vec![format!("[ppml] {section}")];
            if let Some(outputs) = r["outputs"].as_array() {
                lines.push(format!("  client encrypts features: {:.2?}", ms(&r["encrypt_ms"])));
                lines.push(format!("  server predicts (never sees plaintext features): {:.2?}", ms(&r["predict_ms"])));
                for (i, o) in outputs.iter().enumerate() {
                    lines.push(format!(
                        "  output[{i}]: plaintext={:.4}  encrypted={:.4}  abs_error={:.3e}  remaining depth={}",
                        o["plaintext"].as_f64().unwrap_or(f64::NAN),
                        o["encrypted"].as_f64().unwrap_or(f64::NAN),
                        o["abs_error"].as_f64().unwrap_or(f64::NAN),
                        o["remaining_depth"].as_u64().unwrap_or_default()
                    ));
                }
            } else {
                lines.push(format!("  client encrypts features: {:.2?}", ms(&r["encrypt_ms"])));
                lines.push(format!("  server predicts (never sees plaintext features): {:.2?}", ms(&r["predict_ms"])));
                lines.push(format!("  plaintext prediction:  {:.4}", r["plaintext_prediction"].as_f64().unwrap_or(f64::NAN)));
                lines.push(format!("  encrypted prediction:  {:.4}", r["encrypted_prediction"].as_f64().unwrap_or(f64::NAN)));
                if let Some(depth) = r.get("remaining_depth") {
                    lines.push(format!("  abs_error={:.3e}  remaining mult depth={}", r["abs_error"].as_f64().unwrap_or(f64::NAN), depth.as_u64().unwrap_or_default()));
                } else {
                    lines.push(format!(
                        "  abs_error={:.3e}  feature vector: {} bytes plaintext vs. {} bytes encrypted",
                        r["abs_error"].as_f64().unwrap_or(f64::NAN),
                        r["plaintext_bytes"].as_u64().unwrap_or_default(),
                        r["ciphertext_bytes"].as_u64().unwrap_or_default()
                    ));
                }
            }
            json!({ "log_lines": lines })
        }
        Err(e) => err_result(format!("encrypted prediction failed: {e}")),
    }
}

fn ms(v: &Value) -> std::time::Duration {
    std::time::Duration::from_secs_f64(v.as_f64().unwrap_or(0.0) / 1000.0)
}

#[tauri::command(async)]
pub fn run_ppml_linear() -> Value {
    ppml_result("encrypted linear regression: server predicts on client's encrypted features\u{2026}", backend::ppml_linear())
}

#[tauri::command(async)]
pub fn run_ppml_logistic() -> Value {
    ppml_result("encrypted logistic regression: sigmoid via degree-3 polynomial approximation\u{2026}", backend::ppml_logistic())
}

#[tauri::command(async)]
pub fn run_ppml_nn() -> Value {
    ppml_result("encrypted 2-layer neural net: dense -> sigmoid -> dense\u{2026}", backend::ppml_nn())
}

#[tauri::command(async)]
pub fn run_pipeline(ops: Vec<String>) -> Value {
    if ops.is_empty() {
        return err_result("pipeline is empty \u{2014} add ops from the palette first");
    }
    match backend::pipeline_run(&ops) {
        Ok(resp) => {
            let mut lines = vec![format!(
                "[pipeline] running: encrypt -> {} (mult_depth={})",
                ops.join(" -> "),
                resp["mult_depth"].as_u64().unwrap_or_default()
            )];
            if let Some(steps) = resp["steps"].as_array() {
                for s in steps {
                    lines.push(format!(
                        "  {:<10} level={} remaining_depth={} size={}B max_abs_err={:.3e} max_rel_err={:.3e}",
                        s["op"].as_str().unwrap_or("?"),
                        s["level"].as_u64().unwrap_or_default(),
                        s["remaining_depth"].as_u64().unwrap_or_default(),
                        s["ciphertext_size_bytes"].as_u64().unwrap_or_default(),
                        s["max_abs_error"].as_f64().unwrap_or(f64::NAN),
                        s["max_rel_error"].as_f64().unwrap_or(f64::NAN),
                    ));
                }
            }
            lines.push("[ok] pipeline finished".to_string());
            json!({ "log_lines": lines })
        }
        Err(e) => err_result(format!("pipeline failed: {e}")),
    }
}
