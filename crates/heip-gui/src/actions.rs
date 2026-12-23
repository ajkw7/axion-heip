//! The backend-touching actions behind every button in the Iced app's three
//! tabs (Workspace, PPML Demos, Pipeline Builder). Ported from the Tauri
//! `#[tauri::command]` handlers, which were themselves a port of the
//! original Slint callbacks — same log-line formatting, same business rules.
//! Each action goes through `backend.rs`'s HTTP calls to `heip-server`.
//!
//! Every action returns a JSON object even on a user-facing failure (bad
//! vector syntax, "encrypt both A and B first", etc.): errors are reported
//! as an `"[error] ..."` line in the same `log_lines` array a success uses.
//! Optional keys (`context_info`, `context_ready`, `can_compute`,
//! `ct_a_info`, `ct_b_info`) carry status updates for the UI.
//!
//! Fields read off a `heip-server` JSON response are deliberately not
//! individually validated: that response is a same-repo, versioned-together
//! internal contract, not arbitrary external input.
//!
//! All of these block on HTTP (`ureq`), so the UI runs them off the UI
//! thread (see `main.rs`).

use std::sync::{Mutex, MutexGuard, PoisonError};

use serde_json::{json, Value};

use crate::backend::{self, SessionState};

pub type Session = Mutex<SessionState>;

pub fn parse_vector(s: &str) -> Result<Vec<f64>, String> {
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

fn lock(state: &Session) -> MutexGuard<'_, SessionState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

pub fn create_context(state: &Session, preset: &str) -> Value {
    match backend::create_context(preset) {
        Ok(resp) => {
            let context_id = resp["context_id"].as_u64().unwrap_or_default();
            let info = format!(
                "scheme=Ckks  preset={preset}  ring_dim={}  mult_depth={}  security={}-bit  est. fresh ciphertext \u{2248} {} KB",
                resp["ring_dimension"].as_u64().unwrap_or_default(),
                resp["mult_depth"].as_u64().unwrap_or_default(),
                resp["security_bits"].as_u64().unwrap_or_default(),
                resp["estimated_ciphertext_bytes"].as_u64().unwrap_or_default() / 1024,
            );
            let mut s = lock(state);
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

fn encrypt_slot(state: &Session, vector: &str, slot: char) -> Value {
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
            result[if slot == 'A' {
                "ct_a_info"
            } else {
                "ct_b_info"
            }] = json!(info);
            result
        }
        Err(e) => err_result(format!("encrypt {slot} failed: {e}")),
    }
}

pub fn encrypt_a(state: &Session, vector: &str) -> Value {
    encrypt_slot(state, vector, 'A')
}

pub fn encrypt_b(state: &Session, vector: &str) -> Value {
    encrypt_slot(state, vector, 'B')
}

fn run_binary_op(state: &Session, op_name: &str, label: &str) -> Value {
    let (context_id, ct_a_id, ct_b_id, a, b) = {
        let s = lock(state);
        match (
            s.context_id,
            s.ct_a_id,
            s.ct_b_id,
            s.values_a.clone(),
            s.values_b.clone(),
        ) {
            (Some(c), Some(a), Some(b), Some(va), Some(vb)) => (c, a, b, va, vb),
            _ => return err_result("encrypt both A and B first"),
        }
    };
    if a.len() != b.len() {
        return err_result(format!(
            "vector A ({} values) and B ({} values) must be the same length",
            a.len(),
            b.len()
        ));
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
        let max_abs_error = decoded
            .iter()
            .zip(&expected)
            .fold(0.0_f64, |m, (got, exp)| m.max((got - exp).abs()));
        json!({ "log_lines": [format!(
            "[ok] {op_name}: {}  (plaintext: {}, max_abs_error={max_abs_error:.3e})  level={} size\u{2248}{} B",
            fmt_f64_vec(&decoded),
            fmt_f64_vec(&expected),
            op_resp["level"].as_u64().unwrap_or_default(),
            op_resp["size_bytes"].as_u64().unwrap_or_default()
        )] })
    }
}

pub fn op_add(state: &Session) -> Value {
    run_binary_op(state, "add", "add")
}

pub fn op_mul(state: &Session) -> Value {
    run_binary_op(state, "mul", "mul")
}

pub fn op_dot(state: &Session) -> Value {
    run_binary_op(state, "dot_product", "dot_product")
}

pub fn run_benchmark(state: &Session, vector_a: &str, vector_b: &str) -> Value {
    let Some(context_id) = lock(state).context_id else {
        return err_result("create a context first");
    };
    let a = match parse_vector(vector_a) {
        Ok(v) => v,
        Err(e) => return err_result(format!("vector A: {e}")),
    };
    let b = match parse_vector(vector_b) {
        Ok(v) => v,
        Err(e) => return err_result(format!("vector B: {e}")),
    };
    if a.len() != b.len() {
        return err_result("vector A and B must be the same length");
    }

    let mut lines =
        vec!["[benchmark] encrypt x2, then time add / mul / dot_product\u{2026}".to_string()];

    let t = std::time::Instant::now();
    let (ct_a, ct_b) = match (
        backend::encrypt(context_id, &a),
        backend::encrypt(context_id, &b),
    ) {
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

    for (op_name, expected_desc) in [
        ("add", "add"),
        ("mul", "mul"),
        ("dot_product", "dot_product"),
    ] {
        let t = std::time::Instant::now();
        match backend::op(context_id, op_name, ct_a_id, Some(ct_b_id)).and_then(|r| {
            let id = r["ciphertext_id"].as_u64().unwrap_or_default();
            backend::decrypt(context_id, id)
        }) {
            Ok(decoded) => {
                let err = if op_name == "dot_product" {
                    (decoded.first().copied().unwrap_or(f64::NAN) - expected_dot).abs()
                } else {
                    let expected = if op_name == "add" {
                        &expected_add
                    } else {
                        &expected_mul
                    };
                    decoded
                        .iter()
                        .zip(expected)
                        .fold(0.0_f64, |m, (got, exp)| m.max((got - exp).abs()))
                };
                lines.push(format!(
                    "  {expected_desc}: {:.2?}  max_abs_error={err:.3e}",
                    t.elapsed()
                ));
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
            let mut lines = vec![
                format!("[ppml] {section}"),
                "  demo: heip-server holds the secret key, encrypts the features and decrypts the result".to_string(),
            ];
            if let Some(outputs) = r["outputs"].as_array() {
                lines.push(format!(
                    "  encrypt features: {:.2?}",
                    ms(&r["encrypt_ms"])
                ));
                lines.push(format!(
                    "  predict on encrypted features: {:.2?}",
                    ms(&r["predict_ms"])
                ));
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
                lines.push(format!(
                    "  encrypt features: {:.2?}",
                    ms(&r["encrypt_ms"])
                ));
                lines.push(format!(
                    "  predict on encrypted features: {:.2?}",
                    ms(&r["predict_ms"])
                ));
                lines.push(format!(
                    "  plaintext prediction:  {:.4}",
                    r["plaintext_prediction"].as_f64().unwrap_or(f64::NAN)
                ));
                lines.push(format!(
                    "  encrypted prediction:  {:.4}",
                    r["encrypted_prediction"].as_f64().unwrap_or(f64::NAN)
                ));
                if let Some(depth) = r.get("remaining_depth") {
                    lines.push(format!(
                        "  abs_error={:.3e}  remaining mult depth={}",
                        r["abs_error"].as_f64().unwrap_or(f64::NAN),
                        depth.as_u64().unwrap_or_default()
                    ));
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

pub fn run_ppml_linear() -> Value {
    ppml_result(
        "encrypted linear regression: dot product of encrypted features and plaintext weights\u{2026}",
        backend::ppml_linear(),
    )
}

pub fn run_ppml_logistic() -> Value {
    ppml_result(
        "encrypted logistic regression: sigmoid via degree-3 polynomial approximation\u{2026}",
        backend::ppml_logistic(),
    )
}

pub fn run_ppml_nn() -> Value {
    ppml_result(
        "encrypted 2-layer neural net: dense -> sigmoid -> dense\u{2026}",
        backend::ppml_nn(),
    )
}

pub fn run_pipeline(ops: &[String]) -> Value {
    if ops.is_empty() {
        return err_result("pipeline is empty \u{2014} add ops from the palette above first");
    }
    match backend::pipeline_run(ops) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ppml_results_say_that_the_server_sees_the_plaintext() {
        for resp in [
            json!({ "outputs": [{ "plaintext": 1.0 }] }),
            json!({ "plaintext_prediction": 1.0 }),
        ] {
            let result = ppml_result("test", Ok(resp));
            let log = result["log_lines"].to_string();
            assert!(log.contains("heip-server holds the secret key"), "{log}");
            assert!(!log.contains("never sees"), "{log}");
        }
    }
}
