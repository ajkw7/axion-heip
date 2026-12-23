//! Thin HTTP client for `heip-server`'s REST API (`crates/heip-server`) —
//! all HE computation happens there, not in this process. `heip-gui` has
//! zero dependency on `heip-core`/`heip-ffi`/OpenFHE, which is what lets
//! it build and run natively on Windows (Iced) instead of needing WSL
//! the way `heip-server` still does.
//!
//! WSL2 forwards `localhost` to services bound inside the WSL VM by
//! default on this machine's Windows version, so `heip-server` (bound to
//! `127.0.0.1:8787` in WSL) is reachable at `http://localhost:8787` from
//! this native Windows process without needing to look up WSL's
//! per-boot-assigned IP the way the VcXsrv workaround did for X11.
//! `HEIP_SERVER_URL` overrides this if that forwarding isn't active,
//! and `HEIP_SERVER_TOKEN` is sent as a bearer token when it is set. The
//! token can also come from the OS keychain entry `HEIP_SERVER_TOKEN_KEY` names.

use serde_json::{json, Value};

pub fn server_url() -> String {
    std::env::var("HEIP_SERVER_URL").unwrap_or_else(|_| "http://localhost:8787".to_string())
}

fn server_token() -> Result<Option<String>, String> {
    let setting = |name| std::env::var(name).ok();
    heip_secure::keychain::configured_secret(
        setting("HEIP_SERVER_TOKEN"),
        setting("HEIP_SERVER_TOKEN_KEY"),
    )
    .map_err(|e| format!("can't get the server token (see HEIP_SERVER_TOKEN_KEY): {e}"))
}

fn post(path: &str, body: Value) -> Result<Value, String> {
    let url = format!("{}{}", server_url(), path);
    let mut request = ureq::post(&url);
    if let Some(token) = server_token()? {
        request = request.set("Authorization", &format!("Bearer {token}"));
    }
    let resp = request
        .send_json(body)
        .map_err(|e| describe_error(&url, e))?;
    resp.into_json()
        .map_err(|e| format!("invalid response from {url}: {e}"))
}

fn describe_error(url: &str, e: ureq::Error) -> String {
    match e {
        ureq::Error::Status(_code, resp) => {
            let body = resp.into_string().unwrap_or_default();
            let message = serde_json::from_str::<Value>(&body)
                .ok()
                .and_then(|v| v["error"].as_str().map(str::to_string))
                .unwrap_or(body);
            message
        }
        ureq::Error::Transport(t) => {
            format!("can't reach heip-server at {url} ({t}) — is it running? (see HEIP_SERVER_URL)")
        }
    }
}

/// Client-side session state: which context/ciphertexts the user has
/// created so far, referenced by the integer IDs heip-server hands back
/// (it owns the actual `Context`/`Ciphertext` objects). Mirrors the
/// in-process `AppState` the old Slint version of this app used to hold
/// directly — same shape, except this side only ever holds IDs, not the
/// OpenFHE objects themselves.
#[derive(Default)]
pub struct SessionState {
    pub context_id: Option<u64>,
    pub ct_a_id: Option<u64>,
    pub ct_b_id: Option<u64>,
    pub values_a: Option<Vec<f64>>,
    pub values_b: Option<Vec<f64>>,
}

pub(crate) fn preset_slug(preset: &str) -> &'static str {
    match preset {
        "FastDemo" => "fast-demo",
        "DeepCircuit" => "deep-circuit",
        "HighSecurity" => "high-security",
        _ => "balanced",
    }
}

pub fn create_context(preset: &str) -> Result<Value, String> {
    post(
        "/contexts",
        json!({ "scheme": "ckks", "preset": preset_slug(preset) }),
    )
}

pub fn encrypt(context_id: u64, values: &[f64]) -> Result<Value, String> {
    post(
        &format!("/contexts/{context_id}/encrypt"),
        json!({ "values": values }),
    )
}

pub fn decrypt(context_id: u64, ciphertext_id: u64) -> Result<Vec<f64>, String> {
    let resp = post(
        &format!("/contexts/{context_id}/decrypt"),
        json!({ "ciphertext_id": ciphertext_id }),
    )?;
    serde_json::from_value(resp["values"].clone())
        .map_err(|e| format!("malformed decrypt response: {e}"))
}

pub fn op(context_id: u64, op: &str, a: u64, b: Option<u64>) -> Result<Value, String> {
    let mut body = json!({ "op": op, "a": a });
    if let Some(b) = b {
        body["b"] = json!(b);
    }
    post(&format!("/contexts/{context_id}/op"), body)
}

pub fn ppml_linear() -> Result<Value, String> {
    post("/ppml/linear", json!({}))
}

pub fn ppml_logistic() -> Result<Value, String> {
    post("/ppml/logistic", json!({}))
}

pub fn ppml_nn() -> Result<Value, String> {
    post("/ppml/nn", json!({}))
}

pub fn pipeline_run(ops: &[String]) -> Result<Value, String> {
    post("/pipeline/run", json!({ "ops": ops }))
}
