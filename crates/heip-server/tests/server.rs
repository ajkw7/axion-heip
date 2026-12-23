//! Starts the real `heip-server` program, uses it over HTTP and kills it.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use heip_secure::audit_log::{init_anchor, AuditKey};
use heip_secure::mode::SecurityMode;
use serde_json::{json, Value};

struct Server {
    process: Child,
    errors: Option<ChildStderr>,
    address: SocketAddr,
}

impl Server {
    /// The error is what the server printed when it refused to start.
    fn start(settings: &[(&str, &str)]) -> Result<Self, String> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_heip-server"));
        for (name, _) in std::env::vars_os() {
            if name.to_string_lossy().starts_with("HEIP_") {
                command.env_remove(name);
            }
        }
        let mut process = command
            .arg("0")
            .envs(settings.iter().copied())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut errors = process.stderr.take().unwrap();
        let mut line = String::new();
        BufReader::new(process.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let Some(address) = line.trim().rsplit(' ').next().and_then(|a| a.parse().ok()) else {
            process.wait().unwrap();
            let mut message = String::new();
            errors.read_to_string(&mut message).unwrap();
            return Err(message);
        };
        Ok(Self {
            process,
            errors: Some(errors),
            address,
        })
    }

    /// Kills the server at once, without giving it a chance to clean up, and
    /// returns what it had printed. Its worker processes write to the same
    /// pipe, so this also shows that none of them is left.
    fn kill(mut self) -> String {
        self.process.kill().unwrap();
        self.process.wait().unwrap();
        let mut errors = self.errors.take().unwrap();
        let (closed, wait) = mpsc::channel();
        std::thread::spawn(move || {
            let mut text = String::new();
            errors.read_to_string(&mut text).unwrap();
            closed.send(text)
        });
        wait.recv_timeout(Duration::from_secs(20))
            .expect("a worker process outlived the server")
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// None if the server went away before it answered.
fn request(to: SocketAddr, method: &str, path: &str, body: &Value) -> Option<(u16, Value)> {
    let body = body.to_string();
    let mut stream = TcpStream::connect(to).ok()?;
    let head = format!(
        "{method} {path} HTTP/1.1\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all((head + &body).as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    let (head, body) = response.split_once("\r\n\r\n")?;
    let status = head.split(' ').nth(1)?.parse().ok()?;
    Some((status, serde_json::from_str(body).ok()?))
}

fn post(to: SocketAddr, path: &str, body: Value) -> Value {
    let (status, reply) = request(to, "POST", path, &body).unwrap();
    assert_eq!(status, 200, "{path}: {reply}");
    reply
}

/// Runs the `heip-audit` program, which belongs to another package, so that
/// Cargo doesn't tell this test where it is.
fn heip_audit_verify(settings: &[(&str, &str)]) -> (bool, String) {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .args(["run", "--quiet", "--locked", "--package", "heip-secure"])
        .args(["--bin", "heip-audit", "--", "verify"])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .env_remove("HEIP_AUDIT_KEY_ENTRY")
        .envs(settings.iter().copied())
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    )
}

#[test]
fn the_audit_log_survives_killing_the_server() {
    let folder: PathBuf =
        std::env::temp_dir().join(format!("heip_server_kill_test_{}", std::process::id()));
    std::fs::remove_dir_all(&folder).ok();
    std::fs::create_dir(&folder).unwrap();
    let file = |name: &str| folder.join(name).to_str().unwrap().to_string();
    let (log, anchor, key) = (file("log"), file("anchor"), AuditKey::generate_hex());
    let settings = [
        ("HEIP_AUDIT_LOG", log.as_str()),
        ("HEIP_AUDIT_ANCHOR", anchor.as_str()),
        ("HEIP_AUDIT_KEY", key.as_str()),
    ];
    assert!(
        Server::start(&settings).is_err_and(|e| e.contains("init-anchor")),
        "started without its anchor"
    );
    let audit_key = AuditKey::from_hex(&key).unwrap();
    init_anchor(&log, &anchor, &audit_key, SecurityMode::Demo).unwrap();

    let mut decrypted = 0;
    for round in 1..=3 {
        let server = Server::start(&settings).unwrap();
        let to = server.address;
        let context = post(to, "/contexts", json!({ "preset": "fast-demo" }));
        let context = format!("/contexts/{}", context["context_id"]);
        let values = json!({ "values": [1.5, 2.5] });
        let ct = post(to, &format!("{context}/encrypt"), values.clone());
        let decrypt = json!({ "ciphertext_id": ct["ciphertext_id"] });
        assert_eq!(
            post(to, &format!("{context}/decrypt"), decrypt.clone())["values"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        // Kills it in the middle of handling more of them.
        let results = AtomicUsize::new(1);
        let errors = std::thread::scope(|scope| {
            for _ in 0..3 {
                scope.spawn(|| {
                    let path = format!("{context}/decrypt");
                    while let Some((200, _)) = request(to, "POST", &path, &decrypt) {
                        results.fetch_add(1, Ordering::SeqCst);
                    }
                });
            }
            while results.load(Ordering::SeqCst) < 5 * round {
                std::thread::sleep(Duration::from_millis(1));
            }
            server.kill()
        });
        assert!(!errors.contains(key.as_str()));

        decrypted += results.into_inner();
        let logged = std::fs::read_to_string(&log)
            .unwrap()
            .matches("\"decrypt\"")
            .count();
        // One result may have been on its way to each client.
        assert!(
            (decrypted..=decrypted + 3).contains(&logged),
            "{decrypted} results, {logged} entries"
        );
        decrypted = logged;
        let (ok, text) = heip_audit_verify(&settings);
        assert!(ok && text.contains("the anchor counts"), "{text}");
    }

    // And it is still noticed when entries are missing.
    let text = std::fs::read_to_string(&log).unwrap();
    let shorter: String = text.split_inclusive('\n').take(3).collect();
    std::fs::write(&log, shorter).unwrap();
    let (ok, text) = heip_audit_verify(&settings);
    assert!(!ok && text.contains("cut short"), "{text}");
    assert!(Server::start(&settings).is_err_and(|e| e.contains("cut short")));
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_calculation_is_stopped_at_the_time_limit() {
    let server = Server::start(&[("HEIP_SERVER_TIMEOUT", "2")]).unwrap();
    let to = server.address;
    let context = post(to, "/contexts", json!({ "preset": "fast-demo" }));
    let context = format!("/contexts/{}", context["context_id"]);

    // About the slowest request the limits allow. It has to take longer than
    // the 2 seconds, also with a stand-in for OpenFHE.
    let large = json!({ "vector_len": 8, "iterations": 100, "preset": "high-security" });
    let begin = Instant::now();
    std::thread::scope(|scope| {
        let slow = scope.spawn(|| request(to, "POST", "/bench", &large).unwrap());
        std::thread::sleep(Duration::from_millis(300));
        // Meanwhile the server still answers.
        let (status, _) = request(to, "GET", "/health", &json!({})).unwrap();
        assert_eq!(status, 200);
        assert!(!slow.is_finished(), "too fast for this test");
        let (status, reply) = slow.join().unwrap();
        assert_eq!(status, 504, "{reply}");
        assert!(reply["error"].as_str().unwrap().contains("stopped"));
    });
    assert!(begin.elapsed() < Duration::from_secs(20));

    // Other contexts are untouched.
    let ct = post(to, &format!("{context}/encrypt"), json!({ "values": [4] }));
    let id = json!({ "ciphertext_id": ct["ciphertext_id"] });
    post(to, &format!("{context}/decrypt"), id);
    assert!(server.kill().contains("stopped a worker process"));
}
