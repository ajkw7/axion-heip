//! Runs the `heip-audit` program the way an operator would.

use std::process::Command;

use heip_secure::audit_log::{AuditKey, AuditLog};
use heip_secure::mode::SecurityMode;

#[test]
fn an_operator_can_make_an_anchor_and_check_the_log() {
    let file = |name: &str| {
        let path =
            std::env::temp_dir().join(format!("heip_audit_test_{}_{name}", std::process::id()));
        std::fs::remove_file(&path).ok();
        path.to_str().unwrap().to_string()
    };
    let (log, anchor) = (file("log"), file("anchor"));
    let key = AuditKey::generate_hex();
    // Success, and what the program printed.
    let run = |command: &str, anchor: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_heip-audit"))
            .arg(command)
            .env("HEIP_AUDIT_LOG", &log)
            .env("HEIP_AUDIT_ANCHOR", anchor)
            .env("HEIP_AUDIT_KEY", key.as_str())
            .env_remove("HEIP_AUDIT_KEY_ENTRY")
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        let text = String::from_utf8(text).unwrap();
        assert!(!text.contains(key.as_str()));
        (output.status.success(), text)
    };

    let mut writer =
        AuditLog::open(&log, AuditKey::from_hex(&key).unwrap(), SecurityMode::Demo).unwrap();
    writer.record("key_gen", "context 1").unwrap();
    let old = std::fs::read(&log).unwrap();
    writer.record("decrypt", "ciphertext 5").unwrap();

    assert!(run("verify", "").0);
    assert!(!run("verify", &anchor).0, "accepted a missing anchor");
    assert!(run("init-anchor", &anchor).0);
    assert!(!run("init-anchor", &anchor).0, "replaced an anchor");
    let (ok, text) = run("verify", &anchor);
    assert!(
        ok && text.contains("2 entries, and the anchor counts 2"),
        "{text}"
    );

    std::fs::write(&log, old).unwrap();
    let (ok, text) = run("verify", &anchor);
    assert!(!ok && text.contains("cut short"), "{text}");
    assert!(run("verify", "").0, "without the anchor nothing shows it");
    assert!(!run("repair", &anchor).0);

    std::fs::remove_file(&log).unwrap();
    std::fs::remove_file(&anchor).unwrap();
}
