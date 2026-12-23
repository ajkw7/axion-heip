//! Checks the audit log of a `heip-server` that isn't running, and makes the
//! anchor that shows when entries were removed from its end. Takes the same
//! settings as the server: `HEIP_AUDIT_LOG`, `HEIP_AUDIT_ANCHOR`, and
//! `HEIP_AUDIT_KEY` or `HEIP_AUDIT_KEY_ENTRY`. Run it as the server's user.

use heip_secure::audit_log::{init_anchor, verify_anchored_log, verify_log, AuditKey};
use heip_secure::keychain::configured_secret;
use heip_secure::mode::SecurityMode;
use zeroize::Zeroizing;

/// An empty setting counts as not set.
fn setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value).filter(|v| !v.is_empty())),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // The error itself would show the value, which may be a secret.
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode")),
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let init = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["init-anchor"] => true,
        ["verify"] => false,
        _ => return Err("usage: heip-audit verify | heip-audit init-anchor".to_string()),
    };
    let log = setting("HEIP_AUDIT_LOG")?.ok_or("set HEIP_AUDIT_LOG to the log's path")?;
    let anchor = setting("HEIP_AUDIT_ANCHOR")?;
    let key = configured_secret(setting("HEIP_AUDIT_KEY")?, setting("HEIP_AUDIT_KEY_ENTRY")?)
        .map_err(|e| format!("HEIP_AUDIT_KEY_ENTRY: {e}"))?
        .map(Zeroizing::new)
        .ok_or("set HEIP_AUDIT_KEY or HEIP_AUDIT_KEY_ENTRY")?;
    let key = AuditKey::from_hex(&key).map_err(|e| e.to_string())?;

    let failed = |e| format!("{log}: {e}");
    if init {
        let anchor = anchor.ok_or("set HEIP_AUDIT_ANCHOR to the path for the anchor")?;
        // In production mode the server insists on the permissions itself.
        match init_anchor(&log, &anchor, &key, SecurityMode::Demo).map_err(failed)? {
            0 => println!("{anchor} made for a log without entries. If {log} should have some, something is wrong."),
            n => println!("{anchor} made for the {n} entries {log} has now. Nothing shows whether it had more before."),
        }
    } else if let Some(anchor) = anchor {
        let entries = verify_anchored_log(&log, &anchor, &key).map_err(failed)?;
        println!(
            "{log}: {} entries, and the anchor counts {}",
            entries.log, entries.anchor
        );
        if entries.log > entries.anchor {
            println!("The last entry is not in the anchor yet, as after a crash. The server adds it when it starts.");
        }
    } else {
        let entries = verify_log(&log, &key).map_err(failed)?;
        println!("{log}: {entries} entries. Without HEIP_AUDIT_ANCHOR, nothing shows whether it had more before.");
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("[heip-audit] {e}");
        std::process::exit(1);
    }
}
