//! Applies `heip-secure` to this server: the security mode it runs in and
//! the audit log of everything that touches a secret key.

use heip_secure::audit_log::{AuditError, AuditKey, AuditLog};
use heip_secure::mode::SecurityMode;

pub fn parse_mode(mode: Option<&str>) -> Result<SecurityMode, String> {
    match mode.unwrap_or_default() {
        "" | "demo" => Ok(SecurityMode::Demo),
        "production" => Ok(SecurityMode::Production),
        other => Err(format!(
            "HEIP_SECURITY_MODE must be 'demo' or 'production', got '{other}'"
        )),
    }
}

/// Opens the audit log at `path` with `key` (hexadecimal), after checking what
/// `mode` demands. A log without a key is refused in every mode: it would look
/// like evidence without being any. The server keeps no projects or keys on
/// disk, so the mode's demand for encrypted storage has nothing to apply to.
/// `anchor` is optional in every mode, but must exist if it is given.
pub fn open_audit_log(
    mode: SecurityMode,
    path: Option<&str>,
    anchor: Option<&str>,
    key: Option<&str>,
    has_token: bool,
) -> Result<Option<AuditLog>, String> {
    if mode == SecurityMode::Production && !has_token {
        return Err("production mode needs a token, also on loopback: set HEIP_SERVER_TOKEN or HEIP_SERVER_TOKEN_KEY".to_string());
    }
    let anchor = anchor.filter(|a| !a.is_empty());
    let Some(path) = path.filter(|p| !p.is_empty()) else {
        if mode.requires_audit_log() {
            return Err(
                "production mode needs an audit log: set HEIP_AUDIT_LOG to a file path".to_string(),
            );
        }
        if anchor.is_some() {
            return Err("HEIP_AUDIT_ANCHOR is set, but there is no log for it: set HEIP_AUDIT_LOG to a file path".to_string());
        }
        return Ok(None);
    };
    let key = key.ok_or("the audit log needs a key: set HEIP_AUDIT_KEY or HEIP_AUDIT_KEY_ENTRY")?;
    let key = AuditKey::from_hex(key).map_err(|e| e.to_string())?;

    let unusable = |e| {
        let anchor = anchor
            .map(|a| format!(" with the anchor {a}"))
            .unwrap_or_default();
        let hint = if matches!(e, AuditError::AnchorMissing) {
            " ('heip-audit init-anchor' makes one)"
        } else {
            ""
        };
        format!("can't use the audit log {path}{anchor}: {e}{hint}")
    };
    let mut log = match anchor {
        Some(anchor) => AuditLog::open_anchored(path, anchor, key, mode),
        None => AuditLog::open(path, key, mode),
    }
    .map_err(unusable)?;
    log.record("server_start", "").map_err(unusable)?;
    Ok(Some(log))
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Option<&str> =
        Some("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    #[test]
    fn mode_names_are_checked() {
        assert_eq!(parse_mode(None), Ok(SecurityMode::Demo));
        assert_eq!(parse_mode(Some("production")), Ok(SecurityMode::Production));
        assert!(parse_mode(Some("prod")).is_err());
    }

    #[test]
    fn production_mode_needs_a_token_and_a_private_keyed_audit_log() {
        let path = std::env::temp_dir().join(format!(
            "heip_server_test_production_{}.log",
            std::process::id()
        ));
        let path = path.to_str().unwrap();
        std::fs::remove_file(path).ok();
        let (demo, production) = (SecurityMode::Demo, SecurityMode::Production);

        assert!(open_audit_log(demo, None, None, None, false)
            .unwrap()
            .is_none());
        assert!(open_audit_log(production, Some(path), None, KEY, false).is_err());
        assert!(open_audit_log(production, None, None, KEY, true).is_err());
        for mode in [demo, production] {
            assert!(open_audit_log(mode, Some(path), None, None, true)
                .err()
                .unwrap()
                .contains("HEIP_AUDIT_KEY"));
            let error = open_audit_log(mode, Some(path), None, Some("too short"), true)
                .err()
                .unwrap();
            assert!(!error.contains("too short"), "{error}");
        }
        assert!(!std::path::Path::new(path).exists());

        assert!(open_audit_log(production, Some(path), None, KEY, true)
            .unwrap()
            .is_some());
        assert!(heip_secure::permissions::is_restricted_to_owner(path).unwrap());

        // A log that was edited since is refused.
        let edited = std::fs::read_to_string(path)
            .unwrap()
            .replace("server_start", "server_stop");
        std::fs::write(path, edited).unwrap();
        assert!(open_audit_log(production, Some(path), None, KEY, true).is_err());
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn an_anchor_must_be_made_first_and_then_guards_the_log() {
        let file = |name: &str| {
            std::env::temp_dir()
                .join(format!("heip_server_test_{name}_{}", std::process::id()))
                .to_str()
                .unwrap()
                .to_string()
        };
        let (path, anchor) = (file("anchored_log"), file("anchor"));
        let remove = || [&path, &anchor].map(|f| std::fs::remove_file(f).ok());
        remove();
        let open = || {
            open_audit_log(
                SecurityMode::Production,
                Some(&path),
                Some(&anchor),
                KEY,
                true,
            )
            .map(|log| log.is_some())
        };

        let error = open_audit_log(SecurityMode::Demo, None, Some(&anchor), KEY, true)
            .err()
            .unwrap();
        assert!(error.contains("HEIP_AUDIT_LOG"), "{error}");
        let error = open().unwrap_err();
        assert!(
            error.contains("init-anchor") && error.contains(&anchor),
            "{error}"
        );
        assert!(!std::path::Path::new(&path).exists() && !std::path::Path::new(&anchor).exists());

        let key = AuditKey::from_hex(KEY.unwrap()).unwrap();
        heip_secure::audit_log::init_anchor(&path, &anchor, &key, SecurityMode::Production)
            .unwrap();
        assert_eq!(open(), Ok(true));
        let old = std::fs::read(&path).unwrap();
        assert_eq!(open(), Ok(true));
        std::fs::write(&path, old).unwrap();
        assert!(open().unwrap_err().contains("cut short"));
        remove();
    }
}
