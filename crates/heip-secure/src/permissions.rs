//! Restrictive file permissions for anything containing secret material.
//! Unix only — Windows has no equivalent to `chmod 600` in the same
//! sense (NTFS ACLs are a different model entirely, and this codebase
//! runs its real crypto in WSL, not natively on Windows, so Unix
//! permissions are what's actually exercised here). On Windows this is a
//! documented no-op, not a silent gap papered over with a fake success.

#[cfg(unix)]
pub fn restrict_to_owner(path: &str) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = std::fs::metadata(path)?.permissions();
    perms.set_mode(0o600); // rw for owner only
    std::fs::set_permissions(path, perms)
}

#[cfg(not(unix))]
pub fn restrict_to_owner(_path: &str) -> std::io::Result<()> {
    Ok(()) // no-op on Windows; see module docs
}

#[cfg(unix)]
pub fn is_restricted_to_owner(path: &str) -> std::io::Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(path)?.permissions().mode();
    Ok(mode & 0o077 == 0)
}

#[cfg(not(unix))]
pub fn is_restricted_to_owner(_path: &str) -> std::io::Result<bool> {
    Ok(true) // not meaningful on Windows; see module docs
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn restrict_to_owner_actually_changes_the_mode_bits() {
        let path = std::env::temp_dir().join("heip_secure_test_perms.txt");
        let path_str = path.to_str().unwrap();
        std::fs::write(path_str, b"secret").unwrap();

        // Start from something permissive to prove this function is the
        // one narrowing it, not just checking an already-narrow default.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path_str, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!is_restricted_to_owner(path_str).unwrap());

        restrict_to_owner(path_str).unwrap();
        assert!(is_restricted_to_owner(path_str).unwrap(), "expected group/other bits cleared after restrict_to_owner");

        std::fs::remove_file(&path).ok();
    }
}
