//! Explicit demo/production distinction — the app has to know which
//! promises it's making. Demo mode is what every other `heip-*` crate in
//! this workspace already runs in (fine for local experimentation, not
//! safe for real secrets); Production mode is what this crate's storage
//! actually enforces.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityMode {
    /// No encrypted-at-rest requirement, no permission enforcement, no
    /// audit log required. What every other heip-* crate does by default.
    Demo,
    /// Project storage must be encrypted at rest, secret files must have
    /// owner-only permissions (enforced, not just requested), and every
    /// key-touching operation must go through the audit log.
    Production,
}

impl SecurityMode {
    pub fn requires_encryption_at_rest(self) -> bool {
        self == SecurityMode::Production
    }
    pub fn requires_audit_log(self) -> bool {
        self == SecurityMode::Production
    }
    pub fn requires_restrictive_permissions(self) -> bool {
        self == SecurityMode::Production
    }

    pub fn warning(self) -> Option<&'static str> {
        match self {
            SecurityMode::Demo => Some("Demo mode: project files are NOT encrypted at rest and permissions are not enforced. Do not store real secrets."),
            SecurityMode::Production => None,
        }
    }
}
