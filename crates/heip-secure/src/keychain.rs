//! OS keychain integration: a real attempt via the `keyring` crate,
//! configured for the Linux kernel keyring backend (`keyutils` syscalls
//! — no D-Bus/Secret-Service daemon required, unlike the GNOME-keyring-
//! based default, which isn't available in a headless WSL session).
//! Explicitly "optional" per the request this implements: if no backend
//! is available at runtime (a real possibility this crate can't
//! guarantee away — keychain availability is inherently platform- and
//! environment-dependent), every function here returns a clear
//! `KeychainError::Unavailable` rather than panicking or silently
//! pretending to have stored something it didn't.
//!
//! **Hardware-backed key storage (TPM/HSM) is NOT implemented.** No such
//! hardware is exposed to this environment (WSL2 has no TPM passthrough
//! by default), and faking that integration would be worse than omitting
//! it — this is stated as a real, honest gap, not silently skipped.

const SERVICE: &str = "heip";

#[derive(Debug, thiserror::Error)]
pub enum KeychainError {
    #[error("OS keychain unavailable in this environment: {0}")]
    Unavailable(String),
    #[error("no entry found for '{0}'")]
    NotFound(String),
}

pub fn store_secret(key_name: &str, secret: &str) -> Result<(), KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name).map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry.set_password(secret).map_err(|e| KeychainError::Unavailable(e.to_string()))
}

pub fn load_secret(key_name: &str) -> Result<String, KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name).map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry.get_password().map_err(|e| match e {
        keyring::Error::NoEntry => KeychainError::NotFound(key_name.to_string()),
        other => KeychainError::Unavailable(other.to_string()),
    })
}

pub fn delete_secret(key_name: &str) -> Result<(), KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name).map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry.delete_credential().map_err(|e| KeychainError::Unavailable(e.to_string()))
}

/// Checks whether the OS keychain is actually usable right now, by doing
/// a real store-then-delete round trip against a throwaway entry — the
/// only reliable way to know (backend *availability* isn't something
/// `keyring::Entry::new` alone can tell you; it can fail at the first
/// real operation instead).
pub fn probe_availability() -> Result<(), KeychainError> {
    let probe_key = "heip-secure-availability-probe";
    store_secret(probe_key, "probe")?;
    let result = load_secret(probe_key);
    let _ = delete_secret(probe_key);
    result.map(|_| ())
}
