//! Plugin manifest: API versioning, capability declarations, and
//! dependency validation. A plugin declares what it needs; the host
//! checks that declaration *before* ever running the plugin's code,
//! rather than discovering incompatibility at runtime.

use serde::{Deserialize, Serialize};

/// The API version this host implements. Plugins declare which major
/// version they target; a mismatch is rejected before the plugin ever
/// runs (real dependency validation, not a runtime surprise).
pub const HOST_API_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginManifest {
    pub name: String,
    pub version: String,
    pub api_version: u32,
    /// What the plugin says it needs — e.g. "read_datasets",
    /// "network_access", "filesystem_write". The host checks the plugin
    /// only declares capabilities it's actually willing to grant (see
    /// `validate_capabilities`) — this is a declaration the host
    /// enforces, not just documentation.
    pub capabilities: Vec<String>,
    /// Path to the plugin's executable, relative to the manifest file.
    pub entry_point: String,
    /// Ed25519 signature (hex-encoded) over `sha256(canonical manifest
    /// bytes || entry_point binary bytes)` — see `crate::signature`.
    /// `None` means unsigned, which `crate::host::invoke` refuses to run.
    pub signature_hex: Option<String>,
    pub public_key_hex: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("plugin '{name}' targets API version {plugin_api}, host implements {host_api}")]
    ApiVersionMismatch {
        name: String,
        plugin_api: u32,
        host_api: u32,
    },
    #[error("plugin '{name}' declares capability '{capability}', which the host does not grant")]
    UngrantedCapability { name: String, capability: String },
    #[error("failed to parse manifest: {0}")]
    Parse(#[from] serde_json::Error),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub fn load_manifest(path: &str) -> Result<PluginManifest, ManifestError> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// Checks API version compatibility (exact major-version match — this
/// host only implements one) and that every capability the plugin
/// declares is in `granted_capabilities`. Real validation: called before
/// the plugin process ever starts, not something the plugin could bypass.
pub fn validate(
    manifest: &PluginManifest,
    granted_capabilities: &[&str],
) -> Result<(), ManifestError> {
    if manifest.api_version != HOST_API_VERSION {
        return Err(ManifestError::ApiVersionMismatch {
            name: manifest.name.clone(),
            plugin_api: manifest.api_version,
            host_api: HOST_API_VERSION,
        });
    }
    for cap in &manifest.capabilities {
        if !granted_capabilities.contains(&cap.as_str()) {
            return Err(ManifestError::UngrantedCapability {
                name: manifest.name.clone(),
                capability: cap.clone(),
            });
        }
    }
    Ok(())
}
