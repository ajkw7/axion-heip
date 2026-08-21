//! Real Ed25519 signature infrastructure (via `ed25519-dalek`, an
//! audited implementation — not hand-rolled) over a plugin's manifest
//! plus its actual binary bytes, so a signature covers *what the plugin
//! is* (its declared capabilities/version) and *what it does*
//! (the executable), not just one or the other.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::manifest::PluginManifest;

#[derive(Debug, thiserror::Error)]
pub enum SignatureError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("malformed hex: {0}")]
    Hex(String),
    #[error("missing signature or public key")]
    Missing,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hex_decode(s: &str) -> Result<Vec<u8>, SignatureError> {
    if !s.len().is_multiple_of(2) {
        return Err(SignatureError::Hex("odd-length hex string".to_string()));
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| SignatureError::Hex(e.to_string()))).collect()
}

/// The digest a signature actually covers: the manifest with its own
/// signature fields blanked out (so signing doesn't depend on itself)
/// concatenated with the real bytes of the plugin binary at
/// `binary_path`.
fn digest(manifest: &PluginManifest, binary_path: &str) -> Result<[u8; 32], SignatureError> {
    let mut unsigned = manifest.clone();
    unsigned.signature_hex = None;
    unsigned.public_key_hex = None;
    let manifest_bytes = serde_json::to_vec(&unsigned).expect("manifest is always serializable");
    let binary_bytes = std::fs::read(binary_path)?;

    let mut hasher = Sha256::new();
    hasher.update(&manifest_bytes);
    hasher.update(&binary_bytes);
    Ok(hasher.finalize().into())
}

pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        Self { signing_key: SigningKey::generate(&mut rand::rngs::OsRng) }
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(self.signing_key.verifying_key().as_bytes())
    }

    /// Signs `manifest`'s content plus the real bytes at `binary_path`,
    /// writing the resulting signature/public-key hex into the manifest.
    pub fn sign(&self, manifest: &mut PluginManifest, binary_path: &str) -> Result<(), SignatureError> {
        let msg = digest(manifest, binary_path)?;
        let signature: Signature = self.signing_key.sign(&msg);
        manifest.signature_hex = Some(hex_encode(&signature.to_bytes()));
        manifest.public_key_hex = Some(self.public_key_hex());
        Ok(())
    }
}

/// Verifies `manifest`'s signature against the real bytes at
/// `binary_path` — recomputes the digest independently rather than
/// trusting anything the manifest claims about itself.
pub fn verify(manifest: &PluginManifest, binary_path: &str) -> Result<(), SignatureError> {
    let sig_hex = manifest.signature_hex.as_ref().ok_or(SignatureError::Missing)?;
    let key_hex = manifest.public_key_hex.as_ref().ok_or(SignatureError::Missing)?;

    let sig_bytes = hex_decode(sig_hex)?;
    let key_bytes = hex_decode(key_hex)?;
    let sig_array: [u8; 64] = sig_bytes.try_into().map_err(|_| SignatureError::Hex("signature must be 64 bytes".to_string()))?;
    let key_array: [u8; 32] = key_bytes.try_into().map_err(|_| SignatureError::Hex("public key must be 32 bytes".to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(&key_array).map_err(|_| SignatureError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_array);
    let msg = digest(manifest, binary_path)?;

    verifying_key.verify(&msg, &signature).map_err(|_| SignatureError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest() -> PluginManifest {
        PluginManifest { name: "test".to_string(), version: "1.0.0".to_string(), api_version: 1, capabilities: vec![], entry_point: "plugin".to_string(), signature_hex: None, public_key_hex: None }
    }

    // Rust's test harness runs tests in parallel *threads within one
    // process* by default — process::id() alone is identical across all
    // of them, so every test writing to a pid-named file collided on the
    // same path (a real bug this exposed: three tests would randomly
    // clobber each other's fixture file, causing exactly the flaky
    // single-test failure this fix addresses). Each call site now passes
    // its own distinguishing name.
    fn write_fake_binary(unique_name: &str) -> String {
        let path = std::env::temp_dir().join(format!("heip_plugin_test_binary_{}_{}", std::process::id(), unique_name));
        std::fs::write(&path, b"fake plugin binary bytes").unwrap();
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn sign_then_verify_succeeds() {
        let binary_path = write_fake_binary("sign_then_verify_succeeds");
        let key = KeyPair::generate();
        let mut manifest = test_manifest();
        key.sign(&mut manifest, &binary_path).unwrap();
        assert!(verify(&manifest, &binary_path).is_ok());
        std::fs::remove_file(&binary_path).ok();
    }

    #[test]
    fn tampered_binary_fails_verification() {
        let binary_path = write_fake_binary("tampered_binary_fails_verification");
        let key = KeyPair::generate();
        let mut manifest = test_manifest();
        key.sign(&mut manifest, &binary_path).unwrap();

        std::fs::write(&binary_path, b"a different, tampered binary").unwrap();
        assert!(verify(&manifest, &binary_path).is_err(), "signature must not verify against a changed binary");
        std::fs::remove_file(&binary_path).ok();
    }

    #[test]
    fn tampered_manifest_field_fails_verification() {
        let binary_path = write_fake_binary("tampered_manifest_field_fails_verification");
        let key = KeyPair::generate();
        let mut manifest = test_manifest();
        key.sign(&mut manifest, &binary_path).unwrap();

        manifest.capabilities.push("network_access".to_string()); // escalate after signing
        assert!(verify(&manifest, &binary_path).is_err(), "signature must not verify after the manifest is altered");
        std::fs::remove_file(&binary_path).ok();
    }

    #[test]
    fn wrong_key_fails_verification() {
        let binary_path = write_fake_binary("wrong_key_fails_verification");
        let key_a = KeyPair::generate();
        let key_b = KeyPair::generate();
        let mut manifest = test_manifest();
        key_a.sign(&mut manifest, &binary_path).unwrap();
        manifest.public_key_hex = Some(key_b.public_key_hex()); // swap in a different key
        assert!(verify(&manifest, &binary_path).is_err());
        std::fs::remove_file(&binary_path).ok();
    }
}
