//! Real Ed25519 signature infrastructure (via `ed25519-dalek`, an
//! audited implementation — not hand-rolled) over a plugin's manifest
//! plus its actual binary bytes, so a signature covers *what the plugin
//! is* (its declared capabilities/version) and *what it does*
//! (the executable), not just one or the other.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::RngCore;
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
    #[error("signed with a key that is not trusted")]
    UntrustedKey,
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
    // Also keeps the slicing below on character boundaries.
    if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(SignatureError::Hex("not a hexadecimal digit".to_string()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| SignatureError::Hex(e.to_string()))
        })
        .collect()
}

/// The digest a signature actually covers: the manifest with its own
/// signature fields blanked out (so signing doesn't depend on itself)
/// concatenated with the real bytes of the plugin binary.
fn digest(manifest: &PluginManifest, binary_bytes: &[u8]) -> [u8; 32] {
    let mut unsigned = manifest.clone();
    unsigned.signature_hex = None;
    unsigned.public_key_hex = None;
    let manifest_bytes = serde_json::to_vec(&unsigned).expect("manifest is always serializable");

    let mut hasher = Sha256::new();
    hasher.update(&manifest_bytes);
    hasher.update(binary_bytes);
    hasher.finalize().into()
}

pub struct KeyPair {
    signing_key: SigningKey,
}

impl KeyPair {
    pub fn generate() -> Self {
        let mut seed = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        Self {
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn public_key_hex(&self) -> String {
        hex_encode(self.signing_key.verifying_key().as_bytes())
    }

    /// Signs `manifest`'s content plus the real bytes at `binary_path`,
    /// writing the resulting signature/public-key hex into the manifest.
    pub fn sign(
        &self,
        manifest: &mut PluginManifest,
        binary_path: &str,
    ) -> Result<(), SignatureError> {
        let msg = digest(manifest, &std::fs::read(binary_path)?);
        let signature: Signature = self.signing_key.sign(&msg);
        manifest.signature_hex = Some(hex_encode(&signature.to_bytes()));
        manifest.public_key_hex = Some(self.public_key_hex());
        Ok(())
    }
}

/// Verifies `manifest`'s signature against the real bytes at
/// `binary_path` — recomputes the digest independently rather than
/// trusting anything the manifest claims about itself. This says nothing
/// about *who* signed: the key comes from the manifest too. To run a plugin,
/// `host::invoke` uses [`verify_trusted`].
pub fn verify(manifest: &PluginManifest, binary_path: &str) -> Result<(), SignatureError> {
    verify_bytes(manifest, &std::fs::read(binary_path)?)
}

/// Verifies `manifest`'s signature over `binary_bytes`, and that it was made
/// with one of `trusted_keys` (hex-encoded Ed25519 public keys). An empty list
/// trusts nobody.
pub fn verify_trusted(
    manifest: &PluginManifest,
    binary_bytes: &[u8],
    trusted_keys: &[String],
) -> Result<(), SignatureError> {
    let key = hex_decode(
        manifest
            .public_key_hex
            .as_ref()
            .ok_or(SignatureError::Missing)?,
    )?;
    let mut trusted = false;
    for trusted_key in trusted_keys {
        trusted |= hex_decode(trusted_key)? == key;
    }
    if !trusted {
        return Err(SignatureError::UntrustedKey);
    }
    verify_bytes(manifest, binary_bytes)
}

fn verify_bytes(manifest: &PluginManifest, binary_bytes: &[u8]) -> Result<(), SignatureError> {
    let sig_hex = manifest
        .signature_hex
        .as_ref()
        .ok_or(SignatureError::Missing)?;
    let key_hex = manifest
        .public_key_hex
        .as_ref()
        .ok_or(SignatureError::Missing)?;

    let sig_bytes = hex_decode(sig_hex)?;
    let key_bytes = hex_decode(key_hex)?;
    let sig_array: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| SignatureError::Hex("signature must be 64 bytes".to_string()))?;
    let key_array: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| SignatureError::Hex("public key must be 32 bytes".to_string()))?;

    let verifying_key =
        VerifyingKey::from_bytes(&key_array).map_err(|_| SignatureError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_array);
    let msg = digest(manifest, binary_bytes);

    verifying_key
        .verify(&msg, &signature)
        .map_err(|_| SignatureError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_manifest() -> PluginManifest {
        PluginManifest {
            name: "test".to_string(),
            version: "1.0.0".to_string(),
            api_version: 1,
            capabilities: vec![],
            entry_point: "plugin".to_string(),
            signature_hex: None,
            public_key_hex: None,
        }
    }

    // Rust's test harness runs tests in parallel *threads within one
    // process* by default — process::id() alone is identical across all
    // of them, so every test writing to a pid-named file collided on the
    // same path (a real bug this exposed: three tests would randomly
    // clobber each other's fixture file, causing exactly the flaky
    // single-test failure this fix addresses). Each call site now passes
    // its own distinguishing name.
    fn write_fake_binary(unique_name: &str) -> String {
        let path = std::env::temp_dir().join(format!(
            "heip_plugin_test_binary_{}_{}",
            std::process::id(),
            unique_name
        ));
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
        assert!(
            verify(&manifest, &binary_path).is_err(),
            "signature must not verify against a changed binary"
        );
        std::fs::remove_file(&binary_path).ok();
    }

    #[test]
    fn tampered_manifest_field_fails_verification() {
        let binary_path = write_fake_binary("tampered_manifest_field_fails_verification");
        let key = KeyPair::generate();
        let mut manifest = test_manifest();
        key.sign(&mut manifest, &binary_path).unwrap();

        manifest.capabilities.push("network_access".to_string()); // escalate after signing
        assert!(
            verify(&manifest, &binary_path).is_err(),
            "signature must not verify after the manifest is altered"
        );
        std::fs::remove_file(&binary_path).ok();
    }

    #[test]
    fn only_trusted_keys_are_accepted() {
        let binary_path = write_fake_binary("only_trusted_keys_are_accepted");
        let (ours, theirs) = (KeyPair::generate(), KeyPair::generate());
        let mut manifest = test_manifest();
        ours.sign(&mut manifest, &binary_path).unwrap();
        let binary = std::fs::read(&binary_path).unwrap();
        std::fs::remove_file(&binary_path).ok();

        let check =
            |manifest: &PluginManifest, keys: &[String]| verify_trusted(manifest, &binary, keys);
        assert!(check(
            &manifest,
            &[
                theirs.public_key_hex(),
                ours.public_key_hex().to_uppercase()
            ]
        )
        .is_ok());
        assert!(matches!(
            check(&manifest, &[theirs.public_key_hex()]),
            Err(SignatureError::UntrustedKey)
        ));
        assert!(matches!(
            check(&manifest, &[]),
            Err(SignatureError::UntrustedKey)
        ));

        // Naming a trusted key is not enough, the signature has to match it.
        manifest.public_key_hex = Some(theirs.public_key_hex());
        assert!(matches!(
            check(&manifest, &[theirs.public_key_hex()]),
            Err(SignatureError::InvalidSignature)
        ));
    }

    #[test]
    fn signatures_made_with_ed25519_dalek_2_stay_valid() {
        let binary = b"plugin bytes";
        let keys = KeyPair {
            signing_key: SigningKey::from_bytes(&[7; 32]),
        };
        let mut manifest = test_manifest();
        manifest.public_key_hex =
            Some("ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c".to_string());
        manifest.signature_hex = Some(
            "45e8b068fc94bcd82afbb23f06123abc33603a4de7b5088474147c6b2b57e227ef1579eeddf7b83c3ec04c45bbf23cd788a700cd7908dc6746b0eda41c889f05"
                .to_string(),
        );
        assert_eq!(
            keys.public_key_hex(),
            manifest.public_key_hex.clone().unwrap()
        );
        assert_eq!(
            hex_encode(&keys.signing_key.sign(&digest(&manifest, binary)).to_bytes()),
            manifest.signature_hex.clone().unwrap()
        );
        verify_trusted(&manifest, binary, &[keys.public_key_hex()]).unwrap();
    }

    #[test]
    fn malformed_hex_is_an_error_not_a_panic() {
        for text in ["0", "zz", "+1", "a\u{e9}b"] {
            assert!(
                matches!(hex_decode(text), Err(SignatureError::Hex(_))),
                "{text}"
            );
        }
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
