//! Encrypted project storage: AES-256-GCM (via the `aes-gcm` crate — an
//! audited, widely-used implementation, not hand-rolled crypto) with a
//! key derived from a user passphrase via Argon2id (memory-hard, the
//! current recommended choice for password-based key derivation). A
//! fresh random salt and nonce are generated per encryption and stored
//! alongside the ciphertext — reusing either would break AES-GCM's
//! security guarantees, so both are always freshly drawn from the OS
//! CSPRNG (`OsRng`), never a caller-supplied or fixed value.

use aes_gcm::aead::{Aead, KeyInit, OsRng as AeadOsRng};
use aes_gcm::{AeadCore, Aes256Gcm, Key, Nonce};
use argon2::Argon2;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::mode::SecurityMode;

#[derive(Debug, thiserror::Error)]
pub enum KeystoreError {
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed — wrong passphrase, or the data was tampered with")]
    DecryptionFailed,
    #[error("key derivation failed: {0}")]
    KeyDerivation(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBlob {
    pub salt: [u8; 16],
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

fn derive_key(passphrase: &str, salt: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, KeystoreError> {
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, key.as_mut())
        .map_err(|e| KeystoreError::KeyDerivation(e.to_string()))?;
    Ok(key)
}

/// Encrypts `plaintext` under a key derived from `passphrase`. The
/// plaintext bytes are wrapped in `Zeroizing` by the *caller*'s
/// responsibility before calling this (see `encrypt_json`, which does
/// that for the common JSON-project case) — this function itself only
/// holds the derived key in zeroize-on-drop memory.
pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<EncryptedBlob, KeystoreError> {
    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let key_bytes = derive_key(passphrase, &salt)?;
    let key = Key::<Aes256Gcm>::from_slice(key_bytes.as_ref());
    let cipher = Aes256Gcm::new(key);

    let nonce = Aes256Gcm::generate_nonce(&mut AeadOsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|_| KeystoreError::EncryptionFailed)?;

    Ok(EncryptedBlob {
        salt,
        nonce: nonce.into(),
        ciphertext,
    })
}

pub fn decrypt(
    blob: &EncryptedBlob,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, KeystoreError> {
    let key_bytes = derive_key(passphrase, &blob.salt)?;
    let key = Key::<Aes256Gcm>::from_slice(key_bytes.as_ref());
    let cipher = Aes256Gcm::new(key);
    let nonce = Nonce::from_slice(&blob.nonce);

    let plaintext = cipher
        .decrypt(nonce, blob.ciphertext.as_ref())
        .map_err(|_| KeystoreError::DecryptionFailed)?;
    Ok(Zeroizing::new(plaintext))
}

/// Encrypts `value` (any `Serialize` type — e.g. a project's metadata,
/// or serialized key material) as JSON, then AES-GCM, and writes the
/// result to `path`. Pairs with [`load_encrypted_json`]. In production mode
/// it is an error if the file can't be restricted to its owner; the encrypted
/// file has been written by then.
pub fn save_encrypted_json<T: Serialize>(
    path: &str,
    value: &T,
    passphrase: &str,
    mode: SecurityMode,
) -> Result<(), KeystoreError> {
    let json = Zeroizing::new(serde_json::to_vec(value)?);
    let blob = encrypt(&json, passphrase)?;
    let bytes = serde_json::to_vec(&blob)?;
    std::fs::write(path, bytes)?;
    Ok(crate::permissions::restrict_for(mode, path)?)
}

pub fn load_encrypted_json<T: for<'de> Deserialize<'de>>(
    path: &str,
    passphrase: &str,
) -> Result<T, KeystoreError> {
    let bytes = std::fs::read(path)?;
    let blob: EncryptedBlob = serde_json::from_slice(&bytes)?;
    let plaintext = decrypt(&blob, passphrase)?;
    Ok(serde_json::from_slice(&plaintext)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypt_decrypt_roundtrips() {
        let plaintext = b"a secret key blob, or project metadata, or whatever";
        let blob = encrypt(plaintext, "correct horse battery staple").unwrap();
        let decrypted = decrypt(&blob, "correct horse battery staple").unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn wrong_passphrase_fails_cleanly() {
        let blob = encrypt(b"secret", "right passphrase").unwrap();
        let result = decrypt(&blob, "wrong passphrase");
        assert!(
            result.is_err(),
            "decryption with the wrong passphrase must fail, not silently return garbage"
        );
    }

    #[test]
    fn tampered_ciphertext_is_rejected() {
        let mut blob = encrypt(b"secret", "passphrase").unwrap();
        blob.ciphertext[0] ^= 0xFF;
        assert!(
            decrypt(&blob, "passphrase").is_err(),
            "AES-GCM's authentication tag must catch tampering"
        );
    }

    #[test]
    fn two_encryptions_of_the_same_plaintext_use_different_salt_and_nonce() {
        let a = encrypt(b"same plaintext", "same passphrase").unwrap();
        let b = encrypt(b"same plaintext", "same passphrase").unwrap();
        assert_ne!(a.salt, b.salt, "salt must be fresh per encryption");
        assert_ne!(a.nonce, b.nonce, "nonce must be fresh per encryption");
        assert_ne!(
            a.ciphertext, b.ciphertext,
            "ciphertext must differ given different salt/nonce"
        );
    }

    #[test]
    fn save_and_load_json_roundtrips() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct Project {
            name: String,
            value: u32,
        }
        let path = std::env::temp_dir().join("heip_secure_test_project.enc");
        let path_str = path.to_str().unwrap();
        let project = Project {
            name: "test".to_string(),
            value: 42,
        };
        save_encrypted_json(path_str, &project, "pw", SecurityMode::Production).unwrap();
        assert!(crate::permissions::is_restricted_to_owner(path_str).unwrap());
        let loaded: Project = load_encrypted_json(path_str, "pw").unwrap();
        assert_eq!(project, loaded);
        std::fs::remove_file(&path).ok();
    }
}
