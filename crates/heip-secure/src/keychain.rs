//! OS keychain integration: a real attempt via the `keyring` crate,
//! configured for the Linux kernel keyring backend (`keyutils` syscalls
//! — no D-Bus/Secret-Service daemon required, unlike the GNOME-keyring-
//! based default, which isn't available in a headless WSL session).
//! Also provides [`HardwareKeyStore`] for hardware-backed envelope
//! encryption (Windows CNG Platform Crypto Provider / TPM 2.0 on Windows;
//! TPM 2.0 or a PKCS#11 token on Unix).

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;
use zeroize::Zeroizing;

const SERVICE: &str = "heip";
const ENVELOPE_MAGIC: &[u8; 4] = b"HWT1";
const NONCE_LEN: usize = 12;
const DEK_LEN: usize = 32;
const MIN_ENVELOPE_LEN: usize = ENVELOPE_MAGIC.len() + 2 + NONCE_LEN;

#[derive(Debug, thiserror::Error)]
pub enum KeychainError {
    #[error("OS keychain unavailable in this environment: {0}")]
    Unavailable(String),
    #[error("no entry found for '{0}'")]
    NotFound(String),
}

pub fn store_secret(key_name: &str, secret: &str) -> Result<(), KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name)
        .map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry
        .set_password(secret)
        .map_err(|e| KeychainError::Unavailable(e.to_string()))
}

pub fn load_secret(key_name: &str) -> Result<String, KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name)
        .map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry.get_password().map_err(|e| match e {
        keyring::Error::NoEntry => KeychainError::NotFound(key_name.to_string()),
        other => KeychainError::Unavailable(other.to_string()),
    })
}

pub fn delete_secret(key_name: &str) -> Result<(), KeychainError> {
    let entry = keyring::Entry::new(SERVICE, key_name)
        .map_err(|e| KeychainError::Unavailable(e.to_string()))?;
    entry
        .delete_credential()
        .map_err(|e| KeychainError::Unavailable(e.to_string()))
}

/// A secret from the settings: `value` if it is set, otherwise the keychain
/// entry called `key_name`. Empty settings count as not set. An entry that
/// can't be read is an error, not a missing secret.
pub fn configured_secret(
    value: Option<String>,
    key_name: Option<String>,
) -> Result<Option<String>, KeychainError> {
    if let Some(value) = value.filter(|v| !v.is_empty()) {
        return Ok(Some(value));
    }
    key_name
        .filter(|n| !n.is_empty())
        .map(|name| load_secret(&name))
        .transpose()
}

/// Checks whether the OS keychain is actually usable right now, by doing
/// a real store-then-delete round trip against a throwaway entry.
pub fn probe_availability() -> Result<(), KeychainError> {
    let probe_key = "heip-secure-availability-probe";
    store_secret(probe_key, "probe")?;
    let result = load_secret(probe_key);
    let _ = delete_secret(probe_key);
    result.map(|_| ())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardwareBackendKind {
    WindowsTpmCng,
    LinuxTpm2,
    Pkcs11,
    Mock,
}

#[derive(Debug, thiserror::Error)]
pub enum HardwareKeyError {
    #[error("hardware key storage unavailable: {0}")]
    Unavailable(String),
    #[error("hardware key not found: '{0}'")]
    NotFound(String),
    #[error("hardware cryptographic operation failed: {0}")]
    CryptoFailure(String),
    #[error("invalid hardware key input: {0}")]
    InvalidInput(String),
}

/// Hardware-backed envelope encryption interface for wrapping application
/// secrets with a non-exportable TPM or HSM key.
pub trait HardwareKeyStore {
    fn backend(&self) -> HardwareBackendKind;
    fn is_available(&self) -> bool;
    fn seal(&self, key_name: &str, plaintext: &[u8]) -> Result<Vec<u8>, HardwareKeyError>;
    fn unseal(&self, key_name: &str, sealed: &[u8]) -> Result<Vec<u8>, HardwareKeyError>;
    fn delete_key(&self, key_name: &str) -> Result<(), HardwareKeyError>;
}

fn validate_key_name(key_name: &str) -> Result<(), HardwareKeyError> {
    if key_name.is_empty() || key_name.len() > 128 {
        return Err(HardwareKeyError::InvalidInput(
            "key name must be 1..=128 bytes".to_string(),
        ));
    }
    if !key_name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
    {
        return Err(HardwareKeyError::InvalidInput(
            "key name contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

fn pack_envelope(
    wrapped_dek: &[u8],
    nonce: &[u8; NONCE_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, HardwareKeyError> {
    let dek_len = u16::try_from(wrapped_dek.len()).map_err(|_| {
        HardwareKeyError::InvalidInput("wrapped DEK exceeds 65535 bytes".to_string())
    })?;
    let mut out = Vec::with_capacity(
        ENVELOPE_MAGIC.len() + 2 + wrapped_dek.len() + NONCE_LEN + ciphertext.len(),
    );
    out.extend_from_slice(ENVELOPE_MAGIC);
    out.extend_from_slice(&dek_len.to_le_bytes());
    out.extend_from_slice(wrapped_dek);
    out.extend_from_slice(nonce);
    out.extend_from_slice(ciphertext);
    Ok(out)
}

struct EnvelopeParts<'a> {
    wrapped_dek: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

fn unpack_envelope(sealed: &[u8]) -> Result<EnvelopeParts<'_>, HardwareKeyError> {
    if sealed.len() < MIN_ENVELOPE_LEN {
        return Err(HardwareKeyError::InvalidInput(
            "sealed envelope is truncated".to_string(),
        ));
    }
    if &sealed[..4] != ENVELOPE_MAGIC {
        return Err(HardwareKeyError::InvalidInput(
            "unrecognized sealed envelope magic".to_string(),
        ));
    }
    let dek_len = u16::from_le_bytes([sealed[4], sealed[5]]) as usize;
    let dek_end = 6usize
        .checked_add(dek_len)
        .ok_or_else(|| HardwareKeyError::InvalidInput("wrapped DEK length overflow".to_string()))?;
    let nonce_end = dek_end
        .checked_add(NONCE_LEN)
        .ok_or_else(|| HardwareKeyError::InvalidInput("nonce length overflow".to_string()))?;
    if nonce_end > sealed.len() {
        return Err(HardwareKeyError::InvalidInput(
            "sealed envelope body is truncated".to_string(),
        ));
    }
    Ok(EnvelopeParts {
        wrapped_dek: &sealed[6..dek_end],
        nonce: &sealed[dek_end..nonce_end],
        ciphertext: &sealed[nonce_end..],
    })
}

fn seal_with_wrapper<F>(plaintext: &[u8], wrap_dek: F) -> Result<Vec<u8>, HardwareKeyError>
where
    F: FnOnce(&[u8; DEK_LEN]) -> Result<Vec<u8>, HardwareKeyError>,
{
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    rand::thread_rng().fill_bytes(&mut *dek);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new_from_slice(&*dek)
        .map_err(|e| HardwareKeyError::CryptoFailure(e.to_string()))?;
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| HardwareKeyError::CryptoFailure(e.to_string()))?;
    let wrapped_dek = wrap_dek(&dek)?;
    pack_envelope(&wrapped_dek, &nonce_bytes, &ciphertext)
}

fn unseal_with_unwrapper<F>(sealed: &[u8], unwrap_dek: F) -> Result<Vec<u8>, HardwareKeyError>
where
    F: FnOnce(&[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareKeyError>,
{
    let parts = unpack_envelope(sealed)?;
    let dek = unwrap_dek(parts.wrapped_dek)?;
    if dek.len() != DEK_LEN {
        return Err(HardwareKeyError::CryptoFailure(
            "unwrapped DEK has unexpected length".to_string(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(&dek)
        .map_err(|e| HardwareKeyError::CryptoFailure(e.to_string()))?;
    cipher
        .decrypt(Nonce::from_slice(parts.nonce), parts.ciphertext)
        .map_err(|e| HardwareKeyError::CryptoFailure(format!("envelope decryption failed: {e}")))
}

#[derive(Debug, Default)]
pub struct PlatformHardwareKeyStore;

#[cfg(windows)]
mod win_tpm {
    use super::{HardwareKeyError, DEK_LEN};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Security::Cryptography::{
        NCryptCreatePersistedKey, NCryptDecrypt, NCryptDeleteKey, NCryptEncrypt, NCryptFinalizeKey,
        NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
        BCRYPT_OAEP_PADDING_INFO, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
        NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_OAEP_FLAG, NCRYPT_PROV_HANDLE, NCRYPT_RSA_ALGORITHM,
        NCRYPT_SILENT_FLAG,
    };
    use zeroize::Zeroizing;

    const STATUS_SUCCESS: i32 = 0;
    const NTE_BAD_KEYSET: i32 = -2146893802; // 0x80090016
    const RSA_KEY_BITS: u32 = 2048;

    pub struct NcryptHandle(NCRYPT_HANDLE);

    impl Drop for NcryptHandle {
        fn drop(&mut self) {
            if self.0 != 0 {
                unsafe {
                    NCryptFreeObject(self.0);
                }
            }
        }
    }

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn persisted_name(key_name: &str) -> Vec<u16> {
        to_wide_null(&format!("heip-{key_name}"))
    }

    fn sha256_wide() -> Vec<u16> {
        to_wide_null("SHA256")
    }

    fn status_err(op: &str, status: i32) -> HardwareKeyError {
        if status == NTE_BAD_KEYSET {
            HardwareKeyError::NotFound(format!("{op} (NTSTATUS 0x{:08X})", status as u32))
        } else {
            HardwareKeyError::Unavailable(format!("{op} failed (NTSTATUS 0x{:08X})", status as u32))
        }
    }

    pub fn open_provider() -> Result<NcryptHandle, HardwareKeyError> {
        let mut prov: NCRYPT_PROV_HANDLE = 0;
        let status =
            unsafe { NCryptOpenStorageProvider(&mut prov, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
        if status != STATUS_SUCCESS {
            return Err(status_err("NCryptOpenStorageProvider(TPM)", status));
        }
        Ok(NcryptHandle(prov))
    }

    fn open_key(
        prov: NCRYPT_PROV_HANDLE,
        key_name: &str,
    ) -> Result<NcryptHandle, HardwareKeyError> {
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let name_w = persisted_name(key_name);
        let status =
            unsafe { NCryptOpenKey(prov, &mut key, name_w.as_ptr(), 0, NCRYPT_SILENT_FLAG) };
        if status != STATUS_SUCCESS {
            return Err(status_err("NCryptOpenKey", status));
        }
        Ok(NcryptHandle(key))
    }

    fn open_or_create_key(
        prov: NCRYPT_PROV_HANDLE,
        key_name: &str,
    ) -> Result<NcryptHandle, HardwareKeyError> {
        match open_key(prov, key_name) {
            Ok(key) => return Ok(key),
            Err(HardwareKeyError::NotFound(_)) => {}
            Err(e) => return Err(e),
        }
        let mut key: NCRYPT_KEY_HANDLE = 0;
        let name_w = persisted_name(key_name);
        let create_status = unsafe {
            NCryptCreatePersistedKey(prov, &mut key, NCRYPT_RSA_ALGORITHM, name_w.as_ptr(), 0, 0)
        };
        if create_status != STATUS_SUCCESS {
            return Err(status_err("NCryptCreatePersistedKey", create_status));
        }
        let guard = NcryptHandle(key);
        let len_bytes = RSA_KEY_BITS.to_le_bytes();
        let prop_status = unsafe {
            NCryptSetProperty(
                guard.0,
                NCRYPT_LENGTH_PROPERTY,
                len_bytes.as_ptr(),
                len_bytes.len() as u32,
                0,
            )
        };
        if prop_status != STATUS_SUCCESS {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptSetProperty(length) failed (0x{:08X})",
                prop_status as u32
            )));
        }
        let fin_status = unsafe { NCryptFinalizeKey(guard.0, NCRYPT_SILENT_FLAG) };
        if fin_status != STATUS_SUCCESS {
            return Err(status_err("NCryptFinalizeKey", fin_status));
        }
        Ok(guard)
    }

    pub fn wrap_dek(key_name: &str, dek: &[u8; DEK_LEN]) -> Result<Vec<u8>, HardwareKeyError> {
        let prov = open_provider()?;
        let key = open_or_create_key(prov.0, key_name)?;
        let alg = sha256_wide();
        let padding = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: alg.as_ptr(),
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        };
        let mut out_len: u32 = 0;
        let size_status = unsafe {
            NCryptEncrypt(
                key.0,
                dek.as_ptr(),
                dek.len() as u32,
                (&raw const padding).cast(),
                std::ptr::null_mut(),
                0,
                &mut out_len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if size_status != STATUS_SUCCESS || out_len == 0 {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptEncrypt size query failed (0x{:08X})",
                size_status as u32
            )));
        }
        let mut wrapped = vec![0u8; out_len as usize];
        let enc_status = unsafe {
            NCryptEncrypt(
                key.0,
                dek.as_ptr(),
                dek.len() as u32,
                (&raw const padding).cast(),
                wrapped.as_mut_ptr(),
                out_len,
                &mut out_len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if enc_status != STATUS_SUCCESS {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptEncrypt failed (0x{:08X})",
                enc_status as u32
            )));
        }
        wrapped.truncate(out_len as usize);
        Ok(wrapped)
    }

    pub fn unwrap_dek(
        key_name: &str,
        wrapped: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, HardwareKeyError> {
        let prov = open_provider()?;
        let key = open_key(prov.0, key_name)?;
        let alg = sha256_wide();
        let padding = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: alg.as_ptr(),
            pbLabel: std::ptr::null_mut(),
            cbLabel: 0,
        };
        let mut out_len: u32 = 0;
        let size_status = unsafe {
            NCryptDecrypt(
                key.0,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                (&raw const padding).cast(),
                std::ptr::null_mut(),
                0,
                &mut out_len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if size_status != STATUS_SUCCESS || out_len == 0 {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptDecrypt size query failed (0x{:08X})",
                size_status as u32
            )));
        }
        let mut plain = Zeroizing::new(vec![0u8; out_len as usize]);
        let dec_status = unsafe {
            NCryptDecrypt(
                key.0,
                wrapped.as_ptr(),
                wrapped.len() as u32,
                (&raw const padding).cast(),
                plain.as_mut_ptr(),
                out_len,
                &mut out_len,
                NCRYPT_PAD_OAEP_FLAG | NCRYPT_SILENT_FLAG,
            )
        };
        if dec_status != STATUS_SUCCESS {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptDecrypt failed (0x{:08X})",
                dec_status as u32
            )));
        }
        plain.truncate(out_len as usize);
        Ok(plain)
    }

    pub fn delete_key(key_name: &str) -> Result<(), HardwareKeyError> {
        let prov = open_provider()?;
        let mut key = open_key(prov.0, key_name)?;
        let status = unsafe { NCryptDeleteKey(key.0, NCRYPT_SILENT_FLAG) };
        // NCryptDeleteKey frees the key handle even when it returns success.
        key.0 = 0;
        if status != STATUS_SUCCESS {
            return Err(HardwareKeyError::CryptoFailure(format!(
                "NCryptDeleteKey failed (0x{:08X})",
                status as u32
            )));
        }
        Ok(())
    }
}

#[cfg(unix)]
#[path = "unix_pkcs11.rs"]
mod unix_pkcs11;
#[cfg(unix)]
#[path = "unix_tpm.rs"]
mod unix_tpm;

/// A PKCS#11 module named in the environment takes precedence over the TPM.
#[cfg(unix)]
fn use_pkcs11() -> bool {
    std::env::var_os("HEIP_PKCS11_MODULE").is_some()
}

impl HardwareKeyStore for PlatformHardwareKeyStore {
    fn backend(&self) -> HardwareBackendKind {
        #[cfg(windows)]
        {
            HardwareBackendKind::WindowsTpmCng
        }
        #[cfg(unix)]
        {
            if use_pkcs11() {
                HardwareBackendKind::Pkcs11
            } else {
                HardwareBackendKind::LinuxTpm2
            }
        }
    }

    fn is_available(&self) -> bool {
        #[cfg(windows)]
        {
            win_tpm::open_provider().is_ok()
        }
        #[cfg(unix)]
        {
            if use_pkcs11() {
                unix_pkcs11::is_available()
            } else {
                unix_tpm::is_available()
            }
        }
    }

    fn seal(&self, key_name: &str, plaintext: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
        validate_key_name(key_name)?;
        #[cfg(windows)]
        {
            seal_with_wrapper(plaintext, |dek| win_tpm::wrap_dek(key_name, dek))
        }
        #[cfg(unix)]
        {
            if use_pkcs11() {
                seal_with_wrapper(plaintext, |dek| unix_pkcs11::wrap_dek(key_name, dek))
            } else {
                seal_with_wrapper(plaintext, |dek| unix_tpm::wrap_dek(key_name, dek))
            }
        }
    }

    fn unseal(&self, key_name: &str, sealed: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
        validate_key_name(key_name)?;
        #[cfg(windows)]
        {
            unseal_with_unwrapper(sealed, |wrapped| win_tpm::unwrap_dek(key_name, wrapped))
        }
        #[cfg(unix)]
        {
            if use_pkcs11() {
                unseal_with_unwrapper(sealed, |wrapped| unix_pkcs11::unwrap_dek(key_name, wrapped))
            } else {
                unseal_with_unwrapper(sealed, |wrapped| unix_tpm::unwrap_dek(key_name, wrapped))
            }
        }
    }

    fn delete_key(&self, key_name: &str) -> Result<(), HardwareKeyError> {
        validate_key_name(key_name)?;
        #[cfg(windows)]
        {
            win_tpm::delete_key(key_name)
        }
        #[cfg(unix)]
        {
            if use_pkcs11() {
                unix_pkcs11::delete_key(key_name)
            } else {
                unix_tpm::delete_key(key_name)
            }
        }
    }
}

pub fn probe_hardware_keystore() -> Result<HardwareBackendKind, HardwareKeyError> {
    let store = PlatformHardwareKeyStore;
    if store.is_available() {
        Ok(store.backend())
    } else {
        Err(HardwareKeyError::Unavailable(
            "no usable hardware key storage provider detected".to_string(),
        ))
    }
}

pub fn seal_with_hardware(key_name: &str, plaintext: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
    PlatformHardwareKeyStore.seal(key_name, plaintext)
}

pub fn unseal_with_hardware(key_name: &str, sealed: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
    PlatformHardwareKeyStore.unseal(key_name, sealed)
}

pub fn delete_hardware_key(key_name: &str) -> Result<(), HardwareKeyError> {
    PlatformHardwareKeyStore.delete_key(key_name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockHardwareKeyStore {
        keys: RefCell<HashMap<String, [u8; DEK_LEN]>>,
    }

    impl MockHardwareKeyStore {
        fn xor_wrap(key: &[u8; DEK_LEN], data: &[u8]) -> Vec<u8> {
            data.iter()
                .enumerate()
                .map(|(i, b)| b ^ key[i % DEK_LEN])
                .collect()
        }
    }

    impl HardwareKeyStore for MockHardwareKeyStore {
        fn backend(&self) -> HardwareBackendKind {
            HardwareBackendKind::Mock
        }

        fn is_available(&self) -> bool {
            true
        }

        fn seal(&self, key_name: &str, plaintext: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
            validate_key_name(key_name)?;
            let mut keys = self.keys.borrow_mut();
            let k = *keys.entry(key_name.to_string()).or_insert_with(|| {
                let mut buf = [0u8; DEK_LEN];
                rand::thread_rng().fill_bytes(&mut buf);
                buf
            });
            seal_with_wrapper(plaintext, |dek| Ok(Self::xor_wrap(&k, dek)))
        }

        fn unseal(&self, key_name: &str, sealed: &[u8]) -> Result<Vec<u8>, HardwareKeyError> {
            validate_key_name(key_name)?;
            let keys = self.keys.borrow();
            let k = keys
                .get(key_name)
                .ok_or_else(|| HardwareKeyError::NotFound(key_name.to_string()))?;
            unseal_with_unwrapper(sealed, |wrapped| {
                Ok(Zeroizing::new(Self::xor_wrap(k, wrapped)))
            })
        }

        fn delete_key(&self, key_name: &str) -> Result<(), HardwareKeyError> {
            validate_key_name(key_name)?;
            self.keys
                .borrow_mut()
                .remove(key_name)
                .map(|_| ())
                .ok_or_else(|| HardwareKeyError::NotFound(key_name.to_string()))
        }
    }

    #[test]
    fn mock_envelope_roundtrip_and_tamper_detection() {
        let store = MockHardwareKeyStore::default();
        let secret = b"ckks-master-wrapping-secret-v1";
        let sealed = store.seal("master-key", secret).unwrap();
        assert_eq!(store.unseal("master-key", &sealed).unwrap(), secret);

        // Wrong key name must fail.
        assert!(store.unseal("other-key", &sealed).is_err());

        // Flipping a byte in ciphertext must fail authentication.
        let mut tampered = sealed.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xFF;
        assert!(matches!(
            store.unseal("master-key", &tampered),
            Err(HardwareKeyError::CryptoFailure(_))
        ));

        // Deleting key prevents future unsealing.
        store.delete_key("master-key").unwrap();
        assert!(matches!(
            store.unseal("master-key", &sealed),
            Err(HardwareKeyError::NotFound(_))
        ));
    }

    #[test]
    fn key_name_validation_rejects_bad_names() {
        let store = MockHardwareKeyStore::default();
        assert!(matches!(
            store.seal("", b"x"),
            Err(HardwareKeyError::InvalidInput(_))
        ));
        assert!(matches!(
            store.seal("../escape", b"x"),
            Err(HardwareKeyError::InvalidInput(_))
        ));
        assert!(matches!(
            store.seal("a b", b"x"),
            Err(HardwareKeyError::InvalidInput(_))
        ));
    }

    #[test]
    fn a_token_setting_wins_over_the_keychain() {
        let some = |s: &str| Some(s.to_string());
        assert_eq!(configured_secret(None, None).unwrap(), None);
        assert_eq!(configured_secret(some(""), some("")).unwrap(), None);
        assert_eq!(
            configured_secret(some("from the setting"), some("no such entry")).unwrap(),
            some("from the setting")
        );
    }

    #[test]
    fn a_token_is_read_from_the_keychain() {
        if let Err(e) = probe_availability() {
            eprintln!("skipped, no OS keychain here: {e}");
            return;
        }
        let name = format!("heip-secure-test-token-{}", std::process::id());
        assert!(matches!(
            configured_secret(None, Some(name.clone())),
            Err(KeychainError::NotFound(_))
        ));
        store_secret(&name, "a token from the keychain").unwrap();
        let token = configured_secret(None, Some(name.clone()));
        delete_secret(&name).unwrap();
        assert_eq!(token.unwrap().as_deref(), Some("a token from the keychain"));
    }

    #[test]
    fn platform_hardware_probe_does_not_panic() {
        let _ = probe_hardware_keystore();
    }
}
