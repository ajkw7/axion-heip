//! PKCS#11 key wrapping on Unix. The vendor module is loaded at run time.
//!
//! Configuration comes from the environment:
//! * `HEIP_PKCS11_MODULE`: path of the vendor's shared library (selects this backend)
//! * `HEIP_PKCS11_PIN_FILE` or `HEIP_PKCS11_PIN`: user PIN
//! * `HEIP_PKCS11_TOKEN`: token label, required when several tokens are present
//!
//! Each named key is a non-extractable AES-256 key on the token, labelled
//! `heip-<name>`, used with AES-GCM.

use super::{HardwareKeyError, DEK_LEN};
use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::Error;
use cryptoki::mechanism::aead::GcmParams;
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, KeyType, ObjectClass, ObjectHandle};
use cryptoki::session::{Session, UserType};
use cryptoki::types::AuthPin;
use rand::RngCore;
use std::sync::{Mutex, MutexGuard};
use zeroize::Zeroizing;

const IV_LEN: usize = 12;
const TAG_BITS: u64 = 128;

/// A module may be initialised only once per process, and a login is shared by
/// all of the process's sessions, so operations take turns.
static MODULE: Mutex<Option<(std::ffi::OsString, Pkcs11)>> = Mutex::new(None);

fn unavailable(what: &str, e: impl std::fmt::Display) -> HardwareKeyError {
    HardwareKeyError::Unavailable(format!("{what}: {e}"))
}
fn failed(what: &str, e: Error) -> HardwareKeyError {
    HardwareKeyError::CryptoFailure(format!("{what}: {e}"))
}

struct Token {
    session: Session,
    _turn: MutexGuard<'static, Option<(std::ffi::OsString, Pkcs11)>>,
}

fn pin() -> Result<AuthPin, HardwareKeyError> {
    let text = if let Some(path) = std::env::var_os("HEIP_PKCS11_PIN_FILE") {
        Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| unavailable("cannot read HEIP_PKCS11_PIN_FILE", e))?,
        )
    } else {
        Zeroizing::new(std::env::var("HEIP_PKCS11_PIN").map_err(|_| {
            HardwareKeyError::Unavailable(
                "set HEIP_PKCS11_PIN_FILE or HEIP_PKCS11_PIN to the token's user PIN".into(),
            )
        })?)
    };
    Ok(AuthPin::new(
        text.trim_end_matches(['\r', '\n']).to_string().into(),
    ))
}

impl Token {
    fn open() -> Result<Self, HardwareKeyError> {
        let path = std::env::var_os("HEIP_PKCS11_MODULE")
            .ok_or_else(|| HardwareKeyError::Unavailable("HEIP_PKCS11_MODULE is not set".into()))?;
        let mut turn = MODULE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if turn.as_ref().is_none_or(|(loaded, _)| *loaded != path) {
            *turn = None; // finalises a previously loaded module
            let module =
                Pkcs11::new(&path).map_err(|e| unavailable("cannot load the PKCS#11 module", e))?;
            module
                .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                .map_err(|e| unavailable("cannot initialise the PKCS#11 module", e))?;
            *turn = Some((path, module));
        }
        let module = &turn.as_ref().expect("loaded above").1;
        let wanted = std::env::var("HEIP_PKCS11_TOKEN").ok();
        let mut slots = Vec::new();
        for slot in module
            .get_slots_with_initialized_token()
            .map_err(|e| unavailable("cannot list PKCS#11 tokens", e))?
        {
            let info = module
                .get_token_info(slot)
                .map_err(|e| unavailable("cannot read PKCS#11 token", e))?;
            if wanted
                .as_deref()
                .is_none_or(|w| w == info.label().trim_end())
            {
                slots.push(slot);
            }
        }
        let slot = match slots.as_slice() {
            [one] => *one,
            [] => {
                return Err(HardwareKeyError::Unavailable(
                    "no matching initialised PKCS#11 token".into(),
                ))
            }
            _ => {
                return Err(HardwareKeyError::Unavailable(
                    "several PKCS#11 tokens match; set HEIP_PKCS11_TOKEN to one unique label"
                        .into(),
                ))
            }
        };
        let session = module
            .open_rw_session(slot)
            .map_err(|e| unavailable("cannot open a PKCS#11 session", e))?;
        session
            .login(UserType::User, Some(&pin()?))
            .map_err(|e| unavailable("PKCS#11 login failed", e))?;
        Ok(Self {
            session,
            _turn: turn,
        })
    }

    fn find(&self, key_name: &str) -> Result<Option<ObjectHandle>, HardwareKeyError> {
        let template = [
            Attribute::Class(ObjectClass::SECRET_KEY),
            Attribute::KeyType(KeyType::AES),
            Attribute::Token(true),
            Attribute::Label(label(key_name)),
        ];
        let found = self
            .session
            .find_objects(&template)
            .map_err(|e| failed("PKCS#11 key lookup failed", e))?;
        match found.as_slice() {
            [] => Ok(None),
            [one] => Ok(Some(*one)),
            _ => Err(HardwareKeyError::CryptoFailure(format!(
                "several PKCS#11 keys are named 'heip-{key_name}'"
            ))),
        }
    }

    fn existing(&self, key_name: &str) -> Result<ObjectHandle, HardwareKeyError> {
        self.find(key_name)?
            .ok_or_else(|| HardwareKeyError::NotFound(key_name.to_string()))
    }

    fn create(&self, key_name: &str) -> Result<ObjectHandle, HardwareKeyError> {
        let template = [
            Attribute::Token(true),
            Attribute::Private(true),
            Attribute::Sensitive(true),
            Attribute::Extractable(false),
            Attribute::Encrypt(true),
            Attribute::Decrypt(true),
            Attribute::ValueLen((DEK_LEN as u64).into()),
            Attribute::Label(label(key_name)),
        ];
        self.session
            .generate_key(&Mechanism::AesKeyGen, &template)
            .map_err(|e| failed("PKCS#11 key generation failed", e))
    }
}

fn label(key_name: &str) -> Vec<u8> {
    format!("heip-{key_name}").into_bytes()
}

fn gcm(iv: &mut [u8]) -> Result<Mechanism<'_>, HardwareKeyError> {
    let params = GcmParams::new(iv, &[], TAG_BITS.into())
        .map_err(|e| failed("invalid AES-GCM parameters", e))?;
    Ok(Mechanism::AesGcm(params))
}

pub fn is_available() -> bool {
    Token::open().is_ok()
}

pub fn wrap_dek(key_name: &str, dek: &[u8; DEK_LEN]) -> Result<Vec<u8>, HardwareKeyError> {
    let token = Token::open()?;
    let key = match token.find(key_name)? {
        Some(key) => key,
        None => token.create(key_name)?,
    };
    let mut iv = [0u8; IV_LEN];
    rand::thread_rng().fill_bytes(&mut iv);
    let mut wrapped = iv.to_vec();
    let sealed = token
        .session
        .encrypt(&gcm(&mut iv)?, key, dek)
        .map_err(|e| failed("PKCS#11 encryption failed", e))?;
    wrapped.extend_from_slice(&sealed);
    Ok(wrapped)
}

pub fn unwrap_dek(key_name: &str, wrapped: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareKeyError> {
    let Some((iv, sealed)) = wrapped.split_first_chunk::<IV_LEN>() else {
        return Err(HardwareKeyError::InvalidInput(
            "wrapped DEK is truncated".into(),
        ));
    };
    let token = Token::open()?;
    let key = token.existing(key_name)?;
    let mut iv = *iv;
    let dek = token
        .session
        .decrypt(&gcm(&mut iv)?, key, sealed)
        .map_err(|e| failed("PKCS#11 decryption failed", e))?;
    Ok(Zeroizing::new(dek))
}

pub fn delete_key(key_name: &str) -> Result<(), HardwareKeyError> {
    let token = Token::open()?;
    let key = token.existing(key_name)?;
    token
        .session
        .destroy_object(key)
        .map_err(|e| failed("PKCS#11 key deletion failed", e))
}
