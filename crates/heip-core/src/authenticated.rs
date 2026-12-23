//! Ciphertexts and bundles with a tag that shows they come from someone who
//! has the key. The tag covers all of the data and is checked before OpenFHE
//! sees any of it, because OpenFHE is not built to read crafted data.
//!
//! The format is `MAGIC`, one byte for what it contains, the HMAC-SHA-256 tag,
//! and the content.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::context::{ContextBundle, SchemeKind, SecurityLevel};
use crate::error::{HeipError, Result};

const MAGIC: &[u8; 8] = b"HEIPMAC1";
const TAG_LEN: usize = 32;
const CONTENT_AT: usize = MAGIC.len() + 1 + TAG_LEN;
const MIN_KEY_LEN: usize = 32;

#[derive(Clone, Copy)]
pub(crate) enum Content {
    Ciphertext = 1,
    Bundle = 2,
}

/// The secret shared by those who write authenticated data and those who read
/// it. Whoever has it can make data that is accepted. Wiped from memory on drop.
///
/// Use a key of its own, not one that already serves another purpose.
pub struct DataKey(Zeroizing<Vec<u8>>);

impl DataKey {
    /// `key` must be at least 32 random bytes, not a password.
    pub fn new(key: &[u8]) -> Result<Self> {
        if key.len() < MIN_KEY_LEN {
            return Err(invalid_key());
        }
        Ok(Self(Zeroizing::new(key.to_vec())))
    }

    /// The key as hexadecimal digits, which is how `heip-token generate` puts a
    /// new one into the OS keychain.
    pub fn from_hex(hex: &str) -> Result<Self> {
        let digits = hex.trim().as_bytes();
        if !digits.len().is_multiple_of(2) {
            return Err(invalid_key());
        }
        let digit = |d: u8| (d as char).to_digit(16).ok_or_else(invalid_key);
        // Reserved up front: growing would leave unwiped copies behind.
        let mut key = Zeroizing::new(Vec::with_capacity(digits.len() / 2));
        for pair in digits.as_chunks::<2>().0 {
            key.push((digit(pair[0])? << 4 | digit(pair[1])?) as u8);
        }
        Self::new(&key)
    }

    /// Every part has its length in front, so that no two inputs are the same.
    fn mac(&self, content: Content, purpose: &str, bytes: &[u8]) -> Hmac<Sha256> {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.0).expect("HMAC takes keys of any length");
        for part in [
            MAGIC.as_slice(),
            &[content as u8],
            purpose.as_bytes(),
            bytes,
        ] {
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part);
        }
        mac
    }
}

fn invalid_key() -> HeipError {
    HeipError::InvalidParameter(
        "the key for authenticated data must be at least 32 random bytes".to_string(),
    )
}

/// Collects the content behind room for the header. The size is given up front
/// because growing would leave copies of a secret key behind.
pub(crate) struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    pub(crate) fn new(content_len: usize) -> Self {
        let mut bytes = Zeroizing::new(Vec::with_capacity(CONTENT_AT + content_len));
        bytes.resize(CONTENT_AT, 0);
        Self(bytes)
    }

    pub(crate) fn put(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    pub(crate) fn finish(
        mut self,
        content: Content,
        key: &DataKey,
        purpose: &str,
    ) -> Zeroizing<Vec<u8>> {
        let tag = key
            .mac(content, purpose, &self.0[CONTENT_AT..])
            .finalize()
            .into_bytes();
        self.0[..MAGIC.len()].copy_from_slice(MAGIC);
        self.0[MAGIC.len()] = content as u8;
        self.0[MAGIC.len() + 1..CONTENT_AT].copy_from_slice(&tag);
        self.0
    }
}

/// Reads the content, which is only available once its tag has been checked.
pub(crate) struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn open(
        bytes: &'a [u8],
        content: Content,
        key: &DataKey,
        purpose: &str,
    ) -> Result<Self> {
        let (header, body) = bytes
            .split_at_checked(CONTENT_AT)
            .ok_or(HeipError::NotAuthentic)?;
        let (start, tag) = header.split_at(MAGIC.len() + 1);
        if start[..MAGIC.len()] != MAGIC[..] || start[MAGIC.len()] != content as u8 {
            return Err(HeipError::NotAuthentic);
        }
        key.mac(content, purpose, body)
            .verify_slice(tag)
            .map_err(|_| HeipError::NotAuthentic)?;
        Ok(Self(body))
    }

    pub(crate) fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len).ok_or_else(malformed)?;
        self.0 = rest;
        Ok(taken)
    }

    pub(crate) fn take_u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().expect("8 bytes were taken"),
        ))
    }

    pub(crate) fn take_size(&mut self) -> Result<usize> {
        usize::try_from(self.take_u64()?).map_err(|_| malformed())
    }

    pub(crate) fn rest(self) -> &'a [u8] {
        self.0
    }
}

fn malformed() -> HeipError {
    HeipError::InvalidParameter("the authenticated data is malformed".to_string())
}

impl ContextBundle {
    /// All of the bundle in one piece, for [`ContextBundle::from_authenticated_bytes`].
    ///
    /// The tag covers every field and `purpose`, but nothing is encrypted: the
    /// secret key of a full bundle is readable in the result. The result is
    /// wiped from memory on drop.
    pub fn to_authenticated_bytes(&self, key: &DataKey, purpose: &str) -> Zeroizing<Vec<u8>> {
        let parts = [
            &self.context,
            &self.public_key,
            &*self.secret_key,
            &self.eval_mult_key,
            &self.eval_rotation_keys,
        ];
        let mut writer =
            Writer::new(3 * 8 + parts.iter().map(|part| 8 + part.len()).sum::<usize>());
        writer.put(&u64::from(self.scheme.to_id()).to_le_bytes());
        writer.put(&u64::from(self.mult_depth).to_le_bytes());
        writer.put(&u64::from(self.security_level.map_or(0, SecurityLevel::bits)).to_le_bytes());
        for part in parts {
            writer.put(&(part.len() as u64).to_le_bytes());
            writer.put(part);
        }
        writer.finish(Content::Bundle, key, purpose)
    }

    /// Returns the bundle only if it was written with the same `key` and
    /// `purpose` and hasn't been changed since; otherwise the error is
    /// [`HeipError::NotAuthentic`]. Load it with [`crate::Context::load`].
    ///
    /// An older bundle for the same purpose is accepted too.
    pub fn from_authenticated_bytes(bytes: &[u8], key: &DataKey, purpose: &str) -> Result<Self> {
        let mut reader = Reader::open(bytes, Content::Bundle, key, purpose)?;
        let scheme = match reader.take_u64()? {
            0 => SchemeKind::Ckks,
            1 => SchemeKind::Bfv,
            2 => SchemeKind::Bgv,
            _ => return Err(malformed()),
        };
        let mult_depth = u32::try_from(reader.take_u64()?).map_err(|_| malformed())?;
        let security_level = match reader.take_u64()? {
            0 => None,
            128 => Some(SecurityLevel::Classic128),
            192 => Some(SecurityLevel::Classic192),
            256 => Some(SecurityLevel::Classic256),
            _ => return Err(malformed()),
        };
        let mut part = || {
            let len = reader.take_size()?;
            reader.take(len)
        };
        let bundle = Self {
            context: part()?.to_vec(),
            public_key: part()?.to_vec(),
            secret_key: Zeroizing::new(part()?.to_vec()),
            eval_mult_key: part()?.to_vec(),
            eval_rotation_keys: part()?.to_vec(),
            scheme,
            mult_depth,
            security_level,
        };
        if !reader.rest().is_empty() {
            return Err(malformed());
        }
        Ok(bundle)
    }
}
