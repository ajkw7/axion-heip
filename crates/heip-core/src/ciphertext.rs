use heip_ffi::ffi;

use crate::authenticated::{Content, DataKey, Reader, Writer};
use crate::error::Result;

/// A ciphertext produced by a [`crate::Context`].
///
/// Remembers the length of the vector it was encrypted from, so callers
/// don't need to track and re-pass it for decryption or after chained
/// homomorphic operations.
pub struct Ciphertext {
    inner: cxx::UniquePtr<ffi::HeCiphertext>,
    length: usize,
}

impl Ciphertext {
    pub(crate) fn new(inner: cxx::UniquePtr<ffi::HeCiphertext>, length: usize) -> Self {
        Self { inner, length }
    }

    pub(crate) fn raw(&self) -> &ffi::HeCiphertext {
        &self.inner
    }

    /// Number of packed slots this ciphertext was encrypted with.
    pub fn len(&self) -> usize {
        self.length
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }

    /// Multiplicative depth consumed so far (0 = freshly encrypted).
    pub fn level(&self) -> u32 {
        ffi::ciphertext_level(&self.inner)
    }

    /// Size in bytes of this ciphertext under OpenFHE's binary
    /// serialization format. Useful for ciphertext-growth benchmarking.
    pub fn serialized_size(&self) -> Result<usize> {
        Ok(ffi::ciphertext_serialized_size(&self.inner)?)
    }

    /// Serializes to OpenFHE's binary wire format, e.g. to hand to a
    /// server that never sees the secret key, or to persist to disk.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        Ok(ffi::serialize_ciphertext(&self.inner)?)
    }

    /// Reconstructs a ciphertext from bytes produced by [`Ciphertext::to_bytes`].
    /// `length` is the logical vector length it was encrypted with —
    /// OpenFHE's wire format doesn't carry that, so the caller must
    /// supply it out of band (e.g. alongside the bytes over the wire).
    ///
    /// Damaged or incomplete data is an error. OpenFHE's format is not
    /// hardened against deliberately crafted data, so it must still come from
    /// a trusted source. If somebody else could have changed it on the way, use
    /// [`Ciphertext::from_authenticated_bytes`].
    pub fn from_bytes(bytes: &[u8], length: usize) -> Result<Self> {
        let inner = ffi::deserialize_ciphertext(bytes)?;
        Ok(Self::new(inner, length))
    }

    /// Like [`Ciphertext::to_bytes`], with the vector length and a tag that
    /// [`Ciphertext::from_authenticated_bytes`] checks.
    ///
    /// `purpose` says what the data is for, such as `"job 7, input 2"`. It
    /// isn't stored, and the reader has to give the same one, so that data
    /// can't be passed off as other data written with the same key.
    pub fn to_authenticated_bytes(&self, key: &DataKey, purpose: &str) -> Result<Vec<u8>> {
        let bytes = self.to_bytes()?;
        let mut writer = Writer::new(8 + bytes.len());
        writer.put(&(self.length as u64).to_le_bytes());
        writer.put(&bytes);
        Ok(std::mem::take(&mut *writer.finish(
            Content::Ciphertext,
            key,
            purpose,
        )))
    }

    /// Reconstructs a ciphertext only if it was written with the same `key` and
    /// `purpose` and hasn't been changed since. Otherwise the error is
    /// [`crate::HeipError::NotAuthentic`], and OpenFHE never sees the data.
    ///
    /// An older ciphertext for the same purpose is accepted too.
    pub fn from_authenticated_bytes(bytes: &[u8], key: &DataKey, purpose: &str) -> Result<Self> {
        let mut reader = Reader::open(bytes, Content::Ciphertext, key, purpose)?;
        let length = reader.take_size()?;
        Self::from_bytes(reader.rest(), length)
    }
}
