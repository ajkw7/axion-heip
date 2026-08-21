//! Multi-backend abstraction: [`IntegerBackend`] is the common trait both
//! [`OpenfheBfvBackend`] and [`SealBfvBackend`] implement (matching
//! exact-integer BFV surface: encrypt/decrypt/add/mul, no CKKS/rotations
//! — the slice both backends can actually do identically). See
//! [`differential`] for the harness that runs the same workload on both
//! and compares them.
//!
//! HElib and Lattigo are not implemented here. HElib's build is
//! substantially more fragile than SEAL's (more transitive dependencies,
//! historically finicky CMake); Lattigo is Go, and this environment has
//! no Go toolchain installed (`apt-get install golang-go` needs sudo,
//! which needs a password this session doesn't have — see the note in
//! the project's own session history). Both are real, honest gaps, not
//! silently dropped: a third/fourth `IntegerBackend` impl is exactly
//! where either would plug in if that toolchain becomes available.

pub mod differential;

use heip_core::{Context, ContextParams, IntSchemeParams, Preset};

pub trait IntegerBackend {
    type Ciphertext;

    fn name(&self) -> &'static str;
    fn key_gen(&mut self) -> Result<(), String>;
    fn encrypt(&self, values: &[i64]) -> Result<Self::Ciphertext, String>;
    fn decrypt(&self, ct: &Self::Ciphertext, len: usize) -> Result<Vec<i64>, String>;
    fn add(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String>;
    fn mul(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String>;
    fn ciphertext_size_bytes(&self, ct: &Self::Ciphertext) -> usize;
}

pub struct OpenfheBfvBackend {
    ctx: Context,
}

impl OpenfheBfvBackend {
    pub fn new(plaintext_modulus: u64, mult_depth: u32) -> Result<Self, String> {
        let ctx = Context::new(ContextParams::Bfv(IntSchemeParams { plaintext_modulus, mult_depth, ..Preset::Balanced.int_scheme() })).map_err(|e| e.to_string())?;
        Ok(Self { ctx })
    }
}

impl IntegerBackend for OpenfheBfvBackend {
    type Ciphertext = heip_core::Ciphertext;

    fn name(&self) -> &'static str {
        "openfhe-bfv"
    }
    fn key_gen(&mut self) -> Result<(), String> {
        self.ctx.key_gen().map_err(|e| e.to_string())
    }
    fn encrypt(&self, values: &[i64]) -> Result<Self::Ciphertext, String> {
        self.ctx.encrypt_int(values).map_err(|e| e.to_string())
    }
    fn decrypt(&self, ct: &Self::Ciphertext, _len: usize) -> Result<Vec<i64>, String> {
        self.ctx.decrypt_int(ct).map_err(|e| e.to_string())
    }
    fn add(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String> {
        self.ctx.add(a, b).map_err(|e| e.to_string())
    }
    fn mul(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String> {
        self.ctx.mul(a, b).map_err(|e| e.to_string())
    }
    fn ciphertext_size_bytes(&self, ct: &Self::Ciphertext) -> usize {
        ct.serialized_size().unwrap_or(0)
    }
}

pub struct SealBfvBackend {
    ctx: cxx::UniquePtr<heip_seal_ffi::ffi::SealContext>,
}

impl SealBfvBackend {
    pub fn new(plaintext_modulus_bits: u32, poly_modulus_degree: u32) -> Result<Self, String> {
        let ctx = heip_seal_ffi::ffi::make_bfv_context(plaintext_modulus_bits, poly_modulus_degree).map_err(|e| e.to_string())?;
        Ok(Self { ctx })
    }

    /// SEAL-specific: noise budget remaining (bits). Not part of
    /// `IntegerBackend` since OpenFHE has no directly equivalent primitive
    /// exposed over `heip-ffi` (it tracks RNS *level*, a different, only
    /// loosely comparable concept) — see `differential`'s doc comment for
    /// how the two get compared anyway.
    pub fn invariant_noise_budget(&self, ct: &heip_seal_ffi::ffi::SealCiphertext) -> Result<i32, String> {
        self.ctx.invariant_noise_budget(ct).map_err(|e| e.to_string())
    }
}

impl IntegerBackend for SealBfvBackend {
    type Ciphertext = cxx::UniquePtr<heip_seal_ffi::ffi::SealCiphertext>;

    fn name(&self) -> &'static str {
        "seal-bfv"
    }
    fn key_gen(&mut self) -> Result<(), String> {
        self.ctx.pin_mut().key_gen().map_err(|e| e.to_string())
    }
    fn encrypt(&self, values: &[i64]) -> Result<Self::Ciphertext, String> {
        self.ctx.encrypt_int(values).map_err(|e| e.to_string())
    }
    fn decrypt(&self, ct: &Self::Ciphertext, len: usize) -> Result<Vec<i64>, String> {
        self.ctx.decrypt_int(ct, len).map_err(|e| e.to_string())
    }
    fn add(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String> {
        self.ctx.add(a, b).map_err(|e| e.to_string())
    }
    fn mul(&self, a: &Self::Ciphertext, b: &Self::Ciphertext) -> Result<Self::Ciphertext, String> {
        self.ctx.mul(a, b).map_err(|e| e.to_string())
    }
    fn ciphertext_size_bytes(&self, ct: &Self::Ciphertext) -> usize {
        heip_seal_ffi::ffi::ciphertext_serialized_size(ct)
    }
}
