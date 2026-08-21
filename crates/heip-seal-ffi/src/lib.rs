//! Low-level cxx-bridge FFI surface over Microsoft SEAL (BFV only).
//!
//! Deliberately minimal, mirroring only the slice of `heip-ffi`'s surface
//! `heip-backend`'s differential-testing harness actually needs: context
//! creation, key gen, integer encrypt/decrypt, add, multiply. No CKKS/BGV,
//! no rotations, no key serialization — SEAL is here to be a second real
//! implementation to differentially test against, not a second full
//! backend with parity on every feature.

#[cxx::bridge(namespace = "heip_seal")]
pub mod ffi {
    unsafe extern "C++" {
        include!("heip-seal-ffi/cpp/shim.h");

        type SealContext;
        type SealCiphertext;

        fn make_bfv_context(plaintext_modulus_bits: u32, poly_modulus_degree: u32) -> Result<UniquePtr<SealContext>>;

        fn key_gen(self: Pin<&mut SealContext>) -> Result<()>;
        fn poly_modulus_degree(self: &SealContext) -> u32;

        fn encrypt_int(self: &SealContext, values: &[i64]) -> Result<UniquePtr<SealCiphertext>>;
        fn decrypt_int(self: &SealContext, ct: &SealCiphertext, length: usize) -> Result<Vec<i64>>;

        fn add(self: &SealContext, a: &SealCiphertext, b: &SealCiphertext) -> Result<UniquePtr<SealCiphertext>>;
        fn mul(self: &SealContext, a: &SealCiphertext, b: &SealCiphertext) -> Result<UniquePtr<SealCiphertext>>;
        fn invariant_noise_budget(self: &SealContext, ct: &SealCiphertext) -> Result<i32>;

        fn ciphertext_serialized_size(ct: &SealCiphertext) -> usize;
    }
}

unsafe impl Send for ffi::SealContext {}
unsafe impl Send for ffi::SealCiphertext {}
