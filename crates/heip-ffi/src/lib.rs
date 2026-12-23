//! Low-level cxx-bridge FFI surface over OpenFHE.
//!
//! This crate intentionally exposes a thin, scheme-agnostic surface
//! (context creation, key gen, encrypt/decrypt, arithmetic, rotation).
//! Higher-level ergonomics and validation live in `heip-core`.
//!
//! Every operation that OpenFHE can throw on (bad parameters, missing
//! rotation keys, exceeding multiplicative depth, ...) is declared to
//! return `Result<_>` so cxx catches the C++ exception at the boundary
//! and turns it into a Rust `Err` instead of aborting the process.

#[cxx::bridge(namespace = "heip")]
pub mod ffi {
    unsafe extern "C++" {
        include!("heip-ffi/cpp/shim.h");

        type HeContext;
        type HeCiphertext;

        fn make_ckks_context(
            mult_depth: u32,
            scale_mod_size: u32,
            batch_size: u32,
            security_level: u32,
            ring_dim: u32,
        ) -> Result<UniquePtr<HeContext>>;

        fn make_bfv_context(
            plaintext_modulus: u64,
            mult_depth: u32,
            security_level: u32,
            ring_dim: u32,
        ) -> Result<UniquePtr<HeContext>>;

        fn make_bgv_context(
            plaintext_modulus: u64,
            mult_depth: u32,
            security_level: u32,
            ring_dim: u32,
        ) -> Result<UniquePtr<HeContext>>;

        fn make_ckks_bootstrap_context(
            levels_available_after_bootstrap: u32,
            level_budget: &[u32],
            security_level: u32,
            ring_dim: u32,
        ) -> Result<UniquePtr<HeContext>>;

        fn key_gen(self: Pin<&mut HeContext>) -> Result<()>;
        fn gen_rotation_keys(self: Pin<&mut HeContext>, indices: &[i32]) -> Result<()>;

        /// 0 = CKKS, 1 = BFV, 2 = BGV. See `heip_core::SchemeKind` for the
        /// typed wrapper; kept as a plain integer here so this crate's
        /// shim header never has to see cxx's shared-type codegen (which
        /// is emitted *after* the `include!` line, not before it).
        fn scheme_id(self: &HeContext) -> u8;
        fn ring_dimension(self: &HeContext) -> u32;
        fn mult_depth(self: &HeContext) -> u32;
        fn batch_size(self: &HeContext) -> u32;

        fn encrypt_real(self: &HeContext, values: &[f64]) -> Result<UniquePtr<HeCiphertext>>;
        fn encrypt_int(self: &HeContext, values: &[i64]) -> Result<UniquePtr<HeCiphertext>>;
        fn decrypt_real(self: &HeContext, ct: &HeCiphertext, length: usize) -> Result<Vec<f64>>;
        fn decrypt_int(self: &HeContext, ct: &HeCiphertext, length: usize) -> Result<Vec<i64>>;

        fn add(
            self: &HeContext,
            a: &HeCiphertext,
            b: &HeCiphertext,
        ) -> Result<UniquePtr<HeCiphertext>>;
        fn sub(
            self: &HeContext,
            a: &HeCiphertext,
            b: &HeCiphertext,
        ) -> Result<UniquePtr<HeCiphertext>>;
        fn mul(
            self: &HeContext,
            a: &HeCiphertext,
            b: &HeCiphertext,
        ) -> Result<UniquePtr<HeCiphertext>>;
        fn mul_scalar_real(
            self: &HeContext,
            a: &HeCiphertext,
            scalar: f64,
        ) -> Result<UniquePtr<HeCiphertext>>;
        fn mul_scalar_int(
            self: &HeContext,
            a: &HeCiphertext,
            scalar: i64,
        ) -> Result<UniquePtr<HeCiphertext>>;
        fn rotate(
            self: &HeContext,
            a: &HeCiphertext,
            index: i32,
        ) -> Result<UniquePtr<HeCiphertext>>;
        /// Packed inner product; meaningful only in slot 0 (decrypt with
        /// length 1). Requires key_gen() to have run.
        fn dot_product(
            self: &HeContext,
            a: &HeCiphertext,
            b: &HeCiphertext,
        ) -> Result<UniquePtr<HeCiphertext>>;

        /// A bootstrap-capable ciphertext must have been encrypted under a
        /// context built by `make_ckks_bootstrap_context`, which also
        /// arranges for `key_gen` to run `EvalBootstrapKeyGen`.
        fn bootstrap(self: &HeContext, a: &HeCiphertext) -> Result<UniquePtr<HeCiphertext>>;

        // --- Serialization ---
        // Context/public/secret key blobs are plain object serialization.
        // Eval-mult/rotation key blobs go through OpenFHE's process-global
        // key registry, scoped to this context's own key tag.
        fn serialize_context(self: &HeContext) -> Result<Vec<u8>>;
        fn serialize_public_key(self: &HeContext) -> Result<Vec<u8>>;
        fn serialize_secret_key(self: &HeContext) -> Result<Vec<u8>>;
        fn serialize_eval_mult_key(self: &HeContext) -> Result<Vec<u8>>;
        fn serialize_eval_rotation_keys(self: &HeContext) -> Result<Vec<u8>>;

        /// Reconstructs a context from serialized parts. Pass empty
        /// slices for any key material that wasn't saved/isn't wanted
        /// (e.g. no secret_key_bytes for a "server" that should never
        /// see it).
        #[allow(clippy::too_many_arguments)]
        fn deserialize_context_bundle(
            context_bytes: &[u8],
            public_key_bytes: &[u8],
            secret_key_bytes: &[u8],
            eval_mult_key_bytes: &[u8],
            eval_rotation_key_bytes: &[u8],
            scheme_id: u8,
            mult_depth: u32,
        ) -> Result<UniquePtr<HeContext>>;

        fn ciphertext_level(ct: &HeCiphertext) -> u32;
        fn ciphertext_serialized_size(ct: &HeCiphertext) -> Result<usize>;
        fn serialize_ciphertext(ct: &HeCiphertext) -> Result<Vec<u8>>;
        fn deserialize_ciphertext(bytes: &[u8]) -> Result<UniquePtr<HeCiphertext>>;
    }
}

// SAFETY: every heip-ffi operation that touches shared C++ state (context
// creation, key gen, arithmetic, (de)serialization — see shim.cpp) takes
// a single process-wide mutex internally, precisely because OpenFHE's own
// registries aren't thread-safe. That makes it sound to *move* an
// HeContext/HeCiphertext to another thread, which is what callers like
// heip-gui need (crypto ops run tens to hundreds of ms and must not block
// a UI thread). It is NOT sound to alias one from multiple threads
// without synchronization beyond that internal mutex — e.g. two threads
// must not both hold `&HeContext` and call methods on it concurrently
// expecting independent results; callers needing that should hold it
// behind a `Mutex` themselves (as heip-gui does), which this Send impl
// makes possible without also claiming Sync.
unsafe impl Send for ffi::HeContext {}
unsafe impl Send for ffi::HeCiphertext {}
