//! Formal correctness layer: property-based tests over real
//! `heip_core::Context` operations (`tests/properties.rs`), randomized
//! circuit and parameter generation (`randomized.rs`), and pure/cheap
//! `proptest`-driven structural properties of the HE compiler
//! (`tests/compiler_properties.rs`). Cross-version compatibility testing
//! (checking two different installed OpenFHE versions produce compatible
//! serialized ciphertexts) is explicitly NOT included here — it would
//! need multiple OpenFHE builds installed side by side, which this
//! environment doesn't have; faking that comparison would be worse than
//! omitting it.

pub mod randomized;

/// splitmix64: the same dependency-free deterministic generator used
/// elsewhere in HEIP (`heip-bench::ml`, `heip-experiment::dataset`) for
/// reproducible pseudo-random sequences without pulling in `rand`.
pub fn splitmix64_unit(seed: u64, index: u64) -> f64 {
    let mut z = seed.wrapping_add(index.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z >> 11) as f64 / (1u64 << 53) as f64
}

/// A value in `[low, high)` from `splitmix64_unit`.
pub fn splitmix64_range(seed: u64, index: u64, low: f64, high: f64) -> f64 {
    low + splitmix64_unit(seed, index) * (high - low)
}
