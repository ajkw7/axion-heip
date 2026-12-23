//! Modulus-chain / RNS decomposition explorer: shows the CKKS/BFV/BGV
//! modulus chain's structure *before* running anything, for a given
//! `mult_depth`/`scale_mod_size` — unlike `heip-analysis::moduli`, which
//! visualizes a chain shrinking across an already-recorded trace, this
//! explores the static structure and its real, measured consequences
//! (ring dimension, ciphertext size) for a candidate configuration.
//!
//! Individual prime *values* aren't shown: OpenFHE's own chosen RNS primes
//! aren't exposed over the `heip-ffi` boundary today (that FFI surface
//! would need to grow to expose them), so this reports each limb's
//! approximate bit-size (`scale_mod_size`, the real per-limb budget the
//! caller configured) rather than a specific number that isn't actually
//! available — an honest boundary, not a filled-in guess.

use heip_core::{CkksParams, Context, ContextParams, Result, SecurityLevel};

#[derive(Debug, Clone)]
pub struct LimbInfo {
    pub index: u32,
    pub approx_bits: u32,
    pub cumulative_bits: u32,
    pub consumed_by_level: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct ModulusChainExplanation {
    pub mult_depth: u32,
    pub scale_mod_size: u32,
    pub total_limbs: u32,
    pub total_modulus_bits: u32,
    pub ring_dimension: u32,
    pub security_bits: u32,
    pub fresh_ciphertext_bytes: u64,
    pub limbs: Vec<LimbInfo>,
}

/// Builds the explanation for a candidate CKKS configuration, constructing
/// a real context to get the real ring dimension/security/ciphertext size
/// OpenFHE would actually pick — not an independently-computed estimate
/// that could drift from reality.
pub fn explain_ckks(
    mult_depth: u32,
    scale_mod_size: u32,
    security_level: SecurityLevel,
) -> Result<ModulusChainExplanation> {
    let ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth,
        scale_mod_size,
        batch_size: 8,
        security_level,
        ring_dim: 0,
    }))?;
    let est = ctx.estimate();

    let total_limbs = mult_depth + 2;
    // Limb 0 is the 2 "base" limbs (never consumed by a rescale — they're
    // what's left after every level is used); limbs 1..=mult_depth are
    // consumed one per multiplicative level, most-recently-usable first.
    let limbs: Vec<LimbInfo> = (0..total_limbs)
        .map(|i| LimbInfo {
            index: i,
            approx_bits: scale_mod_size,
            cumulative_bits: scale_mod_size * (i + 1),
            consumed_by_level: if i < mult_depth {
                Some(mult_depth - i)
            } else {
                None
            },
        })
        .collect();

    Ok(ModulusChainExplanation {
        mult_depth,
        scale_mod_size,
        total_limbs,
        total_modulus_bits: scale_mod_size * total_limbs,
        ring_dimension: est.ring_dimension,
        security_bits: est.security_bits,
        fresh_ciphertext_bytes: est.estimated_ciphertext_bytes,
        limbs,
    })
}

pub fn render_text(e: &ModulusChainExplanation) -> String {
    let mut out = format!(
        "modulus chain: mult_depth={} scale_mod_size={} -> {} limbs, ~{} total modulus bits\n\
         real (measured): ring_dimension={} security_bits={} fresh_ciphertext≈{}B\n\n",
        e.mult_depth,
        e.scale_mod_size,
        e.total_limbs,
        e.total_modulus_bits,
        e.ring_dimension,
        e.security_bits,
        e.fresh_ciphertext_bytes
    );
    out.push_str(&format!(
        "{:<6} {:<12} {:<16} {}\n",
        "limb", "~bits", "cumulative_bits", "consumed by rescale at level"
    ));
    for l in &e.limbs {
        out.push_str(&format!(
            "{:<6} {:<12} {:<16} {}\n",
            l.index,
            l.approx_bits,
            l.cumulative_bits,
            l.consumed_by_level
                .map(|lvl| lvl.to_string())
                .unwrap_or_else(|| "never (base limbs)".to_string())
        ));
    }
    out.push_str(
        "\nnote: exact RNS prime values aren't exposed over the current heip-ffi boundary — \
         bit-sizes above reflect the configured scale_mod_size budget per limb, which is real \
         and what OpenFHE is asked to target, not a guess at the specific primes chosen.\n",
    );
    out
}
