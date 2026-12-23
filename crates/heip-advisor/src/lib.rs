//! Parameter recommendation engine: given workload requirements (vector
//! size, multiplicative depth, target security), recommends BFV/BGV/CKKS
//! context parameters and validates them by actually constructing the
//! context — a recommendation here always ends in a real, buildable
//! `heip_core::Context`, not just a heuristic guess.

use heip_core::{
    CkksParams, Context, ContextEstimate, ContextParams, IntSchemeParams, Result, SchemeKind,
    SecurityLevel,
};

pub mod bootstrap_explorer;
pub mod capabilities;
pub mod modulus_explorer;
pub mod operation_docs;
pub mod optimize;
pub mod privacy_budget;
pub mod relin_explorer;
pub mod security_lab;
pub mod sweep;
pub mod validate;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetSecurityBits {
    Bits128,
    Bits192,
    Bits256,
}

impl TargetSecurityBits {
    fn to_level(self) -> SecurityLevel {
        match self {
            TargetSecurityBits::Bits128 => SecurityLevel::Classic128,
            TargetSecurityBits::Bits192 => SecurityLevel::Classic192,
            TargetSecurityBits::Bits256 => SecurityLevel::Classic256,
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkloadRequirements {
    pub scheme: SchemeKind,
    pub vector_len: usize,
    pub mult_depth_needed: u32,
    pub target_security: TargetSecurityBits,
    /// BFV/BGV only; ignored for CKKS. Defaults to 65537 (an NTT-friendly
    /// prime) if left at 0.
    pub plaintext_modulus: u64,
}

#[derive(Debug, Clone)]
pub struct Recommendation {
    pub params: ContextParams,
    pub estimate: ContextEstimate,
    pub notes: Vec<String>,
}

/// Multiplicative depth eats into per-level scale precision, so deeper
/// circuits get a smaller `scale_mod_size` to keep the RNS modulus chain
/// (`mult_depth + 2` limbs) from growing unreasonably large — a coarse
/// rule of thumb, not a precision guarantee (see `heip-analysis`'s
/// estimated-precision tracking for a per-step view of the actual cost).
fn recommend_scale_mod_size(mult_depth: u32) -> u32 {
    if mult_depth <= 5 {
        50
    } else if mult_depth <= 10 {
        45
    } else {
        40
    }
}

/// Builds and validates a recommendation, erroring only if the resulting
/// parameters genuinely fail to construct a context (bad combination of
/// depth/security/ring dimension) — never returns unvalidated guesses.
pub fn recommend(req: &WorkloadRequirements) -> Result<Recommendation> {
    let mut notes = Vec::new();
    let security_level = req.target_security.to_level();

    let params = match req.scheme {
        SchemeKind::Ckks => {
            let batch_size = req.vector_len.max(2).next_power_of_two() as u32;
            if batch_size as usize != req.vector_len {
                notes.push(format!(
                    "vector_len {} rounded up to batch_size {batch_size} (CKKS packs into a power-of-two slot count)",
                    req.vector_len
                ));
            }
            let scale_mod_size = recommend_scale_mod_size(req.mult_depth_needed);
            notes.push(format!(
                "scale_mod_size={scale_mod_size} chosen for mult_depth={}; lower depth could afford a larger scale_mod_size for more precision per level",
                req.mult_depth_needed
            ));
            ContextParams::Ckks(CkksParams {
                mult_depth: req.mult_depth_needed,
                scale_mod_size,
                batch_size,
                security_level,
                ring_dim: 0,
            })
        }
        SchemeKind::Bfv | SchemeKind::Bgv => {
            let plaintext_modulus = if req.plaintext_modulus == 0 {
                65537
            } else {
                req.plaintext_modulus
            };
            if req.plaintext_modulus == 0 {
                notes.push("plaintext_modulus defaulted to 65537 (NTT-friendly prime)".to_string());
            }
            let int_params = IntSchemeParams {
                plaintext_modulus,
                mult_depth: req.mult_depth_needed,
                security_level,
                ring_dim: 0,
            };
            if req.scheme == SchemeKind::Bfv {
                ContextParams::Bfv(int_params)
            } else {
                ContextParams::Bgv(int_params)
            }
        }
    };

    let ctx = Context::new(params.clone())?;
    let estimate = ctx.estimate();
    notes.push(format!(
        "validated: ring_dimension={}, est. fresh ciphertext ≈ {} bytes",
        estimate.ring_dimension, estimate.estimated_ciphertext_bytes
    ));

    Ok(Recommendation {
        params,
        estimate,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommend_ckks_produces_a_buildable_context() {
        let req = WorkloadRequirements {
            scheme: SchemeKind::Ckks,
            vector_len: 8,
            mult_depth_needed: 3,
            target_security: TargetSecurityBits::Bits128,
            plaintext_modulus: 0,
        };
        let rec = recommend(&req).expect("recommendation must construct a valid context");
        assert_eq!(rec.estimate.mult_depth, 3);
        assert_eq!(rec.estimate.security_bits, 128);
    }

    #[test]
    fn optimize_search_finds_a_best_candidate() {
        let spec = optimize::WorkloadSpec {
            scheme: SchemeKind::Ckks,
            vector_len: 4,
            mult_depth_needed: 2,
            target_security: TargetSecurityBits::Bits128,
            target_precision_bits: 0,
            compare_higher_security: false,
            plaintext_modulus: 0,
        };
        let result = optimize::search(&spec);
        assert!(
            result.best.is_some(),
            "expected at least one accepted candidate"
        );
    }

    #[test]
    fn security_lab_flags_low_security() {
        let params = ContextParams::Ckks(CkksParams {
            security_level: SecurityLevel::Classic128,
            ..CkksParams::default()
        });
        let findings = security_lab::analyze(&params);
        assert!(
            findings
                .iter()
                .any(|f| f.domain == security_lab::Domain::Cryptographic),
            "expected at least one cryptographic-domain finding"
        );
    }
}
