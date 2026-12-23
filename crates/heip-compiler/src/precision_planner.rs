//! Precision planner: given a target numerical error, finds the lowest
//! polynomial degree (via `crate::approximate`) that actually achieves it
//! over the requested range — real, measured, not assumed — then
//! recommends real CKKS parameters sized for the resulting depth via
//! `heip_advisor::recommend`.

use heip_advisor::{Recommendation, TargetSecurityBits};
use heip_core::Result;

use crate::approximate::{fit_error, fit_polynomial};

#[derive(Debug, Clone)]
pub struct PrecisionPlan {
    pub degree: u32,
    pub coefficients: Vec<f64>,
    pub achieved_max_error: f64,
    pub target_max_error: f64,
    pub required_mult_depth: u32,
    pub recommendation: Recommendation,
}

/// Tries degree 1, 2, 3, ... (up to `max_degree`) until the fitted
/// polynomial's real measured max error over `[range_low, range_high]`
/// is at or below `target_max_error`, then recommends CKKS parameters
/// for that degree's multiplicative depth (`degree - 1`, matching
/// `heip_ppml::poly::evaluate_encrypted`'s documented cost). Returns
/// `None` if no degree up to `max_degree` achieves the target — an
/// honest "not achievable in this range at this degree budget" signal
/// rather than returning a plan that doesn't meet the request.
pub fn plan(
    target: impl Fn(f64) -> f64,
    range_low: f64,
    range_high: f64,
    target_max_error: f64,
    max_degree: u32,
    target_security: TargetSecurityBits,
) -> Result<Option<PrecisionPlan>> {
    for degree in 1..=max_degree {
        let Some(coeffs) = fit_polynomial(
            &target,
            range_low,
            range_high,
            degree,
            (degree as usize + 1) * 10,
        ) else {
            continue; // singular system at this degree/sample count — skip, try the next degree
        };
        let achieved = fit_error(&coeffs, &target, range_low, range_high, 500);
        if achieved <= target_max_error {
            // heip_ppml::poly::evaluate_encrypted's own doc comment:
            // "costs coeffs.len() - 1 multiplicative levels" — a degree-d
            // polynomial has d+1 coefficients, so this is exactly `degree`
            // levels, not degree-1 (that formula is for a *pure power*
            // x^n via repeated squaring, a different computation — see
            // crate::optimize's binary-exponentiation check for that one).
            let required_mult_depth = degree.max(1);
            let req = heip_advisor::WorkloadRequirements {
                scheme: heip_core::SchemeKind::Ckks,
                vector_len: 2,
                mult_depth_needed: required_mult_depth,
                target_security,
                plaintext_modulus: 0,
            };
            let recommendation = heip_advisor::recommend(&req)?;
            return Ok(Some(PrecisionPlan {
                degree,
                coefficients: coeffs,
                achieved_max_error: achieved,
                target_max_error,
                required_mult_depth,
                recommendation,
            }));
        }
    }
    Ok(None)
}

pub fn render_text(plan: &PrecisionPlan) -> String {
    format!(
        "precision plan: degree={} achieved_max_error={:.3e} (target={:.3e})\n\
         required_mult_depth={}\n\
         recommended parameters: {:#?}\n",
        plan.degree,
        plan.achieved_max_error,
        plan.target_max_error,
        plan.required_mult_depth,
        plan.recommendation.params
    )
}
