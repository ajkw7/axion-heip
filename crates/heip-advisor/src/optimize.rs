//! Parameter search-and-rank optimizer: unlike [`crate::recommend`], which
//! returns one deterministic parameter set, this actually constructs and
//! measures several CKKS candidates (varying `scale_mod_size` for precision
//! and, optionally, security level) and ranks them by real, measured
//! ring dimension / ciphertext size / key-gen+encrypt+mul latency — not a
//! guess. BFV/BGV have no comparable per-level precision knob to search
//! over, so they're routed straight to [`crate::recommend`]'s single
//! answer with a note explaining why.

use std::time::Instant;

use heip_core::{
    CkksParams, Context, ContextEstimate, ContextParams, Result, SchemeKind, SecurityLevel,
};

use crate::{TargetSecurityBits, WorkloadRequirements};

#[derive(Debug, Clone)]
pub struct WorkloadSpec {
    pub scheme: SchemeKind,
    pub vector_len: usize,
    pub mult_depth_needed: u32,
    pub target_security: TargetSecurityBits,
    /// Minimum acceptable `scale_mod_size` (CKKS only); candidates below
    /// this are rejected rather than silently scored low.
    pub target_precision_bits: u32,
    /// When true, also measures the next security tier up so the
    /// security/performance tradeoff is visible, not just asserted.
    pub compare_higher_security: bool,
    pub plaintext_modulus: u64,
}

#[derive(Debug, Clone)]
pub struct Candidate {
    pub params: ContextParams,
    pub estimate: Option<ContextEstimate>,
    pub keygen_encrypt_mul_ns: Option<u64>,
    pub scale_mod_size: u32,
    pub score: f64,
    pub rejected: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SearchResult {
    pub candidates: Vec<Candidate>,
    pub best: Option<usize>,
    pub notes: Vec<String>,
}

fn tier_above(t: TargetSecurityBits) -> Option<TargetSecurityBits> {
    match t {
        TargetSecurityBits::Bits128 => Some(TargetSecurityBits::Bits192),
        TargetSecurityBits::Bits192 => Some(TargetSecurityBits::Bits256),
        TargetSecurityBits::Bits256 => None,
    }
}

fn to_level(t: TargetSecurityBits) -> SecurityLevel {
    match t {
        TargetSecurityBits::Bits128 => SecurityLevel::Classic128,
        TargetSecurityBits::Bits192 => SecurityLevel::Classic192,
        TargetSecurityBits::Bits256 => SecurityLevel::Classic256,
    }
}

/// Measures real key-gen + encrypt + mul latency for one candidate context
/// so the "runtime" axis of the ranking is a real timing, not an estimate.
fn measure(params: &ContextParams, vector_len: usize) -> Result<(ContextEstimate, u64)> {
    let mut ctx = Context::new(params.clone())?;
    let start = Instant::now();
    ctx.key_gen()?;
    let values: Vec<f64> = (0..vector_len).map(|i| (i as f64 + 1.0) * 0.1).collect();
    let ct = ctx.encrypt_real(&values)?;
    ctx.mul(&ct, &ct)?;
    let elapsed = start.elapsed();
    Ok((ctx.estimate(), elapsed.as_nanos() as u64))
}

/// Runs the search and returns every candidate attempted (including
/// rejected ones, so the caller can see *why* an option was excluded, not
/// just the winner).
pub fn search(spec: &WorkloadSpec) -> SearchResult {
    let mut notes = Vec::new();

    if spec.scheme != SchemeKind::Ckks {
        let req = WorkloadRequirements {
            scheme: spec.scheme,
            vector_len: spec.vector_len,
            mult_depth_needed: spec.mult_depth_needed,
            target_security: spec.target_security,
            plaintext_modulus: spec.plaintext_modulus,
        };
        notes.push(format!(
            "{:?} has no per-level precision knob to search over (exact integer arithmetic) — routed to the single deterministic recommendation instead",
            spec.scheme
        ));
        let candidate = match crate::recommend(&req) {
            Ok(rec) => Candidate {
                params: rec.params,
                estimate: Some(rec.estimate),
                keygen_encrypt_mul_ns: None,
                scale_mod_size: 0,
                score: 0.0,
                rejected: None,
            },
            Err(e) => Candidate {
                params: ContextParams::Ckks(CkksParams::default()),
                estimate: None,
                keygen_encrypt_mul_ns: None,
                scale_mod_size: 0,
                score: 0.0,
                rejected: Some(format!("{e}")),
            },
        };
        let best = if candidate.rejected.is_none() {
            Some(0)
        } else {
            None
        };
        return SearchResult {
            candidates: vec![candidate],
            best,
            notes,
        };
    }

    let scale_options: Vec<u32> = [40u32, 45, 50, 55, 59]
        .into_iter()
        .filter(|&s| s >= spec.target_precision_bits)
        .collect();
    let scale_options = if scale_options.is_empty() {
        vec![59]
    } else {
        scale_options
    };
    if scale_options.len() == 1 && spec.target_precision_bits > 59 {
        notes.push(format!(
            "target_precision_bits={} exceeds what a single RNS limb can hold in this build (~59 bits); falling back to the largest available (59) — split precision across levels instead",
            spec.target_precision_bits
        ));
    }

    let mut security_tiers = vec![spec.target_security];
    if spec.compare_higher_security {
        if let Some(t) = tier_above(spec.target_security) {
            security_tiers.push(t);
        }
    }

    let batch_size = spec.vector_len.max(2).next_power_of_two() as u32;

    let mut candidates = Vec::new();
    for tier in &security_tiers {
        for &scale_mod_size in &scale_options {
            let params = ContextParams::Ckks(CkksParams {
                mult_depth: spec.mult_depth_needed,
                scale_mod_size,
                batch_size,
                security_level: to_level(*tier),
                ring_dim: 0,
            });
            match measure(&params, spec.vector_len) {
                Ok((estimate, ns)) => candidates.push(Candidate {
                    params,
                    estimate: Some(estimate),
                    keygen_encrypt_mul_ns: Some(ns),
                    scale_mod_size,
                    score: 0.0,
                    rejected: None,
                }),
                Err(e) => candidates.push(Candidate {
                    params,
                    estimate: None,
                    keygen_encrypt_mul_ns: None,
                    scale_mod_size,
                    score: 0.0,
                    rejected: Some(format!("{e}")),
                }),
            }
        }
    }

    let accepted: Vec<usize> = candidates
        .iter()
        .enumerate()
        .filter(|(_, c)| c.rejected.is_none())
        .map(|(i, _)| i)
        .collect();

    if !accepted.is_empty() {
        let max_bytes = accepted
            .iter()
            .filter_map(|&i| candidates[i].estimate.as_ref())
            .map(|e| e.estimated_ciphertext_bytes)
            .max()
            .unwrap_or(1)
            .max(1);
        let max_ns = accepted
            .iter()
            .filter_map(|&i| candidates[i].keygen_encrypt_mul_ns)
            .max()
            .unwrap_or(1)
            .max(1);
        let max_scale = scale_options.iter().copied().max().unwrap_or(1).max(1);

        notes.push(
            "score = 0.3*(1 - size/max_size) + 0.3*(1 - time/max_time) + 0.4*(scale_mod_size/max_scale) — a documented heuristic weighting of measured size/speed against requested precision, not a universal ranking"
                .to_string(),
        );

        for &i in &accepted {
            let c = &candidates[i];
            let est = c.estimate.as_ref().unwrap();
            let ns = c.keygen_encrypt_mul_ns.unwrap();
            let size_score = 1.0 - (est.estimated_ciphertext_bytes as f64 / max_bytes as f64);
            let time_score = 1.0 - (ns as f64 / max_ns as f64);
            let precision_score = c.scale_mod_size as f64 / max_scale as f64;
            candidates[i].score = 0.3 * size_score + 0.3 * time_score + 0.4 * precision_score;
        }
    }

    let best = accepted
        .iter()
        .copied()
        .max_by(|&a, &b| candidates[a].score.total_cmp(&candidates[b].score));

    SearchResult {
        candidates,
        best,
        notes,
    }
}

pub fn render_text(result: &SearchResult) -> String {
    let mut out = String::new();
    out.push_str("candidates (measured, not estimated):\n");
    out.push_str(&format!(
        "{:<10} {:<8} {:<10} {:<12} {:<10} {:<10}\n",
        "security", "scale", "ring_dim", "ct_bytes", "time_us", "score"
    ));
    for c in &result.candidates {
        if let Some(reason) = &c.rejected {
            out.push_str(&format!("  [rejected: {reason}]\n"));
            continue;
        }
        let est = c.estimate.as_ref().unwrap();
        let ns = c.keygen_encrypt_mul_ns.unwrap_or(0);
        out.push_str(&format!(
            "{:<10} {:<8} {:<10} {:<12} {:<10.1} {:<10.3}\n",
            format!("{}-bit", est.security_bits),
            c.scale_mod_size,
            est.ring_dimension,
            est.estimated_ciphertext_bytes,
            ns as f64 / 1000.0,
            c.score
        ));
    }
    if let Some(best) = result.best {
        let c = &result.candidates[best];
        out.push_str(&format!("\nrecommended: {:#?}\n", c.params));
    } else {
        out.push_str("\nno candidate satisfied the constraints\n");
    }
    for n in &result.notes {
        out.push_str(&format!("note: {n}\n"));
    }
    out
}
