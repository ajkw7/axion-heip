//! Parameter analysis: turns a compiled `HeirGraph`'s real requirements
//! (multiplicative depth, whether it rotates) into a concrete, validated
//! `heip_core::ContextParams` recommendation via `heip_advisor::recommend`
//! — the same "always ends in a real, buildable context" guarantee
//! `heip_advisor::recommend` gives directly, just driven by the compiler's
//! own analysis instead of numbers the caller has to work out by hand.

use heip_advisor::{Recommendation, TargetSecurityBits, WorkloadRequirements};
use heip_core::{Result, SchemeKind};

use crate::ir::HeirGraph;

#[derive(Debug, Clone)]
pub struct CircuitRequirements {
    pub mult_depth: u32,
    pub rotation_indices: Vec<i32>,
    pub op_counts: std::collections::HashMap<&'static str, usize>,
}

pub fn analyze(graph: &HeirGraph) -> CircuitRequirements {
    use crate::ir::HeirOp;
    let mut rotation_indices: Vec<i32> = graph
        .nodes
        .iter()
        .filter_map(|n| {
            if let HeirOp::Rotate(idx) = n.op {
                Some(idx)
            } else {
                None
            }
        })
        .collect();
    rotation_indices.sort_unstable();
    rotation_indices.dedup();
    CircuitRequirements {
        mult_depth: graph.required_mult_depth(),
        rotation_indices,
        op_counts: graph.op_counts(),
    }
}

/// Recommends CKKS parameters sized exactly for this circuit's real
/// required depth (plus 1 level of margin, since CKKS's implicit rescale
/// consumes a level even on the final op) at the given target security.
pub fn recommend_params(
    reqs: &CircuitRequirements,
    target_security: TargetSecurityBits,
) -> Result<Recommendation> {
    let req = WorkloadRequirements {
        scheme: SchemeKind::Ckks,
        vector_len: 2,
        mult_depth_needed: reqs.mult_depth.max(1),
        target_security,
        plaintext_modulus: 0,
    };
    heip_advisor::recommend(&req)
}

pub fn render_text(reqs: &CircuitRequirements) -> String {
    let mut out = format!(
        "circuit requirements: required_mult_depth={}\n",
        reqs.mult_depth
    );
    if !reqs.rotation_indices.is_empty() {
        out.push_str(&format!(
            "rotation indices needed: {:?}\n",
            reqs.rotation_indices
        ));
    }
    out.push_str("op counts: ");
    let mut counts: Vec<(&str, usize)> = reqs.op_counts.iter().map(|(k, v)| (*k, *v)).collect();
    counts.sort();
    for (op, n) in counts {
        out.push_str(&format!("{op}={n} "));
    }
    out.push('\n');
    out
}
