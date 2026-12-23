//! Experiment provenance: a real hash chain over a `PipelineResult`'s
//! actual recorded stage data (`StageResult::detail`, which already
//! describes each stage's real inputs/outputs — the dataset's computed
//! statistics, the real recommended ring dimension, the real decrypted
//! values, ...). Each stage's hash folds in the previous stage's hash, so
//! altering any recorded stage changes every hash after it — genuine
//! tamper-evidence over what's already recorded, not a separate
//! parallel data structure that could drift from the real pipeline.
//!
//! Deliberately additive: doesn't change `PipelineResult`/`StageResult`
//! (already consumed by heip-server's REST API and heip-experiment's
//! resumable-matrix checkpointing) — this computes provenance from data
//! those types already carry.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use crate::pipeline::PipelineResult;

#[derive(Debug, Clone)]
pub struct ProvenanceLink {
    pub stage_name: String,
    pub stage_hash: u64,
    pub chained_hash: u64,
}

/// Computes the hash chain for `result`. `chained_hash[i]` depends on
/// `chained_hash[i-1]` plus stage `i`'s own real content, so it's a real
/// function of the entire history up to that point, not just that one
/// stage in isolation.
pub fn compute_chain(result: &PipelineResult) -> Vec<ProvenanceLink> {
    let mut chain = Vec::with_capacity(result.stages.len());
    let mut running: u64 = 0;
    for stage in &result.stages {
        let mut hasher = DefaultHasher::new();
        stage.name.hash(&mut hasher);
        stage.detail.hash(&mut hasher);
        stage.duration_ns.hash(&mut hasher);
        let stage_hash = hasher.finish();

        let mut chained_hasher = DefaultHasher::new();
        running.hash(&mut chained_hasher);
        stage_hash.hash(&mut chained_hasher);
        running = chained_hasher.finish();

        chain.push(ProvenanceLink {
            stage_name: stage.name.clone(),
            stage_hash,
            chained_hash: running,
        });
    }
    chain
}

/// Recomputes the chain from `result` and checks it against a
/// previously-recorded `chain` — verifies nothing in the stored record
/// was altered after the fact. Real verification, not just re-display:
/// mutate any stage's `detail` and this returns `false` at (and after)
/// that point.
pub fn verify_chain(result: &PipelineResult, recorded: &[ProvenanceLink]) -> bool {
    let recomputed = compute_chain(result);
    recomputed.len() == recorded.len()
        && recomputed
            .iter()
            .zip(recorded)
            .all(|(a, b)| a.chained_hash == b.chained_hash)
}

pub fn render_text(chain: &[ProvenanceLink]) -> String {
    let mut out = String::from(
        "provenance chain (each hash depends on every prior stage's real recorded content):\n",
    );
    for link in chain {
        out.push_str(&format!(
            "  {:<20} stage_hash={:016x} chained_hash={:016x}\n",
            link.stage_name, link.stage_hash, link.chained_hash
        ));
    }
    if let Some(last) = chain.last() {
        out.push_str(&format!("\nfinal chained hash: {:016x} — recompute and compare to detect any after-the-fact edit to this result\n", last.chained_hash));
    }
    out
}
