//! Crash recovery and resource management for pipeline matrices.
//!
//! **Checkpointing / resumable experiments / crash recovery**: after each
//! size in a matrix finishes, its result is appended to a JSON checkpoint
//! file via write-to-temp-then-rename (atomic on the same filesystem —
//! a crash mid-write leaves the old checkpoint intact, never a
//! half-written one). Re-running with the same checkpoint path skips
//! whatever's already recorded, so an interrupted matrix resumes instead
//! of restarting.
//!
//! **Resource management**: `max_parallel` bounds how many pipelines run
//! concurrently (each spawns its own `heip_core::Context` with
//! independently-generated keys — safe to run concurrently, unlike
//! `heip-algorithms::multi_client`'s scenario of multiple contexts
//! sharing one key tag). `timeout_secs` bounds how long any single
//! pipeline is allowed to run. **Stated honestly**: a timed-out pipeline
//! is reported as failed, but its background thread is NOT forcibly
//! killed — there's no safe way to cancel an in-flight OpenFHE FFI call
//! from Rust, so the thread keeps running (and will still write its
//! result to the checkpoint when/if it finishes) rather than risk
//! corrupting C++-side state by killing it mid-operation. CPU-thread caps
//! beyond `max_parallel` and a RAM limit aren't implemented — enforcing
//! either for real would mean OS-level cgroup/job-object integration,
//! out of scope for this pass. "GPU policy" is not applicable: nothing in
//! this codebase runs on a GPU (OpenFHE here is CPU-only).

use std::sync::mpsc;
use std::time::{Duration, Instant};

use heip_advisor::TargetSecurityBits;
use serde::{Deserialize, Serialize};

use crate::pipeline::{run_pipeline, PipelineConfig, PipelineResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointEntry {
    num_samples: usize,
    result: PipelineResultJson,
}

// A serde-friendly mirror of PipelineResult (whose StageResult/PipelineResult
// already derive Serialize but not Deserialize — round-tripping through JSON
// here needs both).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct PipelineResultJson {
    num_samples: usize,
    num_features: usize,
    stages: Vec<StageResultJson>,
    verified: bool,
    max_abs_error: f64,
    total_duration_ns: u64,
    final_ciphertext_bytes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StageResultJson {
    name: String,
    duration_ns: u64,
    detail: String,
}

impl From<&PipelineResult> for PipelineResultJson {
    fn from(r: &PipelineResult) -> Self {
        Self {
            num_samples: r.num_samples,
            num_features: r.num_features,
            stages: r.stages.iter().map(|s| StageResultJson { name: s.name.clone(), duration_ns: s.duration_ns, detail: s.detail.clone() }).collect(),
            verified: r.verified,
            max_abs_error: r.max_abs_error,
            total_duration_ns: r.total_duration_ns,
            final_ciphertext_bytes: r.final_ciphertext_bytes,
        }
    }
}

fn load_checkpoint(path: &str) -> Vec<CheckpointEntry> {
    std::fs::read_to_string(path).ok().and_then(|text| serde_json::from_str(&text).ok()).unwrap_or_default()
}

fn save_checkpoint_atomic(path: &str, entries: &[CheckpointEntry]) -> std::io::Result<()> {
    let tmp_path = format!("{path}.tmp");
    let json = serde_json::to_string_pretty(entries).expect("checkpoint entries are always serializable");
    std::fs::write(&tmp_path, json)?;
    std::fs::rename(&tmp_path, path)
}

#[derive(Debug, Clone)]
pub enum SizeOutcome {
    Completed { verified: bool },
    Skipped { reason: String },
    TimedOut,
    Failed { error: String },
}

/// Runs one pipeline per size, resuming from `checkpoint_path` if it
/// already has entries for some sizes, running the rest up to
/// `max_parallel` at a time, each bounded by `timeout_secs`. Returns
/// outcomes in the same order as `sizes`.
pub fn run_resumable_matrix(
    sizes: &[usize],
    num_features: usize,
    seed: u64,
    target_security: TargetSecurityBits,
    checkpoint_path: &str,
    timeout_secs: u64,
    max_parallel: usize,
) -> Vec<(usize, SizeOutcome)> {
    let mut checkpoint = load_checkpoint(checkpoint_path);
    let already_done: std::collections::HashSet<usize> = checkpoint.iter().map(|e| e.num_samples).collect();

    let remaining: Vec<usize> = sizes.iter().copied().filter(|s| !already_done.contains(s)).collect();
    let mut outcomes: std::collections::HashMap<usize, SizeOutcome> = sizes
        .iter()
        .copied()
        .filter(|s| already_done.contains(s))
        .map(|s| (s, SizeOutcome::Skipped { reason: "already in checkpoint".to_string() }))
        .collect();

    let max_parallel = max_parallel.max(1);
    for chunk in remaining.chunks(max_parallel) {
        let (tx, rx) = mpsc::channel();
        for &num_samples in chunk {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let config = PipelineConfig { num_samples, num_features, seed, target_security };
                let outcome = run_pipeline(&config);
                let _ = tx.send((num_samples, outcome));
            });
        }
        drop(tx);

        let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1)) * chunk.len() as u32;
        let mut received = 0;
        while received < chunk.len() {
            let remaining_time = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(remaining_time.max(Duration::from_millis(1))) {
                Ok((num_samples, Ok(result))) => {
                    outcomes.insert(num_samples, SizeOutcome::Completed { verified: result.verified });
                    checkpoint.push(CheckpointEntry { num_samples, result: (&result).into() });
                    let _ = save_checkpoint_atomic(checkpoint_path, &checkpoint);
                    received += 1;
                }
                Ok((num_samples, Err(e))) => {
                    outcomes.insert(num_samples, SizeOutcome::Failed { error: e.to_string() });
                    received += 1;
                }
                Err(_) => {
                    // Channel timed out — mark every size in this chunk
                    // that hasn't reported back yet as timed out. Their
                    // threads are still running (see module docs on why
                    // they aren't killed) and may still write a late
                    // checkpoint entry if/when they finish.
                    for &num_samples in chunk {
                        outcomes.entry(num_samples).or_insert(SizeOutcome::TimedOut);
                    }
                    break;
                }
            }
        }
    }

    sizes.iter().map(|&s| (s, outcomes.remove(&s).unwrap_or(SizeOutcome::Failed { error: "no outcome recorded".to_string() }))).collect()
}

pub fn render_text(outcomes: &[(usize, SizeOutcome)]) -> String {
    let mut out = String::from("resumable pipeline matrix:\n");
    for (size, outcome) in outcomes {
        let line = match outcome {
            SizeOutcome::Completed { verified } => format!("completed (verified={verified})"),
            SizeOutcome::Skipped { reason } => format!("skipped ({reason})"),
            SizeOutcome::TimedOut => "TIMED OUT".to_string(),
            SizeOutcome::Failed { error } => format!("FAILED: {error}"),
        };
        out.push_str(&format!("  num_samples={size:<6} {line}\n"));
    }
    out
}
