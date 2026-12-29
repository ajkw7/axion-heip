//! Crash recovery and resource management for pipeline matrices.
//!
//! **Checkpointing / resumable experiments / crash recovery**: after each
//! size in a matrix finishes, its result is appended to a JSON checkpoint
//! file via write-to-temp-then-rename (atomic on the same filesystem —
//! a crash mid-write leaves the old checkpoint intact, never a
//! half-written one). Re-running with the same checkpoint path skips
//! whatever's already recorded for the same settings, so an interrupted
//! matrix resumes instead of restarting. Entries for other settings, and
//! those of older versions, which didn't record them, stay in the file but
//! aren't used. If the file can't be read, nothing is run and it is left alone.
//!
//! **Resource management**: `max_parallel` bounds how many pipelines run
//! concurrently. An OpenFHE call can't be interrupted, so each pipeline
//! runs in a process of its own (see `heip_worker`), which is killed once
//! `timeout_secs` have passed for it. The program that runs a matrix has to
//! call [`serve_if_worker`] first thing in its `main`. CPU-thread caps
//! beyond `max_parallel` and a RAM limit aren't implemented — enforcing
//! either for real would mean OS-level cgroup/job-object integration,
//! out of scope for this pass. "GPU policy" is not applicable: nothing in
//! this codebase runs on a GPU (OpenFHE here is CPU-only).

use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use heip_advisor::TargetSecurityBits;
use heip_worker::{CallError, Worker};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::pipeline::{run_pipeline, PipelineConfig, PipelineResult};

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CheckpointEntry {
    num_samples: usize,
    /// The [`request`] this is the result of. Older versions didn't store it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    settings: Option<Value>,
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
            stages: r
                .stages
                .iter()
                .map(|s| StageResultJson {
                    name: s.name.clone(),
                    duration_ns: s.duration_ns,
                    detail: s.detail.clone(),
                })
                .collect(),
            verified: r.verified,
            max_abs_error: r.max_abs_error,
            total_duration_ns: r.total_duration_ns,
            final_ciphertext_bytes: r.final_ciphertext_bytes,
        }
    }
}

/// The entries of a checkpoint file. None are there if there is no file.
fn load_checkpoint(path: &str) -> Result<Vec<CheckpointEntry>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e.to_string()),
    }
}

fn save_checkpoint_atomic(path: &str, entries: &[CheckpointEntry]) -> std::io::Result<()> {
    let tmp_path = format!("{path}.tmp");
    let json =
        serde_json::to_string_pretty(entries).expect("checkpoint entries are always serializable");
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

/// Makes this process run a pipeline for [`run_resumable_matrix`], if that is
/// what it was started for. Otherwise it returns at once.
pub fn serve_if_worker() {
    if std::env::args().nth(1).as_deref() == Some(heip_worker::WORKER_ARG) {
        heip_worker::serve(|request| answer(&request));
    }
}

fn answer(request: &Value) -> Value {
    let result =
        parse_request(request).and_then(|config| run_pipeline(&config).map_err(|e| e.to_string()));
    match result {
        Ok(result) => json!({ "ok": PipelineResultJson::from(&result) }),
        Err(error) => json!({ "error": error }),
    }
}

fn request(config: &PipelineConfig) -> Value {
    let security = match config.target_security {
        TargetSecurityBits::Bits128 => 128,
        TargetSecurityBits::Bits192 => 192,
        TargetSecurityBits::Bits256 => 256,
    };
    json!({ "num_samples": config.num_samples, "num_features": config.num_features, "seed": config.seed, "security": security })
}

fn parse_request(request: &Value) -> Result<PipelineConfig, String> {
    let number = |name: &str| {
        request[name]
            .as_u64()
            .ok_or_else(|| format!("missing {name}"))
    };
    let size =
        |name: &str| number(name).and_then(|n| usize::try_from(n).map_err(|e| e.to_string()));
    let target_security = match number("security")? {
        128 => TargetSecurityBits::Bits128,
        192 => TargetSecurityBits::Bits192,
        256 => TargetSecurityBits::Bits256,
        other => return Err(format!("unknown security level {other}")),
    };
    Ok(PipelineConfig {
        num_samples: size("num_samples")?,
        num_features: size("num_features")?,
        seed: number("seed")?,
        target_security,
    })
}

/// Runs one pipeline in a new process, which is gone when this returns.
fn run_in_worker(
    command: std::io::Result<Command>,
    request: &Value,
    limit: Duration,
) -> Result<PipelineResultJson, SizeOutcome> {
    let failed = |error: String| SizeOutcome::Failed { error };
    let mut worker = command
        .and_then(Worker::spawn)
        .map_err(|e| failed(format!("can't start a process: {e}")))?;
    let mut reply = worker.call(request, limit, || false).map_err(|e| match e {
        CallError::TimedOut => SizeOutcome::TimedOut,
        CallError::Abandoned => failed("the pipeline was stopped".to_string()),
        CallError::Failed(how) => failed(format!("the pipeline ended unexpectedly: {how}")),
    })?;
    if let Some(error) = reply["error"].as_str() {
        return Err(failed(error.to_string()));
    }
    serde_json::from_value(reply["ok"].take()).map_err(|e| failed(format!("invalid result: {e}")))
}

/// Runs one pipeline per size, resuming from `checkpoint_path` if it
/// already has entries for some sizes with the same settings, running the rest up to
/// `max_parallel` at a time, each for at most `timeout_secs`. Returns
/// outcomes in the same order as `sizes`. If `checkpoint_path` exists but
/// can't be read, every size fails without being run. Needs [`serve_if_worker`] in the
/// program's `main`.
pub fn run_resumable_matrix(
    sizes: &[usize],
    num_features: usize,
    seed: u64,
    target_security: TargetSecurityBits,
    checkpoint_path: &str,
    timeout_secs: u64,
    max_parallel: usize,
) -> Vec<(usize, SizeOutcome)> {
    let limit = Duration::from_secs(timeout_secs.max(1));
    let settings = |num_samples| {
        request(&PipelineConfig {
            num_samples,
            num_features,
            seed,
            target_security,
        })
    };
    run_matrix(sizes, settings, checkpoint_path, max_parallel, |request| {
        run_in_worker(heip_worker::this_program(), request, limit)
    })
}

fn run_matrix(
    sizes: &[usize],
    settings: impl Fn(usize) -> Value + Sync,
    checkpoint_path: &str,
    max_parallel: usize,
    run: impl Fn(&Value) -> Result<PipelineResultJson, SizeOutcome> + Sync,
) -> Vec<(usize, SizeOutcome)> {
    let mut checkpoint = match load_checkpoint(checkpoint_path) {
        Ok(entries) => entries,
        Err(e) => {
            // Going on would replace the file.
            let error = format!("can't read the checkpoint {checkpoint_path}: {e}");
            let failed = SizeOutcome::Failed { error };
            return sizes.iter().map(|&s| (s, failed.clone())).collect();
        }
    };
    let unknown = checkpoint.iter().filter(|e| e.settings.is_none()).count();
    if unknown > 0 {
        eprintln!("{unknown} entries of the checkpoint {checkpoint_path} are not used, because they don't say which settings they were made with");
    }
    let mut outcomes: std::collections::HashMap<usize, SizeOutcome> = checkpoint
        .iter()
        .filter(|e| e.settings == Some(settings(e.num_samples)))
        .map(|e| {
            (
                e.num_samples,
                SizeOutcome::Skipped {
                    reason: "already in checkpoint".to_string(),
                },
            )
        })
        .collect();
    let mut remaining: Vec<usize> = Vec::new();
    for &size in sizes {
        if !outcomes.contains_key(&size) && !remaining.contains(&size) {
            remaining.push(size);
        }
    }

    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for _ in 0..max_parallel.clamp(1, remaining.len().max(1)) {
            let (tx, next, remaining) = (tx.clone(), &next, &remaining);
            let (settings, run) = (&settings, &run);
            scope.spawn(move || {
                while let Some(&num_samples) = remaining.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let _ = tx.send((num_samples, run(&settings(num_samples))));
                }
            });
        }
        drop(tx);
        for (num_samples, result) in rx {
            let outcome = match result {
                Ok(result) => {
                    let verified = result.verified;
                    checkpoint.push(CheckpointEntry {
                        num_samples,
                        settings: Some(settings(num_samples)),
                        result,
                    });
                    if let Err(e) = save_checkpoint_atomic(checkpoint_path, &checkpoint) {
                        eprintln!("can't save the checkpoint {checkpoint_path}: {e}");
                    }
                    SizeOutcome::Completed { verified }
                }
                Err(outcome) => outcome,
            };
            outcomes.insert(num_samples, outcome);
        }
    });

    sizes
        .iter()
        .map(|&s| {
            (
                s,
                outcomes.get(&s).cloned().unwrap_or(SizeOutcome::Failed {
                    error: "no outcome recorded".to_string(),
                }),
            )
        })
        .collect()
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

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use super::*;

    const ROLE: &str = "HEIP_TEST_MATRIX_ROLE";

    /// Not a test: what the processes started by the tests below run.
    #[test]
    fn other_process() {
        match std::env::var(ROLE).as_deref() {
            Ok("pipeline") => heip_worker::serve(|request| answer(&request)),
            // Like an OpenFHE call that never returns.
            Ok("hang") => heip_worker::serve(|_| loop {
                std::hint::spin_loop();
            }),
            _ => {}
        }
    }

    fn start(role: &str) -> std::io::Result<Command> {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["--exact", "resilience::tests::other_process", "--nocapture"])
            .env(ROLE, role);
        Ok(command)
    }

    fn config(num_samples: usize) -> PipelineConfig {
        PipelineConfig {
            num_samples,
            num_features: 2,
            seed: 1,
            target_security: TargetSecurityBits::Bits128,
        }
    }

    fn checkpoint(name: &str) -> String {
        let path =
            std::env::temp_dir().join(format!("heip-matrix-{name}-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        path.to_string_lossy().into_owned()
    }

    #[test]
    fn a_timed_out_size_is_stopped_and_the_others_are_kept() {
        let path = checkpoint("timeout");
        let run = |hanging: Option<usize>| {
            let settings = |n| request(&config(n));
            run_matrix(&[2, 3, 4, 2], settings, &path, 2, |request| {
                let hangs = hanging.is_some_and(|n| request["num_samples"] == n);
                let (role, limit) = if hangs {
                    ("hang", 1)
                } else {
                    ("pipeline", 120)
                };
                run_in_worker(start(role), request, Duration::from_secs(limit))
            })
        };
        let begin = Instant::now();
        let outcomes = run(Some(3));
        assert!(
            begin.elapsed() < Duration::from_secs(100),
            "the hanging process was waited for"
        );
        assert_eq!(
            outcomes.iter().map(|(size, _)| *size).collect::<Vec<_>>(),
            [2, 3, 4, 2]
        );
        assert!(
            matches!(outcomes[0].1, SizeOutcome::Completed { verified: true }),
            "{outcomes:?}"
        );
        assert!(
            matches!(outcomes[1].1, SizeOutcome::TimedOut),
            "{outcomes:?}"
        );
        assert!(
            matches!(outcomes[2].1, SizeOutcome::Completed { verified: true }),
            "{outcomes:?}"
        );

        // Only the size that was stopped is run again.
        let outcomes = run(None);
        assert!(
            matches!(outcomes[0].1, SizeOutcome::Skipped { .. }),
            "{outcomes:?}"
        );
        assert!(
            matches!(outcomes[1].1, SizeOutcome::Completed { verified: true }),
            "{outcomes:?}"
        );
        let _ = std::fs::remove_file(&path);
    }

    fn result(request: &Value) -> PipelineResultJson {
        PipelineResultJson {
            num_samples: request["num_samples"].as_u64().unwrap() as usize,
            num_features: request["num_features"].as_u64().unwrap() as usize,
            stages: Vec::new(),
            verified: true,
            max_abs_error: 0.0,
            total_duration_ns: 1,
            final_ciphertext_bytes: 1,
        }
    }

    /// Runs sizes 2 and 3 without a real pipeline. Returns which were run.
    fn sizes_run(path: &str, config: &PipelineConfig) -> Vec<bool> {
        let settings = |num_samples| {
            request(&PipelineConfig {
                num_samples,
                num_features: config.num_features,
                seed: config.seed,
                target_security: config.target_security,
            })
        };
        run_matrix(&[2, 3], settings, path, 1, |request| Ok(result(request)))
            .iter()
            .map(|(_, outcome)| matches!(outcome, SizeOutcome::Completed { .. }))
            .collect()
    }

    #[test]
    fn only_results_with_the_same_settings_are_reused() {
        let path = checkpoint("settings");
        let mut configs = [config(0), config(0), config(0), config(0)];
        configs[1].num_features = 3;
        configs[2].seed = 2;
        configs[3].target_security = TargetSecurityBits::Bits256;
        for config in &configs {
            assert_eq!(sizes_run(&path, config), [true, true]);
        }
        // Each added its results to the file, next to those of the others.
        for config in &configs {
            assert_eq!(sizes_run(&path, config), [false, false]);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn entries_without_settings_are_kept_but_not_reused() {
        let path = checkpoint("old");
        let old = json!({ "num_samples": 2, "result": result(&request(&config(2))) });
        std::fs::write(&path, json!([old]).to_string()).unwrap();
        assert_eq!(sizes_run(&path, &config(0)), [true, true]);
        assert_eq!(sizes_run(&path, &config(0)), [false, false]);
        let entries: Vec<Value> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0], old);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn an_unreadable_checkpoint_is_left_alone() {
        let path = checkpoint("unreadable");
        for content in [&b"[{\"num_samples\": 2,"[..], b"", b"\xff"] {
            std::fs::write(&path, content).unwrap();
            let settings = |n| request(&config(n));
            let outcomes = run_matrix(&[2], settings, &path, 1, |_| panic!("was run"));
            assert!(
                matches!(&outcomes[0].1, SizeOutcome::Failed { error } if error.contains("can't read the checkpoint")),
                "{outcomes:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), content);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn requests_keep_every_setting() {
        for target_security in [
            TargetSecurityBits::Bits128,
            TargetSecurityBits::Bits192,
            TargetSecurityBits::Bits256,
        ] {
            let config = PipelineConfig {
                num_samples: 5,
                num_features: 7,
                seed: u64::MAX,
                target_security,
            };
            let parsed = parse_request(&request(&config)).unwrap();
            assert_eq!(
                (parsed.num_samples, parsed.num_features, parsed.seed),
                (5, 7, u64::MAX)
            );
            assert_eq!(parsed.target_security, target_security);
        }
        assert!(parse_request(&json!({})).is_err());
    }
}
