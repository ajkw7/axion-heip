//! Plugin host: spawns a plugin as a real, separate OS process and talks
//! to it over one JSON line on stdin, one JSON line back on stdout.
//! Process-based, not `dlopen`-based, specifically because the request
//! this implements asks for real isolation and crash containment — an
//! in-process (`dlopen`) plugin that segfaults takes the host down with
//! it; a subprocess that segfaults, hangs, or panics does not, which is
//! the whole point and is verified for real in `tests/sandboxing.rs`
//! (a fixture plugin that deliberately panics/hangs/exits nonzero,
//! spawned for real, with the host asserting it survives and reports the
//! failure cleanly).

use std::io::{BufRead, BufReader, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::manifest::PluginManifest;

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("failed to spawn plugin process: {0}")]
    SpawnFailed(String),
    #[error("plugin timed out after {0:?} and was killed")]
    TimedOut(Duration),
    #[error("plugin exited with status {0}")]
    NonZeroExit(String),
    #[error("plugin produced no output before exiting")]
    NoOutput,
    #[error("malformed JSON from plugin: {0}")]
    MalformedResponse(String),
    #[error("I/O error communicating with plugin: {0}")]
    Io(String),
}

/// Real, OS-enforced CPU-time and address-space limits applied to the
/// child *before* it execs the plugin binary — not a best-effort
/// Rust-side check the plugin could ignore. Unix only (Windows job
/// objects would be the equivalent there; not implemented — see crate
/// docs).
#[cfg(unix)]
fn apply_resource_limits(cmd: &mut Command, cpu_seconds: u64, max_memory_bytes: u64) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(move || {
            let cpu_limit = libc::rlimit { rlim_cur: cpu_seconds, rlim_max: cpu_seconds };
            libc::setrlimit(libc::RLIMIT_CPU, &cpu_limit);
            let mem_limit = libc::rlimit { rlim_cur: max_memory_bytes, rlim_max: max_memory_bytes };
            libc::setrlimit(libc::RLIMIT_AS, &mem_limit);
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn apply_resource_limits(_cmd: &mut Command, _cpu_seconds: u64, _max_memory_bytes: u64) {
    // No equivalent wired up on Windows — see module docs.
}

pub struct ResourceLimits {
    pub wall_clock_timeout: Duration,
    pub cpu_seconds: u64,
    pub max_memory_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self { wall_clock_timeout: Duration::from_secs(10), cpu_seconds: 10, max_memory_bytes: 512 * 1024 * 1024 }
    }
}

fn resolve_entry_point(base_dir: &str, entry_point: &str) -> Result<PathBuf, PluginError> {
    if entry_point.is_empty() {
        return Err(PluginError::SpawnFailed("plugin entry_point is empty".to_string()));
    }
    let rel = Path::new(entry_point);
    for comp in rel.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PluginError::SpawnFailed(format!(
                    "unsafe plugin entry_point '{entry_point}': must be a relative path within base_dir"
                )));
            }
        }
    }
    Ok(Path::new(base_dir).join(rel))
}

/// Spawns `manifest`'s `entry_point`, writes `request_json` as one line
/// to its stdin, and waits up to `limits.wall_clock_timeout` for one
/// line back on stdout. A hang past the timeout is handled by actually
/// killing the child process (`Child::kill`) — real termination, unlike
/// the in-process-thread timeout case elsewhere in this workspace, which
/// can only report a timeout, not enforce one (a subprocess *can* be
/// killed safely; an in-flight FFI call on a thread cannot).
pub fn invoke(manifest: &PluginManifest, base_dir: &str, request_json: &str, limits: &ResourceLimits) -> Result<String, PluginError> {
    let entry_point = resolve_entry_point(base_dir, &manifest.entry_point)?;

    let mut cmd = Command::new(&entry_point);
    cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    apply_resource_limits(&mut cmd, limits.cpu_seconds, limits.max_memory_bytes);

    let mut child: Child = cmd.spawn().map_err(|e| PluginError::SpawnFailed(e.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = writeln!(stdin, "{request_json}") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(PluginError::Io(e.to_string()));
        }
    }

    let stdout = child.stdout.take().expect("stdout was piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let result = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(result);
    });

    let deadline = Instant::now() + limits.wall_clock_timeout;
    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(line)) if !line.trim().is_empty() => {
            // Reap the child (it should be exiting on its own now that it
            // answered); if it doesn't within a short grace period, kill
            // it rather than leaving a zombie/orphan around.
            match child.try_wait() {
                Ok(Some(_)) => {}
                _ => {
                    std::thread::sleep(Duration::from_millis(50));
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
            Ok(line.trim().to_string())
        }
        Ok(Ok(_)) => {
            // Read succeeded but produced nothing (or only whitespace)
            // before the plugin closed stdout — distinguish "exited clean
            // but said nothing" from "exited with an error status" rather
            // than reporting both as the same misleading NonZeroExit.
            let status = child.wait().map_err(|e| PluginError::Io(e.to_string()))?;
            if status.success() {
                Err(PluginError::NoOutput)
            } else {
                Err(PluginError::NonZeroExit(status.to_string()))
            }
        }
        Ok(Err(e)) => {
            let _ = child.wait();
            Err(PluginError::Io(e.to_string()))
        }
        Err(_) => {
            // Timed out — the plugin is unresponsive. Kill it for real;
            // this is the actual containment action, not just a report.
            let _ = child.kill();
            let _ = child.wait();
            Err(PluginError::TimedOut(limits.wall_clock_timeout))
        }
    }
}
