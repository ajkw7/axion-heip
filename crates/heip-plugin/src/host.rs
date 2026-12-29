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

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::manifest::PluginManifest;
use crate::signature::{verify_trusted, SignatureError};

/// The longest answer accepted from a plugin, in bytes. The limits on the
/// plugin's own memory don't cover what the host stores of its output.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("plugin rejected: {0}")]
    Rejected(#[from] SignatureError),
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
/// Rust-side check the plugin could ignore. Unix only.
#[cfg(unix)]
fn apply_resource_limits(cmd: &mut Command, cpu_seconds: u64, max_memory_bytes: u64) {
    use std::os::unix::process::CommandExt;
    unsafe {
        cmd.pre_exec(move || {
            let cpu_limit = libc::rlimit {
                rlim_cur: cpu_seconds,
                rlim_max: cpu_seconds,
            };
            libc::setrlimit(libc::RLIMIT_CPU, &cpu_limit);
            let mem_limit = libc::rlimit {
                rlim_cur: max_memory_bytes,
                rlim_max: max_memory_bytes,
            };
            libc::setrlimit(libc::RLIMIT_AS, &mem_limit);
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn apply_resource_limits(_cmd: &mut Command, _cpu_seconds: u64, _max_memory_bytes: u64) {
    // On Windows, CPU and memory limits are enforced via a Job Object attached
    // immediately after spawn in `attach_job_object`.
}

#[cfg(windows)]
struct JobGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for JobGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

/// Attaches `child` to a Windows Job Object enforcing per-job user CPU time,
/// process/job commit memory limits, and kill-on-close containment.
#[cfg(windows)]
fn attach_job_object(child: &Child, limits: &ResourceLimits) -> Result<JobGuard, PluginError> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JOB_OBJECT_LIMIT_JOB_MEMORY,
        JOB_OBJECT_LIMIT_JOB_TIME, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    };

    let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if job.is_null() {
        return Err(PluginError::SpawnFailed(format!(
            "CreateJobObjectW failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let guard = JobGuard(job);

    let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
    let mut flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if limits.cpu_seconds > 0 {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        info.BasicLimitInformation.PerJobUserTimeLimit = limits
            .cpu_seconds
            .saturating_mul(10_000_000)
            .min(i64::MAX as u64) as i64;
    }
    if limits.max_memory_bytes > 0 {
        let mem = limits.max_memory_bytes.min(usize::MAX as u64) as usize;
        flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY | JOB_OBJECT_LIMIT_JOB_MEMORY;
        info.ProcessMemoryLimit = mem;
        info.JobMemoryLimit = mem;
    }
    info.BasicLimitInformation.LimitFlags = flags;

    let set_ok = unsafe {
        SetInformationJobObject(
            guard.0,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    };
    if set_ok == 0 {
        return Err(PluginError::SpawnFailed(format!(
            "SetInformationJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    let proc_handle = child.as_raw_handle();
    let assign_ok = unsafe { AssignProcessToJobObject(guard.0, proc_handle.cast()) };
    if assign_ok == 0 {
        return Err(PluginError::SpawnFailed(format!(
            "AssignProcessToJobObject failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(guard)
}

pub struct ResourceLimits {
    pub wall_clock_timeout: Duration,
    pub cpu_seconds: u64,
    pub max_memory_bytes: u64,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            wall_clock_timeout: Duration::from_secs(10),
            cpu_seconds: 10,
            max_memory_bytes: 512 * 1024 * 1024,
        }
    }
}

fn resolve_entry_point(base_dir: &str, entry_point: &str) -> Result<PathBuf, PluginError> {
    if entry_point.is_empty() {
        return Err(PluginError::SpawnFailed(
            "plugin entry_point is empty".to_string(),
        ));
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

/// The plugin's file, with the `.exe` that Windows lets a manifest leave out.
fn existing_binary(path: PathBuf) -> PathBuf {
    if cfg!(windows) && path.extension().is_none() && !path.is_file() {
        return path.with_extension("exe");
    }
    path
}

/// A copy of the verified bytes in a new directory that only this user can
/// write to. Running this copy instead of the original means that replacing
/// the original after the check has no effect. Removed on drop.
struct PrivateCopy {
    dir: PathBuf,
    binary: PathBuf,
}

impl PrivateCopy {
    fn new(original: &Path, bytes: &[u8]) -> std::io::Result<Self> {
        let name = original
            .file_name()
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        let dir = std::env::temp_dir().join(format!("heip-plugin-{:032x}", rand::random::<u128>()));
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        // Fails if the directory exists, so nobody can have prepared it.
        builder.create(&dir)?;
        let copy = Self {
            binary: dir.join(name),
            dir,
        };

        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o700);
        options.open(&copy.binary)?.write_all(bytes)?;
        Ok(copy)
    }
}

impl Drop for PrivateCopy {
    fn drop(&mut self) {
        // Windows can keep the file of a process that just ended locked for a moment.
        for _ in 0..20 {
            if std::fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// Kills and reaps the plugin on every way out of `invoke`.
struct RunningPlugin(Child);

impl RunningPlugin {
    /// Waits for the plugin to exit by itself, but not past `deadline`.
    fn wait_until(&mut self, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
        loop {
            let status = self.0.try_wait()?;
            if status.is_some() || Instant::now() >= deadline {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for RunningPlugin {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(cmd: &mut Command) -> Result<Child, PluginError> {
    let mut attempts = 0;
    loop {
        match cmd.spawn() {
            // On Unix, a process that another thread is starting right now can
            // briefly inherit the handle the copy was written through.
            Err(e) if e.kind() == ErrorKind::ExecutableFileBusy && attempts < 50 => {
                attempts += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            result => return result.map_err(|e| PluginError::SpawnFailed(e.to_string())),
        }
    }
}

/// Reads one line of at most `max_bytes`, not counting the line break.
fn read_response(from: impl Read, max_bytes: usize) -> std::io::Result<String> {
    let mut line = Vec::new();
    BufReader::new(from.take(max_bytes as u64 + 1)).read_until(b'\n', &mut line)?;
    if line.len() > max_bytes && line.last() != Some(&b'\n') {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            format!("the answer is longer than {max_bytes} bytes"),
        ));
    }
    String::from_utf8(line).map_err(|e| std::io::Error::new(ErrorKind::InvalidData, e.utf8_error()))
}

/// Checks that `manifest` and its `entry_point` were signed with one of
/// `trusted_keys` (hex-encoded Ed25519 public keys), then runs the plugin:
/// writes `request_json` as one line to its stdin, and waits for one line back
/// on stdout, of at most [`MAX_RESPONSE_BYTES`]. What it writes to stderr is
/// discarded.
///
/// What runs is a private copy of exactly the bytes that were checked. The
/// plugin therefore doesn't find its own directory next to its executable.
///
/// `limits.wall_clock_timeout` covers the whole exchange, including a plugin
/// that never reads its input. A hang past the timeout is handled by actually
/// killing the child process (`Child::kill`) — real termination, unlike
/// the in-process-thread timeout case elsewhere in this workspace, which
/// can only report a timeout, not enforce one (a subprocess *can* be
/// killed safely; an in-flight FFI call on a thread cannot).
pub fn invoke(
    manifest: &PluginManifest,
    base_dir: &str,
    request_json: &str,
    limits: &ResourceLimits,
    trusted_keys: &[String],
) -> Result<String, PluginError> {
    let entry_point = existing_binary(resolve_entry_point(base_dir, &manifest.entry_point)?);
    let binary = std::fs::read(&entry_point)
        .map_err(|e| PluginError::SpawnFailed(format!("{}: {e}", entry_point.display())))?;
    verify_trusted(manifest, &binary, trusted_keys)?;
    let copy = PrivateCopy::new(&entry_point, &binary)
        .map_err(|e| PluginError::SpawnFailed(format!("could not make a private copy: {e}")))?;

    let mut cmd = Command::new(&copy.binary);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        // Nobody reads it, and a plugin that filled a pipe would hang.
        .stderr(Stdio::null());
    apply_resource_limits(&mut cmd, limits.cpu_seconds, limits.max_memory_bytes);

    let mut child = RunningPlugin(spawn(&mut cmd)?);
    let deadline = Instant::now() + limits.wall_clock_timeout;

    #[cfg(windows)]
    let _job = attach_job_object(&child.0, limits)?;

    // A plugin that doesn't read its input blocks this write once the pipe is
    // full, so it can't happen on this thread. Killing the plugin ends it. A
    // failed write needs no report: the plugin's answer or exit status says more.
    let mut stdin = child.0.stdin.take().expect("stdin was piped");
    let request = format!("{request_json}\n");
    std::thread::spawn(move || {
        let _ = stdin.write_all(request.as_bytes());
    });

    let stdout = child.0.stdout.take().expect("stdout was piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(read_response(stdout, MAX_RESPONSE_BYTES));
    });

    match rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        Ok(Ok(line)) if !line.trim().is_empty() => {
            // It should be exiting on its own now that it answered; if it
            // doesn't within a short grace period, dropping `child` kills it.
            let _ = child.wait_until(Instant::now() + Duration::from_millis(50));
            Ok(line.trim().to_string())
        }
        Ok(Ok(_)) => {
            // Read succeeded but produced nothing (or only whitespace)
            // before the plugin closed stdout — distinguish "exited clean
            // but said nothing" from "exited with an error status" rather
            // than reporting both as the same misleading NonZeroExit.
            match child
                .wait_until(deadline)
                .map_err(|e| PluginError::Io(e.to_string()))?
            {
                Some(status) if status.success() => Err(PluginError::NoOutput),
                Some(status) => Err(PluginError::NonZeroExit(status.to_string())),
                None => Err(PluginError::TimedOut(limits.wall_clock_timeout)),
            }
        }
        Ok(Err(e)) => Err(PluginError::Io(e.to_string())),
        // The plugin is unresponsive. Dropping `child` kills it for real;
        // this is the actual containment action, not just a report.
        Err(_) => Err(PluginError::TimedOut(limits.wall_clock_timeout)),
    }
}
