//! Runs work in a separate process that can be stopped. An OpenFHE call can't
//! be interrupted, and a C++ `abort` ends the whole process it happens in, so a
//! server lets another process make those calls and kills it when they take too
//! long. Everything the process holds, such as a secret key, is lost with it.
//!
//! The process is the same program again, started with [`WORKER_ARG`]. Requests
//! and replies are JSON and go through its standard input and output, each with
//! its length in front. Nothing secret is in its arguments, and the program's
//! own settings (`HEIP_*`), which may hold a token or a key, are not passed on.
//!
//! The process ends by itself as soon as its standard input closes, also in the
//! middle of a calculation. That is how it notices that its parent is gone,
//! however that came about.

use std::io::{BufReader, Error, ErrorKind, Read, Result as IoResult, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant};

use serde_json::Value;

/// The argument that makes a program serve requests instead of its usual work.
pub const WORKER_ARG: &str = "--heip-worker";
/// The longest request or reply. More than either server ever needs.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;

/// Sent once before the first reply. Whatever a library or a test harness
/// prints before it is skipped, up to `MAX_PREAMBLE_BYTES`.
const GREETING: &[u8] = b"\0heip-worker 1\n";
const MAX_PREAMBLE_BYTES: usize = 4096;
/// How often a running call checks whether anyone still wants its result.
const POLL_INTERVAL: Duration = Duration::from_millis(100);

/// Why a call has no reply. In every case the process is gone afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallError {
    /// It ran for longer than allowed and was killed.
    TimedOut,
    /// Nobody wanted the result any more, so it was killed.
    Abandoned,
    /// It crashed, or sent something that isn't a reply.
    Failed(String),
}

/// The command that starts this same program as a worker.
pub fn this_program() -> IoResult<Command> {
    // Unlike the path, this still names the running version after an update.
    let program = if cfg!(target_os = "linux") {
        "/proc/self/exe".into()
    } else {
        std::env::current_exe()?
    };
    let mut command = Command::new(program);
    command.arg(WORKER_ARG);
    Ok(command)
}

/// A running worker process. Dropping it kills the process.
pub struct Worker {
    child: Child,
    /// Missing once the process has been stopped.
    pipes: Option<Pipes>,
}

struct Pipes {
    requests: ChildStdin,
    replies: BufReader<ChildStdout>,
    greeted: bool,
}

impl Worker {
    /// Starts `command`, which has to end up in [`serve`]. Its errors go to
    /// this program's standard error.
    pub fn spawn(mut command: Command) -> IoResult<Self> {
        for (name, _) in std::env::vars_os() {
            // Settings the caller made on the command itself stay.
            let own = command.get_envs().any(|(set, _)| set == name);
            if !own && name.to_string_lossy().to_uppercase().starts_with("HEIP_") {
                command.env_remove(name);
            }
        }
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(
            &mut command,
            windows_sys::Win32::System::Threading::CREATE_NO_WINDOW,
        );
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let pipes = child
            .stdin
            .take()
            .zip(child.stdout.take())
            .map(|(requests, replies)| Pipes {
                requests,
                replies: BufReader::new(replies),
                greeted: false,
            });
        Ok(Self { child, pipes })
    }

    /// Sends `request` and waits for the reply, for at most `limit` and only
    /// while `abandoned` returns false. Any error also ends the process, so a
    /// late reply can't be taken for the answer to another request. When this
    /// returns an error, the process no longer runs.
    pub fn call(
        &mut self,
        request: &Value,
        limit: Duration,
        abandoned: impl Fn() -> bool,
    ) -> Result<Value, CallError> {
        let deadline = Instant::now() + limit;
        let Some(mut pipes) = self.pipes.take() else {
            return Err(CallError::Failed("it is not running".to_string()));
        };
        let request = request.to_string().into_bytes();
        // Reading and writing pipes has no time limit of its own. Killing the
        // process closes them, which ends this thread.
        let (done, result) = mpsc::sync_channel(1);
        let started = std::thread::Builder::new().spawn(move || {
            let reply = pipes.exchange(&request);
            let _ = done.send(reply.map(|reply| (reply, pipes)));
        });
        if let Err(e) = started {
            self.kill();
            return Err(CallError::Failed(format!("can't start a thread: {e}")));
        }
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match result.recv_timeout(left.min(POLL_INTERVAL)) {
                Ok(Ok((reply, pipes))) => {
                    self.pipes = Some(pipes);
                    return Ok(reply);
                }
                Ok(Err(e)) => return Err(CallError::Failed(self.describe_end(&e))),
                Err(RecvTimeoutError::Disconnected) => {
                    self.kill();
                    return Err(CallError::Failed("reading its reply failed".to_string()));
                }
                Err(RecvTimeoutError::Timeout) if left.is_zero() => {
                    self.kill();
                    return Err(CallError::TimedOut);
                }
                Err(RecvTimeoutError::Timeout) if abandoned() => {
                    self.kill();
                    return Err(CallError::Abandoned);
                }
                Err(RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Returns once the process has ended and uses no more CPU or memory.
    fn kill(&mut self) -> Option<ExitStatus> {
        self.pipes = None;
        let _ = self.child.kill();
        self.child.wait().ok()
    }

    fn describe_end(&mut self, error: &Error) -> String {
        // A crash closes the pipes a moment before the process has ended.
        // Killing it at once would hide how it ended.
        for _ in 0..50 {
            match self.child.try_wait() {
                Ok(None) => std::thread::sleep(Duration::from_millis(10)),
                Ok(Some(status)) => return status.to_string(),
                Err(_) => break,
            }
        }
        self.kill();
        error.to_string()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Pipes {
    fn exchange(&mut self, request: &[u8]) -> IoResult<Value> {
        write_message(&mut self.requests, request)?;
        if !self.greeted {
            self.skip_to_greeting()?;
            self.greeted = true;
        }
        let reply = read_message(&mut self.replies)?.ok_or(ErrorKind::UnexpectedEof)?;
        serde_json::from_slice(&reply).map_err(|_| invalid("it sent something that is not a reply"))
    }

    fn skip_to_greeting(&mut self) -> IoResult<()> {
        let mut seen = Vec::new();
        while !seen.ends_with(GREETING) {
            if seen.len() >= MAX_PREAMBLE_BYTES + GREETING.len() {
                return Err(invalid("it did not start as a worker"));
            }
            let mut byte = [0];
            self.replies.read_exact(&mut byte)?;
            seen.push(byte[0]);
        }
        Ok(())
    }
}

fn invalid(message: &str) -> Error {
    Error::new(ErrorKind::InvalidData, message)
}

fn write_message(to: &mut impl Write, message: &[u8]) -> IoResult<()> {
    if message.len() > MAX_MESSAGE_BYTES {
        return Err(invalid("the message is too large"));
    }
    let length = u32::try_from(message.len()).map_err(|_| invalid("the message is too large"))?;
    to.write_all(&length.to_le_bytes())?;
    to.write_all(message)?;
    to.flush()
}

/// None if the other side closed the pipe between two messages.
fn read_message(from: &mut impl Read) -> IoResult<Option<Vec<u8>>> {
    let mut length = [0; 4];
    if from.read(&mut length[..1])? == 0 {
        return Ok(None);
    }
    from.read_exact(&mut length[1..])?;
    let length = u32::from_le_bytes(length) as usize;
    // Stray text on standard output also ends here: read as a length, any four
    // printable characters are far above the limit.
    if length > MAX_MESSAGE_BYTES {
        return Err(invalid("it sent something that is not a reply"));
    }
    let mut message = Vec::new();
    from.take(length as u64).read_to_end(&mut message)?;
    if message.len() < length {
        return Err(ErrorKind::UnexpectedEof.into());
    }
    Ok(Some(message))
}

/// Turns this process into a worker: answers requests with `handle`, one after
/// the other, until the parent closes the pipe or is gone.
pub fn serve(mut handle: impl FnMut(Value) -> Value) -> ! {
    keep_memory_private();
    let (requests, queue) = mpsc::channel();
    let reader = std::thread::Builder::new().spawn(move || {
        let mut input = std::io::stdin().lock();
        while let Ok(Some(message)) = read_message(&mut input) {
            let Ok(request) = serde_json::from_slice(&message) else {
                break;
            };
            if requests.send(request).is_err() {
                break;
            }
        }
        // The calculation that may be running can't be asked to stop.
        exit_now(0);
    });
    if reader.is_err() {
        exit_now(1);
    }
    let mut output = std::io::stdout().lock();
    if output
        .write_all(GREETING)
        .and_then(|()| output.flush())
        .is_err()
    {
        exit_now(1);
    }
    for request in queue {
        let reply = handle(request).to_string();
        if write_message(&mut output, reply.as_bytes()).is_err() {
            exit_now(1);
        }
    }
    exit_now(0)
}

/// Ends the process without running destructors or exit handlers: those of
/// OpenFHE would run while another thread is still calculating.
#[cfg(unix)]
fn exit_now(code: i32) -> ! {
    // SAFETY: takes no pointers and doesn't return.
    unsafe { libc::_exit(code) }
}

#[cfg(windows)]
fn exit_now(code: i32) -> ! {
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, TerminateProcess};
    // SAFETY: the pseudo handle of the current process is always valid.
    unsafe { TerminateProcess(GetCurrentProcess(), code as u32) };
    std::process::abort()
}

/// A crash must not leave a copy of the memory, with secret keys, on disk.
fn keep_memory_private() {
    // Also stops dumps that go to a program such as systemd-coredump, which
    // ignore the size limit. Other processes of the user can't attach either.
    #[cfg(target_os = "linux")]
    // SAFETY: this option only takes the number 0.
    unsafe {
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }
    #[cfg(unix)]
    // SAFETY: the pointer is valid during the call.
    unsafe {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &none);
    }
    // No error dialog, which would also keep a crashed process around, and no
    // error report for an unhandled exception.
    #[cfg(windows)]
    // SAFETY: only sets flags of this process.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{
            SetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX,
        };
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const LONG: Duration = Duration::from_secs(60);
    const ROLE: &str = "HEIP_TEST_WORKER_ROLE";

    fn start(role: &str) -> Command {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .args(["--exact", "tests::other_process", "--nocapture"])
            .env(ROLE, role);
        command
    }

    fn worker() -> Worker {
        Worker::spawn(start("worker")).unwrap()
    }

    fn spin() -> ! {
        loop {
            std::hint::spin_loop();
        }
    }

    /// Not a test: what the processes started by the tests below run.
    #[test]
    fn other_process() {
        match std::env::var(ROLE).as_deref() {
            Ok("worker") => serve(|request| match request["do"].as_str() {
                Some("spin") => spin(),
                Some("abort") => std::process::abort(),
                Some("print") => {
                    let mut out = std::io::stdout();
                    out.write_all(b"stray text").unwrap();
                    out.flush().unwrap();
                    json!("reply")
                }
                Some("large") => json!("x".repeat(MAX_MESSAGE_BYTES)),
                Some("settings") => {
                    json!(std::env::vars()
                        .map(|(name, _)| name)
                        .filter(|n| n.starts_with("HEIP_"))
                        .collect::<Vec<_>>())
                }
                _ => request,
            }),
            Ok("parent") => {
                let mut worker = worker();
                worker.call(&json!(1), LONG, || false).unwrap();
                std::thread::spawn(move || worker.call(&json!({ "do": "spin" }), LONG, || false));
                std::thread::sleep(Duration::from_millis(300));
                eprintln!("the worker is busy");
                spin()
            }
            _ => {}
        }
    }

    #[test]
    fn requests_and_replies_pass_unchanged() {
        let mut worker = worker();
        let numbers: Vec<f64> = (1..5000).map(|i| 1.0 / f64::from(i)).collect();
        for request in [
            json!({ "a": u64::MAX, "b": [0.1, -1e300, 5e-324] }),
            json!(numbers),
            json!("x".repeat(1 << 20)),
        ] {
            assert_eq!(worker.call(&request, LONG, || false).unwrap(), request);
        }
    }

    #[test]
    fn a_call_that_takes_too_long_ends_the_process() {
        let mut worker = worker();
        worker.call(&json!(1), LONG, || false).unwrap();
        let begin = Instant::now();
        let result = worker.call(&json!({ "do": "spin" }), Duration::from_millis(300), || {
            false
        });
        assert_eq!(result, Err(CallError::TimedOut));
        assert!(begin.elapsed() < Duration::from_secs(20));
        assert!(worker.child.try_wait().unwrap().is_some(), "still running");
        assert!(matches!(
            worker.call(&json!(1), LONG, || false),
            Err(CallError::Failed(_))
        ));
    }

    #[test]
    fn an_abandoned_call_ends_the_process() {
        let mut worker = worker();
        let result = worker.call(&json!({ "do": "spin" }), LONG, || true);
        assert_eq!(result, Err(CallError::Abandoned));
        assert!(worker.child.try_wait().unwrap().is_some(), "still running");
    }

    #[test]
    fn crashes_and_bad_replies_are_errors() {
        for what in ["abort", "print", "large"] {
            let mut worker = worker();
            let result = worker.call(&json!({ "do": what }), LONG, || false);
            assert!(
                matches!(result, Err(CallError::Failed(_))),
                "{what}: {result:?}"
            );
            assert!(
                worker.child.try_wait().unwrap().is_some(),
                "still running after {what}"
            );
        }
    }

    #[test]
    fn settings_of_the_program_are_not_passed_on() {
        let command = start("worker");
        std::env::set_var("HEIP_TEST_SECRET", "secret");
        let settings =
            Worker::spawn(command)
                .unwrap()
                .call(&json!({ "do": "settings" }), LONG, || false);
        assert_eq!(settings.unwrap(), json!([ROLE]));
    }

    #[test]
    fn a_busy_worker_does_not_outlive_its_parent() {
        let mut parent = start("parent")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut errors = BufReader::new(parent.stderr.take().unwrap());
        let mut line = String::new();
        std::io::BufRead::read_line(&mut errors, &mut line).unwrap();
        assert!(line.contains("busy"), "{line}");
        parent.kill().unwrap();
        parent.wait().unwrap();
        // The worker has the other end of this pipe too, so it only closes
        // once both processes are gone.
        let (closed, wait) = mpsc::channel();
        std::thread::spawn(move || closed.send(errors.read_to_end(&mut Vec::new()).is_ok()));
        assert_eq!(
            wait.recv_timeout(Duration::from_secs(20)),
            Ok(true),
            "the worker is still running"
        );
    }
}
