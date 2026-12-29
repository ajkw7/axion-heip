//! Minimal REST service over `heip-core`, for headless/remote execution.
//!
//! Deliberately hand-rolled routing (no async runtime, no router crate) —
//! requests that need OpenFHE are computed one at a time, so this is a
//! single-client-at-a-time demo service, not a production-concurrency
//! deployment. `http` reads requests off the network.
//!
//! OpenFHE itself never runs in this process, because its calls can't be
//! interrupted. Every context has a worker process of its own, which holds its
//! keys and ciphertexts (see `compute` and `heip_worker`), and a request that
//! makes its own keys gets one just for itself. A call that takes too long, or
//! crashes, costs that one process. This process keeps the IDs, handed back to
//! the caller and random, the audit log and the limits. Contexts expire when
//! unused; there is no persistence.
//!
//! Listens on loopback unless `HEIP_SERVER_BIND` names another address,
//! which also requires `HEIP_SERVER_TOKEN` (sent as a bearer token), or
//! `HEIP_SERVER_TOKEN_KEY`, the name of an OS keychain entry that holds it.
//! `HEIP_SERVER_TIMEOUT` is how many seconds one request may compute.
//! `HEIP_AUDIT_LOG` names a file that records every use of a secret key. It
//! needs a key of its own, from `HEIP_AUDIT_KEY` or the keychain entry
//! `HEIP_AUDIT_KEY_ENTRY` names. `HEIP_AUDIT_ANCHOR` names a second file that
//! shows when entries were removed from the end of the log; `heip-audit
//! init-anchor` makes it. `HEIP_SECURITY_MODE=production` insists on
//! token and log: see `security`.

mod compute;
mod http;
mod security;

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::TcpListener;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use heip_secure::audit_log::AuditLog;
use heip_secure::keychain::configured_secret;
use heip_worker::{CallError, Worker};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use http::Job;

// `compute` has the limits on what one request may ask for.
const MAX_ROTATION_KEYS: usize = 32;
const MAX_NAME_LEN: usize = 256;
/// Projects and experiments are small, but are kept until the server exits.
const MAX_RECORDS: usize = 1000;

// Beyond these counts the least recently used entry makes room.
const MAX_CONTEXTS: usize = 16;
const MAX_CIPHERTEXTS: usize = 128;
/// A context unused for this long is dropped, along with its ciphertexts.
const CONTEXT_TTL: Duration = Duration::from_secs(30 * 60);
/// How often to look for such contexts while there is nothing else to do.
const EXPIRY_INTERVAL: Duration = Duration::from_secs(60);

/// How long one request may compute, unless `HEIP_SERVER_TIMEOUT` says so.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60;
/// For dropping a ciphertext, which involves no calculation.
const FORGET_TIMEOUT: Duration = Duration::from_secs(10);

/// A request that failed: the HTTP status and what to tell the client.
#[derive(Debug)]
struct Failure(u16, String);

impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self(400, message)
    }
}

impl From<&str> for Failure {
    fn from(message: &str) -> Self {
        message.to_string().into()
    }
}

type Outcome = Result<Value, Failure>;

/// Why a worker process has no result. Either way it is gone.
enum Stopped {
    TooLong(Duration),
    Crashed,
}

impl Stopped {
    fn status(&self) -> u16 {
        match self {
            Self::TooLong(_) => 504,
            Self::Crashed => 500,
        }
    }
}

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLong(limit) => write!(
                f,
                "a calculation took longer than {} seconds and was stopped",
                limit.as_secs_f64()
            ),
            Self::Crashed => f.write_str("a calculation ended unexpectedly"),
        }
    }
}

/// Sends one request to a worker. The outer error means that it is gone, the
/// inner one that it refused the request.
fn ask(worker: &mut Worker, request: &Value, limit: Duration) -> Result<Outcome, Stopped> {
    let crashed = |how: &str| {
        eprintln!("[heip-server] a worker process ended unexpectedly: {how}");
        Stopped::Crashed
    };
    let mut reply = worker.call(request, limit, || false).map_err(|e| match e {
        CallError::TimedOut => {
            eprintln!(
                "[heip-server] stopped a worker process that calculated for more than {} seconds",
                limit.as_secs_f64()
            );
            Stopped::TooLong(limit)
        }
        CallError::Abandoned => crashed("nobody waited for it"),
        CallError::Failed(how) => crashed(&how),
    })?;
    if let Some(result) = reply.get_mut("ok") {
        return Ok(Ok(result.take()));
    }
    Ok(Err(match reply["error"].as_str() {
        Some(message) => message.into(),
        None => Failure(500, "internal error".to_string()),
    }))
}

fn start_worker() -> Result<Worker, Failure> {
    worker_command().and_then(Worker::spawn).map_err(|e| {
        eprintln!("[heip-server] can't start a worker process: {e}");
        Failure(500, "can't start a process for the calculation".to_string())
    })
}

#[cfg(not(test))]
use heip_worker::this_program as worker_command;

/// The test program becomes a worker through one of its tests.
#[cfg(test)]
fn worker_command() -> std::io::Result<std::process::Command> {
    let mut command = std::process::Command::new(std::env::current_exe()?);
    command
        .args(["--exact", "tests::worker_process", "--nocapture"])
        .env(tests::WORKER_SETTING, "1");
    Ok(command)
}

struct StoredContext {
    /// Holds the keys and the ciphertexts. Dropping it ends the process.
    worker: Worker,
    rotation_indices: HashSet<i32>,
    last_used: Cell<Instant>,
}

/// A ciphertext that the worker of its context holds.
struct StoredCiphertext {
    context_id: u64,
    last_used: Cell<Instant>,
}

struct Project {
    id: u64,
    name: String,
    created_at_ms: u128,
}

struct ExperimentRecord {
    id: u64,
    project_id: Option<u64>,
    created_at_ms: u128,
    result: Value,
    report_text: String,
}

/// What the server can answer without calculating, also while a calculation
/// is running.
struct Records {
    projects: HashMap<u64, Project>,
    next_project_id: u64,
    experiments: HashMap<u64, ExperimentRecord>,
    next_experiment_id: u64,
}

struct AppState {
    contexts: HashMap<u64, StoredContext>,
    ciphertexts: HashMap<u64, StoredCiphertext>,
    /// The latest contexts whose process had to be stopped or crashed.
    lost: VecDeque<u64>,
    records: Arc<Mutex<Records>>,
    audit: Option<RefCell<AuditLog>>,
    timeout: Duration,
}

impl AppState {
    fn new() -> Self {
        let records = Records {
            projects: HashMap::new(),
            next_project_id: 1,
            experiments: HashMap::new(),
            next_experiment_id: 1,
        };
        Self {
            contexts: HashMap::new(),
            ciphertexts: HashMap::new(),
            lost: VecDeque::new(),
            records: Arc::new(Mutex::new(records)),
            audit: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Notes the use of a secret key in the audit log, if there is one. Call
    /// it before the key is made or used: what can't be logged is refused.
    fn audit(&self, action: &str, detail: &str) -> Result<(), Failure> {
        let Some(log) = &self.audit else {
            return Ok(());
        };
        log.borrow_mut().record(action, detail).map_err(|e| {
            eprintln!("[heip-server] can't write the audit log: {e}");
            Failure(
                500,
                "refused, because the audit log can't be written".to_string(),
            )
        })
    }

    fn context(&mut self, id: u64) -> Result<&mut StoredContext, Failure> {
        let lost = self.lost.contains(&id);
        let stored = self.contexts.get_mut(&id).ok_or_else(|| match lost {
            true => Failure(410, "this context is lost, because a calculation with it was stopped or ended unexpectedly; create a new one".to_string()),
            false => "unknown context_id".into(),
        })?;
        stored.last_used.set(Instant::now());
        Ok(stored)
    }

    /// Marks a ciphertext as used. It is only visible through the context it
    /// belongs to.
    fn has_ciphertext(&self, context_id: u64, id: u64) -> bool {
        let stored = self
            .ciphertexts
            .get(&id)
            .filter(|c| c.context_id == context_id);
        stored
            .inspect(|c| c.last_used.set(Instant::now()))
            .is_some()
    }

    fn remove_context(&mut self, id: u64) {
        self.contexts.remove(&id);
        self.ciphertexts.retain(|_, c| c.context_id != id);
    }

    /// Has the context's worker carry out a request. If the worker is lost,
    /// so is everything it holds, and the client is told.
    fn ask_context(&mut self, id: u64, request: &Value, limit: Duration) -> Outcome {
        let stored = self.context(id)?;
        let result = ask(&mut stored.worker, request, limit);
        // The calculation itself doesn't count as idle time.
        stored.last_used.set(Instant::now());
        result.unwrap_or_else(|stopped| {
            self.remove_context(id);
            self.lost.truncate(MAX_RECORDS - 1);
            self.lost.push_front(id);
            let message = format!(
                "{stopped}. The context is lost with its keys and ciphertexts; create a new one"
            );
            Err(Failure(stopped.status(), message))
        })
    }

    /// For a request that makes its own keys: a process that ends with it.
    fn ask_once(&self, what: &str, body: &Value) -> Outcome {
        self.audit("temporary_keys", what)?;
        let mut worker = start_worker()?;
        ask(
            &mut worker,
            &json!({ "do": what, "body": body }),
            self.timeout,
        )
        .unwrap_or_else(|stopped| {
            Err(Failure(
                stopped.status(),
                format!("{stopped}. Nothing was kept"),
            ))
        })
    }

    fn add_context(&mut self, id: u64, worker: Worker) {
        if self.contexts.len() >= MAX_CONTEXTS {
            if let Some(oldest) = self
                .contexts
                .iter()
                .min_by_key(|(_, c)| c.last_used.get())
                .map(|(id, _)| *id)
            {
                self.remove_context(oldest);
            }
        }
        self.contexts.insert(
            id,
            StoredContext {
                worker,
                rotation_indices: HashSet::new(),
                last_used: Cell::new(Instant::now()),
            },
        );
    }

    /// Has the worker store the ciphertext that `request` results in, and
    /// adds its ID to the reply.
    fn make_ciphertext(&mut self, context_id: u64, what: &str, body: &Value) -> Outcome {
        let id = random_id(&self.ciphertexts);
        let mut reply = self.ask_context(
            context_id,
            &json!({ "do": what, "id": id, "body": body }),
            self.timeout,
        )?;
        reply["ciphertext_id"] = json!(id);
        if self.ciphertexts.len() >= MAX_CIPHERTEXTS {
            if let Some((oldest, owner)) = self
                .ciphertexts
                .iter()
                .min_by_key(|(_, c)| c.last_used.get())
                .map(|(id, c)| (*id, c.context_id))
            {
                self.ciphertexts.remove(&oldest);
                // If this fails, that context is gone, and with it the
                // ciphertext. If it is this very context, say so.
                let forgotten = self.ask_context(
                    owner,
                    &json!({ "do": "forget", "id": oldest }),
                    FORGET_TIMEOUT,
                );
                if owner == context_id {
                    forgotten?;
                }
            }
        }
        self.ciphertexts.insert(
            id,
            StoredCiphertext {
                context_id,
                last_used: Cell::new(Instant::now()),
            },
        );
        Ok(reply)
    }

    /// Drops every context that has been idle for `ttl` or longer.
    fn expire(&mut self, ttl: Duration) {
        self.contexts
            .retain(|_, c| c.last_used.get().elapsed() < ttl);
        let contexts = &self.contexts;
        self.ciphertexts
            .retain(|_, c| contexts.contains_key(&c.context_id));
    }
}

fn lock(records: &Mutex<Records>) -> MutexGuard<'_, Records> {
    records.lock().unwrap_or_else(PoisonError::into_inner)
}

/// An unguessable ID. 53 bits, because JSON clients that store numbers as
/// doubles would corrupt a larger one.
fn random_id<T>(taken: &HashMap<u64, T>) -> u64 {
    loop {
        let id = rand::random::<u64>() >> 11;
        if id != 0 && !taken.contains_key(&id) {
            return id;
        }
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

// --- Contexts ------------------------------------------------------------

fn create_context(state: &mut AppState, body: &Value) -> Outcome {
    compute::context_params(body)?;
    let id = random_id(&state.contexts);
    state.audit("key_gen", &format!("context {id}"))?;
    let mut worker = start_worker()?;
    let mut reply = ask(
        &mut worker,
        &json!({ "do": "create", "body": body }),
        state.timeout,
    )
    .unwrap_or_else(|stopped| {
        Err(Failure(
            stopped.status(),
            format!("{stopped}. There is no new context"),
        ))
    })?;
    reply["context_id"] = json!(id);
    state.add_context(id, worker);
    Ok(reply)
}

fn gen_rotation_keys(state: &mut AppState, context_id: u64, body: &Value) -> Outcome {
    let indices = compute::rotation_indices(body)?;
    let have = &state.context(context_id)?.rotation_indices;
    let all: HashSet<i32> = have.iter().chain(&indices).copied().collect();
    if all.len() > MAX_ROTATION_KEYS {
        return Err(format!("a context can hold at most {MAX_ROTATION_KEYS} rotation keys").into());
    }
    // Each distinct key once: OpenFHE does the work again for every repeat.
    let new: Vec<i32> = all.difference(have).copied().collect();
    if !new.is_empty() {
        state.audit("rotation_key_gen", &format!("context {context_id}"))?;
        state.ask_context(
            context_id,
            &json!({ "do": "rotation_keys", "body": { "indices": new } }),
            state.timeout,
        )?;
        state.context(context_id)?.rotation_indices = all;
    }
    Ok(json!({ "ok": true }))
}

fn decrypt(state: &mut AppState, context_id: u64, body: &Value) -> Outcome {
    state.context(context_id)?;
    let ct_id = body["ciphertext_id"]
        .as_u64()
        .ok_or("missing 'ciphertext_id'")?;
    if !state.has_ciphertext(context_id, ct_id) {
        return Err("unknown ciphertext_id".into());
    }
    state.audit(
        "decrypt",
        &format!("context {context_id}, ciphertext {ct_id}"),
    )?;
    state.ask_context(
        context_id,
        &json!({ "do": "decrypt", "id": ct_id }),
        state.timeout,
    )
}

fn run_op(state: &mut AppState, context_id: u64, body: &Value) -> Outcome {
    // The worker reports missing ones.
    for name in ["a", "b"] {
        body[name]
            .as_u64()
            .map(|id| state.has_ciphertext(context_id, id));
    }
    state.make_ciphertext(context_id, "op", body)
}

// --- Project management -------------------------------------------------

fn create_project(records: &mut Records, body: &Value) -> Outcome {
    let name = body["name"].as_str().ok_or("missing 'name'")?.to_string();
    if name.len() > MAX_NAME_LEN {
        return Err(format!("'name' can be at most {MAX_NAME_LEN} bytes").into());
    }
    if records.projects.len() >= MAX_RECORDS {
        return Err(format!("the server already holds {MAX_RECORDS} projects").into());
    }
    let id = records.next_project_id;
    records.next_project_id += 1;
    records.projects.insert(
        id,
        Project {
            id,
            name: name.clone(),
            created_at_ms: now_ms(),
        },
    );
    Ok(json!({ "project_id": id, "name": name }))
}

fn list_projects(records: &Records) -> Outcome {
    let projects: Vec<Value> = records
        .projects
        .values()
        .map(|p| json!({ "project_id": p.id, "name": p.name, "created_at_ms": p.created_at_ms }))
        .collect();
    Ok(json!({ "projects": projects }))
}

// --- Experiment lifecycle ------------------------------------------------
//
// Synchronous, not job-queue-plus-polling: the request blocks until the
// pipeline finishes and returns the full result directly. heip-server is
// explicitly a single-client-at-a-time demo service (see the module doc
// comment), and Group F's own measurements (10-200 sample pipelines
// finishing in 0.3-3.4s) make a background-job-with-polling pattern
// unnecessary complexity for what this actually needs to do. "Result
// streaming" specifically isn't implemented for the same reason — a
// synchronous response *is* the whole result, there's nothing to stream.

fn create_experiment(state: &AppState, body: &Value) -> Outcome {
    let project_id = body["project_id"].as_u64();
    {
        let records = lock(&state.records);
        if let Some(pid) = project_id.filter(|pid| !records.projects.contains_key(pid)) {
            return Err(format!("unknown project_id {pid}").into());
        }
        if records.experiments.len() >= MAX_RECORDS {
            return Err(format!("the server already holds {MAX_RECORDS} experiments").into());
        }
    }
    let mut reply = state.ask_once("experiments", body)?;
    let result = reply["result"].take();
    let report_text = reply["report_text"]
        .as_str()
        .unwrap_or_default()
        .to_string();

    let mut records = lock(&state.records);
    let id = records.next_experiment_id;
    records.next_experiment_id += 1;
    records.experiments.insert(
        id,
        ExperimentRecord {
            id,
            project_id,
            created_at_ms: now_ms(),
            result: result.clone(),
            report_text,
        },
    );

    Ok(
        json!({ "experiment_id": id, "project_id": project_id, "status": "complete", "result": result }),
    )
}

fn get_experiment(records: &Records, id: u64) -> Outcome {
    let record = records
        .experiments
        .get(&id)
        .ok_or("unknown experiment_id")?;
    Ok(json!({
        "experiment_id": record.id,
        "project_id": record.project_id,
        "created_at_ms": record.created_at_ms,
        "result": record.result,
    }))
}

/// "Benchmark retrieval": list every experiment run so far (optionally
/// filtered to one project), newest first.
fn list_experiments(records: &Records, project_id: Option<u64>) -> Outcome {
    let mut records: Vec<&ExperimentRecord> = records
        .experiments
        .values()
        .filter(|r| project_id.is_none() || r.project_id == project_id)
        .collect();
    records.sort_by_key(|r| std::cmp::Reverse(r.created_at_ms));
    let list: Vec<Value> = records.iter().map(|r| json!({ "experiment_id": r.id, "project_id": r.project_id, "created_at_ms": r.created_at_ms, "verified": r.result["verified"] })).collect();
    Ok(json!({ "experiments": list }))
}

/// "Report generation": a plain-text rendering of one experiment's
/// result, made by `heip_experiment::pipeline::render_text`, served as a
/// report body.
fn get_experiment_report(records: &Records, id: u64) -> Outcome {
    let record = records
        .experiments
        .get(&id)
        .ok_or("unknown experiment_id")?;
    Ok(json!({ "experiment_id": record.id, "report_text": record.report_text }))
}

fn parse_id(id: &str, what: &str) -> Result<u64, Failure> {
    id.parse().map_err(|_| format!("invalid {what} id").into())
}

/// Answers a request that needs no calculation. None if this isn't one.
fn answer_from_records(
    records: &Mutex<Records>,
    method: &str,
    segments: &[&str],
    body: &Value,
) -> Option<Outcome> {
    let mut records = lock(records);
    Some(match (method, segments) {
        ("GET", ["health"]) => Ok(json!({ "status": "ok" })),
        ("POST", ["projects"]) => create_project(&mut records, body),
        ("GET", ["projects"]) => list_projects(&records),
        ("GET", ["experiments"]) => list_experiments(&records, None),
        ("GET", ["projects", pid, "experiments"]) => {
            parse_id(pid, "project").and_then(|pid| list_experiments(&records, Some(pid)))
        }
        ("GET", ["experiments", id]) => {
            parse_id(id, "experiment").and_then(|id| get_experiment(&records, id))
        }
        ("GET", ["experiments", id, "report"]) => {
            parse_id(id, "experiment").and_then(|id| get_experiment_report(&records, id))
        }
        _ => return None,
    })
}

fn calculate(state: &mut AppState, method: &str, segments: &[&str], body: &Value) -> Outcome {
    match (method, segments) {
        ("POST", ["contexts"]) => create_context(state, body),
        ("POST", ["contexts", id, "rotation-keys"]) => {
            gen_rotation_keys(state, parse_id(id, "context")?, body)
        }
        ("POST", ["contexts", id, "encrypt"]) => {
            state.make_ciphertext(parse_id(id, "context")?, "encrypt", body)
        }
        ("POST", ["contexts", id, "decrypt"]) => decrypt(state, parse_id(id, "context")?, body),
        ("POST", ["contexts", id, "op"]) => run_op(state, parse_id(id, "context")?, body),
        // These make their own keys, and decrypt with them, for the one request.
        ("POST", ["bench"]) => state.ask_once("bench", body),
        ("POST", ["ppml", "linear"]) => state.ask_once("ppml/linear", body),
        ("POST", ["ppml", "logistic"]) => state.ask_once("ppml/logistic", body),
        ("POST", ["ppml", "nn"]) => state.ask_once("ppml/nn", body),
        ("POST", ["pipeline", "run"]) => state.ask_once("pipeline/run", body),
        ("POST", ["experiments"]) => create_experiment(state, body),
        _ => {
            eprintln!("[heip-server] no route for {method:?} {segments:?}");
            Err(Failure(404, "not found".to_string()))
        }
    }
}

fn to_reply(outcome: Outcome) -> (u16, Value) {
    match outcome {
        Ok(v) => (200, v),
        Err(Failure(status, e)) => (status, json!({ "error": e })),
    }
}

fn segments(path: &str) -> Vec<&str> {
    path.trim_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect()
}

fn internal_error() -> Failure {
    Failure(500, "internal error".to_string())
}

/// Runs calculations one at a time on the thread that owns the contexts:
/// OpenFHE already spreads each of them over all cores.
fn run_calculations(jobs: &mpsc::Receiver<Job>, mut state: AppState) {
    loop {
        let job = match jobs.recv_timeout(EXPIRY_INTERVAL) {
            Ok(job) => Some(job),
            Err(mpsc::RecvTimeoutError::Timeout) => None,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        state.expire(CONTEXT_TTL);
        if let Some(job) = job.filter(Job::start) {
            let outcome = catch_unwind(AssertUnwindSafe(|| {
                calculate(&mut state, &job.method, &segments(&job.path), &job.body)
            }));
            job.finish(to_reply(outcome.unwrap_or_else(|_| Err(internal_error()))));
        }
    }
}

/// Answers what needs no calculation at once, and queues the rest.
fn serve(jobs: mpsc::Receiver<Job>, state: AppState) {
    let records = state.records.clone();
    let (calculations, queue) = mpsc::channel();
    let calculating = std::thread::spawn(move || run_calculations(&queue, state));
    for job in jobs {
        let outcome = catch_unwind(AssertUnwindSafe(|| {
            answer_from_records(&records, &job.method, &segments(&job.path), &job.body)
        }));
        match outcome.unwrap_or_else(|_| Some(Err(internal_error()))) {
            Some(outcome) => job.finish(to_reply(outcome)),
            None if calculations.send(job).is_err() => break,
            None => {}
        }
    }
    drop(calculations);
    let _ = calculating.join();
}

fn setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // The error itself would show the value, which may be a secret.
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode")),
    }
}

/// A number of seconds, from 1 to a day.
fn parse_timeout(value: Option<&str>) -> Result<Duration, String> {
    let Some(value) = value.filter(|v| !v.is_empty()) else {
        return Ok(DEFAULT_TIMEOUT);
    };
    let seconds = value
        .parse()
        .ok()
        .filter(|s| (1..=MAX_TIMEOUT_SECS).contains(s));
    seconds.map(Duration::from_secs).ok_or_else(|| format!("HEIP_SERVER_TIMEOUT must be a number of seconds from 1 to {MAX_TIMEOUT_SECS}, got '{value}'"))
}

fn start() -> Result<(), String> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(8787);
    let secret = |value: &str, entry: &str| {
        configured_secret(setting(value)?, setting(entry)?).map_err(|e| format!("{entry}: {e}"))
    };
    let token = secret("HEIP_SERVER_TOKEN", "HEIP_SERVER_TOKEN_KEY")?;
    let (addr, token) = http::listen_config(setting("HEIP_SERVER_BIND")?, token, port)?;
    let timeout = parse_timeout(setting("HEIP_SERVER_TIMEOUT")?.as_deref())?;
    let mode = security::parse_mode(setting("HEIP_SECURITY_MODE")?.as_deref())?;
    let audit_key = secret("HEIP_AUDIT_KEY", "HEIP_AUDIT_KEY_ENTRY")?.map(Zeroizing::new);
    let (audit_path, anchor) = (setting("HEIP_AUDIT_LOG")?, setting("HEIP_AUDIT_ANCHOR")?);
    let audit = security::open_audit_log(
        mode,
        audit_path.as_deref(),
        anchor.as_deref(),
        audit_key.as_ref().map(|k| k.as_str()),
        token.is_some(),
    )?;
    drop(audit_key);
    let listener = TcpListener::bind(addr).map_err(|e| format!("failed to bind {addr}: {e}"))?;
    // Port 0 lets the system choose one.
    let addr = listener.local_addr().unwrap_or(addr);
    println!("[heip-server] listening on {addr}");

    let (jobs, queue) = mpsc::channel();
    std::thread::spawn(move || http::accept(&listener, token, &jobs));
    serve(
        queue,
        AppState {
            audit: audit.map(RefCell::new),
            timeout,
            ..AppState::new()
        },
    );
    Ok(())
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some(heip_worker::WORKER_ARG) {
        let mut compute = compute::Compute::default();
        heip_worker::serve(|request| compute.answer(&request));
    }
    if let Err(e) = start() {
        eprintln!("[heip-server] {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use heip_secure::audit_log::{verify_log, AuditKey};
    use heip_secure::mode::SecurityMode;

    use super::*;
    use compute::{Compute, MAX_PIPELINE_OPS, MAX_VECTOR_LEN};

    pub const WORKER_SETTING: &str = "HEIP_TEST_SERVER_WORKER";

    /// Not a test: what the processes that `worker_command` starts run.
    #[test]
    fn worker_process() {
        if std::env::var_os(WORKER_SETTING).is_some() {
            let mut compute = Compute::default();
            heip_worker::serve(|request| compute.answer(&request));
        }
    }

    fn handle(state: &mut AppState, method: &str, segments: &[&str], body: &Value) -> (u16, Value) {
        let quick = answer_from_records(&state.records, method, segments, body);
        to_reply(quick.unwrap_or_else(|| calculate(state, method, segments, body)))
    }

    fn call(state: &mut AppState, method: &str, path: &str, body: Value) -> (u16, Value) {
        let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
        handle(state, method, &segments, &body)
    }

    fn new_context(state: &mut AppState, body: Value) -> u64 {
        let (status, reply) = call(state, "POST", "/contexts", body);
        assert_eq!(status, 200, "{reply}");
        reply["context_id"].as_u64().unwrap()
    }

    fn encrypt_values(state: &mut AppState, ctx: u64, values: Value) -> u64 {
        let (status, reply) = call(
            state,
            "POST",
            &format!("/contexts/{ctx}/encrypt"),
            json!({ "values": values }),
        );
        assert_eq!(status, 200, "{reply}");
        reply["ciphertext_id"].as_u64().unwrap()
    }

    #[test]
    fn ids_are_random_and_ciphertexts_stay_with_their_context() {
        let mut state = AppState::new();
        let ours = new_context(&mut state, json!({ "preset": "fast-demo" }));
        let theirs = new_context(&mut state, json!({ "preset": "fast-demo" }));
        assert!(
            ours != 1 && theirs != ours + 1,
            "guessable ids: {ours}, {theirs}"
        );

        let ct = encrypt_values(&mut state, ours, json!([1.0, 2.0]));
        assert_eq!(
            call(
                &mut state,
                "POST",
                &format!("/contexts/{ours}/decrypt"),
                json!({ "ciphertext_id": ct })
            )
            .0,
            200
        );
        assert_eq!(
            call(
                &mut state,
                "POST",
                &format!("/contexts/{theirs}/decrypt"),
                json!({ "ciphertext_id": ct })
            )
            .0,
            400
        );
        assert_eq!(
            call(
                &mut state,
                "POST",
                &format!("/contexts/{theirs}/op"),
                json!({ "op": "add", "a": ct, "b": ct })
            )
            .0,
            400
        );
    }

    #[test]
    fn uses_of_a_secret_key_are_logged_or_refused() {
        let path =
            std::env::temp_dir().join(format!("heip_server_test_audit_{}.log", std::process::id()));
        let file = path.to_str().unwrap();
        std::fs::remove_file(&path).ok();
        let key = AuditKey::generate_hex();
        let log = AuditLog::open(
            file,
            AuditKey::from_hex(&key).unwrap(),
            SecurityMode::Production,
        )
        .unwrap();
        let mut state = AppState {
            audit: Some(RefCell::new(log)),
            ..AppState::new()
        };

        let ctx = new_context(&mut state, json!({ "preset": "fast-demo" }));
        let ct = encrypt_values(&mut state, ctx, json!([1.0, 2.0]));
        let keys = format!("/contexts/{ctx}/rotation-keys");
        let decrypt = format!("/contexts/{ctx}/decrypt");
        assert_eq!(
            call(&mut state, "POST", &keys, json!({ "indices": [1] })).0,
            200
        );
        assert_eq!(
            call(&mut state, "POST", &decrypt, json!({ "ciphertext_id": ct })).0,
            200
        );
        assert_eq!(call(&mut state, "POST", "/ppml/linear", json!({})).0, 200);

        assert_eq!(
            verify_log(file, &AuditKey::from_hex(&key).unwrap()).unwrap(),
            4
        );
        let log = std::fs::read_to_string(&path).unwrap();
        let actions: Vec<Value> = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["action"].clone())
            .collect();
        assert_eq!(
            actions,
            ["key_gen", "rotation_key_gen", "decrypt", "temporary_keys"]
        );
        assert!(
            log.contains(&format!("context {ctx}, ciphertext {ct}")),
            "{log}"
        );

        // A folder in place of the file makes every write fail.
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert_eq!(
            call(&mut state, "POST", &decrypt, json!({ "ciphertext_id": ct })).0,
            500
        );
        assert_eq!(
            call(&mut state, "POST", &keys, json!({ "indices": [2] })).0,
            500
        );
        assert_eq!(call(&mut state, "POST", "/ppml/linear", json!({})).0, 500);
        assert_eq!(
            call(
                &mut state,
                "POST",
                "/contexts",
                json!({ "preset": "fast-demo" })
            )
            .0,
            500
        );
        assert_eq!(
            state.contexts.len(),
            1,
            "kept a context whose key generation wasn't logged"
        );
        assert_eq!(state.contexts[&ctx].rotation_indices, HashSet::from([1]));
        // Work without the secret key goes on.
        encrypt_values(&mut state, ctx, json!([3.0]));
        std::fs::remove_dir(&path).ok();
    }

    #[test]
    fn excessive_requests_are_rejected() {
        let mut state = AppState::new();
        let ctx = new_context(&mut state, json!({ "preset": "fast-demo" }));
        let keys = format!("/contexts/{ctx}/rotation-keys");
        let encrypt = format!("/contexts/{ctx}/encrypt");
        for (path, body) in [
            ("/bench", json!({ "vector_len": u64::MAX })),
            ("/bench", json!({ "vector_len": MAX_VECTOR_LEN + 1 })),
            ("/bench", json!({ "iterations": u32::MAX })),
            ("/bench", json!({ "iterations": 0 })),
            ("/contexts", json!({ "batch_size": 1u64 << 31 })),
            ("/contexts", json!({ "batch_size": 0 })),
            (
                "/experiments",
                json!({ "num_samples": 1_000_000_000_000u64 }),
            ),
            ("/experiments", json!({ "num_samples": 0 })),
            ("/experiments", json!({ "num_features": u64::MAX })),
            (
                "/pipeline/run",
                json!({ "ops": vec!["mul_self"; MAX_PIPELINE_OPS + 1] }),
            ),
            ("/projects", json!({ "name": "x".repeat(MAX_NAME_LEN + 1) })),
            (
                keys.as_str(),
                json!({ "indices": (1..=33).collect::<Vec<i32>>() }),
            ),
            (keys.as_str(), json!({ "indices": [i32::MIN] })),
            (
                encrypt.as_str(),
                json!({ "values": vec![1; MAX_VECTOR_LEN as usize + 1] }),
            ),
            (encrypt.as_str(), json!({ "values": [] })),
        ] {
            let (status, reply) = call(&mut state, "POST", path, body);
            assert_eq!(status, 400, "{path}: {reply}");
        }
        assert_eq!(
            call(&mut state, "POST", &keys, json!({ "indices": [1, 2] })).0,
            200
        );
        assert_eq!(
            call(
                &mut state,
                "POST",
                &keys,
                json!({ "indices": (3..=33).collect::<Vec<i32>>() })
            )
            .0,
            400
        );
    }

    #[test]
    fn unused_contexts_are_dropped_with_their_ciphertexts() {
        let mut state = AppState::new();
        let first = new_context(&mut state, json!({ "preset": "fast-demo" }));
        encrypt_values(&mut state, first, json!([1.0]));
        state.expire(CONTEXT_TTL);
        assert_eq!((state.contexts.len(), state.ciphertexts.len()), (1, 1));

        for _ in 0..MAX_CONTEXTS {
            new_context(&mut state, json!({ "preset": "fast-demo" }));
        }
        assert_eq!(state.contexts.len(), MAX_CONTEXTS);
        assert!(!state.contexts.contains_key(&first) && state.ciphertexts.is_empty());

        let last = *state.contexts.keys().next().unwrap();
        for _ in 0..=MAX_CIPHERTEXTS {
            encrypt_values(&mut state, last, json!([1.0]));
        }
        assert_eq!(state.ciphertexts.len(), MAX_CIPHERTEXTS);

        state.expire(Duration::ZERO);
        assert!(state.contexts.is_empty() && state.ciphertexts.is_empty());
    }

    #[test]
    fn a_context_is_idle_only_from_the_end_of_a_calculation() {
        let mut state = AppState::new();
        let ctx = new_context(&mut state, json!({ "preset": "fast-demo" }));
        let ct = encrypt_values(&mut state, ctx, json!([1.0]));
        let begin = Instant::now();
        state
            .ask_context(ctx, &json!({ "do": "decrypt", "id": ct }), DEFAULT_TIMEOUT)
            .unwrap();
        let took = begin.elapsed();
        let last_used = state.contexts[&ctx].last_used.get();
        assert!(
            last_used.duration_since(begin) > took / 2,
            "idle since the start of the calculation"
        );
    }

    #[test]
    fn integer_schemes_encrypt_compute_and_decrypt() {
        for scheme in ["bfv", "bgv"] {
            let mut state = AppState::new();
            let ctx = new_context(&mut state, json!({ "scheme": scheme }));
            let a = encrypt_values(&mut state, ctx, json!([1, -2, 3]));

            let (status, scaled) = call(
                &mut state,
                "POST",
                &format!("/contexts/{ctx}/op"),
                json!({ "op": "mul_scalar", "a": a, "scalar": 5 }),
            );
            assert_eq!(status, 200, "{scheme}: {scaled}");
            let (status, reply) = call(
                &mut state,
                "POST",
                &format!("/contexts/{ctx}/decrypt"),
                json!({ "ciphertext_id": scaled["ciphertext_id"] }),
            );
            assert_eq!(
                (status, reply),
                (200, json!({ "values": [5, -10, 15] })),
                "{scheme}"
            );

            assert_eq!(
                call(
                    &mut state,
                    "POST",
                    &format!("/contexts/{ctx}/encrypt"),
                    json!({ "values": [1.5] })
                )
                .0,
                400
            );
            assert_eq!(
                call(
                    &mut state,
                    "POST",
                    &format!("/contexts/{ctx}/op"),
                    json!({ "op": "mul_scalar", "a": a, "scalar": 0.5 })
                )
                .0,
                400
            );
        }
    }

    #[test]
    fn a_calculation_that_takes_too_long_costs_only_its_context() {
        let mut state = AppState::new();
        let (slow, other) = (
            new_context(&mut state, json!({ "preset": "fast-demo" })),
            new_context(&mut state, json!({ "preset": "fast-demo" })),
        );
        let lost = encrypt_values(&mut state, slow, json!([1.0]));
        let kept = encrypt_values(&mut state, other, json!([2.0]));

        // The process is gone when this returns: see heip-worker's tests.
        let Failure(status, message) = state
            .ask_context(slow, &json!({ "do": "spin" }), Duration::from_millis(300))
            .unwrap_err();
        assert!(
            status == 504
                && message.contains("longer than 0.3 seconds")
                && message.contains("lost"),
            "{message}"
        );
        assert!(!state.contexts.contains_key(&slow) && !state.ciphertexts.contains_key(&lost));
        for (path, body) in [
            ("encrypt", json!({ "values": [1.0] })),
            ("decrypt", json!({ "ciphertext_id": lost })),
            ("rotation-keys", json!({ "indices": [1] })),
        ] {
            let (status, reply) = call(
                &mut state,
                "POST",
                &format!("/contexts/{slow}/{path}"),
                body,
            );
            assert!(
                status == 410
                    && reply["error"]
                        .as_str()
                        .unwrap()
                        .contains("create a new one"),
                "{path}: {status} {reply}"
            );
        }

        let (status, reply) = call(
            &mut state,
            "POST",
            &format!("/contexts/{other}/decrypt"),
            json!({ "ciphertext_id": kept }),
        );
        // CKKS only gives results that are close.
        assert!(
            status == 200 && (reply["values"][0].as_f64().unwrap() - 2.0).abs() < 1e-6,
            "{status} {reply}"
        );
        new_context(&mut state, json!({ "preset": "fast-demo" }));
    }

    #[test]
    fn a_crash_is_reported_and_the_server_goes_on() {
        let mut state = AppState::new();
        let ctx = new_context(&mut state, json!({ "preset": "fast-demo" }));
        let Failure(status, message) = state
            .ask_context(ctx, &json!({ "do": "abort" }), DEFAULT_TIMEOUT)
            .unwrap_err();
        assert!(
            status == 500 && message.contains("ended unexpectedly") && message.contains("lost"),
            "{message}"
        );
        assert_eq!(
            call(
                &mut state,
                "POST",
                &format!("/contexts/{ctx}/encrypt"),
                json!({ "values": [1.0] })
            )
            .0,
            410
        );

        assert_eq!(state.ask_once("abort", &json!({})).unwrap_err().0, 500);
        state.timeout = Duration::from_millis(300);
        assert_eq!(state.ask_once("spin", &json!({})).unwrap_err().0, 504);
        state.timeout = DEFAULT_TIMEOUT;
        assert_eq!(call(&mut state, "POST", "/ppml/linear", json!({})).0, 200);
    }

    #[test]
    fn a_key_is_logged_before_it_is_made() {
        let path = std::env::temp_dir().join(format!(
            "heip_server_test_audit_first_{}.log",
            std::process::id()
        ));
        std::fs::remove_file(&path).ok();
        let log = AuditLog::open(
            path.to_str().unwrap(),
            AuditKey::from_hex(&AuditKey::generate_hex()).unwrap(),
            SecurityMode::Demo,
        )
        .unwrap();
        // Too short for a process to even start.
        let mut state = AppState {
            audit: Some(RefCell::new(log)),
            timeout: Duration::ZERO,
            ..AppState::new()
        };
        assert_eq!(
            call(
                &mut state,
                "POST",
                "/contexts",
                json!({ "preset": "fast-demo" })
            )
            .0,
            504
        );
        assert!(std::fs::read_to_string(&path).unwrap().contains("key_gen"));
        assert!(state.contexts.is_empty());
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn requests_without_a_calculation_do_not_wait_for_one() {
        let (jobs, queue) = mpsc::channel();
        // Nothing takes the calculation, as if another one were running.
        let state = AppState::new();
        let records = state.records.clone();
        assert!(answer_from_records(&records, "POST", &["contexts"], &json!({})).is_none());
        std::thread::spawn(move || serve(queue, state));
        let (bench, slow) = Job::new(
            "POST",
            "/bench",
            json!({ "iterations": 100, "vector_len": 8 }),
        );
        let (health, quick) = Job::new("GET", "/health", Value::Null);
        jobs.send(bench).unwrap();
        jobs.send(health).unwrap();
        assert_eq!(quick.recv().unwrap(), (200, json!({ "status": "ok" })));
        assert!(slow.try_recv().is_err(), "the benchmark was already done");
        assert_eq!(slow.recv().unwrap().0, 200);
    }

    #[test]
    fn the_time_limit_is_checked() {
        assert_eq!(parse_timeout(None), Ok(DEFAULT_TIMEOUT));
        assert_eq!(parse_timeout(Some("5")), Ok(Duration::from_secs(5)));
        for bad in ["0", "-1", "1.5", "5s", "86401"] {
            assert!(parse_timeout(Some(bad)).is_err(), "{bad}");
        }
    }
}
