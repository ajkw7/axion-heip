#[allow(
    clippy::result_large_err,
    reason = "generated code that returns tonic's own Status"
)]
pub mod proto {
    tonic::include_proto!("heip");
}

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use heip_core::Preset;
use heip_core::SchemeKind;
use heip_worker::{CallError, Worker};
use serde_json::{json, Value};
use tokio::sync::Semaphore;
use tonic::service::interceptor::InterceptedService;
use tonic::{Request, Response, Status};

use proto::heip_service_server::{HeipService, HeipServiceServer};
use proto::{HealthRequest, HealthResponse, RunBenchmarkRequest, RunBenchmarkResponse};

// `Status` (176 bytes) is tonic's standard gRPC error type and the return
// type every handler in this file already propagates via `?`; boxing it
// here would just add an unbox at every call site for no benefit.
#[allow(clippy::result_large_err)]
fn parse_scheme(s: &str) -> Result<SchemeKind, Status> {
    match s.to_ascii_lowercase().as_str() {
        "ckks" => Ok(SchemeKind::Ckks),
        "bfv" => Ok(SchemeKind::Bfv),
        "bgv" => Ok(SchemeKind::Bgv),
        other => Err(Status::invalid_argument(format!(
            "unknown scheme '{other}'"
        ))),
    }
}

#[allow(clippy::result_large_err)]
fn parse_preset(s: &str) -> Result<Preset, Status> {
    match s.to_ascii_lowercase().as_str() {
        "fast-demo" => Ok(Preset::FastDemo),
        "balanced" => Ok(Preset::Balanced),
        "deep-circuit" => Ok(Preset::DeepCircuit),
        "high-security" => Ok(Preset::HighSecurity),
        other => Err(Status::invalid_argument(format!(
            "unknown preset '{other}'"
        ))),
    }
}

// The same limits as heip-server's /bench.
const MAX_VECTOR_LEN: u64 = 32_768;
const MAX_ITERATIONS: u32 = 100;

/// Held by the running benchmark. OpenFHE already uses all cores, so a second
/// benchmark would only hold memory and skew the timings.
static BENCHMARK_SLOT: Semaphore = Semaphore::const_new(1);

/// Runs `work` on the blocking pool if `slot` is free. The slot stays taken
/// until `work` returns, even if the client has disconnected by then.
#[allow(clippy::result_large_err)]
async fn run_exclusively<T: Send + 'static>(
    slot: &'static Semaphore,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Status> {
    let permit = slot
        .try_acquire()
        .map_err(|_| Status::resource_exhausted("another benchmark is running; try again later"))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    .map_err(|e| Status::internal(format!("task join error: {e}")))
}

/// How long a benchmark may run, unless `HEIP_GRPC_TIMEOUT` says so.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(300);
const MAX_TIMEOUT_SECS: u64 = 24 * 60 * 60;
static TIMEOUT: OnceLock<Duration> = OnceLock::new();
static WORKER_PROGRAM: OnceLock<String> = OnceLock::new();

/// Sets how many seconds a benchmark may run. Call it before serving.
pub fn set_timeout(seconds: &str) -> Result<(), String> {
    let limit = seconds
        .parse()
        .ok()
        .filter(|s| (1..=MAX_TIMEOUT_SECS).contains(s))
        .map(Duration::from_secs);
    let limit = limit.ok_or_else(|| format!("HEIP_GRPC_TIMEOUT must be a number of seconds from 1 to {MAX_TIMEOUT_SECS}, got '{seconds}'"))?;
    TIMEOUT
        .set(limit)
        .map_err(|_| "the timeout is already set".to_string())
}

/// Names the `heip-grpc-server` program, for a program that serves this
/// service but isn't it. Every benchmark runs in a new process of it.
pub fn set_worker_program(path: &str) {
    let _ = WORKER_PROGRAM.set(path.to_string());
}

/// What such a process does: an OpenFHE call can't be interrupted, but the
/// process can be killed.
pub fn serve_as_worker() -> ! {
    heip_worker::serve(|request| match benchmark(&request) {
        Ok(sample) => json!({ "ok": sample }),
        Err(e) => json!({ "error": e }),
    })
}

fn benchmark(request: &Value) -> Result<Value, String> {
    let text = |name: &str| request[name].as_str().unwrap_or_default();
    let number = |name: &str| {
        request[name]
            .as_u64()
            .ok_or_else(|| format!("missing {name}"))
    };
    let refused = |status: Status| status.message().to_string();
    let scheme = parse_scheme(text("scheme")).map_err(refused)?;
    let preset = parse_preset(text("preset")).map_err(refused)?;
    let vector_len = usize::try_from(number("vector_len")?).map_err(|e| e.to_string())?;
    let iterations = u32::try_from(number("iterations")?).map_err(|e| e.to_string())?;
    let sample = heip_bench::run_sample(scheme, preset, vector_len, iterations)
        .map_err(|e| e.to_string())?;
    serde_json::to_value(sample).map_err(|e| e.to_string())
}

/// Runs one benchmark in a process of its own, which is gone when this returns.
#[allow(clippy::result_large_err)]
fn run_in_worker(
    request: &Value,
    limit: Duration,
    abandoned: &AtomicBool,
) -> Result<heip_bench::Sample, Status> {
    let command = match WORKER_PROGRAM.get() {
        Some(program) => {
            let mut command = Command::new(program);
            command.arg(heip_worker::WORKER_ARG);
            Ok(command)
        }
        None => heip_worker::this_program(),
    };
    let mut worker = command
        .and_then(Worker::spawn)
        .map_err(|e| Status::internal(format!("can't start a process for the benchmark: {e}")))?;
    let mut reply = worker
        .call(request, limit, || abandoned.load(Ordering::SeqCst))
        .map_err(|e| {
            let status = match e {
                CallError::TimedOut => Status::deadline_exceeded(format!(
                    "the benchmark took longer than {} seconds and was stopped",
                    limit.as_secs_f64()
                )),
                CallError::Abandoned => {
                    Status::cancelled("the benchmark was stopped, because the client is gone")
                }
                CallError::Failed(how) => {
                    Status::internal(format!("the benchmark ended unexpectedly: {how}"))
                }
            };
            eprintln!("[heip-grpc-server] {}", status.message());
            status
        })?;
    if let Some(message) = reply["error"].as_str() {
        return Err(Status::internal(message));
    }
    serde_json::from_value(reply["ok"].take())
        .map_err(|e| Status::internal(format!("the benchmark sent an invalid result: {e}")))
}

/// Tells the benchmark when the client is gone: tonic then drops the call.
struct AbandonOnDrop(Arc<AtomicBool>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

const MIN_TOKEN_LEN: usize = 16;

/// Where to listen, and the token clients must send. Loopback works without
/// any setup; every other address requires a token.
pub fn listen_config(
    bind: Option<String>,
    token: Option<String>,
    port: u16,
) -> Result<(SocketAddr, Option<String>), String> {
    let ip = match bind.filter(|b| !b.is_empty()) {
        Some(bind) => bind
            .parse()
            .map_err(|_| format!("HEIP_GRPC_BIND must be an IP address, got '{bind}'"))?,
        None => IpAddr::V4(Ipv4Addr::LOCALHOST),
    };
    let token = token.filter(|t| !t.is_empty());
    if let Some(token) = &token {
        if token.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "HEIP_GRPC_TOKEN must be at least {MIN_TOKEN_LEN} characters"
            ));
        }
    } else if !ip.is_loopback() {
        return Err(format!("refusing to listen on {ip} without authentication: set HEIP_GRPC_TOKEN, or bind to 127.0.0.1"));
    }
    Ok((SocketAddr::new(ip, port), token))
}

/// Compares every byte, so timing doesn't show how much of a guess matched.
fn same_token(given: &str, token: &str) -> bool {
    given.len() == token.len()
        && given
            .bytes()
            .zip(token.bytes())
            .fold(0, |diff, (a, b)| diff | (a ^ b))
            == 0
}

/// The service, requiring `authorization: Bearer <token>` when a token is set.
#[allow(clippy::result_large_err, clippy::type_complexity)]
pub fn authenticated_service(
    token: Option<String>,
) -> InterceptedService<
    HeipServiceServer<HeipServiceImpl>,
    impl FnMut(Request<()>) -> Result<Request<()>, Status> + Clone,
> {
    let token: Option<Arc<str>> = token.map(Arc::from);
    HeipServiceServer::with_interceptor(HeipServiceImpl, move |request: Request<()>| {
        let given = request
            .metadata()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        match &token {
            Some(token) if !given.is_some_and(|given| same_token(given, token)) => {
                Err(Status::unauthenticated("missing or wrong bearer token"))
            }
            _ => Ok(request),
        }
    })
}

#[derive(Default)]
pub struct HeipServiceImpl;

#[tonic::async_trait]
impl HeipService for HeipServiceImpl {
    async fn health(
        &self,
        _request: Request<HealthRequest>,
    ) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse {
            status: "ok".to_string(),
        }))
    }

    async fn run_benchmark(
        &self,
        request: Request<RunBenchmarkRequest>,
    ) -> Result<Response<RunBenchmarkResponse>, Status> {
        let req = request.into_inner();
        parse_scheme(&req.scheme)?;
        parse_preset(&req.preset)?;
        let iterations = if req.iterations == 0 {
            3
        } else {
            req.iterations
        };
        if iterations > MAX_ITERATIONS {
            return Err(Status::invalid_argument(format!(
                "'iterations' can be at most {MAX_ITERATIONS}"
            )));
        }
        if req.vector_len > MAX_VECTOR_LEN {
            return Err(Status::invalid_argument(format!(
                "'vector_len' can be at most {MAX_VECTOR_LEN}"
            )));
        }

        // Waiting for the worker process blocks, so it happens on tokio's
        // blocking pool rather than on the async executor thread.
        let work = json!({ "scheme": req.scheme, "preset": req.preset, "vector_len": req.vector_len, "iterations": iterations });
        let limit = *TIMEOUT.get_or_init(|| DEFAULT_TIMEOUT);
        let abandoned = Arc::new(AtomicBool::new(false));
        let _guard = AbandonOnDrop(abandoned.clone());
        #[allow(clippy::result_large_err)]
        let sample = run_exclusively(&BENCHMARK_SLOT, move || {
            run_in_worker(&work, limit, &abandoned)
        })
        .await??;

        Ok(Response::new(RunBenchmarkResponse {
            scheme: sample.scheme,
            preset: sample.preset,
            vector_len: sample.vector_len as u64,
            encrypt_time_ns: sample.encrypt_time_ns,
            mul_time_ns: sample.mul_time_ns,
            ciphertext_size_bytes: sample.ciphertext_size_bytes as u64,
            ring_dimension: sample.ring_dimension,
            security_bits: sample.security_bits,
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    fn request(vector_len: u64, iterations: u32) -> Request<RunBenchmarkRequest> {
        Request::new(RunBenchmarkRequest {
            scheme: "ckks".to_string(),
            preset: "fast-demo".to_string(),
            vector_len,
            iterations,
        })
    }

    #[tokio::test]
    async fn oversized_benchmarks_are_rejected() {
        for (vector_len, iterations) in [
            (MAX_VECTOR_LEN + 1, 1),
            (u64::MAX, 1),
            (4, MAX_ITERATIONS + 1),
            (4, u32::MAX),
        ] {
            let status = HeipServiceImpl
                .run_benchmark(request(vector_len, iterations))
                .await
                .unwrap_err();
            assert_eq!(
                status.code(),
                tonic::Code::InvalidArgument,
                "{vector_len} x {iterations}"
            );
        }
    }

    #[tokio::test]
    async fn only_one_benchmark_runs_at_a_time() {
        let running = BENCHMARK_SLOT.acquire().await.unwrap();
        let status = HeipServiceImpl
            .run_benchmark(request(4, 1))
            .await
            .unwrap_err();
        assert_eq!(status.code(), tonic::Code::ResourceExhausted);
        drop(running);
    }

    #[tokio::test]
    async fn an_abandoned_benchmark_keeps_its_slot_until_it_ends() {
        static SLOT: Semaphore = Semaphore::const_new(1);
        let (started, has_started) = tokio::sync::oneshot::channel();
        let (finish, finished) = mpsc::channel::<()>();
        let call = tokio::spawn(run_exclusively(&SLOT, move || {
            started.send(()).unwrap();
            finished.recv().ok();
        }));
        has_started.await.unwrap();
        // What tonic does when the client goes away.
        call.abort();
        assert!(call.await.unwrap_err().is_cancelled());
        assert_eq!(
            run_exclusively(&SLOT, || ()).await.unwrap_err().code(),
            tonic::Code::ResourceExhausted
        );

        finish.send(()).unwrap();
        drop(SLOT.acquire().await.unwrap());
        assert!(run_exclusively(&SLOT, || ()).await.is_ok());
    }
}
