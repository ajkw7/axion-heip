pub mod proto {
    tonic::include_proto!("heip");
}

use heip_core::SchemeKind;
use heip_core::Preset;
use tonic::{Request, Response, Status};

use proto::heip_service_server::HeipService;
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
        other => Err(Status::invalid_argument(format!("unknown scheme '{other}'"))),
    }
}

#[allow(clippy::result_large_err)]
fn parse_preset(s: &str) -> Result<Preset, Status> {
    match s.to_ascii_lowercase().as_str() {
        "fast-demo" => Ok(Preset::FastDemo),
        "balanced" => Ok(Preset::Balanced),
        "deep-circuit" => Ok(Preset::DeepCircuit),
        "high-security" => Ok(Preset::HighSecurity),
        other => Err(Status::invalid_argument(format!("unknown preset '{other}'"))),
    }
}

#[derive(Default)]
pub struct HeipServiceImpl;

#[tonic::async_trait]
impl HeipService for HeipServiceImpl {
    async fn health(&self, _request: Request<HealthRequest>) -> Result<Response<HealthResponse>, Status> {
        Ok(Response::new(HealthResponse { status: "ok".to_string() }))
    }

    async fn run_benchmark(&self, request: Request<RunBenchmarkRequest>) -> Result<Response<RunBenchmarkResponse>, Status> {
        let req = request.into_inner();
        let scheme = parse_scheme(&req.scheme)?;
        let preset = parse_preset(&req.preset)?;
        let iterations = if req.iterations == 0 { 3 } else { req.iterations };

        // Real HE work runs inside a blocking-safe call — heip-core's FFI
        // is synchronous, so it's spawned on tokio's blocking pool rather
        // than run directly on the async executor thread.
        let sample = tokio::task::spawn_blocking(move || heip_bench::run_sample(scheme, preset, req.vector_len as usize, iterations))
            .await
            .map_err(|e| Status::internal(format!("task join error: {e}")))?
            .map_err(|e| Status::internal(e.to_string()))?;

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
