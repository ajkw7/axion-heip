//! Distributed experiments: a controller that fans a benchmark matrix
//! (schemes × presets × vector lengths) out across several `heip-server`
//! worker processes over plain HTTP, one thread per worker, and collects
//! the results. Each worker is just `heip-server`'s existing `/bench`
//! endpoint — no new server-side capability, just a client that dispatches
//! real jobs to real (possibly remote) processes and measures real
//! wall-clock speedup from doing so concurrently.
//!
//! The HTTP client here is hand-rolled over `TcpStream` (same "no
//! framework" convention as `net.rs`'s serve/connect protocol) rather than
//! pulling in a new HTTP client crate — `heip-server` speaks plain
//! HTTP/1.1 via `tiny_http`, so a minimal client is a few dozen lines, not
//! a new dependency.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

#[derive(Debug, Clone)]
pub struct Job {
    pub scheme: String,
    pub preset: String,
    pub vector_len: usize,
    pub iterations: u32,
}

#[derive(Debug)]
pub struct JobResult {
    pub job: Job,
    pub worker: String,
    pub outcome: Result<Value, String>,
    pub latency: Duration,
}

fn strip_scheme(addr: &str) -> &str {
    addr.trim_start_matches("http://").trim_start_matches("https://").trim_end_matches('/')
}

fn http_post_json(addr: &str, path: &str, body: &Value) -> Result<Value, String> {
    let host = strip_scheme(addr);
    let mut stream = TcpStream::connect(host).map_err(|e| format!("connect {host} failed: {e}"))?;
    stream.set_read_timeout(Some(Duration::from_secs(300))).ok();

    let body_bytes = body.to_string();
    let request =
        format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body_bytes.len(), body_bytes);
    stream.write_all(request.as_bytes()).map_err(|e| format!("write to {host} failed: {e}"))?;
    stream.flush().ok();

    let mut response = String::new();
    stream.read_to_string(&mut response).map_err(|e| format!("read from {host} failed: {e}"))?;

    let header_end = response.find("\r\n\r\n").ok_or_else(|| format!("malformed HTTP response from {host}"))?;
    let status_line = response.lines().next().unwrap_or("");
    let status_ok = status_line.contains(" 200 ");
    let body_text = &response[header_end + 4..];
    let json_body: Value = serde_json::from_str(body_text).map_err(|e| format!("invalid JSON from {host}: {e} (body: {body_text})"))?;

    if !status_ok {
        return Err(format!("{host} returned '{status_line}': {json_body}"));
    }
    Ok(json_body)
}

/// Builds the full schemes × presets × vector_lens job matrix, round-robin
/// assigns jobs to workers, then dispatches each worker's assigned jobs
/// concurrently (one thread per worker, jobs within a worker run
/// sequentially against that worker). Returns results in job-matrix order
/// (not completion order), so output stays deterministic regardless of
/// which worker finishes first.
pub fn run_matrix(workers: &[String], schemes: &[String], presets: &[String], vector_lens: &[usize], iterations: u32) -> (Vec<JobResult>, Duration) {
    let mut jobs = Vec::new();
    for scheme in schemes {
        for preset in presets {
            for &vl in vector_lens {
                jobs.push(Job { scheme: scheme.clone(), preset: preset.clone(), vector_len: vl, iterations });
            }
        }
    }

    let per_worker: Vec<Mutex<VecDeque<(usize, Job)>>> = workers.iter().map(|_| Mutex::new(VecDeque::new())).collect();
    for (i, job) in jobs.into_iter().enumerate() {
        per_worker[i % workers.len()].lock().unwrap().push_back((i, job));
    }

    let total_jobs: usize = per_worker.iter().map(|q| q.lock().unwrap().len()).sum();
    let results: Arc<Mutex<Vec<Option<JobResult>>>> = Arc::new(Mutex::new((0..total_jobs).map(|_| None).collect()));

    let start = Instant::now();
    std::thread::scope(|scope| {
        for (worker, queue) in workers.iter().zip(per_worker.iter()) {
            let results = Arc::clone(&results);
            scope.spawn(move || {
                let mut queue = queue.lock().unwrap();
                let my_jobs: Vec<(usize, Job)> = queue.drain(..).collect();
                drop(queue);
                for (idx, job) in my_jobs {
                    let body = serde_json::json!({
                        "scheme": job.scheme, "preset": job.preset, "vector_len": job.vector_len, "iterations": job.iterations,
                    });
                    let job_start = Instant::now();
                    let outcome = http_post_json(worker, "/bench", &body);
                    let latency = job_start.elapsed();
                    results.lock().unwrap()[idx] = Some(JobResult { job, worker: worker.clone(), outcome, latency });
                }
            });
        }
    });
    let elapsed = start.elapsed();

    let results = Arc::try_unwrap(results).unwrap().into_inner().unwrap().into_iter().map(|r| r.expect("every job index must be filled")).collect();
    (results, elapsed)
}

pub fn render_text(results: &[JobResult], total_wall_time: Duration) -> String {
    let mut out = String::from("distributed benchmark matrix results:\n");
    out.push_str(&format!("{:<8} {:<14} {:<6} {:<24} {:<10} {}\n", "scheme", "preset", "vlen", "worker", "latency", "outcome"));
    let mut ok_count = 0;
    for r in results {
        match &r.outcome {
            Ok(v) => {
                ok_count += 1;
                out.push_str(&format!(
                    "{:<8} {:<14} {:<6} {:<24} {:<10.1?} encrypt={}ns mul={}ns\n",
                    r.job.scheme,
                    r.job.preset,
                    r.job.vector_len,
                    r.worker,
                    r.latency,
                    v.get("encrypt_time_ns").and_then(|x| x.as_u64()).unwrap_or(0),
                    v.get("mul_time_ns").and_then(|x| x.as_u64()).unwrap_or(0),
                ));
            }
            Err(e) => {
                out.push_str(&format!("{:<8} {:<14} {:<6} {:<24} {:<10.1?} ERROR: {e}\n", r.job.scheme, r.job.preset, r.job.vector_len, r.worker, r.latency));
            }
        }
    }
    let sum_worker_latency: Duration = results.iter().map(|r| r.latency).sum();
    out.push_str(&format!(
        "\n{}/{} jobs succeeded. wall_time={:.2}s, sum_of_worker_latencies={:.2}s ({} worker(s)) — sum/wall > 1 means real concurrency, not just sequential dispatch.\n",
        ok_count,
        results.len(),
        total_wall_time.as_secs_f64(),
        sum_worker_latency.as_secs_f64(),
        results.iter().map(|r| r.worker.clone()).collect::<std::collections::HashSet<_>>().len(),
    ));
    out
}
