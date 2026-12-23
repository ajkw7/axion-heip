//! Starts the real `heip-grpc-server` program and has it stop benchmarks.

use std::io::Read;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use heip_grpc::proto::heip_service_client::HeipServiceClient;
use heip_grpc::proto::{HealthRequest, RunBenchmarkRequest};
use tonic::transport::Channel;
use tonic::{Code, Request};

struct Server(Child);

impl Server {
    async fn start(timeout: &str) -> (Self, HeipServiceClient<Channel>) {
        // Free a moment ago; the server doesn't say which port it chose.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let process = Command::new(env!("CARGO_BIN_EXE_heip-grpc-server"))
            .arg(port.to_string())
            .env("HEIP_GRPC_TIMEOUT", timeout)
            .env_remove("HEIP_GRPC_BIND")
            .env_remove("HEIP_GRPC_TOKEN")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let server = Self(process);
        for _ in 0..200 {
            let address = format!("http://127.0.0.1:{port}");
            if let Ok(client) = HeipServiceClient::connect(address).await {
                return (server, client);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the server did not start");
    }

    /// What the server and its workers printed. Returns only once all of them
    /// are gone, because they share the pipe.
    fn kill(mut self) -> String {
        self.0.kill().unwrap();
        self.0.wait().unwrap();
        let mut text = String::new();
        let mut errors = self.0.stderr.take().unwrap();
        errors.read_to_string(&mut text).unwrap();
        text
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn benchmark(preset: &str, iterations: u32) -> Request<RunBenchmarkRequest> {
    Request::new(RunBenchmarkRequest {
        scheme: "ckks".to_string(),
        preset: preset.to_string(),
        vector_len: 8,
        iterations,
    })
}

#[tokio::test]
async fn a_benchmark_is_stopped_at_the_time_limit() {
    let (server, mut client) = Server::start("2").await;
    // It has to take longer than that, also with a stand-in for OpenFHE.
    let slow = client.run_benchmark(benchmark("high-security", 100)).await;
    let status = slow.unwrap_err();
    assert_eq!(status.code(), Code::DeadlineExceeded, "{status}");
    client.health(HealthRequest {}).await.unwrap();
    client
        .run_benchmark(benchmark("fast-demo", 1))
        .await
        .unwrap();
    assert!(server.kill().contains("longer than 2 seconds"));
}

#[tokio::test]
async fn a_benchmark_is_stopped_when_the_client_gives_up() {
    let (server, mut client) = Server::start("300").await;
    let slow = client.run_benchmark(benchmark("high-security", 100));
    let result = tokio::time::timeout(Duration::from_millis(500), slow).await;
    assert!(result.is_err(), "too fast for this test");
    // The next one can start as soon as the process is gone.
    let mut next = client.run_benchmark(benchmark("fast-demo", 1)).await;
    for _ in 0..200 {
        if !matches!(&next, Err(e) if e.code() == Code::ResourceExhausted) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        next = client.run_benchmark(benchmark("fast-demo", 1)).await;
    }
    next.unwrap();
    assert!(server.kill().contains("the client is gone"));
}
