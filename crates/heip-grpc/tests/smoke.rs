use heip_grpc::proto::heip_service_client::HeipServiceClient;
use heip_grpc::proto::heip_service_server::HeipServiceServer;
use heip_grpc::proto::{HealthRequest, RunBenchmarkRequest};
use heip_grpc::HeipServiceImpl;

#[tokio::test]
async fn health_and_benchmark_over_real_grpc() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(HeipServiceServer::new(HeipServiceImpl))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });

    // Give the server a moment to start accepting.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let mut client = HeipServiceClient::connect(format!("http://{addr}")).await.expect("connect");

    let health = client.health(HealthRequest {}).await.unwrap();
    assert_eq!(health.into_inner().status, "ok");

    let bench = client
        .run_benchmark(RunBenchmarkRequest { scheme: "ckks".to_string(), preset: "fast-demo".to_string(), vector_len: 4, iterations: 1 })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bench.scheme, "ckks");
    assert_eq!(bench.vector_len, 4);
    assert!(bench.encrypt_time_ns > 0, "expected a real measured encrypt time, got 0");
    assert!(bench.ciphertext_size_bytes > 0, "expected a real measured ciphertext size, got 0");
}
