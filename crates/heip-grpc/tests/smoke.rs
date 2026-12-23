use heip_grpc::proto::heip_service_client::HeipServiceClient;
use heip_grpc::proto::heip_service_server::HeipServiceServer;
use heip_grpc::proto::{HealthRequest, RunBenchmarkRequest};
use heip_grpc::HeipServiceImpl;

#[tokio::test]
async fn health_and_benchmark_over_real_grpc() {
    heip_grpc::set_worker_program(env!("CARGO_BIN_EXE_heip-grpc-server"));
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

    let mut client = HeipServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");

    let health = client.health(HealthRequest {}).await.unwrap();
    assert_eq!(health.into_inner().status, "ok");

    let bench = client
        .run_benchmark(RunBenchmarkRequest {
            scheme: "ckks".to_string(),
            preset: "fast-demo".to_string(),
            vector_len: 4,
            iterations: 1,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(bench.scheme, "ckks");
    assert_eq!(bench.vector_len, 4);
    assert!(
        bench.encrypt_time_ns > 0,
        "expected a real measured encrypt time, got 0"
    );
    assert!(
        bench.ciphertext_size_bytes > 0,
        "expected a real measured ciphertext size, got 0"
    );
}

#[test]
fn only_loopback_listens_without_a_token() {
    let config = |bind: Option<&str>, token: Option<&str>| {
        heip_grpc::listen_config(bind.map(str::to_string), token.map(str::to_string), 9090)
    };
    assert_eq!(config(None, None).unwrap().0.to_string(), "127.0.0.1:9090");
    assert!(config(Some("0.0.0.0"), None).is_err());
    assert!(config(Some("0.0.0.0"), Some("short")).is_err());
    assert!(config(Some("0.0.0.0"), Some("0123456789abcdef")).is_ok());
}

#[tokio::test]
async fn configured_token_is_required() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(heip_grpc::authenticated_service(Some(
                "0123456789abcdef".to_string(),
            )))
            .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
            .await
            .unwrap();
    });

    let mut client = HeipServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");
    let refused = client.health(HealthRequest {}).await.unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unauthenticated);

    let mut request = tonic::Request::new(HealthRequest {});
    request
        .metadata_mut()
        .insert("authorization", "Bearer 0123456789abcdef".parse().unwrap());
    assert_eq!(
        client.health(request).await.unwrap().into_inner().status,
        "ok"
    );
}
