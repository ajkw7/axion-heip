use heip_grpc::proto::heip_service_server::HeipServiceServer;
use heip_grpc::HeipServiceImpl;
use tonic::transport::Server;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(9090);
    let addr = format!("0.0.0.0:{port}").parse()?;
    println!("[heip-grpc-server] listening on {addr}");

    Server::builder().add_service(HeipServiceServer::new(HeipServiceImpl)).serve(addr).await?;
    Ok(())
}
