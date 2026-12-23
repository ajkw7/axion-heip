use heip_grpc::{authenticated_service, listen_config, set_timeout};
use tonic::transport::Server;

fn setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(e) => Err(format!("{name}: {e}")),
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().nth(1).as_deref() == Some(heip_worker::WORKER_ARG) {
        heip_grpc::serve_as_worker();
    }
    run()
}

#[tokio::main]
async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let port: u16 = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(9090);
    let (addr, token) = listen_config(
        setting("HEIP_GRPC_BIND")?,
        setting("HEIP_GRPC_TOKEN")?,
        port,
    )?;
    if let Some(seconds) = setting("HEIP_GRPC_TIMEOUT")?.filter(|s| !s.is_empty()) {
        set_timeout(&seconds)?;
    }
    println!("[heip-grpc-server] listening on {addr}");

    Server::builder()
        .add_service(authenticated_service(token))
        .serve(addr)
        .await?;
    Ok(())
}
