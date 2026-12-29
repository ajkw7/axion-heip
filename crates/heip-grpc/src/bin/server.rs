use heip_grpc::{authenticated_service, listen_config, set_timeout};
use tonic::transport::Server;

fn setting(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        // The error itself would show the value, which may be a secret.
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid Unicode")),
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

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    #[test]
    fn a_setting_that_is_not_unicode_is_refused_without_showing_it() {
        #[cfg(unix)]
        let value: OsString = std::os::unix::ffi::OsStringExt::from_vec(b"secret\xff".to_vec());
        #[cfg(windows)]
        let value: OsString = {
            let units: Vec<u16> = "secret".encode_utf16().chain([0xd800]).collect();
            std::os::windows::ffi::OsStringExt::from_wide(&units)
        };
        let name = "HEIP_TEST_GRPC_SETTING";
        std::env::set_var(name, value);
        let error = setting(name).unwrap_err();
        assert!(error.contains(name) && !error.contains("secret"), "{error}");
    }
}
