//! Stores secrets for `heip-server` and `heip-gui` in the OS keychain: the
//! bearer token (found through `HEIP_SERVER_TOKEN_KEY`) and the audit key
//! (`HEIP_AUDIT_KEY_ENTRY`). `store` reads the secret from standard input,
//! because arguments show up in process lists. `generate` makes a random
//! 32-byte secret, and never shows it.

use std::io::BufRead;

use heip_secure::audit_log::AuditKey;
use heip_secure::keychain::{self, KeychainError};
use zeroize::Zeroizing;

fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["store", name] => {
            eprintln!("Type or pipe in the secret, then press Enter.");
            let mut line = Zeroizing::new(String::new());
            std::io::stdin().lock().read_line(&mut line).map_err(|e| e.to_string())?;
            let token = line.trim();
            if token.is_empty() {
                return Err("no secret given".to_string());
            }
            keychain::store_secret(name, token).map_err(|e| e.to_string())
        }
        // Replacing an audit key would make its log unverifiable for good.
        ["generate", name] => match keychain::load_secret(name) {
            Ok(_) => Err(format!("'{name}' already exists; delete it first if nothing needs it any more")),
            Err(KeychainError::NotFound(_)) => {
                keychain::store_secret(name, &AuditKey::generate_hex()).map_err(|e| e.to_string())?;
                if cfg!(target_os = "linux") {
                    eprintln!("[heip-token] the Linux kernel keyring is emptied at reboot, and '{name}' is lost with it");
                }
                Ok(())
            }
            Err(e) => Err(e.to_string()),
        },
        ["delete", name] => keychain::delete_secret(name).map_err(|e| e.to_string()),
        _ => Err("usage: heip-token generate <name> | heip-token store <name> | heip-token delete <name>".to_string()),
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("[heip-token] {e}");
        std::process::exit(1);
    }
}
