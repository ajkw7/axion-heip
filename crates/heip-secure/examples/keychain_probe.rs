fn main() {
    match heip_secure::keychain::probe_availability() {
        Ok(()) => println!("OS keychain: AVAILABLE (round-tripped a real secret through it)"),
        Err(e) => println!("OS keychain: UNAVAILABLE — {e}"),
    }
}
