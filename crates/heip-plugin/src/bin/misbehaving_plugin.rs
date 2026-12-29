//! A deliberately misbehaving plugin fixture, used only by
//! `tests/sandboxing.rs` to prove `heip-plugin`'s host actually contains
//! failures rather than just being asserted to. Reads one line of JSON
//! from stdin (`{"action": "..."}`) and does exactly what's asked.

use std::io::{BufRead, Write};

fn main() {
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).ok();
    let request: serde_json::Value =
        serde_json::from_str(line.trim()).unwrap_or(serde_json::json!({}));
    let action = request["action"].as_str().unwrap_or("echo");

    match action {
        "panic" => panic!("this plugin deliberately panics"),
        "hang" => loop {
            std::thread::sleep(std::time::Duration::from_secs(3600));
        },
        "exit_nonzero" => std::process::exit(7),
        "burn_cpu" => loop {
            // Deliberately spin to test the CPU-time rlimit — an
            // infinite tight loop, not a sleep.
            std::hint::black_box(1 + 1);
        },
        "alloc_mem" => {
            // Deliberately allocate beyond test memory limits to verify OS enforcement.
            let mut chunks: Vec<Vec<u8>> = Vec::new();
            for _ in 0..256 {
                let mut buf = vec![0xA5u8; 4 * 1024 * 1024];
                std::hint::black_box(&mut buf);
                chunks.push(buf);
            }
            println!(
                "{}",
                serde_json::json!({ "result": "ok", "allocated_mb": chunks.len() * 4 })
            );
        }
        "noisy_stderr" => {
            // More than a pipe holds.
            eprintln!("{}", "x".repeat(1024 * 1024));
            println!("{}", serde_json::json!({ "result": "ok" }));
        }
        "endless_line" => {
            let mut stdout = std::io::stdout().lock();
            while stdout.write_all(&[b'x'; 64 * 1024]).is_ok() {}
        }
        "where" => println!(
            "{}",
            serde_json::json!({ "exe": std::env::current_exe().unwrap() })
        ),
        _ => {
            println!(
                "{}",
                serde_json::json!({ "result": "ok", "echoed": request })
            );
        }
    }
}
