// Application/business logic, separate from the frontend (dist/, which
// only concerns itself with how glass surfaces are painted). In a real
// app using a C++ backend — the way this workspace's own `heip-ffi` crate
// wraps OpenFHE via `cxx` — this is where that bridge would be called
// from; the frontend only ever sees `invoke("backend_status")`, never the
// backend itself. App-defined commands like this are callable from the
// frontend by default in Tauri 2 with no capability/ACL entry needed —
// that system is for built-in and plugin-provided commands, not these.
#[tauri::command]
fn backend_status() -> String {
    "Rust backend reachable (this is where a cxx FFI call would go)".into()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
  tauri::Builder::default()
    .setup(|app| {
      if cfg!(debug_assertions) {
        app.handle().plugin(
          tauri_plugin_log::Builder::default()
            .level(log::LevelFilter::Info)
            .build(),
        )?;
      }
      Ok(())
    })
    .invoke_handler(tauri::generate_handler![backend_status])
    .run(tauri::generate_context!())
    .expect("error while running tauri application");
}
