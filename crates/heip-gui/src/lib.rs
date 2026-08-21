mod backend;
mod commands;

use backend::SharedSession;

/// # Panics
///
/// Panics if the Tauri runtime fails to start (e.g. the OS can't create a
/// window, or the bundled frontend assets are missing/corrupt) — there is
/// no meaningful fallback for the app to run without a window, so this is
/// an intentional fail-fast rather than an oversight.
#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(SharedSession::default())
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(tauri_plugin_log::Builder::default().level(log::LevelFilter::Info).build())?;
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::create_context,
            commands::encrypt_a,
            commands::encrypt_b,
            commands::op_add,
            commands::op_mul,
            commands::op_dot,
            commands::run_benchmark,
            commands::run_ppml_linear,
            commands::run_ppml_logistic,
            commands::run_ppml_nn,
            commands::run_pipeline,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
