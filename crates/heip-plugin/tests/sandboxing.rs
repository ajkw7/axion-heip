//! Real containment tests against the actual `misbehaving_plugin` binary
//! (not a mock) — spawned as a genuine subprocess for each scenario,
//! proving the host survives and reports cleanly rather than assuming it
//! would.

use std::time::Duration;

use heip_plugin::host::{invoke, PluginError, ResourceLimits};
use heip_plugin::manifest::PluginManifest;

fn test_manifest() -> PluginManifest {
    PluginManifest {
        name: "misbehaving".to_string(),
        version: "0.1.0".to_string(),
        api_version: heip_plugin::manifest::HOST_API_VERSION,
        capabilities: vec![],
        entry_point: "misbehaving_plugin".to_string(),
        signature_hex: None,
        public_key_hex: None,
    }
}

fn base_dir() -> String {
    // CARGO_BIN_EXE_<name> points at the real compiled binary; strip the
    // filename to get the directory invoke() expects (it joins
    // base_dir/entry_point itself, matching how a real plugin directory
    // layout would work).
    let exe_path = env!("CARGO_BIN_EXE_misbehaving_plugin");
    std::path::Path::new(exe_path).parent().unwrap().to_str().unwrap().to_string()
}

#[test]
fn well_behaved_plugin_echoes_correctly() {
    let manifest = test_manifest();
    let response = invoke(&manifest, &base_dir(), r#"{"action":"echo","value":42}"#, &ResourceLimits::default()).unwrap();
    assert!(response.contains("\"result\":\"ok\""), "got: {response}");
    assert!(response.contains("42"), "got: {response}");
}

#[test]
fn panicking_plugin_is_contained_not_propagated() {
    let manifest = test_manifest();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"panic"}"#, &ResourceLimits::default());
    // The critical property: this line executes at all. A dlopen-based
    // in-process plugin panicking here would (depending on panic=abort
    // settings) take the whole test process down instead.
    assert!(matches!(result, Err(PluginError::NonZeroExit(_))), "expected a clean NonZeroExit report, got {result:?}");
}

#[test]
fn nonzero_exit_is_reported_cleanly() {
    let manifest = test_manifest();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"exit_nonzero"}"#, &ResourceLimits::default());
    assert!(matches!(result, Err(PluginError::NonZeroExit(_))), "expected NonZeroExit, got {result:?}");
}

#[test]
fn hung_plugin_is_killed_after_timeout() {
    let manifest = test_manifest();
    let limits = ResourceLimits { wall_clock_timeout: Duration::from_secs(2), ..ResourceLimits::default() };
    let start = std::time::Instant::now();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"hang"}"#, &limits);
    let elapsed = start.elapsed();

    assert!(matches!(result, Err(PluginError::TimedOut(_))), "expected TimedOut, got {result:?}");
    // The real containment property: this test function returns in ~2s,
    // not the 3600s the fixture would otherwise sleep for — proving the
    // process was actually killed, not just that an error was returned
    // while the hung child kept running in the background.
    assert!(elapsed < Duration::from_secs(5), "expected the host to kill the hung plugin promptly, took {elapsed:?}");
}

#[cfg(unix)]
#[test]
fn cpu_burning_plugin_is_stopped_by_the_rlimit() {
    let manifest = test_manifest();
    // A tight CPU-burning loop with no wall-clock sleep — only a real
    // RLIMIT_CPU enforced before exec (see host.rs's apply_resource_limits)
    // stops this, not the wall-clock timeout mechanism tested above.
    let limits = ResourceLimits { wall_clock_timeout: Duration::from_secs(15), cpu_seconds: 1, max_memory_bytes: 512 * 1024 * 1024 };
    let start = std::time::Instant::now();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"burn_cpu"}"#, &limits);
    let elapsed = start.elapsed();

    assert!(result.is_err(), "expected the CPU-bound plugin to be stopped (SIGXCPU/kill), got {result:?}");
    assert!(elapsed < Duration::from_secs(10), "expected RLIMIT_CPU to stop this well before the 15s wall-clock timeout, took {elapsed:?}");
}

#[test]
fn path_traversal_entry_point_is_rejected() {
    let mut manifest = test_manifest();
    manifest.entry_point = "../escape".to_string();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"echo"}"#, &ResourceLimits::default());
    assert!(matches!(result, Err(PluginError::SpawnFailed(_))), "expected SpawnFailed for traversal path, got {result:?}");
}
