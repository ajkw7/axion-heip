//! Real containment tests against the actual `misbehaving_plugin` binary
//! (not a mock) — spawned as a genuine subprocess for each scenario,
//! proving the host survives and reports cleanly rather than assuming it
//! would.

use std::time::Duration;

use std::sync::LazyLock;

use heip_plugin::host::{self, PluginError, ResourceLimits};
use heip_plugin::manifest::PluginManifest;
use heip_plugin::signature::{KeyPair, SignatureError};

static KEY: LazyLock<KeyPair> = LazyLock::new(KeyPair::generate);

/// `host::invoke`, trusting the key that signs `test_manifest`.
fn invoke(
    manifest: &PluginManifest,
    base_dir: &str,
    request_json: &str,
    limits: &ResourceLimits,
) -> Result<String, PluginError> {
    host::invoke(
        manifest,
        base_dir,
        request_json,
        limits,
        &[KEY.public_key_hex()],
    )
}

fn test_manifest() -> PluginManifest {
    let mut manifest = unsigned_manifest();
    KEY.sign(&mut manifest, env!("CARGO_BIN_EXE_misbehaving_plugin"))
        .unwrap();
    manifest
}

fn unsigned_manifest() -> PluginManifest {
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
    std::path::Path::new(exe_path)
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

#[test]
fn well_behaved_plugin_echoes_correctly() {
    let manifest = test_manifest();
    let response = invoke(
        &manifest,
        &base_dir(),
        r#"{"action":"echo","value":42}"#,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(response.contains("\"result\":\"ok\""), "got: {response}");
    assert!(response.contains("42"), "got: {response}");
}

#[test]
fn panicking_plugin_is_contained_not_propagated() {
    let manifest = test_manifest();
    let result = invoke(
        &manifest,
        &base_dir(),
        r#"{"action":"panic"}"#,
        &ResourceLimits::default(),
    );
    // The critical property: this line executes at all. A dlopen-based
    // in-process plugin panicking here would (depending on panic=abort
    // settings) take the whole test process down instead.
    assert!(
        matches!(result, Err(PluginError::NonZeroExit(_))),
        "expected a clean NonZeroExit report, got {result:?}"
    );
}

#[test]
fn nonzero_exit_is_reported_cleanly() {
    let manifest = test_manifest();
    let result = invoke(
        &manifest,
        &base_dir(),
        r#"{"action":"exit_nonzero"}"#,
        &ResourceLimits::default(),
    );
    assert!(
        matches!(result, Err(PluginError::NonZeroExit(_))),
        "expected NonZeroExit, got {result:?}"
    );
}

#[test]
fn hung_plugin_is_killed_after_timeout() {
    let manifest = test_manifest();
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(2),
        ..ResourceLimits::default()
    };
    let start = std::time::Instant::now();
    let result = invoke(&manifest, &base_dir(), r#"{"action":"hang"}"#, &limits);
    let elapsed = start.elapsed();

    assert!(
        matches!(result, Err(PluginError::TimedOut(_))),
        "expected TimedOut, got {result:?}"
    );
    // The real containment property: this test function returns in ~2s,
    // not the 3600s the fixture would otherwise sleep for — proving the
    // process was actually killed, not just that an error was returned
    // while the hung child kept running in the background.
    assert!(
        elapsed < Duration::from_secs(5),
        "expected the host to kill the hung plugin promptly, took {elapsed:?}"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn cpu_burning_plugin_is_stopped_by_the_rlimit() {
    let manifest = test_manifest();
    // A tight CPU-burning loop that never ends by itself — only a real OS
    // CPU-time limit (RLIMIT_CPU on Unix, Job Object on Windows) stops it
    // with the status checked below. How long that takes depends on how much
    // CPU time a busy machine gives it, so the timeout is far away.
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(300),
        cpu_seconds: 1,
        max_memory_bytes: 512 * 1024 * 1024,
    };
    let result = invoke(&manifest, &base_dir(), r#"{"action":"burn_cpu"}"#, &limits);

    let Err(PluginError::NonZeroExit(status)) = &result else {
        panic!("expected the OS CPU limit to stop the plugin, got {result:?}");
    };
    // STATUS_QUOTA_EXCEEDED from the Job Object; SIGXCPU or SIGKILL from the rlimit.
    let by_cpu_limit: &[&str] = if cfg!(windows) {
        &["0xc0000044"]
    } else {
        &["signal: 24", "signal: 9"]
    };
    assert!(
        by_cpu_limit
            .iter()
            .any(|expected| status.contains(expected)),
        "not stopped by the CPU limit: {status}"
    );
}

#[cfg(any(unix, windows))]
#[test]
fn memory_hog_plugin_is_stopped_by_limit() {
    let manifest = test_manifest();
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(15),
        cpu_seconds: 10,
        max_memory_bytes: 64 * 1024 * 1024,
    };
    let result = invoke(&manifest, &base_dir(), r#"{"action":"alloc_mem"}"#, &limits);
    assert!(
        result.is_err(),
        "expected memory limit to stop the 1 GiB allocation, got {result:?}"
    );
}

#[test]
fn path_traversal_entry_point_is_rejected() {
    let mut manifest = test_manifest();
    manifest.entry_point = "../escape".to_string();
    let result = invoke(
        &manifest,
        &base_dir(),
        r#"{"action":"echo"}"#,
        &ResourceLimits::default(),
    );
    assert!(
        matches!(result, Err(PluginError::SpawnFailed(_))),
        "expected SpawnFailed for traversal path, got {result:?}"
    );
}

#[test]
fn only_plugins_signed_with_a_trusted_key_run() {
    let run = |manifest: &PluginManifest, keys: &[String]| {
        host::invoke(
            manifest,
            &base_dir(),
            r#"{"action":"echo"}"#,
            &ResourceLimits::default(),
            keys,
        )
    };
    let trusted = [KEY.public_key_hex()];

    assert!(matches!(
        run(&unsigned_manifest(), &trusted),
        Err(PluginError::Rejected(SignatureError::Missing))
    ));
    assert!(matches!(
        run(&test_manifest(), &[]),
        Err(PluginError::Rejected(SignatureError::UntrustedKey))
    ));
    assert!(matches!(
        run(&test_manifest(), &[KeyPair::generate().public_key_hex()]),
        Err(PluginError::Rejected(SignatureError::UntrustedKey))
    ));

    let mut altered = test_manifest();
    altered.capabilities.push("network_access".to_string());
    assert!(matches!(
        run(&altered, &trusted),
        Err(PluginError::Rejected(SignatureError::InvalidSignature))
    ));
}

#[test]
fn a_replaced_binary_is_rejected() {
    let dir = std::env::temp_dir().join(format!("heip_plugin_replaced_{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut manifest = unsigned_manifest();
    manifest.entry_point = "plugin.exe".to_string();
    let binary = dir.join(&manifest.entry_point);
    std::fs::write(&binary, b"the plugin that was signed").unwrap();
    KEY.sign(&mut manifest, binary.to_str().unwrap()).unwrap();
    std::fs::copy(env!("CARGO_BIN_EXE_misbehaving_plugin"), &binary).unwrap();

    let result = invoke(
        &manifest,
        dir.to_str().unwrap(),
        r#"{"action":"echo"}"#,
        &ResourceLimits::default(),
    );
    std::fs::remove_dir_all(&dir).ok();
    assert!(
        matches!(
            result,
            Err(PluginError::Rejected(SignatureError::InvalidSignature))
        ),
        "got {result:?}"
    );
}

#[test]
fn the_verified_copy_runs_and_is_removed() {
    let response = invoke(
        &test_manifest(),
        &base_dir(),
        r#"{"action":"where"}"#,
        &ResourceLimits::default(),
    )
    .unwrap();
    let response: serde_json::Value = serde_json::from_str(&response).unwrap();
    let ran = std::path::PathBuf::from(response["exe"].as_str().unwrap());
    assert_ne!(
        ran.parent(),
        std::path::Path::new(env!("CARGO_BIN_EXE_misbehaving_plugin")).parent(),
        "ran the original, which may have changed since the check"
    );
    assert!(
        !ran.parent().unwrap().exists(),
        "left {} behind",
        ran.display()
    );
}

/// More than a pipe holds, so writing it blocks until the plugin reads it.
fn oversized(first_line: &str) -> String {
    format!("{first_line}\n{}", "x".repeat(4 * 1024 * 1024))
}

#[test]
fn a_plugin_that_does_not_read_its_input_times_out() {
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(1),
        ..ResourceLimits::default()
    };
    let result = invoke(
        &test_manifest(),
        &base_dir(),
        &oversized(r#"{"action":"hang"}"#),
        &limits,
    );
    assert!(
        matches!(result, Err(PluginError::TimedOut(_))),
        "expected TimedOut, got {result:?}"
    );
}

#[test]
fn a_plugin_that_writes_much_to_stderr_still_answers() {
    let response = invoke(
        &test_manifest(),
        &base_dir(),
        r#"{"action":"noisy_stderr"}"#,
        &ResourceLimits::default(),
    )
    .unwrap();
    assert!(response.contains("\"result\":\"ok\""), "got: {response}");
}

#[test]
fn an_endless_answer_is_refused() {
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(120),
        cpu_seconds: 120,
        ..ResourceLimits::default()
    };
    let result = invoke(
        &test_manifest(),
        &base_dir(),
        r#"{"action":"endless_line"}"#,
        &limits,
    );
    assert!(
        matches!(&result, Err(PluginError::Io(e)) if e.contains("longer than")),
        "expected the answer to be refused, got {:?}",
        result.map(|answer| answer.len())
    );
}

#[test]
fn an_answer_counts_even_if_the_input_was_not_read_to_the_end() {
    let limits = ResourceLimits {
        wall_clock_timeout: Duration::from_secs(120),
        ..ResourceLimits::default()
    };
    let response = invoke(
        &test_manifest(),
        &base_dir(),
        &oversized(r#"{"action":"echo"}"#),
        &limits,
    )
    .unwrap();
    assert!(response.contains("\"result\":\"ok\""), "got: {response}");
}
