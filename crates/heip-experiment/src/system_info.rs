use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemInfo {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
    pub heip_version: String,
    /// Best-effort: the Rust toolchain version this binary was built
    /// with, if `rustc` was available at build time (see `build.rs`).
    /// Empty if not captured — this is the honest boundary of what's
    /// feasible to record without a build step reaching into `rustc -V`.
    pub rustc_version: String,
}

/// Captures the reproducibility-relevant environment: what the experiment
/// actually ran on. Doesn't (yet) capture OpenFHE's own version or git
/// commit — see `spec::ExperimentSpec`'s `seed` field for the other half
/// of "reproducible": the data is deterministic even without this.
pub fn capture() -> SystemInfo {
    SystemInfo {
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        cpu_count: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(0),
        heip_version: env!("CARGO_PKG_VERSION").to_string(),
        rustc_version: option_env!("HEIP_RUSTC_VERSION").unwrap_or("").to_string(),
    }
}
