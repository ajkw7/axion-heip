use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Step {
    pub op: String,
    pub level_before: u32,
    pub level_after: u32,
    pub mult_depth: u32,
    pub remaining_depth: u32,
    pub estimated_precision_bits: f64,
    pub estimated_noise_bits: f64,
    pub ciphertext_size_bytes: usize,
    pub memory_rss_bytes: u64,
    pub duration_ns: u64,
    pub timestamp_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Trace {
    pub steps: Vec<Step>,
    pub rotation_count: u32,
    pub multiplication_count: u32,
    pub bootstrap_count: u32,
    /// Process RSS sampled when the `Tracer` was created, before any
    /// operation ran — the baseline `profiler::profile` attributes the
    /// first step's memory delta against.
    pub baseline_memory_bytes: u64,
}
