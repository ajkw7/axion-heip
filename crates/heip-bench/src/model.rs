use serde::{Deserialize, Serialize};

/// One benchmark run: a single (scheme, preset, vector length) point.
///
/// A [`BenchReport`] holding several `Sample`s at increasing `vector_len`
/// (with everything else held fixed) *is* a scaling curve — there's no
/// separate "curve" type; plot `vector_len` on the x-axis against whichever
/// metric you care about from the samples in a report.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sample {
    pub scheme: String,
    pub preset: String,
    pub vector_len: usize,
    pub mult_depth: u32,
    pub ring_dimension: u32,
    pub security_bits: u32,
    pub iterations: u32,

    /// Mean wall-clock time to encrypt one vector of `vector_len` values.
    pub encrypt_time_ns: u64,
    /// Mean wall-clock time to decrypt one ciphertext back to `vector_len` values.
    pub decrypt_time_ns: u64,
    /// Mean evaluation latency per operation, each measured independently
    /// on freshly-encrypted operands (not chained, so depth never runs out).
    pub add_time_ns: u64,
    pub mul_time_ns: u64,
    pub rotate_time_ns: u64,
    pub dot_product_time_ns: u64,

    /// Aggregate throughput across every timed operation in this sample
    /// (encrypt + decrypt + add + mul + rotate + dot_product, each run
    /// `iterations` times): total op count / total wall-clock time.
    pub throughput_ops_per_sec: f64,

    /// Serialized size of one freshly-encrypted ciphertext at this vector length.
    pub ciphertext_size_bytes: usize,

    /// Process RSS at the end of this sample, and its change since the
    /// start of the sample. Approximate: allocator/OS behavior means this
    /// reflects more than just this sample's own allocations.
    pub memory_rss_bytes: u64,
    pub memory_delta_bytes: i64,

    /// CPU usage percent averaged over this sample's wall-clock duration
    /// (per `sysinfo`'s process accounting; 100% == one full core saturated).
    pub cpu_percent: f32,

    /// Unix epoch milliseconds when this sample was collected.
    pub timestamp_ms: u128,
}

/// The hardware/software facts a research-grade report needs to be
/// reproducible, captured automatically so callers can't forget to.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportEnvironment {
    pub os: String,
    pub arch: String,
    pub cpu_count: usize,
    pub heip_version: String,
}

impl ReportEnvironment {
    pub fn capture() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            cpu_count: std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(0),
            heip_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }
}

/// Reports written before this field existed have no `environment` key at
/// all — without a default, loading them back (e.g. via `heip
/// compare-experiments`) would fail outright on a field that didn't exist
/// yet when they were written. "unknown" beats an unreadable old report.
impl Default for ReportEnvironment {
    fn default() -> Self {
        Self {
            os: "unknown".to_string(),
            arch: "unknown".to_string(),
            cpu_count: 0,
            heip_version: "unknown".to_string(),
        }
    }
}

/// A full benchmark run: metadata plus every [`Sample`] collected, in
/// collection order (so consecutive samples at increasing `vector_len`
/// trace out a scaling curve for whichever metric you plot).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub generated_at_ms: u128,
    pub heip_version: String,
    #[serde(default)]
    pub environment: ReportEnvironment,
    pub samples: Vec<Sample>,
}

impl BenchReport {
    pub fn new(samples: Vec<Sample>) -> Self {
        Self {
            generated_at_ms: crate::runner::now_unix_ms(),
            heip_version: env!("CARGO_PKG_VERSION").to_string(),
            environment: ReportEnvironment::capture(),
            samples,
        }
    }
}
