//! Regression detection: compares the most recent stored run against the
//! one before it (same scheme/preset/vector_len), for every timing
//! metric, and flags any that got worse by more than `threshold_pct`.
//! Built entirely on `output::sqlite`'s existing `list_runs`/
//! `query_samples` — no new storage format.

use std::path::Path;

use crate::error::{BenchError, BenchResult};
use crate::output::sqlite::{list_runs, query_samples, SampleFilter};

#[derive(Debug, Clone)]
pub struct MetricComparison {
    pub name: String,
    pub baseline: f64,
    pub current: f64,
    pub pct_change: f64,
    pub regressed: bool,
}

#[derive(Debug, Clone)]
pub struct RegressionReport {
    pub baseline_run_id: i64,
    pub current_run_id: i64,
    pub scheme: String,
    pub preset: String,
    pub vector_len: usize,
    pub comparisons: Vec<MetricComparison>,
}

impl RegressionReport {
    pub fn any_regressed(&self) -> bool {
        self.comparisons.iter().any(|c| c.regressed)
    }
}

/// Lower-is-better metrics: a positive `pct_change` (current > baseline)
/// is a regression. `throughput_ops_per_sec` is the one higher-is-better
/// metric here, so its regression direction is inverted.
fn compare(
    name: &str,
    baseline: f64,
    current: f64,
    threshold_pct: f64,
    higher_is_better: bool,
) -> MetricComparison {
    let pct_change = if baseline.abs() > 1e-9 {
        100.0 * (current - baseline) / baseline
    } else {
        0.0
    };
    let regressed = if higher_is_better {
        pct_change < -threshold_pct
    } else {
        pct_change > threshold_pct
    };
    MetricComparison {
        name: name.to_string(),
        baseline,
        current,
        pct_change,
        regressed,
    }
}

/// Finds the two most recent runs containing a sample for
/// `scheme`/`preset`/`vector_len` in `path` and compares them. Errors if
/// fewer than two qualifying runs exist yet — there's nothing to regress
/// against on the first run.
pub fn detect_regressions(
    path: impl AsRef<Path>,
    scheme: &str,
    preset: &str,
    vector_len: usize,
    threshold_pct: f64,
) -> BenchResult<RegressionReport> {
    let path = path.as_ref();
    let runs = list_runs(path)?; // newest first

    let mut qualifying = Vec::new();
    for run in &runs {
        let samples = query_samples(
            path,
            &SampleFilter {
                run_id: Some(run.id),
                scheme: Some(scheme.to_string()),
                preset: Some(preset.to_string()),
            },
        )?;
        if let Some(sample) = samples.into_iter().find(|s| s.vector_len == vector_len) {
            qualifying.push((run.id, sample));
        }
        if qualifying.len() == 2 {
            break;
        }
    }

    if qualifying.len() < 2 {
        return Err(BenchError::InvalidConfig(format!(
            "need at least 2 stored runs with scheme={scheme} preset={preset} vector_len={vector_len} to detect a regression, found {}",
            qualifying.len()
        )));
    }

    let (current_run_id, current) = &qualifying[0];
    let (baseline_run_id, baseline) = &qualifying[1];

    let comparisons = vec![
        compare(
            "encrypt_time_ns",
            baseline.encrypt_time_ns as f64,
            current.encrypt_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "decrypt_time_ns",
            baseline.decrypt_time_ns as f64,
            current.decrypt_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "add_time_ns",
            baseline.add_time_ns as f64,
            current.add_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "mul_time_ns",
            baseline.mul_time_ns as f64,
            current.mul_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "rotate_time_ns",
            baseline.rotate_time_ns as f64,
            current.rotate_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "dot_product_time_ns",
            baseline.dot_product_time_ns as f64,
            current.dot_product_time_ns as f64,
            threshold_pct,
            false,
        ),
        compare(
            "throughput_ops_per_sec",
            baseline.throughput_ops_per_sec,
            current.throughput_ops_per_sec,
            threshold_pct,
            true,
        ),
        compare(
            "ciphertext_size_bytes",
            baseline.ciphertext_size_bytes as f64,
            current.ciphertext_size_bytes as f64,
            threshold_pct,
            false,
        ),
        compare(
            "memory_rss_bytes",
            baseline.memory_rss_bytes as f64,
            current.memory_rss_bytes as f64,
            threshold_pct,
            false,
        ),
    ];

    Ok(RegressionReport {
        baseline_run_id: *baseline_run_id,
        current_run_id: *current_run_id,
        scheme: scheme.to_string(),
        preset: preset.to_string(),
        vector_len,
        comparisons,
    })
}

pub fn render_text(report: &RegressionReport) -> String {
    let mut out = format!(
        "regression check: scheme={} preset={} vector_len={}  (run {} vs baseline run {})\n",
        report.scheme,
        report.preset,
        report.vector_len,
        report.current_run_id,
        report.baseline_run_id
    );
    for c in &report.comparisons {
        let marker = if c.regressed {
            "⚠ REGRESSION"
        } else {
            "  ok"
        };
        out.push_str(&format!(
            "{marker}  {:<24} baseline={:<14.1} current={:<14.1} change={:+.1}%\n",
            c.name, c.baseline, c.current, c.pct_change
        ));
    }
    if report.any_regressed() {
        out.push_str("\nRESULT: regression(s) detected\n");
    } else {
        out.push_str("\nRESULT: no regressions\n");
    }
    out
}
