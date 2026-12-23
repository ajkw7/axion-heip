//! Experiment comparison: loads 2 or 3 previously-written JSON reports
//! (produced by serializing `heip_experiment::runner::ExperimentResult`)
//! and compares them across parameters,
//! security, latency, throughput, memory, precision/ciphertext size,
//! depth, and accuracy, then highlights it alongside which *input*
//! parameters actually differ between the runs.
//!
//! The "what caused the difference" part is a juxtaposition, not a
//! controlled causal experiment: with only 2-3 runs and no randomized
//! trials, this can only report "these inputs differ, and so do these
//! outputs" — it does not (and cannot honestly) prove which input caused
//! which output change. Said plainly in every rendered report rather than
//! implied by the phrasing.

use crate::error::Result;
use crate::runner::ExperimentResult;

pub struct LoadedExperiment {
    pub label: String,
    pub result: ExperimentResult,
}

pub fn load(label: &str, json_path: &str) -> Result<LoadedExperiment> {
    let text = std::fs::read_to_string(json_path)?;
    let result: ExperimentResult = serde_json::from_str(&text)?;
    Ok(LoadedExperiment {
        label: label.to_string(),
        result,
    })
}

fn first_sample(exp: &LoadedExperiment) -> Option<&heip_bench::model::Sample> {
    exp.result
        .bench_report
        .as_ref()
        .and_then(|r| r.samples.first())
}

fn first_ml(exp: &LoadedExperiment) -> Option<&heip_bench::MlComparison> {
    exp.result.ml_comparisons.first()
}

struct Metric {
    name: &'static str,
    values: Vec<String>,
}

/// Renders the side-by-side comparison table plus the input-parameter diff
/// and the "these outputs also differ" juxtaposition.
pub fn render_text(experiments: &[LoadedExperiment]) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "=== Experiment comparison: {} ===\n\n",
        experiments
            .iter()
            .map(|e| e.label.as_str())
            .collect::<Vec<_>>()
            .join(" vs ")
    ));

    let mut metrics = Vec::new();
    metrics.push(Metric {
        name: "scheme",
        values: experiments
            .iter()
            .map(|e| e.result.spec.parameters.scheme.clone())
            .collect(),
    });
    metrics.push(Metric {
        name: "preset",
        values: experiments
            .iter()
            .map(|e| e.result.spec.parameters.preset.clone())
            .collect(),
    });
    metrics.push(Metric {
        name: "vector_lens",
        values: experiments
            .iter()
            .map(|e| format!("{:?}", e.result.spec.parameters.vector_lens))
            .collect(),
    });
    metrics.push(Metric {
        name: "security_bits",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.security_bits.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "ring_dimension",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.ring_dimension.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "mult_depth",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.mult_depth.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "encrypt_time_ns",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.encrypt_time_ns.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "mul_time_ns",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.mul_time_ns.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "throughput_ops_per_sec",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| format!("{:.1}", s.throughput_ops_per_sec))
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "memory_rss_bytes",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.memory_rss_bytes.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "ciphertext_size_bytes",
        values: experiments
            .iter()
            .map(|e| {
                first_sample(e)
                    .map(|s| s.ciphertext_size_bytes.to_string())
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "ml_accuracy_encrypted",
        values: experiments
            .iter()
            .map(|e| {
                first_ml(e)
                    .map(|m| format!("{:.4}", m.accuracy_encrypted))
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });
    metrics.push(Metric {
        name: "ml_precision_loss",
        values: experiments
            .iter()
            .map(|e| {
                first_ml(e)
                    .map(|m| format!("{:.3e}", m.precision_loss))
                    .unwrap_or_else(|| "-".to_string())
            })
            .collect(),
    });

    let name_width = metrics
        .iter()
        .map(|m| m.name.len())
        .max()
        .unwrap_or(10)
        .max(10);
    out.push_str(&format!("{:<width$} ", "metric", width = name_width));
    for e in experiments {
        out.push_str(&format!("{:<20} ", e.label));
    }
    out.push('\n');
    let mut differing = Vec::new();
    for m in &metrics {
        out.push_str(&format!("{:<width$} ", m.name, width = name_width));
        for v in &m.values {
            out.push_str(&format!("{v:<20} "));
        }
        out.push('\n');
        if m.values
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            > 1
        {
            differing.push(m.name);
        }
    }

    let mut input_diffs = Vec::new();
    for name in ["scheme", "preset", "vector_lens"] {
        if differing.contains(&name) {
            input_diffs.push(name);
        }
    }
    let output_diffs: Vec<&str> = differing
        .iter()
        .copied()
        .filter(|n| !input_diffs.contains(n))
        .collect();

    out.push_str("\n--- juxtaposition (not a causal claim) ---\n");
    if input_diffs.is_empty() {
        out.push_str("no input parameters (scheme/preset/vector_lens) differ between these runs, so any output differences come from measurement noise, not a configuration change.\n");
    } else {
        out.push_str(&format!(
            "input parameters that differ: {}\n",
            input_diffs.join(", ")
        ));
        if output_diffs.is_empty() {
            out.push_str("no measured outputs differ despite that — the inputs that changed didn't detectably affect this workload.\n");
        } else {
            out.push_str(&format!(
                "outputs that also differ: {}\nthese are juxtaposed, not proven causal — with only {} run(s) and no repeated trials, this doesn't rule out measurement noise or a confound. Re-run via `heip_bench::stats::run_op_stats` for a distribution instead of a single sample if the difference matters.\n",
                output_diffs.join(", "),
                experiments.len()
            ));
        }
    }

    out
}
