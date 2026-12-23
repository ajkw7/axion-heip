use serde::{Deserialize, Serialize};

use heip_bench::{BenchReport, MlComparison};
use heip_core::{Preset, SchemeKind};

use crate::chart;
use crate::error::{ExperimentError, Result};
use crate::spec::ExperimentSpec;
use crate::system_info::{self, SystemInfo};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExperimentResult {
    pub spec: ExperimentSpec,
    pub system_info: SystemInfo,
    pub bench_report: Option<BenchReport>,
    pub ml_comparisons: Vec<MlComparison>,
    pub chart_ascii: String,
}

fn parse_scheme(s: &str) -> Result<SchemeKind> {
    match s.to_ascii_lowercase().as_str() {
        "ckks" => Ok(SchemeKind::Ckks),
        "bfv" => Ok(SchemeKind::Bfv),
        "bgv" => Ok(SchemeKind::Bgv),
        other => Err(ExperimentError::InvalidSpec(format!(
            "unknown scheme '{other}' (expected ckks/bfv/bgv)"
        ))),
    }
}

fn parse_preset(s: &str) -> Result<Preset> {
    match s.to_ascii_lowercase().as_str() {
        "fast-demo" => Ok(Preset::FastDemo),
        "balanced" => Ok(Preset::Balanced),
        "deep-circuit" => Ok(Preset::DeepCircuit),
        "high-security" => Ok(Preset::HighSecurity),
        other => Err(ExperimentError::InvalidSpec(format!(
            "unknown preset '{other}' (expected fast-demo/balanced/deep-circuit/high-security)"
        ))),
    }
}

/// Runs the experiment described by `spec`: an optional benchmark scaling
/// suite, a plaintext-vs-encrypted comparison per model named in
/// `operations.models`, an optional ASCII chart, and whichever report
/// formats are configured under `reports`. Every step's summary is both
/// printed and collected into `logs.path` (if set).
pub fn run(spec: &ExperimentSpec) -> Result<ExperimentResult> {
    let mut log_lines = Vec::new();
    let mut log = |msg: String| {
        println!("{msg}");
        log_lines.push(msg);
    };

    log(format!(
        "=== experiment: scheme={} preset={} vector_lens={:?} ===",
        spec.parameters.scheme, spec.parameters.preset, spec.parameters.vector_lens
    ));

    let scheme = parse_scheme(&spec.parameters.scheme)?;
    let preset = parse_preset(&spec.parameters.preset)?;

    let bench_report = if spec.benchmarks.enabled {
        log("running benchmark scaling suite...".to_string());
        let samples = heip_bench::run_scaling_suite(
            scheme,
            preset,
            &spec.parameters.vector_lens,
            spec.parameters.iterations,
        )?;
        Some(BenchReport::new(samples))
    } else {
        None
    };

    let mut ml_comparisons = Vec::new();
    for model in &spec.operations.models {
        log(format!("running ml comparison: {model}"));
        let cmp = match model.as_str() {
            "linear_regression" => heip_bench::ml::compare_linear_regression(
                preset,
                spec.dataset.num_features,
                spec.dataset.num_samples,
                spec.dataset.seed,
            )?,
            "logistic_regression" => heip_bench::ml::compare_logistic_regression(
                preset,
                spec.dataset.num_features,
                spec.dataset.num_samples,
                spec.dataset.seed,
            )?,
            "neural_net" => heip_bench::ml::compare_neural_net(
                preset,
                spec.dataset.num_features,
                spec.dataset.hidden_size,
                spec.dataset.num_samples,
                spec.dataset.seed,
            )?,
            other => {
                log(format!("skipping unknown model '{other}'"));
                continue;
            }
        };
        log(heip_bench::ml::render_table(&cmp));
        ml_comparisons.push(cmp);
    }

    let chart_ascii = if spec.charts.enabled {
        bench_report
            .as_ref()
            .map(|r| chart::render_bar_chart(&r.samples))
            .unwrap_or_default()
    } else {
        String::new()
    };
    if !chart_ascii.is_empty() {
        log(chart_ascii.clone());
    }

    let sys_info = system_info::capture();
    log(format!(
        "system: os={} arch={} cpu_count={} heip_version={}",
        sys_info.os, sys_info.arch, sys_info.cpu_count, sys_info.heip_version
    ));

    if let Some(path) = &spec.logs.path {
        std::fs::write(path, log_lines.join("\n"))?;
    }

    let result = ExperimentResult {
        spec: spec.clone(),
        system_info: sys_info,
        bench_report,
        ml_comparisons,
        chart_ascii,
    };

    if let Some(path) = &spec.reports.json {
        std::fs::write(path, serde_json::to_string_pretty(&result)?)?;
    }
    if let Some(report) = &result.bench_report {
        if let Some(path) = &spec.reports.csv {
            heip_bench::output::csv::write(report, path)?;
        }
        if let Some(path) = &spec.reports.sqlite {
            heip_bench::output::sqlite::write(report, path)?;
        }
        if let Some(path) = &spec.reports.pdf {
            heip_bench::output::pdf::write(report, path)?;
        }
    }

    Ok(result)
}
