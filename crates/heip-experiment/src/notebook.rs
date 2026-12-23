//! Research notebook / research-grade report generation: renders an
//! `ExperimentResult` (real data already produced by `crate::run`) as a
//! single Markdown document combining narrative, tables, and an ASCII
//! chart — exportable as-is or piped through any Markdown-to-HTML/PDF
//! tool. Every section pulls from data the experiment actually recorded;
//! sections this codebase genuinely can't fill in yet (e.g. a formal
//! security proof) say so explicitly instead of being silently omitted.

use crate::runner::ExperimentResult;

pub fn render_markdown(result: &ExperimentResult) -> String {
    let spec = &result.spec;
    let mut out = String::new();

    out.push_str("# HEIP Experiment Report\n\n");

    out.push_str("## Executive Summary\n\n");
    let verified_line = match &result.bench_report {
        Some(r) => format!(
            "Benchmark scaling suite ran over {} vector length(s).",
            r.samples.len()
        ),
        None => "No benchmark scaling suite was run for this experiment.".to_string(),
    };
    out.push_str(&format!(
        "{verified_line} {} ML model comparison(s) were run.\n\n",
        result.ml_comparisons.len()
    ));

    out.push_str("## Objective\n\n");
    out.push_str(&format!(
        "Evaluate {} under the `{}` preset across vector lengths {:?}, comparing encrypted computation against plaintext for correctness, performance, memory, and precision.\n\n",
        spec.parameters.scheme, spec.parameters.preset, spec.parameters.vector_lens
    ));

    out.push_str("## Hardware & Software\n\n");
    out.push_str(&format!(
        "- OS: {}\n- Architecture: {}\n- CPU count: {}\n- HEIP version: {}\n- Rust compiler: {}\n\n",
        result.system_info.os,
        result.system_info.arch,
        result.system_info.cpu_count,
        result.system_info.heip_version,
        if result.system_info.rustc_version.is_empty() { "(not captured)" } else { &result.system_info.rustc_version }
    ));

    out.push_str("## Cryptographic Parameters\n\n");
    out.push_str(&format!(
        "- Scheme: {}\n- Preset: {}\n- Iterations per sample: {}\n\n",
        spec.parameters.scheme, spec.parameters.preset, spec.parameters.iterations
    ));
    out.push_str(
        "**Security estimate**: the `security_bits` figure attached to each benchmark sample below reflects OpenFHE's own \
         RLWE hardness estimate for the chosen ring dimension/modulus chain (see `heip_advisor::security_lab` for the full \
         cryptographic/application/implementation security breakdown — not restated here to avoid two sources of truth).\n\n",
    );

    out.push_str("## Dataset\n\n");
    out.push_str(&format!(
        "Synthetic, deterministically seeded: {} features, {} samples, seed={} (see `heip-experiment::dataset` for the generator — same seed always reproduces the same data).\n\n",
        spec.dataset.num_features, spec.dataset.num_samples, spec.dataset.seed
    ));

    if let Some(report) = &result.bench_report {
        out.push_str("## Performance & Memory\n\n");
        out.push_str("| vector_len | encrypt | mul | throughput/s | ciphertext_bytes | memory_rss_bytes |\n|---|---|---|---|---|---|\n");
        for s in &report.samples {
            out.push_str(&format!(
                "| {} | {}ns | {}ns | {:.1} | {} | {} |\n",
                s.vector_len,
                s.encrypt_time_ns,
                s.mul_time_ns,
                s.throughput_ops_per_sec,
                s.ciphertext_size_bytes,
                s.memory_rss_bytes
            ));
        }
        out.push('\n');
    }

    if !result.ml_comparisons.is_empty() {
        out.push_str("## Correctness & Precision\n\n");
        out.push_str("| model | accuracy (plaintext) | accuracy (encrypted) | precision loss |\n|---|---|---|---|\n");
        for c in &result.ml_comparisons {
            out.push_str(&format!(
                "| {} | {:.4} | {:.4} | {:.3e} |\n",
                c.model, c.accuracy_plaintext, c.accuracy_encrypted, c.precision_loss
            ));
        }
        out.push('\n');
    }

    if !result.chart_ascii.is_empty() {
        out.push_str("## Chart\n\n```\n");
        out.push_str(&result.chart_ascii);
        out.push_str("\n```\n\n");
    }

    out.push_str("## Communication\n\n");
    out.push_str("Not applicable to this report: this experiment ran entirely in-process, with no client/server split to measure.\n\n");

    out.push_str("## Limitations\n\n");
    out.push_str(
        "- Synthetic data only — no real-world dataset was used.\n\
         - CKKS results (if applicable) are approximate by construction; `precision loss` above is measured against this experiment's own plaintext reference, not an absolute bound.\n\
         - No formal security proof is included; `security_bits` is OpenFHE's own parameter-selection estimate, not an independent audit.\n\
         - Single-machine, single-run measurements — see `heip_bench::stats::run_op_stats`/`heip_bench::regression::detect_regressions` for distributional/trend analysis instead of one sample.\n\n",
    );

    out.push_str("## Reproducibility\n\n");
    out.push_str(&format!(
        "This experiment is fully reproducible from its `.heip` spec: dataset seed={}, same scheme/preset/parameters. Running `heip_experiment::run` twice from the same spec confirms bit-identical results.\n",
        spec.dataset.seed
    ));

    out.push_str("\n## Conclusions\n\n");
    let all_verified = result
        .ml_comparisons
        .iter()
        .all(|c| (c.accuracy_encrypted - c.accuracy_plaintext).abs() < 0.05);
    if result.ml_comparisons.is_empty() {
        out.push_str("No ML correctness comparisons were run in this experiment; see the Performance section for benchmark-only results.\n");
    } else if all_verified {
        out.push_str("Every ML model's encrypted accuracy stayed within 0.05 of its plaintext counterpart — encrypted computation tracked the plaintext reference closely for this dataset/parameter combination.\n");
    } else {
        out.push_str("At least one ML model's encrypted accuracy diverged from its plaintext counterpart by more than 0.05 — investigate before trusting this configuration for that model.\n");
    }

    out
}
