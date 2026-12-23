use serde::Serialize;

use crate::trace::Trace;

#[derive(Debug, Clone, Serialize)]
pub struct WorkloadAnalysis {
    pub multiplications: u32,
    pub rotations: u32,
    pub additions: u32,
    pub depth: u32,
    pub bootstraps: u32,
    /// One per step that produced a ciphertext (encrypt/add/sub/mul/
    /// rotate/dot_product/bootstrap) — `decrypt` doesn't count, since it
    /// consumes rather than produces one.
    pub estimated_ciphertexts: usize,
    pub warnings: Vec<String>,
    pub reality_check: Vec<String>,
}

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}

/// Summarizes a [`Trace`] the way a user should look at a workload
/// *before* trusting it: op counts, depth, and a handful of rule-based
/// warnings — deliberately blunt about HE's real costs (memory,
/// rotation-heaviness, approximation error) rather than only reporting
/// that something "ran successfully".
pub fn analyze(trace: &Trace) -> WorkloadAnalysis {
    let multiplications = trace.multiplication_count;
    let rotations = trace.rotation_count;
    let bootstraps = trace.bootstrap_count;
    let additions = trace
        .steps
        .iter()
        .filter(|s| s.op == "add" || s.op == "sub")
        .count() as u32;
    let depth = trace.steps.iter().map(|s| s.level_after).max().unwrap_or(0);
    let estimated_ciphertexts = trace.steps.iter().filter(|s| s.op != "decrypt").count();

    let mut warnings = Vec::new();
    if rotations > multiplications.max(1) * 3 {
        warnings.push("⚠ Rotation-heavy: rotation count is much higher than multiplication count — consider batching or caching rotated ciphertexts".to_string());
    } else {
        warnings.push("✓ Rotation count reasonable relative to multiplications".to_string());
    }

    let total_bytes: u64 = trace
        .steps
        .iter()
        .map(|s| s.ciphertext_size_bytes as u64)
        .sum();
    if total_bytes > 50 * 1024 * 1024 {
        warnings.push(format!(
            "⚠ Memory-heavy: ciphertexts across this trace total ≈{:.1} MB",
            total_bytes as f64 / (1024.0 * 1024.0)
        ));
    } else {
        warnings.push("✓ Ciphertext memory footprint modest".to_string());
    }

    if let Some(last) = trace.steps.last() {
        if last.remaining_depth == 0 {
            warnings.push("⚠ Depth exhausted by the end of this trace — any further multiplication needs a bootstrap first".to_string());
        } else {
            warnings.push(format!(
                "✓ Depth acceptable: {} of {} levels remaining",
                last.remaining_depth, last.mult_depth
            ));
        }
    }
    if bootstraps > 0 {
        warnings.push(format!("⚠ {bootstraps} bootstrap(s) in this trace — each one is typically the single most expensive operation by far"));
    }

    let total_ns: u64 = trace.steps.iter().map(|s| s.duration_ns).sum();
    let reality_check = vec![
        format!(
            "{multiplications} multiplication(s), {rotations} rotation(s), {additions} addition(s), {bootstraps} bootstrap(s), reaching depth {depth}"
        ),
        format!("total measured wall-clock time for this trace: {}", fmt_ns(total_ns)),
        "CKKS is approximate — see each step's estimated_precision_bits/estimated_noise_bits, not exact arithmetic like BFV/BGV".to_string(),
    ];

    WorkloadAnalysis {
        multiplications,
        rotations,
        additions,
        depth,
        bootstraps,
        estimated_ciphertexts,
        warnings,
        reality_check,
    }
}

pub fn render_text(w: &WorkloadAnalysis) -> String {
    let mut out = String::from("Workload Analysis\n────────────────────────\n");
    out.push_str(&format!("Multiplications        {}\n", w.multiplications));
    out.push_str(&format!("Rotations               {}\n", w.rotations));
    out.push_str(&format!("Additions               {}\n", w.additions));
    out.push_str(&format!("Depth                   {}\n", w.depth));
    out.push_str(&format!("Bootstrapping           {}\n", w.bootstraps));
    out.push_str(&format!(
        "Estimated ciphertexts   {}\n",
        w.estimated_ciphertexts
    ));
    out.push_str("\nPotential bottlenecks\n────────────────────────\n");
    for line in &w.warnings {
        out.push_str(&format!("{line}\n"));
    }
    out.push_str("\nHE Reality Check\n────────────────────────\n");
    for line in &w.reality_check {
        out.push_str(&format!("{line}\n"));
    }
    out
}
