use heip_core::{Preset, Result, SchemeKind};
use serde::Serialize;

use crate::model::Sample;
use crate::runner::run_sample;

#[derive(Debug, Clone, Serialize)]
pub struct SchemeComparison {
    pub preset: String,
    pub vector_len: usize,
    pub samples: Vec<Sample>,
}

/// Runs the same benchmark point (encrypt/decrypt/add/mul/rotate/
/// dot_product) under all three schemes so their actual measured
/// performance — not just their capability differences — is directly
/// comparable at a fixed vector length and preset.
pub fn compare_schemes(
    preset: Preset,
    vector_len: usize,
    iterations: u32,
) -> Result<SchemeComparison> {
    let samples = [SchemeKind::Bfv, SchemeKind::Bgv, SchemeKind::Ckks]
        .into_iter()
        .map(|scheme| run_sample(scheme, preset, vector_len, iterations))
        .collect::<Result<Vec<_>>>()?;

    Ok(SchemeComparison {
        preset: samples[0].preset.clone(),
        vector_len,
        samples,
    })
}

fn capability_row(label: &str, bfv: &str, bgv: &str, ckks: &str) -> String {
    format!("{label:<16} {bfv:<10} {bgv:<10} {ckks:<10}\n")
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

pub fn render_table(cmp: &SchemeComparison) -> String {
    let mut out = format!(
        "\n=== Scheme comparison (preset={}, vector_len={}) ===\n\n",
        cmp.preset, cmp.vector_len
    );

    out.push_str("Capabilities\n");
    out.push_str(&format!(
        "{:<16} {:<10} {:<10} {:<10}\n",
        "", "BFV", "BGV", "CKKS"
    ));
    out.push_str(&capability_row("Integer math", "exact", "exact", "~"));
    out.push_str(&capability_row("Approx math", "no", "no", "yes"));
    out.push_str(&capability_row("SIMD packing", "yes", "yes", "yes"));
    out.push_str(&capability_row(
        "Precision",
        "exact",
        "exact",
        "approximate",
    ));
    out.push_str(&capability_row("Rescale cost", "n/a", "n/a", "1 limb/mul"));

    out.push_str("\nMeasured performance\n");
    out.push_str(&format!(
        "{:<8} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}\n",
        "scheme", "ring_dim", "encrypt", "decrypt", "add", "mul", "rotate", "dot"
    ));
    for s in &cmp.samples {
        out.push_str(&format!(
            "{:<8} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10} {:>10}\n",
            s.scheme,
            s.ring_dimension,
            fmt_ns(s.encrypt_time_ns),
            fmt_ns(s.decrypt_time_ns),
            fmt_ns(s.add_time_ns),
            fmt_ns(s.mul_time_ns),
            fmt_ns(s.rotate_time_ns),
            fmt_ns(s.dot_product_time_ns),
        ));
    }
    out
}
