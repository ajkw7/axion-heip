use crate::trace::Trace;

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

/// Renders the trace as an arrow-chained ASCII pipeline, each node
/// annotated with its metrics.
pub fn render_ascii(trace: &Trace) -> String {
    let mut out = String::new();
    for (i, step) in trace.steps.iter().enumerate() {
        if i > 0 {
            out.push_str("     |\n     v\n");
        }
        out.push_str(&format!("[{}] {}\n", i + 1, step.op));
        out.push_str(&format!(
            "     level {}->{}  depth {}/{}  precision~{:.1}b  noise~{:.1}b  size={}  mem={}  {}\n",
            step.level_before,
            step.level_after,
            step.remaining_depth,
            step.mult_depth,
            step.estimated_precision_bits,
            step.estimated_noise_bits,
            fmt_bytes(step.ciphertext_size_bytes as u64),
            fmt_bytes(step.memory_rss_bytes),
            fmt_ns(step.duration_ns),
        ));
    }
    out.push_str(&format!(
        "\nrotations={} multiplications={} bootstraps={}\n",
        trace.rotation_count, trace.multiplication_count, trace.bootstrap_count
    ));
    out
}

/// Renders the trace as a Graphviz DOT digraph (`dot -Tpng trace.dot -o trace.png`).
pub fn render_dot(trace: &Trace) -> String {
    let mut out = String::from(
        "digraph heip_trace {\n  rankdir=TB;\n  node [shape=box, fontname=\"monospace\"];\n",
    );
    for (i, step) in trace.steps.iter().enumerate() {
        let label = format!(
            "{}\\nlevel {}->{}\\ndepth {}/{}\\nprecision~{:.0}b\\n{}",
            step.op,
            step.level_before,
            step.level_after,
            step.remaining_depth,
            step.mult_depth,
            step.estimated_precision_bits,
            fmt_ns(step.duration_ns),
        )
        .replace('"', "'");
        out.push_str(&format!("  n{i} [label=\"{label}\"];\n"));
        if i > 0 {
            out.push_str(&format!("  n{} -> n{i};\n", i - 1));
        }
    }
    out.push_str("}\n");
    out
}
