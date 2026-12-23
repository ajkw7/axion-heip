use heip_bench::Sample;

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}

/// ASCII horizontal bar chart of `add` latency vs. vector length, one bar
/// per sample in the (already vector-length-ordered) scaling suite.
pub fn render_bar_chart(samples: &[Sample]) -> String {
    if samples.is_empty() {
        return String::new();
    }
    let max = samples
        .iter()
        .map(|s| s.add_time_ns)
        .max()
        .unwrap_or(1)
        .max(1);
    let mut out = String::from("add latency vs. vector_len\n");
    for s in samples {
        let width = ((s.add_time_ns as f64 / max as f64) * 40.0)
            .round()
            .max(1.0) as usize;
        out.push_str(&format!(
            "n={:<6} | {} {}\n",
            s.vector_len,
            "#".repeat(width),
            fmt_ns(s.add_time_ns)
        ));
    }
    out
}
