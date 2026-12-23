use serde::Serialize;

use crate::trace::Trace;

#[derive(Debug, Clone, Serialize)]
pub struct MemoryAttribution {
    pub step_index: usize,
    pub op: String,
    pub memory_delta_bytes: i64,
    pub cumulative_bytes: u64,
    pub ciphertext_size_bytes: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryProfile {
    pub baseline_bytes: u64,
    pub peak_bytes: u64,
    pub attributions: Vec<MemoryAttribution>,
    /// `attributions` sorted by `memory_delta_bytes` descending, capped
    /// at 5 — the steps that grew RSS the most.
    pub top_consumers: Vec<MemoryAttribution>,
}

/// Attributes memory growth to individual steps by diffing each step's
/// sampled RSS against the previous one (or the pre-trace baseline for
/// the first step). This is process-wide RSS, not a per-ciphertext
/// allocator hook, so it reflects everything that happened during that
/// step — mostly the step's own ciphertext(s), but also any transient
/// allocation OpenFHE made internally.
pub fn profile(trace: &Trace) -> MemoryProfile {
    let mut prev = trace.baseline_memory_bytes;
    let mut peak = trace.baseline_memory_bytes;
    let mut attributions = Vec::with_capacity(trace.steps.len());

    for (i, step) in trace.steps.iter().enumerate() {
        peak = peak.max(step.memory_rss_bytes);
        attributions.push(MemoryAttribution {
            step_index: i,
            op: step.op.clone(),
            memory_delta_bytes: step.memory_rss_bytes as i64 - prev as i64,
            cumulative_bytes: step.memory_rss_bytes,
            ciphertext_size_bytes: step.ciphertext_size_bytes,
        });
        prev = step.memory_rss_bytes;
    }

    let mut top_consumers = attributions.clone();
    top_consumers.sort_by_key(|a| std::cmp::Reverse(a.memory_delta_bytes));
    top_consumers.truncate(5);

    MemoryProfile {
        baseline_bytes: trace.baseline_memory_bytes,
        peak_bytes: peak,
        attributions,
        top_consumers,
    }
}

fn fmt_bytes_signed(bytes: i64) -> String {
    let sign = if bytes < 0 { "-" } else { "+" };
    let abs = bytes.unsigned_abs();
    format!("{sign}{}", fmt_bytes(abs))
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

pub fn render_text(profile: &MemoryProfile) -> String {
    let mut out = format!("baseline RSS: {}\n", fmt_bytes(profile.baseline_bytes));
    for a in &profile.attributions {
        out.push_str(&format!(
            "[{}] {:<14} delta={:>10}  cumulative={:>10}  ct_size={}\n",
            a.step_index,
            a.op,
            fmt_bytes_signed(a.memory_delta_bytes),
            fmt_bytes(a.cumulative_bytes),
            fmt_bytes(a.ciphertext_size_bytes as u64),
        ));
    }
    out.push_str(&format!("\npeak RSS: {}\n", fmt_bytes(profile.peak_bytes)));
    out.push_str("top consumers:\n");
    for a in &profile.top_consumers {
        out.push_str(&format!(
            "  [{}] {}: {}\n",
            a.step_index,
            a.op,
            fmt_bytes_signed(a.memory_delta_bytes)
        ));
    }
    out
}
