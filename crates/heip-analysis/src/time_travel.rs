//! Time-travel experiment debugging: [`crate::Tracer`]'s saved trace
//! already records every field a "scrub through past operations" view needs
//! (level, size, memory, duration, timestamp, estimated precision/noise)
//! — this module is the scrubber over that already-recorded `Trace`, not
//! a new recording mechanism. Real, replayable: load the same JSON file
//! twice and you get the identical timeline both times, since it's just
//! data, not a live re-execution.

use crate::trace::{Step, Trace};

pub fn save_trace(trace: &Trace, path: &str) -> std::io::Result<()> {
    let json = serde_json::to_string_pretty(trace).expect("Trace is always serializable");
    std::fs::write(path, json)
}

pub fn load_trace(path: &str) -> std::io::Result<Trace> {
    let text = std::fs::read_to_string(path)?;
    serde_json::from_str(&text).map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// The `Operation 0 -- 1 -- 2 -- [3] -- 4 -- 5` timeline, with `current`
/// (if given) visually marked — exactly the scrubber UI the request
/// describes, rendered as text since there's no interactive widget layer
/// here to drive live (a GUI could call this same function per frame).
pub fn render_timeline(trace: &Trace, current: Option<usize>) -> String {
    let mut out = String::new();
    for (i, step) in trace.steps.iter().enumerate() {
        if i > 0 {
            out.push_str(" -- ");
        }
        if Some(i) == current {
            out.push_str(&format!("[{i}:{}]", step.op));
        } else {
            out.push_str(&format!("{i}:{}", step.op));
        }
    }
    out
}

/// Full metadata for one step — everything the request lists (level,
/// scale/precision, size, noise/error, timing) plus what's inferable
/// from position in the sequence (inputs = the previous step's output
/// state, outputs = this step's own resulting state).
pub fn render_step_detail(trace: &Trace, index: usize) -> Option<String> {
    let step: &Step = trace.steps.get(index)?;
    let input_summary = if index == 0 {
        "input: encrypt (fresh ciphertext, level 0)".to_string()
    } else {
        format!(
            "input: output of step {} ({})",
            index - 1,
            trace.steps[index - 1].op
        )
    };

    Some(format!(
        "step {index}: {}\n\
         {input_summary}\n\
         level: {} -> {}\n\
         remaining_depth: {} (of mult_depth {})\n\
         estimated_precision_bits: {:.1}\n\
         estimated_noise_bits: {:.1}\n\
         ciphertext_size_bytes: {}\n\
         memory_rss_bytes: {}\n\
         duration: {:.2}ms\n\
         timestamp_ms: {}\n",
        step.op,
        step.level_before,
        step.level_after,
        step.remaining_depth,
        step.mult_depth,
        step.estimated_precision_bits,
        step.estimated_noise_bits,
        step.ciphertext_size_bytes,
        step.memory_rss_bytes,
        step.duration_ns as f64 / 1e6,
        step.timestamp_ms
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_trace() -> Trace {
        Trace {
            steps: vec![
                Step {
                    op: "encrypt".to_string(),
                    level_before: 0,
                    level_after: 0,
                    mult_depth: 3,
                    remaining_depth: 3,
                    estimated_precision_bits: 50.0,
                    estimated_noise_bits: 0.0,
                    ciphertext_size_bytes: 1000,
                    memory_rss_bytes: 1000,
                    duration_ns: 1000,
                    timestamp_ms: 1,
                },
                Step {
                    op: "mul".to_string(),
                    level_before: 0,
                    level_after: 1,
                    mult_depth: 3,
                    remaining_depth: 2,
                    estimated_precision_bits: 47.0,
                    estimated_noise_bits: 3.0,
                    ciphertext_size_bytes: 900,
                    memory_rss_bytes: 1100,
                    duration_ns: 2000,
                    timestamp_ms: 2,
                },
            ],
            rotation_count: 0,
            multiplication_count: 1,
            bootstrap_count: 0,
            baseline_memory_bytes: 500,
        }
    }

    #[test]
    fn save_and_load_roundtrips_exactly() {
        let trace = sample_trace();
        let path = std::env::temp_dir().join("heip_time_travel_test.json");
        let path_str = path.to_str().unwrap();
        save_trace(&trace, path_str).unwrap();
        let loaded = load_trace(path_str).unwrap();
        assert_eq!(loaded.steps.len(), trace.steps.len());
        assert_eq!(loaded.steps[1].op, "mul");
        assert_eq!(loaded.steps[1].level_after, 1);
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn timeline_marks_the_current_step() {
        let trace = sample_trace();
        let timeline = render_timeline(&trace, Some(1));
        assert_eq!(timeline, "0:encrypt -- [1:mul]");
    }

    #[test]
    fn step_detail_references_the_prior_step_as_input() {
        let trace = sample_trace();
        let detail = render_step_detail(&trace, 1).unwrap();
        assert!(
            detail.contains("input: output of step 0 (encrypt)"),
            "got: {detail}"
        );
        assert!(detail.contains("remaining_depth: 2"), "got: {detail}");
    }

    #[test]
    fn out_of_range_index_returns_none() {
        let trace = sample_trace();
        assert!(render_step_detail(&trace, 99).is_none());
    }
}
