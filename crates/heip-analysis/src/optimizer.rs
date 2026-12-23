use std::collections::{HashMap, HashSet};

use serde::Serialize;

use crate::trace::Trace;

#[derive(Debug, Clone, Serialize)]
pub struct Suggestion {
    pub category: String,
    pub message: String,
}

fn parse_rotate_index(op: &str) -> Option<i32> {
    op.strip_prefix("rotate(")?.strip_suffix(')')?.parse().ok()
}

/// Rule-based static analysis over a recorded [`Trace`]: flags redundant
/// or combinable rotations and depth exhaustion. Heuristic advice only —
/// it never rewrites or re-executes the traced operations itself.
pub fn analyze(trace: &Trace) -> Vec<Suggestion> {
    let mut suggestions = Vec::new();

    let rotation_ops: Vec<&str> = trace
        .steps
        .iter()
        .filter(|s| s.op.starts_with("rotate("))
        .map(|s| s.op.as_str())
        .collect();

    let mut counts: HashMap<&str, u32> = HashMap::new();
    for op in &rotation_ops {
        *counts.entry(op).or_insert(0) += 1;
    }
    let mut repeated: Vec<(&str, u32)> = counts.into_iter().filter(|(_, c)| *c > 1).collect();
    repeated.sort_by_key(|(_, c)| std::cmp::Reverse(*c));
    for (op, count) in repeated {
        suggestions.push(Suggestion {
            category: "redundant-rotation".to_string(),
            message: format!("{op} appears {count} times — cache and reuse the rotated ciphertext instead of recomputing EvalRotate each time"),
        });
    }

    for w in trace.steps.windows(2) {
        if let (Some(a), Some(b)) = (parse_rotate_index(&w[0].op), parse_rotate_index(&w[1].op)) {
            suggestions.push(Suggestion {
                category: "combinable-rotation".to_string(),
                message: format!(
                    "adjacent rotate({a}) then rotate({b}) could be a single rotate({}) — EvalRotate indices compose additively",
                    a + b
                ),
            });
        }
    }

    let unique: HashSet<&str> = rotation_ops.iter().copied().collect();
    if !rotation_ops.is_empty() && rotation_ops.len() > unique.len() * 2 {
        suggestions.push(Suggestion {
            category: "rotation-key-pressure".to_string(),
            message: format!(
                "{} total rotations across only {} unique indices — if this circuit runs repeatedly, precompute/cache the rotated ciphertexts",
                rotation_ops.len(),
                unique.len()
            ),
        });
    }

    if let Some(last) = trace.steps.last() {
        if last.remaining_depth == 0 {
            suggestions.push(Suggestion {
                category: "depth-exhausted".to_string(),
                message: "no multiplicative depth remains after this trace — any further mul/dot_product/matvec will fail; bootstrap or use a deeper preset".to_string(),
            });
        }
    }

    if suggestions.is_empty() {
        suggestions.push(Suggestion {
            category: "none".to_string(),
            message: "no obvious optimizations found for this trace".to_string(),
        });
    }
    suggestions
}

pub fn render_text(suggestions: &[Suggestion]) -> String {
    let mut out = String::from("optimization suggestions:\n");
    for s in suggestions {
        out.push_str(&format!("  [{}] {}\n", s.category, s.message));
    }
    out
}

#[derive(Debug, Clone, Serialize)]
pub struct CircuitStats {
    pub depth: u32,
    pub rotations: u32,
    pub multiplications: u32,
}

/// Quantifies the one optimization this module can actually justify
/// numerically: deduplicating repeated identical rotations down to their
/// unique index set. `depth` and `multiplications` are reported unchanged
/// — genuinely reducing either needs restructuring the circuit itself
/// (e.g. reordering, lazy relinearization), which isn't something a
/// trace-level analyzer can determine is safe to do automatically.
pub fn before_after(trace: &Trace) -> (CircuitStats, CircuitStats) {
    let depth = trace.steps.iter().map(|s| s.level_after).max().unwrap_or(0);
    let rotation_ops: Vec<&str> = trace
        .steps
        .iter()
        .filter(|s| s.op.starts_with("rotate("))
        .map(|s| s.op.as_str())
        .collect();
    let unique_rotations: HashSet<&str> = rotation_ops.iter().copied().collect();

    let before = CircuitStats {
        depth,
        rotations: rotation_ops.len() as u32,
        multiplications: trace.multiplication_count,
    };
    let after = CircuitStats {
        depth,
        rotations: unique_rotations.len() as u32,
        multiplications: trace.multiplication_count,
    };
    (before, after)
}

fn pct_change(before: u32, after: u32) -> String {
    if before == 0 {
        return String::new();
    }
    let delta = 100.0 * (before as f64 - after as f64) / before as f64;
    if delta.abs() < 0.05 {
        String::new()
    } else {
        format!(
            " {}{:.0}%",
            if delta > 0.0 { "↓" } else { "↑" },
            delta.abs()
        )
    }
}

pub fn render_before_after(trace: &Trace) -> String {
    let (before, after) = before_after(trace);
    format!(
        "Original circuit\nDepth: {}\nRotations: {}\nMultiplications: {}\n\nOptimized circuit\nDepth: {}{}\nRotations: {}{}\nMultiplications: {}{}\n",
        before.depth,
        before.rotations,
        before.multiplications,
        after.depth,
        pct_change(before.depth, after.depth),
        after.rotations,
        pct_change(before.rotations, after.rotations),
        after.multiplications,
        pct_change(before.multiplications, after.multiplications),
    )
}
