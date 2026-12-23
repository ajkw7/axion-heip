//! Optimizer suggestions for a `HeirGraph`. Constant folding and common-
//! subexpression elimination already happen unconditionally during
//! lowering (see `crate::lower`) — they're always-safe, so there's no
//! reason to gate them behind an opt-in pass. What's left here is
//! advisory: patterns worth flagging that this compiler doesn't (yet)
//! auto-rewrite, in the same spirit as `heip_analysis::optimizer`.

use crate::ir::{HeirGraph, HeirOp};

#[derive(Debug, Clone)]
pub struct Suggestion {
    pub category: String,
    pub message: String,
}

fn suggest_binary_exponentiation(graph: &HeirGraph) -> Vec<Suggestion> {
    let mut suggestions = Vec::new();
    // A repeated-multiply chain from `lower`'s naive Pow expansion looks
    // like: node_k = Multiply(node_{k-1}, base) for a fixed `base`,
    // chained k-1 times. Detect any Multiply node whose second input
    // recurs as the second input of its own first input's defining node —
    // i.e. a straight-line chain multiplying by the same base repeatedly.
    for n in &graph.nodes {
        if n.op != HeirOp::Multiply {
            continue;
        }
        let [a, base] = [n.inputs[0], n.inputs[1]];
        // Only report the chain's true end: skip this node if some child
        // continues the identical chain (multiplies this node's result by
        // the same base again) — that child will be the one reported,
        // with the full chain length, instead of every intermediate node
        // along the way firing its own redundant suggestion.
        let continues = graph.children_of(n.id).iter().any(|&c| {
            let child = graph.node(c);
            child.op == HeirOp::Multiply
                && child.inputs.len() == 2
                && child.inputs[0] == n.id
                && child.inputs[1] == base
        });
        if continues {
            continue;
        }
        let mut chain_len = 1;
        let mut cur = a;
        while let Some(parent) = graph.nodes.get(cur) {
            if parent.op == HeirOp::Multiply && parent.inputs.len() == 2 && parent.inputs[1] == base
            {
                chain_len += 1;
                cur = parent.inputs[0];
            } else {
                break;
            }
        }
        if chain_len >= 3 {
            let exponent = chain_len + 1; // +1 for the base multiply itself not counted in the walk
            let naive_depth = exponent - 1;
            let binary_depth = (exponent as f64).log2().ceil() as u32;
            if binary_depth < naive_depth as u32 {
                suggestions.push(Suggestion {
                    category: "depth-reduction".to_string(),
                    message: format!(
                        "node[{}] is the end of a repeated-multiplication chain (~x^{exponent} via naive repeated multiply, depth {naive_depth}) — binary exponentiation would need only depth {binary_depth}",
                        n.id
                    ),
                });
            }
        }
    }
    suggestions
}

fn suggest_bootstrap_if_deep(graph: &HeirGraph, max_comfortable_depth: u32) -> Vec<Suggestion> {
    let depth = graph.required_mult_depth();
    if depth > max_comfortable_depth {
        vec![Suggestion {
            category: "depth-budget".to_string(),
            message: format!("required multiplicative depth is {depth}, above the comfortable single-context budget of {max_comfortable_depth} — consider a bootstrap-capable context or restructuring to reduce depth"),
        }]
    } else {
        vec![]
    }
}

pub fn suggest(graph: &HeirGraph) -> Vec<Suggestion> {
    let mut suggestions = Vec::new();
    suggestions.extend(suggest_binary_exponentiation(graph));
    suggestions.extend(suggest_bootstrap_if_deep(graph, 10));
    if suggestions.is_empty() {
        suggestions.push(Suggestion { category: "none".to_string(), message: "no depth-reduction opportunities found beyond the constant-folding/CSE already applied during lowering".to_string() });
    }
    suggestions
}

pub fn render_text(suggestions: &[Suggestion]) -> String {
    let mut out = String::from("compiler optimizer suggestions:\n");
    for s in suggestions {
        out.push_str(&format!("  [{}] {}\n", s.category, s.message));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::parse;
    use crate::lower::lower;

    #[test]
    fn flags_long_repeated_multiply_chains() {
        let expr = parse("x^5").unwrap();
        let graph = lower(&expr);
        let suggestions = suggest(&graph);
        assert!(
            suggestions.iter().any(|s| s.category == "depth-reduction"),
            "expected a depth-reduction suggestion for x^5, got {suggestions:?}"
        );
    }

    #[test]
    fn does_not_flag_short_chains() {
        let expr = parse("x^2").unwrap();
        let graph = lower(&expr);
        let suggestions = suggest(&graph);
        assert!(
            !suggestions.iter().any(|s| s.category == "depth-reduction"),
            "x^2 is already minimal depth, should not be flagged, got {suggestions:?}"
        );
    }
}
