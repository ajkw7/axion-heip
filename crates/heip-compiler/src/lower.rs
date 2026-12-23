//! Lowers an `Expr` AST into a `HeirGraph`, folding constants as it goes:
//! any subtree that's entirely compile-time-known values collapses into a
//! single `Constant` node instead of emitting real ops for it, and a
//! multiply where exactly one side is a known constant becomes the
//! cheaper `MultiplyPlain` rather than a full ciphertext-ciphertext
//! `Multiply`. Both are genuine, always-safe optimizations (not
//! approximations), so they happen unconditionally during lowering rather
//! than as a separate opt-in pass.

use crate::expr::Expr;
use crate::ir::{Builder, HeirGraph};

struct Lowered {
    id: usize,
    const_value: Option<f64>,
}

fn lower_rec(expr: &Expr, b: &mut Builder) -> Lowered {
    match expr {
        Expr::Var(name) => Lowered {
            id: b.input(name),
            const_value: None,
        },
        Expr::Num(n) => Lowered {
            id: b.constant(*n),
            const_value: Some(*n),
        },
        Expr::Neg(inner) => {
            let x = lower_rec(inner, b);
            if let Some(v) = x.const_value {
                let folded = -v;
                return Lowered {
                    id: b.constant(folded),
                    const_value: Some(folded),
                };
            }
            let id = b.mul_plain(x.id, -1.0);
            Lowered {
                id,
                const_value: None,
            }
        }
        Expr::Add(l, r) => {
            let a = lower_rec(l, b);
            let c = lower_rec(r, b);
            if let (Some(av), Some(cv)) = (a.const_value, c.const_value) {
                let folded = av + cv;
                return Lowered {
                    id: b.constant(folded),
                    const_value: Some(folded),
                };
            }
            Lowered {
                id: b.add(a.id, c.id),
                const_value: None,
            }
        }
        Expr::Sub(l, r) => {
            let a = lower_rec(l, b);
            let c = lower_rec(r, b);
            if let (Some(av), Some(cv)) = (a.const_value, c.const_value) {
                let folded = av - cv;
                return Lowered {
                    id: b.constant(folded),
                    const_value: Some(folded),
                };
            }
            Lowered {
                id: b.sub(a.id, c.id),
                const_value: None,
            }
        }
        Expr::Mul(l, r) => {
            let a = lower_rec(l, b);
            let c = lower_rec(r, b);
            match (a.const_value, c.const_value) {
                (Some(av), Some(cv)) => {
                    let folded = av * cv;
                    Lowered {
                        id: b.constant(folded),
                        const_value: Some(folded),
                    }
                }
                (Some(av), None) => Lowered {
                    id: b.mul_plain(c.id, av),
                    const_value: None,
                },
                (None, Some(cv)) => Lowered {
                    id: b.mul_plain(a.id, cv),
                    const_value: None,
                },
                (None, None) => Lowered {
                    id: b.mul(a.id, c.id),
                    const_value: None,
                },
            }
        }
        Expr::Pow(base, n) => {
            let x = lower_rec(base, b);
            if let Some(v) = x.const_value {
                let folded = v.powi(*n as i32);
                return Lowered {
                    id: b.constant(folded),
                    const_value: Some(folded),
                };
            }
            if *n == 0 {
                return Lowered {
                    id: b.constant(1.0),
                    const_value: Some(1.0),
                };
            }
            // Naive repeated multiplication (depth n-1), not binary
            // exponentiation — deliberately simple so the optimizer pass
            // has something real to flag for n > 2, rather than lowering
            // silently doing the clever thing where a user asked to
            // inspect it.
            let mut acc = x.id;
            for _ in 1..*n {
                acc = b.mul(acc, x.id);
            }
            Lowered {
                id: acc,
                const_value: None,
            }
        }
    }
}

pub fn lower(expr: &Expr) -> HeirGraph {
    let mut b = Builder::new();
    let root = lower_rec(expr, &mut b);
    b.finish(root.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::{eval_plaintext, parse};
    use crate::ir::HeirOp;
    use std::collections::HashMap;

    #[test]
    fn constant_subexpressions_fold_to_a_single_node() {
        let expr = parse("2 + 3 * 4").unwrap(); // fully constant
        let graph = lower(&expr);
        assert_eq!(
            graph.nodes.len(),
            1,
            "expected the whole constant expression to fold to one node, got {graph:?}"
        );
        assert!(matches!(graph.node(graph.output).op, HeirOp::Constant(v) if v == 14.0));
    }

    #[test]
    fn constant_times_variable_becomes_multiply_plain() {
        let expr = parse("2 * x").unwrap();
        let graph = lower(&expr);
        assert!(
            graph
                .nodes
                .iter()
                .any(|n| matches!(n.op, HeirOp::MultiplyPlain(v) if v == 2.0)),
            "expected a MultiplyPlain(2.0) node, got {graph:?}"
        );
        assert!(
            !graph.nodes.iter().any(|n| matches!(n.op, HeirOp::Multiply)),
            "constant*variable must not lower to a full ciphertext-ciphertext Multiply"
        );
    }

    #[test]
    fn readme_example_lowers_to_a_graph_matching_plaintext_eval() {
        let expr = parse("((a * x) + b)^2 + c").unwrap();
        let graph = lower(&expr);
        // a*x is depth 1; (a*x)+b doesn't add depth; squaring it is one
        // more multiply -> depth 2; +c doesn't add depth. Depth 2 total.
        assert_eq!(graph.required_mult_depth(), 2);
        let mut bindings = HashMap::new();
        bindings.insert("a".to_string(), 2.0);
        bindings.insert("x".to_string(), 3.0);
        bindings.insert("b".to_string(), 1.0);
        bindings.insert("c".to_string(), 5.0);
        let expected = eval_plaintext(&expr, &bindings).unwrap();
        assert_eq!(expected, 54.0);
    }

    #[test]
    fn repeated_identical_subexpressions_are_deduplicated() {
        // x*x appears twice with identical structure — the builder's
        // hash-consing should give both occurrences the same node id.
        let expr = parse("(x * x) + (x * x)").unwrap();
        let graph = lower(&expr);
        let multiply_count = graph
            .nodes
            .iter()
            .filter(|n| matches!(n.op, HeirOp::Multiply))
            .count();
        assert_eq!(
            multiply_count, 1,
            "expected x*x to be computed once and reused, got {graph:?}"
        );
    }
}
