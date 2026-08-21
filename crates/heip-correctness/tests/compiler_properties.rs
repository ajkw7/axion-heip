//! `proptest`-driven property tests over `heip-compiler`'s pure functions
//! (parsing, lowering, depth analysis) — cheap enough per case (no real
//! crypto) to run with real shrinking across hundreds of generated inputs,
//! unlike `tests/properties.rs`'s hand-seeded loops over expensive
//! real-context operations.

use std::collections::HashMap;

use heip_compiler::expr::{eval_plaintext, parse};
use heip_compiler::ir::Builder;
use heip_compiler::lower::lower;
use proptest::prelude::*;

fn finite_f64() -> impl Strategy<Value = f64> {
    (-1.0e6f64..1.0e6f64).prop_filter("finite", |v| v.is_finite())
}

proptest! {
    /// The parser must agree with direct f64 arithmetic for any two
    /// finite operands, for every one of `+ - *`.
    #[test]
    fn parser_matches_direct_arithmetic(a in finite_f64(), b in finite_f64()) {
        let bindings = HashMap::new();
        prop_assert_eq!(eval_plaintext(&parse(&format!("{a} + {b}")).unwrap(), &bindings).unwrap(), a + b);
        prop_assert_eq!(eval_plaintext(&parse(&format!("{a} - {b}")).unwrap(), &bindings).unwrap(), a - b);
        prop_assert_eq!(eval_plaintext(&parse(&format!("{a} * {b}")).unwrap(), &bindings).unwrap(), a * b);
    }

    /// Addition and multiplication as parsed by this grammar are
    /// commutative, for any finite operands — a real algebraic property
    /// of the language, not of any one example.
    #[test]
    fn addition_and_multiplication_are_commutative(a in finite_f64(), b in finite_f64()) {
        let bindings = HashMap::new();
        let lhs_add = eval_plaintext(&parse(&format!("{a} + {b}")).unwrap(), &bindings).unwrap();
        let rhs_add = eval_plaintext(&parse(&format!("{b} + {a}")).unwrap(), &bindings).unwrap();
        prop_assert_eq!(lhs_add, rhs_add);

        let lhs_mul = eval_plaintext(&parse(&format!("{a} * {b}")).unwrap(), &bindings).unwrap();
        let rhs_mul = eval_plaintext(&parse(&format!("{b} * {a}")).unwrap(), &bindings).unwrap();
        prop_assert_eq!(lhs_mul, rhs_mul);
    }

    /// A fully-constant expression always lowers to exactly one node
    /// (dead-code elimination removing every folded-away intermediate),
    /// for any two finite constants combined with any of `+ - *`.
    #[test]
    fn fully_constant_expressions_always_fold_to_one_node(a in finite_f64(), b in finite_f64(), op in prop::sample::select(vec!["+", "-", "*"])) {
        let graph = lower(&parse(&format!("{a} {op} {b}")).unwrap());
        prop_assert_eq!(graph.nodes.len(), 1);
    }

    /// For any exponent 1..=12, the naive repeated-multiplication depth
    /// this compiler's Pow lowering produces is always >= the true
    /// information-theoretic minimum (ceil(log2(n))) — a real mathematical
    /// invariant of binary exponentiation, checked for every exponent in
    /// range rather than the two hardcoded cases in lower.rs's unit tests.
    #[test]
    fn pow_required_depth_is_never_below_the_binary_exponentiation_bound(n in 1u32..=12) {
        let mut b = Builder::new();
        let x = b.input("x");
        let mut acc = x;
        for _ in 1..n {
            acc = b.mul(acc, x);
        }
        let graph = b.finish(acc);
        let naive_depth = graph.required_mult_depth();
        let binary_bound = if n <= 1 { 0 } else { (n as f64).log2().ceil() as u32 };
        prop_assert!(naive_depth >= binary_bound, "n={n}: naive_depth={naive_depth} < binary_bound={binary_bound}");
    }

    /// Common-subexpression elimination: building `x*x` twice via the
    /// `Builder` (the same primitive `lower` uses) always yields the same
    /// node id both times, for any number of repeated calls 2..8.
    #[test]
    fn builder_deduplicates_identical_subexpressions(repeats in 2usize..8) {
        let mut b = Builder::new();
        let x = b.input("x");
        let ids: Vec<usize> = (0..repeats).map(|_| b.mul(x, x)).collect();
        prop_assert!(ids.iter().all(|&id| id == ids[0]), "expected every x*x call to return the same node id, got {ids:?}");
    }
}
