//! The OpenFHE backend: walks a `HeirGraph` in topological order and
//! executes it against a real `heip_core::Context`, one HE op per IR node.
//! This is the "OpenFHE Execution" stage of the compiler pipeline —
//! nothing here is simulated; every `Add`/`Multiply`/`MultiplyPlain`/
//! `Rotate` becomes a real `ctx.add`/`ctx.mul`/`ctx.mul_scalar_real`/
//! `ctx.rotate` call.

use std::collections::HashMap;

use heip_core::{Ciphertext, Context, HeipError, Result};

use crate::ir::{HeirGraph, HeirOp};

/// Encrypts each named input as `[value]` and evaluates `graph`,
/// returning the output ciphertext (slot 0 holds the result). Generates
/// rotation keys for any indices the graph actually uses before
/// evaluating — the caller doesn't have to know the circuit's rotation
/// needs in advance.
pub fn execute(
    ctx: &mut Context,
    graph: &HeirGraph,
    bindings: &HashMap<String, f64>,
) -> Result<Ciphertext> {
    let rotation_indices: Vec<i32> = graph
        .nodes
        .iter()
        .filter_map(|n| {
            if let HeirOp::Rotate(idx) = n.op {
                Some(idx)
            } else {
                None
            }
        })
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !rotation_indices.is_empty() {
        ctx.gen_rotation_keys(&rotation_indices)?;
    }

    let mut values: HashMap<usize, Ciphertext> = HashMap::new();
    for &id in &graph.topo_order() {
        let node = graph.node(id);
        let ct = match &node.op {
            HeirOp::Input(name) => {
                let v = bindings.get(name).ok_or_else(|| {
                    HeipError::InvalidParameter(format!("no binding provided for input '{name}'"))
                })?;
                ctx.encrypt_real(&[*v])?
            }
            HeirOp::Constant(v) => ctx.encrypt_real(&[*v])?,
            HeirOp::Add => ctx.add(&values[&node.inputs[0]], &values[&node.inputs[1]])?,
            HeirOp::Sub => ctx.sub(&values[&node.inputs[0]], &values[&node.inputs[1]])?,
            HeirOp::Multiply => ctx.mul(&values[&node.inputs[0]], &values[&node.inputs[1]])?,
            HeirOp::MultiplyPlain(scalar) => {
                ctx.mul_scalar_real(&values[&node.inputs[0]], *scalar)?
            }
            HeirOp::Rotate(index) => ctx.rotate(&values[&node.inputs[0]], *index)?,
            // Implicit in OpenFHE's EvalMult (see ir.rs docs) — if either
            // ever appears explicitly in a graph, treat as identity so the
            // pipeline still runs rather than silently dropping the value.
            HeirOp::Rescale | HeirOp::Relinearize => {
                let src = &values[&node.inputs[0]];
                ctx.mul_scalar_real(src, 1.0)?
            }
            HeirOp::Bootstrap => ctx.bootstrap(&values[&node.inputs[0]])?,
        };
        values.insert(id, ct);
    }

    values
        .remove(&graph.output)
        .ok_or_else(|| HeipError::InvalidParameter("graph has no reachable output".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::expr::{eval_plaintext, parse};
    use crate::lower::lower;
    use heip_core::{CkksParams, ContextParams, Preset};

    fn test_ctx(mult_depth: u32) -> Context {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth,
            batch_size: 8,
            ..Preset::Balanced.ckks()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx
    }

    #[test]
    fn executes_the_readme_example_matching_plaintext() {
        let expr = parse("((a * x) + b)^2 + c").unwrap();
        let graph = lower(&expr);
        let mut ctx = test_ctx(graph.required_mult_depth() + 1);

        let mut bindings = HashMap::new();
        bindings.insert("a".to_string(), 2.0);
        bindings.insert("x".to_string(), 3.0);
        bindings.insert("b".to_string(), 1.0);
        bindings.insert("c".to_string(), 5.0);

        let result_ct = execute(&mut ctx, &graph, &bindings).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap()[0];
        let expected = eval_plaintext(&expr, &bindings).unwrap();
        assert!(
            (decoded - expected).abs() < 1e-4,
            "decoded={decoded} expected={expected}"
        );
    }

    #[test]
    fn executes_a_circuit_with_rotation() {
        // f(x) = rotate(x, 1) + x — needs the backend to auto-generate
        // rotation keys for index 1 before evaluating.
        use crate::ir::Builder;
        let mut b = Builder::new();
        let x = b.input("x");
        let r = b.rotate(x, 1);
        let out = b.add(r, x);
        let graph = b.finish(out);

        let mut ctx = test_ctx(1);
        let mut bindings = HashMap::new();
        bindings.insert("x".to_string(), 7.0);
        let result_ct = execute(&mut ctx, &graph, &bindings).unwrap();
        let decoded = ctx.decrypt_real(&result_ct).unwrap()[0];
        // x is encrypted as [7.0, 0, 0, ...]; rotate(x,1) shifts slot 1's
        // value (0.0) into slot 0, so slot0 becomes 0.0 + 7.0 = 7.0.
        assert!((decoded - 7.0).abs() < 1e-4, "decoded={decoded}");
    }
}
