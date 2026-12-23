//! A real computation DAG: unlike [`crate::Tracer`] (which only records a
//! linear call sequence — accurate for strictly-sequential pipelines, but
//! unable to represent branching), this tracks
//! each ciphertext's actual parent node(s), so a fan-out/fan-in circuit
//! like
//!
//! ```text
//!              ┌── Multiply ──┐
//! Input ───────┤              ├── Add ── Output
//!              └── Rotate ────┘
//! ```
//!
//! is represented as what it is: one input node with two children, whose
//! results both feed a single add node — not a straight line.

use std::time::Instant;

use heip_core::{Ciphertext, Context, Result};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct DagNode {
    pub id: usize,
    pub op: String,
    pub inputs: Vec<usize>,
    pub level: u32,
    pub ciphertext_size_bytes: usize,
    pub duration_ns: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Dag {
    pub nodes: Vec<DagNode>,
}

impl Dag {
    pub fn children_of(&self, id: usize) -> Vec<usize> {
        self.nodes
            .iter()
            .filter(|n| n.inputs.contains(&id))
            .map(|n| n.id)
            .collect()
    }

    /// Node IDs that are never consumed by any later node — dead branches
    /// if they also aren't the designated final output.
    pub fn unreferenced(&self, output_id: usize) -> Vec<usize> {
        self.nodes
            .iter()
            .filter(|n| n.id != output_id && self.children_of(n.id).is_empty())
            .map(|n| n.id)
            .collect()
    }
}

/// A handle to one ciphertext produced by a [`DagTracer`] — carries both
/// the real `Ciphertext` and the node ID recorded for it, so later calls
/// know which parent(s) to record.
pub struct Handle {
    pub id: usize,
    pub ct: Ciphertext,
}

pub struct DagTracer<'ctx> {
    ctx: &'ctx Context,
    nodes: Vec<DagNode>,
}

impl<'ctx> DagTracer<'ctx> {
    pub fn new(ctx: &'ctx Context) -> Self {
        Self {
            ctx,
            nodes: Vec::new(),
        }
    }

    fn push(
        &mut self,
        op: impl Into<String>,
        inputs: Vec<usize>,
        ct: Ciphertext,
        duration_ns: u64,
    ) -> Handle {
        let id = self.nodes.len();
        self.nodes.push(DagNode {
            id,
            op: op.into(),
            inputs,
            level: ct.level(),
            ciphertext_size_bytes: ct.serialized_size().unwrap_or(0),
            duration_ns,
        });
        Handle { id, ct }
    }

    pub fn input(&mut self, values: &[f64]) -> Result<Handle> {
        let start = Instant::now();
        let ct = self.ctx.encrypt_real(values)?;
        let ns = start.elapsed().as_nanos() as u64;
        Ok(self.push("input", vec![], ct, ns))
    }

    pub fn mul(&mut self, a: &Handle, b: &Handle) -> Result<Handle> {
        let start = Instant::now();
        let ct = self.ctx.mul(&a.ct, &b.ct)?;
        let ns = start.elapsed().as_nanos() as u64;
        Ok(self.push("mul", vec![a.id, b.id], ct, ns))
    }

    pub fn add(&mut self, a: &Handle, b: &Handle) -> Result<Handle> {
        let start = Instant::now();
        let ct = self.ctx.add(&a.ct, &b.ct)?;
        let ns = start.elapsed().as_nanos() as u64;
        Ok(self.push("add", vec![a.id, b.id], ct, ns))
    }

    pub fn rotate(&mut self, a: &Handle, index: i32) -> Result<Handle> {
        let start = Instant::now();
        let ct = self.ctx.rotate(&a.ct, index)?;
        let ns = start.elapsed().as_nanos() as u64;
        Ok(self.push(format!("rotate({index})"), vec![a.id], ct, ns))
    }

    pub fn dag(&self) -> Dag {
        Dag {
            nodes: self.nodes.clone(),
        }
    }
}

pub fn inspect(dag: &Dag, id: usize) -> Option<String> {
    let node = dag.nodes.iter().find(|n| n.id == id)?;
    let children = dag.children_of(id);
    Some(format!(
        "node[{}] op={} inputs={:?} children={:?} level={} size={}B duration={}ns",
        node.id,
        node.op,
        node.inputs,
        children,
        node.level,
        node.ciphertext_size_bytes,
        node.duration_ns
    ))
}

#[derive(Debug, Clone, Serialize)]
pub struct DagSuggestion {
    pub category: String,
    pub message: String,
}

/// DAG-aware optimizer: things only visible with real parent/child
/// structure, not from a linear trace — dead (unreferenced) branches, and
/// sibling nodes doing the identical op on the identical input (safe to
/// compute once and reuse).
pub fn optimize(dag: &Dag, output_id: usize) -> Vec<DagSuggestion> {
    let mut suggestions = Vec::new();

    for id in dag.unreferenced(output_id) {
        suggestions.push(DagSuggestion {
            category: "dead-branch".to_string(),
            message: format!("node[{id}] is never used by any later node and isn't the output — its computation is wasted"),
        });
    }

    // Groups every non-source node by (op, exact input node IDs): any group
    // with more than one member is doing the identical computation more
    // than once, regardless of arity — the previous version only checked
    // `inputs == [parent.id]`, which matches unary ops like `rotate` but
    // silently misses binary ops like two identical sibling `mul(x, x)`
    // nodes, exactly the expensive case most worth catching.
    type GroupKey<'a> = (&'a str, &'a [usize]);
    let mut groups: std::collections::HashMap<GroupKey, Vec<usize>> =
        std::collections::HashMap::new();
    for n in &dag.nodes {
        if n.inputs.is_empty() {
            continue;
        }
        groups
            .entry((n.op.as_str(), n.inputs.as_slice()))
            .or_default()
            .push(n.id);
    }
    let mut duplicate_groups: Vec<(&GroupKey, &Vec<usize>)> =
        groups.iter().filter(|(_, ids)| ids.len() > 1).collect();
    duplicate_groups.sort_by_key(|(_, ids)| ids[0]);
    for ((op, inputs), ids) in duplicate_groups {
        suggestions.push(DagSuggestion {
            category: "duplicate-sibling".to_string(),
            message: format!("nodes {ids:?} all compute '{op}' from the identical inputs {inputs:?} — compute once and reuse everywhere"),
        });
    }

    if suggestions.is_empty() {
        suggestions.push(DagSuggestion {
            category: "none".to_string(),
            message: "no dead branches or duplicate sibling computations found".to_string(),
        });
    }
    suggestions
}

pub fn render_text(dag: &Dag, output_id: usize) -> String {
    let mut out = String::from("computation DAG:\n");
    for node in &dag.nodes {
        let children = dag.children_of(node.id);
        let marker = if node.id == output_id {
            " [OUTPUT]"
        } else if node.inputs.is_empty() {
            " [INPUT]"
        } else {
            ""
        };
        out.push_str(&format!(
            "  node[{}] {}{}  inputs={:?} -> children={:?}  level={} size={}B duration={}ns\n",
            node.id,
            node.op,
            marker,
            node.inputs,
            children,
            node.level,
            node.ciphertext_size_bytes,
            node.duration_ns
        ));
    }
    for node in &dag.nodes {
        let children = dag.children_of(node.id);
        if children.len() > 1 {
            out.push_str(&format!(
                "  branch: node[{}] fans out to {:?}\n",
                node.id, children
            ));
        }
    }
    for node in &dag.nodes {
        if node.inputs.len() > 1 {
            out.push_str(&format!(
                "  merge: node[{}] joins {:?}\n",
                node.id, node.inputs
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: usize, op: &str, inputs: &[usize]) -> DagNode {
        DagNode {
            id,
            op: op.to_string(),
            inputs: inputs.to_vec(),
            level: 0,
            ciphertext_size_bytes: 0,
            duration_ns: 0,
        }
    }

    #[test]
    fn detects_duplicate_binary_siblings() {
        // node 0 is input; nodes 1 and 2 both compute mul(0, 0) — a
        // duplicate the old `inputs == [parent.id]` check couldn't see
        // since mul's inputs vec has length 2, not 1.
        let dag = Dag {
            nodes: vec![
                node(0, "input", &[]),
                node(1, "mul", &[0, 0]),
                node(2, "mul", &[0, 0]),
                node(3, "add", &[1, 2]),
            ],
        };
        let suggestions = optimize(&dag, 3);
        assert!(
            suggestions
                .iter()
                .any(|s| s.category == "duplicate-sibling" && s.message.contains("[1, 2]")),
            "expected a duplicate-sibling finding for nodes [1, 2], got: {suggestions:?}"
        );
    }

    #[test]
    fn no_false_positive_when_inputs_differ() {
        // Both children are `mul`, but on different operands — not a
        // duplicate, and must not be flagged as one.
        let dag = Dag {
            nodes: vec![
                node(0, "input", &[]),
                node(1, "input", &[]),
                node(2, "mul", &[0, 0]),
                node(3, "mul", &[0, 1]),
                node(4, "add", &[2, 3]),
            ],
        };
        let suggestions = optimize(&dag, 4);
        assert!(
            !suggestions
                .iter()
                .any(|s| s.category == "duplicate-sibling"),
            "expected no duplicate-sibling finding, got: {suggestions:?}"
        );
    }

    #[test]
    fn detects_dead_branch() {
        let dag = Dag {
            nodes: vec![
                node(0, "input", &[]),
                node(1, "mul", &[0, 0]),
                node(2, "rotate(1)", &[0]),
            ],
        };
        // node 2 is computed but never used and isn't the output (node 1 is).
        let suggestions = optimize(&dag, 1);
        assert!(
            suggestions
                .iter()
                .any(|s| s.category == "dead-branch" && s.message.contains("node[2]")),
            "expected a dead-branch finding for node[2], got: {suggestions:?}"
        );
    }

    #[test]
    fn no_dead_branch_false_positive_for_output() {
        let dag = Dag {
            nodes: vec![node(0, "input", &[]), node(1, "mul", &[0, 0])],
        };
        let suggestions = optimize(&dag, 1);
        assert!(
            !suggestions.iter().any(|s| s.category == "dead-branch"),
            "output node must never be flagged dead, got: {suggestions:?}"
        );
    }
}
