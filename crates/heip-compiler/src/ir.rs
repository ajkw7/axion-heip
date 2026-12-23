//! HEIR: a backend-independent HE intermediate representation. A
//! `HeirGraph` is a DAG (reusing the same node/parent-id shape as
//! `heip_analysis::dag`, but purely symbolic — no `Ciphertext`, no
//! `Context`, nothing OpenFHE-specific) that any backend can walk and
//! execute. `heip_compiler::backend_openfhe` is one such backend; a SEAL
//! or Lattigo backend would consume the exact same `HeirGraph` type.

use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq)]
pub enum HeirOp {
    Input(String),
    Constant(f64),
    Add,
    Sub,
    Multiply,
    /// Multiply by a compile-time-known plaintext constant — cheaper on
    /// every real backend than a ciphertext-ciphertext multiply (OpenFHE:
    /// `mul_scalar_real` vs `mul`), so this is a distinct op, not just
    /// `Multiply` with a `Constant` input.
    MultiplyPlain(f64),
    Rotate(i32),
    /// Explicit rescale marker. On the OpenFHE backend this is a no-op —
    /// OpenFHE's `EvalMult` rescales implicitly — but it's modeled here so
    /// a backend that needs an explicit rescale step has somewhere to put
    /// it without changing the IR shape.
    Rescale,
    /// Explicit relinearize marker, same rationale as `Rescale`: implicit
    /// inside OpenFHE's `EvalMult`, modeled for backends that expose it
    /// separately.
    Relinearize,
    Bootstrap,
}

#[derive(Debug, Clone)]
pub struct HeirNode {
    pub id: usize,
    pub op: HeirOp,
    pub inputs: Vec<usize>,
}

#[derive(Debug, Clone, Default)]
pub struct HeirGraph {
    pub nodes: Vec<HeirNode>,
    pub output: usize,
}

impl HeirGraph {
    pub fn node(&self, id: usize) -> &HeirNode {
        &self.nodes[id]
    }

    pub fn children_of(&self, id: usize) -> Vec<usize> {
        self.nodes
            .iter()
            .filter(|n| n.inputs.contains(&id))
            .map(|n| n.id)
            .collect()
    }

    /// Topological order via Kahn's algorithm — every backend walks the
    /// graph in this order so inputs are always computed before the node
    /// that consumes them.
    ///
    /// `in_degree` starts at `inputs.len()`, which counts a repeated
    /// parent (e.g. `Multiply` squaring a value has `inputs = [p, p]`)
    /// twice. Decrementing via `children_of` (which de-duplicates to one
    /// entry per distinct child node) would only ever decrement that edge
    /// once, so a squaring node's in-degree would get stuck at 1 and
    /// never become ready — silently dropping it and everything downstream
    /// from the topological order. Decrementing by each input's actual
    /// occurrence count avoids that.
    pub fn topo_order(&self) -> Vec<usize> {
        let mut in_degree: Vec<usize> = self.nodes.iter().map(|n| n.inputs.len()).collect();
        let mut ready: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| in_degree[i] == 0)
            .collect();
        let mut order = Vec::with_capacity(self.nodes.len());
        while let Some(n) = ready.pop() {
            order.push(n);
            for node in &self.nodes {
                let occurrences = node.inputs.iter().filter(|&&p| p == n).count();
                if occurrences == 0 {
                    continue;
                }
                in_degree[node.id] -= occurrences;
                if in_degree[node.id] == 0 {
                    ready.push(node.id);
                }
            }
        }
        order
    }

    /// Longest chain of `Multiply`/`MultiplyPlain` nodes from any input to
    /// the output — the real multiplicative depth this circuit needs, via
    /// a longest-path computation over the topologically-ordered DAG
    /// (each node scores 0 or its own multiply-cost plus the max of its
    /// parents' scores).
    pub fn required_mult_depth(&self) -> u32 {
        let mut depth_at: HashMap<usize, u32> = HashMap::new();
        for &id in &self.topo_order() {
            let node = self.node(id);
            let parent_max = node
                .inputs
                .iter()
                .map(|p| *depth_at.get(p).unwrap_or(&0))
                .max()
                .unwrap_or(0);
            let own_cost = match node.op {
                HeirOp::Multiply | HeirOp::MultiplyPlain(_) => 1,
                _ => 0,
            };
            depth_at.insert(id, parent_max + own_cost);
        }
        *depth_at.get(&self.output).unwrap_or(&0)
    }

    pub fn op_counts(&self) -> HashMap<&'static str, usize> {
        let mut counts = HashMap::new();
        for n in &self.nodes {
            let label = match &n.op {
                HeirOp::Input(_) => "input",
                HeirOp::Constant(_) => "constant",
                HeirOp::Add | HeirOp::Sub => "add/sub",
                HeirOp::Multiply => "multiply",
                HeirOp::MultiplyPlain(_) => "multiply_plain",
                HeirOp::Rotate(_) => "rotate",
                HeirOp::Rescale => "rescale",
                HeirOp::Relinearize => "relinearize",
                HeirOp::Bootstrap => "bootstrap",
            };
            *counts.entry(label).or_insert(0) += 1;
        }
        counts
    }

    pub fn render_text(&self) -> String {
        let mut out = String::from("HEIR graph:\n");
        for n in &self.nodes {
            let marker = if n.id == self.output { " [OUTPUT]" } else { "" };
            out.push_str(&format!(
                "  node[{}] {:?} inputs={:?}{marker}\n",
                n.id, n.op, n.inputs
            ));
        }
        out
    }
}

/// Builds `HeirGraph`s from an `Expr` AST, and directly (for tests /
/// hand-built circuits, matching the DAG example diagrams). Hash-conses
/// identical `(op, inputs)` signatures to the same node id as it builds —
/// this *is* common-subexpression elimination, performed during
/// construction rather than as a separate pass, so a lowered graph never
/// contains an avoidable duplicate to begin with.
#[derive(Default)]
pub struct Builder {
    nodes: Vec<HeirNode>,
    dedup: HashMap<(String, Vec<usize>), usize>,
    input_cache: HashMap<String, usize>,
    const_cache: HashMap<u64, usize>,
}

impl Builder {
    pub fn new() -> Self {
        Self::default()
    }

    fn push(&mut self, op: HeirOp, inputs: Vec<usize>) -> usize {
        let key = (format!("{op:?}"), inputs.clone());
        if let Some(&id) = self.dedup.get(&key) {
            return id;
        }
        let id = self.nodes.len();
        self.nodes.push(HeirNode { id, op, inputs });
        self.dedup.insert(key, id);
        id
    }

    pub fn input(&mut self, name: &str) -> usize {
        if let Some(&id) = self.input_cache.get(name) {
            return id;
        }
        let id = self.push(HeirOp::Input(name.to_string()), vec![]);
        self.input_cache.insert(name.to_string(), id);
        id
    }

    pub fn constant(&mut self, value: f64) -> usize {
        let bits = value.to_bits();
        if let Some(&id) = self.const_cache.get(&bits) {
            return id;
        }
        let id = self.push(HeirOp::Constant(value), vec![]);
        self.const_cache.insert(bits, id);
        id
    }

    pub fn add(&mut self, a: usize, b: usize) -> usize {
        self.push(HeirOp::Add, vec![a, b])
    }
    pub fn sub(&mut self, a: usize, b: usize) -> usize {
        self.push(HeirOp::Sub, vec![a, b])
    }
    pub fn mul(&mut self, a: usize, b: usize) -> usize {
        self.push(HeirOp::Multiply, vec![a, b])
    }
    pub fn mul_plain(&mut self, a: usize, scalar: f64) -> usize {
        self.push(HeirOp::MultiplyPlain(scalar), vec![a])
    }
    pub fn rotate(&mut self, a: usize, index: i32) -> usize {
        self.push(HeirOp::Rotate(index), vec![a])
    }

    /// Prunes every node not reachable (backward, from `output`) before
    /// returning the graph — e.g. constant folding an `Add` leaves its two
    /// original operand nodes orphaned in `self.nodes`; without pruning,
    /// a backend would waste real encryptions on them even though nothing
    /// downstream ever reads their result. Node IDs are remapped to a
    /// contiguous `0..n` range after pruning.
    pub fn finish(self, output: usize) -> HeirGraph {
        let mut reachable = vec![false; self.nodes.len()];
        let mut stack = vec![output];
        while let Some(id) = stack.pop() {
            if reachable[id] {
                continue;
            }
            reachable[id] = true;
            stack.extend(&self.nodes[id].inputs);
        }

        let mut remap: HashMap<usize, usize> = HashMap::new();
        let mut new_nodes = Vec::new();
        for (old_id, node) in self.nodes.into_iter().enumerate() {
            if !reachable[old_id] {
                continue;
            }
            let new_id = new_nodes.len();
            remap.insert(old_id, new_id);
            new_nodes.push(HeirNode {
                id: new_id,
                op: node.op,
                inputs: node.inputs,
            });
        }
        for node in new_nodes.iter_mut() {
            node.inputs = node.inputs.iter().map(|old| remap[old]).collect();
        }

        HeirGraph {
            nodes: new_nodes,
            output: remap[&output],
        }
    }
}
