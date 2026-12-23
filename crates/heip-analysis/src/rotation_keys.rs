use crate::trace::Trace;

fn parse_rotate_index(op: &str) -> Option<i32> {
    op.strip_prefix("rotate(")?.strip_suffix(')')?.parse().ok()
}

/// Every distinct rotation index a recorded [`Trace`] actually used,
/// sorted ascending — exactly the list `Context::gen_rotation_keys` needs
/// to have been called with beforehand. Useful for going from "I built a
/// pipeline interactively and it worked" to "here's the minimal key set a
/// production run of this exact circuit needs".
pub fn required_rotation_indices(trace: &Trace) -> Vec<i32> {
    let mut indices: Vec<i32> = trace
        .steps
        .iter()
        .filter_map(|s| parse_rotate_index(&s.op))
        .collect();
    indices.sort_unstable();
    indices.dedup();
    indices
}

pub fn render_text(trace: &Trace) -> String {
    let indices = required_rotation_indices(trace);
    if indices.is_empty() {
        return "no rotations in this trace — gen_rotation_keys isn't needed for it".to_string();
    }
    format!("rotation keys required: {indices:?}\n  ctx.gen_rotation_keys(&{indices:?})?;")
}
