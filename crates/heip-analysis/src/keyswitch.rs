use crate::trace::{Step, Trace};

fn is_keyswitch_op(op: &str) -> bool {
    op.starts_with("rotate(")
        || op == "mul"
        || op == "mul_scalar"
        || op == "dot_product"
        || op == "bootstrap"
}

/// Hybrid key-switching's cost scales with the number of RNS limbs
/// present in the ciphertext being switched — every rotation
/// (automorphism) and every multiplication (which triggers an implicit
/// relinearization) pays it, proportional to `limbs_before` (not
/// `limbs_after`, since that's what gets switched). A rough, relative
/// cost unit — not a real cycle count, but consistent enough to compare
/// steps within one trace against each other.
fn limbs_before(step: &Step) -> u32 {
    (step.mult_depth - step.level_before) + 2
}

pub fn render_text(trace: &Trace) -> String {
    let mut out =
        String::from("key-switching cost (relative units, proportional to RNS limbs switched):\n");
    let mut total = 0u32;
    for (i, step) in trace.steps.iter().enumerate() {
        if !is_keyswitch_op(&step.op) {
            continue;
        }
        let cost = limbs_before(step);
        total += cost;
        out.push_str(&format!(
            "[{}] {:<14} limbs_switched={cost}\n",
            i + 1,
            step.op
        ));
    }
    out.push_str(&format!(
        "\ntotal: {total} limb-units across all key-switching operations\n"
    ));
    out
}
