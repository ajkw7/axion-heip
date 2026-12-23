use crate::trace::Trace;

/// A CKKS/BFV/BGV ciphertext's modulus is the product of `mult_depth + 2`
/// RNS "limbs" — a bootstrap-free context starts every fresh ciphertext at
/// the full chain and each rescale (implicit inside `mul`/`dot_product`)
/// drops exactly one limb. `remaining_depth` (already tracked per `Step`)
/// plus the 2 base limbs is the limb count actually left at that step.
fn remaining_limbs(step: &crate::trace::Step) -> u32 {
    step.remaining_depth + 2
}

fn total_limbs(step: &crate::trace::Step) -> u32 {
    step.mult_depth + 2
}

/// ASCII visualization of the RNS modulus chain shrinking across the
/// trace: one filled block per remaining limb, one empty block per limb
/// already consumed by a rescale.
pub fn render_modulus_chain(trace: &Trace) -> String {
    let mut out = String::from("modulus chain (RNS limbs remaining out of mult_depth + 2):\n");
    for (i, step) in trace.steps.iter().enumerate() {
        let total = total_limbs(step);
        let remaining = remaining_limbs(step).min(total);
        let bar: String = (0..total)
            .map(|j| if j < remaining { '#' } else { '.' })
            .collect();
        out.push_str(&format!(
            "[{}] {:<14} [{bar}] {remaining}/{total}\n",
            i + 1,
            step.op
        ));
    }
    out
}
