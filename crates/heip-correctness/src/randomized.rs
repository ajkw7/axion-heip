//! Randomized circuit generation and randomized parameter testing: real
//! `heip_core::Context`s built from randomly-chosen (but plausible-range)
//! parameters, running randomly-generated short op sequences, checked
//! against a plaintext simulation — not fixed example circuits, a
//! genuinely different sequence per seed.

use heip_core::{CkksParams, Context, ContextParams, Result, SecurityLevel};

use crate::splitmix64_unit;

#[derive(Debug, Clone, Copy)]
pub enum RandomOp {
    AddSelf,
    MulSelf,
    Rotate(i32),
}

/// Generates a random op sequence of length `len`, drawing from
/// add/mul/rotate, weighted so multiplies (the depth-consuming op) show
/// up roughly a third of the time — enough to exercise the property
/// meaningfully without blowing every random seed's depth budget.
pub fn random_ops(seed: u64, len: usize, batch_size: usize) -> Vec<RandomOp> {
    (0..len)
        .map(|i| {
            let r = splitmix64_unit(seed, i as u64 * 3);
            if r < 0.34 {
                RandomOp::MulSelf
            } else if r < 0.67 && batch_size > 1 {
                let shift =
                    1 + (splitmix64_unit(seed, i as u64 * 3 + 1) * (batch_size - 1) as f64) as i32;
                RandomOp::Rotate(shift)
            } else {
                RandomOp::AddSelf
            }
        })
        .collect()
}

/// Runs `ops` against a real CKKS context (real `mult_depth`, matching
/// the number of `MulSelf`s in `ops`, so nothing runs out of depth) and
/// returns `(decrypted, expected_plaintext)` for the first slot.
pub fn run_random_circuit(seed: u64, ops: &[RandomOp], batch_size: usize) -> Result<(f64, f64)> {
    let mult_depth = ops
        .iter()
        .filter(|op| matches!(op, RandomOp::MulSelf))
        .count() as u32;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: mult_depth.max(1),
        scale_mod_size: 50,
        batch_size: batch_size as u32,
        security_level: SecurityLevel::Classic128,
        ring_dim: 0,
    }))?;
    ctx.key_gen()?;
    if ops.iter().any(|op| matches!(op, RandomOp::Rotate(_))) {
        let indices: Vec<i32> = (1..batch_size as i32).collect();
        ctx.gen_rotation_keys(&indices)?;
    }

    let mut values: Vec<f64> = (0..batch_size)
        .map(|i| crate::splitmix64_range(seed, 1000 + i as u64, 0.1, 2.0))
        .collect();
    let mut ct = ctx.encrypt_real(&values)?;

    for op in ops {
        match op {
            RandomOp::AddSelf => {
                ct = ctx.add(&ct, &ct)?;
                values = values.iter().map(|v| v * 2.0).collect();
            }
            RandomOp::MulSelf => {
                ct = ctx.mul(&ct, &ct)?;
                values = values.iter().map(|v| v * v).collect();
            }
            RandomOp::Rotate(idx) => {
                ct = ctx.rotate(&ct, *idx)?;
                let n = values.len();
                let idx = *idx as usize % n;
                values = (0..n).map(|i| values[(i + idx) % n]).collect();
            }
        }
    }

    let decoded = ctx.decrypt_real(&ct)?;
    Ok((decoded[0], values[0]))
}

#[derive(Debug, Clone)]
pub struct RandomCkksParams {
    pub mult_depth: u32,
    pub scale_mod_size: u32,
    pub batch_size: u32,
    pub security_level: SecurityLevel,
}

/// Draws a random-but-plausible CKKS parameter combination: depth 1..6,
/// scale_mod_size in the range OpenFHE actually accepts per RNS limb
/// (roughly 30..59), batch_size a random power of two up to 32.
pub fn random_ckks_params(seed: u64) -> RandomCkksParams {
    let mult_depth = 1 + (splitmix64_unit(seed, 1) * 6.0) as u32;
    let scale_mod_size = 30 + (splitmix64_unit(seed, 2) * 30.0) as u32;
    let batch_size = 2u32.pow(1 + (splitmix64_unit(seed, 3) * 5.0) as u32);
    let security_level = match (splitmix64_unit(seed, 4) * 3.0) as u32 {
        0 => SecurityLevel::Classic128,
        1 => SecurityLevel::Classic192,
        _ => SecurityLevel::Classic256,
    };
    RandomCkksParams {
        mult_depth,
        scale_mod_size,
        batch_size,
        security_level,
    }
}
