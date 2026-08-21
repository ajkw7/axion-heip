//! Differential testing: runs the identical BFV workload on OpenFHE and
//! SEAL and compares correctness, latency, ciphertext size, and
//! depth/noise-budget consumption — the metrics explicitly asked for
//! (correctness, precision, latency, memory, ciphertext size, depth
//! consumption). "Precision" isn't a separate axis here: BFV is exact
//! integer arithmetic on both backends, so correctness *is* the
//! precision check (unlike CKKS, where they'd differ). "Memory" is
//! reported as ciphertext size only — both backends run in the same OS
//! process here, so a real per-backend RSS split isn't attributable
//! without spawning them as separate processes, which this harness
//! doesn't do; that's a real limitation, stated rather than papered over
//! with a misleading number.
//!
//! Depth/noise consumption is compared on its own terms rather than
//! forced into one shared unit: OpenFHE tracks a discrete RNS *level*
//! (`heip_core::Ciphertext` doesn't expose it for BFV over the current
//! `heip-ffi` surface, so it's reported as "not exposed"), while SEAL
//! reports a continuous *noise budget* in bits via
//! `SealBfvBackend::invariant_noise_budget`. Both answer "how much more
//! multiplication can this ciphertext take", just not in comparable units
//! — reported side by side, not converted into a false shared scale.

use std::time::Instant;

use crate::{IntegerBackend, OpenfheBfvBackend, SealBfvBackend};

#[derive(Debug, Clone)]
pub struct DifferentialResult {
    pub scenario: String,
    pub expected: Vec<i64>,
    pub openfhe_value: Result<Vec<i64>, String>,
    pub seal_value: Result<Vec<i64>, String>,
    pub openfhe_latency_ns: u64,
    pub seal_latency_ns: u64,
    pub openfhe_ciphertext_bytes: usize,
    pub seal_ciphertext_bytes: usize,
    pub seal_noise_budget_bits: Option<i32>,
}

impl DifferentialResult {
    pub fn openfhe_correct(&self) -> bool {
        self.openfhe_value.as_ref().map(|v| v == &self.expected).unwrap_or(false)
    }
    pub fn seal_correct(&self) -> bool {
        self.seal_value.as_ref().map(|v| v == &self.expected).unwrap_or(false)
    }
    pub fn backends_agree(&self) -> bool {
        matches!((&self.openfhe_value, &self.seal_value), (Ok(a), Ok(b)) if a == b)
    }
}

/// Builds a fresh pair of comparably-sized backends (both targeting a
/// plaintext space wide enough to hold products of the test values
/// without wraparound) and runs encrypt/decrypt, add, and a 3-deep
/// multiply chain (the point where OpenFHE would need `mult_depth >= 3`
/// and SEAL's noise budget visibly drops toward zero) on both.
pub fn run_differential_suite() -> Result<Vec<DifferentialResult>, String> {
    let plaintext_modulus_bits = 40; // wide enough for a 20*20*20*20-ish chain without wraparound
    let mult_depth = 4;
    // 8192 (SEAL's degree default for this plaintext_modulus_bits/depth
    // combination) genuinely runs out of noise budget partway through the
    // 3-deep multiply chain below — real, measured, and exactly the
    // "depth consumption" divergence differential testing exists to catch
    // (see mul_chain_depth_3's `seal_noise_budget_bits` in the results).
    // 16384 gives SEAL comparable headroom to OpenFHE's mult_depth=4 so
    // the default run demonstrates both backends agreeing, not one
    // failing — the under-provisioned case is a real, reproducible
    // finding, just not this function's default.
    let poly_modulus_degree = 16384;

    // 65537 (a Fermat prime, NTT-friendly) — the same "safe default"
    // value used elsewhere in HEIP (see heip-advisor::recommend). Using a
    // non-prime value here isn't just imprecise: it's been observed to
    // abort the whole process rather than return a clean Err (see
    // heip-advisor::validate's plaintext_modulus primality check, added
    // after finding this the hard way).
    let mut openfhe = OpenfheBfvBackend::new(65537, mult_depth)?;
    openfhe.key_gen()?;
    let mut seal = SealBfvBackend::new(plaintext_modulus_bits, poly_modulus_degree)?;
    seal.key_gen()?;

    let mut results = Vec::new();

    let x = vec![3i64, 5, 7, 9];
    let y = vec![2i64, 4, 6, 8];

    results.push(run_scenario("encrypt_decrypt_identity", &x, &openfhe, &seal));

    let expected_add: Vec<i64> = x.iter().zip(&y).map(|(a, b)| a + b).collect();
    results.push(run_binary_scenario("add", &x, &y, &expected_add, &openfhe, &seal, |ctx, a, b| ctx.add(a, b), |ctx, a, b| ctx.add(a, b)));

    let expected_mul: Vec<i64> = x.iter().zip(&y).map(|(a, b)| a * b).collect();
    results.push(run_binary_scenario("mul", &x, &y, &expected_mul, &openfhe, &seal, |ctx, a, b| ctx.mul(a, b), |ctx, a, b| ctx.mul(a, b)));

    // 3-deep multiply chain: x * y * y * y, to actually exhaust some real
    // depth/noise budget rather than just doing one multiply.
    let expected_chain: Vec<i64> = x.iter().zip(&y).map(|(a, b)| a * b * b * b).collect();
    results.push(run_chain_scenario(&x, &y, &expected_chain, &openfhe, &seal));

    Ok(results)
}

fn run_scenario(name: &str, x: &[i64], openfhe: &OpenfheBfvBackend, seal: &SealBfvBackend) -> DifferentialResult {
    let t = Instant::now();
    let openfhe_result = openfhe.encrypt(x).and_then(|ct| openfhe.decrypt(&ct, x.len()));
    let openfhe_latency_ns = t.elapsed().as_nanos() as u64;
    let openfhe_ciphertext_bytes = openfhe.encrypt(x).map(|ct| openfhe.ciphertext_size_bytes(&ct)).unwrap_or(0);

    let t = Instant::now();
    let seal_result = seal.encrypt(x).and_then(|ct| seal.decrypt(&ct, x.len()));
    let seal_latency_ns = t.elapsed().as_nanos() as u64;
    let seal_ciphertext_bytes = seal.encrypt(x).map(|ct| seal.ciphertext_size_bytes(&ct)).unwrap_or(0);

    DifferentialResult {
        scenario: name.to_string(),
        expected: x.to_vec(),
        openfhe_value: openfhe_result,
        seal_value: seal_result,
        openfhe_latency_ns,
        seal_latency_ns,
        openfhe_ciphertext_bytes,
        seal_ciphertext_bytes,
        seal_noise_budget_bits: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn run_binary_scenario(
    name: &str,
    x: &[i64],
    y: &[i64],
    expected: &[i64],
    openfhe: &OpenfheBfvBackend,
    seal: &SealBfvBackend,
    openfhe_op: impl Fn(&OpenfheBfvBackend, &heip_core::Ciphertext, &heip_core::Ciphertext) -> Result<heip_core::Ciphertext, String>,
    seal_op: impl Fn(&SealBfvBackend, &cxx::UniquePtr<heip_seal_ffi::ffi::SealCiphertext>, &cxx::UniquePtr<heip_seal_ffi::ffi::SealCiphertext>) -> Result<cxx::UniquePtr<heip_seal_ffi::ffi::SealCiphertext>, String>,
) -> DifferentialResult {
    let openfhe_run = || -> Result<(Vec<i64>, usize), String> {
        let a = openfhe.encrypt(x)?;
        let b = openfhe.encrypt(y)?;
        let r = openfhe_op(openfhe, &a, &b)?;
        let size = openfhe.ciphertext_size_bytes(&r);
        Ok((openfhe.decrypt(&r, x.len())?, size))
    };
    let t = Instant::now();
    let openfhe_outcome = openfhe_run();
    let openfhe_latency_ns = t.elapsed().as_nanos() as u64;

    let seal_run = || -> Result<(Vec<i64>, usize), String> {
        let a = seal.encrypt(x)?;
        let b = seal.encrypt(y)?;
        let r = seal_op(seal, &a, &b)?;
        let size = seal.ciphertext_size_bytes(&r);
        Ok((seal.decrypt(&r, x.len())?, size))
    };
    let t = Instant::now();
    let seal_outcome = seal_run();
    let seal_latency_ns = t.elapsed().as_nanos() as u64;

    let (openfhe_value, openfhe_ciphertext_bytes) = match openfhe_outcome {
        Ok((v, s)) => (Ok(v), s),
        Err(e) => (Err(e), 0),
    };
    let (seal_value, seal_ciphertext_bytes) = match seal_outcome {
        Ok((v, s)) => (Ok(v), s),
        Err(e) => (Err(e), 0),
    };

    DifferentialResult {
        scenario: name.to_string(),
        expected: expected.to_vec(),
        openfhe_value,
        seal_value,
        openfhe_latency_ns,
        seal_latency_ns,
        openfhe_ciphertext_bytes,
        seal_ciphertext_bytes,
        seal_noise_budget_bits: None,
    }
}

fn run_chain_scenario(x: &[i64], y: &[i64], expected: &[i64], openfhe: &OpenfheBfvBackend, seal: &SealBfvBackend) -> DifferentialResult {
    let openfhe_run = || -> Result<(Vec<i64>, usize), String> {
        let a = openfhe.encrypt(x)?;
        let b = openfhe.encrypt(y)?;
        let r1 = openfhe.mul(&a, &b)?;
        let r2 = openfhe.mul(&r1, &b)?;
        let r3 = openfhe.mul(&r2, &b)?;
        let size = openfhe.ciphertext_size_bytes(&r3);
        Ok((openfhe.decrypt(&r3, x.len())?, size))
    };
    let t = Instant::now();
    let openfhe_outcome = openfhe_run();
    let openfhe_latency_ns = t.elapsed().as_nanos() as u64;

    let mut seal_noise_budget_bits = None;
    let mut seal_run = || -> Result<(Vec<i64>, usize), String> {
        let a = seal.encrypt(x)?;
        let b = seal.encrypt(y)?;
        let r1 = seal.mul(&a, &b)?;
        let r2 = seal.mul(&r1, &b)?;
        let r3 = seal.mul(&r2, &b)?;
        seal_noise_budget_bits = seal.invariant_noise_budget(&r3).ok();
        let size = seal.ciphertext_size_bytes(&r3);
        Ok((seal.decrypt(&r3, x.len())?, size))
    };
    let t = Instant::now();
    let seal_outcome = seal_run();
    let seal_latency_ns = t.elapsed().as_nanos() as u64;

    let (openfhe_value, openfhe_ciphertext_bytes) = match openfhe_outcome {
        Ok((v, s)) => (Ok(v), s),
        Err(e) => (Err(e), 0),
    };
    let (seal_value, seal_ciphertext_bytes) = match seal_outcome {
        Ok((v, s)) => (Ok(v), s),
        Err(e) => (Err(e), 0),
    };

    DifferentialResult {
        scenario: "mul_chain_depth_3".to_string(),
        expected: expected.to_vec(),
        openfhe_value,
        seal_value,
        openfhe_latency_ns,
        seal_latency_ns,
        openfhe_ciphertext_bytes,
        seal_ciphertext_bytes,
        seal_noise_budget_bits,
    }
}

pub fn render_text(results: &[DifferentialResult]) -> String {
    let mut out = String::from("differential backend test: openfhe-bfv vs seal-bfv\n");
    for r in results {
        out.push_str(&format!(
            "\n[{}]\n  expected:        {:?}\n  openfhe: {:<7} value={:?} latency={:.1}us size={}B\n  seal:    {:<7} value={:?} latency={:.1}us size={}B\n",
            r.scenario,
            r.expected,
            if r.openfhe_correct() { "OK" } else { "MISMATCH" },
            r.openfhe_value,
            r.openfhe_latency_ns as f64 / 1000.0,
            r.openfhe_ciphertext_bytes,
            if r.seal_correct() { "OK" } else { "MISMATCH" },
            r.seal_value,
            r.seal_latency_ns as f64 / 1000.0,
            r.seal_ciphertext_bytes,
        ));
        if let Some(budget) = r.seal_noise_budget_bits {
            out.push_str(&format!("  seal noise budget remaining: {budget} bits (OpenFHE level not exposed over heip-ffi for BFV — not directly comparable, see module docs)\n"));
        }
        out.push_str(&format!("  backends agree with each other: {}\n", r.backends_agree()));
    }
    out
}
