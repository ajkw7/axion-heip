//! Property tests over real `heip_core::Context` operations. Each
//! property is checked across several random seeds per scheme, not just
//! one fixed example — a real (if bounded, for speed) randomized test,
//! not a hand-picked golden case.

use heip_core::{verify, CkksParams, Context, ContextParams, IntSchemeParams, Preset, Result};

use heip_correctness::{randomized, splitmix64_range};

const SEEDS: u64 = 8;

fn ckks_ctx(mult_depth: u32) -> Result<Context> {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth,
        batch_size: 4,
        ..Preset::Balanced.ckks()
    }))?;
    ctx.key_gen()?;
    Ok(ctx)
}

fn bfv_ctx() -> Result<Context> {
    let mut ctx = Context::new(ContextParams::Bfv(IntSchemeParams {
        mult_depth: 2,
        ..Preset::Balanced.int_scheme()
    }))?;
    ctx.key_gen()?;
    Ok(ctx)
}

fn bgv_ctx() -> Result<Context> {
    let mut ctx = Context::new(ContextParams::Bgv(IntSchemeParams {
        mult_depth: 2,
        ..Preset::Balanced.int_scheme()
    }))?;
    ctx.key_gen()?;
    Ok(ctx)
}

// Dec(Enc(x)) = x

#[test]
fn ckks_decrypt_of_encrypt_is_identity_within_tolerance() -> Result<()> {
    let ctx = ckks_ctx(1)?;
    for seed in 0..SEEDS {
        let x: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i, -100.0, 100.0))
            .collect();
        let ct = ctx.encrypt_real(&x)?;
        let dec = ctx.decrypt_real(&ct)?;
        assert!(
            verify::approx_eq(&x, &dec, 1e-6),
            "seed {seed}: {x:?} vs {dec:?}"
        );
    }
    Ok(())
}

#[test]
fn bfv_decrypt_of_encrypt_is_exact() -> Result<()> {
    let ctx = bfv_ctx()?;
    for seed in 0..SEEDS {
        let x: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i, -1000.0, 1000.0)) as i64)
            .collect();
        let ct = ctx.encrypt_int(&x)?;
        let dec = ctx.decrypt_int(&ct)?;
        assert!(verify::exact_eq(&x, &dec), "seed {seed}: {x:?} vs {dec:?}");
    }
    Ok(())
}

#[test]
fn bgv_decrypt_of_encrypt_is_exact() -> Result<()> {
    let ctx = bgv_ctx()?;
    for seed in 0..SEEDS {
        let x: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i, -1000.0, 1000.0)) as i64)
            .collect();
        let ct = ctx.encrypt_int(&x)?;
        let dec = ctx.decrypt_int(&ct)?;
        assert!(verify::exact_eq(&x, &dec), "seed {seed}: {x:?} vs {dec:?}");
    }
    Ok(())
}

// Dec(Enc(x) + Enc(y)) = x + y

#[test]
fn ckks_add_is_homomorphic_within_tolerance() -> Result<()> {
    let ctx = ckks_ctx(1)?;
    for seed in 0..SEEDS {
        let x: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i, -50.0, 50.0))
            .collect();
        let y: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i + 100, -50.0, 50.0))
            .collect();
        let expected: Vec<f64> = x.iter().zip(&y).map(|(a, b)| a + b).collect();
        let sum_ct = ctx.add(&ctx.encrypt_real(&x)?, &ctx.encrypt_real(&y)?)?;
        let dec = ctx.decrypt_real(&sum_ct)?;
        assert!(
            verify::approx_eq(&expected, &dec, 1e-6),
            "seed {seed}: {expected:?} vs {dec:?}"
        );
    }
    Ok(())
}

#[test]
fn bfv_add_is_homomorphic_exact() -> Result<()> {
    let ctx = bfv_ctx()?;
    for seed in 0..SEEDS {
        let x: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i, -500.0, 500.0)) as i64)
            .collect();
        let y: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i + 100, -500.0, 500.0)) as i64)
            .collect();
        let expected: Vec<i64> = x.iter().zip(&y).map(|(a, b)| a + b).collect();
        let sum_ct = ctx.add(&ctx.encrypt_int(&x)?, &ctx.encrypt_int(&y)?)?;
        let dec = ctx.decrypt_int(&sum_ct)?;
        assert!(
            verify::exact_eq(&expected, &dec),
            "seed {seed}: {expected:?} vs {dec:?}"
        );
    }
    Ok(())
}

// Dec(Enc(x) * Enc(y)) ~= x * y

#[test]
fn ckks_mul_is_homomorphic_within_tolerance() -> Result<()> {
    let ctx = ckks_ctx(1)?;
    for seed in 0..SEEDS {
        let x: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i, -10.0, 10.0))
            .collect();
        let y: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i + 100, -10.0, 10.0))
            .collect();
        let expected: Vec<f64> = x.iter().zip(&y).map(|(a, b)| a * b).collect();
        let prod_ct = ctx.mul(&ctx.encrypt_real(&x)?, &ctx.encrypt_real(&y)?)?;
        let dec = ctx.decrypt_real(&prod_ct)?;
        assert!(
            verify::approx_eq(&expected, &dec, 1e-4),
            "seed {seed}: {expected:?} vs {dec:?}"
        );
    }
    Ok(())
}

#[test]
fn bgv_mul_is_homomorphic_exact() -> Result<()> {
    let ctx = bgv_ctx()?;
    for seed in 0..SEEDS {
        let x: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i, -20.0, 20.0)) as i64)
            .collect();
        let y: Vec<i64> = (0..4)
            .map(|i| (splitmix64_range(seed, i + 100, -20.0, 20.0)) as i64)
            .collect();
        let expected: Vec<i64> = x.iter().zip(&y).map(|(a, b)| a * b).collect();
        let prod_ct = ctx.mul(&ctx.encrypt_int(&x)?, &ctx.encrypt_int(&y)?)?;
        let dec = ctx.decrypt_int(&prod_ct)?;
        assert!(
            verify::exact_eq(&expected, &dec),
            "seed {seed}: {expected:?} vs {dec:?}"
        );
    }
    Ok(())
}

// Serialization round-trip: Dec(Deserialize(Serialize(Enc(x)))) = Dec(Enc(x))

#[test]
fn ciphertext_serialization_roundtrip_preserves_decryption() -> Result<()> {
    let ctx = ckks_ctx(1)?;
    for seed in 0..SEEDS {
        let x: Vec<f64> = (0..4)
            .map(|i| splitmix64_range(seed, i, -100.0, 100.0))
            .collect();
        let ct = ctx.encrypt_real(&x)?;
        let before = ctx.decrypt_real(&ct)?;

        let bytes = ct.to_bytes()?;
        let restored = heip_core::Ciphertext::from_bytes(&bytes, ct.len())?;
        let after = ctx.decrypt_real(&restored)?;

        assert!(
            verify::approx_eq(&before, &after, 1e-9),
            "seed {seed}: round-trip changed the decrypted value: {before:?} vs {after:?}"
        );
    }
    Ok(())
}

// Randomized circuit generation

#[test]
fn randomized_circuits_match_plaintext_simulation() {
    for seed in 0..6u64 {
        let ops = randomized::random_ops(seed, 3, 4);
        match randomized::run_random_circuit(seed, &ops, 4) {
            Ok((decoded, expected)) => {
                let rel_err = if expected.abs() > 1e-6 {
                    (decoded - expected).abs() / expected.abs()
                } else {
                    (decoded - expected).abs()
                };
                assert!(rel_err < 1e-2, "seed {seed} ops {ops:?}: decoded={decoded} expected={expected} rel_err={rel_err}");
            }
            Err(e) => panic!("seed {seed} ops {ops:?} failed to execute: {e}"),
        }
    }
}

// Randomized parameter testing

#[test]
fn randomized_plausible_ckks_params_always_construct_or_fail_cleanly() {
    for seed in 0..10u64 {
        let p = randomized::random_ckks_params(seed);
        let result = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: p.mult_depth,
            scale_mod_size: p.scale_mod_size,
            batch_size: p.batch_size,
            security_level: p.security_level,
            ring_dim: 0,
        }));
        // The property under test: never panics/segfaults (already
        // guaranteed by getting here at all) and, when it does succeed,
        // the security level it reports back matches what was asked for.
        if let Ok(ctx) = result {
            let est = ctx.estimate();
            assert_eq!(
                est.security_bits,
                p.security_level.bits(),
                "seed {seed}: {p:?} reported the wrong security level"
            );
            assert_eq!(
                est.mult_depth, p.mult_depth,
                "seed {seed}: {p:?} reported the wrong mult_depth"
            );
        }
    }
}
