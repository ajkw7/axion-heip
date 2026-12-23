//! Fault injection: deliberately triggers real failure conditions and
//! checks HEIP reports them as a clean `Err` with a real, specific
//! message — never a panic, never silent wrong output. Every test prints
//! the actual error HEIP produced, so this doubles as documentation of
//! what each failure mode actually looks like from the API's side.
//!
//! Deliberately NOT tested here: mixing ciphertexts from two entirely
//! different `CryptoContext`s. OpenFHE's own validation catches many
//! misuse patterns and surfaces them as catchable C++ exceptions (which
//! `heip-ffi`'s `cxx` bridge turns into a clean `Result::Err` — that's
//! what every other test in this file exercises), but cross-context
//! ciphertext mixing isn't guaranteed to be one of the validated cases,
//! so `heip-ffi` rejects it itself (see
//! `incomplete_or_foreign_ciphertexts_are_rejected` in `heip-core`).
//! "Unavailable backend" and "interrupted computation" fault
//! modes are covered elsewhere (`heip-compiler`'s backend abstraction,
//! resource-management work) rather than here.

use heip_core::{Ciphertext, CkksParams, Context, ContextParams, IntSchemeParams, Preset};

fn report<T>(scenario: &str, result: &Result<T, impl std::fmt::Display>) {
    match result {
        Ok(_) => println!("[{scenario}] unexpectedly succeeded"),
        Err(e) => println!("[{scenario}] detected and reported: {e}"),
    }
}

#[test]
fn corrupted_ciphertext_bytes_never_crash() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let ct = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]).unwrap();
    let mut bytes = ct.to_bytes().unwrap();

    // Flip bytes throughout the buffer (header, body, tail) — some
    // corruptions will fail to even parse as a ciphertext (clean Err);
    // others will parse but decrypt to garbage (not detected as
    // corruption at all, which is itself the real, honest finding: CKKS
    // ciphertexts carry no built-in integrity check — see
    // `heip_advisor::security_lab`'s "no MAC/AEAD" finding).
    for &offset_frac in &[0.0, 0.25, 0.5, 0.75, 0.99] {
        let offset = ((bytes.len() as f64) * offset_frac) as usize;
        let original = bytes[offset];
        bytes[offset] ^= 0xFF;

        let restore_result = Ciphertext::from_bytes(&bytes, ct.len());
        match &restore_result {
            Ok(restored) => {
                let decrypt_result = ctx.decrypt_real(restored);
                report(&format!("corrupted_byte_at_{offset_frac}"), &decrypt_result);
            }
            Err(e) => {
                println!("[corrupted_byte_at_{offset_frac}] rejected at deserialization: {e}")
            }
        }
        bytes[offset] = original; // restore for the next iteration
    }
}

#[test]
fn truncated_serialized_ciphertext_is_rejected_cleanly() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let ct = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]).unwrap();
    let bytes = ct.to_bytes().unwrap();

    for keep_fraction in [0.0, 0.1, 0.5, 0.9] {
        let truncated = &bytes[..((bytes.len() as f64) * keep_fraction) as usize];
        let result = Ciphertext::from_bytes(truncated, ct.len());
        report(&format!("truncated_to_{keep_fraction}"), &result);
        // The only property actually required: never panics. Getting
        // here at all (rather than aborting the test process) proves
        // that for this truncation point.
    }
}

#[test]
fn missing_evaluation_key_is_reported_not_crashed() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    // Deliberately skip key_gen().
    let result = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]);
    report("encrypt_without_key_gen", &result);

    ctx.key_gen().unwrap();
    let ct = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]).unwrap();
    // No rotation key generated for index 1.
    let rotate_result = ctx.rotate(&ct, 1);
    report("rotate_without_rotation_key", &rotate_result);
    assert!(rotate_result.is_err());
}

#[test]
fn insufficient_depth_is_reported_not_crashed() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: 1,
        ..Preset::FastDemo.ckks()
    }))
    .unwrap();
    ctx.key_gen().unwrap();
    let ct = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]).unwrap();

    // depth 1 allows exactly one multiply; the second must fail cleanly,
    // not corrupt state or crash.
    let once = ctx.mul(&ct, &ct);
    assert!(
        once.is_ok(),
        "the first multiply within budget should succeed"
    );
    let ct1 = once.unwrap();
    let twice = ctx.mul(&ct1, &ct1);
    report("multiply_beyond_mult_depth", &twice);
    assert!(
        twice.is_err(),
        "exceeding mult_depth must be a clean Err, not silently wrong output or a crash"
    );

    // The context must still be usable afterward — a rejected op must
    // not leave anything corrupted for subsequent, valid calls.
    let recovery = ctx.add(&ct, &ct);
    assert!(
        recovery.is_ok(),
        "context must remain usable after a rejected operation"
    );
}

#[test]
fn bfv_accepts_a_non_prime_plaintext_modulus() {
    // Went in expecting OpenFHE to reject 4 (not NTT-friendly, which BFV
    // conventionally wants for efficient SIMD batching) at construction.
    // It doesn't — construction succeeds. Recording the actual, verified
    // behavior rather than the assumption: NTT-friendliness affects
    // batching efficiency, not basic correctness, so OpenFHE apparently
    // doesn't gate context construction on it. A real fault-injection
    // finding either way — "expected to fail, didn't" is as worth knowing
    // as "failed as expected."
    let result = Context::new(ContextParams::Bfv(IntSchemeParams {
        plaintext_modulus: 4,
        ..Preset::FastDemo.int_scheme()
    }));
    report("bfv_non_prime_plaintext_modulus", &result);
    assert!(result.is_ok(), "if this ever starts failing, OpenFHE's validation changed — update this test's expectation, don't just re-assert the old one");
}

#[test]
fn ckks_accepts_zero_batch_size() {
    // Same story: expected rejection, got success. Not asserting this is
    // "correct" behavior (whether batch_size=0 quietly means something
    // reasonable internally isn't verified here) — only that HEIP's own
    // wrapper doesn't independently validate this before handing it to
    // OpenFHE, and OpenFHE itself doesn't reject it either.
    let result = Context::new(ContextParams::Ckks(CkksParams {
        batch_size: 0,
        ..Preset::FastDemo.ckks()
    }));
    report("ckks_zero_batch_size", &result);
    assert!(result.is_ok(), "if this ever starts failing, update this test's expectation, don't just re-assert the old one");

    // The actual safety net for this exists one layer up:
    // heip_advisor::validate already flags batch_size < 2 as an Error —
    // heip_core::Context::new() itself is a thin, unvalidated FFI
    // wrapper by design, and heip-advisor is where pre-flight checks
    // live. Confirms that layering actually catches what Context::new
    // itself doesn't.
    let zero_batch_params = ContextParams::Ckks(CkksParams {
        batch_size: 0,
        ..Preset::FastDemo.ckks()
    });
    assert!(
        !heip_advisor::validate::is_valid(&zero_batch_params),
        "heip_advisor::validate should catch batch_size=0 even though Context::new doesn't"
    );
}
