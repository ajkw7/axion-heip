//! Multi-client HE lab: several independent clients, each with their own
//! local dataset, contributing to a server-side aggregation none of them
//! (nor the server) can decrypt individually.
//!
//! **This is single-key HE with a shared public key, not multi-key HE.**
//! `heip-ffi` doesn't expose OpenFHE's multi-key/threshold-decryption
//! machinery (checked — it isn't wired up), so true per-client
//! confidentiality against whoever holds the secret key isn't
//! implemented here. What *is* real: one coordinator runs `key_gen` once
//! and is the only party that ever holds the secret key.
//!
//! **Trust assumption, stated plainly**: because every party shares the
//! *same* key pair, the coordinator (or anyone who obtains the secret
//! key) could decrypt *any individual client's* ciphertext, not just the
//! aggregate — this scheme only hides data from the server and from
//! other clients, not from whoever holds the one shared secret key. A
//! deployment that needs to withhold individual contributions even from
//! the key-holder needs multi-key HE or threshold decryption, neither of
//! which this module provides.
//!
//! **Why this is three sequential scoped phases, not three long-lived
//! role objects**: `heip-ffi`'s `HeContext` registers eval-mult/rotation
//! keys in OpenFHE's process-global registry, keyed by the public key's
//! tag. `crates/heip-core/tests/serialization.rs`'s own
//! `public_bundle_can_compute_but_never_decrypt` test documents the real
//! constraint this implies: "only one live `HeContext` for a given key
//! tag *at a time* within this process" — not "at most a few," *one*.
//! Confirmed the hard way, not just by reading the comment: keeping the
//! coordinator's context alive at the same time as a context loaded from
//! its own public bundle (needed so clients/server could keep computing
//! while the coordinator waited to decrypt) hung every process that tried
//! it, indefinitely (`ps`: `Sl+`, ~0% CPU, 20+ minutes, required manual
//! `kill -9`). The fix is the same one `serialization.rs` already uses:
//! scope each phase so the previous context is fully dropped before the
//! next one loads the same key tag, never overlapping.

use heip_core::{Ciphertext, Context, ContextParams, Result};

/// Phase 1: the coordinator generates keys once and saves both bundles,
/// then its `Context` is dropped at the end of this function — nothing
/// from phase 2 onward keeps it alive.
pub fn setup(
    params: ContextParams,
) -> Result<(heip_core::ContextBundle, heip_core::ContextBundle)> {
    let mut ctx = Context::new(params)?;
    ctx.key_gen()?;
    Ok((ctx.save_full()?, ctx.save_public()?))
}

/// Phase 2: loads exactly one `Context` from the public bundle (safe —
/// phase 1's context is already gone) and runs every client's encryption
/// plus the server's aggregation through that single shared context,
/// returning the aggregate's serialized bytes. The context is dropped
/// when this function returns.
pub fn run_clients_and_server(
    public_bundle: &heip_core::ContextBundle,
    contributions: &[(&str, Vec<f64>)],
) -> Result<(Vec<u8>, Vec<u8>, usize)> {
    let ctx = Context::load(public_bundle)?;

    let mut encrypted: Vec<(String, Ciphertext)> = Vec::new();
    for (id, values) in contributions {
        println!("[client {id}] encrypting local contribution (never sees the secret key)");
        encrypted.push((id.to_string(), ctx.encrypt_real(values)?));
    }

    println!(
        "[server] aggregating {} contributions homomorphically (never decrypts)",
        encrypted.len()
    );
    let mut sum: Option<Ciphertext> = None;
    for (_, ct) in &encrypted {
        sum = Some(match sum {
            Some(acc) => ctx.add(&acc, ct)?,
            None => ctx
                .encrypt_real(&[0.0; 1])
                .and_then(|zero| ctx.add(&zero, ct))?,
        });
    }
    let sum_ct =
        sum.ok_or_else(|| heip_core::HeipError::InvalidParameter("no contributions".to_string()))?;
    let mean_ct = ctx.mul_scalar_real(&sum_ct, 1.0 / contributions.len() as f64)?;

    // Structural proof, not just an assertion of intent: this context
    // was loaded from a public bundle and genuinely cannot decrypt.
    let cannot_decrypt = ctx.decrypt_real(&sum_ct).is_err();
    if !cannot_decrypt {
        return Err(heip_core::HeipError::InvalidParameter(
            "expected the server/client-shared context to be unable to decrypt".to_string(),
        ));
    }

    // sum_ct.len() (not contributions.first()'s length): Context::add sets
    // the result length to the max of its two operands' lengths, so this
    // must track the actual accumulated ciphertext, not just the first
    // contribution — otherwise unequal-length contributions silently
    // truncate the aggregate on decrypt.
    let length = sum_ct.len();
    Ok((sum_ct.to_bytes()?, mean_ct.to_bytes()?, length))
}

/// Phase 3: loads a fresh `Context` from the full bundle (phase 2's
/// context is already gone) and decrypts. Only the coordinator ever
/// calls this — it's the only phase that ever sees a bundle with a
/// non-empty secret key.
pub fn coordinator_decrypt(
    full_bundle: &heip_core::ContextBundle,
    sum_bytes: &[u8],
    mean_bytes: &[u8],
    length: usize,
) -> Result<(Vec<f64>, Vec<f64>)> {
    let ctx = Context::load(full_bundle)?;
    let sum_ct = Ciphertext::from_bytes(sum_bytes, length)?;
    let mean_ct = Ciphertext::from_bytes(mean_bytes, length)?;
    Ok((ctx.decrypt_real(&sum_ct)?, ctx.decrypt_real(&mean_ct)?))
}

pub fn trust_model_notes() -> Vec<&'static str> {
    vec![
        "single-key HE with a shared public key, not multi-key HE — every client and the server load the same public bundle",
        "the coordinator (secret-key holder) can decrypt the aggregate, which is the intended output",
        "the coordinator could ALSO decrypt any individual client's raw ciphertext if it obtained one directly, since every party shares the same key pair — this scheme hides data from the server and other clients, not from the key-holder",
        "true per-client confidentiality against the key-holder needs multi-key HE or threshold decryption, neither implemented over the current heip-ffi surface",
        "clients and the server structurally cannot decrypt (verified in run_clients_and_server, not just asserted) — they only ever load a bundle produced by save_public",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use heip_core::{CkksParams, Preset};

    #[test]
    fn three_clients_aggregate_and_only_the_coordinator_decrypts() {
        let (full_bundle, public_bundle) = setup(ContextParams::Ckks(CkksParams {
            mult_depth: 1,
            batch_size: 2,
            ..Preset::Balanced.ckks()
        }))
        .unwrap();

        let contributions = vec![("A", vec![10.0]), ("B", vec![20.0]), ("C", vec![30.0])];
        let (sum_bytes, mean_bytes, length) =
            run_clients_and_server(&public_bundle, &contributions).unwrap();

        let (sum, mean) =
            coordinator_decrypt(&full_bundle, &sum_bytes, &mean_bytes, length).unwrap();
        assert!(
            (sum[0] - 60.0).abs() < 1e-6,
            "expected sum 60.0, got {}",
            sum[0]
        );
        assert!(
            (mean[0] - 20.0).abs() < 1e-6,
            "expected mean 20.0, got {}",
            mean[0]
        );
    }
}
