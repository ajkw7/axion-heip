//! Serialization/deserialization of ciphertexts and contexts, and the
//! client/server split it exists to support: a "server" reconstructed
//! from a public-only bundle must be able to compute homomorphically but
//! never decrypt.

use heip_core::{verify, CkksParams, Context, ContextParams};

#[test]
fn ciphertext_roundtrips_through_bytes() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();

    let a = vec![1.25, -2.5, 3.75, 4.0];
    let ct = ctx.encrypt_real(&a).unwrap();

    let bytes = ct.to_bytes().unwrap();
    assert!(!bytes.is_empty());

    let ct2 = heip_core::Ciphertext::from_bytes(&bytes, a.len()).unwrap();
    let decoded = ctx.decrypt_real(&ct2).unwrap();
    assert!(verify::approx_eq(&a, &decoded, 1e-6));
}

#[test]
fn dot_product_matches_plaintext() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: 2,
        scale_mod_size: 50,
        batch_size: 8,
        ..Default::default()
    }))
    .unwrap();
    ctx.key_gen().unwrap();

    let a = vec![1.0, 2.0, 3.0, 4.0];
    let b = vec![5.0, 6.0, 7.0, 8.0];
    let expected: f64 = a.iter().zip(&b).map(|(x, y)| x * y).sum();

    let ct_a = ctx.encrypt_real(&a).unwrap();
    let ct_b = ctx.encrypt_real(&b).unwrap();
    let dot = ctx.dot_product(&ct_a, &ct_b).unwrap();
    let decoded = ctx.decrypt_real(&dot).unwrap();

    assert_eq!(decoded.len(), 1);
    assert!((decoded[0] - expected).abs() < 1e-6);
}

#[test]
fn full_bundle_roundtrips_and_can_decrypt() {
    // EvalMultKeyGen/EvalRotateKeyGen register keys in OpenFHE's
    // process-global registry, keyed by the public key's tag. A context
    // restored from another live context's own bundle shares that same
    // tag, so — within a single process — the original must be dropped
    // first; two live owners of one tag is a same-process testing
    // artifact, not something a real client/server split (separate
    // processes, separate registries) ever hits.
    let (bundle, ct_bytes, a) = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
        ctx.key_gen().unwrap();
        ctx.gen_rotation_keys(&[1]).unwrap();

        let a = vec![10.0, 20.0, 30.0, 40.0];
        let ct = ctx.encrypt_real(&a).unwrap();
        let ct_bytes = ct.to_bytes().unwrap();

        let bundle = ctx.save_full().unwrap();
        assert!(!bundle.secret_key.is_empty());
        assert!(!bundle.eval_rotation_keys.is_empty());
        (bundle, ct_bytes, a)
    };

    let restored = Context::load(&bundle).unwrap();
    let ct2 = heip_core::Ciphertext::from_bytes(&ct_bytes, a.len()).unwrap();

    // A context restored from a full bundle can decrypt...
    let decoded = restored.decrypt_real(&ct2).unwrap();
    assert!(verify::approx_eq(&a, &decoded, 1e-6));

    // ...and can rotate, since the bundle carried rotation keys too.
    assert!(restored.rotate(&ct2, 1).is_ok());
}

#[test]
fn public_bundle_can_compute_but_never_decrypt() {
    // Same single-owner-per-keyTag constraint as full_bundle_roundtrips
    // above: only one live HeContext for a given key tag at a time within
    // this process. A real client and server are separate processes with
    // separate registries and never hit this; here we simulate it by
    // scoping each role and reconstructing the client from its own saved
    // bundle to do the final decrypt, rather than keeping the original
    // client object alive across the server's lifetime.
    let a = vec![2.0, 4.0, 6.0, 8.0];
    let b = vec![1.0, 1.0, 1.0, 1.0];

    let (full_bundle, public_bundle, ct_a_bytes, ct_b_bytes) = {
        let mut client = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
        client.key_gen().unwrap();
        let ct_a = client.encrypt_real(&a).unwrap();
        let ct_b = client.encrypt_real(&b).unwrap();
        let full_bundle = client.save_full().unwrap();
        let public_bundle = client.save_public().unwrap();
        assert!(
            public_bundle.secret_key.is_empty(),
            "save_public must never include the secret key"
        );
        (full_bundle, public_bundle, ct_a.to_bytes().unwrap(), ct_b.to_bytes().unwrap())
    };

    let result_bytes = {
        let server = Context::load(&public_bundle).unwrap();
        let server_ct_a = heip_core::Ciphertext::from_bytes(&ct_a_bytes, a.len()).unwrap();
        let server_ct_b = heip_core::Ciphertext::from_bytes(&ct_b_bytes, b.len()).unwrap();

        // The server can still compute homomorphically...
        let server_sum = server.add(&server_ct_a, &server_ct_b).unwrap();

        // ...but must never be able to decrypt: it has no secret key.
        assert!(server.decrypt_real(&server_sum).is_err());

        server_sum.to_bytes().unwrap()
    };

    // The client (reconstructed from its own full bundle, holding the
    // secret key) decrypts the server's result correctly once it comes back.
    let client = Context::load(&full_bundle).unwrap();
    let client_side_ct = heip_core::Ciphertext::from_bytes(&result_bytes, a.len()).unwrap();
    let decoded = client.decrypt_real(&client_side_ct).unwrap();
    let expected: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    assert!(verify::approx_eq(&expected, &decoded, 1e-6));
}
