//! Serialization/deserialization of ciphertexts and contexts, and the
//! client/server split it exists to support: a "server" reconstructed
//! from a public-only bundle must be able to compute homomorphically but
//! never decrypt.

use heip_core::{
    verify, Ciphertext, CkksParams, Context, ContextBundle, ContextParams, DataKey, HeipError,
    IntSchemeParams, SchemeKind,
};

/// The archive format's encoding of a null pointer: a byte-order flag, then
/// pointer id 0.
const NULL_POINTER: &[u8] = &[0; 5];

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
        (
            full_bundle,
            public_bundle,
            ct_a.to_bytes().unwrap(),
            ct_b.to_bytes().unwrap(),
        )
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

#[test]
fn ring_dim_override_reports_no_security_level() {
    let checked = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    assert_eq!(checked.estimate().security_bits, 128);

    let bundle = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            ring_dim: 16384,
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(ctx.estimate().security_bits, 0);
        ctx.key_gen().unwrap();
        ctx.save_public().unwrap()
    };
    assert_eq!(Context::load(&bundle).unwrap().estimate().security_bits, 0);
}

#[test]
fn incomplete_or_foreign_ciphertexts_are_rejected() {
    assert!(heip_core::Ciphertext::from_bytes(&[0; 4], 4).is_err());
    assert!(heip_core::Ciphertext::from_bytes(NULL_POINTER, 4).is_err());

    let foreign = {
        let mut other = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 3,
            ..Default::default()
        }))
        .unwrap();
        other.key_gen().unwrap();
        other.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap()
    };
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    ctx.gen_rotation_keys(&[1]).unwrap();
    let own = ctx.encrypt_real(&[1.0, 2.0]).unwrap();
    let foreign = heip_core::Ciphertext::from_bytes(&foreign, 2).unwrap();

    let message = ctx.decrypt_real(&foreign).unwrap_err().to_string();
    assert!(message.contains("different context"), "{message}");
    assert!(ctx.add(&own, &foreign).is_err());
    assert!(ctx.mul(&foreign, &own).is_err());
    assert!(ctx.mul_scalar_real(&foreign, 2.0).is_err());
    assert!(ctx.rotate(&foreign, 1).is_err());
    assert!(ctx.dot_product(&own, &foreign).is_err());
}

#[test]
fn truncated_ciphertexts_are_rejected() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();
    for part in 0..16 {
        let cut = &bytes[..bytes.len() * part / 16];
        assert!(
            heip_core::Ciphertext::from_bytes(cut, 2).is_err(),
            "accepted {} of {} bytes",
            cut.len(),
            bytes.len()
        );
    }
}

#[test]
fn ciphertexts_with_out_of_range_coefficients_are_rejected() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();
    for part in 1..8 {
        // Long enough to cover a whole 64-bit coefficient at any alignment.
        let at = bytes.len() * part / 8;
        let mut bad = bytes.clone();
        bad[at..at + 16].fill(0xff);
        assert!(
            heip_core::Ciphertext::from_bytes(&bad, 2).is_err(),
            "accepted overwritten bytes at {at}"
        );
    }
}

#[test]
fn bundles_with_missing_or_mixed_parts_are_rejected() {
    let bundle = |params: CkksParams| {
        let mut ctx = Context::new(ContextParams::Ckks(params)).unwrap();
        ctx.key_gen().unwrap();
        ctx.save_full().unwrap()
    };
    let good = bundle(CkksParams::default());
    let same_params = bundle(CkksParams::default());
    let other_params = bundle(CkksParams {
        mult_depth: 3,
        ..Default::default()
    });
    let rejected = |what: &str, change: &dyn Fn(&mut ContextBundle)| {
        let mut bad = good.clone();
        change(&mut bad);
        assert!(
            Context::load(&bad).is_err(),
            "accepted a bundle with {what}"
        );
    };

    rejected("no context", &|b| b.context = Vec::new());
    rejected("a null context", &|b| b.context = NULL_POINTER.to_vec());
    rejected("a null public key", &|b| {
        b.public_key = NULL_POINTER.to_vec()
    });
    rejected("a null secret key", &|b| {
        *b.secret_key = NULL_POINTER.to_vec()
    });
    rejected("an empty eval-mult key map", &|b| {
        b.eval_mult_key = vec![0; 9]
    });
    rejected("an empty rotation key map", &|b| {
        b.eval_rotation_keys = vec![0; 9]
    });
    rejected("another scheme", &|b| b.scheme = SchemeKind::Bfv);
    rejected("evaluation keys but no public key", &|b| {
        b.public_key = Vec::new()
    });
    rejected("a public key for other parameters", &|b| {
        b.public_key = other_params.public_key.clone()
    });
    rejected("another secret key", &|b| {
        b.secret_key = same_params.secret_key.clone()
    });
    rejected("another eval-mult key", &|b| {
        b.eval_mult_key = same_params.eval_mult_key.clone()
    });
    rejected("another key's rotation keys", &|b| {
        b.eval_rotation_keys = same_params.eval_rotation_keys.clone()
    });

    // None of the attempts left keys or a held lock behind.
    let restored = Context::load(&good).unwrap();
    let ct = restored.encrypt_real(&[2.0, 3.0]).unwrap();
    let product = restored
        .decrypt_real(&restored.mul(&ct, &ct).unwrap())
        .unwrap();
    assert!(verify::approx_eq(&[4.0, 9.0], &product, 1e-6));
}

#[test]
fn integer_scheme_bundles_and_ciphertexts_roundtrip() {
    for params in [
        ContextParams::Bfv as fn(IntSchemeParams) -> ContextParams,
        ContextParams::Bgv,
    ] {
        let (bundle, product) = {
            let mut ctx = Context::new(params(IntSchemeParams {
                mult_depth: 2,
                ..Default::default()
            }))
            .unwrap();
            ctx.key_gen().unwrap();
            ctx.gen_rotation_keys(&[1]).unwrap();
            let ct = ctx.encrypt_int(&[3, -4]).unwrap();
            (
                ctx.save_full().unwrap(),
                ctx.mul(&ct, &ct).unwrap().to_bytes().unwrap(),
            )
        };
        let restored = Context::load(&bundle).unwrap();
        let product = heip_core::Ciphertext::from_bytes(&product, 2).unwrap();
        assert_eq!(restored.decrypt_int(&product).unwrap(), [9, 16]);
        assert_eq!(
            restored
                .decrypt_int(&restored.mul(&product, &product).unwrap())
                .unwrap(),
            [81, 256]
        );
        assert!(restored.rotate(&product, 1).is_ok());
    }
}

#[test]
fn bundle_debug_output_omits_the_secret_key() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let mut bundle = ctx.save_full().unwrap();
    // Recognizable bytes, and enough of them not to be in some other field by chance.
    *bundle.secret_key = (201..=212).collect();
    let printed = format!("{bundle:?}");
    assert!(!printed.contains("201, 202, 203, 204, 205, 206"));
    assert!(printed.contains("secret_key: \"<redacted>\""));
}

/// Marks the first appearance of a shared object in the format. Later ones
/// only have the object's number, without this bit.
const FIRST_APPEARANCE: u32 = 1 << 31;

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

fn with(bytes: &[u8], at: usize, new: &[u8]) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at..at + new.len()].copy_from_slice(new);
    changed
}

fn load_error(bytes: &[u8]) -> Option<String> {
    heip_core::Ciphertext::from_bytes(bytes, 2)
        .err()
        .map(|e| e.to_string())
}

/// Returns where each shared object starts, with its number. Coefficients can
/// look like numbers too, but objects are numbered in the order they appear,
/// and all are close together in front of the coefficients.
fn numbered_objects(bytes: &[u8]) -> Vec<(usize, u32)> {
    let mut objects: Vec<(usize, u32)> = Vec::new();
    for at in 0..bytes.len() - 12 {
        if objects.last().is_some_and(|(last, _)| at - last > 1024) {
            break;
        }
        let id = objects.len() as u32 + 1;
        // Class names are numbered the same way, but in a table of their own.
        if u32_at(bytes, at) == FIRST_APPEARANCE + id
            && !bytes[at + 12..].starts_with(b"lbcrypto::")
        {
            objects.push((at, id));
        }
    }
    objects
}

#[test]
fn moduli_and_roots_that_openfhe_cannot_use_are_rejected() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();
    let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    // The parameters of one modulus: its object number, the order and size of
    // the ring in 32 bits, the modulus and the root.
    let towers: Vec<usize> = (numbered_objects(&bytes).iter().map(|(at, _)| at + 4))
        .filter(|at| {
            let ring = u32_at(&bytes, at + 4);
            ring >= 1024
                && ring.is_power_of_two()
                && ring.checked_mul(2) == Some(u32_at(&bytes, *at))
        })
        .map(|at| at + 8)
        .collect();
    assert!(towers.len() >= 2, "found only {towers:?}");
    let order = u64::from(u32_at(&bytes, towers[0] - 8));
    for &at in &towers {
        let (modulus, root) = (u64_at(at), u64_at(at + 8));
        assert_eq!(modulus % order, 1);
        for (at, value) in [
            // Also 1 modulo the order, but a multiple of 3.
            (
                at,
                (1..=3)
                    .map(|n| modulus + n * order)
                    .find(|n| n % 3 == 0)
                    .unwrap(),
            ),
            (at, modulus + 2),
            (at, 0),
            (at, 1),
            (at + 8, 0),
            (at + 8, 1),
            (at + 8, modulus - 1),
            (at + 8, modulus + root),
        ] {
            let error = load_error(&with(&bytes, at, &value.to_le_bytes()));
            assert!(error.is_some(), "accepted {value} at {at}");
        }
    }
    // Two equal moduli, each of which would be fine.
    let first = &bytes[towers[0]..towers[0] + 16];
    let error = load_error(&with(&bytes, towers[1], first)).unwrap();
    assert!(error.contains("invalid parameters"), "{error}");
}

#[test]
fn references_to_objects_of_another_type_are_rejected() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();
    let objects = numbered_objects(&bytes);
    let count = objects.len() as u32;
    assert!(objects.len() >= 5, "found only {objects:?}");

    // An object replaced by a reference to an earlier one, or to itself.
    let mut wrong_type = 0;
    for &(at, id) in &objects {
        for other in 1..=id {
            let error = load_error(&with(&bytes, at, &other.to_le_bytes()));
            let error =
                error.unwrap_or_else(|| panic!("accepted object {other} in place of {id} at {at}"));
            wrong_type += usize::from(error.contains("different type"));
        }
        // The number of an object that already exists, given to another one.
        if id > 1 {
            assert!(load_error(&with(&bytes, at, &(FIRST_APPEARANCE + 1).to_le_bytes())).is_some());
        }
    }
    assert!(wrong_type > 0);

    // The data that belongs to a reference stays in step when it is redirected,
    // so here only the type gives it away. Coefficients can look like
    // references too; equal neighbors are no references.
    let is_reference = |at: usize| {
        let id = u32_at(&bytes, at);
        (2..=count).contains(&id) && u32_at(&bytes, at - 8) != id && u32_at(&bytes, at + 8) != id
    };
    let references: Vec<usize> = (8..bytes.len() - 12)
        .filter(|at| is_reference(*at))
        .collect();
    // The first object is the ciphertext itself, which is not complete yet.
    let redirected = references.iter().take(300).filter(|at| {
        let error = load_error(&with(&bytes, **at, &1u32.to_le_bytes()));
        error.is_some_and(|e| e.contains("different type"))
    });
    assert!(
        redirected.count() > 0,
        "none of {} references",
        references.len()
    );
}

#[test]
fn sizes_are_checked_before_memory_is_allocated() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let ring = u64::from(ctx.estimate().ring_dimension);
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();

    // The number of coefficients in the last polynomial.
    let at = bytes
        .windows(8)
        .rposition(|w| w == ring.to_le_bytes())
        .unwrap();
    // Eight times the last two but one overflows to 0 and 8.
    for size in [
        bytes.len() as u64,
        1 << 21,
        1 << 33,
        1 << 61,
        (1 << 61) + 1,
        u64::MAX,
    ] {
        let error = load_error(&with(&bytes, at, &size.to_le_bytes())).unwrap();
        assert!(
            error.contains("more than allowed or than the data holds"),
            "{size}: {error}"
        );
    }

    // Whatever else is a size. Where nothing checks it, allocating fails.
    for at in 0..600 {
        if let Some(error) = load_error(&with(&bytes, at, &(1u64 << 40).to_le_bytes())) {
            assert!(
                !error.contains("alloc") && !error.contains("vector"),
                "at {at}: {error}"
            );
        }
    }
}

#[test]
fn contexts_that_need_huge_tables_are_rejected() {
    let mut bundle = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
            mult_depth: 20,
            ..Default::default()
        }))
        .unwrap();
        ctx.key_gen().unwrap();
        ctx.save_public().unwrap()
    };
    let ring = Context::load(&bundle).unwrap().estimate().ring_dimension;
    // Each ring and each of its towers stores 2n and then n.
    let dimensions = |ring: u32| [(2 * ring).to_le_bytes(), ring.to_le_bytes()].concat();
    let places: Vec<usize> = (0..bundle.context.len() - 7)
        .filter(|at| bundle.context[*at..at + 8] == dimensions(ring))
        .collect();
    assert!(places.len() > 20, "{places:?}");
    for at in places {
        bundle.context[at..at + 8].copy_from_slice(&dimensions(1 << 20));
    }
    let error = Context::load(&bundle)
        .err()
        .expect("accepted huge tables")
        .to_string();
    assert!(error.contains("missing or invalid parameters"), "{error}");
}

/// Replaces `old` with `new` wherever it occurs, which has to be somewhere.
fn replaced(bytes: &[u8], old: &[u8], new: &[u8]) -> Vec<u8> {
    let places: Vec<usize> = (0..=bytes.len() - old.len())
        .filter(|at| bytes[*at..].starts_with(old))
        .collect();
    assert!(!places.is_empty());
    places
        .iter()
        .fold(bytes.to_vec(), |changed, at| with(&changed, *at, new))
}

#[test]
fn roots_that_openfhe_would_not_choose_are_rejected() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let ring = ctx.estimate().ring_dimension;
    let context = ctx.save_public().unwrap().context;
    let bytes = ctx.encrypt_real(&[1.0, 2.0]).unwrap().to_bytes().unwrap();
    // One modulus: the order and size of the ring, the modulus and the root.
    let dimensions = [(2 * ring).to_le_bytes(), ring.to_le_bytes()].concat();
    let is_tower = |at: &usize| {
        let modulus = u64::from_le_bytes(context[at + 8..at + 16].try_into().unwrap());
        context[*at..].starts_with(&dimensions)
            && modulus > 1 << 20
            && modulus % u64::from(2 * ring) == 1
    };
    let tower = (0..context.len() - 24).find(is_tower).unwrap();
    let modulus = u64::from_le_bytes(context[tower + 8..tower + 16].try_into().unwrap());
    let root = u64::from_le_bytes(context[tower + 16..tower + 24].try_into().unwrap());
    let mul = |a: u64, b: u64| (u128::from(a) * u128::from(b) % u128::from(modulus)) as u64;

    // Other odd powers have the same order, so everything else about them is right.
    let cubed = mul(mul(root, root), root);
    for other in [cubed, modulus - root] {
        let error = load_error(&replaced(&bytes, &root.to_le_bytes(), &other.to_le_bytes()))
            .expect("accepted another root");
        assert!(error.contains("invalid parameters"), "{error}");
    }
    assert!(load_error(&bytes).is_none());
}

#[test]
fn unusable_key_switching_and_noise_parameters_are_rejected() {
    let bundle = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
        ctx.key_gen().unwrap();
        ctx.save_public().unwrap()
    };
    let error = |context: Vec<u8>| {
        Context::load(&ContextBundle {
            context,
            ..bundle.clone()
        })
        .err()
        .map(|e| e.to_string())
    };

    // Hybrid key switching (2), three more settings, the number of digits and
    // the size of the extra primes, which is always 60 bits.
    let places: Vec<usize> = (0..bundle.context.len() - 24)
        .filter(|at| u32_at(&bundle.context, *at) == 2 && u32_at(&bundle.context, at + 20) == 60)
        .filter(|at| (1..=3).contains(&u32_at(&bundle.context, at + 16)))
        .collect();
    let [at] = places[..] else {
        panic!("found {places:?}")
    };
    for (at, value) in [
        (at + 16, 0),
        (at + 16, 100),
        (at + 16, u32::MAX),
        (at + 20, 0),
        (at + 20, 13),
        (at + 20, 61),
        (at + 20, u32::MAX),
    ] {
        let error = error(with(&bundle.context, at, &value.to_le_bytes()))
            .expect("accepted key switching parameters");
        assert!(
            error.contains("invalid key switching parameters"),
            "{value}: {error}"
        );
    }

    let noise = 3.19f32.to_le_bytes();
    for value in [f32::NAN, 0.0, -1.0, f32::NEG_INFINITY, f32::INFINITY] {
        assert!(
            error(replaced(&bundle.context, &noise, &value.to_le_bytes())).is_some(),
            "accepted noise {value}"
        );
    }
    assert!(error(bundle.context.clone()).is_none());
}

#[test]
fn unknown_settings_are_rejected() {
    let bundle = {
        let mut ctx = Context::new(ContextParams::Bfv(IntSchemeParams::default())).unwrap();
        ctx.key_gen().unwrap();
        ctx.save_public().unwrap()
    };
    // The techniques for key switching (BV), rescaling (none), encryption
    // (standard) and multiplication (HPSPOVERQLEVELED).
    let settings: Vec<u8> = [1u32, 6, 0, 3]
        .iter()
        .flat_map(|setting| setting.to_le_bytes())
        .collect();
    let places: Vec<usize> = (0..bundle.context.len())
        .filter(|at| bundle.context[*at..].starts_with(&settings))
        .collect();
    let [at] = places[..] else {
        panic!("found {places:?}")
    };
    // The last one used to crash the next multiplication.
    for (at, value) in [
        (at, 0),
        (at, 3),
        (at + 4, 2),
        (at + 4, 7),
        (at + 8, 2),
        (at + 12, 4),
        (at + 12, 0xd603u32),
    ] {
        let context = with(&bundle.context, at, &value.to_le_bytes());
        assert!(
            Context::load(&ContextBundle {
                context,
                ..bundle.clone()
            })
            .is_err(),
            "accepted {value} at {at}"
        );
    }
    assert!(Context::load(&bundle).is_ok());
}

fn data_key(byte: u8) -> DataKey {
    DataKey::new(&[byte; 32]).unwrap()
}

#[test]
fn authenticated_data_roundtrips() {
    let key = data_key(1);
    let (bundle, ciphertext) = {
        let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
        ctx.key_gen().unwrap();
        let ct = ctx.encrypt_real(&[1.5, -2.0, 4.0]).unwrap();
        (
            ctx.save_full()
                .unwrap()
                .to_authenticated_bytes(&key, "keys"),
            ct.to_authenticated_bytes(&key, "input").unwrap(),
        )
    };
    let ctx =
        Context::load(&ContextBundle::from_authenticated_bytes(&bundle, &key, "keys").unwrap())
            .unwrap();
    assert_eq!(ctx.estimate().security_bits, 128);
    // The length comes with the data.
    let ct = Ciphertext::from_authenticated_bytes(&ciphertext, &key, "input").unwrap();
    assert_eq!(ct.len(), 3);
    assert!(verify::approx_eq(
        &[1.5, -2.0, 4.0],
        &ctx.decrypt_real(&ct).unwrap(),
        1e-6
    ));
}

#[test]
fn authenticated_bundles_keep_every_field() {
    let bundle = ContextBundle {
        context: vec![1, 2],
        public_key: Vec::new(),
        secret_key: vec![3].into(),
        eval_mult_key: vec![4; 5],
        eval_rotation_keys: vec![6],
        scheme: SchemeKind::Bgv,
        mult_depth: 7,
        security_level: None,
    };
    let bytes = bundle.to_authenticated_bytes(&data_key(1), "keys");
    let read = ContextBundle::from_authenticated_bytes(&bytes, &data_key(1), "keys").unwrap();
    assert_eq!(
        (read.context, read.public_key, read.secret_key),
        (vec![1, 2], Vec::new(), vec![3].into())
    );
    assert_eq!(
        (read.eval_mult_key, read.eval_rotation_keys),
        (vec![4; 5], vec![6])
    );
    assert_eq!(
        (read.scheme, read.mult_depth, read.security_level),
        (SchemeKind::Bgv, 7, None)
    );
}

#[test]
fn data_that_is_not_authentic_never_reaches_openfhe() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams::default())).unwrap();
    ctx.key_gen().unwrap();
    let ct = ctx.encrypt_real(&[1.0, 2.0]).unwrap();
    let key = data_key(1);
    let bytes = ct.to_authenticated_bytes(&key, "input").unwrap();
    let refused = |what: &str, bytes: &[u8], key: &DataKey, purpose: &str| {
        let result = Ciphertext::from_authenticated_bytes(bytes, key, purpose);
        assert!(matches!(result, Err(HeipError::NotAuthentic)), "{what}");
    };

    refused("another key", &bytes, &data_key(2), "input");
    refused("another purpose", &bytes, &key, "output");
    refused("data without a tag", &ct.to_bytes().unwrap(), &key, "input");
    refused("no data", &[], &key, "input");
    for len in [1, 8, 9, 40, 41, 48, bytes.len() - 1] {
        refused("a part", &bytes[..len], &key, "input");
    }
    refused("an added byte", &[&bytes[..], &[0]].concat(), &key, "input");
    // The header, the tag, the vector length and the data itself.
    for at in [0, 8, 9, 40, 41, 49, bytes.len() / 2, bytes.len() - 1] {
        refused(
            "a changed bit",
            &with(&bytes, at, &[bytes[at] ^ 1]),
            &key,
            "input",
        );
    }

    let bundle = ctx
        .save_public()
        .unwrap()
        .to_authenticated_bytes(&key, "input");
    refused("a bundle", &bundle, &key, "input");
    let result = ContextBundle::from_authenticated_bytes(&bytes, &key, "input");
    assert!(matches!(result, Err(HeipError::NotAuthentic)));
}

#[test]
fn data_keys_must_be_long_enough() {
    assert!(DataKey::new(&[1; 31]).is_err());
    for hex in ["", "ab", &"ab".repeat(31), &"a".repeat(65), &"g".repeat(64)] {
        assert!(DataKey::from_hex(hex).is_err(), "accepted {hex}");
    }
    let bytes = ContextBundle {
        context: vec![1],
        public_key: Vec::new(),
        secret_key: Default::default(),
        eval_mult_key: Vec::new(),
        eval_rotation_keys: Vec::new(),
        scheme: SchemeKind::Ckks,
        mult_depth: 1,
        security_level: None,
    }
    .to_authenticated_bytes(&data_key(0xab), "keys");
    let same_key = DataKey::from_hex(&format!("{}\n", "aB".repeat(32))).unwrap();
    assert!(ContextBundle::from_authenticated_bytes(&bytes, &same_key, "keys").is_ok());
}
