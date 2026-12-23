//! Every encrypted operation must match the equivalent plaintext
//! computation. These tests exercise that for each supported scheme.

use heip_core::{
    verify, CkksParams, Context, ContextParams, HeipError, IntSchemeParams, SecurityLevel,
};

#[test]
fn ckks_add_mul_scalar_roundtrip() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: 2,
        scale_mod_size: 50,
        batch_size: 8,
        ..Default::default()
    }))
    .expect("context creation");
    ctx.key_gen().expect("key gen");

    let a = vec![1.5, 2.5, 3.5, 4.5];
    let b = vec![0.5, 1.0, 1.5, 2.0];

    let ct_a = ctx.encrypt_real(&a).unwrap();
    let ct_b = ctx.encrypt_real(&b).unwrap();

    let sum = ctx.decrypt_real(&ctx.add(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_sum: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    assert!(verify::approx_eq(&expected_sum, &sum, 1e-6));

    let product = ctx.decrypt_real(&ctx.mul(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_product: Vec<f64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    assert!(verify::approx_eq(&expected_product, &product, 1e-6));

    let scaled = ctx
        .decrypt_real(&ctx.mul_scalar_real(&ct_a, 2.0).unwrap())
        .unwrap();
    let expected_scaled: Vec<f64> = a.iter().map(|x| x * 2.0).collect();
    assert!(verify::approx_eq(&expected_scaled, &scaled, 1e-6));
}

#[test]
fn bfv_add_mul_roundtrip() {
    let mut ctx =
        Context::new(ContextParams::Bfv(IntSchemeParams::default())).expect("context creation");
    ctx.key_gen().expect("key gen");

    let a = vec![1_i64, 2, 3, 4];
    let b = vec![10_i64, 20, 30, 40];

    let ct_a = ctx.encrypt_int(&a).unwrap();
    let ct_b = ctx.encrypt_int(&b).unwrap();

    let sum = ctx.decrypt_int(&ctx.add(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_sum: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    assert!(verify::exact_eq(&expected_sum, &sum));

    let product = ctx.decrypt_int(&ctx.mul(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_product: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    assert!(verify::exact_eq(&expected_product, &product));
}

#[test]
fn bgv_add_mul_roundtrip() {
    let mut ctx =
        Context::new(ContextParams::Bgv(IntSchemeParams::default())).expect("context creation");
    ctx.key_gen().expect("key gen");

    let a = vec![5_i64, 6, 7, 8];
    let b = vec![1_i64, 1, 1, 1];

    let ct_a = ctx.encrypt_int(&a).unwrap();
    let ct_b = ctx.encrypt_int(&b).unwrap();

    let sum = ctx.decrypt_int(&ctx.add(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_sum: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x + y).collect();
    assert!(verify::exact_eq(&expected_sum, &sum));

    let product = ctx.decrypt_int(&ctx.mul(&ct_a, &ct_b).unwrap()).unwrap();
    let expected_product: Vec<i64> = a.iter().zip(&b).map(|(x, y)| x * y).collect();
    assert!(verify::exact_eq(&expected_product, &product));
}

#[test]
fn matvec_diagonal_roundtrip() {
    // batch_size must equal n: EvalRotate wraps around the full packed
    // slot count, not around the matrix dimension, so the diagonal
    // method's cyclic-shift assumption only holds when they're the same.
    let n = 4usize;
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: 2,
        scale_mod_size: 50,
        batch_size: n as u32,
        ..Default::default()
    }))
    .expect("context creation");
    ctx.key_gen().expect("key gen");

    ctx.gen_rotation_keys(&(1..n as i32).collect::<Vec<_>>())
        .expect("rotation key gen");

    let matrix = vec![
        vec![1.0, 2.0, 0.0, 0.0],
        vec![0.0, 1.0, 2.0, 0.0],
        vec![0.0, 0.0, 1.0, 2.0],
        vec![2.0, 0.0, 0.0, 1.0],
    ];
    let x = vec![1.0, 2.0, 3.0, 4.0];

    let x_ct = ctx.encrypt_real(&x).unwrap();
    let result_ct = ctx.matvec(&matrix, &x_ct).unwrap();
    let result = ctx.decrypt_real(&result_ct).unwrap();

    let expected: Vec<f64> = matrix
        .iter()
        .map(|row| row.iter().zip(&x).map(|(m, v)| m * v).sum())
        .collect();
    assert!(verify::approx_eq(&expected, &result[..n], 1e-6));
}

#[test]
fn rotation_requires_keys() {
    let mut ctx =
        Context::new(ContextParams::Ckks(CkksParams::default())).expect("context creation");
    ctx.key_gen().expect("key gen");
    let ct = ctx.encrypt_real(&[1.0, 2.0, 3.0, 4.0]).unwrap();

    // No rotation keys generated yet: this must return an Err, not panic
    // or segfault.
    assert!(ctx.rotate(&ct, 1).is_err());

    ctx.gen_rotation_keys(&[1]).expect("rotation key gen");
    assert!(ctx.rotate(&ct, 1).is_ok());
}

#[test]
fn scalar_multiplies_respect_the_depth_budget() {
    let mut ckks =
        Context::new(ContextParams::Ckks(CkksParams::default())).expect("context creation");
    ckks.key_gen().expect("key gen");
    let ct = ckks.encrypt_real(&[1.0, 2.0]).unwrap();
    let spent = ckks.mul(&ct, &ct).unwrap();
    assert_eq!(ckks.remaining_depth(&spent), 0);
    assert!(matches!(
        ckks.mul_scalar_real(&spent, 2.0),
        Err(HeipError::DepthExhausted { .. })
    ));

    let params = IntSchemeParams {
        mult_depth: 1,
        ..Default::default()
    };
    for params in [
        ContextParams::Bgv(params.clone()),
        ContextParams::Bfv(params),
    ] {
        let mut ctx = Context::new(params).expect("context creation");
        ctx.key_gen().expect("key gen");
        let ct = ctx.encrypt_int(&[1, 2]).unwrap();
        for spent in [
            ctx.mul(&ct, &ct).unwrap(),
            ctx.mul_scalar_int(&ct, 2).unwrap(),
        ] {
            assert_eq!(ctx.remaining_depth(&spent), 0);
            assert!(matches!(
                ctx.mul_scalar_int(&spent, 2),
                Err(HeipError::DepthExhausted { .. })
            ));
        }
    }
}

/// OpenFHE doesn't refuse this: the results are just wrong.
#[test]
fn bfv_counts_its_multiplications() {
    let mut ctx = Context::new(ContextParams::Bfv(IntSchemeParams {
        mult_depth: 2,
        ..Default::default()
    }))
    .expect("context creation");
    ctx.key_gen().expect("key gen");
    ctx.gen_rotation_keys(&[1]).expect("rotation key gen");
    let fresh = ctx.encrypt_int(&[3, 5]).unwrap();
    let once = ctx.mul(&fresh, &fresh).unwrap();
    let twice = ctx.mul(&once, &fresh).unwrap();
    assert_eq!(ctx.decrypt_int(&twice).unwrap()[..2], [27, 125]);
    // Whichever comes first, and also after it was sent somewhere.
    for ct in [
        ctx.add(&fresh, &twice).unwrap(),
        ctx.add(&twice, &fresh).unwrap(),
        ctx.sub(&fresh, &twice).unwrap(),
        ctx.rotate(&twice, 1).unwrap(),
        heip_core::Ciphertext::from_bytes(&twice.to_bytes().unwrap(), 2).unwrap(),
    ] {
        assert_eq!((ct.level(), ctx.remaining_depth(&ct)), (2, 0));
        assert!(matches!(
            ctx.mul(&fresh, &ct),
            Err(HeipError::DepthExhausted { .. })
        ));
    }
    assert_eq!(ctx.remaining_depth(&ctx.add(&fresh, &once).unwrap()), 1);
}

#[test]
fn bootstrapping_gives_back_the_depth_that_it_says() {
    let mut ctx = Context::new_ckks_bootstrap(3, [1, 1], SecurityLevel::Classic128, 1 << 10)
        .expect("context creation");
    ctx.key_gen().expect("key gen");
    let one = ctx.encrypt_real(&[1.0; 512]).unwrap();
    let mut ct = ctx.encrypt_real(&[0.5; 512]).unwrap();
    let spend = |until: u32, ct: &mut heip_core::Ciphertext| {
        while ctx.remaining_depth(ct) > until {
            let before = ctx.remaining_depth(ct);
            *ct = ctx.mul(ct, &one).unwrap();
            assert_eq!(ctx.remaining_depth(ct), before - 1);
            assert!(verify::approx_eq(
                &[0.5; 512],
                &ctx.decrypt_real(ct).unwrap(),
                1e-3
            ));
        }
    };
    spend(1, &mut ct);
    let mut fresh = ctx.bootstrap(&ct).unwrap();
    assert!(
        ctx.remaining_depth(&fresh) >= 3,
        "only {}",
        ctx.remaining_depth(&fresh)
    );
    spend(0, &mut fresh);
    assert!(matches!(
        ctx.mul(&fresh, &one),
        Err(HeipError::DepthExhausted { .. })
    ));
    assert!(matches!(
        ctx.bootstrap(&fresh),
        Err(HeipError::DepthExhausted { .. })
    ));
}

#[test]
fn matvec_rejects_a_batch_size_other_than_the_matrix_size() {
    let mut ctx = Context::new(ContextParams::Ckks(CkksParams {
        mult_depth: 2,
        batch_size: 8,
        ..Default::default()
    }))
    .expect("context creation");
    ctx.key_gen().expect("key gen");
    ctx.gen_rotation_keys(&[1]).expect("rotation key gen");
    let x_ct = ctx.encrypt_real(&[1.0, 2.0]).unwrap();
    let result = ctx.matvec(&[vec![1.0, 2.0], vec![3.0, 4.0]], &x_ct);
    assert!(matches!(result, Err(HeipError::InvalidParameter(_))));
}
