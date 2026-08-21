use heip_seal_ffi::ffi;

#[test]
fn bfv_encrypt_add_mul_roundtrip() {
    let mut ctx = ffi::make_bfv_context(20, 4096).expect("context creation");
    ctx.pin_mut().key_gen().expect("key gen");

    let a = ctx.encrypt_int(&[1, 2, 3, 4]).expect("encrypt a");
    let b = ctx.encrypt_int(&[5, 6, 7, 8]).expect("encrypt b");

    let sum = ctx.add(&a, &b).expect("add");
    let decoded_sum = ctx.decrypt_int(&sum, 4).expect("decrypt sum");
    assert_eq!(decoded_sum, vec![6, 8, 10, 12]);

    let product = ctx.mul(&a, &b).expect("mul");
    let decoded_product = ctx.decrypt_int(&product, 4).expect("decrypt product");
    assert_eq!(decoded_product, vec![5, 12, 21, 32]);
}

#[test]
fn missing_key_gen_is_reported_not_crashed() {
    let ctx = ffi::make_bfv_context(20, 4096).expect("context creation");
    let result = ctx.encrypt_int(&[1, 2, 3, 4]);
    assert!(result.is_err(), "encrypting before key_gen must be a clean Err");
}
