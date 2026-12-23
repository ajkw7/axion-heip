//! Round trips against a real TPM or PKCS#11 token.
//!
//! Ignored by default because they need a device. `scripts/test-hardware-keystore.sh`
//! runs them against a software TPM (swtpm) and a software HSM (SoftHSM2).

use heip_secure::keychain::{
    delete_hardware_key, probe_hardware_keystore, seal_with_hardware, unseal_with_hardware,
    HardwareKeyError,
};

#[test]
#[ignore = "needs a TPM 2.0 or a PKCS#11 token"]
fn seal_unseal_delete_round_trip() {
    let backend = probe_hardware_keystore().expect("a hardware key store must be available");
    println!("backend: {backend:?}");
    let (a, b) = (
        format!("test-a-{}", std::process::id()),
        format!("test-b-{}", std::process::id()),
    );
    let secret = vec![0x5Au8; 10_000];

    let sealed = seal_with_hardware(&a, &secret).unwrap();
    assert!(
        !sealed.windows(16).any(|w| w == &secret[..16]),
        "plaintext must not appear in the envelope"
    );
    assert_eq!(unseal_with_hardware(&a, &sealed).unwrap(), secret);

    // The key persists: a second envelope and the first both open.
    let second = seal_with_hardware(&a, b"").unwrap();
    assert_eq!(unseal_with_hardware(&a, &second).unwrap(), b"");
    assert_eq!(unseal_with_hardware(&a, &sealed).unwrap(), secret);

    // Another key must not open it; an unknown one is reported as such.
    assert!(matches!(
        unseal_with_hardware(&b, &sealed),
        Err(HardwareKeyError::NotFound(_))
    ));
    seal_with_hardware(&b, b"x").unwrap();
    assert!(matches!(
        unseal_with_hardware(&b, &sealed),
        Err(HardwareKeyError::CryptoFailure(_))
    ));

    // Tampering with the wrapped key or the ciphertext is detected.
    for at in [10, sealed.len() - 1] {
        let mut bad = sealed.clone();
        bad[at] ^= 1;
        assert!(
            matches!(
                unseal_with_hardware(&a, &bad),
                Err(HardwareKeyError::CryptoFailure(_))
            ),
            "byte {at}"
        );
    }

    // Handles are released: many operations in a row must not exhaust the device.
    for _ in 0..12 {
        assert_eq!(unseal_with_hardware(&a, &second).unwrap(), b"");
    }

    delete_hardware_key(&a).unwrap();
    delete_hardware_key(&b).unwrap();
    assert!(matches!(
        unseal_with_hardware(&a, &sealed),
        Err(HardwareKeyError::NotFound(_))
    ));
    assert!(matches!(
        delete_hardware_key(&a),
        Err(HardwareKeyError::NotFound(_))
    ));
}
