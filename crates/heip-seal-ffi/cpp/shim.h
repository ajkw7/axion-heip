#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include "rust/cxx.h"

#include "seal/seal.h"

namespace heip_seal {

// Minimal BFV-only wrapper: just enough surface (keygen, encrypt/decrypt,
// add, multiply+relinearize) to run the same differential-testing
// properties heip-ffi's OpenFHE backend supports for BFV, on a second,
// independent implementation. Not a general-purpose SEAL binding — CKKS/
// BGV support, rotations, and serialization of keys aren't exposed here
// because nothing in `heip-backend`'s differential harness needs them yet.
class SealCiphertext {
public:
    explicit SealCiphertext(seal::Ciphertext ct);
    seal::Ciphertext inner;
};

class SealContext {
public:
    /// `plaintext_modulus_bits`: the bit-length SEAL's own
    /// `PlainModulus::Batching` picks a batching-friendly prime modulus
    /// from — a bit-length, not a modulus value directly, unlike
    /// OpenFHE's BFV `plaintext_modulus` parameter. Kept as its own
    /// distinctly-named parameter rather than pretending the two
    /// backends' parameterizations line up.
    SealContext(uint32_t plaintext_modulus_bits, uint32_t poly_modulus_degree);

    void key_gen();

    uint32_t poly_modulus_degree() const;

    std::unique_ptr<SealCiphertext> encrypt_int(rust::Slice<const int64_t> values) const;
    rust::Vec<int64_t> decrypt_int(const SealCiphertext& ct, size_t length) const;

    std::unique_ptr<SealCiphertext> add(const SealCiphertext& a, const SealCiphertext& b) const;
    std::unique_ptr<SealCiphertext> mul(const SealCiphertext& a, const SealCiphertext& b) const;

    /// SEAL's direct analog of "depth consumed": bits of noise budget
    /// left before decryption starts failing. Fresh ciphertexts start
    /// with the most; each `mul` (much more than each `add`) eats into
    /// it. Requires the secret key, so this is a debugging/analysis
    /// primitive only — a real client checking its own ciphertext, never
    /// something a server could compute.
    int32_t invariant_noise_budget(const SealCiphertext& ct) const;

private:
    void require_keys() const;

    seal::EncryptionParameters parms_;
    std::unique_ptr<seal::SEALContext> context_;
    std::unique_ptr<seal::BatchEncoder> encoder_;
    seal::SecretKey secretKey_;
    seal::PublicKey publicKey_;
    seal::RelinKeys relinKeys_;
    std::unique_ptr<seal::Encryptor> encryptor_;
    std::unique_ptr<seal::Decryptor> decryptor_;
    std::unique_ptr<seal::Evaluator> evaluator_;
    bool hasKeys_ = false;
};

std::unique_ptr<SealContext> make_bfv_context(uint32_t plaintext_modulus_bits, uint32_t poly_modulus_degree);

size_t ciphertext_serialized_size(const SealCiphertext& ct);

}  // namespace heip_seal
