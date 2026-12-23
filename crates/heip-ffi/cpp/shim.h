#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>

#include "rust/cxx.h"

#include "openfhe.h"

namespace heip {

// Mirrors heip_core::SchemeKind (Ckks = 0, Bfv = 1, Bgv = 2). Kept as a
// plain uint8_t across the cxx boundary: shared cxx enums are only
// visible in headers cxx generates itself, which are included *after*
// this file, so this header cannot use them directly.
enum class SchemeTag : uint8_t {
    Ckks = 0,
    Bfv = 1,
    Bgv = 2,
};

class HeCiphertext {
public:
    explicit HeCiphertext(lbcrypto::Ciphertext<lbcrypto::DCRTPoly> ct);

    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> inner;
};

class HeContext {
public:
    HeContext(lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc, SchemeTag scheme, uint32_t multDepth);
    // EvalMultKeyGen/EvalSumKeyGen/EvalRotateKeyGen register this
    // context's keys in OpenFHE's process-global registries, keyed by the
    // public key's tag; nothing frees them on its own; without this
    // they'd leak for the life of the process. NOTE: if a second
    // HeContext is reconstructed from this one's own serialized bundle
    // (same key tag) while this one is still alive, they share that
    // single global registry entry — whichever is destroyed first clears
    // it out from under the other. That can only happen within one
    // process; a real client/server split (separate processes) has
    // separate registries and never hits this.
    ~HeContext();

    void key_gen();
    void gen_rotation_keys(rust::Slice<const int32_t> indices);

    uint8_t scheme_id() const;
    uint32_t ring_dimension() const;
    uint32_t mult_depth() const;
    uint32_t batch_size() const;

    std::unique_ptr<HeCiphertext> encrypt_real(rust::Slice<const double> values) const;
    std::unique_ptr<HeCiphertext> encrypt_int(rust::Slice<const int64_t> values) const;
    rust::Vec<double> decrypt_real(const HeCiphertext& ct, size_t length) const;
    rust::Vec<int64_t> decrypt_int(const HeCiphertext& ct, size_t length) const;

    std::unique_ptr<HeCiphertext> add(const HeCiphertext& a, const HeCiphertext& b) const;
    std::unique_ptr<HeCiphertext> sub(const HeCiphertext& a, const HeCiphertext& b) const;
    std::unique_ptr<HeCiphertext> mul(const HeCiphertext& a, const HeCiphertext& b) const;
    std::unique_ptr<HeCiphertext> mul_scalar_real(const HeCiphertext& a, double scalar) const;
    std::unique_ptr<HeCiphertext> mul_scalar_int(const HeCiphertext& a, int64_t scalar) const;
    std::unique_ptr<HeCiphertext> rotate(const HeCiphertext& a, int32_t index) const;
    /// Packed inner product of two vectors; the result is only meaningful
    /// in slot 0 (decrypt with length 1). Requires key_gen() to have run
    /// (which also generates the EvalSum keys this needs).
    std::unique_ptr<HeCiphertext> dot_product(const HeCiphertext& a, const HeCiphertext& b) const;

    std::unique_ptr<HeCiphertext> bootstrap(const HeCiphertext& a) const;

    // --- Serialization ---------------------------------------------------
    // Context/public/secret key blobs are plain object serialization and
    // never touch OpenFHE's process-global key registry. EvalMultKey and
    // EvalRotationKeys, by contrast, are serialized/deserialized through
    // that global registry, scoped to this context's own key tag so
    // multiple HeContext instances coexisting in one process don't leak
    // each other's keys into the same blob.
    rust::Vec<uint8_t> serialize_context() const;
    rust::Vec<uint8_t> serialize_public_key() const;
    rust::Vec<uint8_t> serialize_secret_key() const;
    rust::Vec<uint8_t> serialize_eval_mult_key() const;
    rust::Vec<uint8_t> serialize_eval_rotation_keys() const;

private:
    void require_public_key() const;
    void require_secret_key() const;
    void require_eval_mult_key() const;
    void require_eval_sum_key() const;
    void require_rotation_keys() const;
    void require_automorphism_keys() const;
    void require_bootstrap() const;
    void require_own(const HeCiphertext& ct) const;
    std::unique_ptr<HeCiphertext> sum(lbcrypto::Ciphertext<lbcrypto::DCRTPoly> result, const HeCiphertext& a,
                                      const HeCiphertext& b) const;

    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc_;
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> keys_;
    SchemeTag scheme_;
    uint32_t multDepth_;
    bool hasPublicKey_ = false;
    bool hasSecretKey_ = false;
    bool hasEvalMultKey_ = false;
    bool hasEvalSumKey_ = false;
    bool hasRotationKeys_ = false;
    bool hasBootstrap_ = false;
    bool needsBootstrapKeyGen_ = false;
    uint32_t bootstrapSlots_ = 0;

    friend std::unique_ptr<HeContext> deserialize_context_bundle(rust::Slice<const uint8_t> context_bytes,
                                                                   rust::Slice<const uint8_t> public_key_bytes,
                                                                   rust::Slice<const uint8_t> secret_key_bytes,
                                                                   rust::Slice<const uint8_t> eval_mult_key_bytes,
                                                                   rust::Slice<const uint8_t> eval_rotation_key_bytes,
                                                                   uint8_t scheme_id,
                                                                   uint32_t mult_depth);

    friend std::unique_ptr<HeContext> make_ckks_bootstrap_context(uint32_t levels_available_after_bootstrap,
                                                                    rust::Slice<const uint32_t> level_budget,
                                                                    uint32_t security_level,
                                                                    uint32_t ring_dim);
};

std::unique_ptr<HeContext> make_ckks_context(uint32_t mult_depth,
                                              uint32_t scale_mod_size,
                                              uint32_t batch_size,
                                              uint32_t security_level,
                                              uint32_t ring_dim);

std::unique_ptr<HeContext> make_bfv_context(uint64_t plaintext_modulus,
                                             uint32_t mult_depth,
                                             uint32_t security_level,
                                             uint32_t ring_dim);

std::unique_ptr<HeContext> make_bgv_context(uint64_t plaintext_modulus,
                                             uint32_t mult_depth,
                                             uint32_t security_level,
                                             uint32_t ring_dim);

// Builds a CKKS context configured for bootstrapping per OpenFHE's own
// recommended recipe (examples/simple-ckks-bootstrapping.cpp): UNIFORM_TERNARY
// secret key, FLEXIBLEAUTO scaling, first-modulus size 60/scaling-mod size
// 59, multiplicative depth computed from `levels_available_after_bootstrap`
// plus FHECKKSRNS::GetBootstrapDepth(level_budget, secretKeyDist), and
// EvalBootstrapSetup called with full-slot packing (ring_dim / 2) — a
// smaller slot count than the ring supports is what caused earlier attempts
// at this to segfault inside OpenFHE's rotation-index tables.
std::unique_ptr<HeContext> make_ckks_bootstrap_context(uint32_t levels_available_after_bootstrap,
                                                         rust::Slice<const uint32_t> level_budget,
                                                         uint32_t security_level,
                                                         uint32_t ring_dim);

std::unique_ptr<HeContext> deserialize_context_bundle(rust::Slice<const uint8_t> context_bytes,
                                                        rust::Slice<const uint8_t> public_key_bytes,
                                                        rust::Slice<const uint8_t> secret_key_bytes,
                                                        rust::Slice<const uint8_t> eval_mult_key_bytes,
                                                        rust::Slice<const uint8_t> eval_rotation_key_bytes,
                                                        uint8_t scheme_id,
                                                        uint32_t mult_depth);

uint32_t ciphertext_level(const HeCiphertext& ct);
size_t ciphertext_serialized_size(const HeCiphertext& ct);
rust::Vec<uint8_t> serialize_ciphertext(const HeCiphertext& ct);
std::unique_ptr<HeCiphertext> deserialize_ciphertext(rust::Slice<const uint8_t> bytes);

}  // namespace heip
