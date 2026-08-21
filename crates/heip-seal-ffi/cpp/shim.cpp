#include "shim.h"

namespace heip_seal {

SealCiphertext::SealCiphertext(seal::Ciphertext ct) : inner(std::move(ct)) {}

SealContext::SealContext(uint32_t plaintext_modulus_bits, uint32_t poly_modulus_degree) : parms_(seal::scheme_type::bfv) {
    parms_.set_poly_modulus_degree(poly_modulus_degree);
    parms_.set_coeff_modulus(seal::CoeffModulus::BFVDefault(poly_modulus_degree));
    parms_.set_plain_modulus(seal::PlainModulus::Batching(poly_modulus_degree, static_cast<int>(plaintext_modulus_bits)));
    context_ = std::make_unique<seal::SEALContext>(parms_);
    if (!context_->parameters_set()) {
        throw std::runtime_error(std::string("SealContext: invalid parameters (") + context_->parameter_error_message() + ")");
    }
    encoder_ = std::make_unique<seal::BatchEncoder>(*context_);
}

void SealContext::key_gen() {
    seal::KeyGenerator keygen(*context_);
    secretKey_ = keygen.secret_key();
    keygen.create_public_key(publicKey_);
    keygen.create_relin_keys(relinKeys_);
    encryptor_ = std::make_unique<seal::Encryptor>(*context_, publicKey_);
    decryptor_ = std::make_unique<seal::Decryptor>(*context_, secretKey_);
    evaluator_ = std::make_unique<seal::Evaluator>(*context_);
    hasKeys_ = true;
}

void SealContext::require_keys() const {
    if (!hasKeys_) {
        throw std::runtime_error("SealContext: no keys; call key_gen() first");
    }
}

uint32_t SealContext::poly_modulus_degree() const {
    return static_cast<uint32_t>(parms_.poly_modulus_degree());
}

std::unique_ptr<SealCiphertext> SealContext::encrypt_int(rust::Slice<const int64_t> values) const {
    require_keys();
    std::vector<uint64_t> vals(values.size());
    for (size_t i = 0; i < values.size(); i++) {
        // BatchEncoder's plaintext slots are integers mod the plain
        // modulus; negative Rust i64 inputs wrap into that field the same
        // way SEAL's own signed encoding conventions do, decoded back via
        // the same wraparound on decrypt_int below.
        vals[i] = static_cast<uint64_t>(values[i]);
    }
    seal::Plaintext pt;
    encoder_->encode(vals, pt);
    auto ct = std::make_unique<SealCiphertext>(seal::Ciphertext{});
    encryptor_->encrypt(pt, ct->inner);
    return ct;
}

rust::Vec<int64_t> SealContext::decrypt_int(const SealCiphertext& ct, size_t length) const {
    require_keys();
    seal::Plaintext pt;
    decryptor_->decrypt(ct.inner, pt);
    std::vector<uint64_t> out;
    encoder_->decode(pt, out);
    rust::Vec<int64_t> result;
    result.reserve(length);
    uint64_t plain_modulus = parms_.plain_modulus().value();
    for (size_t i = 0; i < length && i < out.size(); i++) {
        uint64_t v = out[i];
        // Map back to a signed representative in (-modulus/2, modulus/2],
        // the standard centered-lift convention for a mod-q field element.
        int64_t signed_v = (v > plain_modulus / 2) ? static_cast<int64_t>(v) - static_cast<int64_t>(plain_modulus) : static_cast<int64_t>(v);
        result.push_back(signed_v);
    }
    return result;
}

std::unique_ptr<SealCiphertext> SealContext::add(const SealCiphertext& a, const SealCiphertext& b) const {
    require_keys();
    auto result = std::make_unique<SealCiphertext>(seal::Ciphertext{});
    evaluator_->add(a.inner, b.inner, result->inner);
    return result;
}

std::unique_ptr<SealCiphertext> SealContext::mul(const SealCiphertext& a, const SealCiphertext& b) const {
    require_keys();
    auto result = std::make_unique<SealCiphertext>(seal::Ciphertext{});
    evaluator_->multiply(a.inner, b.inner, result->inner);
    evaluator_->relinearize_inplace(result->inner, relinKeys_);
    return result;
}

int32_t SealContext::invariant_noise_budget(const SealCiphertext& ct) const {
    require_keys();
    return decryptor_->invariant_noise_budget(ct.inner);
}

std::unique_ptr<SealContext> make_bfv_context(uint32_t plaintext_modulus_bits, uint32_t poly_modulus_degree) {
    return std::make_unique<SealContext>(plaintext_modulus_bits, poly_modulus_degree);
}

size_t ciphertext_serialized_size(const SealCiphertext& ct) {
    return ct.inner.save_size();
}

}  // namespace heip_seal
