#include "shim.h"

#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "ciphertext-ser.h"
#include "cryptocontext-ser.h"
#include "key/key-ser.h"
#include "scheme/bfvrns/bfvrns-ser.h"
#include "scheme/bgvrns/bgvrns-ser.h"
#include "scheme/ckksrns/ckksrns-ser.h"

using namespace lbcrypto;

namespace heip {

namespace {

// OpenFHE has process-global mutable state that isn't internally
// synchronized: at minimum the CryptoContextFactory's context cache, the
// EvalMultKey/EvalAutomorphismKey registries, and (going by observed
// symptoms) something in the noise-sampling path shared across
// CryptoContext instances. Concurrent use of *any* HeContext from
// multiple threads was observed to both segfault (registry corruption)
// and, once the registry accesses alone were guarded, silently corrupt
// key/ciphertext material (CKKS decode started failing OpenFHE's own
// "approximation error too high" sanity check — a smoking gun for
// corrupted noise sampling, not just a bad map lookup).
//
// Rather than chase every unsynchronized global inside a third-party
// library with no documented thread-safety contract, every operation
// here that touches a CryptoContext at all takes this one process-wide
// lock. That makes heip-ffi correct by construction at the cost of
// intra-process parallelism: concurrent "experiments" (a future GUI
// feature) should run as separate OS processes, not threads, until/unless
// OpenFHE documents which internals are actually safe to share.
std::mutex& global_registry_mutex() {
    static std::mutex m;
    return m;
}

SecurityLevel to_security_level(uint32_t bits) {
    switch (bits) {
        case 128:
            return HEStd_128_classic;
        case 192:
            return HEStd_192_classic;
        case 256:
            return HEStd_256_classic;
        default:
            throw std::runtime_error(
                "unsupported security_level (expected 128, 192, or 256)");
    }
}

rust::Vec<uint8_t> to_rust_bytes(const std::string& s) {
    rust::Vec<uint8_t> out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(c);
    }
    return out;
}

std::istringstream to_input_stream(rust::Slice<const uint8_t> bytes) {
    std::string s(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    return std::istringstream(s, std::ios::binary);
}

}  // namespace

HeCiphertext::HeCiphertext(Ciphertext<DCRTPoly> ct) : inner(std::move(ct)) {}

HeContext::HeContext(CryptoContext<DCRTPoly> cc, SchemeTag scheme, uint32_t multDepth)
    : cc_(std::move(cc)), scheme_(scheme), multDepth_(multDepth) {}

HeContext::~HeContext() {
    if (!hasPublicKey_) {
        return;
    }
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    const std::string& tag = keys_.publicKey->GetKeyTag();
    if (hasEvalMultKey_) {
        CryptoContextImpl<DCRTPoly>::ClearEvalMultKeys(tag);
    }
    if (hasEvalSumKey_ || hasRotationKeys_) {
        CryptoContextImpl<DCRTPoly>::ClearEvalAutomorphismKeys(tag);
    }
}

void HeContext::require_public_key() const {
    if (!hasPublicKey_) {
        throw std::runtime_error("HeContext: no public key; call key_gen() or load one first");
    }
}

void HeContext::require_secret_key() const {
    if (!hasSecretKey_) {
        throw std::runtime_error("HeContext: no secret key; call key_gen() or load one first");
    }
}

void HeContext::require_eval_mult_key() const {
    if (!hasEvalMultKey_) {
        throw std::runtime_error("HeContext: no eval-mult key; call key_gen() or load one first");
    }
}

void HeContext::require_eval_sum_key() const {
    if (!hasEvalSumKey_) {
        throw std::runtime_error("HeContext: no eval-sum key; call key_gen() first");
    }
}

void HeContext::require_rotation_keys() const {
    if (!hasRotationKeys_) {
        throw std::runtime_error("HeContext: no rotation keys; call gen_rotation_keys() or load some first");
    }
}

// EvalSumKeyGen and EvalRotateKeyGen both register into the *same*
// process-global "eval automorphism key" registry for this context's key
// tag (see ClearEvalAutomorphismKeys in the destructor, which clears both
// under one call) — so `SerializeEvalAutomorphismKey` below serializes
// whichever of the two (or both) actually exist. Gating that serialize
// call on `hasRotationKeys_` alone (i.e. only after an explicit
// gen_rotation_keys() call) would incorrectly report "nothing to
// serialize" for a context that only ever called key_gen(), even though
// its eval-sum key is sitting right there in the same registry entry.
void HeContext::require_automorphism_keys() const {
    if (!hasRotationKeys_ && !hasEvalSumKey_) {
        throw std::runtime_error("HeContext: no rotation or eval-sum keys; call key_gen() and/or gen_rotation_keys() first");
    }
}

void HeContext::require_bootstrap() const {
    if (!hasBootstrap_) {
        throw std::runtime_error("HeContext: bootstrapping not enabled; call enable_bootstrap() first");
    }
}

void HeContext::key_gen() {
    std::lock_guard<std::mutex> lock(global_registry_mutex());

    keys_ = cc_->KeyGen();
    if (!keys_.good()) {
        throw std::runtime_error("HeContext: key generation failed");
    }
    hasPublicKey_ = true;
    hasSecretKey_ = true;

    cc_->EvalMultKeyGen(keys_.secretKey);
    hasEvalMultKey_ = true;

    cc_->EvalSumKeyGen(keys_.secretKey);
    hasEvalSumKey_ = true;

    if (needsBootstrapKeyGen_) {
        cc_->EvalBootstrapKeyGen(keys_.secretKey, bootstrapSlots_);
        hasBootstrap_ = true;
    }
}

void HeContext::gen_rotation_keys(rust::Slice<const int32_t> indices) {
    require_secret_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::vector<int32_t> idx(indices.begin(), indices.end());
    cc_->EvalRotateKeyGen(keys_.secretKey, idx);
    hasRotationKeys_ = true;
}

uint8_t HeContext::scheme_id() const {
    return static_cast<uint8_t>(scheme_);
}

uint32_t HeContext::ring_dimension() const {
    return static_cast<uint32_t>(cc_->GetRingDimension());
}

uint32_t HeContext::mult_depth() const {
    return multDepth_;
}

std::unique_ptr<HeCiphertext> HeContext::encrypt_real(rust::Slice<const double> values) const {
    require_public_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::vector<double> v(values.begin(), values.end());
    Plaintext pt = cc_->MakeCKKSPackedPlaintext(v);
    auto ct = cc_->Encrypt(keys_.publicKey, pt);
    return std::make_unique<HeCiphertext>(std::move(ct));
}

std::unique_ptr<HeCiphertext> HeContext::encrypt_int(rust::Slice<const int64_t> values) const {
    require_public_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::vector<int64_t> v(values.begin(), values.end());
    Plaintext pt = cc_->MakePackedPlaintext(v);
    auto ct = cc_->Encrypt(keys_.publicKey, pt);
    return std::make_unique<HeCiphertext>(std::move(ct));
}

rust::Vec<double> HeContext::decrypt_real(const HeCiphertext& ct, size_t length) const {
    require_secret_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    Plaintext result;
    cc_->Decrypt(keys_.secretKey, ct.inner, &result);
    result->SetLength(length);
    const auto& values = result->GetRealPackedValue();
    rust::Vec<double> out;
    out.reserve(values.size());
    for (double d : values) {
        out.push_back(d);
    }
    return out;
}

rust::Vec<int64_t> HeContext::decrypt_int(const HeCiphertext& ct, size_t length) const {
    require_secret_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    Plaintext result;
    cc_->Decrypt(keys_.secretKey, ct.inner, &result);
    result->SetLength(length);
    const auto& values = result->GetPackedValue();
    rust::Vec<int64_t> out;
    out.reserve(values.size());
    for (int64_t v : values) {
        out.push_back(v);
    }
    return out;
}

std::unique_ptr<HeCiphertext> HeContext::add(const HeCiphertext& a, const HeCiphertext& b) const {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalAdd(a.inner, b.inner));
}

std::unique_ptr<HeCiphertext> HeContext::sub(const HeCiphertext& a, const HeCiphertext& b) const {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalSub(a.inner, b.inner));
}

std::unique_ptr<HeCiphertext> HeContext::mul(const HeCiphertext& a, const HeCiphertext& b) const {
    require_eval_mult_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalMult(a.inner, b.inner));
}

std::unique_ptr<HeCiphertext> HeContext::mul_scalar_real(const HeCiphertext& a, double scalar) const {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalMult(a.inner, scalar));
}

std::unique_ptr<HeCiphertext> HeContext::mul_scalar_int(const HeCiphertext& a, int64_t scalar) const {
    // CryptoContextImpl::EvalMult has no plain-integer-scalar overload
    // (only ciphertext x ciphertext, ciphertext x plaintext, and
    // ciphertext x double/complex<double>, the last of which BFV/BGV
    // don't implement). Broadcast the scalar into a packed plaintext of
    // matching capacity and multiply ciphertext x plaintext instead.
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    usint slots = cc_->GetEncodingParams()->GetBatchSize();
    std::vector<int64_t> broadcast(slots, scalar);
    Plaintext pt = cc_->MakePackedPlaintext(broadcast);
    return std::make_unique<HeCiphertext>(cc_->EvalMult(a.inner, pt));
}

std::unique_ptr<HeCiphertext> HeContext::rotate(const HeCiphertext& a, int32_t index) const {
    require_rotation_keys();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalRotate(a.inner, index));
}

std::unique_ptr<HeCiphertext> HeContext::dot_product(const HeCiphertext& a, const HeCiphertext& b) const {
    require_eval_mult_key();
    require_eval_sum_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    usint slots = cc_->GetEncodingParams()->GetBatchSize();
    return std::make_unique<HeCiphertext>(cc_->EvalInnerProduct(a.inner, b.inner, slots));
}

std::unique_ptr<HeCiphertext> HeContext::bootstrap(const HeCiphertext& a) const {
    require_bootstrap();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalBootstrap(a.inner));
}

rust::Vec<uint8_t> HeContext::serialize_context() const {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    Serial::Serialize(cc_, ss, SerType::BINARY);
    return to_rust_bytes(ss.str());
}

rust::Vec<uint8_t> HeContext::serialize_public_key() const {
    require_public_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    Serial::Serialize(keys_.publicKey, ss, SerType::BINARY);
    return to_rust_bytes(ss.str());
}

rust::Vec<uint8_t> HeContext::serialize_secret_key() const {
    require_secret_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    Serial::Serialize(keys_.secretKey, ss, SerType::BINARY);
    return to_rust_bytes(ss.str());
}

rust::Vec<uint8_t> HeContext::serialize_eval_mult_key() const {
    require_eval_mult_key();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    if (!CryptoContextImpl<DCRTPoly>::SerializeEvalMultKey(ss, SerType::BINARY, keys_.publicKey->GetKeyTag())) {
        throw std::runtime_error("HeContext: failed to serialize eval-mult key");
    }
    return to_rust_bytes(ss.str());
}

rust::Vec<uint8_t> HeContext::serialize_eval_rotation_keys() const {
    require_automorphism_keys();
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    if (!CryptoContextImpl<DCRTPoly>::SerializeEvalAutomorphismKey(ss, SerType::BINARY, keys_.publicKey->GetKeyTag())) {
        throw std::runtime_error("HeContext: failed to serialize rotation keys");
    }
    return to_rust_bytes(ss.str());
}

std::unique_ptr<HeContext> make_ckks_context(uint32_t mult_depth,
                                              uint32_t scale_mod_size,
                                              uint32_t batch_size,
                                              uint32_t security_level,
                                              uint32_t ring_dim) {
    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(mult_depth);
    parameters.SetScalingModSize(scale_mod_size);
    parameters.SetBatchSize(batch_size);
    if (ring_dim > 0) {
        parameters.SetRingDim(ring_dim);
        parameters.SetSecurityLevel(HEStd_NotSet);
    } else {
        parameters.SetSecurityLevel(to_security_level(security_level));
    }

    CryptoContext<DCRTPoly> cc;
    {
        std::lock_guard<std::mutex> lock(global_registry_mutex());
        cc = GenCryptoContext(parameters);
    }
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    return std::make_unique<HeContext>(cc, SchemeTag::Ckks, mult_depth);
}

std::unique_ptr<HeContext> make_ckks_bootstrap_context(uint32_t levels_available_after_bootstrap,
                                                         rust::Slice<const uint32_t> level_budget,
                                                         uint32_t security_level,
                                                         uint32_t ring_dim) {
    if (level_budget.size() != 2) {
        throw std::runtime_error("level_budget must have exactly 2 entries [encode, decode]");
    }
    std::vector<uint32_t> budget(level_budget.begin(), level_budget.end());
    SecretKeyDist secretKeyDist = UNIFORM_TERNARY;

    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetSecretKeyDist(secretKeyDist);
    if (ring_dim > 0) {
        parameters.SetRingDim(ring_dim);
        parameters.SetSecurityLevel(HEStd_NotSet);
    } else {
        parameters.SetSecurityLevel(to_security_level(security_level));
    }
    parameters.SetScalingModSize(59);
    parameters.SetScalingTechnique(FLEXIBLEAUTO);
    parameters.SetFirstModSize(60);

    uint32_t depth = levels_available_after_bootstrap + FHECKKSRNS::GetBootstrapDepth(budget, secretKeyDist);
    parameters.SetMultiplicativeDepth(depth);

    CryptoContext<DCRTPoly> cc;
    {
        std::lock_guard<std::mutex> lock(global_registry_mutex());
        cc = GenCryptoContext(parameters);
    }
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);
    cc->Enable(FHE);

    uint32_t numSlots = cc->GetRingDimension() / 2;
    {
        std::lock_guard<std::mutex> lock(global_registry_mutex());
        cc->EvalBootstrapSetup(budget, {0, 0}, numSlots);
    }

    auto ctx = std::make_unique<HeContext>(cc, SchemeTag::Ckks, depth);
    ctx->bootstrapSlots_ = numSlots;
    ctx->needsBootstrapKeyGen_ = true;
    return ctx;
}

std::unique_ptr<HeContext> make_bfv_context(uint64_t plaintext_modulus,
                                             uint32_t mult_depth,
                                             uint32_t security_level,
                                             uint32_t ring_dim) {
    CCParams<CryptoContextBFVRNS> parameters;
    parameters.SetPlaintextModulus(plaintext_modulus);
    parameters.SetMultiplicativeDepth(mult_depth);
    if (ring_dim > 0) {
        parameters.SetRingDim(ring_dim);
        parameters.SetSecurityLevel(HEStd_NotSet);
    } else {
        parameters.SetSecurityLevel(to_security_level(security_level));
    }

    CryptoContext<DCRTPoly> cc;
    {
        std::lock_guard<std::mutex> lock(global_registry_mutex());
        cc = GenCryptoContext(parameters);
    }
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    return std::make_unique<HeContext>(cc, SchemeTag::Bfv, mult_depth);
}

std::unique_ptr<HeContext> make_bgv_context(uint64_t plaintext_modulus,
                                             uint32_t mult_depth,
                                             uint32_t security_level,
                                             uint32_t ring_dim) {
    CCParams<CryptoContextBGVRNS> parameters;
    parameters.SetPlaintextModulus(plaintext_modulus);
    parameters.SetMultiplicativeDepth(mult_depth);
    if (ring_dim > 0) {
        parameters.SetRingDim(ring_dim);
        parameters.SetSecurityLevel(HEStd_NotSet);
    } else {
        parameters.SetSecurityLevel(to_security_level(security_level));
    }

    CryptoContext<DCRTPoly> cc;
    {
        std::lock_guard<std::mutex> lock(global_registry_mutex());
        cc = GenCryptoContext(parameters);
    }
    cc->Enable(PKE);
    cc->Enable(KEYSWITCH);
    cc->Enable(LEVELEDSHE);
    cc->Enable(ADVANCEDSHE);

    return std::make_unique<HeContext>(cc, SchemeTag::Bgv, mult_depth);
}

std::unique_ptr<HeContext> deserialize_context_bundle(rust::Slice<const uint8_t> context_bytes,
                                                        rust::Slice<const uint8_t> public_key_bytes,
                                                        rust::Slice<const uint8_t> secret_key_bytes,
                                                        rust::Slice<const uint8_t> eval_mult_key_bytes,
                                                        rust::Slice<const uint8_t> eval_rotation_key_bytes,
                                                        uint8_t scheme_id,
                                                        uint32_t mult_depth) {
    std::lock_guard<std::mutex> lock(global_registry_mutex());

    CryptoContext<DCRTPoly> cc;
    {
        auto iss = to_input_stream(context_bytes);
        Serial::Deserialize(cc, iss, SerType::BINARY);
    }

    auto ctx = std::make_unique<HeContext>(cc, static_cast<SchemeTag>(scheme_id), mult_depth);

    if (public_key_bytes.size() > 0) {
        auto iss = to_input_stream(public_key_bytes);
        Serial::Deserialize(ctx->keys_.publicKey, iss, SerType::BINARY);
        ctx->hasPublicKey_ = true;
    }
    if (secret_key_bytes.size() > 0) {
        auto iss = to_input_stream(secret_key_bytes);
        Serial::Deserialize(ctx->keys_.secretKey, iss, SerType::BINARY);
        ctx->hasSecretKey_ = true;
    }
    if (eval_mult_key_bytes.size() > 0) {
        auto iss = to_input_stream(eval_mult_key_bytes);
        if (!CryptoContextImpl<DCRTPoly>::DeserializeEvalMultKey(iss, SerType::BINARY)) {
            throw std::runtime_error("HeContext: failed to deserialize eval-mult key");
        }
        ctx->hasEvalMultKey_ = true;
    }
    if (eval_rotation_key_bytes.size() > 0) {
        auto iss = to_input_stream(eval_rotation_key_bytes);
        if (!CryptoContextImpl<DCRTPoly>::DeserializeEvalAutomorphismKey(iss, SerType::BINARY)) {
            throw std::runtime_error("HeContext: failed to deserialize rotation/eval-sum keys");
        }
        // The blob may hold eval-sum keys, rotation keys, or both (see
        // require_automorphism_keys()) with no cheap way to tell which
        // from here, so mark both present. Worst case a specific
        // requested rotation index turns out not to actually be in the
        // deserialized set and OpenFHE itself throws at that point —
        // heip-ffi doesn't validate individual indices either way, only
        // "were any keys ever generated/loaded".
        ctx->hasRotationKeys_ = true;
        ctx->hasEvalSumKey_ = true;
    }

    return ctx;
}

uint32_t ciphertext_level(const HeCiphertext& ct) {
    return static_cast<uint32_t>(ct.inner->GetLevel());
}

size_t ciphertext_serialized_size(const HeCiphertext& ct) {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    Serial::Serialize(ct.inner, ss, SerType::BINARY);
    return ss.str().size();
}

rust::Vec<uint8_t> serialize_ciphertext(const HeCiphertext& ct) {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    std::stringstream ss;
    Serial::Serialize(ct.inner, ss, SerType::BINARY);
    return to_rust_bytes(ss.str());
}

std::unique_ptr<HeCiphertext> deserialize_ciphertext(rust::Slice<const uint8_t> bytes) {
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    Ciphertext<DCRTPoly> ct;
    auto iss = to_input_stream(bytes);
    Serial::Deserialize(ct, iss, SerType::BINARY);
    return std::make_unique<HeCiphertext>(std::move(ct));
}

}  // namespace heip
