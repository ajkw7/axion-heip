#include "HeSession.h"

#include <mutex>
#include <stdexcept>

#include "ciphertext-ser.h"

using namespace lbcrypto;

namespace heipqt {

namespace {

// Same rationale as heip-ffi/cpp/shim.cpp's global_registry_mutex(): none
// of OpenFHE's process-global state (CryptoContextFactory's cache, the
// EvalMultKey/EvalAutomorphismKey registries, noise sampling) is
// internally synchronized, and this was empirically confirmed to corrupt
// under concurrent access from multiple threads. If this inspector grows
// a background worker thread (recommended — CKKS ops here take tens to
// hundreds of ms and will otherwise freeze the UI), route all HeSession
// calls through this same lock, exactly as the Rust/Slint front-end does.
std::mutex& globalRegistryMutex() {
    static std::mutex m;
    return m;
}

}  // namespace

const char* presetName(Preset p) {
    switch (p) {
        case Preset::FastDemo:
            return "FastDemo";
        case Preset::Balanced:
            return "Balanced";
        case Preset::DeepCircuit:
            return "DeepCircuit";
        case Preset::HighSecurity:
            return "HighSecurity";
    }
    return "Unknown";
}

const char* presetDescription(Preset p) {
    switch (p) {
        case Preset::FastDemo:
            return "smallest workable params, depth 1, for quick demos and tests";
        case Preset::Balanced:
            return "general-purpose default: depth 3 at 128-bit security";
        case Preset::DeepCircuit:
            return "depth 10 at 128-bit security, for deeper circuits like small ML inference";
        case Preset::HighSecurity:
            return "Balanced's depth 3 at 256-bit security";
    }
    return "";
}

CkksPresetParams ckksParamsFor(Preset p) {
    switch (p) {
        case Preset::FastDemo:
            return {1, 40, 8, 128};
        case Preset::Balanced:
            return {3, 50, 16, 128};
        case Preset::DeepCircuit:
            return {10, 50, 16, 128};
        case Preset::HighSecurity:
            return {3, 50, 16, 256};
    }
    return {3, 50, 16, 128};
}

namespace {

SecurityLevel toSecurityLevel(uint32_t bits) {
    switch (bits) {
        case 128:
            return HEStd_128_classic;
        case 192:
            return HEStd_192_classic;
        case 256:
            return HEStd_256_classic;
        default:
            throw std::runtime_error("unsupported security level");
    }
}

}  // namespace

HeSession::HeSession(Preset preset) : preset_(preset) {
    const CkksPresetParams p = ckksParamsFor(preset);
    multDepth_ = p.multDepth;

    CCParams<CryptoContextCKKSRNS> parameters;
    parameters.SetMultiplicativeDepth(p.multDepth);
    parameters.SetScalingModSize(p.scaleModSize);
    parameters.SetBatchSize(p.batchSize);
    parameters.SetSecurityLevel(toSecurityLevel(p.securityBits));

    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    cc_ = GenCryptoContext(parameters);
    cc_->Enable(PKE);
    cc_->Enable(KEYSWITCH);
    cc_->Enable(LEVELEDSHE);
    cc_->Enable(ADVANCEDSHE);
}

void HeSession::requireKeys() const {
    if (!hasKeys_) {
        throw std::runtime_error("HeSession: call keyGen() first");
    }
}

void HeSession::keyGen() {
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    keys_ = cc_->KeyGen();
    if (!keys_.good()) {
        throw std::runtime_error("HeSession: key generation failed");
    }
    cc_->EvalMultKeyGen(keys_.secretKey);
    cc_->EvalSumKeyGen(keys_.secretKey);
    hasKeys_ = true;
}

ContextEstimate HeSession::estimate() const {
    const uint32_t ringDim = static_cast<uint32_t>(cc_->GetRingDimension());
    const uint64_t limbs = static_cast<uint64_t>(multDepth_) + 2;
    const CkksPresetParams p = ckksParamsFor(preset_);
    return ContextEstimate{
        ringDim,
        multDepth_,
        p.securityBits,
        2ULL * ringDim * limbs * 8ULL,
    };
}

Ciphertext<DCRTPoly> HeSession::encrypt(const std::vector<double>& values) {
    requireKeys();
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    Plaintext pt = cc_->MakeCKKSPackedPlaintext(values);
    return cc_->Encrypt(keys_.publicKey, pt);
}

std::vector<double> HeSession::decrypt(const Ciphertext<DCRTPoly>& ct, size_t length) const {
    requireKeys();
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    Plaintext result;
    cc_->Decrypt(keys_.secretKey, ct, &result);
    result->SetLength(length);
    return result->GetRealPackedValue();
}

Ciphertext<DCRTPoly> HeSession::add(const Ciphertext<DCRTPoly>& a, const Ciphertext<DCRTPoly>& b) const {
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    return cc_->EvalAdd(a, b);
}

Ciphertext<DCRTPoly> HeSession::mul(const Ciphertext<DCRTPoly>& a, const Ciphertext<DCRTPoly>& b) const {
    requireKeys();
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    return cc_->EvalMult(a, b);
}

Ciphertext<DCRTPoly> HeSession::dotProduct(const Ciphertext<DCRTPoly>& a, const Ciphertext<DCRTPoly>& b) const {
    requireKeys();
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    const usint slots = cc_->GetEncodingParams()->GetBatchSize();
    return cc_->EvalInnerProduct(a, b, slots);
}

uint32_t HeSession::level(const Ciphertext<DCRTPoly>& ct) const {
    return static_cast<uint32_t>(ct->GetLevel());
}

size_t HeSession::serializedSize(const Ciphertext<DCRTPoly>& ct) const {
    std::lock_guard<std::mutex> lock(globalRegistryMutex());
    std::stringstream ss;
    Serial::Serialize(ct, ss, SerType::BINARY);
    return ss.str().size();
}

}  // namespace heipqt
