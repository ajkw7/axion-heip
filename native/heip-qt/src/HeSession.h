#pragma once

// Minimal native C++ CKKS session, independent of heip-ffi/heip-core.
//
// Why this duplicates a slice of heip-ffi/cpp/shim.{h,cpp} instead of
// reusing it directly: shim.h's public methods take rust::Slice/rust::Vec
// (cxx's bridge types), which only exist because cxx-build generates
// rust/cxx.h into a Cargo OUT_DIR at Rust build time. Linking that header
// into a standalone Qt/CMake app would mean either vendoring cxx's
// generated header outside Cargo's control or shelling out to `cxxbridge`
// from CMake — both fragile, and both would make a "pure C++, no Rust
// toolchain required" app depend on one anyway. A ~150-line native
// std::vector-based session for the CKKS operations this inspector
// actually demonstrates is the smaller, more honest surface. If this
// grows into a real second front-end rather than a demo/inspector, the
// right fix is extracting a cxx-free "core" C++ interface that both
// shim.h and this file wrap — not maintaining two divergent copies
// forever.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "openfhe.h"

namespace heipqt {

enum class Preset {
    FastDemo,
    Balanced,
    DeepCircuit,
    HighSecurity,
};

const char* presetName(Preset p);
const char* presetDescription(Preset p);

struct CkksPresetParams {
    uint32_t multDepth;
    uint32_t scaleModSize;
    uint32_t batchSize;
    uint32_t securityBits;
};

// Mirrors heip_core::Preset::ckks() (crates/heip-core/src/context.rs) —
// kept numerically in sync intentionally so the same preset name means
// the same parameters in both front-ends. If you change one, change both.
CkksPresetParams ckksParamsFor(Preset p);

struct ContextEstimate {
    uint32_t ringDimension;
    uint32_t multDepth;
    uint32_t securityBits;
    uint64_t estimatedCiphertextBytes;
};

// A single CKKS context plus its key pair. Not thread-safe on its own —
// see heip-ffi's shim.cpp for why (OpenFHE's own global registries), and
// serialize access externally (e.g. from one Qt worker thread at a time)
// if you reuse this pattern elsewhere.
class HeSession {
public:
    explicit HeSession(Preset preset);

    void keyGen();

    ContextEstimate estimate() const;

    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> encrypt(const std::vector<double>& values);
    std::vector<double> decrypt(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct, size_t length) const;

    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> add(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& a,
                                                  const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& b) const;
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> mul(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& a,
                                                  const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& b) const;
    lbcrypto::Ciphertext<lbcrypto::DCRTPoly> dotProduct(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& a,
                                                         const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& b) const;

    uint32_t level(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct) const;
    size_t serializedSize(const lbcrypto::Ciphertext<lbcrypto::DCRTPoly>& ct) const;

private:
    Preset preset_;
    uint32_t multDepth_;
    lbcrypto::CryptoContext<lbcrypto::DCRTPoly> cc_;
    lbcrypto::KeyPair<lbcrypto::DCRTPoly> keys_;
    bool hasKeys_ = false;

    void requireKeys() const;
};

}  // namespace heipqt
