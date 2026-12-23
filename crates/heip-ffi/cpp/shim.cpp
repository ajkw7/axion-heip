#include "shim.h"

#include <atomic>
#include <algorithm>
#include <cmath>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "utils/serial.h"

// Before the *-ser.h headers, which register OpenFHE's types for the archives
// known by then.
#include "bounded_archive.h"

// Every serialized key and ciphertext embeds a context, and OpenFHE follows
// the pointers inside it while it is still loading, so a check on the finished
// object would come too late. These replace OpenFHE's own load() for the
// archive this file loads everything with: the same fields in the same order as
// for the binary format, plus the missing checks.
// They must be declared before the *-ser.h headers instantiate the originals.
namespace lbcrypto {
template <>
template <>
void CryptoParametersBase<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
template <>
void CryptoParametersRNS::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
template <>
template <>
void CryptoContextImpl<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
template <>
template <>
void CryptoObject<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
}  // namespace lbcrypto
namespace intnat {
template <>
template <>
void NativeVectorT<NativeInteger>::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
}  // namespace intnat
namespace bigintdyn {
template <>
template <>
void BigInteger::load(heip::BoundedInputArchive& ar, std::uint32_t const version);
}  // namespace bigintdyn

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

void require(bool ok, const char* message) {
    if (!ok) {
        throw std::runtime_error(message);
    }
}

using RingParams = DCRTPoly::Params;
using TowerParams = RingParams::ILNativeParams;
using Towers = std::vector<std::shared_ptr<TowerParams>>;

bool same_tower(const std::shared_ptr<TowerParams>& given, const TowerParams& expected) {
    return given && given->GetRingDimension() == expected.GetRingDimension() &&
           given->GetCyclotomicOrder() == expected.GetCyclotomicOrder() &&
           given->GetModulus() == expected.GetModulus() && given->GetRootOfUnity() == expected.GetRootOfUnity();
}

bool known_format(Format format) {
    return format == Format::EVALUATION || format == Format::COEFFICIENT;
}

uint64_t mul_mod(uint64_t a, uint64_t b, uint64_t modulus) {
    __extension__ using Wide = unsigned __int128;
    return static_cast<uint64_t>(static_cast<Wide>(a) * b % modulus);
}

uint64_t pow_mod(uint64_t base, uint64_t exponent, uint64_t modulus) {
    uint64_t result = 1 % modulus;
    for (base %= modulus; exponent > 0; exponent >>= 1) {
        if (exponent & 1) {
            result = mul_mod(result, base, modulus);
        }
        base = mul_mod(base, base, modulus);
    }
    return result;
}

// Miller-Rabin. With these bases it is exact for every 64-bit number, so
// nobody can prepare a number that only looks prime.
bool is_prime(uint64_t n) {
    constexpr uint64_t bases[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37};
    if (n < 2) {
        return false;
    }
    for (const uint64_t p : bases) {
        if (n % p == 0) {
            return n == p;
        }
    }
    uint64_t odd = n - 1;
    int twos = 0;
    for (; (odd & 1) == 0; odd >>= 1) {
        ++twos;
    }
    for (const uint64_t base : bases) {
        uint64_t x = pow_mod(base, odd, n);
        bool passes = x == 1 || x == n - 1;
        for (int i = 1; i < twos && !passes; ++i) {
            x = mul_mod(x, x, n);
            passes = x == n - 1;
        }
        if (!passes) {
            return false;
        }
    }
    return true;
}

// Of all roots of unity with the right order, OpenFHE always takes the smallest.
// It keeps its tables for the whole process under the modulus alone, so another
// root in loaded data would spoil the calculations of every later context with
// that modulus. `ring` is a power of 2, and `root` has the order 2 * ring.
bool is_smallest_root(const NativeInteger& root, const NativeInteger& modulus, uint64_t ring) {
    const NativeInteger square = root.ModMul(root, modulus);
    const NativeInteger precomputed = square.PrepModMulConst(modulus);
    NativeInteger other = root;
    for (uint64_t i = 1; i < ring; ++i) {
        other = other.ModMulFastConst(square, modulus, precomputed);
        if (other < root) {
            return false;
        }
    }
    return true;
}

// OpenFHE's calculations need moduli that are different primes, each with a
// root of unity that has exactly the order of the ring. `ring` is a power of 2.
bool usable_moduli(const RingParams& params, uint64_t ring) {
    // OpenFHE makes moduli of up to 60 bits, and its arithmetic needs some of
    // the other bits of a word.
    constexpr uint64_t too_large = uint64_t{1} << 61;
    std::set<uint64_t> seen;
    DCRTPoly::Integer product(1);
    for (const auto& tower : params.GetParams()) {
        const uint64_t modulus = tower->GetModulus().ConvertToInt<uint64_t>();
        const uint64_t root = tower->GetRootOfUnity().ConvertToInt<uint64_t>();
        if (modulus >= too_large || !seen.insert(modulus).second || (modulus - 1) % (2 * ring) != 0 ||
            !is_prime(modulus) || root >= modulus || pow_mod(root, ring, modulus) != modulus - 1 ||
            !is_smallest_root(tower->GetRootOfUnity(), tower->GetModulus(), ring)) {
            return false;
        }
        product *= DCRTPoly::Integer(modulus);
    }
    return params.GetModulus() == product;
}

Towers first_towers(const std::shared_ptr<RingParams>& params, size_t count) {
    require(params != nullptr && count >= 1 && count <= params->GetParams().size(),
            "deserialize: wrong number of polynomial towers");
    const auto& all = params->GetParams();
    return Towers(all.begin(), all.begin() + static_cast<std::ptrdiff_t>(count));
}

// OpenFHE indexes the towers and coefficients of a polynomial without checking
// that they are there, and divides by the moduli stored next to them.
void check_poly(const DCRTPoly& poly, const Towers& expected) {
    const char* const message = "deserialize: polynomial data does not match the context";
    const auto& params = poly.GetParams();
    const auto& towers = poly.GetAllElements();
    require(params && known_format(poly.GetFormat()) && !expected.empty() && towers.size() == expected.size() &&
                params->GetParams().size() == expected.size(),
            message);
    DCRTPoly::Integer modulus(1);
    for (size_t i = 0; i < expected.size(); ++i) {
        const auto& tower = towers[i];
        require(same_tower(params->GetParams()[i], *expected[i]) && same_tower(tower.GetParams(), *expected[i]) &&
                    known_format(tower.GetFormat()) && !tower.IsEmpty(),
                message);
        require(tower.GetValues().GetLength() == expected[i]->GetRingDimension() &&
                    tower.GetValues().GetModulus() == expected[i]->GetModulus(),
                message);
        // OpenFHE's arithmetic assumes reduced coefficients.
        const auto& values = tower.GetValues();
        bool reduced = true;
        for (size_t j = 0; j < values.GetLength(); ++j) {
            reduced = reduced && values[j] < values.GetModulus();
        }
        require(reduced, message);
        modulus *= DCRTPoly::Integer(expected[i]->GetModulus().ConvertToInt<BasicInteger>());
    }
    require(params->GetRingDimension() == expected[0]->GetRingDimension() &&
                params->GetCyclotomicOrder() == expected[0]->GetCyclotomicOrder() && params->GetModulus() == modulus,
            message);
}

std::shared_ptr<CryptoParametersRNS> rns_params(const CryptoContext<DCRTPoly>& cc) {
    auto params = std::dynamic_pointer_cast<CryptoParametersRNS>(cc->GetCryptoParameters());
    require(params != nullptr, "deserialize: unsupported context parameters");
    return params;
}

void check_scheme(const CryptoContext<DCRTPoly>& cc, SchemeTag scheme) {
    const auto params = cc->GetCryptoParameters();
    const auto impl = cc->GetScheme();
    bool ok = false;
    switch (scheme) {
        case SchemeTag::Ckks:
            ok = cc->getSchemeId() == CKKSRNS_SCHEME && std::dynamic_pointer_cast<CryptoParametersCKKSRNS>(params) &&
                 std::dynamic_pointer_cast<SchemeCKKSRNS>(impl);
            break;
        case SchemeTag::Bfv:
            ok = cc->getSchemeId() == BFVRNS_SCHEME && std::dynamic_pointer_cast<CryptoParametersBFVRNS>(params) &&
                 std::dynamic_pointer_cast<SchemeBFVRNS>(impl);
            break;
        case SchemeTag::Bgv:
            ok = cc->getSchemeId() == BGVRNS_SCHEME && std::dynamic_pointer_cast<CryptoParametersBGVRNS>(params) &&
                 std::dynamic_pointer_cast<SchemeBGVRNS>(impl);
            break;
    }
    require(ok, "deserialize: the context is not for the expected scheme");
}

void check_ciphertext(const Ciphertext<DCRTPoly>& ct) {
    const char* const message = "deserialize_ciphertext: not a complete ciphertext";
    // Every operation of HeContext relinearizes, so two elements is all there is.
    require(ct && ct->GetCryptoContext() && ct->GetElements().size() == 2, message);
    const auto params = rns_params(ct->GetCryptoContext());
    const auto& all_params = params->GetElementParams();
    const size_t all_towers = all_params->GetParams().size();
    const size_t towers = ct->GetElements()[0].GetNumOfElements();
    const Towers expected = first_towers(all_params, towers);
    for (const auto& element : ct->GetElements()) {
        check_poly(element, expected);
    }

    // Decoding and level matching trust these as sizes and loop counts.
    const uint32_t ring = all_params->GetRingDimension();
    const uint32_t slots = ct->GetSlots();
    require(ct->GetLevel() <= all_towers - towers && ct->GetNoiseScaleDeg() >= 1 && slots <= ring, message);
    if (ct->GetCryptoContext()->getSchemeId() == CKKSRNS_SCHEME) {
        require(ct->GetEncodingType() == CKKS_PACKED_ENCODING && slots >= 1 && slots <= ring / 2 &&
                    (slots & (slots - 1)) == 0,
                message);
    } else {
        require(ct->GetEncodingType() == PACKED_ENCODING, message);
    }
    // BFV counts multiplications here, of which its moduli don't tell the limit.
    const bool is_bfv = ct->GetCryptoContext()->getSchemeId() == BFVRNS_SCHEME;
    require(ct->GetNoiseScaleDeg() <= (is_bfv ? 1 << 16 : all_towers + 1), message);
    const auto metadata = ct->GetMetadataMap();
    require(metadata != nullptr, message);
    for (const auto& entry : *metadata) {
        require(entry.second != nullptr, message);
    }
}

void check_public_key(const PublicKey<DCRTPoly>& key, const CryptoContext<DCRTPoly>& cc) {
    const char* const message = "deserialize_context_bundle: the public key is incomplete or for another context";
    require(key && key->GetCryptoContext() == cc && !key->GetKeyTag().empty() && key->GetPublicElements().size() == 2,
            message);
    const auto params = rns_params(cc)->GetParamsPK();
    require(params != nullptr, message);
    const Towers expected = first_towers(params, params->GetParams().size());
    for (const auto& element : key->GetPublicElements()) {
        check_poly(element, expected);
    }
}

void check_secret_key(const PrivateKey<DCRTPoly>& key, const CryptoContext<DCRTPoly>& cc) {
    const char* const message = "deserialize_context_bundle: the secret key is incomplete or for another context";
    require(key && key->GetCryptoContext() == cc && !key->GetKeyTag().empty(), message);
    const auto params = rns_params(cc);
    const size_t towers = key->GetPrivateElement().GetNumOfElements();
    require(towers >= params->GetElementParams()->GetParams().size(), message);
    check_poly(key->GetPrivateElement(), first_towers(params->GetParamsPK(), towers));
}

void check_eval_key(const EvalKey<DCRTPoly>& key, const CryptoContext<DCRTPoly>& cc, const std::string& tag) {
    const char* const message = "deserialize_context_bundle: an evaluation key is incomplete or for another context";
    require(key && key->GetCryptoContext() == cc && key->GetKeyTag() == tag, message);
    const auto& a = key->GetAVector();
    const auto& b = key->GetBVector();
    require(!a.empty() && a.size() == b.size(), message);

    // A key covers the first towers of Q, for hybrid key switching followed by
    // all of P. It holds one pair of polynomials per digit.
    const auto params = rns_params(cc);
    const size_t towers = a[0].GetNumOfElements();
    Towers expected;
    if (params->GetKeySwitchTechnique() == HYBRID) {
        const auto params_p = params->GetParamsP();
        require(params_p != nullptr && towers > params_p->GetParams().size(), message);
        const auto& p = params_p->GetParams();
        const size_t q_towers = towers - p.size();
        expected = first_towers(params->GetElementParams(), q_towers);
        expected.insert(expected.end(), p.begin(), p.end());
        require(a.size() >= params->GetNumPartQl(static_cast<uint32_t>(q_towers)), message);
    } else {
        expected = first_towers(params->GetParamsPK(), towers);
    }
    for (size_t i = 0; i < a.size(); ++i) {
        check_poly(a[i], expected);
        check_poly(b[i], expected);
    }
}

// Clears memory through a volatile pointer: unlike a plain memset before a
// free, the compiler has to keep these writes.
void wipe(void* data, size_t size) {
    volatile unsigned char* bytes = static_cast<volatile unsigned char*>(data);
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = 0;
    }
    std::atomic_signal_fence(std::memory_order_seq_cst);
}

// Wipes every buffer it gives back, including the ones a stream or string
// outgrows along the way.
template <typename T>
struct WipingAllocator {
    using value_type = T;

    WipingAllocator() = default;
    template <typename U>
    WipingAllocator(const WipingAllocator<U>&) {}

    T* allocate(size_t count) {
        return std::allocator<T>().allocate(count);
    }
    void deallocate(T* data, size_t count) {
        wipe(data, count * sizeof(T));
        std::allocator<T>().deallocate(data, count);
    }

    template <typename U>
    bool operator==(const WipingAllocator<U>&) const {
        return true;
    }
    template <typename U>
    bool operator!=(const WipingAllocator<U>&) const {
        return false;
    }
};

using SecretString = std::basic_string<char, std::char_traits<char>, WipingAllocator<char>>;
using SecretOutputStream = std::basic_ostringstream<char, std::char_traits<char>, WipingAllocator<char>>;

template <typename String>
rust::Vec<uint8_t> to_rust_bytes(const String& s) {
    rust::Vec<uint8_t> out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        out.push_back(c);
    }
    return out;
}

// Reads straight from `bytes`, so no copy of a secret key is left behind.
template <typename T>
void load_from(rust::Slice<const uint8_t> bytes, T& object) {
    BoundedInputArchive archive(bytes.data(), bytes.size());
    archive(object);
}

// OpenFHE keeps every context it has ever loaded, with its tables, also those
// of data that is refused later. This drops the ones nobody else holds when a
// load ends, so that loading again and again doesn't use more and more memory.
// The global lock must be held for as long as this exists.
struct UnusedContextsDropped {
    UnusedContextsDropped() = default;
    UnusedContextsDropped(const UnusedContextsDropped&) = delete;
    UnusedContextsDropped& operator=(const UnusedContextsDropped&) = delete;

    ~UnusedContextsDropped() {
        // The list itself is not const, OpenFHE just has no function to change it.
        auto& all = const_cast<std::vector<CryptoContext<DCRTPoly>>&>(
            CryptoContextFactory<DCRTPoly>::GetAllContexts());
        all.erase(std::remove_if(all.begin(), all.end(), [](const auto& cc) { return cc.use_count() == 1; }),
                  all.end());
    }
};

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

// A deserialized ciphertext carries its own context, which need not be this
// one. OpenFHE assumes matching parameters in much of its arithmetic, so
// check before handing the ciphertext over.
void HeContext::require_own(const HeCiphertext& ct) const {
    if (ct.inner->GetCryptoContext() != cc_) {
        throw std::runtime_error("HeContext: ciphertext belongs to a different context");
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

uint32_t HeContext::batch_size() const {
    return static_cast<uint32_t>(cc_->GetEncodingParams()->GetBatchSize());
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
    require_own(ct);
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
    require_own(ct);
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

// OpenFHE counts BFV's multiplications in the scale degree, but its sums only
// have the count of the first operand.
std::unique_ptr<HeCiphertext> HeContext::sum(Ciphertext<DCRTPoly> result, const HeCiphertext& a,
                                             const HeCiphertext& b) const {
    if (scheme_ == SchemeTag::Bfv) {
        result->SetNoiseScaleDeg(std::max(a.inner->GetNoiseScaleDeg(), b.inner->GetNoiseScaleDeg()));
    }
    return std::make_unique<HeCiphertext>(std::move(result));
}

std::unique_ptr<HeCiphertext> HeContext::add(const HeCiphertext& a, const HeCiphertext& b) const {
    require_own(a);
    require_own(b);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return sum(cc_->EvalAdd(a.inner, b.inner), a, b);
}

std::unique_ptr<HeCiphertext> HeContext::sub(const HeCiphertext& a, const HeCiphertext& b) const {
    require_own(a);
    require_own(b);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return sum(cc_->EvalSub(a.inner, b.inner), a, b);
}

std::unique_ptr<HeCiphertext> HeContext::mul(const HeCiphertext& a, const HeCiphertext& b) const {
    require_eval_mult_key();
    require_own(a);
    require_own(b);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalMult(a.inner, b.inner));
}

std::unique_ptr<HeCiphertext> HeContext::mul_scalar_real(const HeCiphertext& a, double scalar) const {
    require_own(a);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalMult(a.inner, scalar));
}

std::unique_ptr<HeCiphertext> HeContext::mul_scalar_int(const HeCiphertext& a, int64_t scalar) const {
    // CryptoContextImpl::EvalMult has no plain-integer-scalar overload
    // (only ciphertext x ciphertext, ciphertext x plaintext, and
    // ciphertext x double/complex<double>, the last of which BFV/BGV
    // don't implement). Broadcast the scalar into a packed plaintext of
    // matching capacity and multiply ciphertext x plaintext instead.
    require_own(a);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    usint slots = cc_->GetEncodingParams()->GetBatchSize();
    std::vector<int64_t> broadcast(slots, scalar);
    Plaintext pt = cc_->MakePackedPlaintext(broadcast);
    auto result = cc_->EvalMult(a.inner, pt);
    if (scheme_ == SchemeTag::Bfv) {
        // OpenFHE doesn't count this, but the noise can grow about as much as
        // in a multiplication of two ciphertexts.
        result->SetNoiseScaleDeg(a.inner->GetNoiseScaleDeg() + 1);
    }
    return std::make_unique<HeCiphertext>(std::move(result));
}

std::unique_ptr<HeCiphertext> HeContext::rotate(const HeCiphertext& a, int32_t index) const {
    require_rotation_keys();
    require_own(a);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    return std::make_unique<HeCiphertext>(cc_->EvalRotate(a.inner, index));
}

std::unique_ptr<HeCiphertext> HeContext::dot_product(const HeCiphertext& a, const HeCiphertext& b) const {
    require_eval_mult_key();
    require_eval_sum_key();
    require_own(a);
    require_own(b);
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    usint slots = cc_->GetEncodingParams()->GetBatchSize();
    return std::make_unique<HeCiphertext>(cc_->EvalInnerProduct(a.inner, b.inner, slots));
}

std::unique_ptr<HeCiphertext> HeContext::bootstrap(const HeCiphertext& a) const {
    require_bootstrap();
    require_own(a);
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
    SecretOutputStream ss;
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
    require(scheme_id <= static_cast<uint8_t>(SchemeTag::Bgv), "deserialize_context_bundle: unknown scheme");
    const auto scheme = static_cast<SchemeTag>(scheme_id);

    // Declared before the lock, so that an exception releases the lock first:
    // the destructor of HeContext takes it again.
    std::unique_ptr<HeContext> ctx;
    std::lock_guard<std::mutex> lock(global_registry_mutex());
    const UnusedContextsDropped dropped;

    CryptoContext<DCRTPoly> cc;
    {
        // Serial::Deserialize for a context dereferences the result unchecked,
        // so read the pointer here and do its last step afterwards.
        CryptoContext<DCRTPoly> loaded;
        load_from(context_bytes, loaded);
        require(loaded != nullptr, "deserialize_context_bundle: the context is missing");
        cc = CryptoContextFactory<DCRTPoly>::GetFullContextByDeserializedContext(loaded);
    }
    check_scheme(cc, scheme);

    ctx = std::make_unique<HeContext>(cc, scheme, mult_depth);

    if (public_key_bytes.size() > 0) {
        PublicKey<DCRTPoly> key;
        load_from(public_key_bytes, key);
        check_public_key(key, cc);
        ctx->keys_.publicKey = std::move(key);
        ctx->hasPublicKey_ = true;
    } else {
        // Evaluation keys are registered, saved and freed under the public
        // key's tag.
        require(eval_mult_key_bytes.empty() && eval_rotation_key_bytes.empty(),
                "deserialize_context_bundle: evaluation keys need the public key they belong to");
    }
    if (secret_key_bytes.size() > 0) {
        PrivateKey<DCRTPoly> key;
        load_from(secret_key_bytes, key);
        check_secret_key(key, cc);
        require(!ctx->hasPublicKey_ || key->GetKeyTag() == ctx->keys_.publicKey->GetKeyTag(),
                "deserialize_context_bundle: the secret and public keys do not belong together");
        ctx->keys_.secretKey = std::move(key);
        ctx->hasSecretKey_ = true;
    }
    if (eval_mult_key_bytes.size() > 0) {
        // Not DeserializeEvalMultKey: it puts the keys into the process-wide
        // registry before anyone can look at them.
        std::map<std::string, std::vector<EvalKey<DCRTPoly>>> loaded;
        load_from(eval_mult_key_bytes, loaded);
        const std::string& tag = ctx->keys_.publicKey->GetKeyTag();
        const auto keys = loaded.find(tag);
        require(loaded.size() == 1 && keys != loaded.end() && !keys->second.empty(),
                "deserialize_context_bundle: the eval-mult key does not belong to the public key");
        for (const auto& key : keys->second) {
            check_eval_key(key, cc, tag);
        }
        CryptoContextImpl<DCRTPoly>::InsertEvalMultKey(keys->second, tag);
        ctx->hasEvalMultKey_ = true;
    }
    if (eval_rotation_key_bytes.size() > 0) {
        std::map<std::string, std::shared_ptr<std::map<uint32_t, EvalKey<DCRTPoly>>>> loaded;
        load_from(eval_rotation_key_bytes, loaded);
        const std::string& tag = ctx->keys_.publicKey->GetKeyTag();
        const auto keys = loaded.find(tag);
        require(loaded.size() == 1 && keys != loaded.end() && keys->second && !keys->second->empty(),
                "deserialize_context_bundle: the rotation keys do not belong to the public key");
        for (const auto& entry : *keys->second) {
            check_eval_key(entry.second, cc, tag);
        }
        CryptoContextImpl<DCRTPoly>::InsertEvalAutomorphismKey(keys->second, tag);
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
    const auto cc = ct.inner->GetCryptoContext();
    size_t level = ct.inner->GetLevel();
    // With FLEXIBLEAUTOEXT, a multiplication counts at once. Otherwise the level
    // only changes with the one after it, and until then the degree is higher.
    // BFV has no levels, just the degree.
    if (cc->getSchemeId() == BFVRNS_SCHEME || rns_params(cc)->GetScalingTechnique() != FLEXIBLEAUTOEXT) {
        level += ct.inner->GetNoiseScaleDeg() - 1;
    }
    return static_cast<uint32_t>(level);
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
    const UnusedContextsDropped dropped;
    Ciphertext<DCRTPoly> ct;
    load_from(bytes, ct);
    // The format can encode null pointers, missing polynomials and sizes that
    // contradict each other, and later use trusts all of them.
    check_ciphertext(ct);
    return std::make_unique<HeCiphertext>(std::move(ct));
}

}  // namespace heip

namespace lbcrypto {

template <>
template <>
void CryptoParametersBase<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        OPENFHE_THROW("serialized object version " + std::to_string(version) +
                      " is from a later version of the library");
    }
    ar.count_parameters();
    ar(::cereal::make_nvp("elp", m_params));
    ar(::cereal::make_nvp("enp", m_encodingParams));

    // The derived classes compute their tables from these as soon as this returns.
    // The data only says how large the tables get, so it can be tiny itself.
    // The largest standard ring dimension, 2^17, still leaves room for 128
    // towers, more than its security allows.
    constexpr uint64_t max_towers = 512;
    constexpr uint64_t max_coefficients = uint64_t{1} << 24;
    bool ok = m_params && m_encodingParams && !m_params->GetParams().empty();
    if (ok) {
        const uint32_t ring = m_params->GetRingDimension();
        const uint64_t towers = m_params->GetParams().size();
        ok = ring > 1 && ring <= (1u << 20) && towers <= max_towers && ring * towers <= max_coefficients &&
             m_encodingParams->GetBatchSize() <= ring && (ring & (ring - 1)) == 0 && m_params->GetCyclotomicOrder() == 2 * ring;
        for (const auto& tower : m_params->GetParams()) {
            ok = ok && tower && tower->GetRingDimension() == ring && tower->GetCyclotomicOrder() == 2 * ring &&
                 tower->GetModulus() > NativeInteger(1);
        }
        ok = ok && heip::usable_moduli(*m_params, ring);
    }
    if (!ok) {
        OPENFHE_THROW("the serialized context has missing or invalid parameters");
    }
}

template <>
void CryptoParametersRNS::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        OPENFHE_THROW("serialized object version " + std::to_string(version) +
                      " is from a later version of the library");
    }
    ar(cereal::base_class<CryptoParametersRLWE<DCRTPoly>>(this));
    ar(cereal::make_nvp("ks", m_ksTechnique));
    ar(cereal::make_nvp("rs", m_scalTechnique));
    ar(cereal::make_nvp("encs", m_encTechnique));
    ar(cereal::make_nvp("muls", m_multTechnique));
    ar(cereal::make_nvp("dnum", m_numPartQ));
    ar(cereal::make_nvp("ab", m_auxBits));
    ar(cereal::make_nvp("eb", m_extraBits));
    // OpenFHE makes this field optional, for data from before version 1.1.
    try {
        ar(cereal::make_nvp("ccl", m_MPIntBootCiphertextCompressionLevel));
    } catch (cereal::Exception&) {
        m_MPIntBootCiphertextCompressionLevel = CompressionLevel::SLACK;
    }
    ar(cereal::make_nvp("cd", m_compositeDegree));
    ar(cereal::make_nvp("rws", m_registerWordSize));
    ar(cereal::make_nvp("cdt", m_ckksDataType));

    // OpenFHE takes unknown settings for some other one in one place and for none
    // in the next, and then uses tables that it never made. Only BFV has no
    // rescaling, and only CKKS has composite scaling.
    const auto at_most = [](auto value, auto last) { return static_cast<uint32_t>(value) <= static_cast<uint32_t>(last); };
    const bool is_bfv = dynamic_cast<const CryptoParametersBFVRNS*>(this) != nullptr;
    const bool is_ckks = dynamic_cast<const CryptoParametersCKKSRNS*>(this) != nullptr;
    const bool known_scaling = is_bfv ? m_scalTechnique == NORESCALE
                                      : at_most(m_scalTechnique, is_ckks ? COMPOSITESCALINGMANUAL : FLEXIBLEAUTOEXT);
    if (!known_scaling || !at_most(m_encTechnique, EXTENDED) || !at_most(m_multTechnique, HPSPOVERQLEVELED) ||
        !at_most(m_secretKeyDist, HYBRID_TERNARY) || !at_most(m_PREMode, NOISE_FLOODING_HRA) ||
        !at_most(m_multipartyMode, NOISE_FLOODING_MULTIPARTY) || !at_most(m_executionMode, EXEC_NOISE_ESTIMATION) ||
        !at_most(m_decryptionNoiseMode, NOISE_FLOODING_DECRYPT) || m_digitSize > DCRT_MODULUS::MAX_SIZE) {
        OPENFHE_THROW("the serialized context has unknown settings");
    }

    // The tables computed next divide by the plaintext modulus, and use the
    // others to index the towers.
    const size_t towers = GetElementParams()->GetParams().size();
    const bool has_extra_tower = m_extraBits > 0 || m_scalTechnique == FLEXIBLEAUTOEXT;
    if (GetPlaintextModulus() == 0 || (m_ksTechnique != BV && m_ksTechnique != HYBRID) || m_compositeDegree < 1 ||
        m_compositeDegree > towers || (has_extra_tower && towers < 2)) {
        OPENFHE_THROW("the serialized context has contradictory parameters");
    }

    // For hybrid key switching, OpenFHE computes primes of `m_auxBits` bits, and
    // tables whose size grows with the number of digits times the square of the
    // number of towers. It makes at most 3 digits by itself.
    constexpr uint64_t max_table_size = uint64_t{1} << 20;
    if (m_ksTechnique == HYBRID && (m_numPartQ < 1 || m_numPartQ > towers || m_auxBits < DCRT_MODULUS::MIN_SIZE ||
                                    m_auxBits > DCRT_MODULUS::MAX_SIZE || m_numPartQ * towers * towers > max_table_size)) {
        OPENFHE_THROW("the serialized context has invalid key switching parameters");
    }
    // The width of the noise. Not a number passes OpenFHE's own check.
    if (!std::isfinite(m_distributionParameter) || m_distributionParameter <= 0 ||
        !std::isfinite(m_floodingDistributionParameter) || m_floodingDistributionParameter < 0) {
        OPENFHE_THROW("the serialized context has an invalid noise distribution");
    }
}

template <>
template <>
void CryptoContextImpl<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        OPENFHE_THROW("serialized object version " + std::to_string(version) +
                      " is from a later version of the library");
    }
    ar(cereal::make_nvp("cc", m_params));
    ar(cereal::make_nvp("kt", m_scheme));
    ar(cereal::make_nvp("si", m_schemeId));
    if (!m_params || !m_scheme) {
        OPENFHE_THROW("the serialized context is incomplete");
    }
    SetKSTechniqueInScheme();
}

template <>
template <>
void CryptoObject<DCRTPoly>::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        OPENFHE_THROW("serialized object version " + std::to_string(version) +
                      " is from a later version of the library");
    }
    ar(::cereal::make_nvp("cc", context));
    ar(::cereal::make_nvp("kt", keyTag));
    if (!context) {
        OPENFHE_THROW("the serialized object has no context");
    }
    context = CryptoContextFactory<DCRTPoly>::GetFullContextByDeserializedContext(context);
}

}  // namespace lbcrypto

namespace intnat {

template <>
template <>
void NativeVectorT<NativeInteger>::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        ar.fail("an object is from a later version of the library");
    }
    // OpenFHE makes room for `size` elements before it reads them, and stores
    // the size as a plain number, which the archive can't recognize as one.
    ::cereal::size_type size = 0;
    ar(size);
    m_data.resize(ar.checked_count(size, sizeof(NativeInteger)));
    ar.read<sizeof(BasicInteger)>(m_data.data(), m_data.size() * sizeof(NativeInteger));
    ar(m_modulus);
}

}  // namespace intnat

namespace bigintdyn {

template <>
template <>
void BigInteger::load(heip::BoundedInputArchive& ar, std::uint32_t const version) {
    if (version > SerializedVersion()) {
        ar.fail("an object is from a later version of the library");
    }
    ar(::cereal::make_nvp("v", m_value));
    ar(::cereal::make_nvp("m", m_MSB));
    // Comparing and dividing use the number of bits to index the limbs.
    if (m_value.empty() || m_value.size() != MSBToLimbs(m_MSB) ||
        m_MSB != m_limbBitLength * (m_value.size() - 1) + lbcrypto::GetMSB(m_value.back())) {
        ar.fail("a number has a wrong length");
    }
}

}  // namespace bigintdyn
