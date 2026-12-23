#pragma once

#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <memory>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <typeindex>
#include <vector>

#include "cereal/archives/portable_binary.hpp"
#include "cereal/types/memory.hpp"
#include "cereal/types/string.hpp"
#include "cereal/types/vector.hpp"

namespace lbcrypto {
class SWITCHCKKSRNS;
}

namespace heip {

// Reads what cereal::PortableBinaryOutputArchive wrote, for data that may have
// been crafted. cereal's own input archive believes the data in two places:
//
// - It allocates as many elements as a size field says, before it notices that
//   the data ends much earlier.
// - It stores a shared object as void* under the number the data gives it, and
//   casts that to whatever type a later reference with this number stands for.
//
// This archive checks sizes against the bytes that are left and against fixed
// limits before anything is allocated, and remembers the type of each object.
//
// Include it before the headers that register types with cereal, because they
// register them for the archives known by then.
class BoundedInputArchive : public cereal::InputArchive<BoundedInputArchive, cereal::AllowEmptyClassElision> {
public:
    // The largest ring dimension that shim.cpp accepts.
    static constexpr std::uint64_t kMaxElements = std::uint64_t{1} << 20;
    static constexpr std::uint64_t kMaxStringLength = std::uint64_t{1} << 16;
    // How deep objects may be nested. A ciphertext of OpenFHE needs about 6
    // levels; a crafted scheme could contain ciphertexts without end.
    static constexpr int kMaxDepth = 24;

    BoundedInputArchive(const std::uint8_t* data, std::size_t size) : InputArchive(this), next_(data), left_(size) {
        std::uint8_t little_endian = 0;
        read<1>(&little_endian, 1);
        const std::uint16_t one = 1;
        std::uint8_t first_byte = 0;
        std::memcpy(&first_byte, &one, 1);
        swap_bytes_ = little_endian != first_byte;
    }

    // OpenFHE catches cereal's exceptions in a few places, to accept data from
    // older versions, and would go on with whatever comes next. So every error
    // is final, and of another type.
    [[noreturn]] void fail(const std::string& message) {
        failed_ = true;
        throw std::runtime_error("deserialize: " + message);
    }

    template <std::size_t ItemSize>
    void read(void* to, std::uint64_t size) {
        if (failed_) {
            fail("an earlier part of the data was invalid");
        }
        if (size > left_) {
            fail("the data ends too early");
        }
        if (size == 0) {
            return;
        }
        const auto bytes = static_cast<std::size_t>(size);
        std::memcpy(to, next_, bytes);
        next_ += bytes;
        left_ -= bytes;
        if (swap_bytes_ && ItemSize > 1) {
            auto* item = static_cast<std::uint8_t*>(to);
            for (std::size_t i = 0; i + ItemSize <= bytes; i += ItemSize) {
                cereal::portable_binary_detail::swap_bytes<ItemSize>(item + i);
            }
        }
    }

    // Checks a number of elements that take at least `min_bytes` each.
    std::size_t checked_count(std::uint64_t count, std::size_t min_bytes, std::uint64_t limit = kMaxElements) {
        if (count > limit || count > left_ / min_bytes) {
            fail("a size of " + std::to_string(count) + " elements is more than allowed or than the data holds");
        }
        return static_cast<std::size_t>(count);
    }

    std::size_t left() const {
        return left_;
    }

    // To be called for each set of encryption parameters. OpenFHE computes large
    // tables for one while it loads, from little data. All keys and ciphertexts
    // in the same data share one set, so more than one can only be crafted.
    void count_parameters() {
        if (++parameters_ > 1) {
            fail("more than one set of encryption parameters");
        }
    }

    // Reads the object behind a pointer, registered under `id` for later
    // references. It must not be referred to before it is complete.
    template <class T>
    void read_object(std::uint32_t id, const std::shared_ptr<T>& object) {
        // Contains keys and ciphertexts of its own, with contexts of their own.
        // Nothing here ever enables it.
        if (std::is_same<T, lbcrypto::SWITCHCKKSRNS>::value) {
            fail("scheme switching is not supported");
        }
        id &= ~cereal::detail::msb_32bit;
        if (objects_.count(id) != 0) {
            fail("two objects have the same number");
        }
        if (++depth_ > kMaxDepth) {
            fail("objects are nested too deeply");
        }
        objects_.emplace(id, Object{object, std::type_index(typeid(T)), false});
        (*this)(*object);
        objects_.at(id).complete = true;
        --depth_;
    }

    template <class T>
    std::shared_ptr<T> find_object(std::uint32_t id) {
        const auto found = objects_.find(id);
        if (found == objects_.end()) {
            fail("a reference to an object that does not exist");
        }
        if (found->second.type != std::type_index(typeid(T))) {
            fail("a reference to an object of a different type");
        }
        if (!found->second.complete) {
            fail("an object refers to itself");
        }
        return std::static_pointer_cast<T>(found->second.pointer);
    }

    // cereal's untyped registry. Not available, so that no path uses it.
    void registerSharedPointer(std::uint32_t, std::shared_ptr<void>) = delete;
    std::shared_ptr<void> getSharedPointer(std::uint32_t) = delete;

private:
    struct Object {
        std::shared_ptr<void> pointer;
        std::type_index type;
        bool complete;
    };

    const std::uint8_t* next_;
    std::size_t left_;
    bool swap_bytes_ = false;
    bool failed_ = false;
    int depth_ = 0;
    int parameters_ = 0;
    std::map<std::uint32_t, Object> objects_;
};

// The functions below are what cereal looks for when it loads these types from
// this archive. Where cereal has a general version, these are preferred,
// because they name the archive.

template <class T>
std::enable_if_t<std::is_arithmetic<T>::value> load(BoundedInputArchive& ar, T& value) {
    if constexpr (std::is_same<T, bool>::value) {
        std::uint8_t byte = 0;
        ar.read<1>(&byte, 1);
        value = byte != 0;
    } else {
        ar.read<sizeof(T)>(&value, sizeof(T));
    }
}

template <class T>
void load(BoundedInputArchive& ar, cereal::NameValuePair<T>& pair) {
    ar(pair.value);
}

// Containers without a function of their own here, such as maps.
template <class T>
void load(BoundedInputArchive& ar, cereal::SizeTag<T>& tag) {
    ar(tag.size);
    ar.checked_count(tag.size, 1);
}

template <class T>
void load(BoundedInputArchive& ar, cereal::BinaryData<T>& data) {
    ar.read<sizeof(std::remove_pointer_t<T>)>(data.data, data.size);
}

template <class Traits, class Allocator>
void load(BoundedInputArchive& ar, std::basic_string<char, Traits, Allocator>& text) {
    std::uint64_t size = 0;
    ar(size);
    text.resize(ar.checked_count(size, 1, BoundedInputArchive::kMaxStringLength));
    ar.read<1>(&text[0], text.size());
}

template <class T, class Allocator>
std::enable_if_t<!std::is_same<T, bool>::value> load(BoundedInputArchive& ar, std::vector<T, Allocator>& items) {
    std::uint64_t size = 0;
    ar(size);
    items.clear();
    if constexpr (std::is_arithmetic<T>::value) {
        items.resize(ar.checked_count(size, sizeof(T)));
        ar.read<sizeof(T)>(items.data(), items.size() * sizeof(T));
    } else {
        // An element can be much larger in memory than in the data, so let the
        // vector grow with what has really been read.
        const std::size_t count = ar.checked_count(size, 1);
        for (std::size_t i = 0; i < count; ++i) {
            items.emplace_back();
            ar(items.back());
        }
    }
}

template <class T>
void load(BoundedInputArchive& ar, cereal::memory_detail::PtrWrapper<std::shared_ptr<T>&>& wrapper) {
    using Object = std::remove_const_t<T>;
    static_assert(!cereal::traits::has_load_and_construct<Object, BoundedInputArchive>::value,
                  "not supported by BoundedInputArchive");
    std::uint32_t id = 0;
    ar(id);
    if (id == 0) {
        wrapper.ptr.reset();
    } else if ((id & cereal::detail::msb_32bit) != 0) {
        std::shared_ptr<Object> object(
            cereal::detail::Construct<Object, BoundedInputArchive>::load_andor_construct());
        ar.read_object(id, object);
        wrapper.ptr = std::move(object);
    } else {
        wrapper.ptr = ar.find_object<Object>(id);
    }
}

}  // namespace heip

CEREAL_REGISTER_ARCHIVE(heip::BoundedInputArchive)

// Tells cereal which archive wrote the data; it needs that to load enums.
namespace cereal {
namespace traits {
namespace detail {
template <>
struct get_output_from_input<heip::BoundedInputArchive> {
    using type = PortableBinaryOutputArchive;
};
}  // namespace detail
}  // namespace traits
}  // namespace cereal
