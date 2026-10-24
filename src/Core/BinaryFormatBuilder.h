#pragma once
// Internal parser state. Only the concrete parser can mutate it; publication
// moves its value model into a const allocation after successful validation.
#include "BinaryFormatParsers.h"
#include "BinaryImageMapping.h"
#include <cstring>
#include <type_traits>

namespace ds::detail {

template <typename T>
static T rd(const std::vector<uint8_t>& d, size_t off) {
    T v{};
    // No-overflow bound: `off + sizeof(T)` can wrap when off is near SIZE_MAX (a
    // hostile e_shoff/e_lfanew), letting a wild memcpy slip past the guard. Test the
    // two halves separately so the add never happens.
    if (off <= d.size() && sizeof(T) <= d.size() - off) std::memcpy(&v, d.data() + off, sizeof(T));
    return v;
}

// Structured formats must never borrow the host byte order. Keep the ordinary
// little-endian `rd` path unchanged for PE and pass byte order explicitly for
// ELF so concurrent loads cannot affect one another through mutable global
// state.
template <typename T>
static T rdOrder(const std::vector<uint8_t>& d, size_t off, bool bigEndian) {
    static_assert(std::is_integral_v<T> && std::is_unsigned_v<T>);
    if (!bigEndian) return rd<T>(d, off);
    if (off > d.size() || sizeof(T) > d.size() - off) return T{};
    T value{};
    for (size_t i = 0; i < sizeof(T); ++i)
        value = static_cast<T>((value << 8) | static_cast<T>(d[off + i]));
    return value;
}

class BinaryFormatBuilder : public BinaryImageMetadata {
public:
    explicit BinaryFormatBuilder(const std::vector<uint8_t>& bytes) : data_(bytes) {}
protected:
    const std::vector<uint8_t>& data_;
    BinaryLoadError loadError_ = BinaryLoadError::None;
    std::string loadErrorText_;
    ParsedBinaryImage finish(bool valid, BinaryLoadError malformed) {
        if (!valid) return {{}, loadError_ == BinaryLoadError::None ? malformed : loadError_, std::move(loadErrorText_)};
        return {std::make_shared<const BinaryImageMetadata>(std::move(static_cast<BinaryImageMetadata&>(*this))), BinaryLoadError::None, {}};
    }
    const uint8_t* ptrFromVA(uint64_t va, size_t& available) const {
        return BinaryMappingView(data_, *this).ptrFromVA(va, available);
    }
    const uint8_t* ptrFromRVA(uint64_t rva, size_t& available) const {
        return BinaryMappingView(data_, *this).ptrFromRVA(rva, available);
    }
    bool vaToOffset(uint64_t va, uint64_t& offset) const {
        return BinaryMappingView(data_, *this).vaToOffset(va, offset);
    }
    bool offsetToVA(uint64_t offset, uint64_t& va) const {
        return BinaryMappingView(data_, *this).offsetToVA(offset, va);
    }
};

} // namespace ds::detail
