#pragma once
#include "BinaryImageMetadata.h"
#include <algorithm>
#include <span>

namespace ds {

// A zero PE VirtualSize is seen in real toolchains and means that the raw
// section still owns a file-backed mapping. When VirtualSize is non-zero, raw
// alignment bytes beyond it are file padding rather than mapped VAs. Keeping
// this policy in one helper makes offsetToVA and vaToOffset true inverses.
inline uint64_t SectionVirtualExtent(const Section& section) {
    return section.virtualSize ? section.virtualSize : section.rawSize;
}

inline uint64_t SectionFileBackedExtent(const Section& section) {
    return std::min(section.rawSize, SectionVirtualExtent(section));
}

// Borrowed, read-only and synchronous. It never owns or publishes parse state.
class BinaryMappingView {
public:
    BinaryMappingView(std::span<const uint8_t> bytes, const BinaryImageMetadata& metadata)
        : data_(bytes), metadata_(metadata) {}
    const uint8_t* ptrFromVA(uint64_t va, size_t& available) const;
    const uint8_t* ptrFromRVA(uint64_t rva, size_t& available) const;
    bool offsetToVA(uint64_t offset, uint64_t& va) const;
    bool vaToOffset(uint64_t va, uint64_t& offset) const;
private:
    std::span<const uint8_t> data_;
    const BinaryImageMetadata& metadata_;
};

} // namespace ds
