#include "BinaryImageMapping.h"
#include <limits>

namespace ds {

const uint8_t* BinaryMappingView::ptrFromRVA(uint64_t rva, size_t& availOut) const {
    // rva is 64-bit so callers walking import/reloc tables (rva + k*stride) can't
    // wrap a 32-bit add and alias an earlier in-bounds slot; ptrFromVA bounds-checks.
    if (rva > std::numeric_limits<uint64_t>::max() - metadata_.imageBase_) {
        availOut = 0;
        return nullptr;
    }
    return ptrFromVA(metadata_.imageBase_ + rva, availOut);
}

const uint8_t* BinaryMappingView::ptrFromVA(uint64_t va, size_t& availOut) const {
    availOut = 0;
    if (metadata_.format_ == BinFormat::Raw) {
        if (va < metadata_.imageBase_) return nullptr;
        const uint64_t off = va - metadata_.imageBase_;
        if (off < data_.size()) {
            availOut = ClampAddressableBytes(va, data_.size() - static_cast<size_t>(off));
            return data_.data() + static_cast<size_t>(off);
        }
        return nullptr;
    }
    if (va < metadata_.imageBase_) return nullptr;   // below the image base -> not mapped
    const uint64_t rva = va - metadata_.imageBase_;
    for (const auto& s : metadata_.sections_) {
        // No-wrap containment: `base + size` overflows on 64-bit ELF/Mach-O fields.
        const uint64_t mappedExtent = SectionVirtualExtent(s);
        if (rva >= s.virtualAddress && rva - s.virtualAddress < mappedExtent) {
            const uint64_t delta = rva - s.virtualAddress;
            const uint64_t fileBackedExtent = SectionFileBackedExtent(s);
            if (delta >= fileBackedExtent) return nullptr; // in virtual padding
            // A malformed image can claim a rawOffset/rawSize past EOF; clamp the
            // returned base and the reported span to the bytes actually present.
            if (delta > std::numeric_limits<uint64_t>::max() - s.rawOffset) return nullptr;
            const uint64_t fileOff = s.rawOffset + delta;
            if (fileOff >= data_.size()) return nullptr;
            const size_t backed = static_cast<size_t>(std::min<uint64_t>(
                fileBackedExtent - delta, data_.size() - fileOff));
            availOut = ClampAddressableBytes(va, backed);
            return data_.data() + static_cast<size_t>(fileOff);
        }
    }
    // PE headers are mapped 1:1 (RVA == file offset), but only for the span
    // explicitly declared by SizeOfHeaders and actually present in the image.
    // This lets legitimate header-resident directories resolve without turning
    // the virtual gap before the first section into file-backed memory.
    if ((metadata_.format_ == BinFormat::PE32 || metadata_.format_ == BinFormat::PE32Plus) &&
        rva < metadata_.sizeOfHeaders_ && rva < data_.size()) {
        const size_t backed = static_cast<size_t>(std::min<uint64_t>(
            static_cast<uint64_t>(metadata_.sizeOfHeaders_) - rva, data_.size() - rva));
        availOut = ClampAddressableBytes(va, backed);
        return data_.data() + static_cast<size_t>(rva);
    }
    return nullptr;
}

bool BinaryMappingView::offsetToVA(uint64_t off, uint64_t& vaOut) const {
    // An offset is file-backed only when the byte actually exists. Section
    // headers may declare raw extents past EOF; ptrFromVA/vaToOffset already
    // reject those bytes, so the inverse must do the same before consulting
    // section metadata.
    if (off >= data_.size()) return false;
    if (metadata_.format_ == BinFormat::Raw) {
        if (off > std::numeric_limits<uint64_t>::max() - metadata_.imageBase_) return false;
        vaOut = metadata_.imageBase_ + off;   // Raw: VA space == file space
        return true;
    }
    // Find the section whose raw data contains this offset and remap to its RVA.
    for (const auto& s : metadata_.sections_) {
        const uint64_t fileBackedExtent = SectionFileBackedExtent(s);
        if (!fileBackedExtent) continue;
        if (off >= s.rawOffset && off - s.rawOffset < fileBackedExtent) { // no-wrap containment
            const uint64_t delta = off - s.rawOffset;
            if (delta > std::numeric_limits<uint64_t>::max() - s.virtualAddress) return false;
            const uint64_t rva = s.virtualAddress + delta;
            if (rva > std::numeric_limits<uint64_t>::max() - metadata_.imageBase_) return false;
            vaOut = metadata_.imageBase_ + rva;
            return true;
        }
    }
    // Only the PE header bytes declared by SizeOfHeaders map 1:1. Using the
    // first section's raw offset here would accidentally bless padding or a
    // malformed section-table gap as header data.
    if ((metadata_.format_ == BinFormat::PE32 || metadata_.format_ == BinFormat::PE32Plus) &&
        off < metadata_.sizeOfHeaders_ && off < data_.size()) {
        return CheckedAddressAdd(metadata_.imageBase_, off, vaOut);
    }
    return false;
}

bool BinaryMappingView::vaToOffset(uint64_t va, uint64_t& offOut) const {
    if (metadata_.format_ == BinFormat::Raw) {
        if (va < metadata_.imageBase_) return false;
        uint64_t off = va - metadata_.imageBase_;
        if (off >= data_.size()) return false;
        offOut = off; return true;
    }
    if (va < metadata_.imageBase_) return false;     // below the image base -> not mapped
    const uint64_t rva = va - metadata_.imageBase_;
    for (const auto& s : metadata_.sections_) {
        const uint64_t fileBackedExtent = SectionFileBackedExtent(s);
        if (!fileBackedExtent) continue;
        if (rva >= s.virtualAddress && rva - s.virtualAddress < fileBackedExtent) { // no-wrap containment
            uint64_t delta = rva - s.virtualAddress;
            if (delta > std::numeric_limits<uint64_t>::max() - s.rawOffset) return false;
            uint64_t off = s.rawOffset + delta;
            if (off >= data_.size()) return false;
            offOut = off; return true;
        }
    }
    // Header bytes explicitly declared by SizeOfHeaders map 1:1 (RVA == file
    // offset) for PE only. The gap up to the first section RVA remains unmapped.
    if ((metadata_.format_ == BinFormat::PE32 || metadata_.format_ == BinFormat::PE32Plus) &&
        rva < metadata_.sizeOfHeaders_ && rva < data_.size()) {
        offOut = rva;
        return true;
    }
    return false;
}

} // namespace ds
