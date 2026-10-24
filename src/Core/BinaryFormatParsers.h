#pragma once
#include "BinaryImageMetadata.h"

namespace ds {

// A failed parse exposes no partially-built metadata. Optional invalid tables
// within a successful format keep their original validity/truncation evidence.
struct ParsedBinaryImage {
    std::shared_ptr<const BinaryImageMetadata> metadata;
    BinaryLoadError error = BinaryLoadError::None;
    std::string errorText;
    explicit operator bool() const noexcept { return !!metadata; }
};

// Synchronous parsers borrow stable bytes only for this call and retain no byte
// pointers. The image owner serializes admission and publishes the const result.
// Allocation failure propagates to the image owner's existing checked load path.
ParsedBinaryImage ParsePeImage(const std::vector<uint8_t>& bytes, bool mapped = false, uint64_t base = 0);
ParsedBinaryImage ParseElfImage(const std::vector<uint8_t>& bytes);
ParsedBinaryImage ParseMachOImage(const std::vector<uint8_t>& bytes);
ParsedBinaryImage ParseJvmImage(const std::vector<uint8_t>& bytes);
ParsedBinaryImage ParseGmlImage(const std::vector<uint8_t>& bytes, const std::function<bool()>& cancelled = {});

} // namespace ds
