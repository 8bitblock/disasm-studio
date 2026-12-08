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

// Bounded preflight check before handing an on-disk PE file to DbgHelp's
// SymLoadModuleEx(..., size=0). Unpacked/repacked PEs frequently retain stale
// IMAGE_DIRECTORY_ENTRY_DEBUG PointerToRawData offsets, broken COFF symbol/string
// table pointers, or out-of-bounds export/.pdata tables that cause dbghelp.dll
// to raise unhandled Win32 SEH faults during deferred symbol loads.
// Non-PE files return true so non-PE inputs follow normal loader rejection.
bool IsPeSafeForDbgHelp(
    uint64_t fileSize,
    const std::function<bool(uint64_t offset, void* dst, size_t len)>& readBytes);
bool IsPeSafeForDbgHelp(const uint8_t* data, size_t size);

} // namespace ds
