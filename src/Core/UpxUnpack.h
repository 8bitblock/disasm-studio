#pragma once
//
// UpxUnpack.h
// Static, non-executing recovery of UPX-packed PE images (win32/pe i386 and
// win64/pe amd64; pack-header versions 12-14, including UPX 5.3 "--exact").
//
// The packed file carries the original PE header and section table in its
// compressed extra data. Recovery verifies the pack-header checksum and both
// Adler-32 checksums, decompresses NRV2B/NRV2D/NRV2E (LE32) or LZMA, reverses
// the x86 call/jump filters, then rebuilds the import table, base relocations,
// moved exports and uncompressed resources the way `upx -d` does. The original
// entry point therefore comes from the restored header rather than a guess.
// Pure logic: no process, filesystem or UI access; every read and write is
// bounds-checked and every buffer is capped.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace ds {

struct UpxPackHeader {
    size_t offset = 0;      // file offset of "UPX!"
    size_t size = 0;        // header bytes, including the checksum byte
    uint8_t version = 0, format = 0, method = 0, level = 0;
    uint32_t uAdler = 0, cAdler = 0, uLen = 0, cLen = 0, uFileSize = 0;
    uint8_t filter = 0, filterCto = 0;
};

enum class UpxUnpackStatus : uint8_t { NotUpx = 0, Unsupported, Corrupt, Cancelled, OutputLimit, Ok };

struct UpxUnpackOptions {
    size_t maxOutputBytes = 512u << 20;
};

struct UpxUnpackResult {
    UpxUnpackStatus status = UpxUnpackStatus::NotUpx;
    bool recognized = false;          // a valid UPX PE pack header was found
    UpxPackHeader header;
    bool exact = false;               // version 14: original layout stored verbatim
    bool is64 = false, isDll = false;
    uint64_t imageBase = 0;
    uint32_t entryRva = 0;            // from the restored original header
    std::vector<uint8_t> image;       // restored disk-layout PE (status Ok)
    uint32_t importDescriptors = 0, importThunks = 0, relocations = 0;
    uint32_t resourcesRestored = 0;
    bool exportsRebuilt = false;
    uint64_t overlayBytes = 0;
    std::vector<std::string> notes;
    std::string error;
};

// Locate and validate the pack header without decompressing.
bool ProbeUpxPe(std::span<const uint8_t> file, UpxPackHeader& header, std::string& reason);

UpxUnpackResult UpxUnpackPe(std::span<const uint8_t> file, const UpxUnpackOptions& options = {},
                            const std::function<bool()>& cancelled = {});

// Exposed for tests: UCL NRV2B/NRV2D/NRV2E (32-bit little-endian bit buffer)
// decoders. Output must be exactly expected bytes and the end marker reached.
bool UpxDecompressNrv(uint8_t method, std::span<const uint8_t> input, size_t expected,
                      std::vector<uint8_t>& output, std::string& error);

const char* UpxMethodName(uint8_t method) noexcept;
const char* UpxUnpackStatusName(UpxUnpackStatus status) noexcept;

} // namespace ds
