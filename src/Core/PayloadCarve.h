#pragma once
//
// PayloadCarve.h
// Bounded discovery of embedded PE payloads for multi-stage/dropper analysis.
// Scans an immutable byte buffer (a file image, its overlay/resources, or a
// dumped/unpacked image) for complete or truncated PE images stored:
//   - plainly (validated MZ/PE headers and section-table extent),
//   - XOR-encoded with a repeating key of 1..16 bytes (recovered from the
//     standard DOS-stub plaintext, so no key guessing or brute force),
//   - base64 (ASCII or UTF-16LE) or ASCII hex text,
//   - zlib/gzip DEFLATE streams, or aPLib streams (AP32 header or headerless).
//
// Every hit is validated by decoding and structurally checking the PE header;
// a hit is evidence of an embedded image, not proof it is executed. Pure logic:
// no filesystem, process or UI access.

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace ds {

enum class PayloadEncoding : uint8_t { Plain = 0, Xor, Base64, Base64Utf16, HexText, Zlib, Gzip, Aplib };

struct EmbeddedPayload {
    PayloadEncoding encoding = PayloadEncoding::Plain;
    uint64_t offset = 0;        // start of the encoded data in the scanned buffer
    uint64_t encodedSize = 0;   // encoded bytes known to belong to the payload (lower bound for streams)
    uint64_t imageSize = 0;     // PE extent (headers + last section raw end) from its own headers
    uint64_t decodedSize = 0;   // decoded bytes available, capped by imageSize and limits
    bool complete = false;      // decodedSize covers imageSize
    std::vector<uint8_t> xorKey;
    uint16_t machine = 0;
    uint16_t sections = 0;
    bool is64 = false, isDll = false;
    float confidence = 0.0f;
    std::string detail;
};

struct PayloadScanOptions {
    size_t maxScanBytes = 512u << 20;
    size_t maxXorScanBytes = 64u << 20;   // XOR known-plaintext passes are O(n * keyLengths)
    size_t maxXorKey = 16;
    size_t maxPayloads = 32;
    size_t maxDecodeBytes = 64u << 20;    // per-payload decode cap while measuring completeness
    size_t maxStreamProbes = 4096;        // zlib/gzip/aPLib trial decodes
    bool includeOffsetZero = false;       // the scanned buffer's own header is not "embedded"
};

struct PayloadScanResult {
    std::vector<EmbeddedPayload> payloads; // ascending offset
    bool truncated = false;                // a scan or result cap was reached
    bool cancelled = false;
};

PayloadScanResult ScanEmbeddedPayloads(std::span<const uint8_t> bytes,
                                       const PayloadScanOptions& options = {},
                                       const std::function<bool()>& cancelled = {});

// Decode one previously reported payload from the same buffer. Output is the
// decoded PE prefix up to its own extent and maxOut. Returns false with an
// error when the payload no longer validates.
bool ExtractEmbeddedPayload(std::span<const uint8_t> bytes, const EmbeddedPayload& payload,
                            std::vector<uint8_t>& out, size_t maxOut, std::string& error);

// Bounded aPLib (aP_depack) decoder. Fails on malformed input or when output
// would exceed maxOut; with allowTruncated, a stream that reaches maxOut
// returns true with exactly maxOut bytes so callers can probe a prefix.
bool AplibDecompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, size_t maxOut,
                     bool allowTruncated = false, size_t* consumed = nullptr);

const char* PayloadEncodingName(PayloadEncoding encoding) noexcept;

} // namespace ds
