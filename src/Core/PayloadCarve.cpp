#include "PayloadCarve.h"
#include "Inflate.h"

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>

namespace ds {
namespace {

constexpr size_t kHeaderProbe = 8192;
constexpr uint64_t kMaxImageExtent = 1ull << 30;
constexpr char kDosStub[] = "This program cannot be run in DOS mode";
constexpr size_t kDosStubLength = sizeof(kDosStub) - 1;
constexpr size_t kDosStubOffset = 0x4E; // standard MS linker stub text position

template <class T> T rd(const uint8_t* p) { T v{}; std::memcpy(&v, p, sizeof(T)); return v; }

struct PeShape {
    uint64_t extent = 0;
    uint16_t machine = 0, sections = 0;
    bool is64 = false, isDll = false;
};

bool validatePe(const uint8_t* h, size_t n, PeShape& out) {
    if (n < 0x40 || h[0] != 'M' || h[1] != 'Z') return false;
    const uint32_t lfanew = rd<uint32_t>(h + 0x3C);
    if (lfanew < 0x40 || lfanew > 0x1000 || static_cast<uint64_t>(lfanew) + 24 + 2 > n) return false;
    if (std::memcmp(h + lfanew, "PE\0\0", 4) != 0) return false;
    const uint16_t machine = rd<uint16_t>(h + lfanew + 4);
    const uint16_t sections = rd<uint16_t>(h + lfanew + 6);
    const uint16_t optSize = rd<uint16_t>(h + lfanew + 20);
    const uint16_t characteristics = rd<uint16_t>(h + lfanew + 22);
    const bool wide = machine == 0x8664 || machine == 0xAA64;
    if (machine != 0x014C && machine != 0x8664 && machine != 0xAA64 && machine != 0x01C4 && machine != 0x01C0) return false;
    if (!sections || sections > 96 || optSize < 0x60) return false;
    const size_t opt = lfanew + 24;
    const uint16_t magic = rd<uint16_t>(h + opt);
    if ((wide && magic != 0x20B) || (!wide && magic != 0x10B)) return false;
    const uint64_t table = static_cast<uint64_t>(opt) + optSize;
    const uint64_t tableEnd = table + uint64_t{sections} * 40;
    if (tableEnd > n || opt + 64 > n) return false;
    uint64_t extent = std::max<uint64_t>(rd<uint32_t>(h + opt + 60), tableEnd);
    for (uint16_t i = 0; i < sections; ++i) {
        const uint8_t* s = h + table + i * 40ull;
        const uint32_t rawSize = rd<uint32_t>(s + 16), rawPtr = rd<uint32_t>(s + 20);
        if (!rawSize) continue;
        if (rawPtr > kMaxImageExtent || rawSize > kMaxImageExtent) return false;
        extent = std::max<uint64_t>(extent, uint64_t{rawPtr} + rawSize);
    }
    if (extent > kMaxImageExtent) return false;
    out.extent = extent;
    out.machine = machine; out.sections = sections;
    out.is64 = magic == 0x20B;
    out.isDll = (characteristics & 0x2000) != 0;
    return true;
}

int base64Value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}
int hexValue(uint8_t c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Text decoders read characters with a stride (1 = ASCII, 2 = UTF-16LE) and
// skip CR/LF line breaks. They stop at the first non-alphabet character.
size_t decodeBase64(std::span<const uint8_t> bytes, size_t start, size_t stride, size_t maxOut,
                    std::vector<uint8_t>& out, size_t& consumed) {
    out.clear(); consumed = 0;
    uint32_t accumulator = 0; int bits = 0;
    size_t at = start;
    while (at + stride <= bytes.size() && out.size() < maxOut) {
        const uint8_t c = bytes[at];
        if (stride == 2 && bytes[at + 1] != 0) break;
        if (c == '\r' || c == '\n') { at += stride; continue; }
        const int v = base64Value(c);
        if (v < 0) break;
        accumulator = (accumulator << 6) | static_cast<uint32_t>(v);
        bits += 6;
        at += stride;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>(accumulator >> bits));
            accumulator &= (1u << bits) - 1u;
            consumed = at - start;
        }
    }
    return out.size();
}
size_t decodeHex(std::span<const uint8_t> bytes, size_t start, size_t maxOut,
                 std::vector<uint8_t>& out, size_t& consumed) {
    out.clear(); consumed = 0;
    size_t at = start;
    while (at < bytes.size() && out.size() < maxOut) {
        if (bytes[at] == '\r' || bytes[at] == '\n') { ++at; continue; }
        if (at + 1 >= bytes.size()) break;
        const int hi = hexValue(bytes[at]), lo = hexValue(bytes[at + 1]);
        if (hi < 0 || lo < 0) break;
        out.push_back(static_cast<uint8_t>(hi * 16 + lo));
        at += 2;
        consumed = at - start;
    }
    return out.size();
}

// gzip (RFC 1952) member header length, or 0 when malformed.
size_t gzipHeader(std::span<const uint8_t> bytes, size_t at) {
    if (at + 10 > bytes.size() || bytes[at] != 0x1F || bytes[at + 1] != 0x8B || bytes[at + 2] != 8) return 0;
    const uint8_t flags = bytes[at + 3];
    if (flags & 0xE0) return 0;
    size_t p = at + 10;
    if (flags & 4) {
        if (p + 2 > bytes.size()) return 0;
        p += 2 + rd<uint16_t>(bytes.data() + p);
    }
    auto skipZ = [&] {
        while (p < bytes.size() && bytes[p]) ++p;
        if (p >= bytes.size()) return false;
        ++p; return true;
    };
    if ((flags & 8) && !skipZ()) return 0;
    if ((flags & 16) && !skipZ()) return 0;
    if (flags & 2) p += 2;
    return p <= bytes.size() ? p - at : 0;
}

struct Decoded {
    std::vector<uint8_t> bytes;
    size_t consumed = 0;   // encoded bytes consumed, 0 when unknown
};

// Decode up to maxOut bytes of a candidate payload.
bool decodeCandidate(std::span<const uint8_t> bytes, const EmbeddedPayload& p, size_t maxOut, Decoded& d) {
    d.bytes.clear(); d.consumed = 0;
    if (p.offset >= bytes.size()) return false;
    const size_t start = static_cast<size_t>(p.offset);
    switch (p.encoding) {
    case PayloadEncoding::Plain: {
        const size_t n = std::min(maxOut, bytes.size() - start);
        d.bytes.assign(bytes.begin() + start, bytes.begin() + start + n);
        d.consumed = n;
        return true;
    }
    case PayloadEncoding::Xor: {
        if (p.xorKey.empty()) return false;
        const size_t n = std::min(maxOut, bytes.size() - start);
        d.bytes.resize(n);
        for (size_t i = 0; i < n; ++i) d.bytes[i] = bytes[start + i] ^ p.xorKey[i % p.xorKey.size()];
        d.consumed = n;
        return true;
    }
    case PayloadEncoding::Base64:
        decodeBase64(bytes, start, 1, maxOut, d.bytes, d.consumed);
        return !d.bytes.empty();
    case PayloadEncoding::Base64Utf16:
        decodeBase64(bytes, start, 2, maxOut, d.bytes, d.consumed);
        return !d.bytes.empty();
    case PayloadEncoding::HexText:
        decodeHex(bytes, start, maxOut, d.bytes, d.consumed);
        return !d.bytes.empty();
    case PayloadEncoding::Zlib:
        if (start + 2 >= bytes.size()) return false;
        // A false return with output means the cap was reached or the stream
        // is truncated; the prefix remains usable evidence.
        (void)InflateRaw(bytes.data() + start + 2, bytes.size() - start - 2, d.bytes, maxOut);
        return !d.bytes.empty();
    case PayloadEncoding::Gzip: {
        const size_t header = gzipHeader(bytes, start);
        if (!header || start + header >= bytes.size()) return false;
        (void)InflateRaw(bytes.data() + start + header, bytes.size() - start - header, d.bytes, maxOut);
        return !d.bytes.empty();
    }
    case PayloadEncoding::Aplib: {
        size_t skip = 0;
        if (bytes.size() - start >= 24 && std::memcmp(bytes.data() + start, "AP32", 4) == 0) {
            skip = rd<uint32_t>(bytes.data() + start + 4);
            if (skip < 24 || skip > 64 || start + skip >= bytes.size()) return false;
        }
        size_t used = 0;
        if (!AplibDecompress(bytes.subspan(start + skip), d.bytes, maxOut, true, &used)) {
            // A truncated/malformed tail still leaves a decoded prefix to validate.
            if (d.bytes.empty()) return false;
        }
        d.consumed = used ? skip + used : 0;
        return !d.bytes.empty();
    }
    }
    return false;
}

std::string hexText(uint64_t v) {
    char b[24]; std::snprintf(b, sizeof(b), "0x%llx", static_cast<unsigned long long>(v)); return b;
}
const char* machineName(uint16_t machine) {
    switch (machine) {
    case 0x014C: return "x86"; case 0x8664: return "x64"; case 0xAA64: return "ARM64";
    case 0x01C4: return "ARMNT"; case 0x01C0: return "ARM"; default: return "unknown";
    }
}

class Scanner {
public:
    Scanner(std::span<const uint8_t> bytes, const PayloadScanOptions& options, const std::function<bool()>& cancelled)
        : bytes_(bytes.first(std::min(bytes.size(), options.maxScanBytes))), options_(options), cancelled_(cancelled) {
        if (bytes.size() > options.maxScanBytes) result_.truncated = true;
    }
    PayloadScanResult run();

private:
    bool stop() {
        if (result_.cancelled) return true;
        if (cancelled_ && cancelled_()) result_.cancelled = true;
        return result_.cancelled;
    }
    bool full() {
        if (result_.payloads.size() < options_.maxPayloads) return false;
        result_.truncated = true;
        return true;
    }
    bool seen(uint64_t offset, PayloadEncoding encoding) const {
        for (const auto& p : result_.payloads) if (p.offset == offset && p.encoding == encoding) return true;
        return false;
    }
    // Validate the decoded prefix and measure the payload extent.
    void consider(EmbeddedPayload candidate);
    void scanXor();

    std::span<const uint8_t> bytes_;
    const PayloadScanOptions& options_;
    const std::function<bool()>& cancelled_;
    PayloadScanResult result_;
    size_t probes_ = 0;
    uint64_t ap32Stream_ = UINT64_MAX; // body of a reported AP32 container
};

void Scanner::consider(EmbeddedPayload p) {
    if (full() || seen(p.offset, p.encoding)) return;
    Decoded probe;
    if (!decodeCandidate(bytes_, p, kHeaderProbe, probe)) return;
    PeShape shape;
    if (!validatePe(probe.bytes.data(), probe.bytes.size(), shape)) return;
    p.imageSize = shape.extent;
    p.machine = shape.machine; p.sections = shape.sections;
    p.is64 = shape.is64; p.isDll = shape.isDll;
    const size_t want = static_cast<size_t>(std::min<uint64_t>(shape.extent, options_.maxDecodeBytes));
    if (p.encoding == PayloadEncoding::Plain || p.encoding == PayloadEncoding::Xor) {
        p.decodedSize = std::min<uint64_t>(shape.extent, bytes_.size() - p.offset);
        p.encodedSize = p.decodedSize;
    } else if (want <= probe.bytes.size()) {
        p.decodedSize = std::min<uint64_t>(probe.bytes.size(), shape.extent);
        p.encodedSize = probe.consumed;
    } else {
        Decoded measured;
        decodeCandidate(bytes_, p, want, measured);
        p.decodedSize = std::min<uint64_t>(measured.bytes.size(), shape.extent);
        p.encodedSize = measured.consumed;
    }
    p.complete = p.decodedSize >= shape.extent;
    float confidence = 0.9f;
    if (p.encoding != PayloadEncoding::Plain) confidence = 0.88f;
    if (!p.complete) confidence *= 0.8f;
    p.confidence = confidence;
    std::string what = std::string(PayloadEncodingName(p.encoding));
    if (p.encoding == PayloadEncoding::Xor) {
        what += " key ";
        for (size_t i = 0; i < p.xorKey.size() && i < 16; ++i) {
            char b[4]; std::snprintf(b, sizeof(b), "%02X", p.xorKey[i]); what += b;
        }
    }
    p.detail = what + " PE " + machineName(p.machine) + (p.isDll ? " DLL" : " EXE") + " at offset " + hexText(p.offset) +
               ": " + std::to_string(p.sections) + " section(s), image extent " + hexText(p.imageSize) +
               (p.complete ? ", fully present" : ", truncated (" + hexText(p.decodedSize) + " bytes decodable)");
    if (p.encodedSize && p.encoding != PayloadEncoding::Plain && p.encoding != PayloadEncoding::Xor)
        p.detail += ", " + hexText(p.encodedSize) + " encoded bytes";
    result_.payloads.push_back(std::move(p));
}

void Scanner::scanXor() {
    const size_t n = std::min(bytes_.size(), options_.maxXorScanBytes);
    if (n < bytes_.size()) result_.truncated = true;
    const size_t maxKey = std::min<size_t>(options_.maxXorKey, kDosStubLength - 16);
    for (size_t length = 1; length <= maxKey; ++length) {
        if (stop() || full()) return;
        std::array<uint8_t, kDosStubLength> diff{};
        const size_t diffCount = kDosStubLength - length;
        for (size_t j = 0; j < diffCount; ++j)
            diff[j] = static_cast<uint8_t>(kDosStub[j] ^ kDosStub[j + length]);
        if (n < kDosStubOffset + kDosStubLength) return;
        for (size_t i = kDosStubOffset; i + kDosStubLength <= n; ++i) {
            if ((i & 0xFFFFF) == 0 && stop()) return;
            if ((bytes_[i] ^ bytes_[i + length]) != diff[0]) continue;
            size_t j = 1;
            while (j < diffCount && (bytes_[i + j] ^ bytes_[i + j + length]) == diff[j]) ++j;
            if (j != diffCount) continue;
            const size_t start = i - kDosStubOffset;
            std::vector<uint8_t> key(length);
            for (size_t t = 0; t < length; ++t)
                key[(kDosStubOffset + t) % length] = static_cast<uint8_t>(bytes_[i + t] ^ static_cast<uint8_t>(kDosStub[t]));
            if (std::all_of(key.begin(), key.end(), [](uint8_t k) { return k == 0; })) continue; // plain image
            bool periodic = false; // a shorter period was already reported at that length
            for (size_t p = 1; p < length && !periodic; ++p) {
                if (length % p) continue;
                bool same = true;
                for (size_t t = p; t < length && same; ++t) same = key[t] == key[t - p];
                periodic = same;
            }
            if (periodic) continue;
            if (!options_.includeOffsetZero && start == 0 && bytes_.size() >= 2 && bytes_[0] == 'M' && bytes_[1] == 'Z') continue;
            EmbeddedPayload p;
            p.encoding = PayloadEncoding::Xor; p.offset = start; p.xorKey = std::move(key);
            consider(std::move(p));
            if (full()) return;
        }
    }
}

PayloadScanResult Scanner::run() {
    const size_t n = bytes_.size();
    for (size_t i = 0; i + 4 <= n; ++i) {
        if ((i & 0xFFFFF) == 0 && stop()) return result_;
        if (full()) break;
        const uint8_t c = bytes_[i];
        switch (c) {
        case 'M':
            if (bytes_[i + 1] == 'Z' && (i || options_.includeOffsetZero)) {
                EmbeddedPayload p; p.encoding = PayloadEncoding::Plain; p.offset = i; consider(std::move(p));
            }
            // Headerless aPLib: first byte verbatim, tag bit 0, literal 'Z'.
            if ((bytes_[i + 1] & 0x80) == 0 && bytes_[i + 2] == 'Z' && i != ap32Stream_ && probes_ < options_.maxStreamProbes) {
                ++probes_;
                EmbeddedPayload p; p.encoding = PayloadEncoding::Aplib; p.offset = i; consider(std::move(p));
            }
            break;
        case 'T':
            if (bytes_[i + 1] == 'V' && bytes_[i + 2] >= 'o' && bytes_[i + 2] <= 'r') {
                EmbeddedPayload p; p.encoding = PayloadEncoding::Base64; p.offset = i; consider(std::move(p));
            } else if (i + 6 <= n && bytes_[i + 1] == 0 && bytes_[i + 2] == 'V' && bytes_[i + 3] == 0 &&
                       bytes_[i + 4] >= 'o' && bytes_[i + 4] <= 'r' && bytes_[i + 5] == 0) {
                EmbeddedPayload p; p.encoding = PayloadEncoding::Base64Utf16; p.offset = i; consider(std::move(p));
            }
            break;
        case '4':
            if (bytes_[i + 1] == 'D' || bytes_[i + 1] == 'd') {
                if (bytes_[i + 2] == '5' && (bytes_[i + 3] == 'A' || bytes_[i + 3] == 'a')) {
                    EmbeddedPayload p; p.encoding = PayloadEncoding::HexText; p.offset = i; consider(std::move(p));
                }
            }
            break;
        case 0x78:
            if ((bytes_[i + 1] == 0x01 || bytes_[i + 1] == 0x5E || bytes_[i + 1] == 0x9C || bytes_[i + 1] == 0xDA) &&
                probes_ < options_.maxStreamProbes) {
                ++probes_;
                EmbeddedPayload p; p.encoding = PayloadEncoding::Zlib; p.offset = i; consider(std::move(p));
            }
            break;
        case 0x1F:
            if (bytes_[i + 1] == 0x8B && bytes_[i + 2] == 0x08 && probes_ < options_.maxStreamProbes) {
                ++probes_;
                EmbeddedPayload p; p.encoding = PayloadEncoding::Gzip; p.offset = i; consider(std::move(p));
            }
            break;
        case 'A':
            if (bytes_[i + 1] == 'P' && bytes_[i + 2] == '3' && bytes_[i + 3] == '2' && probes_ < options_.maxStreamProbes) {
                ++probes_;
                const size_t before = result_.payloads.size();
                EmbeddedPayload p; p.encoding = PayloadEncoding::Aplib; p.offset = i; consider(std::move(p));
                if (result_.payloads.size() > before && i + 8 <= n)
                    ap32Stream_ = i + rd<uint32_t>(bytes_.data() + i + 4);
            }
            break;
        default:
            break;
        }
    }
    if (probes_ >= options_.maxStreamProbes) result_.truncated = true;
    if (!stop()) scanXor();
    if (result_.cancelled) return result_;
    std::sort(result_.payloads.begin(), result_.payloads.end(), [](const auto& a, const auto& b) {
        return a.offset != b.offset ? a.offset < b.offset : a.encoding < b.encoding;
    });
    return result_;
}

} // namespace

bool AplibDecompress(std::span<const uint8_t> input, std::vector<uint8_t>& out, size_t maxOut,
                     bool allowTruncated, size_t* consumed) {
    out.clear();
    if (consumed) *consumed = 0;
    if (input.empty() || !maxOut) return false;
    size_t src = 0;
    uint32_t tag = 0, bitcount = 0;
    bool fail = false, capped = false;
    auto byte = [&]() -> uint32_t {
        if (src >= input.size()) { fail = true; return 0; }
        return input[src++];
    };
    auto bit = [&]() -> uint32_t {
        if (!bitcount) {
            if (src >= input.size()) { fail = true; return 0; }
            tag = input[src++]; bitcount = 7;
        } else {
            --bitcount;
        }
        const uint32_t value = (tag >> 7) & 1u;
        tag = (tag << 1) & 0xFFu;
        return value;
    };
    auto gamma = [&]() -> uint32_t {
        uint32_t result = 1;
        do {
            if (result > (1u << 30)) { fail = true; return 0; }
            result = (result << 1) + bit();
        } while (!fail && bit());
        return result;
    };
    auto emit = [&](uint8_t value) {
        if (out.size() >= maxOut) { capped = true; return false; }
        out.push_back(value);
        return true;
    };
    auto copy = [&](uint32_t offset, uint32_t length) {
        if (!offset || offset > out.size()) { fail = true; return false; }
        for (uint32_t i = 0; i < length; ++i)
            if (!emit(out[out.size() - offset])) return false;
        return true;
    };
    emit(static_cast<uint8_t>(byte()));
    uint32_t r0 = UINT32_MAX;
    bool lwm = false, done = false;
    while (!done && !fail && !capped) {
        if (bit()) {
            if (bit()) {
                if (bit()) {
                    uint32_t offset = 0;
                    for (int i = 0; i < 4; ++i) offset = (offset << 1) + bit();
                    if (fail) break;
                    if (offset) { if (offset > out.size()) { fail = true; break; } emit(out[out.size() - offset]); }
                    else emit(0);
                    lwm = false;
                } else {
                    uint32_t offset = byte();
                    if (fail) break;
                    const uint32_t length = 2 + (offset & 1u);
                    offset >>= 1;
                    if (offset) copy(offset, length);
                    else done = true;
                    r0 = offset;
                    lwm = true;
                }
            } else {
                uint32_t offset = gamma();
                if (fail) break;
                if (!lwm && offset == 2) {
                    const uint32_t length = gamma();
                    if (fail || r0 == UINT32_MAX) { fail = true; break; }
                    copy(r0, length);
                } else {
                    offset -= lwm ? 2u : 3u;
                    if (offset > (1u << 22)) { fail = true; break; }
                    offset = (offset << 8) + byte();
                    uint32_t length = gamma();
                    if (fail) break;
                    if (offset >= 32000) ++length;
                    if (offset >= 1280) ++length;
                    if (offset < 128) length += 2;
                    copy(offset, length);
                    r0 = offset;
                }
                lwm = true;
            }
        } else {
            const uint32_t value = byte();
            if (fail) break;
            emit(static_cast<uint8_t>(value));
            lwm = false;
        }
    }
    if (consumed) *consumed = src;
    if (capped) return allowTruncated;
    return done && !fail;
}

PayloadScanResult ScanEmbeddedPayloads(std::span<const uint8_t> bytes, const PayloadScanOptions& options,
                                       const std::function<bool()>& cancelled) {
    Scanner scanner(bytes, options, cancelled);
    PayloadScanResult result = scanner.run();
    if (result.cancelled) {
        PayloadScanResult cancelledResult;
        cancelledResult.cancelled = true;
        return cancelledResult;
    }
    return result;
}

bool ExtractEmbeddedPayload(std::span<const uint8_t> bytes, const EmbeddedPayload& payload,
                            std::vector<uint8_t>& out, size_t maxOut, std::string& error) {
    out.clear();
    const size_t want = static_cast<size_t>(std::min<uint64_t>(payload.imageSize ? payload.imageSize : maxOut, maxOut));
    Decoded decoded;
    if (!want || !decodeCandidate(bytes, payload, want, decoded)) {
        error = "the payload could not be decoded from the current bytes";
        return false;
    }
    PeShape shape;
    if (!validatePe(decoded.bytes.data(), std::min(decoded.bytes.size(), kHeaderProbe), shape)) {
        error = "the decoded bytes no longer form a valid PE header";
        return false;
    }
    if (decoded.bytes.size() > shape.extent) decoded.bytes.resize(static_cast<size_t>(shape.extent));
    out = std::move(decoded.bytes);
    return true;
}

const char* PayloadEncodingName(PayloadEncoding encoding) noexcept {
    switch (encoding) {
    case PayloadEncoding::Plain: return "Embedded";
    case PayloadEncoding::Xor: return "XOR-encoded";
    case PayloadEncoding::Base64: return "Base64";
    case PayloadEncoding::Base64Utf16: return "UTF-16 Base64";
    case PayloadEncoding::HexText: return "Hex-text";
    case PayloadEncoding::Zlib: return "zlib-compressed";
    case PayloadEncoding::Gzip: return "gzip-compressed";
    case PayloadEncoding::Aplib: return "aPLib-compressed";
    }
    return "unknown";
}

} // namespace ds
