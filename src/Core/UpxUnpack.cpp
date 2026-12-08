#include "UpxUnpack.h"
#include "PeRepack.h"
#include "StaticUnpack.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <functional>
#include <memory>

namespace ds {
namespace {

constexpr uint8_t kFormatW32PeI386 = 9;
constexpr uint8_t kFormatW64PeAmd64 = 36;
constexpr uint8_t kMethodNrv2b = 2, kMethodNrv2d = 5, kMethodNrv2e = 8, kMethodLzma = 14, kMethodDsUpx1Stream = 250;
constexpr uint8_t kExactVersion = 14;
constexpr uint32_t kExactRelocs = 1, kExactImports = 2;
constexpr uint16_t kRelocsStripped = 0x0001, kFileDll = 0x2000;
enum : unsigned { kDirExport = 0, kDirImport = 1, kDirResource = 2, kDirBaseReloc = 5, kDirBoundImport = 11, kDirIat = 12 };

template <class T> T le(const uint8_t* p) { T v{}; std::memcpy(&v, p, sizeof(T)); return v; }
template <class T> void putLe(uint8_t* p, T v) { std::memcpy(p, &v, sizeof(T)); }
uint32_t be32(const uint8_t* p) { return (uint32_t{p[0]} << 24) | (uint32_t{p[1]} << 16) | (uint32_t{p[2]} << 8) | p[3]; }
uint32_t alignUp(uint32_t v, uint32_t a) { return a ? (v + a - 1) / a * a : v; }

uint32_t adler32(const uint8_t* data, size_t size) {
    uint32_t a = 1, b = 0;
    while (size) {
        const size_t chunk = std::min<size_t>(size, 5552);
        for (size_t i = 0; i < chunk; ++i) { a += data[i]; b += a; }
        a %= 65521u; b %= 65521u;
        data += chunk; size -= chunk;
    }
    return (b << 16) | a;
}

// ---------------------------------------------------------------- NRV2x LE32
class BitReader32 {
public:
    BitReader32(std::span<const uint8_t> in) : in_(in) {}
    bool bit(uint32_t& out) {
        if (!count_) {
            if (pos_ > in_.size() || in_.size() - pos_ < 4) return false;
            word_ = le<uint32_t>(in_.data() + pos_);
            pos_ += 4;
            count_ = 32;
        }
        --count_;
        out = (word_ >> count_) & 1u;
        return true;
    }
    bool byte(uint32_t& out) {
        if (pos_ >= in_.size()) return false;
        out = in_[pos_++];
        return true;
    }
    size_t position() const { return pos_; }
private:
    std::span<const uint8_t> in_;
    size_t pos_ = 0;
    uint32_t word_ = 0;
    unsigned count_ = 0;
};

bool nrvDecode(uint8_t method, std::span<const uint8_t> input, size_t expected,
               std::vector<uint8_t>& out, std::string& error) {
    out.clear();
    out.reserve(expected);
    BitReader32 r(input);
    uint32_t lastOffset = 1;
    auto fail = [&](const char* text) { error = text; return false; };
#define NRV_BIT(v) do { if (!r.bit(v)) return fail("compressed bit stream is truncated"); } while (0)
    for (;;) {
        uint32_t b = 0;
        for (;;) { // literals
            NRV_BIT(b);
            if (!b) break;
            uint32_t value = 0;
            if (!r.byte(value)) return fail("compressed literal stream is truncated");
            if (out.size() >= expected) return fail("decompressed data exceeds the declared size");
            out.push_back(static_cast<uint8_t>(value));
        }
        uint32_t offset = 1, length = 0;
        if (method == kMethodNrv2b) {
            do {
                NRV_BIT(b);
                if (offset > 0x00FFFFFFu) return fail("match offset overflow");
                offset = offset * 2 + b;
                NRV_BIT(b);
            } while (!b);
        } else {
            for (;;) {
                NRV_BIT(b);
                if (offset > 0x00FFFFFFu) return fail("match offset overflow");
                offset = offset * 2 + b;
                NRV_BIT(b);
                if (b) break;
                NRV_BIT(b);
                offset = (offset - 1) * 2 + b;
            }
        }
        if (offset == 2) {
            offset = lastOffset;
            if (method != kMethodNrv2b) { NRV_BIT(b); length = b; }
        } else {
            uint32_t low = 0;
            if (!r.byte(low)) return fail("compressed offset byte is truncated");
            offset = (offset - 3) * 256u + low;
            if (offset == 0xFFFFFFFFu) break; // end marker
            if (method != kMethodNrv2b) {
                length = (offset ^ 0xFFFFFFFFu) & 1u;
                offset >>= 1;
            }
            lastOffset = ++offset;
        }
        if (method == kMethodNrv2b) {
            NRV_BIT(b); length = b;
            NRV_BIT(b); length = length * 2 + b;
            if (!length) {
                length = 1;
                do { NRV_BIT(b); if (length > 0x00FFFFFFu) return fail("match length overflow"); length = length * 2 + b; NRV_BIT(b); } while (!b);
                length += 2;
            }
            length += offset > 0xD00 ? 1u : 0u;
        } else if (method == kMethodNrv2d) {
            NRV_BIT(b); length = length * 2 + b;
            if (!length) {
                length = 1;
                do { NRV_BIT(b); if (length > 0x00FFFFFFu) return fail("match length overflow"); length = length * 2 + b; NRV_BIT(b); } while (!b);
                length += 2;
            }
            length += offset > 0x500 ? 1u : 0u;
        } else {
            if (length) { NRV_BIT(b); length = 1 + b; }
            else {
                NRV_BIT(b);
                if (b) { NRV_BIT(b); length = 3 + b; }
                else {
                    length = 1;
                    do { NRV_BIT(b); if (length > 0x00FFFFFFu) return fail("match length overflow"); length = length * 2 + b; NRV_BIT(b); } while (!b);
                    length += 3;
                }
            }
            length += offset > 0x500 ? 1u : 0u;
        }
        // Copy length + 1 bytes (the decoders' "first byte then do/while").
        if (offset > out.size()) return fail("match offset precedes the output");
        if (uint64_t{length} + 1 > expected - out.size()) return fail("decompressed data exceeds the declared size");
        for (uint32_t i = 0; i <= length; ++i) out.push_back(out[out.size() - offset]);
    }
#undef NRV_BIT
    if (out.size() != expected) return fail("decompressed size differs from the pack header");
    if (r.position() != input.size()) return fail("compressed stream has trailing bytes");
    return true;
}

// ---------------------------------------------------------------- filters
// Reverses UPX's x86 call/jump transforms over [start, start + len).
bool unfilter(std::vector<uint8_t>& buf, size_t start, size_t len, uint8_t id, uint8_t cto8,
              uint32_t addvalue, std::string& error) {
    if (start > buf.size() || len > buf.size() - start) { error = "filtered code range is outside the image"; return false; }
    if (len < 6) return true;
    uint8_t* b = buf.data() + start;
    const auto isCall = [](uint8_t op, bool e8, bool e9) { return (e8 && op == 0xE8) || (e9 && op == 0xE9); };
    switch (id) {
    case 0x11: case 0x12: case 0x13: case 0x14: case 0x15: case 0x16: {
        const bool e8 = id == 0x11 || id == 0x13 || id == 0x14 || id == 0x16;
        const bool e9 = id == 0x12 || id == 0x13 || id == 0x15 || id == 0x16;
        const bool swapped = id >= 0x14;
        for (size_t i = 0; i < len - 5; ++i) {
            if (!isCall(b[i], e8, e9)) continue;
            const uint32_t a = static_cast<uint32_t>(i + 1);
            const uint32_t v = swapped ? be32(b + i + 1) : le<uint32_t>(b + i + 1);
            putLe<uint32_t>(b + i + 1, v - a - addvalue);
            i += 4;
        }
        return true;
    }
    case 0x24: case 0x25: case 0x26: case 0x36: case 0x46: case 0x49: {
        const bool e8 = id != 0x25, e9 = id != 0x24;
        const bool jcc = id == 0x49; // ctok: also 0F 8x conditional jumps
        const uint32_t cto = uint32_t{cto8} << 24;
        size_t lastcall = 0;
        for (size_t i = 0; i < len - 5; ++i) {
            const bool cond = isCall(b[i], e8, e9) ||
                (jcc && lastcall != i && i > 0 && b[i - 1] == 0x0F && b[i] >= 0x80 && b[i] <= 0x8F);
            if (!cond || b[i + 1] != cto8) continue;
            const uint32_t jc = be32(b + i + 1);
            putLe<uint32_t>(b + i + 1, jc - static_cast<uint32_t>(i) - 1 - addvalue - cto);
            i += 4;
            lastcall = i + 1;
        }
        return true;
    }
    default:
        error = "unsupported UPX filter 0x" + std::to_string(id);
        return false;
    }
}

// ---------------------------------------------------------------- packed PE
struct Section { uint32_t vsize = 0, vaddr = 0, size = 0, rawptr = 0; };

struct PackedPe {
    size_t pe = 0;
    uint16_t objects = 0, optSize = 0, flags = 0;
    bool is64 = false;
    uint32_t fileAlign = 0;
    size_t ddirs = 0;        // offset of the data directory, relative to "PE\0\0"
    uint32_t nddirs = 0;
    size_t sizeofIh = 0;     // UPX's sizeof_ih: header through the declared directories
    std::vector<Section> sections;
    std::array<std::pair<uint32_t, uint32_t>, 16> dirs{};
};

bool parsePacked(std::span<const uint8_t> f, PackedPe& p, std::string& why) {
    if (f.size() < 0x40 || f[0] != 'M' || f[1] != 'Z') { why = "not an MZ image"; return false; }
    p.pe = le<uint32_t>(f.data() + 0x3C);
    if (p.pe < 0x40 || p.pe > 0x10000 || p.pe + 24 + 2 > f.size() || std::memcmp(f.data() + p.pe, "PE\0\0", 4) != 0) {
        why = "no PE signature"; return false;
    }
    const uint8_t* h = f.data() + p.pe;
    p.objects = le<uint16_t>(h + 6);
    p.optSize = le<uint16_t>(h + 20);
    p.flags = le<uint16_t>(h + 22);
    const uint16_t magic = le<uint16_t>(h + 24);
    if (magic != 0x10B && magic != 0x20B) { why = "unknown optional-header magic"; return false; }
    p.is64 = magic == 0x20B;
    p.ddirs = p.is64 ? 136 : 120;
    if (p.pe + 24 + size_t{p.optSize} > f.size() || 24 + size_t{p.optSize} < p.ddirs) { why = "truncated optional header"; return false; }
    p.fileAlign = le<uint32_t>(h + 60);
    p.nddirs = std::min<uint32_t>(le<uint32_t>(h + p.ddirs - 4), 16);
    p.sizeofIh = p.ddirs + p.nddirs * 8;
    for (uint32_t i = 0; i < p.nddirs && p.ddirs + i * 8 + 8 <= 24 + size_t{p.optSize}; ++i)
        p.dirs[i] = { le<uint32_t>(h + p.ddirs + i * 8), le<uint32_t>(h + p.ddirs + i * 8 + 4) };
    const size_t table = p.pe + 24 + p.optSize;
    if (!p.objects || p.objects > 96 || table + size_t{p.objects} * 40 > f.size()) { why = "bad section table"; return false; }
    for (uint16_t i = 0; i < p.objects; ++i) {
        const uint8_t* s = f.data() + table + i * 40ull;
        p.sections.push_back({ le<uint32_t>(s + 8), le<uint32_t>(s + 12), le<uint32_t>(s + 16), le<uint32_t>(s + 20) });
    }
    return true;
}

bool decodeHeader(std::span<const uint8_t> f, size_t at, size_t span, UpxPackHeader& h) {
    if (at >= f.size()) return false;
    const size_t end = std::min(f.size(), at + span);
    for (size_t i = at; i + 32 <= end; ++i) {
        if (std::memcmp(f.data() + i, "UPX!", 4) != 0) continue;
        const uint8_t* p = f.data() + i;
        UpxPackHeader c;
        c.offset = i;
        c.version = p[4]; c.format = p[5]; c.method = p[6]; c.level = p[7];
        if (c.format != kFormatW32PeI386 && c.format != kFormatW64PeAmd64) continue;
        c.size = c.version <= 3 ? 24 : c.version <= 9 ? 28 : 32;
        if (i + c.size > f.size()) continue;
        c.uAdler = le<uint32_t>(p + 8); c.cAdler = le<uint32_t>(p + 12);
        c.uLen = le<uint32_t>(p + 16); c.cLen = le<uint32_t>(p + 20); c.uFileSize = le<uint32_t>(p + 24);
        c.filter = p[28]; c.filterCto = p[29];
        unsigned sum = 0;
        for (size_t k = 4; k + 1 < c.size; ++k) sum += p[k];
        if (p[c.size - 1] != sum % 251) continue;
        h = c;
        return true;
    }
    return false;
}

class Unpacker {
public:
    Unpacker(std::span<const uint8_t> file, const UpxUnpackOptions& options, const std::function<bool()>& cancelled,
             UpxUnpackResult& result)
        : f_(file), options_(options), cancelled_(cancelled), r_(result) {}
    void run();

private:
    bool fail(UpxUnpackStatus status, std::string text) { r_.status = status; r_.error = std::move(text); return false; }
    bool corrupt(std::string text) { return fail(UpxUnpackStatus::Corrupt, std::move(text)); }
    // Original header field access (UPX pe_header_t offsets from "PE\0\0").
    uint32_t oh32(size_t at) const { return le<uint32_t>(oh_.data() + at); }
    void setOh32(size_t at, uint32_t v) { putLe<uint32_t>(oh_.data() + at, v); }
    uint32_t odAddr(unsigned i) const { return oh32(ddirs_ + i * 8); }
    uint32_t odSize(unsigned i) const { return oh32(ddirs_ + i * 8 + 4); }
    void setOd(unsigned i, uint32_t addr, uint32_t size) { setOh32(ddirs_ + i * 8, addr); setOh32(ddirs_ + i * 8 + 4, size); }
    uint32_t idAddr(unsigned i) const { return in_.dirs[i].first; }
    uint32_t idSize(unsigned i) const { return in_.dirs[i].second; }
    uint32_t osec(size_t i, size_t field) const { return le<uint32_t>(osection_.data() + i * 40 + field); }
    // Bounds-checked RVA views into the decompressed image buffer.
    bool span(uint64_t offset, uint64_t size) const { return offset <= obuf_.size() && size <= obuf_.size() - offset; }
    bool rvaSpan(uint32_t rva, uint64_t size) const { return rva >= rvamin_ && span(rva - rvamin_, size); }
    uint8_t* at(uint32_t rva) { return obuf_.data() + (rva - rvamin_); }
    bool section(size_t index, std::vector<uint8_t>& out);

    bool rebuildImports(size_t& extra);
    bool rebuildRelocs(size_t& extra);
    bool rebuildExports();
    bool rebuildResources(size_t& extra);

    std::span<const uint8_t> f_;
    const UpxUnpackOptions& options_;
    const std::function<bool()>& cancelled_;
    UpxUnpackResult& r_;
    PackedPe in_;
    std::vector<uint8_t> obuf_, oh_, osection_, packed2_, resourceBytes_;
    size_t sizeofOh_ = 0, ddirs_ = 0, extraEnd_ = 0;
    uint32_t rvamin_ = 0, objs_ = 0;
    bool exact_ = false;
};

bool Unpacker::section(size_t index, std::vector<uint8_t>& out) {
    const Section& s = in_.sections[index];
    if (!s.size) { out.clear(); return true; }
    if (s.rawptr > f_.size() || s.size > f_.size() - s.rawptr) return corrupt("a packed section's raw data is truncated");
    out.assign(f_.begin() + s.rawptr, f_.begin() + s.rawptr + s.size);
    out.push_back(0); // allow bounded C-string reads up to the end
    return true;
}

bool Unpacker::rebuildImports(size_t& extra) {
    if (odAddr(kDirImport) == 0 || odSize(kDirImport) <= 20) return true;
    if (extra + 8 > extraEnd_) return corrupt("import metadata is truncated");
    const uint32_t imdata = le<uint32_t>(obuf_.data() + extra);
    const uint32_t inamespos = le<uint32_t>(obuf_.data() + extra + 4);
    extra += 8;
    const uint32_t myImport = idAddr(kDirImport) - in_.sections[2].vaddr;
    if (idAddr(kDirImport) < in_.sections[2].vaddr || myImport >= packed2_.size()) return corrupt("packed import directory is outside its section");
    auto cstr = [&](uint64_t offset, size_t& len) -> const char* {
        if (offset >= packed2_.size()) return nullptr;
        const void* end = std::memchr(packed2_.data() + offset, 0, packed2_.size() - offset);
        if (!end) return nullptr;
        len = static_cast<const uint8_t*>(end) - (packed2_.data() + offset);
        return reinterpret_cast<const char*>(packed2_.data() + offset);
    };
    // Bounded walk over the compressed import list in obuf.
    auto ob = [&](size_t p, size_t n) { return p <= obuf_.size() && n <= obuf_.size() - p; };
    size_t sdllnames = 0;
    for (size_t p = imdata;; ++p) {
        if (!ob(p, 4)) return corrupt("compressed import list is truncated");
        if (!le<uint32_t>(obuf_.data() + p)) break;
        size_t dlen = 0;
        if (!cstr(myImport + uint64_t{le<uint32_t>(obuf_.data() + p)}, dlen)) return corrupt("import DLL name is outside the packed section");
        sdllnames += dlen + 1;
        for (p += 8;;) {
            if (!ob(p, 1)) return corrupt("compressed import entries are truncated");
            const uint8_t kind = obuf_[p];
            if (!kind) break;
            if (kind == 1) {
                const void* end = std::memchr(obuf_.data() + p + 1, 0, obuf_.size() - p - 1);
                if (!end) return corrupt("import name is unterminated");
                p = static_cast<const uint8_t*>(end) - obuf_.data() + 1;
            } else p += kind == 0xFF ? 3 : 5;
        }
    }
    sdllnames = alignUp(static_cast<uint32_t>(sdllnames), 2);
    const size_t ptr = in_.is64 ? 8 : 4;
    const uint64_t ordMask = in_.is64 ? (uint64_t{1} << 63) : (uint64_t{1} << 31);
    uint32_t im = odAddr(kDirImport);
    uint64_t dllnames = inamespos, importednames = inamespos ? uint64_t{inamespos} + sdllnames : 0;
    const uint64_t importedStart = importednames;
    for (size_t p = imdata; le<uint32_t>(obuf_.data() + p) != 0; ++p) {
        if (cancelled_ && cancelled_()) return fail(UpxUnpackStatus::Cancelled, "cancelled");
        size_t dlen = 0;
        const char* dname = cstr(myImport + uint64_t{le<uint32_t>(obuf_.data() + p)}, dlen);
        const uint32_t iatoffs = le<uint32_t>(obuf_.data() + p + 4) + rvamin_;
        if (!rvaSpan(im, 20)) return corrupt("import descriptor is outside the image");
        if (inamespos) {
            if (dllnames > UINT32_MAX || !rvaSpan(static_cast<uint32_t>(dllnames), dlen + 1)) return corrupt("rebuilt DLL name is outside the image");
            std::memcpy(at(static_cast<uint32_t>(dllnames)), dname, dlen + 1);
            putLe<uint32_t>(at(im) + 12, static_cast<uint32_t>(dllnames));
            dllnames += dlen + 1;
        } else {
            const uint32_t nameRva = le<uint32_t>(at(im) + 12);
            if (!rvaSpan(nameRva, dlen + 1)) return corrupt("original DLL name slot is outside the image");
            std::memcpy(at(nameRva), dname, dlen + 1);
        }
        putLe<uint32_t>(at(im) + 16, iatoffs);
        ++r_.importDescriptors;
        uint32_t newiat = iatoffs;
        for (p += 8; ob(p, 1) && obuf_[p]; newiat += static_cast<uint32_t>(ptr)) {
            if (!rvaSpan(newiat, ptr)) return corrupt("rebuilt IAT slot is outside the image");
            const uint8_t kind = obuf_[p];
            if (kind == 1) {
                ++p;
                const size_t ilen = std::strlen(reinterpret_cast<const char*>(obuf_.data() + p)) + 1;
                if (inamespos) {
                    if ((importednames - importedStart) & 1) importednames -= 1;
                    if (importednames > UINT32_MAX || !rvaSpan(static_cast<uint32_t>(importednames), ilen + 2)) return corrupt("rebuilt import name is outside the image");
                    std::memmove(at(static_cast<uint32_t>(importednames)) + 2, obuf_.data() + p, ilen);
                    if (in_.is64) putLe<uint64_t>(at(newiat), importednames); else putLe<uint32_t>(at(newiat), static_cast<uint32_t>(importednames));
                    importednames += 2 + ilen;
                } else {
                    const uint64_t hint = in_.is64 ? le<uint64_t>(at(newiat)) : le<uint32_t>(at(newiat));
                    if (hint > UINT32_MAX - 2 || !rvaSpan(static_cast<uint32_t>(hint) + 2, ilen)) return corrupt("original import name slot is outside the image");
                    std::memmove(at(static_cast<uint32_t>(hint) + 2), obuf_.data() + p, ilen); // may overlap
                }
                p += ilen;
            } else if (kind == 0xFF) {
                if (!ob(p, 3)) return corrupt("ordinal import is truncated");
                const uint64_t value = le<uint16_t>(obuf_.data() + p + 1) + ordMask;
                if (in_.is64) putLe<uint64_t>(at(newiat), value); else putLe<uint32_t>(at(newiat), static_cast<uint32_t>(value));
                p += 3;
            } else {
                if (!ob(p, 5)) return corrupt("ordinal import is truncated");
                const uint64_t source = myImport + uint64_t{le<uint32_t>(obuf_.data() + p + 1)};
                if (source > packed2_.size() || ptr > packed2_.size() - source) return corrupt("ordinal thunk is outside the packed section");
                std::memcpy(at(newiat), packed2_.data() + source, ptr);
                p += 5;
            }
            ++r_.importThunks;
            if (!ob(p, 1)) return corrupt("compressed import entries are truncated");
        }
        if (!ob(p, 1)) return corrupt("compressed import entries are truncated");
        if (!rvaSpan(newiat, ptr)) return corrupt("IAT terminator is outside the image");
        std::memset(at(newiat), 0, ptr);
        im += 20;
        if (!ob(p + 1, 4)) return corrupt("compressed import list is truncated");
    }
    return true;
}

bool Unpacker::rebuildRelocs(size_t& extra) {
    const uint16_t flags = le<uint16_t>(oh_.data() + 22);
    if (!odAddr(kDirBaseReloc) || !odSize(kDirBaseReloc) || (flags & kRelocsStripped)) return true;
    if (odSize(kDirBaseReloc) == 8) {
        if (!rvaSpan(odAddr(kDirBaseReloc), 8)) return corrupt("relocation directory is outside the image");
        static const uint8_t kEmpty[8] = { 0, 0, 0, 0, 8, 0, 0, 0 };
        std::memcpy(at(odAddr(kDirBaseReloc)), kEmpty, 8);
        return true;
    }
    uint32_t crelocs = 0; uint8_t big = 0;
    const size_t headway = obuf_.size() - extra;
    if (headway >= 8) {
        crelocs = le<uint32_t>(obuf_.data() + extra); extra += 4;
        if (headway >= 9) big = obuf_[extra++];
    }
    if (crelocs > obuf_.size()) return corrupt("compressed relocations are outside the image");
    struct Entry { uint32_t pos; uint8_t type; };
    std::vector<Entry> entries;
    size_t fix = crelocs;
    uint32_t pc = static_cast<uint32_t>(-4);
    const unsigned width = in_.is64 ? 8 : 4;
    const uint64_t imageBase = in_.is64 ? le<uint64_t>(oh_.data() + 48) : uint64_t{oh32(52)};
    const uint64_t delta = imageBase + rvamin_;
    for (;;) {
        if (fix >= obuf_.size()) return corrupt("compressed relocations are unterminated");
        const uint8_t first = obuf_[fix];
        if (!first) break;
        uint32_t step = 0;
        if (first < 0xF0) { step = first; ++fix; }
        else {
            if (fix + 3 > obuf_.size()) return corrupt("compressed relocation is truncated");
            step = (first & 0x0Fu) * 0x10000u + le<uint16_t>(obuf_.data() + fix + 1);
            fix += 3;
            if (!step) {
                if (fix + 4 > obuf_.size()) return corrupt("compressed relocation is truncated");
                step = le<uint32_t>(obuf_.data() + fix); fix += 4;
            }
        }
        if (step < 4) return corrupt("overlapping relocations");
        pc += step;
        if (uint64_t{pc} + 4 > crelocs || uint64_t{pc} + width > obuf_.size()) return corrupt("relocation outside the image");
        uint8_t* p = obuf_.data() + pc;
        std::reverse(p, p + width); // stored big-endian
        if (in_.is64) putLe<uint64_t>(p, le<uint64_t>(p) + delta);
        else putLe<uint32_t>(p, le<uint32_t>(p) + static_cast<uint32_t>(delta));
        entries.push_back({ pc + rvamin_, static_cast<uint8_t>(in_.is64 ? 10 : 3) });
        if (entries.size() > (64u << 20)) return fail(UpxUnpackStatus::OutputLimit, "too many relocations");
    }
    size_t q = fix + 1; // 16-bit relocation lists follow the terminator
    if (big & 6) {
        auto value = [&](size_t i, uint32_t& v) { if (i + 4 > obuf_.size()) return false; v = le<uint32_t>(obuf_.data() + i); return true; };
        uint32_t v = 0;
        for (; value(q, v) && v; q += 4) entries.push_back({ v + rvamin_, static_cast<uint8_t>((big & 4) ? 2 : 1) });
        if ((big & 6) == 6) for (q += 4; value(q, v) && v; q += 4) entries.push_back({ v + rvamin_, 1 });
    }
    r_.relocations = static_cast<uint32_t>(entries.size());
    if (exact_) return true;
    std::sort(entries.begin(), entries.end(), [](const Entry& a, const Entry& b) {
        return a.pos != b.pos ? a.pos < b.pos : a.type < b.type;
    });
    std::vector<uint8_t> table;
    size_t block = SIZE_MAX;
    uint32_t page = 0;
    auto finishBlock = [&] {
        if (block == SIZE_MAX) return;
        while ((table.size() - block) & 3) table.push_back(0);
        putLe<uint32_t>(table.data() + block + 4, static_cast<uint32_t>(table.size() - block));
    };
    for (size_t i = 0; i < entries.size(); ++i) {
        if (i > 0 && entries[i].pos == entries[i - 1].pos) return corrupt("duplicate relocations");
        if (i == 0 || entries[i].pos - page >= 0x1000) {
            finishBlock();
            page = entries[i].pos & ~0xFFFu;
            block = table.size();
            table.resize(table.size() + 8, 0);
            putLe<uint32_t>(table.data() + block, page);
        }
        const uint16_t word = static_cast<uint16_t>((entries[i].type << 12) | (entries[i].pos & 0xFFF));
        table.push_back(static_cast<uint8_t>(word)); table.push_back(static_cast<uint8_t>(word >> 8));
    }
    finishBlock();
    if (!rvaSpan(odAddr(kDirBaseReloc), table.size())) return corrupt("rebuilt relocations do not fit the image");
    std::memcpy(at(odAddr(kDirBaseReloc)), table.data(), table.size());
    setOd(kDirBaseReloc, odAddr(kDirBaseReloc), static_cast<uint32_t>(table.size()));
    return true;
}

bool Unpacker::rebuildExports() {
    if (odSize(kDirExport) == 0 || odAddr(kDirExport) == idAddr(kDirExport)) return true;
    const uint32_t base = in_.sections[2].vaddr;
    const uint32_t eoffs = idAddr(kDirExport), esize = idSize(kDirExport);
    if (!esize) return true;
    if (eoffs < base || uint64_t{eoffs} - base + esize > packed2_.size() - 1) return corrupt("packed export directory is outside its section");
    auto rel = [&](uint32_t rva) { return packed2_.data() + (rva - base); };
    const uint64_t end = uint64_t{eoffs} + esize;
    auto inside = [&](uint32_t rva, uint64_t n) { return rva >= eoffs && rva <= end && n <= end - rva; };
    auto cstr = [&](uint32_t rva, std::string& out) {
        if (!inside(rva, 1)) return false;
        const uint8_t* p = rel(rva);
        const void* z = std::memchr(p, 0, static_cast<size_t>(end - rva));
        if (!z) return false;
        out.assign(reinterpret_cast<const char*>(p), static_cast<const uint8_t*>(z) - p);
        return true;
    };
    std::array<uint8_t, 40> edir{};
    std::memcpy(edir.data(), rel(eoffs), 40);
    const uint32_t nameRva = le<uint32_t>(edir.data() + 12), functions = le<uint32_t>(edir.data() + 20);
    const uint32_t names = le<uint32_t>(edir.data() + 24), addr = le<uint32_t>(edir.data() + 28);
    const uint32_t namePtrs = le<uint32_t>(edir.data() + 32), ords = le<uint32_t>(edir.data() + 36);
    std::string ename;
    if (!nameRva || !cstr(nameRva, ename)) return corrupt("bad export name");
    if (functions > (1u << 20) || names > (1u << 20) || !inside(addr, uint64_t{functions} * 4) ||
        !inside(namePtrs, uint64_t{names} * 4) || !inside(ords, uint64_t{names} * 2)) return corrupt("bad export tables");
    std::vector<std::string> nameList(names), forwards(functions);
    size_t size = 40 + ename.size() + 1 + size_t{functions} * 4 + size_t{names} * 4 + size_t{names} * 2;
    for (uint32_t i = 0; i < names; ++i) {
        if (!cstr(le<uint32_t>(rel(namePtrs) + i * 4), nameList[i])) return corrupt("bad export name entry");
        size += nameList[i].size() + 1;
    }
    std::vector<uint32_t> fp(functions);
    std::memcpy(fp.data(), rel(addr), size_t{functions} * 4);
    std::vector<uint8_t> isForward(functions, 0);
    for (uint32_t i = 0; i < functions; ++i) {
        if (fp[i] >= eoffs && fp[i] < end) {
            if (!cstr(fp[i], forwards[i])) return corrupt("bad export forwarder");
            isForward[i] = 1;
            size += forwards[i].size() + 1;
        }
    }
    const uint32_t newoffs = odAddr(kDirExport);
    const uint32_t soexport = alignUp(static_cast<uint32_t>(size), 4);
    std::vector<uint8_t> out(soexport, 0);
    const size_t functionp = 40, namep = functionp + size_t{functions} * 4, ordinalp = namep + size_t{names} * 4,
                 enamep = ordinalp + size_t{names} * 2;
    size_t cursor = enamep + ename.size() + 1;
    putLe<uint32_t>(edir.data() + 28, newoffs + static_cast<uint32_t>(functionp));
    putLe<uint32_t>(edir.data() + 36, newoffs + static_cast<uint32_t>(ordinalp));
    std::memcpy(out.data() + ordinalp, rel(ords), size_t{names} * 2);
    putLe<uint32_t>(edir.data() + 12, newoffs + static_cast<uint32_t>(enamep));
    std::memcpy(out.data() + enamep, ename.c_str(), ename.size() + 1);
    putLe<uint32_t>(edir.data() + 32, newoffs + static_cast<uint32_t>(namep));
    for (uint32_t i = 0; i < names; ++i) {
        std::memcpy(out.data() + cursor, nameList[i].c_str(), nameList[i].size() + 1);
        putLe<uint32_t>(out.data() + namep + i * 4, newoffs + static_cast<uint32_t>(cursor));
        cursor += nameList[i].size() + 1;
    }
    std::memcpy(out.data() + functionp, fp.data(), size_t{functions} * 4);
    for (uint32_t i = 0; i < functions; ++i) {
        if (!isForward[i]) continue;
        std::memcpy(out.data() + cursor, forwards[i].c_str(), forwards[i].size() + 1);
        putLe<uint32_t>(out.data() + functionp + i * 4, newoffs + static_cast<uint32_t>(cursor));
        cursor += forwards[i].size() + 1;
    }
    std::memcpy(out.data(), edir.data(), 40);
    if (!rvaSpan(newoffs, out.size())) return corrupt("rebuilt exports do not fit the image");
    std::memcpy(at(newoffs), out.data(), out.size());
    r_.exportsRebuilt = true;
    return true;
}

bool Unpacker::rebuildResources(size_t& extra) {
    if (odSize(kDirResource) == 0 || idSize(kDirResource) == 0) return true;
    if (extra + 2 > obuf_.size()) return corrupt("resource metadata is truncated");
    uint16_t icondirCount = le<uint16_t>(obuf_.data() + extra);
    extra += 2;
    const uint32_t lastvaddr = in_.sections[in_.objects - 1].vaddr;
    const uint32_t vaddr = idAddr(kDirResource);
    const std::vector<uint8_t>& rb = resourceBytes_;
    if (vaddr < lastvaddr || vaddr - lastvaddr > rb.size()) return corrupt("packed resource directory is outside its section");
    const size_t start = vaddr - lastvaddr;
    auto ok = [&](uint64_t off, uint64_t n) { return off <= rb.size() && n <= rb.size() - off; };
    struct Node {
        uint32_t id = 0;
        std::vector<uint8_t> name;
        std::array<uint8_t, 16> dir{};
        std::vector<std::unique_ptr<Node>> children;
        std::array<uint8_t, 16> data{};
        uint32_t newoffset = 0;
        Node* parent = nullptr;
    };
    size_t dsize = 0, ssize = 0, nodes = 0;
    std::vector<Node*> leaves;
    std::function<bool(size_t, Node*, unsigned)> convert = [&](size_t off, Node* node, unsigned level) -> bool {
        if (++nodes > 65536) return false;
        if (level == 3) {
            if (!ok(start + off, 16)) return false;
            std::memcpy(node->data.data(), rb.data() + start + off, 16);
            dsize += 16;
            leaves.push_back(node);
            return true;
        }
        if (!ok(start + off, 16)) return false;
        std::memcpy(node->dir.data(), rb.data() + start + off, 16);
        const unsigned count = le<uint16_t>(rb.data() + start + off + 12) + le<uint16_t>(rb.data() + start + off + 14);
        if (!count || !ok(start + off + 16, uint64_t{count} * 8)) return false;
        for (unsigned i = 0; i < count; ++i) {
            const uint8_t* e = rb.data() + start + off + 16 + i * 8;
            const uint32_t tnl = le<uint32_t>(e), child = le<uint32_t>(e + 4);
            if (((child & 0x80000000u) == 0) != (level == 2)) return false;
            auto c = std::make_unique<Node>();
            c->parent = node;
            c->id = tnl;
            if (tnl & 0x80000000u) {
                const size_t n = start + (tnl & 0x7FFFFFFFu);
                if (!ok(n, 2)) return false;
                const size_t len = 2 + 2 * size_t{le<uint16_t>(rb.data() + n)};
                if (!ok(n, len)) return false;
                c->name.assign(rb.begin() + n, rb.begin() + n + len);
                ssize += len;
            }
            if (!convert(child & 0x7FFFFFFFu, c.get(), level + 1)) return false;
            node->children.push_back(std::move(c));
        }
        dsize += 16 + size_t{count} * 8;
        return true;
    };
    Node root;
    if (!convert(0, &root, 0)) return corrupt("unsupported or corrupted resource tree");
    for (Node* leaf : leaves) {
        const uint32_t offs = le<uint32_t>(leaf->data.data());
        if (offs <= vaddr) continue;
        const uint32_t size = alignUp(le<uint32_t>(leaf->data.data() + 4), 4);
        if (offs < lastvaddr || offs - lastvaddr < 4 || !ok(offs - lastvaddr, size)) return corrupt("uncompressed resource is outside its section");
        const uint32_t origoffs = le<uint32_t>(rb.data() + (offs - lastvaddr) - 4);
        leaf->newoffset = origoffs;
        if (!rvaSpan(origoffs, size)) return corrupt("restored resource does not fit the image");
        std::memcpy(at(origoffs), rb.data() + (offs - lastvaddr), size);
        ++r_.resourcesRestored;
        const Node* type = leaf->parent && leaf->parent->parent ? leaf->parent->parent : nullptr;
        if (icondirCount && type && type->id == 14 /* RT_GROUP_ICON */) {
            if (!rvaSpan(origoffs + 4, 2)) return corrupt("group icon does not fit the image");
            putLe<uint16_t>(at(origoffs + 4), icondirCount);
            icondirCount = 0;
        }
    }
    const size_t dirsize = alignUp(static_cast<uint32_t>(dsize + ssize), 4);
    if (!dirsize) return true;
    std::vector<uint8_t> out(dirsize, 0);
    size_t bpos = 0, spos = dsize;
    std::function<bool(const Node*, unsigned)> build = [&](const Node* node, unsigned level) -> bool {
        if (level == 3) {
            if (bpos + 16 > dirsize) return false;
            std::memcpy(out.data() + bpos, node->data.data(), 16);
            if (node->newoffset) putLe<uint32_t>(out.data() + bpos, node->newoffset);
            bpos += 16;
            return true;
        }
        const size_t self = bpos, count = node->children.size();
        if (bpos + 16 + count * 8 > dirsize) return false;
        std::memcpy(out.data() + bpos, node->dir.data(), 16);
        bpos += 16 + count * 8;
        for (size_t i = 0; i < count; ++i) {
            const Node* c = node->children[i].get();
            uint8_t* e = out.data() + self + 16 + i * 8;
            putLe<uint32_t>(e, c->id);
            putLe<uint32_t>(e + 4, static_cast<uint32_t>(bpos) | (level < 2 ? 0x80000000u : 0u));
            if (!c->name.empty()) {
                putLe<uint32_t>(e, static_cast<uint32_t>(spos) | 0x80000000u);
                if (spos + c->name.size() > dirsize) return false;
                std::memcpy(out.data() + spos, c->name.data(), c->name.size());
                spos += c->name.size();
            }
            if (!build(c, level + 1)) return false;
        }
        return true;
    };
    if (!build(&root, 0)) return corrupt("corrupted resources");
    if (!rvaSpan(odAddr(kDirResource), 16)) return corrupt("resource directory is outside the image");
    if (le<uint32_t>(at(odAddr(kDirResource)) + 12) == 0) {
        if (!rvaSpan(odAddr(kDirResource), out.size())) return corrupt("rebuilt resource directory does not fit the image");
        std::memcpy(at(odAddr(kDirResource)), out.data(), out.size());
    }
    return true;
}

void Unpacker::run() {
    std::string why;
    if (!parsePacked(f_, in_, why)) { r_.status = UpxUnpackStatus::NotUpx; r_.error = why; return; }
    UpxPackHeader& h = r_.header;
    if (!ProbeUpxPe(f_, h, why)) { r_.status = UpxUnpackStatus::NotUpx; r_.error = why; return; }
    r_.recognized = true;
    r_.is64 = in_.is64;
    r_.isDll = (in_.flags & kFileDll) != 0;
    if (h.version < 12 || h.version > kExactVersion) { fail(UpxUnpackStatus::Unsupported, "unsupported UPX PE format version " + std::to_string(h.version)); return; }
    if ((h.format == kFormatW64PeAmd64) != in_.is64) { corrupt("pack-header format does not match the PE width"); return; }
    if (in_.objects < 3 || in_.sections[2].size == 0) { corrupt("UPX PE images have at least three sections"); return; }
    if (in_.fileAlign == 0) { corrupt("unexpected value in the PE header"); return; }
    if (h.uLen > options_.maxOutputBytes) { fail(UpxUnpackStatus::OutputLimit, "decompressed size exceeds the output limit"); return; }
    const size_t cstart = h.offset + h.size;
    if (cstart > f_.size() || h.cLen > f_.size() - cstart) { corrupt("compressed data is truncated"); return; }
    const auto compressed = f_.subspan(cstart, h.cLen);
    if (adler32(compressed.data(), compressed.size()) != h.cAdler) { corrupt("compressed-data checksum mismatch"); return; }
    if (cancelled_ && cancelled_()) { fail(UpxUnpackStatus::Cancelled, "cancelled"); return; }
    std::string error;
    if (h.method == kMethodNrv2b || h.method == kMethodNrv2d || h.method == kMethodNrv2e) {
        if (!nrvDecode(h.method, compressed, h.uLen, obuf_, error)) { corrupt(error); return; }
    } else if (h.method == kMethodLzma) {
        if (compressed.size() < 3) { corrupt("LZMA stream is truncated"); return; }
        const unsigned pb = compressed[0] & 7, lp = compressed[1] >> 4, lc = compressed[1] & 15;
        if (pb >= 5 || lp >= 5 || lc >= 9 || static_cast<unsigned>(compressed[0] >> 3) != lc + lp) { corrupt("bad UPX LZMA properties"); return; }
        if (!DecodeRawLzma1(compressed.data() + 2, compressed.size() - 2, lc, lp, pb, h.uLen, obuf_, error, cancelled_)) {
            corrupt("LZMA: " + error); return;
        }
    } else { fail(UpxUnpackStatus::Unsupported, std::string("unsupported compression method ") + UpxMethodName(h.method)); return; }
    if (adler32(obuf_.data(), obuf_.size()) != h.uAdler) { corrupt("decompressed-data checksum mismatch"); return; }

    exact_ = h.version == kExactVersion;
    r_.exact = exact_;
    const size_t ulen = obuf_.size();
    if (ulen < 4) { corrupt("decompressed data is too short"); return; }
    uint32_t trailerFlags = 0, gapSize = 0;
    size_t gapOffset = 0;
    if (exact_) {
        if (ulen < 12) { corrupt("corrupted exact metadata"); return; }
        trailerFlags = le<uint32_t>(obuf_.data() + ulen - 12);
        gapSize = le<uint32_t>(obuf_.data() + ulen - 8);
        if (trailerFlags & ~(kExactRelocs | kExactImports)) { corrupt("unknown exact flags"); return; }
        if (gapSize > ulen - 12) { corrupt("bad exact gaps"); return; }
        gapOffset = ulen - 12 - gapSize;
    }
    extraEnd_ = ulen;
    size_t extra = le<uint32_t>(obuf_.data() + ulen - 4);
    sizeofOh_ = in_.sizeofIh;
    ddirs_ = in_.ddirs;
    oh_.assign(in_.is64 ? 264 : 248, 0);
    if (sizeofOh_ > oh_.size() || extra > ulen || sizeofOh_ > ulen - extra) { corrupt("bad extra_info offset"); return; }
    std::memcpy(oh_.data(), obuf_.data() + extra, sizeofOh_);
    extra += sizeofOh_;
    objs_ = le<uint16_t>(oh_.data() + 6);
    if (!objs_ || objs_ > 96 || uint64_t{objs_} * 40 > ulen - extra) { corrupt("bad original section table"); return; }
    osection_.assign(obuf_.begin() + extra, obuf_.begin() + extra + objs_ * 40);
    extra += objs_ * 40;
    rvamin_ = osec(0, 12);
    r_.imageBase = in_.is64 ? le<uint64_t>(oh_.data() + 48) : oh32(52);
    r_.entryRva = oh32(40);

    if (!section(2, packed2_)) return;
    // Allow rebuilds and aligned section reads to reach the declared image end.
    const uint64_t imageSpan = std::max<uint64_t>(ulen, oh32(80) > rvamin_ ? uint64_t{oh32(80)} - rvamin_ : 0);
    if (imageSpan + in_.fileAlign > options_.maxOutputBytes) { fail(UpxUnpackStatus::OutputLimit, "restored image exceeds the output limit"); return; }
    obuf_.resize(static_cast<size_t>(imageSpan) + std::max<uint32_t>(in_.fileAlign, oh32(60)), 0);

    if (h.filter) {
        const uint32_t codebase = exact_ && oh32(44) == 0 ? rvamin_ : oh32(44);
        if (codebase < rvamin_) { corrupt("code base precedes the first section"); return; }
        if (!unfilter(obuf_, codebase - rvamin_, oh32(28), h.filter, h.filterCto, codebase - rvamin_, error)) {
            fail(error.rfind("unsupported", 0) == 0 ? UpxUnpackStatus::Unsupported : UpxUnpackStatus::Corrupt, error); return;
        }
        static const char* const kHex = "0123456789abcdef";
        r_.notes.push_back(std::string("reversed UPX filter 0x") + kHex[h.filter >> 4] + kHex[h.filter & 15]);
    }
    if (!exact_ && (in_.flags & kRelocsStripped)) {
        putLe<uint16_t>(oh_.data() + 22, static_cast<uint16_t>(le<uint16_t>(oh_.data() + 22) | kRelocsStripped));
        setOd(kDirBaseReloc, 0, 0);
    }
    if (exact_) {
        if (trailerFlags & kExactImports) extra += 8;
    } else if (!rebuildImports(extra)) return;
    if ((!exact_ || (trailerFlags & kExactRelocs)) && !rebuildRelocs(extra)) return;
    if (!exact_ && !rebuildExports()) return;
    if (in_.objects > 3) { if (!section(3, resourceBytes_)) return; }
    else resourceBytes_ = packed2_;
    if (!exact_ && !rebuildResources(extra)) return;
    if (!exact_) {
        setOd(kDirIat, 0, 0);
        setOd(kDirBoundImport, 0, 0);
        const uint32_t align = oh32(60);
        setOh32(84, alignUp(static_cast<uint32_t>(in_.pe + oh_.size() + objs_ * 40ull), align)); // SizeOfHeaders
        setOh32(88, 0); // CheckSum
    }
    if (cancelled_ && cancelled_()) { fail(UpxUnpackStatus::Cancelled, "cancelled"); return; }

    // ---- assemble the restored file
    const Section& last = in_.sections[in_.objects - 1];
    const uint64_t packedEnd = alignUp(last.rawptr + last.size, in_.fileAlign);
    const uint64_t overlay = packedEnd < f_.size() ? f_.size() - packedEnd : 0;
    std::vector<uint8_t>& out = r_.image;
    out.assign(f_.begin(), f_.begin() + in_.pe);
    out.insert(out.end(), oh_.begin(), oh_.begin() + sizeofOh_);
    out.insert(out.end(), osection_.begin(), osection_.end());
    auto appendImage = [&](uint32_t rva, uint64_t size) {
        if (rva < rvamin_) return false;
        const uint64_t offset = rva - rvamin_;
        if (out.size() + size > options_.maxOutputBytes) return false;
        const uint64_t have = offset < obuf_.size() ? std::min<uint64_t>(size, obuf_.size() - offset) : 0;
        if (have) out.insert(out.end(), obuf_.begin() + static_cast<size_t>(offset), obuf_.begin() + static_cast<size_t>(offset + have));
        out.resize(out.size() + static_cast<size_t>(size - have), 0);
        return true;
    };
    if (!exact_) {
        size_t first = 0;
        while (first < objs_ && osec(first, 20) == 0) ++first;
        if (first >= objs_) { corrupt("no section with raw data"); return; }
        if (out.size() > osec(first, 20)) { corrupt("original headers overlap the first section"); return; }
        out.resize(osec(first, 20), 0);
        const uint32_t align = oh32(60);
        for (size_t i = 0; i < objs_; ++i) {
            if (!osec(i, 20)) continue;
            if (!appendImage(osec(i, 12), alignUp(osec(i, 16), align))) { fail(UpxUnpackStatus::OutputLimit, "restored section exceeds limits"); return; }
        }
    } else {
        std::vector<size_t> order;
        for (size_t i = 0; i < objs_; ++i) {
            if (!osec(i, 20)) continue;
            size_t pos = order.size();
            order.push_back(i);
            while (pos && osec(order[pos - 1], 20) > osec(i, 20)) { order[pos] = order[pos - 1]; --pos; }
            order[pos] = i;
        }
        uint32_t used = 0;
        for (size_t i : order) {
            if (out.size() > osec(i, 20)) { corrupt("overlapping raw sections"); return; }
            const uint64_t gap = osec(i, 20) - out.size();
            if (gap > gapSize - used) { corrupt("corrupted exact gaps"); return; }
            out.insert(out.end(), obuf_.begin() + gapOffset + used, obuf_.begin() + gapOffset + used + static_cast<size_t>(gap));
            used += static_cast<uint32_t>(gap);
            const uint32_t rva = osec(i, 12), size = osec(i, 16);
            if (rva < rvamin_ || uint64_t{rva} - rvamin_ + size > ulen) { corrupt("bad exact section"); return; }
            if (!appendImage(rva, size)) { fail(UpxUnpackStatus::OutputLimit, "restored section exceeds limits"); return; }
        }
        if (used != gapSize) { corrupt("unused exact gaps"); return; }
    }
    out.insert(out.end(), f_.end() - static_cast<ptrdiff_t>(overlay), f_.end());
    if (!exact_ && in_.pe + sizeofOh_ <= out.size()) {
        // Non-exact UPX repacking rewrites section raw offsets. Clear stale COFF
        // symbol fields when their table was not preserved in the trailing overlay,
        // and repair or clear IMAGE_DIRECTORY_ENTRY_DEBUG raw pointers so downstream
        // tools (such as DbgHelp) never dereference pre-pack raw file offsets.
        const uint32_t symOff = le<uint32_t>(out.data() + in_.pe + 12);
        const uint32_t symCnt = le<uint32_t>(out.data() + in_.pe + 16);
        if (symOff != 0 || symCnt != 0) {
            const uint64_t symBytes = static_cast<uint64_t>(symCnt) * 18ull;
            bool validCoff = symOff != 0 && symOff <= out.size() &&
                             symBytes + 4ull <= out.size() - symOff;
            if (validCoff) {
                const uint32_t strSz = le<uint32_t>(out.data() + symOff + symBytes);
                validCoff = strSz >= 4u && symBytes + strSz <= out.size() - symOff;
            }
            if (!validCoff) {
                putLe<uint32_t>(out.data() + in_.pe + 12, 0);
                putLe<uint32_t>(out.data() + in_.pe + 16, 0);
            }
        }
        constexpr unsigned kDirDebug = 6;
        if (ddirs_ + (kDirDebug + 1) * 8ull <= sizeofOh_) {
            const uint32_t dbgRva = le<uint32_t>(out.data() + in_.pe + ddirs_ + kDirDebug * 8ull);
            const uint32_t dbgSz  = le<uint32_t>(out.data() + in_.pe + ddirs_ + kDirDebug * 8ull + 4ull);
            if (dbgRva != 0 || dbgSz != 0) {
                auto mapOutRva = [&](uint32_t rva, uint64_t len, uint64_t& rawOut) -> bool {
                    if (rva == 0) return false;
                    for (size_t i = 0; i < objs_; ++i) {
                        const uint32_t vsz = osec(i, 8), va = osec(i, 12);
                        const uint32_t rsz = osec(i, 16), rptr = osec(i, 20);
                        const uint64_t vspan = std::max<uint64_t>(vsz, rsz);
                        if (!vspan || rva < va || static_cast<uint64_t>(rva) - va >= vspan) continue;
                        const uint64_t delta = static_cast<uint64_t>(rva) - va;
                        if (!rptr || delta >= rsz || len > rsz - delta) return false;
                        const uint64_t fo = static_cast<uint64_t>(rptr) + delta;
                        if (fo > out.size() || len > out.size() - fo) return false;
                        rawOut = fo;
                        return true;
                    }
                    return false;
                };
                uint64_t dbgRaw = 0;
                bool validDbg = dbgRva != 0 && dbgSz >= 28u && (dbgSz % 28u) == 0 &&
                                dbgSz <= 64u * 28u && mapOutRva(dbgRva, dbgSz, dbgRaw);
                if (validDbg) {
                    const uint32_t count = dbgSz / 28u;
                    for (uint32_t i = 0; i < count; ++i) {
                        uint8_t* ent = out.data() + dbgRaw + static_cast<size_t>(i) * 28u;
                        const uint32_t szData = le<uint32_t>(ent + 16);
                        const uint32_t addrRaw = le<uint32_t>(ent + 20);
                        const uint32_t ptrRaw = le<uint32_t>(ent + 24);
                        if (szData == 0) continue;
                        uint64_t mappedRaw = 0;
                        if (addrRaw != 0 && mapOutRva(addrRaw, szData, mappedRaw) &&
                            mappedRaw <= UINT32_MAX) {
                            putLe<uint32_t>(ent + 24, static_cast<uint32_t>(mappedRaw));
                        } else if (addrRaw != 0 || ptrRaw == 0 || ptrRaw > out.size() ||
                                   szData > out.size() - ptrRaw) {
                            validDbg = false;
                            break;
                        }
                    }
                }
                if (!validDbg) {
                    putLe<uint32_t>(out.data() + in_.pe + ddirs_ + kDirDebug * 8ull, 0);
                    putLe<uint32_t>(out.data() + in_.pe + ddirs_ + kDirDebug * 8ull + 4ull, 0);
                }
            }
        }
    }
    r_.overlayBytes = overlay;
    r_.status = UpxUnpackStatus::Ok;
}

} // namespace

bool ProbeUpxPe(std::span<const uint8_t> file, UpxPackHeader& header, std::string& reason) {
    PackedPe pe;
    if (!parsePacked(file, pe, reason)) return false;
    if (pe.objects < 2) { reason = "too few sections for UPX"; return false; }
    // Current versions place the header just before UPX1's raw data; older
    // ones at the start of the third section.
    const Section& second = pe.sections[1];
    if (second.rawptr >= 64 && decodeHeader(file, second.rawptr - 64, 1024, header)) return true;
    if (pe.objects > 2 && decodeHeader(file, pe.sections[2].rawptr, 1024, header)) return true;
    uint32_t streamLen = 0, streamAdler = 0;
    size_t streamOff = 0;
    if (ProbeDsUpx1Stream(file, streamLen, streamAdler, streamOff)) {
        header = {};
        header.offset = streamOff >= 0x28 ? streamOff - 0x28 : streamOff;
        header.size = 0x28;
        header.version = kExactVersion;
        header.format = pe.is64 ? kFormatW64PeAmd64 : kFormatW32PeI386;
        header.method = kMethodDsUpx1Stream;
        header.uAdler = streamAdler;
        header.cAdler = streamAdler;
        header.uLen = streamLen;
        header.cLen = streamLen;
        header.uFileSize = streamLen;
        return true;
    }
    reason = "no valid UPX pack header";
    return false;
}

UpxUnpackResult UpxUnpackPe(std::span<const uint8_t> file, const UpxUnpackOptions& options,
                            const std::function<bool()>& cancelled) {
    UpxUnpackResult result;
    // Fast path for DisasmStudio/UPX1 stream containers (0x55505831) when no classic UPX! header exists.
    {
        UpxPackHeader probed;
        std::string probeReason;
        if (ProbeUpxPe(file, probed, probeReason) && probed.method == kMethodDsUpx1Stream) {
            result.recognized = true;
            result.header = probed;
            result.exact = true;
            if (cancelled && cancelled()) {
                result.status = UpxUnpackStatus::Cancelled;
                result.error = "cancelled";
                return result;
            }
            if (probed.uLen > options.maxOutputBytes) {
                result.status = UpxUnpackStatus::OutputLimit;
                result.error = "decompressed size exceeds the output limit";
                return result;
            }
            std::vector<uint8_t> restored;
            std::string err;
            if (!UnpackDsUpx1Stream(file, restored, nullptr, &err)) {
                result.status = UpxUnpackStatus::Corrupt;
                result.error = err.empty() ? "corrupt UPX1 stream container" : err;
                return result;
            }
            if (restored.size() > options.maxOutputBytes) {
                result.status = UpxUnpackStatus::OutputLimit;
                result.error = "restored image exceeds the output limit";
                return result;
            }
            PackedPe innerPe;
            std::string innerWhy;
            if (!parsePacked(restored, innerPe, innerWhy)) {
                result.status = UpxUnpackStatus::Corrupt;
                result.error = "restored UPX1 payload failed PE validation: " + innerWhy;
                return result;
            }
            result.is64 = innerPe.is64;
            result.isDll = (innerPe.flags & kFileDll) != 0;
            const size_t optOff = innerPe.pe + 24;
            if (optOff + (innerPe.is64 ? 32 : 32) <= restored.size()) {
                result.entryRva = le<uint32_t>(restored.data() + optOff + 16);
                result.imageBase = innerPe.is64
                    ? le<uint64_t>(restored.data() + optOff + 24)
                    : static_cast<uint64_t>(le<uint32_t>(restored.data() + optOff + 28));
            }
            result.notes.push_back("Restored exact disk-layout PE from verified UPX1 (0x55505831) stream container.");
            result.image = std::move(restored);
            result.status = UpxUnpackStatus::Ok;
            return result;
        }
    }
    Unpacker unpacker(file, options, cancelled, result);
    unpacker.run();
    if (result.status != UpxUnpackStatus::Ok) result.image.clear();
    return result;
}

bool UpxDecompressNrv(uint8_t method, std::span<const uint8_t> input, size_t expected,
                      std::vector<uint8_t>& output, std::string& error) {
    if (method != kMethodNrv2b && method != kMethodNrv2d && method != kMethodNrv2e) { error = "not an NRV method"; return false; }
    return nrvDecode(method, input, expected, output, error);
}

const char* UpxMethodName(uint8_t method) noexcept {
    switch (method) {
    case kMethodNrv2b: return "NRV2B";
    case kMethodNrv2d: return "NRV2D";
    case kMethodNrv2e: return "NRV2E";
    case kMethodLzma: return "LZMA";
    case kMethodDsUpx1Stream: return "UPX1-Stream";
    default: return "unknown";
    }
}

const char* UpxUnpackStatusName(UpxUnpackStatus status) noexcept {
    switch (status) {
    case UpxUnpackStatus::Ok: return "restored";
    case UpxUnpackStatus::NotUpx: return "not a UPX PE";
    case UpxUnpackStatus::Unsupported: return "unsupported UPX variant";
    case UpxUnpackStatus::Corrupt: return "corrupt or modified UPX image";
    case UpxUnpackStatus::Cancelled: return "cancelled";
    case UpxUnpackStatus::OutputLimit: return "output limit reached";
    }
    return "unknown";
}

} // namespace ds
