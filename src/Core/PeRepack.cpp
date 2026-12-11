#include "PeRepack.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <utility>

namespace ds {
namespace {

constexpr uint32_t kUpx1StreamMagic = 0x55505831u; // 'UPX1' LE32
constexpr uint32_t kDspkMagic       = 0x4B505344u; // 'DSPK' LE32
constexpr uint32_t kDspkVersion     = 1u;
constexpr uint32_t kXorshiftSeed    = 0x9E3779B9u;
constexpr size_t   kMaxPayloadBytes = 256u * 1024u * 1024u;
constexpr uint32_t kMaxImageSize    = 512u * 1024u * 1024u;
constexpr size_t   kMaxContextBytes = 256u * 1024u;
constexpr size_t   kMaxContextItems = 2048u;
constexpr size_t   kMaxItemTextLen  = 4096u;
constexpr size_t   kMaxNotesLen     = 64u * 1024u;

constexpr uint16_t kMachineI386     = 0x014Cu;
constexpr uint16_t kMachineAmd64    = 0x8664u;
constexpr uint16_t kOptMagicPe32    = 0x010Bu;
constexpr uint16_t kOptMagicPe32P   = 0x020Bu;
constexpr uint16_t kCharRelocsStrip = 0x0001u;
constexpr uint16_t kCharExecImage   = 0x0002u;
constexpr uint16_t kChar32Bit       = 0x0100u;
constexpr uint16_t kCharLargeAddr   = 0x0020u;
constexpr uint16_t kCharDll         = 0x2000u;
constexpr uint16_t kDllHighEntropy  = 0x0020u;
constexpr uint16_t kDllDynamicBase  = 0x0040u;
constexpr uint16_t kDllForceInteg   = 0x0080u;
constexpr uint16_t kDllNxCompat     = 0x0100u;
constexpr uint16_t kDllGuardCf      = 0x4000u;
constexpr uint32_t kScnUpx0         = 0xE0000080u; // UNINIT | R | W | X
constexpr uint32_t kScnUpx1         = 0xE0000060u; // CODE | INIT | R | W | X
constexpr uint32_t kScnRsrc         = 0x40000040u; // INIT | R

template <class T>
bool readLe(std::span<const uint8_t> buf, size_t off, T& out) {
    if (off > buf.size() || sizeof(T) > buf.size() - off) return false;
    std::memcpy(&out, buf.data() + off, sizeof(T));
    return true;
}

template <class T>
void putLe(std::vector<uint8_t>& buf, size_t off, T value) {
    if (off + sizeof(T) > buf.size()) buf.resize(off + sizeof(T), 0);
    std::memcpy(buf.data() + off, &value, sizeof(T));
}

template <class T>
void appendLe(std::vector<uint8_t>& buf, T value) {
    const size_t pos = buf.size();
    buf.resize(pos + sizeof(T), 0);
    std::memcpy(buf.data() + pos, &value, sizeof(T));
}

uint32_t alignUp32(uint32_t v, uint32_t a) {
    if (!a) return v;
    const uint64_t rem = static_cast<uint64_t>(v) + (a - 1);
    const uint64_t aligned = (rem / a) * a;
    return aligned > UINT32_MAX ? UINT32_MAX : static_cast<uint32_t>(aligned);
}

size_t alignUpSize(size_t v, size_t a) {
    return a ? ((v + a - 1) / a) * a : v;
}

uint32_t computeAdler32(std::span<const uint8_t> data) {
    uint32_t a = 1, b = 0;
    const uint8_t* p = data.data();
    size_t n = data.size();
    while (n) {
        const size_t chunk = std::min<size_t>(n, 5552);
        for (size_t i = 0; i < chunk; ++i) {
            a += p[i];
            b += a;
        }
        a %= 65521u;
        b %= 65521u;
        p += chunk;
        n -= chunk;
    }
    return (b << 16) | a;
}

void xorShiftTransform(std::span<const uint8_t> src, std::vector<uint8_t>& dst) {
    dst.resize(src.size());
    uint32_t x = kXorshiftSeed;
    for (size_t i = 0; i < src.size(); ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        dst[i] = static_cast<uint8_t>(src[i] ^ (x & 0xFFu));
    }
}

struct ParsedPeInfo {
    bool is64 = false;
    uint32_t peOffset = 0;
    uint16_t optSize = 0;
    uint16_t machine = 0;
    uint16_t numSections = 0;
    uint16_t fileCharacteristics = 0;
    uint16_t subsystem = 3; // CUI
    uint16_t dllCharacteristics = 0;
    uint64_t imageBase = 0;
    uint32_t entryRva = 0;
    uint32_t sectionAlignment = 0x1000;
    uint32_t fileAlignment = 0x200;
    uint32_t sizeOfImage = 0;
    uint32_t sizeOfHeaders = 0;
    uint64_t stackReserve = 0x100000;
    uint64_t stackCommit = 0x1000;
    uint64_t heapReserve = 0x100000;
    uint64_t heapCommit = 0x1000;
    uint32_t exportRva = 0, exportSize = 0;
    uint32_t importRva = 0, importSize = 0;
    uint32_t rsrcRva = 0, rsrcSize = 0;
    uint32_t pdataRva = 0, pdataSize = 0;
    uint32_t certFileOff = 0, certSize = 0;
    uint32_t relocRva = 0, relocSize = 0;
    uint32_t tlsRva = 0, tlsSize = 0;
    uint32_t loadCfgRva = 0, loadCfgSize = 0;
    uint32_t delayImpRva = 0, delayImpSize = 0;
    uint32_t clrRva = 0, clrSize = 0;
    struct Sec {
        char name[9]{};
        uint32_t virtualSize = 0;
        uint32_t virtualAddress = 0;
        uint32_t rawSize = 0;
        uint32_t rawOffset = 0;
        uint32_t characteristics = 0;
    };
    std::vector<Sec> sections;
};

bool parseDiskPeBasic(std::span<const uint8_t> bytes, ParsedPeInfo& out, std::string* error) {
    auto fail = [&](const char* msg) {
        if (error) *error = msg;
        return false;
    };
    if (bytes.size() < 0x100) return fail("Input is too small to be a valid PE executable.");
    uint16_t mz = 0;
    uint32_t peOff = 0, sig = 0;
    if (!readLe(bytes, 0, mz) || mz != 0x5A4Du) return fail("Input does not start with an MZ header.");
    if (!readLe(bytes, 0x3C, peOff) || peOff < 0x40 || peOff > bytes.size() - 24)
        return fail("PE header offset (e_lfanew) is out of range.");
    if (!readLe(bytes, peOff, sig) || sig != 0x00004550u)
        return fail("Missing PE\\0\\0 signature.");
    out.peOffset = peOff;

    uint16_t optSize = 0, optMagic = 0;
    if (!readLe(bytes, peOff + 4, out.machine) ||
        !readLe(bytes, peOff + 6, out.numSections) ||
        !readLe(bytes, peOff + 20, optSize) ||
        !readLe(bytes, peOff + 22, out.fileCharacteristics))
        return fail("Truncated COFF file header.");
    out.optSize = optSize;

    if (out.numSections == 0 || out.numSections > 96)
        return fail("PE section count is zero or exceeds safety cap.");

    const size_t optOff = static_cast<size_t>(peOff) + 24;
    if (optOff > bytes.size() || optSize > bytes.size() - optOff ||
        !readLe(bytes, optOff, optMagic))
        return fail("Truncated PE optional header.");

    if (optMagic == kOptMagicPe32P && out.machine == kMachineAmd64) {
        out.is64 = true;
        if (optSize < 112) return fail("PE32+ optional header is too small.");
    } else if (optMagic == kOptMagicPe32 && out.machine == kMachineI386) {
        out.is64 = false;
        if (optSize < 96) return fail("PE32 optional header is too small.");
    } else {
        return fail("Only x86 PE32 and x64 PE32+ images are supported for repacking.");
    }

    if (!readLe(bytes, optOff + 16, out.entryRva) ||
        !readLe(bytes, optOff + 32, out.sectionAlignment) ||
        !readLe(bytes, optOff + 36, out.fileAlignment) ||
        !readLe(bytes, optOff + 56, out.sizeOfImage) ||
        !readLe(bytes, optOff + 60, out.sizeOfHeaders) ||
        !readLe(bytes, optOff + 68, out.subsystem) ||
        !readLe(bytes, optOff + 70, out.dllCharacteristics))
        return fail("Could not read core PE optional header fields.");

    if (out.is64) {
        if (!readLe(bytes, optOff + 24, out.imageBase)) return false;
        (void)readLe(bytes, optOff + 72, out.stackReserve);
        (void)readLe(bytes, optOff + 80, out.stackCommit);
        (void)readLe(bytes, optOff + 88, out.heapReserve);
        (void)readLe(bytes, optOff + 96, out.heapCommit);
    } else {
        uint32_t base32 = 0, sr = 0, sc = 0, hr = 0, hc = 0;
        if (!readLe(bytes, optOff + 28, base32)) return false;
        out.imageBase = base32;
        if (readLe(bytes, optOff + 72, sr)) out.stackReserve = sr;
        if (readLe(bytes, optOff + 76, sc)) out.stackCommit = sc;
        if (readLe(bytes, optOff + 80, hr)) out.heapReserve = hr;
        if (readLe(bytes, optOff + 84, hc)) out.heapCommit = hc;
    }

    const size_t ddOff = optOff + (out.is64 ? 112u : 96u);
    uint32_t numRva = 0;
    if (!readLe(bytes, optOff + (out.is64 ? 108u : 92u), numRva)) numRva = 0;
    auto readDir = [&](uint32_t idx, uint32_t& rvaOut, uint32_t& sizeOut) {
        if (numRva > idx && ddOff + (static_cast<size_t>(idx) + 1) * 8 <= optOff + optSize) {
            (void)readLe(bytes, ddOff + static_cast<size_t>(idx) * 8, rvaOut);
            (void)readLe(bytes, ddOff + static_cast<size_t>(idx) * 8 + 4, sizeOut);
        }
    };
    readDir(0, out.exportRva, out.exportSize);
    readDir(1, out.importRva, out.importSize);
    readDir(2, out.rsrcRva, out.rsrcSize);
    readDir(3, out.pdataRva, out.pdataSize);
    readDir(4, out.certFileOff, out.certSize);
    readDir(5, out.relocRva, out.relocSize);
    readDir(9, out.tlsRva, out.tlsSize);
    readDir(10, out.loadCfgRva, out.loadCfgSize);
    readDir(13, out.delayImpRva, out.delayImpSize);
    readDir(14, out.clrRva, out.clrSize);

    const size_t secTable = optOff + optSize;
    if (secTable + static_cast<size_t>(out.numSections) * 40 > bytes.size())
        return fail("PE section table is truncated.");

    out.sections.clear();
    out.sections.reserve(out.numSections);
    for (uint16_t i = 0; i < out.numSections; ++i) {
        const size_t sh = secTable + static_cast<size_t>(i) * 40;
        ParsedPeInfo::Sec s;
        std::memcpy(s.name, bytes.data() + sh, 8);
        s.name[8] = '\0';
        (void)readLe(bytes, sh + 8, s.virtualSize);
        (void)readLe(bytes, sh + 12, s.virtualAddress);
        (void)readLe(bytes, sh + 16, s.rawSize);
        (void)readLe(bytes, sh + 20, s.rawOffset);
        (void)readLe(bytes, sh + 36, s.characteristics);
        if (s.rawSize && (static_cast<uint64_t>(s.rawOffset) + s.rawSize > bytes.size()))
            return fail("A PE section raw span exceeds the input buffer.");
        out.sections.push_back(s);
    }
    return true;
}

bool peRvaToFileOffset(const ParsedPeInfo& pe, size_t fileLen, uint32_t rva, size_t& offOut) {
    for (const auto& s : pe.sections) {
        const uint32_t span = std::max(s.virtualSize, s.rawSize);
        if (rva >= s.virtualAddress && rva - s.virtualAddress < span) {
            const uint32_t delta = rva - s.virtualAddress;
            if (delta < s.rawSize && static_cast<uint64_t>(s.rawOffset) + delta < fileLen) {
                offOut = static_cast<size_t>(s.rawOffset) + delta;
                return true;
            }
            return false;
        }
    }
    if (rva < pe.sizeOfHeaders && rva < fileLen) {
        offOut = rva;
        return true;
    }
    return false;
}

bool peFileOffsetToRva(const ParsedPeInfo& pe, size_t fileOff, uint32_t& rvaOut) {
    for (const auto& s : pe.sections) {
        if (s.rawSize == 0) continue;
        if (fileOff >= s.rawOffset && fileOff - s.rawOffset < s.rawSize) {
            const uint32_t delta = static_cast<uint32_t>(fileOff - s.rawOffset);
            if (s.virtualSize != 0 && delta >= s.virtualSize) return false;
            rvaOut = s.virtualAddress + delta;
            return rvaOut >= 0x1000u && rvaOut < pe.sizeOfImage;
        }
    }
    return false;
}

struct MappedPatchSpan {
    uint32_t rva = 0;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
};

void extractMappedPatchSpans(const ParsedPeInfo& pe,
                             std::span<const uint8_t> sourcePe,
                             std::span<const uint8_t> pristinePe,
                             std::vector<MappedPatchSpan>& spansOut,
                             size_t& unmappedDiffBytesOut) {
    spansOut.clear();
    unmappedDiffBytesOut = 0;
    const size_t common = std::min(sourcePe.size(), pristinePe.size());
    for (size_t i = 0; i < common; ++i) {
        if (sourcePe[i] == pristinePe[i]) continue;
        uint32_t rva = 0;
        if (!peFileOffsetToRva(pe, i, rva)) {
            ++unmappedDiffBytesOut;
            continue;
        }
        if (!spansOut.empty() &&
            spansOut.back().patchedBytes.size() < 256u &&
            spansOut.back().rva + static_cast<uint32_t>(spansOut.back().patchedBytes.size()) == rva) {
            spansOut.back().origBytes.push_back(pristinePe[i]);
            spansOut.back().patchedBytes.push_back(sourcePe[i]);
        } else {
            MappedPatchSpan sp;
            sp.rva = rva;
            sp.origBytes.push_back(pristinePe[i]);
            sp.patchedBytes.push_back(sourcePe[i]);
            spansOut.push_back(std::move(sp));
        }
    }
    if (sourcePe.size() != pristinePe.size()) {
        unmappedDiffBytesOut += sourcePe.size() > pristinePe.size()
            ? sourcePe.size() - pristinePe.size()
            : pristinePe.size() - sourcePe.size();
    }
}

uint32_t appendUtf16AsciiZ(std::vector<uint8_t>& buf, uint32_t secRva, const std::string& text) {
    buf.resize(alignUpSize(buf.size(), 2), 0);
    const uint32_t rva = secRva + static_cast<uint32_t>(buf.size());
    // Minimal UTF-8 -> UTF-16LE converter supporting full BMP & surrogate pairs for Windows paths/filenames.
    size_t i = 0;
    while (i < text.size()) {
        uint32_t cp = static_cast<uint8_t>(text[i]);
        if (cp < 0x80u) {
            ++i;
        } else if ((cp & 0xE0u) == 0xC0u && i + 1 < text.size()) {
            cp = ((cp & 0x1Fu) << 6) | (static_cast<uint8_t>(text[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((cp & 0xF0u) == 0xE0u && i + 2 < text.size()) {
            cp = ((cp & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(text[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(text[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((cp & 0xF8u) == 0xF0u && i + 3 < text.size()) {
            cp = ((cp & 0x07u) << 18) |
                 ((static_cast<uint8_t>(text[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(text[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(text[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = '?';
            ++i;
        }
        if (cp <= 0xFFFFu) {
            appendLe<uint16_t>(buf, static_cast<uint16_t>(cp));
        } else {
            cp -= 0x10000u;
            appendLe<uint16_t>(buf, static_cast<uint16_t>(0xD800u + ((cp >> 10) & 0x3FFu)));
            appendLe<uint16_t>(buf, static_cast<uint16_t>(0xDC00u + (cp & 0x3FFu)));
        }
    }
    appendLe<uint16_t>(buf, 0u);
    return rva;
}

bool relocateRsrcTree(std::vector<uint8_t>& buf,
                      uint32_t dirOff,
                      uint32_t oldBaseRva,
                      uint32_t newBaseRva,
                      int depth,
                      std::vector<uint32_t>& visitedDirs,
                      std::vector<uint32_t>& visitedData) {
    if (depth > 8 || visitedDirs.size() > 4096 || visitedData.size() > 8192) return false;
    if (std::find(visitedDirs.begin(), visitedDirs.end(), dirOff) != visitedDirs.end()) return true;
    visitedDirs.push_back(dirOff);
    if (dirOff > buf.size() || 16 > buf.size() - dirOff) return false;
    uint16_t named = 0, id = 0;
    if (!readLe(buf, dirOff + 12, named) || !readLe(buf, dirOff + 14, id)) return false;
    const size_t count = static_cast<size_t>(named) + id;
    if (count > 4096 || count * 8 > buf.size() - (dirOff + 16)) return false;
    for (size_t i = 0; i < count; ++i) {
        uint32_t offToData = 0;
        if (!readLe(buf, dirOff + 16 + i * 8 + 4, offToData)) return false;
        if ((offToData & 0x80000000u) != 0) {
            if (!relocateRsrcTree(buf, offToData & 0x7FFFFFFFu, oldBaseRva, newBaseRva,
                                  depth + 1, visitedDirs, visitedData))
                return false;
        } else {
            if (std::find(visitedData.begin(), visitedData.end(), offToData) != visitedData.end())
                continue;
            visitedData.push_back(offToData);
            if (offToData > buf.size() || 16 > buf.size() - offToData) return false;
            uint32_t dataRva = 0, dataSize = 0;
            if (!readLe(buf, offToData, dataRva) || !readLe(buf, offToData + 4, dataSize)) return false;
            if (dataRva < oldBaseRva) return false;
            const uint32_t rel = dataRva - oldBaseRva;
            if (rel > buf.size() || dataSize > buf.size() - rel) return false;
            putLe<uint32_t>(buf, offToData, rel + newBaseRva);
        }
    }
    return true;
}

// Deterministic bounded TLV serializer for embedded analyst context.
// Format: "DSCX"(4) | ver=1(4) | sourceHash(8) | len+sourceName | len+notes |
//         count+names | count+comments | count+bookmarks
constexpr uint32_t kCtxMagic = 0x58435344u; // 'DSCX'

std::vector<uint8_t> serializeContext(const PeRepackEmbeddedContext& ctx) {
    std::vector<uint8_t> out;
    if (ctx.empty()) return out;

    auto appendStr = [&](const std::string& s, size_t maxLen) {
        const size_t len = std::min(s.size(), maxLen);
        appendLe<uint32_t>(out, static_cast<uint32_t>(len));
        out.insert(out.end(), s.begin(), s.begin() + static_cast<ptrdiff_t>(len));
    };
    auto appendItems = [&](const std::vector<PeRepackContextItem>& items) {
        const size_t count = std::min(items.size(), kMaxContextItems);
        const size_t countPos = out.size();
        appendLe<uint32_t>(out, 0u);
        uint32_t written = 0;
        for (size_t i = 0; i < count; ++i) {
            const size_t len = std::min(items[i].text.size(), kMaxItemTextLen);
            if (out.size() + 12 + len > kMaxContextBytes) break;
            appendLe<uint64_t>(out, items[i].va);
            appendLe<uint32_t>(out, static_cast<uint32_t>(len));
            out.insert(out.end(), items[i].text.begin(),
                       items[i].text.begin() + static_cast<ptrdiff_t>(len));
            ++written;
        }
        putLe<uint32_t>(out, countPos, written);
    };

    appendLe<uint32_t>(out, kCtxMagic);
    appendLe<uint32_t>(out, 1u);
    appendLe<uint64_t>(out, ctx.sourceHash);
    appendStr(ctx.sourceName, kMaxItemTextLen);
    appendStr(ctx.notes, kMaxNotesLen);
    appendItems(ctx.names);
    appendItems(ctx.comments);
    appendItems(ctx.bookmarks);
    if (out.size() > kMaxContextBytes) out.clear();
    return out;
}

bool deserializeContext(std::span<const uint8_t> data, PeRepackEmbeddedContext& out) {
    out = {};
    if (data.size() < 16 || data.size() > kMaxContextBytes) return false;
    uint32_t magic = 0, ver = 0;
    if (!readLe(data, 0, magic) || magic != kCtxMagic ||
        !readLe(data, 4, ver) || ver != 1u ||
        !readLe(data, 8, out.sourceHash))
        return false;
    size_t pos = 16;
    auto readStr = [&](std::string& dst, size_t maxLen) -> bool {
        uint32_t len = 0;
        if (!readLe(data, pos, len) || len > maxLen) return false;
        pos += 4;
        if (len > data.size() - pos) return false;
        dst.assign(reinterpret_cast<const char*>(data.data() + pos), len);
        pos += len;
        return true;
    };
    auto readItems = [&](std::vector<PeRepackContextItem>& dst) -> bool {
        uint32_t count = 0;
        if (!readLe(data, pos, count) || count > kMaxContextItems) return false;
        pos += 4;
        dst.reserve(count);
        for (uint32_t i = 0; i < count; ++i) {
            PeRepackContextItem item;
            if (!readLe(data, pos, item.va)) return false;
            pos += 8;
            if (!readStr(item.text, kMaxItemTextLen)) return false;
            dst.push_back(std::move(item));
        }
        return true;
    };
    return readStr(out.sourceName, kMaxItemTextLen) &&
           readStr(out.notes, kMaxNotesLen) &&
           readItems(out.names) &&
           readItems(out.comments) &&
           readItems(out.bookmarks);
}

// Tiny assembler helper with rel32 label patching so stubs never suffer short-branch overflow.
class CodeEmitter {
public:
    explicit CodeEmitter(uint32_t baseRva) : baseRva_(baseRva) {}

    size_t size() const { return code_.size(); }
    uint32_t currentRva() const { return baseRva_ + static_cast<uint32_t>(code_.size()); }
    const std::vector<uint8_t>& bytes() const { return code_; }

    size_t newLabel() {
        labels_.push_back(std::numeric_limits<size_t>::max());
        return labels_.size() - 1;
    }
    void bind(size_t label) {
        labels_[label] = code_.size();
    }

    void b(uint8_t v) { code_.push_back(v); }
    void bs(std::initializer_list<uint8_t> list) { code_.insert(code_.end(), list.begin(), list.end()); }
    void u32(uint32_t v) { appendLe<uint32_t>(code_, v); }
    void i32(int32_t v) { appendLe<int32_t>(code_, v); }

    void jmp(size_t label) {
        b(0xE9);
        fixups_.push_back({ code_.size(), label });
        i32(0);
    }
    void jcc(uint8_t cc, size_t label) { // 0x84=jz, 0x85=jnz, 0x82=jb, 0x83=jae, 0x88=js
        b(0x0F);
        b(cc);
        fixups_.push_back({ code_.size(), label });
        i32(0);
    }

    // Emit RIP-relative disp32 targeting `targetRva` from the end of this 4-byte disp.
    void ripDispToRva(uint32_t targetRva) {
        const uint32_t nextIpRva = currentRva() + 4;
        const int32_t disp = static_cast<int32_t>(static_cast<int64_t>(targetRva) - static_cast<int64_t>(nextIpRva));
        i32(disp);
    }

    // x64 structured instruction helpers (reg: 0=rax,1=rcx,2=rdx,3=rbx,4=rsp,5=rbp,6=rsi,7=rdi,8..15=r8..r15)
    void callRipIat64(uint32_t iatRva) {
        bs({ 0xFF, 0x15 });
        ripDispToRva(iatRva);
    }
    void leaFromR12(uint8_t reg, uint32_t disp) {
        b(static_cast<uint8_t>(0x49u | ((reg >= 8) ? 0x04u : 0u)));
        b(0x8Du);
        b(static_cast<uint8_t>(0x84u | ((reg & 7u) << 3)));
        b(0x24u);
        u32(disp);
    }
    void movR64FromR12(uint8_t reg, uint32_t disp) {
        b(static_cast<uint8_t>(0x49u | ((reg >= 8) ? 0x04u : 0u)));
        b(0x8Bu);
        b(static_cast<uint8_t>(0x84u | ((reg & 7u) << 3)));
        b(0x24u);
        u32(disp);
    }
    void movR32FromR12(uint8_t reg, uint32_t disp) {
        b(static_cast<uint8_t>(0x41u | ((reg >= 8) ? 0x04u : 0u)));
        b(0x8Bu);
        b(static_cast<uint8_t>(0x84u | ((reg & 7u) << 3)));
        b(0x24u);
        u32(disp);
    }
    void movRspDisp8FromR64(uint8_t disp8, uint8_t reg) {
        b(static_cast<uint8_t>(0x48u | ((reg >= 8) ? 0x04u : 0u)));
        b(0x89u);
        b(static_cast<uint8_t>(0x44u | ((reg & 7u) << 3)));
        b(0x24u);
        b(disp8);
    }
    void movRegImm32(uint8_t reg, uint32_t imm) {
        if (reg >= 8) b(0x41u);
        b(static_cast<uint8_t>(0xB8u + (reg & 7u)));
        u32(imm);
    }
    // x86 structured instruction helpers (ebx = actualBase)
    void leaFromEbx32(uint8_t reg, uint32_t disp) {
        b(0x8Du);
        b(static_cast<uint8_t>(0x83u | ((reg & 7u) << 3)));
        u32(disp);
    }
    void movFromEbx32(uint8_t reg, uint32_t disp) {
        b(0x8Bu);
        b(static_cast<uint8_t>(0x83u | ((reg & 7u) << 3)));
        u32(disp);
    }
    void callEbxIat32(uint32_t iatRva) {
        bs({ 0xFF, 0x93 });
        u32(iatRva);
    }

    bool finalize() {
        for (const auto& f : fixups_) {
            if (f.label >= labels_.size() || labels_[f.label] == std::numeric_limits<size_t>::max())
                return false;
            const int64_t target = static_cast<int64_t>(labels_[f.label]);
            const int64_t nextIp = static_cast<int64_t>(f.patchOffset + 4);
            const int32_t disp = static_cast<int32_t>(target - nextIp);
            putLe<int32_t>(code_, f.patchOffset, disp);
        }
        return true;
    }

private:
    struct Fixup { size_t patchOffset; size_t label; };
    uint32_t baseRva_ = 0;
    std::vector<uint8_t> code_;
    std::vector<size_t> labels_;
    std::vector<Fixup> fixups_;
};

struct StubConfig {
    uint32_t stubRva = 0;
    uint32_t payloadRva = 0;
    uint32_t payloadLen = 0;
    uint32_t scratchRva = 0;
    uint32_t iatLoadLibRva = 0;
    uint32_t iatGetProcRva = 0;
    uint32_t iatVirtualProtectRva = 0;
    uint32_t iatRtlAddFuncRva = 0;
    uint32_t origEntryRva = 0;
    uint32_t headerCopyLen = 0;
    bool applySectionProtects = true;
    uint32_t pdataRva = 0;
    uint32_t pdataEntryCount = 0;
    uint32_t tlsIndexRva = 0;
    uint32_t tlsCallbacksRva = 0;
    uint32_t dllUnpackedFlagRva = 0;
};

// Emit the runnable x64 unpack, section-map, relocate, IAT-resolve, scrub,
// and exact `5D 5F 5E 5B E9 <disp32>` tail-jump stub.
bool emitX64Stub(const StubConfig& cfg,
                 std::vector<uint8_t>& outStub,
                 uint32_t& tailJumpRvaOut) {
    CodeEmitter e(cfg.stubRva);
    const size_t lEpilogue = e.newLabel();

    // Prologue: push rbx, rsi, rdi, rbp, r12..r15, and entry volatile args rcx..r9 (96 bytes),
    // then sub rsp, 0x38 (56 bytes -> 16-byte aligned + shadow + oldProtect + savedTlsIndex).
    e.bs({ 0x53, 0x56, 0x57, 0x55 });
    e.bs({ 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57 });
    e.bs({ 0x51, 0x52, 0x41, 0x50, 0x41, 0x51 });
    e.bs({ 0x48, 0x83, 0xEC, 0x38 });
    e.b(0xFC);

    if (cfg.dllUnpackedFlagRva != 0) {
        e.bs({ 0x48, 0x8D, 0x05 }); e.ripDispToRva(cfg.dllUnpackedFlagRva);
        e.bs({ 0x80, 0x38, 0x00 });
        e.jcc(0x85, lEpilogue);
        e.bs({ 0x83, 0xFA, 0x01 });
        e.jcc(0x85, lEpilogue);
        e.bs({ 0xC6, 0x00, 0x01 });
    }

    // r12 = actualImageBase (RIP-relative to RVA 0), r13 = scratchPtr
    e.bs({ 0x4C, 0x8D, 0x25 }); e.ripDispToRva(0);
    e.bs({ 0x4C, 0x8D, 0x2D }); e.ripDispToRva(cfg.scratchRva);

    if (cfg.tlsIndexRva != 0) {
        e.b(0xB8); e.u32(cfg.tlsIndexRva);
        e.bs({ 0x41, 0x8B, 0x04, 0x04 });
        e.bs({ 0x89, 0x44, 0x24, 0x28 });
    }

    // ---- Step A: Xorshift32 decode payload into scratch ----
    e.bs({ 0x48, 0x8D, 0x35 }); e.ripDispToRva(cfg.payloadRva);
    e.bs({ 0x4C, 0x89, 0xEF });
    e.b(0xB9); e.u32(cfg.payloadLen);
    e.b(0xBA); e.u32(kXorshiftSeed);

    const size_t lDecLoop = e.newLabel();
    const size_t lDecDone = e.newLabel();
    e.bind(lDecLoop);
    e.bs({ 0x85, 0xC9 });                               // test ecx, ecx
    e.jcc(0x84, lDecDone);                              // jz lDecDone
    e.bs({ 0x89, 0xD0, 0xC1, 0xE0, 0x0D, 0x31, 0xC2 }); // mov eax, edx; shl eax, 13; xor edx, eax
    e.bs({ 0x89, 0xD0, 0xC1, 0xE8, 0x11, 0x31, 0xC2 }); // mov eax, edx; shr eax, 17; xor edx, eax
    e.bs({ 0x89, 0xD0, 0xC1, 0xE0, 0x05, 0x31, 0xC2 }); // mov eax, edx; shl eax, 5;  xor edx, eax
    e.bs({ 0xAC, 0x30, 0xD0, 0xAA });                   // lodsb; xor al, dl; stosb
    e.bs({ 0xFF, 0xC9 });                               // dec ecx
    e.jmp(lDecLoop);
    e.bind(lDecDone);

    // ---- Step B: Map payload sections from scratch (r13) into actualBase (r12) ----
    e.bs({ 0x41, 0x8B, 0x45, 0x3C });                   // mov eax, [r13 + 0x3C] (e_lfanew)
    e.bs({ 0x4C, 0x01, 0xE8 });                         // add rax, r13
    e.bs({ 0x49, 0x89, 0xC6 });                         // mov r14, rax (ntHeadersPtr)
    e.bs({ 0x41, 0x0F, 0xB7, 0x5E, 0x06 });             // movzx ebx, word ptr [r14 + 6] (NumberOfSections)
    e.bs({ 0x41, 0x0F, 0xB7, 0x46, 0x14 });             // movzx eax, word ptr [r14 + 0x14] (SizeOfOptionalHeader)
    e.bs({ 0x49, 0x8D, 0x6C, 0x06, 0x18 });             // lea rbp, [r14 + rax + 0x18]

    const size_t lSecLoop = e.newLabel();
    const size_t lSecNext = e.newLabel();
    const size_t lSecDone = e.newLabel();
    e.bind(lSecLoop);
    e.bs({ 0x85, 0xDB });                               // test ebx, ebx
    e.jcc(0x84, lSecDone);                              // jz lSecDone
    e.bs({ 0x8B, 0x4D, 0x10 });                         // mov ecx, [rbp + 0x10] (SizeOfRawData)
    e.bs({ 0x8B, 0x45, 0x08 });                         // mov eax, [rbp + 0x08] (VirtualSize)
    e.bs({ 0x85, 0xC0, 0x74, 0x05, 0x39, 0xC8, 0x0F, 0x42, 0xC8 }); // if (vsize && vsize < rsize) ecx = vsize
    e.bs({ 0x85, 0xC9 });                               // test ecx, ecx
    e.jcc(0x84, lSecNext);                              // jz lSecNext
    e.bs({ 0x8B, 0x75, 0x14 });                         // mov esi, [rbp + 0x14] (PointerToRawData)
    e.bs({ 0x4C, 0x01, 0xEE });                         // add rsi, r13
    e.bs({ 0x8B, 0x7D, 0x0C });                         // mov edi, [rbp + 0x0C] (VirtualAddress)
    e.bs({ 0x4C, 0x01, 0xE7 });                         // add rdi, r12
    e.bs({ 0xF3, 0xA4 });                               // rep movsb
    e.bind(lSecNext);
    e.bs({ 0x48, 0x83, 0xC5, 0x28 });                   // add rbp, 0x28
    e.bs({ 0xFF, 0xCB });                               // dec ebx
    e.jmp(lSecLoop);
    e.bind(lSecDone);

    // ---- Step C: Apply Base Relocations if actualBase != payload.ImageBase ----
    const size_t lRelocDone = e.newLabel();
    const size_t lRelocBlk  = e.newLabel();
    const size_t lRelocEnt  = e.newLabel();
    const size_t lRelocHl   = e.newLabel();

    e.bs({ 0x49, 0x8B, 0x46, 0x30 });                   // mov rax, [r14 + 0x30] (PE32+ ImageBase)
    e.bs({ 0x4C, 0x89, 0xE3 });                         // mov rbx, r12
    e.bs({ 0x48, 0x29, 0xC3 });                         // sub rbx, rax (delta)
    e.bs({ 0x48, 0x85, 0xDB });                         // test rbx, rbx
    e.jcc(0x84, lRelocDone);                            // jz lRelocDone
    e.bs({ 0x41, 0x8B, 0xB6, 0xB0, 0x00, 0x00, 0x00 }); // mov esi, [r14 + 0xB0] (DataDir[5].RVA)
    e.bs({ 0x41, 0x8B, 0x8E, 0xB4, 0x00, 0x00, 0x00 }); // mov ecx, [r14 + 0xB4] (DataDir[5].Size)
    e.bs({ 0x85, 0xF6 }); e.jcc(0x84, lRelocDone);
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lRelocDone);
    e.bs({ 0x4C, 0x01, 0xE6 });                         // add rsi, r12
    e.bs({ 0x48, 0x8D, 0x3C, 0x0E });                   // lea rdi, [rsi + rcx]

    e.bind(lRelocBlk);
    e.bs({ 0x48, 0x39, 0xFE });                         // cmp rsi, rdi
    e.jcc(0x83, lRelocDone);                            // jae lRelocDone
    e.bs({ 0x8B, 0x16 });                               // mov edx, [rsi] (PageRVA)
    e.bs({ 0x8B, 0x4E, 0x04 });                         // mov ecx, [rsi + 4] (BlockSize)
    e.bs({ 0x83, 0xF9, 0x08 });                         // cmp ecx, 8
    e.jcc(0x82, lRelocDone);                            // jb lRelocDone
    e.bs({ 0x48, 0x8D, 0x6E, 0x08 });                   // lea rbp, [rsi + 8]
    e.bs({ 0x48, 0x01, 0xCE });                         // add rsi, rcx
    e.bs({ 0x83, 0xE9, 0x08, 0xD1, 0xE9 });             // sub ecx, 8; shr ecx, 1

    e.bind(lRelocEnt);
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lRelocBlk);
    e.bs({ 0x0F, 0xB7, 0x45, 0x00 });                   // movzx eax, word ptr [rbp]
    e.bs({ 0x48, 0x83, 0xC5, 0x02, 0xFF, 0xC9 });       // add rbp, 2; dec ecx
    e.bs({ 0x41, 0x89, 0xC0, 0x41, 0xC1, 0xE8, 0x0C }); // mov r8d, eax; shr r8d, 12
    e.bs({ 0x25, 0xFF, 0x0F, 0x00, 0x00, 0x01, 0xD0 }); // and eax, 0xFFF; add eax, edx
    e.bs({ 0x41, 0x83, 0xF8, 0x0A });                   // cmp r8d, 10 (DIR64)
    e.jcc(0x85, lRelocHl);
    e.bs({ 0x49, 0x01, 0x1C, 0x04 });                   // add qword ptr [r12 + rax], rbx
    e.jmp(lRelocEnt);
    e.bind(lRelocHl);
    e.bs({ 0x41, 0x83, 0xF8, 0x03 });                   // cmp r8d, 3 (HIGHLOW)
    e.jcc(0x85, lRelocEnt);
    e.bs({ 0x41, 0x01, 0x1C, 0x04 });                   // add dword ptr [r12 + rax], ebx
    e.jmp(lRelocEnt);
    e.bind(lRelocDone);
    if (cfg.tlsIndexRva != 0) {
        e.bs({ 0x8B, 0x44, 0x24, 0x28 });
        e.b(0xB9); e.u32(cfg.tlsIndexRva);
        e.bs({ 0x41, 0x89, 0x04, 0x0C });
    }

    // ---- Step D: Resolve Payload Imports via Container IAT ----
    const size_t lImpDesc  = e.newLabel();
    const size_t lImpNext  = e.newLabel();
    const size_t lImpThunk = e.newLabel();
    const size_t lImpOrd   = e.newLabel();
    const size_t lImpGpa   = e.newLabel();
    const size_t lImpDone  = e.newLabel();

    e.bs({ 0x41, 0x8B, 0xB6, 0x90, 0x00, 0x00, 0x00 });
    e.bs({ 0x85, 0xF6 }); e.jcc(0x84, lImpDone);
    e.bs({ 0x4C, 0x01, 0xE6 });

    e.bind(lImpDesc);
    e.bs({ 0x8B, 0x46, 0x0C });
    e.bs({ 0x85, 0xC0 }); e.jcc(0x84, lImpDone);
    e.bs({ 0x49, 0x8D, 0x0C, 0x04 });
    e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatLoadLibRva);
    e.bs({ 0x48, 0x85, 0xC0 }); e.jcc(0x84, lImpNext);
    e.bs({ 0x49, 0x89, 0xC7 });
    e.bs({ 0x8B, 0x1E });
    e.bs({ 0x8B, 0x6E, 0x10 });
    e.bs({ 0x85, 0xDB, 0x75, 0x02, 0x89, 0xEB });
    e.bs({ 0x4C, 0x01, 0xE3 });
    e.bs({ 0x4C, 0x01, 0xE5 });

    e.bind(lImpThunk);
    e.bs({ 0x48, 0x8B, 0x13 });
    e.bs({ 0x48, 0x85, 0xD2 });
    e.jcc(0x84, lImpNext);
    e.jcc(0x88, lImpOrd);
    e.bs({ 0x49, 0x8D, 0x54, 0x14, 0x02 });
    e.jmp(lImpGpa);
    e.bind(lImpOrd);
    e.bs({ 0x81, 0xE2, 0xFF, 0xFF, 0x00, 0x00 });
    e.bind(lImpGpa);
    e.bs({ 0x4C, 0x89, 0xF9 });
    e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatGetProcRva);
    e.bs({ 0x48, 0x89, 0x45, 0x00 });
    e.bs({ 0x48, 0x83, 0xC3, 0x08 });
    e.bs({ 0x48, 0x83, 0xC5, 0x08 });
    e.jmp(lImpThunk);

    e.bind(lImpNext);
    e.bs({ 0x48, 0x83, 0xC6, 0x14 });
    e.jmp(lImpDesc);
    e.bind(lImpDone);

    // ---- Step D2: Restore inner PE headers, per-section permissions, and .pdata ----
    if (cfg.headerCopyLen > 0 && cfg.iatVirtualProtectRva != 0) {
        const size_t lHdrSkip = e.newLabel();
        e.bs({ 0x4C, 0x89, 0xE1 });
        e.b(0xBA); e.u32(0x1000u);
        e.bs({ 0x41, 0xB8 }); e.u32(0x04u);
        e.bs({ 0x4C, 0x8D, 0x4C, 0x24, 0x20 });
        e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatVirtualProtectRva);
        e.bs({ 0x85, 0xC0 }); e.jcc(0x84, lHdrSkip);

        e.bs({ 0x4C, 0x89, 0xE7 });
        e.b(0xB9); e.u32(0x1000u);
        e.bs({ 0x31, 0xC0, 0xF3, 0xAA });

        e.bs({ 0x4C, 0x89, 0xEE, 0x4C, 0x89, 0xE7 });
        e.b(0xB9); e.u32(cfg.headerCopyLen);
        e.bs({ 0xF3, 0xA4 });

        e.bs({ 0x41, 0x8B, 0x44, 0x24, 0x3C });
        e.bs({ 0x4D, 0x89, 0x64, 0x04, 0x30 });

        e.bs({ 0x4C, 0x89, 0xE1 });
        e.b(0xBA); e.u32(0x1000u);
        e.bs({ 0x41, 0xB8 }); e.u32(0x02u);
        e.bs({ 0x4C, 0x8D, 0x4C, 0x24, 0x20 });
        e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatVirtualProtectRva);
        e.bind(lHdrSkip);
    }

    if (cfg.applySectionProtects && cfg.iatVirtualProtectRva != 0) {
        const size_t lProtLoop = e.newLabel();
        const size_t lProtNoEx = e.newLabel();
        const size_t lProtCall = e.newLabel();
        const size_t lProtNext = e.newLabel();
        const size_t lProtDone = e.newLabel();
        e.bs({ 0x41, 0x0F, 0xB7, 0x5E, 0x06 });
        e.bs({ 0x41, 0x0F, 0xB7, 0x46, 0x14 });
        e.bs({ 0x49, 0x8D, 0x6C, 0x06, 0x18 });
        e.bind(lProtLoop);
        e.bs({ 0x85, 0xDB }); e.jcc(0x84, lProtDone);
        e.bs({ 0x8B, 0x55, 0x08, 0x8B, 0x45, 0x10 });
        e.bs({ 0x39, 0xC2, 0x0F, 0x42, 0xD0 });
        e.bs({ 0x85, 0xD2 }); e.jcc(0x84, lProtNext);
        e.bs({ 0x8B, 0x45, 0x24 });
        e.bs({ 0x41, 0xB8 }); e.u32(0x02u);
        e.b(0xA9); e.u32(0x20000000u);
        e.jcc(0x84, lProtNoEx);
        e.bs({ 0x41, 0xB8 }); e.u32(0x20u);
        e.b(0xA9); e.u32(0x80000000u);
        e.jcc(0x84, lProtCall);
        e.bs({ 0x41, 0xB8 }); e.u32(0x40u);
        e.jmp(lProtCall);
        e.bind(lProtNoEx);
        e.b(0xA9); e.u32(0x80000000u);
        e.jcc(0x84, lProtCall);
        e.bs({ 0x41, 0xB8 }); e.u32(0x04u);
        e.bind(lProtCall);
        e.bs({ 0x8B, 0x4D, 0x0C, 0x4C, 0x01, 0xE1 });
        e.bs({ 0x4C, 0x8D, 0x4C, 0x24, 0x20 });
        e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatVirtualProtectRva);
        e.bind(lProtNext);
        e.bs({ 0x48, 0x83, 0xC5, 0x28, 0xFF, 0xCB });
        e.jmp(lProtLoop);
        e.bind(lProtDone);
    }

    if (cfg.pdataRva != 0 && cfg.pdataEntryCount != 0 && cfg.iatRtlAddFuncRva != 0) {
        e.b(0xB9); e.u32(cfg.pdataRva);
        e.bs({ 0x4C, 0x01, 0xE1 });
        e.b(0xBA); e.u32(cfg.pdataEntryCount);
        e.bs({ 0x4D, 0x89, 0xE0 });
        e.bs({ 0xFF, 0x15 }); e.ripDispToRva(cfg.iatRtlAddFuncRva);
    }

    // ---- Step E: Scrub scratch bytes ----
    e.bs({ 0x4C, 0x89, 0xEF });
    e.b(0xB9); e.u32(cfg.payloadLen);
    e.bs({ 0x31, 0xC0, 0xF3, 0xAA });

    if (cfg.tlsCallbacksRva != 0) {
        const size_t lTlsLoop = e.newLabel();
        const size_t lTlsDone = e.newLabel();
        e.b(0xBB); e.u32(cfg.tlsCallbacksRva);
        e.bs({ 0x4C, 0x01, 0xE3 });
        e.bind(lTlsLoop);
        e.bs({ 0x48, 0x8B, 0x03, 0x48, 0x85, 0xC0 });
        e.jcc(0x84, lTlsDone);
        e.bs({ 0x4C, 0x89, 0xE1 });
        e.b(0xBA); e.u32(1u);
        e.bs({ 0x45, 0x31, 0xC0, 0xFF, 0xD0 });
        e.bs({ 0x48, 0x83, 0xC3, 0x08 });
        e.jmp(lTlsLoop);
        e.bind(lTlsDone);
    }

    // ---- Step F: Epilogue + exact 5D 5F 5E 5B E9 <disp32> UPX tail jump ----
    e.bind(lEpilogue);
    e.bs({ 0x48, 0x83, 0xC4, 0x38 });
    e.bs({ 0x41, 0x59, 0x41, 0x58, 0x5A, 0x59 });
    e.bs({ 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C });
    e.bs({ 0x5D, 0x5F, 0x5E, 0x5B });
    tailJumpRvaOut = e.currentRva();
    e.b(0xE9);
    e.ripDispToRva(cfg.origEntryRva);

    if (!e.finalize()) return false;
    outStub = e.bytes();
    return true;
}

// Emit runnable x86 (PE32) unpack, section-map, relocate, IAT-resolve, scrub,
// and exact `61 E9 <disp32>` (`POPAD; JMP`) tail-jump stub.
bool emitX86Stub(const StubConfig& cfg,
                 std::vector<uint8_t>& outStub,
                 uint32_t& tailJumpRvaOut) {
    CodeEmitter e(cfg.stubRva);
    const size_t lEpilogue = e.newLabel();

    e.b(0x60);
    e.b(0xFC);
    e.bs({ 0x55, 0x89, 0xE5, 0x83, 0xEC, 0x20 });

    // GetPC: call $+5; pop ebx; sub ebx, curRva -> ebx = actualBase
    e.bs({ 0xE8, 0x00, 0x00, 0x00, 0x00 });             // call $+5
    const uint32_t getPcRva = e.currentRva();
    e.b(0x5B);                                          // pop ebx
    e.bs({ 0x81, 0xEB }); e.u32(getPcRva);              // sub ebx, getPcRva
    e.bs({ 0x89, 0x5D, 0xFC });
    if (cfg.dllUnpackedFlagRva != 0) {
        e.bs({ 0x80, 0xBB }); e.u32(cfg.dllUnpackedFlagRva); e.b(0x00);
        e.jcc(0x85, lEpilogue);
        e.bs({ 0x83, 0x7D, 0x2C, 0x01 });
        e.jcc(0x85, lEpilogue);
        e.bs({ 0xC6, 0x83 }); e.u32(cfg.dllUnpackedFlagRva); e.b(0x01);
    }
    if (cfg.tlsIndexRva != 0) {
        e.bs({ 0x8B, 0x83 }); e.u32(cfg.tlsIndexRva);
        e.bs({ 0x89, 0x45, 0xE0 });
    }
    e.bs({ 0x8D, 0x83 }); e.u32(cfg.scratchRva);
    e.bs({ 0x89, 0x45, 0xF8 });

    // ---- Step A: Xorshift32 decode payload into scratch ----
    e.bs({ 0x8D, 0xB3 }); e.u32(cfg.payloadRva);
    e.bs({ 0x89, 0xC7 });
    e.b(0xB9); e.u32(cfg.payloadLen);
    e.b(0xBA); e.u32(kXorshiftSeed);                    // mov edx, 0x9E3779B9

    const size_t lDecLoop = e.newLabel();
    const size_t lDecDone = e.newLabel();
    e.bind(lDecLoop);
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lDecDone);
    e.bs({ 0x89, 0xD0, 0xC1, 0xE0, 0x0D, 0x31, 0xC2 }); // x ^= x << 13
    e.bs({ 0x89, 0xD0, 0xC1, 0xE8, 0x11, 0x31, 0xC2 }); // x ^= x >> 17
    e.bs({ 0x89, 0xD0, 0xC1, 0xE0, 0x05, 0x31, 0xC2 }); // x ^= x << 5
    e.bs({ 0xAC, 0x30, 0xD0, 0xAA, 0x49 });             // lodsb; xor al, dl; stosb; dec ecx
    e.jmp(lDecLoop);
    e.bind(lDecDone);

    // ---- Step B: Map payload sections ----
    e.bs({ 0x8B, 0x45, 0xF8 });                         // mov eax, [ebp - 8] (scratch)
    e.bs({ 0x8B, 0x50, 0x3C });                         // mov edx, [eax + 0x3C] (e_lfanew)
    e.bs({ 0x01, 0xC2 });                               // add edx, eax (ntHeadersPtr)
    e.bs({ 0x89, 0x55, 0xF4 });                         // mov [ebp - 12], edx
    e.bs({ 0x0F, 0xB7, 0x5A, 0x06 });                   // movzx ebx, word ptr [edx + 6] (numSections)
    e.bs({ 0x0F, 0xB7, 0x42, 0x14 });                   // movzx eax, word ptr [edx + 0x14] (optSize)
    e.bs({ 0x8D, 0x54, 0x02, 0x18 });                   // lea edx, [edx + eax + 0x18] (secPtr)

    const size_t lSecLoop = e.newLabel();
    const size_t lSecNext = e.newLabel();
    const size_t lSecDone = e.newLabel();
    e.bind(lSecLoop);
    e.bs({ 0x85, 0xDB }); e.jcc(0x84, lSecDone);
    e.bs({ 0x8B, 0x4A, 0x10 });                         // mov ecx, [edx + 0x10] (SizeOfRawData)
    e.bs({ 0x8B, 0x42, 0x08 });                         // mov eax, [edx + 0x08] (VirtualSize)
    e.bs({ 0x85, 0xC0, 0x74, 0x05, 0x39, 0xC8, 0x0F, 0x42, 0xC8 }); // if (vsize && vsize < rsize) ecx = vsize
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lSecNext);
    e.bs({ 0x8B, 0x72, 0x14 });                         // mov esi, [edx + 0x14] (PointerToRawData)
    e.bs({ 0x03, 0x75, 0xF8 });                         // add esi, [ebp - 8] (scratch)
    e.bs({ 0x8B, 0x7A, 0x0C });                         // mov edi, [edx + 0x0C] (VirtualAddress)
    e.bs({ 0x03, 0x7D, 0xFC });                         // add edi, [ebp - 4] (actualBase)
    e.bs({ 0xF3, 0xA4 });                               // rep movsb
    e.bind(lSecNext);
    e.bs({ 0x83, 0xC2, 0x28, 0x4B });                   // add edx, 0x28; dec ebx
    e.jmp(lSecLoop);
    e.bind(lSecDone);

    // ---- Step C: Apply Base Relocations (HIGHLOW) if actualBase != payload.ImageBase ----
    const size_t lRelocDone = e.newLabel();
    const size_t lRelocBlk  = e.newLabel();
    const size_t lRelocEnt  = e.newLabel();

    e.bs({ 0x8B, 0x55, 0xF4 });                         // mov edx, [ebp - 12] (ntHeaders)
    e.bs({ 0x8B, 0x5D, 0xFC });                         // mov ebx, [ebp - 4]  (actualBase)
    e.bs({ 0x2B, 0x5A, 0x34 });                         // sub ebx, [edx + 0x34] (PE32 ImageBase -> delta)
    e.jcc(0x84, lRelocDone);
    e.bs({ 0x8B, 0xB2, 0xA0, 0x00, 0x00, 0x00 });       // mov esi, [edx + 0xA0] (DataDir[5].RVA)
    e.bs({ 0x8B, 0x8A, 0xA4, 0x00, 0x00, 0x00 });       // mov ecx, [edx + 0xA4] (DataDir[5].Size)
    e.bs({ 0x85, 0xF6 }); e.jcc(0x84, lRelocDone);
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lRelocDone);
    e.bs({ 0x03, 0x75, 0xFC });                         // add esi, [ebp - 4]
    e.bs({ 0x8D, 0x3C, 0x0E });                         // lea edi, [esi + ecx]

    e.bind(lRelocBlk);
    e.bs({ 0x39, 0xFE }); e.jcc(0x83, lRelocDone);
    e.bs({ 0x8B, 0x16 });                               // mov edx, [esi] (PageRVA)
    e.bs({ 0x8B, 0x4E, 0x04 });                         // mov ecx, [esi + 4] (BlockSize)
    e.bs({ 0x83, 0xF9, 0x08 }); e.jcc(0x82, lRelocDone);
    e.bs({ 0x8D, 0x46, 0x08 });                         // lea eax, [esi + 8]
    e.bs({ 0x01, 0xCE });                               // add esi, ecx
    e.bs({ 0x83, 0xE9, 0x08, 0xD1, 0xE9 });             // sub ecx, 8; shr ecx, 1
    e.bs({ 0x56 });                                     // push esi (save nextBlock)
    e.bs({ 0x89, 0xC6 });                               // mov esi, eax (entryPtr)

    e.bind(lRelocEnt);
    const size_t lRelocBlkEnd = e.newLabel();
    e.bs({ 0x85, 0xC9 }); e.jcc(0x84, lRelocBlkEnd);
    e.bs({ 0x0F, 0xB7, 0x06, 0x83, 0xC6, 0x02, 0x49 }); // movzx eax, word ptr [esi]; add esi, 2; dec ecx
    e.bs({ 0x50, 0xC1, 0xE8, 0x0C, 0x83, 0xF8, 0x03 }); // push eax; shr eax, 12; cmp eax, 3 (HIGHLOW)
    const size_t lRelocSkip = e.newLabel();
    e.jcc(0x85, lRelocSkip);
    e.bs({ 0x58, 0x25, 0xFF, 0x0F, 0x00, 0x00, 0x01, 0xD0 }); // pop eax; and eax, 0xFFF; add eax, edx
    e.bs({ 0x03, 0x45, 0xFC });                         // add eax, [ebp - 4]
    e.bs({ 0x01, 0x18 });                               // add [eax], ebx
    e.jmp(lRelocEnt);
    e.bind(lRelocSkip);
    e.b(0x58);                                          // pop eax
    e.jmp(lRelocEnt);
    e.bind(lRelocBlkEnd);
    e.b(0x5E);                                          // pop esi
    e.jmp(lRelocBlk);
    e.bind(lRelocDone);
    if (cfg.tlsIndexRva != 0) {
        e.bs({ 0x8B, 0x45, 0xE0, 0x8B, 0x5D, 0xFC });
        e.bs({ 0x89, 0x83 }); e.u32(cfg.tlsIndexRva);
    }

    // ---- Step D: Resolve Payload Imports (stdcall LoadLibraryA / GetProcAddress) ----
    const size_t lImpDesc  = e.newLabel();
    const size_t lImpNext  = e.newLabel();
    const size_t lImpThunk = e.newLabel();
    const size_t lImpOrd   = e.newLabel();
    const size_t lImpGpa   = e.newLabel();
    const size_t lImpDone  = e.newLabel();

    e.bs({ 0x8B, 0x55, 0xF4 });                         // mov edx, [ebp - 12]
    e.bs({ 0x8B, 0xB2, 0x80, 0x00, 0x00, 0x00 });       // mov esi, [edx + 0x80] (PE32 DataDir[1].RVA)
    e.bs({ 0x85, 0xF6 }); e.jcc(0x84, lImpDone);
    e.bs({ 0x03, 0x75, 0xFC });                         // add esi, [ebp - 4]

    e.bind(lImpDesc);
    e.bs({ 0x8B, 0x46, 0x0C });                         // mov eax, [esi + 0x0C] (Name RVA)
    e.bs({ 0x85, 0xC0 }); e.jcc(0x84, lImpDone);
    e.bs({ 0x03, 0x45, 0xFC });                         // add eax, [ebp - 4]
    e.b(0x50);                                          // push eax (dllName)
    e.bs({ 0x8B, 0x5D, 0xFC });                         // mov ebx, [ebp - 4]
    e.bs({ 0xFF, 0x93 }); e.u32(cfg.iatLoadLibRva);
    e.bs({ 0x85, 0xC0 }); e.jcc(0x84, lImpNext);
    e.bs({ 0x89, 0x45, 0xF0 });                         // mov [ebp - 16], eax (hModule)
    e.bs({ 0x8B, 0x06 });                               // mov eax, [esi] (OFT)
    e.bs({ 0x8B, 0x56, 0x10 });                         // mov edx, [esi + 0x10] (FT)
    e.bs({ 0x85, 0xC0, 0x75, 0x02, 0x89, 0xD0 });       // if (!eax) eax = edx
    e.bs({ 0x03, 0x45, 0xFC });                         // add eax, [ebp - 4]
    e.bs({ 0x03, 0x55, 0xFC });                         // add edx, [ebp - 4]
    e.bs({ 0x89, 0x45, 0xEC });                         // mov [ebp - 20], eax (oftPtr)
    e.bs({ 0x89, 0x55, 0xE8 });                         // mov [ebp - 24], edx (ftPtr)

    e.bind(lImpThunk);
    e.bs({ 0x8B, 0x45, 0xEC });                         // mov eax, [ebp - 20]
    e.bs({ 0x8B, 0x00 });                               // mov eax, [eax]
    e.bs({ 0x85, 0xC0 });                               // test eax, eax
    e.jcc(0x84, lImpNext);
    e.jcc(0x88, lImpOrd);                               // js lImpOrd (bit 31 ordinal)
    e.bs({ 0x03, 0x45, 0xFC, 0x83, 0xC0, 0x02 });       // add eax, [ebp - 4]; add eax, 2
    e.jmp(lImpGpa);
    e.bind(lImpOrd);
    e.bs({ 0x25, 0xFF, 0xFF, 0x00, 0x00 });             // and eax, 0xFFFF
    e.bind(lImpGpa);
    e.b(0x50);                                          // push eax (procNameOrOrd)
    e.bs({ 0xFF, 0x75, 0xF0 });                         // push dword ptr [ebp - 16] (hModule)
    e.bs({ 0x8B, 0x5D, 0xFC });                         // mov ebx, [ebp - 4]
    e.bs({ 0xFF, 0x93 }); e.u32(cfg.iatGetProcRva);
    e.bs({ 0x8B, 0x55, 0xE8 });                         // mov edx, [ebp - 24]
    e.bs({ 0x89, 0x02 });                               // mov [edx], eax
    e.bs({ 0x83, 0x45, 0xEC, 0x04 });                   // add dword ptr [ebp - 20], 4
    e.bs({ 0x83, 0x45, 0xE8, 0x04 });                   // add dword ptr [ebp - 24], 4
    e.jmp(lImpThunk);

    e.bind(lImpNext);
    e.bs({ 0x83, 0xC6, 0x14 });                         // add esi, 20
    e.jmp(lImpDesc);
    e.bind(lImpDone);

    if (cfg.headerCopyLen > 0 && cfg.iatVirtualProtectRva != 0) {
        const size_t lHdrSkip = e.newLabel();
        e.bs({ 0x8D, 0x45, 0xE4, 0x50, 0x6A, 0x04 });
        e.b(0x68); e.u32(0x1000u);
        e.bs({ 0xFF, 0x75, 0xFC, 0x8B, 0x5D, 0xFC });
        e.bs({ 0xFF, 0x93 }); e.u32(cfg.iatVirtualProtectRva);
        e.bs({ 0x85, 0xC0 }); e.jcc(0x84, lHdrSkip);

        e.bs({ 0x8B, 0x7D, 0xFC });
        e.b(0xB9); e.u32(0x1000u);
        e.bs({ 0x31, 0xC0, 0xF3, 0xAA });

        e.bs({ 0x8B, 0x75, 0xF8, 0x8B, 0x7D, 0xFC });
        e.b(0xB9); e.u32(cfg.headerCopyLen);
        e.bs({ 0xF3, 0xA4 });

        e.bs({ 0x8B, 0x5D, 0xFC, 0x8B, 0x43, 0x3C });
        e.bs({ 0x89, 0x5C, 0x03, 0x34 });

        e.bs({ 0x8D, 0x45, 0xE4, 0x50, 0x6A, 0x02 });
        e.b(0x68); e.u32(0x1000u);
        e.b(0x53);
        e.bs({ 0xFF, 0x93 }); e.u32(cfg.iatVirtualProtectRva);
        e.bind(lHdrSkip);
    }

    if (cfg.applySectionProtects && cfg.iatVirtualProtectRva != 0) {
        const size_t lProtLoop = e.newLabel();
        const size_t lProtNoEx = e.newLabel();
        const size_t lProtCall = e.newLabel();
        const size_t lProtNext = e.newLabel();
        const size_t lProtDone = e.newLabel();
        e.bs({ 0x8B, 0x55, 0xF4, 0x0F, 0xB7, 0x42, 0x06, 0x89, 0x45, 0xF0 });
        e.bs({ 0x0F, 0xB7, 0x42, 0x14, 0x8D, 0x54, 0x02, 0x18, 0x89, 0x55, 0xEC });
        e.bind(lProtLoop);
        e.bs({ 0x83, 0x7D, 0xF0, 0x00 }); e.jcc(0x84, lProtDone);
        e.bs({ 0x8B, 0x75, 0xEC, 0x8B, 0x56, 0x08, 0x8B, 0x46, 0x10 });
        e.bs({ 0x39, 0xC2, 0x0F, 0x42, 0xD0 });
        e.bs({ 0x85, 0xD2 }); e.jcc(0x84, lProtNext);
        e.bs({ 0x8B, 0x46, 0x24 });
        e.b(0xB9); e.u32(0x02u);
        e.b(0xA9); e.u32(0x20000000u);
        e.jcc(0x84, lProtNoEx);
        e.b(0xB9); e.u32(0x20u);
        e.b(0xA9); e.u32(0x80000000u);
        e.jcc(0x84, lProtCall);
        e.b(0xB9); e.u32(0x40u);
        e.jmp(lProtCall);
        e.bind(lProtNoEx);
        e.b(0xA9); e.u32(0x80000000u);
        e.jcc(0x84, lProtCall);
        e.b(0xB9); e.u32(0x04u);
        e.bind(lProtCall);
        e.bs({ 0x8D, 0x45, 0xE4, 0x50, 0x51, 0x52 });
        e.bs({ 0x8B, 0x46, 0x0C, 0x03, 0x45, 0xFC, 0x50 });
        e.bs({ 0x8B, 0x5D, 0xFC });
        e.bs({ 0xFF, 0x93 }); e.u32(cfg.iatVirtualProtectRva);
        e.bind(lProtNext);
        e.bs({ 0x83, 0x45, 0xEC, 0x28, 0xFF, 0x4D, 0xF0 });
        e.jmp(lProtLoop);
        e.bind(lProtDone);
    }

    // ---- Step E: Scrub scratch bytes ----
    e.bs({ 0x8B, 0x7D, 0xF8 });
    e.b(0xB9); e.u32(cfg.payloadLen);
    e.bs({ 0x31, 0xC0, 0xF3, 0xAA });

    if (cfg.tlsCallbacksRva != 0) {
        const size_t lTlsLoop = e.newLabel();
        const size_t lTlsDone = e.newLabel();
        e.bs({ 0x8B, 0x75, 0xFC, 0x81, 0xC6 }); e.u32(cfg.tlsCallbacksRva);
        e.bind(lTlsLoop);
        e.bs({ 0x8B, 0x06, 0x85, 0xC0 }); e.jcc(0x84, lTlsDone);
        e.bs({ 0x6A, 0x00, 0x6A, 0x01, 0xFF, 0x75, 0xFC, 0xFF, 0xD0 });
        e.bs({ 0x83, 0xC6, 0x04 });
        e.jmp(lTlsLoop);
        e.bind(lTlsDone);
    }

    // ---- Step F: Epilogue + exact 61 E9 <disp32> (`POPAD; JMP`) tail jump ----
    e.bind(lEpilogue);
    e.bs({ 0x89, 0xEC, 0x5D });
    e.b(0x61);
    tailJumpRvaOut = e.currentRva();
    e.b(0xE9);
    e.ripDispToRva(cfg.origEntryRva);

    if (!e.finalize()) return false;
    outStub = e.bytes();
    return true;
}

bool locateUpx1Section(std::span<const uint8_t> file,
                       ParsedPeInfo& pe,
                       size_t& upx1IndexOut,
                       std::string* reason) {
    if (!parseDiskPeBasic(file, pe, reason)) return false;
    for (size_t i = 0; i < pe.sections.size(); ++i) {
        if (std::strcmp(pe.sections[i].name, "UPX1") == 0) {
            upx1IndexOut = i;
            return true;
        }
    }
    if (reason) *reason = "No UPX1 section found.";
    return false;
}

} // namespace

bool ProbeDsUpx1Stream(std::span<const uint8_t> file,
                       uint32_t& payloadLenOut,
                       uint32_t& adlerOut,
                       size_t& streamFileOffsetOut,
                       std::string* reason) {
    payloadLenOut = 0;
    adlerOut = 0;
    streamFileOffsetOut = 0;

    ParsedPeInfo pe;
    size_t upx1Idx = 0;
    if (!locateUpx1Section(file, pe, upx1Idx, reason)) return false;

    const auto& sec = pe.sections[upx1Idx];
    if (sec.rawSize < 0x40 || static_cast<uint64_t>(sec.rawOffset) + sec.rawSize > file.size()) {
        if (reason) *reason = "UPX1 section is too small or truncated.";
        return false;
    }

    uint32_t magic = 0, payloadLen = 0;
    if (!readLe(file, static_cast<size_t>(sec.rawOffset) + 0x18, magic) ||
        !readLe(file, static_cast<size_t>(sec.rawOffset) + 0x1C, payloadLen)) {
        if (reason) *reason = "Could not read UPX1 stream header.";
        return false;
    }
    if (magic != kUpx1StreamMagic) {
        if (reason) *reason = "UPX1 stream magic 0x55505831 not present.";
        return false;
    }
    if (payloadLen < 0x100 || payloadLen > kMaxPayloadBytes ||
        static_cast<uint64_t>(0x40) + payloadLen > sec.rawSize) {
        if (reason) *reason = "UPX1 stream payload length is out of bounds.";
        return false;
    }

    uint32_t dspkMagic = 0, dspkVer = 0, dspkAdler = 0;
    if (readLe(file, static_cast<size_t>(sec.rawOffset) + 0x20, dspkMagic) &&
        dspkMagic == kDspkMagic &&
        readLe(file, static_cast<size_t>(sec.rawOffset) + 0x24, dspkVer) &&
        dspkVer == kDspkVersion &&
        readLe(file, static_cast<size_t>(sec.rawOffset) + 0x28, dspkAdler)) {
        adlerOut = dspkAdler;
    }

    payloadLenOut = payloadLen;
    streamFileOffsetOut = static_cast<size_t>(sec.rawOffset) + 0x40;
    return true;
}

bool UnpackDsUpx1Stream(std::span<const uint8_t> file,
                        std::vector<uint8_t>& restoredPeOut,
                        PeRepackEmbeddedContext* contextOut,
                        std::string* error) {
    restoredPeOut.clear();
    if (contextOut) *contextOut = {};

    uint32_t payloadLen = 0, expectedAdler = 0;
    size_t streamOff = 0;
    if (!ProbeDsUpx1Stream(file, payloadLen, expectedAdler, streamOff, error))
        return false;

    const std::span<const uint8_t> encoded = file.subspan(streamOff, payloadLen);
    std::vector<uint8_t> decoded;
    xorShiftTransform(encoded, decoded);

    if (expectedAdler != 0) {
        const uint32_t actualAdler = computeAdler32(decoded);
        if (actualAdler != expectedAdler) {
            if (error) *error = "UPX1 stream Adler-32 checksum mismatch; payload is corrupted or modified.";
            return false;
        }
    }

    ParsedPeInfo innerPe;
    if (!parseDiskPeBasic(decoded, innerPe, error)) {
        if (error && error->empty()) *error = "Decoded UPX1 payload is not a valid PE32/PE32+ image.";
        return false;
    }

    // Optional embedded analyst context block (present when DSPK descriptor records it).
    if (contextOut && streamOff >= 0x40) {
        const size_t secRaw = streamOff - 0x40;
        uint32_t dspkMagic = 0, dspkVer = 0, ctxOff = 0, ctxLen = 0;
        if (readLe(file, secRaw + 0x20, dspkMagic) && dspkMagic == kDspkMagic &&
            readLe(file, secRaw + 0x24, dspkVer) && dspkVer == kDspkVersion &&
            readLe(file, secRaw + 0x2C, ctxOff) &&
            readLe(file, secRaw + 0x30, ctxLen) &&
            ctxOff >= 0x40 + payloadLen && ctxLen > 0 && ctxLen <= kMaxContextBytes) {
            const uint64_t absOff = static_cast<uint64_t>(secRaw) + ctxOff;
            if (absOff <= file.size() && ctxLen <= file.size() - static_cast<size_t>(absOff)) {
                PeRepackEmbeddedContext parsedCtx;
                if (deserializeContext(file.subspan(static_cast<size_t>(absOff), ctxLen), parsedCtx))
                    *contextOut = std::move(parsedCtx);
            }
        }
    }

    restoredPeOut = std::move(decoded);
    return true;
}

uint32_t ComputePeFileCheckSum(std::span<const uint8_t> peBytes, size_t* checkSumOffsetOut) {
    if (checkSumOffsetOut) *checkSumOffsetOut = 0;
    if (peBytes.size() < 0x100) return 0;
    uint16_t mz = 0, optSize = 0;
    uint32_t peOff = 0, sig = 0;
    if (!readLe(peBytes, 0, mz) || mz != 0x5A4Du) return 0;
    if (!readLe(peBytes, 0x3C, peOff) || peOff < 0x40 || peOff > peBytes.size() - 24) return 0;
    if (!readLe(peBytes, peOff, sig) || sig != 0x00004550u) return 0;
    if (!readLe(peBytes, peOff + 20, optSize) || optSize < 68) return 0;
    const size_t optOff = static_cast<size_t>(peOff) + 24;
    if (optOff > peBytes.size() || 68 > peBytes.size() - optOff) return 0;
    const size_t csOff = optOff + 64;
    if (checkSumOffsetOut) *checkSumOffsetOut = csOff;

    auto byteAt = [&](size_t idx) -> uint8_t {
        return (idx >= csOff && idx < csOff + 4) ? uint8_t{0} : peBytes[idx];
    };
    uint64_t sum = 0;
    const size_t n = peBytes.size();
    for (size_t i = 0; i + 1 < n; i += 2) {
        const uint32_t w = static_cast<uint32_t>(byteAt(i)) |
                           (static_cast<uint32_t>(byteAt(i + 1)) << 8);
        sum += w;
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    if (n & 1u) {
        sum += byteAt(n - 1);
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint32_t>(sum + n);
}

PeRepackResult BuildRepackedUpxPe(std::span<const uint8_t> sourcePe,
                                  std::span<const uint8_t> pristinePe,
                                  const PeRepackOptions& options) {
    PeRepackResult res;
    auto fail = [&](std::string msg) {
        res.ok = false;
        res.error = std::move(msg);
        return res;
    };

    const std::span<const uint8_t> chosen =
        (options.mode == PeRepackSourceMode::PristineBaseline && !pristinePe.empty())
            ? pristinePe : sourcePe;
    if (chosen.empty()) return fail("No source PE bytes were supplied for repacking.");
    if (chosen.size() > kMaxPayloadBytes)
        return fail("Source PE exceeds the 256 MiB repacker safety limit.");

    if (!pristinePe.empty() && !sourcePe.empty() && options.mode == PeRepackSourceMode::ActivePatched) {
        const size_t common = std::min(sourcePe.size(), pristinePe.size());
        size_t diff = sourcePe.size() > pristinePe.size()
            ? sourcePe.size() - pristinePe.size()
            : pristinePe.size() - sourcePe.size();
        for (size_t i = 0; i < common; ++i)
            if (sourcePe[i] != pristinePe[i]) ++diff;
        res.appliedPatchByteCount = diff;
    }

    ParsedPeInfo pe;
    std::string parseErr;
    if (!parseDiskPeBasic(chosen, pe, &parseErr)) return fail(parseErr);
    if (pe.sizeOfImage < 0x2000 || pe.sizeOfImage > kMaxImageSize)
        return fail("Source PE SizeOfImage is outside supported bounds [0x2000, 512 MiB].");
    if (pe.subsystem == 1 /* NATIVE driver */)
        return fail("Native kernel-mode driver images are not supported by user-mode PE repacking.");

    if (!pristinePe.empty() && !sourcePe.empty() && options.mode == PeRepackSourceMode::ActivePatched) {
        std::vector<MappedPatchSpan> spans;
        size_t unmappedDiffs = 0;
        extractMappedPatchSpans(pe, sourcePe, pristinePe, spans, unmappedDiffs);
        res.mappedPatchSpans.reserve(spans.size());
        for (auto& sp : spans) {
            res.mappedPatchSpans.push_back({ sp.rva, std::move(sp.origBytes), std::move(sp.patchedBytes) });
        }
        if (unmappedDiffs > 0) {
            res.notes.push_back(std::to_string(unmappedDiffs) +
                " modified byte(s) lie in file headers or unmapped overlay regions rather than virtual sections.");
        }
    }

    // ---- Inspect sections & determine effective strategy ----
    uint32_t existingUpxLen = 0, existingUpxAdler = 0;
    size_t existingUpxOff = 0;
    const bool alreadyDsRepacked = ProbeDsUpx1Stream(chosen, existingUpxLen, existingUpxAdler, existingUpxOff);
    bool hasUpxSecs = false;
    std::string protectorSecName;
    size_t maxSectionRawEnd = std::min<size_t>(pe.sizeOfHeaders, chosen.size());
    for (const auto& s : pe.sections) {
        if (s.rawSize > 0)
            maxSectionRawEnd = std::max<size_t>(maxSectionRawEnd, static_cast<size_t>(s.rawOffset) + s.rawSize);
        if (std::strncmp(s.name, "UPX", 3) == 0) hasUpxSecs = true;
        if (protectorSecName.empty() &&
            (std::strncmp(s.name, ".vmp", 4) == 0 || std::strncmp(s.name, ".themida", 8) == 0 ||
             std::strncmp(s.name, ".winlic", 7) == 0 || std::strncmp(s.name, ".enigma", 7) == 0 ||
             std::strncmp(s.name, ".aspack", 7) == 0 || std::strncmp(s.name, ".mpress", 7) == 0)) {
            protectorSecName = s.name;
        }
    }

    PeRepackStrategy effectiveStrategy = options.strategy;
    if (effectiveStrategy == PeRepackStrategy::Auto) {
        if ((pe.clrRva != 0 && pe.clrSize != 0) ||
            (pe.fileCharacteristics & kCharDll) != 0 ||
            (!protectorSecName.empty() && !options.sourceHasResidualProtector)) {
            effectiveStrategy = PeRepackStrategy::InPlaceChecksumRepair;
        } else {
            effectiveStrategy = PeRepackStrategy::UpxContainer;
        }
    }
    res.strategyUsed = effectiveStrategy;

    // ---- Mode: InPlaceChecksumRepair (preserves exact PE layout, updates PE CheckSum & cleans invalidated signature) ----
    if (effectiveStrategy == PeRepackStrategy::InPlaceChecksumRepair) {
        std::vector<uint8_t> out(chosen.begin(), chosen.end());
        const size_t optOff = static_cast<size_t>(pe.peOffset) + 24;
        const size_t ddOff  = optOff + (pe.is64 ? 112u : 96u);

        if (options.sourceHasResidualProtector) {
            res.warnings.push_back(
                "Source image is a static-recovered protector dump with uninitialized virtualized imports on disk. Direct on-disk saving will crash at runtime (0xC0000005); use 'Launch Untouched & Apply Patches in Memory' or capture a live post-OEP dump via Passive Process Dump.");
        } else if (!protectorSecName.empty() && res.appliedPatchByteCount > 0) {
            res.warnings.push_back(
                "Protector section '" + protectorSecName +
                "' detected: preserved exact PE layout, stripped invalidated Authenticode flags, and recomputed OptionalHeader.CheckSum. If the protector also enforces an internal VM whole-file cryptographic hash ('File corrupted!'), keep the original .exe untouched on disk and use 'Launch Untouched & Apply Patches in Memory' (or Passive Process Dump -> Rebuild).");
        }
        if (options.mode == PeRepackSourceMode::ActivePatched && !pristinePe.empty() && res.appliedPatchByteCount == 0) {
            res.warnings.push_back(
                "No enabled byte patches differ from the baseline image (0 patched bytes included).");
        }

        if (options.stripInvalidatedAuthenticode && res.appliedPatchByteCount > 0) {
            if (pe.certFileOff != 0 && pe.certSize != 0) {
                if (static_cast<uint64_t>(pe.certFileOff) + pe.certSize == out.size() &&
                    pe.certFileOff >= maxSectionRawEnd) {
                    out.resize(pe.certFileOff);
                }
                if (ddOff + 5 * 8 <= optOff + pe.optSize) {
                    putLe<uint32_t>(out, ddOff + 4 * 8 + 0, 0u);
                    putLe<uint32_t>(out, ddOff + 4 * 8 + 4, 0u);
                }
                res.warnings.push_back(
                    "Cleared invalidated Authenticode certificate directory (" + std::to_string(pe.certSize) +
                    " bytes) so Windows does not reject the modified PE with STATUS_INVALID_IMAGE_HASH.");
            }
            if ((pe.dllCharacteristics & kDllForceInteg) != 0) {
                const uint16_t cleaned = static_cast<uint16_t>(pe.dllCharacteristics & ~kDllForceInteg);
                putLe<uint16_t>(out, optOff + 70, cleaned);
                res.notes.push_back("Cleared IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY on modified PE header.");
            }
        }

        size_t csOff = 0;
        const uint32_t newCheckSum = ComputePeFileCheckSum(out, &csOff);
        if (csOff != 0) putLe<uint32_t>(out, csOff, newCheckSum);

        res.ok = true;
        res.is64 = pe.is64;
        res.roundTripVerified = true;
        res.imageBase = pe.imageBase;
        res.originalEntryRva = pe.entryRva;
        res.stubEntryRva = pe.entryRva;
        res.tailJumpRva = pe.entryRva;
        res.payloadSize = static_cast<uint32_t>(chosen.size());
        res.payloadAdler32 = computeAdler32(out);
        res.peCheckSum = newCheckSum;
        res.packedSize = out.size();
        res.packedPe = std::move(out);
        res.notes.push_back(std::string("Built In-Place Checksum-Repaired ") +
                            (pe.is64 ? "PE32+ (x64)" : "PE32 (x86)") +
                            " preserving exact original section layout, offsets, exports, TLS, and overlays.");
        res.notes.push_back("Recalculated Windows PE OptionalHeader.CheckSum.");
        return res;
    }

    if (pe.entryRva < 0x1000 || pe.entryRva >= pe.sizeOfImage)
        return fail("Source PE AddressOfEntryPoint must lie inside a mapped section (>= 0x1000).");
    if (pe.clrRva != 0 && pe.clrSize != 0)
        return fail("Managed .NET (CLR) assemblies require DataDirectory[14] and cannot be wrapped in a native UPX0/UPX1 stub. Switch Repack Strategy to 'In-Place PE + CheckSum Repair'.");

    if (options.sourceHasResidualProtector) {
        res.warnings.push_back(
            "Source image is a static-recovered protector dump with residual protector sections (" +
            (protectorSecName.empty() ? std::string(".vmp/.themida") : protectorSecName) +
            ") and uninitialized virtualized imports on disk. Repacking into UPX0/UPX1 cannot synthesize missing protector imports — running this output will likely crash (0xC0000005). Patch the original executable via File > Save Binary As... or capture a live post-OEP memory dump instead.");
    } else if (alreadyDsRepacked) {
        res.warnings.push_back(
            "Source image is already a repacked UPX0/UPX1 container (nested repacking). Unpack the container first before editing and repacking.");
    } else if (!protectorSecName.empty()) {
        res.warnings.push_back(
            "Source image contains protector section '" + protectorSecName +
            "'. Wrapping a commercial protector in an outer UPX0/UPX1 stub changes PE headers and file offsets, which typically trips protector self-integrity checks; prefer File > Save Binary As... for direct byte patches.");
    } else if (hasUpxSecs || options.sourceAlreadyPacked) {
        res.warnings.push_back(
            "Source image already appears packed" +
            (options.sourcePackerSummary.empty() ? std::string() : " (" + options.sourcePackerSummary + ")") +
            "; double-packing may break inner unpacker stubs that inspect outer PE headers or file layout.");
    }

    if (options.sourceEntryUnverified) {
        res.warnings.push_back(
            "Source entry point (OEP) was marked unverified during static recovery; runtime startup has not been validated.");
    }
    if (options.mode == PeRepackSourceMode::ActivePatched && !pristinePe.empty() && res.appliedPatchByteCount == 0) {
        res.warnings.push_back(
            "No enabled byte patches differ from the baseline image (0 patched bytes included); the repacked executable contains unmodified code.");
    }
    if (pe.fileCharacteristics & kCharDll) {
        res.warnings.push_back(
            "Source image is a DLL; outer container exports are not forwarded prior to DllMain(DLL_PROCESS_ATTACH). Prefer File > Save Binary As... when patching DLLs.");
    }
    if (pe.certFileOff != 0 && pe.certSize != 0) {
        res.warnings.push_back(
            "Source PE carried an Authenticode signature (" + std::to_string(pe.certSize) +
            " bytes) which is invalidated by modification and omitted from the repacked container header.");
    }
    if (pe.delayImpRva != 0 && pe.delayImpSize != 0) {
        res.warnings.push_back(
            "Source PE uses Delay-Load Imports (DataDirectory[13]); verify delay-load paths at runtime after repacking.");
    }
    if (pe.dllCharacteristics & kDllGuardCf) {
        res.notes.push_back(
            "Cleared IMAGE_DLLCHARACTERISTICS_GUARD_CF on outer container because the loader stub transfers control dynamically to OEP.");
    }

    // Detect non-Authenticode trailing PE overlay bytes so we can preserve them at EOF and warn.
    std::span<const uint8_t> overlaySpan;
    if (maxSectionRawEnd < chosen.size()) {
        size_t nonCertStart = maxSectionRawEnd;
        if (pe.certFileOff >= maxSectionRawEnd &&
            pe.certFileOff <= maxSectionRawEnd + 16 &&
            static_cast<uint64_t>(pe.certFileOff) + pe.certSize <= chosen.size()) {
            nonCertStart = static_cast<size_t>(pe.certFileOff) + pe.certSize;
        }
        if (nonCertStart < chosen.size()) {
            overlaySpan = chosen.subspan(nonCertStart);
            res.warnings.push_back(
                "Detected " + std::to_string(overlaySpan.size()) +
                "-byte appended PE overlay after section data; preserved at EOF of repacked executable (readers using fixed file offsets rather than EOF-relative offsets may still require File > Save Binary As...).");
        }
    }

    const uint32_t upx0Rva = 0x1000u;
    const uint32_t upx0VirtSize = alignUp32(pe.sizeOfImage - 0x1000u, 0x1000u);
    const uint32_t upx1Rva = upx0Rva + upx0VirtSize;
    const uint32_t payloadLen = static_cast<uint32_t>(chosen.size());
    const uint32_t payloadAdler = computeAdler32(chosen);
    const uint32_t payloadRva = upx1Rva + 0x40u;
    const uint32_t ptrSize = pe.is64 ? 8u : 4u;

    // Parse inner Static TLS directory (DataDirectory[9]) if present so the OS loader
    // allocates ThreadLocalStoragePointer (gs:[0x58] / fs:[0x2C]) at process creation.
    bool tlsBridged = false;
    uint32_t tlsIndexRva = 0;
    uint32_t tlsCallbacksRva = 0;
    uint32_t tlsZeroFill = 0;
    uint32_t tlsCharacteristics = 0;
    std::vector<uint8_t> tlsTemplate;
    if (pe.tlsRva != 0 && pe.tlsSize >= (pe.is64 ? 40u : 24u)) {
        size_t tlsOff = 0;
        uint64_t startRawVa = 0, endRawVa = 0, indexVa = 0, cbVa = 0;
        bool tlsReadOk = false;
        if (peRvaToFileOffset(pe, chosen.size(), pe.tlsRva, tlsOff)) {
            if (pe.is64 && tlsOff + 40 <= chosen.size()) {
                tlsReadOk = readLe(chosen, tlsOff + 0x00, startRawVa) &&
                            readLe(chosen, tlsOff + 0x08, endRawVa) &&
                            readLe(chosen, tlsOff + 0x10, indexVa) &&
                            readLe(chosen, tlsOff + 0x18, cbVa) &&
                            readLe(chosen, tlsOff + 0x20, tlsZeroFill) &&
                            readLe(chosen, tlsOff + 0x24, tlsCharacteristics);
            } else if (!pe.is64 && tlsOff + 24 <= chosen.size()) {
                uint32_t s32 = 0, e32 = 0, i32 = 0, c32 = 0;
                tlsReadOk = readLe(chosen, tlsOff + 0x00, s32) &&
                            readLe(chosen, tlsOff + 0x04, e32) &&
                            readLe(chosen, tlsOff + 0x08, i32) &&
                            readLe(chosen, tlsOff + 0x0C, c32) &&
                            readLe(chosen, tlsOff + 0x10, tlsZeroFill) &&
                            readLe(chosen, tlsOff + 0x14, tlsCharacteristics);
                startRawVa = s32; endRawVa = e32; indexVa = i32; cbVa = c32;
            }
        }
        const bool indexValid = indexVa >= pe.imageBase + 0x1000u &&
                                indexVa + 4u <= pe.imageBase + pe.sizeOfImage;
        const bool rawValid = (startRawVa == 0 && endRawVa == 0) ||
                              (startRawVa >= pe.imageBase && endRawVa >= startRawVa &&
                               (endRawVa - startRawVa) <= 1024u * 1024u &&
                               (endRawVa - pe.imageBase) <= pe.sizeOfImage);
        if (tlsReadOk && indexValid && rawValid) {
            tlsIndexRva = static_cast<uint32_t>(indexVa - pe.imageBase);
            const size_t tmplLen = static_cast<size_t>(endRawVa - startRawVa);
            tlsTemplate.assign(tmplLen, 0);
            const uint32_t tmplBaseRva = startRawVa ? static_cast<uint32_t>(startRawVa - pe.imageBase) : 0u;
            for (size_t i = 0; i < tmplLen; ++i) {
                size_t byteOff = 0;
                if (peRvaToFileOffset(pe, chosen.size(), tmplBaseRva + static_cast<uint32_t>(i), byteOff))
                    tlsTemplate[i] = chosen[byteOff];
            }
            if (cbVa >= pe.imageBase + 0x1000u && cbVa + ptrSize <= pe.imageBase + pe.sizeOfImage) {
                const uint32_t candCbRva = static_cast<uint32_t>(cbVa - pe.imageBase);
                size_t cbOff = 0;
                if (peRvaToFileOffset(pe, chosen.size(), candCbRva, cbOff)) {
                    uint64_t firstCb = 0;
                    if (pe.is64) (void)readLe(chosen, cbOff, firstCb);
                    else { uint32_t cb32 = 0; if (readLe(chosen, cbOff, cb32)) firstCb = cb32; }
                    if (firstCb != 0) tlsCallbacksRva = candCbRva;
                }
            }
            tlsBridged = true;
            res.notes.push_back("Bridged static TLS directory into outer container so Windows initializes ThreadLocalStoragePointer.");
            if (tlsCallbacksRva != 0) {
                res.warnings.push_back(
                    "Source PE registers TLS callbacks; the loader stub invokes DLL_PROCESS_ATTACH callbacks after unpacking rather than prior to container entry.");
            }
        } else {
            res.warnings.push_back(
                "Source PE contains a non-standard TLS directory that could not be bridged into the outer container; static __declspec(thread) accesses may fail at runtime.");
        }
    }

    std::vector<uint8_t> encodedPayload;
    xorShiftTransform(chosen, encodedPayload);

    std::vector<uint8_t> contextBytes;
    if (options.embedContext && !options.context.empty())
        contextBytes = serializeContext(options.context);

    // ---- Assemble UPX1 raw buffer ----
    std::vector<uint8_t> upx1(0x40, 0);
    upx1.insert(upx1.end(), encodedPayload.begin(), encodedPayload.end());

    uint32_t ctxOffInUpx1 = 0;
    uint32_t ctxLen = 0;
    if (!contextBytes.empty()) {
        upx1.resize(alignUpSize(upx1.size(), 4), 0);
        ctxOffInUpx1 = static_cast<uint32_t>(upx1.size());
        ctxLen = static_cast<uint32_t>(contextBytes.size());
        upx1.insert(upx1.end(), contextBytes.begin(), contextBytes.end());
    }

    // Container Import Directory (KERNEL32.dll -> LoadLibraryA, GetProcAddress, VirtualProtect, [x64: RtlAddFunctionTable])
    upx1.resize(alignUpSize(upx1.size(), 16), 0);
    const uint32_t impSlots = pe.is64 ? 4u : 3u;
    const uint32_t impDirOff = static_cast<uint32_t>(upx1.size());
    const uint32_t impDirRva = upx1Rva + impDirOff;
    const uint32_t impDirSize = 40u; // 1 descriptor + null terminator
    upx1.resize(upx1.size() + impDirSize, 0);

    const uint32_t iltOff = static_cast<uint32_t>(upx1.size());
    const uint32_t iltRva = upx1Rva + iltOff;
    upx1.resize(upx1.size() + ptrSize * (impSlots + 1u), 0);

    const uint32_t iatOff = static_cast<uint32_t>(upx1.size());
    const uint32_t iatRva = upx1Rva + iatOff;
    const uint32_t iatSize = ptrSize * (impSlots + 1u);
    upx1.resize(upx1.size() + iatSize, 0);

    auto appendHintName = [&](const char* name) -> uint32_t {
        upx1.resize(alignUpSize(upx1.size(), 2), 0);
        const uint32_t rva = upx1Rva + static_cast<uint32_t>(upx1.size());
        appendLe<uint16_t>(upx1, 0u); // hint
        const size_t n = std::strlen(name);
        upx1.insert(upx1.end(), name, name + n);
        upx1.push_back(0);
        return rva;
    };
    const uint32_t hnLoadLibRva  = appendHintName("LoadLibraryA");
    const uint32_t hnGetProcRva  = appendHintName("GetProcAddress");
    const uint32_t hnVirtProtRva = appendHintName("VirtualProtect");
    const uint32_t hnRtlAddFnRva = pe.is64 ? appendHintName("RtlAddFunctionTable") : 0u;
    const uint32_t dllNameRva = upx1Rva + static_cast<uint32_t>(upx1.size());
    {
        static const char kK32[] = "KERNEL32.dll";
        upx1.insert(upx1.end(), kK32, kK32 + sizeof(kK32));
    }

    // Populate IMAGE_IMPORT_DESCRIPTOR[0], ILT, and IAT
    putLe<uint32_t>(upx1, impDirOff + 0,  iltRva);
    putLe<uint32_t>(upx1, impDirOff + 12, dllNameRva);
    putLe<uint32_t>(upx1, impDirOff + 16, iatRva);
    if (pe.is64) {
        putLe<uint64_t>(upx1, iltOff + 0,  hnLoadLibRva);
        putLe<uint64_t>(upx1, iltOff + 8,  hnGetProcRva);
        putLe<uint64_t>(upx1, iltOff + 16, hnVirtProtRva);
        putLe<uint64_t>(upx1, iltOff + 24, hnRtlAddFnRva);
        putLe<uint64_t>(upx1, iatOff + 0,  hnLoadLibRva);
        putLe<uint64_t>(upx1, iatOff + 8,  hnGetProcRva);
        putLe<uint64_t>(upx1, iatOff + 16, hnVirtProtRva);
        putLe<uint64_t>(upx1, iatOff + 24, hnRtlAddFnRva);
    } else {
        putLe<uint32_t>(upx1, iltOff + 0, hnLoadLibRva);
        putLe<uint32_t>(upx1, iltOff + 4, hnGetProcRva);
        putLe<uint32_t>(upx1, iltOff + 8, hnVirtProtRva);
        putLe<uint32_t>(upx1, iatOff + 0, hnLoadLibRva);
        putLe<uint32_t>(upx1, iatOff + 4, hnGetProcRva);
        putLe<uint32_t>(upx1, iatOff + 8, hnVirtProtRva);
    }

    // Optional bridged TLS directory & outer base-relocation block inside UPX1
    uint32_t outerTlsDirRva = 0;
    const uint32_t outerTlsDirSize = tlsBridged ? (pe.is64 ? 40u : 24u) : 0u;
    if (tlsBridged) {
        upx1.resize(alignUpSize(upx1.size(), 8), 0);
        const uint32_t emptyCbRva = upx1Rva + static_cast<uint32_t>(upx1.size());
        upx1.resize(upx1.size() + ptrSize, 0);
        const uint32_t tmplStartRva = tlsTemplate.empty()
            ? emptyCbRva
            : (upx1Rva + static_cast<uint32_t>(upx1.size()));
        if (!tlsTemplate.empty())
            upx1.insert(upx1.end(), tlsTemplate.begin(), tlsTemplate.end());
        const uint32_t tmplEndRva = tmplStartRva + static_cast<uint32_t>(tlsTemplate.size());

        upx1.resize(alignUpSize(upx1.size(), 16), 0);
        if ((upx1.size() / 0x1000u) != ((upx1.size() + outerTlsDirSize) / 0x1000u))
            upx1.resize(alignUpSize(upx1.size(), 0x1000), 0);
        const size_t dirOff = upx1.size();
        outerTlsDirRva = upx1Rva + static_cast<uint32_t>(dirOff);
        upx1.resize(dirOff + outerTlsDirSize, 0);
        if (pe.is64) {
            putLe<uint64_t>(upx1, dirOff + 0x00, pe.imageBase + tmplStartRva);
            putLe<uint64_t>(upx1, dirOff + 0x08, pe.imageBase + tmplEndRva);
            putLe<uint64_t>(upx1, dirOff + 0x10, pe.imageBase + tlsIndexRva);
            putLe<uint64_t>(upx1, dirOff + 0x18, pe.imageBase + emptyCbRva);
            putLe<uint32_t>(upx1, dirOff + 0x20, tlsZeroFill);
            putLe<uint32_t>(upx1, dirOff + 0x24, tlsCharacteristics);
        } else {
            putLe<uint32_t>(upx1, dirOff + 0x00, static_cast<uint32_t>(pe.imageBase) + tmplStartRva);
            putLe<uint32_t>(upx1, dirOff + 0x04, static_cast<uint32_t>(pe.imageBase) + tmplEndRva);
            putLe<uint32_t>(upx1, dirOff + 0x08, static_cast<uint32_t>(pe.imageBase) + tlsIndexRva);
            putLe<uint32_t>(upx1, dirOff + 0x0C, static_cast<uint32_t>(pe.imageBase) + emptyCbRva);
            putLe<uint32_t>(upx1, dirOff + 0x10, tlsZeroFill);
            putLe<uint32_t>(upx1, dirOff + 0x14, tlsCharacteristics);
        }
    }

    const bool payloadHasRelocs = pe.relocRva != 0 && pe.relocSize >= 8;
    uint32_t outerRelocRva = 0, outerRelocSize = 0;
    if (payloadHasRelocs) {
        upx1.resize(alignUpSize(upx1.size(), 4), 0);
        outerRelocRva = upx1Rva + static_cast<uint32_t>(upx1.size());
        if (tlsBridged) {
            const uint32_t pageRva = outerTlsDirRva & ~0xFFFu;
            const uint16_t rtype = static_cast<uint16_t>((pe.is64 ? 10u : 3u) << 12);
            appendLe<uint32_t>(upx1, pageRva);
            appendLe<uint32_t>(upx1, 16u);
            for (uint32_t i = 0; i < 4; ++i)
                appendLe<uint16_t>(upx1, static_cast<uint16_t>(rtype | ((outerTlsDirRva + i * ptrSize) & 0xFFFu)));
            outerRelocSize = 16u;
        } else {
            appendLe<uint32_t>(upx1, upx1Rva);
            appendLe<uint32_t>(upx1, 12u);
            appendLe<uint16_t>(upx1, 0u);
            appendLe<uint16_t>(upx1, 0u);
            outerRelocSize = 12u;
        }
    }

    uint32_t dllUnpackedFlagRva = 0;
    if (pe.fileCharacteristics & kCharDll) {
        dllUnpackedFlagRva = upx1Rva + static_cast<uint32_t>(upx1.size());
        upx1.push_back(0);
    }

    // Reserve stub alignment; compute scratchRva after emitting the stub once so
    // scratch always starts on the next 4 KiB page past the stub!
    upx1.resize(alignUpSize(upx1.size(), 16), 0);
    const uint32_t stubOffInUpx1 = static_cast<uint32_t>(upx1.size());
    const uint32_t stubEntryRva = upx1Rva + stubOffInUpx1;

    StubConfig stubCfg;
    stubCfg.stubRva = stubEntryRva;
    stubCfg.payloadRva = payloadRva;
    stubCfg.payloadLen = payloadLen;
    stubCfg.scratchRva = upx1Rva + alignUp32(stubOffInUpx1 + 0x1000u, 0x1000u);
    stubCfg.iatLoadLibRva = iatRva;
    stubCfg.iatGetProcRva = iatRva + ptrSize;
    stubCfg.iatVirtualProtectRva = iatRva + ptrSize * 2u;
    stubCfg.iatRtlAddFuncRva = pe.is64 ? (iatRva + ptrSize * 3u) : 0u;
    stubCfg.origEntryRva = pe.entryRva;
    stubCfg.headerCopyLen = std::min<uint32_t>(pe.sizeOfHeaders, std::min<uint32_t>(0x1000u, payloadLen));
    stubCfg.applySectionProtects = pe.sectionAlignment >= 0x1000u;
    stubCfg.pdataRva = (pe.is64 && pe.pdataRva != 0 && pe.pdataSize >= 12u) ? pe.pdataRva : 0u;
    stubCfg.pdataEntryCount = stubCfg.pdataRva ? (pe.pdataSize / 12u) : 0u;
    stubCfg.tlsIndexRva = tlsBridged ? tlsIndexRva : 0u;
    stubCfg.tlsCallbacksRva = tlsBridged ? tlsCallbacksRva : 0u;
    stubCfg.dllUnpackedFlagRva = dllUnpackedFlagRva;

    std::vector<uint8_t> stubProbe;
    uint32_t tailJumpRva = 0;
    const bool probeOk = pe.is64
        ? emitX64Stub(stubCfg, stubProbe, tailJumpRva)
        : emitX86Stub(stubCfg, stubProbe, tailJumpRva);
    if (!probeOk || stubProbe.empty()) return fail("Internal error emitting unpacker loader stub.");

    const uint32_t scratchOffInUpx1 = alignUp32(stubOffInUpx1 + static_cast<uint32_t>(stubProbe.size()), 0x1000u);
    const uint32_t scratchRva = upx1Rva + scratchOffInUpx1;
    stubCfg.scratchRva = scratchRva;

    std::vector<uint8_t> stubBytes;
    const bool stubOk = pe.is64
        ? emitX64Stub(stubCfg, stubBytes, tailJumpRva)
        : emitX86Stub(stubCfg, stubBytes, tailJumpRva);
    if (!stubOk || stubBytes.size() != stubProbe.size())
        return fail("Internal error finalizing unpacker loader stub.");

    upx1.insert(upx1.end(), stubBytes.begin(), stubBytes.end());

    // Fill UPX1 +0x00..0x3F header block
    putLe<uint32_t>(upx1, 0x00, stubEntryRva);
    putLe<uint32_t>(upx1, 0x04, pe.entryRva);
    putLe<uint32_t>(upx1, 0x08, payloadRva);
    putLe<uint32_t>(upx1, 0x0C, payloadLen);
    putLe<uint32_t>(upx1, 0x10, scratchRva);
    putLe<uint32_t>(upx1, 0x14, 0u);
    putLe<uint32_t>(upx1, 0x18, kUpx1StreamMagic);
    putLe<uint32_t>(upx1, 0x1C, payloadLen);
    putLe<uint32_t>(upx1, 0x20, kDspkMagic);
    putLe<uint32_t>(upx1, 0x24, kDspkVersion);
    putLe<uint32_t>(upx1, 0x28, payloadAdler);
    putLe<uint32_t>(upx1, 0x2C, ctxOffInUpx1);
    putLe<uint32_t>(upx1, 0x30, ctxLen);
    putLe<uint32_t>(upx1, 0x34, pe.entryRva);
    putLe<uint64_t>(upx1, 0x38, pe.imageBase);

    const uint32_t upx1RawSize = alignUp32(static_cast<uint32_t>(upx1.size()), 0x200u);
    upx1.resize(upx1RawSize, 0);
    const uint32_t upx1VirtSize = scratchOffInUpx1 + alignUp32(payloadLen, 0x1000u);

    // Relocate inner PE .rsrc (or parentPackedPe .rsrc fallback) into outer .rsrc so Windows
    // Explorer icons, version info, and SxS RT_MANIFEST activation contexts work natively!
    const uint32_t candidateOuterRsrcRva = upx1Rva + upx1VirtSize;
    std::vector<uint8_t> rsrcRaw;
    uint32_t rsrcOrigRva = 0, rsrcDirSize = 0;
    auto tryExtractRsrc = [&](std::span<const uint8_t> img, const ParsedPeInfo& info) {
        if (!info.rsrcRva || !info.rsrcSize) return false;
        for (const auto& s : info.sections) {
            if (s.virtualAddress == info.rsrcRva && s.rawSize >= 16u &&
                s.rawSize <= 16u * 1024u * 1024u &&
                static_cast<uint64_t>(s.rawOffset) + s.rawSize <= img.size()) {
                std::vector<uint8_t> copy(img.begin() + s.rawOffset,
                                          img.begin() + s.rawOffset + s.rawSize);
                std::vector<uint32_t> visDirs, visData;
                if (relocateRsrcTree(copy, 0, s.virtualAddress, candidateOuterRsrcRva, 0, visDirs, visData)) {
                    rsrcRaw = std::move(copy);
                    rsrcOrigRva = s.virtualAddress;
                    rsrcDirSize = std::min(info.rsrcSize, s.rawSize);
                    return true;
                }
            }
        }
        return false;
    };
    bool hasRsrc = tryExtractRsrc(chosen, pe);
    if (!hasRsrc && options.parentPackedPe && !options.parentPackedPe->empty()) {
        ParsedPeInfo parentInfo;
        if (parseDiskPeBasic(*options.parentPackedPe, parentInfo, nullptr))
            hasRsrc = tryExtractRsrc(*options.parentPackedPe, parentInfo);
    }
    if (!hasRsrc && pe.rsrcRva != 0 && pe.rsrcSize != 0) {
        res.warnings.push_back(
            "Source PE resources did not start on a standalone .rsrc section boundary and could not be mirrored into the outer header (in-memory resources after unpacking remain intact, but disk icon/manifest metadata was omitted).");
    }

    const uint16_t numSections = hasRsrc ? 3u : 2u;
    const uint32_t sizeOfHeaders = 0x400u;
    const uint32_t upx1RawOff = sizeOfHeaders;
    uint32_t rsrcRva = 0, rsrcRawOff = 0, rsrcRawSize = 0, rsrcVirtSize = 0;
    uint32_t totalSizeOfImage = upx1Rva + upx1VirtSize;
    if (hasRsrc) {
        rsrcRva = candidateOuterRsrcRva;
        rsrcRawOff = upx1RawOff + upx1RawSize;
        rsrcRawSize = alignUp32(static_cast<uint32_t>(rsrcRaw.size()), 0x200u);
        rsrcVirtSize = alignUp32(static_cast<uint32_t>(rsrcRaw.size()), 0x1000u);
        rsrcRaw.resize(rsrcRawSize, 0);
        totalSizeOfImage = rsrcRva + rsrcVirtSize;
    }

    // ---- Build outer PE headers (0x000..0x3FF) ----
    const size_t totalFileSize = static_cast<size_t>(upx1RawOff) + upx1RawSize + rsrcRawSize;
    std::vector<uint8_t> out(totalFileSize, 0);

    // DOS header
    out[0] = 'M'; out[1] = 'Z';
    putLe<uint16_t>(out, 0x02, 0x0090);
    putLe<uint16_t>(out, 0x04, 0x0003);
    putLe<uint16_t>(out, 0x08, 0x0004);
    putLe<uint16_t>(out, 0x0C, 0xFFFF);
    putLe<uint16_t>(out, 0x10, 0x00B8);
    putLe<uint16_t>(out, 0x18, 0x0040);
    const uint32_t peOff = 0x80u;
    putLe<uint32_t>(out, 0x3C, peOff);

    // NT Signature + COFF header
    putLe<uint32_t>(out, peOff, 0x00004550u); // "PE\0\0"
    putLe<uint16_t>(out, peOff + 4, pe.is64 ? kMachineAmd64 : kMachineI386);
    putLe<uint16_t>(out, peOff + 6, numSections);
    const uint16_t optSize = pe.is64 ? 0xF0u : 0xE0u;
    putLe<uint16_t>(out, peOff + 20, optSize);

    uint16_t fileChars = kCharExecImage | (pe.is64 ? kCharLargeAddr : kChar32Bit);
    if (pe.fileCharacteristics & kCharDll) fileChars |= kCharDll;
    if (!payloadHasRelocs) fileChars |= kCharRelocsStrip;
    putLe<uint16_t>(out, peOff + 22, fileChars);

    uint16_t dllChars = pe.dllCharacteristics;
    dllChars &= static_cast<uint16_t>(~(kDllGuardCf | kDllForceInteg));
    if (!payloadHasRelocs) {
        dllChars &= static_cast<uint16_t>(~(kDllDynamicBase | kDllHighEntropy));
    } else {
        dllChars |= kDllDynamicBase;
    }
    dllChars |= kDllNxCompat;

    // Optional header
    const size_t optOff = peOff + 24;
    putLe<uint16_t>(out, optOff + 0, pe.is64 ? kOptMagicPe32P : kOptMagicPe32);
    out[optOff + 2] = 14; // MajorLinkerVersion
    putLe<uint32_t>(out, optOff + 4,  upx1RawSize);      // SizeOfCode
    putLe<uint32_t>(out, optOff + 8,  upx1RawSize);      // SizeOfInitializedData
    putLe<uint32_t>(out, optOff + 12, upx0VirtSize);     // SizeOfUninitializedData
    putLe<uint32_t>(out, optOff + 16, stubEntryRva);     // AddressOfEntryPoint
    putLe<uint32_t>(out, optOff + 20, upx1Rva);          // BaseOfCode
    if (pe.is64) {
        putLe<uint64_t>(out, optOff + 24, pe.imageBase);
    } else {
        putLe<uint32_t>(out, optOff + 24, upx1Rva);      // BaseOfData
        putLe<uint32_t>(out, optOff + 28, static_cast<uint32_t>(pe.imageBase));
    }
    putLe<uint32_t>(out, optOff + 32, 0x1000u);          // SectionAlignment
    putLe<uint32_t>(out, optOff + 36, 0x200u);           // FileAlignment
    putLe<uint16_t>(out, optOff + 40, 6);                // MajorOSVersion
    putLe<uint16_t>(out, optOff + 48, 6);                // MajorSubsystemVersion
    putLe<uint32_t>(out, optOff + 56, totalSizeOfImage); // SizeOfImage
    putLe<uint32_t>(out, optOff + 60, sizeOfHeaders);    // SizeOfHeaders
    putLe<uint32_t>(out, optOff + 64, 0u);               // CheckSum
    putLe<uint16_t>(out, optOff + 68, pe.subsystem);     // Subsystem
    putLe<uint16_t>(out, optOff + 70, dllChars);         // DllCharacteristics
    const uint64_t stackRes = std::max<uint64_t>(pe.stackReserve, 0x100000ull);
    const uint64_t stackCom = std::min<uint64_t>(std::max<uint64_t>(pe.stackCommit, 0x1000ull), stackRes);
    const uint64_t heapRes  = std::max<uint64_t>(pe.heapReserve, 0x100000ull);
    const uint64_t heapCom  = std::min<uint64_t>(std::max<uint64_t>(pe.heapCommit, 0x1000ull), heapRes);
    if (pe.is64) {
        putLe<uint64_t>(out, optOff + 72, stackRes);
        putLe<uint64_t>(out, optOff + 80, stackCom);
        putLe<uint64_t>(out, optOff + 88, heapRes);
        putLe<uint64_t>(out, optOff + 96, heapCom);
        putLe<uint32_t>(out, optOff + 108, 16u);
    } else {
        putLe<uint32_t>(out, optOff + 72, static_cast<uint32_t>(std::min<uint64_t>(stackRes, 0x40000000ull)));
        putLe<uint32_t>(out, optOff + 76, static_cast<uint32_t>(std::min<uint64_t>(stackCom, 0x40000000ull)));
        putLe<uint32_t>(out, optOff + 80, static_cast<uint32_t>(std::min<uint64_t>(heapRes,  0x40000000ull)));
        putLe<uint32_t>(out, optOff + 84, static_cast<uint32_t>(std::min<uint64_t>(heapCom,  0x40000000ull)));
        putLe<uint32_t>(out, optOff + 92, 16u);
    }

    const size_t ddOff = optOff + (pe.is64 ? 112u : 96u);
    putLe<uint32_t>(out, ddOff + 1 * 8 + 0, impDirRva);  // Import directory
    putLe<uint32_t>(out, ddOff + 1 * 8 + 4, impDirSize);
    if (hasRsrc) {
        putLe<uint32_t>(out, ddOff + 2 * 8 + 0, rsrcRva);
        putLe<uint32_t>(out, ddOff + 2 * 8 + 4, rsrcDirSize);
    }
    if (outerRelocRva && outerRelocSize) {
        putLe<uint32_t>(out, ddOff + 5 * 8 + 0, outerRelocRva);
        putLe<uint32_t>(out, ddOff + 5 * 8 + 4, outerRelocSize);
    }
    if (tlsBridged && outerTlsDirRva) {
        putLe<uint32_t>(out, ddOff + 9 * 8 + 0, outerTlsDirRva);
        putLe<uint32_t>(out, ddOff + 9 * 8 + 4, outerTlsDirSize);
    }
    putLe<uint32_t>(out, ddOff + 12 * 8 + 0, iatRva);    // IAT directory
    putLe<uint32_t>(out, ddOff + 12 * 8 + 4, iatSize);

    // Section headers
    auto writeSectionHeader = [&](size_t idx, const char* name, uint32_t vSize,
                                  uint32_t vAddr, uint32_t rSize, uint32_t rOff, uint32_t chars) {
        const size_t sh = optOff + optSize + idx * 40;
        std::memcpy(out.data() + sh, name, std::min<size_t>(std::strlen(name), 8));
        putLe<uint32_t>(out, sh + 8,  vSize);
        putLe<uint32_t>(out, sh + 12, vAddr);
        putLe<uint32_t>(out, sh + 16, rSize);
        putLe<uint32_t>(out, sh + 20, rOff);
        putLe<uint32_t>(out, sh + 36, chars);
    };
    writeSectionHeader(0, "UPX0", upx0VirtSize, upx0Rva, 0, 0, kScnUpx0);
    writeSectionHeader(1, "UPX1", upx1VirtSize, upx1Rva, upx1RawSize, upx1RawOff, kScnUpx1);
    if (hasRsrc)
        writeSectionHeader(2, ".rsrc", rsrcVirtSize, rsrcRva, rsrcRawSize, rsrcRawOff, kScnRsrc);

    // Copy UPX1, optional .rsrc raw data, and optional preserved EOF overlay
    std::memcpy(out.data() + upx1RawOff, upx1.data(), upx1RawSize);
    if (hasRsrc)
        std::memcpy(out.data() + rsrcRawOff, rsrcRaw.data(), rsrcRawSize);
    if (!overlaySpan.empty())
        out.insert(out.end(), overlaySpan.begin(), overlaySpan.end());

    size_t containerCsOff = 0;
    const uint32_t containerCheckSum = ComputePeFileCheckSum(out, &containerCsOff);
    if (containerCsOff != 0) putLe<uint32_t>(out, containerCsOff, containerCheckSum);

    // ---- Mandatory Immediate 100% Byte-for-Byte Round-Trip Verification ----
    std::vector<uint8_t> roundTripBytes;
    std::string rtError;
    if (!UnpackDsUpx1Stream(out, roundTripBytes, nullptr, &rtError))
        return fail("Repack round-trip verification failed: " + rtError);
    if (roundTripBytes.size() != chosen.size() ||
        std::memcmp(roundTripBytes.data(), chosen.data(), chosen.size()) != 0)
        return fail("Repack round-trip verification detected a byte mismatch.");

    res.ok = true;
    res.is64 = pe.is64;
    res.roundTripVerified = true;
    res.imageBase = pe.imageBase;
    res.originalEntryRva = pe.entryRva;
    res.stubEntryRva = stubEntryRva;
    res.tailJumpRva = tailJumpRva;
    res.payloadSize = payloadLen;
    res.payloadAdler32 = payloadAdler;
    res.peCheckSum = containerCheckSum;
    res.packedSize = out.size();
    res.packedPe = std::move(out);
    res.notes.push_back(std::string("Built runnable ") + (pe.is64 ? "PE32+ (x64)" : "PE32 (x86)") +
                        " UPX0/UPX1 container with PE header restoration, per-section VirtualProtect, IAT resolver, and UPX tail jump.");
    if (stubCfg.pdataEntryCount != 0)
        res.notes.push_back("Registered " + std::to_string(stubCfg.pdataEntryCount) + " x64 .pdata RUNTIME_FUNCTION unwind entries via RtlAddFunctionTable.");
    if (hasRsrc)
        res.notes.push_back("Relocated .rsrc directory (" + std::to_string(rsrcDirSize) + " bytes) into outer container for Windows icon/version/manifest support.");
    if (!payloadHasRelocs)
        res.notes.push_back("Payload has no .reloc table; container sets RELOCS_STRIPPED and clears DYNAMICBASE for fixed-base execution.");
    if (!contextBytes.empty())
        res.notes.push_back("Embedded " + std::to_string(contextBytes.size()) + " bytes of analyst context metadata in UPX1.");
    res.notes.push_back("Verified 100% byte-for-byte + Adler-32 round-trip recovery.");
    return res;
}

PeInPlaceIntegrityRepairResult RepairPatchedPeIntegrityHeadersInPlace(
    std::vector<uint8_t>& peBytes,
    bool binaryWasPatched,
    bool stripInvalidatedAuthenticode) {
    PeInPlaceIntegrityRepairResult out;
    ParsedPeInfo pe;
    if (!parseDiskPeBasic(peBytes, pe, nullptr))
        return out;
    out.isPe = true;

    const size_t optOff = static_cast<size_t>(pe.peOffset) + 24u;
    const size_t csFieldOff = optOff + 64u;
    const size_t ddOff = optOff + (pe.is64 ? 112u : 96u);
    (void)readLe(std::span<const uint8_t>(peBytes), csFieldOff, out.oldCheckSum);
    out.newCheckSum = out.oldCheckSum;

    if (!binaryWasPatched)
        return out;

    size_t maxSectionRawEnd = std::min<size_t>(pe.sizeOfHeaders, peBytes.size());
    for (const auto& s : pe.sections) {
        if (s.rawSize > 0)
            maxSectionRawEnd = std::max<size_t>(maxSectionRawEnd, static_cast<size_t>(s.rawOffset) + s.rawSize);
    }

    if (stripInvalidatedAuthenticode) {
        if (pe.certFileOff != 0 || pe.certSize != 0) {
            if (pe.certFileOff != 0 && pe.certSize != 0 &&
                static_cast<uint64_t>(pe.certFileOff) + pe.certSize == peBytes.size() &&
                pe.certFileOff >= maxSectionRawEnd) {
                peBytes.resize(pe.certFileOff);
            }
            if (ddOff + 5u * 8u <= optOff + pe.optSize) {
                putLe<uint32_t>(peBytes, ddOff + 4u * 8u + 0u, 0u);
                putLe<uint32_t>(peBytes, ddOff + 4u * 8u + 4u, 0u);
                out.authenticodeCleared = true;
                out.clearedCertBytes = pe.certSize;
                out.modified = true;
            }
        }
        if ((pe.dllCharacteristics & kDllForceInteg) != 0) {
            const uint16_t cleaned = static_cast<uint16_t>(pe.dllCharacteristics & ~kDllForceInteg);
            putLe<uint16_t>(peBytes, optOff + 70u, cleaned);
            out.forceIntegrityCleared = true;
            out.modified = true;
        }
    }

    size_t computedOff = 0;
    const uint32_t computed = ComputePeFileCheckSum(peBytes, &computedOff);
    if (computedOff != 0 &&
        (out.oldCheckSum != 0 || out.authenticodeCleared || out.forceIntegrityCleared)) {
        if (computed != out.oldCheckSum) {
            putLe<uint32_t>(peBytes, computedOff, computed);
            out.checkSumUpdated = true;
            out.modified = true;
        }
        out.newCheckSum = computed;
    }
    return out;
}

namespace {

constexpr uint64_t kPatchManifestMagic = 0x314D505344534400ULL; // "\0DSDSPM1"
constexpr uint32_t kPatchManifestVersionV1 = 1u;
constexpr uint32_t kPatchManifestVersion   = 2u;
constexpr size_t   kMaxManifestStringLen = 32768u;
constexpr size_t   kMaxManifestRules = 16u;
constexpr size_t   kMaxManifestSpans = 4096u;
constexpr size_t   kMaxManifestSpanBytes = 1024u * 1024u;

uint64_t fnv1a64(std::span<const uint8_t> bytes) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (uint8_t b : bytes) {
        h ^= b;
        h *= 1099511628211ULL;
    }
    return h;
}

bool appendManifestStr(std::vector<uint8_t>& buf, const std::string& s) {
    if (s.size() > kMaxManifestStringLen) return false;
    appendLe<uint32_t>(buf, static_cast<uint32_t>(s.size()));
    buf.insert(buf.end(), s.begin(), s.end());
    return true;
}

bool readManifestStr(std::span<const uint8_t> buf, size_t& cursor, std::string& out) {
    uint32_t len = 0;
    if (!readLe(buf, cursor, len) || len > kMaxManifestStringLen) return false;
    cursor += sizeof(uint32_t);
    if (len > buf.size() - cursor) return false;
    out.assign(reinterpret_cast<const char*>(buf.data() + cursor), len);
    cursor += len;
    return true;
}

bool appendManifestVec(std::vector<uint8_t>& buf, const std::vector<uint8_t>& v) {
    if (v.size() > kMaxManifestSpanBytes) return false;
    appendLe<uint32_t>(buf, static_cast<uint32_t>(v.size()));
    buf.insert(buf.end(), v.begin(), v.end());
    return true;
}

bool readManifestVec(std::span<const uint8_t> buf, size_t& cursor, std::vector<uint8_t>& out) {
    uint32_t len = 0;
    if (!readLe(buf, cursor, len) || len > kMaxManifestSpanBytes) return false;
    cursor += sizeof(uint32_t);
    if (len > buf.size() - cursor) return false;
    out.assign(buf.begin() + static_cast<std::ptrdiff_t>(cursor),
               buf.begin() + static_cast<std::ptrdiff_t>(cursor + len));
    cursor += len;
    return true;
}

int parseHexNibbleChar(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool decodeHexStringBytes(std::string_view hexStr, std::vector<uint8_t>& out) {
    out.clear();
    int hi = -1;
    for (char c : hexStr) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '-') continue;
        const int nib = parseHexNibbleChar(c);
        if (nib < 0) return false;
        if (hi < 0) hi = nib;
        else {
            out.push_back(static_cast<uint8_t>((hi << 4) | nib));
            hi = -1;
        }
    }
    return hi < 0;
}

bool matchBytesWithAslrRelocation(
    std::span<const uint8_t> expected,
    std::span<const uint8_t> liveBytes,
    bool is64Bit,
    uint64_t sourceImageBase,
    uint32_t sourceSizeOfImage,
    uint64_t liveModuleBase,
    std::vector<size_t>* relocatedOffsetsOut) {
    if (relocatedOffsetsOut) relocatedOffsetsOut->clear();
    if (expected.size() != liveBytes.size()) return false;
    if (std::equal(expected.begin(), expected.end(), liveBytes.begin())) return true;

    if (sourceImageBase == 0 || liveModuleBase == 0 || liveModuleBase == sourceImageBase) {
        return false;
    }
    const uint32_t effSize = sourceSizeOfImage != 0 ? sourceSizeOfImage : 0x08000000u;
    const size_t ptrSize = is64Bit ? 8u : 4u;
    const uint64_t delta = liveModuleBase - sourceImageBase;

    size_t idx = 0;
    while (idx < expected.size()) {
        // IMPORTANT: Windows PE ImageBases are 64 KB (0x10000) aligned, so the low 2 bytes
        // of a relocated pointer in `liveBytes` match `expected`! Always check whether
        // [idx .. idx + ptrSize) is a relocated in-image pointer BEFORE checking 1-byte equality.
        if (idx + ptrSize <= expected.size()) {
            if (is64Bit) {
                uint64_t expPtr = 0, livePtr = 0;
                (void)readLe(expected, idx, expPtr);
                (void)readLe(liveBytes, idx, livePtr);
                if (expPtr >= sourceImageBase && expPtr < sourceImageBase + effSize &&
                    livePtr == expPtr + delta) {
                    if (relocatedOffsetsOut) relocatedOffsetsOut->push_back(idx);
                    idx += 8;
                    continue;
                }
            } else {
                uint32_t expPtr = 0, livePtr = 0;
                (void)readLe(expected, idx, expPtr);
                (void)readLe(liveBytes, idx, livePtr);
                const uint32_t expectedLive32 = static_cast<uint32_t>(expPtr + static_cast<uint32_t>(delta));
                if (expPtr >= static_cast<uint32_t>(sourceImageBase) &&
                    static_cast<uint64_t>(expPtr) < sourceImageBase + effSize &&
                    livePtr == expectedLive32) {
                    if (relocatedOffsetsOut) relocatedOffsetsOut->push_back(idx);
                    idx += 4;
                    continue;
                }
            }
        }
        if (expected[idx] == liveBytes[idx]) {
            ++idx;
            continue;
        }
        return false;
    }
    return true;
}

} // namespace

PatchSpanLiveMatchStatus MatchAndRebasePatchSpanForLiveBase(
    const PeRepackPatchSpan& span,
    std::span<const uint8_t> liveBytes,
    bool is64Bit,
    uint64_t sourceImageBase,
    uint32_t sourceSizeOfImage,
    uint64_t liveModuleBase,
    std::vector<uint8_t>& rebasedPatchedOut) {
    rebasedPatchedOut = span.patchedBytes;
    if (liveBytes.size() < span.origBytes.size() || span.origBytes.empty()) {
        return PatchSpanLiveMatchStatus::Mismatch;
    }

    const size_t ptrSize = is64Bit ? 8u : 4u;
    const uint32_t effSize = sourceSizeOfImage != 0 ? sourceSizeOfImage : 0x08000000u;
    const bool hasAslrDelta = (sourceImageBase != 0 && liveModuleBase != 0 && liveModuleBase != sourceImageBase);
    const uint64_t delta = hasAslrDelta ? (liveModuleBase - sourceImageBase) : 0;

    // Rebase any in-image absolute pointer inside `rebasedPatchedOut` that corresponds to an
    // ASLR-relocated slot or was authored against `sourceImageBase`.
    auto rebasePatchedBuffer = [&](const std::vector<size_t>& origRelocSlots) {
        if (!hasAslrDelta) return;
        for (size_t off : origRelocSlots) {
            if (off + ptrSize > rebasedPatchedOut.size()) continue;
            if (is64Bit) {
                uint64_t pVal = 0;
                (void)readLe(std::span<const uint8_t>(rebasedPatchedOut), off, pVal);
                if (pVal >= sourceImageBase && pVal < sourceImageBase + effSize) {
                    putLe<uint64_t>(rebasedPatchedOut, off, pVal + delta);
                }
            } else {
                uint32_t pVal = 0;
                (void)readLe(std::span<const uint8_t>(rebasedPatchedOut), off, pVal);
                if (pVal >= static_cast<uint32_t>(sourceImageBase) &&
                    static_cast<uint64_t>(pVal) < sourceImageBase + effSize) {
                    putLe<uint32_t>(rebasedPatchedOut, off, static_cast<uint32_t>(pVal + static_cast<uint32_t>(delta)));
                }
            }
        }
    };

    std::vector<size_t> origRelocs;
    const auto liveOrigSlice = liveBytes.subspan(0, span.origBytes.size());
    if (matchBytesWithAslrRelocation(span.origBytes, liveOrigSlice, is64Bit,
                                     sourceImageBase, sourceSizeOfImage, liveModuleBase, &origRelocs)) {
        rebasePatchedBuffer(origRelocs);
        if (liveBytes.size() >= rebasedPatchedOut.size() &&
            std::equal(rebasedPatchedOut.begin(), rebasedPatchedOut.end(), liveBytes.begin())) {
            return PatchSpanLiveMatchStatus::AlreadyPatched;
        }
        return PatchSpanLiveMatchStatus::MatchedOriginal;
    }

    if (liveBytes.size() >= span.patchedBytes.size()) {
        const auto livePatchSlice = liveBytes.subspan(0, span.patchedBytes.size());
        if (matchBytesWithAslrRelocation(span.patchedBytes, livePatchSlice, is64Bit,
                                         sourceImageBase, sourceSizeOfImage, liveModuleBase, nullptr)) {
            rebasedPatchedOut.assign(livePatchSlice.begin(), livePatchSlice.end());
            return PatchSpanLiveMatchStatus::AlreadyPatched;
        }
    }

    return PatchSpanLiveMatchStatus::Mismatch;
}

bool SerializePatchLauncherManifest(const PatchLauncherManifest& manifest,
                                    std::vector<uint8_t>& bytesOut,
                                    std::string* errorOut) {
    bytesOut.clear();
    auto fail = [&](std::string msg) {
        if (errorOut) *errorOut = std::move(msg);
        bytesOut.clear();
        return false;
    };
    if (manifest.targetFileName.empty() && manifest.targetFallbackPath.empty())
        return fail("Target executable name cannot be empty.");
    if (!manifest.useMemoryWriteFallback && manifest.virtualRules.empty())
        return fail("At least one register patch rule is required.");
    if (manifest.useMemoryWriteFallback && manifest.memoryWriteSpans.empty())
        return fail("At least one memory patch span is required.");
    if (manifest.virtualRules.size() > kMaxManifestRules ||
        manifest.memoryWriteSpans.size() > kMaxManifestSpans ||
        manifest.baselineSpans.size() > kMaxManifestSpans ||
        manifest.pinnedRvas.size() > kMaxManifestRules)
        return fail("Patch manifest exceeds supported rule or span count limits.");

    std::vector<uint8_t> body;
    body.reserve(544);
    appendLe<uint64_t>(body, kPatchManifestMagic);
    appendLe<uint32_t>(body, kPatchManifestVersion);

    uint32_t flags = 0;
    if (manifest.targetIs64) flags |= 1u;
    if (manifest.immediateDebugLaunch) flags |= 2u;
    if (manifest.useMemoryWriteFallback) flags |= 4u;
    if (manifest.preferUnpackedTarget) flags |= 8u;
    if (manifest.isUnpackedTarget) flags |= 16u;
    if (manifest.hasSelfIntegrityCheck) flags |= 32u;
    appendLe<uint32_t>(body, flags);
    appendLe<uint32_t>(body, manifest.settleDelayMs);
    appendLe<uint32_t>(body, manifest.timeoutMs);
    appendLe<uint64_t>(body, manifest.sourceImageBase);
    appendLe<uint32_t>(body, manifest.sourceSizeOfImage);

    if (!appendManifestStr(body, manifest.targetFileName) ||
        !appendManifestStr(body, manifest.targetFallbackPath))
        return fail("Target executable path exceeds manifest string limit.");

    appendLe<uint32_t>(body, static_cast<uint32_t>(manifest.pinnedRvas.size()));
    for (uint64_t rva : manifest.pinnedRvas)
        appendLe<uint64_t>(body, rva);

    appendLe<uint32_t>(body, static_cast<uint32_t>(manifest.virtualRules.size()));
    for (const auto& r : manifest.virtualRules) {
        appendLe<uint32_t>(body, r.rva);
        appendLe<uint8_t>(body, static_cast<uint8_t>(r.kind));
        appendLe<uint32_t>(body, r.targetRva);
        appendLe<uint32_t>(body, r.fallthroughRva);
        appendLe<uint8_t>(body, r.jccCondition);
        appendLe<uint8_t>(body, r.regIndex);
        appendLe<uint8_t>(body, r.regWidth);
        uint8_t rFlags = 0;
        if (r.writeRax) rFlags |= 1u;
        if (r.writeSetcc) rFlags |= 2u;
        if (r.writeCarryFlag) rFlags |= 4u;
        if (r.carryFlagValue) rFlags |= 8u;
        appendLe<uint8_t>(body, rFlags);
        appendLe<uint8_t>(body, r.setccCondition);
        appendLe<uint16_t>(body, r.stackPopExtra);
        appendLe<uint64_t>(body, r.immValue);
        if (!appendManifestVec(body, r.origBytes))
            return fail("Rule original bytes exceed manifest span limit.");
    }

    appendLe<uint32_t>(body, static_cast<uint32_t>(manifest.memoryWriteSpans.size()));
    for (const auto& sp : manifest.memoryWriteSpans) {
        appendLe<uint32_t>(body, sp.rva);
        if (!appendManifestVec(body, sp.origBytes) ||
            !appendManifestVec(body, sp.patchedBytes))
            return fail("Memory patch span exceeds manifest span limit.");
    }

    appendLe<uint32_t>(body, static_cast<uint32_t>(manifest.baselineSpans.size()));
    for (const auto& bs : manifest.baselineSpans) {
        appendLe<uint64_t>(body, bs.fileOffset);
        if (!appendManifestVec(body, bs.pristineBytes))
            return fail("Baseline verification span exceeds manifest span limit.");
    }

    const uint64_t digest = fnv1a64(body);
    appendLe<uint64_t>(body, digest);
    bytesOut = std::move(body);
    return true;
}

bool ParseJsonPatchLauncherManifest(std::string_view jsonText,
                                    PatchLauncherManifest& manifestOut,
                                    std::string* errorOut) {
    manifestOut = {};
    auto fail = [&](std::string msg) {
        if (errorOut) *errorOut = std::move(msg);
        manifestOut = {};
        return false;
    };

    auto extractStringField = [&](std::string_view src, std::string_view key, std::string& out) -> bool {
        const std::string needle = "\"" + std::string(key) + "\"";
        size_t pos = src.find(needle);
        if (pos == std::string_view::npos) return false;
        pos = src.find(':', pos + needle.size());
        if (pos == std::string_view::npos) return false;
        ++pos;
        while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) ++pos;
        if (pos >= src.size() || src[pos] != '"') return false;
        ++pos;
        std::string val;
        while (pos < src.size() && src[pos] != '"') {
            if (src[pos] == '\\' && pos + 1 < src.size()) {
                ++pos;
                if (src[pos] == 'n') val.push_back('\n');
                else if (src[pos] == 'r') val.push_back('\r');
                else if (src[pos] == 't') val.push_back('\t');
                else val.push_back(src[pos]);
            } else {
                val.push_back(src[pos]);
            }
            ++pos;
        }
        out = std::move(val);
        return true;
    };

    auto extractBoolField = [&](std::string_view src, std::string_view key, bool& out) -> bool {
        const std::string needle = "\"" + std::string(key) + "\"";
        size_t pos = src.find(needle);
        if (pos == std::string_view::npos) return false;
        pos = src.find(':', pos + needle.size());
        if (pos == std::string_view::npos) return false;
        ++pos;
        while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) ++pos;
        if (src.substr(pos).rfind("true", 0) == 0) { out = true; return true; }
        if (src.substr(pos).rfind("false", 0) == 0) { out = false; return true; }
        return false;
    };

    auto extractU64Field = [&](std::string_view src, std::string_view key, uint64_t& out) -> bool {
        const std::string needle = "\"" + std::string(key) + "\"";
        size_t pos = src.find(needle);
        if (pos == std::string_view::npos) return false;
        pos = src.find(':', pos + needle.size());
        if (pos == std::string_view::npos) return false;
        ++pos;
        while (pos < src.size() && (src[pos] == ' ' || src[pos] == '\t' || src[pos] == '\r' || src[pos] == '\n')) ++pos;
        bool quoted = false;
        if (pos < src.size() && src[pos] == '"') { quoted = true; ++pos; }
        int base = 10;
        if (pos + 2 <= src.size() && src[pos] == '0' && (src[pos + 1] == 'x' || src[pos + 1] == 'X')) {
            base = 16;
            pos += 2;
        }
        uint64_t acc = 0;
        bool any = false;
        while (pos < src.size()) {
            const char c = src[pos];
            int d = -1;
            if (c >= '0' && c <= '9') d = c - '0';
            else if (base == 16 && c >= 'a' && c <= 'f') d = 10 + (c - 'a');
            else if (base == 16 && c >= 'A' && c <= 'F') d = 10 + (c - 'A');
            if (d < 0 || d >= base) break;
            acc = acc * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
            any = true;
            ++pos;
        }
        if (!any) return false;
        (void)quoted;
        out = acc;
        return true;
    };

    if (!extractStringField(jsonText, "targetBinary", manifestOut.targetFileName)) {
        if (!extractStringField(jsonText, "targetFileName", manifestOut.targetFileName)) {
            (void)extractStringField(jsonText, "realNormalTarget", manifestOut.targetFileName);
        }
    }
    (void)extractStringField(jsonText, "targetFallbackPath", manifestOut.targetFallbackPath);
    if (manifestOut.targetFileName.empty() && manifestOut.targetFallbackPath.empty()) {
        return fail("JSON patch manifest is missing targetBinary / targetFileName / realNormalTarget.");
    }

    if (!extractBoolField(jsonText, "isUnpackedTarget", manifestOut.isUnpackedTarget)) {
        (void)extractBoolField(jsonText, "isUnpackedApp", manifestOut.isUnpackedTarget);
    }
    (void)extractBoolField(jsonText, "preferUnpackedTarget", manifestOut.preferUnpackedTarget);
    (void)extractBoolField(jsonText, "hasSelfIntegrityCheck", manifestOut.hasSelfIntegrityCheck);
    (void)extractBoolField(jsonText, "targetIs64", manifestOut.targetIs64);
    uint64_t imgBase = 0, imgSize = 0, settle = 0, timeout = 0;
    if (extractU64Field(jsonText, "imageBase", imgBase) ||
        extractU64Field(jsonText, "sourceImageBase", imgBase)) {
        manifestOut.sourceImageBase = imgBase;
        if (imgBase > 0xFFFFFFFFull) manifestOut.targetIs64 = true;
    }
    if (extractU64Field(jsonText, "sizeOfImage", imgSize) ||
        extractU64Field(jsonText, "sourceSizeOfImage", imgSize)) {
        manifestOut.sourceSizeOfImage = static_cast<uint32_t>(imgSize);
    }
    bool explicitSettle = false;
    if (extractU64Field(jsonText, "settleDelayMs", settle)) {
        manifestOut.settleDelayMs = static_cast<uint32_t>(settle);
        explicitSettle = true;
    }
    if (manifestOut.hasSelfIntegrityCheck && !explicitSettle && manifestOut.settleDelayMs == 0) {
        manifestOut.settleDelayMs = 1200;
    }
    if (extractU64Field(jsonText, "timeoutMs", timeout) && timeout >= 250) {
        manifestOut.timeoutMs = static_cast<uint32_t>(timeout);
    }

    const size_t patchesKey = jsonText.find("\"patches\"");
    if (patchesKey == std::string_view::npos) {
        return fail("JSON patch manifest contains no \"patches\" array.");
    }
    const size_t arrOpen = jsonText.find('[', patchesKey);
    const size_t arrClose = jsonText.rfind(']');
    if (arrOpen == std::string_view::npos || arrClose == std::string_view::npos || arrClose <= arrOpen) {
        return fail("Malformed \"patches\" array in JSON patch manifest.");
    }

    const std::string_view arrBody = jsonText.substr(arrOpen + 1, arrClose - arrOpen - 1);
    std::vector<PeRepackPatchSpan> allSpans;
    std::vector<bool> spanIsExec;
    size_t scan = 0;
    while (scan < arrBody.size()) {
        const size_t objOpen = arrBody.find('{', scan);
        if (objOpen == std::string_view::npos) break;
        int depth = 0;
        size_t objClose = objOpen;
        bool inQuotes = false;
        for (; objClose < arrBody.size(); ++objClose) {
            const char ch = arrBody[objClose];
            if (ch == '"' && (objClose == 0 || arrBody[objClose - 1] != '\\')) inQuotes = !inQuotes;
            if (inQuotes) continue;
            if (ch == '{') ++depth;
            else if (ch == '}') {
                if (--depth == 0) break;
            }
        }
        if (objClose >= arrBody.size()) return fail("Unterminated patch object in JSON manifest.");
        const std::string_view obj = arrBody.substr(objOpen, objClose - objOpen + 1);
        scan = objClose + 1;

        bool enabled = true;
        (void)extractBoolField(obj, "enabled", enabled);
        if (!enabled) continue;

        uint64_t rvaVal = 0;
        if (!extractU64Field(obj, "rva", rvaVal)) {
            uint64_t vaVal = 0;
            if (extractU64Field(obj, "va", vaVal) && manifestOut.sourceImageBase != 0 &&
                vaVal >= manifestOut.sourceImageBase) {
                rvaVal = vaVal - manifestOut.sourceImageBase;
            } else {
                return fail("JSON patch entry is missing an RVA field.");
            }
        }

        std::string origHex, patchHex;
        if (!extractStringField(obj, "originalHex", origHex)) {
            if (!extractStringField(obj, "origHex", origHex))
                (void)extractStringField(obj, "originalBytes", origHex);
        }
        if (!extractStringField(obj, "patchedHex", patchHex))
            (void)extractStringField(obj, "patchedBytes", patchHex);

        bool isExec = true;
        (void)extractBoolField(obj, "isExecutableCode", isExec);

        PeRepackPatchSpan sp;
        sp.rva = static_cast<uint32_t>(rvaVal);
        if (!decodeHexStringBytes(origHex, sp.origBytes) ||
            !decodeHexStringBytes(patchHex, sp.patchedBytes) ||
            sp.patchedBytes.empty()) {
            return fail("JSON patch entry contains invalid hex bytes.");
        }
        if (sp.origBytes.empty()) sp.origBytes = sp.patchedBytes;
        allSpans.push_back(std::move(sp));
        spanIsExec.push_back(isExec);
    }

    if (allSpans.empty()) {
        return fail("JSON patch manifest contains zero active patch spans.");
    }
    std::string requestedStrategy;
    (void)extractStringField(jsonText, "patchStrategy", requestedStrategy);
    const bool explicitDrRequested =
        (requestedStrategy == "zero_byte_dr_virtual" ||
         requestedStrategy == "hybrid_dr_plus_data");

    // Compile executable code spans into DR0-DR3 virtual rules so explicit `--dr` opt-in
    // (or manifests explicitly requesting `zero_byte_dr_virtual` / `hybrid_dr_plus_data`)
    // can run zero-byte `.text` patching. By default (`ram_live_untouched_disk` or omitted),
    // stay in zero-debugger runtime RAM mode (`useMemoryWriteFallback = true`, 0 debuggers
    // attached, EPROCESS->DebugPort == 0) and retain all spans in `memoryWriteSpans`.
    std::vector<VirtualPatchRule> compiledRules;
    std::vector<PeRepackPatchSpan> dataSpans;
    bool allExecCompiled = true;
    for (size_t i = 0; i < allSpans.size(); ++i) {
        const auto& sp = allSpans[i];
        if (!spanIsExec[i]) {
            dataSpans.push_back(sp);
            continue;
        }
        if (compiledRules.size() >= kDirectSyscallMaxDrSlots) {
            allExecCompiled = false;
            continue;
        }
        VirtualPatchRule rule;
        if (CompileVirtualPatchRule(sp.rva, sp.origBytes, sp.patchedBytes,
                                    manifestOut.targetIs64, rule)) {
            compiledRules.push_back(std::move(rule));
        } else {
            allExecCompiled = false;
        }
    }
    if (explicitDrRequested && !compiledRules.empty() && allExecCompiled) {
        manifestOut.virtualRules = std::move(compiledRules);
        manifestOut.memoryWriteSpans = std::move(dataSpans);
        manifestOut.useMemoryWriteFallback = false;
    } else {
        if (!compiledRules.empty() && allExecCompiled) {
            manifestOut.virtualRules = std::move(compiledRules);
        } else {
            manifestOut.virtualRules.clear();
        }
        manifestOut.memoryWriteSpans = std::move(allSpans);
        manifestOut.useMemoryWriteFallback = true;
    }
    return true;
}

bool ParsePatchLauncherManifest(std::span<const uint8_t> bytes,
                                PatchLauncherManifest& manifestOut,
                                std::string* errorOut) {
    // Auto-detect UTF-8 JSON `.patch.json` manifests as well as binary `.dspatch` manifests.
    size_t firstNonWs = 0;
    if (bytes.size() >= 3 && bytes[0] == 0xEFu && bytes[1] == 0xBBu && bytes[2] == 0xBFu) {
        firstNonWs = 3;
    }
    while (firstNonWs < bytes.size() &&
           (bytes[firstNonWs] == ' ' || bytes[firstNonWs] == '\t' ||
            bytes[firstNonWs] == '\r' || bytes[firstNonWs] == '\n')) {
        ++firstNonWs;
    }
    if (firstNonWs < bytes.size() && bytes[firstNonWs] == '{') {
        const std::string_view jsonSv(
            reinterpret_cast<const char*>(bytes.data() + firstNonWs),
            bytes.size() - firstNonWs);
        return ParseJsonPatchLauncherManifest(jsonSv, manifestOut, errorOut);
    }

    manifestOut = {};
    auto fail = [&](std::string msg) {
        if (errorOut) *errorOut = std::move(msg);
        manifestOut = {};
        return false;
    };
    if (bytes.size() < 32u)
        return fail("Patch manifest is truncated.");

    const std::span<const uint8_t> payload = bytes.subspan(0, bytes.size() - sizeof(uint64_t));
    uint64_t storedDigest = 0;
    if (!readLe(bytes, bytes.size() - sizeof(uint64_t), storedDigest) ||
        storedDigest != fnv1a64(payload))
        return fail("Patch manifest checksum mismatch (corrupted manifest file).");

    size_t cur = 0;
    auto take = [&](auto& dst) -> bool {
        if (!readLe(payload, cur, dst)) return false;
        cur += sizeof(dst);
        return true;
    };

    uint64_t magic = 0;
    uint32_t version = 0, flags = 0;
    if (!take(magic) || magic != kPatchManifestMagic)
        return fail("Invalid patch manifest header magic.");
    if (!take(version) || (version != kPatchManifestVersionV1 && version != kPatchManifestVersion))
        return fail("Unsupported patch manifest version.");
    if (!take(flags) || !take(manifestOut.settleDelayMs) || !take(manifestOut.timeoutMs))
        return fail("Truncated patch manifest header fields.");

    manifestOut.targetIs64 = (flags & 1u) != 0;
    manifestOut.immediateDebugLaunch = (flags & 2u) != 0;
    manifestOut.useMemoryWriteFallback = (flags & 4u) != 0;
    manifestOut.preferUnpackedTarget = (flags & 8u) != 0;
    manifestOut.isUnpackedTarget = (flags & 16u) != 0;
    manifestOut.hasSelfIntegrityCheck = (flags & 32u) != 0;

    if (version >= 2u) {
        if (!take(manifestOut.sourceImageBase) || !take(manifestOut.sourceSizeOfImage))
            return fail("Truncated DSPM v2 ASLR image metadata.");
    }

    if (!readManifestStr(payload, cur, manifestOut.targetFileName) ||
        !readManifestStr(payload, cur, manifestOut.targetFallbackPath))
        return fail("Malformed target path in patch manifest.");

    uint32_t pinnedCount = 0;
    if (!take(pinnedCount) || pinnedCount > kMaxManifestRules)
        return fail("Invalid pinned RVA count in patch manifest.");
    manifestOut.pinnedRvas.resize(pinnedCount);
    for (uint32_t i = 0; i < pinnedCount; ++i) {
        if (!take(manifestOut.pinnedRvas[i]))
            return fail("Truncated pinned RVA table in patch manifest.");
    }

    uint32_t ruleCount = 0;
    if (!take(ruleCount) || ruleCount > kMaxManifestRules)
        return fail("Invalid register patch rule count in patch manifest.");
    manifestOut.virtualRules.resize(ruleCount);
    for (uint32_t i = 0; i < ruleCount; ++i) {
        auto& r = manifestOut.virtualRules[i];
        uint8_t kindU8 = 0, rFlags = 0;
        if (!take(r.rva) || !take(kindU8) || !take(r.targetRva) || !take(r.fallthroughRva) ||
            !take(r.jccCondition) || !take(r.regIndex) || !take(r.regWidth) ||
            !take(rFlags) || !take(r.setccCondition) || !take(r.stackPopExtra) ||
            !take(r.immValue) || !readManifestVec(payload, cur, r.origBytes))
            return fail("Malformed register patch rule entry in patch manifest.");
        if (kindU8 > static_cast<uint8_t>(VirtualPatchKind::ReturnImm))
            return fail("Unknown register patch rule kind in patch manifest.");
        r.kind = static_cast<VirtualPatchKind>(kindU8);
        r.writeRax = (rFlags & 1u) != 0;
        r.writeSetcc = (rFlags & 2u) != 0;
        r.writeCarryFlag = (rFlags & 4u) != 0;
        r.carryFlagValue = (rFlags & 8u) != 0;
    }

    uint32_t spanCount = 0;
    if (!take(spanCount) || spanCount > kMaxManifestSpans)
        return fail("Invalid memory patch span count in patch manifest.");
    manifestOut.memoryWriteSpans.resize(spanCount);
    for (uint32_t i = 0; i < spanCount; ++i) {
        auto& sp = manifestOut.memoryWriteSpans[i];
        if (!take(sp.rva) ||
            !readManifestVec(payload, cur, sp.origBytes) ||
            !readManifestVec(payload, cur, sp.patchedBytes))
            return fail("Malformed memory patch span in patch manifest.");
    }

    uint32_t baseCount = 0;
    if (!take(baseCount) || baseCount > kMaxManifestSpans)
        return fail("Invalid baseline span count in patch manifest.");
    manifestOut.baselineSpans.resize(baseCount);
    for (uint32_t i = 0; i < baseCount; ++i) {
        auto& bs = manifestOut.baselineSpans[i];
        if (!take(bs.fileOffset) || !readManifestVec(payload, cur, bs.pristineBytes))
            return fail("Malformed baseline span in patch manifest.");
    }

    if (cur != payload.size())
        return fail("Unexpected trailing bytes in patch manifest.");
    if (!manifestOut.useMemoryWriteFallback && manifestOut.virtualRules.empty())
        return fail("Patch manifest has zero register patch rules.");
    if (manifestOut.useMemoryWriteFallback && manifestOut.memoryWriteSpans.empty())
        return fail("Patch manifest has zero memory patch spans.");
    return true;
}

bool ApplyPatchManifestOfflineToPeBytes(const PatchLauncherManifest& manifest,
                                        std::vector<uint8_t>& peBytesInOut,
                                        bool allowUnpackedArtifactWrite,
                                        size_t* appliedSpanCountOut,
                                        std::string* errorOut) {
    if (appliedSpanCountOut) *appliedSpanCountOut = 0;
    auto fail = [&](std::string msg) {
        if (errorOut) *errorOut = std::move(msg);
        return false;
    };
    if (manifest.isUnpackedTarget && !allowUnpackedArtifactWrite) {
        return fail("Offline disk modification (--copy / --in-place) is blocked for packed executables because RVA spans exist only in memory after runtime unpacking. Run patch.cmd directly for non-destructive live patching, or pass --unpacked to patch an unpacked artifact on disk.");
    }
    if (manifest.memoryWriteSpans.empty()) {
        return fail("Patch manifest contains no byte patch spans for offline PE patching.");
    }
    ParsedPeInfo pe;
    std::string parseErr;
    if (!parseDiskPeBasic(peBytesInOut, pe, &parseErr)) {
        return fail("Target file is not a valid PE32/PE32+ image: " + parseErr);
    }

    std::vector<uint8_t> working = peBytesInOut;
    size_t applied = 0;
    auto fmtHexRva = [](uint32_t rva) {
        char buf[24]{};
        std::snprintf(buf, sizeof(buf), "0x%X", rva);
        return std::string(buf);
    };
    for (const auto& sp : manifest.memoryWriteSpans) {
        if (sp.patchedBytes.empty()) continue;
        size_t fileOff = 0;
        if (!peRvaToFileOffset(pe, working.size(), sp.rva, fileOff) ||
            fileOff + sp.patchedBytes.size() > working.size()) {
            return fail("Patch span at RVA " + fmtHexRva(sp.rva) + " is not backed by raw PE section bytes on disk.");
        }
        const auto curSlice = std::span<const uint8_t>(working.data() + fileOff, sp.patchedBytes.size());
        if (!sp.origBytes.empty() && sp.origBytes.size() == sp.patchedBytes.size()) {
            const bool matchesOrig = std::equal(sp.origBytes.begin(), sp.origBytes.end(), curSlice.begin());
            const bool matchesPatched = std::equal(sp.patchedBytes.begin(), sp.patchedBytes.end(), curSlice.begin());
            if (!matchesOrig && !matchesPatched) {
                return fail("On-disk bytes at RVA " + fmtHexRva(sp.rva) + " do not match expected original or patched bytes.");
            }
            if (matchesPatched) continue;
        }
        std::memcpy(working.data() + fileOff, sp.patchedBytes.data(), sp.patchedBytes.size());
        ++applied;
    }

    if (applied > 0) {
        (void)RepairPatchedPeIntegrityHeadersInPlace(working, /*binaryWasPatched=*/true, /*stripInvalidatedAuthenticode=*/true);
    }
    peBytesInOut = std::move(working);
    if (appliedSpanCountOut) *appliedSpanCountOut = applied;
    return true;
}

PatchCheckpointImportPlan BuildPatchCheckpointImportPlan(
    std::span<const uint8_t> activePeBytes,
    std::span<const uint8_t> pristinePeBytes,
    const PatchLauncherManifest& manifest,
    bool includeMismatches) {
    PatchCheckpointImportPlan plan;
    plan.targetFileName = manifest.targetFileName;
    plan.manifestIs64 = manifest.targetIs64;
    plan.isUnpackedTarget = manifest.isUnpackedTarget;

    if (activePeBytes.empty()) {
        plan.error = "Load a PE32 or PE32+ executable before importing a .dspatch checkpoint.";
        return plan;
    }
    ParsedPeInfo pe;
    std::string parseErr;
    if (!parseDiskPeBasic(activePeBytes, pe, &parseErr)) {
        plan.error = "Loaded binary is not a valid PE32/PE32+ image: " + parseErr;
        return plan;
    }
    if (pe.is64 != manifest.targetIs64) {
        plan.error = std::string("Architecture mismatch: .dspatch targets ") +
                     (manifest.targetIs64 ? "x64 (PE32+)" : "x86 (PE32)") +
                     " but loaded binary is " + (pe.is64 ? "x64 (PE32+)." : "x86 (PE32).");
        return plan;
    }

    const std::span<const uint8_t> baselineBytes =
        (!pristinePeBytes.empty() && pristinePeBytes.size() == activePeBytes.size())
            ? pristinePeBytes
            : activePeBytes;

    // Collect spans from memoryWriteSpans (standard for all v1/v2 .dspatch files).
    // If an older DR-only manifest has no memoryWriteSpans, synthesize byte spans from virtualRules.
    std::vector<PeRepackPatchSpan> sourceSpans = manifest.memoryWriteSpans;
    if (sourceSpans.empty() && !manifest.virtualRules.empty()) {
        plan.warnings.push_back("Manifest contained only DR virtual rules; synthesized equivalent byte patches.");
        for (const auto& rule : manifest.virtualRules) {
            size_t fileOff = 0;
            if (!peRvaToFileOffset(pe, baselineBytes.size(), rule.rva, fileOff)) continue;
            PeRepackPatchSpan sp;
            sp.rva = rule.rva;
            if (rule.kind == VirtualPatchKind::RedirectRip) {
                const uint8_t* p = baselineBytes.data() + fileOff;
                const size_t avail = baselineBytes.size() - fileOff;
                if (avail >= 2 && p[0] >= 0x70u && p[0] <= 0x7Fu) {
                    sp.origBytes.assign(p, p + 2);
                    if (rule.targetRva == rule.rva + 2u) {
                        sp.patchedBytes = { 0x90u, 0x90u };
                    } else {
                        const int64_t rel = static_cast<int64_t>(rule.targetRva) - static_cast<int64_t>(rule.rva + 2u);
                        if (rel >= -128 && rel <= 127)
                            sp.patchedBytes = { 0xEBu, static_cast<uint8_t>(static_cast<int8_t>(rel)) };
                    }
                } else if (avail >= 6 && p[0] == 0x0Fu && p[1] >= 0x80u && p[1] <= 0x8Fu) {
                    sp.origBytes.assign(p, p + 6);
                    if (rule.targetRva == rule.rva + 6u) {
                        sp.patchedBytes.assign(6, 0x90u);
                    } else {
                        const int64_t rel = static_cast<int64_t>(rule.targetRva) - static_cast<int64_t>(rule.rva + 5u);
                        if (rel >= INT32_MIN && rel <= INT32_MAX) {
                            const int32_t d = static_cast<int32_t>(rel);
                            sp.patchedBytes.assign(6, 0x90u);
                            sp.patchedBytes[0] = 0xE9u;
                            std::memcpy(sp.patchedBytes.data() + 1, &d, 4);
                        }
                    }
                }
            } else if (rule.kind == VirtualPatchKind::ReturnImm) {
                const size_t avail = baselineBytes.size() - fileOff;
                const uint8_t* p = baselineBytes.data() + fileOff;
                if (!rule.writeRax && avail >= 1) {
                    sp.origBytes.assign(p, p + 1);
                    sp.patchedBytes = { 0xC3u };
                } else if (avail >= 6) {
                    sp.origBytes.assign(p, p + 6);
                    const uint32_t rv = static_cast<uint32_t>(rule.immValue & 0xFFFFFFFFu);
                    sp.patchedBytes.resize(6);
                    sp.patchedBytes[0] = 0xB8u;
                    std::memcpy(sp.patchedBytes.data() + 1, &rv, 4);
                    sp.patchedBytes[5] = 0xC3u;
                }
            }
            if (!sp.patchedBytes.empty()) sourceSpans.push_back(std::move(sp));
        }
    }

    if (sourceSpans.empty()) {
        plan.error = "The .dspatch manifest contains no importable byte patch spans.";
        return plan;
    }

    auto fmtHex = [](uint64_t v) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
        return std::string(buf);
    };

    for (const auto& sp : sourceSpans) {
        if (sp.patchedBytes.empty()) continue;
        PatchCheckpointEntry entry;
        entry.rva = sp.rva;
        entry.va = pe.imageBase + static_cast<uint64_t>(sp.rva);
        entry.origBytes = sp.origBytes;
        entry.patchedBytes = sp.patchedBytes;

        size_t fileOff = 0;
        if (!peRvaToFileOffset(pe, activePeBytes.size(), sp.rva, fileOff) ||
            fileOff + sp.patchedBytes.size() > activePeBytes.size()) {
            entry.status = PatchCheckpointSpanStatus::OutOfBounds;
            entry.note = "RVA " + fmtHex(sp.rva) + " is not backed by raw section bytes in this PE.";
            ++plan.outOfBoundsCount;
            plan.entries.push_back(std::move(entry));
            continue;
        }

        const auto activeSlice = activePeBytes.subspan(fileOff, sp.patchedBytes.size());
        const auto baseSlice = baselineBytes.subspan(fileOff, sp.patchedBytes.size());

        // Handle ASLR/ImageBase rebasing if the checkpoint came from a differently-based image
        std::vector<uint8_t> rebasedPatched = sp.patchedBytes;
        const PatchSpanLiveMatchStatus baseMatch = MatchAndRebasePatchSpanForLiveBase(
            sp, baseSlice, pe.is64,
            manifest.sourceImageBase ? manifest.sourceImageBase : pe.imageBase,
            manifest.sourceSizeOfImage ? manifest.sourceSizeOfImage : pe.sizeOfImage,
            pe.imageBase, rebasedPatched);
        if (baseMatch != PatchSpanLiveMatchStatus::Mismatch && !rebasedPatched.empty()) {
            entry.patchedBytes = rebasedPatched;
        }

        const bool activeMatchesPatched =
            entry.patchedBytes.size() == activeSlice.size() &&
            std::equal(entry.patchedBytes.begin(), entry.patchedBytes.end(), activeSlice.begin());
        const bool hasOrig = !sp.origBytes.empty() && sp.origBytes.size() == sp.patchedBytes.size();
        const bool activeMatchesOrig = !hasOrig ||
            std::equal(sp.origBytes.begin(), sp.origBytes.end(), activeSlice.begin());
        const bool baseMatchesOrig = !hasOrig ||
            baseMatch == PatchSpanLiveMatchStatus::MatchedOriginal ||
            std::equal(sp.origBytes.begin(), sp.origBytes.end(), baseSlice.begin());

        if (activeMatchesPatched) {
            entry.status = PatchCheckpointSpanStatus::AlreadyApplied;
            entry.note = "Already matches checkpoint bytes at " + fmtHex(entry.va) + ".";
            ++plan.alreadyAppliedCount;
        } else if (activeMatchesOrig && baseMatchesOrig) {
            entry.status = PatchCheckpointSpanStatus::Ready;
            entry.note = "Verified original bytes match at " + fmtHex(entry.va) + ".";
            ++plan.readyCount;
        } else if (baseMatchesOrig) {
            entry.status = PatchCheckpointSpanStatus::OverlapsExistingPatch;
            entry.note = "Pristine bytes match; will update existing active patch at " + fmtHex(entry.va) + ".";
            ++plan.overlapCount;
        } else {
            entry.status = PatchCheckpointSpanStatus::OrigMismatch;
            entry.note = includeMismatches
                ? ("Original bytes differ at " + fmtHex(entry.va) + " (force-import requested).")
                : ("Original bytes differ at " + fmtHex(entry.va) + " — skipped to avoid corrupting a different binary.");
            ++plan.mismatchCount;
        }
        plan.entries.push_back(std::move(entry));
    }

    if (plan.mismatchCount > 0) {
        plan.warnings.push_back(std::to_string(plan.mismatchCount) +
            " span(s) did not match the loaded binary's pristine original bytes.");
    }
    if (plan.outOfBoundsCount > 0) {
        plan.warnings.push_back(std::to_string(plan.outOfBoundsCount) +
            " span(s) fell outside file-backed PE sections.");
    }

    plan.ok = (plan.readyCount + plan.overlapCount + plan.alreadyAppliedCount > 0) ||
              (includeMismatches && plan.mismatchCount > 0);
    if (!plan.ok) {
        plan.error = "No spans in this .dspatch checkpoint matched the loaded PE image.";
    }
    return plan;
}

static std::string SanitizeBatchLiteral(const std::string& raw, bool stripPathSeparators) {
    std::string clean;
    clean.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c < 0x20u || c == 0x7Fu) continue;
        if (c == '"' || c == '&' || c == '|' || c == '<' || c == '>' ||
            c == '^' || c == '`' || c == '!') {
            continue;
        }
        if (stripPathSeparators && (c == '/' || c == '\\' || c == ':')) continue;
        clean.push_back(static_cast<char>(c));
    }
    return clean;
}

namespace {
struct UnpackedSuffixRule {
    std::string_view suffix;
    std::string_view normalExt;
};

static constexpr UnpackedSuffixRule kUnpackedSuffixRules[] = {
    { ".static-unpacked.exe", ".exe" },
    { ".static-recovered-analysis.exe", ".exe" },
    { ".passive-recovered-analysis.exe", ".exe" },
    { ".passive-reconstructed.exe", ".exe" },
    { ".unpacked.exe", ".exe" },
    { "_unpacked.exe", ".exe" },
    { ".repacked.exe", ".exe" },
    { ".static-unpacked.dll", ".dll" },
    { ".static-recovered-analysis.dll", ".dll" },
    { ".passive-recovered-analysis.dll", ".dll" },
    { ".passive-reconstructed.dll", ".dll" },
    { ".unpacked.dll", ".dll" },
    { "_unpacked.dll", ".dll" },
    { ".repacked.dll", ".dll" },
};
} // namespace

std::string ResolveRealNormalExecutableName(std::string_view fileNameOrPath,
                                            bool* wasUnpackedNameOut) {
    if (wasUnpackedNameOut) *wasUnpackedNameOut = false;
    const size_t slash = fileNameOrPath.find_last_of("/\\");
    std::string leaf(slash == std::string_view::npos
        ? fileNameOrPath
        : fileNameOrPath.substr(slash + 1));
    if (leaf.empty()) return {};

    std::string lower = leaf;
    for (char& ch : lower) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
    }

    for (const auto& rule : kUnpackedSuffixRules) {
        if (lower.size() > rule.suffix.size() &&
            std::string_view(lower).substr(lower.size() - rule.suffix.size()) == rule.suffix) {
            if (wasUnpackedNameOut) *wasUnpackedNameOut = true;
            return leaf.substr(0, leaf.size() - rule.suffix.size()) + std::string(rule.normalExt);
        }
    }
    return leaf;
}

std::string ResolveRealNormalExecutablePath(std::string_view fullPath,
                                            bool* wasUnpackedNameOut) {
    if (wasUnpackedNameOut) *wasUnpackedNameOut = false;
    if (fullPath.empty()) return {};
    const size_t slash = fullPath.find_last_of("/\\");
    const std::string_view dir =
        (slash == std::string_view::npos) ? std::string_view{} : fullPath.substr(0, slash + 1);
    const std::string normalLeaf = ResolveRealNormalExecutableName(fullPath, wasUnpackedNameOut);
    return std::string(dir) + normalLeaf;
}

std::vector<std::string> BuildOrderedUnpackedCandidateNames(std::string_view primaryOrPackedName) {
    const size_t slash = primaryOrPackedName.find_last_of("/\\");
    std::string leaf(slash == std::string_view::npos
        ? primaryOrPackedName
        : primaryOrPackedName.substr(slash + 1));
    if (leaf.empty()) leaf = "target.exe";

    bool primaryIsUnpacked = false;
    const std::string normalLeaf = ResolveRealNormalExecutableName(leaf, &primaryIsUnpacked);
    const size_t dot = normalLeaf.find_last_of('.');
    const std::string stem = (dot != std::string::npos && dot > 0) ? normalLeaf.substr(0, dot) : normalLeaf;

    std::vector<std::string> out;
    auto pushUnique = [&](std::string cand) {
        if (cand.empty()) return;
        for (const auto& existing : out) {
            if (existing == cand) return;
        }
        out.push_back(std::move(cand));
    };

    if (primaryIsUnpacked) pushUnique(leaf);
    pushUnique(stem + ".unpacked.exe");
    pushUnique(stem + ".static-unpacked.exe");
    pushUnique(stem + ".passive-reconstructed.exe");
    pushUnique(stem + ".static-recovered-analysis.exe");
    pushUnique(stem + "_unpacked.exe");
    return out;
}

std::string BuildPatchLauncherBatchScript(const std::string& hostDisasmStudioExePath,
                                          const std::string& manifestFileName,
                                          const PatchLauncherManifest& manifest) {
    const std::string safeHost = SanitizeBatchLiteral(hostDisasmStudioExePath, /*stripPathSeparators=*/false);
    std::string safeManifest = SanitizeBatchLiteral(manifestFileName, /*stripPathSeparators=*/true);
    if (safeManifest.empty()) safeManifest = "patch.dspatch";
    const std::string unpackedArg = manifest.preferUnpackedTarget ? " --unpacked" : "";

    const bool defaultDrMode = !manifest.useMemoryWriteFallback && !manifest.virtualRules.empty();
    const bool defaultPostInitMode = !defaultDrMode &&
        (manifest.hasSelfIntegrityCheck || manifest.isUnpackedTarget || manifest.settleDelayMs > 0);
    const std::string defaultModeArg = defaultDrMode
        ? "--dr"
        : (defaultPostInitMode ? "--post-init" : "");
    const std::string modeLabel = defaultDrMode
        ? "zero_byte_dr"
        : (defaultPostInitMode ? "post_init_ram" : "live_ram");

    // IMPORTANT (Windows cmd.exe parser safety):
    // Never place paths, manifest names, %*, or %~3 inside parenthesized `if (...) (...)`,
    // `for (...) (...)`, or `(>>"..." echo ...) 2>nul` blocks — any `)` inside a folder path
    // (e.g. `Program Files (x86)`), log text, or argument will terminate the block early and
    // abort the script with `) was unexpected at this time.`. Using flat `goto` labels and
    // delayed expansion inside `:ds_log` also guarantees fresh runtime expansion of
    // `%DS_RUNNER_ALT%` and `%ERRORLEVEL%`.
    std::string out;
    out.reserve(5200);
    out += "@echo off\r\n";
    out += "setlocal EnableExtensions DisableDelayedExpansion\r\n";
    out += "rem DisasmStudio Patch Launcher mode=" + modeLabel +
           " selfIntegrity=" + std::string(manifest.hasSelfIntegrityCheck ? "1" : "0") +
           " settleMs=" + std::to_string(manifest.settleDelayMs) + "\r\n";
    out += "set \"DS_HOST=" + safeHost + "\"\r\n";
    out += "set \"DS_MANIFEST=%~dp0" + safeManifest + "\"\r\n";
    out += "set \"DS_PREFER_UNPACKED=" + std::string(manifest.preferUnpackedTarget ? "1" : "0") + "\"\r\n";
    out += "set \"DS_DEFAULT_MODE=" + defaultModeArg + "\"\r\n";
    out += "set \"DS_MODE_ARGS=\"\r\n";
    out += "set \"DS_USER_MODE=\"\r\n";
    out += "set \"DS_RUNNER=%TEMP%\\WinAppPatchHost.exe\"\r\n";
    out += "set \"DS_EXEC=\"\r\n";
    out += "set \"DS_SYNC=\"\r\n";
    out += "set \"DS_LOG=%~dpn0.patch.log\"\r\n";
    out += "if defined DS_PATCH_LOG set \"DS_LOG=%DS_PATCH_LOG%\"\r\n";
    out += ">>\"%DS_LOG%\" 2>nul echo.\r\n";
    out += "if errorlevel 1 set \"DS_LOG=%TEMP%\\%~n0.patch.log\"\r\n";
    out += "set \"DS_PATCH_LOG=%DS_LOG%\"\r\n";
    out += "if /I \"%~1\"==\"--help\" goto :ds_help\r\n";
    out += "if /I \"%~1\"==\"-h\" goto :ds_help\r\n";
    out += "if \"%~1\"==\"/?\" goto :ds_help\r\n";
    out += "call :ds_scan_args %*\r\n";
    out += "if not defined DS_USER_MODE if defined DS_DEFAULT_MODE set \"DS_MODE_ARGS= %DS_DEFAULT_MODE%\"\r\n";
    out += "call :ds_log \"INFO\" \"INIT\" \"Patch launcher invoked for manifest %DS_MANIFEST% mode=" + modeLabel + "\"\r\n";
    out += "if not exist \"%DS_MANIFEST%\" goto :ds_missing_manifest\r\n";
    out += "if not exist \"%DS_HOST%\" if exist \"%~dp0DisasmStudio.exe\" set \"DS_HOST=%~dp0DisasmStudio.exe\"\r\n";
    out += "if not exist \"%DS_HOST%\" if exist \"%~dp0build\\Release\\DisasmStudio.exe\" set \"DS_HOST=%~dp0build\\Release\\DisasmStudio.exe\"\r\n";
    out += "if exist \"%DS_HOST%\" goto :ds_stage_host\r\n";
    out += "where DisasmStudio.exe >nul 2>nul\r\n";
    out += "if not errorlevel 1 goto :ds_try_path\r\n";
    out += "goto :ds_host_missing\r\n";
    out += "\r\n";
    out += ":ds_try_path\r\n";
    out += "set \"DS_PATH_HOST=\"\r\n";
    out += "for /f \"delims=\" %%I in ('where DisasmStudio.exe 2^>nul') do if not defined DS_PATH_HOST set \"DS_PATH_HOST=%%~fI\"\r\n";
    out += "if not defined DS_PATH_HOST goto :ds_host_missing\r\n";
    out += "set \"DS_HOST=%DS_PATH_HOST%\"\r\n";
    out += "goto :ds_stage_host\r\n";
    out += "\r\n";
    out += ":ds_stage_host\r\n";
    out += "set \"DS_EXEC=\"\r\n";
    out += "copy /Y \"%DS_HOST%\" \"%DS_RUNNER%\" >nul 2>nul\r\n";
    out += "if not errorlevel 1 if exist \"%DS_RUNNER%\" set \"DS_EXEC=%DS_RUNNER%\"\r\n";
    out += "if defined DS_EXEC call :ds_log \"INFO\" \"STAGE\" \"Staged runner %DS_EXEC% from host\"\r\n";
    out += "if defined DS_EXEC goto :ds_run_exec\r\n";
    out += "set \"DS_RUNNER_ALT=%TEMP%\\WinAppPatchHost_%RANDOM%.exe\"\r\n";
    out += "copy /Y \"%DS_HOST%\" \"%DS_RUNNER_ALT%\" >nul 2>nul\r\n";
    out += "if not errorlevel 1 if exist \"%DS_RUNNER_ALT%\" set \"DS_EXEC=%DS_RUNNER_ALT%\"\r\n";
    out += "if defined DS_EXEC call :ds_log \"WARN\" \"STAGE\" \"Primary runner locked; staged fallback runner %DS_EXEC%\"\r\n";
    out += "if defined DS_EXEC goto :ds_run_exec\r\n";
    out += "set \"DS_EXEC=%DS_HOST%\"\r\n";
    out += "call :ds_log \"WARN\" \"STAGE\" \"Runner staging copy failed; dispatching direct host\"\r\n";
    out += "goto :ds_run_exec\r\n";
    out += "\r\n";
    out += ":ds_run_exec\r\n";
    out += "if defined DS_SYNC goto :ds_run_sync\r\n";
    out += "start \"\" \"%DS_EXEC%\" --run-patch-manifest \"%DS_MANIFEST%\"" + unpackedArg + "%DS_MODE_ARGS% --log \"%DS_LOG%\" -- %*\r\n";
    out += "exit /b 0\r\n";
    out += "\r\n";
    out += ":ds_run_sync\r\n";
    out += "\"%DS_EXEC%\" --run-patch-manifest \"%DS_MANIFEST%\"" + unpackedArg + "%DS_MODE_ARGS% --log \"%DS_LOG%\" -- %*\r\n";
    out += "exit /b %ERRORLEVEL%\r\n";
    out += "\r\n";
    out += ":ds_missing_manifest\r\n";
    out += "call :ds_log \"ERROR\" \"PREFLIGHT\" \"Patch manifest not found at %DS_MANIFEST%\"\r\n";
    out += "echo [ERROR] Patch manifest was not found at \"%DS_MANIFEST%\".\r\n";
    out += "echo Audit log: \"%DS_LOG%\"\r\n";
    out += "if not defined DS_SYNC pause\r\n";
    out += "exit /b 2\r\n";
    out += "\r\n";
    out += ":ds_host_missing\r\n";
    out += "call :ds_log \"ERROR\" \"HOST_MISSING\" \"DisasmStudio.exe not found at %DS_HOST% or in PATH\"\r\n";
    out += "echo DisasmStudio.exe was not found at \"%DS_HOST%\" or in PATH.\r\n";
    out += "echo Audit log: \"%DS_LOG%\"\r\n";
    out += "if not defined DS_SYNC pause\r\n";
    out += "exit /b 1\r\n";
    out += "\r\n";
    out += ":ds_scan_args\r\n";
    out += "if \"%~1\"==\"\" exit /b 0\r\n";
    out += "if /I \"%~1\"==\"--wait\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--verify\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--status\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--dry-run\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--list\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--copy\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--in-place\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--rollback\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--restore\" set \"DS_SYNC=1\"\r\n";
    out += "if /I \"%~1\"==\"--dr\" set \"DS_USER_MODE=1\"\r\n";
    out += "if /I \"%~1\"==\"--force-ram\" set \"DS_USER_MODE=1\"\r\n";
    out += "if /I \"%~1\"==\"--post-init\" set \"DS_USER_MODE=1\"\r\n";
    out += "if /I \"%~1\"==\"--pre-entry\" set \"DS_USER_MODE=1\"\r\n";
    out += "shift\r\n";
    out += "goto :ds_scan_args\r\n";
    out += "\r\n";
    out += ":ds_help\r\n";
    out += "echo Usage: %~nx0 [mode] [options] [target args...]\r\n";
    out += "echo   --list               Print manifest target, ASLR image base, and RVA patch spans\r\n";
    out += "echo   --verify / --status  Validate manifest FNV-1a and on-disk baseline spans without launching\r\n";
    out += "echo   --dry-run            Validate manifest, target resolution, and patch span counts without launching\r\n";
    out += "echo   --copy [out.exe]     Write an offline patched copy with repaired PE CheckSum\r\n";
    out += "echo   --in-place           Create .bak backup and apply patches directly on disk\r\n";
    out += "echo   --rollback           Restore untouched executable from .bak backup\r\n";
    out += "echo   --settle-ms N        Override post-unpack settle delay in ms - default " +
           std::to_string(manifest.settleDelayMs) + "\r\n";
    out += "echo   --timeout-ms N       Override unpack readiness timeout in ms - default " +
           std::to_string(manifest.timeoutMs) + "\r\n";
    out += "echo   --target PATH        Override target executable path\r\n";
    out += "echo   --wait               Run patch host synchronously and propagate exit code\r\n";
    out += "echo   --dr                 Force hardware DR0-DR3 zero-byte virtual-patch session mode\r\n";
    out += "echo   --force-ram          Force non-debug runtime RAM patching mode\r\n";
    out += "echo   --post-init          Wait for startup self-CRC / unpack verification before RAM patch\r\n";
    out += "echo   --pre-entry          Force pre-entry CREATE_SUSPENDED RAM patch before instruction #1\r\n";
    out += "echo   --no-proc-check      Skip interactive preflight process check\r\n";
    out += "echo   Audit log: \"%DS_LOG%\"\r\n";
    out += "exit /b 0\r\n";
    out += "\r\n";
    out += ":ds_log\r\n";
    out += "set \"DS_LOG_LVL=%~1\"\r\n";
    out += "set \"DS_LOG_TAG=%~2\"\r\n";
    out += "set \"DS_LOG_MSG=%~3\"\r\n";
    out += "setlocal EnableDelayedExpansion\r\n";
    out += ">>\"!DS_LOG!\" 2>nul echo [!DATE! !TIME!] [!DS_LOG_LVL!] [host=cmd] [!DS_LOG_TAG!] !DS_LOG_MSG!\r\n";
    out += "endlocal\r\n";
    out += "exit /b 0\r\n";
    return out;
}

std::string BuildPatchLauncherBatchScript(const std::string& hostDisasmStudioExePath,
                                          const std::string& manifestFileName,
                                          bool preferUnpackedTarget) {
    PatchLauncherManifest defaults;
    defaults.preferUnpackedTarget = preferUnpackedTarget;
    defaults.useMemoryWriteFallback = true;
    return BuildPatchLauncherBatchScript(hostDisasmStudioExePath, manifestFileName, defaults);
}

} // namespace ds
