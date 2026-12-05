//
// packer_detect_test.cpp
// Synthetic-PE coverage for Core/PackerDetect: UPX-shaped x86/x64 images
// (virtual-only UPX0, stub prologue, "<ver>\0UPX!" header marker, loader-only
// one-import-per-DLL table, popad/stack-scrub tail jump), a clean control,
// generic high-entropy code, managed obfuscator markers, cancellation, and the
// TechScan capability projection. Every image passes BinaryFile's real parser.
//
#include "Core/PackerDetect.h"
#include "Core/TechScan.h"
#include "Core/BinaryFile.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

namespace {

struct FxSection {
    std::string name;
    uint32_t rva = 0, vsize = 0, chars = 0;
    std::vector<uint8_t> raw;
};
struct FxImport { std::string dll; std::vector<std::string> names; };
struct FxPe {
    bool is64 = false;
    uint64_t base = 0x400000;
    uint32_t entryRva = 0;
    std::vector<FxSection> sections;
    std::vector<FxImport> imports;  // placed in an appended .idata section
    uint32_t clrRva = 0, clrSize = 0;
    std::vector<std::pair<size_t, std::vector<uint8_t>>> headerBytes;
    std::vector<uint8_t> overlay;
};

template <class T> void put(std::vector<uint8_t>& b, size_t off, T v) {
    if (b.size() < off + sizeof(T)) b.resize(off + sizeof(T));
    std::memcpy(b.data() + off, &v, sizeof(T));
}
uint32_t alignUp(uint32_t v, uint32_t a) { return (v + a - 1) & ~(a - 1); }

std::vector<uint8_t> buildImports(const std::vector<FxImport>& groups, uint32_t rva, bool is64,
                                  uint32_t& dirSize) {
    std::vector<uint8_t> b((groups.size() + 1) * 20, 0);
    const size_t ptr = is64 ? 8 : 4;
    auto here = [&] { return static_cast<uint32_t>(b.size()); };
    for (size_t g = 0; g < groups.size(); ++g) {
        const auto& group = groups[g];
        while (b.size() % 8) b.push_back(0);
        const uint32_t oft = here(); b.resize(b.size() + (group.names.size() + 1) * ptr, 0);
        const uint32_t iat = here(); b.resize(b.size() + (group.names.size() + 1) * ptr, 0);
        const uint32_t dll = here();
        b.insert(b.end(), group.dll.begin(), group.dll.end()); b.push_back(0);
        for (size_t n = 0; n < group.names.size(); ++n) {
            if (b.size() % 2) b.push_back(0);
            const uint32_t hint = here();
            b.push_back(0); b.push_back(0);
            b.insert(b.end(), group.names[n].begin(), group.names[n].end()); b.push_back(0);
            if (is64) {
                put<uint64_t>(b, oft + n * 8, rva + hint);
                put<uint64_t>(b, iat + n * 8, rva + hint);
            } else {
                put<uint32_t>(b, oft + n * 4, rva + hint);
                put<uint32_t>(b, iat + n * 4, rva + hint);
            }
        }
        put<uint32_t>(b, g * 20 + 0, rva + oft);
        put<uint32_t>(b, g * 20 + 12, rva + dll);
        put<uint32_t>(b, g * 20 + 16, rva + iat);
    }
    dirSize = static_cast<uint32_t>((groups.size() + 1) * 20);
    return b;
}

std::vector<uint8_t> buildPe(FxPe pe) {
    uint32_t importRva = 0, importSize = 0;
    if (!pe.imports.empty()) {
        uint32_t end = 0;
        for (const auto& s : pe.sections) end = std::max(end, alignUp(s.rva + std::max<uint32_t>(s.vsize, 1), 0x1000));
        FxSection idata;
        idata.name = ".idata"; idata.rva = end; idata.chars = 0xC0000040u;
        idata.raw = buildImports(pe.imports, end, pe.is64, importSize);
        idata.vsize = static_cast<uint32_t>(idata.raw.size());
        importRva = end;
        pe.sections.push_back(std::move(idata));
    }
    const uint32_t headers = 0x400;
    std::vector<uint8_t> b(headers, 0);
    b[0] = 'M'; b[1] = 'Z'; put<uint32_t>(b, 0x3C, 0x80); put<uint32_t>(b, 0x80, 0x00004550);
    const size_t coff = 0x84;
    const uint16_t optSize = pe.is64 ? 0xF0 : 0xE0;
    put<uint16_t>(b, coff + 0, pe.is64 ? 0x8664 : 0x014C);
    put<uint16_t>(b, coff + 2, static_cast<uint16_t>(pe.sections.size()));
    put<uint16_t>(b, coff + 16, optSize);
    put<uint16_t>(b, coff + 18, pe.is64 ? 0x0022 : 0x0102);
    const size_t opt = coff + 20;
    uint32_t imageEnd = 0;
    for (const auto& s : pe.sections) imageEnd = std::max(imageEnd, alignUp(s.rva + std::max<uint32_t>(s.vsize, 1), 0x1000));
    put<uint16_t>(b, opt, pe.is64 ? 0x20B : 0x10B);
    put<uint32_t>(b, opt + 16, pe.entryRva);
    if (pe.is64) put<uint64_t>(b, opt + 24, pe.base); else put<uint32_t>(b, opt + 28, static_cast<uint32_t>(pe.base));
    put<uint32_t>(b, opt + 32, 0x1000); put<uint32_t>(b, opt + 36, 0x200);
    put<uint16_t>(b, opt + 40, 6);
    put<uint32_t>(b, opt + 56, imageEnd); put<uint32_t>(b, opt + 60, headers);
    put<uint16_t>(b, opt + 68, 3);
    const size_t dirs = opt + (pe.is64 ? 112 : 96);
    put<uint32_t>(b, dirs - 4, 16);
    put<uint32_t>(b, dirs + 1 * 8, importRva); put<uint32_t>(b, dirs + 1 * 8 + 4, importSize);
    put<uint32_t>(b, dirs + 14 * 8, pe.clrRva); put<uint32_t>(b, dirs + 14 * 8 + 4, pe.clrSize);
    size_t table = opt + optSize;
    uint32_t rawCursor = headers;
    std::vector<std::pair<uint32_t, const FxSection*>> placements;
    for (const auto& s : pe.sections) {
        std::memcpy(b.data() + table, s.name.data(), std::min<size_t>(8, s.name.size()));
        const uint32_t rawSize = s.raw.empty() ? 0 : alignUp(static_cast<uint32_t>(s.raw.size()), 0x200);
        put<uint32_t>(b, table + 8, s.vsize); put<uint32_t>(b, table + 12, s.rva);
        put<uint32_t>(b, table + 16, rawSize); put<uint32_t>(b, table + 20, rawSize ? rawCursor : 0);
        put<uint32_t>(b, table + 36, s.chars);
        if (rawSize) { placements.push_back({rawCursor, &s}); rawCursor += rawSize; }
        table += 40;
    }
    for (const auto& [offset, bytes] : pe.headerBytes) {
        if (b.size() < offset + bytes.size()) b.resize(offset + bytes.size());
        std::memcpy(b.data() + offset, bytes.data(), bytes.size());
    }
    b.resize(rawCursor, 0);
    for (const auto& [offset, s] : placements) std::memcpy(b.data() + offset, s->raw.data(), s->raw.size());
    b.insert(b.end(), pe.overlay.begin(), pe.overlay.end());
    return b;
}

bool loadBytes(BinaryFile& bf, const std::vector<uint8_t>& bytes) {
    char tmp[L_tmpnam_s]; if (tmpnam_s(tmp, sizeof(tmp)) != 0) return false;
    const std::string path = std::string(tmp) + ".exe";
    { std::ofstream f(path, std::ios::binary); f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
    const bool ok = bf.load(path);
    std::remove(path.c_str());
    return ok;
}

std::vector<uint8_t> noise(size_t n, uint32_t seed) {
    std::vector<uint8_t> out(n);
    uint32_t x = seed ? seed : 0x9E3779B9u;
    for (auto& byte : out) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; byte = static_cast<uint8_t>(x >> 11); }
    return out;
}

void place(std::vector<uint8_t>& raw, size_t offset, std::initializer_list<int> bytes) {
    size_t i = offset;
    for (int v : bytes) raw[i++] = static_cast<uint8_t>(v);
}
void placeRel(std::vector<uint8_t>& raw, size_t offset, uint64_t fromVA, uint64_t toVA) {
    const int32_t rel = static_cast<int32_t>(static_cast<int64_t>(toVA) - static_cast<int64_t>(fromVA + 5));
    raw[offset] = 0xE9;
    std::memcpy(raw.data() + offset + 1, &rel, 4);
}

const PackerIdentification* findFamily(const PackerReport& r, const std::string& name) {
    for (const auto& f : r.families) if (f.family == name) return &f;
    return nullptr;
}
bool hasEvidence(const PackerReport& r, const char* code) {
    for (const auto& e : r.evidence) if (e.code == code) return true;
    return false;
}
const Capability* findCapability(const std::vector<Capability>& caps, const std::string& name) {
    for (const auto& c : caps) if (c.name == name) return &c;
    return nullptr;
}

const std::vector<FxImport> kUpxImports = {
    { "KERNEL32.DLL", { "LoadLibraryA", "GetProcAddress", "VirtualProtect", "VirtualAlloc", "VirtualFree", "ExitProcess" } },
    { "USER32.dll", { "MessageBoxA" } },
    { "ADVAPI32.dll", { "RegCloseKey" } },
};

FxPe upxFixture(bool is64) {
    FxPe pe;
    pe.is64 = is64;
    pe.base = is64 ? 0x140000000ull : 0x400000ull;
    FxSection upx0; upx0.name = "UPX0"; upx0.rva = 0x1000; upx0.vsize = 0x10000; upx0.chars = 0xE0000080u;
    FxSection upx1; upx1.name = "UPX1"; upx1.rva = 0x11000; upx1.vsize = 0x3000; upx1.chars = 0xE0000040u;
    upx1.raw = noise(0x2800, is64 ? 77 : 41);
    const size_t stub = 0x2000;
    pe.entryRva = upx1.rva + static_cast<uint32_t>(stub);
    const uint64_t stubVA = pe.base + pe.entryRva;
    if (!is64) {
        place(upx1.raw, stub, { 0x60, 0xBE, 0x00, 0x10, 0x41, 0x00, 0x8D, 0xBE, 0x00, 0x00, 0xFF, 0xFF, 0x57, 0x83, 0xCD, 0xFF });
        const size_t tail = stub + 0x100;
        place(upx1.raw, tail, { 0x61, 0x8D, 0x44, 0x24, 0x80, 0x6A, 0x00, 0x39, 0xC4, 0x75, 0xFA, 0x83, 0xEC, 0x80 });
        placeRel(upx1.raw, tail + 14, stubVA + 0x100 + 14, pe.base + 0x1000 + 0x1234);
    } else {
        place(upx1.raw, stub, { 0x53, 0x56, 0x57, 0x55, 0x48, 0x8D, 0x35, 0x00, 0x10, 0xFF, 0xFF, 0x48, 0x8D, 0xBE, 0x00, 0x00, 0xFF, 0xFF });
        const size_t tail = stub + 0x100;
        place(upx1.raw, tail, { 0x5D, 0x5F, 0x5E, 0x5B, 0x48, 0x8D, 0x44, 0x24, 0x80, 0x6A, 0x00, 0x48, 0x39, 0xC4, 0x75, 0xF9, 0x48, 0x83, 0xEC, 0x80 });
        placeRel(upx1.raw, tail + 20, stubVA + 0x100 + 20, pe.base + 0x1000 + 0x1234);
    }
    pe.sections = { upx0, upx1 };
    pe.imports = kUpxImports;
    const char marker[] = "3.96\0UPX!";
    pe.headerBytes.push_back({ 0x3E0, std::vector<uint8_t>(marker, marker + sizeof(marker) - 1) });
    return pe;
}

std::vector<uint8_t> plainCode(size_t n) {
    // Repetitive prologue/epilogue-heavy code keeps entropy in a compiler-like range.
    static const uint8_t kChunk[] = { 0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x10, 0x8B, 0x45, 0x08, 0x50, 0xE8, 0x10, 0x00, 0x00, 0x00,
                                      0x83, 0xC4, 0x04, 0x85, 0xC0, 0x74, 0x05, 0x33, 0xC0, 0x8B, 0xE5, 0x5D, 0xC3, 0xCC, 0xCC };
    std::vector<uint8_t> out(n);
    for (size_t i = 0; i < n; ++i) out[i] = static_cast<uint8_t>(kChunk[i % sizeof(kChunk)] + ((i / 97) % 3 == 0 ? (i % 5) : 0));
    return out;
}

void testUpx(bool is64) {
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(upxFixture(is64))));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    CHECK(r.applicable && !r.cancelled);
    CHECK(r.verdict == PackerVerdict::Packed);
    const auto* upx = findFamily(r, "UPX");
    CHECK(upx && !r.families.empty() && r.families.front().family == "UPX");
    if (upx) {
        CHECK(upx->confidence >= 0.95f);
        CHECK(upx->version == "3.96");
        CHECK(upx->cls == PackerClass::Compressor);
    }
    CHECK(hasEvidence(r, "virtual-only-code"));
    CHECK(hasEvidence(r, "high-entropy-code"));
    CHECK(hasEvidence(r, "one-import-per-dll"));
    CHECK(hasEvidence(r, "loader-only-imports"));
    CHECK(is64 || hasEvidence(r, "entry-pushad"));
    // The synthetic "3.96\0UPX!" marker is not a valid pack header, so the
    // route falls back to live unpacking and says why.
    CHECK(r.route == PackerRoute::AdaptiveUnpack);
    CHECK(hasEvidence(r, "upx-header-invalid"));
    CHECK(r.routeAdvice.find("static restoration is unavailable") != std::string::npos);
    CHECK(r.suggestedStrategy == UnpackStrategy::StackReturn);
    const uint64_t base = is64 ? 0x140000000ull : 0x400000ull;
    CHECK(!r.oepHints.empty());
    if (!r.oepHints.empty()) {
        CHECK(r.oepHints.front().targetVA == base + 0x2234);
        CHECK(r.oepHints.front().targetSection == "UPX0");
        CHECK(r.oepHints.front().confidence >= 0.85f);
        CHECK(r.oepHints.front().sourceVA == base + 0x13000 + 0x100 + (is64 ? 20 : 14));
    }
    CHECK(r.summary.find("UPX") != std::string::npos);

    const auto caps = ScanCapabilities(bf);
    const auto* packerCap = findCapability(caps, "UPX packer");
    CHECK(packerCap && packerCap->category == "packer" && packerCap->analyzer == "PackerDetect");
    if (packerCap) CHECK(packerCap->detail.find("Route:") != std::string::npos);
    const auto* hint = findCapability(caps, "Static tail-jump OEP hint");
    CHECK(hint && hint->category == "unpack" && hint->addressValid);
    if (hint && !r.oepHints.empty()) CHECK(hint->address == r.oepHints.front().sourceVA);
}

void testClean() {
    FxPe pe;
    FxSection text; text.name = ".text"; text.rva = 0x1000; text.chars = 0x60000020u; text.raw = plainCode(0x1800);
    text.vsize = static_cast<uint32_t>(text.raw.size());
    FxSection data; data.name = ".data"; data.rva = 0x3000; data.chars = 0xC0000040u; data.raw.assign(0x200, 0x11);
    data.vsize = 0x400;
    pe.sections = { text, data };
    pe.entryRva = 0x1000;
    pe.imports = {
        { "KERNEL32.dll", { "CreateFileA", "ReadFile", "WriteFile", "CloseHandle", "GetLastError", "ExitProcess" } },
        { "USER32.dll", { "MessageBoxA", "GetWindowTextA" } },
    };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    CHECK(r.applicable);
    CHECK(r.verdict == PackerVerdict::NotIndicated);
    CHECK(r.families.empty());
    CHECK(r.oepHints.empty());
    CHECK(r.route == PackerRoute::None);
    CHECK(r.score < 0.3f);
    for (const auto& c : ScanCapabilities(bf)) CHECK(c.category != "packer" && c.category != "unpack");
}

void testGenericHighEntropy() {
    FxPe pe;
    FxSection text; text.name = ".text"; text.rva = 0x1000; text.chars = 0x60000020u; text.raw = noise(0x3000, 5);
    text.vsize = static_cast<uint32_t>(text.raw.size());
    pe.sections = { text };
    pe.entryRva = 0x1000;
    pe.imports = { { "KERNEL32.dll", { "CreateFileA", "ReadFile", "CloseHandle", "ExitProcess" } } };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    CHECK(r.families.empty());
    CHECK(hasEvidence(r, "high-entropy-code"));
    CHECK(r.verdict == PackerVerdict::Suspicious);
    CHECK(r.route == PackerRoute::AdaptiveUnpack);
    const auto caps = ScanCapabilities(bf);
    CHECK(findCapability(caps, "Possibly packed image") != nullptr);
}

void testMpressUppercaseSections() {
    FxPe pe;
    FxSection one; one.name = ".MPRESS1"; one.rva = 0x1000; one.vsize = 0x8000; one.chars = 0xE0000060u;
    one.raw = noise(0x1000, 9);
    FxSection two; two.name = ".MPRESS2"; two.rva = 0x9000; two.vsize = 0x1000; two.chars = 0xE0000060u;
    two.raw = std::vector<uint8_t>(0x200, 0);
    place(two.raw, 0, { 0x60, 0xE8, 0x00, 0x00, 0x00, 0x00, 0x58, 0x05, 0x10, 0x02, 0x00, 0x00, 0x8B, 0x30, 0x03, 0xF0 });
    pe.sections = { one, two };
    pe.entryRva = 0x9000;
    pe.imports = { { "KERNEL32.DLL", { "GetModuleHandleA", "GetProcAddress", "LoadLibraryA" } } };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    const auto* mpress = findFamily(r, "MPRESS");
    CHECK(mpress && mpress->confidence >= 0.9f);
    CHECK(r.verdict == PackerVerdict::Packed);
    CHECK(hasEvidence(r, "entry-getpc"));
}

void testManagedObfuscator() {
    FxPe pe;
    FxSection text; text.name = ".text"; text.rva = 0x2000; text.chars = 0x60000020u; text.raw = plainCode(0x1000);
    // #Strings-heap spelling: NUL-delimited identifier. A bare mention elsewhere does not count.
    const char marker[] = "ConfusedByAttribute";
    text.raw[0x3FF] = 0;
    std::memcpy(text.raw.data() + 0x400, marker, sizeof(marker));
    const char mention[] = "see ConfusedByAttribute docs";
    std::memcpy(text.raw.data() + 0x600, mention, sizeof(mention) - 1);
    text.vsize = static_cast<uint32_t>(text.raw.size());
    pe.sections = { text };
    pe.entryRva = 0x2000;
    pe.clrRva = 0x2008; pe.clrSize = 0x48;
    pe.imports = { { "mscoree.dll", { "_CorExeMain" } } };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    const auto* confuser = findFamily(r, "ConfuserEx");
    CHECK(confuser && confuser->cls == PackerClass::ManagedObfuscator);
    CHECK(r.route == PackerRoute::ManagedDeobfuscation);
    CHECK(!hasEvidence(r, "no-imports") && !hasEvidence(r, "minimal-imports"));
}

void testManagedResourceEntropy() {
    // Managed resources share .text with IL; compressed resources must not make
    // an ordinary assembly look packed.
    FxPe pe;
    FxSection text; text.name = ".text"; text.rva = 0x2000; text.chars = 0x60000020u; text.raw = noise(0x4000, 21);
    text.vsize = static_cast<uint32_t>(text.raw.size());
    pe.sections = { text };
    pe.entryRva = 0x2000;
    pe.clrRva = 0x2008; pe.clrSize = 0x48;
    pe.imports = { { "mscoree.dll", { "_CorExeMain" } } };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    CHECK(hasEvidence(r, "high-entropy-code") && hasEvidence(r, "managed-image"));
    CHECK(r.verdict == PackerVerdict::NotIndicated && r.route == PackerRoute::None);
}

void testInstallerMarkers() {
    FxPe pe;
    FxSection text; text.name = ".text"; text.rva = 0x1000; text.chars = 0x60000020u; text.raw = plainCode(0x1000);
    // Windows' own installer heuristics embed these names; inside code they are not evidence.
    const char inno[] = "Inno Setup Setup Data (6.2.0)";
    std::memcpy(text.raw.data() + 0x200, inno, sizeof(inno));
    text.vsize = static_cast<uint32_t>(text.raw.size());
    pe.sections = { text };
    pe.entryRva = 0x1000;
    pe.imports = { { "KERNEL32.dll", { "CreateFileA", "ReadFile", "CloseHandle", "ExitProcess" } } };
    {
        BinaryFile bf;
        CHECK(loadBytes(bf, buildPe(pe)));
        if (bf.loaded()) {
            const PackerReport r = DetectPacker(bf);
            CHECK(r.families.empty() && r.route == PackerRoute::None);
        }
    }
    // NSIS first header in the overlay: flags, 0xDEADBEEF, "NullsoftInst".
    pe.overlay.assign(0x400, 0);
    const uint8_t header[] = { 0, 0, 0, 0, 0xEF, 0xBE, 0xAD, 0xDE, 'N', 'u', 'l', 'l', 's', 'o', 'f', 't', 'I', 'n', 's', 't' };
    std::memcpy(pe.overlay.data(), header, sizeof(header));
    {
        BinaryFile bf;
        CHECK(loadBytes(bf, buildPe(pe)));
        if (bf.loaded()) {
            const PackerReport r = DetectPacker(bf);
            const auto* nsis = findFamily(r, "NSIS installer");
            CHECK(nsis && nsis->cls == PackerClass::Installer);
            CHECK(!findFamily(r, "Inno Setup installer"));
            CHECK(r.route == PackerRoute::ExtractContainer && r.verdict != PackerVerdict::Packed);
            const auto caps = ScanCapabilities(bf);
            const auto* cap = findCapability(caps, "NSIS installer");
            CHECK(cap && cap->category == "container");
        }
    }
}

// Real UPX 5.3.0 output (tests/fixtures/upx): an intact pack header routes to
// static recovery, and the static tail-jump hint equals the original entry
// that UPX recorded in its metadata (verified by upx_unpack_test).
void testRealUpxFixtures() {
    struct Case { const char* name; uint32_t entryRva; bool is64; };
    const Case cases[] = { { "gt_x86.nrv2e.exe", 0x13e6, false }, { "gt_x86.lzma.exe", 0x13e6, false },
                           { "gt_x64.nrv2b.exe", 0x1460, true }, { "gt_x64.exact.exe", 0x1460, true } };
    for (const auto& c : cases) {
        const auto path = std::filesystem::path(__FILE__).parent_path() / "fixtures" / "upx" / c.name;
        BinaryFile bf;
        const auto utf8 = path.u8string();
        CHECK(bf.load(std::string(reinterpret_cast<const char*>(utf8.data()), utf8.size())));
        if (!bf.loaded()) continue;
        const PackerReport r = DetectPacker(bf);
        const auto* upx = findFamily(r, "UPX");
        CHECK(upx && upx->confidence >= 0.95f && !upx->version.empty());
        CHECK(r.verdict == PackerVerdict::Packed);
        CHECK(r.route == PackerRoute::StaticPackedPeRecovery);
        CHECK(!hasEvidence(r, "upx-header-invalid"));
        CHECK(!r.oepHints.empty());
        if (!r.oepHints.empty()) {
            CHECK(r.oepHints.front().targetVA == bf.imageBase() + c.entryRva);
            CHECK(r.oepHints.front().confidence >= 0.85f);
        }
    }
}

// VMProtect / Themida / Enigma "pack the output": original sections present but
// stripped to virtual-only, with a renamed section carrying the compressed image.
void testPackedOutputLayout() {
    FxPe pe;
    pe.is64 = true;
    pe.base = 0x140000000ull;
    // Original sections, stripped to virtual-only (no raw bytes).
    FxSection text; text.name = ".text"; text.rva = 0x1000; text.vsize = 0x8000; text.chars = 0x60000020u;
    FxSection rdata; rdata.name = ".rdata"; rdata.rva = 0x9000; rdata.vsize = 0x2000; rdata.chars = 0x40000040u;
    FxSection data; data.name = ".data"; data.rva = 0xB000; data.vsize = 0x2000; data.chars = 0xC0000040u;
    FxSection pdata; pdata.name = ".pdata"; pdata.rva = 0xD000; pdata.vsize = 0x1000; pdata.chars = 0x40000040u;
    // The packer's renamed section carrying the compressed image and the entry.
    FxSection packed; packed.name = "K.Y.S1"; packed.rva = 0xE000; packed.chars = 0xE0000020u;
    packed.raw = noise(0x6000, 1234);
    packed.vsize = static_cast<uint32_t>(packed.raw.size());
    pe.sections = { text, rdata, data, pdata, packed };
    pe.entryRva = 0xE100;
    pe.imports = { { "KERNEL32.dll", { "LoadLibraryA", "GetProcAddress", "VirtualProtect", "VirtualAlloc", "ExitProcess" } } };
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(pe)));
    if (!bf.loaded()) return;
    const PackerReport r = DetectPacker(bf);
    CHECK(r.verdict == PackerVerdict::Packed);
    CHECK(hasEvidence(r, "packed-output-layout"));
    const auto* family = findFamily(r, "VMProtect-class packer");
    CHECK(family && family->cls == PackerClass::Virtualizer);
    CHECK(r.route == PackerRoute::StaticPackedPeRecovery);
    CHECK(r.routeAdvice.find("pack the output") != std::string::npos);
    CHECK(r.routeAdvice.find("virtualized") != std::string::npos);
    const auto caps = ScanCapabilities(bf);
    CHECK(findCapability(caps, "VMProtect-class packer protector") != nullptr);

    // A named family (via .vmp sections) outranks the structural one.
    FxPe vmp = pe;
    vmp.sections[4].name = ".vmp1";
    BinaryFile named;
    CHECK(loadBytes(named, buildPe(vmp)));
    if (named.loaded()) {
        const PackerReport nr = DetectPacker(named);
        CHECK(findFamily(nr, "VMProtect") != nullptr && hasEvidence(nr, "packed-output-layout"));
        CHECK(nr.route == PackerRoute::StaticPackedPeRecovery);
    }

    // A clean multi-section image with raw-backed standard sections never matches.
    FxPe clean;
    FxSection ct; ct.name = ".text"; ct.rva = 0x1000; ct.chars = 0x60000020u; ct.raw = plainCode(0x2000); ct.vsize = 0x2000;
    FxSection cr; cr.name = ".rdata"; cr.rva = 0x3000; cr.chars = 0x40000040u; cr.raw.assign(0x400, 0x20); cr.vsize = 0x400;
    FxSection cd; cd.name = ".data"; cd.rva = 0x4000; cd.chars = 0xC0000040u; cd.raw.assign(0x200, 0x11); cd.vsize = 0x400;
    clean.sections = { ct, cr, cd };
    clean.entryRva = 0x1000;
    clean.imports = { { "KERNEL32.dll", { "CreateFileA", "ReadFile", "CloseHandle", "ExitProcess" } } };
    BinaryFile cleanBf;
    CHECK(loadBytes(cleanBf, buildPe(clean)));
    if (cleanBf.loaded()) {
        const PackerReport cr2 = DetectPacker(cleanBf);
        CHECK(!hasEvidence(cr2, "packed-output-layout") && !findFamily(cr2, "VMProtect-class packer"));
    }

    // Statically unpacked protector image: raw-backed .text with normal entropy
    // owns OEP, while high-entropy protector stub section and 1-import-per-DLL
    // table remain -> Suspicious residual protector routed to PassiveDump.
    FxPe residual;
    FxSection rt; rt.name = ".text"; rt.rva = 0x1000; rt.chars = 0x60000020u; rt.raw = plainCode(0x4000); rt.vsize = 0x4000;
    FxSection rr; rr.name = ".rdata"; rr.rva = 0x5000; rr.chars = 0x40000040u; rr.raw.assign(0x1000, 0x20); rr.vsize = 0x1000;
    FxSection rv; rv.name = ".,]m"; rv.rva = 0x6000; rv.chars = 0xE0000020u;
    rv.raw.resize(0x4000);
    for (size_t i = 0; i < rv.raw.size(); ++i) rv.raw[i] = static_cast<uint8_t>((i * 131u + (i >> 5) * 17u) & 0xFFu);
    rv.vsize = 0x4000;
    residual.sections = { rt, rr, rv };
    residual.entryRva = 0x1080;
    residual.imports = {
        { "KERNEL32.dll", { "LoadLibraryA" } },
        { "USER32.dll", { "MessageBoxA" } },
        { "ADVAPI32.dll", { "RegCloseKey" } }
    };
    BinaryFile residualBf;
    CHECK(loadBytes(residualBf, buildPe(residual)));
    if (residualBf.loaded()) {
        const PackerReport rrpt = DetectPacker(residualBf);
        CHECK(rrpt.verdict == PackerVerdict::Suspicious);
        CHECK(hasEvidence(rrpt, "residual-protector-sections"));
        CHECK(findFamily(rrpt, "VMProtect-class protector") != nullptr);
        CHECK(rrpt.route == PackerRoute::PassiveDump);
    }
}

void testCancellationAndNonPe() {
    BinaryFile bf;
    CHECK(loadBytes(bf, buildPe(upxFixture(false))));
    if (bf.loaded()) {
        const PackerReport r = DetectPacker(bf, {}, [] { return true; });
        CHECK(r.cancelled && r.families.empty() && r.evidence.empty() && r.oepHints.empty());
        PackerDetectOptions tight; tight.maxEntropyBytesPerSection = 0x100; tight.maxOepHints = 0;
        const PackerReport bounded = DetectPacker(bf, tight);
        CHECK(bounded.partial && bounded.oepHints.empty());
        // A narrow tail window still starts near the entry, so the UPX tail
        // 0x100 bytes after it remains discoverable.
        PackerDetectOptions window; window.maxTailScanBytes = 0x200;
        const PackerReport near = DetectPacker(bf, window);
        CHECK(!near.oepHints.empty() && near.oepHints.front().targetVA == 0x402234);
    }
    BinaryFile empty;
    const PackerReport none = DetectPacker(empty);
    CHECK(!none.applicable && none.families.empty() && none.verdict == PackerVerdict::NotIndicated);
}

} // namespace

int main() {
    testUpx(false);
    testUpx(true);
    testClean();
    testGenericHighEntropy();
    testMpressUppercaseSections();
    testManagedObfuscator();
    testManagedResourceEntropy();
    testInstallerMarkers();
    testRealUpxFixtures();
    testPackedOutputLayout();
    testCancellationAndNonPe();
    if (g_fail) { std::printf("%d PACKER DETECT CHECK(S) FAILED\n", g_fail); return 1; }
    std::printf("ALL PACKER DETECT TESTS PASSED\n");
    return 0;
}
