//
// upx_unpack_test.cpp
// Ground truth for Core/UpxUnpack: the committed fixtures were packed by the
// official UPX 5.3.0 (see tests/fixtures/upx/README.md). Static recovery must
// reproduce exactly the bytes `upx -d` writes (size + FNV-1a 64) for x86/x64
// EXEs and DLLs across NRV2B, NRV2D, NRV2E, LZMA and --exact. The restored
// image must also parse through BinaryFile with its imports, exports, resources and
// original entry. Corruption, missing headers, limits and cancellation fail
// explicitly, and StaticUnpackPe's automatic route publishes the same image as trusted.
//
#include "Core/UpxUnpack.h"
#include "Core/StaticUnpack.h"
#include "Core/BinaryFile.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

namespace {

struct Expected { const char* name; size_t size; uint64_t fnv; };
// `upx -d` (5.3.0) output of each fixture. Exact-mode results equal the
// unpacked originals byte-for-byte.
const Expected kExpected[] = {
    { "gt_x64.exact.exe", 34816, 0x79098d453a1962aeull },
    { "gt_x64.lzma.exe", 34816, 0x2539b581887c1891ull },
    { "gt_x64.nrv2b.exe", 34816, 0x2539b581887c1891ull },
    { "gt_x64.nrv2d.exe", 34816, 0x2539b581887c1891ull },
    { "gt_x64.nrv2e.exe", 34816, 0x2539b581887c1891ull },
    { "gt_x86.exact.exe", 30720, 0x17fd8d1bcf455f6full },
    { "gt_x86.lzma.exe", 30720, 0x6b853c9a0982f7d8ull },
    { "gt_x86.nrv2b.exe", 30720, 0x6b853c9a0982f7d8ull },
    { "gt_x86.nrv2d.exe", 30720, 0x6b853c9a0982f7d8ull },
    { "gt_x86.nrv2e.exe", 30720, 0x6b853c9a0982f7d8ull },
    { "gtdll_x64.exact.dll", 9216, 0xa3c43893afd1f6c1ull },
    { "gtdll_x64.nrv2b.dll", 9216, 0x31bff1e66de22cc5ull },
    { "gtdll_x64.nrv2d.dll", 9216, 0x31bff1e66de22cc5ull },
    { "gtdll_x64.nrv2e.dll", 9216, 0x31bff1e66de22cc5ull },
    { "gtdll_x86.exact.dll", 8704, 0x441fb6f0c86542c6ull },
    { "gtdll_x86.nrv2b.dll", 8704, 0xaaa38b63e1516b00ull },
    { "gtdll_x86.nrv2d.dll", 8704, 0xaaa38b63e1516b00ull },
    { "gtdll_x86.nrv2e.dll", 8704, 0xaaa38b63e1516b00ull },
};

std::filesystem::path fixture(const char* name) {
    return std::filesystem::path(__FILE__).parent_path() / "fixtures" / "upx" / name;
}
std::vector<uint8_t> readAll(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(file), {} };
}
uint64_t fnv1a(const std::vector<uint8_t>& bytes) {
    uint64_t h = 0xcbf29ce484222325ull;
    for (uint8_t b : bytes) h = (h ^ b) * 0x100000001b3ull;
    return h;
}
bool loadImage(BinaryFile& bf, const std::vector<uint8_t>& bytes, const char* ext) {
    char tmp[L_tmpnam_s];
    if (tmpnam_s(tmp, sizeof(tmp)) != 0) return false;
    const std::string path = std::string(tmp) + ext;
    { std::ofstream f(path, std::ios::binary); f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size())); }
    const bool ok = bf.load(path);
    std::remove(path.c_str());
    return ok;
}
bool hasImport(const BinaryFile& bf, const char* name) {
    return std::any_of(bf.imports().begin(), bf.imports().end(), [&](const auto& i) { return i.name == name; });
}
bool hasExport(const BinaryFile& bf, const char* name) {
    return std::any_of(bf.exports().begin(), bf.exports().end(), [&](const auto& e) { return e.name == name; });
}

void testGroundTruth() {
    for (const auto& e : kExpected) {
        const auto input = readAll(fixture(e.name));
        CHECK(!input.empty());
        if (input.empty()) { std::printf("  missing fixture %s\n", e.name); continue; }
        UpxPackHeader header; std::string reason;
        CHECK(ProbeUpxPe(input, header, reason));
        const UpxUnpackResult r = UpxUnpackPe(input);
        const bool exact = std::string(e.name).find(".exact.") != std::string::npos;
        const bool dll = std::string(e.name).find(".dll") != std::string::npos;
        const bool is64 = std::string(e.name).find("x64") != std::string::npos;
        CHECK(r.status == UpxUnpackStatus::Ok);
        if (r.status != UpxUnpackStatus::Ok) { std::printf("  %s: %s\n", e.name, r.error.c_str()); continue; }
        CHECK(r.image.size() == e.size && fnv1a(r.image) == e.fnv);
        if (r.image.size() != e.size || fnv1a(r.image) != e.fnv)
            std::printf("  %s: size %zu hash 0x%016llx\n", e.name, r.image.size(), static_cast<unsigned long long>(fnv1a(r.image)));
        CHECK(r.exact == exact && r.header.version == (exact ? 14 : 13));
        CHECK(r.is64 == is64 && r.isDll == dll);
        CHECK(r.header.filter == (is64 ? 0x49 : 0x26));
        CHECK(r.relocations > 0);
        if (!exact) CHECK(r.importDescriptors > 0 && r.importThunks > 0);
        if (!exact && dll) CHECK(r.exportsRebuilt);
        if (!exact && !dll) CHECK(r.resourcesRestored > 0);

        BinaryFile bf;
        CHECK(loadImage(bf, r.image, dll ? ".dll" : ".exe"));
        if (!bf.loaded()) continue;
        CHECK(bf.entryPoint() == r.entryRva && bf.is64Bit() == is64 && bf.isDll() == dll);
        CHECK(!bf.relocations().empty());
        CHECK(hasImport(bf, "GetTickCount"));
        if (dll) {
            CHECK(hasExport(bf, "GtAdd") && hasExport(bf, "GtName") && hasExport(bf, "GtTicks"));
        } else {
            CHECK(hasImport(bf, "MessageBoxA") && hasImport(bf, "RegOpenKeyExA"));
            CHECK(bf.resources().size() >= 2);
        }
        for (const auto& s : bf.sections()) CHECK(s.name.rfind("UPX", 0) != 0);
    }
}

void testNegative() {
    const auto input = readAll(fixture("gt_x86.nrv2e.exe"));
    if (input.empty()) { CHECK(false); return; }
    UpxPackHeader header; std::string reason;
    CHECK(ProbeUpxPe(input, header, reason));
    {   // One flipped compressed byte fails the stored Adler-32 before decoding.
        auto bad = input;
        bad[header.offset + header.size + header.cLen / 2] ^= 0x5A;
        const auto r = UpxUnpackPe(bad);
        CHECK(r.recognized && r.status == UpxUnpackStatus::Corrupt && r.image.empty());
    }
    {   // A modified pack header fails its checksum and is not treated as UPX.
        auto bad = input;
        bad[header.offset + 16] ^= 1;
        UpxPackHeader ignored;
        CHECK(!ProbeUpxPe(bad, ignored, reason));
        CHECK(UpxUnpackPe(bad).status == UpxUnpackStatus::NotUpx);
    }
    {   // Removing the header entirely.
        auto bad = input;
        std::memcpy(bad.data() + header.offset, "XXXX", 4);
        CHECK(UpxUnpackPe(bad).status == UpxUnpackStatus::NotUpx);
    }
    {   // Truncated compressed data.
        std::vector<uint8_t> cut(input.begin(), input.begin() + static_cast<ptrdiff_t>(header.offset + header.size + header.cLen / 2));
        const auto r = UpxUnpackPe(cut);
        CHECK(r.status == UpxUnpackStatus::Corrupt || r.status == UpxUnpackStatus::NotUpx);
        CHECK(r.image.empty());
    }
    {
        UpxUnpackOptions tight; tight.maxOutputBytes = 4096;
        CHECK(UpxUnpackPe(input, tight).status == UpxUnpackStatus::OutputLimit);
        CHECK(UpxUnpackPe(input, {}, [] { return true; }).status == UpxUnpackStatus::Cancelled);
    }
    {   // Direct decoder bounds: wrong declared size and truncated streams fail.
        const auto compressed = std::vector<uint8_t>(input.begin() + static_cast<ptrdiff_t>(header.offset + header.size),
                                                     input.begin() + static_cast<ptrdiff_t>(header.offset + header.size + header.cLen));
        std::vector<uint8_t> out; std::string error;
        CHECK(UpxDecompressNrv(header.method, compressed, header.uLen, out, error) && out.size() == header.uLen);
        CHECK(!UpxDecompressNrv(header.method, compressed, header.uLen - 1, out, error));
        CHECK(!UpxDecompressNrv(header.method, std::vector<uint8_t>(compressed.begin(), compressed.begin() + compressed.size() / 3),
                                header.uLen, out, error));
        CHECK(!UpxDecompressNrv(3, compressed, header.uLen, out, error));
    }
    {   // A normal PE is not UPX.
        std::vector<uint8_t> plain(0x400, 0);
        plain[0] = 'M'; plain[1] = 'Z';
        CHECK(UpxUnpackPe(plain).status == UpxUnpackStatus::NotUpx);
        CHECK(UpxUnpackPe(std::vector<uint8_t>{}).status == UpxUnpackStatus::NotUpx);
    }
}

void testStaticUnpackRoute() {
    for (const char* name : { "gt_x64.lzma.exe", "gtdll_x86.nrv2b.dll" }) {
        const auto input = readAll(fixture(name));
        if (input.empty()) { CHECK(false); continue; }
        const UpxUnpackResult direct = UpxUnpackPe(input);
        const StaticUnpackProbe probe = ProbeStaticPackedPe(input);
        CHECK(probe.recognized && probe.recommended == StaticUnpackStrategy::Upx);
        const StaticUnpackResult r = StaticUnpackPe(input);
        CHECK(r.success && r.decoded && r.diskImageReady && r.oepTrusted);
        CHECK(r.strategy == StaticUnpackStrategy::Upx);
        CHECK(r.image == direct.image && r.entryRVA == direct.entryRva);
        CHECK(r.report.find("UPX") != std::string::npos);
        StaticUnpackOptions explicitUpx; explicitUpx.strategy = StaticUnpackStrategy::Upx;
        CHECK(StaticUnpackPe(input, explicitUpx).image == direct.image);
    }
    // A non-UPX input under the explicit UPX strategy fails without an artifact claim.
    std::vector<uint8_t> plain(0x400, 0);
    plain[0] = 'M'; plain[1] = 'Z';
    StaticUnpackOptions explicitUpx; explicitUpx.strategy = StaticUnpackStrategy::Upx;
    const StaticUnpackResult r = StaticUnpackPe(plain, explicitUpx);
    CHECK(!r.success && r.image.empty());
}

} // namespace

int main() {
    testGroundTruth();
    testNegative();
    testStaticUnpackRoute();
    if (g_fail) { std::printf("%d UPX UNPACK CHECK(S) FAILED\n", g_fail); return 1; }
    std::printf("ALL UPX UNPACK TESTS PASSED\n");
    return 0;
}
