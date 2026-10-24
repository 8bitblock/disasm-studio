// Signature discovery over synthetic PE32+ fixtures, plus a regression against the
// installed Nubby runner when its exact pinned build is present. Never executes or
// modifies the runner.
#include "../src/Core/GameMakerRunnerDiscovery.h"
#include "../src/Core/GameMakerHelperImage.h"
#include "../src/Core/SigMatch.h"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

using namespace ds;

static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)

namespace {
using Field = GmlRunnerField;

constexpr uint32_t kTextRva = 0x1000, kTextRaw = 0x400, kTextSize = 0x4000;
constexpr uint32_t kRdataRva = 0x5000, kRdataRaw = 0x4400, kRdataSize = 0x1000;
constexpr uint32_t kDataRva = 0x6000, kDataRaw = 0x5400, kDataRawSize = 0x1000, kDataVirtualSize = 0x2000;
constexpr uint32_t kImageSize = 0x8000;

struct Expected {
    uint32_t values[static_cast<size_t>(Field::Count)]{};
    uint32_t& operator[](Field field) { return values[static_cast<size_t>(field)]; }
    uint32_t operator[](Field field) const { return values[static_cast<size_t>(field)]; }
};

template<class T> void put(std::vector<uint8_t>& bytes, size_t at, T value) {
    std::memcpy(bytes.data() + at, &value, sizeof(value));
}

struct Fixture {
    std::vector<uint8_t> file = std::vector<uint8_t>(kDataRaw + kDataRawSize, 0);
    Expected expected;

    Fixture() {
        put<uint16_t>(file, 0, 0x5a4d);
        put<uint32_t>(file, 0x3c, 0x80);
        put<uint32_t>(file, 0x80, 0x4550);
        put<uint16_t>(file, 0x84, 0x8664);
        put<uint16_t>(file, 0x86, 3);
        put<uint16_t>(file, 0x94, 0xf0);
        put<uint16_t>(file, 0x98, 0x20b);
        put<uint32_t>(file, 0x98 + 56, kImageSize);
        section(0, ".text", kTextRva, kTextSize, kTextRaw, kTextSize, 0x60000020);
        section(1, ".rdata", kRdataRva, kRdataSize, kRdataRaw, kRdataSize, 0x40000040);
        section(2, ".data", kDataRva, kDataVirtualSize, kDataRaw, kDataRawSize, 0xc0000040);
        std::memset(file.data() + kTextRaw, 0xcc, kTextSize);
        expected[Field::InterpreterEntry] = 0x1100;
        expected[Field::InstructionDispatch] = 0x1200 + 19;
        expected[Field::InstanceConstructor] = 0x1300;
        expected[Field::InstanceDestructor] = 0x1400;
        expected[Field::InstanceVtable] = 0x5010;
        expected[Field::DebuggerObject] = 0x6008;
        expected[Field::VariableNameCount] = 0x6100;
        expected[Field::VariableNames] = 0x6108;
        expected[Field::ModernNamesFlag] = 0x6200;
        expected[Field::ObjectVtable] = 0x5040;
        expected[Field::InstanceRegistry] = 0x6300;
        expected[Field::GlobalObject] = 0x7000; // virtual-only tail of .data
        expected[Field::CodeVtable] = 0x5070;
        const uint32_t starts[] { 0x1100, 0x1200, 0x1300, 0x1400, 0x1500, 0x1600, 0x1700, 0x1800, 0x1900, 0x1a00, 0x1b00 };
        const auto signatures = NubbyDerivedRunnerSignatures();
        CHECK(signatures.size() == std::size(starts));
        for (size_t i = 0; i < signatures.size() && i < std::size(starts); ++i) place(signatures[i], starts[i]);
    }
    void section(int index, const char* name, uint32_t rva, uint32_t virtualSize, uint32_t raw,
                 uint32_t rawSize, uint32_t characteristics) {
        const size_t header = 0x98 + 0xf0 + size_t(index) * 40;
        std::memcpy(file.data() + header, name, std::strlen(name));
        put<uint32_t>(file, header + 8, virtualSize);
        put<uint32_t>(file, header + 12, rva);
        put<uint32_t>(file, header + 16, rawSize);
        put<uint32_t>(file, header + 20, raw);
        put<uint32_t>(file, header + 36, characteristics);
    }
    // Writes the pattern at `rva` with every reference resolving to its expected field.
    void place(const GmlRunnerSignature& signature, uint32_t rva, const Expected* override = nullptr) {
        SigPattern pattern;
        CHECK(ParseSignature(std::string(signature.pattern), pattern));
        const size_t at = kTextRaw + (rva - kTextRva);
        for (size_t b = 0; b < pattern.size(); ++b) file[at + b] = pattern.mask[b] ? pattern.bytes[b] : 0x90;
        const Expected& values = override ? *override : expected;
        for (uint8_t c = 0; c < signature.captureCount; ++c) {
            const auto& capture = signature.captures[c];
            if (capture.kind == GmlRunnerCaptureKind::HookSite) continue;
            const int64_t displacement = int64_t(values[capture.field]) + capture.addend - (int64_t(rva) + capture.end);
            put<int32_t>(file, at + capture.offset, int32_t(displacement));
        }
    }
    size_t rawOf(uint32_t rva) const { return kTextRaw + (rva - kTextRva); }
    const GmlRunnerSignature& signature(std::string_view name) const {
        for (const auto& s : NubbyDerivedRunnerSignatures()) if (s.name == name) return s;
        std::printf("no signature named %.*s\n", int(name.size()), name.data());
        std::abort();
    }
};

bool sameSite(const GmlRunnerHookSite& a, const GmlRunnerHookSite& b) {
    return a.rva == b.rva && a.byteCount == b.byteCount && a.original == b.original;
}
bool mentions(const GmlRunnerDiscovery& result, const char* text) {
    return result.error.find(text) != std::string::npos;
}

void syntheticSuccess() {
    Fixture fixture;
    const auto& adapter = NubbyGameMakerRunner();
    const auto result = DiscoverGmlRunnerProfile(fixture.file);
    CHECK(result.ok());
    if (!result.ok()) { std::printf("  error: %s\n", result.error.c_str()); return; }
    CHECK(result.error.empty());
    const auto& p = result.profile;
    const auto& e = fixture.expected;
    CHECK(p.interpreterEntry.rva == e[Field::InterpreterEntry]);
    CHECK(p.instructionDispatch.rva == e[Field::InstructionDispatch]);
    CHECK(p.instanceConstructor.rva == e[Field::InstanceConstructor]);
    CHECK(p.instanceDestructor.rva == e[Field::InstanceDestructor]);
    CHECK(p.interpreterEntry.original == adapter.interpreterEntry.original);
    CHECK(p.instructionDispatch.byteCount == 6 && p.instructionDispatch.original == adapter.instructionDispatch.original);
    CHECK(p.debuggerObjectRva == e[Field::DebuggerObject]);
    CHECK(p.globalObjectRva == e[Field::GlobalObject]);
    CHECK(p.variableNamesRva == e[Field::VariableNames]);
    CHECK(p.variableNameCountRva == e[Field::VariableNameCount]);
    CHECK(p.modernNamesFlagRva == e[Field::ModernNamesFlag]);
    CHECK(p.instanceVtableRva == e[Field::InstanceVtable]);
    CHECK(p.objectVtableRva == e[Field::ObjectVtable]);
    CHECK(p.instanceRegistryRva == e[Field::InstanceRegistry]);
    CHECK(p.codeVtableRva == e[Field::CodeVtable]);
    CHECK(p.imageSize == kImageSize);
    CHECK(p.layout == adapter.layout); // assumed from the adapter, never defaulted
    // A candidate is never an adapter: no hash, no capabilities, not matchable.
    CHECK(!GmlRunnerProfilePinned(p) && p.capabilityMask == 0 && p.adapterId == adapter.adapterId);
    CHECK(ValidateGmlRunnerProfile(p));
    CHECK(result.signatures.size() == NubbyDerivedRunnerSignatures().size());
    for (const auto& match : result.signatures) CHECK(match.matches == 1);
}

void syntheticFailures() {
    using Status = GmlRunnerDiscoveryStatus;
    {   // A second copy of any signature is ambiguous, never "first match wins".
        Fixture fixture;
        fixture.place(fixture.signature("instruction dispatch"), 0x2000);
        const auto result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::Ambiguous && mentions(result, "instruction dispatch"));
        CHECK(!ValidateGmlRunnerProfile(result.profile));
    }
    {   // A changed native frame (sub rsp,0x440) is a different layout: no match.
        Fixture fixture;
        fixture.file[fixture.rawOf(0x1100) + 24] = 0x40; // imm32 0x450 -> 0x440
        const auto result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::Missing && mentions(result, "interpreter entry"));
    }
    {   // The selected normal interpreter must be the discovered entry.
        Fixture fixture;
        Expected wrong = fixture.expected;
        wrong[Field::InterpreterEntry] = 0x1105;
        fixture.place(fixture.signature("interpreter selection"), 0x1500, &wrong);
        const auto result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::Conflict && mentions(result, "interpreter selection"));
    }
    {   // Registry mask (+8) and bucket (+0) references must name one registry.
        Fixture fixture;
        put<int32_t>(fixture.file, fixture.rawOf(0x1900) + 7,
            int32_t(int64_t(0x6310 + 8) - (0x1900 + 11)));
        const auto result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::Conflict && mentions(result, "instance registry"));
    }
    {   // Data fields may not resolve into code or past the image.
        Fixture fixture;
        Expected wrong = fixture.expected;
        wrong[Field::GlobalObject] = 0x1f00;
        fixture.place(fixture.signature("global object map test"), 0x1a00, &wrong);
        auto result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::OutOfRange && mentions(result, "global object"));
        wrong[Field::GlobalObject] = kImageSize + 0x1000;
        fixture.place(fixture.signature("global object map test"), 0x1a00, &wrong);
        result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::OutOfRange);
        wrong[Field::GlobalObject] = kDataRva + kDataVirtualSize - 4; // 8-byte field straddles the end
        fixture.place(fixture.signature("global object map test"), 0x1a00, &wrong);
        result = DiscoverGmlRunnerProfile(fixture.file);
        CHECK(result.status == Status::OutOfRange);
    }
    {   // Displaced bytes must be exactly what the compiled gates replay.
        Fixture fixture;
        auto adapter = NubbyGameMakerRunner();
        adapter.instructionDispatch.original[5] = 0x01;
        const auto result = DiscoverGmlRunnerProfile(fixture.file, adapter);
        CHECK(result.status == Status::IncompatibleSite && mentions(result, "instruction dispatch"));
    }
    {   // Only a pinned compiled adapter can anchor discovery.
        Fixture fixture;
        auto adapter = NubbyGameMakerRunner();
        adapter.sha256 = {};
        CHECK(DiscoverGmlRunnerProfile(fixture.file, adapter).status == Status::InvalidAdapter);
    }
    {   // Every field needs a capture.
        Fixture fixture;
        const auto all = NubbyDerivedRunnerSignatures();
        std::vector<GmlRunnerSignature> partial(all.begin(), all.end());
        partial.pop_back(); // code constructor
        const auto result = DiscoverGmlRunnerProfile(fixture.file, NubbyGameMakerRunner(), partial);
        CHECK(result.status == Status::Incomplete && mentions(result, "code vtable"));
    }
    {   // Malformed signature definitions are rejected before any search.
        Fixture fixture;
        const auto invalid = [&](GmlRunnerSignature signature) {
            const GmlRunnerSignature set[] { signature };
            return DiscoverGmlRunnerProfile(fixture.file, NubbyGameMakerRunner(), set).status == Status::InvalidSignature;
        };
        GmlRunnerSignature wildcardSite{"wildcard site", "48 ?? 54 24 10 90",
            {GmlRunnerCapture{GmlRunnerCaptureKind::HookSite, Field::InterpreterEntry, 0, 5}}, 1};
        GmlRunnerSignature outside{"outside", "48 89 54 24 10",
            {GmlRunnerCapture{GmlRunnerCaptureKind::HookSite, Field::InterpreterEntry, 0, 6}}, 1};
        GmlRunnerSignature dataSite{"data as site", "48 89 54 24 10",
            {GmlRunnerCapture{GmlRunnerCaptureKind::HookSite, Field::GlobalObject, 0, 5}}, 1};
        GmlRunnerSignature siteRip{"site as data", "48 8B 05 ?? ?? ?? ??",
            {GmlRunnerCapture{GmlRunnerCaptureKind::RipTarget, Field::InterpreterEntry, 3, 7}}, 1};
        GmlRunnerSignature narrow{"narrow reference", "48 8B 05 ?? ?? ?? ??",
            {GmlRunnerCapture{GmlRunnerCaptureKind::RipTarget, Field::GlobalObject, 4, 7}}, 1};
        GmlRunnerSignature empty{"no captures", "48 8B 05 ?? ?? ?? ??", {}, 0};
        GmlRunnerSignature garbage{"garbage", "48 8Z", {GmlRunnerCapture{GmlRunnerCaptureKind::RipTarget, Field::GlobalObject, 0, 4}}, 1};
        CHECK(invalid(wildcardSite));
        CHECK(invalid(outside));
        CHECK(invalid(dataSite));
        CHECK(invalid(siteRip));
        CHECK(invalid(narrow));
        CHECK(invalid(empty));
        CHECK(invalid(garbage));
        CHECK(DiscoverGmlRunnerProfile(fixture.file, NubbyGameMakerRunner(), {}).status == Status::InvalidSignature);
    }
    {   // Hostile or foreign images.
        Fixture fixture;
        CHECK(DiscoverGmlRunnerProfile({}).status == Status::InvalidImage);
        std::vector<uint8_t> truncated(fixture.file.begin(), fixture.file.begin() + 0x100);
        CHECK(DiscoverGmlRunnerProfile(truncated).status == Status::InvalidImage);
        auto x86 = fixture.file; put<uint16_t>(x86, 0x84, 0x14c);
        CHECK(DiscoverGmlRunnerProfile(x86).status == Status::InvalidImage);
        auto pastFile = fixture.file; put<uint32_t>(pastFile, 0x98 + 0xf0 + 2 * 40 + 20, 0x7fff0000);
        CHECK(DiscoverGmlRunnerProfile(pastFile).status == Status::InvalidImage);
        auto pastImage = fixture.file; put<uint32_t>(pastImage, 0x98 + 56, 0x7000);
        CHECK(DiscoverGmlRunnerProfile(pastImage).status == Status::InvalidImage);
        auto overlap = fixture.file; put<uint32_t>(overlap, 0x98 + 0xf0 + 1 * 40 + 12, 0x4000);
        CHECK(DiscoverGmlRunnerProfile(overlap).status == Status::InvalidImage);
        auto sections = fixture.file; put<uint16_t>(sections, 0x86, 0);
        CHECK(DiscoverGmlRunnerProfile(sections).status == Status::InvalidImage);
    }
}

void installedRunner() {
    const char* configured = std::getenv("DS_NUBBY_RUNNER");
    const std::string path = configured ? configured :
        "C:\\Program Files (x86)\\Steam\\steamapps\\common\\Nubby's Number Factory\\NNF_FULLVERSION.exe";
    std::ifstream stream(path, std::ios::binary);
    if (!stream) { std::printf("SKIP installed runner regression: %s is not present\n", path.c_str()); return; }
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    const auto& pinned = NubbyGameMakerRunner();
    if (GameMakerHelperSha256(bytes) != pinned.sha256) {
        std::printf("SKIP installed runner regression: %s is not the pinned build\n", path.c_str());
        return;
    }
    const auto result = DiscoverGmlRunnerProfile(bytes);
    CHECK(result.ok());
    if (!result.ok()) { std::printf("  error: %s\n", result.error.c_str()); return; }
    const auto& p = result.profile;
    // Discovery must rediscover exactly the hand-derived, live-validated adapter.
    CHECK(sameSite(p.interpreterEntry, pinned.interpreterEntry));
    CHECK(sameSite(p.instructionDispatch, pinned.instructionDispatch));
    CHECK(sameSite(p.instanceConstructor, pinned.instanceConstructor));
    CHECK(sameSite(p.instanceDestructor, pinned.instanceDestructor));
    CHECK(p.debuggerObjectRva == pinned.debuggerObjectRva);
    CHECK(p.globalObjectRva == pinned.globalObjectRva);
    CHECK(p.variableNamesRva == pinned.variableNamesRva);
    CHECK(p.variableNameCountRva == pinned.variableNameCountRva);
    CHECK(p.modernNamesFlagRva == pinned.modernNamesFlagRva);
    CHECK(p.instanceVtableRva == pinned.instanceVtableRva);
    CHECK(p.objectVtableRva == pinned.objectVtableRva);
    CHECK(p.instanceRegistryRva == pinned.instanceRegistryRva);
    CHECK(p.codeVtableRva == pinned.codeVtableRva);
    CHECK(p.imageSize == pinned.imageSize);
    for (const auto& match : result.signatures) {
        CHECK(match.matches == 1);
        std::printf("  %-26.*s 0x%06x\n", int(match.name.size()), match.name.data(), match.rva);
    }
    std::printf("installed runner: discovery reproduced every pinned field\n");
}
} // namespace

int main() {
    for (size_t f = 0; f < static_cast<size_t>(Field::Count); ++f)
        CHECK(GmlRunnerFieldName(static_cast<Field>(f)) != GmlRunnerFieldName(Field::Count));
    syntheticSuccess();
    syntheticFailures();
    installedRunner();
    if (failures) { std::printf("%d failure(s)\n", failures); return 1; }
    std::printf("gamemaker_runner_discovery_test passed\n");
    return 0;
}
