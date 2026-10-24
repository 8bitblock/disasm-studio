#include "Core/GameKnowledge.h"
#include "Core/BinaryFile.h"
#include "Core/AnalysisJobs.h"
#include "Core/Decompiler.h"
#include "Core/SigMatch.h"
#include "Disasm/ZydisDisassembler.h"
#include <cstdio>
#include <cstring>

using namespace ds;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)
static void word(std::vector<uint8_t>& bytes, size_t at, uint32_t value, size_t size = 4) {
    std::memcpy(bytes.data() + at, &value, size);
}
static size_t pattern(std::vector<uint8_t>& bytes, size_t at, const char* text) {
    SigPattern p; CHECK(ParseSignature(text, p));
    std::copy(p.bytes.begin(), p.bytes.end(), bytes.begin() + at);
    return p.size();
}
static std::vector<uint8_t> fixture() {
    std::vector<uint8_t> bytes(0x3000, 0);
    bytes[0] = 'M'; bytes[1] = 'Z'; word(bytes, 0x3c, 0x80); word(bytes, 0x80, 0x4550);
    word(bytes, 0x84, 0x14c, 2); word(bytes, 0x86, 1, 2); word(bytes, 0x94, 0xe0, 2); word(bytes, 0x96, 0x102, 2);
    word(bytes, 0x98, 0x10b, 2); word(bytes, 0xa8, 0x1300); word(bytes, 0xb4, 0x400000);
    word(bytes, 0xb8, 0x1000); word(bytes, 0xbc, 0x200); word(bytes, 0xd0, 0x3000); word(bytes, 0xd4, 0x400);
    word(bytes, 0xf4, 16); std::memcpy(bytes.data() + 0x178, ".text", 5);
    word(bytes, 0x180, 0x2000); word(bytes, 0x184, 0x1000); word(bytes, 0x188, 0x2000);
    word(bytes, 0x18c, 0x1000); word(bytes, 0x19c, 0x60000020);
    pattern(bytes, 0x1100, "A1 ?? ?? ?? ?? 8B 80 B8 07 00 00 C3"); word(bytes, 0x1101, 0x402800);
    pattern(bytes, 0x1200, "8B 87 B8 07 00 00 3B C3 74 ?? 8B 80 54 01 00 00 83 78 04 05");
    const auto size = pattern(bytes, 0x1300,
        "8B 96 28 01 00 00 88 86 A9 00 00 00 39 9C 96 0C 02 00 00 0F 8E ?? ?? ?? ?? 6A 0A 8B CE E8 ?? ?? ?? ??");
    word(bytes, 0x1315, static_cast<uint32_t>(size - 25));
    bytes[0x1300 + size] = 0xc3;
    return bytes;
}
int main() {
    ZydisDisassembler decoder(Arch::X86);
    CHECK(decoder.ready());
    FuncResult function; function.address = 0x401300; function.size = 0x24;
    const std::vector<FuncResult> functions{function};
    BinaryFile binary;
    CHECK(binary.loadFromMemory(fixture(), 0x400000, "unrelated-filename.exe"));
    const auto report = RecognizeGameKnowledge(binary, decoder, functions, {});
    CHECK(report.matched && report.complete && report.consumerVA == 0x401300);
    CHECK(report.functionVA == function.address);
    CHECK(report.proposedTypes.types.size() == 4 && report.proposedTypes.bindings.size() == 1);
    CHECK(ValidateTypeRegistry(report.proposedTypes));
    if (report.matched) {
        CHECK(report.proposedTypes.bindings[0].definitionValid);
        CHECK(report.proposedTypes.bindings[0].definitionVA == report.consumerVA);
        CHECK(report.proposedTypes.bindings[0].location == "esi");
        size_t available = 0; const auto* data = binary.ptrFromVA(function.address, available);
        const auto graph = BuildCFG(data, function.size, function.address, decoder, 100);
        DecompileOptions options; options.target = {Arch::X86, DecompileABI::X86Cdecl};
        options.typeRegistry = &report.proposedTypes;
        const auto result = DecompileWithMap(graph, options);
        const auto python = DecompileToPython(result);
        CHECK(python.text.find("current_player") != std::string::npos);
        CHECK(python.text.find("zen_charges[") != std::string::npos);
        if (python.text.find("zen_charges[") == std::string::npos) std::printf("PYTHON:\n%s\n", python.text.c_str());
        bool comparison = false;
        for (const auto& fact : result.behaviors)
            comparison |= fact.operation == BehaviorFieldOperation::Compare && fact.subject.find("zen_charges") != std::string::npos;
        CHECK(comparison);
        if (!comparison) std::printf("OUTPUT:\n%s\n", result.text.c_str());
        CHECK(!RecognizeGameKnowledge(binary, decoder, functions, report.proposedTypes).matched);
    }
    CHECK(!RecognizeGameKnowledge(binary, decoder, {}, {}).matched);
    auto ambiguous = fixture(); std::copy(ambiguous.begin() + 0x1100, ambiguous.begin() + 0x110c, ambiguous.begin() + 0x1500);
    CHECK(binary.loadFromMemory(std::move(ambiguous), 0x400000, "popcapgame1.exe"));
    CHECK(!RecognizeGameKnowledge(binary, decoder, functions, {}).matched);
    auto mismatch = fixture(); mismatch[0x1302] = 0x29;
    CHECK(binary.loadFromMemory(std::move(mismatch), 0x400000, "popcapgame1.exe"));
    CHECK(!RecognizeGameKnowledge(binary, decoder, functions, {}).matched);
    auto middle = fixture(); middle[0x12fe] = 0xb8; middle[0x12ff] = 0x90;
    CHECK(binary.loadFromMemory(std::move(middle), 0x400000, "popcapgame1.exe"));
    auto shifted = function; shifted.address -= 2; shifted.size += 2;
    CHECK(!RecognizeGameKnowledge(binary, decoder, {shifted}, {}).matched);
    auto missingExecutableBytes = fixture();
    // All signatures and the global slot are still backed, but the executable
    // section declares more bytes than this truncated file actually contains.
    // A second occurrence could have occupied the missing portion.
    missingExecutableBytes.resize(0x2900);
    CHECK(binary.loadFromMemory(std::move(missingExecutableBytes), 0x400000, "popcapgame1.exe"));
    const auto incompleteBacking = RecognizeGameKnowledge(binary, decoder, functions, {});
    CHECK(!incompleteBacking.complete && !incompleteBacking.matched);
    CHECK(incompleteBacking.status.find("backing is incomplete") != std::string::npos);
    CHECK(binary.loadFromMemory(fixture(), 0x400000, "popcapgame1.exe"));
    auto truncated = function; truncated.ownershipTruncated = true;
    CHECK(!RecognizeGameKnowledge(binary, decoder, {truncated}, {}).matched);
    auto cancelled = RecognizeGameKnowledge(binary, decoder, functions, {}, [] { return true; });
    CHECK(!cancelled.complete && !cancelled.matched);
    auto duplicateOwner = function; duplicateOwner.address -= 1; duplicateOwner.size += 1;
    CHECK(!RecognizeGameKnowledge(binary, decoder, {function, duplicateOwner}, {}).matched);
    BehaviorFact effect; effect.subject = "logic.zen_charges[player]"; effect.value = "1";
    effect.operation = BehaviorFieldOperation::Increase;
    CHECK(BehaviorSummary(effect) == "Adds 1 to logic.zen_charges[player]");
    effect.operation = BehaviorFieldOperation::Assign; effect.value = "0";
    CHECK(BehaviorSummary(effect) == "Sets logic.zen_charges[player] to 0");
    std::printf("game_knowledge_test: %d failures\n", failures);
    return failures ? 1 : 0;
}
