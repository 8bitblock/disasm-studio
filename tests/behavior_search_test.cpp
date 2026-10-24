#include "Core/BehaviorSearch.h"
#include "Core/BinaryFile.h"
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <unordered_map>

using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static TypedOperand reg(const char* name, OperandAccess access, uint16_t width = 32) {
    TypedOperand out; out.kind = OperandKind::Register; out.registerName = name;
    out.access = access; out.widthBits = width; return out;
}
static TypedOperand mem(const char* base, int64_t offset, OperandAccess access, uint16_t width = 32) {
    TypedOperand out; out.kind = OperandKind::Memory; out.baseRegister = base;
    out.displacement = offset; out.displacementValid = true; out.access = access; out.widthBits = width; return out;
}
static TypedOperand imm(uint64_t value) {
    TypedOperand out; out.kind = OperandKind::Immediate; out.immediate = value;
    out.access = OperandAccess::Read; out.widthBits = 32; return out;
}
static Instruction op(uint64_t va, const char* mnemonic, std::vector<TypedOperand> operands = {}) {
    Instruction out; out.address = va; out.length = 1; out.mnemonic = mnemonic; out.typedOperands = std::move(operands); return out;
}
static Instruction branch(uint64_t va, uint64_t target, FlowKind kind = FlowKind::UnconditionalBranch) {
    auto out = op(va, kind == FlowKind::DirectCall ? "call" : "jmp");
    out.flow = {kind, true, target, 0}; return out;
}
static Instruction ret(uint64_t va) { auto out = op(va, "ret"); out.flow.kind = FlowKind::Return; return out; }
struct Decoder final : IDisassembler {
    std::unordered_map<uint64_t, Instruction> script;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "script"; }
    bool decodeOne(const uint8_t*, size_t size, uint64_t va, Instruction& out) override {
        const auto found = script.find(va);
        if (!size || found == script.end()) return false;
        out = found->second; return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static const BehaviorSearchCandidate* at(const BehaviorSearchResult& result, uint64_t va) {
    for (const auto& candidate : result.candidates) if (candidate.instructionVA == va) return &candidate;
    return nullptr;
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    CHECK(BehaviorSearchTextMatches("extra life", "ExtraLife"));
    CHECK(BehaviorSearchTextMatches("EXTRA LIFE", "extra_life awarded"));
    CHECK(BehaviorSearchTextMatches("save file", "Save-File"));
    CHECK(!BehaviorSearchTextMatches("extra life", "life is ordinary"));
    CHECK(!BehaviorSearchTextMatches("---", "anything"));
    const auto serial = std::chrono::steady_clock::now().time_since_epoch().count();
    const auto path = std::filesystem::temp_directory_path() / ("ds_behavior_search_" + std::to_string(serial) + ".bin");
    { std::ofstream file(path, std::ios::binary); std::string bytes(0x4000, '\x90'); file.write(bytes.data(), bytes.size()); }
    BinaryFile bin; CHECK(bin.loadRaw(path.string(), 0));
    Decoder decoder;
    decoder.script = {
        {0, op(0, "mov", {reg("ecx", OperandAccess::Write), imm(0x3000)})},
        {1, op(1, "cmp", {mem("edi", 0x10, OperandAccess::Read), imm(0)})},
        {2, branch(2, 0x80)},
        // This tail is owned by another discovered function and has a misleading name.
        {0x80, op(0x80, "mov", {reg("edx", OperandAccess::Write), mem("ebp", -8, OperandAccess::Read)})},
        {0x81, op(0x81, "lea", {reg("eax", OperandAccess::Write), mem("edi", 0x10, OperandAccess::None)})},
        {0x82, op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), reg("edx", OperandAccess::Read)})},
        {0x83, ret(0x83)}
    };
    BehaviorSearchRequest request; request.query = "extra life";
    request.strings = {{0x3000, "ExtraLife"}};
    request.functions = {{0, 3, "sub_0", false}, {0x80, 4, "MisleadingOtherFeature", false}};
    auto xrefs = std::make_shared<XrefIndex>(); xrefs->toTarget[0x3000] = {0}; request.xrefs = xrefs;
    auto run = [&] { return BuildBehaviorSearch(bin, decoder, Arch::X86, request); };
    auto result = run();
    CHECK(result.complete && result.matchedStrings == 1 && result.verifiedReferences == 1);
    CHECK(result.candidates.size() == 2 && result.candidates.front().instructionVA == 0x82);
    auto writer = at(result, 0x82);
    CHECK(writer && writer->instructionVAValid && writer->functionVAValid && writer->functionVA == 0x80);
    CHECK(writer && writer->action == BehaviorSearchAction::Add && writer->widthBits == 32);
    CHECK(writer && writer->targetExpression.find("edi") != std::string::npos && writer->targetExpression.find("0x10") != std::string::npos);
    CHECK(writer && writer->valueExpression.find("read_u32") != std::string::npos && writer->valueExpression.find("ebp") != std::string::npos);
    CHECK(writer && writer->pythonPreview.find("amount_to_add") != std::string::npos);
    CHECK(writer && writer->explanation.find("candidate") != std::string::npos);
    CHECK(writer && writer->path.size() == 4 && writer->path[2].va == 2);
    CHECK(writer && writer->pythonPreview.find("MisleadingOtherFeature") == std::string::npos);
    CHECK(at(result, 1) && at(result, 1)->action == BehaviorSearchAction::Check);

    // A conditional path remains a candidate and cannot acquire unrelated sibling writes.
    decoder.script[2] = branch(2, 0x80, FlowKind::ConditionalBranch);
    decoder.script[3] = ret(3); request.functions[0].size = 4;
    result = run(); CHECK(at(result, 0x82));
    decoder.script[2] = branch(2, 0x80); request.functions[0].size = 3;

    // No application-specific profile is needed for a different feature name.
    request.query = "enable backups"; request.strings[0].text = "Enable_Backups";
    decoder.script[0x82] = op(0x82, "mov", {mem("eax", 0, OperandAccess::Write), imm(1)});
    result = run(); CHECK(at(result, 0x82) && at(result, 0x82)->action == BehaviorSearchAction::Write);
    CHECK(!result.candidates.empty() && result.candidates.front().instructionVA == 0x82);

    // Stack-local updates through an address alias are not advertised as app state.
    decoder.script[0x81] = op(0x81, "lea", {reg("eax", OperandAccess::Write), mem("ebp", -0x10, OperandAccess::None)});
    result = run(); CHECK(!at(result, 0x82));
    decoder.script[0x81] = op(0x81, "lea", {reg("eax", OperandAccess::Write), mem("edi", 0x10, OperandAccess::None)});

    // Calls invalidate explanatory register aliases and known non-returning calls stop paths.
    decoder.script[0x81] = branch(0x81, 0x180, FlowKind::DirectCall);
    request.functions.push_back({0x180, 1, "exit", false}); request.functions.back().noreturn = true;
    result = run(); CHECK(!at(result, 0x82));
    request.functions.back().noreturn = false;
    result = run(); CHECK(at(result, 0x82) && at(result, 0x82)->targetExpression == "eax");
    request.functions.pop_back();
    decoder.script[0x81] = op(0x81, "lea", {reg("eax", OperandAccess::Write), mem("edi", 0x10, OperandAccess::None)});

    // Signed immediate values and machine-width wrap remain explicit.
    auto negative = imm(0xFF); negative.immediateSigned = true; negative.widthBits = 8;
    decoder.script[0x82] = op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), negative});
    result = run(); CHECK(at(result, 0x82) && at(result, 0x82)->valueExpression == "0x1");
    CHECK(at(result, 0x82) && at(result, 0x82)->action == BehaviorSearchAction::Subtract);
    CHECK(at(result, 0x82) && at(result, 0x82)->pythonPreview.find("& 0xFFFFFFFF") != std::string::npos);
    decoder.script[0x82].prefixes.push_back(InstructionPrefix::Lock);
    result = run(); CHECK(at(result, 0x82) && at(result, 0x82)->pythonPreview.find("atomic_subtract_u32") != std::string::npos);
    decoder.script[0x82].prefixes = {InstructionPrefix::Rep}; result = run(); CHECK(!at(result, 0x82));
    decoder.script[0x82].prefixes.clear();
    decoder.script[0x82].mnemonic = "sub";
    result = run(); CHECK(at(result, 0x82) && at(result, 0x82)->action == BehaviorSearchAction::Add);
    CHECK(at(result, 0x82) && at(result, 0x82)->valueExpression == "0x1");
    decoder.script[0x82].typedOperands[1] = imm(0);
    result = run(); CHECK(!at(result, 0x82));
    decoder.script[0x82].mnemonic = "add";
    result = run(); CHECK(!at(result, 0x82));
    decoder.script[0x82].typedOperands[1] = imm(1);

    // Explanations preserve captured values when their original inputs change,
    // use native-width arithmetic, and never lose stack-pointer ancestry.
    {
        auto saved = decoder.script;
        const auto testSequence = [&](std::vector<Instruction> tail, Arch architecture = Arch::X86) {
            decoder.script = {{0, op(0, "mov", {reg("ecx", OperandAccess::Write), imm(0x3000)})}, {1, branch(1, 0x80)}};
            for (const auto& instruction : tail) decoder.script[instruction.address] = instruction;
            return BuildBehaviorSearch(bin, decoder, architecture, request);
        };
        auto changed = testSequence({
            op(0x80, "mov", {reg("eax", OperandAccess::Write), reg("edi", OperandAccess::Read)}),
            op(0x81, "mov", {reg("edi", OperandAccess::Write), imm(0)}),
            op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x83)});
        CHECK(at(changed, 0x82) && at(changed, 0x82)->targetExpression == "eax");
        changed = testSequence({
            op(0x80, "mov", {reg("edx", OperandAccess::Write), mem("edi", 8, OperandAccess::Read)}),
            op(0x81, "mov", {reg("edi", OperandAccess::Write), imm(0)}),
            op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), reg("edx", OperandAccess::Read)}), ret(0x83)});
        CHECK(at(changed, 0x82) && at(changed, 0x82)->valueExpression == "edx");
        changed = testSequence({
            op(0x80, "mov", {reg("eax", OperandAccess::Write), reg("esp", OperandAccess::Read)}),
            op(0x81, "sub", {reg("esp", OperandAccess::ReadWrite), imm(0x10)}),
            op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x83)});
        CHECK(!at(changed, 0x82));
        changed = testSequence({
            op(0x80, "mov", {reg("eax", OperandAccess::Write), reg("esp", OperandAccess::Read)}),
            op(0x81, "mov", {mem("edi", 0, OperandAccess::Write), imm(0)}),
            op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x83)});
        CHECK(!at(changed, 0x82));
        changed = testSequence({
            op(0x80, "mov", {reg("edx", OperandAccess::Write), mem("esp", 0, OperandAccess::Read)}),
            op(0x81, "push", {reg("edi", OperandAccess::Read)}),
            op(0x82, "add", {mem("eax", 0, OperandAccess::ReadWrite), reg("edx", OperandAccess::Read)}), ret(0x83)});
        CHECK(at(changed, 0x82) && at(changed, 0x82)->valueExpression == "edx");
        changed = testSequence({
            op(0x80, "mov", {reg("eax", OperandAccess::Write), imm(UINT32_MAX)}),
            op(0x81, "add", {reg("eax", OperandAccess::ReadWrite), imm(1)}),
            op(0x82, "add", {mem("rbx", 0, OperandAccess::ReadWrite, 64), reg("rax", OperandAccess::Read, 64)}), ret(0x83)}, Arch::X64);
        CHECK(at(changed, 0x82) && at(changed, 0x82)->valueExpression.find("+ (0x1))") != std::string::npos);
        CHECK(at(changed, 0x82) && at(changed, 0x82)->valueExpression.ends_with("& 0xFFFFFFFF"));
        auto segmented = mem("edi", 4, OperandAccess::None); segmented.segmentRegister = "fs";
        changed = testSequence({op(0x80, "lea", {reg("eax", OperandAccess::Write), segmented}),
            op(0x81, "add", {mem("eax", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x82)});
        CHECK(at(changed, 0x81) && at(changed, 0x81)->targetExpression.find("fs_base") == std::string::npos);
        changed = testSequence({op(0x80, "mov", {reg("rcx", OperandAccess::Write, 64), imm(0x100)}),
            op(0x81, "add", {mem("ecx", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x82)}, Arch::X64);
        CHECK(!at(changed, 0x81)); // unsupported address-size override is not widened silently
        auto indexed = mem("edx", 0, OperandAccess::None); indexed.indexRegister = "ecx"; indexed.scale = 4;
        changed = testSequence({
            op(0x80, "mov", {reg("edx", OperandAccess::Write), mem("edi", 0x10, OperandAccess::Read)}),
            op(0x81, "mov", {reg("ecx", OperandAccess::Write), mem("ebp", -4, OperandAccess::Read)}),
            op(0x82, "lea", {reg("eax", OperandAccess::Write), indexed}),
            op(0x83, "add", {mem("eax", 0, OperandAccess::ReadWrite), imm(1)}), ret(0x84)});
        const auto compact = at(changed, 0x83);
        CHECK(compact && compact->pythonPreview.find("address_input_1 = read_u32") != std::string::npos);
        CHECK(compact && compact->pythonPreview.find("address_input_2 = read_u32") != std::string::npos);
        CHECK(compact && std::count(compact->pythonPreview.begin(), compact->pythonPreview.end(), '\n') <= 7);
        decoder.script = std::move(saved);
    }

    // A write immediately before a message is useful evidence too, while a
    // call or control-flow boundary separates it from that later message.
    {
        auto saved = decoder.script; auto savedFunctions = request.functions;
        xrefs->toTarget[0x3000] = {1}; request.functions = {{0, 4, "sub_0", false}};
        decoder.script = {{0, op(0, "add", {mem("edi", 0x10, OperandAccess::ReadWrite), imm(1)})},
            {1, op(1, "mov", {reg("ecx", OperandAccess::Write), imm(0x3000)})}, {2, ret(2)}};
        auto before = run(); CHECK(at(before, 0) && at(before, 0)->explanation.find("before") != std::string::npos);
        xrefs->toTarget[0x3000] = {2};
        decoder.script[1] = branch(1, 0x180, FlowKind::DirectCall);
        decoder.script[2] = op(2, "mov", {reg("ecx", OperandAccess::Write), imm(0x3000)}); decoder.script[3] = ret(3);
        before = run(); CHECK(!at(before, 0));
        decoder.script[1] = branch(1, 2);
        before = run(); CHECK(!at(before, 0));
        decoder.script = std::move(saved); request.functions = std::move(savedFunctions); xrefs->toTarget[0x3000] = {0};
    }

    // Stale/interior references refuse the route; overlapping ownership retains
    // exact decoded evidence but reports incomplete function attribution.
    decoder.script[0].typedOperands[1].immediate = 0x3001;
    result = run(); CHECK(result.verifiedReferences == 0 && result.candidates.empty());
    decoder.script[0].typedOperands[1].immediate = 0x3000;
    xrefs->toTarget[0x3000] = {1}; decoder.script[0].length = 2;
    result = run(); CHECK(result.verifiedReferences == 0 && result.candidates.empty());
    decoder.script[0].length = 1; xrefs->toTarget[0x3000] = {0};
    request.functions.push_back({0, 3, "overlap", false}); result = run();
    CHECK(!result.complete && result.verifiedReferences == 1 && at(result, 0x82)); request.functions.pop_back();

    xrefs->complete = false; result = run(); CHECK(!result.complete && at(result, 0x82)); xrefs->complete = true;
    request.limits.maxPathInstructions = 2; result = run(); CHECK(!result.complete && !at(result, 0x82));
    request.limits.maxPathInstructions = 768;
    request.limits.maxInstructions = 2; result = run(); CHECK(!result.complete && !at(result, 0x82));
    request.limits.maxInstructions = 65536;
    request.limits.maxCandidates = 0; result = run(); CHECK(!result.complete && result.candidates.empty());
    request.limits.maxCandidates = 128;
    result = BuildBehaviorSearch(bin, decoder, Arch::ARM64, request);
    CHECK(!result.complete && result.candidates.empty());
    request.cancellation = std::make_shared<std::atomic<bool>>(true);
    result = run(); CHECK(result.cancelled && result.candidates.empty());
    request.cancellation.reset();
    int checks = 0;
    result = BuildBehaviorSearch(bin, decoder, Arch::X86, request, [&] { return ++checks > 5; });
    CHECK(result.cancelled && result.candidates.empty());
    std::error_code ignored; std::filesystem::remove(path, ignored);
    std::printf("behavior_search_test: %d failures\n", failures);
    return failures ? 1 : 0;
}
