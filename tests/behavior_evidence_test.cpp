#include "Core/BehaviorEvidence.h"
#include "Core/DataFlow.h"
#include "Disasm/ZydisDisassembler.h"
#include <cstdio>

using namespace ds;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)
static TypedOperand reg(const char* name, OperandAccess access, uint16_t width = 32) {
    TypedOperand op; op.kind = OperandKind::Register; op.registerName = name; op.access = access; op.widthBits = width; return op;
}
static TypedOperand mem(const char* base, int64_t offset, OperandAccess access, const char* index = "", int scale = 0, uint16_t width = 32) {
    TypedOperand op; op.kind = OperandKind::Memory; op.baseRegister = base; op.displacement = offset;
    op.displacementValid = true; op.access = access; op.widthBits = width; op.indexRegister = index; op.scale = scale; return op;
}
static TypedOperand imm(int64_t value) {
    TypedOperand op; op.kind = OperandKind::Immediate; op.immediate = static_cast<uint64_t>(value);
    op.immediateSigned = value < 0; op.access = OperandAccess::Read; op.widthBits = 32; return op;
}
static Instruction ins(uint64_t va, const char* name, std::vector<TypedOperand> operands = {}) {
    Instruction out; out.address = va; out.length = 1; out.mnemonic = name; out.typedOperands = std::move(operands);
    if (out.mnemonic == "ret") out.flow.kind = FlowKind::Return;
    return out;
}
static Instruction branch(uint64_t va, uint64_t target) {
    auto out = ins(va, "jle"); out.flow.kind = FlowKind::ConditionalBranch;
    out.flow.directTarget = target; out.flow.directTargetValid = true; return out;
}
static Instruction call(uint64_t va, uint64_t target) {
    auto out = ins(va, "call"); out.flow.kind = FlowKind::DirectCall;
    out.flow.directTarget = target; out.flow.directTargetValid = true; return out;
}
static BasicBlock block(std::vector<Instruction> instructions, std::vector<size_t> successors = {}) {
    BasicBlock out; out.start = instructions.front().address; out.end = instructions.back().address + 1;
    out.insns = std::move(instructions); out.succ = std::move(successors); return out;
}
static BehaviorFunction function(std::vector<BasicBlock> blocks) {
    BehaviorFunction out; out.graph.funcStart = blocks.front().start; out.graph.blocks = std::move(blocks); return out;
}
static BehaviorAnalysisOptions namedGlobal(uint64_t address = 0x9000) {
    BehaviorAnalysisOptions options; BehaviorSubjectEvidence name;
    name.field = {0, "global", static_cast<int64_t>(address), 32, {}, true, true};
    name.entity = "Ball"; name.analystSupplied = true; name.evidence = "Analyst-labeled value";
    options.namedFields.push_back(name); return options;
}
static const BehaviorOperation* operation(const BehaviorReport& report, uint64_t va) {
    for (const auto& op : report.operations) if (op.instructionVA == va) return &op;
    return nullptr;
}
static const FunctionNameCandidate* candidateAt(const BehaviorReport& report, uint64_t va) {
    for (const auto& candidate : report.candidates) if (candidate.functionVA == va) return &candidate;
    return nullptr;
}

int main() {
    const auto R = OperandAccess::Read, W = OperandAccess::Write, RW = OperandAccess::ReadWrite;
    auto simple = function({block({ins(0x1000, "add", {mem("", 0x9000, RW), imm(1)}), ins(0x1001, "ret")})});
    auto result = AnalyzeBehaviorEvidence({simple}, Arch::X86, namedGlobal());
    CHECK(result.valid && result.complete && result.candidates.size() == 1);
    CHECK(result.candidates.empty() || result.candidates[0].suggestedName == "Ball_increment");
    CHECK(result.candidates.empty() || result.candidates[0].complete);
    simple.graph.blocks[0].insns[0].typedOperands[1] = imm(-1);
    result = AnalyzeBehaviorEvidence({simple}, Arch::X86, namedGlobal());
    CHECK(result.candidates.size() == 1 && result.candidates[0].suggestedName == "Ball_decrement");

    // Same-address/same-width load-arithmetic-store, versus another destination.
    auto rmw = function({block({ins(0x2000, "mov", {reg("eax", W), mem("", 0x9000, R)}),
        ins(0x2001, "add", {reg("eax", RW), imm(2)}),
        ins(0x2002, "mov", {mem("", 0x9000, W), reg("eax", R)}), ins(0x2003, "ret")})});
    result = AnalyzeBehaviorEvidence({rmw}, Arch::X86, namedGlobal());
    CHECK(operation(result, 0x2002) && operation(result, 0x2002)->kind == BehaviorOperationKind::Increment);
    rmw.graph.blocks[0].insns[2].typedOperands[0].displacement = 0x9010;
    result = AnalyzeBehaviorEvidence({rmw}, Arch::X86, namedGlobal(0x9010));
    CHECK(operation(result, 0x2002) && operation(result, 0x2002)->kind == BehaviorOperationKind::Set);
    CHECK(result.candidates.size() == 1 && result.candidates[0].suggestedName == "Ball_setter");

    // A supported operation cannot name the whole function when another write
    // has unresolved identity, or the operation budget omits the rest of it.
    auto broader = simple;
    auto opaqueWrite = mem("", 0x10, W); opaqueWrite.segmentRegister = "fs";
    broader.graph.blocks[0].insns.insert(broader.graph.blocks[0].insns.begin() + 1,
        ins(0x1002, "mov", {opaqueWrite, imm(1)}));
    result = AnalyzeBehaviorEvidence({broader}, Arch::X86, namedGlobal());
    CHECK(candidateAt(result, 0x1000) && !candidateAt(result, 0x1000)->complete &&
        candidateAt(result, 0x1000)->suggestedName == "Ball_handler");
    broader.graph.blocks[0].insns[1].typedOperands[0] = mem("", 0x9010, W);
    auto limited = namedGlobal(); limited.limits.maxOperations = 1;
    result = AnalyzeBehaviorEvidence({broader}, Arch::X86, limited);
    CHECK(candidateAt(result, 0x1000) && !candidateAt(result, 0x1000)->complete &&
        candidateAt(result, 0x1000)->suggestedName == "Ball_handler");

    // A signed delta argument is an adjuster, irrespective of one positive run.
    auto delta = function({block({ins(0x3000, "push", {reg("ebp", R)}),
        ins(0x3001, "mov", {reg("ebp", W), reg("esp", R)}),
        ins(0x3002, "mov", {reg("eax", W), mem("ebp", 8, R)}),
        ins(0x3003, "add", {mem("", 0x9000, RW), reg("eax", R)}), ins(0x3004, "ret")})});
    auto stack = AnalyzeX86StackCoordinates(delta.graph);
    bool argument = false;
    for (const auto& row : stack) if (row.instructionVA == 0x3002)
        for (const auto& coordinate : row.operands) argument |= coordinate.entryEspOffset == 4 && coordinate.incomingValue;
    CHECK(argument);
    result = AnalyzeBehaviorEvidence({delta}, Arch::X86, namedGlobal());
    CHECK(result.candidates.size() == 1 && result.candidates[0].suggestedName == "Ball_adjust");

    // The index is itself a proved object-field load. Predicate-to-literal
    // grounding supplies entity meaning; the executable's filename supplies none.
    auto indexed = function({block({ins(0x4000, "mov", {reg("esi", W), reg("ecx", R)}),
        ins(0x4001, "mov", {reg("eax", W), mem("esi", 0x18, R)}),
        ins(0x4002, "add", {mem("esi", 0x80, RW, "eax", 4), imm(1)}),
        ins(0x4003, "cmp", {mem("esi", 0x80, R, "eax", 4), imm(0)}), branch(0x4004, 0x4020)}, {1, 2}),
        block({ins(0x4010, "push", {imm(0xA000)}), ins(0x4011, "ret")}), block({ins(0x4020, "ret")})});
    BehaviorAnalysisOptions options;
    options.stringFor = [](uint64_t va) { return va == 0xA000 ? "ZenBall" : ""; };
    result = AnalyzeBehaviorEvidence({indexed}, Arch::X86, options);
    CHECK(result.subjects.size() == 1);
    CHECK(result.candidates.size() == 1 && result.candidates[0].suggestedName == "Zen_Ball_increment");
    CHECK(!result.operations.empty() && operation(result, 0x4002) && operation(result, 0x4002)->field.indices.size() == 1);
    // A different object at the same offset is not the named field.
    indexed.graph.blocks[0].insns[2].typedOperands[0].baseRegister = "edi";
    result = AnalyzeBehaviorEvidence({indexed}, Arch::X86, options);
    CHECK(!candidateAt(result, 0x4000) || candidateAt(result, 0x4000)->suggestedName != "Zen_Ball_increment");
    // If both branches can reference the same text, it does not identify a predicate.
    indexed.graph.blocks[2].succ = {1};
    result = AnalyzeBehaviorEvidence({indexed}, Arch::X86, options);
    CHECK(result.subjects.empty());

    // Signed versus unsigned extension of one byte does not identify the same
    // indexed element when its high bit is set.
    auto extension = function({block({ins(0x4100, "movsx", {reg("eax", W), mem("ecx", 0x18, R, "", 0, 8)}),
        ins(0x4101, "add", {mem("ecx", 0x80, RW, "eax", 4), imm(1)}),
        ins(0x4102, "movzx", {reg("edx", W), mem("ecx", 0x18, R, "", 0, 8)}),
        ins(0x4103, "cmp", {mem("ecx", 0x80, R, "edx", 4), imm(0)}), branch(0x4104, 0x4120)}, {1, 2}),
        block({ins(0x4110, "push", {imm(0xA000)}), ins(0x4111, "ret")}), block({ins(0x4120, "ret")})});
    result = AnalyzeBehaviorEvidence({extension}, Arch::X86, options);
    CHECK(operation(result, 0x4101) && operation(result, 0x4103) &&
        !(operation(result, 0x4101)->field == operation(result, 0x4103)->field));
    CHECK(!candidateAt(result, 0x4100) || candidateAt(result, 0x4100)->suggestedName != "Zen_Ball_increment");

    // Win64 pointer roots use full-width lifetimes, while the field remains 32 bits.
    auto native64 = function({block({ins(0x5000, "mov", {reg("rbx", W, 64), reg("rcx", R, 64)}),
        ins(0x5001, "mov", {mem("rbx", 0x40, W), imm(1)}),
        ins(0x5002, "cmp", {mem("rbx", 0x40, R), imm(0)}), branch(0x5003, 0x5020)}, {1, 2}),
        block({ins(0x5010, "lea", {reg("rdx", W, 64), mem("", 0xA000, R, "", 0, 64)}), ins(0x5011, "ret")}),
        block({ins(0x5020, "ret")})});
    result = AnalyzeBehaviorEvidence({native64}, Arch::X64, options);
    CHECK(result.subjects.size() == 1 && result.candidates.size() == 1);
    CHECK(result.candidates.empty() || result.candidates[0].suggestedName == "Zen_Ball_setter");

    // An exact unchanged incoming ECX call binding carries the subject between
    // functions. The calling routine remains broader than the observed mutation.
    auto status = function({block({ins(0x6000, "cmp", {mem("ecx", 0x44, R), imm(0)}), branch(0x6001, 0x6020)}, {1, 2}),
        block({ins(0x6010, "push", {imm(0xA000)}), ins(0x6011, "ret")}), block({ins(0x6020, "ret")})});
    auto caller = function({block({ins(0x7000, "add", {mem("ecx", 0x44, RW), imm(1)}), call(0x7001, 0x6000), ins(0x7002, "ret")})});
    result = AnalyzeBehaviorEvidence({status, caller}, Arch::X86, options);
    CHECK(candidateAt(result, 0x7000) && !candidateAt(result, 0x7000)->complete);
    auto ambiguous = function({block({ins(0x8000, "mov", {reg("ecx", W), reg("edx", R)}), call(0x8001, 0x6000), ins(0x8002, "ret")})});
    result = AnalyzeBehaviorEvidence({status, caller, ambiguous}, Arch::X86, options);
    CHECK(!candidateAt(result, 0x7000));

    // A complete callee that never writes ESI proves preservation from machine
    // effects. A pure consistent return also supplies an exact pointer origin.
    auto getter = function({block({ins(0xB000, "mov", {reg("eax", W), mem("ecx", 0x50, R)}), ins(0xB001, "ret")})});
    auto usesGetter = function({block({ins(0xC000, "mov", {reg("esi", W), reg("ecx", R)}), call(0xC001, 0xB000),
        ins(0xC002, "cmp", {mem("eax", 0x40, R), imm(0)}), branch(0xC003, 0xC020)}, {1, 2}),
        block({ins(0xC010, "push", {imm(0xA000)}), ins(0xC011, "ret")}), block({ins(0xC020, "ret")})});
    result = AnalyzeBehaviorEvidence({getter, usesGetter}, Arch::X86, options);
    CHECK(result.subjects.size() == 1 && result.subjects[0].field.root.find("load32(80+") != std::string::npos);
    CHECK(result.subjects.empty() || result.subjects[0].field.root.find("@c000:ecx;") != std::string::npos);
    auto unknownGetter = function({block({call(0xB000, 0xE000),
        ins(0xB001, "mov", {reg("eax", W), mem("ecx", 0x50, R)}), ins(0xB002, "ret")})});
    result = AnalyzeBehaviorEvidence({unknownGetter, usesGetter}, Arch::X86, options);
    CHECK(result.subjects.size() == 1 && result.subjects[0].field.root.find("opaque_") != std::string::npos);
    auto conflictingGetter = function({block({ins(0xB000, "cmp", {reg("ecx", R), imm(0)}), branch(0xB001, 0xB020)}, {1, 2}),
        block({ins(0xB010, "mov", {reg("eax", W), imm(1)}), ins(0xB011, "ret")}),
        block({ins(0xB020, "mov", {reg("eax", W), mem("ecx", 0x50, R)}), ins(0xB021, "ret")})});
    result = AnalyzeBehaviorEvidence({conflictingGetter, usesGetter}, Arch::X86, options);
    CHECK(result.subjects.size() == 1 && result.subjects[0].field.root.find("opaque_") != std::string::npos);
    // A CFG can be structurally complete while deliberately ending at an
    // external tail branch. The local return arm cannot summarize that exit.
    auto tailGetter = conflictingGetter;
    tailGetter.graph.blocks[1].insns[0].typedOperands[1] = mem("ecx", 0x50, R);
    auto tail = ins(0xB021, "jmp"); tail.flow.kind = FlowKind::UnconditionalBranch;
    tail.flow.directTargetValid = true; tail.flow.directTarget = 0xF000;
    tailGetter.graph.blocks[2].insns[1] = tail;
    result = AnalyzeBehaviorEvidence({tailGetter, usesGetter}, Arch::X86, options);
    CHECK(result.subjects.size() == 1 && result.subjects[0].field.root.find("opaque_") != std::string::npos);
    auto secondaryGetter = getter;
    secondaryGetter.graph.roots = {0xB000, 0xB001};
    result = AnalyzeBehaviorEvidence({secondaryGetter, usesGetter}, Arch::X86, options);
    CHECK(result.subjects.size() == 1 && result.subjects[0].field.root.find("opaque_") != std::string::npos);

    // A stack argument overwritten before its read is no longer the entry value.
    delta.graph.blocks[0].insns.insert(delta.graph.blocks[0].insns.begin() + 2,
        ins(0x3005, "mov", {mem("ebp", 8, W), imm(9)}));
    stack = AnalyzeX86StackCoordinates(delta.graph);
    argument = false;
    for (const auto& row : stack) if (row.instructionVA == 0x3002)
        for (const auto& coordinate : row.operands) argument |= coordinate.incomingValue;
    CHECK(!argument);

    // Production decoder metadata includes default DS/SS segment names and
    // implicit stack/register effects that the focused scripted cases omit.
    ZydisDisassembler decoder(Arch::X86);
    CHECK(decoder.ready());
    const uint8_t nativeBytes[] = {
        0x56, 0x8B,0xF1, 0x8B,0x46,0x18,
        0x83,0x84,0x86,0x80,0x00,0x00,0x00,0x01,
        0x83,0xBC,0x86,0x80,0x00,0x00,0x00,0x00,
        0x7E,0x08, 0x8D,0x15,0x00,0xA0,0x00,0x00,0x5E,0xC3,0x5E,0xC3
    };
    auto nativeGraph = BuildCFG(nativeBytes, sizeof(nativeBytes), 0x90000, decoder, 64);
    result = AnalyzeBehaviorEvidence({{nativeGraph}}, Arch::X86, options);
    CHECK(result.operations.size() >= 3 && result.subjects.size() == 1);
    CHECK(result.candidates.size() == 1 && result.candidates[0].suggestedName == "Zen_Ball_increment");
    const uint8_t threadBytes[] = {0x64,0x83,0x05,0x00,0x90,0x00,0x00,0x01,0xC3};
    result = AnalyzeBehaviorEvidence({{BuildCFG(threadBytes, sizeof(threadBytes), 0xA0000, decoder, 64)}}, Arch::X86, namedGlobal());
    CHECK(result.operations.empty() && result.candidates.empty());

    // Do not manufacture increment proof through an intervening write.
    rmw.graph.blocks[0].insns[2].typedOperands[0].displacement = 0x9000;
    rmw.graph.blocks[0].insns.insert(rmw.graph.blocks[0].insns.begin() + 2,
        ins(0x2005, "mov", {mem("", 0x9000, W), imm(7)}));
    result = AnalyzeBehaviorEvidence({rmw}, Arch::X86, namedGlobal());
    CHECK(operation(result, 0x2002) && operation(result, 0x2002)->kind == BehaviorOperationKind::Set);

    // Cancellation never publishes partial names, and limits are explicit.
    options.cancelled = [] { return true; };
    result = AnalyzeBehaviorEvidence({simple}, Arch::X86, options);
    CHECK(result.cancelled && result.candidates.empty());
    options = namedGlobal(); options.limits.maxInstructionsPerFunction = 1;
    result = AnalyzeBehaviorEvidence({simple}, Arch::X86, options);
    CHECK(result.valid && !result.complete && result.candidates.empty());
    CHECK(!AnalyzeBehaviorEvidence({simple}, Arch::ARM64).valid);
    std::printf("behavior_evidence_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
