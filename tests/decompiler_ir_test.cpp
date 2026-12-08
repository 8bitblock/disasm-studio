// Focused regression coverage for the public normalized decompiler IR,
// ARM/AArch64 typed lifting, and token/range output provenance.
#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Core/InstructionSemantics.h"
#include "Disasm/IDisassembler.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(condition) do { if (!(condition)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #condition); ++g_fail; } } while (0)

static TypedOperand reg(const char* name, uint16_t width, OperandAccess access) {
    TypedOperand operand;
    operand.kind = OperandKind::Register;
    operand.registerName = name;
    operand.widthBits = width;
    operand.access = access;
    return operand;
}

static TypedOperand imm(uint64_t value, uint16_t width = 32) {
    TypedOperand operand;
    operand.kind = OperandKind::Immediate;
    operand.immediate = value;
    operand.widthBits = width;
    operand.access = OperandAccess::Read;
    return operand;
}

static TypedOperand mem(const char* base, uint16_t width, OperandAccess access) {
    TypedOperand operand;
    operand.kind = OperandKind::Memory;
    operand.baseRegister = base;
    operand.widthBits = width;
    operand.access = access;
    return operand;
}

static Instruction typed(uint64_t address, const char* mnemonic,
                         std::vector<TypedOperand> operands) {
    Instruction instruction;
    instruction.address = address;
    instruction.length = 4;
    instruction.mnemonic = mnemonic;
    instruction.typedOperands = std::move(operands);
    return instruction;
}

static const DecompileIRValue* value(const DecompileIRFunction& function,
                                     DecompileIRValueId id) {
    if (!id || id > function.values.size()) return nullptr;
    return &function.values[id - 1];
}

static const DecompileIRRegisterBinding* binding(
        const DecompileIROperation& operation, const char* storage,
        bool requireWrite = false) {
    for (const DecompileIRRegisterBinding& candidate : operation.registers) {
        if (candidate.slice.storage == storage && (!requireWrite || candidate.writes))
            return &candidate;
    }
    return nullptr;
}

static bool hasValue(const std::vector<DecompileIRValueId>& values,
                     DecompileIRValueId expected) {
    return std::find(values.begin(), values.end(), expected) != values.end();
}

static bool hasOrigin(const std::vector<SourceOrigin>& origins, uint64_t address) {
    return std::any_of(origins.begin(), origins.end(), [&](const SourceOrigin& origin) {
        return origin.valid && origin.va == address;
    });
}

struct MockDisassembler : IDisassembler {
    std::unordered_map<uint64_t, Instruction> instructions;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "mock"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t address, Instruction& out) override {
        const auto found = instructions.find(address);
        if (found == instructions.end()) return false;
        out = found->second;
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t* data, size_t size,
                                         uint64_t address, size_t maximum) override {
        std::vector<Instruction> result;
        while (!maximum || result.size() < maximum) {
            Instruction instruction;
            if (!decodeOne(data, size, address, instruction) || !instruction.length) break;
            result.push_back(instruction);
            address += instruction.length;
        }
        return result;
    }
};

static Instruction textInstruction(uint64_t address, uint32_t length,
                                   const char* mnemonic, const char* operands = "") {
    Instruction instruction;
    instruction.address = address;
    instruction.length = length;
    instruction.mnemonic = mnemonic;
    instruction.operands = operands;
    return instruction;
}

static ControlFlowGraph build(const std::vector<Instruction>& instructions, size_t extraBytes = 16) {
    MockDisassembler disassembler;
    uint64_t begin = instructions.front().address;
    uint64_t end = begin;
    for (const Instruction& instruction : instructions) {
        disassembler.instructions[instruction.address] = instruction;
        begin = (std::min)(begin, instruction.address);
        end = (std::max)(end, instruction.address + instruction.length);
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(end - begin) + extraBytes, 0);
    return BuildCFG(bytes.data(), bytes.size(), begin, disassembler, 2000);
}

static void testArmTypedLift() {
    Instruction add = typed(0x1000, "add", {
        reg("w0", 32, OperandAccess::Write),
        reg("w1", 32, OperandAccess::Read),
        reg("w2", 32, OperandAccess::Read),
    });
    IntermediateOperation lifted = LiftInstructionSemantics(add, Arch::ARM64);
    CHECK(lifted.opcode == IntermediateOpcode::Add);
    CHECK(lifted.widthBits == 32);
    CHECK(lifted.operands[0].reg.storage == "x0");
    CHECK(lifted.operands[0].reg.zeroExtendsStorage);

    Instruction shift = typed(0x1004, "lsl", {
        reg("x3", 64, OperandAccess::Write),
        reg("x4", 64, OperandAccess::Read), imm(3, 8),
    });
    CHECK(LiftInstructionSemantics(shift, Arch::ARM64).opcode ==
          IntermediateOpcode::ShiftLeft);

    Instruction load = typed(0x1008, "ldr", {
        reg("x0", 64, OperandAccess::Write), mem("x1", 64, OperandAccess::Read),
    });
    lifted = LiftInstructionSemantics(load, Arch::ARM64);
    CHECK(lifted.opcode == IntermediateOpcode::Load && lifted.readsMemory);

    Instruction store = typed(0x100C, "str", {
        reg("x0", 64, OperandAccess::Read), mem("x1", 64, OperandAccess::Write),
    });
    lifted = LiftInstructionSemantics(store, Arch::ARM64);
    CHECK(lifted.opcode == IntermediateOpcode::Store && lifted.writesMemory);

    Instruction select = typed(0x1010, "csel", {
        reg("x0", 64, OperandAccess::Write), reg("x1", 64, OperandAccess::Read),
        reg("x2", 64, OperandAccess::Read),
    });
    select.flagsRead = SemanticFlagBit(SemanticFlag::Condition);
    lifted = LiftInstructionSemantics(select, Arch::ARM64);
    CHECK(lifted.opcode == IntermediateOpcode::Select);
    CHECK(lifted.conditionDependent && !lifted.predicated);

    Instruction conditional = typed(0x1014, "addeq", {
        reg("r0", 32, OperandAccess::Write), reg("r1", 32, OperandAccess::Read),
        reg("r2", 32, OperandAccess::Read),
    });
    conditional.flagsRead = SemanticFlagBit(SemanticFlag::Condition);
    lifted = LiftInstructionSemantics(conditional, Arch::ARM);
    CHECK(lifted.opcode == IntermediateOpcode::Add);
    CHECK(lifted.predicated && lifted.conditionDependent);

    Instruction armLoad = typed(0x1018, "ldrne", {
        reg("r0", 32, OperandAccess::Write), mem("r1", 32, OperandAccess::Read),
    });
    armLoad.flagsRead = SemanticFlagBit(SemanticFlag::Condition);
    lifted = LiftInstructionSemantics(armLoad, Arch::ARM);
    CHECK(lifted.opcode == IntermediateOpcode::Load && lifted.readsMemory);
    CHECK(lifted.predicated);

    Instruction unsupported = typed(0x101C, "rbit", {
        reg("x0", 64, OperandAccess::Write), reg("x1", 64, OperandAccess::Read),
    });
    CHECK(LiftInstructionSemantics(unsupported, Arch::ARM64).opcode ==
          IntermediateOpcode::Unknown);

    const RegisterSlice zero = DescribeRegisterSlice("wzr", 0, Arch::ARM64);
    CHECK(zero.storage == "xzr" && zero.widthBits == 32);
    CHECK(zero.constantZero && zero.discardWrites);
    CHECK(DescribeRegisterSlice("fp", 0, Arch::ARM64).storage == "x29");
    CHECK(DescribeRegisterSlice("lr", 0, Arch::ARM).storage == "r14");
}

static void testMergeLoopAndSlices() {
    ControlFlowGraph diamond;
    diamond.funcStart = 0x2000;
    diamond.roots = {0x2000};
    diamond.blocks.resize(4);
    diamond.blocks[0].start = 0x2000;
    diamond.blocks[0].succ = {1, 2};
    diamond.blocks[1].start = 0x2010;
    diamond.blocks[1].insns = {typed(0x2010, "mov", {
        reg("eax", 32, OperandAccess::Write), imm(1),
    })};
    diamond.blocks[1].succ = {3};
    diamond.blocks[2].start = 0x2020;
    diamond.blocks[2].insns = {typed(0x2020, "mov", {
        reg("eax", 32, OperandAccess::Write), imm(2),
    })};
    diamond.blocks[2].succ = {3};
    diamond.blocks[3].start = 0x2030;
    diamond.blocks[3].insns = {
        typed(0x2030, "add", {
            reg("eax", 32, OperandAccess::ReadWrite), imm(3),
        }),
        typed(0x2034, "mov", {
            reg("al", 8, OperandAccess::Write), imm(4, 8),
        }),
    };

    const DecompileIRFunction ir = BuildNormalizedDecompilerIR(
        diamond, {Arch::X64, DecompileABI::SysV64});
    CHECK(ir.blocks.size() == 4);
    const DecompileIRRegisterBinding* merged = binding(ir.blocks[3].operations[0], "rax", true);
    CHECK(merged != nullptr && merged->input != 0 && merged->output != 0);
    const DecompileIRValue* phi = merged ? value(ir, merged->input) : nullptr;
    CHECK(phi != nullptr && phi->kind == DecompileIRValueKind::Phi);
    CHECK(phi != nullptr && phi->phiInputs.size() == 2);
    if (phi) {
        CHECK(std::any_of(phi->phiInputs.begin(), phi->phiInputs.end(),
              [](const DecompileIRPhiInput& input) { return input.blockIndex == 1; }));
        CHECK(std::any_of(phi->phiInputs.begin(), phi->phiInputs.end(),
              [](const DecompileIRPhiInput& input) { return input.blockIndex == 2; }));
    }
    const DecompileIRRegisterBinding* partial = binding(ir.blocks[3].operations[1], "rax", true);
    CHECK(partial != nullptr && partial->preservesUnwrittenBits);
    CHECK(partial != nullptr && merged != nullptr && partial->input == merged->output);
    const DecompileIRValue* partialValue = partial ? value(ir, partial->output) : nullptr;
    CHECK(partialValue != nullptr && hasValue(partialValue->inputs, partial->input));

    ControlFlowGraph loop;
    loop.funcStart = 0x2100;
    loop.roots = {0x2100};
    loop.blocks.resize(3);
    loop.blocks[0].start = 0x2100;
    loop.blocks[0].insns = {typed(0x2100, "mov", {
        reg("eax", 32, OperandAccess::Write), imm(0),
    })};
    loop.blocks[0].succ = {1};
    loop.blocks[1].start = 0x2110;
    loop.blocks[1].insns = {typed(0x2110, "add", {
        reg("eax", 32, OperandAccess::ReadWrite), imm(1),
    })};
    loop.blocks[1].succ = {1, 2};
    loop.blocks[2].start = 0x2120;
    const DecompileIRFunction loopIR = BuildNormalizedDecompilerIR(loop);
    const DecompileIRRegisterBinding* loopUse = binding(loopIR.blocks[1].operations[0], "rax", true);
    const DecompileIRValue* loopPhi = loopUse ? value(loopIR, loopUse->input) : nullptr;
    CHECK(loopPhi != nullptr && loopPhi->kind == DecompileIRValueKind::Phi);
    CHECK(loopPhi != nullptr && loopPhi->phiInputs.size() == 2);
    if (loopPhi) {
        CHECK(std::any_of(loopPhi->phiInputs.begin(), loopPhi->phiInputs.end(),
              [](const DecompileIRPhiInput& input) { return input.blockIndex == 0; }));
        CHECK(std::any_of(loopPhi->phiInputs.begin(), loopPhi->phiInputs.end(),
              [](const DecompileIRPhiInput& input) { return input.blockIndex == 1; }));
    }
}

static void testPredicationMemoryFlagsAndBarriers() {
    ControlFlowGraph predicatedGraph;
    predicatedGraph.funcStart = 0x3000;
    predicatedGraph.roots = {0x3000};
    BasicBlock predicatedBlock;
    predicatedBlock.start = 0x3000;
    Instruction conditional = typed(0x3000, "addeq", {
        reg("r0", 32, OperandAccess::Write), reg("r1", 32, OperandAccess::Read),
        reg("r2", 32, OperandAccess::Read),
    });
    conditional.flagsRead = SemanticFlagBit(SemanticFlag::Condition);
    predicatedBlock.insns.push_back(conditional);
    predicatedGraph.blocks.push_back(predicatedBlock);
    const DecompileIRFunction predicatedIR = BuildNormalizedDecompilerIR(
        predicatedGraph, {Arch::ARM, DecompileABI::Unknown});
    const DecompileIROperation& predicated = predicatedIR.blocks[0].operations[0];
    const DecompileIRRegisterBinding* r0 = binding(predicated, "r0", true);
    CHECK(predicated.predicate != 0 && r0 != nullptr && r0->input != 0);
    CHECK(r0 != nullptr && r0->preservesUnwrittenBits);
    const DecompileIRValue* predicatedValue = r0 ? value(predicatedIR, r0->output) : nullptr;
    CHECK(predicatedValue != nullptr &&
          predicatedValue->kind == DecompileIRValueKind::Predicated);
    CHECK(predicatedValue != nullptr && hasValue(predicatedValue->inputs, r0->input));
    CHECK(predicatedValue != nullptr && hasValue(predicatedValue->inputs, predicated.predicate));

    ControlFlowGraph stateGraph;
    stateGraph.funcStart = 0x3100;
    stateGraph.roots = {0x3100};
    BasicBlock stateBlock;
    stateBlock.start = 0x3100;
    Instruction store = typed(0x3100, "str", {
        reg("x0", 64, OperandAccess::Read), mem("x1", 64, OperandAccess::Write),
    });
    Instruction load = typed(0x3104, "ldr", {
        reg("x2", 64, OperandAccess::Write), mem("x1", 64, OperandAccess::Read),
    });
    Instruction compare = typed(0x3108, "cmp", {
        reg("x2", 64, OperandAccess::Read), imm(0, 64),
    });
    compare.flagsWritten = SemanticFlagBit(SemanticFlag::Zero) |
                           SemanticFlagBit(SemanticFlag::Sign);
    Instruction select = typed(0x310C, "csel", {
        reg("x3", 64, OperandAccess::Write), reg("x4", 64, OperandAccess::Read),
        reg("x5", 64, OperandAccess::Read),
    });
    select.flagsRead = SemanticFlagBit(SemanticFlag::Condition);
    stateBlock.insns = {store, load, compare, select};
    stateGraph.blocks.push_back(stateBlock);
    const DecompileIRFunction states = BuildNormalizedDecompilerIR(
        stateGraph, {Arch::ARM64, DecompileABI::Unknown});
    const DecompileIROperation& storeIR = states.blocks[0].operations[0];
    const DecompileIROperation& loadIR = states.blocks[0].operations[1];
    const DecompileIROperation& compareIR = states.blocks[0].operations[2];
    const DecompileIROperation& selectIR = states.blocks[0].operations[3];
    CHECK(storeIR.memoryInput != 0 && storeIR.memoryOutput != 0);
    CHECK(loadIR.memoryInput == storeIR.memoryOutput && loadIR.memoryOutput == 0);
    CHECK(value(states, storeIR.memoryOutput)->kind == DecompileIRValueKind::MemoryVersion);
    CHECK(compareIR.flagsOutput != 0);
    CHECK(value(states, compareIR.flagsOutput)->kind == DecompileIRValueKind::FlagVersion);
    CHECK(selectIR.flagsInput == compareIR.flagsOutput);
    CHECK(selectIR.predicate == compareIR.flagsOutput);

    ControlFlowGraph barrierGraph;
    barrierGraph.funcStart = 0x3200;
    barrierGraph.roots = {0x3200};
    BasicBlock barrierBlock;
    barrierBlock.start = 0x3200;
    Instruction initialize = typed(0x3200, "mov", {
        reg("rax", 64, OperandAccess::Write), imm(1, 64),
    });
    Instruction call = textInstruction(0x3204, 5, "call", "0");
    call.isBranch = call.isCall = true;
    call.flow.kind = FlowKind::DirectCall;
    call.flow.directTargetValid = true;
    call.flow.directTarget = 0;
    Instruction after = typed(0x3209, "add", {
        reg("rax", 64, OperandAccess::ReadWrite), imm(1, 64),
    });
    Instruction unsupported = typed(0x320D, "rbit", {
        reg("rax", 64, OperandAccess::ReadWrite),
    });
    barrierBlock.insns = {initialize, call, after, unsupported};
    barrierGraph.blocks.push_back(barrierBlock);
    const DecompileIRFunction barriers = BuildNormalizedDecompilerIR(barrierGraph);
    const DecompileIROperation& callIR = barriers.blocks[0].operations[1];
    const DecompileIROperation& afterIR = barriers.blocks[0].operations[2];
    const DecompileIROperation& unsupportedIR = barriers.blocks[0].operations[3];
    CHECK(callIR.optimizationBarrier && callIR.directCalleeValid && callIR.directCallee == 0);
    const DecompileIRRegisterBinding* callRax = binding(callIR, "rax", true);
    const DecompileIRRegisterBinding* afterRax = binding(afterIR, "rax", true);
    CHECK(callRax != nullptr && value(barriers, callRax->output)->kind ==
          DecompileIRValueKind::Undefined);
    CHECK(callRax != nullptr && afterRax != nullptr && afterRax->input == callRax->output);
    CHECK(unsupportedIR.machine.opcode == IntermediateOpcode::Unknown);
    CHECK(unsupportedIR.optimizationBarrier);
}

static void testOutputProvenance() {
    // High-level temp coalescing retains both source instructions on the one
    // surviving statement and on each of its lexical token ranges.
    Instruction foldedMove = textInstruction(0x4000, 3, "mov", "rax, rcx");
    foldedMove.typedOperands = {
        reg("rax", 64, OperandAccess::Write), reg("rcx", 64, OperandAccess::Read),
    };
    Instruction foldedAdd = textInstruction(0x4003, 3, "add", "rax, rdx");
    foldedAdd.typedOperands = {
        reg("rax", 64, OperandAccess::ReadWrite), reg("rdx", 64, OperandAccess::Read),
    };
    Instruction foldedStore = textInstruction(0x4006, 3, "mov", "qword ptr [r8], rax");
    foldedStore.typedOperands = {
        mem("r8", 64, OperandAccess::Write), reg("rax", 64, OperandAccess::Read),
    };
    std::vector<Instruction> foldedInstructions = {
        foldedMove, foldedAdd, foldedStore,
    };
    Instruction foldedReturn = textInstruction(0x4009, 1, "ret");
    foldedReturn.isBranch = foldedReturn.isRet = true;
    foldedReturn.flow.kind = FlowKind::Return;
    foldedInstructions.push_back(foldedReturn);
    const DecompResult folded = DecompileWithMap(build(foldedInstructions));
    CHECK(folded.lineOriginSets.size() == folded.lineOrigins.size());
    bool sawFoldedLine = false;
    for (size_t line = 0; line < folded.lineOriginSets.size(); ++line) {
        if (!hasOrigin(folded.lineOriginSets[line], 0x4000) ||
            !hasOrigin(folded.lineOriginSets[line], 0x4003)) continue;
        sawFoldedLine = true;
        CHECK(std::any_of(folded.tokenRanges.begin(), folded.tokenRanges.end(),
              [&](const DecompileTokenRange& token) {
                  return token.line == line && hasOrigin(token.origins, 0x4000) &&
                         hasOrigin(token.origins, 0x4003);
              }));
    }
    CHECK(sawFoldedLine);
    if (!sawFoldedLine) {
        std::printf("--- folded output ---\n%s", folded.text.c_str());
        for (size_t line = 0; line < folded.lineOriginSets.size(); ++line) {
            std::printf("line %zu origins:", line);
            for (const SourceOrigin& origin : folded.lineOriginSets[line])
                std::printf(" %llX", static_cast<unsigned long long>(origin.va));
            std::printf("\n");
        }
    }

    // A direct call to VA zero remains validity-bearing and its exact callee
    // token/range survives the display-only Python lowering.
    Instruction call = textInstruction(0x5000, 5, "call", "0");
    call.isBranch = call.isCall = true;
    call.flow.kind = FlowKind::DirectCall;
    call.flow.directTargetValid = true;
    call.flow.directTarget = 0;
    Instruction ret = textInstruction(0x5005, 1, "ret");
    ret.isBranch = ret.isRet = true;
    ret.flow.kind = FlowKind::Return;
    DecompileOptions options;
    options.nameFor = [](uint64_t address) {
        return address == 0 ? std::string("ns::zero_callee") : std::string("caller");
    };
    const DecompResult c = DecompileWithMap(build({call, ret}), options);
    CHECK(c.normalizedIR != nullptr);
    CHECK(!c.calleeLinks.empty());
    for (const DecompileTokenRange& token : c.tokenRanges) {
        CHECK(token.byteLength != 0);
        CHECK(token.byteOffset <= c.text.size());
        CHECK(token.byteLength <= c.text.size() - token.byteOffset);
    }
    if (!c.calleeLinks.empty()) {
        const DecompileCalleeLink& link = c.calleeLinks.front();
        CHECK(link.targetValid && link.target == 0);
        CHECK(link.callSite.valid && link.callSite.va == 0x5000);
        CHECK(c.text.substr(link.byteOffset, link.byteLength) == "ns::zero_callee");
    }
    CHECK(std::none_of(c.calleeLinks.begin(), c.calleeLinks.end(),
          [&](const DecompileCalleeLink& link) {
              return link.byteOffset + link.byteLength > c.text.size();
          }));

    const DecompResult python = DecompileToPython(c);
    CHECK(python.normalizedIR == c.normalizedIR);
    CHECK(!python.calleeLinks.empty());
    if (!python.calleeLinks.empty()) {
        const DecompileCalleeLink& link = python.calleeLinks.front();
        CHECK(link.targetValid && link.target == 0);
        CHECK(link.callSite.valid && link.callSite.va == 0x5000);
        CHECK(python.text.substr(link.byteOffset, link.byteLength) == "ns.zero_callee");
    }
    CHECK(std::any_of(python.tokenRanges.begin(), python.tokenRanges.end(),
          [](const DecompileTokenRange& token) {
              return token.kind == DecompileTokenKind::Callee &&
                     hasOrigin(token.origins, 0x5000);
          }));

    // A real direct callee remains the link target when a display-width helper
    // is nested inside its argument list. Target validity is separate from the
    // numeric value, so this also exercises an exact direct target at VA zero.
    ControlFlowGraph helperGraph;
    helperGraph.funcStart = 0x6000;
    helperGraph.roots = {0x6000};
    BasicBlock helperBlock;
    helperBlock.start = 0x6000;
    Instruction helperCall = textInstruction(0x6000, 5, "call", "0");
    helperCall.isBranch = helperCall.isCall = true;
    helperCall.flow.kind = FlowKind::DirectCall;
    helperCall.flow.directTargetValid = true;
    helperCall.flow.directTarget = 0;
    helperBlock.insns.push_back(helperCall);
    helperGraph.blocks.push_back(helperBlock);

    DecompResult nestedHelper;
    nestedHelper.text = "int helper_case(a)\n{\n    value = callee(u32(a));\n    return value;\n}\n";
    nestedHelper.lineVA = {0, 0, 0x6000, 0x6005, 0};
    nestedHelper.lineOrigins.resize(5);
    nestedHelper.lineOrigins[2] = {0x6000, true,
                                   SourceOriginGranularity::Instruction};
    nestedHelper.lineOriginSets.resize(5);
    nestedHelper.lineOriginSets[2].push_back(nestedHelper.lineOrigins[2]);
    RebuildDecompileProvenance(nestedHelper, &helperGraph,
        [](uint64_t target) { return target == 0 ? std::string("callee")
                                                 : std::string(); });
    CHECK(nestedHelper.calleeLinks.size() == 1);
    if (nestedHelper.calleeLinks.size() == 1) {
        const DecompileCalleeLink& link = nestedHelper.calleeLinks.front();
        CHECK(link.targetValid && link.target == 0);
        CHECK(nestedHelper.text.substr(link.byteOffset, link.byteLength) == "callee");
        CHECK(link.displayName == "callee");
    }
    const DecompResult nestedHelperPython = DecompileToPython(nestedHelper);
    CHECK(nestedHelperPython.calleeLinks.size() == 1);
    if (nestedHelperPython.calleeLinks.size() == 1) {
        const DecompileCalleeLink& link = nestedHelperPython.calleeLinks.front();
        CHECK(link.targetValid && link.target == 0);
        CHECK(nestedHelperPython.text.substr(link.byteOffset, link.byteLength) == "callee");
    }

    // Once structural/data-flow rewriting merges several calls onto one line,
    // every token intentionally carries the same union of origins. Relink each
    // target by its lexical direct-call identity, including true nesting and a
    // qualified name that changes spelling in Python.
    ControlFlowGraph mergedGraph;
    mergedGraph.funcStart = 0x6100;
    mergedGraph.roots = {0x6100};
    BasicBlock mergedBlock;
    mergedBlock.start = 0x6100;
    const auto addDirectCall = [&](uint64_t address, uint64_t target) {
        Instruction instruction = textInstruction(address, 5, "call", "0");
        instruction.isBranch = instruction.isCall = true;
        instruction.flow.kind = FlowKind::DirectCall;
        instruction.flow.directTargetValid = true;
        instruction.flow.directTarget = target;
        mergedBlock.insns.push_back(std::move(instruction));
    };
    addDirectCall(0x6100, 0x7000);
    addDirectCall(0x6105, 0x7010);
    addDirectCall(0x610A, 0x7020);
    mergedGraph.blocks.push_back(std::move(mergedBlock));

    DecompResult mergedCalls;
    mergedCalls.text = "int merged(a, b)\n{\n"
                       "    value = outer(inner(a)) + ns::second(s16(b));\n"
                       "    return value;\n}\n";
    mergedCalls.lineVA = {0, 0, 0x6100, 0x610F, 0};
    mergedCalls.lineOrigins.resize(5);
    mergedCalls.lineOrigins[2] = {0x6100, true,
                                  SourceOriginGranularity::Instruction};
    mergedCalls.lineOriginSets.resize(5);
    mergedCalls.lineOriginSets[2] = {
        {0x6100, true, SourceOriginGranularity::Instruction},
        {0x6105, true, SourceOriginGranularity::Instruction},
        {0x610A, true, SourceOriginGranularity::Instruction},
    };
    const auto mergedName = [](uint64_t target) {
        if (target == 0x7000) return std::string("inner");
        if (target == 0x7010) return std::string("outer");
        if (target == 0x7020) return std::string("ns::second");
        return std::string();
    };
    RebuildDecompileProvenance(mergedCalls, &mergedGraph, mergedName);
    CHECK(mergedCalls.calleeLinks.size() == 3);
    const auto linkedAs = [](const DecompResult& result, uint64_t target,
                             const char* spelling) {
        return std::any_of(result.calleeLinks.begin(), result.calleeLinks.end(),
            [&](const DecompileCalleeLink& link) {
                return link.targetValid && link.target == target &&
                       result.text.substr(link.byteOffset, link.byteLength) == spelling;
            });
    };
    CHECK(linkedAs(mergedCalls, 0x7000, "inner"));
    CHECK(linkedAs(mergedCalls, 0x7010, "outer"));
    CHECK(linkedAs(mergedCalls, 0x7020, "ns::second"));

    const DecompResult mergedPython = DecompileToPython(mergedCalls);
    CHECK(mergedPython.calleeLinks.size() == 3);
    CHECK(linkedAs(mergedPython, 0x7000, "inner"));
    CHECK(linkedAs(mergedPython, 0x7010, "outer"));
    CHECK(linkedAs(mergedPython, 0x7020, "ns.second"));
}

static void testGuidedValueIdentity() {
    Instruction ret = typed(0x800C, "ret", {});
    ret.flow.kind = FlowKind::Return;
    ret.isRet = true;
    ret.registersRead = {"rsp"};
    auto graph = build({
        typed(0x8000, "mov", { reg("eax", 32, OperandAccess::Write), mem("rcx", 32, OperandAccess::Read) }),
        typed(0x8004, "add", { reg("eax", 32, OperandAccess::ReadWrite), imm(100) }),
        typed(0x8008, "mov", { mem("rdx", 32, OperandAccess::Write), reg("eax", 32, OperandAccess::Read) }),
        ret
    }, 0);
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    options.representation = DecompileRepresentationLevel::Mid;
    DecompResult result = DecompileWithMap(graph, options);
    CHECK(result.instructions.size() == 4);
    const auto named = std::find_if(result.values.begin(), result.values.end(), [](const auto& info) {
        return info.anchor.definitionVA == 0x8000 && info.anchor.storage == "rax";
    });
    CHECK(named != result.values.end());
    if (named == result.values.end()) return;
    CHECK(named->aliasEligible);
    const ValueAnnotation annotation{named->anchor, "health"};
    const uint32_t namedId = named->id;
    const auto original = result.text;
    CHECK(ApplyDecompileValueAnnotations(result, {annotation}));
    CHECK(result.text.find("health") != std::string::npos);
    // The general writer keeps the architectural return-width mask. The alias
    // must own the exact return read, not merely appear elsewhere in the text.
    const auto checkNamedReturn = [&](const DecompResult& output) {
        CHECK(output.generalPresentation && output.outputTokensOwned);
        const auto token = std::find_if(output.tokenRanges.begin(), output.tokenRanges.end(),
            [&](const auto& candidate) {
                if (output.text.substr(candidate.byteOffset, candidate.byteLength) != "health" ||
                    candidate.values.size() != 1) return false;
                const size_t previous = output.text.rfind('\n', candidate.byteOffset);
                const size_t begin = previous == std::string::npos ? 0 : previous + 1;
                const auto prefix = output.text.substr(begin, candidate.byteOffset - begin);
                return prefix.find("return ") != std::string::npos;
            });
        CHECK(token != output.tokenRanges.end());
        if (token == output.tokenRanges.end()) return;
        const auto& binding = token->values.front();
        CHECK(binding.valueId == namedId && binding.irValue && binding.reads && !binding.writes);
        CHECK(hasOrigin(token->origins, 0x800C));
        const size_t suffix = token->byteOffset + token->byteLength;
        CHECK(output.text.compare(suffix, std::string(" & 18446744073709551615").size(),
                                  " & 18446744073709551615") == 0);
    };
    checkNamedReturn(result);
    CHECK(std::any_of(result.tokenRanges.begin(), result.tokenRanges.end(), [&](const auto& token) {
        return result.text.substr(token.byteOffset, token.byteLength) == "health" && token.values.size() == 1;
    }));
    const auto python = DecompileToPython(result);
    checkNamedReturn(python);
    CHECK(std::any_of(python.tokenRanges.begin(), python.tokenRanges.end(), [&](const auto& token) {
        return python.text.substr(token.byteOffset, token.byteLength) == "health" && token.values.size() == 1;
    }));
    CHECK(ApplyDecompileValueAnnotations(result, {}));
    CHECK(result.text == original);
    auto prototypeOptions=options;prototypeOptions.representation=DecompileRepresentationLevel::High;
    prototypeOptions.signature="uint32_t __fastcall guided_values(uint32_t *source, uint32_t *destination)";
    const auto withPointers=DecompileWithMap(graph,prototypeOptions);
    CHECK(std::any_of(withPointers.values.begin(),withPointers.values.end(),[](const auto& v){return v.storage.storage=="rax"&&v.aliasEligible;}));
    auto missingEffects=graph;
    for(auto& block:missingEffects.blocks)for(auto& instruction:block.insns)if(instruction.isRet)instruction.registersRead.clear();
    const auto conservative=DecompileWithMap(missingEffects,prototypeOptions);
    CHECK(std::none_of(conservative.values.begin(),conservative.values.end(),[](const auto& v){return v.storage.storage=="rax"&&v.aliasEligible;}));
    // Two independently loaded RAX values retain separate names and aliases.
    Instruction secondReturn = ret; secondReturn.address = 0x8020;
    auto reuse = build({
        typed(0x8000, "mov", {reg("eax",32,OperandAccess::Write), mem("rcx",32,OperandAccess::Read)}),
        typed(0x8004, "add", {reg("eax",32,OperandAccess::ReadWrite),imm(100)}),
        typed(0x8008, "mov", {mem("rdx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),
        typed(0x800C, "mov", {reg("ebx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),
        typed(0x8010, "mov", {reg("eax",32,OperandAccess::Write),mem("r8",32,OperandAccess::Read)}),
        typed(0x8014, "add", {reg("eax",32,OperandAccess::ReadWrite),imm(1000)}),
        typed(0x8018, "mov", {mem("r9",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),
        typed(0x801C, "add", {reg("eax",32,OperandAccess::ReadWrite),reg("ebx",32,OperandAccess::Read)}),
        secondReturn
    }, 0);
    auto reused = DecompileWithMap(reuse, options);
    const DecompileValueInfo* firstValue = nullptr;
    const DecompileValueInfo* secondValue = nullptr;
    for (const auto& info : reused.values) {
        if (info.anchor.storage != "rax") continue;
        if (info.anchor.definitionVA == 0x8000) firstValue = &info;
        if (info.anchor.definitionVA == 0x8010) secondValue = &info;
    }
    CHECK(firstValue && secondValue);
    if (firstValue && secondValue) {
        CHECK(firstValue->id != secondValue->id);
        // If both values remain explicit after propagation, their neutral
        // spellings must differ; a fully folded value is intentionally unnamed.
        if (firstValue->aliasEligible && secondValue->aliasEligible)
            CHECK(firstValue->displayName != secondValue->displayName);
        const auto copied=std::find_if(reused.values.begin(),reused.values.end(),[](const auto& v){return v.anchor.storage=="rbx"&&v.anchor.definitionVA==0x800C;});
        CHECK(copied!=reused.values.end());
        if(copied!=reused.values.end()) {
            CHECK(std::find(copied->inputValues.begin(),copied->inputValues.end(),firstValue->id)!=copied->inputValues.end());
            CHECK(hasOrigin(copied->inputOrigins,0x8000));
            CHECK(copied->id!=firstValue->id);
        }
    }
    auto stale = annotation; ++stale.anchor.fingerprint;
    CHECK(!ApplyDecompileValueAnnotations(result, {stale}));
    CHECK(result.text == original);
    if (g_fail) std::printf("--- guidance output ---\n%s\n", original.c_str());
}

static void testPrototypeLifetimeBinding() {
    Instruction ret = typed(0x9008, "ret", {});
    ret.isRet = true; ret.flow.kind = FlowKind::Return; ret.registersRead = {"rsp"};
    const auto graph = build({
        typed(0x9000, "mov", {reg("eax",32,OperandAccess::Write),reg("ecx",32,OperandAccess::Read)}),
        typed(0x9004, "add", {reg("eax",32,OperandAccess::ReadWrite),imm(100)}), ret
    }, 0);
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    options.signature = "int update_health(int health)";
    const auto result = DecompileWithMap(graph, options);
    CHECK(result.text.find("int update_health(int health)") != std::string::npos);
    CHECK(result.text.find("    int health;") == std::string::npos);
    CHECK(result.text.find("a1") == std::string::npos);
    CHECK(std::any_of(result.values.begin(),result.values.end(),[](const auto& value) {
        return value.knownNamed && value.displayName == "health" &&
               value.anchor.kind == ValueAnchorKind::EntryParameter;
    }));
    const auto python = DecompileToPython(result);
    CHECK(python.text.find("health") != std::string::npos && python.text.find("a1") == std::string::npos);
    options.signature="int update_health(int v1)";
    const auto collision=DecompileWithMap(graph,options);
    for(const auto& token:collision.tokenRanges) if(collision.text.substr(token.byteOffset,token.byteLength)=="v1"&&token.values.size()==1)
        CHECK(collision.values[token.values.front().valueId-1].anchor.storage=="rcx");
    auto pointer=graph;
    for(auto& block:pointer.blocks) for(auto& instruction:block.insns) if(instruction.address==0x9000) {
        auto operand=mem("rcx",32,OperandAccess::Read); operand.displacement=4; operand.displacementValid=true;
        instruction.typedOperands[1]=operand;
    }
    options.signature="int update_health(int* values)";
    const auto pointerResult=DecompileWithMap(pointer,options);
    CHECK(pointerResult.text.find("uintptr_t values_address = (uintptr_t)values;")!=std::string::npos);
    CHECK(pointerResult.text.find("values_address + 4")!=std::string::npos);
    CHECK(pointerResult.text.find("values + 4")==std::string::npos);
    const auto pointerPython=DecompileToPython(pointerResult);
    CHECK(pointerPython.text.find("values_address = values")!=std::string::npos);
    if (g_fail) std::printf("--- prototype output ---\n%s\n",result.text.c_str());
}

static void testGuidanceGuardsAndBranches() {
    auto branch = [](uint64_t address, const char* mnemonic, uint64_t target) {
        Instruction instruction = typed(address, mnemonic, {imm(target,64)});
        instruction.isBranch = true; instruction.flow.kind = FlowKind::ConditionalBranch;
        instruction.flow.directTargetValid = true; instruction.flow.directTarget = target;
        instruction.flagsRead = SemanticFlagBit(SemanticFlag::Zero);
        return instruction;
    };
    auto ret = [](uint64_t address) {
        Instruction instruction = typed(address,"ret",{});
        instruction.isRet=true; instruction.flow.kind=FlowKind::Return; instruction.registersRead={"rsp"};
        return instruction;
    };
    auto graph = build({
        typed(0xA000,"cmp",{reg("ecx",32,OperandAccess::Read),imm(0)}),
        branch(0xA004,"jne",0xA014),
        typed(0xA008,"cmp",{reg("edx",32,OperandAccess::Read),imm(100)}),
        branch(0xA00C,"jne",0xA014),
        ret(0xA010),
        typed(0xA014,"mov",{mem("r8",32,OperandAccess::Write),imm(1)}),
        ret(0xA018)
    },0);
    DecompileOptions options; options.target={Arch::X64,DecompileABI::Win64};
    const auto result=DecompileWithMap(graph,options);
    CHECK(result.text.find(" || ")!=std::string::npos);
    CHECK(result.branchExplanations.size()==2);
    CHECK(result.branchExplanations.front().resolved && result.branchExplanations.front().producerVA==0xA000);
    CHECK(result.branchExplanations.front().summary.find("does not equal")!=std::string::npos);
    CHECK(std::any_of(result.lineOriginSets.begin(),result.lineOriginSets.end(),[](const auto& origins) {
        return hasOrigin(origins,0xA004)&&hasOrigin(origins,0xA00C);
    }));
    const auto python=DecompileToPython(result);
    CHECK(python.text.find(" or ")!=std::string::npos);
    const auto conjunction=build({
        typed(0xA100,"cmp",{reg("ecx",32,OperandAccess::Read),imm(0)}),branch(0xA104,"je",0xA114),
        typed(0xA108,"cmp",{reg("edx",32,OperandAccess::Read),imm(100)}),branch(0xA10C,"je",0xA114),
        typed(0xA110,"mov",{mem("r8",32,OperandAccess::Write),imm(1)}),ret(0xA114)
    },0);
    const auto andResult=DecompileWithMap(conjunction,options);
    CHECK(andResult.text.find(" && ")!=std::string::npos);
    CHECK(DecompileToPython(andResult).text.find(" and ")!=std::string::npos);
    auto exitJump=typed(0xA214,"jmp",{imm(0xA224,64)}); exitJump.isBranch=true; exitJump.flow.kind=FlowKind::UnconditionalBranch; exitJump.flow.directTargetValid=true; exitJump.flow.directTarget=0xA224;
    const auto elseIf=build({
        typed(0xA200,"cmp",{reg("ecx",32,OperandAccess::Read),imm(0)}),branch(0xA204,"jne",0xA218),
        typed(0xA208,"cmp",{reg("edx",32,OperandAccess::Read),imm(100)}),branch(0xA20C,"je",0xA224),
        typed(0xA210,"mov",{mem("r9",32,OperandAccess::Write),imm(2)}),exitJump,
        typed(0xA218,"mov",{mem("r8",32,OperandAccess::Write),imm(1)}),typed(0xA21C,"nop",{}),typed(0xA220,"nop",{}),ret(0xA224)
    },0);
    const auto elseIfResult=DecompileWithMap(elseIf,options);
    const auto elseIfPython=DecompileToPython(elseIfResult);
    CHECK(elseIfResult.text.find("else if (")!=std::string::npos);
    CHECK(elseIfPython.text.find("elif ")!=std::string::npos);
    CHECK(elseIfPython.text.find("else if")==std::string::npos);
    if(g_fail)std::printf("--- else if ---\n%s\n--- elif ---\n%s\n",elseIfResult.text.c_str(),elseIfPython.text.c_str());
    CHECK(std::any_of(elseIfPython.lineOriginSets.begin(),elseIfPython.lineOriginSets.end(),[](const auto& origins){return hasOrigin(origins,0xA20C);}));
    // A side effect before the second test prevents decision folding.
    auto effectful=graph;
    for(auto& block:effectful.blocks) if(block.start==0xA008) {
        auto effect=typed(0xA006,"mov",{mem("r9",32,OperandAccess::Write),imm(9)});
        block.insns.insert(block.insns.begin(),effect); ++block.transferIndex;
    }
    const auto guarded=DecompileWithMap(effectful,options);
    CHECK(guarded.text.find(" || ")==std::string::npos);
    size_t polls=0;
    options.cancelled=[&](){return ++polls>=5;};
    const auto cancelled=DecompileWithMap(graph,options);
    CHECK(!cancelled.complete && cancelled.incompleteReason.find("cancelled")!=std::string::npos);
    CHECK(cancelled.values.empty());
    options.cancelled={}; options.guidanceBudget=0;
    const auto bounded=DecompileWithMap(graph,options);
    CHECK(std::none_of(bounded.values.begin(),bounded.values.end(),[](const auto& value){return value.aliasEligible;}));
    if(g_fail)std::printf("--- compound ---\n%s\n--- guarded ---\n%s\n",result.text.c_str(),guarded.text.c_str());
}

static void testNamingTrustBoundaries() {
    auto ret = [](uint64_t address) { auto i=typed(address,"ret",{}); i.isRet=true; i.flow.kind=FlowKind::Return; i.registersRead={"rsp"}; return i; };
    auto jump = [](uint64_t address, uint64_t target, bool conditional) {
        auto i=typed(address,conditional?"jne":"jmp",{imm(target,64)}); i.isBranch=true;
        i.flow.kind=conditional?FlowKind::ConditionalBranch:FlowKind::UnconditionalBranch;
        i.flow.directTargetValid=true; i.flow.directTarget=target;
        if(conditional)i.flagsRead=SemanticFlagBit(SemanticFlag::Zero); return i;
    };
    DecompileOptions options; options.target={Arch::X64,DecompileABI::Win64}; options.representation=DecompileRepresentationLevel::Mid;
    const auto diamond=build({
        typed(0xB000,"cmp",{reg("ecx",32,OperandAccess::Read),imm(0)}),jump(0xB004,0xB010,true),
        typed(0xB008,"mov",{reg("eax",32,OperandAccess::Write),mem("rdx",32,OperandAccess::Read)}),jump(0xB00C,0xB014,false),
        typed(0xB010,"mov",{reg("eax",32,OperandAccess::Write),mem("r8",32,OperandAccess::Read)}),ret(0xB014)
    },0);
    auto joined=DecompileWithMap(diamond,options);
    for(const auto& info:joined.values) if(info.anchor.storage=="rax") CHECK(!info.aliasEligible);
    CHECK(joined.text.find("v1_2")==std::string::npos);
    for(const char* partial:{"al","ah"}) {
        auto graph=build({
            typed(0xC000,"mov",{reg("eax",32,OperandAccess::Write),mem("rcx",32,OperandAccess::Read)}),
            typed(0xC004,"mov",{reg(partial,8,OperandAccess::Write),imm(7,8)}),
            typed(0xC008,"mov",{mem("rdx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),
            typed(0xC00C,"mov",{reg("eax",32,OperandAccess::Write),mem("r8",32,OperandAccess::Read)}),
            typed(0xC010,"add",{reg("eax",32,OperandAccess::ReadWrite),imm(100)}),
            typed(0xC014,"mov",{mem("r9",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),ret(0xC018)
        },0);
        auto result=DecompileWithMap(graph,options);
        for(const auto& info:result.values) if(info.anchor.storage=="rax" && info.anchor.definitionVA==0xC000) CHECK(!info.aliasEligible);
        CHECK(std::any_of(result.values.begin(),result.values.end(),[](const auto& v){return v.anchor.storage=="rax"&&v.anchor.definitionVA==0xC00C&&v.aliasEligible;}));
        graph.complete=false; graph.incompleteReason="clipped test";
        auto incomplete=DecompileWithMap(graph,options);
        CHECK(std::none_of(incomplete.values.begin(),incomplete.values.end(),[](const auto& v){return v.aliasEligible;}));
    }
    const auto graph=build({typed(0xD000,"mov",{reg("eax",32,OperandAccess::Write),mem("rcx",32,OperandAccess::Read)}),
        typed(0xD004,"add",{reg("eax",32,OperandAccess::ReadWrite),imm(100)}),
        typed(0xD008,"mov",{mem("rdx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),ret(0xD00C)},0);
    options.nameFor=[](uint64_t){return std::string("existing_function");};
    auto result=DecompileWithMap(graph,options);
    auto named=std::find_if(result.values.begin(),result.values.end(),[](const auto& v){return v.aliasEligible&&v.anchor.storage=="rax";});
    CHECK(named!=result.values.end());
    if(named!=result.values.end()) {
        const auto original=result.text; const auto anchor=named->anchor;
        CHECK(result.generalPresentation && result.outputTokensOwned);
        CHECK(!ApplyDecompileValueAnnotations(result,{{anchor,"existing_function"}})); CHECK(result.text==original);
    }
    // These appended lexical names exercise the compatibility ownership seam.
    // Typed writers retain their immutable model and never infer new authority
    // from caller-authored display text.
    auto compatibilityOptions=options;
    compatibilityOptions.representation=DecompileRepresentationLevel::LegacyOptions;
    auto compatibility=DecompileWithMap(graph,compatibilityOptions);
    CHECK(!compatibility.presentation && !compatibility.generalPresentation && !compatibility.outputTokensOwned);
    auto compatibilityValue=std::find_if(compatibility.values.begin(),compatibility.values.end(),
        [](const auto& v){return v.aliasEligible&&v.anchor.storage=="rax";});
    CHECK(compatibilityValue!=compatibility.values.end());
    if(compatibilityValue!=compatibility.values.end()) {
        const auto anchor=compatibilityValue->anchor;
        compatibility.text+="\nexternal_call();\nobject.field_name;\n"; compatibility.lineVA.insert(compatibility.lineVA.end(),3,0); compatibility.lineOrigins.insert(compatibility.lineOrigins.end(),3,{}); compatibility.lineOriginSets.insert(compatibility.lineOriginSets.end(),3,{});
        RebuildDecompileProvenance(compatibility); const auto collisionText=compatibility.text;
        CHECK(!ApplyDecompileValueAnnotations(compatibility,{{anchor,"external_call"}})); CHECK(compatibility.text==collisionText);
        CHECK(!ApplyDecompileValueAnnotations(compatibility,{{anchor,"field_name"}})); CHECK(compatibility.text==collisionText);
    }
    if(g_fail)std::printf("--- phi join ---\n%s\n",joined.text.c_str());
}

static void testGuidanceRetainedSize() {
    DecompResult result; result.values.resize(1);
    size_t before=EstimateDecompileResultBytes(result);
    result.values[0].namingEvidence.reserve(8192);
    result.values[0].inputValues.reserve(1024);
    result.values[0].inputOrigins.reserve(1024);
    CHECK(EstimateDecompileResultBytes(result)>=before+8192+1024*sizeof(uint32_t)+1024*sizeof(SourceOrigin));
    auto ir=std::make_shared<DecompileIRFunction>(); ir->blocks.resize(1); ir->blocks[0].operations.resize(1); ir->blocks[0].operations[0].machine.operands.resize(1);
    result.normalizedIR=ir; before=EstimateDecompileResultBytes(result);
    ir->blocks[0].operations[0].machine.operands[0].decoded.baseRegister.reserve(8192);
    CHECK(EstimateDecompileResultBytes(result)>=before+8192);
    before=EstimateDecompileResultBytes(result); result.unannotated=std::make_shared<const DecompResult>(result);
    CHECK(EstimateDecompileResultBytes(result)>=before+EstimateDecompileResultBytes(*result.unannotated));
}

static void testExactTypeFieldNames() {
    auto absolute=[](uint16_t width,OperandAccess access) { auto operand=mem("",width,access); operand.displacement=0x2000; operand.displacementValid=true; return operand; };
    auto ret=typed(0xE00C,"ret",{}); ret.isRet=true; ret.flow.kind=FlowKind::Return; ret.registersRead={"rsp"};
    const auto graph=build({
        typed(0xE000,"mov",{reg("eax",32,OperandAccess::Write),absolute(32,OperandAccess::Read)}),
        typed(0xE004,"add",{reg("eax",32,OperandAccess::ReadWrite),imm(100)}),
        typed(0xE008,"mov",{absolute(32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),ret
    },0);
    auto types=std::make_shared<TypeRegistry>();
    TypeDefinition scalar; scalar.id=1; scalar.name="Scalar"; scalar.kind=TypeKind::Integer; scalar.sizeBytes=4;
    TypeDefinition record; record.id=2; record.name="Actor"; record.kind=TypeKind::Structure; record.sizeBytes=4; record.fields.push_back({1,"health",1,0});
    types->types={scalar,record}; types->applications.push_back({0x2000,2,"actor"});
    auto bindings=std::make_shared<DecompileBindingContext>(); bindings->types=types;
    DecompileOptions options; options.target={Arch::X64,DecompileABI::Win64}; options.bindings=bindings;
    const auto named=DecompileWithMap(graph,options);
    CHECK(named.text.find("actor.health")!=std::string::npos);
    auto wrongWidth=graph;
    for(auto& block:wrongWidth.blocks) for(auto& instruction:block.insns) for(auto& operand:instruction.typedOperands) if(operand.kind==OperandKind::Memory) operand.widthBits=64;
    CHECK(DecompileWithMap(wrongWidth,options).text.find("actor.health")==std::string::npos);
    for(const auto kind:{TypeKind::Float,TypeKind::Pointer,TypeKind::Array}) {
        types->types[0].kind=kind;
        CHECK(DecompileWithMap(graph,options).text.find("actor.health")==std::string::npos);
    }
    if(g_fail)std::printf("--- exact field ---\n%s\n",named.text.c_str());
}

static void testX86StackPrototypeNames() {
    auto stack=[](const char* base,int64_t offset,uint16_t width=32,OperandAccess access=OperandAccess::Read) {
        auto operand=mem(base,width,access); operand.displacement=offset; operand.displacementValid=true; return operand;
    };
    auto ret=[](uint64_t address) {auto i=typed(address,"ret",{});i.isRet=true;i.flow.kind=FlowKind::Return;i.registersRead={"esp"};return i;};
    auto body=[](const DecompResult& result) {const auto at=result.text.find("\n{");return at==std::string::npos?result.text:result.text.substr(at);};
    DecompileOptions options;options.target={Arch::X86,DecompileABI::X86Cdecl};options.signature="int read_health(int ignored, int health)";
    const auto sparse=build({typed(0xF000,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",8)}),ret(0xF004)},0);
    const auto sparseResult=DecompileWithMap(sparse,options);
    CHECK(body(sparseResult).find("return health;")!=std::string::npos);
    CHECK(body(sparseResult).find("ignored")==std::string::npos);
    CHECK(DecompileToPython(sparseResult).text.find("return health")!=std::string::npos);
    options.signature="int read_health(int health)";
    const auto adjusted=build({
        typed(0xF100,"sub",{reg("esp",32,OperandAccess::ReadWrite),imm(16)}),
        typed(0xF104,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",20)}),
        typed(0xF108,"add",{reg("esp",32,OperandAccess::ReadWrite),imm(16)}),ret(0xF10C)
    },0);
    CHECK(body(DecompileWithMap(adjusted,options)).find("return health;")!=std::string::npos);
    const auto framed=build({
        typed(0xF200,"push",{reg("ebp",32,OperandAccess::Read)}),
        typed(0xF204,"mov",{reg("ebp",32,OperandAccess::Write),reg("esp",32,OperandAccess::Read)}),
        typed(0xF208,"sub",{reg("esp",32,OperandAccess::ReadWrite),imm(16)}),
        typed(0xF20C,"mov",{reg("eax",32,OperandAccess::Write),stack("ebp",8)}),
        typed(0xF210,"leave",{}),ret(0xF214)
    },0);
    options.target.abi=DecompileABI::X86Stdcall;options.signature="int __stdcall read_health(int health)";
    const auto framedResult=DecompileWithMap(framed,options);
    CHECK(body(framedResult).find("health")!=std::string::npos);
    CHECK(body(framedResult).find("a1")==std::string::npos);
    for(const auto& info:framedResult.values) CHECK(info.anchor.kind!=ValueAnchorKind::EntryParameter);
    const auto pivot=build({typed(0xF300,"mov",{reg("esp",32,OperandAccess::Write),reg("ecx",32,OperandAccess::Read)}),
        typed(0xF304,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",4)}),ret(0xF308)},0);
    CHECK(body(DecompileWithMap(pivot,options)).find("health")==std::string::npos);
    const auto absentFrame=build({typed(0xF400,"mov",{reg("eax",32,OperandAccess::Write),stack("ebp",8)}),ret(0xF404)},0);
    CHECK(body(DecompileWithMap(absentFrame,options)).find("health")==std::string::npos);
    auto branch=typed(0xF504,"jne",{imm(0xF510)});branch.isBranch=true;branch.flow.kind=FlowKind::ConditionalBranch;branch.flow.directTargetValid=true;branch.flow.directTarget=0xF510;
    auto jump=typed(0xF50C,"jmp",{imm(0xF510)});jump.isBranch=true;jump.flow.kind=FlowKind::UnconditionalBranch;jump.flow.directTargetValid=true;jump.flow.directTarget=0xF510;
    const auto ambiguous=build({typed(0xF500,"test",{reg("ecx",32,OperandAccess::Read),reg("ecx",32,OperandAccess::Read)}),branch,
        typed(0xF508,"sub",{reg("esp",32,OperandAccess::ReadWrite),imm(4)}),jump,
        typed(0xF510,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",4)}),ret(0xF514)},0);
    CHECK(body(DecompileWithMap(ambiguous,options)).find("health")==std::string::npos);
    const auto overwritten=build({typed(0xF600,"mov",{stack("esp",4,32,OperandAccess::Write),imm(7)}),
        typed(0xF604,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",4)}),ret(0xF608)},0);
    CHECK(body(DecompileWithMap(overwritten,options)).find("health")==std::string::npos);
    const auto pointer=build({typed(0xF700,"mov",{reg("eax",32,OperandAccess::Write),stack("esp",4)}),
        typed(0xF704,"add",{reg("eax",32,OperandAccess::ReadWrite),imm(4)}),
        typed(0xF708,"mov",{reg("eax",32,OperandAccess::Write),mem("eax",32,OperandAccess::Read)}),ret(0xF70C)},0);
    options.signature="int __stdcall read_value(int* values)";
    const auto pointerResult=DecompileWithMap(pointer,options);
    CHECK(body(pointerResult).find("(uintptr_t)values")!=std::string::npos);
    CHECK(body(pointerResult).find("values + 4")==std::string::npos);
    if(g_fail)std::printf("--- x86 sparse ---\n%s\n--- framed ---\n%s\n--- pointer ---\n%s\n",sparseResult.text.c_str(),framedResult.text.c_str(),pointerResult.text.c_str());
}


static void testExplicitMultiply() {
    constexpr uint64_t changed=SemanticFlagBit(SemanticFlag::Carry)|SemanticFlagBit(SemanticFlag::Parity)|
        SemanticFlagBit(SemanticFlag::AuxCarry)|SemanticFlagBit(SemanticFlag::Zero)|
        SemanticFlagBit(SemanticFlag::Sign)|SemanticFlagBit(SemanticFlag::Overflow);
    auto immediate=imm(0x80,8);immediate.immediateSigned=true;
    for(unsigned width:{16u,32u,64u}) for(bool three:{false,true}) {
        const char* dst=width==64?"rax":width==32?"eax":"ax";
        const char* src=width==64?"rcx":width==32?"ecx":"cx";
        auto multiply=typed(0x4004,"imul",{reg(dst,width,three?OperandAccess::Write:OperandAccess::ReadWrite),reg(src,width,OperandAccess::Read)});
        if(three)multiply.typedOperands.push_back(immediate);
        multiply.operands="untrusted, printable, operands";
        multiply.flagsWritten=SemanticFlagBit(SemanticFlag::Carry); // partial metadata still retires undefined flags
        const auto lifted=LiftInstructionSemantics(multiply,Arch::X64);
        CHECK(lifted.opcode==IntermediateOpcode::Multiply && lifted.signedness==IntermediateSignedness::Signed);
        CHECK((lifted.flagsWritten&changed)==changed && !lifted.flagsRead);
        CHECK(!lifted.readsMemory && !lifted.writesMemory && !lifted.unknownRegisterEffects);
        ControlFlowGraph cfg;cfg.funcStart=0x4000;cfg.roots={0x4000};cfg.blocks.resize(1);cfg.blocks[0].start=0x4000;
        cfg.blocks[0].insns={typed(0x4000,"mov",{reg("rax",64,OperandAccess::Write),imm(123,64)}),multiply};
        const auto ir=BuildNormalizedDecompilerIR(cfg,{Arch::X64,DecompileABI::Win64});
        const auto& op=ir.blocks[0].operations[1];const auto* destination=binding(op,"rax",true);
        const auto* source=binding(op,"rcx");CHECK(destination && source);
        CHECK(!op.optimizationBarrier && !op.memoryInput && !op.memoryOutput && op.flagsOutput);
        if(destination && source) {
            CHECK(destination->reads==!three && destination->writes && source->reads && !source->writes);
            CHECK(destination->preservesUnwrittenBits==(width==16));
            CHECK(destination->output && destination->output!=source->input);
            CHECK(hasValue(op.inputs,source->input) && hasValue(op.outputs,destination->output));
            if(!three || width==16)CHECK(destination->input && destination->input!=destination->output && hasValue(op.inputs,destination->input));
            else CHECK(!destination->input);
            const auto* output=value(ir,destination->output);
            CHECK(output && output->origin.valid && output->origin.va==0x4004 && output->widthBits==width);
        }
    }
    for(auto operands:std::vector<std::vector<TypedOperand>>{
        {reg("rcx",64,OperandAccess::Read)}, // implicit high:low product
        {reg("rax",64,OperandAccess::Write),reg("rcx",64,OperandAccess::Read)},
        {reg("rax",64,OperandAccess::ReadWrite),reg("ecx",32,OperandAccess::Read)},
        {reg("al",8,OperandAccess::ReadWrite),reg("cl",8,OperandAccess::Read)},
        {reg("rax",64,OperandAccess::Write),reg("rcx",64,OperandAccess::Read),imm(3,8)},
        {reg("rax",64,OperandAccess::Write),mem("rcx",64,OperandAccess::Read),immediate}}) {
        auto unsupported=typed(0,"imul",std::move(operands));
        CHECK(LiftInstructionSemantics(unsupported,Arch::X64).opcode==IntermediateOpcode::Unknown);
    }
}

static void testRegisterConditionalMove() {
    constexpr uint64_t flags = SemanticFlagBit(SemanticFlag::Carry) | SemanticFlagBit(SemanticFlag::Parity) |
        SemanticFlagBit(SemanticFlag::AuxCarry) | SemanticFlagBit(SemanticFlag::Zero) |
        SemanticFlagBit(SemanticFlag::Sign) | SemanticFlagBit(SemanticFlag::Overflow);
    for (unsigned width : {16u,32u,64u}) for (const char* condition : {"cmovz","cmovnz","cmovb","cmovbe","cmova","cmovae","cmovl","cmovle","cmovg","cmovge"}) {
        auto compare = typed(4,"cmp",{reg("rcx",64,OperandAccess::Read),reg("rdx",64,OperandAccess::Read)});
        compare.flagsWritten = flags;
        const char* dst = width == 64 ? "rax" : width == 32 ? "eax" : "ax";
        const char* src = width == 64 ? "rdx" : width == 32 ? "edx" : "dx";
        auto select = typed(8,condition,{reg(dst,width,OperandAccess::Write),reg(src,width,OperandAccess::Read)});
        select.flagsRead = X86SelectFlags(X86ConditionalMoveCondition(condition));
        select.registersRead = {src,"rflags"}; select.registersWritten = {dst};
        select.operands = "untrusted, display spelling";
        const auto lifted = LiftInstructionSemantics(select,Arch::X64);
        CHECK(lifted.opcode == IntermediateOpcode::Select && lifted.conditionDependent && !lifted.predicated);
        CHECK(lifted.flagsRead == select.flagsRead && !lifted.flagsWritten);
        CHECK(std::find(lifted.registersRead.begin(),lifted.registersRead.end(),dst) == lifted.registersRead.end());
        auto done = typed(12,"ret",{}); done.isRet = done.isBranch = true; done.flow.kind = FlowKind::Return;
        const auto ir = BuildNormalizedDecompilerIR(build({typed(0,"mov",{reg("rax",64,OperandAccess::Write),imm(17,64)}),compare,select,done},0),{Arch::X64,DecompileABI::Win64});
        const auto& producer = ir.blocks[0].operations[1]; const auto& op = ir.blocks[0].operations[2];
        const auto* destination = binding(op,"rax",true); const auto* source = binding(op,"rdx");
        CHECK(destination && source && producer.flagsOutput && op.flagsInput == producer.flagsOutput && op.predicate == op.flagsInput);
        CHECK(!op.optimizationBarrier && !op.flagsOutput && !op.memoryInput && !op.memoryOutput);
        if (destination && source) {
            CHECK(destination->reads && destination->writes && destination->preservesUnwrittenBits);
            CHECK(destination->input && destination->output && destination->input != destination->output);
            const auto* output = value(ir,destination->output);
            CHECK(output && output->kind == DecompileIRValueKind::Predicated && output->origin.va == 8);
            CHECK(output && hasValue(output->inputs,destination->input) && hasValue(output->inputs,source->input) && hasValue(output->inputs,op.predicate));
        }
        // Classification never invents the missing backend flag effects.
        select.flagsRead = 0;
        CHECK(LiftInstructionSemantics(select,Arch::X64).flagsRead == 0);
        select.flagsWritten = SemanticFlagBit(SemanticFlag::Carry);
        CHECK(LiftInstructionSemantics(select,Arch::X64).flagsWritten == select.flagsWritten);
    }
    for (const char* name : {"cmovo","cmovs","cmovp","setne","cmovunknown"}) {
        const auto candidate = typed(0,name,{reg("rax",64,OperandAccess::Write),reg("rcx",64,OperandAccess::Read)});
        CHECK(LiftInstructionSemantics(candidate,Arch::X64).opcode == IntermediateOpcode::Unknown);
    }
    CHECK(!IsX86RegisterConditionalMove(typed(0,"cmovz",{reg("al",8,OperandAccess::Write),reg("cl",8,OperandAccess::Read)}),Arch::X64));
    CHECK(!IsX86RegisterConditionalMove(typed(0,"cmovz",{reg("rax",64,OperandAccess::Write),mem("rcx",64,OperandAccess::Read)}),Arch::X64));
}

static void testDeepReverseTopologicalAndCyclicIr() {
    // Blocks sorted by VA where block 0 jumps to the highest VA and control
    // chains backward with diamond predecessors plus a back-edge loop.
    // Exercises iterative entryValue/exitValue resolution without recursion.
    ControlFlowGraph cfg;
    constexpr size_t kBlocks = 2500;
    cfg.blocks.resize(kBlocks);
    for (size_t i = 0; i < kBlocks; ++i) {
        BasicBlock& bb = cfg.blocks[i];
        bb.start = 0x140001000ULL + i * 8;
        bb.end = bb.start + 5;
        Instruction insn;
        insn.address = bb.start;
        insn.length = 5;
        if (i == 0) {
            insn.mnemonic = "jmp";
            insn.isBranch = true;
            insn.branchTarget = 0x140001000ULL + (kBlocks - 1) * 8;
            insn.branchTargetValid = true;
            bb.isUncond = true;
            bb.succ.push_back(kBlocks - 1);
        } else if (i > 1) {
            insn.mnemonic = "jne";
            insn.isBranch = true;
            insn.branchTarget = 0x140001000ULL + (i - 1) * 8;
            insn.branchTargetValid = true;
            bb.succ.push_back(i - 1);
            if (i > 2) bb.succ.push_back(i - 2);
        } else {
            insn = typed(bb.start, "mov",
                         {reg("rax", 64, OperandAccess::Write),
                          reg("rbx", 64, OperandAccess::Read)});
            bb.succ.push_back(3); // cyclic back-edge
        }
        bb.insns.push_back(std::move(insn));
    }
    const DecompileIRFunction ir = BuildNormalizedDecompilerIR(cfg);
    CHECK(ir.blocks.size() == kBlocks);
    CHECK(!ir.blocks[1].operations.empty());
    CHECK(binding(ir.blocks[1].operations[0], "rbx", false) != nullptr);
}

int main() {
    testRegisterConditionalMove();
    testExplicitMultiply();
    testArmTypedLift();
    testMergeLoopAndSlices();
    testPredicationMemoryFlagsAndBarriers();
    testOutputProvenance();
    testGuidedValueIdentity();
    testPrototypeLifetimeBinding();
    testGuidanceGuardsAndBranches();
    testNamingTrustBoundaries();
    testGuidanceRetainedSize();
    testExactTypeFieldNames();
    testX86StackPrototypeNames();
    testDeepReverseTopologicalAndCyclicIr();
    if (g_fail) {
        std::printf("\n%d CHECK(s) FAILED\n", g_fail);
        return 1;
    }
    std::printf("decompiler_ir_test: all checks passed\n");
    return 0;
}
