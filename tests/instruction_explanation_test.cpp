#include "Core/InstructionExplanation.h"
#include <cstdio>
#if defined(_WIN32) && defined(_M_X64)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <cstring>
#endif

using namespace ds;
static int failed = 0;
#define CHECK(test) do { if (!(test)) { std::printf("FAIL line %d: %s\n", __LINE__, #test); ++failed; } } while (0)
static TypedOperand reg(const char* name, uint16_t width, OperandAccess access) {
    TypedOperand operand;
    operand.kind = OperandKind::Register;
    operand.registerName = name;
    operand.widthBits = width;
    operand.access = access;
    return operand;
}
static TypedOperand immediate(uint64_t value) {
    TypedOperand operand;
    operand.kind = OperandKind::Immediate;
    operand.access = OperandAccess::Read;
    operand.immediate = value;
    operand.widthBits = 8;
    return operand;
}
static Instruction binary(uint64_t address, const char* mnemonic, TypedOperand a, TypedOperand b) {
    Instruction instruction;
    instruction.address = address;
    instruction.length = 2;
    instruction.mnemonic = mnemonic;
    instruction.typedOperands = {a, b};
    return instruction;
}
static std::string all(const InstructionExplanation& explanation) {
    std::string text = explanation.summary;
    for (const auto& detail : explanation.details) text += "\n" + detail;
    return text;
}
static bool has(const std::string& text, const char* needle) { return text.find(needle) != std::string::npos; }

#if defined(_WIN32) && defined(_M_X64)
static void checkNativeZeroCountShift() {
    // Win64 RCX argument -> RAX result. A zero-count SHR EAX preserves the
    // 32-bit value and flags, but its parent RAX is still zero-extended.
    const unsigned char code[] = {0x48, 0x89, 0xc8, 0xc1, 0xe8, 0x00, 0xc3};
    void* memory = VirtualAlloc(nullptr, sizeof(code), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(memory != nullptr);
    if (!memory) return;
    std::memcpy(memory, code, sizeof(code));
    DWORD previous = 0;
    const bool executable = VirtualProtect(memory, sizeof(code), PAGE_EXECUTE_READ, &previous) != 0;
    CHECK(executable);
    if (executable) {
        CHECK(FlushInstructionCache(GetCurrentProcess(), memory, sizeof(code)) != 0);
        const auto shift = reinterpret_cast<uint64_t(*)(uint64_t)>(memory);
        CHECK(shift(0xfedcba9887654321ull) == 0x87654321ull);
    }
    CHECK(VirtualFree(memory, 0, MEM_RELEASE) != 0);
}
#endif

int main() {
    auto mov = binary(0, "mov", reg("eax", 32, OperandAccess::Write), reg("ecx", 32, OperandAccess::Read));
    auto copy = all(ExplainInstructionDetailed(mov, Arch::X64));
    CHECK(has(copy, "32-bit copy"));
    CHECK(has(copy, "clears bits 63:32 of rax"));
    CHECK(has(copy, "flags are preserved"));
    CHECK(!has(all(ExplainInstructionDetailed(mov, Arch::X86)), "clears bits 63:32"));
    mov.mnemonic = "movzx";
    mov.typedOperands[1] = reg("cl", 8, OperandAccess::Read);
    const auto zero = all(ExplainInstructionDetailed(mov, Arch::X64));
    CHECK(has(zero, "zero-extend cl (8-bit to 32-bit)"));
    CHECK(has(zero, "high bits are zero"));
    mov.mnemonic = "movsx";
    const auto sign = all(ExplainInstructionDetailed(mov, Arch::X64));
    CHECK(has(sign, "sign-extend cl (8-bit to 32-bit)"));
    CHECK(has(sign, "sign bit is copied"));
    CHECK(has(sign, "clears bits 63:32 of rax")); // Extension into EAX is distinct from its alias write.
    mov.mnemonic = "mov";
    mov.typedOperands[0] = reg("ah", 8, OperandAccess::Write);
    CHECK(has(all(ExplainInstructionDetailed(mov, Arch::X64)), "bits 15:8 of rax; other bits are preserved"));
    mov.typedOperands[0] = reg("r9w", 16, OperandAccess::Write);
    CHECK(has(all(ExplainInstructionDetailed(mov, Arch::X64)), "bits 15:0 of r9"));

    auto shift = binary(0, "shr", reg("eax", 32, OperandAccess::ReadWrite), immediate(1));
    auto right = all(ExplainInstructionDetailed(shift, Arch::X64));
    CHECK(has(right, "logical right shift")); CHECK(has(right, "zero-fill high bits"));
    CHECK(has(right, "low 5 bits")); CHECK(has(right, "OF is defined only for a count of one"));
    shift.mnemonic = "sar";
    CHECK(has(all(ExplainInstructionDetailed(shift, Arch::X64)), "sign-fill high bits"));
    shift.typedOperands[0] = reg("rax", 64, OperandAccess::ReadWrite);
    CHECK(has(all(ExplainInstructionDetailed(shift, Arch::X64)), "low 6 bits"));
    shift.typedOperands[1] = immediate(64);
    shift.flagsWritten = SemanticFlagBit(SemanticFlag::Zero); // Decoder potential effects, despite the zero count.
    auto zeroShift = all(ExplainInstructionDetailed(shift, Arch::X64));
    CHECK(has(zeroShift, "effective count of zero: flags are preserved"));
    CHECK(!has(zeroShift, "Potential flag writes"));
    CHECK(!has(zeroShift, "parent register even")); // RAX is already the full 64-bit result.
    shift.typedOperands[0] = reg("eax", 32, OperandAccess::ReadWrite);
    shift.typedOperands[1] = immediate(32);
    zeroShift = all(ExplainInstructionDetailed(shift, Arch::X64));
    CHECK(has(zeroShift, "32-bit operand value and flags unchanged"));
    CHECK(has(zeroShift, "parent register even when the effective shift count is zero"));
    CHECK(!has(zeroShift, "leaves the destination and flags unchanged"));
    CHECK(!has(all(ExplainInstructionDetailed(shift, Arch::X86)), "parent register even"));
#if defined(_WIN32) && defined(_M_X64)
    checkNativeZeroCountShift();
#endif

    TypedOperand memory;
    memory.kind = OperandKind::Memory; memory.access = OperandAccess::Read;
    memory.widthBits = 64; memory.baseRegister = "rbx";
    memory.displacementValid = true; memory.displacement = 8;
    auto lea = binary(0, "lea", reg("rax", 64, OperandAccess::Write), memory);
    const auto address = all(ExplainInstructionDetailed(lea, Arch::X64));
    CHECK(has(address, "does not read the memory")); CHECK(!has(address, "Memory effects: reads memory"));
    lea.mnemonic = "mov";
    CHECK(has(all(ExplainInstructionDetailed(lea, Arch::X64)), "Memory effects: reads memory"));
    auto unknownWidth = memory;
    unknownWidth.widthBits = 0;
    const auto unknownShift = all(ExplainInstructionDetailed(binary(0, "shr", unknownWidth, immediate(32)), Arch::X64));
    CHECK(has(unknownShift, "count mask and width-dependent flag effects are unresolved"));
    CHECK(!has(unknownShift, "low 5 bits"));
    memory.widthBits = 32;
    const auto memoryShift = all(ExplainInstructionDetailed(binary(0, "shr", memory, immediate(32)), Arch::X64));
    CHECK(has(memoryShift, "32-bit operand value and flags unchanged"));
    CHECK(!has(memoryShift, "parent register even"));
    auto locked = binary(0, "add", memory, immediate(1));
    locked.prefixes = {InstructionPrefix::Lock};
    CHECK(has(all(ExplainInstructionDetailed(locked, Arch::X64)), "atomic memory update"));
    Instruction repeated; repeated.mnemonic = "movsb"; repeated.prefixes = {InstructionPrefix::Rep};
    CHECK(has(all(ExplainInstructionDetailed(repeated, Arch::X64)), "zero or more iterations"));
    Instruction unknown; unknown.mnemonic = "mystery";
    CHECK(has(all(ExplainInstructionDetailed(unknown, Arch::X64)), "not modeled"));
    CHECK(has(all(ExplainInstructionDetailed(unknown, Arch::X64)), "partial"));
    const auto armMove = binary(0, "mov", reg("w0", 32, OperandAccess::Write), reg("w1", 32, OperandAccess::Read));
    CHECK(ExplainInstructionDetailed(armMove, Arch::ARM64).modeled);
    CHECK(!has(all(ExplainInstructionDetailed(armMove, Arch::ARM64)), "rax"));
    auto armAdd = binary(0, "add", reg("w0", 32, OperandAccess::Write), reg("w1", 32, OperandAccess::Read));
    armAdd.typedOperands.push_back(reg("w2", 32, OperandAccess::Read));
    CHECK(has(ExplainInstructionDetailed(armAdd, Arch::ARM64).summary, "w0 = w1 + w2"));

    auto unary = [](const char* mnemonic, TypedOperand operand) {
        auto instruction = binary(0, mnemonic, operand, {});
        instruction.typedOperands.resize(1);
        return instruction;
    };
    const auto increment = ExplainInstructionDetailed(unary("inc", reg("eax", 32, OperandAccess::ReadWrite)), Arch::X64);
    CHECK(!increment.modeled && increment.hasDisplayFallback);
    CHECK(has(all(increment), "increment eax by 1 (32-bit); CF is preserved"));
    CHECK(has(all(increment), "Display explanation only"));
    CHECK(has(all(increment), "not modeled"));
    CHECK(has(all(increment), "clears bits 63:32 of rax"));
    CHECK(has(all(ExplainInstructionDetailed(unary("dec", reg("rcx", 64, OperandAccess::ReadWrite)), Arch::X64)),
        "decrement rcx by 1 (64-bit)"));
    // Encoded PUSH immediates can be narrower than the actual stack item.
    const auto push = unary("push", immediate(7));
    CHECK(has(all(ExplainInstructionDetailed(push, Arch::X64)), "push 0x7 onto the stack (64-bit stack item)"));
    CHECK(has(all(ExplainInstructionDetailed(push, Arch::X86)), "32-bit stack item"));
    auto push16 = push; push16.typedOperands[0].widthBits = 16;
    CHECK(has(all(ExplainInstructionDetailed(push16, Arch::X64)), "16-bit stack item"));
    auto pushUnknown = push; pushUnknown.typedOperands[0].widthBits = 0;
    CHECK(has(all(ExplainInstructionDetailed(pushUnknown, Arch::X64)), "unknown-width stack item"));
    CHECK(has(all(ExplainInstructionDetailed(unary("pop", reg("rax", 64, OperandAccess::Write)), Arch::X64)),
        "pop a 64-bit stack item into rax"));
    const auto multiplyOne = ExplainInstructionDetailed(unary("imul", reg("cl", 8, OperandAccess::Read)), Arch::X64);
    CHECK(!multiplyOne.modeled && multiplyOne.hasDisplayFallback);
    CHECK(has(multiplyOne.summary, "double-width product in the implicit accumulator result"));
    auto multiply = binary(0, "imul", reg("rax", 64, OperandAccess::ReadWrite), reg("rcx", 64, OperandAccess::Read));
    CHECK(has(ExplainInstructionDetailed(multiply, Arch::X64).summary, "signed multiply rax * rcx"));
    multiply.typedOperands.push_back(immediate(3));
    CHECK(has(ExplainInstructionDetailed(multiply, Arch::X64).summary, "signed multiply rcx * 0x3"));
    CHECK(!ExplainInstructionDetailed(multiply, Arch::ARM64).hasDisplayFallback);
    multiply.typedOperands.clear();
    CHECK(!ExplainInstructionDetailed(multiply, Arch::X64).hasDisplayFallback); // Text alone cannot supply widths/accesses.

    Instruction branch;
    branch.address = 6; branch.length = 2; branch.mnemonic = "jz";
    branch.flow.kind = FlowKind::ConditionalBranch;
    branch.flow.directTargetValid = true; branch.flow.directTarget = 0;
    auto compare = binary(2, "cmp", reg("eax", 32, OperandAccess::Read), immediate(0));
    auto pass = binary(4, "mov", reg("ecx", 32, OperandAccess::Write), immediate(7));
    std::vector<Instruction> sequence{compare, pass};
    auto decision = ExplainDecision(branch, Arch::X64, sequence);
    CHECK(decision.takenValid && decision.taken == 0);
    CHECK(decision.fallthroughValid && decision.fallthrough == 8);
    CHECK(decision.producerValid && decision.producer == 2);
    CHECK(has(decision.condition, "zero flag is set"));
    CHECK(has(decision.producerText, "compare eax"));
    CHECK(has(decision.boundary, "Alternate entry paths"));
    sequence[1].mnemonic = "inc";
    sequence[1].flagsWritten = SemanticFlagBit(SemanticFlag::Zero);
    CHECK(!ExplainDecision(branch, Arch::X64, sequence).producerValid);
    sequence[1] = pass; sequence[1].flow.kind = FlowKind::DirectCall;
    CHECK(has(ExplainDecision(branch, Arch::X64, sequence).boundary, "call boundary"));
    sequence[1] = pass; sequence[1].address = 3;
    CHECK(has(ExplainDecision(branch, Arch::X64, sequence).boundary, "gap"));
    sequence[1] = shift; sequence[1].address = 4;
    CHECK(ExplainDecision(branch, Arch::X64, sequence).producerValid); // Known zero count preserves the compare.
    sequence[1].typedOperands[1] = reg("cl", 8, OperandAccess::Read);
    CHECK(!ExplainDecision(branch, Arch::X64, sequence).producerValid);
    branch.flow.delaySlots = 1;
    CHECK(!ExplainDecision(branch, Arch::MIPS, sequence).fallthroughValid);
    branch.flow.delaySlots = 0; branch.address = UINT64_MAX - 1;
    CHECK(!ExplainDecision(branch, Arch::X64).fallthroughValid);
    branch.address = 6; branch.mnemonic = "jrcxz";
    CHECK(!ExplainDecision(branch, Arch::X64, sequence).producerValid);
    branch.mnemonic = "jz";
    CHECK(has(ExplainDecision(branch, Arch::X64).boundary, "No current exact predecessor"));
    std::vector<Instruction> bounded{compare};
    for (unsigned i = 0; i < 64; ++i) { auto item = pass; item.address = 4 + i * 2; bounded.push_back(item); }
    branch.address = 132;
    CHECK(!ExplainDecision(branch, Arch::X64, bounded).producerValid);
    std::printf("instruction_explanation_test: %s\n", failed ? "FAIL" : "PASS");
    return failed ? 1 : 0;
}
