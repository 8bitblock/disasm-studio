#pragma once

#include "InstructionSemantics.h"
#include "BranchComment.h"
#include <cstdio>
#include <limits>
#include <span>

namespace ds {

struct InstructionExplanation {
    std::string summary;
    std::vector<std::string> details;
    bool modeled = false;
    bool hasDisplayFallback = false;
};

inline constexpr const char* kInstructionDisplayFallbackCaveat =
    "Display explanation only: a complete typed value transformation is not modeled for this instruction.";

inline std::string ExplanationHex(uint64_t value) {
    char text[24];
    std::snprintf(text, sizeof(text), "0x%llX", static_cast<unsigned long long>(value));
    return text;
}

inline std::string ExplanationOperand(const IntermediateOperand& operand) {
    const auto& decoded = operand.decoded;
    if (decoded.kind == OperandKind::Register) return operand.reg.name;
    if (decoded.kind == OperandKind::Immediate) return ExplanationHex(decoded.immediate);
    if (decoded.kind != OperandKind::Memory) return "unresolved operand";
    std::string address = decoded.segmentRegister.empty() ? "" : decoded.segmentRegister + ":";
    address += "[";
    address += decoded.baseRegister;
    if (!decoded.indexRegister.empty()) {
        if (!decoded.baseRegister.empty()) address += " + ";
        address += decoded.indexRegister;
        if (decoded.scale > 1) address += " * " + std::to_string(decoded.scale);
    }
    if (decoded.displacementValid) {
        const bool negative = decoded.displacement < 0;
        const uint64_t magnitude = negative ? uint64_t{0} - uint64_t(decoded.displacement)
                                            : uint64_t(decoded.displacement);
        if (!decoded.baseRegister.empty() || !decoded.indexRegister.empty())
            address += negative ? " - " : " + ";
        else if (negative) address += "-";
        address += ExplanationHex(magnitude);
    } else if (decoded.baseRegister.empty() && decoded.indexRegister.empty()) address += "unknown address";
    address += "]";
    return address;
}

inline std::string ExplanationFlags(uint64_t flags, Arch architecture = Arch::X64) {
    struct Flag { SemanticFlag bit; const char* name; };
    static constexpr Flag known[] = {
        {SemanticFlag::Carry, "CF"}, {SemanticFlag::Parity, "PF"},
        {SemanticFlag::AuxCarry, "AF"}, {SemanticFlag::Zero, "ZF"},
        {SemanticFlag::Sign, "SF"}, {SemanticFlag::Overflow, "OF"},
        {SemanticFlag::Direction, "DF"}, {SemanticFlag::Trap, "TF"},
        {SemanticFlag::Interrupt, "IF"}, {SemanticFlag::Condition, "condition flags"}
    };
    std::string result;
    for (const auto& flag : known) if (flags & SemanticFlagBit(flag.bit)) {
        if (!result.empty()) result += ", ";
        if (!ArchIsX86(architecture) && flag.bit == SemanticFlag::Zero) result += "zero condition";
        else if (!ArchIsX86(architecture) && flag.bit == SemanticFlag::Sign) result += "sign/negative condition";
        else if (!ArchIsX86(architecture) && flag.bit == SemanticFlag::Carry) result += "carry condition";
        else if (!ArchIsX86(architecture) && flag.bit == SemanticFlag::Overflow) result += "overflow condition";
        else result += flag.name;
        flags &= ~SemanticFlagBit(flag.bit);
    }
    if (flags) { if (!result.empty()) result += ", "; result += ExplanationHex(flags); }
    return result;
}

// Readable descriptions for common instructions whose value transform the
// shared analysis lifter intentionally leaves unknown. This does not grant any
// data-flow, flag-producer or decompiler authority to the display description.
inline std::string InstructionDisplayFallback(const Instruction& instruction,
                                               const IntermediateOperation& operation) {
    if (!ArchIsX86_32Or64(operation.architecture) || operation.repeated ||
        !operation.typedOperandsAvailable || operation.operands.empty()) return {};
    std::string mnemonic = instruction.mnemonic;
    std::transform(mnemonic.begin(), mnemonic.end(), mnemonic.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    const auto count = operation.operands.size();
    const std::string a = ExplanationOperand(operation.operands[0]);
    const std::string width = operation.widthBits ? std::to_string(operation.widthBits) + "-bit" : "unknown-width";
    if (count == 1 && (mnemonic == "inc" || mnemonic == "dec"))
        return std::string(mnemonic == "inc" ? "increment " : "decrement ") + a + " by 1 (" + width + "); CF is preserved";
    if (count == 1 && (mnemonic == "push" || mnemonic == "pop")) {
        // An encoded immediate may be shorter than the stack item. 16-bit
        // operand-size overrides are the exception to the current mode's size.
        const unsigned stackBits = operation.widthBits == 16 ? 16 : operation.architecture == Arch::X64 ? 64 : 32;
        const std::string stackWidth = operation.widthBits ? std::to_string(stackBits) + "-bit" : "unknown-width";
        if (mnemonic == "push") return "push " + a + " onto the stack (" + stackWidth + " stack item)";
        return "pop a " + stackWidth + " stack item into " + a;
    }
    if (mnemonic == "imul") {
        if (count == 1) return "signed multiply the accumulator by " + a + " (" + width +
            " operands); store the double-width product in the implicit accumulator result";
        const std::string b = ExplanationOperand(operation.operands[1]);
        if (count == 2) return a + " = low " + width + " result of signed multiply " + a + " * " + b;
        if (count == 3) return a + " = low " + width + " result of signed multiply " + b + " * " +
            ExplanationOperand(operation.operands[2]);
    }
    return {};
}

// Pure, instruction-sized presentation of the shared machine-effect model.
// Unknown widths/effects remain unknown; no register or memory values are read.
inline InstructionExplanation ExplainInstruction(const Instruction& instruction, Arch arch) {
    const auto operation = LiftInstructionSemantics(instruction, arch);
    InstructionExplanation result;
    const auto count = operation.operands.size();
    const std::string a = count ? ExplanationOperand(operation.operands[0]) : "operand";
    const std::string b = count > 1 ? ExplanationOperand(operation.operands[1]) : "operand";
    const std::string width = operation.widthBits ? std::to_string(operation.widthBits) + "-bit" : "unknown-width";
    const auto sourceBits = count > 1 ? (operation.operands[1].reg.widthBits
        ? operation.operands[1].reg.widthBits : operation.operands[1].decoded.widthBits) : 0;
    const std::string sourceWidth = sourceBits ? std::to_string(sourceBits) + "-bit" : "unknown-width";
    result.modeled = operation.opcode != IntermediateOpcode::Unknown;
    switch (operation.opcode) {
        case IntermediateOpcode::Copy: result.summary = a + " = " + b + " (" + width + " copy)"; break;
        case IntermediateOpcode::ZeroExtend:
            result.summary = a + " = zero-extend " + b + " (" + sourceWidth + " to " + width + ")";
            result.details.emplace_back("The added high bits are zero; the source is interpreted as unsigned."); break;
        case IntermediateOpcode::SignExtend:
            result.summary = a + " = sign-extend " + b + " (" + sourceWidth + " to " + width + ")";
            result.details.emplace_back("The source sign bit is copied into the added high bits, preserving its signed value."); break;
        case IntermediateOpcode::Address:
            result.summary = a + " = address of " + b + " (" + width + ")";
            result.details.emplace_back("Computes an effective address; it does not read the memory at that address. An x86 LEA does not add a segment base."); break;
        case IntermediateOpcode::ShiftLeft: result.summary = "shift " + a + " left by " + b + " (" + width + "; zero-fill low bits)"; break;
        case IntermediateOpcode::ShiftRight: result.summary = "logical right shift " + a + " by " + b + " (" + width + "; zero-fill high bits)"; break;
        case IntermediateOpcode::ArithmeticShiftRight: result.summary = "arithmetic right shift " + a + " by " + b + " (" + width + "; sign-fill high bits)"; break;
        case IntermediateOpcode::Compare:
            result.summary = "compare " + a + " - " + b + " (" + width + "); set flags without storing the result"; break;
        case IntermediateOpcode::Test:
            result.summary = "test " + a + " & " + b + " (" + width + "); set flags without storing the result"; break;
        case IntermediateOpcode::Add: result.summary = a + " += " + b + " (" + width + ")"; break;
        case IntermediateOpcode::Subtract: result.summary = a + " -= " + b + " (" + width + ")"; break;
        case IntermediateOpcode::And: result.summary = a + " &= " + b + " (" + width + ")"; break;
        case IntermediateOpcode::Or: result.summary = a + " |= " + b + " (" + width + ")"; break;
        case IntermediateOpcode::Xor: result.summary = a + " ^= " + b + " (" + width + ")"; break;
        case IntermediateOpcode::Not: result.summary = "invert every bit of " + a + " (" + width + ")"; break;
        case IntermediateOpcode::Negate: result.summary = "negate " + a + " (" + width + ")"; break;
        case IntermediateOpcode::Call: result.summary = "call the decoded target; save the return location"; break;
        case IntermediateOpcode::Return: result.summary = "return to the caller"; break;
        case IntermediateOpcode::Branch: result.summary = StaticBranchComment(instruction, arch); break;
        case IntermediateOpcode::NoOperation: result.summary = "no operation"; break;
        default: break;
    }
    if (operation.repeated) {
        result.summary = "repeated string/block operation";
        result.details.emplace_back("The repeat prefix can execute zero or more iterations. The counter, direction flag and any repeat condition affect the memory walk; no iteration count is assumed.");
    }
    if (result.summary.empty()) {
        result.summary = InstructionDisplayFallback(instruction, operation);
        result.hasDisplayFallback = !result.summary.empty();
        if (result.hasDisplayFallback) result.details.emplace_back(kInstructionDisplayFallbackCaveat);
        else result.summary = "A complete value transformation is not modeled for this instruction.";
    }
    if (operation.atomic) {
        result.summary = "LOCK: " + result.summary;
        result.details.emplace_back("LOCK requests an atomic memory update; this is not an ordinary non-atomic assignment.");
    }
    for (const auto& operand : operation.operands) {
        if (operand.decoded.kind != OperandKind::Register || !OperandWrites(operand.decoded.access)) continue;
        const auto& reg = operand.reg;
        if (reg.zeroExtendsStorage)
            result.details.push_back("Writing " + reg.name + " clears bits 63:32 of " + reg.storage + ".");
        else if (reg.storage != reg.name && reg.widthBits)
            result.details.push_back("Writing " + reg.name + " replaces bits " +
                std::to_string(reg.offsetBits + reg.widthBits - 1) + ":" +
                std::to_string(reg.offsetBits) + " of " + reg.storage + "; other bits are preserved.");
    }
    const bool shift = operation.opcode == IntermediateOpcode::ShiftLeft ||
        operation.opcode == IntermediateOpcode::ShiftRight || operation.opcode == IntermediateOpcode::ArithmeticShiftRight;
    bool zeroShift = false;
    if (shift && ArchIsX86_32Or64(arch) && operation.widthBits) {
        const unsigned mask = operation.widthBits == 64 ? 63 : 31;
        result.details.push_back("The shift count uses its low " + std::string(mask == 63 ? "6" : "5") +
            " bits (mask " + ExplanationHex(mask) + "). A zero effective count leaves the " +
            std::to_string(operation.widthBits) + "-bit operand value and flags unchanged.");
        if (arch == Arch::X64 && count && operation.operands[0].reg.zeroExtendsStorage)
            result.details.emplace_back("A 32-bit register result still clears bits 63:32 of its parent register even when the effective shift count is zero.");
        if (count > 1 && operation.operands[1].decoded.kind == OperandKind::Immediate)
            zeroShift = (operation.operands[1].decoded.immediate & mask) == 0;
        if (zeroShift) result.details.emplace_back("This immediate has an effective count of zero: flags are preserved.");
        else result.details.emplace_back("For a nonzero count, flag effects depend on the count: OF is defined only for a count of one; AF is undefined. Potential flag writes do not mean every flag has a defined value.");
    }
    if (shift && !operation.widthBits)
        result.details.emplace_back("The operand width is unavailable, so the effective count mask and width-dependent flag effects are unresolved.");
    if (operation.flagsRead) result.details.push_back("Flags read: " + ExplanationFlags(operation.flagsRead, arch) + ".");
    if (operation.flagsWritten && !zeroShift)
        result.details.push_back("Potential flag writes (including undefined effects): " + ExplanationFlags(operation.flagsWritten, arch) + ".");
    else if (!operation.unknownFlagEffects && ArchIsX86(arch) &&
        (operation.opcode == IntermediateOpcode::Copy || operation.opcode == IntermediateOpcode::Address ||
         operation.opcode == IntermediateOpcode::ZeroExtend || operation.opcode == IntermediateOpcode::SignExtend ||
         operation.opcode == IntermediateOpcode::Not || operation.opcode == IntermediateOpcode::NoOperation))
        result.details.emplace_back("Arithmetic flags are preserved.");
    if (operation.readsMemory || operation.writesMemory)
        result.details.push_back(std::string("Memory effects: ") + (operation.readsMemory ? "reads memory" : "") +
            (operation.readsMemory && operation.writesMemory ? "; " : "") + (operation.writesMemory ? "writes memory" : "") + ".");
    if (operation.unknownRegisterEffects || operation.unknownMemoryEffects || operation.unknownFlagEffects)
        result.details.emplace_back(operation.opcode == IntermediateOpcode::Call
            ? "The callee may change registers, memory and flags; its effects are not established by this call instruction."
            : "Some register, memory or flag effects are unresolved; the description is partial.");
    if (!operation.typedOperandsAvailable && count == 0 && operation.opcode == IntermediateOpcode::Unknown)
        result.details.emplace_back("The decoder did not provide typed operand widths or accesses for a complete explanation.");
    return result;
}

struct DecisionExplanation {
    bool conditional = false;
    std::string condition;
    bool takenValid = false;
    uint64_t taken = 0;
    bool fallthroughValid = false;
    uint64_t fallthrough = 0;
    bool producerValid = false;
    uint64_t producer = 0;
    std::string producerText;
    std::string boundary;
};

inline uint64_t DecisionFlagsRead(const Instruction& instruction, Arch arch) {
    if (!ArchIsX86(arch)) return instruction.flagsRead;
    std::string m = instruction.mnemonic;
    for (char& c : m) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    constexpr auto z = SemanticFlagBit(SemanticFlag::Zero), c = SemanticFlagBit(SemanticFlag::Carry);
    constexpr auto s = SemanticFlagBit(SemanticFlag::Sign), o = SemanticFlagBit(SemanticFlag::Overflow);
    if (m == "je" || m == "jz" || m == "jne" || m == "jnz") return z;
    if (m == "jb" || m == "jc" || m == "jnae" || m == "jae" || m == "jnc" || m == "jnb") return c;
    if (m == "ja" || m == "jnbe" || m == "jbe" || m == "jna") return c | z;
    if (m == "jl" || m == "jnge" || m == "jge" || m == "jnl") return s | o;
    if (m == "jle" || m == "jng" || m == "jg" || m == "jnle") return z | s | o;
    if (m == "js" || m == "jns") return s;
    if (m == "jo" || m == "jno") return o;
    if (m == "jp" || m == "jpe" || m == "jnp" || m == "jpo") return SemanticFlagBit(SemanticFlag::Parity);
    return 0; // Counter-based/unsupported branches need more than a flag producer.
}

// The caller supplies one current, exactly decoded sequence. This bounded local
// dependency is deliberately not a claim of whole-CFG dominance or execution.
inline DecisionExplanation ExplainDecision(const Instruction& branch, Arch arch,
                                            std::span<const Instruction> preceding = {}) {
    DecisionExplanation result;
    result.conditional = branch.flow.kind == FlowKind::ConditionalBranch;
    if (!result.conditional) return result;
    result.condition = StaticBranchComment(branch, arch);
    result.takenValid = TryGetDirectTarget(branch, result.taken);
    result.fallthroughValid = branch.length && !branch.flow.delaySlots &&
        branch.address <= (std::numeric_limits<uint64_t>::max)() - branch.length;
    if (result.fallthroughValid) result.fallthrough = branch.address + branch.length;
    const uint64_t required = DecisionFlagsRead(branch, arch);
    if (!ArchIsX86_32Or64(arch) || !required) {
        result.boundary = "A local flag producer is not modeled for this branch; its register, stack or architecture-specific condition remains separate.";
        return result;
    }
    uint64_t next = branch.address;
    size_t examined = 0;
    for (size_t i = preceding.size(); i > 0 && examined++ < 64;) {
        const auto& candidate = preceding[--i];
        if (!candidate.length || candidate.address > (std::numeric_limits<uint64_t>::max)() - candidate.length ||
            candidate.address + candidate.length != next) { result.boundary = "Local tracing stopped at a gap in decoded instructions."; return result; }
        next = candidate.address;
        const auto operation = LiftInstructionSemantics(candidate, arch);
        if (InstructionEndsBlock(candidate) || InstructionIsCall(candidate)) {
            result.boundary = "Local tracing stopped at a control-flow or call boundary; an earlier producer is not established."; return result;
        }
        const bool shift = operation.opcode == IntermediateOpcode::ShiftLeft || operation.opcode == IntermediateOpcode::ShiftRight ||
            operation.opcode == IntermediateOpcode::ArithmeticShiftRight;
        if (shift) {
            if (operation.widthBits && operation.operands.size() > 1 && operation.operands[1].decoded.kind == OperandKind::Immediate &&
                (operation.operands[1].decoded.immediate & (operation.widthBits == 64 ? 63 : 31)) == 0) continue;
            result.boundary = "A shift may preserve or leave condition flags undefined depending on its count; no definite producer is claimed."; return result;
        }
        if (operation.opcode == IntermediateOpcode::Unknown || operation.unknownFlagEffects || operation.repeated) {
            result.boundary = "Local tracing stopped at an instruction with unresolved flag effects."; return result;
        }
        if (!(operation.flagsWritten & required)) continue;
        if ((operation.flagsWritten & required) != required) {
            result.boundary = "The condition uses flags with different local writers; a single complete producer is not established."; return result;
        }
        result.producerValid = true;
        result.producer = candidate.address;
        result.producerText = ExplainInstruction(candidate, arch).summary;
        result.boundary = "Local dependency in this decoded sequence. Alternate entry paths and execution of this producer have not been verified.";
        return result;
    }
    result.boundary = preceding.empty() ? "No current exact predecessor sequence is cached. Open Assembly around the branch to inspect its local inputs."
        : "No complete flag producer was found within the bounded local sequence (at most 64 instructions).";
    return result;
}

} // namespace ds
