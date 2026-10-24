#pragma once

#include "BranchComment.h"
#include "InstructionSemantics.h"
#include <cstdio>
#include <limits>

namespace ds {
namespace instruction_explanation_detail {
inline std::string number(uint64_t value) {
    if (value < 4096) return std::to_string(value);
    char buffer[24];
    std::snprintf(buffer, sizeof(buffer), "0x%llX", static_cast<unsigned long long>(value));
    return buffer;
}

inline std::string operand(const TypedOperand& value) {
    if (value.kind == OperandKind::Register) return value.registerName;
    if (value.kind == OperandKind::Immediate) {
        if (value.immediateSigned) {
            uint64_t bits = value.immediate;
            if (value.widthBits && value.widthBits < 64) {
                const uint64_t sign = uint64_t{1} << (value.widthBits - 1);
                const uint64_t mask = (uint64_t{1} << value.widthBits) - 1;
                bits &= mask;
                if (bits & sign) bits |= ~mask;
            }
            if (bits > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)()))
                return "-" + number(~bits + 1);
        }
        return number(value.immediate);
    }
    if (value.kind != OperandKind::Memory) return {};
    std::string address;
    if (!value.segmentRegister.empty()) address = value.segmentRegister + ":";
    address += "[";
    bool term = false;
    if (!value.baseRegister.empty()) { address += value.baseRegister; term = true; }
    if (!value.indexRegister.empty()) {
        if (term) address += " + ";
        address += value.indexRegister;
        if (value.scale > 1) address += " * " + std::to_string(value.scale);
        term = true;
    }
    if (value.displacementValid && (value.displacement || !term)) {
        const uint64_t magnitude = value.displacement < 0
            ? ~static_cast<uint64_t>(value.displacement) + 1
            : static_cast<uint64_t>(value.displacement);
        if (term) address += value.displacement < 0 ? " - " : " + ";
        else if (value.displacement < 0) address += "-";
        address += number(magnitude);
        term = true;
    }
    if (!term) return {};
    return address + "]";
}

inline std::string registerWrite(const TypedOperand& destination, Arch arch) {
    if (destination.kind != OperandKind::Register) return {};
    const RegisterSlice slice = DescribeRegisterSlice(destination.registerName, destination.widthBits, arch);
    if (slice.zeroExtendsStorage)
        return "; upper 32 bits of " + slice.storage + " become zero";
    if (slice.widthBits && slice.widthBits < (arch == Arch::X64 ? 64 : 32))
        return "; other bits of " + slice.storage + " are unchanged";
    return {};
}
} // namespace instruction_explanation_detail

// Display-only wording of one decoded instruction. Operand spelling, width and
// access come from the decoder; application meanings such as health or money
// are intentionally never inferred here. Unsupported shapes remain unexplained.
inline std::string ExplainInstruction(const Instruction& instruction, Arch arch) {
    if (std::string branch = StaticBranchComment(instruction, arch); !branch.empty()) return branch;
    if (!ArchIsX86_32Or64(arch)) return {};
    std::string mnemonic = instruction.mnemonic;
    std::transform(mnemonic.begin(), mnemonic.end(), mnemonic.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (InstructionIsReturn(instruction)) return "return to the caller";
    if (mnemonic == "nop") return "no operation";
    if (mnemonic == "syscall" || mnemonic == "sysenter") return "enter the operating system";
    if (instruction.isRepString) return "repeat a string/block operation; count and direction control the accesses";
    for (const auto prefix : instruction.prefixes)
        if (prefix == InstructionPrefix::Rep || prefix == InstructionPrefix::Repe || prefix == InstructionPrefix::Repne)
            return {}; // REP spelling alone does not prove a repeated string instruction.
    const auto& operands = instruction.typedOperands;
    if (operands.empty()) return {};
    using namespace instruction_explanation_detail;
    std::vector<std::string> text;
    for (const auto& value : operands) {
        std::string rendered = operand(value);
        if (rendered.empty()) return {};
        if (value.kind == OperandKind::Register) {
            const RegisterSlice slice = DescribeRegisterSlice(value.registerName, 0, arch);
            if (!slice.widthBits || (value.widthBits && value.widthBits != slice.widthBits)) return {};
        }
        text.push_back(std::move(rendered));
    }
    const auto& destination = operands.front();
    const bool writesDestination = OperandWrites(destination.access);
    if (writesDestination && destination.kind != OperandKind::Register && destination.kind != OperandKind::Memory) return {};
    const std::string width = destination.widthBits ? std::to_string(destination.widthBits) + "-bit " : "";
    const std::string writeEffect = registerWrite(destination, arch);
    std::string result;
    if ((mnemonic == "mov" || mnemonic == "movabs" || mnemonic == "movzx" ||
         mnemonic == "movsx" || mnemonic == "movsxd") && operands.size() == 2 && writesDestination &&
        OperandReads(operands[1].access)) {
        const bool extend = mnemonic == "movzx" || mnemonic == "movsx" || mnemonic == "movsxd";
        if (extend && (destination.kind != OperandKind::Register || !destination.widthBits ||
            !operands[1].widthBits || operands[1].widthBits >= destination.widthBits)) return {};
        if (!extend && operands[1].kind != OperandKind::Immediate && destination.widthBits &&
            operands[1].widthBits && destination.widthBits != operands[1].widthBits) return {};
        if (extend) {
            result = operands[1].kind == OperandKind::Memory ? "load " : "copy ";
            result += text[1] + " into " + text[0] + (mnemonic == "movzx"
                ? ", extending with zeros" : ", extending the sign bit");
        } else if (destination.kind == OperandKind::Memory) {
            if (operands[1].kind == OperandKind::Memory) return {};
            result = "store " + text[1] + " into " + width + "memory at " + text[0];
        } else if (destination.kind == OperandKind::Register) {
            result = operands[1].kind == OperandKind::Memory
                ? "load " + width + "memory at " + text[1] + " into " + text[0]
                : "copy " + text[1] + " into " + text[0];
        }
    } else if (mnemonic == "lea" && operands.size() == 2 && writesDestination &&
               destination.kind == OperandKind::Register && operands[1].kind == OperandKind::Memory) {
        result = "calculate address " + text[1] + " into " + text[0] + "; does not read that memory";
    } else if ((mnemonic == "add" || mnemonic == "sub" || mnemonic == "and" ||
                mnemonic == "or" || mnemonic == "xor") && operands.size() == 2 &&
               writesDestination && OperandReads(destination.access) && OperandReads(operands[1].access)) {
        const std::string target = destination.kind == OperandKind::Memory
            ? width + "memory at " + text[0] : text[0];
        if (mnemonic == "add") result = "add " + text[1] + " to " + target;
        else if (mnemonic == "sub") result = "subtract " + text[1] + " from " + target;
        else if (mnemonic == "xor" && destination.kind == OperandKind::Register &&
                 operands[1].kind == OperandKind::Register && text[0] == text[1]) result = "set " + text[0] + " to zero";
        else result = "update " + target + " with bitwise " + mnemonic + " " + text[1];
    } else if ((mnemonic == "shr" || mnemonic == "sar" || mnemonic == "shl" || mnemonic == "sal") &&
               operands.size() == 2 && writesDestination && OperandReads(destination.access) &&
               OperandReads(operands[1].access) && destination.widthBits) {
        const uint64_t countMask = destination.widthBits == 64 ? 63 : 31;
        const bool immediate = operands[1].kind == OperandKind::Immediate;
        const uint64_t count = operands[1].immediate & countMask;
        if (immediate && count == 0)
            return "zero effective shift count; selected operand bits and flags are unchanged" + writeEffect;
        result = "shift " + text[0] + ((mnemonic == "shr" || mnemonic == "sar") ? " right by " : " left by ") +
            (immediate ? std::to_string(count) : "(" + text[1] + " & " + std::to_string(countMask) + ")") +
            (mnemonic == "sar" ? ", extending the sign bit" : ", filling with zeros");
        if (!immediate) result += "; a zero count preserves the value and flags";
    } else if (mnemonic == "imul") {
        if (operands.size() == 1 && OperandReads(destination.access)) {
            const char* accumulator = destination.widthBits == 8 ? "al" : destination.widthBits == 16 ? "ax" :
                                      destination.widthBits == 32 ? "eax" : destination.widthBits == 64 ? "rax" : nullptr;
            const char* output = destination.widthBits == 8 ? "ax" : destination.widthBits == 16 ? "dx:ax" :
                                destination.widthBits == 32 ? "edx:eax" : "rdx:rax";
            if (!accumulator) return {};
            return std::string("signed multiply ") + accumulator + " by " + text[0] + "; full product goes to " + output;
        }
        if (destination.kind != OperandKind::Register || !writesDestination || !destination.widthBits) return {};
        if (operands.size() == 2 && OperandReads(destination.access) && OperandReads(operands[1].access))
            result = "signed multiply " + text[0] + " by " + text[1] + "; keep low " +
                     std::to_string(destination.widthBits) + " bits in " + text[0];
        else if (operands.size() == 3 && OperandReads(operands[1].access) && OperandReads(operands[2].access))
            result = "signed multiply " + text[1] + " by " + text[2] + "; keep low " +
                     std::to_string(destination.widthBits) + " bits in " + text[0];
    } else if ((mnemonic == "cmp" || mnemonic == "test") && operands.size() == 2 &&
               OperandReads(destination.access) && OperandReads(operands[1].access)) {
        result = mnemonic == "cmp" ? "compare " + text[0] + " with " + text[1] + "; only flags change"
                                  : "test bits in (" + text[0] + " & " + text[1] + "); only flags change";
        return result;
    } else if ((mnemonic == "inc" || mnemonic == "dec") && operands.size() == 1 &&
               writesDestination && OperandReads(destination.access)) {
        result = (mnemonic == "inc" ? "add 1 to " : "subtract 1 from ") + text[0];
    }
    if (result.empty()) return {};
    for (const auto prefix : instruction.prefixes)
        if (prefix == InstructionPrefix::Lock) result = "atomically " + result;
    return result + writeEffect;
}
} // namespace ds
