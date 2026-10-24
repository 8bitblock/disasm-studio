#pragma once

#include "CFG.h"
#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

// A lossless, typed boundary between decoding and analysis. These operations
// describe machine effects, not C expressions: widths, subregister slices,
// accesses, flag masks and unsupported behavior survive subsequent rendering.
// Unknown means the value transformation has not been lifted, even when its
// decoder-reported inputs and outputs are usable for conservative data flow.
enum class IntermediateOpcode : uint8_t {
    Unknown, Copy, Address, ZeroExtend, SignExtend, Add, Subtract,
    And, Or, Xor, Not, Negate, Compare, Test, ShiftLeft, ShiftRight,
    ArithmeticShiftRight, Call, Return, Branch, NoOperation,
    // Appended so the stable values above retain their historical numbering.
    // Shared value operations; Multiply also describes validated explicit-result
    // x86 IMUL. Implicit high:low products remain unsupported.
    Multiply, Select, Load, Store
};
enum class IntermediateSignedness : uint8_t { Unspecified, Unsigned, Signed };

// Exact relational CMOV conditions. Other x86 flag predicates remain unknown.
enum class X86SelectCondition : uint8_t {
    Unknown, Equal, NotEqual, Below, BelowEqual, Above, AboveEqual,
    Less, LessEqual, Greater, GreaterEqual
};
inline X86SelectCondition X86ConditionalMoveCondition(std::string_view mnemonic) {
    using C = X86SelectCondition;
    if (mnemonic == "cmove" || mnemonic == "cmovz") return C::Equal;
    if (mnemonic == "cmovne" || mnemonic == "cmovnz") return C::NotEqual;
    if (mnemonic == "cmovb" || mnemonic == "cmovc" || mnemonic == "cmovnae") return C::Below;
    if (mnemonic == "cmovbe" || mnemonic == "cmovna") return C::BelowEqual;
    if (mnemonic == "cmova" || mnemonic == "cmovnbe") return C::Above;
    if (mnemonic == "cmovae" || mnemonic == "cmovnb" || mnemonic == "cmovnc") return C::AboveEqual;
    if (mnemonic == "cmovl" || mnemonic == "cmovnge") return C::Less;
    if (mnemonic == "cmovle" || mnemonic == "cmovng") return C::LessEqual;
    if (mnemonic == "cmovg" || mnemonic == "cmovnle") return C::Greater;
    if (mnemonic == "cmovge" || mnemonic == "cmovnl") return C::GreaterEqual;
    return C::Unknown;
}
inline uint64_t X86SelectFlags(X86SelectCondition condition) {
    const auto cf = SemanticFlagBit(SemanticFlag::Carry), zf = SemanticFlagBit(SemanticFlag::Zero);
    const auto sf = SemanticFlagBit(SemanticFlag::Sign), of = SemanticFlagBit(SemanticFlag::Overflow);
    switch (condition) {
        case X86SelectCondition::Equal: case X86SelectCondition::NotEqual: return zf;
        case X86SelectCondition::Below: case X86SelectCondition::AboveEqual: return cf;
        case X86SelectCondition::BelowEqual: case X86SelectCondition::Above: return cf | zf;
        case X86SelectCondition::Less: case X86SelectCondition::GreaterEqual: return sf | of;
        case X86SelectCondition::LessEqual: case X86SelectCondition::Greater: return sf | of | zf;
        default: return 0;
    }
}

struct RegisterSlice {
    std::string name;
    std::string storage;
    uint16_t widthBits = 0;
    uint16_t offsetBits = 0;
    bool zeroExtendsStorage = false;
    // Architectural zero registers read as a constant and discard writes.
    // Keeping those properties on the slice prevents an SSA consumer from
    // inventing mutable state for AArch64 XZR/WZR.
    bool constantZero = false;
    bool discardWrites = false;
};

struct IntermediateOperand {
    TypedOperand decoded;
    RegisterSlice reg;
    // LEA computes an address; it does not dereference its memory operand.
    bool addressOnly = false;
};

struct IntermediateOperation {
    uint64_t sourceVA = 0;
    uint32_t sourceLength = 0;
    std::string instructionText; // retained for unsupported operation rendering
    Arch architecture = Arch::X64;
    DecompileABI callingConvention = DecompileABI::Unknown;
    IntermediateOpcode opcode = IntermediateOpcode::Unknown;
    IntermediateSignedness signedness = IntermediateSignedness::Unspecified;
    uint16_t widthBits = 0;
    FlowInfo flow;
    std::vector<IntermediateOperand> operands;
    std::vector<std::string> registersRead;
    std::vector<std::string> registersWritten;
    uint64_t flagsRead = 0;
    uint64_t flagsWritten = 0; // includes potential/undefined writes
    bool readsMemory = false;
    bool writesMemory = false;
    bool unknownRegisterEffects = false;
    bool unknownMemoryEffects = false;
    bool unknownFlagEffects = false;
    bool atomic = false;
    bool repeated = false;
    // A32/Thumb instructions may conditionally preserve their destination;
    // AArch64 CSEL-like operations always execute but depend on condition flags.
    // Exact condition spelling is decoder-specific and deliberately not guessed.
    bool predicated = false;
    bool conditionDependent = false;
    bool typedOperandsAvailable = false;
    X86SelectCondition x86SelectCondition = X86SelectCondition::Unknown;
};

inline RegisterSlice DescribeRegisterSlice(std::string name, uint16_t width,
                                           Arch architecture) {
    std::transform(name.begin(), name.end(), name.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    RegisterSlice result{ name, name, width };
    if (architecture == Arch::ARM64) {
        auto numbered = [&](char prefix, unsigned limit, unsigned& index) {
            if (name.size() < 2 || name.front() != prefix) return false;
            unsigned value = 0;
            for (size_t i = 1; i < name.size(); ++i) {
                if (!std::isdigit(static_cast<unsigned char>(name[i]))) return false;
                value = value * 10u + static_cast<unsigned>(name[i] - '0');
            }
            if (value > limit) return false;
            index = value;
            return true;
        };
        unsigned index = 0;
        if (numbered('x', 30, index) || numbered('w', 30, index)) {
            const bool narrow = name.front() == 'w';
            result.storage = "x" + std::to_string(index);
            if (!result.widthBits) result.widthBits = narrow ? 32 : 64;
            result.zeroExtendsStorage = narrow;
            return result;
        }
        if (name == "fp") { result.storage = "x29"; if (!result.widthBits) result.widthBits = 64; return result; }
        if (name == "lr") { result.storage = "x30"; if (!result.widthBits) result.widthBits = 64; return result; }
        if (name == "sp" || name == "wsp") {
            const bool narrow = name == "wsp";
            result.storage = "sp";
            if (!result.widthBits) result.widthBits = narrow ? 32 : 64;
            result.zeroExtendsStorage = narrow;
            return result;
        }
        if (name == "xzr" || name == "wzr") {
            const bool narrow = name == "wzr";
            result.storage = "xzr";
            if (!result.widthBits) result.widthBits = narrow ? 32 : 64;
            result.constantZero = true;
            result.discardWrites = true;
            return result;
        }
        return result;
    }
    if (architecture == Arch::ARM || architecture == Arch::THUMB) {
        auto armStorage = [&](std::string_view canonical, uint16_t bits = 32) {
            result.storage.assign(canonical.data(), canonical.size());
            if (!result.widthBits) result.widthBits = bits;
        };
        if (name == "sp" || name == "r13") armStorage("r13");
        else if (name == "lr" || name == "r14") armStorage("r14");
        else if (name == "pc" || name == "r15") armStorage("r15");
        else if (name.size() >= 2 && name.front() == 'r') {
            bool valid = true;
            unsigned index = 0;
            for (size_t i = 1; i < name.size(); ++i) {
                valid &= std::isdigit(static_cast<unsigned char>(name[i])) != 0;
                if (valid) index = index * 10u + static_cast<unsigned>(name[i] - '0');
            }
            if (valid && index <= 15) armStorage("r" + std::to_string(index));
        }
        return result;
    }
    if (!ArchIsX86(architecture)) return result;
    static constexpr const char* names[][5] = {
        {"rax", "eax", "ax", "al", "ah"}, {"rcx", "ecx", "cx", "cl", "ch"},
        {"rdx", "edx", "dx", "dl", "dh"}, {"rbx", "ebx", "bx", "bl", "bh"},
        {"rsp", "esp", "sp", "spl", ""}, {"rbp", "ebp", "bp", "bpl", ""},
        {"rsi", "esi", "si", "sil", ""}, {"rdi", "edi", "di", "dil", ""}
    };
    for (const auto& family : names) {
        for (size_t part = 0; part < 5; ++part) {
            if (name.empty() || name != family[part]) continue;
            result.storage = architecture == Arch::X64 ? family[0] : family[1];
            const uint16_t inferred = part == 0 ? 64 : part == 1 ? 32 : part == 2 ? 16 : 8;
            if (!result.widthBits) result.widthBits = inferred;
            result.offsetBits = part == 4 ? 8 : 0;
            result.zeroExtendsStorage = architecture == Arch::X64 && part == 1;
            return result;
        }
    }
    if (architecture == Arch::X64) {
        for (unsigned i = 8; i < 16; ++i) {
            const std::string base = "r" + std::to_string(i);
            if (name == base || name == base + "d" || name == base + "w" || name == base + "b") {
                result.storage = base;
                if (!result.widthBits) result.widthBits = name == base ? 64 : name.back() == 'd' ? 32 : name.back() == 'w' ? 16 : 8;
                result.zeroExtendsStorage = name == base + "d";
                return result;
            }
        }
    }
    return result;
}

// Only the explicit low-product forms are represented by Multiply. Operand
// access and width come from the decoder, never its formatted operand text.
inline bool IsX86ExplicitRegisterMultiply(const Instruction& instruction, Arch architecture) {
    if (!ArchIsX86_32Or64(architecture)) return false;
    const auto& operands = instruction.typedOperands;
    if (operands.size() != 2 && operands.size() != 3) return false;
    const auto& destination = operands[0];
    const unsigned width = destination.widthBits;
    if ((width != 16 && width != 32 && width != 64) || (architecture == Arch::X86 && width == 64)) return false;
    auto exactRegister = [&](const TypedOperand& operand, OperandAccess access) {
        const auto canonical = DescribeRegisterSlice(operand.registerName, 0, architecture);
        return operand.kind == OperandKind::Register && operand.access == access &&
            operand.widthBits == width && canonical.widthBits == width && !canonical.offsetBits;
    };
    if (!exactRegister(destination, operands.size() == 2 ? OperandAccess::ReadWrite : OperandAccess::Write) ||
        !exactRegister(operands[1], OperandAccess::Read)) return false;
    if (operands.size() == 2) return true;
    const auto& immediate = operands[2];
    return immediate.kind == OperandKind::Immediate && immediate.access == OperandAccess::Read &&
        immediate.immediateSigned && !immediate.pcRelative &&
        (immediate.widthBits == 8 || immediate.widthBits == (width == 16 ? 16 : 32));
}

// Zydis reports a CMOV destination as Write: the old false-arm value is an
// architectural semantic input, retained separately by normalized IR binding.
inline bool IsX86RegisterConditionalMove(const Instruction& instruction, Arch architecture) {
    if (!ArchIsX86_32Or64(architecture) ||
        X86ConditionalMoveCondition(instruction.mnemonic) == X86SelectCondition::Unknown ||
        instruction.typedOperands.size() != 2) return false;
    const auto& destination = instruction.typedOperands[0];
    const auto& source = instruction.typedOperands[1];
    const auto width = destination.widthBits;
    if ((width != 16 && width != 32 && width != 64) || (architecture == Arch::X86 && width == 64)) return false;
    const auto exact = [&](const TypedOperand& operand) {
        const auto slice = DescribeRegisterSlice(operand.registerName, 0, architecture);
        return operand.kind == OperandKind::Register && operand.widthBits == width &&
            slice.widthBits == width && !slice.offsetBits;
    };
    return exact(destination) && exact(source) && source.access == OperandAccess::Read &&
        (destination.access == OperandAccess::Write || destination.access == OperandAccess::ReadWrite);
}

inline IntermediateOperation LiftInstructionSemantics(
    const Instruction& instruction, Arch architecture,
    DecompileABI abi = DecompileABI::Unknown) {
    IntermediateOperation result;
    result.sourceVA = instruction.address;
    result.sourceLength = instruction.length;
    result.instructionText = InstructionText(instruction);
    result.architecture = architecture;
    result.callingConvention = abi;
    result.flow = instruction.flow;
    result.registersRead = instruction.registersRead;
    result.registersWritten = instruction.registersWritten;
    result.flagsRead = instruction.flagsRead;
    result.flagsWritten = instruction.flagsWritten;
    result.typedOperandsAvailable = !instruction.typedOperands.empty();
    result.repeated = instruction.isRepString;
    for (InstructionPrefix prefix : instruction.prefixes) {
        result.atomic |= prefix == InstructionPrefix::Lock;
        result.repeated |= prefix == InstructionPrefix::Rep ||
            prefix == InstructionPrefix::Repe || prefix == InstructionPrefix::Repne;
    }
    std::string mnemonic = instruction.mnemonic;
    std::transform(mnemonic.begin(), mnemonic.end(), mnemonic.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (ArchIsX86_32Or64(architecture) && !result.repeated) {
        if (mnemonic == "mov" || mnemonic == "movabs") result.opcode = IntermediateOpcode::Copy;
        else if (mnemonic == "lea") result.opcode = IntermediateOpcode::Address;
        else if (mnemonic == "movzx") result.opcode = IntermediateOpcode::ZeroExtend;
        else if (mnemonic == "movsx" || mnemonic == "movsxd") result.opcode = IntermediateOpcode::SignExtend;
        else if (mnemonic == "add") result.opcode = IntermediateOpcode::Add;
        else if (mnemonic == "sub") result.opcode = IntermediateOpcode::Subtract;
        else if (mnemonic == "imul" && IsX86ExplicitRegisterMultiply(instruction, architecture))
            result.opcode = IntermediateOpcode::Multiply;
        else if (mnemonic == "and") result.opcode = IntermediateOpcode::And;
        else if (mnemonic == "or") result.opcode = IntermediateOpcode::Or;
        else if (mnemonic == "xor") result.opcode = IntermediateOpcode::Xor;
        else if (mnemonic == "not") result.opcode = IntermediateOpcode::Not;
        else if (mnemonic == "neg") result.opcode = IntermediateOpcode::Negate;
        else if (mnemonic == "cmp") result.opcode = IntermediateOpcode::Compare;
        else if (mnemonic == "test") result.opcode = IntermediateOpcode::Test;
        else if (mnemonic == "shl" || mnemonic == "sal") result.opcode = IntermediateOpcode::ShiftLeft;
        else if (mnemonic == "shr") result.opcode = IntermediateOpcode::ShiftRight;
        else if (mnemonic == "sar") result.opcode = IntermediateOpcode::ArithmeticShiftRight;
        else if (IsX86RegisterConditionalMove(instruction, architecture)) {
            result.opcode = IntermediateOpcode::Select;
            result.x86SelectCondition = X86ConditionalMoveCondition(mnemonic);
        }
        else if (mnemonic == "nop") result.opcode = IntermediateOpcode::NoOperation;
    } else if (ArchIsArm(architecture)) {
        std::string semanticMnemonic = mnemonic;
        if ((architecture == Arch::ARM || architecture == Arch::THUMB) &&
            (instruction.flagsRead & SemanticFlagBit(SemanticFlag::Condition))) {
            static constexpr std::string_view conditions[] = {
                "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl",
                "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le"
            };
            for (std::string_view condition : conditions) {
                if (semanticMnemonic.size() <= condition.size() ||
                    semanticMnemonic.compare(semanticMnemonic.size() - condition.size(),
                                             condition.size(), condition) != 0)
                    continue;
                const std::string base = semanticMnemonic.substr(
                    0, semanticMnemonic.size() - condition.size());
                // Strip a condition suffix only from a value-operation family;
                // names such as `ble` are control flow and are overridden below.
                if (base == "mov" || base == "mvn" || base == "add" ||
                    base == "sub" || base == "and" || base == "orr" ||
                    base == "eor" || base == "neg" || base == "cmp" ||
                    base == "tst" || base == "lsl" || base == "lsr" ||
                    base == "asr" || base == "mul" || base == "adr" ||
                    base.rfind("ldr", 0) == 0 || base.rfind("str", 0) == 0) {
                    semanticMnemonic = base;
                    break;
                }
            }
        }
        const auto starts = [&](std::string_view prefix) {
            return semanticMnemonic.rfind(prefix, 0) == 0;
        };
        if (semanticMnemonic == "mov") result.opcode = IntermediateOpcode::Copy;
        else if (semanticMnemonic == "adr" || semanticMnemonic == "adrp")
            result.opcode = IntermediateOpcode::Address;
        else if (semanticMnemonic == "add" || semanticMnemonic == "adds")
            result.opcode = IntermediateOpcode::Add;
        else if (semanticMnemonic == "sub" || semanticMnemonic == "subs")
            result.opcode = IntermediateOpcode::Subtract;
        else if (semanticMnemonic == "and" || semanticMnemonic == "ands")
            result.opcode = IntermediateOpcode::And;
        else if (semanticMnemonic == "orr") result.opcode = IntermediateOpcode::Or;
        else if (semanticMnemonic == "eor") result.opcode = IntermediateOpcode::Xor;
        else if (semanticMnemonic == "mvn") result.opcode = IntermediateOpcode::Not;
        else if (semanticMnemonic == "neg" || semanticMnemonic == "negs")
            result.opcode = IntermediateOpcode::Negate;
        else if (semanticMnemonic == "cmp") result.opcode = IntermediateOpcode::Compare;
        else if (semanticMnemonic == "tst") result.opcode = IntermediateOpcode::Test;
        else if (semanticMnemonic == "lsl") result.opcode = IntermediateOpcode::ShiftLeft;
        else if (semanticMnemonic == "lsr") result.opcode = IntermediateOpcode::ShiftRight;
        else if (semanticMnemonic == "asr") result.opcode = IntermediateOpcode::ArithmeticShiftRight;
        else if (semanticMnemonic == "mul") result.opcode = IntermediateOpcode::Multiply;
        else if (semanticMnemonic == "csel" || semanticMnemonic == "fcsel")
            result.opcode = IntermediateOpcode::Select;
        else if (starts("uxt")) result.opcode = IntermediateOpcode::ZeroExtend;
        else if (starts("sxt")) result.opcode = IntermediateOpcode::SignExtend;
        else if (starts("ldr") || starts("ldur") || starts("ldp"))
            result.opcode = IntermediateOpcode::Load;
        else if (starts("str") || starts("stur") || starts("stp"))
            result.opcode = IntermediateOpcode::Store;
        else if (semanticMnemonic == "nop") result.opcode = IntermediateOpcode::NoOperation;
    }
    if (InstructionIsCall(instruction)) result.opcode = IntermediateOpcode::Call;
    else if (InstructionIsReturn(instruction)) result.opcode = IntermediateOpcode::Return;
    else if (InstructionEndsBlock(instruction)) result.opcode = IntermediateOpcode::Branch;
    if (result.opcode == IntermediateOpcode::SignExtend || result.opcode == IntermediateOpcode::ArithmeticShiftRight ||
        (ArchIsX86_32Or64(architecture) && result.opcode == IntermediateOpcode::Multiply))
        result.signedness = IntermediateSignedness::Signed;
    else if (result.opcode == IntermediateOpcode::ZeroExtend || result.opcode == IntermediateOpcode::ShiftRight)
        result.signedness = IntermediateSignedness::Unsigned;
    if (architecture == Arch::ARM || architecture == Arch::THUMB) {
        result.predicated = result.opcode != IntermediateOpcode::Branch &&
                            result.opcode != IntermediateOpcode::Call &&
                            result.opcode != IntermediateOpcode::Return &&
            (result.flagsRead & SemanticFlagBit(SemanticFlag::Condition)) != 0;
    }
    result.conditionDependent = result.predicated || result.opcode == IntermediateOpcode::Select;
    auto addRegister = [](std::vector<std::string>& registers, const std::string& name) {
        if (!name.empty() && std::find(registers.begin(), registers.end(), name) == registers.end())
            registers.push_back(name);
    };
    for (const TypedOperand& operand : instruction.typedOperands) {
        IntermediateOperand lifted;
        lifted.decoded = operand;
        if (operand.kind == OperandKind::Register) {
            lifted.reg = DescribeRegisterSlice(operand.registerName, operand.widthBits, architecture);
            if (OperandReads(operand.access)) addRegister(result.registersRead, operand.registerName);
            if (OperandWrites(operand.access)) addRegister(result.registersWritten, operand.registerName);
            if (operand.access == OperandAccess::None) result.unknownRegisterEffects = true;
        } else if (operand.kind == OperandKind::Memory) {
            // x86 multi-byte NOP operands describe an address encoding, not a
            // memory access. Zydis reports that encoding with Read access.
            // Do not erase contradictory writes or unresolved access metadata.
            lifted.addressOnly = result.opcode == IntermediateOpcode::Address ||
                (ArchIsX86_32Or64(architecture) && result.opcode == IntermediateOpcode::NoOperation &&
                 operand.access == OperandAccess::Read);
            addRegister(result.registersRead, operand.baseRegister);
            addRegister(result.registersRead, operand.indexRegister);
            addRegister(result.registersRead, operand.segmentRegister);
            if (!lifted.addressOnly) {
                result.readsMemory |= OperandReads(operand.access);
                result.writesMemory |= OperandWrites(operand.access);
                result.unknownMemoryEffects |= operand.access == OperandAccess::None;
            }
        } else if (operand.kind == OperandKind::Invalid) {
            result.unknownRegisterEffects = result.unknownMemoryEffects = true;
        }
        result.operands.push_back(std::move(lifted));
    }
    if (!result.operands.empty()) {
        const auto& first = result.operands.front();
        result.widthBits = first.decoded.kind == OperandKind::Register
            ? first.reg.widthBits : first.decoded.widthBits;
    }
    // The value operations below have architectural flag effects even when a
    // compatibility decoder supplies typed operands without its flag masks.
    if (ArchIsX86_32Or64(architecture) && (!result.flagsWritten || result.opcode == IntermediateOpcode::Multiply)) {
        constexpr uint64_t arithmeticFlags = SemanticFlagBit(SemanticFlag::Carry) |
            SemanticFlagBit(SemanticFlag::Parity) | SemanticFlagBit(SemanticFlag::AuxCarry) |
            SemanticFlagBit(SemanticFlag::Zero) | SemanticFlagBit(SemanticFlag::Sign) |
            SemanticFlagBit(SemanticFlag::Overflow);
        switch (result.opcode) {
            case IntermediateOpcode::Add: case IntermediateOpcode::Subtract:
            case IntermediateOpcode::And: case IntermediateOpcode::Or:
            case IntermediateOpcode::Xor: case IntermediateOpcode::Negate:
            case IntermediateOpcode::Compare: case IntermediateOpcode::Test:
            case IntermediateOpcode::Multiply:
                // IMUL defines CF/OF and leaves the other arithmetic flags
                // undefined: all retire prior facts, including partial masks.
                result.flagsWritten |= arithmeticFlags;
                break;
            case IntermediateOpcode::ShiftLeft: case IntermediateOpcode::ShiftRight:
            case IntermediateOpcode::ArithmeticShiftRight: {
                bool zeroCount = false;
                if (result.operands.size() >= 2 &&
                    result.operands[1].decoded.kind == OperandKind::Immediate && result.widthBits) {
                    const uint64_t mask = result.widthBits == 64 ? 63 : 31;
                    zeroCount = (result.operands[1].decoded.immediate & mask) == 0;
                }
                if (!zeroCount) result.flagsWritten = arithmeticFlags;
                break;
            }
            default: break;
        }
    }
    // A call's callee is outside the decoded instruction's effect description.
    // Keep that boundary explicit; ABI-aware consumers may refine registers.
    if (result.opcode == IntermediateOpcode::Call) {
        result.unknownRegisterEffects = result.unknownMemoryEffects = result.unknownFlagEffects = true;
    } else if (!result.typedOperandsAvailable && instruction.registersRead.empty() &&
               instruction.registersWritten.empty() && result.opcode != IntermediateOpcode::NoOperation) {
        result.unknownRegisterEffects = result.unknownMemoryEffects = result.unknownFlagEffects = true;
    }
    if (ArchIsX86_32Or64(architecture)) {
        result.writesMemory |= mnemonic == "push" || result.opcode == IntermediateOpcode::Call;
        result.readsMemory |= mnemonic == "pop" || result.opcode == IntermediateOpcode::Return;
        // String instructions often have no visible operands. The implicit
        // memory walk must not disappear merely because register metadata is
        // present, and REP may perform zero or many iterations.
        if (result.repeated) result.unknownMemoryEffects = true;
        if (!result.typedOperandsAvailable) {
            const bool stringWidth = !mnemonic.empty() &&
                (mnemonic.back() == 'b' || mnemonic.back() == 'w' || mnemonic.back() == 'd' || mnemonic.back() == 'q');
            if (stringWidth) {
                const std::string base = mnemonic.substr(0, mnemonic.size()-1);
                result.writesMemory |= base == "movs" || base == "stos" || base == "ins";
                result.readsMemory |= base == "movs" || base == "lods" || base == "cmps" || base == "scas" || base == "outs";
            }
        }
    }
    // Decoder metadata identifies effects, not necessarily a supported value
    // transform. Do not promote mnemonic-only text into a typed value operation.
    if (!result.typedOperandsAvailable && result.opcode != IntermediateOpcode::Call &&
        result.opcode != IntermediateOpcode::Return && result.opcode != IntermediateOpcode::Branch &&
        result.opcode != IntermediateOpcode::NoOperation)
        result.opcode = IntermediateOpcode::Unknown;
    return result;
}

} // namespace ds
