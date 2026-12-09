#pragma once
//
// StackFrameAnalyzer.h
// Pure C++20 Foundation static stack-frame layout analyzer for a function's
// prologue/body instructions (saved registers, Win64 shadow space, local
// [rbp-disp] / [rsp+disp] variables, stack canary hints, and frame allocation).
//
#include "BinaryFile.h"
#include "../Disasm/IDisassembler.h"

#include <cstdint>
#include <string>
#include <vector>

namespace ds {

enum class StackSlotRole : uint8_t {
    ReturnAddress = 0,
    SavedRegister,
    ShadowSpace,
    StackCanary,
    LocalVariable,
    IncomingArg,
};

struct StaticStackSlot {
    int64_t frameOffset = 0; // relative to canonical entry RSP (negative = below entry RSP)
    uint32_t sizeBytes = 8;
    StackSlotRole role = StackSlotRole::LocalVariable;
    std::string name;
    std::string typeHint;
    uint32_t readCount = 0;
    uint32_t writeCount = 0;
    uint64_t firstAccessVA = 0;
};

struct FunctionStackFrameLayout {
    uint64_t functionVA = 0;
    bool is64Bit = true;
    bool usesFramePointer = false;
    bool hasShadowSpace = false;
    bool hasStackCanary = false;
    uint32_t localAllocationBytes = 0;
    uint32_t pushedRegisterBytes = 0;
    uint32_t totalFrameBytes = 0;
    std::vector<std::string> savedRegisters;
    std::vector<StaticStackSlot> slots;
};

FunctionStackFrameLayout AnalyzeFunctionStackFrame(
    uint64_t functionVA,
    bool is64Bit,
    bool isWin64Abi,
    const std::vector<Instruction>& instructions);

FunctionStackFrameLayout AnalyzeFunctionStackFrameFromBinary(
    const BinaryFile& binary,
    IDisassembler& decoder,
    uint64_t functionVA,
    size_t maxInstructions = 256);

} // namespace ds
