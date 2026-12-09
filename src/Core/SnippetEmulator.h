#pragma once
//
// SnippetEmulator.h
// Pure Foundation deterministic x86/x64 sandboxed snippet emulator operating
// directly on an immutable BinaryFile view and an IDisassembler engine.
//
// Features:
//  - Copy-on-write virtual memory backed by BinaryFile section mappings (so
//    active byte patches and prerequisite literal patches execute faithfully).
//  - Dedicated 16 KiB virtual stack with sentinel return termination.
//  - Scratch heap string allocator for seeding register arguments (e.g.
//    Startup Prerequisite valid examples in RCX/RDX/R8/R9/RDI/RSI).
//  - Bounded step budget (max 512 instructions), register delta tracking,
//    RFLAGS (ZF/CF/SF/OF) evaluation, and external/IAT API call stubbing.
//
// Pure C++20: zero Win32, filesystem, or UI dependencies.
//
#include "BinaryFile.h"
#include "../Disasm/IDisassembler.h"

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace ds {

struct SnippetEmulatorRegisters {
    uint64_t rip = 0;
    uint64_t rsp = 0x00007FFEF000ull;
    uint64_t rbp = 0x00007FFEF040ull;
    uint64_t rax = 0;
    uint64_t rbx = 0;
    uint64_t rcx = 0x00001000ull;
    uint64_t rdx = 0x00002000ull;
    uint64_t rsi = 0;
    uint64_t rdi = 0;
    uint64_t r8  = 0;
    uint64_t r9  = 0;
    bool zf = false;
    bool cf = false;
    bool sf = false;
    bool of = false;
};

struct SnippetStringSeed {
    std::string registerName; // "rcx", "rdx", "r8", "r9", "rdi", "rsi"
    std::string value;
};

struct SnippetEmulatorRequest {
    uint64_t startVA = 0;
    uint64_t stopVA = 0;
    bool hasStopVA = false;
    uint32_t maxSteps = 128;
    bool followInternalCalls = true;
    uint64_t defaultExternalStubReturn = 1;
    SnippetEmulatorRegisters initialRegisters;
    bool useCustomInitialRegisters = false;
    std::vector<SnippetStringSeed> stringSeeds;
};

enum class SnippetStopReason : uint8_t {
    Returned = 0,
    ReachedStopVA,
    StepBudgetReached,
    UnmappedOrDecodeError,
    Trap,
};

inline const char* SnippetStopReasonName(SnippetStopReason r) noexcept {
    switch (r) {
    case SnippetStopReason::Returned:              return "Returned";
    case SnippetStopReason::ReachedStopVA:         return "Reached Stop VA";
    case SnippetStopReason::StepBudgetReached:     return "Step Budget Reached";
    case SnippetStopReason::UnmappedOrDecodeError: return "Unmapped / Decode Stop";
    case SnippetStopReason::Trap:                  return "Trap (INT3)";
    }
    return "Stopped";
}

struct SnippetStepRecord {
    uint32_t step = 0;
    uint64_t va = 0;
    std::string instructionText;
    std::string regDeltaSummary;
    std::string flagsSummary;
    std::string note;
};

struct SnippetStubCallRecord {
    uint32_t step = 0;
    uint64_t callSiteVA = 0;
    uint64_t targetVA = 0;
    std::string symbolOrTarget;
    std::string argsPreview;
    uint64_t returnValue = 0;
};

struct SnippetEmulatorResult {
    bool ok = false;
    uint64_t startVA = 0;
    uint64_t finalVA = 0;
    uint32_t stepsExecuted = 0;
    SnippetStopReason stopReason = SnippetStopReason::UnmappedOrDecodeError;
    SnippetEmulatorRegisters initialRegisters;
    SnippetEmulatorRegisters finalRegisters;
    std::vector<SnippetStepRecord> trace;
    std::vector<SnippetStubCallRecord> stubbedCalls;
    std::vector<std::pair<std::string, uint64_t>> allocatedStrings;
};

SnippetEmulatorResult EmulateBinarySnippet(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const SnippetEmulatorRequest& request);

} // namespace ds
