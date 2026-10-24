#pragma once
#include "AttachImagePolicy.h"
#include "CodeByteSignature.h"
#include "DebugTargetIdentity.h"
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace ds {
inline constexpr size_t kActionCaptureFunctionCap = 16;
inline constexpr size_t kActionCaptureSiteCap = 64;
inline constexpr size_t kActionCaptureEventCap = 4096;
inline constexpr uint32_t kActionCaptureDurationMs = 30000;
enum class ActionCaptureSiteKind : uint8_t { FunctionEntry, Write, Call, Return };
enum class ActionCaptureEventKind : uint8_t { FunctionEntry, Write, HardwareWrite, Call, Return };
struct ActionCaptureSite {
    uint64_t moduleRva = 0;
    uint64_t functionRva = 0;
    ActionCaptureSiteKind kind = ActionCaptureSiteKind::FunctionEntry;
    CodeByteSignature signature;
    std::string label;
};
struct ActionCaptureWatch {
    uint64_t address = 0;
    uint8_t size = 1;
    std::string label;
};
struct ActionCapturePlan {
    std::string documentIdentity;
    uint64_t documentId = 0;
    uint64_t documentImageGeneration = 0;
    uint64_t documentImageRevision = 0;
    AttachedModuleIdentity expectedModule;
    std::vector<ActionCaptureSite> sites;
    std::vector<ActionCaptureWatch> watches;
    std::string actionLabel;
    uint32_t durationMs = kActionCaptureDurationMs;
    bool scopeLimited = false; // requested candidate sites were omitted before admission
};
struct ActionCaptureEvent {
    uint64_t sequence = 0, timestampMs = 0;
    uint32_t tid = 0;
    ActionCaptureEventKind kind = ActionCaptureEventKind::FunctionEntry;
    uint64_t runtimePc = 0, functionRva = 0, siteRva = 0;
    bool functionRvaValid = false, siteRvaValid = false;
    // Hardware data traps report a post-instruction PC/siteRva, NOT an exact writer.
    bool writerKnown = false;
    uint64_t memoryAddress = 0;
    std::string baseRegister, indexRegister;
    uint64_t baseValue = 0, indexValue = 0;
    int64_t displacement = 0;
    uint8_t scale = 0, addressWidthBits = 0;
    bool addressComponentsValid = false;
    uint8_t valueSize = 0;
    uint64_t before = 0, after = 0;
    bool beforeValid = false, afterValid = false, completed = false;
    uint64_t afterPc = 0, relatedSequence = 0, returnValue = 0;
    bool returnMatched = false, returnValueValid = false;
    // RAX,RBX,RCX,RDX,RSI,RDI,RBP,RSP,R8..R15. Observation only, not ABI inference.
    std::array<uint64_t, 16> registers{};
    bool registersValid = false; // successful complete thread-context read only
    std::string detail;
};
struct ActionCaptureReport {
    DebugTargetIdentity target{};
    uint64_t generation = 0, revision = 0;
    bool active = false, starting = false, complete = false;
    bool evidenceRetired = false; // historical inspection only after identity/code/analyst mutation
    bool is32 = false;
    uint64_t startedMs = 0, endedMs = 0;
    uint64_t processCreationTime100ns = 0;
    size_t armedSites = 0, skippedSites = 0, droppedEvents = 0, incompleteEvents = 0;
    std::string status;
    ActionCapturePlan plan;
    std::vector<ActionCaptureEvent> events;
};
// Checks bounds and instruction ownership before any process mutation.
bool ValidateActionCapturePlan(const ActionCapturePlan& plan, bool is32,
                              std::string* error = nullptr);
} // namespace ds
