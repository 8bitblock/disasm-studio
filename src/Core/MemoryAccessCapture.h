#pragma once
// Bounded observations from hardware data traps. A trap's instruction pointer
// is the post-access continuation, never automatically the accessing instruction.
#include "DebugTargetIdentity.h"
#include "../Disasm/IDisassembler.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <string>
#include <vector>

namespace ds {
enum class MemoryAccessCaptureState : uint8_t { None, Pending, Armed, Stopping, Stopped, Failed };
enum class MemoryAccessInstructionEvidence : uint8_t { Unresolved, BackwardCandidate, ObservedStep };
struct MemoryAccessValue {
    std::array<uint8_t, 8> bytes{};
    uint8_t validMask = 0;
    bool complete(uint8_t size) const {
        return size && size <= 8 && (validMask & ((1u << size) - 1u)) == ((1u << size) - 1u);
    }
};
struct MemoryAccessInstruction {
    uint64_t address = 0;
    uint8_t length = 0;
    std::array<uint8_t, 15> bytes{};
    std::string text;
};
struct MemoryAccessRecord {
    uint64_t sequence = 0;
    uint64_t hits = 1;
    uint32_t tid = 0;
    uint64_t stopRip = 0;
    uint64_t moduleBase = 0, moduleGeneration = 0;
    std::string moduleName;
    MemoryAccessInstructionEvidence evidence = MemoryAccessInstructionEvidence::Unresolved;
    std::vector<MemoryAccessInstruction> instructions;
    MemoryAccessValue previous, current;
    bool previousIsInstructionBefore = false;
    bool callerValid = false;
    uint64_t callerContinuation = 0;
    uint64_t callerModuleBase = 0, callerModuleGeneration = 0;
    std::string callerName;
};
struct MemoryAccessCaptureSnapshot {
    DebugTargetIdentity target{};
    uint64_t token = 0, revision = 0;
    uint64_t address = 0;
    uint8_t size = 1;
    bool readWrite = false;
    MemoryAccessCaptureState state = MemoryAccessCaptureState::None;
    uint64_t totalHits = 0, droppedRecords = 0;
    std::string status;
    std::vector<MemoryAccessRecord> records;
    bool ownsSlot() const {
        return state == MemoryAccessCaptureState::Pending || state == MemoryAccessCaptureState::Armed ||
               state == MemoryAccessCaptureState::Stopping;
    }
};
inline bool MemoryAccessRangesOverlap(uint64_t a, uint64_t an, uint64_t b, uint64_t bn) {
    if (!an || !bn || an - 1 > UINT64_MAX - a || bn - 1 > UINT64_MAX - b) return false;
    return a <= b + bn - 1 && b <= a + an - 1;
}
// Aggregate only identical captured evidence in the same mapping and thread.
// The latest before/after sample is retained; hit counts never imply every write
// had that delta, nor that the previous stopped sample immediately preceded it.
inline void AppendMemoryAccessRecord(MemoryAccessCaptureSnapshot& snapshot, MemoryAccessRecord record) {
    constexpr size_t limit = 128;
    record.sequence = ++snapshot.totalHits;
    auto sameInstruction = [](const auto& a, const auto& b) {
        return a.address == b.address && a.length == b.length && a.bytes == b.bytes;
    };
    auto same = [&](const MemoryAccessRecord& old) {
        return old.tid == record.tid && old.stopRip == record.stopRip &&
            old.moduleBase == record.moduleBase && old.moduleGeneration == record.moduleGeneration &&
            old.evidence == record.evidence && old.instructions.size() == record.instructions.size() &&
            std::equal(old.instructions.begin(), old.instructions.end(), record.instructions.begin(), sameInstruction);
    };
    if (auto it = std::find_if(snapshot.records.begin(), snapshot.records.end(), same); it != snapshot.records.end()) {
        record.hits += it->hits;
        snapshot.records.erase(it);
    } else if (snapshot.records.size() >= limit) {
        snapshot.records.erase(snapshot.records.begin());
        ++snapshot.droppedRecords;
    }
    snapshot.records.push_back(std::move(record));
    ++snapshot.revision;
}
} // namespace ds
