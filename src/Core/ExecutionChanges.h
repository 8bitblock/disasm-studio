#pragma once
#include "Debugger.h"

namespace ds {
inline uint64_t ComparableRegisterValue(const Registers& registers,
                                       uint64_t Registers::* field, bool is32) {
    if (is32 && (field == &Registers::r8 || field == &Registers::r9 ||
        field == &Registers::r10 || field == &Registers::r11 ||
        field == &Registers::r12 || field == &Registers::r13 ||
        field == &Registers::r14 || field == &Registers::r15)) return 0;
    uint64_t value = registers.*field;
    if (is32) value = static_cast<uint32_t>(value);
    if (field == &Registers::rflags) value &= ~uint64_t{0x10100};
    return value;
}

// Display-only observations: the revision proves that the debugger captured a
// new context, not that exactly one instruction ran. Recording owns that proof.
struct RegisterObservationState {
    bool hasPrevious = false;

    void reset() { *this = {}; }
    bool matches(const DbgSnapshot& snapshot) const {
        return hasCurrent_ && snapshot.pauseIdentity().valid() &&
            snapshot.registerObservationRevision != 0 && revision_ == snapshot.registerObservationRevision &&
            DebugTargetIdentityMatches(owner_, {snapshot.pid, snapshot.sessionGeneration}) &&
            controlEpoch_ == snapshot.controlEpoch && thread_ == snapshot.heldStopIdentity().selected &&
            is32_ == snapshot.is32;
    }
    void observe(const DbgSnapshot& snapshot) {
        const DebugTargetIdentity owner{snapshot.pid, snapshot.sessionGeneration};
        if (!snapshot.attached() || snapshot.cleanupOnly || !owner.valid()) { reset(); return; }
        if (snapshot.state != DbgState::Paused) { hasPrevious = false; return; }
        const auto thread = snapshot.heldStopIdentity().selected;
        if (!snapshot.pauseIdentity().valid() || !thread.valid() || !snapshot.registerObservationRevision) { reset(); return; }
        const bool sameOwner = DebugTargetIdentityMatches(owner_, owner) && thread_ == thread &&
            controlEpoch_ == snapshot.controlEpoch && is32_ == snapshot.is32;
        if (!sameOwner) {
            reset(); owner_ = owner; thread_ = thread; controlEpoch_ = snapshot.controlEpoch; is32_ = snapshot.is32;
        }
        if (!hasCurrent_) {
            current_ = snapshot.regs; hasCurrent_ = true;
        } else if (revision_ != snapshot.registerObservationRevision) {
            previous_ = current_; current_ = snapshot.regs; hasPrevious = true;
        }
        revision_ = snapshot.registerObservationRevision;
    }
    bool changed(const DbgSnapshot& snapshot, uint64_t Registers::* field) const {
        return field && hasPrevious && matches(snapshot) && before(field) != after(field);
    }
    uint64_t before(uint64_t Registers::* field) const {
        return ComparableRegisterValue(previous_, field, is32_);
    }
    uint64_t after(uint64_t Registers::* field) const {
        return ComparableRegisterValue(current_, field, is32_);
    }

private:
    DebugTargetIdentity owner_{};
    DebugThreadIdentity thread_{};
    uint64_t controlEpoch_ = 0;
    bool is32_ = false, hasCurrent_ = false;
    uint64_t revision_ = 0;
    Registers previous_{}, current_{};
};

struct ExecutionRegisterChange {
    const char* name;
    uint64_t before, after;
};
struct ExecutionChanges {
    bool hasAfter = false;
    bool verifiedSingleStep = false;
    std::vector<ExecutionRegisterChange> registers;
};
// Snapshots own one target, thread and recording generation. A pair is only a
// single-step interval when the event owner recorded that provenance explicitly.
inline ExecutionChanges DescribeExecutionChanges(const ExecutionHistorySnapshot& history, size_t index) {
    ExecutionChanges result;
    if (index >= history.entries.size() || index + 1 >= history.entries.size()) return result;
    result.hasAfter = true;
    const auto& before = history.entries[index];
    const auto& after = history.entries[index + 1];
    result.verifiedSingleStep = history.target.valid() && history.tid != 0 && history.generation != 0 &&
        after.fromPreviousSingleStep && before.sequence != UINT64_MAX &&
        after.sequence == before.sequence + 1;
    struct Field { const char* name64; const char* name32; uint64_t Registers::*member; };
    static constexpr Field fields[] = {
        {"RIP", "EIP", &Registers::rip}, {"RSP", "ESP", &Registers::rsp},
        {"RBP", "EBP", &Registers::rbp}, {"RFLAGS", "EFLAGS", &Registers::rflags},
        {"RAX", "EAX", &Registers::rax}, {"RBX", "EBX", &Registers::rbx},
        {"RCX", "ECX", &Registers::rcx}, {"RDX", "EDX", &Registers::rdx},
        {"RSI", "ESI", &Registers::rsi}, {"RDI", "EDI", &Registers::rdi},
        {"R8", nullptr, &Registers::r8}, {"R9", nullptr, &Registers::r9},
        {"R10", nullptr, &Registers::r10}, {"R11", nullptr, &Registers::r11},
        {"R12", nullptr, &Registers::r12}, {"R13", nullptr, &Registers::r13},
        {"R14", nullptr, &Registers::r14}, {"R15", nullptr, &Registers::r15}
    };
    for (const auto& field : fields) {
        if (history.is32 && !field.name32) continue;
        const uint64_t a = ComparableRegisterValue(before.regs, field.member, history.is32);
        const uint64_t b = ComparableRegisterValue(after.regs, field.member, history.is32);
        if (a != b) result.registers.push_back({history.is32 ? field.name32 : field.name64, a, b});
    }
    return result;
}
} // namespace ds
