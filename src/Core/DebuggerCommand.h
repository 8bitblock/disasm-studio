#pragma once

#include "AddressTypes.h"
#include "DebugTargetIdentity.h"

namespace ds {

struct DebugSessionAuthority {
    DebugTargetIdentity target;
    uint64_t controlEpoch = 0;
    bool valid() const noexcept { return target.valid() && controlEpoch; }
    friend bool operator==(const DebugSessionAuthority& a, const DebugSessionAuthority& b) noexcept {
        return a.target.pid == b.target.pid && a.target.sessionGeneration == b.target.sessionGeneration &&
            a.controlEpoch == b.controlEpoch;
    }
};

// Exact native stop authority. A RIP of zero is valid; the session, control
// epoch, stop generation and thread distinguish otherwise identical pauses.
struct DebugPauseIdentity {
    DebugTargetIdentity target;
    uint64_t controlEpoch = 0;
    uint64_t stopGeneration = 0;
    uint32_t tid = 0;
    uint64_t rip = 0;
    bool valid() const noexcept {
        return target.valid() && controlEpoch && stopGeneration && tid;
    }
    friend bool operator==(const DebugPauseIdentity& a, const DebugPauseIdentity& b) noexcept {
        return a.target.pid == b.target.pid && a.target.sessionGeneration == b.target.sessionGeneration &&
            a.controlEpoch == b.controlEpoch && a.stopGeneration == b.stopGeneration &&
            a.tid == b.tid && a.rip == b.rip;
    }
};

enum class DebugExecutionCommand { Continue, StepInto, StepOver, StepOut };
enum class DebugCommandStatus { Rejected, Queued, Applied, Failed };
enum class DebugCommandError {
    None, InvalidPause, SessionChanged, NotPaused, CleanupOnly, ManagedPause,
    ControlEpochChanged, StopChanged, ThreadChanged, InstructionChanged,
    Busy, ThreadUnavailable, InvalidRegister, ValueOutOfRange,
    ReadFailed, WriteFailed, VerificationFailed, RollbackFailed,
    ContextUnavailable, AccumulatorChanged, InvalidArgument, DestinationUnavailable, BreakpointConflict, AllocationFailed,
    MemoryWriteFailed, TimedOut, LifecycleBusy, ExecutionFailed, ModuleChanged, OriginalMismatch, PublicationRejected, SuspensionChanged, SuspendFailed, ResumeFailed,
    ThreadLimitExceeded, HardwareSlotsFull,
};

struct DebugCommandResult {
    DebugCommandStatus status = DebugCommandStatus::Rejected;
    DebugCommandError error = DebugCommandError::None;
    bool restored = false;
    explicit operator bool() const noexcept {
        return status == DebugCommandStatus::Queued || status == DebugCommandStatus::Applied;
    }
};

inline const char* DebugCommandErrorText(DebugCommandError error) noexcept {
    switch (error) {
    case DebugCommandError::SuspensionChanged: return "the captured suspension lease no longer owns this thread";
    case DebugCommandError::SuspendFailed: return "Windows refused the thread suspension";
    case DebugCommandError::ResumeFailed: return "Windows refused to release the owned suspension; its lease remains active";
    case DebugCommandError::None: return "accepted";
    case DebugCommandError::ThreadLimitExceeded: return "the consumed thread set exceeds the bounded hardware repair capacity";
    case DebugCommandError::HardwareSlotsFull: return "all four hardware breakpoint slots are owned";
    case DebugCommandError::InvalidPause: return "the captured native pause is invalid";
    case DebugCommandError::SessionChanged: return "the debugger target or session changed";
    case DebugCommandError::NotPaused: return "the target is no longer paused";
    case DebugCommandError::CleanupOnly: return "the debugger requires cleanup before execution";
    case DebugCommandError::ManagedPause: return "this pause belongs to the managed debugger";
    case DebugCommandError::ControlEpochChanged: return "the debugger control epoch changed";
    case DebugCommandError::StopChanged: return "the captured stop was resumed or replaced";
    case DebugCommandError::ThreadChanged: return "the selected thread changed";
    case DebugCommandError::InstructionChanged: return "the paused instruction changed";
    case DebugCommandError::Busy: return "another execution command already owns this pause";
    case DebugCommandError::ThreadUnavailable: return "the paused thread handle is unavailable";
    case DebugCommandError::InvalidRegister: return "the register name is unsupported";
    case DebugCommandError::ValueOutOfRange: return "the value or register does not fit the target architecture";
    case DebugCommandError::ReadFailed: return "Windows could not read the paused thread context";
    case DebugCommandError::WriteFailed: return "Windows refused the register write; the original value was restored";
    case DebugCommandError::VerificationFailed: return "the register write did not verify; the original value was restored";
    case DebugCommandError::RollbackFailed: return "the target write failed and restoration could not be verified";
    case DebugCommandError::ContextUnavailable: return "current paused registers are unavailable";
    case DebugCommandError::AccumulatorChanged: return "the paused accumulator changed before the write";
    case DebugCommandError::InvalidArgument: return "the command argument is invalid";
    case DebugCommandError::DestinationUnavailable: return "the destination is not available executable memory";
    case DebugCommandError::BreakpointConflict: return "another breakpoint owns the destination";
    case DebugCommandError::AllocationFailed: return "the bounded command storage could not be allocated";
    case DebugCommandError::MemoryWriteFailed: return "the memory write did not commit; inspect the debugger mutation status before retrying";
    case DebugCommandError::LifecycleBusy: return "debugger lifecycle work owns admission";
    case DebugCommandError::ExecutionFailed: return "the native execution request did not complete";
    case DebugCommandError::TimedOut: return "the memory write timed out and was cancelled";
    case DebugCommandError::ModuleChanged: return "the captured runtime module was unloaded or replaced";
    case DebugCommandError::OriginalMismatch: return "the current logical bytes differ from the captured original";
    case DebugCommandError::PublicationRejected: return "the prepared FILE edit no longer belongs to this document image";
    }
    return "unknown command failure";
}

struct DebugPauseState {
    DebugPauseIdentity identity;
    bool paused = false;
    bool cleanupOnly = false;
    bool managedPause = false;
    bool contextAvailable = false;
    bool lifecycleBusy = false;
};

inline DebugCommandError ValidateDebugPause(const DebugPauseIdentity& expected,
                                           const DebugPauseState& current) noexcept {
    if (!expected.valid()) return DebugCommandError::InvalidPause;
    if (current.lifecycleBusy) return DebugCommandError::LifecycleBusy;
    if (!DebugTargetIdentityMatches(expected.target, current.identity.target))
        return DebugCommandError::SessionChanged;
    if (!current.paused) return DebugCommandError::NotPaused;
    if (current.cleanupOnly) return DebugCommandError::CleanupOnly;
    if (current.managedPause) return DebugCommandError::ManagedPause;
    if (expected.controlEpoch != current.identity.controlEpoch) return DebugCommandError::ControlEpochChanged;
    if (expected.stopGeneration != current.identity.stopGeneration) return DebugCommandError::StopChanged;
    if (expected.tid != current.identity.tid) return DebugCommandError::ThreadChanged;
    if (expected.rip != current.identity.rip) return DebugCommandError::InstructionChanged;
    if (!current.contextAvailable) return DebugCommandError::ContextUnavailable;
    return DebugCommandError::None;
}

// Native adapters supply full contexts so writes preserve all unrelated GPRs.
// A failed write may still have changed state: always restore and read it back.
// No guessed context is published when both verification reads fail.
template<class Context, class Read, class Write, class Matches>
DebugCommandResult ApplyVerifiedRegisterContext(const Context& before,
    const Context& requested, Read&& read, Write&& write, Matches&& matches,
    Context& observed, bool& observedValid) {
    observedValid = false;
    const bool written = write(requested);
    observedValid = read(observed);
    if (written && observedValid && matches(observed, requested))
        return {DebugCommandStatus::Applied, DebugCommandError::None};
    observedValid = false; // rollback can change even a successfully observed failed write
    const bool restored = write(before);
    Context finalContext{};
    const bool finalRead = read(finalContext);
    if (finalRead) { observed = finalContext; observedValid = true; }
    if (!restored || !finalRead || !matches(finalContext, before))
        return {DebugCommandStatus::Failed, DebugCommandError::RollbackFailed};
    return {DebugCommandStatus::Failed,
            written ? DebugCommandError::VerificationFailed : DebugCommandError::WriteFailed, true};
}

} // namespace ds
