#pragma once
#include "DebuggerCommand.h"
#include <optional>

namespace ds {
// Minted by the event owner at CREATE_PROCESS/CREATE_THREAD, never from a TID,
// handle value, context address or hash. An exited incarnation cannot revive.
struct DebugThreadIdentity {
    DebugTargetIdentity target;
    uint32_t tid = 0;
    uint64_t incarnation = 0;
    bool valid() const noexcept { return target.valid() && tid && incarnation; }
    friend bool operator==(const DebugThreadIdentity& a, const DebugThreadIdentity& b) noexcept {
        return a.target.pid == b.target.pid && a.target.sessionGeneration == b.target.sessionGeneration &&
            a.tid == b.tid && a.incarnation == b.incarnation;
    }
};

// A held event can be recaptured even when its register read failed. This is
// deliberately weaker than DebugPauseIdentity: Select can recapture it, and
// session/module-bound breakpoint requests may use it only as a stale-stop
// guard. It never grants register, execution or analyst-memory-write authority.
struct DebugHeldStopIdentity {
    DebugSessionAuthority session;
    uint64_t generation = 0;
    DebugThreadIdentity selected;
    bool valid() const noexcept {
        return session.valid() && generation && selected.valid() &&
            DebugTargetIdentityMatches(session.target, selected.target);
    }
    friend bool operator==(const DebugHeldStopIdentity&, const DebugHeldStopIdentity&) noexcept = default;
};

enum class DebugThreadOperation { Select, Freeze, Thaw };
struct DebugThreadRequest {
    DebugSessionAuthority session;
    DebugThreadIdentity thread;
    DebugThreadOperation operation = DebugThreadOperation::Select;
    DebugHeldStopIdentity heldStop;
    uint64_t suspensionLease = 0; // mandatory for Thaw; never inferred by TID
};
struct DebugThreadResult {
    DebugThreadIdentity thread;
    uint64_t suspensionLease = 0;
    bool suspensionObserved = false; // refused/retired owner is not a known thaw
    bool ownsSuspension = false;
    bool acquiredSuspension = false; // false for duplicate Freeze; no new +1
    bool nativeCountKnown = false;
    uint32_t nativePreviousCount = 0;
    DebugPauseIdentity pause;
    std::optional<RuntimeVA> instruction;
};
inline DebugCommandError ValidateDebugThreadRequest(const DebugThreadRequest& request) noexcept {
    if (!request.session.valid() || !request.thread.valid() ||
        !DebugTargetIdentityMatches(request.session.target, request.thread.target))
        return DebugCommandError::InvalidArgument;
    switch (request.operation) {
    case DebugThreadOperation::Select:
        return request.heldStop.valid() && request.heldStop.session == request.session && !request.suspensionLease
            ? DebugCommandError::None : DebugCommandError::InvalidPause;
    case DebugThreadOperation::Freeze:
        return !request.heldStop.valid() && !request.suspensionLease
            ? DebugCommandError::None : DebugCommandError::InvalidArgument;
    case DebugThreadOperation::Thaw:
        return !request.heldStop.valid() && request.suspensionLease
            ? DebugCommandError::None : DebugCommandError::InvalidArgument;
    }
    return DebugCommandError::InvalidArgument;
}
} // namespace ds
