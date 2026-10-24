#include "Debugger.h"
#include "DebuggerInternal.h"
#include <algorithm>

namespace ds {
DebugHeldStopIdentity Debugger::heldStopIdentityLocked() const {
    if (state_ != DbgState::Paused || cleanupOnly_ || gmlSnapshot_.stop) return {};
    const uint32_t selected = activeTid_ ? activeTid_ : tid_;
    for (const auto& thread : threadHandles_) if (thread.first == selected)
        return {{{pid_, sessionGeneration_}, controlEpoch_}, stopGeneration_,
                {{pid_, sessionGeneration_}, selected, thread.incarnation}};
    return {};
}

DebugCommandError Debugger::validateThreadRequestLocked(const DebugThreadRequest& request) const {
    if (const auto error = ValidateDebugThreadRequest(request); error != DebugCommandError::None) return error;
    if (lifecycleCommandPending_ || (state_ != DbgState::Running && state_ != DbgState::Paused))
        return DebugCommandError::LifecycleBusy;
    if (!DebugTargetIdentityMatches(request.session.target, {pid_, sessionGeneration_}))
        return DebugCommandError::SessionChanged;
    if (request.session.controlEpoch != controlEpoch_) return DebugCommandError::ControlEpochChanged;
    if (cleanupOnly_ || nativeWriteRecoveryPending_) return DebugCommandError::CleanupOnly;
    if (gmlSnapshot_.stop) return DebugCommandError::ManagedPause;
    if (mutationCommandsBlockLocked()) return DebugCommandError::Busy;
    const auto found = std::find_if(threadHandles_.begin(), threadHandles_.end(),
        [&](const auto& thread) { return thread.first == request.thread.tid; });
    if (found == threadHandles_.end() || !found->second) return DebugCommandError::ThreadUnavailable;
    if (found->incarnation != request.thread.incarnation) return DebugCommandError::ThreadChanged;
    if (request.operation == DebugThreadOperation::Select) {
        if (state_ != DbgState::Paused) return DebugCommandError::NotPaused;
        const auto held = heldStopIdentityLocked();
        if (request.heldStop.generation != held.generation) return DebugCommandError::StopChanged;
        if (!(request.heldStop.selected == held.selected)) return DebugCommandError::ThreadChanged;
    } else if (request.operation == DebugThreadOperation::Thaw) {
        const bool owned = suspended_.count(found->first) != 0;
        if ((owned && found->suspensionLease != request.suspensionLease) ||
            (!owned && found->lastReleasedSuspension != request.suspensionLease))
            return DebugCommandError::SuspensionChanged;
    }
    return DebugCommandError::None;
}

DebugAdmission Debugger::admitThread(const DebugThreadRequest& request) {
    // submit owns lifecycleMtx_; event-owner consumption shares mtx_ with every
    // admission/reservation. Storage is fixed before a native API can mutate.
    DebugAdmission admission;
    {
        std::lock_guard lock(mtx_);
        if (const auto error = validateThreadRequestLocked(request); error != DebugCommandError::None)
            return {0, error};
        const auto active = commandJournal_.observe(activeExecutionCommand_);
        if (pendingCommand_.command != Cmd::None ||
            (active.phase != DebugCommandPhase::Expired && !active.terminal()) ||
            pendingThreadCommandCount_ == pendingThreadCommands_.size()) return {0, DebugCommandError::Busy};
        admission = commandJournal_.admit(DebugCommand{request});
        if (!admission) return admission;
        pendingThreadCommands_[pendingThreadCommandCount_++] = admission.id;
    }
    cmdCv_.notify_all(); // Running owner polls within its existing 100 ms event wait.
    return admission;
}

DebugCommandCancelResult Debugger::cancelThreadCommandLocked(DebugCommandId id, bool retire) {
    for (size_t i = 0; i < pendingThreadCommandCount_; ++i) {
        if (pendingThreadCommands_[i] != id) continue;
        const auto receipt = commandJournal_.observe(id);
        const auto& request = std::get<DebugThreadRequest>(receipt.request);
        DebugThreadResult result{request.thread};
        if (DebugTargetIdentityMatches(request.thread.target,{pid_,sessionGeneration_})) {
            for (const auto& thread : threadHandles_) {
                if (thread.first != request.thread.tid || thread.incarnation != request.thread.incarnation) continue;
                result.suspensionObserved = true;
                result.ownsSuspension = suspended_.count(thread.first) != 0;
                result.suspensionLease = result.ownsSuspension ? thread.suspensionLease : thread.lastReleasedSuspension;
            }
        }
        commandJournal_.completeThread(id, retire ? DebugCommandOutcome::Retired : DebugCommandOutcome::Cancelled,
            retire ? DebugCommandError::LifecycleBusy : DebugCommandError::None,
            DebugCommandEffect::Unchanged, result);
        std::move(pendingThreadCommands_.begin() + i + 1,
            pendingThreadCommands_.begin() + pendingThreadCommandCount_, pendingThreadCommands_.begin() + i);
        --pendingThreadCommandCount_;
        return DebugCommandCancelResult::Cancelled;
    }
    return DebugCommandCancelResult::TooLate;
}

void Debugger::retireThreadCommandsLocked() {
    while (pendingThreadCommandCount_) cancelThreadCommandLocked(pendingThreadCommands_[0], true);
}

void Debugger::beginTargetCommandTeardownLocked() {
    // Teardown intent revokes admission even if Running/Paused metadata remains
    // published while the original event owner settles pending native repair.
    cleanupOnly_ = true;
    retireMemoryCommandsLocked();
    retireThreadCommandsLocked();
    retireRegisterCommandsLocked();
    retireSoftwareBreakpointCommandsLocked();
    retireHardwareBreakpointCommandsLocked();
    retireObserverCommandsLocked();
}

void Debugger::retireThreadIncarnationLocked(DebugThreadIdentity thread) {
    retireRegisterThreadLocked(thread);
    for (size_t i = 0; i < pendingThreadCommandCount_;) {
        const auto id = pendingThreadCommands_[i];
        const auto receipt = commandJournal_.observe(id);
        const auto& request = std::get<DebugThreadRequest>(receipt.request);
        if (!(request.thread == thread)) { ++i; continue; }
        DebugThreadResult result{thread,request.suspensionLease};
        result.suspensionObserved = true; // exact EXIT event settles the dead incarnation
        commandJournal_.completeThread(id, DebugCommandOutcome::Retired, DebugCommandError::ThreadUnavailable,
            DebugCommandEffect::ThreadExited, result);
        std::move(pendingThreadCommands_.begin() + i + 1,
            pendingThreadCommands_.begin() + pendingThreadCommandCount_, pendingThreadCommands_.begin() + i);
        --pendingThreadCommandCount_;
    }
}

void Debugger::serviceThreadCommands(uint64_t controlEpoch, const NativeThreadControlApi* supplied) {
    const NativeThreadControlApi defaults;
    const auto& native = supplied ? *supplied : defaults;
    // The bounded queue is serviced by the event owner only. Holding mtx_ from
    // validation through terminal publication closes dequeue/admission gaps.
    std::lock_guard lock(mtx_);
    const size_t admittedCount = pendingThreadCommandCount_;
    for (size_t i = 0; i < admittedCount; ++i) {
        const auto id = pendingThreadCommands_[i];
        const auto receipt = commandJournal_.observe(id);
        const auto& request = std::get<DebugThreadRequest>(receipt.request);
        DebugThreadResult result{request.thread};
        auto finish = [&](DebugCommandOutcome outcome, DebugCommandError error, DebugCommandEffect effect) {
            commandJournal_.completeThread(id, outcome, error, effect, result);
        };
        auto error = controlEpoch == controlEpoch_ ? validateThreadRequestLocked(request) : DebugCommandError::ControlEpochChanged;
        if (error != DebugCommandError::None) {
            finish(DebugCommandOutcome::Failed, error, DebugCommandEffect::Unchanged); continue;
        }
        auto& thread = *std::find_if(threadHandles_.begin(), threadHandles_.end(),
            [&](const auto& value) { return value.first == request.thread.tid; });
        result.suspensionLease = thread.suspensionLease;
        result.suspensionObserved = true;
        result.ownsSuspension = suspended_.count(thread.first) != 0;
        const DWORD life = native.wait((HANDLE)thread.second, 0);
        if (life != WAIT_TIMEOUT) {
            if (life == WAIT_OBJECT_0) {
                suspended_.erase(thread.first);
                thread.lastReleasedSuspension = thread.suspensionLease; thread.suspensionLease = 0;
                result.ownsSuspension = false;
            }
            finish(DebugCommandOutcome::Retired, DebugCommandError::ThreadUnavailable,
                life == WAIT_OBJECT_0 ? DebugCommandEffect::ThreadExited : DebugCommandEffect::Unchanged);
            continue;
        }
        commandJournal_.beginThread(id);
        if (request.operation == DebugThreadOperation::Select) {
            Registers registers{};
            const bool read = native.read ? native.read(thread.second, registers) : ctxReadFull(thread.second, registers);
            if (!read) {
                if (activeTid_ == thread.first) registersOwner_ = {};
                finish(DebugCommandOutcome::Failed, DebugCommandError::ContextUnavailable, DebugCommandEffect::Unchanged);
                continue;
            }
            // Every successful explicit recapture is a new observation, even
            // when the selected TID and actual RIP (including zero) are equal.
            retireCallStackLocked();
            if (++stopGeneration_ == 0) ++stopGeneration_;
            activeTid_ = thread.first;
            publishRegisterContextLocked(activeTid_, registers);
            for (auto& row : threadList_) if (row.tid == thread.first) {
                row.rip = registers.rip; row.ripValid = true;
            }
            result.pause = pauseStateLocked().identity;
            result.instruction = RuntimeVA{registers.rip};
            finish(DebugCommandOutcome::Succeeded, DebugCommandError::None, DebugCommandEffect::ThreadSelected);
        } else if (request.operation == DebugThreadOperation::Freeze) {
            if (result.ownsSuspension) {
                finish(DebugCommandOutcome::Succeeded, DebugCommandError::None, DebugCommandEffect::Unchanged); continue;
            }
            if (nextSuspensionLease_ == UINT64_MAX) {
                finish(DebugCommandOutcome::Failed, DebugCommandError::Busy, DebugCommandEffect::Unchanged); continue;
            }
            // Allocate the count owner before SuspendThread. No throwing work
            // may follow a successful increment before its lease is published.
            try { suspended_.insert(thread.first); }
            catch (...) {
                finish(DebugCommandOutcome::Failed, DebugCommandError::AllocationFailed, DebugCommandEffect::Unchanged); continue;
            }
            const DWORD previous = native.suspend((HANDLE)thread.second);
            if (previous == DWORD(-1)) {
                suspended_.erase(thread.first);
                finish(DebugCommandOutcome::Failed, DebugCommandError::SuspendFailed, DebugCommandEffect::Unchanged); continue;
            }
            thread.suspensionLease = ++nextSuspensionLease_;
            result.suspensionLease = thread.suspensionLease;
            result.ownsSuspension = result.acquiredSuspension = result.nativeCountKnown = true;
            result.nativePreviousCount = previous;
            finish(DebugCommandOutcome::Succeeded, DebugCommandError::None, DebugCommandEffect::SuspensionAcquired);
        } else {
            result.suspensionLease = request.suspensionLease;
            if (!result.ownsSuspension) {
                finish(DebugCommandOutcome::Succeeded, DebugCommandError::None, DebugCommandEffect::Unchanged); continue;
            }
            const DWORD previous = native.resume((HANDLE)thread.second);
            if (previous == DWORD(-1)) {
                finish(DebugCommandOutcome::Failed, DebugCommandError::ResumeFailed, DebugCommandEffect::Unchanged); continue;
            }
            thread.lastReleasedSuspension = thread.suspensionLease; thread.suspensionLease = 0;
            suspended_.erase(thread.first);
            result.ownsSuspension = false; result.nativeCountKnown = true; result.nativePreviousCount = previous;
            finish(DebugCommandOutcome::Succeeded, DebugCommandError::None,
                previous ? DebugCommandEffect::SuspensionReleased : DebugCommandEffect::Unchanged);
        }
    }
    pendingThreadCommandCount_ = 0;
}
} // namespace ds
