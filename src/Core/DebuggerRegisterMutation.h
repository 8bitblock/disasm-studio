#pragma once
#include "DebuggerThreadCommands.h"
#include "RegisterState.h"

namespace ds {
enum class DebugRegisterMutationPhase { Empty, Prepared, Applied, Restored, Recovering, Cancelled, ThreadExited };

// One full-context native mutation. The adapter retains the original thread
// handle and checks its incarnation; this owner never substitutes another TID.
// There is no operation that drops unverified restoration debt.
class DebugRegisterMutation {
    DebugThreadIdentity thread_;
    Registers before_, requested_, observed_;
    DebugRegisterMutationPhase phase_ = DebugRegisterMutationPhase::Empty;
    DebugCommandError cause_ = DebugCommandError::None;
    bool observedValid_ = false;
    template<class Write>
    static bool guardedWrite(Write& write, const Registers& value) noexcept {
        try { return write(value); } catch (...) { return false; }
    }
    template<class Read>
    bool observe(Read& read) noexcept {
        observedValid_ = false;
        Registers value;
        try { if (!read(value)) return false; } catch (...) { return false; }
        observed_ = value;
        observedValid_ = true;
        return true;
    }
public:
    bool prepare(DebugThreadIdentity thread, const Registers& before, const Registers& requested) noexcept {
        if (phase_ != DebugRegisterMutationPhase::Empty || !thread.valid()) return false;
        thread_ = thread; before_ = before; requested_ = requested;
        phase_ = DebugRegisterMutationPhase::Prepared;
        return true;
    }
    DebugRegisterMutationPhase phase() const noexcept { return phase_; }
    const DebugThreadIdentity& thread() const noexcept { return thread_; }
    const Registers& before() const noexcept { return before_; }
    const Registers& requested() const noexcept { return requested_; }
    const Registers& observed() const noexcept { return observed_; }
    bool observedValid() const noexcept { return observedValid_; }
    bool repairPending() const noexcept { return phase_ == DebugRegisterMutationPhase::Recovering; }
    DebugCommandError originalFailure() const noexcept { return cause_; }

    template<class Read, class Write>
    DebugCommandResult apply(DebugThreadIdentity current, Read&& read, Write&& write) noexcept {
        if (phase_ != DebugRegisterMutationPhase::Prepared)
            return {DebugCommandStatus::Rejected, DebugCommandError::Busy};
        if (current != thread_)
            return {DebugCommandStatus::Rejected, DebugCommandError::ThreadChanged};
        // Native false or an injected adapter exception may follow a real
        // effect. Publish repair ownership before the first possible write.
        phase_ = DebugRegisterMutationPhase::Recovering;
        const bool written = guardedWrite(write, requested_);
        const bool readBack = observe(read);
        if (written && readBack && observed_ == requested_) {
            phase_ = DebugRegisterMutationPhase::Applied;
            return {DebugCommandStatus::Applied, DebugCommandError::None};
        }
        cause_ = written ? DebugCommandError::VerificationFailed : DebugCommandError::WriteFailed;
        return restore(current, read, write);
    }
    template<class Read, class Write>
    DebugCommandResult restore(DebugThreadIdentity current, Read&& read, Write&& write) noexcept {
        if (!repairPending()) return {DebugCommandStatus::Rejected, DebugCommandError::Busy};
        if (current != thread_) return {DebugCommandStatus::Rejected, DebugCommandError::ThreadChanged};
        observedValid_ = false; // the pre-rollback observation is no longer current
        const bool written = guardedWrite(write, before_);
        const bool readBack = observe(read);
        if (!written || !readBack || observed_ != before_)
            return {DebugCommandStatus::Failed, DebugCommandError::RollbackFailed};
        phase_ = DebugRegisterMutationPhase::Restored;
        return {DebugCommandStatus::Failed, cause_, true};
    }
    bool cancelBeforeMutation() noexcept {
        if (phase_ != DebugRegisterMutationPhase::Prepared) return false;
        phase_ = DebugRegisterMutationPhase::Cancelled;
        return true;
    }
    // The native owner must prove this original handle exited before calling.
    // A replacement incarnation cannot discharge the old thread's repair.
    bool retireAfterProvenThreadExit(DebugThreadIdentity exited) noexcept {
        if (exited != thread_ || (phase_ != DebugRegisterMutationPhase::Prepared && !repairPending())) return false;
        phase_ = DebugRegisterMutationPhase::ThreadExited;
        observedValid_ = false;
        return true;
    }
};
} // namespace ds
