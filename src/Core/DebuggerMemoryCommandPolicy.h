#pragma once
#include "DebuggerCommand.h"
#include <cstdint>

namespace ds::debugger_detail {

// A provisional native write owns its exact pause until the event owner settles
// commit or rollback. Call every method under the debugger's command lock. The
// FILE publication callback runs inline between claimPublication and
// publicationFinished, with that lock released; it must never retain a lease.
enum class MemoryDecisionPhase {
    Invalid, Queued, Applying, AwaitingDecision, DecisionClaimed,
    CommitRequested, RollbackRequested, RollingBack, Recovering, RetirementPending, Terminal
};
enum class MemoryRollbackReason {
    None, Cancelled, Deadline, OwnerRetired, AuthorityLost,
    PublicationRejected, NativeFailure
};
enum class MemoryDecisionRequest { Pending, CompletedUnchanged, TooLate, AlreadyTerminal, Invalid };
enum class MemoryOwnerAction { Wait, Commit, Rollback, Retire, Complete };
enum class MemorySettlement {
    None, Unchanged, VerifiedCommitted, VerifiedRestored,
    ChangedOrUnknown, RecoveryRequired, TargetExited
};

class ProvisionalMemoryDecision {
public:
    ProvisionalMemoryDecision(uint64_t commandId, DebugPauseIdentity pause) noexcept
        : commandId_(commandId), pause_(pause),
          phase_(commandId && pause.valid() ? MemoryDecisionPhase::Queued : MemoryDecisionPhase::Invalid) {}

    uint64_t commandId() const noexcept { return commandId_; }
    DebugPauseIdentity pause() const noexcept { return pause_; }
    MemoryDecisionPhase phase() const noexcept { return phase_; }
    MemoryRollbackReason rollbackReason() const noexcept { return rollbackReason_; }
    MemorySettlement settlement() const noexcept { return settlement_; }
    bool publicationApplied() const noexcept { return publicationApplied_; }
    bool retirementRequested() const noexcept { return retirementRequested_; }
    bool blocksConflictingCommands() const noexcept {
        return phase_ != MemoryDecisionPhase::Invalid && phase_ != MemoryDecisionPhase::Terminal;
    }
    MemoryOwnerAction ownerAction() const noexcept {
        switch (phase_) {
        case MemoryDecisionPhase::CommitRequested: return MemoryOwnerAction::Commit;
        case MemoryDecisionPhase::RollbackRequested:
        case MemoryDecisionPhase::Recovering: return MemoryOwnerAction::Rollback;
        case MemoryDecisionPhase::RetirementPending: return MemoryOwnerAction::Retire;
        case MemoryDecisionPhase::Terminal: return MemoryOwnerAction::Complete;
        default: return MemoryOwnerAction::Wait;
        }
    }

    bool beginApply() noexcept {
        if (phase_ != MemoryDecisionPhase::Queued) return false;
        phase_ = MemoryDecisionPhase::Applying;
        return true;
    }
    bool prepared(uint64_t decisionDeadline) noexcept {
        if (phase_ != MemoryDecisionPhase::Applying) return false;
        deadline_ = decisionDeadline;
        phase_ = MemoryDecisionPhase::AwaitingDecision;
        return true;
    }

    MemoryDecisionRequest requestRollback(MemoryRollbackReason reason) noexcept {
        if (phase_ == MemoryDecisionPhase::Invalid || reason == MemoryRollbackReason::None)
            return MemoryDecisionRequest::Invalid;
        if (phase_ == MemoryDecisionPhase::Terminal) return MemoryDecisionRequest::AlreadyTerminal;
        // Lifecycle may announce intent after the FILE decision won, but may
        // not turn a successful FILE publication into an unannounced rollback.
        if (reason == MemoryRollbackReason::OwnerRetired) retirementRequested_ = true;
        if (phase_ == MemoryDecisionPhase::DecisionClaimed || phase_ == MemoryDecisionPhase::CommitRequested ||
            phase_ == MemoryDecisionPhase::RetirementPending)
            return MemoryDecisionRequest::TooLate;
        if (rollbackReason_ == MemoryRollbackReason::None) rollbackReason_ = reason;
        if (phase_ == MemoryDecisionPhase::Queued) {
            phase_ = MemoryDecisionPhase::Terminal;
            settlement_ = MemorySettlement::Unchanged; // beginApply never ran
            return MemoryDecisionRequest::CompletedUnchanged;
        }
        if (phase_ != MemoryDecisionPhase::RollingBack && phase_ != MemoryDecisionPhase::Recovering)
            phase_ = MemoryDecisionPhase::RollbackRequested;
        return MemoryDecisionRequest::Pending;
    }

    bool expire(uint64_t now) noexcept {
        if (phase_ != MemoryDecisionPhase::AwaitingDecision || now < deadline_) return false;
        requestRollback(MemoryRollbackReason::Deadline);
        return true;
    }
    DebugCommandError claimPublication(uint64_t commandId, const DebugPauseState& current,
                                      uint64_t now) noexcept {
        if (commandId != commandId_ || !commandId || phase_ == MemoryDecisionPhase::Invalid)
            return DebugCommandError::InvalidArgument;
        if (phase_ != MemoryDecisionPhase::AwaitingDecision) return DebugCommandError::Busy;
        if (expire(now)) return DebugCommandError::TimedOut;
        const auto authority = ValidateDebugPause(pause_, current);
        if (authority != DebugCommandError::None) {
            requestRollback(MemoryRollbackReason::AuthorityLost);
            return authority;
        }
        phase_ = MemoryDecisionPhase::DecisionClaimed;
        return DebugCommandError::None;
    }
    bool publicationFinished(bool applied) noexcept {
        if (phase_ != MemoryDecisionPhase::DecisionClaimed) return false;
        publicationApplied_ = applied;
        if (processExited_) {
            if (!applied) rollbackReason_ = MemoryRollbackReason::PublicationRejected;
            phase_ = MemoryDecisionPhase::RetirementPending;
            return true;
        }
        if (applied) phase_ = MemoryDecisionPhase::CommitRequested;
        else {
            rollbackReason_ = MemoryRollbackReason::PublicationRejected;
            phase_ = MemoryDecisionPhase::RollbackRequested;
        }
        return true;
    }

    // Called only after the owner installed the preallocated breakpoint-shadow
    // delta. This has no native I/O: preparation settled every environment debt.
    bool committed() noexcept {
        if (phase_ != MemoryDecisionPhase::CommitRequested) return false;
        phase_ = MemoryDecisionPhase::Terminal;
        settlement_ = MemorySettlement::VerifiedCommitted;
        return true;
    }
    // Only the owner may supply this fact, from the retained original process
    // handle. Even real process exit cannot interrupt an inline FILE callback;
    // settle it after that callback returns, retaining whether FILE published.
    bool settleExitedProcess() noexcept {
        if (phase_ == MemoryDecisionPhase::Invalid || phase_ == MemoryDecisionPhase::Terminal) return false;
        retirementRequested_ = true;
        processExited_ = true; // irreversible original-handle fact, never an adapter replay obligation
        if (phase_ == MemoryDecisionPhase::DecisionClaimed) return false;
        phase_ = MemoryDecisionPhase::Terminal;
        settlement_ = MemorySettlement::TargetExited;
        return true;
    }
    bool beginRollback() noexcept {
        if (ownerAction() != MemoryOwnerAction::Rollback) return false;
        phase_ = MemoryDecisionPhase::RollingBack;
        return true;
    }
    // Evidence comes from native byte/protection/cache reconciliation, never a
    // write count. Unknown and superseding bytes cannot certify restoration.
    bool rollbackSettled(MemorySettlement evidence) noexcept {
        if (phase_ != MemoryDecisionPhase::RollingBack ||
            (evidence != MemorySettlement::VerifiedRestored &&
             evidence != MemorySettlement::ChangedOrUnknown &&
             evidence != MemorySettlement::RecoveryRequired &&
             evidence != MemorySettlement::TargetExited)) return false;
        settlement_ = evidence;
        phase_ = evidence == MemorySettlement::RecoveryRequired
            ? MemoryDecisionPhase::Recovering : MemoryDecisionPhase::Terminal;
        return true;
    }

private:
    uint64_t commandId_ = 0;
    DebugPauseIdentity pause_;
    MemoryDecisionPhase phase_ = MemoryDecisionPhase::Invalid;
    MemoryRollbackReason rollbackReason_ = MemoryRollbackReason::None;
    MemorySettlement settlement_ = MemorySettlement::None;
    uint64_t deadline_ = 0;
    bool publicationApplied_ = false;
    bool retirementRequested_ = false;
    bool processExited_ = false;
};
} // namespace ds::debugger_detail
