#pragma once
#include "DebuggerCommand.h"
#include "DebuggerMemoryCommands.h"
#include "DebuggerThreadCommands.h"
#include "DebuggerSoftwareBreakpointCommands.h"
#include "DebuggerRegisterCommands.h"
#include "DebuggerHardwareCommands.h"
#include "DebuggerObserverCommands.h"
#include <array>
#include <algorithm>
#include <string_view>
#include <variant>
#include <type_traits>
#include <memory>

namespace ds {

using DebugCommandId = uint64_t;
struct DebugExecutionRequest {
    DebugExecutionCommand operation;
    DebugPauseIdentity pause;
};
struct DebugRecordingRequest { DebugPauseIdentity pause; };
enum class DebugRunToSharing { RequireExclusive, AllowSupportedOwners };
struct DebugRunToRequest {
    DebugPauseIdentity pause;
    RuntimeVA destination{};
    uint64_t correlation = 0; // caller metadata, never command authority
    DebugRunToSharing sharing = DebugRunToSharing::RequireExclusive;
};
using DebugCommand = std::variant<DebugExecutionRequest, DebugRecordingRequest, DebugRunToRequest, DebugMemoryWriteRequest, DebugThreadRequest, DebugSoftwareBreakpointRequest, DebugRegisterRequest, DebugHardwareBreakpointRequest, DebugObserverRequest, DebugGmlNumericRequest>;
using DebugCommandDescription = std::variant<DebugExecutionRequest, DebugRecordingRequest, DebugRunToRequest, DebugMemoryWriteDescription, DebugThreadRequest, DebugSoftwareBreakpointDescription, DebugRegisterDescription, DebugHardwareBreakpointRequest, DebugObserverDescription, DebugGmlNumericRequest>;

template<class Command>
inline DebugPauseIdentity DebugCommandPause(const Command& command) noexcept {
    return std::visit([](const auto& request) {
        if constexpr (requires { request.authority; }) return DebugMemoryPause(request.authority);
        else if constexpr (requires { request.session; }) return DebugPauseIdentity{};
        else return request.pause;
    }, command);
}

template<class Command>
inline DebugSessionAuthority DebugCommandSession(const Command& command) noexcept {
    return std::visit([](const auto& request) {
        if constexpr (requires { request.authority; }) return DebugMemorySession(request.authority);
        else if constexpr (requires { request.session; }) return request.session;
        else return DebugSessionAuthority{request.pause.target, request.pause.controlEpoch};
    }, command);
}
enum class DebugCommandPhase { Queued, Executing, AwaitingStop, PausedBeforeGoal, Recovering, Terminal, Expired,
                               AwaitingDecision, DecisionClaimed, RollingBack };
enum class DebugCommandOutcome { None, Succeeded, Interrupted, Failed, Cancelled, Superseded, Retired };
enum class DebugCommandEffect { Unchanged, DispatchAttempted, ExecutionResumed, RecoveryRequired,
    MemoryPrepared, VerifiedCommitted, VerifiedRestored, PartiallyCommitted, ChangedOrUnknown, TargetExited, ThreadSelected, SuspensionAcquired, SuspensionReleased, ThreadExited,
    SoftwareBreakpointApplied, SoftwareBreakpointPartiallyApplied, MappingRetired, RegisterApplied, HardwareBreakpointApplied, HardwareBreakpointCleared, ObserverPolicyApplied };
enum class DebugCommandCancelResult { Cancelled, AlreadyTerminal, TooLate, Unknown, Pending };
enum class DebugRetirementBoundary { QueuedOnly, OwnerReleased, RecoveryRequired };
struct DebugAdmission {
    DebugCommandId id = 0;
    DebugCommandError error = DebugCommandError::None;
    explicit operator bool() const noexcept { return id != 0; }
};
struct DebugCommandObservation {
    DebugCommandId id = 0;
    DebugCommandDescription request{DebugRecordingRequest{}};
    DebugCommandPhase phase = DebugCommandPhase::Expired;
    DebugCommandOutcome outcome = DebugCommandOutcome::None;
    DebugCommandEffect effect = DebugCommandEffect::Unchanged;
    DebugCommandError error = DebugCommandError::None;
    DebugPauseIdentity stop;
    uint64_t revision = 0;
    std::array<char, 256> detail{};
    size_t memoryCompletedSpans = 0;
    std::shared_ptr<const DebugMemoryWriteReport> memoryResult;
    std::optional<DebugThreadResult> threadResult;
    std::shared_ptr<const DebugSoftwareBreakpointReport> softwareBreakpointResult;
    std::shared_ptr<const DebugRegisterReport> registerResult;
    std::shared_ptr<const DebugHardwareBreakpointReport> hardwareResult;
    std::optional<DebugObserverReport> observerResult;
    bool registerContextAttempted = false;
    bool terminal() const noexcept { return phase == DebugCommandPhase::Terminal; }
};

// Owner-locked bounded receipts. Active commands are never evicted. Terminal
// eviction is explicit (Expired), IDs never reset across debugger sessions,
// and publication needs no allocation after admission.
class DebugCommandJournal {
public:
    static constexpr size_t capacity = 128;
    DebugAdmission admit(const DebugCommand& request) noexcept {
        DebugCommandDescription description;
        const auto error = std::visit([&](const auto& value) {
            if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugMemoryWriteRequest>) {
                const auto checked = ValidateDebugMemoryRequest(value);
                if (!checked) return checked.error;
                description = checked.description;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugSoftwareBreakpointRequest>) {
                const auto checked = ValidateDebugSoftwareBreakpointRequest(value);
                if (!checked) return checked.error;
                description = checked.description;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugRegisterRequest>) {
                const auto checked = ValidateDebugRegisterRequest(value);
                if (!checked) return checked.error;
                description = checked.description;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugHardwareBreakpointRequest>) {
                const auto error = ValidateDebugHardwareBreakpointRequest(value);
                if (error != DebugCommandError::None) return error;
                description = value;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugThreadRequest>) {
                const auto error = ValidateDebugThreadRequest(value);
                if (error != DebugCommandError::None) return error;
                description = value;
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugObserverRequest>) {
                const auto error=ValidateDebugObserverRequest(value); if(error!=DebugCommandError::None)return error;
                description=DescribeDebugObserver(value);
            } else if constexpr (std::is_same_v<std::decay_t<decltype(value)>, DebugGmlNumericRequest>) {
                const auto error=ValidateDebugGmlNumericRequest(value);if(error!=DebugCommandError::None)return error;
                description=value;
            } else description = value;
            return DebugCommandError::None;
        }, request);
        if (error != DebugCommandError::None) return {0, error};
        return admitDescription(description);
    }
    // Admission adapter has already validated and moved the byte payload into
    // its bounded queue. Never copy that payload merely to journal admission.
    DebugAdmission admitDescription(const DebugCommandDescription& description) noexcept {
        if (nextId_ == UINT64_MAX) return {0, DebugCommandError::Busy};
        DebugCommandObservation* slot = nullptr;
        for (auto& entry : entries_) {
            if (!entry.id) { slot = &entry; break; }
            if (entry.terminal() && (!slot || entry.id < slot->id)) slot = &entry;
        }
        if (!slot) return {0, DebugCommandError::Busy};
        *slot = {};
        slot->id = ++nextId_;
        slot->request = description;
        slot->phase = DebugCommandPhase::Queued;
        slot->revision = ++revision_;
        return {slot->id, DebugCommandError::None};
    }
    DebugCommandObservation observe(DebugCommandId id) const noexcept {
        for (const auto& entry : entries_) if (entry.id && entry.id == id) return entry;
        DebugCommandObservation missing; missing.id = id; return missing;
    }
    bool phase(DebugCommandId id, DebugCommandPhase phase,
               DebugPauseIdentity stop = {}) noexcept {
        auto* entry = active(id);
        if (!entry || isSeparateFamily(*entry) || !((entry->phase == DebugCommandPhase::Queued && phase == DebugCommandPhase::Executing) ||
                        (entry->phase == DebugCommandPhase::AwaitingStop && phase == DebugCommandPhase::PausedBeforeGoal)))
            return false;
        entry->phase = phase; entry->stop = stop; entry->revision = ++revision_;
        return true;
    }
    bool resumed(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (!entry || isSeparateFamily(*entry) || (entry->phase != DebugCommandPhase::Executing &&
                       entry->phase != DebugCommandPhase::AwaitingStop &&
                       entry->phase != DebugCommandPhase::PausedBeforeGoal)) return false;
        entry->effect = DebugCommandEffect::ExecutionResumed;
        entry->phase = DebugCommandPhase::AwaitingStop;
        entry->stop = {}; entry->revision = ++revision_;
        return true;
    }
    // Preparation may change native control state before continuation. Only a
    // successful ContinueDebugEvent upgrades this to ExecutionResumed.
    void dispatching(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (entry && !isSeparateFamily(*entry) && entry->phase == DebugCommandPhase::Executing &&
            entry->effect == DebugCommandEffect::Unchanged) {
            entry->effect = DebugCommandEffect::DispatchAttempted;
            entry->revision = ++revision_;
        }
    }
    void fail(DebugCommandId id, DebugCommandError error, std::string_view detail) noexcept {
        auto* entry = active(id);
        if (!entry || isSeparateFamily(*entry) || entry->phase == DebugCommandPhase::Recovering) return;
        entry->phase = DebugCommandPhase::Recovering;
        entry->error = error;
        const size_t count = (std::min)(detail.size(), entry->detail.size() - 1);
        std::copy_n(detail.data(), count, entry->detail.data()); entry->detail[count] = 0;
        entry->revision = ++revision_;
    }
    // Called only after the event owner has attempted every associated cleanup.
    // This prevents an early decode/setup failure hiding a later rollback debt.
    void finishFailures(DebugTargetIdentity target, uint64_t epoch,
                        bool recoveryRequired, DebugPauseIdentity stop = {}) noexcept {
        for (auto& entry : entries_) {
            if (isSeparateFamily(entry) || entry.phase != DebugCommandPhase::Recovering) continue;
            const auto owner = DebugCommandPause(entry.request);
            if (!DebugTargetIdentityMatches(owner.target, target) || owner.controlEpoch != epoch) continue;
            const auto detail = entry.detail;
            complete(entry.id, DebugCommandOutcome::Failed, entry.error, stop,
                     std::string_view(detail.data()), recoveryRequired);
        }
    }
    bool complete(DebugCommandId id, DebugCommandOutcome outcome,
                  DebugCommandError error = DebugCommandError::None,
                  DebugPauseIdentity stop = {}, std::string_view detail = {},
                  bool recoveryRequired = false) noexcept {
        auto* entry = active(id);
        if (!entry || isSeparateFamily(*entry) || outcome == DebugCommandOutcome::None) return false;
        entry->phase = DebugCommandPhase::Terminal; entry->outcome = outcome;
        entry->error = error; entry->stop = stop;
        if (recoveryRequired) entry->effect = DebugCommandEffect::RecoveryRequired;
        const size_t count = (std::min)(detail.size(), entry->detail.size() - 1);
        std::copy_n(detail.data(), count, entry->detail.data()); entry->detail[count] = 0;
        entry->revision = ++revision_;
        return true;
    }
    void retire(DebugTargetIdentity target, uint64_t epoch, std::string_view detail,
                DebugRetirementBoundary boundary = DebugRetirementBoundary::OwnerReleased) noexcept {
        for (const auto& entry : entries_) {
            if (!entry.id || isSeparateFamily(entry) || entry.terminal() || entry.phase == DebugCommandPhase::Recovering) continue;
            if (boundary == DebugRetirementBoundary::QueuedOnly && entry.phase != DebugCommandPhase::Queued) continue;
            const auto owner = DebugCommandPause(entry.request);
            if (!DebugTargetIdentityMatches(owner.target, target) || owner.controlEpoch != epoch) continue;
            const bool recovery = boundary == DebugRetirementBoundary::RecoveryRequired &&
                                  entry.effect != DebugCommandEffect::Unchanged;
            complete(entry.id, recovery ? DebugCommandOutcome::Failed : DebugCommandOutcome::Retired,
                     recovery ? DebugCommandError::ExecutionFailed : DebugCommandError::SessionChanged,
                     {}, detail, recovery);
        }
    }
    // Memory ownership can outlive cancellation/detach intent. Only its native
    // owner publishes progress and a settled report; execution cleanup cannot
    // accidentally retire a provisional write with forgotten repair evidence.
    bool memoryProgress(DebugCommandId id, DebugCommandPhase phase, size_t completedSpans,
                        DebugCommandEffect effect, DebugCommandError error = DebugCommandError::None) noexcept {
        auto* entry = active(id);
        if (!entry || !isMemory(*entry)) return false;
        const auto& request = std::get<DebugMemoryWriteDescription>(entry->request);
        if (completedSpans > request.spanCount || completedSpans < entry->memoryCompletedSpans) return false;
        const auto old = entry->phase;
        const bool allowed =
            (old == DebugCommandPhase::Queued && phase == DebugCommandPhase::Executing) ||
            (old == DebugCommandPhase::Executing && (phase == DebugCommandPhase::Executing ||
                phase == DebugCommandPhase::AwaitingDecision || phase == DebugCommandPhase::RollingBack || phase == DebugCommandPhase::Recovering)) ||
            (old == DebugCommandPhase::AwaitingDecision && (phase == DebugCommandPhase::DecisionClaimed ||
                phase == DebugCommandPhase::RollingBack || phase == DebugCommandPhase::Recovering)) ||
            (old == DebugCommandPhase::DecisionClaimed && (phase == DebugCommandPhase::RollingBack || phase == DebugCommandPhase::Recovering)) ||
            ((old == DebugCommandPhase::RollingBack || old == DebugCommandPhase::Recovering) &&
                (phase == DebugCommandPhase::RollingBack || phase == DebugCommandPhase::Recovering));
        if (!allowed || effect == DebugCommandEffect::ExecutionResumed ||
            (phase == DebugCommandPhase::AwaitingDecision && request.policy != DebugMemoryWritePolicy::Provisional)) return false;
        entry->phase = phase; entry->memoryCompletedSpans = completedSpans;
        entry->effect = effect; entry->error = error; entry->revision = ++revision_;
        return true;
    }
    bool completeMemory(DebugCommandId id, DebugCommandOutcome outcome, DebugCommandError error,
                        std::shared_ptr<const DebugMemoryWriteReport> report) noexcept {
        auto* entry = active(id);
        if (!entry || !isMemory(*entry) || !report || outcome == DebugCommandOutcome::None ||
            report->rowCount != std::get<DebugMemoryWriteDescription>(entry->request).spanCount ||
            !DebugMemoryReportSettled(*report)) return false;
        size_t committed = 0, restored = 0, unknown = 0, requestedBytes = 0;
        for (size_t i = 0; i < report->rowCount; ++i) {
            if (report->rows[i].requestedBytes > kDebugMemoryMaxPayloadBytes - requestedBytes) return false;
            requestedBytes += report->rows[i].requestedBytes;
            committed += report->rows[i].effect == DebugMemoryRowEffect::VerifiedCommitted;
            restored += report->rows[i].effect == DebugMemoryRowEffect::VerifiedRestored;
            unknown += report->rows[i].effect == DebugMemoryRowEffect::ChangedOrUnknown;
        }
        const auto& request = std::get<DebugMemoryWriteDescription>(entry->request);
        if (requestedBytes != request.requestedBytes ||
            (request.policy == DebugMemoryWritePolicy::Provisional && committed && committed != report->rowCount)) return false;
        if (outcome == DebugCommandOutcome::Succeeded &&
            (committed != report->rowCount || report->originalProcessExited || error != DebugCommandError::None)) return false;
        entry->effect = report->originalProcessExited ? DebugCommandEffect::TargetExited :
            committed == report->rowCount ? DebugCommandEffect::VerifiedCommitted :
            committed ? DebugCommandEffect::PartiallyCommitted : unknown ? DebugCommandEffect::ChangedOrUnknown :
            restored ? DebugCommandEffect::VerifiedRestored : DebugCommandEffect::Unchanged;
        entry->phase = DebugCommandPhase::Terminal; entry->outcome = outcome; entry->error = error;
        entry->memoryResult = std::move(report); entry->revision = ++revision_;
        return true;
    }
    bool beginSoftwareBreakpoint(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugSoftwareBreakpointDescription>(entry->request) ||
            entry->phase != DebugCommandPhase::Queued) return false;
        entry->phase = DebugCommandPhase::Executing; entry->revision = ++revision_; return true;
    }
    bool softwareBreakpointRecovering(DebugCommandId id, DebugCommandError error) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugSoftwareBreakpointDescription>(entry->request) ||
            (entry->phase != DebugCommandPhase::Executing && entry->phase != DebugCommandPhase::Recovering)) return false;
        entry->phase = DebugCommandPhase::Recovering; entry->effect = DebugCommandEffect::RecoveryRequired;
        entry->error = error; entry->revision = ++revision_; return true;
    }
    bool completeSoftwareBreakpoint(DebugCommandId id, DebugCommandOutcome outcome, DebugCommandError error,
        std::shared_ptr<const DebugSoftwareBreakpointReport> report) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugSoftwareBreakpointDescription>(entry->request) ||
            !report || outcome == DebugCommandOutcome::None || !DebugSoftwareBreakpointReportSettled(*report) ||
            report->rowCount != std::get<DebugSoftwareBreakpointDescription>(entry->request).rowCount) return false;
        size_t applied = 0, errors = 0;
        bool restored = false, retired = false, exited = false;
        for (size_t i = 0; i < report->rowCount; ++i) {
            const auto& row = report->rows[i];
            applied += row.effect == DebugSoftwareBreakpointEffect::Applied;
            errors += row.error != DebugCommandError::None;
            restored |= row.effect == DebugSoftwareBreakpointEffect::VerifiedRestored;
            retired |= row.effect == DebugSoftwareBreakpointEffect::MappingRetired;
            exited |= row.effect == DebugSoftwareBreakpointEffect::TargetExited;
        }
        if (outcome == DebugCommandOutcome::Succeeded &&
            (error != DebugCommandError::None || errors || report->completedRows != report->rowCount)) return false;
        entry->effect = applied ? (errors || report->completedRows != report->rowCount
            ? DebugCommandEffect::SoftwareBreakpointPartiallyApplied : DebugCommandEffect::SoftwareBreakpointApplied)
            : exited ? DebugCommandEffect::TargetExited : retired ? DebugCommandEffect::MappingRetired
            : restored ? DebugCommandEffect::VerifiedRestored : DebugCommandEffect::Unchanged;
        entry->phase = DebugCommandPhase::Terminal; entry->outcome = outcome; entry->error = error;
        entry->softwareBreakpointResult = std::move(report); entry->revision = ++revision_; return true;
    }
    bool beginRegister(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugRegisterDescription>(entry->request) ||
            entry->phase != DebugCommandPhase::Queued) return false;
        entry->phase = DebugCommandPhase::Executing; entry->revision = ++revision_; return true;
    }
    bool registerDispatching(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugRegisterDescription>(entry->request) ||
            entry->phase != DebugCommandPhase::Executing || entry->registerContextAttempted) return false;
        entry->registerContextAttempted = true; entry->effect = DebugCommandEffect::DispatchAttempted;
        entry->revision = ++revision_; return true;
    }
    bool registerRecovering(DebugCommandId id, DebugCommandError error) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugRegisterDescription>(entry->request) ||
            (entry->phase != DebugCommandPhase::Executing && entry->phase != DebugCommandPhase::Recovering)) return false;
        entry->phase = DebugCommandPhase::Recovering; entry->effect = DebugCommandEffect::RecoveryRequired;
        entry->error = error; entry->revision = ++revision_; return true;
    }
    bool completeRegister(DebugCommandId id, DebugCommandOutcome outcome, DebugCommandError error,
                          std::shared_ptr<const DebugRegisterReport> report) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugRegisterDescription>(entry->request) ||
            !report || outcome == DebugCommandOutcome::None || !DebugRegisterReportSettled(*report)) return false;
        const auto& request = std::get<DebugRegisterDescription>(entry->request);
        if (report->thread != request.thread || report->field != request.field || report->is32 != request.is32) return false;
        if (report->observedValid && (report->pause.controlEpoch != request.pause.controlEpoch ||
            report->pause.stopGeneration != request.pause.stopGeneration)) return false;
        if (report->buffer && (!request.text || report->bufferBytes != request.byteCount)) return false;
        const bool applied = report->phase == DebugRegisterMutationPhase::Applied;
        const bool restored = report->phase == DebugRegisterMutationPhase::Restored;
        const bool exited = report->phase == DebugRegisterMutationPhase::ThreadExited;
        if (outcome == DebugCommandOutcome::Succeeded && (!applied || error != DebugCommandError::None)) return false;
        if ((applied || restored) && !entry->registerContextAttempted) return false;
        if (entry->registerContextAttempted && !applied && !restored && !exited) return false;
        if (applied && outcome != DebugCommandOutcome::Succeeded) return false;
        if (applied && request.text && report->bufferOwnership != DebugRegisterBufferOwnership::TransferredToTarget) return false;
        if (applied) {
            Registers intended = report->before;
            intended.*kDebugRegisters[static_cast<size_t>(request.field)].f = request.text ? report->buffer->value() : request.scalar;
            intended.rflags = debugger_detail::CanonicalContextFlags(intended.rflags);
            if (report->before.rip != request.pause.rip || report->observed != intended) return false;
            if (request.original &&
                ((report->before.*kDebugRegisters[static_cast<size_t>(request.field)].f & request.original->mask) !=
                 (request.original->value & request.original->mask))) return false;
        }
        if (entry->phase == DebugCommandPhase::Queued && (applied || restored || exited || report->beforeValid)) return false;
        entry->effect = exited ? DebugCommandEffect::ThreadExited : applied ? DebugCommandEffect::RegisterApplied :
            restored ? DebugCommandEffect::VerifiedRestored : DebugCommandEffect::Unchanged;
        entry->phase = DebugCommandPhase::Terminal; entry->outcome = outcome; entry->error = error;
        entry->stop = report->observedValid ? report->pause : DebugPauseIdentity{};
        entry->registerResult = std::move(report); entry->revision = ++revision_; return true;
    }
    bool beginThread(DebugCommandId id) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugThreadRequest>(entry->request) ||
            entry->phase != DebugCommandPhase::Queued) return false;
        entry->phase = DebugCommandPhase::Executing; entry->revision = ++revision_;
        return true;
    }
    bool completeThread(DebugCommandId id, DebugCommandOutcome outcome, DebugCommandError error,
                        DebugCommandEffect effect, DebugThreadResult result = {}) noexcept {
        auto* entry = active(id);
        if (!entry || !std::holds_alternative<DebugThreadRequest>(entry->request) ||
            outcome == DebugCommandOutcome::None) return false;
        const auto& request = std::get<DebugThreadRequest>(entry->request);
        if (!(result.thread == request.thread)) return false;
        if (result.instruction && (!result.pause.valid() || result.pause.tid != result.thread.tid ||
            result.instruction->value() != result.pause.rip ||
            !DebugTargetIdentityMatches(result.pause.target,request.session.target) ||
            result.pause.controlEpoch != request.session.controlEpoch)) return false;
        if (result.ownsSuspension && (!result.suspensionObserved || !result.suspensionLease)) return false;
        if (result.acquiredSuspension && (!result.ownsSuspension || !result.nativeCountKnown)) return false;
        if (outcome == DebugCommandOutcome::Succeeded &&
            (error != DebugCommandError::None || !result.suspensionObserved)) return false;
        if (outcome == DebugCommandOutcome::Succeeded &&
            ((request.operation == DebugThreadOperation::Select && (!result.instruction || effect != DebugCommandEffect::ThreadSelected)) ||
             (request.operation == DebugThreadOperation::Freeze && !result.ownsSuspension) ||
             (request.operation == DebugThreadOperation::Thaw && result.ownsSuspension))) return false;
        entry->phase = DebugCommandPhase::Terminal; entry->outcome = outcome; entry->error = error;
        entry->effect = effect; entry->stop = result.pause; entry->threadResult = result;
        entry->revision = ++revision_; return true;
    }
    bool beginHardware(DebugCommandId id) noexcept {
        auto* entry=active(id);
        if(!entry || !std::holds_alternative<DebugHardwareBreakpointRequest>(entry->request) ||
            entry->phase!=DebugCommandPhase::Queued)return false;
        entry->phase=DebugCommandPhase::Executing;entry->revision=++revision_;return true;
    }
    bool hardwareRecovering(DebugCommandId id,DebugCommandError error) noexcept {
        auto* entry=active(id);
        if(!entry || !std::holds_alternative<DebugHardwareBreakpointRequest>(entry->request) ||
            (entry->phase!=DebugCommandPhase::Executing&&entry->phase!=DebugCommandPhase::Recovering))return false;
        entry->phase=DebugCommandPhase::Recovering;entry->effect=DebugCommandEffect::RecoveryRequired;
        entry->error=error;entry->revision=++revision_;return true;
    }
    bool completeHardware(DebugCommandId id,DebugCommandOutcome outcome,DebugCommandError error,
        std::shared_ptr<const DebugHardwareBreakpointReport> report) noexcept {
        auto* entry=active(id);
        if(!entry || !std::holds_alternative<DebugHardwareBreakpointRequest>(entry->request) || !report ||
            outcome==DebugCommandOutcome::None || !DebugHardwareBreakpointReportSettled(*report))return false;
        const auto& request=std::get<DebugHardwareBreakpointRequest>(entry->request);
        if(report->session!=request.session || static_cast<size_t>(report->operation)!=request.edit.index())return false;
        const auto expected=std::visit([&](const auto& edit) {
            if constexpr(requires{edit.breakpoint;})return edit.breakpoint;
            else return DebugHardwareBreakpointId{id};
        },request.edit);
        if(report->breakpoint!=expected)return false;
        if(report->effect==DebugHardwareBreakpointEffect::Applied && entry->phase!=DebugCommandPhase::Executing)return false;
        if((report->effect==DebugHardwareBreakpointEffect::VerifiedRestored || report->effect==DebugHardwareBreakpointEffect::VerifiedCleared) &&
            entry->phase!=DebugCommandPhase::Executing&&entry->phase!=DebugCommandPhase::Recovering)return false;
        if(outcome==DebugCommandOutcome::Succeeded && (error!=DebugCommandError::None ||
            report->effect!=DebugHardwareBreakpointEffect::Applied))return false;
        if(report->effect==DebugHardwareBreakpointEffect::Applied && outcome!=DebugCommandOutcome::Succeeded)return false;
        if(report->present && report->effect==DebugHardwareBreakpointEffect::Applied) {
            const bool matches=std::visit([&](const auto& edit) {
                if constexpr(requires{edit.specification;}) {
                    const uint64_t revision=[&]{if constexpr(requires{edit.configurationRevision;})return edit.configurationRevision+1;else return uint64_t{1};}();
                    return report->specification==edit.specification&&revision&&report->configurationRevision==revision;
                } else return false;
            },request.edit);
            if(!matches)return false;
        }
        entry->phase=DebugCommandPhase::Terminal;entry->outcome=outcome;entry->error=error;
        entry->effect=report->effect==DebugHardwareBreakpointEffect::Applied?DebugCommandEffect::HardwareBreakpointApplied:
            report->effect==DebugHardwareBreakpointEffect::VerifiedCleared?DebugCommandEffect::HardwareBreakpointCleared:
            report->effect==DebugHardwareBreakpointEffect::VerifiedRestored?DebugCommandEffect::VerifiedRestored:
            report->effect==DebugHardwareBreakpointEffect::TargetExited?DebugCommandEffect::TargetExited:DebugCommandEffect::Unchanged;
        entry->hardwareResult=std::move(report);entry->revision=++revision_;return true;
    }
    bool beginObserver(DebugCommandId id) noexcept {
        auto* e=active(id);if(!e || !isObserver(*e) || e->phase!=DebugCommandPhase::Queued)return false;
        e->phase=DebugCommandPhase::Executing;e->revision=++revision_;return true;
    }
    bool observerRecovering(DebugCommandId id, DebugCommandError error) noexcept {
        auto* e=active(id);if(!e || !isObserver(*e) || (e->phase!=DebugCommandPhase::Executing && e->phase!=DebugCommandPhase::Recovering))return false;
        e->phase=DebugCommandPhase::Recovering;e->effect=DebugCommandEffect::RecoveryRequired;e->error=error;e->revision=++revision_;return true;
    }
    bool completeObserver(DebugCommandId id, DebugCommandOutcome outcome, DebugCommandError error,
                          DebugObserverReport report={}, std::string_view detail={}) noexcept {
        auto* e=active(id);if(!e || !isObserver(*e) || outcome==DebugCommandOutcome::None || report.effect==DebugObserverEffect::RecoveryRequired)return false;
        if(report.installed>65536 || report.skipped>65536)return false;
        switch(report.effect) {
            case DebugObserverEffect::Unchanged:case DebugObserverEffect::PolicyApplied:case DebugObserverEffect::VerifiedCommitted:
            case DebugObserverEffect::VerifiedRestored:case DebugObserverEffect::TargetExited:break;
            default:return false;
        }
        const bool numeric=std::holds_alternative<DebugGmlNumericRequest>(e->request);
        if(numeric && (report.installed || report.skipped || report.effect==DebugObserverEffect::PolicyApplied))return false;
        if(outcome==DebugCommandOutcome::Succeeded) {
            const auto expected=numeric?DebugObserverEffect::VerifiedCommitted:
                DebugObserverStarting(std::get<DebugObserverDescription>(e->request).operation)?DebugObserverEffect::PolicyApplied:DebugObserverEffect::VerifiedRestored;
            if(report.effect!=expected)return false;
        }
        const bool effect=report.effect!=DebugObserverEffect::Unchanged;
        if((effect || outcome==DebugCommandOutcome::Succeeded) && e->phase==DebugCommandPhase::Queued)return false;
        if(e->phase==DebugCommandPhase::Recovering && report.effect!=DebugObserverEffect::VerifiedRestored && report.effect!=DebugObserverEffect::TargetExited)return false;
        if(outcome==DebugCommandOutcome::Succeeded && (error!=DebugCommandError::None ||
           (report.effect!=DebugObserverEffect::PolicyApplied && report.effect!=DebugObserverEffect::VerifiedCommitted && report.effect!=DebugObserverEffect::VerifiedRestored)))return false;
        if(report.effect==DebugObserverEffect::VerifiedCommitted && !std::holds_alternative<DebugGmlNumericRequest>(e->request))return false;
        e->phase=DebugCommandPhase::Terminal;e->outcome=outcome;e->error=error;e->observerResult=report;
        e->effect=report.effect==DebugObserverEffect::VerifiedCommitted?DebugCommandEffect::VerifiedCommitted:
            report.effect==DebugObserverEffect::VerifiedRestored?DebugCommandEffect::VerifiedRestored:
            report.effect==DebugObserverEffect::TargetExited?DebugCommandEffect::TargetExited:
            report.effect==DebugObserverEffect::PolicyApplied?DebugCommandEffect::ObserverPolicyApplied:DebugCommandEffect::Unchanged;
        const size_t count=(std::min)(detail.size(),e->detail.size()-1);std::copy_n(detail.data(),count,e->detail.data());e->detail[count]=0;
        e->revision=++revision_;return true;
    }

private:
    static bool isSeparateFamily(const DebugCommandObservation& entry) noexcept {
        return isObserver(entry) || isMemory(entry) || std::holds_alternative<DebugThreadRequest>(entry.request) ||
            std::holds_alternative<DebugSoftwareBreakpointDescription>(entry.request) ||
            std::holds_alternative<DebugRegisterDescription>(entry.request) ||
            std::holds_alternative<DebugHardwareBreakpointRequest>(entry.request);
    }
    static bool isObserver(const DebugCommandObservation& entry) noexcept {
        return std::holds_alternative<DebugObserverDescription>(entry.request) || std::holds_alternative<DebugGmlNumericRequest>(entry.request);
    }
    static bool isMemory(const DebugCommandObservation& entry) noexcept {
        return std::holds_alternative<DebugMemoryWriteDescription>(entry.request);
    }
    DebugCommandObservation* active(DebugCommandId id) noexcept {
        if (!id) return nullptr;
        for (auto& entry : entries_)
            if (entry.id == id && !entry.terminal()) return &entry;
        return nullptr;
    }
    std::array<DebugCommandObservation, capacity> entries_{};
    uint64_t nextId_ = 0, revision_ = 0;
};
} // namespace ds
