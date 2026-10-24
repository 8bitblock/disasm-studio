#include "Debugger.h"
#include "DebuggerInternal.h"
#include <algorithm>
#include <chrono>

namespace ds {
namespace {
uint64_t memoryDecisionNow() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count());
}
constexpr uint64_t kMemoryDecisionTimeoutMs = 10000;
}

bool Debugger::memoryCommandsBlockLocked() const {
    return activeMemoryCommand_ || !pendingMemoryCommands_.empty();
}

bool Debugger::pendingMemoryConflictsLocked() const {
    const auto execution = commandJournal_.observe(activeExecutionCommand_);
    return registerCommandsBlockLocked() || threadCommandsBlockLocked() || softwareBreakpointCommandsBlockLocked() || pendingCommand_.command != Cmd::None ||
        (execution.phase != DebugCommandPhase::Expired && !execution.terminal()) ||
        hardwareCommandsBlockLocked() ||
        pendingTraceStart_ || pendingTraceStop_ || pendingAuthorizationStart_ ||
        pendingAuthorizationStop_ || pendingNetworkSync_ || pendingActionSync_;
}

DebugCommandError Debugger::validateMemoryAuthorityLocked(const DebugMemoryWriteRequest& request, bool readContext) {
    const auto session = DebugMemorySession(request.authority);
    if (lifecycleCommandPending_ || (state_ != DbgState::Paused && state_ != DbgState::Running))
        return DebugCommandError::LifecycleBusy;
    if (!DebugTargetIdentityMatches(session.target, {pid_, sessionGeneration_})) return DebugCommandError::SessionChanged;
    if (session.controlEpoch != controlEpoch_) return DebugCommandError::ControlEpochChanged;
    if (cleanupOnly_) return DebugCommandError::CleanupOnly;
    if (gmlSnapshot_.stop) return DebugCommandError::ManagedPause;
    if (const auto* pause = std::get_if<DebugPauseIdentity>(&request.authority)) {
        auto error = ValidateDebugPause(*pause, pauseStateLocked());
        if (error != DebugCommandError::None) return error;
        if (readContext) {
            void* thread = nullptr;
            for (const auto& entry : threadHandles_) if (entry.first == pause->tid) { thread = entry.second; break; }
            if (!thread) return DebugCommandError::ThreadUnavailable;
            Registers registers;
            if (!ctxReadFull(thread, registers)) { registersOwner_ = {}; return DebugCommandError::ReadFailed; }
            publishRegisterContextLocked(pause->tid, registers);
            if (registers.rip != pause->rip) return DebugCommandError::InstructionChanged;
        }
    }
    for (const auto& span : request.spans) {
        if (isWow64_.load() && (span.address.value() > UINT32_MAX || span.bytes.size() - 1 > UINT32_MAX - span.address.value()))
            return DebugCommandError::ValueOutOfRange;
        for (const auto* claim : {&span.module, &span.resolutionModule}) {
            if (!*claim) continue;
            const auto& captured = **claim;
            if (std::none_of(dbgModules_.begin(), dbgModules_.end(), [&](const DbgModule& module) {
                return module.base == captured.base.value() && module.size == captured.size &&
                       module.loadGeneration == captured.loadGeneration;
            })) return DebugCommandError::ModuleChanged;
        }
    }
    return DebugCommandError::None;
}

DebugAdmission Debugger::admitMemory(DebugMemoryWriteRequest request) {
    // submit owns lifecycleMtx_. Every allocation precedes receipt publication.
    const auto checked = ValidateDebugMemoryRequest(request);
    if (!checked) return {0, checked.error};
    std::shared_ptr<MemoryCommandWork> work;
    try {
        work = std::make_shared<MemoryCommandWork>();
        work->request = std::move(request); work->payloadBytes = checked.payloadBytes;
        work->report = std::make_shared<DebugMemoryWriteReport>();
        work->report->rowCount = work->request.spans.size();
        for (size_t i = 0; i < work->request.spans.size(); ++i) {
            work->report->rows[i].address = work->request.spans[i].address;
            work->report->rows[i].requestedBytes = work->request.spans[i].bytes.size();
        }
    } catch (...) { return {0, DebugCommandError::AllocationFailed}; }
    bool wake = false;
    DebugAdmission admitted;
    {
        std::lock_guard lock(mtx_);
        const auto error = validateMemoryAuthorityLocked(work->request, false);
        if (error != DebugCommandError::None) return {0, error};
        if (nativeWriteRecoveryPending_) return {0, DebugCommandError::CleanupOnly};
        if (pendingMemoryConflictsLocked() || pendingMemoryCommands_.size() >= kDebugMemoryMaxSpans ||
            work->payloadBytes > kDebugMemoryMaxPayloadBytes - memoryCommandBytes_)
            return {0, DebugCommandError::Busy};
        // A provisional reservation cannot overtake an earlier data write, and
        // no later request can queue behind its outstanding FILE decision.
        const bool provisional = work->request.policy == DebugMemoryWritePolicy::Provisional;
        if ((provisional && memoryCommandsBlockLocked()) ||
            (activeMemoryCommand_ && activeMemoryCommand_->decision) ||
            std::any_of(pendingMemoryCommands_.begin(), pendingMemoryCommands_.end(),
                [](const auto& pending) { return pending->decision.has_value(); })) return {0, DebugCommandError::Busy};
        try { pendingMemoryCommands_.push_back(work); }
        catch (...) { return {0, DebugCommandError::AllocationFailed}; }
        admitted = commandJournal_.admitDescription(checked.description);
        if (!admitted) { pendingMemoryCommands_.pop_back(); return admitted; }
        work->id = admitted.id;
        if (provisional) work->decision.emplace(work->id, DebugMemoryPause(work->request.authority));
        memoryCommandBytes_ += work->payloadBytes;
        wake = state_ == DbgState::Running;
    }
    cmdCv_.notify_all();
    if (wake) requestTraceSyncBreak(DebugMemorySession(work->request.authority).target);
    return admitted;
}

void Debugger::finishMemoryCommandLocked(const std::shared_ptr<MemoryCommandWork>& work, DebugCommandOutcome outcome) {
    work->report->filePublicationApplied = work->decision && work->decision->publicationApplied();
    if (!commandJournal_.completeMemory(work->id, outcome, work->error, work->report)) return;
    work->report.reset(); // journal/observers now own immutable evidence
    advanceMemoryObservationLocked();
    memoryCommandBytes_ -= work->payloadBytes;
    if (activeMemoryCommand_ == work) activeMemoryCommand_.reset();
}

DebugCommandCancelResult Debugger::cancelMemoryCommandLocked(DebugCommandId id, bool retire) {
    auto queued = std::find_if(pendingMemoryCommands_.begin(), pendingMemoryCommands_.end(),
        [id](const auto& work) { return work->id == id; });
    if (queued != pendingMemoryCommands_.end()) {
        auto work = *queued;
        work->cancelRequested = true; work->retirementRequested = retire;
        if (work->decision) work->decision->requestRollback(retire
            ? debugger_detail::MemoryRollbackReason::OwnerRetired : debugger_detail::MemoryRollbackReason::Cancelled);
        work->error = retire ? DebugCommandError::SessionChanged : DebugCommandError::None;
        finishMemoryCommandLocked(work, retire ? DebugCommandOutcome::Retired : DebugCommandOutcome::Cancelled);
        pendingMemoryCommands_.erase(queued);
        cmdCv_.notify_all();
        return DebugCommandCancelResult::Cancelled;
    }
    auto work = activeMemoryCommand_;
    if (!work || work->id != id) return DebugCommandCancelResult::Unknown;
    if (retire) work->retirementRequested = true;
    if (work->decision) {
        const auto response = work->decision->requestRollback(retire
            ? debugger_detail::MemoryRollbackReason::OwnerRetired : debugger_detail::MemoryRollbackReason::Cancelled);
        if (response == debugger_detail::MemoryDecisionRequest::TooLate) return DebugCommandCancelResult::TooLate;
    }
    work->cancelRequested = true;
    cmdCv_.notify_all();
    return DebugCommandCancelResult::Pending;
}

void Debugger::retireMemoryCommandsLocked() {
    while (!pendingMemoryCommands_.empty()) cancelMemoryCommandLocked(pendingMemoryCommands_.front()->id, true);
    if (activeMemoryCommand_) cancelMemoryCommandLocked(activeMemoryCommand_->id, true);
}

DebugCommandError Debugger::publishMemoryDecision(DebugCommandId id,
    bool (*publish)(void*) noexcept, void* context) {
    if (!publish) return DebugCommandError::InvalidArgument;
    std::shared_ptr<MemoryCommandWork> work;
    {
        std::lock_guard lifecycleLock(lifecycleMtx_);
        std::lock_guard lock(mtx_);
        work = activeMemoryCommand_;
        if (!work || work->id != id || !work->decision) return DebugCommandError::InvalidArgument;
        if (work->decision->phase() == debugger_detail::MemoryDecisionPhase::AwaitingDecision) {
            const auto nativeAuthority = validateMemoryAuthorityLocked(work->request,true);
            if (nativeAuthority != DebugCommandError::None) {
                work->decision->requestRollback(debugger_detail::MemoryRollbackReason::AuthorityLost);
                work->error = nativeAuthority; work->authorityLost = true;
                cmdCv_.notify_all(); return nativeAuthority;
            }
        }
        auto current = pauseStateLocked(); current.lifecycleBusy |= lifecycle_.busy;
        const auto error = work->decision->claimPublication(id, current, memoryDecisionNow());
        if (error != DebugCommandError::None) { work->error = error; cmdCv_.notify_all(); return error; }
        // Every shadow key remains reserved by this command. Validate before
        // publishing FILE, so final shadow installation needs no fallible work.
        if (!validateMemoryShadowLocked(*work)) {
            work->decision->publicationFinished(false);
            work->error = DebugCommandError::BreakpointConflict;
            cmdCv_.notify_all(); return work->error;
        }
        commandJournal_.memoryProgress(id, DebugCommandPhase::DecisionClaimed, work->preparedCount,
            DebugCommandEffect::MemoryPrepared);
    }
    const bool applied = publish(context); // borrowed context cannot escape this stack
    {
        std::lock_guard lock(mtx_);
        work->decision->publicationFinished(applied);
        if (!applied) work->error = DebugCommandError::PublicationRejected;
    }
    cmdCv_.notify_all();
    return applied ? DebugCommandError::None : DebugCommandError::PublicationRejected;
}

DebugCommandError Debugger::prepareMemoryShadowLocked(MemoryCommandWork& work, size_t first, size_t count, size_t& failedRow) {
    failedRow = first;
    work.physical.clear(); work.expectedPhysical.clear(); work.shadows.clear();
    work.preparedBegin = first; work.preparedCount = count;
    work.physical.resize(count); work.expectedPhysical.resize(count);
    for (size_t row = 0; row < count; ++row) {
        failedRow = first + row;
        const auto& span = work.request.spans[first + row];
        const uint64_t start = span.address.value();
        const auto contains = [&](uint64_t address) { return address >= start && address - start < span.bytes.size(); };
        if (gameMakerOwnsRangeLocked(start, span.bytes.size()) ||
            (runtimeTempBpAddr_ && contains(*runtimeTempBpAddr_)) ||
            std::any_of(antiTraps_.begin(), antiTraps_.end(), [&](const auto& trap) { return contains(trap.first); }))
            return DebugCommandError::BreakpointConflict;
        work.physical[row] = span.bytes;
        if (span.expectedOriginal) work.expectedPhysical[row] = *span.expectedOriginal;
        auto capture = [&](MemoryShadowKind kind, uint64_t address, uint8_t original, bool owns, bool armed) {
            if (!contains(address)) return DebugCommandError::None;
            const size_t byte = static_cast<size_t>(address - start);
            if (owns && span.bytes[byte] == 0xCC) return DebugCommandError::BreakpointConflict;
            uint8_t logicalBefore = original;
            for (auto prior = work.shadows.rbegin(); prior != work.shadows.rend(); ++prior)
                if (prior->address == address && prior->spanIndex < first + row) { logicalBefore = prior->after; break; }
            if (owns && span.expectedOriginal && (*span.expectedOriginal)[byte] != logicalBefore)
                return DebugCommandError::OriginalMismatch;
            if (owns && std::any_of(work.shadows.begin(), work.shadows.end(), [&](const auto& prior) {
                return prior.address == address && prior.before != original;
            })) return DebugCommandError::BreakpointConflict;
            work.shadows.push_back({kind, address, original, span.bytes[byte], logicalBefore, first + row, owns && armed});
            if (owns && armed) {
                work.physical[row][byte] = 0xCC;
                if (span.expectedOriginal) work.expectedPhysical[row][byte] = 0xCC;
            }
            return DebugCommandError::None;
        };
        DebugCommandError error = DebugCommandError::None;
        for (const auto& [address, bp] : bps_)
            if ((error = capture(MemoryShadowKind::User, address, bp.orig, true,
                bp.armed && (!pausedUserBpAddr_ || *pausedUserBpAddr_ != address))) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : traceBps_)
            if ((error = capture(MemoryShadowKind::Trace, address, bp.orig, true, true)) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : dllTargetBps_)
            if ((error = capture(MemoryShadowKind::Dll, address, bp.orig, bp.ownsByte, bp.ownsByte)) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : networkProbeBps_)
            if ((error = capture(MemoryShadowKind::Network, address, bp.orig, bp.ownsByte, bp.armed)) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : networkReturnBps_)
            if ((error = capture(MemoryShadowKind::NetworkReturn, address, bp.orig, bp.ownsByte, bp.armed)) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : authorizationBps_)
            if ((error = capture(MemoryShadowKind::Authorization, address, bp.orig, bp.ownsByte, bp.armed)) != DebugCommandError::None) return error;
        for (const auto& [address, bp] : authorizationReturnBps_)
            if ((error = capture(MemoryShadowKind::AuthorizationReturn, address, bp.orig, bp.ownsByte, bp.armed)) != DebugCommandError::None) return error;
    }
    return DebugCommandError::None;
}

bool Debugger::validateMemoryShadowLocked(const MemoryCommandWork& work) const noexcept {
    for (const auto& shadow : work.shadows) {
        auto matches = [&](const auto& owners) {
            const auto found = owners.find(shadow.address);
            return found != owners.end() && found->second.orig == shadow.before;
        };
        bool valid = false;
        switch (shadow.kind) {
        case MemoryShadowKind::User: valid = matches(bps_); break;
        case MemoryShadowKind::Trace: valid = matches(traceBps_); break;
        case MemoryShadowKind::Dll: valid = matches(dllTargetBps_); break;
        case MemoryShadowKind::Network: valid = matches(networkProbeBps_); break;
        case MemoryShadowKind::NetworkReturn: valid = matches(networkReturnBps_); break;
        case MemoryShadowKind::Authorization: valid = matches(authorizationBps_); break;
        case MemoryShadowKind::AuthorizationReturn: valid = matches(authorizationReturnBps_); break;
        }
        if (!valid) return false;
    }
    return true;
}

void Debugger::commitMemoryShadowLocked(const MemoryCommandWork& work) noexcept {
    // The reservation holds every key since validation. Later spans win, just
    // like physical writes and FILE patch order; no insertion can allocate.
    for (const auto& shadow : work.shadows) {
        auto install = [&](auto& owners) { const auto at = owners.find(shadow.address); if (at != owners.end()) at->second.orig = shadow.after; };
        switch (shadow.kind) {
        case MemoryShadowKind::User: install(bps_); break;
        case MemoryShadowKind::Trace: install(traceBps_); break;
        case MemoryShadowKind::Dll: install(dllTargetBps_); break;
        case MemoryShadowKind::Network: install(networkProbeBps_); break;
        case MemoryShadowKind::NetworkReturn: install(networkReturnBps_); break;
        case MemoryShadowKind::Authorization: install(authorizationBps_); break;
        case MemoryShadowKind::AuthorizationReturn: install(authorizationReturnBps_); break;
        }
    }
}

void Debugger::serviceMemoryCommands(uint64_t controlEpoch, const NativeMemoryApi* api) {
    using namespace debugger_detail;
    for (;;) {
        std::shared_ptr<MemoryCommandWork> work;
        std::unique_lock lock(mtx_);
        if (!activeMemoryCommand_) {
            if (pendingMemoryCommands_.empty()) return;
            retireActionCaptureEvidenceLocked("Capture retired before an analyst memory edit");
            activeMemoryCommand_ = pendingMemoryCommands_.front(); pendingMemoryCommands_.pop_front();
            advanceMemoryObservationLocked(); // before any native observation or mutation
            commandJournal_.memoryProgress(activeMemoryCommand_->id, DebugCommandPhase::Executing, 0, DebugCommandEffect::Unchanged);
        }
        work = activeMemoryCommand_;
        const NativeMemoryCommandOwner owner{work->id, DebugMemorySession(work->request.authority)};
        const auto progress = [&] { return (std::max)(work->nextSpan,
            commandJournal_.observe(work->id).memoryCompletedSpans); };
        const auto failedOutcome = [&] {
            return work->retirementRequested ? DebugCommandOutcome::Retired : work->cancelRequested
                ? DebugCommandOutcome::Cancelled : DebugCommandOutcome::Failed;
        };
        const auto settleRowFailure = [&] {
            if (!work->decision && !work->cancelRequested && !work->retirementRequested &&
                !work->rollbackRequired && !work->authorityLost) {
                work->nextSpan = work->preparedBegin + work->preparedCount;
                if (work->nextSpan < work->request.spans.size()) return;
            }
            finishMemoryCommandLocked(work, failedOutcome());
        };
        auto mergeReport = [&](const NativeMemoryBatchReport& native) {
            work->report->originalProcessExited |= native.phase == NativeMemoryBatchPhase::TargetExited;
            for (size_t row = 0; row < work->preparedCount; ++row) {
                auto& result = work->report->rows[work->preparedBegin + row];
                const auto& evidence = native.rows[row];
                result.attempted = evidence.attempted;
                result.originalKnown = evidence.originalKnown;
                result.observedComplete = evidence.observedComplete;
                result.observedChangedBytes = evidence.observedChangedBytes;
                result.nativeFailures = evidence.failures;
                result.observed = static_cast<DebugMemoryObservedBytes>(evidence.observed);
                result.physicalObserved = result.observed;
                result.physicalObservedComplete = evidence.observedComplete;
                result.physicalObservedChangedBytes = evidence.observedChangedBytes;
                result.observationBoundary = !evidence.observedComplete ? DebugMemoryObservationBoundary::None :
                    (evidence.prepared || evidence.committed) ? DebugMemoryObservationBoundary::SpanPreparation :
                    DebugMemoryObservationBoundary::TransactionRollback;
                bool overlays = false;
                for (size_t at = 0; at < work->shadows.size(); ++at) {
                    const auto& shadow = work->shadows[at];
                    if (!shadow.physicalTrap || shadow.spanIndex != work->preparedBegin + row) continue;
                    overlays = true;
                    if (std::any_of(work->shadows.begin(), work->shadows.begin() + at, [&](const auto& prior) {
                        return prior.physicalTrap && prior.spanIndex == shadow.spanIndex && prior.address == shadow.address;
                    })) continue;
                    if (evidence.observedComplete && (evidence.prepared || evidence.committed) && shadow.logicalBefore != shadow.after)
                        ++result.observedChangedBytes;
                }
                if (overlays && evidence.observedComplete) {
                    if (evidence.prepared || evidence.committed)
                        result.observed = result.observedChangedBytes ? DebugMemoryObservedBytes::Replacement : DebugMemoryObservedBytes::Original;
                    else if (evidence.observed != AnalystWriteBytes::Original) {
                        result.observedComplete = false; result.observed = DebugMemoryObservedBytes::Unknown;
                        result.observedChangedBytes = 0;
                    }
                }
                result.committedBytes = evidence.committed ? result.requestedBytes : 0;
                result.effect = native.phase == NativeMemoryBatchPhase::TargetExited ? DebugMemoryRowEffect::TargetExited :
                    evidence.recoveryRequired ? DebugMemoryRowEffect::RecoveryRequired :
                    evidence.committed ? DebugMemoryRowEffect::VerifiedCommitted :
                    evidence.prepared ? DebugMemoryRowEffect::Prepared :
                    !evidence.attempted ? DebugMemoryRowEffect::NotAttempted :
                    evidence.originalKnown && evidence.observedComplete && evidence.observed == AnalystWriteBytes::Original
                        ? DebugMemoryRowEffect::VerifiedRestored : DebugMemoryRowEffect::ChangedOrUnknown;
                result.error = (evidence.failures & MutationOriginalMismatch) ? DebugCommandError::OriginalMismatch :
                    evidence.recoveryRequired ? DebugCommandError::RollbackFailed :
                    evidence.failures ? DebugCommandError::MemoryWriteFailed : DebugCommandError::None;
                if (work->error == DebugCommandError::None && result.error != DebugCommandError::None) work->error = result.error;
            }
        };
        if (work->nativePrepared) {
            if (work->decision) {
                work->decision->expire(memoryDecisionNow());
                if (work->decision->rollbackReason() == MemoryRollbackReason::Deadline) work->error = DebugCommandError::TimedOut;
                if (remoteAnalystBatchExited(owner)) {
                    if (!work->decision->settleExitedProcess()) return; // inline FILE callback still owns its result
                }
                if (work->decision->phase() == MemoryDecisionPhase::AwaitingDecision ||
                    work->decision->phase() == MemoryDecisionPhase::DecisionClaimed) return;
            }
            const bool commit = work->decision ? work->decision->ownerAction() == MemoryOwnerAction::Commit
                                               : !work->cancelRequested && !work->retirementRequested && !work->rollbackRequired;
            NativeMemoryBatchReport native;
            if (commit) {
                if (!validateMemoryShadowLocked(*work)) {
                    // Claim checked this before FILE publication. A mismatch
                    // here is retained corruption, never an invented rollback.
                    work->error = DebugCommandError::BreakpointConflict;
                    commandJournal_.memoryProgress(work->id, DebugCommandPhase::Recovering, progress(),
                        DebugCommandEffect::RecoveryRequired, work->error);
                    return;
                }
                native = commitRemoteAnalystBatch(owner);
                if (native.phase == NativeMemoryBatchPhase::Committed) {
                    commitMemoryShadowLocked(*work);
                    if (work->decision) work->decision->committed();
                }
            } else {
                if (work->decision) work->decision->beginRollback();
                commandJournal_.memoryProgress(work->id, DebugCommandPhase::RollingBack, progress(),
                    DebugCommandEffect::MemoryPrepared, work->error);
                lock.unlock(); native = rollbackRemoteAnalystBatch(owner); lock.lock();
            }
            nativeWriteRecoveryPending_ = nativeMutationsPending();
            if (native.phase == NativeMemoryBatchPhase::Rejected) {
                work->error = DebugCommandError::RollbackFailed;
                commandJournal_.memoryProgress(work->id, DebugCommandPhase::Recovering, progress(),
                    DebugCommandEffect::RecoveryRequired, work->error);
                return;
            }
            mergeReport(native);
            if (native.phase == NativeMemoryBatchPhase::Recovering) {
                if (work->decision) work->decision->rollbackSettled(MemorySettlement::RecoveryRequired);
                commandJournal_.memoryProgress(work->id, DebugCommandPhase::Recovering, progress(),
                    DebugCommandEffect::RecoveryRequired, DebugCommandError::RollbackFailed);
                return;
            }
            work->nativePrepared = false;
            if (native.phase == NativeMemoryBatchPhase::Committed) {
                work->nextSpan = work->preparedBegin + work->preparedCount;
                if (work->nextSpan == work->request.spans.size()) {
                    finishMemoryCommandLocked(work, work->error == DebugCommandError::None
                        ? DebugCommandOutcome::Succeeded : DebugCommandOutcome::Failed);
                }
                continue;
            }
            if (native.phase == NativeMemoryBatchPhase::TargetExited) {
                if (work->decision) work->decision->settleExitedProcess();
                work->retirementRequested = true; work->error = DebugCommandError::SessionChanged;
            } else if (work->decision) {
                const bool restored = std::all_of(work->report->rows.begin(), work->report->rows.begin() + work->report->rowCount,
                    [](const auto& row) { return row.effect == DebugMemoryRowEffect::NotAttempted ||
                        row.effect == DebugMemoryRowEffect::VerifiedRestored; });
                work->decision->rollbackSettled(restored ? MemorySettlement::VerifiedRestored : MemorySettlement::ChangedOrUnknown);
            }
            settleRowFailure();
            continue;
        }
        auto error = validateMemoryAuthorityLocked(work->request, true);
        if (controlEpoch != owner.session.controlEpoch) error = DebugCommandError::ControlEpochChanged;
        if (error != DebugCommandError::None || work->cancelRequested || work->retirementRequested) {
            if (error != DebugCommandError::None) work->error = error;
            finishMemoryCommandLocked(work, failedOutcome()); continue;
        }
        if (!hProcess_) {
            work->error = DebugCommandError::SessionChanged;
            finishMemoryCommandLocked(work, DebugCommandOutcome::Failed); continue;
        }
        const size_t count = work->decision ? work->request.spans.size() : 1;
        size_t failedRow = work->nextSpan;
        try { error = prepareMemoryShadowLocked(*work, work->nextSpan, count, failedRow); }
        catch (...) { error = DebugCommandError::AllocationFailed; }
        if (error != DebugCommandError::None) {
            work->report->rows[failedRow].error = error;
            if (work->error == DebugCommandError::None) work->error = error;
            settleRowFailure(); continue;
        }
        if (work->decision && !work->decision->beginApply()) {
            work->error = DebugCommandError::Busy; finishMemoryCommandLocked(work, failedOutcome()); continue;
        }
        std::array<NativeMemoryWriteSpan, kDebugMemoryMaxSpans> spans;
        for (size_t i = 0; i < count; ++i) {
            const auto& span = work->request.spans[work->nextSpan + i];
            spans[i] = {span.address, work->physical[i], work->expectedPhysical[i], span.allowProtectionChange};
        }
        struct PreparationScope { Debugger* debugger; MemoryCommandWork* work; } scope{this, work.get()};
        const NativeMemoryPreparationAllowed allowed{[](void* context) noexcept {
            auto& scope = *static_cast<PreparationScope*>(context);
            std::lock_guard lock(scope.debugger->mtx_);
            const auto error = scope.debugger->validateMemoryAuthorityLocked(scope.work->request, false);
            if (error != DebugCommandError::None) { scope.work->error = error; scope.work->authorityLost = true; }
            return !scope.work->cancelRequested && !scope.work->retirementRequested && error == DebugCommandError::None;
        }, &scope};
        retireCallStackLocked();
        returnHistory_.invalidateActive();
        const HANDLE process = static_cast<HANDLE>(hProcess_);
        const bool executable = DebugMemoryPause(work->request.authority).valid();
        lock.unlock();
        const auto native = prepareRemoteAnalystBatch(owner, process, std::span(spans.data(), count), executable,
            allowed, api ? *api : NativeMemoryApi{});
        lock.lock();
        nativeWriteRecoveryPending_ = nativeMutationsPending();
        if (native.phase == NativeMemoryBatchPhase::Rejected) {
            const auto error = native.blockedByPriorOwner ? DebugCommandError::CleanupOnly : DebugCommandError::MemoryWriteFailed;
            if (native.blockedByPriorOwner) work->authorityLost = true;
            work->report->rows[work->nextSpan].error = error;
            if (work->error == DebugCommandError::None) work->error = error;
            settleRowFailure(); continue;
        }
        mergeReport(native);
        if (native.phase == NativeMemoryBatchPhase::Prepared) {
            work->nativePrepared = true;
            if (work->decision) {
                if (work->decision->prepared(memoryDecisionNow() + kMemoryDecisionTimeoutMs)) {
                    commandJournal_.memoryProgress(work->id, DebugCommandPhase::AwaitingDecision, count,
                        DebugCommandEffect::MemoryPrepared);
                    return;
                }
                // Cancellation may win while native preparation is outside the
                // lock. Preserve prepared originals and service its rollback.
            }
            continue;
        }
        if (native.phase == NativeMemoryBatchPhase::Recovering) {
            work->nativePrepared = true; work->rollbackRequired = true;
            if (work->decision) work->decision->requestRollback(MemoryRollbackReason::NativeFailure);
            commandJournal_.memoryProgress(work->id, DebugCommandPhase::Recovering, progress(),
                DebugCommandEffect::RecoveryRequired, DebugCommandError::RollbackFailed);
            return;
        }
        if (native.phase == NativeMemoryBatchPhase::TargetExited) {
            work->retirementRequested = true; work->error = DebugCommandError::SessionChanged;
            if (work->decision) work->decision->settleExitedProcess();
        }
        if (work->error == DebugCommandError::None && !work->cancelRequested && !work->retirementRequested)
            work->error = DebugCommandError::MemoryWriteFailed;
        settleRowFailure();
    }
}

} // namespace ds
