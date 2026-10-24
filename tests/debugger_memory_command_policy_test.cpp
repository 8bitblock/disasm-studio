#include "Core/DebuggerMemoryCommandPolicy.h"
#include "Core/DebuggerMemoryCommands.h"
#include "Core/DebuggerCommands.h"
#include <condition_variable>
#include <iostream>
#include <mutex>
#include <stdexcept>
#include <thread>

using namespace ds;
using namespace ds::debugger_detail;
static void check(bool value, const char* detail) {
    if (!value) throw std::runtime_error(detail);
}
static constexpr uint64_t id = 17;
static const DebugPauseIdentity pause{{19, 23}, 29, 31, 37, 0};
static const DebugPauseState current{pause, true, false, false, true, false};

static void memoryReceipts() {
    DebugCommandJournal journal;
    DebugMemoryWriteRequest payload{pause, DebugMemoryWritePolicy::Provisional,
        {{RuntimeVA{0}, {1, 2}}}, 81};
    DebugCommand command = payload;
    const auto admitted = journal.admit(command);
    check(bool(admitted), "memory shares canonical command admission");
    std::get<DebugMemoryWriteRequest>(command).spans.clear();
    const auto queued = journal.observe(admitted.id);
    const auto& description = std::get<DebugMemoryWriteDescription>(queued.request);
    check(description.spanCount == 1 && description.requestedBytes == 2 && description.correlation == 81,
          "journal keeps bounded metadata independently of payload lifetime");
    check(DebugCommandPause(queued.request) == pause &&
          DebugCommandSession(queued.request).controlEpoch == pause.controlEpoch, "description retains exact authority");
    check(!journal.complete(admitted.id, DebugCommandOutcome::Succeeded) && !journal.resumed(admitted.id),
          "execution completion cannot forge memory success");
    check(journal.memoryProgress(admitted.id, DebugCommandPhase::Executing, 0, DebugCommandEffect::DispatchAttempted),
          "owner begins memory command");
    check(journal.memoryProgress(admitted.id, DebugCommandPhase::AwaitingDecision, 1, DebugCommandEffect::MemoryPrepared),
          "prepared bytes are nonterminal");
    journal.retire(pause.target, pause.controlEpoch, "detach intent");
    journal.fail(admitted.id, DebugCommandError::ExecutionFailed, "unrelated execution failure");
    journal.finishFailures(pause.target, pause.controlEpoch, true);
    check(journal.observe(admitted.id).phase == DebugCommandPhase::AwaitingDecision,
          "generic execution cleanup cannot discard provisional memory ownership");
    auto report = std::make_shared<DebugMemoryWriteReport>();
    report->rowCount = 1;
    report->rows[0].address = RuntimeVA{0}; report->rows[0].requestedBytes = 2;
    report->rows[0].attempted = true;
    report->rows[0].effect = DebugMemoryRowEffect::RecoveryRequired;
    check(!journal.completeMemory(admitted.id, DebugCommandOutcome::Failed, DebugCommandError::RollbackFailed, report),
          "live repair is never a terminal memory report");
    check(journal.memoryProgress(admitted.id, DebugCommandPhase::RollingBack, 1, DebugCommandEffect::MemoryPrepared),
          "cancel must pass owner rollback");
    check(journal.memoryProgress(admitted.id, DebugCommandPhase::Recovering, 1, DebugCommandEffect::RecoveryRequired),
          "late cleanup debt remains observable and active");
    report->rows[0].effect = DebugMemoryRowEffect::VerifiedRestored;
    check(!journal.completeMemory(admitted.id, DebugCommandOutcome::Cancelled, DebugCommandError::None, report),
          "zero committed count cannot certify restored bytes");
    report->rows[0].originalKnown = report->rows[0].observedComplete = true;
    report->rows[0].observed = DebugMemoryObservedBytes::Original;
    report->rows[0].physicalObservedComplete = true;
    report->rows[0].physicalObserved = DebugMemoryObservedBytes::Original;
    report->rows[0].observationBoundary = DebugMemoryObservationBoundary::TransactionRollback;
    check(journal.completeMemory(admitted.id, DebugCommandOutcome::Cancelled, DebugCommandError::None, report),
          "verified restoration permits terminal cancellation");
    report.reset(); // owner gives up mutable report storage
    const auto terminal = journal.observe(admitted.id);
    check(terminal.effect == DebugCommandEffect::VerifiedRestored && terminal.memoryResult->rows[0].requestedBytes == 2,
          "terminal copy retains actual evidence");
    check(!journal.memoryProgress(admitted.id, DebugCommandPhase::Executing, 1, DebugCommandEffect::Unchanged),
          "terminal memory evidence cannot be rewritten");
    for (size_t i = 0; i < DebugCommandJournal::capacity; ++i) {
        const auto next = journal.admit(DebugRecordingRequest{pause});
        check(bool(next) && journal.complete(next.id, DebugCommandOutcome::Cancelled), "fill bounded receipt history");
    }
    check(journal.observe(admitted.id).phase == DebugCommandPhase::Expired &&
          terminal.memoryResult->rows[0].effect == DebugMemoryRowEffect::VerifiedRestored,
          "borrowed immutable result survives journal expiry without payload retention");

    payload.authority = DebugSessionAuthority{pause.target, pause.controlEpoch};
    payload.policy = DebugMemoryWritePolicy::Immediate;
    payload.spans.push_back({RuntimeVA{2}, {3}});
    const auto partial = journal.admit(payload);
    check(bool(partial) && !DebugCommandPause(journal.observe(partial.id).request).valid(),
          "session write receipt never fabricates a native pause");
    report = std::make_shared<DebugMemoryWriteReport>(); report->rowCount = 2;
    auto& committed = report->rows[0];
    committed.requestedBytes = committed.committedBytes = 2;
    committed.effect = DebugMemoryRowEffect::VerifiedCommitted;
    committed.attempted = committed.originalKnown = committed.observedComplete = true;
    committed.observed = DebugMemoryObservedBytes::Replacement; committed.observedChangedBytes = 2;
    committed.physicalObserved = DebugMemoryObservedBytes::Replacement;
    committed.physicalObservedComplete = true; committed.physicalObservedChangedBytes = 2;
    committed.observationBoundary = DebugMemoryObservationBoundary::SpanPreparation;
    report->rows[1].requestedBytes = 1;
    check(!journal.completeMemory(partial.id, DebugCommandOutcome::Succeeded, DebugCommandError::None, report),
          "a committed prefix never reports batch success");
    check(journal.completeMemory(partial.id, DebugCommandOutcome::Cancelled, DebugCommandError::None, report),
          "immediate cancellation retains committed prefix");
    report.reset();
    check(journal.observe(partial.id).effect == DebugCommandEffect::PartiallyCommitted,
          "partial writes remain explicit at aggregate and row levels");
}

static void reportCoherence() {
    DebugMemoryWriteReport valid;
    valid.rowCount = 1;
    auto& row = valid.rows[0];
    row.requestedBytes = row.committedBytes = 2;
    row.attempted = row.originalKnown = row.observedComplete = row.physicalObservedComplete = true;
    row.effect = DebugMemoryRowEffect::VerifiedCommitted;
    row.observed = DebugMemoryObservedBytes::Replacement;
    row.physicalObserved = DebugMemoryObservedBytes::Original; // logical breakpoint shadow changed; physical INT3 did not
    row.observedChangedBytes = 2;
    row.observationBoundary = DebugMemoryObservationBoundary::SpanPreparation;
    check(DebugMemoryReportSettled(valid), "logical change and unchanged physical traps stay distinct");
    const auto refuses = [&](auto alter) {
        auto invalid = valid; alter(invalid.rows[0]);
        check(!DebugMemoryReportSettled(invalid), "contradictory row evidence cannot become terminal");
    };
    refuses([](auto& r) { r.physicalObserved = DebugMemoryObservedBytes::Unknown; });
    refuses([](auto& r) { r.physicalObservedComplete = false; });
    refuses([](auto& r) { r.observedChangedBytes = r.requestedBytes + 1; });
    refuses([](auto& r) { r.physicalObservedChangedBytes = r.requestedBytes + 1; });
    refuses([](auto& r) { r.originalKnown = false; r.physicalObservedChangedBytes = 1; });
    refuses([](auto& r) { r.physicalObservedChangedBytes = 1; });
    refuses([](auto& r) { r.observationBoundary = DebugMemoryObservationBoundary::None; });
    refuses([](auto& r) { r.observationBoundary = DebugMemoryObservationBoundary::TransactionRollback; });
    row.effect = DebugMemoryRowEffect::ChangedOrUnknown; row.committedBytes = 0;
    row.observedComplete = row.physicalObservedComplete = false;
    row.observed = row.physicalObserved = DebugMemoryObservedBytes::Unknown;
    row.observedChangedBytes = 0; row.observationBoundary = DebugMemoryObservationBoundary::None;
    check(DebugMemoryReportSettled(valid), "settled unknown bytes do not fabricate an observation boundary");
    row.physicalObservedChangedBytes = 1;
    check(!DebugMemoryReportSettled(valid), "partial or unknown physical observation cannot carry a changed-byte count");
}

static void prepare(ProvisionalMemoryDecision& state) {
    check(state.blocksConflictingCommands(), "admission reserves exact pause");
    check(state.beginApply(), "owner begins apply once");
    check(!state.beginApply(), "duplicate native apply refused");
    check(state.prepared(100), "native byte/environment verification precedes decision");
    check(state.phase() == MemoryDecisionPhase::AwaitingDecision, "awaiting decision is nonterminal");
}

static void refuseStaleAuthority() {
    auto verify = [](auto alter, DebugCommandError expected) {
        ProvisionalMemoryDecision state(id, pause);
        prepare(state);
        auto changed = current;
        alter(changed);
        check(state.claimPublication(id, changed, 99) == expected, "specific stale authority error");
        check(state.ownerAction() == MemoryOwnerAction::Rollback &&
              state.blocksConflictingCommands() && !state.publicationApplied(), "refusal retains owner rollback");
    };
    verify([](auto& s) { ++s.identity.target.sessionGeneration; }, DebugCommandError::SessionChanged);
    verify([](auto& s) { ++s.identity.controlEpoch; }, DebugCommandError::ControlEpochChanged);
    verify([](auto& s) { ++s.identity.stopGeneration; }, DebugCommandError::StopChanged);
    verify([](auto& s) { ++s.identity.tid; }, DebugCommandError::ThreadChanged);
    verify([](auto& s) { ++s.identity.rip; }, DebugCommandError::InstructionChanged);
    verify([](auto& s) { s.paused = false; }, DebugCommandError::NotPaused);
    verify([](auto& s) { s.contextAvailable = false; }, DebugCommandError::ContextUnavailable);
    verify([](auto& s) { s.cleanupOnly = true; }, DebugCommandError::CleanupOnly);
    verify([](auto& s) { s.lifecycleBusy = true; }, DebugCommandError::LifecycleBusy);
    verify([](auto& s) { s.managedPause = true; }, DebugCommandError::ManagedPause);
}

static void requestOwnershipAndBounds() {
    DebugMemoryWriteRequest request;
    request.authority = DebugSessionAuthority{pause.target, pause.controlEpoch};
    request.spans.push_back({RuntimeVA{0}, {0x90}});
    auto validated = ValidateDebugMemoryRequest(request);
    check(bool(validated) && validated.payloadBytes == 1 && validated.description.requestedBytes == 1,
          "zero-address session data write has an explicit owner");
    request.policy = DebugMemoryWritePolicy::Provisional;
    check(ValidateDebugMemoryRequest(request).error == DebugCommandError::InvalidPause,
          "session identity alone cannot reserve a provisional instruction edit");
    request.authority = pause;
    check(bool(ValidateDebugMemoryRequest(request)), "captured RIP/address zero authorizes a structural request");
    request.spans.front().module = DebugMemoryModuleIdentity{RuntimeVA{0}, 2, 7};
    check(bool(ValidateDebugMemoryRequest(request)), "zero-base module identity is explicit");
    request.spans.front().module->loadGeneration = 0;
    check(!ValidateDebugMemoryRequest(request), "module base alone is not mapping identity");
    request.spans.front().module->loadGeneration = 7;
    request.spans.front().address = RuntimeVA{2};
    check(!ValidateDebugMemoryRequest(request), "complete span must remain inside its claimed module");
    request.spans.front().address = RuntimeVA{1};
    request.spans.front().bytes = {1, 2};
    check(!ValidateDebugMemoryRequest(request), "module crossing cannot borrow neighboring mapping authority");
    request.spans.front().module.reset();
    request.spans.front().resolutionModule = DebugMemoryModuleIdentity{RuntimeVA{0x1000},0x1000,7};
    check(bool(ValidateDebugMemoryRequest(request)), "pointer resolution source module can differ from destination allocation");
    request.spans.front().resolutionModule->loadGeneration = 0;
    check(!ValidateDebugMemoryRequest(request), "pointer resolution cannot borrow a module base without its incarnation");
    request.spans.front().resolutionModule.reset();
    request.spans.front().address = RuntimeVA{UINT64_MAX};
    check(!ValidateDebugMemoryRequest(request), "address wraparound refused");
    request.spans.front().bytes.resize(1);
    check(bool(ValidateDebugMemoryRequest(request)), "maximum one-byte address does not wrap");
    request.spans.front().expectedOriginal = std::vector<uint8_t>{};
    check(!ValidateDebugMemoryRequest(request), "partial expected bytes cannot prove a complete original");
    request.spans.front().expectedOriginal = std::vector<uint8_t>{0};
    check(ValidateDebugMemoryRequest(request).payloadBytes == request.spans.front().bytes.capacity() + 1,
          "expected bytes and spare capacity consume bounded payload storage");
    request.spans.front().address = RuntimeVA{0};
    request.spans.resize(kDebugMemoryMaxSpans, request.spans.front());
    check(bool(ValidateDebugMemoryRequest(request)), "bounded ordered overlapping batch accepted structurally");
    request.spans.push_back(request.spans.front());
    check(!ValidateDebugMemoryRequest(request), "oversized row count refused before queue publication");
    request.spans.resize(1);
    check(!ValidateDebugMemoryRequest(request), "shrinking row size cannot hide retained excessive row capacity");
    request.spans = std::vector<DebugMemoryWriteSpan>{request.spans.front()};
    auto& row = request.spans.front();
    row.bytes.resize(kDebugMemoryMaxSpanBytes);
    row.expectedOriginal->resize(kDebugMemoryMaxSpanBytes);
    validated = ValidateDebugMemoryRequest(request);
    check(bool(validated) && validated.payloadBytes == kDebugMemoryMaxPayloadBytes,
          "byte and expected-original budgets are charged together");
    request.spans.push_back({RuntimeVA{0}, {0}});
    check(!ValidateDebugMemoryRequest(request), "extra byte exceeds complete admitted payload budget");
    request.spans.resize(1);
    request.spans.front().bytes.push_back(0);
    check(!ValidateDebugMemoryRequest(request), "single oversized write refused independently of total budget");
    request.spans.front().bytes.resize(1);
    request.spans.front().expectedOriginal->resize(1);
    check(!ValidateDebugMemoryRequest(request), "one-byte visible payload cannot hide retained oversized byte capacity");
    request.spans = std::vector<DebugMemoryWriteSpan>{{RuntimeVA{0},{0}}};
    request.spans.front().bytes.reserve(1024);
    validated = ValidateDebugMemoryRequest(request);
    check(bool(validated) && validated.payloadBytes == 1024 && validated.description.requestedBytes == 1,
          "admitted spare capacity is charged while requested byte evidence stays exact");
}

// Real threads force the two linearizations. The callback is outside the
// command lock, so a lifecycle request can arrive during FILE publication.
// These are policy/locking tests, not evidence of event-owner integration yet.
static void decisionRace(bool cancelFirst, bool fileAccepted) {
    ProvisionalMemoryDecision state(id, pause);
    prepare(state);
    std::mutex lock;
    std::condition_variable cv;
    bool entered = false, retirementDone = false, callbackRan = false;
    bool guardedDuringClaim = false, rollbackDuringClaim = false;
    MemoryDecisionRequest retirementResult = MemoryDecisionRequest::Invalid;
    std::thread retiring([&] {
        std::unique_lock held(lock);
        if (!cancelFirst) cv.wait(held, [&] { return entered; });
        retirementResult = state.requestRollback(MemoryRollbackReason::OwnerRetired);
        guardedDuringClaim = state.blocksConflictingCommands();
        rollbackDuringClaim = state.ownerAction() == MemoryOwnerAction::Rollback;
        retirementDone = true;
        cv.notify_all();
    });
    DebugCommandError admission;
    {
        std::unique_lock held(lock);
        if (cancelFirst) cv.wait(held, [&] { return retirementDone; });
        admission = state.claimPublication(id, current, 99);
        if (admission == DebugCommandError::None) {
            entered = true;
            cv.notify_all();
        }
    }
    if (admission == DebugCommandError::None) {
        callbackRan = true;
        // Deterministically let detach execute during the inline callback.
        // A production publication callback cannot wait like this test gate.
        std::unique_lock held(lock);
        cv.wait(held, [&] { return retirementDone; });
        check(state.publicationFinished(fileAccepted), "claimed publication resolves once");
        check(!state.publicationFinished(!fileAccepted), "duplicate publication cannot change decision");
    }
    retiring.join();
    check(guardedDuringClaim, "detach preserves reservation");
    check(state.retirementRequested(), "lifecycle intent retained");
    if (cancelFirst) {
        check(!callbackRan && retirementResult == MemoryDecisionRequest::Pending && rollbackDuringClaim,
              "detach winner prevents callback");
        check(!state.publicationApplied(), "refused callback publishes no FILE edit");
    } else {
        check(callbackRan && retirementResult == MemoryDecisionRequest::TooLate && !rollbackDuringClaim,
              "claimed callback cannot be rolled back concurrently");
        check(state.publicationApplied() == fileAccepted, "actual FILE result retained");
    }
    if (!cancelFirst && fileAccepted) {
        check(state.ownerAction() == MemoryOwnerAction::Commit, "successful FILE decision commits native bytes");
        check(state.blocksConflictingCommands(), "owner metadata publication still owns reservation");
        check(state.committed(), "owner completes commit");
        check(!state.committed() && !state.beginRollback(), "committed bytes cannot enter late rollback");
        check(state.settlement() == MemorySettlement::VerifiedCommitted, "commit evidence preserved");
    } else {
        check(state.beginRollback(), "owner performs refused decision rollback");
        check(state.rollbackSettled(MemorySettlement::VerifiedRestored), "full verified restoration settles rollback");
    }
    check(!state.blocksConflictingCommands(), "only owner settlement releases pause");
}

int main() {
    try {
        check(pause.valid(), "actual captured RIP zero remains valid");
        for (const auto invalid : {ProvisionalMemoryDecision(0, pause), ProvisionalMemoryDecision(id, {})})
            check(!invalid.blocksConflictingCommands() && invalid.phase() == MemoryDecisionPhase::Invalid,
                  "invalid owner cannot reserve pause");
        {
            ProvisionalMemoryDecision state(id, pause);
            check(state.requestRollback(MemoryRollbackReason::Cancelled) == MemoryDecisionRequest::CompletedUnchanged,
                  "queued cancellation has proven no native attempt");
            check(!state.beginApply() && state.settlement() == MemorySettlement::Unchanged,
                  "cancelled queue never mutates");
        }
        for (auto reason : {MemoryRollbackReason::Cancelled, MemoryRollbackReason::OwnerRetired,
                            MemoryRollbackReason::NativeFailure}) {
            ProvisionalMemoryDecision state(id, pause);
            check(state.beginApply(), "start mutation");
            check(state.requestRollback(reason) == MemoryDecisionRequest::Pending, "active cancel is pending");
            check(!state.prepared(100) && state.blocksConflictingCommands(), "late prepare cannot erase cancel");
            check(state.beginRollback(), "rollback ownership");
            check(!state.rollbackSettled(MemorySettlement::Unchanged), "zero write count cannot prove unchanged");
            check(!state.rollbackSettled(MemorySettlement::VerifiedCommitted), "rollback cannot become a commit");
            check(state.rollbackSettled(MemorySettlement::RecoveryRequired), "failed repair remains owned");
            check(state.phase() == MemoryDecisionPhase::Recovering && state.blocksConflictingCommands(),
                  "retained byte/protection/cache debt keeps resume barrier");
            check(state.requestRollback(MemoryRollbackReason::Deadline) == MemoryDecisionRequest::Pending &&
                  state.rollbackReason() == reason, "deadline does not replace failure or fabricate completion");
            check(state.beginRollback() && state.rollbackSettled(MemorySettlement::ChangedOrUnknown),
                  "superseding bytes release own obligation without claiming originals");
            check(state.settlement() == MemorySettlement::ChangedOrUnknown, "unknown evidence survives terminal");
            check(state.requestRollback(MemoryRollbackReason::OwnerRetired) == MemoryDecisionRequest::AlreadyTerminal &&
                  !state.rollbackSettled(MemorySettlement::VerifiedRestored), "terminal evidence immutable");
        }
        {
            ProvisionalMemoryDecision state(id, pause);
            prepare(state);
            check(state.claimPublication(id + 1, current, 99) == DebugCommandError::InvalidArgument &&
                  state.phase() == MemoryDecisionPhase::AwaitingDecision, "wrong ID cannot consume the decision");
            check(!state.expire(99), "deadline has not expired");
            check(state.claimPublication(id, current, 100) == DebugCommandError::TimedOut,
                  "claim itself enforces deadline without owner polling");
            check(state.beginRollback() && state.rollbackSettled(MemorySettlement::TargetExited),
                  "original process exit retires physical obligation");
            check(state.settlement() != MemorySettlement::VerifiedRestored,
                  "process exit is not byte restoration");
        }
        {
            ProvisionalMemoryDecision state(id, pause);
            prepare(state);
            check(state.claimPublication(id, current, 99) == DebugCommandError::None, "valid decision claim");
            check(!state.expire(UINT64_MAX) && !state.beginRollback(), "deadline cannot interrupt claimed publication");
            check(state.requestRollback(MemoryRollbackReason::Cancelled) == MemoryDecisionRequest::TooLate,
                  "late user cancellation is explicit");
            check(state.publicationFinished(false) && state.rollbackReason() == MemoryRollbackReason::PublicationRejected,
                  "stale FILE ticket requests rollback");
        }
        for (bool applied : {false, true}) {
            ProvisionalMemoryDecision state(id, pause);
            prepare(state);
            check(state.claimPublication(id, current, 99) == DebugCommandError::None, "process-exit test claims decision");
            check(!state.settleExitedProcess() && state.blocksConflictingCommands(),
                  "original-process exit cannot strand an inline publication result");
            check(state.publicationFinished(applied), "observed exit still retains the actual FILE decision");
            check(state.ownerAction() == MemoryOwnerAction::Retire && !state.committed() && !state.beginRollback(),
                  "sticky process exit cannot choose commit or rollback even without another exit notification");
            check(state.settleExitedProcess(), "owner retires exited process after actual FILE decision");
            check(state.settlement() == MemorySettlement::TargetExited && state.publicationApplied() == applied,
                  "exit neither fabricates restored bytes nor hides an applied FILE edit");
            check(!state.committed() && !state.beginRollback(), "exited owner cannot mutate replacement process");
        }
        refuseStaleAuthority();
        requestOwnershipAndBounds();
        memoryReceipts();
        reportCoherence();
        decisionRace(true, false);
        decisionRace(true, true);
        decisionRace(false, false);
        decisionRace(false, true);
        std::cout << "PASS: provisional memory authority, cancellation, decision/detach ordering and repair evidence\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
