#include "Core/Debugger.h"
#include "Core/DebuggerInternal.h"
#include <cstdio>
#include <cstdlib>
#include <new>

static thread_local bool failNextAllocation = false;
void* operator new(size_t size) {
    if (failNextAllocation) { failNextAllocation = false; throw std::bad_alloc(); }
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }

static int failures = 0;
#define CHECK(...) do { if (!(__VA_ARGS__)) { ++failures; std::printf("FAIL line %d: %s\n",__LINE__,#__VA_ARGS__); } } while (0)

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static inline unsigned suspends = 0, resumes = 0, reads = 0;
    static inline bool failSuspend = false, failResume = false, failRead = false, exited = false;
    static DWORD WINAPI suspend(HANDLE) { ++suspends; return failSuspend ? DWORD(-1) : 3; }
    static DWORD WINAPI resume(HANDLE) { ++resumes; return failResume ? DWORD(-1) : 4; }
    static DWORD WINAPI wait(HANDLE, DWORD) { return exited ? WAIT_OBJECT_0 : WAIT_TIMEOUT; }
    static bool read(void*, Registers& registers) { ++reads; registers.rip = 0; return !failRead; }
    static void run() {
        Debugger debugger;
        const DebugSessionAuthority session{{17,19},23};
        const DebugThreadIdentity thread{session.target,31,37};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = 17; debugger.sessionGeneration_ = 19; debugger.controlEpoch_ = 23;
            debugger.stopGeneration_ = 29; debugger.activeTid_ = debugger.tid_ = 31;
            debugger.state_ = DbgState::Paused;
            debugger.threadHandles_.push_back({31,reinterpret_cast<void*>(1),37});
            debugger.threadList_.push_back({31,0,false,37});
        }
        const NativeThreadControlApi native{&suspend,&resume,&wait,&read};
        auto consume = [&] { debugger.serviceThreadCommands(23,&native); };
        auto execute = [&](DebugThreadRequest request) {
            const auto admission = debugger.submit(request); CHECK(admission);
            consume(); const auto receipt = debugger.observe(admission.id); CHECK(receipt.terminal()); return receipt;
        };
        const DebugThreadRequest freeze{session,thread,DebugThreadOperation::Freeze};
        auto select = [&] { return DebugThreadRequest{session,thread,DebugThreadOperation::Select,debugger.snapshot().heldStopIdentity()}; };
        CHECK(!debugger.snapshot().pauseIdentity().valid());
        const auto before = select();
        auto first = debugger.submit(before); CHECK(first);
        CHECK(debugger.observe(first.id).phase == DebugCommandPhase::Queued);
        // A failed native recapture is explicit and cannot turn default RIP0 into authority.
        failRead = true; consume(); failRead = false;
        CHECK(debugger.observe(first.id).error == DebugCommandError::ContextUnavailable);
        CHECK(!debugger.snapshot().pauseIdentity().valid());
        auto captured = execute(select());
        CHECK(captured.effect == DebugCommandEffect::ThreadSelected && captured.threadResult);
        CHECK(captured.threadResult->instruction == RuntimeVA{0} && captured.threadResult->pause.valid());
        CHECK(debugger.snapshot().pauseIdentity() == captured.threadResult->pause);
        CHECK(debugger.submit(before).error == DebugCommandError::StopChanged);
        // Queued selection reserves execution admission, including same-RIP recapture.
        first = debugger.submit(select()); CHECK(first);
        CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()}).error == DebugCommandError::Busy);
        consume();
        auto frozen = execute(freeze); CHECK(frozen.effect == DebugCommandEffect::SuspensionAcquired);
        const auto lease = frozen.threadResult->suspensionLease;
        CHECK(lease && frozen.threadResult->acquiredSuspension && suspends == 1);
        auto duplicate = execute(freeze);
        CHECK(duplicate.effect == DebugCommandEffect::Unchanged && !duplicate.threadResult->acquiredSuspension && suspends == 1);
        CHECK(duplicate.threadResult->suspensionLease == lease);
        DebugThreadRequest thaw{session,thread,DebugThreadOperation::Thaw,{},lease};
        failResume = true;
        auto failed = execute(thaw); failResume = false;
        CHECK(failed.error == DebugCommandError::ResumeFailed && failed.threadResult->ownsSuspension);
        CHECK(debugger.snapshot().threads[0].suspensionLease == lease);
        auto released = execute(thaw); CHECK(released.effect == DebugCommandEffect::SuspensionReleased);
        const auto resumeCount = resumes;
        duplicate = execute(thaw); CHECK(duplicate.effect == DebugCommandEffect::Unchanged && resumes == resumeCount);
        auto newLease = execute(freeze).threadResult->suspensionLease;
        CHECK(newLease != lease);
        CHECK(debugger.submit(thaw).error == DebugCommandError::SuspensionChanged);
        thaw.suspensionLease = newLease; execute(thaw);
        failSuspend = true; failed = execute(freeze); failSuspend = false;
        CHECK(failed.error == DebugCommandError::SuspendFailed && !debugger.snapshot().threads[0].suspended);
        first = debugger.submit(freeze); CHECK(first);
        const auto callsBeforeStorageFailure = suspends;
        failNextAllocation = true; consume();
        CHECK(!failNextAllocation && debugger.observe(first.id).error == DebugCommandError::AllocationFailed);
        CHECK(suspends == callsBeforeStorageFailure && !debugger.snapshot().threads[0].suspended);
        // A provisional memory reservation admitted elsewhere can never be
        // bypassed by a previously queued native thread request.
        first = debugger.submit(freeze); CHECK(first);
        { std::lock_guard lock(debugger.mtx_); debugger.activeMemoryCommand_ = std::make_shared<Debugger::MemoryCommandWork>(); }
        consume(); CHECK(debugger.observe(first.id).error == DebugCommandError::Busy);
        CHECK(debugger.submit(freeze).error == DebugCommandError::Busy);
        { std::lock_guard lock(debugger.mtx_); debugger.activeMemoryCommand_.reset(); }
        // Exact request is checked again after admission: stop/epoch/incarnation changes cannot dispatch.
        first = debugger.submit(select()); CHECK(first);
        { std::lock_guard lock(debugger.mtx_); ++debugger.stopGeneration_; }
        const auto oldReads = reads; consume();
        CHECK(debugger.observe(first.id).error == DebugCommandError::StopChanged && reads == oldReads);
        first = debugger.submit(freeze); CHECK(first);
        { std::lock_guard lock(debugger.mtx_); ++debugger.threadHandles_[0].incarnation; }
        const auto oldSuspends = suspends; consume();
        CHECK(debugger.observe(first.id).error == DebugCommandError::ThreadChanged && suspends == oldSuspends);
        { std::lock_guard lock(debugger.mtx_); debugger.threadHandles_[0].incarnation = 37; }
        first = debugger.submit(freeze); CHECK(first);
        { std::lock_guard lock(debugger.mtx_); debugger.retireThreadIncarnationLocked(thread); }
        CHECK(debugger.observe(first.id).effect == DebugCommandEffect::ThreadExited);
        CHECK(debugger.observe(first.id).outcome == DebugCommandOutcome::Retired);
        consume(); CHECK(suspends == oldSuspends);
        first = debugger.submit(freeze); CHECK(first);
        { std::lock_guard lock(debugger.mtx_); ++debugger.controlEpoch_; }
        consume(); CHECK(debugger.observe(first.id).error == DebugCommandError::ControlEpochChanged);
        CHECK(debugger.observe(first.id).threadResult && !debugger.observe(first.id).threadResult->suspensionObserved);
        { std::lock_guard lock(debugger.mtx_); debugger.controlEpoch_ = 23; }
        first = debugger.submit(freeze); CHECK(first);
        CHECK(debugger.cancel(first.id) == DebugCommandCancelResult::Cancelled); consume();
        CHECK(debugger.observe(first.id).outcome == DebugCommandOutcome::Cancelled && suspends == oldSuspends);
        for (const auto lifecycle : {DbgLifecycleState::Starting,DbgLifecycleState::Stopping}) {
            { std::lock_guard lock(debugger.lifecycleMtx_); debugger.lifecycle_.state = lifecycle; debugger.lifecycle_.busy = true; }
            CHECK(debugger.submit(freeze).error == DebugCommandError::LifecycleBusy);
            CHECK(debugger.submit(thaw).error == DebugCommandError::LifecycleBusy);
        }
        { std::lock_guard lock(debugger.lifecycleMtx_); debugger.lifecycle_ = {}; }
        { std::lock_guard lock(debugger.mtx_); debugger.state_ = DbgState::Running; }
        frozen = execute(freeze); CHECK(frozen.threadResult->ownsSuspension);
        exited = true;
        thaw.suspensionLease = frozen.threadResult->suspensionLease;
        const auto beforeExitResumes = resumes; released = execute(thaw); exited = false;
        CHECK(released.effect == DebugCommandEffect::ThreadExited && resumes == beforeExitResumes);
        CHECK(!debugger.snapshot().threads[0].suspended);
        // Detach intent retires queued commands; prior immutable result cannot change.
        first = debugger.submit(freeze); CHECK(first);
        debugger.setLifecycleCommandPending(true); consume();
        CHECK(debugger.observe(first.id).outcome == DebugCommandOutcome::Retired);
        CHECK(debugger.observe(frozen.id).effect == DebugCommandEffect::SuspensionAcquired);
        { std::lock_guard lock(debugger.mtx_); debugger.lifecycleCommandPending_ = false; }
        // Both exit-drain and initialization teardown revoke authority before
        // servicing retained memory cleanup, even with stale Paused/Running
        // metadata and a still-unsignaled thread handle.
        for (const auto priorState : {DbgState::Paused, DbgState::Running}) {
            { std::lock_guard lock(debugger.mtx_); debugger.state_ = priorState; }
            first = debugger.submit(freeze); CHECK(first);
            const auto oldNativeCalls = suspends + resumes + reads;
            { std::lock_guard lock(debugger.mtx_); debugger.beginTargetCommandTeardownLocked(); }
            consume();
            CHECK(debugger.observe(first.id).outcome == DebugCommandOutcome::Retired);
            CHECK(debugger.observe(first.id).effect == DebugCommandEffect::Unchanged);
            CHECK(suspends + resumes + reads == oldNativeCalls);
            CHECK(debugger.submit(freeze).error == DebugCommandError::CleanupOnly);
            { std::lock_guard lock(debugger.mtx_); debugger.cleanupOnly_ = false; }
        }
        std::array<DebugCommandId,DebugCommandJournal::capacity> full{};
        for (auto& id : full) { const auto admitted = debugger.submit(freeze); CHECK(admitted); id = admitted.id; }
        CHECK(debugger.submit(freeze).error == DebugCommandError::Busy);
        CHECK(debugger.observe(full.front()).phase == DebugCommandPhase::Queued);
        CHECK(debugger.cancel(full.front()) == DebugCommandCancelResult::Cancelled);
        const auto replacement = debugger.submit(freeze); CHECK(replacement && replacement.id > full.back());
        CHECK(debugger.observe(full[1]).phase == DebugCommandPhase::Queued); // active receipt never evicted
        debugger.setLifecycleCommandPending(true);
        CHECK(debugger.observe(replacement.id).outcome == DebugCommandOutcome::Retired);
        CHECK(debugger.observe(full.back()).outcome == DebugCommandOutcome::Retired);
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.threadHandles_.clear(); debugger.threadList_.clear(); debugger.suspended_.clear();
            debugger.state_ = DbgState::Detached; debugger.pid_ = 0; debugger.lifecycleCommandPending_ = false;
        }
    }
    static void emergencyRetirement() {
        Debugger debugger;
        const DebugSessionAuthority session{{17,19},23};
        const DebugThreadIdentity thread{session.target,31,37};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = 17; debugger.sessionGeneration_ = 19; debugger.controlEpoch_ = 23;
            debugger.state_ = DbgState::Running;
            debugger.threadHandles_.push_back({31,reinterpret_cast<void*>(1),37});
        }
        const auto queued = debugger.submit(DebugThreadRequest{session,thread,DebugThreadOperation::Freeze});
        CHECK(queued);
        // Exercise the actual outer cleanup entry. No process/debug-object or
        // threads_ handle is owned; the queued action must retire before the
        // stale record can reach any native SuspendThread call.
        debugger.emergencyThreadCleanup("deterministic initialization teardown");
        const auto receipt = debugger.observe(queued.id);
        CHECK(receipt.outcome == DebugCommandOutcome::Retired && receipt.effect == DebugCommandEffect::Unchanged);
        CHECK(!debugger.pendingThreadCommandCount_ && debugger.state_ == DbgState::Detached);
    }
    static void nativeCounts() {
        DWORD tid = 0;
        HANDLE helper = CreateThread(nullptr,0,[](LPVOID)->DWORD{return 0;},nullptr,CREATE_SUSPENDED,&tid);
        CHECK(helper != nullptr); if (!helper) return;
        Debugger debugger;
        const DebugSessionAuthority session{{GetCurrentProcessId(),41},43};
        const DebugThreadIdentity thread{session.target,tid,47};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = session.target.pid; debugger.sessionGeneration_ = 41; debugger.controlEpoch_ = 43;
            debugger.stopGeneration_ = 53; debugger.activeTid_ = debugger.tid_ = tid; debugger.state_ = DbgState::Paused;
            debugger.threadHandles_.push_back({tid,helper,47}); debugger.threadList_.push_back({tid,0,false,47});
        }
        auto run = [&](DebugThreadRequest request) {
            const auto admission = debugger.submit(request); CHECK(admission);
            debugger.serviceThreadCommands(43); return debugger.observe(admission.id);
        };
        auto selection = run({session,thread,DebugThreadOperation::Select,debugger.snapshot().heldStopIdentity()});
        CHECK(selection.outcome == DebugCommandOutcome::Succeeded && selection.threadResult->instruction.has_value());
        auto frozen = run({session,thread,DebugThreadOperation::Freeze});
        CHECK(frozen.threadResult && frozen.threadResult->nativePreviousCount == 1);
        auto duplicate = run({session,thread,DebugThreadOperation::Freeze});
        CHECK(!duplicate.threadResult->acquiredSuspension);
        auto thaw = DebugThreadRequest{session,thread,DebugThreadOperation::Thaw,{},frozen.threadResult->suspensionLease};
        auto released = run(thaw); CHECK(released.threadResult->nativePreviousCount == 2);
        duplicate = run(thaw); CHECK(duplicate.effect == DebugCommandEffect::Unchanged);
        // Release precisely the helper's creation increment. Exactly one proves
        // duplicate commands neither added nor removed somebody else's count.
        CHECK(ResumeThread(helper) == 1); CHECK(WaitForSingleObject(helper,5000) == WAIT_OBJECT_0);
        { std::lock_guard lock(debugger.mtx_); debugger.threadHandles_.clear(); debugger.threadList_.clear(); debugger.state_ = DbgState::Detached; debugger.pid_ = 0; }
        CloseHandle(helper);
    }
};
}
int main() {
    ds::debugger_detail::LifecycleTestAccess::run();
    ds::debugger_detail::LifecycleTestAccess::emergencyRetirement();
    ds::debugger_detail::LifecycleTestAccess::nativeCounts();
    std::printf("thread command tests: %d failures\n",failures); return failures ? 1 : 0;
}
