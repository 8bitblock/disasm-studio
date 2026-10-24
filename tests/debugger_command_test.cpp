// Pure pause-authority and verified-mutation policy; no process or Win32 calls.
#include "Core/DebuggerCommand.h"
#include "Core/DebuggerCommands.h"
#include "Core/DebuggerExecutionPolicy.h"
#include "Core/DebuggerHeldEvent.h"
#include "Core/DebuggerStepOff.h"
#include "Core/DebuggerStepSuspension.h"
#include "Core/DebuggerStepExecution.h"
#include "Core/DebuggerParkedBreakpoint.h"
#include "Core/DebuggerTemporaryBreakpoint.h"
#include <stdexcept>
#include <cstring>
#include <cstdio>
#include <source_location>

using namespace ds;
static void check(bool condition, std::source_location at=std::source_location::current()) { if (!condition) {std::fprintf(stderr,"debugger command policy regression at line %u\n",at.line());std::fflush(stderr);throw std::runtime_error("debugger command policy regression");} }

struct Context {
    uint64_t rip = 0, value = 0, unrelated = 0;
    friend bool operator==(const Context&, const Context&) = default;
};

static void temporaryBreakpointContracts() {
    using namespace ds::debugger_detail;
    const DebugThreadIdentity thread{{17,19},23,29}, peer{{17,19},31,37};
    auto reused=thread; ++reused.incarnation;
    TemporaryBreakpointState state;
    TemporaryBreakpointPlan plan; plan.target=thread.target;plan.address=RuntimeVA{0};
    plan.original=0x90; plan.kind=TempKind::RunTo;plan.thread=thread;plan.checkedRunToToken=41;
    check(state.available() && state.phase()==TemporaryBreakpointPhase::Vacant);
    auto invalid=plan;invalid.thread={};check(!state.installed(invalid) && state.available());
    invalid=plan;invalid.target={};check(!state.installed(invalid));
    invalid=plan;invalid.thread->target.sessionGeneration++;check(!state.installed(invalid));
    invalid=plan;invalid.kind=TempKind::StepOver;check(!state.installed(invalid));
    check(state.installed(plan) && state.matches(thread) && !state.matches(reused));
    check(!state.installed(plan) && state.plan().address.value()==0 && state.plan().original==0x90);
    check(!state.beginForeign(thread) && state.beginForeign(peer));
    auto peerReuse=peer;++peerReuse.incarnation;
    check(state.foreignMatches(peer) && !state.foreignMatches(peerReuse));
    state.rearmAttempted(false);
    check(state.recoveryRequired() && state.plan().original==0x90 && state.plan().checkedRunToToken==41);
    check(!state.beginForeign(reused) && !state.available());
    state.rearmAttempted(true);check(state.phase()==TemporaryBreakpointPhase::Installed && !state.foreign());
    state.requireRecovery();check(state.recoveryRequired() && state.plan().thread==thread);
    state.release();check(state.available() && !state.foreign());
    plan.thread.reset();plan.checkedRunToToken=0;plan.kind=TempKind::EntryPoint;
    check(state.installed(plan) && state.matches(thread) && state.matches(peer));
    check(!state.beginForeign(peer));state.release();
    plan.dllOwner=BreakpointModuleOwner{thread.target,{RuntimeVA{0},4096,43}};
    check(state.installed(plan));
    const auto captured=state.plan();plan.dllOwner->module.loadGeneration++;
    check(state.plan().dllOwner->module.loadGeneration==43 && !state.plan().dllOwner->matches(*plan.dllOwner));
    state.release();plan.address=RuntimeVA{4096};check(!state.installed(plan));
    DeferredBreakpointRearm deferred;
    check(!deferred.prepare({{},0}) && deferred.prepare({thread,0}));
    check(deferred.at(0,BreakpointRearmOwner::User) && !deferred.at(1));
    check(!deferred.prepare({peer,8}) && !deferred.rearmAttempted(false));
    check(deferred.recoveryRequired() && deferred.plan().thread==thread && deferred.at(0));
    deferred.transferOwner(BreakpointRearmOwner::NetworkProbe);
    check(deferred.at(0,BreakpointRearmOwner::NetworkProbe));
    check(deferred.rearmAttempted(true) && !deferred && !deferred.recoveryRequired());
    check(deferred.prepare({thread,UINT64_MAX}) && deferred.at(UINT64_MAX));deferred.release();
    ParkedBreakpointState parked;
    const ParkedBreakpointPlan original{thread,0,BreakpointRearmOwner::User};
    check(deferred.prepare({thread,0}));
    auto mismatch=original; ++mismatch.thread.incarnation;
    check(!deferred.restoreUnexecuted(parked,mismatch) && deferred && !parked);
    mismatch=original;++mismatch.address;
    check(!deferred.restoreUnexecuted(parked,mismatch) && deferred && !parked);
    mismatch=original;mismatch.owner=BreakpointRearmOwner::NetworkProbe;
    check(!deferred.restoreUnexecuted(parked,mismatch) && deferred && !parked);
    check(parked.park({peer,8}));
    check(!deferred.restoreUnexecuted(parked,original) && deferred && parked.address()==8);
    parked.release();
    check(deferred.restoreUnexecuted(parked,original) && !deferred && parked.snapshot()==original);
    parked.release();check(deferred.prepare({thread,0}));
    check(!deferred.rearmAttempted(false));
    check(!deferred.restoreUnexecuted(parked,original) && deferred.recoveryRequired() && !parked);
    deferred.release();
}

static void parkedBreakpointContracts() {
    using namespace ds::debugger_detail;
    const DebugThreadIdentity thread{{17,19},23,29};auto replaced=thread;++replaced.incarnation;
    ParkedBreakpointState state;
    check(!state.park({{},0}) && state.park({thread,0}));
    check(state.address()==0 && !state.internal() && state.matches(thread));
    check(!state.park({replaced,0}) && !state.park({thread,8}));
    check(!state.take(replaced) && state.matches(thread));
    check(state.transferOwner(BreakpointRearmOwner::Authorization));
    check(state.internal() && state.matches(thread) && state.address()==0);
    const auto snapshot=state.snapshot();check(snapshot && snapshot->owner==BreakpointRearmOwner::Authorization);
    const auto taken=state.take(thread);check(taken==snapshot && !state);
    check(state.park(*taken) && state.matches(thread));
    state.release();check(!state && !state.transferOwner(BreakpointRearmOwner::User));
}

static void stepExecutionContracts() {
    using namespace ds::debugger_detail;
    const DebugThreadIdentity thread{{17,19},23,29};auto replaced=thread;++replaced.incarnation;
    StepExecutionState state;
    check(!state.beginSingle({}) && state.beginSingle(thread));
    check(state.single() && !state.beginOut(thread,0) && !state.completeSingle(replaced));
    check(state.completeSingle(thread) && !state);
    check(state.beginOut(thread,0) && state.seeking()); // captured zero is valid
    check(state.tick(thread,3) && state.iterations()==1);
    check(state.awaitTemporary(thread) && state.stepOut() && !state.seeking());
    check(!state.tick(replaced,3) && state.phase()==StepExecutionPhase::AwaitingTemporaryReturn);
    check(state.tick(thread,3) && state.iterations()==2 && state.awaitReturn(thread));
    check(!state.returned(replaced,32));
    const auto neutral=state.returned(thread,0);check(neutral && !*neutral && state.seeking());
    check(state.tick(thread,3) && state.awaitReturn(thread));
    const auto left=state.returned(thread,8);check(left && *left && !state);
    check(state.beginOut(thread,64));check(state.tick(thread,1));check(!state.tick(thread,1) && !state);
    check(state.beginOut(thread,UINT64_MAX));check(state.tick(thread,3) && state.awaitReturn(thread));
    const auto recursive=state.returned(thread,32);check(recursive && !*recursive);
    state.observedThreadExit(replaced);check(bool(state));state.observedThreadExit(thread);check(!state);
}

struct SuspensionFixture {
    uint32_t nativeCount=0,suspends=0,resumes=0,duplicates=0,closes=0;
    bool failDuplicate=false,failResume=false,exited=false,terminating=false;
    static void* duplicate(void* p) {auto& f=*static_cast<SuspensionFixture*>(p);++f.duplicates;return f.failDuplicate?nullptr:p;}
    static void close(void* p) {++static_cast<SuspensionFixture*>(p)->closes;}
    static ds::debugger_detail::ThreadSuspendAttempt suspend(void* p) {
        auto& f=*static_cast<SuspensionFixture*>(p);++f.suspends;
        if(f.terminating)return {ds::debugger_detail::ThreadSuspendState::Terminating};
        return {ds::debugger_detail::ThreadSuspendState::Acquired,f.nativeCount++};
    }
    static bool resume(void* p) {auto& f=*static_cast<SuspensionFixture*>(p);++f.resumes;if(f.failResume)return false;--f.nativeCount;return true;}
    static bool hasExited(void* p,uint32_t) {return static_cast<SuspensionFixture*>(p)->exited;}
};
static void stepSuspensionContracts() {
    using namespace ds::debugger_detail;
    const StepSuspensionIo io{SuspensionFixture::duplicate,SuspensionFixture::close,SuspensionFixture::suspend,SuspensionFixture::resume,SuspensionFixture::hasExited};
    const DebugThreadIdentity owner{{17,19},23,29},peer{{17,19},31,37};
    auto replacement=peer;++replacement.incarnation;
    SuspensionFixture original,reused;original.nativeCount=7; // analyst/external counts stay independent
    StepSuspensionOwner state(io);
    check(!state.begin({}) && state.begin(owner));
    check(state.acquire(peer,&original).state==ThreadSuspendState::Acquired && original.nativeCount==8);
    check(state.acquire(peer,&original).state==ThreadSuspendState::Acquired && original.nativeCount==8 && original.duplicates==1);
    check(state.count(peer)==1 && state.count(replacement)==0 && !state.owns(replacement));
    check(state.acquire(peer,&original,true).state==ThreadSuspendState::Acquired && original.nativeCount==9);
    check(state.releaseOne(peer) && original.nativeCount==8 && state.count(peer)==1);
    original.failResume=true;
    check(!state.releaseAll() && !state.active() && state.phase()==StepSuspensionPhase::ReleaseRequired);
    check(!state.begin(owner) && state.acquire(replacement,&reused).state==ThreadSuspendState::Failed);
    state.observedThreadExit(replacement);check(!state.empty() && reused.resumes==0 && reused.duplicates==0);
    check(!state.releaseOne(replacement));
    original.failResume=false;check(state.releaseAll());
    check(original.nativeCount==7 && original.closes==1 && reused.resumes==0);
    check(state.begin(owner));
    original.failDuplicate=true;
    check(state.acquire(peer,&original).state==ThreadSuspendState::Failed && original.suspends==2);
    original.failDuplicate=false;original.terminating=true;
    check(state.acquire(peer,&original).state==ThreadSuspendState::Terminating && state.empty());
    original.terminating=false;check(state.acquire(peer,&original).state==ThreadSuspendState::Acquired);
    state.observedThreadExit(replacement);check(state.count(peer)==1);
    state.observedThreadExit(peer);check(state.empty());
    check(state.releaseAll());
    original.nativeCount=0;check(state.begin(owner));
    check(state.acquire(peer,&original).state==ThreadSuspendState::Acquired);
    original.failResume=true;check(!state.releaseAll());
    state.observedOriginalProcessExit();check(state.empty());
}

static void stepOffContracts() {
    using namespace ds::debugger_detail;
    const DebugThreadIdentity thread{{17,19},23,29};
    BreakpointStepOff state;
    check(!state && !state.begin({{},0}));
    check(!state.begin({thread,0,static_cast<BreakpointRearmOwner>(99)}));
    check(state.begin({thread,0,BreakpointRearmOwner::User,AfterReArm::Pause,StepCmd::StepInto}));
    check(state && state.address()==0 && state.after()==AfterReArm::Pause);
    check(std::strcmp(state.label(),"step into")==0);
    check(!state.begin({thread,8}) && state.address()==0); // cannot replace an exposure
    auto reused=thread;++reused.incarnation;
    check(state.matchesThread(thread) && !state.matchesThread(reused));
    reused=thread;++reused.target.sessionGeneration;check(!state.matchesThread(reused));
    check(!state.transferOwner(4,BreakpointRearmOwner::User,BreakpointRearmOwner::NetworkProbe));
    check(state.transferOwner(0,BreakpointRearmOwner::User,BreakpointRearmOwner::NetworkProbe));
    check(state.matchesThread(thread) && state.owner()==BreakpointRearmOwner::NetworkProbe);
    check(!state.retireUserMapping(0)); // transferred service ownership is not a user mapping
    check(state.rearmAttempted(false) && state.recoveryRequired());
    check(!state.cancelBeforeExecution() && !state.transferToParked());
    check(!state.begin({thread,16}) && state.address()==0 && state.matchesThread(thread));
    check(state.rearmAttempted(true) && !state && !state.recoveryRequired());
    check(state.begin({thread,0}));check(!state.retireUserMapping(4));
    check(state.retireUserMapping(0) && !state);
    check(state.begin({thread,8}) && state.transferToParked() && !state);
    check(state.begin({thread,16}) && state.cancelBeforeExecution() && !state);
    check(!state.rearmAttempted(true));
}

static void heldEventContracts() {
    using namespace ds::debugger_detail;
    const DebugSessionAuthority session{{17,19},23};
    HeldDebugEvent event;
    check(event.canAcquire() && !event.owned());
    check(!event.acquire({},17,31,1) && !event.acquire(session,0,31,1));
    check(!event.beginRelease(HeldDebugDisposition::Handled,HeldDebugReleasePurpose::Execution));
    check(event.acquire(session,17,31,1));
    const auto first=event.identity();
    check(first.valid() && !event.canAcquire() && event.owned() && !event.cleanupHeld());
    check(event.setDisposition(HeldDebugDisposition::NotHandled));
    check(event.disposition()==HeldDebugDisposition::NotHandled);
    check(!event.acquire(session,17,31,1) && event.identity()==first);
    check(!event.beginRelease(static_cast<HeldDebugDisposition>(99),HeldDebugReleasePurpose::Execution));
    check(!event.beginRelease(HeldDebugDisposition::Handled,static_cast<HeldDebugReleasePurpose>(99)));
    check(!event.beginRelease(HeldDebugDisposition::Handled,HeldDebugReleasePurpose::VerifiedCleanup));
    auto ticket=event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::Execution);
    check(bool(ticket) && event.phase()==HeldDebugEventPhase::ReleaseInFlight);
    check(!event.retainForCleanup() && !event.retire(HeldDebugReleaseEvidence::DebugObjectReleased));
    check(!event.setDisposition(HeldDebugDisposition::Handled));
    check(!event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::Execution));
    auto stale=*ticket;stale.owner.session.controlEpoch++;
    check(!event.finishRelease(stale,true) && event.owned());
    stale=*ticket;stale.disposition=HeldDebugDisposition::Handled;
    check(!event.finishRelease(stale,true));
    check(event.finishRelease(*ticket,false));
    check(event.identity()==first && event.cleanupHeld() && !event.canAcquire());
    check(event.disposition()==HeldDebugDisposition::NotHandled && event.releaseEvidence()==HeldDebugReleaseEvidence::None);
    check(!event.finishRelease(*ticket,true));
    check(!event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::Execution));
    check(!event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::VerifiedCleanup));
    check(event.preparedForRelease());
    auto retry=event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::VerifiedCleanup);
    check(bool(retry) && retry->owner==first && retry->attempt!=ticket->attempt);
    check(!event.finishRelease(*ticket,true));
    check(event.finishRelease(*retry,false) && event.cleanupHeld());
    check(event.preparedForRelease());
    auto final=event.beginRelease(HeldDebugDisposition::NotHandled,HeldDebugReleasePurpose::VerifiedCleanup);
    check(bool(final) && !event.finishRelease(*retry,true)); // same event/purpose, different native attempt
    check(event.finishRelease(*final,true) && !event.owned() && event.canAcquire());
    check(event.releaseEvidence()==HeldDebugReleaseEvidence::Continued);
    check(event.acquire(session,17,31,1) && event.identity().sequence!=first.sequence); // native IDs reused
    check(!event.finishRelease(*final,true));
    check(event.retainForCleanup(HeldDebugDisposition::Handled));
    check(!event.retire(HeldDebugReleaseEvidence::Continued));
    check(event.retire(HeldDebugReleaseEvidence::DebugObjectReleased));
    check(!event.canAcquire() && !event.owned() && event.releaseEvidence()==HeldDebugReleaseEvidence::DebugObjectReleased);
    check(!event.acquire(session,17,31,1) && !event.retire(HeldDebugReleaseEvidence::OriginalProcessExited));
    HeldDebugEvent exited;
    check(exited.acquire(session,17,31,1) && exited.retire(HeldDebugReleaseEvidence::OriginalProcessExited));
    check(exited.releaseEvidence()==HeldDebugReleaseEvidence::OriginalProcessExited);
}

static void observerCommandContracts() {
    const DebugSessionAuthority session{{17,19},23};
    DebugObserverRequest request;request.session=session;request.operation=DebugObserverOperation::TraceStart;request.traceSites={0,4,8};
    auto journal=std::make_unique<DebugCommandJournal>();
    const auto admitted=journal->admit(request);check(bool(admitted));
    check(!journal->completeObserver(admitted.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,{DebugObserverEffect::PolicyApplied,3}));
    check(!journal->complete(admitted.id,DebugCommandOutcome::Succeeded));
    journal->retire(session.target,session.controlEpoch,"wrong owner cannot retire policy queue");
    check(journal->observe(admitted.id).phase==DebugCommandPhase::Queued);
    check(journal->beginObserver(admitted.id));
    check(!journal->completeObserver(admitted.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,{DebugObserverEffect::VerifiedRestored}));
    check(journal->observerRecovering(admitted.id,DebugCommandError::WriteFailed));
    check(!journal->completeObserver(admitted.id,DebugCommandOutcome::Cancelled,DebugCommandError::None));
    check(!journal->completeObserver(admitted.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,{DebugObserverEffect::PolicyApplied,1}));
    check(journal->completeObserver(admitted.id,DebugCommandOutcome::Cancelled,DebugCommandError::None,{DebugObserverEffect::VerifiedRestored}));
    const auto terminal=journal->observe(admitted.id);
    check(!journal->beginObserver(admitted.id) && !journal->observerRecovering(admitted.id,DebugCommandError::WriteFailed));
    check(journal->observe(admitted.id).revision==terminal.revision);
    request.operation=DebugObserverOperation::NetworkStart;request.traceSites.clear();
    const auto late=journal->admit(request);check(bool(late));check(journal->beginObserver(late.id));
    check(journal->completeObserver(late.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,{DebugObserverEffect::PolicyApplied,0}));
    check(journal->observe(late.id).observerResult->installed==0); // policy != installed probe
    request.operation=DebugObserverOperation::AuthorizationStart;
    check(!journal->admit(request)); // missing exact module/document plan
    request.operation=static_cast<DebugObserverOperation>(99);check(!journal->admit(request));
    request.operation=DebugObserverOperation::TraceStart;request.traceSites.resize(65537);check(!journal->admit(request));
    request.traceSites.clear();request.operation=DebugObserverOperation::TraceStop;check(ValidateDebugObserverRequest(request)!=DebugCommandError::None); // moved retained capacity bounded too
    request.traceSites={};std::vector<uint64_t>().swap(request.traceSites);
    DebugGmlNumericRequest numeric;numeric.session=session;numeric.owner={17,31,19,37,41};numeric.thread={session.target,31,43};numeric.snapshotRevision=47;numeric.value[0]='1';numeric.valueSize=1;
    const auto edit=journal->admit(numeric);check(bool(edit));
    check(!journal->completeObserver(edit.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,{DebugObserverEffect::VerifiedCommitted}));
    check(journal->beginObserver(edit.id));check(journal->observerRecovering(edit.id,DebugCommandError::RollbackFailed));
    check(!journal->completeObserver(edit.id,DebugCommandOutcome::Retired,DebugCommandError::SessionChanged));
    check(journal->completeObserver(edit.id,DebugCommandOutcome::Retired,DebugCommandError::SessionChanged,{DebugObserverEffect::TargetExited}));
    check(journal->observe(edit.id).effect==DebugCommandEffect::TargetExited);
    numeric.thread.target.sessionGeneration++;check(!journal->admit(numeric));
    numeric.thread.target=session.target;numeric.thread.incarnation=0;check(!journal->admit(numeric));
    auto full=std::make_unique<DebugCommandJournal>();
    for(size_t i=0;i<DebugCommandJournal::capacity;++i)check(bool(full->admit(request)));
    check(!full->admit(request));
}
struct NumericFixture {
    GmlRValue slot{11,3,7};
    bool failWrite=false,failRead=false,partial=false,corruptMetadata=false;
    size_t writes=0;
    uint64_t address=64;
    static bool read(void* p,uint64_t address,void* bytes,size_t count) {
        auto& self=*static_cast<NumericFixture*>(p);if(self.failRead || address!=self.address || count!=sizeof(GmlRValue))return false;
        std::memcpy(bytes,&self.slot,count);return true;
    }
    static bool write(void* p,uint64_t address,const void* bytes,size_t count) {
        auto& self=*static_cast<NumericFixture*>(p);++self.writes;if(address!=self.address || count>8)return false;
        if(self.partial){std::memcpy(&self.slot.payload,bytes,1);return false;}
        if(self.failWrite)return false;
        std::memcpy(&self.slot.payload,bytes,count);if(self.corruptMetadata)++self.slot.flags;return true;
    }
};
static void numericRepairContracts() {
    NumericFixture original,reused;
    DebugNumericWrite write{64,original.slot,{99,0,0,0,0,0,0,0},4};
    const DebugNumericIo io{&original,NumericFixture::read,NumericFixture::write};
    GmlRValue observed{};bool attempted=false;
    check(ApplyDebugNumeric(io,write,observed,attempted) && attempted && original.slot.payload==99);
    check(RestoreDebugNumeric(io,write) && original.slot==write.before && reused.writes==0);
    original.slot.payload=22;const auto before=original.writes;
    check(!ApplyDebugNumeric(io,write,observed,attempted) && !attempted && original.writes==before); // stale never writes
    original.slot=write.before;original.partial=true;
    check(!ApplyDebugNumeric(io,write,observed,attempted) && attempted);
    check(!RestoreDebugNumeric(io,write)); // attempted repair is not verified restoration
    original.partial=false;original.failRead=true;check(!RestoreDebugNumeric(io,write));
    original.failRead=false;check(RestoreDebugNumeric(io,write) && original.slot==write.before);
    original.corruptMetadata=true;check(!ApplyDebugNumeric(io,write,observed,attempted) && attempted);
    original.corruptMetadata=false;check(!RestoreDebugNumeric(io,write)); // changed tags cannot be called restored
    check(reused.writes==0); // immutable original object receives every retry
    original.slot=write.before;original.address=UINT64_MAX-(sizeof(GmlRValue)-1);write.address=original.address;
    check(ApplyDebugNumeric(io,write,observed,attempted) && attempted);check(RestoreDebugNumeric(io,write));
    ++write.address;const auto endpointWrites=original.writes;
    check(!ApplyDebugNumeric(io,write,observed,attempted) && !attempted && original.writes==endpointWrites);
}

int main() {
    observerCommandContracts();numericRepairContracts();heldEventContracts();stepOffContracts();stepSuspensionContracts();stepExecutionContracts();parkedBreakpointContracts();
    {
        DebugCommandJournal journal;
        const DebugPauseIdentity pause{{17,19},23,29,31,0};
        const DebugCommand request = DebugExecutionRequest{DebugExecutionCommand::Continue,pause};
        const auto first = journal.admit(request);
        check(first && journal.observe(first.id).phase == DebugCommandPhase::Queued);
        check(!journal.resumed(first.id)); // enqueue is never evidence of execution
        check(journal.phase(first.id, DebugCommandPhase::Executing));
        check(journal.resumed(first.id));
        check(journal.complete(first.id, DebugCommandOutcome::Succeeded));
        const auto terminal = journal.observe(first.id);
        check(terminal.effect == DebugCommandEffect::ExecutionResumed);
        check(!journal.phase(first.id, DebugCommandPhase::Executing));
        check(!journal.complete(first.id, DebugCommandOutcome::Failed));
        check(journal.observe(first.id).revision == terminal.revision);
        for (size_t i=1; i<DebugCommandJournal::capacity; ++i) check(bool(journal.admit(request)));
        const auto replacement = journal.admit(request);
        check(replacement && replacement.id > first.id);
        check(journal.observe(first.id).phase == DebugCommandPhase::Expired);
        check(!journal.admit(request)); // all slots now active; never overwrite one
        journal.retire({17,20},23,"wrong session");
        check(journal.observe(replacement.id).phase == DebugCommandPhase::Queued);
        journal.retire({17,19},23,"session replaced");
        check(journal.observe(replacement.id).outcome == DebugCommandOutcome::Retired);
        check(journal.observe(replacement.id).effect == DebugCommandEffect::Unchanged);
        check(journal.admit(request).id > replacement.id);
    }
    {
        DebugCommandJournal journal;
        const DebugPauseIdentity pause{{17,19},23,29,31,0};
        const auto pending = journal.admit(DebugRecordingRequest{pause});
        const auto running = journal.admit(DebugRunToRequest{pause,RuntimeVA{41},7});
        check(journal.phase(running.id, DebugCommandPhase::Executing));
        check(journal.resumed(running.id));
        journal.retire(pause.target, pause.controlEpoch, "detach intent", DebugRetirementBoundary::QueuedOnly);
        check(journal.observe(pending.id).outcome == DebugCommandOutcome::Retired);
        check(!journal.observe(running.id).terminal());
        // Restore failure is provisional until the later suspension/flag/byte
        // cleanup boundary can establish all remaining native obligations.
        journal.fail(running.id, DebugCommandError::WriteFailed, "trap restoration failed");
        check(journal.observe(running.id).phase == DebugCommandPhase::Recovering);
        check(!journal.resumed(running.id));
        journal.retire(pause.target, pause.controlEpoch, "cleanup intent");
        check(!journal.observe(running.id).terminal());
        journal.finishFailures({17,20}, pause.controlEpoch, true);
        journal.finishFailures(pause.target, pause.controlEpoch+1, true);
        check(!journal.observe(running.id).terminal());
        journal.finishFailures(pause.target, pause.controlEpoch, true);
        const auto failed = journal.observe(running.id);
        check(failed.terminal() && failed.outcome == DebugCommandOutcome::Failed &&
              failed.error == DebugCommandError::WriteFailed && failed.effect == DebugCommandEffect::RecoveryRequired);
        journal.finishFailures(pause.target, pause.controlEpoch, false);
        check(journal.observe(running.id).revision == failed.revision);
        // A dispatch preparation failure with verified cleanup never claims a
        // resume or unfinished repair. Terminal results remain immutable.
        const auto prepared = journal.admit(DebugRecordingRequest{pause});
        check(journal.phase(prepared.id, DebugCommandPhase::Executing));
        journal.dispatching(prepared.id);
        journal.fail(prepared.id, DebugCommandError::ExecutionFailed, "preparation failed");
        journal.finishFailures(pause.target,pause.controlEpoch,false);
        check(journal.observe(prepared.id).effect == DebugCommandEffect::DispatchAttempted);
    }
    // Windows context sanitization can omit fixed EFLAGS bit 1. No status,
    // control or reserved bit other than that architectural constant is masked.
    for (uint64_t flags : {UINT64_C(0), UINT64_C(0x204), UINT64_C(0x302), UINT64_MAX}) {
        check(debugger_detail::CanonicalContextFlags(flags) == (flags | UINT64_C(2)));
        for (unsigned bit : {0u, 2u, 6u, 8u, 10u, 11u, 16u, 63u})
            check(debugger_detail::CanonicalContextFlags(flags) !=
                  debugger_detail::CanonicalContextFlags(flags ^ (UINT64_C(1) << bit)));
    }
    {
        struct FlagContext { uint64_t flags, value; bool operator==(const FlagContext&) const = default; };
        const FlagContext before{0x206, 7}, requested{0x206, 8};
        for (uint64_t corruptFlag : {UINT64_C(0), UINT64_C(1), UINT64_C(0x40), UINT64_C(0x100)}) {
            FlagContext target = before, observed{};
            bool valid = false; int writes = 0;
            const auto result = ApplyVerifiedRegisterContext(before, requested,
                [&](FlagContext& out) { out = target; out.flags = debugger_detail::CanonicalContextFlags(out.flags); return true; },
                [&](const FlagContext& in) {
                    target = in; target.flags &= ~UINT64_C(2); // Windows omits only the fixed bit
                    if (++writes == 1) target.flags ^= corruptFlag;
                    return true;
                }, [](const FlagContext& a, const FlagContext& b) { return a == b; }, observed, valid);
            check(valid);
            if (!corruptFlag) check(result.status == DebugCommandStatus::Applied && observed == requested && writes == 1);
            else check(result.error == DebugCommandError::VerificationFailed && result.restored && observed == before && writes == 2);
        }
    }
    {
        using namespace ds::debugger_detail;
        int nativeCalls = 0, win32Calls = 0;
        auto invoke = [&](bool available, uint32_t nativeStatus, bool success, uint32_t error) {
            return TrySuspendThread(available, [&](uint32_t& previous) -> int32_t {
                ++nativeCalls; previous = 3; return static_cast<int32_t>(nativeStatus);
            }, [&](uint32_t& previous, uint32_t& failure) {
                ++win32Calls; previous = 4; failure = error; return success;
            });
        };
        auto attempt = invoke(true, 0, false, 5);
        check(attempt.state == ThreadSuspendState::Acquired && attempt.previousCount == 3 &&
              attempt.nativeStatusValid && nativeCalls == 1 && win32Calls == 0);
        attempt = invoke(true, 0xC000004B, false, 5);
        check(attempt.state == ThreadSuspendState::Terminating && attempt.nativeStatusValid);
        for (uint32_t status : {0xC0000022u, 0xC0000001u, 0xC000004Au, 0xC0000008u}) {
            attempt = invoke(true, status, true, 0);
            check(attempt.state == ThreadSuspendState::Failed && attempt.nativeStatus == status &&
                  attempt.nativeStatusValid && win32Calls == 0);
        }
        attempt = invoke(false, 0xC000004B, false, 5);
        check(attempt.state == ThreadSuspendState::Failed && !attempt.nativeStatusValid && attempt.error == 5);
        attempt = invoke(false, 0xC000004B, true, 0);
        check(attempt.state == ThreadSuspendState::Acquired && attempt.previousCount == 4 &&
              !attempt.nativeStatusValid && nativeCalls == 6 && win32Calls == 2);
    }
    const DebugPauseIdentity captured{{17, 19}, 23, 29, 31, 0};
    DebugPauseState current{captured, true, false, false, true};
    check(captured.valid()); // zero RIP is real state
    check(ValidateDebugPause(captured, current) == DebugCommandError::None);
    auto refusal = [&](auto mutate, DebugCommandError expected) {
        auto changed = current;
        mutate(changed);
        check(ValidateDebugPause(captured, changed) == expected);
    };
    refusal([](auto& s) { ++s.identity.target.pid; }, DebugCommandError::SessionChanged);
    refusal([](auto& s) { ++s.identity.target.sessionGeneration; }, DebugCommandError::SessionChanged);
    refusal([](auto& s) { s.paused = false; }, DebugCommandError::NotPaused);
    refusal([](auto& s) { s.cleanupOnly = true; }, DebugCommandError::CleanupOnly);
    refusal([](auto& s) { s.managedPause = true; }, DebugCommandError::ManagedPause);
    refusal([](auto& s) { s.contextAvailable = false; }, DebugCommandError::ContextUnavailable);
    refusal([](auto& s) { ++s.identity.controlEpoch; }, DebugCommandError::ControlEpochChanged);
    refusal([](auto& s) { ++s.identity.stopGeneration; }, DebugCommandError::StopChanged);
    refusal([](auto& s) { ++s.identity.tid; }, DebugCommandError::ThreadChanged);
    refusal([](auto& s) { ++s.identity.rip; }, DebugCommandError::InstructionChanged);
    check(ValidateDebugPause({}, current) == DebugCommandError::InvalidPause);

    const Context before{0, 7, 99}, requested{0, 8, 99};
    auto same = [](const Context& a, const Context& b) { return a == b; };
    Context target = before, observed;
    bool observedValid = false;
    auto result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context& out) { out = target; return true; },
        [&](const Context& in) { target = in; return true; },
        same, observed, observedValid);
    check(result.status == DebugCommandStatus::Applied && observedValid && observed == requested);

    // Native false does not prove no write: rollback a partially changed target.
    target = before;
    int writes = 0;
    result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context& out) { out = target; return true; },
        [&](const Context& in) { target = in; return ++writes != 1; },
        same, observed, observedValid);
    check(result.status == DebugCommandStatus::Failed && result.error == DebugCommandError::WriteFailed);
    check(result.restored && target == before && observed == before && writes == 2);

    // Verify every modeled field, not only the requested GPR.
    target = before; writes = 0;
    result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context& out) { out = target; return true; },
        [&](const Context& in) { target = in; if (++writes == 1) ++target.unrelated; return true; },
        same, observed, observedValid);
    check(result.error == DebugCommandError::VerificationFailed && result.restored && target == before);

    target = before; writes = 0;
    result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context& out) { out = target; return true; },
        [&](const Context&) { ++target.value; ++writes; return false; },
        same, observed, observedValid);
    check(result.error == DebugCommandError::RollbackFailed && !result.restored && observedValid);
    check(observed == target && target != before && writes == 2);

    target = before;
    result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context&) { return false; },
        [&](const Context& in) { target = in; return true; },
        same, observed, observedValid);
    check(result.error == DebugCommandError::RollbackFailed && !observedValid);

    // The first observation precedes rollback and cannot describe its outcome.
    target = before; writes = 0;
    int reads = 0;
    result = ApplyVerifiedRegisterContext(before, requested,
        [&](Context& out) { out = target; return ++reads == 1; },
        [&](const Context& in) { target = in; if (++writes == 1) ++target.unrelated; return true; },
        same, observed, observedValid);
    check(result.error == DebugCommandError::RollbackFailed && !observedValid && reads == 2);
}
