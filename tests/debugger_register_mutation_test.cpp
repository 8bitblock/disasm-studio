#include "Core/DebuggerCommands.h"
#include <cstdio>
#include <cstdlib>
#include <new>

using namespace ds;
static unsigned failures = 0;
static bool refuseAllocation = false;
void* operator new(size_t size) {
    if (refuseAllocation) throw std::bad_alloc{};
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
#define CHECK(x) do { if (!(x)) { ++failures; std::printf("FAIL %d: %s\n", __LINE__, #x); } } while (0)

static Registers original() {
    Registers r;
    r.rip=0;r.rsp=2;r.rbp=3;r.rflags=0x202;r.rax=5;r.rbx=6;r.rcx=7;r.rdx=8;
    r.rsi=9;r.rdi=10;r.r8=11;r.r9=12;r.r10=13;r.r11=14;r.r12=15;r.r13=16;r.r14=17;r.r15=18;
    return r;
}
static constexpr DebugThreadIdentity owner{{17,19},23,29};
static constexpr DebugThreadIdentity replacement{{17,19},23,30};

int main() {
    const Registers before=original();Registers requested=before;requested.rax=0x12345678;
    DebugRegisterRequest request;
    request.pause={owner.target,31,37,owner.tid,0};request.thread=owner;
    CHECK(ValidateDebugRegisterRequest(request)); // a captured RIP of zero is valid
    request.thread.incarnation=0;CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::ThreadChanged);
    request.thread=owner;request.pause.stopGeneration=0;CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidPause);
    request.pause.stopGeneration=37;request.field=DebugRegister::Count;
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidRegister);
    request.field=DebugRegister::R8;request.is32=true;
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::ValueOutOfRange);
    request.field=DebugRegister::Rax;request.value=DebugRegisterScalar{UINT64_MAX};
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::ValueOutOfRange);
    request.is32=false;request.original=DebugRegisterCompare{0,0};
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidArgument);
    request.original=DebugRegisterCompare{0,UINT64_MAX};
    DebugRegisterText text;text.bytes={'a',0};request.value=text;
    CHECK(ValidateDebugRegisterRequest(request)&&ValidateDebugRegisterRequest(request).description.byteCount==2);
    request.field=DebugRegister::Rip;CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidRegister);
    request.field=DebugRegister::Rax;
    auto& owned=std::get<DebugRegisterText>(request.value);owned.bytes.reserve(kDebugRegisterTextCapacity+1);
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidArgument); // retained capacity, not size
    owned.bytes={};owned.bytes.shrink_to_fit();owned.bytes={0x61,0,0};owned.encoding=DebugRegisterTextEncoding::Utf16LE;
    CHECK(ValidateDebugRegisterRequest(request).error==DebugCommandError::InvalidArgument);
    owned.bytes={0x61,0,0,0};CHECK(ValidateDebugRegisterRequest(request));
    DebugRegisterReport report;report.thread=owner;report.pause=request.pause;report.field=DebugRegister::Rax;
    report.before=before;report.observed=requested;report.beforeValid=report.observedValid=true;
    report.phase=DebugRegisterMutationPhase::Applied;CHECK(DebugRegisterReportSettled(report));
    report.phase=DebugRegisterMutationPhase::Restored;CHECK(!DebugRegisterReportSettled(report));
    report.observed=before;CHECK(DebugRegisterReportSettled(report));
    report.contextRepairPending=true;CHECK(!DebugRegisterReportSettled(report));report.contextRepairPending=false;
    report.allocationRepairPending=true;CHECK(!DebugRegisterReportSettled(report));report.allocationRepairPending=false;
    report.phase=DebugRegisterMutationPhase::Applied;report.buffer=RuntimeVA{123};report.bufferBytes=2;
    report.bufferOwnership=DebugRegisterBufferOwnership::TransferredToTarget;
    CHECK(!DebugRegisterReportSettled(report));report.observed.rax=123;CHECK(DebugRegisterReportSettled(report));
    report.phase=DebugRegisterMutationPhase::ThreadExited;CHECK(!DebugRegisterReportSettled(report));
    report.observedValid=false;report.bufferOwnership=DebugRegisterBufferOwnership::ProcessExited;
    CHECK(DebugRegisterReportSettled(report));
    report.thread={};CHECK(!DebugRegisterReportSettled(report));report.thread=owner;
    {
        auto journal=std::make_unique<DebugCommandJournal>();
        request.value=DebugRegisterScalar{requested.rax};request.original.reset();
        const auto admitted=journal->admit(DebugCommand{request});CHECK(admitted);
        CHECK(journal->beginRegister(admitted.id));CHECK(journal->registerDispatching(admitted.id));
        CHECK(!journal->registerDispatching(admitted.id));
        CHECK(journal->registerRecovering(admitted.id,DebugCommandError::RollbackFailed));
        auto settled=std::make_shared<DebugRegisterReport>();settled->thread=owner;settled->pause=request.pause;
        settled->field=request.field;settled->before=before;settled->observed=before;
        settled->beforeValid=settled->observedValid=true;settled->phase=DebugRegisterMutationPhase::Recovering;
        CHECK(!journal->completeRegister(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::RollbackFailed,settled));
        settled->phase=DebugRegisterMutationPhase::Empty;
        CHECK(!journal->completeRegister(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::RollbackFailed,settled));
        journal->retire(owner.target,request.pause.controlEpoch,"retire must not discard register repair");
        journal->finishFailures(owner.target,request.pause.controlEpoch,false);
        CHECK(journal->observe(admitted.id).phase==DebugCommandPhase::Recovering);
        settled->phase=DebugRegisterMutationPhase::Restored;settled->thread=replacement;
        CHECK(!journal->completeRegister(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::WriteFailed,settled));
        settled->thread=owner;settled->observed.r15^=1;
        CHECK(!journal->completeRegister(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::WriteFailed,settled));
        settled->observed=before;
        refuseAllocation=true;
        CHECK(journal->completeRegister(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::WriteFailed,settled));
        refuseAllocation=false;
        CHECK(journal->observe(admitted.id).effect==DebugCommandEffect::VerifiedRestored);
        CHECK(!journal->completeRegister(admitted.id,DebugCommandOutcome::Cancelled,DebugCommandError::None,settled));
        const auto success=journal->admit(DebugCommand{request});CHECK(success);CHECK(journal->beginRegister(success.id));
        auto applied=std::make_shared<DebugRegisterReport>(*settled);applied->phase=DebugRegisterMutationPhase::Applied;applied->observed=requested;
        CHECK(!journal->completeRegister(success.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,applied));
        CHECK(journal->registerDispatching(success.id));
        applied->observed.rax^=1;CHECK(!journal->completeRegister(success.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,applied));
        applied->observed=requested;applied->observed.r15^=1;
        CHECK(!journal->completeRegister(success.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,applied));
        applied->observed=requested;applied->pause.stopGeneration++;
        CHECK(!journal->completeRegister(success.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,applied));
        applied->pause=request.pause;
        CHECK(journal->completeRegister(success.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,applied));
        CHECK(journal->observe(success.id).effect==DebugCommandEffect::RegisterApplied);
        for(size_t i=0;i<DebugCommandJournal::capacity;++i)CHECK(journal->admit(DebugCommand{request}));
        CHECK(!journal->admit(DebugCommand{request}));
        CHECK(journal->observe(admitted.id).phase==DebugCommandPhase::Expired);
    }
    unsigned cases=0;
    // Independent truth table: API success, physical effect and read validity
    // are independent. A failed API may write fully or partially; a successful
    // API may still fail readback. Compare the entire final context to the
    // oracle, including a non-edited GPR and a mutable flag.
    for (unsigned bits=0;bits<16;++bits) for(unsigned firstEffect=0;firstEffect<3;++firstEffect)
        for(unsigned rollbackEffect=0;rollbackEffect<3;++rollbackEffect) {
            DebugRegisterMutation mutation;Registers actual=before;
            CHECK(mutation.prepare(owner,before,requested));
            unsigned writes=0,reads=0;
            auto write=[&](const Registers& value) {
                const bool first=writes++==0;
                const unsigned effect=first?firstEffect:rollbackEffect;
                if(effect==1)actual=value;
                if(effect==2){actual=value;actual.r15^=1;actual.rflags^=1;}
                return (bits&(first?1u:4u))!=0;
            };
            auto read=[&](Registers& out) {const bool first=reads++==0;out=actual;return (bits&(first?2u:8u))!=0;};
            const bool applied=(bits&3u)==3u&&firstEffect==1;
            Registers afterPrimary=before;
            if(firstEffect==1)afterPrimary=requested;
            if(firstEffect==2){afterPrimary=requested;afterPrimary.r15^=1;afterPrimary.rflags^=1;}
            Registers afterRollback=afterPrimary;
            if(rollbackEffect==1)afterRollback=before;
            if(rollbackEffect==2){afterRollback=before;afterRollback.r15^=1;afterRollback.rflags^=1;}
            const bool restored=!applied&&(bits&12u)==12u&&afterRollback==before;
            refuseAllocation=true;
            const auto result=mutation.apply(owner,read,write);
            refuseAllocation=false;
            CHECK(bool(result)==applied);CHECK(result.restored==restored);
            CHECK(writes==(applied?1u:2u));CHECK(reads==(applied?1u:2u));
            CHECK(actual==(applied?requested:afterRollback));
            CHECK(mutation.repairPending()==(!applied&&!restored));
            CHECK(mutation.observedValid()==bool(bits&(applied?2u:8u)));
            if(mutation.observedValid())CHECK(mutation.observed()==actual);
            if(mutation.repairPending()) {
                const auto calls=writes;
                CHECK(mutation.restore(replacement,read,write).error==DebugCommandError::ThreadChanged);
                CHECK(writes==calls&&mutation.repairPending());
                auto repairedRead=[&](Registers& out){out=actual;return true;};
                auto repairedWrite=[&](const Registers& value){actual=value;return true;};
                refuseAllocation=true;
                const auto repair=mutation.restore(owner,repairedRead,repairedWrite);
                refuseAllocation=false;
                CHECK(repair.restored&&actual==before&&!mutation.repairPending());
                CHECK(mutation.observedValid()&&mutation.observed()==before);
            }
            ++cases;
        }
    // An injected read exception after the native write must not erase debt.
    for(unsigned throwingRead=1;throwingRead<=2;++throwingRead) {
        DebugRegisterMutation mutation;Registers actual=before;unsigned writes=0,reads=0;
        CHECK(mutation.prepare(owner,before,requested));
        auto write=[&](const Registers& value){++writes;actual=value;if(writes==2)actual.rbx^=1;return writes!=1;};
        auto read=[&](Registers& out){if(++reads==throwingRead)throw std::bad_alloc{};out=actual;return true;};
        const auto result=mutation.apply(owner,read,write);
        CHECK(result.error==DebugCommandError::RollbackFailed&&mutation.repairPending());
        CHECK(!mutation.cancelBeforeMutation());
        CHECK(!mutation.retireAfterProvenThreadExit(replacement)&&mutation.repairPending());
        CHECK(mutation.retireAfterProvenThreadExit(owner)&&!mutation.repairPending()&&!mutation.observedValid());
        CHECK(mutation.phase()==DebugRegisterMutationPhase::ThreadExited);
    }
    DebugRegisterMutation cancelled;CHECK(cancelled.prepare(owner,before,requested));
    CHECK(cancelled.cancelBeforeMutation());unsigned calls=0;
    auto noRead=[&](Registers&){++calls;return true;};auto noWrite=[&](const Registers&){++calls;return true;};
    CHECK(cancelled.apply(owner,noRead,noWrite).error==DebugCommandError::Busy&&calls==0);
    DebugRegisterMutation stale;CHECK(stale.prepare(owner,before,requested));
    CHECK(stale.apply(replacement,noRead,noWrite).error==DebugCommandError::ThreadChanged&&calls==0);
    CHECK(stale.cancelBeforeMutation());
    std::printf("register full-context oracle: %u combinations, %u failure(s)\n",cases,failures);
    return failures?1:0;
}
