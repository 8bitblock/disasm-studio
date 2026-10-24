#include "Core/DebuggerHardwareMutation.h"
#include "Core/DebuggerCommands.h"
#include <cstdio>
#include <cstdlib>
#include <new>

static bool forbidAllocation=false;
void* operator new(size_t size) {if(forbidAllocation)throw std::bad_alloc{};if(auto* p=std::malloc(size?size:1))return p;throw std::bad_alloc{};}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);}
static unsigned failures=0;
#define CHECK(...) do {if(!(__VA_ARGS__)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__);}}while(0)
using namespace ds;
using namespace ds::debugger_detail;

static void requestPolicy() {
    DebugHardwareBreakpointRequest request;
    request.session={{17,19},23};
    request.edit=DebugHardwareBreakpointCreate{{RuntimeVA{0},DebugBreakpointModule{RuntimeVA{0},16,29},HwKind::Execute,1}};
    CHECK(ValidateDebugHardwareBreakpointRequest(request)==DebugCommandError::None);
    auto invalid=request;invalid.session.controlEpoch=0;CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid=request;std::get<DebugHardwareBreakpointCreate>(invalid.edit).specification.binding=DebugBreakpointModule{RuntimeVA{0},0,29};
    CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid=request;std::get<DebugHardwareBreakpointCreate>(invalid.edit).specification={RuntimeVA{8},DebugBreakpointModule{RuntimeVA{0},12,29},HwKind::Write,8};
    CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid=request;std::get<DebugHardwareBreakpointCreate>(invalid.edit).specification={RuntimeVA{0},DebugBreakpointProcessAddress{},HwKind::Write,8};
    CHECK(ValidateDebugHardwareBreakpointRequest(invalid)==DebugCommandError::None);
    invalid.is32=true;CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid=request;std::get<DebugHardwareBreakpointCreate>(invalid.edit).specification.address=RuntimeVA{UINT64_MAX};
    std::get<DebugHardwareBreakpointCreate>(invalid.edit).specification.binding=DebugBreakpointProcessAddress{};
    CHECK(ValidateDebugHardwareBreakpointRequest(invalid)==DebugCommandError::None);
    invalid.is32=true;CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid=request;invalid.edit=DebugHardwareBreakpointRemove{{},1};CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid.edit=DebugHardwareBreakpointRemove{{31},0};CHECK(ValidateDebugHardwareBreakpointRequest(invalid)!=DebugCommandError::None);
    invalid.edit=DebugHardwareBreakpointRemove{{31},1};CHECK(ValidateDebugHardwareBreakpointRequest(invalid)==DebugCommandError::None);
    DebugHardwareBreakpointReport report;CHECK(!DebugHardwareBreakpointReportSettled(report));
    report.session=request.session;CHECK(DebugHardwareBreakpointReportSettled(report));
    report.effect=DebugHardwareBreakpointEffect::RecoveryRequired;CHECK(!DebugHardwareBreakpointReportSettled(report));
    report.effect=DebugHardwareBreakpointEffect::Applied;report.attempted=report.present=report.exactThreadSet=true;
    report.breakpoint={31};report.configurationRevision=1;report.capturedThreads=2;report.verifiedThreads=1;
    CHECK(!DebugHardwareBreakpointReportSettled(report));report.exitedThreads=1;CHECK(DebugHardwareBreakpointReportSettled(report));
    report.operation=DebugHardwareBreakpointOperation::Remove;CHECK(!DebugHardwareBreakpointReportSettled(report));
    report.present=false;CHECK(DebugHardwareBreakpointReportSettled(report));
}

static void mutationPolicy() {
    std::array<HardwareThreadMutation,3> rows;
    std::array<HardwareContext,3> actual;
    std::array<unsigned,3> writes{};
    unsigned failApply=99,failRestore=99;
    bool badRead=false,dead=false;
    auto reset=[&] {
        failApply=failRestore=99;badRead=dead=false;writes={};
        for(size_t i=0;i<rows.size();++i) {
            rows[i]={};rows[i].thread={{17,19},uint32_t(i+1),31+i};rows[i].handle=reinterpret_cast<void*>(i+1);
            rows[i].before={{11+i,21+i,31+i,41+i},0x400,0xffff0ff0};
            rows[i].desired={{101+i,201+i,301+i,401+i},0x400|0x55,0xffff0ff0};actual[i]=rows[i].before;
        }
    };
    auto read=[&](void* handle,HardwareContext& out) noexcept {out=actual[reinterpret_cast<size_t>(handle)-1];return !badRead;};
    auto write=[&](void* handle,const HardwareContext& value) noexcept {
        const size_t index=reinterpret_cast<size_t>(handle)-1;++writes[index];actual[index]=value;
        if((value==rows[index].desired&&index==failApply)||(value==rows[index].before&&index==failRestore)) {
            actual[index].address[3]^=1;return false; // failure can still mutate
        }
        return true;
    };
    auto exited=[&](void*,DebugThreadIdentity) noexcept {return dead;};
    reset();forbidAllocation=true;
    auto effect=ApplyHardwareMutation(rows,false,read,write,exited);forbidAllocation=false;
    CHECK(effect==HardwareMutationResult::Applied);
    for(size_t i=0;i<rows.size();++i)CHECK(actual[i]==rows[i].desired&&rows[i].verified&&!rows[i].pending&&writes[i]==1);
    // A later failure restores the earlier write and the partially changed
    // failing row; untouched later threads receive no spurious write.
    reset();failApply=1;
    CHECK(ApplyHardwareMutation(rows,false,read,write,exited)==HardwareMutationResult::VerifiedRestored);
    CHECK(writes[0]==2&&writes[1]==2&&writes[2]==0);
    for(size_t i=0;i<rows.size();++i)CHECK(actual[i]==rows[i].before&&!rows[i].pending);
    reset();failApply=1;failRestore=0;
    CHECK(ApplyHardwareMutation(rows,false,read,write,exited)==HardwareMutationResult::RecoveryRequired);
    CHECK(rows[0].pending&&!rows[1].pending&&!rows[2].pending);
    const auto originalHandle=rows[0].handle;const auto originalThread=rows[0].thread;
    failRestore=99;forbidAllocation=true;
    CHECK(RestoreHardwareMutation(rows,false,read,write,exited));forbidAllocation=false;
    CHECK(rows[0].handle==originalHandle&&rows[0].thread==originalThread&&actual[0]==rows[0].before);
    const auto settledWrites=writes;CHECK(RestoreHardwareMutation(rows,false,read,write,exited)&&writes==settledWrites);
    reset();failApply=0;badRead=true;
    CHECK(ApplyHardwareMutation(rows,false,read,write,exited)==HardwareMutationResult::RecoveryRequired&&rows[0].pending);
    badRead=false;dead=true;const auto oldWrites=writes;
    CHECK(RestoreHardwareMutation(rows,false,read,write,exited)&&rows[0].exited&&writes==oldWrites);
    // Unload/inheritance repairs only toward desired, including later rows
    // not yet written. It never restores an expired module's old addresses.
    reset();failApply=1;
    CHECK(ApplyHardwareMutation(rows,true,read,write,exited)==HardwareMutationResult::RecoveryRequired);
    CHECK(!rows[0].pending&&rows[1].pending&&rows[2].pending&&actual[0]==rows[0].desired);
    failApply=99;CHECK(RestoreHardwareMutation(rows,true,read,write,exited));
    for(size_t i=0;i<rows.size();++i)CHECK(actual[i]==rows[i].desired&&rows[i].verified&&rows[i].attempted&&!rows[i].pending);
    // Every modeled address, supported control field and DR6 status mismatch
    // is refused; non-writable DR7 fields are not invented as verified writes.
    reset();auto mismatch=rows[0].desired;mismatch.address[2]^=1;CHECK(!HardwareContextMatches(mismatch,rows[0].desired));
    mismatch=rows[0].desired;mismatch.control^=uint64_t{1}<<20;CHECK(!HardwareContextMatches(mismatch,rows[0].desired));
    mismatch=rows[0].desired;mismatch.status^=1;CHECK(!HardwareContextMatches(mismatch,rows[0].desired));
    // Native Windows may normalize reserved/OS-owned status bits. The exact
    // x64 hit/remove failure returned DR6=0 after requesting 0xffff0ff0;
    // breakpoint, debug-access, single-step and task-switch flags still match.
    mismatch=rows[0].desired;mismatch.status=0;mismatch.control&=~uint64_t{0x400};
    CHECK(HardwareContextMatches(mismatch,rows[0].desired));
    for(const unsigned bit:{0u,1u,2u,3u,13u,14u,15u}) {
        mismatch=rows[0].desired;mismatch.status^=uint64_t{1}<<bit;
        CHECK(!HardwareContextMatches(mismatch,rows[0].desired));
    }
    reset();bool threw=false;
    auto throwingWrite=[&](void* handle,const HardwareContext& context) {
        const bool result=write(handle,context);
        if(!threw) {threw=true;throw std::bad_alloc{};}
        return result;
    };
    CHECK(ApplyHardwareMutation(rows,false,read,throwingWrite,exited)==HardwareMutationResult::VerifiedRestored);
    CHECK(actual[0]==rows[0].before&&!rows[0].pending&&writes[0]==2&&writes[1]==0);
}
static void consumedStatus() {
    static_assert(std::is_nothrow_copy_assignable_v<DebugHardwareCause>);
    static_assert(std::is_nothrow_copy_assignable_v<DebugHardwareEventEvidence>);
    const HardwareContext initial{{11,22,33,44},0x401,0xffff0ff0};
    HardwareContext actual=initial;unsigned reads=0,writes=0;bool failRead=false,failWrite=false,wrongStatus=false;
    auto read=[&](void*,HardwareContext& out){++reads;out=actual;return !failRead;};
    auto write=[&](void*,const HardwareContext& value){++writes;actual=value;if(wrongStatus)actual.status|=0x4000;return !failWrite;};
    uint64_t status=99;
    CHECK(ReadAndClearHardwareStatus(nullptr,read,write,status)&&status==initial.status&&!writes&&reads==1);
    for(const unsigned bit:{0u,1u,2u,3u,13u,14u,15u}) {
        actual=initial;actual.status|=uint64_t{1}<<bit;const auto captured=actual.status;reads=writes=0;
        forbidAllocation=true;const bool cleared=ReadAndClearHardwareStatus(nullptr,read,write,status);forbidAllocation=false;
        CHECK(cleared&&status==captured&&writes==1&&reads==2);
        CHECK(actual.address==initial.address&&actual.control==initial.control&&!(actual.status&kHardwareStatusMask));
    }
    failRead=true;reads=writes=0;status=99;
    CHECK(!ReadAndClearHardwareStatus(nullptr,read,write,status)&&!writes&&!status);
    failRead=false;failWrite=true;actual=initial;actual.status|=0x4000;reads=writes=0;
    HardwareContext captured;bool capturedValid=false;
    CHECK(!ReadAndClearHardwareStatus(nullptr,read,write,status,&captured,&capturedValid)&&writes==1&&reads==1&&(status&0x4000));
    CHECK(capturedValid&&(captured.status&0x4000)&&captured.address==initial.address);
    failWrite=false;wrongStatus=true;actual=initial;actual.status|=0x4000;
    CHECK(!ReadAndClearHardwareStatus(nullptr,read,write,status));
}
static void journalPolicy() {
    auto journal=std::make_unique<DebugCommandJournal>();
    DebugHardwareBreakpointRequest request;request.session={{17,19},23};
    request.edit=DebugHardwareBreakpointCreate{{RuntimeVA{0},DebugBreakpointProcessAddress{},HwKind::Execute,1}};
    const auto admitted=journal->admit(DebugCommand{request});CHECK(admitted);
    CHECK(journal->observe(admitted.id).phase==DebugCommandPhase::Queued);
    journal->retire(request.session.target,request.session.controlEpoch,"generic cleanup");
    CHECK(!journal->observe(admitted.id).terminal()); // native family owns retirement/repair
    CHECK(journal->beginHardware(admitted.id));
    auto report=std::make_shared<DebugHardwareBreakpointReport>();
    report->session=request.session;report->breakpoint={admitted.id};report->effect=DebugHardwareBreakpointEffect::RecoveryRequired;
    CHECK(journal->hardwareRecovering(admitted.id,DebugCommandError::RollbackFailed));
    CHECK(!journal->completeHardware(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::RollbackFailed,report));
    CHECK(journal->observe(admitted.id).phase==DebugCommandPhase::Recovering);
    report->effect=DebugHardwareBreakpointEffect::VerifiedRestored;report->attempted=report->exactThreadSet=true;
    report->capturedThreads=report->verifiedThreads=2;
    CHECK(journal->completeHardware(admitted.id,DebugCommandOutcome::Failed,DebugCommandError::WriteFailed,report));
    const auto successful=journal->admit(DebugCommand{request});CHECK(successful&&journal->beginHardware(successful.id));
    report=std::make_shared<DebugHardwareBreakpointReport>();report->session=request.session;report->breakpoint={successful.id};
    report->specification=std::get<DebugHardwareBreakpointCreate>(request.edit).specification;
    report->effect=DebugHardwareBreakpointEffect::Applied;report->attempted=report->exactThreadSet=report->present=true;
    report->capturedThreads=report->verifiedThreads=2;report->configurationRevision=1;
    report->specification.address=RuntimeVA{1};
    CHECK(!journal->completeHardware(successful.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));
    report->specification.address=RuntimeVA{0};forbidAllocation=true;
    CHECK(journal->completeHardware(successful.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));forbidAllocation=false;
    const auto terminal=journal->observe(successful.id);CHECK(terminal.terminal()&&terminal.effect==DebugCommandEffect::HardwareBreakpointApplied);
    CHECK(!journal->hardwareRecovering(successful.id,DebugCommandError::RollbackFailed));
    CHECK(!journal->completeHardware(successful.id,DebugCommandOutcome::Retired,DebugCommandError::SessionChanged,report));
    request.edit=DebugHardwareBreakpointReplace{{successful.id},1,std::get<DebugHardwareBreakpointCreate>(request.edit).specification};
    const auto replacement=journal->admit(DebugCommand{request});CHECK(replacement&&replacement.id!=admitted.id);
    CHECK(journal->beginHardware(replacement.id));
    report=std::make_shared<DebugHardwareBreakpointReport>(*report);report->operation=DebugHardwareBreakpointOperation::Replace;
    CHECK(!journal->completeHardware(replacement.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));
    report->configurationRevision=2;CHECK(journal->completeHardware(replacement.id,DebugCommandOutcome::Succeeded,DebugCommandError::None,report));
    CHECK(journal->observe(successful.id).hardwareResult->configurationRevision==1); // immutable earlier evidence
}
int main(){requestPolicy();mutationPolicy();consumedStatus();journalPolicy();std::printf("hardware request/mutation policy: %u failures\n",failures);return failures?1:0;}
