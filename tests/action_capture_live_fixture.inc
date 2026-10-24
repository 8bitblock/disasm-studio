#include "fixtures/software_breakpoint_fixture.h"
// Exact native instructions in a real executable image: no process injection,
// offsets from a game, or dependency on optimizer-dependent instruction shapes.
#pragma section(".action", read, execute)
__declspec(allocate(".action")) static const uint8_t actionIncrementCode[] = {
    0x90, 0xe8,0x04,0x00,0x00,0x00, 0xc3, 0x90,0x90,0x90, // nop; call inner; ret
    0x90, 0xff,0x01, 0x8b,0x01, 0xc3 // nop; inc dword [rcx]; mov eax,[rcx]; ret
};
__declspec(allocate(".action")) static const uint8_t actionSetterCode[] = {
    0x90, 0x89,0x11, 0x8b,0xc2, 0xc3 // nop; mov [rcx],edx; mov eax,edx; ret
};
static volatile LONG actionBallCount = 0;
static volatile LONG actionZenBall = 0;
static int actionCaptureDebuggeeMain() {
    const auto increment = reinterpret_cast<LONG(*)(volatile LONG*)>(const_cast<uint8_t*>(actionIncrementCode));
    const auto setter = reinterpret_cast<LONG(*)(volatile LONG*,LONG)>(const_cast<uint8_t*>(actionSetterCode));
    const uint64_t until = GetTickCount64()+10000;
    while (GetTickCount64()<until) {
        increment(&actionBallCount);
        setter(&actionZenBall,1);
        Sleep(2);
    }
    return 0;
}
static void checkActionCaptureFixture(const char* self) {
    Debugger debugger;
    std::string error;
    CHECK(launchSelf(debugger,self,error,"6"));
    CHECK(waitPaused(debugger,8000));
    const auto snap = debugger.snapshot();
    if (!snap.attached() || snap.modules.empty()) { debugger.detach(); return; }
    const DebugTargetIdentity target{snap.pid,snap.sessionGeneration};
    HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
    const auto& module = snap.modules.front();
    ActionCapturePlan plan;
    plan.documentIdentity="action-fixture"; plan.documentId=1; plan.documentImageGeneration=1; plan.documentImageRevision=1;
    plan.expectedModule={module.base,module.size,module.name,module.path,module.loadGeneration};
    plan.actionLabel="increment ball and set Zen ball";
    const uint64_t caller = remoteAddress(snap,actionIncrementCode);
    const uint64_t increment = caller+10;
    const uint64_t setter = remoteAddress(snap,actionSetterCode);
    auto add = [&](uint64_t function,uint64_t offset,uint8_t size,ActionCaptureSiteKind kind,const uint8_t* bytes) {
        ActionCaptureSite site;
        site.moduleRva=function+offset-module.base; site.functionRva=function-module.base;
        site.kind=kind; site.signature.length=size;
        for (size_t i=0;i<size;++i) { site.signature.expected[i]=bytes[offset+i]; site.signature.compareMask[i]=0xff; }
        plan.sites.push_back(site);
    };
    add(caller,0,1,ActionCaptureSiteKind::FunctionEntry,actionIncrementCode);
    add(caller,1,5,ActionCaptureSiteKind::Call,actionIncrementCode);
    add(caller,6,1,ActionCaptureSiteKind::Return,actionIncrementCode);
    for (const auto pair : {std::pair{increment,actionIncrementCode+10},std::pair{setter,actionSetterCode}}) {
        add(pair.first,0,1,ActionCaptureSiteKind::FunctionEntry,pair.second);
        add(pair.first,1,2,ActionCaptureSiteKind::Write,pair.second);
        add(pair.first,5,1,ActionCaptureSiteKind::Return,pair.second);
    }
    const uint64_t count = remoteAddress(snap,const_cast<const LONG*>(&actionBallCount));
    plan.watches.push_back({count,4,"Ball count"});
    CHECK(!debugger.startActionCapture(plan,{target.pid,target.sessionGeneration+1},&error));
    auto wrong = plan; ++wrong.expectedModule.loadGeneration;
    CHECK(!debugger.startActionCapture(wrong,target,&error));
    for(uint64_t i=0;i<4;++i) CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(debugger,target,
        [&](const auto& owner){return ds::test::HardwareCreate(owner,RuntimeVA{count+i*4},HwKind::Write,4);})));
    for(int i=0;i<200 && debugger.snapshot().hwBreakpoints.size()!=4;++i) Sleep(5);
    CHECK(debugger.snapshot().hwBreakpoints.size()==4);
    CHECK(!debugger.startActionCapture(plan,target,&error));
    CHECK(debugger.snapshot().hwBreakpoints.size()==4);
    for(uint64_t i=0;i<4;++i) CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(debugger,target,
        [&](const auto& owner){return ds::test::HardwareRemove(owner,RuntimeVA{count+i*4});})));
    for(int i=0;i<200 && !debugger.snapshot().hwBreakpoints.empty();++i) Sleep(5);
    CHECK(debugger.startActionCapture(plan,target,&error));
    ActionCaptureReport report;
    for (int i=0;i<200;++i) { debugger.actionCaptureSnapshotIfChanged(report); if (!report.starting) break; Sleep(5); }
    CHECK(report.active && !report.starting && report.armedSites==10);
    CHECK(report.processCreationTime100ns != 0);
    CHECK(!debugger.submit(ds::test::TraceRequest(debugger.snapshot(),target,{increment})));
    const auto hiddenHardware=debugger.submit(ds::test::HardwareRequest(debugger,target,
        [&](const auto& owner){return ds::test::HardwareRemove(owner,RuntimeVA{count});}));
    CHECK(!hiddenHardware&&hiddenHardware.error==DebugCommandError::InvalidArgument);
    CHECK(debugger.snapshot().hwBreakpoints.empty()); // hidden observer ownership
    CHECK(([&] { auto captured = debugger.snapshot().pauseIdentity(); captured.target = target; return debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, captured}); }()));
    for (int i=0;i<1000;++i) { debugger.actionCaptureSnapshotIfChanged(report); if (report.events.size()>=40 || !report.active) break; Sleep(5); }
    CHECK(report.events.size()>=10);
    CHECK(debugger.stopActionCaptureForSession(target));
    for (int i=0;i<300;++i) { debugger.actionCaptureSnapshotIfChanged(report); if (!report.active && !report.armedSites) break; Sleep(5); }
    bool incrementSeen=false, setterSeen=false, hardwareSeen=false, returnSeen=false,callSeen=false;
    uint64_t previous=0;
    for (const auto& event : report.events) {
        CHECK(event.sequence>previous); previous=event.sequence;
        CHECK(event.tid != 0 && event.timestampMs != 0);
        CHECK(event.registersValid);
        if (event.kind==ActionCaptureEventKind::Write && event.completed && event.beforeValid && event.afterValid) {
            CHECK(event.writerKnown && event.valueSize==4 && event.addressComponentsValid && event.functionRvaValid && event.siteRvaValid);
            if (event.functionRva==increment-module.base) { CHECK(uint32_t(event.after)==uint32_t(event.before+1)); incrementSeen=true; }
            if (event.functionRva==setter-module.base) { CHECK(event.after==1); setterSeen=true; }
        }
        if (event.kind==ActionCaptureEventKind::HardwareWrite) {
            CHECK(!event.writerKnown && !event.beforeValid && event.afterValid && !event.functionRvaValid);
            hardwareSeen=true;
        }
        if (event.kind==ActionCaptureEventKind::Return && event.completed && event.returnMatched) {
            CHECK(event.returnValueValid && event.relatedSequence>0 && event.relatedSequence<event.sequence);
            returnSeen=true;
        }
        if(event.kind==ActionCaptureEventKind::Call && event.completed) { CHECK(event.afterPc==increment); callSeen=true; }
    }
    CHECK(incrementSeen && setterSeen && hardwareSeen && returnSeen && callSeen);
    uint8_t bytes[6]{};
    CHECK(debugger.readMemory(target, RuntimeVA{increment}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(bytes), sizeof(bytes)})==sizeof(bytes));
    CHECK(std::memcmp(bytes,actionIncrementCode+10,sizeof(bytes))==0);
    CHECK(report.armedSites==0);
    std::printf("[pass] action capture: %zu bounded events in %llu ms; %zu incomplete observations; native calls/RET, scalar writes and hardware provenance checked\n",report.events.size(),report.endedMs-report.startedMs,report.incompleteEvents);
    LONG analystValue=123;
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger, ds::test::MemoryAuthority(debugger.snapshot(), {target.pid, target.sessionGeneration}), RuntimeVA{count}, &analystValue, sizeof(analystValue), false)));
    debugger.actionCaptureSnapshotIfChanged(report);
    CHECK(report.evidenceRetired && !report.complete); // stopped evidence also retires on mutation
    // A co-located analyst breakpoint wins and the observer cannot claim the
    // paused-before-write instruction already mutated memory.
    CHECK(debugger.detach());
    if(process) { TerminateProcess(process,0); WaitForSingleObject(process,2000); CloseHandle(process); process=nullptr; }
    CHECK(launchSelf(debugger,self,error,"6")); CHECK(waitPaused(debugger,8000));
    const auto fresh=debugger.snapshot();
    if(fresh.modules.empty()){debugger.detach();return;}
    const DebugTargetIdentity freshTarget{fresh.pid,fresh.sessionGeneration};
    process=static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(freshTarget));
    const auto& freshModule=fresh.modules.front();
    plan.expectedModule={freshModule.base,freshModule.size,freshModule.name,freshModule.path,freshModule.loadGeneration};
    const uint64_t freshIncrement=remoteAddress(fresh,actionIncrementCode)+10;
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(debugger,freshTarget,[&](const ds::DbgSnapshot& bpSnapshot) { return ds::test::BreakpointCreate(bpSnapshot,ds::RuntimeVA{freshIncrement+1}); })));
    CHECK(waitBreakpointCount(debugger,1,2000));
    plan.watches.clear();
    bool restarted=false;
    for (int i=0;i<200 && !restarted;++i) { restarted=debugger.startActionCapture(plan,freshTarget,&error); if(!restarted) Sleep(5); }
    CHECK(restarted);
    if (restarted) {
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}); const bool userStopped=waitPausedAt(debugger,freshIncrement+1,3000);
        if(!userStopped) { const auto failed=debugger.snapshot(); std::printf("[action diag] state=%u rip=%llX expected=%llX event=%s\n",unsigned(failed.state),failed.regs.rip,freshIncrement+1,failed.lastEvent.c_str()); }
        CHECK(userStopped);
        debugger.actionCaptureSnapshotIfChanged(report);
        CHECK(!report.active);
        bool unfinished=false;
        for(const auto& event:report.events) if(event.runtimePc==freshIncrement+1) { CHECK(!event.completed); unfinished=true; }
        CHECK(unfinished);
        CHECK(debugger.snapshot().breakpoints.size()==1);
    }
    CHECK(debugger.detach());
    if(process) { TerminateProcess(process,0); WaitForSingleObject(process,2000); CloseHandle(process); }
}
