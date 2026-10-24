// Owns only this fixture's self-launched process and four named events.
#include "fixtures/wake_debuggee.h"

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static void beforeInitialBreakpoint(Debugger& debugger, std::function<void()> callback) {
        debugger.initialBreakpointTestBarrier_ = std::move(callback);
    }
    static void beforeInitialBreakpointContinue(Debugger& debugger, std::function<void()> callback) {
        debugger.initialBreakpointContinueTestBarrier_ = std::move(callback);
    }
    static bool mutationWakePending(const Debugger& debugger) {
        return debugger.traceSyncBreakRequested_.load();
    }
    static bool ownsRunningTemporaryByte(const Debugger& debugger, DebugTargetIdentity target,
                                        uint64_t address, uint8_t original) {
        std::lock_guard lock(debugger.mtx_);
        return debugger.state_ == DbgState::Running &&
            DebugTargetIdentityMatches(target, {debugger.pid_, debugger.sessionGeneration_}) &&
            debugger.runtimeTempBpAddr_ == address && debugger.runtimeTempBpOriginal_ == original;
    }
    static bool pausePending(const Debugger& debugger) {
        return debugger.breakRequested_.load();
    }
    static bool ownsTemporaryByte(const Debugger& debugger, DebugTargetIdentity target,
                                 uint64_t address, uint8_t original) {
        std::lock_guard lock(debugger.mtx_);
        return debugger.state_ == DbgState::Paused &&
            DebugTargetIdentityMatches(target, {debugger.pid_, debugger.sessionGeneration_}) &&
            debugger.runtimeTempBpAddr_ == address &&
            debugger.runtimeTempBpOriginal_ == original;
    }
    static void omitNextExitEvent(Debugger& debugger) {
        debugger.omitNextExitEventForTest_ = true;
    }
    static void failDebugHandleDuplication(Debugger& debugger, uint8_t kind) {
        debugger.failDebugHandleDuplicationForTest_ = kind;
    }
    static void realWake(Debugger& debugger,DebugTargetIdentity target) { debugger.requestTraceSyncBreak(target); }
    static bool wakePending(Debugger& debugger) { return debugger.traceSyncBreakRequested_.load(); }
    // Deterministically hold only the pending request fact while the program
    // raises a real INT3. No helper identity or native event is fabricated.
    static uint64_t reserveUnattributedWake(Debugger& debugger,bool userPause) {
        std::lock_guard lock(debugger.mtx_);
        if(debugger.state_!=DbgState::Running || debugger.traceSyncBreakRequested_) return 0;
        debugger.traceSyncBreakRequested_=true;
        debugger.breakRequested_=userPause;
        return ++debugger.internalWakeRequest_;
    }
    static void releaseUnattributedWake(Debugger& debugger,uint64_t request) {
        std::lock_guard lock(debugger.mtx_);
        if(debugger.internalWakeRequest_==request) {
            debugger.traceSyncBreakRequested_=false;
            debugger.breakRequested_=false;
        }
    }
    static bool retiredModuleReleasesWake() {
        Debugger debugger;
        debugger.pid_=17; debugger.sessionGeneration_=19; debugger.controlEpoch_=23;
        debugger.internalWakeRequest_=41; debugger.traceSyncBreakRequested_=true; debugger.breakRequested_=true;
        auto& exports=debugger.internalWakeExports_[0];
        exports.start={{RuntimeVA{0x1000},0x1000,43},RuntimeVA{0x1200}};
        exports.breakpoint={exports.start.module,RuntimeVA{0x1300}};
        auto& witness=debugger.internalWakeThreads_[0];
        witness.session={{17,19},23}; witness.thread={{17,19},31,37}; witness.request=41;
        witness.start=exports.start; witness.breakpoints[0]=exports.breakpoint;
        std::lock_guard lock(debugger.mtx_);
        return debugger.retireInternalWakeModuleLocked(0x1000) &&
            !debugger.traceSyncBreakRequested_ && !debugger.breakRequested_ && !witness.valid() &&
            debugger.retiredWakeVisibility_ && debugger.lastEvent_.find("module retired")!=std::string::npos;
    }
    static bool retiredThreadReleasesWake() {
        Debugger debugger;
        debugger.pid_=17; debugger.sessionGeneration_=19; debugger.controlEpoch_=23;
        debugger.internalWakeRequest_=41; debugger.traceSyncBreakRequested_=true; debugger.breakRequested_=true;
        auto& witness=debugger.internalWakeThreads_[0];
        witness.session={{17,19},23}; witness.thread={{17,19},31,37}; witness.request=41;
        witness.start={{RuntimeVA{0x1000},0x1000,43},RuntimeVA{0x1200}};
        witness.breakpoints[0]={witness.start.module,RuntimeVA{0x1300}};
        std::lock_guard lock(debugger.mtx_);
        return debugger.retireInternalWakeThreadLocked(witness.thread) &&
            !debugger.traceSyncBreakRequested_ && !debugger.breakRequested_ && !witness.valid() &&
            debugger.retiredWakeVisibility_ && debugger.lastEvent_.find("helper exited")!=std::string::npos;
    }
};
}

struct WakeFixtureEvent {
    HANDLE event=nullptr;
    std::string name;
    WakeFixtureEvent() {
        static unsigned sequence=0;
        name="Local\\DisasmStudioWake_"+std::to_string(GetCurrentProcessId())+"_"+std::to_string(++sequence);
        event=CreateEventA(nullptr,TRUE,FALSE,name.c_str());
    }
    bool signal() const { return event&&SetEvent(event); }
    ~WakeFixtureEvent() { if(event) { SetEvent(event); CloseHandle(event); } }
};

static void checkInternalWakeFixture(const char* self) {
    const int before=g_fail;
    CHECK(debugger_detail::LifecycleTestAccess::retiredModuleReleasesWake());
    CHECK(debugger_detail::LifecycleTestAccess::retiredThreadReleasesWake());
    WakeFixtureEvent ready,trigger,handled,release;
    CHECK(ready.event&&trigger.event&&handled.event&&release.event);
    if(!ready.event||!trigger.event||!handled.event||!release.event) return;
    SetEnvironmentVariableA("DS_X64_WAKE_READY",ready.name.c_str());
    SetEnvironmentVariableA("DS_X64_WAKE_TRIGGER",trigger.name.c_str());
    SetEnvironmentVariableA("DS_X64_WAKE_HANDLED",handled.name.c_str());
    SetEnvironmentVariableA("DS_X64_WAKE_RELEASE",release.name.c_str());
    Debugger debugger; std::string error;
#ifdef DS_WAKE_FIXTURE_WOW64
    const bool launched=debugger.launchAndAttach(self,error,true);
#else
    const bool launched=launchSelf(debugger,self,error,"8");
#endif
    for(const char* name:{"DS_X64_WAKE_READY","DS_X64_WAKE_TRIGGER","DS_X64_WAKE_HANDLED","DS_X64_WAKE_RELEASE"})
        SetEnvironmentVariableA(name,nullptr);
    CHECK(launched&&waitPaused(debugger,8000));
    if(!launched) return;
    const auto initial=debugger.snapshot();
#ifdef DS_WAKE_FIXTURE_WOW64
    CHECK(initial.is32);
#else
    CHECK(!initial.is32);
#endif
    const DebugTargetIdentity target{initial.pid,initial.sessionGeneration};
    HANDLE process=OpenProcess(PROCESS_TERMINATE|SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION,FALSE,target.pid);
    CHECK(process!=nullptr);
    const auto cleanup=[&] {
        if(process) { TerminateProcess(process,0); WaitForSingleObject(process,5000); }
        CHECK(debugger.detach());
        if(process) CloseHandle(process);
    };
    CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,initial.pauseIdentity()}));
    CHECK(WaitForSingleObject(ready.event,8000)==WAIT_OBJECT_0);
    CHECK(waitRunning(debugger,2000));
    debugger_detail::LifecycleTestAccess::realWake(debugger,target);
    const ULONGLONG deadline=GetTickCount64()+8000;
    while(debugger_detail::LifecycleTestAccess::wakePending(debugger)&&GetTickCount64()<deadline) Sleep(5);
    auto after=debugger.snapshot();
    std::printf("[wake] normal state=%d pending=%d last='%s'\n",int(after.state),
        debugger_detail::LifecycleTestAccess::wakePending(debugger),after.lastEvent.c_str());
    CHECK(!debugger_detail::LifecycleTestAccess::wakePending(debugger));
    CHECK(after.state==DbgState::Running);
    if(after.state!=DbgState::Running) { cleanup(); return; }
    CHECK(debugger.pauseForSession(target));
    CHECK(waitPaused(debugger,8000));
    after=debugger.snapshot();
    CHECK(after.lastEvent=="paused" && after.activeTid==initial.activeTid);
    CHECK(!debugger_detail::LifecycleTestAccess::wakePending(debugger));
    CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,after.pauseIdentity()}));
    CHECK(waitRunning(debugger,2000));
    // With no wake intent, the existing unowned-INT3 policy delivers directly
    // to the program's SEH handler without requiring an analyst Continue.
    CHECK(trigger.signal());
    CHECK(WaitForSingleObject(handled.event,8000)==WAIT_OBJECT_0);
    CHECK(debugger.snapshot().state==DbgState::Running);
    for(bool userPause:{false,true}) {
        ResetEvent(handled.event);
        const uint64_t request=debugger_detail::LifecycleTestAccess::reserveUnattributedWake(debugger,userPause);
        CHECK(request!=0); CHECK(trigger.signal());
        CHECK(waitPaused(debugger,8000));
        after=debugger.snapshot();
        std::printf("[wake] unrelated userPause=%d state=%d tid=%u activeTid=%u last='%s'\n",
            userPause,int(after.state),after.tid,after.activeTid,after.lastEvent.c_str());
        CHECK(after.state==DbgState::Paused && after.lastEvent.find("Unattributed breakpoint")!=std::string::npos);
        CHECK(after.tid==initial.tid && after.activeTid==initial.tid);
        CHECK(WaitForSingleObject(handled.event,0)==WAIT_TIMEOUT);
        // This fixture did not inject these helper requests. Release only their
        // captured intent before delivering the real exception to its SEH handler.
        debugger_detail::LifecycleTestAccess::releaseUnattributedWake(debugger,request);
        if(after.pauseIdentity().valid()) {
            CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,after.pauseIdentity()}));
            CHECK(WaitForSingleObject(handled.event,8000)==WAIT_OBJECT_0);
        }
    }
    CHECK(release.signal());
    CHECK(process&&WaitForSingleObject(process,8000)==WAIT_OBJECT_0);
    DWORD exitCode=STILL_ACTIVE;
    CHECK(process&&GetExitCodeProcess(process,&exitCode)&&exitCode==0);
    cleanup();
    std::printf("[%s] verified internal wake and unrelated program INT3 preservation\n",before==g_fail?"pass":"fail");
}
