    struct SampleNative {
        static inline Debugger* debugger=nullptr;
        static inline unsigned duplicates=0,closed=0,suspends=0,resumes=0,reads=0;
        static inline bool failRead=false,failResume=false,failSuspend=false,processExited=false,threadExited=false,armFault=false;
        static inline int change=0;
        static inline bool saw32=false,gate=false,entered=false,release=false;
        static inline void* resumed=nullptr;
        static inline std::mutex mutex;
        static inline std::condition_variable cv;
        static void* duplicate(void* value){++duplicates;return reinterpret_cast<void*>(reinterpret_cast<uintptr_t>(value)+0x10000);}
        static void close(void*){++closed;}
        static uint32_t suspend(void*){++suspends;if(armFault)allocationFailureAfter=0;return failSuspend?UINT32_MAX:0;}
        static uint32_t resume(void* handle){++resumes;resumed=handle;return failResume?UINT32_MAX:1;}
        static bool exited(void*,uint32_t){return threadExited;}
        static bool process(void*){return processExited;}
        static bool read(void*,bool is32,Registers& value){
            ++reads;saw32=is32;value={};value.rax=0x5678; // real RIP zero remains valid
            if(gate){std::unique_lock lock(mutex);entered=true;cv.notify_all();cv.wait(lock,[]{return release;});}
            if(change){std::lock_guard lock(debugger->mtx_);
                if(change==1)++debugger->sessionGeneration_;
                if(change==2)++debugger->controlEpoch_;
                if(change==3){debugger->threadHandles_[1].incarnation+=100;debugger->threadHandles_[1].second=reinterpret_cast<void*>(0x9999);}
                if(change==4)debugger->lifecycleCommandPending_=true;
                if(change==5)debugger->isWow64_=!is32;
                if(change==6)++debugger->stopGeneration_;
                change=0;
            }
            return !failRead;
        }
        static NativeExecutionSampleApi api(){return {duplicate,close,suspend,resume,exited,process,read};}
        static void reset(){duplicates=closed=suspends=resumes=reads=0;failRead=failResume=failSuspend=processExited=threadExited=armFault=false;
            change=0;saw32=gate=entered=release=false;resumed=nullptr;}
    };
    static bool executionSamplerOwnership() {
        Debugger debugger;using Native=SampleNative;Native::debugger=&debugger;bool ok=true;
        const auto expect=[&](bool value,const char* text){if(!value)std::fprintf(stderr,"SAMPLER: %s\n",text);ok&=value;};
        const DebugTargetIdentity target{17,19};
        const auto setup=[&](size_t threads=2){
            Native::failResume=false;Native::processExited=false;(void)debugger.reconcileExecutionSamples();Native::reset();
            std::lock_guard lock(debugger.mtx_);debugger.state_=DbgState::Running;debugger.pid_=17;debugger.sessionGeneration_=19;
            debugger.controlEpoch_=23;debugger.stopGeneration_=29;debugger.activeTid_=2;debugger.tid_=1;
            debugger.cleanupOnly_=false;debugger.quit_=false;debugger.lifecycleCommandPending_=false;debugger.isWow64_=true;
            debugger.activeExecutionCommand_=0;debugger.pendingCommand_={};
            debugger.threadHandles_.clear();
            for(size_t i=0;i<threads;++i)debugger.threadHandles_.push_back({uint32_t(i+1),reinterpret_cast<void*>(0x2000+i),uint64_t(31+i)});
            std::lock_guard processLock(debugger.hProcMtx_);debugger.hProcessShared_=reinterpret_cast<void*>(0x1000);debugger.hProcessIdentity_=target;
        };
        const auto sample=[&](DebugTargetIdentity owner=DebugTargetIdentity{17,19},size_t count=32){return debugger.sampleExecutionContextsImpl(owner,count,Native::api());};
        setup();expect(sample({}).error==DebugCommandError::InvalidArgument&&sample({17,20}).error==DebugCommandError::SessionChanged&&Native::duplicates==0,"invalid/stale owner reaches no native handle");
        debugger.lifecycleCommandPending_=true;expect(sample().error==DebugCommandError::LifecycleBusy,"Starting/Stopping refuse sampling");debugger.lifecycleCommandPending_=false;
        debugger.cleanupOnly_=true;expect(sample().error==DebugCommandError::CleanupOnly,"cleanup refuses sampling");debugger.cleanupOnly_=false;
        {std::lock_guard lock(debugger.mtx_);debugger.state_=DbgState::Paused;debugger.registersOwner_={};}
        expect(sample().error==DebugCommandError::ContextUnavailable,"unknown paused context is not zero");
        {std::lock_guard lock(debugger.mtx_);Registers zero{};debugger.publishRegisterContextLocked(2,zero);}
        auto result=sample();expect(result.current&&result.count==1&&result.rows[0].valid&&result.rows[0].registers.rip==0&&result.rows[0].thread.incarnation==32&&Native::duplicates==0,"actual captured paused zero has exact thread and no suspension");
        setup();{std::lock_guard lock(debugger.mtx_);debugger.threadHandles_[1].incarnation=0;}
        result=sample();expect(result.current&&result.count==2&&!result.rows[0].valid&&!result.rows[0].thread.valid()&&
            result.rows[0].error==DebugCommandError::ThreadUnavailable&&result.rows[1].valid&&Native::duplicates==2&&
            Native::suspends==1&&Native::reads==1&&Native::resumes==1,"unknown Running incarnation never duplicates/suspends/reads that thread or manufactures identity");
        setup(40);result=sample(target,1000);expect(result.current&&result.count==32&&result.limited&&result.rows[0].thread.tid==2&&Native::suspends==32&&Native::resumes==32&&Native::closed==33&&Native::saw32,"active-first fixed32 captured-bitness sample balances all handles/counts");
        setup();
        {std::lock_guard lock(debugger.mtx_);const auto continued=debugger.commandJournal_.admit(DebugCommand{DebugExecutionRequest{DebugExecutionCommand::Continue,{target,23,29,2,0}}});
            debugger.activeExecutionCommand_=continued.id;debugger.commandJournal_.phase(continued.id,DebugCommandPhase::AwaitingStop);}
        result=sample();expect(result.current&&result.rows[0].valid,"an outstanding Running Continue receipt permits observation");
        setup();Native::failRead=true;result=sample();expect(result.current&&!result.rows[0].valid&&result.rows[0].error==DebugCommandError::ReadFailed&&Native::resumes==2&&!debugger.executionSamples_,"failed native read still releases its increment");
        setup();Native::failSuspend=true;result=sample();expect(!result.rows[0].valid&&result.rows[0].error==DebugCommandError::SuspendFailed&&Native::reads==0&&Native::resumes==0,"failed suspension invents neither registers nor owed count");
        setup();allocationFailureAfter=0;result=sample();allocationFailureAfter=-1;
        expect(result.error==DebugCommandError::AllocationFailed&&Native::duplicates==0&&Native::suspends==0,"repair preparation failure is before native mutation");
        setup();Native::armFault=true;result=sample();allocationFailureAfter=-1;
        expect(result.current&&result.rows[0].valid&&Native::resumes==2&&!debugger.executionSamples_,"post-suspend observation/release/publication do not allocate");
        setup();Native::failResume=true;Native::armFault=true;result=sample();allocationFailureAfter=-1;
        expect(!result.current&&!result.rows[0].valid&&result.rows[0].suspensionRetained&&result.rows[0].error==DebugCommandError::ResumeFailed&&Native::suspends==1&&debugger.executionSamples_,"failed Resume retains original +1 even with persistent diagnostic allocation refusal");
        expect(!debugger.reconcileExecutionSamples()&&debugger.executionSamples_,"unsuccessful repair keeps the debt");
        expect(debugger.waitForCommand(23).command==Debugger::Cmd::ServiceWrites,"held event polls retained sampling repair without new execution");
        debugger.quit_=true;expect(debugger.waitForCommand(23).command==Debugger::Cmd::Detach,"detach transfers sampling debt to cleanup rather than spinning in service");debugger.quit_=false;
        expect(!debugger.detach()&&debugger.executionSamples_&&debugger.sessionGeneration_==19&&debugger.controlEpoch_==23,"failed detach cannot retire sampling debt or target authority");
        {std::lock_guard lock(debugger.mtx_);expect(debugger.mutationCommandsBlockLocked(),"repair blocks execution/mutations");debugger.threadHandles_[1]={2,reinterpret_cast<void*>(0x9999),132};}
        Native::failResume=false;const auto retries=Native::resumes;
        expect(debugger.reconcileExecutionSamples()&&!debugger.executionSamples_&&Native::resumes==retries+1&&Native::resumed==reinterpret_cast<void*>(0x12001),"repair addresses original duplicated handle after TID reuse");
        expect(debugger.reconcileExecutionSamples()&&Native::resumes==retries+1,"completed repair never decrements twice");
        for(int change=1;change<=6;++change){setup();Native::change=change;result=sample();
            expect(!result.current||!result.rows[0].valid,"retired session/control/thread/bitness/stop refuses publication");
            expect(Native::resumes>=1&&Native::resumed!=reinterpret_cast<void*>(0x19999)&&!debugger.executionSamples_,"retirement balances only original sampled handles");}
        setup();Native::failResume=true;result=sample();const auto attempted=Native::resumes;
        Native::processExited=true;expect(debugger.reconcileExecutionSamples()&&!debugger.executionSamples_&&Native::resumes==attempted,"exact original process exit discharges impossible debt without replacement resume");
        setup();Native::gate=true;
        std::thread worker([&]{result=sample();});
        {std::unique_lock lock(Native::mutex);expect(Native::cv.wait_for(lock,std::chrono::seconds(2),[]{return Native::entered;}),"held native read entered");}
        auto repair=std::async(std::launch::async,[&]{return debugger.reconcileExecutionSamples();});
        const bool drained=repair.wait_for(std::chrono::milliseconds(30))==std::future_status::ready;
        {std::lock_guard lock(Native::mutex);Native::release=true;}Native::cv.notify_all();worker.join();
        expect(!drained&&repair.get()&&result.current&&!debugger.executionSamples_,"cleanup drains in-flight original-handle reservation before release");
        setup();Native::gate=true;
        std::thread ending([&]{result=sample();});
        {std::unique_lock lock(Native::mutex);expect(Native::cv.wait_for(lock,std::chrono::seconds(2),[]{return Native::entered;}),"teardown held read entered");}
        auto detach=std::async(std::launch::async,[&]{return debugger.detach();});
        const bool detachedEarly=detach.wait_for(std::chrono::milliseconds(30))==std::future_status::ready;
        {std::lock_guard lock(Native::mutex);Native::release=true;}Native::cv.notify_all();ending.join();
        expect(!detachedEarly&&detach.get()&&!debugger.executionSamples_&&Native::resumes==2,"actual lifecycle completion waits for the bounded sampling owner");
        setup();
        {std::lock_guard lock(debugger.mtx_);debugger.threadHandles_.clear();debugger.state_=DbgState::Detached;debugger.pid_=0;
            std::lock_guard processLock(debugger.hProcMtx_);debugger.hProcessShared_=nullptr;debugger.hProcessIdentity_={};}
        Native::debugger=nullptr;std::puts("Execution sampler: fixed32 ownership/valid-zero/captured-bitness, read/resume faults, retained repair, stale publication and in-flight drain checked");
        return ok;
    }

    static bool executionSamplerNativeThread() {
        struct RunningThread {
            HANDLE stop=nullptr, thread=nullptr;
            std::atomic<unsigned> ticks{0};
            bool probeOwned=false;
            ~RunningThread() {
                if(stop)SetEvent(stop);
                if(thread) {
                    if(probeOwned)while(ResumeThread(thread)==DWORD(-1)&&WaitForSingleObject(thread,0)!=WAIT_OBJECT_0)Sleep(1);
                    WaitForSingleObject(thread,INFINITE);CloseHandle(thread);
                }
                if(stop)CloseHandle(stop);
            }
        } worker;
        worker.stop=CreateEventW(nullptr,TRUE,FALSE,nullptr);
        if(!worker.stop)return false;
        DWORD tid=0;
        worker.thread=CreateThread(nullptr,0,[](LPVOID context)->DWORD {
            auto& owned=*static_cast<RunningThread*>(context);
            while(WaitForSingleObject(owned.stop,1)==WAIT_TIMEOUT)++owned.ticks;
            return 0;
        },&worker,0,&tid);
        if(!worker.thread)return false;
        for(unsigned i=0;i<2000&&!worker.ticks.load();++i)Sleep(1);
        if(!worker.ticks.load())return false;
        auto debugger=std::make_unique<Debugger>();auto& d=*debugger;
        const DebugTargetIdentity target{GetCurrentProcessId(),101};
        const DebugThreadIdentity owner{target,tid,103};
        {
            std::lock_guard lock(d.mtx_);d.pid_=target.pid;d.sessionGeneration_=target.sessionGeneration;
            d.controlEpoch_=107;d.stopGeneration_=109;d.activeTid_=d.tid_=tid;d.state_=DbgState::Running;
            d.isWow64_=false;d.threadHandles_.push_back({tid,worker.thread,owner.incarnation});
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=GetCurrentProcess();d.hProcessIdentity_=target;
        }
        const auto result=d.sampleExecutionContexts(target);
        const DWORD prior=SuspendThread(worker.thread);worker.probeOwned=prior!=DWORD(-1);
        const DWORD released=worker.probeOwned?ResumeThread(worker.thread):DWORD(-1);
        if(released!=DWORD(-1))worker.probeOwned=false;
        const unsigned sampledTicks=worker.ticks.load();
        for(unsigned i=0;i<2000&&worker.ticks.load()==sampledTicks;++i)Sleep(1);
        const bool running=worker.ticks.load()>sampledTicks;
        const bool valid=result.current&&result.sampledWhileRunning&&!result.is32&&result.count==1&&
            result.rows[0].valid&&result.rows[0].thread==owner&&!result.rows[0].suspensionRetained&&
            result.rows[0].error==DebugCommandError::None&&result.error==DebugCommandError::None&&
            prior==0&&released==1&&running;
        std::printf("Execution sampler native owned thread: valid=%d tid=%lu incarnation=%llu probe-prior=%lu release-prior=%lu running-after=%d\n",
            result.count?result.rows[0].valid:false,tid,owner.incarnation,prior,released,running);
        {
            std::lock_guard lock(d.mtx_);d.threadHandles_.clear();d.activeTid_=d.tid_=0;d.state_=DbgState::Detached;d.pid_=0;
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=nullptr;d.hProcessIdentity_={};
        }
        return valid;
    }
