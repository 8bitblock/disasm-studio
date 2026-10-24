// This fixture launches only its own host and separately built tiny DLL.
// Explicit events retain the still-mapped and post-unload observation boundaries.
static int dllUnloadDebuggeeMain() {
    char path[MAX_PATH]{}, prefix[160]{}, invoke[2]{};
    if (!GetEnvironmentVariableA("DS_DLL_OWNER_PATH", path, sizeof(path)) ||
        !GetEnvironmentVariableA("DS_DLL_OWNER_EVENTS", prefix, sizeof(prefix))) return 91;
    HANDLE events[4]{};
    const char* suffixes[] = {"-loaded", "-proceed", "-reloaded", "-exit"};
    for (unsigned i=0;i<4;++i) {
        const auto name=std::string(prefix)+suffixes[i];
        events[i]=OpenEventA(EVENT_MODIFY_STATE|SYNCHRONIZE,FALSE,name.c_str());
        if(!events[i]) return 92;
    }
    HMODULE first=LoadLibraryA(path); if(!first)return 93;
    if(!SetEvent(events[0]) || WaitForSingleObject(events[1],15000)!=WAIT_OBJECT_0)return 94;
    if(GetEnvironmentVariableA("DS_DLL_OWNER_CALL",invoke,sizeof(invoke))&&invoke[0]=='1') {
        const auto call=reinterpret_cast<int(*)(int)>(GetProcAddress(first,"OwnerTarget"));
        if(!call||call(25)!=42)return 95;
    }
    if(!FreeLibrary(first))return 96;
    HMODULE second=LoadLibraryA(path);if(!second)return 97;
    if(!SetEvent(events[2]) || WaitForSingleObject(events[3],15000)!=WAIT_OBJECT_0)return 98;
    if(!FreeLibrary(second))return 99;
    for(auto event:events)CloseHandle(event);
    return 0;
}

static void checkDllUnloadFixture(const char* self) {
    char path[MAX_PATH]{};
    CHECK(GetEnvironmentVariableA("DS_DLL_OWNER_PATH",path,sizeof(path))>0);
    if(!path[0])return;
    BinaryFile binary;CHECK(binary.load(path));
    HMODULE local=LoadLibraryA(path);CHECK(local);if(!local)return;
    const auto exported=GetProcAddress(local,"OwnerTarget");CHECK(exported);
    const uint8_t pristine=exported?*reinterpret_cast<const uint8_t*>(exported):0xcc;
    FreeLibrary(local);CHECK(pristine!=0xcc);
    for(bool hit:{false,true}) {
        char prefix[160]{};
        std::snprintf(prefix,sizeof(prefix),"Local\\DS_DLL_OWNER_%lu_%llu_%u",GetCurrentProcessId(),
            static_cast<unsigned long long>(GetTickCount64()),hit?1:0);
        struct EventOwner {
            HANDLE values[4]{};
            ~EventOwner(){for(auto h:values)if(h)CloseHandle(h);}
        } events;
        const char* suffixes[]={"-loaded","-proceed","-reloaded","-exit"};
        for(unsigned i=0;i<4;++i) {
            const auto name=std::string(prefix)+suffixes[i];
            events.values[i]=CreateEventA(nullptr,TRUE,FALSE,name.c_str());CHECK(events.values[i]);
        }
        // Match the product launch path: BinaryFile retains the resolved source
        // path, including when this fixture's output directory is a junction.
        DllDebugLaunchRequest request;request.dllPath=binary.path();request.hostMode=DllHostMode::CustomExecutable;
        request.customHost.executable=self;request.customHost.bitness=DllBitness::X64;
        request.exportToInvoke=DllExportSelector::ByName("OwnerTarget");
        request.breakOnDllMain=false;request.breakOnExport=true;
        const auto plan=BuildDllDebugLaunchPlan(binary,request,{});
        CHECK(plan.valid&&plan.breakpoints.size()==1);if(!plan.valid)continue;
        Debugger debugger;std::string error;
        SetEnvironmentVariableA("DS_X64_DEBUGGEE","9");
        SetEnvironmentVariableA("DS_DLL_OWNER_EVENTS",prefix);
        SetEnvironmentVariableA("DS_DLL_OWNER_CALL",hit?"1":"0");
        const bool launched=debugger.launchAndAttachDll(plan,error);
        SetEnvironmentVariableA("DS_X64_DEBUGGEE",nullptr);
        SetEnvironmentVariableA("DS_DLL_OWNER_EVENTS",nullptr);
        SetEnvironmentVariableA("DS_DLL_OWNER_CALL",nullptr);
        CHECK(launched);if(!launched){std::printf("DLL launch refused: %s\n",error.c_str());continue;}
        const DWORD pid=debugger.snapshot().pid;
        struct ProcessOwner {
            HANDLE value=nullptr;
            ~ProcessOwner(){if(value){if(WaitForSingleObject(value,0)!=WAIT_OBJECT_0){TerminateProcess(value,90);WaitForSingleObject(value,5000);}CloseHandle(value);}}
        } child{OpenProcess(SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_TERMINATE,FALSE,pid)};
        CHECK(child.value);
        // DLL launch intentionally runs through its initial loader breakpoint.
        CHECK(WaitForSingleObject(events.values[0],8000)==WAIT_OBJECT_0);
        const auto loaded=debugger.snapshot();
        CHECK(loaded.dllTargetMatched&&loaded.dllTargetSize&&loaded.dllTargetLoadGeneration);
        const auto firstBase=loaded.dllTargetBase,firstGeneration=loaded.dllTargetLoadGeneration;
        const auto target=DebugTargetIdentity{loaded.pid,loaded.sessionGeneration};
        const auto address=RuntimeVA{firstBase+plan.breakpoints[0].rva};
        uint8_t physical=0,logical=0;
        CHECK(debugger.readMemory(target,address,std::span{&physical,1})==1&&physical==0xcc);
        CHECK(debugger.readMemoryMasked(target,address,std::span{&logical,1})==1&&logical==pristine);
        CHECK(SetEvent(events.values[1]));
        if(hit) {
            CHECK(waitPaused(debugger,8000));
            const auto stop=debugger.snapshot();
            CHECK(stop.pauseIdentity().valid()&&stop.regs.rip==address.value());
            CHECK(stop.lastEvent.find("DLL target:")!=std::string::npos);
            CHECK(debugger.readMemory(target,address,std::span{&physical,1})==1&&physical==pristine);
            CHECK(debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,stop.pauseIdentity()}));
        }
        CHECK(WaitForSingleObject(events.values[2],8000)==WAIT_OBJECT_0);
        const auto reloaded=debugger.snapshot();
        CHECK(!reloaded.dllTargetMatched&&!reloaded.dllTargetBase&&!reloaded.dllTargetSize&&!reloaded.dllTargetLoadGeneration);
        const auto module=std::find_if(reloaded.modules.begin(),reloaded.modules.end(),[&](const auto& m){return m.path==loaded.dllTargetPath;});
        CHECK(module!=reloaded.modules.end());
        if(module!=reloaded.modules.end()) {
            CHECK(module->loadGeneration!=firstGeneration);
            const auto replacement=RuntimeVA{module->base+plan.breakpoints[0].rva};
            CHECK(debugger.readMemory(target,replacement,std::span{&physical,1})==1&&physical==pristine);
            CHECK(debugger.readMemoryMasked(target,replacement,std::span{&logical,1})==1&&logical==pristine);
            std::printf("DLL %s: base=%llx generation=%llu -> base=%llx generation=%llu; pristine=%02x\n",hit?"mapped hit":"unfired unload",
                static_cast<unsigned long long>(firstBase),static_cast<unsigned long long>(firstGeneration),
                static_cast<unsigned long long>(module->base),static_cast<unsigned long long>(module->loadGeneration),pristine);
        }
        if(!hit)CHECK(reloaded.dllTargetError.find("unloaded before")!=std::string::npos);
        CHECK(debugger.detach());
        CHECK(SetEvent(events.values[3]));
        CHECK(child.value&&WaitForSingleObject(child.value,8000)==WAIT_OBJECT_0);
        DWORD exit=STILL_ACTIVE;CHECK(GetExitCodeProcess(child.value,&exit)&&exit==0);
    }
}
