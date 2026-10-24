static uint64_t actionExport(Debugger& debugger, DebugTargetIdentity target, const DbgModule& module, const char* name) {
    IMAGE_DOS_HEADER dos{}; IMAGE_NT_HEADERS32 nt{}; IMAGE_EXPORT_DIRECTORY exports{};
    if(debugger.readMemory(target, RuntimeVA{module.base}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&dos), sizeof(dos)})!=sizeof(dos) || dos.e_lfanew<=0 ||
       debugger.readMemory(target, RuntimeVA{module.base+dos.e_lfanew}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&nt), sizeof(nt)})!=sizeof(nt)) return 0;
    const auto directory=nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if(!directory.VirtualAddress || debugger.readMemory(target, RuntimeVA{module.base+directory.VirtualAddress}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&exports), sizeof(exports)})!=sizeof(exports) || exports.NumberOfNames>32) return 0;
    for(DWORD i=0;i<exports.NumberOfNames;++i) {
        DWORD nameRva=0, addressRva=0; WORD ordinal=0; char text[128]{};
        if(debugger.readMemory(target, RuntimeVA{module.base+exports.AddressOfNames+i*4}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&nameRva), 4})!=4 ||
           debugger.readMemory(target, RuntimeVA{module.base+nameRva}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(text), sizeof(text)-1})==0 ||
           (std::strcmp(text,name)!=0 && !(text[0]=='_' && std::strcmp(text+1,name)==0))) continue;
        if(debugger.readMemory(target, RuntimeVA{module.base+exports.AddressOfNameOrdinals+i*2}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&ordinal), 2})==2 &&
           ordinal<exports.NumberOfFunctions &&
           debugger.readMemory(target, RuntimeVA{module.base+exports.AddressOfFunctions+ordinal*4}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&addressRva), 4})==4)
            return module.base+addressRva;
    }
    return 0;
}
static void checkWow64ActionCapture() {
    std::string executable, object, error;
    CHECK(buildX86NetworkFixture(executable,object,error,"action_capture_x86_fixture.cpp"));
    if(executable.empty()) return;
    Debugger debugger;
    CHECK(debugger.launchAndAttach(executable,error,true));
    CHECK(waitPaused(debugger,8000));
    const auto snap=debugger.snapshot();
    HANDLE process=nullptr;
    if(snap.attached() && !snap.modules.empty()) {
        CHECK(snap.is32);
        const DebugTargetIdentity target{snap.pid,snap.sessionGeneration};
        process=static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        const auto& module=snap.modules.front();
        const uint64_t entry=actionExport(debugger,target,module,"DsActionIncrement");
        const uint64_t value=actionExport(debugger,target,module,"DsActionCount");
        CHECK(entry && value);
        if(entry && value) {
            ActionCapturePlan plan;
            plan.documentIdentity="wow64-action-fixture";plan.documentId=1;plan.documentImageGeneration=1;plan.documentImageRevision=1;
            plan.expectedModule={module.base,module.size,module.name,module.path,module.loadGeneration};
            for(const auto tuple:{std::pair{0u,4u},std::pair{4u,2u},std::pair{8u,1u}}) {
                ActionCaptureSite site;
                site.functionRva=entry-module.base;site.moduleRva=site.functionRva+tuple.first;
                site.kind=tuple.first==0?ActionCaptureSiteKind::FunctionEntry:tuple.first==4?ActionCaptureSiteKind::Write:ActionCaptureSiteKind::Return;
                site.signature.length=uint8_t(tuple.second);
                CHECK(debugger.readMemory(target, RuntimeVA{entry+tuple.first}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(site.signature.expected.data()), tuple.second})==tuple.second);
                for(size_t i=0;i<tuple.second;++i)site.signature.compareMask[i]=0xff;
                plan.sites.push_back(site);
            }
            plan.watches.push_back({value,4,"counter"});
            CHECK(debugger.startActionCapture(plan,target,&error));
            ActionCaptureReport report;
            for(int i=0;i<300;++i){debugger.actionCaptureSnapshotIfChanged(report);if(!report.starting)break;Sleep(5);}
            CHECK(report.active && report.armedSites==4);
            debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
            for(int i=0;i<1000;++i){debugger.actionCaptureSnapshotIfChanged(report);if(report.events.size()>=30 || !report.active)break;Sleep(5);}
            CHECK(debugger.stopActionCaptureForSession(target));
            for(int i=0;i<300;++i){debugger.actionCaptureSnapshotIfChanged(report);if(!report.armedSites)break;Sleep(5);}
            bool write=false,hardware=false,returned=false;
            for(const auto& event:report.events) {
                CHECK(event.registersValid);
                CHECK(event.runtimePc<0x100000000ull);
                if(event.kind==ActionCaptureEventKind::Write && event.completed && event.beforeValid && event.afterValid){CHECK(uint32_t(event.after)==uint32_t(event.before+1));write=true;}
                if(event.kind==ActionCaptureEventKind::HardwareWrite){CHECK(!event.writerKnown && !event.beforeValid);hardware=true;}
                if(event.kind==ActionCaptureEventKind::Return && event.completed && event.returnMatched){CHECK(event.returnValueValid);returned=true;}
            }
            CHECK(write && hardware && returned);
            CHECK(report.is32 && report.armedSites==0);
            std::printf("[pass] WOW64 action capture: %zu bounded events in %llu ms; exact scalar write, hardware provenance and RET verified\n",report.events.size(),report.endedMs-report.startedMs);
        }
    }
    CHECK(debugger.detach());
    if(process){TerminateProcess(process,0);WaitForSingleObject(process,2000);CloseHandle(process);}
    DeleteFileA(executable.c_str());DeleteFileA(object.c_str());
    const auto dot=executable.find_last_of('.');
    if(dot!=std::string::npos){DeleteFileA((executable.substr(0,dot)+".lib").c_str());DeleteFileA((executable.substr(0,dot)+".exp").c_str());}
}
