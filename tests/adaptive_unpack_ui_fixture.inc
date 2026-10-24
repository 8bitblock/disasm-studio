// Actual App modal/start/rebuild/save owner paths, using only a fixture-owned
// mapping and a suspended thread in this process. No debugger loop is started.
namespace ds { struct AdaptiveUnpackUiTestAccess { static void exercise(const std::string&); }; }
void ds::AdaptiveUnpackUiTestAccess::exercise(const std::string& rawPath) {
    ImGui::ClosePopupsOverWindow(nullptr,false); ImGui::ClearActiveID();
    App app; auto& ctx=app.ctx_; auto& debugger=ctx.debug;
    const auto directory=std::filesystem::path(rawPath).parent_path();
    const auto path=(directory/"adaptive-owned.exe").string();
    std::vector<uint8_t> image(0x3000);
    auto put=[&]<class T>(size_t at,T value){std::memcpy(image.data()+at,&value,sizeof(value));};
    put(0,uint16_t{0x5a4d});put(60,uint32_t{0x80});put(0x80,uint32_t{0x4550});
    put(0x84,uint16_t{0x8664});put(0x86,uint16_t{2});put(0x94,uint16_t{0xf0});put(0x96,uint16_t{0x22});
    put(0x98,uint16_t{0x20b});put(0xa8,uint32_t{0x1000});put(0xb0,uint64_t{0x140000000});
    put(0xb8,uint32_t{0x1000});put(0xbc,uint32_t{0x200});put(0xd0,uint32_t{0x3000});put(0xd4,uint32_t{0x400});
    put(0xdc,uint16_t{3});put(0x104,uint32_t{16});
    for(size_t i=0;i<2;++i){const size_t section=0x188+i*40;std::memcpy(image.data()+section,i?".data":".text",5);
        put(section+8,uint32_t{0x1000});put(section+12,uint32_t(0x1000+i*0x1000));
        put(section+16,uint32_t{0x1000});put(section+20,uint32_t(0x1000+i*0x1000));
        put(section+36,i?uint32_t{0xc0000040}:uint32_t{0x60000020});}
    image[0x1000]=0xc3;
    {std::ofstream file(path,std::ios::binary);file.write(reinterpret_cast<const char*>(image.data()),image.size());CHECK(bool(file));}
    CHECK(ctx.beginBinaryLoadPath(path));bool loaded=false;
    for(int i=0;i<2000;++i){const auto load=ctx.pollBinaryLoad();if(load.completed){loaded=load.success;break;}Sleep(1);}
    CHECK(loaded&&ctx.applyPendingDocumentCommand().success&&ctx.binaryLaunchable());if(!loaded)return;
    ctx.staticAnalysis().cancelAndWaitIdle();
    auto* memory=static_cast<uint8_t*>(VirtualAlloc(nullptr,image.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));
    CHECK(memory);if(!memory)return;std::memcpy(memory,image.data(),image.size());
    DWORD tid=0;
    HANDLE thread=CreateThread(nullptr,0,[](LPVOID)->DWORD{return 0;},nullptr,CREATE_SUSPENDED,&tid);
    CHECK(thread);if(!thread){VirtualFree(memory,0,MEM_RELEASE);return;}
    const DebugTargetIdentity target{GetCurrentProcessId(),701};const uint64_t base=reinterpret_cast<uint64_t>(memory);
    struct Cleanup {
        App& app; Debugger& debugger; HANDLE thread; void* memory;
        ~Cleanup(){
            app.unpackService_.close();
            {std::lock_guard state(debugger.mtx_);std::lock_guard process(debugger.hProcMtx_);
                debugger.threadHandles_.clear();debugger.threadList_.clear();debugger.threads_.clear();
                debugger.dbgModules_.clear();debugger.hProcess_=nullptr;debugger.hProcessShared_=nullptr;
                debugger.hProcessIdentity_={};debugger.state_=DbgState::Detached;debugger.pid_=debugger.tid_=debugger.activeTid_=0;
                debugger.registersOwner_={};debugger.pendingCommand_={};debugger.activeExecutionCommand_=0;}
            ResumeThread(thread);WaitForSingleObject(thread,5000);CloseHandle(thread);VirtualFree(memory,0,MEM_RELEASE);
            ImGui::ClosePopupsOverWindow(nullptr,false);
        }
    } cleanup{app,debugger,thread,memory};
    {
        std::lock_guard state(debugger.mtx_);std::lock_guard process(debugger.hProcMtx_);
        debugger.hProcess_=debugger.hProcessShared_=GetCurrentProcess();debugger.hProcessIdentity_=target;
        debugger.pid_=target.pid;debugger.sessionGeneration_=target.sessionGeneration;debugger.controlEpoch_=9;debugger.stopGeneration_=10;
        debugger.state_=DbgState::Paused;debugger.isWow64_=false;debugger.activeTid_=debugger.tid_=tid;
        debugger.threadHandles_.push_back({tid,thread,11});debugger.threads_.emplace(tid,thread);
        ThreadInfo info;info.tid=tid;info.incarnation=11;debugger.threadList_.push_back(info);
        DbgModule module;module.base=base;module.size=image.size();module.loadGeneration=12;module.name="adaptive-owned.exe";module.path=path;
        debugger.dbgModules_.push_back(std::move(module));
        Registers registers;CHECK(debugger.ctxReadFull(thread,registers));debugger.publishRegisterContextLocked(tid,registers);
    }
    app.unpackPopup_.open=true;featureFrame([&]{app.renderUnpackPopup();});app.unpackPopup_.autoRun=false;
    app.beginUnpackObservation();CHECK(app.unpackPopup_.waitingForInitialBreak);
    auto settle=[&]{for(int i=0;i<3000;++i){featureFrame([&]{app.renderUnpackPopup();});
        if(!app.unpackService_.busy()&&!app.unpackPopup_.waitingForInitialBreak&&!app.unpackPopup_.initialCapturePending)return true;Sleep(1);}return false;};
    CHECK(settle());auto observed=app.unpackService_.observation();
    CHECK(observed&&observed->initialized&&observed->capture->covers(0,image.size()));
    if(!observed)return;
    CHECK(observed->source->path==path&&observed->source->identity.module.loadGeneration==12);
    const auto acceptedSource=app.unpackService_.source();const auto beforeFaults=scannerModuleCopyFaults;
    scannerModuleCopyFailure=0;app.beginUnpackObservation();scannerModuleCopyFailure=-1;
    CHECK(scannerModuleCopyFaults==beforeFaults+1&&app.unpackService_.source()==acceptedSource&&app.unpackService_.observation()==observed&&!app.unpackService_.busy());
    CHECK(std::string_view(app.unpackPopup_.status).find("preparation failed")!=std::string_view::npos);
    const auto& file=ctx.staticBinary();const auto metadata=observed->source->file;
    CHECK(metadata->path()==file.path()&&metadata->imageBase()==file.imageBase()&&metadata->imageRevision()==file.imageRevision());
    CHECK(metadata->machine()==file.machine()&&metadata->is64Bit()==file.is64Bit()&&metadata->sections().size()==file.sections().size());
    for(size_t i=0;i<file.sections().size();++i) {
        CHECK(metadata->sections()[i].rva==file.sections()[i].virtualAddress&&metadata->sections()[i].virtualSize==file.sections()[i].virtualSize&&metadata->sections()[i].rawSize==file.sections()[i].rawSize);
    }
    CHECK(app.resumeUnpackObservation(debugger.snapshot().pauseIdentity()));const auto queued=app.unpackPopup_.continueRequest;
    app.sampleUnpackObservation();CHECK(queued&&app.unpackPopup_.continueRequest==queued&&app.unpackPopup_.observing&&app.unpackPopup_.runStartedTick==0);
    app.retireUnpackObservation("fixture queued retirement");
    CHECK(debugger.observe(queued).outcome==DebugCommandOutcome::Cancelled&&!app.retiringUnpackTarget_.valid());
    app.beginUnpackObservation();CHECK(settle());
    CHECK(app.resumeUnpackObservation(debugger.snapshot().pauseIdentity()));const auto executing=app.unpackPopup_.continueRequest;
    {std::lock_guard lock(debugger.mtx_);CHECK(debugger.commandJournal_.phase(executing,DebugCommandPhase::Executing));debugger.pendingCommand_={};}
    app.retireUnpackObservation("fixture in-flight retirement");
    CHECK(app.retiringUnpackContinue_==executing&&DebugTargetIdentityMatches(app.retiringUnpackTarget_,target));
    app.unpackPopup_.open=true;featureFrame([&]{app.renderUnpackPopup();});app.unpackPopup_.autoRun=false;
    app.beginUnpackObservation();CHECK(!app.unpackPopup_.waitingForInitialBreak&&app.retiringUnpackContinue_==executing);
    {std::lock_guard lock(debugger.mtx_);CHECK(debugger.commandJournal_.complete(executing,DebugCommandOutcome::Failed,DebugCommandError::ExecutionFailed));}
    app.sampleUnpackObservation();CHECK(!app.retiringUnpackTarget_.valid());
    app.beginUnpackObservation();CHECK(settle());
    app.rebuildUnpackImage(base+0x1000,true);CHECK(app.unpackService_.busy());CHECK(settle());
    auto artifact=app.unpackService_.artifact();CHECK(artifact&&artifact->rebuilt.success&&artifact->capture->range.base==RuntimeVA{base});
    if(!artifact)return;
    CHECK(artifact->report.find(path)!=std::string::npos&&artifact->capture->mapComplete);
    DWORD oldProtect=0;CHECK(VirtualProtect(memory+0x2000,0x1000,PAGE_NOACCESS,&oldProtect));
    app.rebuildUnpackImage(base+0x1000,true);CHECK(settle());
    const auto partial=app.unpackService_.artifact();
    CHECK(partial&&!partial->rebuilt.success&&partial->rebuilt.repairs.failureArtifactOnly&&!partial->capture->covers(0x2000,1));
    CHECK(VirtualProtect(memory+0x2000,0x1000,oldProtect,&oldProtect));
    app.rebuildUnpackImage(base+0x1000,true);CHECK(settle());
    artifact=app.unpackService_.artifact();CHECK(artifact&&artifact->rebuilt.success);
    const auto originalDecoder=ctx.staticDecoderConfig();auto changed=originalDecoder;changed.engine=originalDecoder.engine==Engine::Zydis?Engine::Capstone:Engine::Zydis;
    CHECK(ctx.setStaticDecoderConfiguration(changed)&&ctx.staticDecoderConfig()!=originalDecoder);app.sampleUnpackObservation();
    CHECK(!app.unpackService_.active()&&app.unpackService_.artifact()==artifact);
    app.rebuildUnpackImage(base+0x1000,true);CHECK(!app.unpackService_.busy());
    CHECK(!app.resumeUnpackObservation(debugger.snapshot().pauseIdentity()));
    CHECK(ctx.setStaticDecoderConfiguration(originalDecoder));
    app.beginUnpackObservation();CHECK(settle());
    {std::lock_guard lock(debugger.mtx_);++debugger.dbgModules_.front().loadGeneration;}
    app.sampleUnpackObservation();CHECK(!app.unpackService_.active());
    CHECK(!app.resumeUnpackObservation(debugger.snapshot().pauseIdentity()));
    app.rebuildUnpackImage(base+0x1000,true);CHECK(!app.unpackService_.busy());
    // Saving explicitly retained evidence after a document replacement writes
    // the original bytes/report and does not start a load in the new document.
    featureLoadRaw(ctx,rawPath);const auto replacement=ctx.staticDocumentId();
    const auto saved=directory/"adaptive-retained.exe";
    CHECK(app.queueUnpackArtifacts(saved.wstring(),true,artifact,observed));
    for(int i=0;i<3000&&ctx.artifactWrites.pending();++i){ctx.pollArtifactWrites();Sleep(1);}ctx.pollArtifactWrites();
    CHECK(!ctx.artifactWrites.pending()&&!ctx.binaryLoadPending()&&ctx.staticDocumentId()==replacement);
    std::ifstream savedFile(saved,std::ios::binary);std::vector<uint8_t> actual((std::istreambuf_iterator<char>(savedFile)),{});
    CHECK(actual==artifact->rebuilt.image);
    std::ifstream report(saved.wstring()+L".unpack-report.txt");std::string reportText((std::istreambuf_iterator<char>(report)),{});
    CHECK(reportText==artifact->report&&reportText.find(path)!=std::string::npos);
    const auto reportFailurePath=directory/"adaptive-report-refusal.exe";
    CHECK(std::filesystem::create_directory(reportFailurePath.wstring()+L".unpack-report.txt"));
    CHECK(app.queueUnpackArtifacts(reportFailurePath.wstring(),true,artifact,observed));
    for(int i=0;i<3000&&ctx.artifactWrites.pending();++i){ctx.pollArtifactWrites();Sleep(1);}ctx.pollArtifactWrites();
    std::ifstream savedWithoutReport(reportFailurePath,std::ios::binary);std::vector<uint8_t> durable((std::istreambuf_iterator<char>(savedWithoutReport)),{});
    CHECK(durable==artifact->rebuilt.image&&!ctx.binaryLoadPending()&&ctx.staticDocumentId()==replacement);
    std::printf("Adaptive unpack UI: actual owned capture/rebuild, decoder/module retirement and retained-source save checked\n");
}
