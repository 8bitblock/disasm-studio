#include "fixtures/native_allocation_fixture.h"
#include "fixtures/software_breakpoint_fixture.h"

static void checkDocumentBreakpointIntent(const std::string& path) { return ds::DebuggerViewUiFixtureAccess::checkDocumentBreakpointIntent(path); }

void ds::DebuggerViewUiFixtureAccess::checkDocumentBreakpointIntent(const std::string& path) {
    const int before = failures;
    Fixture f(path); auto& ctx = f.ctx; auto& tab = *f.tab;
    auto& document = AppContextFixtureAccess::active(ctx);
    CHECK(tab.syncFileBreakpointIntent(ctx)); ctx.clearStaticProjectHistory();
    CHECK(!tab.applyFileBreakpointEdit(ctx, AddDocumentBreakpoints{{ImageVA{kTarget}}}, "retired history"));
    CHECK(ctx.staticProject().breakpoints.empty());
    CHECK(tab.syncFileBreakpointIntent(ctx));
    tab.setStaticCursor(ImageVA{kTarget}); tab.addBreakpointAtCursor(ctx);
    CHECK(ctx.staticProject().breakpoints == std::vector<uint64_t>{kTarget});
    CHECK(tab.applyFileBreakpointEdit(ctx, SetDocumentBreakpointCondition{ImageVA{kTarget},"rax == 7",false}, "condition"));
    CHECK(tab.applyFileBreakpointEdit(ctx, SetDocumentBreakpointEveryN{ImageVA{kTarget},9}, "hit count"));
    CHECK(tab.setBreakpointEnabled(ctx,kTarget,true,0,false));
    CHECK(ctx.staticProject().bpDisabled.contains(kTarget) && ctx.staticProject().bpConditions.at(kTarget)=="rax == 7" &&
        ctx.staticProject().bpEveryN.at(kTarget)==9);
    tab.toggleBreakpoint(ctx,kTarget);
    CHECK(ctx.staticProject().breakpoints.empty() && ctx.staticProject().bpDisabled.empty() &&
        ctx.staticProject().bpConditions.empty() && ctx.staticProject().bpEveryN.empty());
    CHECK(tab.undoProjectEdit(ctx,false) && tab.breakpoints_.contains(kTarget) && tab.disabledBreakpoints_.contains(kTarget));
    CHECK(tab.condBuf_.at(kTarget)=="rax == 7" && tab.everyNBuf_.at(kTarget)==9);
    const auto oldTicket=tab.breakpointEditTicket_;
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"external",{}},"external").applied());
    tab.saveProjectState(ctx);
    const auto original=SerializeProject(ctx.staticProject()); std::string error;
    CHECK(!tab.applyFileBreakpointEdit(ctx,SetDocumentBreakpointEveryN{ImageVA{kTarget},12},"stale",&oldTicket,&error));
    CHECK(!error.empty() && SerializeProject(ctx.staticProject())==original);
    CHECK(tab.syncFileBreakpointIntent(ctx));
    CHECK(!tab.applyFileBreakpointEdit(ctx,SetDocumentBreakpointEveryN{ImageVA{kTarget},UINT32_MAX},"overflow",nullptr,&error));
    CHECK(error.find("2,147,483,647")!=std::string::npos && SerializeProject(ctx.staticProject())==original);
    const auto stored=ctx.staticProject().breakpoints.data();const auto revision=ctx.staticDocumentEditTicket().revision;
    tab.breakpoints_.clear();tab.condBuf_.clear();tab.everyNBuf_.clear();tab.disabledBreakpoints_.clear();
    tab.saveProjectState(ctx);
    CHECK(ctx.staticProject().breakpoints.data()==stored && ctx.staticDocumentEditTicket().revision==revision && SerializeProject(ctx.staticProject())==original);
    tab.breakpointGeneration_=~uint64_t{0};CHECK(tab.syncFileBreakpointIntent(ctx));
    tab.staticBreakpointSweep_.clear();tab.staticBreakpointSweep_.shrink_to_fit();
    size_t refused=0;bool accepted=false, committedFault=false;
    for(int point=0;point<256 && !accepted;++point) {
        metadataAllocationFailure=point;const bool result=tab.setFileBreakpointCondition(ctx,kTarget,"rax == 987654321",false,nullptr,&error);
        const bool consumed=metadataAllocationFailure==-1;metadataAllocationFailure=-1;
        if(result) {
            accepted=true;committedFault=consumed;CHECK(ctx.staticProject().bpConditions.at(kTarget)=="rax == 987654321" && tab.condBuf_.at(kTarget)=="rax == 987654321");
        } else { ++refused;CHECK(consumed && SerializeProject(ctx.staticProject())==original && tab.condBuf_.at(kTarget)=="rax == 7"); }
    }
    CHECK(accepted && refused>40 && committedFault);
    CHECK(tab.undoProjectEdit(ctx,false) && tab.condBuf_.at(kTarget)=="rax == 7");
    const auto redo=document.projectRedoCount();
    CHECK(tab.applyFileBreakpointEdit(ctx,SetDocumentBreakpointEveryN{ImageVA{kTarget},9},"no-op") && document.projectRedoCount()==redo);
    CHECK(tab.undoProjectEdit(ctx,true) && tab.condBuf_.at(kTarget)=="rax == 987654321");

    // Ordered incarnation data, rather than a hash or VA alone, owns retained
    // acknowledgement. This test never grants synthetic snapshots native writes.
    DbgSnapshot snap; snap.state=DbgState::Paused;snap.pid=0xffffffe0;snap.sessionGeneration=73;
    DbgModule module;module.base=0x100000;module.size=0x80000;module.loadGeneration=12;module.name="fixture";module.path=path;
    module.fileIdentity.valid=true;module.fileIdentity.volumeSerial=1;module.fileIdentity.fileIndex=2;
    snap.modules={module,module};snap.modules[1].base+=0x100000;snap.modules[1].loadGeneration=13;
    const auto owner=tab.captureNativeBreakpointIntentOwner(ctx,snap);
    CHECK(tab.nativeBreakpointIntentOwnerMatches(ctx,snap,owner));
    auto moved=snap;std::swap(moved.modules[0],moved.modules[1]);CHECK(!tab.nativeBreakpointIntentOwnerMatches(ctx,moved,owner));
    moved=snap;++moved.modules[0].loadGeneration;CHECK(!tab.nativeBreakpointIntentOwnerMatches(ctx,moved,owner));
    moved=snap;++moved.modules[0].fileIdentity.fileIndex;CHECK(!tab.nativeBreakpointIntentOwnerMatches(ctx,moved,owner));
    tab.nativeBreakpointIntentOwner_=owner;tab.nativeBreakpointIntents_={{kTarget}};tab.nativeBreakpointIntentIndex_={{kTarget,0}};
    tab.frameSnap_=&moved;tab.nativeBreakpointIntentFrame_=-1;tab.serviceFileBreakpointReconciliation(ctx);
    CHECK(tab.nativeBreakpointIntents_.empty() && tab.nativeBreakpointIntentNotice_ && !ctx.debug.snapshot().attached());
    tab.frameSnap_=&f.detached;

    ProjectState replacement=ctx.staticProject(); replacement.breakpoints={0,UINT64_MAX};replacement.bpDisabled={UINT64_MAX};
    replacement.bpConditions={{UINT64_MAX,"invalid saved condition"}};replacement.bpEveryN={{UINT64_MAX,7}};
    const auto oldOwner=tab.breakpointEditTicket_;const auto generation=ctx.staticBreakpointGeneration();
    const auto oldRows=tab.breakpoints_;
    CHECK(installFixtureProject(ctx,&replacement) && ctx.staticBreakpointGeneration()==generation);
    metadataAllocationFailure=0;CHECK(!tab.syncFileBreakpointIntent(ctx));metadataAllocationFailure=-1;
    CHECK(tab.breakpoints_==oldRows && tab.breakpointEditTicket_.imageGeneration==oldOwner.imageGeneration);
    CHECK(!tab.applyFileBreakpointEdit(ctx,RemoveDocumentBreakpoint{ImageVA{kTarget}},"retired owner",&oldOwner,&error));
    CHECK(tab.syncFileBreakpointIntent(ctx) && tab.breakpoints_.contains(0) && tab.breakpoints_.contains(UINT64_MAX));
    CHECK(tab.condBuf_.at(UINT64_MAX)=="invalid saved condition" && tab.everyNBuf_.at(UINT64_MAX)==7);
    CHECK(tab.applyFileBreakpointEdit(ctx,RemoveDocumentBreakpoint{ImageVA{UINT64_MAX}},"remove invalid saved intent"));
    CHECK(tab.undoProjectEdit(ctx,false) && tab.condBuf_.at(UINT64_MAX)=="invalid saved condition");
    ProjectState roundtrip;CHECK(DeserializeProject(SerializeProject(ctx.staticProject()),roundtrip));
    CHECK(roundtrip.breakpoints==replacement.breakpoints && roundtrip.bpConditions==replacement.bpConditions && roundtrip.bpEveryN==replacement.bpEveryN);
    std::printf("Document breakpoint intent: passed (%d new failure(s), %zu UI preparation refusals)\n",failures-before,refused);
}

// The child never calls this site. Its actual image mapping, backing file and
// first decoded instruction provide the same witnesses as the product path.
__declspec(noinline) static uint32_t fileBreakpointImageSite(uint32_t value) {
    volatile uint32_t result=value+0x1357u;
    return result^0x2468u;
}

static void checkFileBreakpointNativeReceipts(const std::string& path) { return ds::DebuggerViewUiFixtureAccess::checkFileBreakpointNativeReceipts(path); }

void ds::DebuggerViewUiFixtureAccess::checkFileBreakpointNativeReceipts(const std::string& path) {
    char enabled[8]{};
    if(!GetEnvironmentVariableA("DS_PATCH_RESTORATION_LIVE_TEST",enabled,sizeof(enabled)) || enabled[0]!='1') {
        std::printf("SKIP FILE breakpoint native receipts (contained native prerequisite absent)\n"); return;
    }
    const int before=failures;
    Fixture f(path,false);
    char executable[MAX_PATH]{};
    CHECK(GetModuleFileNameA(nullptr,executable,MAX_PATH)>0);
    CHECK(f.ctx.beginBinaryLoadPath(executable));
    bool loaded=false;
    for(int i=0;i<4000;++i) {
        const auto result=f.ctx.pollBinaryLoad();
        if(result.completed) { loaded=result.success;break; }
        Sleep(2);
    }
    CHECK(loaded);
    if(!loaded) return;
    CHECK(f.ctx.applyPendingDocumentCommand().success);
    CHECK(installFixtureProject(f.ctx,nullptr));
    f.tab=std::make_unique<BinaryViewTab>(f.ctx.staticDocumentId());
    f.tab->synchronizeDocumentImage(f.ctx);
    f.ctx.staticAnalysis().cancelAndWaitIdle();
    const uint64_t rva=reinterpret_cast<uintptr_t>(&fileBreakpointImageSite)-reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr));
    const uint64_t fileVA=f.ctx.staticBinary().imageBase()+rva;
    size_t available=0;
    const auto* bytes=f.ctx.staticBinary().ptrFromVA(fileVA,available);
    CHECK(bytes&&available>=15&&bytes[0]!=0xCC);
    if(!bytes||available<15||bytes[0]==0xCC)return;
    f.tab->asmFullProgram_=false;
    f.tab->asmWindowInsns_=f.ctx.staticDisassembler()->disassemble(bytes,available,fileVA,1);
    f.tab->asmWindowBoundaryExact_=false;
    f.tab->setStaticCursor(ImageVA{fileVA});
    CHECK(f.tab->acceptListingInstructionBoundary(f.ctx,fileVA));

    const DWORD oldLength=GetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD",nullptr,0);
    std::vector<char> oldMarker(oldLength?oldLength:1,'\0');
    if(oldLength)GetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD",oldMarker.data(),oldLength);
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD","1")!=FALSE);
    std::string error;
    const bool launched=f.ctx.debug.launchAndAttach(executable,error,true,true);
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD",oldLength?oldMarker.data():nullptr)!=FALSE);
    CHECK(launched);
    if(!launched)return;
    const auto deadline=GetTickCount64()+8000;
    while(f.ctx.debug.snapshot().state!=DbgState::Paused && GetTickCount64()<deadline)Sleep(2);
    f.detached=f.ctx.debug.snapshot(); f.tab->frameSnap_=&f.detached;
    CHECK(f.detached.pauseIdentity().valid() && !f.detached.modules.empty());
    if(!f.detached.pauseIdentity().valid()||f.detached.modules.empty())return;
    const auto module=f.detached.modules.front();
    const DebugTargetIdentity target{f.detached.pid,f.detached.sessionGeneration};
    const RuntimeVA address{module.base+rva};
    CHECK(rva<module.size && module.fileIdentity.valid && module.loadGeneration);
    DocumentRuntimeMetadata::LiveImageIdentity identity;
    identity.valid=true;identity.pid=target.pid;identity.sessionGeneration=target.sessionGeneration;
    identity.moduleBase=module.base;identity.moduleSize=module.size;identity.moduleName=module.name;
    identity.modulePath=module.path;identity.moduleLoadGeneration=module.loadGeneration;
    f.ctx.setStaticDebugImageIdentity(identity);
    uint64_t mapped=0; CHECK(f.tab->staticBreakpointRuntimeVA(f.ctx,fileVA,mapped)&&mapped==address.value());
    const auto refresh=[&] {
        f.detached=f.ctx.debug.snapshot();
        frame([&] { f.tab->pumpSoftwareBreakpointCommands(f.ctx);f.tab->serviceFileBreakpointReconciliation(f.ctx); });
    };
    const auto pendingCommand=[&] {
        const auto at=f.tab->nativeBreakpointIntentIndex_.find(fileVA);
        return at==f.tab->nativeBreakpointIntentIndex_.end()?DebugCommandId{}:f.tab->nativeBreakpointIntents_[at->second].command;
    };
    const auto await=[&](DebugCommandId id) {
        CHECK(id!=0);
        return ds::test::AwaitSoftwareBreakpoint(f.ctx.debug,{id,DebugCommandError::None});
    };
    const auto add=[&] {
        f.detached=f.ctx.debug.snapshot();
        frame([&] { CHECK(f.tab->applyFileBreakpointEdit(f.ctx,AddDocumentBreakpoints{{ImageVA{fileVA}}},"real image add")); });
        const auto at=f.tab->staticBreakpointArming_.find(fileVA);
        CHECK(at!=f.tab->staticBreakpointArming_.end()&&at->second.command);
        if(at==f.tab->staticBreakpointArming_.end())return DebugSoftwareBreakpointId{};
        const auto result=await(at->second.command);CHECK(ds::test::BreakpointSucceeded(result));
        refresh();refresh();
        return at->second.breakpoint;
    };
    const auto installed=add();
    CHECK(installed.valid()&&ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address)==installed);

    // A genuine held native memory reservation refuses Remove admission. The
    // already prepared FILE/history values must remain unchanged on refusal.
    const uint64_t scratch=ds::test::AllocateFixtureMemory(f.ctx.debug, 4096);
    CHECK(scratch!=0);
    DebugMemoryWriteRequest reservation;
    reservation.authority=f.ctx.debug.snapshot().pauseIdentity();reservation.policy=DebugMemoryWritePolicy::Provisional;
    reservation.spans.push_back({RuntimeVA{scratch},{0x46},true});
    const auto held=f.ctx.debug.submit(std::move(reservation));CHECK(held);
    const auto readyUntil=GetTickCount64()+5000;
    while(held && f.ctx.debug.observe(held.id).phase!=DebugCommandPhase::AwaitingDecision && GetTickCount64()<readyUntil)Sleep(2);
    CHECK(held&&f.ctx.debug.observe(held.id).phase==DebugCommandPhase::AwaitingDecision);
    const auto saved=SerializeProject(f.ctx.staticProject());const auto revision=f.ctx.staticDocumentEditTicket().revision;
    f.detached=f.ctx.debug.snapshot();
    frame([&] { CHECK(!f.tab->applyFileBreakpointEdit(f.ctx,RemoveDocumentBreakpoint{ImageVA{fileVA}},"refused remove",nullptr,&error)); });
    CHECK(!error.empty()&&SerializeProject(f.ctx.staticProject())==saved&&f.ctx.staticDocumentEditTicket().revision==revision);
    CHECK(ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address)==installed);
    // A prepared reservation retains native originals. Hardware authority
    // rejects that owner as CleanupOnly before its generic queued-command Busy
    // check; no admission, receipt change or target effect may bypass it.
    frame([&] {
        const auto before=f.ctx.debug.observe(held.id);
        CHECK(before.phase==DebugCommandPhase::AwaitingDecision);
        const auto beforeSnapshot=f.ctx.debug.snapshot();
        CHECK(beforeSnapshot.heldStopIdentity()==f.detached.heldStopIdentity()&&beforeSnapshot.hwBreakpoints.empty());
        uint8_t preparedByte=0;
        CHECK(f.ctx.debug.readMemory(target,RuntimeVA{scratch},{&preparedByte,1})==1&&preparedByte==0x46);
        const auto refused=f.tab->submitHardwareBreakpointEdit(f.ctx,f.detached,nullptr,address,HwKind::Execute,1,false);
        const auto after=f.ctx.debug.observe(held.id);
        if(refused||refused.error!=DebugCommandError::CleanupOnly)
            std::printf("[hardware reservation refusal] id=%llu error=%s memory-before=%u memory-after=%u\n",
                refused.id,DebugCommandErrorText(refused.error),unsigned(before.phase),unsigned(after.phase));
        CHECK(!refused&&refused.error==DebugCommandError::CleanupOnly);
        CHECK(after.phase==DebugCommandPhase::AwaitingDecision&&after.revision==before.revision);
        const auto afterSnapshot=f.ctx.debug.snapshot();
        CHECK(afterSnapshot.heldStopIdentity()==beforeSnapshot.heldStopIdentity()&&afterSnapshot.hwBreakpoints.empty());
        uint8_t retainedByte=0;
        CHECK(f.ctx.debug.readMemory(target,RuntimeVA{scratch},{&retainedByte,1})==1&&retainedByte==preparedByte);
    });
    CHECK(std::none_of(f.tab->hardwareBreakpointCommands_.begin(),f.tab->hardwareBreakpointCommands_.end(),[](const auto& row){return row.active;}));
    CHECK(SerializeProject(f.ctx.staticProject())==saved&&f.ctx.staticDocumentEditTicket().revision==revision);
    CHECK(ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address)==installed);
    if(held) {
        CHECK(f.ctx.debug.cancel(held.id)==DebugCommandCancelResult::Pending);
        const auto settled=await(held.id);CHECK(settled.terminal()&&settled.memoryResult&&DebugMemoryReportSettled(*settled.memoryResult));
    }
    refresh();
    frame([&] { CHECK(f.tab->applyFileBreakpointEdit(f.ctx,RemoveDocumentBreakpoint{ImageVA{fileVA}},"real image remove")); });
    const auto removed=await(pendingCommand());CHECK(ds::test::BreakpointSucceeded(removed));
    CHECK(!ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address).valid()&&f.ctx.staticProject().breakpoints.empty());
    CHECK(removed.softwareBreakpointResult&&removed.softwareBreakpointResult->rows[0].breakpoint==installed&&!removed.softwareBreakpointResult->rows[0].present);

    const auto replacement=ds::test::CompleteBreakpointEdit(f.ctx.debug,target,[&](const DbgSnapshot& snap) { return ds::test::BreakpointCreate(snap,address); });
    CHECK(ds::test::BreakpointSucceeded(replacement));
    const auto replacementId=ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address);
    CHECK(replacementId.valid()&&!(replacementId==installed));
    refresh();refresh();
    const auto intent=f.tab->nativeBreakpointIntentIndex_.find(fileVA);
    CHECK(intent!=f.tab->nativeBreakpointIntentIndex_.end());
    if(intent!=f.tab->nativeBreakpointIntentIndex_.end()) {
        const auto& row=f.tab->nativeBreakpointIntents_[intent->second];
        CHECK(row.active&&row.error&&row.breakpoint==installed&&std::string_view(row.error).find("changed after")!=std::string_view::npos);
    }
    CHECK(ds::test::BreakpointIdAt(f.ctx.debug.snapshot(),address)==replacementId);
    CHECK(ds::test::BreakpointSucceeded(ds::test::CompleteBreakpointEdit(f.ctx.debug,target,[&](const DbgSnapshot&) { return DebugSoftwareBreakpointRemove{replacementId}; })));
    CHECK(add().valid());
    refresh();
    frame([&] { CHECK(f.tab->applyFileBreakpointEdit(f.ctx,RemoveDocumentBreakpoint{ImageVA{fileVA}},"acknowledged remove")); });
    CHECK(ds::test::BreakpointSucceeded(await(pendingCommand())));refresh();refresh();
    const auto acknowledged=f.tab->nativeBreakpointIntentIndex_.find(fileVA);
    CHECK(acknowledged!=f.tab->nativeBreakpointIntentIndex_.end());
    if(acknowledged!=f.tab->nativeBreakpointIntentIndex_.end())CHECK(!f.tab->nativeBreakpointIntents_[acknowledged->second].active&&!f.tab->nativeBreakpointIntents_[acknowledged->second].error);
    uint8_t restored=0;CHECK(f.ctx.debug.readMemory(DebugTargetIdentity{target.pid, target.sessionGeneration}, RuntimeVA{address.value()}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&restored), 1})==1&&restored==bytes[0]);
    // Actual image-backed hardware owner and fixed UI receipt adoption. This
    // does not reinterpret the scratch patch fixture as a module incarnation.
    f.detached=f.ctx.debug.snapshot();
    frame([&] {
        metadataAllocationFailure=0;metadataAllocationPersistent=true;
        const auto refused=f.tab->submitHardwareBreakpointEdit(f.ctx,f.detached,nullptr,address,HwKind::Execute,1,false);
        metadataAllocationFailure=-1;metadataAllocationPersistent=false;
        CHECK(!refused&&refused.error==DebugCommandError::AllocationFailed);
    });
    DebugAdmission hardware;
    frame([&] {hardware=f.tab->submitHardwareBreakpointEdit(f.ctx,f.detached,nullptr,address,HwKind::Execute,1,false);});
    CHECK(hardware);CHECK(ds::test::HardwareSucceeded(await(hardware.id)));
    const auto pumpHardware=[&](bool allocationFault=false) {
        f.detached=f.ctx.debug.snapshot();
        frame([&] {
            if(allocationFault){metadataAllocationFailure=0;metadataAllocationPersistent=true;}
            f.tab->pumpHardwareBreakpointCommands(f.ctx);
            metadataAllocationFailure=-1;metadataAllocationPersistent=false;
        });
    };
    pumpHardware();
    CHECK(std::any_of(f.tab->hardwareBreakpointCommands_.begin(),f.tab->hardwareBreakpointCommands_.end(),[](const auto& row){return row.active;}));
    pumpHardware(true);
    CHECK(std::string_view(f.tab->hardwareBreakpointNotice_.data()).find("configuration verified")!=std::string_view::npos);
    CHECK(f.detached.hwBreakpoints.size()==1);
    if(f.detached.hwBreakpoints.size()==1) {
        const auto firstHardware=f.detached.hwBreakpoints.front();
        CHECK(firstHardware.id.creationCommand==hardware.id&&firstHardware.configurationRevision==1);
        frame([&] {hardware=f.tab->submitHardwareBreakpointEdit(f.ctx,f.detached,&firstHardware,address,HwKind::Write,1,false);});
        CHECK(hardware);const auto replacedHardware=await(hardware.id);CHECK(ds::test::HardwareSucceeded(replacedHardware));
        CHECK(replacedHardware.hardwareResult&&replacedHardware.hardwareResult->breakpoint==firstHardware.id&&replacedHardware.hardwareResult->configurationRevision==2);
        pumpHardware();pumpHardware(true);
        const auto currentHardware=f.detached.hwBreakpoints.front();
        frame([&] {hardware=f.tab->submitHardwareBreakpointEdit(f.ctx,f.detached,&currentHardware,address,HwKind::Write,1,true);});
        CHECK(hardware);CHECK(ds::test::HardwareSucceeded(await(hardware.id)));
        const auto newHardware=ds::test::CompleteHardwareEdit(f.ctx.debug,target,[&](const auto& owner){return ds::test::HardwareCreate(owner,address);});
        CHECK(ds::test::HardwareSucceeded(newHardware));
        CHECK(newHardware.hardwareResult&&newHardware.hardwareResult->breakpoint!=firstHardware.id);
        pumpHardware();pumpHardware(true);
        CHECK(std::string_view(f.tab->hardwareBreakpointNotice_.data()).find("has since changed")!=std::string_view::npos);
        CHECK(ds::test::HardwareSucceeded(ds::test::CompleteHardwareEdit(f.ctx.debug,target,[&](const auto& owner){return ds::test::HardwareRemove(owner,address);})));
    }
    CHECK(f.ctx.debug.snapshot().hwBreakpoints.empty());
    CHECK(f.ctx.debug.readMemory(DebugTargetIdentity{target.pid, target.sessionGeneration}, RuntimeVA{address.value()}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&restored), 1})==1&&restored==bytes[0]);
    ds::test::FreeFixtureMemory(f.ctx.debug, scratch);
    CHECK(f.ctx.debug.detach());
    std::printf("FILE breakpoint native receipts: %s (%d new failures; real MEM_IMAGE create/remove, reservation refusal, replacement ID rejection)\n",failures==before?"passed":"FAILED",failures-before);
}
