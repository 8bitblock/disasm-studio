#include "fixtures/live_listing_fixture.h"
// The product adapter observes only this fixture's own mapped PE-shaped page.
// There is no debug-event loop, target launch, hidden access macro or linker alias.
void ds::debugger_detail::LifecycleTestAccess::checkLiveExportCatalog(const std::string& path) {
    AppContext ctx;featureLoadRaw(ctx,path);
    CHECK(ctx.editStaticAnnotations(ctx.staticDocumentEditTicket(),SetDocumentName{ImageVA{0},"file_first"},"export fixture").applied());
    BinaryViewTab tab(ctx.staticDocumentId());CHECK(tab.synchronizeDocumentImage(ctx));if(!tab.projectLoaded_)tab.loadProjectState(ctx);
    auto* bytes=static_cast<uint8_t*>(VirtualAlloc(nullptr,0x6000,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE));CHECK(bytes);if(!bytes)return;
    auto put=[&]<class T>(size_t offset,T value){std::memcpy(bytes+offset,&value,sizeof(value));};
    put(0,uint16_t(0x5a4d));put(0x3c,uint32_t(0x80));put(0x80,uint32_t(0x4550));put(0x94,uint16_t(240));
    put(0x98,uint16_t(0x20b));put(0x104,uint32_t(16));put(0x108,uint32_t(0x1000));put(0x10c,uint32_t(0x100));
    put(0x1014,uint32_t(3));put(0x1018,uint32_t(3));put(0x101c,uint32_t(0x1100));
    put(0x1020,uint32_t(0x1200));put(0x1024,uint32_t(0x1300));
    for(size_t i=0;i<3;++i){put(0x1100+4*i,uint32_t(0x3000+0x100*i));put(0x1200+4*i,uint32_t(0x2000+0x20*i));put(0x1300+2*i,uint16_t(i));}
    std::memcpy(bytes+0x2000,"Zulu",5);std::memcpy(bytes+0x2020,"Alpha",6);std::memcpy(bytes+0x2040,"Beta",5);
    auto& debugger=ctx.debug;const DebugTargetIdentity target{GetCurrentProcessId(),71};
    const uint64_t base=reinterpret_cast<uint64_t>(bytes);
    {
        std::lock_guard stateLock(debugger.mtx_);std::lock_guard processLock(debugger.hProcMtx_);
        debugger.hProcess_=debugger.hProcessShared_=GetCurrentProcess();debugger.hProcessIdentity_=target;
        debugger.pid_=target.pid;debugger.sessionGeneration_=target.sessionGeneration;debugger.state_=DbgState::Running;
        debugger.dbgModules_.push_back({"sample.dll","",base,0x6000,{},17});
    }
    auto snapshot=debugger.snapshot();ctx.frameDebugSnapshot=&snapshot;tab.frameSnap_=&snapshot;
    auto warm=[&]{for(unsigned i=0;i<1000;++i){featureFrame([&]{tab.buildSymbolIndex(ctx);});
        if(!tab.liveExports_.working()&&tab.liveExportGoModule_==snapshot.modules.size())return true;Sleep(2);}return false;};
    CHECK(warm());CHECK(tab.symbolIndex_.size()==4&&tab.symbolIndex_[0].name=="file_first"&&!tab.symbolIndex_[0].live);
    CHECK(tab.symbolIndex_[1].name=="sample.Zulu"&&tab.symbolIndex_[2].name=="sample.Alpha"&&tab.symbolIndex_[3].name=="sample.Beta");
    CHECK(tab.symbolFor(ctx,base+0x3102,true)=="sample.Alpha+0x2");
    const auto selected=tab.symbolIndex_[2];CHECK(selected.exportOwner&&selected.exportRow==1);
    CHECK(tab.navigateExportSymbol(ctx,selected,false)&&tab.cursorVA_==base+0x3100);
    const auto revision=selected.exportOwner->owner.scope.memoryRevision;
    const auto module=selected.exportOwner->owner.module;
    CHECK(debugger.moduleReadOwnerMatches(module,revision));
    // Cleanup retains allocation-repair identity but withdraws public read
    // authority. Neither that identity nor a cached name grants navigation.
    {std::lock_guard lock(debugger.hProcMtx_);debugger.hProcessShared_=nullptr;}
    CHECK(!debugger.moduleReadOwnerMatches(module,revision));tab.cursorVA_=0x123;
    CHECK(!tab.navigateExportSymbol(ctx,selected,false)&&tab.cursorVA_==0x123);
    {std::lock_guard lock(debugger.hProcMtx_);debugger.hProcessShared_=GetCurrentProcess();}
    // Same address/name/extent, new native module incarnation: even before the
    // next snapshot refresh the old displayed action must refuse.
    {std::lock_guard lock(debugger.mtx_);++debugger.dbgModules_[0].loadGeneration;}
    CHECK(!tab.navigateExportSymbol(ctx,selected,false)&&tab.cursorVA_==0x123);
    snapshot=debugger.snapshot();tab.symbolIndexSig_=~0ull;CHECK(warm());
    CHECK(tab.symbolIndex_.size()==4&&tab.symbolIndex_[2].exportOwner!=selected.exportOwner);
    const auto replacement=tab.symbolIndex_[2];CHECK(tab.navigateExportSymbol(ctx,replacement,false));
    // Decoder edits can retain every image/native counter. A retained export
    // row still belongs to the exact source configuration captured at request.
    const auto sourceDecoder=ctx.staticDecoderConfig();
    const auto sourceGeneration=ctx.staticImageGeneration();
    const auto sourceRevision=ctx.staticBinary().imageRevision();
    auto changedArch=sourceDecoder;changedArch.arch=Arch::X86;
    CHECK(changedArch!=sourceDecoder&&ctx.setStaticDecoderConfiguration(changedArch));
    CHECK(ctx.staticDecoderConfig()==changedArch&&ctx.staticImageGeneration()==sourceGeneration&&
          ctx.staticBinary().imageRevision()==sourceRevision);
    tab.cursorVA_=0x456;
    CHECK(!tab.navigateExportSymbol(ctx,replacement,false)&&tab.cursorVA_==0x456);
    CHECK(warm());
    CHECK(!tab.liveExports_.owns(replacement.exportOwner->owner)&&tab.symbolIndex_.size()==4&&
          tab.symbolIndex_[2].exportOwner->owner.scope.decoder==changedArch);
    auto armDecoder=sourceDecoder;armDecoder.engine=Engine::Capstone;armDecoder.arch=Arch::ARM;
    armDecoder.byteOrder=ByteOrder::Little;
    CHECK(ctx.setStaticDecoderConfiguration(armDecoder));CHECK(warm());
    const auto littleEndianRow=tab.symbolIndex_[2];
    auto changedOrder=armDecoder;changedOrder.byteOrder=ByteOrder::Big;
    CHECK(ctx.setStaticDecoderConfiguration(changedOrder));
    CHECK(ctx.staticDecoderConfig()==changedOrder&&ctx.staticImageGeneration()==sourceGeneration&&
          ctx.staticBinary().imageRevision()==sourceRevision);
    tab.cursorVA_=0x789;
    CHECK(!tab.navigateExportSymbol(ctx,littleEndianRow,false)&&tab.cursorVA_==0x789);
    CHECK(warm());
    CHECK(!tab.liveExports_.owns(littleEndianRow.exportOwner->owner)&&tab.symbolIndex_.size()==4&&
          tab.symbolIndex_[2].exportOwner->owner.scope.decoder==changedOrder);
    CHECK(ctx.setStaticDecoderConfiguration(sourceDecoder));CHECK(warm());
    // A failed physical observation is explicit and has no reusable row owner;
    // a later repaint does not automatically turn it into a retry loop.
    DWORD old=0;CHECK(VirtualProtect(bytes+0x2000,4096,PAGE_NOACCESS,&old));
    {std::lock_guard lock(debugger.mtx_);debugger.advanceMemoryObservationLocked();}
    snapshot=debugger.snapshot();CHECK(warm());
    CHECK(tab.symbolIndex_.size()==1&&tab.liveExportStatus_==LiveExportStatus::Partial);
    const auto failureRevision=tab.liveExports_.revision();featureFrame([&]{tab.buildSymbolIndex(ctx);});
    CHECK(!tab.liveExports_.working()&&tab.liveExports_.revision()==failureRevision);
    CHECK(VirtualProtect(bytes+0x2000,4096,PAGE_READWRITE,&old));
    tab.liveExports_.retire();tab.liveExports_.bind(tab.liveExportScope_);tab.symbolIndexSig_=~0ull;CHECK(warm());
    CHECK(tab.symbolIndex_.size()==4);
    Instruction instruction;instruction.address=base+0x3100;
    LiveListingFixtureAccess::historical(tab,{instruction});
    featureFrame([&]{tab.updateLiveExportStarts(ctx,snapshot);});
    CHECK(tab.liveExportStarts_.size()==1&&tab.liveExportStarts_.count(base+0x3100));
    // Preserve the existing total-index cap: a full FILE prefix survives,
    // while LIVE append refuses explicitly rather than overshooting by a DLL.
    tab.symbolIndex_.clear();tab.symbolIndex_.resize(120000);
    tab.symbolIndex_.front().name="FILE first retained";tab.symbolIndex_.back().name="FILE last retained";
    tab.liveExportFileRows_=tab.symbolIndex_.size();tab.liveExportGoModule_=tab.liveExportGoRow_=0;
    tab.liveExportGoBytes_=tab.symbolIndex_.capacity()*sizeof(BinaryViewTab::SymEntry);
    tab.liveExportGoBlocked_=false;tab.liveExportGoFrame_=-1;
    const auto beforeLimit=tab.liveExports_.revision();featureFrame([&]{tab.appendLiveExportSymbols(ctx,snapshot);});
    CHECK(tab.symbolIndex_.size()==120000&&tab.symbolIndex_.front().name=="FILE first retained"&&tab.symbolIndex_.back().name=="FILE last retained");
    CHECK(tab.liveExportGoBlocked_&&tab.liveExportGoStatus_==LiveExportStatus::Budget&&tab.liveExports_.revision()==beforeLimit);
    tab.liveExports_.close();tab.frameSnap_=nullptr;ctx.frameDebugSnapshot=nullptr;
    {
        std::lock_guard stateLock(debugger.mtx_);std::lock_guard processLock(debugger.hProcMtx_);
        debugger.hProcess_=debugger.hProcessShared_=nullptr;debugger.hProcessIdentity_={};debugger.dbgModules_.clear();
        debugger.pid_=0;debugger.sessionGeneration_=0;debugger.state_=DbgState::Detached;
    }
    VirtualFree(bytes,0,MEM_RELEASE);
    std::puts("LIVE export worker/UI: FILE order, labels, retained navigation, ABA, hidden handle and explicit retry checked");
}

