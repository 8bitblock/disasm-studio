#include "fixtures/live_listing_fixture.h"
#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
#include "App.h"
#include "fixtures/memory_command_fixture.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <fstream>
#include <cstdio>
#include <functional>
#include <cstring>
#include <cstdlib>
#include <new>
#include <atomic>
#include <thread>
#include <stdexcept>
#include "Tabs/BinaryViewTab.h"
#include "Ui/Theme.h"
#include "Core/ProcessMemorySession.h"
#include <windows.h>
using namespace ds;
static thread_local long allocationFailure = -1;
static thread_local unsigned allocationFaults = 0;
static thread_local std::atomic<bool>* allocationEntered = nullptr;
static thread_local std::atomic<bool>* allocationRelease = nullptr;
void* operator new(size_t size) {
    if (allocationEntered) {
        auto* entered=allocationEntered; auto* release=allocationRelease;
        allocationEntered=nullptr;allocationRelease=nullptr;
        entered->store(true);
        while(!release->load())Sleep(1);
    }
    if (allocationFailure == 0) { allocationFailure = -1; ++allocationFaults; throw std::bad_alloc(); }
    if (allocationFailure > 0) --allocationFailure;
    if (void* value = std::malloc(size ? size : 1)) return value;
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
static int failures=0;
#define CHECK(x) do { if(!(x)) { std::printf("FAIL %d: %s\n",__LINE__,#x); ++failures; } } while(0)
static void frame(const std::function<void()>& body) {
    ImGui::GetIO().DisplaySize={1280,800};ImGui::NewFrame();ImGui::Begin("Owned inspection fixture");
    body();ImGui::End();ImGui::Render();
}
static bool waitPause(Debugger& debugger) {
    const auto deadline=GetTickCount64()+8000;
    while(GetTickCount64()<deadline) {
        const auto snap=debugger.snapshot();
        if(snap.state==DbgState::Paused && snap.registersValid) return true;
        if(snap.state==DbgState::Terminated) return false;
        Sleep(5);
    }
    return false;
}
static bool waitMemorySettled(Debugger& debugger, DebugPauseIdentity expected, DbgSnapshot& settled) {
    const auto deadline=GetTickCount64()+5000;
    while(GetTickCount64()<deadline) {
        const auto memory=debugger.memoryObservationForPause(expected);
        if(memory.valid && !memory.pending) {
            auto current=debugger.snapshot();
            if(current.pauseIdentity()!=expected)return false;
            if(!current.memoryMutationPending && current.memoryObservationRevision==memory.revision) {
                settled=std::move(current);return true;
            }
        }
        Sleep(2);
    }
    return false;
}
struct FixtureSymbolResetGate {
    std::atomic<bool> armed=false,entered=false,released=false;
};
class FixtureSymbols final : public ISymbolServiceBackend {
    std::shared_ptr<FixtureSymbolResetGate> resetGate_;
public:
    explicit FixtureSymbols(std::shared_ptr<FixtureSymbolResetGate> gate):resetGate_(std::move(gate)) {}
    void configure(const SymbolResolverOptions&) override {}
    void reset() override {
        if(!resetGate_->armed.exchange(false))return;
        resetGate_->entered.store(true);
        while(!resetGate_->released.load())Sleep(1);
    }
    bool useLive(void*) override {return true;}
    bool useBinary(const std::string&,uint64_t) override {return true;}
    void ensureModule(const SymbolModuleSpec&) override {}
    bool resolve(uint64_t address,std::string& name,uint64_t& displacement) override {
        if(address==UINT64_MAX)throw std::runtime_error("deterministic retained symbol error for admission contention");
        name="fixture_symbol";displacement=0;return true;
    }
    bool resolveDetailed(uint64_t,SymbolRecord&) override {return false;}
    bool addressOf(const std::string&,uint64_t&) override {return false;}
};
namespace ds { struct LiveTextInspectionUiTestAccess { static void exercise(const char*); }; }
void ds::LiveTextInspectionUiTestAccess::exercise(const char* root) {
    const auto path=std::string(root)+"/inspection.raw";
    {std::ofstream file(path,std::ios::binary);file.put('\x90');}
    AppContext ctx;
    CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));bool loaded=false;
    for(int i=0;i<1000;++i) {auto load=ctx.pollBinaryLoad();if(load.completed){loaded=load.success;break;}Sleep(2);}
    CHECK(loaded && ctx.applyPendingDocumentCommand().success);if(!loaded)return;
    ctx.staticAnalysis().cancelAndWaitIdle();
    BinaryViewTab tab(ctx.staticDocumentId());tab.synchronizeDocumentImage(ctx);
    char executable[MAX_PATH]{};CHECK(GetModuleFileNameA(nullptr,executable,MAX_PATH));
    CHECK(SetEnvironmentVariableA("DS_LIVE_TEXT_CHILD","1"));std::string error;
    const bool launched=ctx.debug.launchAndAttach(executable,error,true,true);
    SetEnvironmentVariableA("DS_LIVE_TEXT_CHILD",nullptr);CHECK(launched);
    if(!launched){std::printf("Launch: %s\n",error.c_str());return;}
    CHECK(waitPause(ctx.debug));auto snap=ctx.debug.snapshot();CHECK(snap.containedJob && snap.pauseIdentity().valid());
    if(!snap.pauseIdentity().valid())return;
    tab.frameSnap_=&snap;tab.mainView_=4;
    const auto target=snap.pauseIdentity().target;
    const auto scratch=ds::test::AllocateFixtureMemory(ctx.debug, 65536);CHECK(scratch);if(!scratch)return;
    auto write=[&](uint64_t at,const void* data,size_t size){CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(ctx.debug, ds::test::MemoryAuthority(ctx.debug.snapshot(), {target.pid, target.sessionGeneration}), RuntimeVA{at}, data, size)));};
    std::vector<uint8_t> bytes(65536,0);
    std::memcpy(bytes.data(),"Live owned string",18);
    std::memcpy(bytes.data()+256,"Indirect owned string",22);
    uint64_t pointed=scratch+256;std::memcpy(bytes.data()+512,&pointed,8);
    pointed=scratch+2048;std::memcpy(bytes.data()+1024,&pointed,8);
    for(unsigned i=0;i<64;++i)std::memcpy(bytes.data()+4096+i*128,"Bounded row",12);
    write(scratch,bytes.data(),bytes.size());
    CHECK(waitMemorySettled(ctx.debug,snap.pauseIdentity(),snap));
    auto inspect=[&](LiveInspectionTextKind kind,uint64_t address){
        std::optional<std::string> result;
        frame([&]{if(auto text=tab.inspectLiveText(ctx,snap,kind,RuntimeVA{address}))result=std::string(*text);});
        return result;
    };
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch)=="\"Live owned string\"");
    CHECK(inspect(LiveInspectionTextKind::InlineString,scratch)=="  ; \"Live owned string\"");
    // Memory Tools uses this same native API without changing Binary View's
    // liveGen_. A same-stop write must retire even a hit already used this frame.
    const auto beforeWrite=snap;
    const auto displayRevision=tab.liveGen_;
    frame([&]{
        CHECK(tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch}));
        const char changed[]="Changed owned text";
        write(scratch,changed,sizeof(changed));
        CHECK(!tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch}));
        CHECK(tab.liveTextInspection_.size()==0);
    });
    CHECK(waitMemorySettled(ctx.debug,beforeWrite.pauseIdentity(),snap));
    CHECK(tab.liveGen_==displayRevision && snap.pauseIdentity()==beforeWrite.pauseIdentity() && snap.regs==beforeWrite.regs);
    CHECK(snap.memoryObservationRevision!=beforeWrite.memoryObservationRevision && !snap.memoryMutationPending);
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch)=="\"Changed owned text\"");
    ProcessMemorySession passive;
    CHECK(passive.open(target.pid));
    const char forbidden[]="Uncoordinated text";
    const auto passiveWrite=passive.write(passive.snapshot().identity,scratch,forbidden,sizeof(forbidden));
    CHECK(passiveWrite.code==ProcessMemoryWriteCode::DebuggerOwned && passiveWrite.bytesWritten==0);
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch)=="\"Changed owned text\"");
    passive.close();
    const auto afterWrite=snap; snap.memoryMutationPending=true;
    CHECK(!inspect(LiveInspectionTextKind::Pointer,scratch) && tab.liveTextInspection_.size()==0);
    CHECK(std::string_view(tab.liveTextInspection_.diagnostic()).find("pending")!=std::string_view::npos);
    snap=afterWrite;
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch+512)=="-> \"Indirect owned string\"");
    const auto empty=inspect(LiveInspectionTextKind::Pointer,scratch+1024);CHECK(empty && empty->empty());
    CHECK(!inspect(LiveInspectionTextKind::Pointer,0)); // attempted valid VA0, unavailable native bytes remain unknown
    CHECK(!tab.liveTextInspection_.find(tab.liveTextInspection_.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0}));
    CHECK(tab.liveTextInspection_.capturesThisFrame()==1);
    const auto originalScope=tab.liveTextInspection_.scope();
    auto beforeModules=snap.modules;
    if(!snap.modules.empty())++snap.modules.front().loadGeneration;
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch));
    CHECK(!tab.liveTextInspection_.owns(originalScope));snap.modules=std::move(beforeModules);
    // A native register edit at the same RIP/stop must reject even a cached
    // address when the retained full-register snapshot has become stale.
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch));
    const auto oldRegisters=snap.regs;
    const auto beforeRegisterEdit=snap;
    LiveTextInspectionScope previousRegisterOwner;
    frame([&]{
        CHECK(tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch}));
        previousRegisterOwner=tab.liveTextInspection_.scope();
        CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",oldRegisters.rax^0x1234));
        CHECK(!tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch}));
        CHECK(tab.liveTextInspection_.size()==0 && !tab.liveTextInspection_.owns(previousRegisterOwner));
    });
    CHECK(waitMemorySettled(ctx.debug,beforeRegisterEdit.pauseIdentity(),snap));
    CHECK(snap.pauseIdentity()==beforeRegisterEdit.pauseIdentity() && snap.regs.rax==(oldRegisters.rax^0x1234));
    CHECK(snap.memoryObservationRevision!=beforeRegisterEdit.memoryObservationRevision);
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch));
    CHECK(tab.liveTextInspection_.owner().registers==snap.regs && !tab.liveTextInspection_.owns(previousRegisterOwner));
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",oldRegisters.rax));snap=ctx.debug.snapshot();
    // An allocation refusal before admission cannot change the target; a
    // refusal after native completion must retain the same receipt for retry.
    {
        uint64_t incarnation=0;
        for(const auto& row:snap.threads)if(row.tid==snap.activeTid)incarnation=row.incarnation;
        const RegisterObservation observation{{snap.pauseIdentity(),true,false,false,true,false},snap.regs,snap.is32,incarnation};
        CHECK(tab.registerInspection_.begin(4,observation));
        std::snprintf(tab.registerInspection_.input(),tab.registerInspection_.inputCapacity(),"%s","\"preflight allocation test with a long string\"");
        const auto initialFaults=allocationFaults;
        bool escaped=false,admitted=false;allocationFailure=0;
        try { admitted=tab.submitRegisterEdit(ctx,snap); } catch(const std::bad_alloc&) { escaped=true; }
        allocationFailure=-1;
        CHECK(!escaped && !admitted && !tab.registerCommand_ && allocationFaults==initialFaults+1);
        CHECK(ctx.debug.snapshot().regs==oldRegisters);
        CHECK(tab.registerInspection_.begin(4,observation));
        const auto requested=oldRegisters.rax^UINT64_C(0x5678);
        std::snprintf(tab.registerInspection_.input(),tab.registerInspection_.inputCapacity(),"%llX",static_cast<unsigned long long>(requested));
        CHECK(tab.submitRegisterEdit(ctx,snap));
        const auto id=tab.registerCommand_?tab.registerCommand_->id:0;
        CHECK(id);
        const auto deadline=GetTickCount64()+5000;
        while(id && !ctx.debug.observe(id).terminal() && GetTickCount64()<deadline)Sleep(1);
        const auto terminal=ctx.debug.observe(id);
        CHECK(terminal.terminal() && terminal.outcome==DebugCommandOutcome::Succeeded && terminal.registerResult);
        const auto revision=tab.liveGen_;
        for(unsigned attempt=0;attempt<2;++attempt) {
            const auto beforeFault=allocationFaults;escaped=false;allocationFailure=0;
            try { tab.pumpRegisterCommand(ctx); } catch(const std::bad_alloc&) { escaped=true; }
            allocationFailure=-1;
            CHECK(!escaped && allocationFaults==beforeFault+1);
            CHECK(tab.registerCommand_ && tab.registerCommand_->id==id && tab.registerInspection_.row()==4);
            CHECK(tab.liveGen_==revision && ctx.debug.observe(id).registerResult==terminal.registerResult);
            CHECK(ctx.debug.snapshot().regs.rax==requested);
        }
        tab.pumpRegisterCommand(ctx);
        CHECK(!tab.registerCommand_ && tab.registerInspection_.row()==-1 && tab.liveGen_==revision+1);
        tab.pumpRegisterCommand(ctx);CHECK(tab.liveGen_==revision+1);
        CHECK(ds::test::WriteRegister(ctx.debug,ctx.debug.snapshot().pauseIdentity(),"rax",oldRegisters.rax));
        snap=ctx.debug.snapshot();CHECK(snap.regs==oldRegisters);
        std::printf("REGISTER_UI_ALLOCATION preflight=1 retained_terminal_retries=2 adopted_once=1\n");
    }
    const auto oldGeneration=tab.liveTextInspection_.scope().generation;
    ++tab.liveGen_;CHECK(inspect(LiveInspectionTextKind::Pointer,scratch));
    CHECK(tab.liveTextInspection_.scope().generation!=oldGeneration);
    const auto beforeProject=tab.liveTextInspection_.scope();CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"unrelated observation edit",{}},"fixture revision").applied());ctx.notifyDocumentProjectEdited();
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch));CHECK(!tab.liveTextInspection_.owns(beforeProject));
    const auto valid=snap;snap.sessionGeneration++;
    CHECK(!inspect(LiveInspectionTextKind::Pointer,scratch));snap=valid;
    snap.registersValid=false;CHECK(!inspect(LiveInspectionTextKind::Pointer,scratch));snap=valid;
    snap.cleanupOnly=true;CHECK(!inspect(LiveInspectionTextKind::Pointer,scratch));snap=valid;
    // Exercise the real asynchronous service with a deterministic worker backend.
    // A hash match alone must not authorize a stale module-incarnation map.
    const auto symbolResetGate=std::make_shared<FixtureSymbolResetGate>();
    tab.symbols_.~SymbolService();new(&tab.symbols_)SymbolService({},[symbolResetGate]{return std::make_unique<FixtureSymbols>(symbolResetGate);});
    tab.symbolContextValid_=false;tab.symAttached_=true;tab.symPid_=snap.pid;
    tab.ensureSymbolSession(ctx,true);CHECK(tab.symbolContextModulesExact_);
    const auto module=std::find_if(snap.modules.begin(),snap.modules.end(),[](const auto& m){return m.size && m.base && m.loadGeneration;});
    CHECK(module!=snap.modules.end());
    if(module!=snap.modules.end() && tab.symbolContextModulesExact_) {
        std::optional<std::string> hint;
        // Prepare a retained long diagnostic so stats() allocates while holding
        // the actual symbol mutex. This is a separate setup query, not a native
        // memory read and not a retry/extension of the original assertions below.
        SymbolRecord setupRecord;
        const auto setupDeadline=GetTickCount64()+5000;
        bool setupReady=false;
        while(GetTickCount64()<setupDeadline) {
            const auto state=tab.symbols_.stats();
            if(state.failures && !state.busy && !state.pending && !state.queued && state.lastError.size()>15){setupReady=true;break;}
            if(!state.failures)(void)tab.symbols_.lookupAddress(UINT64_MAX,setupRecord);
            Sleep(1);
        }
        CHECK(setupReady);
        bool refusedAdmissionObserved=false;
        for(unsigned attempt=0;setupReady && attempt<100 && !refusedAdmissionObserved;++attempt) {
            const auto before=tab.symbols_.stats();
            frame([&] {
                const auto owned=tab.liveInspectionScope(ctx,snap);
                if(!owned || !owned->owner.symbolGeneration)return; // explicit native/symbol try-lock unavailable
                std::atomic<bool> mutexEntered=false,mutexRelease=false;
                std::thread holder([&]{allocationEntered=&mutexEntered;allocationRelease=&mutexRelease;(void)tab.symbols_.stats();});
                const auto deadline=GetTickCount64()+5000;
                while(!mutexEntered.load() && GetTickCount64()<deadline)Sleep(1);
                const bool held=mutexEntered.load();CHECK(held);
                if(held) {
                    if(auto text=tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{module->base})) {
                        hint=std::string(*text);
                        CHECK(hint->find("fixture_symbol")==std::string::npos);
                        CHECK(tab.liveTextInspection_.enrichmentPending(tab.liveTextInspection_.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{module->base}));
                        CHECK(tab.liveTextInspection_.capturesThisFrame()==1);
                        const auto sameFrame=tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{module->base});
                        CHECK(sameFrame && *sameFrame==*hint && tab.liveTextInspection_.capturesThisFrame()==1 && tab.liveTextInspection_.enrichmentsThisFrame()==0);
                        refusedAdmissionObserved=true;
                    }
                }
                mutexRelease.store(true);holder.join();
            });
            if(refusedAdmissionObserved) {
                const auto after=tab.symbols_.stats();
                CHECK(after.requested==before.requested && after.pending==0 && after.queued==0);
                std::printf("SYMBOL_UI_CONTENDED_ADMISSION pending_without_queue=1 native_captures=1 same_frame_retry=0\n");
            }
        }
        CHECK(refusedAdmissionObserved);
        for(unsigned i=0;i<100;++i) {
            hint=inspect(LiveInspectionTextKind::Pointer,module->base);
            if(hint && hint->find("fixture_symbol")!=std::string::npos)break;
            Sleep(5);
        }
        CHECK(hint && hint->find("fixture_symbol")!=std::string::npos);
        const auto index=static_cast<size_t>(module-snap.modules.begin());
        const auto hash=tab.symbolContextModuleSig_;
        ++tab.symbolContextModuleOwners_[index].loadGeneration;++tab.liveGen_;
        hint=inspect(LiveInspectionTextKind::Pointer,module->base);
        CHECK(tab.symbolContextModuleSig_==hash && hint && hint->find("fixture_symbol")==std::string::npos);
        --tab.symbolContextModuleOwners_[index].loadGeneration;++tab.liveGen_;
        hint=inspect(LiveInspectionTextKind::Pointer,module->base);CHECK(hint && hint->find("fixture_symbol")!=std::string::npos);
        ++tab.symbolContextGeneration_;++tab.liveGen_;
        hint=inspect(LiveInspectionTextKind::Pointer,module->base);CHECK(hint && hint->find("fixture_symbol")==std::string::npos);
        --tab.symbolContextGeneration_;
    }
    // The diagnostic API really allocates with a retained long error. The new
    // identity API and hot cache path must remain usable with allocation armed.
    {
        // Quiesce prior symbol work, then park this Reset in the injected
        // backend, outside the service mutex. The known-stamp assertion below
        // now exercises allocation freedom without racing reset publication.
        tab.symbols_.cancelAndWaitIdle();
        symbolResetGate->armed.store(true);
        struct ReleaseReset {
            FixtureSymbolResetGate& gate;
            ~ReleaseReset(){gate.released.store(true);}
        } releaseReset{*symbolResetGate};
        tab.symbols_.useBinary(std::string(32769,'x'),0);
        const auto resetDeadline=GetTickCount64()+5000;
        while(!symbolResetGate->entered.load() && GetTickCount64()<resetDeadline)Sleep(1);
        CHECK(symbolResetGate->entered.load());
        CHECK(tab.symbols_.stats().lastError.size()>15);
        const auto faults=allocationFaults;
        allocationFailure=0;bool statsFailed=false;
        try { (void)tab.symbols_.stats(); } catch(const std::bad_alloc&) { statsFailed=true; }
        allocationFailure=-1;
        CHECK(statsFailed && allocationFaults==faults+1);
        allocationFailure=0;
        const auto stamp=tab.symbols_.identityStamp();
        const bool stampAllocated=allocationFailure!=0;
        allocationFailure=-1;
        CHECK(stamp.known() && !stampAllocated);
        std::printf("SYMBOL_UI_UNCONTENDED_STAMP reset_parked=1 known=1 allocation_free=1\n");
    }
    // Frame adoption can observe a new/busy symbol stamp, and the native
    // try-lock may explicitly refuse a view. Establish the exact hot owner in
    // this frame before arming; a refused read is never counted as a cache hit.
    bool allocationFreeHit=false;
    for(unsigned attempt=0;attempt<100 && !allocationFreeHit;++attempt) {
        frame([&]{
            const auto warm=tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch});
            if(!warm) { CHECK(tab.liveTextInspection_.diagnostic()[0]); return; }
            CHECK(warm=="\"Changed owned text\"");
            const auto hotScope=tab.liveTextInspection_.scope();
            allocationFailure=0;
            const auto cached=tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch});
            const bool hitAllocated=allocationFailure!=0;
            allocationFailure=-1;
            CHECK(!hitAllocated);
            if(cached) {
                CHECK(tab.liveTextInspection_.owns(hotScope) && cached=="\"Changed owned text\"");
                allocationFreeHit=tab.liveTextInspection_.owns(hotScope) && cached=="\"Changed owned text\"" && !hitAllocated;
            } else {
                CHECK(!tab.liveTextInspection_.owns(hotScope) && tab.liveTextInspection_.diagnostic()[0]);
            }
        });
        if(!allocationFreeHit)Sleep(2);
    }
    CHECK(allocationFreeHit);
    // Hold the real service mutex inside its diagnostic string allocation.
    // A renderer try-lock returns an explicitly unknown identity without waiting.
    std::atomic<bool> entered=false,released=false;
    std::thread holder([&]{allocationEntered=&entered;allocationRelease=&released;(void)tab.symbols_.stats();});
    const auto busyDeadline=GetTickCount64()+5000;
    while(!entered.load() && GetTickCount64()<busyDeadline)Sleep(1);
    CHECK(entered.load());
    if(entered.load()) {
        const auto unknown=tab.symbols_.identityStamp();CHECK(!unknown.known());
        const auto previousGeneration=tab.symbolContextGeneration_;
        tab.symbolContextGeneration_=0;tab.symbolContextValid_=true;tab.symbolContextModulesExact_=true;
        frame([&]{
            const auto hint=module==snap.modules.end() ? std::optional<std::string_view>{} :
                tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{module->base});
            CHECK(hint && hint->find("fixture_symbol")==std::string_view::npos);
            CHECK(tab.liveTextInspection_.owner().symbolGeneration==0 && tab.symbolContextGeneration_==0);
        });
        tab.symbolContextGeneration_=previousGeneration;
    }
    released.store(true);holder.join();
    CHECK(tab.symbols_.identityStamp().known());
    CHECK(inspect(LiveInspectionTextKind::Pointer,scratch)=="\"Changed owned text\"");
    // Cache hits add no captures; genuinely different rows stop at32.
    tab.liveTextInspection_.reset();
    frame([&]{for(unsigned i=0;i<64;++i) {
        const auto text=tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch+4096+i*128});
        CHECK(bool(text)==(i<32));
    }});
    CHECK(tab.liveTextInspection_.capturesThisFrame()==32 && *tab.liveTextInspection_.diagnostic());
    frame([&]{for(unsigned i=0;i<32;++i)CHECK(tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::Pointer,RuntimeVA{scratch+4096+i*128}));});
    CHECK(tab.liveTextInspection_.capturesThisFrame()==0);
    // The actual register rail consumes cached descriptions without extra
    // memory/symbol captures. It still verifies the frame's native context.
    frame([&]{tab.renderEvidenceInspectorContent(ctx);});
    CHECK(tab.liveTextInspection_.capturesThisFrame()==0);
    // The RIP-row helper shares the exact inspection owner and budget. Keep
    // direct 64-byte/24-character strings separate from pointer/name/one-hop hints.
    uint8_t partial[]={'P','a','r','t','i','a','l',0,'x'};
    CHECK(tab.registerStringHint(std::span<const uint8_t>(partial,7))==" \"Partial\"");
    CHECK(!tab.registerStringHint(std::span<const uint8_t>(partial,2)));
    uint8_t zeroBytes[64]{};
    CHECK(tab.registerStringHint(zeroBytes) && tab.registerStringHint(zeroBytes)->empty());
    CHECK(!tab.registerStringHint(std::span<const uint8_t>(zeroBytes,63)));
    CHECK(!tab.registerStringHint({}));
    uint8_t overlong[65]{};CHECK(!tab.registerStringHint(overlong));
    const char longText[]="0123456789abcdefghijklmnopqrstuv";
    write(scratch+768,longText,sizeof(longText));
    const Registers savedRegisters=ctx.debug.snapshot().regs;
    auto set=[&](const char* name,uint64_t value) {
        CHECK(ds::test::WriteRegister(ctx.debug,ctx.debug.snapshot().pauseIdentity(),name,value));
        snap=ctx.debug.snapshot();CHECK(waitMemorySettled(ctx.debug,snap.pauseIdentity(),snap));
    };
    set("rax",scratch);set("rcx",scratch+768);set("rbx",scratch+512);set("r8",0);
    Instruction hinted;hinted.address=snap.regs.rip;hinted.operands="RCX, [rax+rbx], rax, eax, rcx, r8d";
    char numericBuffer[512];std::snprintf(numericBuffer,sizeof(numericBuffer),
        "rcx=0x%llX  rax=0x%llX  rbx=0x%llX  eax=0x%llX  r8d=0x0",
        (unsigned long long)(scratch+768),(unsigned long long)scratch,(unsigned long long)(scratch+512),(unsigned long long)scratch);
    const std::string numeric=numericBuffer;
    std::string hints;tab.showRegHints_=true;tab.liveTextInspection_.reset();
    frame([&]{hints=tab.registerHints(ctx,snap,hinted);});
    char expectedBuffer[768];std::snprintf(expectedBuffer,sizeof(expectedBuffer),
        "rcx=0x%llX \"0123456789abcdefghijklmn\"  rax=0x%llX \"Changed owned text\"  rbx=0x%llX  eax=0x%llX \"Changed owned text\"  r8d=0x0",
        (unsigned long long)(scratch+768),(unsigned long long)scratch,(unsigned long long)(scratch+512),(unsigned long long)scratch);
    CHECK(hints==expectedBuffer && tab.liveTextInspection_.capturesThisFrame()==3);
    CHECK(hints.find("Indirect")==std::string::npos); // no second-hop read
    frame([&]{hints=tab.registerHints(ctx,snap,hinted);});
    CHECK(hints==expectedBuffer && tab.liveTextInspection_.capturesThisFrame()==0);
    const auto currentDocument=tab.documentId_;
    const auto priorDocumentScope=tab.liveTextInspection_.scope();
    tab.documentId_=DocumentId{currentDocument.value+1};
    frame([&]{CHECK(tab.registerHints(ctx,snap,hinted)==numeric);});
    CHECK(tab.liveTextInspection_.size()==0 && !tab.liveTextInspection_.owns(priorDocumentScope));
    tab.documentId_=currentDocument;
    tab.showRegHints_=false;
    frame([&]{CHECK(tab.registerHints(ctx,snap,hinted).empty());});
    CHECK(tab.liveTextInspection_.capturesThisFrame()==0);tab.showRegHints_=true;
    auto differentInstruction=hinted;++differentInstruction.address;
    frame([&]{CHECK(tab.registerHints(ctx,snap,differentInstruction).empty());});
    const auto currentSnapshot=snap;
    for(unsigned stale=0;stale<5;++stale) {
        snap=currentSnapshot;
        if(stale==0)++snap.sessionGeneration;
        if(stale==1)++snap.stopGeneration;
        if(stale==2)++snap.regs.rdx; // unchanged instruction and pointer registers
        if(stale==3)for(auto& thread:snap.threads)if(thread.tid==snap.pauseIdentity().tid)++thread.incarnation;
        if(stale==4)snap.memoryMutationPending=true;
        frame([&]{CHECK(tab.registerHints(ctx,snap,hinted)==numeric);});
        CHECK(tab.liveTextInspection_.size()==0);
    }
    snap=currentSnapshot;
    tab.liveTextInspection_.reset();
    frame([&]{
        for(unsigned i=0;i<32;++i)CHECK(tab.inspectLiveText(ctx,snap,LiveInspectionTextKind::RegisterString,RuntimeVA{scratch+4096+i*128}));
        CHECK(tab.registerHints(ctx,snap,hinted)==numeric);
        CHECK(tab.liveTextInspection_.capturesThisFrame()==32 && *tab.liveTextInspection_.diagnostic());
    });
    CHECK(inspect(LiveInspectionTextKind::RegisterString,scratch+2048)=="");
    CHECK(!inspect(LiveInspectionTextKind::RegisterString,0)); // valid address, unavailable bytes
    // Execute the actual enabled RIP-row renderer over controlled native bytes.
    // The contained target remains paused; these bytes are decoded, never executed.
    const uint8_t code[]={0x48,0x8b,0x04,0x19,0x90}; // mov rax,[rcx+rbx]
    write(scratch+32768,code,sizeof(code));set("rip",scratch+32768);
    tab.showRegBox_=false;tab.followLiveRip_=true;tab.liveBrowseValid_=false;tab.liveListing_.refresh();
    // The actual listing now captures/decodes through the bounded service. Wait
    // for the current RIP owner, then retain the original three render frames
    // and both text assertions. Readiness does not depend on the expected text.
    bool listingReady=false;
    const auto listingDeadline=GetTickCount64()+8000;
    while(GetTickCount64()<listingDeadline) {
        frame([&]{tab.renderLiveAssembly(ctx);});
        const auto window=tab.liveListing_.current();
        listingReady=window && window->intent.focus.value()==snap.regs.rip &&
            window->index.contains(snap.regs.rip) &&
            ctx.debug.inspectLiveListingObservation(window->scope.read)==LiveCodeObservationState::Current;
        if(listingReady)break;
        Sleep(1);
    }
    CHECK(listingReady);
    std::string rendered;
    for(unsigned i=0;i<3;++i)frame([&]{
        ImGui::LogToBuffer();tab.renderLiveAssembly(ctx);rendered=GImGui->LogBuffer.c_str();ImGui::LogFinish();
    });
    CHECK(rendered.find("Changed owned text")!=std::string::npos);
    CHECK(rendered.find("0123456789abcdefghijklmn")!=std::string::npos);
    tab.showRegHints_=false;
    frame([&]{ImGui::LogToBuffer();tab.renderLiveAssembly(ctx);rendered=GImGui->LogBuffer.c_str();ImGui::LogFinish();});
    CHECK(rendered.find("Changed owned text")==std::string::npos);
    set("rax",savedRegisters.rax);set("rcx",savedRegisters.rcx);set("rbx",savedRegisters.rbx);set("r8",savedRegisters.r8);set("rip",savedRegisters.rip);
    ds::test::FreeFixtureMemory(ctx.debug, scratch);ctx.debug.detach();
    CHECK(!inspect(LiveInspectionTextKind::Pointer,scratch));
    tab.frameSnap_=nullptr;
}
int main(int argc,char**argv) {
    char child[4]{};if(GetEnvironmentVariableA("DS_LIVE_TEXT_CHILD",child,sizeof(child))){Sleep(30000);return 0;}
    if(argc!=2)return 2;
    ImGui::CreateContext();auto& io=ImGui::GetIO();io.IniFilename=nullptr;io.LogFilename=nullptr;io.DeltaTime=1.0f/60;
    io.Fonts->AddFontDefault();unsigned char* pixels=nullptr;int w=0,h=0;io.Fonts->GetTexDataAsRGBA32(&pixels,&w,&h);
    theme::ApplyTheme();
    try{ds::LiveTextInspectionUiTestAccess::exercise(argv[1]);}catch(const std::exception& e){std::printf("EXCEPTION %s\n",e.what());++failures;}
    ImGui::DestroyContext();std::printf("live_text_inspection_ui_test: %d failures\n",failures);return failures?1:0;
}
