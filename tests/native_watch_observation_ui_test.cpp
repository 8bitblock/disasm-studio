#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
#include "fixtures/memory_command_fixture.h"
#include "App.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <fstream>
#include <cstdio>
#include <functional>
#include <cstring>
#include <cstdlib>
#include <new>
#include "Tabs/BinaryViewTab.h"
#include "Ui/Theme.h"
#include <windows.h>
using namespace ds;
static thread_local long allocationFailure=-1;
void* operator new(size_t size) {
    if(allocationFailure==0){allocationFailure=-1;throw std::bad_alloc();}
    if(allocationFailure>0)--allocationFailure;
    if(void* result=std::malloc(size?size:1))return result;
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept{std::free(value);}
void operator delete(void* value,size_t) noexcept{std::free(value);}
static int failures=0;
#define CHECK(x) do{if(!(x)){std::printf("FAIL %d: %s\n",__LINE__,#x);++failures;}}while(0)
static void frame(const std::function<void()>& body) {
    ImGui::GetIO().DisplaySize={1280,800};ImGui::NewFrame();
    ImGui::SetNextWindowPos({0,0});ImGui::SetNextWindowSize({1000,230});
    ImGui::Begin("Native Watch fixture",nullptr,ImGuiWindowFlags_NoSavedSettings);
    body();ImGui::End();ImGui::Render();
}
static bool waitPause(Debugger& debugger) {
    const auto deadline=GetTickCount64()+8000;
    while(GetTickCount64()<deadline){const auto snap=debugger.snapshot();
        if(snap.pauseIdentity().valid())return true;
        if(snap.state==DbgState::Terminated)return false;Sleep(5);}
    return false;
}
static bool settled(Debugger& debugger,DebugPauseIdentity expected,DbgSnapshot& snap) {
    const auto deadline=GetTickCount64()+5000;
    while(GetTickCount64()<deadline){const auto memory=debugger.memoryObservationForPause(expected);
        if(memory.valid&&!memory.pending){auto next=debugger.snapshot();
            if(next.pauseIdentity()!=expected)return false;
            if(!next.memoryMutationPending&&next.memoryObservationRevision==memory.revision){snap=std::move(next);return true;}}
        Sleep(2);}
    return false;
}
static std::string dereference(uint64_t address) {char text[40];std::snprintf(text,sizeof(text),"[0x%llX]",(unsigned long long)address);return text;}
namespace ds { struct NativeWatchObservationUiTestAccess { static void exercise(const char*); }; }
void ds::NativeWatchObservationUiTestAccess::exercise(const char* output) {
    const auto path=std::string(output)+"/watch.raw";
    {std::ofstream file(path,std::ios::binary);file.put('\x90');}
    AppContext ctx;CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));bool loaded=false;
    for(unsigned i=0;i<1000;++i){auto result=ctx.pollBinaryLoad();if(result.completed){loaded=result.success;break;}Sleep(2);}
    CHECK(loaded&&ctx.applyPendingDocumentCommand().success);if(!loaded)return;
    ctx.staticAnalysis().cancelAndWaitIdle();BinaryViewTab tab(ctx.staticDocumentId());tab.synchronizeDocumentImage(ctx);
    if(!tab.projectLoaded_)tab.loadProjectState(ctx);
    char executable[MAX_PATH]{};CHECK(GetModuleFileNameA(nullptr,executable,MAX_PATH));
    CHECK(SetEnvironmentVariableA("DS_NATIVE_WATCH_CHILD","1"));std::string error;
    const bool launched=ctx.debug.launchAndAttach(executable,error,true,true);SetEnvironmentVariableA("DS_NATIVE_WATCH_CHILD",nullptr);
    CHECK(launched);if(!launched){std::printf("Launch: %s\n",error.c_str());return;}
    CHECK(waitPause(ctx.debug));auto snap=ctx.debug.snapshot();CHECK(snap.containedJob&&snap.pauseIdentity().valid());
    if(!snap.pauseIdentity().valid())return;
    tab.frameSnap_=&snap;const auto initial=snap;const auto target=snap.pauseIdentity().target;
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",0x11223344deadbeefull));
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"r8",0xaabbccdd12345678ull));snap=ctx.debug.snapshot();
    const auto scratch=ds::test::AllocateFixtureMemory(ctx.debug, 65536);CHECK(scratch);if(!scratch)return;
    std::vector<uint8_t> bytes(65536,0);uint64_t number=0x8877665544332211ull;std::memcpy(bytes.data(),&number,8);
    for(unsigned i=0;i<512;++i){uint64_t value=0x5555000000000000ull+i;std::memcpy(bytes.data()+8192+i*8,&value,8);}
    auto write=[&](uint64_t address,const void* data,size_t count){CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(ctx.debug, ds::test::MemoryAuthority(ctx.debug.snapshot(), {target.pid, target.sessionGeneration}), RuntimeVA{address}, data, count)));};
    write(scratch,bytes.data(),bytes.size());CHECK(settled(ctx.debug,snap.pauseIdentity(),snap));
    HANDLE process=OpenProcess(PROCESS_VM_OPERATION|PROCESS_QUERY_INFORMATION,FALSE,target.pid);CHECK(process!=nullptr);
    DWORD originalProtection=0;CHECK(process&&VirtualProtectEx(process,reinterpret_cast<void*>(scratch+4096),4096,PAGE_NOACCESS,&originalProtection));
    for(const auto* expression: {"rax","eax","ax","al","ah","r8d","[]","xmm0"})CHECK(tab.appendWatchExpression(ctx,expression));
    for(auto address:{scratch,scratch+8,scratch+4092,uint64_t{0}})CHECK(tab.appendWatchExpression(ctx,dereference(address)));
    CHECK(tab.watches_.size()==12&&ctx.staticProject().watches==tab.watches_);
    auto observe=[&](size_t row){NativeWatchValue value;frame([&]{if(auto scope=tab.watchObservationScope(ctx,snap))value=tab.watchValueForRow(ctx,*scope,row);});return value;};
    const uint64_t expected[]={0x11223344deadbeefull,0xdeadbeef,0xbeef,0xef,0xbe,0x12345678};
    const unsigned widths[]={64,32,16,8,8,32};
    for(size_t i=0;i<std::size(expected);++i){const auto value=observe(i);CHECK(value.known()&&value.value==expected[i]&&value.width==widths[i]);}
    CHECK(observe(1).signedValue()==-559038737&&observe(4).signedValue()==-66);
    CHECK(observe(6).state==WatchValueState::ParseError&&observe(7).state==WatchValueState::UnsupportedRegister);
    CHECK(observe(8).known()&&observe(8).value==number);CHECK(observe(9).known()&&observe(9).value==0);
    CHECK(!observe(10).known()&&!observe(11).known()); // partial pointer and unavailable valid VA0 remain unknown
    // Same-frame cache hits must retire after a real byte write or scalar edit,
    // even when native pause, RIP and Binary View's display generation stay put.
    frame([&]{const auto scope=tab.watchObservationScope(ctx,snap);CHECK(scope);if(!scope)return;
        CHECK(tab.watchValueForRow(ctx,*scope,8).known());number^=0x55;write(scratch,&number,8);
        CHECK(tab.watchValueForRow(ctx,*scope,8).state==WatchValueState::Stale&&tab.watchObservations_.resultCount()==0);});
    CHECK(settled(ctx.debug,snap.pauseIdentity(),snap));CHECK(observe(8).value==number);
    const auto beforeRegister=snap;
    frame([&]{const auto scope=tab.watchObservationScope(ctx,snap);CHECK(scope);if(!scope)return;
        CHECK(tab.watchValueForRow(ctx,*scope,0).known());
        CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",0x99aabbcc12345678ull));
        CHECK(!tab.watchValueForRow(ctx,*scope,0).known()&&tab.watchObservations_.resultCount()==0);});
    CHECK(settled(ctx.debug,beforeRegister.pauseIdentity(),snap));CHECK(snap.pauseIdentity()==beforeRegister.pauseIdentity());
    CHECK(snap.memoryObservationRevision!=beforeRegister.memoryObservationRevision&&observe(1).value==0x12345678);
    const auto valid=snap;
    ++snap.sessionGeneration;CHECK(!observe(0).known());snap=valid;
    ++snap.activeTid;CHECK(!observe(0).known());snap=valid;
    ++snap.stopGeneration;CHECK(!observe(0).known());snap=valid;
    ++snap.regs.rbx;CHECK(!observe(0).known());snap=valid;
    snap.registersValid=false;CHECK(!observe(0).known());snap=valid;
    snap.memoryMutationPending=true;CHECK(!observe(0).known());snap=valid;
    CHECK(observe(0).known());
    frame([&]{const auto scope=tab.watchObservationScope(ctx,snap);CHECK(scope);if(!scope)return;
        CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"unrelated observation edit",{}},"fixture revision").applied());ctx.notifyDocumentProjectEdited();CHECK(!tab.watchValueForRow(ctx,*scope,0).known());});
    CHECK(tab.syncWatchExpressions(ctx)&&observe(0).known());
    // Binding refusal cannot erase invalid saved intent or disable its removal.
    tab.watchObservations_.reset();
    frame([&]{allocationFailure=0;const auto scope=tab.watchObservationScope(ctx,snap);const bool refused=allocationFailure==-1;allocationFailure=-1;CHECK(!scope&&refused);});
    CHECK(tab.watches_[6]=="[]"&&ctx.staticProject().watches[6]=="[]");
    CHECK(tab.removeWatchExpression(ctx,6)&&tab.watches_.size()==11&&ctx.staticProject().watches==tab.watches_);
    CHECK(observe(0).known());
    // The production table uses the clipper: hundreds of saved rows do not
    // consume native reads until their actual viewport becomes visible.
    for(unsigned i=0;i<512;++i)CHECK(tab.appendWatchExpression(ctx,dereference(scratch+8192+i*8)));
    tab.watchObservations_.reset();
    ImGuiID tableId=0;
    auto tableFrame=[&]{frame([&]{tableId=ImGui::GetID("watches");tab.renderNativeWatchRows(ctx,snap,1.0f);});};
    tableFrame();tableFrame();
    CHECK(tab.watchObservations_.resultCount()>0&&tab.watchObservations_.resultCount()<64);
    CHECK(tab.watchObservations_.readsThisFrame()<=32&&tab.watchObservations_.nativeChecksThisFrame()<=129);
    auto* table=ImGui::GetCurrentContext()->Tables.GetByKey(tableId);
    CHECK(table&&table->InnerWindow&&table->InnerWindow->ScrollMax.y>1000);
    if(table&&table->InnerWindow){ImGui::SetScrollY(table->InnerWindow,table->InnerWindow->ScrollMax.y);tableFrame();tableFrame();}
    CHECK(tab.watchObservations_.results_.contains(tab.watches_.size()-1));
    if(const auto last=tab.watchObservations_.results_.find(tab.watches_.size()-1);last!=tab.watchObservations_.results_.end())
        CHECK(last->second.value.known()&&last->second.value.value==0x55550000000001ffull);
    CHECK(tab.watchObservations_.resultCount()<64&&tab.watchObservations_.readsThisFrame()<=32);
    // Lower the native read budget to exercise explicit deferral and progress
    // through the same real table, without changing any saved rows.
    tab.watchObservations_=NativeWatchObservation({.readsPerFrame=2});tableFrame();
    CHECK(tab.watchObservations_.readsThisFrame()==2&&*tab.watchObservations_.diagnostic());
    const auto firstCount=tab.watchObservations_.resultCount();tableFrame();
    CHECK(tab.watchObservations_.resultCount()>firstCount&&tab.watchObservations_.readsThisFrame()<=2);
    CHECK(ctx.staticProject().watches==tab.watches_);
    DWORD ignored=0;if(process){CHECK(VirtualProtectEx(process,reinterpret_cast<void*>(scratch+4096),4096,originalProtection,&ignored));CloseHandle(process);}
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",initial.regs.rax));
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"r8",initial.regs.r8));
    ds::test::FreeFixtureMemory(ctx.debug, scratch);ctx.debug.detach();CHECK(!observe(0).known());
    tab.frameSnap_=nullptr;
}
int main(int argc,char** argv) {
    char child[4]{};if(GetEnvironmentVariableA("DS_NATIVE_WATCH_CHILD",child,sizeof(child))){Sleep(30000);return 0;}
    if(argc!=2)return 2;
    ImGui::CreateContext();auto& io=ImGui::GetIO();io.IniFilename=nullptr;io.LogFilename=nullptr;io.DeltaTime=1.0f/60;
    io.Fonts->AddFontDefault();unsigned char* pixels=nullptr;int width=0,height=0;io.Fonts->GetTexDataAsRGBA32(&pixels,&width,&height);theme::ApplyTheme();
    try{ds::NativeWatchObservationUiTestAccess::exercise(argv[1]);}catch(const std::exception& error){std::printf("EXCEPTION %s\n",error.what());++failures;}
    ImGui::DestroyContext();std::printf("native_watch_observation_ui_test: %d failures\n",failures);return failures?1:0;
}
