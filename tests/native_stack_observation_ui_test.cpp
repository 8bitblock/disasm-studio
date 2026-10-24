#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
#include "fixtures/memory_command_fixture.h"
#include "fixtures/native_action_fixture.h"
#include "App.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <new>
#include <cstdlib>
#include "Tabs/BinaryViewTab.h"
#include "Ui/Theme.h"
#include "Ui/Fonts.h"
#include "ui_capture.h"
#include <windows.h>
using namespace ds;
static int failures=0;
#define CHECK(x) do{if(!(x)){std::printf("FAIL %d: %s\n",__LINE__,#x);++failures;}}while(0)
static thread_local bool refuseAllocation=false;
static std::string fixtureClipboard;
void* operator new(size_t n){if(refuseAllocation)throw std::bad_alloc();if(auto p=std::malloc(n?n:1))return p;throw std::bad_alloc();}
void operator delete(void* p)noexcept{std::free(p);}void operator delete(void* p,size_t)noexcept{std::free(p);}
static void frame(const std::function<void()>& body,float height=260){
    auto& io=ImGui::GetIO();io.DisplaySize={1280,800};ImGui::NewFrame();ImGui::SetNextWindowPos({0,0});ImGui::SetNextWindowSize({1050,height});
    ImGui::Begin("Native stack fixture",nullptr,ImGuiWindowFlags_NoSavedSettings);body();ImGui::End();ImGui::Render();}
static bool pause(Debugger& debugger){const auto until=GetTickCount64()+8000;while(GetTickCount64()<until){auto s=debugger.snapshot();
    if(s.pauseIdentity().valid())return true;if(s.state==DbgState::Terminated)return false;Sleep(2);}return false;}
static bool settled(Debugger& debugger,DebugPauseIdentity expected,DbgSnapshot& snapshot){const auto until=GetTickCount64()+5000;
    while(GetTickCount64()<until){const auto memory=debugger.memoryObservationForPause(expected);if(memory.valid&&!memory.pending){auto s=debugger.snapshot();
        if(s.pauseIdentity()!=expected)return false;if(!s.memoryMutationPending&&s.memoryObservationRevision==memory.revision){snapshot=std::move(s);return true;}}Sleep(2);}return false;}
namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static void reporting(Debugger& debugger,DebugPauseIdentity pause) {
        PausedRegisterSnapshot original;CHECK(debugger.readPausedRegistersForPause(pause,original)&&original.thread.valid());
        if(!original.thread.valid())return;
        {std::lock_guard lock(debugger.mtx_);for(auto& row:debugger.threadHandles_)if(row.first==pause.tid)row.incarnation=0;}
        PausedRegisterSnapshot unknown;CHECK(debugger.readPausedRegistersForPause(pause,unknown)&&!unknown.thread.valid());
        {std::lock_guard lock(debugger.mtx_);for(auto& row:debugger.threadHandles_)if(row.first==pause.tid)row.incarnation=original.thread.incarnation+1;}
        PausedRegisterSnapshot reused;CHECK(debugger.readPausedRegistersForPause(pause,reused)&&reused.thread.valid()&&reused.thread!=original.thread&&reused.pause==original.pause);
        {std::lock_guard lock(debugger.mtx_);for(auto& row:debugger.threadHandles_)if(row.first==pause.tid)row.incarnation=original.thread.incarnation;}
        // A missing record must clear output and fail; a retained pause/TID is
        // not enough to fabricate the native incarnation or a thread handle.
        decltype(debugger.threadHandles_) retired;
        {std::lock_guard lock(debugger.mtx_);retired.swap(debugger.threadHandles_);}
        PausedRegisterSnapshot absent=original;const auto result=debugger.readPausedRegistersForPause(pause,absent);
        {std::lock_guard lock(debugger.mtx_);retired.swap(debugger.threadHandles_);}
        CHECK(!result&&result.error==DebugCommandError::ThreadUnavailable&&!absent.thread.valid()&&!absent.pause.valid());
        const auto unavailable=debugger.snapshot();
        CHECK(!unavailable.registersValid&&!unavailable.registerObservationRevision&&!unavailable.pauseIdentity().valid());
        // Restoring a handle does not recreate a captured native context. Use
        // the public recovery path and await its checked terminal receipt.
        CHECK(test::SelectThreadFixture(debugger,pause.target,pause.tid));
        const auto recovered=debugger.snapshot();
        CHECK(recovered.registersValid&&recovered.registerObservationRevision&&recovered.pauseIdentity().valid());
        CHECK(recovered.pauseIdentity().target.pid==pause.target.pid&&
            recovered.sessionGeneration==pause.target.sessionGeneration&&
            recovered.activeTid==pause.tid&&recovered.stopGeneration!=pause.stopGeneration);
    }
};
}
namespace ds { struct StackObservationUiTestAccess { static void exercise(const char* output); }; }
void ds::StackObservationUiTestAccess::exercise(const char* output){
    const auto capture=[&](const char* name){std::string error;const auto path=std::filesystem::path(output)/(std::string(name)+".bmp");
        const bool saved=test::captureUiFrame(path,&error);CHECK(saved);std::printf("Stack UI capture %s: %s\n",name,saved?path.string().c_str():error.c_str());};
    const auto path=std::string(output)+"/stack.raw";{std::ofstream file(path,std::ios::binary);file.put('\x90');}
    AppContext ctx;CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));bool loaded=false;
    for(unsigned i=0;i<1000;++i){auto result=ctx.pollBinaryLoad();if(result.completed){loaded=result.success;break;}Sleep(2);}
    CHECK(loaded&&ctx.applyPendingDocumentCommand().success);if(!loaded)return;ctx.staticAnalysis().cancelAndWaitIdle();
    BinaryViewTab tab(ctx.staticDocumentId());tab.synchronizeDocumentImage(ctx);if(!tab.projectLoaded_)tab.loadProjectState(ctx);
    char exe[MAX_PATH]{};CHECK(GetModuleFileNameA(nullptr,exe,MAX_PATH));CHECK(SetEnvironmentVariableA("DS_NATIVE_STACK_CHILD","1"));std::string error;
    const bool attached=ctx.debug.launchAndAttach(exe,error,true,true);SetEnvironmentVariableA("DS_NATIVE_STACK_CHILD",nullptr);
    CHECK(attached);if(!attached){std::printf("Launch: %s\n",error.c_str());return;}CHECK(pause(ctx.debug));
    auto snap=ctx.debug.snapshot();CHECK(snap.containedJob&&snap.pauseIdentity().valid());if(!snap.pauseIdentity().valid())return;
    const auto initial=snap;const auto target=snap.pauseIdentity().target;tab.frameSnap_=&snap;
    const auto allocation=ds::test::AllocateFixtureMemory(ctx.debug, 65536);CHECK(allocation);if(!allocation)return;
    // allocRemote returns executable storage. Model a real data stack so the
    // checked stack editor need not request code/protection mutation authority.
    HANDLE process=OpenProcess(PROCESS_VM_OPERATION|PROCESS_VM_WRITE|PROCESS_QUERY_INFORMATION,FALSE,target.pid);CHECK(process);DWORD allocationProtection=0;
    CHECK(process&&VirtualProtectEx(process,reinterpret_cast<void*>(allocation),65536,PAGE_READWRITE,&allocationProtection));
    MEMORY_BASIC_INFORMATION stackPage{};CHECK(process&&VirtualQueryEx(process,reinterpret_cast<void*>(allocation),&stackPage,sizeof(stackPage))==sizeof(stackPage)&&stackPage.Protect==PAGE_READWRITE);
    uint64_t slots[128]{};for(size_t i=1;i<128;++i)slots[i]=0x5555000000000000ull+i;
    auto write=[&](uint64_t address,const void* data,size_t bytes){const auto result=ds::test::CompleteMemoryWrite(ctx.debug,
        ds::test::MemoryAuthority(ctx.debug.snapshot(),target),RuntimeVA{address},data,bytes);CHECK(ds::test::MemoryCommitted(result));};
    write(allocation,slots,sizeof(slots));CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rsp",allocation));CHECK(settled(ctx.debug,snap.pauseIdentity(),snap));
    auto observe=[&](size_t row){NativeStackValue result;for(unsigned retry=0;retry<100;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s)result=tab.stackValueForRow(ctx,*s,row);});
        if(result.known()||result.state==NativeStackState::Partial)break;Sleep(2);}return result;};
    CHECK(observe(0).known()&&observe(0).value==0&&observe(1).value==slots[1]);
    // Exercise the real compact register rail, sharing the controller used by
    // the two larger stack surfaces. Capture only our fixture clipboard.
    auto& platform=ImGui::GetPlatformIO();const auto priorClipboard=platform.Platform_SetClipboardTextFn;
    platform.Platform_SetClipboardTextFn=[](ImGuiContext*,const char* text){fixtureClipboard=text;};
    std::string compactText;ImRect compactFirst;ImGuiWindow* compactWindow=nullptr;
    auto compact=[&](bool locate=false){frame([&]{
        ImGui::BeginChild("compact-register-stack",{440*theme::UiScale(),730});compactWindow=ImGui::GetCurrentWindow();
        ImGui::LogToBuffer();tab.renderRegisterBox(ctx,snap);compactText=GImGui->LogBuffer.c_str();ImGui::LogFinish();
        if(locate){compactFirst=GImGui->LastItemData.Rect;ui::PushMono();const float step=ImGui::GetTextLineHeightWithSpacing();ui::PopMono();
            compactFirst.Min.y-=11*step;compactFirst.Max.y-=11*step;}
        ImGui::EndChild();},780);};
    auto warmCompact=[&]{for(unsigned i=0;i<4;++i){compact();if(compactWindow)ImGui::SetScrollY(compactWindow,compactWindow->ScrollMax.y);}compact(true);};
    auto mouse=[&](ImVec2 at,int button){ImGui::GetIO().AddMousePosEvent(at.x,at.y);compact();
        ImGui::GetIO().AddMouseButtonEvent(button,true);compact();ImGui::GetIO().AddMouseButtonEvent(button,false);compact();};
    auto rowPoint=[&]{return ImVec2(compactFirst.Min.x+12,(compactFirst.Min.y+compactFirst.Max.y)*.5f);};
    auto menuPoint=[&](unsigned row){CHECK(!GImGui->OpenPopupStack.empty());
        auto* window=GImGui->OpenPopupStack.empty()?nullptr:GImGui->OpenPopupStack.back().Window;CHECK(window);
        return window?ImVec2(window->Pos.x+25,window->DC.CursorStartPos.y+(row+.5f)*ImGui::GetTextLineHeightWithSpacing()):ImVec2(-1,-1);};
    tab.stackObservations_.reset();warmCompact();char zeroLine[64]{};
    std::snprintf(zeroLine,sizeof(zeroLine),"%04llX %016llX",static_cast<unsigned long long>(allocation&0xffff),0ull);
    CHECK(compactText.find(zeroLine)!=std::string::npos&&tab.stackObservations_.retainedCount()==12);
    CHECK(tab.stackObservations_.readsThisFrame()<=32&&tab.stackObservations_.fullChecksThisFrame()<=65);capture("compact-register-stack-100");
    tab.cursorVA_=0x123;mouse(rowPoint(),ImGuiMouseButton_Left);CHECK(tab.cursorLive_&&tab.cursorVA_==0);
    // Opening a context menu retains the shown value and exact owner. A new
    // register observation cannot lend authority to that already-open menu.
    warmCompact();mouse(rowPoint(),ImGuiMouseButton_Right);CHECK(tab.stackMenu_&&tab.stackMenu_->original==0&&tab.stackMenu_->address.value()==allocation);
    const auto opening=tab.stackMenu_;CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",snap.regs.rax^1));CHECK(settled(ctx.debug,snap.pauseIdentity(),snap));
    compact();CHECK(compactText.find("Stack slot changed; reopen menu to follow.")!=std::string::npos);
    tab.cursorVA_=0x456;mouse(menuPoint(0),ImGuiMouseButton_Left);CHECK(tab.cursorVA_==0x456&&tab.stackMenu_&&opening&&tab.stackMenu_->scope.generation==opening->scope.generation);
    mouse(menuPoint(1),ImGuiMouseButton_Left);CHECK(fixtureClipboard=="0x0");
    // An external change on our owned data page does not update the debugger's
    // observation revision. Follow must still reread and refuse the old slot.
    ImGui::ClosePopupsOverWindow(nullptr,false);warmCompact();mouse(rowPoint(),ImGuiMouseButton_Right);
    const uint64_t outside=0x10203040;SIZE_T written=0;CHECK(WriteProcessMemory(process,reinterpret_cast<void*>(allocation),&outside,8,&written)&&written==8);
    tab.cursorVA_=0x789;mouse(menuPoint(0),ImGuiMouseButton_Left);CHECK(tab.cursorVA_==0x789);
    CHECK(*tab.stackObservations_.diagnostic());write(allocation,slots,8);CHECK(settled(ctx.debug,snap.pauseIdentity(),snap));
    ImGui::ClosePopupsOverWindow(nullptr,false);warmCompact();mouse(rowPoint(),ImGuiMouseButton_Right);mouse(menuPoint(2),ImGuiMouseButton_Left);
    char copiedAddress[40]{};std::snprintf(copiedAddress,sizeof(copiedAddress),"0x%llX",static_cast<unsigned long long>(allocation));CHECK(fixtureClipboard==copiedAddress);
    platform.Platform_SetClipboardTextFn=priorClipboard;
    PausedRegisterSnapshot native;CHECK(ctx.debug.readPausedRegistersForPause(snap.pauseIdentity(),native));
    auto thread=std::find_if(snap.threads.begin(),snap.threads.end(),[&](const auto& t){return t.tid==snap.activeTid;});
    CHECK(thread!=snap.threads.end()&&native.thread.valid());if(thread!=snap.threads.end())CHECK(native.thread==thread->identity(target));
    auto staleRead=snap.pauseIdentity();++staleRead.stopGeneration;
    CHECK(ctx.debug.readPausedRegistersForPause(staleRead,native).error==DebugCommandError::StopChanged&&!native.thread.valid());
    CHECK(ctx.debug.readPausedRegistersForPause(snap.pauseIdentity(),native)&&native.thread.valid());
    if(thread!=snap.threads.end())CHECK(native.thread==thread->identity(target));
    debugger_detail::LifecycleTestAccess::reporting(ctx.debug,snap.pauseIdentity());
    snap=ctx.debug.snapshot();CHECK(snap.pauseIdentity().valid());
    bool hot=false;for(unsigned retry=0;retry<100&&!hot;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(!s)return;
        if(!tab.stackValueForRow(ctx,*s,0).known())return;refuseAllocation=true;const auto cached=tab.stackValueForRow(ctx,*s,0);refuseAllocation=false;hot=cached.known()&&cached.value==0;});Sleep(1);}CHECK(hot);
    bool zeroFollow=false;for(unsigned retry=0;retry<100&&!zeroFollow;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(!s)return;
        if(tab.stackValueForRow(ctx,*s,0).known())zeroFollow=tab.followStackRow(ctx,*s,0);});Sleep(1);}CHECK(zeroFollow&&tab.cursorLive_&&tab.cursorVA_==0);
    const auto old=snap;bool scalarTested=false;
    for(unsigned retry=0;retry<100&&!scalarTested;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(!s||!tab.stackValueForRow(ctx,*s,1).known())return;
        CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",snap.regs.rax^1));scalarTested=true;
        CHECK(!tab.stackValueForRow(ctx,*s,1).known()&&!tab.followStackRow(ctx,*s,1)&&!tab.beginStackEdit(ctx,*s,1));});Sleep(1);}CHECK(scalarTested);
    CHECK(settled(ctx.debug,old.pauseIdentity(),snap));CHECK(observe(1).known());
    bool writeTested=false;for(unsigned retry=0;retry<100&&!writeTested;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(!s||!tab.stackValueForRow(ctx,*s,1).known())return;
        const uint64_t changed=0x1122334455667788;write(allocation+8,&changed,8);writeTested=true;
        CHECK(!tab.stackValueForRow(ctx,*s,1).known()&&!tab.followStackRow(ctx,*s,1)&&!tab.beginStackEdit(ctx,*s,1));});Sleep(1);}CHECK(writeTested);
    CHECK(settled(ctx.debug,old.pauseIdentity(),snap));CHECK(observe(1).value==0x1122334455667788);
    const auto exact=snap;
    for(unsigned variation=0;variation<6;++variation){snap=exact;
        if(variation==0)++snap.activeTid;if(variation==1)++snap.stopGeneration;if(variation==2)++snap.regs.rbx;
        if(variation==3)snap.memoryMutationPending=true;
        if(variation>=4)for(auto& t:snap.threads)if(t.tid==snap.activeTid)t.incarnation=variation==4?0:t.incarnation+1;
        frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s){CHECK(!tab.stackValueForRow(ctx,*s,0).known());CHECK(!tab.followStackRow(ctx,*s,0)&&!tab.beginStackEdit(ctx,*s,0));}});
    }snap=exact;CHECK(observe(0).known());
    // Complete slot writes keep their asynchronous receipt even if display
    // observations are retired by the write's own revision or a cache reset.
    bool submitted=false;DebugCommandId command=0;
    for(unsigned retry=0;retry<100&&!submitted;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(!s||!tab.stackValueForRow(ctx,*s,0).known())return;
        if(!tab.beginStackEdit(ctx,*s,0))return;std::snprintf(tab.stackEditBuf_,sizeof(tab.stackEditBuf_),"ABCDEF");
        submitted=tab.submitStackEdit(ctx,snap);if(submitted){command=tab.stackWrite_->command;tab.stackObservations_.reset();CHECK(tab.stackWrite_);}});Sleep(1);}CHECK(submitted&&command);
    for(unsigned retry=0;retry<1000&&tab.stackWrite_;++retry){snap=ctx.debug.snapshot();tab.pumpStackWrite(snap);Sleep(2);}
    if(tab.stackWrite_||tab.stackWriteStatus_!="Stack write verified."){auto r=ctx.debug.observe(command);std::printf("WRITE DIAG pending=%d status=%s phase=%d outcome=%d effect=%d error=%d\n",bool(tab.stackWrite_),tab.stackWriteStatus_.c_str(),int(r.phase),int(r.outcome),int(r.effect),int(r.error));}
    CHECK(!tab.stackWrite_&&tab.stackWriteStatus_=="Stack write verified.");CHECK(settled(ctx.debug,old.pauseIdentity(),snap));CHECK(observe(0).value==0xabcdef);
    bool draft=false;for(unsigned retry=0;retry<100&&!draft;++retry){frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s&&tab.stackValueForRow(ctx,*s,0).known())draft=tab.beginStackEdit(ctx,*s,0);});Sleep(1);}CHECK(draft);
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",snap.regs.rax^1));
    frame([&]{CHECK(!tab.submitStackEdit(ctx,snap)&&!tab.stackWrite_);});CHECK(settled(ctx.debug,old.pauseIdentity(),snap));tab.pumpStackWrite(snap);CHECK(!tab.stackEdit_);
    DWORD protection=0;
    CHECK(process&&VirtualProtectEx(process,reinterpret_cast<void*>(allocation+4096),4096,PAGE_NOACCESS,&protection));
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rsp",allocation+4093));CHECK(settled(ctx.debug,old.pauseIdentity(),snap));
    const auto partial=observe(0);CHECK(!partial.known()&&partial.value==0&&partial.bytesRead<8);
    compact();char partialLine[40]{};std::snprintf(partialLine,sizeof(partialLine),"%04llX  ????",static_cast<unsigned long long>((allocation+4093)&0xffff));
    CHECK(compactText.find(partialLine)!=std::string::npos&&compactText.find(zeroLine)==std::string::npos);
    frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s)CHECK(!tab.followStackRow(ctx,*s,0)&&!tab.beginStackEdit(ctx,*s,0));});
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rsp",allocation));CHECK(settled(ctx.debug,old.pauseIdentity(),snap));
    CHECK(observe(23).known());bool editingLast=false;
    frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s)editingLast=tab.beginStackEdit(ctx,*s,23);});CHECK(editingLast);
    // ImGui applies requested keyboard focus and scroll during its next frame.
    for(unsigned i=0;i<4;++i)frame([&]{ImGui::BeginChild("active-editor",{0,90});tab.renderInlineStack(ctx,snap);ImGui::EndChild();});
    CHECK(tab.stackEdit_&&tab.stackEdit_->row==23&&ImGui::GetActiveID()!=0);capture("inline-stack-editor-100");tab.stackEdit_.reset();
    tab.stackRows_=128;tab.stackObservations_.reset();ImGuiID tableId=0;
    auto table=[&]{frame([&]{tableId=ImGui::GetID("stacktbl");tab.renderStackTab(ctx);});};table();table();
    CHECK(tab.stackObservations_.retainedCount()>0&&tab.stackObservations_.retainedCount()<40&&tab.stackObservations_.readsThisFrame()<=32);
    auto* rendered=ImGui::GetCurrentContext()->Tables.GetByKey(tableId);CHECK(rendered&&rendered->InnerWindow&&rendered->InnerWindow->ScrollMax.y>500);
    // ScrollMax is measured by the previous frame; table row/border layout can
    // settle once after the first scroll. Drive the real table to its measured
    // bottom, then require the last slot to have been rendered and captured.
    for(unsigned i=0;i<8&&rendered&&rendered->InnerWindow&&!tab.stackObservations_.rows_[127].retained;++i){
        ImGui::SetScrollY(rendered->InnerWindow,rendered->InnerWindow->ScrollMax.y);table();table();}
    if(!tab.stackObservations_.rows_[127].retained)std::printf("Last-row diagnostic: scroll=%f max=%f retained=%zu reads=%u %s\n",rendered?rendered->InnerWindow->Scroll.y:0,rendered?rendered->InnerWindow->ScrollMax.y:0,tab.stackObservations_.retainedCount(),tab.stackObservations_.readsThisFrame(),tab.stackObservations_.diagnostic());
    CHECK(tab.stackObservations_.rows_[127].retained&&tab.stackObservations_.rows_[127].value.value==slots[127]);capture("stack-table-bottom-100");
    tab.stackObservations_=NativeStackObservation({.readsPerFrame=2});table();CHECK(tab.stackObservations_.readsThisFrame()<=2&&*tab.stackObservations_.diagnostic());
    const auto count=tab.stackObservations_.retainedCount();table();CHECK(tab.stackObservations_.retainedCount()>count);
    tab.stackObservations_=NativeStackObservation({.readsPerFrame=2});
    frame([&]{ImGui::BeginChild("inline",{0,100});tab.renderInlineStack(ctx,snap);ImGui::EndChild();});
    CHECK(tab.stackObservations_.readsThisFrame()<=2&&tab.stackObservations_.retainedCount()<=2);
    const auto readCount=tab.stackObservations_.readsThisFrame();frame([&]{tab.renderInlineStack(ctx,snap);tab.renderStackTab(ctx);});
    CHECK(readCount<=2&&tab.stackObservations_.readsThisFrame()<=2&&tab.stackObservations_.fullChecksThisFrame()<=65);
    tab.stackObservations_=NativeStackObservation({.readsPerFrame=2});compact();
    CHECK(tab.stackObservations_.readsThisFrame()<=2&&tab.stackObservations_.retainedCount()<=2);
    frame([&]{tab.renderRegisterBox(ctx,snap);tab.renderInlineStack(ctx,snap);tab.renderStackTab(ctx);});
    CHECK(tab.stackObservations_.readsThisFrame()<=2&&tab.stackObservations_.fullChecksThisFrame()<=65);
    // Reuse the existing offscreen DX11 capture and production font rebuild;
    // this is a real owned pause, at compact density and a non-default scale.
    tab.stackObservations_=NativeStackObservation{};theme::SetUiScale(1.25f);theme::ApplyTheme();ui::LoadFonts(1.25f);
    unsigned char* scaledPixels=nullptr;int scaledWidth=0,scaledHeight=0;ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&scaledPixels,&scaledWidth,&scaledHeight);
    warmCompact();CHECK(tab.stackObservations_.rows_[11].retained);capture("compact-register-stack-125");
    for(unsigned i=0;i<6;++i){table();if(rendered&&rendered->InnerWindow)ImGui::SetScrollY(rendered->InnerWindow,rendered->InnerWindow->ScrollMax.y);}
    capture("stack-table-bottom-125");CHECK(observe(23).known());
    frame([&]{const auto s=tab.stackObservationScope(ctx,snap);if(s)CHECK(tab.beginStackEdit(ctx,*s,23));});
    for(unsigned i=0;i<4;++i)frame([&]{ImGui::BeginChild("active-editor-125",{0,120});tab.renderInlineStack(ctx,snap);ImGui::EndChild();});
    CHECK(tab.stackEdit_&&tab.stackEdit_->row==23&&ImGui::GetActiveID()!=0);capture("inline-stack-editor-125");tab.stackEdit_.reset();
    DWORD ignored=0;if(process){CHECK(VirtualProtectEx(process,reinterpret_cast<void*>(allocation+4096),4096,protection,&ignored));CloseHandle(process);}
    CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rsp",initial.regs.rsp));CHECK(ds::test::WriteRegister(ctx.debug,snap.pauseIdentity(),"rax",initial.regs.rax));
    ds::test::FreeFixtureMemory(ctx.debug, allocation);ctx.debug.detach();snap=ctx.debug.snapshot();frame([&]{CHECK(!tab.stackObservationScope(ctx,snap));});tab.frameSnap_=nullptr;
}
int main(int argc,char** argv){char child[4]{};if(GetEnvironmentVariableA("DS_NATIVE_STACK_CHILD",child,sizeof(child))){Sleep(30000);return 0;}if(argc!=2)return 2;
    ImGui::CreateContext();auto& io=ImGui::GetIO();io.IniFilename=nullptr;io.LogFilename=nullptr;io.DeltaTime=1.f/60;ui::LoadFonts(1.0f);
    unsigned char* pixels=nullptr;int width=0,height=0;io.Fonts->GetTexDataAsRGBA32(&pixels,&width,&height);theme::ApplyTheme();
    try{StackObservationUiTestAccess::exercise(argv[1]);}catch(const std::exception& e){refuseAllocation=false;std::printf("EXCEPTION: %s\n",e.what());++failures;}
    ImGui::DestroyContext();std::printf("native_stack_observation_ui_test: %d failures\n",failures);return failures?1:0;}
