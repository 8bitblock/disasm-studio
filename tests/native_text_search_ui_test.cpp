// Production-object text search against this fixture's owned address space.
// No attach, debug loop, external target, or target mutation API is used.
#include "App.h"
#include "Tabs/BinaryViewTab.h"
#include "Ui/Fonts.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <windows.h>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <new>
#include <cstdlib>
using namespace ds;
static int failures=0;
#define CHECK(x) do{if(!(x)){std::printf("FAIL %d: %s\n",__LINE__,#x);++failures;}}while(0)
static thread_local bool failAllocation=false;
void* operator new(size_t n){if(failAllocation)throw std::bad_alloc();if(void* p=std::malloc(n?n:1))return p;throw std::bad_alloc();}
void operator delete(void* p)noexcept{std::free(p);}void operator delete(void* p,size_t)noexcept{std::free(p);}
static void frame(const std::function<void()>& body){auto& io=ImGui::GetIO();io.DisplaySize={1100,800};
    ImGui::NewFrame();ImGui::SetNextWindowSize({1000,740});ImGui::Begin("Text search fixture");body();ImGui::End();ImGui::Render();}
namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static void publish(Debugger& debugger,DebugTargetIdentity target){
        std::lock_guard state(debugger.mtx_);std::lock_guard process(debugger.hProcMtx_);
        debugger.pid_=target.pid;debugger.sessionGeneration_=target.sessionGeneration;
        debugger.state_=target.valid()?DbgState::Running:DbgState::Detached;
        debugger.hProcessIdentity_=target;debugger.hProcessShared_=target.valid()?GetCurrentProcess():nullptr;
    }
};
}
class ObservedDecoder final:public IDisassembler {
public:
    std::unique_ptr<IDisassembler> inner;std::function<void()> duringDecode;size_t calls=0;
    Engine engine()const override{return inner->engine();}
    const char* engineName()const override{return inner->engineName();}
    std::vector<Instruction> disassemble(const uint8_t* p,size_t n,uint64_t at,size_t limit)override{return inner->disassemble(p,n,at,limit);}
    bool decodeOne(const uint8_t* p,size_t n,uint64_t at,Instruction& out)override{
        ++calls;const bool result=inner->decodeOne(p,n,at,out);
        if(duringDecode){auto call=std::move(duringDecode);duringDecode={};call();}return result;}
};
namespace ds {struct TextSearchUiTestAccess {static void exercise(const char* output);};}
void ds::TextSearchUiTestAccess::exercise(const char* output){
    AppContext ctx;const auto load=[&](const char* name,bool replacement=false){const auto path=std::string(output)+"/"+name;
        {std::ofstream file(path,std::ios::binary);const char code[]={char(0x90),char(replacement?0xcc:0x90),char(0xc3)};file.write(code,3);}
        CHECK(ctx.beginRawLoadPath(path,0,Arch::X64,0,{},{}));bool staged=false;
        for(unsigned i=0;i<1000;++i){auto result=ctx.pollBinaryLoad();if(result.completed){staged=result.success;break;}Sleep(2);}
        CHECK(staged&&ctx.applyPendingDocumentCommand().success);ctx.staticAnalysis().cancelAndWaitIdle();};
    load("search.raw");BinaryViewTab tab(ctx.staticDocumentId());tab.synchronizeDocumentImage(ctx);if(!tab.projectLoaded_)tab.loadProjectState(ctx);
    DebugTargetIdentity target{GetCurrentProcessId(),101};debugger_detail::LifecycleTestAccess::publish(ctx.debug,target);
    struct Reset {Debugger& debugger;~Reset(){debugger_detail::LifecycleTestAccess::publish(debugger,{});}} reset{ctx.debug};
    auto snap=ctx.debug.snapshot();tab.frameSnap_=&snap;
    auto* bytes=static_cast<uint8_t*>(VirtualAlloc(nullptr,3*4096,MEM_RESERVE|MEM_COMMIT,PAGE_EXECUTE_READWRITE));CHECK(bytes);if(!bytes)return;
    struct Pages {void* p;~Pages(){VirtualFree(p,0,MEM_RELEASE);}} pages{bytes};
    std::memset(bytes,0x90,3*4096);bytes[17]=0x0f;bytes[18]=0x05;std::memset(bytes+128,0,8);
    const uint64_t base=reinterpret_cast<uint64_t>(bytes);
    auto start=[&](const char* query,bool live=true){tab.mainView_=live?4:0;std::snprintf(tab.textSearch_,sizeof(tab.textSearch_),"%s",query);
        frame([&]{tab.startTextSearch(ctx);});};
    auto ranges=[&](std::initializer_list<BinaryViewTab::TextSearchSpan> spans){tab.textSearchSpans_=spans;tab.textSearchSpan_=0;tab.textSearchOffset_=0;
        tab.textSearchDone_=tab.textSearchUnreadable_=tab.textSearchPartialReads_=tab.textSearchTotal_=0;tab.textHits_.clear();
        for(const auto& span:spans)tab.textSearchTotal_+=span.size;tab.textSearchActive_=true;};
    auto pump=[&]{frame([&]{tab.pumpTextSearch(ctx);});};
    std::string rendered;auto popup=[&]{frame([&]{ImGui::LogToBuffer();tab.renderTextSearchPopup(ctx);rendered=GImGui->LogBuffer.c_str();ImGui::LogFinish();});};
    auto instrument=[&](std::function<void()> callback={}){auto decoder=std::make_unique<ObservedDecoder>();decoder->inner=std::move(tab.textSearchDisassembler_);
        decoder->duringDecode=std::move(callback);auto* observed=decoder.get();tab.textSearchDisassembler_=std::move(decoder);return observed;};

    // An unrelated native attachment cannot switch FILE mode. Zero is a real
    // FILE hit and navigation preserves its address space.
    start("nop",false);pump();CHECK(!tab.textHitsLive_&&!tab.textSearchActive_&&tab.textHits_==std::vector<uint64_t>({0,1}));
    CHECK(tab.navigateTextSearchHit(ctx,0,tab.textSearchRequest_)&&!tab.cursorLive_&&tab.cursorVA_==0);
    start("syscall");CHECK(tab.currentTextSearch(ctx)&&tab.textSearchActive_&&tab.textSearchTotal_<=64ull*1024*1024);
    CHECK(DebugTargetIdentityMatches(tab.textSearchTarget_,target));ranges({{base,4096}});pump();
    CHECK(!tab.textSearchActive_&&tab.textHits_==std::vector<uint64_t>({base+17}));
    CHECK(tab.navigateTextSearchHit(ctx,base+17,tab.textSearchRequest_)&&tab.cursorLive_&&tab.cursorVA_==base+17);
    popup();popup();CHECK(rendered.find("syscall")!=std::string::npos);
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();

    // Region evidence is accepted only for its captured request and native
    // target, even when enumeration finished just before a same-PID rollover.
    start("nop");const auto request=tab.textSearchRequest_;const auto map=ctx.debug.queryRegions(target);
    CHECK(DebugTargetIdentityMatches(map.target,target)&&!map.regions.empty());
    ++target.sessionGeneration;debugger_detail::LifecycleTestAccess::publish(ctx.debug,target);
    CHECK(!tab.adoptTextSearchRegions(ctx,map,request)&&!tab.navigateTextSearchHit(ctx,base+17,request));pump();
    CHECK(!tab.textSearchActive_&&tab.textHits_.empty());snap=ctx.debug.snapshot();
    start("nop");ranges({});DbgRegionResult prefix;prefix.target=target;prefix.error="fixture query interrupted";
    prefix.regions.push_back({0,3,0,PAGE_EXECUTE_READ,MEM_COMMIT,MEM_PRIVATE,true,false,true});
    prefix.regions.push_back({UINT64_MAX,1,0,PAGE_EXECUTE_READ,MEM_COMMIT,MEM_PRIVATE,true,false,true});
    CHECK(tab.adoptTextSearchRegions(ctx,prefix,tab.textSearchRequest_)&&tab.textSearchSpans_.size()==2&&tab.textSearchSpans_[0].base==0);
    CHECK(tab.textSearchMapWarning_==prefix.error);prefix.target.sessionGeneration++;CHECK(!tab.adoptTextSearchRegions(ctx,prefix,tab.textSearchRequest_));

    // All-unreadable ranges are bounded independently of decoded instruction
    // count. Partial prefixes never expose zero-filled/unread bytes as code.
    DWORD protection=0;CHECK(VirtualProtect(bytes+4096,4096,PAGE_NOACCESS,&protection));
    start("syscall");ranges({{base+4096,4096},{base+4096,4096},{base+4096,4096},{base+4096,4096},{base+4096,4096}});pump();
    CHECK(tab.textSearchActive_&&tab.textSearchDone_==4*4096&&tab.textSearchUnreadable_==4*4096&&tab.textHits_.empty());pump();
    CHECK(!tab.textSearchActive_&&tab.textSearchUnreadable_==5*4096);
    uint8_t prefixBytes[4]{};const auto returned=ctx.debug.readMemory(target,RuntimeVA{base+4094},prefixBytes);
    CHECK(returned<=2);std::printf("Cross-page native valid prefix: %zu of 4 bytes\n",returned);
    start("nop");ranges({{base+4094,4}});pump();pump();
    std::vector<uint64_t> prefixHits;for(size_t i=0;i<returned;++i)prefixHits.push_back(base+4094+i);
    CHECK(tab.textHits_==prefixHits&&tab.textSearchUnreadable_==4-returned);
    CHECK(tab.textSearchPartialReads_==(returned?1:0));popup();
    if(returned)CHECK(rendered.find("partial memory read")!=std::string::npos);
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();

    // Exercise the same bounded consumer with a deterministic nonzero prefix.
    // Only the first two bytes are evidence; the tempting NOP tail is outside
    // the returned span and must never become a hit or a known zero byte.
    uint8_t retainedPrefix[4]={0x90,0x90,0x90,0x90};
    CHECK(ctx.debug.readMemory(target,RuntimeVA{base+4094},{retainedPrefix,2})==2);
    start("nop");ranges({{base+4094,4}});size_t partialInstructions=0;
    CHECK(tab.consumeTextSearchChunk(ctx,{retainedPrefix,2},4,4,partialInstructions));
    CHECK(tab.textHits_==std::vector<uint64_t>({base+4094,base+4095})&&partialInstructions==2);
    CHECK(tab.textSearchDone_==2&&tab.textSearchOffset_==2&&tab.textSearchPartialReads_==1);
    CHECK(tab.consumeTextSearchChunk(ctx,{},2,2,partialInstructions));pump();
    CHECK(!tab.textSearchActive_&&tab.textSearchDone_==4&&tab.textSearchUnreadable_==2&&tab.textHits_.size()==2);
    popup();CHECK(rendered.find("partial memory read")!=std::string::npos);
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();
    DWORD ignored=0;CHECK(VirtualProtect(bytes+4096,4096,protection,&ignored));

    start("nop");ranges({{base,3*4096}});pump();CHECK(tab.textHits_.size()==4000&&!tab.textSearchActive_);
    auto* labels=instrument();frame([&]{tab.renderTextSearchPopup(ctx);});frame([&]{tab.renderTextSearchPopup(ctx);});
    CHECK(labels->calls>0&&labels->calls<100); // Logging deliberately disables ImGui clipping; use ordinary paint here.
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();
    start("instruction_that_does_not_exist");ranges({{base,3*4096}});auto* count=instrument();pump();
    CHECK(count->calls==8192&&tab.textSearchActive_&&tab.textSearchDone_<3*4096);
    tab.textSearchActive_=false;const auto cancelledDone=tab.textSearchDone_;pump();CHECK(tab.textSearchDone_==cancelledDone);

    start("syscall");ranges({{base,4096}});instrument([&]{++target.sessionGeneration;debugger_detail::LifecycleTestAccess::publish(ctx.debug,target);});pump();
    CHECK(tab.textHits_.empty()&&!tab.textSearchActive_&&!tab.textSearchDisassembler_);snap=ctx.debug.snapshot();
    start("syscall");ranges({{base,4096}});pump();instrument([&]{++target.sessionGeneration;debugger_detail::LifecycleTestAccess::publish(ctx.debug,target);});
    popup();CHECK(tab.textHits_.empty()&&!tab.textSearchDisassembler_&&rendered.find("0x")==std::string::npos);snap=ctx.debug.snapshot();
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();

    start("syscall");ranges({{base,4096}});pump();const auto oldRequest=tab.textSearchRequest_;start("syscall");ranges({{base,4096}});pump();
    CHECK(!tab.navigateTextSearchHit(ctx,base+17,oldRequest));
    const auto oldDecoder=ctx.staticDecoderConfig();auto changed=oldDecoder;changed.features.riscvCompressed=!changed.features.riscvCompressed;
    CHECK(ctx.setStaticDecoderConfiguration(changed));CHECK(!tab.currentTextSearch(ctx));popup();CHECK(tab.textHits_.empty());
    CHECK(ctx.setStaticDecoderConfiguration(oldDecoder));ctx.staticAnalysis().cancelAndWaitIdle();
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();
    start("syscall");ranges({{base,4096}});tab.textSearchLiveBuffer_.clear();tab.textSearchLiveBuffer_.shrink_to_fit();
    frame([&]{failAllocation=true;tab.pumpTextSearch(ctx);failAllocation=false;});CHECK(!tab.textSearchActive_&&tab.textHits_.empty());
    CHECK(!tab.textStatus_.empty()||tab.textSearchFailure_);
    start("syscall");ranges({{base,4096}});pump();load("replacement.raw",true);CHECK(!tab.currentTextSearch(ctx));
    CHECK(!tab.navigateTextSearchHit(ctx,base+17,tab.textSearchRequest_));tab.frameSnap_=nullptr;
}
int main(int argc,char** argv){if(argc!=2)return 2;std::filesystem::current_path(argv[1]);ImGui::CreateContext();auto& io=ImGui::GetIO();
    io.IniFilename=nullptr;io.LogFilename=nullptr;io.DeltaTime=1.f/60;ui::LoadFonts(1);unsigned char* pixels;int w,h;io.Fonts->GetTexDataAsRGBA32(&pixels,&w,&h);
    ds::TextSearchUiTestAccess::exercise(argv[1]);ImGui::DestroyContext();std::printf("native_text_search_ui_test: %d failures\n",failures);return failures?1:0;}
