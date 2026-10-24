#include "Core/LiveListingController.h"
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <cstdlib>
#include <new>
#include <type_traits>
using namespace ds;
static ptrdiff_t failAllocation=-1;
void* operator new(size_t bytes){if(failAllocation==0)throw std::bad_alloc{};if(failAllocation>0)--failAllocation;
    if(void* p=std::malloc(bytes?bytes:1))return p;throw std::bad_alloc{};}
void operator delete(void* p)noexcept{std::free(p);}void operator delete(void* p,size_t)noexcept{std::free(p);}
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
struct Decoder:IDisassembler {
    size_t calls=0;
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "fixture";}
    bool decodeOne(const uint8_t* p,size_t n,uint64_t va,Instruction& out)override {
        ++calls;if(!n || p[0]==0xff)return false;
        const size_t len=p[0]==0x66?2:1;if(n<len)return false;
        out={};out.address=va;out.length=static_cast<uint32_t>(len);out.mnemonic="nop";
        out.bytes=len==2?"66 90":"90";return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{throw std::logic_error("unbounded decode");}
};
static LiveListingScope scope(LiveListingIntent intent={},const LiveListingWindow* previous=nullptr){
    LiveListingScope s;s.read.session={{77,3},4};s.read.execution=LiveListingExecution::Running;
    s.read.memoryRevision=8;s.source.document={9};s.source.imageGeneration=10;s.source.decoder.arch=Arch::X64;
    s.source.decoder.byteOrder=ByteOrder::Little;LiveListingEnvelope(intent,previous,s.read.address,s.read.bytes);return s;
}
struct Fixture {
    std::vector<uint8_t> bytes=std::vector<uint8_t>(16384,0x90);
    std::shared_ptr<LiveListingBudget> budget=std::make_shared<LiveListingBudget>(LiveListingLimits{});
    LiveCodeObservationState ownership=LiveCodeObservationState::Current;
    Decoder decoder;size_t reads=0;bool cancel=false;
    LiveListingReader reader(){return [this](uint64_t va,void* out,size_t n){++reads;if(va>=bytes.size())return size_t{0};n=(std::min)(n,bytes.size()-size_t(va));std::memcpy(out,bytes.data()+va,n);return n;};}
    LiveListingCurrent current(){return [this](const auto&){return ownership;};}
    OwnedLiveListingRequest request(LiveListingIntent intent={},std::shared_ptr<const LiveListingWindow> previous={}) {
        return {std::make_shared<const LiveListingTicket>(LiveListingTicket{scope(intent,previous.get()),intent,1}),previous,1,reader(),current()};
    }
    LiveListingDelivery run(OwnedLiveListingRequest r){auto lease=std::make_shared<LiveListingLease>(budget);CHECK(lease->admit(1024));return BuildLiveListing(r,1,lease,decoder,[&]{return cancel;});}
};
static void witnesses(){
    auto s=scope();CHECK(s.valid());auto owner=s.read;
    auto matches=[&]{return LiveListingReadOwnerMatches(owner,s.read.session,s.read.execution,s.read.stopGeneration,
        s.read.selectedTid,s.read.selected,s.read.selectedKnown,8,false,false,0,[](size_t){return LiveCodeModule{};});};
    CHECK(matches());owner.execution=LiveListingExecution::Paused;CHECK(!matches());
    owner=s.read;++owner.session.controlEpoch;CHECK(!matches());owner=s.read;++owner.stopGeneration;CHECK(!matches());
    owner=s.read;owner.selectedKnown=true;owner.selectedTid=6;owner.selected={{77,3},6,7};CHECK(!matches());
    owner=s.read;owner.address=RuntimeVA{UINT64_MAX};CHECK(!owner.valid());
    auto paused=s.read;paused.execution=LiveListingExecution::Paused;paused.stopGeneration=5;paused.selectedKnown=true;
    paused.selectedTid=6;paused.selected={{77,3},6,7};CHECK(paused.valid());
    auto changed=paused.selected;++changed.incarnation;
    CHECK(!LiveListingReadOwnerMatches(paused,paused.session,paused.execution,5,6,changed,true,8,false,false,0,[](size_t){return LiveCodeModule{};}));
    LiveCodeModule module{RuntimeVA{0},4096,1};s.read.modules[0]=module;s.read.moduleCount=1;
    CHECK(LiveListingReadOwnerMatches(s.read,s.read.session,s.read.execution,0,0,{},false,8,false,false,1,[&](size_t){return module;}));
    ++module.incarnation;CHECK(!LiveListingReadOwnerMatches(s.read,s.read.session,s.read.execution,0,0,{},false,8,false,false,1,[&](size_t){return module;}));
}
static void builds(){
    Fixture f;auto ready=f.run(f.request());CHECK(ready.status==LiveListingStatus::Ready);CHECK(ready.window&&ready.window->start==RuntimeVA{0});
    CHECK(ready.window->rows.size()==256);CHECK(ready.window->requestedBytes<=8192&&ready.window->reads<=13&&ready.window->decoderCalls<=65536);
    CHECK(ready.window->bytes.size()==4096);CHECK(ready.window->receipts.size()==ready.window->reads);
    CHECK(LiveListingController::validateRow(ready.window,RuntimeVA{0},f.reader(),f.current()));
    f.bytes[0]=0xcc;CHECK(!LiveListingController::validateRow(ready.window,RuntimeVA{0},f.reader(),f.current()));f.bytes[0]=0x90;
    f.ownership=LiveCodeObservationState::Busy;CHECK(!LiveListingController::validateRow(ready.window,RuntimeVA{0},f.reader(),f.current()));
    auto busy=f.run(f.request());CHECK(busy.status==LiveListingStatus::Busy);f.ownership=LiveCodeObservationState::Current;
    LiveListingIntent earlier{LiveListingIntentKind::Earlier,RuntimeVA{256},{},2};auto r=f.run(f.request(earlier));CHECK(r.window&&r.window->rows.size()==256);
    LiveListingIntent later{LiveListingIntentKind::Later,RuntimeVA{255},{},3};auto l=f.run(f.request(later,ready.window));CHECK(l.window&&l.window->start==RuntimeVA{128});
    auto left=f.run(f.request({LiveListingIntentKind::Earlier,RuntimeVA{0},{},4},ready.window));CHECK(left.status==LiveListingStatus::NoProgress);
    f.cancel=true;CHECK(f.run(f.request()).status==LiveListingStatus::Cancelled);f.cancel=false;
    auto partial=f.request();partial.reader=[](uint64_t va,void* out,size_t n){if(va>=17)return size_t{0};n=(std::min)(n,size_t(17-va));std::memset(out,0x90,n);return n;};
    auto p=f.run(partial);CHECK(p.window&&p.window->partial&&p.window->rows.size()==17);
    auto changed=f.request({LiveListingIntentKind::Navigate,RuntimeVA{128},{},5});size_t count=0;
    changed.reader=[&](uint64_t,void* out,size_t n){std::memset(out,++count==1?0x90:0xcc,n);return n;};
    CHECK(f.run(changed).status==LiveListingStatus::Failed);
    auto tiny=std::make_shared<LiveListingBudget>(LiveListingLimits{1,2048,1024});auto lease=std::make_shared<LiveListingLease>(tiny);CHECK(lease->admit(1024));
    auto over=BuildLiveListing(f.request(),1,lease,f.decoder,[]{return false;},tiny->limits);CHECK(over.status==LiveListingStatus::Overloaded);
}
static void metadata(){
    auto s=scope().source;s.mapped=true;s.fileBase=100;s.mappedBase=RuntimeVA{1000};s.mappedSize=100000;s.functionCount=1000;
    LiveListingMetadata m;uint64_t rows[]{1000,1001,1002};m.begin(s,ImageVA{101},rows);
    size_t fetched=0,chunks=0;
    auto entry=[&](size_t i){++fetched;return LiveListingFunction{100,4,i?size_t{0}:size_t{2000},true};};
    auto chunk=[&](size_t,size_t){++chunks;return LiveListingChunk{100,4};};
    CHECK(m.step(s,entry,chunk)==512);CHECK(!m.complete());CHECK(chunks==511);
    while(!m.complete())CHECK(m.step(s,entry,chunk)<=512);
    CHECK(m.anchor()==RuntimeVA{1000});CHECK(m.starts().size()==1);
    m.begin(s,ImageVA{101},rows);auto stale=s;++stale.functionsRevision;CHECK(m.step(stale,entry,chunk)==0);CHECK(!m.complete());
    s.functionCount=3;m.begin(s,ImageVA{101},rows);
    auto overlaps=[](size_t i){return LiveListingFunction{100+i,4,0,true};};m.step(s,overlaps,chunk);
    CHECK(m.anchor()==RuntimeVA{1001});CHECK(m.starts().size()==3);
}
static void metadataRefusals(){
    static_assert(!std::is_invocable_v<decltype(&LiveListingMetadata::begin),LiveListingMetadata&,
        const LiveListingSource&,std::optional<RuntimeVA>,std::span<const uint64_t>>);
    auto source=scope().source;source.mapped=true;source.fileBase=100;source.mappedBase=RuntimeVA{1000};
    source.mappedSize=100000;source.functionCount=3;
    const uint64_t oldRows[]{1000,1001,1002,1003};
    const uint64_t replacementRows[]{2000,2001,2002,2003,2004,2005};
    auto replacement=source;++replacement.functionsRevision;replacement.fileBase=200;replacement.mappedBase=RuntimeVA{2000};
    const auto entry=[](size_t i){return LiveListingFunction{100+i,4,size_t{2},true};};
    const auto chunk=[](size_t i,size_t j){return LiveListingChunk{100+i+j,4};};
    size_t failuresSeen=0;
    for(bool complete:{false,true})for(ptrdiff_t failure=0;failure<16;++failure){
        LiveListingMetadata retained;retained.begin(source,ImageVA{102},oldRows);
        retained.step(source,entry,chunk,complete?512:2);
        LiveListingMetadata expected=retained;
        failAllocation=failure;bool refused=false;
        try{retained.begin(replacement,ImageVA{202},replacementRows);}catch(const std::bad_alloc&){refused=true;}
        failAllocation=-1;
        if(!refused){CHECK(retained.matches(replacement));CHECK(!retained.complete());break;}
        ++failuresSeen;
        CHECK(retained.matches(source));CHECK(!retained.matches(replacement));
        CHECK(retained.complete()==expected.complete());CHECK(retained.anchor()==expected.anchor());CHECK(retained.starts()==expected.starts());
        for(uint64_t row:oldRows)CHECK(retained.owner(RuntimeVA{row})==expected.owner(RuntimeVA{row}));
        // The old cursor must also survive: continuing a partial owner consumes
        // exactly the same units and produces the same anchors/row owner IDs.
        while(!expected.complete())CHECK(retained.step(source,entry,chunk,2)==expected.step(source,entry,chunk,2));
        CHECK(retained.complete());CHECK(retained.anchor()==expected.anchor());CHECK(retained.starts()==expected.starts());
        for(uint64_t row:oldRows)CHECK(retained.owner(RuntimeVA{row})==expected.owner(RuntimeVA{row}));
    }
    CHECK(failuresSeen==6);std::printf("metadata allocation refusals preserved: %zu\n",failuresSeen);
}
static void controller(){
    Fixture f;LiveListingController c;auto req=f.request();auto s=req.ticket->scope;c.observe(s,1);
    OwnedLiveListingRequest captured;std::shared_ptr<LiveListingLease> lease;
    auto submit=[&](OwnedLiveListingRequest request){captured=std::move(request);lease=std::make_shared<LiveListingLease>(f.budget);lease->admit(1024);return LiveListingAdmission{3,lease,LiveListingStatus::Pending};};
    CHECK(c.request(s,{},f.reader(),f.current(),submit,0));
    auto result=BuildLiveListing(captured,3,lease,f.decoder,[]{return false;});
    auto stale=result;++stale.token;CHECK(!c.receive(stale,s,1));CHECK(c.receive(result,s,1));CHECK(c.rows().empty());CHECK(c.commit(s,0));
    auto pinned=c.current();CHECK(pinned&&c.rows().size()==256);CHECK(!c.needsRefresh(0.1));CHECK(c.needsRefresh(0.5));
    auto newer=s;++newer.read.memoryRevision;c.observe(newer,1);CHECK(c.rows().empty());CHECK(pinned->rows.size()==256);
    CHECK(f.budget->jobs==1);c.retire();captured={};result={};stale={};lease.reset();CHECK(f.budget->jobs==1);pinned.reset();CHECK(f.budget->jobs==0);
}
int main(){witnesses();builds();metadata();metadataRefusals();controller();std::printf("LIVE listing ownership: %d failures\n",failures);return failures?1:0;}
