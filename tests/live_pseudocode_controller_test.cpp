#include "Core/LivePseudocodeController.h"
#include <cstdio>
#include <cstdlib>
#include <new>
#include <stdexcept>
using namespace ds;
static ptrdiff_t allocation=-1;
void* operator new(size_t size){if(allocation==0)throw std::bad_alloc{};if(allocation>0)--allocation;if(auto p=std::malloc(size?size:1))return p;throw std::bad_alloc{};}
void operator delete(void* p)noexcept{std::free(p);} void operator delete(void* p,size_t)noexcept{std::free(p);}
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
static LivePseudocodeScope scope(){
    LivePseudocodeScope s;s.read.stop={{{77,3},4},5,{{77,3},6,7}};
    s.read.memoryRevision=8;s.read.bytes=2;s.document={9};s.imageGeneration=10;
    s.decoder.arch=Arch::X64;s.decoder.byteOrder=ByteOrder::Little;s.extentKnown=true;return s;
}
struct Fixture {
    LivePseudocodeController controller;
    LivePseudocodeScope selected=scope();
    std::shared_ptr<LiveDecompileBudget> budget=std::make_shared<LiveDecompileBudget>(LiveDecompileLimits{});
    std::shared_ptr<const LiveDecompileMetadata> metadata=std::make_shared<LiveDecompileMetadata>();
    OwnedLiveDecompileRequest job;LiveDecompileAdmission admission;
    uint64_t token=0;int captures=0;
    LiveCodeObservationState ownership=LiveCodeObservationState::Current;
    Fixture(){controller.observe(selected,1);}
    bool request(double now=0){return controller.request([&]{++captures;return metadata;},
        [](uint64_t,void*,size_t){return size_t{0};},[&](const auto&){return ownership;},[&](auto request){
            job=std::move(request);auto lease=std::make_shared<LiveDecompileLease>(budget);
            if(!lease->admit(4096))return LiveDecompileAdmission{0,{},LiveDecompileStatus::Overloaded};
            admission={++token,lease,LiveDecompileStatus::Pending};return admission;
        },now);}
    LiveScanResult result(){
        LiveScanResult r;r.kind=LiveKind::Decompile;r.epoch=1;r.token=admission.token;r.complete=true;
        r.decompileLease=admission.lease;r.decompileTicket=job.ticket;
        auto capture=std::make_shared<LiveDecompileCapture>();capture->lease=admission.lease;
        capture->owner=selected.read;capture->scope=selected;capture->decoder=selected.decoder;capture->metadata=metadata;
        capture->bytes={0x90,0xc3};capture->status=LiveCodeReadStatus::Complete;r.decompileCapture=capture;
        auto observed=std::make_shared<LiveDecompileObservation>();observed->lease=admission.lease;
        observed->scope=selected;observed->requestId=job.ticket->requestId;observed->token=admission.token;
        observed->epoch=1;observed->metadata=metadata;observed->capture=capture;
        observed->result.text="return;\n";observed->lines={"return;"};r.decompileObservation=observed;return r;
    }
};
static void identity(){
    auto s=scope();CHECK(s.valid());CHECK(s.read.address==RuntimeVA{0});
    CHECK(LiveCodeReadOwnerMatches(s.read,s.read.stop,8,false,false,0,[](size_t){return LiveCodeModule{};}));
    CHECK(!LiveCodeReadOwnerMatches(s.read,s.read.stop,8,true,false,0,[](size_t){return LiveCodeModule{};}));
    auto stop=s.read.stop;++stop.selected.incarnation;
    CHECK(!LiveCodeReadOwnerMatches(s.read,stop,8,false,false,0,[](size_t){return LiveCodeModule{};}));
    LiveCodeModule module{RuntimeVA{0},4096,1};s.read.modules[0]=module;s.read.moduleCount=1;
    CHECK(LiveCodeReadOwnerMatches(s.read,s.read.stop,8,false,false,1,[&](size_t){return module;}));
    ++module.incarnation;CHECK(!LiveCodeReadOwnerMatches(s.read,s.read.stop,8,false,false,1,[&](size_t){return module;}));
    auto privateCode=scope().read;
    CHECK(!LiveCodeReadOwnerMatches(privateCode,privateCode.stop,8,false,false,1,[&](size_t){return module;}));
    module.base=RuntimeVA{4096};CHECK(LiveCodeReadOwnerMatches(privateCode,privateCode.stop,8,false,false,1,[&](size_t){return module;}));
    privateCode.address=RuntimeVA{8192};module.size=0;
    CHECK(!LiveCodeReadOwnerMatches(privateCode,privateCode.stop,8,false,false,1,[&](size_t){return module;}));
    privateCode.address=RuntimeVA{UINT64_MAX};CHECK(!privateCode.valid());
    for(int field=0;field<25;++field){
        Fixture f;CHECK(f.request());auto result=f.result();auto changed=f.selected;
        switch(field){
        case 0:++changed.read.stop.session.target.pid;break;case 1:++changed.read.stop.session.target.sessionGeneration;break;
        case 2:++changed.read.stop.session.controlEpoch;break;case 3:++changed.read.stop.generation;break;
        case 4:++changed.read.stop.selected.tid;break;case 5:++changed.read.stop.selected.incarnation;break;
        case 6:++changed.read.memoryRevision;break;case 7:changed.read.address=RuntimeVA{1};break;
        case 8:++changed.read.bytes;break;case 9:changed.read.is32=true;break;
        case 10:++changed.document.value;break;case 11:++changed.imageGeneration;break;case 12:++changed.imageRevision;break;
        case 13:++changed.liveRevision;break;case 14:++changed.functionsRevision;break;case 15:++changed.namesRevision;break;
        case 16:++changed.projectRevision;break;case 17:++changed.symbolRevision;break;case 18:++changed.symbolGeneration;break;
        case 19:changed.decoder.features.armV8=true;break;case 20:changed.fileDecoder.features.armV8=true;break;
        case 21:changed.extentKnown=false;break;case 22:changed.extentClipped=true;break;
        case 23:changed.mappedImage=true;break;case 24:changed.mappedSize=1;break;
        }
        CHECK(!f.controller.accept(result,changed,1,0));CHECK(!f.controller.current());CHECK(f.admission.lease->cancelled.load());
    }
    Fixture f;CHECK(f.request());auto r=f.result();CHECK(!f.controller.accept(r,f.selected,2,0));CHECK(!f.controller.current());
}
static void adoption(){
    for(int field=0;field<14;++field){
        Fixture f;CHECK(f.request());auto result=f.result();
        auto observed=std::const_pointer_cast<LiveDecompileObservation>(result.decompileObservation);
        auto capture=std::const_pointer_cast<LiveDecompileCapture>(result.decompileCapture);
        switch(field){
        case 0:++result.token;break;case 1:++result.epoch;break;case 2:result.decompileTicket.reset();break;
        case 3:result.decompileLease.reset();break;case 4:++observed->requestId;break;case 5:++observed->token;break;
        case 6:++observed->epoch;break;case 7:observed->metadata.reset();break;case 8:++capture->owner.memoryRevision;break;
        case 9:capture->decoder.features.armV8=true;break;case 10:capture->metadata.reset();break;
        case 11:capture->bytes.clear();break;case 12:capture->status=LiveCodeReadStatus::Partial;break;
        case 13:observed->scope.imageGeneration++;break;
        }
        CHECK(!f.controller.accept(result,f.selected,1,0));CHECK(!f.controller.current());
    }
    Fixture f;CHECK(f.request());auto r=f.result();CHECK(f.controller.accept(r,f.selected,1,0));
    auto pinned=f.controller.current();CHECK(pinned);CHECK(!f.controller.needsRequest(.499));CHECK(f.controller.needsRequest(.5));
    const uint64_t id=f.job.ticket->requestId;CHECK(f.request(.5));CHECK(f.job.ticket->requestId>id);CHECK(f.captures==1);
    r=f.result();r.decompileObservation.reset();r.decompileBytesUnchanged=true;
    CHECK(f.controller.accept(r,f.selected,1,.5));CHECK(f.controller.current()==pinned);
    CHECK(f.request(1));r=f.result();r.decompileBytesUnchanged=true;
    std::const_pointer_cast<LiveDecompileCapture>(r.decompileCapture)->bytes[0]=0xcc;
    CHECK(!f.controller.accept(r,f.selected,1,1));
    allocation=0;f.controller.retire();allocation=-1;
    CHECK(f.admission.lease->cancelled.load());CHECK(!f.controller.current());CHECK(pinned->result.text=="return;\n");
    CHECK(f.budget->bytes.load()>0);CHECK(f.budget->jobs.load()>0);
    f.admission={};f.job={};r={};pinned.reset();CHECK(f.budget->jobs.load()==0);CHECK(f.budget->bytes.load()==0);
}
static void contention(){
    Fixture f;f.ownership=LiveCodeObservationState::Busy;
    CHECK(!f.request());CHECK(f.controller.state()==LivePseudocodeState::Idle);CHECK(f.captures==0);
    f.ownership=LiveCodeObservationState::Current;CHECK(f.request());auto result=f.result();
    CHECK(f.controller.accept(result,f.selected,1,0));auto accepted=f.controller.current();CHECK(accepted);
    CHECK(f.request(.5));auto lease=f.admission.lease;
    // A consumed completion whose final authority probe contended is retried
    // with the exact prior capture; it does not gain display/action authority.
    f.controller.defer();CHECK(lease->cancelled);CHECK(!f.controller.current());
    CHECK(f.controller.needsRequest(.5));CHECK(f.request(.5));CHECK(f.job.previous==accepted->capture);
    result=f.result();result.decompileBytesUnchanged=true;result.decompileObservation.reset();
    CHECK(f.controller.accept(result,f.selected,1,.5));CHECK(f.controller.current()==accepted);
    CHECK(f.captures==1);
    f.ownership=LiveCodeObservationState::Busy;CHECK(!f.request(1));
    CHECK(f.controller.current()==accepted&&f.controller.state()==LivePseudocodeState::Ready);
}
static void failuresAndLimits(){
    {Fixture f;CHECK(f.request());std::weak_ptr<const LiveDecompileMetadata> weak=f.metadata;
        f.admission.lease->status.store(LiveDecompileStatus::Failed);f.controller.checkTerminal(1);
        f.job={};f.admission={};f.metadata.reset();CHECK(weak.expired());CHECK(f.budget->bytes.load()==0);}
    {Fixture f;CHECK(f.request());auto r=f.result();r.complete=false;r.error="fixture decoder refused";
        CHECK(!f.controller.accept(r,f.selected,1,0));CHECK(std::string(f.controller.diagnostic()).find(r.error)!=std::string::npos);
        CHECK(!f.controller.needsRequest(100));}
    for(auto status:{LiveDecompileStatus::Failed,LiveDecompileStatus::Overloaded,LiveDecompileStatus::Retired}){
        Fixture f;CHECK(f.request());f.admission.lease->status.store(status);f.controller.checkTerminal(1);
        CHECK(!f.controller.current());CHECK(!f.controller.needsRequest(1));CHECK(*f.controller.diagnostic());
        f.controller.refresh();CHECK(f.controller.needsRequest(1));
    }
    Fixture f;LivePseudocodeController::Capture capture=[&]{return f.metadata;};
    MemReader reader=[](uint64_t,void*,size_t){return size_t{0};};std::function<LiveCodeObservationState(const LiveCodeReadOwner&)> current=[](const auto&){return LiveCodeObservationState::Current;};
    LivePseudocodeController::Submit submit=[](auto){return LiveDecompileAdmission{};};
    allocation=0;CHECK(!f.controller.request(std::move(capture),std::move(reader),std::move(current),std::move(submit),0));
    f.controller.retire();allocation=-1;CHECK(f.controller.state()==LivePseudocodeState::Unavailable);
    LiveDecompileLimits limits;limits.jobs=1;limits.retainedBytes=100;
    auto budget=std::make_shared<LiveDecompileBudget>(limits);auto one=std::make_shared<LiveDecompileLease>(budget);
    auto two=std::make_shared<LiveDecompileLease>(budget);CHECK(one->admit(60));CHECK(!two->admit(1));
    CHECK(one->charge(40));CHECK(!one->charge(1));one.reset();CHECK(budget->bytes==0);CHECK(two->admit(100));
    limits.metadataRows=2;LivePseudocodeNameBuilder builder(limits);builder.add(0,{});builder.add(0,{});
    bool refused=false;try{builder.add(0,{});}catch(const std::length_error&){refused=true;}CHECK(refused);
    DecompileNameMap names;names[0].reserve(4096);limits.metadataBytes=1024;
    CHECK(MeasureLiveDecompileMetadata(&names,nullptr,limits)==SIZE_MAX);
}
int main(){identity();adoption();contention();failuresAndLimits();std::printf("live pseudocode controller: %d failure(s)\n",failures);return failures?1:0;}
