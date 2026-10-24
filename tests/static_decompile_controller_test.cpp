#include "Core/StaticDecompileController.h"
#include "Core/BinaryFile.h"
#include <cstdio>
#include <cstdlib>
#include <new>
#include <stdexcept>
using namespace ds;
static ptrdiff_t failAllocation=-1;
void* operator new(size_t bytes) {
    if(failAllocation==0)throw std::bad_alloc{};
    if(failAllocation>0)--failAllocation;
    if(void* value=std::malloc(bytes?bytes:1))return value;
    throw std::bad_alloc{};
}
void operator delete(void* value)noexcept{std::free(value);}
void operator delete(void* value,size_t)noexcept{std::free(value);}
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
namespace ds {struct StaticDecompileTestAccess {
    static size_t cache(const StaticDecompileController& c){return c.cache_.size();}
    static void remember(StaticDecompileController& c,StaticDecompileHandle h){c.remember(std::move(h));}
};}
static StaticDecompileOwner owner(){static BinaryFile input;return {{1},2,input.imageRevision(),4,{},&input};}
static DecompileAnalysisRequest sourceRequest(const StaticDecompileController& controller) {
    return {.source={.binary=controller.owner().image,.decoder=controller.owner().decoder,.epoch=controller.owner().epoch}};
}
static StaticDecompileScope scope(StaticDecompileController& controller,uint64_t address=0){
    return {controller.owner(),controller.generation(),address,address+16,0,
        DecompileRepresentationLevel::High,false,false,{{address,16}}};
}
static AnalysisResult result(const StaticDecompileScope& scope,uint64_t token){
    AnalysisResult out;out.requestId=token;out.kinds=K_Decompile;out.epoch=scope.owner.epoch;out.imageRevision=scope.owner.imageRevision;
    out.decoderSignature=AnalysisIsaSignature(scope.owner.decoder);out.regionLo=scope.function;out.regionHi=scope.end;out.regionValid=true;
    auto& value=out.set<DecompileAnalysisOutput>();value.decompVA=scope.function;value.decompContext=token;
    value.decompRepresentation=scope.representation;value.decomp.text="return 0;\n";
    value.decomp.lineOrigins.push_back({0,true,SourceOriginGranularity::Instruction});return out;
}
static void exactIdentityAndTerminals() {
    BinaryFile otherImage;
    CHECK(otherImage.imageRevision()==owner().imageRevision);
    for(int field=0;field<4;++field) {
        StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);
        auto request=sourceRequest(c);int submitted=0;
        switch(field) {
        case 0:request.source.binary=&otherImage;break;
        case 1:request.source.binary=nullptr;break;
        case 2:++request.source.epoch;break;
        case 3:request.source.decoder.features.riscvCompressed=!request.source.decoder.features.riscvCompressed;break;
        }
        CHECK(!c.request(scope(c),std::move(request),[&](auto){++submitted;})&&submitted==0&&!c.current());
    }
    for(int field=0;field<7;++field) {
        StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);
        auto selected=scope(c);uint64_t id=0;
        CHECK(c.request(selected,sourceRequest(c),[&](auto request){id=request.inputs.context;}));
        auto changed=owner();
        switch(field) {
        case 0:++changed.document.value;break;
        case 1:++changed.imageGeneration;break;
        case 2:++changed.imageRevision;break;
        case 3:++changed.epoch;break;
        case 4:changed.decoder.arch=Arch::X86;break;
        case 5:changed.decoder.features.riscvCompressed=!changed.decoder.features.riscvCompressed;break;
        case 6:changed.decoder.engine=Engine::Capstone;break;
        }
        auto delivered=result(selected,id);CHECK(!c.accept(delivered,changed)&&!c.current()&&!c.pending());
    }
    for(int field=0;field<7;++field) {
        StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);
        auto selected=scope(c);uint64_t id=0;
        CHECK(c.request(selected,sourceRequest(c),[&](auto request){id=request.inputs.context;}));
        auto bad=result(selected,id);
        switch(field) {
        case 0:++bad.requestId;break;
        case 1:++bad.epoch;break;
        case 2:++bad.imageRevision;break;
        case 3:++bad.regionHi;break;
        case 4:bad.regionValid=false;break;
        case 5:++bad.as<DecompileAnalysisOutput>().decompVA;break;
        case 6:bad.as<DecompileAnalysisOutput>().decompRepresentation=DecompileRepresentationLevel::Low;break;
        }
        CHECK(!c.accept(bad,owner())&&c.pending()&&!c.current());
        auto good=result(selected,id);CHECK(c.accept(good,owner()));
    }
    StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);
    auto a=scope(c);auto b=a;b.chunks[0].size=8;
    uint64_t oldId=0,newId=0;CHECK(c.request(a,sourceRequest(c),[&](auto r){oldId=r.inputs.context;}));
    CHECK(c.request(b,sourceRequest(c),[&](auto r){newId=r.inputs.context;}));
    auto late=result(a,oldId);CHECK(c.accept(late,owner())&&!c.current()&&c.pending());
    auto fresh=result(b,newId);CHECK(c.accept(fresh,owner())&&c.current()->scope==b);
    auto low=b;low.representation=DecompileRepresentationLevel::Low;
    CHECK(c.request(low,sourceRequest(c),[&](auto r){newId=r.inputs.context;}));
    auto failure=result(low,newId);failure.set<AnalysisFailure>();
    CHECK(!c.accept(failure,owner())&&c.state()==StaticDecompileState::Failed);
    int retries=0;CHECK(!c.request(low,sourceRequest(c),[&](auto){++retries;})&&retries==0);
    c.refresh();auto retry=scope(c);CHECK(c.request(retry,sourceRequest(c),[&](auto){++retries;}));
    CHECK(retries==1);c.idle(false);CHECK(c.state()==StaticDecompileState::Cancelled);
    CHECK(!c.request(retry,sourceRequest(c),[&](auto){++retries;})&&retries==1);
    c.ownershipPending();CHECK(!c.request(scope(c),sourceRequest(c),[](auto){}));
    c.ownershipAvailable(false);CHECK(!c.waitingForOwnership()&&!c.hasOwnership()&&!c.pending());
}
static void metadataAndBounds() {
    StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);
    auto binding=std::make_shared<DecompileBindingContext>();binding->types=std::make_shared<TypeRegistry>();
    CHECK(c.publishBindings(owner(),1,1,0,binding,"int A()"));const auto initial=c.generation();
    CHECK(c.bindingsCurrent(owner(),1,1,0));
    CHECK(c.publishBindings(owner(),1,2,64,binding,"int B()"));
    CHECK(c.publishBindings(owner(),1,3,0,binding,"int A()")&&c.generation()==initial);
    // Deliberately keep the scalar hash/revision equal while exact metadata
    // changes. Neither a hash collision nor a new source stamp grants reuse.
    auto changed=std::make_shared<DecompileBindingContext>(*binding);
    changed->knownLocals.push_back({});changed->knownLocals.back().name="different";
    CHECK(c.publishBindings(owner(),1,4,0,changed,"int A()")&&c.generation()!=initial);
    const auto localChanged=c.generation();
    CHECK(c.publishBindings(owner(),1,4,0,changed,"int C()")&&c.generation()!=localChanged);
    const auto prototypeChanged=c.generation();
    auto globals=std::make_shared<DecompileBindingContext>(*changed);globals->annotations.push_back({});
    CHECK(c.publishBindings(owner(),2,4,64,globals,"int B()")&&c.generation()!=prototypeChanged);
    CHECK(c.captureNames(1,1,[](auto& names){names.add(0,"zero");names.noreturn(0);}));
    auto savedNames=c.names();const auto beforeNames=c.generation();
    CHECK(c.captureNames(1,1,[](auto&){throw std::runtime_error("must be reused");}));
    CHECK(c.names()==savedNames&&c.generation()==beforeNames);
    CHECK(c.captureNames(2,1,[](auto& names){names.add(0,"new");})&&c.generation()!=beforeNames);
    CHECK(savedNames->at(0)=="zero"&&c.names()->at(0)=="new");
    StaticDecompileLimits limited;limited.metadataBytes=1024;limited.metadataRows=2;
    StaticDecompileController m(limited);m.synchronize(owner());
    CHECK(m.captureNames(1,1,[](auto& names){names.add(0,"zero");}));auto prior=m.names();
    CHECK(!m.captureNames(2,1,[](auto& names){names.add(0,"");names.add(1,"");names.add(2,"");}));
    CHECK(m.state()==StaticDecompileState::Overloaded&&m.names()==prior);
    std::vector<ValueAnnotation> annotations(3);TypeRegistry types;
    CHECK(!m.admitBindings(annotations,types));annotations.clear();annotations.shrink_to_fit();
    types.types.resize(1);types.types[0].fields.resize(2);
    CHECK(!m.admitBindings(annotations,types));types.types.clear();types.types.shrink_to_fit();
    annotations.reserve(100);CHECK(!m.admitBindings(annotations,types));
    for(ptrdiff_t fault=0;fault<16;++fault) {
        StaticDecompileController names;names.synchronize(owner());
        CHECK(names.captureNames(1,1,[](auto& b){b.add(0,"prior");}));auto original=names.names();
        failAllocation=fault;const bool captured=names.captureNames(2,1,[](auto& b){b.add(1,"next");b.noreturn(1);});failAllocation=-1;
        if(captured)break;CHECK(names.names()==original&&names.state()==StaticDecompileState::Failed);
    }
}
static void retainedStorageBounds() {
    StaticDecompileLimits limits;limits.retainedResultBytes=3u<<20;limits.singleResultBytes=3u<<20;
    StaticDecompileController c(limits);c.synchronize(owner());c.ownershipAvailable(true);
    auto install=[&](uint64_t va,size_t textBytes) {
        auto selected=scope(c,va);uint64_t id=0;
        CHECK(c.request(selected,sourceRequest(c),[&](auto request){id=request.inputs.context;}));
        auto delivered=result(selected,id);delivered.as<DecompileAnalysisOutput>().decomp.text.assign(textBytes,'x');
        return c.accept(delivered,owner());
    };
    CHECK(install(0,1u<<20));auto first=c.current();
    CHECK(install(64,1u<<20));auto second=c.current();
    CHECK(!install(128,1u<<20)&&c.state()==StaticDecompileState::Overloaded);
    CHECK(c.retainedBytes()<=limits.retainedResultBytes&&first->result.text.size()==1u<<20);
    failAllocation=0;c.retire();failAllocation=-1;
    CHECK(c.retainedBytes()>2u<<20&&!c.current());
    CHECK(!install(192,1u<<20));first.reset();c.refresh();
    CHECK(install(256,1u<<20)&&c.retainedBytes()<=limits.retainedResultBytes);
    c.retire();second.reset();CHECK(c.retainedBytes()==0);
    auto capacityScope=scope(c,320);uint64_t capacityId=0;
    CHECK(c.request(capacityScope,sourceRequest(c),[&](auto r){capacityId=r.inputs.context;}));
    auto capacityResult=result(capacityScope,capacityId);
    capacityResult.as<DecompileAnalysisOutput>().decomp.text.reserve(4u<<20);
    capacityResult.as<DecompileAnalysisOutput>().decomp.text.clear();
    CHECK(!c.accept(capacityResult,owner())&&c.state()==StaticDecompileState::Overloaded&&c.retainedBytes()==0);
    StaticDecompileLimits one;one.cacheEntries=1;
    StaticDecompileController pinned(one);pinned.synchronize(owner());pinned.ownershipAvailable(true);uint64_t pinId=0;
    auto pinScope=scope(pinned);CHECK(pinned.request(pinScope,sourceRequest(pinned),[&](auto r){pinId=r.inputs.context;}));
    auto pinResult=result(pinScope,pinId);CHECK(pinned.accept(pinResult,owner()));auto pin=pinned.current();
    pinned.retire();pinScope=scope(pinned,64);CHECK(pinned.request(pinScope,sourceRequest(pinned),[&](auto r){pinId=r.inputs.context;}));
    pinResult=result(pinScope,pinId);CHECK(!pinned.accept(pinResult,owner())&&pin->result.text=="return 0;\n");
    pin.reset();CHECK(pinned.retainedBytes()==0);
    StaticDecompileController entries;entries.synchronize(owner());entries.ownershipAvailable(true);
    for(uint64_t i=0;i<20;++i) {
        auto selected=scope(entries,i*32);uint64_t id=0;
        CHECK(entries.request(selected,sourceRequest(entries),[&](auto r){id=r.inputs.context;}));auto delivered=result(selected,id);
        CHECK(entries.accept(delivered,owner())&&StaticDecompileTestAccess::cache(entries)<=16);
    }
    CHECK(StaticDecompileTestAccess::cache(entries)==16);
    StaticDecompileLimits noCache;noCache.cacheBytes=0;
    StaticDecompileController visible(noCache);visible.synchronize(owner());visible.ownershipAvailable(true);uint64_t id=0;
    auto selected=scope(visible);CHECK(visible.request(selected,sourceRequest(visible),[&](auto r){id=r.inputs.context;}));auto delivered=result(selected,id);
    CHECK(visible.accept(delivered,owner())&&visible.current()&&StaticDecompileTestAccess::cache(visible)==0);
}
int main(){
    exactIdentityAndTerminals();metadataAndBounds();retainedStorageBounds();
    StaticDecompileController controller;controller.synchronize(owner());controller.ownershipAvailable(true);
    auto first=scope(controller);uint64_t token=0;int submits=0;
    auto submit=[&](DecompileAnalysisRequest request){++submits;token=request.inputs.context;CHECK(request.region.begin==0);};
    CHECK(controller.request(first,sourceRequest(controller),submit)&&controller.pending()&&submits==1);
    CHECK(controller.request(first,sourceRequest(controller),submit)&&submits==1);
    auto complete=result(first,token);CHECK(controller.accept(complete,owner())&&!controller.pending());
    const auto held=controller.current();CHECK(held&&held->result.lineOrigins[0].valid&&held->result.lineOrigins[0].va==0);
    const auto bytes=controller.retainedBytes();CHECK(bytes>0&&StaticDecompileTestAccess::cache(controller)==1);
    // Optional cache failure cannot lose accepted canonical data or throw.
    failAllocation=0;StaticDecompileTestAccess::remember(controller,held);failAllocation=-1;
    CHECK(controller.current()==held&&StaticDecompileTestAccess::cache(controller)==1);
    auto second=scope(controller,64);uint64_t secondToken=0;
    CHECK(controller.request(second,sourceRequest(controller),[&](auto r){++submits;secondToken=r.inputs.context;}));
    CHECK(controller.request(first,sourceRequest(controller),submit)&&controller.current()==held&&submits==2);
    auto late=result(second,secondToken);CHECK(controller.accept(late,owner())&&controller.current()==held);
    CHECK(controller.request(second,sourceRequest(controller),[&](auto){++submits;})&&submits==2);
    // Source/decoder equality is exact even with the same VA/counters.
    const auto prior=controller.current();auto changed=owner();changed.document={2};
    auto stale=result(first,token);CHECK(!controller.accept(stale,changed)&&!controller.current());
    CHECK(controller.retainedBytes()>=bytes&&held->result.text=="return 0;\n");
    changed.decoder.features.riscvCompressed=!changed.decoder.features.riscvCompressed;
    controller.synchronize(changed);CHECK(controller.owner()==changed);
    controller.synchronize(owner());controller.ownershipAvailable(false);
    CHECK(!controller.request(scope(controller),sourceRequest(controller),[](auto){}));
    controller.authorizeBounded(0);auto bounded=scope(controller);bounded.bounded=true;bounded.boundedGeneration=controller.boundedGeneration();
    CHECK(controller.request(bounded,sourceRequest(controller),[&](auto r){token=r.inputs.context;}));
    CHECK(!controller.boundedAuthorized(1,false)&&!controller.pending());
    auto oldBounded=result(bounded,token);CHECK(!controller.accept(oldBounded,owner()));
    controller.ownershipAvailable(true);controller.refresh();auto refreshed=scope(controller);
    bool bypass=false;CHECK(controller.request(refreshed,sourceRequest(controller),[&](auto r){token=r.inputs.context;bypass=r.inputs.bypassCache;}));CHECK(bypass);
    controller.idle(false);CHECK(!controller.pending()&&controller.state()==StaticDecompileState::Cancelled);
    // Two independently created owners cannot mint the same opaque worker ID.
    StaticDecompileController sibling;sibling.synchronize(owner());sibling.ownershipAvailable(true);uint64_t siblingToken=0;
    CHECK(sibling.request(scope(sibling),sourceRequest(sibling),[&](auto r){siblingToken=r.inputs.context;}));CHECK(siblingToken!=token);
    auto wrong=result(scope(sibling),token);CHECK(!sibling.accept(wrong,owner())&&sibling.pending());
    // Admission and adoption failures are terminal; no half cache is published.
    size_t admissionFaults=0,adoptionFaults=0;
    for(ptrdiff_t fault=0;fault<40;++fault){
        StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);auto selected=scope(c);DecompileAnalysisRequest request=sourceRequest(c);
        std::function<void(DecompileAnalysisRequest)> send=[](auto){};
        failAllocation=fault;bool accepted=c.request(std::move(selected),std::move(request),send);failAllocation=-1;
        if(accepted)break;++admissionFaults;CHECK(!c.pending()&&StaticDecompileTestAccess::cache(c)==0);
    }
    for(ptrdiff_t fault=0;fault<40;++fault){
        StaticDecompileController c;c.synchronize(owner());c.ownershipAvailable(true);auto selected=scope(c);uint64_t id=0;
        CHECK(c.request(selected,sourceRequest(c),[&](auto r){id=r.inputs.context;}));auto delivered=result(selected,id);
        failAllocation=fault;bool accepted=c.accept(delivered,owner());failAllocation=-1;
        if(accepted){CHECK(c.current()&&!c.pending());break;}
        ++adoptionFaults;CHECK(!c.pending()&&!c.current()&&StaticDecompileTestAccess::cache(c)==0);
    }
    CHECK(admissionFaults>=3&&adoptionFaults>=3);
    failAllocation=0;controller.retire();sibling.retire();failAllocation=-1;
    CHECK(!controller.current()&&!sibling.pending()&&held->result.text=="return 0;\n");
    std::printf("Static decompile faults: %zu admission, %zu adoption\n",admissionFaults,adoptionFaults);
    std::printf("static_decompile_controller_test: %d failures\n",failures);return failures?1:0;
}
