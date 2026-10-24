#include "Core/NativeStackObservation.h"
#include <cassert>
#include <cstdio>
#include <cstring>
#include <new>
#include <cstdlib>
using namespace ds;
static bool refuseAllocation=false;
void* operator new(size_t size){if(refuseAllocation)throw std::bad_alloc();if(auto* p=std::malloc(size?size:1))return p;throw std::bad_alloc();}
void operator delete(void* p)noexcept{std::free(p);} void operator delete(void* p,size_t)noexcept{std::free(p);}
static NativeStackOwner owner(){NativeStackOwner out;out.inspection.generation=3;auto& i=out.inspection.owner;
    i.pause={{1,2},3,4,5,0};i.document=DocumentId{1};i.imageGeneration=2;i.memoryObservationRevision=7;
    i.registers.rsp=0;i.registers.rip=0;i.threadIncarnation=6;out.thread={i.pause.target,5,6};return out;}
struct Source {
    NativeStackObservation* observation=nullptr;
    uint64_t bytes=0x8877665544332211ull;size_t got=8;bool valid=true,retireOnRead=false,throwOnRead=false,reenter=false,reenterFullOnly=false;
    unsigned reads=0,full=0,cheap=0;RuntimeVA last{};size_t width=0;
    NativeStackObservation::Reader reader(){return {this,[](void* context,bool full){auto& s=*static_cast<Source*>(context);
        full?++s.full:++s.cheap;
        if(s.reenter&&(!s.reenterFullOnly||full)){s.reenter=false;const auto other=s.observation->scope();(void)s.observation->value(other,1,s.reader());}
        return s.valid;},[](void* context,RuntimeVA address,void* output,size_t width){auto& s=*static_cast<Source*>(context);
        ++s.reads;s.last=address;s.width=width;if(s.throwOnRead)throw std::bad_alloc();
        std::memcpy(output,&s.bytes,width);if(s.retireOnRead)s.observation->reset();return s.got;}};}
};
int main(){
    // Both components describe the same captured native thread. Contradictory
    // incarnations must not admit values or actions even when every pause field
    // and register is identical. Keep genuine coordinated rollover supported.
    for(unsigned changedComponent=0;changedComponent<2;++changedComponent){
        NativeStackObservation exact;Source native{&exact};const auto original=owner();
        exact.beginFrame(1);assert(exact.observe(original));const auto originalScope=exact.scope();
        assert(exact.value(originalScope,0,native.reader()).known());
        const auto originalAction=exact.prepareAction(originalScope,0,native.reader());assert(originalAction);
        auto contradictory=original;
        if(changedComponent==0)++contradictory.thread.incarnation;
        else ++contradictory.inspection.owner.threadIncarnation;
        if(contradictory.valid()){
            std::printf("FAIL: contradictory stack/inspection thread incarnation was admitted (%u)\n",changedComponent);
            return 1;
        }
        const auto reads=native.reads;
        assert(!exact.observe(contradictory)&&!exact.owns(originalScope));
        assert(!exact.value(originalScope,0,native.reader()).known());
        assert(!exact.prepareAction(originalScope,0,native.reader()));
        assert(!exact.validateAction(*originalAction,native.reader())&&native.reads==reads);
        auto next=original;++next.thread.incarnation;++next.inspection.owner.threadIncarnation;
        assert(next.valid()&&exact.observe(next));const auto nextScope=exact.scope();
        assert(exact.value(nextScope,0,native.reader()).known());
        assert(!exact.validateAction(*originalAction,native.reader()));
        const auto nextAction=exact.prepareAction(nextScope,0,native.reader());
        assert(nextAction&&exact.validateAction(*nextAction,native.reader()));
    }
    NativeStackObservation observations;Source source{&observations};auto initial=owner();
    observations.beginFrame(1);assert(observations.observe(initial));const auto scope=observations.scope();
    refuseAllocation=true;auto first=observations.value(scope,0,source.reader());refuseAllocation=false;
    assert(first.known()&&first.address==RuntimeVA{0}&&first.value==source.bytes&&first.width==8&&source.reads==1);
    assert(observations.value(scope,0,source.reader()).known()&&source.reads==1);
    observations.beginFrame(2);assert(observations.value(scope,0,source.reader()).known()&&source.reads==1&&observations.fullChecksThisFrame()==1);
    source.bytes=0;assert(!observations.prepareAction(scope,0,source.reader()));
    assert(observations.value(scope,0,source.reader()).value==0);
    const auto action=observations.prepareAction(scope,0,source.reader());
    assert(action&&action->address==RuntimeVA{0}&&action->original==0&&source.reads==3);
    assert(observations.validateAction(*action,source.reader()));source.bytes=1;assert(!observations.validateAction(*action,source.reader()));
    source.got=3;const auto partial=observations.value(scope,1,source.reader());
    assert(partial.state==NativeStackState::Partial&&partial.value==0&&partial.bytesRead==3);
    const auto before=source.reads;assert(!observations.value(scope,1,source.reader()).known()&&source.reads==before);
    observations.beginFrame(3);source.got=8;assert(observations.value(scope,1,source.reader()).known()&&source.reads==before+1);
    source.valid=false;assert(!observations.value(scope,0,source.reader()).known()&&!observations.owns(scope));source.valid=true;
    assert(observations.observe(initial));const auto restored=observations.scope();assert(!observations.validateAction(*action,source.reader()));
    source.retireOnRead=true;assert(!observations.value(restored,0,source.reader()).known());source.retireOnRead=false;
    assert(observations.observe(initial));source.throwOnRead=true;assert(!observations.value(observations.scope(),0,source.reader()).known());source.throwOnRead=false;
    assert(observations.observe(initial));source.got=9;assert(!observations.value(observations.scope(),0,source.reader()).known());source.got=8;
    for(unsigned mutation=0;mutation<12;++mutation){auto next=initial;
        switch(mutation){case 0:++next.inspection.owner.pause.target.sessionGeneration;break;
        case 1:++next.inspection.owner.pause.controlEpoch;break;case 2:++next.inspection.owner.pause.stopGeneration;break;
        case 3:++next.thread.incarnation;break;case 4:next.thread.incarnation=0;break;
        case 5:++next.inspection.owner.registers.rbx;break;case 6:++next.inspection.owner.memoryObservationRevision;break;
        case 7:next.inspection.owner.document=DocumentId{2};break;case 8:++next.inspection.owner.imageGeneration;break;
        case 9:++next.inspection.generation;break;case 10:next.inspection.owner.mappedImageBase=RuntimeVA{1};break;
        case 11:next.inspection.owner.memoryMutationPending=true;break;}
        assert(observations.observe(initial));const auto old=observations.scope();(void)observations.observe(next);
        assert(!observations.owns(old)&&!observations.value(old,0,source.reader()).known());}
    auto wow=initial;wow.inspection.owner.is32=true;wow.inspection.owner.registers.rsp=UINT32_MAX-3;
    assert(NativeStackObservation::address(wow,0)==RuntimeVA{UINT32_MAX-3});assert(!NativeStackObservation::address(wow,1));
    assert(observations.observe(wow));observations.beginFrame(4);source.got=4;source.bytes=UINT64_MAX;
    auto narrow=observations.value(observations.scope(),0,source.reader());assert(narrow.known()&&narrow.value==UINT32_MAX&&narrow.width==4);
    wow.inspection.owner.registers.rsp=UINT32_MAX-2;assert(!NativeStackObservation::address(wow,0));
    auto wide=initial;wide.inspection.owner.registers.rsp=UINT64_MAX-7;
    assert(NativeStackObservation::address(wide,0)&&!NativeStackObservation::address(wide,1));
    wide.inspection.owner.registers.rsp=UINT64_MAX-6;assert(!NativeStackObservation::address(wide,0));
    assert(!NativeStackObservation::address(initial,128));
    NativeStackObservation bounded({.readsPerFrame=2,.fullChecksPerFrame=5,.probesPerFrame=8});source.observation=&bounded;source.got=8;
    bounded.beginFrame(1);assert(bounded.observe(initial));assert(bounded.value(bounded.scope(),0,source.reader()).known());
    auto churn=initial;for(unsigned i=0;i<5;++i){++churn.inspection.owner.projectRevision;assert(bounded.observe(churn));(void)bounded.value(bounded.scope(),0,source.reader());}
    assert(bounded.readsThisFrame()==2&&bounded.fullChecksThisFrame()==4&&bounded.probesThisFrame()<=8&&*bounded.diagnostic());
    bounded.beginFrame(2);assert(bounded.value(bounded.scope(),0,source.reader()).known());
    source.reenter=true;assert(bounded.value(bounded.scope(),0,source.reader()).known()&&bounded.retainedCount()==2);
    const auto fixed=bounded.retainedBytes();assert(fixed==sizeof(NativeStackObservation)&&fixed<16384);
    NativeStackObservation reentrant({.readsPerFrame=1,.fullChecksPerFrame=5});source.observation=&reentrant;
    reentrant.beginFrame(1);assert(reentrant.observe(initial));source.reenter=true;source.reenterFullOnly=true;
    assert(reentrant.value(reentrant.scope(),0,source.reader()).state==NativeStackState::Deferred);
    assert(reentrant.readsThisFrame()==1&&reentrant.fullChecksThisFrame()==3&&reentrant.retainedCount()==1);
    std::printf("native_stack_observation_test: ownership, bounds, action rereads and fixed storage passed\n");
}
