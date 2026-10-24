#include "../src/Core/NativeWatchObservation.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <new>
using namespace ds;
static long failAllocation=-1;
void* operator new(size_t size) {
    if(failAllocation==0){failAllocation=-1;throw std::bad_alloc();}
    if(failAllocation>0)--failAllocation;
    if(void* p=std::malloc(size?size:1))return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);}
struct Programs {
    std::vector<CondOperand> operands;
    std::vector<bool> parsed;
    Programs(std::initializer_list<const char*> expressions) {
        for(auto text:expressions){operands.emplace_back();parsed.push_back(CompileExpression(text,operands.back()));}
    }
};
static NativeWatchOwner owner() {
    NativeWatchOwner value;
    value.intent={DocumentId{1},2,3};value.pause={{11,12},13,14,15,0};
    value.imageRevision=4;value.projectRevision=5;value.memoryRevision=6;
    value.registers.rax=0x11223344deadbeefull;value.registers.rbx=0xaabbccddeeff1234ull;
    value.registers.r8=0xffffeeee12345678ull;value.registers.rflags=0x202;
    return value;
}
static void install(NativeWatchObservation& observations,const Programs& programs,NativeWatchOwner current) {
    assert(observations.bind(current.intent,programs.operands,programs.parsed));
    assert(observations.observe(current));observations.beginFrame(1);
}
int main() {
    const Programs aliases{"rax","eax","ax","al","ah","bh","r8d","r8w","r8b","rip","eip","flags","eflags","xmm0","[]"};
    auto current=owner();NativeWatchObservation observations;install(observations,aliases,current);
    int calls=0;
    auto read=[&](RuntimeVA,unsigned)->std::optional<uint64_t>{++calls;return 0;};
    const uint64_t expected[]={0x11223344deadbeefull,0xdeadbeef,0xbeef,0xef,0xbe,0x12,0x12345678,0x5678,0x78,0,0,0x202,0x202};
    const unsigned widths[]={64,32,16,8,8,8,32,16,8,64,32,16,32};
    for(size_t i=0;i<std::size(expected);++i){const auto result=observations.evaluate(observations.scope(),i,read);assert(result.known() && result.value==expected[i] && result.width==widths[i]);}
    assert(observations.evaluate(observations.scope(),1,read).signedValue()==-559038737);
    assert(observations.evaluate(observations.scope(),4,read).signedValue()==-66);
    assert(observations.evaluate(observations.scope(),13,read).state==WatchValueState::UnsupportedRegister);
    assert(observations.evaluate(observations.scope(),14,read).state==WatchValueState::ParseError && calls==0);
    const auto old=observations.scope();current.is32=true;assert(observations.observe(current));
    assert(observations.evaluate(old,0,read).state==WatchValueState::Stale);
    auto wow=observations.evaluate(observations.scope(),0,read);assert(wow.value==0xdeadbeef && wow.width==32);
    assert(observations.evaluate(observations.scope(),6,read).state==WatchValueState::UnsupportedRegister);

    const Programs memory{"[0]","[1]","[rax-1]","[0xfffffffffffffffc]","[0xffffffffffffffff+1]","[0xffffffff]"};
    current=owner();++current.intent.watchGeneration;current.registers.rax=0;
    assert(observations.bind(current.intent,memory.operands,memory.parsed));assert(observations.observe(current));observations.beginFrame(2);
    auto exactRead=[&](RuntimeVA address,unsigned bytes)->std::optional<uint64_t>{++calls;assert(address.value()<2 && bytes==8);return address.value()==0?std::optional<uint64_t>(0):std::nullopt;};
    auto zero=observations.evaluate(observations.scope(),0,exactRead);assert(zero.known() && zero.value==0 && zero.width==64);
    auto unavailable=observations.evaluate(observations.scope(),1,exactRead);assert(!unavailable.known() && unavailable.state==WatchValueState::Unavailable);
    const int beforeRetry=calls;
    assert(!observations.evaluate(observations.scope(),1,exactRead).known() && calls==beforeRetry);
    assert(!observations.evaluate(observations.scope(),2,exactRead).known() && calls==beforeRetry);
    assert(!observations.evaluate(observations.scope(),3,exactRead).known() && calls==beforeRetry);
    assert(observations.evaluate(observations.scope(),4,exactRead).known()); // defined unsigned wrap lands on valid VA0
    observations.beginFrame(3);assert(!observations.evaluate(observations.scope(),1,exactRead).known() && calls==beforeRetry+2);
    current.is32=true;assert(observations.observe(current));
    auto read32=[](RuntimeVA address,unsigned bytes)->std::optional<uint64_t>{assert(address.value()==0 && bytes==4);return UINT64_MAX;};
    const auto narrow=observations.evaluate(observations.scope(),0,read32);assert(narrow.known() && narrow.value==UINT32_MAX && narrow.width==32 && narrow.signedValue()==-1);
    assert(!observations.evaluate(observations.scope(),5,read32).known()); // cannot read across 32-bit address extent

    const Programs extremeDisplacements{"[0-0x8000000000000000]","[0x8000000000000000-0x8000000000000000]"};
    current=owner();current.intent.watchGeneration+=2;
    install(observations,extremeDisplacements,current);uint64_t requested=0;
    auto extremeRead=[&](RuntimeVA address,unsigned bytes)->std::optional<uint64_t>{requested=address.value();assert(bytes==8);return requested;};
    assert(observations.evaluate(observations.scope(),0,extremeRead).known()&&requested==0x8000000000000000ull);
    assert(observations.evaluate(observations.scope(),1,extremeRead).known()&&requested==0);

    const Programs duplicate{"[0]","[0]","[0]"};current=owner();++current.intent.watchGeneration;
    NativeWatchObservation bounded({.results=2,.evaluationsPerFrame=3,.readsPerFrame=2});install(bounded,duplicate,current);
    assert(bounded.evaluate(bounded.scope(),0,read).known());assert(bounded.evaluate(bounded.scope(),1,read).known());
    assert(bounded.evaluate(bounded.scope(),2,read).state==WatchValueState::Deferred && bounded.readsThisFrame()==2);
    ++current.memoryRevision;assert(bounded.observe(current));
    assert(bounded.evaluate(bounded.scope(),0,read).state==WatchValueState::Deferred); // churn cannot replenish budgets
    bounded.beginFrame(2);assert(!*bounded.diagnostic());assert(bounded.evaluate(bounded.scope(),0,read).known());assert(bounded.evaluate(bounded.scope(),1,read).known());
    bounded.beginFrame(3);assert(bounded.evaluate(bounded.scope(),0,read).known());assert(bounded.evaluationsThisFrame()==0);
    assert(bounded.evaluate(bounded.scope(),2,read).known() && bounded.resultCount()==2);
    const auto readCount=bounded.readsThisFrame();assert(bounded.evaluate(bounded.scope(),1,read).known() && bounded.readsThisFrame()==readCount+1);
    const auto savedBytes=bounded.retainedBytes();
    failAllocation=0;assert(bounded.bind(current.intent,duplicate.operands,duplicate.parsed) && failAllocation==0);failAllocation=-1;
    assert(bounded.retainedBytes()==savedBytes);
    bounded.beginFrame(4);failAllocation=0;
    assert(bounded.evaluate(bounded.scope(),0,read).known());assert(failAllocation==-1 && bounded.resultCount()==2); // prepared node failure preserves old cache
    ++current.intent.watchGeneration;failAllocation=0;
    assert(!bounded.bind(current.intent,duplicate.operands,duplicate.parsed) && failAllocation==-1);
    assert(bounded.evaluate(bounded.scope(),0,read).state==WatchValueState::Stale);

    NativeWatchObservation reentrant;current=owner();install(reentrant,duplicate,current);
    const auto captured=reentrant.scope();
    auto retireDuringRead=[&](RuntimeVA,unsigned)->std::optional<uint64_t>{auto next=current;++next.memoryRevision;assert(reentrant.observe(next));return 17;};
    assert(reentrant.evaluate(captured,0,retireDuringRead).state==WatchValueState::Stale && reentrant.resultCount()==0);
    assert(!reentrant.validateMemory(reentrant.scope(),current.memoryRevision,false,true));
    assert(reentrant.observe(current));assert(!reentrant.validateMemory(reentrant.scope(),current.memoryRevision,true,true));
    assert(reentrant.observe(current));assert(!reentrant.validateMemory(reentrant.scope(),current.memoryRevision,false,false));
    auto pending=current;pending.memoryPending=true;assert(!reentrant.observe(pending));
    assert(std::string_view(reentrant.diagnostic()).find("pending")!=std::string_view::npos);
    NativeWatchObservation noStorage({.retainedBytes=sizeof(NativeWatchObservation)-1});
    assert(!noStorage.bind(current.intent,duplicate.operands,duplicate.parsed));
    NativeWatchObservation noRows({.expressions=2});assert(!noRows.bind(current.intent,duplicate.operands,duplicate.parsed));
    auto invalid=current;invalid.pause={};assert(!observations.observe(invalid));

    // Native context capture is bounded independently of memory reads. A
    // retained hit uses the cheap revision probe; canonical native register
    // edits advance that revision even when the pause token stays the same.
    NativeWatchObservation checked({.nativeChecksPerFrame=5});current=owner();
    install(checked,aliases,current);
    struct Validation { unsigned calls=0; bool valid=true; } validation;
    NativeWatchObservation::Reader checkedReader{&validation,nullptr,[](void* data){
        auto& state=*static_cast<Validation*>(data);++state.calls;return state.valid;
    }};
    assert(checked.evaluate(checked.scope(),0,checkedReader).known() && validation.calls==2);
    assert(checked.validateMemory(checked.scope(),current.memoryRevision,false,true));
    assert(checked.evaluate(checked.scope(),0,checkedReader).known() && validation.calls==2);
    assert(!checked.validateMemory(checked.scope(),current.memoryRevision+1,false,true) && checked.resultCount()==0);
    validation.valid=false;assert(checked.observe(current));
    assert(checked.evaluate(checked.scope(),0,checkedReader).state==WatchValueState::Stale);
    validation.valid=true;assert(checked.observe(current));
    assert(checked.evaluate(checked.scope(),0,checkedReader).known() && validation.calls==5);
    assert(checked.evaluate(checked.scope(),1,checkedReader).state==WatchValueState::Deferred && validation.calls==5);
    checked.beginFrame(2);validation.calls=0;++current.memoryRevision;assert(checked.observe(current));
    checkedReader.current=[](void* data){return ++static_cast<Validation*>(data)->calls!=2;};
    assert(checked.evaluate(checked.scope(),0,checkedReader).state==WatchValueState::Stale && checked.resultCount()==0);

    // A same-owner validator can reenter and consume the shared check budget.
    // Its caller cannot publish without its own final validation.
    NativeWatchObservation nested({.nativeChecksPerFrame=2});install(nested,aliases,current);
    struct Reentry { NativeWatchObservation& owner; } reentry{nested};
    const auto deferred=nested.evaluate(nested.scope(),0,NativeWatchObservation::Reader{&reentry,nullptr,[](void* data){
        auto& value=static_cast<Reentry*>(data)->owner;
        assert(value.validate(value.scope(),[]{return true;}));return true;
    }});
    assert(deferred.state==WatchValueState::Deferred && nested.nativeChecksThisFrame()==2 && nested.resultCount()==0);

    // Every identity dimension retires a warm result, including unchanged-RIP
    // stops and image replacement that happens to preserve watch generation.
    for(unsigned dimension=0;dimension<13;++dimension) {
        NativeWatchObservation exact;install(exact,aliases,current);const auto previous=exact.scope();
        assert(exact.evaluate(previous,0,read).known());auto replacement=current;
        switch(dimension) {
        case 0:++replacement.intent.document.value;break;
        case 1:++replacement.intent.imageGeneration;break;
        case 2:++replacement.intent.watchGeneration;break;
        case 3:++replacement.imageRevision;break;
        case 4:++replacement.projectRevision;break;
        case 5:++replacement.pause.target.pid;break;
        case 6:++replacement.pause.target.sessionGeneration;break;
        case 7:++replacement.pause.controlEpoch;break;
        case 8:++replacement.pause.stopGeneration;break;
        case 9:++replacement.pause.tid;break;
        case 10:++replacement.registers.rbx;break;
        case 11:++replacement.memoryRevision;break;
        case 12:replacement.is32=true;break;
        }
        if(dimension<3)assert(exact.bind(replacement.intent,aliases.operands,aliases.parsed));
        assert(exact.observe(replacement));assert(!exact.owns(previous) && exact.resultCount()==0);
    }
    std::puts("native watch observation: passed");
}
