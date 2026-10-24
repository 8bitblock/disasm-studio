#include "../src/Core/LiveTextInspection.h"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <new>
using namespace ds;
static long allocationFailure = -1;
void* operator new(size_t size) {
    if (allocationFailure == 0) { allocationFailure = -1; throw std::bad_alloc(); }
    if (allocationFailure > 0) --allocationFailure;
    if (void* memory = std::malloc(size ? size : 1)) return memory;
    throw std::bad_alloc();
}
void operator delete(void* memory) noexcept { std::free(memory); }
void operator delete(void* memory, size_t) noexcept { std::free(memory); }
static LiveTextInspectionOwner owner() {
    LiveTextInspectionOwner result;
    result.pause = {{17, 3}, 4, 5, 6, 0}; result.document = DocumentId{1};
    result.threadIncarnation = 7;
    result.imageGeneration = 2; result.imageRevision = 3; result.projectRevision = 4;
    return result;
}
static LiveTextInspectionScope scopeFor(const LiveTextInspection& cache, const LiveTextInspectionOwner& owner) {
    auto scope=cache.scope(); scope.owner=owner; return scope;
}
int main() {
    auto current = owner();
    const LiveInspectionModule module{RuntimeVA{0}, 4096, 7};
    LiveTextInspection cache({.entries=2,.capturesPerFrame=3});
    assert(cache.observe(current, {&module, 1})); cache.beginFrame(1);
    int calls = 0;
    auto produce = [&]() -> std::optional<std::string> { ++calls; return "owned string"; };
    assert(cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce) == "owned string");
    assert(cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce) == "owned string" && calls == 1);
    assert(cache.capture(scopeFor(cache, current), LiveInspectionTextKind::InlineString, RuntimeVA{0}, [] { return std::optional<std::string>(""); })->empty());
    assert(cache.find(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}));
    assert(cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{1}, produce));
    assert(cache.size() == 2 && !cache.find(scopeFor(cache, current), LiveInspectionTextKind::InlineString, RuntimeVA{0}));
    assert(!cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{2}, produce));
    const auto callsBefore = calls;
    auto changed = current; ++changed.pause.tid;
    assert(!cache.find(scopeFor(cache, changed), LiveInspectionTextKind::Pointer, RuntimeVA{0}));
    assert(cache.observe(changed, {&module, 1}));
    assert(!cache.capture(scopeFor(cache, changed), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce) && calls == callsBefore);
    cache.beginFrame(2);
    assert(cache.capture(scopeFor(cache, changed), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce));
    auto newModule = module; ++newModule.loadGeneration;
    const auto oldScope=cache.scope();
    assert(cache.observe(changed, {&newModule, 1}) && cache.size() == 0);
    assert(!cache.capture(oldScope, LiveInspectionTextKind::Pointer, RuntimeVA{2}, produce));
    assert(!cache.capture(scopeFor(cache, changed), LiveInspectionTextKind::Pointer, RuntimeVA{2}, [&]() -> std::optional<std::string> {
        cache.reset(); return "retired during native capture";
    }));
    assert(cache.size() == 0);
    cache.beginFrame(3); assert(cache.observe(current, {&module, 1}));
    assert(!cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, [] { return std::optional<std::string>{}; }));
    assert(cache.size() == 0); // unknown is never cached as an empty description
    assert(cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce));
    allocationFailure = 0;
    assert(!cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{3}, produce));
    assert(cache.size() == 1 && cache.find(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}));
    assert(allocationFailure == -1);
    auto invalid = current; invalid.pause = {};
    assert(!cache.observe(invalid, {}) && cache.size() == 0);
    auto badModule = module; badModule.loadGeneration = 0;
    assert(!cache.observe(current, {&badModule, 1}));
    assert(cache.observe(current, {&module, 1}));
    allocationFailure = 0;
    assert(!cache.observe(changed, {&module, 1}) && !cache.owns(current) && !cache.owns(changed));
    cache.beginFrame(4); assert(cache.observe(current, {}));
    std::string capacity; capacity.reserve(3u * 1024u * 1024u); capacity = "short";
    assert(!cache.capture(scopeFor(cache, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, [&]() { return std::optional<std::string>(std::move(capacity)); }));
    assert(cache.size() == 0);
    for (int dimension = 0; dimension < 24; ++dimension) {
        LiveTextInspection scoped; scoped.beginFrame(1); assert(scoped.observe(current, {}));
        assert(scoped.capture(scopeFor(scoped, current), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce));
        auto other = current;
        switch (dimension) {
            case 0: ++other.pause.target.sessionGeneration; break;
            case 1: ++other.pause.controlEpoch; break;
            case 2: ++other.pause.stopGeneration; break;
            case 3: ++other.liveRevision; break;
            case 4: ++other.projectRevision; break;
            case 5: ++other.imageRevision; break;
            case 6: other.document = DocumentId{2}; break;
            case 7: other.is32 = true; break;
            case 8: ++other.registers.rax; break;
            case 9: other.decoder.arch = Arch::X86; break;
            case 10: ++other.imageGeneration; break;
            case 11: ++other.namesRevision; break;
            case 12: ++other.symbolOptionsRevision; break;
            case 13: ++other.pause.target.pid; break;
            case 14: ++other.pause.rip; ++other.registers.rip; break;
            case 15: ++other.functionsRevision; break;
            case 16: ++other.functionNamesRevision; break;
            case 17: ++other.symbolRevision; break;
            case 18: other.imageMapped = true; break;
            case 19: other.mappedImageBase = RuntimeVA{4096}; break;
            case 20: ++other.mappedImageSize; break;
            case 21: ++other.symbolGeneration; break;
            case 22: ++other.memoryObservationRevision; break;
            case 23: ++other.threadIncarnation; break;
        }
        assert(!scoped.find(scopeFor(scoped, other), LiveInspectionTextKind::Pointer, RuntimeVA{0}));
        assert(scoped.observe(other, {}) && scoped.size() == 0);
    }
    const auto beforePending = cache.scope();
    auto pendingMemory = current; pendingMemory.memoryMutationPending = true;
    assert(!cache.observe(pendingMemory, {}) && !cache.owns(beforePending) && cache.size() == 0);
    assert(std::string_view(cache.diagnostic()).find("pending") != std::string_view::npos);
    assert(!cache.capture(scopeFor(cache, pendingMemory), LiveInspectionTextKind::Pointer, RuntimeVA{0}, produce));
    LiveTextInspection memory; memory.beginFrame(1); assert(memory.observe(current,{}));
    assert(memory.capture(memory.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},produce));
    assert(memory.validateMemory(memory.scope(),{current.memoryObservationRevision,false,true}));
    const auto beforeWrite=memory.scope();
    assert(!memory.validateMemory(beforeWrite,{current.memoryObservationRevision+1,false,true}) && !memory.owns(beforeWrite));
    assert(!memory.find(beforeWrite,LiveInspectionTextKind::Pointer,RuntimeVA{0}));
    assert(memory.observe(current,{}));
    assert(!memory.validateMemory(memory.scope(),{current.memoryObservationRevision,true,true}));
    assert(std::string_view(memory.diagnostic()).find("pending") != std::string_view::npos);
    assert(memory.observe(current,{}));
    assert(!memory.validateMemory(memory.scope(),{})); // busy/unknown cannot be treated as a current empty result
    LiveTextInspection bounded({.modules=2,.entries=1,.textBytes=32,
        .retainedBytes=sizeof(LiveTextInspection)+2*sizeof(LiveInspectionModule)+512,.capturesPerFrame=10});
    bounded.beginFrame(1); assert(bounded.observe(current,{&module,1}));
    assert(bounded.retainedBytes()==sizeof(LiveTextInspection)+sizeof(LiveInspectionModule));
    assert(bounded.capture(bounded.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},produce));
    const auto bytes=bounded.retainedBytes(), token=bounded.scope().generation;
    allocationFailure=0;
    assert(bounded.observe(current,{&module,1})); // unchanged observation must allocate nothing
    assert(allocationFailure==0 && bounded.scope().generation==token && bounded.retainedBytes()==bytes);
    allocationFailure=-1;
    assert(!bounded.capture(bounded.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{1},[]{return std::optional<std::string>(std::string(33,'x'));}));
    assert(bounded.size()==1 && bounded.find(bounded.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0}));
    LiveInspectionModule overflowing{RuntimeVA{UINT64_MAX},2,1};
    assert(!bounded.observe(current,{&overflowing,1}) && !bounded.owns(current));
    assert(bounded.retainedBytes()==sizeof(LiveTextInspection));
    const LiveInspectionModule unknownExtent{RuntimeVA{0},0,1};
    assert(bounded.observe(current,{&unknownExtent,1})); // incarnation known, extent explicitly unknown
    auto missingDocument=current; missingDocument.document={};
    assert(!bounded.observe(missingDocument,{}));
    auto missingImage=current; missingImage.imageGeneration=0;
    assert(!bounded.observe(missingImage,{}));
    auto missingThread=current; missingThread.threadIncarnation=0;
    assert(!bounded.observe(missingThread,{}));
    LiveTextInspection noStorage({.retainedBytes=sizeof(LiveTextInspection)-1});
    assert(!noStorage.observe(current,{}));
    LiveTextInspection noModules({.modules=0});
    assert(!noModules.observe(current,{&module,1}));
    LiveTextInspection validation({.capturesPerFrame=1});validation.beginFrame(1);assert(validation.observe(current,{}));
    int nativeReads=0;
    assert(validation.validate(validation.scope(),[&]{++nativeReads;return true;}));
    assert(validation.validate(validation.scope(),[&]{++nativeReads;return true;}) && nativeReads==1);
    validation.beginFrame(2);const auto validated=validation.scope();
    assert(!validation.validate(validated,[&]{++nativeReads;return false;}) && !validation.owns(validated));
    assert(validation.observe(current,{}));
    assert(validation.validate(validation.scope(),[&]{++nativeReads;return true;}));
    validation.reset();assert(validation.observe(current,{}));
    assert(!validation.validate(validation.scope(),[&]{++nativeReads;return true;}) && nativeReads==3);
    assert(*validation.diagnostic()); // owner churn cannot bypass the native validation bound
    LiveTextInspection registerHints({.capturesPerFrame=2});registerHints.beginFrame(1);
    assert(registerHints.observe(current,{}));const auto hintOwner=registerHints.scope();
    assert(registerHints.capture(hintOwner,LiveInspectionTextKind::RegisterString,RuntimeVA{0},produce));
    const auto hintCalls=calls;
    assert(registerHints.capture(hintOwner,LiveInspectionTextKind::RegisterString,RuntimeVA{0},produce) && calls==hintCalls);
    assert(!registerHints.capture(hintOwner,LiveInspectionTextKind::RegisterString,RuntimeVA{1},[]{return std::optional<std::string>{};}));
    assert(!registerHints.find(hintOwner,LiveInspectionTextKind::RegisterString,RuntimeVA{1}));
    assert(!registerHints.capture(hintOwner,LiveInspectionTextKind::Pointer,RuntimeVA{0},produce) && calls==hintCalls);
    ++current.threadIncarnation;assert(registerHints.observe(current,{}));
    assert(!registerHints.find(hintOwner,LiveInspectionTextKind::RegisterString,RuntimeVA{0}));
    assert(!registerHints.capture(registerHints.scope(),LiveInspectionTextKind::RegisterString,RuntimeVA{0},produce));
    registerHints.beginFrame(2);
    const auto knownEmpty=registerHints.capture(registerHints.scope(),LiveInspectionTextKind::RegisterString,RuntimeVA{0},[]{return std::optional<std::string>("");});
    assert(knownEmpty && knownEmpty->empty()); // a complete known-empty observation is distinct from unread
    // Pending enrichment retries metadata without another native byte capture.
    LiveTextInspection deferred({.entries=4,.textBytes=32,.capturesPerFrame=2});
    auto deferredOwner=current;deferredOwner.symbolGeneration=9;deferredOwner.symbolRevision=1;
    deferred.beginFrame(1);assert(deferred.observe(deferredOwner,{}));
    for(uint64_t address=0;address<2;++address){
        assert(deferred.capture(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{address},produce));
        deferred.deferEnrichment(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{address});
    }
    int enrichCalls=0;
    auto stillPending=[&]{++enrichCalls;return LiveTextInspection::Enrichment{{},true};};
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},stillPending));
    assert(enrichCalls==0);
    deferred.beginFrame(2);
    for(unsigned repeat=0;repeat<10;++repeat)
        for(uint64_t address=0;address<2;++address)
            assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{address},stillPending));
    assert(enrichCalls==2 && deferred.enrichmentsThisFrame()==2 && deferred.capturesThisFrame()==0);
    const auto pendingScope=deferred.scope();++deferredOwner.symbolRevision;
    assert(deferred.observe(deferredOwner,{}) && deferred.size()==2 && !deferred.owns(pendingScope));
    assert(!deferred.enrich(pendingScope,LiveInspectionTextKind::Pointer,RuntimeVA{0},stillPending));
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},stillPending));
    assert(enrichCalls==2); // scope churn did not replenish either budget
    deferred.beginFrame(3);const auto deferredBytes=deferred.retainedBytes();
    allocationFailure=0;
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[]{
        return LiveTextInspection::Enrichment{std::string(24,'s'),false};
    })=="owned string");
    assert(allocationFailure==-1 && deferred.retainedBytes()==deferredBytes &&
        deferred.enrichmentPending(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0}));
    deferred.beginFrame(4);
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[]{
        return LiveTextInspection::Enrichment{std::string(33,'x'),false};
    })=="owned string");
    assert(deferred.retainedBytes()==deferredBytes && *deferred.diagnostic());
    deferred.beginFrame(5);
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[]{
        return LiveTextInspection::Enrichment{std::string("resolved"),false};
    })=="resolved");
    assert(!deferred.enrichmentPending(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0}));
    assert(deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},stillPending)=="resolved" && enrichCalls==2);
    deferred.beginFrame(6);auto staleEnrichment=deferred.scope();++deferredOwner.pause.stopGeneration;
    assert(deferred.observe(deferredOwner,{}) && deferred.size()==0);
    assert(!deferred.enrich(staleEnrichment,LiveInspectionTextKind::Pointer,RuntimeVA{1},stillPending));
    assert(deferred.capture(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},produce));
    deferred.deferEnrichment(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0});
    deferred.beginFrame(7);
    assert(!deferred.enrich(deferred.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[&]{
        deferred.reset();return LiveTextInspection::Enrichment{std::string("stale completion"),false};
    }));
    assert(deferred.size()==0);
    // Revision zero never carries pending text across scopes, even when the
    // service generation is known. Fresh byte observations remain permitted.
    for (bool oldRevisionUnknown : {true, false}) {
        LiveTextInspection zeroRevision;
        auto beforeOwner=current;
        beforeOwner.symbolGeneration=9;
        beforeOwner.symbolRevision=oldRevisionUnknown ? 0 : 1;
        zeroRevision.beginFrame(1);
        assert(zeroRevision.observe(beforeOwner,{}));
        const auto beforeScope=zeroRevision.scope();
        int byteCaptures=0, symbolPolls=0;
        auto captureBytes=[&]{++byteCaptures;return std::optional<std::string>("captured bytes");};
        assert(zeroRevision.capture(beforeScope,LiveInspectionTextKind::Pointer,RuntimeVA{0},captureBytes));
        zeroRevision.deferEnrichment(beforeScope,LiveInspectionTextKind::Pointer,RuntimeVA{0});
        assert(zeroRevision.enrichmentPending(beforeScope,LiveInspectionTextKind::Pointer,RuntimeVA{0}));
        auto afterOwner=beforeOwner;
        afterOwner.symbolRevision=oldRevisionUnknown ? 1 : 0;
        assert(zeroRevision.observe(afterOwner,{}));
        assert(!zeroRevision.owns(beforeScope) && zeroRevision.size()==0);
        assert(!zeroRevision.enrichmentPending(zeroRevision.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0}));
        zeroRevision.beginFrame(2);
        auto pollSymbol=[&]{++symbolPolls;return LiveTextInspection::Enrichment{std::string("resolved"),false};};
        assert(!zeroRevision.enrich(beforeScope,LiveInspectionTextKind::Pointer,RuntimeVA{0},pollSymbol));
        assert(!zeroRevision.enrich(zeroRevision.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},pollSymbol));
        assert(byteCaptures==1 && symbolPolls==0);
        assert(zeroRevision.capture(zeroRevision.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},captureBytes));
        assert(byteCaptures==2); // only a fresh exact-owner capture can replace retired text
    }
    std::puts("live text inspection: passed");
}
