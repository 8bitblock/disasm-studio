#include "Core/LiveTextInspection.h"
#include "Core/SymbolService.h"
#include <atomic>
#include <cassert>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>
using namespace ds;
static thread_local long allocationFailure=-1;
static thread_local std::atomic_bool* allocationEntered=nullptr;
static thread_local std::atomic_bool* allocationRelease=nullptr;
void* operator new(size_t size) {
    if (allocationEntered) {
        auto* entered=allocationEntered; auto* release=allocationRelease;
        allocationEntered=nullptr; allocationRelease=nullptr;
        entered->store(true);
        while (!release->load()) std::this_thread::yield();
    }
    if (allocationFailure==0) { allocationFailure=-1; throw std::bad_alloc(); }
    if (allocationFailure>0) --allocationFailure;
    if (void* value=std::malloc(size?size:1)) return value;
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value,size_t) noexcept { std::free(value); }
struct BackendState {
    std::mutex mutex; std::condition_variable wake;
    bool block=false,entered=false,released=false;
    std::atomic_size_t resolves=0;
};
class Backend final:public ISymbolServiceBackend {
    std::shared_ptr<BackendState> state_;
public:
    explicit Backend(std::shared_ptr<BackendState> state):state_(std::move(state)){}
    void configure(const SymbolResolverOptions&) override {}
    void reset() override {}
    bool useLive(void*) override { return true; }
    bool useBinary(const std::string&,uint64_t) override {
        std::unique_lock lock(state_->mutex); state_->entered=true; state_->wake.notify_all();
        state_->wake.wait(lock,[&]{return !state_->block || state_->released;}); return true;
    }
    void ensureModule(const SymbolModuleSpec&) override {}
    bool resolve(uint64_t address,std::string& name,uint64_t& displacement) override {
        ++state_->resolves;
        if (address==UINT64_MAX) throw std::runtime_error("deterministic retained symbol error for mutex contention");
        name="fixture_symbol"; displacement=0; return true;
    }
    bool resolveDetailed(uint64_t address,SymbolRecord& result) override {
        result.found=resolve(address,result.name,result.displacement); return result.found;
    }
    bool addressOf(const std::string&,uint64_t& address) override { address=0; return true; }
};
template<class F> bool until(F&& predicate) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(3);
    do { if(predicate()) return true; std::this_thread::yield(); } while(std::chrono::steady_clock::now()<end);
    return false;
}
static void release(const std::shared_ptr<BackendState>& state) {
    {std::lock_guard lock(state->mutex);state->released=true;} state->wake.notify_all();
}
static LiveTextInspectionOwner inspectionOwner() {
    LiveTextInspectionOwner owner;
    owner.pause={{17,3},4,5,6,0}; owner.threadIncarnation=7;
    owner.document=DocumentId{1}; owner.imageGeneration=2; owner.memoryObservationRevision=1;
    return owner;
}
static void contendedEnrichment() {
    auto state=std::make_shared<BackendState>();
    SymbolService service({},[state]{return std::make_unique<Backend>(state);});
    service.useBinary("fixture.exe",0);
    SymbolRecord record;
    assert(until([&]{service.lookupAddress(UINT64_MAX,record);return service.stats().failures==1;}));
    assert(until([&]{const auto s=service.stats();return !s.busy && s.queued==0 && s.lastError.size()>15;}));
    SymbolServiceStats before; SymbolServiceIdentityStamp stamp;
    assert(until([&]{
        before=service.stats(); if(before.busy || before.queued || before.lastError.size()<=15) return false;
        stamp=service.identityStamp(); return stamp.known() && stamp.revision!=0;
    }));
    auto owner=inspectionOwner(); owner.symbolGeneration=stamp.generation; owner.symbolRevision=stamp.revision;
    LiveTextInspection cache; cache.beginFrame(1); assert(cache.observe(owner,{}));
    std::atomic_bool entered=false,released=false;
    std::thread holder([&]{allocationEntered=&entered;allocationRelease=&released;(void)service.stats();});
    const bool held=until([&]{return entered.load();});
    if(!held){released.store(true);holder.join();assert(held);return;}
    const auto contendedStamp=service.identityStamp();
    assert(!contendedStamp.known() && contendedStamp.revision==0);
    assert(owner.symbolGeneration==stamp.generation && owner.symbolRevision==stamp.revision);
    int nativeCaptures=0,enrichmentCalls=0;
    const auto first=cache.capture(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[&]()->std::optional<std::string>{
        ++nativeCaptures; SymbolRecord symbol;
        assert(service.lookupAddress(0,symbol)==SymbolLookupState::Pending);
        return "fixture+0x0";
    });
    cache.deferEnrichment(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0});
    released.store(true);holder.join();
    const auto refused=service.stats();
    assert(first=="fixture+0x0" && refused.requested==before.requested && refused.pending==0 && refused.queued==0);
    std::puts("CONTENDED_ADMISSION actual_mutex_held=1 pending_without_queued_work=1");std::fflush(stdout);
    auto enrich=[&]{
        ++enrichmentCalls; SymbolRecord symbol; const auto found=service.lookupAddress(0,symbol);
        return LiveTextInspection::Enrichment{found==SymbolLookupState::Found?std::optional<std::string>(symbol.name):std::nullopt,
            found==SymbolLookupState::Pending};
    };
    assert(cache.enrich(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},enrich)==first);
    assert(enrichmentCalls==0); // the capture already attempted this frame
    cache.beginFrame(2);
    assert(cache.enrich(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},enrich)==first);
    assert(enrichmentCalls==1);
    SymbolServiceIdentityStamp completedStamp;
    assert(until([&]{
        const auto s=service.stats(); if(s.completed!=1 || s.busy) return false;
        completedStamp=service.identityStamp(); return completedStamp.known() && completedStamp.revision!=0;
    }));
    assert(completedStamp.generation==stamp.generation && completedStamp.revision!=stamp.revision);
    owner.symbolRevision=completedStamp.revision;
    const auto oldScope=cache.scope();cache.beginFrame(3);assert(cache.observe(owner,{}));
    assert(!cache.owns(oldScope));
    assert(cache.enrich(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},enrich)=="fixture_symbol");
    assert(enrichmentCalls==2 && nativeCaptures==1 && cache.capturesThisFrame()==0);
    for (uint64_t frame=4;frame!=12;++frame) {
        cache.beginFrame(frame);assert(cache.observe(owner,{}));
        assert(cache.capture(cache.scope(),LiveInspectionTextKind::Pointer,RuntimeVA{0},[&]()->std::optional<std::string>{
            ++nativeCaptures;return "must not reread";
        })=="fixture_symbol");
    }
    assert(nativeCaptures==1 && service.stats().requested==before.requested+1 && service.stats().pending==0);
    std::printf("CONTENDED_ENRICHMENT unadmitted_pending=1 retries=%d native_captures=%d completed=1\n",enrichmentCalls,nativeCaptures);
}
static void transactionalAdmission() {
    size_t refused[4]{}, admitted[4]{};
    for(unsigned kind=0;kind!=4;++kind) for(unsigned prefill=0;prefill!=4;++prefill) for(long fault=0;fault!=12;++fault) {
        auto state=std::make_shared<BackendState>();state->block=true;
        SymbolService service({},[state]{return std::make_unique<Backend>(state);});service.useBinary("fixture.exe",0);
        assert(until([&]{std::lock_guard lock(state->mutex);return state->entered;}));
        SymbolRecord record;uint64_t address=0;
        for(unsigned i=0;i<prefill;++i) assert(service.lookupAddress(0x100+i,record)==SymbolLookupState::Pending);
        const auto before=service.stats();
        bool threw=false; allocationFailure=fault;
        try {
            if(kind<2)(void)service.lookupAddress(0x900,record,kind==1);
            else if(kind==2)(void)service.lookupName("retry_name_that_exceeds_small_string_storage",address);
            else (void)service.requestStaticFunctionCatalog();
        }catch(const std::bad_alloc&){threw=true;}
        allocationFailure=-1;
        const auto after=service.stats();
        if(threw) {
            ++refused[kind];
            if(after.pending!=before.pending || after.pendingBytes!=before.pendingBytes ||
                after.queued!=before.queued || after.requested!=before.requested ||
                after.staticFunctionsPending!=before.staticFunctionsPending) {
                std::printf("ADMISSION_GHOST kind=%u prefill=%u fault=%ld pending=%zu/%zu bytes=%zu/%zu queued=%zu/%zu requested=%llu/%llu catalog=%d/%d\n",
                    kind,prefill,fault,after.pending,before.pending,after.pendingBytes,before.pendingBytes,
                    after.queued,before.queued,static_cast<unsigned long long>(after.requested),
                    static_cast<unsigned long long>(before.requested),int(after.staticFunctionsPending),int(before.staticFunctionsPending));
                std::fflush(stdout);
            }
            assert(after.pending==before.pending && after.pendingBytes==before.pendingBytes &&
                after.queued==before.queued && after.requested==before.requested &&
                after.staticFunctionsPending==before.staticFunctionsPending);
            // The same request must now really enqueue, not coalesce with a ghost.
            if(kind<2)assert(service.lookupAddress(0x900,record,kind==1)==SymbolLookupState::Pending);
            else if(kind==2)assert(service.lookupName("retry_name_that_exceeds_small_string_storage",address)==SymbolLookupState::Pending);
            else assert(service.requestStaticFunctionCatalog()==SymbolCatalogState::Pending);
            const auto retried=service.stats();
            assert(retried.requested==before.requested+1 && retried.queued==before.queued+1 && retried.pending==before.pending+1);
        } else ++admitted[kind];
        release(state);
        assert(until([&]{const auto s=service.stats();return !s.busy && !s.pending && !s.queued && !s.pendingBytes;}));
    }
    for(unsigned kind=0;kind!=4;++kind){assert(refused[kind] && admitted[kind]);
        std::printf("TRANSACTIONAL_SYMBOL kind=%u refused=%zu admitted=%zu no_ghost_pending=1\n",kind,refused[kind],admitted[kind]);}
}
int main(){contendedEnrichment();transactionalAdmission();std::puts("live text symbol retry: passed");}
