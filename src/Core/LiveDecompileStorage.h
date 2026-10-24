#pragma once
#include "LiveCodeObservation.h"
#include "Decompiler.h"
#include "AnalysisJobs.h"
#include <atomic>
#include <memory>

namespace ds {
struct LiveDecompileLimits {
    size_t jobs=16;
    // Existing typed output permits256 MiB/result. Keep that supported envelope;
    //512 MiB is the combined admitted job/input/result budget, not process RSS.
    size_t retainedBytes=512u<<20,singleResultBytes=256u<<20;
    size_t metadataBytes=32u<<20,metadataRows=100000;
};
enum class LiveDecompileStatus : uint8_t { Pending, Ready, Failed, Overloaded, Cancelled, Retired };
struct LiveDecompileBudget {
    LiveDecompileLimits limits;
    std::atomic_size_t jobs{0},bytes{0};
    explicit LiveDecompileBudget(LiveDecompileLimits value):limits(value){}
};
// Prepared at admission. Cancel is one atomic store, including allocation-fault
// retirement. Storage remains charged while a capture/result is externally pinned.
class LiveDecompileLease {
    std::shared_ptr<LiveDecompileBudget> budget_;
    size_t bytes_=0;
    bool admitted_=false;
public:
    std::atomic_bool cancelled{false};
    std::atomic<LiveDecompileStatus> status{LiveDecompileStatus::Pending};
    explicit LiveDecompileLease(std::shared_ptr<LiveDecompileBudget> budget):budget_(std::move(budget)){}
    ~LiveDecompileLease(){if(admitted_){budget_->bytes.fetch_sub(bytes_);budget_->jobs.fetch_sub(1);}}
    LiveDecompileLease(const LiveDecompileLease&)=delete;
    bool admit(size_t bytes) noexcept {
        size_t count=budget_->jobs.load();
        while(count<budget_->limits.jobs)if(budget_->jobs.compare_exchange_weak(count,count+1)){
            admitted_=true;
            if(charge(bytes))return true;
            admitted_=false;budget_->jobs.fetch_sub(1);return false;
        }
        return false;
    }
    // Only the request's worker charges after admission. Consumers only pin or
    // cancel. Conservative over-accounting lasts until the final lease release.
    bool charge(size_t bytes) noexcept {
        if(bytes>budget_->limits.retainedBytes||bytes>SIZE_MAX-bytes_)return false;
        size_t held=budget_->bytes.load();
        while(held<=budget_->limits.retainedBytes-bytes)
            if(budget_->bytes.compare_exchange_weak(held,held+bytes)){bytes_+=bytes;return true;}
        return false;
    }
    void cancel() noexcept {cancelled.store(true,std::memory_order_release);}
};
enum class LiveCodeReadStatus : uint8_t { Complete, Partial, Unavailable, Retired, Invalid };
struct LiveDecompileMetadata;
struct LiveDecompileCapture {
    std::shared_ptr<LiveDecompileLease> lease;
    LiveCodeReadOwner owner;
    LivePseudocodeScope scope;
    DecoderConfig decoder;
    std::shared_ptr<const LiveDecompileMetadata> metadata;
    // The compatibility adapter has no held-stop witness. Reuse still requires
    // the caller's exact session/stop and metadata, never its digest alone.
    std::array<uint64_t,4> compatibilityOwner{};
    std::shared_ptr<const DecompileNameMap> compatibilityNames;
    std::shared_ptr<const FunctionPrototype> compatibilityPrototype;
    std::string compatibilitySignature;
    bool extentKnown=false,extentClipped=false;
    LiveCodeReadStatus status=LiveCodeReadStatus::Unavailable;
    std::vector<uint8_t> bytes;
};
struct LiveDecompileMetadata {
    std::shared_ptr<const DecompileNameMap> names;
    std::shared_ptr<const FunctionPrototype> prototype;
};
struct LiveDecompileTicket {
    LivePseudocodeScope scope;
    uint64_t requestId=0;
    std::shared_ptr<const LiveDecompileMetadata> metadata;
};
struct LiveDecompileObservation {
    std::shared_ptr<LiveDecompileLease> lease;
    LivePseudocodeScope scope;
    uint64_t requestId=0,token=0,epoch=0;
    std::shared_ptr<const LiveDecompileMetadata> metadata;
    std::shared_ptr<const LiveDecompileCapture> capture;
    DecompResult result;
    std::vector<std::string> lines;
};
struct LiveDecompileAdmission {
    uint64_t token=0;
    std::shared_ptr<LiveDecompileLease> lease;
    LiveDecompileStatus status=LiveDecompileStatus::Failed;
    explicit operator bool() const noexcept{return token&&lease&&status==LiveDecompileStatus::Pending;}
};
inline size_t MeasureLiveDecompileMetadata(const DecompileNameMap* names,const FunctionPrototype* prototype,
                                         LiveDecompileLimits limits) noexcept {
    size_t bytes=sizeof(LiveDecompileMetadata)+128,rows=0;
    auto add=[&](size_t n){if(n>limits.metadataBytes||bytes>limits.metadataBytes-n)return false;bytes+=n;return true;};
    auto string=[&](const std::string& s){return s.capacity()<SIZE_MAX&&add(s.capacity()+1);};
    if(names){
        if(names->size()>limits.metadataRows||names->bucket_count()>limits.metadataBytes/sizeof(void*)||
            !add(names->bucket_count()*sizeof(void*)))return SIZE_MAX;
        rows=names->size();
        for(const auto& [va,name]:*names)if(!add(sizeof(DecompileNameMap::value_type)+64)||!string(name))return SIZE_MAX;
    }
    if(prototype){
        if(prototype->parameters.size()>limits.metadataRows-rows||
            prototype->parameters.capacity()>limits.metadataBytes/sizeof(std::string)||
            !add(sizeof(FunctionPrototype)+128)||!add(prototype->parameters.capacity()*sizeof(std::string))||
            !string(prototype->returnType)||!string(prototype->callingConvention)||!string(prototype->declaratorName)||
            !string(prototype->trailingQualifiers))return SIZE_MAX;
        for(const auto& parameter:prototype->parameters)if(!string(parameter))return SIZE_MAX;
    }
    return bytes<=limits.metadataBytes?bytes:SIZE_MAX;
}
} // namespace ds
