#pragma once
#include "LiveListingObservation.h"
#include "ListingInstruction.h"
#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <unordered_map>
#include <unordered_set>

namespace ds {
struct LiveListingLimits { size_t jobs=16,retainedBytes=64u<<20,windowBytes=4u<<20; };
enum class LiveListingStatus : uint8_t { Pending,Ready,Busy,Failed,Overloaded,Cancelled,Retired,NoProgress };
struct LiveListingBudget {
    LiveListingLimits limits;
    std::atomic_size_t jobs{0},bytes{0};
    explicit LiveListingBudget(LiveListingLimits l):limits(l){}
};
class LiveListingLease {
    std::shared_ptr<LiveListingBudget> budget_;
    size_t charged_=0,reservedWindow_=0;
    bool admitted_=false;
public:
    std::atomic_bool cancelled{false};
    std::atomic<LiveListingStatus> status{LiveListingStatus::Pending};
    explicit LiveListingLease(std::shared_ptr<LiveListingBudget> b):budget_(std::move(b)){}
    ~LiveListingLease(){if(admitted_){budget_->bytes.fetch_sub(charged_);budget_->jobs.fetch_sub(1);}}
    bool admit(size_t bytes) noexcept {
        size_t count=budget_->jobs.load();
        while(count<budget_->limits.jobs) if(budget_->jobs.compare_exchange_weak(count,count+1)) {
            admitted_=true;
            if(charge(bytes))return true;
            admitted_=false;budget_->jobs.fetch_sub(1);return false;
        }
        return false;
    }
    // Worker-only after admission. Retired/pinned storage remains charged.
    bool charge(size_t bytes) noexcept {
        if(bytes>budget_->limits.retainedBytes || bytes>SIZE_MAX-charged_)return false;
        size_t held=budget_->bytes.load();
        while(held<=budget_->limits.retainedBytes-bytes)
            if(budget_->bytes.compare_exchange_weak(held,held+bytes)){charged_+=bytes;return true;}
        return false;
    }
    bool reserveWindow(size_t bytes) noexcept {if(reservedWindow_ || !charge(bytes))return false;reservedWindow_=bytes;return true;}
    size_t reservedWindow() const noexcept {return reservedWindow_;}
    void cancel() noexcept {cancelled.store(true,std::memory_order_release);}
};
enum class LiveListingIntentKind : uint8_t { Navigate,Refresh,Earlier,Later };
struct LiveListingIntent {
    LiveListingIntentKind kind=LiveListingIntentKind::Navigate;
    RuntimeVA focus{0};
    std::optional<RuntimeVA> anchor;
    uint64_t gesture=0;
    bool operator==(const LiveListingIntent&) const = default;
};
struct LiveListingReadReceipt {
    RuntimeVA address{0};
    uint16_t requested=0,read=0;
    std::vector<uint8_t> bytes;
};
struct LiveListingWindow {
    std::shared_ptr<LiveListingLease> lease;
    LiveListingScope scope;
    LiveListingIntent intent;
    uint64_t requestId=0,token=0,epoch=0;
    RuntimeVA start{0},captureStart{0};
    std::vector<uint8_t> bytes;
    std::vector<Instruction> rows;
    std::unordered_map<uint64_t,int> index;
    std::unordered_set<uint64_t> callStarts;
    std::vector<uint64_t> boundaries;
    std::vector<LiveListingReadReceipt> receipts;
    size_t reads=0,requestedBytes=0,decoderCalls=0;
    bool partial=false;
};
struct LiveListingTicket {
    LiveListingScope scope;
    LiveListingIntent intent;
    uint64_t requestId=0;
};
struct LiveListingAdmission {
    uint64_t token=0;
    std::shared_ptr<LiveListingLease> lease;
    LiveListingStatus status=LiveListingStatus::Failed;
    explicit operator bool() const noexcept {return token&&lease&&status==LiveListingStatus::Pending;}
};
using LiveListingReader=std::function<size_t(uint64_t,void*,size_t)>;
using LiveListingCurrent=std::function<LiveCodeObservationState(const LiveListingReadOwner&)>;
struct OwnedLiveListingRequest {
    std::shared_ptr<const LiveListingTicket> ticket;
    std::shared_ptr<const LiveListingWindow> previous;
    uint64_t epoch=0;
    LiveListingReader reader;
    LiveListingCurrent current;
};
struct LiveListingDelivery {
    std::shared_ptr<const LiveListingTicket> ticket;
    std::shared_ptr<LiveListingLease> lease;
    std::shared_ptr<const LiveListingWindow> window;
    uint64_t token=0,epoch=0;
    LiveListingStatus status=LiveListingStatus::Failed;
};
inline uint64_t LiveListingEnd(const LiveListingWindow& w) noexcept {
    if(w.rows.empty())return w.start.value();
    const auto& last=w.rows.back();
    return last.address>UINT64_MAX-last.length?UINT64_MAX:last.address+last.length;
}
inline size_t MeasureLiveListingWindow(const LiveListingWindow& w) noexcept {
    size_t bytes=sizeof(w)+128;
    auto add=[&](size_t n){bytes=ListingStorageAdd(bytes,n);};
    add(ListingBufferStorage(w.bytes.capacity(),1));
    add(ListingBufferStorage(w.rows.capacity(),sizeof(Instruction)));
    for(const auto& row:w.rows) {const size_t n=ListingInstructionStorageBytes(row);add(n>=sizeof(row)?n-sizeof(row):SIZE_MAX);}
    add(ListingBufferStorage(w.boundaries.capacity(),sizeof(uint64_t)));
    add(ListingBufferStorage(w.receipts.capacity(),sizeof(LiveListingReadReceipt)));
    for(const auto& r:w.receipts)add(ListingBufferStorage(r.bytes.capacity(),1));
    add(ListingBufferStorage(w.index.bucket_count()+w.callStarts.bucket_count(),sizeof(void*)));
    add(ListingBufferStorage(w.index.size(),sizeof(std::pair<const uint64_t,int>)+64));
    add(ListingBufferStorage(w.callStarts.size(),sizeof(uint64_t)+64));
    return bytes;
}
} // namespace ds
