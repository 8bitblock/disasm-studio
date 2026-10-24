#include "LiveScanService.h"
#include <algorithm>
#include <chrono>

namespace ds {
LiveListingAdmission LiveScanService::requestOwnedListing(OwnedLiveListingRequest request) noexcept {
    try {
        if(!request.ticket || !request.ticket->requestId || !request.ticket->scope.valid() ||
            !request.reader || !request.current || !request.epoch)return {};
        Job job;job.kind=LiveKind::Listing;job.epoch=request.epoch;job.decoder=request.ticket->scope.source.decoder;
        job.listingRequest=std::move(request);
        auto lease=std::make_shared<LiveListingLease>(listingBudget_);
        std::lock_guard lock(mtx_);reapCancelledDecompilesLocked();
        auto slot=std::find_if(listingSlots_.begin(),listingSlots_.end(),[](const auto& value){return value.lease.expired();});
        if(slot==listingSlots_.end() || !nextToken_ || nextToken_==UINT64_MAX ||
            !lease->admit(sizeof(Job)+sizeof(LiveListingTicket)+sizeof(LiveListingLease)+sizeof(LiveScanResult)+65536) ||
            !lease->reserveWindow(listingBudget_->limits.windowBytes))
            return {0,{},LiveListingStatus::Overloaded};
        const uint64_t token=nextToken_;job.token=token;job.listingLease=lease;
        queue_.push_back(std::move(job));++nextToken_;*slot={token,lease};pending_.store(true);
        cv_.notify_one();return {token,std::move(lease),LiveListingStatus::Pending};
    }catch(...){return {};}
}
bool LiveScanService::tryTakeListing(uint64_t token,LiveListingDelivery& out) {
    std::lock_guard lock(mtx_);reapCancelledDecompilesLocked();
    const auto found=std::find_if(results_.begin(),results_.end(),[&](const auto& result){
        return result.kind==LiveKind::Listing && result.token==token && result.listing.has_value();
    });
    if(found==results_.end())return false;
    out=std::move(*found->listing);results_.erase(found);return true;
}
void LiveScanService::cancelListing(uint64_t token) noexcept {
    if(!token)return;
    std::lock_guard lock(mtx_);
    for(auto& slot:listingSlots_)if(slot.token==token)if(auto lease=slot.lease.lock())lease->cancel();
    reapCancelledDecompilesLocked();
    const bool idle=queue_.empty()&&inFlight_==0;pending_.store(!idle);
    if(idle)progActive_.store(0);
}
void LiveScanService::runOwnedListing(const Job& job) {
    if(!job.listingRequest || !job.listingLease)return;
    const auto superseded=[&] {return quit_.load() || epoch_.load()!=job.epoch || job.listingLease->cancelled.load();};
    if(superseded())return;
    auto request=*job.listingRequest;
    const auto probe=request.current;
    request.current=[&](const LiveListingReadOwner& owner) {
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
        for(unsigned attempt=0;attempt<64;++attempt) {
            if(superseded())return LiveCodeObservationState::Retired;
            const auto state=probe(owner);
            if(state!=LiveCodeObservationState::Busy)return state;
            if(std::chrono::steady_clock::now()>=deadline)break;
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return LiveCodeObservationState::Busy;
    };
    auto decoder=factory_?factory_(job.decoder):nullptr;
    LiveListingDelivery delivery{request.ticket,job.listingLease,{},job.token,job.epoch,LiveListingStatus::Failed};
    if(decoder)delivery=BuildLiveListing(request,job.token,job.listingLease,*decoder,superseded,listingBudget_->limits);
    if(superseded())return;
    LiveScanResult result;result.kind=LiveKind::Listing;result.epoch=job.epoch;result.token=job.token;
    const auto status=delivery.status;result.complete=status==LiveListingStatus::Ready;result.listing=std::move(delivery);
    std::lock_guard lock(mtx_);
    if(superseded())return;
    publishResultLocked(std::move(result));job.listingLease->status.store(status);
}
} // namespace ds
