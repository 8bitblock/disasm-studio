#include "LivePseudocodeController.h"
#include <cmath>
#include <cstring>
#include <cstdio>
#include <stdexcept>

namespace ds {
namespace {
uint64_t nextRequest() noexcept {
    static std::atomic_uint64_t next{1};uint64_t id=next.load();
    while(id!=UINT64_MAX)if(next.compare_exchange_weak(id,id+1))return id;
    return 0;
}
}
void LivePseudocodeNameBuilder::add(uint64_t address,const std::string& name) {
    if(++rows_>limits_.metadataRows)throw std::length_error("live decompile name row limit");
    if(name.empty())return;
    if(name.size()>limits_.metadataBytes/2)throw std::length_error("live decompile name storage limit");
    const size_t cost=sizeof(DecompileNameMap::value_type)+64+name.size()*2;
    if(cost>limits_.metadataBytes||planned_>limits_.metadataBytes-cost)throw std::length_error("live decompile name storage limit");
    planned_+=cost;names_[address]=name;
}
std::shared_ptr<const DecompileNameMap> LivePseudocodeNameBuilder::finish() {
    if(MeasureLiveDecompileMetadata(&names_,nullptr,limits_)>limits_.metadataBytes)
        throw std::length_error("live decompile name capacity limit");
    return std::make_shared<const DecompileNameMap>(std::move(names_));
}
void LivePseudocodeController::cancel() noexcept {
    if(admission_.lease)admission_.lease->cancel();
    admission_={};ticket_.reset();
    // Metadata without an accepted observation must not outlive its charged
    // admission lease after an initial failure or cancellation.
    if(!current_)metadata_.reset();
}
void LivePseudocodeController::refresh() noexcept {
    cancel();current_.reset();metadata_.reset();validated_=false;validatedAt_=0;error_[0]=0;
    state_=scope_.valid()?LivePseudocodeState::Idle:LivePseudocodeState::Unavailable;
}
void LivePseudocodeController::retire() noexcept {refresh();scope_={};epoch_=0;state_=LivePseudocodeState::Unavailable;}
void LivePseudocodeController::observe(const LivePseudocodeScope& scope,uint64_t epoch) noexcept {
    if(scope_!=scope){retire();scope_=scope;epoch_=epoch;state_=scope.valid()&&epoch?LivePseudocodeState::Idle:LivePseudocodeState::Unavailable;}
    else if(epoch_!=epoch){cancel();epoch_=epoch;state_=LivePseudocodeState::Cancelled;}
}
bool LivePseudocodeController::needsRequest(double now) const noexcept {
    if(!scope_.valid()||!epoch_||!std::isfinite(now))return false;
    return state_==LivePseudocodeState::Idle||
        (state_==LivePseudocodeState::Ready&&validated_&&now>=validatedAt_&&now-validatedAt_>=0.5);
}
bool LivePseudocodeController::request(Capture capture,MemReader reader,
    std::function<LiveCodeObservationState(const LiveCodeReadOwner&)> current,Submit submit,double now) noexcept {
    if(!needsRequest(now))return false;
    try {
        if(!reader||!current||!submit){state_=LivePseudocodeState::Unavailable;return false;}
        const auto ownership=current(scope_.read);
        if(ownership==LiveCodeObservationState::Busy)return false;
        if(ownership!=LiveCodeObservationState::Current){state_=LivePseudocodeState::Unavailable;return false;}
        auto metadata=metadata_?metadata_:capture();
        if(!metadata||MeasureLiveDecompileMetadata(metadata->names.get(),metadata->prototype.get(),{})>(32u<<20)){
            state_=LivePseudocodeState::Overloaded;return false;
        }
        auto ticket=std::make_shared<LiveDecompileTicket>();ticket->scope=scope_;ticket->requestId=nextRequest();ticket->metadata=metadata;
        if(!ticket->requestId){state_=LivePseudocodeState::Overloaded;return false;}
        auto admitted=submit({ticket,epoch_,std::move(reader),std::move(current),current_?current_->capture:nullptr});
        if(!admitted){state_=admitted.status==LiveDecompileStatus::Overloaded?LivePseudocodeState::Overloaded:LivePseudocodeState::Failed;return false;}
        ticket_=std::move(ticket);metadata_=std::move(metadata);admission_=std::move(admitted);
        state_=current_?LivePseudocodeState::Revalidating:LivePseudocodeState::Pending;return true;
    }catch(const std::length_error&){state_=LivePseudocodeState::Overloaded;return false;}
    catch(...){state_=LivePseudocodeState::Failed;return false;}
}
bool LivePseudocodeController::accept(LiveScanResult& result,const LivePseudocodeScope& current,uint64_t epoch,double now) noexcept {
    if(current!=scope_||!current.valid()){retire();return false;}
    if(epoch!=epoch_){observe(current,epoch);return false;}
    if(!ticket_||!admission_||result.kind!=LiveKind::Decompile||result.token!=admission_.token||result.epoch!=epoch_||
        result.decompileLease!=admission_.lease||result.decompileTicket!=ticket_||ticket_->scope!=scope_)return false;
    if(!result.complete||!result.error.empty()) {
        fail();if(!result.error.empty())std::snprintf(error_.data(),error_.size(),
            "Live decompilation failed: %.420s; select Refresh to retry.",result.error.c_str());
        return false;
    }
    const auto validCapture=[&](const std::shared_ptr<const LiveDecompileCapture>& capture) {
        return capture&&capture->lease==admission_.lease&&capture->owner==scope_.read&&
            capture->scope==scope_&&
            capture->decoder==scope_.decoder&&capture->metadata==metadata_&&
            !capture->bytes.empty()&&capture->bytes.size()<=scope_.read.bytes&&
            capture->status==(capture->bytes.size()==scope_.read.bytes?LiveCodeReadStatus::Complete:LiveCodeReadStatus::Partial);
    };
    if(!validCapture(result.decompileCapture)||!std::isfinite(now)){fail();return false;}
    if(result.decompileBytesUnchanged){
        if(!current_||!current_->capture||!result.decompileCapture||
            current_->scope!=scope_||current_->metadata!=metadata_||
            current_->capture->decoder!=result.decompileCapture->decoder||
            current_->capture->metadata!=result.decompileCapture->metadata||
            current_->capture->owner!=result.decompileCapture->owner||current_->capture->status!=result.decompileCapture->status||
            current_->capture->bytes!=result.decompileCapture->bytes){fail();return false;}
    }else{
        const auto& observed=result.decompileObservation;
        if(!observed||observed->lease!=admission_.lease||observed->scope!=scope_||observed->requestId!=ticket_->requestId||
            observed->token!=admission_.token||observed->epoch!=epoch_||observed->metadata!=metadata_||
            !observed->capture||observed->capture!=result.decompileCapture||observed->capture->owner!=scope_.read||
            observed->capture->bytes.empty()||observed->capture->bytes.size()>scope_.read.bytes){fail();return false;}
        current_=observed;
    }
    admission_={};ticket_.reset();validatedAt_=now;validated_=true;state_=LivePseudocodeState::Ready;return true;
}
void LivePseudocodeController::checkTerminal(uint64_t epoch) noexcept {
    if(epoch!=epoch_){observe(scope_,epoch);return;}
    if(!admission_.lease)return;
    switch(admission_.lease->status.load()){
    case LiveDecompileStatus::Pending:case LiveDecompileStatus::Ready:return;
    case LiveDecompileStatus::Overloaded:cancel();state_=LivePseudocodeState::Overloaded;return;
    case LiveDecompileStatus::Failed:cancel();state_=LivePseudocodeState::Failed;return;
    default:cancel();state_=LivePseudocodeState::Cancelled;return;
    }
}
const char* LivePseudocodeController::diagnostic() const noexcept {
    switch(state_){
    case LivePseudocodeState::Idle:return "";
    case LivePseudocodeState::Pending:return "Decompiling live bytes... (worker)";
    case LivePseudocodeState::Ready:return "";
    case LivePseudocodeState::Revalidating:return "";
    case LivePseudocodeState::Failed:return error_[0]?error_.data():"Live decompilation failed; select Refresh to retry.";
    case LivePseudocodeState::Overloaded:return "Live decompilation ownership budget exceeded; select Refresh to retry.";
    case LivePseudocodeState::Cancelled:return "Live decompilation was cancelled or superseded; select Refresh to retry.";
    default:return "Pause the debuggee to capture identity-checked live pseudocode.";
    }
}
} // namespace ds
