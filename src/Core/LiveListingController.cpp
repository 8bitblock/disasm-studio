#include "LiveListingController.h"
#include <algorithm>
#include <cmath>
#include <stdexcept>
#include <type_traits>

namespace ds {
void LiveListingMetadata::begin(const LiveListingSource& source,std::optional<ImageVA> focus,
                               std::span<const uint64_t> rows) {
    if(rows.size()>512)throw std::length_error("LIVE listing metadata row limit");
    LiveListingMetadata prepared;
    prepared.source_=source;
    prepared.focus_=focus?std::optional<uint64_t>(focus->value()):std::nullopt;
    prepared.rows_.assign(rows.begin(),rows.end());
    std::sort(prepared.rows_.begin(),prepared.rows_.end());
    prepared.rows_.erase(std::unique(prepared.rows_.begin(),prepared.rows_.end()),prepared.rows_.end());
    prepared.starts_.reserve(prepared.rows_.size());
    prepared.owners_.resize(prepared.rows_.size());
    prepared.complete_=!source.mapped || !source.functionCount;
    // Every allocation belongs to the private replacement. Publication cannot
    // strand a new source/row set with old completeness or iteration cursors.
    static_assert(std::is_nothrow_move_assignable_v<LiveListingMetadata>);
    *this=std::move(prepared);
}
void LiveListingMetadata::consider(size_t index,uint64_t entry,uint64_t address,uint64_t size) noexcept {
    if(focus_ && size && *focus_>=address && *focus_-address<size &&
        (!found_ || entry>bestEntry_ || (entry==bestEntry_ && index>bestIndex_))) {
        found_=true;bestEntry_=entry;bestIndex_=index;
    }
    if(size && address>=source_.fileBase && address-source_.fileBase<source_.mappedSize &&
       address-source_.fileBase<=UINT64_MAX-source_.mappedBase.value()) {
        const uint64_t runtime=source_.mappedBase.value()+address-source_.fileBase;
        for(auto at=std::lower_bound(rows_.begin(),rows_.end(),runtime);at!=rows_.end() && *at-runtime<size;++at) {
            auto& best=owners_[static_cast<size_t>(at-rows_.begin())];
            if(!best || entry>best->first || (entry==best->first && index>best->second))best={{entry,index}};
        }
    }

}
size_t LiveListingMetadata::step(const LiveListingSource& source,
    const std::function<LiveListingFunction(size_t)>& entry,
    const std::function<LiveListingChunk(size_t,size_t)>& chunk,size_t budget) {
    if(source_!=source){retire();return 0;}
    size_t used=0;budget=(std::min<size_t>)(budget,512);
    while(!complete_ && used<budget && function_<source.functionCount) {
        const auto f=entry(function_);
        if(!entryDone_) {
            ++used;entryDone_=true;consider(function_,f.address,f.address,1);
            if(!f.chunks)consider(function_,f.address,f.address,f.size);
            if(f.mappedEntry && f.address>=source.fileBase && f.address-source.fileBase<source.mappedSize &&
                f.address-source.fileBase<=UINT64_MAX-source.mappedBase.value()) {
                const uint64_t runtime=source.mappedBase.value()+f.address-source.fileBase;
                if(std::binary_search(rows_.begin(),rows_.end(),runtime)) {
                    auto found=std::lower_bound(starts_.begin(),starts_.end(),runtime);
                    if(found==starts_.end() || *found!=runtime)starts_.insert(found,runtime);
                }
            }
        }
        while(chunk_<f.chunks && used<budget) {
            const auto c=chunk(function_,chunk_++);++used;consider(function_,f.address,c.address,c.size);
        }
        if(chunk_==f.chunks){++function_;chunk_=0;entryDone_=false;}
    }
    if(function_==source.functionCount){
        std::sort(starts_.begin(),starts_.end());starts_.erase(std::unique(starts_.begin(),starts_.end()),starts_.end());complete_=true;
    }
    return used;
}
std::optional<RuntimeVA> LiveListingMetadata::anchor() const noexcept {
    if(!complete_ || !found_ || bestEntry_<source_.fileBase || bestEntry_-source_.fileBase>=source_.mappedSize ||
        bestEntry_-source_.fileBase>UINT64_MAX-source_.mappedBase.value())return {};
    return RuntimeVA{source_.mappedBase.value()+bestEntry_-source_.fileBase};
}
std::optional<size_t> LiveListingMetadata::owner(RuntimeVA address) const noexcept {
    if(!complete_)return {};
    const auto found=std::lower_bound(rows_.begin(),rows_.end(),address.value());
    if(found==rows_.end() || *found!=address.value())return {};
    const auto& owner=owners_[static_cast<size_t>(found-rows_.begin())];
    return owner?std::optional<size_t>(owner->second):std::nullopt;
}
void LiveListingController::cancel() noexcept {
    if(admission_.lease)admission_.lease->cancel();
    admission_={};ticket_.reset();prepared_.reset();
}
void LiveListingController::retire() noexcept {cancel();current_.reset();geometry_.reset();scope_={};epoch_=0;state_=LiveListingState::Unavailable;last_=LiveListingStatus::Retired;}
void LiveListingController::refresh() noexcept {cancel();state_=scope_.valid()?LiveListingState::Idle:LiveListingState::Unavailable;last_=LiveListingStatus::Pending;}
void LiveListingController::observe(const LiveListingScope& scope,uint64_t epoch) noexcept {
    if(!scope.valid()){retire();return;}
    if(scope_.valid() && !SameLiveListingEnvironment(scope_,scope)) {
        auto geometry=CompatibleLiveListingGeometry(scope_,scope)?this->geometry():nullptr;
        retire();geometry_=std::move(geometry);
    }
    if(epoch_ && epoch_!=epoch){cancel();current_.reset();geometry_.reset();state_=LiveListingState::Idle;}
    scope_=scope;epoch_=epoch;
    if(state_==LiveListingState::Unavailable)state_=LiveListingState::Idle;
}
bool LiveListingController::needsRefresh(double now) const noexcept {
    return !busy() && (state_==LiveListingState::Idle ||
        (state_==LiveListingState::Ready && last_==LiveListingStatus::Ready && std::isfinite(now) && now>=acceptedAt_ && now-acceptedAt_>=0.5));
}
bool LiveListingController::request(const LiveListingScope& scope,const LiveListingIntent& intent,
    LiveListingReader reader,LiveListingCurrent current,Submit submit,double now) noexcept {
    if(!scope.valid() || !epoch_ || !reader || !current || !submit || !std::isfinite(now))return false;
    if(ticket_ && ticket_->scope==scope && ticket_->intent==intent)return false;
    try {
        const auto ownership=current(scope.read);
        if(ownership==LiveCodeObservationState::Busy){state_=LiveListingState::Idle;last_=LiveListingStatus::Busy;return false;}
        if(ownership!=LiveCodeObservationState::Current){retire();return false;}
        auto previous=geometry();
        if(previous && !CompatibleLiveListingGeometry(previous->scope,scope))previous.reset();
        static std::atomic_uint64_t next{1};
        uint64_t id=next.load();while(id!=UINT64_MAX && !next.compare_exchange_weak(id,id+1)){}
        if(!id || id==UINT64_MAX){state_=LiveListingState::Overloaded;return false;}
        auto ticket=std::make_shared<const LiveListingTicket>(LiveListingTicket{scope,intent,id});
        cancel();
        auto admitted=submit({ticket,previous,epoch_,std::move(reader),std::move(current)});
        if(!admitted){state_=admitted.status==LiveListingStatus::Overloaded?LiveListingState::Overloaded:LiveListingState::Failed;last_=admitted.status;return false;}
        scope_=scope;ticket_=std::move(ticket);admission_=std::move(admitted);
        state_=current_?LiveListingState::Revalidating:LiveListingState::Pending;return true;
    }catch(...){state_=LiveListingState::Failed;last_=LiveListingStatus::Failed;return false;}
}
bool LiveListingController::receive(LiveListingDelivery result,const LiveListingScope& current,uint64_t epoch) noexcept {
    if(!ticket_ || !admission_ || result.ticket!=ticket_ || result.lease!=admission_.lease ||
        result.token!=admission_.token || result.epoch!=epoch_ || epoch!=epoch_ || current!=ticket_->scope)return false;
    last_=result.status;
    if(result.status!=LiveListingStatus::Ready || !result.window) {
        const auto status=result.status;cancel();
        if(status==LiveListingStatus::Retired){retire();return false;}
        if(status==LiveListingStatus::Busy){state_=LiveListingState::Idle;return false;}
        state_=status==LiveListingStatus::NoProgress&&current_?LiveListingState::Ready:
            status==LiveListingStatus::Overloaded?LiveListingState::Overloaded:LiveListingState::Failed;
        return false;
    }
    const auto& w=*result.window;
    if(w.scope!=current || w.lease!=admission_.lease || w.requestId!=ticket_->requestId || w.intent!=ticket_->intent ||
        w.token!=result.token || w.epoch!=result.epoch || w.rows.empty() || w.rows.size()>256 || w.boundaries.size()>256) {
        cancel();state_=LiveListingState::Failed;last_=LiveListingStatus::Failed;return false;
    }
    prepared_=std::move(result);state_=LiveListingState::Preparing;return true;
}
bool LiveListingController::commit(const LiveListingScope& current,double now) noexcept {
    if(!prepared_ || current!=prepared_->ticket->scope || !std::isfinite(now))return false;
    current_=prepared_->window;geometry_.reset();acceptedGesture_=current_->intent.gesture;acceptedAt_=now;
    prepared_.reset();admission_={};ticket_.reset();scope_=current;
    state_=LiveListingState::Ready;last_=LiveListingStatus::Ready;return true;
}
void LiveListingController::checkTerminal(uint64_t epoch) noexcept {
    if(epoch!=epoch_){cancel();current_.reset();geometry_.reset();state_=scope_.valid()?LiveListingState::Idle:LiveListingState::Unavailable;epoch_=epoch;return;}
    if(!admission_.lease || prepared_)return;
    const auto status=admission_.lease->status.load();
    if(status==LiveListingStatus::Pending || status==LiveListingStatus::Ready)return;
    last_=status;cancel();state_=status==LiveListingStatus::NoProgress&&current_?LiveListingState::Ready:
        status==LiveListingStatus::Busy?LiveListingState::Idle:
        status==LiveListingStatus::Overloaded?LiveListingState::Overloaded:LiveListingState::Failed;
}
const char* LiveListingController::diagnostic() const noexcept {
    if(state_==LiveListingState::Preparing)return "Preparing LIVE function dividers...";
    if(state_==LiveListingState::Pending)return "Reading LIVE instructions...";
    if(state_==LiveListingState::Overloaded)return "LIVE listing ownership budget exceeded; refresh to retry.";
    if(state_==LiveListingState::Failed)return "LIVE listing read failed or changed during capture; refresh to retry.";
    if(state_==LiveListingState::Unavailable)return "LIVE listing observation is unavailable.";
    return "";
}
const std::vector<Instruction>& LiveListingController::rows() const noexcept {static const std::vector<Instruction> empty;return current_?current_->rows:empty;}
const std::unordered_map<uint64_t,int>& LiveListingController::index() const noexcept {static const std::unordered_map<uint64_t,int> empty;return current_?current_->index:empty;}
const std::vector<uint64_t>& LiveListingController::boundaries() const noexcept {static const std::vector<uint64_t> empty;return current_?current_->boundaries:empty;}
const Instruction* LiveListingController::selected(const std::shared_ptr<const LiveListingWindow>& w,RuntimeVA address) noexcept {
    if(!w)return nullptr;
    const auto found=w->index.find(address.value());
    return found!=w->index.end() && found->second>=0 && static_cast<size_t>(found->second)<w->rows.size()?
        &w->rows[found->second]:nullptr;
}
bool LiveListingController::validateRow(const std::shared_ptr<const LiveListingWindow>& w,RuntimeVA address,
    const LiveListingReader& reader,const LiveListingCurrent& current) {
    const auto* row=selected(w,address);
    if(!row || !w->scope.valid() || !reader || !current || !row->length || row->length>16 ||
        row->address<w->captureStart.value() || row->address-w->captureStart.value()>w->bytes.size() ||
        row->length>w->bytes.size()-(row->address-w->captureStart.value()) ||
        current(w->scope.read)!=LiveCodeObservationState::Current)return false;
    std::array<uint8_t,16> actual{};
    if(reader(address.value(),actual.data(),row->length)!=row->length ||
        current(w->scope.read)!=LiveCodeObservationState::Current)return false;
    return std::equal(actual.begin(),actual.begin()+row->length,
        w->bytes.begin()+static_cast<size_t>(row->address-w->captureStart.value()));
}
} // namespace ds
