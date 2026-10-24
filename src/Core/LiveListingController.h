#pragma once
#include "LiveListingBuild.h"
#include <span>

namespace ds {
struct LiveListingFixtureAccess;
enum class LiveListingState : uint8_t { Unavailable,Idle,Preparing,Pending,Ready,Revalidating,Failed,Overloaded };
// An owner-thread projection over existing function metadata. Neither callbacks
// nor references to mutable source rows survive a slice. Both function entries
// and chunks consume the same 512-unit frame budget.
struct LiveListingFunction {uint64_t address=0,size=0;size_t chunks=0;bool mappedEntry=true;};
struct LiveListingChunk {uint64_t address=0,size=0;};
class LiveListingMetadata {
    LiveListingSource source_;
    std::optional<uint64_t> focus_;
    std::vector<uint64_t> rows_,starts_;
    std::vector<std::optional<std::pair<uint64_t,size_t>>> owners_;
    size_t function_=0,chunk_=0,bestIndex_=0;
    uint64_t bestEntry_=0;
    bool entryDone_=false,found_=false,complete_=false;
    void consider(size_t index,uint64_t entry,uint64_t address,uint64_t size) noexcept;
public:
    void begin(const LiveListingSource&,std::optional<ImageVA>,std::span<const uint64_t> rows={});
    size_t step(const LiveListingSource&,const std::function<LiveListingFunction(size_t)>&,
        const std::function<LiveListingChunk(size_t,size_t)>&,size_t budget=512);
    bool complete() const noexcept {return complete_;}
    bool matches(const LiveListingSource& source) const noexcept {return source_==source;}
    std::optional<RuntimeVA> anchor() const noexcept;
    std::optional<size_t> owner(RuntimeVA) const noexcept;
    const std::vector<uint64_t>& starts() const noexcept {return starts_;}
    void retire() noexcept {source_={};rows_.clear();starts_.clear();owners_.clear();complete_=false;}
};
class LiveListingController {
    friend struct LiveListingFixtureAccess;
    LiveListingScope scope_;
    uint64_t epoch_=0;
    LiveListingState state_=LiveListingState::Unavailable;
    std::shared_ptr<const LiveListingWindow> current_,geometry_;
    std::shared_ptr<const LiveListingTicket> ticket_;
    LiveListingAdmission admission_;
    std::optional<LiveListingDelivery> prepared_;
    double acceptedAt_=0;
    uint64_t acceptedGesture_=0;
    LiveListingStatus last_=LiveListingStatus::Retired;
    void cancel() noexcept;
public:
    using Submit=std::function<LiveListingAdmission(OwnedLiveListingRequest)>;
    ~LiveListingController(){retire();}
    void observe(const LiveListingScope&,uint64_t epoch) noexcept;
    bool request(const LiveListingScope&,const LiveListingIntent&,LiveListingReader,LiveListingCurrent,
        Submit,double now) noexcept;
    bool receive(LiveListingDelivery,const LiveListingScope&,uint64_t epoch) noexcept;
    bool commit(const LiveListingScope&,double now) noexcept;
    void checkTerminal(uint64_t epoch) noexcept;
    void refresh() noexcept;
    void retire() noexcept;
    void fail() noexcept {cancel();state_=LiveListingState::Failed;last_=LiveListingStatus::Failed;}
    bool needsRefresh(double now) const noexcept;
    const char* diagnostic() const noexcept;
    std::shared_ptr<const LiveListingWindow> current() const noexcept {return current_;}
    std::shared_ptr<const LiveListingWindow> geometry() const noexcept {return current_?current_:geometry_;}
    const std::optional<LiveListingDelivery>& prepared() const noexcept {return prepared_;}
    const LiveListingScope& scope() const noexcept {return scope_;}
    LiveListingState state() const noexcept {return state_;}
    uint64_t token() const noexcept {return admission_.token;}
    uint64_t acceptedGesture() const noexcept {return acceptedGesture_;}
    bool busy() const noexcept {return admission_.token||prepared_.has_value();}
    const std::vector<Instruction>& rows() const noexcept;
    const std::unordered_map<uint64_t,int>& index() const noexcept;
    const std::vector<uint64_t>& boundaries() const noexcept;
    uint64_t start() const noexcept {return current_?current_->start.value():0;}
    uint64_t focus() const noexcept {return current_?current_->intent.focus.value():0;}
    // Pin exactly the displayed owner; no freshly decoded fallback is accepted.
    static const Instruction* selected(const std::shared_ptr<const LiveListingWindow>&,RuntimeVA) noexcept;
    static bool validateRow(const std::shared_ptr<const LiveListingWindow>&,RuntimeVA,
                           const LiveListingReader&,const LiveListingCurrent&);
};
} // namespace ds
