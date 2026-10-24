#pragma once
#include "LiveScanService.h"

namespace ds {
enum class LivePseudocodeState : uint8_t { Idle,Pending,Ready,Revalidating,Failed,Overloaded,Cancelled,Unavailable };
class LivePseudocodeNameBuilder {
    LiveDecompileLimits limits_;
    DecompileNameMap names_;
    size_t rows_=0,planned_=0;
public:
    explicit LivePseudocodeNameBuilder(LiveDecompileLimits limits={}):limits_(limits){}
    void add(uint64_t address,const std::string& name);
    std::shared_ptr<const DecompileNameMap> finish();
};
// UI-thread orchestration only. LiveScanService owns reads, decoders, decompile
// and prepared immutable line storage. No thread or native mutation lives here.
class LivePseudocodeController {
    LivePseudocodeScope scope_;
    uint64_t epoch_=0;
    LivePseudocodeState state_=LivePseudocodeState::Unavailable;
    std::shared_ptr<const LiveDecompileMetadata> metadata_;
    std::shared_ptr<const LiveDecompileTicket> ticket_;
    LiveDecompileAdmission admission_;
    std::shared_ptr<const LiveDecompileObservation> current_;
    double validatedAt_=0;
    bool validated_=false;
    std::array<char,513> error_{};
    void cancel() noexcept;
public:
    using Capture=std::function<std::shared_ptr<const LiveDecompileMetadata>()>;
    using Submit=std::function<LiveDecompileAdmission(OwnedLiveDecompileRequest)>;
    ~LivePseudocodeController(){retire();}
    LivePseudocodeController()=default;
    LivePseudocodeController(const LivePseudocodeController&)=delete;
    LivePseudocodeController& operator=(const LivePseudocodeController&)=delete;
    void observe(const LivePseudocodeScope&,uint64_t serviceEpoch) noexcept;
    void refresh() noexcept;
    // Retry unknown ownership without discarding the charged prior capture.
    void defer() noexcept { cancel(); state_=LivePseudocodeState::Idle; }
    void retire() noexcept;
    void fail() noexcept { cancel(); error_[0]=0; state_=LivePseudocodeState::Failed; }
    bool needsRequest(double now) const noexcept;
    bool request(Capture,MemReader,std::function<LiveCodeObservationState(const LiveCodeReadOwner&)>,Submit,double now) noexcept;
    bool accept(LiveScanResult&,const LivePseudocodeScope& current,uint64_t serviceEpoch,double now) noexcept;
    void checkTerminal(uint64_t serviceEpoch) noexcept;
    const LivePseudocodeScope& scope() const noexcept{return scope_;}
    uint64_t token() const noexcept{return admission_.token;}
    LivePseudocodeState state() const noexcept{return state_;}
    const char* diagnostic() const noexcept;
    std::shared_ptr<const LiveDecompileObservation> current() const noexcept {
        return state_==LivePseudocodeState::Ready||state_==LivePseudocodeState::Revalidating?current_:nullptr;
    }
};
} // namespace ds
