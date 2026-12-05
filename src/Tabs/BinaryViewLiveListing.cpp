#include "BinaryViewTab.h"
#include "../App.h"
#include "imgui.h"
#include <algorithm>
#include <chrono>

namespace ds {
LiveListingScope BinaryViewTab::liveListingScope(AppContext& ctx,const DbgSnapshot& snap,
    RuntimeVA address,uint32_t bytes) const {
    LiveListingScope scope;
    if(!documentMatches(ctx) || snap.cleanupOnly || snap.memoryMutationPending || snap.modules.size()>4096)return scope;
    auto& owner=scope.read;
    owner.session={{snap.pid,snap.sessionGeneration},snap.controlEpoch};
    owner.execution=snap.state==DbgState::Running?LiveListingExecution::Running:
        snap.state==DbgState::Paused?LiveListingExecution::Paused:LiveListingExecution::Unavailable;
    owner.stopGeneration=snap.stopGeneration;owner.memoryRevision=snap.memoryObservationRevision;
    owner.selectedTid=snap.activeTid?snap.activeTid:snap.tid;
    for(const auto& thread:snap.threads)if(thread.tid==owner.selectedTid){
        owner.selected=thread.identity(owner.session.target);owner.selectedKnown=true;break;
    }
    owner.is32=snap.is32;owner.address=address;owner.bytes=bytes;
    for(const auto& module:snap.modules){
        LiveCodeModule witness{RuntimeVA{module.base},module.size,module.loadGeneration};
        if(!LiveListingModuleRelevant(owner,witness))continue;
        if(owner.moduleCount==owner.modules.size())return {};
        owner.modules[owner.moduleCount++]=witness;
    }
    auto& source=scope.source;
    source.document=ctx.staticDocumentId();source.imageGeneration=ctx.staticImageGeneration();
    source.imageRevision=ctx.staticBinary().imageRevision();source.functionsRevision=functionsGen_;
    source.liveRevision=liveGen_;source.functionStorage=reinterpret_cast<uintptr_t>(functions_.data());
    source.functionCount=functions_.size();source.fileDecoder=ctx.staticDecoderConfig();
    source.decoder.engine=ctx.staticEngine();source.decoder.arch=snap.is32?Arch::X86:Arch::X64;
    source.decoder.byteOrder=ByteOrder::Little;source.fileBase=ctx.staticBinary().imageBase();
    uint64_t mapped=0;source.mapped=ctx.debuggerRuntimeImage(snap,mapped,source.mappedSize);
    source.mappedBase=RuntimeVA{mapped};return scope;
}

bool BinaryViewTab::prepareLiveListing(AppContext& ctx,const DbgSnapshot& snap,uint64_t focus,bool& changed) {
    changed=false;
    auto fail=[&]{liveListing_.fail();ImGui::TextDisabled("%s",liveListing_.diagnostic());return false;};
    try {
        // Probe before any symbol/export lookup can consult debugger ownership.
        auto frame=liveListingScope(ctx,snap,RuntimeVA{focus},1);
        if(!frame.valid()){liveListing_.retire();liveListingIntentValid_=false;ImGui::TextDisabled("LIVE listing observation is unavailable.");return false;}
        const auto probe=ctx.debug.inspectLiveListingObservation(frame.read);
        if(probe==LiveCodeObservationState::Busy){ctx.wantContinuousRedraw=true;ImGui::TextDisabled("Checking LIVE listing ownership...");return false;}
        if(probe!=LiveCodeObservationState::Current){ctx.wantContinuousRedraw=true;liveListing_.retire();liveListingIntentValid_=false;return false;}
        auto previous=liveListing_.geometry();
        if(previous && !CompatibleLiveListingGeometry(previous->scope,frame)) {
            liveListing_.retire();previous.reset();liveListingIntentValid_=false;
        }
        const int direction=liveBrowseValid_ && previous?liveBrowseRefillDirection_:0;
        const auto kind=direction<0?LiveListingIntentKind::Earlier:direction>0?LiveListingIntentKind::Later:
            previous && (liveBrowseValid_ || (lastScrolledRipValid_ && previous->intent.focus.value()==focus))?
                LiveListingIntentKind::Refresh:LiveListingIntentKind::Navigate;
        const bool intentChanged=liveListingEdgeRequest_ || !liveListingIntentValid_ || liveListingIntent_.focus.value()!=focus ||
            liveListingIntent_.kind!=kind || !liveListingAnchor_.matches(frame.source);
        if(intentChanged) {
            liveListingEdgeRequest_=false;
            liveListing_.refresh();liveListingIntent_={kind,RuntimeVA{focus},{},++liveListingGesture_};
            liveListingIntentValid_=true;
            std::optional<ImageVA> fileFocus;
            if(frame.source.mapped && focus>=frame.source.mappedBase.value() &&
                focus-frame.source.mappedBase.value()<frame.source.mappedSize &&
                focus-frame.source.mappedBase.value()<=UINT64_MAX-frame.source.fileBase)
                fileFocus=ImageVA{frame.source.fileBase+focus-frame.source.mappedBase.value()};
            liveListingAnchor_.begin(frame.source,fileFocus);
        }
        RuntimeVA envelope{0};uint32_t bytes=0;
        if(!LiveListingEnvelope(liveListingIntent_,previous.get(),envelope,bytes))return fail();
        auto scope=liveListingScope(ctx,snap,envelope,bytes);
        if(!scope.valid()){liveListing_.retire();return false;}
        liveListing_.observe(scope,ctx.livescan.epoch());
        const auto metadataDeadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(2);
        size_t totalBudget=131072;
        auto entry=[&](size_t i){
            const auto& f=functions_[i];size_t available=0;
            const bool mapped=ctx.staticBinary().ptrFromVA(f.address,available)&&available;
            return LiveListingFunction{f.address,f.size,f.chunks.size(),mapped};
        };
        auto chunk=[&](size_t i,size_t j){const auto& c=functions_[i].chunks[j];return LiveListingChunk{c.address,c.size};};
        auto stepMetadata=[&](LiveListingMetadata& meta){
            while(!meta.complete() && totalBudget>=512){
                const size_t used=meta.step(scope.source,entry,chunk,512);
                totalBudget-=(std::min)(totalBudget,used?used:size_t{512});
                if(std::chrono::steady_clock::now()>=metadataDeadline)break;
            }
        };
        if(!liveListingAnchor_.complete())stepMetadata(liveListingAnchor_);
        if(!liveListingAnchor_.complete()){
            ctx.wantContinuousRedraw=true;
            if(const auto current=liveListing_.current();current && !liveListing_.rows().empty()){
                const auto ownership=ctx.debug.inspectLiveListingObservation(current->scope.read);
                if(ownership==LiveCodeObservationState::Current)return true;
                if(ownership==LiveCodeObservationState::Retired)liveListing_.retire();
                return false;
            }
            ImGui::TextDisabled("Preparing LIVE function boundary...");
            return false;
        }
        auto anchor=liveListingAnchor_.anchor();
        if(anchor && anchor->value()<=focus && focus-anchor->value()<=128)liveListingIntent_.anchor=anchor;
        if(liveListing_.token() && !liveListing_.prepared()) {
            LiveListingDelivery delivery;
            if(ctx.livescan.tryTakeListing(liveListing_.token(),delivery)) {
                if(delivery.status==LiveListingStatus::NoProgress) {
                    liveBrowseRefillDirection_=0;liveWindowPanScrollValid_=false;
                }
                // A busy final probe retains the delivered payload in the controller.
                if(liveListing_.receive(std::move(delivery),scope,ctx.livescan.epoch())) {
                    std::vector<uint64_t> rows;rows.reserve(liveListing_.prepared()->window->rows.size()*2);
                    for(const auto& row:liveListing_.prepared()->window->rows){rows.push_back(row.address);if(HasBranchTarget(row))rows.push_back(row.branchTarget);}
                    liveListingDividers_.begin(scope.source,{},rows);
                }
            }
        }
        if(liveListing_.prepared()) {
            stepMetadata(liveListingDividers_);
            if(liveListingDividers_.complete()) {
                const auto ownership=ctx.debug.inspectLiveListingObservation(scope.read);
                if(ownership==LiveCodeObservationState::Retired){ctx.wantContinuousRedraw=true;liveListing_.retire();return false;}
                if(ownership==LiveCodeObservationState::Current) {
                    std::unordered_set<uint64_t> dividers;
                    dividers.reserve(liveListing_.prepared()->window->rows.size());
                    for(const auto& row:liveListing_.prepared()->window->rows)
                        if(liveListing_.prepared()->window->callStarts.contains(row.address))dividers.insert(row.address);
                    for(uint64_t va:liveListingDividers_.starts())
                        if(liveListing_.prepared()->window->index.contains(va))dividers.insert(va);
                    if(liveListing_.commit(scope,ImGui::GetTime())) {
                        liveFuncSet_.swap(dividers);changed=true;liveBrowseRefillDirection_=0;
                    }
                }
            }
        }
        liveListing_.checkTerminal(ctx.livescan.epoch());
        if(!liveListing_.busy() && liveListing_.needsRefresh(ImGui::GetTime())) {
            const auto target=scope.read.session.target;
            (void)liveListing_.request(scope,liveListingIntent_,
                [debug=&ctx.debug,target](uint64_t va,void* data,size_t count){
                    return debug->readMemoryMasked(target,RuntimeVA{va},std::span<uint8_t>{static_cast<uint8_t*>(data),count});
                },[debug=&ctx.debug](const auto& owner){return debug->inspectLiveListingObservation(owner);},
                [&ctx](auto request){return ctx.livescan.requestOwnedListing(std::move(request));},ImGui::GetTime());
        }
        if(liveListing_.busy() || liveListing_.state()==LiveListingState::Idle)ctx.wantContinuousRedraw=true;
        if(liveListing_.state()==LiveListingState::Failed || liveListing_.state()==LiveListingState::Overloaded)
            ImGui::TextDisabled("%s",liveListing_.diagnostic());
        // Pending edge requests retain old row geometry. Pan correction is only
        // consumed after the requested window is committed.
        if(liveListing_.rows().empty()){ImGui::TextDisabled("%s",liveListing_.diagnostic());return false;}
        const auto current=liveListing_.current();
        // Geometry survives a refresh to preserve scrolling, but it cannot
        // authorize painting bytes from the retired observation.
        if(!current){ImGui::TextDisabled("%s",liveListing_.diagnostic());return false;}
        const auto ownership=ctx.debug.inspectLiveListingObservation(current->scope.read);
        if(ownership==LiveCodeObservationState::Busy){ctx.wantContinuousRedraw=true;return false;}
        if(ownership!=LiveCodeObservationState::Current){ctx.wantContinuousRedraw=true;liveListing_.retire();return false;}
        return true;
    }catch(...){return fail();}
}
} // namespace ds
