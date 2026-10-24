#pragma once
#include "Tabs/BinaryViewTab.h"
#include "App.h"
#include "imgui.h"
#include <chrono>
#include <thread>
namespace ds {
// The visual seam pins explicitly historical rows. No native owner or byte
// receipt is fabricated; production action validation must reject this window.
struct LiveListingFixtureAccess {
    static void annotate(BinaryViewTab& tab,uint64_t address,const std::string& comment) {
        const auto current=tab.liveListing_.current();
        if(!current)return;
        auto annotated=std::make_shared<LiveListingWindow>(*current);
        const auto found=annotated->index.find(address);
        if(found==annotated->index.end())return;
        annotated->rows[found->second].comment=comment;
        tab.liveListing_.current_=std::move(annotated);
    }
    static void historical(BinaryViewTab& tab,std::vector<Instruction> rows) {
        tab.liveListing_.retire();auto window=std::make_shared<LiveListingWindow>();
        window->rows=std::move(rows);if(!window->rows.empty())window->start=RuntimeVA{window->rows.front().address};
        for(size_t i=0;i<window->rows.size();++i)window->index.emplace(window->rows[i].address,static_cast<int>(i));
        tab.liveListing_.current_=std::move(window);
    }
    static void renderHistorical(BinaryViewTab& tab,AppContext& ctx,const DbgSnapshot& snapshot,uint64_t focus) {
        tab.renderLiveListingRows(ctx,snapshot,focus,false);
    }
    // Native action fixtures use the production service/controller path. Limit
    // the reader to the authored scratch span so partial-window assertions stay
    // exact, while every returned byte still comes from the owned native target.
    static bool capture(BinaryViewTab& tab,AppContext& ctx,DbgSnapshot& snapshot,uint64_t focus,size_t count) {
        snapshot=ctx.debug.snapshot();
        tab.liveListing_.retire();LiveListingIntent intent{LiveListingIntentKind::Navigate,RuntimeVA{focus},{},1};
        RuntimeVA begin{0};uint32_t size=0;LiveListingEnvelope(intent,nullptr,begin,size);
        const auto scope=tab.liveListingScope(ctx,snapshot,begin,size);if(!scope.valid())return false;
        tab.liveListing_.observe(scope,ctx.livescan.epoch());const auto target=scope.read.session.target;
        const auto reader=[&ctx,target,focus,count](uint64_t va,void* data,size_t n){
            if(va<focus || va-focus>=count)return size_t{0};
            n=(std::min)(n,count-size_t(va-focus));
            return ctx.debug.readMemoryMasked(target,RuntimeVA{va},std::span<uint8_t>{static_cast<uint8_t*>(data),n});
        };
        if(!tab.liveListing_.request(scope,intent,reader,[&ctx](const auto& owner){return ctx.debug.inspectLiveListingObservation(owner);},
            [&ctx](auto request){return ctx.livescan.requestOwnedListing(std::move(request));},ImGui::GetTime()))return false;
        const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
        while(std::chrono::steady_clock::now()<deadline) {
            LiveListingDelivery result;
            if(ctx.livescan.tryTakeListing(tab.liveListing_.token(),result))
                return ctx.debug.inspectLiveListingObservation(scope.read)==LiveCodeObservationState::Current &&
                    tab.liveListing_.receive(std::move(result),scope,ctx.livescan.epoch()) && tab.liveListing_.commit(scope,ImGui::GetTime());
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return false;
    }
};
} // namespace ds
