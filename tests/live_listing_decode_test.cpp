#include "Core/LiveListingController.h"
#include "Disasm/ZydisDisassembler.h"
#include <cstdio>
#include <cstring>
using namespace ds;
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
struct Fixture {
    ZydisDisassembler decoder{Arch::X64};std::vector<uint8_t> bytes=std::vector<uint8_t>(16384,0x90);uint64_t base=0;
    std::shared_ptr<LiveListingBudget> budget=std::make_shared<LiveListingBudget>(LiveListingLimits{});
    LiveListingDelivery build(LiveListingIntent intent,std::shared_ptr<const LiveListingWindow> previous={},bool cancel=false) {
        auto t=std::make_shared<LiveListingTicket>();t->requestId=1;t->intent=intent;auto& s=t->scope;
        s.read.session={{77,3},4};s.read.execution=LiveListingExecution::Running;s.read.memoryRevision=8;
        s.source.document={9};s.source.imageGeneration=10;s.source.decoder.arch=Arch::X64;s.source.decoder.byteOrder=ByteOrder::Little;
        LiveListingEnvelope(intent,previous.get(),s.read.address,s.read.bytes);
        auto lease=std::make_shared<LiveListingLease>(budget);CHECK(lease->admit(1024));
        OwnedLiveListingRequest request{t,previous,1,[&](uint64_t va,void* out,size_t n){
            if(va<base || va-base>=bytes.size())return size_t{0};n=(std::min)(n,bytes.size()-size_t(va-base));std::memcpy(out,bytes.data()+va-base,n);return n;
        },[](const auto&){return LiveCodeObservationState::Current;}};
        return BuildLiveListing(request,1,lease,decoder,[&]{return cancel;});
    }
};
static void prefixBoundary(){
    Fixture f;std::fill(f.bytes.begin()+512,f.bytes.begin()+768,0x66);
    auto first=f.build({LiveListingIntentKind::Navigate,RuntimeVA{768},{},1});CHECK(first.window&&first.window->start==RuntimeVA{768});
    auto earlier=f.build({LiveListingIntentKind::Earlier,RuntimeVA{768},{},2},first.window);
    CHECK(earlier.window&&earlier.window->start<RuntimeVA{768});if(!earlier.window)return;
    auto* row=LiveListingController::selected(earlier.window,RuntimeVA{768});CHECK(row&&row->mnemonic=="nop"&&row->length==1);
    CHECK(std::any_of(earlier.window->rows.begin(),earlier.window->rows.end(),[](const auto& in){return in.address<768&&in.mnemonic=="db";}));
    auto refreshed=f.build({LiveListingIntentKind::Refresh,RuntimeVA{768},{},3},earlier.window);
    CHECK(refreshed.window&&refreshed.window->start==earlier.window->start);
    row=LiveListingController::selected(refreshed.window,RuntimeVA{768});CHECK(row&&row->mnemonic=="nop"&&row->length==1);
}
static void suffixAndLimits(){
    Fixture f;f.base=4090;f.bytes.assign(16,0x90);
    auto readable=f.build({LiveListingIntentKind::Navigate,RuntimeVA{4096},{},1});CHECK(readable.window&&readable.window->start==RuntimeVA{4090});
    CHECK(readable.window&&readable.window->partial&&readable.window->reads<=13&&readable.window->requestedBytes<=8192);
    f.base=UINT64_MAX-3;f.bytes.assign(4,0x90);auto high=f.build({LiveListingIntentKind::Navigate,RuntimeVA{UINT64_MAX},{},2});
    CHECK(high.window&&high.window->rows.back().address==UINT64_MAX);
    f.base=0;f.bytes.assign(8192,0x90);auto zero=f.build({LiveListingIntentKind::Navigate,RuntimeVA{0},RuntimeVA{0},3});CHECK(zero.window&&zero.window->rows.front().address==0);
    for(size_t i=0;i+10<f.bytes.size();i+=10){const uint8_t mov[]{0x48,0xb8,1,2,3,4,5,6,7,8};std::memcpy(f.bytes.data()+i,mov,10);}
    auto wide=f.build({LiveListingIntentKind::Navigate,RuntimeVA{1000},RuntimeVA{900},4});CHECK(wide.window&&wide.window->rows.size()==256);
    auto later=f.build({LiveListingIntentKind::Later,RuntimeVA{wide.window->rows.back().address},{},5},wide.window);
    CHECK(later.window&&later.window->start.value()==wide.window->rows[128].address);
    CHECK(f.build({LiveListingIntentKind::Navigate,RuntimeVA{1000},{},6},{},true).status==LiveListingStatus::Cancelled);
}
int main(){prefixBoundary();suffixAndLimits();std::printf("LIVE listing real decoder: %d failures\n",failures);return failures?1:0;}
