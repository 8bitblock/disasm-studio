#include "Core/LiveScanService.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <future>
#include <stdexcept>
using namespace ds;
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
struct Decoder final:IDisassembler {
    Engine engine()const override{return Engine::Zydis;}const char* engineName()const override{return "fixture";}
    bool decodeOne(const uint8_t*,size_t n,uint64_t va,Instruction& out)override {if(!n)return false;out={};out.address=va;out.length=1;out.bytes="90";out.mnemonic="nop";return true;}
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{return {};}
};
static OwnedLiveListingRequest request(LiveScanService& service) {
    auto ticket=std::make_shared<LiveListingTicket>();ticket->requestId=1;
    auto& s=ticket->scope;s.read.session={{77,3},4};s.read.execution=LiveListingExecution::Running;
    s.read.memoryRevision=8;s.read.bytes=4096;s.source.document={9};s.source.imageGeneration=10;s.source.decoder.arch=Arch::X64;
    s.source.decoder.byteOrder=ByteOrder::Little;
    return {ticket,{},service.epoch(),[](uint64_t,void* out,size_t n){std::memset(out,0x90,n);return n;},
        [](const auto&){return LiveCodeObservationState::Current;}};
}
static bool take(LiveScanService& service,uint64_t token,LiveListingDelivery& result) {
    auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(std::chrono::steady_clock::now()<deadline){if(service.tryTakeListing(token,result))return true;std::this_thread::yield();}return false;
}
static void idle(LiveScanService& service){auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(service.busy()&&std::chrono::steady_clock::now()<deadline)std::this_thread::yield();CHECK(!service.busy());}
static void ownership(){
    LiveScanService service([](const auto&){return std::make_unique<Decoder>();});
    auto first=service.requestOwnedListing(request(service));CHECK(first);LiveListingDelivery result;CHECK(take(service,first.token,result));
    CHECK(result.status==LiveListingStatus::Ready && result.window && result.window->rows.size()==256);
    auto pinned=result.window;const auto bytes=service.retainedListingBytes();CHECK(bytes>sizeof(LiveListingWindow));CHECK(service.retainedListingJobs()==1);
    service.cancelListing(first.token);CHECK(service.retainedListingBytes()==bytes);result={};first={};CHECK(service.retainedListingJobs()==1);
    pinned.reset();idle(service);CHECK(service.retainedListingJobs()==0 && service.retainedListingBytes()==0);
    auto busy=request(service);busy.current=[](const auto&){return LiveCodeObservationState::Busy;};auto b=service.requestOwnedListing(busy);
    CHECK(take(service,b.token,result));CHECK(result.status==LiveListingStatus::Busy);result={};b={};idle(service);
    auto changed=request(service);int probes=0;changed.current=[&](const auto&){return ++probes==1?LiveCodeObservationState::Current:LiveCodeObservationState::Retired;};
    auto c=service.requestOwnedListing(changed);CHECK(take(service,c.token,result));CHECK(result.status==LiveListingStatus::Retired);result={};c={};idle(service);
}
static void refusalAndCancel(){
    LiveScanService service([](const auto&){return std::make_unique<Decoder>();},{},{1,64u<<20,4u<<20});
    std::promise<void> entered,release;auto released=release.get_future().share();std::atomic_bool once=false;
    auto work=request(service);work.reader=[&](uint64_t,void* out,size_t n){if(!once.exchange(true)){entered.set_value();released.wait();}std::memset(out,0x90,n);return n;};
    auto first=service.requestOwnedListing(work);CHECK(first);entered.get_future().wait();
    auto rejected=service.requestOwnedListing(request(service));CHECK(!rejected&&rejected.status==LiveListingStatus::Overloaded);
    const uint64_t epoch=service.epoch();service.cancelListing(first.token);CHECK(service.epoch()==epoch);release.set_value();idle(service);
    LiveListingDelivery result;CHECK(!service.tryTakeListing(first.token,result));first={};CHECK(service.retainedListingJobs()==0);
    auto next=service.requestOwnedListing(request(service));CHECK(next);CHECK(take(service,next.token,result));
    result={};next={};idle(service);CHECK(service.retainedListingJobs()==0);
}
static void workerFailure(){
    LiveScanService service([](const auto&)->std::unique_ptr<IDisassembler>{throw std::bad_alloc{};});
    auto failed=service.requestOwnedListing(request(service));CHECK(failed);idle(service);CHECK(failed.lease->status==LiveListingStatus::Failed);
    LiveListingDelivery result;CHECK(!service.tryTakeListing(failed.token,result));failed={};CHECK(service.retainedListingJobs()==0);
}
int main(){ownership();refusalAndCancel();workerFailure();std::printf("LIVE listing service: %d failures\n",failures);return failures?1:0;}
