#include "Core/LiveScanService.h"
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <future>
#include <cstdlib>
#include <new>
#include <stdexcept>
using namespace ds;
namespace {
// Gate the first copied analyst callee name inside real semantic processing.
// CFG construction never consults this name map. The exact-sized allocation
// counter distinguishes early semantic cancellation from publication refusal.
// Non-power-of-two capacity avoids ordinary CFG/vector growth allocations;
// this remains below MSVC's aligned-allocation threshold.
constexpr size_t semanticNameBytes=2031;
struct SemanticGate {
    std::atomic_bool entered{false},release{false};
    std::atomic_size_t copies{0};
};
std::atomic<SemanticGate*> semanticGate{nullptr};
thread_local bool semanticWorker=false;
}
void* operator new(size_t bytes) {
    void* result=std::malloc(bytes?bytes:1);if(!result)throw std::bad_alloc{};
    if(semanticWorker&&bytes==semanticNameBytes+1)if(auto* gate=semanticGate.load()) {
        gate->copies.fetch_add(1);
        if(!gate->entered.exchange(true))while(!gate->release.load())std::this_thread::yield();
    }
    return result;
}
void operator delete(void* value) noexcept {std::free(value);}
void operator delete(void* value,size_t) noexcept {std::free(value);}
static int failures=0;
#define CHECK(x) do{if(!(x)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#x);}}while(false)
struct Decoder final:IDisassembler {
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "fixture";}
    bool decodeOne(const uint8_t* data,size_t size,uint64_t va,Instruction& out)override{
        if(!size)return false;out={};out.address=va;out.length=1;out.bytes="C3";
        out.isBranch=out.isRet=data[0]==0xc3;out.mnemonic=out.isRet?"ret":"nop";return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{return {};}
};
static LivePseudocodeScope scope(){LivePseudocodeScope s;s.read.stop={{{77,3},4},5,{{77,3},6,7}};
    s.read.memoryRevision=8;s.read.bytes=2;s.document={9};s.imageGeneration=10;
    s.decoder.arch=Arch::X64;s.decoder.byteOrder=ByteOrder::Little;s.extentKnown=true;return s;}
static std::shared_ptr<const LiveDecompileMetadata> metadata(){auto m=std::make_shared<LiveDecompileMetadata>();
    auto names=std::make_shared<DecompileNameMap>();(*names)[0]="zero_root";m->names=names;return m;}
static OwnedLiveDecompileRequest request(uint64_t epoch,MemReader reader,
    std::shared_ptr<const LiveDecompileMetadata> m=metadata()){
    auto ticket=std::make_shared<LiveDecompileTicket>();ticket->scope=scope();ticket->requestId=1;ticket->metadata=std::move(m);
    return {ticket,epoch,std::move(reader),[](const auto&){return LiveCodeObservationState::Current;},{}};
}
static bool take(LiveScanService& service,uint64_t token,LiveScanResult& result){
    auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(std::chrono::steady_clock::now()<end){if(service.tryTakeDecompile(token,result))return true;std::this_thread::yield();}return false;
}
static void waitIdle(LiveScanService& service){auto end=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(service.busy()&&std::chrono::steady_clock::now()<end)std::this_thread::yield();CHECK(!service.busy());}
static MemReader bytesReader(std::vector<uint8_t>& bytes){return [&bytes](uint64_t address,void* out,size_t n){
    if(address>=bytes.size())return size_t{0};n=(std::min)(n,bytes.size()-size_t(address));std::memcpy(out,bytes.data()+address,n);return n;};}
static void captures(){
    std::atomic_int decodes=0;LiveScanService service([&](const DecoderConfig&){++decodes;return std::make_unique<Decoder>();});
    std::vector<uint8_t> bytes{0x90,0xc3};auto names=metadata();auto first=request(service.epoch(),bytesReader(bytes),names);
    auto admission=service.requestOwnedDecompile(first);CHECK(admission);LiveScanResult result;CHECK(take(service,admission.token,result));
    CHECK(result.complete&&result.decompileObservation);auto pinned=result.decompileObservation;
    CHECK(pinned->capture->status==LiveCodeReadStatus::Complete);CHECK(pinned->capture->owner.address==RuntimeVA{0});
    CHECK(pinned->capture->bytes==bytes);CHECK(!pinned->lines.empty());CHECK(!pinned->result.lineOrigins.empty());
    CHECK(pinned->scope==first.ticket->scope);CHECK(pinned->metadata==names);CHECK(service.retainedDecompileJobs()==1);
    auto second=request(service.epoch(),bytesReader(bytes),names);second.previous=pinned->capture;
    const int before=decodes;auto unchanged=service.requestOwnedDecompile(second);CHECK(unchanged);CHECK(take(service,unchanged.token,result));
    CHECK(result.complete&&result.decompileBytesUnchanged&&!result.decompileObservation);CHECK(decodes==before);
    // A deliberately supplied old digest has no authority over changed bytes.
    bytes[0]=0xcc;auto changed=service.requestOwnedDecompile(second);CHECK(changed);CHECK(take(service,changed.token,result));
    CHECK(result.complete&&!result.decompileBytesUnchanged&&result.decompileObservation);CHECK(decodes==before+1);
    auto metadataChanged=second;metadataChanged.ticket=request(service.epoch(),bytesReader(bytes)).ticket;
    auto changedNames=service.requestOwnedDecompile(metadataChanged);CHECK(take(service,changedNames.token,result));CHECK(!result.decompileBytesUnchanged);
    auto changedScope=second;auto changedTicket=std::make_shared<LiveDecompileTicket>(*second.ticket);
    ++changedTicket->scope.document.value;changedScope.ticket=changedTicket;bytes={0x90,0xc3};
    auto different=service.requestOwnedDecompile(changedScope);CHECK(take(service,different.token,result));CHECK(!result.decompileBytesUnchanged);
    bytes.resize(1);auto partial=service.requestOwnedDecompile(first);CHECK(take(service,partial.token,result));
    CHECK(result.complete&&result.decompileObservation&&result.decompileCapture->status==LiveCodeReadStatus::Partial);
    CHECK(result.decompileCapture->bytes.size()==1&&!result.decompileObservation->result.complete);
    bytes.clear();auto unread=service.requestOwnedDecompile(first);CHECK(take(service,unread.token,result));
    CHECK(!result.complete&&!result.decompileObservation&&!result.error.empty());
    auto retired=first;std::atomic_int queries=0;retired.current=[&](const auto&){return ++queries<3?LiveCodeObservationState::Current:LiveCodeObservationState::Retired;};bytes={0x90,0xc3};
    auto invalid=service.requestOwnedDecompile(retired);CHECK(take(service,invalid.token,result));CHECK(!result.complete&&!result.decompileObservation);
    auto malformed=first;malformed.reader=[](uint64_t,void*,size_t n){return n+1;};
    auto bad=service.requestOwnedDecompile(malformed);CHECK(take(service,bad.token,result));CHECK(!result.complete&&!result.error.empty());
    auto throws=first;throws.reader=[](uint64_t,void*,size_t)->size_t{throw std::runtime_error("controlled read failure");};
    auto error=service.requestOwnedDecompile(throws);CHECK(take(service,error.token,result));
    CHECK(result.decompileTicket==first.ticket&&result.decompileLease==error.lease&&!result.complete);
    CHECK(result.error.find("controlled read failure")!=std::string::npos);
    CHECK(pinned->capture->bytes==std::vector<uint8_t>({0x90,0xc3}));CHECK(service.retainedDecompileBytes()>0);
}
static void contention(){
    LiveScanService service([](const DecoderConfig&){return std::make_unique<Decoder>();});
    std::atomic_int probes=0,reads=0;
    auto r=request(service.epoch(),[&](uint64_t,void* out,size_t) {
        CHECK(probes.load()>=3);++reads;*static_cast<uint8_t*>(out)=0xc3;return size_t{1};
    });
    r.current=[&](const auto&) {return ++probes<3?LiveCodeObservationState::Busy:LiveCodeObservationState::Current;};
    auto admission=service.requestOwnedDecompile(r);CHECK(admission);LiveScanResult result;
    CHECK(take(service,admission.token,result));CHECK(result.complete&&result.decompileObservation);CHECK(reads==1);
    probes=0;reads=0;r.current=[&](const auto&){++probes;return LiveCodeObservationState::Busy;};
    admission=service.requestOwnedDecompile(r);CHECK(admission);CHECK(take(service,admission.token,result));
    CHECK(!result.complete&&!result.decompileObservation&&reads==0);
    CHECK(probes>0&&probes<=64);CHECK(result.error.find("stayed busy")!=std::string::npos);
    std::promise<void> entered,release;auto released=release.get_future().share();
    probes=0;r.current=[&](const auto&){if(++probes==1){entered.set_value();released.wait();}return LiveCodeObservationState::Busy;};
    admission=service.requestOwnedDecompile(r);CHECK(admission);
    CHECK(entered.get_future().wait_for(std::chrono::seconds(5))==std::future_status::ready);
    admission.lease->cancel();release.set_value();waitIdle(service);
    CHECK(probes==1&&reads==0);CHECK(!service.tryTakeDecompile(admission.token,result));
}
static void digestIsNotAuthority(){
    LiveScanService service([](const DecoderConfig&){return std::make_unique<Decoder>();});
    std::vector<uint8_t> bytes{0x90,0xc3};LiveDecompileIdentity identity{77,3,5,1,0};
    auto token=service.requestDecompile(0,2,true,scope().decoder,bytesReader(bytes),service.epoch(),identity);
    LiveScanResult result;CHECK(take(service,token,result));const auto capture=result.decompileCapture;
    bytes[0]=0xcc;uint64_t digest=1469598103934665603ull;
    for(auto byte:bytes)digest=(digest^byte)*1099511628211ull;
    digest=(digest^bytes.size())*1099511628211ull;if(!digest)digest=1;
    ++identity.requestGeneration;
    token=service.requestDecompile(0,2,true,scope().decoder,bytesReader(bytes),service.epoch(),identity,
        {},{},false,digest,{},capture);
    CHECK(take(service,token,result));CHECK(result.decompileByteHash==digest);
    CHECK(result.complete&&!result.decompileBytesUnchanged&&!result.decompile.text.empty());
}
static void limitsAndPins(){
    LiveDecompileLimits limits;limits.jobs=1;limits.retainedBytes=4u<<20;
    std::shared_ptr<const LiveDecompileObservation> pinned;
    auto service=std::make_unique<LiveScanService>([](const DecoderConfig&){return std::make_unique<Decoder>();},limits);
    std::vector<uint8_t> bytes{0xc3};auto r=request(service->epoch(),bytesReader(bytes));
    auto admission=service->requestOwnedDecompile(r);CHECK(admission);LiveScanResult result;CHECK(take(*service,admission.token,result));
    pinned=result.decompileObservation;CHECK(pinned);auto lease=pinned->lease;
    auto refused=service->requestOwnedDecompile(r);CHECK(!refused&&refused.status==LiveDecompileStatus::Overloaded);
    result={};admission={};CHECK(service->retainedDecompileJobs()==1);CHECK(service->retainedDecompileBytes()>0);
    service->bumpEpoch();CHECK(service->retainedDecompileJobs()==1);CHECK(!service->requestOwnedDecompile(r));
    pinned.reset();lease.reset();waitIdle(*service);CHECK(service->retainedDecompileJobs()==0);CHECK(service->retainedDecompileBytes()==0);
    r.epoch=service->epoch();admission=service->requestOwnedDecompile(r);CHECK(admission);CHECK(take(*service,admission.token,result));
    pinned=result.decompileObservation;result={};admission={};service.reset();CHECK(pinned->capture->bytes==bytes);pinned.reset();
    limits.singleResultBytes=1;LiveScanService capped([](const DecoderConfig&){return std::make_unique<Decoder>();},limits);
    r.epoch=capped.epoch();auto oversized=capped.requestOwnedDecompile(r);CHECK(oversized);waitIdle(capped);
    CHECK(oversized.lease->status==LiveDecompileStatus::Overloaded);CHECK(!capped.tryTakeDecompile(oversized.token,result));
    limits.metadataRows=0;LiveScanService rows([](const DecoderConfig&){return std::make_unique<Decoder>();},limits);
    r.epoch=rows.epoch();auto tooMany=rows.requestOwnedDecompile(r);CHECK(!tooMany&&tooMany.status==LiveDecompileStatus::Overloaded);
}
static void cancellationAndClose(){
    std::promise<void> entered,release;auto gate=release.get_future().share();
    auto service=std::make_unique<LiveScanService>([](const DecoderConfig&){return std::make_unique<Decoder>();});
    auto r=request(service->epoch(),[&](uint64_t,void* out,size_t){entered.set_value();gate.wait();*static_cast<uint8_t*>(out)=0xc3;return size_t{1};});
    auto admission=service->requestOwnedDecompile(r);CHECK(admission);CHECK(entered.get_future().wait_for(std::chrono::seconds(5))==std::future_status::ready);
    admission.lease->cancel();CHECK(admission.lease->cancelled);CHECK(service->retainedDecompileJobs()==1);
    auto closed=std::async(std::launch::async,[&]{service.reset();});
    CHECK(closed.wait_for(std::chrono::milliseconds(30))==std::future_status::timeout);
    release.set_value();CHECK(closed.wait_for(std::chrono::seconds(5))==std::future_status::ready);closed.get();
    CHECK(admission.lease->status!=LiveDecompileStatus::Ready);
}
struct SemanticDecoder final:IDisassembler {
    Engine engine()const override{return Engine::Zydis;}
    const char* engineName()const override{return "semantic cancellation fixture";}
    bool decodeOne(const uint8_t* bytes,size_t size,uint64_t address,Instruction& out)override{
        if(!size)return false;out={};out.address=address;out.length=1;
        if(bytes[0]==0xc3){out.mnemonic="ret";out.isBranch=out.isRet=true;}
        else {out.mnemonic="call";out.operands="0x5000";out.isBranch=out.isCall=true;
            out.branchTarget=0x5000;out.branchTargetValid=true;}
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t)override{return {};}
};
static size_t semanticCancellationTrial(bool cancel, size_t callCount, bool expectLimit = false) {
    SemanticGate gate;
    LiveScanService service([](const DecoderConfig&){semanticWorker=true;return std::make_unique<SemanticDecoder>();});
    std::vector<uint8_t> bytes(callCount+1,0xe8);bytes.back()=0xc3;
    auto names=std::make_shared<DecompileNameMap>();(*names)[0x5000]=std::string(semanticNameBytes,'n');
    auto metadata=std::make_shared<LiveDecompileMetadata>();metadata->names=names;
    auto r=request(service.epoch(),bytesReader(bytes),metadata);
    auto ticket=std::make_shared<LiveDecompileTicket>(*r.ticket);ticket->scope.read.bytes=static_cast<uint32_t>(bytes.size());r.ticket=ticket;
    semanticGate.store(&gate);
    auto admitted=service.requestOwnedDecompile(r);CHECK(admitted);
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    while(!gate.entered.load()&&std::chrono::steady_clock::now()<deadline)std::this_thread::yield();
    CHECK(gate.entered.load());
    if(cancel)admitted.lease->cancel();
    gate.release.store(true);
    waitIdle(service);
    semanticGate.store(nullptr);
    const auto copies=gate.copies.load();
    LiveScanResult result;
    if(cancel){
        CHECK(!service.tryTakeDecompile(admitted.token,result));
        CHECK(admitted.lease->status==LiveDecompileStatus::Cancelled);
    }else{
        CHECK(service.tryTakeDecompile(admitted.token,result));
        if (expectLimit) {
            // Keep the original large-name/call workload: bounded typed output
            // must report refusal rather than retry unbounded compatibility.
            CHECK(!result.complete&&!result.decompileObservation);
            CHECK(admitted.lease->status==LiveDecompileStatus::Failed);
            CHECK(result.error.find("decompiler output model exceeds bounded storage or depth")!=std::string::npos);
        } else {
            if (!result.complete || !result.decompileObservation)
                std::printf("semantic result failure: %s\n", result.error.c_str());
            CHECK(result.complete&&result.decompileObservation);
            CHECK(result.decompileObservation&&result.decompileObservation->result.generalPresentation);
        }
    }
    result={};admitted={};
    CHECK(service.retainedDecompileJobs()==0&&service.retainedDecompileBytes()==0);
    return copies;
}
static void cooperativeSemanticCancellation(){
    const size_t complete=semanticCancellationTrial(false,4);
    const size_t limited=semanticCancellationTrial(false,64,true);
    const size_t cancelled=semanticCancellationTrial(true,64);
    std::printf("semantic name copies: complete=%zu limited=%zu cancelled=%zu\n",complete,limited,cancelled);
    CHECK(complete>=32);CHECK(limited>=complete);
    CHECK(cancelled>=1&&cancelled<complete/4&&cancelled<limited/4);
}
int main(){captures();contention();digestIsNotAuthority();limitsAndPins();cancellationAndClose();cooperativeSemanticCancellation();std::printf("live pseudocode service: %d failure(s)\n",failures);return failures?1:0;}
