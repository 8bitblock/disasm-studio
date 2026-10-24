#include "Core/SignatureScanService.h"
#include "fixtures/owned_task_fixture.h"
#include <cassert>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <cstdio>
#include <cstdlib>
using namespace ds;
using Service=SignatureScanService;
using ds::test::OwnedTaskGate;
static thread_local long allocationCountdown=-1;
void* operator new(size_t n) {
    if(allocationCountdown==0)throw std::bad_alloc();
    if(allocationCountdown>0)--allocationCountdown;
    if(auto p=std::malloc(n?n:1))return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);}
namespace ds {
struct SignatureScanTestAccess {
    static void hooks(Service& s,detail::OwnedTaskHooks h) { detail::OwnedTaskTestAccess::hooks(s.task_,h); }
    static bool ready(Service& s) { return s.task_.ready(); }
    static size_t pending(Service& s) { return size_t(s.pending_.has_value()); }
};
}
static auto wait(Service& service) {
    const auto end=std::chrono::steady_clock::now()+std::chrono::seconds(8);
    std::optional<Service::WorkerResult> result;
    while (!(result=service.poll()) && std::chrono::steady_clock::now()<end)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    assert(result); return std::move(*result);
}
static Service::Request fileRequest(const BinaryFile& binary,uint64_t id,std::string text="C3") {
    Service::Request request;
    request.request=id;request.kind=Service::WorkerKind::StaticScan;
    request.image.owner=MakeDocumentResultIdentity(DocumentId{1},2,true,binary.contentHash(),binary.imageRevision());
    request.image.snapshot=binary.snapshot();request.image.base=binary.imageBase();
    request.image.mappedSize=binary.bytes().size();
    request.patternText=std::move(text);assert(ParseSignature(request.patternText,request.pattern));
    return request;
}
static Service::Request liveRequest(uint64_t id) {
    Service::Request request;request.request=id;request.kind=Service::WorkerKind::LiveScan;
    request.target={14,27};request.patternText="00";assert(ParseSignature(request.patternText,request.pattern));
    request.reader.sessionCurrent=[](DebugTargetIdentity target) {return target.pid==14&&target.sessionGeneration==27;};
    request.reader.collect=[](DebugTargetIdentity target) {
        assert(target.pid==14&&target.sessionGeneration==27);
        Service::LiveMap map;map.ranges.push_back({0,16,"zero-valid"});return map;
    };
    request.reader.read=[](DebugTargetIdentity target,RuntimeVA address,std::span<uint8_t> output) {
        assert(target.pid==14&&target.sessionGeneration==27&&address.value()==0);
        std::memset(output.data(),0,output.size());return output.size();
    };
    return request;
}
int main() {
    const auto path=std::filesystem::temp_directory_path()/"disasm-signature-service-input.bin";
    {std::ofstream file(path,std::ios::binary);file.put(char(0xc3));file.put(char(0x90));file.put(char(0xc3));}
    BinaryFile binary;assert(binary.loadRaw(path.string(),0));
    assert(binary.setRawEntryPointVA(2));
    // Snapshot admission owns bytes, mappings and metadata without a future disk read.
    Service service;OwnedTaskGate gate;
    SignatureScanTestAccess::hooks(service,gate.hooks());
    auto input=fileRequest(binary,1);std::weak_ptr<const BinaryFile> old=input.image.snapshot;
    assert(input.image.snapshot->rawEntryExplicit()&&input.image.snapshot->entryPointVA()==2);
    assert(service.submit(std::move(input))&&gate.waitEntered());
    const uint8_t patched=0x90;assert(binary.writeImage(0,&patched,1)==1);
    {std::ofstream changed(path,std::ios::binary|std::ios::trunc);changed.put(0);}
    assert(std::filesystem::remove(path));
    assert(!old.expired()&&old.lock()->bytes()[0]==0xc3);
    gate.release();auto first=wait(service);
    assert(first.error.empty()&&first.results.size()==2&&first.results[0].address==0&&first.results[1].address==2);
    assert(old.expired());
    // New snapshots see current patched bytes; neither patches nor raw metadata are reconstructed.
    SignatureScanTestAccess::hooks(service,{});
    assert(service.submit(fileRequest(binary,2)));auto second=wait(service);
    assert(second.results.size()==1&&second.results[0].address==2);

    // One active plus one replaceable pending input; old results/progress cannot publish.
    OwnedTaskGate held;
    SignatureScanTestAccess::hooks(service,held.hooks());
    assert(service.submit(fileRequest(binary,3))&&held.waitEntered());
    auto newer=fileRequest(binary,4,"90");
    assert(service.submit(std::move(newer)));
    assert(SignatureScanTestAccess::pending(service)==1&&service.progress().first==0);
    assert(service.submit(fileRequest(binary,5,"C3")));
    assert(SignatureScanTestAccess::pending(service)==1&&!service.poll());
    assert(service.progress().first==0);
    held.release();auto latest=wait(service);
    assert(latest.request==5&&latest.results.size()==1);
    assert(!service.working()&&SignatureScanTestAccess::pending(service)==0);
    // Numeric IDs are a caller correlation only: reusing one cannot revive
    // the held prior input after cancellation/replacement.
    OwnedTaskGate repeated;
    SignatureScanTestAccess::hooks(service,repeated.hooks());
    assert(service.submit(fileRequest(binary,50,"90"))&&repeated.waitEntered());
    assert(service.submit(fileRequest(binary,50,"C3")));
    repeated.release();auto sameNumber=wait(service);
    assert(sameNumber.request==50&&sameNumber.results.size()==1&&sameNumber.results[0].sig=="C3");
    assert(!service.working());
    // Empty-but-reserved containers count against request metadata, while
    // refused admission leaves the existing request intact.
    Service small(Service::Limits{4096,1024});
    for(int field=0;field<5;++field) {
        auto oversized=fileRequest(binary,60+field);
        if(field==0)oversized.pattern.bytes.reserve(8192);
        if(field==1)oversized.pattern.mask.reserve(8192*8);
        if(field==2)oversized.patterns.reserve(256);
        if(field==3)oversized.image.patches.reserve(256);
        if(field==4)oversized.image.label.reserve(8192);
        assert(!small.submit(std::move(oversized))&&small.admission()==Service::Admission::Budget&&!small.working());
    }
    Service tinyImage(Service::Limits{4096,2});
    assert(!tinyImage.submit(fileRequest(binary,70))&&tinyImage.admission()==Service::Admission::Budget);
    // Cancellation does not wait; completion remains retired even after real read returns.
    SignatureScanTestAccess::hooks(service,{});
    OwnedTaskGate reader;
    auto live=liveRequest(6);
    live.reader.read=[&](DebugTargetIdentity,RuntimeVA,std::span<uint8_t> bytes) {
        OwnedTaskGate::work(&reader);std::memset(bytes.data(),0,bytes.size());return bytes.size();
    };
    assert(service.submit(std::move(live))&&reader.waitEntered());
    service.cancel();assert(service.working()&&service.progress().first==0&&!service.poll());
    reader.release();
    while(service.working()) {assert(!service.poll());std::this_thread::yield();}
    // Close is the explicit input/reader lifetime barrier.
    OwnedTaskGate closing;
    auto closingInput=liveRequest(7);
    auto lifetime=std::make_shared<int>(7);std::weak_ptr<int> retained=lifetime;
    closingInput.reader.read=[&,lifetime](DebugTargetIdentity,RuntimeVA,std::span<uint8_t> bytes) {
        OwnedTaskGate::work(&closing);return size_t(0);
    };
    assert(service.submit(std::move(closingInput))&&closing.waitEntered());lifetime.reset();
    auto close=std::async(std::launch::async,[&] { service.close(); });
    assert(close.wait_for(std::chrono::milliseconds(20))==std::future_status::timeout&&!retained.expired());
    closing.release();close.get();assert(retained.expired()&&!service.working());
    // Short prefix: unread bytes are never zero matches or complete coverage.
    auto partial=liveRequest(8);
    partial.reader.read=[](DebugTargetIdentity,RuntimeVA,std::span<uint8_t> bytes) {
        std::memset(bytes.data(),0,4);return size_t(4);
    };
    partial.reader.collect=[](DebugTargetIdentity) {
        Service::LiveMap map;map.ranges.push_back({0,16,"partial"});map.complete=false;map.warning="injected map gap";return map;
    };
    assert(service.submit(std::move(partial)));auto observed=wait(service);
    assert(observed.results.size()==4&&observed.scannedBytes==4&&observed.attemptedBytes==16&&observed.partialChunks==1);
    bool partialCoverage=false;assert(Service::formatLiveCoverage(observed,partialCoverage).find("injected map gap")!=std::string::npos&&partialCoverage);
    // An ABA session replacement between reads and publication is refused.
    bool current=true;auto stale=liveRequest(9);
    stale.reader.sessionCurrent=[&](DebugTargetIdentity){return current;};
    stale.reader.read=[&](DebugTargetIdentity,RuntimeVA,std::span<uint8_t> bytes) {
        current=false;std::memset(bytes.data(),0,bytes.size());return bytes.size();
    };
    assert(service.submit(std::move(stale)));auto refused=wait(service);
    assert(!refused.error.empty()&&refused.results.empty()&&refused.scannedBytes==0);
    // Owner-thread launch failures and exceptional completions cannot disappear.
    for(int phase:{0,1}) {
        OwnedTaskGate fault;fault.failLaunch=phase;
        SignatureScanTestAccess::hooks(service,fault.hooks(false));
        assert(service.submit(fileRequest(binary,10+phase)));
        allocationCountdown=0;auto failed=service.poll();allocationCountdown=-1;
        assert(failed&&failed->failure==Service::WorkerResult::Failure::Launch&&!service.working());
    }
    OwnedTaskGate exceptional;exceptional.failWork=true;exceptional.released=true;
    SignatureScanTestAccess::hooks(service,exceptional.hooks());
    assert(service.submit(fileRequest(binary,12)));
    while(!SignatureScanTestAccess::ready(service))std::this_thread::yield();
    allocationCountdown=0;auto failed=service.poll();allocationCountdown=-1;
    assert(failed&&failed->failure==Service::WorkerResult::Failure::Exception&&!service.working());
    SignatureScanTestAccess::hooks(service,{});
    // Persistent admission allocation refusal retains the prior held request.
    OwnedTaskGate prior;SignatureScanTestAccess::hooks(service,prior.hooks());
    assert(service.submit(fileRequest(binary,13))&&prior.waitEntered());
    auto denied=fileRequest(binary,14);allocationCountdown=0;
    assert(!service.submit(std::move(denied)));allocationCountdown=-1;
    assert(service.working()&&SignatureScanTestAccess::pending(service)==0);
    prior.release();assert(wait(service).request==13);
    SignatureScanTestAccess::hooks(service,{});
    // Mapped fresh reads preserve exact module identity and patch overlays.
    std::vector<uint8_t> mappedBytes(64,0x90);mappedBytes[0]=mappedBytes[2]=0xc3;
    BinaryFile mapped;assert(mapped.loadFromMemory(mappedBytes,0,"mapped"));
    auto mappedInput=fileRequest(mapped,15);mappedInput.image.snapshot.reset();mappedInput.image.mapped=true;
    mappedInput.image.label="mapped";mappedInput.image.mappedOwner=OwnedModuleReadIdentity{{14,27},RuntimeVA{0},64,41};
    mappedInput.reader.moduleCurrent=[](const OwnedModuleReadIdentity& owner,bool*) {return owner.loadGeneration==41&&owner.base.value()==0;};
    mappedInput.reader.read=[](DebugTargetIdentity target,RuntimeVA address,std::span<uint8_t> bytes) {
        assert(target.pid==14&&target.sessionGeneration==27&&address.value()==0&&bytes.size()==64);
        std::memset(bytes.data(),0x90,64);bytes[0]=bytes[2]=0xc3;return size_t(64);
    };
    assert(service.submit(mappedInput));auto mappedResult=wait(service);assert(mappedResult.results.size()==2);
    mappedInput.request=16;
    mappedInput.reader.moduleCurrent=[](const OwnedModuleReadIdentity&,bool* unavailable){*unavailable=true;return false;};
    assert(service.submit(mappedInput));auto unknown=wait(service);
    assert(unknown.moduleValidationUnavailable&&unknown.error.empty()&&unknown.results.empty()&&unknown.scannedBytes==0);
    mappedInput.request=17;
    mappedInput.reader.moduleCurrent=[](const OwnedModuleReadIdentity&,bool*){return false;};
    assert(service.submit(std::move(mappedInput)));assert(!wait(service).error.empty());
    // Health malformed/count outcomes and decoder construction failure remain explicit.
    auto health=fileRequest(binary,18);health.kind=Service::WorkerKind::Health;health.patterns={"C3","90","?","broken"};
    assert(service.submit(std::move(health)));auto scored=wait(service);
    assert(scored.health.size()==4&&scored.health[0].count==1&&scored.health[1].count==2&&scored.health[2].count==3&&scored.health[3].count==-1);
    auto functions=fileRequest(binary,19);functions.kind=Service::WorkerKind::Functions;
    functions.image.decoder.byteOrder=ByteOrder::Big;
    functions.reader.decoder=[](const DecoderConfig& config)->std::unique_ptr<IDisassembler>{assert(config.byteOrder==ByteOrder::Big);return nullptr;};
    assert(service.submit(std::move(functions)));auto unavailable=wait(service);
    assert(!unavailable.error.empty()&&unavailable.functions.empty());
    std::printf("Signature service: immutable FILE, bounded replacement, cancellation/close, partial LIVE, owner retirement, allocation/launch/completion, health and decoder checks passed\n");
}
