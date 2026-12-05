#include "../src/Core/ListingTopologyController.h"
#include <cstdio>
#include <cstdlib>
#include <new>
using namespace ds;
static int failures=0;
static long allocationFailure=-1;
void* operator new(size_t n) {
    if (allocationFailure==0) { allocationFailure=-1; throw std::bad_alloc(); }
    if (allocationFailure>0) --allocationFailure;
    if(void* p=std::malloc(n?n:1)) return p;
    throw std::bad_alloc();
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p,size_t) noexcept { std::free(p); }
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n",__LINE__,#x); ++failures; } } while(0)
struct Decoder:IDisassembler {
    size_t calls=0,maximumAvailable=0,metadata=0;
    uint64_t special=UINT64_MAX; uint32_t specialLength=1;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "fixture"; }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override {return {};}
    bool decodeOne(const uint8_t*,size_t size,uint64_t address,Instruction& in) override {
        ++calls; maximumAvailable=std::max(maximumAvailable,size);
        const auto length=address==special?specialLength:1;
        if(size<length) return false;
        in={}; in.address=address; in.length=length; in.mnemonic="nop"; in.bytes="90";
        if(metadata) in.comment.reserve(metadata);
        return true;
    }
};
struct Fixture {
    ListingTopologyController controller;
    ListingTopologyOwner owner{{1,7,DecoderConfig{}},3,42,11};
    std::vector<uint8_t> bytes; Decoder decoder; size_t reads=0,maxRead=0;
    explicit Fixture(size_t count=128,ListingTopologyLimits limits={}):controller(limits),bytes(count*4096,0x90) {owner.scope.decoder.arch=Arch::X64;}
    ListingTopologyStamp stamp() const { return {owner,2,4,controller.layoutRevision(),false}; }
    std::vector<ListRowR> rows(size_t n) const {
        std::vector<ListRowR> out(n);
        for(size_t i=0;i<n;++i) { auto& r=out[i]; r.addr=i*4096; r.aux=4096; r.type=ListingRowType::CodePage; r.codeRegion=1; r.sectionIndex=0; }
        return out;
    }
    bool install(std::vector<ListRowR> rows,std::vector<uint64_t> roots={0}) {return controller.publish(stamp(),stamp(),rows,roots);}
    ListingTopologyAccess access() {
        ListingTopologyAccess a; a.owner=owner; a.decoder=&decoder;
        a.read=[this](uint64_t address,size_t cap,size_t& available)->const uint8_t* {
            ++reads;maxRead=std::max(maxRead,cap);
            if(address>=bytes.size()) {available=0;return nullptr;}
            available=std::min<size_t>(cap,bytes.size()-address);return bytes.data()+address;
        };return a;
    }
};
static void prefixes() {
    Fixture f; CHECK(f.install(f.rows(128)));
    CHECK(f.controller.ensurePage(f.access(),1));CHECK(f.controller.boundaryExact(4096));
    f.decoder.calls=0;f.reads=0;
    auto* far=f.controller.ensurePage(f.access(),100);
    CHECK(far&&!far->boundaryExact);CHECK(f.decoder.calls<=4096+120&&f.reads<=2);CHECK(f.controller.pendingCount()==0);
    for(size_t page=5;page<10;++page)CHECK(f.controller.ensurePage(f.access(),page));
    CHECK(f.controller.pendingCount()==4);auto requests=f.controller.takeRequests();CHECK(requests.size()==4);
    const auto ticket=requests.front();auto wrong=ticket;
    ++wrong.owner.scope.imageId;CHECK(!f.controller.completePrefix(wrong,nullptr));
    wrong=ticket;++wrong.owner.epoch;CHECK(!f.controller.completePrefix(wrong,nullptr));
    wrong=ticket;++wrong.owner.imageRevision;CHECK(!f.controller.completePrefix(wrong,nullptr));
    wrong=ticket;++wrong.generation;CHECK(!f.controller.completePrefix(wrong,nullptr));
    wrong=ticket;++wrong.layout;CHECK(!f.controller.completePrefix(wrong,nullptr));
    wrong=ticket;++wrong.id;CHECK(!f.controller.completePrefix(wrong,nullptr));CHECK(f.controller.pendingCount()==4);
    auto prefix=BuildListingPrefixCheckpoints(f.bytes.data()+ticket.begin,f.bytes.size()-ticket.begin,ticket.begin,ticket.pageBase,ticket.target,15,f.decoder);
    CHECK(prefix.complete);CHECK(f.controller.completePrefix(ticket,&prefix));CHECK(f.controller.pendingCount()==3);
    CHECK(!f.controller.completePrefix(ticket,&prefix));CHECK(f.controller.ensurePage(f.access(),5)->boundaryExact);
    const auto oldGeneration=f.controller.generation();f.controller.functionsChanged(f.owner);
    CHECK(f.controller.generation()!=oldGeneration&&f.controller.topologyPending());CHECK(!f.controller.completePrefix(requests[1],&prefix));
    CHECK(f.controller.ensurePage(f.access(),0)&&!f.controller.boundaryExact(0));
}
static void publication() {
    Fixture f(8);CHECK(f.install(f.rows(8)));CHECK(f.controller.ensurePage(f.access(),0));
    auto stale=f.access();++stale.owner.scope.imageId;CHECK(!f.controller.ensurePage(stale,0));uint64_t row=0;CHECK(!f.controller.locateAddress(stale,0,row));
    auto request=f.stamp();++request.owner.epoch;auto generation=f.controller.generation();
    CHECK(!f.controller.publish(request,f.stamp(),f.rows(2),{}));CHECK(f.controller.generation()==generation&&f.controller.rows().size()==8);
    auto corrupt=f.rows(2);corrupt[0].aux=UINT64_MAX;CHECK(!f.install(corrupt));CHECK(f.controller.rows().size()==8);
    corrupt=f.rows(1);corrupt[0].addr=UINT64_MAX-1;CHECK(!f.install(corrupt));CHECK(f.controller.rows().size()==8);
    const auto replacement=f.rows(3);const std::vector<uint64_t> roots{0,4097};size_t rejected=0;
    for(long failAt=0;failAt<70;++failAt) {
        CHECK(f.install(f.rows(8)));allocationFailure=failAt;
        bool adopted=f.controller.publish(f.stamp(),f.stamp(),replacement,roots);allocationFailure=-1;
        if(!adopted){++rejected;CHECK(f.controller.rows().size()==8&&f.controller.index().itemCount()==8);}
        else CHECK(f.controller.index().itemCount()==f.controller.rows().size());
    }
    CHECK(rejected>=10);
}
static void dataAndLongInstructions() {
    Fixture f(20);f.owner.scope.decoder.arch=Arch::JVM;f.decoder.special=0;f.decoder.specialLength=65536;
    CHECK(f.install(f.rows(20)));auto* page=f.controller.ensurePage(f.access(),0);
    CHECK(page&&page->insns.size()==1&&page->insns[0].length==65536);CHECK(f.controller.ensurePage(f.access(),1)->insns.empty());
    size_t owner=999;int instruction=-1;CHECK(f.controller.findInstructionOwner(f.access(),15,65535,owner,instruction));CHECK(owner==0&&instruction==0);CHECK(f.maxRead<=4096+65536);
    auto rows=f.rows(20);rows[2].type=ListingRowType::DataDirective;rows[2].dataSize=4096;
    for(size_t i=3;i<rows.size();++i)rows[i].codeRegion=2;
    CHECK(f.install(rows));f.decoder.maximumAvailable=0;page=f.controller.ensurePage(f.access(),0);
    CHECK(page&&!page->insns.empty()&&page->insns[0].length==1);CHECK(f.decoder.maximumAvailable<=8192);
    CHECK(!f.controller.ensurePage(f.access(),2));CHECK(!f.controller.ensurePage(f.access(),3)->boundaryExact);
    f.controller.absorbTarget(8192);CHECK(f.controller.rows()[2].type==ListingRowType::DataDirective);
}
static void budgetsAndAnchors() {
    ListingTopologyLimits limits;limits.pages=2;Fixture f(20,limits);CHECK(f.install(f.rows(20)));f.controller.rememberViewport(4103);
    CHECK(f.controller.ensurePage(f.access(),0));CHECK(f.controller.ensurePage(f.access(),1));auto weight=f.controller.index().rows(0);
    CHECK(f.controller.ensurePage(f.access(),2));CHECK(f.controller.pages().size()==2&&!f.controller.pages().count(0));CHECK(f.controller.index().rows(0)==weight);
    f.controller.beginViewport();CHECK(f.controller.anchorPending()&&f.controller.anchorAddress()==4103);
    CHECK(f.controller.reset(f.owner,std::vector<uint64_t>{0}));CHECK(f.controller.anchorPending()&&f.controller.anchorAddress()==4103);
    CHECK(f.controller.retainedCacheBytes()<=limits.cacheBytes);
    auto edited=f.owner;++edited.imageRevision;++edited.epoch;edited.imageHash=44;f.controller.invalidatePatchedSpan(edited,4096,1);f.owner=edited;
    CHECK(f.controller.pendingCount()==0&&f.controller.owner()==edited);
    ListingTopologyLimits small;small.descriptors=4;Fixture g(8,small);CHECK(!g.install(g.rows(8)));CHECK(!g.controller.diagnostic().empty()&&g.controller.rows().empty());
    small={};small.checkpoints=1;Fixture h(8,small);CHECK(h.install(h.rows(8)));CHECK(!h.controller.ensurePage(h.access(),1));CHECK(h.controller.prefixes().size()<=1);
    Fixture metadata(4);CHECK(metadata.install(metadata.rows(4)));metadata.decoder.metadata=kListingInstructionSnapshotStorageCap+1;
    CHECK(!metadata.controller.ensurePage(metadata.access(),0));CHECK(metadata.decoder.calls==1&&metadata.controller.pages().empty());CHECK(metadata.controller.diagnostic().find("storage")!=std::string::npos);
}
static void rootsPatchesAndTerminalFailures() {
    Fixture f(40);auto rows=f.rows(40);
    for(size_t i=20;i<rows.size();++i)rows[i].codeRegion=2;
    CHECK(f.install(rows,{0,20*4096}));
    CHECK(f.controller.ensurePage(f.access(),0));CHECK(f.controller.ensurePage(f.access(),20));
    CHECK(f.controller.ensurePage(f.access(),21));
    f.controller.rememberViewport(20*4096);
    auto edited=f.owner;++edited.imageRevision;++edited.epoch;
    f.controller.invalidatePatchedSpan(edited,8,1);f.owner=edited;
    CHECK(!f.controller.pages().count(0));CHECK(f.controller.pages().count(20)&&f.controller.pages().count(21));
    CHECK(f.controller.roots().count(20));CHECK(f.controller.prefixes().at(20)==0);
    CHECK(f.controller.ensurePage(f.access(),5));auto requests=f.controller.takeRequests();CHECK(requests.size()==1);
    if(!requests.empty()) {
        const auto old=requests.front(); ListingPrefixResult malformed;malformed.checkpoints={{UINT64_MAX,0}};
        CHECK(!f.controller.completePrefix(old,&malformed));CHECK(f.controller.pendingCount()==0);
        CHECK(f.controller.ensurePage(f.access(),5));auto current=f.controller.takeRequests();CHECK(current.size()==1);
        CHECK(current.front().id!=old.id);CHECK(!f.controller.completePrefix(old,nullptr));CHECK(f.controller.pendingCount()==1);
        CHECK(f.controller.completePrefix(current.front(),nullptr));
    }
    ListingTopologyLimits limits;limits.topologyBytes=512;Fixture tiny(2,limits);
    CHECK(!tiny.install(tiny.rows(2)));CHECK(tiny.controller.rows().empty());
    limits={};limits.cacheBytes=1;Fixture cache(2,limits);CHECK(cache.install(cache.rows(2)));
    CHECK(!cache.controller.ensurePage(cache.access(),0));CHECK(cache.controller.pages().empty());
    CHECK(cache.controller.retainedCacheBytes()==0);
}
static void reviewedFailureEdges() {
    // Patch allocation failures must never relabel old decoded bytes with a new
    // image owner. Any fallback keeps descriptors only, not exact authority.
    size_t failed=0;
    for(long at=0;at<12;++at) {
        Fixture f(4); CHECK(f.install(f.rows(4)));CHECK(f.controller.ensurePage(f.access(),0));
        auto newer=f.owner;++newer.imageRevision;++newer.epoch;
        allocationFailure=at;f.controller.invalidatePatchedSpan(newer,8,1);allocationFailure=-1;
        CHECK(f.controller.owner()==newer);CHECK(!f.controller.boundaryExact(8));
        if(f.controller.diagnostic().find("allocation")!=std::string::npos) {
            ++failed;CHECK(f.controller.pages().empty()&&f.controller.prefixes().empty());
        }
    }
    CHECK(failed>=2);
    // A target materialized provisionally must be rebuilt when a long exact
    // continuation later reaches/passes it (the direct startVA branches).
    Fixture j(20);j.owner.scope.decoder.arch=Arch::JVM;j.decoder.special=0;j.decoder.specialLength=65536;
    CHECK(j.install(j.rows(20)));const auto* page=j.controller.ensurePage(j.access(),5);
    CHECK(page&&!page->boundaryExact&&!page->insns.empty());
    CHECK(j.controller.ensurePage(j.access(),0));page=j.controller.ensurePage(j.access(),5);
    CHECK(page&&page->boundaryExact&&page->insns.empty());
    // Background work has the same data-island bound as synchronous decode.
    Fixture bounded(20);bounded.owner.scope.decoder.arch=Arch::JVM;bounded.decoder.special=0;bounded.decoder.specialLength=65536;
    auto rows=bounded.rows(20);rows[6].type=ListingRowType::DataDirective;rows[6].dataSize=4096;
    for(size_t i=7;i<rows.size();++i)rows[i].codeRegion=2;
    CHECK(bounded.install(rows));CHECK(bounded.controller.ensurePage(bounded.access(),5));
    auto requests=bounded.controller.takeRequests();CHECK(requests.size()==1);
    const auto ticket=requests.front();CHECK(ticket.readBytes==6*4096);
    bounded.decoder.maximumAvailable=0;
    auto result=BuildListingPrefixCheckpoints(bounded.bytes.data()+ticket.begin,ticket.readBytes,
        ticket.begin,ticket.pageBase,ticket.target,65536,bounded.decoder);
    CHECK(result.complete&&result.checkpoints.back().prefixSkip==0);
    CHECK(bounded.decoder.maximumAvailable<=6*4096);
    CHECK(bounded.controller.completePrefix(ticket,&result));
    page=bounded.controller.ensurePage(bounded.access(),5);CHECK(page&&page->boundaryExact&&!page->insns.empty());
}
static void largeBinaryRootScaling() {
    // Unpacked large Rust/C++ binaries (e.g. 33k+ .pdata functions + separated
    // chunks) can publish >65k authoritative roots. Default topology limits must
    // accept 70k+ roots while retaining browse checkpoint headroom.
    Fixture f(256);
    CHECK(f.controller.rootLimit() >= 262144);
    CHECK(f.controller.descriptorLimit() >= 2097152);
    auto rows = f.rows(256);
    std::vector<uint64_t> roots;
    roots.reserve(70000);
    for (size_t i = 0; i < 70000; ++i)
        roots.push_back((i * 12) % (256 * 4096));
    CHECK(f.install(std::move(rows), std::move(roots)));
    auto* page = f.controller.ensurePage(f.access(), 200);
    CHECK(page && page->boundaryExact);
}
int main(){largeBinaryRootScaling();reviewedFailureEdges();rootsPatchesAndTerminalFailures();prefixes();publication();dataAndLongInstructions();budgetsAndAnchors();std::printf("listing topology: %d failures\n",failures);return failures?1:0;}
