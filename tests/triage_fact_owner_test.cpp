#include "Core/TriageFunctionEvidence.h"
#include "Disasm/ZydisDisassembler.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <new>
#include <type_traits>

// Single-threaded contract fixture: fail actual ordinary allocations during
// preparation, without injecting a product failure switch or altering factories.
static size_t allocationsBeforeFailure=(std::numeric_limits<size_t>::max)();
static size_t successfulAllocations=0;
void* operator new(size_t bytes) {
    if(allocationsBeforeFailure==0) throw std::bad_alloc();
    if(allocationsBeforeFailure!=(std::numeric_limits<size_t>::max)()) --allocationsBeforeFailure;
    if(void* p=std::malloc(bytes ? bytes : 1)) { ++successfulAllocations; return p; }
    throw std::bad_alloc();
}
void* operator new[](size_t bytes) { return ::operator new(bytes); }
void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p,size_t) noexcept { std::free(p); }
void operator delete[](void* p,size_t) noexcept { std::free(p); }
struct FailAllocation {
    explicit FailAllocation(size_t after) { allocationsBeforeFailure=after; }
    ~FailAllocation() { allocationsBeforeFailure=(std::numeric_limits<size_t>::max)(); }
};

using namespace ds;
using namespace ds::detail;
static int failures=0;
#define CHECK(condition, text) do { if(!(condition)) { std::printf("FAIL: %s\n",text); ++failures; } } while(0)
template<class Error,class F> bool refuses(F&& f) {
    try { f(); } catch(const Error&) { return true; }
    return false;
}
template<class T> void put(std::vector<uint8_t>& b,size_t at,T value) { std::memcpy(b.data()+at,&value,sizeof(value)); }
static constexpr uint64_t entry=0x140001000ull;
static std::shared_ptr<BinaryFile> image(size_t codeBytes=64) {
    const uint32_t rawSize=static_cast<uint32_t>((codeBytes+511)&~size_t{511});
    std::vector<uint8_t> b(0x400+rawSize,0);
    b[0]='M';b[1]='Z';put<uint32_t>(b,0x3c,0x80);put<uint32_t>(b,0x80,0x4550);
    put<uint16_t>(b,0x84,0x8664);put<uint16_t>(b,0x86,1);put<uint16_t>(b,0x94,0xf0);put<uint16_t>(b,0x96,0x22);
    constexpr size_t opt=0x98,section=opt+0xf0;
    put<uint16_t>(b,opt,0x20b);put<uint32_t>(b,opt+16,0x1000);put<uint64_t>(b,opt+24,0x140000000ull);
    put<uint32_t>(b,opt+32,0x1000);put<uint32_t>(b,opt+36,0x200);
    put<uint32_t>(b,opt+56,0x1000+((rawSize+4095)&~uint32_t{4095}));put<uint32_t>(b,opt+60,0x400);put<uint32_t>(b,opt+108,16);
    std::memcpy(b.data()+section,".text",5);put<uint32_t>(b,section+8,rawSize);put<uint32_t>(b,section+12,0x1000);
    put<uint32_t>(b,section+16,rawSize);put<uint32_t>(b,section+20,0x400);put<uint32_t>(b,section+36,0x60000020);
    std::fill(b.begin()+0x400,b.end(),0x90);b[0x400+codeBytes-1]=0xc3;
    const char* path="triage_fact_owned_image.exe";
    { std::ofstream file(path,std::ios::binary);file.write(reinterpret_cast<const char*>(b.data()),b.size()); }
    auto result=std::make_shared<BinaryFile>();CHECK(result->load(path),"load owned real PE bytes");std::remove(path);return result;
}
static AnalysisTriageInputs inputs(const std::shared_ptr<BinaryFile>& binary,size_t count=3) {
    AnalysisTriageInputs in;in.bin=binary->snapshot();in.decoder={Engine::Zydis,Arch::X64};
    auto functions=std::make_shared<FunctionsAnalysisOutput>();
    auto calls=std::make_shared<CallGraphAnalysisOutput>();
    for(size_t i=0;i<count;++i) {
        FuncResult f;f.address=entry+i*16;f.size=7;f.name="owned_function_"+std::to_string(i);
        functions->functions.push_back(std::move(f));
        if(i) calls->callEdges.push_back({entry+(i-1)*16,entry+i*16});
    }
    in.functions=functions;in.calls=calls;in.strings=std::make_shared<StringsAnalysisOutput>();
    in.xrefs=std::make_shared<XrefAnalysisOutput>();in.intent=std::make_shared<IntentAnalysisOutput>();return in;
}
struct ObservedDecoder final:IDisassembler {
    ZydisDisassembler decoder;
    size_t calls=0;
    std::function<void()> onDecode;
    explicit ObservedDecoder(const DecoderConfig& config):decoder(config) {}
    Engine engine() const override { return decoder.engine(); }
    const char* engineName() const override { return "observed Zydis"; }
    bool ready() const override { return decoder.ready(); }
    bool decodeOne(const uint8_t* p,size_t size,uint64_t va,Instruction& out) override {
        ++calls;if(onDecode) onDecode();return decoder.decodeOne(p,size,va,out);
    }
    std::vector<Instruction> disassemble(const uint8_t* p,size_t size,uint64_t va,size_t maximum) override {
        std::vector<Instruction> out;size_t at=0;
        while(at<size && (!maximum || out.size()<maximum)) {
            Instruction in;if(!decodeOne(p+at,size-at,va+at,in) || !in.length) break;
            at+=in.length;out.push_back(std::move(in));
        }
        return out;
    }
};

int main() {
    static_assert(std::is_const_v<std::remove_reference_t<decltype(*std::declval<TriageSourceOwner>())>>);
    static_assert(std::is_same_v<decltype(std::declval<const TriageFunctionEvidence&>().get(
        std::declval<TriageSourceOwner>(),std::declval<TriageFunctionId>())),const TriageFunctionFacts&>);
    auto binary=image();
    const uint8_t body[]={0xe8,0x0b,0,0,0,0x90,0xc3};
    CHECK(binary->writeImage(entry,body,sizeof(body))==sizeof(body),"prepare real call/nop/ret stream");
    const uint8_t ret=0xc3;
    CHECK(binary->writeImage(entry+16,&ret,1)==1 && binary->writeImage(entry+32,&ret,1)==1,"prepare callees");
    auto in=inputs(binary);
    auto source=CaptureTriageSource(in);
    auto seed=BuildTriageSeedInputs(source,{});
    auto initial=RunCrackmeTriage(seed.input);
    auto setup=BuildTriageImageEvidence(source,seed,initial,{});
    CHECK(initial.endpoints.empty() && setup.facts->eligible && setup.facts->candidateAddresses.size()==3,
          "endpoint-free PE startup closure selects every owned candidate");
    CHECK(setup.authorization.startupRoots.size()==1 && setup.authorization.startupRoots[0].functionAddress==entry,
          "entry root retains exact function owner");
    ObservedDecoder decoder(in.decoder);CHECK(decoder.ready(),"actual Zydis decoder is ready");
    auto facts=BuildTriageFunctionEvidence(source,setup.facts,decoder,{});
    CHECK(facts->functions.size()==3 && facts->functions[0].graph.decodedInstructions==3,
          "actual decoder retains call fallthrough and return in complete function facts");
    CHECK(facts->functions[0].orderedCalls.size()==1,"ordered call IDs retained without observation pointers");
    TriageFunctionId id{facts,0};TriageCallId call{id,0};
    CHECK(facts->get(source,id).address==entry && facts->get(source,call).callVA==entry,
          "typed function/call IDs resolve only their retained owner");
    const auto firstDecoded=decoder.calls;
    auto otherSource=CaptureTriageSource(in);
    CHECK(refuses<std::invalid_argument>([&]{ BuildTriageImageEvidence(otherSource,seed,initial,{}); }),"same image from another invocation refuses seed adoption");
    CHECK(refuses<std::invalid_argument>([&]{ BuildTriageFunctionEvidence(otherSource,setup.facts,decoder,{}); }) && decoder.calls==firstDecoded,
          "mixed fact owner refuses before decoder work");
    CHECK(refuses<std::invalid_argument>([&]{ facts->get(otherSource,id); }),"function ID cannot rebind another source");
    auto otherFacts=BuildTriageFunctionEvidence(source,setup.facts,decoder,{});
    CHECK(refuses<std::invalid_argument>([&]{ otherFacts->get(source,id); }),"same-source but different bundle refuses function ID");
    CHECK(refuses<std::invalid_argument>([&]{ facts->get(source,TriageCallId{id,999}); }),"out-of-range call ID refuses");
    for(int variant=0;variant<3;++variant) {
        auto changed=in;
        if(variant==0) changed.decoder.arch=Arch::X86;
        if(variant==1) changed.decoder.byteOrder=ByteOrder::Big;
        if(variant==2) changed.decoder.engine=Engine::Capstone;
        auto changedSource=CaptureTriageSource(changed);
        CHECK(changedSource->inputs().decoder==changed.decoder,"full decoder configuration remains in source stamp");
        CHECK(refuses<std::invalid_argument>([&]{ BuildTriageFunctionEvidence(changedSource,setup.facts,decoder,{}); }),"decoder variation refuses old image facts");
    }
    auto noReturn=in;noReturn.noreturn=[](uint64_t target){ return target==entry+16; };
    auto noReturnSource=CaptureTriageSource(noReturn);
    auto noReturnSeed=BuildTriageSeedInputs(noReturnSource,{});
    auto noReturnImage=BuildTriageImageEvidence(noReturnSource,noReturnSeed,initial,{});
    auto noReturnFacts=BuildTriageFunctionEvidence(noReturnSource,noReturnImage.facts,decoder,{});
    const auto& noReturnGraph=noReturnFacts->functions[0].graph;
    CHECK(noReturnGraph.blocks.size()==1 && noReturnGraph.blocks[0].insns.size()==1 &&
          noReturnGraph.blocks[0].isNoReturnCall && noReturnGraph.blocks[0].succ.empty() &&
          !noReturnGraph.blocks[0].fallthroughTargetValid,
          "captured noreturn resolver removes only proven fallthrough from reachable graph");
    CHECK(refuses<std::invalid_argument>([&]{ facts->get(noReturnSource,id); }),"changed noreturn invocation cannot reuse old function ID");

    for(size_t n: {size_t{1},size_t{2},size_t{3}}) {
        auto bounded=inputs(binary,n);auto boundedSource=CaptureTriageSource(bounded);
        CrackmeTriageLimits limits;limits.maxOwnershipFunctions=2;limits.maxOwnershipRanges=2;limits.maxFunctions=2;limits.maxCallEdges=2;
        auto boundedSeed=BuildTriageSeedInputs(boundedSource,{},limits);
        CHECK(boundedSeed.input.functions.size()==(std::min)(n,size_t{2}) && boundedSeed.input.functionOwnershipComplete==(n<=2),
              "ownership cap-minus-one/cap/cap-plus-one retains exact completeness");
        auto candidateSeed=BuildTriageSeedInputs(boundedSource,{});
        candidateSeed.input.limits.maxFunctions=2;
        auto boundedImage=BuildTriageImageEvidence(boundedSource,candidateSeed,initial,{});
        CHECK(boundedImage.facts->candidateAddresses.size()==(std::min)(n,size_t{2}) && boundedImage.facts->candidateFunctionsTruncated==(n>2),
              "candidate cap remains inclusive and reports overflow");
    }
    for(size_t n: {size_t{1999},size_t{2000},size_t{2001}}) {
        auto large=image(n);auto capped=inputs(large,1);
        auto mutableFunctions=std::make_shared<FunctionsAnalysisOutput>(*capped.functions);
        mutableFunctions->functions[0].size=static_cast<uint32_t>(n);capped.functions=mutableFunctions;
        auto capSource=CaptureTriageSource(capped);auto capSeed=BuildTriageSeedInputs(capSource,{});
        auto capImage=BuildTriageImageEvidence(capSource,capSeed,initial,{});
        ObservedDecoder capDecoder(capped.decoder);auto capFacts=BuildTriageFunctionEvidence(capSource,capImage.facts,capDecoder,{});
        CHECK(capFacts->functions.size()==1 && capFacts->functions[0].graph.decodedInstructions==(std::min)(n,size_t{2000}),"CFG instruction work cap remains inclusive");
        CHECK(capFacts->functions[0].graph.complete==(n<=2000),"CFG cap preserves explicit incomplete coverage");
    }
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageSeedInputs(source,[]{return true;}); }),"seed entry cancellation refuses owner construction");
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageImageEvidence(source,seed,initial,[]{return true;}); }),"image entry cancellation refuses owner construction");
    const size_t noDecode=decoder.calls;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageFunctionEvidence(source,setup.facts,decoder,[]{return true;}); }) && decoder.calls==noDecode,
          "function entry cancellation performs no decoder work");
    size_t seedPolls=0;BuildTriageSeedInputs(source,[&]{++seedPolls;return false;});
    size_t seedCancelledPoll=0;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageSeedInputs(source,[&]{return ++seedCancelledPoll==seedPolls;}); }),"seed exit cancellation cannot return a completed owner");
    size_t imagePolls=0;BuildTriageImageEvidence(source,seed,initial,[&]{++imagePolls;return false;});
    size_t imageCancelledPoll=0;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageImageEvidence(source,seed,initial,[&]{return ++imageCancelledPoll==imagePolls;}); }),"image exit cancellation cannot return a completed owner");
    auto manyInputs=inputs(binary,257);
    auto manySource=CaptureTriageSource(manyInputs);
    auto manySeed=BuildTriageSeedInputs(manySource,{});
    size_t duringSeedPolls=0;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageSeedInputs(manySource,[&]{return ++duringSeedPolls==3;}); }),
          "seed cancellation interrupts a populated producer loop");
    size_t duringImagePolls=0;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageImageEvidence(manySource,manySeed,initial,[&]{return ++duringImagePolls==3;}); }),
          "image cancellation interrupts a populated producer loop");
    bool cancelled=false;ObservedDecoder cancelledDecoder(in.decoder);cancelledDecoder.onDecode=[&]{cancelled=true;};
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageFunctionEvidence(source,setup.facts,cancelledDecoder,[&]{return cancelled;}); }) && cancelledDecoder.calls>0 && cancelledDecoder.calls<=2000,
          "cancellation observed after one bounded CFG refuses partial function owner");
    size_t stagesAfterDecode=0;ObservedDecoder annotationDecoder(in.decoder);
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageFunctionEvidence(source,setup.facts,annotationDecoder,[&]{
        return annotationDecoder.calls && ++stagesAfterDecode==2;
    }); }),"post-annotation cancellation refuses publication of function facts");
    size_t functionPolls=0;BuildTriageFunctionEvidence(source,setup.facts,decoder,[&]{++functionPolls;return false;});
    size_t functionCancelledPoll=0;
    CHECK(refuses<TriageFactCancelled>([&]{ BuildTriageFunctionEvidence(source,setup.facts,decoder,[&]{return ++functionCancelledPoll==functionPolls;}); }),"function-stage exit cancellation refuses completed owner");

    const size_t allocationStart=successfulAllocations;
    auto allocationBaseline=BuildTriageFunctionEvidence(source,setup.facts,decoder,{});
    const size_t preparationAllocations=successfulAllocations-allocationStart;
    size_t refusedAllocations=0;bool completedAllocationProbe=false;
    for(size_t n=0;n<=preparationAllocations;++n) {
        std::shared_ptr<const TriageFunctionEvidence> prepared;
        try { FailAllocation fail(n);prepared=BuildTriageFunctionEvidence(source,setup.facts,decoder,{}); }
        catch(const std::bad_alloc&) { ++refusedAllocations; }
        if(prepared) {completedAllocationProbe=true;break;}
        CHECK(facts->get(source,id).graph.decodedInstructions==3,"failed preparation preserves prior immutable function facts");
    }
    CHECK(refusedAllocations>10 && completedAllocationProbe,"actual allocation failures unwind preparation before any owner escapes");
    std::printf("triage fact owner: %zu allocation refusal points\n",refusedAllocations);

    // The original mutable image may change and disappear; retained facts keep
    // the exact snapshot bytes, metadata and prerequisite function identities.
    const uint8_t trap=0xcc;CHECK(binary->writeImage(entry,&trap,1)==1,"mutate original after snapshot capture");
    binary.reset();in={};otherSource.reset();otherFacts.reset();noReturn={};noReturnFacts.reset();noReturnImage={};noReturnSeed={};noReturnSource.reset();
    seed={};setup={};
    size_t available=0;const uint8_t* retained=source->image()->ptrFromVA(entry,available);
    CHECK(retained && available>=sizeof(body) && std::memcmp(retained,body,sizeof(body))==0 && facts->get(source,id).address==entry,
          "source destruction preserves exact immutable image and function facts");
    source.reset();facts.reset();
    CHECK(id.owner && id.owner->get(id.owner->source,id).address==entry,"typed ID itself retains its owner lifetime");
    std::printf("triage_fact_owner_test: %s\n",failures ? "FAILED" : "all checks passed");
    return failures ? 1 : 0;
}
