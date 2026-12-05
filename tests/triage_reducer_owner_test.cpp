#include "Core/TriageLineageEvidence.h"
#include "Core/TriageEvidenceStorage.h"
#include "Disasm/ZydisDisassembler.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstddef>
#include <fstream>
#include <limits>
#include <new>
#include <type_traits>

// Single-threaded contract fixture: fail actual ordinary allocations during
// preparation, without injecting a product failure switch or altering factories.
static size_t allocationsBeforeFailure=(std::numeric_limits<size_t>::max)();
static size_t successfulAllocations=0,liveAllocationBytes=0,peakAllocationBytes=0;
struct AllocationHeader {void* base;size_t bytes;};
static void* allocate(size_t bytes,size_t alignment) {
    if(allocationsBeforeFailure==0) throw std::bad_alloc();
    if(allocationsBeforeFailure!=(std::numeric_limits<size_t>::max)()) --allocationsBeforeFailure;
    alignment=(std::max)(alignment,alignof(AllocationHeader));
    if(bytes>(std::numeric_limits<size_t>::max)()-alignment-sizeof(AllocationHeader))throw std::bad_alloc();
    void* base=std::malloc((bytes?bytes:1)+alignment+sizeof(AllocationHeader));
    if(!base)throw std::bad_alloc();
    auto start=reinterpret_cast<uintptr_t>(base)+sizeof(AllocationHeader);
    auto aligned=(start+alignment-1)&~(alignment-1);
    auto* header=reinterpret_cast<AllocationHeader*>(aligned)-1;
    header->base=base;header->bytes=bytes;
    ++successfulAllocations;liveAllocationBytes+=bytes;
    peakAllocationBytes=(std::max)(peakAllocationBytes,liveAllocationBytes);
    return reinterpret_cast<void*>(aligned);
}
static void deallocate(void* p) noexcept {
    if(!p)return;const auto* header=reinterpret_cast<AllocationHeader*>(p)-1;
    liveAllocationBytes-=header->bytes;std::free(header->base);
}
void* operator new(size_t n) {return allocate(n,alignof(std::max_align_t));}
void* operator new[](size_t n) {return ::operator new(n);}
void* operator new(size_t n,std::align_val_t a) {return allocate(n,static_cast<size_t>(a));}
void* operator new[](size_t n,std::align_val_t a) {return ::operator new(n,a);}
void operator delete(void* p) noexcept {deallocate(p);}
void operator delete[](void* p) noexcept {deallocate(p);}
void operator delete(void* p,size_t) noexcept {deallocate(p);}
void operator delete[](void* p,size_t) noexcept {deallocate(p);}
void operator delete(void* p,std::align_val_t) noexcept {deallocate(p);}
void operator delete[](void* p,std::align_val_t) noexcept {deallocate(p);}
void operator delete(void* p,size_t,std::align_val_t) noexcept {deallocate(p);}
void operator delete[](void* p,size_t,std::align_val_t) noexcept {deallocate(p);}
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


struct Fixture {
    std::shared_ptr<BinaryFile> binary;
    AnalysisTriageInputs input;
    TriageSourceOwner source;
    std::shared_ptr<TriageImageEvidence> imageFacts;
    std::shared_ptr<TriageFunctionEvidence> functions;
    ObservedDecoder decoder;
    Fixture():binary(image()),input(inputs(binary,1)),decoder(input.decoder) {
        const uint8_t code[]={0xe8,0x20,0,0,0,0x85,0xc0,0x74,3,0xb0,1,0xc3,0x31,0xc0,0xc3};
        CHECK(binary->writeImage(entry,code,sizeof(code))==sizeof(code),"write exact ABI status diamond");
        input.bin=binary->snapshot();source=CaptureTriageSource(input);
        imageFacts=std::make_shared<TriageImageEvidence>();imageFacts->source=source;imageFacts->eligible=true;
        imageFacts->ownership.push_back({entry,entry+sizeof(code),entry,"fixture"});
        functions=std::make_shared<TriageFunctionEvidence>();functions->source=source;functions->image=imageFacts;
        TriageFunctionFacts f;f.sourceIndex=0;f.address=entry;f.name="fixture";
        f.graph=BuildCFG(code,sizeof(code),entry,decoder);
        CHECK(f.graph.complete,"actual decoder retains full diamond");
        ApiCallObservation send;send.callVA=entry;send.callVAValid=true;send.resolvedName="winhttp.dll!WinHttpSendRequest";
        ApiCallObservation read=send;read.resolvedName="winhttp.dll!WinHttpReadData";
        ApiArgumentObservation buffer;buffer.index=1;buffer.sourceExpression="[rbp-0x10]";buffer.sourceIsAddress=true;read.arguments.push_back(buffer);
        ApiCallObservation state=send;state.resolvedName="advapi32.dll!RegQueryValueExW";
        buffer.index=4;state.arguments.push_back(buffer);
        f.annotations.apiCalls={send,read,state};f.orderedCalls={0,1,2};functions->functions.push_back(std::move(f));
    }
};
template<class F> void measureAllocations(const char* name,F build) {
    const size_t before=liveAllocationBytes;peakAllocationBytes=before;
    { auto result=build();
      CHECK(liveAllocationBytes>=before,"immutable prerequisites retain existing allocations");
      const size_t retained=liveAllocationBytes-before,peak=peakAllocationBytes-before;
      CHECK(peak>=retained,"measured requested-byte peak covers retained allocations");
      std::printf("MEASURE %s retained_requested_bytes=%zu peak_requested_bytes=%zu transient_excess_bytes=%zu\n",name,retained,peak,peak-retained);
    }
    CHECK(liveAllocationBytes==before,"stage destruction returns all owned ordinary allocations");
}
template<class F> void budgetBoundary(const char* name,F build) {
    const auto usage=[](const auto& value) {if constexpr(requires {value.usage;})return value.usage;else return value->usage;};
    auto value=build(TriageReducerLimits{});const auto used=usage(value);
    CHECK(used.polls && used.retainedBytes,"stage reports explicit work and retained costs");
    auto exact=build(TriageReducerLimits{used.polls,used.retainedBytes});
    CHECK(usage(exact).polls==used.polls && usage(exact).retainedBytes==used.retainedBytes,"exact limits accept same evidence");
    CHECK(refuses<TriageEvidenceBudgetExceeded>([&]{build(TriageReducerLimits{used.polls-1,used.retainedBytes});}),"work limit minus one refuses publication");
    CHECK(refuses<TriageEvidenceBudgetExceeded>([&]{build(TriageReducerLimits{used.polls,used.retainedBytes-1});}),"retained limit minus one refuses publication");
    std::printf("BOUND %s polls=%zu retained_model_bytes=%zu\n",name,used.polls,used.retainedBytes);
}
template<class F> size_t allocationSweep(const char* name,F build) {
    size_t count=0;{const size_t before=successfulAllocations;auto kept=build();count=successfulAllocations-before;}
    size_t refused=0;
    for(size_t n=0;n<count;++n) {
        bool failed=false;try { FailAllocation refuse(n);auto kept=build(); } catch(const std::bad_alloc&) {failed=true;}
        CHECK(failed,"every measured allocation can refuse without corrupting prerequisite");if(failed)++refused;
    }
    std::printf("%s allocation refusals %zu\n",name,refused);return refused;
}
template<class F> void cancellationSweep(const char* name,F build) {
    size_t calls=0;{auto value=build([&]{++calls;return false;});}
    CHECK(calls>=2,"stage polls entry and exit");
    for(size_t n=1;n<=calls;++n) {
        size_t hit=0;CHECK(refuses<TriageFactCancelled>([&]{auto value=build([&]{return ++hit>=n;});}),"cancel before/during/after stage refuses publication");
    }
    std::printf("%s cancellation checkpoints %zu\n",name,calls);
}

static void checkNetworkLiteralRecovery() {
    auto binary=image();
    const uint64_t payloadAddress=entry+0x80;
    const std::string payload=
        R"({"license":"example-license-material-longer-than-the-display-preview","machine":"fixture","operation":"activate"})";
    std::vector<uint8_t> code={0x49,0xb9,0,0,0,0,0,0,0,0,0xe8,0x31,0,0,0,0xc3};
    put<uint64_t>(code,2,payloadAddress); // mov r9, payload; call send; ret
    CHECK(binary->writeImage(entry,code.data(),code.size())==code.size(),
          "write actual request-body argument setup");
    CHECK(binary->writeImage(payloadAddress,
          reinterpret_cast<const uint8_t*>(payload.c_str()),payload.size()+1)==payload.size()+1,
          "write full request JSON into retained image");
    auto input=inputs(binary,1);
    auto functions=std::make_shared<FunctionsAnalysisOutput>(*input.functions);
    functions->functions[0].size=static_cast<uint32_t>(code.size());input.functions=functions;
    auto strings=std::make_shared<StringsAnalysisOutput>();
    StrResult string;string.address=payloadAddress;string.text=payload;strings->strings.push_back(string);
    input.strings=strings;
    auto source=CaptureTriageSource(input);
    auto seed=BuildTriageSeedInputs(source,{});
    auto initial=RunCrackmeTriage(seed.input);
    auto setup=BuildTriageImageEvidence(source,seed,initial,{});
    auto imageFacts=std::make_shared<TriageImageEvidence>(*setup.facts);
    imageFacts->namesByVA[entry+0x40]="winhttp.dll!WinHttpSendRequest";
    ObservedDecoder decoder(input.decoder);
    auto facts=BuildTriageFunctionEvidence(source,imageFacts,decoder,{});
    CHECK(facts->functions.size()==1 && facts->functions[0].annotations.apiCalls.size()==1,
          "actual decode and annotation retain request call");
    if(facts->functions.empty() || facts->functions[0].annotations.apiCalls.empty())return;
    const auto& call=facts->functions[0].annotations.apiCalls[0];
    const auto preview=std::find_if(call.arguments.begin(),call.arguments.end(),
        [](const auto& argument){return argument.index==3;});
    CHECK(preview!=call.arguments.end() && preview->stringLiteral==payload.substr(0,40) &&
          preview->stringLiteralTruncated,"annotation preserves its bounded display preview");
    auto build=[&](std::shared_ptr<const TriageFunctionEvidence> retained,size_t cap) {
        TriageLocalLimits limits;limits.calls.maxStringBytes=cap;
        return BuildTriageLocalEvidence(source,std::move(retained),decoder,{},limits);
    };
    const auto argument=[&](const std::shared_ptr<const TriageLocalEvidence>& local)
        ->const CrackmeTriageApiArgumentInput* {
        if(local->apiCalls.empty())return nullptr;
        const auto& arguments=local->apiCalls[0].arguments;
        const auto found=std::find_if(arguments.begin(),arguments.end(),
            [](const auto& value){return value.ordinal==3;});
        return found==arguments.end()?nullptr:&*found;
    };
    for(size_t cap:{payload.size()-1,payload.size(),payload.size()+1}) {
        const auto local=build(facts,cap);const auto* body=argument(local);
        CHECK(body && body->literal==payload.substr(0,cap) &&
              body->literalTruncated==(cap<payload.size()),
              "full request literal restoration preserves inclusive cap and truncation");
        CHECK(local->apiCallsComplete==(cap>=payload.size()),
              "request literal truncation retires complete-call claim");
        CHECK(body && body->addressValid && body->address==payloadAddress &&
              body->fileOffsetValid && body->fileOffset==0x480 && body->encodingValid &&
              body->encoding==CrackmeLiteralEncoding::Ascii,
              "restored request JSON keeps exact image navigation and encoding");
    }
    for(int variant=0;variant<4;++variant) {
        auto changedImage=std::make_shared<TriageImageEvidence>(*imageFacts);
        if(variant==0)changedImage->stringsByVA.erase(payloadAddress);
        if(variant==1)changedImage->stringsByVA[payloadAddress]="different literal at the same address";
        if(variant==2)changedImage->stringTruncatedByVA[payloadAddress]=true;
        if(variant==3)changedImage->stringTruncatedByVA.erase(payloadAddress);
        auto changedFunctions=std::make_shared<TriageFunctionEvidence>(*facts);
        changedFunctions->image=changedImage;
        const auto local=build(changedFunctions,512);const auto* body=argument(local);
        CHECK(body && body->literal==(variant<2?payload.substr(0,40):payload) &&
              body->literalTruncated && !local->apiCallsComplete,
              "missing/mismatched full text and unknown/truncated source retain uncertainty");
    }
    const auto zero=build(facts,0);
    CHECK(!argument(zero) && !zero->apiCallsComplete,
          "zero literal budget omits text with explicit incomplete coverage");
    CHECK(preview!=call.arguments.end() && preview->stringLiteral==payload.substr(0,40),
          "restoring triage evidence never mutates annotation previews");
}

int main() {
    checkNetworkLiteralRecovery();
    const std::function<bool()> keep=[] {return false;};Fixture f;
    f.functions->functions[0].annotations.returnObservation.complete=true;
    f.functions->functions[0].annotations.returnObservation.kind=FunctionReturnKind::CanonicalBoolean;
    f.functions->functions[0].annotations.returnObservation.confidence=0.95f;
    f.functions->functions[0].annotations.complete=true;

    auto local=BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep);
    CHECK(local->apiCalls.size()==2 && local->stateOperations.size()==1,"local owner retains ordered network APIs separately from registry state facts");
    CHECK(local->apiCalls[0].name=="WinHttpSendRequest" && local->apiCalls[1].name=="WinHttpReadData","local API order retained");
    CHECK(local->stateOperations[0].access==PersistentStateAccess::Read,"registry output remains read evidence");
    auto index=BuildTriageLineageIndex(f.source,local,keep);
    auto scalar=BuildTriageScalarEvidence(f.source,index,f.decoder,keep);
    auto reply=BuildTriageReplyEvidence(f.source,scalar,f.decoder,keep);
    auto prepared=PrepareTriageEvidence(f.source,local,scalar,reply,keep);
    CHECK(scalar->calls.size()==2 && scalar->calls[0].returnDecisions.size()==1,"exact scalar status reaches one branch");
    if(!scalar->calls.empty() && !scalar->calls[0].returnDecisions.empty()) {
        const auto& d=scalar->calls[0].returnDecisions[0];
        CHECK(d.comparisonAddress==entry+5 && d.decisionAddress==entry+7,"scalar uses exact displayed decoded comparison and branch");
        CHECK(d.takenDisposition==NetworkReturnDisposition::Indeterminate && d.fallthroughDisposition==NetworkReturnDisposition::Success,"pending-capable BOOL zero stays indeterminate while nonzero proves transport success");
    }
    CHECK(reply->calls.size()==1 && reply->calls[0].replyDecisions.empty(),"status test does not become reply-content acceptance");
    CHECK(local->apiCalls[0].returnDecisions.empty() && local->apiCalls[1].replyDecisions.empty(),"augmentation never mutates local prerequisite");
    CHECK(prepared.apiCalls[0].returnDecisions.size()==1 && prepared.apiCalls[1].replyDecisions.empty(),"ordered compatibility assembly preserves status/content separation");
    const auto anotherSource=CaptureTriageSource(f.input);
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageLocalEvidence(anotherSource,f.functions,f.decoder,keep);}),"equal revision from another invocation is refused");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageScalarEvidence(anotherSource,index,f.decoder,keep);}),"scalar source invocation is exact");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageReplyEvidence(anotherSource,scalar,f.decoder,keep);}),"reply source invocation is exact");
    auto anotherLocal=BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep);
    CHECK(refuses<std::invalid_argument>([&]{local->get(f.source,TriageApiEvidenceId{anotherLocal,0});}),"equal local call index from another producer refused");
    CHECK(refuses<std::invalid_argument>([&]{local->get(f.source,TriageApiEvidenceId{local,local->apiCalls.size()});}),"call index checked");
    CHECK(refuses<std::invalid_argument>([&]{local->get(f.source,TriageStateOperationId{anotherLocal,0});}),"state operation owner checked");
    CHECK(refuses<std::invalid_argument>([&]{PrepareTriageEvidence(f.source,anotherLocal,scalar,reply,keep);}),"assembly refuses mixed local producer invocation");
    auto anotherScalar=BuildTriageScalarEvidence(f.source,index,f.decoder,keep);
    CHECK(refuses<std::invalid_argument>([&]{PrepareTriageEvidence(f.source,local,anotherScalar,reply,keep);}),"assembly refuses reply built from a different scalar producer");
    auto forged=std::make_shared<TriageScalarEvidence>(*scalar);forged->calls[0].call.owner=anotherLocal;
    auto forgedReply=std::make_shared<TriageReplyEvidence>(*reply);forgedReply->scalar=forged;
    CHECK(refuses<std::invalid_argument>([&]{PrepareTriageEvidence(f.source,local,forged,forgedReply,keep);}),"assembly validates nested typed call owner before copying");
    for(size_t cap=1;cap<=3;++cap) {
        TriageLocalLimits limit;limit.calls.maxTypedCalls=cap;
        auto at=BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep,limit);
        CHECK(at->apiCalls.size()==(std::min)(size_t{2},cap),"call cap minus/at/plus exact retained count");
        CHECK(at->apiCallsComplete==(cap>=2),"call cap completeness exact");
    }
    TriageLocalLimits noOperations;noOperations.authorization.maxOperations=0;
    auto limited=BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep,noOperations);
    CHECK(limited->stateOperations.empty() && !limited->stateOperationsComplete,"state cap refuses evidence and discloses incompleteness");
    cancellationSweep("local",[&](const std::function<bool()>& cancel){return BuildTriageLocalEvidence(f.source,f.functions,f.decoder,cancel);});
    cancellationSweep("scalar",[&](const std::function<bool()>& cancel){return BuildTriageScalarEvidence(f.source,index,f.decoder,cancel);});
    cancellationSweep("reply",[&](const std::function<bool()>& cancel){return BuildTriageReplyEvidence(f.source,scalar,f.decoder,cancel);});
    cancellationSweep("assembly",[&](const std::function<bool()>& cancel){return PrepareTriageEvidence(f.source,local,scalar,reply,cancel);});
    allocationSweep("local",[&]{return BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep);});
    allocationSweep("scalar",[&]{return BuildTriageScalarEvidence(f.source,index,f.decoder,keep);});
    allocationSweep("reply",[&]{return BuildTriageReplyEvidence(f.source,scalar,f.decoder,keep);});
    allocationSweep("assembly",[&]{return PrepareTriageEvidence(f.source,local,scalar,reply,keep);});
    CHECK(local->apiCalls.size()==2 && local->apiCalls[0].returnDecisions.empty(),"allocation/cancellation sweeps preserve exact local evidence");
    CHECK(TriageRetainedStorage(*local)>sizeof(TriageLocalEvidence),"retained measure includes nested local vectors and strings");
    auto grown=*local;const size_t before=TriageRetainedStorage(grown);grown.apiCalls[0].returnUseEvidence.assign(128*1024,'x');
    CHECK(TriageRetainedStorage(grown)>=before+127*1024,"nested retained string capacity charged");
    std::printf("retained local=%zu scalar=%zu reply=%zu prepared=%zu\n",TriageRetainedStorage(*local),TriageRetainedStorage(*scalar),TriageRetainedStorage(*reply),TriageRetainedStorage(prepared));
    // Exercise every later owner with real retained image bytes and exact CFG
    // return evidence. This fixture supplies the producer input explicitly;
    // service fixtures independently cover decoding-to-report integration.
    auto seed=BuildTriageSeedInputs(f.source,keep);
    TriageImageSetup setup;setup.facts=f.imageFacts;
    auto report=BuildTriageReportEvidence(f.source,seed,setup,index,scalar,reply,keep);
    auto predicates=BuildTriagePredicateEvidence(f.source,report,keep);
    CHECK(predicates->predicateCandidates.size()==1,"typed exact boolean return produces a predicate candidate");
    auto trail=BuildTriageTrailEvidence(f.source,predicates,keep);
    auto ranked=BuildTriageRankedTrail(f.source,predicates,trail,keep);
    auto advice=BuildTriagePatchAdviceEvidence(f.source,ranked,keep);
    CHECK(!trail->conclusionEvidence.empty(),"trail owns explicit bounded negative-search conclusions");
    CHECK(ranked->report.predicates.size()==1,"ranked trail retains predicate instead of inventing authorization proof");
    CHECK(advice.advice.size()==1,"patch advice owns one exact retained predicate assessment");
    auto otherPredicates=BuildTriagePredicateEvidence(f.source,report,keep);
    CHECK(refuses<std::invalid_argument>([&]{predicates->get(f.source,TriagePredicateId{otherPredicates,0});}),"predicate identity refuses equal index from different producer");
    CHECK(refuses<std::invalid_argument>([&]{predicates->get(f.source,TriagePredicateId{predicates,predicates->predicateCandidates.size()});}),"predicate index is checked");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageRankedTrail(f.source,otherPredicates,trail,keep);}),"ranker refuses mixed predicate/trail prerequisite");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageReportEvidence(anotherSource,seed,setup,index,scalar,reply,keep);}),"report refuses different source invocation");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriagePredicateEvidence(anotherSource,report,keep);}),"predicate producer refuses different source invocation");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriageTrailEvidence(anotherSource,predicates,keep);}),"trail producer refuses different source invocation");
    CHECK(refuses<std::invalid_argument>([&]{BuildTriagePatchAdviceEvidence(anotherSource,ranked,keep);}),"advice producer refuses different source invocation");
    cancellationSweep("report",[&](const std::function<bool()>& cancel){return BuildTriageReportEvidence(f.source,seed,setup,index,scalar,reply,cancel);});
    cancellationSweep("predicate",[&](const std::function<bool()>& cancel){return BuildTriagePredicateEvidence(f.source,report,cancel);});
    cancellationSweep("trail",[&](const std::function<bool()>& cancel){return BuildTriageTrailEvidence(f.source,predicates,cancel);});
    cancellationSweep("rank",[&](const std::function<bool()>& cancel){return BuildTriageRankedTrail(f.source,predicates,trail,cancel);});
    cancellationSweep("advice",[&](const std::function<bool()>& cancel){return BuildTriagePatchAdviceEvidence(f.source,ranked,cancel);});
    allocationSweep("report",[&]{return BuildTriageReportEvidence(f.source,seed,setup,index,scalar,reply,keep);});
    allocationSweep("predicate",[&]{return BuildTriagePredicateEvidence(f.source,report,keep);});
    allocationSweep("trail",[&]{return BuildTriageTrailEvidence(f.source,predicates,keep);});
    allocationSweep("rank",[&]{return BuildTriageRankedTrail(f.source,predicates,trail,keep);});
    allocationSweep("advice",[&]{return BuildTriagePatchAdviceEvidence(f.source,ranked,keep);});
    budgetBoundary("local",[&](auto limits){return BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep,{},limits);});
    budgetBoundary("index",[&](auto limits){return BuildTriageLineageIndex(f.source,local,keep,limits);});
    budgetBoundary("scalar",[&](auto limits){return BuildTriageScalarEvidence(f.source,index,f.decoder,keep,limits);});
    budgetBoundary("reply",[&](auto limits){return BuildTriageReplyEvidence(f.source,scalar,f.decoder,keep,limits);});
    budgetBoundary("report",[&](auto limits){return BuildTriageReportEvidence(f.source,seed,setup,index,scalar,reply,keep,limits);});
    budgetBoundary("predicate",[&](auto limits){return BuildTriagePredicateEvidence(f.source,report,keep,{},limits);});
    budgetBoundary("trail",[&](auto limits){return BuildTriageTrailEvidence(f.source,predicates,keep,limits);});
    budgetBoundary("rank",[&](auto limits){return BuildTriageRankedTrail(f.source,predicates,trail,keep,limits);});
    budgetBoundary("assembly",[&](auto limits){return PrepareTriageEvidence(f.source,local,scalar,reply,keep,limits);});
    budgetBoundary("advice",[&](auto limits){return BuildTriagePatchAdviceEvidence(f.source,ranked,keep,limits);});
    measureAllocations("local",[&]{return BuildTriageLocalEvidence(f.source,f.functions,f.decoder,keep);});
    measureAllocations("index",[&]{return BuildTriageLineageIndex(f.source,local,keep);});
    measureAllocations("scalar",[&]{return BuildTriageScalarEvidence(f.source,index,f.decoder,keep);});
    measureAllocations("reply",[&]{return BuildTriageReplyEvidence(f.source,scalar,f.decoder,keep);});
    measureAllocations("assembly",[&]{return PrepareTriageEvidence(f.source,local,scalar,reply,keep);});
    measureAllocations("report",[&]{return BuildTriageReportEvidence(f.source,seed,setup,index,scalar,reply,keep);});
    measureAllocations("predicate",[&]{return BuildTriagePredicateEvidence(f.source,report,keep);});
    measureAllocations("trail",[&]{return BuildTriageTrailEvidence(f.source,predicates,keep);});
    measureAllocations("rank",[&]{return BuildTriageRankedTrail(f.source,predicates,trail,keep);});
    measureAllocations("advice",[&]{return BuildTriagePatchAdviceEvidence(f.source,ranked,keep);});
    auto expanded=*index;const size_t emptyIndex=TriageRetainedStorage(expanded);
    expanded.writeCallsitesByFunction[123].insert(456);
    CHECK(TriageRetainedStorage(expanded)>emptyIndex,"nested map buckets/nodes and nested set storage charged");
    auto expandedReport=*report;const size_t reportBefore=TriageRetainedStorage(expandedReport);
    expandedReport.imports[123].name.assign(128*1024,'x');
    CHECK(TriageRetainedStorage(expandedReport)>=reportBefore+128*1024,"nested import strings and hash nodes charged");
    for(size_t i=0;i<256;++i)expandedReport.imports[i].name=std::string(64,'x');
    size_t storageChecks=0;const std::function<bool()> stopStorage=[&]{return ++storageChecks==2;};
    TriageFactPoll storagePoll(stopStorage);
    CHECK(refuses<TriageFactCancelled>([&]{TriageRetainedStorage(expandedReport,&storagePoll);}),"nested retained accounting itself polls cancellation");
    CHECK(storageChecks==2,"storage cancellation exits at exact requested callback");
    TriageApiEvidenceId pinned{local,0};f.functions.reset();f.imageFacts.reset();f.binary.reset();local.reset();
    CHECK(pinned.owner->get(f.source,pinned).name=="WinHttpSendRequest","typed ID pins local, function, image and byte owners");
    std::printf("triage_reducer_owner_test: %d failures\n",failures);return failures?1:0;
}
