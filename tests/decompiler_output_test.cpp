#include "Core/DecompilePresentation.h"
#include "Core/DataFlowPresentation.h"
#include "Core/DecompileOutputWriter.h"
#include "Disasm/ZydisDisassembler.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <new>
#include <unordered_map>

static thread_local ptrdiff_t allocationFailure = -1;
void* operator new(size_t size) {
    if (allocationFailure == 0) throw std::bad_alloc{};
    if (allocationFailure > 0) --allocationFailure;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }
using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static TypedOperand reg(const char* name, unsigned width, OperandAccess access = OperandAccess::Read) {
    TypedOperand out; out.kind=OperandKind::Register; out.registerName=name;
    out.widthBits=static_cast<uint16_t>(width); out.access=access; return out;
}
static Instruction instruction(uint64_t at, const char* mnemonic, std::vector<TypedOperand> operands={}) {
    Instruction out; out.address=at; out.length=4; out.mnemonic=mnemonic; out.typedOperands=std::move(operands);
    if(out.mnemonic=="ret") { out.isRet=true;out.isBranch=true;out.flow.kind=FlowKind::Return;out.registersRead={"rsp"};out.registersWritten={"rsp"}; }
    return out;
}
struct Decoder final : IDisassembler {
    std::unordered_map<uint64_t,Instruction> instructions;
    Engine engine() const override {return Engine::Zydis;}
    const char* engineName() const override {return "output-test";}
    bool decodeOne(const uint8_t*,size_t,uint64_t address,Instruction& out) override {
        auto found=instructions.find(address); if(found==instructions.end())return false;out=found->second;return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*,size_t,uint64_t,size_t) override {return {};}
};
static DecompResult example(const std::function<bool()>& cancelled = {}) {
    Decoder decoder;
    for(auto in:{instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
                 instruction(4,"mov",{reg("ah",8,OperandAccess::Write),reg("dl",8)}),
                 instruction(8,"movzx",{reg("eax",32,OperandAccess::Write),reg("ah",8)}),instruction(12,"ret")})
        decoder.instructions[in.address]=in;
    uint8_t bytes[16]{};
    auto graph=BuildCFG(bytes,sizeof(bytes),0,decoder,100);
    DecompileOptions options;options.target={Arch::X64,DecompileABI::Win64};options.representation=DecompileRepresentationLevel::Low;
    auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t output_probe(uint64_t input, uint64_t count)",*prototype));
    options.prototype=prototype;options.cancelled=cancelled;return DecompileWithMap(graph,options);
}
static bool sameOrigins(const std::vector<SourceOrigin>& a,const std::vector<SourceOrigin>& b) {
    if(a.size()!=b.size())return false;
    for(size_t i=0;i<a.size();++i)if(a[i].va!=b[i].va||a[i].valid!=b[i].valid||a[i].granularity!=b[i].granularity)return false;
    return true;
}
static void metadata(const DecompResult& value) {
    CHECK(value.outputTokensOwned);CHECK(value.calleeLinks.empty());
    CHECK(value.lineVA.size()==value.lineOrigins.size()&&value.lineVA.size()==value.lineOriginSets.size());
    size_t previous=0, reads=0,writes=0;
    for(const auto& token:value.tokenRanges) {
        CHECK(token.byteLength&&token.byteOffset>=previous&&token.byteOffset+token.byteLength<=value.text.size());
        previous=token.byteOffset+token.byteLength;
        CHECK(token.line<value.lineOrigins.size());
        for(const auto& bound:token.values) {
            if(!bound.irValue) { CHECK(bound.temporary||(!bound.reads&&!bound.writes));continue; }
            CHECK(bound.irValue<=value.normalizedIR->values.size());
            if(bound.irValue>value.normalizedIR->values.size())continue;
            const auto& ir=value.normalizedIR->values[bound.irValue-1];
            CHECK(ir.id==bound.irValue&&ir.hasRegisterLocation&&!ir.memoryState&&!ir.flagState);
            if(bound.valueId)CHECK(bound.valueId<value.presentationBindings->aliases.size());
            reads+=bound.reads;writes+=bound.writes;
        }
    }
    CHECK(reads&&writes);
    CHECK(std::any_of(value.lineOrigins.begin(),value.lineOrigins.end(),[](const auto& x){return x.valid&&x.va==0&&x.granularity==SourceOriginGranularity::Instruction;}));
}
static void independence(const DecompResult& original) {
    auto python=DecompileToPython(original);metadata(python);
    auto poisoned=original;
    poisoned.text="not C; return attacker();\n";poisoned.tokenRanges.clear();poisoned.lineVA={999};
    poisoned.lineOrigins.clear();poisoned.lineOriginSets.clear();poisoned.calleeLinks.clear();
    auto recovered=DecompileToPython(poisoned);
    CHECK(recovered.text==python.text&&recovered.lineVA==python.lineVA);
    CHECK(recovered.tokenRanges.size()==python.tokenRanges.size());
    for(size_t i=0;i<python.lineOriginSets.size();++i)CHECK(sameOrigins(recovered.lineOriginSets[i],python.lineOriginSets[i]));
    const auto selected=std::find_if(original.values.begin(),original.values.end(),[](const auto& v){return v.aliasEligible;});
    CHECK(selected!=original.values.end());if(selected==original.values.end())return;
    ValueAnnotation annotation;annotation.anchor=selected->anchor;annotation.name="owned_value";
    auto expected=original;CHECK(ApplyDecompileValueAnnotations(expected,{annotation}));
    CHECK(ApplyDecompileValueAnnotations(poisoned,{annotation}));
    CHECK(poisoned.text==expected.text&&poisoned.outputTokensOwned);
    CHECK(poisoned.presentation==original.presentation&&poisoned.normalizedIR==original.normalizedIR);
    auto namedPython=DecompileToPython(poisoned);
    CHECK(namedPython.text==DecompileToPython(expected).text);
    CHECK(ApplyDecompileValueAnnotations(namedPython,{}));CHECK(namedPython.text==python.text);
    CHECK(ApplyDecompileValueAnnotations(poisoned,{}));CHECK(poisoned.text==original.text);
    CHECK(original.presentationBindings->aliases!=expected.presentationBindings->aliases);
}
static void refusals(const DecompResult& original) {
    DecompileOutputStatus status=DecompileOutputStatus::Ready;
    auto target=original;target.text="retained result";
    const auto model=target.presentation;
    auto attempt=[&](const DecompilePresentation& p,const DecompileOutputControl& control) {
        return TryRenderDecompilePresentation(p,false,original.presentationBindings.get(),original.normalizedIR.get(),target,status,control);
    };
    for(int budget=0;budget<6;++budget) {
        DecompileOutputControl control;
        if(budget==0)control.limits.textBytes=1;
        if(budget==1)control.limits.tokens=1;
        if(budget==2)control.limits.originEntries=1;
        if(budget==3)control.limits.retainedBytes=1;
        if(budget==4)control.limits.work=1;
        if(budget==5)control.limits.modelBytes=1;
        CHECK(!attempt(*model,control));CHECK(status==DecompileOutputStatus::OutputLimit||status==DecompileOutputStatus::ModelLimit);
        CHECK(target.text=="retained result"&&target.presentation==model);
    }
    DecompileOutputControl cancel;size_t calls=0;cancel.cancelled=[&]{return ++calls==20;};
    CHECK(!attempt(*model,cancel));CHECK(status==DecompileOutputStatus::Cancelled&&calls==20);
    CHECK(target.text=="retained result");
    auto invalid=*model;invalid.statements.front().expression.widthBits=0;
    CHECK(!attempt(invalid,{}));CHECK(status==DecompileOutputStatus::InvalidBinding);
    invalid=*model;invalid.statements.front().expression.left.value=0xFFFFF;
    CHECK(!attempt(invalid,{}));CHECK(status==DecompileOutputStatus::InvalidBinding);
    invalid=*model;invalid.statements.front().origin.va=0xFFFFF;
    CHECK(!attempt(invalid,{}));CHECK(status==DecompileOutputStatus::InvalidBinding);
    invalid=*model;invalid.statements.front().destinationValue=0;invalid.statements.front().destinationTemporary=0;
    CHECK(!attempt(invalid,{}));CHECK(status==DecompileOutputStatus::InvalidBinding);
    CHECK(target.text=="retained result"&&target.presentation==model);
    invalid=*model;invalid.merges.resize(512);
    for(size_t i=0;i<invalid.merges.size();++i) {
        invalid.merges[i].temporary="scratch"+std::to_string(i);
        invalid.merges[i].temporaryId=static_cast<uint32_t>(i+1);
        invalid.merges[i].knownBits=64;
    }
    DecompileOutputControl many;many.limits.modelBytes=1024;
    CHECK(!attempt(invalid,many));CHECK(status==DecompileOutputStatus::ModelLimit);
    many={};many.limits.work=10000;
    CHECK(!attempt(invalid,many));CHECK(status==DecompileOutputStatus::OutputLimit);
    many={};size_t scanned=0;many.cancelled=[&]{return ++scanned==10000;};
    CHECK(!attempt(invalid,many));CHECK(status==DecompileOutputStatus::Cancelled&&scanned==10000);
    CHECK(target.text=="retained result"&&target.presentation==model);
    invalid=*model;const auto before=EstimateDecompilePresentationBytes(invalid);
    invalid.parameters.reserve(256);const auto after=EstimateDecompilePresentationBytes(invalid);CHECK(after>before);
    DecompileOutputControl capacity;capacity.limits.modelBytes=before;
    CHECK(!attempt(invalid,capacity));CHECK(status==DecompileOutputStatus::ModelLimit);
    CHECK(target.text=="retained result"&&target.presentation==model);
    size_t refused=0;
    for(ptrdiff_t fault=0;fault<10000;++fault) {
        allocationFailure=fault;
        const bool ready=attempt(*model,{});
        allocationFailure=-1;
        if(ready){CHECK(status==DecompileOutputStatus::Ready);break;}
        CHECK(status==DecompileOutputStatus::AllocationFailure);
        CHECK(target.text=="retained result"&&target.presentation==model);++refused;
    }
    CHECK(refused>20&&refused<10000);CHECK(target.text==original.text);
    CHECK(EstimateDecompileOutputRetainedBytes(target)>target.text.capacity()+target.tokenRanges.capacity()*sizeof(DecompileTokenRange));
    std::printf("Output writer: %zu persistent allocation refusal points\n",refused);
}
static void explicitCallee() {
    DecompileIRFunction ir;ir.blocks.resize(1);ir.blocks[0].start=0;
    DecompileIROperation op;op.machine.sourceVA=0;op.machine.opcode=IntermediateOpcode::Call;op.directCalleeValid=true;op.directCallee=0;
    ir.blocks[0].operations.push_back(op);
    DecompileOutputControl control;
    DecompileOutputWriter writer(&ir,control,false);
    DecompileOutputFragment callee("ns::same_spelling");callee.callee(0,true,{0,true,SourceOriginGranularity::Instruction});
    writer.line(callee+"();",{0,true,SourceOriginGranularity::Instruction},{{0,true,SourceOriginGranularity::Instruction}});
    writer.line("ns::same_spelling();"); // a display helper with identical spelling has no link
    const auto output=writer.finish();
    CHECK(output.calleeLinks.size()==1&&output.calleeLinks[0].targetValid&&output.calleeLinks[0].target==0);
    CHECK(std::count_if(output.tokenRanges.begin(),output.tokenRanges.end(),[](const auto& t){return t.kind==DecompileTokenKind::Callee;})==1);
    bool refused=false;
    try {
        DecompileOutputWriter invalid(&ir,control,false);callee.callee(1,true,{0,true,SourceOriginGranularity::Instruction});invalid.line(callee);
    } catch(const DecompileOutputRefusal& failure) {refused=failure.status==DecompileOutputStatus::InvalidBinding;}
    CHECK(refused);
    // Refuse an oversized borrowed input list before growing the work vector.
    // Two allocations prepare owned/unique origins; the next allocation stays
    // armed, proving no input-vector copy occurs before the bounded refusal.
    ir.blocks.front().operations.front().inputs.assign(4096,0);
    control.limits.work=128;
    DecompileOutputWriter boundedInputs(&ir,control,false);
    DecompileOutputFragment statement("display_only");
    std::vector<SourceOrigin> origins={{0,true,SourceOriginGranularity::Instruction}};
    refused=false;bool allocated=false;
    allocationFailure=2;
    try { boundedInputs.line(statement,{0,true,SourceOriginGranularity::Instruction},std::move(origins)); }
    catch(const DecompileOutputRefusal& failure) {refused=failure.status==DecompileOutputStatus::OutputLimit;}
    catch(const std::bad_alloc&) {allocated=true;}
    const auto remainingAllocation=allocationFailure;allocationFailure=-1;
    CHECK(refused&&!allocated&&remainingAllocation==0);
    ir.blocks.front().operations.front().inputs.clear();
    // Index construction must obey cancellation/work even before emitting lines.
    ir.blocks.front().operations.resize(1024,op);
    control.limits.work=64;refused=false;
    try { DecompileOutputWriter limited(&ir,control,false); }
    catch(const DecompileOutputRefusal& failure) {refused=failure.status==DecompileOutputStatus::OutputLimit;}
    CHECK(refused);
    control={};size_t visited=0;control.cancelled=[&]{return ++visited==64;};refused=false;
    try { DecompileOutputWriter cancelled(&ir,control,false); }
    catch(const DecompileOutputRefusal& failure) {refused=failure.status==DecompileOutputStatus::Cancelled;}
    CHECK(refused&&visited==64);
}
static void syntheticTemporaryIdentity() {
    // This is decoded only; no machine buffer or native target is executed.
    const uint8_t bytes[]={0x48,0x89,0xc8,0x49,0xc7,0xc0,0,0,0,0,0x49,0x89,0xd1,0x49,0x83,0xe1,7,
        0x4d,0x39,0xc8,0x73,0x0a,0x48,0x83,0xc0,3,0x49,0x83,0xc0,1,0xeb,0xf1,0x48,0x83,0xc0,11,0xc3};
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());
    auto graph=BuildCFG(bytes,sizeof(bytes),0,decoder);
    DecompileOptions options;options.target={Arch::X64,DecompileABI::Win64};options.representation=DecompileRepresentationLevel::Mid;
    auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t output_loop(uint64_t input, uint64_t count)",*prototype));options.prototype=prototype;
    auto result=DecompileWithMap(graph,options);CHECK(result.presentation&&result.presentation->loop);
    if(!result.presentation)return;
    for(const auto& merge:result.presentation->merges) {
        if(merge.temporary.empty())continue;
        CHECK(merge.temporaryId);
        size_t reads=0,writes=0;
        for(const auto& token:result.tokenRanges)for(const auto& binding:token.values)if(binding.temporary==merge.temporaryId) {
            CHECK(!binding.valueId&&!binding.irValue);
            CHECK(result.text.substr(token.byteOffset,token.byteLength)==merge.temporary);
            reads+=binding.reads;writes+=binding.writes;
        }
        CHECK(reads==2&&writes==2); // preheader and backedge, with parallel snapshot/publication
    }
    auto renamed=*result.presentation;
    const auto id=renamed.merges.front().temporaryId;
    CHECK(id);renamed.merges.front().temporary="renamed_scratch";
    auto replace=[&](auto&& self,std::vector<DecompilePresentationStatement>& nodes)->void {
        for(auto& node:nodes) {
            if(node.destinationTemporary==id)node.destination="renamed_scratch";
            if(node.expression.left.temporary==id)node.expression.left.storage="renamed_scratch";
            self(self,node.whenTrue);self(self,node.whenFalse);self(self,node.backedge);
        }
    };
    replace(replace,renamed.statements);
    DecompileOutputStatus status;
    DecompResult output;
    CHECK(TryRenderDecompilePresentation(renamed,false,result.presentationBindings.get(),result.normalizedIR.get(),output,status));
    CHECK(output.text.find("renamed_scratch")!=std::string::npos);
    renamed.merges.front().temporaryId=0;
    output.text="old";
    CHECK(!TryRenderDecompilePresentation(renamed,false,result.presentationBindings.get(),result.normalizedIR.get(),output,status));
    CHECK(status==DecompileOutputStatus::InvalidBinding&&output.text=="old");
    auto bad=*result.presentation;
    bad.merges.push_back(bad.merges.front());
    CHECK(!TryRenderDecompilePresentation(bad,false,result.presentationBindings.get(),result.normalizedIR.get(),output,status));
    CHECK(status==DecompileOutputStatus::InvalidBinding&&output.text=="old");
}
static void productionCancellation() {
    size_t checkpoints=0;
    auto complete=example([&]{++checkpoints;return false;});
    CHECK(complete.presentation&&complete.outputTokensOwned&&checkpoints>20);
    // The final callback follows rendering. The preceding checkpoints exercise
    // cancellation inside the actual writer, through DecompileWithMap.
    for(size_t cut=checkpoints-10;cut<checkpoints;++cut) {
        size_t seen=0;
        auto cancelled=example([&]{return ++seen>=cut;});
        CHECK(!cancelled.complete&&cancelled.incompleteReason=="decompilation cancelled");
        CHECK(!cancelled.presentation&&cancelled.tokenRanges.empty());
    }
}
static void actualDecoderGeneral() {
    // Actual decoder implicit SS/IP state must survive as opaque ownership;
    // it is neither a scalar Phi nor a reason to discard the whole function.
    const uint8_t bytes[] = {0x48,0x89,0xc8,0x48,0x83,0xc0,0x05,0xc3};
    ZydisDisassembler decoder(Arch::X64);
    CHECK(decoder.ready());
    const uint64_t entry = 0x140001000;
    auto graph = BuildCFG(bytes,sizeof(bytes),entry,decoder);
    DecompileOptions options;
    options.target = {Arch::X64,DecompileABI::Win64};
    options.representation = DecompileRepresentationLevel::High;
    auto prototype = std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t owned_output(uint64_t input)",*prototype));
    options.prototype = prototype;
    options.nameFor = [](uint64_t) { return "owned_output"; };
    DecompResult explicitResult;
    DecompileOutputStatus status;
    CHECK(TryDecompileGeneralWithMap(graph,options,explicitResult,status));
    CHECK(explicitResult.generalPresentation && explicitResult.outputTokensOwned && explicitResult.complete);
    auto product=DecompileWithMap(graph,options);
    CHECK(product.generalPresentation && product.outputTokensOwned && product.complete);
    if (!product.generalPresentation) return;
    CHECK(product.text == explicitResult.text);
    const auto python=DecompileToPython(product);
    CHECK(python.generalPresentation==product.generalPresentation && python.complete);
    const auto& control=*product.generalPresentation->control;
    bool sawOpaque=false;
    for (const auto& plan : control.copies) for (const auto& copy : plan.copies) {
        if(!copy.opaque) continue;
        sawOpaque=true;
        CHECK(!copy.widthBits && !copy.memory && !copy.flags);
        for(const auto& token:product.tokenRanges) for(const auto& value:token.values)
            CHECK(value.irValue!=copy.source && value.irValue!=copy.destination && value.temporary!=copy.temporary);
    }
    CHECK(sawOpaque);
    std::vector<DataFlowEvaluatedCopy> retained={{999,42}};
    CHECK(EvaluateDataFlowEdgeCopies(control,0,0,true,[](auto){return std::optional<uint64_t>(123);},retained)==DataFlowEvaluationStatus::Unknown);
    CHECK(retained.size()==1 && retained[0].destination==999 && retained[0].value==42);
    auto corrupted=control;
    for(auto& plan:corrupted.copies)for(auto& copy:plan.copies)if(copy.opaque)copy.opaque=false;
    CHECK(!ValidateDataFlowControl(corrupted,status) && status==DecompileOutputStatus::InvalidBinding);
    for (const auto* output : std::initializer_list<const DecompResult*>{&product,&python}) for(const auto& token:output->tokenRanges) {
        CHECK(token.byteOffset+token.byteLength<=output->text.size());
        CHECK(token.line==static_cast<size_t>(std::count(output->text.begin(),output->text.begin()+token.byteOffset,'\n')));
    }
    // A return with an unexplained extra architectural write remains unknown.
    auto unknown=graph;
    unknown.blocks[0].insns.back().registersWritten.push_back("r10");
    CHECK(TryDecompileGeneralWithMap(unknown,options,explicitResult,status));
    CHECK(!explicitResult.complete && !explicitResult.incompleteReason.empty());
    auto low=options;low.representation=DecompileRepresentationLevel::Low;
    CHECK(DecompileWithMap(graph,low).presentation);

    const uint8_t setBytes[]={0x39,0xc8,0x0f,0x94,0x44,0x24,0x20,0xb8,7,0,0,0,0xc3};
    auto setGraph=BuildCFG(setBytes,sizeof(setBytes),entry,decoder);
    CHECK(TryDecompileGeneralWithMap(setGraph,options,explicitResult,status));
    CHECK(explicitResult.text.find("store8(")!=std::string::npos &&
          explicitResult.text.find("unknown_store8(")==std::string::npos);
    CHECK(explicitResult.generalPresentation->control->producers->operations[1].consumer &&
          explicitResult.generalPresentation->control->producers->operations[1].consumer->memory.addressBits==64);
    for(auto& block:setGraph.blocks)for(auto& instruction:block.insns)
        for(auto& operand:instruction.typedOperands)if(operand.kind==OperandKind::Memory)
            operand.addressWidthBits=0;
    CHECK(TryDecompileGeneralWithMap(setGraph,options,explicitResult,status));
    CHECK(!explicitResult.complete && explicitResult.text.find("unknown_store8(")!=std::string::npos);
    CHECK(explicitResult.generalPresentation->control->producers->operations[1].consumer &&
          !explicitResult.generalPresentation->control->producers->operations[1].consumer->memory.addressBits);
    CHECK(!DecompileToPython(explicitResult).complete);

    // The visible provider name and emitted helper share the same exact callee
    // identity; metadata does not replace the captured call target semantics.
    const uint8_t callBytes[]={0xe8,0xfb,0x0f,0,0,0xc3};
    auto callGraph=BuildCFG(callBytes,sizeof(callBytes),entry,decoder);
    options.nameFor=[&](uint64_t address){return address==entry?"owned_output":"service_callee";};
    auto called=DecompileWithMap(callGraph,options);
    CHECK(called.generalPresentation && called.outputTokensOwned);
    for(const auto& output:{called,DecompileToPython(called)}) {
        CHECK(std::any_of(output.calleeLinks.begin(),output.calleeLinks.end(),[&](const auto& link){
            return link.targetValid && link.target==entry+0x1000 && link.callSite.valid &&
                link.callSite.va==entry && output.text.substr(link.byteOffset,link.byteLength)=="service_callee";
        }));
    }
    std::puts("Actual Zydis general adoption: opaque special-register transport, exact near-return completeness, unknown-write negative and visible named-callee ownership");
}
int main() {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    auto result=example();CHECK(result.presentation&&result.presentationBindings&&result.normalizedIR);
    if(result.presentation){metadata(result);independence(result);refusals(result);}
    explicitCallee();syntheticTemporaryIdentity();productionCancellation();actualDecoderGeneral();
    std::printf("Typed output ownership: %d failures\n",failures);return failures?1:0;
}
