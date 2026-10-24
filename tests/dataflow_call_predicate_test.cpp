#include "Core/DataFlowTyped.h"
#include <cstdio>
#include <fstream>
#include <stdexcept>
#include <cstdlib>
#include <new>
static long fault = -1;
void* operator new(size_t n) {
    if(fault==0)throw std::bad_alloc();
    if(fault>0)--fault;
    if(auto p=std::malloc(n?n:1))return p;
    throw std::bad_alloc();
}
void* operator new[](size_t n){return ::operator new(n);}
void operator delete(void* p) noexcept {std::free(p);}
void operator delete[](void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);}
void operator delete[](void* p,size_t) noexcept {std::free(p);}
using namespace ds;
static unsigned failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d %s\n", __LINE__, #x); ++failures; } } while (0)
static TypedOperand reg(const char* name, uint16_t bits, OperandAccess access = OperandAccess::Read) {
    TypedOperand o; o.kind = OperandKind::Register; o.registerName = name; o.widthBits = bits; o.access = access; return o;
}
static TypedOperand imm(uint64_t value, uint16_t bits = 64) {
    TypedOperand o; o.kind = OperandKind::Immediate; o.immediate = value; o.widthBits = bits; o.access = OperandAccess::Read; return o;
}
static Instruction ins(const char* name, std::vector<TypedOperand> operands = {}) {
    Instruction i; i.mnemonic = name; i.typedOperands = std::move(operands); i.length = 4; return i;
}
static Instruction call(uint64_t target) {
    auto i = ins("call", {imm(target)}); i.isCall = true; i.flow = {FlowKind::DirectCall, true, target}; return i;
}
static ControlFlowGraph graph(std::vector<Instruction> instructions) {
    ControlFlowGraph g; g.complete = true; BasicBlock b; b.transferIndex = SIZE_MAX;
    for (size_t i = 0; i < instructions.size(); ++i) instructions[i].address = i * 4;
    b.insns = std::move(instructions); g.blocks.push_back(std::move(b)); return g;
}
static DataFlowTypedResult capture(const ControlFlowGraph& g, DecompileTarget target = {Arch::X64, DecompileABI::Win64}) {
    DataFlowTypedResult r; DecompileOutputStatus status;
    CHECK(TryAnalyzeDataFlowTyped(g, target, r, status));
    if (!r.model) {
        for(const auto& b:g.blocks)for(const auto& i:b.insns)std::printf(" refused instruction %s\n",i.mnemonic.c_str());
        throw std::runtime_error("capture failed status " + std::to_string(static_cast<unsigned>(status)));
    }
    return r;
}
// This derivative corrects the actual lightweight producer. Frozen 3C retains
// the original discrepancy fixtures/evidence; semantic target validity now
// controls both product rendering and the single call-name hook invocation.
static void lightweightAuthoritativeTargets() {
    struct Case { bool semanticValid; uint64_t semantic; bool legacyValid; uint64_t legacy; bool direct; uint64_t expected; };
    const Case cases[]={
        {true,0,false,0,true,0},{true,0,false,77,true,0},
        {true,91,false,0,true,91},{true,91,false,77,true,91},
        {false,91,true,0,true,0},{false,91,false,77,true,77},
        {false,91,false,0,false,0}
    };
    for (const auto& test:cases) {
        auto i = call(test.semantic);
        i.flow.directTargetValid=test.semanticValid;
        i.branchTargetValid=test.legacyValid;i.branchTarget=test.legacy;
        if(!test.direct) {
            i.flow.kind=FlowKind::IndirectCall;i.typedOperands={reg("rax",64)};i.operands="rax";
        }
        auto g = graph({i, ins("ret")}); g.blocks[0].isReturn = true; g.blocks[0].transferIndex = 1;
        std::vector<uint64_t> observed;
        DecompileOptions options; options.deepDataFlow = false;
        options.target = {Arch::X64, DecompileABI::Win64};
        options.nameFor = [&](uint64_t target) { observed.push_back(target); return "light_call_" + std::to_string(target); };
        const auto product = DecompileWithMap(g, options);
        const auto python = DecompileToPython(product);
        for(const auto* text:{&product,&python}) {
            if(test.direct) {
                CHECK(text->text.find("light_call_"+std::to_string(test.expected)+"()")!=std::string::npos);
                CHECK(text->calleeLinks.size()==1);
                if(text->calleeLinks.size()==1) {
                    const auto& link=text->calleeLinks[0];
                    CHECK(link.targetValid && link.target==test.expected && link.callSite.valid && link.callSite.va==0);
                    CHECK(link.displayName=="light_call_"+std::to_string(test.expected));
                    CHECK(link.byteOffset+link.byteLength<=text->text.size());
                    CHECK(text->text.substr(link.byteOffset,link.byteLength)==link.displayName);
                }
            } else { CHECK(text->calleeLinks.empty());CHECK(text->text.find("rax")!=std::string::npos); }
        }
        DataFlowTypedResult shadow; DecompileOutputStatus status;
        observed.clear();
        CHECK(TryCaptureLightweightProducers(g, options.target, shadow, status, {}, options.nameFor));
        CHECK(observed.size()==size_t(test.direct));
        if(test.direct)CHECK(observed[0]==test.expected);
        if (shadow.model) {
            const auto& event = *shadow.model->operations[0].call;
            CHECK(event.lightweight && event.arguments.empty());
            CHECK(!event.contradictoryTarget && event.targetValid==test.direct);
            CHECK(shadow.model->ir->blocks[0].operations[0].optimizationBarrier);
            if(test.direct) {
                CHECK(event.kind==DataFlowCallTargetKind::Direct && event.target==test.expected);
                CHECK(event.observedLegacyTarget==test.expected && event.provider=="light_call_"+std::to_string(test.expected));
                CHECK(shadow.reference.blockStmts[0][0].text=="light_call_"+std::to_string(test.expected)+"();");
            } else {
                CHECK(event.kind==DataFlowCallTargetKind::Indirect && event.indirect && event.provider.empty());
                DataFlowEvaluatedCall unknown;unknown.target=77;
                CHECK(EvaluateDataFlowCall(*shadow.model,0,{}, {},unknown)==DataFlowEvaluationStatus::Unknown && unknown.target==77);
            }
            for(bool asPython:{false,true}) {
                DecompResult text;CHECK(TryRenderDataFlowTyped(*shadow.model,asPython,text,status));
                CHECK(text.calleeLinks.size()==size_t(test.direct));
                if(test.direct && text.calleeLinks.size()==1) {
                    const auto& link=text.calleeLinks[0];
                    CHECK(link.targetValid && link.target==test.expected && link.callSite.valid && link.callSite.va==0);
                }
            }
            CHECK(observed.size()==size_t(test.direct));
        }
    }
    std::printf("Authoritative lightweight target cases %zu (product C/Python and actual hook)\n",std::size(cases));
}
static void callInputRetainedStorage() {
    DecompResult result;
    auto ir = std::make_shared<DecompileIRFunction>();
    ir->blocks.resize(1);
    ir->blocks[0].operations.resize(1);
    result.normalizedIR = ir;
    auto& inputs = ir->blocks[0].operations[0].callInputs;
    auto before = EstimateDecompileResultBytes(result);
    inputs.reserve(2048);
    auto after = EstimateDecompileResultBytes(result);
    CHECK(after >= before && after-before >= inputs.capacity()*sizeof(inputs[0]));
    inputs.resize(1);
    for (auto* text : {&inputs[0].slice.name, &inputs[0].slice.storage}) {
        before = EstimateDecompileResultBytes(result);
        const auto prior = text->capacity();
        text->reserve(128*1024);
        after = EstimateDecompileResultBytes(result);
        CHECK(after >= before && after-before >= text->capacity()-prior);
    }
    std::printf("Call-input retained storage: 3 capacity probes\n");
}
static void callRecords() {
    auto r = capture(graph({ins("mov", {reg("rcx",64,OperandAccess::Write),imm(42)}),call(0)}));
    CHECK(r.model->operations[1].call.has_value());
    const auto& event = *r.model->operations[1].call;
    CHECK(event.kind == DataFlowCallTargetKind::Direct && event.targetValid && event.target == 0);
    CHECK(event.arguments.size() == 1 && event.returnBits == 64);
    CHECK(r.model->ir->blocks[0].operations[1].optimizationBarrier);
    CHECK(r.model->ir->values[event.result - 1].kind == DecompileIRValueKind::Undefined);
    for (bool python : {false,true}) {
        DecompResult text; DecompileOutputStatus status;
        CHECK(TryRenderDataFlowTyped(*r.model, python, text, status));
        CHECK(text.text.find("call_direct_1(s1)") != std::string::npos);
        CHECK(text.calleeLinks.size() == 1 && text.calleeLinks[0].targetValid && text.calleeLinks[0].target == 0);
    }
}
static void predicateRecords() {
    for (const char* name : {"sete", "setb", "setg", "setp"}) {
        auto r = capture(graph({ins("cmp", {reg("rcx",64),reg("rdx",64)}),ins(name,{reg("al",8,OperandAccess::Write)})}));
        CHECK(r.model->flagProducers.size() == 1);
        CHECK(r.model->operations[1].consumer.has_value());
        const auto& flag = r.model->flagProducers[0];
        bool value = false;
        const auto state = EvaluateDataFlowPredicate(*r.model, 1, [&](DataFlowExpressionId id) -> std::optional<uint64_t> {
            if (id == flag.left) return 3; if (id == flag.right) return 9; return std::nullopt;
        }, value);
        if (std::string(name) == "setp") CHECK(state == DataFlowEvaluationStatus::Unknown);
        else { CHECK(state == DataFlowEvaluationStatus::Ready); CHECK(value == (std::string(name) == "setb")); }
        for (bool python : {false,true}) {
            DecompResult text; DecompileOutputStatus status;
            CHECK(TryRenderDataFlowTyped(*r.model, python, text, status));
            CHECK(text.text.find("p1 = ") != std::string::npos);
        }
    }
    auto cmov = capture(graph({ins("cmp", {reg("rcx",64),reg("rdx",64)}),
        ins("cmove", {reg("eax",32,OperandAccess::Write),reg("ebx",32)})}));
    CHECK(cmov.model->operations[1].consumer->destination.zeroExtendsStorage);
    CHECK(cmov.model->ir->values[cmov.model->operations[1].consumer->output - 1].kind == DecompileIRValueKind::Predicated);
    auto temporal = capture(graph({ins("cmp", {reg("rcx",64),reg("rdx",64)}),
        ins("inc", {reg("r8",64,OperandAccess::ReadWrite)}),ins("setbe", {reg("al",8,OperandAccess::Write)})}));
    CHECK(temporal.model->operations[2].flagsBefore[0] == 1);
    CHECK(temporal.model->operations[2].flagsBefore[1] == 2);
}
static void lightweightPredicates() {
    auto cmp = ins("cmp", {reg("rcx",64),reg("rdx",64)}); cmp.operands = "rcx, rdx";
    auto add = ins("inc", {reg("r8",64,OperandAccess::ReadWrite)}); add.operands = "r8";
    auto set = ins("setbe", {reg("al",8,OperandAccess::Write)}); set.operands = "al";
    for (bool typed : {false,true}) {
        auto g = graph({cmp,add,set});
        if (!typed) for (auto& i : g.blocks[0].insns) i.typedOperands.clear();
        DataFlowTypedResult r; DecompileOutputStatus status;
        const bool captured = TryCaptureLightweightProducers(g,{Arch::X64,DecompileABI::Win64},r,status);
        if (!captured) {
            std::printf("lightweight predicate capture typed=%u status=%u\n",unsigned(typed),unsigned(status));
            const auto ir = BuildNormalizedDecompilerIR(g,{Arch::X64,DecompileABI::Win64});
            for (const auto& op : ir.blocks[0].operations) {
                std::printf("op %zu opcode %u barrier %u operands %zu\n",op.instructionIndex,unsigned(op.machine.opcode),unsigned(op.optimizationBarrier),op.machine.operands.size());
                for (const auto& reg : op.registers) std::printf("reg %s input %u output %u kind %u\n",reg.slice.name.c_str(),reg.input,reg.output,reg.output ? unsigned(ir.values[reg.output - 1].kind) : 99);
            }
        }
        CHECK(captured);
        if (r.model) {
            CHECK(r.model->operations[2].consumer.has_value());
            CHECK(r.model->operations[2].flagsBefore[0] == 1 && r.model->operations[2].flagsBefore[1] == 2);
        }
    }
}
#include "dataflow_call_inventory.inc"
#include "dataflow_predicate_oracle.inc"
#include "dataflow_call_predicate_review.inc"
#include "dataflow_call_predicate_generated.inc"
int main(int argc,char** argv) {
    if(argc==3 && (std::string(argv[1])=="--emit-c"||std::string(argv[1])=="--emit-python")) {
        try {emitOracles(argv[2],std::string(argv[1])=="--emit-python");return 0;}
        catch(const std::exception& e){std::printf("Oracle generation: %s\n",e.what());return 1;}
    }
    try { callInputRetainedStorage(); lightweightAuthoritativeTargets(); callRecords(); predicateRecords(); lightweightPredicates(); completeCallInventory(); reviewInventory(); exhaustivePredicateOracles(); }
    catch (const std::exception& e) { std::printf("EXCEPTION %s\n",e.what()); ++failures; }
    std::printf("3C call/predicate checks: %u failures\n", failures);
    return failures ? 1 : 0;
}
