#include "Core/DataFlowControl.h"
#include "Core/DataFlowPresentation.h"
#include <cstdio>
#include <cstdlib>
#include <new>
using namespace ds;
static int failures=0;
static long fault=-1;
void* operator new(size_t bytes){if(fault==0)throw std::bad_alloc{};if(fault>0)--fault;if(auto p=std::malloc(bytes?bytes:1))return p;throw std::bad_alloc{};}
void* operator new[](size_t bytes){return ::operator new(bytes);}
void operator delete(void* p)noexcept{std::free(p);}
void operator delete[](void* p)noexcept{std::free(p);}
void operator delete(void* p,size_t)noexcept{std::free(p);}
void operator delete[](void* p,size_t)noexcept{std::free(p);}
#define CHECK(x) do{if(!(x)){std::printf("FAIL %d: %s\n",__LINE__,#x);++failures;}}while(0)
static TypedOperand reg(const char* name,uint16_t bits,OperandAccess access=OperandAccess::Read){TypedOperand o;o.kind=OperandKind::Register;o.registerName=name;o.widthBits=bits;o.access=access;return o;}
static TypedOperand imm(uint64_t value){TypedOperand o;o.kind=OperandKind::Immediate;o.immediate=value;o.widthBits=64;o.access=OperandAccess::Read;return o;}
static Instruction ins(uint64_t va,const char* mnemonic,std::vector<TypedOperand> operands={}){Instruction i;i.address=va;i.length=4;i.mnemonic=mnemonic;i.typedOperands=std::move(operands);return i;}
static Instruction jump(uint64_t va,uint64_t target,bool conditional=false){auto i=ins(va,conditional?"je":"jmp",{imm(target)});i.flow={conditional?FlowKind::ConditionalBranch:FlowKind::UnconditionalBranch,true,target};i.isBranch=true;return i;}
static Instruction ret(uint64_t va){auto i=ins(va,"ret");i.flow.kind=FlowKind::Return;i.isRet=true;return i;}
static BasicBlock block(uint64_t va,std::vector<Instruction> instructions){BasicBlock b;b.start=va;b.insns=std::move(instructions);b.end=va+b.insns.size()*4;return b;}
static ControlFlowGraph diamond(){
    ControlFlowGraph g;g.funcStart=0;g.roots={0};
    g.blocks={block(0,{ins(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,32,true)}),
        block(16,{ins(16,"mov",{reg("eax",32,OperandAccess::Write),imm(11)}),jump(20,48)}),
        block(32,{ins(32,"mov",{reg("eax",32,OperandAccess::Write),imm(22)}),jump(36,48)}),block(48,{ret(48)})};
    g.blocks[0].transferIndex=1;g.blocks[0].succ={2,1};g.blocks[0].fallthroughTarget=16;g.blocks[0].fallthroughTargetValid=true;
    for(size_t n:{size_t{1},size_t{2}}){g.blocks[n].transferIndex=1;g.blocks[n].succ={3};g.blocks[n].isUncond=true;}
    g.blocks[3].transferIndex=0;g.blocks[3].isReturn=true;return g;
}
static std::shared_ptr<const DataFlowControlModel> capture(const ControlFlowGraph& g){
    DataFlowTypedResult producers;DecompileOutputStatus status;
    const bool ready=TryAnalyzeDataFlowTyped(g,{Arch::X64,DecompileABI::Win64},producers,status);
    CHECK(ready);if(!ready)return {};
    std::shared_ptr<const DataFlowControlModel> result;
    const bool built=TryBuildDataFlowControl(producers.model,result,status);
    if(!built)std::printf("Control refusal status %u\n",unsigned(status));
    CHECK(built);return result;
}
static void forms(){
    auto model=capture(diamond());if(!model)return;
    CHECK(model->entryBlock==0&&model->topologyComplete);
    CHECK(model->blocks[0].kind==DataFlowControlKind::Conditional&&model->blocks[0].predicate==1);
    CHECK(model->blocks[0].edges[0].block==2&&model->blocks[0].edges[1].block==1);
    CHECK(model->blocks[3].returnValue&&model->blocks[3].returnBits==64);
    CHECK(model->blocks[0].sourceValid&&model->blocks[0].sourceVA==4);
    auto g=diamond();g.blocks[0].insns[1]=jump(4,0,true);g.blocks[0].succ={0,1};
    auto zero=capture(g);if(zero){CHECK(zero->blocks[0].edges[0].targetValid&&zero->blocks[0].edges[0].target==0);CHECK(zero->blocks[2].root&&zero->blocks[2].retainedIsland);}
    g=diamond();g.blocks[0].insns[1]=jump(4,0x9999,true);g.blocks[0].succ={1};g.complete=false;
    g.diagnostics.push_back({CFGDiagnosticKind::ExternalTarget,"explicit outside target",0x9999,true});
    auto external=capture(g);if(external){CHECK(!external->topologyComplete);CHECK(external->blocks[0].edges[0].block==SIZE_MAX&&external->blocks[0].edges[0].target==0x9999);CHECK(external->producers->ir->diagnostics.size()==1);}
    g=diamond();g.blocks[0].isSwitch=true;g.blocks[0].insns[1]=ins(4,"jmp",{reg("rax",64)});g.blocks[0].insns[1].flow.kind=FlowKind::IndirectBranch;
    g.blocks[0].switchCases={{-7,16,true},{44,32,true}};g.blocks[0].switchDefaultTarget=48;g.blocks[0].switchDefaultTargetValid=true;g.blocks[0].succ={1,2,3};
    g.blocks[0].fallthroughTargetValid=false;
    auto sw=capture(g);if(sw){CHECK(sw->blocks[0].kind==DataFlowControlKind::Switch);CHECK(sw->blocks[0].edges.size()==3&&sw->blocks[0].edges[0].caseValue==-7&&sw->blocks[0].edges[1].caseValue==44);CHECK(sw->blocks[0].edges[2].kind==DataFlowEdgeKind::Default);}
    g={};g.funcStart=0;auto call=ins(0,"call",{imm(7)});call.flow={FlowKind::DirectCall,true,7};call.isCall=true;
    g.blocks={block(0,{call})};g.blocks[0].transferIndex=0;g.blocks[0].isNoReturnCall=true;
    auto nr=capture(g);if(nr)CHECK(nr->blocks[0].kind==DataFlowControlKind::NoReturnCall&&nr->blocks[0].edges.empty());
}
static void copiesAndRefusals(){
    auto model=capture(diamond());if(!model)return;
    DecompileOutputStatus status;
    CHECK(ValidateDataFlowControl(*model,status));
    std::vector<DataFlowEvaluatedCopy> prior{{777,888}},out=prior;
    size_t callbacks=0;
    auto observed=[&](DecompileIRValueId id)->std::optional<uint64_t>{++callbacks;return uint64_t(id*17);};
    CHECK(EvaluateDataFlowEdgeCopies(*model,1,3,false,observed,out)==DataFlowEvaluationStatus::Ready);
    CHECK(!out.empty()&&callbacks>0);
    out=prior;callbacks=0;
    CHECK(EvaluateDataFlowEdgeCopies(*model,1,3,false,[&](auto)->std::optional<uint64_t>{++callbacks;return {};},out)==DataFlowEvaluationStatus::Unknown);
    CHECK(out.size()==1&&out[0].destination==777&&out[0].value==888);
    unsigned malformed=0;
    auto refuses=[&](DataFlowControlModel changed){
        callbacks=0;out=prior;CHECK(!ValidateDataFlowControl(changed,status));
        CHECK(EvaluateDataFlowEdgeCopies(changed,1,3,false,observed,out)==DataFlowEvaluationStatus::Refused);
        CHECK(callbacks==0&&out.size()==1&&out[0].destination==777);++malformed;
    };
    auto bad=*model;bad.entryBlock=3;refuses(bad);
    bad=*model;bad.blocks[0].edges[0].target=0;refuses(bad);
    bad=*model;bad.blocks[0].edges[0].block=1;refuses(bad);
    bad=*model;bad.blocks[0].predicate=0;refuses(bad);
    bad=*model;bad.blocks[3].returnValue=0;refuses(bad);
    bad=*model;bad.topologyComplete=false;refuses(bad);
    bad=*model;bad.copies.back().copies.front().temporary=0;refuses(bad);
    bad=*model;bad.copies.back().copies.front().source=0;refuses(bad);
    auto mutateIR=[&](auto change){auto producer=std::make_shared<DataFlowTypedModel>(*model->producers);auto ir=std::make_shared<DecompileIRFunction>(*producer->ir);change(*ir);producer->ir=ir;bad=*model;bad.producers=producer;refuses(bad);};
    mutateIR([](auto& ir){ir.blocks[1].start=ir.blocks[0].start;});
    mutateIR([](auto& ir){ir.blocks[0].control.transferIndex=99;});
    mutateIR([](auto& ir){ir.blocks[0].successors.push_back(1);});
    mutateIR([](auto& ir){ir.blocks[3].predecessors.pop_back();});
    mutateIR([](auto& ir){ir.blocks[3].control.isSwitch=true;});
    mutateIR([](auto& ir){ir.blocks[0].control.root=false;});
    mutateIR([](auto& ir){ir.blocks[0].control.retainedIsland=true;});
    mutateIR([](auto& ir){ir.blocks[0].control.directTarget=0;});
    mutateIR([](auto& ir){ir.blocks[0].control.flow=FlowKind::UnconditionalBranch;});
    mutateIR([](auto& ir){ir.blocks[0].control.delaySlots=1;});
    mutateIR([](auto& ir){for(auto& value:ir.values)if(value.kind==DecompileIRValueKind::Phi&&value.hasRegisterLocation){value.widthBits=0;break;}});
    mutateIR([](auto& ir){for(auto& value:ir.values)if(value.kind==DecompileIRValueKind::Phi&&value.hasRegisterLocation){value.widthBits=128;value.location.widthBits=128;break;}});
    std::shared_ptr<const DataFlowControlModel> keep=model;
    DataFlowTypedControl limited;limited.limits.work=0;
    CHECK(!TryBuildDataFlowControl(model->producers,keep,status,limited)&&keep==model&&status==DecompileOutputStatus::ModelLimit);
    limited={};limited.cancelled=[] {return true;};
    CHECK(!TryBuildDataFlowControl(model->producers,keep,status,limited)&&keep==model&&status==DecompileOutputStatus::Cancelled);
    unsigned refused=0;
    for(long point=0;point<4096;++point){fault=point;const bool ready=TryBuildDataFlowControl(model->producers,keep,status);fault=-1;if(ready)break;CHECK(status==DecompileOutputStatus::AllocationFailure&&keep==model);++refused;}
    CHECK(refused>10&&refused<4096);
    std::printf("Control transport: %u malformed models, %u allocation refusals\n",malformed,refused);
}
static void writers(){
    auto model=capture(diamond());if(!model)return;DecompileOutputStatus status;
    for(bool python:{false,true}){DecompResult result;CHECK(TryRenderDataFlowControl(*model,python,result,status));
        if(status!=DecompileOutputStatus::Ready){std::printf("Writer status %u\n",unsigned(status));continue;}
        CHECK(result.outputTokensOwned&&result.normalizedIR==model->producers->ir);
        CHECK(result.lineVA.size()==result.lineOrigins.size()&&result.lineVA.size()==result.lineOriginSets.size());
        for(size_t row=0;row<result.lineOrigins.size();++row)if(result.lineOrigins[row].valid)
            CHECK(std::any_of(result.lineOriginSets[row].begin(),result.lineOriginSets[row].end(),[&](const auto& origin){return origin.valid&&origin.va==result.lineOrigins[row].va&&origin.granularity==result.lineOrigins[row].granularity;}));
        CHECK(result.text.find("return v")!=std::string::npos);
        CHECK(result.text.find("unknown_predicate")==std::string::npos);
        size_t valueTokens=0,temporaryTokens=0;
        for(const auto& token:result.tokenRanges){CHECK(token.byteOffset<=result.text.size()&&token.byteLength<=result.text.size()-token.byteOffset);CHECK(token.line<result.lineVA.size());
            for(const auto& binding:token.values){valueTokens+=binding.irValue!=0;temporaryTokens+=binding.temporary!=0;CHECK(!binding.irValue||binding.irValue<=model->producers->ir->values.size());}}
        CHECK(valueTokens>10&&temporaryTokens>4);
        auto prior=result;DataFlowTypedControl cancelled;cancelled.cancelled=[] {return true;};
        CHECK(!TryRenderDataFlowControl(*model,python,result,status,cancelled)&&status==DecompileOutputStatus::Cancelled&&result.text==prior.text);
        for(size_t budget:{size_t{0},size_t{1},size_t{1024}}){DataFlowTypedControl limited;limited.limits.retainedBytes=budget;
            CHECK(!TryRenderDataFlowControl(*model,python,result,status,limited)&&result.text==prior.text);}
        unsigned refused=0;
        for(long point=0;point<16384;++point){fault=point;const bool ready=TryRenderDataFlowControl(*model,python,result,status);fault=-1;if(ready)break;
            CHECK(status==DecompileOutputStatus::AllocationFailure&&result.text==prior.text);++refused;}
        CHECK(refused>100&&refused<16384);std::printf("Control %s writer: %u allocation refusals\n",python?"Python":"C",refused);
    }
}
static void x86ExternalCopy(){
    ControlFlowGraph graph;graph.funcStart=0;graph.blocks={block(0,{ret(0)})};graph.blocks[0].isReturn=true;graph.blocks[0].transferIndex=0;
    DataFlowTypedResult producer;DecompileOutputStatus status;CHECK(TryAnalyzeDataFlowTyped(graph,{Arch::X86,DecompileABI::X86Cdecl},producer,status));
    if(!producer.model)return;std::shared_ptr<const DataFlowControlModel> model;CHECK(TryBuildDataFlowControl(producer.model,model,status));if(!model)return;
    std::vector<DataFlowEvaluatedCopy> out;CHECK(EvaluateDataFlowEdgeCopies(*model,0,0,true,[](auto)->std::optional<uint64_t>{return 0x1122334455667788ULL;},out)==DataFlowEvaluationStatus::Ready);
    CHECK(!out.empty());for(const auto& value:out)CHECK(value.value==0x55667788ULL);
    for(bool python:{false,true}){DecompResult result;CHECK(TryRenderDataFlowControl(*model,python,result,status));CHECK(result.text.find("4294967295")!=std::string::npos);}
}
#include "dataflow_control_generated.inc"
static void presentation(){
    for(const auto& graph:{diamond(),countedLoop(),countedLoop(true),sparseSwitch(),delayedBranch(),zeroCall(),opaqueEffect()}){
        const auto control=capture(graph);if(!control)continue;std::shared_ptr<const DataFlowGeneralPresentation> model;DecompileOutputStatus status;
        CHECK(TryBuildDataFlowGeneralPresentation(control,model,status));if(!model){std::printf("Presentation failure %u\n",unsigned(status));continue;}
        CHECK(ValidateDataFlowGeneralPresentation(*model,status));CHECK(!model->nodes.empty()&&!model->roots.empty());
        auto bad=*model;bad.nodes.front().block=SIZE_MAX;CHECK(!ValidateDataFlowGeneralPresentation(bad,status));
        bad=*model;bad.roots.front().body.push_back(bad.roots.front().body.front());CHECK(!ValidateDataFlowGeneralPresentation(bad,status));
        bad=*model;bad.immediateDominator[0]=0;CHECK(!ValidateDataFlowGeneralPresentation(bad,status));
        auto prior=model;DataFlowTypedControl limit;limit.limits.work=0;CHECK(!TryBuildDataFlowGeneralPresentation(control,model,status,limit)&&model==prior);
    }
}
int main(int argc,char** argv){if(argc==3){const std::string option=argv[1];return emitControl(argv[2],option.find("python")!=std::string::npos,option.find("structured")!=std::string::npos)&&!failures?0:1;}try{forms();copiesAndRefusals();writers();x86ExternalCopy();presentation();}catch(...){fault=-1;std::puts("Unexpected exception");++failures;}std::printf("dataflow_control_test: %d failures\n",failures);return failures?1:0;}
