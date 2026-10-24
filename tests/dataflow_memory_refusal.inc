static void memoryRefusals() {
    auto instruction=pairInstruction("idiv",64);
    instruction.typedOperands={mem("rcx",64,OperandAccess::Read)};
    auto captured=capture({instruction});if(!captured.model)return;
    const auto&m=*captured.model;
    unsigned negatives=0;
    auto refuses=[&](const DataFlowTypedModel&bad){++negatives;
        for(bool python:{false,true}){DecompResult old;old.text="retained";DecompileOutputStatus status;
            CHECK(!TryRenderDataFlowTyped(bad,python,old,status) && old.text=="retained" && status==DecompileOutputStatus::InvalidBinding);}
        unsigned calls=0;DataFlowTypedEvaluation old;old.count=2;old.effects[0].value=51;
        CHECK(EvaluateDataFlowTypedEffects(bad,0,[&](auto)->std::optional<uint64_t>{++calls;return 0;},
            [&](auto,auto,auto)->std::optional<uint64_t>{++calls;return 3;},old)==DataFlowEvaluationStatus::Refused);
        CHECK(calls==0 && old.count==2 && old.effects[0].value==51);
    };
    size_t load=0,pair=0;for(size_t i=0;i<m.expressions.size();++i){if(m.expressions[i].kind==DataFlowTypedExpression::Kind::MemoryLoad)load=i;if(m.expressions[i].kind==DataFlowTypedExpression::Kind::PairLow)pair=i;}
    for(unsigned which=0;which<15;++which){auto bad=m;auto&x=bad.expressions[load];
        switch(which){case 0:x.memory.before=0;break;case 1:x.memory.after=x.memory.before;break;case 2:x.memory.widthBits=8;break;
        case 3:x.memory.addressBits=16;break;case 4:x.memory.operand=64;break;case 5:x.memory.reads=false;break;
        case 6:x.memory.address=0;break;case 7:x.memory.stack={0,0,INT64_MAX,8,true};break;case 8:x.third=x.left;break;
        case 9:x.constant=1;break;case 10:x.display="not a leaf";break;case 11:bad.expressions[pair].pair=static_cast<DataFlowPairKind>(255);break;
        case 12:bad.expressions[pair].third=0;break;case 13:bad.operations[0].effectCount=1;break;case 14:bad.operations[0].origin.va++;break;}
        refuses(bad);
    }
    auto bad=m;bad.operations[0].effects[0].kind=static_cast<DataFlowTypedEffect::Kind>(255);refuses(bad);
    bad=m;bad.operations[0].effects[0].memory.widthBits=8;refuses(bad);
    bad=m;bad.operations[0].effects[0].output=bad.operations[0].effects[1].output;refuses(bad);
    bad=m;auto ir=std::make_shared<DecompileIRFunction>(*m.ir);ir->values[m.operations[0].effects[0].output-1].kind=DecompileIRValueKind::Phi;bad.ir=ir;refuses(bad);
    // A throwing/partial/cancelled read never publishes either pair result.
    const std::function<std::optional<uint64_t>(DecompileIRValueId)> registers=[&](auto id)->std::optional<uint64_t>{return highRegister(m.ir->values[id-1].location.storage)?0:6;};
    DataFlowTypedEvaluation old;old.count=2;old.effects[0].value=51;
    CHECK(EvaluateDataFlowTypedEffects(m,0,registers,[](auto,auto,auto)->std::optional<uint64_t>{throw std::bad_alloc();},old)==DataFlowEvaluationStatus::Refused && old.effects[0].value==51);
    bool cancelled=false;DataFlowTypedControl control;control.cancelled=[&]{return cancelled;};
    CHECK(EvaluateDataFlowTypedEffects(m,0,registers,[&](auto,auto,auto)->std::optional<uint64_t>{cancelled=true;return 3;},old,control)==DataFlowEvaluationStatus::Refused && old.effects[0].value==51);
    for(size_t budget:{0u,1u,32u}){control={};control.limits.work=budget;DecompResult output;output.text="old";DecompileOutputStatus status;
        CHECK(!TryRenderDataFlowTyped(m,false,output,status,control) && output.text=="old" && status==DecompileOutputStatus::ModelLimit);}
    auto over=m;over.expressions.reserve(8192);control={};control.limits.retainedBytes=65536;DecompResult output;output.text="old";DecompileOutputStatus status;
    CHECK(!TryRenderDataFlowTyped(over,false,output,status,control) && status==DecompileOutputStatus::ModelLimit && output.text=="old");
    unsigned analyzerFaults=0,writerFaults=0,evaluatorFaults=0,exchangeFaults=0;
    ControlFlowGraph graph;graph.complete=true;BasicBlock block;block.transferIndex=SIZE_MAX;block.insns={instruction};graph.blocks={block};
    for(long i=0;i<5000;++i){auto prior=captured;fault=i;bool ok=TryAnalyzeDataFlowTyped(graph,{Arch::X64,DecompileABI::Win64},prior,status);fault=-1;
        if(ok)break;CHECK(status==DecompileOutputStatus::AllocationFailure && prior.model==captured.model);++analyzerFaults;}
    for(bool python:{false,true})for(long i=0;i<3000;++i){DecompResult prior;prior.text="old";fault=i;bool ok=TryRenderDataFlowTyped(m,python,prior,status);fault=-1;
        if(ok)break;CHECK(status==DecompileOutputStatus::AllocationFailure && prior.text=="old");++writerFaults;}
    const std::function<std::optional<uint64_t>(DecompileIRValueId,uint64_t,uint16_t)> memory=[](auto,auto,auto)->std::optional<uint64_t>{return 3;};
    for(long i=0;i<100;++i){DataFlowTypedEvaluation prior;prior.count=2;prior.effects[0].value=51;fault=i;auto state=EvaluateDataFlowTypedEffects(m,0,registers,memory,prior);fault=-1;
        if(state==DataFlowEvaluationStatus::Ready)break;CHECK(state==DataFlowEvaluationStatus::Refused && prior.effects[0].value==51);++evaluatorFaults;}
    auto exchange=::instruction("xchg",{reg("rax",64,OperandAccess::ReadWrite),mem("rax",64,OperandAccess::ReadWrite)});exchange.operands="rax, [rax]";
    for(long i=0;i<5000;++i){auto prior=captured;fault=i;bool ok=TryCaptureLightweightExchange(exchange,{Arch::X64,DecompileABI::Win64},prior,status);fault=-1;
        if(ok)break;CHECK(status==DecompileOutputStatus::AllocationFailure && prior.model==captured.model);++exchangeFaults;}
    CHECK(analyzerFaults>0 && analyzerFaults<5000 && writerFaults>0 && writerFaults<6000 && evaluatorFaults>0 && evaluatorFaults<100 && exchangeFaults>0 && exchangeFaults<5000);
    std::printf("Memory malformed refusals %u; allocation sweeps analyzer%u writer%u evaluator%u exchange%u\n",negatives,analyzerFaults,writerFaults,evaluatorFaults,exchangeFaults);
}
