// Finite inventory/refusal checks complement the independent exhaustive circuit.
static unsigned reviewCases=0;
static void temporalPredicates() {
    auto compare=ins("cmp",{reg("rcx",64),reg("rdx",64)});
    auto condition=ins("setbe",{reg("al",8,OperandAccess::Write)});
    auto inspect=[&](Instruction middle,bool cf,bool zf,bool sf,bool of) {
        auto r=capture(graph({compare,middle,condition}));
        const auto& slots=r.model->operations[2].consumer->predicate.flags;
        CHECK(bool(slots[0])==cf && bool(slots[1])==zf && bool(slots[2])==sf && bool(slots[3])==of);
        ++reviewCases;
    };
    inspect(ins("inc",{reg("r8",64,OperandAccess::ReadWrite)}),true,true,true,true);
    inspect(ins("dec",{reg("r8",64,OperandAccess::ReadWrite)}),true,true,true,true);
    inspect(ins("mov",{reg("rcx",64,OperandAccess::Write),imm(7)}),false,false,false,false);
    inspect(ins("not",{reg("r8",64,OperandAccess::ReadWrite)}),true,true,true,true);
    inspect(ins("not",{reg("rcx",64,OperandAccess::ReadWrite)}),false,false,false,false);
    auto carry=ins("opaque_carry",{reg("r10",64)});
    carry.flagsWritten=SemanticFlagBit(SemanticFlag::Carry);
    inspect(carry,false,true,true,true);
    inspect(ins("opaque_unknown"),false,false,false,false);
    inspect(call(0),false,false,false,false);
    for(unsigned n:{0u,64u,1u})
        inspect(ins("shl",{reg("r8",64,OperandAccess::ReadWrite),imm(n,8)}),n!=1,n!=1,n!=1,n!=1);
    inspect(ins("shr",{reg("r8",64,OperandAccess::ReadWrite),reg("cl",8)}),false,false,false,false);
    auto upper=capture(graph({ins("cmp",{reg("rax",64),reg("rdx",64)}),
        ins("shl",{reg("eax",32,OperandAccess::ReadWrite),imm(0,8)}),condition}));
    CHECK(upper.model->operations[2].flagsBefore==DataFlowFlagSlots{});++reviewCases;
    for(const char* name:{"add","sub"}) {
        auto self=capture(graph({ins(name,{reg("rcx",64,OperandAccess::ReadWrite),reg("rcx",64)}),condition}));
        const auto& slots=self.model->operations[1].flagsBefore;
        CHECK(!slots[0] && slots[1] && slots[2] && !slots[3]);++reviewCases;
    }
    for(const char* name:{"test","xor"}) {
        auto self=capture(graph({ins(name,{reg("rcx",64,OperandAccess::ReadWrite),reg("rcx",64)}),condition}));
        CHECK(self.model->flagProducers.size()==1 && !self.model->operations[1].flagsBefore[4]);++reviewCases;
    }
    // A store retires a condition that depends on that exact physical slot.
    auto slot=mem("rsp",32,64,OperandAccess::Read);
    auto memory=capture(graph({ins("cmp",{slot,imm(5)}),ins("mov",{mem("rsp",32),imm(9)}),condition}));
    CHECK(memory.model->operations[2].flagsBefore==DataFlowFlagSlots{});++reviewCases;
    // Actual branch transfer and mixed producer origins include valid VA zero.
    auto branch=ins("jbe");branch.flow={FlowKind::ConditionalBranch,true,0x100};
    auto g=graph({compare,ins("inc",{reg("r8",64,OperandAccess::ReadWrite)}),branch});g.blocks[0].transferIndex=2;
    auto captured=capture(g);CHECK(captured.model->operations[2].consumer->kind==DataFlowPredicateConsumer::Kind::Branch);
    for(bool python:{false,true}) {
        DecompResult text;DecompileOutputStatus status;CHECK(TryRenderDataFlowTyped(*captured.model,python,text,status));
        bool saw=false;
        for(size_t i=0;i<text.lineOriginSets.size();++i) {
            bool zero=false,four=false,eight=false;
            for(const auto& origin:text.lineOriginSets[i])if(origin.valid){zero|=origin.va==0;four|=origin.va==4;eight|=origin.va==8;}
            saw|=zero&&four&&eight;
        }
        CHECK(saw);
    }
    ++reviewCases;
    const std::vector<std::pair<const char*,DataFlowCondition>> aliases={
        {"e",DataFlowCondition::E},{"z",DataFlowCondition::E},{"ne",DataFlowCondition::NE},{"nz",DataFlowCondition::NE},
        {"a",DataFlowCondition::A},{"nbe",DataFlowCondition::A},{"ae",DataFlowCondition::AE},{"nb",DataFlowCondition::AE},{"nc",DataFlowCondition::AE},
        {"b",DataFlowCondition::B},{"c",DataFlowCondition::B},{"nae",DataFlowCondition::B},{"be",DataFlowCondition::BE},{"na",DataFlowCondition::BE},
        {"g",DataFlowCondition::G},{"nle",DataFlowCondition::G},{"ge",DataFlowCondition::GE},{"nl",DataFlowCondition::GE},
        {"l",DataFlowCondition::L},{"nge",DataFlowCondition::L},{"le",DataFlowCondition::LE},{"ng",DataFlowCondition::LE},
        {"s",DataFlowCondition::S},{"ns",DataFlowCondition::NS},{"o",DataFlowCondition::O},{"no",DataFlowCondition::NO},
        {"p",DataFlowCondition::P},{"pe",DataFlowCondition::P},{"np",DataFlowCondition::NP},{"po",DataFlowCondition::NP}};
    for(const auto& [suffix,expected]:aliases)for(const char* prefix:{"set","cmov"}) {
        const auto name=std::string(prefix)+suffix;
        auto instruction=std::string(prefix)=="set"?ins(name.c_str(),{reg("al",8,OperandAccess::Write)}):
            ins(name.c_str(),{reg("eax",32,OperandAccess::Write),reg("ebx",32)});
        auto r=capture(graph({compare,instruction}));CHECK(r.model->operations[1].consumer->predicate.condition==expected);++reviewCases;
    }
    auto recovered=compare;recovered.typedOperands.clear();recovered.operands="rcx, rdx";
    auto unknown=capture(graph({recovered,condition}));
    CHECK(!unknown.model->flagProducers[0].widthKnown);++reviewCases;
}
static void consumerEffects() {
    for(const char* destination:{"al","ah","ax","eax","rax"})for(bool chosen:{false,true}) {
        const auto slice=DescribeRegisterSlice(destination,0,Arch::X64);
        for(bool move:{false,true}) {
            if(!move && slice.widthBits!=8)continue;
            const char* sourceName=slice.widthBits==8?"bl":slice.widthBits==16?"bx":slice.widthBits==32?"ebx":"rbx";
            auto instruction=move?ins("cmove",{reg(destination,slice.widthBits,OperandAccess::Write),reg(sourceName,slice.widthBits)}):
                ins("sete",{reg(destination,8,OperandAccess::Write)});
            auto r=capture(graph({ins("cmp",{reg("rcx",64),reg("rdx",64)}),instruction}));
            const auto& f=r.model->flagProducers[0];const auto& consumer=*r.model->operations[1].consumer;
            const uint64_t old=0xabcdef0123456789ull,source=0x1122334455667788ull;
            unsigned sourceReads=0;DataFlowTypedEvaluation result;
            const auto evaluated=EvaluateDataFlowConsumer(*r.model,1,[&](DataFlowExpressionId id)->std::optional<uint64_t>{
                if(id==consumer.selected){++sourceReads;return source;}if(id==f.left)return 3;if(id==f.right)return chosen?3:4;return std::nullopt;
            },[&](DecompileIRValueId id)->std::optional<uint64_t>{CHECK(id==consumer.oldValue);return old;},result);
            if(move&&slice.widthBits==8) {CHECK(evaluated==DataFlowEvaluationStatus::Unknown && !consumer.bindingKnown && !sourceReads);++reviewCases;continue;}
            CHECK(evaluated==DataFlowEvaluationStatus::Ready);
            const auto field=bitMaskFor(slice.widthBits)<<slice.offsetBits;
            uint64_t expected=move?source&bitMaskFor(slice.widthBits):uint64_t(chosen);
            if(!slice.zeroExtendsStorage && slice.widthBits<64)expected=(old&~field)|((expected<<slice.offsetBits)&field);
            if(move&&!chosen)expected=slice.zeroExtendsStorage?old&bitMaskFor(slice.widthBits):old;
            CHECK(result.count==1 && result.effects[0].value==expected && sourceReads==unsigned(move));++reviewCases;
        }
    }
    auto r=capture(graph({ins("cmp",{reg("rcx",64),reg("rdx",64)}),ins("sete",{mem("rsp",32,8)})}));
    const auto& f=r.model->flagProducers[0];const auto& c=*r.model->operations[1].consumer;DataFlowTypedEvaluation effect;
    CHECK(EvaluateDataFlowConsumer(*r.model,1,[&](DataFlowExpressionId id)->std::optional<uint64_t>{
        if(id==c.memory.address)return 0x1020;if(id==f.left||id==f.right)return 2;return std::nullopt;
    },{},effect)==DataFlowEvaluationStatus::Ready);
    CHECK(effect.count==1 && effect.effects[0].kind==DataFlowTypedEffect::Kind::Memory && effect.effects[0].address==0x1020 && effect.effects[0].widthBits==8 && effect.effects[0].value==1);++reviewCases;
}
static void malformedNewRecords() {
    const auto baseline=capture(graph({ins("mov",{reg("rcx",64,OperandAccess::Write),imm(2)}),
        ins("mov",{reg("rdx",64,OperandAccess::Write),imm(3)}),call(0),
        ins("cmp",{reg("rcx",64),reg("rdx",64)}),ins("sete",{reg("al",8,OperandAccess::Write)})}));
    unsigned cases=0;
    auto reject=[&](const std::function<void(DataFlowTypedModel&)>& change) {
        auto model=*baseline.model;change(model);DecompileOutputStatus status;DecompResult text;text.text="sentinel";
        CHECK(!TryRenderDataFlowTyped(model,false,text,status) && text.text=="sentinel");
        unsigned callbacks=0;DataFlowEvaluatedCall callValue;callValue.target=77;bool predicate=true;DataFlowTypedEvaluation effects;effects.count=2;
        const auto snapshots=[&](uint32_t)->std::optional<uint64_t>{++callbacks;return 7;};
        CHECK(EvaluateDataFlowCall(model,2,snapshots,snapshots,callValue)==DataFlowEvaluationStatus::Refused && callValue.target==77);
        CHECK(EvaluateDataFlowPredicate(model,4,snapshots,predicate)==DataFlowEvaluationStatus::Refused && predicate);
        CHECK(EvaluateDataFlowConsumer(model,4,snapshots,snapshots,effects)==DataFlowEvaluationStatus::Refused && effects.count==2);
        CHECK(callbacks==0);++cases;
    };
    reject([](auto& m){m.operations[2].call->target=3;});
    reject([](auto& m){m.operations[2].call->targetValid=false;});
    reject([](auto& m){m.operations[2].call->memoryBefore=0;});
    reject([](auto& m){m.operations[2].call->flagsAfter=0;});
    reject([](auto& m){m.operations[2].call->result=1;});
    reject([](auto& m){m.operations[2].call->returnBits=8;});
    reject([](auto& m){m.operations[2].call->abi=DecompileABI::Unknown;});
    reject([](auto& m){m.operations[2].call->arguments[0]=0;});
    reject([](auto& m){std::swap(m.operations[2].call->arguments[0],m.operations[2].call->arguments[1]);});
    reject([](auto& m){m.snapshots[0].operation=0;});
    reject([](auto& m){m.snapshots[0].value=0;});
    reject([](auto& m){m.snapshots[0].widthBits=7;});
    reject([](auto& m){m.flagProducers[0].operation=2;});
    reject([](auto& m){m.flagProducers[0].kind=CmpKind::LogicResult;});
    reject([](auto& m){m.flagProducers[0].mask|=kX86FlagPF;});
    reject([](auto& m){m.flagProducers[0].widthBits=8;});
    reject([](auto& m){m.flagProducers[0].left=static_cast<uint32_t>(m.expressions.size()+1);});
    reject([](auto& m){m.operations[4].flagsBefore={};});
    reject([](auto& m){m.operations[4].consumer->predicate.required=0;});
    reject([](auto& m){m.operations[4].consumer->predicate.condition=DataFlowCondition::NE;});
    reject([](auto& m){m.operations[4].consumer->output=0;});
    reject([](auto& m){m.operations[4].consumer->oldValue=0;});
    reject([](auto& m){m.operations[4].consumer->destination.offsetBits=8;});
    reject([](auto& m){m.operations[4].consumer->selected=1;});
    reject([](auto& m){m.operations[2].stackMemoryBefore++;});
    reject([](auto& m){m.stackBlocks[0].after++;});
    std::printf("Malformed call/predicate cases %u\n",cases);
}
static void newProducerRefusals() {
    auto g=graph({ins("mov",{reg("rcx",64,OperandAccess::Write),imm(5)}),call(0),
        ins("cmp",{reg("rcx",64),reg("rdx",64)}),ins("sete",{reg("al",8,OperandAccess::Write)})});
    auto seed=capture(g);DecompileOutputStatus status;unsigned allocationCases=0,writerCases=0,cancelCases=0;
    bool succeeded=false;
    for(long n=0;n<20000;++n) {
        DataFlowTypedResult out=seed;const auto previous=out.model;
        fault=n;const bool ok=TryAnalyzeDataFlowTyped(g,{Arch::X64,DecompileABI::Win64},out,status);fault=-1;
        if(ok){succeeded=true;break;}CHECK(out.model==previous);++allocationCases;
    }
    CHECK(succeeded);succeeded=false;
    for(long n=0;n<20000;++n) {
        DecompResult out;out.text="sentinel";fault=n;const bool ok=TryRenderDataFlowTyped(*seed.model,false,out,status);fault=-1;
        if(ok){succeeded=true;break;}CHECK(out.text=="sentinel");++writerCases;
    }
    CHECK(succeeded);
    for(unsigned boundary=0;boundary<400;boundary+=7) {
        unsigned polls=0;DataFlowTypedControl control;control.cancelled=[&]{return polls++>=boundary;};
        DataFlowTypedResult out=seed;const bool ok=TryAnalyzeDataFlowTyped(g,{Arch::X64,DecompileABI::Win64},out,status,control);
        if(!ok){CHECK(out.model==seed.model && status==DecompileOutputStatus::Cancelled);++cancelCases;}
    }
    for(unsigned limit=0;limit<3;++limit) {
        DataFlowTypedControl control;if(limit==0)control.limits.operations=1;if(limit==1)control.limits.retainedBytes=1;if(limit==2)control.limits.work=1;
        DataFlowTypedResult out=seed;CHECK(!TryAnalyzeDataFlowTyped(g,{Arch::X64,DecompileABI::Win64},out,status,control));CHECK(out.model==seed.model);
    }
    std::printf("New producer persistent allocations %u writer allocations %u cancellation boundaries %u\n",allocationCases,writerCases,cancelCases);
}
static void stackWitnessReview() {
    ControlFlowGraph g;g.complete=true;g.blocks.resize(6);
    g.blocks[0].succ={1,2};g.blocks[1].succ={4};g.blocks[2].succ={5};g.blocks[4].succ={3};g.blocks[5].succ={3};
    const char* regs[]={"rcx","rdx","r8","r9"};
    for(size_t i=0;i<4;++i)g.blocks[0].insns.push_back(ins("mov",{reg(regs[i],64,OperandAccess::Write),imm(10+i)}));
    g.blocks[1].insns={ins("mov",{mem("rsp",32),imm(201)})};
    g.blocks[2].insns={ins("mov",{mem("rsp",32),imm(302)})};g.blocks[3].insns={call(0)};
    for(size_t b=0;b<g.blocks.size();++b){g.blocks[b].start=0x1000+b*0x100;g.blocks[b].transferIndex=SIZE_MAX;
        for(size_t i=0;i<g.blocks[b].insns.size();++i)g.blocks[b].insns[i].address=g.blocks[b].start+i*4;}
    auto r=capture(g);CHECK(r.model->operations[6].call->arguments.size()==5);
    const auto id=r.model->operations[6].call->arguments.back();const auto& snapshot=r.model->snapshots[id-1];
    CHECK(snapshot.predecessors.size()==2 && r.model->stackBlocks[4].captured && r.model->stackBlocks[5].captured);
    unsigned refused=0;
    auto reject=[&](const std::function<void(DataFlowSnapshotUse&)>& change) {
        auto model=*r.model;change(model.snapshots[id-1]);DecompResult out;out.text="sentinel";DecompileOutputStatus status;
        CHECK(!TryRenderDataFlowTyped(model,false,out,status) && out.text=="sentinel");++refused;
    };
    reject([](auto& s){s.stack.generation++;});
    reject([](auto& s){s.stores[0].stack.generation++;});
    reject([](auto& s){s.predecessors[0].stack.generation++;});
    reject([](auto& s){s.predecessors.pop_back();});
    reject([](auto& s){s.predecessors[0].stores=s.predecessors[1].stores;});
    reject([](auto& s){s.stores.pop_back();});
    reject([](auto& s){s.stores[0].instruction=99;});
    auto overlap=g;overlap.blocks[4].insns={ins("mov",{mem("rsp",34,8),imm(7,8)})};overlap.blocks[4].insns[0].address=overlap.blocks[4].start;
    auto missing=capture(overlap);CHECK(missing.model->operations[6].call->arguments.size()==4);
    std::printf("Stack witness cases 2 positive %u refusals\n",refused);
}
static void reviewInventory(){temporalPredicates();consumerEffects();malformedNewRecords();stackWitnessReview();newProducerRefusals();std::printf("Temporal/alias/consumer cases %u\n",reviewCases);}
