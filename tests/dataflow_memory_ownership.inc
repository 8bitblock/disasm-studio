#include <random>
static void memoryOwnership() {
    auto load=instruction("mov",{reg("eax",32,OperandAccess::Write),mem("rcx",32,OperandAccess::Read)});
    // Complete byte spans only. A zero address is valid; wrapping spans and
    // partial observations cannot authorize an output or a store.
    for(uint16_t addressBits:{16,32,64}) {
        load.typedOperands[1].addressWidthBits=addressBits;
        auto captured=capture({load});if(!captured.model)continue;
        unsigned reads=0;DataFlowTypedEvaluation old;old.count=2;old.effects[0].value=71;
        CHECK(EvaluateDataFlowTypedEffects(*captured.model,0,[&](auto)->std::optional<uint64_t>{return mask(addressBits)-1;},
            [&](auto,auto,auto)->std::optional<uint64_t>{++reads;return 9;},old)==DataFlowEvaluationStatus::Unknown);
        CHECK(reads==0 && old.count==2 && old.effects[0].value==71);
        CHECK(EvaluateDataFlowTypedEffects(*captured.model,0,[](auto)->std::optional<uint64_t>{return 0;},
            [&](auto,auto address,auto)->std::optional<uint64_t>{++reads;CHECK(address==0);return {};},old)==DataFlowEvaluationStatus::Unknown);
        CHECK(reads==1 && old.count==2);
    }
    // Explicit address-size truncation is distinct from data width.
    load.typedOperands[1].addressWidthBits=32;
    auto narrowed=capture({load});if(narrowed.model){DataFlowTypedEvaluation out;
        CHECK(EvaluateDataFlowTypedEffects(*narrowed.model,0,[](auto)->std::optional<uint64_t>{return 0x100000010ULL;},
            [](auto,auto address,auto)->std::optional<uint64_t>{CHECK(address==16);return 29;},out)==DataFlowEvaluationStatus::Ready && out.effects[0].value==29);}
    // Segment evidence is not a flat address assumption.
    load.typedOperands[1].segmentRegister="fs";
    auto segment=capture({load});if(segment.model)CHECK(!segment.model->operations[0].converted);
    load.typedOperands[1].segmentRegister.clear();
    auto stack=capture({instruction("mov",{mem("rsp",32,OperandAccess::Write,8),reg("eax",32,OperandAccess::Read)}),
        instruction("sub",{reg("rsp",64,OperandAccess::ReadWrite),imm(16)}),
        instruction("mov",{reg("eax",32,OperandAccess::Write),mem("rsp",32,OperandAccess::Read,24)}),
        instruction("mov",{mem("rcx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)}),
        instruction("mov",{reg("eax",32,OperandAccess::Write),mem("rsp",32,OperandAccess::Read,24)}),
        instruction("mov",{reg("rsp",64,OperandAccess::Write),reg("rcx",64,OperandAccess::Read)}),
        instruction("mov",{reg("eax",32,OperandAccess::Write),mem("rsp",32,OperandAccess::Read,8)})});
    if(stack.model){const auto&m=*stack.model;
        auto place=[&](size_t op){for(const auto&x:m.expressions)if(x.operation==op && x.kind==DataFlowTypedExpression::Kind::MemoryLoad)return x.memory;return DataFlowMemoryPlace{};};
        const auto first=m.operations[0].effects[0].memory,adjusted=place(2),invalidated=place(4),pivoted=place(6);
        CHECK(first.stack.valid && adjusted.stack.valid && first.stack.root==adjusted.stack.root && first.stack.offset==adjusted.stack.offset);
        CHECK(first.stack.generation!=adjusted.stack.generation); // preceding write changed the stack content generation
        CHECK(adjusted.stack.root==invalidated.stack.root && adjusted.stack.generation!=invalidated.stack.generation);
        CHECK(pivoted.stack.valid && pivoted.stack.root!=first.stack.root); // independent unknown pivot root, never old-frame alias
        CHECK(first.after==adjusted.before && invalidated.before!=adjusted.before);
    }
    // The original callbacks run at the legacy producer once; capture their raw
    // payload before quoting. The writer never calls the provider or parses it.
    ControlFlowGraph graph;graph.complete=true;BasicBlock block;block.transferIndex=SIZE_MAX;
    auto absolute=mem("",32,OperandAccess::Read,0);block.insns={instruction("mov",{reg("eax",32,OperandAccess::Write),absolute})};graph.blocks={block};
    unsigned callbacks=0;DataFlowTypedResult captured;DecompileOutputStatus status;
    const std::string payload="malicious);\ncall_not_code();/*";
    CHECK(TryAnalyzeDataFlowTyped(graph,{Arch::X64,DecompileABI::Win64},captured,status,{}, {},[&](auto){++callbacks;return payload;}));
    if(captured.model){const auto count=callbacks;CHECK(count>0 && captured.model->operations[0].memoryDisplay.size()==1);
        CHECK(captured.model->operations[0].memoryDisplay[0].text==payload);
        DecompResult c,p;CHECK(TryRenderDataFlowTyped(*captured.model,false,c,status) && TryRenderDataFlowTyped(*captured.model,true,p,status));
        CHECK(callbacks==count && c.text.find("call_not_code\\x28")!=std::string::npos && c.text.find("\ncall_not_code")==std::string::npos);}
}
static void exchangeOwnership() {
    unsigned cases=0;
    for(uint16_t bits:{8,16,32,64})for(bool sameStorage:{false,true}) {
        if(sameStorage && bits!=8)continue;
        const char*a=bits==8?"al":bits==16?"ax":bits==32?"eax":"rax";
        const char*b=sameStorage?"ah":bits==8?"cl":bits==16?"cx":bits==32?"ecx":"rcx";
        auto i=instruction("xchg",{reg(a,bits,OperandAccess::ReadWrite),reg(b,bits,OperandAccess::ReadWrite)});
        i.operands=std::string(a)+", "+b;DataFlowTypedResult r;DecompileOutputStatus status;
        CHECK(TryCaptureLightweightExchange(i,{Arch::X64,DecompileABI::Win64},r,status));
        if(!r.model)continue;
        auto raw=capture({i});if(raw.model)CHECK(raw.model->operations[0].converted);
        // The typed deep shadow now captures the lightweight exchange family;
        // its compatibility reference continues to preserve inline assembly.
        CHECK(!raw.reference.blockStmts.empty()&&!raw.reference.blockStmts[0].empty()&&
            raw.reference.blockStmts[0][0].text.find("__asm")!=std::string::npos);
        for(uint64_t aValue:{0ULL,UINT64_MAX,0x123456789ABCDEFFULL})for(uint64_t bValue:{1ULL,0xFEDCBA9876543210ULL}){
            ++cases;DataFlowTypedEvaluation out;
            CHECK(EvaluateDataFlowTypedEffects(*r.model,0,[&](auto id)->std::optional<uint64_t>{return accumulator(r.model->ir->values[id-1].location.storage)?aValue:bValue;},{},out)==DataFlowEvaluationStatus::Ready);
            CHECK(out.count==(sameStorage?1:2));
            for(unsigned j=0;j<out.count;++j){bool low=accumulator(r.model->ir->values[out.effects[j].output-1].location.storage);
                uint64_t expected;
                if(sameStorage)expected=(aValue&~65535ULL)|((aValue&255)<<8)|((aValue>>8)&255);
                else {const auto prior=low?aValue:bValue;const auto replacement=low?bValue:aValue;expected=bits<32?(prior&~mask(bits))|(replacement&mask(bits)):replacement&mask(bits);}
                CHECK(out.effects[j].value==expected);
            }
            if(raw.model){DataFlowTypedEvaluation deep;
                CHECK(EvaluateDataFlowTypedEffects(*raw.model,0,[&](auto id)->std::optional<uint64_t>{return accumulator(raw.model->ir->values[id-1].location.storage)?aValue:bValue;},{},deep)==DataFlowEvaluationStatus::Ready);
                CHECK(deep.count==out.count);for(unsigned j=0;j<deep.count&&j<out.count;++j)CHECK(deep.effects[j].value==out.effects[j].value);}
        }
    }
    auto rip=mem("rip",64,OperandAccess::ReadWrite,-4);rip.pcRelative=true;
    auto i=instruction("xchg",{reg("rax",64,OperandAccess::ReadWrite),rip});i.operands="rax, qword ptr [rip-4]";
    DataFlowTypedResult r;DecompileOutputStatus status;CHECK(TryCaptureLightweightExchange(i,{Arch::X64,DecompileABI::Win64},r,status));
    if(r.model){DataFlowTypedEvaluation out;CHECK(EvaluateDataFlowTypedEffects(*r.model,0,[](auto)->std::optional<uint64_t>{return 7;},
        [](auto,auto address,auto)->std::optional<uint64_t>{CHECK(address==0);return 11;},out)==DataFlowEvaluationStatus::Ready);
        CHECK(out.count==2 && out.effects[0].address==0 && out.effects[0].value==7 && out.effects[1].value==11);}
    std::printf("Exchange prestate oracles %u\n",cases);
}
