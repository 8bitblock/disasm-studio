static TypedOperand mem(const char* base, int64_t displacement, uint16_t bits = 64,
                       OperandAccess access = OperandAccess::Write) {
    TypedOperand value; value.kind = OperandKind::Memory; value.baseRegister = base;
    value.displacement = displacement; value.displacementValid = true;
    value.widthBits = bits; value.addressWidthBits = 64; value.access = access; return value;
}
static unsigned callCases = 0;
static void joinedCallSnapshots() {
    ControlFlowGraph g;g.complete=true;g.blocks.resize(4);
    g.blocks[0].succ={1,2};g.blocks[1].succ={3};g.blocks[2].succ={3};
    const char* regs[]={"rcx","rdx","r8","r9"};
    for(size_t i=0;i<4;++i)g.blocks[0].insns.push_back(ins("mov",{reg(regs[i],64,OperandAccess::Write),imm(10+i)}));
    g.blocks[1].insns={ins("mov",{mem("rsp",32),imm(201)})};
    g.blocks[2].insns={ins("mov",{mem("rsp",32),imm(302)})};
    g.blocks[3].insns={call(0)};
    for(size_t b=0;b<4;++b){g.blocks[b].start=0x1000+b*0x100;g.blocks[b].transferIndex=SIZE_MAX;
        for(size_t i=0;i<g.blocks[b].insns.size();++i)g.blocks[b].insns[i].address=g.blocks[b].start+i*4;}
    auto captured=capture(g);const auto& event=*captured.model->operations.back().call;
    CHECK(event.arguments.size()==5);
    if(event.arguments.size()==5){
        const auto& use=captured.model->snapshots[event.arguments[4]-1];
        CHECK(use.kind==DataFlowSnapshotUse::Kind::Stack && use.stores.size()==2 && use.predecessors.size()==2);
        for(size_t p=0;p<2;++p){CHECK(use.predecessors[p].predecessor==p+1);
            CHECK(use.predecessors[p].stores.size()==1 && use.predecessors[p].stores[0].block==p+1);}
        for(size_t path=0;path<2;++path){
            unsigned physicalReads=0;DataFlowEvaluatedCall values;
            CHECK(EvaluateDataFlowCall(*captured.model,captured.model->operations.size()-1,[&](DataFlowSnapshotId id)->std::optional<uint64_t>{
                const auto& observed=captured.model->snapshots[id-1];
                if(observed.kind==DataFlowSnapshotUse::Kind::Stack){++physicalReads;return path?302:201;}
                for(size_t i=0;i<4;++i)if(observed.reg.storage==regs[i])return 10+i;
                return std::nullopt;
            },{},values)==DataFlowEvaluationStatus::Ready);
            CHECK(values.arguments==std::vector<uint64_t>({10,11,12,13,path?302ull:201ull}));
            CHECK(physicalReads==1);
        }
    }
    auto missing=g;missing.blocks[2].insns={ins("nop")};missing.blocks[2].insns[0].address=missing.blocks[2].start;
    auto incomplete=capture(missing);CHECK(incomplete.model->operations.back().call->arguments.size()==4);
    auto pivot=g;pivot.blocks[2].insns.push_back(ins("mov",{reg("rsp",64,OperandAccess::Write),reg("rax",64)}));
    pivot.blocks[2].insns.back().address=pivot.blocks[2].start+4;
    auto changedRoot=capture(pivot);CHECK(changedRoot.model->operations.back().call->arguments.size()==4);
    // The source register changes after PUSH; the argument still names the
    // pre-PUSH value ID rather than the later assignment or a rerun expression.
    auto pushed=capture(graph({ins("mov",{reg("eax",32,OperandAccess::Write),imm(0x1234,32)}),
        ins("push",{reg("eax",32)}),ins("mov",{reg("eax",32,OperandAccess::Write),imm(0x9999,32)}),call(0)}),
        {Arch::X86,DecompileABI::X86Cdecl});
    const auto id=pushed.model->operations[3].call->arguments[0];const auto& snapshot=pushed.model->snapshots[id-1];
    CHECK(snapshot.operation==1 && snapshot.kind==DataFlowSnapshotUse::Kind::Expression);
    CHECK(pushed.model->expressions[snapshot.expression-1].value==pushed.model->operations[0].effects[0].output);
    CHECK(pushed.model->expressions[snapshot.expression-1].value!=pushed.model->operations[2].effects[0].output);
    callCases+=5;
}
static void checkCallTuple(const DataFlowTypedResult& captured, size_t operation,
                           const std::vector<uint64_t>& expected,
                           const std::function<std::optional<uint64_t>(const DataFlowSnapshotUse&)>& observed) {
    const auto& model = *captured.model;
    const auto& event = *model.operations[operation].call;
    CHECK(event.arguments.size() == expected.size());
    DataFlowEvaluatedCall evaluation;
    const auto status = EvaluateDataFlowCall(model, operation, [&](DataFlowSnapshotId id) {
        return observed(model.snapshots[id - 1]);
    }, [](DataFlowExpressionId) { return std::optional<uint64_t>{0x7654}; }, evaluation);
    CHECK(status == DataFlowEvaluationStatus::Ready);
    CHECK(evaluation.arguments == expected);
    ++callCases;
}
static void completeCallInventory() {
    joinedCallSnapshots();
    const std::vector<const char*> win{"rcx","rdx","r8","r9"};
    const std::vector<const char*> sysv{"rdi","rsi","rdx","rcx","r8","r9"};
    for (auto abi : {DecompileABI::Win64,DecompileABI::SysV64}) {
        const auto& registers = abi == DecompileABI::Win64 ? win : sysv;
        for (size_t count = 0; count <= registers.size(); ++count) {
            std::vector<Instruction> instructions; std::vector<uint64_t> expected;
            for (size_t i = 0; i < count; ++i) {
                instructions.push_back(ins("mov",{reg(registers[i],64,OperandAccess::Write),imm(100+i)}));
                expected.push_back(100+i);
            }
            instructions.push_back(call(0x1234));
            auto captured = capture(graph(instructions),{Arch::X64,abi});
            checkCallTuple(captured,count,expected,[&](const auto& use) -> std::optional<uint64_t> {
                for (size_t i=0;i<registers.size();++i) if(use.reg.storage==registers[i])return 100+i;
                return std::nullopt;
            });
        }
        for (size_t hole = 0; hole < registers.size(); ++hole) {
            std::vector<Instruction> instructions;
            for (size_t i = 0; i < registers.size(); ++i)
                if (i != hole) instructions.push_back(ins("mov",{reg(registers[i],64,OperandAccess::Write),imm(100+i)}));
            instructions.push_back(call(0));
            const auto captured = capture(graph(instructions),{Arch::X64,abi});
            CHECK(captured.model->operations.back().call->arguments.size() == hole); ++callCases;
        }
        for (size_t stackCount : {size_t{1},size_t{16},size_t{17}}) {
            std::vector<Instruction> instructions;
            for (size_t i=0;i<registers.size();++i)
                instructions.push_back(ins("mov",{reg(registers[i],64,OperandAccess::Write),imm(100+i)}));
            const int64_t first = abi == DecompileABI::Win64 ? 32 : 0;
            for (size_t i=0;i<stackCount;++i)
                instructions.push_back(ins("mov",{mem("rsp",first+8*i,32),imm(200+i,32)}));
            instructions.push_back(call(0));
            const auto captured = capture(graph(instructions),{Arch::X64,abi});
            const auto& event = *captured.model->operations.back().call;
            CHECK(event.arguments.size()==registers.size()+(std::min)(stackCount,size_t{16}));
            for (size_t i=registers.size();i<event.arguments.size();++i) {
                const auto& use = captured.model->snapshots[event.arguments[i]-1];
                CHECK(use.kind==DataFlowSnapshotUse::Kind::Stack && use.widthBits==32 && use.stack.bytes==4);
                CHECK(use.stack.offset==first+int64_t(8*(i-registers.size())) && use.stores.size()==1);
            }
            ++callCases;
        }
    }
    for (size_t pushes=0;pushes<=10;++pushes) {
        std::vector<Instruction> instructions;
        for(size_t i=0;i<pushes;++i)instructions.push_back(ins("push",{imm(100+i,32)}));
        instructions.push_back(call(0));
        auto captured=capture(graph(instructions),{Arch::X86,DecompileABI::X86Cdecl});
        std::vector<uint64_t> expected;
        for(size_t i=0;i<(std::min)(pushes,size_t{8});++i)expected.push_back(100+pushes-1-i);
        checkCallTuple(captured,pushes,expected,[&](const auto& use)->std::optional<uint64_t>{
            CHECK(use.kind==DataFlowSnapshotUse::Kind::Expression);
            return captured.model->expressions[use.expression-1].constant;
        });
    }
    auto initialized=graph({ins("mov",{reg("rcx",64,OperandAccess::Write),imm(12)}),call(0)});
    auto unknown=capture(initialized,{Arch::X64,DecompileABI::Unknown});
    CHECK(unknown.model->operations[1].call->arguments.empty());
    DataFlowTypedResult disabled;DecompileOutputStatus status;
    CHECK(TryAnalyzeDataFlowTyped(initialized,{Arch::X64,DecompileABI::Win64},disabled,status,{}, {},{},false));
    CHECK(disabled.model->operations[1].call->arguments.empty());callCases+=2;
    auto noReturn=graph({call(0)});noReturn.blocks[0].isNoReturnCall=true;noReturn.blocks[0].transferIndex=0;
    auto terminal=capture(noReturn);CHECK(terminal.model->operations[0].call->noReturn);
    auto dead=capture(graph({call(0),ins("mov",{reg("rax",64,OperandAccess::Write),imm(9)})}));
    CHECK(dead.model->operations[0].call && !dead.model->operations[0].call->resultRetained);callCases+=2;
    auto indirect=ins("call",{reg("rax",64)});indirect.isCall=true;indirect.flow={FlowKind::IndirectCall};
    auto dynamic=capture(graph({indirect}));CHECK(dynamic.model->operations[0].call->kind==DataFlowCallTargetKind::Indirect);++callCases;
    for (auto abi : {DecompileABI::Win64,DecompileABI::SysV64,DecompileABI::Unknown}) {
        auto carried=capture(graph({ins("mov",{reg("rsi",64,OperandAccess::Write),imm(11)}),call(0),
            ins("mov",{reg("rcx",64,OperandAccess::Write),reg("rsi",64)}),call(0)}),{Arch::X64,abi});
        const auto& op=carried.model->ir->blocks[0].operations[1];
        bool preservesRsi=false;
        for(const auto& input:op.callInputs)if(input.slice.storage=="rsi") {
            preservesRsi=input.preservedByABI;
            CHECK(input.before!=input.after && carried.model->ir->values[input.after-1].kind==DecompileIRValueKind::Undefined);
        }
        CHECK(preservesRsi==(abi==DecompileABI::Win64));++callCases;
    }
    // Providers are executed only by the existing producer; shadow transport
    // cannot add dry solver iterations or callback invocations.
    auto callbackGraph=graph({ins("mov",{reg("rcx",64,OperandAccess::Write),imm(0x3000)}),call(0x6000),call(0)});
    std::vector<std::pair<char,uint64_t>> legacyLog,typedLog;
    auto legacyName=[&](uint64_t value){legacyLog.push_back({'n',value});return "provider_"+std::to_string(legacyLog.size());};
    auto legacyData=[&](uint64_t value){legacyLog.push_back({'d',value});return "\"snapshot\"";};
    const auto legacy=AnalyzeDataFlow(callbackGraph,legacyName,legacyData,true,Arch::X64,DecompileABI::Win64);
    DataFlowTypedResult shadow;
    CHECK(TryAnalyzeDataFlowTyped(callbackGraph,{Arch::X64,DecompileABI::Win64},shadow,status,{},
        [&](uint64_t value){typedLog.push_back({'n',value});return "provider_"+std::to_string(typedLog.size());},
        [&](uint64_t value){typedLog.push_back({'d',value});return "\"snapshot\"";}));
    CHECK(legacyLog==typedLog);
    CHECK(legacy.blockStmts[0].size()==shadow.reference.blockStmts[0].size());
    for(size_t i=0;i<legacy.blockStmts[0].size();++i)CHECK(legacy.blockStmts[0][i].text==shadow.reference.blockStmts[0][i].text);
    const auto callbacks=typedLog.size();
    for(bool python:{false,true}){DecompResult text;CHECK(TryRenderDataFlowTyped(*shadow.model,python,text,status));}
    CHECK(typedLog.size()==callbacks);++callCases;
    std::printf("Call inventory cases %u\n",callCases);
}
