// Review regressions use actual decoder evidence, independent span arithmetic,
// and corrupted public models. The original byte/pair goldens remain unchanged.
static void decodedMemorySegments() {
    struct Case { Arch arch; std::vector<uint8_t> bytes; const char* segment; bool converted; unsigned effects; };
    const Case cases[] = {
        {Arch::X64,{0x48,0x8b,0x01},"ds",true,1}, // mov rax,[rcx]
        {Arch::X64,{0x48,0x8b,0x04,0x24},"ss",true,1}, // mov rax,[rsp]
        {Arch::X64,{0x48,0x89,0x01},"ds",true,1}, // mov [rcx],rax
        {Arch::X64,{0x48,0x01,0x01},"ds",true,1}, // add [rcx],rax
        {Arch::X64,{0x48,0xf7,0x29},"ds",true,2}, // imul qword ptr [rcx]
        {Arch::X64,{0x48,0x87,0x01},"ds",true,2}, // xchg [rcx],rax
        {Arch::X64,{0x48,0x87,0x04,0x24},"ss",true,2},
        {Arch::X64,{0x67,0x48,0x8b,0x01},"ds",true,1}, // 32-bit effective address
        {Arch::X64,{0x64,0x48,0x8b,0x01},"fs",false,0},
        {Arch::X64,{0x65,0x48,0x8b,0x01},"gs",false,0},
        {Arch::X64,{0x64,0x48,0x87,0x01},"fs",false,0},
        {Arch::X64,{0x65,0x48,0x87,0x01},"gs",false,0},
        {Arch::X86,{0x8b,0x01},"ds",false,0},
        {Arch::X86,{0x8b,0x04,0x24},"ss",false,0},
        {Arch::X86,{0x87,0x01},"ds",false,0},
        {Arch::X86,{0x64,0x8b,0x01},"fs",false,0},
        {Arch::X86,{0x65,0x87,0x01},"gs",false,0}
    };
    for(const auto& c:cases) {
        ZydisDisassembler decoder(c.arch); Instruction decoded;
        CHECK(decoder.ready() && decoder.decodeOne(c.bytes.data(),c.bytes.size(),0,decoded));
        CHECK(decoded.length==c.bytes.size());
        unsigned places=0;
        for(const auto& operand:decoded.typedOperands)if(operand.kind==OperandKind::Memory){
            ++places;CHECK(operand.segmentRegister==c.segment);
        }
        CHECK(places==1);
        DataFlowTypedResult result;DecompileOutputStatus status;
        if(decoded.mnemonic=="xchg")CHECK(TryCaptureLightweightExchange(decoded,{c.arch,c.arch==Arch::X64?DecompileABI::Win64:DecompileABI::X86Cdecl},result,status));
        else result=capture({decoded},c.arch);
        if(!result.model)continue;
        const auto& m=*result.model;CHECK(m.operations[0].converted==c.converted && m.operations[0].effectCount==c.effects);
        if(!c.converted)continue;
        unsigned reads=0;DataFlowTypedEvaluation effects;
        CHECK(EvaluateDataFlowTypedEffects(m,0,[](auto)->std::optional<uint64_t>{return 16;},
            [&](auto version,auto address,auto width)->std::optional<uint64_t>{
                CHECK(version==m.ir->blocks[0].operations[0].memoryInput && address==16 && width==64);++reads;return 3;
            },effects)==DataFlowEvaluationStatus::Ready);
        CHECK(effects.count==c.effects);
        if(decoded.mnemonic=="mov" && m.operations[0].effects[0].kind==DataFlowTypedEffect::Kind::Memory)
            CHECK(reads==0 && effects.effects[0].value==16 && effects.effects[0].address==16);
        else {CHECK(reads==1);
            if(decoded.mnemonic=="xchg")CHECK(effects.effects[0].value==16 && effects.effects[0].address==16 && effects.effects[1].value==3);
            else if(decoded.mnemonic=="add")CHECK(effects.effects[0].value==19);
            else if(decoded.mnemonic=="imul"){
                for(unsigned i=0;i<effects.count;++i)
                    CHECK(effects.effects[i].value==(m.ir->values[effects.effects[i].output-1].location.storage=="rax"?48:0));
            }
            else CHECK(effects.effects[0].value==3);
        }
        for(bool python:{false,true}){DecompResult rendered;CHECK(TryRenderDataFlowTyped(m,python,rendered,status));}
    }
    std::printf("Actual Zydis memory segment cases %zu\n",std::size(cases));
}
static void reviewMemoryModels() {
    unsigned cases=0;
    auto refuse=[&](const DataFlowTypedModel& bad){
        ++cases;for(bool python:{false,true}){DecompResult output;output.text="retained";DecompileOutputStatus status;
            CHECK(!TryRenderDataFlowTyped(bad,python,output,status) && status==DecompileOutputStatus::InvalidBinding && output.text=="retained");}
        unsigned calls=0;DataFlowTypedEvaluation result;result.count=2;result.effects[0].value=91;
        CHECK(EvaluateDataFlowTypedEffects(bad,0,[&](auto)->std::optional<uint64_t>{++calls;return 7;},
            [&](auto,auto,auto)->std::optional<uint64_t>{++calls;return 9;},result)==DataFlowEvaluationStatus::Refused);
        CHECK(calls==0 && result.count==2 && result.effects[0].value==91);
    };
    auto store=capture({instruction("mov",{mem("rcx",32,OperandAccess::Write),reg("eax",32,OperandAccess::Read)})});
    auto load=capture({instruction("mov",{reg("eax",32,OperandAccess::Write),mem("rcx",32,OperandAccess::Read)})});
    if(!store.model || !load.model)return;
    auto bad=*store.model;bad.operations[0].effects[1]=bad.operations[0].effects[0];bad.operations[0].effectCount=2;refuse(bad);
    bad=*load.model;for(const auto& expression:load.model->expressions)if(expression.kind==DataFlowTypedExpression::Kind::MemoryLoad){bad.expressions.push_back(expression);break;}refuse(bad);
    bad=*store.model;bad.operations[0].effects[0].destination=DescribeRegisterSlice("eax",32,Arch::X64);refuse(bad);
    for(const char* segment:{"fs","gs","unknown"}) {
        bad=*load.model;auto ir=std::make_shared<DecompileIRFunction>(*bad.ir);
        ir->blocks[0].operations[0].machine.operands[1].decoded.segmentRegister=segment;bad.ir=ir;refuse(bad);
    }
    std::printf("Review public memory model refusals %u\n",cases);
}
static DataFlowTypedResult boundaryModel(uint16_t bits,uint16_t addressBits,bool store) {
    const char* r=bits==8?"al":bits==16?"ax":bits==32?"eax":"rax";
    return capture({instruction("mov",store?
        std::vector<TypedOperand>{mem("rcx",bits,OperandAccess::Write,0,addressBits),reg(r,bits,OperandAccess::Read)}:
        std::vector<TypedOperand>{reg(r,bits,OperandAccess::Write),mem("rcx",bits,OperandAccess::Read,0,addressBits)})});
}
static void memoryBoundaryContract() {
    unsigned cases=0;
    for(uint16_t bits:{8,16,32,64})for(uint16_t aw:{16,32,64})for(bool store:{false,true}) {
        const auto captured=boundaryModel(bits,aw,store);if(!captured.model)continue;
        const auto& m=*captured.model;
        for(uint64_t address:{uint64_t{0},mask(aw)-(bits/8-1),mask(aw),uint64_t{0x100000010}}){
            ++cases;const auto effective=address&mask(aw);const bool valid=effective<=mask(aw)-(bits/8-1);
            unsigned calls=0;DataFlowTypedEvaluation out;out.count=2;out.effects[0].value=91;
            const auto state=EvaluateDataFlowTypedEffects(m,0,[&](auto id)->std::optional<uint64_t>{return m.ir->values[id-1].location.storage=="rcx"?address:0;},
                [&](auto,auto actual,auto width)->std::optional<uint64_t>{++calls;CHECK(actual==effective && width==bits);return 3;},out);
            CHECK(state==(valid?DataFlowEvaluationStatus::Ready:DataFlowEvaluationStatus::Unknown));
            CHECK(calls==unsigned(valid&&!store));
            if(!valid)CHECK(out.count==2 && out.effects[0].value==91);
        }
        for(bool python:{false,true}){
            DecompResult rendered;DecompileOutputStatus status;CHECK(TryRenderDataFlowTyped(m,python,rendered,status));
            const auto suffix=", "+std::to_string(aw)+(python?"":"ULL")+")";
            CHECK(rendered.text.find(suffix)!=std::string::npos);
        }
    }
    std::printf("Memory address-width boundary cases %u\n",cases);
}
static bool emitMemoryBoundaries(const char* path,bool python) {
    std::ofstream out(path);if(!out)return false;
    if(python)out<<R"PY(calls=0
class Unknown(Exception): pass
def access(bits,address,aw):
    global calls
    if aw not in (16,32,64) or not 0<=address<=(1<<aw)-bits//8: raise Unknown()
    calls+=1
    return 3
)PY";
    else out<<R"CPP(#include <stdint.h>
#include <stdio.h>
struct Unknown{};static unsigned calls;
static uint64_t access(unsigned bits,uint64_t address,unsigned aw){
 const uint64_t max=aw==64?UINT64_MAX:(1ULL<<aw)-1;
 if((aw!=16&&aw!=32&&aw!=64)||address>max-(bits/8-1))throw Unknown{};
 ++calls;return 3;}
)CPP";
    for(unsigned bits:{8,16,32,64}) {
        if(python)out<<"def load"<<bits<<"(v,a,aw):\n    assert v\n    return access("<<bits<<",a,aw)\ndef store"<<bits<<"(b,v,a,x,aw):\n    assert b and v and b!=v\n    access("<<bits<<",a,aw)\n";
        else out<<"static uint64_t load"<<bits<<"(uint64_t v,uint64_t a,unsigned aw){if(!v)throw 1;return access("<<bits<<",a,aw);}\nstatic void store"<<bits<<"(uint64_t b,uint64_t v,uint64_t a,uint64_t x,unsigned aw){if(!b||!v||b==v)throw 1;access("<<bits<<",a,aw);}\n";
    }
    unsigned function=0;
    for(uint16_t bits:{8,16,32,64})for(uint16_t aw:{16,32,64})for(bool store:{false,true}) {
        const auto captured=boundaryModel(bits,aw,store);if(!captured.model)return false;const auto& m=*captured.model;
        DecompResult rendered;DecompileOutputStatus status;if(!TryRenderDataFlowTyped(m,python,rendered,status))return false;
        out<<(python?"def f":"static void f")<<function++<<(python?"(address):\n":"(uint64_t address){\n");
        std::set<DecompileIRValueId> inputs;
        for(const auto& x:m.expressions)if(x.kind==DataFlowTypedExpression::Kind::Leaf && x.leaf==DataFlowLeafKind::Register)inputs.insert(x.value);
        for(auto id:inputs)out<<"    "<<(python?"":"uint64_t ")<<"v"<<id<<" = "<<(m.ir->values[id-1].location.storage=="rcx"?"address":"0")<<(python?"\n":";\n");
        std::istringstream lines(rendered.text);std::string line;while(std::getline(lines,line))out<<"    "<<line<<"\n";
        if(!python)out<<"}\n";
    }
    out<<(python?"functions=[":"static void(*functions[])(uint64_t)={");
    for(unsigned i=0;i<function;++i)out<<(i?",":"")<<"f"<<i;
    out<<(python?"]\ncases=[\n":"};\nstruct Case{unsigned f;uint64_t address;bool valid;};static const Case cases[]={\n");
    function=0;
    for(uint16_t bits:{8,16,32,64})for(uint16_t aw:{16,32,64})for(bool store:{false,true}){
        for(uint64_t address:{uint64_t{0},mask(aw)-(bits/8-1),mask(aw),uint64_t{0x100000010}}){
            const bool valid=(address&mask(aw))<=mask(aw)-(bits/8-1);
            out<<(python?"(":"{")<<function<<","<<hexnum(address,python)<<","<<(valid?"1":"0")<<(python?"),\n":"},\n");
        }++function;
    }
    if(python)out<<R"PY(]
for i,(f,address,valid) in enumerate(cases):
    calls=0
    try:
        functions[f](address)
        assert valid,i
    except Unknown: assert not valid,i
    assert calls==valid,(i,calls,valid)
print('Generated Python address-width boundary oracles PASS',len(cases))
)PY";
    else out<<R"CPP(};
int main(){for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i){const auto& c=cases[i];calls=0;
 try{functions[c.f](c.address);if(!c.valid)return 1;}catch(const Unknown&){if(c.valid)return 2;}
 if(calls!=unsigned(c.valid)){printf("FAIL boundary %u\n",i);return 3;}}
 printf("Generated C address-width boundary oracles PASS %zu\n",sizeof(cases)/sizeof(cases[0]));return 0;}
)CPP";
    return bool(out);
}
