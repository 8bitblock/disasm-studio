#include <set>
#include <sstream>
static void indented(std::ostream& out,const std::string& text,const std::string& indent){
    std::istringstream lines(text);std::string line;while(std::getline(lines,line))out<<indent<<line<<"\n";
}
static void initialInputs(std::ostream& out,const DataFlowTypedModel& model,bool python,const std::string& indent,bool predicate){
    std::set<DecompileIRValueId> reads,writes;
    for(const auto& expression:model.expressions)if(expression.value)reads.insert(expression.value);
    for(const auto& snapshot:model.snapshots)if(snapshot.value)reads.insert(snapshot.value);
    for(const auto& operation:model.operations){
        for(size_t i=0;i<operation.effectCount;++i)if(operation.effects[i].output)writes.insert(operation.effects[i].output);
        if(operation.call&&operation.call->resultRetained)writes.insert(operation.call->result);
        if(operation.consumer){if(operation.consumer->oldValue)reads.insert(operation.consumer->oldValue);if(operation.consumer->output)writes.insert(operation.consumer->output);}
    }
    for(auto id:reads)if(!writes.count(id)){
        const auto& location=model.ir->values[id-1].location.storage;
        const auto value=predicate?(location=="rcx"?"a":location=="rdx"?"b":"0"):
            (location=="rsp"||location=="esp"?"1048576":"0");
        out<<indent<<(python?"":"uint64_t ")<<"v"<<id<<" = "<<value<<(python?"":";")<<"\n";
    }
}
static void predicateOraclePrelude(std::ostream& out,bool python){
    if(python)out<<R"PY(
def mask(bits):
    return (1 << bits) - 1
def circuit(family, a, b, bits):
    result = 0
    subtract = family in (1, 2, 8, 9)
    if family in (7, 8): b = 1
    if family == 9: a, b = 0, a
    carry = subtract
    into_sign = False
    for bit in range(bits):
        av, bv = bool((a >> bit) & 1), bool((b >> bit) & 1)
        if 3 <= family <= 6:
            value = (av and bv) if family in (3, 4) else (av or bv) if family == 5 else (av != bv)
        else:
            operand = not bv if subtract else bv
            if bit == bits - 1: into_sign = carry
            value = av ^ operand ^ carry
            carry = (av and operand) or (av and carry) or (operand and carry)
        if value: result |= 1 << bit
    cf = (not carry if subtract else carry) if not 3 <= family <= 6 else False
    of = (into_sign != carry) if not 3 <= family <= 6 else False
    return result, cf, result == 0, bool(result >> (bits - 1)), of
def truths(f):
    _, c, z, s, o = f
    return (z, not z, not c and not z, not c, c, c or z, not z and s == o,
            s == o, s != o, z or s != o, s, not s, o, not o)
predicate_checks = 0
)PY";
    else out<<R"C(
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
static unsigned long long predicate_checks=0,call_checks=0;
static uint64_t mask(unsigned bits){return bits==64?UINT64_MAX:(1ULL<<bits)-1;}
static unsigned circuit(unsigned family,uint64_t a,uint64_t b,unsigned bits){
    uint64_t result=0;unsigned bit,carry,into_sign=0,subtract=family==1||family==2||family==8||family==9;
    if(family==7||family==8)b=1;if(family==9){b=a;a=0;}carry=subtract;
    for(bit=0;bit<bits;++bit){
        unsigned av=(unsigned)((a>>bit)&1),bv=(unsigned)((b>>bit)&1),value;
        if(family>=3&&family<=6)value=(family==3||family==4)?av&&bv:family==5?av||bv:av!=bv;
        else{unsigned operand=subtract?!bv:bv;if(bit==bits-1)into_sign=carry;
            value=av^operand^carry;carry=(av&&operand)||(av&&carry)||(operand&&carry);}
        if(value)result|=1ULL<<bit;
    }
    {unsigned c=family>=3&&family<=6?0:subtract?!carry:carry,z=result==0,s=(unsigned)(result>>(bits-1)),o=family>=3&&family<=6?0:into_sign!=carry;
     unsigned values[14]={z,!z,!c&&!z,!c,c,c||z,!z&&(s==o),s==o,s!=o,z||(s!=o),s,!s,o,!o},packed=0;
     for(bit=0;bit<14;++bit)if(values[bit])packed|=1u<<bit;return packed;}
}
)C";
}
static void emitPredicatePrograms(std::ostream& out,bool python){
    predicateOraclePrelude(out,python);
    for(unsigned bits:{8u,16u,32u,64u})for(unsigned family=0;family<10;++family)for(bool negate:{false,true}){
        auto fixture=predicateFixture(family,bits,true);auto model=*fixture.model;
        for(size_t i=1;i<model.operations.size();++i)model.operations[i].consumer->predicate.negate=negate;
        DecompResult fragment;DecompileOutputStatus status;
        if(!TryRenderDataFlowTyped(model,python,fragment,status))throw std::runtime_error("predicate emission refused");
        const auto name="pred_"+std::to_string(bits)+"_"+std::to_string(family)+"_"+std::to_string(negate);
        out<<(python?"def ":"static unsigned ")<<name<<(python?"(a, b):\n":"(uint64_t a, uint64_t b){\n");
        initialInputs(out,model,python,"    ",true);indented(out,fragment.text,"    ");
        out<<"    return ";size_t consumer=1;bool first=true;
        for(unsigned c=0;c<14;++c){if(!admittedCondition(family,c))continue;if(!first)out<<" | ";first=false;
            out<<"(p"<<consumer++<<" << "<<c<<")";}
        out<<(python?"\n":";\n}\n");
    }
    if(python)out<<R"PY(
def run_predicates():
    global predicate_checks
    for bits in (8, 16, 32, 64):
        for family in range(10):
            seed = 0x91F4A8B3C72D560E
            bounds = (0, 1, mask(bits), 1 << (bits-1), (1 << (bits-1))-1, 2)
            count = (256 if family >= 7 else 65536) if bits == 8 else 384
            direct = globals()[f'pred_{bits}_{family}_0']
            inverse = globals()[f'pred_{bits}_{family}_1']
            admitted = 0x3fc3 if family in (7, 8) else 0x3fff
            for sample in range(count):
                if bits == 8:
                    a, b = (sample if family >= 7 else sample >> 8), sample & 255
                elif sample < 36:
                    a, b = bounds[sample//6], bounds[sample%6]
                else:
                    values = []
                    for _ in range(2):
                        seed ^= (seed << 13) & mask(64); seed ^= seed >> 7; seed ^= (seed << 17) & mask(64)
                        values.append(seed & mask(bits))
                    a, b = values
                expected = sum(int(value) << bit for bit, value in enumerate(truths(circuit(family,a,b,bits)))) & admitted
                assert direct(a,b) == expected, ('direct',bits,family,a,b)
                assert inverse(a,b) == (expected ^ admitted), ('inverse',bits,family,a,b)
                predicate_checks += admitted.bit_count() * 2
)PY";
    else{
        out<<"static unsigned (*predicates[4][10][2])(uint64_t,uint64_t)={\n";
        for(unsigned bits:{8u,16u,32u,64u}){out<<"{";for(unsigned family=0;family<10;++family)out<<"{pred_"<<bits<<"_"<<family<<"_0,pred_"<<bits<<"_"<<family<<"_1},";out<<"},\n";}out<<"};\n";
        out<<R"C(
static void run_predicates(void){
    unsigned sizes[4]={8,16,32,64},wi,family;
    for(wi=0;wi<4;++wi)for(family=0;family<10;++family){
        unsigned bits=sizes[wi],admitted=(family==7||family==8)?0x3fc3:0x3fff;
        uint64_t seed=0x91F4A8B3C72D560EULL,bounds[6]={0,1,mask(bits),1ULL<<(bits-1),(1ULL<<(bits-1))-1,2};
        uint64_t count=bits==8?(family>=7?256:65536):384,sample;
        for(sample=0;sample<count;++sample){
            uint64_t a,b;unsigned expected;
            if(bits==8){a=family>=7?sample:sample>>8;b=sample&255;}
            else if(sample<36){a=bounds[sample/6];b=bounds[sample%6];}
            else{seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;a=seed&mask(bits);seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;b=seed&mask(bits);}
            expected=circuit(family,a,b,bits)&admitted;
            if(predicates[wi][family][0](a,b)!=expected||predicates[wi][family][1](a,b)!=(expected^admitted)){
                printf("predicate failure bits=%u family=%u sample=%llu\n",bits,family,(unsigned long long)sample);exit(1);}
            predicate_checks+=(family==7||family==8)?20:28;
        }
    }
}
)C";
    }
}
struct GeneratedExpectedCall { DataFlowCallTargetKind kind=DataFlowCallTargetKind::Direct;uint64_t target=0;std::vector<uint64_t> arguments; };
struct GeneratedCallFixture {
    ControlFlowGraph graph;DecompileTarget target{Arch::X64,DecompileABI::Win64};
    std::vector<GeneratedExpectedCall> expected;unsigned stackReads=0,loadReads=0;
    bool initialSource=false;
};
static std::vector<GeneratedCallFixture> generatedCallFixtures(){
    std::vector<GeneratedCallFixture> cases;
    for(auto abi:{DecompileABI::Win64,DecompileABI::SysV64}){
        const std::vector<const char*> registers=abi==DecompileABI::Win64?
            std::vector<const char*>{"rcx","rdx","r8","r9"}:std::vector<const char*>{"rdi","rsi","rdx","rcx","r8","r9"};
        for(size_t count=0;count<=registers.size()+1;++count){
            GeneratedCallFixture fixture;fixture.target.abi=abi;GeneratedExpectedCall expected;expected.target=0x8000+count;
            std::vector<Instruction> instructions;
            for(size_t i=0;i<(std::min)(count,registers.size());++i){
                instructions.push_back(ins("mov",{reg(registers[i],64,OperandAccess::Write),imm(11+i)}));expected.arguments.push_back(11+i);}
            if(count>registers.size())for(unsigned slot=0;slot<16;++slot){
                instructions.push_back(ins("mov",{mem("rsp",(abi==DecompileABI::Win64?32:0)+8*slot,slot%2?32:64),imm(101+slot)}));
                expected.arguments.push_back(101+slot);++fixture.stackReads;
            }
            instructions.push_back(call(expected.target));fixture.graph=graph(instructions);fixture.expected.push_back(expected);cases.push_back(fixture);
        }
    }
    for(unsigned pushes=0;pushes<=10;++pushes){
        GeneratedCallFixture fixture;fixture.target={Arch::X86,DecompileABI::X86Cdecl};std::vector<Instruction> instructions;
        for(unsigned i=0;i<pushes;++i)instructions.push_back(ins("push",{imm(20+i,32)}));
        instructions.push_back(call(0));fixture.graph=graph(instructions);GeneratedExpectedCall expected;
        for(unsigned i=0;i<(std::min)(pushes,8u);++i)expected.arguments.push_back(20+pushes-1-i);
        fixture.expected.push_back(expected);cases.push_back(fixture);
    }
    {
        GeneratedCallFixture fixture;fixture.graph=graph({call(0),ins("mov",{reg("rcx",64,OperandAccess::Write),reg("rax",64)}),call(7)});
        fixture.expected={{DataFlowCallTargetKind::Direct,0,{}},{DataFlowCallTargetKind::Direct,7,{0xA000}}};cases.push_back(fixture);
    }
    {
        GeneratedCallFixture fixture;auto dynamic=ins("call",{reg("rax",64)});dynamic.isCall=true;dynamic.flow={FlowKind::IndirectCall};
        fixture.graph=graph({ins("mov",{reg("rax",64,OperandAccess::Write),imm(0x4321)}),dynamic});
        fixture.expected={{DataFlowCallTargetKind::Indirect,0x4321,{}}};cases.push_back(fixture);
    }
    {
        GeneratedCallFixture fixture;auto imported=ins("call",{mem("",0x100080,64,OperandAccess::Read)});imported.isCall=true;imported.flow={FlowKind::IndirectCall};
        fixture.graph=graph({imported});fixture.expected={{DataFlowCallTargetKind::ImportSlot,0x100080,{}}};cases.push_back(fixture);
    }
    {
        GeneratedCallFixture fixture;fixture.target={Arch::X86,DecompileABI::X86Cdecl};fixture.initialSource=true;fixture.loadReads=1;
        auto source=mem("esp",64,32,OperandAccess::Read);source.addressWidthBits=32;
        auto overwritten=mem("eax",0,32,OperandAccess::Write);overwritten.addressWidthBits=32;
        fixture.graph=graph({ins("mov",{reg("eax",32,OperandAccess::Write),imm(0x100040,32)}),
            ins("push",{source}),ins("mov",{overwritten,imm(99,32)}),call(0)});
        fixture.expected={{DataFlowCallTargetKind::Direct,0,{17}}};cases.push_back(fixture);
    }
    return cases;
}
static void callOraclePrelude(std::ostream& out,bool python){
    if(python)out<<R"PY(
memory = bytearray(4096)
stack_reads = load_reads = call_cursor = call_events = argument_checks = 0
def store_value(address,value,bits):
    offset=address-1048576
    assert 0 <= offset <= 4096-bits//8
    memory[offset:offset+bits//8]=(value&mask(bits)).to_bytes(bits//8,'little')
def read_value(address,bits):
    offset=address-1048576
    assert 0 <= offset <= 4096-bits//8
    return int.from_bytes(memory[offset:offset+bits//8],'little')
def store32(before,after,address,value,address_bits): store_value(address,value,32)
def store64(before,after,address,value,address_bits): store_value(address,value,64)
def load32(version,address,address_bits):
    global load_reads
    load_reads+=1
    return read_value(address,32)
def load64(version,address,address_bits):
    global load_reads
    load_reads+=1
    return read_value(address,64)
def stack_snapshot(identity,version,root,generation,offset,bits):
    global stack_reads
    stack_reads+=1
    return read_value((1048576+offset)&mask(64),bits)
)PY";
    else out<<R"C(
static unsigned char memory[4096];
static unsigned stack_reads,load_reads,call_cursor;static unsigned long long call_events,argument_checks;
static void store_value(uint64_t address,uint64_t value,unsigned bits){unsigned i;uint64_t offset=address-1048576;
    if(address<1048576||offset>4096-bits/8)exit(2);for(i=0;i<bits/8;++i)memory[offset+i]=(unsigned char)(value>>(8*i));}
static uint64_t read_value(uint64_t address,unsigned bits){unsigned i;uint64_t value=0,offset=address-1048576;
    if(address<1048576||offset>4096-bits/8)exit(2);for(i=0;i<bits/8;++i)value|=(uint64_t)memory[offset+i]<<(8*i);return value;}
static void store32(uint64_t before,uint64_t after,uint64_t address,uint64_t value,uint64_t address_bits){store_value(address,value,32);}
static void store64(uint64_t before,uint64_t after,uint64_t address,uint64_t value,uint64_t address_bits){store_value(address,value,64);}
static uint64_t load32(uint64_t version,uint64_t address,uint64_t address_bits){++load_reads;return read_value(address,32);}
static uint64_t load64(uint64_t version,uint64_t address,uint64_t address_bits){++load_reads;return read_value(address,64);}
static uint64_t stack_snapshot(uint64_t identity,uint64_t version,uint64_t root,uint64_t generation,uint64_t offset,uint64_t bits){++stack_reads;return read_value(1048576+offset,(unsigned)bits);}
)C";
}
static void emitCallPrograms(std::ostream& out,bool python){
    callOraclePrelude(out,python);auto cases=generatedCallFixtures();
    for(size_t ci=0;ci<cases.size();++ci){
        const auto& fixture=cases[ci];DataFlowTypedResult captured;DecompileOutputStatus status;
        if(!TryAnalyzeDataFlowTyped(fixture.graph,fixture.target,captured,status,{}, {},
            [](uint64_t address){return address==0x100080?std::string("external_import"):std::string();}))throw std::runtime_error("call oracle capture refused");
        const auto& model=*captured.model;DecompResult fragment;
        if(!TryRenderDataFlowTyped(model,python,fragment,status))throw std::runtime_error("call oracle render refused");
        if(python)out<<"def calls_"<<ci<<"():\n    global memory, stack_reads, load_reads, call_cursor, call_events, argument_checks\n";
        size_t ordinal=0;
        for(size_t oi=0;oi<model.operations.size();++oi)if(model.operations[oi].call){
            if(ordinal>=fixture.expected.size())throw std::runtime_error("extra call event");
            const auto& event=*model.operations[oi].call;const auto& expected=fixture.expected[ordinal];
            const bool indirect=event.kind==DataFlowCallTargetKind::Indirect;
            const auto name=std::string(event.kind==DataFlowCallTargetKind::Direct?"call_direct_":event.kind==DataFlowCallTargetKind::ImportSlot?"call_import_":indirect?"call_indirect_":"call_unknown_")+std::to_string(oi);
            if(!python)out<<"#define "<<name<<" calls_"<<ci<<"_"<<name<<"\n";
            out<<(python?"    def ":"static uint64_t ")<<name<<"(";
            const size_t count=expected.arguments.size()+(indirect?1:0);
            for(size_t i=0;i<count;++i){if(i)out<<", ";out<<(python?"":"uint64_t ")<<"a"<<i;}
            if(!python&&!count)out<<"void";out<<(python?"):\n":"){\n");
            const std::string indent=python?"        ":"    ";
            if(python)out<<indent<<"global call_cursor, call_events, argument_checks\n";
            std::string check="call_cursor == "+std::to_string(ordinal)+" && "+std::to_string(unsigned(event.kind))+" == "+std::to_string(unsigned(expected.kind));
            check+=" && "+(indirect?std::string("a0"):std::to_string(event.target))+" == "+std::to_string(expected.target);
            for(size_t i=0;i<expected.arguments.size();++i)check+=" && a"+std::to_string(i+(indirect?1:0))+" == "+std::to_string(expected.arguments[i]);
            if(python){size_t at;while((at=check.find("&&"))!=std::string::npos)check.replace(at,2,"and");out<<indent<<"assert "<<check<<", ('call', "<<ci<<", "<<ordinal<<")\n";}
            else out<<indent<<"if (!("<<check<<")){printf(\"call failure case "<<ci<<" event "<<ordinal<<"\\n\");exit(1);}\n";
            out<<indent<<"call_cursor += 1"<<(python?"":";")<<"\n"<<indent<<"call_events += 1"<<(python?"":";")<<"\n";
            out<<indent<<"argument_checks += "<<expected.arguments.size()<<(python?"":";")<<"\n";
            out<<indent<<"return "<<(0xA000+ordinal)<<(python?"\n":";\n}\n");++ordinal;
        }
        if(ordinal!=fixture.expected.size())throw std::runtime_error("missing call event");
        if(!python)out<<"static void calls_"<<ci<<"(void){\n";
        out<<"    call_cursor = 0"<<(python?"":";")<<"\n    stack_reads = 0"<<(python?"":";")<<"\n    load_reads = 0"<<(python?"":";")<<"\n";
        if(python)out<<"    memory = bytearray(4096)\n";else out<<"    {unsigned i;for(i=0;i<4096;++i)memory[i]=0;}\n";
        if(fixture.initialSource)out<<"    store_value(1048640,17,32)"<<(python?"":";")<<"\n";
        initialInputs(out,model,python,"    ",false);indented(out,fragment.text,"    ");
        const auto check="call_cursor == "+std::to_string(fixture.expected.size())+(python?" and ":" && ")+"stack_reads == "+std::to_string(fixture.stackReads)+(python?" and ":" && ")+"load_reads == "+std::to_string(fixture.loadReads);
        out<<"    "<<(python?"assert ":"if (!(")<<check<<(python?"\n":"))exit(3);\n}\n");
        if(!python)for(size_t oi=0;oi<model.operations.size();++oi)if(model.operations[oi].call){const auto kind=model.operations[oi].call->kind;
            out<<"#undef "<<(kind==DataFlowCallTargetKind::Direct?"call_direct_":kind==DataFlowCallTargetKind::ImportSlot?"call_import_":kind==DataFlowCallTargetKind::Indirect?"call_indirect_":"call_unknown_")<<oi<<"\n";}
    }
    out<<(python?"def run_calls():\n":"static void run_calls(void){\n");
    for(size_t ci=0;ci<cases.size();++ci)out<<"    calls_"<<ci<<"()"<<(python?"":";")<<"\n";
    if(!python)out<<"}\n";
}
static void emitConsumerPrograms(std::ostream& out,bool python) {
    if(python)out<<"consumer_checks = 0\nrecovered_consumer_checks = 0\ndef load16(version,address,address_bits):\n    global load_reads\n    load_reads += 1\n    return read_value(address,16)\ndef store8(before,after,address,value,address_bits): store_value(address,value,8)\n";
    else out<<"static unsigned consumer_checks=0,recovered_consumer_checks=0;\nstatic uint64_t load16(uint64_t v,uint64_t a,uint64_t bits){++load_reads;return read_value(a,16);}\nstatic void store8(uint64_t b,uint64_t n,uint64_t a,uint64_t v,uint64_t bits){store_value(a,v,8);}\n";
    size_t index=0;
    for(unsigned kind=0;kind<3;++kind)for(unsigned bits:{8u,16u,32u,64u})for(bool high:{false,true})for(bool chosen:{false,true}) {
        if((kind==0 && bits!=8)||(kind!=0 && (bits==8||high)))continue;
        const char* destination=bits==8?(high?"ah":"al"):bits==16?"ax":bits==32?"eax":"rax";
        const char* sourceName=bits==16?"bx":bits==32?"ebx":"rbx";
        const uint64_t old=0xabcdef0123456789ull,source=0x1122334455667788ull;
        std::vector<Instruction> instructions={ins("mov",{reg("rax",64,OperandAccess::Write),imm(old)}),
            ins("mov",{reg("rbx",64,OperandAccess::Write),imm(source)}),
            ins("mov",{reg("rcx",64,OperandAccess::Write),imm(3)}),
            ins("mov",{reg("rdx",64,OperandAccess::Write),imm(chosen?3:4)}),
            ins("cmp",{reg("rcx",64),reg("rdx",64)})};
        instructions.push_back(kind==0?ins("sete",{reg(destination,8,OperandAccess::Write)}):
            ins("cmove",{reg(destination,static_cast<uint16_t>(bits),OperandAccess::Write),
                kind==2?mem("rsp",64,static_cast<uint16_t>(bits),OperandAccess::Read):reg(sourceName,static_cast<uint16_t>(bits))}));
        auto captured=capture(graph(instructions));DecompResult fragment;DecompileOutputStatus status;
        if(!TryRenderDataFlowTyped(*captured.model,python,fragment,status))throw std::runtime_error("consumer render refused");
        const auto& consumer=*captured.model->operations.back().consumer;
        // The expected result comes from independently replacing destination bytes.
        uint64_t expected=old;
        if(kind==0 || chosen) {
            for(unsigned byte=0;byte<bits/8;++byte) {
                const unsigned shift=8*(byte+(high?1:0));
                const auto value=kind==0?uint64_t(chosen):(source>>(8*byte))&255;
                expected=(expected&~(uint64_t{255}<<shift))|(value<<shift);
            }
        }
        if(bits==32)expected&=0xffffffffull;
        out<<(python?"def consumer_":"static void consumer_")<<index<<(python?"():\n    global load_reads, consumer_checks, recovered_consumer_checks\n":"(void){\n");
        out<<"    load_reads = 0"<<(python?"\n":";\n")<<"    store_value(1048640,"<<source<<(python?",64)\n":"ULL,64);\n");
        initialInputs(out,*captured.model,python,"    ",false);indented(out,fragment.text,"    ");
        out<<"    "<<(python?"assert ":"if (!(");
        if(kind!=2) {
            if(!consumer.bindingKnown||!consumer.output)throw std::runtime_error("known consumer lost output");
            out<<"v"<<consumer.output<<" == "<<expected<<(python?" and ":"ULL && ");
        } else if(consumer.bindingKnown||consumer.output)throw std::runtime_error("memory CMOV fabricated normalized output");
        out<<"load_reads == "<<(kind==2?1:0)<<(python?"\n":"))exit(4);\n");
        out<<"    "<<(kind==2?"recovered_consumer_checks":"consumer_checks")<<" += 1"<<(python?"\n":";\n}\n");++index;
    }
    out<<(python?"def run_consumers():\n":"static void run_consumers(void){\n");
    for(size_t i=0;i<index;++i)out<<"    consumer_"<<i<<"()"<<(python?"\n":";\n");
    if(!python)out<<"}\n";
}
static void emitOracles(const char* path,bool python){
    std::ofstream out(path,std::ios::binary);if(!out)throw std::runtime_error("cannot create oracle");
    emitPredicatePrograms(out,python);emitCallPrograms(out,python);emitConsumerPrograms(out,python);
    if(python)out<<"run_calls()\nrun_consumers()\nrun_predicates()\nprint('Generated predicate checks', predicate_checks, 'call events', call_events, 'argument checks', argument_checks, 'consumer checks', consumer_checks, 'recovered access checks', recovered_consumer_checks)\n";
    else out<<"int main(void){run_calls();run_consumers();run_predicates();printf(\"Generated predicate checks %llu call events %llu argument checks %llu consumer checks %u recovered access checks %u\\n\",predicate_checks,call_events,argument_checks,consumer_checks,recovered_consumer_checks);return 0;}\n";
}
