// Independent byte-addressed oracle. Expected behavior is calculated from the
// fixture instruction, never from typed expression/effect records or C text.
struct ByteEvent {
    bool write=false; uint64_t address=0,value=0; unsigned bits=0;
    friend bool operator==(const ByteEvent&,const ByteEvent&)=default;
};
struct ByteState {
    std::array<uint64_t,4> regs{}; // rax, rcx, rdx, rsp
    std::array<uint8_t,96> bytes{};
    std::vector<ByteEvent> events;
};
static size_t byteRegister(const std::string& name) {
    if(name=="rax")return 0;if(name=="rcx")return 1;if(name=="rdx")return 2;if(name=="rsp")return 3;
    CHECK(false);return 0;
}
static uint64_t byteRead(ByteState& s,uint64_t address,unsigned bits) {
    CHECK(address+bits/8<=s.bytes.size());uint64_t value=0;
    if(address+bits/8>s.bytes.size())return 0;
    for(unsigned i=0;i<bits/8;++i)value|=uint64_t(s.bytes[size_t(address)+i])<<(8*i);
    s.events.push_back({false,address,value,bits});return value;
}
static void byteWrite(ByteState& s,uint64_t address,unsigned bits,uint64_t value) {
    CHECK(address+bits/8<=s.bytes.size());if(address+bits/8>s.bytes.size())return;
    value&=mask(bits);s.events.push_back({true,address,value,bits});
    for(unsigned i=0;i<bits/8;++i)s.bytes[size_t(address)+i]=uint8_t(value>>(8*i));
}
static void byteAssign(ByteState& s,unsigned bits,uint64_t value) {
    s.regs[0]=bits<32?(s.regs[0]&~mask(bits))|(value&mask(bits)):value&mask(bits);
}
static ByteState byteInitial(unsigned mode,uint64_t value,unsigned seed) {
    ByteState s;s.regs={mode==3?8:value,mode==5?0x100000014ULL:3,5,16};
    for(size_t i=0;i<s.bytes.size();++i)s.bytes[i]=uint8_t(i*37+seed*19);
    return s;
}
static ByteState byteExpected(unsigned mode,unsigned bits,ByteState s) {
    switch(mode) {
    case 0:byteAssign(s,bits,byteRead(s,0,bits));break;
    case 1:byteWrite(s,0,bits,s.regs[0]);break;
    case 2:{const auto old=byteRead(s,0,bits);byteWrite(s,0,bits,old+s.regs[0]);break;}
    case 3:{const auto address=s.regs[0]+1,prior=s.regs[0],loaded=byteRead(s,address,bits);
        byteWrite(s,address,bits,prior);byteAssign(s,bits,loaded);break;}
    case 4:byteWrite(s,8,bits,s.regs[0]);byteAssign(s,bits,byteRead(s,9,bits));break;
    case 5:byteAssign(s,bits,byteRead(s,(s.regs[1]+s.regs[2]*2-7)&UINT32_MAX,bits));break;
    case 6:byteWrite(s,24,bits,s.regs[0]);s.regs[3]-=16;byteAssign(s,bits,byteRead(s,24,bits));break;
    default:CHECK(false);
    }
    return s;
}
static DataFlowTypedResult byteModel(unsigned mode,uint16_t bits) {
    const char* a=bits==8?"al":bits==16?"ax":bits==32?"eax":"rax";
    const auto load=[&](TypedOperand m){return instruction("mov",{reg(a,bits,OperandAccess::Write),m});};
    const auto store=[&](TypedOperand m){return instruction("mov",{m,reg(a,bits,OperandAccess::Read)});};
    switch(mode) {
    case 0:return capture({load(mem("rcx",bits,OperandAccess::Read,-3))});
    case 1:return capture({store(mem("rcx",bits,OperandAccess::Write,-3))});
    case 2:return capture({instruction("add",{mem("rcx",bits,OperandAccess::ReadWrite,-3),reg(a,bits,OperandAccess::Read)})});
    case 3:{auto i=instruction("xchg",{reg(a,bits,OperandAccess::ReadWrite),mem("rax",bits,OperandAccess::ReadWrite,1)});
        i.operands=std::string(a)+", [rax+1]";DataFlowTypedResult r;DecompileOutputStatus status;
        CHECK(TryCaptureLightweightExchange(i,{Arch::X64,DecompileABI::Win64},r,status));return r;}
    case 4:return capture({store(mem("rcx",bits,OperandAccess::Write,5)),load(mem("rcx",bits,OperandAccess::Read,6))});
    case 5:{auto m=mem("rcx",bits,OperandAccess::Read,-7,32);m.indexRegister="rdx";m.scale=2;return capture({load(m)});}
    case 6:return capture({store(mem("rsp",bits,OperandAccess::Write,8)),instruction("sub",{reg("rsp",64,OperandAccess::ReadWrite),imm(16)}),load(mem("rsp",bits,OperandAccess::Read,24))});
    default:CHECK(false);return {};
    }
}
static const std::array<uint64_t,6> byteValues={0,1,0x80,0x80000000,0xFEDCBA9876543210ULL,UINT64_MAX};
static void byteMemoryCorpus() {
    unsigned cases=0;
    for(unsigned mode=0;mode<7;++mode)for(uint16_t bits:{8,16,32,64}) {
        const auto captured=byteModel(mode,bits);if(!captured.model)continue;const auto&m=*captured.model;
        for(const auto& op:m.operations)CHECK(op.converted);
        for(const auto value:byteValues)for(unsigned seed:{0,1,13}) {
            auto actual=byteInitial(mode,value,seed);const auto initial=actual;
            const auto expected=byteExpected(mode,bits,initial);std::map<DecompileIRValueId,uint64_t> published;
            for(size_t index=0;index<m.operations.size();++index) {
                DataFlowTypedEvaluation result;
                const auto status=EvaluateDataFlowTypedEffects(m,index,[&](auto id)->std::optional<uint64_t>{
                    if(const auto found=published.find(id);found!=published.end())return found->second;
                    const auto& entry=m.ir->values[id-1];
                    CHECK(entry.kind==DecompileIRValueKind::Phi && entry.phiInputs.size()==1 &&
                          entry.phiInputs[0].externalEntry && entry.phiInputs[0].blockIndex==0);
                    if(entry.phiInputs.size()==1) {
                        const auto incoming=entry.phiInputs[0].value;
                        CHECK(incoming && incoming<=m.ir->values.size());
                        if(incoming && incoming<=m.ir->values.size())CHECK(m.ir->values[incoming-1].kind==DecompileIRValueKind::Undefined &&
                            m.ir->values[incoming-1].location.storage==entry.location.storage);
                    }
                    return initial.regs[byteRegister(entry.location.storage)];
                },[&](auto version,auto address,auto width)->std::optional<uint64_t>{
                    CHECK(version==m.ir->blocks[0].operations[index].memoryInput);return byteRead(actual,address,width);
                },result);
                CHECK(status==DataFlowEvaluationStatus::Ready);
                if(status!=DataFlowEvaluationStatus::Ready)continue;
                for(unsigned i=0;i<result.count;++i) {
                    const auto&e=result.effects[i];
                    if(e.kind==DataFlowTypedEffect::Kind::Memory)byteWrite(actual,e.address,e.widthBits,e.value);
                    else {published[e.output]=e.value;actual.regs[byteRegister(m.ir->values[e.output-1].location.storage)]=e.value;}
                }
            }
            CHECK(actual.regs==expected.regs && actual.bytes==expected.bytes && actual.events==expected.events);++cases;
        }
    }
    CHECK(cases==504);std::printf("Byte-memory and access-order oracles %u\n",cases);
}
static bool emitByteMemory(const char* path,bool python) {
    std::ofstream out(path);if(!out)return false;
    if(python)out<<R"PY(M=[]
events=[]
def load(bits,version,address,aw):
    assert version and aw in (16,32,64) and 0<=address<=min(len(M)-bits//8,(1<<aw)-bits//8)
    value=sum(M[address+i]<<(8*i) for i in range(bits//8))
    events.append((0,address,value,bits))
    return value
def store(bits,before,after,address,value,aw):
    assert before and after and before!=after and aw in (16,32,64) and 0<=address<=min(len(M)-bits//8,(1<<aw)-bits//8)
    value&=(1<<bits)-1
    events.append((1,address,value,bits))
    for i in range(bits//8): M[address+i]=(value>>(8*i))&255
)PY";
    else out<<R"CPP(#include <stdint.h>
#include <stdio.h>
#include <array>
#include <vector>
#include <stdexcept>
struct Event{unsigned write;uint64_t address,value;unsigned bits;friend bool operator==(const Event&,const Event&)=default;};
static std::array<uint8_t,96> M;static std::vector<Event> events;
static bool span(unsigned bits,uint64_t address,unsigned aw){
 return (aw==16||aw==32||aw==64)&&address<=(aw==64?UINT64_MAX:(1ULL<<aw)-1)-(bits/8-1);}
static uint64_t load(unsigned bits,uint64_t version,uint64_t address,unsigned aw){
 if(!version||!span(bits,address,aw)||address>M.size()-bits/8)throw std::runtime_error("invalid read");
 uint64_t v=0;for(unsigned i=0;i<bits/8;++i)v|=uint64_t(M[size_t(address)+i])<<(8*i);
 events.push_back({0,address,v,bits});return v;}
static void store(unsigned bits,uint64_t before,uint64_t after,uint64_t address,uint64_t value,unsigned aw){
 if(!before||!after||before==after||!span(bits,address,aw)||address>M.size()-bits/8)throw std::runtime_error("invalid write");
 if(bits<64)value&=(1ULL<<bits)-1;
 events.push_back({1,address,value,bits});for(unsigned i=0;i<bits/8;++i)M[size_t(address)+i]=uint8_t(value>>(8*i));}
)CPP";
    for(unsigned bits:{8,16,32,64}) {
        if(python)out<<"def load"<<bits<<"(v,a,aw): return load("<<bits<<",v,a,aw)\ndef store"<<bits<<"(b,v,a,x,aw): store("<<bits<<",b,v,a,x,aw)\n";
        else out<<"static uint64_t load"<<bits<<"(uint64_t v,uint64_t a,unsigned aw){return load("<<bits<<",v,a,aw);}\nstatic void store"<<bits<<"(uint64_t b,uint64_t v,uint64_t a,uint64_t x,unsigned aw){store("<<bits<<",b,v,a,x,aw);}\n";
    }
    unsigned function=0;
    for(unsigned mode=0;mode<7;++mode)for(uint16_t bits:{8,16,32,64}) {
        const auto captured=byteModel(mode,bits);if(!captured.model)return false;const auto&m=*captured.model;
        DecompResult rendered;DecompileOutputStatus status;if(!TryRenderDataFlowTyped(m,python,rendered,status))return false;
        if(python)out<<"def f"<<function<<"(r):\n";else out<<"static std::array<uint64_t,4> f"<<function<<"(std::array<uint64_t,4> r){\n";
        std::set<DecompileIRValueId> outputs,inputs;std::array<std::string,4> last={"r[0]","r[1]","r[2]","r[3]"};
        for(const auto&op:m.operations){CHECK(op.converted);for(unsigned i=0;i<op.effectCount;++i)if(op.effects[i].kind==DataFlowTypedEffect::Kind::Register){
            const auto id=op.effects[i].output;outputs.insert(id);last[byteRegister(m.ir->values[id-1].location.storage)]="v"+std::to_string(id);}}
        for(const auto&x:m.expressions)if(x.kind==DataFlowTypedExpression::Kind::Leaf && x.leaf==DataFlowLeafKind::Register && !outputs.count(x.value))inputs.insert(x.value);
        for(auto id:inputs)out<<"    "<<(python?"":"uint64_t ")<<"v"<<id<<" = r["<<byteRegister(m.ir->values[id-1].location.storage)<<"]"<<(python?"\n":";\n");
        std::istringstream lines(rendered.text);std::string line;while(std::getline(lines,line))out<<"    "<<line<<"\n";
        out<<"    return "<<(python?"(":"{");for(unsigned i=0;i<4;++i)out<<(i?",":"")<<last[i];out<<(python?")\n":"};\n}\n");++function;
    }
    if(python)out<<"functions=[";else out<<"static std::array<uint64_t,4>(*functions[])(std::array<uint64_t,4>)={";
    for(unsigned i=0;i<function;++i)out<<(i?",":"")<<"f"<<i;out<<(python?"]\ncases=[\n":"};\nstruct Case{unsigned function;std::array<uint64_t,4> in,out;std::array<uint8_t,96> before,after;std::vector<Event> events;};\nstatic const Case cases[]={\n");
    function=0;
    const auto numbers=[&](const auto& values){out<<(python?"[":"{");bool first=true;for(auto v:values){out<<(first?"":",")<<hexnum(v,python);first=false;}out<<(python?"]":"}");};
    for(unsigned mode=0;mode<7;++mode)for(uint16_t bits:{8,16,32,64}) {
        for(auto value:byteValues)for(unsigned seed:{0,1,13}) {
            const auto before=byteInitial(mode,value,seed),after=byteExpected(mode,bits,before);
            out<<(python?"(":"{")<<function<<",";numbers(before.regs);out<<",";numbers(after.regs);out<<",";numbers(before.bytes);out<<",";numbers(after.bytes);out<<","<<(python?"[":"{");
            bool first=true;for(const auto&e:after.events){out<<(first?"":",")<<(python?"(":"{")<<unsigned(e.write)<<","<<hexnum(e.address,python)<<","<<hexnum(e.value,python)<<","<<e.bits<<(python?")":"}");first=false;}
            out<<(python?"]),\n":"}},\n");
        }
        ++function;
    }
    if(python)out<<R"PY(]
for index,(f,initial,expected,before,after,wanted) in enumerate(cases):
    M=before.copy();events=[]
    actual=functions[f](initial)
    assert tuple(expected)==actual and M==after and events==wanted,(index,f,actual,expected,events,wanted)
print('Generated Python byte-memory and access-order oracles PASS',len(cases))
)PY";
    else out<<R"CPP(};
int main(){for(unsigned i=0;i<std::size(cases);++i){const auto&c=cases[i];M=c.before;events.clear();
 const auto actual=functions[c.function](c.in);if(actual!=c.out||M!=c.after||events!=c.events){printf("FAIL byte row %u function %u\n",i,c.function);return 1;}}
 printf("Generated C byte-memory and access-order oracles PASS %zu\n",std::size(cases));return 0;}
)CPP";
    return bool(out);
}
