struct Golden { unsigned arch,bits,kind,source; uint64_t a,h,c,m; bool trap; uint64_t oa,oh; };
#include "dataflow_memory_oracles.inc"
static DataFlowTypedResult pairModel(const Golden& g) {
    const char* names[]={"mul","imul","div","idiv"};
    const char* src=g.source==0?(g.bits==8?"cl":g.bits==16?"cx":g.bits==32?"ecx":"rcx"):
        g.source==1?(g.bits==8?"al":g.bits==16?"ax":g.bits==32?"eax":"rax"):
        g.source==2?(g.bits==8?"dl":g.bits==16?"dx":g.bits==32?"edx":"rdx"):"ah";
    auto instruction=pairInstruction(names[g.kind],uint16_t(g.bits),src);
    if(g.source==4) {
        instruction.typedOperands={mem(g.arch==64?"rcx":"ecx",uint16_t(g.bits),OperandAccess::Read,0,uint16_t(g.arch))};
        instruction.operands="[rcx]";
    }
    return capture({instruction},g.arch==64?Arch::X64:Arch::X86);
}
static bool accumulator(const std::string& s){return s=="rax"||s=="eax";}
static bool highRegister(const std::string& s){return s=="rdx"||s=="edx";}
static bool countRegister(const std::string& s){return s=="rcx"||s=="ecx";}
static void pairCorpus() {
    size_t n=0,traps=0;
    for(size_t start=0;start<std::size(golden);start+=48) {
        auto captured=pairModel(golden[start]);
        if(!captured.model)continue;
        const auto& model=*captured.model;
        CHECK(model.operations[0].converted);
        CHECK(model.operations[0].recoveredExpression && !model.operations[0].machineEffectsKnown);
        for(size_t j=start;j<start+48;++j) {
            const auto& g=golden[j];std::set<DecompileIRValueId> observed;unsigned reads=0;
            DataFlowTypedEvaluation out;out.count=2;out.effects[0].value=0x1234;
            const auto status=EvaluateDataFlowTypedEffects(model,0,[&](auto id)->std::optional<uint64_t>{
                CHECK(observed.insert(id).second);
                const auto& s=model.ir->values[id-1].location.storage;
                return accumulator(s)?g.a:highRegister(s)?g.h:countRegister(s)?(g.source==4?16:g.c):std::optional<uint64_t>{};
            },[&](auto version,auto address,auto width)->std::optional<uint64_t>{
                ++reads;CHECK(version==model.ir->blocks[0].operations[0].memoryInput && address==16 && width==g.bits);return g.m;
            },out);
            CHECK(reads==(g.source==4?1:0));
            if(g.trap){++traps;CHECK(status==DataFlowEvaluationStatus::Trap && out.count==2 && out.effects[0].value==0x1234);}
            else {
                if(status!=DataFlowEvaluationStatus::Ready)std::printf("pair unavailable %u/%u/%u/%u row%zu status%d\n",g.arch,g.bits,g.kind,g.source,j,int(status));
                CHECK(status==DataFlowEvaluationStatus::Ready && out.count==(g.bits==8?1:2));
                for(unsigned e=0;e<out.count && status==DataFlowEvaluationStatus::Ready;++e) {
                    const auto& effect=out.effects[e];const auto expected=accumulator(model.ir->values[effect.output-1].location.storage)?g.oa:g.oh;
                    if(effect.value!=expected)std::printf("pair wrong row%zu output%u got%llx want%llx\n",j,e,effect.value,expected);
                    CHECK(effect.value==expected);
                }
            }
            ++n;
        }
        for(bool python:{false,true}) {
            DecompResult out;DecompileOutputStatus status;
            CHECK(TryRenderDataFlowTyped(model,python,out,status));
            for(const auto& token:out.tokenRanges){CHECK(token.origins.size()==1 && token.origins[0].va==0 && token.origins[0].valid);
                CHECK(token.values.size()==1 && out.text.substr(token.byteOffset,token.byteLength)=="v"+std::to_string(token.values[0].irValue));}
        }
    }
    std::printf("Pair big-integer oracles %zu (%zu traps)\n",n,traps);
}
static std::string hexnum(uint64_t n,bool python){std::ostringstream s;s<<"0x"<<std::hex<<n;if(!python)s<<"ULL";return s.str();}
static bool emitPairs(const char* path,bool python) {
    std::ofstream out(path);if(!out)return false;
    if(python) out<<R"PY(MASK=(1<<64)-1
M=0
reads=0
class Trap(Exception): pass
def readmem(bits,version,address,aw):
    global reads
    assert version!=0 and address==16 and aw in (16,32,64) and address<=(1<<aw)-bits//8
    reads+=1
    return M&((1<<bits)-1)
def pair(bits,kind,hi,lo,src):
    mask=(1<<bits)-1
    def signed(x,width): return x-(1<<width) if x>>(width-1) else x
    lo&=mask;hi&=mask;src&=mask
    if kind<2:
        value=(signed(lo,bits)*signed(src,bits) if kind else lo*src)&((1<<(bits*2))-1)
        return value&mask,value>>bits
    if src==0: raise Trap()
    value=(hi<<bits)|lo
    if kind==2: q,r=divmod(value,src)
    else:
        value=signed(value,bits*2); divisor=signed(src,bits)
        q=abs(value)//abs(divisor)
        if (value<0)!=(divisor<0): q=-q
        r=value-q*divisor
        if q<-(1<<(bits-1)) or q>=(1<<(bits-1)): raise Trap()
    if kind==2 and q>mask: raise Trap()
    return q&mask,r&mask
)PY";
    else out<<R"CPP(#include <stdint.h>
#include <stdio.h>
#include <intrin.h>
struct Trap{};
static uint64_t M;static unsigned reads;
static uint64_t mask(unsigned n){return n==64?UINT64_MAX:(1ULL<<n)-1;}
static uint64_t readmem(unsigned bits,uint64_t version,uint64_t address,unsigned aw){if(!version||address!=16||(aw!=16&&aw!=32&&aw!=64)||address>mask(aw)-(bits/8-1))throw 1;++reads;return M&mask(bits);}
struct Pair{uint64_t low,high;};
static Pair pair(unsigned bits,unsigned kind,uint64_t hi,uint64_t lo,uint64_t src){
 const auto m=mask(bits);lo&=m;hi&=m;src&=m;
 if(kind<2){uint64_t h=0,l=bits==64?_umul128(lo,src,&h):lo*src;if(bits!=64){h=l>>bits;l&=m;}
  if(kind){if(lo>>(bits-1))h-=src;if(src>>(bits-1))h-=lo;}return{l,h&m};}
 if(!src)throw Trap{};
 bool neg=false,remneg=false;uint64_t divisor=src;
 if(kind==3){remneg=(hi>>(bits-1))!=0;neg=remneg!=((src>>(bits-1))!=0);
  if(remneg){lo=(0-lo)&m;hi=(~hi+(lo==0))&m;}if(src>>(bits-1))divisor=(0-src)&m;}
 if(hi>=divisor)throw Trap{};
 uint64_t q,r;
 if(bits==64)q=_udiv128(hi,lo,divisor,&r);else{auto dividend=(hi<<bits)|lo;q=dividend/divisor;r=dividend%divisor;}
 if(kind==3){const uint64_t bound=1ULL<<(bits-1);if(q>(neg?bound:bound-1))throw Trap{};if(neg)q=(0-q)&m;if(remneg)r=(0-r)&m;}
 return{q,r};
}
)CPP";
    for(unsigned bits:{8,16,32,64}) {
        if(python)out<<"def load"<<bits<<"(version,address,aw): return readmem("<<bits<<",version,address,aw)\n";
        else out<<"static uint64_t load"<<bits<<"(uint64_t version,uint64_t address,unsigned aw){return readmem("<<bits<<",version,address,aw);}\n";
        for(unsigned kind=0;kind<4;++kind)for(unsigned part=0;part<2;++part){
            const auto name=std::string(kind%2?"s":"u")+(kind<2?(part?"mulhi":"mullo"):(part?"rem":"div"))+std::to_string(bits);
            if(python)out<<"def "<<name<<"("<<(kind<2?"lo,src":"hi,lo,src")<<"): return pair("<<bits<<","<<kind<<","<<(kind<2?"0":"hi")<<",lo,src)["<<part<<"]\n";
            else out<<"static uint64_t "<<name<<"("<<(kind<2?"uint64_t lo,uint64_t src":"uint64_t hi,uint64_t lo,uint64_t src")<<"){return pair("<<bits<<","<<kind<<","<<(kind<2?"0":"hi")<<",lo,src)."<<(part?"high":"low")<<";}\n";
        }
    }
    for(size_t start=0;start<std::size(golden);start+=48){
        auto captured=pairModel(golden[start]);if(!captured.model)return false;
        const auto&m=*captured.model;DecompResult rendered;DecompileOutputStatus status;
        if(!TryRenderDataFlowTyped(m,python,rendered,status))return false;
        const auto index=start/48;
        if(python)out<<"def f"<<index<<"(a,h,c):\n";
        else out<<"static Pair f"<<index<<"(uint64_t a,uint64_t h,uint64_t c){\n";
        std::set<DecompileIRValueId> input;
        for(const auto&x:m.expressions)if(x.kind==DataFlowTypedExpression::Kind::Leaf && x.leaf==DataFlowLeafKind::Register)input.insert(x.value);
        for(auto id:input){const auto&s=m.ir->values[id-1].location.storage;
            out<<"    "<<(python?"":"uint64_t ")<<"v"<<id<<" = "<<(accumulator(s)?"a":highRegister(s)?"h":golden[start].source==4?"16":"c")<<(python?"\n":";\n");}
        std::istringstream lines(rendered.text);std::string line;while(std::getline(lines,line))out<<"    "<<line<<"\n";
        std::string a="a",h="h";for(unsigned i=0;i<m.operations[0].effectCount;++i){const auto&e=m.operations[0].effects[i];
            (accumulator(m.ir->values[e.output-1].location.storage)?a:h)="v"+std::to_string(e.output);}
        if(golden[start].bits==8)h="h & "+hexnum(mask(golden[start].arch),python);
        out<<"    return "<<(python?"(":"{")<<a<<", "<<h<<(python?")\n":"};\n}\n");
    }
    if(python){out<<"functions=[";for(size_t n=0;n<std::size(golden)/48;++n)out<<(n?",":"")<<"f"<<n;out<<"]\ncases=[\n";}
    else {out<<"static Pair(*functions[])(uint64_t,uint64_t,uint64_t)={";for(size_t n=0;n<std::size(golden)/48;++n)out<<(n?",":"")<<"f"<<n;out<<"};\nstruct Case{uint64_t a,h,c,m,oa,oh;unsigned trap,mem;};\nstatic const Case cases[]={\n";}
    for(const auto&g:golden)out<<(python?"(":"{")<<hexnum(g.a,python)<<","<<hexnum(g.h,python)<<","<<hexnum(g.c,python)<<","<<hexnum(g.m,python)<<","<<hexnum(g.oa,python)<<","<<hexnum(g.oh,python)<<","<<unsigned(g.trap)<<","<<(g.source==4?1:0)<<(python?"),\n":"},\n");
    if(python)out<<R"PY(]
for i,(a,h,c,m,oa,oh,trap,mem) in enumerate(cases):
    M=m;reads=0
    try:
        actual=functions[i//48](a,h,c)
        assert not trap and actual==(oa,oh),(i,actual,oa,oh)
    except Trap:
        assert trap,i
    assert reads==mem,(i,reads,mem)
print('Generated Python pair oracles PASS',len(cases))
)PY";
    else out<<R"CPP(};
int main(){for(unsigned i=0;i<sizeof(cases)/sizeof(cases[0]);++i){const auto& c=cases[i];M=c.m;reads=0;
 try{const auto actual=functions[i/48](c.a,c.h,c.c);if(c.trap||actual.low!=c.oa||actual.high!=c.oh){printf("FAIL row%u\n",i);return 1;}}
 catch(const Trap&){if(!c.trap){printf("unexpected trap %u\n",i);return 1;}}
 if(reads!=c.mem){printf("read count %u\n",i);return 1;}}
 printf("Generated C pair oracles PASS %zu\n",sizeof(cases)/sizeof(cases[0]));return 0;}
)CPP";
    return bool(out);
}
