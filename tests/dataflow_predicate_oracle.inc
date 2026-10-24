// Test-owned bit circuit. Expected flags are obtained from carry propagation
// and sign-bit carries, not the producer's result/rhs formulas or rendered text.
struct MachineFlags { uint64_t result=0; bool cf=false,zf=false,sf=false,of=false; };
static uint64_t bitMaskFor(unsigned bits){return bits==64?UINT64_MAX:(uint64_t{1}<<bits)-1;}
static MachineFlags bitCircuit(unsigned family,uint64_t a,uint64_t b,unsigned bits){
    MachineFlags out;bool carry=false,intoSign=false;
    const bool subtract=family==1||family==2||family==8||family==9;
    if(family==7||family==8)b=1;
    if(family==9){b=a;a=0;}
    carry=subtract;
    for(unsigned bit=0;bit<bits;++bit){
        const bool av=(a>>bit)&1,bv=(b>>bit)&1;bool value=false;
        if(family>=3&&family<=6){
            value=family==3||family==4 ? av&&bv : family==5 ? av||bv : av!=bv;
        }else{
            const bool operand=subtract?!bv:bv;
            if(bit==bits-1)intoSign=carry;
            value=av!=operand!=carry;
            carry=(av&&operand)||(av&&carry)||(operand&&carry);
        }
        if(value)out.result|=uint64_t{1}<<bit;
    }
    out.zf=out.result==0;out.sf=(out.result>>(bits-1))!=0;
    if(!(family>=3&&family<=6)){out.cf=subtract?!carry:carry;out.of=intoSign!=carry;}
    return out;
}
static bool truth(unsigned condition,const MachineFlags& f){
    switch(condition){
    case 0:return f.zf;case 1:return !f.zf;case 2:return !f.cf&&!f.zf;case 3:return !f.cf;
    case 4:return f.cf;case 5:return f.cf||f.zf;case 6:return !f.zf&&(f.sf==f.of);
    case 7:return f.sf==f.of;case 8:return f.sf!=f.of;case 9:return f.zf||(f.sf!=f.of);
    case 10:return f.sf;case 11:return !f.sf;case 12:return f.of;case 13:return !f.of;
    default:throw std::runtime_error("unknown oracle condition");}
}
static const char* conditions[]={"e","ne","a","ae","b","be","g","ge","l","le","s","ns","o","no","p","np"};
static const char* families[]={"add","sub","cmp","test","and","or","xor","inc","dec","neg"};
static DataFlowTypedResult predicateFixture(unsigned family,unsigned bits,bool generated=false){
    const char* left=bits==8?"cl":bits==16?"cx":bits==32?"ecx":"rcx";
    const char* right=bits==8?"dl":bits==16?"dx":bits==32?"edx":"rdx";
    std::vector<TypedOperand> operands{reg(left,static_cast<uint16_t>(bits),family==2||family==3?OperandAccess::Read:OperandAccess::ReadWrite)};
    if(family<7)operands.push_back(reg(right,static_cast<uint16_t>(bits)));
    std::vector<Instruction> instructions{ins(families[family],operands)};
    for(unsigned c=0;c<16;++c){
        if(generated&&(c>=14||((family==7||family==8)&&c>=2&&c<=5)))continue;
        const auto name=std::string("set")+conditions[c];instructions.push_back(ins(name.c_str(),{reg("r10b",8,OperandAccess::Write)}));
    }
    return capture(graph(instructions));
}
static bool admittedCondition(unsigned family,unsigned condition){
    if(condition>=14)return false;
    return (family!=7&&family!=8)||(condition!=2&&condition!=3&&condition!=4&&condition!=5);
}
static uint64_t predicateOracles=0,unknownPredicateChecks=0;
static void exhaustivePredicateOracles(){
    for(unsigned bits:{8u,16u,32u,64u})for(unsigned family=0;family<10;++family){
        auto fixture=predicateFixture(family,bits);const auto& model=*fixture.model;
        CHECK(model.flagProducers.size()==1);
        const auto& producer=model.flagProducers[0];
        const uint64_t count=bits==8?(family>=7?256:65536):384;
        uint64_t seed=0x91F4A8B3C72D560Eull;
        for(uint64_t sample=0;sample<count;++sample){
            auto next=[&]{seed^=seed<<13;seed^=seed>>7;seed^=seed<<17;return seed;};
            const uint64_t boundaries[]={0,1,bitMaskFor(bits),uint64_t{1}<<(bits-1),(uint64_t{1}<<(bits-1))-1,2};
            const auto a=bits==8?(family>=7?sample:sample>>8):(sample<36?boundaries[sample/6]:next()&bitMaskFor(bits));
            const auto b=bits==8?(sample&255):(sample<36?boundaries[sample%6]:next()&bitMaskFor(bits));
            const auto expected=bitCircuit(family,a,b,bits);
            for(unsigned condition=0;condition<16;++condition){
                bool value=true;
                const auto state=EvaluateDataFlowPredicate(model,condition+1,[&](DataFlowExpressionId id)->std::optional<uint64_t>{
                    if(id==producer.left)return a;if(id==producer.right)return b;if(id==producer.result)return expected.result;return std::nullopt;
                },value);
                if(admittedCondition(family,condition)){
                    CHECK(state==DataFlowEvaluationStatus::Ready && value==truth(condition,expected));++predicateOracles;
                }else{CHECK(state==DataFlowEvaluationStatus::Unknown);++unknownPredicateChecks;}
            }
        }
        // Negation is a semantic predicate property; it must invert every
        // admitted truth value without changing required flag provenance.
        auto inverted=model;
        for(size_t i=1;i<inverted.operations.size();++i)inverted.operations[i].consumer->predicate.negate=true;
        const auto expected=bitCircuit(family,0x81,0x7f,bits);
        for(unsigned condition=0;condition<14;++condition){
            bool value=false;
            const auto state=EvaluateDataFlowPredicate(inverted,condition+1,[&](DataFlowExpressionId id)->std::optional<uint64_t>{
                if(id==producer.left)return 0x81;if(id==producer.right)return 0x7f;if(id==producer.result)return expected.result;return std::nullopt;
            },value);
            if(admittedCondition(family,condition)){CHECK(state==DataFlowEvaluationStatus::Ready && value!=truth(condition,expected));++predicateOracles;}
        }
    }
    std::printf("Predicate bit-circuit checks %llu; explicit unknown checks %llu\n",
        static_cast<unsigned long long>(predicateOracles),static_cast<unsigned long long>(unknownPredicateChecks));
}
