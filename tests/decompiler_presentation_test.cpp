#include "Core/DecompilePresentation.h"
#include "Core/DataFlowPresentation.h"
#include "Core/DecompileOutputWriter.h"
#include "Disasm/ZydisDisassembler.h"

#ifdef _WIN64
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#endif

#include <algorithm>
#include <cstdio>
#include <fstream>
#include <functional>
#include <cstring>
#include <sstream>
#include <set>
#include <unordered_map>

using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (0)

static TypedOperand reg(const char* name, unsigned width, OperandAccess access = OperandAccess::Read) {
    TypedOperand out; out.kind = OperandKind::Register; out.registerName = name; out.widthBits = static_cast<uint16_t>(width); out.access = access; return out;
}
static TypedOperand imm(uint64_t value, unsigned width = 32, bool sign = false) {
    TypedOperand out; out.kind = OperandKind::Immediate; out.immediate = value; out.widthBits = static_cast<uint16_t>(width); out.access = OperandAccess::Read; out.immediateSigned = sign; return out;
}
static TypedOperand addressOperand(const char* base, const char* index, int scale, int64_t displacement, unsigned addressWidth=64) {
    TypedOperand out; out.kind=OperandKind::Memory; out.baseRegister=base; out.indexRegister=index;
    out.scale=scale; out.displacement=displacement; out.displacementValid=true; out.addressWidthBits=static_cast<uint16_t>(addressWidth);
    return out;
}
static Instruction instruction(uint64_t at, const char* mnemonic, std::vector<TypedOperand> operands = {}) {
    Instruction out; out.address = at; out.length = 4; out.mnemonic = mnemonic; out.typedOperands = std::move(operands);
    if (out.mnemonic == "ret") { out.isRet = true; out.isBranch = true; out.flow.kind = FlowKind::Return; out.registersRead = {"rsp"}; out.registersWritten = {"rsp"}; }
    return out;
}
static Instruction jump(uint64_t at, const char* mnemonic, uint64_t target) {
    auto out = instruction(at, mnemonic, {imm(target, 64)});
    out.isBranch = true; out.flow.kind = out.mnemonic == "jmp" ? FlowKind::UnconditionalBranch : FlowKind::ConditionalBranch;
    out.flow.directTargetValid = true; out.flow.directTarget = target; return out;
}
struct Decoder : IDisassembler {
    std::unordered_map<uint64_t, Instruction> instructions;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "fixture"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t at, Instruction& out) override {
        const auto found = instructions.find(at); if (found == instructions.end()) return false; out = found->second; return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static ControlFlowGraph graph(const std::vector<Instruction>& instructions, size_t maxInstructions=2000) {
    Decoder decoder; uint64_t last = 0;
    for (const auto& value : instructions) { decoder.instructions[value.address] = value; last = (std::max)(last, value.address + value.length); }
    const uint64_t first = instructions.front().address;
    std::vector<uint8_t> bytes(static_cast<size_t>(last - first));
    return BuildCFG(bytes.data(), bytes.size(), first, decoder,maxInstructions);
}
static DecompileOptions options(const std::string& name, const std::string& result = "uint64_t", bool arguments = true) {
    DecompileOptions out; out.representation = DecompileRepresentationLevel::Low; out.target = {Arch::X64, DecompileABI::Win64};
    auto prototype = std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype(result + " " + name + (arguments ? "(uint64_t input, uint64_t count)" : "(void)"), *prototype));
    out.prototype = std::move(prototype); return out;
}
static bool containsOrigin(const std::vector<SourceOrigin>& origins, uint64_t va) {
    return std::any_of(origins.begin(), origins.end(), [&](const auto& origin) { return origin.valid && origin.va == va; });
}

// Strict admission remains an independently tested contract. A product result
// may now retain the broader typed model after this builder declines a graph;
// that must not erase the original strict refusal or invent display ownership.
static void checkStrictRefusal(const ControlFlowGraph& cfg, const DecompileOptions& opt,
                               const DecompResult& result) {
    const auto ir = BuildNormalizedDecompilerIR(cfg, opt.target);
    std::string reason;
    CHECK(!BuildDecompilePresentation(cfg, ir, opt, reason) && !reason.empty());
    CHECK(!result.presentation && !result.text.empty());
    if (result.generalPresentation) {
        CHECK(opt.representation == DecompileRepresentationLevel::Mid ||
              opt.representation == DecompileRepresentationLevel::High);
        CHECK(result.outputTokensOwned && result.normalizedIR && result.presentationBindings);
        CHECK(result.presentationFallbackReason.empty());
        DecompileOutputStatus status;
        CHECK(ValidateDataFlowGeneralPresentation(*result.generalPresentation, status));
        const auto python = DecompileToPython(result);
        CHECK(!python.presentation && python.generalPresentation == result.generalPresentation &&
              python.normalizedIR == result.normalizedIR && python.outputTokensOwned);
        for (const auto* output : {&result, &python}) {
            CHECK(output->lineVA.size() == output->lineOrigins.size() &&
                  output->lineOrigins.size() == output->lineOriginSets.size());
            for (const auto& token : output->tokenRanges) {
                CHECK(token.byteOffset <= output->text.size() &&
                      token.byteLength <= output->text.size() - token.byteOffset);
                for (const auto& binding : token.values)
                    if (binding.irValue) CHECK(binding.valueId && binding.valueId <= output->values.size());
            }
        }
    } else {
        CHECK(!result.presentationFallbackReason.empty());
        CHECK(!DecompileToPython(result).generalPresentation);
    }
}

static uint64_t arithmeticRight(uint64_t value, unsigned width, uint64_t count) {
    const uint64_t mask = width == 64 ? UINT64_MAX : UINT32_MAX;
    value &= mask; count &= width - 1;
    // Independent bit-by-bit machine oracle, without signed C++ shifts or the
    // emitter's sign-fill formula.
    for (uint64_t i = 0; i < count; ++i) value = (value >> 1) | (value & (uint64_t{1} << (width - 1)));
    return value;
}
struct CorpusCase {
    std::string name;
    DecompResult output;
    std::function<uint64_t(uint64_t,uint64_t)> expected;
};
static bool writeHighOrder(std::ostream& output,bool python,bool standalone);
// Bit-array oracle: slice extraction/insertion deliberately do not reuse the
// renderer's shift-and-mask expression. Shifts execute one machine bit step.
static uint64_t lowBits(uint64_t value, unsigned width) {
    uint64_t result = 0;
    for (unsigned i=0;i<width;++i) if ((value >> i) & 1) result |= uint64_t{1} << i;
    return result;
}
static uint64_t sliceBits(uint64_t value, unsigned offset, unsigned width) {
    uint64_t result = 0;
    for (unsigned i=0;i<width;++i) if ((value >> (i+offset)) & 1) result |= uint64_t{1} << i;
    return result;
}
static uint64_t insertBits(uint64_t old, uint64_t value, unsigned offset, unsigned width) {
    for (unsigned i=0;i<width;++i) {
        const auto bit=uint64_t{1} << (i+offset);
        old = ((value >> i) & 1) ? old | bit : old & ~bit;
    }
    return old;
}
static uint64_t narrowOperation(const std::string& operation, uint64_t x, uint64_t y, unsigned width) {
    x=lowBits(x,width); y=lowBits(y,width);
    if(operation=="mov") return y;
    if(operation=="add") return lowBits(x+y,width);
    if(operation=="sub") return lowBits(x-y,width);
    if(operation=="and") return x&y;
    if(operation=="or") return x|y;
    if(operation=="xor") return x^y;
    if(operation=="not") return lowBits(~x,width);
    if(operation=="neg") return lowBits(0-x,width);
    for(unsigned i=0;i<(y%32);++i) {
        if(operation=="shl") x=lowBits(x*2,width);
        else {
            const bool negative=((x>>(width-1))&1)!=0;
            x/=2;
            if(operation=="sar" && negative) x|=uint64_t{1}<<(width-1);
        }
    }
    return x;
}
static uint64_t extendedBits(uint64_t value, unsigned sourceWidth, unsigned targetWidth, bool sign) {
    value=lowBits(value,sourceWidth);
    if(sign && ((value>>(sourceWidth-1))&1))
        for(unsigned i=sourceWidth;i<targetWidth;++i) value|=uint64_t{1}<<i;
    return value;
}
struct NativeSliceCase {
    const char* name;
    std::vector<uint8_t> bytes;
    std::function<uint64_t(uint64_t,uint64_t)> expected;
};
// Independent ripple-carry bit oracle. Scale is repeated addition, so neither
// native C++ overflow nor the emitter's multiply/mask expression supplies proof.
static uint64_t addressSum(uint64_t base, uint64_t index, unsigned scale, int64_t displacement, unsigned width) {
    auto add=[](uint64_t x,uint64_t y) {
        uint64_t result=0; unsigned carry=0;
        for(unsigned bit=0;bit<64;++bit) {
            const unsigned total=unsigned((x>>bit)&1)+unsigned((y>>bit)&1)+carry;
            if(total&1) result|=uint64_t{1}<<bit;
            carry=total>=2;
        }
        return result;
    };
    for(unsigned i=0;i<scale;++i) base=add(base,index);
    return lowBits(add(base,static_cast<uint64_t>(displacement)),width);
}
static std::vector<NativeSliceCase> nativeAddressCases() {
    return {
        {"native_address64",{0x48,0x8D,0x44,0x91,0xF0,0xC3},[](auto x,auto y){return addressSum(x,y,4,-16,64);}},
        {"native_address32",{0x8D,0x44,0xD1,0x7F,0xC3},[](auto x,auto y){return addressSum(x,y,8,127,32);}},
        {"native_address_same",{0x48,0x8D,0x04,0x49,0xC3},[](auto x,auto){return addressSum(x,x,2,0,64);}},
        {"native_address_update",{0x48,0x8D,0x4C,0x51,0xFF,0x48,0x89,0xC8,0xC3},[](auto x,auto y){return addressSum(x,y,2,-1,64);}},
    };
}
static void appendAddressCorpus(std::vector<CorpusCase>& cases) {
    for(unsigned width:{32u,64u}) for(unsigned scale:{1u,2u,4u,8u})
        for(int64_t displacement:{int64_t{0},int64_t{-1},int64_t{INT32_MIN},int64_t{INT32_MAX},INT64_MIN}) {
            const auto name="address_"+std::to_string(width)+"_"+std::to_string(scale)+"_"+std::to_string(cases.size());
            const auto cfg=graph({instruction(0,"lea",{reg(width==64?"rax":"eax",width,OperandAccess::Write),addressOperand("rcx","rdx",scale,displacement)}),instruction(4,"ret")});
            cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto y){return addressSum(x,y,scale,displacement,width);}});
        }
    for(unsigned form=0;form<3;++form) for(unsigned width:{32u,64u}) {
        const auto name="address_terms_"+std::to_string(form)+"_"+std::to_string(width);
        const auto cfg=graph({instruction(0,"lea",{reg(width==64?"rcx":"ecx",width,OperandAccess::Write),
            addressOperand(form==1?"":"rcx",form==0?"":"rcx",form==0?0:2,-8)}),
            instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(8,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto){return addressSum(form==1?0:x,form==0?0:x,2,-8,width);}});
    }
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());
    for(const auto& item:nativeAddressCases()) {
        const auto cfg=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        cases.push_back({item.name,DecompileWithMap(cfg,options(item.name)),item.expected});
    }
    for(const auto& item:cases) {
        if(!item.output.presentation)std::printf("Rejected %s: %s\n",item.name.c_str(),item.output.presentationFallbackReason.c_str());
        CHECK(item.output.presentation);
    }
}
static std::vector<NativeSliceCase> nativeSliceCases() {
    return {
        {"native_low_copy",{0x48,0x89,0xC8,0x88,0xD0,0xC3},[](auto x,auto y){return insertBits(x,y,0,8);}},
        {"native_high_copy",{0x48,0x89,0xC8,0x88,0xD4,0xC3},[](auto x,auto y){return insertBits(x,y,8,8);}},
        {"native_word_copy",{0x48,0x89,0xC8,0x66,0x89,0xD0,0xC3},[](auto x,auto y){return insertBits(x,y,0,16);}},
        {"native_high_add",{0x48,0x89,0xC8,0x00,0xD4,0xC3},[](auto x,auto y){return insertBits(x,narrowOperation("add",sliceBits(x,8,8),y,8),8,8);}},
        {"native_high_shift",{0x48,0x89,0xC8,0x48,0x89,0xD1,0xD2,0xE4,0xC3},[](auto x,auto y){return insertBits(x,narrowOperation("shl",sliceBits(x,8,8),y,8),8,8);}},
        {"native_high_sar",{0x48,0x89,0xC8,0x48,0x89,0xD1,0xD2,0xFC,0xC3},[](auto x,auto y){return insertBits(x,narrowOperation("sar",sliceBits(x,8,8),y,8),8,8);}},
        {"native_word_shift",{0x48,0x89,0xC8,0x48,0x89,0xD1,0x66,0xD3,0xE0,0xC3},[](auto x,auto y){return insertBits(x,narrowOperation("shl",x,y,16),0,16);}},
        {"native_word_sar",{0x48,0x89,0xC8,0x48,0x89,0xD1,0x66,0xD3,0xF8,0xC3},[](auto x,auto y){return insertBits(x,narrowOperation("sar",x,y,16),0,16);}},
        {"native_high_movsx",{0x48,0x89,0xC8,0x0F,0xBE,0xC4,0xC3},[](auto x,auto){return extendedBits(sliceBits(x,8,8),8,32,true);}},
        {"native_wide_movsx",{0x48,0x0F,0xBE,0xC2,0xC3},[](auto,auto y){return extendedBits(y,8,64,true);}},
        {"native_high_movzx",{0x0F,0xB6,0xC6,0xC3},[](auto,auto y){return sliceBits(y,8,8);}},
    };
}
static void appendSliceCorpus(std::vector<CorpusCase>& cases) {
    for(unsigned kind=0;kind<3;++kind) for(const char* op:{"mov","add","sub","and","or","xor","not","neg","shl","shr","sar"}) {
        const unsigned width=kind==2?16:8, offset=kind==1?8:0;
        const char* destination=kind==0?"al":kind==1?"ah":"ax";
        const bool unary=std::string(op)=="not"||std::string(op)=="neg";
        const bool shift=std::string(op)=="shl"||std::string(op)=="shr"||std::string(op)=="sar";
        std::vector<Instruction> sequence={instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)})};
        if(shift) sequence.push_back(instruction(4,"mov",{reg("rcx",64,OperandAccess::Write),reg("rdx",64)}));
        std::vector<TypedOperand> operands={reg(destination,width,std::string(op)=="mov"?OperandAccess::Write:OperandAccess::ReadWrite)};
        if(!unary) operands.push_back(shift?reg("cl",8):reg(width==8?"dl":"dx",width));
        sequence.push_back(instruction(sequence.size()*4,op,std::move(operands)));
        sequence.push_back(instruction(sequence.size()*4,"ret"));
        const auto name=std::string("slice_")+destination+"_"+op;
        const std::string operation=op;
        cases.push_back({name,DecompileWithMap(graph(sequence),options(name)),[width,offset,operation](auto x,auto y){return insertBits(x,narrowOperation(operation,sliceBits(x,offset,width),y,width),offset,width);}});
    }
    for(unsigned width:{32u,64u}) for(unsigned kind:{0u,1u,2u,3u}) for(bool sign:{false,true}) {
        const unsigned sourceWidth=kind<2?8:kind==2?16:32, offset=kind==1?8:0;
        if(sourceWidth>=width || (!sign && sourceWidth==32) || (width==64 && offset)) continue;
        const char* source=kind==0?"dl":kind==1?"dh":kind==2?"dx":"edx";
        const auto name=std::string(sign?"extend_signed_":"extend_unsigned_")+source+std::to_string(width);
        auto cfg=graph({instruction(0,sign?"movsx":"movzx",{reg(width==64?"rax":"eax",width,OperandAccess::Write),reg(source,sourceWidth)}),instruction(4,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[width,sourceWidth,offset,sign](auto,auto y){return extendedBits(sliceBits(y,offset,sourceWidth),sourceWidth,width,sign);}});
    }
    // Full definitions after partial writes must still zero the upper storage.
    const auto chain=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"mov",{reg("ah",8,OperandAccess::Write),reg("dl",8)}),
        instruction(8,"mov",{reg("al",8,OperandAccess::Write),reg("dh",8)}),
        instruction(12,"mov",{reg("eax",32,OperandAccess::Write),reg("eax",32)}),instruction(16,"ret")});
    cases.push_back({"slice_chain",DecompileWithMap(chain,options("slice_chain")),[](auto x,auto y){return lowBits(insertBits(insertBits(x,y,8,8),sliceBits(y,8,8),0,8),32);}});
    for(unsigned width:{8u,16u}) {
        const auto name=std::string("extended_register_")+std::to_string(width);
        const auto cfg=graph({instruction(0,"mov",{reg("r8",64,OperandAccess::Write),reg("rcx",64)}),
            instruction(4,"mov",{reg(width==8?"r8b":"r8w",width,OperandAccess::Write),reg(width==8?"dl":"dx",width)}),
            instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg("r8",64)}),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[width](auto x,auto y){return insertBits(x,y,0,width);}});
    }
    const auto entryPartial=graph({instruction(0,"mov",{reg("ch",8,OperandAccess::Write),reg("dl",8)}),
        instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(8,"ret")});
    cases.push_back({"partial_entry",DecompileWithMap(entryPartial,options("partial_entry")),[](auto x,auto y){return insertBits(x,y,8,8);}});
    for(const char* branch:{"jb","jl","je"}) {
        const auto cfg=graph({instruction(0,"cmp",{reg("ch",8),reg("dl",8)}),jump(4,branch,16),
            instruction(8,"mov",{reg("eax",32,OperandAccess::Write),imm(11)}),jump(12,"jmp",20),
            instruction(16,"mov",{reg("eax",32,OperandAccess::Write),imm(22)}),instruction(20,"ret")});
        const auto name=std::string("slice_compare_")+branch, condition=std::string(branch);
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[condition](auto x,auto y){
            x=sliceBits(x,8,8);y=lowBits(y,8);
            const bool less=(x>=128)!=(y>=128)?x>=128:x<y;
            return (condition=="jb"?x<y:condition=="jl"?less:x==y)?uint64_t{22}:uint64_t{11};}});
    }
    ZydisDisassembler decoder(Arch::X64); CHECK(decoder.ready());
    for(const auto& item:nativeSliceCases()) {
        const auto cfg=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        cases.push_back({item.name,DecompileWithMap(cfg,options(item.name)),item.expected});
    }
    for(const auto& item:cases) {
        if(!item.output.presentation) std::printf("Rejected %s: %s\n",item.name.c_str(),item.output.presentationFallbackReason.c_str());
        CHECK(item.output.presentation);
    }
}

// Independent binary long multiplication with ripple-carry addition. No native
// multiply or emitter expression is used to calculate the expected low product.
static uint64_t multiplyBits(uint64_t x, uint64_t y, unsigned width) {
    uint64_t result=0;
    for(unsigned digit=0;digit<width;++digit) if((y>>digit)&1) {
        unsigned carry=0;
        for(unsigned bit=digit;bit<width;++bit) {
            const unsigned sum=unsigned((result>>bit)&1)+unsigned((x>>(bit-digit))&1)+carry;
            const uint64_t mask=uint64_t{1}<<bit;
            result=(sum&1)?result|mask:result&~mask;
            carry=sum>=2;
        }
    }
    return result;
}
static std::vector<NativeSliceCase> nativeMultiplyCases() {
    return {
        {"native_imul64",{0x48,0x89,0xC8,0x48,0x0F,0xAF,0xC2,0xC3},[](auto x,auto y){return multiplyBits(x,y,64);}},
        {"native_imul32",{0x48,0x89,0xC8,0x0F,0xAF,0xC2,0xC3},[](auto x,auto y){return multiplyBits(x,y,32);}},
        {"native_imul16",{0x48,0x89,0xC8,0x66,0x0F,0xAF,0xC2,0xC3},[](auto x,auto y){return insertBits(x,multiplyBits(x,y,16),0,16);}},
        {"native_imul_signed8_64",{0x48,0x6B,0xC1,0xFF,0xC3},[](auto x,auto){return multiplyBits(x,UINT64_MAX,64);}},
        {"native_imul_signed8_32",{0x6B,0xC1,0x80,0xC3},[](auto x,auto){return multiplyBits(x,UINT64_MAX-127,32);}},
        {"native_imul_signed8_16",{0x48,0x89,0xC8,0x66,0x6B,0xC2,0x80,0xC3},[](auto x,auto y){return insertBits(x,multiplyBits(y,UINT64_MAX-127,16),0,16);}},
        {"native_imul_signed32",{0x48,0x69,0xC1,0x00,0x00,0x00,0x80,0xC3},[](auto x,auto){return multiplyBits(x,0xFFFFFFFF80000000ULL,64);}},
        {"native_imul_imm16",{0x48,0x89,0xC8,0x66,0x69,0xC2,0x34,0x12,0xC3},[](auto x,auto y){return insertBits(x,multiplyBits(y,0x1234,16),0,16);}},
        {"native_imul_self",{0x48,0x0F,0xAF,0xC9,0x48,0x89,0xC8,0xC3},[](auto x,auto){return multiplyBits(x,x,64);}},
        {"native_imul_overlap",{0x48,0x6B,0xC9,0x03,0x48,0x89,0xC8,0xC3},[](auto x,auto){return multiplyBits(x,3,64);}},
        {"native_imul_r8",{0x49,0x89,0xC8,0x4C,0x0F,0xAF,0xC2,0x4C,0x89,0xC0,0xC3},[](auto x,auto y){return multiplyBits(x,y,64);}}
    };
}
static void appendMultiplyCorpus(std::vector<CorpusCase>& cases) {
    const size_t begin=cases.size();
    for(unsigned width:{16u,32u,64u}) {
        const char* destination=width==64?"rax":width==32?"eax":"ax";
        const char* source=width==64?"rdx":width==32?"edx":"dx";
        for(bool self:{false,true}) {
            const auto name="imul_pair_"+std::to_string(width)+(self?"_self":"_distinct");
            const auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
                instruction(4,"imul",{reg(destination,width,OperandAccess::ReadWrite),reg(self?destination:source,width)}),instruction(8,"ret")});
            cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto y){
                const auto product=multiplyBits(x,self?x:y,width);
                return width==16?insertBits(x,product,0,16):product;}});
        }
        for(uint64_t constant:{uint64_t{0},uint64_t{1},uint64_t{0x7F},uint64_t{0x80},uint64_t{0xFF}}) {
            const auto name="imul_immediate_"+std::to_string(width)+"_"+std::to_string(constant);
            std::vector<Instruction> code;
            if(width==16)code.push_back(instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}));
            code.push_back(instruction(code.size()*4,"imul",{reg(destination,width,OperandAccess::Write),reg(source,width),imm(constant,8,true)}));
            code.push_back(instruction(code.size()*4,"ret"));
            cases.push_back({name,DecompileWithMap(graph(code),options(name)),[=](auto x,auto y){
                const auto product=multiplyBits(y,extendedBits(constant,8,64,true),width);
                return width==16?insertBits(x,product,0,16):product;}});
        }
    }
    // Entry RMW with a narrow declaration establishes the upper storage bits;
    // multiply of that full storage is only admissible after this definition.
    const auto cfg=graph({instruction(0,"imul",{reg("ecx",32,OperandAccess::ReadWrite),reg("edx",32)}),
        instruction(4,"imul",{reg("rcx",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(12,"ret")});
    auto opt=options("imul_narrow_entry");auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t imul_narrow_entry(uint32_t input, uint64_t count)",*prototype));opt.prototype=prototype;
    cases.push_back({"imul_narrow_entry",DecompileWithMap(cfg,opt),[](auto x,auto y){return multiplyBits(multiplyBits(x,y,32),y,64);}});
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());
    for(const auto& item:nativeMultiplyCases()) {
        const auto decoded=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        cases.push_back({item.name,DecompileWithMap(decoded,options(item.name)),item.expected});
    }
    const size_t end=cases.size();
    for(size_t i=begin;i<end;++i) {
        if(!cases[i].output.presentation)std::printf("Rejected %s: %s\n",cases[i].name.c_str(),cases[i].output.presentationFallbackReason.c_str());
        CHECK(cases[i].output.presentation && cases[i].output.presentationFallbackReason.empty());
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:cases[i].output.values) if(value.aliasEligible)
            aliases.push_back({value.anchor,"product_value_"+std::to_string(value.id)});
        if(aliases.empty() || !cases[i].output.presentation)continue;
        auto named=cases[i].output;
        auto program=std::make_shared<DecompilePresentation>(*named.presentation);program->name+="_named";named.presentation=program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));
        cases.push_back({program->name,std::move(named),cases[i].expected});
    }
}

struct SelectCase { const char* mnemonic; unsigned encoding; };
static const SelectCase selectConditions[] = {
    {"cmovb",2},{"cmovae",3},{"cmove",4},{"cmovne",5},{"cmovbe",6},
    {"cmova",7},{"cmovl",12},{"cmovge",13},{"cmovle",14},{"cmovg",15}
};
static constexpr uint64_t compareFlags = SemanticFlagBit(SemanticFlag::Carry) | SemanticFlagBit(SemanticFlag::Parity) |
    SemanticFlagBit(SemanticFlag::AuxCarry) | SemanticFlagBit(SemanticFlag::Zero) |
    SemanticFlagBit(SemanticFlag::Sign) | SemanticFlagBit(SemanticFlag::Overflow);
static Instruction comparisonInstruction(uint64_t at, TypedOperand left, TypedOperand right, bool test=false) {
    auto result=instruction(at,test?"test":"cmp",{left,right}); result.flagsWritten=compareFlags; return result;
}
static Instruction selectInstruction(uint64_t at,const char* condition,const char* destination,const char* source,unsigned width) {
    auto result=instruction(at,condition,{reg(destination,width,OperandAccess::Write),reg(source,width)});
    result.flagsRead=X86SelectFlags(X86ConditionalMoveCondition(condition)); return result;
}
// Independent machine oracle: subtract one bit with an explicit borrow, then
// evaluate the encoded condition on CF/ZF/SF/OF. It does not use the renderer's
// signed-bias comparisons or its condition mapping helpers.
static bool selectedByFlags(unsigned encoding,uint64_t x,uint64_t y,unsigned width,bool test=false) {
    unsigned borrow=0; bool zero=true,sign=false;
    for(unsigned i=0;i<width;++i) {
        const unsigned a=unsigned((x>>i)&1), b=unsigned((y>>i)&1);
        const int difference=int(a)-int(b)-int(borrow);
        const bool bit=test ? (a&&b) : ((difference&1)!=0);
        if(!test)borrow=difference<0;
        zero &= !bit;if(i+1==width)sign=bit;
    }
    const bool sx=((x>>(width-1))&1)!=0,sy=((y>>(width-1))&1)!=0;
    const bool overflow=!test && sx!=sy && sign!=sx,carry=!test && borrow;
    switch(encoding) {
        case 2:return carry;case 3:return !carry;case 4:return zero;case 5:return !zero;
        case 6:return carry||zero;case 7:return !carry&&!zero;
        case 12:return sign!=overflow;case 13:return sign==overflow;
        case 14:return zero||(sign!=overflow);case 15:return !zero&&(sign==overflow);
    }
    return false;
}
static uint64_t selectedBits(uint64_t old,uint64_t source,unsigned width,bool selected) {
    const auto low=lowBits(selected?source:old,width);
    return width==16?insertBits(old,low,0,16):low;
}
static std::vector<NativeSliceCase> nativeSelectCases() {
    std::vector<NativeSliceCase> cases;
    for(const auto condition:selectConditions)for(unsigned width:{16u,32u,64u}) {
        std::vector<uint8_t> bytes={0x48,0x89,0xC8,0x48,0x39,0xD1}; // mov rax,rcx; cmp rcx,rdx
        if(width!=32)bytes.push_back(width==16?0x66:0x48);
        bytes.insert(bytes.end(),{0x0F,static_cast<uint8_t>(0x40+condition.encoding),0xC2,0xC3});
        // Name storage is supplied by appendSelectCorpus; these records only
        // own bytes and the independent expected-value callback.
        cases.push_back({condition.mnemonic,std::move(bytes),[=](auto x,auto y){return selectedBits(x,y,width,selectedByFlags(condition.encoding,x,y,64));}});
    }
    for(unsigned encoding:{4u,5u})for(unsigned width:{16u,32u,64u}) {
        std::vector<uint8_t> bytes={0x48,0x89,0xC8,0x48,0x85,0xD1};
        if(width!=32)bytes.push_back(width==16?0x66:0x48);
        bytes.insert(bytes.end(),{0x0F,static_cast<uint8_t>(0x40+encoding),0xC2,0xC3});
        cases.push_back({"test",std::move(bytes),[=](auto x,auto y){return selectedBits(x,y,width,selectedByFlags(encoding,x,y,64,true));}});
    }
    for(unsigned width:{16u,32u,64u}) {
        std::vector<uint8_t> bytes={0x48,0x89,0xC8,0x48,0x39,0xD1};
        if(width!=32)bytes.push_back(width==16?0x66:0x48);
        bytes.insert(bytes.end(),{0x0F,0x45,0xC0,0xC3}); // destination aliases the true source
        cases.push_back({"self",std::move(bytes),[=](auto x,auto){return selectedBits(x,x,width,true);}});
    }
    return cases;
}
static void appendSelectCorpus(std::vector<CorpusCase>& cases) {
    const size_t first=cases.size();
    for(const auto condition:selectConditions)for(unsigned width:{16u,32u,64u})for(unsigned comparisonWidth:{32u,64u}) {
        const auto name=std::string("select_")+condition.mnemonic+"_"+std::to_string(width)+"_cmp"+std::to_string(comparisonWidth);
        auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            comparisonInstruction(4,reg(comparisonWidth==64?"rcx":"ecx",comparisonWidth),reg(comparisonWidth==64?"rdx":"edx",comparisonWidth)),
            selectInstruction(8,condition.mnemonic,width==64?"rax":width==32?"eax":"ax",width==64?"rdx":width==32?"edx":"dx",width),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto y){return selectedBits(x,y,width,selectedByFlags(condition.encoding,x,y,comparisonWidth));}});
    }
    for(unsigned encoding:{4u,5u})for(unsigned width:{16u,32u,64u})for(unsigned compareWidth:{8u,64u}) {
        const auto name=std::string("select_test_")+std::to_string(encoding)+"_"+std::to_string(width)+"_"+std::to_string(compareWidth);
        const char* condition=encoding==4?"cmovz":"cmovnz";
        auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            comparisonInstruction(4,reg(compareWidth==8?"ah":"rax",compareWidth),reg(compareWidth==8?"dl":"rdx",compareWidth),true),
            selectInstruction(8,condition,width==64?"rax":width==32?"eax":"ax",width==64?"rdx":width==32?"edx":"dx",width),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto y){return selectedBits(x,y,width,selectedByFlags(encoding,compareWidth==8?sliceBits(x,8,8):x,y,compareWidth,true));}});
    }
    for(const auto condition:selectConditions)for(bool immediate:{false,true}) {
        const auto name=std::string("select_")+condition.mnemonic+(immediate?"_signed_immediate":"_high_compare");
        auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            comparisonInstruction(4,reg(immediate?"rax":"ah",immediate?64:8),immediate?imm(0x80,8,true):reg("dl",8)),
            selectInstruction(8,condition.mnemonic,"rax","rdx",64),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto y){return selectedBits(x,y,64,selectedByFlags(condition.encoding,immediate?x:sliceBits(x,8,8),immediate?extendedBits(0x80,8,64,true):y,immediate?64:8));}});
    }
    for(unsigned width:{16u,32u,64u}) {
        const auto name="select_self_"+std::to_string(width);const char* destination=width==64?"rax":width==32?"eax":"ax";
        auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            comparisonInstruction(4,reg("rcx",64),reg("rdx",64)),selectInstruction(8,"cmovnz",destination,destination,width),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,options(name)),[=](auto x,auto){return selectedBits(x,x,width,true);}});
    }
    for(bool sysv:{false,true})for(unsigned width:{32u,64u}) {
        const auto name=std::string("select_formal_")+(sysv?"sysv_":"win_")+std::to_string(width);
        const char* full=sysv?"rdi":"rcx";const char* dst=sysv?(width==64?"rdi":"edi"):(width==64?"rcx":"ecx");
        const char* src=sysv?(width==64?"rsi":"esi"):(width==64?"rdx":"edx");
        auto selected=options(name);selected.target.abi=sysv?DecompileABI::SysV64:DecompileABI::Win64;
        auto prototype=std::make_shared<FunctionPrototype>();
        CHECK(ParseFunctionPrototype("uint64_t "+name+"(uint"+std::to_string(width)+"_t input, uint"+std::to_string(width)+"_t count)",*prototype));selected.prototype=prototype;
        auto cfg=graph({comparisonInstruction(0,reg(dst,width),reg(src,width)),selectInstruction(4,"cmovl",dst,src,width),
            instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg(full,64)}),instruction(12,"ret")});
        cases.push_back({name,DecompileWithMap(cfg,selected),[=](auto x,auto y){return selectedBits(x,y,width,selectedByFlags(12,x,y,width));}});
    }
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());size_t index=0;
    for(const auto& item:nativeSelectCases()) {
        const auto name=std::string("select_native_")+std::to_string(index++);
        const auto cfg=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        cases.push_back({name,DecompileWithMap(cfg,options(name)),item.expected});
    }
    const size_t end=cases.size();
    for(size_t i=first;i<end;++i) {
        if(!cases[i].output.presentation)std::printf("Rejected %s: %s\n",cases[i].name.c_str(),cases[i].output.presentationFallbackReason.c_str());
        CHECK(cases[i].output.presentation);
        if(!cases[i].output.presentation)continue;
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:cases[i].output.values)if(value.aliasEligible)aliases.push_back({value.anchor,"selected_input_"+std::to_string(value.id)});
        if(aliases.empty())continue;
        auto named=cases[i].output;auto program=std::make_shared<DecompilePresentation>(*named.presentation);
        program->name+="_named";named.presentation=program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));
        cases.push_back({program->name,std::move(named),cases[i].expected});
    }
}

static DecompileOptions midOptions(const std::string& name) {
    auto result=options(name);result.representation=DecompileRepresentationLevel::Mid;return result;
}
static Instruction midJump(uint64_t at, unsigned encoding, uint64_t target) {
    static const char* names[16]={"jo","jno","jb","jae","je","jne","jbe","ja","js","jns","jp","jnp","jl","jge","jle","jg"};
    auto result=jump(at,names[encoding],target);
    result.flagsRead=X86SelectFlags(X86ConditionalMoveCondition(std::string("cmov")+std::string(names[encoding]+1)));
    return result;
}
static ControlFlowGraph midDiamond(unsigned encoding=2,unsigned width=64,bool test=false) {
    const char* dst=width==64?"rax":width==32?"eax":"ax";
    return graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        comparisonInstruction(4,reg("rcx",64),reg("rdx",64),test),midJump(8,encoding,20),
        instruction(12,"add",{reg(dst,width,OperandAccess::ReadWrite),imm(7)}),jump(16,"jmp",28),
        instruction(20,"xor",{reg(dst,width,OperandAccess::ReadWrite),reg(width==64?"rdx":width==32?"edx":"dx",width)}),jump(24,"jmp",28),
        instruction(28,"imul",{reg("rax",64,OperandAccess::Write),reg("rax",64),imm(3,8,true)}),instruction(32,"ret")});
}
static uint64_t midExpected(unsigned encoding,unsigned width,bool test,uint64_t x,uint64_t y) {
    const bool selected=selectedByFlags(encoding,x,y,64,test);
    const uint64_t low=selected?narrowOperation("xor",x,y,width):narrowOperation("add",x,7,width);
    const uint64_t value=width==16?insertBits(x,low,0,16):low;
    // Repeated ripple-carry additions, independent of emitted IMUL syntax.
    return addressSum(value,value,2,0,64);
}
static std::vector<NativeSliceCase> nativeMidCases() {
    std::vector<NativeSliceCase> cases;
    for(const auto condition:selectConditions)for(unsigned width:{16u,32u,64u}) {
        std::vector<uint8_t> bytes={0x48,0x89,0xC8,0x48,0x39,0xD1,static_cast<uint8_t>(0x70+condition.encoding),0};
        if(width==64)bytes.push_back(0x48);if(width==16)bytes.push_back(0x66);bytes.insert(bytes.end(),{0x83,0xC0,0x07});
        const auto jumpAt=bytes.size();bytes.insert(bytes.end(),{0xEB,0});const auto trueAt=bytes.size();
        if(width==64)bytes.push_back(0x48);if(width==16)bytes.push_back(0x66);bytes.insert(bytes.end(),{0x31,0xD0});const auto joinAt=bytes.size();
        bytes.insert(bytes.end(),{0x48,0x6B,0xC0,0x03,0xC3});
        bytes[7]=static_cast<uint8_t>(trueAt-8);bytes[jumpAt+1]=static_cast<uint8_t>(joinAt-jumpAt-2);
        cases.push_back({condition.mnemonic,std::move(bytes),[=](auto x,auto y){return midExpected(condition.encoding,width,false,x,y);}});
    }
    return cases;
}
static std::vector<Instruction> midCode(const ControlFlowGraph& cfg) {
    std::vector<Instruction> code;
    for(const auto& block:cfg.blocks)code.insert(code.end(),block.insns.begin(),block.insns.end());
    std::sort(code.begin(),code.end(),[](const auto& a,const auto& b){return a.address<b.address;});return code;
}
static ControlFlowGraph midMultiple() {
    return graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"mov",{reg("r8",64,OperandAccess::Write),reg("rdx",64)}),
        comparisonInstruction(8,reg("rcx",64),reg("rdx",64)),midJump(12,2,28),
        instruction(16,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(7)}),
        instruction(20,"xor",{reg("r8",64,OperandAccess::ReadWrite),reg("rcx",64)}),jump(24,"jmp",36),
        instruction(28,"xor",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(32,"add",{reg("r8",64,OperandAccess::ReadWrite),imm(9)}),
        instruction(36,"add",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)}),instruction(40,"ret")});
}
static ControlFlowGraph midEmpty() {
    return graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        comparisonInstruction(4,reg("rcx",64),reg("rdx",64)),midJump(8,2,16),
        instruction(12,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(7)}),
        instruction(16,"imul",{reg("rax",64,OperandAccess::Write),reg("rax",64),imm(3,8,true)}),instruction(20,"ret")});
}
static ControlFlowGraph midNarrow() {
    return graph({comparisonInstruction(0,reg("ecx",32),reg("edx",32)),midJump(4,2,16),
        instruction(8,"mov",{reg("ecx",32,OperandAccess::Write),reg("edx",32)}),jump(12,"jmp",20),
        instruction(16,"mov",{reg("ecx",32,OperandAccess::Write),imm(7)}),
        instruction(20,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(24,"ret")});
}
static DecompileOptions midNarrowOptions() {
    auto opt=midOptions("mid_narrow");auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t mid_narrow(uint32_t input, uint32_t count)",*prototype));opt.prototype=prototype;return opt;
}
static void appendMidCorpus(std::vector<CorpusCase>& cases) {
    const size_t first=cases.size();
    for(const auto condition:selectConditions)for(unsigned width:{16u,32u,64u}) {
        const auto name=std::string("mid_join_")+condition.mnemonic+"_"+std::to_string(width);
        cases.push_back({name,DecompileWithMap(midDiamond(condition.encoding,width),midOptions(name)),[=](auto x,auto y){return midExpected(condition.encoding,width,false,x,y);}});
    }
    for(unsigned encoding:{4u,5u})for(unsigned width:{16u,32u,64u}) {
        const auto name="mid_test_"+std::to_string(encoding)+"_"+std::to_string(width);
        cases.push_back({name,DecompileWithMap(midDiamond(encoding,width,true),midOptions(name)),[=](auto x,auto y){return midExpected(encoding,width,true,x,y);}});
    }
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());size_t index=0;
    for(const auto& item:nativeMidCases()) {
        const auto name="mid_native_"+std::to_string(index++);
        const auto cfg=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        auto output=DecompileWithMap(cfg,midOptions(name));
        cases.push_back({name,std::move(output),item.expected});
    }
    cases.push_back({"mid_multiple",DecompileWithMap(midMultiple(),midOptions("mid_multiple")),[](auto x,auto y){return x<y?(x^y)+(y+9):(x+7)+(y^x);}});
    cases.push_back({"mid_empty",DecompileWithMap(midEmpty(),midOptions("mid_empty")),[](auto x,auto y){const auto value=x<y?x:x+7;return addressSum(value,value,2,0,64);}});
    cases.push_back({"mid_narrow",DecompileWithMap(midNarrow(),midNarrowOptions()),[](auto x,auto y){return lowBits(x,32)<lowBits(y,32)?uint64_t{7}:lowBits(y,32);}});
    auto high=midCode(midDiamond());high[3].typedOperands={reg("ah",8,OperandAccess::ReadWrite),imm(7)};
    high[5].typedOperands={reg("ah",8,OperandAccess::ReadWrite),reg("dh",8)};
    cases.push_back({"mid_high_byte",DecompileWithMap(graph(high),midOptions("mid_high_byte")),[](auto x,auto y){
        const auto a=sliceBits(x,8,8),b=sliceBits(y,8,8);const auto value=insertBits(x,x<y?(a^b):lowBits(a+7,8),8,8);
        return addressSum(value,value,2,0,64);}});
    for(unsigned width:{8u,16u,32u})for(const auto encoding:{2u,12u}) {
        auto code=midCode(midDiamond(encoding));code[1]=comparisonInstruction(4,reg(width==8?"cl":width==16?"cx":"ecx",width),reg(width==8?"dl":width==16?"dx":"edx",width));
        const auto name="mid_predicate_"+std::to_string(width)+"_"+std::to_string(encoding);
        cases.push_back({name,DecompileWithMap(graph(code),midOptions(name)),[=](auto x,auto y){const auto value=selectedByFlags(encoding,x,y,width,false)?(x^y):x+7;return addressSum(value,value,2,0,64);}});
    }
    const size_t end=cases.size();
    for(size_t i=first;i<end;++i) {
        auto& item=cases[i];
        if(!item.output.presentation)std::printf("Rejected %s: %s\n",item.name.c_str(),item.output.presentationFallbackReason.c_str());
        CHECK(item.output.presentation && !item.output.presentation->merges.empty());
        if(!item.output.presentation)continue;
        CHECK(item.output.presentation->statements.back().kind==DecompilePresentationStatement::Kind::Return);
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:item.output.values)if(value.aliasEligible)aliases.push_back({value.anchor,"mid_input_"+std::to_string(value.id)});
        if(aliases.empty())continue;
        auto named=item.output;auto program=std::make_shared<DecompilePresentation>(*named.presentation);
        program->name+="_named";named.presentation=program;CHECK(ApplyDecompileValueAnnotations(named,aliases));
        cases.push_back({program->name,std::move(named),item.expected});
    }
}

// Independent region fixtures use labels only to construct exact CFG targets;
// production admission never recovers ownership from these display names.
struct RegionFixtureCode {
    std::vector<Instruction> code;
    std::unordered_map<std::string,uint64_t> labels;
    std::vector<std::pair<size_t,std::string>> fixups;
    void label(const std::string& name){labels.emplace(name,code.size()*4);}
    void op(const char* name,std::vector<TypedOperand> operands={}){code.push_back(instruction(code.size()*4,name,std::move(operands)));}
    void compare(unsigned width=64){code.push_back(comparisonInstruction(code.size()*4,reg(width==64?"rax":"eax",width),reg(width==64?"rdx":"edx",width)));}
    void branch(unsigned encoding,const std::string& target){fixups.push_back({code.size(),target});code.push_back(midJump(code.size()*4,encoding,0));}
    void go(const std::string& target){fixups.push_back({code.size(),target});code.push_back(jump(code.size()*4,"jmp",0));}
    ControlFlowGraph finish(size_t maxInstructions=2000){
        for(const auto& [index,name]:fixups){CHECK(labels.count(name));code[index].flow.directTarget=labels.at(name);code[index].typedOperands[0].immediate=labels.at(name);}
        return graph(code,maxInstructions);
    }
};
static const char* regionRegister(unsigned width,bool second=false) {
    if(second)return width==64?"r8":width==32?"r8d":width==16?"r8w":"r8b";
    return width==64?"rax":width==32?"eax":width==16?"ax":width==9?"ah":"al";
}
static uint64_t regionUpdate(uint64_t old,uint64_t rhs,unsigned width,bool add) {
    const unsigned bits=width==9?8:width,offset=width==9?8:0;
    const auto left=sliceBits(old,offset,bits),right=sliceBits(rhs,width==9?0:offset,bits);
    const auto low=add?narrowOperation("add",left,rhs,bits):(left^right);
    return bits>=32?low:insertBits(old,low,offset,bits);
}
static ControlFlowGraph sequentialRegions(unsigned decisions,unsigned width,unsigned encoding) {
    RegionFixtureCode f;f.op("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});f.op("mov",{reg("r8",64,OperandAccess::Write),reg("rdx",64)});
    const unsigned bits=width==9?8:width;
    for(unsigned i=0;i<decisions;++i){
        const auto yes="true"+std::to_string(i),join="join"+std::to_string(i);f.compare();f.branch(encoding,yes);
        f.op("add",{reg(regionRegister(width),bits,OperandAccess::ReadWrite),imm(i+3)});
        f.op("xor",{reg("r8",64,OperandAccess::ReadWrite),reg("rax",64)});f.go(join);f.label(yes);
        // High-byte writes use DL rather than a REX-only byte register.
        f.op("xor",{reg(regionRegister(width),bits,OperandAccess::ReadWrite),reg(width==9?"dl":regionRegister(width,true),bits)});
        f.op("add",{reg("r8",64,OperandAccess::ReadWrite),imm(i+7)});f.label(join);
        f.op("imul",{reg("rax",64,OperandAccess::Write),reg("rax",64),imm(3,8,true)});
    }
    f.op("add",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)});f.op("ret");return f.finish();
}
static uint64_t sequentialExpected(unsigned decisions,unsigned width,unsigned encoding,uint64_t x,uint64_t y) {
    uint64_t a=x,b=y;
    for(unsigned i=0;i<decisions;++i){
        if(selectedByFlags(encoding,a,y,64,false)){a=regionUpdate(a,width==9?y:b,width,false);b+=i+7;}
        else {a=regionUpdate(a,i+3,width,true);b^=a;}
        a=addressSum(a,a,2,0,64);
    }
    return a+b;
}
static void nestedRegionCode(RegionFixtureCode& f,unsigned depth,unsigned width,unsigned encoding,bool empty) {
    const auto suffix=std::to_string(depth),yes="nested_true"+suffix,join="nested_join"+suffix;
    f.compare();f.branch(encoding,empty?join:yes);
    const unsigned bits=width==9?8:width;
    if(empty&&depth>1)nestedRegionCode(f,depth-1,width,encoding,empty);
    f.op("add",{reg(regionRegister(width),bits,OperandAccess::ReadWrite),imm(depth+3)});
    f.op("xor",{reg("r8",64,OperandAccess::ReadWrite),reg("rax",64)});f.go(join);
    if(!empty){
        f.label(yes);if(depth>1)nestedRegionCode(f,depth-1,width,encoding,empty);
        else f.op("xor",{reg(regionRegister(width),bits,OperandAccess::ReadWrite),reg(width==9?"dl":regionRegister(width,true),bits)});
        f.op("add",{reg("r8",64,OperandAccess::ReadWrite),imm(depth+7)});f.go(join);
    }
    f.label(join);f.op("imul",{reg("rax",64,OperandAccess::Write),reg("rax",64),imm(3,8,true)});
}
static ControlFlowGraph nestedRegions(unsigned depth,unsigned width,unsigned encoding,bool empty=false) {
    RegionFixtureCode f;f.op("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});f.op("mov",{reg("r8",64,OperandAccess::Write),reg("rdx",64)});
    nestedRegionCode(f,depth,width,encoding,empty);f.op("add",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)});f.op("ret");return f.finish();
}
static void nestedExpectedStep(unsigned depth,unsigned width,unsigned encoding,bool empty,uint64_t y,uint64_t& a,uint64_t& b) {
    const bool selected=selectedByFlags(encoding,a,y,64,false);
    if(selected&&!empty){
        if(depth>1)nestedExpectedStep(depth-1,width,encoding,empty,y,a,b);
        else a=regionUpdate(a,width==9?y:b,width,false);
        b+=depth+7;
    }else if(!selected){
        if(empty&&depth>1)nestedExpectedStep(depth-1,width,encoding,empty,y,a,b);
        a=regionUpdate(a,depth+3,width,true);b^=a;
    }
    a=addressSum(a,a,2,0,64);
}
static uint64_t nestedExpected(unsigned depth,unsigned width,unsigned encoding,bool empty,uint64_t x,uint64_t y) {
    auto a=x,b=y;nestedExpectedStep(depth,width,encoding,empty,y,a,b);return a+b;
}
static ControlFlowGraph nestedPhiPassthrough() {
    RegionFixtureCode f;f.op("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});f.compare();f.branch(2,"outer_true");
    f.op("mov",{reg("rax",64,OperandAccess::Write),imm(11)});f.go("outer_join");f.label("outer_true");
    f.code.push_back(comparisonInstruction(f.code.size()*4,reg("rax",64),imm(7,8,true)));f.branch(2,"inner_true");
    f.op("mov",{reg("rax",64,OperandAccess::Write),imm(22)});f.go("inner_join");f.label("inner_true");
    f.op("mov",{reg("rax",64,OperandAccess::Write),imm(33)});f.go("inner_join");f.label("inner_join");f.op("nop");f.go("outer_join");
    f.label("outer_join");f.op("add",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64)});f.op("ret");return f.finish();
}
static ControlFlowGraph narrowRegions(bool bothDefine=false,bool readFull=false) {
    RegionFixtureCode f;
    for(unsigned i=0;i<2;++i){
        const auto yes="narrow_true"+std::to_string(i),join="narrow_join"+std::to_string(i);
        f.code.push_back(comparisonInstruction(f.code.size()*4,reg("ecx",32),reg("edx",32)));
        f.branch(2,yes);f.op("add",{reg("ecx",32,OperandAccess::ReadWrite),imm(i+3)});f.go(join);f.label(yes);
        if(bothDefine)f.op("xor",{reg("ecx",32,OperandAccess::ReadWrite),reg("edx",32)});else f.op("nop");
        f.go(join);f.label(join);
    }
    f.op("mov",{reg(readFull?"rax":"eax",readFull?64:32,OperandAccess::Write),reg(readFull?"rcx":"ecx",readFull?64:32)});
    f.op("ret");return f.finish();
}
static DecompileOptions narrowRegionOptions(const std::string& name) {
    auto opt=midOptions(name);auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t "+name+"(uint32_t input, uint32_t count)",*prototype));opt.prototype=prototype;return opt;
}
struct NativeRegionCode {
    std::vector<uint8_t> bytes;
    std::unordered_map<std::string,size_t> labels;
    std::vector<std::pair<size_t,std::string>> fixups;
    void append(std::initializer_list<uint8_t> b){bytes.insert(bytes.end(),b);}
    void label(const std::string& name){labels.emplace(name,bytes.size());}
    void branch(unsigned condition,const std::string& target){append({0x0f,static_cast<uint8_t>(0x80+condition)});fixups.push_back({bytes.size(),target});append({0,0,0,0});}
    void go(const std::string& target){append({0xe9});fixups.push_back({bytes.size(),target});append({0,0,0,0});}
    void compare(){append({0x48,0x39,0xd0});}
    void addA(unsigned width,unsigned constant){if(width==16)append({0x66});if(width==64)append({0x48});append({0x83,0xc0,static_cast<uint8_t>(constant)});}
    void xorA(unsigned width){if(width==16)append({0x66});append({static_cast<uint8_t>(width==64?0x4c:0x44),0x31,0xc0});}
    void addB(unsigned constant){append({0x49,0x83,0xc0,static_cast<uint8_t>(constant)});}
    void xorB(){append({0x49,0x31,0xc0});}
    void triple(){append({0x48,0x6b,0xc0,0x03});}
    void start(){append({0x48,0x89,0xc8,0x49,0x89,0xd0});}
    std::vector<uint8_t> finish(){append({0x4c,0x01,0xc0,0xc3});for(const auto& [at,name]:fixups){CHECK(labels.count(name));const int32_t delta=static_cast<int32_t>(labels.at(name))-static_cast<int32_t>(at+4);std::memcpy(bytes.data()+at,&delta,4);}return std::move(bytes);}
};
static void nativeNestedBody(NativeRegionCode& f,unsigned depth,unsigned width,unsigned condition,bool empty) {
    const auto yes="yes"+std::to_string(depth),join="join"+std::to_string(depth);f.compare();f.branch(condition,empty?join:yes);
    if(empty&&depth>1)nativeNestedBody(f,depth-1,width,condition,empty);
    f.addA(width,depth+3);f.xorB();f.go(join);
    if(!empty){f.label(yes);if(depth>1)nativeNestedBody(f,depth-1,width,condition,empty);else f.xorA(width);f.addB(depth+7);f.go(join);}
    f.label(join);f.triple();
}
static std::vector<NativeSliceCase> nativeRegionCases() {
    std::vector<NativeSliceCase> cases;
    for(unsigned count:{2u,3u,8u})for(unsigned width:{16u,32u,64u})for(unsigned condition:{2u,12u}){
        NativeRegionCode f;f.start();
        for(unsigned i=0;i<count;++i){const auto yes="yes"+std::to_string(i),join="join"+std::to_string(i);f.compare();f.branch(condition,yes);
            f.addA(width,i+3);f.xorB();f.go(join);f.label(yes);f.xorA(width);f.addB(i+7);f.label(join);f.triple();}
        cases.push_back({"sequential",f.finish(),[=](auto x,auto y){return sequentialExpected(count,width,condition,x,y);}});
    }
    for(unsigned depth:{2u,4u})for(unsigned width:{16u,64u})for(unsigned condition:{2u,12u})for(bool empty:{false,true}){
        NativeRegionCode f;f.start();nativeNestedBody(f,depth,width,condition,empty);
        cases.push_back({"nested",f.finish(),[=](auto x,auto y){return nestedExpected(depth,width,condition,empty,x,y);}});
    }
    return cases;
}
static void appendRegionCorpus(std::vector<CorpusCase>& cases) {
    const size_t first=cases.size();
    for(unsigned count:{2u,3u,8u})for(unsigned width:{9u,16u,32u,64u})for(unsigned condition:{2u,12u}){
        const auto name="regions_sequential_"+std::to_string(count)+"_"+std::to_string(width)+"_"+std::to_string(condition);
        cases.push_back({name,DecompileWithMap(sequentialRegions(count,width,condition),midOptions(name)),[=](auto x,auto y){return sequentialExpected(count,width,condition,x,y);}});
    }
    for(unsigned depth:{2u,3u,4u})for(unsigned width:{9u,16u,32u,64u})for(unsigned condition:{2u,12u})for(bool empty:{false,true}){
        const auto name="regions_nested_"+std::to_string(depth)+"_"+std::to_string(width)+"_"+std::to_string(condition)+(empty?"_empty":"");
        cases.push_back({name,DecompileWithMap(nestedRegions(depth,width,condition,empty),midOptions(name)),[=](auto x,auto y){return nestedExpected(depth,width,condition,empty,x,y);}});
    }
    cases.push_back({"regions_phi_passthrough",DecompileWithMap(nestedPhiPassthrough(),midOptions("regions_phi_passthrough")),[](auto x,auto y){return (x<y?(x<7?uint64_t{33}:uint64_t{22}):uint64_t{11})+y;}});
    for(bool full:{false,true}){
        const auto name=std::string("regions_narrow_")+(full?"defined_upper":"unknown_upper");
        cases.push_back({name,DecompileWithMap(narrowRegions(full,full),narrowRegionOptions(name)),[=](auto x,auto y){
            auto a=lowBits(x,32);const auto b=lowBits(y,32);
            for(unsigned i=0;i<2;++i){if(a<b){if(full)a^=b;}else a=narrowOperation("add",a,i+3,32);}return a;
        }});
    }
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());size_t nativeIndex=0;
    for(const auto& item:nativeRegionCases()){
        const auto name="regions_native_"+std::to_string(nativeIndex++);
        cases.push_back({name,DecompileWithMap(BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder),midOptions(name)),item.expected});
    }
    const size_t end=cases.size();
    for(size_t i=first;i<end;++i){
        auto& item=cases[i];if(!item.output.presentation)std::printf("Rejected %s: %s\n",item.name.c_str(),item.output.presentationFallbackReason.c_str());
        CHECK(item.output.presentation);if(!item.output.presentation)continue;
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:item.output.values)if(value.aliasEligible)aliases.push_back({value.anchor,"region_input_"+std::to_string(value.id)});
        CHECK(!aliases.empty());auto named=item.output;auto program=std::make_shared<DecompilePresentation>(*named.presentation);program->name+="_named";named.presentation=program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));cases.push_back({program->name,std::move(named),item.expected});
    }
}

static ControlFlowGraph scalarLoop(bool post,unsigned width,const std::string& operation,unsigned predicate=0,bool high=false) {
    std::vector<Instruction> code;
    const auto put=[&](const char* op,std::vector<TypedOperand> operands){code.push_back(instruction(code.size()*4,op,std::move(operands)));};
    put("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});
    put("mov",{reg("r8",64,OperandAccess::Write),imm(0)});
    put("mov",{reg("r9",64,OperandAccess::Write),reg("rdx",64)});
    put("and",{reg("r9",64,OperandAccess::ReadWrite),imm(7)});
    if(predicate==1)put("sub",{reg("r8",64,OperandAccess::ReadWrite),reg("r9",64)});
    if(predicate==2){put("mov",{reg("r8",64,OperandAccess::Write),reg("r9",64)});if(post)put("or",{reg("r8",64,OperandAccess::ReadWrite),imm(1)});}
    const auto enter=code.size();code.push_back(jump(enter*4,"jmp",(enter+1)*4));
    const auto header=code.size()*4;
    const auto compare=[&]{code.push_back(comparisonInstruction(code.size()*4,reg("r8",64),
        predicate==0?reg("r9",64):predicate==1?imm(0):reg("r8",64),predicate==2));};
    size_t test=0;
    if(!post){compare();test=code.size();code.push_back(midJump(test*4,predicate==0?3:predicate==1?13:4,0));}
    const char* destination=high?"ah":width==8?"al":width==16?"ax":width==32?"eax":"rax";
    std::vector<TypedOperand> operands{reg(destination,width,OperandAccess::ReadWrite)};
    if(operation=="imul")operands={reg(destination,width,OperandAccess::Write),reg(destination,width),imm(3,8,true)};
    else if(operation!="not"&&operation!="neg")operands.push_back(imm(3));
    put(operation.c_str(),std::move(operands));
    put(predicate==2?"sub":"add",{reg("r8",64,OperandAccess::ReadWrite),imm(1)});
    if(post){compare();code.push_back(midJump(code.size()*4,predicate==0?2:predicate==1?12:5,header));}
    else code.push_back(jump(code.size()*4,"jmp",header));
    const auto exit=code.size()*4;
    if(!post)code[test]=midJump(test*4,predicate==0?3:predicate==1?13:4,exit);
    put("add",{reg("rax",64,OperandAccess::ReadWrite),imm(11)});
    code.push_back(instruction(code.size()*4,"ret"));return graph(code);
}
static uint64_t loopOracle(uint64_t x,uint64_t y,bool post,unsigned width,const std::string& operation,unsigned predicate,bool high) {
    unsigned trips=static_cast<unsigned>(lowBits(y,3));
    if(post)trips=predicate==2?(trips|1):(std::max)(1u,trips);
    for(unsigned trip=0;trip<trips;++trip){
        const auto slice=sliceBits(x,high?8:0,width);
        const auto next=operation=="imul"?lowBits(addressSum(slice,slice,2,0,64),width):narrowOperation(operation,slice,3,width);
        x=width>=32?next:insertBits(x,next,high?8:0,width);
    }
    return addressSum(x,0,0,11,64);
}
static std::vector<NativeSliceCase> nativeLoopCases() {
    std::vector<NativeSliceCase> result;
    for(bool post:{false,true})for(unsigned slice=0;slice<5;++slice){
        const unsigned width=slice<2?8:slice==2?16:slice==3?32:64;const bool high=slice==1;
        std::vector<uint8_t> bytes={0x48,0x89,0xc8,0x49,0xc7,0xc0,0,0,0,0,0x49,0x89,0xd1,0x49,0x83,0xe1,7};
        const auto header=bytes.size();size_t condition=0;
        if(!post){bytes.insert(bytes.end(),{0x4d,0x39,0xc8,0x73,0});condition=bytes.size()-1;}
        if(width==64)bytes.push_back(0x48);if(width==16)bytes.push_back(0x66);
        bytes.insert(bytes.end(),{static_cast<uint8_t>(width==8?0x80:0x83),static_cast<uint8_t>(high?0xc4:0xc0),3});
        bytes.insert(bytes.end(),{0x49,0x83,0xc0,1});
        if(post)bytes.insert(bytes.end(),{0x4d,0x39,0xc8,0x72,0});else bytes.insert(bytes.end(),{0xeb,0});
        bytes.back()=static_cast<uint8_t>(static_cast<int64_t>(header)-static_cast<int64_t>(bytes.size()));
        if(!post)bytes[condition]=static_cast<uint8_t>(bytes.size()-condition-1);
        bytes.insert(bytes.end(),{0x48,0x83,0xc0,11,0xc3});
        result.push_back({post?"do":"while",std::move(bytes),[=](auto x,auto y){return loopOracle(x,y,post,width,"add",0,high);}});
    }
    return result;
}
static ControlFlowGraph swapLoop(bool post) {
    std::vector<Instruction> code;
    const auto put=[&](const char* op,std::vector<TypedOperand> operands){code.push_back(instruction(code.size()*4,op,std::move(operands)));};
    put("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});put("mov",{reg("r10",64,OperandAccess::Write),reg("rdx",64)});
    put("mov",{reg("r8",64,OperandAccess::Write),imm(0)});put("mov",{reg("r9",64,OperandAccess::Write),reg("rdx",64)});
    put("and",{reg("r9",64,OperandAccess::ReadWrite),imm(7)});code.push_back(jump(code.size()*4,"jmp",(code.size()+1)*4));
    const auto header=code.size()*4;size_t branch=0;
    if(!post){code.push_back(comparisonInstruction(code.size()*4,reg("r8",64),reg("r9",64)));branch=code.size();code.push_back(midJump(branch*4,3,0));}
    put("mov",{reg("r11",64,OperandAccess::Write),reg("rax",64)});put("mov",{reg("rax",64,OperandAccess::Write),reg("r10",64)});
    put("mov",{reg("r10",64,OperandAccess::Write),reg("r11",64)});put("add",{reg("r8",64,OperandAccess::ReadWrite),imm(1)});
    if(post){code.push_back(comparisonInstruction(code.size()*4,reg("r8",64),reg("r9",64)));code.push_back(midJump(code.size()*4,2,header));}
    else code.push_back(jump(code.size()*4,"jmp",header));
    if(!post)code[branch]=midJump(branch*4,3,code.size()*4);
    put("imul",{reg("r10",64,OperandAccess::Write),reg("r10",64),imm(3,8,true)});
    put("add",{reg("rax",64,OperandAccess::ReadWrite),reg("r10",64)});code.push_back(instruction(code.size()*4,"ret"));return graph(code);
}
static ControlFlowGraph narrowLoop(bool post,bool narrowExit,bool prematureWideRead=false) {
    std::vector<Instruction> code;
    const auto put=[&](const char* op,std::vector<TypedOperand> operands){code.push_back(instruction(code.size()*4,op,std::move(operands)));};
    put("mov",{reg("r8",64,OperandAccess::Write),imm(0)});put("mov",{reg("r9",64,OperandAccess::Write),reg("rdx",64)});
    put("and",{reg("r9",64,OperandAccess::ReadWrite),imm(7)});code.push_back(jump(code.size()*4,"jmp",(code.size()+1)*4));
    const auto header=code.size()*4;size_t branch=0;
    if(!post){code.push_back(comparisonInstruction(code.size()*4,reg("r8",64),reg("r9",64)));branch=code.size();code.push_back(midJump(branch*4,3,0));}
    if(prematureWideRead)put("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});
    put("add",{reg("ecx",32,OperandAccess::ReadWrite),imm(1)});put("add",{reg("r8",64,OperandAccess::ReadWrite),imm(1)});
    if(post){code.push_back(comparisonInstruction(code.size()*4,reg("r8",64),reg("r9",64)));code.push_back(midJump(code.size()*4,2,header));}
    else code.push_back(jump(code.size()*4,"jmp",header));
    if(!post)code[branch]=midJump(branch*4,3,code.size()*4);
    put("mov",{reg(narrowExit?"eax":"rax",narrowExit?32:64,OperandAccess::Write),reg(narrowExit?"ecx":"rcx",narrowExit?32:64)});
    code.push_back(instruction(code.size()*4,"ret"));return graph(code);
}
static DecompileOptions narrowLoopOptions(const std::string& name) {
    auto opt=midOptions(name);auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t "+name+"(uint32_t input, uint64_t count)",*prototype));opt.prototype=std::move(prototype);return opt;
}
static void appendLoopCorpus(std::vector<CorpusCase>& cases) {
    const auto first=cases.size();
    for(bool post:{false,true})for(unsigned predicate=0;predicate<3;++predicate)for(unsigned slice=0;slice<5;++slice)
        for(const char* operation:{"add","sub","xor","not","neg","imul"}) {
            const unsigned width=slice<2?8:slice==2?16:slice==3?32:64;const bool high=slice==1;
            if(width==8&&std::string(operation)=="imul")continue;
            const auto name=std::string("loop_")+(post?"do_":"while_")+std::to_string(predicate)+"_"+std::to_string(slice)+"_"+operation;
            auto output=DecompileWithMap(scalarLoop(post,width,operation,predicate,high),midOptions(name));
            if(!output.presentation)std::printf("Loop refused %s: %s\n",name.c_str(),output.presentationFallbackReason.c_str());
            CHECK(output.presentation&&output.presentation->loop);
            const std::string op=operation;
            cases.push_back({name,std::move(output),[=](auto x,auto y){return loopOracle(x,y,post,width,op,predicate,high);}});
        }
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());size_t index=0;
    for(const auto& item:nativeLoopCases()) {
        const auto name="loop_native_"+std::to_string(index++);
        auto output=DecompileWithMap(BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder),midOptions(name));
        if(!output.presentation)std::printf("Loop refused %s: %s\n",name.c_str(),output.presentationFallbackReason.c_str());
        CHECK(output.presentation&&output.presentation->loop);cases.push_back({name,std::move(output),item.expected});
    }
    for(bool post:{false,true}) {
        const auto name=std::string("loop_swap_")+(post?"do":"while");
        auto swapped=DecompileWithMap(swapLoop(post),midOptions(name));CHECK(swapped.presentation);
        cases.push_back({name,std::move(swapped),[=](auto x,auto y){unsigned n=static_cast<unsigned>(lowBits(y,3));if(post)n=(std::max)(1u,n);for(unsigned i=0;i<n;++i)std::swap(x,y);return addressSum(x,y,3,0,64);}});
        const auto narrowName=std::string("loop_narrow_")+(post?"do_full_exit":"while_low_exit");
        auto narrow=DecompileWithMap(narrowLoop(post,!post),narrowLoopOptions(narrowName));CHECK(narrow.presentation);
        cases.push_back({narrowName,std::move(narrow),[=](auto x,auto y){unsigned n=static_cast<unsigned>(lowBits(y,3));if(post)n=(std::max)(1u,n);x=lowBits(x,32);for(unsigned i=0;i<n;++i)x=narrowOperation("add",x,1,32);return x;}});
    }
    const auto end=cases.size();
    for(size_t i=first;i<end;++i) {
        const auto& item=cases[i];if(!item.output.presentation)continue;
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:item.output.values)if(value.aliasEligible)aliases.push_back({value.anchor,"loop_input_"+std::to_string(value.id)});
        CHECK(!aliases.empty());auto named=item.output;auto program=std::make_shared<DecompilePresentation>(*named.presentation);
        program->name+="_named";named.presentation=program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));cases.push_back({program->name,std::move(named),item.expected});
    }
}

static DecompileOptions highOptions(const std::string& name) {
    auto result=options(name);result.representation=DecompileRepresentationLevel::High;return result;
}
static ControlFlowGraph highDecisionGraph(unsigned layout,unsigned firstCondition,unsigned secondCondition,
    unsigned compareWidth,unsigned writeWidth,bool test=false,bool highByte=false) {
    const char* x=compareWidth==64?"rcx":compareWidth==32?"ecx":compareWidth==16?"cx":"cl";
    const char* y=compareWidth==64?"rdx":compareWidth==32?"edx":compareWidth==16?"dx":"dl";
    const char* dst=writeWidth==64?"rax":writeWidth==32?"eax":writeWidth==16?"ax":highByte?"ah":"al";
    auto compare1=[&](uint64_t at){return comparisonInstruction(at,reg(x,compareWidth),reg(y,compareWidth),test);};
    auto compare2=[&](uint64_t at){return comparisonInstruction(at,reg(y,compareWidth),imm(1,compareWidth),test);};
    auto shared=[&](uint64_t at){return instruction(at,"add",{reg(dst,writeWidth,OperandAccess::ReadWrite),imm(7,writeWidth)});};
    auto alternate=[&](uint64_t at){return instruction(at,"sub",{reg(dst,writeWidth,OperandAccess::ReadWrite),imm(3,writeWidth)});};
    const auto initial=instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});
    const auto continuation=[&](uint64_t at){return instruction(at,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(11)});};
    if(layout==0)return graph({initial,compare1(4),midJump(8,firstCondition,24),
        compare2(12),midJump(16,secondCondition,24),jump(20,"jmp",32),
        shared(24),jump(28,"jmp",40),alternate(32),jump(36,"jmp",40),continuation(40),instruction(44,"ret")});
    if(layout==1)return graph({initial,compare1(4),midJump(8,firstCondition,20),
        compare2(12),midJump(16,secondCondition,28),shared(20),jump(24,"jmp",36),
        alternate(28),jump(32,"jmp",36),continuation(36),instruction(40,"ret")});
    return graph({initial,compare1(4),midJump(8,firstCondition,20),
        shared(12),jump(16,"jmp",36),compare2(20),midJump(24,secondCondition,12),
        alternate(28),jump(32,"jmp",36),continuation(36),instruction(40,"ret")});
}
static uint64_t highExpected(unsigned layout,unsigned firstCondition,unsigned secondCondition,unsigned compareWidth,
    unsigned writeWidth,bool test,bool highByte,uint64_t x,uint64_t y) {
    const bool first=selectedByFlags(firstCondition,x,y,compareWidth,test);
    const bool second=selectedByFlags(secondCondition,y,1,compareWidth,test);
    const bool shared=layout==0?(first||second):layout==1?(first||!second):(!first||second);
    const unsigned offset=highByte?8:0;
    const uint64_t input=sliceBits(x,offset,writeWidth);
    const uint64_t changed=narrowOperation(shared?"add":"sub",input,shared?7:3,writeWidth);
    const uint64_t result=writeWidth<32?insertBits(x,changed,offset,writeWidth):changed;
    return addressSum(result,11,1,0,64);
}
static void appendHighCorpus(std::vector<CorpusCase>& cases) {
    const size_t first=cases.size();
    const std::array<std::pair<unsigned,unsigned>,4> pairs={{{4,5},{5,4},{2,3},{12,13}}};
    for(unsigned layout=0;layout<3;++layout)for(unsigned compareWidth:{8u,16u,32u,64u})
        for(const auto [one,two]:pairs)for(unsigned slice=0;slice<5;++slice) {
            const unsigned width=slice<2?8:slice==2?16:slice==3?32:64;const bool highByte=slice==1;
            const auto name="high_pair_"+std::to_string(layout)+"_"+std::to_string(compareWidth)+"_"+
                std::to_string(one)+"_"+std::to_string(two)+"_"+std::to_string(slice);
            cases.push_back({name,DecompileWithMap(highDecisionGraph(layout,one,two,compareWidth,width,false,highByte),highOptions(name)),
                [=](uint64_t x,uint64_t y){return highExpected(layout,one,two,compareWidth,width,false,highByte,x,y);}});
        }
    for(unsigned layout=0;layout<3;++layout)for(unsigned one:{4u,5u})for(unsigned two:{4u,5u})
        for(unsigned compareWidth:{16u,32u,64u}) {
            const auto name="high_test_"+std::to_string(layout)+"_"+std::to_string(one)+"_"+std::to_string(two)+"_"+std::to_string(compareWidth);
            cases.push_back({name,DecompileWithMap(highDecisionGraph(layout,one,two,compareWidth,16,true),highOptions(name)),
                [=](uint64_t x,uint64_t y){return highExpected(layout,one,two,compareWidth,16,true,false,x,y);}});
        }
    const size_t end=cases.size();
    for(size_t index=first;index<end;++index) {
        auto& item=cases[index];
        if(!item.output.presentation)std::printf("High rejected %s: %s\n",item.name.c_str(),item.output.presentationFallbackReason.c_str());
        CHECK(item.output.presentation && item.output.presentation->shortCircuit);
        if(!item.output.presentation)continue;
        std::vector<ValueAnnotation> aliases;
        for(const auto& value:item.output.values)if(value.aliasEligible)aliases.push_back({value.anchor,"high_value_"+std::to_string(value.id)});
        if(aliases.empty())continue;
        auto named=item.output;auto program=std::make_shared<DecompilePresentation>(*named.presentation);
        program->name+="_named";named.presentation=program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));
        cases.push_back({program->name,std::move(named),item.expected});
    }
}

static std::vector<CorpusCase> corpus() {
    std::vector<CorpusCase> cases;
    for (unsigned width : {32u, 64u}) for (const char* op : {"add", "sub", "and", "or", "xor", "shl", "shr", "sar", "not", "neg"}) {
        const char* destination = width == 64 ? "rax" : "eax";
        const char* input = width == 64 ? "rcx" : "ecx";
        const char* second = width == 64 ? "rdx" : "edx";
        const bool unary = std::string(op) == "not" || std::string(op) == "neg";
        const bool shift = std::string(op) == "shl" || std::string(op) == "shr" || std::string(op) == "sar";
        std::vector<Instruction> sequence = {instruction(0,"mov",{reg(destination,width,OperandAccess::Write),reg(input,width)})};
        if (shift) sequence.push_back(instruction(4,"mov",{reg("rcx",64,OperandAccess::Write),reg("rdx",64)}));
        std::vector<TypedOperand> operands = {reg(destination,width,OperandAccess::ReadWrite)};
        if (!unary) operands.push_back(shift ? reg("cl",8) : reg(second,width));
        sequence.push_back(instruction(sequence.size()*4,op,std::move(operands)));
        sequence.push_back(instruction(sequence.size()*4,"ret"));
        const std::string name = std::string(op) + std::to_string(width);
        auto output = DecompileWithMap(graph(sequence), options(name));
        if (!output.presentation) std::printf("Rejected %s: %s\n", name.c_str(), output.presentationFallbackReason.c_str());
        CHECK(output.presentation && output.presentationFallbackReason.empty());
        const std::string operation = op;
        cases.push_back({name,std::move(output),[width,operation](uint64_t x,uint64_t y) {
            const uint64_t mask = width == 64 ? UINT64_MAX : UINT32_MAX; x &= mask; y &= mask;
            if (operation == "add") return (x + y) & mask;
            if (operation == "sub") return (x - y) & mask;
            if (operation == "and") return x & y;
            if (operation == "or") return x | y;
            if (operation == "xor") return x ^ y;
            if (operation == "not") return ~x & mask;
            if (operation == "neg") return (0 - x) & mask;
            if (operation == "shl") return (x << (y & (width - 1))) & mask;
            if (operation == "shr") return x >> (y & (width - 1));
            return arithmeticRight(x,width,y);
        }});
    }
    // An EAX write must zero the whole RAX, even when returning 64 bits. Signed
    // encoded immediates are widened before a 64-bit operation.
    auto extend = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"mov",{reg("eax",32,OperandAccess::Write),reg("edx",32)}),instruction(8,"ret")});
    cases.push_back({"zero_upper",DecompileWithMap(extend,options("zero_upper")),[](uint64_t,uint64_t y){ return y & UINT32_MAX; }});
    auto signedImmediate = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(0xFF,8,true)}),instruction(8,"ret")});
    cases.push_back({"signed_immediate",DecompileWithMap(signedImmediate,options("signed_immediate")),[](uint64_t x,uint64_t){ return x-1; }});
    for (unsigned count : {0u, 31u, 32u, 63u, 64u, 255u}) {
        const std::string name = "constant_count_" + std::to_string(count);
        auto shifted = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            instruction(4,"sar",{reg("eax",32,OperandAccess::ReadWrite),imm(count,8)}),instruction(8,"ret")});
        cases.push_back({name,DecompileWithMap(shifted,options(name)),[count](uint64_t x,uint64_t){ return arithmeticRight(x,32,count); }});
    }
    auto narrow = options("narrow_input");
    auto narrowPrototype = std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t narrow_input(uint32_t input, uint64_t count)",*narrowPrototype)); narrow.prototype = narrowPrototype;
    cases.push_back({"narrow_input",DecompileWithMap(graph({instruction(0,"mov",{reg("eax",32,OperandAccess::Write),reg("ecx",32)}),instruction(4,"ret")}),narrow),[](uint64_t x,uint64_t){return x & UINT32_MAX;}});
    auto signedReturn = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(4,"ret")});
    cases.push_back({"signed_return",DecompileWithMap(signedReturn,options("signed_return","int64_t")),[](uint64_t x,uint64_t){return x;}});
    cases.push_back({"signed_return32",DecompileWithMap(signedReturn,options("signed_return32","int32_t")),[](uint64_t x,uint64_t){return (x & 0x80000000ULL) ? (x | 0xFFFFFFFF00000000ULL) : (x & UINT32_MAX);}});
    // A diamond with a shared tail is expanded under both arms, preserving exact
    // control and source origins. Signed comparison is tested over the full range.
    for (const char* branch : {"jb","jbe","ja","jae","jl","jle","jg","jge","je","jne"}) {
        auto diamond = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            instruction(4,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(8,branch,20),
            instruction(12,"mov",{reg("rax",64,OperandAccess::Write),imm(11)}),jump(16,"jmp",28),
            instruction(20,"mov",{reg("rax",64,OperandAccess::Write),imm(22)}),jump(24,"jmp",28),instruction(28,"ret")});
        const std::string name = std::string("branch_") + branch;
        auto output = DecompileWithMap(diamond,options(name));
        if (!output.presentation) std::printf("Rejected %s: %s\n", name.c_str(), output.presentationFallbackReason.c_str());
        CHECK(output.presentation != nullptr);
        const std::string condition = branch;
        cases.push_back({name,std::move(output),[condition](uint64_t x,uint64_t y) {
            const bool signedLess = (x >> 63) != (y >> 63) ? (x >> 63) != 0 : x < y;
            bool result = false;
            if (condition == "jb") result = x < y;
            if (condition == "jbe") result = x <= y;
            if (condition == "ja") result = x > y;
            if (condition == "jae") result = x >= y;
            if (condition == "jl") result = signedLess;
            if (condition == "jle") result = signedLess || x == y;
            if (condition == "jg") result = !signedLess && x != y;
            if (condition == "jge") result = !signedLess;
            if (condition == "je") result = x == y;
            if (condition == "jne") result = x != y;
            return result ? uint64_t{22} : uint64_t{11};
        }});
    }
    auto nested = graph({instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,"jb",24),
        instruction(8,"test",{reg("rcx",64),imm(1)}),jump(12,"je",32),
        instruction(16,"mov",{reg("eax",32,OperandAccess::Write),imm(3)}),jump(20,"jmp",36),
        instruction(24,"mov",{reg("eax",32,OperandAccess::Write),imm(1)}),jump(28,"jmp",36),
        instruction(32,"mov",{reg("eax",32,OperandAccess::Write),imm(2)}),instruction(36,"ret")});
    cases.push_back({"nested",DecompileWithMap(nested,options("nested")),[](uint64_t x,uint64_t y){return x < y ? uint64_t{1} : (x & 1) ? uint64_t{3} : uint64_t{2};}});
    // Distinct definitions of one physical register must remain independent.
    auto lifetimes = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"add",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(8,"mov",{reg("r8",64,OperandAccess::Write),reg("rax",64)}),
        instruction(12,"mov",{reg("rax",64,OperandAccess::Write),imm(7)}),
        instruction(16,"xor",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)}),instruction(20,"ret")});
    cases.push_back({"lifetimes",DecompileWithMap(lifetimes,options("lifetimes")),[](uint64_t x,uint64_t y){return (x+y)^7;}});
    auto comparison = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"add",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(8,"cmp",{reg("rax",64),imm(10)}),jump(12,"jb",24),
        instruction(16,"add",{reg("rax",64,OperandAccess::ReadWrite),imm(3)}),instruction(20,"ret"),
        instruction(24,"sub",{reg("rax",64,OperandAccess::ReadWrite),imm(2)}),instruction(28,"ret")});
    cases.push_back({"bound_comparison",DecompileWithMap(comparison,options("bound_comparison")),[](uint64_t x,uint64_t y){const auto v=x+y;return v<10?v-2:v+3;}});
    // A 32-bit formal only proves the low input bits. Its entry RMW zero-extends
    // storage, after which 64-bit updates must not truncate back to that formal.
    for (const bool sysv : {false, true}) for (const bool sign : {false, true}) for (const unsigned width : {32u,64u}) {
        const std::string name = std::string(sysv ? "sysv" : "win") + (sign ? "_signed" : "_unsigned") + std::to_string(width);
        const char* narrow = sysv ? "edi" : "ecx";
        const char* wide = sysv ? "rdi" : "rcx";
        const char* other = sysv ? (width==32 ? "esi" : "rsi") : (width==32 ? "edx" : "rdx");
        const auto cfg = graph({instruction(0,"add",{reg(width==32?narrow:wide,width,OperandAccess::ReadWrite),reg(other,width)}),
            instruction(4,"add",{reg(wide,64,OperandAccess::ReadWrite),imm(0x100000000ULL,64)}),
            instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg(wide,64)}),
            instruction(12,"mov",{reg(wide,64,OperandAccess::Write),imm(7)}),
            instruction(16,"xor",{reg("rax",64,OperandAccess::ReadWrite),reg(wide,64)}),instruction(20,"ret")});
        auto opt = options(name); opt.target.abi = sysv ? DecompileABI::SysV64 : DecompileABI::Win64;
        const std::string type = std::string(sign ? "int" : "uint") + std::to_string(width) + "_t";
        auto prototype = std::make_shared<FunctionPrototype>();
        CHECK(ParseFunctionPrototype("uint64_t " + name + "(" + type + " input, " + type + " count)", *prototype));
        opt.prototype = prototype;
        cases.push_back({name,DecompileWithMap(cfg,opt),[width](uint64_t x,uint64_t y){
            const uint64_t sum = width == 32 ? static_cast<uint32_t>(x+y) : x+y;
            return (sum + 0x100000000ULL) ^ 7;
        }});
    }
    appendSliceCorpus(cases);
    appendAddressCorpus(cases);
    const size_t baseCases = cases.size();
    for (size_t i = 0; i < baseCases; ++i) {
        std::vector<ValueAnnotation> aliases;
        for (const auto& value : cases[i].output.values)
            if (value.aliasEligible)
                aliases.push_back({value.anchor,"bound_value_" + std::to_string(value.id)});
        if (aliases.empty()) continue;
        auto named = cases[i].output;
        if (!named.presentation) continue;
        auto program = std::make_shared<DecompilePresentation>(*named.presentation);
        program->name += "_named"; named.presentation = program;
        CHECK(ApplyDecompileValueAnnotations(named,aliases));
        CHECK(named.presentation == program && named.presentationFallbackReason.empty());
        cases.push_back({program->name,std::move(named),cases[i].expected});
    }
    appendMultiplyCorpus(cases);
    appendSelectCorpus(cases);
    appendMidCorpus(cases);
    appendRegionCorpus(cases);
    appendLoopCorpus(cases);
    appendHighCorpus(cases);
    return cases;
}

static void checkMetadata(const CorpusCase& item) {
    const auto python = DecompileToPython(item.output);
    CHECK(python.presentation == item.output.presentation);
    CHECK(python.normalizedIR == item.output.normalizedIR);
    for (const auto* output : {&item.output,&python}) {
        CHECK(output->complete);
        CHECK(output->lineVA.size() == static_cast<size_t>(std::count(output->text.begin(),output->text.end(),'\n')));
        CHECK(output->lineOrigins.size() == output->lineVA.size());
        CHECK(output->lineOriginSets.size() == output->lineVA.size());
        CHECK(std::any_of(output->lineOrigins.begin(),output->lineOrigins.end(),[](const auto& origin){ return origin.valid && origin.va == 0; }));
        for (const auto& token : output->tokenRanges) CHECK(token.byteOffset + token.byteLength <= output->text.size() && token.line < output->lineVA.size());
        if (item.name.rfind("branch_",0) == 0) {
            CHECK(std::any_of(output->lineOriginSets.begin(),output->lineOriginSets.end(),[](const auto& origins){ return containsOrigin(origins,4) && containsOrigin(origins,8); }));
        }
    }
    auto changed = item.output; changed.text = "This is deliberately not parseable C.\n";
    CHECK(DecompileToPython(changed).text == python.text);
    auto without = item.output; without.presentation.reset();
    CHECK(EstimateDecompileResultBytes(item.output) > EstimateDecompileResultBytes(without));
}

static void fallbackTests() {
    auto base = graph({instruction(0,"mov",{reg("eax",32,OperandAccess::Write),imm(5)}),instruction(4,"ret")});
    auto selected = options("scalar", "uint32_t", false);
    CHECK(DecompileWithMap(base,selected).presentation != nullptr);
    auto reject = [&](ControlFlowGraph candidate, const DecompileOptions& option) {
        const auto result = DecompileWithMap(candidate,option);
        checkStrictRefusal(candidate, option, result);
        CHECK(DecompileToPython(result).presentation == nullptr);
        CHECK(!result.text.empty());
    };
    auto partial = base; partial.blocks[0].insns[0].typedOperands[0] = reg("al",8,OperandAccess::Write); reject(partial,selected);
    auto memory = base; memory.blocks[0].insns[0].typedOperands[1].kind = OperandKind::Memory; reject(memory,selected);
    auto unknown = base; unknown.blocks[0].insns[0].mnemonic = "mystery"; reject(unknown,selected);
    auto incomplete = base; incomplete.complete = false; incomplete.incompleteReason = "clipped"; reject(incomplete,selected);
    auto locked = base; locked.blocks[0].insns[0].prefixes = {InstructionPrefix::Lock}; reject(locked,selected);
    auto call = base; call.blocks[0].insns[0].mnemonic = "call"; call.blocks[0].insns[0].flow.kind = FlowKind::DirectCall; reject(call,selected);
    auto bareReturn = base; bareReturn.blocks[0].insns.back().registersRead.clear(); bareReturn.blocks[0].insns.back().registersWritten.clear(); reject(bareReturn,selected);
    auto loop = graph({instruction(0,"mov",{reg("eax",32,OperandAccess::Write),imm(5)}),jump(4,"jmp",0)}); reject(loop,selected);
    auto missingInput = base; missingInput.blocks[0].insns[0].typedOperands[1] = reg("edx",32); reject(missingInput,selected);
    auto mid = selected; mid.representation = DecompileRepresentationLevel::Mid; CHECK(DecompileWithMap(base,mid).presentation);
    auto high=selected; high.representation=DecompileRepresentationLevel::High; reject(base,high);
    auto bindings = selected; bindings.bindings = std::make_shared<DecompileBindingContext>();
    auto editedBindings = std::make_shared<DecompileBindingContext>(); editedBindings->types = std::make_shared<TypeRegistry>(); bindings.bindings = editedBindings;
    bindings.dataRefFor = [](uint64_t) { return std::string{}; };
    CHECK(DecompileWithMap(base,bindings).presentation != nullptr); // Real worker always supplies both.
    bindings.dataRefFor = [](uint64_t value) { return value == 5 ? std::string("named_data") : std::string{}; }; reject(base,bindings);
    editedBindings->knownLocals.emplace_back(); bindings.dataRefFor = {}; reject(base,bindings);
    auto cancelled = selected; cancelled.cancelled = []{ return true; }; CHECK(!DecompileWithMap(base,cancelled).complete);
    auto x86 = selected; x86.target = {Arch::X86,DecompileABI::X86Cdecl}; CHECK(DecompileWithMap(base,x86).presentation != nullptr);
    auto stack = base; stack.blocks[0].insns.insert(stack.blocks[0].insns.begin()+1,instruction(2,"mov",{reg("rsp",64,OperandAccess::Write),imm(0)})); reject(stack,selected);
    for (const char* keyword : {"restrict","_Atomic","_Alignas","_Alignof","_Bool","_Complex","_Generic","_Imaginary","_Noreturn","_Static_assert","_Thread_local","def","return","uint64_t","int32_t","size_t"}) reject(base,options(keyword,"uint32_t",false));
    auto nonvolatile = base; nonvolatile.blocks[0].insns.insert(nonvolatile.blocks[0].insns.begin()+1,instruction(2,"mov",{reg("rbx",64,OperandAccess::Write),imm(0)})); reject(nonvolatile,selected);
    auto narrow = options("narrow"); auto prototype = std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t narrow(uint32_t input)",*prototype)); narrow.prototype=prototype;
    auto wideRead = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(4,"ret")}); reject(wideRead,narrow);
    auto selfZero = graph({instruction(0,"xor",{reg("eax",32,OperandAccess::ReadWrite),reg("eax",32)}),instruction(4,"ret")}); CHECK(DecompileWithMap(selfZero,selected).presentation != nullptr);
    // Analyst aliases preserve the typed model in both render languages.
    auto annotated = DecompileWithMap(base,selected);
    const auto value = std::find_if(annotated.values.begin(),annotated.values.end(),[](const auto& item){ return item.aliasEligible; });
    CHECK(value != annotated.values.end());
    if (value != annotated.values.end()) {
        const ValueAnnotation alias{value->anchor,"answer"};
        CHECK(ApplyDecompileValueAnnotations(annotated,{alias}));
        CHECK(annotated.presentation != nullptr);
        CHECK(DecompileToPython(annotated).text.find("answer") != std::string::npos);
        CHECK(ApplyDecompileValueAnnotations(annotated,{}));
        CHECK(annotated.presentation != nullptr);
    }
}

static void typedAliasTests() {
    const auto cfg = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"add",{reg("rax",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(8,"mov",{reg("r8",64,OperandAccess::Write),reg("rax",64)}),
        instruction(12,"mov",{reg("rax",64,OperandAccess::Write),imm(7)}),
        instruction(16,"xor",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)}),instruction(20,"ret")});
    auto opt = options("binding_lifetimes");
    const auto base = DecompileWithMap(cfg,opt);
    CHECK(base.presentation && base.presentationBindings);
    auto find = [&](uint64_t va) -> const DecompileValueInfo* {
        const auto value = std::find_if(base.values.begin(),base.values.end(),[&](const auto& item){return item.anchor.definitionValid && item.anchor.definitionVA==va;});
        return value==base.values.end()?nullptr:&*value;
    };
    const auto* first=find(0); const auto* copy=find(8); const auto* second=find(12);
    CHECK(first && copy && second);
    if (!first || !copy || !second) return;
    CHECK(first->id!=second->id && first->aliasEligible && copy->aliasEligible && second->aliasEligible);
    const std::vector<ValueAnnotation> aliases={{first->anchor,"sum_value"},{copy->anchor,"saved_sum"},{second->anchor,"answer"}};
    auto named=base;
    CHECK(ApplyDecompileValueAnnotations(named,aliases));
    CHECK(named.presentation==base.presentation && named.normalizedIR==base.normalizedIR);
    CHECK(named.presentationBindings!=base.presentationBindings);
    CHECK(named.presentationBindings->valueGroups==base.presentationBindings->valueGroups);
    CHECK(std::all_of(base.presentationBindings->aliases.begin(),base.presentationBindings->aliases.end(),[](const auto& name){return name.empty();}));
    const auto namedText=named.text;
    CHECK(!ApplyDecompileValueAnnotations(named,aliases) && named.text==namedText);
    auto python=DecompileToPython(base);
    CHECK(python.language==DecompileLanguage::Python);
    CHECK(ApplyDecompileValueAnnotations(python,aliases));
    CHECK(python.language==DecompileLanguage::Python && python.text==DecompileToPython(named).text);
    auto damaged=named; damaged.text="not C syntax";
    CHECK(DecompileToPython(damaged).text==python.text);
    CHECK(ApplyDecompileValueAnnotations(python,{}));
    CHECK(python.text==DecompileToPython(base).text && python.presentation==base.presentation);
    CHECK(ApplyDecompileValueAnnotations(named,{}));
    CHECK(named.text==base.text && named.presentation==base.presentation);

    // Directly emitted tokens distinguish destinations, inputs and RET without
    // searching the spelling or an assignment operator in the output text.
    named=base; CHECK(ApplyDecompileValueAnnotations(named,aliases));
    for (const auto& output : {named,DecompileToPython(named)}) {
        bool updateRead=false,updateWrite=false,copyRead=false,copyWrite=false,returnRead=false;
        for (const auto& token : output.tokenRanges) {
            if (token.values.empty()) continue;
            CHECK(token.values.size()==1);
            const auto binding=token.values.front();
            const auto word=output.text.substr(token.byteOffset,token.byteLength);
            if (containsOrigin(token.origins,4) && binding.valueId==first->id) {
                updateRead|=binding.reads; updateWrite|=binding.writes; CHECK(word=="sum_value");
            }
            if (containsOrigin(token.origins,8)) {
                if(binding.valueId==first->id){copyRead|=binding.reads;CHECK(word=="sum_value");}
                if(binding.valueId==copy->id){copyWrite|=binding.writes;CHECK(word=="saved_sum");}
            }
            if (containsOrigin(token.origins,20) && binding.valueId==second->id) {returnRead|=binding.reads;CHECK(!binding.writes && word=="answer");}
        }
        CHECK(updateRead&&updateWrite&&copyRead&&copyWrite&&returnRead);
    }
    auto bindingOptions=std::make_shared<DecompileBindingContext>();bindingOptions->annotations=aliases;opt.bindings=bindingOptions;
    const auto admitted=DecompileWithMap(cfg,opt);
    CHECK(admitted.presentation && admitted.text==named.text);
    for (const char* collision : {"rcx","rax","input","binding_lifetimes","uint64_t","_Atomic","def","__private"}) {
        auto rejected=base; CHECK(!ApplyDecompileValueAnnotations(rejected,{{first->anchor,collision}}));
        CHECK(rejected.text==base.text && rejected.presentationBindings==base.presentationBindings);
    }
    for (int wrong=0;wrong<4;++wrong) {
        auto stale=aliases.front();
        if(wrong==0)++stale.anchor.fingerprint;
        if(wrong==1)++stale.anchor.definitionVA;
        if(wrong==2)stale.anchor.widthBits=32;
        if(wrong==3)++stale.anchor.functionVA;
        auto rejected=base;CHECK(!ApplyDecompileValueAnnotations(rejected,{stale}) && rejected.text==base.text);
    }
    auto duplicate=base;CHECK(!ApplyDecompileValueAnnotations(duplicate,{aliases.front(),aliases.front()}));
    auto conflicting=base;
    CHECK(ApplyDecompileValueAnnotations(conflicting,{{first->anchor,"one_name"},{second->anchor,"one_name"}}));
    CHECK(std::count_if(conflicting.values.begin(),conflicting.values.end(),[](const auto& value){return value.analystNamed && value.displayName=="one_name";})==1);
    const auto diamond=graph({instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,"jb",16),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),imm(11)}),jump(12,"jmp",24),
        instruction(16,"mov",{reg("rax",64,OperandAccess::Write),imm(22)}),jump(20,"jmp",24),instruction(24,"ret")});
    auto joined=DecompileWithMap(diamond,options("unresolved_merge"));
    CHECK(joined.presentation);
    const auto joinedText=joined.text;
    for(const auto& value:joined.values) if(value.anchor.storage=="rax") {
        CHECK(!value.aliasEligible);
        if(value.anchor.definitionValid)CHECK(!ApplyDecompileValueAnnotations(joined,{{value.anchor,"ambiguous"}}));
    }
    CHECK(joined.text==joinedText);
    // A formerly fabricated entry anchor cannot become active merely because
    // typed entry aliases are now supported; the ABI/type fingerprint differs.
    auto entryAlias=aliases.front();entryAlias.anchor.kind=ValueAnchorKind::EntryParameter;
    entryAlias.anchor.definitionValid=false;entryAlias.anchor.definitionVA=0;entryAlias.anchor.parameterOrdinal=1;
    auto entryBindings=std::make_shared<DecompileBindingContext>();entryBindings->annotations={entryAlias};
    auto entryOptions=options("entry_alias");entryOptions.bindings=entryBindings;
    const auto staleEntry = DecompileWithMap(cfg,entryOptions);
    CHECK(staleEntry.presentation && std::none_of(staleEntry.values.begin(),staleEntry.values.end(),[](const auto& value){return value.analystNamed;}));
    auto bounded=options("no_binding_budget");bounded.guidanceBudget=0;
    const auto exhausted=DecompileWithMap(cfg,bounded);
    CHECK(exhausted.presentation && std::none_of(exhausted.values.begin(),exhausted.values.end(),[](const auto& v){return v.aliasEligible;}));
}

static void typedParameterTests() {
    auto prototypeOptions = [](const std::string& signature, DecompileABI abi = DecompileABI::Win64) {
        auto selected = options("parameters"); selected.target.abi = abi;
        auto prototype = std::make_shared<FunctionPrototype>();
        CHECK(ParseFunctionPrototype(signature,*prototype)); selected.prototype = prototype;
        return selected;
    };
    auto entry = [](const DecompResult& result, uint16_t ordinal) -> const DecompileValueInfo* {
        const auto value = std::find_if(result.values.begin(),result.values.end(),[&](const auto& item) {
            return item.anchor.kind == ValueAnchorKind::EntryParameter && item.anchor.parameterOrdinal == ordinal;
        });
        return value == result.values.end() ? nullptr : &*value;
    };
    // Exercise every admitted register/ordinal mapping, not only the first two.
    for (const bool sysv : {false,true}) {
        const std::vector<const char*> registers = sysv ? std::vector<const char*>{"rdi","rsi","rdx","rcx","r8","r9"}
                                                       : std::vector<const char*>{"rcx","rdx","r8","r9"};
        std::string signature = "uint64_t parameter_mapping(";
        for (size_t i=0;i<registers.size();++i) signature += (i?", ":"") + std::string("uint64_t p") + std::to_string(i+1);
        signature += ")";
        for (size_t selected=0;selected<registers.size();++selected) {
            const auto cfg = graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg(registers[selected],64)}),instruction(4,"ret")});
            auto opt = prototypeOptions(signature,sysv?DecompileABI::SysV64:DecompileABI::Win64);
            const auto base = DecompileWithMap(cfg,opt);
            CHECK(base.presentation && base.presentationBindings);
            if (!base.presentation || !base.presentationBindings) continue;
            const auto* value = entry(base,static_cast<uint16_t>(selected+1));
            CHECK(value && value->aliasEligible);
            if (!value) continue;
            CHECK(value->anchor.storage==registers[selected] && value->anchor.widthBits==64 && !value->anchor.definitionValid);
            CHECK(value->knownNamed && value->displayName=="p"+std::to_string(selected+1) && value->definitions.empty());
            for (size_t i=0;i<registers.size();++i) {
                const auto& parameter = base.presentation->parameters[i];
                CHECK(parameter.ordinal==i+1 && parameter.storage==registers[i] && parameter.widthBits==64);
                if (i!=selected) { CHECK(parameter.value==0 && entry(base,static_cast<uint16_t>(i+1))==nullptr); continue; }
                CHECK(parameter.value>0 && parameter.value<=base.normalizedIR->values.size());
                if (!parameter.value || parameter.value>base.normalizedIR->values.size()) continue;
                const auto& external = base.normalizedIR->values[parameter.value-1];
                CHECK(external.kind==DecompileIRValueKind::Undefined && !external.origin.valid && external.location.storage==parameter.storage);
                CHECK((*base.presentationBindings->valueGroups)[parameter.value]==value->id);
            }
            auto named = base;
            const ValueAnnotation alias{value->anchor,"incoming_value"};
            CHECK(ApplyDecompileValueAnnotations(named,{alias}));
            CHECK(named.presentation==base.presentation && named.presentationBindings!=base.presentationBindings);
            CHECK(named.text.find("uint64_t incoming_value = ")!=std::string::npos);
            CHECK(named.text.find("uint64_t incoming_value;")==std::string::npos);
            CHECK(std::all_of(base.presentationBindings->aliases.begin(),base.presentationBindings->aliases.end(),[](const auto& name){return name.empty();}));
            for (const auto& output : {named,DecompileToPython(named)}) {
                bool signatureToken=false,initialWrite=false,initialRead=false,machineRead=false;
                for (const auto& token : output.tokenRanges) for (const auto& binding : token.values) {
                    if (binding.valueId!=value->id) continue;
                    const auto word=output.text.substr(token.byteOffset,token.byteLength);
                    if (token.line==0) {
                        signatureToken=true; CHECK(word==value->displayName && !binding.reads && !binding.writes);
                        CHECK(std::none_of(token.origins.begin(),token.origins.end(),[](const auto& origin){return origin.granularity==SourceOriginGranularity::Instruction;}));
                    } else if (token.origins.empty()) {
                        if (binding.writes) {initialWrite=true;CHECK(word=="incoming_value");}
                        if (binding.reads) {initialRead=true;CHECK(word==value->displayName);}
                    } else if (containsOrigin(token.origins,0)) {
                        machineRead=true;CHECK(binding.reads && !binding.writes && word=="incoming_value");
                    }
                }
                CHECK(signatureToken && initialWrite && initialRead && machineRead);
            }
            auto python=DecompileToPython(base);
            CHECK(ApplyDecompileValueAnnotations(python,{alias}) && python.text==DecompileToPython(named).text);
            CHECK(ApplyDecompileValueAnnotations(python,{}) && python.text==DecompileToPython(base).text);
            CHECK(entry(python,static_cast<uint16_t>(selected+1))->displayName==value->displayName);
            CHECK(ApplyDecompileValueAnnotations(named,{}) && named.text==base.text);
            for (const auto& collision : {value->displayName,std::string(registers[selected]),std::string("parameter_mapping"),std::string("uint64_t")}) {
                auto rejected=base;CHECK(!ApplyDecompileValueAnnotations(rejected,{{value->anchor,collision}}));
            }
            auto bindings=std::make_shared<DecompileBindingContext>();bindings->annotations={alias};opt.bindings=bindings;
            const auto admitted=DecompileWithMap(cfg,opt);
            CHECK(admitted.presentation && entry(admitted,static_cast<uint16_t>(selected+1))->analystNamed);
        }
    }
    const auto cfg=graph({instruction(0,"add",{reg("ecx",32,OperandAccess::ReadWrite),reg("edx",32)}),
        instruction(4,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(0x100000000ULL,64)}),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(12,"ret")});
    auto opt=prototypeOptions("uint64_t contract(uint32_t input, uint32_t count)");
    const auto base=DecompileWithMap(cfg,opt);
    const auto* value=entry(base,1);
    CHECK(base.presentation && value && value->aliasEligible);
    if (!base.presentation || !value) return;
    CHECK(value->anchor.widthBits==64 && value->typeName=="uint32_t" && base.presentation->parameters[0].widthBits==32);
    CHECK(containsOrigin(value->definitions,0) && containsOrigin(value->definitions,4));
    const ValueAnnotation alias{value->anchor,"wide_storage"};
    auto named=base;CHECK(ApplyDecompileValueAnnotations(named,{alias}));
    CHECK(named.text.find("uint32_t input, uint32_t count")!=std::string::npos && named.text.find("uint64_t wide_storage = ")!=std::string::npos);
    for (unsigned wrong=0;wrong<6;++wrong) {
        auto stale=alias;
        if(wrong==0)++stale.anchor.fingerprint;
        if(wrong==1)++stale.anchor.parameterOrdinal;
        if(wrong==2)stale.anchor.widthBits=32;
        if(wrong==3)stale.anchor.storage="rdx";
        if(wrong==4)stale.anchor.architecture=Arch::X86;
        if(wrong==5)++stale.anchor.functionVA;
        auto rejected=base;CHECK(!ApplyDecompileValueAnnotations(rejected,{stale}) && rejected.text==base.text);
    }
    auto renamed=DecompileWithMap(cfg,prototypeOptions("uint64_t renamed(uint32_t first, uint32_t second)"));
    CHECK(entry(renamed,1) && entry(renamed,1)->anchor==value->anchor);
    CHECK(ApplyDecompileValueAnnotations(renamed,{alias}));
    CHECK(ApplyDecompileValueAnnotations(renamed,{}) && entry(renamed,1)->displayName=="first");
    for (const char* signature : {"uint64_t contract(int32_t input, uint32_t count)",
         "uint64_t contract(uint64_t input, uint32_t count)","uint64_t contract(uint32_t input, uint64_t count)",
         "uint64_t contract(uint32_t input, uint32_t count, uint64_t unused)"}) {
        auto changed=DecompileWithMap(cfg,prototypeOptions(signature));
        CHECK(changed.presentation && entry(changed,1) && entry(changed,1)->anchor.fingerprint!=value->anchor.fingerprint);
        CHECK(!ApplyDecompileValueAnnotations(changed,{alias}));
    }
    const auto canonical=DecompileWithMap(cfg,prototypeOptions("uint64_t contract(unsigned int input, unsigned int count)"));
    CHECK(entry(canonical,1) && entry(canonical,1)->anchor==value->anchor);
    const std::string four="uint64_t abi_order(uint64_t first, uint64_t second, uint64_t third, uint64_t fourth)";
    const auto win=DecompileWithMap(cfg,prototypeOptions(four,DecompileABI::Win64));
    auto sysv=DecompileWithMap(cfg,prototypeOptions(four,DecompileABI::SysV64));
    CHECK(win.presentation && sysv.presentation && entry(win,1) && entry(sysv,4));
    if (entry(win,1) && entry(sysv,4)) {
        CHECK(entry(win,1)->anchor.storage==entry(sysv,4)->anchor.storage);
        CHECK(entry(win,1)->anchor.fingerprint!=entry(sysv,4)->anchor.fingerprint);
        auto wrongAbi=entry(win,1)->anchor;wrongAbi.parameterOrdinal=4;
        CHECK(!ApplyDecompileValueAnnotations(sysv,{{wrongAbi,"stale_abi"}}));
    }
    // A declaration is not a machine zero-extension. Reject both a full read
    // and a full RMW before any instruction has defined the upper input bits,
    // including when an otherwise-valid entry annotation is supplied.
    auto annotatedOptions=opt;
    auto annotations=std::make_shared<DecompileBindingContext>();annotations->annotations={alias};annotatedOptions.bindings=annotations;
    const auto wideRead=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(4,"ret")});
    const auto wideUpdate=graph({instruction(0,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}),
        instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(8,"ret")});
    for (const auto& candidate : {wideRead,wideUpdate}) {
        const auto rejected=DecompileWithMap(candidate,annotatedOptions);
        CHECK(!rejected.presentation && rejected.presentationFallbackReason.find("complete scalar binding")!=std::string::npos);
    }
    // Unresolved control joins keep all contributing entry/definition aliases
    // inactive; no single branch spelling may replace joined storage.
    const auto joined=graph({instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,"jb",16),
        instruction(8,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}),jump(12,"jmp",20),
        instruction(16,"mov",{reg("rcx",64,OperandAccess::Write),imm(2)}),
        instruction(20,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(24,"ret")});
    auto uncertain=DecompileWithMap(joined,options("uncertain_entry"));
    CHECK(uncertain.presentation && entry(uncertain,1) && !entry(uncertain,1)->aliasEligible);
    if (entry(uncertain,1)) CHECK(!ApplyDecompileValueAnnotations(uncertain,{{entry(uncertain,1)->anchor,"unproved"}}));
    for (const char* signature : {"uint64_t unsupported(uint32_t* input, uint32_t count)",
         "uint64_t unsupported(uint32_t input, ...)","uint64_t unsupported(double input, uint32_t count)",
         "uint64_t unsupported(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t stack)"}) {
        const auto rejected=DecompileWithMap(cfg,prototypeOptions(signature));
        CHECK(!rejected.presentation && !rejected.presentationFallbackReason.empty());
    }
    for (const auto abi : {DecompileABI::Unknown,DecompileABI::X86Cdecl}) {
        auto unknown=opt;unknown.target.abi=abi;CHECK(!DecompileWithMap(cfg,unknown).presentation);
    }
    // Even a caller-supplied normalized model must prove its exact input owner.
    auto ir=*base.normalizedIR;std::string reason;
    ir.abi=DecompileABI::SysV64;CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason));
    ir=*base.normalizedIR;
    auto& external=ir.values[base.presentation->parameters[0].value-1];external.location.storage="rdx";
    CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason));
}

static void typedAddressTests() {
    const auto src=addressOperand("rcx","rdx",4,-16);
    const auto sequence=std::vector<Instruction>{instruction(0,"lea",{reg("rcx",64,OperandAccess::Write),src}),
        instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(8,"ret")};
    const auto cfg=graph(sequence);auto opt=options("address_ownership");
    const auto base=DecompileWithMap(cfg,opt);CHECK(base.presentation && base.normalizedIR);
    if(!base.presentation || !base.normalizedIR) return;
    const auto& statement=base.presentation->statements[0];CHECK(statement.expression.address);
    if(!statement.expression.address)return;
    const auto& address=*statement.expression.address;
    CHECK(address.base.value && address.index.value && statement.destinationValue && address.base.value!=statement.destinationValue);
    CHECK(address.base.storage=="rcx" && address.index.storage=="rdx" && address.addressWidthBits==64 && address.scale==4);
    CHECK(base.normalizedIR->blocks[0].operations[0].memoryInput==0 && base.normalizedIR->blocks[0].operations[0].memoryOutput==0);
    CHECK(base.normalizedIR->blocks[0].operations[0].machine.flagsWritten==0);
    auto ir=*base.normalizedIR;std::string reason;
    for(auto& binding:ir.blocks[0].operations[0].registers)if(binding.reads && binding.slice.storage=="rcx")binding.input=address.index.value;
    CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason));
    ir=*base.normalizedIR;
    for(auto& binding:ir.blocks[0].operations[0].registers)if(binding.reads && binding.slice.storage=="rcx")binding.input=statement.destinationValue;
    CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason));
    std::vector<ValueAnnotation> aliases;
    for(const auto& value:base.values)if(value.aliasEligible)aliases.push_back({value.anchor,"lea_value_"+std::to_string(value.id)});
    auto named=base;CHECK(!aliases.empty() && ApplyDecompileValueAnnotations(named,aliases));
    const auto py=DecompileToPython(named);CHECK(py.presentation==base.presentation && py.normalizedIR==base.normalizedIR);
    CHECK(py.text.find("lea_value_")!=std::string::npos);
    CHECK(ApplyDecompileValueAnnotations(named,{}) && named.text==base.text);
    for(unsigned malformed=0;malformed<13;++malformed) {
        auto instructions=sequence;auto& operand=instructions[0].typedOperands[1];
        if(malformed==0)operand.addressWidthBits=0;
        if(malformed==1)operand.addressWidthBits=32; // spelling still rcx/rdx: no inference
        if(malformed==2)operand.pcRelative=true;
        if(malformed==3)operand.segmentRegister="fs";
        if(malformed==4)operand.baseRegister="ecx";
        if(malformed==5)operand.indexRegister="edx";
        if(malformed==6)operand.scale=3;
        if(malformed==7){operand.baseRegister.clear();operand.indexRegister.clear();}
        if(malformed==8)operand.displacementValid=false;
        if(malformed==9)instructions[0].typedOperands[0]=reg("rbx",64,OperandAccess::Write);
        if(malformed==10)instructions[0].flagsWritten=SemanticFlagBit(SemanticFlag::Carry);
        if(malformed==11)operand.access=OperandAccess::Write;
        if(malformed==12)instructions[0].flagsRead=SemanticFlagBit(SemanticFlag::Carry);
        auto rejected=DecompileWithMap(graph(instructions),opt);
        CHECK(!rejected.presentation && !rejected.presentationFallbackReason.empty());
        if(malformed==0 || malformed==1 || malformed==3) {
            CHECK(!rejected.values.empty() && !base.values.empty());
            if(!rejected.values.empty() && !base.values.empty())CHECK(rejected.values[0].anchor.fingerprint!=base.values[0].anchor.fingerprint);
            CHECK(!ApplyDecompileValueAnnotations(rejected,aliases));
        }
    }
    for(const char* flag:{"rflags","eflags","flags"})for(bool reads:{false,true}) {
        auto instructions=sequence;
        (reads?instructions[0].registersRead:instructions[0].registersWritten).push_back(flag);
        const auto rejected=DecompileWithMap(graph(instructions),opt);
        CHECK(!rejected.presentation && !rejected.presentationFallbackReason.empty());
    }
    auto narrow=opt;auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t address_ownership(uint32_t input, uint64_t count)",*prototype));narrow.prototype=prototype;
    CHECK(!DecompileWithMap(cfg,narrow).presentation);
    auto established=sequence;established.insert(established.begin(),instruction(0,"mov",{reg("ecx",32,OperandAccess::Write),reg("ecx",32)}));
    for(size_t i=0;i<established.size();++i)established[i].address=i*4;
    CHECK(DecompileWithMap(graph(established),narrow).presentation);
    const auto joined=graph({instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,"jb",16),
        instruction(8,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}),jump(12,"jmp",20),
        instruction(16,"mov",{reg("rcx",64,OperandAccess::Write),imm(2)}),
        instruction(20,"lea",{reg("rax",64,OperandAccess::Write),src}),instruction(24,"ret")});
    CHECK(!DecompileWithMap(joined,opt).presentation);
    // Real address-size override retains decoder evidence even if another
    // consumer corrupts the register spellings to native-width names.
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());
    const std::vector<uint8_t> overridden={0x67,0x48,0x8D,0x04,0x51,0xC3};
    auto actual=BuildCFG(overridden.data(),overridden.size(),0,decoder);
    CHECK(!actual.blocks.empty() && actual.blocks[0].insns[0].typedOperands[1].addressWidthBits==32);
    CHECK(!DecompileWithMap(actual,opt).presentation);
    actual.blocks[0].insns[0].typedOperands[1].baseRegister="rcx";
    actual.blocks[0].insns[0].typedOperands[1].indexRegister="rdx";
    CHECK(!DecompileWithMap(actual,opt).presentation);
    for(const auto& item:nativeAddressCases()) {
        auto decoded=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        CHECK(decoded.blocks[0].insns[0].typedOperands[1].addressWidthBits==64);
    }
    auto x86=options("address32_arch","uint32_t",false);x86.target={Arch::X86,DecompileABI::X86Cdecl};
    const auto code32=graph({instruction(0,"mov",{reg("ecx",32,OperandAccess::Write),imm(UINT32_MAX)}),
        instruction(4,"lea",{reg("eax",32,OperandAccess::Write),addressOperand("ecx","ecx",2,7,32)}),instruction(8,"ret")});
    CHECK(DecompileWithMap(code32,x86).presentation);
#ifdef _WIN64
    for(const auto& item:nativeAddressCases()) {
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            for(uint64_t x:{uint64_t{0},uint64_t{1},uint64_t{INT32_MAX},uint64_t{0xFFFFFFFF00000001ULL},UINT64_MAX})
                for(uint64_t y:{uint64_t{0},uint64_t{1},uint64_t{0x8000000000000000ULL},UINT64_MAX})CHECK(call(x,y)==item.expected(x,y));
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
#endif
}

static bool emit(const std::vector<CorpusCase>& cases, const char* path, bool python) {
    std::ofstream output(path,std::ios::binary);
    if (!output) return false;
    if (!python) output << "#include <stdint.h>\n#include <stdio.h>\n";
    for (const auto& item : cases) output << (python ? DecompileToPython(item.output).text : item.output.text) << "\n";
    if(!writeHighOrder(output,python,false))return false;
    std::vector<uint64_t> values = {0,1,2,7,31,32,63,64,65,127,128,255,256,0x7FFFFFFFULL,0x80000000ULL,0xFFFFFFFFULL,0x100000000ULL,0x7FFFFFFFFFFFFFFFULL,0x8000000000000000ULL,UINT64_MAX};
    // Retain the original 40-input corpus and add exact byte/word shift and sign boundaries.
    const std::vector<uint64_t> narrowBoundaries={8,15,16,17,0x7FFF,0x8000,0xFFFF,0x10000};
    // Deterministic random values exercise mixed high/low bits in addition to
    // every important count and signed/unsigned boundary.
    uint64_t random = 0xD0C0A55E12345678ULL;
    for (unsigned i = 0; i < 20; ++i) { random ^= random << 13; random ^= random >> 7; random ^= random << 17; values.push_back(random); }
    values.insert(values.end(),narrowBoundaries.begin(),narrowBoundaries.end());
    // Retain every independently computed oracle value while bounding compiler
    // work: data tables plus one loop, not one function-call AST per test case.
    output << (python ? "inputs = [" : "static const uint64_t inputs[] = {");
    for (const auto value : values) output << value << (python ? "," : "ULL,");
    output << (python ? "]\n" : "};\n");
    if (!python) for (size_t index=0;index<cases.size();++index)
        output << "static uint64_t evaluate_" << index << "(uint64_t x, uint64_t y) { return (uint64_t)"
               << cases[index].name << "(x,y); }\n";
    output << (python ? "cases = [\n" : "static const uint64_t expected[][" + std::to_string(values.size()*values.size()) + "] = {\n");
    size_t checks = 0;
    for (const auto& item : cases) {
        output << (python ? "(" + item.name + ", [" : "{");
        for (const auto x : values) for (const auto y : values) {
            output << item.expected(x,y) << (python ? "," : "ULL,"); ++checks;
        }
        output << (python ? "]),\n" : "},\n");
    }
    output << (python ? "]\n" : "};\n");
    if (python) {
        output << "for function, expected in cases:\n"
                  "    for i, x in enumerate(inputs):\n"
                  "        for j, y in enumerate(inputs):\n"
                  "            assert (function(x,y) & 18446744073709551615) == expected[i*len(inputs)+j], (function.__name__,i,j)\n"
               << "print('PASS typed Python semantics: " << checks << " cases')\n";
    } else {
        output << "static uint64_t (*const functions[])(uint64_t,uint64_t) = {";
        for (size_t index=0;index<cases.size();++index) output << "evaluate_" << index << ",";
        output << "};\nstatic const char* const names[] = {";
        for (const auto& item : cases) output << "\"" << item.name << "\",";
        output << "};\nint main(void) {\n    if(high_order_checks()!=0)return 1;\n"
                  "    for (size_t f=0; f<sizeof(functions)/sizeof(functions[0]); ++f)\n"
                  "        for (size_t i=0; i<sizeof(inputs)/sizeof(inputs[0]); ++i)\n"
                  "            for (size_t j=0; j<sizeof(inputs)/sizeof(inputs[0]); ++j)\n"
                  "                if (functions[f](inputs[i],inputs[j]) != expected[f][i*(sizeof(inputs)/sizeof(inputs[0]))+j]) {\n"
                  "                    printf(\"%s input indices %zu/%zu\\n\",names[f],i,j); return 1;\n"
                  "                }\n"
               << "    puts(\"PASS typed C semantics: " << checks << " cases\"); return 0;\n}\n";
    }
    return output.good();
}

static void nativeDecoderTests() {
    ZydisDisassembler decoder(Arch::X64);
    CHECK(decoder.ready());
    for (uint8_t count : {0,1,31,32,63,64,255}) {
        // mov rax, rcx; sar eax, imm8; ret. All native effects belong to this
        // disposable fixture allocation; no external process is touched.
        const uint8_t code[] = {0x48,0x89,0xC8,0xC1,0xF8,count,0xC3};
        const auto cfg = BuildCFG(code,sizeof(code),0,decoder);
        auto selected = options("native_shift");
        selected.dataRefFor = [](uint64_t) { return std::string{}; };
        auto bindings = std::make_shared<DecompileBindingContext>(); bindings->types = std::make_shared<TypeRegistry>(); selected.bindings = bindings;
        const auto result = DecompileWithMap(cfg,selected);
        if (!result.presentation) std::printf("Native count %u fallback: %s\n",unsigned(count),result.presentationFallbackReason.c_str());
        CHECK(cfg.complete && result.presentation);
#ifdef _WIN64
        void* allocation = VirtualAlloc(nullptr,sizeof(code),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation != nullptr);
        if (!allocation) continue;
        std::memcpy(allocation,code,sizeof(code));
        DWORD previous = 0;
        const bool executable = VirtualProtect(allocation,sizeof(code),PAGE_EXECUTE_READ,&previous) != FALSE;
        CHECK(executable);
        if (executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,sizeof(code)) != FALSE);
            const auto call = reinterpret_cast<uint64_t(*)(uint64_t)>(allocation);
            for (uint64_t value : {uint64_t{0},uint64_t{1},UINT64_MAX,uint64_t{0x1234567880000000ULL},uint64_t{0xFFFFFFFF7FFFFFFFULL}})
                CHECK(call(value) == arithmeticRight(value,32,count));
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE) != FALSE);
#endif
    }
}

static void partialRegisterTests() {
    const auto cfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"mov",{reg("ah",8,OperandAccess::Write),reg("dl",8)}),
        instruction(8,"movzx",{reg("eax",32,OperandAccess::Write),reg("ah",8)}),instruction(12,"ret")});
    const auto opt=options("slice_identity"); const auto base=DecompileWithMap(cfg,opt);
    CHECK(base.presentation && base.presentationBindings);
    if(!base.presentation) return;
    const auto& partial=base.presentation->statements[1];
    CHECK(partial.destinationOffsetBits==8 && partial.expression.widthBits==8);
    CHECK(partial.preservedStorage.value && partial.preservedStorage.widthBits==64 && partial.preservedStorage.offsetBits==0);
    CHECK(partial.destinationValue!=partial.preservedStorage.value);
    CHECK(base.presentation->statements[2].expression.left.offsetBits==8);
    auto group=[&](uint32_t value){return (*base.presentationBindings->valueGroups)[value];};
    const auto oldGroup=group(partial.preservedStorage.value), newGroup=group(partial.destinationValue);
    CHECK(oldGroup && newGroup && oldGroup!=newGroup);
    for(const auto& output:{base,DecompileToPython(base)}) {
        bool oldRead=false,newWrite=false;
        for(const auto& token:output.tokenRanges) if(containsOrigin(token.origins,4))
            for(const auto& binding:token.values) {
                oldRead |= binding.valueId==oldGroup && binding.reads;
                newWrite |= binding.valueId==newGroup && binding.writes;
            }
        CHECK(oldRead && newWrite);
    }
    for(const auto& value:base.values) if(value.id==oldGroup || value.id==newGroup) {
        CHECK(!value.aliasEligible);
        auto unchanged=base;CHECK(!ApplyDecompileValueAnnotations(unchanged,{{value.anchor,"partial_unknown_lifetime"}}));
        CHECK(unchanged.text==base.text && unchanged.presentationBindings==base.presentationBindings);
    }
    auto reject=[&](const ControlFlowGraph& candidate,const DecompileOptions& selected){
        const auto result=DecompileWithMap(candidate,selected);
        checkStrictRefusal(candidate, selected, result);
    };
    auto noPrior=cfg;noPrior.blocks[0].insns[0].mnemonic="nop";noPrior.blocks[0].insns[0].typedOperands.clear();reject(noPrior,opt);
    // A narrow formal cannot supply the unwritten upper bits, even if a later
    // MOVZX would only consume the new byte. This slice deliberately declines it.
    auto narrow=opt;auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t narrow(uint32_t input, uint64_t count)",*prototype));narrow.prototype=prototype;
    reject(graph({instruction(0,"mov",{reg("ch",8,OperandAccess::Write),reg("dl",8)}),
        instruction(4,"movzx",{reg("eax",32,OperandAccess::Write),reg("ch",8)}),instruction(8,"ret")}),narrow);
    const auto narrowRead=graph({instruction(0,"movzx",{reg("eax",32,OperandAccess::Write),reg("ch",8)}),instruction(4,"ret")});
    CHECK(DecompileWithMap(narrowRead,narrow).presentation);
    const auto entryPartial=graph({instruction(0,"mov",{reg("ch",8,OperandAccess::Write),reg("dl",8)}),
        instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(8,"ret")});
    const auto entryResult=DecompileWithMap(entryPartial,opt);CHECK(entryResult.presentation);
    for(const auto& value:entryResult.values) if(value.anchor.kind==ValueAnchorKind::EntryParameter && value.anchor.parameterOrdinal==1) {
        CHECK(!value.aliasEligible);
        auto unchanged=entryResult;CHECK(!ApplyDecompileValueAnnotations(unchanged,{{value.anchor,"unsafe_entry_alias"}}));
    }
    auto fakeSlice=cfg;fakeSlice.blocks[0].insns[1].typedOperands[0]=reg("ah",16,OperandAccess::Write);reject(fakeSlice,opt);
    auto memory=cfg;memory.blocks[0].insns[2].typedOperands[1].kind=OperandKind::Memory;reject(memory,opt);
    auto ir=*base.normalizedIR;std::string reason;
    for(auto& binding:ir.blocks[0].operations[1].registers) if(binding.writes) binding.preservesUnwrittenBits=false;
    CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason) && !reason.empty());
    ir=*base.normalizedIR;
    ir.values[partial.preservedStorage.value-1].location.storage="rdx";
    CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason));
    // A later full definition starts an independent, aliasable lifetime.
    auto lifetimes=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(4,"mov",{reg("ah",8,OperandAccess::Write),reg("dl",8)}),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),imm(7)}),instruction(12,"ret")});
    const auto fresh=DecompileWithMap(lifetimes,opt);CHECK(fresh.presentation);
    const auto value=std::find_if(fresh.values.begin(),fresh.values.end(),[](const auto& v){return v.anchor.definitionValid && v.anchor.definitionVA==8;});
    CHECK(value!=fresh.values.end() && value->aliasEligible);
    if(value!=fresh.values.end()) {
        auto named=fresh;CHECK(ApplyDecompileValueAnnotations(named,{{value->anchor,"fresh_full_value"}}));
        CHECK(named.presentation==fresh.presentation && named.normalizedIR==fresh.normalizedIR);
        auto py=DecompileToPython(fresh);CHECK(ApplyDecompileValueAnnotations(py,{{value->anchor,"fresh_full_value"}}));
        CHECK(py.text==DecompileToPython(named).text);
        CHECK(ApplyDecompileValueAnnotations(named,{}) && named.text==fresh.text);
    }
    auto x86=options("x86_slice","uint32_t",false);x86.target={Arch::X86,DecompileABI::X86Cdecl};
    const auto x86Graph=graph({instruction(0,"mov",{reg("eax",32,OperandAccess::Write),imm(0x12345678)}),
        instruction(4,"mov",{reg("ah",8,OperandAccess::Write),imm(0xAB,8)}),instruction(8,"ret")});
    CHECK(DecompileWithMap(x86Graph,x86).presentation);
#ifdef _WIN64
    for(const auto& item:nativeSliceCases()) {
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation!=nullptr); if(!allocation) continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size())!=FALSE);
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            for(uint64_t x:{uint64_t{0},uint64_t{1},uint64_t{0x123456789ABCDEF0ULL},UINT64_MAX})
                for(uint64_t y:{uint64_t{0},uint64_t{1},uint64_t{7},uint64_t{8},uint64_t{15},uint64_t{16},uint64_t{31},uint64_t{32},uint64_t{63},uint64_t{64},uint64_t{127},uint64_t{128},uint64_t{255},uint64_t{0x12345678ABCDEF00ULL},UINT64_MAX}) {
                    const auto actual=call(x,y), expected=item.expected(x,y);
                    if(actual!=expected)std::printf("Native slice mismatch %s x=%llu y=%llu\n",item.name,static_cast<unsigned long long>(x),static_cast<unsigned long long>(y));
                    CHECK(actual==expected);
                }
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE)!=FALSE);
    }
#endif
}


static void typedMultiplyTests() {
    const auto opt=options("multiply_ids");
    const std::vector<Instruction> sequence={instruction(0,"imul",{reg("rcx",64,OperandAccess::Write),reg("rdx",64),imm(3,8,true)}),
        instruction(4,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        instruction(8,"mov",{reg("rcx",64,OperandAccess::Write),imm(7)}),instruction(12,"ret")};
    const auto cfg=graph(sequence);const auto base=DecompileWithMap(cfg,opt);
    CHECK(base.presentation && base.normalizedIR && base.presentationBindings);
    if(!base.presentation || !base.normalizedIR || !base.presentationBindings)return;
    const auto& statement=base.presentation->statements[0];
    CHECK(statement.expression.opcode==IntermediateOpcode::Multiply && statement.expression.left.value && statement.destinationValue);
    CHECK(statement.expression.left.value!=statement.destinationValue && statement.expression.left.storage!=statement.destination);
    const auto& operation=base.normalizedIR->blocks[0].operations[0];
    CHECK(!operation.memoryInput && !operation.memoryOutput && !operation.flagsInput && operation.flagsOutput);
    const auto entry=std::find_if(base.values.begin(),base.values.end(),[](const auto& v){return v.anchor.kind==ValueAnchorKind::EntryParameter && v.anchor.parameterOrdinal==2;});
    const auto product=std::find_if(base.values.begin(),base.values.end(),[](const auto& v){return v.anchor.definitionValid && v.anchor.definitionVA==0 && v.anchor.storage=="rcx";});
    CHECK(entry!=base.values.end() && product!=base.values.end());
    if(entry!=base.values.end() && product!=base.values.end()) {
        CHECK(entry->aliasEligible && product->aliasEligible && entry->id!=product->id);
        const std::vector<ValueAnnotation> aliases={{entry->anchor,"factor_value"},{product->anchor,"product_value"}};
        auto named=base;CHECK(ApplyDecompileValueAnnotations(named,aliases));
        CHECK(named.normalizedIR==base.normalizedIR && named.presentation==base.presentation && named.presentationBindings!=base.presentationBindings);
        for(const auto& output:{named,DecompileToPython(named)}) {
            bool input=false,outputValue=false;
            for(const auto& token:output.tokenRanges) if(containsOrigin(token.origins,0)) for(const auto& binding:token.values) {
                const auto spelling=output.text.substr(token.byteOffset,token.byteLength);
                if(binding.valueId==entry->id && spelling=="factor_value") {input|=binding.reads;CHECK(!binding.writes);}
                if(binding.valueId==product->id && spelling=="product_value") {outputValue|=binding.writes;CHECK(!binding.reads);}
            }
            CHECK(input && outputValue);
        }
        auto python=DecompileToPython(base);CHECK(ApplyDecompileValueAnnotations(python,aliases));
        CHECK(python.text==DecompileToPython(named).text);
        CHECK(ApplyDecompileValueAnnotations(named,{}) && named.text==base.text);
        auto stale=aliases.back();++stale.anchor.fingerprint;CHECK(!ApplyDecompileValueAnnotations(named,{stale}) && named.text==base.text);
    }
    // Same-storage source/destination retains distinct IR versions but one
    // established mutable alias lifetime, just like an explicit RMW update.
    auto selfSequence=sequence;selfSequence[0].typedOperands[1]=reg("rcx",64);
    const auto self=DecompileWithMap(graph(selfSequence),opt);CHECK(self.presentation && self.presentationBindings);
    if(self.presentation && self.presentationBindings) {
        const auto& update=self.presentation->statements[0];
        CHECK(update.expression.left.value!=update.destinationValue);
        CHECK((*self.presentationBindings->valueGroups)[update.expression.left.value]==
              (*self.presentationBindings->valueGroups)[update.destinationValue]);
    }
    for(unsigned malformed=0;malformed<5;++malformed) {
        auto ir=*base.normalizedIR;auto& op=ir.blocks[0].operations[0];
        if(malformed==0)for(auto& b:op.registers)if(b.reads)b.input=statement.destinationValue;
        if(malformed==1)op.inputs.clear();
        if(malformed==2)ir.values[statement.expression.left.value-1].location.storage="rcx";
        if(malformed==3)op.outputs.clear();
        if(malformed==4)ir.values[statement.expression.left.value-1].flagState=true;
        std::string reason;CHECK(!BuildDecompilePresentation(cfg,ir,opt,reason) && !reason.empty());
    }
    auto refuse=[&](std::vector<Instruction> code,DecompileOptions selected) {
        const auto rejected=DecompileWithMap(graph(code),selected);
        CHECK(!rejected.presentation && !rejected.presentationFallbackReason.empty());
    };
    for(unsigned malformed=0;malformed<19;++malformed) {
        auto code=sequence;auto& in=code[0];
        if(malformed==0)in.typedOperands={reg("rcx",64)};
        if(malformed==1)in.mnemonic="mul";
        if(malformed==2)in.typedOperands[0].access=OperandAccess::ReadWrite;
        if(malformed==3)in.typedOperands[1].access=OperandAccess::ReadWrite;
        if(malformed==4)in.typedOperands[1]=reg("ecx",32);
        if(malformed==5)in.typedOperands[2].immediateSigned=false;
        if(malformed==6)in.typedOperands[2].pcRelative=true;
        if(malformed==7)in.typedOperands[2].widthBits=0;
        if(malformed==8)in.typedOperands[2].widthBits=64;
        if(malformed==9)in.prefixes.push_back(InstructionPrefix::Lock);
        if(malformed==10)in.prefixes.push_back(InstructionPrefix::Rep);
        if(malformed==11)in.flagsRead=SemanticFlagBit(SemanticFlag::Carry);
        if(malformed==12)in.registersRead={"rflags"};
        if(malformed==13)in.registersRead={"r8"};
        if(malformed==14)in.registersWritten={"rdx"};
        if(malformed==15)in.typedOperands[1]=reg("r8",64); // unknown incoming register
        if(malformed==16)in.typedOperands[1]=reg("xmm0",64);
        if(malformed==17)in.typedOperands[0]=reg("rsp",64,OperandAccess::Write);
        if(malformed==18){in.typedOperands[1].kind=OperandKind::Memory;in.typedOperands[1].baseRegister="rcx";}
        refuse(std::move(code),opt);
    }
    auto partial=sequence;partial[0].typedOperands={reg("cx",16,OperandAccess::Write),reg("dx",16),imm(3,8,true)};
    auto narrow=opt;auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t multiply_ids(uint32_t input, uint64_t count)",*prototype));narrow.prototype=prototype;
    refuse(selfSequence,narrow);refuse(partial,narrow); // full64 read / preserved upper bits unknown
    partial[0].registersWritten={"rcx"};refuse(partial,opt); // wider implicit write contradicts low16
    // IMUL must retire a prior exact comparison and must not supply a new
    // predicate from its partially undefined flags.
    const auto flagsCode=std::vector<Instruction>{instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),
        instruction(4,"imul",{reg("rcx",64,OperandAccess::ReadWrite),reg("rdx",64)}),jump(8,"je",20),
        instruction(12,"mov",{reg("eax",32,OperandAccess::Write),imm(11)}),jump(16,"jmp",24),
        instruction(20,"mov",{reg("eax",32,OperandAccess::Write),imm(22)}),instruction(24,"ret")};
    refuse(flagsCode,opt);
    // A join's alternatives are not one exact incoming value for multiplication.
    refuse({instruction(0,"cmp",{reg("rcx",64),reg("rdx",64)}),jump(4,"je",16),
        instruction(8,"add",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}),jump(12,"jmp",20),
        instruction(16,"mov",{reg("rcx",64,OperandAccess::Write),imm(2)}),
        instruction(20,"imul",{reg("rcx",64,OperandAccess::ReadWrite),reg("rdx",64)}),
        instruction(24,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(28,"ret")},opt);
    auto x86=options("imul_x86","uint32_t",false);x86.target={Arch::X86,DecompileABI::X86Cdecl};
    CHECK(DecompileWithMap(graph({instruction(0,"mov",{reg("ecx",32,OperandAccess::Write),imm(UINT32_MAX)}),
        instruction(4,"imul",{reg("eax",32,OperandAccess::Write),reg("ecx",32),imm(0x80,8,true)}),instruction(8,"ret")}),x86).presentation);
#ifdef _WIN64
    size_t calls=0;
    for(const auto& item:nativeMultiplyCases()) {
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            const uint64_t values[]={0,1,2,0x7FFF,0x8000,0xFFFF,0x7FFFFFFF,0x80000000,0xFFFFFFFF,0xFFFFFFFF00000001ULL,0x7FFFFFFFFFFFFFFFULL,0x8000000000000000ULL,UINT64_MAX};
            for(const auto x:values)for(const auto y:values) {CHECK(call(x,y)==item.expected(x,y));++calls;}
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
    std::printf("Native IMUL: %zu owned-allocation calls\n",calls);
#endif
}

static void typedSelectTests() {
    const auto sequence=[](unsigned width) {
        return std::vector<Instruction>{instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
            comparisonInstruction(4,reg("rcx",64),reg("rdx",64)),
            selectInstruction(8,"cmovnz",width==64?"rax":width==32?"eax":"ax",width==64?"rdx":width==32?"edx":"dx",width),instruction(12,"ret")};
    };
    auto opt=options("owned_select");const auto cfg=graph(sequence(64));
    const auto result=DecompileWithMap(cfg,opt);CHECK(result.presentation);if(!result.presentation)return;
    const auto& statement=result.presentation->statements[1];
    CHECK(statement.expression.predicate && statement.expression.opcode==IntermediateOpcode::Select);
    const auto& ir=*result.normalizedIR;const auto& operation=ir.blocks[0].operations[2];
    CHECK(statement.expression.predicate->flags==ir.blocks[0].operations[1].flagsOutput);
    CHECK(statement.expression.right.value && statement.expression.right.value!=statement.destinationValue);
    CHECK(operation.flagsInput==statement.expression.predicate->flags && operation.predicate==operation.flagsInput);
    CHECK(std::find(operation.inputs.begin(),operation.inputs.end(),statement.expression.right.value)!=operation.inputs.end());
    CHECK(std::find(operation.inputs.begin(),operation.inputs.end(),statement.expression.left.value)!=operation.inputs.end());
    CHECK(containsOrigin(statement.origins,4) && containsOrigin(statement.origins,8));
    CHECK(!statement.preservedStorage.value);
    for(const auto& value:result.values)if(value.anchor.storage=="rax")CHECK(!value.aliasEligible);
    for(const auto* output:{&result}) {
        const auto python=DecompileToPython(*output);CHECK(python.presentation==result.presentation && python.normalizedIR==result.normalizedIR);
        for(const auto* formatted:{output,&python})
            CHECK(std::any_of(formatted->lineOriginSets.begin(),formatted->lineOriginSets.end(),[](const auto& origins){return containsOrigin(origins,4)&&containsOrigin(origins,8);}));
    }
    unsigned rejectedCase=0;
    const auto reject=[&](const ControlFlowGraph& candidate,const DecompileOptions& selected) {
        ++rejectedCase;
        const auto declined=DecompileWithMap(candidate,selected);
        if(declined.presentation)std::printf("Select refusal case %u unexpectedly admitted\n",rejectedCase);
        checkStrictRefusal(candidate, selected, declined);
        CHECK(!DecompileToPython(declined).presentation);
    };
    for(unsigned fault=0;fault<15;++fault) {
        auto code=sequence(64);auto& select=code[2];
        switch(fault) {
            case 0:select.flagsRead=0;break;
            case 1:code[1].flagsWritten=0;break;
            case 2:code[1].flagsWritten=SemanticFlagBit(SemanticFlag::Zero);break;
            case 3:select.flagsRead|=SemanticFlagBit(SemanticFlag::Parity);break;
            case 4:select.flagsWritten=SemanticFlagBit(SemanticFlag::Carry);break;
            case 5:select.registersWritten={"rflags"};break;
            case 6:select.registersRead={"r8"};break;
            case 7:select.typedOperands[0].access=OperandAccess::Read;break;
            case 8:select.typedOperands[1].kind=OperandKind::Memory;break;
            case 9:select.typedOperands[1]=reg("edx",32);break;
            case 10:select.mnemonic="cmovo";break;
            case 11:select.prefixes={InstructionPrefix::Lock};break;
            case 12:code[1].registersRead={"rflags"};break;
            case 13:code[1].flagsRead=SemanticFlagBit(SemanticFlag::Carry);break;
            case 14:code[1]=comparisonInstruction(4,reg("rcx",64),reg("rdx",64),true);select=selectInstruction(8,"cmovl","rax","rdx",64);break;
        }
        reject(graph(code),opt);
    }
    auto nops=sequence(64);for(size_t i=2;i<nops.size();++i)nops[i].address+=4;
    nops.insert(nops.begin()+2,instruction(8,"nop"));CHECK(DecompileWithMap(graph(nops),opt).presentation);
    for(unsigned fault=0;fault<7;++fault) {
        auto malformed=nops;auto& nop=malformed[2];
        if(fault==0)nop.flagsRead=SemanticFlagBit(SemanticFlag::Zero);
        if(fault==1)nop.registersRead={"r8"};
        if(fault==2)nop.registersWritten={"rax"};
        if(fault==3)nop.flow.directTargetValid=true;
        if(fault==4)nop.typedOperands={imm(1)};
        if(fault==5)nop.typedOperands={reg("rax",64,OperandAccess::Write)};
        if(fault==6) {auto memory=addressOperand("rax","",1,0);memory.access=OperandAccess::ReadWrite;nop.typedOperands={memory};}
        reject(graph(malformed),opt);
    }
    // Actual multi-byte NOPs encode an address without dereferencing it. Their
    // decoded address/register reads are allowed, but extra effects are not.
    ZydisDisassembler nopDecoder(Arch::X64);
    for(const auto& bytes:{std::vector<uint8_t>{0x0f,0x1f,0x00},std::vector<uint8_t>{0x0f,0x1f,0x44,0x00,0x00},
                          std::vector<uint8_t>{0x66,0x0f,0x1f,0x44,0x00,0x00},std::vector<uint8_t>{0x0f,0x1f,0xc0}}) {
        Instruction decoded;CHECK(nopDecoder.decodeOne(bytes.data(),bytes.size(),8,decoded));
        auto actual=nops;actual[2]=decoded;actual[3].address=8+decoded.length;actual[4].address=actual[3].address+actual[3].length;
        auto actualGraph=graph(actual);const auto admitted=DecompileWithMap(actualGraph,opt);CHECK(admitted.presentation && admitted.normalizedIR);
        if(!admitted.presentation||!admitted.normalizedIR)continue;
        for(unsigned fault=0;fault<9;++fault) {
            auto changed=*admitted.normalizedIR;auto& operation=changed.blocks[0].operations[2];
            if(fault==0)operation.machine.readsMemory=true;
            if(fault==1)operation.machine.flagsRead=SemanticFlagBit(SemanticFlag::Zero);
            if(fault==2)operation.machine.registersRead.push_back("r8");
            if(fault==3)operation.machine.flow.kind=FlowKind::DirectCall;
            if(fault==4)operation.memoryInput=1;
            if(fault==5)operation.outputs.push_back(1);
            if(fault==6)operation.machine.unknownMemoryEffects=true;
            if(fault==7)operation.machine.operands[0].decoded.access=OperandAccess::Write;
            if(fault==8)operation.machine.operands[0].decoded.baseRegister="r8";
            std::string why;CHECK(!BuildDecompilePresentation(actualGraph,changed,opt,why)&&!why.empty());
        }
        actual[2].registersRead.push_back("r8");reject(graph(actual),opt);
    }
    nops[2]=instruction(8,"mov",{reg("r8",64,OperandAccess::Write),imm(7)});reject(graph(nops),opt);
    auto unknown=sequence(16);unknown.erase(unknown.begin());reject(graph(unknown),opt);
    auto self=sequence(32);self[2].typedOperands[1]=reg("eax",32);CHECK(DecompileWithMap(graph(self),opt).presentation);
    auto writeRead=sequence(64);writeRead[2].typedOperands[0].access=OperandAccess::ReadWrite;CHECK(DecompileWithMap(graph(writeRead),opt).presentation);
    const auto join=graph({comparisonInstruction(0,reg("rcx",64),reg("rdx",64)),jump(4,"je",16),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),imm(1)}),jump(12,"jmp",20),
        instruction(16,"mov",{reg("rax",64,OperandAccess::Write),imm(2)}),comparisonInstruction(20,reg("rcx",64),reg("rdx",64)),
        selectInstruction(24,"cmovnz","rax","rdx",64),instruction(28,"ret")});reject(join,opt);
    auto split=sequence(64);split[2].address=12;split[3].address=16;split.insert(split.begin()+2,jump(8,"jmp",12));reject(graph(split),opt);
    // Mutated normalized input cannot invent a comparison, incoming value or definition.
    for(unsigned fault=0;fault<16;++fault) {
        auto altered=ir;auto& op=altered.blocks[0].operations[2];auto& producer=altered.blocks[0].operations[1];
        switch(fault) {
            case 0:op.flagsInput=0;break;
            case 1:op.predicate=op.outputs[0];break;
            case 2:producer.flagsOutput=0;break;
            case 3:altered.values[op.flagsInput-1].origin.va=99;break;
            case 4:altered.values[op.flagsInput-1].inputs.clear();break;
            case 5:op.inputs.clear();break;
            case 6:op.outputs.clear();break;
            case 7:op.registers[0].input=op.registers[0].output;break;
            case 8:altered.values[op.outputs[0]-1].location.storage="r8";break;
            case 9:altered.values[op.outputs[0]-1].inputs.clear();break;
            case 10:op.machine.flagsRead=0;break;
            case 11:op.machine.operands[1].decoded.registerName="rcx";break;
            case 12:op.machine.x86SelectCondition=X86SelectCondition::Equal;break;
            case 13:producer.machine.operands[0].decoded.registerName="r8";break;
            case 14:producer.machine.operands[0].decoded.widthBits=32;break;
            case 15:altered.values[op.outputs[0]-1].origin.va=99;break;
        }
        std::string why;CHECK(!BuildDecompilePresentation(cfg,altered,opt,why) && !why.empty());
    }
    // A narrow formal proves low32, which CMOV32 zero-extends on either arm.
    auto narrow=options("narrow_select");auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t narrow_select(uint32_t input, uint32_t count)",*prototype));narrow.prototype=prototype;
    const auto narrowCode=graph({comparisonInstruction(0,reg("ecx",32),reg("edx",32)),selectInstruction(4,"cmovnz","ecx","edx",32),
        instruction(8,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),instruction(12,"ret")});
    CHECK(DecompileWithMap(narrowCode,narrow).presentation);
    auto narrowUnknown=narrowCode;narrowUnknown.blocks[0].insns[1]=selectInstruction(4,"cmovnz","cx","dx",16);reject(narrowUnknown,narrow);
    narrowUnknown.blocks[0].insns[1]=selectInstruction(4,"cmovnz","rcx","rdx",64);reject(narrowUnknown,narrow);
    // The incoming/predicated destination is conservative; a later independent
    // full definition retains its own alias lifetime and cross-language reset.
    auto lifetime=sequence(64);lifetime.pop_back();
    lifetime.push_back(instruction(12,"mov",{reg("r8",64,OperandAccess::Write),reg("rax",64)}));
    lifetime.push_back(instruction(16,"mov",{reg("rax",64,OperandAccess::Write),reg("rdx",64)}));
    lifetime.push_back(instruction(20,"add",{reg("rax",64,OperandAccess::ReadWrite),reg("r8",64)}));lifetime.push_back(instruction(24,"ret"));
    auto named=DecompileWithMap(graph(lifetime),opt);CHECK(named.presentation);
    const auto later=std::find_if(named.values.begin(),named.values.end(),[](const auto& value){return value.aliasEligible && value.anchor.definitionValid && value.anchor.definitionVA==16;});
    CHECK(later!=named.values.end());
    if(later!=named.values.end()) {
        const auto anchor=later->anchor;const auto program=named.presentation;const auto before=named.text;
        CHECK(ApplyDecompileValueAnnotations(named,{{anchor,"later_choice"}}));CHECK(named.presentation==program);
        const auto python=DecompileToPython(named);CHECK(python.language==DecompileLanguage::Python && python.text.find("later_choice")!=std::string::npos);
        auto stale=anchor;++stale.fingerprint;auto staleOnly=DecompileWithMap(graph(lifetime),opt);
        CHECK(!ApplyDecompileValueAnnotations(staleOnly,{{stale,"stale_choice"}}) && staleOnly.text==before);
        CHECK(ApplyDecompileValueAnnotations(named,{}));CHECK(named.text==before && named.presentation==program);
    }
    for(const char* alias:{"cmovz","cmovnz","cmovc","cmovnae","cmovna","cmovnbe","cmovnb","cmovnc","cmovnge","cmovng","cmovnle","cmovnl"}) {
        auto code=sequence(64);code[2]=selectInstruction(8,alias,"rax","rdx",64);CHECK(DecompileWithMap(graph(code),opt).presentation);
    }
}
static void nativeSelectTests() {
#ifdef _WIN64
    size_t calls=0;
    for(const auto& item:nativeSelectCases()) {
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            const uint64_t values[]={0,1,2,0x7FFF,0x8000,0xFFFF,0x7FFFFFFF,0x80000000,0xFFFFFFFF,0xFFFFFFFF00000001ULL,0x7FFFFFFFFFFFFFFFULL,0x8000000000000000ULL,UINT64_MAX};
            for(const auto x:values)for(const auto y:values){CHECK(call(x,y)==item.expected(x,y));++calls;}
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
    std::printf("Native CMOV: %zu owned-allocation calls\n",calls);
#endif
}

static void typedMidTests() {
    const auto cfg=midDiamond();const auto opt=midOptions("mid_ownership");const auto base=DecompileWithMap(cfg,opt);
    CHECK(base.presentation && base.normalizedIR && base.presentationBindings);if(!base.presentation||!base.normalizedIR)return;
    const auto& program=*base.presentation;const auto& ir=*base.normalizedIR;
    CHECK(program.statements.size()==4 && program.merges.size()==1);
    const auto& branch=program.statements[1];const auto& merge=program.merges.front();
    CHECK(branch.kind==DecompilePresentationStatement::Kind::If && branch.conditionFlags==ir.blocks[0].operations[1].flagsOutput);
    CHECK(program.statements[2].expression.left.value==merge.value && program.statements[2].expression.left.mergeName==merge.name);
    CHECK(program.statements.back().kind==DecompilePresentationStatement::Kind::Return);
    CHECK(merge.inputs[0].predecessor!=merge.inputs[1].predecessor && merge.inputs[0].value.value!=merge.inputs[1].value.value);
    CHECK(merge.inputs[0].value.value!=merge.value && merge.inputs[1].value.value!=merge.value);
    for(const auto* arm:{&branch.whenTrue,&branch.whenFalse}) {
        CHECK(arm->size()==2);const auto& copy=arm->back();
        CHECK(!copy.origin.valid && copy.destinationValue==merge.value && copy.destination==merge.name && !copy.origins.empty());
        CHECK(std::none_of(arm->begin(),arm->end(),[](const auto& statement){return statement.kind==DecompilePresentationStatement::Kind::Return || statement.origin.va==28;}));
    }
    const auto python=DecompileToPython(base);
    for(const auto* output:{&base,&python}) {
        CHECK(std::count_if(output->lineOrigins.begin(),output->lineOrigins.end(),[](const auto& origin){return origin.valid&&origin.va==28;})==1);
        CHECK(std::count_if(output->lineOrigins.begin(),output->lineOrigins.end(),[](const auto& origin){return origin.valid&&origin.va==32;})==1);
        CHECK(std::any_of(output->lineOrigins.begin(),output->lineOrigins.end(),[](const auto& origin){return origin.valid&&origin.va==0;}));
        CHECK(std::any_of(output->lineOriginSets.begin(),output->lineOriginSets.end(),[](const auto& origins){return containsOrigin(origins,4)&&containsOrigin(origins,8);}));
    }
    const auto& groups=*base.presentationBindings->valueGroups;const auto mergedGroup=groups[merge.value];
    CHECK(mergedGroup);
    bool mergeRead=false,mergeWrite=false;
    for(const auto& token:base.tokenRanges)for(const auto& binding:token.values)if(binding.valueId==mergedGroup){mergeRead|=binding.reads;mergeWrite|=binding.writes;}
    CHECK(mergeRead&&mergeWrite);
    for(const auto& value:base.values)if(value.anchor.storage=="rax")CHECK(!value.aliasEligible);
    std::vector<ValueAnnotation> names;
    for(const auto& value:base.values)if(value.aliasEligible)names.push_back({value.anchor,"join_input_"+std::to_string(value.id)});
    CHECK(!names.empty());auto named=base;CHECK(ApplyDecompileValueAnnotations(named,names));
    CHECK(named.normalizedIR==base.normalizedIR && named.presentation==base.presentation);
    CHECK(ApplyDecompileValueAnnotations(named,{}) && named.text==base.text);
    if(!names.empty()) {
        auto collision=base;names.front().name=merge.name;
        CHECK(!ApplyDecompileValueAnnotations(collision,{names.front()}) && collision.text==base.text);
    }
    unsigned rejected=0;
    const auto reject=[&](const ControlFlowGraph& candidate,const DecompileOptions& options){
        ++rejected;const auto result=DecompileWithMap(candidate,options);
        if(result.presentation)std::printf("Mid refusal %u unexpectedly admitted\n",rejected);
        checkStrictRefusal(candidate, options, result);
        CHECK(!DecompileToPython(result).presentation);
    };
    for(unsigned fault=0;fault<13;++fault) {
        auto code=midCode(cfg);
        switch(fault) {
            case 0:code[2].flagsRead=0;break;
            case 1:code[1].flagsWritten=SemanticFlagBit(SemanticFlag::Carry);break;
            case 2:code[2].registersRead={"r8"};break;
            case 3:code[2].registersWritten={"rax"};break;
            case 4:code[4].registersWritten={"rax"};break;
            case 5:code[4].flagsRead=SemanticFlagBit(SemanticFlag::Carry);break;
            case 6:code[3].typedOperands[1].kind=OperandKind::Memory;break;
            case 7:code[3].mnemonic="call";code[3].flow.kind=FlowKind::DirectCall;break;
            case 8:code[4]=jump(16,"jmp",0);break;
            case 9:code[3].mnemonic="unknown";break;
            case 10:code[1].registersRead={"r8"};break;
            case 11:code[1].flagsRead=SemanticFlagBit(SemanticFlag::Carry);break;
            case 12:code[2].typedOperands[0]=reg("rax",64);break;
        }
        reject(graph(code),opt);
    }
    for(unsigned fault=0;fault<24;++fault) {
        auto altered=ir;auto& join=altered.blocks[merge.block];auto& phi=altered.values[merge.value-1];
        auto& compare=altered.blocks[0].operations[1];auto& decision=altered.blocks[0].operations[2];
        switch(fault) {
            case 0:altered.blocks[0].successors.push_back(altered.blocks[0].successors.front());break;
            case 1:join.predecessors.push_back(join.predecessors.front());break;
            case 2:phi.phiInputs[0].externalEntry=true;break;
            case 3:phi.phiInputs[0].blockIndex=phi.phiInputs[1].blockIndex;break;
            case 4:std::swap(phi.phiInputs[0].value,phi.phiInputs[1].value);break;
            case 5:phi.phiInputs[0].value=0;break;
            case 6:phi.inputs.clear();break;
            case 7:phi.location.storage="r8";break;
            case 8:phi.location.widthBits=32;break;
            case 9:phi.widthBits=32;break;
            case 10:phi.memoryState=true;break;
            case 11:phi.kind=DecompileIRValueKind::Undefined;break;
            case 12:phi.id=0;break;
            case 13:join.entryPhis.push_back(merge.value);break;
            case 14:decision.flagsInput=0;break;
            case 15:altered.values[decision.flagsInput-1].inputs.clear();break;
            case 16:altered.values[decision.flagsInput-1].origin.va=99;break;
            case 17:compare.machine.operands[0].decoded.registerName="r8";break;
            case 18:compare.inputs.push_back(merge.value);break;
            case 19:decision.outputs.push_back(merge.value);break;
            case 20:decision.inputs.push_back(merge.value);break;
            case 21:decision.machine.flow.directTarget++;break;
            case 22:compare.machine.operands[0].decoded.widthBits=32;break;
            case 23:phi.location.offsetBits=8;break;
        }
        std::string reason;const auto result=BuildDecompilePresentation(cfg,altered,opt,reason);
        if(result)std::printf("Mid IR refusal %u unexpectedly admitted\n",fault);
        CHECK(!result && !reason.empty());
    }
    auto high=opt;high.representation=DecompileRepresentationLevel::High;reject(cfg,high);
    auto narrow=midNarrow();CHECK(DecompileWithMap(narrow,midNarrowOptions()).presentation);
    auto code=midCode(narrow);code[1]=midJump(4,2,20);code.erase(code.begin()+4);reject(graph(code),midNarrowOptions()); // narrow unchanged arm cannot prove upper bits
    auto partial=midCode(cfg);partial.erase(partial.begin());reject(graph(partial),opt); // no initial RAX definition
    auto nested=midCode(cfg);nested[3]=comparisonInstruction(12,reg("rcx",64),reg("rdx",64));nested[4]=midJump(16,2,28);reject(graph(nested),opt);
    auto outside=cfg;outside.complete=false;reject(outside,opt);
    auto budget=cfg;while(budget.blocks.size()<=128)budget.blocks.push_back(cfg.blocks.back());reject(budget,opt);
    auto cancelled=opt;cancelled.cancelled=[]{return true;};CHECK(!DecompileWithMap(cfg,cancelled).complete);
    CHECK(DecompileWithMap(midEmpty(),opt).presentation);
    const auto multiple=DecompileWithMap(midMultiple(),opt);CHECK(multiple.presentation && multiple.presentation->merges.size()>=2);
    std::printf("Typed Mid ownership: %u graph refusals and 24 IR mutations checked\n",rejected);
}

static void typedRegionTests() {
    std::puts("Checking typed acyclic regions");
    using Statement=DecompilePresentationStatement;
    const auto opt=midOptions("region_ownership");
    unsigned models=0,origins=0,refusals=0;
    for(const auto cfg:{sequentialRegions(8,9,12),nestedRegions(4,16,2),nestedRegions(4,32,12,true),nestedPhiPassthrough()}) {
        const auto output=DecompileWithMap(cfg,opt);CHECK(output.presentation&&output.normalizedIR&&output.presentationBindings);
        if(!output.presentation||!output.normalizedIR||!output.presentationBindings)continue;
        ++models;const auto& program=*output.presentation;const auto& ir=*output.normalizedIR;
        const auto python=DecompileToPython(output);const auto& groups=*output.presentationBindings->valueGroups;
        std::unordered_map<uint64_t,size_t> emitted;std::unordered_map<DecompileIRValueId,size_t> copies;
        std::unordered_map<uint64_t,const Instruction*> instructions;
        for(const auto& block:cfg.blocks)for(const auto& in:block.insns)instructions.emplace(in.address,&in);
        size_t branches=0,returns=0;
        std::function<void(const std::vector<Statement>&)> walk=[&](const auto& statements){for(const auto& statement:statements){
            if(statement.origin.valid){CHECK(instructions.count(statement.origin.va));++emitted[statement.origin.va];++origins;}
            for(const auto& source:statement.origins)if(source.valid)CHECK(instructions.count(source.va));
            if(statement.kind==Statement::Kind::If){
                ++branches;CHECK(statement.conditionFlags && statement.conditionFlags<=ir.values.size());
                const auto block=std::find_if(cfg.blocks.begin(),cfg.blocks.end(),[&](const auto& b){return b.insns.back().address==statement.origin.va;});
                CHECK(block!=cfg.blocks.end());if(block==cfg.blocks.end())continue;
                const size_t index=static_cast<size_t>(block-cfg.blocks.begin());
                const auto proof=std::find_if(program.regions.begin(),program.regions.end(),[&](const auto& r){return r.branch==index;});
                CHECK(proof!=program.regions.end());
                CHECK(statement.conditionFlags==ir.blocks[index].operations.back().flagsInput);
                CHECK(containsOrigin(statement.origins,ir.values[statement.conditionFlags-1].origin.va));
                if(proof!=program.regions.end()){
                    CHECK(proof->depth>=1&&proof->depth<=4);
                    CHECK(std::set<size_t>(ir.blocks[proof->join].predecessors.begin(),ir.blocks[proof->join].predecessors.end())==
                          std::set<size_t>(proof->predecessors.begin(),proof->predecessors.end()));
                }
                walk(statement.whenTrue);walk(statement.whenFalse);
            }else if(statement.kind==Statement::Kind::Return)++returns;
            else if(!statement.origin.valid){
                ++copies[statement.destinationValue];
                const auto merge=std::find_if(program.merges.begin(),program.merges.end(),[&](const auto& m){return m.value==statement.destinationValue;});
                CHECK(merge!=program.merges.end());if(merge==program.merges.end())continue;
                CHECK(statement.destination==merge->name&&statement.expression.widthBits==merge->knownBits);
                const auto incoming=std::find_if(merge->inputs.begin(),merge->inputs.end(),[&](const auto& input){
                    return input.value.value==statement.expression.left.value&&containsOrigin(statement.origins,cfg.blocks[input.predecessor].insns.back().address);
                });
                CHECK(incoming!=merge->inputs.end());
                if(incoming!=merge->inputs.end())CHECK(containsOrigin(statement.origins,cfg.blocks[incoming->predecessor].insns.back().address));
                CHECK(statement.destinationValue!=statement.expression.left.value);
            }
        }};
        walk(program.statements);CHECK(branches==program.regions.size()&&returns==1);
        for(const auto& [address,count]:emitted)CHECK(count==1); // common continuations emit exactly once
        for(const auto& merge:program.merges){
            CHECK(copies[merge.value]==2);CHECK(merge.knownBits==64);
            CHECK(merge.inputs[0].predecessor!=merge.inputs[1].predecessor);
            CHECK(merge.value<groups.size()&&groups[merge.value]);
            for(const auto* rendered:{&output,&python}){
                size_t writes=0,reads=0;
                for(const auto& token:rendered->tokenRanges)for(const auto& binding:token.values)if(binding.valueId==groups[merge.value]){writes+=binding.writes;reads+=binding.reads;}
                CHECK(writes==2&&reads>0);
                CHECK(rendered->lineOrigins.size()==rendered->lineVA.size()&&rendered->lineOriginSets.size()==rendered->lineVA.size());
            }
        }
        for(const auto& region:program.regions){
            const auto& first=cfg.blocks[region.join].insns.front();
            if(first.mnemonic!="nop"&&first.flow.kind==FlowKind::None&&first.mnemonic!="cmp"){
                CHECK(emitted[first.address]==1);
                for(const auto* rendered:{&output,&python})CHECK(std::count_if(rendered->lineOrigins.begin(),rendered->lineOrigins.end(),[&](const auto& origin){return origin.valid&&origin.va==first.address;})==1);
            }
        }
        std::vector<ValueAnnotation> aliases;for(const auto& value:output.values){
            if(value.aliasEligible)aliases.push_back({value.anchor,"region_argument_"+std::to_string(value.id)});
            for(const auto& merge:program.merges)if(groups[merge.value]==value.id)CHECK(!value.aliasEligible);
        }
        auto named=output;CHECK(!aliases.empty()&&ApplyDecompileValueAnnotations(named,aliases));
        CHECK(named.presentation==output.presentation&&named.normalizedIR==output.normalizedIR);
        CHECK(DecompileToPython(named).presentation==output.presentation);
        CHECK(ApplyDecompileValueAnnotations(named,{})&&named.text==output.text);
        if(!aliases.empty()){
            auto stale=output;auto annotation=aliases.front();++annotation.anchor.fingerprint;
            CHECK(!ApplyDecompileValueAnnotations(stale,{annotation})&&stale.text==output.text);
            annotation=aliases.front();annotation.name=program.merges.front().name;
            CHECK(!ApplyDecompileValueAnnotations(stale,{annotation})&&stale.text==output.text);
        }
    }
    const auto reject=[&](const ControlFlowGraph& cfg,const DecompileIRFunction& ir,const DecompileOptions& options,const char* label){
        ++refusals;std::string reason;const auto result=BuildDecompilePresentation(cfg,ir,options,reason);
        if(result)std::printf("Region refusal unexpectedly admitted: %s\n",label);
        CHECK(!result&&!reason.empty());
    };
    const auto rejectGraph=[&](const ControlFlowGraph& cfg,const char* label){reject(cfg,BuildNormalizedDecompilerIR(cfg,opt.target),opt,label);};
    rejectGraph(sequentialRegions(9,64,2),"ninth decision");rejectGraph(nestedRegions(5,64,2),"fifth nesting level");
    for(bool defined:{false,true}){
        const auto narrow=narrowRegions(defined,defined);const auto selected=narrowRegionOptions("region_bits");
        const auto result=DecompileWithMap(narrow,selected);CHECK(result.presentation);
        if(result.presentation)for(const auto& merge:result.presentation->merges)
            if(merge.storage=="rcx")CHECK(merge.knownBits==(defined?64:32));
    }
    const auto upperUnknown=narrowRegions(false,true);const auto narrowOpt=narrowRegionOptions("unknown_upper_refusal");
    reject(upperUnknown,BuildNormalizedDecompilerIR(upperUnknown,narrowOpt.target),narrowOpt,"narrow join cannot invent upper bits");
    // The inclusive instruction and block bounds have positive controls.
    const auto linear=[&](size_t blocks,size_t operations){
        RegionFixtureCode f;f.op("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});
        for(size_t i=1;i<blocks;++i){const auto name="linear"+std::to_string(i);f.go(name);f.label(name);}
        while(f.code.size()+1<operations)f.op("nop");f.op("ret");return f.finish(operations+1);
    };
    std::puts("Checking typed region inclusive budgets");
    for(const auto cfg:{linear(128,129),linear(1,8192)}){
        std::string reason;CHECK(BuildDecompilePresentation(cfg,BuildNormalizedDecompilerIR(cfg,opt.target),opt,reason));
    }
    rejectGraph(linear(129,130),"129 blocks");rejectGraph(linear(1,8193),"8193 operations");
    // Build real multi-join ownership once, then contradict each independent
    // graph/value/source witness without changing the other witnesses.
    const auto cfg=nestedRegions(3,16,2);const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);
    std::string why;const auto model=BuildDecompilePresentation(cfg,ir,opt,why);CHECK(model);
    if(model){
        const auto region=std::max_element(model->regions.begin(),model->regions.end(),[](const auto& a,const auto& b){return a.depth<b.depth;});
        const auto branch=region->branch,join=region->join;
        const auto merge=std::find_if(model->merges.begin(),model->merges.end(),[&](const auto& value){return value.block==join&&value.storage=="rax";});
        CHECK(merge!=model->merges.end());
        for(unsigned fault=0;fault<28&&merge!=model->merges.end();++fault){
            auto badCfg=cfg;auto badIr=ir;auto& phi=badIr.values[merge->value-1];auto& decision=badIr.blocks[branch].operations.back();
            switch(fault){
                case 0:badIr.blocks[branch].successors.push_back(badIr.blocks[branch].successors.front());break;
                case 1:badCfg.blocks[branch].succ.push_back(badCfg.blocks[branch].succ.front());break;
                case 2:badIr.blocks[join].predecessors.push_back(badIr.blocks[join].predecessors.front());break;
                case 3:badIr.blocks[join].predecessors.front()=branch;break;
                case 4:badIr.blocks[join].entryPhis.push_back(merge->value);break;
                case 5:phi.phiInputs[0].externalEntry=true;break;
                case 6:phi.phiInputs[0].blockIndex=branch;break;
                case 7:std::swap(phi.phiInputs[0].value,phi.phiInputs[1].value);break;
                case 8:phi.phiInputs[0].value=merge->value;break;
                case 9:phi.inputs.clear();break;
                case 10:phi.widthBits=32;break;
                case 11:phi.location.offsetBits=8;break;
                case 12:phi.location.storage="rcx";break;
                case 13:phi.memoryState=true;break;
                case 14:decision.blockIndex=join;break;
                case 15:decision.instructionIndex=0;break;
                case 16:decision.machine.sourceVA=cfg.blocks[0].start;break;
                case 17:badCfg.blocks[branch].insns.back().address=cfg.blocks[0].start;decision.machine.sourceVA=cfg.blocks[0].start;break;
                case 18:decision.flagsInput=ir.blocks[0].operations.back().flagsInput;break;
                case 19:badIr.values[decision.flagsInput-1].origin.va=cfg.blocks[0].start;break;
                case 20:badIr.blocks[join].operations[0].registers.front().input=phi.phiInputs[0].value;break;
                case 21:badCfg.blocks[join].insns.front().address++;badIr.blocks[join].operations[0].machine.sourceVA++;break;
                case 22:badIr.blocks[join].operations[0].machine.unknownMemoryEffects=true;break;
                case 23:badIr.blocks[join].operations[0].optimizationBarrier=true;break;
                case 24:phi.origin={cfg.blocks[join].start,true,SourceOriginGranularity::Instruction};break;
                case 25:badIr.values[badIr.blocks[join].operations[0].registers.front().output-1].origin.va=cfg.blocks[0].start;break;
                case 26:badIr.values[badIr.blocks[join].operations[0].registers.front().output-1].origin.granularity=SourceOriginGranularity::BasicBlock;break;
                case 27:badIr.values[badIr.blocks[join].operations[0].registers.front().output-1].id=0;break;
            }
            reject(badCfg,badIr,opt,("nested IR/source "+std::to_string(fault)).c_str());
        }
        // The order of owned edge lists is not semantic. Both graph and IR
        // can permute it without changing direct branch/fallthrough ownership.
        auto reorderedCfg=cfg;auto reorderedIr=ir;
        for(auto& block:reorderedCfg.blocks)std::reverse(block.succ.begin(),block.succ.end());
        for(auto& block:reorderedIr.blocks){std::reverse(block.successors.begin(),block.successors.end());std::reverse(block.predecessors.begin(),block.predecessors.end());}
        for(auto& value:reorderedIr.values)std::reverse(value.phiInputs.begin(),value.phiInputs.end());
        std::string reason;const auto reordered=BuildDecompilePresentation(reorderedCfg,reorderedIr,opt,reason);CHECK(reordered);
        if(reordered)CHECK(RenderDecompilePresentation(*reordered,false).text==RenderDecompilePresentation(*model,false).text);
    }
    // Cross-arm entrance and multiple exits cannot acquire a synthetic common
    // continuation. These use valid decoded edges, not only corrupt IR arrays.
    auto crossing=midCode(nestedRegions(2,64,2));
    auto jumps=std::vector<size_t>{};for(size_t i=0;i<crossing.size();++i)if(crossing[i].mnemonic=="jmp")jumps.push_back(i);
    CHECK(jumps.size()>=3);if(jumps.size()>=3){
        crossing[jumps.front()]=jump(crossing[jumps.front()].address,"jmp",crossing[jumps[1]-1].address);
        rejectGraph(graph(crossing),"side entrance/overlapping arms");
    }
    auto looping=midCode(cfg);looping.back()=jump(looping.back().address,"jmp",0);rejectGraph(graph(looping),"backedge loop");
    auto returnsEarly=midCode(cfg);auto firstJump=std::find_if(returnsEarly.begin(),returnsEarly.end(),[](const auto& in){return in.mnemonic=="jmp";});
    CHECK(firstJump!=returnsEarly.end());if(firstJump!=returnsEarly.end())*firstJump=instruction(firstJump->address,"ret");
    rejectGraph(graph(returnsEarly),"open early-return region");
    auto high=opt;high.representation=DecompileRepresentationLevel::High;reject(cfg,ir,high,"High remains explicit fallback");
    for(size_t stop:{size_t{1},size_t{8},size_t{32},size_t{80}}){
        size_t polls=0;auto cancelled=opt;cancelled.cancelled=[&]{return ++polls>=stop;};
        reject(cfg,ir,cancelled,"bounded cancellation");CHECK(polls==stop);
    }
    std::printf("Typed acyclic regions: %u models, %u exact statement origins, %u refusal/cancellation checks\n",models,origins,refusals);
}

static void nativeMidTests() {
#ifdef _WIN64
    size_t calls=0;
    for(const auto& item:nativeMidCases()) {
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);
        CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable) {
            CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            const uint64_t values[]={0,1,2,0x7FFF,0x8000,0xFFFF,0x7FFFFFFF,0x80000000,0xFFFFFFFF,0xFFFFFFFF00000001ULL,0x7FFFFFFFFFFFFFFFULL,0x8000000000000000ULL,UINT64_MAX};
            for(const auto x:values)for(const auto y:values){CHECK(call(x,y)==item.expected(x,y));++calls;}
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
    std::printf("Native Mid joins: %zu owned-allocation calls\n",calls);
#endif
}

static void nativeRegionTests() {
#ifdef _WIN64
    size_t calls=0;
    for(const auto& item:nativeRegionCases()){
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable){CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            const uint64_t values[]={0,1,2,0x7fff,0x8000,0xffff,0x7fffffff,0x80000000,0xffffffff,0xffffffff00000001ULL,0x7fffffffffffffffULL,0x8000000000000000ULL,UINT64_MAX};
            for(const auto x:values)for(const auto y:values){CHECK(call(x,y)==item.expected(x,y));++calls;}
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
    std::printf("Native acyclic regions: %zu owned-allocation calls\n",calls);
#endif
}

static int linearBoundaryProbe() {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    std::vector<Instruction> code{instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)})};
    for(size_t i=0;i<127;++i)code.push_back(jump(code.size()*4,"jmp",(code.size()+1)*4));
    code.push_back(instruction(code.size()*4,"ret"));
    const auto cfg=graph(code);std::printf("Exact linear CFG: %zu blocks / %zu instructions\n",cfg.blocks.size(),code.size());
    const auto opt=midOptions("boundary_probe");
    const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);std::puts("Exact normalized IR complete; entering presentation builder");
    std::string reason;const auto result=BuildDecompilePresentation(cfg,ir,opt,reason);
    std::printf("Presentation returned: %s / %s\n",result?"admitted":"refused",reason.c_str());
    return result?0:1;
}

static void midOriginRefusalTests() {
    const auto cfg=midDiamond();const auto opt=midOptions("mid_origin_ownership");
    const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);std::string reason;
    const auto model=BuildDecompilePresentation(cfg,ir,opt,reason);CHECK(model&&model->merges.size()==1);if(!model)return;
    for(unsigned fault=0;fault<3;++fault){
        auto altered=ir;
        if(fault==0)altered.values[model->merges.front().value-1].origin={28,true,SourceOriginGranularity::Instruction};
        const auto output=altered.blocks[0].operations[0].registers.front().output;
        if(fault==1)altered.values[output-1].origin.va=28;
        if(fault==2)altered.values[output-1].origin.granularity=SourceOriginGranularity::BasicBlock;
        reason.clear();const auto result=BuildDecompilePresentation(cfg,altered,opt,reason);
        std::printf("Mid source mutation %u: %s\n",fault,result?"ADMITTED":"refused");
        CHECK(!result&&!reason.empty());
    }
}

static void midBoundaryTests() {
    const auto opt=midOptions("mid_inclusive_bound");
    for(const auto limits:{std::pair<size_t,size_t>{128,129},{1,8192},{129,130},{1,8193}}){
        std::vector<Instruction> code{instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)})};
        for(size_t i=1;i<limits.first;++i)code.push_back(jump(code.size()*4,"jmp",(code.size()+1)*4));
        while(code.size()+1<limits.second)code.push_back(instruction(code.size()*4,"nop"));
        code.push_back(instruction(code.size()*4,"ret"));
        Decoder decoder;for(const auto& value:code)decoder.instructions.emplace(value.address,value);
        std::vector<uint8_t> bytes(code.size()*4);
        const auto cfg=BuildCFG(bytes.data(),bytes.size(),0,decoder,code.size()+1);
        CHECK(cfg.complete&&cfg.blocks.size()==limits.first);
        const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);std::string reason;
        const auto result=BuildDecompilePresentation(cfg,ir,opt,reason);
        const bool admitted=limits.first<=128&&limits.second<=8192;
        std::printf("Mid inclusive bound %zu blocks/%zu instructions: %s\n",limits.first,limits.second,result?"admitted":"refused");
        CHECK(bool(result)==admitted);if(!admitted)CHECK(!reason.empty());
        if(result){
            CHECK(result->statements.size()==2);
            CHECK(result->statements.front().kind==DecompilePresentationStatement::Kind::Assign);
            CHECK(result->statements.back().kind==DecompilePresentationStatement::Kind::Return);
            CHECK(result->statements.back().origin.va==code.back().address);
            for(bool python:{false,true}){
                const auto rendered=RenderDecompilePresentation(*result,python);
                CHECK(std::count_if(rendered.lineOrigins.begin(),rendered.lineOrigins.end(),[&](const auto& origin){return origin.valid&&origin.va==code.back().address;})==1);
            }
        }
    }
}

static void midDefinitionKindTests() {
    const auto cfg=midDiamond();const auto opt=midOptions("mid_definition_kind");
    const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);const auto id=ir.blocks[0].operations[0].registers.front().output;
    unsigned checks=0;
    for(const auto kind:{DecompileIRValueKind::Undefined,DecompileIRValueKind::Constant,DecompileIRValueKind::Phi,
        DecompileIRValueKind::Predicated,DecompileIRValueKind::MemoryVersion,DecompileIRValueKind::FlagVersion}){
        auto altered=ir;altered.values[id-1].kind=kind;std::string reason;
        const auto result=BuildDecompilePresentation(cfg,altered,opt,reason);++checks;
        std::printf("Mid output kind %u: %s\n",unsigned(kind),result?"ADMITTED":"refused");CHECK(!result&&!reason.empty());
    }
    for(unsigned fault=0;fault<3;++fault){
        auto altered=ir;auto& value=altered.values[id-1];
        if(fault==0)value.widthBits=32;
        if(fault==1)value.constantValid=true;
        if(fault==2)value.phiInputs.push_back({0,true,value.inputs.front()});
        std::string reason;const auto result=BuildDecompilePresentation(cfg,altered,opt,reason);++checks;
        std::printf("Mid output shape %u: %s\n",fault,result?"ADMITTED":"refused");CHECK(!result&&!reason.empty());
    }
    const auto selectCfg=graph({instruction(0,"mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)}),
        comparisonInstruction(4,reg("rcx",64),reg("rdx",64)),selectInstruction(8,"cmovb","rax","rdx",64),instruction(12,"ret")});
    const auto selectIr=BuildNormalizedDecompilerIR(selectCfg,opt.target);std::string reason;
    CHECK(BuildDecompilePresentation(selectCfg,selectIr,opt,reason));
    auto altered=selectIr;const auto& select=altered.blocks[0].operations[2];
    const auto output=std::find_if(select.registers.begin(),select.registers.end(),[](const auto& binding){return binding.writes;});
    CHECK(output!=select.registers.end());if(output!=select.registers.end()){
        altered.values[output->output-1].kind=DecompileIRValueKind::InstructionResult;
        reason.clear();CHECK(!BuildDecompilePresentation(selectCfg,altered,opt,reason)&&!reason.empty());++checks;
    }
    std::printf("Typed Mid output definition ownership: %u refusals\n",checks);
}

static ControlFlowGraph loopBoundary(size_t blocks,size_t operations) {
    CHECK(blocks>=4);std::vector<Instruction> code;
    const auto put=[&](const char* op,std::vector<TypedOperand> args={}){code.push_back(instruction(code.size()*4,op,std::move(args)));};
    put("mov",{reg("rax",64,OperandAccess::Write),reg("rcx",64)});put("mov",{reg("r8",64,OperandAccess::Write),reg("rdx",64)});
    put("and",{reg("r8",64,OperandAccess::ReadWrite),imm(7)});code.push_back(jump(code.size()*4,"jmp",16));
    code.push_back(comparisonInstruction(16,reg("r8",64),imm(0)));code.push_back(midJump(20,4,0));
    put("add",{reg("rax",64,OperandAccess::ReadWrite),imm(3)});
    for(size_t part=1;part<blocks-3;++part){code.push_back(jump(code.size()*4,"jmp",(code.size()+1)*4));put("nop");}
    while(code.size()+3<operations)put("nop");
    put("sub",{reg("r8",64,OperandAccess::ReadWrite),imm(1)});code.push_back(jump(code.size()*4,"jmp",16));
    code[5]=midJump(20,4,code.size()*4);put("ret");return graph(code,code.size()+1);
}
static void typedLoopTests() {
    unsigned proofModels=0,refusals=0;
    for(bool post:{false,true})for(unsigned predicate=0;predicate<3;++predicate) {
        const auto cfg=scalarLoop(post,16,"xor",predicate);const auto opt=midOptions("loop_proof");
        const auto result=DecompileWithMap(cfg,opt);CHECK(result.presentation&&result.normalizedIR);
        if(!result.presentation||!result.presentation->loop)continue;
        const auto& program=*result.presentation;const auto& loop=*program.loop;const auto& ir=*result.normalizedIR;
        CHECK(loop.postTest==post && loop.header!=loop.preheader && loop.exit!=loop.header);
        const std::set<size_t> expected{loop.preheader,loop.latch};
        CHECK(std::set<size_t>(ir.blocks[loop.header].predecessors.begin(),ir.blocks[loop.header].predecessors.end())==expected);
        CHECK(std::count(ir.blocks[loop.latch].successors.begin(),ir.blocks[loop.latch].successors.end(),loop.header)==1);
        const auto statement=std::find_if(program.statements.begin(),program.statements.end(),[](const auto& s){return s.kind==DecompilePresentationStatement::Kind::Loop;});
        CHECK(statement!=program.statements.end());if(statement==program.statements.end())continue;
        CHECK(statement->postTest==post && statement->conditionFlags==ir.blocks[loop.condition].operations.back().flagsInput);
        CHECK(containsOrigin(statement->origins,cfg.blocks[loop.condition].insns.back().address));
        CHECK(statement->backedge.size()==program.merges.size()*2);
        const auto prefix=static_cast<size_t>(statement-program.statements.begin());CHECK(prefix>=program.merges.size()*2);
        std::set<std::string> names;
        for(size_t i=0;i<program.merges.size();++i){
            const auto& merge=program.merges[i];const auto& phi=ir.values[merge.value-1];
            CHECK(merge.block==loop.header&&phi.kind==DecompileIRValueKind::Phi&&!phi.origin.valid);
            CHECK(names.insert(merge.name).second&&names.insert(merge.temporary).second);
            CHECK(merge.inputs[0].predecessor==loop.preheader&&merge.inputs[1].predecessor==loop.latch);
            for(unsigned edge=0;edge<2;++edge){
                const auto found=std::find_if(phi.phiInputs.begin(),phi.phiInputs.end(),[&](const auto& p){return p.blockIndex==merge.inputs[edge].predecessor;});
                CHECK(found!=phi.phiInputs.end()&&found->value==merge.inputs[edge].value.value);
            }
            const auto& saved=statement->backedge[i];const auto& published=statement->backedge[i+program.merges.size()];
            CHECK(saved.destination==merge.temporary&&!saved.origin.valid&&!saved.destinationValue);
            CHECK(saved.expression.left.value==merge.inputs[1].value.value&&!saved.origins.empty());
            CHECK(published.destination==merge.name&&published.destinationValue==merge.value&&!published.origin.valid);
            CHECK(published.expression.left.storage==merge.temporary&&!published.expression.left.value);
            const auto& initial=program.statements[prefix-program.merges.size()*2+i];
            CHECK(initial.destination==merge.temporary&&initial.expression.left.value==merge.inputs[0].value.value&&!initial.origin.valid);
            for(const auto& info:result.values)if(std::find(info.irValues.begin(),info.irValues.end(),merge.value)!=info.irValues.end())CHECK(!info.aliasEligible);
        }
        unsigned returns=0,loops=0;
        std::function<void(const std::vector<DecompilePresentationStatement>&)> visit=[&](const auto& list){for(const auto& s:list){
            returns+=s.kind==DecompilePresentationStatement::Kind::Return;loops+=s.kind==DecompilePresentationStatement::Kind::Loop;
            if(s.origin.valid){CHECK(s.origin.granularity==SourceOriginGranularity::Instruction);bool owned=false;for(const auto& b:cfg.blocks)for(const auto& ins:b.insns)owned|=ins.address==s.origin.va;CHECK(owned);}
            visit(s.whenTrue);visit(s.whenFalse);visit(s.backedge);
        }};visit(program.statements);CHECK(returns==1&&loops==1);++proofModels;
        CHECK(EstimateDecompilePresentationBytes(program)>sizeof(program));
    }
    const auto narrow=narrowLoopOptions("loop_narrow_proof");
    CHECK(!DecompileWithMap(narrowLoop(false,false),narrow).presentation);++refusals; // zero-iteration upper bits unknown
    CHECK(!DecompileWithMap(narrowLoop(true,false,true),narrow).presentation);++refusals; // first read precedes full definition
    const auto wideAfter=DecompileWithMap(narrowLoop(true,false),narrow);CHECK(wideAfter.presentation);
    if(wideAfter.presentation){const auto carried=std::find_if(wideAfter.presentation->merges.begin(),wideAfter.presentation->merges.end(),[](const auto& m){return m.storage=="rcx";});CHECK(carried!=wideAfter.presentation->merges.end()&&carried->knownBits==32);}
    const auto cfg=scalarLoop(false,64,"add");const auto opt=midOptions("loop_malformed");
    const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);std::string reason;const auto model=BuildDecompilePresentation(cfg,ir,opt,reason);CHECK(model&&model->loop);
    if(model&&model->loop){
        const auto loop=*model->loop;
        const auto phiId=std::find_if(ir.blocks[loop.header].entryPhis.begin(),ir.blocks[loop.header].entryPhis.end(),[&](auto id){return ir.values[id-1].location.storage=="rax";});
        CHECK(phiId!=ir.blocks[loop.header].entryPhis.end());
        if(phiId!=ir.blocks[loop.header].entryPhis.end())for(unsigned fault=0;fault<24;++fault){
            auto bad=ir;auto& phi=bad.values[*phiId-1];
            const auto initial=phi.phiInputs[0].blockIndex==loop.preheader?0u:1u;const auto back=1u-initial;
            auto& output=bad.values[phi.phiInputs[back].value-1];
            switch(fault){
                case 0:phi.phiInputs.pop_back();break;
                case 1:phi.phiInputs[back].blockIndex=loop.preheader;break;
                case 2:phi.phiInputs[initial].externalEntry=true;break;
                case 3:phi.phiInputs[back].blockIndex=loop.exit;break;
                case 4:phi.phiInputs[back].value=0;break;
                case 5:std::swap(phi.phiInputs[initial].value,phi.phiInputs[back].value);break;
                case 6:phi.kind=DecompileIRValueKind::InstructionResult;break;
                case 7:phi.origin={cfg.blocks[loop.header].start,true,SourceOriginGranularity::Instruction};break;
                case 8:phi.widthBits=32;break;
                case 9:phi.location.storage="rcx";break;
                case 10:phi.location.offsetBits=8;break;
                case 11:phi.constantValid=true;break;
                case 12:phi.inputs.push_back(phi.inputs.front());break;
                case 13:bad.blocks[loop.header].entryPhis.push_back(*phiId);break;
                case 14:bad.blocks[loop.header].entryPhis.erase(std::find(bad.blocks[loop.header].entryPhis.begin(),bad.blocks[loop.header].entryPhis.end(),*phiId));break;
                case 15:output.origin.valid=false;break;
                case 16:output.kind=DecompileIRValueKind::Phi;break;
                case 17:bad.blocks[loop.condition].operations.back().flagsInput=0;break;
                case 18:bad.blocks[loop.condition].operations.back().machine.unknownFlagEffects=true;break;
                case 19:bad.blocks[loop.latch].operations.front().machine.unknownMemoryEffects=true;break;
                case 20:bad.blocks[loop.header].successors.push_back(bad.blocks[loop.header].successors.front());break;
                case 21:bad.blocks[loop.header].predecessors.push_back(loop.preheader);break;
                case 22:output.constantValid=true;break;
                case 23:{
                    const auto replacement=phi.phiInputs[initial].value;
                    auto& phis=bad.blocks[loop.header].entryPhis;phis.erase(std::find(phis.begin(),phis.end(),*phiId));
                    for(auto& block:bad.blocks)for(auto& op:block.operations){for(auto& id:op.inputs)if(id==*phiId)id=replacement;for(auto& binding:op.registers)if(binding.input==*phiId)binding.input=replacement;}
                    for(auto& value:bad.values)for(auto& id:value.inputs)if(id==*phiId)id=replacement;
                    break;
                }
            }
            reason.clear();const auto refused=BuildDecompilePresentation(cfg,bad,opt,reason);
            if(refused)std::printf("Loop IR fault %u unexpectedly admitted\n",fault);
            CHECK(!refused&&!reason.empty());++refusals;
        }
        for(unsigned fault=0;fault<5;++fault){auto bad=cfg;
            if(fault==0){bad.blocks[loop.preheader].succ.push_back(loop.latch);bad.blocks[loop.preheader].insns.back()=midJump(bad.blocks[loop.preheader].insns.back().address,2,bad.blocks[loop.latch].start);}
            if(fault==1){bad.blocks[loop.latch].succ.push_back(loop.exit);bad.blocks[loop.latch].insns.back()=midJump(bad.blocks[loop.latch].insns.back().address,2,bad.blocks[loop.header].start);}
            if(fault==2){bad.blocks[loop.latch].succ.push_back(loop.latch);bad.blocks[loop.latch].insns.back()=midJump(bad.blocks[loop.latch].insns.back().address,2,bad.blocks[loop.latch].start);}
            if(fault==3)bad.blocks[loop.header].succ.push_back(bad.blocks.size());
            if(fault==4)bad.roots.push_back(bad.blocks[loop.latch].start);
            if(fault==3) {
                // An out-of-range edge is invalid input to either presenter.
                // Bounded product admission rejects it before normalization.
                const auto badIr=BuildNormalizedDecompilerIR(bad,opt.target);std::string invalidReason;
                CHECK(!BuildDecompilePresentation(bad,badIr,opt,invalidReason) && !invalidReason.empty());
                bool invalidBinding=false;
                try { (void)DecompileWithMap(bad,opt); }
                catch(const DecompileOutputRefusal& failure) { invalidBinding=failure.status==DecompileOutputStatus::InvalidBinding; }
                CHECK(invalidBinding);
            } else {
                const auto result=DecompileWithMap(bad,opt);
                checkStrictRefusal(bad,opt,result);
            }
            ++refusals;
        }
    }
    const auto entryLoop=graph({comparisonInstruction(0,reg("rcx",64),imm(0)),midJump(4,4,16),instruction(8,"sub",{reg("rcx",64,OperandAccess::ReadWrite),imm(1)}),jump(12,"jmp",0),instruction(16,"ret")});
    CHECK(!DecompileWithMap(entryLoop,opt).presentation);++refusals;
    for(const auto boundary:{std::pair<size_t,size_t>{128,0},{129,0},{4,8192},{4,8193}}){
        const auto bounded=loopBoundary(boundary.first,boundary.second);CHECK(bounded.complete&&bounded.blocks.size()==boundary.first);
        const bool expected=boundary.first<=128&&boundary.second<=8192;
        std::string boundaryReason;
        const auto strict=BuildDecompilePresentation(bounded,BuildNormalizedDecompilerIR(bounded,opt.target),opt,boundaryReason);
        CHECK(bool(strict)==expected);if(!expected)CHECK(!boundaryReason.empty());
        try {
            const auto result=DecompileWithMap(bounded,opt);CHECK(bool(result.presentation)==expected);
            if(!expected)checkStrictRefusal(bounded,opt,result);
        } catch(const DecompileOutputRefusal& failure) {
            CHECK(!expected && failure.status==DecompileOutputStatus::ModelLimit);
            std::printf("Loop general admission bound %zu/%zu: ModelLimit\n",boundary.first,boundary.second);
        }
        std::printf("Loop inclusive bound %zu blocks/%zu operations: %s\n",boundary.first,boundary.second,strict?"admitted":"refused");
    }
    for(unsigned limit:{0u,1u,8u}){auto cancelled=opt;unsigned calls=0;cancelled.cancelled=[&]{return calls++>=limit;};reason.clear();CHECK(!BuildDecompilePresentation(cfg,ir,cancelled,reason));++refusals;}
    std::printf("Typed natural loops: %u ownership models, %u malformed/unknown/cancellation refusals\n",proofModels,refusals);
}
static ControlFlowGraph highBoundary(size_t blocks,size_t operations=0) {
    auto code=midCode(highDecisionGraph(0,4,5,64,64));
    const size_t existing=graph(code).blocks.size();
    const size_t extraBlocks=blocks>existing?blocks-existing:0;
    const size_t extraOps=operations>code.size()+extraBlocks?operations-code.size()-extraBlocks:0;
    const uint64_t shift=(extraBlocks+extraOps)*4;
    for(auto& ins:code){ins.address+=shift;if(ins.flow.directTargetValid){ins.flow.directTarget+=shift;ins.typedOperands[0].immediate+=shift;}}
    std::vector<Instruction> prefix;
    for(size_t i=0;i<extraBlocks;++i)prefix.push_back(jump(i*4,"jmp",(i+1)*4));
    for(size_t i=0;i<extraOps;++i)prefix.push_back(instruction((extraBlocks+i)*4,"nop"));
    prefix.insert(prefix.end(),code.begin(),code.end());return graph(prefix,prefix.size()+1);
}
static void typedHighTests() {
    unsigned models=0,refusals=0;
    for(unsigned layout=0;layout<3;++layout)for(unsigned width:{8u,16u,32u,64u}) {
        const auto cfg=highDecisionGraph(layout,12,13,width,16);
        const auto opt=highOptions("high_owner");const auto base=DecompileWithMap(cfg,opt);
        CHECK(base.presentation&&base.normalizedIR&&base.presentationBindings);
        if(!base.presentation||!base.presentation->shortCircuit||!base.normalizedIR)continue;
        ++models;const auto& p=*base.presentation;const auto& ir=*base.normalizedIR;const auto& proof=*p.shortCircuit;
        const auto branch=std::find_if(p.statements.begin(),p.statements.end(),[](const auto& s){return s.compound.has_value();});
        CHECK(branch!=p.statements.end());if(branch==p.statements.end())continue;
        const auto& c=*branch->compound;
        CHECK(c.first.flags==ir.blocks[proof.first].operations.back().flagsInput);
        CHECK(c.second.flags==ir.blocks[proof.second].operations.back().flagsInput&&c.second.flags!=c.first.flags);
        CHECK(c.first.origin.va==cfg.blocks[proof.first].insns[cfg.blocks[proof.first].insns.size()-2].address);
        CHECK(c.second.origin.va==cfg.blocks[proof.second].insns.front().address);
        CHECK(c.firstBranch.va==cfg.blocks[proof.first].insns.back().address&&c.secondBranch.va==cfg.blocks[proof.second].insns.back().address);
        CHECK(c.conjunction==(layout==2)&&c.invertSecond==(layout!=0));
        CHECK(c.first.widthBits==width&&c.second.widthBits==width);
        const auto shared=std::find_if(p.merges.begin(),p.merges.end(),[&](const auto& m){return m.block==proof.shared&&m.storage=="rax";});
        CHECK(shared!=p.merges.end());if(shared!=p.merges.end()) {
            CHECK(shared->inputs[0].value.value==shared->inputs[1].value.value);
            CHECK(std::set<size_t>({shared->inputs[0].predecessor,shared->inputs[1].predecessor})==std::set<size_t>({proof.first,proof.second}));
        }
        const auto py=DecompileToPython(base);
        for(const auto* result:{&base,&py}) {
            CHECK(std::any_of(result->lineOriginSets.begin(),result->lineOriginSets.end(),[&](const auto& set){return containsOrigin(set,c.first.origin.va)&&containsOrigin(set,c.second.origin.va)&&containsOrigin(set,c.firstBranch.va)&&containsOrigin(set,c.secondBranch.va);}));
            for(const auto& ins:cfg.blocks[proof.join].insns)CHECK(std::count_if(result->lineOrigins.begin(),result->lineOrigins.end(),[&](const auto& origin){return origin.valid&&origin.va==ins.address;})==1);
            const auto& groups=*base.presentationBindings->valueGroups;
            for(const auto id:{c.first.left.value,c.first.right.value,c.second.left.value}) {
                CHECK(id&&groups[id]);bool read=false;for(const auto& token:result->tokenRanges)for(const auto& value:token.values)read|=value.valueId==groups[id]&&value.reads;CHECK(read);
            }
        }
        std::vector<ValueAnnotation> names;
        for(const auto& value:base.values)if(value.aliasEligible)names.push_back({value.anchor,"predicate_input_"+std::to_string(value.id)});
        CHECK(!names.empty());auto named=base;CHECK(ApplyDecompileValueAnnotations(named,names));
        CHECK(named.presentation==base.presentation&&named.normalizedIR==base.normalizedIR);
        auto namedPy=DecompileToPython(named);CHECK(namedPy.presentation==base.presentation);
        CHECK(ApplyDecompileValueAnnotations(named,{})&&named.text==base.text);
        CHECK(ApplyDecompileValueAnnotations(namedPy,{})&&namedPy.text==py.text);
        if(!names.empty()){
            auto stale=names.front();stale.anchor.functionVA+=1;auto untouched=base;
            CHECK(!ApplyDecompileValueAnnotations(untouched,{stale})&&untouched.text==base.text);
            auto collision=names.front();collision.name=p.merges.front().name;
            CHECK(!ApplyDecompileValueAnnotations(untouched,{collision})&&untouched.text==base.text);
        }
    }
    const auto cfg=highDecisionGraph(0,4,5,64,64);const auto opt=highOptions("high_bad");
    const auto ir=BuildNormalizedDecompilerIR(cfg,opt.target);std::string reason;const auto model=BuildDecompilePresentation(cfg,ir,opt,reason);CHECK(model&&model->shortCircuit);
    if(model&&model->shortCircuit) {
        const auto proof=*model->shortCircuit;
        const auto phiIt=std::find_if(ir.blocks[proof.shared].entryPhis.begin(),ir.blocks[proof.shared].entryPhis.end(),[&](auto id){return ir.values[id-1].location.storage=="rax";});
        CHECK(phiIt!=ir.blocks[proof.shared].entryPhis.end());
        if(phiIt!=ir.blocks[proof.shared].entryPhis.end())for(unsigned fault=0;fault<33;++fault){
            auto bad=ir;auto& phi=bad.values[*phiIt-1];auto& compare=bad.blocks[proof.second].operations.front();auto& decision=bad.blocks[proof.second].operations.back();
            switch(fault){
                case 0:phi.phiInputs.pop_back();break;
                case 1:phi.phiInputs[0].externalEntry=true;break;
                case 2:phi.phiInputs[0].blockIndex=proof.join;break;
                case 3:phi.phiInputs[0].value=0;break;
                case 4:phi.phiInputs[0].value=decision.flagsInput;break;
                case 5:phi.inputs.push_back(phi.inputs.front());break;
                case 6:phi.inputs.clear();break;
                case 7:phi.kind=DecompileIRValueKind::Undefined;break;
                case 8:phi.constantValid=true;break;
                case 9:phi.origin={cfg.blocks[proof.shared].start,true,SourceOriginGranularity::Instruction};break;
                case 10:phi.widthBits=32;break;
                case 11:phi.location.storage="r8";break;
                case 12:phi.location.offsetBits=8;break;
                case 13:bad.blocks[proof.shared].entryPhis.push_back(*phiIt);break;
                case 14:bad.blocks[proof.shared].entryPhis.erase(phiIt-ir.blocks[proof.shared].entryPhis.begin()+bad.blocks[proof.shared].entryPhis.begin());break;
                case 15:decision.flagsInput=bad.blocks[proof.first].operations.back().flagsInput;break;
                case 16:bad.values[decision.flagsInput-1].origin.va++;break;
                case 17:bad.values[decision.flagsInput-1].inputs.clear();break;
                case 18:compare.machine.operands[0].decoded.registerName="r8";break;
                case 19:compare.machine.operands[0].decoded.widthBits=32;break;
                case 20:compare.machine.unknownFlagEffects=true;break;
                case 21:compare.machine.unknownMemoryEffects=true;break;
                case 22:decision.machine.flow.directTarget++;break;
                case 23:bad.blocks[proof.first].successors.push_back(proof.second);break;
                case 24:bad.blocks[proof.second].predecessors.push_back(proof.shared);break;
                case 25:compare.inputs.push_back(*phiIt);break;
                case 26:decision.outputs.push_back(*phiIt);break;
                case 27:decision.inputs.push_back(*phiIt);break;
                case 28:compare.machine.sourceVA++;break;
                case 29:bad.values[decision.flagsInput-1].kind=DecompileIRValueKind::Phi;break;
                case 30:bad.values[phi.phiInputs[0].value-1].kind=DecompileIRValueKind::Phi;break;
                case 31:bad.values[phi.phiInputs[0].value-1].origin.valid=false;break;
                case 32:phi.phiInputs[0].blockIndex=phi.phiInputs[1].blockIndex;break;
            }
            reason.clear();const auto result=BuildDecompilePresentation(cfg,bad,opt,reason);
            if(result)std::printf("High IR fault %u unexpectedly admitted\n",fault);CHECK(!result&&!reason.empty());++refusals;
        }
        for(unsigned fault=0;fault<15;++fault) {
            auto code=midCode(cfg);
            switch(fault){
                case 0:code[3].typedOperands[0].kind=OperandKind::Memory;break;
                case 1:code[3].registersWritten={"rax"};break;
                case 2:code[3].registersRead={"r8"};break;
                case 3:code[3].flagsRead=SemanticFlagBit(SemanticFlag::Carry);break;
                case 4:code[4].flagsRead=0;break;
                case 5:code[3]=instruction(12,"mov",{reg("rax",64,OperandAccess::Write),imm(8)});break;
                case 6:code[3]=instruction(12,"call");code[3].flow.kind=FlowKind::DirectCall;break;
                case 7:code[3]=instruction(12,"nop");code[3].registersWritten={"rax"};break;
                case 8:code[3]=instruction(12,"nop");code[3].flagsRead=SemanticFlagBit(SemanticFlag::Carry);break;
                case 9:code[4].registersWritten={"rax"};break;
                case 10:code[4].registersRead={"r8"};break;
                case 11:code[4]=midJump(16,5,40);break;
                case 12:code[2]=midJump(8,4,32);break;
                case 13:code[7]=jump(28,"jmp",12);break;
                case 14:code[3].flagsWritten=SemanticFlagBit(SemanticFlag::Carry);break;
            }
            const auto cfg=graph(code);const auto result=DecompileWithMap(cfg,opt);if(result.presentation)std::printf("High graph fault %u unexpectedly admitted\n",fault);
            checkStrictRefusal(cfg,opt,result);++refusals;
        }
    }
    for(const auto bound:{std::pair<size_t,size_t>{128,0},{129,0},{6,8192},{6,8193}}) {
        const auto bounded=highBoundary(bound.first,bound.second);CHECK(bounded.complete&&bounded.blocks.size()==bound.first);
        const bool accepted=bound.first<=128&&bound.second<=8192;std::string boundaryReason;
        const auto strict=BuildDecompilePresentation(bounded,BuildNormalizedDecompilerIR(bounded,opt.target),opt,boundaryReason);
        CHECK(bool(strict)==accepted);if(!accepted)CHECK(!boundaryReason.empty());
        try {
            const auto result=DecompileWithMap(bounded,opt);CHECK(bool(result.presentation)==accepted);
            if(!accepted)checkStrictRefusal(bounded,opt,result);
        } catch(const DecompileOutputRefusal& failure) {
            CHECK(!accepted && failure.status==DecompileOutputStatus::ModelLimit);
            std::printf("High general admission bound %zu/%zu: ModelLimit\n",bound.first,bound.second);
        }
    }
    auto narrow=highOptions("narrow_high");auto prototype=std::make_shared<FunctionPrototype>();
    CHECK(ParseFunctionPrototype("uint64_t narrow_high(uint32_t input, uint64_t count)",*prototype));narrow.prototype=prototype;
    auto narrowCode=midCode(highDecisionGraph(0,4,5,32,64));
    CHECK(!DecompileWithMap(graph(narrowCode),narrow).presentation);++refusals; // incoming RCX upper bits are unknown
    narrowCode.front()=instruction(0,"mov",{reg("eax",32,OperandAccess::Write),reg("ecx",32)});
    CHECK(DecompileWithMap(graph(narrowCode),narrow).presentation); // full RAX established before both arms
    narrowCode[1]=comparisonInstruction(4,reg("rcx",64),reg("rdx",64));
    CHECK(!DecompileWithMap(graph(narrowCode),narrow).presentation);++refusals; // RAX definition never defines RCX
    CHECK(!DecompileWithMap(scalarLoop(false,64,"add"),opt).presentation);++refusals;
    // A NOP between the second comparison and branch may preserve that exact
    // flag version, but any observable/unknown effect must fail closed.
    auto nopCode=midCode(cfg);
    for(auto& ins:nopCode){if(ins.address>=16)ins.address+=4;if(ins.flow.directTargetValid&&ins.flow.directTarget>=16){ins.flow.directTarget+=4;ins.typedOperands[0].immediate+=4;}}
    nopCode.insert(nopCode.begin()+4,instruction(16,"nop"));CHECK(DecompileWithMap(graph(nopCode),opt).presentation);
    for(unsigned fault=0;fault<6;++fault){auto bad=nopCode;auto& nop=bad[4];
        if(fault==0)nop.registersWritten={"rax"};
        if(fault==1)nop.flagsRead=SemanticFlagBit(SemanticFlag::Carry);
        if(fault==2)nop.flagsWritten=SemanticFlagBit(SemanticFlag::Zero);
        if(fault==3)nop.typedOperands={reg("rax",64,OperandAccess::ReadWrite)};
        if(fault==4){auto memory=addressOperand("rax","",1,0);memory.access=OperandAccess::Write;nop.typedOperands={memory};}
        if(fault==5)nop.flow.kind=FlowKind::DirectCall;
        CHECK(!DecompileWithMap(graph(bad),opt).presentation);++refusals;
    }
    auto addressNop=nopCode;auto address=addressOperand("rax","",1,0);address.access=OperandAccess::Read;addressNop[4].typedOperands={address};
    const auto addressCfg=graph(addressNop);CHECK(DecompileWithMap(addressCfg,opt).presentation); // multi-byte NOP address has no memory observation
    auto addressIr=BuildNormalizedDecompilerIR(addressCfg,opt.target);
    for(auto& block:addressIr.blocks)for(auto& op:block.operations)if(op.machine.sourceVA==16)op.machine.readsMemory=true;
    reason.clear();CHECK(!BuildDecompilePresentation(addressCfg,addressIr,opt,reason));++refusals; // an actual read effect cannot be discarded
    for(unsigned limit:{0u,1u,8u}){auto cancelled=opt;unsigned calls=0;cancelled.cancelled=[&]{return calls++>=limit;};reason.clear();CHECK(!BuildDecompilePresentation(cfg,ir,cancelled,reason));++refusals;}
    std::printf("Typed High predicates: %u ownership models, %u refusal/cancellation checks\n",models,refusals);
}
// Test-only instrumentation of a copied, already-proved pure model. The two
// callbacks record actual emitter evaluation order; callbacks are not admitted
// machine operations and never enter a product presentation or alias overlay.
static bool writeHighOrder(std::ostream& output,bool python,bool standalone) {
    if(python)output<<"trace = 0\ndef observe_first(value):\n    global trace\n    trace = trace*10+1\n    return value\ndef observe_second(value):\n    global trace\n    trace = trace*10+2\n    return value\n";
    else {if(standalone)output<<"#include <stdint.h>\n#include <stdio.h>\n";output<<"static unsigned trace;\nstatic uint64_t observe_first(uint64_t v){trace=trace*10+1;return v;}\nstatic uint64_t observe_second(uint64_t v){trace=trace*10+2;return v;}\n";}
    struct Case {unsigned layout,one,two,width;std::string name;};std::vector<Case> cases;
    for(unsigned layout=0;layout<3;++layout)for(unsigned width:{8u,16u,32u,64u})for(auto pair:{std::pair{4u,5u},std::pair{5u,4u},std::pair{2u,3u},std::pair{12u,13u}}) {
        const auto name="order_"+std::to_string(cases.size());
        const auto result=DecompileWithMap(highDecisionGraph(layout,pair.first,pair.second,width,64),highOptions(name));
        CHECK(result.presentation&&result.presentation->shortCircuit);if(!result.presentation)return false;
        auto copied=*result.presentation;
        auto branch=std::find_if(copied.statements.begin(),copied.statements.end(),[](const auto& s){return s.compound.has_value();});
        CHECK(branch!=copied.statements.end());if(branch==copied.statements.end())return false;
        auto& compound=*branch->compound;
        CHECK(!compound.first.left.immediate&&!compound.second.left.immediate&&compound.first.left.mergeName.empty()&&compound.second.left.mergeName.empty());
        compound.first.left.storage="observe_first("+compound.first.left.storage+")";
        compound.second.left.storage="observe_second("+compound.second.left.storage+")";
        output<<RenderDecompilePresentation(copied,python).text<<"\n";
        cases.push_back({layout,pair.first,pair.second,width,name});
    }
    const uint64_t inputs[]={0,1,2,0x7F,0x80,0xFF,0x7FFF,0x8000,0xFFFF,0x7FFFFFFF,0x80000000,UINT64_MAX};
    if(!python)output<<(standalone?"int main(void){\n":"static int high_order_checks(void){\n");
    size_t checks=0,skips=0;
    for(const auto& item:cases)for(auto x:inputs)for(auto y:inputs){
        const bool first=selectedByFlags(item.one,x,y,item.width,false);
        const unsigned expectedTrace=(item.layout==2?first:!first)?12:1;
        skips+=expectedTrace==1;++checks;
        const auto expected=highExpected(item.layout,item.one,item.two,item.width,64,false,false,x,y);
        if(python)output<<"trace = 0\nassert "<<item.name<<"("<<x<<","<<y<<") == "<<expected<<" and trace == "<<expectedTrace<<"\n";
        else output<<"trace=0;if("<<item.name<<"("<<x<<"ULL,"<<y<<"ULL)!="<<expected<<"ULL||trace!="<<expectedTrace<<")return 1;\n";
    }
    if(python)output<<"print('PASS short-circuit order: "<<checks<<" cases / "<<skips<<" second-leaf skips')\n";
    else output<<"puts(\"PASS short-circuit order: "<<checks<<" cases / "<<skips<<" second-leaf skips\");return 0;}\n";
    return output.good();
}
static bool emitHighOrder(const char* path,bool python) {
    std::ofstream output(path,std::ios::binary);return output&&writeHighOrder(output,python,true);
}
static std::vector<NativeSliceCase> nativeHighCases() {
    std::vector<NativeSliceCase> cases;
    for(unsigned layout=0;layout<3;++layout)for(unsigned width:{8u,16u,32u,64u})for(bool reverse:{false,true})for(unsigned slice:{0u,1u,2u,3u,4u}) {
        const unsigned one=reverse?13:12,two=reverse?4:5;
        const unsigned writeWidth=slice<2?8:slice==2?16:slice==3?32:64;const bool highByte=slice==1;
        std::vector<uint8_t> code;std::unordered_map<unsigned,size_t> labels;std::vector<std::pair<size_t,unsigned>> fixups;
        const auto bytes=[&](std::initializer_list<uint8_t> values){code.insert(code.end(),values.begin(),values.end());};
        const auto prefix=[&](unsigned w){if(w==64)bytes({0x48});if(w==16)bytes({0x66});};
        const auto compare=[&](bool second){prefix(width);if(second)bytes({uint8_t(width==8?0x80:0x83),0xFA,1});else bytes({uint8_t(width==8?0x38:0x39),0xD1});};
        const auto edge=[&](unsigned condition,unsigned target){bytes({uint8_t(condition==16?0xEB:0x70|condition),0});fixups.push_back({code.size()-1,target});};
        const auto write=[&](bool shared){prefix(writeWidth);bytes({uint8_t(writeWidth==8?0x80:0x83),uint8_t((shared?0xC0:0xE8)+(highByte?4:0)),uint8_t(shared?7:3)});};
        bytes({0x48,0x89,0xC8});compare(false);
        if(layout==2){edge(one,2);labels[1]=code.size();write(true);edge(16,4);labels[2]=code.size();compare(true);edge(two,1);labels[3]=code.size();write(false);edge(16,4);}
        else {edge(one,1);compare(true);edge(two,layout==0?1:3);if(layout==0)edge(16,3);labels[1]=code.size();write(true);edge(16,4);labels[3]=code.size();write(false);edge(16,4);}
        labels[4]=code.size();bytes({0x48,0x83,0xC0,11,0xC3});
        for(const auto [at,label]:fixups){const auto distance=static_cast<int64_t>(labels.at(label))-static_cast<int64_t>(at+1);CHECK(distance>=-128&&distance<=127);code[at]=static_cast<uint8_t>(distance);}
        cases.push_back({"native_high",std::move(code),[=](uint64_t x,uint64_t y){return highExpected(layout,one,two,width,writeWidth,false,highByte,x,y);}});
    }
    return cases;
}
static void nativeHighTests() {
    ZydisDisassembler decoder(Arch::X64);CHECK(decoder.ready());size_t calls=0,models=0;
    for(const auto& item:nativeHighCases()) {
        const auto cfg=BuildCFG(item.bytes.data(),item.bytes.size(),0,decoder);
        const auto result=DecompileWithMap(cfg,highOptions("native_high"));
        if(!result.presentation)std::printf("Native High fallback: %s\n",result.presentationFallbackReason.c_str());
        CHECK(cfg.complete&&result.presentation&&result.presentation->shortCircuit);++models;
#ifdef _WIN64
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable){CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            for(const uint64_t x:{0ULL,1ULL,0x7FULL,0x80ULL,0x7FFFULL,0x8000ULL,0x7FFFFFFFULL,0x80000000ULL,0x7FFFFFFFFFFFFFFFULL,0x8000000000000000ULL,UINT64_MAX})
                for(const uint64_t y:{0ULL,1ULL,2ULL,0x7FULL,0x80ULL,0x8000ULL,0x80000000ULL,UINT64_MAX}){CHECK(call(x,y)==item.expected(x,y));++calls;}}
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
#endif
    }
    std::printf("Native High predicates: %zu real-decoder models / %zu owned-allocation calls\n",models,calls);
}
static void nativeLoopTests() {
#ifdef _WIN64
    size_t calls=0;
    for(const auto& item:nativeLoopCases()){
        void* allocation=VirtualAlloc(nullptr,item.bytes.size(),MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);CHECK(allocation);if(!allocation)continue;
        std::memcpy(allocation,item.bytes.data(),item.bytes.size());DWORD old=0;
        const bool executable=VirtualProtect(allocation,item.bytes.size(),PAGE_EXECUTE_READ,&old)!=FALSE;CHECK(executable);
        if(executable){CHECK(FlushInstructionCache(GetCurrentProcess(),allocation,item.bytes.size()));
            const auto call=reinterpret_cast<uint64_t(*)(uint64_t,uint64_t)>(allocation);
            const uint64_t values[]={0,1,2,7,8,0x7fff,0x8000,0xffffffff,0xffffffff00000001ULL,0x7fffffffffffffffULL,0x8000000000000000ULL,UINT64_MAX};
            for(auto x:values)for(auto y:values){CHECK(call(x,y)==item.expected(x,y));++calls;}
        }
        CHECK(VirtualFree(allocation,0,MEM_RELEASE));
    }
    std::printf("Native scalar loops: %zu owned-allocation calls\n",calls);
#endif
}

int main(int argc, char** argv) {
    std::setvbuf(stdout,nullptr,_IONBF,0);
    if(argc==2 && std::string(argv[1])=="--probe-linear")return linearBoundaryProbe();
    if(argc==2 && std::string(argv[1])=="--probe-origin"){midOriginRefusalTests();return failures?1:0;}
    if(argc==2 && std::string(argv[1])=="--probe-kind"){midDefinitionKindTests();return failures?1:0;}
    if(argc==2 && std::string(argv[1])=="--probe-loops"){typedLoopTests();return failures?1:0;}
    if(argc==2 && std::string(argv[1])=="--probe-high"){typedHighTests();return failures?1:0;}
    if(argc==3 && (std::string(argv[1])=="--emit-order-c"||std::string(argv[1])=="--emit-order-python"))return !emitHighOrder(argv[2],std::string(argv[1])=="--emit-order-python")||failures?1:0;
    const auto cases = corpus();
    if (argc == 3 && (std::string(argv[1]) == "--emit-c" || std::string(argv[1]) == "--emit-python"))
        return failures || !emit(cases,argv[2],std::string(argv[1]) == "--emit-python") ? 1 : 0;
    for (const auto& item : cases) checkMetadata(item);
    fallbackTests();
    typedAliasTests();
    typedParameterTests();
    partialRegisterTests();
    typedAddressTests();
    typedMultiplyTests();
    typedSelectTests();
    typedMidTests();
    midOriginRefusalTests();
    midBoundaryTests();
    midDefinitionKindTests();
    typedRegionTests();
    typedLoopTests();
    typedHighTests();
    nativeSelectTests();
    nativeMidTests();
    nativeRegionTests();
    nativeLoopTests();
    nativeHighTests();
    nativeDecoderTests();
    std::printf("Typed presentation: %zu semantic functions, %d failures\n",cases.size(),failures);
    return failures ? 1 : 0;
}
