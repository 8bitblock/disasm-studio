#include "Core/DataFlowTyped.h"
#include "Disasm/ZydisDisassembler.h"
#include <cstdio>
#include <array>
#include <fstream>
#include <set>
#include <map>
#include <sstream>
#include <cstdlib>
#include <new>
using namespace ds;
static long fault = -1;
void* operator new(size_t n) { if(fault==0)throw std::bad_alloc();if(fault>0)--fault;if(auto p=std::malloc(n?n:1))return p;throw std::bad_alloc(); }
void* operator new[](size_t n){return ::operator new(n);}
void operator delete(void* p) noexcept {std::free(p);} void operator delete[](void* p) noexcept {std::free(p);}
void operator delete(void* p,size_t) noexcept {std::free(p);} void operator delete[](void* p,size_t) noexcept {std::free(p);}

static unsigned failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d %s\n", __LINE__, #x); ++failures; } } while (0)
static TypedOperand reg(const char* name, uint16_t bits, OperandAccess access) {
    TypedOperand op; op.kind = OperandKind::Register; op.registerName = name;
    op.widthBits = bits; op.access = access; return op;
}
static TypedOperand imm(uint64_t value, uint16_t bits = 64) {
    TypedOperand op; op.kind = OperandKind::Immediate; op.immediate = value;
    op.widthBits = bits; op.access = OperandAccess::Read; return op;
}
static TypedOperand mem(const char* base, uint16_t bits, OperandAccess access, int64_t displacement = 0,
                        uint16_t addressBits = 64) {
    TypedOperand op; op.kind = OperandKind::Memory; op.baseRegister = base;
    op.widthBits = bits; op.access = access; op.displacement = displacement;
    op.displacementValid = true; op.addressWidthBits = addressBits; return op;
}
static Instruction instruction(const char* name, std::vector<TypedOperand> ops) {
    Instruction in; in.mnemonic = name; in.typedOperands = std::move(ops); in.length = 4; return in;
}
static DataFlowTypedResult capture(std::vector<Instruction> instructions, Arch arch = Arch::X64) {
    ControlFlowGraph graph; graph.complete = true; graph.funcStart = 0;
    BasicBlock block; block.start = 0; block.transferIndex = SIZE_MAX;
    for (size_t i = 0; i < instructions.size(); ++i) instructions[i].address = i * 4;
    block.insns = std::move(instructions); graph.blocks.push_back(std::move(block));
    DataFlowTypedResult result; DecompileOutputStatus status;
    CHECK(TryAnalyzeDataFlowTyped(graph, {arch, arch == Arch::X64 ? DecompileABI::Win64 : DecompileABI::X86Cdecl}, result, status));
    return result;
}
static uint64_t mask(unsigned bits) { return bits == 64 ? UINT64_MAX : (uint64_t{1} << bits) - 1; }
static void memoryEffects() {
    unsigned cases = 0;
    for (uint16_t bits : {8,16,32,64}) {
        const char* destination = bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax";
        for (bool store : {false, true}) {
            const auto model = capture({instruction("mov", store ?
                std::vector<TypedOperand>{mem("rcx", bits, OperandAccess::Write, -3), reg(destination,bits,OperandAccess::Read)} :
                std::vector<TypedOperand>{reg(destination,bits,OperandAccess::Write),mem("rcx",bits,OperandAccess::Read,-3)})});
            if (!model.model) continue;
            const auto& m = *model.model; CHECK(m.operations[0].converted && m.operations[0].effectCount == 1);
            for (uint64_t initial : {0ULL,1ULL,0x80ULL,0x8000ULL,0x80000000ULL,0xFEDCBA9876543210ULL}) {
                ++cases; unsigned reads = 0; std::array<uint8_t,16> bytes{};
                for (unsigned i=0;i<bytes.size();++i) bytes[i]=uint8_t(initial >> ((i%8)*8));
                DataFlowTypedEvaluation result; result.count = 2;
                const auto status = EvaluateDataFlowTypedEffects(m,0,[&](DecompileIRValueId id)->std::optional<uint64_t>{
                    return m.ir->values[id-1].location.storage == "rcx" ? 3 : initial;
                },[&](DecompileIRValueId version,uint64_t address,uint16_t width)->std::optional<uint64_t>{
                    ++reads; CHECK(version == m.ir->blocks[0].operations[0].memoryInput); CHECK(address == 0 && width == bits);
                    uint64_t value=0;for(unsigned i=0;i<width/8;++i)value|=uint64_t(bytes[i])<<(i*8);return value;
                },result);
                CHECK(status == DataFlowEvaluationStatus::Ready && result.count == 1);
                if (store) { CHECK(reads == 0); CHECK(result.effects[0].kind == DataFlowTypedEffect::Kind::Memory);
                    CHECK(result.effects[0].address == 0 && result.effects[0].widthBits == bits && result.effects[0].value == (initial & mask(bits)));
                } else { CHECK(reads == 1); CHECK(result.effects[0].kind == DataFlowTypedEffect::Kind::Register);
                    const auto expected = bits == 32 ? initial & UINT32_MAX : initial;
                    CHECK(result.effects[0].value == expected);
                }
            }
            DecompResult c,python; DecompileOutputStatus status;
            CHECK(TryRenderDataFlowTyped(m,false,c,status) && TryRenderDataFlowTyped(m,true,python,status));
            CHECK(c.outputTokensOwned && python.outputTokensOwned && !c.complete && !python.complete);
            CHECK(c.text.find((store ? "store" : "load") + std::to_string(bits)) != std::string::npos);
        }
    }
    auto rmw = capture({instruction("add",{mem("rcx",32,OperandAccess::ReadWrite,4),reg("eax",32,OperandAccess::Read)})});
    if (rmw.model) {
        const auto& m=*rmw.model; CHECK(m.operations[0].converted);
        DataFlowTypedEvaluation result; unsigned reads=0;
        CHECK(EvaluateDataFlowTypedEffects(m,0,[&](auto id)->std::optional<uint64_t>{return m.ir->values[id-1].location.storage=="rcx"?12:2;},
            [&](auto version,auto address,auto width)->std::optional<uint64_t>{++reads;CHECK(address==16 && width==32);return UINT32_MAX;},result)==DataFlowEvaluationStatus::Ready);
        CHECK(reads==1 && result.count==1 && result.effects[0].address==16 && result.effects[0].value==1);
        const auto& place=m.operations[0].effects[0].memory;
        CHECK(place.before==m.ir->blocks[0].operations[0].memoryInput && place.after==m.ir->blocks[0].operations[0].memoryOutput && place.before!=place.after);
        auto bad=m;bad.operations[0].effects[0].memory.before=place.after;
        DecompResult retained;retained.text="retained";DecompileOutputStatus status;
        CHECK(!TryRenderDataFlowTyped(bad,false,retained,status) && retained.text=="retained");
        result.count=2;
        CHECK(EvaluateDataFlowTypedEffects(m,0,[](auto)->std::optional<uint64_t>{return 0;},
            [](auto,auto,auto)->std::optional<uint64_t>{return {};},result)==DataFlowEvaluationStatus::Unknown && result.count==2);
    }
    auto stack=capture({instruction("mov",{mem("rsp",32,OperandAccess::Write,8),reg("ecx",32,OperandAccess::Read)})});
    if(stack.model){const auto& c=stack.model->operations[0].effects[0].memory.stack;CHECK(c.valid && c.root==0 && c.offset==8 && c.bytes==4);}
    std::printf("Memory oracle cases %u\n",cases);
}
static Instruction pairInstruction(const char* name, uint16_t bits, const char* source = nullptr) {
    const char* low = bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax";
    const char* high = bits == 8 ? "ah" : bits == 16 ? "dx" : bits == 32 ? "edx" : "rdx";
    const char* operand = source ? source : bits == 8 ? "cl" : bits == 16 ? "cx" : bits == 32 ? "ecx" : "rcx";
    auto in = instruction(name,{reg(operand,bits,OperandAccess::Read)});
    in.operands = operand;
    in.registersRead = {low};
    if (std::string(name)=="div" || std::string(name)=="idiv") in.registersRead.push_back(high);
    in.registersWritten = bits==8 ? std::vector<std::string>{"ax"} : std::vector<std::string>{low,high};
    return in;
}
static void pairSmoke() {
    for (uint16_t bits : {8,16,32,64}) for (const char* name : {"mul","imul","div","idiv"}) {
        const auto captured = capture({pairInstruction(name,bits)});
        if (!captured.model) continue;
        const auto& m=*captured.model; CHECK(m.operations[0].converted);
        DataFlowTypedEvaluation result;
        const auto status=EvaluateDataFlowTypedEffects(m,0,[&](auto id)->std::optional<uint64_t>{
            const auto& location=m.ir->values[id-1].location.storage;
            return location=="rcx"?3:location=="rdx"?0:6;
        },{},result);
        CHECK(status==DataFlowEvaluationStatus::Ready);
        CHECK(result.count==(bits==8?1:2));
        for(unsigned i=0;i<result.count;++i) {
            const bool low=m.ir->values[result.effects[i].output-1].location.storage=="rax";
            CHECK(result.effects[i].value==(low?(std::string(name).find("div")!=std::string::npos?2:18):0));
        }
    }
    auto exchange=instruction("xchg",{reg("rax",64,OperandAccess::ReadWrite),mem("rax",64,OperandAccess::ReadWrite)});
    exchange.operands="rax, qword ptr [rax]";
    DataFlowTypedResult result;DecompileOutputStatus status;
    CHECK(TryCaptureLightweightExchange(exchange,{Arch::X64,DecompileABI::Win64},result,status));
    if(result.model) {
        CHECK(result.model->operations[0].converted && result.reference.blockStmts[0][0].text.find("swap(")!=std::string::npos);
        DataFlowTypedEvaluation effects;
        CHECK(EvaluateDataFlowTypedEffects(*result.model,0,[](auto)->std::optional<uint64_t>{return 8;},
            [](auto,auto addr,auto)->std::optional<uint64_t>{CHECK(addr==8);return 19;},effects)==DataFlowEvaluationStatus::Ready);
        CHECK(effects.count==2 && effects.effects[0].address==8 && effects.effects[0].value==8 && effects.effects[1].value==19);
    }
}
#include "dataflow_memory_pairs.inc"
#include "dataflow_memory_ownership.inc"
#include "dataflow_memory_refusal.inc"
#include "dataflow_memory_bytes.inc"
#include "dataflow_memory_review.inc"
int main(int argc,char**argv){
    if(argc==3) {
        const std::string option=argv[1];
        if(option=="--emit-memory-c" || option=="--emit-memory-python")
            return emitByteMemory(argv[2],option=="--emit-memory-python")&&!failures?0:1;
        if(option=="--emit-c" || option=="--emit-python")
            return emitPairs(argv[2],option=="--emit-python")&&!failures?0:1;
        if(option=="--emit-boundary-c" || option=="--emit-boundary-python")
            return emitMemoryBoundaries(argv[2],option=="--emit-boundary-python")&&!failures?0:1;
        return 2;
    }
    if(argc!=1)return 2;
    memoryEffects();pairSmoke();pairCorpus();memoryOwnership();exchangeOwnership();memoryRefusals();byteMemoryCorpus();
    decodedMemorySegments();reviewMemoryModels();memoryBoundaryContract();
    std::printf("dataflow_memory_test: %u failures\n",failures);return failures?1:0;
}
