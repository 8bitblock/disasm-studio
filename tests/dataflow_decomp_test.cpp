//
// dataflow_decomp_test.cpp
// Off-target unit test for the data-flow decompiler pre-pass (src/Core/DataFlow.cpp)
// wired into src/Core/Decompiler.cpp. A MockDisassembler replays canned x86-64
// instruction streams (the real engines can't run here); we BuildCFG + Decompile
// and assert the named/propagated/dead-code-eliminated output.
//
// Build & run (Windows, from project root, in a VS dev shell):
//   cl /std:c++20 /EHsc /I src tests\dataflow_decomp_test.cpp ^
//      src\Core\CFG.cpp src\Core\Decompiler.cpp src\Core\DataFlow.cpp
//   .\dataflow_decomp_test.exe
//
#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Core/DataFlow.h"
#include "Disasm/IDisassembler.h"

#include <cstdint>
#include <cstdio>
#include <string>
#include <unordered_map>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

struct MockDisassembler : IDisassembler {
    std::unordered_map<uint64_t, Instruction> at;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "mock"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t va, Instruction& out) override {
        auto it = at.find(va); if (it == at.end()) return false; out = it->second; return true;
    }
    std::vector<Instruction> disassemble(const uint8_t* d, size_t n, uint64_t va, size_t maxI) override {
        std::vector<Instruction> v; uint64_t a = va;
        while (!maxI || v.size() < maxI) { Instruction in; if (!decodeOne(d, n, a, in) || !in.length) break; v.push_back(in); a += in.length; }
        return v;
    }
};

static Instruction mk(uint64_t addr, uint32_t len, const char* mnem, const char* ops,
                      bool branch = false, bool ret = false, uint64_t target = 0) {
    Instruction in;
    in.address = addr; in.length = len; in.mnemonic = mnem; in.operands = ops;
    in.isCall = (std::string(mnem) == "call");
    in.isBranch = branch || in.isCall; in.isRet = ret; in.branchTarget = target;
    return in;
}

static TypedOperand regOp(const char* name, uint16_t width, OperandAccess access) {
    TypedOperand operand;
    operand.kind = OperandKind::Register;
    operand.registerName = name;
    operand.widthBits = width;
    operand.access = access;
    return operand;
}

static TypedOperand immOp(uint64_t bits, uint16_t width, bool isSigned = false) {
    TypedOperand operand;
    operand.kind = OperandKind::Immediate;
    operand.immediate = bits;
    operand.widthBits = width;
    operand.immediateSigned = isSigned;
    operand.access = OperandAccess::Read;
    return operand;
}

static std::string decompile(const std::vector<Instruction>& ins, const DecompileOptions& opt = {}) {
    MockDisassembler dis;
    uint64_t base = ins.front().address;
    uint64_t end  = ins.back().address + ins.back().length;
    for (auto& in : ins) dis.at[in.address] = in;
    std::vector<uint8_t> buf((size_t)(end - base) + 16, 0);
    ControlFlowGraph g = BuildCFG(buf.data(), buf.size(), base, dis, 2000);
    return Decompile(g, opt);
}
static bool has(const std::string& s, const char* sub) { return s.find(sub) != std::string::npos; }

static DataFlowResult analyzeSubstitutions(std::vector<Instruction> instructions,
                                         Arch architecture = Arch::X64,
                                         DecompileABI abi = DecompileABI::Win64) {
    ControlFlowGraph graph;
    graph.blocks.emplace_back();
    graph.blocks[0].insns = std::move(instructions);
    graph.blocks[0].transferIndex = graph.blocks[0].insns.size() - 1;
    graph.blocks[0].isReturn = graph.blocks[0].insns.back().isRet;
    return AnalyzeDataFlow(graph, {}, {}, true, architecture, abi);
}

static std::vector<const SubstitutionEvent*> reachableSubstitutions(
    const DataFlowResult& result, const SubstitutionTrace& trace) {
    std::vector<const SubstitutionEvent*> events;
    std::vector<SubstitutionId> pending = trace.roots;
    std::vector<bool> seen(result.substitutions ? result.substitutions->events.size() : 0, false);
    while (!pending.empty()) {
        const SubstitutionId id = pending.back(); pending.pop_back();
        CHECK(id && id <= seen.size());
        if (!id || id > seen.size() || seen[id - 1]) continue;
        seen[id - 1] = true;
        const SubstitutionEvent& event = result.substitutions->events[id - 1];
        events.push_back(&event);
        pending.insert(pending.end(), event.parents.begin(), event.parents.end());
    }
    return events;
}

int main() {
    // 1) Copy/constant propagation + naming + dead-assignment elimination.
    //    mov rax, rcx ; mov rbx, [rax+8] ; mov rax, rbx ; ret
    //    rcx is argument a1; rax/rbx temporaries are propagated/eliminated.
    {
        std::string out = decompile({
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 4, "mov", "rbx, qword ptr [rax + 8]"),
            mk(0x1007, 3, "mov", "rax, rbx"),
            mk(0x100A, 1, "ret", "", true, true),
        });
        CHECK(has(out, "*(a1 + 8)"));   // rcx named a1, rax copy propagated into the load
        CHECK(!has(out, "rax"));        // raw register names gone
        CHECK(!has(out, "rbx"));
        CHECK(!has(out, "rcx"));
        if (g_fail) std::printf("--- test1 ---\n%s\n", out.c_str());
    }

    // 2) Constant from xor, recovered as the return value.
    //    xor eax, eax ; ret  ->  return 0;
    {
        std::string out = decompile({
            mk(0x1000, 2, "xor", "eax, eax"),
            mk(0x1002, 1, "ret", "", true, true),
        });
        CHECK(has(out, "return 0;"));
        if (g_fail) std::printf("--- test2 ---\n%s\n", out.c_str());
    }

    // 3) Named operands in a recovered condition.
    //    cmp rcx, rdx ; jne else ; (then) mov rax,1 ; (else) mov rax,2 ; ret
    {
        std::string out = decompile({
            mk(0x1000, 3, "cmp", "rcx, rdx"),
            mk(0x1003, 2, "jne", "0x100A", true, false, 0x100A),
            mk(0x1005, 5, "mov", "rax, 1"),
            mk(0x100A, 5, "mov", "rax, 2"),
            mk(0x100F, 1, "ret", "", true, true),
        });
        CHECK(has(out, "a1"));          // rcx -> a1
        CHECK(has(out, "a2"));          // rdx -> a2
        CHECK(has(out, "if ("));        // a real if was structured
        CHECK(!has(out, "rcx") && !has(out, "rdx"));
        if (g_fail) std::printf("--- test3 ---\n%s\n", out.c_str());
    }

    // 4) Pointer-typed local declaration (used as a memory base) + store.
    //    mov rax, rcx ; mov qword ptr [rax], rdx ; ret   (rcx=a1 ptr, rdx=a2)
    {
        std::string out = decompile({
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 3, "mov", "qword ptr [rax], rdx"),
            mk(0x1006, 1, "ret", "", true, true),
        });
        CHECK(has(out, "*(a1) = a2;"));  // store through the propagated pointer
        if (g_fail) std::printf("--- test4 ---\n%s\n", out.c_str());
    }

    // 6) for-loop reconstruction from a counting loop.
    //    mov ecx,0 ; (header) cmp ecx,edx ; jge end ; add eax,ecx ; inc ecx ; jmp header ; end: ret
    {
        std::string out = decompile({
            mk(0x1000, 5, "mov", "ecx, 0"),
            mk(0x1005, 2, "cmp", "ecx, edx"),
            mk(0x1007, 2, "jge", "0x100F", true, false, 0x100F),
            mk(0x1009, 2, "add", "eax, ecx"),
            mk(0x100B, 2, "inc", "ecx"),
            mk(0x100D, 2, "jmp", "0x1005", true, false, 0x1005),
            mk(0x100F, 1, "ret", "", true, true),
        });
        CHECK(has(out, "for (; "));     // while+increment folded into a for
        CHECK(has(out, "a1 = (uint32_t)")); // retain ECX truncation in the step
        CHECK(!has(out, "while ("));
        if (g_fail) std::printf("--- test6 ---\n%s\n", out.c_str());
    }

    // 7) Return-value recovery: mov eax, 7 ; ret  ->  return 7;
    {
        std::string out = decompile({
            mk(0x1000, 5, "mov", "eax, 7"),
            mk(0x1005, 1, "ret", "", true, true),
        });
        CHECK(has(out, "return 7;"));
        if (g_fail) std::printf("--- test7 ---\n%s\n", out.c_str());
    }

    // 8) One-operand multiply is modeled as its architectural high:low pair.
    //    mov eax, 3 ; mul ecx ; ret  ->  EDX:EAX = 3 * <ecx>.
    {
        std::string out = decompile({
            mk(0x1000, 5, "mov", "eax, 3"),
            mk(0x1005, 2, "mul", "ecx"),
            mk(0x1007, 1, "ret", "", true, true),
        });
        CHECK(has(out, "umulhi32("));
        CHECK(has(out, "umullo32("));
        CHECK(!has(out, "__asm"));
        if (g_fail) std::printf("--- test8 ---\n%s\n", out.c_str());
    }

    // Every width and both signednesses publish both halves. Byte products use
    // AH:AL; word writes preserve the untouched upper register bits; dword writes
    // retain x64's zero-extension; qword products keep the full RDX:RAX pair.
    {
        struct MultiplyCase {
            uint64_t address;
            const char* mnemonic;
            const char* accumulator;
            const char* source;
            const char* copyMnemonic;
            const char* copyOperands;
            const char* highIntrinsic;
            const char* lowIntrinsic;
            const char* highAssignment;
            const char* lowAssignment;
        };
        const MultiplyCase cases[] = {
            { 0x1800, "mul",  "al",  "cl",  "movzx", "eax, ah", "umulhi8(",  "umullo8(",
              "BYTE1(v1) = umulhi8(", "LOBYTE(v1) = umullo8(" },
            { 0x1820, "imul", "al",  "cl",  "movzx", "eax, ah", "smulhi8(",  "smullo8(",
              "BYTE1(v1) = smulhi8(", "LOBYTE(v1) = smullo8(" },
            { 0x1840, "mul",  "ax",  "cx",  "movzx", "eax, dx", "umulhi16(", "umullo16(",
              "LOWORD(v2) = umulhi16(", "LOWORD(v1) = umullo16(" },
            { 0x1860, "imul", "ax",  "cx",  "movzx", "eax, dx", "smulhi16(", "smullo16(",
              "LOWORD(v2) = smulhi16(", "LOWORD(v1) = smullo16(" },
            { 0x1880, "mul",  "eax", "ecx", "mov",   "eax, edx", "umulhi32(", "umullo32(",
              "v2 = (uint32_t)(umulhi32(", "v1 = (uint32_t)(umullo32(" },
            { 0x18A0, "imul", "eax", "ecx", "mov",   "eax, edx", "smulhi32(", "smullo32(",
              "v2 = (uint32_t)(smulhi32(", "v1 = (uint32_t)(smullo32(" },
            { 0x18C0, "mul",  "rax", "rcx", "mov",   "rax, rdx", "umulhi64(", "umullo64(",
              "v2 = umulhi64(", "v1 = umullo64(" },
            { 0x18E0, "imul", "rax", "rcx", "mov",   "rax, rdx", "smulhi64(", "smullo64(",
              "v2 = smulhi64(", "v1 = smullo64(" },
        };
        for (const MultiplyCase& test : cases) {
            const std::string initialize = std::string(test.accumulator) + ", 3";
            const std::string out = decompile({
                mk(test.address, 4, "mov", initialize.c_str()),
                mk(test.address + 4, 3, test.mnemonic, test.source),
                mk(test.address + 7, 4, test.copyMnemonic, test.copyOperands),
                mk(test.address + 11, 1, "ret", "", true, true),
            });
            CHECK(has(out, test.highIntrinsic));
            CHECK(has(out, test.lowIntrinsic));
            CHECK(has(out, test.highAssignment));
            CHECK(has(out, test.lowAssignment));
            CHECK(out.find(test.highAssignment) < out.find(test.lowAssignment));
            CHECK(!has(out, "__asm { mul") && !has(out, "__asm { imul"));
            if (g_fail) std::printf("--- multiply %s %s ---\n%s\n",
                                    test.mnemonic, test.source, out.c_str());
        }

        // The explicit source can alias the high destination; snapshots must
        // preserve its pre-instruction value before RDX is replaced.
        const std::string aliasesHigh = decompile({
            mk(0x1900, 5, "mov", "rax, 3"),
            mk(0x1905, 5, "mov", "rdx, 4"),
            mk(0x190A, 3, "mul", "rdx"),
            mk(0x190D, 3, "mov", "rax, rdx"),
            mk(0x1910, 1, "ret", "", true, true),
        });
        CHECK(has(aliasesHigh, "local_mul_src_190A = 4;"));
        CHECK(has(aliasesHigh, "umulhi64(local_mul_acc_190A, local_mul_src_190A)"));
        CHECK(has(aliasesHigh, "umullo64(local_mul_acc_190A, local_mul_src_190A)"));

        // AH and DX are themselves high destinations in the byte/word forms;
        // their pre-instruction source values must be captured before output.
        const std::string aliasesAh = decompile({
            mk(0x1920, 4, "mov", "ax, 0x403"),
            mk(0x1924, 3, "mul", "ah"),
            mk(0x1927, 4, "movzx", "eax, ah"),
            mk(0x192B, 1, "ret", "", true, true),
        });
        const size_t ahSnapshot = aliasesAh.find("local_mul_src_1924 =");
        const size_t ahOutput = aliasesAh.find("BYTE1(v1) = umulhi8(");
        CHECK(ahSnapshot != std::string::npos && ahOutput != std::string::npos &&
              ahSnapshot < ahOutput);
        CHECK(has(aliasesAh, "umulhi8(local_mul_acc_1924, local_mul_src_1924)"));
        CHECK(has(aliasesAh, "umullo8(local_mul_acc_1924, local_mul_src_1924)"));

        const std::string aliasesDx = decompile({
            mk(0x1940, 4, "mov", "ax, 3"),
            mk(0x1944, 4, "mov", "dx, 4"),
            mk(0x1948, 3, "mul", "dx"),
            mk(0x194B, 4, "movzx", "eax, dx"),
            mk(0x194F, 1, "ret", "", true, true),
        });
        const size_t dxSnapshot = aliasesDx.find("local_mul_src_1948 =");
        const size_t dxOutput = aliasesDx.find("LOWORD(v2) = umulhi16(");
        CHECK(dxSnapshot != std::string::npos && dxOutput != std::string::npos &&
              dxSnapshot < dxOutput);
        CHECK(has(aliasesDx, "umulhi16(local_mul_acc_1948, local_mul_src_1948)"));
        CHECK(has(aliasesDx, "umullo16(local_mul_acc_1948, local_mul_src_1948)"));

        // Typed decoder operands, not formatted text, select the exact width.
        Instruction typedMul = mk(0x1964, 3, "mul", "opaque-display-text");
        typedMul.typedOperands = { regOp("cx", 16, OperandAccess::Read) };
        typedMul.registersRead = { "ax", "cx" };
        typedMul.registersWritten = { "ax", "dx" };
        const std::string typed = decompile({
            mk(0x1960, 4, "mov", "ax, 3"), typedMul,
            mk(0x1967, 4, "movzx", "eax, dx"),
            mk(0x196B, 1, "ret", "", true, true),
        });
        CHECK(has(typed, "LOWORD(v2) = umulhi16("));
        CHECK(has(typed, "LOWORD(v1) = umullo16("));

        // Unknown source widths remain opaque instead of being guessed as qword.
        const std::string unknownWidth = decompile({
            mk(0x1980, 3, "mul", "[rcx]"),
            mk(0x1983, 1, "ret", "", true, true),
        });
        CHECK(has(unknownWidth, "__asm { mul [rcx] };"));
    }

    // 9) One-operand divide keeps native unsigned width and the high:low
    //    dividend explicit (Python `/` and `//` have different semantics).
    //    Quotient only: xor edx,edx ; div ecx ; ret -> udiv32(...).
    {
        std::string out = decompile({
            mk(0x1000, 2, "xor", "edx, edx"),
            mk(0x1002, 2, "div", "ecx"),
            mk(0x1004, 1, "ret", "", true, true),
        });
        CHECK(has(out, "udiv32("));
        CHECK(!has(out, " / "));
        CHECK(!has(out, "__asm"));
        if (g_fail) std::printf("--- test9 ---\n%s\n", out.c_str());
    }
    //    Remainder used: xor edx,edx ; div ecx ; mov eax,edx ; ret -> urem32(...).
    {
        std::string out = decompile({
            mk(0x1000, 2, "xor", "edx, edx"),
            mk(0x1002, 2, "div", "ecx"),
            mk(0x1004, 2, "mov", "eax, edx"),
            mk(0x1006, 1, "ret", "", true, true),
        });
        CHECK(has(out, "urem32("));
        CHECK(!has(out, " % "));
        CHECK(!has(out, "__asm"));
        if (g_fail) std::printf("--- test9b ---\n%s\n", out.c_str());
    }

    // 10) String/data-ref resolution: lea of a string constant.
    //     lea rax, [0x140005000] ; ret  ->  return "hello";
    {
        DecompileOptions opt;
        opt.dataRefFor = [](uint64_t a) -> std::string { return a == 0x140005000ull ? "\"hello\"" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 7, "lea", "rax, [0x140005000]"),
            mk(0x1007, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "return \"hello\";"));
        if (g_fail) std::printf("--- test10 ---\n%s\n", out.c_str());
    }

    // 11) Indirect call through a resolved IAT slot.
    //     call qword ptr [0x140008000] ; ret  ->  kernel32.Foo();
    {
        DecompileOptions opt;
        opt.dataRefFor = [](uint64_t a) -> std::string { return a == 0x140008000ull ? "kernel32.Foo" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 6, "call", "qword ptr [0x140008000]", true, false, 0),
            mk(0x1006, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "kernel32.Foo()"));
        CHECK(!has(out, "(*"));    // not rendered as a raw indirect call
        if (g_fail) std::printf("--- test11 ---\n%s\n", out.c_str());
    }

    // 12) Partial-register write is sound: clearing al must not zero all of rax.
    //     mov rax, rcx ; mov al, 0 ; ret   ->  return must be rax (a1 w/ low byte), not 0.
    {
        std::string out = decompile({
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 2, "mov", "al, 0"),
            mk(0x1005, 1, "ret", "", true, true),
        });
        CHECK(has(out, "LOBYTE("));     // partial write rendered as a low-byte assignment
        CHECK(!has(out, "return 0;"));  // NOT collapsed to a full-register zero
        if (g_fail) std::printf("--- test12 ---\n%s\n", out.c_str());
    }

    // 13) movzx makes the source width explicit (so a later wide read isn't wrong).
    {
        std::string out = decompile({
            mk(0x1000, 3, "movzx", "eax, byte ptr [rcx]"),
            mk(0x1003, 1, "ret", "", true, true),
        });
        CHECK(has(out, "(unsigned __int8)"));
        if (g_fail) std::printf("--- test13 ---\n%s\n", out.c_str());
    }

    // 14) A store through an aliasing pointer invalidates a tracked stack slot.
    //     [rbp-8]=1 ; rcx=&[rbp-8] ; *rcx=2 ; rax=[rbp-8] ; ret  -> return the slot, not the stale 1.
    {
        std::string out = decompile({
            mk(0x1000, 8, "mov", "qword ptr [rbp - 8], 1"),
            mk(0x1008, 4, "lea", "rcx, [rbp - 8]"),
            mk(0x100C, 3, "mov", "qword ptr [rcx], 2"),
            mk(0x100F, 4, "mov", "rax, qword ptr [rbp - 8]"),
            mk(0x1013, 1, "ret", "", true, true),
        });
        CHECK(!has(out, "return 1;"));      // must NOT inline the pre-store constant
        CHECK(has(out, "local_"));          // reads the (invalidated) stack-slot variable
        if (g_fail) std::printf("--- test14 ---\n%s\n", out.c_str());
    }

    // 5) Legacy fallback: deepDataFlow off keeps the raw register lift.
    {
        DecompileOptions opt; opt.deepDataFlow = false;
        std::string out = decompile({
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "rax = rcx;"));   // unchanged legacy behavior
        if (g_fail) std::printf("--- test5 ---\n%s\n", out.c_str());
    }

    // 15) Folded-constant comment: const-prop reduces the return expression to
    //     pure arithmetic on constants -> the value is spelled out as a comment.
    //     mov ecx, 0x1000 ; lea eax, [ecx + 0x234] ; ret
    {
        std::string out = decompile({
            mk(0x1000, 5, "mov", "ecx, 0x1000"),
            mk(0x1005, 4, "lea", "eax, [ecx + 0x234]"),
            mk(0x1009, 1, "ret", "", true, true),
        });
        CHECK(has(out, "0x1000 + 0x234"));      // the folded expression is shown
        CHECK(has(out, "/* = 0x1234 */"));      // ...with its computed value
        if (g_fail) std::printf("--- test15 ---\n%s\n", out.c_str());
    }
    //     A bare constant gets no redundant "/* = */" comment.
    {
        std::string out = decompile({
            mk(0x1000, 5, "mov", "eax, 7"),
            mk(0x1005, 1, "ret", "", true, true),
        });
        CHECK(has(out, "return 7;"));
        CHECK(!has(out, "/* ="));
        if (g_fail) std::printf("--- test15b ---\n%s\n", out.c_str());
    }

    // 16) Win64 call-argument recovery: a string marshalled into rcx must appear
    //     AT the call site (and not be dead-code-eliminated).
    //     lea rcx, [str] ; call printf   ->   printf("hello")
    {
        DecompileOptions opt;
        opt.nameFor    = [](uint64_t a) -> std::string { return a == 0x2000ull ? "printf" : std::string(); };
        opt.dataRefFor = [](uint64_t a) -> std::string { return a == 0x140005000ull ? "\"hello\"" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 7, "lea",  "rcx, [0x140005000]"),
            mk(0x1007, 5, "call", "", true, false, 0x2000),
            mk(0x100C, 1, "ret",  "", true, true),
        }, opt);
        CHECK(has(out, "printf(\"hello\")"));   // the string is shown where it is passed
        if (g_fail) std::printf("--- test16 ---\n%s\n", out.c_str());
    }

    // 17) Win64 multiple contiguous args (rcx, rdx), one an immediate, one a string.
    //     mov rcx, 1 ; lea rdx, [str] ; call foo   ->   foo(1, "hi")
    {
        DecompileOptions opt;
        opt.target = { Arch::X64, DecompileABI::Win64 };
        opt.nameFor    = [](uint64_t a) -> std::string { return a == 0x2000ull ? "foo" : std::string(); };
        opt.dataRefFor = [](uint64_t a) -> std::string { return a == 0x140005000ull ? "\"hi\"" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 7, "mov",  "rcx, 1"),
            mk(0x1007, 7, "lea",  "rdx, [0x140005000]"),
            mk(0x100E, 5, "call", "", true, false, 0x2000),
            mk(0x1013, 1, "ret",  "", true, true),
        }, opt);
        CHECK(has(out, "foo(1, \"hi\")"));
        if (g_fail) std::printf("--- test17 ---\n%s\n", out.c_str());
    }

    // 18) Contiguity guard: a value in r8 with NO value in rcx/rdx must NOT
    //     fabricate a gap argument — the call stays nullary.
    //     mov r8, 5 ; call foo   ->   foo()
    {
        DecompileOptions opt;
        opt.nameFor = [](uint64_t a) -> std::string { return a == 0x2000ull ? "foo" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 7, "mov",  "r8, 5"),
            mk(0x1007, 5, "call", "", true, false, 0x2000),
            mk(0x100C, 1, "ret",  "", true, true),
        }, opt);
        CHECK(has(out, "foo()"));
        CHECK(!has(out, "foo(5"));   // r8 alone is not arg1
        if (g_fail) std::printf("--- test18 ---\n%s\n", out.c_str());
    }

    // 19) x86 cdecl push-chain recovery: args are the pushes since frame setup,
    //     in call order (cdecl pushes right-to-left, so the LAST push is arg1).
    //     push ebp ; mov ebp,esp ; push "world" ; push "hello" ; call foo
    //       ->  foo("hello", "world")
    {
        DecompileOptions opt;
        opt.target = { Arch::X86, DecompileABI::X86Cdecl };
        opt.nameFor    = [](uint64_t a) -> std::string { return a == 0x2000ull ? "foo" : std::string(); };
        opt.dataRefFor = [](uint64_t a) -> std::string {
            if (a == 0x404000ull) return "\"world\"";
            if (a == 0x404010ull) return "\"hello\"";
            return std::string();
        };
        std::string out = decompile({
            mk(0x1000, 1, "push", "ebp"),
            mk(0x1001, 2, "mov",  "ebp, esp"),         // frame setup -> clears the saved-ebp push
            mk(0x1003, 5, "push", "0x404000"),         // "world" (pushed first)
            mk(0x1008, 5, "push", "0x404010"),         // "hello" (pushed last -> first arg)
            mk(0x100D, 5, "call", "", true, false, 0x2000),
            mk(0x1012, 1, "ret",  "", true, true),
        }, opt);
        CHECK(has(out, "foo(\"hello\", \"world\")"));
        if (g_fail) std::printf("--- test19 ---\n%s\n", out.c_str());
    }

    // 20) Kill switch: callArgs=false restores the bare `callee()` form (and the
    //     unread marshalling def is then dead — string disappears, legacy behavior).
    {
        DecompileOptions opt; opt.callArgs = false;
        opt.nameFor    = [](uint64_t a) -> std::string { return a == 0x2000ull ? "printf" : std::string(); };
        opt.dataRefFor = [](uint64_t a) -> std::string { return a == 0x140005000ull ? "\"hello\"" : std::string(); };
        std::string out = decompile({
            mk(0x1000, 7, "lea",  "rcx, [0x140005000]"),
            mk(0x1007, 5, "call", "", true, false, 0x2000),
            mk(0x100C, 1, "ret",  "", true, true),
        }, opt);
        CHECK(has(out, "printf()"));
        CHECK(!has(out, "printf(\"hello\")"));
        if (g_fail) std::printf("--- test20 ---\n%s\n", out.c_str());
    }

    // 21) Three-operand IMUL uses the second operand as the multiplicand; it is
    // not misparsed as a two-operand read/modify/write form or dropped to asm.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Auto };
        std::string out = decompile({
            mk(0x1000, 4, "imul", "eax, ecx, 3"),
            mk(0x1004, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "(uint32_t)(a1)") && has(out, "* 3"));
        CHECK(!has(out, "__asm { imul"));
    }

    // 22) A flag-only branch use keeps the arithmetic definition live. Calls
    // invalidate earlier cmp provenance, so a later Jcc is rendered honestly.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Auto };
        std::string out = decompile({
            mk(0x1000, 3, "mov", "r10, rcx"),
            mk(0x1003, 4, "add", "r10, 1"),
            mk(0x1007, 2, "jne", "0x100B", true, false, 0x100B),
            mk(0x1009, 2, "jmp", "0x100C", true, false, 0x100C),
            mk(0x100B, 1, "nop", ""),
            mk(0x100C, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "a1 + 1")); // reaching definition is retained/folded into the flag consumer

        opt.nameFor = [](uint64_t a) { return a == 0x2000 ? std::string("clobber_flags") : std::string(); };
        out = decompile({
            mk(0x1000, 3, "cmp", "rcx, rdx"),
            mk(0x1003, 5, "call", "0x2000", true, false, 0x2000),
            mk(0x1008, 2, "je", "0x100C", true, false, 0x100C),
            mk(0x100A, 2, "jmp", "0x100D", true, false, 0x100D),
            mk(0x100C, 1, "nop", ""),
            mk(0x100D, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "je_cc"));
        CHECK(!has(out, "a1 == a2"));
    }

    // 23) Signed and unsigned branch mnemonics remain distinct in emitted C.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Auto };
        std::string u = decompile({
            mk(0x1000, 3, "cmp", "rcx, rdx"),
            mk(0x1003, 2, "jb", "0x1007", true, false, 0x1007),
            mk(0x1005, 2, "jmp", "0x1008", true, false, 0x1008),
            mk(0x1007, 1, "nop", ""), mk(0x1008, 1, "ret", "", true, true),
        }, opt);
        std::string s = decompile({
            mk(0x1000, 3, "cmp", "rcx, rdx"),
            mk(0x1003, 2, "jl", "0x1007", true, false, 0x1007),
            mk(0x1005, 2, "jmp", "0x1008", true, false, 0x1008),
            mk(0x1007, 1, "nop", ""), mk(0x1008, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(u, "uint64_t"));
        CHECK(has(s, "int64_t"));
        CHECK(!has(s, "uint64_t"));
    }

    // 24) RIP-relative data references use next-IP semantics and preserve a
    // valid resolved address of zero.
    {
        bool queriedZero = false;
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Auto };
        opt.dataRefFor = [&](uint64_t address) {
            queriedZero |= address == 0;
            return address == 0 ? std::string("zero_global") : std::string();
        };
        Instruction lea = mk(0, 7, "lea", "rax, [rip - 7]");
        lea.typedOperands.push_back(regOp("rax", 64, OperandAccess::Write));
        TypedOperand memory; memory.kind = OperandKind::Memory; memory.pcRelative = true;
        memory.baseRegister = "rip"; memory.displacement = -7; memory.displacementValid = true;
        memory.widthBits = 64; memory.access = OperandAccess::Read;
        lea.typedOperands.push_back(memory);
        std::string out = decompile({ lea, mk(7, 1, "ret", "", true, true) }, opt);
        CHECK(queriedZero);
        CHECK(has(out, "zero_global"));
    }

    // 25) Decoder-owned typed operands are authoritative. Deliberately bogus
    // display text must neither change the lifted value nor collapse a real
    // three-operand IMUL into the two-operand form.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction mov = mk(0x1000, 5, "mov", "eax, 99");
        mov.typedOperands = { regOp("eax", 32, OperandAccess::Write), immOp(7, 32) };
        Instruction imul = mk(0x1005, 4, "imul", "eax, 123");
        imul.typedOperands = {
            regOp("eax", 32, OperandAccess::Write),
            regOp("ecx", 32, OperandAccess::Read),
            immOp(3, 32)
        };
        std::string out = decompile({ mov, imul, mk(0x1009, 1, "ret", "", true, true) }, opt);
        CHECK(has(out, "(uint32_t)(a1)") && has(out, "* 3"));
        CHECK(!has(out, "99"));
        CHECK(!has(out, "123"));
        CHECK(!has(out, "__asm { imul"));
    }

    // 26) Comparison width comes from the typed operands, independent of the
    // formatted spelling, and signed/unsigned predicates retain distinct casts.
    {
        auto branchOutput = [&](const char* branch) {
            Instruction cmp = mk(0x1000, 3, "cmp", "rax, rdx");
            cmp.typedOperands = {
                regOp("eax", 32, OperandAccess::Read),
                regOp("edx", 32, OperandAccess::Read)
            };
            DecompileOptions opt;
            opt.target = { Arch::X64, DecompileABI::Win64 };
            return decompile({
                cmp,
                mk(0x1003, 2, branch, "0x1007", true, false, 0x1007),
                mk(0x1005, 2, "jmp", "0x1008", true, false, 0x1008),
                mk(0x1007, 1, "nop", ""),
                mk(0x1008, 1, "ret", "", true, true),
            }, opt);
        };
        const std::string signedOut = branchOutput("jl");
        const std::string unsignedOut = branchOutput("jb");
        CHECK(has(signedOut, "int32_t"));
        CHECK(!has(signedOut, "int64_t"));
        CHECK(has(unsignedOut, "uint32_t"));
        CHECK(!has(unsignedOut, "uint64_t"));
    }

    // 27) Signed minimum immediates are formatted without negating LLONG_MIN,
    // and width-bounded constant folding rejects arithmetic overflow.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction minMov = mk(0x1000, 10, "mov", "rax, 1");
        minMov.typedOperands = {
            regOp("rax", 64, OperandAccess::Write),
            immOp(0x8000000000000000ull, 64, true)
        };
        std::string out = decompile({ minMov, mk(0x100A, 1, "ret", "", true, true) }, opt);
        CHECK(has(out, "-0x8000000000000000"));

        Instruction overflowing = mk(0x2000, 4, "imul", "eax, 1, 1");
        overflowing.typedOperands = {
            regOp("eax", 32, OperandAccess::Write),
            immOp(0xFFFFFFFFu, 32),
            immOp(2, 32)
        };
        out = decompile({ overflowing, mk(0x2004, 1, "ret", "", true, true) }, opt);
        CHECK(!has(out, "/* ="));
    }

    // 28) Sign-extension state mutations explicitly consume the accumulator.
    // Their source definition may be folded into the expression, but it must
    // never disappear as an untracked/stale RAX/RDX value.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        std::string out = decompile({
            mk(0x1000, 2, "mov", "eax, ecx"),
            mk(0x1002, 2, "cdqe", ""),
            mk(0x1004, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "(int64_t)(int32_t)") && has(out, "(uint32_t)(a1)"));

        out = decompile({
            mk(0x2000, 2, "mov", "eax, ecx"),
            mk(0x2002, 2, "cqo", ""),
            mk(0x2004, 3, "mov", "rax, rdx"),
            mk(0x2007, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "(int64_t)((uint32_t)(a1)) >> 63"));
    }

    // 29) An unmodelled instruction kills decoder-reported outputs only. An
    // unrelated propagated value survives, while the written register cannot
    // leak its stale pre-instruction constant into later pseudocode.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction mystery = mk(0x100A, 3, "mystery", "ebx");
        mystery.typedOperands = { regOp("ebx", 32, OperandAccess::Write) };
        mystery.registersWritten = { "ebx" };
        std::string out = decompile({
            mk(0x1000, 5, "mov", "eax, 1"),
            mk(0x1005, 5, "mov", "ebx, 2"),
            mystery,
            mk(0x100D, 3, "mov", "dword ptr [rcx], eax"),
            mk(0x1010, 2, "mov", "eax, ebx"),
            mk(0x1012, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "*(a1) = 1"));
        CHECK(!has(out, "return 2"));
        CHECK(has(out, "__asm { mystery ebx }"));
    }

    // 30) Flag consumers that are ordinary instructions (setcc/cmovcc), rather
    // than CFG terminators, keep every reaching definition used by cmp/test.
    // DCE must not erase the arithmetic that supplies their condition inputs.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        std::string out = decompile({
            mk(0x1000, 3, "mov",   "r10, rcx"),
            mk(0x1003, 4, "add",   "r10, 1"),
            mk(0x1007, 3, "cmp",   "r10, rdx"),
            mk(0x100A, 4, "setl",  "r10b"),
            mk(0x100E, 4, "movzx", "eax, r10b"),
            mk(0x1012, 1, "ret",   "", true, true),
        }, opt);
        CHECK(has(out, "a1 + 1"));
        CHECK(has(out, "int64_t"));
        CHECK(has(out, "a2"));
        CHECK(!has(out, "setl_cc"));

        out = decompile({
            mk(0x2000, 3, "mov",   "r10, rcx"),
            mk(0x2003, 4, "add",   "r10, 1"),
            mk(0x2007, 3, "test",  "r10, r10"),
            mk(0x200A, 4, "cmovne", "r10, rdx"),
            mk(0x200E, 3, "mov",   "rax, r10"),
            mk(0x2011, 1, "ret",   "", true, true),
        }, opt);
        CHECK(has(out, "a1 + 1"));
        CHECK(has(out, "!= 0"));
        CHECK(has(out, "a2"));
        CHECK(!has(out, "cmovne_cc"));
    }

    // 31) Flag provenance is per flag: INC replaces ZF/SF/OF but preserves CF.
    // An unrelated INC must therefore leave JB attached to the preceding CMP.
    {
        DecompileOptions opt; opt.target = { Arch::X86, DecompileABI::Unknown };
        std::string out = decompile({
            mk(0x3000, 2, "cmp", "eax, ebx"),
            mk(0x3002, 2, "inc", "ecx"),
            mk(0x3004, 2, "jb",  "0x3008", true, false, 0x3008),
            mk(0x3006, 2, "jmp", "0x3009", true, false, 0x3009),
            mk(0x3008, 1, "nop", ""), mk(0x3009, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(out, "jb_cc"));
        CHECK(has(out, "uint32_t"));

        // If INC mutates a CMP operand, the physical CF still survives but its
        // printable expression names the now-changed value. Fall back honestly.
        out = decompile({
            mk(0x3100, 2, "cmp", "ecx, eax"),
            mk(0x3102, 2, "inc", "ecx"),
            mk(0x3104, 2, "jb",  "0x3108", true, false, 0x3108),
            mk(0x3106, 2, "jmp", "0x3109", true, false, 0x3109),
            mk(0x3108, 1, "nop", ""), mk(0x3109, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "jb_cc"));
    }

    // 32) Flag-preserving writes cannot leave stale printable operands behind.
    // This covers register aliases and memory aliasing between CMP and Jcc.
    {
        DecompileOptions opt; opt.target = { Arch::X86, DecompileABI::Unknown };
        std::string out = decompile({
            mk(0x3200, 2, "cmp", "eax, ebx"),
            mk(0x3202, 3, "mov", "ax, 7"),
            mk(0x3205, 2, "jb",  "0x3209", true, false, 0x3209),
            mk(0x3207, 2, "jmp", "0x320A", true, false, 0x320A),
            mk(0x3209, 1, "nop", ""), mk(0x320A, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "jb_cc"));

        out = decompile({
            mk(0x3300, 3, "cmp", "dword ptr [eax], 1"),
            mk(0x3303, 3, "mov", "dword ptr [eax], 2"),
            mk(0x3306, 2, "je",  "0x330A", true, false, 0x330A),
            mk(0x3308, 2, "jmp", "0x330B", true, false, 0x330B),
            mk(0x330A, 1, "nop", ""), mk(0x330B, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "je_cc"));

        // The lightweight (deepDataFlow=false) path uses the same condition
        // renderer and canonicalizes partial-register aliases too.
        opt.deepDataFlow = false;
        out = decompile({
            mk(0x3400, 2, "cmp", "eax, ebx"),
            mk(0x3402, 3, "mov", "ax, 7"),
            mk(0x3405, 2, "jb",  "0x3409", true, false, 0x3409),
            mk(0x3407, 2, "jmp", "0x340A", true, false, 0x340A),
            mk(0x3409, 1, "nop", ""), mk(0x340A, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "jb_cc"));
    }

    // 33) ADD/SUB carry/borrow and signed-overflow predicates are modeled from
    // width-aware flag components; none are fabricated as a result-vs-zero test.
    {
        auto arithmeticBranch = [&](const char* arithmetic, const char* branch, uint64_t base) {
            DecompileOptions opt; opt.target = { Arch::X86, DecompileABI::Unknown };
            return decompile({
                mk(base,     2, arithmetic, "eax, ebx"),
                mk(base + 2, 2, branch, "target", true, false, base + 6),
                mk(base + 4, 2, "jmp", "done", true, false, base + 7),
                mk(base + 6, 1, "nop", ""), mk(base + 7, 1, "ret", "", true, true),
            }, opt);
        };
        const std::string addUnsigned = arithmeticBranch("add", "jb", 0x3500);
        const std::string subUnsigned = arithmeticBranch("sub", "jb", 0x3600);
        const std::string addSigned   = arithmeticBranch("add", "jl", 0x3700);
        const std::string subSigned   = arithmeticBranch("sub", "jl", 0x3800);
        CHECK(!has(addUnsigned, "jb_cc") && has(addUnsigned, "uint32_t"));
        CHECK(!has(subUnsigned, "jb_cc") && has(subUnsigned, "uint32_t"));
        CHECK(!has(addSigned, "jl_cc") && has(addSigned, "int32_t"));
        CHECK(!has(subSigned, "jl_cc") && has(subSigned, "int32_t"));

        // The source value of add eax,eax is overwritten along with the result;
        // without an explicit snapshot, carry/overflow must remain unresolved.
        DecompileOptions opt; opt.target = { Arch::X86, DecompileABI::Unknown };
        const std::string selfAdd = decompile({
            mk(0x3860, 2, "add", "eax, eax"),
            mk(0x3862, 2, "jb", "target", true, false, 0x3866),
            mk(0x3864, 2, "jmp", "done", true, false, 0x3867),
            mk(0x3866, 1, "nop", ""), mk(0x3867, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(selfAdd, "jb_cc"));
    }

    // 34) Decoder-reported unknown flag writers invalidate every component.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction mystery = mk(0x3903, 2, "mystery", "r10");
        mystery.typedOperands = { regOp("r10", 64, OperandAccess::Read) };
        mystery.flagsWritten = SemanticFlagBit(SemanticFlag::Carry) |
            SemanticFlagBit(SemanticFlag::Zero) | SemanticFlagBit(SemanticFlag::Sign) |
            SemanticFlagBit(SemanticFlag::Overflow) | SemanticFlagBit(SemanticFlag::Parity);
        std::string out = decompile({
            mk(0x3900, 3, "cmp", "rcx, rdx"), mystery,
            mk(0x3905, 2, "jl", "0x3909", true, false, 0x3909),
            mk(0x3907, 2, "jmp", "0x390A", true, false, 0x390A),
            mk(0x3909, 1, "nop", ""), mk(0x390A, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(out, "jl_cc"));
        CHECK(!has(out, "a1 <"));
    }

    // 35) The implicit call result follows the exact target width, which in
    // turn controls local declaration inference (EAX/int vs RAX/__int64).
    {
        auto callResult = [&](Arch architecture, uint64_t base) {
            DecompileOptions opt; opt.target = { architecture, DecompileABI::Unknown };
            opt.nameFor = [](uint64_t) { return std::string("callee"); };
            return decompile({
                mk(base, 5, "call", "callee", true, false, base + 0x100),
                mk(base + 5, 1, "ret", "", true, true),
            }, opt);
        };
        const std::string x86 = callResult(Arch::X86, 0x3A00);
        const std::string x64 = callResult(Arch::X64, 0x3B00);
        CHECK(has(x86, "\n    int v"));
        CHECK(!has(x86, "\n    __int64 v"));
        CHECK(has(x64, "\n    __int64 v"));
    }

    // A read-modify-write expression refers to the old destination value.
    // After the assignment is printed, caching that expression would repeat
    // the operation at later uses instead of reading the updated variable.
    {
        DecompileOptions opt;
        opt.target = { Arch::X64, DecompileABI::Win64 };
        struct SelfUpdate {
            const char* mnemonic;
            const char* operands;
            const char* assignment;
        };
        const SelfUpdate cases[] = {
            { "not", "rcx", "a1 = ~(a1);" },
            { "neg", "rcx", "a1 = -(a1);" },
            { "imul", "rcx, rdx", "a1 = a1 * a2;" },
            { "imul", "rcx, rcx, 3", "a1 = a1 * 3;" },
            // ECX/CL share the RCX dependency despite different operand widths.
            { "movsx", "ecx, cl", "a1 = (uint32_t)((__int8)(uint8_t)(a1));" },
        };
        for (const SelfUpdate& test : cases) {
            const std::string out = decompile({
                mk(0, 4, test.mnemonic, test.operands),
                mk(4, 3, "mov", "rax, rcx"),
                mk(7, 1, "ret", "", true, true),
            }, opt);
            CHECK(has(out, test.assignment));
            CHECK(has(out, "return a1;"));
            const size_t assignment = out.find(test.assignment);
            if (assignment != std::string::npos)
                CHECK(out.find(test.assignment, assignment + 1) == std::string::npos);
            if (!has(out, "return a1;"))
                std::printf("--- self update %s %s ---\n%s\n", test.mnemonic, test.operands, out.c_str());
        }

        // Copy propagation can carry the old RCX dependency through RAX. The
        // guard must follow that dependency when the expression returns to RCX.
        const std::string copiedBack = decompile({
            mk(0x3C00, 3, "mov", "rax, rcx"),
            mk(0x3C03, 3, "neg", "rax"),
            mk(0x3C06, 3, "mov", "rcx, rax"),
            mk(0x3C09, 3, "mov", "rax, rcx"),
            mk(0x3C0C, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(copiedBack, "a1 = -(a1);"));
        CHECK(has(copiedBack, "return a1;"));
        CHECK(!has(copiedBack, "return -(a1);"));

        // An updated argument is still a known call argument. Dropping its
        // environment entry would turn consume(a1) into consume() and let DCE
        // erase the update that supplies the call's actual input.
        constexpr uint64_t consumeAddress = 0x5000;
        opt.nameFor = [](uint64_t address) {
            return address == consumeAddress ? std::string("consume") : std::string();
        };
        const SelfUpdate callUpdates[] = {
            { "neg", "rcx", "a1 = -(a1);" },
            { "lea", "rcx, [rcx + 8]", "a1 = (a1 + 8);" },
        };
        for (const SelfUpdate& test : callUpdates) {
            const std::string out = decompile({
                mk(0x3CC0, 4, test.mnemonic, test.operands),
                mk(0x3CC4, 5, "call", "consume", true, false, consumeAddress),
                mk(0x3CC9, 1, "ret", "", true, true),
            }, opt);
            CHECK(has(out, test.assignment));
            CHECK(has(out, "consume(a1)"));
            CHECK(!has(out, "consume()"));
        }

        // A changed destination is safe to inline when its source is another
        // unchanged location; do not disable useful expression propagation.
        const std::string otherRoot = decompile({
            mk(0x3D00, 3, "mov", "rax, rcx"),
            mk(0x3D03, 3, "neg", "rax"),
            mk(0x3D06, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(otherRoot, "return -(a1);"));
        CHECK(!has(otherRoot, "a1 = "));

        // Constant-rooted updates have no mutable dependency and still collapse
        // into a single return with their existing folded-value explanation.
        const std::string constants = decompile({
            mk(0x3E00, 5, "mov", "eax, 7"),
            mk(0x3E05, 2, "neg", "eax"),
            mk(0x3E07, 2, "not", "eax"),
            mk(0x3E09, 3, "imul", "eax, eax, 3"),
            mk(0x3E0C, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(constants, "return (uint32_t)(") && has(constants, "~") &&
              has(constants, "* 3"));
        CHECK(has(constants, "/* = 0x12 */"));
        CHECK(!has(constants, " = ~"));
    }

    // Native scalar shifts have operand-width and count-mask semantics that
    // differ from an untyped C compound shift. Intel SDM Vol. 2B,
    // SAL/SAR/SHL/SHR specifies a five-bit count (six for a 64-bit operand),
    // logical SHR versus sign-filling SAR, and unchanged flags at count zero.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        auto shiftResult = [&](const char* mnemonic, const char* destination,
                               uint16_t bits, uint64_t count) {
            Instruction shift = mk(0x4003, 3, mnemonic, "display spelling deliberately ignored");
            shift.typedOperands = {
                regOp(destination, bits, OperandAccess::ReadWrite), immOp(count, 8)
            };
            return decompile({
                mk(0x4000, 3, "mov", "rax, rcx"), shift,
                mk(0x4006, 1, "ret", "", true, true),
            }, opt);
        };
        const std::string logical = shiftResult("shr", "eax", 32, 1);
        const std::string arithmetic = shiftResult("sar", "eax", 32, 1);
        CHECK(has(logical, "(uint64_t)((uint32_t)(a1)) >> 1"));
        CHECK(has(arithmetic, "(int64_t)((int32_t)(a1)) >> 1"));
        CHECK(has(arithmetic, "(uint32_t)(")); // EAX's result zero-extends into RAX.
        CHECK(!has(logical, ">>=") && !has(arithmetic, ">>="));

        // 33 masks to one at dword width but remains 33 at qword width.
        CHECK(has(shiftResult("shr", "eax", 32, 33), " >> 1"));
        CHECK(has(shiftResult("shr", "rax", 64, 33), " >> 33"));
        CHECK(has(shiftResult("sal", "eax", 32, 33), " << 1"));
        CHECK(has(shiftResult("shr", "eax", 32, 32), "return (uint32_t)(a1);"));
        CHECK(has(shiftResult("shr", "rax", 64, 64), "return a1;"));
        CHECK(has(shiftResult("shl", "rax", 64, 63), "(uint64_t)(a1) << 63"));

        // Byte/word counts still use five bits, even beyond operand width.
        // Widening the calculation to 64 bits avoids promoted-int UB for SHL
        // while the output cast models native truncation and partial writes.
        const std::string byteLeft = shiftResult("shl", "al", 8, 31);
        const std::string wordRight = shiftResult("sar", "ax", 16, 31);
        const std::string highByte = shiftResult("shr", "ah", 8, 1);
        CHECK(has(byteLeft, "LOBYTE(") && has(byteLeft, "(uint64_t)((uint8_t)(a1)) << 31"));
        CHECK(has(wordRight, "LOWORD(") && has(wordRight, "(int64_t)") &&
              has(wordRight, "(int16_t)") && has(wordRight, ">> 31"));
        CHECK(has(highByte, "BYTE1(") && has(highByte, ">> 8") && has(highByte, ">> 1"));

        Instruction variable = mk(0x4103, 2, "shr", "rax, cl");
        variable.typedOperands = { regOp("rax", 64, OperandAccess::ReadWrite),
                                  regOp("cl", 8, OperandAccess::Read) };
        const std::string variableOut = decompile({
            mk(0x4100, 3, "mov", "rax, rdx"), variable,
            mk(0x4105, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(variableOut, "& 63"));
        variable.typedOperands = { regOp("eax", 32, OperandAccess::ReadWrite),
                                  regOp("cl", 8, OperandAccess::Read) };
        CHECK(has(decompile({ mk(0x4100, 3, "mov", "rax, rdx"), variable,
                              mk(0x4105, 1, "ret", "", true, true) }, opt), "& 31"));

        const std::string memory = decompile({
            mk(0x4180, 3, "shr", "dword ptr [rcx], 33"),
            mk(0x4183, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(memory, "*(a1) = (uint32_t)("));
        CHECK(has(memory, "(uint64_t)((uint32_t)(*(a1))) >> 1"));

        auto flagsAcrossShift = [&](const char* operands) {
            return decompile({
                mk(0x4200, 3, "cmp", "rcx, rdx"),
                mk(0x4203, 3, "shl", operands),
                mk(0x4206, 2, "jb", "target", true, false, 0x420A),
                mk(0x4208, 2, "jmp", "done", true, false, 0x420B),
                mk(0x420A, 1, "nop", ""), mk(0x420B, 1, "ret", "", true, true),
            }, opt);
        };
        CHECK(!has(flagsAcrossShift("r8d, 32"), "jb_cc"));
        CHECK(!has(flagsAcrossShift("cl, 32"), "jb_cc"));
        CHECK(!has(flagsAcrossShift("rcx, 64"), "jb_cc"));
        CHECK(has(flagsAcrossShift("r8d, 1"), "jb_cc"));
        if (g_fail) std::printf("--- native shifts ---\n%s\n%s\n%s\n", logical.c_str(), arithmetic.c_str(), highByte.c_str());
    }

    // Unknown operations still read real registers and stack memory. A raw
    // consumer must retain its setup even if no later C expression uses it.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction unknown = mk(3, 2, "opaque_consume", "rcx");
        unknown.typedOperands = { regOp("rcx", 64, OperandAccess::Read) };
        const std::string direct = decompile({ mk(0, 3, "mov", "rcx, 7"), unknown,
            mk(5, 2, "xor", "eax, eax"), mk(7, 1, "ret", "", true, true) }, opt);
        CHECK(has(direct, " = 7;"));
        CHECK(has(direct, "opaque_consume rcx"));

        unknown.operands = "";
        unknown.typedOperands.clear();
        unknown.registersRead = { "rcx" }; // implicit decoder input
        CHECK(has(decompile({ mk(0, 3, "mov", "rcx, 7"), unknown,
            mk(5, 2, "xor", "eax, eax"), mk(7, 1, "ret", "", true, true) }, opt), " = 7;"));

        TypedOperand memory;
        memory.kind = OperandKind::Memory; memory.access = OperandAccess::Read;
        memory.widthBits = 32; memory.baseRegister = "rbp";
        memory.displacement = -8; memory.displacementValid = true;
        unknown.operands = "dword ptr [rbp - 8]";
        unknown.typedOperands = { memory }; unknown.registersRead.clear();
        CHECK(has(decompile({ mk(0, 3, "mov", "dword ptr [rbp - 8], 7"), unknown,
            mk(5, 2, "xor", "eax, eax"), mk(7, 1, "ret", "", true, true) }, opt), " = 7;"));

        // Incomplete access metadata is a conservative barrier, not proof
        // that this unknown operation preserves cached register constants.
        unknown.typedOperands = { regOp("rcx", 64, OperandAccess::None) };
        unknown.operands = "rcx";
        const std::string incomplete = decompile({ mk(0, 3, "mov", "rcx, 7"), unknown,
            mk(5, 3, "mov", "rax, rcx"), mk(8, 1, "ret", "", true, true) }, opt);
        CHECK(!has(incomplete, "return 7;"));
    }

    // Decoder flag masks describe independent flag lifetimes. A CF-only
    // unsupported writer preserves a preceding signed comparison's SF/OF.
    {
        Instruction writer = mk(3, 2, "opaque_carry", "r10");
        writer.typedOperands = { regOp("r10", 64, OperandAccess::Read) };
        writer.flagsWritten = SemanticFlagBit(SemanticFlag::Carry);
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        const std::string output = decompile({ mk(0, 3, "cmp", "rcx, rdx"), writer,
            mk(5, 2, "jl", "9", true, false, 9), mk(7, 2, "jmp", "10", true, false, 10),
            mk(9, 1, "nop", ""), mk(10, 1, "ret", "", true, true) }, opt);
        CHECK(!has(output, "jl_cc"));
        CHECK(has(output, "int64_t"));
    }

    // Typed operation records retain origin, width, alias slices, sign,
    // memory/address distinctions and ABI boundaries independently of text.
    {
        Instruction load = mk(0, 4, "movsx", "presentation deliberately ignored");
        load.typedOperands = { regOp("eax", 32, OperandAccess::Write),
                               regOp("ah", 8, OperandAccess::Read) };
        const auto operation = LiftInstructionSemantics(load, Arch::X64, DecompileABI::Win64);
        CHECK(operation.sourceVA == 0 && operation.sourceLength == 4);
        CHECK(operation.opcode == IntermediateOpcode::SignExtend && operation.widthBits == 32);
        CHECK(operation.signedness == IntermediateSignedness::Signed);
        CHECK(operation.operands[0].reg.zeroExtendsStorage);
        CHECK(operation.operands[1].reg.offsetBits == 8 && operation.operands[1].reg.storage == "rax");
        CHECK(!DescribeRegisterSlice("eax", 32, Arch::X86).zeroExtendsStorage);
        Instruction repeated = mk(0, 2, "movsb", "");
        repeated.prefixes = { InstructionPrefix::Rep };
        repeated.registersRead = { "rsi", "rdi", "rcx" };
        repeated.registersWritten = repeated.registersRead;
        const auto repeatedEffects = LiftInstructionSemantics(repeated, Arch::X64);
        CHECK(repeatedEffects.repeated && repeatedEffects.readsMemory && repeatedEffects.writesMemory && repeatedEffects.unknownMemoryEffects);

        Instruction address = mk(4, 3, "lea", "rax, [rcx + 8]");
        TypedOperand memory; memory.kind = OperandKind::Memory;
        memory.access = OperandAccess::Read; memory.baseRegister = "rcx";
        memory.displacement = 8; memory.displacementValid = true;
        address.typedOperands = { regOp("rax", 64, OperandAccess::Write), memory };
        const auto lea = LiftInstructionSemantics(address, Arch::X64);
        CHECK(lea.operands[1].addressOnly && !lea.readsMemory && !lea.writesMemory);
        CHECK(std::find(lea.registersRead.begin(), lea.registersRead.end(), "rcx") != lea.registersRead.end());
        address.mnemonic = "mov";
        CHECK(LiftInstructionSemantics(address, Arch::X64).readsMemory);

        const auto call = LiftInstructionSemantics(mk(7, 5, "call", "callee"), Arch::X64, DecompileABI::SysV64);
        CHECK(call.callingConvention == DecompileABI::SysV64 && call.unknownMemoryEffects && call.unknownFlagEffects);
        CHECK(LiftInstructionSemantics(load, Arch::ARM64).opcode == IntermediateOpcode::Unknown);

        ControlFlowGraph graph;
        graph.blocks.emplace_back();
        graph.blocks[0].insns = { load, mk(4, 1, "ret", "", true, true) };
        graph.blocks[0].isReturn = true;
        graph.blocks[0].transferIndex = 1;
        const auto result = AnalyzeDataFlow(graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(result.ok && result.blockOperations.size() == 1);
        CHECK(result.blockOperations[0].size() == 2);
        CHECK(result.blockOperations[0][0].sourceVA == 0);
        CHECK(result.blockOperations[0][1].opcode == IntermediateOpcode::Return);
    }

    // Prefix effects survive rendering, and modern direct-target metadata is
    // authoritative even when a legacy decoder target field is absent.
    {
        Instruction atomic = mk(0, 4, "add", "dword ptr [rcx], 1");
        atomic.prefixes = { InstructionPrefix::Lock };
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        const std::string output = decompile({ atomic, mk(4, 1, "ret", "", true, true) }, opt);
        CHECK(has(output, "__asm { lock add dword ptr [rcx], 1 };"));
        Instruction call = mk(0, 5, "call", "display_only");
        call.flow = { FlowKind::DirectCall, true, 0x1234 };
        opt.nameFor = [](uint64_t address) { return address == 0x1234 ? "semantic_callee" : "wrong_target"; };
        CHECK(has(decompile({ call, mk(5, 1, "ret", "", true, true) }, opt), "semantic_callee("));
    }

    // Register aliases are slices of one architectural storage value. Reads
    // select the requested bits, partial writes preserve the others, and an
    // x64 dword destination clears the upper half of its parent register.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        Instruction extractHigh = mk(0x5003, 3, "movzx", "display text ignored");
        extractHigh.typedOperands = {
            regOp("eax", 32, OperandAccess::Write),
            regOp("ah", 8, OperandAccess::Read)
        };
        const std::string highByte = decompile({
            mk(0x5000, 3, "mov", "rax, rcx"),
            extractHigh,
            mk(0x5006, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(highByte, ">> 8"));
        CHECK(has(highByte, "uint8_t"));
        CHECK(has(highByte, "uint32_t"));

        Instruction addDword = mk(0x5023, 3, "add", "display text ignored");
        addDword.typedOperands = {
            regOp("eax", 32, OperandAccess::ReadWrite), immOp(1, 8)
        };
        const std::string dwordAdd = decompile({
            mk(0x5020, 3, "mov", "rax, rcx"),
            addDword,
            mk(0x5026, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(dwordAdd, "(uint32_t)(a1)"));
        CHECK(has(dwordAdd, "+ 1"));
        CHECK(!has(dwordAdd, "a1 += 1"));

        const std::string negativeDword = decompile({
            mk(0x5040, 5, "mov", "eax, -1"),
            mk(0x5045, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(negativeDword, "return 0xFFFFFFFF;"));
        CHECK(!has(negativeDword, "return -0x1;"));
    }

    // CMOV is a predicated definition: the old destination reaches the false
    // arm. A word form preserves upper bits; an x64 dword form clears them
    // even when the condition is false.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        const std::string full = decompile({
            mk(0x5080, 3, "mov", "r10, rcx"),
            mk(0x5083, 3, "cmp", "r8, r9"),
            mk(0x5086, 4, "cmovne", "r10, rdx"),
            mk(0x508A, 3, "mov", "rax, r10"),
            mk(0x508D, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(full, " ? "));
        CHECK(has(full, "a1"));
        CHECK(has(full, "a2"));

        const std::string dword = decompile({
            mk(0x50A0, 3, "mov", "rax, rcx"),
            mk(0x50A3, 3, "cmp", "r8, r9"),
            mk(0x50A6, 3, "cmovne", "eax, edx"),
            mk(0x50A9, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(dword, " ? "));
        CHECK(has(dword, "(uint32_t)(a2)"));
        CHECK(has(dword, ": ((uint32_t)(a1))"));

        const std::string word = decompile({
            mk(0x50C0, 3, "mov", "rax, rcx"),
            mk(0x50C3, 3, "cmp", "r8, r9"),
            mk(0x50C6, 4, "cmovne", "ax, dx"),
            mk(0x50CA, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(word, "~0xFFFF"));
        CHECK(has(word, ": (a1)"));
    }

    // Stack facts use an entry-stack-relative address, an exact byte range,
    // and a memory generation. Known RSP/RBP adjustments alias the same bytes;
    // overlapping writes and uncertain pivots cannot reuse an older value.
    {
        DecompileOptions opt; opt.target = { Arch::X64, DecompileABI::Win64 };
        const std::string adjustedAlias = decompile({
            mk(0x5100, 4, "sub", "rsp, 0x20"),
            mk(0x5104, 8, "mov", "qword ptr [rsp + 8], 0x11"),
            mk(0x510C, 4, "add", "rsp, 0x20"),
            mk(0x5110, 5, "mov", "rax, qword ptr [rsp - 0x18]"),
            mk(0x5115, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(adjustedAlias, "return 0x11;"));

        const std::string frameAlias = decompile({
            mk(0x5120, 1, "push", "rbp"),
            mk(0x5121, 3, "mov", "rbp, rsp"),
            mk(0x5124, 4, "sub", "rsp, 0x20"),
            mk(0x5128, 8, "mov", "qword ptr [rbp - 8], 7"),
            mk(0x5130, 5, "mov", "rax, qword ptr [rsp + 0x18]"),
            mk(0x5135, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(frameAlias, "return 7;"));

        const std::string overlap = decompile({
            mk(0x5140, 8, "mov", "qword ptr [rsp + 8], 0x1122"),
            mk(0x5148, 5, "mov", "byte ptr [rsp + 9], 0xFF"),
            mk(0x514D, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x5152, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(overlap, "return 0x1122;"));
        CHECK(has(overlap, "return local_"));

        const std::string disjoint = decompile({
            mk(0x5160, 8, "mov", "qword ptr [rsp + 8], 0x1122"),
            mk(0x5168, 5, "mov", "byte ptr [rsp + 0x20], 0xFF"),
            mk(0x516D, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x5172, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(disjoint, "return 0x1122;"));

        const std::string pivot = decompile({
            mk(0x5180, 8, "mov", "qword ptr [rsp + 8], 7"),
            mk(0x5188, 3, "mov", "rsp, rax"),
            mk(0x518B, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x5190, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(pivot, "return 7;"));

        const std::string stackCompare = decompile({
            mk(0x5194, 8, "mov", "qword ptr [rsp + 8], 9"),
            mk(0x519C, 3, "cmp", "rsp, rax"),
            mk(0x519F, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x51A4, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(stackCompare, "return 9;"));

        const std::string exchanged = decompile({
            mk(0x51B4, 8, "mov", "qword ptr [rsp + 8], 9"),
            mk(0x51BC, 3, "xchg", "rax, rsp"),
            mk(0x51BF, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x51C4, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(exchanged, "return 9;"));

        const std::string extendedIntoStackPointer = decompile({
            mk(0x51C8, 8, "mov", "qword ptr [rsp + 8], 9"),
            mk(0x51D0, 4, "movzx", "rsp, ax"),
            mk(0x51D4, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x51D9, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(extendedIntoStackPointer, "return 9;"));

        const std::string setStackPointerByte = decompile({
            mk(0x51E0, 8, "mov", "qword ptr [rsp + 8], 9"),
            mk(0x51E8, 2, "test", "eax, eax"),
            mk(0x51EA, 4, "setne", "spl"),
            mk(0x51EE, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x51F3, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(setStackPointerByte, "return 9;"));

        // POP computes an RSP-based memory destination after incrementing RSP,
        // and must invalidate every fact overlapping that exact destination.
        const std::string popMemory = decompile({
            mk(0x5200, 8, "mov", "qword ptr [rsp + 8], 7"),
            mk(0x5208, 3, "pop", "qword ptr [rsp]"),
            mk(0x520B, 4, "mov", "rax, qword ptr [rsp]"),
            mk(0x520F, 1, "ret", "", true, true),
        }, opt);
        CHECK(!has(popMemory, "return 7;"));

        // Operand-size-override PUSH/POP move the stack by two bytes, not by
        // the mode's native pointer width.
        const std::string pushWord = decompile({
            mk(0x5210, 6, "mov", "word ptr [rsp], 7"),
            mk(0x5216, 2, "push", "ax"),
            mk(0x5218, 5, "movzx", "eax, word ptr [rsp + 2]"),
            mk(0x521D, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(pushWord, "return (uint32_t)((unsigned __int16)7);"));

        const std::string popWord = decompile({
            mk(0x5220, 6, "mov", "word ptr [rsp + 2], 7"),
            mk(0x5226, 2, "pop", "ax"),
            mk(0x5228, 4, "movzx", "eax, word ptr [rsp]"),
            mk(0x522C, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(popWord, "return (uint32_t)((unsigned __int16)7);"));

        const std::string partialPop = decompile({
            mk(0x5270, 10, "mov", "rax, 0x123456789ABCDEF0"),
            mk(0x527A, 2, "pop", "ax"),
            mk(0x527C, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(partialPop, " = 0x123456789ABCDEF0;"));
        CHECK(has(partialPop, "__asm { pop ax };"));

        Instruction pushImm8 = mk(0x5238, 2, "push", "display text ignored");
        pushImm8.typedOperands = { immOp(~uint64_t{0}, 8, true) };
        const std::string pushImmediateWidth = decompile({
            mk(0x5230, 8, "mov", "qword ptr [rsp], 7"),
            pushImm8,
            mk(0x523A, 5, "mov", "rax, qword ptr [rsp + 8]"),
            mk(0x523F, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(pushImmediateWidth, "return 7;"));

        Instruction pushNegative = mk(0x5240, 2, "push", "display text ignored");
        // PUSH's sign extension is architectural; it must not depend on an
        // optional decoder signedness annotation.
        pushNegative.typedOperands = { immOp(0xFF, 8, false) };
        const std::string pushImmediateSign = decompile({
            pushNegative,
            mk(0x5242, 5, "mov", "rax, qword ptr [rsp]"),
            mk(0x5247, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(pushImmediateSign, "return -0x1;"));

        const std::string popKeepsSourceStore = decompile({
            mk(0x5248, 8, "mov", "qword ptr [rsp], 5"),
            mk(0x5250, 1, "pop", "rax"),
            mk(0x5251, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(popKeepsSourceStore, "= 5;"));

        const std::string popKeepsOverlappingStores = decompile({
            mk(0x5258, 8, "mov", "qword ptr [rsp], 0x1122"),
            mk(0x5260, 5, "mov", "byte ptr [rsp], 0x33"),
            mk(0x5265, 1, "pop", "rax"),
            mk(0x5266, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(popKeepsOverlappingStores, "= 0x1122;"));
        CHECK(has(popKeepsOverlappingStores, "= 0x33;"));

        const std::string leaveKeepsOverlappingStore = decompile({
            mk(0x5270, 6, "mov", "dword ptr [rbp], 5"),
            mk(0x5276, 1, "leave", ""),
            mk(0x5277, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(leaveKeepsOverlappingStore, "= 5;"));

        // A stack-reading pivot consumes the old address before installing its
        // new, unknown RSP root.
        const std::string pivotSource = decompile({
            mk(0x51A0, 8, "mov", "qword ptr [rsp + 8], 0x33"),
            mk(0x51A8, 5, "mov", "rsp, qword ptr [rsp + 8]"),
            mk(0x51AD, 3, "mov", "rax, rsp"),
            mk(0x51B0, 1, "ret", "", true, true),
        }, opt);
        CHECK(has(pivotSource, "return 0x33;"));
    }

    // Calls consume contiguous ABI outgoing slots after the register window.
    // Those reads keep the stack definitions available to argument recovery.
    {
        auto namedCall = [](uint64_t address) {
            return address == 0x7000 ? std::string("callee") : std::string();
        };
        DecompileOptions win; win.target = { Arch::X64, DecompileABI::Win64 };
        win.nameFor = namedCall;
        const std::string winArgs = decompile({
            mk(0x5200, 5, "mov", "rcx, 1"), mk(0x5205, 5, "mov", "rdx, 2"),
            mk(0x520A, 5, "mov", "r8, 3"),  mk(0x520F, 5, "mov", "r9, 4"),
            mk(0x5214, 8, "mov", "qword ptr [rsp + 0x20], 5"),
            mk(0x521C, 8, "mov", "qword ptr [rsp + 0x28], 6"),
            mk(0x5224, 5, "call", "", true, false, 0x7000),
            mk(0x5229, 1, "ret", "", true, true),
        }, win);
        CHECK(has(winArgs, "callee(1, 2, 3, 4, 5, 6)"));
        CHECK(has(winArgs, " = 5;"));
        CHECK(has(winArgs, " = 6;"));

        DecompileOptions sysv; sysv.target = { Arch::X64, DecompileABI::SysV64 };
        sysv.nameFor = namedCall;
        const std::string sysvArgs = decompile({
            mk(0x5240, 5, "mov", "rdi, 1"), mk(0x5245, 5, "mov", "rsi, 2"),
            mk(0x524A, 5, "mov", "rdx, 3"), mk(0x524F, 5, "mov", "rcx, 4"),
            mk(0x5254, 5, "mov", "r8, 5"),  mk(0x5259, 5, "mov", "r9, 6"),
            mk(0x525E, 2, "push", "8"), mk(0x5260, 2, "push", "7"),
            mk(0x5262, 5, "call", "", true, false, 0x7000),
            mk(0x5267, 1, "ret", "", true, true),
        }, sysv);
        CHECK(has(sysvArgs, "callee(1, 2, 3, 4, 5, 6, 7, 8)"));

        const std::string sysvStoredArgs = decompile({
            mk(0x5270, 5, "mov", "rdi, 1"), mk(0x5275, 5, "mov", "rsi, 2"),
            mk(0x527A, 5, "mov", "rdx, 3"), mk(0x527F, 5, "mov", "rcx, 4"),
            mk(0x5284, 5, "mov", "r8, 5"),  mk(0x5289, 5, "mov", "r9, 6"),
            mk(0x528E, 8, "mov", "qword ptr [rsp], 7"),
            mk(0x5296, 8, "mov", "qword ptr [rsp + 8], 8"),
            mk(0x529E, 5, "call", "", true, false, 0x7000),
            mk(0x52A3, 1, "ret", "", true, true),
        }, sysv);
        CHECK(has(sysvStoredArgs, "callee(1, 2, 3, 4, 5, 6, 7, 8)"));
        CHECK(has(sysvStoredArgs, " = 7;"));
        CHECK(has(sysvStoredArgs, " = 8;"));

        // A memory-derived stack argument remains a named snapshot across a
        // basic-block boundary. Re-reading the source expression at the call
        // would be unsafe, while dropping the slot would let its store die.
        const std::string predecessorStackArg = decompile({
            mk(0x52B0, 5, "mov", "rcx, 1"), mk(0x52B5, 5, "mov", "rdx, 2"),
            mk(0x52BA, 5, "mov", "r8, 3"),  mk(0x52BF, 5, "mov", "r9, 4"),
            mk(0x52C4, 4, "mov", "rax, qword ptr [rbx]"),
            mk(0x52C8, 5, "mov", "qword ptr [rsp + 0x20], rax"),
            mk(0x52CD, 2, "jmp", "0x52CF", true, false, 0x52CF),
            mk(0x52CF, 5, "call", "", true, false, 0x7000),
            mk(0x52D4, 1, "ret", "", true, true),
        }, win);
        CHECK(has(predecessorStackArg, "callee(1, 2, 3, 4, local_"));
        CHECK(has(predecessorStackArg, " = *("));

        // Different values on both arms are a must-defined physical slot even
        // though neither expression is a must-value. Use one named snapshot at
        // the join so both definitions stay live and the fifth argument remains.
        const std::string joinedStackArg = decompile({
            mk(0x52E0, 5, "mov", "rcx, 1"), mk(0x52E5, 5, "mov", "rdx, 2"),
            mk(0x52EA, 5, "mov", "r8, 3"),  mk(0x52EF, 5, "mov", "r9, 4"),
            mk(0x52F4, 3, "cmp", "eax, 0"),
            mk(0x52F7, 2, "jne", "0x5303", true, false, 0x5303),
            mk(0x52F9, 8, "mov", "qword ptr [rsp + 0x20], 5"),
            mk(0x5301, 2, "jmp", "0x530B", true, false, 0x530B),
            mk(0x5303, 8, "mov", "qword ptr [rsp + 0x20], 6"),
            mk(0x530B, 5, "call", "", true, false, 0x7000),
            mk(0x5310, 1, "ret", "", true, true),
        }, win);
        CHECK(has(joinedStackArg, "callee(1, 2, 3, 4, local_"));
        CHECK(has(joinedStackArg, " = 5;"));
        CHECK(has(joinedStackArg, " = 6;"));
    }

    // A prologue push changes stack-memory generation but not the physical
    // identity of disjoint incoming cdecl arguments.
    {
        DecompileOptions x86; x86.target = { Arch::X86, DecompileABI::X86Cdecl };
        const std::string incoming = decompile({
            mk(0x5280, 1, "push", "ebp"),
            mk(0x5281, 2, "mov", "ebp, esp"),
            mk(0x5283, 3, "mov", "eax, dword ptr [ebp + 8]"),
            mk(0x5286, 1, "ret", "", true, true),
        }, x86);
        CHECK(has(incoming, "sub_5280(a1)"));
        CHECK(has(incoming, "return a1;"));

        const std::string wordPushIncoming = decompile({
            mk(0x5290, 2, "push", "ax"),
            mk(0x5292, 4, "mov", "eax, dword ptr [esp + 6]"),
            mk(0x5296, 1, "ret", "", true, true),
        }, x86);
        CHECK(has(wordPushIncoming, "sub_5290(a1)"));
        CHECK(has(wordPushIncoming, "return a1;"));
    }

    // A secondary authoritative CFG root remains an unknown entry even when a
    // hot block also branches to it; predecessor constants cannot leak in.
    {
        ControlFlowGraph graph;
        graph.roots = { 0x5300, 0x5310 };
        graph.blocks.resize(2);
        graph.blocks[0].start = 0x5300;
        graph.blocks[0].insns = {
            mk(0x5300, 5, "mov", "eax, 7"),
            mk(0x5305, 5, "jmp", "0x5310", true, false, 0x5310),
        };
        graph.blocks[0].transferIndex = 1;
        graph.blocks[0].succ = { 1 };
        graph.blocks[1].start = 0x5310;
        graph.blocks[1].insns = {
            mk(0x5310, 3, "mov", "ecx, eax"),
            mk(0x5313, 3, "mov", "eax, ecx"),
            mk(0x5316, 1, "ret", "", true, true),
        };
        graph.blocks[1].transferIndex = 2;
        graph.blocks[1].isReturn = true;
        const DataFlowResult result = AnalyzeDataFlow(
            graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(result.ok && result.retExpr.size() == 2);
        CHECK(result.retExpr[1] != "7");
    }

    // Incoming register discovery is a read-before-MUST-write CFG analysis.
    // A write on only one arm cannot hide the incoming RCX value used at the
    // join, while writes on every arm do suppress the argument.
    {
        auto branchedArgumentGraph = [](bool writeBothArms, bool partialSecondWrite) {
            ControlFlowGraph graph;
            graph.roots = { 0x5400 };
            graph.blocks.resize(4);
            graph.blocks[0].start = 0x5400;
            graph.blocks[0].insns = {
                mk(0x5400, 2, "test", "eax, eax"),
                mk(0x5402, 2, "jne", "0x5420", true, false, 0x5420),
            };
            graph.blocks[0].transferIndex = 1;
            graph.blocks[0].succ = { 1, 2 };

            // This block deliberately precedes the no-write arm in storage
            // order; the former linear scan therefore used to mark RCX written
            // before it encountered the eventual join read.
            graph.blocks[1].start = 0x5410;
            graph.blocks[1].insns = {
                mk(0x5410, 5, "mov", "rcx, 1"),
                mk(0x5415, 2, "jmp", "0x5430", true, false, 0x5430),
            };
            graph.blocks[1].transferIndex = 1;
            graph.blocks[1].succ = { 3 };

            graph.blocks[2].start = 0x5420;
            graph.blocks[2].insns = writeBothArms
                ? std::vector<Instruction>{
                    mk(0x5420, 3, "mov", partialSecondWrite ? "cl, 2" : "rcx, 2"),
                    mk(0x5423, 2, "jmp", "0x5430", true, false, 0x5430),
                  }
                : std::vector<Instruction>{
                    mk(0x5420, 1, "nop", ""),
                    mk(0x5421, 2, "jmp", "0x5430", true, false, 0x5430),
                  };
            graph.blocks[2].transferIndex = 1;
            graph.blocks[2].succ = { 3 };

            graph.blocks[3].start = 0x5430;
            graph.blocks[3].insns = {
                mk(0x5430, 3, "mov", "rax, rcx"),
                mk(0x5433, 1, "ret", "", true, true),
            };
            graph.blocks[3].transferIndex = 1;
            graph.blocks[3].isReturn = true;
            return graph;
        };

        const DataFlowResult oneArm = AnalyzeDataFlow(
            branchedArgumentGraph(false, false), {}, {}, true,
            Arch::X64, DecompileABI::Win64);
        CHECK(oneArm.ok && oneArm.args.size() == 1 && oneArm.args[0] == "a1");

        const DataFlowResult bothArms = AnalyzeDataFlow(
            branchedArgumentGraph(true, false), {}, {}, true,
            Arch::X64, DecompileABI::Win64);
        CHECK(bothArms.ok && bothArms.args.empty());

        const DataFlowResult partialArm = AnalyzeDataFlow(
            branchedArgumentGraph(true, true), {}, {}, true,
            Arch::X64, DecompileABI::Win64);
        CHECK(partialArm.ok && partialArm.args.size() == 1 && partialArm.args[0] == "a1");

        // An authoritative entry need not be blocks[0]. A write in the real
        // entry dominates the later read even when storage order is reversed.
        ControlFlowGraph reversed;
        reversed.funcStart = 0x5470;
        reversed.roots = { 0x5470 };
        reversed.blocks.resize(2);
        reversed.blocks[0].start = 0x5480;
        reversed.blocks[0].insns = {
            mk(0x5480, 3, "mov", "rax, rcx"),
            mk(0x5483, 1, "ret", "", true, true),
        };
        reversed.blocks[0].transferIndex = 1;
        reversed.blocks[0].isReturn = true;
        reversed.blocks[1].start = 0x5470;
        reversed.blocks[1].insns = {
            mk(0x5470, 5, "mov", "rcx, 9"),
            mk(0x5475, 2, "jmp", "0x5480", true, false, 0x5480),
        };
        reversed.blocks[1].transferIndex = 1;
        reversed.blocks[1].succ = { 0 };
        const DataFlowResult reversedOrder = AnalyzeDataFlow(
            reversed, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(reversedOrder.ok && reversedOrder.args.empty());

        // A detached closed component in a malformed/legacy synthetic graph
        // still has an unknown entry; its incoming reads must not be discarded.
        ControlFlowGraph detachedCycle;
        detachedCycle.funcStart = 0x54A0;
        detachedCycle.roots = { 0x54A0 };
        detachedCycle.blocks.resize(3);
        detachedCycle.blocks[0].start = 0x54A0;
        detachedCycle.blocks[0].insns = { mk(0x54A0, 1, "ret", "", true, true) };
        detachedCycle.blocks[0].transferIndex = 0;
        detachedCycle.blocks[0].isReturn = true;
        detachedCycle.blocks[1].start = 0x54B0;
        detachedCycle.blocks[1].insns = {
            mk(0x54B0, 5, "mov", "rcx, 5"),
            mk(0x54B5, 2, "jmp", "0x54C0", true, false, 0x54C0),
        };
        detachedCycle.blocks[1].transferIndex = 1;
        detachedCycle.blocks[1].succ = { 2 };
        detachedCycle.blocks[2].start = 0x54C0;
        detachedCycle.blocks[2].insns = {
            mk(0x54C0, 3, "mov", "rax, rcx"),
            mk(0x54C3, 2, "jmp", "0x54B0", true, false, 0x54B0),
        };
        detachedCycle.blocks[2].transferIndex = 1;
        detachedCycle.blocks[2].succ = { 1 };
        const DataFlowResult detached = AnalyzeDataFlow(
            detachedCycle, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(detached.ok && detached.args.size() == 1 && detached.args[0] == "a1");
    }

    // The cdecl stack-argument form uses the same CFG must-write rule. A store
    // on one arm is insufficient; matching stores on both arms make the later
    // load a local overwrite rather than an incoming parameter read.
    {
        auto x86StackArgumentGraph = [](bool writeBothArms, bool partialWrites) {
            ControlFlowGraph graph;
            graph.roots = { 0x5800 };
            graph.blocks.resize(4);
            graph.blocks[0].start = 0x5800;
            graph.blocks[0].insns = {
                mk(0x5800, 2, "test", "eax, eax"),
                mk(0x5802, 2, "jne", "0x5820", true, false, 0x5820),
            };
            graph.blocks[0].transferIndex = 1;
            graph.blocks[0].succ = { 1, 2 };
            graph.blocks[1].start = 0x5810;
            graph.blocks[1].insns = {
                mk(0x5810, 5, "mov", partialWrites
                    ? "byte ptr [esp + 4], 1" : "dword ptr [esp + 4], 1"),
                mk(0x5815, 2, "jmp", "0x5830", true, false, 0x5830),
            };
            graph.blocks[1].transferIndex = 1;
            graph.blocks[1].succ = { 3 };
            graph.blocks[2].start = 0x5820;
            graph.blocks[2].insns = writeBothArms
                ? std::vector<Instruction>{
                    mk(0x5820, 5, "mov", partialWrites
                        ? "byte ptr [esp + 4], 2" : "dword ptr [esp + 4], 2"),
                    mk(0x5825, 2, "jmp", "0x5830", true, false, 0x5830),
                  }
                : std::vector<Instruction>{
                    mk(0x5820, 1, "nop", ""),
                    mk(0x5821, 2, "jmp", "0x5830", true, false, 0x5830),
                  };
            graph.blocks[2].transferIndex = 1;
            graph.blocks[2].succ = { 3 };
            graph.blocks[3].start = 0x5830;
            graph.blocks[3].insns = {
                mk(0x5830, 4, "mov", "eax, dword ptr [esp + 4]"),
                mk(0x5834, 1, "ret", "", true, true),
            };
            graph.blocks[3].transferIndex = 1;
            graph.blocks[3].isReturn = true;
            return graph;
        };
        const DataFlowResult oneArm = AnalyzeDataFlow(
            x86StackArgumentGraph(false, false), {}, {}, true,
            Arch::X86, DecompileABI::X86Cdecl);
        CHECK(oneArm.ok && oneArm.args.size() == 1 && oneArm.args[0] == "a1");
        const DataFlowResult bothArms = AnalyzeDataFlow(
            x86StackArgumentGraph(true, false), {}, {}, true,
            Arch::X86, DecompileABI::X86Cdecl);
        CHECK(bothArms.ok && bothArms.args.empty());
        const DataFlowResult partialArms = AnalyzeDataFlow(
            x86StackArgumentGraph(true, true), {}, {}, true,
            Arch::X86, DecompileABI::X86Cdecl);
        CHECK(partialArms.ok && partialArms.args.size() == 1 &&
              partialArms.args[0] == "a1");

        // Must-write joins compare byte coverage, not store shape. One arm's
        // dword store and the other's four byte stores both fully overwrite a1.
        ControlFlowGraph mixedStores = x86StackArgumentGraph(true, false);
        mixedStores.blocks[2].insns = {
            mk(0x5820, 4, "mov", "byte ptr [esp + 4], 2"),
            mk(0x5824, 4, "mov", "byte ptr [esp + 5], 3"),
            mk(0x5828, 4, "mov", "byte ptr [esp + 6], 4"),
            mk(0x582C, 3, "mov", "byte ptr [esp + 7], 5"),
            mk(0x582F, 1, "jmp", "0x5830", true, false, 0x5830),
        };
        mixedStores.blocks[2].transferIndex = 4;
        const DataFlowResult mixedCoverage = AnalyzeDataFlow(
            mixedStores, {}, {}, true, Arch::X86, DecompileABI::X86Cdecl);
        CHECK(mixedCoverage.ok && mixedCoverage.args.empty());
    }

    // Reaching definitions use an edge worklist rather than a fixed 16-pass
    // sweep. The block vector is intentionally reverse-topological after the
    // entry, so the constant needs more than sixteen old-style global rounds.
    {
        constexpr int kBlocks = 26;
        ControlFlowGraph graph;
        graph.roots = { 0x6000 };
        graph.blocks.resize(kBlocks);
        graph.blocks[0].start = 0x6000;
        graph.blocks[0].insns = {
            mk(0x6000, 5, "mov", "eax, 7"),
            mk(0x6005, 2, "jmp", "0x6190", true, false, 0x6190),
        };
        graph.blocks[0].transferIndex = 1;
        graph.blocks[0].succ = { kBlocks - 1 };
        for (int block = kBlocks - 1; block > 1; --block) {
            const uint64_t address = 0x6000 + static_cast<uint64_t>(block) * 0x10;
            const uint64_t next = 0x6000 + static_cast<uint64_t>(block - 1) * 0x10;
            graph.blocks[block].start = address;
            graph.blocks[block].insns = {
                mk(address, 1, "nop", ""),
                mk(address + 1, 2, "jmp", "", true, false, next),
            };
            graph.blocks[block].transferIndex = 1;
            graph.blocks[block].succ = { static_cast<size_t>(block - 1) };
        }
        graph.blocks[1].start = 0x6010;
        graph.blocks[1].insns = { mk(0x6010, 1, "ret", "", true, true) };
        graph.blocks[1].transferIndex = 0;
        graph.blocks[1].isReturn = true;

        const DataFlowResult result = AnalyzeDataFlow(
            graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(result.ok && result.retExpr.size() == kBlocks);
        CHECK(result.retExpr[1] == "7");
    }

    // Stack/memory widening also makes cyclic propagation terminate without a
    // round cap. The backedge changes RSP, RBP and unknown-memory generation.
    {
        ControlFlowGraph graph;
        graph.funcStart = 0x6200;
        graph.roots = { 0x6200 };
        graph.blocks.resize(4);
        graph.blocks[0].start = 0x6200;
        graph.blocks[0].insns = {
            mk(0x6200, 2, "jmp", "0x6210", true, false, 0x6210),
        };
        graph.blocks[0].transferIndex = 0;
        graph.blocks[0].succ = { 1 };
        graph.blocks[1].start = 0x6210;
        graph.blocks[1].insns = {
            mk(0x6210, 2, "test", "eax, eax"),
            mk(0x6212, 2, "je", "0x6230", true, false, 0x6230),
        };
        graph.blocks[1].transferIndex = 1;
        graph.blocks[1].succ = { 3, 2 };
        graph.blocks[2].start = 0x6220;
        graph.blocks[2].insns = {
            mk(0x6220, 4, "sub", "rsp, 8"),
            mk(0x6224, 3, "mov", "rbp, rsp"),
            mk(0x6227, 5, "mov", "qword ptr [rax], 1"),
            mk(0x622C, 2, "jmp", "0x6210", true, false, 0x6210),
        };
        graph.blocks[2].transferIndex = 3;
        graph.blocks[2].succ = { 1 };
        graph.blocks[3].start = 0x6230;
        graph.blocks[3].insns = { mk(0x6230, 1, "ret", "", true, true) };
        graph.blocks[3].transferIndex = 0;
        graph.blocks[3].isReturn = true;

        const DataFlowResult result = AnalyzeDataFlow(
            graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(result.ok && result.blockStmts.size() == 4 && result.termFlag.size() == 4);
    }

    // Reusing an accumulator for unrelated calls creates distinct local value
    // lifetimes. The earlier definition is closed before the later definition;
    // both observable stores must still consume their respective call result.
    {
        DecompileOptions opt; opt.target = {Arch::X64, DecompileABI::Win64}; opt.splitValueLifetimes = true;
        opt.foldTemps = false;
        opt.nameFor = [](uint64_t va) { return va == 0x100 ? "read_first" : "read_second"; };
        Instruction first = mk(0, 5, "call", "0x100"); first.flow = {FlowKind::DirectCall, true, 0x100};
        Instruction second = mk(9, 5, "call", "0x200"); second.flow = {FlowKind::DirectCall, true, 0x200};
        const auto text = decompile({first, mk(5, 4, "mov", "qword ptr [rbx], rax"), second,
            mk(14, 4, "mov", "qword ptr [rbx+8], rax"), mk(18, 1, "ret", "", true, true)}, opt);
        CHECK(has(text, "value_1_1 = read_first()"));
        CHECK(has(text, "= value_1_1;"));
        CHECK(has(text, "value_1 = read_second()"));
        CHECK(has(text, "= value_1;"));
    }

    // Opaque memory arithmetic gets generated instruction-local role names,
    // without claiming an application-specific field or losing the real writer.
    {
        auto memory = [](const char* base, uint16_t width, OperandAccess access) {
            TypedOperand operand; operand.kind = OperandKind::Memory;
            operand.baseRegister = base; operand.widthBits = width; operand.access = access;
            operand.displacementValid = true; return operand;
        };
        Instruction add = mk(0, 2, "add", "dword ptr [eax], edx");
        add.typedOperands = {memory("eax", 32, OperandAccess::ReadWrite), regOp("edx", 32, OperandAccess::Read)};
        ControlFlowGraph graph; graph.funcStart = 0; graph.blocks.emplace_back();
        graph.blocks[0].insns = {add, mk(2, 1, "ret", "", true, true)};
        graph.blocks[0].transferIndex = 1; graph.blocks[0].isReturn = true;
        DecompileOptions opt; opt.target = {Arch::X86, DecompileABI::X86Cdecl}; opt.splitValueLifetimes = true;
        const auto lifted = DecompileWithMap(graph, opt);
        const auto python = DecompileToPython(lifted);
        CHECK(has(python.text, "mem[write_address] += amount_to_add"));
        CHECK(has(python.text, "32-bit stored value; generated role names"));
        CHECK(!has(python.text, "zen") && !has(python.text, "charges"));
        CHECK(lifted.behaviors.empty()); // descriptive aliases are not authored field evidence
        bool mappedWriter = false;
        const auto pythonLines = [&]() {
            std::vector<std::string> lines; size_t begin = 0;
            while (begin < python.text.size()) {
                const auto end = python.text.find('\n', begin);
                lines.push_back(python.text.substr(begin, end == std::string::npos ? end : end - begin));
                if (end == std::string::npos) break;
                begin = end + 1;
            }
            return lines;
        }();
        for (size_t i = 0; i < pythonLines.size() && i < python.lineOrigins.size(); ++i)
            if (has(pythonLines[i], "mem[write_address] += amount_to_add")) {
                const auto& origin = python.lineOrigins[i];
                mappedWriter = origin.valid && origin.va == 0 && origin.granularity == SourceOriginGranularity::Instruction;
            }
        CHECK(mappedWriter);

        // Addition of a negative native immediate is subtraction, including
        // the generated amount role; polishing must not change the operation.
        graph.blocks[0].insns[0].typedOperands[1] = immOp(UINT32_MAX, 32, true);
        const auto negative = DecompileToPython(DecompileWithMap(graph, opt));
        CHECK(has(negative.text, "amount_to_subtract = 1"));
        CHECK(has(negative.text, "mem[write_address] -= amount_to_subtract"));
        opt.splitValueLifetimes = false;
        CHECK(has(DecompileWithMap(graph, opt).text, "-= 1;"));
        CHECK(!has(DecompileWithMap(graph, opt).text, "write_address"));
        opt.splitValueLifetimes = true;

        // Width/address and access evidence are required. Prefix effects stay
        // raw; a read-only check never becomes an apparent memory update.
        graph.blocks[0].insns[0] = add;
        graph.blocks[0].insns[0].prefixes = {InstructionPrefix::Lock};
        CHECK(!has(DecompileWithMap(graph, opt).text, "amount_to_add"));
        graph.blocks[0].insns[0] = add;
        graph.blocks[0].insns[0].typedOperands[0].segmentRegister = "fs";
        CHECK(!has(DecompileWithMap(graph, opt).text, "amount_to_add"));
        graph.blocks[0].insns[0] = add;
        graph.blocks[0].insns[0].typedOperands[0].widthBits = 0;
        CHECK(!has(DecompileWithMap(graph, opt).text, "amount_to_add"));
        graph.blocks[0].insns[0] = add;
        graph.blocks[0].insns[0].mnemonic = "cmp";
        graph.blocks[0].insns[0].typedOperands[0].access = OperandAccess::Read;
        CHECK(!has(DecompileWithMap(graph, opt).text, "amount_to_add"));

        // Existing analyst names remain authoritative, including names that
        // collide with generated roles. No metadata is persisted by naming.
        TypeRegistry types; TypeDefinition integer;
        integer.id = 1; integer.name = "counter32"; integer.sizeBytes = 4;
        TypeDefinition record; record.id = 2; record.name = "Record"; record.kind = TypeKind::Structure;
        record.sizeBytes = 4; record.fields = {{1, "count", 1, 0}};
        TypeDefinition pointer; pointer.id = 3; pointer.name = "RecordPtr"; pointer.kind = TypeKind::Pointer;
        pointer.sizeBytes = 4; pointer.targetType = 2;
        types.types = {integer, record, pointer};
        types.bindings = {{1, 0, TypeBindingKind::RegisterValue, "eax", 3, "record", 0, true}};
        opt.typeRegistry = &types; graph.blocks[0].insns[0] = add;
        const auto named = DecompileToPython(DecompileWithMap(graph, opt));
        CHECK(has(named.text, "record.count +=") && !has(named.text, "write_address"));
        types.bindings[0].location = "ebx"; types.bindings[0].name = "write_address";
        const auto collision = DecompileToPython(DecompileWithMap(graph, opt));
        CHECK(has(collision.text, "mem[write_address_2] += amount_to_add"));
    }

    // Authored object roots carry through same-width copies, fields and indexed
    // arrays, while overwrites and width mismatches retire the interpretation.
    {
        TypeRegistry types;
        TypeDefinition integer; integer.id = 1; integer.name = "count32"; integer.sizeBytes = 4;
        TypeDefinition array; array.id = 2; array.name = "charges"; array.kind = TypeKind::Array;
        array.sizeBytes = 8; array.targetType = 1; array.count = 2;
        TypeDefinition board; board.id = 3; board.name = "Board"; board.kind = TypeKind::Structure; board.sizeBytes = 0x220;
        board.fields = {{1, "current_player", 1, 0x128}, {2, "zen_charges", 2, 0x20c}};
        TypeDefinition pointer; pointer.id = 4; pointer.name = "BoardPtr"; pointer.kind = TypeKind::Pointer;
        pointer.sizeBytes = 4; pointer.targetType = 3;
        types.types = {integer, array, board, pointer};
        types.bindings = {{1, 0, TypeBindingKind::RegisterValue, "esi", 4, "board", 0, true}};
        CHECK(ValidateTypeRegistry(types));
        auto memory = [](const char* base, int64_t offset, uint16_t bits, OperandAccess access, const char* index = "") {
            TypedOperand op; op.kind = OperandKind::Memory; op.baseRegister = base; op.displacement = offset;
            op.displacementValid = true; op.widthBits = bits; op.access = access; op.indexRegister = index; op.scale = 4; return op;
        };
        Instruction player = mk(0, 4, "mov", "edx, dword ptr [esi+0x128]");
        player.typedOperands = {regOp("edx", 32, OperandAccess::Write), memory("esi", 0x128, 32, OperandAccess::Read)};
        Instruction set = mk(4, 4, "mov", "dword ptr [esi+edx*4+0x20c], 3");
        set.typedOperands = {memory("esi", 0x20c, 32, OperandAccess::Write, "edx"), immOp(3, 32)};
        ControlFlowGraph graph; graph.funcStart = 0; graph.blocks.emplace_back();
        graph.blocks[0].insns = {player, set, mk(8, 1, "ret", "", true, true)};
        graph.blocks[0].transferIndex = 2; graph.blocks[0].isReturn = true;
        DecompileOptions opt; opt.target = {Arch::X86, DecompileABI::X86Cdecl}; opt.typeRegistry = &types;
        const auto result = DecompileWithMap(graph, opt);
        CHECK(has(result.text, "board.zen_charges[board.current_player] = 3"));
        CHECK(result.behaviors.size() == 2);
        CHECK(result.behaviors.back().fieldId == 2 && result.behaviors.back().bindingId == 1);
        CHECK(result.behaviors.back().operation == BehaviorFieldOperation::Assign && result.behaviors.back().instructionVA == 4);
        const auto python = DecompileToPython(result);
        CHECK(has(python.text, "board.zen_charges[board.current_player] = 3"));
        CHECK(python.behaviors.size() == result.behaviors.size());

        // Native register width and flat addressing are part of object identity.
        // Address-size overrides and segment bases must not borrow pointer names.
        auto wideTypes = types; wideTypes.types[3].sizeBytes = 8; wideTypes.bindings[0].location = "rsi";
        auto wideGraph = graph; auto wideOpt = opt; wideOpt.typeRegistry = &wideTypes;
        wideOpt.target = {Arch::X64, DecompileABI::Win64};
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.empty()); // ESI is a truncated address
        wideGraph.blocks[0].insns[0].typedOperands[1].baseRegister = "rsi";
        wideGraph.blocks[0].insns[1].typedOperands[0].baseRegister = "rsi";
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.size() == 1); // EDX index still truncated
        wideGraph.blocks[0].insns[1].typedOperands[0].indexRegister = "rdx";
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.size() == 2);
        wideGraph.blocks[0].insns[1].typedOperands[0].segmentRegister = "gs";
        const auto segmented = DecompileWithMap(wideGraph, wideOpt);
        CHECK(segmented.behaviors.size() == 1 && !has(segmented.text, "board.zen_charges["));
        wideGraph.blocks[0].insns[1].typedOperands[0].segmentRegister.clear();
        wideTypes.bindings[0].kind = TypeBindingKind::Argument; wideTypes.bindings[0].location = "1";
        wideTypes.bindings[0].definitionValid = false;
        wideGraph.blocks[0].insns[0].typedOperands[1].baseRegister = "rcx";
        wideGraph.blocks[0].insns[1].typedOperands[0].baseRegister = "rcx";
        wideOpt.target.abi = DecompileABI::Unknown;
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.empty()); // arg1 does not imply Win64
        wideOpt.target.abi = DecompileABI::Win64;
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.size() == 2);
        TypeDefinition wideSignature; wideSignature.id = 5; wideSignature.name = "WideMethod";
        wideSignature.kind = TypeKind::Function; wideSignature.sizeBytes = 0;
        wideSignature.callingConvention = "unsupported_abi"; wideSignature.parameters = {{3, "self", 4, 0}};
        wideTypes.types.push_back(wideSignature);
        wideTypes.bindings = {{2, 0, TypeBindingKind::Signature, "signature", 5, "method", 0, false}};
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.empty());
        wideTypes.types.back().callingConvention = "win64";
        CHECK(DecompileWithMap(wideGraph, wideOpt).behaviors.size() == 2);
        wideTypes.types.pop_back();

        // Authored names and generated independent lifetimes never alias.
        wideTypes.bindings[0] = {1, 0, TypeBindingKind::RegisterValue, "rbx", 4, "v1_1", 0, true};
        Instruction firstCall = mk(0, 5, "call", "0x100"); firstCall.flow = {FlowKind::DirectCall, true, 0x100};
        Instruction nextCall = mk(9, 5, "call", "0x200"); nextCall.flow = {FlowKind::DirectCall, true, 0x200};
        wideGraph.blocks[0].insns = {firstCall, mk(5, 4, "mov", "dword ptr [rbx+0x128], eax"), nextCall,
            mk(14, 4, "mov", "dword ptr [rbx+0x128], eax"), mk(18, 1, "ret", "", true, true)};
        wideGraph.blocks[0].transferIndex = 4; wideOpt.splitValueLifetimes = true; wideOpt.foldTemps = false;
        wideOpt.nameFor = [](uint64_t va) { return va == 0x100 ? "read_first" : "read_second"; };
        const auto collision = DecompileWithMap(wideGraph, wideOpt);
        CHECK(has(collision.text, "v1_1.current_player") && has(collision.text, "value_1_2 = read_first()"));
        CHECK(!has(collision.text, "v1_1 = read_first()"));
        wideTypes.bindings[0].name = "v1";
        const auto baseCollision = DecompileWithMap(wideGraph, wideOpt);
        CHECK(has(baseCollision.text, "v1.current_player") && !has(baseCollision.text, "v1 = read_"));

        types.types[3].sizeBytes = 8;
        CHECK(DecompileWithMap(graph, opt).behaviors.empty());
        types.types[3].sizeBytes = 4;
        auto conflicting = types;
        conflicting.bindings.push_back({2, 0, TypeBindingKind::RegisterValue, "rsi", 4, "other_board", 0, true});
        CHECK(!ValidateTypeRegistry(conflicting));
        conflicting = types;
        conflicting.bindings.push_back({2, 0, TypeBindingKind::RegisterValue, "edi", 4, "board", 0, true});
        CHECK(!ValidateTypeRegistry(conflicting));
        conflicting = types;
        conflicting.bindings = {{1, 0, TypeBindingKind::Argument, "01", 4, "first", 0, false},
            {2, 0, TypeBindingKind::Argument, "1", 4, "second", 0, false}};
        CHECK(!ValidateTypeRegistry(conflicting));
        conflicting.bindings = {{1, 0, TypeBindingKind::StackLocal, "ebp:-0", 1, "first", 0, false},
            {2, 0, TypeBindingKind::StackLocal, "rbp:0", 1, "second", 0, false}};
        CHECK(!ValidateTypeRegistry(conflicting));

        TypeDefinition mode; mode.id = 6; mode.name = "BallMode"; mode.kind = TypeKind::Enum;
        mode.sizeBytes = 4; mode.enumValues = {{"Normal", 0}, {"Zen", 1}};
        types.types.push_back(mode); types.types[2].fields.push_back({5, "ball_mode", 6, 0x12c});
        Instruction modeSet = mk(4, 4, "mov", "dword ptr [esi+0x12c], 1");
        modeSet.typedOperands = {memory("esi", 0x12c, 32, OperandAccess::Write), immOp(1, 32)};
        graph.blocks[0].insns[1] = modeSet;
        const auto namedEnum = DecompileWithMap(graph, opt);
        CHECK(has(namedEnum.text, "board.ball_mode = BallMode.Zen"));
        CHECK(has(DecompileToPython(namedEnum).text, "board.ball_mode = BallMode.Zen"));
        graph.blocks[0].insns[1].mnemonic = "shl";
        graph.blocks[0].insns[1].typedOperands[0].access = OperandAccess::ReadWrite;
        const auto shiftedEnum = DecompileWithMap(graph, opt);
        CHECK(has(shiftedEnum.text, "<< 1") && !has(shiftedEnum.text, "board.ball_mode = BallMode.Zen"));
        CHECK(has(DecompileToPython(shiftedEnum).text, "<< 1"));
        graph.blocks[0].insns[1].mnemonic = "add";
        const auto increasedEnum = DecompileWithMap(graph, opt);
        CHECK(increasedEnum.behaviors.back().operation == BehaviorFieldOperation::Increase && increasedEnum.behaviors.back().value == "1");
        graph.blocks[0].insns[1] = modeSet;
        types.types[2].fields.back().name = "class";
        const auto keyword = DecompileToPython(DecompileWithMap(graph, opt));
        CHECK(!has(keyword.text, "board.class") && !has(keyword.text, "class ="));
        types.types[2].fields.back().name = "ball_mode";
        types.bindings[0].name = "lambda";
        CHECK(!has(DecompileToPython(DecompileWithMap(graph, opt)).text, "lambda."));
        types.bindings[0].name = "board";
        graph.blocks[0].insns[1] = set;
        graph.blocks[0].insns[1].typedOperands[0].widthBits = 16;
        CHECK(!has(DecompileWithMap(graph, opt).text, "board.zen_charges["));
        graph.blocks[0].insns[1] = set;
        Instruction replace = mk(2, 2, "mov", "esi, edi");
        replace.typedOperands = {regOp("esi", 32, OperandAccess::Write), regOp("edi", 32, OperandAccess::Read)};
        graph.blocks[0].insns.insert(graph.blocks[0].insns.begin() + 1, replace);
        graph.blocks[0].transferIndex = 3;
        CHECK(!has(DecompileWithMap(graph, opt).text, "board.zen_charges["));

        // A typed callee signature is authority for thiscall ECX plus stack args;
        // the current function's own calling convention is not callee evidence.
        TypeDefinition signature; signature.id = 5; signature.name = "SetCharges"; signature.kind = TypeKind::Function;
        signature.sizeBytes = 0; signature.callingConvention = "thiscall";
        signature.parameters = {{3, "self", 4, 0}, {4, "count", 1, 0}};
        types.types.push_back(signature);
        types.bindings.push_back({2, 0x100, TypeBindingKind::Signature, "signature", 5, "set_charges", 0, false});
        Instruction copy = mk(0, 2, "mov", "ecx, esi");
        copy.typedOperands = {regOp("ecx", 32, OperandAccess::Write), regOp("esi", 32, OperandAccess::Read)};
        Instruction push = mk(2, 2, "push", "3"); push.typedOperands = {immOp(3, 32)};
        Instruction call = mk(4, 5, "call", "0x100"); call.flow = {FlowKind::DirectCall, true, 0x100};
        opt.nameFor = [](uint64_t) { return "set_charges"; };
        graph.blocks[0].insns = {copy, push, call, mk(9, 1, "ret", "", true, true)}; graph.blocks[0].transferIndex = 3;
        CHECK(has(DecompileWithMap(graph, opt).text, "set_charges(board, 3)"));
        graph.funcStart = 0x100; graph.blocks[0].insns = {player, mk(4, 1, "ret", "", true, true)};
        graph.blocks[0].insns[0].typedOperands[1].baseRegister = "ecx"; graph.blocks[0].transferIndex = 1;
        const auto method = DecompileWithMap(graph, opt);
        CHECK(has(DecompileToPython(method).text, "(self, count)"));
        CHECK(method.behaviors.size() == 1 && method.behaviors[0].subject == "self.current_player");

        // Identical offsets on another register, a scalar value used as a pointer,
        // and a signature-free call must not borrow a named object's identity.
        types.bindings[0].typeId = 1;
        graph.funcStart = 0; graph.blocks[0].insns = {player, set, mk(8, 1, "ret", "", true, true)}; graph.blocks[0].transferIndex = 2;
        CHECK(DecompileWithMap(graph, opt).behaviors.empty());
    }

    // Exact imported API contracts recover all six parameters, retain real
    // buffer stores, and use local role names without rewriting authored types.
    {
        const auto mem = [](const char* base, int64_t offset, uint16_t bits, OperandAccess access) {
            TypedOperand p; p.kind = OperandKind::Memory; p.baseRegister = base; p.displacement = offset;
            p.displacementValid = true; p.widthBits = bits; p.access = access; return p;
        };
        const auto ins = [](uint64_t va, const char* mnemonic, std::vector<TypedOperand> operands) {
            Instruction in = mk(va, 1, mnemonic, ""); in.typedOperands = std::move(operands); return in;
        };
        const auto W = OperandAccess::Write, R = OperandAccess::Read, RW = OperandAccess::ReadWrite;
        Instruction api = ins(8, "call", {mem("", 0x8000, 64, R)}); api.flow.kind = FlowKind::IndirectCall;
        DecompileOptions options; options.target = {Arch::X64, DecompileABI::Win64}; options.splitValueLifetimes = true;
        options.callContractFor = [](const Instruction& in) -> std::optional<DecompileCallContract> {
            if (in.mnemonic != "call" || in.typedOperands.size() != 1 || in.typedOperands[0].kind != OperandKind::Memory || in.typedOperands[0].displacement != 0x8000) return {};
            auto contract = DecompileCallContract{"RegSetValueExW", {{"registry_key",64},{"setting_name",64},{"reserved",32},
                {"value_type",32},{"value_data_address",64},{"value_size",32}}, "status",32};
            contract.parameters[4].pointee = DecompileCallPointee{"value_to_write",32,DecompilePointeeAccess::Input,{{3,4},{5,4}}};
            return contract;
        };
        ControlFlowGraph graph; graph.funcStart = 0; graph.blocks.emplace_back(); graph.blocks[0].start = 0;
        const auto base = std::vector<Instruction>{
            ins(0, "mov", {mem("rsp",0x18,32,W),regOp("r8d",32,R)}),
            ins(1, "sub", {regOp("rsp",64,RW),immOp(0x38,8)}),
            ins(2, "mov", {regOp("rcx",64,W),mem("rcx",0,64,R)}),
            ins(3, "mov", {regOp("r9d",32,W),immOp(4,32)}),
            ins(4, "mov", {mem("rsp",0x28,32,W),regOp("r9d",32,R)}),
            ins(5, "xor", {regOp("r8d",32,RW),regOp("r8d",32,R)}),
            ins(6, "lea", {regOp("rax",64,W),mem("rsp",0x50,64,OperandAccess::None)}),
            ins(7, "mov", {mem("rsp",0x20,64,W),regOp("rax",64,R)}), api,
            ins(9, "add", {regOp("rsp",64,RW),immOp(0x38,8)}),mk(10,1,"ret","",true,true)};
        const auto run = [&](const std::vector<Instruction>& body) {
            graph.blocks[0].insns = body; graph.blocks[0].transferIndex = body.size() - 1; graph.blocks[0].isReturn = true;
            return DecompileWithMap(graph, options);
        };
        auto result = run(base); auto python = DecompileToPython(result);
        CHECK(has(python.text, "RegSetValueExW(registry_key_2, setting_name_2, reserved, value_type, value_data_address_2, value_size_2)"));
        CHECK(has(python.text, "(registry_key_address, setting_name, value_to_write)"));
        CHECK(has(python.text, "registry_key = mem[registry_key_address]"));
        CHECK(has(python.text, "value_type = 4") && has(python.text, "value_size = 4"));
        CHECK(has(python.text, "stack_pointer = stack_pointer - 0x38") &&
              has(python.text, "stack_pointer = stack_pointer + 0x38"));
        CHECK(has(python.text, "write_u32(stack_pointer + 0x18,") && has(python.text, "u32(value_to_write)"));
        CHECK(has(python.text, "status = RegSetValueExW(") && has(python.text, "return status"));
        CHECK(!has(python.text, "SingleClick") && !has(python.text, "Zen"));
        bool mappedApi = false;
        size_t begin = 0, line = 0;
        while (begin < python.text.size()) {
            const auto end = python.text.find('\n', begin); const auto text = python.text.substr(begin, end - begin);
            if (text.find("setting_name =") != std::string::npos || text.find("status = RegSetValueExW(") != std::string::npos) {
                CHECK(line < python.lineOrigins.size() && python.lineOrigins[line].valid && python.lineOrigins[line].va == 8); mappedApi = true;
            }
            if (end == std::string::npos) break; begin = end + 1; ++line;
        }
        CHECK(mappedApi && python.lineVA.size() == python.lineOrigins.size());
        TypeRegistry emptyRegistry; options.typeRegistry = &emptyRegistry;
        python = DecompileToPython(run(base));
        CHECK(has(python.text,"(registry_key_address, setting_name, value_to_write)") && !has(python.text,"(a1, a2"));
        TypeRegistry authored;
        TypeDefinition scalar; scalar.id = 1; scalar.name = "Word"; scalar.kind = TypeKind::Integer; scalar.sizeBytes = 8;
        TypeDefinition signature; signature.id = 2; signature.name = "Writer"; signature.kind = TypeKind::Function;
        signature.sizeBytes = 0; signature.callingConvention = "win64"; signature.returnType = 1;
        signature.parameters = {{1,"a1",1,0},{2,"setting_name",1,0},{3,"status",1,0}};
        authored.types = {scalar, signature}; authored.bindings = {{1,0,TypeBindingKind::Signature,"signature",2,"writer",0,false}};
        CHECK(ValidateTypeRegistry(authored));
        options.typeRegistry = &authored; python = DecompileToPython(run(base));
        CHECK(has(python.text,"(a1, setting_name, status)") && has(python.text,"setting_name_2 = setting_name"));
        CHECK(has(python.text,"status_2 = RegSetValueExW("));
        options.typeRegistry = nullptr;
        // Known arity keeps later arguments visible when an earlier one was
        // clobbered. A 32-bit stack write cannot supply a 64-bit pointer.
        auto altered = base;
        auto interior = base; interior.erase(interior.begin());
        auto interiorPython = DecompileToPython(run(interior)).text;
        CHECK(has(interiorPython,"(registry_key_address, setting_name)") && !has(interiorPython,"value_to_write"));
        interior[4] = ins(5,"xor",{regOp("r8b",8,RW),regOp("r8b",8,R)});
        CHECK(has(DecompileToPython(run(interior)).text,"argument_r8"));
        for (const size_t slot : {size_t(3),size_t(4)}) {
            altered = base;
            if (slot == 3) altered[slot] = ins(3,"mov",{regOp("r9d",32,W),immOp(1,32)});
            else altered[slot] = ins(4,"mov",{mem("rsp",0x28,32,W),immOp(8,32)});
            CHECK(!has(DecompileToPython(run(altered)).text,"value_to_write"));
        }
        altered = base;
        altered[2] = ins(2, "mov", {regOp("dl",8,W),immOp(3,8)});
        python = DecompileToPython(run(altered)); CHECK(has(python.text, "setting_name = unknown_argument(\"setting_name\")"));
        CHECK(has(python.text, "value_type = 4") && has(python.text, "value_size = 4"));
        altered = base; altered[7] = ins(7,"mov",{mem("rsp",0x20,32,W),regOp("eax",32,R)});
        CHECK(has(DecompileToPython(run(altered)).text,"value_data_address = unknown_argument(\"value_data_address\")"));
        altered = base; altered[4] = ins(4,"mov",{mem("rsp",0x28,32,W),regOp("edx",32,R)});
        CHECK(has(DecompileToPython(run(altered)).text,"value_size = u32(argument_rdx)"));
        for (const uint16_t width : {uint16_t(8),uint16_t(16)}) {
            auto body = base; body[0] = ins(0,"mov",{mem("rsp",0x18,width,W),regOp(width == 8 ? "r8b" : "r8w",width,R)});
            body.insert(body.begin() + 1, ins(80,"mov",{regOp("r10d",32,W),mem("rsp",0x18,width,R)}));
            body.insert(body.begin() + 2, ins(81,"mov",{mem("rbx",0,32,W),regOp("r10d",32,R)}));
            python = DecompileToPython(run(body));
            CHECK(has(python.text,("u" + std::to_string(width) + "(argument_r8)").c_str()));
        }
        const auto overwritten = [&](Instruction change) {
            auto body = base; body.insert(body.begin() + 8, change); return DecompileToPython(run(body)).text;
        };
        CHECK(has(overwritten(ins(77,"mov",{mem("rsp",0x22,16,W),immOp(0,16)})),"value_data_address = unknown_argument(\"value_data_address\")"));
        CHECK(has(overwritten(ins(77,"sub",{regOp("rsp",64,RW),immOp(0x10,8)})),"value_data_address = unknown_argument(\"value_data_address\")"));
        CHECK(has(overwritten(ins(77,"xchg",{regOp("rsp",64,RW),regOp("r11",64,RW)})),"value_data_address = unknown_argument(\"value_data_address\")"));
        CHECK(has(overwritten(ins(77,"mov",{mem("rbp",0x20,64,W),regOp("rbx",64,R)})),"value_data_address = unknown_argument(\"value_data_address\")"));
        const auto stackRmw = overwritten(ins(77,"inc",{mem("rsp",0x28,32,RW)}));
        CHECK(has(stackRmw,"inc") && has(stackRmw,"value_size = unknown_argument(\"value_size\")"));
        Instruction opaque = mk(77,1,"call","0x9000"); opaque.flow = {FlowKind::DirectCall,true,0x9000};
        CHECK(has(overwritten(opaque),"value_data_address = unknown_argument(\"value_data_address\")"));
        altered = base; altered.insert(altered.begin() + 9, ins(88,"mov",{mem("rbx",0,64,W),regOp("rax",64,R)}));
        CHECK(has(DecompileToPython(run(altered)).text,"unknown_upper_bits(status, 32, 64)"));
        // A call can overwrite an escaped local; later reads must reload its
        // current bytes instead of printing the local's pre-call initializer.
        altered = base; altered.insert(altered.begin() + 9, ins(88,"mov",{regOp("eax",32,W),mem("rsp",0x28,32,R)}));
        CHECK(has(DecompileToPython(run(altered)).text,"read_u32(stack_pointer + 0x28)"));
        altered.insert(altered.begin() + 10, ins(89,"mov",{mem("rsp",0x28,32,W),immOp(0,32)}));
        altered.insert(altered.begin() + 11, ins(90,"mov",{mem("rbx",0,32,W),regOp("eax",32,R)}));
        python = DecompileToPython(run(altered));
        const auto reload = python.text.find("read_u32(stack_pointer + 0x28)");
        const auto overwrittenStack = python.text.find("write_u32(stack_pointer + 0x28",reload);
        CHECK(reload != std::string::npos && overwrittenStack != std::string::npos && reload < overwrittenStack);
        CHECK(python.text.find("read_u32(stack_pointer + 0x28)",reload + 1) == std::string::npos);
        // Later external names reserve their identity before dry-pass role
        // allocation, and an unrelated call does not inherit the status role.
        options.nameFor = [](uint64_t va) { return va == 0x9000 ? "status" : "sample"; };
        altered = base; opaque.address = 90; altered.insert(altered.begin() + 9, opaque);
        python = DecompileToPython(run(altered));
        CHECK(has(python.text,"status_2 = RegSetValueExW(") || has(python.text,"RegSetValueExW(registry_key"));
        CHECK(has(python.text,"status()") && !has(python.text,"status_2 = status()"));
        // Differing 32-bit API results meet in physical RAX storage. Neither
        // branch may invent the unknown upper half before a 64-bit use.
        options.nameFor = {};
        ControlFlowGraph joined; joined.funcStart = 0; joined.blocks.resize(4);
        joined.blocks[0].insns = {mk(0,1,"test","ecx, ecx"),mk(1,1,"jz","0x14",true,false,20)};
        joined.blocks[0].transferIndex = 1; joined.blocks[0].succ = {1,2};
        joined.blocks[0].end = 10;
        for (size_t i = 1; i <= 2; ++i) {
            auto branchApi = api; branchApi.address = i * 10;
            auto& block = joined.blocks[i]; block.start = i * 10; block.insns = {branchApi,mk(i*10+1,1,"jmp","0x1e",true,false,30)};
            block.transferIndex = 1; block.isUncond = true; block.succ = {3};
        }
        joined.blocks[3].start = 30; joined.blocks[3].insns = {ins(30,"mov",{mem("rbx",0,64,W),regOp("rax",64,R)}),mk(31,1,"ret","",true,true)};
        joined.blocks[3].transferIndex = 1; joined.blocks[3].isReturn = true;
        python = DecompileToPython(DecompileWithMap(joined, options));
        CHECK(has(python.text,"unknown_upper_bits(status, 32, 64)") && has(python.text,"unknown_upper_bits(status_2, 32, 64)"));
        if (g_fail) std::printf("--- joined API result widths ---\n%s\n", python.text.c_str());
        // Disabling contracts leaves the existing heuristic path intact.
        options.callContractFor = {}; python = DecompileToPython(run(base));
        CHECK(!has(python.text,"Documented API argument roles") && !has(python.text,"setting_name ="));
        options.nameFor = [](uint64_t va) { return va == 0x9000 ? "v1" : "sample"; };
        python = DecompileToPython(run(altered));
        CHECK(has(python.text,"v1()") && !has(python.text,"value_1()"));
    }

    // Semantic names come from immutable values and canonical frame objects,
    // including a different API with a caller output pointer and local output.
    {
        const auto mem = [](const char* base, int64_t offset, uint16_t bits, OperandAccess access) {
            TypedOperand p; p.kind = OperandKind::Memory; p.baseRegister = base; p.displacement = offset;
            p.displacementValid = true; p.widthBits = bits; p.access = access; return p;
        };
        const auto ins = [](uint64_t va, const char* mnemonic, std::vector<TypedOperand> operands) {
            auto in = mk(va,1,mnemonic,""); in.typedOperands = std::move(operands); return in;
        };
        const auto R = OperandAccess::Read, W = OperandAccess::Write, RW = OperandAccess::ReadWrite;
        auto api = ins(9,"call",{mem("",0x8100,64,R)}); api.flow.kind = FlowKind::IndirectCall;
        DecompileOptions opt; opt.target = {Arch::X64,DecompileABI::Win64}; opt.splitValueLifetimes = true;
        auto contract = DecompileCallContract{"ReadFile",{{"file_handle",64},{"data_buffer",64},{"bytes_to_read",32},
            {"bytes_read_address",64},{"overlapped_address",64}},"read_result",32};
        contract.parameters[3].pointee = DecompileCallPointee{"bytes_read",32,DecompilePointeeAccess::Output,{}};
        opt.callContractFor = [&](const Instruction& in) -> std::optional<DecompileCallContract> { return InstructionIsCall(in) ? std::optional(contract) : std::nullopt; };
        const auto body = std::vector<Instruction>{
            ins(0,"mov",{regOp("rbx",64,W),regOp("r9",64,R)}),
            ins(1,"sub",{regOp("rsp",64,RW),immOp(0x38,8)}),
            ins(2,"mov",{regOp("rcx",64,W),mem("rcx",0,64,R)}),
            ins(3,"mov",{mem("rsp",0x28,32,W),immOp(0,32)}),
            ins(4,"lea",{regOp("r9",64,W),mem("rsp",0x28,64,OperandAccess::None)}),
            ins(5,"mov",{mem("rsp",0x20,64,W),immOp(0,64)}),api,
            ins(10,"mov",{regOp("edx",32,W),mem("rsp",0x28,32,R)}),
            ins(11,"mov",{mem("rbx",0,32,W),regOp("edx",32,R)}),
            ins(12,"add",{regOp("rsp",64,RW),immOp(0x38,8)}),mk(13,1,"ret","",true,true)};
        const auto run = [&](const std::vector<Instruction>& instructions) {
            ControlFlowGraph graph; graph.funcStart = 0; graph.blocks.emplace_back();
            graph.blocks[0].insns = instructions; graph.blocks[0].transferIndex = instructions.size()-1; graph.blocks[0].isReturn = true;
            return DecompileToPython(DecompileWithMap(graph,opt));
        };
        auto python = run(body);
        CHECK(has(python.text,"(file_handle_address, data_buffer, bytes_to_read, bytes_read_output_address)"));
        CHECK(has(python.text,"bytes_read = 0") && has(python.text,"read_u32(stack_pointer + 0x28)"));
        CHECK(!has(python.text,"argument_rcx") && !has(python.text,"local_0"));
        auto withPrologue = body;
        withPrologue.insert(withPrologue.begin(),ins(70,"push",{regOp("rbx",64,R)}));
        withPrologue.insert(withPrologue.end()-1,ins(71,"pop",{regOp("rbx",64,W)}));
        python = run(withPrologue);
        CHECK(has(python.text,"(file_handle_address, data_buffer, bytes_to_read, bytes_read_output_address)"));
        CHECK(has(python.text,"bytes_read = 0") && has(python.text,"overlapped_address = 0"));
        withPrologue[0] = ins(70,"push",{regOp("bx",16,R)});
        CHECK(!has(run(withPrologue).text,"bytes_read = 0"));
        // Conflicting documented consumers cannot promote their common input;
        // the two distinct call-site captures still receive their own roles.
        auto altered = body; altered.insert(altered.begin()+2,ins(80,"mov",{regOp("rdx",64,W),regOp("r8",64,R)}));
        python = run(altered); CHECK(has(python.text,"argument_r8"));
        // A different width, unsupported frame write or mismatched canonical
        // address must not identify the old initializer as this output object.
        for (auto change : std::vector<Instruction>{
            ins(80,"lea",{regOp("rsp",64,W),mem("rsp",8,64,OperandAccess::None)}),
            ins(80,"xor",{regOp("esp",32,RW),regOp("esp",32,R)}),
            ins(80,"mov",{regOp("sp",16,W),immOp(0,16)})}) {
            altered = body; altered.insert(altered.begin()+4,change); python = run(altered);
            CHECK(!has(python.text,"bytes_read = 0"));
        }
        altered = body; altered[3] = ins(3,"mov",{mem("rsp",0x28,16,W),immOp(0,16)});
        CHECK(!has(run(altered).text,"bytes_read = 0"));
        // Split incoming storage is materialized before operations that use
        // physical values directly, including partial writes and raw fallback.
        for (auto change : std::vector<Instruction>{
            ins(80,"add",{regOp("rcx",64,RW),immOp(1,8)}),
            ins(80,"inc",{regOp("rcx",64,RW)}),
            ins(80,"mov",{regOp("cl",8,W),immOp(1,8)}),
            ins(80,"xchg",{regOp("rcx",64,RW),regOp("r10",64,RW)})}) {
            altered = body; altered.insert(altered.begin(),change); python = run(altered);
            CHECK(has(python.text,"= argument_rcx"));
        }
        // Metadata errors disable only the unproved pointed scalar role.
        contract.parameters[3].pointee->conditions = {{99,0}};
        CHECK(!has(run(body).text,"bytes_read = 0"));
        contract.parameters[3].pointee->conditions.clear();
        contract.parameters[3].pointee->widthBits = 128;
        CHECK(!has(run(body).text,"bytes_read = 0"));
        if (g_fail) std::printf("--- semantic ReadFile names ---\n%s\n",run(body).text.c_str());
    }

    // Analyst-authored field identity can name an exact incoming setter value
    // even when there is no import contract or application-specific profile.
    {
        TypeDefinition integer; integer.id = 1; integer.name = "Index32"; integer.sizeBytes = 4;
        TypeDefinition object; object.id = 2; object.name = "Selection"; object.kind = TypeKind::Structure;
        object.sizeBytes = 16; object.fields = {{1,"selected_index",1,8}};
        TypeDefinition pointer; pointer.id = 3; pointer.name = "SelectionPtr"; pointer.kind = TypeKind::Pointer;
        pointer.sizeBytes = 8; pointer.targetType = 2;
        TypeRegistry types; types.types = {integer,object,pointer};
        types.bindings = {{1,0,TypeBindingKind::Argument,"1",3,"selection",0,false}};
        TypedOperand field; field.kind = OperandKind::Memory; field.baseRegister = "rcx";
        field.displacement = 8; field.displacementValid = true; field.widthBits = 32; field.access = OperandAccess::Write;
        auto store = mk(0,1,"mov",""); store.typedOperands = {field,regOp("edx",32,OperandAccess::Read)};
        ControlFlowGraph graph; graph.blocks.emplace_back(); graph.blocks[0].insns = {store,mk(1,1,"ret","",true,true)};
        graph.blocks[0].transferIndex = 1; graph.blocks[0].isReturn = true;
        DecompileOptions opt; opt.target = {Arch::X64,DecompileABI::Win64}; opt.typeRegistry = &types; opt.splitValueLifetimes = true;
        auto c = DecompileWithMap(graph,opt); auto python = DecompileToPython(c);
        CHECK(has(python.text,"(selection, selected_index)") && has(python.text,"selection.selected_index = u32(selected_index)"));
        CHECK(c.behaviors.size() == 1 && c.behaviors[0].value == "(uint32_t)(selected_index)" && c.behaviors[0].instructionValid && c.behaviors[0].instructionVA == 0);
        types.bindings.push_back({2,0,TypeBindingKind::Argument,"2",1,"chosen_value",0,false});
        python = DecompileToPython(DecompileWithMap(graph,opt));
        CHECK(has(python.text,"(selection, chosen_value)") && has(python.text,"selection.selected_index = chosen_value"));
    }

    // Substitution chains describe real final consumers, including a definition
    // at VA zero and the skipped RET transfer instruction as the return consumer.
    {
        const auto result = analyzeSubstitutions({mk(0, 1, "mov", "eax, 7"),
            mk(1, 1, "mov", "ebx, eax"), mk(2, 1, "mov", "eax, ebx"),
            mk(3, 1, "ret", "", true, true)});
        CHECK(result.ok && result.substitutions && !result.substitutions->truncated);
        CHECK(result.returnSubstitutions[0].roots.size() == 1);
        const auto events = reachableSubstitutions(result, result.returnSubstitutions[0]);
        size_t definitions = 0, uses = 0;
        bool zero = false, returnConsumer = false;
        for (const auto* event : events) {
            CHECK(event->widthBits == 32);
            if (event->kind == SubstitutionKind::Definition) {
                ++definitions; zero |= event->definitionValid && event->definitionVA == 0;
            } else {
                ++uses; CHECK(event->replacement == "7" && event->consumerValid);
                returnConsumer |= event->consumerVA == 3;
            }
        }
        CHECK(definitions == 3 && uses == 3 && zero && returnConsumer);
        CHECK(result.substitutions->events.size() == events.size());
    }
    {
        const auto result = analyzeSubstitutions({mk(0, 1, "mov", "rbx, rcx"),
            mk(1, 1, "mov", "rax, rbx"), mk(2, 1, "ret", "", true, true)});
        bool copy = false;
        for (const auto* event : reachableSubstitutions(result, result.returnSubstitutions[0]))
            copy |= event->kind == SubstitutionKind::Copy && event->replacement == "a1";
        CHECK(copy);
    }
    // Equal expressions at joins are not a unique definition. Forwarding through
    // multiple empty blocks must retain both alternatives after semantic convergence.
    {
        ControlFlowGraph graph; graph.blocks.resize(7);
        graph.blocks[0].succ = {1, 2};
        graph.blocks[1].insns = {mk(4, 1, "mov", "ecx, 7")}; graph.blocks[1].succ = {3};
        graph.blocks[2].insns = {mk(8, 1, "mov", "ecx, 7")}; graph.blocks[2].succ = {3};
        graph.blocks[3].succ = {4, 5}; graph.blocks[4].succ = {6}; graph.blocks[5].succ = {6};
        graph.blocks[6].insns = {mk(12, 1, "mov", "eax, ecx"), mk(13, 1, "ret", "", true, true)};
        graph.blocks[6].transferIndex = 1; graph.blocks[6].isReturn = true;
        const auto result = AnalyzeDataFlow(graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        bool alternative = false, first = false, second = false;
        for (const auto* event : reachableSubstitutions(result, result.returnSubstitutions[6])) {
            if (event->consumerValid && event->consumerVA == 12) {
                CHECK(event->parents.size() == 2 && !event->definitionValid);
                alternative = event->alternatives;
            }
            first |= event->kind == SubstitutionKind::Definition && event->definitionVA == 4;
            second |= event->kind == SubstitutionKind::Definition && event->definitionVA == 8;
        }
        CHECK(alternative && first && second && !result.substitutions->truncated);
    }
    // Store value, base and index substitutions are distinct, with access widths.
    {
        const auto result = analyzeSubstitutions({mk(0, 1, "mov", "rax, 100"),
            mk(1, 1, "mov", "ecx, 2"), mk(2, 1, "mov", "edx, 9"),
            mk(3, 1, "mov", "dword ptr [rax + rcx * 4], edx"), mk(4, 1, "ret", "", true, true)});
        size_t uses = 0, addressWidths = 0;
        for (const auto& statement : result.blockStmts[0]) if (statement.sourceVA == 3) {
            CHECK(statement.substitutions.roots.size() == 3);
            for (SubstitutionId id : statement.substitutions.roots) {
                const auto& event = result.substitutions->events[id - 1];
                CHECK(event.consumerValid && event.consumerVA == 3); ++uses;
                addressWidths += event.widthBits == 64;
            }
        }
        CHECK(uses == 3 && addressWidths == 2);
    }
    // Both register arguments and indirect call targets have real call consumers.
    {
        const auto result = analyzeSubstitutions({mk(0, 1, "mov", "ecx, 7"),
            mk(1, 1, "mov", "rax, 0x1234"), mk(2, 1, "call", "rax"),
            mk(3, 1, "ret", "", true, true)});
        size_t uses = 0;
        for (const auto& statement : result.blockStmts[0]) if (statement.sourceVA == 2)
            for (SubstitutionId id : statement.substitutions.roots) {
                CHECK(result.substitutions->events[id - 1].consumerVA == 2); ++uses;
            }
        CHECK(uses == 2);
        const auto pushed = analyzeSubstitutions({mk(0, 1, "mov", "eax, 7"),
            mk(1, 1, "push", "eax"), mk(2, 1, "call", "callee"),
            mk(3, 1, "ret", "", true, true)}, Arch::X86, DecompileABI::X86Cdecl);
        size_t pushedUses = 0;
        for (const auto& event : pushed.substitutions->events) if (event.consumerValid) {
            CHECK(event.consumerVA == 2 && event.widthBits == 32); ++pushedUses;
        }
        CHECK(pushedUses == 1);
    }
    // Carry retains the CMP's substitutions across INC, while ZF and opaque parity
    // conditions must not claim those discarded expressions as rendered evidence.
    {
        auto instructions = std::vector<Instruction>{mk(0, 1, "mov", "eax, 7"),
            mk(1, 1, "cmp", "eax, 3"), mk(2, 1, "inc", "ebx"), mk(3, 1, "jb", "target", true)};
        const auto carry = analyzeSubstitutions(instructions);
        CHECK(carry.termSubstitutions[0].roots.size() == 1);
        if (!carry.termSubstitutions[0].roots.empty())
            CHECK(carry.substitutions->events[carry.termSubstitutions[0].roots[0] - 1].consumerVA == 1);
        instructions.back().mnemonic = "je";
        CHECK(analyzeSubstitutions(instructions).termSubstitutions[0].roots.empty());
        instructions.back().mnemonic = "jp";
        CHECK(analyzeSubstitutions(instructions).termSubstitutions[0].roots.empty());
        const auto conditional = analyzeSubstitutions({mk(0, 1, "mov", "eax, 7"),
            mk(1, 1, "cmp", "eax, 3"), mk(2, 1, "mov", "edx, 9"),
            mk(3, 1, "cmove", "eax, edx"), mk(4, 1, "ret", "", true, true)});
        bool combined = false;
        for (const auto& statement : conditional.blockStmts[0]) if (statement.sourceVA == 3) {
            combined = statement.substitutions.roots.size() == 3;
            CHECK(statement.conditionalSubstitutions);
            if (statement.conditionalSubstitutions) {
                const auto& parts = *statement.conditionalSubstitutions;
                CHECK(parts.condition.roots.size() == 1 && parts.body.roots.size() == 2);
                if (!parts.condition.roots.empty())
                    CHECK(conditional.substitutions->events[parts.condition.roots[0] - 1].consumerVA == 1);
                if (!parts.body.roots.empty())
                    CHECK(conditional.substitutions->events[parts.body.roots[0] - 1].consumerVA == 3);
            }
        }
        CHECK(combined);
    }
    // Raw stack-mutation liveness reads and unchanged names are not substitutions.
    {
        const auto raw = analyzeSubstitutions({mk(0, 1, "mov", "rsp, 7"),
            mk(1, 1, "pop", "rax"), mk(2, 1, "ret", "", true, true)});
        CHECK(raw.substitutions->events.empty());
        const auto identity = analyzeSubstitutions({mk(0, 1, "mov", "rcx, rcx"),
            mk(1, 1, "mov", "rax, rcx"), mk(2, 1, "ret", "", true, true)});
        for (const auto& event : identity.substitutions->events) if (event.consumerValid)
            CHECK(event.consumerVA == 2);
    }
    // Replacements select the consumed bit slice. A 32-bit write zero-extends,
    // while a wider stack load and overlapping stores cannot invent unknown bits.
    {
        const auto low32 = analyzeSubstitutions({mk(0, 1, "mov", "rax, 0x100000001"),
            mk(1, 1, "mov", "ebx, eax"), mk(2, 1, "mov", "eax, ebx"), mk(3, 1, "ret", "", true, true)});
        CHECK(low32.retExpr[0] == "(uint32_t)(0x100000001)");
        bool narrowed = false;
        for (const auto& event : low32.substitutions->events) if (event.consumerValid && event.consumerVA == 1) {
            CHECK(event.replacement == "(uint32_t)(0x100000001)" && event.widthBits == 32);
            CHECK(event.before.find("uint32_t") != std::string::npos); narrowed = true;
        }
        CHECK(narrowed);
        const auto high8 = analyzeSubstitutions({mk(0, 1, "mov", "eax, 0x1234"),
            mk(1, 1, "movzx", "eax, ah"), mk(2, 1, "ret", "", true, true)});
        bool highByte = false;
        for (const auto& event : high8.substitutions->events) if (event.consumerValid && event.consumerVA == 1) {
            CHECK(event.replacement == "(uint8_t)((0x1234) >> 8)" && event.widthBits == 8);
            CHECK(event.before.find(">> 8") != std::string::npos); highByte = true;
        }
        CHECK(highByte);
        const auto zeroExtended = analyzeSubstitutions({mk(0, 1, "mov", "eax, -1"),
            mk(1, 1, "mov", "rbx, rax"), mk(2, 1, "mov", "rax, rbx"), mk(3, 1, "ret", "", true, true)});
        CHECK(zeroExtended.retExpr[0] == "0xFFFFFFFF");
        const auto stackNarrow = analyzeSubstitutions({mk(0, 1, "mov", "rcx, 0x100000001"),
            mk(1, 1, "mov", "qword ptr [rbp - 8], rcx"), mk(2, 1, "mov", "eax, dword ptr [rbp - 8]"),
            mk(3, 1, "ret", "", true, true)});
        CHECK(stackNarrow.retExpr[0].find("(uint32_t)(local_") == 0); // distinct-width memory fact stays unknown
        for (const auto& instructions : std::vector<std::vector<Instruction>>{
            {mk(0, 1, "mov", "dword ptr [rbp - 8], 1"), mk(1, 1, "mov", "rax, qword ptr [rbp - 8]"), mk(2, 1, "ret", "", true, true)},
            {mk(0, 1, "mov", "qword ptr [rbp - 8], 0x1111"), mk(1, 1, "mov", "byte ptr [rbp - 7], 0x22"),
             mk(2, 1, "mov", "rax, qword ptr [rbp - 8]"), mk(3, 1, "ret", "", true, true)},
            {mk(0, 1, "mov", "dword ptr [rbp - 8], 1"), mk(1, 1, "mov", "rax, qword ptr [rbp - 8]"),
             mk(2, 1, "mov", "qword ptr [rbp - 8], 9"), mk(3, 1, "ret", "", true, true)}}) {
            const auto result = analyzeSubstitutions(instructions);
            CHECK(result.retExpr[0].find("local_") == 0 || result.retExpr[0].find('v') == 0);
            for (const auto& event : result.substitutions->events)
                CHECK(!(event.consumerValid && event.kind == SubstitutionKind::Constant && event.replacement == "1"));
        }
        const auto address32 = analyzeSubstitutions({mk(0, 1, "mov", "rax, 0x100000001"),
            mk(1, 1, "lea", "rbx, [eax + 4]"), mk(2, 1, "mov", "rax, rbx"), mk(3, 1, "ret", "", true, true)});
        CHECK(address32.retExpr[0].find("(uint32_t)(0x100000001) + 4") != std::string::npos);
        const auto wrappedAddress = analyzeSubstitutions({mk(0, 1, "mov", "rax, 0xFFFFFFFF"),
            mk(1, 1, "lea", "rbx, [eax + 4]"), mk(2, 1, "mov", "rax, rbx"), mk(3, 1, "ret", "", true, true)});
        CHECK(wrappedAddress.retExpr[0].find("(uint32_t)((uint32_t)(0xFFFFFFFF) + 4)") != std::string::npos);
        const auto divide = analyzeSubstitutions({mk(0, 1, "mov", "ebx, 0x200"),
            mk(1, 1, "mov", "eax, 0x10"), mk(2, 1, "div", "bh"),
            mk(3, 1, "movzx", "eax, al"), mk(4, 1, "ret", "", true, true)});
        size_t snapshots = 0;
        for (const auto& statement : divide.blockStmts[0]) {
            if (statement.text.find("local_div_") != 0) continue;
            ++snapshots;
            CHECK(statement.substitutions.roots.size() == 1);
            if (!statement.substitutions.roots.empty()) {
                const auto& event = divide.substitutions->events[statement.substitutions.roots[0] - 1];
                const char* expected = statement.text.find("local_div_src_") == 0 ? "(uint8_t)((0x200) >> 8)" :
                    statement.text.find("local_div_hi_") == 0 ? "(uint8_t)((0x10) >> 8)" : "(uint8_t)(0x10)";
                CHECK(event.replacement == expected && event.widthBits == 8);
            }
        }
        CHECK(snapshots == 3);
    }

    // A bounded join must say partial, never claim its retained first source unique.
    {
        ControlFlowGraph graph; graph.blocks.resize(kSubstitutionParentLimit + 3);
        const size_t last = graph.blocks.size() - 1;
        for (size_t i = 1; i < last; ++i) {
            graph.blocks[0].succ.push_back(i);
            graph.blocks[i].insns = {mk(i, 1, "mov", "eax, 7")}; graph.blocks[i].succ = {last};
        }
        graph.blocks[last].insns = {mk(1000, 1, "ret", "", true, true)};
        graph.blocks[last].isReturn = true; graph.blocks[last].transferIndex = 0;
        const auto result = AnalyzeDataFlow(graph, {}, {}, true, Arch::X64, DecompileABI::Win64);
        CHECK(result.substitutions->truncated && result.returnSubstitutions[last].truncated);
        CHECK(result.returnSubstitutions[last].roots.size() == 1);
        if (!result.returnSubstitutions[last].roots.empty()) {
            const auto& event = result.substitutions->events[result.returnSubstitutions[last].roots[0] - 1];
            CHECK(event.alternatives && event.truncated && !event.definitionValid);
            CHECK(event.parents.size() == kSubstitutionParentLimit);
        }
        const std::string operand = "rax, " + std::string(kSubstitutionTextLimit + 1, 'q');
        const auto clipped = analyzeSubstitutions({mk(0, 1, "mov", operand.c_str()), mk(1, 1, "ret", "", true, true)});
        CHECK(clipped.substitutions->truncated);
        for (const auto& event : clipped.substitutions->events) CHECK(event.replacement.size() <= kSubstitutionTextLimit);
    }

    if (g_fail) { std::printf("\n%d CHECK(s) FAILED\n", g_fail); return 1; }
    std::printf("dataflow_decomp_test: all checks passed\n");
    return 0;
}
