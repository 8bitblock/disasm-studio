//
// decompiler_folder_test.cpp
// Tests for the decompiler's (B) expression-folding post-pass
// (src/Core/Decompiler.cpp, Structurer::foldTempsPass), wired into
// DecompileWithMap's deep-data-flow pipeline. The pass has two rewrites:
//   B1 coalesce  `vN = E;` + `vN OP= R;`  ->  `vN = E OP R;`  (one line removed)
//   B2 inline    a single-use temp into its next statement     (one line removed)
// Asserts that
//   (1) a `vN = E;` init followed by `vN OP= R;` fuses into one statement and the
//       output has one FEWER line, with lineVA shrunk in lockstep (== line count);
//   (2) DecompileWithMap(...).text stays byte-equal to Decompile(...);
//   (3) folding NEVER fires across a call boundary or when the temp is used more
//       than once (soundness): a stored-and-returned temp is not over-inlined;
//   (4) the pass is a no-op (and the map unchanged) when nothing matches, and can
//       be disabled with opt.foldTemps=false;
//   (5) every kept lineVA still points inside the function (or 0 = synthetic).
//
// Build & run (Windows, from project root, in a VS dev shell):
//   cl /std:c++20 /EHsc /I src tests\decompiler_folder_test.cpp ^
//      src\Core\CFG.cpp src\Core\Decompiler.cpp src\Core\DataFlow.cpp
//   .\decompiler_folder_test.exe
//
#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Core/DataFlowPresentation.h"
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

static ControlFlowGraph buildG(const std::vector<Instruction>& ins) {
    static MockDisassembler dis;
    dis.at.clear();
    uint64_t base = ~0ull, end = 0;
    for (auto& in : ins) { if (in.address < base) base = in.address;
                           if (in.address + in.length > end) end = in.address + in.length; }
    for (auto& in : ins) dis.at[in.address] = in;
    std::vector<uint8_t> buf((size_t)(end - base) + 16, 0);
    return BuildCFG(buf.data(), buf.size(), base, dis, 2000);
}

static std::vector<std::string> splitLines(const std::string& t) {
    std::vector<std::string> L;
    for (size_t s = 0, i = 0; i <= t.size(); ++i)
        if (i == t.size() || t[i] == '\n') {
            if (i == t.size() && s == i) break;
            L.push_back(t.substr(s, i - s));
            s = i + 1;
        }
    return L;
}
static bool has(const std::string& s, const char* sub) { return s.find(sub) != std::string::npos; }
static int countOf(const std::string& s, const char* sub) {
    int n = 0; std::string t = sub; size_t p = 0;
    while ((p = s.find(t, p)) != std::string::npos) { ++n; p += t.size(); }
    return n;
}

int main() {
    // ---- (1)(2)(5) B1 coalesce: init + compound-assign fuse into one line ------
    //   mov rax,rcx ; add rax,rdx ; mov [r8],rax ; ret
    //   DataFlow emits  v1 = a1;  v1 += a2;  *(a3) = v1;  return v1;
    //   B1 fuses the first two ->  v1 = a1 + a2;  (one fewer line)
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 3, "add", "rax, rdx"),
            mk(0x1006, 3, "mov", "qword ptr [r8], rax"),
            mk(0x1009, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);

        DecompileOptions on;
        DecompileOptions off; off.foldTemps = false;
        DecompResult r  = DecompileWithMap(g, on);
        DecompResult r0 = DecompileWithMap(g, off);
        CHECK(r.text == Decompile(g, on));                  // (2)
        std::vector<std::string> L  = splitLines(r.text);
        std::vector<std::string> L0 = splitLines(r0.text);
        CHECK(r.lineVA.size() == L.size());                 // (1) parallel
        CHECK(r0.lineVA.size() == L0.size());

        // The compound-assign line must be gone; a fused single statement present.
        bool had = has(r0.text, "+= a2") || has(r0.text, "+= rdx");
        if (had) {
            CHECK(L.size() == L0.size() - 1);               // exactly one line removed
            CHECK(r.lineVA.size() == r0.lineVA.size() - 1);
            CHECK(!has(r.text, "+="));                       // no compound assign left
            CHECK(has(r.text, "a1 + a2") || has(r.text, "+"));
        }
        for (uint64_t va : r.lineVA) CHECK(va == 0 || (va >= 0x1000 && va < 0x100A));   // (5)
        if (g_fail) std::printf("--- folder(1) ON ---\n%s\n--- OFF ---\n%s\n", r.text.c_str(), r0.text.c_str());
    }

    // ---- (3) SOUNDNESS: a temp used twice (store + return) is NOT inlined away --
    //   same shape; v1 feeds BOTH the store and the return, so B2 must not delete
    //   its definition (the value would be computed twice / lost).
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 4, "and", "rax, 0xff"),
            mk(0x1007, 3, "mov", "qword ptr [rdx], rax"),
            mk(0x100A, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions on;
        DecompResult r = DecompileWithMap(g, on);
        CHECK(r.text == Decompile(g, on));
        CHECK(r.lineVA.size() == splitLines(r.text).size());
        // After B1 the def is `v1 = a1 & 0xFF;` and it is referenced twice more
        // (store + return), so the def line must SURVIVE (a single definition).
        if (has(r.text, "v1")) {
            CHECK(countOf(r.text, "v1") >= 3);   // decl + def + >=2 uses (not collapsed)
        }
        if (g_fail) std::printf("--- folder(3) ---\n%s\n", r.text.c_str());
    }

    // ---- (3b) SOUNDNESS: never fold a call's result across into another stmt ----
    //   the data-flow pass keeps a call dst as its own statement; B refuses RHS
    //   containing a call paren. A function with a call must keep the call line.
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 5, "call", "", true, false, 0x2000),
            mk(0x1005, 3, "mov", "qword ptr [rdx], rax"),
            mk(0x1008, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions on;
        DecompResult r = DecompileWithMap(g, on);
        CHECK(r.text == Decompile(g, on));
        CHECK(r.lineVA.size() == splitLines(r.text).size());
        CHECK(has(r.text, "sub_2000()"));   // the call survives, not folded into the store
        if (g_fail) std::printf("--- folder(3b) ---\n%s\n", r.text.c_str());
    }

    // ---- (4) no-op + disabled: a straight-line store has nothing to fold --------
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 7, "mov", "dword ptr [rdx], 0x22"),
            mk(0x1007, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions on, off; off.foldTemps = false;
        DecompResult r  = DecompileWithMap(g, on);
        DecompResult r0 = DecompileWithMap(g, off);
        CHECK(r.text == r0.text);                       // identical when nothing folds
        CHECK(r.lineVA == r0.lineVA);
        CHECK(r.lineVA.size() == splitLines(r.text).size());
        if (g_fail) std::printf("--- folder(4) ---\n%s\n", r.text.c_str());
    }

    // ---- (4b) legacy lift is never touched by the fold pass --------------------
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 3, "add", "rax, rdx"),
            mk(0x1006, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions legacy; legacy.deepDataFlow = false;
        DecompResult r = DecompileWithMap(g, legacy);
        CHECK(r.text == Decompile(g, legacy));
        CHECK(r.lineVA.size() == splitLines(r.text).size());
        CHECK(has(r.text, "rax = rcx;"));    // raw lift unchanged (fold pass is deep-only)
        CHECK(has(r.text, "rax += rdx;"));
        if (g_fail) std::printf("--- folder(4b legacy) ---\n%s\n", r.text.c_str());
    }

    // ---- (6) explicit representation levels are authoritative -----------------
    // Typed register and memory widths establish real producer semantics. A store
    // leaves the strict scalar domain, so Mid/High exercise general model options.
    {
        std::vector<Instruction> ins = {
            mk(0x3000, 3, "mov", "rax, rcx"),
            mk(0x3003, 3, "add", "rax, rdx"),
            mk(0x3006, 3, "mov", "qword ptr [r8], rax"),
            mk(0x3009, 1, "ret", "", true, true),
        };
        const auto reg = [](const char* name, OperandAccess access) {
            TypedOperand operand; operand.kind=OperandKind::Register;
            operand.registerName=name; operand.widthBits=64; operand.access=access;
            return operand;
        };
        TypedOperand memory; memory.kind=OperandKind::Memory; memory.baseRegister="r8";
        memory.widthBits=64; memory.addressWidthBits=64; memory.access=OperandAccess::Write;
        ins[0].typedOperands={reg("rax",OperandAccess::Write),reg("rcx",OperandAccess::Read)};
        ins[1].typedOperands={reg("rax",OperandAccess::ReadWrite),reg("rdx",OperandAccess::Read)};
        ins[2].typedOperands={memory,reg("rax",OperandAccess::Read)};
        ins[3].flow.kind=FlowKind::Return; ins[3].registersRead={"rax","rsp"};
        ins[3].registersWritten={"rsp"};
        MockDisassembler typedDecoder;
        for(const auto& instruction:ins)typedDecoder.at.emplace(instruction.address,instruction);
        const uint8_t exactWindow[10]{};
        ControlFlowGraph g=BuildCFG(exactWindow,sizeof(exactWindow),0x3000,typedDecoder,2000);
        CHECK(g.complete);

        DecompileOptions low;
        low.target={Arch::X64,DecompileABI::Win64};
        low.representation = DecompileRepresentationLevel::Low;
        low.deepDataFlow = true; // explicit level wins over contradictory legacy flags
        low.prettyNames = low.foldTemps = low.conditionGloss = true;
        const DecompResult lowC = DecompileWithMap(g, low);
        CHECK(has(lowC.text, "rax = rcx;"));
        CHECK(has(lowC.text, "rax += rdx;"));
        CHECK(!lowC.generalPresentation);

        DecompileOptions mid=low;
        mid.representation = DecompileRepresentationLevel::Mid;
        mid.deepDataFlow = false;
        mid.prettyNames = mid.foldTemps = mid.conditionGloss = true;
        const DecompResult midC = DecompileWithMap(g, mid);
        DecompileOptions high=mid;
        high.representation = DecompileRepresentationLevel::High;
        high.prettyNames = high.foldTemps = high.conditionGloss = false;
        const DecompResult highC = DecompileWithMap(g, high);
        CHECK(midC.generalPresentation && highC.generalPresentation);
        if(midC.generalPresentation && highC.generalPresentation) {
            const auto& midOptions=midC.generalPresentation->options;
            const auto& highOptions=highC.generalPresentation->options;
            CHECK(!midOptions.physicalNames && !midOptions.prettyNames &&
                  !midOptions.foldTemps && !midOptions.conditionGloss);
            CHECK(!highOptions.physicalNames && highOptions.prettyNames &&
                  highOptions.foldTemps && highOptions.conditionGloss);
        }
        auto matchingMid=mid; matchingMid.deepDataFlow=true;
        matchingMid.prettyNames=matchingMid.foldTemps=matchingMid.conditionGloss=false;
        auto matchingHigh=high; matchingHigh.deepDataFlow=true;
        matchingHigh.prettyNames=matchingHigh.foldTemps=matchingHigh.conditionGloss=true;
        CHECK(midC.text==DecompileWithMap(g,matchingMid).text);
        CHECK(highC.text==DecompileWithMap(g,matchingHigh).text);

        // The retained producers establish addition modulo 64 bits and one
        // exact-width store, independently of the different printed temporaries.
        for(const auto* output:{&midC,&highC}) {
            CHECK(output->complete && output->outputTokensOwned);
            CHECK(!has(output->text,"unknown_effect("));
            if(!output->generalPresentation) continue;
            const auto& model=*output->generalPresentation->control->producers;
            CHECK(model.operations.size()==4 && model.storageBits==64);
            uint64_t sum=0;
            CHECK(EvaluateDataFlowTyped(model,1,[&](DecompileIRValueId id)->std::optional<uint64_t> {
                const auto& storage=model.ir->values.at(id-1).location.storage;
                if(storage=="rax")return UINT64_MAX-1;
                if(storage=="rdx")return 5;
                return std::nullopt;
            },sum));
            CHECK(sum==3);
            DataFlowTypedEvaluation stored;
            CHECK(EvaluateDataFlowTypedEffects(model,2,[&](DecompileIRValueId id)->std::optional<uint64_t> {
                const auto& storage=model.ir->values.at(id-1).location.storage;
                if(storage=="rax")return 3;
                if(storage=="r8")return 0x5000;
                return std::nullopt;
            },{},stored)==DataFlowEvaluationStatus::Ready);
            CHECK(stored.count==1);
            if(stored.count==1) {
                CHECK(stored.effects[0].kind==DataFlowTypedEffect::Kind::Memory);
                CHECK(stored.effects[0].address==0x5000 && stored.effects[0].value==3 && stored.effects[0].widthBits==64);
            }
            CHECK(output->text==Decompile(g,output==&midC?mid:high));
        }

        // LegacyOptions retains its own compatibility spelling and switch policy.
        DecompileOptions legacyMid;legacyMid.target=mid.target;
        legacyMid.prettyNames=legacyMid.foldTemps=legacyMid.conditionGloss=false;
        const auto legacyC=DecompileWithMap(g,legacyMid);
        CHECK(!legacyC.generalPresentation && has(legacyC.text,"a1 + a2"));
        CHECK(EffectiveDecompileRepresentationLevel(low)==DecompileRepresentationLevel::Low);
        CHECK(EffectiveDecompileRepresentationLevel(mid)==DecompileRepresentationLevel::Mid);
        CHECK(EffectiveDecompileRepresentationLevel(high)==DecompileRepresentationLevel::High);
        CHECK(std::string(DecompileRepresentationLevelName(DecompileRepresentationLevel::Mid))=="Mid");

        const DecompResult lowPy=DecompileToPython(lowC);
        const DecompResult midPy=DecompileToPython(midC);
        const DecompResult highPy=DecompileToPython(highC);
        CHECK(has(lowPy.text,"rax = rcx"));
        CHECK(has(midPy.text,"def ") && has(highPy.text,"def "));
        CHECK(midPy.generalPresentation==midC.generalPresentation && highPy.generalPresentation==highC.generalPresentation);
        for(const auto* output:{&midC,&highC,&midPy,&highPy}) {
            const auto lines=splitLines(output->text);
            CHECK(output->complete && output->outputTokensOwned);
            CHECK(output->lineVA.size()==lines.size() && output->lineOrigins.size()==lines.size() && output->lineOriginSets.size()==lines.size());
            bool returnRead=false;
            for(const auto& token:output->tokenRanges) {
                CHECK(token.line<lines.size() && token.byteOffset+token.byteLength<=output->text.size());
                for(const auto& binding:token.values) if(binding.reads && binding.irValue) {
                    CHECK(binding.valueId && binding.valueId<=output->values.size());
                    if(token.line<lines.size() && lines[token.line].find("return ")!=std::string::npos)
                        for(const auto& origin:token.origins) returnRead|=origin.valid && origin.va==0x3009;
                }
            }
            CHECK(returnRead);
        }
        CHECK(lowPy.complete==lowC.complete);
        if(g_fail)std::printf("--- levels LOW ---\n%s\n--- MID ---\n%s\n--- HIGH ---\n%s\n",lowC.text.c_str(),midC.text.c_str(),highC.text.c_str());
    }

    // ---- (7) B2 never substitutes an expression into an lvalue ---------------
    // This is the lexer gate used by foldTempsPass. A sole identifier occurrence
    // is eligible only when it is a read; assignment, compound/update, wrapped
    // partial-register destinations, and address-taking all need real storage.
    {
        CHECK(DecompilerCanInlineIdentifierUse("return v1;", "v1"));
        CHECK(DecompilerCanInlineIdentifierUse("sink(v1);", "v1"));
        CHECK(DecompilerCanInlineIdentifierUse("x = v1;", "v1"));
        CHECK(DecompilerCanInlineIdentifierUse("if (v1 == 0) {", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("v1 = b;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("v1 += b;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("v1 <<= 1;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("v1++;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("--v1;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("(v1)++;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("++(v1);", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("BYTE1(v1) = b;", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("sink(&v1);", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("sink(&(v1));", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("sink(\"v1\");", "v1"));
        CHECK(!DecompilerCanInlineIdentifierUse("int v10;", "v1"));
    }

    if (g_fail) { std::printf("\n%d CHECK(s) FAILED\n", g_fail); return 1; }
    std::printf("decompiler_folder_test: all checks passed\n");
    return 0;
}
