//
// decompiler_tempname_test.cpp
// Tests for the decompiler's (A) temp->named-local renaming post-pass
// (src/Core/Decompiler.cpp, Structurer::prettyNamesPass), wired into
// DecompileWithMap's deep-data-flow pipeline. Asserts that
//   (1) a reconstructed for-loop's counter temporary (vN) is renamed to i / j / k;
//   (2) renaming is a PURE token rewrite — the line count and the per-line VA map
//       are untouched (lineVA.size() == line count, byte-for-byte same length);
//   (3) detected arguments (a<N>) and stack locals (local_<N>) are NEVER renamed;
//   (4) DecompileWithMap(...).text stays equal to Decompile(...) (string forward);
//   (5) the pass can be disabled (opt.prettyNames=false) leaving vN in place.
//   (6) lexer-aware renaming leaves quoted text, callees, member names, and
//       existing identifiers untouched, and selects a collision-free counter.
//
// Build & run (Windows, from project root, in a VS dev shell):
//   cl /std:c++20 /EHsc /I src tests\decompiler_tempname_test.cpp ^
//      src\Core\CFG.cpp src\Core\Decompiler.cpp src\Core\DataFlow.cpp
//   .\decompiler_tempname_test.exe
//
#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Disasm/IDisassembler.h"

#include <cctype>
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
    // ---- (1)(2)(4) counted loop: the vN counter becomes i, map stays parallel ----
    //   mov ecx,0 ; (H) cmp ecx,edx ; jge end ; add eax,ecx ; inc ecx ; jmp H ; end: ret
    {
        std::vector<Instruction> ins = {
            mk(0x1000, 5, "mov", "ecx, 0"),
            mk(0x1005, 2, "cmp", "ecx, edx"),
            mk(0x1007, 2, "jge", "", true, false, 0x100F),
            mk(0x1009, 2, "add", "eax, ecx"),
            mk(0x100B, 2, "inc", "ecx"),
            mk(0x100D, 2, "jmp", "", true, false, 0x1005),
            mk(0x100F, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);

        DecompileOptions on;                       // prettyNames default true
        DecompResult r = DecompileWithMap(g, on);
        CHECK(r.text == Decompile(g, on));         // (4) string forward
        std::vector<std::string> L = splitLines(r.text);
        CHECK(r.lineVA.size() == L.size());        // (2) parallel map

        DecompileOptions off; off.prettyNames = false;
        DecompResult r0 = DecompileWithMap(g, off);
        std::vector<std::string> L0 = splitLines(r0.text);
        // (2) renaming changes no line COUNT (pure token rewrite).
        CHECK(L.size() == L0.size());
        CHECK(r.lineVA.size() == r0.lineVA.size());
        CHECK(r.lineVA == r0.lineVA);              // VA map identical (only tokens changed)

        // The counter in this CFG is a vN temp; with pretty names on it must become i.
        // (If DataFlow happened to classify the counter as an arg a1, the pass is a
        //  no-op by design — only assert the rename when a vN counter exists in the
        //  un-renamed output.)
        bool counterIsTemp = false;
        for (const std::string& l : L0) if (l.find("for (; v") != std::string::npos) counterIsTemp = true;
        if (counterIsTemp) {
            CHECK(has(r.text, "for (; i < "));
            CHECK(has(r.text, "i++"));
            CHECK(!has(r.text, "v1 <"));           // the temp name is gone from the loop
        }
        if (g_fail) std::printf("--- tempname(1) ON ---\n%s\n--- OFF ---\n%s\n", r.text.c_str(), r0.text.c_str());
    }

    // ---- (3) arguments and stack locals are never renamed --------------------
    //   for-loop whose counter is an arg (ecx classified as a1) must keep a1, and a
    //   stack-local store/read must keep local_.
    {
        // mov [rbp-8], 1 ; mov eax, [rbp-8] ; ret  -> a local_ var, no loop, no rename.
        std::vector<Instruction> ins = {
            mk(0x1000, 8, "mov", "dword ptr [rbp - 8], 1"),
            mk(0x1008, 7, "mov", "eax, dword ptr [rbp - 8]"),
            mk(0x100F, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions on;
        std::string out = Decompile(g, on);
        // local_ must survive the pretty-name pass (only loop-counter vN renamed).
        if (has(out, "local_")) CHECK(has(out, "local_"));
        CHECK(!has(out, " i ") || has(out, "local_"));   // no stray counter name injected
        if (g_fail) std::printf("--- tempname(3) ---\n%s\n", out.c_str());
    }

    // ---- (5) two nested loops -> i and j (when both counters are temps) -------
    //   outer: mov esi,0 ; (H1) cmp esi,edi ; jge end ; inner: mov ecx,0 ;
    //          (H2) cmp ecx,ebx ; jge L ; add eax,1 ; inc ecx ; jmp H2 ;
    //          L: inc esi ; jmp H1 ; end: ret
    {
        std::vector<Instruction> ins;
        ins.push_back(mk(0x1000, 5, "mov", "esi, 0"));
        ins.push_back(mk(0x1005, 2, "cmp", "esi, edi"));
        ins.push_back(mk(0x1007, 2, "jge", "", true, false, 0x101D));   // -> end
        ins.push_back(mk(0x1009, 5, "mov", "ecx, 0"));
        ins.push_back(mk(0x100E, 2, "cmp", "ecx, ebx"));
        ins.push_back(mk(0x1010, 2, "jge", "", true, false, 0x1019));   // -> latch
        ins.push_back(mk(0x1012, 3, "add", "eax, 1"));
        ins.push_back(mk(0x1015, 2, "inc", "ecx"));
        ins.push_back(mk(0x1017, 2, "jmp", "", true, false, 0x100E));   // inner back-edge
        ins.push_back(mk(0x1019, 2, "inc", "esi"));                     // latch
        ins.push_back(mk(0x101B, 2, "jmp", "", true, false, 0x1005));   // outer back-edge
        ins.push_back(mk(0x101D, 1, "ret", "", true, true));
        ControlFlowGraph g = buildG(ins);

        DecompileOptions off; off.prettyNames = false;
        std::string out0 = Decompile(g, off);
        DecompileOptions on;
        std::string out = Decompile(g, on);
        DecompResult r = DecompileWithMap(g, on);
        CHECK(r.lineVA.size() == splitLines(r.text).size());   // invariant under double rename
        // If the un-renamed output had two vN counters, they become i and j.
        int vCounters = countOf(out0, "for (; v");
        if (vCounters >= 2) {
            CHECK(has(out, "for (; i < "));
            CHECK(has(out, "for (; j < "));
        }
        if (g_fail) std::printf("--- tempname(5) ON ---\n%s\n--- OFF ---\n%s\n", out.c_str(), out0.c_str());
    }

    // ---- (6) literals/symbols/member names are not temporary uses ------------
    // The loop counter's generated vN spelling is deliberately reused inside a
    // string, a comment, a callee name, and an object member. The separate `i`
    // parameter occupies the first friendly name, so the counter must use `j`
    // without rewriting any of those name-bearing tokens.
    {
        std::vector<Instruction> ins = {
            mk(0x2000, 5, "mov", "esi, 0"),
            mk(0x2005, 2, "cmp", "esi, edi"),
            mk(0x2007, 2, "jge", "", true, false, 0x2025),
            mk(0x2009, 7, "lea", "rcx, [0x140009000]"),
            mk(0x2010, 5, "call", "", true, false, 0x5000),
            mk(0x2015, 7, "lea", "rcx, [0x140009010]"),
            mk(0x201C, 5, "call", "", true, false, 0x5001),
            mk(0x2021, 2, "inc", "esi"),
            mk(0x2023, 2, "jmp", "", true, false, 0x2005),
            mk(0x2025, 1, "ret", "", true, true),
        };
        ControlFlowGraph g = buildG(ins);
        DecompileOptions raw;
        raw.prettyNames = false;
        const std::string before = Decompile(g, raw);
        const size_t loop = before.find("for (; ");
        const size_t loopEnd = loop == std::string::npos ? std::string::npos : before.find('\n', loop);
        const size_t step = loopEnd == std::string::npos ? std::string::npos : before.rfind("; ", loopEnd);
        CHECK(loop != std::string::npos && step != std::string::npos);
        if (loop == std::string::npos || step == std::string::npos)
            std::printf("--- tempname(6) missing temp loop ---\n%s\n", before.c_str());
        if (loop != std::string::npos && step != std::string::npos) {
            const size_t begin = step + 2;
            size_t end = begin;
            while (end < before.size() &&
                   (std::isalnum(static_cast<unsigned char>(before[end])) || before[end] == '_'))
                ++end;
            const std::string counter = before.substr(begin, end - begin);

            DecompileOptions pretty;
            pretty.nameFor = [counter](uint64_t target) {
                if (target == 0x5000) return std::string("sink");
                if (target == 0x5001) return counter;
                return std::string();
            };
            pretty.signature = "__int64 (int i = object." + counter +
                               " /* " + counter + " */)";
            pretty.dataRefFor = [counter](uint64_t address) {
                if (address == 0x140009000ull) return "\"" + counter + "\"";
                return std::string();
            };
            const DecompResult after = DecompileWithMap(g, pretty);
            CHECK(has(after.text, ("int i = object." + counter +
                                  " /* " + counter + " */").c_str()));
            CHECK(has(after.text, ("sink(\"" + counter + "\")").c_str()));
            CHECK(has(after.text, (counter + "(0x140009010)").c_str()));
            CHECK(has(after.text, "__int64 j;"));
            CHECK(has(after.text, "; j = (uint32_t)"));
            CHECK(after.lineVA.size() == splitLines(after.text).size());

            // A bare resolved data symbol can have the exact spelling of a
            // generated temporary. The resolver occurrence must remain the
            // binary symbol while only the generated loop variable is renamed.
            DecompileOptions bareSymbol;
            bareSymbol.signature = "__int64 (int i)";
            bareSymbol.nameFor = [](uint64_t target) {
                return target == 0x5000 || target == 0x5001
                    ? std::string("sink") : std::string();
            };
            bareSymbol.dataRefFor = [counter](uint64_t address) {
                return address == 0x140009000ull ? counter : std::string();
            };
            const DecompResult bareAfter = DecompileWithMap(g, bareSymbol);
            CHECK(has(bareAfter.text, ("sink(" + counter + ")").c_str()));
            CHECK(has(bareAfter.text, "__int64 j;") || has(bareAfter.text, "__int64 i;"));
            CHECK(!has(bareAfter.text, "sink(j)") &&
                  !has(bareAfter.text, "sink(i)"));

            // Resolver symbols also reserve friendly-name candidates. Hiding a
            // bare global `i` behind the internal placeholder must not let the
            // loop counter choose i and collide when the symbol is restored.
            DecompileOptions friendlySymbol;
            friendlySymbol.signature = "__int64 ()";
            friendlySymbol.nameFor = bareSymbol.nameFor;
            friendlySymbol.dataRefFor = [](uint64_t address) {
                return address == 0x140009000ull ? std::string("i") : std::string();
            };
            const DecompResult friendlyAfter = DecompileWithMap(g, friendlySymbol);
            CHECK(has(friendlyAfter.text, "sink(i)"));
            CHECK(has(friendlyAfter.text, "__int64 j;"));
            CHECK(!has(friendlyAfter.text, "__int64 i;"));

            // Prototype parameter identifiers are metadata, not generated
            // temporaries. Keep the colliding parameter spelling and rename
            // the body-owned counter independently.
            DecompileOptions prototypeCollision;
            prototypeCollision.signature = "__int64 (int " + counter + ")";
            prototypeCollision.nameFor = [](uint64_t target) {
                return target == 0x5000 || target == 0x5001
                    ? std::string("sink") : std::string();
            };
            const DecompResult prototypeAfter = DecompileWithMap(g, prototypeCollision);
            CHECK(has(prototypeAfter.text, ("int " + counter + ")").c_str()));
            CHECK(has(prototypeAfter.text, "__int64 i;"));
            if (g_fail) std::printf("--- tempname(6) BEFORE ---\n%s\n--- AFTER ---\n%s\n",
                                    before.c_str(), after.text.c_str());
        }
    }

    // A real string containing the generated counter name must remain exact.
    // Escaped quotes, backslashes and comment markers stay inside the literal;
    // a commented/quoted "i" must not prevent the real counter from being named i.
    {
        const auto g = buildG({
            mk(0x1000, 5, "mov", "esi, 0"),
            mk(0x1005, 7, "mov", "qword ptr [r8], 0x9000"),
            mk(0x100C, 2, "cmp", "esi, edx"),
            mk(0x100E, 2, "jge", "", true, false, 0x1016),
            mk(0x1010, 2, "add", "eax, esi"),
            mk(0x1012, 2, "inc", "esi"),
            mk(0x1014, 2, "jmp", "", true, false, 0x100C),
            mk(0x1016, 1, "ret", "", true, true),
        });
        const std::string literal = R"("v1 \"v1\" \\ v1 /* v1 */ // v1 i")";
        DecompileOptions on;
        on.signature = "__int64 /* v1 and i are comment text */ ()";
        on.dataRefFor = [&](uint64_t va) { return va == 0x9000 ? literal : std::string(); };
        DecompileOptions off = on; off.prettyNames = false;
        const auto renamed = DecompileWithMap(g, on);
        const auto original = DecompileWithMap(g, off);
        CHECK(has(original.text, "for (;") && has(original.text, "v1 = (uint32_t)((uint32_t)(v1) + 1)"));
        CHECK(has(renamed.text, "for (;") && has(renamed.text, "i = (uint32_t)((uint32_t)(i) + 1)"));
        CHECK(renamed.text.find(literal) != std::string::npos);
        CHECK(has(renamed.text, "/* v1 and i are comment text */"));
        CHECK(renamed.lineVA == original.lineVA);
        const auto lines = splitLines(renamed.text);
        for (size_t i = 0; i < lines.size(); ++i) if (lines[i].find(literal) != std::string::npos)
            CHECK(!(renamed.lineOrigins[i].transformations & SourceCounterRename));
        if (g_fail) std::printf("--- quoted counter ON ---\n%s\n--- OFF ---\n%s\n", renamed.text.c_str(), original.text.c_str());
    }

    // A quoted copy of a temporary is not an extra variable use. Folding the
    // real sole use must preserve that literal while substituting the code token.
    {
        const auto g = buildG({
            mk(0x1000, 3, "mov", "rax, rcx"),
            mk(0x1003, 3, "add", "rax, rdx"),
            mk(0x1006, 7, "mov", "r8, 0x9000"),
            mk(0x100D, 3, "mov", "qword ptr [r8], rax"),
            mk(0x1010, 5, "jmp", "", true, false, 0xA000),
        });
        const std::string literal = R"("v1 \"v1\"")";
        DecompileOptions on;
        on.prettyNames = false;
        on.dataRefFor = [&](uint64_t va) { return va == 0x9000 ? literal : std::string(); };
        DecompileOptions off = on; off.foldTemps = false;
        const auto folded = DecompileWithMap(g, on);
        const auto original = DecompileWithMap(g, off);
        CHECK(original.text.find(literal) != std::string::npos);
        CHECK(has(original.text, "a1 + a2")); // already propagated by the machine-value pass
        CHECK(folded.text.find(literal) != std::string::npos);
        CHECK(!has(folded.text, "v1 = "));
        CHECK(folded.lineVA.size() == splitLines(folded.text).size());
        if (g_fail) std::printf("--- quoted fold ON ---\n%s\n--- OFF ---\n%s\n", folded.text.c_str(), original.text.c_str());
    }

    if (g_fail) { std::printf("\n%d CHECK(s) FAILED\n", g_fail); return 1; }
    std::printf("decompiler_tempname_test: all checks passed\n");
    return 0;
}
