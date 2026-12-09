//
// snippet_emulator_test.cpp
// Pure C++20 Foundation unit tests for:
//   1. ds::EmulateBinarySnippet (sandboxed x86/x64 snippet emulation, scratch-heap
//      string seeding, internal call/ret, external stubbing, and in-memory patches).
//   2. ds::BuildOrderedUnpackedCandidateNames, PatchLauncherManifest::preferUnpackedTarget
//      serialization round-trip, and BuildPatchLauncherBatchScript(--prefer-unpacked).
//   3. ds::DecompileToPython with emitTypeHints + emitIrSummary options &
//      ds::FormatNormalizedDecompilerIRSummary while preserving default Python output.
//
#include "Core/BinaryFile.h"
#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Core/PeRepack.h"
#include "Core/SnippetEmulator.h"
#include "Disasm/IDisassembler.h"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <unordered_map>
#include <vector>

using namespace ds;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

struct MockDisassembler final : IDisassembler {
    std::unordered_map<uint64_t, Instruction> table;

    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "mock-x64"; }

    bool decodeOne(const uint8_t* data, size_t len, uint64_t va, Instruction& out) override {
        if (data && len > 0 && data[0] == 0x90) {
            Instruction nop{};
            nop.address = va;
            nop.length = 1;
            nop.mnemonic = "nop";
            out = nop;
            return true;
        }
        auto it = table.find(va);
        if (it == table.end()) return false;
        out = it->second;
        return true;
    }

    std::vector<Instruction> disassemble(const uint8_t* data, size_t len, uint64_t va, size_t maxI) override {
        std::vector<Instruction> res;
        uint64_t cur = va;
        size_t off = 0;
        while ((!maxI || res.size() < maxI) && off < len) {
            Instruction ins{};
            if (!decodeOne(data + off, len - off, cur, ins) || ins.length == 0) break;
            res.push_back(ins);
            cur += ins.length;
            off += ins.length;
        }
        return res;
    }
};

Instruction mkInsn(uint64_t va, uint32_t len, const char* mnem, const char* ops,
                   bool branch = false, bool ret = false, uint64_t target = 0) {
    Instruction in{};
    in.address = va;
    in.length = len;
    in.mnemonic = mnem;
    in.operands = ops;
    in.isCall = (std::string(mnem) == "call");
    in.isBranch = branch || in.isCall;
    in.isRet = ret;
    in.branchTarget = target;
    return in;
}

void testSnippetEmulatorAndPatchSensitivity() {
    constexpr uint64_t kBase = 0x140001000ull;
    std::vector<uint8_t> rawImage(0x200, 0xCC);
    // Stamp distinct non-NOP bytes at the conditional branch VA (kBase + 0x12)
    rawImage[0x12] = 0x74;
    rawImage[0x13] = 0x07;

    BinaryFile bin;
    CHECK(bin.loadFromMemory(rawImage, kBase, "unit_snippet.bin"));

    MockDisassembler dis;
    // Helper @ kBase + 0x40: `mov eax, 7; ret`
    dis.table[kBase + 0x40] = mkInsn(kBase + 0x40, 5, "mov", "eax, 7");
    dis.table[kBase + 0x45] = mkInsn(kBase + 0x45, 1, "ret", "", true, true, 0);

    // Main snippet @ kBase:
    //   0x00: push rbp
    //   0x01: mov rbp, rsp
    //   0x04: sub rsp, 0x20
    //   0x08: mov qword ptr [rbp - 8], rcx
    //   0x0C: call kBase + 0x40        -> eax = 7
    //   0x11: cmp eax, 7
    //   0x12: je  kBase + 0x1B         -> 2 bytes (patched to NOPs later)
    //   0x14: mov eax, 0xDEAD          -> fallthrough (denied)
    //   0x19: jmp kBase + 0x20
    //   0x1B: mov eax, 0x1337          -> taken branch (authorized)
    //   0x20: call 0x7FFF0010          -> external API call (stubbed, returns 1 if not followed or we test before final mov)
    //   0x25: add rsp, 0x20
    //   0x29: pop rbp
    //   0x2A: ret
    dis.table[kBase + 0x00] = mkInsn(kBase + 0x00, 1, "push", "rbp");
    dis.table[kBase + 0x01] = mkInsn(kBase + 0x01, 3, "mov", "rbp, rsp");
    dis.table[kBase + 0x04] = mkInsn(kBase + 0x04, 4, "sub", "rsp, 0x20");
    dis.table[kBase + 0x08] = mkInsn(kBase + 0x08, 4, "mov", "qword ptr [rbp - 8], rcx");
    dis.table[kBase + 0x0C] = mkInsn(kBase + 0x0C, 5, "call", "0x140001040", true, false, kBase + 0x40);
    dis.table[kBase + 0x11] = mkInsn(kBase + 0x11, 1, "cmp", "eax, 7");
    dis.table[kBase + 0x12] = mkInsn(kBase + 0x12, 2, "je", "0x14000101B", true, false, kBase + 0x1B);
    dis.table[kBase + 0x14] = mkInsn(kBase + 0x14, 5, "mov", "eax, 0xDEAD");
    dis.table[kBase + 0x19] = mkInsn(kBase + 0x19, 2, "jmp", "0x140001025", true, false, kBase + 0x25);
    dis.table[kBase + 0x1B] = mkInsn(kBase + 0x1B, 5, "mov", "ebx, 0x1337");
    dis.table[kBase + 0x20] = mkInsn(kBase + 0x20, 5, "call", "0x7FFF0010", true, false, 0x7FFF0010ull);
    dis.table[kBase + 0x25] = mkInsn(kBase + 0x25, 4, "add", "rsp, 0x20");
    dis.table[kBase + 0x29] = mkInsn(kBase + 0x29, 1, "pop", "rbp");
    dis.table[kBase + 0x2A] = mkInsn(kBase + 0x2A, 1, "ret", "", true, true, 0);

    SnippetEmulatorRequest req{};
    req.startVA = kBase;
    req.maxSteps = 64;
    req.followInternalCalls = true;
    req.defaultExternalStubReturn = 0x42;
    req.stringSeeds = {
        { "rcx", "operator_alice" },
        { "rdx", "DS-2026-PRO-OK" },
    };

    const SnippetEmulatorResult run1 = EmulateBinarySnippet(bin, &dis, req);
    CHECK(run1.ok);
    CHECK(run1.stopReason == SnippetStopReason::Returned);
    CHECK(run1.allocatedStrings.size() == 2);
    CHECK(run1.stubbedCalls.size() == 1);
    CHECK(run1.finalRegisters.rbx == 0x1337ull);
    CHECK(run1.finalRegisters.rax == 0x42ull);

    // Patch `je` at kBase + 0x12 with 2-byte NOP (0x90, 0x90) -> falls through to `mov eax, 0xDEAD`
    const uint8_t nops[2] = { 0x90, 0x90 };
    CHECK(bin.writeImage(kBase + 0x12, nops, 2) == 2);

    const SnippetEmulatorResult run2 = EmulateBinarySnippet(bin, &dis, req);
    CHECK(run2.ok);
    CHECK(run2.stopReason == SnippetStopReason::Returned);
    CHECK(run2.finalRegisters.rax == 0xDEADull);
    CHECK(run2.finalRegisters.rbx == 0ull);
}

void testUnpackedPatchLauncherCandidatesAndManifest() {
    bool wasUnpacked = false;
    CHECK(ResolveRealNormalExecutableName("C:\\Targets\\upx_packed_client.unpacked.exe", &wasUnpacked) == "upx_packed_client.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutableName("MyGame.static-unpacked.exe", &wasUnpacked) == "MyGame.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutableName("MyGame.static-recovered-analysis.exe", &wasUnpacked) == "MyGame.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutableName("MyGame.passive-reconstructed.exe", &wasUnpacked) == "MyGame.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutableName("MyGame_unpacked.exe", &wasUnpacked) == "MyGame.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutablePath("C:\\Targets\\upx_packed_client.static-unpacked.exe", &wasUnpacked) ==
          "C:\\Targets\\upx_packed_client.exe");
    CHECK(wasUnpacked);
    CHECK(ResolveRealNormalExecutableName("C:\\Targets\\upx_packed_client.exe", &wasUnpacked) == "upx_packed_client.exe");
    CHECK(!wasUnpacked);

    PatchLauncherManifest m{};
    m.targetFileName = "upx_packed_client.exe";
    m.targetFallbackPath = "C:\\Targets\\upx_packed_client.exe";
    m.preferUnpackedTarget = false;
    m.useMemoryWriteFallback = true;

    PeRepackPatchSpan span{};
    span.rva = 0x2040;
    span.origBytes = { 'o', 'l', 'd', 0 };
    span.patchedBytes = { 'n', 'e', 'w', 0 };
    m.memoryWriteSpans.push_back(span);

    std::vector<uint8_t> encoded;
    std::string err;
    CHECK(SerializePatchLauncherManifest(m, encoded, &err));

    PatchLauncherManifest decoded{};
    CHECK(ParsePatchLauncherManifest(encoded, decoded, &err));
    CHECK(decoded.preferUnpackedTarget == false);
    CHECK(decoded.targetFileName == "upx_packed_client.exe");
    CHECK(decoded.targetFallbackPath == m.targetFallbackPath);
    CHECK(decoded.memoryWriteSpans.size() == 1);
    CHECK(decoded.memoryWriteSpans[0].rva == 0x2040u);

    // Default launcher targets the real normal .exe (never emits --unpacked / --prefer-unpacked)
    const std::string defaultScript = BuildPatchLauncherBatchScript(
        "C:\\Tools\\DisasmStudio.exe",
        "upx_packed_client.dspatch",
        false);
    CHECK(defaultScript.find("--run-patch-manifest \"%DS_MANIFEST%\"") != std::string::npos);
    CHECK(defaultScript.find("--run-patch-manifest \"%DS_MANIFEST%\" --prefer-unpacked") == std::string::npos);
    CHECK(defaultScript.find("--run-patch-manifest \"%DS_MANIFEST%\" --unpacked") == std::string::npos);
    CHECK(defaultScript.find("set \"DS_PREFER_UNPACKED=0\"") != std::string::npos);

    // Explicit opt-in still supported when caller passes true
    const std::string optInScript = BuildPatchLauncherBatchScript(
        "C:\\Tools\\DisasmStudio.exe",
        "upx_packed_client.dspatch",
        true);
    CHECK(optInScript.find("--run-patch-manifest \"%DS_MANIFEST%\" --unpacked") != std::string::npos);
    CHECK(optInScript.find("set \"DS_PREFER_UNPACKED=1\"") != std::string::npos);
}

void testPythonDecompilerTypeHintsAndIrSummary() {
    MockDisassembler dis;
    constexpr uint64_t kBase = 0x1000;
    dis.table[kBase + 0] = mkInsn(kBase + 0, 2, "cmp", "ecx, 0");
    dis.table[kBase + 2] = mkInsn(kBase + 2, 2, "je", "", true, false, kBase + 11);
    dis.table[kBase + 4] = mkInsn(kBase + 4, 7, "mov", "dword ptr [rdx], 0x11");
    dis.table[kBase + 11] = mkInsn(kBase + 11, 2, "xor", "eax, eax");
    dis.table[kBase + 13] = mkInsn(kBase + 13, 1, "ret", "", true, true, 0);

    std::vector<uint8_t> buf(32, 0);
    ControlFlowGraph g = BuildCFG(buf.data(), buf.size(), kBase, dis, 256);

    DecompileOptions opt{};
    opt.target = { Arch::X64, DecompileABI::Win64 };
    DecompResult c = DecompileWithMap(g, opt);

    // Default DecompileToPython remains 100% backwards-compatible
    DecompResult pyDefault = DecompileToPython(c);
    CHECK(pyDefault.text.find("def ") == 0);
    CHECK(pyDefault.lineVA.size() > 0);

    // Enhanced DecompilePythonOptions with type hints + IR summary header
    DecompilePythonOptions pyOpt{};
    pyOpt.emitTypeHints = true;
    pyOpt.emitIrSummary = true;
    DecompResult pyTyped = DecompileToPython(c, pyOpt);
    CHECK(pyTyped.text.find("-> int:") != std::string::npos);
    CHECK(pyTyped.text.find("# IR summary:") != std::string::npos);

    // Line-to-VA parallel invariant must hold with IR summary + type hints enabled
    size_t lineCount = 0;
    for (char ch : pyTyped.text) {
        if (ch == '\n') ++lineCount;
    }
    CHECK(pyTyped.lineVA.size() == lineCount);
}

} // namespace

int main() {
    testSnippetEmulatorAndPatchSensitivity();
    testUnpackedPatchLauncherCandidatesAndManifest();
    testPythonDecompilerTypeHintsAndIrSummary();

    if (g_failures == 0) {
        std::printf("PASS snippet_emulator_test (all checks green)\n");
        return 0;
    }
    std::printf("FAILED snippet_emulator_test (%d failures)\n", g_failures);
    return 1;
}
