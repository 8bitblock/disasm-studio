//
// patch_and_prereq_persistence_test.cpp
// Off-target unit tests for:
//   1. Anti-tamper patch.cmd manifest compilation (zero-byte DR0-DR3 virtual rules,
//      hybrid code+data mode, and PE OptionalHeader.CheckSum + Authenticode repair).
//   2. Backward State-Gate / Producer Dependency Tracer (`TracePrerequisiteStateDependency`
//      and automatic `StartupReqKind::StateGate` discovery in `AnalyzeStartupRequirements`).
//   3. Disk-backed `PersistentAnalysisCache` round-trip, key invalidation, and checksum guard.
//
#include "Core/AddressInspector.h"
#include "Core/ArtifactWrite.h"
#include "Core/AttachImagePolicy.h"
#include "Core/BinaryFile.h"
#include "Core/PeRepack.h"
#include "Core/PersistentAnalysisCache.h"
#include "Core/StartupRequirements.h"

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static void writeLe16(std::vector<uint8_t>& b, size_t off, uint16_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
}
static void writeLe32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
    b[off] = static_cast<uint8_t>(v & 0xFF);
    b[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFF);
    b[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFF);
    b[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFF);
}
static void writeLe64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
    writeLe32(b, off, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    writeLe32(b, off + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

// Build a minimal valid PE64 image with two sections:
//   .text  VA 0x140001000 (raw 0x400, size 0x400)
//   .rdata VA 0x140002000 (raw 0x800, size 0x400) — includes writable state flag at 0x140002340
// Contains:
//   - init_username_hasher_stage @ 0x140001100:
//       sub rsp, 0x28
//       test eax, eax
//       je +0x07 (skips writer)
//       mov byte ptr [rip+disp -> 0x140002340], 1   (C6 05 disp32 01)
//       add rsp, 0x28; ret
//   - submit_hash_stage_check @ 0x140001180:
//       sub rsp, 0x28
//       cmp byte ptr [rip+disp -> 0x140002340], 0   (80 3D disp32 00)
//       je not_started (+0x08)
//       mov eax, 1; add rsp, 0x28; ret
//       not_started:
//       lea rcx, [rip+disp -> "Hashing algorithm hasn't started"]
//       xor eax, eax; add rsp, 0x28; ret
static std::vector<uint8_t> buildTwoStageStateGatePe64() {
    std::vector<uint8_t> buf(0xC00, 0);
    // DOS header
    buf[0] = 'M'; buf[1] = 'Z';
    writeLe32(buf, 0x3C, 0x80);
    // PE signature
    buf[0x80] = 'P'; buf[0x81] = 'E';
    // COFF header (20 bytes @ 0x84)
    writeLe16(buf, 0x84, 0x8664); // AMD64
    writeLe16(buf, 0x86, 2);      // NumberOfSections
    writeLe16(buf, 0x94, 0xF0);   // SizeOfOptionalHeader
    writeLe16(buf, 0x96, 0x0022); // Executable | LargeAddressAware
    // Optional header PE32+ (@ 0x98)
    writeLe16(buf, 0x98, 0x020B);
    writeLe32(buf, 0x98 + 16, 0x1100); // AddressOfEntryPoint
    writeLe64(buf, 0x98 + 24, 0x140000000ULL); // ImageBase
    writeLe32(buf, 0x98 + 32, 0x1000); // SectionAlignment
    writeLe32(buf, 0x98 + 36, 0x200);  // FileAlignment
    writeLe32(buf, 0x98 + 56, 0x3000); // SizeOfImage
    writeLe32(buf, 0x98 + 60, 0x400);  // SizeOfHeaders
    writeLe16(buf, 0x98 + 70, 0x0080); // DllCharacteristics: FORCE_INTEGRITY (for repair test)
    writeLe32(buf, 0x98 + 108, 16);    // NumberOfRvaAndSizes

    // Section headers (@ 0x98 + 0xF0 = 0x188)
    size_t sec0 = 0x188;
    std::memcpy(&buf[sec0], ".text", 5);
    writeLe32(buf, sec0 + 8, 0x400);
    writeLe32(buf, sec0 + 12, 0x1000);
    writeLe32(buf, sec0 + 16, 0x400);
    writeLe32(buf, sec0 + 20, 0x400);
    writeLe32(buf, sec0 + 36, 0x60000020); // CNT_CODE | MEM_EXECUTE | MEM_READ

    size_t sec1 = sec0 + 40;
    std::memcpy(&buf[sec1], ".rdata", 6);
    writeLe32(buf, sec1 + 8, 0x400);
    writeLe32(buf, sec1 + 12, 0x2000);
    writeLe32(buf, sec1 + 16, 0x400);
    writeLe32(buf, sec1 + 20, 0x800);
    writeLe32(buf, sec1 + 36, 0xC0000040); // INITIALIZED_DATA | READ | WRITE

    // String in .rdata @ RVA 0x2100 (file off 0x900)
    const char* errMsg = "Hashing algorithm hasn't started - complete username stage first";
    std::memcpy(&buf[0x900], errMsg, std::strlen(errMsg) + 1);

    // Function 1: init_username_hasher_stage @ RVA 0x1100 (file off 0x500)
    //   0x1100: 48 83 EC 28          sub rsp, 0x28
    //   0x1104: 85 C0                test eax, eax
    //   0x1106: 74 07                je 0x110F (skips the write!)
    //   0x1108: C6 05 <disp32> 01    mov byte ptr [rip+disp -> 0x2340], 1  (next RIP = 0x110F)
    //   0x110F: 48 83 C4 28          add rsp, 0x28
    //   0x1113: C3                   ret
    size_t p1 = 0x500;
    uint8_t f1_head[] = {0x48, 0x83, 0xEC, 0x28, 0x85, 0xC0, 0x74, 0x07, 0xC6, 0x05};
    std::memcpy(&buf[p1], f1_head, sizeof(f1_head));
    int32_t dispWrite = static_cast<int32_t>(0x2340 - 0x110F);
    writeLe32(buf, p1 + 10, static_cast<uint32_t>(dispWrite));
    buf[p1 + 14] = 0x01;
    uint8_t f1_tail[] = {0x48, 0x83, 0xC4, 0x28, 0xC3};
    std::memcpy(&buf[p1 + 15], f1_tail, sizeof(f1_tail));

    // Function 2: submit_hash_stage_check @ RVA 0x1180 (file off 0x580)
    //   0x1180: 48 83 EC 28          sub rsp, 0x28
    //   0x1184: 80 3D <disp32> 00    cmp byte ptr [rip+disp -> 0x2340], 0  (next RIP = 0x118B)
    //   0x118B: 74 0A                je 0x1197 (not_started)
    //   0x118D: B8 01 00 00 00       mov eax, 1
    //   0x1192: 48 83 C4 28          add rsp, 0x28
    //   0x1196: C3                   ret
    //   0x1197: 48 8D 0D <disp32>    lea rcx, [rip+disp -> 0x2100]         (next RIP = 0x119E)
    //   0x119E: 31 C0                xor eax, eax
    //   0x11A0: 48 83 C4 28          add rsp, 0x28
    //   0x11A4: C3                   ret
    size_t p2 = 0x580;
    uint8_t f2_head[] = {0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D};
    std::memcpy(&buf[p2], f2_head, sizeof(f2_head));
    int32_t dispCmp = static_cast<int32_t>(0x2340 - 0x118B);
    writeLe32(buf, p2 + 6, static_cast<uint32_t>(dispCmp));
    buf[p2 + 10] = 0x00;
    uint8_t f2_mid[] = {
        0x74, 0x0A,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0x48, 0x83, 0xC4, 0x28, 0xC3,
        0x48, 0x8D, 0x0D
    };
    std::memcpy(&buf[p2 + 11], f2_mid, sizeof(f2_mid));
    int32_t dispStr = static_cast<int32_t>(0x2100 - 0x119E);
    writeLe32(buf, p2 + 26, static_cast<uint32_t>(dispStr));
    uint8_t f2_tail[] = {0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3};
    std::memcpy(&buf[p2 + 30], f2_tail, sizeof(f2_tail));

    // Stamp valid PE CheckSum
    size_t csumOff = 0;
    uint32_t csum = ComputePeFileCheckSum(buf, &csumOff);
    if (csumOff != 0) writeLe32(buf, csumOff, csum);
    return buf;
}

static void testAntiTamperManifestAndChecksumRepair() {
    // 1. JSON manifest with 1 executable code patch compiles to zero-byte DR0 virtual rule
    const char* jsonDr = R"({
        "schema": "disasmstudio.patch-launcher/v2",
        "targetFileName": "crackme.exe",
        "targetIs64": true,
        "patchStrategy": "zero_byte_dr_virtual",
        "patches": [
            { "rva": "0x1106", "origHex": "7407", "patchedHex": "9090", "isExecutableCode": true }
        ]
    })";
    PatchLauncherManifest m;
    std::string err;
    CHECK(ParseJsonPatchLauncherManifest(jsonDr, m, &err));
    CHECK(m.targetFileName == "crackme.exe");
    CHECK(m.virtualRules.size() == 1);
    CHECK(m.memoryWriteSpans.empty());
    CHECK(!m.useMemoryWriteFallback);
    if (!m.virtualRules.empty()) {
        CHECK(m.virtualRules[0].rva == 0x1106u);
        CHECK(m.virtualRules[0].kind == VirtualPatchKind::RedirectRip);
        CHECK(m.virtualRules[0].targetRva == 0x1108u);
    }

    // 2. Hybrid JSON manifest: 1 .text patch -> DR0 virtual rule, 1 .rdata patch -> memoryWriteSpans
    const char* jsonHybrid = R"({
        "schema": "disasmstudio.patch-launcher/v2",
        "targetFileName": "crackme.exe",
        "targetIs64": true,
        "patchStrategy": "hybrid_dr_plus_data",
        "patches": [
            { "rva": "0x1106", "origHex": "7407", "patchedHex": "EB07", "isExecutableCode": true },
            { "rva": "0x2100", "origHex": "48617368", "patchedHex": "4F4F4F4F", "isExecutableCode": false }
        ]
    })";
    PatchLauncherManifest mh;
    CHECK(ParseJsonPatchLauncherManifest(jsonHybrid, mh, &err));
    CHECK(mh.virtualRules.size() == 1);
    CHECK(mh.memoryWriteSpans.size() == 1);
    CHECK(!mh.useMemoryWriteFallback);
    if (!mh.virtualRules.empty()) {
        CHECK(mh.virtualRules[0].kind == VirtualPatchKind::RedirectRip);
        CHECK(mh.virtualRules[0].targetRva == 0x110Fu);
    }

    // 2b. Default zero-debugger JSON manifest (ram_live_untouched_disk or omitted strategy):
    // uses non-debugger live RAM mode by default while preserving compiled virtualRules for --dr opt-in.
    const char* jsonZeroDebugDefault = R"({
        "schema": "disasmstudio.patch-launcher/v2",
        "targetFileName": "crackme.exe",
        "targetIs64": true,
        "patchStrategy": "ram_live_untouched_disk",
        "patches": [
            { "rva": "0x1106", "origHex": "7407", "patchedHex": "9090", "isExecutableCode": true },
            { "rva": "0x2100", "origHex": "48617368", "patchedHex": "4F4F4F4F", "isExecutableCode": false }
        ]
    })";
    PatchLauncherManifest mZero;
    CHECK(ParseJsonPatchLauncherManifest(jsonZeroDebugDefault, mZero, &err));
    CHECK(mZero.useMemoryWriteFallback);
    CHECK(mZero.memoryWriteSpans.size() == 2);
    CHECK(mZero.virtualRules.size() == 1);

    // 2c. Self-integrity flag parsing & --post-init / --pre-entry / --dr CLI flags in batch launcher
    const char* jsonSelfIntegrity = R"({
        "schema": "disasmstudio.patch-launcher/v2",
        "targetFileName": "signed_app.exe",
        "targetIs64": true,
        "patchStrategy": "ram_live_untouched_disk",
        "hasSelfIntegrityCheck": true,
        "settleDelayMs": 600,
        "patches": [
            { "rva": "0x1106", "origHex": "7407", "patchedHex": "9090", "isExecutableCode": true }
        ]
    })";
    PatchLauncherManifest mSelf;
    CHECK(ParseJsonPatchLauncherManifest(jsonSelfIntegrity, mSelf, &err));
    CHECK(mSelf.useMemoryWriteFallback);
    CHECK(!mSelf.virtualRules.empty());
    CHECK(mSelf.hasSelfIntegrityCheck);
    CHECK(mSelf.settleDelayMs == 600u);
    const std::string batch = BuildPatchLauncherBatchScript("signed_app.exe", "signed_app.dspatch", mSelf);
    CHECK(batch.find("--post-init") != std::string::npos);
    CHECK(batch.find("--pre-entry") != std::string::npos);
    CHECK(batch.find("DS_DEFAULT_MODE=--post-init") != std::string::npos);
    CHECK(batch.find("DS_DEFAULT_MODE=--dr") == std::string::npos);

    // 2d. Omitted settleDelayMs with hasSelfIntegrityCheck defaults to 1200ms;
    // zero-byte DR manifest emits DS_DEFAULT_MODE=--dr by default.
    const char* jsonSelfDefaultSettle = R"({
        "schema": "disasmstudio.patch-launcher/v2",
        "targetFileName": "protected.exe",
        "targetIs64": true,
        "patchStrategy": "zero_byte_dr_virtual",
        "hasSelfIntegrityCheck": true,
        "patches": [
            { "rva": "0x1106", "origHex": "7407", "patchedHex": "9090", "isExecutableCode": true }
        ]
    })";
    PatchLauncherManifest mSelfDef;
    CHECK(ParseJsonPatchLauncherManifest(jsonSelfDefaultSettle, mSelfDef, &err));
    CHECK(mSelfDef.hasSelfIntegrityCheck);
    CHECK(mSelfDef.settleDelayMs == 1200u);
    CHECK(!mSelfDef.useMemoryWriteFallback);
    const std::string drBatch = BuildPatchLauncherBatchScript("protected.exe", "protected.dspatch", mSelfDef);
    CHECK(drBatch.find("DS_DEFAULT_MODE=--dr") != std::string::npos);

    // 2e. Windows cmd.exe parser safety: host paths with parentheses (e.g. Program Files (x86))
    // and log messages with mode info must never sit inside parenthesized compound blocks or
    // `(>>"..." echo ...) 2>nul` redirections that trigger `) was unexpected at this time.`.
    const std::string parenHostBatch = BuildPatchLauncherBatchScript(
        "C:\\Program Files (x86)\\DisasmStudio\\DisasmStudio.exe",
        "crackme (v2).dspatch",
        mSelf);
    CHECK(parenHostBatch.find("(>>") == std::string::npos);
    CHECK(parenHostBatch.find(") else (") == std::string::npos);
    CHECK(parenHostBatch.find("for %%A in (%*)") == std::string::npos);
    CHECK(parenHostBatch.find("call :ds_scan_args %*") != std::string::npos);
    CHECK(parenHostBatch.find("setlocal EnableDelayedExpansion") != std::string::npos);
    CHECK(parenHostBatch.find("DS_LOG_MSG=%~3") != std::string::npos);
    CHECK(parenHostBatch.find("C:\\Program Files (x86)\\DisasmStudio\\DisasmStudio.exe") != std::string::npos);
    CHECK(parenHostBatch.find("mode=post_init_ram") != std::string::npos);
    // Verify no line contains an unquoted closing parenthesis after an `if ... (` compound opener
    {
        size_t pos = 0;
        while (pos < parenHostBatch.size()) {
            size_t eol = parenHostBatch.find('\n', pos);
            if (eol == std::string::npos) eol = parenHostBatch.size();
            std::string line = parenHostBatch.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            // No compound `if ... (` or `) else` blocks anywhere in the launcher
            if (line.rfind("if ", 0) == 0) {
                CHECK(line.find(" (") == std::string::npos);
            }
            CHECK(line.find("2>nul echo") != std::string::npos || line.find(">>\"%DS_LOG%\"") == std::string::npos);
            pos = (eol < parenHostBatch.size()) ? eol + 1 : eol;
        }
    }

    // 3. PE CheckSum & FORCE_INTEGRITY repair on patched PE bytes
    auto pe = buildTwoStageStateGatePe64();
    uint32_t oldCsum = ComputePeFileCheckSum(pe);
    CHECK(oldCsum != 0);
    // Patch byte at 0x506 (74 07 -> 90 90)
    pe[0x506] = 0x90;
    pe[0x507] = 0x90;
    auto rep = RepairPatchedPeIntegrityHeadersInPlace(pe, true, true);
    CHECK(rep.isPe);
    CHECK(rep.forceIntegrityCleared);
    CHECK(rep.checkSumUpdated);
    CHECK(rep.newCheckSum == ComputePeFileCheckSum(pe));
}

static void testBackwardStateGateTracer() {
    auto pe = buildTwoStageStateGatePe64();
    const auto pePath = std::filesystem::temp_directory_path() / "ds_two_stage_crackme_test.exe";
    {
        std::ofstream out(pePath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(pe.data()), static_cast<std::streamsize>(pe.size()));
    }
    BinaryFile bin;
    CHECK(bin.load(pePath.string()));
    std::error_code rmEc;
    std::filesystem::remove(pePath, rmEc);

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001100ULL, 0x20u, "init_username_hasher_stage"},
        {0x140001180ULL, 0x30u, "submit_hash_stage_check"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, "Hashing algorithm hasn't started - complete username stage first"},
    };

    // Trace from the error string VA (decoder-free fallback path)
    auto trace = TracePrerequisiteStateDependency(
        bin, nullptr, 0x140002100ULL, funcs, strs,
        "Hashing algorithm hasn't started - complete username stage first");
    CHECK(trace.valid);
    CHECK(trace.hasCheckedVarVA);
    CHECK(trace.checkedVarVA == 0x140002340ULL);
    CHECK(!trace.whyNaivePatchFails.empty());
    CHECK(!trace.writers.empty());
    if (!trace.writers.empty()) {
        const auto& w = trace.writers[0];
        CHECK(w.functionName == "init_username_hasher_stage");
        CHECK(w.writeVA == 0x140001108ULL);
        CHECK(w.isEnablingWrite);
        CHECK(w.hasEnablerGate);
        CHECK(w.enablerGateVA == 0x140001106ULL);
    }

    // Automatic StateGate detection inside AnalyzeStartupRequirements + lock-risk guard
    PackerReport cleanPacker;
    auto report = AnalyzeStartupRequirements(bin, nullptr, cleanPacker, pe, funcs, strs);
    bool foundStateGate = false;
    const StartupRequirement* stateGateReq = nullptr;
    for (const auto& req : report.requirements) {
        if (req.kind == StartupReqKind::StateGate && req.dependencyTrace.valid &&
            req.dependencyTrace.checkedVarVA == 0x140002340ULL) {
            foundStateGate = true;
            stateGateReq = &req;
            break;
        }
    }
    CHECK(foundStateGate);
    if (stateGateReq) {
        CHECK(stateGateReq->mayLockProcessIfSkipped);
        CHECK(stateGateReq->stageOrder >= 1);
        auto refusedPlan = BuildStartupRequirementPatchPlan(
            bin, nullptr, *stateGateReq, "", StartupPatchStrategy::ForceValidatorReturnTrue);
        CHECK(!refusedPlan.ok);
    }

    // AnalyzeFunctionStartLockRisk flags global state writers (init_username_hasher_stage)
    auto initRisk = AnalyzeFunctionStartLockRisk(bin, funcs[0].address, funcs[0].size);
    CHECK(initRisk.mayLockProcessIfSkipped);
    CHECK(!initRisk.criticalSideEffects.empty());

    // Direct Function-Start Trace from init_username_hasher_stage VA
    auto fnStartTrace = TracePrerequisiteStateDependency(
        bin, nullptr, 0x140001100ULL, funcs, strs, "");
    CHECK(fnStartTrace.valid);
    CHECK(fnStartTrace.isFunctionStartTrace);
    CHECK(fnStartTrace.targetFunctionVA == 0x140001100ULL);
    CHECK(fnStartTrace.targetFunctionName == "init_username_hasher_stage");
    CHECK(!fnStartTrace.lockImpactSummary.empty());
    CHECK(!fnStartTrace.writers.empty());

    // Inter-procedural Function Start Readiness & Process-Lock Audit
    CHECK(!report.functionReadiness.empty());
    bool foundInitReadiness = false;
    for (const auto& fr : report.functionReadiness) {
        if (fr.functionName == "init_username_hasher_stage") {
            foundInitReadiness = true;
            CHECK(fr.mayLockProcess);
            CHECK(!fr.stateVarsWritten.empty());
            CHECK(!fr.downstreamDependents.empty());
            if (!fr.downstreamDependents.empty()) {
                CHECK(fr.downstreamDependents[0].functionName == "submit_hash_stage_check");
            }
            break;
        }
    }
    CHECK(foundInitReadiness);

    // Broadened generic global state-flag gate discovery WITHOUT any "hasn't started" strings
    std::vector<StartupStringRef> emptyStrs;
    auto genericReport = AnalyzeStartupRequirements(bin, nullptr, cleanPacker, pe, funcs, emptyStrs);
    bool foundGenericStateGate = false;
    for (const auto& req : genericReport.requirements) {
        if (req.kind == StartupReqKind::StateGate) {
            foundGenericStateGate = true;
            CHECK(!req.decodedConditionInsn.empty());
            CHECK(req.hasBranchTargets);
            break;
        }
    }
    CHECK(foundGenericStateGate);

    // Direct String -> Controlling Gate route (bonus: jump straight from string to gate)
    const auto strRoutes = FindGatesRoutingToString(
        bin, nullptr, 0x140002100ULL, funcs, {},
        "Hashing algorithm hasn't started - complete username stage first");
    CHECK(!strRoutes.empty());
    if (!strRoutes.empty()) {
        CHECK(strRoutes[0].stringVA == 0x140002100ULL);
        CHECK(strRoutes[0].callerHops == 0);
        CHECK(strRoutes[0].gateVA == 0x14000118BULL);
        CHECK(strRoutes[0].gateJumpsToString);
        CHECK(strRoutes[0].refFunctionName == "submit_hash_stage_check");
    }

    // Multi-stage Unstarted Function Prerequisite Diagnosis (pristine: no patch conflict)
    const auto diagPristine = DiagnoseUnstartedFunctionPrerequisites(
        bin, nullptr, 0x140001180ULL, pe, funcs, strs);
    CHECK(diagPristine.valid);
    CHECK(diagPristine.targetFunctionVA == 0x140001180ULL);
    CHECK(!diagPristine.hasActivePatchConflict);
    CHECK(!diagPristine.stateDependencies.empty());
    if (!diagPristine.stateDependencies.empty()) {
        const auto& dep = diagPristine.stateDependencies[0];
        CHECK(dep.stateVarVA == 0x140002340ULL);
        CHECK(dep.guardedEarlyExit);
        CHECK(!dep.writers.empty());
        if (!dep.writers.empty()) {
            CHECK(dep.writers[0].functionName == "init_username_hasher_stage");
            CHECK(dep.writers[0].hasEnablerGate);
            CHECK(dep.writers[0].enablerGateVA == 0x140001106ULL);
        }
    }

    // Multi-stage Active-Patch Conflict Diagnosis:
    // Apply an early-return patch (`mov eax, 1; ret`) at init_username_hasher_stage (0x140001100)
    // so the login/init function returns early BEFORE writing g_hash_ready @ 0x140001108.
    std::vector<uint8_t> patchedPe = pe;
    const uint8_t forceRet1[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
    std::memcpy(patchedPe.data() + 0x500, forceRet1, sizeof(forceRet1));
    const auto patchedPath = std::filesystem::temp_directory_path() / "ds_two_stage_patched_conflict.exe";
    {
        std::ofstream out(patchedPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(patchedPe.data()), static_cast<std::streamsize>(patchedPe.size()));
    }
    BinaryFile patchedBin;
    CHECK(patchedBin.load(patchedPath.string()));
    std::filesystem::remove(patchedPath, rmEc);

    const auto diagConflict = DiagnoseUnstartedFunctionPrerequisites(
        patchedBin, nullptr, 0x140002100ULL, pe, funcs, strs);
    CHECK(diagConflict.valid);
    CHECK(diagConflict.targetFunctionVA == 0x140001180ULL);
    CHECK(diagConflict.hasActivePatchConflict);
    CHECK(!diagConflict.activePatchConflicts.empty());
    CHECK(!diagConflict.stateDependencies.empty());
    if (!diagConflict.stateDependencies.empty()) {
        CHECK(diagConflict.stateDependencies[0].bypassedByActivePatch);
        CHECK(diagConflict.stateDependencies[0].conflictingPatchVA == 0x140001100ULL);
    }
    CHECK(!diagConflict.orderedFixPlan.empty());
    if (!diagConflict.orderedFixPlan.empty()) {
        CHECK(diagConflict.orderedFixPlan[0].find("PATCH CONFLICT") != std::string::npos);
    }
}

static void testPersistentAnalysisCacheRoundTrip() {
    const auto tmpDir = std::filesystem::temp_directory_path() / "ds_cache_unit_test";
    std::error_code ec;
    std::filesystem::remove_all(tmpDir, ec);
    ::setenv("DS_PROJECTS_DIR", tmpDir.string().c_str(), 1);

    AnalysisCacheKey key;
    key.pass = AnalysisCachePass::Strings;
    key.pristineHash = 0x123456789ABCDEF0ULL;
    key.orderedPatchDigest = 0x0FEDCBA987654321ULL;
    key.schemaVersion = kAnalysisSchemaVersion;

    StringsAnalysisOutput out;
    out.strings.push_back({0x140002100ULL, "Hashing algorithm hasn't started", false, false});
    out.strings.push_back({0x140002200ULL, "operator_alice", false, false});
    CHECK(SavePersistentAnalysisCache(key, out));

    StringsAnalysisOutput loaded;
    CHECK(LoadPersistentAnalysisCache(key, loaded));
    CHECK(loaded.strings.size() == 2);
    CHECK(loaded.strings[0].address == 0x140002100ULL);
    CHECK(loaded.strings[0].text == "Hashing algorithm hasn't started");
    CHECK(loaded.strings[1].text == "operator_alice");

    // Mutating orderedPatchDigest must invalidate cleanly
    AnalysisCacheKey mutatedKey = key;
    mutatedKey.orderedPatchDigest ^= 0xFFULL;
    StringsAnalysisOutput shouldFail;
    CHECK(!LoadPersistentAnalysisCache(mutatedKey, shouldFail));

    // Corrupting payload byte on disk must fail checksum validation
    const auto path = PersistentAnalysisCachePath(key);
    {
        std::fstream f(path, std::ios::in | std::ios::out | std::ios::binary);
        CHECK(f.good());
        f.seekg(0, std::ios::end);
        const std::streamoff sz = f.tellg();
        CHECK(sz > 16);
        f.seekp(sz - 4);
        char bad = 0x7F;
        f.write(&bad, 1);
    }
    StringsAnalysisOutput corrupted;
    CHECK(!LoadPersistentAnalysisCache(key, corrupted));

    // FunctionsAnalysisOutput round-trip
    AnalysisCacheKey fnKey = key;
    fnKey.pass = AnalysisCachePass::Functions;
    FunctionsAnalysisOutput fnOut;
    FuncResult fr;
    fr.address = 0x140001100ULL;
    fr.size = 0x20;
    fr.name = "init_username_hasher_stage";
    fr.guessed = true;
    fr.reason = "writes state flag";
    fr.nameEvidence.confidence = NameConfidence::Medium;
    fnOut.functions.push_back(fr);
    fnOut.summary = "1 function";
    CHECK(SavePersistentAnalysisCache(fnKey, fnOut));

    FunctionsAnalysisOutput fnLoaded;
    CHECK(LoadPersistentAnalysisCache(fnKey, fnLoaded));
    CHECK(fnLoaded.functions.size() == 1);
    CHECK(fnLoaded.functions[0].name == "init_username_hasher_stage");
    CHECK(fnLoaded.functions[0].guessed);
    CHECK(fnLoaded.summary == "1 function");

    // XrefAnalysisOutput round-trip
    AnalysisCacheKey xrKey = key;
    xrKey.pass = AnalysisCachePass::Xref;
    XrefAnalysisOutput xrOut;
    auto xrIdx = std::make_shared<XrefIndex>();
    xrIdx->toTarget[0x140002340ULL] = {0x140001108ULL, 0x140001184ULL};
    xrIdx->accessOf[0x140001108ULL] = 2;
    xrIdx->accessOf[0x140001184ULL] = 1;
    xrOut.xref = xrIdx;
    xrOut.xrefImageRevision = 7;
    CHECK(SavePersistentAnalysisCache(xrKey, xrOut));

    XrefAnalysisOutput xrLoaded;
    CHECK(LoadPersistentAnalysisCache(xrKey, xrLoaded));
    CHECK(xrLoaded.xref != nullptr);
    if (xrLoaded.xref) {
        CHECK(xrLoaded.xref->edgeCount() == 2);
        const auto* srcs = xrLoaded.xref->sources(0x140002340ULL);
        CHECK(srcs != nullptr && srcs->size() == 2);
    }

    // CallGraphAnalysisOutput round-trip
    AnalysisCacheKey cgKey = key;
    cgKey.pass = AnalysisCachePass::CallGraph;
    CallGraphAnalysisOutput cgOut;
    cgOut.callEdges.push_back({0x140001100ULL, 0x140001180ULL});
    CHECK(SavePersistentAnalysisCache(cgKey, cgOut));

    CallGraphAnalysisOutput cgLoaded;
    CHECK(LoadPersistentAnalysisCache(cgKey, cgLoaded));
    CHECK(cgLoaded.callEdges.size() == 1);
    if (!cgLoaded.callEdges.empty()) {
        CHECK(cgLoaded.callEdges[0].from == 0x140001100ULL);
        CHECK(cgLoaded.callEdges[0].to == 0x140001180ULL);
    }

    // IntentAnalysisOutput (crypto/hash/algorithm signatures) round-trip
    AnalysisCacheKey inKey = key;
    inKey.pass = AnalysisCachePass::Intent;
    IntentAnalysisOutput inOut;
    AlgoMatch am;
    am.name = "SHA-256";
    am.category = "hash";
    am.detail = "Matched SHA-256 K-table constants";
    am.address = 0x140002400ULL;
    am.addressValid = true;
    am.confidence = 0.96f;
    AlgoXref ax;
    ax.funcAddress = 0x140001100ULL;
    ax.funcName = "init_username_hasher_stage";
    ax.refInsn = 0x140001120ULL;
    ax.funcAddressValid = true;
    ax.refInsnValid = true;
    am.referencedBy.push_back(ax);
    inOut.algos.push_back(am);
    CHECK(SavePersistentAnalysisCache(inKey, inOut));

    IntentAnalysisOutput inLoaded;
    CHECK(LoadPersistentAnalysisCache(inKey, inLoaded));
    CHECK(inLoaded.algos.size() == 1);
    if (!inLoaded.algos.empty()) {
        CHECK(inLoaded.algos[0].name == "SHA-256");
        CHECK(inLoaded.algos[0].category == "hash");
        CHECK(inLoaded.algos[0].address == 0x140002400ULL);
        CHECK(inLoaded.algos[0].addressValid);
        CHECK(inLoaded.algos[0].referencedBy.size() == 1);
        CHECK(inLoaded.algos[0].referencedBy[0].funcName == "init_username_hasher_stage");
    }

    // Static application discovery snapshot round-trip (Java + Runtime + Packer + Firmware)
    PersistentStaticDiscoveryKey discKey;
    discKey.pristineHash = key.pristineHash;
    discKey.orderedPatchDigest = key.orderedPatchDigest;
    discKey.mappingDigest = 0xAABBCCDDEEFF0011ULL;
    discKey.schemaVersion = kAnalysisSchemaVersion;

    PersistentStaticDiscoverySnapshot discOut;
    discOut.java.kind = JavaWrapKind::Jpackage;
    discOut.java.isJar = true;
    discOut.java.mainClass = "com.example.PortalMain";
    discOut.java.detail = "jpackage launcher";
    discOut.runtime.wrapperLikely = true;
    discOut.runtime.wrapperRuntime = ".NET 8.0";
    discOut.runtime.wrapperConfidence = 0.92f;
    discOut.runtime.wrapperDetail = ".NET 8.0 single-file";
    discOut.packer.applicable = true;
    discOut.packer.verdict = PackerVerdict::Packed;
    PackerIdentification upxFam;
    upxFam.family = "UPX";
    upxFam.version = "4.2";
    upxFam.confidence = 0.98f;
    discOut.packer.families.push_back(upxFam);
    discOut.packer.summary = "UPX 4.2";
    discOut.firmware.kinds = FirmwareKind::UefiFirmware;
    discOut.firmware.primaryKind = FirmwareKind::UefiFirmware;
    discOut.firmware.mappingEvidence = "UEFI FV header";
    CHECK(SavePersistentStaticDiscovery(discKey, discOut));

    PersistentStaticDiscoverySnapshot discLoaded;
    CHECK(LoadPersistentStaticDiscovery(discKey, discLoaded));
    CHECK(discLoaded.java.kind == JavaWrapKind::Jpackage && discLoaded.java.mainClass == "com.example.PortalMain");
    CHECK(discLoaded.runtime.wrapperLikely && discLoaded.runtime.wrapperRuntime == ".NET 8.0");
    CHECK(discLoaded.packer.verdict == PackerVerdict::Packed &&
          discLoaded.packer.families.size() == 1 &&
          discLoaded.packer.families[0].family == "UPX");
    CHECK(discLoaded.firmware.detected() && discLoaded.firmware.primaryKind == FirmwareKind::UefiFirmware);

    // Mutating mappingDigest must invalidate static discovery cleanly
    PersistentStaticDiscoveryKey badDiscKey = discKey;
    badDiscKey.mappingDigest ^= 1ULL;
    PersistentStaticDiscoverySnapshot discMiss;
    CHECK(!LoadPersistentStaticDiscovery(badDiscKey, discMiss));

    // Capabilities & embedded payload descriptor cache round-trip
    std::vector<Capability> capsOut;
    Capability cap;
    cap.name = "SHA-256 constant table";
    cap.category = "crypto";
    cap.confidence = 0.95f;
    cap.address = 0x140002400ULL;
    cap.addressValid = true;
    cap.detail = "64-round K constants";
    cap.analyzer = "AlgoScan";
    cap.addresses = {0x140002400ULL};
    cap.hitCount = 1;
    auto emb = std::make_shared<EmbeddedPayload>();
    emb->encoding = PayloadEncoding::Xor;
    emb->offset = 0x900;
    emb->encodedSize = 0x200;
    emb->decodedSize = 0x200;
    emb->xorKey = {0x5A, 0xA5};
    emb->detail = "XOR embedded stage";
    cap.payload = emb;
    capsOut.push_back(cap);
    CHECK(SavePersistentCapabilities(discKey, capsOut));

    std::vector<Capability> capsLoaded;
    CHECK(LoadPersistentCapabilities(discKey, capsLoaded));
    CHECK(capsLoaded.size() == 1);
    if (!capsLoaded.empty()) {
        CHECK(capsLoaded[0].name == "SHA-256 constant table");
        CHECK(capsLoaded[0].category == "crypto");
        CHECK(capsLoaded[0].payload != nullptr);
        if (capsLoaded[0].payload) {
            CHECK(capsLoaded[0].payload->encoding == PayloadEncoding::Xor);
            CHECK(capsLoaded[0].payload->offset == 0x900);
            CHECK(capsLoaded[0].payload->xorKey.size() == 2 && capsLoaded[0].payload->xorKey[0] == 0x5A);
        }
    }

    // Cache inspection and binary-scoped purge
    const auto beforePurge = InspectPersistentAnalysisCache();
    CHECK(beforePurge.fileCount >= 6);
    CHECK(beforePurge.totalBytes > 0);
    const size_t removed = PurgePersistentAnalysisCacheForBinary(key.pristineHash);
    CHECK(removed >= 6);
    const auto afterPurge = InspectPersistentAnalysisCache();
    CHECK(afterPurge.fileCount == 0);

    std::filesystem::remove_all(tmpDir, ec);
}

static void testArtifactWriteResultAlignment() {
    ArtifactWriteResult def;
    CHECK(!def.success);
    CHECK(def.error.empty());
    CHECK(def.message.empty());
    CHECK(def.diagnosticMessage().empty());

    ArtifactWriteResult errRes(false, std::filesystem::path("out.exe"), 0, "disk full");
    CHECK(!errRes.success);
    CHECK(errRes.path == std::filesystem::path("out.exe"));
    CHECK(errRes.error == "disk full");
    CHECK(errRes.message == "disk full");
    CHECK(errRes.diagnosticMessage() == "disk full");

    ArtifactWriteResult warnRes(true, std::filesystem::path("out.exe"), 128, "", "checksum repaired");
    CHECK(warnRes.success);
    CHECK(warnRes.bytes == 128);
    CHECK(warnRes.warning == "checksum repaired");
    CHECK(warnRes.message == "checksum repaired");
    CHECK(warnRes.diagnosticMessage() == "checksum repaired");

    ArtifactWriteResult customMsg(false, std::filesystem::path("out.exe"), 0, "err", "warn", "explicit msg");
    CHECK(customMsg.message == "explicit msg");
    CHECK(customMsg.diagnosticMessage() == "explicit msg");
}

static std::vector<uint8_t> buildCrackmeLoginAndUsernameHashPe64() {
    auto buf = buildTwoStageStateGatePe64();
    // Overwrite strings in .rdata (file off 0x800 == RVA 0x2000)
    const char* sNotStarted = "Hashing algorithm hasn't started - complete login first";
    const char* sPass       = "Access Granted - username hash matched!";
    const char* sWrong      = "Wrong username hash";
    std::memcpy(&buf[0x900], sNotStarted, std::strlen(sNotStarted) + 1); // RVA 0x2100
    std::memcpy(&buf[0x960], sPass,       std::strlen(sPass) + 1);       // RVA 0x2160
    std::memcpy(&buf[0x9A0], sWrong,      std::strlen(sWrong) + 1);      // RVA 0x21A0

    // Function 2: username_hash_compare_page @ RVA 0x1180 (file off 0x580)
    //   0x1180: 48 83 EC 28          sub rsp, 0x28
    //   0x1184: 80 3D <disp> 00      cmp byte ptr [0x2340], 0          (next RIP 0x118B)
    //   0x118B: 74 26                je 0x11B3 (not_started)
    //   0x118D: 3D C5 9D 1C 81       cmp eax, 0x811C9DC5               (FNV-1a hash compare)
    //   0x1192: 75 11                jne 0x11A5 (wrong hash)
    //   0x1194: 48 8D 0D <disp>      lea rcx, [0x2160] ("Access Granted") (next RIP 0x119B)
    //   0x119B: B8 01 00 00 00       mov eax, 1
    //   0x11A0: 48 83 C4 28 C3       add rsp, 0x28; ret
    //   0x11A5: 48 8D 0D <disp>      lea rcx, [0x21A0] ("Wrong username hash") (next RIP 0x11AC)
    //   0x11AC: 31 C0 48 83 C4 28 C3 xor eax, eax; add rsp, 0x28; ret
    //   0x11B3: 48 8D 0D <disp>      lea rcx, [0x2100] ("Hashing algorithm hasn't started") (next RIP 0x11BA)
    //   0x11BA: 31 C0 48 83 C4 28 C3 xor eax, eax; add rsp, 0x28; ret
    size_t p2 = 0x580;
    std::memset(&buf[p2], 0x90, 0x60);
    // 0x1180..0x118A
    uint8_t h0[] = {0x48, 0x83, 0xEC, 0x28, 0x80, 0x3D};
    std::memcpy(&buf[p2], h0, sizeof(h0));
    writeLe32(buf, p2 + 6, static_cast<uint32_t>(static_cast<int32_t>(0x2340 - 0x118B)));
    buf[p2 + 10] = 0x00;
    // 0x118B: je 0x11B3 (rel8 = 0x26)
    buf[p2 + 11] = 0x74; buf[p2 + 12] = 0x26;
    // 0x118D: cmp eax, 0x811C9DC5
    uint8_t cmpHash[] = {0x3D, 0xC5, 0x9D, 0x1C, 0x81};
    std::memcpy(&buf[p2 + 13], cmpHash, sizeof(cmpHash));
    // 0x1192: jne 0x11A5 (rel8 = 0x11)
    buf[p2 + 18] = 0x75; buf[p2 + 19] = 0x11;
    // 0x1194: lea rcx, [0x2160]
    buf[p2 + 20] = 0x48; buf[p2 + 21] = 0x8D; buf[p2 + 22] = 0x0D;
    writeLe32(buf, p2 + 23, static_cast<uint32_t>(static_cast<int32_t>(0x2160 - 0x119B)));
    // 0x119B: mov eax, 1; add rsp, 0x28; ret
    uint8_t passRet[] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xC4, 0x28, 0xC3};
    std::memcpy(&buf[p2 + 27], passRet, sizeof(passRet));
    // 0x11A5: lea rcx, [0x21A0]
    buf[p2 + 37] = 0x48; buf[p2 + 38] = 0x8D; buf[p2 + 39] = 0x0D;
    writeLe32(buf, p2 + 40, static_cast<uint32_t>(static_cast<int32_t>(0x21A0 - 0x11AC)));
    // 0x11AC: xor eax, eax; add rsp, 0x28; ret
    uint8_t failRet[] = {0x31, 0xC0, 0x48, 0x83, 0xC4, 0x28, 0xC3};
    std::memcpy(&buf[p2 + 44], failRet, sizeof(failRet));
    // 0x11B3: lea rcx, [0x2100]
    buf[p2 + 51] = 0x48; buf[p2 + 52] = 0x8D; buf[p2 + 53] = 0x0D;
    writeLe32(buf, p2 + 54, static_cast<uint32_t>(static_cast<int32_t>(0x2100 - 0x11BA)));
    // 0x11BA: xor eax, eax; add rsp, 0x28; ret
    std::memcpy(&buf[p2 + 58], failRet, sizeof(failRet));
    return buf;
}

static void testCrackmeLoginHashHelperAndPatchGenerator() {
    const auto pristinePe = buildCrackmeLoginAndUsernameHashPe64();
    const auto pePath = std::filesystem::temp_directory_path() / "ds_crackme_login_hash_helper_test.exe";
    auto loadBytesAsBin = [&](const std::vector<uint8_t>& data, BinaryFile& outBin) -> bool {
        {
            std::ofstream out(pePath, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        }
        const bool ok = outBin.load(pePath.string());
        std::error_code ec;
        std::filesystem::remove(pePath, ec);
        return ok;
    };

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001100ULL, 0x20u, "login_page_check"},
        {0x140001180ULL, 0x50u, "username_hash_compare_page"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, "Hashing algorithm hasn't started - complete login first"},
        {0x140002160ULL, "Access Granted - username hash matched!"},
        {0x1400021A0ULL, "Wrong username hash"},
    };

    // 1. Pristine binary: auto-detects Login Gate, Hash Stage, Compare Gate + generates ordered patch bundle
    BinaryFile pristineBin;
    CHECK(loadBytesAsBin(pristinePe, pristineBin));

    // Quick-navigation from "Access Granted" string straight to comparison gate 0x140001192
    const auto passRoutes = FindGatesRoutingToString(
        pristineBin, nullptr, 0x140002160ULL, funcs, {}, "Access Granted - username hash matched!");
    CHECK(!passRoutes.empty());
    if (!passRoutes.empty()) {
        CHECK(passRoutes[0].gateVA == 0x140001192ULL);
        CHECK(!passRoutes[0].gateJumpsToString);
        CHECK(passRoutes[0].refFunctionName == "username_hash_compare_page");
    }

    const auto plan = AnalyzeAndBuildCrackmeLoginHashPlan(
        pristineBin, nullptr, pristinePe, funcs, strs);
    CHECK(plan.valid);
    CHECK(plan.loginGate.found);
    CHECK(plan.loginGate.functionName == "login_page_check");
    CHECK(plan.loginGate.gateVA == 0x140001106ULL);
    CHECK(plan.loginGate.hasStatefulSideEffects);
    CHECK(plan.hashStage.found);
    CHECK(plan.hashStage.functionName == "username_hash_compare_page");
    CHECK(plan.compareGate.found);
    CHECK(plan.compareGate.gateVA == 0x140001192ULL);
    CHECK(!plan.compareGate.gateJumpsToPass);
    CHECK(!plan.hashStageDiagnosis.hasActivePatchConflict);
    CHECK(plan.patchSteps.size() >= 2u);

    bool hasLoginStep = false;
    bool hasCompareStep = false;
    for (const auto& st : plan.patchSteps) {
        if (st.role == CrackmePatchStepRole::PreserveLoginAndBypassGate && st.targetVA == 0x140001106ULL) {
            hasLoginStep = true;
            CHECK(!st.alreadySatisfied);
            CHECK(st.patchedBytes == std::vector<uint8_t>({0x90, 0x90}));
            CHECK(!st.preservedSideEffects.empty());
        }
        if (st.role == CrackmePatchStepRole::ForceHashComparePass && st.targetVA == 0x140001192ULL) {
            hasCompareStep = true;
            CHECK(!st.alreadySatisfied);
            CHECK(st.patchedBytes == std::vector<uint8_t>({0x90, 0x90}));
        }
    }
    CHECK(hasLoginStep);
    CHECK(hasCompareStep);

    // 2. Broken binary: active `mov eax, 1; ret` at login_page_check (0x140001100) skips g_hash_ready!
    auto brokenPe = pristinePe;
    const uint8_t badEarlyRet[6] = {0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3};
    std::memcpy(&brokenPe[0x500], badEarlyRet, sizeof(badEarlyRet));
    BinaryFile brokenBin;
    CHECK(loadBytesAsBin(brokenPe, brokenBin));

    const auto recoveryPlan = AnalyzeAndBuildCrackmeLoginHashPlan(
        brokenBin, nullptr, pristinePe, funcs, strs);
    CHECK(recoveryPlan.valid);
    CHECK(recoveryPlan.hashStageDiagnosis.hasActivePatchConflict);
    CHECK(!recoveryPlan.patchSteps.empty());
    CHECK(recoveryPlan.patchSteps.front().role == CrackmePatchStepRole::RevertConflictingPatch);
    CHECK(recoveryPlan.patchSteps.front().targetVA == 0x140001100ULL);
    CHECK(recoveryPlan.patchSteps.front().patchedBytes.size() == 6u);

    // Apply all generated recovery steps in order and verify conflict disappears + gates turn SATISFIED
    auto fixedPe = brokenPe;
    for (const auto& st : recoveryPlan.patchSteps) {
        uint64_t off = 0;
        CHECK(brokenBin.vaToOffset(st.targetVA, off));
        if (off + st.patchedBytes.size() <= fixedPe.size()) {
            std::memcpy(&fixedPe[static_cast<size_t>(off)], st.patchedBytes.data(), st.patchedBytes.size());
        }
    }
    BinaryFile fixedBin;
    CHECK(loadBytesAsBin(fixedPe, fixedBin));
    const auto afterFixPlan = AnalyzeAndBuildCrackmeLoginHashPlan(
        fixedBin, nullptr, pristinePe, funcs, strs);
    CHECK(afterFixPlan.valid);
    CHECK(!afterFixPlan.hashStageDiagnosis.hasActivePatchConflict);
    // Apply any remaining newly-unmasked gate steps (e.g., login gate 0x1106 that was previously masked by badEarlyRet)
    for (const auto& st : afterFixPlan.patchSteps) {
        if (st.alreadySatisfied) continue;
        uint64_t off = 0;
        CHECK(fixedBin.vaToOffset(st.targetVA, off));
        if (off + st.patchedBytes.size() <= fixedPe.size()) {
            std::memcpy(&fixedPe[static_cast<size_t>(off)], st.patchedBytes.data(), st.patchedBytes.size());
        }
    }
    BinaryFile finalBin;
    CHECK(loadBytesAsBin(fixedPe, finalBin));
    const auto finalPlan = AnalyzeAndBuildCrackmeLoginHashPlan(
        finalBin, nullptr, pristinePe, funcs, strs);
    CHECK(finalPlan.valid);
    CHECK(!finalPlan.hashStageDiagnosis.hasActivePatchConflict);
    for (const auto& st : finalPlan.patchSteps) {
        CHECK(st.alreadySatisfied);
    }

    // 3. Generalized multi-stage pipeline with NO login/username/hash keywords at all:
    //    Stage 1: init_license_session (writes shared state flag @ 0x140002340 behind gate 0x140001106)
    //    Stage 2 + 3: decrypt_payload_worker (checks state flag, then compares key at 0x140001192)
    std::vector<StartupFunctionSpan> genericFuncs = {
        {0x140001100ULL, 0x20u, "init_license_session"},
        {0x140001180ULL, 0x50u, "decrypt_payload_worker"},
    };
    std::vector<StartupStringRef> genericStrs = {
        {0x140002100ULL, "Payload worker not ready - run initialization first"},
        {0x140002160ULL, "License verified - module unlocked"},
        {0x1400021A0ULL, "Invalid unlock token"},
    };
    const auto genericPlan = AnalyzeAndBuildCrackmeLoginHashPlan(
        pristineBin, nullptr, pristinePe, genericFuncs, genericStrs);
    CHECK(genericPlan.valid);
    CHECK(genericPlan.loginGate.found);
    CHECK(genericPlan.loginGate.functionName == "init_license_session");
    CHECK(genericPlan.loginGate.gateVA == 0x140001106ULL);
    CHECK(genericPlan.hashStage.found);
    CHECK(genericPlan.hashStage.functionName == "decrypt_payload_worker");
    CHECK(genericPlan.compareGate.found);
    CHECK(genericPlan.compareGate.gateVA == 0x140001192ULL);
    CHECK(genericPlan.patchSteps.size() >= 2u);
    CHECK(std::string(CrackmePatchStepRoleName(CrackmePatchStepRole::PreserveLoginAndBypassGate)) == "UPSTREAM GATE");
    CHECK(std::string(CrackmePatchStepRoleName(CrackmePatchStepRole::EnableHashStageStart)) == "START STAGE");
    CHECK(std::string(CrackmePatchStepRoleName(CrackmePatchStepRole::ForceHashComparePass)) == "FINAL GATE");
}

static void testStartupStateDependencyGraph() {
    auto basePe = buildCrackmeLoginAndUsernameHashPe64();
    // Overwrite .text (raw 0x400, VA 0x140001000) and .rdata (raw 0x800, VA 0x140002000)
    // with a 3-function startup initialization chain:
    //   bootstrap_app (0x140001040):
    //     0x140001040: test ecx, ecx           (85 C9)
    //     0x140001042: je +0x05                (74 05)  -> skips call init_platform_manager!
    //     0x140001044: call 0x140001100        (E8 B7 00 00 00)
    //     0x140001049: ret                     (C3)
    //   init_platform_manager (0x140001100):   [unconditional writer!]
    //     0x140001100: mov byte [rip+0x1239],1 (C6 05 39 12 00 00 01) -> 0x140002340
    //     0x140001107: ret                     (C3)
    //   use_platform_feature (0x140001180):
    //     0x140001180: cmp byte [rip+0x11B9],0 (80 3D B9 11 00 00 00) -> 0x140002340
    //     0x140001187: je +0x06                (74 06) -> 0x14000118F
    //     0x140001189: mov eax, 1              (B8 01 00 00 00)
    //     0x14000118E: ret                     (C3)
    //     0x14000118F: lea rax, [rip+0x0F6A]   (48 8D 05 6A 0F 00 00) -> 0x140002100
    //     0x140001196: xor eax, eax            (31 C0)
    //     0x140001198: ret                     (C3)
    std::memset(&basePe[0x400], 0xCC, 0x400);
    std::memset(&basePe[0x800], 0x00, 0x400);

    const uint8_t fnBootstrap[] = {
        0x85, 0xC9,                         // test ecx, ecx
        0x74, 0x05,                         // je +5 (skips call)
        0xE8, 0xB7, 0x00, 0x00, 0x00,       // call 0x140001100
        0xC3                                // ret
    };
    std::memcpy(&basePe[0x440], fnBootstrap, sizeof(fnBootstrap));

    const uint8_t fnInitMgr[] = {
        0xC6, 0x05, 0x39, 0x12, 0x00, 0x00, 0x01, // mov byte ptr [0x140002340], 1
        0xC3                                      // ret
    };
    std::memcpy(&basePe[0x500], fnInitMgr, sizeof(fnInitMgr));

    const uint8_t fnUseMgr[] = {
        0x80, 0x3D, 0xB9, 0x11, 0x00, 0x00, 0x00, // cmp byte ptr [0x140002340], 0
        0x74, 0x06,                               // je 0x14000118F
        0xB8, 0x01, 0x00, 0x00, 0x00,             // mov eax, 1
        0xC3,                                     // ret
        0x48, 0x8D, 0x05, 0x6A, 0x0F, 0x00, 0x00, // lea rax, [0x140002100]
        0x31, 0xC0,                               // xor eax, eax
        0xC3                                      // ret
    };
    std::memcpy(&basePe[0x580], fnUseMgr, sizeof(fnUseMgr));

    const char* errMsg = "platform manager not initialized";
    std::memcpy(&basePe[0x900], errMsg, std::strlen(errMsg) + 1);

    auto loadTempPe = [](const std::vector<uint8_t>& bytes, BinaryFile& bin) -> bool {
        const auto p = std::filesystem::temp_directory_path() / "ds_state_graph_test.exe";
        {
            std::ofstream out(p, std::ios::binary | std::ios::trunc);
            out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        const bool ok = bin.load(p.string());
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return ok;
    };

    BinaryFile bin;
    CHECK(loadTempPe(basePe, bin));

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001040ULL, 0x10u, "bootstrap_app"},
        {0x140001100ULL, 0x10u, "init_platform_manager"},
        {0x140001180ULL, 0x20u, "use_platform_feature"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, "platform manager not initialized"},
    };

    // Auto-discovery mode (seedTargetVA == 0): must automatically locate the uninitialized
    // string and trace all the way up through init_platform_manager -> bootstrap_app -> gate 0x140001042!
    const auto graph = BuildStartupStateDependencyGraph(bin, nullptr, basePe, funcs, strs, 0);
    CHECK(graph.valid);
    CHECK(!graph.nodes.empty());
    CHECK(!graph.edges.empty());
    CHECK(graph.boundsWidth > 0.0f);
    CHECK(graph.boundsHeight > 0.0f);
    CHECK(graph.uninitStringCount == 1u);
    CHECK(graph.initializerCount >= 1u);
    CHECK(graph.gateCount >= 1u);

    bool foundStr = false;
    bool foundCheck = false;
    bool foundVar = false;
    bool foundInit = false;
    bool foundCaller = false;
    bool foundUpstreamGate = false;
    for (const auto& n : graph.nodes) {
        if (n.kind == StartupStateGraphNodeKind::UninitializedString && n.address == 0x140002100ULL)
            foundStr = true;
        if (n.kind == StartupStateGraphNodeKind::StringCheckSite && n.functionVA == 0x140001180ULL)
            foundCheck = true;
        if (n.kind == StartupStateGraphNodeKind::StateVariable && n.address == 0x140002340ULL)
            foundVar = true;
        if (n.kind == StartupStateGraphNodeKind::InitFunction && n.address == 0x140001100ULL)
            foundInit = true;
        if (n.kind == StartupStateGraphNodeKind::CallerFunction && n.address == 0x140001040ULL)
            foundCaller = true;
        if (n.kind == StartupStateGraphNodeKind::PrerequisiteGate && n.address == 0x140001042ULL) {
            foundUpstreamGate = true;
            CHECK(n.hasBypassGate);
            CHECK(n.gateVA == 0x140001042ULL);
        }
    }
    CHECK(foundStr);
    CHECK(foundCheck);
    CHECK(foundVar);
    CHECK(foundInit);
    CHECK(foundCaller);
    CHECK(foundUpstreamGate);

    for (const auto& e : graph.edges) {
        CHECK(e.fromId < graph.nodes.size());
        CHECK(e.toId < graph.nodes.size());
    }

    // Active-patch conflict check: if an analyst accidentally patched init_platform_manager
    // with an early `ret`, the state graph must emit a PatchConflict node!
    auto brokenPe = basePe;
    brokenPe[0x500] = 0xC3; // clobber mov byte [0x140002340], 1 with ret
    BinaryFile brokenBin;
    CHECK(loadTempPe(brokenPe, brokenBin));
    const auto conflictGraph = BuildStartupStateDependencyGraph(
        brokenBin, nullptr, basePe, funcs, strs, 0x140002100ULL, "platform manager not initialized");
    CHECK(conflictGraph.valid);
    CHECK(conflictGraph.conflictCount >= 1u);
    bool foundConflict = false;
    for (const auto& n : conflictGraph.nodes) {
        if (n.kind == StartupStateGraphNodeKind::PatchConflict) {
            foundConflict = true;
            break;
        }
    }
    CHECK(foundConflict);
}

static void testDspatchCheckpointImportPlan() {
    auto pristinePe = buildCrackmeLoginAndUsernameHashPe64();
    auto activePe = pristinePe;

    // 1. Span @ RVA 0x1106 (raw 0x506, 2 bytes): Ready (pristine == active == orig)
    PeRepackPatchSpan spReady;
    spReady.rva = 0x1106u;
    spReady.origBytes = { pristinePe[0x506], pristinePe[0x507] };
    spReady.patchedBytes = { 0x90, 0x90 };

    // 2. Span @ RVA 0x1110 (raw 0x510, 2 bytes): AlreadyApplied in activePe
    PeRepackPatchSpan spApplied;
    spApplied.rva = 0x1110u;
    spApplied.origBytes = { pristinePe[0x510], pristinePe[0x511] };
    spApplied.patchedBytes = { 0x90, 0x90 };
    activePe[0x510] = 0x90;
    activePe[0x511] = 0x90;

    // 3. Span @ RVA 0x1120 (raw 0x520, 2 bytes): OverlapsExistingPatch (pristine == orig, active != orig && active != patched)
    PeRepackPatchSpan spOverlap;
    spOverlap.rva = 0x1120u;
    spOverlap.origBytes = { pristinePe[0x520], pristinePe[0x521] };
    spOverlap.patchedBytes = { 0xEB, 0x02 };
    activePe[0x520] = 0x90;
    activePe[0x521] = 0x90;

    // 4. Span @ RVA 0x1130 (raw 0x530, 2 bytes): OrigMismatch (manifest origBytes don't match pristinePe)
    PeRepackPatchSpan spMismatch;
    spMismatch.rva = 0x1130u;
    spMismatch.origBytes = { static_cast<uint8_t>(pristinePe[0x530] ^ 0xFFu), static_cast<uint8_t>(pristinePe[0x531] ^ 0xFFu) };
    spMismatch.patchedBytes = { 0x90, 0x90 };

    // 5. Span @ RVA 0x999000: OutOfBounds
    PeRepackPatchSpan spOob;
    spOob.rva = 0x999000u;
    spOob.origBytes = { 0x74, 0x05 };
    spOob.patchedBytes = { 0x90, 0x90 };

    PatchLauncherManifest manifest;
    manifest.targetFileName = "CrackMe.exe";
    manifest.targetIs64 = true;
    manifest.useMemoryWriteFallback = true;
    manifest.sourceImageBase = 0x140000000ULL;
    manifest.memoryWriteSpans = { spReady, spApplied, spOverlap, spMismatch, spOob };

    std::vector<uint8_t> dspatchBytes;
    std::string err;
    CHECK(SerializePatchLauncherManifest(manifest, dspatchBytes, &err));

    PatchLauncherManifest parsed;
    CHECK(ParsePatchLauncherManifest(dspatchBytes, parsed, &err));

    const auto plan = BuildPatchCheckpointImportPlan(activePe, pristinePe, parsed, false);
    CHECK(plan.ok);
    CHECK(plan.targetFileName == "CrackMe.exe");
    CHECK(plan.entries.size() == 5u);
    CHECK(plan.readyCount == 1u);
    CHECK(plan.alreadyAppliedCount == 1u);
    CHECK(plan.overlapCount == 1u);
    CHECK(plan.mismatchCount == 1u);
    CHECK(plan.outOfBoundsCount == 1u);
    if (plan.entries.size() == 5u) {
        CHECK(plan.entries[0].status == PatchCheckpointSpanStatus::Ready);
        CHECK(plan.entries[0].va == 0x140001106ULL);
        CHECK(plan.entries[1].status == PatchCheckpointSpanStatus::AlreadyApplied);
        CHECK(plan.entries[2].status == PatchCheckpointSpanStatus::OverlapsExistingPatch);
        CHECK(plan.entries[3].status == PatchCheckpointSpanStatus::OrigMismatch);
        CHECK(plan.entries[4].status == PatchCheckpointSpanStatus::OutOfBounds);
    }

    // Architecture mismatch must be rejected cleanly
    parsed.targetIs64 = false;
    const auto badArchPlan = BuildPatchCheckpointImportPlan(activePe, pristinePe, parsed, false);
    CHECK(!badArchPlan.ok);

    // Legacy DR-only manifest with virtualRules only must still synthesize importable byte spans
    PatchLauncherManifest drOnly;
    drOnly.targetFileName = "CrackMe.exe";
    drOnly.targetIs64 = true;
    drOnly.useMemoryWriteFallback = false;
    VirtualPatchRule vr;
    vr.rva = 0x1106u;
    vr.kind = VirtualPatchKind::RedirectRip;
    vr.targetRva = 0x1108u; // skip 2-byte jcc -> NOP NOP
    drOnly.virtualRules.push_back(vr);
    const auto drPlan = BuildPatchCheckpointImportPlan(pristinePe, pristinePe, drOnly, false);
    CHECK(drPlan.ok);
    CHECK(drPlan.entries.size() == 1u);
    CHECK(drPlan.readyCount == 1u);
    if (!drPlan.entries.empty()) {
        CHECK(drPlan.entries[0].rva == 0x1106u);
        CHECK(drPlan.entries[0].patchedBytes == std::vector<uint8_t>({0x90, 0x90}));
    }
}

static void testUnpackedRealProcessAttachPairing() {
    CHECK(UnpackedDocumentMatchesRealMainModule(
        "C:\\Work\\CrackMe.static-unpacked.exe", "", "C:\\Work\\CrackMe.exe"));
    CHECK(UnpackedDocumentMatchesRealMainModule(
        "C:\\Dumps\\CrackMe.unpacked.exe", "", "D:\\Run\\CRACKME.EXE"));
    CHECK(UnpackedDocumentMatchesRealMainModule(
        "C:\\Dumps\\CrackMe_unpacked.exe", "", "C:\\Run\\CrackMe.exe"));
    CHECK(UnpackedDocumentMatchesRealMainModule(
        "C:\\Dumps\\CrackMe.passive-reconstructed.exe", "", "C:\\Run\\CrackMe.exe"));
    CHECK(UnpackedDocumentMatchesRealMainModule(
        "C:\\Temp\\arbitrary_dump.exe", "C:\\Games\\Target.exe", "C:\\Games\\target.exe"));
    // Negative cases: unrelated executable or normal non-unpacked binary with no provenance
    CHECK(!UnpackedDocumentMatchesRealMainModule(
        "C:\\Work\\OtherApp.static-unpacked.exe", "", "C:\\Work\\CrackMe.exe"));
    CHECK(!UnpackedDocumentMatchesRealMainModule(
        "C:\\Work\\CrackMe.exe", "", "C:\\Work\\CrackMe.exe"));
    CHECK(!UnpackedDocumentMatchesRealMainModule(
        "C:\\Work\\CrackMe.static-unpacked.exe", "", ""));
}

static void testMultiBranchStringPathDecisionAdvisor() {
    auto basePe = buildCrackmeLoginAndUsernameHashPe64();
    std::memset(&basePe[0x400], 0xCC, 0x400);
    std::memset(&basePe[0x800], 0x00, 0x400);

    // bootstrap_app @ 0x140001040 (raw 0x440)
    const uint8_t fnBootstrap[] = {
        0x85, 0xC9,                         // test ecx, ecx
        0x74, 0x05,                         // je +5 (skips call init_platform_manager)
        0xE8, 0xB7, 0x00, 0x00, 0x00,       // call 0x140001100
        0xC3                                // ret
    };
    std::memcpy(&basePe[0x440], fnBootstrap, sizeof(fnBootstrap));

    // init_platform_manager @ 0x140001100 (raw 0x500)
    const uint8_t fnInitMgr[] = {
        0xC6, 0x05, 0x39, 0x12, 0x00, 0x00, 0x01, // mov byte ptr [0x140002340], 1
        0xC3                                      // ret
    };
    std::memcpy(&basePe[0x500], fnInitMgr, sizeof(fnInitMgr));

    // handle_platform_dual_branch @ 0x140001180 (raw 0x580):
    //   Branch A (0x140001187): checks g_mgr_ready [0x140002340] -> upstream init exists!
    //   Branch B (0x140001193): checks g_mgr_ptr [0x140002350] (test rax,rax; je err) and
    //                           immediately derefs [rax+0x10] on fallthrough -> crash risk!
    const uint8_t fnDualBranch[] = {
        0x80, 0x3D, 0xB9, 0x11, 0x00, 0x00, 0x00, // 0x140001180: cmp byte ptr [0x140002340], 0
        0x74, 0x17,                               // 0x140001187: je 0x1400011A0
        0x48, 0x8B, 0x05, 0xC0, 0x11, 0x00, 0x00, // 0x140001189: mov rax, [0x140002350]
        0x48, 0x85, 0xC0,                         // 0x140001190: test rax, rax
        0x74, 0x0B,                               // 0x140001193: je 0x1400011A0
        0x8B, 0x40, 0x10,                         // 0x140001195: mov eax, [rax+0x10] (null deref if bypassed!)
        0xC3,                                     // 0x140001198: ret
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // padding to 0x1400011A0
        0x48, 0x8D, 0x05, 0x99, 0x0F, 0x00, 0x00, // 0x1400011A0: lea rax, [0x140002140]
        0x31, 0xC0,                               // 0x1400011A7: xor eax, eax
        0xC3                                      // 0x1400011A9: ret
    };
    std::memcpy(&basePe[0x580], fnDualBranch, sizeof(fnDualBranch));

    // legacy_platform_check @ 0x140001200 (raw 0x600): references lowercase sibling string @ 0x140002100
    const uint8_t fnLegacy[] = {
        0x85, 0xC9,                               // 0x140001200: test ecx, ecx
        0x74, 0x06,                               // 0x140001202: je 0x14000120A
        0xB8, 0x01, 0x00, 0x00, 0x00,             // 0x140001204: mov eax, 1
        0xC3,                                     // 0x140001209: ret
        0x48, 0x8D, 0x05, 0xEF, 0x0E, 0x00, 0x00, // 0x14000120A: lea rax, [0x140002100]
        0x31, 0xC0,                               // 0x140001211: xor eax, eax
        0xC3                                      // 0x140001213: ret
    };
    std::memcpy(&basePe[0x600], fnLegacy, sizeof(fnLegacy));

    // ui_login_click @ 0x140001260 (raw 0x660): calls handle_platform_dual_branch
    const uint8_t fnUiClick[] = {
        0xE8, 0x1B, 0xFF, 0xFF, 0xFF,             // 0x140001260: call 0x140001180
        0xC3                                      // 0x140001265: ret
    };
    std::memcpy(&basePe[0x660], fnUiClick, sizeof(fnUiClick));

    const char* lowerMsg = "platform manager not initialized";
    const char* titleMsg = "Platform Manager not initialized";
    std::memcpy(&basePe[0x900], lowerMsg, std::strlen(lowerMsg) + 1);
    std::memcpy(&basePe[0x940], titleMsg, std::strlen(titleMsg) + 1);

    const auto tmpPath = std::filesystem::temp_directory_path() / "ds_multibranch_test.exe";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(basePe.data()), static_cast<std::streamsize>(basePe.size()));
    }
    BinaryFile bin;
    CHECK(bin.load(tmpPath.string()));
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001040ULL, 0x10u, "bootstrap_app"},
        {0x140001100ULL, 0x10u, "init_platform_manager"},
        {0x140001180ULL, 0x30u, "handle_platform_dual_branch"},
        {0x140001200ULL, 0x20u, "legacy_platform_check"},
        {0x140001260ULL, 0x10u, "ui_login_click"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, "platform manager not initialized"},
        {0x140002140ULL, "Platform Manager not initialized"},
    };

    // 1. FindGatesRoutingToString must discover BOTH branches inside handle_platform_dual_branch
    //    while keeping routes[0] as the closest gate (0x140001193).
    const auto dualRoutes = FindGatesRoutingToString(
        bin, nullptr, 0x140002140ULL, funcs, {}, "Platform Manager not initialized");
    CHECK(dualRoutes.size() >= 2u);
    if (!dualRoutes.empty()) CHECK(dualRoutes[0].gateVA == 0x140001193ULL);
    bool sawFlagBranch = false;
    bool sawPtrBranch = false;
    for (const auto& r : dualRoutes) {
        if (r.gateVA == 0x140001187ULL) sawFlagBranch = true;
        if (r.gateVA == 0x140001193ULL) sawPtrBranch = true;
    }
    CHECK(sawFlagBranch);
    CHECK(sawPtrBranch);

    // 2. BuildStartupStateDependencyGraph seeded with the Title-Case string must
    //    automatically include its lowercase case-variant sibling string too.
    const auto graph = BuildStartupStateDependencyGraph(
        bin, nullptr, basePe, funcs, strs, 0x140002140ULL, "Platform Manager not initialized");
    CHECK(graph.valid);
    CHECK(graph.uninitStringCount == 2u);

    // 3. AnalyzeMultiBranchStringPaths must group BOTH case-variant strings, find all 3 branches
    //    (flag-checked branch, null-deref crash-risk branch, clean direct branch), rank the
    //    upstream-initializer path #1, flag the null-deref branch AvoidNullDerefOrCrash, and
    //    identify caller context ("ui_login_click").
    const auto report = AnalyzeMultiBranchStringPaths(
        bin, nullptr, basePe, funcs, strs, 0x140002140ULL, "Platform Manager not initialized");
    CHECK(report.valid);
    CHECK(report.matchedStrings.size() == 2u);
    CHECK(report.paths.size() >= 3u);
    CHECK(report.bestPathIndex == 0);
    CHECK(report.upstreamInitCount >= 1u);
    CHECK(report.avoidCrashCount >= 1u);

    if (!report.paths.empty()) {
        // Ranked #1 MUST be the upstream initializer recommendation (NOT the crash-risk branch!)
        const auto& best = report.paths[0];
        CHECK(best.verdict == BranchPathVerdict::RecommendedUpstreamInit);
        CHECK(best.gateVA == 0x140001187ULL);
        CHECK(best.testedStateVarVA == 0x140002340ULL);
        CHECK(best.hasUpstreamInit);
        CHECK(best.upstreamInitFnVA == 0x140001100ULL);
        CHECK(best.upstreamGateVA == 0x140001042ULL);
        CHECK(best.recommendedPatchVA == 0x140001042ULL);
        CHECK(best.recommendedPatchedBytes == std::vector<uint8_t>({0x90, 0x90}));
        CHECK(!best.callerNames.empty() && best.callerNames[0] == "ui_login_click");
    }

    bool verifiedCrashRisk = false;
    bool verifiedCleanDirect = false;
    for (const auto& p : report.paths) {
        if (p.gateVA == 0x140001193ULL) {
            CHECK(p.testsNullPointer);
            CHECK(p.successPathDerefsTestedReg);
            CHECK(p.verdict == BranchPathVerdict::AvoidNullDerefOrCrash);
            CHECK(p.recommendedPatchVA == 0ULL);
            verifiedCrashRisk = true;
        }
        if (p.gateVA == 0x140001202ULL) {
            CHECK(p.stringVA == 0x140002100ULL);
            CHECK(p.verdict == BranchPathVerdict::SafeDirectBypass);
            CHECK(p.recommendedPatchVA == 0x140001202ULL);
            CHECK(p.recommendedPatchedBytes == std::vector<uint8_t>({0x90, 0x90}));
            verifiedCleanDirect = true;
        }
    }
    CHECK(verifiedCrashRisk);
    CHECK(verifiedCleanDirect);
}

static void testIndirectAndDynamicStringRecovery() {
    auto basePe = buildCrackmeLoginAndUsernameHashPe64();
    std::memset(&basePe[0x400], 0xCC, 0x400);
    std::memset(&basePe[0x800], 0x00, 0x400);

    // bootstrap_app @ 0x140001040 (raw 0x440) -> gates call init_platform_manager (0x140001100)
    const uint8_t fnBootstrap[] = {
        0x85, 0xC9,                         // test ecx, ecx
        0x74, 0x05,                         // je +5 (skips call)
        0xE8, 0xB7, 0x00, 0x00, 0x00,       // call 0x140001100
        0xC3                                // ret
    };
    std::memcpy(&basePe[0x440], fnBootstrap, sizeof(fnBootstrap));

    // init_platform_manager @ 0x140001100 (raw 0x500): writes [0x140002340] = 1
    const uint8_t fnInitMgr[] = {
        0xC6, 0x05, 0x39, 0x12, 0x00, 0x00, 0x01, // mov byte ptr [0x140002340], 1
        0xC3                                      // ret
    };
    std::memcpy(&basePe[0x500], fnInitMgr, sizeof(fnInitMgr));

    // use_table_error @ 0x140001180 (raw 0x580):
    //   NO direct reference to string 0x140002100! Instead loads const char* pointer from
    //   table slot 0x140002200 (which holds uint64_t 0x140002100).
    //   0x140001180: cmp byte ptr [0x140002340], 0   (80 3D B9 11 00 00 00)
    //   0x140001187: je 0x14000118F                  (74 06)
    //   0x140001189: mov eax, 1                      (B8 01 00 00 00)
    //   0x14000118E: ret                             (C3)
    //   0x14000118F: mov rax, [rip+0x106A]           (48 8B 05 6A 10 00 00) -> 0x140001196 + 0x106A = 0x140002200
    //   0x140001196: xor eax, eax                    (31 C0)
    //   0x140001198: ret                             (C3)
    const uint8_t fnTableErr[] = {
        0x80, 0x3D, 0xB9, 0x11, 0x00, 0x00, 0x00,
        0x74, 0x06,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xC3,
        0x48, 0x8B, 0x05, 0x6A, 0x10, 0x00, 0x00,
        0x31, 0xC0,
        0xC3
    };
    std::memcpy(&basePe[0x580], fnTableErr, sizeof(fnTableErr));

    // use_movabs_error @ 0x140001200 (raw 0x600):
    //   References string 0x140002160 via x64 `movabs rax, 0x140002160`
    //   0x140001200: test ecx, ecx                   (85 C9)
    //   0x140001202: je 0x14000120A                  (74 06)
    //   0x140001204: mov eax, 1                      (B8 01 00 00 00)
    //   0x140001209: ret                             (C3)
    //   0x14000120A: movabs rax, 0x140002160         (48 B8 60 21 00 40 01 00 00 00)
    //   0x140001214: xor eax, eax                    (31 C0)
    //   0x140001216: ret                             (C3)
    const uint8_t fnMovabsErr[] = {
        0x85, 0xC9,
        0x74, 0x06,
        0xB8, 0x01, 0x00, 0x00, 0x00,
        0xC3,
        0x48, 0xB8, 0x60, 0x21, 0x00, 0x40, 0x01, 0x00, 0x00, 0x00,
        0x31, 0xC0,
        0xC3
    };
    std::memcpy(&basePe[0x600], fnMovabsErr, sizeof(fnMovabsErr));

    // Strings in .rdata (raw 0x800 -> VA 0x140002000):
    const char* sTable = "Platform Manager not initialized";   // @ 0x140002100 (raw 0x900) via pointer table 0x140002200
    const char* sMovabs = "session not started";               // @ 0x140002160 (raw 0x960) via movabs
    const char* sUnrefSib = "platform manager not initialized";// @ 0x1400021C0 (raw 0x9C0) unreferenced lowercase sibling!
    const char* sTrulyDyn = "runtime dynamic feature not initialized"; // @ 0x140002280 (raw 0xA80) truly 0 refs!
    std::memcpy(&basePe[0x900], sTable, std::strlen(sTable) + 1);
    std::memcpy(&basePe[0x960], sMovabs, std::strlen(sMovabs) + 1);
    std::memcpy(&basePe[0x9C0], sUnrefSib, std::strlen(sUnrefSib) + 1);
    std::memcpy(&basePe[0xA80], sTrulyDyn, std::strlen(sTrulyDyn) + 1);

    // Pointer-table slot @ VA 0x140002200 (raw 0xA00) -> points to 0x140002100
    const uint64_t ptrVal = 0x140002100ULL;
    std::memcpy(&basePe[0xA00], &ptrVal, sizeof(ptrVal));

    const auto tmpPath = std::filesystem::temp_directory_path() / "ds_indirect_str_test.exe";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(basePe.data()), static_cast<std::streamsize>(basePe.size()));
    }
    BinaryFile bin;
    CHECK(bin.load(tmpPath.string()));
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001040ULL, 0x10u, "bootstrap_app"},
        {0x140001100ULL, 0x10u, "init_platform_manager"},
        {0x140001180ULL, 0x20u, "use_table_error"},
        {0x140001200ULL, 0x20u, "use_movabs_error"},
        {0x140001300ULL, 0x20u, "PlatformManager_CheckReady"},
        {0x140001340ULL, 0x20u, "unrelated_draw_ui"},
        {0x140001380ULL, 0x20u, "sub_140001380"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, "Platform Manager not initialized"},
        {0x140002160ULL, "session not started"},
        {0x1400021C0ULL, "platform manager not initialized"},
        {0x140002280ULL, "runtime dynamic feature not initialized"},
    };

    // 1. 1-hop pointer-table indirection resolves 0x140002100 -> gate 0x140001187 -> upstream init!
    const auto tableRoutes = FindGatesRoutingToString(bin, nullptr, 0x140002100ULL, funcs, {}, sTable);
    CHECK(!tableRoutes.empty());
    if (!tableRoutes.empty()) CHECK(tableRoutes[0].gateVA == 0x140001187ULL);

    const auto tableDiag = DiagnoseUnstartedFunctionPrerequisites(
        bin, nullptr, 0x140002100ULL, basePe, funcs, strs);
    CHECK(tableDiag.valid);
    CHECK(tableDiag.resolvedStaticCodeRef);
    CHECK(tableDiag.targetFunctionVA == 0x140001180ULL);
    CHECK(tableDiag.refResolutionNote.find("pointer table") != std::string::npos);

    // 2. x64 `movabs reg, imm64` resolves 0x140002160 -> gate 0x140001202!
    const auto movabsRoutes = FindGatesRoutingToString(bin, nullptr, 0x140002160ULL, funcs, {}, sMovabs);
    CHECK(!movabsRoutes.empty());
    if (!movabsRoutes.empty()) CHECK(movabsRoutes[0].gateVA == 0x140001202ULL);

    // 3. Unreferenced lowercase sibling (0x1400021C0) automatically pivots to Title-Case sibling (0x140002100)
    const auto sibDiag = DiagnoseUnstartedFunctionPrerequisites(
        bin, nullptr, 0x1400021C0ULL, basePe, funcs, strs);
    CHECK(sibDiag.valid);
    CHECK(sibDiag.resolvedStaticCodeRef);
    CHECK(sibDiag.targetFunctionVA == 0x140001180ULL);
    CHECK(sibDiag.refResolutionNote.find("case-variant sibling") != std::string::npos);

    // 4. Truly unreferenced/dynamic string (0x140002280) reports honestly without a bogus check node
    const auto dynDiag = DiagnoseUnstartedFunctionPrerequisites(
        bin, nullptr, 0x140002280ULL, basePe, funcs, strs);
    CHECK(dynDiag.valid);
    CHECK(!dynDiag.resolvedStaticCodeRef);

    const auto dynGraph = BuildStartupStateDependencyGraph(
        bin, nullptr, basePe, funcs, strs, 0x140002280ULL, sTrulyDyn);
    CHECK(dynGraph.valid);
    bool sawBogusDataCheckNode = false;
    bool sawHonestUnrefLabel = false;
    for (const auto& n : dynGraph.nodes) {
        if (n.kind == StartupStateGraphNodeKind::StringCheckSite && n.address == 0x140002280ULL)
            sawBogusDataCheckNode = true;
        if (n.kind == StartupStateGraphNodeKind::UninitializedString && n.address == 0x140002280ULL &&
            n.subtitle.find("no static xref") != std::string::npos)
            sawHonestUnrefLabel = true;
    }
    CHECK(!sawBogusDataCheckNode);
    CHECK(sawHonestUnrefLabel);

    // 5. FindKeywordRelatedFunctions ranks matching platform/manager functions cleanly
    const auto kwCands = FindKeywordRelatedFunctions("platform manager not initialized", funcs, 8);
    CHECK(kwCands.size() == 2u);
    if (kwCands.size() >= 2u) {
        CHECK(kwCands[0].functionName == "init_platform_manager" ||
              kwCands[0].functionName == "PlatformManager_CheckReady");
        CHECK(kwCands[1].functionName == "init_platform_manager" ||
              kwCands[1].functionName == "PlatformManager_CheckReady");
    }
}

void testDisasmBranchPathOverlayAndPairedRva() {
    // Build a minimal PE64 with TWO separate precursor branches converging on
    // "Platform Manager not initialized" / "platform manager not initialized":
    //   Branch A (0x140001180): checks state flag -> upstream init gate at 0x140001040
    //   Branch B (0x1400011C0): checks pointer -> crash-risk null deref
    std::vector<uint8_t> basePe(0x1000, 0x00);
    basePe[0] = 'M'; basePe[1] = 'Z';
    const uint32_t peOff = 0x80;
    std::memcpy(&basePe[0x3C], &peOff, 4);
    basePe[peOff + 0] = 'P'; basePe[peOff + 1] = 'E';
    const uint16_t machine = 0x8664;
    const uint16_t numSec = 2;
    const uint16_t optSize = 0xF0;
    std::memcpy(&basePe[peOff + 4], &machine, 2);
    std::memcpy(&basePe[peOff + 6], &numSec, 2);
    std::memcpy(&basePe[peOff + 20], &optSize, 2);
    const uint16_t optMagic = 0x020B;
    std::memcpy(&basePe[peOff + 24], &optMagic, 2);
    const uint64_t imageBase = 0x140000000ULL;
    const uint32_t sizeOfImage = 0x3000;
    const uint32_t sizeOfHeaders = 0x400;
    std::memcpy(&basePe[peOff + 24 + 24], &imageBase, 8);
    std::memcpy(&basePe[peOff + 24 + 56], &sizeOfImage, 4);
    std::memcpy(&basePe[peOff + 24 + 60], &sizeOfHeaders, 4);

    auto writeSec = [&](size_t idx, const char* name, uint32_t vsize, uint32_t vaddr,
                        uint32_t rsize, uint32_t roff, uint32_t chars) {
        const size_t sh = peOff + 24 + optSize + idx * 40;
        std::memcpy(&basePe[sh], name, std::strlen(name));
        std::memcpy(&basePe[sh + 8], &vsize, 4);
        std::memcpy(&basePe[sh + 12], &vaddr, 4);
        std::memcpy(&basePe[sh + 16], &rsize, 4);
        std::memcpy(&basePe[sh + 20], &roff, 4);
        std::memcpy(&basePe[sh + 36], &chars, 4);
    };
    writeSec(0, ".text",  0x400, 0x1000, 0x400, 0x400, 0x60000020u);
    writeSec(1, ".rdata", 0x800, 0x2000, 0x800, 0x800, 0xC0000040u);

    auto codeAt = [&](uint64_t va) -> uint8_t* {
        return &basePe[0x400 + static_cast<size_t>(va - 0x140001000ULL)];
    };

    // Upstream bootstrap @ 0x140001040: test eax, eax; jz +5 (skip init); call init_mgr (0x140001100); ret
    {
        uint8_t* c = codeAt(0x140001040ULL);
        c[0] = 0x85; c[1] = 0xC0;           // test eax, eax
        c[2] = 0x74; c[3] = 0x05;           // jz +5 -> 0x140001049
        c[4] = 0xE8;
        const int32_t rel = static_cast<int32_t>(0x140001100LL - 0x140001049LL);
        std::memcpy(c + 5, &rel, 4);
        c[9] = 0xC3;
    }
    // init_mgr @ 0x140001100: mov byte [rip + disp -> 0x140002340], 1; ret
    {
        uint8_t* c = codeAt(0x140001100ULL);
        c[0] = 0xC6; c[1] = 0x05;
        const int32_t disp = static_cast<int32_t>(0x140002340LL - 0x140001107LL);
        std::memcpy(c + 2, &disp, 4);
        c[6] = 0x01;
        c[7] = 0xC3;
    }
    // Single function with TWO separate precursor paths converging on error ref @ 0x1400011A0:
    //   0x140001180: cmp byte [0x140002340], 0 (7 bytes)
    //   0x140001187: jz 0x1400011A0            (2 bytes -> rel8 = +0x17)  [Path A: state flag]
    //   0x140001189: test rbx, rbx             (3 bytes: 48 85 DB)
    //   0x14000118C: jz 0x1400011A0            (2 bytes -> rel8 = +0x12)  [Path B: null ptr]
    //   0x14000118E: mov rax, [rbx+0x10]       (4 bytes: 48 8B 43 10)     [null deref crash risk!]
    //   0x140001192: ret                       (1 byte)
    //   0x1400011A0: lea rcx, [rip -> 0x140002100] (7 bytes: 48 8D 0D ...)
    //   0x1400011A7: ret
    {
        uint8_t* c = codeAt(0x140001180ULL);
        c[0] = 0x80; c[1] = 0x3D;
        const int32_t flagDisp = static_cast<int32_t>(0x140002340LL - 0x140001187LL);
        std::memcpy(c + 2, &flagDisp, 4);
        c[6] = 0x00;                        // 0x140001180: cmp byte [0x140002340], 0
        c[7] = 0x74; c[8] = 0x17;           // 0x140001187: jz 0x1400011A0
        c[9] = 0x48; c[10] = 0x85; c[11] = 0xDB; // 0x140001189: test rbx, rbx
        c[12] = 0x74; c[13] = 0x12;         // 0x14000118C: jz 0x1400011A0
        c[14] = 0x48; c[15] = 0x8B; c[16] = 0x43; c[17] = 0x10; // mov rax, [rbx+0x10]
        c[18] = 0xC3;

        uint8_t* errBlock = codeAt(0x1400011A0ULL);
        errBlock[0] = 0x48; errBlock[1] = 0x8D; errBlock[2] = 0x0D;
        const int32_t strDisp = static_cast<int32_t>(0x140002100LL - 0x1400011A7LL);
        std::memcpy(errBlock + 3, &strDisp, 4);
        errBlock[7] = 0xC3;
    }

    const char* sErr = "Platform Manager not initialized";
    std::memcpy(&basePe[0x900], sErr, std::strlen(sErr) + 1); // VA 0x140002100

    const auto tmpPath = std::filesystem::temp_directory_path() / "ds_disasm_branch_overlay_test.exe";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(basePe.data()), static_cast<std::streamsize>(basePe.size()));
    }
    BinaryFile bin;
    CHECK(bin.load(tmpPath.string()));
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);

    std::vector<StartupFunctionSpan> funcs = {
        {0x140001040ULL, 0x10u, "bootstrap_app"},
        {0x140001100ULL, 0x10u, "init_mgr"},
        {0x140001180ULL, 0x30u, "check_platform_mgr"},
    };
    std::vector<StartupStringRef> strs = {
        {0x140002100ULL, sErr},
    };

    const auto rep = AnalyzeMultiBranchStringPaths(bin, nullptr, basePe, funcs, strs, 0x140002100ULL, sErr);
    CHECK(rep.valid);
    CHECK(rep.paths.size() == 2u);

    const DisasmBranchOverlay ov = BuildDisasmBranchOverlay(bin, rep);
    CHECK(ov.valid);
    CHECK(ov.tracks.size() == 2u);
    if (ov.tracks.size() == 2u) {
        CHECK(ov.tracks[0].lane == 0u);
        CHECK(ov.tracks[1].lane == 1u);
        CHECK(ov.tracks[0].gateTargetVA == 0x1400011A0ULL);
        CHECK(ov.tracks[1].gateTargetVA == 0x1400011A0ULL);
        CHECK(ov.tracks[0].refCodeVA == 0x1400011A0ULL);
        CHECK(ov.tracks[1].refCodeVA == 0x1400011A0ULL);
        CHECK(ov.tracks[0].verdict == BranchPathVerdict::RecommendedUpstreamInit);
        CHECK(ov.tracks[1].verdict == BranchPathVerdict::AvoidNullDerefOrCrash);
        CHECK(ov.tracks[0].upstreamGateVA == 0x140001042ULL);
        CHECK(ov.tracks[0].conditionStartVA == 0x140001180ULL);
        CHECK(ov.tracks[1].conditionStartVA == 0x140001189ULL);
        CHECK(ov.tracks[0].waypoints.size() >= 3u);

        // Both tracks converge on the shared error string ref 0x1400011A0
        int primary = -1;
        DisasmBranchRowRole role = DisasmBranchRowRole::None;
        uint32_t mask = 0;
        CHECK(LookupDisasmBranchOverlayAtVA(ov, 0x1400011A0ULL, 0, primary, role, mask));
        CHECK(role == DisasmBranchRowRole::ErrorStringRef);
        CHECK(primary == 0);
        CHECK(mask == 0x3u); // both track 0 and track 1 touch the error ref!

        // Selecting track 1 prefers track 1 on the shared row
        CHECK(LookupDisasmBranchOverlayAtVA(ov, 0x1400011A0ULL, 1, primary, role, mask));
        CHECK(primary == 1);
        CHECK(mask == 0x3u);

        // Track 1 precursor condition row (0x140001189) maps solely to track 1
        CHECK(LookupDisasmBranchOverlayAtVA(ov, 0x140001189ULL, 0, primary, role, mask));
        CHECK(primary == 1);
        CHECK(role == DisasmBranchRowRole::PrecursorCond);
        CHECK(mask == 0x2u);

        // Upstream gate row (0x140001042) maps to track 0 UpstreamGate
        CHECK(LookupDisasmBranchOverlayAtVA(ov, 0x140001042ULL, 1, primary, role, mask));
        CHECK(primary == 0);
        CHECK(role == DisasmBranchRowRole::UpstreamGate);
        CHECK(mask == 0x1u);
    }

    // Paired unpacked PE -> ASLR-relocated real process RVA round-trip validation
    const uint64_t liveBase = 0x7FF612340000ULL;
    const uint64_t liveSize = 0x3000ULL;
    const AddressInspection gateInsp = InspectAddress(bin, 0x140001187ULL);
    CHECK(gateInsp.staticMapped && gateInsp.rva.valid);
    CHECK(gateInsp.rva.value == 0x1187ULL);
    uint64_t liveGateVA = 0;
    CHECK(gateInsp.rva.value < liveSize && CheckedAddressAdd(liveBase, gateInsp.rva.value, liveGateVA));
    CHECK(liveGateVA == 0x7FF612341187ULL);
    uint64_t backFileVA = 0;
    CHECK(CheckedAddressAdd(bin.imageBase(), liveGateVA - liveBase, backFileVA));
    CHECK(backFileVA == 0x140001187ULL);
    size_t avail = 0;
    CHECK(bin.ptrFromVA(backFileVA, avail) != nullptr && avail >= 2u);
}

void testGoalDirectedAvoidAndReachSteeringAndSpeed() {
    // 1. Build a PE64 crackme with BOTH jump polarities for "wrong crack me input" AND "Access Granted",
    //    plus a target function called behind a conditional branch, AND pad .text/.rdata to 8 MiB total
    //    so we benchmark the single-pass StartupBinaryScanIndex at real-world binary scale!
    const uint32_t textRawSize = 0x400000;  // 4 MiB executable .text
    const uint32_t rdataRawSize = 0x400000; // 4 MiB .rdata
    const uint32_t headerSize = 0x400;
    std::vector<uint8_t> pe(headerSize + textRawSize + rdataRawSize, 0x90);
    // Zero header & .rdata
    std::memset(pe.data(), 0, headerSize);
    std::memset(pe.data() + headerSize + textRawSize, 0, rdataRawSize);

    pe[0] = 'M'; pe[1] = 'Z';
    const uint32_t peOff = 0x80;
    std::memcpy(&pe[0x3C], &peOff, 4);
    pe[peOff + 0] = 'P'; pe[peOff + 1] = 'E';
    const uint16_t machine = 0x8664;
    const uint16_t numSec = 2;
    const uint16_t optSize = 0xF0;
    std::memcpy(&pe[peOff + 4], &machine, 2);
    std::memcpy(&pe[peOff + 6], &numSec, 2);
    std::memcpy(&pe[peOff + 20], &optSize, 2);
    const uint16_t optMagic = 0x020B;
    std::memcpy(&pe[peOff + 24], &optMagic, 2);
    const uint64_t imageBase = 0x140000000ULL;
    const uint32_t textRva = 0x1000;
    const uint32_t rdataRva = textRva + textRawSize;
    const uint32_t sizeOfImage = rdataRva + rdataRawSize;
    std::memcpy(&pe[peOff + 24 + 24], &imageBase, 8);
    std::memcpy(&pe[peOff + 24 + 56], &sizeOfImage, 4);
    std::memcpy(&pe[peOff + 24 + 60], &headerSize, 4);

    auto writeSec = [&](size_t idx, const char* name, uint32_t vsize, uint32_t vaddr,
                        uint32_t rsize, uint32_t roff, uint32_t chars) {
        const size_t sh = peOff + 24 + optSize + idx * 40;
        std::memcpy(&pe[sh], name, std::strlen(name));
        std::memcpy(&pe[sh + 8], &vsize, 4);
        std::memcpy(&pe[sh + 12], &vaddr, 4);
        std::memcpy(&pe[sh + 16], &rsize, 4);
        std::memcpy(&pe[sh + 20], &roff, 4);
        std::memcpy(&pe[sh + 36], &chars, 4);
    };
    writeSec(0, ".text",  textRawSize,  textRva,  textRawSize,  headerSize,               0x60000020u);
    writeSec(1, ".rdata", rdataRawSize, rdataRva, rdataRawSize, headerSize + textRawSize, 0xC0000040u);

    const uint64_t textBaseVA = imageBase + textRva;
    const uint64_t rdataBaseVA = imageBase + rdataRva;
    auto codeAt = [&](uint64_t va) -> uint8_t* {
        return &pe[headerSize + static_cast<size_t>(va - textBaseVA)];
    };
    auto dataAt = [&](uint64_t va) -> uint8_t* {
        return &pe[headerSize + textRawSize + static_cast<size_t>(va - rdataBaseVA)];
    };

    // Place strings in .rdata
    const uint64_t wrongStrVA = rdataBaseVA + 0x100;
    const uint64_t okStrVA    = rdataBaseVA + 0x200;
    const char* wrongStr = "wrong crack me input";
    const char* okStr    = "Access Granted";
    std::memcpy(dataAt(wrongStrVA), wrongStr, std::strlen(wrongStr) + 1);
    std::memcpy(dataAt(okStrVA), okStr, std::strlen(okStr) + 1);

    // Function 1 @ textBaseVA + 0x100: TAKEN branch jumps to "wrong crack me input"
    //   +0x100: 83 F8 01       cmp eax, 1
    //   +0x103: 75 09          jne +9 -> +0x10E (hits wrongStrVA!)
    //   +0x105: 48 8D 0D ...   lea rcx, [rip -> okStrVA]
    //   +0x10C: C3             ret
    //   +0x10D: 90             nop
    //   +0x10E: 48 8D 0D ...   lea rcx, [rip -> wrongStrVA]
    //   +0x115: C3             ret
    {
        const uint64_t fn = textBaseVA + 0x100;
        uint8_t* c = codeAt(fn);
        c[0] = 0x83; c[1] = 0xF8; c[2] = 0x01;
        c[3] = 0x75; c[4] = 0x09; // jne +9 -> fn+0x0E
        c[5] = 0x48; c[6] = 0x8D; c[7] = 0x0D;
        const int32_t dOk = static_cast<int32_t>(static_cast<int64_t>(okStrVA) - static_cast<int64_t>(fn + 12));
        std::memcpy(c + 8, &dOk, 4);
        c[12] = 0xC3;
        c[13] = 0x90;
        c[14] = 0x48; c[15] = 0x8D; c[16] = 0x0D;
        const int32_t dWrong = static_cast<int32_t>(static_cast<int64_t>(wrongStrVA) - static_cast<int64_t>(fn + 21));
        std::memcpy(c + 17, &dWrong, 4);
        c[21] = 0xC3;
    }

    // Function 2 @ textBaseVA + 0x200: FALLTHROUGH hits "wrong crack me input", TAKEN skips to "Access Granted"
    //   +0x200: 83 F8 01       cmp eax, 1
    //   +0x203: 74 09          je +9 -> +0x20E (hits okStrVA!)
    //   +0x205: 48 8D 0D ...   lea rcx, [rip -> wrongStrVA]
    //   +0x20C: C3             ret
    //   +0x20D: 90             nop
    //   +0x20E: 48 8D 0D ...   lea rcx, [rip -> okStrVA]
    //   +0x215: C3             ret
    {
        const uint64_t fn = textBaseVA + 0x200;
        uint8_t* c = codeAt(fn);
        c[0] = 0x83; c[1] = 0xF8; c[2] = 0x01;
        c[3] = 0x74; c[4] = 0x09; // je +9 -> fn+0x0E
        c[5] = 0x48; c[6] = 0x8D; c[7] = 0x0D;
        const int32_t dWrong = static_cast<int32_t>(static_cast<int64_t>(wrongStrVA) - static_cast<int64_t>(fn + 12));
        std::memcpy(c + 8, &dWrong, 4);
        c[12] = 0xC3;
        c[13] = 0x90;
        c[14] = 0x48; c[15] = 0x8D; c[16] = 0x0D;
        const int32_t dOk = static_cast<int32_t>(static_cast<int64_t>(okStrVA) - static_cast<int64_t>(fn + 21));
        std::memcpy(c + 17, &dOk, 4);
        c[21] = 0xC3;
    }

    // Function 3 @ textBaseVA + 0x300: calls secret_stage @ textBaseVA + 0x340 behind `je +5` (skip call)
    {
        const uint64_t callerFn = textBaseVA + 0x300;
        const uint64_t stageFn = textBaseVA + 0x340;
        uint8_t* c = codeAt(callerFn);
        c[0] = 0x83; c[1] = 0xF8; c[2] = 0x00; // cmp eax, 0
        c[3] = 0x74; c[4] = 0x05;              // je +5 -> skip call to stageFn
        c[5] = 0xE8;
        const int32_t rel = static_cast<int32_t>(static_cast<int64_t>(stageFn) - static_cast<int64_t>(callerFn + 10));
        std::memcpy(c + 6, &rel, 4);
        c[10] = 0xC3;
        codeAt(stageFn)[0] = 0xC3;
    }

    const auto tmpPath = std::filesystem::temp_directory_path() / "ds_steer_and_speed_8mb.exe";
    {
        std::ofstream out(tmpPath, std::ios::binary | std::ios::trunc);
        out.write(reinterpret_cast<const char*>(pe.data()), static_cast<std::streamsize>(pe.size()));
    }
    BinaryFile bin;
    CHECK(bin.load(tmpPath.string()));
    std::error_code ec;
    std::filesystem::remove(tmpPath, ec);

    std::vector<StartupFunctionSpan> funcs = {
        {textBaseVA + 0x100, 0x20u, "check_key_jump_fail"},
        {textBaseVA + 0x200, 0x20u, "check_key_fall_fail"},
        {textBaseVA + 0x300, 0x20u, "dispatch_secret_stage"},
        {textBaseVA + 0x340, 0x10u, "secret_stage"},
    };
    std::vector<StartupStringRef> strs = {
        {wrongStrVA, wrongStr},
        {okStrVA, okStr},
    };

    // Cold pass on 8 MiB PE: builds StartupBinaryScanIndex once + analyzes AvoidTarget on "wrong crack me input"
    const auto tCold0 = std::chrono::steady_clock::now();
    const auto avoidWrong = AnalyzeMultiBranchStringPaths(
        bin, nullptr, {}, funcs, strs, wrongStrVA, wrongStr, {}, BranchSteeringGoal::AvoidTarget);
    const auto tCold1 = std::chrono::steady_clock::now();
    const double coldMs = std::chrono::duration<double, std::milli>(tCold1 - tCold0).count();

    CHECK(avoidWrong.valid);
    CHECK(avoidWrong.goal == BranchSteeringGoal::AvoidTarget);
    CHECK(avoidWrong.paths.size() == 2u);
    bool checkedNopAvoid = false;
    bool checkedJmpAvoid = false;
    for (const auto& p : avoidWrong.paths) {
        CHECK(p.verdict == BranchPathVerdict::SafeDirectBypass);
        CHECK(p.recommendedOrigBytes.size() == 2u);
        CHECK(p.recommendedPatchedBytes.size() == 2u);
        if (p.gateVA == textBaseVA + 0x103) {
            // jne +9 jumps TO "wrong crack me input" -> Avoid emits NOP (90 90)
            CHECK(p.gateJumpsToError);
            CHECK(p.recommendedPatchedBytes[0] == 0x90u && p.recommendedPatchedBytes[1] == 0x90u);
            checkedNopAvoid = true;
        } else if (p.gateVA == textBaseVA + 0x203) {
            // je +9 skips OVER "wrong crack me input" -> Avoid emits unconditional JMP (EB 09)
            CHECK(!p.gateJumpsToError);
            CHECK(p.recommendedPatchedBytes[0] == 0xEBu && p.recommendedPatchedBytes[1] == 0x09u);
            checkedJmpAvoid = true;
        }
    }
    CHECK(checkedNopAvoid);
    CHECK(checkedJmpAvoid);

    // Warm cached pass: ReachTarget on "Access Granted" (both polarities!)
    const auto tWarm0 = std::chrono::steady_clock::now();
    const auto reachOk = AnalyzeMultiBranchStringPaths(
        bin, nullptr, {}, funcs, strs, okStrVA, okStr, {}, BranchSteeringGoal::ReachTarget);
    const auto tWarm1 = std::chrono::steady_clock::now();
    const double warmMs = std::chrono::duration<double, std::milli>(tWarm1 - tWarm0).count();

    CHECK(reachOk.valid);
    CHECK(reachOk.goal == BranchSteeringGoal::ReachTarget);
    CHECK(reachOk.paths.size() == 2u);
    bool checkedNopReach = false;
    bool checkedJmpReach = false;
    for (const auto& p : reachOk.paths) {
        CHECK(p.verdict == BranchPathVerdict::SafeDirectBypass);
        CHECK(p.recommendedPatchedBytes.size() == 2u);
        if (p.gateVA == textBaseVA + 0x103) {
            // jne +9 skips OVER "Access Granted" (fallthrough enters it) -> Reach emits NOP (90 90)
            CHECK(!p.gateJumpsToError);
            CHECK(p.recommendedPatchedBytes[0] == 0x90u && p.recommendedPatchedBytes[1] == 0x90u);
            checkedNopReach = true;
        } else if (p.gateVA == textBaseVA + 0x203) {
            // je +9 jumps INTO "Access Granted" -> Reach emits unconditional JMP (EB 09)
            CHECK(p.gateJumpsToError);
            CHECK(p.recommendedPatchedBytes[0] == 0xEBu && p.recommendedPatchedBytes[1] == 0x09u);
            checkedJmpReach = true;
        }
    }
    CHECK(checkedNopReach);
    CHECK(checkedJmpReach);

    // Function VA steering: Force Reach secret_stage (textBaseVA + 0x340) -> NOPs `je +5` at +0x303
    const auto reachStage = AnalyzeMultiBranchStringPaths(
        bin, nullptr, {}, funcs, strs, textBaseVA + 0x340, "secret_stage", {}, BranchSteeringGoal::ReachTarget);
    CHECK(reachStage.valid);
    CHECK(!reachStage.paths.empty());
    if (!reachStage.paths.empty()) {
        CHECK(reachStage.paths[0].gateVA == textBaseVA + 0x303);
        CHECK(reachStage.paths[0].recommendedPatchedBytes.size() == 2u);
        CHECK(reachStage.paths[0].recommendedPatchedBytes[0] == 0x90u &&
              reachStage.paths[0].recommendedPatchedBytes[1] == 0x90u);
    }

    // Function VA steering: Avoid secret_stage -> turns `je +5` into unconditional `jmp +5` (EB 05)
    const auto avoidStage = AnalyzeMultiBranchStringPaths(
        bin, nullptr, {}, funcs, strs, textBaseVA + 0x340, "secret_stage", {}, BranchSteeringGoal::AvoidTarget);
    CHECK(avoidStage.valid);
    CHECK(!avoidStage.paths.empty());
    if (!avoidStage.paths.empty()) {
        CHECK(avoidStage.paths[0].gateVA == textBaseVA + 0x303);
        CHECK(avoidStage.paths[0].recommendedPatchedBytes.size() == 2u);
        CHECK(avoidStage.paths[0].recommendedPatchedBytes[0] == 0xEBu &&
              avoidStage.paths[0].recommendedPatchedBytes[1] == 0x05u);
    }

    std::printf("  [bench 8 MiB PE64] cold single-pass index + trace: %.2f ms | warm cached re-query: %.2f ms\n",
                coldMs, warmMs);
    CHECK(coldMs < 2000.0);
    CHECK(warmMs < 100.0);
}

static void testCfgVerifiedMultiGateAndCrtFiltering() {
    // Build a valid PE64 with a 0x4000-byte .text (VA 0x140001000, raw 0x400)
    // and a 0x1000-byte .rdata (VA 0x140005000, raw 0x4400).
    constexpr uint64_t kImageBase = 0x140000000ULL;
    constexpr uint32_t kTextRva   = 0x1000u;
    constexpr uint32_t kTextRaw   = 0x0400u;
    constexpr uint32_t kTextSize  = 0x4000u;
    constexpr uint32_t kDataRva   = 0x5000u;
    constexpr uint32_t kDataRaw   = 0x4400u;
    constexpr uint32_t kDataSize  = 0x1000u;

    std::vector<uint8_t> pe(kDataRaw + kDataSize, 0u);
    pe[0] = 'M'; pe[1] = 'Z';
    writeLe32(pe, 0x3C, 0x80u);
    pe[0x80] = 'P'; pe[0x81] = 'E';
    writeLe16(pe, 0x84, 0x8664u);
    writeLe16(pe, 0x86, 2u);
    writeLe16(pe, 0x94, 0xF0u);
    writeLe16(pe, 0x96, 0x0022u);
    writeLe16(pe, 0x98, 0x020Bu);
    writeLe32(pe, 0x98 + 16, kTextRva);
    writeLe64(pe, 0x98 + 24, kImageBase);
    writeLe32(pe, 0x98 + 32, 0x1000u);
    writeLe32(pe, 0x98 + 36, 0x200u);
    writeLe32(pe, 0x98 + 56, 0x6000u);
    writeLe32(pe, 0x98 + 60, 0x400u);
    writeLe32(pe, 0x98 + 108, 16u);

    const size_t sec0 = 0x188u;
    std::memcpy(&pe[sec0], ".text", 5);
    writeLe32(pe, sec0 + 8,  kTextSize);
    writeLe32(pe, sec0 + 12, kTextRva);
    writeLe32(pe, sec0 + 16, kTextSize);
    writeLe32(pe, sec0 + 20, kTextRaw);
    writeLe32(pe, sec0 + 36, 0x60000020u);

    const size_t sec1 = sec0 + 40;
    std::memcpy(&pe[sec1], ".rdata", 6);
    writeLe32(pe, sec1 + 8,  kDataSize);
    writeLe32(pe, sec1 + 12, kDataRva);
    writeLe32(pe, sec1 + 16, kDataSize);
    writeLe32(pe, sec1 + 20, kDataRaw);
    writeLe32(pe, sec1 + 36, 0xC0000040u);

    auto placeString = [&](uint32_t dataOff, const char* s) -> uint64_t {
        std::memcpy(&pe[kDataRaw + dataOff], s, std::strlen(s) + 1);
        return kImageBase + kDataRva + dataOff;
    };
    auto emitLeaRdxRip = [&](uint32_t textOff, uint64_t targetVA) -> uint32_t {
        // 48 8D 15 disp32 (7 bytes)
        const uint64_t nextRip = kImageBase + kTextRva + textOff + 7u;
        const int32_t disp = static_cast<int32_t>(targetVA - nextRip);
        pe[kTextRaw + textOff + 0] = 0x48;
        pe[kTextRaw + textOff + 1] = 0x8D;
        pe[kTextRaw + textOff + 2] = 0x15;
        writeLe32(pe, kTextRaw + textOff + 3, static_cast<uint32_t>(disp));
        return textOff + 7u;
    };

    const uint64_t ssoErrVA     = placeString(0x040, "wrong serial diamond");
    const uint64_t loopErrVA    = placeString(0x080, "invalid key after loop");
    const uint64_t orErrVA      = placeString(0x0C0, "wrong license multi");
    const uint64_t andOkVA      = placeString(0x100, "Unlocked Pro Mode");
    const uint64_t coldErrVA    = placeString(0x140, "cold block failure");
    const uint64_t helperErrVA  = placeString(0x180, "helper diamond fail");
    const uint64_t crtPassVA    = placeString(0x1C0, "Access Granted Final");
    const uint64_t crtFailVA    = placeString(0x200, "Wrong Password Final");
    const uint64_t sharedFlagVA = kImageBase + kDataRva + 0x300u;

    std::vector<StartupFunctionSpan> funcs;
    std::vector<StartupStringRef> strs = {
        {ssoErrVA, "wrong serial diamond"},
        {loopErrVA, "invalid key after loop"},
        {orErrVA, "wrong license multi"},
        {andOkVA, "Unlocked Pro Mode"},
        {coldErrVA, "cold block failure"},
        {helperErrVA, "helper diamond fail"},
        {crtPassVA, "Access Granted Final"},
        {crtFailVA, "Wrong Password Final"},
    };

    // -------------------------------------------------------------------------
    // Case 1: Diamond SSO branch right before error string must be REJECTED
    // -------------------------------------------------------------------------
    {
        const uint32_t fnOff = 0x0100u;
        uint32_t p = fnOff;
        // +0x00: test eax, eax (85 C0)
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0;
        // +0x02: jnz ok (75 <rel8>) -> patched below
        const uint32_t realGateOff = p;
        pe[kTextRaw + p++] = 0x75; pe[kTextRaw + p++] = 0x00;
        // +0x04: SSO diamond: cmp rcx, 0x0F (48 83 F9 0F); jb short_str (+5)
        pe[kTextRaw + p++] = 0x48; pe[kTextRaw + p++] = 0x83; pe[kTextRaw + p++] = 0xF9; pe[kTextRaw + p++] = 0x0F;
        pe[kTextRaw + p++] = 0x72; pe[kTextRaw + p++] = 0x05; // jb +5 -> merges right onto lea rdx
        // 5-byte slow-path body (nops)
        for (int i = 0; i < 5; ++i) pe[kTextRaw + p++] = 0x90;
        // short_str merge point: lea rdx, [rip -> ssoErrVA]; xor eax, eax; ret
        p = emitLeaRdxRip(p, ssoErrVA);
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        // ok: mov eax, 1; ret
        const uint32_t okOff = p;
        pe[kTextRaw + realGateOff + 1] = static_cast<uint8_t>(okOff - (realGateOff + 2u));
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + fnOff, p - fnOff, "check_with_sso_diamond"});
    }

    // -------------------------------------------------------------------------
    // Case 2: Loop back-edge right before error string must be REJECTED
    // -------------------------------------------------------------------------
    {
        const uint32_t fnOff = 0x0180u;
        uint32_t p = fnOff;
        // +0x00: test edi, edi (85 FF)
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xFF;
        // +0x02: je fail_block (0F 84 rel32)
        const uint32_t realGateOff = p;
        pe[kTextRaw + p++] = 0x0F; pe[kTextRaw + p++] = 0x84;
        writeLe32(pe, kTextRaw + p, 0u); p += 4;
        // success path: mov eax, 1; ret
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        // fail_block: loop dec ecx (FF C9); jnz -4 (75 FC); lea rdx, loopErrVA; xor eax, eax; ret
        const uint32_t failOff = p;
        writeLe32(pe, kTextRaw + realGateOff + 2, failOff - (realGateOff + 6u));
        pe[kTextRaw + p++] = 0xFF; pe[kTextRaw + p++] = 0xC9;
        pe[kTextRaw + p++] = 0x75; pe[kTextRaw + p++] = 0xFC; // back-edge!
        p = emitLeaRdxRip(p, loopErrVA);
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + fnOff, p - fnOff, "check_with_loop_before_fail"});
    }

    // -------------------------------------------------------------------------
    // Case 3: 3-gate OR-chain jumping to shared error string
    // -------------------------------------------------------------------------
    const uint64_t orGate1VA = kImageBase + kTextRva + 0x0202u;
    const uint64_t orGate2VA = kImageBase + kTextRva + 0x0206u;
    const uint64_t orGate3VA = kImageBase + kTextRva + 0x020Au;
    {
        const uint32_t fnOff = 0x0200u;
        uint32_t p = fnOff;
        // +0x00: test eax, eax; jz fail
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0;
        const uint32_t g1 = p; pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x00;
        // +0x04: test ebx, ebx; jz fail
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xDB;
        const uint32_t g2 = p; pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x00;
        // +0x08: test ecx, ecx; jz fail
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC9;
        const uint32_t g3 = p; pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x00;
        // success: mov eax, 1; ret
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        // fail: lea rdx, orErrVA; xor eax, eax; ret
        const uint32_t failOff = p;
        pe[kTextRaw + g1 + 1] = static_cast<uint8_t>(failOff - (g1 + 2u));
        pe[kTextRaw + g2 + 1] = static_cast<uint8_t>(failOff - (g2 + 2u));
        pe[kTextRaw + g3 + 1] = static_cast<uint8_t>(failOff - (g3 + 2u));
        p = emitLeaRdxRip(p, orErrVA);
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + fnOff, p - fnOff, "validate_three_or_checks"});
    }

    // -------------------------------------------------------------------------
    // Case 4: 2-gate AND-chain guarding a ReachTarget success string
    // -------------------------------------------------------------------------
    {
        const uint32_t fnOff = 0x0280u;
        uint32_t p = fnOff;
        // test eax, eax; jz bail
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0;
        const uint32_t g1 = p; pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x00;
        // test ebx, ebx; jz bail
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xDB;
        const uint32_t g2 = p; pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x00;
        // target: lea rdx, andOkVA; mov eax, 1; ret
        p = emitLeaRdxRip(p, andOkVA);
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        // bail: xor eax, eax; ret
        const uint32_t bailOff = p;
        pe[kTextRaw + g1 + 1] = static_cast<uint8_t>(bailOff - (g1 + 2u));
        pe[kTextRaw + g2 + 1] = static_cast<uint8_t>(bailOff - (g2 + 2u));
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + fnOff, p - fnOff, "reach_two_and_guards"});
    }

    // -------------------------------------------------------------------------
    // Case 5: Wide function (> 1 KiB cold block) + unconditional jmp trampoline
    // -------------------------------------------------------------------------
    const uint64_t wideGateVA = kImageBase + kTextRva + 0x0402u;
    {
        const uint32_t fnOff = 0x0400u;
        uint32_t p = fnOff;
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0; // test eax, eax
        const uint32_t gOff = p;
        pe[kTextRaw + p++] = 0x0F; pe[kTextRaw + p++] = 0x84; // je tramp (> 1 KiB away)
        writeLe32(pe, kTextRaw + p, 0u); p += 4;
        // 0x420 bytes of normal hot-path code (nops) + ret
        for (uint32_t i = 0; i < 0x420u; ++i) pe[kTextRaw + p++] = 0x90;
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        // tramp: jmp cold_err (+0x08)
        const uint32_t trampOff = p;
        writeLe32(pe, kTextRaw + gOff + 2, trampOff - (gOff + 6u));
        pe[kTextRaw + p++] = 0xEB; pe[kTextRaw + p++] = 0x08;
        for (int i = 0; i < 8; ++i) pe[kTextRaw + p++] = 0x90;
        // cold_err: lea rdx, coldErrVA; xor eax, eax; ret
        p = emitLeaRdxRip(p, coldErrVA);
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + fnOff, p - fnOff, "wide_cold_error_fn"});
    }

    // -------------------------------------------------------------------------
    // Case 6: Small helper with internal diamond called conditionally by caller
    // -------------------------------------------------------------------------
    const uint32_t helperFnOff = 0x0900u;
    const uint64_t helperFnVA  = kImageBase + kTextRva + helperFnOff;
    const uint64_t callerGateVA = kImageBase + kTextRva + 0x0942u;
    {
        uint32_t p = helperFnOff;
        // Internal SSO diamond -> lea rdx, helperErrVA; ret
        pe[kTextRaw + p++] = 0x48; pe[kTextRaw + p++] = 0x83; pe[kTextRaw + p++] = 0xF9; pe[kTextRaw + p++] = 0x0F;
        pe[kTextRaw + p++] = 0x72; pe[kTextRaw + p++] = 0x02;
        pe[kTextRaw + p++] = 0x90; pe[kTextRaw + p++] = 0x90;
        p = emitLeaRdxRip(p, helperErrVA);
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({helperFnVA, p - helperFnOff, "show_error_helper"});

        const uint32_t callerOff = 0x0940u;
        p = callerOff;
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0; // test eax, eax
        pe[kTextRaw + p++] = 0x75; pe[kTextRaw + p++] = 0x05; // jnz +5 (skips call show_error_helper)
        pe[kTextRaw + p++] = 0xE8;
        const int32_t callDisp = static_cast<int32_t>(helperFnVA - (kImageBase + kTextRva + p + 4u));
        writeLe32(pe, kTextRaw + p, static_cast<uint32_t>(callDisp)); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        funcs.push_back({kImageBase + kTextRva + callerOff, p - callerOff, "caller_auth_check"});
    }

    // -------------------------------------------------------------------------
    // Case 7: 220 low-VA CRT stubs before real verify_user_hash function
    // -------------------------------------------------------------------------
    std::vector<StartupFunctionSpan> crtFloodFuncs;
    for (uint32_t ci = 0; ci < 220u; ++ci) {
        const uint32_t stubOff = 0x0A00u + ci * 0x18u;
        uint32_t p = stubOff;
        // Stub with a global write + branch (would previously trick Stage 1/3!)
        pe[kTextRaw + p++] = 0x85; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0x74; pe[kTextRaw + p++] = 0x07;
        pe[kTextRaw + p++] = 0xC6; pe[kTextRaw + p++] = 0x05;
        const int32_t wd = static_cast<int32_t>(sharedFlagVA - (kImageBase + kTextRva + p + 5u));
        writeLe32(pe, kTextRaw + p, static_cast<uint32_t>(wd)); p += 4;
        pe[kTextRaw + p++] = 0x01;
        pe[kTextRaw + p++] = 0xC3;
        crtFloodFuncs.push_back({
            kImageBase + kTextRva + stubOff,
            p - stubOff,
            "__scrt_stub_" + std::to_string(ci)
        });
    }
    const uint32_t realVerifyOff = 0x3C00u;
    const uint64_t realVerifyVA  = kImageBase + kTextRva + realVerifyOff;
    const uint64_t realVerifyGateVA = realVerifyVA + 2u;
    {
        uint32_t p = realVerifyOff;
        pe[kTextRaw + p++] = 0x39; pe[kTextRaw + p++] = 0xD0; // cmp eax, edx
        const uint32_t gOff = p;
        pe[kTextRaw + p++] = 0x75; pe[kTextRaw + p++] = 0x00; // jne fail
        p = emitLeaRdxRip(p, crtPassVA);
        pe[kTextRaw + p++] = 0xB8; writeLe32(pe, kTextRaw + p, 1u); p += 4;
        pe[kTextRaw + p++] = 0xC3;
        const uint32_t failOff = p;
        pe[kTextRaw + gOff + 1] = static_cast<uint8_t>(failOff - (gOff + 2u));
        p = emitLeaRdxRip(p, crtFailVA);
        pe[kTextRaw + p++] = 0x31; pe[kTextRaw + p++] = 0xC0;
        pe[kTextRaw + p++] = 0xC3;
        crtFloodFuncs.push_back({realVerifyVA, p - realVerifyOff, "verify_user_hash"});
    }

    auto loadPeBytes = [](const std::vector<uint8_t>& bytes, const char* fileName, BinaryFile& out) -> bool {
        const auto p = std::filesystem::temp_directory_path() / fileName;
        {
            std::ofstream os(p, std::ios::binary | std::ios::trunc);
            os.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        const bool ok = out.load(p.string());
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return ok;
    };

    BinaryFile bin;
    CHECK(loadPeBytes(pe, "ds_cfg_multigate_test.exe", bin));
    const std::vector<uint8_t> pristine = bin.bytes();

    // Verify Case 1: SSO diamond rejected, real upstream gate selected
    {
        const auto rep = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, ssoErrVA, "wrong serial diamond", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(rep.valid);
        CHECK(rep.paths.size() == 1u);
        if (rep.paths.size() == 1u) {
            CHECK(rep.paths[0].gateVA == kImageBase + kTextRva + 0x0102u);
            CHECK(rep.paths[0].cfgVerified);
            CHECK(rep.paths[0].patchEffectVerified);
            CHECK(rep.paths[0].recommendedPatchedBytes.size() == 2u);
            CHECK(rep.paths[0].recommendedPatchedBytes[0] == 0xEBu);
        }
    }

    // Verify Case 2: Loop back-edge rejected, real upstream je selected
    {
        const auto rep = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, loopErrVA, "invalid key after loop", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(rep.valid);
        CHECK(rep.paths.size() == 1u);
        if (rep.paths.size() == 1u) {
            CHECK(rep.paths[0].gateVA == kImageBase + kTextRva + 0x0182u);
            CHECK(rep.paths[0].cfgVerified);
            CHECK(rep.paths[0].patchEffectVerified);
            CHECK(rep.paths[0].recommendedPatchedBytes.size() == 6u);
            CHECK(rep.paths[0].recommendedPatchedBytes[0] == 0x90u);
        }
    }

    // Verify Case 3: 3-gate OR-chain + progressive patching keeps patched gates visible!
    {
        const auto rep0 = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, orErrVA, "wrong license multi", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(rep0.valid);
        CHECK(rep0.paths.size() == 3u);
        CHECK(rep0.activeActionableCount == 3u);
        CHECK(rep0.alreadyPatchedCount == 0u);
        CHECK(!rep0.allStaticPathsSatisfied);
        CHECK(rep0.completePatchPathIndices.size() == 3u);
        for (const auto& p : rep0.paths) {
            CHECK(p.cfgVerified);
            CHECK(p.patchEffectVerified);
            CHECK(p.isPartOfMultiGateChain);
            CHECK(p.siblingActiveGatesInFn == 2u);
            CHECK(p.recommendedPatchedBytes.size() == 2u);
            CHECK(p.recommendedPatchedBytes[0] == 0x90u && p.recommendedPatchedBytes[1] == 0x90u);
        }

        // Apply gate 1 only -> must remain visible as AlreadyPatched, 2 active left
        std::vector<uint8_t> pePatch1 = pe;
        pePatch1[kTextRaw + 0x0202u] = 0x90; pePatch1[kTextRaw + 0x0203u] = 0x90;
        BinaryFile bin1;
        CHECK(loadPeBytes(pePatch1, "ds_cfg_multigate_patch1.exe", bin1));
        const auto rep1 = AnalyzeMultiBranchStringPaths(
            bin1, nullptr, pristine, funcs, strs, orErrVA, "wrong license multi", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(rep1.valid);
        CHECK(rep1.paths.size() == 3u);
        CHECK(rep1.alreadyPatchedCount == 1u);
        CHECK(rep1.activeActionableCount == 2u);
        CHECK(rep1.completePatchPathIndices.size() == 2u);
        CHECK(!rep1.allStaticPathsSatisfied);
        bool sawPatchedGate1 = false;
        for (const auto& p : rep1.paths) {
            if (p.gateVA == orGate1VA) sawPatchedGate1 = p.alreadyPatched && (p.verdict == BranchPathVerdict::AlreadyPatched);
        }
        CHECK(sawPatchedGate1);

        // Apply all 3 gates -> allStaticPathsSatisfied == true!
        std::vector<uint8_t> pePatchAll = pePatch1;
        pePatchAll[kTextRaw + 0x0206u] = 0x90; pePatchAll[kTextRaw + 0x0207u] = 0x90;
        pePatchAll[kTextRaw + 0x020Au] = 0x90; pePatchAll[kTextRaw + 0x020Bu] = 0x90;
        BinaryFile binAll;
        CHECK(loadPeBytes(pePatchAll, "ds_cfg_multigate_patch_all.exe", binAll));
        const auto repAll = AnalyzeMultiBranchStringPaths(
            binAll, nullptr, pristine, funcs, strs, orErrVA, "wrong license multi", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(repAll.valid);
        CHECK(repAll.paths.size() == 3u);
        CHECK(repAll.alreadyPatchedCount == 3u);
        CHECK(repAll.activeActionableCount == 0u);
        CHECK(repAll.completePatchPathIndices.empty());
        CHECK(repAll.allStaticPathsSatisfied);
        (void)orGate2VA; (void)orGate3VA;
    }

    // Verify Case 4: 2-gate AND-chain for ReachTarget discovers both dominating guards
    {
        const auto rep = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, andOkVA, "Unlocked Pro Mode", {}, BranchSteeringGoal::ReachTarget);
        CHECK(rep.valid);
        CHECK(rep.paths.size() == 2u);
        CHECK(rep.completePatchPathIndices.size() == 2u);
        CHECK(!rep.allStaticPathsSatisfied);
        for (const auto& p : rep.paths) {
            CHECK(p.cfgVerified);
            CHECK(p.patchEffectVerified);
            CHECK(p.recommendedPatchedBytes.size() == 2u);
            CHECK(p.recommendedPatchedBytes[0] == 0x90u && p.recommendedPatchedBytes[1] == 0x90u);
        }
        std::vector<uint8_t> peReachAll = pe;
        peReachAll[kTextRaw + 0x0282u] = 0x90; peReachAll[kTextRaw + 0x0283u] = 0x90;
        peReachAll[kTextRaw + 0x0286u] = 0x90; peReachAll[kTextRaw + 0x0287u] = 0x90;
        BinaryFile binReachAll;
        CHECK(loadPeBytes(peReachAll, "ds_cfg_and_reach_all.exe", binReachAll));
        const auto repDone = AnalyzeMultiBranchStringPaths(
            binReachAll, nullptr, pristine, funcs, strs, andOkVA, "Unlocked Pro Mode", {}, BranchSteeringGoal::ReachTarget);
        CHECK(repDone.allStaticPathsSatisfied);
        CHECK(repDone.alreadyPatchedCount == 2u);
        CHECK(repDone.activeActionableCount == 0u);
    }

    // Verify Case 5: Wide > 1 KiB cold block + jmp trampoline
    {
        const auto rep = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, coldErrVA, "cold block failure", {}, BranchSteeringGoal::AvoidTarget);
        CHECK(rep.valid);
        CHECK(rep.paths.size() == 1u);
        if (rep.paths.size() == 1u) {
            CHECK(rep.paths[0].gateVA == wideGateVA);
            CHECK(rep.paths[0].cfgVerified);
            CHECK(rep.paths[0].patchEffectVerified);
            CHECK(rep.paths[0].recommendedPatchedBytes.size() == 6u);
            CHECK(rep.paths[0].recommendedPatchedBytes[0] == 0x90u);
        }
    }

    // Verify Case 6: Small helper with internal diamond -> walks 1 caller hop up to caller_auth_check
    {
        const auto routes = FindGatesRoutingToString(
            bin, nullptr, helperErrVA, funcs, {}, "helper diamond fail", pristine);
        CHECK(!routes.empty());
        bool foundCallerGate = false;
        for (const auto& rt : routes) {
            if (rt.gateVA == callerGateVA && rt.cfgVerified) foundCallerGate = true;
        }
        CHECK(foundCallerGate);
    }

    // Verify Case 7: 220 CRT stubs at low VAs do NOT crowd out real verify_user_hash
    {
        CrackmeLoginHashHelperRequest req{};
        const auto cm = AnalyzeAndBuildCrackmeLoginHashPlan(
            bin, nullptr, pristine, crtFloodFuncs, strs, req);
        CHECK(cm.valid);
        CHECK(cm.compareGate.found);
        CHECK(cm.compareGate.functionVA == realVerifyVA);
        CHECK(cm.compareGate.gateVA == realVerifyGateVA);
        CHECK(!cm.patchSteps.empty());
        bool hasRealCompareStep = false;
        for (const auto& st : cm.patchSteps) {
            if (st.targetVA == realVerifyGateVA && st.patchedBytes.size() == 2u &&
                st.patchedBytes[0] == 0x90u && st.patchedBytes[1] == 0x90u) {
                hasRealCompareStep = true;
            }
        }
        CHECK(hasRealCompareStep);
    }
}

static void testNullPointerSingletonCrashAndCaseSensitivity() {
    auto pe = buildCrackmeLoginAndUsernameHashPe64();
    // Layout from buildCrackmeLoginAndUsernameHashPe64():
    //   .text  raw=0x400, size=0x400, VA=0x140001000
    //   .rdata raw=0x800, size=0x400, VA=0x140002000
    std::memset(&pe[0x400], 0xCC, 0x400);
    std::memset(&pe[0x800], 0x00, 0x400);

    constexpr uint64_t kTextVA  = 0x140001000ULL;
    constexpr uint64_t kRdataVA = 0x140002000ULL;
    constexpr size_t   kTextRaw = 0x400u;
    constexpr size_t   kRdataRaw = 0x800u;

    auto writeBytes = [&](size_t rawOff, const std::vector<uint8_t>& b) {
        std::memcpy(&pe[rawOff], b.data(), b.size());
    };
    auto writeStr = [&](size_t rdataOff, const char* s) -> uint64_t {
        std::memcpy(&pe[kRdataRaw + rdataOff], s, std::strlen(s) + 1);
        return kRdataVA + rdataOff;
    };
    auto rel32 = [](uint64_t nextRip, uint64_t targetVA) -> std::array<uint8_t, 4> {
        const int32_t d = static_cast<int32_t>(static_cast<int64_t>(targetVA) - static_cast<int64_t>(nextRip));
        std::array<uint8_t, 4> out{};
        std::memcpy(out.data(), &d, 4);
        return out;
    };
    auto appendRel32 = [&](std::vector<uint8_t>& buf, uint64_t fnVA, uint64_t targetVA, size_t trailingImmBytes = 0) {
        const uint64_t nextRip = fnVA + buf.size() + 4 + trailingImmBytes;
        const auto d = rel32(nextRip, targetVA);
        buf.insert(buf.end(), d.begin(), d.end());
    };

    // Globals in .rdata (treated as static data slots)
    constexpr uint64_t gPmVA  = kRdataVA + 0x340u;
    constexpr uint64_t gPm2VA = kRdataVA + 0x350u;

    // Strings in .rdata
    const uint64_t lowerStrVA     = writeStr(0x040u, "platform manager not initialized");
    const uint64_t capStrVA       = writeStr(0x080u, "Platform Manager not initialized");
    const uint64_t ungatedStrVA   = writeStr(0x0C0u, "Audio Manager not initialized");
    const uint64_t orphanLowStrVA = writeStr(0x100u, "audio manager not initialized");

    // 1. fnInitPm @ 0x140001040: `lock cmpxchg [rip+gPmVA], rcx; ret`
    constexpr uint64_t fnInitPmVA = kTextVA + 0x040u;
    {
        std::vector<uint8_t> b = { 0xF0, 0x48, 0x0F, 0xB1, 0x0D };
        appendRel32(b, fnInitPmVA, gPmVA);
        b.push_back(0xC3);
        writeBytes(kTextRaw + 0x040u, b);
    }

    // 2. fnStartSubsystem @ 0x140001080: `call fnInitPm; ret` (hop 1 wrapper)
    constexpr uint64_t fnStartSubVA = kTextVA + 0x080u;
    {
        std::vector<uint8_t> b = { 0xE8 };
        appendRel32(b, fnStartSubVA, fnInitPmVA);
        b.push_back(0xC3);
        writeBytes(kTextRaw + 0x080u, b);
    }

    // 3. fnBootApp @ 0x1400010C0: `test ecx, ecx; jz +5; call fnStartSubsystem; ret` (hop 2 controlling gate @ +0xC2!)
    constexpr uint64_t fnBootAppVA = kTextVA + 0x0C0u;
    constexpr uint64_t bootGateVA  = fnBootAppVA + 2u;
    {
        std::vector<uint8_t> b = { 0x85, 0xC9, 0x74, 0x05, 0xE8 };
        appendRel32(b, fnBootAppVA, fnStartSubVA);
        b.push_back(0xC3);
        writeBytes(kTextRaw + 0x0C0u, b);
    }

    // 4. fnUsePmCmpQword @ 0x140001100:
    //    cmp qword ptr [rip+gPmVA], 0  (48 83 3D disp32 00) -> 8 bytes
    //    je errBlock                   (74 0B)              -> 2 bytes (skips 11 bytes)
    //    mov rcx, [rip+gPmVA]          (48 8B 0D disp32)    -> 7 bytes (reload global!)
    //    mov rax, [rcx]                (48 8B 01)           -> 3 bytes (null deref!)
    //    ret                           (C3)                 -> 1 byte
    //    errBlock:
    //    lea rax, [rip+capStrVA]       (48 8D 05 disp32)    -> 7 bytes
    //    xor eax, eax; ret             (31 C0 C3)
    constexpr uint64_t fnUsePmCmpVA = kTextVA + 0x100u;
    constexpr uint64_t cmpGateVA    = fnUsePmCmpVA + 8u;
    {
        std::vector<uint8_t> b = { 0x48, 0x83, 0x3D };
        appendRel32(b, fnUsePmCmpVA, gPmVA, 1u); // trailing imm8=0
        b.push_back(0x00);
        b.push_back(0x74); b.push_back(0x0B); // je +11
        b.push_back(0x48); b.push_back(0x8B); b.push_back(0x0D);
        appendRel32(b, fnUsePmCmpVA, gPmVA);
        b.push_back(0x48); b.push_back(0x8B); b.push_back(0x01); // mov rax, [rcx]
        b.push_back(0xC3);
        b.push_back(0x48); b.push_back(0x8D); b.push_back(0x05);
        appendRel32(b, fnUsePmCmpVA, capStrVA);
        b.push_back(0x31); b.push_back(0xC0); b.push_back(0xC3);
        writeBytes(kTextRaw + 0x100u, b);
    }

    // 5. fnGetPm @ 0x140001180: singleton getter `mov rax, [rip+gPmVA]; ret`
    constexpr uint64_t fnGetPmVA = kTextVA + 0x180u;
    {
        std::vector<uint8_t> b = { 0x48, 0x8B, 0x05 };
        appendRel32(b, fnGetPmVA, gPmVA);
        b.push_back(0xC3);
        writeBytes(kTextRaw + 0x180u, b);
    }

    // 6. fnUsePmGetter @ 0x1400011C0:
    //    call fnGetPm                  (E8 rel32)         -> 5 bytes
    //    test rax, rax                 (48 85 C0)         -> 3 bytes
    //    je errBlock                   (74 07)            -> 2 bytes (skips 7 bytes)
    //    mov rcx, rax                  (48 89 C1)         -> 3 bytes (alias!)
    //    call qword ptr [rcx+0x10]     (FF 51 10)         -> 3 bytes (null vtable deref!)
    //    ret                           (C3)               -> 1 byte
    //    errBlock:
    //    lea rax, [rip+lowerStrVA]     (48 8D 05 disp32)  -> 7 bytes
    //    xor eax, eax; ret             (31 C0 C3)
    constexpr uint64_t fnUsePmGetterVA = kTextVA + 0x1C0u;
    constexpr uint64_t getterGateVA    = fnUsePmGetterVA + 8u;
    {
        std::vector<uint8_t> b = { 0xE8 };
        appendRel32(b, fnUsePmGetterVA, fnGetPmVA);
        b.push_back(0x48); b.push_back(0x85); b.push_back(0xC0);
        b.push_back(0x74); b.push_back(0x07);
        b.push_back(0x48); b.push_back(0x89); b.push_back(0xC1); // mov rcx, rax
        b.push_back(0xFF); b.push_back(0x51); b.push_back(0x10); // call [rcx+0x10]
        b.push_back(0xC3);
        b.push_back(0x48); b.push_back(0x8D); b.push_back(0x05);
        appendRel32(b, fnUsePmGetterVA, lowerStrVA);
        b.push_back(0x31); b.push_back(0xC0); b.push_back(0xC3);
        writeBytes(kTextRaw + 0x1C0u, b);
    }

    // 7. fnUnGatedInit @ 0x140001240: writes gPm2VA unconditionally, NO callers with a gate
    constexpr uint64_t fnUnGatedInitVA = kTextVA + 0x240u;
    {
        std::vector<uint8_t> b = { 0x48, 0x89, 0x0D };
        appendRel32(b, fnUnGatedInitVA, gPm2VA);
        b.push_back(0xC3);
        writeBytes(kTextRaw + 0x240u, b);
    }

    // 8. fnUsePm2 @ 0x140001280: `cmp qword [rip+gPm2VA], 0; je err; mov rcx, [rip+gPm2VA]; mov rax, [rcx]; ret; err: lea rax, [rip+ungatedStrVA]`
    constexpr uint64_t fnUsePm2VA = kTextVA + 0x280u;
    {
        std::vector<uint8_t> b = { 0x48, 0x83, 0x3D };
        appendRel32(b, fnUsePm2VA, gPm2VA, 1u);
        b.push_back(0x00);
        b.push_back(0x74); b.push_back(0x0B);
        b.push_back(0x48); b.push_back(0x8B); b.push_back(0x0D);
        appendRel32(b, fnUsePm2VA, gPm2VA);
        b.push_back(0x48); b.push_back(0x8B); b.push_back(0x01);
        b.push_back(0xC3);
        b.push_back(0x48); b.push_back(0x8D); b.push_back(0x05);
        appendRel32(b, fnUsePm2VA, ungatedStrVA);
        b.push_back(0x31); b.push_back(0xC0); b.push_back(0xC3);
        writeBytes(kTextRaw + 0x280u, b);
    }

    auto loadTempPe = [](const std::vector<uint8_t>& bytes, const char* name, BinaryFile& out) -> bool {
        const auto p = std::filesystem::temp_directory_path() / name;
        {
            std::ofstream f(p, std::ios::binary | std::ios::trunc);
            f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        const bool ok = out.load(p.string());
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return ok;
    };

    const std::vector<StartupFunctionSpan> funcs = {
        { fnInitPmVA,      0x30u, "PlatformManager_Init" },
        { fnStartSubVA,    0x20u, "StartSubsystems" },
        { fnBootAppVA,     0x20u, "BootApplication" },
        { fnUsePmCmpVA,    0x50u, "UsePlatformManager_CmpQword" },
        { fnGetPmVA,       0x20u, "PlatformManager_GetInstance" },
        { fnUsePmGetterVA, 0x50u, "UsePlatformManager_Getter" },
        { fnUnGatedInitVA, 0x20u, "AudioManager_Init" },
        { fnUsePm2VA,      0x50u, "UseAudioManager" },
    };
    const std::vector<StartupStringRef> strs = {
        { lowerStrVA,     "platform manager not initialized" },
        { capStrVA,       "Platform Manager not initialized" },
        { ungatedStrVA,   "Audio Manager not initialized" },
        { orphanLowStrVA, "audio manager not initialized" },
    };

    const std::vector<uint8_t> pristine = pe;
    BinaryFile bin;
    CHECK(loadTempPe(pe, "ds_null_singleton_pristine.exe", bin));

    // Scenario 1 + 2 + 5a: Grouped analysis (exactCaseOnly == false) seeded with lowercase string
    {
        const auto rep = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, lowerStrVA, "platform manager not initialized",
            {}, BranchSteeringGoal::AvoidTarget, false);
        CHECK(rep.valid);
        CHECK(!rep.exactCaseOnly);
        CHECK(rep.matchedStrings.size() == 2u);
        CHECK(rep.matchedStrings[0].address == lowerStrVA);
        CHECK(rep.paths.size() == 2u);

        bool sawCmpQword = false;
        bool sawGetter = false;
        for (const auto& p : rep.paths) {
            if (p.gateVA == cmpGateVA) {
                sawCmpQword = true;
                CHECK(p.testedStateVarVA == gPmVA);
                CHECK(p.testsNullPointer);
                CHECK(p.successPathDerefsTestedReg);
                CHECK(p.hasUpstreamInit);
                CHECK(p.upstreamInitFnVA == fnInitPmVA);
                CHECK(p.upstreamGateVA == bootGateVA); // 2 hops up!
                CHECK(p.verdict == BranchPathVerdict::RecommendedUpstreamInit);
                CHECK(p.recommendedPatchVA == bootGateVA);
                CHECK(!p.matchesExactSeedString);
            }
            if (p.gateVA == getterGateVA) {
                sawGetter = true;
                CHECK(p.getterFnVA == fnGetPmVA);
                CHECK(p.testedStateVarVA == gPmVA);
                CHECK(p.testsNullPointer);
                CHECK(p.successPathDerefsTestedReg);
                CHECK(p.hasUpstreamInit);
                CHECK(p.upstreamInitFnVA == fnInitPmVA);
                CHECK(p.upstreamGateVA == bootGateVA);
                CHECK(p.verdict == BranchPathVerdict::RecommendedUpstreamInit);
                CHECK(p.matchesExactSeedString);
            }
        }
        CHECK(sawCmpQword);
        CHECK(sawGetter);
    }

    // Scenario 5b: exactCaseOnly == true seeded with lowercase string MUST NOT pull in capitalized variant!
    {
        const auto repExact = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, lowerStrVA, "platform manager not initialized",
            {}, BranchSteeringGoal::AvoidTarget, true);
        CHECK(repExact.valid);
        CHECK(repExact.exactCaseOnly);
        CHECK(repExact.matchedStrings.size() == 1u);
        CHECK(repExact.matchedStrings[0].address == lowerStrVA);
        CHECK(repExact.paths.size() == 1u);
        if (repExact.paths.size() == 1u) {
            CHECK(repExact.paths[0].stringVA == lowerStrVA);
            CHECK(repExact.paths[0].gateVA == getterGateVA);
            CHECK(repExact.paths[0].matchesExactSeedString);
        }
    }

    // Scenario 3: Un-gated null-pointer guard -> AvoidNullDerefOrCrash (no direct bypass!), exposes upstreamInitFnVA
    {
        const auto repCrash = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, ungatedStrVA, "Audio Manager not initialized",
            {}, BranchSteeringGoal::AvoidTarget, true);
        CHECK(repCrash.valid);
        CHECK(repCrash.paths.size() == 1u);
        if (repCrash.paths.size() == 1u) {
            const auto& p = repCrash.paths[0];
            CHECK(p.testedStateVarVA == gPm2VA);
            CHECK(p.testsNullPointer);
            CHECK(p.successPathDerefsTestedReg);
            CHECK(p.verdict == BranchPathVerdict::AvoidNullDerefOrCrash);
            CHECK(p.recommendedPatchVA == 0);
            CHECK(p.recommendedPatchedBytes.empty());
            CHECK(p.hasUpstreamInit);
            CHECK(p.upstreamInitFnVA == fnUnGatedInitVA);
        }
    }

    // Scenario 5c: Exact-case seed has 0 static refs while capitalized sibling has refs -> diagnostic flagged!
    {
        const auto repOrphan = AnalyzeMultiBranchStringPaths(
            bin, nullptr, pristine, funcs, strs, orphanLowStrVA, "audio manager not initialized",
            {}, BranchSteeringGoal::AvoidTarget, false);
        CHECK(repOrphan.valid);
        CHECK(repOrphan.exactSeedHadZeroStaticRefs);
        CHECK(!repOrphan.exactSeedDiagnostic.empty());
        CHECK(repOrphan.paths.size() == 1u);
        if (repOrphan.paths.size() == 1u) {
            CHECK(repOrphan.paths[0].stringVA == ungatedStrVA);
            CHECK(!repOrphan.paths[0].matchesExactSeedString);
        }
    }

    // Scenario 4: Active patch conflict inside upstream caller chain (fnBootApp patched to skip StartSubsystems!)
    {
        auto conflictPe = pe;
        // Replace `je +5` (74 05) at bootGateVA (0x1400010C2 -> raw 0x4C2) with `jmp +5` (EB 05)
        conflictPe[kTextRaw + 0x0C2u] = 0xEB;
        conflictPe[kTextRaw + 0x0C3u] = 0x05;
        BinaryFile conflictBin;
        CHECK(loadTempPe(conflictPe, "ds_null_singleton_conflict.exe", conflictBin));

        const auto repConf = AnalyzeMultiBranchStringPaths(
            conflictBin, nullptr, pristine, funcs, strs, capStrVA, "Platform Manager not initialized",
            {}, BranchSteeringGoal::AvoidTarget, true);
        CHECK(repConf.valid);
        CHECK(repConf.paths.size() == 1u);
        if (repConf.paths.size() == 1u) {
            CHECK(repConf.paths[0].hasActivePatchConflict);
            CHECK(repConf.paths[0].conflictPatchVA == bootGateVA);
        }
    }
}

void testPatchVerificationConsoleAndMassNullptrFix() {
    // Build a minimal PE64 with:
    //  - BootApplication (0x1400010C0): `test eax, eax; je +5; call PlatformManager_Init; ret`
    //    -> upstream gate @ 0x1400010C2 (file offset 0x4C2, 2 bytes: 74 05)
    //  - PlatformManager_Init (0x140001040): `mov qword [rip+g_pm], rcx; ret`
    //  - UsePlatformManager (0x140001100):
    //      0x140001100: 48 83 3D <disp> 00   (8 bytes: cmp qword [rip+g_pm], 0)
    //      0x140001108: 74 10                (2 bytes: je +16 -> 0x14000111A err)
    //      0x14000110A: 48 8B 05 <disp>      (7 bytes: mov rax, [rip+g_pm])
    //      0x140001111: 48 8B 48 18          (4 bytes: mov rcx, [rax+0x18] -> null deref!)
    //      0x140001115: 90 90 90 90 C3       (5 bytes padding + ret)
    //      0x14000111A: 48 8D 0D <disp>      (7 bytes: lea rcx, [rip+errStr])
    //      0x140001121: C3                   (ret)
    //  - BranchTestFn (0x140001200): 90 90 90 90 90 C3 (6 bytes, used for broken-E9 test)
    constexpr uint64_t kImgBase = 0x140000000ULL;
    constexpr uint32_t kTextRva = 0x1000u;
    constexpr uint32_t kTextRaw = 0x400u;
    constexpr uint32_t kTextSz  = 0x600u;
    constexpr uint32_t kRdataRva = 0x2000u;
    constexpr uint32_t kRdataRaw = 0xA00u;
    constexpr uint32_t kRdataSz  = 0x400u;
    constexpr uint32_t kDataRva  = 0x3000u;
    constexpr uint32_t kDataRaw  = 0xE00u;
    constexpr uint32_t kDataSz   = 0x200u;

    std::vector<uint8_t> pe(0x1000u, 0x00u);
    pe[0] = 'M'; pe[1] = 'Z';
    const uint32_t peOff = 0x80u;
    std::memcpy(&pe[0x3C], &peOff, 4);
    pe[peOff + 0] = 'P'; pe[peOff + 1] = 'E';
    const uint16_t machine = 0x8664u;
    const uint16_t numSec = 3u;
    const uint16_t optSize = 0xF0u;
    std::memcpy(&pe[peOff + 4], &machine, 2);
    std::memcpy(&pe[peOff + 6], &numSec, 2);
    std::memcpy(&pe[peOff + 20], &optSize, 2);
    const uint16_t optMagic = 0x020Bu;
    std::memcpy(&pe[peOff + 24], &optMagic, 2);
    const uint32_t entryRva = kTextRva + 0x0C0u;
    const uint32_t sizeOfImage = 0x4000u;
    const uint32_t sizeOfHeaders = 0x400u;
    std::memcpy(&pe[peOff + 24 + 16], &entryRva, 4);
    std::memcpy(&pe[peOff + 24 + 24], &kImgBase, 8);
    std::memcpy(&pe[peOff + 24 + 56], &sizeOfImage, 4);
    std::memcpy(&pe[peOff + 24 + 60], &sizeOfHeaders, 4);

    auto writeSec = [&](size_t idx, const char* name, uint32_t vsize, uint32_t vaddr,
                        uint32_t rsize, uint32_t roff, uint32_t chars) {
        const size_t sh = peOff + 24 + optSize + idx * 40;
        std::memcpy(&pe[sh], name, std::strlen(name));
        std::memcpy(&pe[sh + 8], &vsize, 4);
        std::memcpy(&pe[sh + 12], &vaddr, 4);
        std::memcpy(&pe[sh + 16], &rsize, 4);
        std::memcpy(&pe[sh + 20], &roff, 4);
        std::memcpy(&pe[sh + 36], &chars, 4);
    };
    writeSec(0, ".text",  kTextSz,  kTextRva,  kTextSz,  kTextRaw,  0x60000020u);
    writeSec(1, ".rdata", kRdataSz, kRdataRva, kRdataSz, kRdataRaw, 0x40000040u);
    writeSec(2, ".data",  kDataSz,  kDataRva,  kDataSz,  kDataRaw,  0xC0000040u);

    const uint64_t gPmVA        = kImgBase + kDataRva + 0x20u;
    const uint64_t errStrVA     = kImgBase + kRdataRva + 0x40u;
    const uint64_t fnInitPmVA   = kImgBase + kTextRva + 0x040u;
    const uint64_t fnBootAppVA  = kImgBase + kTextRva + 0x0C0u;
    const uint64_t bootGateVA   = fnBootAppVA + 2u;
    const uint64_t fnUsePmVA    = kImgBase + kTextRva + 0x100u;
    const uint64_t cmpGateVA    = fnUsePmVA + 8u;
    const uint64_t fnBranchVA   = kImgBase + kTextRva + 0x200u;

    const char* errText = "Platform Manager not initialized";
    std::memcpy(&pe[kRdataRaw + 0x40u], errText, std::strlen(errText) + 1u);

    auto emitRel32 = [&](uint32_t textOff, uint64_t nextInsnVA, uint64_t targetVA) {
        const int32_t d = static_cast<int32_t>(static_cast<int64_t>(targetVA) - static_cast<int64_t>(nextInsnVA));
        std::memcpy(&pe[kTextRaw + textOff], &d, 4);
    };

    // PlatformManager_Init @ 0x140001040: mov qword [rip+g_pm], rcx; ret
    pe[kTextRaw + 0x040u] = 0x48; pe[kTextRaw + 0x041u] = 0x89; pe[kTextRaw + 0x042u] = 0x0D;
    emitRel32(0x043u, fnInitPmVA + 7u, gPmVA);
    pe[kTextRaw + 0x047u] = 0xC3;

    // BootApplication @ 0x1400010C0: test eax, eax; je +5; call PlatformManager_Init; ret
    pe[kTextRaw + 0x0C0u] = 0x85; pe[kTextRaw + 0x0C1u] = 0xC0;
    pe[kTextRaw + 0x0C2u] = 0x74; pe[kTextRaw + 0x0C3u] = 0x05;
    pe[kTextRaw + 0x0C4u] = 0xE8;
    emitRel32(0x0C5u, fnBootAppVA + 9u, fnInitPmVA);
    pe[kTextRaw + 0x0C9u] = 0xC3;

    // UsePlatformManager @ 0x140001100
    pe[kTextRaw + 0x100u] = 0x48; pe[kTextRaw + 0x101u] = 0x83; pe[kTextRaw + 0x102u] = 0x3D;
    emitRel32(0x103u, fnUsePmVA + 8u, gPmVA);
    pe[kTextRaw + 0x107u] = 0x00;
    pe[kTextRaw + 0x108u] = 0x74; pe[kTextRaw + 0x109u] = 0x10; // je 0x14000111A
    pe[kTextRaw + 0x10Au] = 0x48; pe[kTextRaw + 0x10Bu] = 0x8B; pe[kTextRaw + 0x10Cu] = 0x05;
    emitRel32(0x10Du, fnUsePmVA + 0x11u, gPmVA);
    pe[kTextRaw + 0x111u] = 0x48; pe[kTextRaw + 0x112u] = 0x8B; pe[kTextRaw + 0x113u] = 0x48; pe[kTextRaw + 0x114u] = 0x18;
    pe[kTextRaw + 0x115u] = 0x90; pe[kTextRaw + 0x116u] = 0x90; pe[kTextRaw + 0x117u] = 0x90;
    pe[kTextRaw + 0x118u] = 0x90; pe[kTextRaw + 0x119u] = 0xC3;
    pe[kTextRaw + 0x11Au] = 0x48; pe[kTextRaw + 0x11Bu] = 0x8D; pe[kTextRaw + 0x11Cu] = 0x0D;
    emitRel32(0x11Du, fnUsePmVA + 0x21u, errStrVA);
    pe[kTextRaw + 0x121u] = 0xC3;

    // BranchTestFn @ 0x140001200
    for (uint32_t i = 0; i < 5u; ++i) pe[kTextRaw + 0x200u + i] = 0x90;
    pe[kTextRaw + 0x205u] = 0xC3;

    const std::vector<StartupFunctionSpan> funcs = {
        { fnInitPmVA,  0x20u, "PlatformManager_Init" },
        { fnBootAppVA, 0x20u, "BootApplication" },
        { fnUsePmVA,   0x30u, "UsePlatformManager" },
        { fnBranchVA,  0x10u, "BranchTestFn" },
    };
    const std::vector<StartupStringRef> strs = {
        { errStrVA, errText },
    };
    const std::vector<uint8_t> pristine = pe;

    auto loadTmp = [](const std::vector<uint8_t>& bytes, const char* name, BinaryFile& out) -> bool {
        const auto p = std::filesystem::temp_directory_path() / name;
        {
            std::ofstream f(p, std::ios::binary | std::ios::trunc);
            f.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
        }
        const bool ok = out.load(p.string());
        std::error_code ec;
        std::filesystem::remove(p, ec);
        return ok;
    };

    auto hasIssue = [](const PatchVerificationEntry& e, PatchIssueCode code) -> bool {
        return std::find(e.issueCodes.begin(), e.issueCodes.end(), code) != e.issueCodes.end();
    };

    // Case 1: Clean, aligned upstream gate patch -> OK, exact VA/RVA/file offset, safeToRun == true
    {
        auto cleanPe = pe;
        cleanPe[kTextRaw + 0x0C2u] = 0x90;
        cleanPe[kTextRaw + 0x0C3u] = 0x90;
        BinaryFile cleanBin;
        CHECK(loadTmp(cleanPe, "ds_pv_clean.exe", cleanBin));

        std::vector<PatchVerificationInputRecord> recs = {
            { 0, bootGateVA, 0, "Ungrouped", true, {0x74, 0x05}, {0x90, 0x90} },
        };
        const auto rep = VerifyAppliedPatchesAndCrashRisks(cleanBin, nullptr, pristine, recs, funcs, strs);
        CHECK(rep.valid);
        CHECK(rep.safeToRun);
        CHECK(rep.totalPatches == 1u);
        CHECK(rep.activePatches == 1u);
        CHECK(rep.okCount == 1u);
        CHECK(rep.errorCount == 0u);
        CHECK(rep.crashRiskCount == 0u);
        CHECK(rep.entries.size() == 1u);
        if (rep.entries.size() == 1u) {
            const auto& e = rep.entries[0];
            CHECK(e.severity == PatchVerifySeverity::Ok);
            CHECK(e.rva == 0x10C2u);
            CHECK(e.hasFileOffset && e.fileOffset == 0x4C2u);
            CHECK(e.sectionName == ".text");
            CHECK(e.sectionExecutable);
            CHECK(e.functionName == "BootApplication");
            CHECK(e.functionOffset == 2u);
        }
        CHECK(!rep.consoleLines.empty());
    }

    // Case 2: Unmapped VA + LengthMismatch + CurrentImageByteMismatch + OverlapConflict -> Errors flagged
    {
        auto mismatchPe = pe;
        // Write 90 90 at bootGateVA for patch 0 (set 1) & 90 90 vs EB 05 conflict (set 2)
        mismatchPe[kTextRaw + 0x0C2u] = 0x90;
        mismatchPe[kTextRaw + 0x0C3u] = 0x90;
        BinaryFile misBin;
        CHECK(loadTmp(mismatchPe, "ds_pv_mismatch.exe", misBin));

        std::vector<PatchVerificationInputRecord> recs = {
            { 0, 0x149999000ULL, 0, "Ungrouped", true, {0x90}, {0xCC} },                        // UnmappedAddress
            { 1, fnBranchVA,     0, "Ungrouped", true, {0x90, 0x90}, {0x90} },                  // LengthMismatch
            { 2, fnBranchVA + 2, 0, "Ungrouped", true, {0x90, 0x90}, {0xCC, 0xCC} },            // CurrentImageByteMismatch (image still 90 90)
            { 3, bootGateVA,     1, "SetA",      true, {0x74, 0x05}, {0x90, 0x90} },            // Enabled SetA
            { 4, bootGateVA,     2, "SetB",      true, {0x74, 0x05}, {0xEB, 0x05} },            // Conflicting enabled SetB!
        };
        const auto rep = VerifyAppliedPatchesAndCrashRisks(misBin, nullptr, pristine, recs, funcs, strs);
        CHECK(rep.valid);
        CHECK(!rep.safeToRun);
        CHECK(rep.errorCount >= 4u);
        CHECK(rep.entries.size() == 5u);
        if (rep.entries.size() == 5u) {
            CHECK(hasIssue(rep.entries[0], PatchIssueCode::UnmappedAddress));
            CHECK(hasIssue(rep.entries[1], PatchIssueCode::LengthMismatch));
            CHECK(hasIssue(rep.entries[2], PatchIssueCode::CurrentImageByteMismatch));
            CHECK(hasIssue(rep.entries[4], PatchIssueCode::ActiveOverlapConflict));
        }
    }

    // Case 3: Mid-instruction boundary split + Broken relative E9 branch target -> CrashRisk flagged
    {
        auto alignPe = pe;
        // Truncate 8-byte `cmp qword [rip+g_pm], 0` at fnUsePmVA with a 2-byte patch!
        alignPe[kTextRaw + 0x100u] = 0x90;
        alignPe[kTextRaw + 0x101u] = 0x90;
        // Write `E9 00 00 50 00` (jumps +0x500000 outside executable image) at fnBranchVA
        alignPe[kTextRaw + 0x200u] = 0xE9;
        alignPe[kTextRaw + 0x201u] = 0x00;
        alignPe[kTextRaw + 0x202u] = 0x00;
        alignPe[kTextRaw + 0x203u] = 0x50;
        alignPe[kTextRaw + 0x204u] = 0x00;
        BinaryFile alignBin;
        CHECK(loadTmp(alignPe, "ds_pv_align_branch.exe", alignBin));

        std::vector<PatchVerificationInputRecord> recs = {
            { 0, fnUsePmVA,  0, "Ungrouped", true, {0x48, 0x83}, {0x90, 0x90} },
            { 1, fnBranchVA, 0, "Ungrouped", true, {0x90, 0x90, 0x90, 0x90, 0x90}, {0xE9, 0x00, 0x00, 0x50, 0x00} },
        };
        const auto rep = VerifyAppliedPatchesAndCrashRisks(alignBin, nullptr, pristine, recs, funcs, strs);
        CHECK(rep.valid);
        CHECK(!rep.safeToRun);
        CHECK(rep.crashRiskCount == 2u);
        CHECK(rep.entries.size() == 2u);
        if (rep.entries.size() == 2u) {
            CHECK(hasIssue(rep.entries[0], PatchIssueCode::InstructionBoundarySplit));
            CHECK(hasIssue(rep.entries[1], PatchIssueCode::BrokenRelativeBranchTarget));
        }
    }

    // Case 4: Active patch bypassing nullptr guard -> Verify Console catches NullDerefCrashBypass
    //         WITH 1-click upstream auto-fix, AND Stage Gate Helper (mass patching) automatically
    //         queues BOTH RevertConflictingPatch AND FixNullDerefUpstreamInit (NULLPTR FIX)!
    {
        auto crashPe = pe;
        // User mistakenly NOP'd the `je err` nullptr guard at cmpGateVA (0x140001108)!
        crashPe[kTextRaw + 0x108u] = 0x90;
        crashPe[kTextRaw + 0x109u] = 0x90;
        BinaryFile crashBin;
        CHECK(loadTmp(crashPe, "ds_pv_nullbypass.exe", crashBin));

        std::vector<PatchVerificationInputRecord> recs = {
            { 0, cmpGateVA, 0, "Ungrouped", true, {0x74, 0x10}, {0x90, 0x90} },
        };
        const auto rep = VerifyAppliedPatchesAndCrashRisks(crashBin, nullptr, pristine, recs, funcs, strs);
        CHECK(rep.valid);
        CHECK(!rep.safeToRun);
        CHECK(rep.crashRiskCount == 1u);
        CHECK(!rep.nullptrFindings.empty());
        if (rep.entries.size() == 1u) {
            const auto& e = rep.entries[0];
            CHECK(e.severity == PatchVerifySeverity::CrashRisk);
            CHECK(hasIssue(e, PatchIssueCode::NullDerefCrashBypass));
            CHECK(e.hasAutoFix);
            CHECK(e.autoFixRevertsThisPatch);
            CHECK(e.autoFixTargetVA == bootGateVA);
            CHECK(!e.autoFixPatchedBytes.empty());
        }

        // Now verify the mass-patching planner (AnalyzeAndBuildCrackmeLoginHashPlan) identifies
        // the nullptr crash risk AND includes BOTH the revert and the upstream NULLPTR FIX step!
        const auto massPlan = AnalyzeAndBuildCrackmeLoginHashPlan(
            crashBin, nullptr, pristine, funcs, strs, {});
        CHECK(massPlan.valid);
        CHECK(!massPlan.nullptrFindings.empty());
        bool sawRevertBypass = false;
        bool sawNullptrFix = false;
        for (const auto& st : massPlan.patchSteps) {
            if (st.role == CrackmePatchStepRole::RevertConflictingPatch && st.targetVA == cmpGateVA) {
                sawRevertBypass = true;
                CHECK(st.patchedBytes == std::vector<uint8_t>({0x74, 0x10}));
            }
            if (st.role == CrackmePatchStepRole::FixNullDerefUpstreamInit && st.targetVA == bootGateVA) {
                sawNullptrFix = true;
                CHECK(st.patchedBytes == std::vector<uint8_t>({0x90, 0x90}));
            }
        }
        CHECK(sawRevertBypass);
        CHECK(sawNullptrFix);
    }
}

int main() {
    testAntiTamperManifestAndChecksumRepair();
    testBackwardStateGateTracer();
    testCrackmeLoginHashHelperAndPatchGenerator();
    testStartupStateDependencyGraph();
    testDspatchCheckpointImportPlan();
    testUnpackedRealProcessAttachPairing();
    testMultiBranchStringPathDecisionAdvisor();
    testIndirectAndDynamicStringRecovery();
    testDisasmBranchPathOverlayAndPairedRva();
    testGoalDirectedAvoidAndReachSteeringAndSpeed();
    testCfgVerifiedMultiGateAndCrtFiltering();
    testNullPointerSingletonCrashAndCaseSensitivity();
    testPatchVerificationConsoleAndMassNullptrFix();
    testPersistentAnalysisCacheRoundTrip();
    testArtifactWriteResultAlignment();
    if (g_fail == 0) std::printf("patch_and_prereq_persistence_test: ALL PASS\n");
    else             std::printf("patch_and_prereq_persistence_test: %d FAIL\n", g_fail);
    return g_fail ? 1 : 0;
}
