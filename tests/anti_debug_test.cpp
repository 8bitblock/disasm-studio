#include "Core/AntiDebug.h"
#include "Core/BinaryFile.h"
#include "Core/PeRepack.h"
#include "Core/StartupRequirements.h"
#include "Core/VerificationTargets.h"
#include "Disasm/IDisassembler.h"

#include <cassert>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <vector>

using namespace ds;

int main() {
    AntiDebugPolicy off;
    assert(!off.enabled());
    assert(!off.requiresNtdllHooks());
    assert(!DecideAntiDebugCall(off, AntiDebugCall::NtQueryInformationProcess, 7, 8).intercept);

    AntiDebugPolicy p;
    p.normalizePeb = true;
    p.normalizeProcessHeap = true;
    p.hideProcessDebugQueries = true;
    p.hideKernelDebuggerQuery = true;
    p.acceptThreadHideRequests = true;
    p.neutralizeInvalidHandleClose = true;
    p.maskDebugRegisters = true;
    p.syntheticClock = true;
    p.rdtsc = RdtscInterception::MainExecutable;
    assert(p.enabled());
    assert(p.requiresNtdllHooks());

    auto port = DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 7, 8);
    assert(port.intercept && port.status == 0 && port.output == AntiDebugOutput::ZeroPointer);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 7, 8,
                               false, 8, false).intercept); // foreign/invalid process handle
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 7, 8,
                               false, 8, true, false).intercept); // null output
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 7, 4,
                               false, 8).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 7, 4,
                              false, 4).intercept);
    auto object = DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 30, 8);
    assert(object.intercept && object.status == 0xC0000353u);
    auto flags = DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 31, 4);
    assert(flags.intercept && flags.output == AntiDebugOutput::OneU32);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationProcess, 31, 3).intercept);
    auto kernel = DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 35, 2);
    assert(kernel.intercept && kernel.output == AntiDebugOutput::KernelDebuggerInfo);
    auto kernelPadded = DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 35, 8);
    assert(kernelPadded.intercept && kernelPadded.requiredOutputBytes == 2 &&
           kernelPadded.output == AntiDebugOutput::KernelDebuggerInfo);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 35, 1).intercept);

    const AntiDebugPolicy rec = RecommendedAntiDebugPolicy();
    assert(rec.enabled() && rec.preserveCodeIntegrity && !rec.requiresNtdllHooks());
    assert(rec.normalizePeb && rec.hideBeingDebugged && rec.normalizeProcessHeap);
    assert(rec.neutralizeInvalidHandleClose && rec.hardwareEntryBreakpoint);
    assert(rec.byteCleanNtdllDrHooks && rec.interceptDirectSyscalls && rec.mediatesCalls());
    assert(rec.hideProcessDebugQueries && rec.hideKernelDebuggerQuery &&
           rec.acceptThreadHideRequests && rec.maskDebugRegisters);
    assert(!rec.syntheticClock && rec.rdtsc == RdtscInterception::Off);
    const auto recReport = BuildAntiDebugCapabilityReport(rec);
    bool reportsConcealedBeingDebugged = false, reportsHwEntry = false, reportsByteClean = false,
         reportsDirectSyscall = false, reportsVisibleInRec = false;
    for (const auto& coverage : recReport.userModeCoverage) {
        reportsConcealedBeingDebugged |= coverage.find("reversible PEB.BeingDebugged concealment") != std::string::npos;
        reportsHwEntry |= coverage.find("byte-clean hardware execute entry breakpoint") != std::string::npos;
        reportsByteClean |= coverage.find("byte-clean protector mode") != std::string::npos;
        reportsDirectSyscall |= coverage.find("NX-only pages") != std::string::npos;
        reportsVisibleInRec |= coverage.find("PEB.BeingDebugged remains visible") != std::string::npos;
    }
    assert(reportsConcealedBeingDebugged && reportsHwEntry && reportsByteClean &&
           reportsDirectSyscall && !reportsVisibleInRec);

    const AntiDebugPolicy hooks = ApiHookAntiDebugPolicy();
    assert(hooks.enabled() && !hooks.preserveCodeIntegrity && hooks.requiresNtdllHooks());
    assert(hooks.hideProcessDebugQueries && hooks.hideKernelDebuggerQuery && hooks.acceptThreadHideRequests);
    assert(hooks.neutralizeInvalidHandleClose && hooks.maskDebugRegisters && hooks.syntheticClock);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtSetInformationThread, 17, 0,
                              false, 8, true, false).intercept);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtSetInformationThread, 17, 0,
                               false, 8, true, true).intercept);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtSetInformationThread, 17, 1,
                               false, 8, true, false).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationThread, 17, 1).intercept);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationThread, 17, 2).intercept);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQueryInformationThread, 17, 1,
                               false, 8, false).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtGetContextThread).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtSetContextThread).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtQueryPerformanceCounter).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemTime).intercept);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQueryInformationProcess) == 20);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQueryInformationThread) == 20);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQuerySystemInformation) == 16);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtSetInformationThread) == 16);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtGetContextThread) == 8);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQueryPerformanceCounter) == 8);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtClose) == 4);
    assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQuerySystemTime) == 4);
    assert(!DecideAntiDebugCall(p, AntiDebugCall::NtClose, 0, 0, false).intercept);
    assert(DecideAntiDebugCall(p, AntiDebugCall::NtClose, 0, 0, true).status == 0xC0000008u);

    assert(NormalizeNtGlobalFlag(0x123470u) == 0x123400u);
    assert((NormalizeHeapFlags(0x40000060u) & 0x40000060u) == 0);
    assert((NormalizeHeapFlags(0) & 2u) != 0);
    assert(NormalizeHeapForceFlags(0xA0000162u) == 0xA0000102u);

    PristinePatchSet book;
    assert(book.remember(0x1000, {1, 2}, {0, 0}, "PEB"));
    assert(!book.remember(0x1000, {0, 0}, {0, 0}, "second observation"));
    const auto* patch = book.find(0x1000);
    assert(patch && patch->original == std::vector<uint8_t>({1, 2}));
    assert(PristinePatchSet::shouldRestore(*patch, {0, 0}));
    assert(!PristinePatchSet::shouldRestore(*patch, {9, 9}));
    assert(book.forget(0x1000) && !book.find(0x1000) && !book.forget(0x1000));

    DebugRegisterState dr;
    dr.address = {1, 2, 3, 4}; dr.dr6 = 0xF; dr.dr7 = 0x555;
    auto hidden = MaskDebugRegisters(dr);
    const std::array<uint64_t, 4> noDebugAddresses{};
    assert(hidden.address == noDebugAddresses);
    assert(hidden.dr6 == 0 && hidden.dr7 == 0);
    assert(CanMediateSetContext(true, 0x00100010u));
    assert(!CanMediateSetContext(true, 0x00100013u)); // control/integer self update
    assert(CanMediateSetContext(false, 0x00100013u)); // another stopped thread is safe
    assert(AntiDebugTrapRangeValid(0x1000, 0x1000, 0x1000, 1));
    assert(AntiDebugTrapRangeValid(0x1000, 0x1000, 0x1FFE, 2));
    assert(!AntiDebugTrapRangeValid(0x1000, 0x1000, 0x1FFF, 2));
    assert(!AntiDebugTrapRangeValid(UINT64_MAX - 3, 8, UINT64_MAX - 2, 1));
    assert(!AntiDebugTrapRangeValid(0x1000, 0, 0x1000, 1));

    AntiDebugRearmState rearms;
    assert(rearms.begin(11, 0x1000, 0x1000));
    assert(rearms.begin(22, 0x1000, 0x1000)); // two already-queued hits at one hook
    assert(rearms.begin(33, 0x2000, 0x2000));
    assert(!rearms.begin(11, 0x3000, 0x3000)); // never overwrite a thread's first pending hook
    assert(rearms.size() == 3 && rearms.hasAddress(0x1000));
    auto firstRearm = rearms.take(11);
    assert(firstRearm && firstRearm->address == 0x1000 &&
           firstRearm->ownerImageBase == 0x1000);
    assert(!rearms.find(11) && rearms.hasAddress(0x1000)); // lease 22 still owns the byte
    assert(rearms.take(22) && !rearms.hasAddress(0x1000));
    assert(rearms.begin(44, 0x2100, 0x2000));
    assert(rearms.takeOwner(0x2000) && rearms.takeOwner(0x2000));
    assert(!rearms.takeOwner(0x2000) && rearms.size() == 0);
    assert(rearms.begin(44, 0x4000, 0x4000));
    assert(rearms.takeAny() && !rearms.takeAny() && rearms.size() == 0);

    SyntheticClockConfig cfg;
    cfg.qpcStart = 100; cfg.qpcFrequency = 1'000'000; cfg.qpcQuantum = 10;
    cfg.systemTimeStart100ns = 1'000; cfg.tscStart = 0x0000000200000003ULL;
    cfg.tscQuantum = 5; cfg.rdtscpAux = 7;
    SyntheticClock clock(cfg);
    assert(clock.nextQpc() == 100);
    assert(clock.nextQpc() == 110);
    const uint64_t st0 = clock.nextSystemTime100ns();
    const uint64_t st1 = clock.nextSystemTime100ns();
    assert(st0 == 1'200 && st1 == 1'300);
    auto t0 = clock.nextTsc(false);
    auto t1 = clock.nextTsc(true);
    assert(t0.eax == 23 && t0.edx == 2 && t0.ecx == 0);
    assert(t1.eax == 28 && t1.edx == 2 && t1.ecx == 7);
    clock.reset(cfg);
    assert(clock.nextQpc() == cfg.qpcStart); // caller-provided production/test seed is honored
    clock.advanceRunningQpcTicks(1'000'000); // e.g. one resumed second at this frequency
    assert(clock.nextQpc() == cfg.qpcStart + cfg.qpcQuantum + 1'000'000);
    clock.reset(cfg);
    clock.advanceRunningQpcTicks(1'000'000);
    assert(clock.nextSystemTime100ns() == cfg.systemTimeStart100ns + 10'000'000);
    clock.reset(cfg);
    clock.advanceRunningQpcTicks(1'000'000);
    auto resumedTsc = clock.nextTsc(false);
    const uint64_t resumedTsc64 = (uint64_t{resumedTsc.edx} << 32) | resumedTsc.eax;
    assert(resumedTsc64 == cfg.tscStart + 500'000);

    auto report = BuildAntiDebugCapabilityReport(p);
    assert(!report.userModeCoverage.empty());
    assert(report.beyondUserMode.size() >= 4);
    bool reportsGlobalFlag = false, reportsVisibleBeingDebugged = false;
    for (const auto& coverage : report.userModeCoverage) {
        reportsGlobalFlag |= coverage == "reversible PEB.NtGlobalFlag normalization";
        reportsVisibleBeingDebugged |= coverage.find("PEB.BeingDebugged remains visible") != std::string::npos;
    }
    assert(reportsGlobalFlag && reportsVisibleBeingDebugged);

    AntiDebugSessionStats stats;
    assert(AddAntiDebugWarning(stats, "one", 2));
    assert(!AddAntiDebugWarning(stats, "one", 2));
    assert(stats.warningsDeduplicated == 1 && stats.warningsDropped == 0);
    assert(AddAntiDebugWarning(stats, "two", 2));
    assert(!AddAntiDebugWarning(stats, "three", 2));
    assert(stats.warnings.size() == 2 && stats.warningsDropped == 1);
    assert(!AddAntiDebugWarning(stats, std::string(400, 'x'), 2));
    assert(stats.warningsDropped == 2);

    // NX-only page protection demotion (strip EXECUTE while keeping READ/WRITE).
    assert(IsExecutablePageProtect(0x20u));  // PAGE_EXECUTE_READ
    assert(IsExecutablePageProtect(0x40u));  // PAGE_EXECUTE_READWRITE
    assert(IsExecutablePageProtect(0x80u));  // PAGE_EXECUTE_WRITECOPY
    assert(!IsExecutablePageProtect(0x02u)); // PAGE_READONLY
    assert(!IsExecutablePageProtect(0x120u));// PAGE_EXECUTE_READ | PAGE_GUARD
    assert(StripExecutePageProtect(0x20u) == 0x02u);  // RX -> R
    assert(StripExecutePageProtect(0x40u) == 0x04u);  // RWX -> RW
    assert(StripExecutePageProtect(0x80u) == 0x08u);  // WCX -> WC
    assert(StripExecutePageProtect(0x220u) == 0x202u);// preserve PAGE_NOCACHE
    assert(StripExecutePageProtect(0x10u) == 0u);     // PAGE_EXECUTE (execute-only) skipped safely
    assert(StripExecutePageProtect(0x120u) == 0u);    // PAGE_GUARD skipped
    assert(StripExecutePageProtect(0x01u) == 0u);     // PAGE_NOACCESS skipped
    assert(StripExecutePageProtect(0x04u) == 0u);     // already non-exec

    // x64 ntdll SSN extraction.
    const uint8_t win11Stub[] = {
        0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0x00, 0x00, 0x00,
        0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01,
        0x75, 0x03, 0x0F, 0x05, 0xC3
    };
    const auto parsedSsn = ParseX64NtdllSyscallNumber(win11Stub, sizeof(win11Stub));
    assert(parsedSsn && *parsedSsn == 0x19u);
    const auto syscOff = FindX64NtdllSyscallOffset(win11Stub, sizeof(win11Stub));
    assert(syscOff && *syscOff == 18u);
    const uint8_t reorderedStub[] = { 0xB8, 0x36, 0x00, 0x00, 0x00, 0x4C, 0x8B, 0xD1, 0x0F, 0x05, 0xC3 };
    const auto parsedReordered = ParseX64NtdllSyscallNumber(reorderedStub, sizeof(reorderedStub));
    assert(parsedReordered && *parsedReordered == 0x36u);
    const uint8_t hookedStub[] = { 0xE9, 0x11, 0x22, 0x33, 0x44, 0xB8, 0x19, 0x00, 0x00, 0x00, 0x0F, 0x05 };
    assert(!ParseX64NtdllSyscallNumber(hookedStub, sizeof(hookedStub)).has_value());
    assert(!FindX64NtdllSyscallOffset(hookedStub, sizeof(hookedStub)).has_value());
    const uint8_t badSsnStub[] = { 0x4C, 0x8B, 0xD1, 0xB8, 0x00, 0x20, 0x00, 0x00, 0x0F, 0x05, 0xC3 };
    assert(!ParseX64NtdllSyscallNumber(badSsnStub, sizeof(badSsnStub)).has_value());

    // Direct-syscall candidate follow-byte filtering.
    const uint8_t followRet[] = { 0xC3 };
    const uint8_t followJmp[] = { 0xE9, 0x10, 0x00, 0x00, 0x00 };
    const uint8_t followAddRsp[] = { 0x48, 0x83, 0xC4, 0x38 };
    const uint8_t followTest[] = { 0x85, 0xC0 };
    const uint8_t followJunk[] = { 0xF4, 0x00 }; // hlt
    const uint8_t followZero[] = { 0x00, 0x00 }; // add [rax], al (zero padding)
    assert(LooksLikeDirectSyscallFollowBytes(followRet, sizeof(followRet)));
    assert(LooksLikeDirectSyscallFollowBytes(followJmp, sizeof(followJmp)));
    assert(LooksLikeDirectSyscallFollowBytes(followAddRsp, sizeof(followAddRsp)));
    assert(LooksLikeDirectSyscallFollowBytes(followTest, sizeof(followTest)));
    assert(!LooksLikeDirectSyscallFollowBytes(followJunk, sizeof(followJunk)));
    assert(!LooksLikeDirectSyscallFollowBytes(followZero, sizeof(followZero)));

    const uint8_t scanBlob[] = {
        0x90, 0x0F, 0x05, 0xC3,             // offset 1: valid syscall; ret
        0x0F, 0x05, 0x00, 0x00,             // offset 4: packed/zero noise (rejected)
        0x0F, 0x05, 0x48, 0x83, 0xC4, 0x38, // offset 8: valid syscall; add rsp, 0x38
        0x0F, 0x05, 0xF4                    // offset 14: hlt noise (rejected)
    };
    const auto cands = FindDirectSyscallCandidates(0x140001000ULL, scanBlob, sizeof(scanBlob));
    assert(cands.size() == 2 && cands[0] == 0x140001001ULL && cands[1] == 0x140001008ULL);

    // Multi-thread NX page re-arm leases.
    NxPageRearmState nxRearms;
    assert(nxRearms.begin(101, 0x140001000ULL, 0x140000000ULL));
    assert(nxRearms.begin(102, 0x140001000ULL, 0x140000000ULL));
    assert(!nxRearms.begin(101, 0x140002000ULL, 0x140000000ULL));
    assert(nxRearms.hasPage(0x140001000ULL) && nxRearms.size() == 2);
    auto nx1 = nxRearms.take(101);
    assert(nx1 && nx1->pageBase == 0x140001000ULL && nxRearms.hasPage(0x140001000ULL));
    auto nx2 = nxRearms.take(102);
    assert(nx2 && !nxRearms.hasPage(0x140001000ULL) && nxRearms.size() == 0);
    assert(nxRearms.begin(103, 0x140003000ULL, 0x140000000ULL));
    assert(nxRearms.takeOwner(0x140000000ULL) && !nxRearms.takeOwner(0x140000000ULL));

    // Pinned direct-syscall RVA parsing/formatting and event deduplication.
    std::vector<uint64_t> pinned;
    std::string parseErr;
    assert(ParsePinnedDirectSyscallRvas("main+0x2FF2313, 0x2FF2313; +1234", pinned, &parseErr));
    assert(pinned.size() == 2 && pinned[0] == 0x2FF2313ULL && pinned[1] == 0x1234ULL);
    assert(FormatPinnedDirectSyscallRvas(pinned) == "0x2FF2313, 0x1234");
    assert(!ParsePinnedDirectSyscallRvas("0x0", pinned, &parseErr) && !parseErr.empty());
    assert(!ParsePinnedDirectSyscallRvas("0x1, 0x2, 0x3, 0x4", pinned, &parseErr)); // > 3 cap
    assert(!ParsePinnedDirectSyscallRvas("0xZZZ", pinned, &parseErr));
    AntiDebugPolicy pinnedOnly;
    pinnedOnly.preserveCodeIntegrity = true;
    pinnedOnly.hideProcessDebugQueries = true;
    pinnedOnly.pinnedDirectSyscallRvas = { 0x2FF2313ULL };
    assert(pinnedOnly.enabled() && !pinnedOnly.requiresNtdllHooks() && pinnedOnly.usesDirectSyscallMediation());

    AntiDebugSessionStats evStats;
    RecordDirectSyscallEvent(evStats, { 0x142FF2313ULL, 0x2FF2313ULL, 0x19u, 7u, "NtQueryInformationProcess", "concealed", true, true, 1 }, 2);
    RecordDirectSyscallEvent(evStats, { 0x142FF2313ULL, 0x2FF2313ULL, 0x19u, 7u, "NtQueryInformationProcess", "concealed", true, true, 1 }, 2);
    assert(evStats.recentDirectSyscalls.size() == 1 && evStats.recentDirectSyscalls[0].count == 2);
    RecordDirectSyscallEvent(evStats, { 0x142FF2313ULL, 0x2FF2313ULL, 0x19u, 30u, "NtQueryInformationProcess", "concealed", true, true, 1 }, 2);
    RecordDirectSyscallEvent(evStats, { 0x142FF2313ULL, 0x2FF2313ULL, 0x19u, 0u, "NtQueryInformationProcess", "pass through", false, true, 1 }, 2);
    assert(evStats.recentDirectSyscalls.size() == 2 && evStats.recentDirectSyscalls[0].infoClass == 30u);

    // NtQueryObject(ObjectTypesInformation=3) DebugObject scrubbing.
    std::vector<uint8_t> objBuf(8 + 104 + 24, 0);
    objBuf[0] = 1; // NumberOfTypes = 1
    objBuf[8 + 0] = 22; // Length = 22 bytes ("DebugObject")
    objBuf[8 + 2] = 24; // MaximumLength = 24 bytes
    objBuf[8 + 16] = 3; // TotalNumberOfObjects = 3
    objBuf[8 + 20] = 2; // TotalNumberOfHandles = 2
    objBuf[8 + 32] = 5; // HighWaterNumberOfObjects = 5
    objBuf[8 + 36] = 4; // HighWaterNumberOfHandles = 4
    const char16_t kDbgObj[] = u"DebugObject";
    for (size_t i = 0; i < 11; ++i) {
        objBuf[8 + 104 + i * 2] = static_cast<uint8_t>(kDbgObj[i]);
        objBuf[8 + 104 + i * 2 + 1] = 0;
    }
    assert(ScrubX64DebugObjectTypesBuffer(objBuf.data(), objBuf.size(), 3) == 1);
    assert(objBuf[8 + 16] == 0 && objBuf[8 + 20] == 0 && objBuf[8 + 32] == 0 && objBuf[8 + 36] == 0);

    // Static anti-debug probe scan against bundled telemetry_agent_v2.exe target.
    {
        std::vector<uint8_t> targetBytes;
        std::string buildErr;
        assert(BuildVerificationTargetBytes("telemetry_agent_v2.exe", targetBytes, &buildErr));
        const std::filesystem::path tmpPath =
            std::filesystem::temp_directory_path() / "ds_antidebug_telemetry_probe_test.exe";
        struct CleanupGuard {
            std::filesystem::path p;
            ~CleanupGuard() { std::error_code ec; std::filesystem::remove(p, ec); }
        } cleanup{ tmpPath };
        {
            std::ofstream ofs(tmpPath, std::ios::binary | std::ios::trunc);
            assert(ofs.good());
            ofs.write(reinterpret_cast<const char*>(targetBytes.data()),
                      static_cast<std::streamsize>(targetBytes.size()));
            assert(ofs.good());
        }
        BinaryFile bin;
        assert(bin.load(tmpPath.string()));

        const auto offFindings = ScanStaticAntiDebugFindings(bin, AntiDebugPolicy{});
        bool sawIsDbg = false, sawPeb = false, sawRdtsc = false;
        for (const auto& f : offFindings) {
            if (f.indicator.find("IsDebuggerPresent") != std::string::npos) {
                sawIsDbg = true;
                assert(!f.concealedByPolicy);
            }
            if (f.indicator.find("PEB") != std::string::npos ||
                f.indicator.find("gs:[0x60]") != std::string::npos ||
                f.detail.find("gs:[0x60]") != std::string::npos) {
                sawPeb = true;
                assert(!f.concealedByPolicy);
            }
            if (f.indicator.find("RDTSC") != std::string::npos) {
                sawRdtsc = true;
                assert(!f.concealedByPolicy);
            }
        }
        assert(sawIsDbg && sawPeb && sawRdtsc);

        const auto recFindings = ScanStaticAntiDebugFindings(bin, RecommendedAntiDebugPolicy());
        bool recConcealedIsDbg = false, recConcealedPeb = false;
        for (const auto& f : recFindings) {
            if (f.indicator.find("IsDebuggerPresent") != std::string::npos && f.concealedByPolicy)
                recConcealedIsDbg = true;
            if ((f.indicator.find("PEB") != std::string::npos ||
                 f.indicator.find("gs:[0x60]") != std::string::npos ||
                 f.detail.find("gs:[0x60]") != std::string::npos) &&
                f.concealedByPolicy)
                recConcealedPeb = true;
        }
        assert(recConcealedIsDbg && recConcealedPeb);
    }

    // Zero-byte DR VirtualPatchRule compiler & EvaluateX86Jcc unit checks.
    {
        // Flag bits: CF=0x001, PF=0x004, ZF=0x040, SF=0x080, OF=0x800
        assert(EvaluateX86Jcc(0x0, 0x800) && !EvaluateX86Jcc(0x0, 0x000));         // JO
        assert(EvaluateX86Jcc(0x1, 0x000) && !EvaluateX86Jcc(0x1, 0x800));         // JNO
        assert(EvaluateX86Jcc(0x2, 0x001) && !EvaluateX86Jcc(0x2, 0x000));         // JB/JC
        assert(EvaluateX86Jcc(0x3, 0x000) && !EvaluateX86Jcc(0x3, 0x001));         // JAE/JNC
        assert(EvaluateX86Jcc(0x4, 0x040) && !EvaluateX86Jcc(0x4, 0x000));         // JE/JZ
        assert(EvaluateX86Jcc(0x5, 0x000) && !EvaluateX86Jcc(0x5, 0x040));         // JNE/JNZ
        assert(EvaluateX86Jcc(0x6, 0x001) && EvaluateX86Jcc(0x6, 0x040) && !EvaluateX86Jcc(0x6, 0x000)); // JBE
        assert(EvaluateX86Jcc(0x7, 0x000) && !EvaluateX86Jcc(0x7, 0x001) && !EvaluateX86Jcc(0x7, 0x040)); // JA
        assert(EvaluateX86Jcc(0x8, 0x080) && !EvaluateX86Jcc(0x8, 0x000));         // JS
        assert(EvaluateX86Jcc(0x9, 0x000) && !EvaluateX86Jcc(0x9, 0x080));         // JNS
        assert(EvaluateX86Jcc(0xA, 0x004) && !EvaluateX86Jcc(0xA, 0x000));         // JP
        assert(EvaluateX86Jcc(0xB, 0x000) && !EvaluateX86Jcc(0xB, 0x004));         // JNP
        assert(EvaluateX86Jcc(0xC, 0x080) && !EvaluateX86Jcc(0xC, 0x880));         // JL (SF!=OF)
        assert(EvaluateX86Jcc(0xD, 0x880) && !EvaluateX86Jcc(0xD, 0x080));         // JGE (SF==OF)
        assert(EvaluateX86Jcc(0xE, 0x040) && EvaluateX86Jcc(0xE, 0x080) && !EvaluateX86Jcc(0xE, 0x000)); // JLE
        assert(EvaluateX86Jcc(0xF, 0x000) && !EvaluateX86Jcc(0xF, 0x040) && !EvaluateX86Jcc(0xF, 0x080)); // JG

        VirtualPatchRule rule;
        std::string reason;

        // 1. All-NOP span -> RedirectRip to span end.
        const uint8_t origJcc2[2] = { 0x74, 0x10 };
        const uint8_t nop2[2]     = { 0x90, 0x90 };
        assert(CompileVirtualPatchRule(0x1000, origJcc2, nop2, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.targetRva == 0x1002);

        // 2. Short JMP rel8 (EB 10) -> RedirectRip.
        const uint8_t jmpShort[2] = { 0xEB, 0x10 };
        assert(CompileVirtualPatchRule(0x1000, origJcc2, jmpShort, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.targetRva == 0x1012);

        // 3. Near JMP rel32 (E9 00 01 00 00 + NOP) -> RedirectRip.
        const uint8_t origJcc6[6] = { 0x0F, 0x84, 0xFF, 0x00, 0x00, 0x00 };
        const uint8_t jmpNear6[6] = { 0xE9, 0x00, 0x01, 0x00, 0x00, 0x90 };
        assert(CompileVirtualPatchRule(0x2000, origJcc6, jmpNear6, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.targetRva == 0x2105);

        // 4. Inverted Jcc (75 10) & Near Jcc (0F 85 ...) -> ConditionalRip.
        const uint8_t jnzShort[2] = { 0x75, 0x10 };
        assert(CompileVirtualPatchRule(0x1000, origJcc2, jnzShort, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ConditionalRip &&
               rule.jccCondition == 0x5 && rule.targetRva == 0x1012 && rule.fallthroughRva == 0x1002);

        const uint8_t jnzNear[6] = { 0x0F, 0x85, 0x20, 0x00, 0x00, 0x00 };
        assert(CompileVirtualPatchRule(0x2000, origJcc6, jnzNear, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ConditionalRip &&
               rule.jccCondition == 0x5 && rule.targetRva == 0x2026 && rule.fallthroughRva == 0x2006);

        // 5. mov eax, 1; ret -> ReturnImm (x64) and xor eax, eax; ret 0xC -> ReturnImm (x86 stdcall).
        const uint8_t origFn6[6]  = { 0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0 };
        const uint8_t mov1Ret[6]  = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        assert(CompileVirtualPatchRule(0x3000, origFn6, mov1Ret, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeRax &&
               rule.regWidth == 8 && rule.immValue == 1 && rule.stackPopExtra == 0);

        const uint8_t origFn5[5]    = { 0x55, 0x8B, 0xEC, 0x83, 0xEC };
        const uint8_t xorRet12[5]   = { 0x31, 0xC0, 0xC2, 0x0C, 0x00 };
        assert(CompileVirtualPatchRule(0x3100, origFn5, xorRet12, false, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeRax &&
               rule.immValue == 0 && rule.stackPopExtra == 12);

        // 6. xor eax, eax; nop*4 (replacing FF 15 call) -> WriteRaxAndAdvance.
        const uint8_t origCall6[6] = { 0xFF, 0x15, 0x10, 0x20, 0x00, 0x00 };
        const uint8_t xorNop6[6]   = { 0x31, 0xC0, 0x90, 0x90, 0x90, 0x90 };
        assert(CompileVirtualPatchRule(0x4000, origCall6, xorNop6, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::WriteRaxAndAdvance && rule.writeRax &&
               rule.regIndex == 0 && rule.immValue == 0 && rule.targetRva == 0x4006);

        // 7. Real CheatGear patch regressions:
        //    RVA 0x3BF5C: 0F 84 21 03 00 00 -> E9 22 03 00 00 90 (RedirectRip -> 0x3C283)
        //    RVA 0x47F93: 0F 84 0A 07 00 00 -> 0F 85 0A 07 00 00 (ConditionalRip JNZ -> 0x486A3 / 0x47F99)
        const uint8_t cgOrig1[6]  = { 0x0F, 0x84, 0x21, 0x03, 0x00, 0x00 };
        const uint8_t cgPatch1[6] = { 0xE9, 0x22, 0x03, 0x00, 0x00, 0x90 };
        assert(CompileVirtualPatchRule(0x3BF5C, cgOrig1, cgPatch1, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.targetRva == 0x3C283);

        const uint8_t cgOrig2[6]  = { 0x0F, 0x84, 0x0A, 0x07, 0x00, 0x00 };
        const uint8_t cgPatch2[6] = { 0x0F, 0x85, 0x0A, 0x07, 0x00, 0x00 };
        assert(CompileVirtualPatchRule(0x47F93, cgOrig2, cgPatch2, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ConditionalRip && rule.jccCondition == 0x5 &&
               rule.targetRva == 0x486A3 && rule.fallthroughRva == 0x47F99);

        // 8. Multi-byte canonical NOPs, non-RAX GPR writes, GPR + JMP, and SETcc + RET.
        const uint8_t orig5[5]     = { 0xE8, 0x11, 0x22, 0x33, 0x44 };
        const uint8_t mbNop5[5]    = { 0x0F, 0x1F, 0x44, 0x00, 0x00 };
        assert(CompileVirtualPatchRule(0x5000, orig5, mbNop5, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.targetRva == 0x5005);

        const uint8_t origCl[3]    = { 0x32, 0xC9, 0xC3 };
        const uint8_t movClRet[3]  = { 0xB1, 0x01, 0xC3 }; // mov cl, 1; ret
        assert(CompileVirtualPatchRule(0x5100, origCl, movClRet, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeRax &&
               rule.regIndex == 1 && rule.regWidth == 1 && rule.immValue == 1);

        const uint8_t origR8[4]    = { 0x41, 0xB8, 0x01, 0x00 };
        const uint8_t xorR8Nop[4]  = { 0x45, 0x31, 0xC0, 0x90 }; // xor r8d, r8d; nop
        assert(CompileVirtualPatchRule(0x5200, origR8, xorR8Nop, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::WriteRaxAndAdvance && rule.writeRax &&
               rule.regIndex == 8 && rule.regWidth == 8 && rule.immValue == 0 && rule.targetRva == 0x5204);

        const uint8_t origEdxJmp[7]  = { 0x48, 0x83, 0xEC, 0x28, 0x33, 0xD2, 0xC3 };
        const uint8_t movEdxJmp[7]   = { 0xBA, 0x01, 0x00, 0x00, 0x00, 0xEB, 0x10 }; // mov edx, 1; jmp +0x10
        assert(CompileVirtualPatchRule(0x5300, origEdxJmp, movEdxJmp, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && rule.writeRax &&
               rule.regIndex == 2 && rule.immValue == 1 && rule.targetRva == 0x5317);

        const uint8_t origSet[4]   = { 0x0F, 0x94, 0xC0, 0xC3 };
        const uint8_t setneRet[4]  = { 0x0F, 0x95, 0xC0, 0xC3 }; // setne al; ret
        assert(CompileVirtualPatchRule(0x5400, origSet, setneRet, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeSetcc &&
               rule.setccCondition == 0x5 && rule.regIndex == 0 && rule.regWidth == 1);

        // Policy with only virtualPatchRules enables direct syscall / DR mediation.
        AntiDebugPolicy vpOnly;
        vpOnly.virtualPatchRules.push_back(rule);
        assert(vpOnly.enabled() && vpOnly.usesDirectSyscallMediation());
    }

    // Extended NtQuerySystemInformation kernel-debugger concealment (classes 149 & 163).
    {
        auto kdEx = DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 149, 3);
        assert(kdEx.intercept && kdEx.status == 0 &&
               kdEx.output == AntiDebugOutput::ZeroThreeBytes && kdEx.requiredOutputBytes == 3);
        auto kdExPadded = DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 149, 8);
        assert(kdExPadded.intercept && kdExPadded.output == AntiDebugOutput::ZeroThreeBytes &&
               kdExPadded.requiredOutputBytes == 3);
        assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 149, 2).intercept);

        auto kdFlags = DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 163, 1);
        assert(kdFlags.intercept && kdFlags.status == 0 &&
               kdFlags.output == AntiDebugOutput::FalseByte && kdFlags.requiredOutputBytes == 1);
        assert(!DecideAntiDebugCall(p, AntiDebugCall::NtQuerySystemInformation, 163, 0).intercept);
    }

    // High-confidence direct-syscall (`0F 05`) scorer for packed/VMProtect sections.
    {
        // 1. Canonical MSVC/MASM direct-syscall stub (`mov r10, rcx; mov eax, 0x19; syscall; ret`).
        const uint8_t canonicalStub[] = {
            0x4C, 0x8B, 0xD1, 0xB8, 0x19, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3
        };
        assert(ScoreHighConfidenceDirectSyscallSite(canonicalStub, sizeof(canonicalStub), 8) >= 85u);

        // 2. GAS/Clang direct-syscall stub (`mov r10, rcx` via 49 89 CA).
        const uint8_t gasStub[] = {
            0x49, 0x89, 0xCA, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x0F, 0x05, 0xC3
        };
        assert(ScoreHighConfidenceDirectSyscallSite(gasStub, sizeof(gasStub), 8) >= 85u);

        // 3. Pure 256 KiB high-entropy encrypted p-code section with forced random `0F 05` pairs
        //    must produce zero high-confidence false positives; embedding a VMProtect-style
        //    `VMSyscall` exit/entry handler with multi-hop JMPs must pinpoint its exact VA.
        std::vector<uint8_t> packedSection(256u * 1024u, 0);
        uint64_t rng = 0x9E3779B97F4A7C15ULL;
        for (size_t i = 0; i < packedSection.size(); ++i) {
            rng ^= rng >> 12;
            rng ^= rng << 25;
            rng ^= rng >> 27;
            packedSection[i] = static_cast<uint8_t>((rng * 0x2545F4914F6CDD1DULL) >> 56);
        }
        // Force 64 noisy `0F 05` byte pairs scattered across >32 pages of encrypted data.
        for (size_t page = 0; page < 64u; ++page) {
            const size_t pos = page * 4096u + 200u;
            packedSection[pos] = 0x0Fu;
            packedSection[pos + 1] = 0x05u;
        }
        const auto noiseHits = FindHighConfidenceDirectSyscalls(
            0x142000000ULL, packedSection.data(), packedSection.size(), 8);
        assert(noiseHits.empty());

        // Embed an obfuscated VMProtect-style VMSyscall handler at offset 0x12300:
        //   41 5B          pop r11
        //   41 5A          pop r10
        //   41 59          pop r9
        //   41 58          pop r8
        //   5A             pop rdx
        //   59             pop rcx
        //   58             pop rax
        //   9D             popfq
        //   0F 05          syscall         (offset 0x1230C -> VA 0x14201230C)
        //   EB 20          jmp short +0x20 (to 0x12330)
        //   ... at 0x12330:
        //   E9 40 00 00 00 jmp near +0x40  (to 0x12375)
        //   ... at 0x12375:
        //   9C             pushfq
        //   50             push rax
        //   51             push rcx
        //   41 50          push r8
        //   FF E7          jmp rdi
        const uint8_t vmPreAndSyscall[] = {
            0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58,
            0x5A, 0x59, 0x58, 0x9D,
            0x0F, 0x05,
            0xEB, 0x20
        };
        std::copy(std::begin(vmPreAndSyscall), std::end(vmPreAndSyscall),
                  packedSection.begin() + 0x12300);
        const uint8_t vmHop1[] = { 0xE9, 0x40, 0x00, 0x00, 0x00 };
        std::copy(std::begin(vmHop1), std::end(vmHop1), packedSection.begin() + 0x12330);
        const uint8_t vmPost[] = { 0x9C, 0x50, 0x51, 0x41, 0x50, 0xFF, 0xE7 };
        std::copy(std::begin(vmPost), std::end(vmPost), packedSection.begin() + 0x12375);

        const auto vmHits = FindHighConfidenceDirectSyscalls(
            0x142000000ULL, packedSection.data(), packedSection.size(), 8);
        assert(vmHits.size() == 1 && vmHits[0].va == 0x14201230CULL && vmHits[0].score >= 85u);
    }

    // 13. Pure ntdll syscall-page validator (`CountX64NtdllSyscallStubsOnPage`),
    //     `NtQueryVirtualMemory` call metadata, and multi-step `NxPageRearmState` tracking.
    {
        std::vector<uint8_t> ntdllPage(4096u, 0xCCu);
        assert(CountX64NtdllSyscallStubsOnPage(ntdllPage.data(), ntdllPage.size()) == 0u);

        // Populate 20 canonical 32-byte x64 ntdll stubs (16-byte aligned) on the page.
        for (uint32_t idx = 0; idx < 20u; ++idx) {
            const uint8_t stub[24] = {
                0x4C, 0x8B, 0xD1,                               // mov r10, rcx
                0xB8, static_cast<uint8_t>(0x10u + idx), 0, 0, 0, // mov eax, ssn
                0xF6, 0x04, 0x25, 0x08, 0x03, 0xFE, 0x7F, 0x01, // test byte ptr [7FFE0308h], 1
                0x75, 0x03,                                     // jnz +3
                0x0F, 0x05,                                     // syscall
                0xC3,                                           // ret
                0x0F, 0x1F, 0x00                                // nop
            };
            std::copy(std::begin(stub), std::end(stub), ntdllPage.begin() + idx * 32u);
        }
        assert(CountX64NtdllSyscallStubsOnPage(ntdllPage.data(), ntdllPage.size()) == 20u);
        // A software hook (`E9`) at stub #0 reduces the clean stub count by 1.
        ntdllPage[0] = 0xE9u;
        assert(CountX64NtdllSyscallStubsOnPage(ntdllPage.data(), ntdllPage.size()) == 19u);

        const AntiDebugPolicy pol = RecommendedAntiDebugPolicy();
        const auto vmDec = DecideAntiDebugCall(
            pol, AntiDebugCall::NtQueryVirtualMemory, 0u, 48u, false, 8u, true, true);
        assert(!vmDec.intercept);
        assert(AntiDebugX86StackArgumentBytes(AntiDebugCall::NtQueryVirtualMemory) == 24u);

        NxPageRearmState rearms;
        assert(rearms.begin(101u, 0x7FF800010000ULL, 0x7FF800000000ULL, 0u));
        assert(rearms.find(101u) && rearms.find(101u)->stepsOnPage == 0u);
        const auto step0 = rearms.take(101u);
        assert(step0.has_value() && step0->stepsOnPage == 0u);
        assert(rearms.begin(101u, step0->pageBase, step0->ownerImageBase,
                            static_cast<uint8_t>(step0->stepsOnPage + 1u)));
        const auto step1 = rearms.take(101u);
        assert(step1.has_value() && step1->stepsOnPage == 1u);
    }

    // 14. Extended CompileVirtualPatchRule patterns (add esp/rsp, movzx widening, inc reg)
    //     and rejection of simultaneous add esp + ret.
    {
        VirtualPatchRule rule;
        std::string reason;

        // x86 stdcall WinVerifyTrust sanitization: `31 C0 83 C4 0C 90` (xor eax, eax; add esp, 12; nop)
        const uint8_t origStdCall6[6] = { 0xFF, 0x15, 0x30, 0x20, 0x40, 0x00 };
        const uint8_t xorAddEsp6[6]   = { 0x31, 0xC0, 0x83, 0xC4, 0x0C, 0x90 };
        assert(CompileVirtualPatchRule(0x1100, origStdCall6, xorAddEsp6, false, rule, &reason));
        assert(rule.kind == VirtualPatchKind::WriteRaxAndAdvance &&
               rule.writeRax && rule.regIndex == 0 && rule.immValue == 0 &&
               rule.stackPopExtra == 12 && rule.targetRva == 0x1106);

        // Standalone `81 C4 20 00 00 00` (add esp, 0x20) -> WriteRaxAndAdvance with stackPopExtra = 0x20.
        const uint8_t orig6[6]      = { 0x8B, 0x45, 0x08, 0x8B, 0x4D, 0x0C };
        const uint8_t addEsp32[6]   = { 0x81, 0xC4, 0x20, 0x00, 0x00, 0x00 };
        assert(CompileVirtualPatchRule(0x1200, orig6, addEsp32, false, rule, &reason));
        assert(rule.kind == VirtualPatchKind::WriteRaxAndAdvance && !rule.writeRax &&
               rule.stackPopExtra == 0x20 && rule.targetRva == 0x1206);

        // `83 C4 08 EB 10` (add esp, 8; jmp +0x10) -> RedirectRip with stackPopExtra = 8.
        const uint8_t origJmp5[5]     = { 0xE8, 0x10, 0x20, 0x00, 0x00 };
        const uint8_t addEspJmp5[5]   = { 0x83, 0xC4, 0x08, 0xEB, 0x10 };
        assert(CompileVirtualPatchRule(0x1250, origJmp5, addEspJmp5, false, rule, &reason));
        assert(rule.kind == VirtualPatchKind::RedirectRip && !rule.writeRax &&
               rule.stackPopExtra == 8 && rule.targetRva == 0x1265);

        // `0F 94 C0 0F B6 C0 C3` (sete al; movzx eax, al; ret) -> ReturnImm with regWidth = 8.
        const uint8_t orig7[7]        = { 0x48, 0x83, 0xEC, 0x28, 0x33, 0xC0, 0xC3 };
        const uint8_t seteMovzxRet[7] = { 0x0F, 0x94, 0xC0, 0x0F, 0xB6, 0xC0, 0xC3 };
        assert(CompileVirtualPatchRule(0x1300, orig7, seteMovzxRet, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeSetcc &&
               rule.setccCondition == 0x4 && rule.regIndex == 0 && rule.regWidth == 8);

        // `31 C0 FF C0 C3` (xor eax, eax; inc eax; ret) -> ReturnImm with immValue = 1.
        const uint8_t orig5[5]      = { 0x55, 0x48, 0x89, 0xE5, 0xC3 };
        const uint8_t xorIncRet[5]  = { 0x31, 0xC0, 0xFF, 0xC0, 0xC3 };
        assert(CompileVirtualPatchRule(0x1400, orig5, xorIncRet, true, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeRax &&
               rule.regIndex == 0 && rule.immValue == 1);

        // 32-bit `31 C0 40 C3` (xor eax, eax; inc eax; ret) -> ReturnImm with immValue = 1.
        const uint8_t orig4[4]        = { 0x55, 0x8B, 0xEC, 0xC3 };
        const uint8_t xorInc32Ret[4]  = { 0x31, 0xC0, 0x40, 0xC3 };
        assert(CompileVirtualPatchRule(0x1500, orig4, xorInc32Ret, false, rule, &reason));
        assert(rule.kind == VirtualPatchKind::ReturnImm && rule.writeRax &&
               rule.regIndex == 0 && rule.immValue == 1);

        // Reject simultaneous `add esp, 4` + `ret` (`83 C4 04 C3`).
        const uint8_t addEspAndRet[4] = { 0x83, 0xC4, 0x04, 0xC3 };
        assert(!CompileVirtualPatchRule(0x1600, orig4, addEspAndRet, false, rule, &reason));
    }

    // 15. RepairPatchedPeIntegrityHeadersInPlace on PE32/PE32+ images and
    //     PatchLauncherManifest round-trip + tamper rejection.
    {
        auto buildMinimalPe = [](bool is64,
                                 uint32_t initialCheckSum,
                                 bool withForceIntegrity,
                                 bool withTrailingCert,
                                 std::span<const uint8_t> textBytes,
                                 std::span<const uint8_t> rdataBytes = {}) -> std::vector<uint8_t> {
            const uint16_t numSecs = rdataBytes.empty() ? 1u : 2u;
            const size_t peOff = 0x80u;
            const uint16_t optSize = is64 ? 0xF0u : 0xE0u;
            const size_t headersRaw = 0x200u;
            const size_t sec1Off = 0x200u;
            const size_t sec1Raw = 0x200u;
            const size_t sec2Off = rdataBytes.empty() ? 0u : 0x400u;
            const size_t sec2Raw = rdataBytes.empty() ? 0u : 0x200u;
            const size_t baseLen = rdataBytes.empty() ? 0x400u : 0x600u;
            const size_t certLen = withTrailingCert ? 0x40u : 0u;
            std::vector<uint8_t> pe(baseLen + certLen, 0u);

            auto w16 = [&](size_t o, uint16_t v) {
                pe[o + 0] = static_cast<uint8_t>(v & 0xFFu);
                pe[o + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            };
            auto w32 = [&](size_t o, uint32_t v) {
                pe[o + 0] = static_cast<uint8_t>(v & 0xFFu);
                pe[o + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
                pe[o + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
                pe[o + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
            };
            auto w64 = [&](size_t o, uint64_t v) {
                w32(o, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
                w32(o + 4, static_cast<uint32_t>(v >> 32));
            };
            auto r32 = [&](size_t o) -> uint32_t {
                return static_cast<uint32_t>(pe[o]) |
                       (static_cast<uint32_t>(pe[o + 1]) << 8) |
                       (static_cast<uint32_t>(pe[o + 2]) << 16) |
                       (static_cast<uint32_t>(pe[o + 3]) << 24);
            };
            (void)r32;

            w16(0x00, 0x5A4Du); // MZ
            w32(0x3C, static_cast<uint32_t>(peOff));
            w32(peOff + 0, 0x00004550u); // PE\0\0
            w16(peOff + 4, is64 ? 0x8664u : 0x014Cu);
            w16(peOff + 6, numSecs);
            w16(peOff + 20, optSize);
            w16(peOff + 22, is64 ? 0x0022u : 0x0102u);

            const size_t opt = peOff + 24u;
            w16(opt + 0, is64 ? 0x020Bu : 0x010Bu);
            w32(opt + 16, 0x1000u); // AddressOfEntryPoint
            w32(opt + 20, 0x1000u); // BaseOfCode
            if (is64) {
                w64(opt + 24, 0x140000000ULL);
            } else {
                w32(opt + 24, 0x2000u);
                w32(opt + 28, 0x00400000u);
            }
            w32(opt + 32, 0x1000u); // SectionAlignment
            w32(opt + 36, 0x0200u); // FileAlignment
            w16(opt + 40, 6u);
            w16(opt + 48, 6u);
            w32(opt + 56, rdataBytes.empty() ? 0x2000u : 0x3000u); // SizeOfImage
            w32(opt + 60, static_cast<uint32_t>(headersRaw));      // SizeOfHeaders
            w32(opt + 64, initialCheckSum);                        // CheckSum
            w16(opt + 68, 3u);                                     // CONSOLE
            w16(opt + 70, withForceIntegrity ? 0x0080u : 0x0000u); // DllCharacteristics
            const size_t ddCountOff = is64 ? (opt + 108u) : (opt + 92u);
            w32(ddCountOff, 16u);
            if (withTrailingCert) {
                const size_t secDirOff = (ddCountOff + 4u) + 4u * 8u;
                w32(secDirOff + 0, static_cast<uint32_t>(baseLen));
                w32(secDirOff + 4, static_cast<uint32_t>(certLen));
                for (size_t i = 0; i < certLen; ++i)
                    pe[baseLen + i] = static_cast<uint8_t>(0xA0u + (i & 0x1Fu));
            }

            const size_t sh1 = opt + optSize;
            std::memcpy(pe.data() + sh1, ".text\0\0\0", 8);
            w32(sh1 + 8, 0x200u);
            w32(sh1 + 12, 0x1000u);
            w32(sh1 + 16, static_cast<uint32_t>(sec1Raw));
            w32(sh1 + 20, static_cast<uint32_t>(sec1Off));
            w32(sh1 + 36, 0x60000020u);
            if (!textBytes.empty()) {
                const size_t n = (std::min)(textBytes.size(), sec1Raw);
                std::memcpy(pe.data() + sec1Off, textBytes.data(), n);
            }

            if (!rdataBytes.empty()) {
                const size_t sh2 = sh1 + 40u;
                std::memcpy(pe.data() + sh2, ".rdata\0\0", 8);
                w32(sh2 + 8, 0x200u);
                w32(sh2 + 12, 0x2000u);
                w32(sh2 + 16, static_cast<uint32_t>(sec2Raw));
                w32(sh2 + 20, static_cast<uint32_t>(sec2Off));
                w32(sh2 + 36, 0x40000040u);
                const size_t n = (std::min)(rdataBytes.size(), sec2Raw);
                std::memcpy(pe.data() + sec2Off, rdataBytes.data(), n);
            }
            return pe;
        };

        const uint8_t codeSample[] = { 0x31, 0xC0, 0xC3 };
        for (bool is64 : { true, false }) {
            auto signedPe = buildMinimalPe(is64, 0xDEADBEEFu, true, true, codeSample);
            const size_t origSize = signedPe.size();
            const auto noopRes = RepairPatchedPeIntegrityHeadersInPlace(signedPe, false, true);
            assert(!noopRes.modified && signedPe.size() == origSize);

            const auto repRes = RepairPatchedPeIntegrityHeadersInPlace(signedPe, true, true);
            assert(repRes.isPe && repRes.modified && repRes.authenticodeCleared &&
                   repRes.clearedCertBytes == 0x40u && repRes.forceIntegrityCleared &&
                   repRes.checkSumUpdated && repRes.newCheckSum != 0u &&
                   repRes.newCheckSum != 0xDEADBEEFu);
            assert(signedPe.size() == origSize - 0x40u);

            // Second run after repair has nothing left to strip and checksum already matches.
            const auto idemp = RepairPatchedPeIntegrityHeadersInPlace(signedPe, true, true);
            assert(idemp.isPe && !idemp.authenticodeCleared && !idemp.forceIntegrityCleared &&
                   idemp.newCheckSum == repRes.newCheckSum && !idemp.modified);

            // Unsigned PE with CheckSum == 0 stays CheckSum == 0 unless originally non-zero.
            auto unsignedZero = buildMinimalPe(is64, 0u, false, false, codeSample);
            const auto zeroRes = RepairPatchedPeIntegrityHeadersInPlace(unsignedZero, true, true);
            assert(zeroRes.isPe && !zeroRes.modified && !zeroRes.checkSumUpdated);
        }

        // PatchLauncherManifest serialization + FNV-1a integrity verification + batch script.
        PatchLauncherManifest manIn;
        manIn.targetFileName = "app.exe";
        manIn.targetFallbackPath = "C:\\Games\\App\\app.exe";
        manIn.targetIs64 = false;
        manIn.immediateDebugLaunch = false;
        manIn.useMemoryWriteFallback = false;
        manIn.settleDelayMs = 1750;
        manIn.timeoutMs = 25000;
        manIn.pinnedRvas = { 0x2FF2313ULL };

        VirtualPatchRule vr;
        vr.rva = 0x1100;
        vr.kind = VirtualPatchKind::WriteRaxAndAdvance;
        vr.targetRva = 0x1106;
        vr.writeRax = true;
        vr.regIndex = 0;
        vr.regWidth = 4;
        vr.immValue = 0;
        vr.stackPopExtra = 12;
        vr.origBytes = { 0xFF, 0x15, 0x30, 0x20, 0x40, 0x00 };
        manIn.virtualRules.push_back(vr);
        manIn.baselineSpans.push_back({ 0x200ULL, { 0xFF, 0x15, 0x30, 0x20, 0x40, 0x00 } });

        std::vector<uint8_t> manBytes;
        std::string manErr;
        assert(SerializePatchLauncherManifest(manIn, manBytes, &manErr) && !manBytes.empty());

        PatchLauncherManifest manOut;
        assert(ParsePatchLauncherManifest(manBytes, manOut, &manErr));
        assert(manOut.targetFileName == manIn.targetFileName &&
               manOut.targetFallbackPath == manIn.targetFallbackPath &&
               manOut.targetIs64 == manIn.targetIs64 &&
               manOut.settleDelayMs == 1750u && manOut.timeoutMs == 25000u &&
               manOut.pinnedRvas == manIn.pinnedRvas &&
               manOut.virtualRules.size() == 1u &&
               manOut.virtualRules[0].rva == 0x1100u &&
               manOut.virtualRules[0].stackPopExtra == 12u &&
               manOut.virtualRules[0].origBytes == vr.origBytes &&
               manOut.baselineSpans.size() == 1u &&
               manOut.baselineSpans[0].fileOffset == 0x200ULL &&
               manOut.baselineSpans[0].pristineBytes == vr.origBytes);

        // Corrupting a payload byte must fail ParsePatchLauncherManifest checksum check.
        std::vector<uint8_t> tampered = manBytes;
        tampered[20] ^= 0xFFu;
        assert(!ParsePatchLauncherManifest(tampered, manOut, &manErr));

        // Truncation must fail cleanly.
        std::vector<uint8_t> truncated(manBytes.begin(), manBytes.begin() + 12);
        assert(!ParsePatchLauncherManifest(truncated, manOut, &manErr));

        const std::string batch = BuildPatchLauncherBatchScript(
            "C:\\Tools\\DisasmStudio\\DisasmStudio.exe", "app_patched.dspatch");
        assert(batch.find("--run-patch-manifest") != std::string::npos);
        assert(batch.find("app_patched.dspatch") != std::string::npos);
        assert(batch.find("-- %*") != std::string::npos);

        // 16. ScanPeIntegrityChecks detects "The file is corrupted. This program has been manipulated"
        //     tamper-string branches on BOTH 64-bit PE32+ and 32-bit PE32 binaries.
        struct MiniTamperTestDecoder final : IDisassembler {
            bool is64 = true;
            explicit MiniTamperTestDecoder(bool x64) : is64(x64) {}
            Engine engine() const override { return Engine::Zydis; }
            const char* engineName() const override { return "MiniTamperTestDecoder"; }
            bool decodeOne(const uint8_t* data, size_t size, uint64_t va, Instruction& out) override {
                out = Instruction{};
                if (!data || size == 0) return false;
                out.address = va;
                if (size >= 2 && data[0] == 0x85 && data[1] == 0xC0) {
                    out.length = 2;
                    out.mnemonic = "test";
                    return true;
                }
                if (size >= 2 && data[0] >= 0x70 && data[0] <= 0x7F) {
                    out.length = 2;
                    out.mnemonic = (data[0] == 0x75) ? "jnz" : "jcc";
                    out.isBranch = true;
                    out.branchTargetValid = true;
                    out.branchTarget = static_cast<uint64_t>(
                        static_cast<int64_t>(va + 2) + static_cast<int8_t>(data[1]));
                    return true;
                }
                if (size >= 2 && data[0] == 0xEB) {
                    out.length = 2;
                    out.mnemonic = "jmp";
                    out.isBranch = true;
                    out.branchTargetValid = true;
                    out.branchTarget = static_cast<uint64_t>(
                        static_cast<int64_t>(va + 2) + static_cast<int8_t>(data[1]));
                    return true;
                }
                if (is64 && size >= 7 && (data[0] == 0x48 || data[0] == 0x4C) &&
                    data[1] == 0x8D && (data[2] & 0xC7) == 0x05) {
                    out.length = 7;
                    out.mnemonic = "lea";
                    return true;
                }
                if (!is64 && size >= 5 && data[0] == 0x68) {
                    out.length = 5;
                    out.mnemonic = "push";
                    return true;
                }
                if (size >= 2 && data[0] == 0x31 && data[1] == 0xC0) {
                    out.length = 2;
                    out.mnemonic = "xor";
                    return true;
                }
                if (data[0] == 0xC3) {
                    out.length = 1;
                    out.mnemonic = "ret";
                    out.isRet = true;
                    return true;
                }
                out.length = 1;
                out.mnemonic = "nop";
                return true;
            }
            std::vector<Instruction> disassemble(const uint8_t* data, size_t size,
                                                 uint64_t va, size_t maxInsns = 0) override {
                std::vector<Instruction> res;
                size_t off = 0;
                while (off < size && (maxInsns == 0 || res.size() < maxInsns)) {
                    Instruction ins;
                    if (!decodeOne(data + off, size - off, va + off, ins) || ins.length == 0)
                        break;
                    res.push_back(ins);
                    off += ins.length;
                }
                return res;
            }
        };

        const char kManipMsg[] = "The file is corrupted. This program has been manipulated!";
        std::vector<uint8_t> rdata(reinterpret_cast<const uint8_t*>(kManipMsg),
                                   reinterpret_cast<const uint8_t*>(kManipMsg) + sizeof(kManipMsg));

        // x64 .text at VA 0x140001000, .rdata string at VA 0x140002000:
        //   0x1000: 85 C0                   test eax, eax
        //   0x1002: 75 09                   jnz +9 (skip error path to 0x100D)
        //   0x1004: 48 8D 0D F5 0F 00 00    lea rcx, [rip + 0xFF5] -> 0x100B + 0xFF5 = 0x2000
        //   0x100B: EB FE                   jmp $
        //   0x100D: 31 C0 C3                xor eax, eax; ret
        const uint8_t x64TamperCode[] = {
            0x85, 0xC0,
            0x75, 0x09,
            0x48, 0x8D, 0x0D, 0xF5, 0x0F, 0x00, 0x00,
            0xEB, 0xFE,
            0x31, 0xC0, 0xC3
        };
        {
            const auto pe64 = buildMinimalPe(true, 0u, false, false, x64TamperCode, rdata);
            const auto tmp64 = std::filesystem::temp_directory_path() / "ds_tamper_scan_pe64_test.exe";
            struct Guard { std::filesystem::path p; ~Guard() { std::error_code ec; std::filesystem::remove(p, ec); } } g64{ tmp64 };
            {
                std::ofstream ofs(tmp64, std::ios::binary | std::ios::trunc);
                ofs.write(reinterpret_cast<const char*>(pe64.data()), static_cast<std::streamsize>(pe64.size()));
            }
            BinaryFile bin64;
            assert(bin64.load(tmp64.string()));
            MiniTamperTestDecoder dis64(true);
            const auto rep64 = ScanPeIntegrityChecks(bin64, &dis64, PackerReport{});
            bool foundTamper64 = false;
            for (const auto& f : rep64.findings) {
                if (f.kind == IntegritySanitizeKind::TamperStringBranch && f.canAutoPatch &&
                    f.va == 0x140001002ULL && !f.sanitizedBytes.empty()) {
                    foundTamper64 = true;
                }
            }
            assert(foundTamper64);
        }

        // x86 (32-bit PE32) .text at VA 0x00401000, .rdata string at VA 0x00402000:
        //   0x401000: 85 C0                test eax, eax
        //   0x401002: 75 07                jnz +7 (skip error path to 0x40100B)
        //   0x401004: 68 00 20 40 00       push 0x00402000
        //   0x401009: EB FE                jmp $
        //   0x40100B: 31 C0 C3             xor eax, eax; ret
        const uint8_t x86TamperCode[] = {
            0x85, 0xC0,
            0x75, 0x07,
            0x68, 0x00, 0x20, 0x40, 0x00,
            0xEB, 0xFE,
            0x31, 0xC0, 0xC3
        };
        {
            const auto pe32 = buildMinimalPe(false, 0u, false, false, x86TamperCode, rdata);
            const auto tmp32 = std::filesystem::temp_directory_path() / "ds_tamper_scan_pe32_test.exe";
            struct Guard { std::filesystem::path p; ~Guard() { std::error_code ec; std::filesystem::remove(p, ec); } } g32{ tmp32 };
            {
                std::ofstream ofs(tmp32, std::ios::binary | std::ios::trunc);
                ofs.write(reinterpret_cast<const char*>(pe32.data()), static_cast<std::streamsize>(pe32.size()));
            }
            BinaryFile bin32;
            assert(bin32.load(tmp32.string()));
            MiniTamperTestDecoder dis32(false);
            const auto rep32 = ScanPeIntegrityChecks(bin32, &dis32, PackerReport{});
            bool foundTamper32 = false;
            for (const auto& f : rep32.findings) {
                if (f.kind == IntegritySanitizeKind::TamperStringBranch && f.canAutoPatch &&
                    f.va == 0x00401002ULL && !f.sanitizedBytes.empty()) {
                    foundTamper32 = true;
                }
            }
            assert(foundTamper32);
        }
    }

    // 17. WOW64 32-bit SysWOW64\ntdll.dll syscall stub parsing, x86 DebugObject buffer
    //     scrubbing, and dual-mode debugger-free PatchLauncherManifest round-trip.
    {
        // Win10/11 WOW64 NtQueryInformationProcess stub:
        // B8 19 00 00 00 BA 40 8C 72 77 FF D2 C2 14 00
        const uint8_t wow10Stub[] = {
            0xB8, 0x19, 0x00, 0x00, 0x00,
            0xBA, 0x40, 0x8C, 0x72, 0x77,
            0xFF, 0xD2,
            0xC2, 0x14, 0x00
        };
        const auto ssn10 = ParseX86NtdllSyscallNumber(wow10Stub, sizeof(wow10Stub));
        assert(ssn10.has_value() && *ssn10 == 0x19u);

        // Win7/8 WOW64 fs:[0xC0] stub:
        const uint8_t wow7Stub[] = {
            0xB8, 0x0D, 0x00, 0x00, 0x00,
            0x33, 0xC9,
            0x8D, 0x54, 0x24, 0x04,
            0x64, 0xFF, 0x15, 0xC0, 0x00, 0x00, 0x00,
            0x83, 0xC4, 0x04,
            0xC2, 0x08, 0x00
        };
        const auto ssn7 = ParseX86NtdllSyscallNumber(wow7Stub, sizeof(wow7Stub));
        assert(ssn7.has_value() && *ssn7 == 0x0Du);

        // Native x86 sysenter stub:
        const uint8_t sysenterStub[] = {
            0xB8, 0x25, 0x00, 0x00, 0x00,
            0x0F, 0x34,
            0xC3
        };
        const auto ssnSys = ParseX86NtdllSyscallNumber(sysenterStub, sizeof(sysenterStub));
        assert(ssnSys.has_value() && *ssnSys == 0x25u);

        // Hooked stubs (leading JMP rel32 or INT3) must be rejected.
        uint8_t hookedJmp[sizeof(wow10Stub)]{};
        std::memcpy(hookedJmp, wow10Stub, sizeof(wow10Stub));
        hookedJmp[0] = 0xE9u;
        assert(!ParseX86NtdllSyscallNumber(hookedJmp, sizeof(hookedJmp)).has_value());
        hookedJmp[0] = 0xCCu;
        assert(!ParseX86NtdllSyscallNumber(hookedJmp, sizeof(hookedJmp)).has_value());

        // 32-bit ObjectTypesInformation (class 3) scrubbing:
        // Entry 0 = L"Event" (10 bytes, max 12), Entry 1 = L"DebugObject" (22 bytes, max 24).
        auto writeU16 = [](std::vector<uint8_t>& v, size_t off, uint16_t val) {
            v[off]     = static_cast<uint8_t>(val & 0xFFu);
            v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
        };
        auto writeU32 = [](std::vector<uint8_t>& v, size_t off, uint32_t val) {
            v[off + 0] = static_cast<uint8_t>(val & 0xFFu);
            v[off + 1] = static_cast<uint8_t>((val >> 8) & 0xFFu);
            v[off + 2] = static_cast<uint8_t>((val >> 16) & 0xFFu);
            v[off + 3] = static_cast<uint8_t>((val >> 24) & 0xFFu);
        };
        auto readU32 = [](const std::vector<uint8_t>& v, size_t off) -> uint32_t {
            return uint32_t{v[off]} | (uint32_t{v[off + 1]} << 8) |
                   (uint32_t{v[off + 2]} << 16) | (uint32_t{v[off + 3]} << 24);
        };

        const size_t entry0Off = 4;
        const size_t entry0Size = 96 + 12; // maxBytes=12 (4-byte aligned)
        const size_t entry1Off = entry0Off + entry0Size;
        const size_t entry1Size = 96 + 24;
        std::vector<uint8_t> objBuf(entry1Off + entry1Size, 0);
        writeU32(objBuf, 0, 2u); // NumberOfTypes = 2

        const uint8_t eventUtf16[10] = { 'E',0,'v',0,'e',0,'n',0,'t',0 };
        writeU16(objBuf, entry0Off + 0, 10);
        writeU16(objBuf, entry0Off + 2, 12);
        writeU32(objBuf, entry0Off + 8, 42u);  // TotalNumberOfObjects (must remain 42)
        writeU32(objBuf, entry0Off + 12, 99u); // TotalNumberOfHandles (must remain 99)
        std::memcpy(objBuf.data() + entry0Off + 96, eventUtf16, sizeof(eventUtf16));

        const uint8_t dbgObjUtf16[22] = {
            'D',0,'e',0,'b',0,'u',0,'g',0,'O',0,'b',0,'j',0,'e',0,'c',0,'t',0
        };
        writeU16(objBuf, entry1Off + 0, 22);
        writeU16(objBuf, entry1Off + 2, 24);
        writeU32(objBuf, entry1Off + 8, 1u);   // TotalNumberOfObjects -> 0
        writeU32(objBuf, entry1Off + 12, 1u);  // TotalNumberOfHandles -> 0
        writeU32(objBuf, entry1Off + 32, 3u);  // HighWaterNumberOfObjects -> 0
        writeU32(objBuf, entry1Off + 36, 4u);  // HighWaterNumberOfHandles -> 0
        std::memcpy(objBuf.data() + entry1Off + 96, dbgObjUtf16, sizeof(dbgObjUtf16));

        assert(ScrubX86DebugObjectTypesBuffer(objBuf.data(), objBuf.size(), 3u) == 1u);
        assert(readU32(objBuf, entry0Off + 8) == 42u && readU32(objBuf, entry0Off + 12) == 99u);
        assert(readU32(objBuf, entry1Off + 8) == 0u && readU32(objBuf, entry1Off + 12) == 0u &&
               readU32(objBuf, entry1Off + 32) == 0u && readU32(objBuf, entry1Off + 36) == 0u);

        // Dual-mode PatchLauncherManifest: default debugger-free memoryWriteSpans + stored virtualRules for --dr.
        PatchLauncherManifest dualIn;
        dualIn.targetFileName = "protected_app.exe";
        dualIn.targetIs64 = false;
        dualIn.useMemoryWriteFallback = true;
        dualIn.settleDelayMs = 1500;
        dualIn.timeoutMs = 20000;
        VirtualPatchRule rule32;
        rule32.rva = 0x1234;
        rule32.kind = VirtualPatchKind::RedirectRip;
        rule32.targetRva = 0x1236;
        rule32.origBytes = { 0x74, 0x10 };
        dualIn.virtualRules.push_back(rule32);
        dualIn.memoryWriteSpans.push_back({ 0x1234u, { 0x74, 0x10 }, { 0x90, 0x90 } });

        std::vector<uint8_t> dualBytes;
        std::string dualErr;
        assert(SerializePatchLauncherManifest(dualIn, dualBytes, &dualErr));
        PatchLauncherManifest dualOut;
        assert(ParsePatchLauncherManifest(dualBytes, dualOut, &dualErr));
        assert(dualOut.useMemoryWriteFallback &&
               !dualOut.targetIs64 &&
               dualOut.memoryWriteSpans.size() == 1u &&
               dualOut.memoryWriteSpans[0].patchedBytes == std::vector<uint8_t>({ 0x90, 0x90 }) &&
               dualOut.virtualRules.size() == 1u &&
               dualOut.virtualRules[0].rva == 0x1234u);

        const std::string stagedBatch = BuildPatchLauncherBatchScript(
            "C:\\Tools\\DisasmStudio\\DisasmStudio.exe", "protected_app_patched.dspatch");
        assert(stagedBatch.find("WinAppPatchHost.exe") != std::string::npos);
        assert(stagedBatch.find("--run-patch-manifest") != std::string::npos);
        assert(stagedBatch.find("protected_app_patched.dspatch") != std::string::npos);
        assert(stagedBatch.find("-- %*") != std::string::npos);
    }

    // 18. Stealth Mode process-name obfuscation & static binary analysis signature scanner.
    {
        assert(ContainsDebuggerSignatureToken("DisasmStudio.exe"));
        assert(ContainsDebuggerSignatureToken("C:\\Tools\\x64dbg\\x64dbg.exe"));
        assert(ContainsDebuggerSignatureToken("OllyDbg"));
        assert(!IsObfuscatedStealthProcessName("C:\\Tools\\DisasmStudio\\DisasmStudio.exe"));
        assert(!IsObfuscatedStealthProcessName("DisasmStudio.exe"));
        assert(!IsObfuscatedStealthProcessName("WinDbgX.exe"));
        assert(!IsObfuscatedStealthProcessName("custom_debug_tool.exe"));
        assert(!IsObfuscatedStealthProcessName(""));

        const uint64_t seedWin = ComputeStealthHostSeed("C:\\Tools\\DisasmStudio\\DisasmStudio.exe");
        const uint64_t seedNorm = ComputeStealthHostSeed("c:/tools/disasmstudio/disasmstudio.exe");
        assert(seedWin != 0 && seedWin == seedNorm);

        const std::string hostExe = BuildStealthHostExecutableName(seedWin);
        assert(hostExe.starts_with("WinWorkspaceHost_") && hostExe.ends_with(".exe"));
        assert(hostExe.size() == std::string_view("WinWorkspaceHost_00000000.exe").size());
        assert(!ContainsDebuggerSignatureToken(hostExe));
        assert(IsObfuscatedStealthProcessName(hostExe));
        assert(IsObfuscatedStealthProcessName("C:\\Users\\Analyst\\AppData\\Local\\Temp\\WorkspaceHost\\" + hostExe));

        const std::string winTitle = BuildStealthWindowTitle(seedWin);
        assert(!winTitle.empty() && !ContainsDebuggerSignatureToken(winTitle));

        // Build a synthetic PE32+ image with:
        // - Import table in .rdata (RVA 0x2000) importing kernel32.dll!CreateToolhelp32Snapshot
        //   and user32.dll!FindWindowW
        // - Embedded ASCII "DisasmStudio" and UTF-16LE L"x64dbg" debugger signature strings
        std::vector<uint8_t> pe(0x600u, 0u);
        auto w16 = [&](size_t o, uint16_t v) {
            pe[o + 0] = static_cast<uint8_t>(v & 0xFFu);
            pe[o + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
        };
        auto w32 = [&](size_t o, uint32_t v) {
            pe[o + 0] = static_cast<uint8_t>(v & 0xFFu);
            pe[o + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
            pe[o + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
            pe[o + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
        };
        auto w64 = [&](size_t o, uint64_t v) {
            w32(o, static_cast<uint32_t>(v & 0xFFFFFFFFULL));
            w32(o + 4, static_cast<uint32_t>(v >> 32));
        };

        const size_t peOff = 0x80u;
        const uint16_t optSize = 0xF0u;
        w16(0x00, 0x5A4Du);
        w32(0x3C, static_cast<uint32_t>(peOff));
        w32(peOff + 0, 0x00004550u);
        w16(peOff + 4, 0x8664u);
        w16(peOff + 6, 2u);
        w16(peOff + 20, optSize);
        w16(peOff + 22, 0x0022u);

        const size_t opt = peOff + 24u;
        w16(opt + 0, 0x020Bu);
        w32(opt + 16, 0x1000u);
        w32(opt + 20, 0x1000u);
        w64(opt + 24, 0x140000000ULL);
        w32(opt + 32, 0x1000u);
        w32(opt + 36, 0x0200u);
        w16(opt + 40, 6u);
        w16(opt + 48, 6u);
        w32(opt + 56, 0x3000u);
        w32(opt + 60, 0x200u);
        w16(opt + 68, 3u);
        w32(opt + 108, 16u);
        // Import Directory (index 1 at opt + 112 + 8): RVA 0x2000, size 60 (3 descriptors)
        w32(opt + 120, 0x2000u);
        w32(opt + 124, 60u);

        const size_t sh1 = opt + optSize;
        std::memcpy(pe.data() + sh1, ".text\0\0\0", 8);
        w32(sh1 + 8, 0x10u);
        w32(sh1 + 12, 0x1000u);
        w32(sh1 + 16, 0x200u);
        w32(sh1 + 20, 0x200u);
        w32(sh1 + 36, 0x60000020u);
        pe[0x200] = 0xC3u; // ret

        const size_t sh2 = sh1 + 40u;
        std::memcpy(pe.data() + sh2, ".rdata\0\0", 8);
        w32(sh2 + 8, 0x200u);
        w32(sh2 + 12, 0x2000u);
        w32(sh2 + 16, 0x200u);
        w32(sh2 + 20, 0x400u);
        w32(sh2 + 36, 0x40000040u);

        // Layout inside .rdata (file offset 0x400 -> RVA 0x2000):
        // +0x00 (20B): descriptor 0 (kernel32.dll): ILT=0x2040, Name=0x2080, IAT=0x2060
        // +0x14 (20B): descriptor 1 (user32.dll):   ILT=0x2050, Name=0x2090, IAT=0x2070
        // +0x28 (20B): null descriptor
        // +0x40 (16B): ILT0 -> [0x20A0, 0]
        // +0x50 (16B): ILT1 -> [0x20C0, 0]
        // +0x60 (16B): IAT0 -> [0x20A0, 0]
        // +0x70 (16B): IAT1 -> [0x20C0, 0]
        // +0x80: "kernel32.dll\0"
        // +0x90: "user32.dll\0"
        // +0xA0: hint(0) + "CreateToolhelp32Snapshot\0"
        // +0xC0: hint(0) + "FindWindowW\0"
        // +0xE0: "Check: DisasmStudio\0"
        // +0x100: L"x64dbg\0"
        const size_t rd = 0x400u;
        w32(rd + 0x00, 0x2040u); w32(rd + 0x0C, 0x2080u); w32(rd + 0x10, 0x2060u);
        w32(rd + 0x14, 0x2050u); w32(rd + 0x20, 0x2090u); w32(rd + 0x24, 0x2070u);
        w64(rd + 0x40, 0x20A0u);
        w64(rd + 0x50, 0x20C0u);
        w64(rd + 0x60, 0x20A0u);
        w64(rd + 0x70, 0x20C0u);
        std::memcpy(pe.data() + rd + 0x80, "kernel32.dll", 13);
        std::memcpy(pe.data() + rd + 0x90, "user32.dll", 11);
        std::memcpy(pe.data() + rd + 0xA2, "CreateToolhelp32Snapshot", 25);
        std::memcpy(pe.data() + rd + 0xC2, "FindWindowW", 12);
        std::memcpy(pe.data() + rd + 0xE0, "Check: DisasmStudio", 20);
        const uint8_t wideX64dbg[] = { 'x',0,'6',0,'4',0,'d',0,'b',0,'g',0, 0,0 };
        std::memcpy(pe.data() + rd + 0x100, wideX64dbg, sizeof(wideX64dbg));

        const auto tmpStealthPe = std::filesystem::temp_directory_path() / "ds_stealth_static_scan_test.exe";
        struct Guard { std::filesystem::path p; ~Guard() { std::error_code ec; std::filesystem::remove(p, ec); } } gStealth{ tmpStealthPe };
        {
            std::ofstream ofs(tmpStealthPe, std::ios::binary | std::ios::trunc);
            assert(ofs.good());
            ofs.write(reinterpret_cast<const char*>(pe.data()), static_cast<std::streamsize>(pe.size()));
            assert(ofs.good());
        }
        BinaryFile stealthBin;
        assert(stealthBin.load(tmpStealthPe.string()));

        const auto exposedFindings = ScanStaticAntiDebugFindings(stealthBin, AntiDebugPolicy{}, 128, /*stealthModeActive=*/false);
        bool sawProcScan = false, sawWinScan = false, sawAsciiSig = false, sawWideSig = false;
        for (const auto& f : exposedFindings) {
            if (f.category == "Process Scan" && f.indicator == "CreateToolhelp32Snapshot") {
                sawProcScan = true;
                assert(!f.concealedByPolicy);
            } else if (f.category == "Window Scan" && f.indicator == "FindWindowW") {
                sawWinScan = true;
                assert(!f.concealedByPolicy);
            } else if (f.category == "Debugger Signature" && f.indicator.find("DisasmStudio") != std::string::npos) {
                sawAsciiSig = true;
                assert(f.hasVA && f.va == 0x1400020E7ULL);
                assert(!f.concealedByPolicy);
            } else if (f.category == "Debugger Signature" && f.indicator.find("x64dbg") != std::string::npos) {
                sawWideSig = true;
                assert(f.hasVA && f.va == 0x140002100ULL);
                assert(!f.concealedByPolicy);
            }
        }
        assert(sawProcScan && sawWinScan && sawAsciiSig && sawWideSig);

        const auto concealedFindings = ScanStaticAntiDebugFindings(stealthBin, AntiDebugPolicy{}, 128, /*stealthModeActive=*/true);
        size_t concealedCount = 0;
        for (const auto& f : concealedFindings) {
            if (f.category == "Process Scan" || f.category == "Window Scan" || f.category == "Debugger Signature") {
                assert(f.concealedByPolicy);
                ++concealedCount;
            }
        }
        assert(concealedCount == 4u);
    }

    // 19. Hardened BuildPatchLauncherBatchScript logging, preflight, CLI subcommands, stale-runner avoidance, and metacharacter sanitization.
    {
        const std::string cmd = BuildPatchLauncherBatchScript(
            "C:\\Tools\\DisasmStudio\\DisasmStudio.exe",
            "client.exe.dspatch");
        assert(cmd.find("setlocal EnableExtensions DisableDelayedExpansion") != std::string::npos);
        assert(cmd.find("DS_PATCH_LOG") != std::string::npos);
        assert(cmd.find(".patch.log") != std::string::npos);
        assert(cmd.find(":ds_log") != std::string::npos);
        assert(cmd.find(":ds_help") != std::string::npos);
        assert(cmd.find("--help") != std::string::npos);
        assert(cmd.find("--verify") != std::string::npos);
        assert(cmd.find("--status") != std::string::npos);
        assert(cmd.find("--dry-run") != std::string::npos);
        assert(cmd.find("--wait") != std::string::npos);
        assert(cmd.find("if defined DS_SYNC") != std::string::npos);
        assert(cmd.find("exit /b %ERRORLEVEL%") != std::string::npos);
        assert(cmd.find("WinAppPatchHost.exe") != std::string::npos);
        assert(cmd.find("WinAppPatchHost_%RANDOM%.exe") != std::string::npos);
        assert(cmd.find("if not errorlevel 1") != std::string::npos);
        assert(cmd.find("--run-patch-manifest") != std::string::npos);
        assert(cmd.find("--log \"%DS_LOG%\"") != std::string::npos);
        assert(cmd.find("-- %*") != std::string::npos);
        assert(cmd.find("exit /b 2") != std::string::npos);

        // Hostile batch metacharacters (& | < > ^ ` ! % " CR LF) must be stripped from embedded literals.
        const std::string hostileCmd = BuildPatchLauncherBatchScript(
            "C:\\Tools\"&whoami|calc%\r\n\\DisasmStudio.exe",
            "bad\"&calc.exe|echo !SECRET!\r\n^`manifest.dspatch");
        assert(hostileCmd.find("&calc.exe") == std::string::npos);
        assert(hostileCmd.find("|echo") == std::string::npos);
        assert(hostileCmd.find("!SECRET!") == std::string::npos);
        assert(hostileCmd.find("&whoami") == std::string::npos);
    }

    std::cout << "anti_debug_test: ok\n";
    return 0;
}

