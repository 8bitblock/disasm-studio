#include "Core/AntiDebug.h"

#include <cassert>
#include <cstdint>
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

    std::cout << "anti_debug_test: ok\n";
    return 0;
}
