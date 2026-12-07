#include <intrin.h>
#include <tlhelp32.h>

#pragma section(".dsysc", read, execute)
__declspec(allocate(".dsysc")) alignas(4096) static const uint8_t kDirectSyscallProbePage[4096] = {
    // x64 direct-syscall test stub inside main image's executable section:
    //   LONG invoke(uint32_t ssn, uint64_t a0, uint64_t a1, uint64_t a2, uint64_t a3, uint64_t a4)
    // Followed by `add rsp, 0x38; ret` (non-`syscall; ret` tail, like VMProtect stubs)
    // and ~4059 bytes of readable data on the exact same 4 KB page.
    0x48, 0x8B, 0x44, 0x24, 0x30,       // mov rax, [rsp+0x30]   ; a4
    0x48, 0x83, 0xEC, 0x38,             // sub rsp, 0x38
    0x48, 0x89, 0x44, 0x24, 0x28,       // mov [rsp+0x28], rax   ; syscall arg4
    0x89, 0xC8,                         // mov eax, ecx          ; SSN
    0x49, 0x89, 0xD2,                   // mov r10, rdx          ; syscall arg0
    0x4C, 0x89, 0xC2,                   // mov rdx, r8           ; syscall arg1
    0x4D, 0x89, 0xC8,                   // mov r8, r9            ; syscall arg2
    0x4C, 0x8B, 0x4C, 0x24, 0x60,       // mov r9, [rsp+0x60]    ; syscall arg3
    0x0F, 0x05,                         // syscall
    0x48, 0x83, 0xC4, 0x38,             // add rsp, 0x38
    0xC3,                               // ret
};

static volatile bool g_sehProbeRan = false;
static volatile bool g_sehProbeDetectedDr = false;

static LONG CALLBACK sehMaskProbeVeh(PEXCEPTION_POINTERS info) {
    if (!info || !info->ExceptionRecord || !info->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    if (info->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_sehProbeRan = true;
    // Verify KiUserExceptionDispatcher masked our live DR0-DR3 on the kernel-built user stack
    // AND preserved the genuine CONTEXT_DEBUG_REGISTERS flag (0x10)!
    if ((info->ContextRecord->ContextFlags & 0x10u) == 0 ||
        info->ContextRecord->Dr0 != 0 || info->ContextRecord->Dr1 != 0 ||
        info->ContextRecord->Dr2 != 0 || info->ContextRecord->Dr3 != 0 ||
        (info->ContextRecord->Dr7 & 0xFFu) != 0) {
        g_sehProbeDetectedDr = true;
    }
    // Attempt to wipe DR0-DR3 via NtContinue (just like VMProtect)!
    info->ContextRecord->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
    info->ContextRecord->Dr0 = info->ContextRecord->Dr1 =
        info->ContextRecord->Dr2 = info->ContextRecord->Dr3 = 0;
    info->ContextRecord->Dr7 = 0;
    info->ContextRecord->Rip += 2;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int checkSehAvFilter(PEXCEPTION_POINTERS info, volatile bool* detectedDr) {
    if (!info || !info->ContextRecord) return EXCEPTION_CONTINUE_SEARCH;
    if ((info->ContextRecord->ContextFlags & 0x10u) == 0 ||
        info->ContextRecord->Dr0 != 0 || info->ContextRecord->Dr1 != 0 ||
        info->ContextRecord->Dr2 != 0 || info->ContextRecord->Dr3 != 0 ||
        (info->ContextRecord->Dr7 & 0xFFu) != 0) {
        *detectedDr = true;
    }
    info->ContextRecord->ContextFlags |= CONTEXT_DEBUG_REGISTERS;
    info->ContextRecord->Dr0 = info->ContextRecord->Dr1 =
        info->ContextRecord->Dr2 = info->ContextRecord->Dr3 = 0;
    info->ContextRecord->Dr7 = 0;
    return EXCEPTION_EXECUTE_HANDLER;
}

static bool runSehAvMaskProbe() {
    volatile bool handlerRan = false;
    volatile bool detectedDr = false;
    volatile int* nullPtr = nullptr;
    __try {
        *nullPtr = 1; // deliberate 0xC0000005 access violation (mirrors VMProtect TLS probe)
    } __except (checkSehAvFilter(GetExceptionInformation(), &detectedDr)) {
        handlerRan = true;
    }
    return handlerRan && !detectedDr;
}

__declspec(noinline) static int stealthAttachSharedTarget(int v) {
    volatile int local = v ^ 0x5Au;
    return local + 1;
}

struct StealthAttachWatchdogState {
    volatile LONG attachedPhase = 0;
    volatile LONG stop = 0;
    volatile LONG sawBeingDebugged = 0;
    volatile LONG iterations = 0;
};

static DWORD WINAPI stealthAttachHiddenWatchdogThread(LPVOID param) {
    auto* st = static_cast<StealthAttachWatchdogState*>(param);
    using NtSetInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
    if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
        if (auto setInfo = reinterpret_cast<NtSetInfoThreadFn>(
                GetProcAddress(ntdll, "NtSetInformationThread"))) {
            (void)setInfo(GetCurrentThread(), 17u /*ThreadHideFromDebugger*/, nullptr, 0);
        }
    }
    const uint8_t* peb = reinterpret_cast<const uint8_t*>(__readgsqword(0x60));
    while (InterlockedCompareExchange(&st->stop, 0, 0) == 0) {
        // Execute the exact same function where the debugger will arm a user HW BP:
        // if DR7 leaked onto this ThreadHideFromDebugger thread, ntoskrnl would kill us.
        (void)stealthAttachSharedTarget(static_cast<int>(st->iterations));
        if (InterlockedCompareExchange(&st->attachedPhase, 0, 0) != 0) {
            // Spin-check PEB->BeingDebugged without sleeping so even a transient
            // BeingDebugged=1 exposure during requestTraceSyncBreak is caught!
            for (int spin = 0; spin < 2000; ++spin) {
                if (peb[2] != 0) {
                    InterlockedExchange(&st->sawBeingDebugged, 1);
                    return 91;
                }
                YieldProcessor();
            }
        }
        InterlockedIncrement(&st->iterations);
        Sleep(1);
    }
    return 0;
}

static int stealthAttachDebuggeeMain() {
    StealthAttachWatchdogState state{};
    HANDLE readyEv = OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, L"Local\\DsStealthAttachReady");
    HANDLE attachedEv = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\DsStealthAttachArmed");
    HANDLE finishEv = OpenEventW(SYNCHRONIZE, FALSE, L"Local\\DsStealthAttachFinish");

    HANDLE hiddenThread = CreateThread(nullptr, 0, stealthAttachHiddenWatchdogThread, &state, 0, nullptr);
    if (!hiddenThread) return 80;
    while (InterlockedCompareExchange(&state.iterations, 0, 0) < 2) Sleep(1);

    if (readyEv) SetEvent(readyEv);
    if (attachedEv) {
        if (WaitForSingleObject(attachedEv, 8000) != WAIT_OBJECT_0) {
            InterlockedExchange(&state.stop, 1);
            WaitForSingleObject(hiddenThread, 2000);
            CloseHandle(hiddenThread);
            return 81;
        }
    }

    // Attach has completed and session is Running: turn on continuous BeingDebugged==0
    // spin-checking in the hidden thread BEFORE the debugger wakes to plant a breakpoint!
    InterlockedExchange(&state.attachedPhase, 1);

    BOOL remoteDbg = TRUE;
    if (!CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDbg) || remoteDbg != FALSE) {
        InterlockedExchange(&state.stop, 1);
        WaitForSingleObject(hiddenThread, 2000);
        CloseHandle(hiddenThread);
        return 82; // ProcessDebugPort was not concealed on normal thread!
    }

    int acc = 0;
    for (int i = 0; i < 4000; ++i) {
        acc += stealthAttachSharedTarget(i);
        if (InterlockedCompareExchange(&state.sawBeingDebugged, 0, 0) != 0) {
            InterlockedExchange(&state.stop, 1);
            WaitForSingleObject(hiddenThread, 2000);
            CloseHandle(hiddenThread);
            return 83; // PEB->BeingDebugged was exposed during live breakpoint wake!
        }
        if (finishEv && WaitForSingleObject(finishEv, 0) == WAIT_OBJECT_0) break;
        Sleep(2);
    }

    InterlockedExchange(&state.stop, 1);
    WaitForSingleObject(hiddenThread, 2000);
    DWORD hiddenExit = 0;
    GetExitCodeThread(hiddenThread, &hiddenExit);
    CloseHandle(hiddenThread);
    if (readyEv) CloseHandle(readyEv);
    if (attachedEv) CloseHandle(attachedEv);
    if (finishEv) CloseHandle(finishEv);
    if (hiddenExit != 0 || state.sawBeingDebugged != 0) return 84;
    return acc == -999999 ? 1 : 0;
}

__declspec(noinline) static uint32_t virtualPatchProtectedGate(uint32_t seed) {
    volatile uint32_t sink = seed ^ 0xA5A5A5A5u;
    return sink == 0xFFFFFFFFu ? 99u : 0u;
}

static int virtualPatchBurstDebuggeeMain() {
    auto fnv1a16 = [](const void* ptr) -> uint64_t {
        uint64_t h = 14695981039346656037ULL;
        const auto* b = reinterpret_cast<const uint8_t*>(ptr);
        for (size_t i = 0; i < 16; ++i) {
            h ^= b[i];
            h *= 1099511628211ULL;
        }
        return h;
    };

    char hashEnv[32]{};
    if (GetEnvironmentVariableA("DS_X64_VPATCH_HASH", hashEnv, sizeof(hashEnv)) == 0)
        return 101;
    const uint64_t expectedHash = std::strtoull(hashEnv, nullptr, 16);

    const void* fnPtr = reinterpret_cast<const void*>(&virtualPatchProtectedGate);
    // 1. Verify 0 bytes modified in RAM BEFORE calling the DR-virtual-patched gate!
    if (fnv1a16(fnPtr) != expectedHash)
        return 102;

    // 2. Call gate: native code returns 0, DR0 VirtualPatchRule (`mov eax, 1; ret`) returns 1!
    const uint32_t res1 = virtualPatchProtectedGate(42u);
    const uint32_t res2 = virtualPatchProtectedGate(77u);
    if (res1 != 1u || res2 != 1u)
        return 103;

    // 3. Verify 0 bytes modified in RAM AFTER DR0 virtual patch fired twice!
    if (fnv1a16(fnPtr) != expectedHash)
        return 104;

    // 4. Hammer ntdll!NtQueryInformationProcess(ProcessTimes=4) 150 times in a tight loop
    //    to verify the syscall timing-benchmark burst guard auto-retires cleanly.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 105;
    using NtQipFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const auto ntQip = reinterpret_cast<NtQipFn>(GetProcAddress(ntdll, "NtQueryInformationProcess"));
    if (!ntQip) return 106;
    uint64_t timesBuf[4]{};
    for (int i = 0; i < 150; ++i) {
        ULONG retLen = 0;
        if (ntQip(GetCurrentProcess(), 4u /*ProcessTimes*/, timesBuf, sizeof(timesBuf), &retLen) < 0)
            return 107;
    }
    return 0;
}

static void mapAndUnmapSecondaryNtdllView() {
    wchar_t sysDir[MAX_PATH]{};
    const UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (!n || n >= MAX_PATH - 16) return;
    wchar_t path[MAX_PATH]{};
    swprintf_s(path, L"%s\\ntdll.dll", sysDir);
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return;
    HANDLE mapping = CreateFileMappingW(f, nullptr, PAGE_READONLY | SEC_IMAGE, 0, 0, nullptr);
    if (mapping) {
        void* view = MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0);
        if (view) {
            volatile uint16_t mz = *static_cast<const volatile uint16_t*>(view);
            (void)mz;
            UnmapViewOfFile(view);
        }
        CloseHandle(mapping);
    }
    CloseHandle(f);
}

static int directSyscallDebuggeeMain() {
    // 1. Perform 200,000 data reads from the exact same 4 KB page as `0F 05`.
    //    Under NX-only guarding (PAGE_READONLY), this causes 0 faults.
    volatile uint64_t checksum = 0;
    const volatile uint8_t* samePageData = kDirectSyscallProbePage + 64;
    for (int pass = 0; pass < 50; ++pass) {
        for (size_t i = 0; i < 4000; ++i) checksum += samePageData[i];
    }
    if (checksum == 0xFFFFFFFFFFFFFFFFULL) return 99;

    // 2. Resolve NtQueryInformationProcess SSN dynamically from local ntdll.dll.
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return 10;
    const auto* ntQip = reinterpret_cast<const uint8_t*>(
        GetProcAddress(ntdll, "NtQueryInformationProcess"));
    const auto ssn = ds::ParseX64NtdllSyscallNumber(ntQip, 32);
    if (!ssn) return 11;

    using DirectSyscallFn = LONG (*)(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t);
    const auto invoke = reinterpret_cast<DirectSyscallFn>(
        const_cast<uint8_t*>(kDirectSyscallProbePage));
    const uint64_t selfHandle = UINT64_MAX; // GetCurrentProcess()

    // 3. Verify byte-clean ntdll DR traps conceal:
    //    (a) CheckRemoteDebuggerPresent (via ntdll!NtQueryInformationProcess),
    //    (b) NtQueryObject(ObjectTypesInformation=3) "DebugObject" count == 0,
    //    (c) KiUserExceptionDispatcher SEH/VEH ContextRecord->Dr0..Dr3 == 0 AND
    //        NtContinue DR-wiping blocked so subsequent direct-syscall DRs STILL fire!
    BOOL remoteDebuggerPresent = TRUE;
    if (!CheckRemoteDebuggerPresent(GetCurrentProcess(), &remoteDebuggerPresent) ||
        remoteDebuggerPresent != FALSE)
        return 12;

    // Verify NtSetInformationThread(ThreadHideFromDebugger=17) is accepted without hiding the thread,
    // AND GetThreadContext(CONTEXT_DEBUG_REGISTERS) hides all DR0-DR7!
    using NtSetInfoThreadFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG);
    const auto ntSetThread = reinterpret_cast<NtSetInfoThreadFn>(
        GetProcAddress(ntdll, "NtSetInformationThread"));
    if (ntSetThread && ntSetThread(GetCurrentThread(), 17u, nullptr, 0) != 0)
        return 13;

    CONTEXT drCtx{};
    drCtx.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(GetCurrentThread(), &drCtx)) return 14;
    if (drCtx.Dr0 != 0 || drCtx.Dr1 != 0 || drCtx.Dr2 != 0 || drCtx.Dr3 != 0 ||
        drCtx.Dr6 != 0 || drCtx.Dr7 != 0)
        return 15;

    // Verify launch-time ProcessHeap debug-flag normalization when legacy NT heap is active.
    if (const auto* heapBytes = reinterpret_cast<const uint8_t*>(GetProcessHeap())) {
        uint32_t sig = 0, flags = 0, forceFlags = 0;
        std::memcpy(&sig, heapBytes + 0x10, 4);
        if (sig == 0xEEFFEEFFu) {
            std::memcpy(&flags, heapBytes + 0x70, 4);
            std::memcpy(&forceFlags, heapBytes + 0x74, 4);
            if ((flags & 0x40000060u) != 0 || (forceFlags & 0x40000060u) != 0)
                return 18;
        }
    }

    // Reproduce VMProtect's secondary SEC_IMAGE mapping of C:\Windows\System32\ntdll.dll
    // BEFORE running VEH (__ud2) and SEH (0xC0000005) hardware-breakpoint checks!
    mapAndUnmapSecondaryNtdllView();

    g_sehProbeRan = false;
    g_sehProbeDetectedDr = false;
    PVOID veh = AddVectoredExceptionHandler(1, &sehMaskProbeVeh);
    if (!veh) return 16;
    __ud2();
    RemoveVectoredExceptionHandler(veh);
    if (!g_sehProbeRan || g_sehProbeDetectedDr) return 17;
    if (!runSehAvMaskProbe()) return 19;

    // When all 4 ntdll DRs are armed (DS_X64_EXPECT_DBGOBJ_SCRUB=1), verify NtQueryObject
    // scrubs "DebugObject" TotalNumberOfObjects/Handles to 0!
    char expectObjBuf[8]{};
    if (GetEnvironmentVariableA("DS_X64_EXPECT_DBGOBJ_SCRUB", expectObjBuf, sizeof(expectObjBuf)) > 0 &&
        expectObjBuf[0] == '1') {
        using NtQueryObjectFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        const auto ntQueryObj = reinterpret_cast<NtQueryObjectFn>(
            GetProcAddress(ntdll, "NtQueryObject"));
        if (!ntQueryObj) return 60;
        std::vector<uint8_t> typesBuf(64 * 1024, 0);
        ULONG retBytes = 0;
        const LONG qst = ntQueryObj(nullptr, 3u /*ObjectTypesInformation*/,
                                    typesBuf.data(), static_cast<ULONG>(typesBuf.size()), &retBytes);
        if (qst < 0 || retBytes < 112) return 61;
        // Applying ScrubX64DebugObjectTypesBuffer again must still find the entry and confirm
        // its object/handle counts were ALREADY zeroed by the debugger's post-syscall filter!
        static const uint8_t kDbgObjUtf16[22] = {
            'D',0,'e',0,'b',0,'u',0,'g',0,'O',0,'b',0,'j',0,'e',0,'c',0,'t',0
        };
        uint32_t typeCount = 0;
        std::memcpy(&typeCount, typesBuf.data(), 4);
        size_t off = 8;
        bool foundCleanDebugObj = false;
        for (uint32_t i = 0; i < typeCount && i < 512 && off + 104 <= retBytes; ++i) {
            uint16_t len = 0, maxLen = 0;
            std::memcpy(&len, typesBuf.data() + off, 2);
            std::memcpy(&maxLen, typesBuf.data() + off + 2, 2);
            if (maxLen < len || off + 104 + maxLen > retBytes) break;
            if (len == sizeof(kDbgObjUtf16) &&
                std::memcmp(typesBuf.data() + off + 104, kDbgObjUtf16, sizeof(kDbgObjUtf16)) == 0) {
                uint32_t totalObjs = 1, totalHandles = 1;
                std::memcpy(&totalObjs, typesBuf.data() + off + 16, 4);
                std::memcpy(&totalHandles, typesBuf.data() + off + 20, 4);
                if (totalObjs != 0 || totalHandles != 0) return 62;
                foundCleanDebugObj = true;
                break;
            }
            off += 104 + ((static_cast<size_t>(maxLen) + 7u) & ~size_t{7u});
        }
        if (!foundCleanDebugObj) return 63;
    }

    DWORD expectedExplorerPid = 0;
    {
        DWORD mySession = 0;
        const bool haveSession = ProcessIdToSessionId(GetCurrentProcessId(), &mySession) != FALSE;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap != INVALID_HANDLE_VALUE) {
            PROCESSENTRY32W pe{};
            pe.dwSize = sizeof(pe);
            if (Process32FirstW(snap, &pe)) {
                do {
                    if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0 && pe.th32ProcessID != 0) {
                        DWORD candSession = 0;
                        if (!haveSession ||
                            (ProcessIdToSessionId(pe.th32ProcessID, &candSession) &&
                             candSession == mySession)) {
                            expectedExplorerPid = pe.th32ProcessID;
                            break;
                        }
                        if (!expectedExplorerPid) expectedExplorerPid = pe.th32ProcessID;
                    }
                } while (Process32NextW(snap, &pe));
            }
            CloseHandle(snap);
        }
    }

    // 4. Execute 6 rounds of direct-syscall debug queries + 1 pass-through query per round
    //    AFTER the VEH handler attempted to detect AND wipe DR0-DR3 via NtContinue!
    for (int round = 0; round < 6; ++round) {
        uint64_t debugPort = 0xDEADBEEFULL;
        ULONG retLen = 0;
        LONG st = invoke(*ssn, selfHandle, 7 /*ProcessDebugPort*/,
                         reinterpret_cast<uint64_t>(&debugPort), sizeof(debugPort),
                         reinterpret_cast<uint64_t>(&retLen));
        if (st != 0 || debugPort != 0 || retLen != sizeof(debugPort)) return 20 + round;

        uint64_t debugObj = 0xDEADBEEFULL;
        retLen = 0;
        st = invoke(*ssn, selfHandle, 30 /*ProcessDebugObjectHandle*/,
                    reinterpret_cast<uint64_t>(&debugObj), sizeof(debugObj),
                    reinterpret_cast<uint64_t>(&retLen));
        if (static_cast<uint32_t>(st) != 0xC0000353u || debugObj != 0) return 30 + round;

        uint32_t debugFlags = 0;
        retLen = 0;
        st = invoke(*ssn, selfHandle, 31 /*ProcessDebugFlags*/,
                    reinterpret_cast<uint64_t>(&debugFlags), sizeof(debugFlags),
                    reinterpret_cast<uint64_t>(&retLen));
        if (st != 0 || debugFlags != 1 || retLen != sizeof(debugFlags)) return 40 + round;

        struct BasicInfo { void* r1; void* peb; void* r2[2]; ULONG_PTR pid; ULONG_PTR parentPid; } pbi{};
        retLen = 0;
        st = invoke(*ssn, selfHandle, 0 /*ProcessBasicInformation*/,
                    reinterpret_cast<uint64_t>(&pbi), sizeof(pbi),
                    reinterpret_cast<uint64_t>(&retLen));
        if (st != 0 || pbi.pid != GetCurrentProcessId() || !pbi.peb) return 50 + round;
        if (expectedExplorerPid != 0 && expectedExplorerPid != GetCurrentProcessId() &&
            pbi.parentPid != expectedExplorerPid)
            return 70 + round;
    }
    return 0;
}

static void checkPebControlCompatibility(const char* self) {
    const int failuresBefore = g_fail;
    for (const bool recommended : {false, true}) {
        PROCESS_INFORMATION child{};
        HANDLE ready = nullptr;
        const bool spawned = spawnAttachFixture(self, child, ready);
        CHECK(spawned);
        if (!spawned) continue;
        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        AntiDebugPolicy policy;
        policy.normalizePeb = true;
        if (recommended) {
            policy.normalizeProcessHeap = true;
            policy.hideProcessDebugQueries = true;
            policy.hideKernelDebuggerQuery = true;
            policy.acceptThreadHideRequests = true;
            policy.neutralizeInvalidHandleClose = true;
            policy.maskDebugRegisters = true;
            policy.syntheticClock = true;
        }
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(policy, &error));
        const uint64_t request = debugger.requestAttach(child.dwProcessId);
        bool attached = false;
        for (unsigned elapsed = 0; request && elapsed < 4000; elapsed += 5) {
            const auto lifecycle = debugger.lifecycleSnapshot();
            if (lifecycle.requestId == request && lifecycle.completed) {
                attached = lifecycle.succeeded;
                break;
            }
            Sleep(5);
        }
        CHECK(attached);
        const bool initialPause = attached && waitPaused(debugger, 1500);
        if (!initialPause) std::printf("[diag] PEB controls recommended=%u missed initial stop: %s\n",
            recommended ? 1u : 0u, debugger.snapshot().lastEvent.c_str());
        CHECK(initialPause);
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        bool detachedRunning = false;
        if (initialPause) {
            CHECK(initial.lastEvent == "initial break");
            bool warned = false;
            for (const auto& warning : initial.antiDebug.warnings)
                warned |= warning.find("BeingDebugged") != std::string::npos &&
                          warning.find("left unchanged") != std::string::npos;
            CHECK(warned);
            using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
            const auto query = reinterpret_cast<QueryProcess>(
                GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
            struct BasicInfo { void* reserved1; void* peb; void* reserved2[2]; ULONG_PTR pid; void* reserved3; } info{};
            const bool located = query && query(child.hProcess, 0, &info, sizeof(info), nullptr) >= 0 && info.peb;
            CHECK(located);
            uint8_t debugged = 0;
            CHECK(located && ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                reinterpret_cast<uintptr_t>(info.peb) + 2, &debugged, 1) == 1 && debugged != 0);
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            CHECK(waitRunning(debugger, 1000));
            CHECK(debugger.pauseForSession(target));
            CHECK(waitPausedEvent(debugger, "paused", 2000));
            const auto paused = debugger.snapshot();
            CHECK(paused.lastEvent == "paused" && paused.activeTid && paused.regs.rip);
            CHECK(DebugTargetIdentityMatches(target, {paused.pid, paused.sessionGeneration}));
            PausedRegisterSnapshot registers;
            CHECK(ds::test::ReadRegistersFixture(debugger, target, paused.activeTid, registers, &error));
            CHECK(registers.regs.rip == paused.regs.rip);
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            CHECK(waitRunning(debugger, 1000));
            const uint64_t detachRequest = debugger.requestDetach(target);
            for (unsigned elapsed = 0; detachRequest && elapsed < 3000; elapsed += 5) {
                const auto lifecycle = debugger.lifecycleSnapshot();
                if (lifecycle.requestId == detachRequest && lifecycle.completed) {
                    detachedRunning = lifecycle.succeeded;
                    break;
                }
                Sleep(5);
            }
            CHECK(detachedRunning);
            if (detachedRunning) {
                CHECK(debugger.snapshot().state == DbgState::Detached);
                CHECK(WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT);
                CHECK(!debugger.snapshot().processExit.observed);
            }
        }
        // A failed baseline must not hang in Detach while its helper cannot
        // stop. Ending only this authored child supplies a real terminal event.
        CHECK(TerminateProcess(child.hProcess, 0) != FALSE);
        if (!detachedRunning && target.valid()) (void)debugger.detachForSession(target);
        CHECK(WaitForSingleObject(child.hProcess, 2000) == WAIT_OBJECT_0);
        CloseHandle(child.hProcess);
        CloseHandle(ready);
    }
    std::printf("[%s] PEB policy preserves initial attach, Continue/Pause, and running Detach\n",
        failuresBefore == g_fail ? "pass" : "fail");

    // Protector-grade concealment: RecommendedAntiDebugPolicy() clears PEB.BeingDebugged
    // to 0, arms a byte-clean hardware execute breakpoint for Launch-at-Entry (leaving
    // target code free of 0xCC), and preserves wake-mediated Pause + running Detach.
    const int concealBefore = g_fail;
    {
        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(RecommendedAntiDebugPolicy(), &error));
        DbgLaunchRequest req;
        req.executable = self;
        req.breakAtEntry = true;
        const uint64_t launchId = debugger.requestLaunch(req, &error);
        CHECK(launchId != 0);
        bool launched = false;
        for (unsigned elapsed = 0; launchId && elapsed < 8000; elapsed += 5) {
            const auto lc = debugger.lifecycleSnapshot();
            if (lc.requestId == launchId && lc.completed) {
                launched = lc.succeeded;
                break;
            }
            Sleep(5);
        }
        CHECK(launched);
        const bool stoppedAtEntry = launched && waitPausedEvent(debugger, "entry point", 8000);
        CHECK(stoppedAtEntry);
        if (stoppedAtEntry) {
            const auto entrySnap = debugger.snapshot();
            const DebugTargetIdentity target{entrySnap.pid, entrySnap.sessionGeneration};
            CHECK(entrySnap.hwBreakpoints.empty()); // internal entry DR slot is private & cleared on hit
            uint8_t rawEntryByte = 0xCC;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                                        entrySnap.regs.rip, &rawEntryByte, 1) == 1);
            CHECK(rawEntryByte != 0xCC); // byte-clean entry: no software INT3 planted

            HANDLE proc = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
            CHECK(proc != nullptr);
            if (proc) {
                using QueryProcess = LONG (NTAPI*)(HANDLE, ULONG, void*, ULONG, ULONG*);
                const auto query = reinterpret_cast<QueryProcess>(
                    GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
                struct BasicInfo { void* r1; void* peb; void* r2[2]; ULONG_PTR pid; void* r3; } info{};
                const bool located = query && query(proc, 0, &info, sizeof(info), nullptr) >= 0 && info.peb;
                CHECK(located);
                uint8_t beingDebugged = 1;
                CHECK(located && ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                    reinterpret_cast<uintptr_t>(info.peb) + 2, &beingDebugged, 1) == 1 && beingDebugged == 0);

                // Resume, wake-pause while PEB.BeingDebugged is 0, verify re-concealed, then detach.
                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                CHECK(waitRunning(debugger, 1500));
                CHECK(debugger.pauseForSession(target));
                CHECK(waitPausedEvent(debugger, "paused", 3000));
                beingDebugged = 1;
                CHECK(located && ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                    reinterpret_cast<uintptr_t>(info.peb) + 2, &beingDebugged, 1) == 1 && beingDebugged == 0);

                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                CHECK(waitRunning(debugger, 1500));
                const uint64_t detachId = debugger.requestDetach(target);
                bool detached = false;
                for (unsigned elapsed = 0; detachId && elapsed < 4000; elapsed += 5) {
                    const auto lc = debugger.lifecycleSnapshot();
                    if (lc.requestId == detachId && lc.completed) {
                        detached = lc.succeeded;
                        break;
                    }
                    Sleep(5);
                }
                CHECK(detached);
                TerminateProcess(proc, 0);
                WaitForSingleObject(proc, 2000);
                CloseHandle(proc);
            } else {
                debugger.detach();
            }
        } else {
            debugger.detach();
        }
    }
    std::printf("[%s] Recommended Hide Debugger conceals PEB.BeingDebugged, uses byte-clean HW entry BP, and preserves wake Pause/Detach\n",
        concealBefore == g_fail ? "pass" : "fail");

    // Live byte-clean direct-syscall (`0F 05`) NX-only + DR0-DR3 promotion check:
    // executes 200,000 same-page data reads (0 data faults) + 24 direct syscalls
    // (18 concealed debug queries + 6 pass-through queries) with 0 ntdll INT3 hooks.
    const int directBefore = g_fail;
    {
        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(RecommendedAntiDebugPolicy(), &error));
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", "G");
        DbgLaunchRequest req;
        req.executable = self;
        req.breakAtEntry = true;
        const uint64_t launchId = debugger.requestLaunch(req, &error);
        CHECK(launchId != 0);
        bool launched = false;
        for (unsigned elapsed = 0; launchId && elapsed < 8000; elapsed += 5) {
            const auto lc = debugger.lifecycleSnapshot();
            if (lc.requestId == launchId && lc.completed) {
                launched = lc.succeeded;
                break;
            }
            Sleep(5);
        }
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
        CHECK(launched);
        const bool stoppedAtEntry = launched && waitPausedEvent(debugger, "entry point", 8000);
        CHECK(stoppedAtEntry);
        if (stoppedAtEntry) {
            const auto entrySnap = debugger.snapshot();
            const DebugTargetIdentity target{entrySnap.pid, entrySnap.sessionGeneration};
            CHECK(entrySnap.antiDebug.ntdllHooksArmed == 0);
            CHECK(entrySnap.antiDebug.directSyscallPagesArmed >= 1);
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));

            bool exited = false;
            DbgSnapshot finalSnap;
            for (unsigned elapsed = 0; elapsed < 8000; elapsed += 10) {
                finalSnap = debugger.snapshot();
                if (finalSnap.state == DbgState::Terminated || finalSnap.processExit.observed) {
                    exited = true;
                    break;
                }
                if (finalSnap.state == DbgState::Paused &&
                    finalSnap.stopGeneration != entrySnap.stopGeneration) {
                    std::printf("[diag] direct-syscall child unexpectedly paused: %s at 0x%llX\n",
                                finalSnap.lastEvent.c_str(),
                                static_cast<unsigned long long>(finalSnap.regs.rip));
                    break;
                }
                Sleep(10);
            }
            CHECK(exited);
            if (exited) {
                if (finalSnap.processExit.code != 0)
                    std::printf("[diag] direct-syscall child exited with code %u\n",
                                finalSnap.processExit.code);
                CHECK(finalSnap.processExit.codeKnown && finalSnap.processExit.code == 0);
                const auto& ad = finalSnap.antiDebug;
                CHECK(ad.ntdllHooksArmed == 0);
                CHECK(ad.directSyscallPagesArmed >= 1);
                CHECK(ad.directSyscallDrPromotions >= 1);
                CHECK(ad.directSyscallDrHits >= 20);
                CHECK(ad.directSyscallPagesRetired >= 1);
                CHECK(ad.directSyscallsObserved >= 24);
                CHECK(ad.directSyscallsConcealed >= 18);
                CHECK(ad.directSyscallNxExecFaults <= 16);
                std::printf("  [diag] direct-syscall live stats: pages=%llu nxExecFaults=%llu nonSyscall=%llu drPromo=%llu drHits=%llu retired=%llu pruned=%llu observed=%llu concealed=%llu\n",
                            static_cast<unsigned long long>(ad.directSyscallPagesArmed),
                            static_cast<unsigned long long>(ad.directSyscallNxExecFaults),
                            static_cast<unsigned long long>(ad.directSyscallNonSyscallFaults),
                            static_cast<unsigned long long>(ad.directSyscallDrPromotions),
                            static_cast<unsigned long long>(ad.directSyscallDrHits),
                            static_cast<unsigned long long>(ad.directSyscallPagesRetired),
                            static_cast<unsigned long long>(ad.directSyscallPagesPruned),
                            static_cast<unsigned long long>(ad.directSyscallsObserved),
                            static_cast<unsigned long long>(ad.directSyscallsConcealed));
            }
        }
        debugger.detach();
    }
    std::printf("[%s] Byte-clean NX-only + DR0-DR3 direct-syscall guard conceals debug queries with 0 data faults and DR promotion\n",
        directBefore == g_fail ? "pass" : "fail");

    // Live pinned DR0-DR3 direct-syscall test (NX scan OFF): arms ONLY the exact
    // main-image RVA of `0F 05` on DR0-DR3 -> 0 NX pages touched, 0 NX faults,
    // 0 data faults, survives VirtualProtect, logs every observed/concealed syscall.
    const int pinnedBefore = g_fail;
    {
        HMODULE selfBase = GetModuleHandleW(nullptr);
        const uint64_t syscallRva = selfBase
            ? static_cast<uint64_t>(reinterpret_cast<uintptr_t>(kDirectSyscallProbePage + 30) -
                                    reinterpret_cast<uintptr_t>(selfBase))
            : 0;
        CHECK(syscallRva != 0);
        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        std::string error;
        AntiDebugPolicy pinnedPolicy = RecommendedAntiDebugPolicy();
        pinnedPolicy.interceptDirectSyscalls = false; // NX scanning OFF: pure DR0-DR3 pinned mode
        pinnedPolicy.pinnedDirectSyscallRvas = { syscallRva };
        CHECK(debugger.setAntiDebugPolicy(pinnedPolicy, &error));
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", "G");
        DbgLaunchRequest req;
        req.executable = self;
        req.breakAtEntry = true;
        const uint64_t launchId = debugger.requestLaunch(req, &error);
        CHECK(launchId != 0);
        bool launched = false;
        for (unsigned elapsed = 0; launchId && elapsed < 8000; elapsed += 5) {
            const auto lc = debugger.lifecycleSnapshot();
            if (lc.requestId == launchId && lc.completed) {
                launched = lc.succeeded;
                break;
            }
            Sleep(5);
        }
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
        CHECK(launched);
        const bool stoppedAtEntry = launched && waitPausedEvent(debugger, "entry point", 8000);
        CHECK(stoppedAtEntry);
        if (stoppedAtEntry) {
            const auto entrySnap = debugger.snapshot();
            const DebugTargetIdentity target{entrySnap.pid, entrySnap.sessionGeneration};
            CHECK(entrySnap.antiDebug.ntdllHooksArmed == 0);
            CHECK(entrySnap.antiDebug.directSyscallPinnedArmed == 1);
            CHECK(entrySnap.antiDebug.directSyscallPagesArmed == 0); // zero NX pages modified
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));

            bool exited = false;
            DbgSnapshot finalSnap;
            for (unsigned elapsed = 0; elapsed < 8000; elapsed += 10) {
                finalSnap = debugger.snapshot();
                if (finalSnap.state == DbgState::Terminated || finalSnap.processExit.observed) {
                    exited = true;
                    break;
                }
                if (finalSnap.state == DbgState::Paused &&
                    finalSnap.stopGeneration != entrySnap.stopGeneration) {
                    std::printf("[diag] pinned-DR child unexpectedly paused: %s at 0x%llX\n",
                                finalSnap.lastEvent.c_str(),
                                static_cast<unsigned long long>(finalSnap.regs.rip));
                    break;
                }
                Sleep(10);
            }
            CHECK(exited);
            if (exited) {
                if (finalSnap.processExit.code != 0) {
                    std::printf("[diag] pinned-DR child exited with code %u\n",
                                finalSnap.processExit.code);
                    for (const auto& ev : finalSnap.antiDebug.recentDirectSyscalls) {
                        std::printf("  [pinned-log] va=0x%llX %s cls=%u concealed=%d x%llu %s\n",
                                    static_cast<unsigned long long>(ev.va), ev.callName.c_str(),
                                    ev.infoClass, ev.concealed ? 1 : 0,
                                    static_cast<unsigned long long>(ev.count), ev.reason.c_str());
                    }
                }
                CHECK(finalSnap.processExit.codeKnown && finalSnap.processExit.code == 0);
                const auto& ad = finalSnap.antiDebug;
                CHECK(ad.ntdllHooksArmed == 0);
                CHECK(ad.directSyscallNtdllDrsArmed >= 3);
                CHECK(ad.directSyscallPinnedArmed == 1);
                CHECK(ad.directSyscallPagesArmed == 0);
                CHECK(ad.directSyscallNxExecFaults == 0);
                CHECK(ad.exceptionContextsMasked >= 1);
                CHECK(ad.directSyscallDrHits >= 26);
                CHECK(ad.directSyscallsObserved >= 26);
                CHECK(ad.directSyscallsConcealed >= 21);
                CHECK(ad.recentDirectSyscalls.size() >= 6);
                std::printf("  [diag] pinned-DR live stats: ntdllDr=%llu pinned=%llu nxPages=%llu nxFaults=%llu drHits=%llu observed=%llu concealed=%llu logEntries=%zu\n",
                            static_cast<unsigned long long>(ad.directSyscallNtdllDrsArmed),
                            static_cast<unsigned long long>(ad.directSyscallPinnedArmed),
                            static_cast<unsigned long long>(ad.directSyscallPagesArmed),
                            static_cast<unsigned long long>(ad.directSyscallNxExecFaults),
                            static_cast<unsigned long long>(ad.directSyscallDrHits),
                            static_cast<unsigned long long>(ad.directSyscallsObserved),
                            static_cast<unsigned long long>(ad.directSyscallsConcealed),
                            ad.recentDirectSyscalls.size());
            }
        }
        debugger.detach();
    }
    std::printf("[%s] Pinned DR0-DR3 direct-syscall mode conceals debug queries with 0 NX pages, 0 page faults, and live syscall log\n",
        pinnedBefore == g_fail ? "pass" : "fail");

    // Live Hide & Run (`runFreely = true`) full 4-slot ntdll DR + DebugObject scrub +
    // launch ProcessHeap normalization + secondary ntdll SEC_IMAGE immunity check.
    const int hideRunBefore = g_fail;
    {
        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(RecommendedAntiDebugPolicy(), &error));
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", "G");
        SetEnvironmentVariableA("DS_X64_EXPECT_DBGOBJ_SCRUB", "1");
        DbgLaunchRequest req;
        req.executable = self;
        req.breakAtEntry = false;
        req.runFreely = true;
        const uint64_t launchId = debugger.requestLaunch(req, &error);
        CHECK(launchId != 0);
        bool launched = false;
        for (unsigned elapsed = 0; launchId && elapsed < 8000; elapsed += 5) {
            const auto lc = debugger.lifecycleSnapshot();
            if (lc.requestId == launchId && lc.completed) {
                launched = lc.succeeded;
                break;
            }
            Sleep(5);
        }
        SetEnvironmentVariableA("DS_X64_EXPECT_DBGOBJ_SCRUB", nullptr);
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
        CHECK(launched);
        if (launched) {
            bool exited = false;
            DbgSnapshot finalSnap;
            for (unsigned elapsed = 0; elapsed < 8000; elapsed += 10) {
                finalSnap = debugger.snapshot();
                if (finalSnap.state == DbgState::Terminated || finalSnap.processExit.observed) {
                    exited = true;
                    break;
                }
                if (finalSnap.state == DbgState::Paused) {
                    std::printf("[diag] Hide & Run child unexpectedly paused: %s at 0x%llX\n",
                                finalSnap.lastEvent.c_str(),
                                static_cast<unsigned long long>(finalSnap.regs.rip));
                    break;
                }
                Sleep(10);
            }
            CHECK(exited);
            if (exited) {
                if (finalSnap.processExit.code != 0) {
                    std::printf("[diag] Hide & Run child exited with code %u\n",
                                finalSnap.processExit.code);
                    for (const auto& ev : finalSnap.antiDebug.recentDirectSyscalls) {
                        std::printf("  [hiderun-log] va=0x%llX %s cls=%u concealed=%d x%llu %s\n",
                                    static_cast<unsigned long long>(ev.va), ev.callName.c_str(),
                                    ev.infoClass, ev.concealed ? 1 : 0,
                                    static_cast<unsigned long long>(ev.count), ev.reason.c_str());
                    }
                }
                CHECK(finalSnap.processExit.codeKnown && finalSnap.processExit.code == 0);
                const auto& ad = finalSnap.antiDebug;
                CHECK(ad.ntdllHooksArmed == 0);
                CHECK(ad.directSyscallNtdllDrsArmed == 4);
                CHECK(ad.exceptionContextsMasked >= 2);
                CHECK(ad.debugObjectQueriesScrubbed >= 1);
                bool heapInventoryWarning = false;
                for (const auto& w : ad.warnings)
                    heapInventoryWarning |= w.find("OS heap inventory") != std::string::npos;
                CHECK(!heapInventoryWarning);
            }
        }
        debugger.detach();
    }
    std::printf("[%s] Hide & Run free-run launch arms all 4 ntdll DRs, scrubs DebugObject, masks VEH+SEH DRs across secondary ntdll views, and conceals parent PID\n",
        hideRunBefore == g_fail ? "pass" : "fail");

    // Live Hide & Attach (`requestAttach(..., runFreely=true)`) on an aggressive target
    // with a pre-existing ThreadHideFromDebugger watchdog thread + continuous PEB->BeingDebugged
    // spin check + live user Hardware Execute BP arming/hit/removal while Running.
    const int hideAttachBefore = g_fail;
    {
        HANDLE readyEv = CreateEventW(nullptr, TRUE, FALSE, L"Local\\DsStealthAttachReady");
        HANDLE attachedEv = CreateEventW(nullptr, TRUE, FALSE, L"Local\\DsStealthAttachArmed");
        HANDLE finishEv = CreateEventW(nullptr, TRUE, FALSE, L"Local\\DsStealthAttachFinish");
        CHECK(readyEv && attachedEv && finishEv);

        SetEnvironmentVariableA("DS_X64_DEBUGGEE", "H");
        STARTUPINFOA si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        std::string cmd = std::string("\"") + self + "\"";
        std::vector<char> mutableCmd(cmd.begin(), cmd.end());
        mutableCmd.push_back('\0');
        const BOOL spawned = CreateProcessA(self, mutableCmd.data(), nullptr, nullptr, FALSE,
                                            CREATE_NEW_CONSOLE, nullptr, nullptr, &si, &pi);
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
        CHECK(spawned != FALSE);

        if (spawned) {
            CHECK(WaitForSingleObject(readyEv, 5000) == WAIT_OBJECT_0);
            auto debuggerOwner = std::make_unique<Debugger>();
            Debugger& debugger = *debuggerOwner;
            std::string error;
            CHECK(debugger.setAntiDebugPolicy(RecommendedAntiDebugPolicy(), &error));

            const uint64_t attachId = debugger.requestAttach(pi.dwProcessId, 0, /*runFreely=*/true);
            CHECK(attachId != 0);
            bool attachedOk = false;
            for (unsigned elapsed = 0; attachId && elapsed < 8000; elapsed += 5) {
                const auto lc = debugger.lifecycleSnapshot();
                if (lc.requestId == attachId && lc.completed) {
                    attachedOk = lc.succeeded;
                    break;
                }
                Sleep(5);
            }
            CHECK(attachedOk);

            // Wait until Hide & Attach settles into free-running state (no stall at initial break).
            bool runningObserved = false;
            DbgSnapshot runSnap;
            for (unsigned elapsed = 0; attachedOk && elapsed < 4000; elapsed += 5) {
                runSnap = debugger.snapshot();
                if (runSnap.state == DbgState::Running && runSnap.modules.size() >= 2) {
                    runningObserved = true;
                    break;
                }
                Sleep(5);
            }
            CHECK(runningObserved);

            // Signal child to run CheckRemoteDebuggerPresent AND start continuous BeingDebugged==0 spin-check.
            SetEvent(attachedEv);
            Sleep(30); // let CheckRemoteDebuggerPresent execute and spin-check warm up

            // Resolve stealthAttachSharedTarget VA in child (same binary image layout + ASLR base).
            const uint64_t localBase = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
            const uint64_t fnRva = reinterpret_cast<uint64_t>(&stealthAttachSharedTarget) - localBase;
            uint64_t childBase = 0, childSize = 0;
            uint64_t childGen = 0;
            runSnap = debugger.snapshot();
            for (const auto& m : runSnap.modules) {
                if (m.path.find("x64_debug_test") != std::string::npos || childBase == 0) {
                    childBase = m.base;
                    childSize = m.size;
                    childGen = m.loadGeneration;
                    if (m.path.find("x64_debug_test") != std::string::npos) break;
                }
            }
            CHECK(childBase != 0 && childSize != 0);
            const uint64_t targetFnVa = childBase + fnRva;

            // Submit a user Hardware Execute Breakpoint WHILE RUNNING (evicts 1 ntdll DR slot,
            // wakes via x64 DbgBreakPoint redirection with 0 BeingDebugged=1 exposure, and skips
            // DR7 on the child's ThreadHideFromDebugger thread!).
            DebugHardwareBreakpointRequest hwCreate{};
            hwCreate.session = { { runSnap.pid, runSnap.sessionGeneration }, runSnap.controlEpoch };
            hwCreate.is32 = false;
            hwCreate.edit = DebugHardwareBreakpointCreate{
                DebugHardwareBreakpointSpec{
                    RuntimeVA{ targetFnVa },
                    DebugBreakpointModule{ RuntimeVA{ childBase }, childSize, childGen },
                    HwKind::Execute,
                    1
                }
            };
            const auto hwAdm = debugger.submit(DebugCommand{ hwCreate });
            CHECK(static_cast<bool>(hwAdm));

            const bool hitHwBp = hwAdm && waitPausedEvent(debugger, "hw breakpoint", 6000);
            CHECK(hitHwBp);
            if (hitHwBp) {
                const auto pausedSnap = debugger.snapshot();
                CHECK(pausedSnap.regs.rip == targetFnVa);
                CHECK(!pausedSnap.hwBreakpoints.empty());

                // Remove the user HW BP (refilling the ntdll syscall DR slot) and Continue!
                const auto& installedHw = pausedSnap.hwBreakpoints.front();
                DebugHardwareBreakpointRequest hwRemove{};
                hwRemove.session = { { pausedSnap.pid, pausedSnap.sessionGeneration }, pausedSnap.controlEpoch };
                hwRemove.heldStop = pausedSnap.heldStopIdentity();
                hwRemove.is32 = false;
                hwRemove.edit = DebugHardwareBreakpointRemove{ installedHw.id, installedHw.configurationRevision };
                const auto remAdm = debugger.submit(DebugCommand{ hwRemove });
                CHECK(static_cast<bool>(remAdm));
                for (unsigned w = 0; remAdm && w < 2000; w += 5) {
                    if (debugger.observe(remAdm.id).terminal()) break;
                    Sleep(5);
                }
                const auto remReceipt = debugger.observe(remAdm.id);
                if (remReceipt.outcome != DebugCommandOutcome::Succeeded) {
                    std::printf("  [diag] hwRemove receipt: phase=%u outcome=%u error=%s\n",
                                static_cast<unsigned>(remReceipt.phase),
                                static_cast<unsigned>(remReceipt.outcome),
                                DebugCommandErrorText(remReceipt.error));
                }
                CHECK(remReceipt.outcome == DebugCommandOutcome::Succeeded);

                const DebugTargetIdentity target{ pausedSnap.pid, pausedSnap.sessionGeneration };
                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            }

            SetEvent(finishEv);
            CHECK(WaitForSingleObject(pi.hProcess, 6000) == WAIT_OBJECT_0);
            DWORD exitCode = 999;
            CHECK(GetExitCodeProcess(pi.hProcess, &exitCode) != FALSE);
            if (exitCode != 0) {
                std::printf("  [diag] Hide & Attach child exited with code 0x%X (%u)\n", exitCode, exitCode);
            }
            CHECK(exitCode == 0);

            // Give debugger event loop a moment to observe EXIT_PROCESS.
            for (unsigned w = 0; w < 1000; w += 10) {
                if (debugger.snapshot().state == DbgState::Terminated) break;
                Sleep(10);
            }
            const auto endSnap = debugger.snapshot();
            CHECK(endSnap.antiDebug.queryCallsConcealed >= 1);
            CHECK(endSnap.antiDebug.directSyscallNtdllDrsArmed == 4);

            debugger.detach();
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        if (readyEv) CloseHandle(readyEv);
        if (attachedEv) CloseHandle(attachedEv);
        if (finishEv) CloseHandle(finishEv);
    }
    std::printf("[%s] Hide & Attach free-run + ThreadHideFromDebugger thread + zero-exposure wake + live HW BP arm/hit/remove\n",
        hideAttachBefore == g_fail ? "pass" : "fail");

    // Live Zero-Byte Hardware DR Virtual Patching + Syscall Timing-Benchmark Burst Auto-Retire.
    const int vpatchBefore = g_fail;
    {
        auto fnv1a16 = [](const void* ptr) -> uint64_t {
            uint64_t h = 14695981039346656037ULL;
            const auto* b = reinterpret_cast<const uint8_t*>(ptr);
            for (size_t i = 0; i < 16; ++i) {
                h ^= b[i];
                h *= 1099511628211ULL;
            }
            return h;
        };

        const uint64_t localBase = reinterpret_cast<uint64_t>(GetModuleHandleW(nullptr));
        const void* fnPtr = reinterpret_cast<const void*>(&virtualPatchProtectedGate);
        const uint64_t fnRva = reinterpret_cast<uint64_t>(fnPtr) - localBase;
        const uint64_t expectedHash = fnv1a16(fnPtr);

        uint8_t orig6[6]{};
        std::memcpy(orig6, fnPtr, sizeof(orig6));
        const uint8_t patchMov1Ret[6] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };
        VirtualPatchRule rule;
        std::string compileReason;
        CHECK(CompileVirtualPatchRule(static_cast<uint32_t>(fnRva), orig6, patchMov1Ret, true, rule, &compileReason));

        char hashBuf[32]{};
        std::snprintf(hashBuf, sizeof(hashBuf), "%llX", static_cast<unsigned long long>(expectedHash));
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", "I");
        SetEnvironmentVariableA("DS_X64_VPATCH_HASH", hashBuf);

        auto debuggerOwner = std::make_unique<Debugger>();
        Debugger& debugger = *debuggerOwner;
        AntiDebugPolicy pol = RecommendedAntiDebugPolicy();
        pol.virtualPatchRules.push_back(rule);
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(pol, &error));

        DbgLaunchRequest req;
        req.executable = self;
        req.breakAtEntry = false;
        req.runFreely = true;
        const uint64_t launchId = debugger.requestLaunch(req, &error);
        CHECK(launchId != 0);
        bool launched = false;
        for (unsigned elapsed = 0; launchId && elapsed < 8000; elapsed += 5) {
            const auto lc = debugger.lifecycleSnapshot();
            if (lc.requestId == launchId && lc.completed) {
                launched = lc.succeeded;
                break;
            }
            Sleep(5);
        }
        SetEnvironmentVariableA("DS_X64_VPATCH_HASH", nullptr);
        SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
        CHECK(launched);
        if (launched) {
            bool exited = false;
            DbgSnapshot finalSnap;
            for (unsigned elapsed = 0; elapsed < 8000; elapsed += 10) {
                finalSnap = debugger.snapshot();
                if (finalSnap.state == DbgState::Terminated || finalSnap.processExit.observed) {
                    exited = true;
                    break;
                }
                if (finalSnap.state == DbgState::Paused) {
                    std::printf("[diag] vpatch+burst child unexpectedly paused: %s at 0x%llX\n",
                                finalSnap.lastEvent.c_str(),
                                static_cast<unsigned long long>(finalSnap.regs.rip));
                    break;
                }
                Sleep(10);
            }
            CHECK(exited);
            if (exited) {
                if (finalSnap.processExit.code != 0) {
                    std::printf("[diag] vpatch+burst child exited with code %u\n",
                                finalSnap.processExit.code);
                }
                CHECK(finalSnap.processExit.codeKnown && finalSnap.processExit.code == 0);
                CHECK(finalSnap.antiDebug.virtualPatchesArmed == 1);
                CHECK(finalSnap.antiDebug.virtualPatchHits >= 1);
                bool sawBurstRetire = false;
                for (const auto& w : finalSnap.antiDebug.warnings) {
                    if (w.find("auto-retired ntdll syscall DR trap") != std::string::npos)
                        sawBurstRetire = true;
                }
                CHECK(sawBurstRetire);
            }
        }
        debugger.detach();
    }
    std::printf("[%s] Zero-Byte Hardware DR Virtual Patching (pristine RAM CRC) + Syscall timing-benchmark burst auto-retire\n",
        vpatchBefore == g_fail ? "pass" : "fail");
}
