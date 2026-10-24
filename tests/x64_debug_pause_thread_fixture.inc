// The initial thread may legitimately retire while application workers remain.
// Pause must display one of those workers, not the injected break helper, and
// retain a later explicit thread selection across Continue/Pause.
static volatile LONG g_pauseWorkerIds[2] = {};
static volatile LONG g_pauseWorkerProgress[2] = {};
static volatile LONG g_pauseMainCanExit = 0;

static DWORD WINAPI pauseSelectionWorker(void* parameter) {
    const size_t index = reinterpret_cast<uintptr_t>(parameter);
    InterlockedExchange(&g_pauseWorkerIds[index], static_cast<LONG>(GetCurrentThreadId()));
    // Keep the observed thread in authored user instructions. TF applied while
    // a native syscall is returning can legitimately report the same RIP first.
    for (;;) {
        InterlockedIncrement(&g_pauseWorkerProgress[index]);
    }
}

static DWORD WINAPI pauseSelectionWatchdog(void*) {
    Sleep(30000);
    ExitProcess(0); // bounded owned-child fallback even if the controller fails
    return 0;
}

static int pauseSelectionDebuggeeMain() {
    for (uintptr_t index = 0; index != 2; ++index) {
        HANDLE worker = CreateThread(nullptr, 0, pauseSelectionWorker,
            reinterpret_cast<void*>(index), 0, nullptr);
        if (!worker) return 30;
        CloseHandle(worker);
    }
    HANDLE watchdog = CreateThread(nullptr, 0, pauseSelectionWatchdog, nullptr, 0, nullptr);
    if (!watchdog) return 31;
    CloseHandle(watchdog);
    while (!InterlockedCompareExchange(&g_pauseMainCanExit, 0, 0)) Sleep(1);
    ExitThread(0); // intentional: the process remains alive on its worker threads
    return 0;
}

static void checkPauseThreadSelection(const char* self) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    std::string error;
    const bool launched = launchSelf(debugger, self, error, "F", false, false);
    CHECK(launched);
    if (!launched) return;
    const bool initialPause = waitPaused(debugger, 3000);
    CHECK(initialPause);
    const auto initial = debugger.snapshot();
    const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
    HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
    // The fixture owns its job separately: product contained launches deliberately
    // end the job on Detach, while this regression must observe live continuation.
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // A debug-event process handle need not grant PROCESS_SET_QUOTA.
    // This additional handle addresses only the exact live child held above.
    HANDLE jobProcess = process && WaitForSingleObject(process, 0) == WAIT_TIMEOUT
        ? OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE, target.pid) : nullptr;
    const bool contained = process && job && jobProcess &&
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) &&
        AssignProcessToJobObject(job, jobProcess);
    if (!contained) std::printf("[diag] authored job assignment error=%lu\n", GetLastError());
    CHECK(contained);
    if (jobProcess) CloseHandle(jobProcess);
    HANDLE mainThread = initialPause ? OpenThread(SYNCHRONIZE, FALSE, initial.activeTid) : nullptr;
    CHECK(process && mainThread);
    const uint64_t idsAddress = remoteAddress(initial,
        const_cast<const LONG*>(&g_pauseWorkerIds[0]));
    const uint64_t progressAddress = remoteAddress(initial,
        const_cast<const LONG*>(&g_pauseWorkerProgress[0]));
    const uint64_t exitFlagAddress = remoteAddress(initial,
        const_cast<const LONG*>(&g_pauseMainCanExit));
    CHECK(idsAddress && progressAddress && exitFlagAddress);
    LONG workerIds[2]{};
    bool retired = false;
    if (initialPause && contained && mainThread && idsAddress && progressAddress && exitFlagAddress) {
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        bool workersReady = false;
        for (unsigned elapsed = 0; elapsed < 3000; elapsed += 5) {
            const bool idsRead = ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                idsAddress, workerIds, sizeof(workerIds)) == sizeof(workerIds);
            workersReady = idsRead && workerIds[0] && workerIds[1] &&
                WaitForSingleObject(mainThread, 0) == WAIT_TIMEOUT;
            if (workersReady) break;
            Sleep(5);
        }
        CHECK(workersReady);
        if (workersReady) {
            // Explicitly retain a known worker before retiring main. This does
            // not assume Windows assigns increasing TIDs or that the watchdog
            // (a legitimate application peer) sorts after the workers.
            CHECK(debugger.pauseForSession(target));
            CHECK(waitPausedEvent(debugger, "paused", 2000));
            CHECK(ds::test::SelectThreadFixture(debugger, target, static_cast<DWORD>(workerIds[0])));
            const LONG allowExit = 1;
            CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                exitFlagAddress, &allowExit, sizeof(allowExit)) == sizeof(allowExit));
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        }
        for (unsigned elapsed = 0; workersReady && elapsed < 3000; elapsed += 5) {
            retired =
                WaitForSingleObject(mainThread, 0) == WAIT_OBJECT_0 &&
                debugger.snapshot().state == DbgState::Running;
            if (retired) break;
            Sleep(5);
        }
        CHECK(retired);
        if (retired) {
            CHECK(debugger.pauseForSession(target));
            CHECK(waitPausedEvent(debugger, "paused", 2000));
            const auto paused = debugger.snapshot();
            const bool workerSelected = paused.activeTid == static_cast<DWORD>(workerIds[0]);
            if (!workerSelected)
                std::printf("[diag] Pause after main exit selected TID %u; real workers %ld/%ld; event=%s\n",
                    paused.activeTid, workerIds[0], workerIds[1], paused.lastEvent.c_str());
            CHECK(workerSelected);
            CHECK(paused.activeTid != initial.activeTid);
            CHECK(DebugTargetIdentityMatches(target, {paused.pid, paused.sessionGeneration}));
            PausedRegisterSnapshot registers;
            CHECK(ds::test::ReadRegistersFixture(debugger, target, paused.activeTid, registers, &error));
            CHECK(registers.regs.rip == paused.regs.rip && registers.regs.rip != 0);
            if (workerSelected) {
                CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepInto, target));
                bool stepped = false;
                for (unsigned elapsed = 0; elapsed < 2000; elapsed += 5) {
                    const auto current = debugger.snapshot();
                    stepped = current.state == DbgState::Paused &&
                        current.lastEvent == "step" && current.activeTid == paused.activeTid &&
                        current.regs.rip != paused.regs.rip;
                    if (stepped) break;
                    Sleep(5);
                }
                if (!stepped) {
                    const auto current = debugger.snapshot();
                    std::printf("[diag] worker step state=%u tid=%u expected=%u rip=0x%llX previous=0x%llX event=%s\n",
                        static_cast<unsigned>(current.state), current.activeTid, paused.activeTid,
                        static_cast<unsigned long long>(current.regs.rip),
                        static_cast<unsigned long long>(paused.regs.rip), current.lastEvent.c_str());
                }
                CHECK(stepped);
                CHECK(ds::test::ReadRegistersFixture(debugger, target, paused.activeTid, registers, &error));
                CHECK(registers.regs.rip == debugger.snapshot().regs.rip);
            }

            // Select the other actual worker; Continue and Pause must keep that
            // choice while the same retained thread/context remains usable.
            const DWORD other = static_cast<DWORD>(
                paused.activeTid == static_cast<DWORD>(workerIds[0]) ? workerIds[1] : workerIds[0]);
            CHECK(ds::test::SelectThreadFixture(debugger, target, other));
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            CHECK(waitRunning(debugger, 1000));
            CHECK(debugger.pauseForSession(target));
            CHECK(waitPausedEvent(debugger, "paused", 2000));
            const auto selected = debugger.snapshot();
            CHECK(selected.activeTid == other);
            CHECK(ds::test::ReadRegistersFixture(debugger, target, other, registers, &error));
            CHECK(registers.regs.rip == selected.regs.rip && registers.regs.rip != 0);
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            CHECK(waitRunning(debugger, 1000));
            CHECK(debugger.detachForSession(target));
            CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT);

            LONG before[2]{}, after[2]{};
            SIZE_T got = 0;
            CHECK(ReadProcessMemory(process, reinterpret_cast<void*>(progressAddress),
                before, sizeof(before), &got) && got == sizeof(before));
            bool progressed = false;
            for (unsigned elapsed = 0; elapsed < 1000; elapsed += 5) {
                got = 0;
                progressed = ReadProcessMemory(process, reinterpret_cast<void*>(progressAddress),
                    after, sizeof(after), &got) && got == sizeof(after) &&
                    after[0] != before[0] && after[1] != before[1];
                if (progressed) break;
                Sleep(5);
            }
            CHECK(progressed); // live Detach leaves both authored workers running
        }
    }
    if (process) TerminateProcess(process, 0);
    if (debugger.snapshot().state != DbgState::Detached) (void)debugger.detachForSession(target);
    if (process) { CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0); CloseHandle(process); }
    if (mainThread) CloseHandle(mainThread);
    if (job) CloseHandle(job);
    std::printf("[%s] Pause selects surviving workers, preserves selection, and steps/detaches normally\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
