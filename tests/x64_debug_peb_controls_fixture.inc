static void checkPebControlCompatibility(const char* self) {
    const int failuresBefore = g_fail;
    for (const bool recommended : {false, true}) {
        PROCESS_INFORMATION child{};
        HANDLE ready = nullptr;
        const bool spawned = spawnAttachFixture(self, child, ready);
        CHECK(spawned);
        if (!spawned) continue;
        Debugger debugger;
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
}
