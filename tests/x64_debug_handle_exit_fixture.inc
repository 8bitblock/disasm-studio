static void checkHandleConfirmedExit(const char* self) {
    const int failuresBefore = g_fail;
    // Failure to retain a process handle must release the held startup event
    // without publishing a borrowed alias or harming the authored live child.
    for (const uint8_t kind : {1u, 2u, 3u}) {
        PROCESS_INFORMATION child{};
        HANDLE ready = nullptr;
        const bool spawned = spawnAttachFixture(self, child, ready);
        CHECK(spawned);
        if (spawned) {
            Debugger failed;
            debugger_detail::LifecycleTestAccess::failDebugHandleDuplication(failed, kind);
            const uint64_t request = failed.requestAttach(child.dwProcessId);
            DbgLifecycleSnapshot lifecycle;
            for (unsigned elapsed = 0; request && elapsed < 3000; elapsed += 5) {
                lifecycle = failed.lifecycleSnapshot();
                if (lifecycle.requestId == request && lifecycle.completed) break;
                Sleep(5);
            }
            CHECK(lifecycle.completed);
            if (kind != 3) {
                CHECK(!lifecycle.succeeded);
                CHECK(lifecycle.error.find(kind == 1 ? "Retaining the debugger process handle"
                    : "Retaining the debugger initial thread handle") != std::string::npos);
            } else {
                CHECK(waitTerminated(failed, 3000));
                CHECK(failed.snapshot().mutationError.find("Retaining the debugger thread handle") != std::string::npos);
            }
            CHECK(failed.snapshot().state == DbgState::Detached);
            CHECK(WaitForSingleObject(child.hProcess, 0) == WAIT_TIMEOUT);
            CHECK(TerminateProcess(child.hProcess, 0));
            CHECK(WaitForSingleObject(child.hProcess, 2000) == WAIT_OBJECT_0);
            CloseHandle(child.hProcess);
            CloseHandle(ready);
        }
    }
    for (const uint32_t code : {0u, static_cast<uint32_t>(STILL_ACTIVE), 0xDEADC0DEu}) {
        Debugger debugger;
        debugger_detail::LifecycleTestAccess::omitNextExitEvent(debugger);
        char value[32]{};
        std::snprintf(value, sizeof(value), "%X", code);
        SetEnvironmentVariableA("DS_X64_EXIT_VALUE", value);
        std::string error;
        const bool launched = launchSelf(debugger, self, error, "D", true, true);
        SetEnvironmentVariableA("DS_X64_EXIT_VALUE", nullptr);
        CHECK(launched);
        if (!launched) continue;
        CHECK(waitPaused(debugger, 4000));
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        const bool signaled = process && WaitForSingleObject(process, 4000) == WAIT_OBJECT_0;
        CHECK(signaled);
        const bool ended = waitTerminated(debugger, 2000);
        if (!ended) std::printf("[diag] signaled child exit=0x%08X retained state=%u event=%s\n",
            code, static_cast<unsigned>(debugger.snapshot().state), debugger.snapshot().lastEvent.c_str());
        CHECK(ended);
        auto checkEvidence = [&](const DbgSnapshot& snapshot, DbgState expectedState) {
            CHECK(snapshot.state == expectedState);
            CHECK(snapshot.processExit.observed && snapshot.processExit.codeKnown);
            CHECK(snapshot.processExit.source == DebugProcessExitSource::ProcessHandle);
            CHECK(DebugTargetIdentityMatches(snapshot.processExit.target, target));
            CHECK(snapshot.processExit.eventTid == 0 && snapshot.processExit.code == code);
            CHECK(snapshot.lastEvent.find("confirmed by process handle") != std::string::npos);
            CHECK(snapshot.lastEvent.find("no exit debug event observed") != std::string::npos);
        };
        if (ended) checkEvidence(debugger.snapshot(), DbgState::Terminated);
        if (!signaled && process) TerminateProcess(process, 1);
        CHECK(debugger.detachForSession(target));
        if (ended) checkEvidence(debugger.snapshot(), DbgState::Detached);
        if (process) {
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            DWORD actual = 0;
            CHECK(GetExitCodeProcess(process, &actual) && actual == code);
            CloseHandle(process);
        }
    }

    // Several event-pump timeouts on a live exact process grant no exit evidence.
    Debugger debugger;
    SetEnvironmentVariableA("DS_X64_EXIT_VALUE", "hold");
    std::string error;
    const bool launched = launchSelf(debugger, self, error, "D", true, false);
    SetEnvironmentVariableA("DS_X64_EXIT_VALUE", nullptr);
    CHECK(launched);
    if (launched) {
        CHECK(waitPaused(debugger, 4000));
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        CHECK(waitRunning(debugger, 1000));
        Sleep(350);
        const auto running = debugger.snapshot();
        CHECK(running.state == DbgState::Running);
        CHECK(!running.processExit.observed && !running.processExit.codeKnown &&
              running.processExit.source == DebugProcessExitSource::None);
        CHECK(process && WaitForSingleObject(process, 0) == WAIT_TIMEOUT);
        CHECK(debugger.detachForSession(target));
        CHECK(!debugger.snapshot().processExit.observed);
        if (process) {
            CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT);
            CHECK(TerminateProcess(process, 0));
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            CloseHandle(process);
        }
    }
    std::printf("[%s] exact signaled-process exit evidence without a delivered exit event\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
