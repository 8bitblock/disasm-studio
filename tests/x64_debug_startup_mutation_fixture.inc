// A public queued breakpoint can wake a Running launch while its first loader
// event is already held. Inspect entry readiness before that event is released,
// rather than relying on which Windows thread gets scheduled next.
#pragma optimize("", off)
__declspec(noinline) static LONG startupMutationUnusedTarget(LONG value) {
    return value ^ 0x31a7bc42;
}
#pragma optimize("", on)

static void checkStartupMutationEntry(const char* self) {
    const int failuresBefore = g_fail;
    const auto* image = reinterpret_cast<const uint8_t*>(GetModuleHandleW(nullptr));
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(image);
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(image + dos->e_lfanew);
    const auto* entryLocal = image + nt->OptionalHeader.AddressOfEntryPoint;
    const auto* unusedLocal = reinterpret_cast<const uint8_t*>(&startupMutationUnusedTarget);
    CHECK(*entryLocal != 0xcc && *unusedLocal != 0xcc);
    for (const bool queueMutation : {false, true}) {
        HANDLE before = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE route = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE prepared = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE resume = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        char readyName[128]{};
        std::snprintf(readyName, sizeof(readyName), "Local\\DsStartupMutation_%lu_%llu_%u",
            GetCurrentProcessId(), static_cast<unsigned long long>(GetTickCount64()), queueMutation ? 1u : 0u);
        HANDLE childReady = CreateEventA(nullptr, TRUE, FALSE, readyName);
        CHECK(before && route && prepared && resume && childReady);
        if (!before || !route || !prepared || !resume || !childReady) {
            for (HANDLE event : {before, route, prepared, resume, childReady}) if (event) CloseHandle(event);
            continue;
        }
        std::atomic<bool> callbackTimedOut{false};
        Debugger debugger;
        debugger_detail::LifecycleTestAccess::beforeInitialBreakpoint(debugger, [&] {
            SetEvent(before);
            if (WaitForSingleObject(route, 10000) != WAIT_OBJECT_0) callbackTimedOut = true;
        });
        debugger_detail::LifecycleTestAccess::beforeInitialBreakpointContinue(debugger, [&] {
            SetEvent(prepared);
            if (WaitForSingleObject(resume, 10000) != WAIT_OBJECT_0) callbackTimedOut = true;
        });
        SetEnvironmentVariableA("DS_X64_FIXTURE_READY", readyName);
        std::string error;
        const bool launched = launchSelf(debugger, self, error, "3", true, true);
        SetEnvironmentVariableA("DS_X64_FIXTURE_READY", nullptr);
        CHECK(launched);
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = launched ? static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target)) : nullptr;
        const uint64_t entry = remoteAddress(initial, entryLocal);
        const uint64_t unused = remoteAddress(initial, unusedLocal);
        const bool held = launched && WaitForSingleObject(before, 4000) == WAIT_OBJECT_0;
        CHECK(held);
        if (held) {
            CHECK(initial.state == DbgState::Running && initial.containedJob);
            CHECK(!initial.antiDebug.policy.enabled());
            if (queueMutation) {
                DebugSoftwareBreakpointRequest mutation{{target,initial.controlEpoch}};
                mutation.edits.push_back(ds::test::BreakpointCreate(initial,RuntimeVA{unused}));
                CHECK(debugger.submit(std::move(mutation))); // owner is deliberately held at the barrier
                CHECK(debugger_detail::LifecycleTestAccess::mutationWakePending(debugger));
            }
        }
        SetEvent(route);
        const bool beforeContinue = held && WaitForSingleObject(prepared, 4000) == WAIT_OBJECT_0;
        CHECK(beforeContinue);
        if (beforeContinue) {
            const auto current = debugger.snapshot();
            CHECK(current.state == DbgState::Running && current.mutationError.empty());
            CHECK(DebugTargetIdentityMatches(target, {current.pid, current.sessionGeneration}));
            uint8_t raw = 0, masked = 0;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration, entry, &raw, 1) == 1);
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration, entry, &masked, 1) == 1);
            CHECK(raw == 0xcc && masked == *entryLocal);
            CHECK(debugger_detail::LifecycleTestAccess::ownsRunningTemporaryByte(
                debugger, target, entry, *entryLocal));
            // The actual injected helper has not been serviced by this primary
            // loader event. Preserve its request for internal handling/drain.
            CHECK(debugger_detail::LifecycleTestAccess::mutationWakePending(debugger) == queueMutation);
            LONG tlsEntries = -1;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                remoteAddress(current, const_cast<const LONG*>(&g_fixtureTlsEntries)),
                &tlsEntries, sizeof(tlsEntries)) == sizeof(tlsEntries));
            CHECK(tlsEntries == 0);
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration, unused, &raw, 1) == 1);
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration, unused, &masked, 1) == 1);
            CHECK(raw == (queueMutation ? 0xcc : *unusedLocal) && masked == *unusedLocal);
            CHECK(!queueMutation || waitBreakpointResult(debugger, unused, true, nullptr, 500));
        }
        SetEvent(resume);
        const bool entryStopped = beforeContinue && waitPausedAt(debugger, entry, 4000);
        CHECK(entryStopped);
        if (entryStopped) {
            const auto stopped = debugger.snapshot();
            CHECK(stopped.lastEvent == "entry point" && stopped.mutationError.empty());
            uint8_t raw = 0;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration, entry, &raw, 1) == 1 && raw == *entryLocal);
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            bool ready = false, unexpectedStop = false;
            for (int elapsed = 0; elapsed < 4000; elapsed += 5) {
                const auto current = debugger.snapshot();
                if (current.state == DbgState::Paused && current.stackRevision != stopped.stackRevision) {
                    unexpectedStop = true;
                    std::printf("[diag] startup mutation unexpected stop: %s\n", current.lastEvent.c_str());
                    break;
                }
                if (current.state == DbgState::Running && WaitForSingleObject(childReady, 0) == WAIT_OBJECT_0 &&
                    !debugger_detail::LifecycleTestAccess::mutationWakePending(debugger)) { ready = true; break; }
                Sleep(5);
            }
            CHECK(ready && !unexpectedStop);
            if (ready) {
                CHECK(debugger.pauseForSession(target));
                CHECK(waitPausedEvent(debugger, "paused", 3000));
                if (queueMutation) {
                    CHECK(ds::test::RemoveBreakpointFixture(debugger, target, unused));
                    CHECK(waitBreakpointCount(debugger, 0, 1500));
                    CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration, unused, &raw, 1) == 1 && raw == *unusedLocal);
                }
            }
        }
        SetEvent(route); SetEvent(resume);
        if (process) {
            if (WaitForSingleObject(process, 0) == WAIT_TIMEOUT) CHECK(TerminateProcess(process, 0) != FALSE);
        }
        if (target.valid()) CHECK(debugger.detachForSession(target));
        else debugger.detach();
        if (process) { CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0); CloseHandle(process); }
        CHECK(!callbackTimedOut.load());
        for (HANDLE event : {before, route, prepared, resume, childReady}) CloseHandle(event);
    }
    std::printf("[%s] public startup breakpoint mutation preserves entry and internal helper ownership\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
