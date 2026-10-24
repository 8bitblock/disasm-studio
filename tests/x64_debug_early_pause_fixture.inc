// Keep a real first loader event outstanding so a normal Pause can be issued
// before startup routing. This uses only our contained, authored self-child.
static void checkEarlyPause(const char* self) {
    const int failuresBefore = g_fail;
    // The controller and child run this same authored image. Its loaded entry
    // supplies a known original byte independently of debugger masking.
    const auto* localImage = reinterpret_cast<const uint8_t*>(GetModuleHandleW(nullptr));
    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(localImage);
    CHECK(dos && dos->e_magic == IMAGE_DOS_SIGNATURE && dos->e_lfanew > 0 && dos->e_lfanew < 0x10000);
    if (!dos || dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 || dos->e_lfanew >= 0x10000) return;
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(localImage + dos->e_lfanew);
    CHECK(nt->Signature == IMAGE_NT_SIGNATURE && nt->OptionalHeader.Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    if (nt->Signature != IMAGE_NT_SIGNATURE || nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) return;
    const uint32_t entryRva = nt->OptionalHeader.AddressOfEntryPoint;
    CHECK(entryRva && entryRva < nt->OptionalHeader.SizeOfImage);
    if (!entryRva || entryRva >= nt->OptionalHeader.SizeOfImage) return;
    const uint8_t entryOriginal = localImage[entryRva];
    CHECK(entryOriginal != 0xcc);
    for (const bool breakAtEntry : {false, true}) {
        HANDLE entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        char readyName[128]{};
        std::snprintf(readyName, sizeof(readyName), "Local\\DsEarlyPause_%lu_%llu_%u",
            GetCurrentProcessId(), static_cast<unsigned long long>(GetTickCount64()),
            breakAtEntry ? 1u : 0u);
        HANDLE childReady = CreateEventA(nullptr, TRUE, FALSE, readyName);
        CHECK(entered && release && childReady);
        if (!entered || !release || !childReady) {
            if (entered) CloseHandle(entered);
            if (release) CloseHandle(release);
            if (childReady) CloseHandle(childReady);
            continue;
        }
        std::atomic<bool> barrierTimedOut{false};
        Debugger debugger;
        debugger_detail::LifecycleTestAccess::beforeInitialBreakpoint(debugger, [&] {
            SetEvent(entered);
            if (WaitForSingleObject(release, 10000) != WAIT_OBJECT_0) barrierTimedOut = true;
        });
        SetEnvironmentVariableA("DS_X64_FIXTURE_READY", readyName);
        std::string error;
        const bool launched = launchSelf(debugger, self, error, "3", breakAtEntry, true);
        SetEnvironmentVariableA("DS_X64_FIXTURE_READY", nullptr);
        CHECK(launched);
        const auto initial = debugger.snapshot();
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = launched ? static_cast<HANDLE>(
            debugger.duplicateProcessHandleForSession(target)) : nullptr;
        const bool atBarrier = launched && WaitForSingleObject(entered, 4000) == WAIT_OBJECT_0;
        CHECK(atBarrier);
        if (atBarrier) {
            CHECK(initial.state == DbgState::Running && initial.containedJob);
            CHECK(!initial.antiDebug.active && !initial.antiDebug.policy.enabled());
            CHECK(debugger.pauseForSession(target));
            CHECK(debugger_detail::LifecycleTestAccess::pausePending(debugger));
            CHECK(debugger.pauseForSession(target)); // coalesce without losing the first request
        }
        SetEvent(release); // also release the bounded callback on any failure path
        const bool firstPause = atBarrier && waitPaused(debugger, 4000);
        CHECK(firstPause);
        if (firstPause) {
            const auto paused = debugger.snapshot();
            const bool pending = debugger_detail::LifecycleTestAccess::pausePending(debugger);
            if (paused.lastEvent != "paused" || pending)
                std::printf("[diag] early Pause entry=%u event=%s pending=%u\n",
                    breakAtEntry ? 1u : 0u, paused.lastEvent.c_str(), pending ? 1u : 0u);
            CHECK(paused.lastEvent == "paused");
            CHECK(!pending);
            CHECK(paused.activeTid && paused.regs.rip && paused.regs.rsp);
            CHECK(paused.mutationError.empty());
            CHECK(DebugTargetIdentityMatches(target, {paused.pid, paused.sessionGeneration}));
            LONG tlsEntries = -1;
            const uint64_t marker = remoteAddress(paused, const_cast<const LONG*>(&g_fixtureTlsEntries));
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                marker, &tlsEntries, sizeof(tlsEntries)) == sizeof(tlsEntries));
            CHECK(tlsEntries == 0); // the request must not silently run through startup

            // An early Pause consumed the loader breakpoint. The requested entry
            // trap must already be owned before that held event can be released;
            // a delayed DebugBreakProcess helper is not a guaranteed pre-entry event.
            const uint64_t entry = remoteAddress(paused, localImage + entryRva);
            CHECK(entry != 0);
            uint8_t rawEntry = 0, maskedEntry = 0;
            CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                entry, &rawEntry, sizeof(rawEntry)) == sizeof(rawEntry));
            CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                entry, &maskedEntry, sizeof(maskedEntry)) == sizeof(maskedEntry));
            CHECK(rawEntry == (breakAtEntry ? 0xcc : entryOriginal));
            CHECK(maskedEntry == entryOriginal);
            CHECK(debugger_detail::LifecycleTestAccess::ownsTemporaryByte(
                debugger, target, entry, entryOriginal) == breakAtEntry);

            // A later natural/helper startup stop may still be visible. Drain
            // only the documented startup stops, then prove a new Pause works.
            // Continue is asynchronous: the same Paused publication can remain
            // visible after its command was consumed. Never enqueue another
            // Continue for it, or that command can skip the next entry stop.
            uint64_t continuedRevision = paused.stackRevision;
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            bool ready = false;
            bool entryStopSeen = false;
            unsigned startupStops = 0;
            for (int elapsed = 0; elapsed < 5000; elapsed += 5) {
                const auto current = debugger.snapshot();
                if (current.state == DbgState::Running &&
                    WaitForSingleObject(childReady, 0) == WAIT_OBJECT_0) { ready = true; break; }
                if (current.state == DbgState::Paused) {
                    if (current.stackRevision == continuedRevision) {
                        Sleep(5);
                        continue;
                    }
                    entryStopSeen |= current.lastEvent == "entry point";
                    const bool expected = current.lastEvent == "initial break" ||
                        current.lastEvent == "entry point" || current.lastEvent == "paused";
                    CHECK(expected);
                    if (!expected || ++startupStops > 4) break;
                    continuedRevision = current.stackRevision;
                    CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                    // Wait for the command to leave this held event before
                    // considering another stop; no timing assumption is made.
                    const ULONGLONG deadline = GetTickCount64() + 1000;
                    while (GetTickCount64() < deadline) {
                        const auto next = debugger.snapshot();
                        if (next.state != DbgState::Paused ||
                            next.stackRevision != continuedRevision) break;
                        Sleep(1);
                    }
                } else if (current.state != DbgState::Running) break;
                Sleep(5);
            }
            CHECK(ready);
            CHECK(!breakAtEntry || entryStopSeen);
            if (ready) {
                CHECK(debugger.pauseForSession(target));
                CHECK(waitPausedEvent(debugger, "paused", 3000));
                const auto pausedAgain = debugger.snapshot();
                CHECK(pausedAgain.lastEvent == "paused");
                CHECK(!debugger_detail::LifecycleTestAccess::pausePending(debugger));
                CHECK(DebugTargetIdentityMatches(target, {pausedAgain.pid, pausedAgain.sessionGeneration}));
                PausedRegisterSnapshot registers;
                CHECK(ds::test::ReadRegistersFixture(debugger, target, pausedAgain.activeTid, registers, &error));
                CHECK(registers.regs.rip == pausedAgain.regs.rip);
                uint8_t instruction[15]{};
                CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                    pausedAgain.regs.rip, instruction, sizeof(instruction)) > 0);
            }
        }
        if (process) {
            DWORD exitCode = STILL_ACTIVE;
            if (!GetExitCodeProcess(process, &exitCode) || exitCode == STILL_ACTIVE)
                CHECK(TerminateProcess(process, 0) != FALSE);
        }
        if (target.valid()) CHECK(debugger.detachForSession(target));
        else debugger.detach();
        if (process) {
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            CloseHandle(process);
        }
        CHECK(!barrierTimedOut.load());
        CloseHandle(childReady);
        CloseHandle(release);
        CloseHandle(entered);
    }
    std::printf("[%s] early Pause owns its request before startup routing and later Pause remains usable\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
