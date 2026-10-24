// Ordinary authored exits only: no protected target or exit-code attribution.
static int exitMetadataDebuggeeMain() {
    char value[32]{};
    GetEnvironmentVariableA("DS_X64_EXIT_VALUE", value, sizeof(value));
    if (std::strcmp(value, "hold") == 0) {
        Sleep(10000);
        return 0;
    }
    unsigned int code = 0;
    if (std::sscanf(value, "%x", &code) != 1) return 2;
    return static_cast<int>(code);
}

static void checkExitObservation(const DbgSnapshot& snapshot,
                                 DebugTargetIdentity target, uint32_t code) {
    char label[64]{};
    std::snprintf(label, sizeof(label), "process exited (code 0x%08X)", code);
    CHECK(snapshot.lastEvent == label);
    CHECK(snapshot.processExit.observed);
    CHECK(snapshot.processExit.source == DebugProcessExitSource::DebugEvent);
    CHECK(snapshot.processExit.codeKnown);
    CHECK(DebugTargetIdentityMatches(snapshot.processExit.target, target));
    CHECK(snapshot.processExit.eventTid != 0);
    CHECK(snapshot.processExit.code == code);
}

static void checkProcessExitMetadata(const char* self) {
    const int failuresBefore = g_fail;
    Debugger debugger;
    const uint32_t exitCodes[] = {0, 37, 0xDEADC0DEu, 0x81234567u};
    for (size_t variant = 0; variant < std::size(exitCodes); ++variant) {
        const bool external = variant == 3;
        char value[32]{};
        if (external) std::snprintf(value, sizeof(value), "hold");
        else std::snprintf(value, sizeof(value), "%X", exitCodes[variant]);
        SetEnvironmentVariableA("DS_X64_EXIT_VALUE", value);
        std::string error;
        const bool launched = launchSelf(debugger, self, error, "D", true, true);
        SetEnvironmentVariableA("DS_X64_EXIT_VALUE", nullptr);
        CHECK(launched);
        if (!launched) continue;
        CHECK(waitPaused(debugger, 4000));
        const auto initial = debugger.snapshot();
        CHECK(!initial.processExit.observed && !initial.processExit.target.valid());
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
        if (external) {
            CHECK(waitRunning(debugger, 1000));
            CHECK(process && TerminateProcess(process, exitCodes[variant]) != FALSE);
        }
        const bool ended = waitTerminated(debugger, 4000);
        CHECK(ended);
        if (ended) {
            const auto terminated = debugger.snapshot();
            checkExitObservation(terminated, target, exitCodes[variant]);
            if (!external) CHECK(terminated.processExit.eventTid == initial.activeTid);
        }
        if (!ended && process) TerminateProcess(process, 1);
        CHECK(debugger.detachForSession(target));
        if (ended) checkExitObservation(debugger.snapshot(), target, exitCodes[variant]);
        if (process) {
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            DWORD actual = STILL_ACTIVE;
            CHECK(GetExitCodeProcess(process, &actual) != FALSE && actual == exitCodes[variant]);
            CloseHandle(process);
        }
    }

    const auto previous = debugger.snapshot();
    CHECK(previous.processExit.observed);
    std::string rejectedError;
    const std::string missingImage = std::string(self) + ".missing-exit-fixture";
    CHECK(GetFileAttributesA(missingImage.c_str()) == INVALID_FILE_ATTRIBUTES);
    CHECK(!debugger.launchAndAttach(missingImage, rejectedError));
    CHECK(!rejectedError.empty());
    checkExitObservation(debugger.snapshot(), previous.processExit.target, previous.processExit.code);

    // A successful replacement clears the prior observation. Detaching from a
    // still-live child must not manufacture a process exit. This case intentionally
    // has no kill-on-detach job; the exact owned process handle cleans it up below.
    SetEnvironmentVariableA("DS_X64_EXIT_VALUE", "hold");
    std::string error;
    const bool launched = launchSelf(debugger, self, error, "D", true, false);
    SetEnvironmentVariableA("DS_X64_EXIT_VALUE", nullptr);
    CHECK(launched);
    if (launched) {
        CHECK(waitPaused(debugger, 4000));
        const auto initial = debugger.snapshot();
        CHECK(!initial.processExit.observed && !initial.processExit.target.valid());
        const DebugTargetIdentity target{initial.pid, initial.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        CHECK(debugger.detachForSession(target));
        CHECK(debugger.snapshot().state == DbgState::Detached);
        CHECK(!debugger.snapshot().processExit.observed);
        CHECK(debugger.snapshot().lastEvent.find("process exited") == std::string::npos);
        if (process) {
            CHECK(WaitForSingleObject(process, 0) == WAIT_TIMEOUT);
            CHECK(TerminateProcess(process, 0) != FALSE);
            CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0);
            CloseHandle(process);
        }
    }
    std::printf("[%s] process exit values survive cleanup; detach and replacement retain correct ownership\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
