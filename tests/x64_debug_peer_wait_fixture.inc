// Authored, contained self-child only. A stepped-over call needs a peer to
// answer an event; excluding peers for the entire call must not deadlock it.
static HANDLE g_peerWaitRequest = nullptr;
static HANDLE g_peerWaitReply = nullptr;
static volatile LONG g_peerWaitAllowReply = 1;
static volatile LONG g_peerWaitObservedCall = -1;
static volatile LONG g_peerWaitResult = -1;
static const uint8_t* g_peerWaitCall = nullptr;

static DWORD WINAPI peerWaitWorker(void*) {
    if (WaitForSingleObject(g_peerWaitRequest, 10000) != WAIT_OBJECT_0) return 1;
    InterlockedExchange(&g_peerWaitObservedCall, *g_peerWaitCall);
    for (unsigned elapsed = 0; elapsed < 10000 &&
         !InterlockedCompareExchange(&g_peerWaitAllowReply, 0, 0); ++elapsed) Sleep(1);
    return SetEvent(g_peerWaitReply) ? 0 : 2;
}

#pragma optimize("", off)
__declspec(noinline) static DWORD peerWaitCallee() {
    if (!SetEvent(g_peerWaitRequest)) return 0xffffffffu;
    return WaitForSingleObject(g_peerWaitReply, 10000);
}
__declspec(noinline) static DWORD peerWaitOuter() {
    const DWORD result = peerWaitCallee();
    InterlockedExchange(&g_peerWaitResult, static_cast<LONG>(result));
    return result;
}
static const uint8_t* peerWaitDirectCall(const void* function, const void* callee) {
    const auto* code = static_cast<const uint8_t*>(function);
    for (size_t i = 0; i + 5 <= 192; ++i) {
        // The parent may already have armed this exact CALL before child setup.
        if (code[i] != 0xe8 && code[i] != 0xcc) continue;
        int32_t displacement = 0;
        std::memcpy(&displacement, code + i + 1, sizeof(displacement));
        if (reinterpret_cast<uintptr_t>(code + i + 5) + displacement ==
            reinterpret_cast<uintptr_t>(callee)) return code + i;
    }
    return nullptr;
}
static int peerWaitDebuggeeMain() {
    g_peerWaitRequest = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_peerWaitReply = CreateEventW(nullptr, FALSE, FALSE, nullptr);
    g_peerWaitCall = peerWaitDirectCall(reinterpret_cast<const void*>(&peerWaitOuter),
                                      reinterpret_cast<const void*>(&peerWaitCallee));
    if (!g_peerWaitRequest || !g_peerWaitReply || !g_peerWaitCall) return 3;
    HANDLE worker = CreateThread(nullptr, 0, peerWaitWorker, nullptr, 0, nullptr);
    if (!worker) return 4;
    const DWORD result = peerWaitOuter();
    WaitForSingleObject(worker, 1000);
    CloseHandle(worker);
    CloseHandle(g_peerWaitRequest);
    CloseHandle(g_peerWaitReply);
    return result == WAIT_OBJECT_0 ? 0 : 5;
}
#pragma optimize("", on)

static void checkPeerDependentSteps(const char* self) {
    const int failuresBefore = g_fail;
    const auto* call = peerWaitDirectCall(reinterpret_cast<const void*>(&peerWaitOuter),
                                         reinterpret_cast<const void*>(&peerWaitCallee));
    const auto* outerCall = peerWaitDirectCall(reinterpret_cast<const void*>(&peerWaitDebuggeeMain),
                                              reinterpret_cast<const void*>(&peerWaitOuter));
    CHECK(call && outerCall);
    if (!call || !outerCall) return;
    for (int variant = 0; variant < 7; ++variant) {
        const bool fromBreakpoint = (variant & 1) != 0 || variant == 4;
        const bool stepOut = variant >= 2 && variant < 4;
        const bool runToWaiting = variant == 6;
        const bool pauseWaiting = variant == 4 || runToWaiting;
        const bool hardwareInterrupt = variant == 5;
        Debugger debugger;
        std::string error;
        const bool launched = launchSelf(debugger, self, error, "C", true, true);
        CHECK(launched);
        if (!launched) continue;
        const auto owner = debugger.snapshot();
        const DebugTargetIdentity target{owner.pid, owner.sessionGeneration};
        HANDLE process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target));
        CHECK(process != nullptr);
        const bool initiallyPaused = waitPaused(debugger, 4000);
        CHECK(initiallyPaused);
        if (initiallyPaused) {
            const auto initial = debugger.snapshot();
            const uint64_t at = remoteAddress(initial, call);
            const uint64_t continuation = at + 5;
            const uint64_t afterOuter = remoteAddress(initial, outerCall + 5);
            const uint64_t observed = remoteAddress(initial, const_cast<const LONG*>(&g_peerWaitObservedCall));
            const uint64_t allowReply = remoteAddress(initial, const_cast<const LONG*>(&g_peerWaitAllowReply));
            CHECK(initial.containedJob && !initial.antiDebug.policy.enabled());
            CHECK(ds::test::AddBreakpointFixture(debugger, target, at));
            CHECK(waitBreakpointResult(debugger, at, true, nullptr, 2000));
            CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
            const bool atCall = waitSoftwareStop(debugger, at, 1, 4000);
            CHECK(atCall);
            if (atCall) {
                const auto stopped = debugger.snapshot();
                if (!fromBreakpoint) {
                    CHECK(ds::test::EnableBreakpointFixture(debugger, target, at, false));
                    CHECK(waitBreakpointEnabled(debugger, at, false));
                }
                if (pauseWaiting) {
                    const LONG zero = 0;
                    CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                        allowReply, &zero, sizeof(zero)) == sizeof(zero));
                }
                if (hardwareInterrupt) {
                    // The CALL's return-address write and TF complete together.
                    // Abandoning Step Over must release its return breakpoint
                    // only after the displaced source CALL has been re-armed.
                    CHECK(ds::test::AddHardwareFixture(debugger, 
                        target, stopped.regs.rsp - sizeof(uint64_t), HwKind::Write, sizeof(uint64_t)));
                }
                if (runToWaiting) {
                    // A target-authored INT3 is never a displaced debugger byte.
                    // Failed temporary arming must not invent a masking owner.
                    const uint8_t int3 = 0xcc;
                    CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                        continuation, &int3, 1) == 1);
                    const auto refused = debugger.submit(DebugRunToRequest{
                        debugger.snapshot().pauseIdentity(),RuntimeVA{continuation}});
                    CHECK(!refused && refused.error == DebugCommandError::BreakpointConflict);
                    CHECK(debugger.snapshot().state == DbgState::Paused);
                    uint8_t unowned = 0;
                    CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                        continuation, &unowned, 1) == 1 && unowned == int3);
                    CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                        continuation, call + 5, 1) == 1);
                    CHECK(ds::test::RunToFixture(debugger, target, stopped.activeTid,
                        continuation, UINT64_C(0x4d41534b), &error));
                } else {
                    CHECK(stepOut ? ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepOut, target) : ds::test::ExecuteFixture(debugger, DebugExecutionCommand::StepOver, target));
                }
                bool arrived = false;
                if (hardwareInterrupt) {
                    arrived = waitPausedEvent(debugger, "hw breakpoint", 1500);
                } else if (pauseWaiting) {
                    CHECK(waitRunning(debugger, 1000));
                    Sleep(80);
                    CHECK(debugger.pauseForSession(target));
                    arrived = waitPausedEvent(debugger, "paused", 1500);
                } else {
                    arrived = waitPausedAt(debugger, stepOut ? afterOuter : continuation,
                                           1500, stopped.activeTid);
                }
                if (!arrived) {
                    const auto missed = debugger.snapshot();
                    std::printf("[diag] peer wait variant=%d state=%u rip=0x%llX event=%s\n",
                        variant, static_cast<unsigned>(missed.state),
                        static_cast<unsigned long long>(missed.regs.rip), missed.lastEvent.c_str());
                }
                CHECK(arrived);
                if (arrived) {
                    const auto completed = debugger.snapshot();
                    CHECK(DebugTargetIdentityMatches(target, {completed.pid, completed.sessionGeneration}));
                    CHECK(completed.activeTid == stopped.activeTid);
                    CHECK(completed.mutationError.empty());
                    LONG observedByte = -1;
                    CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                        observed, &observedByte, sizeof(observedByte)) == sizeof(observedByte));
                    CHECK(observedByte == (hardwareInterrupt ? -1 : fromBreakpoint ? 0xcc : 0xe8));
                    uint8_t entryByte = 0;
                    CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                        at, &entryByte, 1) == 1 && entryByte == (fromBreakpoint ? 0xcc : 0xe8));
                    if (pauseWaiting) {
                        // The callee is held by the parent's reply gate, so its
                        // owned continuation trap is still physically present.
                        uint8_t raw = 0, masked = 0;
                        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &raw, 1) == 1 && raw == 0xcc);
                        CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &masked, 1) == 1 && masked == call[5]);
                        CHECK(ds::test::ReadMaskedFixture(debugger,target.pid,target.sessionGeneration,continuation, &masked, 1) == 1 && masked == call[5]);
                        CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration + 1,
                            continuation, &masked, 1) == 0);
                        if (runToWaiting) {
                            // No active persistent breakpoint can accidentally
                            // bypass the masked reader's empty-table fast path.
                            for (const auto& bp : completed.breakpoints) CHECK(!bp.armed);
                            CHECK(completed.checkedRunTo.state == CheckedRunToState::Armed);
                        }
                        const LONG one = 1;
                        CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                            allowReply, &one, sizeof(one)) == sizeof(one));
                        CHECK(ds::test::ExecuteFixture(debugger, DebugExecutionCommand::Continue, target));
                        CHECK(waitPausedAt(debugger, continuation, 1500, stopped.activeTid));
                        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &raw, 1) == 1 && raw == call[5]);
                        CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &masked, 1) == 1 && masked == call[5]);
                        if (runToWaiting)
                            CHECK(debugger.snapshot().checkedRunTo.state == CheckedRunToState::Hit);
                        // Retirement must also release the old original. Change
                        // the held, restored byte and prove no stale mask wins;
                        // restore it again before any execution can resume.
                        const uint8_t replacement = call[5] ^ 1;
                        CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &replacement, 1) == 1);
                        CHECK(ds::test::ReadMaskedFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &masked, 1) == 1 && masked == replacement);
                        CHECK(ds::test::WriteFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, call + 5, 1) == 1);
                    } else {
                        uint8_t afterByte = 0;
                        CHECK(ds::test::ReadFixture(debugger, target.pid, target.sessionGeneration,
                            continuation, &afterByte, 1) == 1 && afterByte == call[5]);
                        for (const auto& bp : completed.breakpoints)
                            if (bp.address == at) CHECK(bp.hits == 1 && bp.armed == fromBreakpoint);
                    }
                }
            }
        }
        if (process) {
            DWORD exitCode = STILL_ACTIVE;
            CHECK(GetExitCodeProcess(process, &exitCode) != FALSE);
            if (exitCode == STILL_ACTIVE) CHECK(TerminateProcess(process, 0) != FALSE);
        }
        CHECK(debugger.detachForSession(target));
        if (process) { CHECK(WaitForSingleObject(process, 2000) == WAIT_OBJECT_0); CloseHandle(process); }
    }
    std::printf("[%s] peer-dependent step over/out, short breakpoint exposure, and interruptible wait\n",
                g_fail == failuresBefore ? "pass" : "fail");
}
