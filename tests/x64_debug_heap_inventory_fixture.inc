#include "Core/DebuggerHeapInventory.h"

static void closeHeapFixtureEventHandles(const DEBUG_EVENT& event) {
    if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
        if (event.u.CreateProcessInfo.hFile) CloseHandle(event.u.CreateProcessInfo.hFile);
        if (event.u.CreateProcessInfo.hThread) CloseHandle(event.u.CreateProcessInfo.hThread);
        if (event.u.CreateProcessInfo.hProcess) CloseHandle(event.u.CreateProcessInfo.hProcess);
    } else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT) {
        if (event.u.CreateThread.hThread) CloseHandle(event.u.CreateThread.hThread);
    } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
        if (event.u.LoadDll.hFile) CloseHandle(event.u.LoadDll.hFile);
    }
}

static void checkBoundedHeapInventory(const char* self) {
    const int failuresBefore = g_fail;
    using debugger_detail::CaptureHeapInventory;
    // Hold a real debug event for our already-running child. The read-only
    // Toolhelp query cannot finish while its target-side work is stopped.
    PROCESS_INFORMATION process{};
    HANDLE ready = nullptr;
    const bool spawned = spawnAttachFixture(self, process, ready);
    CHECK(spawned);
    if (spawned) {
        const bool attached = DebugActiveProcess(process.dwProcessId) != FALSE;
        CHECK(attached);
        DebugSetProcessKillOnExit(FALSE);
        DEBUG_EVENT event{};
        const bool held = attached && WaitForDebugEvent(&event, 2000) != FALSE;
        CHECK(held && event.dwProcessId == process.dwProcessId);
        std::shared_ptr<const debugger_detail::HeapInventoryEvidence> timedOut;
        if (held) {
            const ULONGLONG began = GetTickCount64();
            timedOut = CaptureHeapInventory(process.dwProcessId, [] { return false; });
            CHECK(GetTickCount64() - began < 1500);
            CHECK(timedOut && timedOut->unavailable.find("exceeded 250 ms") != std::string::npos);
            CHECK(timedOut && !timedOut->pid && timedOut->heaps.empty());
            const auto busy = CaptureHeapInventory(GetCurrentProcessId(), [] { return false; });
            CHECK(busy && busy->unavailable.find("still pending") != std::string::npos);
            const auto cancelled = CaptureHeapInventory(GetCurrentProcessId(), [] { return true; });
            CHECK(cancelled && cancelled->unavailable.find("cancelled") != std::string::npos);
            CHECK(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE) != FALSE);
            closeHeapFixtureEventHandles(event);
        }
        bool recovered = false;
        for (unsigned elapsed = 0; held && elapsed < 5000; elapsed += 20) {
            if (WaitForDebugEvent(&event, 20)) {
                const DWORD status = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                    event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT
                    ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
                CHECK(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status) != FALSE);
                closeHeapFixtureEventHandles(event);
            }
            const auto fresh = CaptureHeapInventory(GetCurrentProcessId(), [] { return false; });
            if (fresh && fresh->unavailable.empty()) {
                CHECK(fresh->pid == GetCurrentProcessId() && fresh->creationTime && !fresh->heaps.empty());
                recovered = true;
                break;
            }
        }
        CHECK(recovered);
        // A late successful worker cannot mutate or authorize its timed-out
        // result, and the next request must use its own process identity.
        CHECK(timedOut && !timedOut->pid && timedOut->heaps.empty() &&
              timedOut->unavailable.find("exceeded 250 ms") != std::string::npos);
        if (attached) CHECK(DebugActiveProcessStop(process.dwProcessId) != FALSE);
        CHECK(TerminateProcess(process.hProcess, 0) != FALSE);
        CHECK(WaitForSingleObject(process.hProcess, 2000) == WAIT_OBJECT_0);
        CloseHandle(process.hProcess);
        CloseHandle(ready);
    }

    for (const bool launch : {false, true}) {
        Debugger debugger;
        AntiDebugPolicy policy;
        policy.normalizeProcessHeap = true;
        std::string error;
        CHECK(debugger.setAntiDebugPolicy(policy, &error));
        PROCESS_INFORMATION child{};
        HANDLE childReady = nullptr;
        const bool startedChild = launch || spawnAttachFixture(self, child, childReady);
        CHECK(startedChild);
        if (!startedChild) continue;
        const ULONGLONG began = GetTickCount64();
        bool started = false;
        if (launch) started = launchSelf(debugger, self, error, "3", false, true);
        else {
            const uint64_t request = debugger.requestAttach(child.dwProcessId);
            for (unsigned elapsed = 0; request && elapsed < 4000; elapsed += 5) {
                const auto lifecycle = debugger.lifecycleSnapshot();
                if (lifecycle.requestId == request && lifecycle.completed) {
                    started = lifecycle.succeeded;
                    break;
                }
                Sleep(5);
            }
        }
        CHECK(started);
        const bool paused = started && waitPaused(debugger, 3000);
        CHECK(paused);
        CHECK(GetTickCount64() - began < 3000);
        const auto snapshot = debugger.snapshot();
        const DebugTargetIdentity target{snapshot.pid, snapshot.sessionGeneration};
        HANDLE owned = launch ? static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(target))
                              : child.hProcess;
        if (paused) {
            CHECK(snapshot.lastEvent == "initial break");
            bool unavailable = false;
            for (const auto& warning : snapshot.antiDebug.warnings)
                unavailable |= warning.find("OS heap inventory") != std::string::npos;
            if (launch) {
                CHECK(unavailable);
                CHECK(snapshot.antiDebug.memoryFieldsNormalized == 0);
            } else CHECK(!unavailable);
            CHECK(snapshot.activeTid && snapshot.regs.rip);
        }
        if (owned) CHECK(TerminateProcess(owned, 0) != FALSE);
        if (target.valid()) CHECK(debugger.detachForSession(target));
        else (void)debugger.detach();
        if (owned) {
            CHECK(WaitForSingleObject(owned, 2000) == WAIT_OBJECT_0);
            CloseHandle(owned);
        }
        if (childReady) CloseHandle(childReady);
    }
    std::printf("[%s] bounded exact-owner heap inventory, late-result refusal, and startup coverage diagnostics\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
