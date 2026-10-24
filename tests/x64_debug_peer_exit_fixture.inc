#include "Core/DebuggerThreadControl.h"

static DWORD WINAPI peerExitWorker(void*) { return STILL_ACTIVE; }
static int peerExitDebuggeeMain() {
    HANDLE worker = CreateThread(nullptr, 0, peerExitWorker, nullptr, 0, nullptr);
    if (!worker) return 1;
    const DWORD waited = WaitForSingleObject(worker, 5000);
    CloseHandle(worker);
    return waited == WAIT_OBJECT_0 ? 0 : 2;
}

static void checkTerminatingPeerSuspension(const char* self) {
    using namespace debugger_detail;
    const int failuresBefore = g_fail;
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    const bool contained = job && SetInformationJobObject(job,
        JobObjectExtendedLimitInformation, &limits, sizeof(limits));
    CHECK(contained);
    if (!contained) { if (job) CloseHandle(job); return; }
    STARTUPINFOA startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    std::string command = std::string("\"") + self + "\"";
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", "E");
    const bool spawned = CreateProcessA(self, command.data(), nullptr, nullptr, FALSE,
        DEBUG_ONLY_THIS_PROCESS | CREATE_SUSPENDED | CREATE_NO_WINDOW,
        nullptr, nullptr, &startup, &child) != FALSE;
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
    CHECK(spawned);
    if (!spawned) { CloseHandle(job); return; }
    const bool assigned = AssignProcessToJobObject(job, child.hProcess) != FALSE;
    CHECK(assigned);
    DebugSetProcessKillOnExit(FALSE);
    if (assigned) CHECK(ResumeThread(child.hThread) == 1);
    else TerminateProcess(child.hProcess, 1);

    HANDLE worker = nullptr;
    DWORD workerTid = 0;
    uintptr_t workerAddress = 0;
    bool liveChecked = false, terminatingChecked = false, exited = false;
    const ULONGLONG deadline = GetTickCount64() + 6000;
    while (GetTickCount64() < deadline) {
        DEBUG_EVENT event{};
        if (!WaitForDebugEvent(&event, 50)) continue;
        CHECK(event.dwProcessId == child.dwProcessId);
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            workerAddress = reinterpret_cast<uintptr_t>(event.u.CreateProcessInfo.lpBaseOfImage) +
                (reinterpret_cast<uintptr_t>(&peerExitWorker) -
                 reinterpret_cast<uintptr_t>(GetModuleHandleW(nullptr)));
        } else if (event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT && !worker &&
                   reinterpret_cast<uintptr_t>(event.u.CreateThread.lpStartAddress) == workerAddress) {
            CHECK(DuplicateHandle(GetCurrentProcess(), event.u.CreateThread.hThread,
                GetCurrentProcess(), &worker, 0, FALSE, DUPLICATE_SAME_ACCESS));
            workerTid = event.dwThreadId;
            HANDLE restricted = nullptr;
            CHECK(DuplicateHandle(GetCurrentProcess(), event.u.CreateThread.hThread,
                GetCurrentProcess(), &restricted, THREAD_QUERY_INFORMATION | SYNCHRONIZE,
                FALSE, 0));
            if (worker && restricted) {
                // A live handle with no suspend right must still fail closed.
                for (const bool fallback : {false, true}) {
                    const auto denied = fallback ? SuspendDebuggerPeerWin32(restricted)
                                                 : SuspendDebuggerPeer(restricted);
                    CHECK(denied.disposition == PeerSuspendDisposition::Failed);
                    CHECK(denied.windowsError == ERROR_ACCESS_DENIED);
                    if (denied.disposition == PeerSuspendDisposition::Suspended)
                        ResumeThread(restricted);
                    const auto suspended = fallback ? SuspendDebuggerPeerWin32(worker)
                                                    : SuspendDebuggerPeer(worker);
                    CHECK(suspended.disposition == PeerSuspendDisposition::Suspended);
                    if (suspended.disposition == PeerSuspendDisposition::Suspended)
                        CHECK(ResumeThread(worker) == 1); // exactly one owned count
                }
                DWORD code = 0;
                CHECK(WaitForSingleObject(worker, 0) == WAIT_TIMEOUT);
                CHECK(GetExitCodeThread(worker, &code) && code == STILL_ACTIVE);
                liveChecked = true;
            }
            if (restricted) CloseHandle(restricted);
        } else if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT &&
                   event.dwThreadId == workerTid && worker) {
            // Holding the real exit event leaves the exact handle unsignaled
            // and its public exit status STILL_ACTIVE, despite termination.
            DWORD code = 0;
            CHECK(WaitForSingleObject(worker, 0) == WAIT_TIMEOUT);
            CHECK(GetExitCodeThread(worker, &code) && code == STILL_ACTIVE);
            const auto fallback = SuspendDebuggerPeerWin32(worker);
            CHECK(fallback.disposition == PeerSuspendDisposition::Failed);
            CHECK(fallback.windowsError == ERROR_ACCESS_DENIED);
            if (fallback.disposition == PeerSuspendDisposition::Suspended)
                ResumeThread(worker);
            const auto terminating = SuspendDebuggerPeer(worker);
            CHECK(terminating.disposition == PeerSuspendDisposition::Terminating);
            CHECK(terminating.nativeStatusKnown &&
                  static_cast<uint32_t>(terminating.nativeStatus) == 0xC000004Bu);
            if (terminating.disposition == PeerSuspendDisposition::Suspended)
                ResumeThread(worker);
            CHECK(event.u.ExitThread.dwExitCode == STILL_ACTIVE);
            terminatingChecked = true;
        } else if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            CHECK(event.u.ExitProcess.dwExitCode == 0);
            exited = true;
        }
        const DWORD status = event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
            event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT
            ? DBG_EXCEPTION_NOT_HANDLED : DBG_CONTINUE;
        CHECK(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, status));
        closeHeapFixtureEventHandles(event);
        if (exited) break;
    }
    CHECK(liveChecked && terminatingChecked && exited);
    if (!exited) {
        TerminateProcess(child.hProcess, 1);
        const ULONGLONG cleanupDeadline = GetTickCount64() + 2000;
        while (GetTickCount64() < cleanupDeadline) {
            DEBUG_EVENT event{};
            if (!WaitForDebugEvent(&event, 20)) continue;
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
            closeHeapFixtureEventHandles(event);
            if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
        }
        DebugActiveProcessStop(child.dwProcessId);
    }
    CHECK(WaitForSingleObject(child.hProcess, 2000) == WAIT_OBJECT_0);
    if (worker) CloseHandle(worker);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    CloseHandle(job);
    std::printf("[%s] terminating peer suspension, live access denial, and Win32 fallback\n",
        failuresBefore == g_fail ? "pass" : "fail");
}
