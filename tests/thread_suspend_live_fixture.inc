// Disposable child held at EXIT_THREAD reproduces the interval where thread
// termination prevents suspension but wait/exit-code publication is incomplete.
#include "Core/DebuggerInternal.h"
#include <unordered_map>

static int threadSuspendDebuggeeMain() {
    HANDLE worker = CreateThread(nullptr, 0, [](void*) -> DWORD { return 7; }, nullptr, 0, nullptr);
    if (!worker) return 2;
    const DWORD waited = WaitForSingleObject(worker, 4000);
    CloseHandle(worker);
    return waited == WAIT_OBJECT_0 ? 0 : 3;
}

static void checkThreadSuspendTerminationFixture(const char* self) {
    const int failuresBefore = g_fail;
    STARTUPINFOA startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    std::string command = "\"" + std::string(self) + "\"";
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", "7");
    const bool created = CreateProcessA(self, command.data(), nullptr, nullptr, FALSE,
        DEBUG_ONLY_THIS_PROCESS | CREATE_NO_WINDOW, nullptr, nullptr, &startup, &child) != FALSE;
    SetEnvironmentVariableA("DS_X64_DEBUGGEE", nullptr);
    CHECK(created);
    if (!created) return;
    std::unordered_map<DWORD, HANDLE> ownedThreads;
    bool exited = false, sawHeldWindow = false;
    const ULONGLONG deadline = GetTickCount64() + 8000;
    while (!exited && GetTickCount64() < deadline) {
        DEBUG_EVENT event{};
        if (!WaitForDebugEvent(&event, 100)) continue;
        HANDLE supplied = event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT
            ? event.u.CreateProcessInfo.hThread : event.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT
            ? event.u.CreateThread.hThread : nullptr;
        if (supplied) {
            HANDLE retained = nullptr;
            CHECK(DuplicateHandle(GetCurrentProcess(), supplied, GetCurrentProcess(), &retained,
                                  0, FALSE, DUPLICATE_SAME_ACCESS));
            if (retained) ownedThreads[event.dwThreadId] = retained;
        }
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && event.u.CreateProcessInfo.hFile)
            CloseHandle(event.u.CreateProcessInfo.hFile);
        if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && event.u.LoadDll.hFile)
            CloseHandle(event.u.LoadDll.hFile);
        if (event.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT && event.u.ExitThread.dwExitCode == 7) {
            const auto found = ownedThreads.find(event.dwThreadId);
            CHECK(found != ownedThreads.end());
            if (found != ownedThreads.end()) {
                const HANDLE exact = found->second;
                using CompareHandles = BOOL (WINAPI*)(HANDLE, HANDLE);
                const auto compare = reinterpret_cast<CompareHandles>(GetProcAddress(
                    GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles"));
                HANDLE query = OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION,
                                          FALSE, event.dwThreadId);
                const bool same = query && compare && compare(exact, query);
                CHECK(same);
                if (same) {
                    DWORD status = 0;
                    const DWORD waited = WaitForSingleObject(query, 0);
                    const bool queried = GetExitCodeThread(query, &status) != FALSE;
                    sawHeldWindow = waited == WAIT_TIMEOUT && queried && status == STILL_ACTIVE;
                    CHECK(sawHeldWindow);
                    CHECK(!exactThreadHasExited(exact, event.dwThreadId));
                    const auto attempt = suspendThreadExact(exact);
                    CHECK(attempt.state == debugger_detail::ThreadSuspendState::Terminating &&
                          attempt.nativeStatusValid && attempt.nativeStatus == UINT32_C(0xC000004B));
                    // A failed proof must never add an untracked suspend count.
                    if (attempt.state == debugger_detail::ThreadSuspendState::Acquired)
                        CHECK(ResumeThread(exact) != DWORD(-1));
                }
                if (query) CloseHandle(query);
            }
        }
        exited = event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT;
        if (exited) CHECK(event.u.ExitProcess.dwExitCode == 0);
        CHECK(ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE));
    }
    CHECK(exited && sawHeldWindow);
    if (!exited) {
        // This is only our disposable child; bounded cleanup drains its owned
        // debug events so a failed regression cannot leave a stopped process.
        TerminateProcess(child.hProcess, 4);
        const ULONGLONG cleanupDeadline = GetTickCount64() + 3000;
        while (GetTickCount64() < cleanupDeadline) {
            DEBUG_EVENT event{};
            if (!WaitForDebugEvent(&event, 100)) continue;
            if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && event.u.LoadDll.hFile)
                CloseHandle(event.u.LoadDll.hFile);
            ContinueDebugEvent(event.dwProcessId, event.dwThreadId, DBG_CONTINUE);
            if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) break;
        }
    }
    for (const auto& [tid, handle] : ownedThreads) CloseHandle(handle);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    if (g_fail == failuresBefore)
        std::printf("[pass] exact suspend termination during held EXIT_THREAD before exit publication\n");
}
