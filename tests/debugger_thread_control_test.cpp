#include "Core/DebuggerThreadControl.h"
#include <cstdio>

using namespace ds::debugger_detail;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { ++failures; std::printf("FAIL line %d: %s\n", __LINE__, #value); } } while (0)

static DWORD WINAPI waitForRelease(void* event) {
    return WaitForSingleObject(static_cast<HANDLE>(event), INFINITE) == WAIT_OBJECT_0 ? 42 : 1;
}

int main() {
    HANDLE released = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    CHECK(released != nullptr);
    if (!released) return 1;
    HANDLE thread = CreateThread(nullptr, 0, waitForRelease, released, 0, nullptr);
    CHECK(thread != nullptr);
    if (!thread) { CloseHandle(released); return 1; }

    // Access denial on a genuinely live thread is never terminal evidence.
    HANDLE queryOnly = nullptr;
    CHECK(DuplicateHandle(GetCurrentProcess(), thread, GetCurrentProcess(), &queryOnly,
        THREAD_QUERY_LIMITED_INFORMATION, FALSE, 0) != FALSE);
    if (queryOnly) {
        const auto denied = SuspendThreadForExclusiveStep(queryOnly);
        CHECK(denied.state == ThreadSuspendState::Failed);
        CHECK(denied.error == ERROR_ACCESS_DENIED);
        if (denied.nativeStatusValid) CHECK(denied.nativeStatus == 0xC0000022u);
        CloseHandle(queryOnly);
    }
    CHECK(SuspendThreadForExclusiveStep(nullptr).state == ThreadSuspendState::Failed);

    // Acquisition adds exactly one count and does not consume somebody else's.
    CHECK(SuspendThread(thread) == 0);
    const auto acquired = SuspendThreadForExclusiveStep(thread);
    CHECK(acquired.state == ThreadSuspendState::Acquired && acquired.previousCount == 1);
    if (acquired.state == ThreadSuspendState::Acquired) CHECK(ResumeThread(thread) == 2);
    CHECK(ResumeThread(thread) == 1);

    // A saturated live peer stays a refusal, with every external count intact.
    DWORD counts = 0;
    for (; counts < MAXIMUM_SUSPEND_COUNT; ++counts) {
        const DWORD previous = SuspendThread(thread);
        CHECK(previous == counts);
        if (previous == DWORD(-1)) break;
    }
    CHECK(counts == MAXIMUM_SUSPEND_COUNT);
    const auto saturated = SuspendThreadForExclusiveStep(thread);
    CHECK(saturated.state == ThreadSuspendState::Failed);
    if (saturated.nativeStatusValid) CHECK(saturated.nativeStatus == 0xC000004Au);
    // Defensive cleanup also accounts for any unexpectedly acquired count.
    if (saturated.state == ThreadSuspendState::Acquired) ++counts;
    while (counts) { CHECK(ResumeThread(thread) == counts); --counts; }

    CHECK(SetEvent(released) != FALSE);
    CHECK(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
    DWORD exitCode = STILL_ACTIVE;
    CHECK(GetExitCodeThread(thread, &exitCode) && exitCode == 42);
    const auto terminated = SuspendThreadForExclusiveStep(thread);
    CHECK(terminated.nativeStatusValid);
    CHECK(terminated.nativeStatus == 0xC000004Bu);
    CHECK(terminated.state == ThreadSuspendState::Terminating);
    CloseHandle(thread);
    CloseHandle(released);
    std::printf("debugger_thread_control_test: %s (%d failures)\n", failures ? "FAILED" : "passed", failures);
    return failures ? 1 : 0;
}
