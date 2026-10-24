#pragma once

#include <windows.h>
#include <cstdint>
#include "DebuggerExecutionPolicy.h"

namespace ds::debugger_detail {

struct ThreadSuspendResult {
    ThreadSuspendState state = ThreadSuspendState::Failed;
    DWORD previousCount = 0;
    DWORD error = ERROR_GEN_FAILURE;
    uint32_t nativeStatus = 0;
    bool nativeStatusValid = false;
};

enum class PeerSuspendDisposition { Suspended, Terminating, Failed };
struct PeerSuspendResult {
    PeerSuspendDisposition disposition = PeerSuspendDisposition::Failed;
    uint32_t windowsError = 0;
    int32_t nativeStatus = 0;
    bool nativeStatusKnown = false;
};
inline PeerSuspendResult SuspendDebuggerPeerWin32(void* thread) {
    if (SuspendThread(static_cast<HANDLE>(thread)) != DWORD(-1)) return {PeerSuspendDisposition::Suspended};
    return {PeerSuspendDisposition::Failed,GetLastError()};
}

// SuspendThread maps both access denial and a thread already entering exit to
// ERROR_ACCESS_DENIED. Only the native STATUS_THREAD_IS_TERMINATING proves the
// latter: its exit event may still be queued behind our held debug event, before
// the handle is signaled or GetExitCodeThread stops reporting STILL_ACTIVE.
// Never infer termination from a Win32 error, a failed query, or a code address.
inline ThreadSuspendResult SuspendThreadForExclusiveStep(HANDLE thread) {
    using NtSuspend = LONG (NTAPI*)(HANDLE, PULONG);
    using StatusToError = ULONG (NTAPI*)(LONG);
    static const HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    static const auto nativeSuspend = ntdll
        ? reinterpret_cast<NtSuspend>(GetProcAddress(ntdll, "NtSuspendThread")) : nullptr;
    static const auto statusToError = ntdll
        ? reinterpret_cast<StatusToError>(GetProcAddress(ntdll, "RtlNtStatusToDosError")) : nullptr;
    ThreadSuspendResult result;
    if (!nativeSuspend) {
        const DWORD previous = SuspendThread(thread);
        if (previous != DWORD(-1)) {
            result.state = ThreadSuspendState::Acquired;
            result.previousCount = previous;
            result.error = ERROR_SUCCESS;
        } else result.error = GetLastError();
        return result; // unavailable native proof always retains the old refusal
    }
    ULONG previous = 0;
    const LONG status = nativeSuspend(thread, &previous);
    result.nativeStatus = static_cast<uint32_t>(status);
    result.nativeStatusValid = true;
    if (status >= 0) {
        result.state = ThreadSuspendState::Acquired;
        result.previousCount = previous;
        result.error = ERROR_SUCCESS;
    } else {
        // Microsoft MS-ERREF: an attempted suspend of a thread that has begun
        // termination. No suspend count was acquired and none may be released.
        constexpr uint32_t threadIsTerminating = 0xC000004Bu;
        if (result.nativeStatus == threadIsTerminating)
            result.state = ThreadSuspendState::Terminating;
        result.error = statusToError ? statusToError(status) : ERROR_GEN_FAILURE;
    }
    return result;
}
inline PeerSuspendResult SuspendDebuggerPeer(void* thread) {
    const auto result = SuspendThreadForExclusiveStep(static_cast<HANDLE>(thread));
    return {result.state == ThreadSuspendState::Acquired ? PeerSuspendDisposition::Suspended :
        result.state == ThreadSuspendState::Terminating ? PeerSuspendDisposition::Terminating : PeerSuspendDisposition::Failed,
        result.error,static_cast<int32_t>(result.nativeStatus),result.nativeStatusValid};
}

} // namespace ds::debugger_detail
