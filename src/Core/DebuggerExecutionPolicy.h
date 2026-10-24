#pragma once
// Pure control-register and hardware-breakpoint policy. The native adapter runs
// each transaction on the sole debug-event owner while all threads are stopped.
#include <cstdint>

namespace ds::debugger_detail {

// EFLAGS bit 1 is architecturally fixed at one (Intel SDM, EFLAGS figure).
// Windows can omit it from a post-SetThreadContext CONTEXT. Canonicalize only
// that constant; every mutable flag still participates in exact verification.
inline constexpr uint64_t CanonicalContextFlags(uint64_t flags) noexcept {
    return flags | UINT64_C(2);
}

enum class ThreadSuspendState { Acquired, Terminating, Failed };
struct ThreadSuspendAttempt {
    ThreadSuspendState state = ThreadSuspendState::Failed;
    uint32_t previousCount = 0;
    uint32_t nativeStatus = 0;
    uint32_t error = 0;
    bool nativeStatusValid = false;
};

// Only the status returned by this exact suspend operation can prove that a
// peer has begun termination. Generic access denial (including Win32 error 5)
// and unavailable native status remain failures. Terminating acquires no count;
// it does not mean the thread object is signaled or its exit event was consumed.
template<class NativeSuspend, class Win32Suspend>
ThreadSuspendAttempt TrySuspendThread(bool nativeAvailable,
    NativeSuspend&& native, Win32Suspend&& win32) {
    ThreadSuspendAttempt result;
    if (nativeAvailable) {
        const int32_t status = native(result.previousCount);
        result.nativeStatus = static_cast<uint32_t>(status);
        result.nativeStatusValid = true;
        if (status >= 0) result.state = ThreadSuspendState::Acquired;
        else if (result.nativeStatus == UINT32_C(0xC000004B))
            result.state = ThreadSuspendState::Terminating;
    } else if (win32(result.previousCount, result.error)) {
        result.state = ThreadSuspendState::Acquired;
    }
    return result;
}

enum class ControlMutationResult { Applied, ReadFailed, WriteFailed, VerifyFailed, RollbackFailed };

template<class Read, class Write>
ControlMutationResult UpdateControlBits(uint32_t mask, bool enabled, Read&& read, Write&& write) {
    uint32_t before = 0;
    if (!read(before)) return ControlMutationResult::ReadFailed;
    const uint32_t expected = enabled ? before | mask : before & ~mask;
    if (expected == before) return ControlMutationResult::Applied;
    const bool written = write(expected);
    uint32_t verified = 0;
    if (written && read(verified) && (verified & mask) == (expected & mask))
        return ControlMutationResult::Applied;
    // A failed native write is not evidence that the context stayed unchanged.
    // Preserve unrelated flags and restore just the bit we own, then verify it.
    uint32_t current = 0;
    if (!read(current) || !write((current & ~mask) | (before & mask)) ||
        !read(verified) || (verified & mask) != (before & mask))
        return ControlMutationResult::RollbackFailed;
    return written ? ControlMutationResult::VerifyFailed : ControlMutationResult::WriteFailed;
}

inline bool ValidHardwareBreakpoint(uint64_t address, bool execute, uint8_t size, bool wow64) {
    if (execute) size = 1;
    if (size != 1 && size != 2 && size != 4 && size != 8) return false;
    if (wow64 && (size == 8 || address > UINT32_MAX || size - 1 > UINT32_MAX - address))
        return false;
    if (address > UINT64_MAX - (size - 1)) return false;
    return address % size == 0;
}

inline bool CheckedInstructionContinuation(uint64_t address, uint32_t length,
                                           bool decoded, bool wow64, uint64_t& out) {
    if (!decoded || !length || length > 15 || address > UINT64_MAX - length) return false;
    out = address + length;
    return !wow64 || out <= UINT32_MAX;
}

} // namespace ds::debugger_detail
