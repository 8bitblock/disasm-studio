#pragma once
#include "DebuggerThreadCommands.h"
#include <array>
#include <cstdint>

namespace ds::debugger_detail {
struct DebugWakeModule {
    RuntimeVA base{};
    uint64_t size = 0, generation = 0;
    bool contains(RuntimeVA address) const noexcept {
        return generation && size && address.value() >= base.value() && address.value()-base.value() < size;
    }
    friend bool operator==(const DebugWakeModule&, const DebugWakeModule&) noexcept = default;
};
struct DebugWakeExport {
    DebugWakeModule module;
    RuntimeVA address{};
    bool valid() const noexcept { return module.contains(address); }
    friend bool operator==(const DebugWakeExport&, const DebugWakeExport&) noexcept = default;
};
struct DebugWakeWitness {
    DebugSessionAuthority session;
    DebugThreadIdentity thread;
    DebugWakeExport start;
    std::array<DebugWakeExport,2> breakpoints{}; // native and WOW64 ntdll, when verified
    uint64_t request = 0;
    bool valid() const noexcept {
        return request && session.valid() && thread.valid() && start.valid() &&
            DebugTargetIdentityMatches(session.target,thread.target) &&
            (breakpoints[0].valid() || breakpoints[1].valid());
    }
};
// All event and export/module facts are supplied by the serialized native
// owner. Pending intent, timing, an equal TID or ntdll-looking address alone
// never authorizes swallowing a breakpoint exception.
inline bool ProvesDebugWake(const DebugWakeWitness& witness,
    DebugSessionAuthority session, uint64_t request, DebugThreadIdentity thread,
    RuntimeVA exceptionAddress, const DebugWakeExport& currentStart,
    const DebugWakeExport& currentBreakpoint, bool completeNativeInt3Read) noexcept {
    if (!witness.valid() || !request || request != witness.request ||
        !(session == witness.session) || !(thread == witness.thread) ||
        !(currentStart == witness.start) || !currentBreakpoint.valid() ||
        currentBreakpoint.address != exceptionAddress || !completeNativeInt3Read) return false;
    for (const auto& site : witness.breakpoints)
        if (site.valid() && site == currentBreakpoint) return true;
    return false;
}
} // namespace ds::debugger_detail
