#pragma once
#include "Core/Debugger.h"
#include <algorithm>

namespace ds::debugger_detail {
// Native tests keep the existing allocation/repair mechanics without exposing
// ambient allocation operations to product callers.
struct AllocationFixtureAccess {
    static uint64_t allocate(Debugger& debugger, size_t size) { return debugger.allocRemote(size); }
    static void release(Debugger& debugger, uint64_t address) { debugger.freeRemote(address); }
    static void releaseAll(Debugger& debugger) { debugger.freeAllRemote(); }
};
}

namespace ds::test {
template<class T> concept HasAmbientRegionQuery = requires(T& value) { value.regions(); };
template<class T> concept HasRawModuleQuery = requires(T& value) { value.modulesForSession(uint32_t{},uint64_t{}); };
template<class T> concept HasRawStackRefresh = requires(T& value) { value.refreshCallStackForSession(DebugTargetIdentity{},uint32_t{}); };
static_assert(!HasAmbientRegionQuery<Debugger> && !HasRawModuleQuery<Debugger> && !HasRawStackRefresh<Debugger>);
inline std::vector<MemRegion> AccessibleFixtureRegions(Debugger& debugger) {
    const auto snapshot=debugger.snapshot();
    auto result=debugger.queryRegions({snapshot.pid,snapshot.sessionGeneration});
    // Preserve these allocation fixtures' original accessible-region scope;
    // product consumers retain queryRegions' explicit complete/error result.
    std::erase_if(result.regions,[](const MemRegion& region){return (region.protect & (0x100u | 0x01u)) != 0;});
    return std::move(result.regions);
}
template<class T> concept HasAmbientAllocation = requires(T& value) { value.allocRemote(size_t{}); };
template<class T> concept HasAmbientRelease = requires(T& value) { value.freeRemote(uint64_t{}); };
template<class T> concept HasAmbientReleaseAll = requires(T& value) { value.freeAllRemote(); };
static_assert(!HasAmbientAllocation<Debugger> && !HasAmbientRelease<Debugger> && !HasAmbientReleaseAll<Debugger>);

inline uint64_t AllocateFixtureMemory(Debugger& debugger, size_t size) {
    return debugger_detail::AllocationFixtureAccess::allocate(debugger, size);
}
inline void FreeFixtureMemory(Debugger& debugger, uint64_t address) {
    debugger_detail::AllocationFixtureAccess::release(debugger, address);
}
inline void FreeAllFixtureMemory(Debugger& debugger) {
    debugger_detail::AllocationFixtureAccess::releaseAll(debugger);
}
}
