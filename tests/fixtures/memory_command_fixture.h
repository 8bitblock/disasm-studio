#pragma once
#include "Core/Debugger.h"
#include <chrono>
#include <thread>

namespace ds::test {
// Test drivers may wait; production renderers retain command IDs and poll.
// Return the complete terminal evidence, never a byte-count compatibility API.
inline DebugMemoryAuthority MemoryAuthority(const DbgSnapshot& snapshot, DebugTargetIdentity target = {}) {
    if (!target.valid()) target = {snapshot.pid,snapshot.sessionGeneration};
    auto pause = snapshot.pauseIdentity();
    if (pause.valid()) { pause.target = target; return pause; }
    return DebugSessionAuthority{target,snapshot.controlEpoch};
}
inline DebugCommandObservation CompleteMemoryWrite(Debugger& debugger, DebugMemoryAuthority authority,
    RuntimeVA address, const void* bytes, size_t size, bool protection = true) {
    DebugMemoryWriteRequest request;
    request.authority = authority;
    const auto* first = static_cast<const uint8_t*>(bytes);
    request.spans.push_back({address,{first,first+size},protection});
    const auto admitted = debugger.submit(std::move(request));
    if (!admitted) {
        DebugCommandObservation refused;
        refused.phase = DebugCommandPhase::Terminal;
        refused.outcome = DebugCommandOutcome::Failed;
        refused.effect = DebugCommandEffect::Unchanged;
        refused.error = admitted.error;
        return refused;
    }
    const auto until = std::chrono::steady_clock::now()+std::chrono::seconds(5);
    for (;;) {
        auto receipt = debugger.observe(admitted.id);
        if (receipt.terminal() || receipt.phase == DebugCommandPhase::Expired) return receipt;
        if (std::chrono::steady_clock::now() >= until) {
            (void)debugger.cancel(admitted.id);
            return receipt; // timeout is still pending, never presumed unchanged
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
inline bool MemoryCommitted(const DebugCommandObservation& receipt) noexcept {
    return receipt.terminal() && receipt.outcome == DebugCommandOutcome::Succeeded &&
        receipt.effect == DebugCommandEffect::VerifiedCommitted && receipt.memoryResult &&
        receipt.memoryResult->rowCount == 1 && DebugMemoryReportSettled(*receipt.memoryResult) &&
        receipt.memoryResult->rows[0].committedBytes == receipt.memoryResult->rows[0].requestedBytes;
}
} // namespace ds::test
