#pragma once
// Allocation-free execution/rollback policy for a preflighted remote write.
// IO supplies read/write/protect/flush. The debug-event owner is the only caller.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

namespace ds::debugger_detail {
enum MemoryMutationFailure : uint32_t {
    MutationProtectFailed = 1,
    MutationWriteFailed = 2,
    MutationVerifyFailed = 4,
    MutationRollbackFailed = 8,
    MutationRestoreProtectionFailed = 16,
    MutationFlushFailed = 32,
    MutationOriginalMismatch = 64,
    MutationAdapterException = 128,
};
struct MemoryMutationRegion {
    uint64_t address = 0;
    size_t size = 0;
    uint32_t originalProtection = 0, writableProtection = 0;
    bool restorePending = false;
    bool protectNeeded = true;
};
struct MemoryMutation {
    uint64_t address = 0;
    std::vector<uint8_t> original, replacement, working, verified;
    std::vector<MemoryMutationRegion> regions;
    bool rollbackPending = false, flushPending = false, applied = false;
    bool flushRequired = true;
    uint32_t failures = 0;
};
inline bool MemoryMutationPending(const MemoryMutation& mutation) noexcept {
    return mutation.rollbackPending || mutation.flushPending ||
        std::any_of(mutation.regions.begin(), mutation.regions.end(),
            [](const auto& region) { return region.restorePending; });
}
template<class IO>
bool MakeMutationWritable(IO& io, MemoryMutation& mutation) {
    for (auto& region : mutation.regions) {
        if (!region.protectNeeded && !region.restorePending) continue;
        // Retain the original even when the native API reports failure: a
        // failure does not grant permission to forget a protection obligation.
        region.restorePending = true;
        if (!io.protect(region.address, region.size, region.writableProtection)) {
            mutation.failures |= MutationProtectFailed;
            return false;
        }
    }
    return true;
}
template<class IO>
void RestoreMutationEnvironment(IO& io, MemoryMutation& mutation) {
    for (auto at = mutation.regions.rbegin(); at != mutation.regions.rend(); ++at) {
        if (!at->restorePending) continue;
        const bool restored = io.protect(at->address, at->size, at->originalProtection);
        if (!restored) mutation.failures |= MutationRestoreProtectionFailed;
        if (restored || io.protectionMatches(at->address, at->size, at->originalProtection))
            at->restorePending = false;
    }
    if (mutation.flushPending) {
        if (io.flush(mutation.address, mutation.original.size())) mutation.flushPending = false;
        else mutation.failures |= MutationFlushFailed;
    }
}
template<class IO>
bool ReconcileMemoryMutation(IO& io, MemoryMutation& mutation) {
    if (mutation.rollbackPending) {
        if (!io.read(mutation.address, mutation.working.data(), mutation.working.size())) {
            mutation.failures |= MutationRollbackFailed;
        } else {
            bool needsWrite = false;
            for (size_t i = 0; i < mutation.working.size(); ++i) {
                // Restore only bytes that still match this write. Unrelated
                // target-side changes supersede our ownership and are kept.
                if (mutation.working[i] == mutation.replacement[i] &&
                    mutation.working[i] != mutation.original[i]) {
                    mutation.working[i] = mutation.original[i];
                    needsWrite = true;
                }
            }
            if (!needsWrite) mutation.rollbackPending = false;
            else if (MakeMutationWritable(io, mutation)) {
                mutation.flushPending = mutation.flushRequired;
                const bool wrote = io.write(mutation.address, mutation.working.data(), mutation.working.size());
                const bool verified = io.read(mutation.address, mutation.verified.data(), mutation.verified.size()) &&
                    mutation.verified == mutation.working;
                // A failed API may still write bytes. Readback proves cleanup,
                // but the failed operation remains in the diagnostic flags.
                if (!wrote) mutation.failures |= MutationRollbackFailed;
                if (verified) mutation.rollbackPending = false;
                else mutation.failures |= MutationRollbackFailed;
            } else mutation.failures |= MutationRollbackFailed;
        }
    }
    RestoreMutationEnvironment(io, mutation);
    return !MemoryMutationPending(mutation);
}
template<class IO>
bool ApplyMemoryMutation(IO& io, MemoryMutation& mutation) {
    if (!MakeMutationWritable(io, mutation)) {
        RestoreMutationEnvironment(io, mutation);
        return false;
    }
    mutation.flushPending = mutation.flushRequired; // set before even a partially failing write
    const bool wrote = io.write(mutation.address, mutation.replacement.data(), mutation.replacement.size());
    const bool verified = io.read(mutation.address, mutation.verified.data(), mutation.verified.size()) &&
        mutation.verified == mutation.replacement;
    if (!wrote) mutation.failures |= MutationWriteFailed;
    if (!verified) mutation.failures |= MutationVerifyFailed;
    mutation.applied = wrote && verified;
    mutation.rollbackPending = !mutation.applied;
    ReconcileMemoryMutation(io, mutation);
    return mutation.applied;
}

enum class AnalystWriteBytes { Unknown, Original, Replacement, Other };
struct AnalystWriteResult {
    bool committed = false;
    bool prepared = false; // verified provisional bytes; original ownership remains retained
    bool attempted = false;
    bool cancelled = false;
    bool recoveryRequired = false; // this request left retained repair obligations
    bool blockedByRecovery = false; // prior owner's repair refused this request before mutation
    bool originalKnown = false;
    bool observedComplete = false;
    size_t observedChangedBytes = 0; // meaningful only with both validity flags
    AnalystWriteBytes observed = AnalystWriteBytes::Unknown;
    uint32_t failures = 0;
};

// Analyst edits commit only after byte verification, cache/protection repair
// and the caller's cancellation linearization. Every other path restores the
// original owned bytes or leaves its complete repair state with the event owner.
// All vectors/regions must be allocated before this function can mutate target.
struct AllowAnalystOriginal {
    bool operator()(const std::vector<uint8_t>&) const noexcept { return true; }
};
enum class AnalystWriteDisposition { Commit, Prepare };
template<class IO, class CommitAllowed, class OriginalAllowed = AllowAnalystOriginal>
AnalystWriteResult ApplyAnalystMemoryMutation(IO& io, MemoryMutation& mutation,
                                            CommitAllowed&& commitAllowed,
                                            OriginalAllowed&& originalAllowed = {},
                                            AnalystWriteDisposition disposition = AnalystWriteDisposition::Commit) {
    AnalystWriteResult result;
    if (MakeMutationWritable(io, mutation)) {
        result.originalKnown = io.read(mutation.address, mutation.original.data(), mutation.original.size());
        if (result.originalKnown && originalAllowed(mutation.original)) {
            result.attempted = true;
            mutation.rollbackPending = true; // even a failed API may copy bytes
            mutation.flushPending = mutation.flushRequired;
            const bool wrote = io.write(mutation.address, mutation.replacement.data(), mutation.replacement.size());
            const bool verified = io.read(mutation.address, mutation.verified.data(), mutation.verified.size()) &&
                                  mutation.verified == mutation.replacement;
            if (!wrote) mutation.failures |= MutationWriteFailed;
            if (!verified) mutation.failures |= MutationVerifyFailed;
            if (wrote && verified) RestoreMutationEnvironment(io, mutation);
            if (wrote && verified && !mutation.failures && !mutation.flushPending &&
                std::none_of(mutation.regions.begin(), mutation.regions.end(),
                    [](const auto& region) { return region.restorePending; })) {
                result.cancelled = !commitAllowed();
                if (!result.cancelled) {
                    mutation.applied = true;
                    if (disposition == AnalystWriteDisposition::Prepare) result.prepared = true;
                    else {
                        mutation.rollbackPending = false;
                        result.committed = true;
                    }
                }
            }
        } else mutation.failures |= result.originalKnown ? MutationOriginalMismatch : MutationVerifyFailed;
    }
    if (!result.committed && !result.prepared) ReconcileMemoryMutation(io, mutation);
    result.recoveryRequired = !result.prepared && MemoryMutationPending(mutation);
    result.failures = mutation.failures;
    result.observedComplete = io.read(mutation.address, mutation.verified.data(), mutation.verified.size());
    if (result.observedComplete) {
        result.observed = result.originalKnown && mutation.verified == mutation.original
            ? AnalystWriteBytes::Original : mutation.verified == mutation.replacement
            ? AnalystWriteBytes::Replacement : AnalystWriteBytes::Other;
        if (result.originalKnown)
            for (size_t i = 0; i < mutation.original.size(); ++i)
                if (mutation.original[i] != mutation.verified[i]) ++result.observedChangedBytes;
    }
    return result;
}

// Uses the same verified byte/environment transaction, then retains its original
// on this owner stack instead of publishing a commit. No caller may discard the
// mutation while prepared is true. A failed final observation cannot open a FILE
// decision; it rolls back or leaves repair just like a failed physical write.
template<class IO, class PreparationAllowed, class OriginalAllowed = AllowAnalystOriginal>
AnalystWriteResult PrepareAnalystMemoryMutation(IO& io, MemoryMutation& mutation,
                                              PreparationAllowed&& preparationAllowed,
                                              OriginalAllowed&& originalAllowed = {}) {
    // Keep rollback ownership throughout the final observation too. An adapter
    // exception there must not create a release/re-arm gap around owned bytes.
    auto result = ApplyAnalystMemoryMutation(io, mutation, preparationAllowed, originalAllowed,
        AnalystWriteDisposition::Prepare);
    if (!result.prepared) return result;
    if (result.observedComplete && mutation.verified == mutation.replacement) {
        return result;
    }
    result.prepared = false;
    mutation.failures |= MutationVerifyFailed;
    ReconcileMemoryMutation(io, mutation);
    result.recoveryRequired = MemoryMutationPending(mutation);
    result.failures = mutation.failures;
    result.observedChangedBytes = 0;
    result.observed = AnalystWriteBytes::Unknown;
    result.observedComplete = io.read(mutation.address, mutation.verified.data(), mutation.verified.size());
    if (result.observedComplete) {
        result.observed = mutation.verified == mutation.original ? AnalystWriteBytes::Original :
            mutation.verified == mutation.replacement ? AnalystWriteBytes::Replacement : AnalystWriteBytes::Other;
        for (size_t i = 0; i < mutation.original.size(); ++i)
            if (mutation.original[i] != mutation.verified[i]) ++result.observedChangedBytes;
    }
    return result;
}

// Reverse order preserves overlapping writes. Never skip a failed later row:
// A:1->2, B:2->3 cannot release A while B still owns 3, since a later B repair
// would then leave 2 with no remaining owner to restore 1. Environment debt also
// holds the cursor; all earlier originals survive until the later row settles.
template<class IO>
bool ReconcileMemoryMutationBatch(IO& io, std::span<MemoryMutation> mutations,
                                  size_t& retainedPrefix) {
    if (retainedPrefix > mutations.size()) return false;
    while (retainedPrefix) {
        if (!ReconcileMemoryMutation(io, mutations[retainedPrefix - 1])) return false;
        --retainedPrefix;
    }
    return true;
}
} // namespace ds::debugger_detail
