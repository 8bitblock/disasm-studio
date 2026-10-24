#include "Debugger.h"
#include "DebuggerInternal.h"
#include "DebuggerMemoryMutation.h"
#include <windows.h>
#include <algorithm>
#include <cstring>
#include <memory>
#include <sstream>
#include <stdexcept>

namespace ds {
namespace {
struct RetainedNativeMutation {
    HANDLE process = nullptr;
    NativeMemoryApi api;
    debugger_detail::MemoryMutation state;
    NativeMemoryCommandOwner batchOwner;
    std::vector<debugger_detail::MemoryMutation> batch;
    std::vector<std::vector<uint8_t>> batchOriginals, batchExpected;
    std::array<bool, kDebugMemoryMaxSpans> batchOriginalKnown{};
    NativeMemoryBatchReport batchReport;
    size_t retainedPrefix = 0;
    DWORD firstError = ERROR_SUCCESS;
    ~RetainedNativeMutation() { if (process) CloseHandle(process); }
    bool read(uint64_t address, void* bytes, size_t size) {
        SIZE_T got = 0;
        const bool ok = api.read(process, reinterpret_cast<LPCVOID>(address), bytes, size, &got) && got == size;
        if (!ok && !firstError) firstError = GetLastError();
        return ok;
    }
    bool write(uint64_t address, const void* bytes, size_t size) {
        SIZE_T put = 0;
        const bool ok = api.write(process, reinterpret_cast<LPVOID>(address), bytes, size, &put) && put == size;
        if (!ok && !firstError) firstError = GetLastError();
        return ok;
    }
    bool protect(uint64_t address, size_t size, uint32_t protection) {
        DWORD previous = 0;
        const bool ok = api.protect(process, reinterpret_cast<LPVOID>(address), size, protection, &previous) != FALSE;
        if (!ok && !firstError) firstError = GetLastError();
        return ok;
    }
    bool protectionMatches(uint64_t address, size_t size, uint32_t protection) {
        size_t offset = 0;
        while (offset < size) {
            MEMORY_BASIC_INFORMATION region{};
            const uint64_t at = address + offset;
            if (!api.query(process, reinterpret_cast<LPCVOID>(at), &region, sizeof(region)) ||
                region.State != MEM_COMMIT || region.Protect != protection) return false;
            const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
            if (at < base || at - base >= region.RegionSize) return false;
            offset += std::min<size_t>(size - offset, region.RegionSize - static_cast<size_t>(at - base));
        }
        return true;
    }
    bool flush(uint64_t address, size_t size) {
        const bool ok = api.flush(process, reinterpret_cast<LPCVOID>(address), size) != FALSE;
        if (!ok && !firstError) firstError = GetLastError();
        return ok;
    }
};
thread_local std::unique_ptr<RetainedNativeMutation> retainedMutation;
struct NativeFailure { uint64_t address = 0; uint32_t flags = 0; DWORD code = 0; uint64_t commandId = 0; };
thread_local NativeFailure nativeFailure;

void rememberFailure(const RetainedNativeMutation& mutation) {
    if (mutation.batchOwner.valid()) {
        for (const auto& row : mutation.batch)
            if (row.failures) nativeFailure = {row.address, row.failures, mutation.firstError,mutation.batchOwner.commandId};
        return;
    }
    if (!mutation.state.failures) return;
    nativeFailure = { mutation.state.address, mutation.state.failures, mutation.firstError };
}
std::string describeFailure(const NativeFailure& failure) {
    if (!failure.flags) return {};
    std::ostringstream text;
    text << "Native memory mutation at 0x" << std::hex << failure.address << std::dec << " failed:";
    using namespace debugger_detail;
    if (failure.flags & MutationProtectFailed) text << " writable protection;";
    if (failure.flags & MutationWriteFailed) text << " byte write;";
    if (failure.flags & MutationVerifyFailed) text << " readback verification;";
    if (failure.flags & MutationRollbackFailed) text << " rollback;";
    if (failure.flags & MutationRestoreProtectionFailed) text << " original protection restoration;";
    if (failure.flags & MutationFlushFailed) text << " instruction-cache flush;";
    if (failure.flags & MutationOriginalMismatch) text << " expected original bytes changed;";
    if (failure.flags & MutationAdapterException) text << " native adapter exception;";
    if (failure.code) text << " Windows error " << failure.code << '.';
    if (retainedMutation) text << " Recovery is retained; execution must stay paused.";
    return text.str();
}
bool reconcileRetainedMutation() {
    if (!retainedMutation) return true;
    // A generic breakpoint cleanup may not decide or consume another command's
    // provisional batch, including an exited process whose receipt is pending.
    if (retainedMutation->batchOwner.valid()) return false;
    // The duplicated handle cannot be confused with a newly reused PID/handle.
    // Once the original process has exited there is no target state to restore.
    if (WaitForSingleObject(retainedMutation->process, 0) == WAIT_OBJECT_0) {
        retainedMutation.reset();
        return true;
    }
    const bool recovered = debugger_detail::ReconcileMemoryMutation(*retainedMutation, retainedMutation->state);
    rememberFailure(*retainedMutation);
    if (recovered) retainedMutation.reset();
    return recovered;
}
bool checkedRemoteWrite(HANDLE process, uint64_t address, const void* bytes, size_t size) {
    if (!reconcileRetainedMutation()) return false;
    constexpr size_t maxMutationBytes = 16u * 1024u * 1024u;
    if (!process || !bytes || !size || size > maxMutationBytes ||
        address > UINTPTR_MAX || size - 1 > UINTPTR_MAX - address) {
        nativeFailure = { address, debugger_detail::MutationWriteFailed, ERROR_INVALID_PARAMETER };
        return false;
    }
    try {
        // Finish every allocation and retain a stable process handle before the
        // first protection/byte change. A failed install always has an owner.
        auto mutation = std::make_unique<RetainedNativeMutation>();
        auto& state = mutation->state;
        state.address = address;
        state.original.resize(size);
        state.replacement.assign(static_cast<const uint8_t*>(bytes), static_cast<const uint8_t*>(bytes) + size);
        state.working.resize(size);
        state.verified.resize(size);
        if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &mutation->process,
                             0, FALSE, DUPLICATE_SAME_ACCESS)) {
            nativeFailure = { address, debugger_detail::MutationWriteFailed, GetLastError() };
            return false;
        }
        size_t offset = 0;
        while (offset < size) {
            MEMORY_BASIC_INFORMATION region{};
            const uint64_t at = address + offset;
            if (!VirtualQueryEx(mutation->process, reinterpret_cast<LPCVOID>(at), &region, sizeof(region)) ||
                region.State != MEM_COMMIT || !region.RegionSize ||
                (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                nativeFailure = { address, debugger_detail::MutationProtectFailed, GetLastError() };
                return false;
            }
            const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
            if (at < base || at - base >= region.RegionSize) return false;
            const size_t count = std::min<size_t>(size - offset, region.RegionSize - static_cast<size_t>(at - base));
            const DWORD protection = region.Protect & 0xff;
            const bool executable = protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
            state.regions.push_back({ at, count, region.Protect,
                static_cast<uint32_t>(executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE), false });
            offset += count;
        }
        if (!mutation->read(address, state.original.data(), size)) {
            nativeFailure = { address, debugger_detail::MutationVerifyFailed, mutation->firstError };
            return false;
        }
        retainedMutation = std::move(mutation);
        const bool applied = debugger_detail::ApplyMemoryMutation(*retainedMutation, retainedMutation->state);
        rememberFailure(*retainedMutation);
        if (!debugger_detail::MemoryMutationPending(retainedMutation->state)) retainedMutation.reset();
        return applied;
    } catch (const std::bad_alloc&) {
        nativeFailure = { address, debugger_detail::MutationWriteFailed, ERROR_NOT_ENOUGH_MEMORY };
        return false;
    } catch (const std::length_error&) {
        nativeFailure = { address, debugger_detail::MutationWriteFailed, ERROR_NOT_ENOUGH_MEMORY };
        return false;
    }
}
} // namespace

bool nativeMutationsPending() { return retainedMutation != nullptr; }
uint32_t consumeNativeMutationFailureForCommand(uint64_t commandId) noexcept {
    if (!commandId || nativeFailure.commandId!=commandId) return 0;
    const auto flags=nativeFailure.flags;nativeFailure={};return flags;
}
bool reconcileNativeMutations(std::string& error) {
    const bool recovered = reconcileRetainedMutation();
    error = recovered ? std::string{} : describeFailure(nativeFailure);
    return recovered;
}
std::string consumeNativeMutationFailure() {
    auto result = describeFailure(nativeFailure);
    nativeFailure = {};
    return result;
}

bool readByteRPM(HANDLE h, uint64_t va, uint8_t& b) {
    SIZE_T got = 0; return ReadProcessMemory(h, (LPCVOID)va, &b, 1, &got) && got == 1;
}
bool writeByteRPM(HANDLE h, uint64_t va, uint8_t b) {
    return checkedRemoteWrite(h, va, &b, 1);
}

// A debugger-owned byte transition is valid only while the byte still has the
// value whose ownership we proved. The target is stopped whenever this helper is
// used for breakpoint state, so the compare/write/readback sequence is atomic
// with respect to execution and protects patches/self-modifying code from stale
// cleanup restores.
bool replaceByteIfEqual(HANDLE h, uint64_t va, uint8_t expected, uint8_t replacement) {
    if (!reconcileRetainedMutation()) return false;
    uint8_t current = 0;
    if (!readByteRPM(h, va, current) || current != expected) return false;
    if (expected == replacement) return true;
    return writeByteRPM(h, va, replacement);
}

bool restoreDebuggerOwnedByte(HANDLE h, uint64_t va, uint8_t original) {
    if (!reconcileRetainedMutation()) return false;
    uint8_t current = 0;
    if (!readByteRPM(h, va, current)) return false;
    if (current == original) return true; // already exposed/removed
    if (current != 0xCC) return true;     // patch/self-modification superseded us
    return replaceByteIfEqual(h, va, 0xCC, original);
}

debugger_detail::TempBreakpointCleanupDisposition
debugger_detail::ClassifyTempBreakpointCleanup(
    bool persistentOwner,
    bool transitionSucceeded,
    TempBreakpointByteState byteState) noexcept {
    if (transitionSucceeded || persistentOwner ||
        byteState == TempBreakpointByteState::Other ||
        byteState == TempBreakpointByteState::Unmapped)
        return TempBreakpointCleanupDisposition::Release;
    return TempBreakpointCleanupDisposition::Retain;
}

bool readRemoteExact(HANDLE h, uint64_t va, void* out, size_t size) {
    SIZE_T got = 0;
    return size && ReadProcessMemory(h, (LPCVOID)va, out, size, &got) && got == size;
}

bool writeRemoteExact(HANDLE h, uint64_t va, const void* in, size_t size) {
    return checkedRemoteWrite(h, va, in, size);
}

debugger_detail::AnalystWriteResult writeRemoteAnalyst(HANDLE process, uint64_t address,
    const void* bytes, size_t size, bool allowProtectionChange, bool executableAllowed,
    const std::function<bool()>& commitAllowed, const NativeMemoryApi& api) {
    using namespace debugger_detail;
    AnalystWriteResult result;
    if (!reconcileRetainedMutation()) {
        result.blockedByRecovery = true;
        return result;
    }
    constexpr size_t maxMutationBytes = 16u * 1024u * 1024u;
    if (!process || !bytes || !size || size > maxMutationBytes ||
        address > UINTPTR_MAX || size - 1 > UINTPTR_MAX - address) return result;
    try {
        auto mutation = std::make_unique<RetainedNativeMutation>();
        mutation->api = api;
        auto& state = mutation->state;
        state.address = address;
        state.flushRequired = false;
        state.original.resize(size); state.working.resize(size); state.verified.resize(size);
        state.replacement.assign(static_cast<const uint8_t*>(bytes), static_cast<const uint8_t*>(bytes) + size);
        if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &mutation->process,
                             0, FALSE, DUPLICATE_SAME_ACCESS)) return result;
        size_t offset = 0;
        while (offset < size) {
            MEMORY_BASIC_INFORMATION region{};
            const uint64_t at = address + offset;
            if (api.query(mutation->process, reinterpret_cast<LPCVOID>(at), &region, sizeof(region)) != sizeof(region) ||
                region.State != MEM_COMMIT || !region.RegionSize ||
                (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) return result;
            const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
            if (at < base || at - base >= region.RegionSize) return result;
            const size_t count = std::min<size_t>(size - offset, region.RegionSize - static_cast<size_t>(at - base));
            const DWORD protection = region.Protect & 0xff;
            const bool executable = protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
                protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
            const bool writable = protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
                protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
            if ((executable && !executableAllowed) || ((executable || !writable) && !allowProtectionChange))
                return result;
            state.flushRequired = state.flushRequired || executable;
            state.regions.push_back({at,count,region.Protect,
                static_cast<uint32_t>(executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE),false,!writable});
            offset += count;
        }
        // Stable handle, full storage and protection inventory precede the
        // first mutation. This is the same retained ledger as breakpoint IO,
        // so every existing resume/detach barrier observes an unfinished edit.
        retainedMutation = std::move(mutation);
        result = ApplyAnalystMemoryMutation(*retainedMutation, retainedMutation->state, commitAllowed);
        rememberFailure(*retainedMutation);
        if (!MemoryMutationPending(retainedMutation->state)) retainedMutation.reset();
        return result;
    } catch (const std::bad_alloc&) {
        result.failures |= MutationWriteFailed;
    } catch (const std::length_error&) {
        result.failures |= MutationWriteFailed;
    }
    result.recoveryRequired = retainedMutation != nullptr;
    return result;
}

namespace {
bool sameBatchOwner(const NativeMemoryCommandOwner& expected, const NativeMemoryCommandOwner& current) noexcept {
    return expected.valid() && current.valid() && expected.commandId == current.commandId &&
        expected.session.controlEpoch == current.session.controlEpoch &&
        DebugTargetIdentityMatches(expected.session.target, current.session.target);
}
bool preflightBatchRow(RetainedNativeMutation& owner, debugger_detail::MemoryMutation& state,
                       const NativeMemoryWriteSpan& span, bool executableAllowed) {
    state.address = span.address.value();
    state.flushRequired = false;
    const auto size = span.physicalBytes.size();
    state.original.resize(size); state.working.resize(size); state.verified.resize(size);
    state.replacement.assign(span.physicalBytes.begin(), span.physicalBytes.end());
    size_t offset = 0;
    while (offset < size) {
        MEMORY_BASIC_INFORMATION region{};
        const auto at = state.address + offset;
        if (owner.api.query(owner.process, reinterpret_cast<LPCVOID>(at), &region, sizeof(region)) != sizeof(region) ||
            region.State != MEM_COMMIT || !region.RegionSize || (region.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
            return false;
        const auto base = reinterpret_cast<uintptr_t>(region.BaseAddress);
        if (at < base || at - base >= region.RegionSize) return false;
        const auto count = std::min<size_t>(size - offset, region.RegionSize - static_cast<size_t>(at - base));
        const auto protection = region.Protect & 0xff;
        const bool executable = protection == PAGE_EXECUTE || protection == PAGE_EXECUTE_READ ||
            protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
        const bool writable = protection == PAGE_READWRITE || protection == PAGE_WRITECOPY ||
            protection == PAGE_EXECUTE_READWRITE || protection == PAGE_EXECUTE_WRITECOPY;
        if ((executable && !executableAllowed) || ((executable || !writable) && !span.allowProtectionChange))
            return false;
        state.flushRequired |= executable;
        state.regions.push_back({at, count, region.Protect,
            static_cast<uint32_t>(executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE), false, !writable});
        offset += count;
    }
    return true;
}
// Later rows read originals after earlier rows applied. Reconstruct the batch's
// true pre-transaction bytes without another read/protection change: overlay
// earlier captured originals in reverse order so the earliest owner wins.
void captureBatchOriginal(RetainedNativeMutation& owner, size_t row, const std::vector<uint8_t>& original) noexcept {
    auto& captured = owner.batchOriginals[row];
    std::copy(original.begin(), original.end(), captured.begin());
    const auto start = owner.batch[row].address;
    const auto end = start + captured.size();
    for (size_t prior = row; prior-- > 0;) {
        if (!owner.batchReport.rows[prior].originalKnown) continue;
        const auto& earlier = owner.batch[prior];
        const auto overlapStart = (std::max)(start, earlier.address);
        const auto overlapEnd = (std::min)(end, earlier.address + earlier.original.size());
        if (overlapStart < overlapEnd)
            std::copy_n(earlier.original.data() + static_cast<size_t>(overlapStart - earlier.address),
                static_cast<size_t>(overlapEnd - overlapStart), captured.data() + static_cast<size_t>(overlapStart - start));
    }
    owner.batchOriginalKnown[row] = true;
}
void observeBatchRollback(RetainedNativeMutation& owner) noexcept {
    using namespace debugger_detail;
    for (size_t i = 0; i < owner.batch.size(); ++i) {
        auto& result = owner.batchReport.rows[i];
        auto& state = owner.batch[i];
        result.committed = result.prepared = false;
        result.recoveryRequired = i < owner.retainedPrefix && MemoryMutationPending(state);
        result.failures = state.failures;
        result.observed = AnalystWriteBytes::Unknown;
        result.observedChangedBytes = 0;
        result.originalKnown = owner.batchOriginalKnown[i];
        result.observedComplete = owner.read(state.address, state.verified.data(), state.verified.size());
        if (!result.observedComplete) continue;
        const auto& original = owner.batchOriginals[i];
        result.observed = result.originalKnown && state.verified == original ? AnalystWriteBytes::Original :
            state.verified == state.replacement ? AnalystWriteBytes::Replacement : AnalystWriteBytes::Other;
        if (result.originalKnown)
            for (size_t byte = 0; byte < original.size(); ++byte)
                if (original[byte] != state.verified[byte]) ++result.observedChangedBytes;
    }
}
NativeMemoryBatchReport exitedBatch(RetainedNativeMutation& owner) noexcept {
    auto report = owner.batchReport;
    report.phase = NativeMemoryBatchPhase::TargetExited;
    report.retainedPrefix = 0;
    for (size_t i = 0; i < report.rowCount; ++i) {
        auto& result = report.rows[i];
        result.prepared = result.committed = result.recoveryRequired = result.observedComplete = false;
        result.observed = debugger_detail::AnalystWriteBytes::Unknown;
        result.observedChangedBytes = 0;
    }
    return report;
}
bool batchProcessExited(HANDLE process) noexcept {
    if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) return true;
    DWORD code = STILL_ACTIVE;
    // An outstanding debug event can postpone handle signaling after Windows
    // has published the original process's terminal exit code. That is exit
    // evidence, never permission to mutate its dying mappings or another PID.
    return GetExitCodeProcess(process, &code) && code != STILL_ACTIVE;
}
} // namespace

bool remoteAnalystBatchExited(NativeMemoryCommandOwner owner) noexcept {
    return retainedMutation && sameBatchOwner(owner, retainedMutation->batchOwner) &&
        batchProcessExited(retainedMutation->process);
}

NativeMemoryBatchReport prepareRemoteAnalystBatch(NativeMemoryCommandOwner owner, HANDLE process,
    std::span<const NativeMemoryWriteSpan> spans, bool executableAllowed,
    NativeMemoryPreparationAllowed allowed, const NativeMemoryApi& api) {
    using namespace debugger_detail;
    NativeMemoryBatchReport refused;
    if (!owner.valid() || !process || GetProcessId(process) != owner.session.target.pid ||
        spans.empty() || spans.size() > kDebugMemoryMaxSpans) return refused;
    if (!reconcileRetainedMutation()) { refused.blockedByPriorOwner = true; return refused; }
    size_t payload = 0;
    for (const auto& span : spans) {
        const auto size = span.physicalBytes.size();
        if (!size || size > kDebugMemoryMaxSpanBytes || span.address.value() > UINTPTR_MAX ||
            size > UINTPTR_MAX - span.address.value() || size > kDebugMemoryMaxPayloadBytes - payload ||
            (!span.expectedOriginal.empty() && span.expectedOriginal.size() != size)) return refused;
        payload += size;
        if (span.expectedOriginal.size() > kDebugMemoryMaxPayloadBytes - payload) return refused;
        payload += span.expectedOriginal.size();
    }
    try {
        auto pending = std::make_unique<RetainedNativeMutation>();
        pending->api = api; pending->batchOwner = owner;
        pending->batch.resize(spans.size());
        pending->batchOriginals.resize(spans.size()); pending->batchExpected.resize(spans.size());
        pending->batchReport.rowCount = spans.size();
        if (!DuplicateHandle(GetCurrentProcess(), process, GetCurrentProcess(), &pending->process,
                             0, FALSE, DUPLICATE_SAME_ACCESS)) return refused;
        for (size_t i = 0; i < spans.size(); ++i) {
            pending->batchOriginals[i].resize(spans[i].physicalBytes.size());
            pending->batchExpected[i].assign(spans[i].expectedOriginal.begin(), spans[i].expectedOriginal.end());
            if (!preflightBatchRow(*pending, pending->batch[i], spans[i], executableAllowed)) return refused;
        }
        // Every native buffer, original/precondition and page inventory is now
        // owned. Installing the one shared ledger precedes the first effect.
        retainedMutation = std::move(pending);
        auto& transaction = *retainedMutation;
        for (size_t i = 0; i < spans.size(); ++i) {
            if (!allowed()) {
                transaction.batchReport.rows[i].cancelled = true;
                return rollbackRemoteAnalystBatch(owner);
            }
            transaction.retainedPrefix = i + 1;
            auto originalMatches = [&](const std::vector<uint8_t>& original) noexcept {
                captureBatchOriginal(transaction, i, original);
                return transaction.batchExpected[i].empty() || transaction.batchExpected[i] == original;
            };
            transaction.batchReport.rows[i] = PrepareAnalystMemoryMutation(transaction, transaction.batch[i],
                allowed, originalMatches);
            if (!transaction.batchReport.rows[i].prepared) return rollbackRemoteAnalystBatch(owner);
        }
        transaction.batchReport.phase = NativeMemoryBatchPhase::Prepared;
        transaction.batchReport.retainedPrefix = transaction.retainedPrefix;
        return transaction.batchReport;
    } catch (...) {
        // Normal allocation is all pre-effect. An injected/native adapter
        // exception after installation still cannot erase an owned repair.
        if (retainedMutation && sameBatchOwner(owner, retainedMutation->batchOwner)) {
            auto& transaction = *retainedMutation;
            transaction.batchReport.phase = NativeMemoryBatchPhase::Recovering;
            transaction.batchReport.retainedPrefix = transaction.retainedPrefix;
            for (size_t i = 0; i < transaction.retainedPrefix; ++i) {
                auto& row = transaction.batchReport.rows[i];
                auto& state = transaction.batch[i];
                state.failures |= MutationAdapterException;
                row.prepared = row.committed = row.observedComplete = false;
                row.observed = AnalystWriteBytes::Unknown;
                row.observedChangedBytes = 0;
                row.originalKnown = transaction.batchOriginalKnown[i];
                row.attempted = row.attempted || state.rollbackPending || state.applied;
                row.failures = state.failures;
                row.recoveryRequired = MemoryMutationPending(state);
            }
            return transaction.batchReport;
        }
        return refused;
    }
}

NativeMemoryBatchReport commitRemoteAnalystBatch(NativeMemoryCommandOwner owner) {
    using namespace debugger_detail;
    if (!retainedMutation || !sameBatchOwner(owner, retainedMutation->batchOwner)) return {};
    auto& transaction = *retainedMutation;
    if (batchProcessExited(transaction.process)) {
        const auto report = exitedBatch(transaction); retainedMutation.reset(); return report;
    }
    if (transaction.batchReport.phase != NativeMemoryBatchPhase::Prepared) return {};
    // FILE publication can rely on this allocation-free finalization: held
    // prepared rows have no environment debt and no competing native writer.
    for (size_t i = 0; i < transaction.batch.size(); ++i) {
        const auto& state = transaction.batch[i];
        if (!transaction.batchReport.rows[i].prepared || !state.rollbackPending || state.flushPending ||
            std::any_of(state.regions.begin(), state.regions.end(), [](const auto& r) { return r.restorePending; }))
            return {};
    }
    auto report = transaction.batchReport;
    report.phase = NativeMemoryBatchPhase::Committed; report.retainedPrefix = 0;
    for (size_t i = 0; i < report.rowCount; ++i) {
        report.rows[i].prepared = false; report.rows[i].committed = true;
        report.rows[i].recoveryRequired = false;
    }
    retainedMutation.reset();
    return report;
}

NativeMemoryBatchReport rollbackRemoteAnalystBatch(NativeMemoryCommandOwner owner) {
    using namespace debugger_detail;
    if (!retainedMutation || !sameBatchOwner(owner, retainedMutation->batchOwner)) return {};
    auto& transaction = *retainedMutation;
    if (batchProcessExited(transaction.process)) {
        const auto report = exitedBatch(transaction); retainedMutation.reset(); return report;
    }
    const bool recovered = ReconcileMemoryMutationBatch(transaction, transaction.batch, transaction.retainedPrefix);
    observeBatchRollback(transaction);
    rememberFailure(transaction);
    transaction.batchReport.phase = recovered ? NativeMemoryBatchPhase::RolledBack : NativeMemoryBatchPhase::Recovering;
    transaction.batchReport.retainedPrefix = transaction.retainedPrefix;
    const auto report = transaction.batchReport;
    if (recovered) retainedMutation.reset();
    return report;
}

} // namespace ds
