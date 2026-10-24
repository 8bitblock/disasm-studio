#include "Core/DebuggerMemoryMutation.h"
#include "Core/DebuggerInternal.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <set>
#include <stdexcept>

using namespace ds::debugger_detail;
struct FakeMemory {
    std::vector<uint8_t> bytes{0x90, 0x91};
    uint32_t protections[2]{2, 4};
    int reads = 0, writes = 0, protects = 0, flushes = 0;
    std::set<int> badReads, badWrites, partialWrites, badProtects, badFlushes;
    bool read(uint64_t, void* out, size_t size) {
        if (badReads.contains(++reads)) return false;
        std::memcpy(out, bytes.data(), size); return true;
    }
    bool write(uint64_t, const void* in, size_t size) {
        ++writes;
        if (badWrites.contains(writes)) return false;
        if (partialWrites.contains(writes)) {
            bytes[0] = *static_cast<const uint8_t*>(in); return false;
        }
        std::memcpy(bytes.data(), in, size); return true;
    }
    bool protect(uint64_t address, size_t, uint32_t protection) {
        if (badProtects.contains(++protects)) return false;
        protections[address - 0x1000] = protection; return true;
    }
    bool protectionMatches(uint64_t address, size_t, uint32_t protection) {
        return protections[address - 0x1000] == protection;
    }
    bool flush(uint64_t, size_t) { return !badFlushes.contains(++flushes); }
};
MemoryMutation plan() {
    MemoryMutation state;
    state.address = 0x1000;
    state.original = {0x90, 0x91}; state.replacement = {0xCC, 0xCC};
    state.working.resize(2); state.verified.resize(2);
    state.regions = {{0x1000, 1, 2, 0x40}, {0x1001, 1, 4, 0x40}};
    return state;
}
// Faults cross the real Win32 boundary: a false write can already have copied
// bytes and a false protection call can already have changed the page.
struct NativeFaults {
    int writes = 0, protects = 0, reads = 0, flushes = 0;
    std::set<int> partialWrites, badWrites, changedBadProtects, badProtects, badReads, badFlushes, throwingReads;
};
static thread_local NativeFaults faults;
BOOL WINAPI faultWrite(HANDLE process, LPVOID address, LPCVOID bytes, SIZE_T size, SIZE_T* put) {
    const int call = ++faults.writes;
    if (faults.partialWrites.contains(call)) {
        const BOOL copied = WriteProcessMemory(process, address, bytes, 1, put);
        assert(copied && *put == 1); SetLastError(ERROR_PARTIAL_COPY); return FALSE;
    }
    if (faults.badWrites.contains(call)) { *put = 0; SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    return WriteProcessMemory(process, address, bytes, size, put);
}
BOOL WINAPI faultProtect(HANDLE process, LPVOID address, SIZE_T size, DWORD protection, PDWORD old) {
    const int call = ++faults.protects;
    if (faults.badProtects.contains(call)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    const BOOL changed = VirtualProtectEx(process, address, size, protection, old);
    if (faults.changedBadProtects.contains(call)) {
        assert(changed); SetLastError(ERROR_ACCESS_DENIED); return FALSE;
    }
    return changed;
}
BOOL WINAPI faultRead(HANDLE process, LPCVOID address, LPVOID bytes, SIZE_T size, SIZE_T* got) {
    const auto call = ++faults.reads;
    if (faults.throwingReads.contains(call)) throw std::runtime_error("injected native observation exception");
    if (faults.badReads.contains(call)) { *got = 0; SetLastError(ERROR_PARTIAL_COPY); return FALSE; }
    return ReadProcessMemory(process, address, bytes, size, got);
}
BOOL WINAPI faultFlush(HANDLE process, LPCVOID address, SIZE_T size) {
    if (faults.badFlushes.contains(++faults.flushes)) { SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
    return FlushInstructionCache(process, address, size);
}
ds::NativeMemoryApi faultApi() {
    ds::NativeMemoryApi api;
    api.write = &faultWrite; api.protect = &faultProtect; api.read = &faultRead; api.flush = &faultFlush;
    return api;
}
static void checkNativeProvisionalBatches() {
    using namespace ds;
    SYSTEM_INFO info{}; GetSystemInfo(&info);
    const size_t page = info.dwPageSize;
    auto* bytes = static_cast<uint8_t*>(VirtualAlloc(nullptr, page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    assert(bytes);
    const uint8_t original[]{0x90, 0x91};
    std::vector<uint8_t> first{0x11, 0x12}, later{0x21, 0x22};
    const auto address = RuntimeVA{reinterpret_cast<uint64_t>(bytes)};
    NativeMemoryCommandOwner owner{101, {{GetCurrentProcessId(), 7}, 11}};
    NativeMemoryWriteSpan spans[]{{address, first, original, false}, {address, later, first, false}};
    std::memcpy(bytes, original, 2); faults = {};
    auto report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::Prepared && report.rowCount == 2 && report.retainedPrefix == 2);
    assert(report.rows[0].prepared && report.rows[1].prepared && !report.rows[0].committed);
    assert(bytes[0] == 0x21 && bytes[1] == 0x22 && nativeMutationsPending());
    const int writes = faults.writes;
    std::string error;
    assert(!reconcileNativeMutations(error) && !writeByteRPM(GetCurrentProcess(), address.value(), 0xCC));
    assert(faults.writes == writes); // generic cleanup cannot decide or overwrite a held command
    for (int field = 0; field < 3; ++field) {
        auto wrong = owner;
        if (field == 0) ++wrong.commandId;
        if (field == 1) ++wrong.session.target.sessionGeneration;
        if (field == 2) ++wrong.session.controlEpoch;
        assert(commitRemoteAnalystBatch(wrong).phase == NativeMemoryBatchPhase::Rejected);
        assert(rollbackRemoteAnalystBatch(wrong).phase == NativeMemoryBatchPhase::Rejected);
        assert(nativeMutationsPending() && bytes[0] == 0x21);
    }
    first[0] = later[0] = 0x77; // request storage is borrowed only during preparation
    report = commitRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::Committed && report.rows[0].committed && report.rows[1].committed);
    assert(!nativeMutationsPending() && bytes[0] == 0x21 && bytes[1] == 0x22);
    first[0] = 0x11; later[0] = 0x21;

    std::memcpy(bytes, original, 2); faults = {};
    faults.partialWrites = {2}; faults.badWrites = {3, 4};
    HANDLE borrowed = nullptr;
    assert(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &borrowed,
                           0, FALSE, DUPLICATE_SAME_ACCESS));
    report = prepareRemoteAnalystBatch(owner, borrowed, spans, false, {}, faultApi());
    assert(CloseHandle(borrowed));
    assert(report.phase == NativeMemoryBatchPhase::Recovering && report.retainedPrefix == 2);
    assert(report.rows[0].recoveryRequired && report.rows[1].recoveryRequired);
    assert(bytes[0] == 0x21 && bytes[1] == 0x12 && nativeMutationsPending());
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && report.retainedPrefix == 0);
    assert(bytes[0] == original[0] && bytes[1] == original[1] && !nativeMutationsPending());
    // Both rows report the batch's true original, not B's temporary pre-row A.
    assert(report.rows[0].observed == AnalystWriteBytes::Original && report.rows[1].observed == AnalystWriteBytes::Original);
    assert(report.rows[0].observedChangedBytes == 0 && report.rows[1].observedChangedBytes == 0);
    (void)consumeNativeMutationFailure();

    uint8_t wrongOriginal[]{0x90, 0x99};
    spans[1].expectedOriginal = wrongOriginal;
    faults = {};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && !report.rows[1].attempted);
    assert(report.rows[1].originalKnown && (report.rows[1].failures & MutationOriginalMismatch));
    assert(bytes[0] == original[0] && bytes[1] == original[1] && !nativeMutationsPending());
    spans[1].expectedOriginal = first;
    (void)consumeNativeMutationFailure();

    struct CancelBetweenRows { int calls = 0; } cancellation;
    NativeMemoryPreparationAllowed allowed{[](void* context) noexcept {
        return ++static_cast<CancelBetweenRows*>(context)->calls < 3;
    }, &cancellation};
    faults = {};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, allowed, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && report.rows[1].cancelled);
    assert(report.rows[0].attempted && !report.rows[1].attempted && faults.writes == 2);
    assert(bytes[0] == original[0] && bytes[1] == original[1] && !nativeMutationsPending());

    faults = {}; faults.badReads = {3};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && (report.rows[0].failures & MutationVerifyFailed));
    assert(!report.rows[0].prepared && !report.rows[0].committed && !report.rows[1].attempted);
    assert(bytes[0] == original[0] && bytes[1] == original[1] && !nativeMutationsPending());
    (void)consumeNativeMutationFailure();

    faults = {}; faults.throwingReads = {3};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::Recovering && report.retainedPrefix == 1);
    assert(bytes[0] == 0x11 && bytes[1] == 0x12 && nativeMutationsPending());
    assert(report.rows[0].attempted && report.rows[0].originalKnown && report.rows[0].recoveryRequired);
    assert(!report.rows[0].committed && !report.rows[0].observedComplete &&
           (report.rows[0].failures & MutationAdapterException));
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && !nativeMutationsPending());
    assert(bytes[0] == original[0] && bytes[1] == original[1]);
    (void)consumeNativeMutationFailure();

    faults = {};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::Prepared);
    bytes[1] = 0x77;
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && !nativeMutationsPending());
    assert(bytes[0] == original[0] && bytes[1] == 0x77);
    assert(report.rows[0].observed == AnalystWriteBytes::Other && report.rows[1].observed == AnalystWriteBytes::Other);
    assert(report.rows[0].observedChangedBytes == 1 && report.rows[1].observedChangedBytes == 1);
    std::memcpy(bytes, original, 2);

    DWORD previous = 0;
    assert(VirtualProtect(bytes, page, PAGE_EXECUTE_READ, &previous));
    spans[0].allowProtectionChange = spans[1].allowProtectionChange = true;
    faults = {};
    assert(prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, false, {}, faultApi()).phase == NativeMemoryBatchPhase::Rejected);
    assert(!nativeMutationsPending() && faults.writes == 0 && faults.protects == 0);
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, true, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::Prepared);
    faults.badFlushes = {3};
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::Recovering && report.retainedPrefix == 2);
    assert(bytes[0] == 0x11 && bytes[1] == 0x12); // B bytes restored; cache debt still owns B and A
    MEMORY_BASIC_INFORMATION region{};
    assert(VirtualQuery(bytes, &region, sizeof(region)) && region.Protect == PAGE_EXECUTE_READ);
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && !nativeMutationsPending());
    assert(bytes[0] == original[0] && bytes[1] == original[1]);
    assert(VirtualQuery(bytes, &region, sizeof(region)) && region.Protect == PAGE_EXECUTE_READ);
    (void)consumeNativeMutationFailure();

    faults = {}; faults.badProtects = {4, 6, 7};
    report = prepareRemoteAnalystBatch(owner, GetCurrentProcess(), spans, true, {}, faultApi());
    assert(report.phase == NativeMemoryBatchPhase::Recovering && report.retainedPrefix == 2);
    assert(report.rows[1].failures & MutationRestoreProtectionFailed);
    assert(VirtualQuery(bytes, &region, sizeof(region)) && region.Protect == PAGE_EXECUTE_READWRITE);
    assert(bytes[0] == 0x11 && bytes[1] == 0x12 && report.rows[0].recoveryRequired);
    report = rollbackRemoteAnalystBatch(owner);
    assert(report.phase == NativeMemoryBatchPhase::RolledBack && !nativeMutationsPending());
    assert(bytes[0] == original[0] && bytes[1] == original[1]);
    assert(VirtualQuery(bytes, &region, sizeof(region)) && region.Protect == PAGE_EXECUTE_READ);
    (void)consumeNativeMutationFailure();
    assert(VirtualFree(bytes, 0, MEM_RELEASE));
}
int main(int argc, char**) {
    if (argc > 1) return 0; // controlled suspended child for exact-process retirement
    {
        FakeMemory io; auto state = plan();
        assert(ApplyMemoryMutation(io, state));
        assert(!MemoryMutationPending(state) && !state.failures);
        assert(io.bytes == state.replacement && io.protections[0] == 2 && io.protections[1] == 4);
    }
    {
        FakeMemory io; auto state = plan(); io.badProtects = {2};
        assert(!ApplyMemoryMutation(io, state) && io.writes == 0);
        assert(!MemoryMutationPending(state) && (state.failures & MutationProtectFailed));
        assert(io.protections[0] == 2 && io.protections[1] == 4);
    }
    {
        FakeMemory io; auto state = plan(); io.partialWrites = {1};
        assert(!ApplyMemoryMutation(io, state));
        assert(io.bytes == state.original && !MemoryMutationPending(state));
        assert((state.failures & MutationWriteFailed) && io.flushes == 1);
    }
    {
        FakeMemory io; auto state = plan(); io.badReads = {1, 2};
        assert(!ApplyMemoryMutation(io, state) && MemoryMutationPending(state));
        assert(io.bytes == state.replacement && state.rollbackPending);
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.original);
    }
    {
        FakeMemory io; auto state = plan(); io.partialWrites = {1}; io.badWrites = {2};
        assert(!ApplyMemoryMutation(io, state) && MemoryMutationPending(state));
        assert(io.bytes[0] == 0xCC); // failed install still retains byte ownership
        io.bytes[1] = 0x77;         // superseding changes must survive retry
        assert(ReconcileMemoryMutation(io, state));
        assert(io.bytes == std::vector<uint8_t>({0x90, 0x77}));
    }
    {
        FakeMemory io; auto state = plan(); io.badProtects = {3};
        assert(ApplyMemoryMutation(io, state) && MemoryMutationPending(state));
        assert(io.bytes == state.replacement); // successful INT3 keeps its ordinary owner
        assert(state.failures & MutationRestoreProtectionFailed);
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.replacement);
        assert(io.protections[0] == 2 && io.protections[1] == 4);
    }
    {
        FakeMemory io; auto state = plan(); io.badFlushes = {1, 2};
        assert(ApplyMemoryMutation(io, state) && MemoryMutationPending(state));
        assert(!ReconcileMemoryMutation(io, state) && MemoryMutationPending(state));
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.replacement);
        assert(state.failures & MutationFlushFailed);
    }
    {
        FakeMemory io; auto state = plan();
        for (auto& region : state.regions) region.protectNeeded = false;
        state.flushRequired = false;
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        assert(result.committed && result.attempted && !result.recoveryRequired);
        assert(result.originalKnown && result.observedComplete && result.observed == AnalystWriteBytes::Replacement);
        assert(result.observedChangedBytes == 2 && io.protects == 0 && io.flushes == 0);
    }
    {
        FakeMemory io; auto state = plan(); io.partialWrites = {1}; io.badWrites = {2};
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        assert(!result.committed && result.attempted && result.recoveryRequired);
        assert(result.originalKnown && result.observedComplete && result.observedChangedBytes == 1);
        assert(result.observed == AnalystWriteBytes::Other && state.rollbackPending);
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.original);
    }
    {
        FakeMemory io; auto state = plan(); io.badProtects = {3}; io.badWrites = {2};
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        assert(!result.committed && result.recoveryRequired && state.rollbackPending);
        assert(result.failures & MutationRestoreProtectionFailed);
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.original);
    }
    {
        FakeMemory io; auto state = plan();
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return false; });
        assert(!result.committed && result.cancelled && result.attempted && !result.recoveryRequired);
        assert(result.observedComplete && result.observed == AnalystWriteBytes::Original);
        assert(io.bytes == state.original && result.observedChangedBytes == 0);
    }
    {
        FakeMemory io; auto state = plan(); io.badReads = {1, 2}; io.badProtects = {3, 4};
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        assert(!result.committed && !result.attempted && io.writes == 0);
        assert(!result.originalKnown && !result.observedComplete && result.observed == AnalystWriteBytes::Unknown);
        assert(result.recoveryRequired && ReconcileMemoryMutation(io, state));
    }
    {
        FakeMemory io; auto state = plan(); io.badFlushes = {1, 2};
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        assert(!result.committed && result.recoveryRequired && state.flushPending);
        assert(result.observed == AnalystWriteBytes::Original && ReconcileMemoryMutation(io, state));
    }
    {
        FakeMemory io; auto state = plan(); io.badReads = {3};
        const auto result = ApplyAnalystMemoryMutation(io, state, [] { return true; });
        // Commit has prior full verification; a later read failure is still an
        // unknown observation, never fabricated original or zero bytes.
        assert(result.committed && result.originalKnown && !result.observedComplete);
        assert(result.observed == AnalystWriteBytes::Unknown && result.observedChangedBytes == 0);
    }
    {
        FakeMemory io; auto state = plan();
        const auto result = PrepareAnalystMemoryMutation(io, state, [] { return true; });
        assert(result.prepared && !result.committed && !result.recoveryRequired && state.rollbackPending);
        assert(result.originalKnown && result.observedComplete && result.observed == AnalystWriteBytes::Replacement);
        assert(io.bytes == state.replacement && io.protections[0] == 2 && io.protections[1] == 4);
        assert(ReconcileMemoryMutation(io, state) && io.bytes == state.original);
    }
    {
        FakeMemory io; auto state = plan(); io.badReads = {3};
        const auto result = PrepareAnalystMemoryMutation(io, state, [] { return true; });
        assert(!result.prepared && !result.committed && !result.recoveryRequired);
        assert((result.failures & MutationVerifyFailed) && result.observed == AnalystWriteBytes::Original);
        assert(io.bytes == state.original); // unknown observation never opens FILE publication
    }
    for (bool environmentFailure : {false, true}) {
        FakeMemory io;
        const auto original = io.bytes;
        std::vector<MemoryMutation> rows{plan(), plan()};
        rows[0].replacement = {0x11, 0x12};
        rows[1].replacement = {0x21, 0x22};
        assert(PrepareAnalystMemoryMutation(io, rows[0], [] { return true; }).prepared);
        assert(PrepareAnalystMemoryMutation(io, rows[1], [] { return true; }).prepared);
        assert(rows[1].original == rows[0].replacement && io.bytes == rows[1].replacement);
        size_t retained = 2;
        if (environmentFailure) io.badFlushes = {3};
        else io.badWrites = {3};
        assert(!ReconcileMemoryMutationBatch(io, rows, retained));
        assert(retained == 2 && rows[0].rollbackPending); // failed B cannot release A
        if (environmentFailure) assert(rows[1].flushPending && io.bytes == rows[0].replacement);
        else assert(rows[1].rollbackPending && io.bytes == rows[1].replacement);
        assert(ReconcileMemoryMutationBatch(io, rows, retained));
        assert(retained == 0 && io.bytes == original);
        assert(!MemoryMutationPending(rows[0]) && !MemoryMutationPending(rows[1]));
        assert(io.protections[0] == 2 && io.protections[1] == 4);
    }
    {
        FakeMemory io;
        std::vector<MemoryMutation> rows{plan(), plan()};
        rows[0].replacement = {0x11, 0x12}; rows[1].replacement = {0x21, 0x22};
        assert(PrepareAnalystMemoryMutation(io, rows[0], [] { return true; }).prepared);
        assert(PrepareAnalystMemoryMutation(io, rows[1], [] { return true; }).prepared);
        io.bytes[1] = 0x77; // an unrelated native actor supersedes only this byte
        size_t retained = rows.size();
        assert(ReconcileMemoryMutationBatch(io, rows, retained) && retained == 0);
        assert(io.bytes == std::vector<uint8_t>({0x90, 0x77})); // never label this fully restored
    }
    // Native adapter checks exact protections across a page boundary and leaves
    // no executable permissions on data, no lingering handle/ledger ownership.
    SYSTEM_INFO info{}; GetSystemInfo(&info);
    const size_t page = info.dwPageSize;
    auto* memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, page * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    assert(memory);
    memory[page - 1] = 0x90; memory[page] = 0x91;
    DWORD old = 0;
    assert(VirtualProtect(memory, page, PAGE_READONLY, &old));
    assert(VirtualProtect(memory + page, page, PAGE_EXECUTE_READ, &old));
    const uint8_t change[]{0xCC, 0xCC};
    const auto address = reinterpret_cast<uint64_t>(memory + page - 1);
    assert(ds::writeRemoteExact(GetCurrentProcess(), address, change, 2));
    assert(memory[page - 1] == 0xCC && memory[page] == 0xCC);
    MEMORY_BASIC_INFORMATION first{}, second{};
    assert(VirtualQuery(memory, &first, sizeof(first)) && first.Protect == PAGE_READONLY);
    assert(VirtualQuery(memory + page, &second, sizeof(second)) && second.Protect == PAGE_EXECUTE_READ);
    assert(ds::restoreDebuggerOwnedByte(GetCurrentProcess(), address, 0x90));
    assert(memory[page - 1] == 0x90 && !ds::nativeMutationsPending());
    std::string error;
    assert(ds::reconcileNativeMutations(error) && error.empty());
    assert(ds::consumeNativeMutationFailure().empty());
    assert(VirtualFree(memory, 0, MEM_RELEASE));

    auto* data = static_cast<uint8_t*>(VirtualAlloc(nullptr, page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
    assert(data); data[0] = 0x90; data[1] = 0x91;
    const auto dataAddress = reinterpret_cast<uint64_t>(data);
    // A partial physical write and failed rollback remain owned even after the
    // caller's handle is closed; the ledger's duplicate restores the real bytes.
    HANDLE caller = nullptr;
    assert(DuplicateHandle(GetCurrentProcess(), GetCurrentProcess(), GetCurrentProcess(), &caller,
                           0, FALSE, DUPLICATE_SAME_ACCESS));
    faults = {}; faults.partialWrites = {1}; faults.badWrites = {2, 3};
    const auto partial = ds::writeRemoteAnalyst(caller, dataAddress, change, 2, false, false, [] { return true; }, faultApi());
    assert(CloseHandle(caller));
    assert(!partial.committed && partial.recoveryRequired && partial.observedComplete && partial.observedChangedBytes == 1);
    assert(data[0] == 0xCC && data[1] == 0x91 && ds::nativeMutationsPending());
    // Another mutation cannot bypass this owner's unresolved repair.
    const auto blocked = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, false, false, [] { return true; });
    assert(blocked.blockedByRecovery && !blocked.recoveryRequired && !blocked.attempted && ds::nativeMutationsPending());
    assert(ds::reconcileNativeMutations(error) && !ds::nativeMutationsPending());
    assert(data[0] == 0x90 && data[1] == 0x91);
    assert(!ds::consumeNativeMutationFailure().empty());

    assert(VirtualProtect(data, page, PAGE_READONLY, &old));
    faults = {}; faults.changedBadProtects = {1}; faults.badProtects = {2};
    const auto protectedFailure = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, true, false,
                                                         [] { return true; }, faultApi());
    assert(!protectedFailure.committed && !protectedFailure.attempted && protectedFailure.recoveryRequired);
    assert(VirtualQuery(data, &first, sizeof(first)) && first.Protect == PAGE_READWRITE);
    assert(ds::reconcileNativeMutations(error) && !ds::nativeMutationsPending());
    assert(VirtualQuery(data, &first, sizeof(first)) && first.Protect == PAGE_READONLY);
    assert(data[0] == 0x90 && data[1] == 0x91);
    assert(!ds::consumeNativeMutationFailure().empty());

    faults = {}; faults.badProtects = {2}; faults.badWrites = {2};
    const auto restoreFailure = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, true, false,
                                                       [] { return true; }, faultApi());
    assert(!restoreFailure.committed && restoreFailure.recoveryRequired && restoreFailure.observedChangedBytes == 2);
    assert(ds::nativeMutationsPending() && data[0] == 0xCC && data[1] == 0xCC);
    assert(ds::reconcileNativeMutations(error));
    assert(data[0] == 0x90 && data[1] == 0x91);
    assert(VirtualQuery(data, &first, sizeof(first)) && first.Protect == PAGE_READONLY);
    assert(!ds::consumeNativeMutationFailure().empty());

    faults = {};
    const auto cancelled = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, true, false,
                                                  [] { return false; }, faultApi());
    assert(cancelled.cancelled && !cancelled.committed && !cancelled.recoveryRequired);
    assert(cancelled.observedComplete && cancelled.observed == AnalystWriteBytes::Original);
    assert(data[0] == 0x90 && data[1] == 0x91 && !ds::nativeMutationsPending());
    assert(VirtualProtect(data, page, PAGE_EXECUTE_READ, &old));
    faults = {};
    const auto executableDenied = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, true, false,
                                                         [] { return true; }, faultApi());
    assert(!executableDenied.attempted && !executableDenied.committed && faults.protects == 0);
    faults.badFlushes = {1, 2};
    const auto flushFailure = ds::writeRemoteAnalyst(GetCurrentProcess(), dataAddress, change, 2, true, true,
                                                     [] { return true; }, faultApi());
    assert(!flushFailure.committed && flushFailure.recoveryRequired && ds::nativeMutationsPending());
    assert(flushFailure.observed == AnalystWriteBytes::Original); // restored bytes do not discharge cache debt
    assert(VirtualQuery(data, &first, sizeof(first)) && first.Protect == PAGE_EXECUTE_READ);
    assert(ds::reconcileNativeMutations(error) && !ds::nativeMutationsPending());
    assert(!ds::consumeNativeMutationFailure().empty());
    assert(VirtualFree(data, 0, MEM_RELEASE));

    checkNativeProvisionalBatches();

    wchar_t executable[32768]{};
    assert(GetModuleFileNameW(nullptr, executable, 32768));
    std::wstring childCommand = L"\"" + std::wstring(executable) + L"\" --retained-exit-probe";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION child{};
    assert(CreateProcessW(executable, childCommand.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup, &child));
    auto* remote = VirtualAllocEx(child.hProcess, nullptr, page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    assert(remote);
    const uint8_t original[]{0x90, 0x91}; SIZE_T put = 0;
    assert(WriteProcessMemory(child.hProcess, remote, original, sizeof(original), &put) && put == sizeof(original));
    faults = {}; faults.partialWrites = {1}; faults.badWrites = {2};
    const auto exiting = ds::writeRemoteAnalyst(child.hProcess, reinterpret_cast<uint64_t>(remote),
        change, 2, false, false, [] { return true; }, faultApi());
    assert(exiting.recoveryRequired && ds::nativeMutationsPending());
    assert(TerminateProcess(child.hProcess, 0) && WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0);
    assert(CloseHandle(child.hThread) && CloseHandle(child.hProcess));
    // A signaled exact retained process retires obligations; cleanup never
    // reopens a PID or writes to a later process/mapping at a recycled address.
    assert(ds::reconcileNativeMutations(error) && !ds::nativeMutationsPending());
    (void)ds::consumeNativeMutationFailure();
    childCommand = L"\"" + std::wstring(executable) + L"\" --provisional-exit-probe";
    child = {};
    assert(CreateProcessW(executable, childCommand.data(), nullptr, nullptr, FALSE,
                          CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, nullptr, &startup, &child));
    remote = VirtualAllocEx(child.hProcess, nullptr, page, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    assert(remote && WriteProcessMemory(child.hProcess, remote, original, sizeof(original), &put));
    ds::NativeMemoryCommandOwner batchOwner{103, {{child.dwProcessId, 7}, 11}};
    ds::NativeMemoryWriteSpan span{ds::RuntimeVA{reinterpret_cast<uint64_t>(remote)}, change, original, false};
    faults = {};
    const auto preparedExit = ds::prepareRemoteAnalystBatch(batchOwner, child.hProcess, {&span, 1}, false, {}, faultApi());
    assert(preparedExit.phase == ds::NativeMemoryBatchPhase::Prepared && ds::nativeMutationsPending());
    assert(TerminateProcess(child.hProcess, 0) && WaitForSingleObject(child.hProcess, 5000) == WAIT_OBJECT_0);
    assert(CloseHandle(child.hThread) && CloseHandle(child.hProcess));
    assert(!ds::reconcileNativeMutations(error)); // original command must consume the exit evidence
    const auto exitedBatch = ds::commitRemoteAnalystBatch(batchOwner);
    assert(exitedBatch.phase == ds::NativeMemoryBatchPhase::TargetExited && !ds::nativeMutationsPending());
    assert(!exitedBatch.rows[0].committed && !exitedBatch.rows[0].observedComplete &&
           exitedBatch.rows[0].observed == AnalystWriteBytes::Unknown);
    std::cout << "debugger_memory_mutation_test: all checks passed\n";
}
