#pragma once
// Private native adapters shared by the breakpoint, observer, and event owner
// implementations. Mutating calls require a stopped debug event on its owner.
#include <windows.h>
#include <cstdint>
#include <cstddef>
#include <string>
#include <functional>
#include "DebuggerExecutionPolicy.h"
#include "DebuggerMemoryMutation.h"
#include "DebuggerMemoryCommands.h"
#include "DebuggerHardwareMutation.h"
#include <array>
#include <span>
#include <unordered_set>
namespace ds {
bool readByteRPM(HANDLE h, uint64_t va, uint8_t& b);
bool writeByteRPM(HANDLE h, uint64_t va, uint8_t b);
bool replaceByteIfEqual(HANDLE h, uint64_t va, uint8_t expected, uint8_t replacement);
bool restoreDebuggerOwnedByte(HANDLE h, uint64_t va, uint8_t original);
bool readRemoteExact(HANDLE h, uint64_t va, void* out, size_t size);
bool writeRemoteExact(HANDLE h, uint64_t va, const void* in, size_t size);
// Per-transaction native boundary. A retained repair copies these function
// pointers, allowing deterministic failure-after-side-effect tests without
// replacing event-owner serialization or borrowing a test object's lifetime.
// Test-injectable native calls; callbacks may not throw or transfer handles.
struct Registers;
// Sampling owns only its own suspend increment. Adapters do not throw; retained
// repair copies these pointers and addresses only the duplicated original object.
struct NativeExecutionSampleApi {
    void* (*duplicate)(void*) = nullptr;
    void (*close)(void*) = nullptr;
    uint32_t (*suspend)(void*) = nullptr;
    uint32_t (*resume)(void*) = nullptr;
    bool (*threadExited)(void*, uint32_t) = nullptr;
    bool (*processExited)(void*) = nullptr;
    bool (*read)(void*, bool, Registers&) = nullptr;
};
struct NativeThreadControlApi {
    decltype(&SuspendThread) suspend = &SuspendThread;
    decltype(&ResumeThread) resume = &ResumeThread;
    decltype(&WaitForSingleObject) wait = &WaitForSingleObject;
    bool (*read)(void*, Registers&) = nullptr; // null uses architecture-aware native read
};
struct NativeMemoryApi {
    decltype(&ReadProcessMemory) read = &ReadProcessMemory;
    decltype(&WriteProcessMemory) write = &WriteProcessMemory;
    decltype(&VirtualProtectEx) protect = &VirtualProtectEx;
    decltype(&VirtualQueryEx) query = &VirtualQueryEx;
    decltype(&FlushInstructionCache) flush = &FlushInstructionCache;
};

struct NativeAllocationApi {
    decltype(&VirtualAllocEx) allocate = &VirtualAllocEx;
    decltype(&VirtualFreeEx) release = &VirtualFreeEx;
};

// Copied into the accepted register owner before its first native effect.
// Context callbacks are optional; null selects the architecture-aware adapter.
struct NativeRegisterApi {
    bool (*read)(void*, Registers&) = nullptr;
    bool (*write)(void*, const Registers&) = nullptr;
    bool (*threadExited)(void*, uint32_t) = nullptr;
    NativeAllocationApi allocation;
    NativeMemoryApi memory;
};

// Used only while the caller holds mtx_ then hProcMtx_ for this original
// process. Prepare every ledger allocation before the first native effect.
// Failed release retains the mapping in the same process-owned cleanup list.
class PreparedRemoteAllocation {
    std::vector<uint64_t>& allocations_;
    std::unordered_set<uint64_t>& targetBuffers_;
    std::unordered_set<uint64_t>::node_type targetNode_;
    HANDLE process_;
    NativeAllocationApi native_;
    uint64_t address_ = 0;
    bool prepared_ = false, retain_ = false;
public:
    PreparedRemoteAllocation(std::vector<uint64_t>& allocations,
        std::unordered_set<uint64_t>& targetBuffers, HANDLE process,
        NativeAllocationApi native = {}) noexcept
        : allocations_(allocations), targetBuffers_(targetBuffers), process_(process), native_(native) {}
    PreparedRemoteAllocation(const PreparedRemoteAllocation&) = delete;
    PreparedRemoteAllocation& operator=(const PreparedRemoteAllocation&) = delete;
    ~PreparedRemoteAllocation() { if (address_ && !retain_) discard(); }
    bool prepare(bool targetBuffer) noexcept {
        if (prepared_ || address_ || allocations_.size() == allocations_.max_size()) return false;
        try {
            allocations_.reserve(allocations_.size() + 1);
            if (targetBuffer) {
                if (targetBuffers_.size() == targetBuffers_.max_size()) return false;
                targetBuffers_.reserve(targetBuffers_.size() + 1);
                std::unordered_set<uint64_t> temporary;
                temporary.insert(0);
                targetNode_ = temporary.extract(0);
            }
            prepared_ = true;
            return true;
        } catch (...) { return false; }
    }
    bool allocate(size_t bytes, DWORD protection) noexcept {
        if (!prepared_ || address_ || !process_ || !bytes) return false;
        void* mapping = native_.allocate(process_, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, protection);
        if (!mapping) return false;
        address_ = reinterpret_cast<uint64_t>(mapping);
        // A fresh mapping at this exact base proves that any previously
        // transferred mapping at the same address is gone.
        targetBuffers_.erase(address_);
        std::erase(allocations_, address_);
        allocations_.push_back(address_); // reserved before VirtualAllocEx
        return true;
    }
    RuntimeVA address() const noexcept { return RuntimeVA{address_}; }
    bool keepForTarget() noexcept {
        if (!address_ || targetNode_.empty()) return false;
        targetNode_.value() = address_;
        // Bucket capacity and the node exist already; uint64_t hash/equality
        // cannot throw, and the original-process lock prevents intervening adds.
        targetBuffers_.insert(std::move(targetNode_));
        retain_ = true;
        return true;
    }
    void keepForDebugger() noexcept { retain_ = true; }
    bool discard() noexcept {
        if (!address_) return true;
        targetBuffers_.erase(address_); // failed work never transfers to target
        retain_ = true; // an unsuccessful release is now owned by detach cleanup
        if (!native_.release(process_, reinterpret_cast<void*>(address_), 0, MEM_RELEASE)) return false;
        std::erase(allocations_, address_);
        address_ = 0;
        return true;
    }
};
debugger_detail::AnalystWriteResult writeRemoteAnalyst(HANDLE process, uint64_t address,
    const void* bytes, size_t size, bool allowProtectionChange, bool executableAllowed,
    const std::function<bool()>& commitAllowed, const NativeMemoryApi& api = {});
struct NativeMemoryCommandOwner {
    uint64_t commandId = 0;
    DebugSessionAuthority session;
    bool valid() const noexcept { return commandId && session.valid(); }
};
struct NativeMemoryWriteSpan {
    RuntimeVA address{};
    std::span<const uint8_t> physicalBytes;
    std::span<const uint8_t> expectedOriginal; // empty means no precondition
    bool allowProtectionChange = false;
};
enum class NativeMemoryBatchPhase { Rejected, Prepared, Recovering, RolledBack, Committed, TargetExited };
struct NativeMemoryBatchReport {
    NativeMemoryBatchPhase phase = NativeMemoryBatchPhase::Rejected;
    size_t rowCount = 0, retainedPrefix = 0;
    bool blockedByPriorOwner = false;
    std::array<debugger_detail::AnalystWriteResult, kDebugMemoryMaxSpans> rows{};
};
struct NativeMemoryPreparationAllowed {
    bool (*allowed)(void*) noexcept = nullptr;
    void* context = nullptr;
    bool operator()() const noexcept { return !allowed || allowed(context); }
};
// Native event-owner-only provisional batches share the existing mutation
// ledger. Generic breakpoint/reconcile calls cannot consume this command's
// decision. Reports own no payload or borrowed input after the call returns.
NativeMemoryBatchReport prepareRemoteAnalystBatch(NativeMemoryCommandOwner owner,
    HANDLE process, std::span<const NativeMemoryWriteSpan> spans, bool executableAllowed,
    NativeMemoryPreparationAllowed allowed = {}, const NativeMemoryApi& api = {});
NativeMemoryBatchReport commitRemoteAnalystBatch(NativeMemoryCommandOwner owner);
NativeMemoryBatchReport rollbackRemoteAnalystBatch(NativeMemoryCommandOwner owner);
bool remoteAnalystBatchExited(NativeMemoryCommandOwner owner) noexcept;
// Debug-event thread handles need not grant query/synchronize access. A TID
// only locates a candidate query handle: exact kernel-object equality must be
// proved before its state can retire an existing thread owner. Unknown is false.
bool exactThreadHasExited(void* thread, uint32_t tid);
// Acquires one exact-handle suspension or returns the operation's explicit
// termination/failure status; callers must retain/release every acquired count.
debugger_detail::ThreadSuspendAttempt suspendThreadExact(void* thread);
// Thread-local to the sole debug-event owner. A verified byte write can return
// true while protection/cache restoration remains pending, preserving its
// ordinary breakpoint owner. Failed/uncertain writes retain rollback ownership
// here. Reconcile before releasing any stopped event or live process handle.
bool nativeMutationsPending();
uint32_t consumeNativeMutationFailureForCommand(uint64_t commandId) noexcept;
bool reconcileNativeMutations(std::string& error);
std::string consumeNativeMutationFailure();
std::wstring widenUtf8(const std::string& s);
}
