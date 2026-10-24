#pragma once
#include <array>
#include <cstdint>
#include <condition_variable>
#include <mutex>
#include <utility>

namespace ds {
// Identity comes from the original native process HANDLE, never UI selection.
// Unknown native identity/capacity retains a conservative global passive-write
// blocker until native cleanup; it never grants authority for a guessed PID.
struct NativeProcessMemoryIdentity { uint32_t pid = 0; uint64_t creationTime = 0; };
namespace process_memory_detail {
struct OwnershipRegistry {
    struct Slot { NativeProcessMemoryIdentity identity; size_t debuggerOwners = 0, passiveWriters = 0; };
    std::mutex mutex;
    std::condition_variable changed;
    std::array<Slot, 128> slots{};
    size_t overflowOwners = 0;
};
inline OwnershipRegistry ownership;
}

class NativeDebugMemoryOwner {
public:
    NativeDebugMemoryOwner() noexcept = default;
    NativeDebugMemoryOwner(const NativeDebugMemoryOwner&) = delete;
    NativeDebugMemoryOwner& operator=(const NativeDebugMemoryOwner&) = delete;
    NativeDebugMemoryOwner(NativeDebugMemoryOwner&& other) noexcept : slot_(std::exchange(other.slot_, inactive)) {}
    NativeDebugMemoryOwner& operator=(NativeDebugMemoryOwner&& other) noexcept {
        if (this != &other) { reset(); slot_ = std::exchange(other.slot_, inactive); }
        return *this;
    }
    ~NativeDebugMemoryOwner() { reset(); }
    bool established() const noexcept { return slot_ < process_memory_detail::ownership.slots.size(); }
    void reset() noexcept {
        if (slot_ == inactive) return;
        auto& registry = process_memory_detail::ownership;
        std::lock_guard lock(registry.mutex);
        if (slot_ < registry.slots.size()) {
            auto& slot = registry.slots[slot_];
            if (!--slot.debuggerOwners && !slot.passiveWriters) slot = {};
        }
        else --registry.overflowOwners;
        slot_ = inactive;
        registry.changed.notify_all();
    }
    static NativeDebugMemoryOwner acquire(NativeProcessMemoryIdentity identity) {
        auto& registry = process_memory_detail::ownership;
        NativeDebugMemoryOwner owner;
        std::unique_lock lock(registry.mutex);
        if (identity.pid && identity.creationTime) {
            size_t free = inactive;
            for (size_t i = 0; i < registry.slots.size(); ++i) {
                const auto& slot = registry.slots[i];
                if (!slot.identity.pid && free == inactive) free = i;
                if (slot.identity.pid == identity.pid && slot.identity.creationTime == identity.creationTime) {
                    owner.slot_ = i; break;
                }
            }
            if (owner.slot_ == inactive) owner.slot_ = free;
            if (owner.slot_ != inactive) {
                auto& slot = registry.slots[owner.slot_];
                slot.identity = identity;
                ++slot.debuggerOwners; // blocks new same-process writes before waiting
                registry.changed.wait(lock, [&] { return slot.passiveWriters == 0; });
                return owner;
            }
        }
        // Bounded overflow fails closed without losing a registration or
        // allocating after native debug ownership has already been acquired.
        ++registry.overflowOwners; owner.slot_ = registry.slots.size(); return owner;
    }
private:
    static constexpr size_t inactive = static_cast<size_t>(-1);
    size_t slot_ = inactive;
};

// Registry locking covers bounded lookup/counters only. An admitted passive
// write keeps its exact identity slot until its native transaction finishes;
// debugger startup may wait for it without blocking unrelated process writes.
class PassiveMemoryWriteScope {
public:
    enum class Refusal { None, Busy, DebuggerOwned, IdentityUnavailable, Capacity };
    explicit PassiveMemoryWriteScope(NativeProcessMemoryIdentity identity) {
        auto& registry = process_memory_detail::ownership;
        std::unique_lock lock(registry.mutex, std::try_to_lock);
        if (!lock.owns_lock()) return;
        if (!identity.pid || !identity.creationTime) { refusal_ = Refusal::IdentityUnavailable; return; }
        if (registry.overflowOwners) return;
        size_t free = inactive;
        for (size_t i = 0; i < registry.slots.size(); ++i) {
            const auto& slot = registry.slots[i];
            if (!slot.identity.pid && free == inactive) free = i;
            if (slot.identity.pid != identity.pid || slot.identity.creationTime != identity.creationTime) continue;
            if (slot.debuggerOwners) { refusal_ = Refusal::DebuggerOwned; return; }
            if (slot.passiveWriters) return;
            free = i; break;
        }
        if (free == inactive) { refusal_ = Refusal::Capacity; return; }
        slot_ = free; registry.slots[slot_].identity = identity;
        ++registry.slots[slot_].passiveWriters; refusal_ = Refusal::None;
    }
    PassiveMemoryWriteScope(const PassiveMemoryWriteScope&) = delete;
    PassiveMemoryWriteScope& operator=(const PassiveMemoryWriteScope&) = delete;
    ~PassiveMemoryWriteScope() {
        if (slot_ == inactive) return;
        auto& registry = process_memory_detail::ownership;
        std::lock_guard lock(registry.mutex);
        auto& slot = registry.slots[slot_];
        if (!--slot.passiveWriters && !slot.debuggerOwners) slot = {};
        registry.changed.notify_all();
    }
    explicit operator bool() const noexcept { return refusal_ == Refusal::None; }
    Refusal refusal() const noexcept { return refusal_; }
private:
    static constexpr size_t inactive = static_cast<size_t>(-1);
    size_t slot_ = inactive;
    Refusal refusal_ = Refusal::Busy;
};
} // namespace ds
