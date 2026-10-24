#pragma once
#include "LiveTextInspection.h"
#include "DebuggerThreadCommands.h"
#include <array>

namespace ds {
// The inspection generation witnesses the exact owned module set. The adapter
// must keep validating that owner; this record borrows no module storage.
struct NativeStackOwner {
    LiveTextInspectionScope inspection;
    DebugThreadIdentity thread;
    bool valid() const noexcept {
        return inspection.generation && inspection.owner.valid() && thread.valid() &&
            thread.tid == inspection.owner.pause.tid &&
            thread.incarnation == inspection.owner.threadIncarnation &&
            DebugTargetIdentityMatches(thread.target, inspection.owner.pause.target);
    }
    bool operator==(const NativeStackOwner& other) const noexcept {
        return inspection.generation == other.inspection.generation && inspection.owner == other.inspection.owner && thread == other.thread;
    }
};
struct NativeStackScope { NativeStackOwner owner; uint64_t generation = 0; };
enum class NativeStackState { Known, Partial, Unavailable, Deferred, Stale, OutOfRange };
struct NativeStackValue {
    NativeStackState state = NativeStackState::Unavailable;
    std::optional<RuntimeVA> address;
    uint64_t value = 0;
    uint8_t width = 0, bytesRead = 0;
    bool known() const noexcept { return state == NativeStackState::Known; }
};
struct NativeStackAction {
    NativeStackScope scope;
    RuntimeVA address;
    uint64_t original = 0;
    uint8_t width = 0;
    size_t row = 0;
};
struct NativeStackLimits {
    unsigned readsPerFrame = 32, fullChecksPerFrame = 65, probesPerFrame = 512;
};

class NativeStackObservation {
    friend struct StackObservationUiTestAccess;
public:
    static constexpr size_t maxRows = 128;
    explicit NativeStackObservation(NativeStackLimits limits = {}) : limits_(limits) {}
    // Callbacks are synchronous and may reenter or retire this controller.
    struct Reader {
        void* context = nullptr;
        bool (*current)(void*, bool fullContext) = nullptr;
        size_t (*read)(void*, RuntimeVA, void*, size_t) = nullptr;
    };
    void beginFrame(uint64_t) noexcept;
    bool observe(const NativeStackOwner&) noexcept;
    void reset() noexcept;
    bool owns(const NativeStackScope& scope) const noexcept { return owner_.valid() && generation_ == scope.generation && owner_ == scope.owner; }
    NativeStackScope scope() const noexcept { return {owner_, generation_}; }
    NativeStackValue value(const NativeStackScope&, size_t row, Reader);
    std::optional<NativeStackAction> prepareAction(const NativeStackScope&, size_t row, Reader);
    bool validateAction(const NativeStackAction&, Reader);
    const char* diagnostic() const noexcept { return diagnostic_; }
    unsigned readsThisFrame() const noexcept { return reads_; }
    unsigned fullChecksThisFrame() const noexcept { return fullChecks_; }
    unsigned probesThisFrame() const noexcept { return probes_; }
    size_t retainedCount() const noexcept;
    size_t retainedBytes() const noexcept { return sizeof(*this); }
    static std::optional<RuntimeVA> address(const NativeStackOwner&, size_t row) noexcept;
private:
    struct Record { NativeStackValue value; uint64_t frame = 0; bool retained = false; };
    bool current(const NativeStackScope&, Reader, bool full);
    NativeStackValue capture(const NativeStackScope&, size_t, Reader, bool fresh);
    NativeStackLimits limits_;
    NativeStackOwner owner_;
    std::array<Record,maxRows> rows_{};
    uint64_t generation_ = 1, frame_ = 0, validatedGeneration_ = 0, validatedFrame_ = 0;
    unsigned reads_ = 0, fullChecks_ = 0, probes_ = 0;
    bool haveFrame_ = false;
    const char* diagnostic_ = "";
};
} // namespace ds
