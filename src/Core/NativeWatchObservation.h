#pragma once
#include "Cond.h"
#include "DebuggerCommand.h"
#include "DocumentNavigation.h"
#include "RegisterState.h"
#include <map>
#include <optional>
#include <span>
#include <vector>
#include <type_traits>

namespace ds {
struct WatchIntentIdentity {
    DocumentId document;
    uint64_t imageGeneration = 0, watchGeneration = 0;
    bool valid() const noexcept { return bool(document) && imageGeneration; }
    bool operator==(const WatchIntentIdentity&) const = default;
};
struct NativeWatchOwner {
    WatchIntentIdentity intent;
    uint64_t imageRevision = 0, projectRevision = 0;
    DebugPauseIdentity pause;
    Registers registers;
    uint64_t memoryRevision = 0;
    bool is32 = false, memoryPending = false;
    bool valid() const noexcept { return intent.valid() && pause.valid() && registers.rip == pause.rip && !memoryPending; }
    bool operator==(const NativeWatchOwner&) const = default;
};
struct NativeWatchScope { NativeWatchOwner owner; uint64_t generation = 0; };
enum class WatchValueState { Known, ParseError, UnsupportedRegister, Unavailable, Deferred, Stale };
struct NativeWatchValue {
    WatchValueState state = WatchValueState::Unavailable;
    uint64_t value = 0;
    uint8_t width = 0;
    bool known() const noexcept { return state == WatchValueState::Known; }
    int64_t signedValue() const noexcept;
};
struct NativeWatchLimits {
    size_t expressions = 4096, results = 512, retainedBytes = 2u * 1024u * 1024u;
    unsigned evaluationsPerFrame = 64, readsPerFrame = 32, nativeChecksPerFrame = 129;
};

// Saved expression intent remains with DocumentContext. This owner binds its
// immutable compiled grammar to native registers and retains display observations.
// No expression or retained result grants target mutation authority.
class NativeWatchObservation {
    friend struct NativeWatchObservationUiTestAccess;
public:
    explicit NativeWatchObservation(NativeWatchLimits limits = {}) : limits_(limits) {}
    bool bind(WatchIntentIdentity, std::span<const CondOperand>, const std::vector<bool>& parsed);
    bool observe(const NativeWatchOwner&);
    void reset() noexcept;
    void beginFrame(uint64_t) noexcept;
    bool owns(const NativeWatchScope& scope) const noexcept { return owner_.valid() && scope.generation == generation_ && scope.owner == owner_; }
    NativeWatchScope scope() const noexcept { return {owner_, generation_}; }
    const char* diagnostic() const noexcept { return diagnostic_; }
    size_t retainedBytes() const noexcept { return retainedBytes_; }
    size_t resultCount() const noexcept { return results_.size(); }
    unsigned evaluationsThisFrame() const noexcept { return evaluations_; }
    unsigned readsThisFrame() const noexcept { return reads_; }
    unsigned nativeChecksThisFrame() const noexcept { return validations_; }
    // Cheap native probe precedes each cache use; busy/unknown is a refusal.
    bool validateMemory(const NativeWatchScope&, uint64_t revision, bool pending, bool valid) noexcept;
    template<class F> bool validate(const NativeWatchScope& scope, F&& validator) {
        if (!owns(scope) || !haveFrame_) return false;
        if (validatedGeneration_ == generation_ && validatedFrame_ == frame_) return true;
        if (validations_ >= limits_.nativeChecksPerFrame) {
            diagnostic_ = "Watch validation deferred by its frame budget."; return false;
        }
        ++validations_;
        if (!validator() || !owns(scope)) {
            if (owns(scope)) { retire(); diagnostic_ = "Watch native context changed or is unavailable."; }
            return false;
        }
        validatedGeneration_ = generation_; validatedFrame_ = frame_; return true;
    }
    struct Reader {
        void* context = nullptr;
        std::optional<uint64_t> (*read)(void*, RuntimeVA, unsigned) = nullptr;
        // Native adapters revalidate before/after every newly evaluated result.
        // They must also validateMemory before each retained hit and validate
        // full context once per unchanged scope/frame. Native register edits
        // participate in the observation revision alongside byte mutations.
        // Pure already-owned data providers may omit this callback.
        bool (*current)(void*) = nullptr;
    };
    NativeWatchValue evaluate(const NativeWatchScope&, size_t row, Reader);
    template<class F> requires (!std::is_same_v<std::remove_cvref_t<F>, Reader>)
    NativeWatchValue evaluate(const NativeWatchScope& scope, size_t row, F&& reader) {
        return evaluate(scope, row, Reader{&reader, [](void* context, RuntimeVA address, unsigned bytes) {
            return (*static_cast<std::remove_reference_t<F>*>(context))(address, bytes);
        }});
    }
private:
    struct BoundOperand {
        CondTerm kind = CondTerm::Number;
        uint64_t number = 0;
        int64_t displacement = 0;
        uint64_t Registers::* field = nullptr;
        uint8_t width = 0, offset = 0;
        bool baseIsRegister = false, parsed = false, available32 = true;
    };
    struct Result { NativeWatchValue value; uint64_t frame = 0, use = 0; };
    static BoundOperand bindOperand(const CondOperand&, bool parsed);
    void retire() noexcept;
    uint64_t touch() noexcept;
    void retain(size_t, NativeWatchValue);
    NativeWatchLimits limits_;
    WatchIntentIdentity intent_;
    std::vector<BoundOperand> programs_;
    NativeWatchOwner owner_;
    std::map<size_t, Result> results_;
    size_t retainedBytes_ = sizeof(NativeWatchObservation);
    uint64_t generation_ = 1, frame_ = 0, clock_ = 0;
    uint64_t validatedGeneration_ = 0, validatedFrame_ = 0;
    unsigned evaluations_ = 0, reads_ = 0, validations_ = 0;
    bool haveFrame_ = false;
    const char* diagnostic_ = "";
};
} // namespace ds
