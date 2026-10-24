#pragma once
#include "DebuggerCommand.h"
#include "DocumentNavigation.h"
#include "RegisterState.h"
#include "../Disasm/IDisassembler.h"
#include <map>
#include <optional>
#include <span>
#include <type_traits>

namespace ds {
struct LiveTextInspectionOwner {
    DebugPauseIdentity pause;
    uint64_t threadIncarnation = 0;
    Registers registers;
    bool is32 = false;
    uint64_t liveRevision = 0;
    uint64_t memoryObservationRevision = 0;
    bool memoryMutationPending = false;
    DocumentId document;
    uint64_t imageGeneration = 0, imageRevision = 0, projectRevision = 0;
    uint64_t namesRevision = 0, symbolOptionsRevision = 0;
    uint64_t functionNamesRevision = 0, functionsRevision = 0, symbolRevision = 0, symbolGeneration = 0;
    bool imageMapped = false;
    RuntimeVA mappedImageBase{};
    uint64_t mappedImageSize = 0;
    DecoderConfig decoder;
    bool valid() const noexcept { return pause.valid() && threadIncarnation && registers.rip == pause.rip && bool(document) && imageGeneration && !memoryMutationPending; }
    bool operator==(const LiveTextInspectionOwner&) const = default;
};
struct LiveInspectionModule {
    RuntimeVA base;
    uint64_t size = 0, loadGeneration = 0;
    bool operator==(const LiveInspectionModule&) const = default;
};
enum class LiveInspectionTextKind { Pointer, InlineString, RegisterString };
struct LiveTextInspectionScope {
    LiveTextInspectionOwner owner;
    uint64_t generation = 0;
};
struct LiveInspectionMemoryObservation {
    uint64_t revision = 0;
    bool pending = false, valid = false;
};
struct LiveInspectionLimits {
    size_t modules = 4096, entries = 512, textBytes = 4096;
    size_t retainedBytes = 2u * 1024u * 1024u;
    unsigned capturesPerFrame = 32;
};

// Display observations only: a cached description grants no action/byte authority.
// The adapter supplies an exact native observation or nullopt after failure/stale
// ownership. Empty text is a known "no description" result, not zero-filled bytes.
class LiveTextInspection {
public:
    explicit LiveTextInspection(LiveInspectionLimits limits = {}) : limits_(limits) {}
    struct ModuleView {
        const void* context = nullptr;
        size_t size = 0;
        LiveInspectionModule (*at)(const void*, size_t) noexcept = nullptr;
    };
    bool observe(const LiveTextInspectionOwner&, std::span<const LiveInspectionModule>);
    bool observeModules(const LiveTextInspectionOwner&, ModuleView);
    void reset() noexcept;
    bool owns(const LiveTextInspectionOwner& owner) const noexcept { return owner_.valid() && owner == owner_; }
    bool owns(const LiveTextInspectionScope& scope) const noexcept { return scope.generation == generation_ && owns(scope.owner); }
    LiveTextInspectionScope scope() const noexcept { return {owner_, generation_}; }
    std::span<const LiveInspectionModule> modules() const noexcept { return modules_; }
    const LiveTextInspectionOwner& owner() const noexcept { return owner_; }
    const char* diagnostic() const noexcept { return diagnostic_; }
    size_t size() const noexcept { return entries_.size(); }
    size_t retainedBytes() const noexcept { return retainedBytes_; }
    unsigned capturesThisFrame() const noexcept { return captures_; }
    unsigned enrichmentsThisFrame() const noexcept { return enrichments_; }
    bool beginFrame(uint64_t frame) noexcept;
    // Cheap native observation is checked on every hit. Busy/unknown or pending
    // memory cannot reuse a once-per-frame full-register validation.
    bool validateMemory(const LiveTextInspectionScope&, LiveInspectionMemoryObservation) noexcept;
    // At most once per unchanged scope/frame. A failing validator retires all
    // observations. Scope churn cannot replenish either native-call budget.
    template<class F> bool validate(const LiveTextInspectionScope& scope, F&& validator) {
        if (!owns(scope) || !haveFrame_) return false;
        if (validatedGeneration_ == generation_ && validatedFrame_ == frame_) return true;
        if (validations_ >= limits_.capturesPerFrame + uint64_t{1}) {
            diagnostic_ = "Inspection validation deferred by the per-frame budget."; return false;
        }
        ++validations_;
        if (!validator() || !owns(scope)) {
            reset(); diagnostic_ = "Inspection pause changed or native registers are unavailable."; return false;
        }
        validatedGeneration_ = generation_; validatedFrame_ = frame_; return true;
    }
    // Borrowed text remains valid only until the next mutating cache operation.
    std::optional<std::string_view> find(const LiveTextInspectionScope&,
        LiveInspectionTextKind, RuntimeVA);
    // Borrowed callback; synchronous only. Capturing a large ownership scope
    // never allocates a std::function before the budget/admission check.
    struct Provider { void* context = nullptr; std::optional<std::string> (*read)(void*) = nullptr; };
    std::optional<std::string_view> capture(const LiveTextInspectionScope&,
        LiveInspectionTextKind, RuntimeVA,
        Provider provider);
    template<class F> std::optional<std::string_view> capture(const LiveTextInspectionScope& scope,
        LiveInspectionTextKind kind, RuntimeVA address, F&& provider) {
        return capture(scope, kind, address, Provider{&provider, [](void* context) {
            return (*static_cast<std::remove_reference_t<F>*>(context))();
        }});
    }
    // Pending metadata never turns a captured fallback into a permanent hit.
    // Retrying enrichment performs no native byte capture, once per entry/frame
    // and at most capturesPerFrame times across all entries and scope churn.
    void deferEnrichment(const LiveTextInspectionScope&, LiveInspectionTextKind, RuntimeVA) noexcept;
    bool enrichmentPending(const LiveTextInspectionScope&, LiveInspectionTextKind, RuntimeVA) const noexcept;
    struct Enrichment { std::optional<std::string> text; bool pending = false; };
    struct EnrichmentProvider { void* context=nullptr; Enrichment (*read)(void*)=nullptr; };
    std::optional<std::string_view> enrich(const LiveTextInspectionScope&, LiveInspectionTextKind,
        RuntimeVA, EnrichmentProvider);
    template<class F> std::optional<std::string_view> enrich(const LiveTextInspectionScope& scope,
        LiveInspectionTextKind kind, RuntimeVA address, F&& provider) {
        return enrich(scope, kind, address, EnrichmentProvider{&provider, [](void* context) {
            return (*static_cast<std::remove_reference_t<F>*>(context))();
        }});
    }
private:
    using Key = std::pair<LiveInspectionTextKind, RuntimeVA>;
    struct Entry {
        std::string text; uint64_t use = 0; size_t retained = 0;
        bool pending = false; uint64_t attemptedFrame = 0;
    };
    uint64_t touch() noexcept;
    LiveInspectionLimits limits_;
    LiveTextInspectionOwner owner_;
    std::vector<LiveInspectionModule> modules_;
    std::map<Key, Entry> entries_;
    size_t retainedBytes_ = sizeof(LiveTextInspection);
    uint64_t generation_ = 1, clock_ = 0, frame_ = 0;
    uint64_t validatedGeneration_ = 0, validatedFrame_ = 0, validations_ = 0;
    bool haveFrame_ = false;
    unsigned captures_ = 0, enrichments_ = 0;
    const char* diagnostic_ = "";
};
} // namespace ds
