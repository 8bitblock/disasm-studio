#pragma once
#include "AnalysisOutputs.h"
#include "DocumentNavigation.h"
#include <array>
#include <atomic>
#include <functional>
#include <list>
#include <optional>

namespace ds {
struct StaticDecompileOwner {
    DocumentId document;
    uint64_t imageGeneration = 0, imageRevision = 0, epoch = 0;
    DecoderConfig decoder;
    // Owner-thread object witness only, never dereferenced by adoption or a
    // worker. Admission validates this same live object before the executor
    // captures its immutable snapshot. Document/image generations prevent reuse.
    const BinaryFile* image = nullptr;
    bool valid() const noexcept { return bool(document) && imageGeneration && epoch && image; }
    bool operator==(const StaticDecompileOwner&) const = default;
};
struct StaticDecompileScope {
    StaticDecompileOwner owner;
    uint64_t generation = 0, function = 0, end = 0;
    uint64_t boundedGeneration = 0;
    DecompileRepresentationLevel representation = DecompileRepresentationLevel::High;
    bool bounded = false, ownershipTruncated = false;
    std::vector<FunctionChunk> chunks;
    bool valid() const noexcept;
    bool operator==(const StaticDecompileScope&) const noexcept;
};
struct StaticDecompileLimits {
    size_t cacheEntries = 16, cacheBytes = 32u << 20;
    // Includes canonical current/cached results and externally pinned handles,
    // including retired handles. Separately from AnalysisService and UI copies.
    size_t retainedResultBytes = 32u << 20, singleResultBytes = 32u << 20;
    size_t metadataBytes = 32u << 20, metadataRows = 100000, chunks = 8192;
};
enum class StaticDecompileState : uint8_t {
    Idle, Pending, Ready, Cancelled, Failed, Overloaded, Unowned
};
const char* StaticDecompileStateText(StaticDecompileState) noexcept;
struct StaticDecompileStorage { std::atomic_size_t bytes{0}, entries{0}; };
struct StaticDecompileResult {
    StaticDecompileScope scope;
    DecompResult result;
    size_t bytes = 0;
    ~StaticDecompileResult();
private:
    std::shared_ptr<StaticDecompileStorage> storage;
    friend class StaticDecompileController;
};
using StaticDecompileHandle = std::shared_ptr<const StaticDecompileResult>;

// Synchronous owner-thread request orchestration. AnalysisService alone owns
// worker execution/image snapshots. There is no thread, join or executor here.
class StaticDecompileController {
public:
    explicit StaticDecompileController(StaticDecompileLimits limits = {});
    StaticDecompileController(const StaticDecompileController&) = delete;
    StaticDecompileController& operator=(const StaticDecompileController&) = delete;
    void retire() noexcept;
    void synchronize(StaticDecompileOwner owner) noexcept;
    void ownershipPending() noexcept;
    void ownershipAvailable(bool available) noexcept;
    bool waitingForOwnership() const noexcept { return ownershipPending_; }
    bool hasOwnership() const noexcept { return ownershipValid_; }
    void authorizeBounded(uint64_t cursor) noexcept;
    void retireBounded() noexcept;
    bool boundedAuthorized(uint64_t cursor, bool ownedFunction) noexcept;
    void refresh() noexcept;
    uint64_t generation() const noexcept { return generation_; }
    uint64_t boundedGeneration() const noexcept { return boundedGeneration_; }
    const StaticDecompileOwner& owner() const noexcept { return owner_; }
    StaticDecompileState state() const noexcept { return state_; }
    bool pending() const noexcept { return state_ == StaticDecompileState::Pending; }
    const char* diagnostic() const noexcept { return StaticDecompileStateText(state_); }
    StaticDecompileHandle current() const noexcept { return current_; }
    size_t retainedBytes() const noexcept { return storage_->bytes.load(); }

    // Call only after immutable source/name/prototype/binding preparation. The
    // callback synchronously hands this exact request to AnalysisService, which
    // captures the image on the same owner before returning. A throwing launch
    // terminally refuses this attempt; no per-frame automatic resubmission.
    bool request(StaticDecompileScope scope, DecompileAnalysisRequest request,
                 const std::function<void(DecompileAnalysisRequest)>& submit) noexcept;
    bool matchesSelection(const StaticDecompileScope& scope) const noexcept;
    bool terminalFor(const StaticDecompileScope& scope) const noexcept;
    bool accept(AnalysisResult& result, const StaticDecompileOwner& current) noexcept;
    void idle(bool executorBusy) noexcept;
    void fail(StaticDecompileState state = StaticDecompileState::Failed) noexcept;

    // Metadata stamps are exact source witnesses. Immutable per-function values
    // are compared exactly so ordinary A -> B -> A keeps the LRU valid.
    struct Metadata {
        StaticDecompileOwner owner;
        uint64_t project = ~0ull, symbols = ~0ull, function = 0;
        std::shared_ptr<const DecompileBindingContext> bindings;
        bool seen = false;
    };
    const Metadata& metadata() const noexcept { return metadata_; }
    bool bindingsCurrent(StaticDecompileOwner, uint64_t project, uint64_t symbols, uint64_t function) noexcept;
    bool publishBindings(StaticDecompileOwner, uint64_t project, uint64_t symbols,
                         uint64_t function, std::shared_ptr<const DecompileBindingContext> bindings,
                         std::string symbolPrototype = {}) noexcept;
    void invalidateMetadataStamp() noexcept { metadata_.project = ~0ull; }
    bool admitBindings(const std::vector<ValueAnnotation>& annotations, const TypeRegistry& types,
                       const std::vector<SymbolLocal>& locals = {}) noexcept;

    class NameBuilder {
    public:
        void add(uint64_t address, const std::string& name);
        void noreturn(uint64_t address);
    private:
        explicit NameBuilder(const StaticDecompileLimits& limits) : limits_(limits) {}
        const StaticDecompileLimits& limits_;
        DecompileNameMap names_;
        std::vector<uint64_t> noreturn_;
        size_t rows_ = 0, planned_ = 0;
        friend class StaticDecompileController;
    };
    bool captureNames(uint64_t functions, uint32_t names,
                      const std::function<void(NameBuilder&)>& capture) noexcept;
    void retireNames() noexcept;
    std::shared_ptr<const DecompileNameMap> names() const noexcept { return names_; }
    std::shared_ptr<const std::vector<uint64_t>> noreturnTargets() const noexcept { return noreturn_; }

private:
    struct Ticket { uint64_t id = 0; StaticDecompileScope scope; };
    struct CacheEntry { StaticDecompileHandle value; size_t bytes = 0; };
    StaticDecompileHandle lookup(const StaticDecompileScope&) noexcept;
    void remember(StaticDecompileHandle) noexcept;
    StaticDecompileLimits limits_;
    std::shared_ptr<StaticDecompileStorage> storage_;
    StaticDecompileOwner owner_;
    uint64_t generation_ = 1, selected_ = 0, boundedGeneration_ = 1;
    uint64_t boundedCursor_ = 0;
    bool boundedValid_ = false, bypass_ = false, ownershipPending_ = false, ownershipValid_ = false;
    StaticDecompileState state_ = StaticDecompileState::Idle;
    std::optional<StaticDecompileScope> selection_;
    struct Attempt {
        StaticDecompileOwner owner;
        uint64_t generation=0,function=0,end=0,boundedGeneration=0;
        DecompileRepresentationLevel representation=DecompileRepresentationLevel::High;
        bool bounded=false,valid=false;
    } attempt_;
    std::array<std::optional<Ticket>, 16> requests_;
    size_t nextSlot_ = 0;
    StaticDecompileHandle current_;
    std::list<CacheEntry> cache_;
    Metadata metadata_;
    struct FunctionMetadata {
        uint64_t function = 0;
        std::shared_ptr<const DecompileBindingContext> bindings;
        std::string symbolPrototype;
        size_t bytes = 0;
    };
    std::array<FunctionMetadata,32> functionMetadata_{};
    size_t functionMetadataCount_ = 0, functionMetadataBytes_ = 0;
    void clearMetadataRecords() noexcept;
    size_t measureBindings(const std::vector<ValueAnnotation>&, const TypeRegistry&,
                           const std::vector<SymbolLocal>&) const noexcept;
    std::shared_ptr<const DecompileNameMap> names_;
    std::shared_ptr<const std::vector<uint64_t>> noreturn_;
    uint64_t namesFunctions_ = ~0ull;
    uint32_t namesGeneration_ = ~0u;
    friend struct StaticDecompileTestAccess;
    friend struct StaticDecompileUiFixtureAccess;
};
} // namespace ds
