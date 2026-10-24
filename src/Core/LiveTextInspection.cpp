#include "LiveTextInspection.h"
#include <algorithm>
#include <new>

namespace ds {
void LiveTextInspection::reset() noexcept {
    owner_ = {}; std::vector<LiveInspectionModule>().swap(modules_); entries_.clear(); retainedBytes_ = sizeof(*this);
    if (!++generation_) ++generation_;
    validatedGeneration_ = 0;
    diagnostic_ = "";
    // Scope churn in one frame must not replenish the native-read budget.
}
bool LiveTextInspection::beginFrame(uint64_t frame) noexcept {
    if (!haveFrame_ || frame_ != frame) { haveFrame_ = true; frame_ = frame; captures_ = 0; enrichments_ = 0; validations_ = 0; return true; }
    return false;
}
bool LiveTextInspection::validateMemory(const LiveTextInspectionScope& scope,
    LiveInspectionMemoryObservation observed) noexcept {
    if (observed.valid && !observed.pending) {
        if (!owns(scope)) return false;
        if (observed.revision == scope.owner.memoryObservationRevision) return true;
    }
    reset();
    diagnostic_ = observed.pending ? "Inspection unavailable while target memory mutation or repair is pending."
        : "Inspection memory changed or its current native observation is unavailable.";
    return false;
}
uint64_t LiveTextInspection::touch() noexcept {
    if (!++clock_) {
        // No ticket carries LRU order; compact ranks safely on the owner thread.
        for (auto& entry : entries_) entry.second.use = 0;
        clock_ = 1;
    }
    return clock_;
}
bool LiveTextInspection::observe(const LiveTextInspectionOwner& owner,
    std::span<const LiveInspectionModule> modules) {
    return observeModules(owner, ModuleView{modules.data(), modules.size(), [](const void* data, size_t i) noexcept {
        return static_cast<const LiveInspectionModule*>(data)[i];
    }});
}
bool LiveTextInspection::observeModules(const LiveTextInspectionOwner& owner, ModuleView modules) {
    if (owner.memoryMutationPending) {
        reset(); diagnostic_ = "Inspection unavailable while target memory mutation or repair is pending."; return false;
    }
    if (!owner.valid() || modules.size > limits_.modules || (modules.size && !modules.at)) {
        reset(); diagnostic_ = "Inspection capture has no current owner or exceeds its module limit.";
        return false;
    }
    bool sameModules = modules.size == modules_.size();
    for (size_t i=0;i<modules.size;++i) {
        const auto module=modules.at(modules.context,i);
        if (!module.loadGeneration || (module.size && module.size - 1 > UINT64_MAX - module.base.value())) {
            reset(); diagnostic_ = "Inspection module identity is incomplete."; return false;
        }
        sameModules &= i < modules_.size() && module == modules_[i];
    }
    if (owns(owner) && sameModules) return true;
    auto priorSymbolRevision = owner;
    priorSymbolRevision.symbolRevision = owner_.symbolRevision;
    if (sameModules && owner.symbolGeneration && owner.symbolRevision && owner_.symbolRevision &&
        priorSymbolRevision == owner_ &&
        std::any_of(entries_.begin(), entries_.end(), [](const auto& row) { return row.second.pending; })) {
        // A symbol completion changes no captured bytes/registers/modules. Keep
        // only explicitly pending fallbacks so enrichment can finish without
        // another native read. All other changes still retire the observation.
        for (auto it=entries_.begin(); it!=entries_.end();) {
            if (it->second.pending) ++it;
            else { retainedBytes_-=it->second.retained; it=entries_.erase(it); }
        }
        owner_=owner; if (!++generation_) ++generation_;
        validatedGeneration_=0; diagnostic_=""; return true;
    }
    if (limits_.retainedBytes < sizeof(*this) ||
        modules.size > (limits_.retainedBytes - sizeof(*this)) / sizeof(LiveInspectionModule)) {
        reset(); diagnostic_ = "Inspection module storage exceeds its retained limit."; return false;
    }
    try {
        std::vector<LiveInspectionModule> prepared;
        prepared.reserve(modules.size);
        for(size_t i=0;i<modules.size;++i) prepared.push_back(modules.at(modules.context,i));
        if (prepared.capacity() > (limits_.retainedBytes - sizeof(*this)) / sizeof(LiveInspectionModule)) {
            reset(); diagnostic_ = "Inspection module capacity exceeds its retained limit."; return false;
        }
        reset(); owner_ = owner; modules_.swap(prepared);
        retainedBytes_ += modules_.capacity() * sizeof(LiveInspectionModule); return true;
    } catch (const std::bad_alloc&) {
        reset(); diagnostic_ = "Inspection owner allocation failed; prior observations retired."; return false;
    }
}
std::optional<std::string_view> LiveTextInspection::find(const LiveTextInspectionScope& scope,
    LiveInspectionTextKind kind, RuntimeVA address) {
    if (!owns(scope)) return {};
    const auto found = entries_.find({kind, address});
    if (found == entries_.end()) return {};
    found->second.use = touch(); return found->second.text;
}
std::optional<std::string_view> LiveTextInspection::capture(const LiveTextInspectionScope& scope,
    LiveInspectionTextKind kind, RuntimeVA address,
    Provider provider) {
    if (auto cached = find(scope, kind, address)) return cached;
    if (!owns(scope) || !haveFrame_ || !provider.read) return {};
    if (captures_ >= limits_.capturesPerFrame) {
        diagnostic_ = "Inspection hints deferred by the per-frame capture budget."; return {};
    }
    ++captures_;
    const auto generation = generation_;
    try {
        auto result = provider.read(provider.context);
        if (!result || generation != generation_ || !owns(scope)) return {};
        // Charge actual string capacity and conservative map-node/allocator storage.
        constexpr size_t fixed = sizeof(std::pair<const Key, Entry>) + 8 * sizeof(void*) + 32;
        if (!limits_.entries || result->size() > limits_.textBytes ||
            result->capacity() > SIZE_MAX - fixed - 1 ||
            fixed + result->capacity() + 1 > limits_.retainedBytes -
                (sizeof(*this) + modules_.capacity() * sizeof(LiveInspectionModule))) {
            diagnostic_ = "Inspection text exceeds its retained storage limit."; return {};
        }
        const size_t retained = fixed + result->capacity() + 1;
        // Prepare the node before eviction. Refused allocation preserves old hints.
        std::map<Key, Entry> prepared;
        prepared.emplace(Key{kind, address}, Entry{std::move(*result), touch(), retained});
        while (!entries_.empty() && (entries_.size() >= limits_.entries ||
            retainedBytes_ > limits_.retainedBytes - retained)) {
            const auto oldest = std::min_element(entries_.begin(), entries_.end(),
                [](const auto& a, const auto& b) { return a.second.use < b.second.use; });
            retainedBytes_ -= oldest->second.retained; entries_.erase(oldest);
        }
        const auto inserted = entries_.insert(prepared.extract(prepared.begin()));
        if (!inserted.inserted) return inserted.position->second.text;
        retainedBytes_ += retained; diagnostic_ = "";
        return inserted.position->second.text;
    } catch (const std::bad_alloc&) {
        diagnostic_ = "Inspection capture allocation failed; no observation published."; return {};
    }
}
void LiveTextInspection::deferEnrichment(const LiveTextInspectionScope& scope,
    LiveInspectionTextKind kind, RuntimeVA address) noexcept {
    if (!owns(scope) || !haveFrame_) return;
    const auto found=entries_.find({kind,address});
    if (found==entries_.end()) return;
    found->second.pending=true; found->second.attemptedFrame=frame_;
}
bool LiveTextInspection::enrichmentPending(const LiveTextInspectionScope& scope,
    LiveInspectionTextKind kind, RuntimeVA address) const noexcept {
    if (!owns(scope)) return false;
    const auto found=entries_.find({kind,address});
    return found!=entries_.end() && found->second.pending;
}
std::optional<std::string_view> LiveTextInspection::enrich(const LiveTextInspectionScope& scope,
    LiveInspectionTextKind kind, RuntimeVA address, EnrichmentProvider provider) {
    if (!owns(scope) || !haveFrame_) return {};
    auto found=entries_.find({kind,address});
    if (found==entries_.end()) return {};
    if (!found->second.pending || found->second.attemptedFrame==frame_ || !provider.read)
        return find(scope,kind,address);
    if (enrichments_>=limits_.capturesPerFrame) {
        diagnostic_="Inspection enrichment deferred by the per-frame budget.";
        return find(scope,kind,address);
    }
    ++enrichments_; found->second.attemptedFrame=frame_;
    try {
        auto result=provider.read(provider.context);
        if (!owns(scope)) return {};
        found=entries_.find({kind,address});
        if (found==entries_.end()) return {};
        if (result.text) {
            constexpr size_t fixed=sizeof(std::pair<const Key,Entry>)+8*sizeof(void*)+32;
            const size_t ownerBytes=sizeof(*this)+modules_.capacity()*sizeof(LiveInspectionModule);
            if (result.text->size()>limits_.textBytes || result.text->capacity()>SIZE_MAX-fixed-1 ||
                fixed+result.text->capacity()+1>limits_.retainedBytes-ownerBytes) {
                diagnostic_="Inspection enrichment exceeds its retained storage limit.";
                return find(scope,kind,address);
            }
            const size_t retained=fixed+result.text->capacity()+1;
            while (retainedBytes_-found->second.retained>limits_.retainedBytes-retained) {
                auto oldest=entries_.end();
                for (auto it=entries_.begin();it!=entries_.end();++it)
                    if (it!=found && (oldest==entries_.end() || it->second.use<oldest->second.use)) oldest=it;
                if (oldest==entries_.end()) return find(scope,kind,address);
                retainedBytes_-=oldest->second.retained; entries_.erase(oldest);
            }
            retainedBytes_=retainedBytes_-found->second.retained+retained;
            found->second.text.swap(*result.text); found->second.retained=retained;
        }
        found->second.pending=result.pending; diagnostic_="";
        return find(scope,kind,address);
    } catch (const std::bad_alloc&) {
        diagnostic_="Inspection enrichment allocation failed; captured text retained.";
        return find(scope,kind,address);
    }
}
} // namespace ds
