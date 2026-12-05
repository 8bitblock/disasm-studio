#pragma once
#include "ListingPage.h"
#include "ListingVirtualIndex.h"
#include <map>
#include <optional>
#include <span>
#include <set>

namespace ds {

struct ListingTopologyOwner {
    ListingInstructionScope scope;
    uint64_t imageRevision = 0, imageHash = 0, epoch = 0;
    bool operator==(const ListingTopologyOwner&) const = default;
};
struct ListingTopologyStamp {
    ListingTopologyOwner owner;
    uint64_t functions = 0, strings = 0, layout = 0;
    bool stringsLive = false;
    bool operator==(const ListingTopologyStamp&) const = default;
};
struct ListingPrefixTicket {
    ListingTopologyOwner owner;
    uint64_t id = 0, layout = 0, generation = 0;
    uint64_t begin = 0, target = 0, pageBase = 0, readBytes = 0;
    bool operator==(const ListingPrefixTicket&) const = default;
};
struct ListingPageRow { ListRowR row; int insnIndex = -1; };
struct ListingDecodedPage {
    std::vector<Instruction> insns;
    std::vector<ListingPageRow> rows;
    uint64_t lastUse = 0;
    bool boundaryExact = true;
    size_t retainedBytes() const;
};

// These callbacks supply facts only. The controller chooses address ranges,
// decode budgets, prefix provenance, page ownership and publication order.
// A read is borrowed for the duration of the call and must contain no more than
// requested bytes. No callback may mutate/reenter this controller.
struct ListingTopologyAccess {
    ListingTopologyOwner owner;
    IDisassembler* decoder = nullptr;
    std::function<const uint8_t*(uint64_t, size_t, size_t&)> read;
    std::function<std::optional<uint32_t>(uint64_t, uint64_t)> formatPrefix;
    std::function<bool(uint64_t)> functionStart, named;
    std::function<bool(const Instruction&, uint64_t&)> directTarget;
};

struct ListingTopologyLimits {
    size_t descriptors = 2097152;
    size_t topologyBytes = 512u * 1024u * 1024u;
    size_t pages = 96;
    size_t pageBytes = 16u * 1024u * 1024u;
    size_t cacheBytes = 64u * 1024u * 1024u;
    size_t checkpoints = 262144;
    size_t targets = 262144;
};

class ListingTopologyController {
    friend struct DebuggerViewUiFixtureAccess;
public:
    using ListRow = ListRowR;
    using CodePageRow = ListingPageRow;
    using CodePageCache = ListingDecodedPage;
    explicit ListingTopologyController(ListingTopologyLimits limits = {}) : limits_(limits) {}

    const std::vector<ListRow>& rows() const { return listRows_; }
    const ListingVirtualIndex& index() const { return listingRowsIndex_; }
    const auto& pages() const { return codePageCache_; }
    const auto& roots() const { return codePageRootCheckpoints_; }
    const auto& prefixes() const { return codePagePrefixSkip_; }
    const auto& regions() const { return codePageRegionFirst_; }
    bool provisional(size_t owner) const { return codePagePrefixEstimated_.count(owner) != 0; }
    uint64_t codeBytes() const { return listingCodeBytes_; }
    uint64_t codePages() const { return listingCodePages_; }
    uint64_t generation() const { return listingTopologyGeneration_; }
    uint64_t layoutRevision() const { return listingLayoutRevision_; }
    bool topologyPending() const { return listingTopologyPending_; }
    const ListingTopologyOwner& owner() const { return owner_; }
    const std::string& diagnostic() const { return diagnostic_; }
    size_t retainedCacheBytes() const;
    size_t retainedTopologyBytes() const;
    size_t rootLimit() const { return limits_.checkpoints; }
    size_t descriptorLimit() const { return limits_.descriptors; }
    size_t pendingCount() const { return codePagePrefixPending_.size(); }
    bool needsBuild(const ListingTopologyStamp& stamp) const { return !listBuilt_ || !(stamp == listStamp_); }
    void acknowledgeBuild(const ListingTopologyStamp& stamp) { listBuilt_ = true; listStamp_ = stamp; }
    void invalidateBuild() { listBuilt_ = false; }
    // Retire every decoded claim after a committed edit even if rebuilding
    // presentation fails to allocate. Topology can be rebuilt on a later frame.
    void retireDecodeAuthority() noexcept;
    void advanceLayout();
    void functionsChanged(const ListingTopologyOwner& owner);

    // Publication is transactional: all normalization, indexing and root storage
    // is prepared before replacing the old snapshot. Rejection preserves it.
    bool publish(const ListingTopologyStamp& requested, const ListingTopologyStamp& current,
                 std::span<const ListRow> rows, std::span<const uint64_t> roots,
                 bool omitStrings = false);
    bool reset(const ListingTopologyOwner&, std::span<const uint64_t> roots, bool clearLocations = false);
    void clear(const ListingTopologyOwner&, bool built = false);
    bool removeStringRows(const ListingTopologyOwner&, std::span<const uint64_t> roots);
    bool invalidatePatchedSpan(const ListingTopologyOwner&, uint64_t address, size_t byteCount);
    void invalidatePageRows(uint64_t address);
    void absorbTarget(uint64_t address);

    const CodePageCache* ensurePage(const ListingTopologyAccess&, size_t descriptor);
    const CodePageCache* touchPage(size_t descriptor);
    bool locateAddress(const ListingTopologyAccess&, uint64_t address, uint64_t& row, bool instructionOnly = false);
    bool findInstructionOwner(const ListingTopologyAccess&, size_t descriptor, uint64_t address,
                              size_t& owner, int& instruction);
    bool boundaryExact(uint64_t address) const;
    // Taking a ticket does not retire its pending ownership. Completion/failure
    // can retire only that exact ticket, never a newer attempt for the same page.
    std::vector<ListingPrefixTicket> takeRequests();
    std::optional<ListingPrefixTicket> requestTicket(uint64_t id) const {
        for (const auto& pending : codePagePrefixPending_) if (pending.second.id == id) return pending.second;
        return {};
    }
    bool completePrefix(const ListingPrefixTicket&, const ListingPrefixResult* result);

    bool weightsChanged() const { return listingWeightsChanged_; }
    void settleWeights() { listingWeightsChanged_ = false; }
    void beginViewport();
    void rememberViewport(uint64_t address) { listingViewportAnchorVA_ = address; listingViewportAnchorValid_ = true; }
    bool anchorPending() const { return listingAnchorPending_; }
    uint64_t anchorAddress() const { return listingAnchorVA_; }
    void restoreAnchor(uint64_t address) { listingAnchorVA_ = address; listingAnchorPending_ = true; }
    void cancelAnchor() { listingAnchorPending_ = false; }
    void clearAnchors() { listingViewportAnchorValid_ = listingAnchorPending_ = false; viewportRowHeight_ = 0; }
    void reflowRows(float height) {
        if (viewportRowHeight_ > 0 && (height > viewportRowHeight_ + 0.01f || height < viewportRowHeight_ - 0.01f) &&
            listingViewportAnchorValid_ && !listingAnchorPending_) restoreAnchor(listingViewportAnchorVA_);
        viewportRowHeight_ = height;
    }
    bool takeBoundaryChanges() { const bool changed = boundariesChanged_; boundariesChanged_ = false; return changed; }

private:
    bool resolvePrefix(const ListingTopologyAccess&, size_t descriptor);
    const CodePageCache* materialize(const ListingTopologyAccess&, size_t descriptor);
    void invalidateMaterializedPage(size_t descriptor);
    uint64_t estimatedRows(const ListRow&) const;
    bool prepareIndex(std::span<const uint64_t> roots);
    bool setPrefix(size_t descriptor, uint32_t skip, bool estimated, bool root = false);
    size_t decodeSpan(size_t descriptor, size_t lookahead) const;
    void updateWeight(size_t descriptor, uint64_t rows);
    bool matches(const ListingTopologyAccess& access) const { return access.owner == owner_ && access.decoder && access.read; }
    void nextGeneration();
    bool fail(const char* reason) { diagnostic_ = reason; return false; }
    ListingTopologyLimits limits_;
    ListingTopologyOwner owner_;
    ListingTopologyStamp listStamp_;
    std::string diagnostic_;
    std::vector<ListRow> listRows_;
    bool listBuilt_ = false;
    uint64_t listingCodeBytes_ = 0, listingCodePages_ = 0;
    ListingVirtualIndex listingRowsIndex_;
    std::map<size_t, CodePageCache> codePageCache_;
    std::map<size_t, uint32_t> codePagePrefixSkip_;
    std::set<size_t> codePageRootCheckpoints_, codePagePrefixEstimated_;
    std::map<uint32_t, size_t> codePageRegionFirst_;
    std::map<size_t, ListingPrefixTicket> codePagePrefixPending_;
    std::vector<ListingPrefixTicket> outgoing_;
    std::set<uint64_t> listingLocTargets_;
    uint64_t codePageUseClock_ = 0, nextRequestId_ = 1;
    uint64_t listingTopologyGeneration_ = 1, listingLayoutRevision_ = 1;
    bool listingTopologyPending_ = false, boundariesChanged_ = false;
    bool listingWeightsChanged_ = false, listingAnchorPending_ = false;
    bool listingViewportAnchorValid_ = false;
    uint64_t listingAnchorVA_ = 0, listingViewportAnchorVA_ = 0;
    float viewportRowHeight_ = 0;
};
} // namespace ds
