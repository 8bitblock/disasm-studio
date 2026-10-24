// Pure stress/adversarial coverage for virtual rows and function ownership indexes.
#include "Core/ListingVirtualIndex.h"
#include "Core/FunctionOwnershipIndex.h"

#include <cstdio>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(x, msg) do { if (!(x)) { std::printf("FAIL: %s\n", msg); ++g_fail; } } while (0)

static void checkFunctionOwnership() {
    FunctionOwnershipIndex index;
    size_t owner = 0;
    index.reset({{0x100, 1, 0x100, 0}, {0x40, 8, 0x100, 0}, {0x100, 8, 0x100, 0},
                 {0x40, 1, 0x40, 1}, {0x200, 1, 0x200, 2}, {0x44, 2, 0x200, 2},
                 {0x200000, 16, 0x100, 0}});
    CHECK(index.find(0x41, owner) && owner == 0, "owned chunks can precede their function entry");
    CHECK(index.find(0x40, owner) && owner == 1, "an exact entry outranks a shared backward chunk");
    CHECK(index.find(0x44, owner) && owner == 2, "shared chunks prefer the greatest function entry");
    CHECK(index.find(0x46, owner) && owner == 0, "overlap end is exclusive");
    CHECK(!index.find(0x48, owner) && !index.find(0x108, owner), "gaps between owned chunks stay unowned");
    CHECK(index.find(0x200008, owner) && owner == 0, "distant forward chunks retain their owner");
    CHECK(index.find(0x200, owner) && owner == 2 && !index.find(0x201, owner),
          "an entry remains valid without a contiguous body");
    index.reset({{0, 1, 0, 0}, {0, 1, 0, 1}, {UINT64_MAX - 2, 8, 4, 2},
                 {UINT64_MAX, 1, UINT64_MAX, 3}, {1, 0, 1, 4}});
    CHECK(index.find(0, owner) && owner == 1, "VA-zero duplicate entries prefer the greatest original index");
    CHECK(!index.find(1, owner), "zero-length ranges do not own bytes");
    CHECK(index.find(UINT64_MAX - 1, owner) && owner == 2, "terminal chunk extent never wraps");
    CHECK(index.find(UINT64_MAX, owner) && owner == 3, "terminal exact entry outranks a containing chunk");
    index.reset({});
    CHECK(!index.find(0, owner), "rebuilding an empty inventory retires old ownership");

    std::vector<FunctionOwnershipIndex::Range> sparse;
    constexpr size_t count = 65536;
    sparse.reserve(count);
    for (size_t i = 0; i < count; ++i)
        sparse.push_back({static_cast<uint64_t>(i) * 32, 8,
                          static_cast<uint64_t>(i) * 32, i});
    index.reset(std::move(sparse));
    size_t visited = 0;
    CHECK(!index.find((count - 2) * 32 + 16, owner, &visited) && visited <= 40,
          "a late sparse gap prunes the interval tree instead of scanning prior functions");
    CHECK(index.find((count - 2) * 32 + 4, owner, &visited) && owner == count - 2 && visited <= 40,
          "a sparse hit uses bounded tree traversal");
    CHECK(!index.find(count * 32, owner, &visited) && visited == 1,
          "a miss beyond all extents is rejected at the root");

    // Compare arbitrary overlapping and backward ranges with the direct policy,
    // independent of the tree's ordering and pruning decisions.
    std::vector<FunctionOwnershipIndex::Range> ranges;
    uint64_t random = 0x51A7;
    auto next = [&] { return random = random * 6364136223846793005ull + 1; };
    for (size_t i = 0; i < 512; ++i) {
        const uint64_t entry = next() % 4096;
        ranges.push_back({entry, 1, entry, i});
        ranges.push_back({next() % 4096, 1 + next() % 48, entry, i});
    }
    index.reset(ranges);
    for (uint64_t address = 0; address < 4160; ++address) {
        const FunctionOwnershipIndex::Range* expected = nullptr;
        for (const auto& range : ranges) {
            if (address < range.address || address - range.address >= range.byteSize) continue;
            const bool exact = range.functionEntry == address;
            const bool previousExact = expected && expected->functionEntry == address;
            if (!expected || (exact && !previousExact) ||
                (exact == previousExact && (range.functionEntry > expected->functionEntry ||
                 (range.functionEntry == expected->functionEntry && range.functionIndex > expected->functionIndex))))
                expected = &range;
        }
        const bool found = index.find(address, owner);
        CHECK(found == (expected != nullptr) && (!found || owner == expected->functionIndex),
              "interval lookup agrees with independent overlap/entry precedence");
    }
}

int main() {
    checkFunctionOwnership();
    std::vector<VirtualListingItem> items;
    items.reserve(20000);
    for (size_t i = 0; i < 20000; ++i)
        items.push_back({ 1000, 0x100000ull + i * 0x1000ull, 0x1000 });
    items[7].rows = 0;
    items[8].rows = 3;
    items[15].rows = 1;
    items[16].rows = 2049;

    ListingVirtualIndex index;
    index.reset(items);
    CHECK(index.totalRows() > 19000000ull, "millions of virtual rows remain 64-bit/indexed");

    ListingVirtualIndex::Location loc;
    CHECK(index.locate(index.rowOfItem(8), loc) && loc.item == 8 && loc.localRow == 0,
          "locate skips a zero-row item across a Fenwick power-of-two boundary");
    CHECK(index.locate(index.rowOfItem(16) + 2048, loc) && loc.item == 16 && loc.localRow == 2048,
          "locate handles exact tail around 16-item Fenwick transition");
    CHECK(!index.locate(index.totalRows(), loc), "global row end is exclusive");

    const uint64_t before17 = index.rowOfItem(17);
    CHECK(index.updateRows(8, 8193), "estimated page weight can become a larger exact weight");
    CHECK(index.rowOfItem(17) == before17 + 8190,
          "increasing one page shifts later prefixes by the exact delta");
    CHECK(index.locate(index.rowOfItem(8) + 8192, loc) && loc.item == 8 && loc.localRow == 8192,
          "updated page tail maps exactly");
    CHECK(index.updateRows(8, 2), "exact page weight can shrink after rematerialization");
    CHECK(index.locate(index.rowOfItem(8) + 1, loc) && loc.item == 8 && loc.localRow == 1,
          "shrunk page maps without stale Fenwick sums");

    // Capture the top row while an earlier page still has an estimated weight,
    // then shrink that page as lazy upward scrolling materializes it.  Reusing
    // the stale global row would land in the following page; descriptor-relative
    // reconciliation must keep the viewport in the page the user entered.
    ListingVirtualIndex reverse;
    reverse.reset({ { 12, 0x1000, 0x1000 }, { 12, 0x2000, 0x1000 },
                    { 12, 0x3000, 0x1000 } });
    ListingVirtualIndex::Location beforeShrink;
    CHECK(reverse.locate(reverse.rowOfItem(1) + 10, beforeShrink) &&
          beforeShrink.item == 1 && beforeShrink.localRow == 10,
          "reverse-scroll anchor is captured relative to its estimated page");
    const uint64_t staleGlobalRow = reverse.rowOfItem(1) + beforeShrink.localRow;
    CHECK(reverse.updateRows(1, 6), "preceding lazy page accepts its smaller exact weight");
    CHECK(reverse.locate(staleGlobalRow, loc) && loc.item == 2,
          "stale global clipper row demonstrates the forward-page bounce");
    uint64_t reconciledRow = UINT64_MAX;
    CHECK(reverse.reconcile(beforeShrink, reconciledRow) &&
          reverse.locate(reconciledRow, loc) && loc.item == 1 && loc.localRow == 5,
          "reverse-scroll anchor clamps inside the newly materialized page");

    // The common viewport case is a page *after* the descriptor whose estimate
    // changes. Preserve both the owning descriptor and its exact local row while
    // one or more preceding pages settle, in either direction.
    ListingVirtualIndex preceding;
    preceding.reset({ { 12, 0x1000, 0x1000 }, { 12, 0x2000, 0x1000 },
                       { 12, 0x3000, 0x1000 } });
    ListingVirtualIndex::Location stableViewport;
    CHECK(preceding.locate(preceding.rowOfItem(2) + 7, stableViewport) &&
          stableViewport.item == 2 && stableViewport.localRow == 7,
          "viewport anchor is captured after an estimated predecessor");
    const uint64_t staleAfterPredecessor = preceding.rowOfItem(2) + 7;
    CHECK(preceding.updateRows(1, 3),
          "preceding page can shrink when upward scrolling materializes it");
    const bool staleStillMapped = preceding.locate(staleAfterPredecessor, loc);
    CHECK(!staleStillMapped || loc.item != 2 || loc.localRow != 7,
          "stale global row drifts or leaves the index when a predecessor shrinks");
    CHECK(preceding.reconcile(stableViewport, reconciledRow) &&
          preceding.locate(reconciledRow, loc) && loc.item == 2 && loc.localRow == 7,
          "reconciliation preserves descriptor/local row after predecessor shrink");
    CHECK(preceding.updateRows(1, 30) &&
          preceding.reconcile(stableViewport, reconciledRow) &&
          preceding.locate(reconciledRow, loc) && loc.item == 2 && loc.localRow == 7,
          "reconciliation also preserves the viewport after predecessor growth");

    ListingVirtualIndex emptied;
    emptied.reset({ { 4, 0x4000, 0x1000 }, { 3, 0x5000, 0x1000 },
                    { 2, 0x6000, 0x1000 } });
    ListingVirtualIndex::Location emptyAnchor;
    CHECK(emptied.locate(5, emptyAnchor) && emptyAnchor.item == 1,
          "empty-page reconciliation fixture captures the middle descriptor");
    CHECK(emptied.updateRows(1, 0) && emptied.reconcile(emptyAnchor, reconciledRow) &&
          emptied.locate(reconciledRow, loc) && loc.item == 0 && loc.localRow == 3,
          "a page that becomes empty anchors to the closest preceding row");

    size_t owner = 0;
    CHECK(index.itemForAddress(0x100000, owner) && owner == 0,
          "address span includes its first byte");
    CHECK(index.itemForAddress(0x100fff, owner) && owner == 0,
          "address span includes its final byte");
    CHECK(index.itemForAddress(0x101000, owner) && owner == 1,
          "address span end is exclusive and selects the following page");

    ListingVirtualIndex overlaps;
    overlaps.reset({ { 1, 0x4000, 0x1000 }, { 1, 0x4000, 0x80 },
                     { 0, 0x5000, 0x100 }, { 2, 0, 0 } });
    CHECK(overlaps.itemForAddress(0x4040, owner) && owner == 1,
          "same-address overlaps prefer the smallest containing span");
    CHECK(overlaps.itemForAddress(0x4080, owner) && owner == 0,
          "small overlap end is exclusive and falls back to the larger span");
    CHECK(overlaps.itemForAddress(0x5000, owner) && owner == 2,
          "zero-row item can still own an address span");
    overlaps.reset({ { 1, 0x4000, 0x1000 }, { 1, 0x4800, 0x10 } });
    CHECK(overlaps.itemForAddress(0x4900, owner) && owner == 0,
          "failed greatest-start group falls back to an earlier enclosing span");

    overlaps.reset({ { 1, UINT64_MAX - 2, 3 }, { 1, UINT64_MAX - 1, 1 } });
    CHECK(overlaps.itemForAddress(UINT64_MAX, owner) && owner == 0,
          "terminal address remains contained when a later non-containing span is skipped");
    overlaps.reset({ { 1, UINT64_MAX, 1 } });
    CHECK(overlaps.itemForAddress(UINT64_MAX, owner) && owner == 0,
          "single-byte span at UINT64_MAX is addressable");

    if (g_fail) { std::printf("listing_virtual_index_test: %d failure(s)\n", g_fail); return 1; }
    std::printf("listing_virtual_index_test: all checks passed\n");
    return 0;
}
