#pragma once
//
// FunctionOwnershipIndex.h
// Exact, dependency-light lookup for non-contiguous function ownership.
// Logical entries are deliberately separate from owned ranges: a compiler may
// place a cold chunk below the function entry, so an entry-only binary search
// cannot answer containment correctly.
//


#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

namespace ds {

class FunctionOwnershipIndex {
public:
    static constexpr size_t kNoOwner = (std::numeric_limits<size_t>::max)();

    void clear() {
        ranges_.clear();
        prefixMaxLast_.clear();
    }

    void reserve(size_t rangeCount) { ranges_.reserve(rangeCount); }

    void add(size_t owner, uint64_t logicalEntry,
             uint64_t rangeStart, uint64_t byteCount) {
        if (!byteCount) return;
        const uint64_t delta = byteCount - 1;
        const uint64_t room = (std::numeric_limits<uint64_t>::max)() - rangeStart;
        const uint64_t last = delta > room
            ? (std::numeric_limits<uint64_t>::max)()
            : rangeStart + delta;
        ranges_.push_back({rangeStart, last, byteCount, logicalEntry, owner});
    }

    void finalize() {
        std::sort(ranges_.begin(), ranges_.end(), [](const Range& left,
                                                     const Range& right) {
            if (left.start != right.start) return left.start < right.start;
            if (left.last != right.last) return left.last < right.last;
            if (left.logicalEntry != right.logicalEntry)
                return left.logicalEntry < right.logicalEntry;
            return left.owner < right.owner;
        });
        prefixMaxLast_.resize(ranges_.size());
        uint64_t maximum = 0;
        for (size_t i = 0; i < ranges_.size(); ++i) {
            maximum = (std::max)(maximum, ranges_[i].last);
            prefixMaxLast_[i] = maximum;
        }
    }

    // Ambiguous overlapping ownership preserves Binary View's historical rule:
    // prefer the greatest logical function entry, then the greatest stable input
    // index for duplicate entries. The result is independent of range sort order.
    size_t owner(uint64_t address) const {
        size_t position = static_cast<size_t>(std::upper_bound(
            ranges_.begin(), ranges_.end(), address,
            [](uint64_t value, const Range& range) {
                return value < range.start;
            }) - ranges_.begin());

        size_t bestOwner = kNoOwner;
        uint64_t bestEntry = 0;
        while (position) {
            --position;
            const Range& range = ranges_[position];
            const bool contains = address >= range.start &&
                address - range.start < range.byteCount;
            if (contains &&
                (bestOwner == kNoOwner || range.logicalEntry > bestEntry ||
                 (range.logicalEntry == bestEntry && range.owner > bestOwner))) {
                bestOwner = range.owner;
                bestEntry = range.logicalEntry;
            }
            if (!position || prefixMaxLast_[position - 1] < address) break;
        }
        return bestOwner;
    }

    size_t rangeCount() const { return ranges_.size(); }

private:
    struct Range {
        uint64_t start = 0;
        uint64_t last = 0;
        uint64_t byteCount = 0;
        uint64_t logicalEntry = 0;
        size_t owner = kNoOwner;
    };

    std::vector<Range> ranges_;
    std::vector<uint64_t> prefixMaxLast_;
};

} // namespace ds
