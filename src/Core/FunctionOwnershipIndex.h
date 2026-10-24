#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <utility>
#include <vector>

namespace ds {

// UI-owned address index over explicit entries and actual function chunks.
// A function's entry need not precede every block it owns. The balanced interval
// tree also prunes gaps instead of scanning all earlier function entries.
class FunctionOwnershipIndex {
public:
    static constexpr size_t kNoOwner = (std::numeric_limits<size_t>::max)();
    void clear() { ranges_.clear(); subtreeLast_.clear(); }
    void reserve(size_t count) { ranges_.reserve(count); }
    void add(size_t ownerIndex, uint64_t logicalEntry, uint64_t start, uint64_t count) {
        if (count) ranges_.push_back({start, count, logicalEntry, ownerIndex});
    }
    void finalize() { reset(std::move(ranges_)); }
    size_t owner(uint64_t address) const {
        size_t result = kNoOwner;
        find(address, result);
        return result;
    }
    size_t rangeCount() const { return ranges_.size(); }
    struct Range {
        uint64_t address = 0;
        uint64_t byteSize = 0;
        uint64_t functionEntry = 0;
        size_t functionIndex = 0;
    };

    // Callers supply an entry-sized range even for an otherwise empty function,
    // then its chunks, or its contiguous extent when no chunks are available.
    void reset(std::vector<Range> ranges) {
        ranges.erase(std::remove_if(ranges.begin(), ranges.end(),
            [](const Range& range) { return range.byteSize == 0; }), ranges.end());
        std::sort(ranges.begin(), ranges.end(), [](const Range& a, const Range& b) {
            if (a.address != b.address) return a.address < b.address;
            if (a.functionEntry != b.functionEntry) return a.functionEntry < b.functionEntry;
            if (a.functionIndex != b.functionIndex) return a.functionIndex < b.functionIndex;
            return a.byteSize < b.byteSize;
        });
        ranges_ = std::move(ranges);
        subtreeLast_.resize(ranges_.size());
        if (!ranges_.empty()) build(0, ranges_.size());
    }

    // Prefer an exact entry, then the greatest owning function entry, then the
    // greatest original index. The final tie preserves duplicate-entry lookup.
    // Optional visitedNodes exposes deterministic work bounds to pure tests.
    bool find(uint64_t address, size_t& functionIndex, size_t* visitedNodes = nullptr) const {
        if (visitedNodes) *visitedNodes = 0;
        const Range* best = nullptr;
        query(0, ranges_.size(), address, best, visitedNodes);
        if (!best) return false;
        functionIndex = best->functionIndex;
        return true;
    }

private:
    static uint64_t lastAddress(const Range& range) {
        return range.address + (std::min)(range.byteSize - 1, UINT64_MAX - range.address);
    }

    uint64_t build(size_t begin, size_t end) {
        const size_t middle = begin + (end - begin) / 2;
        uint64_t last = lastAddress(ranges_[middle]);
        if (begin < middle) last = (std::max)(last, build(begin, middle));
        if (middle + 1 < end) last = (std::max)(last, build(middle + 1, end));
        return subtreeLast_[middle] = last;
    }

    static bool preferred(const Range& candidate, const Range& current, uint64_t address) {
        const bool exactCandidate = candidate.functionEntry == address;
        const bool exactCurrent = current.functionEntry == address;
        if (exactCandidate != exactCurrent) return exactCandidate;
        if (candidate.functionEntry != current.functionEntry)
            return candidate.functionEntry > current.functionEntry;
        return candidate.functionIndex > current.functionIndex;
    }

    void query(size_t begin, size_t end, uint64_t address, const Range*& best,
               size_t* visitedNodes) const {
        if (begin == end) return;
        if (visitedNodes) ++*visitedNodes;
        const size_t middle = begin + (end - begin) / 2;
        if (ranges_[begin].address > address || subtreeLast_[middle] < address) return;
        const Range& range = ranges_[middle];
        if (address >= range.address && address - range.address < range.byteSize &&
            (!best || preferred(range, *best, address)))
            best = &range;
        query(begin, middle, address, best, visitedNodes);
        if (range.address <= address)
            query(middle + 1, end, address, best, visitedNodes);
    }

    std::vector<Range> ranges_;
    std::vector<uint64_t> subtreeLast_;
};

} // namespace ds
