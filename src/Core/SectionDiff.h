#pragma once
// Pure section alignment for comparing rebuilt/patched files. Every section
// participates at most once; ambiguous identities stay visibly unmatched.
#include "DiffRegions.h"
#include <algorithm>
#include <map>
#include <span>
#include <string>
#include <utility>

namespace ds {

struct DiffSectionInput {
    std::string name;
    uint64_t address = 0;
    uint64_t offset = 0;
    uint64_t size = 0;
};

struct SectionByteDiff {
    std::string name;
    uint64_t address = 0;
    uint64_t leftOffset = 0, rightOffset = 0;
    size_t leftSize = 0, rightSize = 0;
    bool leftPresent = false, rightPresent = false;
    bool backingTruncated = false;
    ByteDiffScanResult bytes; // offsets are relative to each section's own start
};

struct SectionDiffResult {
    std::vector<SectionByteDiff> sections;
    uint64_t totalDiff = 0;
    size_t unmatched = 0;
    bool cancelled = false;
};

inline bool CompareSectionBytes(std::span<const uint8_t> leftBytes,
                                std::span<const uint8_t> rightBytes,
                                const std::vector<DiffSectionInput>& left,
                                const std::vector<DiffSectionInput>& right,
                                SectionDiffResult& out,
                                const DiffCancelFn& cancelled = {},
                                const DiffProgressFn& progress = {},
                                size_t maxRegions = 50000) {
    out = {};
    constexpr size_t missing = SIZE_MAX;
    std::vector<size_t> partners(left.size(), missing);
    std::vector<bool> used(right.size(), false);
    auto stop = [&] {
        if (cancelled && cancelled()) { out.cancelled = true; return true; }
        return false;
    };

    // Unique name+address first disambiguates repeated .text sections. Then
    // unique names survive layout movement, and unique addresses allow renames.
    // Never pick the first entry from an ambiguous bucket or reuse a candidate.
    for (unsigned tier = 0; tier < 3; ++tier) {
        using Key = std::pair<std::string, uint64_t>;
        struct Bucket { size_t count = 0, index = SIZE_MAX; };
        std::map<Key, Bucket> lkeys, rkeys;
        auto key = [tier](const DiffSectionInput& s) -> Key {
            return { tier == 2 ? std::string{} : s.name, tier == 1 ? 0 : s.address };
        };
        for (size_t i = 0; i < left.size(); ++i) {
            if ((i & 255) == 0 && stop()) return false;
            if (partners[i] != missing || (tier < 2 && left[i].name.empty())) continue;
            auto& entry = lkeys[key(left[i])]; ++entry.count; entry.index = i;
        }
        for (size_t i = 0; i < right.size(); ++i) {
            if ((i & 255) == 0 && stop()) return false;
            if (used[i] || (tier < 2 && right[i].name.empty())) continue;
            auto& entry = rkeys[key(right[i])]; ++entry.count; entry.index = i;
        }
        size_t visited = 0;
        for (const auto& [identity, bucket] : lkeys) {
            if ((visited++ & 255) == 0 && stop()) return false;
            const auto candidate = rkeys.find(identity);
            if (bucket.count != 1 || candidate == rkeys.end() || candidate->second.count != 1) continue;
            partners[bucket.index] = candidate->second.index;
            used[candidate->second.index] = true;
        }
    }

    auto backedSize = [](const DiffSectionInput& s, size_t fileSize) {
        return s.offset < fileSize ? static_cast<size_t>(std::min<uint64_t>(s.size, fileSize - s.offset)) : size_t{0};
    };
    uint64_t work = 0;
    for (size_t i = 0; i < left.size(); ++i) {
        if ((i & 255) == 0 && stop()) return false;
        if (partners[i] != missing)
            work += std::min(backedSize(left[i], leftBytes.size()),
                             backedSize(right[partners[i]], rightBytes.size()));
    }
    uint64_t done = 0;
    size_t retained = 0;
    auto scan = [&](const DiffSectionInput* l, const DiffSectionInput* r) {
        if (stop()) return false;
        SectionByteDiff row;
        row.name = l ? l->name : r->name;
        row.address = l ? l->address : r->address;
        row.leftPresent = l != nullptr;
        row.rightPresent = r != nullptr;
        if (l) {
            row.leftOffset = l->offset;
            row.leftSize = backedSize(*l, leftBytes.size());
            row.backingTruncated = row.leftSize != l->size;
        }
        if (r) {
            row.rightOffset = r->offset;
            row.rightSize = backedSize(*r, rightBytes.size());
            row.backingTruncated |= row.rightSize != r->size;
        }
        if (!l || !r) ++out.unmatched;
        const bool complete = ScanByteDifferences(
            row.leftSize ? leftBytes.data() + row.leftOffset : nullptr, row.leftSize,
            row.rightSize ? rightBytes.data() + row.rightOffset : nullptr, row.rightSize,
            16, 0, maxRegions - retained, row.bytes, cancelled,
            [&](uint64_t current, uint64_t) { if (progress) progress(done + current, work); });
        if (!complete) { out.cancelled = true; return false; }
        done += std::min(row.leftSize, row.rightSize);
        retained += row.bytes.regions.size();
        out.totalDiff += row.bytes.totalDiff;
        out.sections.push_back(std::move(row));
        return true;
    };
    for (size_t i = 0; i < left.size(); ++i)
        if (!scan(&left[i], partners[i] == missing ? nullptr : &right[partners[i]])) return false;
    for (size_t i = 0; i < right.size(); ++i)
        if (!used[i] && !scan(nullptr, &right[i])) return false;
    if (stop()) return false;
    if (progress) progress(work, work);
    return true;
}

} // namespace ds
