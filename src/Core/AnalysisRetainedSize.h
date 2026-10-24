#pragma once
#include <cstddef>
#include <limits>

namespace ds::detail {
// Retained-byte estimates must saturate rather than wrap into cache eligibility.
// Kept separate from allocation so arithmetic boundaries can be tested without
// fabricating impossible container capacities.
constexpr size_t AddAnalysisRetainedBytes(size_t total, size_t amount) noexcept {
    constexpr size_t limit = (std::numeric_limits<size_t>::max)();
    return amount > limit - total ? limit : total + amount;
}

constexpr size_t MultiplyAnalysisRetainedBytes(size_t count, size_t elementSize) noexcept {
    constexpr size_t limit = (std::numeric_limits<size_t>::max)();
    return count != 0 && elementSize > limit / count ? limit : count * elementSize;
}
} // namespace ds::detail
