#pragma once
#include <algorithm>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ds {
using SubstitutionId = uint32_t; // 1-based index; zero is never an event
inline constexpr size_t kSubstitutionEventLimit = 32768;
inline constexpr size_t kSubstitutionParentLimit = 128;
inline constexpr size_t kSubstitutionTextLimit = 4096;
inline constexpr size_t kSubstitutionTotalTextLimit = 4 * 1024 * 1024;
inline constexpr size_t kSubstitutionTotalParentLimit = 262144;

enum class SubstitutionKind : uint8_t { Definition, Constant, Copy, Expression };
struct SubstitutionTrace {
    std::vector<SubstitutionId> roots;
    bool truncated = false;
};
// Sparse partitions for a single-line conditional assignment. Python expands
// this into separate condition/body lines, which must not inherit each other's
// expression substitutions.
struct ConditionalSubstitutionTrace {
    SubstitutionTrace condition;
    SubstitutionTrace body;
};
inline void MergeSubstitutionTrace(SubstitutionTrace& into, const SubstitutionTrace& from) {
    into.truncated |= from.truncated;
    for (SubstitutionId id : from.roots) {
        if (!id || std::find(into.roots.begin(), into.roots.end(), id) != into.roots.end()) continue;
        if (into.roots.size() < kSubstitutionParentLimit) into.roots.push_back(id);
        else into.truncated = true;
    }
    std::sort(into.roots.begin(), into.roots.end());
}
struct SubstitutionEvent {
    SubstitutionKind kind = SubstitutionKind::Definition;
    uint64_t definitionVA = 0;
    bool definitionValid = false;
    uint64_t consumerVA = 0;
    bool consumerValid = false;
    std::string location;
    std::string before;
    std::string replacement;
    uint16_t widthBits = 0;
    std::vector<SubstitutionId> parents;
    bool alternatives = false; // definition parents are alternative reaching definitions
    bool truncated = false;
};
struct SubstitutionReport {
    std::vector<SubstitutionEvent> events;
    bool truncated = false;
    std::string reason;
};
} // namespace ds
