#pragma once
// Shared, bounded machine-effect evidence. A field name is analyst metadata,
// not proof of the gameplay meaning of a memory access.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ds {
enum class BehaviorFieldOperation : uint8_t {
    Read, Assign, Increase, Decrease, Compare, Test, SetBits, ClearBits
};

struct BehaviorFact {
    uint64_t functionVA = 0;
    uint64_t instructionVA = 0;
    bool instructionValid = false;
    uint64_t fieldId = 0;
    uint64_t typeId = 0;
    uint64_t bindingId = 0;
    std::string subject;
    std::string value;
    std::string condition;
    std::string evidence;
    BehaviorFieldOperation operation = BehaviorFieldOperation::Read;
    bool analystNamed = true;
    std::vector<uint64_t> contributingVAs;
};

struct BehaviorFactReport {
    std::vector<BehaviorFact> facts;
    size_t analyzedFunctions = 0;
    bool complete = false;
    std::string scope;
};

inline constexpr size_t kMaxBehaviorFactsPerFunction = 256;
inline constexpr size_t kMaxBehaviorReportFacts = 4096;

inline const char* BehaviorOperationName(BehaviorFieldOperation operation) {
    switch (operation) {
        case BehaviorFieldOperation::Read: return "reads";
        case BehaviorFieldOperation::Assign: return "sets";
        case BehaviorFieldOperation::Increase: return "adds to";
        case BehaviorFieldOperation::Decrease: return "subtracts from";
        case BehaviorFieldOperation::Compare: return "compares";
        case BehaviorFieldOperation::Test: return "checks bits in";
        case BehaviorFieldOperation::SetBits: return "sets bits in";
        case BehaviorFieldOperation::ClearBits: return "clears bits in";
    }
    return "accesses";
}

inline std::string BehaviorSummary(const BehaviorFact& fact) {
    const std::string subject = fact.subject.empty() ? "an unresolved memory location" : fact.subject;
    std::string result;
    switch (fact.operation) {
        case BehaviorFieldOperation::Read: result = "Reads " + subject; break;
        case BehaviorFieldOperation::Assign:
            result = "Sets " + subject + (fact.value.empty() ? "" : " to " + fact.value); break;
        case BehaviorFieldOperation::Increase:
            result = "Adds " + (fact.value.empty() ? "a value" : fact.value) + " to " + subject; break;
        case BehaviorFieldOperation::Decrease:
            result = "Subtracts " + (fact.value.empty() ? "a value" : fact.value) + " from " + subject; break;
        case BehaviorFieldOperation::Compare:
            result = "Compares " + subject + (fact.value.empty() ? "" : " with " + fact.value); break;
        case BehaviorFieldOperation::Test:
            result = "Checks bits in " + subject + (fact.value.empty() ? "" : " using " + fact.value); break;
        case BehaviorFieldOperation::SetBits:
            result = "Sets bits in " + subject + (fact.value.empty() ? "" : " using " + fact.value); break;
        case BehaviorFieldOperation::ClearBits:
            result = "Clears bits in " + subject + (fact.value.empty() ? "" : " using " + fact.value); break;
    }
    if (!fact.condition.empty()) result += " when " + fact.condition;
    return result;
}
} // namespace ds
