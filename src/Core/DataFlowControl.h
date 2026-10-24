#pragma once
#include "DataFlowTyped.h"

namespace ds {
enum class DataFlowControlKind : uint8_t {
    Unknown, Fallthrough, Jump, Conditional, Return, NoReturnCall, Indirect, Switch
};
enum class DataFlowEdgeKind : uint8_t { Taken, Fallthrough, Case, Default, Unclassified };
struct DataFlowControlEdge {
    DataFlowEdgeKind kind = DataFlowEdgeKind::Unclassified;
    uint64_t target = 0;
    bool targetValid = false;
    size_t block = SIZE_MAX;
    int64_t caseValue = 0;
    bool operator==(const DataFlowControlEdge&) const = default;
};
struct DataFlowPhiCopy {
    DecompileIRValueId destination = 0, source = 0;
    uint32_t temporary = 0;
    uint16_t widthBits = 0;
    bool memory = false, flags = false;
    // Decoder special registers with unknown scalar width retain exact edge
    // identity, but never become fabricated integer copy values.
    bool opaque = false;
    bool operator==(const DataFlowPhiCopy&) const = default;
};
struct DataFlowEdgeCopies {
    size_t predecessor = SIZE_MAX, destination = SIZE_MAX;
    bool externalEntry = false;
    std::vector<DataFlowPhiCopy> copies;
    bool operator==(const DataFlowEdgeCopies&) const = default;
};
struct DataFlowControlBlock {
    DataFlowControlKind kind = DataFlowControlKind::Unknown;
    size_t operationBegin = 0, operationEnd = 0, transfer = SIZE_MAX;
    // The predicate is sampled at transfer, before architectural delay slots;
    // edge copies happen only after the complete block body has executed.
    size_t predicate = SIZE_MAX;
    uint64_t sourceVA = 0;
    bool sourceValid = false;
    uint8_t delaySlots = 0;
    bool root = false, retainedIsland = false, edgesComplete = false;
    DecompileIRValueId returnValue = 0;
    uint16_t returnBits = 0;
    std::vector<DataFlowControlEdge> edges;
    bool operator==(const DataFlowControlBlock&) const = default;
};
struct DataFlowControlModel {
    std::shared_ptr<const DataFlowTypedModel> producers;
    std::vector<DataFlowControlBlock> blocks;
    std::vector<DataFlowEdgeCopies> copies;
    size_t entryBlock = SIZE_MAX;
    bool topologyComplete = false;
};

// This model records all source blocks, roots, switches and external/unknown
// edges. Structural completeness never establishes known machine values.
bool TryBuildDataFlowControl(std::shared_ptr<const DataFlowTypedModel>,
    std::shared_ptr<const DataFlowControlModel>&, DecompileOutputStatus&,
    const DataFlowTypedControl& = {});
bool ValidateDataFlowControl(const DataFlowControlModel&, DecompileOutputStatus&,
    const DataFlowTypedControl& = {});

// General shadow control output. Both languages consume the same immutable
// producers/edges. Unknown machine effects remain explicit helper barriers;
// this is not the product's structured/readability presentation yet.
bool TryRenderDataFlowControl(const DataFlowControlModel&, bool python,
    DecompResult&, DecompileOutputStatus&, const DataFlowTypedControl& = {});

struct DataFlowEvaluatedCopy {
    DecompileIRValueId destination = 0;
    uint64_t value = 0;
};
// Evaluate one explicitly selected owned edge's Phi copies. The callback reads
// the complete pre-copy state once per source; output is published atomically.
// Selecting an edge here is not a proof of its branch/switch predicate.
DataFlowEvaluationStatus EvaluateDataFlowEdgeCopies(const DataFlowControlModel&,
    size_t predecessor, size_t destination, bool externalEntry,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)>&,
    std::vector<DataFlowEvaluatedCopy>&, const DataFlowTypedControl& = {});
namespace detail {
// A proved near return consumes its stack/IP transfer as control; this never
// admits an unknown effect or an unrelated architectural register write.
bool DataFlowReturnOwnsControlEffects(const DecompileIRFunction&, size_t block, size_t instruction);
}
} // namespace ds
