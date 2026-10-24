#pragma once
#include "DataFlowControl.h"
#include "DecompileOutput.h"

namespace ds {
using DataFlowDisplayNodeId = uint32_t;
struct DataFlowPresentationOptions {
    bool physicalNames = false, prettyNames = false, foldTemps = false, conditionGloss = false;
    bool inferParameters = false;
    std::string name = "decompiled";
    std::shared_ptr<const FunctionPrototype> prototype;
    bool operator==(const DataFlowPresentationOptions &) const = default;
};
// These nodes describe source control decisions, never parsed output syntax.
// Block emits its owned producers; Transfer retains an exact source edge even
// when a parent Region chooses a structured spelling for that transfer.
struct DataFlowDisplayNode {
    enum class Kind : uint8_t {
        Block,
        Transfer,
        Conditional,
        Switch,
        Loop,
        Return,
        NoReturn,
        Unknown
    } kind = Kind::Unknown;
    size_t block = SIZE_MAX;
    size_t edge = SIZE_MAX;
    size_t join = SIZE_MAX;
    size_t header = SIZE_MAX;
    size_t follow = SIZE_MAX;
    std::vector<DataFlowDisplayNodeId> body, alternate;
    struct Arm {
        size_t edge = SIZE_MAX;
        std::vector<DataFlowDisplayNodeId> body;
        bool operator==(const Arm &) const = default;
    };
    std::vector<Arm> arms;
    bool operator==(const DataFlowDisplayNode &) const = default;
};
struct DataFlowGeneralPresentation {
    std::shared_ptr<const DataFlowControlModel> control;
    std::vector<DataFlowDisplayNode> nodes; // id=index+1, zero invalid
    struct Root {
        size_t block = SIZE_MAX;
        std::vector<DataFlowDisplayNodeId> body;
        bool operator==(const Root &) const = default;
    };
    std::vector<Root> roots;
    std::vector<size_t> immediateDominator, immediatePostDominator;
    struct Loop {
        size_t header = SIZE_MAX, follow = SIZE_MAX;
        std::vector<size_t> blocks;
        bool operator==(const Loop &) const = default;
    };
    std::vector<Loop> loops;
    DataFlowPresentationOptions options;
    std::vector<std::string> valueNames;
    std::vector<DecompilePresentationParameter> parameters;
};
// Every source block is owned by exactly one Block node. Every source edge is
// retained by one Transfer node. Structuring cannot establish value certainty.
bool TryBuildDataFlowGeneralPresentation(std::shared_ptr<const DataFlowControlModel>,
                                         std::shared_ptr<const DataFlowGeneralPresentation> &,
                                         DecompileOutputStatus &, const DataFlowTypedControl & = {},
                                         const DataFlowPresentationOptions & = {});
bool ValidateDataFlowGeneralPresentation(const DataFlowGeneralPresentation &,
                                         DecompileOutputStatus &,
                                         const DataFlowTypedControl & = {});
bool TryRenderDataFlowGeneralPresentation(const DataFlowGeneralPresentation &, bool python,
                                          DecompResult &, DecompileOutputStatus &,
                                          const DataFlowTypedControl & = {},
                                          const DecompilePresentationBindings * = nullptr);
size_t EstimateDataFlowGeneralPresentationBytes(const DataFlowGeneralPresentation &) noexcept;
bool TryDecompileGeneralWithMap(const ControlFlowGraph &, const DecompileOptions &, DecompResult &,
                                DecompileOutputStatus &, const DataFlowTypedControl & = {});
namespace detail {
// Bound source/phi expansion before normalizing eligible default-route input.
// Failure leaves the previously owned IR unchanged.
bool TryPrepareGeneralDecompileIR(const ControlFlowGraph&, const DecompileOptions&,
    std::shared_ptr<const DecompileIRFunction>&, DecompileOutputStatus&,
    const DataFlowTypedControl& = {});
// Internal default-route seam; the IR must be the exact immutable normalization
// of graph/options.target made by this invocation. Input/model budgets still apply.
bool TryDecompileGeneralWithMapPrepared(const ControlFlowGraph&, const DecompileOptions&,
    std::shared_ptr<const DecompileIRFunction>, DecompResult&, DecompileOutputStatus&,
    const DataFlowTypedControl& = {});
void PrepareGeneralDecompileValues(DecompResult &, const ControlFlowGraph &,
                                   const DecompileOptions &);
}
bool ApplyGeneralDecompileValueAnnotations(DecompResult &, const std::vector<ValueAnnotation> &,
                                           const DataFlowTypedControl& = {});
} // namespace ds
