#pragma once
#include "TriageImageEvidence.h"
#include "FuncAnnotate.h"

namespace ds::detail {
struct TriageFunctionFacts {
    size_t sourceIndex=0;
    uint64_t address=0;
    std::string name;
    ControlFlowGraph graph;
    FuncAnnotations annotations;
    // Indices survive construction/moves; no observation points into a moved row.
    std::vector<size_t> orderedCalls;
};
struct TriageFunctionEvidence;
struct TriageFunctionId {
    std::shared_ptr<const TriageFunctionEvidence> owner;
    size_t index=0;
};
struct TriageCallId { TriageFunctionId function; size_t index=0; };
struct TriageFunctionEvidence {
    TriageSourceOwner source;
    std::shared_ptr<const TriageImageEvidence> image;
    std::vector<TriageFunctionFacts> functions;
    const TriageFunctionFacts& get(const TriageSourceOwner& expected,const TriageFunctionId&) const;
    const ApiCallObservation& get(const TriageSourceOwner& expected,const TriageCallId&) const;
};
std::shared_ptr<const TriageFunctionEvidence> BuildTriageFunctionEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriageImageEvidence>,
    IDisassembler&,const std::function<bool()>& cancelled);
} // namespace ds::detail
