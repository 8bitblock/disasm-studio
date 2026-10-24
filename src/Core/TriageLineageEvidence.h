#pragma once
#include "TriageLocalEvidence.h"

namespace ds::detail {
// Immutable address/call-write index shared by the scalar and reply producers.
// It contains no mutable report and owns the exact local/function prerequisite.
struct TriageLineageIndex {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageLocalEvidence> local;
    std::unordered_map<uint64_t,size_t> summaryByFunction;
    std::unordered_map<uint64_t,std::unordered_set<uint64_t>> writeCallsitesByFunction;
    bool summaryForTarget(const TriageSourceOwner&,uint64_t,size_t&) const;
    const std::unordered_set<uint64_t>& writes(uint64_t function) const;
};
std::shared_ptr<const TriageLineageIndex> BuildTriageLineageIndex(
    const TriageSourceOwner&,std::shared_ptr<const TriageLocalEvidence>,
    const std::function<bool()>& cancelled,TriageReducerLimits budget={});

struct TriageScalarCallEvidence {
    TriageApiEvidenceId call;
    bool returnLineageAnalysisAttempted=false,returnLineageComplete=true;
    std::string returnLineageIncompleteReason;
    std::vector<CrackmeTriageReturnDecisionInput> returnDecisions;
};
struct TriageScalarEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageLineageIndex> index;
    std::vector<TriageScalarCallEvidence> calls;
    std::vector<AuthorizationDecisionInput> decisions;
    bool apiCallsComplete=true,decisionsComplete=true;
};
std::shared_ptr<const TriageScalarEvidence> BuildTriageScalarEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriageLineageIndex>,
    IDisassembler&,const std::function<bool()>& cancelled,TriageReducerLimits budget={});

struct TriageReplyCallEvidence {
    TriageApiEvidenceId call;
    bool replyDecisionAnalysisAttempted=false,replyDecisionsComplete=true;
    std::string replyDecisionIncompleteReason;
    std::vector<CrackmeTriageReplyDecisionInput> replyDecisions;
};
struct TriageStateDecisionLink {
    TriageStateOperationId operation;
    size_t decisionIndex=0;
    AuthorizationBranch branch=AuthorizationBranch::Taken;
    bool valid=false;
};
struct TriageReplyEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageScalarEvidence> scalar;
    std::vector<TriageReplyCallEvidence> calls;
    std::vector<AuthorizationDecisionInput> decisions;
    std::vector<TriageReplyDecisionKey> replyKeys;
    std::vector<TriageStateDecisionLink> stateLinks;
    bool apiCallsComplete=true,decisionsComplete=true;
};
std::shared_ptr<const TriageReplyEvidence> BuildTriageReplyEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriageScalarEvidence>,
    IDisassembler&,const std::function<bool()>& cancelled,TriageReducerLimits budget={});

// Prepare a compatibility input in isolation. Validation precedes assembly and
// failure cannot change any prerequisite or the coordinator's accepted report.
struct TriagePreparedEvidence {
    TriageReducerUsage usage;
    TriageSourceOwner source;
    std::vector<CrackmeTriageApiCallInput> apiCalls;
    std::vector<PersistentStateOperationInput> stateOperations;
    std::vector<AuthorizationDecisionInput> decisions;
    std::vector<TriageReplyDecisionKey> replyKeys;
    bool apiCallsComplete=true,decisionsComplete=true,stateOperationsComplete=true;
};
TriagePreparedEvidence PrepareTriageEvidence(const TriageSourceOwner&,
    const std::shared_ptr<const TriageLocalEvidence>&,
    const std::shared_ptr<const TriageScalarEvidence>&,
    const std::shared_ptr<const TriageReplyEvidence>&,
    const std::function<bool()>& cancelled,TriageReducerLimits budget={});
} // namespace ds::detail
