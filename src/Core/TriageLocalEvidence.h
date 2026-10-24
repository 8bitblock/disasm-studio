#pragma once
#include "TriageFunctionEvidence.h"
#include "TriageEvidenceBudget.h"

namespace ds::detail {
struct TriageReplyDecisionKey {
    size_t decisionIndex=0;
    uint64_t callsite=0,comparison=0,decision=0,function=0;
};
struct TriageLocalLimits {
    CrackmeTriageLimits calls;
    AuthorizationAnalysisLimits authorization;
    bool apiCallsComplete=true,decisionsComplete=true,stateOperationsComplete=true;
};
struct TriageLocalEvidence;
struct TriageApiEvidenceId {
    std::shared_ptr<const TriageLocalEvidence> owner;
    size_t index=0;
};
struct TriageStateOperationId {
    std::shared_ptr<const TriageLocalEvidence> owner;
    size_t index=0;
};
struct TriageLocalDecisionId {
    std::shared_ptr<const TriageLocalEvidence> owner;
    size_t index=0;
};
struct TriageLocalEvidence {
    TriageReducerUsage usage;
    TriageSourceOwner source;
    std::shared_ptr<const TriageFunctionEvidence> functions;
    TriageLocalLimits limits;
    std::vector<CrackmeTriageApiCallInput> apiCalls;
    std::vector<PersistentStateOperationInput> stateOperations;
    std::vector<AuthorizationDecisionInput> decisions;
    std::vector<TriageReplyDecisionKey> replyKeys;
    bool apiCallsComplete=true,decisionsComplete=true,stateOperationsComplete=true;
    const CrackmeTriageApiCallInput& get(const TriageSourceOwner&,const TriageApiEvidenceId&) const;
    const PersistentStateOperationInput& get(const TriageSourceOwner&,const TriageStateOperationId&) const;
    const AuthorizationDecisionInput& get(const TriageSourceOwner&,const TriageLocalDecisionId&) const;
};
std::shared_ptr<const TriageLocalEvidence> BuildTriageLocalEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriageFunctionEvidence>,
    IDisassembler&,const std::function<bool()>& cancelled,TriageLocalLimits={},TriageReducerLimits budget={});
} // namespace ds::detail
