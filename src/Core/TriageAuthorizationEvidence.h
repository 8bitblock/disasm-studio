#pragma once
#include "TriageLineageEvidence.h"
#include "AuthorizationTrail.h"
#include "VerificationApiCatalog.h"
#include "MachineIdentityApiCatalog.h"
#include "NetworkApiCatalog.h"

namespace ds::detail {
struct TriageImportIdentity {std::string dll,name;};
using TriageImportIndex=std::unordered_map<uint64_t,TriageImportIdentity>;
// One immutable reconciliation result. Producers below consume its typed
// authorization/transport projections, never a mutable report or pass context.
struct TriageReportEvidence {
    TriageReducerUsage usage;
    TriageSourceOwner source;
    std::shared_ptr<const TriageLineageIndex> lineage;
    CrackmeTriageReport report;
    TriageImportIndex imports;
    bool callEdgesComplete=true,functionOwnershipComplete=true;
};
std::shared_ptr<const TriageReportEvidence> BuildTriageReportEvidence(
    const TriageSourceOwner&,const TriageSeedInputs&,const TriageImageSetup&,
    std::shared_ptr<const TriageLineageIndex>,
    const std::shared_ptr<const TriageScalarEvidence>&,
    const std::shared_ptr<const TriageReplyEvidence>&,
    const std::function<bool()>& cancelled,TriageReducerLimits budget={});
void RequireTriageReportEvidence(const TriageSourceOwner&,const std::shared_ptr<const TriageReportEvidence>&);
bool TriageProvenAllowPathContains(const AuthorizationAnalysisReport&,
    const TriageFunctionFacts&,uint64_t,bool,bool&,const AuthorizationFlow** matchedFlow=nullptr,
    TriageFactPoll* poll=nullptr);
bool TriageExactProtectedImport(const TriageImportIndex&,uint64_t,std::string&,TriageFactPoll* poll=nullptr);
std::optional<VerificationApiMatch> TriageVerificationFor(const TriageImportIndex&,const ApiCallObservation&);
std::optional<MachineIdentityApiMatch> TriageMachineIdentityFor(const TriageImportIndex&,const ApiCallObservation&);
std::optional<VerificationApiMatch> TriageLoaderVerificationFor(const TriageImportIndex&,const ApiCallObservation&);
std::optional<NetworkApiMatch> TriageNetworkFor(const TriageImportIndex&,const ApiCallObservation&);

struct TriagePredicateEvidence;
struct TriagePredicateId {std::shared_ptr<const TriagePredicateEvidence> owner;size_t index=0;};
struct TriagePredicateUseId {std::shared_ptr<const TriagePredicateEvidence> owner;size_t index=0;};
struct TriagePredicateEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageReportEvidence> basis;
    std::vector<AuthorizationTrailPredicateCandidateInput> predicateCandidates;
    std::vector<AuthorizationTrailPredicateUseInput> predicateUses;
    std::vector<AuthorizationTrailFieldAccessInput> fieldAccesses;
    std::vector<AuthorizationTrailPredicateRelationInput> predicateRelations;
    std::vector<AuthorizationTrailFeatureOperationInput> operations;
    std::vector<AuthorizationTrailOperationGuardInput> operationGuards;
    std::vector<AuthorizationTrailConclusionEvidenceInput> conclusionEvidence;
    AuthorizationTrailInputCompleteness completeness;
    AuthorizationTrailLimits limits;
    const AuthorizationTrailPredicateCandidateInput& get(const TriageSourceOwner&,const TriagePredicateId&) const;
    const AuthorizationTrailPredicateUseInput& get(const TriageSourceOwner&,const TriagePredicateUseId&) const;
};
std::shared_ptr<const TriagePredicateEvidence> BuildTriagePredicateEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriageReportEvidence>,
    const std::function<bool()>& cancelled,AuthorizationTrailLimits limits={},TriageReducerLimits budget={});

struct TriageTrailEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriagePredicateEvidence> predicates;
    std::vector<AuthorizationTrailStringAnchorInput> stringAnchors;
    std::vector<AuthorizationTrailStageEvidenceInput> stageEvidence;
    std::vector<AuthorizationTrailConclusionEvidenceInput> conclusionEvidence;
    AuthorizationTrailInputCompleteness completeness;
    AuthorizationTrailLimits limits;
};
std::shared_ptr<const TriageTrailEvidence> BuildTriageTrailEvidence(
    const TriageSourceOwner&,std::shared_ptr<const TriagePredicateEvidence>,
    const std::function<bool()>& cancelled,TriageReducerLimits budget={});
struct TriageRankedTrailEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageTrailEvidence> facts;
    AuthorizationTrailReport report;
};
std::shared_ptr<const TriageRankedTrailEvidence> BuildTriageRankedTrail(
    const TriageSourceOwner&,std::shared_ptr<const TriagePredicateEvidence>,
    std::shared_ptr<const TriageTrailEvidence>,const std::function<bool()>& cancelled,TriageReducerLimits budget={});
struct TriagePatchAdviceEvidence {
    TriageReducerUsage usage;
    std::shared_ptr<const TriageRankedTrailEvidence> predicates;
    std::vector<AuthorizationPredicatePatchAdvice> advice;
};
TriagePatchAdviceEvidence BuildTriagePatchAdviceEvidence(const TriageSourceOwner&,
    std::shared_ptr<const TriageRankedTrailEvidence>,const std::function<bool()>& cancelled,TriageReducerLimits budget={});
} // namespace ds::detail
