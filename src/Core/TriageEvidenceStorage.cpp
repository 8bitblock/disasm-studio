#include "TriageEvidenceStorage.h"
namespace ds::detail {
namespace {
struct AnyField { template<class T> operator T() const; };
template<class T, size_t... I> constexpr bool AcceptsFields(std::index_sequence<I...>) {
    return requires { T{(static_cast<void>(I), AnyField{})...}; };
}
template<class T, size_t N=0> constexpr size_t FieldCount() {
    if constexpr (AcceptsFields<T>(std::make_index_sequence<N+1>{})) {
        static_assert(N<128,"report model arity exceeds checked bound");
        return FieldCount<T,N+1>();
    } else return N;
}
static_assert(FieldCount<AuthorizationAnalysisCompleteness>()==18,"update complete triage retained model for AuthorizationAnalysisCompleteness");
static_assert(FieldCount<AuthorizationAnalysisReport>()==4,"update complete triage retained model for AuthorizationAnalysisReport");
static_assert(FieldCount<AuthorizationEvidence>()==4,"update complete triage retained model for AuthorizationEvidence");
static_assert(FieldCount<AuthorizationFlow>()==28,"update complete triage retained model for AuthorizationFlow");
static_assert(FieldCount<AuthorizationLocation>()==7,"update complete triage retained model for AuthorizationLocation");
static_assert(FieldCount<AuthorizationPatchAdvice>()==3,"update complete triage retained model for AuthorizationPatchAdvice");
static_assert(FieldCount<AuthorizationPatchBytePlan>()==7,"update complete triage retained model for AuthorizationPatchBytePlan");
static_assert(FieldCount<AuthorizationPath>()==7,"update complete triage retained model for AuthorizationPath");
static_assert(FieldCount<AuthorizationPredicatePatchAdvice>()==2,"update complete triage retained model for AuthorizationPredicatePatchAdvice");
static_assert(FieldCount<AuthorizationStageRecord>()==6,"update complete triage retained model for AuthorizationStageRecord");
static_assert(FieldCount<AuthorizationTrailCompleteness>()==33,"update complete triage retained model for AuthorizationTrailCompleteness");
static_assert(FieldCount<AuthorizationTrailConclusion>()==5,"update complete triage retained model for AuthorizationTrailConclusion");
static_assert(FieldCount<AuthorizationTrailConclusionEvidence>()==6,"update complete triage retained model for AuthorizationTrailConclusionEvidence");
static_assert(FieldCount<AuthorizationTrailFeatureOperation>()==7,"update complete triage retained model for AuthorizationTrailFeatureOperation");
static_assert(FieldCount<AuthorizationTrailFieldAccess>()==14,"update complete triage retained model for AuthorizationTrailFieldAccess");
static_assert(FieldCount<AuthorizationTrailFieldIdentity>()==9,"update complete triage retained model for AuthorizationTrailFieldIdentity");
static_assert(FieldCount<AuthorizationTrailFieldLineage>()==8,"update complete triage retained model for AuthorizationTrailFieldLineage");
static_assert(FieldCount<AuthorizationTrailPredicate>()==20,"update complete triage retained model for AuthorizationTrailPredicate");
static_assert(FieldCount<AuthorizationTrailPredicateUse>()==16,"update complete triage retained model for AuthorizationTrailPredicateUse");
static_assert(FieldCount<AuthorizationTrailReport>()==9,"update complete triage retained model for AuthorizationTrailReport");
static_assert(FieldCount<AuthorizationTrailStage>()==12,"update complete triage retained model for AuthorizationTrailStage");
static_assert(FieldCount<AuthorizationTrailStringAnchor>()==10,"update complete triage retained model for AuthorizationTrailStringAnchor");
static_assert(FieldCount<AuthorizationTrailStringReference>()==9,"update complete triage retained model for AuthorizationTrailStringReference");
static_assert(FieldCount<AuthorizationTrailWarning>()==6,"update complete triage retained model for AuthorizationTrailWarning");
static_assert(FieldCount<CodeByteSignature>()==3,"update complete triage retained model for CodeByteSignature");
static_assert(FieldCount<CrackmeTrail>()==10,"update complete triage retained model for CrackmeTrail");
static_assert(FieldCount<CrackmeTriageApiEvidence>()==9,"update complete triage retained model for CrackmeTriageApiEvidence");
static_assert(FieldCount<CrackmeTriageCompleteness>()==19,"update complete triage retained model for CrackmeTriageCompleteness");
static_assert(FieldCount<CrackmeTriageCorrelation>()==19,"update complete triage retained model for CrackmeTriageCorrelation");
static_assert(FieldCount<CrackmeTriageEndpoint>()==14,"update complete triage retained model for CrackmeTriageEndpoint");
static_assert(FieldCount<CrackmeTriageLiteralSource>()==12,"update complete triage retained model for CrackmeTriageLiteralSource");
static_assert(FieldCount<CrackmeTriageReport>()==14,"update complete triage retained model for CrackmeTriageReport");
static_assert(FieldCount<CrackmeTriageReturnDecisionInput>()==23,"update complete triage retained model for CrackmeTriageReturnDecisionInput");
static_assert(FieldCount<CrackmeTriageRoute>()==2,"update complete triage retained model for CrackmeTriageRoute");
static_assert(FieldCount<CrackmeTriageStageEvidence>()==6,"update complete triage retained model for CrackmeTriageStageEvidence");
static_assert(FieldCount<NetworkArtifact>()==13,"update complete triage retained model for NetworkArtifact");
static_assert(FieldCount<NetworkReplyDecisionFlow>()==35,"update complete triage retained model for NetworkReplyDecisionFlow");
static_assert(FieldCount<NetworkReturnFlow>()==33,"update complete triage retained model for NetworkReturnFlow");
static_assert(FieldCount<PersistentStateIdentity>()==7,"update complete triage retained model for PersistentStateIdentity");
static_assert(FieldCount<PersistentStateOperation>()==18,"update complete triage retained model for PersistentStateOperation");
static_assert(FieldCount<ValueProvenanceHop>()==11,"update complete triage retained model for ValueProvenanceHop");

// Non-report input and stage rows also guard their complete aggregate arity.
static_assert(FieldCount<AuthorizationPathInput>()==4,"update complete triage retained model for AuthorizationPathInput");
static_assert(FieldCount<PersistentStateOperationInput>()==15,"update complete triage retained model for PersistentStateOperationInput");
static_assert(FieldCount<AuthorizationDecisionInput>()==21,"update complete triage retained model for AuthorizationDecisionInput");
static_assert(FieldCount<CrackmeTriageApiArgumentInput>()==12,"update complete triage retained model for CrackmeTriageApiArgumentInput");
static_assert(FieldCount<CrackmeTriageReplyDecisionInput>()==26,"update complete triage retained model for CrackmeTriageReplyDecisionInput");
static_assert(FieldCount<CrackmeTriageApiCallInput>()==36,"update complete triage retained model for CrackmeTriageApiCallInput");
static_assert(FieldCount<TriageScalarCallEvidence>()==5,"update complete triage retained model for TriageScalarCallEvidence");
static_assert(FieldCount<TriageReplyCallEvidence>()==5,"update complete triage retained model for TriageReplyCallEvidence");
static_assert(FieldCount<TriageLocalEvidence>()==11,"update complete triage retained model for TriageLocalEvidence");
static_assert(FieldCount<TriageScalarEvidence>()==6,"update complete triage retained model for TriageScalarEvidence");
static_assert(FieldCount<TriageReplyEvidence>()==8,"update complete triage retained model for TriageReplyEvidence");
static_assert(FieldCount<TriagePreparedEvidence>()==9,"update complete triage retained model for TriagePreparedEvidence");
static_assert(FieldCount<TriageImportIdentity>()==2,"update complete triage retained model for TriageImportIdentity");
static_assert(FieldCount<TriageLineageIndex>()==4,"update complete triage retained model for TriageLineageIndex");
static_assert(FieldCount<TriageReportEvidence>()==7,"update complete triage retained model for TriageReportEvidence");
static_assert(FieldCount<AuthorizationTrailStringReferenceInput>()==9,"update complete triage retained model for AuthorizationTrailStringReferenceInput");
static_assert(FieldCount<AuthorizationTrailStringAnchorInput>()==9,"update complete triage retained model for AuthorizationTrailStringAnchorInput");
static_assert(FieldCount<AuthorizationTrailPredicateCandidateInput>()==8,"update complete triage retained model for AuthorizationTrailPredicateCandidateInput");
static_assert(FieldCount<AuthorizationTrailPredicateUseInput>()==16,"update complete triage retained model for AuthorizationTrailPredicateUseInput");
static_assert(FieldCount<AuthorizationTrailFieldAccessInput>()==14,"update complete triage retained model for AuthorizationTrailFieldAccessInput");
static_assert(FieldCount<AuthorizationTrailPredicateRelationInput>()==10,"update complete triage retained model for AuthorizationTrailPredicateRelationInput");
static_assert(FieldCount<AuthorizationTrailFeatureOperationInput>()==6,"update complete triage retained model for AuthorizationTrailFeatureOperationInput");
static_assert(FieldCount<AuthorizationTrailOperationGuardInput>()==9,"update complete triage retained model for AuthorizationTrailOperationGuardInput");
static_assert(FieldCount<AuthorizationTrailStageEvidenceInput>()==8,"update complete triage retained model for AuthorizationTrailStageEvidenceInput");
static_assert(FieldCount<AuthorizationTrailConclusionEvidenceInput>()==6,"update complete triage retained model for AuthorizationTrailConclusionEvidenceInput");
static_assert(FieldCount<TriagePredicateEvidence>()==11,"update complete triage retained model for TriagePredicateEvidence");
static_assert(FieldCount<TriageTrailEvidence>()==7,"update complete triage retained model for TriageTrailEvidence");
static_assert(FieldCount<TriageRankedTrailEvidence>()==3,"update complete triage retained model for TriageRankedTrailEvidence");
static_assert(FieldCount<TriagePatchAdviceEvidence>()==3,"update complete triage retained model for TriagePatchAdviceEvidence");

}
size_t TriageNestedStorage(const ValueProvenanceHop& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.address,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.addressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.instruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fromExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.toExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationLocation& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.address,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.addressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fileOffset,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fileOffsetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.text,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.strength,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationPathInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.entry,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.incompleteReason,poll));
    return bytes;
}
size_t TriageNestedStorage(const PersistentStateIdentity& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.canonicalScope,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.canonicalKey,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.canonicalValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.display,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.valid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.exact,poll));
    return bytes;
}
size_t TriageNestedStorage(const PersistentStateOperationInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.identity,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiDll,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputExpression,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationDecisionInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparison,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.takenPath,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughPath,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputLocation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonLocation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputEvidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.entitlementLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.originExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenance,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenanceIncompleteReason,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageApiArgumentInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.name,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literal,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageReplyDecisionInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputRole,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.takenPathSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughPathSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageReturnDecisionInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonSignature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicate,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionSignature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTarget,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTargetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.takenDisposition,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughDisposition,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.successAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.successAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.failureAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.failureAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.hops,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageApiCallInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.dll,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.name,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.arguments,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnUseInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnUseSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnUseEvidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisionIncompleteReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnLineageIncompleteReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnDecisions,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageScalarCallEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnLineageIncompleteReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnDecisions,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageReplyCallEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisionIncompleteReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisions,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageLocalEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiCalls,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateOperations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyKeys,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageScalarEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.calls,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisions,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageReplyEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.calls,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyKeys,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateLinks,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriagePreparedEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiCalls,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateOperations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyKeys,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationAnalysisCompleteness& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.cancelled,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupRootsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callGraphComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateOperationsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.pathsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupDepthTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callEdgesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.flowsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidenceTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.linksTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenanceTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupFunctionsVisited,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reason,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationAnalysisReport& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateOperations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.flows,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.unlinkedOperationIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.completeness,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationFlow& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.id,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.networkReplyFlowIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.networkReplyFlowIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateReadOperationIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stateReadOperationIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.localInputFlow,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputLocation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonLocation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionLocation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.takenPath,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughPath,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.linkedStateWriteIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.linkedStartupReadIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.linkedStartupFlowIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rememberedAccessLinked,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.gateSource,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.entitlementKind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.entitlementLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.originExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenance,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenanceComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenanceIncompleteReason,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationPatchAdvice& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.eligible,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.suggestions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.refusals,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationPatchBytePlan& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.effect,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.address,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.addressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.originalBytes,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replacementBytes,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationPath& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.entry,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outcome,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.allowScore,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.denyScore,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationPredicatePatchAdvice& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.function,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.advice,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationStageRecord& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outcome,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailCompleteness& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.cancelled,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringAnchorsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateCandidatesComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateUsesComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldAccessesComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateRelationsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationGuardsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stageEvidenceComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.conclusionEvidenceComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedKeySearchComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.privateMaterialSearchComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicatesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringAnchorsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringReferencesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.usesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldAccessesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldLineagesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.relationsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationGuardsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stagesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.conclusionsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.warningsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.consumersTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenanceTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.invalidReferences,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.unlinkedFieldAccessCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.unownedStringReferenceCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.incompleteStringBranchSearchCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rejectedReferenceCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reason,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailConclusion& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.status,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailConclusionEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFeatureOperation& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.feature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFieldAccess& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.access,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateInputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateInputIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorizationDerived,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reachedReadAccessInputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reachedReadAccessInputIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reachedPredicateInputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reachedPredicateInputIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.contributesToPredicateReturn,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenance,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFieldIdentity& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.base,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rootAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rootAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rootOrdinal,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rootOrdinalValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.displacement,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.widthBits,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.exact,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.display,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFieldLineage& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.field,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.writes,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reads,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateInputIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sourceLinkedPredicateInputIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorizationSourceLinked,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailPredicate& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.function,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnContract,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.role,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnAnalysisComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorizationSourceLinked,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sideEffectLight,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsiteCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.uniqueCallerCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.branchConsumerCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.uniqueBranchCallerCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.guardedOperationCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.guardedOperationIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldLineageIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.rankScore,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailPredicateUse& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateInputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsite,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.caller,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparison,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.branch,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.trueDestination,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.falseDestination,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useKind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.resultWidthBits,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.flagsPreserved,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.branchUseProven,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailReport& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringAnchors,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateUses,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldLineages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicates,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.conclusions,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.warnings,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.completeness,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStage& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.level,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.orderWithinStage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStringAnchor& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.inputIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literal,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.source,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.references,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.xrefScopeComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.referencesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStringReference& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reference,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.containingFunction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.nearbyBranch,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.instructionDistance,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.nearbyBranchAfterReference,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.nearbyByCodeOrder,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.containingFunctionExact,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.branchSearchComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailWarning& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.globalPredicateIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.globalPredicateIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.secondaryPredicateIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.text,poll));
    return bytes;
}
size_t TriageNestedStorage(const CodeByteSignature& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.length,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expected,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.compareMask,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTrail& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.artifactIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.correlationIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnFlowIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisionFlowIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageApiEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.dll,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.importName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.canonicalName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.family,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.address,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.addressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.lifecycle,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsites,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageCompleteness& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.complete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.cancelled,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.bytesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.routesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apisTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.correlationsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnFlowsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnLineageTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisionFlowsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sourcesTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.candidateFunctionsTruncated,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.xrefsComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stopReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.bytesTotal,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.bytesExamined,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringsExamined,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reason,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageCorrelation& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.trailStage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointFunctionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointFunctionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointFunctionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointReference,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiCallsite,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiCallsiteValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.graphDepth,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.directArgument,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyToDecision,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageEndpoint& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.display,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.host,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.scheme,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.port,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.portValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.scope,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.paths,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sources,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.correlationIndices,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageLiteralSource& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.role,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.encoding,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literal,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fileOffset,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literalFileOffset,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.address,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literalAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.addressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literalAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fileOffsetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.textTruncated,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageReport& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpoints,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.routes,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.artifacts,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apis,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.correlations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnFlows,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyDecisionFlows,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.trails,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stages,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorization,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorizationTrail,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.authorizationPatchAdvice,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.completeness,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageRoute& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.path,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sources,poll));
    return bytes;
}
size_t TriageNestedStorage(const CrackmeTriageStageEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stage,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.correlationCount,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const NetworkArtifact& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.value,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.sources,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.endpointIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddresses,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.replyLinked,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionEligible,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const NetworkReplyDecisionFlow& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsite,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsiteValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.kind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputArgumentIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputRole,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputExpression,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonSignature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparisonSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.expectedValue,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTarget,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTargetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionSignature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.takenPathSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fallthroughPathSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.matchAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.matchAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.mismatchAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.mismatchAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    return bytes;
}
size_t TriageNestedStorage(const NetworkReturnFlow& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsite,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsiteValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.functionName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnValueUseKnown,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.returnValueUsed,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useKind,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.useSummary,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.resultInfluencesDecision,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTarget,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionTargetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisionInstruction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.confidenceLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.honestyLabel,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuationAddress,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuationAddressValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuationSignature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuationFileOffset,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuationFileOffsetValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.lineageAnalysisAttempted,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.lineageComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.lineageIncompleteReason,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.decisions,poll));
    return bytes;
}
size_t TriageNestedStorage(const PersistentStateOperation& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.access,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.identity,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiDll,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.apiName,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationComplete,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupReachable,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupDepth,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.startupDepthValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.controllingDecisionIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.controllingDecisionIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.controllingBranch,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.transformOperationIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.transformOperationIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputArgumentIndex,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputArgumentIndexValid,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.outputExpression,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageImportIdentity& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.dll,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.name,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageLineageIndex& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.summaryByFunction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.writeCallsitesByFunction,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageReportEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.report,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.imports,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStringReferenceInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.reference,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.containingFunction,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.nearbyBranch,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStringAnchorInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.literal,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.source,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.references,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailPredicateCandidateInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.function,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailPredicateUseInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.callsite,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.continuation,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.caller,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.comparison,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.branch,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.trueDestination,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.falseDestination,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFieldAccessInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.field,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.provenance,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailPredicateRelationInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailFeatureOperationInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.feature,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailOperationGuardInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailStageEvidenceInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.label,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const AuthorizationTrailConclusionEvidenceInput& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.location,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.evidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriagePredicateEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateCandidates,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateUses,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.fieldAccesses,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.predicateRelations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operations,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.operationGuards,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.conclusionEvidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageTrailEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stringAnchors,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.stageEvidence,poll));
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.conclusionEvidence,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriageRankedTrailEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.report,poll));
    return bytes;
}
size_t TriageNestedStorage(const TriagePatchAdviceEvidence& row,TriageFactPoll* poll) {
    if(poll)poll->tick();
    size_t bytes=0;
    bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row.advice,poll));
    return bytes;
}
} // namespace ds::detail
