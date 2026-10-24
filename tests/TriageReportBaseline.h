#pragma once
// Test-only complete ordered report serializer. Every public model field is
// enumerated, including scalar validity/completeness flags and exact float bits.
// Container capacities, pointer values and external scheduler counters are absent.
#include "Core/AnalysisOutputs.h"
#include <bit>
#include <algorithm>
#include <utility>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>
#include <type_traits>

namespace triage_baseline {
using namespace ds;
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
static_assert(FieldCount<AuthorizationAnalysisCompleteness>()==18,"update complete serializer for AuthorizationAnalysisCompleteness");
static_assert(FieldCount<AuthorizationAnalysisReport>()==4,"update complete serializer for AuthorizationAnalysisReport");
static_assert(FieldCount<AuthorizationEvidence>()==4,"update complete serializer for AuthorizationEvidence");
static_assert(FieldCount<AuthorizationFlow>()==28,"update complete serializer for AuthorizationFlow");
static_assert(FieldCount<AuthorizationLocation>()==7,"update complete serializer for AuthorizationLocation");
static_assert(FieldCount<AuthorizationPatchAdvice>()==3,"update complete serializer for AuthorizationPatchAdvice");
static_assert(FieldCount<AuthorizationPatchBytePlan>()==7,"update complete serializer for AuthorizationPatchBytePlan");
static_assert(FieldCount<AuthorizationPath>()==7,"update complete serializer for AuthorizationPath");
static_assert(FieldCount<AuthorizationPredicatePatchAdvice>()==2,"update complete serializer for AuthorizationPredicatePatchAdvice");
static_assert(FieldCount<AuthorizationStageRecord>()==6,"update complete serializer for AuthorizationStageRecord");
static_assert(FieldCount<AuthorizationTrailCompleteness>()==33,"update complete serializer for AuthorizationTrailCompleteness");
static_assert(FieldCount<AuthorizationTrailConclusion>()==5,"update complete serializer for AuthorizationTrailConclusion");
static_assert(FieldCount<AuthorizationTrailConclusionEvidence>()==6,"update complete serializer for AuthorizationTrailConclusionEvidence");
static_assert(FieldCount<AuthorizationTrailFeatureOperation>()==7,"update complete serializer for AuthorizationTrailFeatureOperation");
static_assert(FieldCount<AuthorizationTrailFieldAccess>()==14,"update complete serializer for AuthorizationTrailFieldAccess");
static_assert(FieldCount<AuthorizationTrailFieldIdentity>()==9,"update complete serializer for AuthorizationTrailFieldIdentity");
static_assert(FieldCount<AuthorizationTrailFieldLineage>()==8,"update complete serializer for AuthorizationTrailFieldLineage");
static_assert(FieldCount<AuthorizationTrailPredicate>()==20,"update complete serializer for AuthorizationTrailPredicate");
static_assert(FieldCount<AuthorizationTrailPredicateUse>()==16,"update complete serializer for AuthorizationTrailPredicateUse");
static_assert(FieldCount<AuthorizationTrailReport>()==9,"update complete serializer for AuthorizationTrailReport");
static_assert(FieldCount<AuthorizationTrailStage>()==12,"update complete serializer for AuthorizationTrailStage");
static_assert(FieldCount<AuthorizationTrailStringAnchor>()==10,"update complete serializer for AuthorizationTrailStringAnchor");
static_assert(FieldCount<AuthorizationTrailStringReference>()==9,"update complete serializer for AuthorizationTrailStringReference");
static_assert(FieldCount<AuthorizationTrailWarning>()==6,"update complete serializer for AuthorizationTrailWarning");
static_assert(FieldCount<CodeByteSignature>()==3,"update complete serializer for CodeByteSignature");
static_assert(FieldCount<CrackmeTrail>()==10,"update complete serializer for CrackmeTrail");
static_assert(FieldCount<CrackmeTriageApiEvidence>()==9,"update complete serializer for CrackmeTriageApiEvidence");
static_assert(FieldCount<CrackmeTriageCompleteness>()==19,"update complete serializer for CrackmeTriageCompleteness");
static_assert(FieldCount<CrackmeTriageCorrelation>()==19,"update complete serializer for CrackmeTriageCorrelation");
static_assert(FieldCount<CrackmeTriageEndpoint>()==14,"update complete serializer for CrackmeTriageEndpoint");
static_assert(FieldCount<CrackmeTriageLiteralSource>()==12,"update complete serializer for CrackmeTriageLiteralSource");
static_assert(FieldCount<CrackmeTriageReport>()==14,"update complete serializer for CrackmeTriageReport");
static_assert(FieldCount<CrackmeTriageReturnDecisionInput>()==23,"update complete serializer for CrackmeTriageReturnDecisionInput");
static_assert(FieldCount<CrackmeTriageRoute>()==2,"update complete serializer for CrackmeTriageRoute");
static_assert(FieldCount<CrackmeTriageStageEvidence>()==6,"update complete serializer for CrackmeTriageStageEvidence");
static_assert(FieldCount<NetworkArtifact>()==13,"update complete serializer for NetworkArtifact");
static_assert(FieldCount<NetworkReplyDecisionFlow>()==35,"update complete serializer for NetworkReplyDecisionFlow");
static_assert(FieldCount<NetworkReturnFlow>()==33,"update complete serializer for NetworkReturnFlow");
static_assert(FieldCount<PersistentStateIdentity>()==7,"update complete serializer for PersistentStateIdentity");
static_assert(FieldCount<PersistentStateOperation>()==18,"update complete serializer for PersistentStateOperation");
static_assert(FieldCount<ValueProvenanceHop>()==11,"update complete serializer for ValueProvenanceHop");

struct Writer { std::string bytes; std::map<std::string, size_t> populated; };
inline void Integer(Writer& out, uint64_t value) {
    for (unsigned i=0;i<8;++i) out.bytes.push_back(static_cast<char>(value >> (i*8)));
}
inline void Value(Writer&, const AuthorizationAnalysisCompleteness&);
inline void Value(Writer&, const AuthorizationAnalysisReport&);
inline void Value(Writer&, const AuthorizationEvidence&);
inline void Value(Writer&, const AuthorizationFlow&);
inline void Value(Writer&, const AuthorizationLocation&);
inline void Value(Writer&, const AuthorizationPatchAdvice&);
inline void Value(Writer&, const AuthorizationPatchBytePlan&);
inline void Value(Writer&, const AuthorizationPath&);
inline void Value(Writer&, const AuthorizationPredicatePatchAdvice&);
inline void Value(Writer&, const AuthorizationStageRecord&);
inline void Value(Writer&, const AuthorizationTrailCompleteness&);
inline void Value(Writer&, const AuthorizationTrailConclusion&);
inline void Value(Writer&, const AuthorizationTrailConclusionEvidence&);
inline void Value(Writer&, const AuthorizationTrailFeatureOperation&);
inline void Value(Writer&, const AuthorizationTrailFieldAccess&);
inline void Value(Writer&, const AuthorizationTrailFieldIdentity&);
inline void Value(Writer&, const AuthorizationTrailFieldLineage&);
inline void Value(Writer&, const AuthorizationTrailPredicate&);
inline void Value(Writer&, const AuthorizationTrailPredicateUse&);
inline void Value(Writer&, const AuthorizationTrailReport&);
inline void Value(Writer&, const AuthorizationTrailStage&);
inline void Value(Writer&, const AuthorizationTrailStringAnchor&);
inline void Value(Writer&, const AuthorizationTrailStringReference&);
inline void Value(Writer&, const AuthorizationTrailWarning&);
inline void Value(Writer&, const CodeByteSignature&);
inline void Value(Writer&, const CrackmeTrail&);
inline void Value(Writer&, const CrackmeTriageApiEvidence&);
inline void Value(Writer&, const CrackmeTriageCompleteness&);
inline void Value(Writer&, const CrackmeTriageCorrelation&);
inline void Value(Writer&, const CrackmeTriageEndpoint&);
inline void Value(Writer&, const CrackmeTriageLiteralSource&);
inline void Value(Writer&, const CrackmeTriageReport&);
inline void Value(Writer&, const CrackmeTriageReturnDecisionInput&);
inline void Value(Writer&, const CrackmeTriageRoute&);
inline void Value(Writer&, const CrackmeTriageStageEvidence&);
inline void Value(Writer&, const NetworkArtifact&);
inline void Value(Writer&, const NetworkReplyDecisionFlow&);
inline void Value(Writer&, const NetworkReturnFlow&);
inline void Value(Writer&, const PersistentStateIdentity&);
inline void Value(Writer&, const PersistentStateOperation&);
inline void Value(Writer&, const ValueProvenanceHop&);
template<class T> void Value(Writer& out, const T& value) {
    if constexpr (std::is_enum_v<T>) Integer(out, static_cast<uint64_t>(value));
    else if constexpr (std::is_integral_v<T>) Integer(out, static_cast<uint64_t>(value));
    else if constexpr (std::is_same_v<T, float>) Integer(out, std::bit_cast<uint32_t>(value));
    else if constexpr (std::is_same_v<T, double>) Integer(out, std::bit_cast<uint64_t>(value));
    else static_assert(sizeof(T)==0, "unhandled report field type");
}
inline void Value(Writer& out, const std::string& value) {
    Integer(out, value.size()); out.bytes.append(value);
}
template<class T> void Value(Writer& out, const std::vector<T>& values) {
    Integer(out, values.size()); for(const auto& value:values) Value(out,value);
}
template<class T, size_t N> void Value(Writer& out, const std::array<T,N>& values) {
    Integer(out,N); for(const auto& value:values) Value(out,value);
}
template<class T> void Field(Writer& out, const char* name, const T& value) {
    if constexpr (requires { value.empty(); }) { if(!value.empty()) ++out.populated[name]; }
    Value(out,value);
}
inline void Value(Writer& out, const AuthorizationAnalysisCompleteness& value) {
    Field(out,"AuthorizationAnalysisCompleteness.complete",value.complete);
    Field(out,"AuthorizationAnalysisCompleteness.cancelled",value.cancelled);
    Field(out,"AuthorizationAnalysisCompleteness.startupRootsComplete",value.startupRootsComplete);
    Field(out,"AuthorizationAnalysisCompleteness.callGraphComplete",value.callGraphComplete);
    Field(out,"AuthorizationAnalysisCompleteness.decisionsComplete",value.decisionsComplete);
    Field(out,"AuthorizationAnalysisCompleteness.stateOperationsComplete",value.stateOperationsComplete);
    Field(out,"AuthorizationAnalysisCompleteness.pathsComplete",value.pathsComplete);
    Field(out,"AuthorizationAnalysisCompleteness.functionsTruncated",value.functionsTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.startupDepthTruncated",value.startupDepthTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.callEdgesTruncated",value.callEdgesTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.decisionsTruncated",value.decisionsTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.operationsTruncated",value.operationsTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.flowsTruncated",value.flowsTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.evidenceTruncated",value.evidenceTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.linksTruncated",value.linksTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.provenanceTruncated",value.provenanceTruncated);
    Field(out,"AuthorizationAnalysisCompleteness.startupFunctionsVisited",value.startupFunctionsVisited);
    Field(out,"AuthorizationAnalysisCompleteness.reason",value.reason);
}
inline void Value(Writer& out, const AuthorizationAnalysisReport& value) {
    Field(out,"AuthorizationAnalysisReport.stateOperations",value.stateOperations);
    Field(out,"AuthorizationAnalysisReport.flows",value.flows);
    Field(out,"AuthorizationAnalysisReport.unlinkedOperationIndices",value.unlinkedOperationIndices);
    Field(out,"AuthorizationAnalysisReport.completeness",value.completeness);
}
inline void Value(Writer& out, const AuthorizationEvidence& value) {
    Field(out,"AuthorizationEvidence.kind",value.kind);
    Field(out,"AuthorizationEvidence.location",value.location);
    Field(out,"AuthorizationEvidence.text",value.text);
    Field(out,"AuthorizationEvidence.strength",value.strength);
}
inline void Value(Writer& out, const AuthorizationFlow& value) {
    Field(out,"AuthorizationFlow.id",value.id);
    Field(out,"AuthorizationFlow.decisionIndex",value.decisionIndex);
    Field(out,"AuthorizationFlow.decisionIndexValid",value.decisionIndexValid);
    Field(out,"AuthorizationFlow.networkReplyFlowIndex",value.networkReplyFlowIndex);
    Field(out,"AuthorizationFlow.networkReplyFlowIndexValid",value.networkReplyFlowIndexValid);
    Field(out,"AuthorizationFlow.stateReadOperationIndex",value.stateReadOperationIndex);
    Field(out,"AuthorizationFlow.stateReadOperationIndexValid",value.stateReadOperationIndexValid);
    Field(out,"AuthorizationFlow.localInputFlow",value.localInputFlow);
    Field(out,"AuthorizationFlow.inputLocation",value.inputLocation);
    Field(out,"AuthorizationFlow.comparisonLocation",value.comparisonLocation);
    Field(out,"AuthorizationFlow.decisionLocation",value.decisionLocation);
    Field(out,"AuthorizationFlow.takenPath",value.takenPath);
    Field(out,"AuthorizationFlow.fallthroughPath",value.fallthroughPath);
    Field(out,"AuthorizationFlow.stages",value.stages);
    Field(out,"AuthorizationFlow.linkedStateWriteIndices",value.linkedStateWriteIndices);
    Field(out,"AuthorizationFlow.linkedStartupReadIndices",value.linkedStartupReadIndices);
    Field(out,"AuthorizationFlow.linkedStartupFlowIndices",value.linkedStartupFlowIndices);
    Field(out,"AuthorizationFlow.rememberedAccessLinked",value.rememberedAccessLinked);
    Field(out,"AuthorizationFlow.confidence",value.confidence);
    Field(out,"AuthorizationFlow.honestyLabel",value.honestyLabel);
    Field(out,"AuthorizationFlow.gateSource",value.gateSource);
    Field(out,"AuthorizationFlow.entitlementKind",value.entitlementKind);
    Field(out,"AuthorizationFlow.entitlementLabel",value.entitlementLabel);
    Field(out,"AuthorizationFlow.originExpression",value.originExpression);
    Field(out,"AuthorizationFlow.expectedValue",value.expectedValue);
    Field(out,"AuthorizationFlow.provenance",value.provenance);
    Field(out,"AuthorizationFlow.provenanceComplete",value.provenanceComplete);
    Field(out,"AuthorizationFlow.provenanceIncompleteReason",value.provenanceIncompleteReason);
}
inline void Value(Writer& out, const AuthorizationLocation& value) {
    Field(out,"AuthorizationLocation.address",value.address);
    Field(out,"AuthorizationLocation.addressValid",value.addressValid);
    Field(out,"AuthorizationLocation.fileOffset",value.fileOffset);
    Field(out,"AuthorizationLocation.fileOffsetValid",value.fileOffsetValid);
    Field(out,"AuthorizationLocation.functionAddress",value.functionAddress);
    Field(out,"AuthorizationLocation.functionAddressValid",value.functionAddressValid);
    Field(out,"AuthorizationLocation.functionName",value.functionName);
}
inline void Value(Writer& out, const AuthorizationPatchAdvice& value) {
    Field(out,"AuthorizationPatchAdvice.eligible",value.eligible);
    Field(out,"AuthorizationPatchAdvice.suggestions",value.suggestions);
    Field(out,"AuthorizationPatchAdvice.refusals",value.refusals);
}
inline void Value(Writer& out, const AuthorizationPatchBytePlan& value) {
    Field(out,"AuthorizationPatchBytePlan.effect",value.effect);
    Field(out,"AuthorizationPatchBytePlan.address",value.address);
    Field(out,"AuthorizationPatchBytePlan.addressValid",value.addressValid);
    Field(out,"AuthorizationPatchBytePlan.originalBytes",value.originalBytes);
    Field(out,"AuthorizationPatchBytePlan.replacementBytes",value.replacementBytes);
    Field(out,"AuthorizationPatchBytePlan.confidence",value.confidence);
    Field(out,"AuthorizationPatchBytePlan.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationPath& value) {
    Field(out,"AuthorizationPath.entry",value.entry);
    Field(out,"AuthorizationPath.outcome",value.outcome);
    Field(out,"AuthorizationPath.evidence",value.evidence);
    Field(out,"AuthorizationPath.allowScore",value.allowScore);
    Field(out,"AuthorizationPath.denyScore",value.denyScore);
    Field(out,"AuthorizationPath.complete",value.complete);
    Field(out,"AuthorizationPath.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const AuthorizationPredicatePatchAdvice& value) {
    Field(out,"AuthorizationPredicatePatchAdvice.function",value.function);
    Field(out,"AuthorizationPredicatePatchAdvice.advice",value.advice);
}
inline void Value(Writer& out, const AuthorizationStageRecord& value) {
    Field(out,"AuthorizationStageRecord.stage",value.stage);
    Field(out,"AuthorizationStageRecord.location",value.location);
    Field(out,"AuthorizationStageRecord.outcome",value.outcome);
    Field(out,"AuthorizationStageRecord.operationIndex",value.operationIndex);
    Field(out,"AuthorizationStageRecord.operationIndexValid",value.operationIndexValid);
    Field(out,"AuthorizationStageRecord.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationTrailCompleteness& value) {
    Field(out,"AuthorizationTrailCompleteness.complete",value.complete);
    Field(out,"AuthorizationTrailCompleteness.cancelled",value.cancelled);
    Field(out,"AuthorizationTrailCompleteness.stringAnchorsComplete",value.stringAnchorsComplete);
    Field(out,"AuthorizationTrailCompleteness.predicateCandidatesComplete",value.predicateCandidatesComplete);
    Field(out,"AuthorizationTrailCompleteness.predicateUsesComplete",value.predicateUsesComplete);
    Field(out,"AuthorizationTrailCompleteness.fieldAccessesComplete",value.fieldAccessesComplete);
    Field(out,"AuthorizationTrailCompleteness.predicateRelationsComplete",value.predicateRelationsComplete);
    Field(out,"AuthorizationTrailCompleteness.operationsComplete",value.operationsComplete);
    Field(out,"AuthorizationTrailCompleteness.operationGuardsComplete",value.operationGuardsComplete);
    Field(out,"AuthorizationTrailCompleteness.stageEvidenceComplete",value.stageEvidenceComplete);
    Field(out,"AuthorizationTrailCompleteness.conclusionEvidenceComplete",value.conclusionEvidenceComplete);
    Field(out,"AuthorizationTrailCompleteness.expectedKeySearchComplete",value.expectedKeySearchComplete);
    Field(out,"AuthorizationTrailCompleteness.privateMaterialSearchComplete",value.privateMaterialSearchComplete);
    Field(out,"AuthorizationTrailCompleteness.predicatesTruncated",value.predicatesTruncated);
    Field(out,"AuthorizationTrailCompleteness.stringAnchorsTruncated",value.stringAnchorsTruncated);
    Field(out,"AuthorizationTrailCompleteness.stringReferencesTruncated",value.stringReferencesTruncated);
    Field(out,"AuthorizationTrailCompleteness.usesTruncated",value.usesTruncated);
    Field(out,"AuthorizationTrailCompleteness.fieldAccessesTruncated",value.fieldAccessesTruncated);
    Field(out,"AuthorizationTrailCompleteness.fieldLineagesTruncated",value.fieldLineagesTruncated);
    Field(out,"AuthorizationTrailCompleteness.relationsTruncated",value.relationsTruncated);
    Field(out,"AuthorizationTrailCompleteness.operationsTruncated",value.operationsTruncated);
    Field(out,"AuthorizationTrailCompleteness.operationGuardsTruncated",value.operationGuardsTruncated);
    Field(out,"AuthorizationTrailCompleteness.stagesTruncated",value.stagesTruncated);
    Field(out,"AuthorizationTrailCompleteness.conclusionsTruncated",value.conclusionsTruncated);
    Field(out,"AuthorizationTrailCompleteness.warningsTruncated",value.warningsTruncated);
    Field(out,"AuthorizationTrailCompleteness.consumersTruncated",value.consumersTruncated);
    Field(out,"AuthorizationTrailCompleteness.provenanceTruncated",value.provenanceTruncated);
    Field(out,"AuthorizationTrailCompleteness.invalidReferences",value.invalidReferences);
    Field(out,"AuthorizationTrailCompleteness.unlinkedFieldAccessCount",value.unlinkedFieldAccessCount);
    Field(out,"AuthorizationTrailCompleteness.unownedStringReferenceCount",value.unownedStringReferenceCount);
    Field(out,"AuthorizationTrailCompleteness.incompleteStringBranchSearchCount",value.incompleteStringBranchSearchCount);
    Field(out,"AuthorizationTrailCompleteness.rejectedReferenceCount",value.rejectedReferenceCount);
    Field(out,"AuthorizationTrailCompleteness.reason",value.reason);
}
inline void Value(Writer& out, const AuthorizationTrailConclusion& value) {
    Field(out,"AuthorizationTrailConclusion.kind",value.kind);
    Field(out,"AuthorizationTrailConclusion.status",value.status);
    Field(out,"AuthorizationTrailConclusion.evidence",value.evidence);
    Field(out,"AuthorizationTrailConclusion.confidence",value.confidence);
    Field(out,"AuthorizationTrailConclusion.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const AuthorizationTrailConclusionEvidence& value) {
    Field(out,"AuthorizationTrailConclusionEvidence.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailConclusionEvidence.kind",value.kind);
    Field(out,"AuthorizationTrailConclusionEvidence.location",value.location);
    Field(out,"AuthorizationTrailConclusionEvidence.evidence",value.evidence);
    Field(out,"AuthorizationTrailConclusionEvidence.confidence",value.confidence);
    Field(out,"AuthorizationTrailConclusionEvidence.complete",value.complete);
}
inline void Value(Writer& out, const AuthorizationTrailFeatureOperation& value) {
    Field(out,"AuthorizationTrailFeatureOperation.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailFeatureOperation.location",value.location);
    Field(out,"AuthorizationTrailFeatureOperation.kind",value.kind);
    Field(out,"AuthorizationTrailFeatureOperation.feature",value.feature);
    Field(out,"AuthorizationTrailFeatureOperation.evidence",value.evidence);
    Field(out,"AuthorizationTrailFeatureOperation.confidence",value.confidence);
    Field(out,"AuthorizationTrailFeatureOperation.complete",value.complete);
}
inline void Value(Writer& out, const AuthorizationTrailFieldAccess& value) {
    Field(out,"AuthorizationTrailFieldAccess.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailFieldAccess.access",value.access);
    Field(out,"AuthorizationTrailFieldAccess.location",value.location);
    Field(out,"AuthorizationTrailFieldAccess.predicateInputIndex",value.predicateInputIndex);
    Field(out,"AuthorizationTrailFieldAccess.predicateInputIndexValid",value.predicateInputIndexValid);
    Field(out,"AuthorizationTrailFieldAccess.authorizationDerived",value.authorizationDerived);
    Field(out,"AuthorizationTrailFieldAccess.reachedReadAccessInputIndex",value.reachedReadAccessInputIndex);
    Field(out,"AuthorizationTrailFieldAccess.reachedReadAccessInputIndexValid",value.reachedReadAccessInputIndexValid);
    Field(out,"AuthorizationTrailFieldAccess.reachedPredicateInputIndex",value.reachedPredicateInputIndex);
    Field(out,"AuthorizationTrailFieldAccess.reachedPredicateInputIndexValid",value.reachedPredicateInputIndexValid);
    Field(out,"AuthorizationTrailFieldAccess.contributesToPredicateReturn",value.contributesToPredicateReturn);
    Field(out,"AuthorizationTrailFieldAccess.provenance",value.provenance);
    Field(out,"AuthorizationTrailFieldAccess.complete",value.complete);
    Field(out,"AuthorizationTrailFieldAccess.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationTrailFieldIdentity& value) {
    Field(out,"AuthorizationTrailFieldIdentity.base",value.base);
    Field(out,"AuthorizationTrailFieldIdentity.rootAddress",value.rootAddress);
    Field(out,"AuthorizationTrailFieldIdentity.rootAddressValid",value.rootAddressValid);
    Field(out,"AuthorizationTrailFieldIdentity.rootOrdinal",value.rootOrdinal);
    Field(out,"AuthorizationTrailFieldIdentity.rootOrdinalValid",value.rootOrdinalValid);
    Field(out,"AuthorizationTrailFieldIdentity.displacement",value.displacement);
    Field(out,"AuthorizationTrailFieldIdentity.widthBits",value.widthBits);
    Field(out,"AuthorizationTrailFieldIdentity.exact",value.exact);
    Field(out,"AuthorizationTrailFieldIdentity.display",value.display);
}
inline void Value(Writer& out, const AuthorizationTrailFieldLineage& value) {
    Field(out,"AuthorizationTrailFieldLineage.field",value.field);
    Field(out,"AuthorizationTrailFieldLineage.writes",value.writes);
    Field(out,"AuthorizationTrailFieldLineage.reads",value.reads);
    Field(out,"AuthorizationTrailFieldLineage.predicateInputIndices",value.predicateInputIndices);
    Field(out,"AuthorizationTrailFieldLineage.sourceLinkedPredicateInputIndices",value.sourceLinkedPredicateInputIndices);
    Field(out,"AuthorizationTrailFieldLineage.authorizationSourceLinked",value.authorizationSourceLinked);
    Field(out,"AuthorizationTrailFieldLineage.complete",value.complete);
    Field(out,"AuthorizationTrailFieldLineage.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const AuthorizationTrailPredicate& value) {
    Field(out,"AuthorizationTrailPredicate.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailPredicate.function",value.function);
    Field(out,"AuthorizationTrailPredicate.returnContract",value.returnContract);
    Field(out,"AuthorizationTrailPredicate.role",value.role);
    Field(out,"AuthorizationTrailPredicate.returnAnalysisComplete",value.returnAnalysisComplete);
    Field(out,"AuthorizationTrailPredicate.authorizationSourceLinked",value.authorizationSourceLinked);
    Field(out,"AuthorizationTrailPredicate.sideEffectLight",value.sideEffectLight);
    Field(out,"AuthorizationTrailPredicate.callsiteCount",value.callsiteCount);
    Field(out,"AuthorizationTrailPredicate.uniqueCallerCount",value.uniqueCallerCount);
    Field(out,"AuthorizationTrailPredicate.branchConsumerCount",value.branchConsumerCount);
    Field(out,"AuthorizationTrailPredicate.uniqueBranchCallerCount",value.uniqueBranchCallerCount);
    Field(out,"AuthorizationTrailPredicate.guardedOperationCount",value.guardedOperationCount);
    Field(out,"AuthorizationTrailPredicate.useIndices",value.useIndices);
    Field(out,"AuthorizationTrailPredicate.guardedOperationIndices",value.guardedOperationIndices);
    Field(out,"AuthorizationTrailPredicate.fieldLineageIndices",value.fieldLineageIndices);
    Field(out,"AuthorizationTrailPredicate.confidence",value.confidence);
    Field(out,"AuthorizationTrailPredicate.rankScore",value.rankScore);
    Field(out,"AuthorizationTrailPredicate.complete",value.complete);
    Field(out,"AuthorizationTrailPredicate.evidence",value.evidence);
    Field(out,"AuthorizationTrailPredicate.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const AuthorizationTrailPredicateUse& value) {
    Field(out,"AuthorizationTrailPredicateUse.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailPredicateUse.predicateInputIndex",value.predicateInputIndex);
    Field(out,"AuthorizationTrailPredicateUse.callsite",value.callsite);
    Field(out,"AuthorizationTrailPredicateUse.continuation",value.continuation);
    Field(out,"AuthorizationTrailPredicateUse.caller",value.caller);
    Field(out,"AuthorizationTrailPredicateUse.comparison",value.comparison);
    Field(out,"AuthorizationTrailPredicateUse.branch",value.branch);
    Field(out,"AuthorizationTrailPredicateUse.trueDestination",value.trueDestination);
    Field(out,"AuthorizationTrailPredicateUse.falseDestination",value.falseDestination);
    Field(out,"AuthorizationTrailPredicateUse.useKind",value.useKind);
    Field(out,"AuthorizationTrailPredicateUse.resultWidthBits",value.resultWidthBits);
    Field(out,"AuthorizationTrailPredicateUse.flagsPreserved",value.flagsPreserved);
    Field(out,"AuthorizationTrailPredicateUse.branchUseProven",value.branchUseProven);
    Field(out,"AuthorizationTrailPredicateUse.complete",value.complete);
    Field(out,"AuthorizationTrailPredicateUse.confidence",value.confidence);
    Field(out,"AuthorizationTrailPredicateUse.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationTrailReport& value) {
    Field(out,"AuthorizationTrailReport.stringAnchors",value.stringAnchors);
    Field(out,"AuthorizationTrailReport.predicateUses",value.predicateUses);
    Field(out,"AuthorizationTrailReport.operations",value.operations);
    Field(out,"AuthorizationTrailReport.fieldLineages",value.fieldLineages);
    Field(out,"AuthorizationTrailReport.predicates",value.predicates);
    Field(out,"AuthorizationTrailReport.stages",value.stages);
    Field(out,"AuthorizationTrailReport.conclusions",value.conclusions);
    Field(out,"AuthorizationTrailReport.warnings",value.warnings);
    Field(out,"AuthorizationTrailReport.completeness",value.completeness);
}
inline void Value(Writer& out, const AuthorizationTrailStage& value) {
    Field(out,"AuthorizationTrailStage.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailStage.inputIndexValid",value.inputIndexValid);
    Field(out,"AuthorizationTrailStage.stage",value.stage);
    Field(out,"AuthorizationTrailStage.kind",value.kind);
    Field(out,"AuthorizationTrailStage.level",value.level);
    Field(out,"AuthorizationTrailStage.location",value.location);
    Field(out,"AuthorizationTrailStage.label",value.label);
    Field(out,"AuthorizationTrailStage.evidence",value.evidence);
    Field(out,"AuthorizationTrailStage.honestyLabel",value.honestyLabel);
    Field(out,"AuthorizationTrailStage.orderWithinStage",value.orderWithinStage);
    Field(out,"AuthorizationTrailStage.confidence",value.confidence);
    Field(out,"AuthorizationTrailStage.complete",value.complete);
}
inline void Value(Writer& out, const AuthorizationTrailStringAnchor& value) {
    Field(out,"AuthorizationTrailStringAnchor.inputIndex",value.inputIndex);
    Field(out,"AuthorizationTrailStringAnchor.kind",value.kind);
    Field(out,"AuthorizationTrailStringAnchor.label",value.label);
    Field(out,"AuthorizationTrailStringAnchor.literal",value.literal);
    Field(out,"AuthorizationTrailStringAnchor.source",value.source);
    Field(out,"AuthorizationTrailStringAnchor.references",value.references);
    Field(out,"AuthorizationTrailStringAnchor.xrefScopeComplete",value.xrefScopeComplete);
    Field(out,"AuthorizationTrailStringAnchor.referencesTruncated",value.referencesTruncated);
    Field(out,"AuthorizationTrailStringAnchor.complete",value.complete);
    Field(out,"AuthorizationTrailStringAnchor.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationTrailStringReference& value) {
    Field(out,"AuthorizationTrailStringReference.reference",value.reference);
    Field(out,"AuthorizationTrailStringReference.containingFunction",value.containingFunction);
    Field(out,"AuthorizationTrailStringReference.nearbyBranch",value.nearbyBranch);
    Field(out,"AuthorizationTrailStringReference.instructionDistance",value.instructionDistance);
    Field(out,"AuthorizationTrailStringReference.nearbyBranchAfterReference",value.nearbyBranchAfterReference);
    Field(out,"AuthorizationTrailStringReference.nearbyByCodeOrder",value.nearbyByCodeOrder);
    Field(out,"AuthorizationTrailStringReference.containingFunctionExact",value.containingFunctionExact);
    Field(out,"AuthorizationTrailStringReference.branchSearchComplete",value.branchSearchComplete);
    Field(out,"AuthorizationTrailStringReference.evidence",value.evidence);
}
inline void Value(Writer& out, const AuthorizationTrailWarning& value) {
    Field(out,"AuthorizationTrailWarning.kind",value.kind);
    Field(out,"AuthorizationTrailWarning.globalPredicateIndex",value.globalPredicateIndex);
    Field(out,"AuthorizationTrailWarning.globalPredicateIndexValid",value.globalPredicateIndexValid);
    Field(out,"AuthorizationTrailWarning.secondaryPredicateIndices",value.secondaryPredicateIndices);
    Field(out,"AuthorizationTrailWarning.operationIndices",value.operationIndices);
    Field(out,"AuthorizationTrailWarning.text",value.text);
}
inline void Value(Writer& out, const CodeByteSignature& value) {
    Field(out,"CodeByteSignature.length",value.length);
    Field(out,"CodeByteSignature.expected",value.expected);
    Field(out,"CodeByteSignature.compareMask",value.compareMask);
}
inline void Value(Writer& out, const CrackmeTrail& value) {
    Field(out,"CrackmeTrail.endpointIndex",value.endpointIndex);
    Field(out,"CrackmeTrail.artifactIndices",value.artifactIndices);
    Field(out,"CrackmeTrail.correlationIndices",value.correlationIndices);
    Field(out,"CrackmeTrail.returnFlowIndices",value.returnFlowIndices);
    Field(out,"CrackmeTrail.replyDecisionFlowIndices",value.replyDecisionFlowIndices);
    Field(out,"CrackmeTrail.stages",value.stages);
    Field(out,"CrackmeTrail.confidence",value.confidence);
    Field(out,"CrackmeTrail.label",value.label);
    Field(out,"CrackmeTrail.confidenceLabel",value.confidenceLabel);
    Field(out,"CrackmeTrail.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const CrackmeTriageApiEvidence& value) {
    Field(out,"CrackmeTriageApiEvidence.dll",value.dll);
    Field(out,"CrackmeTriageApiEvidence.importName",value.importName);
    Field(out,"CrackmeTriageApiEvidence.canonicalName",value.canonicalName);
    Field(out,"CrackmeTriageApiEvidence.family",value.family);
    Field(out,"CrackmeTriageApiEvidence.stage",value.stage);
    Field(out,"CrackmeTriageApiEvidence.address",value.address);
    Field(out,"CrackmeTriageApiEvidence.addressValid",value.addressValid);
    Field(out,"CrackmeTriageApiEvidence.lifecycle",value.lifecycle);
    Field(out,"CrackmeTriageApiEvidence.callsites",value.callsites);
}
inline void Value(Writer& out, const CrackmeTriageCompleteness& value) {
    Field(out,"CrackmeTriageCompleteness.complete",value.complete);
    Field(out,"CrackmeTriageCompleteness.cancelled",value.cancelled);
    Field(out,"CrackmeTriageCompleteness.bytesTruncated",value.bytesTruncated);
    Field(out,"CrackmeTriageCompleteness.stringsTruncated",value.stringsTruncated);
    Field(out,"CrackmeTriageCompleteness.endpointsTruncated",value.endpointsTruncated);
    Field(out,"CrackmeTriageCompleteness.routesTruncated",value.routesTruncated);
    Field(out,"CrackmeTriageCompleteness.apisTruncated",value.apisTruncated);
    Field(out,"CrackmeTriageCompleteness.correlationsTruncated",value.correlationsTruncated);
    Field(out,"CrackmeTriageCompleteness.returnFlowsTruncated",value.returnFlowsTruncated);
    Field(out,"CrackmeTriageCompleteness.returnLineageTruncated",value.returnLineageTruncated);
    Field(out,"CrackmeTriageCompleteness.replyDecisionFlowsTruncated",value.replyDecisionFlowsTruncated);
    Field(out,"CrackmeTriageCompleteness.sourcesTruncated",value.sourcesTruncated);
    Field(out,"CrackmeTriageCompleteness.candidateFunctionsTruncated",value.candidateFunctionsTruncated);
    Field(out,"CrackmeTriageCompleteness.xrefsComplete",value.xrefsComplete);
    Field(out,"CrackmeTriageCompleteness.stopReason",value.stopReason);
    Field(out,"CrackmeTriageCompleteness.bytesTotal",value.bytesTotal);
    Field(out,"CrackmeTriageCompleteness.bytesExamined",value.bytesExamined);
    Field(out,"CrackmeTriageCompleteness.stringsExamined",value.stringsExamined);
    Field(out,"CrackmeTriageCompleteness.reason",value.reason);
}
inline void Value(Writer& out, const CrackmeTriageCorrelation& value) {
    Field(out,"CrackmeTriageCorrelation.endpointIndex",value.endpointIndex);
    Field(out,"CrackmeTriageCorrelation.apiIndex",value.apiIndex);
    Field(out,"CrackmeTriageCorrelation.stage",value.stage);
    Field(out,"CrackmeTriageCorrelation.trailStage",value.trailStage);
    Field(out,"CrackmeTriageCorrelation.functionAddress",value.functionAddress);
    Field(out,"CrackmeTriageCorrelation.functionAddressValid",value.functionAddressValid);
    Field(out,"CrackmeTriageCorrelation.functionName",value.functionName);
    Field(out,"CrackmeTriageCorrelation.endpointFunctionAddress",value.endpointFunctionAddress);
    Field(out,"CrackmeTriageCorrelation.endpointFunctionAddressValid",value.endpointFunctionAddressValid);
    Field(out,"CrackmeTriageCorrelation.endpointFunctionName",value.endpointFunctionName);
    Field(out,"CrackmeTriageCorrelation.endpointReference",value.endpointReference);
    Field(out,"CrackmeTriageCorrelation.apiCallsite",value.apiCallsite);
    Field(out,"CrackmeTriageCorrelation.apiCallsiteValid",value.apiCallsiteValid);
    Field(out,"CrackmeTriageCorrelation.graphDepth",value.graphDepth);
    Field(out,"CrackmeTriageCorrelation.directArgument",value.directArgument);
    Field(out,"CrackmeTriageCorrelation.replyToDecision",value.replyToDecision);
    Field(out,"CrackmeTriageCorrelation.confidence",value.confidence);
    Field(out,"CrackmeTriageCorrelation.confidenceLabel",value.confidenceLabel);
    Field(out,"CrackmeTriageCorrelation.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const CrackmeTriageEndpoint& value) {
    Field(out,"CrackmeTriageEndpoint.display",value.display);
    Field(out,"CrackmeTriageEndpoint.host",value.host);
    Field(out,"CrackmeTriageEndpoint.scheme",value.scheme);
    Field(out,"CrackmeTriageEndpoint.port",value.port);
    Field(out,"CrackmeTriageEndpoint.portValid",value.portValid);
    Field(out,"CrackmeTriageEndpoint.kind",value.kind);
    Field(out,"CrackmeTriageEndpoint.scope",value.scope);
    Field(out,"CrackmeTriageEndpoint.paths",value.paths);
    Field(out,"CrackmeTriageEndpoint.sources",value.sources);
    Field(out,"CrackmeTriageEndpoint.correlationIndices",value.correlationIndices);
    Field(out,"CrackmeTriageEndpoint.stages",value.stages);
    Field(out,"CrackmeTriageEndpoint.confidence",value.confidence);
    Field(out,"CrackmeTriageEndpoint.confidenceLabel",value.confidenceLabel);
    Field(out,"CrackmeTriageEndpoint.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const CrackmeTriageLiteralSource& value) {
    Field(out,"CrackmeTriageLiteralSource.role",value.role);
    Field(out,"CrackmeTriageLiteralSource.encoding",value.encoding);
    Field(out,"CrackmeTriageLiteralSource.location",value.location);
    Field(out,"CrackmeTriageLiteralSource.literal",value.literal);
    Field(out,"CrackmeTriageLiteralSource.fileOffset",value.fileOffset);
    Field(out,"CrackmeTriageLiteralSource.literalFileOffset",value.literalFileOffset);
    Field(out,"CrackmeTriageLiteralSource.address",value.address);
    Field(out,"CrackmeTriageLiteralSource.literalAddress",value.literalAddress);
    Field(out,"CrackmeTriageLiteralSource.addressValid",value.addressValid);
    Field(out,"CrackmeTriageLiteralSource.literalAddressValid",value.literalAddressValid);
    Field(out,"CrackmeTriageLiteralSource.fileOffsetValid",value.fileOffsetValid);
    Field(out,"CrackmeTriageLiteralSource.textTruncated",value.textTruncated);
}
inline void Value(Writer& out, const CrackmeTriageReport& value) {
    Field(out,"CrackmeTriageReport.endpoints",value.endpoints);
    Field(out,"CrackmeTriageReport.routes",value.routes);
    Field(out,"CrackmeTriageReport.artifacts",value.artifacts);
    Field(out,"CrackmeTriageReport.apis",value.apis);
    Field(out,"CrackmeTriageReport.correlations",value.correlations);
    Field(out,"CrackmeTriageReport.returnFlows",value.returnFlows);
    Field(out,"CrackmeTriageReport.replyDecisionFlows",value.replyDecisionFlows);
    Field(out,"CrackmeTriageReport.trails",value.trails);
    Field(out,"CrackmeTriageReport.stages",value.stages);
    Field(out,"CrackmeTriageReport.authorization",value.authorization);
    Field(out,"CrackmeTriageReport.authorizationTrail",value.authorizationTrail);
    Field(out,"CrackmeTriageReport.authorizationPatchAdvice",value.authorizationPatchAdvice);
    Field(out,"CrackmeTriageReport.label",value.label);
    Field(out,"CrackmeTriageReport.completeness",value.completeness);
}
inline void Value(Writer& out, const CrackmeTriageReturnDecisionInput& value) {
    Field(out,"CrackmeTriageReturnDecisionInput.comparisonAddress",value.comparisonAddress);
    Field(out,"CrackmeTriageReturnDecisionInput.comparisonAddressValid",value.comparisonAddressValid);
    Field(out,"CrackmeTriageReturnDecisionInput.comparisonInstruction",value.comparisonInstruction);
    Field(out,"CrackmeTriageReturnDecisionInput.comparisonSignature",value.comparisonSignature);
    Field(out,"CrackmeTriageReturnDecisionInput.predicate",value.predicate);
    Field(out,"CrackmeTriageReturnDecisionInput.expectedValue",value.expectedValue);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionAddress",value.decisionAddress);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionAddressValid",value.decisionAddressValid);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionInstruction",value.decisionInstruction);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionSignature",value.decisionSignature);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionTarget",value.decisionTarget);
    Field(out,"CrackmeTriageReturnDecisionInput.decisionTargetValid",value.decisionTargetValid);
    Field(out,"CrackmeTriageReturnDecisionInput.fallthroughAddress",value.fallthroughAddress);
    Field(out,"CrackmeTriageReturnDecisionInput.fallthroughAddressValid",value.fallthroughAddressValid);
    Field(out,"CrackmeTriageReturnDecisionInput.takenDisposition",value.takenDisposition);
    Field(out,"CrackmeTriageReturnDecisionInput.fallthroughDisposition",value.fallthroughDisposition);
    Field(out,"CrackmeTriageReturnDecisionInput.successAddress",value.successAddress);
    Field(out,"CrackmeTriageReturnDecisionInput.successAddressValid",value.successAddressValid);
    Field(out,"CrackmeTriageReturnDecisionInput.failureAddress",value.failureAddress);
    Field(out,"CrackmeTriageReturnDecisionInput.failureAddressValid",value.failureAddressValid);
    Field(out,"CrackmeTriageReturnDecisionInput.hops",value.hops);
    Field(out,"CrackmeTriageReturnDecisionInput.evidence",value.evidence);
    Field(out,"CrackmeTriageReturnDecisionInput.confidence",value.confidence);
}
inline void Value(Writer& out, const CrackmeTriageRoute& value) {
    Field(out,"CrackmeTriageRoute.path",value.path);
    Field(out,"CrackmeTriageRoute.sources",value.sources);
}
inline void Value(Writer& out, const CrackmeTriageStageEvidence& value) {
    Field(out,"CrackmeTriageStageEvidence.stage",value.stage);
    Field(out,"CrackmeTriageStageEvidence.apiCount",value.apiCount);
    Field(out,"CrackmeTriageStageEvidence.correlationCount",value.correlationCount);
    Field(out,"CrackmeTriageStageEvidence.confidence",value.confidence);
    Field(out,"CrackmeTriageStageEvidence.confidenceLabel",value.confidenceLabel);
    Field(out,"CrackmeTriageStageEvidence.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const NetworkArtifact& value) {
    Field(out,"NetworkArtifact.kind",value.kind);
    Field(out,"NetworkArtifact.value",value.value);
    Field(out,"NetworkArtifact.sources",value.sources);
    Field(out,"NetworkArtifact.endpointIndex",value.endpointIndex);
    Field(out,"NetworkArtifact.endpointIndexValid",value.endpointIndexValid);
    Field(out,"NetworkArtifact.functionAddress",value.functionAddress);
    Field(out,"NetworkArtifact.functionAddressValid",value.functionAddressValid);
    Field(out,"NetworkArtifact.functionAddresses",value.functionAddresses);
    Field(out,"NetworkArtifact.replyLinked",value.replyLinked);
    Field(out,"NetworkArtifact.decisionEligible",value.decisionEligible);
    Field(out,"NetworkArtifact.confidence",value.confidence);
    Field(out,"NetworkArtifact.confidenceLabel",value.confidenceLabel);
    Field(out,"NetworkArtifact.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const NetworkReplyDecisionFlow& value) {
    Field(out,"NetworkReplyDecisionFlow.apiIndex",value.apiIndex);
    Field(out,"NetworkReplyDecisionFlow.apiIndexValid",value.apiIndexValid);
    Field(out,"NetworkReplyDecisionFlow.callsite",value.callsite);
    Field(out,"NetworkReplyDecisionFlow.callsiteValid",value.callsiteValid);
    Field(out,"NetworkReplyDecisionFlow.functionAddress",value.functionAddress);
    Field(out,"NetworkReplyDecisionFlow.functionAddressValid",value.functionAddressValid);
    Field(out,"NetworkReplyDecisionFlow.functionName",value.functionName);
    Field(out,"NetworkReplyDecisionFlow.kind",value.kind);
    Field(out,"NetworkReplyDecisionFlow.outputArgumentIndex",value.outputArgumentIndex);
    Field(out,"NetworkReplyDecisionFlow.outputRole",value.outputRole);
    Field(out,"NetworkReplyDecisionFlow.outputExpression",value.outputExpression);
    Field(out,"NetworkReplyDecisionFlow.comparisonAddress",value.comparisonAddress);
    Field(out,"NetworkReplyDecisionFlow.comparisonAddressValid",value.comparisonAddressValid);
    Field(out,"NetworkReplyDecisionFlow.comparisonInstruction",value.comparisonInstruction);
    Field(out,"NetworkReplyDecisionFlow.comparisonSignature",value.comparisonSignature);
    Field(out,"NetworkReplyDecisionFlow.comparisonSummary",value.comparisonSummary);
    Field(out,"NetworkReplyDecisionFlow.expectedValue",value.expectedValue);
    Field(out,"NetworkReplyDecisionFlow.decisionAddress",value.decisionAddress);
    Field(out,"NetworkReplyDecisionFlow.decisionAddressValid",value.decisionAddressValid);
    Field(out,"NetworkReplyDecisionFlow.decisionTarget",value.decisionTarget);
    Field(out,"NetworkReplyDecisionFlow.decisionTargetValid",value.decisionTargetValid);
    Field(out,"NetworkReplyDecisionFlow.fallthroughAddress",value.fallthroughAddress);
    Field(out,"NetworkReplyDecisionFlow.fallthroughAddressValid",value.fallthroughAddressValid);
    Field(out,"NetworkReplyDecisionFlow.decisionInstruction",value.decisionInstruction);
    Field(out,"NetworkReplyDecisionFlow.decisionSignature",value.decisionSignature);
    Field(out,"NetworkReplyDecisionFlow.takenPathSummary",value.takenPathSummary);
    Field(out,"NetworkReplyDecisionFlow.fallthroughPathSummary",value.fallthroughPathSummary);
    Field(out,"NetworkReplyDecisionFlow.matchAddress",value.matchAddress);
    Field(out,"NetworkReplyDecisionFlow.matchAddressValid",value.matchAddressValid);
    Field(out,"NetworkReplyDecisionFlow.mismatchAddress",value.mismatchAddress);
    Field(out,"NetworkReplyDecisionFlow.mismatchAddressValid",value.mismatchAddressValid);
    Field(out,"NetworkReplyDecisionFlow.evidence",value.evidence);
    Field(out,"NetworkReplyDecisionFlow.confidence",value.confidence);
    Field(out,"NetworkReplyDecisionFlow.confidenceLabel",value.confidenceLabel);
    Field(out,"NetworkReplyDecisionFlow.honestyLabel",value.honestyLabel);
}
inline void Value(Writer& out, const NetworkReturnFlow& value) {
    Field(out,"NetworkReturnFlow.apiIndex",value.apiIndex);
    Field(out,"NetworkReturnFlow.apiIndexValid",value.apiIndexValid);
    Field(out,"NetworkReturnFlow.callsite",value.callsite);
    Field(out,"NetworkReturnFlow.callsiteValid",value.callsiteValid);
    Field(out,"NetworkReturnFlow.functionAddress",value.functionAddress);
    Field(out,"NetworkReturnFlow.functionAddressValid",value.functionAddressValid);
    Field(out,"NetworkReturnFlow.functionName",value.functionName);
    Field(out,"NetworkReturnFlow.returnValueUseKnown",value.returnValueUseKnown);
    Field(out,"NetworkReturnFlow.returnValueUsed",value.returnValueUsed);
    Field(out,"NetworkReturnFlow.useKind",value.useKind);
    Field(out,"NetworkReturnFlow.useAddress",value.useAddress);
    Field(out,"NetworkReturnFlow.useAddressValid",value.useAddressValid);
    Field(out,"NetworkReturnFlow.useInstruction",value.useInstruction);
    Field(out,"NetworkReturnFlow.useSummary",value.useSummary);
    Field(out,"NetworkReturnFlow.resultInfluencesDecision",value.resultInfluencesDecision);
    Field(out,"NetworkReturnFlow.decisionAddress",value.decisionAddress);
    Field(out,"NetworkReturnFlow.decisionAddressValid",value.decisionAddressValid);
    Field(out,"NetworkReturnFlow.decisionTarget",value.decisionTarget);
    Field(out,"NetworkReturnFlow.decisionTargetValid",value.decisionTargetValid);
    Field(out,"NetworkReturnFlow.decisionInstruction",value.decisionInstruction);
    Field(out,"NetworkReturnFlow.evidence",value.evidence);
    Field(out,"NetworkReturnFlow.confidence",value.confidence);
    Field(out,"NetworkReturnFlow.confidenceLabel",value.confidenceLabel);
    Field(out,"NetworkReturnFlow.honestyLabel",value.honestyLabel);
    Field(out,"NetworkReturnFlow.continuationAddress",value.continuationAddress);
    Field(out,"NetworkReturnFlow.continuationAddressValid",value.continuationAddressValid);
    Field(out,"NetworkReturnFlow.continuationSignature",value.continuationSignature);
    Field(out,"NetworkReturnFlow.continuationFileOffset",value.continuationFileOffset);
    Field(out,"NetworkReturnFlow.continuationFileOffsetValid",value.continuationFileOffsetValid);
    Field(out,"NetworkReturnFlow.lineageAnalysisAttempted",value.lineageAnalysisAttempted);
    Field(out,"NetworkReturnFlow.lineageComplete",value.lineageComplete);
    Field(out,"NetworkReturnFlow.lineageIncompleteReason",value.lineageIncompleteReason);
    Field(out,"NetworkReturnFlow.decisions",value.decisions);
}
inline void Value(Writer& out, const PersistentStateIdentity& value) {
    Field(out,"PersistentStateIdentity.kind",value.kind);
    Field(out,"PersistentStateIdentity.canonicalScope",value.canonicalScope);
    Field(out,"PersistentStateIdentity.canonicalKey",value.canonicalKey);
    Field(out,"PersistentStateIdentity.canonicalValue",value.canonicalValue);
    Field(out,"PersistentStateIdentity.display",value.display);
    Field(out,"PersistentStateIdentity.valid",value.valid);
    Field(out,"PersistentStateIdentity.exact",value.exact);
}
inline void Value(Writer& out, const PersistentStateOperation& value) {
    Field(out,"PersistentStateOperation.access",value.access);
    Field(out,"PersistentStateOperation.identity",value.identity);
    Field(out,"PersistentStateOperation.location",value.location);
    Field(out,"PersistentStateOperation.apiDll",value.apiDll);
    Field(out,"PersistentStateOperation.apiName",value.apiName);
    Field(out,"PersistentStateOperation.evidence",value.evidence);
    Field(out,"PersistentStateOperation.operationComplete",value.operationComplete);
    Field(out,"PersistentStateOperation.startupReachable",value.startupReachable);
    Field(out,"PersistentStateOperation.startupDepth",value.startupDepth);
    Field(out,"PersistentStateOperation.startupDepthValid",value.startupDepthValid);
    Field(out,"PersistentStateOperation.controllingDecisionIndex",value.controllingDecisionIndex);
    Field(out,"PersistentStateOperation.controllingDecisionIndexValid",value.controllingDecisionIndexValid);
    Field(out,"PersistentStateOperation.controllingBranch",value.controllingBranch);
    Field(out,"PersistentStateOperation.transformOperationIndex",value.transformOperationIndex);
    Field(out,"PersistentStateOperation.transformOperationIndexValid",value.transformOperationIndexValid);
    Field(out,"PersistentStateOperation.outputArgumentIndex",value.outputArgumentIndex);
    Field(out,"PersistentStateOperation.outputArgumentIndexValid",value.outputArgumentIndexValid);
    Field(out,"PersistentStateOperation.outputExpression",value.outputExpression);
}
inline void Value(Writer& out, const ValueProvenanceHop& value) {
    Field(out,"ValueProvenanceHop.kind",value.kind);
    Field(out,"ValueProvenanceHop.address",value.address);
    Field(out,"ValueProvenanceHop.addressValid",value.addressValid);
    Field(out,"ValueProvenanceHop.functionAddress",value.functionAddress);
    Field(out,"ValueProvenanceHop.functionAddressValid",value.functionAddressValid);
    Field(out,"ValueProvenanceHop.functionName",value.functionName);
    Field(out,"ValueProvenanceHop.instruction",value.instruction);
    Field(out,"ValueProvenanceHop.fromExpression",value.fromExpression);
    Field(out,"ValueProvenanceHop.toExpression",value.toExpression);
    Field(out,"ValueProvenanceHop.evidence",value.evidence);
    Field(out,"ValueProvenanceHop.confidence",value.confidence);
}
class Corpus {
    Writer writer_;
    size_t reports_ = 0;
public:
    void observe(const CrackmeTriageReport& report) {
        Integer(writer_,++reports_); Value(writer_,report);
    }
    bool finish(const char* name) {
        const auto path=std::filesystem::path(__FILE__).parent_path()/"fixtures"/"triage_baseline"/(std::string(name)+".bin");
        std::ifstream file(path,std::ios::binary);
        const bool opened=static_cast<bool>(file);
        const std::string expected((std::istreambuf_iterator<char>(file)),{});
        const bool match=opened && !file.bad() && expected==writer_.bytes;
        if(!match) {
            const auto mismatch=std::mismatch(expected.begin(),expected.end(),writer_.bytes.begin(),writer_.bytes.end());
            std::printf("TRIAGE-MISMATCH %s at byte %zu (expected %zu, actual %zu)\n",name,
                static_cast<size_t>(mismatch.first-expected.begin()),expected.size(),writer_.bytes.size());
        }
        for(const auto& [field,count]:writer_.populated)
            std::printf("TRIAGE-COVERAGE %s %zu\n",field.c_str(),count);
        std::printf("TRIAGE-BASELINE %s %zu reports %zu bytes\n",name,reports_,writer_.bytes.size());
        return match && reports_ != 0;
    }
};
inline Corpus* active = nullptr;
inline void Observe(const CrackmeTriageReport& report) { if(active) active->observe(report); }
} // namespace triage_baseline
