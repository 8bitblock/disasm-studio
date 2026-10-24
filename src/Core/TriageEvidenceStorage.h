#pragma once
#include "TriageAuthorizationEvidence.h"
#include "AnalysisRetainedSize.h"
#include <type_traits>

namespace ds::detail {
// Stage-owned retained allocations only. Shared immutable prerequisites are
// charged once by their owners; allocator metadata/RSS and temporary CFG/search
// allocations are not represented by this measure.
size_t TriageNestedStorage(const ValueProvenanceHop&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationLocation&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationPathInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const PersistentStateIdentity&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const PersistentStateOperationInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationDecisionInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageApiArgumentInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageReplyDecisionInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageReturnDecisionInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageApiCallInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageScalarCallEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageReplyCallEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageLocalEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageScalarEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageReplyEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriagePreparedEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationAnalysisCompleteness&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationAnalysisReport&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationFlow&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationPatchAdvice&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationPatchBytePlan&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationPath&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationPredicatePatchAdvice&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationStageRecord&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailCompleteness&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailConclusion&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailConclusionEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFeatureOperation&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFieldAccess&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFieldIdentity&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFieldLineage&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailPredicate&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailPredicateUse&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailReport&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStage&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStringAnchor&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStringReference&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailWarning&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CodeByteSignature&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTrail&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageApiEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageCompleteness&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageCorrelation&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageEndpoint&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageLiteralSource&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageReport&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageRoute&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const CrackmeTriageStageEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const NetworkArtifact&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const NetworkReplyDecisionFlow&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const NetworkReturnFlow&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const PersistentStateOperation&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageImportIdentity&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageLineageIndex&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageReportEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStringReferenceInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStringAnchorInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailPredicateCandidateInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailPredicateUseInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFieldAccessInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailPredicateRelationInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailFeatureOperationInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailOperationGuardInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailStageEvidenceInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const AuthorizationTrailConclusionEvidenceInput&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriagePredicateEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageTrailEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriageRankedTrailEvidence&,TriageFactPoll* poll=nullptr);
size_t TriageNestedStorage(const TriagePatchAdviceEvidence&,TriageFactPoll* poll=nullptr);
// Only fixed-size/trivial values can silently have no nested allocation.
// A newly introduced owning row requires an explicit overload above.
template<class T> requires std::is_trivially_copyable_v<T>
size_t TriageNestedStorage(const T&,TriageFactPoll* poll=nullptr) { if(poll)poll->tick();return 0; }
inline size_t TriageNestedStorage(const TriageStateDecisionLink&,TriageFactPoll* poll=nullptr) { if(poll)poll->tick();return 0; } // prerequisite owner charged separately
inline size_t TriageNestedStorage(const std::string& s,TriageFactPoll* poll=nullptr) { if(poll)poll->tick();return AddAnalysisRetainedBytes(s.capacity(),size_t{1}); }
template<class T,size_t N> size_t TriageNestedStorage(const std::array<T,N>& rows,TriageFactPoll* poll=nullptr);
template<class T> size_t TriageNestedStorage(const std::vector<T>& rows,TriageFactPoll* poll=nullptr);
template<class T> size_t TriageNestedStorage(const std::unordered_set<T>& rows,TriageFactPoll* poll=nullptr);
template<class K,class V> size_t TriageNestedStorage(const std::unordered_map<K,V>& rows,TriageFactPoll* poll=nullptr);
template<class T,size_t N> size_t TriageNestedStorage(const std::array<T,N>& rows,TriageFactPoll* poll) {
    size_t bytes=0;
    for(const auto& row:rows) bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row,poll));
    return bytes;
}
template<class T> size_t TriageNestedStorage(const std::vector<T>& rows,TriageFactPoll* poll) {
    size_t bytes=MultiplyAnalysisRetainedBytes(rows.capacity(),sizeof(T));
    for(const auto& row:rows) bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row,poll));
    return bytes;
}
// Explicit conservative Windows/v143 bucket/node model; tested separately
// from ordinary allocator peak observations. No shared prerequisite is copied.
template<class T> size_t TriageNestedStorage(const std::unordered_set<T>& rows,TriageFactPoll* poll) {
    size_t bytes=MultiplyAnalysisRetainedBytes(rows.bucket_count(),sizeof(void*)*2);
    bytes=AddAnalysisRetainedBytes(bytes,MultiplyAnalysisRetainedBytes(AddAnalysisRetainedBytes(rows.size(),size_t{1}),sizeof(T)+sizeof(void*)*3));
    for(const auto& row:rows) bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(row,poll));
    return bytes;
}
template<class K,class V> size_t TriageNestedStorage(const std::unordered_map<K,V>& rows,TriageFactPoll* poll) {
    size_t bytes=MultiplyAnalysisRetainedBytes(rows.bucket_count(),sizeof(void*)*2);
    bytes=AddAnalysisRetainedBytes(bytes,MultiplyAnalysisRetainedBytes(AddAnalysisRetainedBytes(rows.size(),size_t{1}),sizeof(typename std::unordered_map<K,V>::value_type)+sizeof(void*)*3));
    for(const auto& [key,value]:rows) {
        bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(key,poll));
        bytes=AddAnalysisRetainedBytes(bytes,TriageNestedStorage(value,poll));
    }
    return bytes;
}
template<class T> size_t TriageRetainedStorage(const T& evidence,TriageFactPoll* poll=nullptr) {
    return AddAnalysisRetainedBytes(AddAnalysisRetainedBytes(sizeof(T),size_t{64}),TriageNestedStorage(evidence,poll));
}
} // namespace ds::detail
