#include "TriageEvidenceStorage.h"
//
// AnalysisService.cpp — see AnalysisService.h.
//
#include "AnalysisTriagePass.h"
#include "TriageFunctionEvidence.h"
#include "ApiDatabase.h"
#include "BinaryFile.h"
#include "CodeByteSignatureBuilder.h"
#include "Project.h"
#include "JumpTableResolver.h"
#include "FuncAnnotate.h"
#include "AuthorizationPatchAdvisor.h"
#include "AuthorizationFieldAlias.h"
#include "MachineIdentityApiCatalog.h"
#include "PersistentStateCatalog.h"
#include "ValidationApiCatalog.h"
#include "VerificationApiCatalog.h"
#include "SynthesisJob.h"     // K_Synthesis (F1)
#include "PathExploreJob.h"   // K_PathExplore (F3, static)
#include "../Disasm/JvmDisassembler.h"   // AttachJvmClass (JavaClass symbolication)
#include "../Disasm/GmlDisassembler.h"
#include "InstructionReference.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "TriageLineageEvidence.h"
#include "TriagePathEvidence.h"
namespace ds::detail {

std::shared_ptr<const TriageLineageIndex> BuildTriageLineageIndex(
    const TriageSourceOwner& source,std::shared_ptr<const TriageLocalEvidence> local,
    const std::function<bool()>& cancelled,TriageReducerLimits budget) {
    if(!local || !local->functions || !local->functions->image)
        throw std::invalid_argument("missing triage lineage prerequisite");
    RequireTriageSource(local->source,source);
    RequireTriageSource(local->functions->source,source);
    RequireTriageSource(local->functions->image->source,source);
    TriageReducerWork work(cancelled,budget);auto& poll=work.poll();poll.checkpoint();
    auto result=std::make_shared<TriageLineageIndex>();result->local=std::move(local);
    const auto& functions=result->local->functions->functions;
    for(size_t i=0;i<functions.size();++i) { poll.tick();result->summaryByFunction[functions[i].address]=i; }
    for(const auto& operation:result->local->stateOperations) {
        poll.tick();
        if(operation.access==PersistentStateAccess::Write && operation.location.addressValid && operation.location.functionAddressValid)
            result->writeCallsitesByFunction[operation.location.functionAddress].insert(operation.location.address);
    }
    poll.checkpoint();result->usage=work.finish(TriageRetainedStorage(*result,&poll));return result;
}
bool TriageLineageIndex::summaryForTarget(const TriageSourceOwner& source,uint64_t target,size_t& index) const {
    RequireTriageSource(local->source,source);
    auto found=summaryByFunction.find(target);
    if(found==summaryByFunction.end()) {
        uint64_t owner=0;std::string ignored;
        if(!local->functions->image->ownerOf(source,target,owner,ignored)) return false;
        found=summaryByFunction.find(owner);
    }
    if(found==summaryByFunction.end()) return false;
    index=found->second;return true;
}
const std::unordered_set<uint64_t>& TriageLineageIndex::writes(uint64_t function) const {
    static const std::unordered_set<uint64_t> empty;
    const auto found=writeCallsitesByFunction.find(function);
    return found==writeCallsitesByFunction.end()?empty:found->second;
}
TriagePreparedEvidence PrepareTriageEvidence(const TriageSourceOwner& source,
    const std::shared_ptr<const TriageLocalEvidence>& local,
    const std::shared_ptr<const TriageScalarEvidence>& scalar,
    const std::shared_ptr<const TriageReplyEvidence>& reply,
    const std::function<bool()>& cancelled,TriageReducerLimits budget) {
    if(!local || !scalar || !reply || !scalar->index || scalar->index->local!=local || reply->scalar!=scalar)
        throw std::invalid_argument("triage evidence prerequisites belong to different stage invocations");
    RequireTriageSource(local->source,source);
    TriageReducerWork work(cancelled,budget);auto& poll=work.poll();poll.checkpoint();
    for(const auto& call:scalar->calls) { poll.tick();local->get(source,call.call); }
    for(const auto& call:reply->calls) { poll.tick();local->get(source,call.call); }
    for(const auto& link:reply->stateLinks) {
        poll.tick();if(!link.valid) continue;local->get(source,link.operation);
        if(link.decisionIndex>=local->decisions.size()+scalar->decisions.size()+reply->decisions.size())
            throw std::invalid_argument("triage reply decision link is out of bounds");
    }
    TriagePreparedEvidence result;result.source=source;
    result.apiCalls=local->apiCalls;result.stateOperations=local->stateOperations;result.decisions=local->decisions;result.replyKeys=local->replyKeys;
    result.apiCallsComplete=reply->apiCallsComplete;result.decisionsComplete=reply->decisionsComplete;result.stateOperationsComplete=local->stateOperationsComplete;
    for(const auto& call:scalar->calls) {
        poll.tick();auto& target=result.apiCalls[call.call.index];
        target.returnLineageAnalysisAttempted=call.returnLineageAnalysisAttempted;
        target.returnLineageComplete=call.returnLineageComplete;
        target.returnLineageIncompleteReason=call.returnLineageIncompleteReason;
        target.returnDecisions.insert(target.returnDecisions.end(),call.returnDecisions.begin(),call.returnDecisions.end());
    }
    for(const auto& call:reply->calls) {
        poll.tick();auto& target=result.apiCalls[call.call.index];
        target.replyDecisionAnalysisAttempted=call.replyDecisionAnalysisAttempted;
        target.replyDecisionsComplete=call.replyDecisionsComplete;
        target.replyDecisionIncompleteReason=call.replyDecisionIncompleteReason;
        target.replyDecisions=call.replyDecisions;
    }
    for(const auto& decision:scalar->decisions) { poll.tick();result.decisions.push_back(decision); }
    for(const auto& decision:reply->decisions) { poll.tick();result.decisions.push_back(decision); }
    for(const auto& key:reply->replyKeys) { poll.tick();result.replyKeys.push_back(key); }
    for(const auto& link:reply->stateLinks) {
        poll.tick();if(!link.valid) continue;auto& target=result.stateOperations[link.operation.index];
        target.controllingDecisionIndex=link.decisionIndex;target.controllingDecisionIndexValid=true;target.controllingBranch=link.branch;
    }
    poll.checkpoint();result.usage=work.finish(TriageRetainedStorage(result,&poll));return result;
}
} // namespace ds::detail
