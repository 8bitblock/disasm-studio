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

#include "TriageAuthorizationEvidence.h"
#include "TriagePathEvidence.h"
namespace ds::detail {

void RequireTriageReportEvidence(const TriageSourceOwner& source,const std::shared_ptr<const TriageReportEvidence>& basis) {
    if(!basis || !basis->lineage || !basis->lineage->local || !basis->lineage->local->functions || !basis->lineage->local->functions->image)
        throw std::invalid_argument("missing reconciled triage prerequisite");
    RequireTriageSource(basis->source,source);
    RequireTriageSource(basis->lineage->local->source,source);
    RequireTriageSource(basis->lineage->local->functions->source,source);
    RequireTriageSource(basis->lineage->local->functions->image->source,source);
}
std::shared_ptr<const TriageReportEvidence> BuildTriageReportEvidence(
    const TriageSourceOwner& source,const TriageSeedInputs& seed,const TriageImageSetup& image,
    std::shared_ptr<const TriageLineageIndex> lineage,
    const std::shared_ptr<const TriageScalarEvidence>& scalar,
    const std::shared_ptr<const TriageReplyEvidence>& reply,
    const std::function<bool()>& cancelled,TriageReducerLimits budget) {
    if(!lineage || !lineage->local || !lineage->local->functions ||
       lineage->local->functions->image!=image.facts)
        throw std::invalid_argument("report seed and lineage have different image owners");
    RequireTriageSource(seed.source,source);
    RequireTriageSource(lineage->local->source,source);
    RequireTriageSource(image.facts->source,source);
    TriageReducerWork work(cancelled,budget);auto& poll=work.poll();poll.checkpoint();
    // These isolated copies are compatibility inputs for the established pure
    // reducers. Neither prerequisite nor a partially accepted report is mutable.
    const std::function<bool()> checkpoint=[&] {poll.checkpoint();return false;};
    auto prepared=PrepareTriageEvidence(source,lineage->local,scalar,reply,checkpoint);
    auto triage=seed.input;
    auto authorization=image.authorization;
    triage.cancelled=checkpoint;
    authorization.cancelled=triage.cancelled;
    triage.apiCalls=std::move(prepared.apiCalls);
    triage.apiCallsComplete=prepared.apiCallsComplete;
    authorization.stateOperations=std::move(prepared.stateOperations);
    authorization.stateOperationsComplete=prepared.stateOperationsComplete;
    authorization.decisions=std::move(prepared.decisions);
    authorization.decisionsComplete=prepared.decisionsComplete;
    auto report=RunCrackmeTriage(triage);
    for(const auto& key:prepared.replyKeys) {
        poll.tick();if(key.decisionIndex>=authorization.decisions.size())continue;
        bool matched=false;
        for(size_t i=0;i<report.replyDecisionFlows.size();++i) {
            poll.tick();const auto& flow=report.replyDecisionFlows[i];
            if(!flow.decisionAddressValid || flow.decisionAddress!=key.decision ||
               !flow.functionAddressValid || flow.functionAddress!=key.function ||
               (flow.callsiteValid && flow.callsite!=key.callsite) ||
               (flow.comparisonAddressValid && flow.comparisonAddress!=key.comparison))continue;
            auto& decision=authorization.decisions[key.decisionIndex];
            decision.networkReplyFlowIndex=i;decision.networkReplyFlowIndexValid=true;
            matched=true;break;
        }
        if(!matched)authorization.decisionsComplete=false;
    }
    poll.checkpoint();report.authorization=RunAuthorizationAnalysis(authorization);
    auto result=std::make_shared<TriageReportEvidence>();result->source=source;result->lineage=std::move(lineage);
    result->report=std::move(report);result->callEdgesComplete=triage.callEdgesComplete;
    result->functionOwnershipComplete=triage.functionOwnershipComplete;
    result->imports.reserve(source->image()->imports().size());
    for(const auto& imported:source->image()->imports()) {
        poll.tick();if(!imported.addressKnown)continue;
        result->imports.emplace(imported.iatVA,TriageImportIdentity{imported.dll,imported.name});
    }
    poll.checkpoint();result->usage=work.finish(TriageRetainedStorage(*result,&poll));return result;
}
const AuthorizationTrailPredicateCandidateInput& TriagePredicateEvidence::get(const TriageSourceOwner& source,const TriagePredicateId& id) const {
    RequireTriageReportEvidence(source,basis);
    if(id.owner.get()!=this || id.index>=predicateCandidates.size()) throw std::invalid_argument("triage predicate owner/index mismatch");
    return predicateCandidates[id.index];
}
const AuthorizationTrailPredicateUseInput& TriagePredicateEvidence::get(const TriageSourceOwner& source,const TriagePredicateUseId& id) const {
    RequireTriageReportEvidence(source,basis);
    if(id.owner.get()!=this || id.index>=predicateUses.size()) throw std::invalid_argument("triage predicate use owner/index mismatch");
    return predicateUses[id.index];
}
std::optional<VerificationApiMatch> TriageVerificationFor(const TriageImportIndex& authorizationImports,const ApiCallObservation& call) {

    if (call.targetVAValid) {
        const auto imported = authorizationImports.find(
            call.targetVA);
        if (imported != authorizationImports.end())
            return LookupVerificationApi(imported->second.dll,
                                         imported->second.name);
    }
    return LookupVerificationApi({}, call.resolvedName);

}
std::optional<MachineIdentityApiMatch> TriageMachineIdentityFor(const TriageImportIndex& authorizationImports,const ApiCallObservation& call) {

    if (!call.targetVAValid) return std::nullopt;
    const auto imported = authorizationImports.find(
        call.targetVA);
    if (imported == authorizationImports.end())
        return std::nullopt;
    return LookupMachineIdentityApi(imported->second.dll,
                                    imported->second.name);

}
std::optional<VerificationApiMatch> TriageLoaderVerificationFor(const TriageImportIndex& authorizationImports,const ApiCallObservation& call) {

    if (!call.targetVAValid) return std::nullopt;
    const auto imported = authorizationImports.find(
        call.targetVA);
    if (imported == authorizationImports.end())
        return std::nullopt;
    return LookupVerificationApi(imported->second.dll,
                                 imported->second.name);

}
std::optional<NetworkApiMatch> TriageNetworkFor(const TriageImportIndex& authorizationImports,const ApiCallObservation& call) {

    if (call.targetVAValid) {
        const auto imported = authorizationImports.find(
            call.targetVA);
        if (imported != authorizationImports.end())
            return LookupNetworkApi(imported->second.dll,
                                    imported->second.name);
    }
    return std::nullopt;

}
bool TriageProvenAllowPathContains(const AuthorizationAnalysisReport& authorization,const TriageFunctionFacts& summary,uint64_t address,bool addressValid,bool& analysisComplete,const AuthorizationFlow** matchedFlow,TriageFactPoll* poll) {

    analysisComplete = true;
    if (matchedFlow) *matchedFlow = nullptr;
    if (!addressValid) return false;
    const BasicBlock* containing =
        authorizationBlockForAddress(summary.graph, address,poll);
    if (!containing) return false;
    const size_t containingIndex = static_cast<size_t>(
        containing - summary.graph.blocks.data());
    for (const AuthorizationFlow& flow :
         authorization.flows) { if(poll) poll->tick(); 
        // A local key-format comparison is not an
        // authorization source.  Promote only an exact
        // reply-content decision, or a typed persisted
        // entitlement read, into downstream gate lineage.
        const bool strongAuthorizationSource =
            flow.networkReplyFlowIndexValid ||
            (flow.stateReadOperationIndexValid &&
             flow.entitlementKind !=
                 AuthorizationEntitlementKind::Unknown);
        if (!strongAuthorizationSource) continue;
        if (!flow.decisionLocation.functionAddressValid ||
            flow.decisionLocation.functionAddress !=
                summary.address ||
            !flow.decisionLocation.addressValid)
            continue;
        const bool takenAllow =
            flow.takenPath.outcome ==
                AuthorizationOutcome::LikelyAllow &&
            flow.fallthroughPath.outcome ==
                AuthorizationOutcome::LikelyDeny;
        const bool fallthroughAllow =
            flow.fallthroughPath.outcome ==
                AuthorizationOutcome::LikelyAllow &&
            flow.takenPath.outcome ==
                AuthorizationOutcome::LikelyDeny;
        if (!takenAllow && !fallthroughAllow) continue;
        const BasicBlock* decisionBlock =
            authorizationBlockForAddress(
                summary.graph,
                flow.decisionLocation.address,poll);
        if (!decisionBlock) {
            analysisComplete = false;
            continue;
        }
        const size_t forbidden = static_cast<size_t>(
            decisionBlock - summary.graph.blocks.data());
        const AuthorizationPath& allowPath = takenAllow
            ? flow.takenPath : flow.fallthroughPath;
        const AuthorizationPath& denyPath = takenAllow
            ? flow.fallthroughPath : flow.takenPath;
        const AuthorizationReachability allowReach =
            authorizationReachableBlocks(
                summary.graph, allowPath.entry.address,
                allowPath.entry.addressValid, forbidden, 96,poll);
        const AuthorizationReachability denyReach =
            authorizationReachableBlocks(
                summary.graph, denyPath.entry.address,
                denyPath.entry.addressValid, forbidden, 96,poll);
        analysisComplete &= allowReach.complete &&
            denyReach.complete && allowPath.complete &&
            denyPath.complete && flow.provenanceComplete;
        if (allowReach.blocks.count(containingIndex) &&
            !denyReach.blocks.count(containingIndex) &&
            analysisComplete) {
            if (matchedFlow) *matchedFlow = &flow;
            return true;
        }
    }
    return false;

}
bool TriageExactProtectedImport(const TriageImportIndex& authorizationImports,uint64_t target,std::string& label,TriageFactPoll* poll) {

    label.clear();
    const auto found = authorizationImports.find(target);
    if (found == authorizationImports.end()) return false;
    std::string dll = authorizationLower(found->second.dll,poll);
    const size_t slash = dll.find_last_of("/\\");
    if (slash != std::string::npos) dll.erase(0, slash + 1);
    if (dll.size() > 4 &&
        dll.compare(dll.size() - 4, 4, ".dll") == 0)
        dll.resize(dll.size() - 4);
    std::string name = authorizationLower(found->second.name,poll);
    while (!name.empty() &&
           (name.front() == '_' || name.front() == '@'))
        { if(poll) poll->tick(); name.erase(name.begin()); }
    const size_t decoration = name.find_last_of('@');
    if (decoration != std::string::npos &&
        decoration + 1 < name.size() &&
        std::all_of(name.begin() +
                static_cast<std::ptrdiff_t>(decoration + 1),
            name.end(), [&](unsigned char value) {
                return std::isdigit(value) != 0;
            }))
        name.resize(decoration);
    const auto oneOf = [&](
            std::initializer_list<std::string_view> values) {
        return std::find(values.begin(), values.end(), name) !=
               values.end();
    };
    bool protectedOperation = false;
    // This classifier underwrites a Supported protected-
    // operation conclusion, so the module half of the
    // contract must be exact too.  Broad API-set prefixes
    // are not a substitute for an enumerated DLL+symbol
    // contract: a similarly named or future API set must
    // stay unclassified until it is added deliberately.
    if (dll == "kernel32" || dll == "kernelbase") {
        protectedOperation = oneOf({
            "writefile", "deletefilea", "deletefilew",
            "movefilea", "movefilew", "movefileexa",
            "movefileexw", "copyfilea", "copyfilew",
            "copyfileexa", "copyfileexw",
            "createprocessa", "createprocessw", "winexec",
            "writeprocessmemory", "createremotethread",
            "createremotethreadex", "terminateprocess"
        });
    } else if (dll == "advapi32") {
        protectedOperation = oneOf({
            "regsetvaluea", "regsetvaluew",
            "regsetvalueexa", "regsetvalueexw",
            "regcreatekeya", "regcreatekeyw",
            "regcreatekeyexa", "regcreatekeyexw",
            "createservicea", "createservicew",
            "startservicea", "startservicew"
        });
    } else if (dll == "shell32") {
        protectedOperation = oneOf({
            "shellexecutea", "shellexecutew",
            "shellexecuteexa", "shellexecuteexw"
        });
    } else if (dll == "msvcrt" || dll == "ucrtbase") {
        protectedOperation = oneOf({
            "fwrite", "_wfopen", "fopen", "system",
            "_wsystem", "_spawnl", "_wspawnl",
            "_spawnv", "_wspawnv"
        });
    }
    if (!protectedOperation) return false;
    label = dll + "!" + found->second.name;
    return true;

}

std::shared_ptr<const TriageRankedTrailEvidence> BuildTriageRankedTrail(
    const TriageSourceOwner& source,std::shared_ptr<const TriagePredicateEvidence> predicates,
    std::shared_ptr<const TriageTrailEvidence> trail,const std::function<bool()>& cancelled,TriageReducerLimits budget) {
    if(!predicates || !trail || trail->predicates!=predicates) throw std::invalid_argument("mixed triage predicate/trail invocations");
    RequireTriageReportEvidence(source,predicates->basis);
    TriageReducerWork work(cancelled,budget);auto& poll=work.poll();poll.checkpoint();
    AuthorizationTrailInput input;input.limits=trail->limits;input.completeness=trail->completeness;input.cancelled=[&] {poll.checkpoint();return false;};
    input.predicateCandidates=predicates->predicateCandidates;input.predicateUses=predicates->predicateUses;
    input.fieldAccesses=predicates->fieldAccesses;input.predicateRelations=predicates->predicateRelations;
    input.operations=predicates->operations;input.operationGuards=predicates->operationGuards;
    input.stringAnchors=trail->stringAnchors;input.stageEvidence=trail->stageEvidence;
    input.conclusionEvidence=predicates->conclusionEvidence;
    input.conclusionEvidence.insert(input.conclusionEvidence.end(),trail->conclusionEvidence.begin(),trail->conclusionEvidence.end());
    poll.checkpoint();auto result=std::make_shared<TriageRankedTrailEvidence>();result->facts=std::move(trail);
    result->report=RunAuthorizationTrail(input);poll.checkpoint();result->usage=work.finish(TriageRetainedStorage(*result,&poll));return result;
}
} // namespace ds::detail
