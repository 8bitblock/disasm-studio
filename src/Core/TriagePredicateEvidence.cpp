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

std::shared_ptr<const TriagePredicateEvidence> BuildTriagePredicateEvidence(
    const TriageSourceOwner& runSource,std::shared_ptr<const TriageReportEvidence> basis,
    const std::function<bool()>& superseded,AuthorizationTrailLimits limits,TriageReducerLimits budget) {

    RequireTriageReportEvidence(runSource,basis);
    TriageReducerWork work(superseded,budget);auto& poll=work.poll();poll.checkpoint();
    const auto& passInputs=runSource->inputs();
    const auto& funcs=passInputs.functions->functions;
    const auto& strings=passInputs.strings->strings;
    const bool stringsTruncatedState=passInputs.strings->stringsTruncated;
    const auto& xrefIdx=passInputs.xrefs->xref;
    const auto& image=*basis->lineage->local->functions->image;
    const auto& authorizationSummaries=basis->lineage->local->functions->functions;
    const auto& namesByVA=image.namesByVA;
    const auto& stringsByVA=image.stringsByVA;
    const auto& fanoutCallers=image.fanoutCallers;
    const bool candidateFunctionsTruncated=image.candidateFunctionsTruncated;
    const bool predicateCandidateDiscoveryTruncated=image.predicateCandidateDiscoveryTruncated;
    const auto& report=basis->report;
    const auto& triage=*basis;
    const auto& authorizationImports=basis->imports;
    const auto& summaryByFunction=basis->lineage->summaryByFunction;
    using AuthorizationFunctionSummary=TriageFunctionFacts;
    const auto authorizationOwner=[&](uint64_t address,uint64_t& owner,std::string& name) {
        return image.ownerOf(runSource,address,owner,name);
    };
    const auto summaryForTarget=[&](uint64_t target,size_t& summaryIndex) {
        return basis->lineage->summaryForTarget(runSource,target,summaryIndex);
    };
    const auto resolveCallOwner=[&](const ApiCallObservation& call,uint64_t& owner) {
        owner=0;if(!call.targetVAValid)return false;std::string ignored;
        return authorizationOwner(call.targetVA,owner,ignored);
    };
    const auto verificationFor=[&](const ApiCallObservation& call){return TriageVerificationFor(authorizationImports,call);};
    const auto machineIdentityFor=[&](const ApiCallObservation& call){return TriageMachineIdentityFor(authorizationImports,call);};
    const auto loaderVerificationFor=[&](const ApiCallObservation& call){return TriageLoaderVerificationFor(authorizationImports,call);};
    const auto networkFor=[&](const ApiCallObservation& call){return TriageNetworkFor(authorizationImports,call);};
    const auto provenAllowPathContains=[&](const TriageFunctionFacts& summary,uint64_t address,bool valid,bool& complete,const AuthorizationFlow** matched=nullptr) {
        return TriageProvenAllowPathContains(report.authorization,summary,address,valid,complete,matched,&poll);
    };
    const auto exactProtectedImport=[&](uint64_t target,std::string& label){return TriageExactProtectedImport(authorizationImports,target,label,&poll);};
    auto evidence=std::make_shared<TriagePredicateEvidence>();evidence->basis=basis;evidence->limits=limits;
    auto& trail=*evidence;

    trail.completeness.stringAnchorsComplete =
        report.completeness.xrefsComplete &&
        !report.completeness.stringsTruncated &&
        !report.completeness.endpointsTruncated &&
        !report.completeness.routesTruncated &&
        !report.completeness.sourcesTruncated;
    trail.completeness.predicateCandidatesComplete =
        triage.callEdgesComplete &&
        triage.functionOwnershipComplete &&
        !predicateCandidateDiscoveryTruncated;
    trail.completeness.predicateUsesComplete =
        trail.completeness.predicateCandidatesComplete;
    trail.completeness.fieldAccessesComplete = true;
    // Interprocedural secondary-gate recovery depends on the
    // complete direct-call/ownership scope.  Individual exact
    // relations may still be retained for review when this is
    // false, but role promotion must fail closed.
    trail.completeness.predicateRelationsComplete =
        triage.callEdgesComplete &&
        triage.functionOwnershipComplete &&
        !candidateFunctionsTruncated;
    trail.completeness.operationsComplete = true;
    trail.completeness.operationGuardsComplete = true;
    trail.completeness.stageEvidenceComplete =
        !report.completeness.bytesTruncated &&
        !report.completeness.stringsTruncated &&
        !report.completeness.sourcesTruncated;
    trail.completeness.conclusionEvidenceComplete =
        trail.completeness.stageEvidenceComplete &&
        report.authorization.completeness.decisionsComplete &&
        report.authorization.completeness.pathsComplete;
    std::unordered_map<uint64_t, size_t> trailCandidateByFunction;
    std::unordered_map<size_t, size_t> trailSummaryByCandidate;
    auto returnContractFor = [&](
            const AuthorizationFunctionSummary& summary) {
        const FunctionReturnObservation& returned =
            summary.annotations.returnObservation;
        switch (returned.kind) {
        case FunctionReturnKind::CanonicalBoolean:
        case FunctionReturnKind::MaterializedCondition:
            return AuthorizationTrailBooleanContract::CanonicalZeroOrOne;
        case FunctionReturnKind::FieldBackedBoolean:
            return AuthorizationTrailBooleanContract::NonzeroIsTrue;
        case FunctionReturnKind::ForwardedCall:
            if (!returned.exits.empty()) {
                const FunctionReturnExitObservation& exit =
                    returned.exits.front();
                ApiCallObservation forwarded;
                forwarded.targetVA = exit.forwardedTargetVA;
                forwarded.targetVAValid =
                    exit.forwardedTargetVAValid;
                forwarded.resolvedName = exit.forwardedName;
                const auto verifier = verificationFor(forwarded);
                if (verifier) {
                    switch (verifier->returnRule) {
                    case VerificationReturnRule::ZeroIsVerified:
                        return AuthorizationTrailBooleanContract::ZeroIsTrue;
                    case VerificationReturnRule::NonzeroIsVerified:
                        return AuthorizationTrailBooleanContract::NonzeroIsTrue;
                    case VerificationReturnRule::OneIsVerified:
                        return AuthorizationTrailBooleanContract::OneIsTrue;
                    }
                }
            }
            break;
        case FunctionReturnKind::Unknown:
            break;
        }
        return AuthorizationTrailBooleanContract::Unknown;
    };

    for (size_t summaryIndex = 0;
         summaryIndex < authorizationSummaries.size();
         ++summaryIndex) { poll.tick(); 
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryIndex];
        const FunctionReturnObservation& returned =
            summary.annotations.returnObservation;
        if (!returned.complete ||
            returned.kind == FunctionReturnKind::Unknown)
            continue;
        const AuthorizationTrailBooleanContract contract =
            returnContractFor(summary);
        if (contract == AuthorizationTrailBooleanContract::Unknown)
            continue;
        AuthorizationTrailPredicateCandidateInput candidate;
        candidate.function = authorizationLocation(
            *passInputs.bin, summary.address, true, summary.address,
            true, summary.name,&poll);
        candidate.returnContract = contract;
        candidate.returnAnalysisComplete = returned.complete;
        candidate.sideEffectLight =
            authorizationPredicateSideEffectLight(
                summary.graph, summary.annotations,&poll);
        candidate.complete = summary.graph.complete &&
            summary.annotations.complete;
        candidate.confidence = returned.confidence;
        candidate.evidence = returned.evidence.empty()
            ? std::string("all reachable returns have a typed boolean shape")
            : returned.evidence;
        const size_t candidateIndex =
            trail.predicateCandidates.size();
        trail.predicateCandidates.push_back(std::move(candidate));
        trailCandidateByFunction[summary.address] = candidateIndex;
        trailSummaryByCandidate[candidateIndex] = summaryIndex;
        if (!trail.predicateCandidates.back().complete)
            trail.completeness.predicateCandidatesComplete = false;
    }

    // A wrapper which returns another retained predicate
    // unchanged inherits that predicate's truth contract. The
    // source is still not authorization-linked until a separate
    // control/data-flow proof below reaches it.
    bool inherited = true;
    for (size_t pass = 0;
         inherited && pass < trail.predicateCandidates.size();
         ++pass) { poll.tick(); 
        inherited = false;
        for (size_t summaryIndex = 0;
             summaryIndex < authorizationSummaries.size();
             ++summaryIndex) { poll.tick(); 
            const AuthorizationFunctionSummary& summary =
                authorizationSummaries[summaryIndex];
            if (trailCandidateByFunction.count(summary.address))
                continue;
            const FunctionReturnObservation& returned =
                summary.annotations.returnObservation;
            if (!returned.complete ||
                returned.kind != FunctionReturnKind::ForwardedCall ||
                returned.exits.empty() ||
                !returned.exits.front().forwardedTargetVAValid)
                continue;
            uint64_t owner = 0;
            std::string ignored;
            if (!authorizationOwner(
                    returned.exits.front().forwardedTargetVA,
                    owner, ignored))
                continue;
            const auto target = trailCandidateByFunction.find(owner);
            if (target == trailCandidateByFunction.end()) continue;
            AuthorizationTrailPredicateCandidateInput candidate;
            candidate.function = authorizationLocation(
                *passInputs.bin, summary.address, true, summary.address,
                true, summary.name,&poll);
            candidate.returnContract =
                trail.predicateCandidates[target->second]
                    .returnContract;
            candidate.returnAnalysisComplete = true;
            candidate.sideEffectLight = false;
            candidate.complete = summary.graph.complete &&
                summary.annotations.complete;
            candidate.confidence = returned.confidence;
            candidate.evidence = returned.evidence +
                "; truth contract inherited from exact forwarded predicate";
            const size_t candidateIndex =
                trail.predicateCandidates.size();
            trail.predicateCandidates.push_back(std::move(candidate));
            trailCandidateByFunction[summary.address] = candidateIndex;
            trailSummaryByCandidate[candidateIndex] = summaryIndex;
            inherited = true;
        }
    }

    struct AuthorizationTrailUseContext {
        size_t inputIndex = 0;
        size_t summaryIndex = 0;
        const ApiCallObservation* call = nullptr;
        AuthorizationBooleanBranchDestinations destinations;
    };
    std::vector<AuthorizationTrailUseContext> trailUseContexts;
    std::unordered_map<size_t, std::unordered_set<uint64_t>>
        observedCallers;
    for (size_t summaryIndex = 0;
         summaryIndex < authorizationSummaries.size();
         ++summaryIndex) { poll.tick(); 
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryIndex];
        for (const ApiCallObservation& call :
             summary.annotations.apiCalls) { poll.tick(); 
            uint64_t targetOwner = 0;
            if (!resolveCallOwner(call, targetOwner)) continue;
            const auto predicate =
                trailCandidateByFunction.find(targetOwner);
            if (predicate == trailCandidateByFunction.end()) continue;
            AuthorizationTrailPredicateUseInput use;
            use.predicateIndex = predicate->second;
            use.predicateIndexValid = true;
            use.callsite = authorizationLocation(
                *passInputs.bin, call.callVA, call.callVAValid,
                summary.address, true, summary.name,&poll);
            uint64_t continuation = 0;
            bool continuationValid = false;
            if (call.callVAValid) {
                const Instruction* callInstruction =
                    authorizationInstructionAt(summary.graph,
                                               call.callVA,&poll);
                continuationValid = callInstruction &&
                    callInstruction->length != 0 &&
                    callInstruction->address <=
                        UINT64_MAX - callInstruction->length;
                if (continuationValid)
                    continuation = callInstruction->address +
                                   callInstruction->length;
            }
            use.continuation = authorizationLocation(
                *passInputs.bin, continuation, continuationValid,
                summary.address, true, summary.name,&poll);
            use.caller = authorizationLocation(
                *passInputs.bin, summary.address, true,
                summary.address, true, summary.name,&poll);
            use.comparison = authorizationLocation(
                *passInputs.bin, call.returnUseVA,
                call.returnUseVAValid, summary.address,
                true, summary.name,&poll);
            use.branch = authorizationLocation(
                *passInputs.bin, call.decisionVA,
                call.decisionVAValid, summary.address,
                true, summary.name,&poll);
            switch (call.returnUseKind) {
            case ApiReturnUseKind::Ignored:
                use.useKind = AuthorizationTrailUseKind::Ignored;
                break;
            case ApiReturnUseKind::Compared:
                use.useKind = AuthorizationTrailUseKind::Compared;
                break;
            case ApiReturnUseKind::Branched:
                use.useKind = AuthorizationTrailUseKind::Branched;
                break;
            case ApiReturnUseKind::Stored:
            case ApiReturnUseKind::Propagated:
            case ApiReturnUseKind::Consumed:
                use.useKind = AuthorizationTrailUseKind::Stored;
                break;
            case ApiReturnUseKind::Returned:
                use.useKind = AuthorizationTrailUseKind::Returned;
                break;
            case ApiReturnUseKind::Unknown:
                use.useKind = AuthorizationTrailUseKind::Unknown;
                break;
            }
            const AuthorizationBooleanBranchDestinations destinations =
                authorizationBooleanDestinations(
                    summary.graph, call,
                    trail.predicateCandidates[predicate->second]
                        .returnContract,&poll);
            use.trueDestination = authorizationLocation(
                *passInputs.bin, destinations.trueDestination,
                destinations.trueDestinationValid,
                summary.address, true, summary.name,&poll);
            use.falseDestination = authorizationLocation(
                *passInputs.bin, destinations.falseDestination,
                destinations.falseDestinationValid,
                summary.address, true, summary.name,&poll);
            use.resultWidthBits = destinations.comparedWidthBits
                ? destinations.comparedWidthBits
                : static_cast<uint8_t>((std::min<uint16_t>)(
                      summary.annotations.returnObservation
                          .validWidthBits,
                      255));
            use.flagsPreserved = destinations.trueDestinationValid;
            use.branchUseProven = call.resultInfluencesDecision &&
                destinations.trueDestinationValid &&
                destinations.falseDestinationValid;
            use.complete = summary.graph.complete &&
                summary.annotations.complete;
            use.confidence = call.returnUseConfidence;
            use.evidence = call.returnUseEvidence;
            if (use.branchUseProven) {
                if (!use.evidence.empty()) use.evidence += "; ";
                use.evidence +=
                    "this function returns the boolean used by this caller to select the logical true/false paths; authorization meaning requires separate source linkage; " +
                    destinations.evidence;
            }
            const size_t inputIndex = trail.predicateUses.size();
            trail.predicateUses.push_back(std::move(use));
            trailUseContexts.push_back({inputIndex, summaryIndex,
                                        &call, destinations});
            observedCallers[predicate->second].insert(
                summary.address);
            if (!trail.predicateUses.back().complete)
                trail.completeness.predicateUsesComplete = false;
        }
    }

    // The call graph is the fan-out ground truth. Missing a
    // retained caller observation makes the displayed count a
    // lower bound and prevents Global/Secondary role promotion.
    for (const auto& [functionAddress, candidateIndex] :
         trailCandidateByFunction) { poll.tick(); 
        const auto expected = fanoutCallers.find(functionAddress);
        if (expected == fanoutCallers.end()) continue;
        const auto observed = observedCallers.find(candidateIndex);
        for (uint64_t caller : expected->second) { poll.tick(); 
            if (observed == observedCallers.end() ||
                !observed->second.count(caller)) {
                trail.completeness.predicateUsesComplete = false;
                break;
            }
        }
    }



    for (const AuthorizationTrailUseContext& context :
         trailUseContexts) { poll.tick(); 
        if (!context.call ||
            context.inputIndex >= trail.predicateUses.size() ||
            context.summaryIndex >= authorizationSummaries.size())
            continue;
        AuthorizationTrailPredicateUseInput& use =
            trail.predicateUses[context.inputIndex];
        bool sourcePathComplete = true;
        if (provenAllowPathContains(
                authorizationSummaries[context.summaryIndex],
                context.call->callVA,
                context.call->callVAValid,
                sourcePathComplete)) {
            AuthorizationTrailPredicateCandidateInput& candidate =
                trail.predicateCandidates[use.predicateIndex];
            candidate.authorizationSourceLinked = true;
            if (!candidate.evidence.empty())
                candidate.evidence += "; ";
            candidate.evidence +=
                "a branch-exclusive likely-allow authorization path reaches this predicate call";
        }
        if (!sourcePathComplete)
            trail.completeness.predicateCandidatesComplete = false;
    }

    // Correlate exact formal-root fields across direct internal
    // calls before adapting them into the trail. Displacement
    // alone never identifies a field: the pure pass accepts
    // only zero-bias caller-root -> callee-formal bindings and
    // retains ambiguous/conflicting bindings as rejections.
    struct AuthorizationFieldAccessContext {
        size_t summaryIndex = 0;
        size_t fieldIndex = 0;
    };
    AuthorizationFieldAliasInput aliasInput;
    aliasInput.cancelled = [&] {poll.checkpoint();return false;};
    std::vector<AuthorizationFieldAccessContext>
        aliasAccessContexts;
    for (size_t summaryIndex = 0;
         summaryIndex < authorizationSummaries.size();
         ++summaryIndex) { poll.tick(); 
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryIndex];
        const size_t before = aliasInput.accesses.size();
        AppendAuthorizationFieldAliasFacts(
            aliasInput, summary.annotations);
        const size_t appended =
            aliasInput.accesses.size() - before;
        aliasAccessContexts.reserve(
            aliasAccessContexts.size() + appended);
        for (size_t fieldIndex = 0;
             fieldIndex < appended; ++fieldIndex)
            { poll.tick(); aliasAccessContexts.push_back(
                { summaryIndex, fieldIndex }); }
    }
    if (candidateFunctionsTruncated ||
        !triage.functionOwnershipComplete) {
        aliasInput.accessesComplete = false;
        aliasInput.bindingsComplete = false;
        const std::string reason = candidateFunctionsTruncated
            ? "candidate-function scope was capped"
            : "internal function ownership was incomplete";
        aliasInput.accessesIncompleteReason = reason;
        aliasInput.bindingsIncompleteReason = reason;
    }
    const AuthorizationFieldAliasReport aliasReport =
        CorrelateAuthorizationFieldAliases(aliasInput);
    trail.completeness.fieldAccessesComplete =
        aliasReport.completeness.complete &&
        aliasReport.completeness.accessesScopeComplete &&
        aliasReport.completeness.bindingsScopeComplete &&
        aliasReport.completeness.allBindingsResolved;

    std::unordered_map<size_t,
        const AuthorizationAcceptedFieldBinding*>
        acceptedBindingByInput;
    acceptedBindingByInput.reserve(
        aliasReport.acceptedBindings.size());
    for (const AuthorizationAcceptedFieldBinding& binding :
         aliasReport.acceptedBindings)
        { poll.tick(); acceptedBindingByInput[binding.inputIndex] = &binding; }

    for (const AuthorizationStableFieldIdentity& stableField :
         aliasReport.fields) { poll.tick(); 
        if (stableField.objectIndex >=
            aliasReport.objects.size()) {
            trail.completeness.fieldAccessesComplete = false;
            continue;
        }
        const AuthorizationStableObjectIdentity& object =
            aliasReport.objects[stableField.objectIndex];
        if (!object.canonicalRoot.functionVAValid ||
            !object.canonicalRoot.formalParameterIndexValid) {
            trail.completeness.fieldAccessesComplete = false;
            continue;
        }

        AuthorizationTrailFieldIdentity identity;
        identity.base =
            AuthorizationTrailFieldBaseKind::RootParameter;
        identity.rootAddress =
            object.canonicalRoot.functionVA;
        identity.rootAddressValid = true;
        identity.rootOrdinal =
            object.canonicalRoot.formalParameterIndex;
        identity.rootOrdinalValid = true;
        identity.displacement = stableField.displacement;
        identity.widthBits = stableField.widthBits;
        identity.exact = true;
        char fieldText[192]{};
        const uint64_t magnitude =
            stableField.displacement < 0
                ? static_cast<uint64_t>(
                      -(stableField.displacement + 1)) + 1
                : static_cast<uint64_t>(
                      stableField.displacement);
        std::snprintf(fieldText, sizeof(fieldText),
            "%s%s0x%llx (%u-bit, %zu formal alias%s)",
            object.stableId.c_str(),
            stableField.displacement < 0 ? "-" : "+",
            static_cast<unsigned long long>(magnitude),
            static_cast<unsigned>(stableField.widthBits),
            object.aliases.size(),
            object.aliases.size() == 1 ? "" : "es");
        identity.display = fieldText;

        std::vector<ValueProvenanceHop> bindingHops;
        bindingHops.reserve(
            object.acceptedBindingInputIndices.size());
        for (size_t bindingIndex :
             object.acceptedBindingInputIndices) { poll.tick(); 
            const auto found =
                acceptedBindingByInput.find(bindingIndex);
            if (found == acceptedBindingByInput.end()) continue;
            const AuthorizationFieldRootBindingInput& binding =
                found->second->binding;
            ValueProvenanceHop hop;
            hop.kind = ValueProvenanceHopKind::PassArgument;
            hop.address = binding.callVA;
            hop.addressValid = binding.callVAValid;
            hop.functionAddress =
                binding.callerRoot.functionVA;
            hop.functionAddressValid =
                binding.callerRoot.functionVAValid;
            const auto callerName = namesByVA.find(
                binding.callerRoot.functionVA);
            if (callerName != namesByVA.end())
                hop.functionName = callerName->second;
            hop.fromExpression = "arg" + std::to_string(
                binding.callerRoot.formalParameterIndex + 1);
            hop.toExpression = "arg" + std::to_string(
                binding.calleeFormal.formalParameterIndex + 1) +
                "@0x";
            char calleeAddress[32]{};
            std::snprintf(calleeAddress,
                sizeof(calleeAddress), "%llx",
                static_cast<unsigned long long>(
                    binding.calleeFormal.functionVA));
            hop.toExpression += calleeAddress;
            hop.instruction = "direct call passes unchanged object root";
            hop.evidence = found->second->evidence;
            hop.confidence = binding.confidence;
            bindingHops.push_back(std::move(hop));
        }

        // Provenance belongs to the stable field, not merely
        // to the function containing a particular write.  A
        // constructor/loader commonly writes object.active in
        // one routine and a tiny IsPro() routine reads it. Find
        // that exact field-backed nonzero predicate across the
        // accepted formal-root aliases before classifying any
        // write to the field.
        bool stableFieldFeedsNonzeroPredicate = false;
        for (const AuthorizationStableFieldAccess& read :
             stableField.reads) { poll.tick(); 
            if (read.inputIndex >=
                aliasAccessContexts.size())
                continue;
            const AuthorizationFieldAccessContext& readContext =
                aliasAccessContexts[read.inputIndex];
            if (readContext.summaryIndex >=
                authorizationSummaries.size())
                continue;
            const AuthorizationFunctionSummary& readSummary =
                authorizationSummaries[
                    readContext.summaryIndex];
            const auto readCandidate =
                trailCandidateByFunction.find(
                    readSummary.address);
            if (readCandidate ==
                    trailCandidateByFunction.end() ||
                readCandidate->second >=
                    trail.predicateCandidates.size() ||
                trail.predicateCandidates[
                    readCandidate->second].returnContract !=
                    AuthorizationTrailBooleanContract::NonzeroIsTrue)
                continue;
            for (const FunctionReturnExitObservation& exit :
                 readSummary.annotations.returnObservation.exits) { poll.tick(); 
                if (exit.fieldAccessIndexValid &&
                    exit.fieldAccessIndex ==
                        readContext.fieldIndex) {
                    stableFieldFeedsNonzeroPredicate = true;
                    break;
                }
            }
            if (stableFieldFeedsNonzeroPredicate) break;
        }

        // Access input indices are the immutable edge identity
        // consumed by AuthorizationTrail. Reads are retained
        // first below, allowing each derived write to name the
        // one exact read/predicate pair proved by the bounded
        // temporal pass.
        std::unordered_map<size_t, size_t>
            trailFieldAccessByAliasInput;
        trailFieldAccessByAliasInput.reserve(
            stableField.reads.size() +
            stableField.writes.size());
        auto retainStableAccess = [&] (
                const AuthorizationStableFieldAccess& access,
                AuthorizationTrailFieldAccessKind accessKind) {
            if (access.inputIndex >=
                    aliasAccessContexts.size() ||
                access.inputIndex >= aliasInput.accesses.size()) {
                trail.completeness.fieldAccessesComplete = false;
                return;
            }
            const AuthorizationFieldAccessContext& context =
                aliasAccessContexts[access.inputIndex];
            if (context.summaryIndex >=
                authorizationSummaries.size()) {
                trail.completeness.fieldAccessesComplete = false;
                return;
            }
            const AuthorizationFunctionSummary& summary =
                authorizationSummaries[context.summaryIndex];
            const auto candidate =
                trailCandidateByFunction.find(summary.address);
            bool contributesToReturn = false;
            if (candidate !=
                trailCandidateByFunction.end()) {
                for (const FunctionReturnExitObservation& exit :
                     summary.annotations.returnObservation.exits)
                    { poll.tick(); contributesToReturn |=
                        exit.fieldAccessIndexValid &&
                        exit.fieldAccessIndex ==
                            context.fieldIndex; }
            }

            const bool fieldPredicateIsNonzeroTrue =
                stableFieldFeedsNonzeroPredicate;
            const Instruction* fieldInstruction =
                access.instructionVAValid
                    ? authorizationInstructionAt(
                          summary.graph,
                          access.instructionVA,&poll)
                    : nullptr;
            std::string writeSourceExpression;
            bool writesLogicalTrueConstant = false;
            if (accessKind ==
                    AuthorizationTrailFieldAccessKind::Write &&
                fieldInstruction) {
                const std::string mnemonic =
                    authorizationLower(
                        fieldInstruction->mnemonic,&poll);
                const std::vector<std::string> operands =
                    authorizationSplitOperands(
                        fieldInstruction->operands,&poll);
                // Only a simple, exact memory-destination MOV
                // has one unambiguous new field value. RMW,
                // XCHG, and text with reordered operands remain
                // visible writes but cannot establish active=1.
                if (mnemonic == "mov" &&
                    access.operandIndexValid &&
                    access.operandIndex == 0 &&
                    operands.size() == 2) {
                    writeSourceExpression = operands[1];
                    AuthorizationIntegerLiteral literal;
                    writesLogicalTrueConstant =
                        authorizationParseInteger(
                            writeSourceExpression, literal,&poll) &&
                        literal.bits != 0;
                }
            }

            std::vector<ValueProvenanceHop> sourceHops;
            auto appendSourceHop = [&](ValueProvenanceHopKind kind,
                                       uint64_t address,
                                       bool addressValid,
                                       std::string instruction,
                                       std::string from,
                                       std::string to,
                                       std::string evidence,
                                       float confidence) {
                ValueProvenanceHop hop;
                hop.kind = kind;
                hop.address = address;
                hop.addressValid = addressValid;
                hop.functionAddress = summary.address;
                hop.functionAddressValid = true;
                hop.functionName = summary.name;
                hop.instruction = std::move(instruction);
                hop.fromExpression = std::move(from);
                hop.toExpression = std::move(to);
                hop.evidence = std::move(evidence);
                hop.confidence = confidence;
                sourceHops.push_back(std::move(hop));
            };

            bool sourcePathComplete = true;
            bool derivedWrite = false;
            const AuthorizationFlow* matchedFlow = nullptr;
            if (accessKind ==
                    AuthorizationTrailFieldAccessKind::Write &&
                fieldPredicateIsNonzeroTrue &&
                writesLogicalTrueConstant &&
                provenAllowPathContains(
                    summary, access.instructionVA,
                    access.instructionVAValid,
                    sourcePathComplete, &matchedFlow)) {
                derivedWrite = true;
                if (matchedFlow)
                    sourceHops.insert(sourceHops.end(),
                        matchedFlow->provenance.begin(),
                        matchedFlow->provenance.end());
                appendSourceHop(
                    ValueProvenanceHopKind::Store,
                    access.instructionVA,
                    access.instructionVAValid,
                    fieldInstruction
                        ? authorizationInstructionText(
                              *fieldInstruction,&poll)
                        : std::string(),
                    writeSourceExpression,
                    identity.display,
                    "a branch-exclusive exact reply/persisted-entitlement allow path stores a nonzero value consumed by this field-backed boolean predicate",
                    0.92f);
            }
            if (!sourcePathComplete)
                trail.completeness.fieldAccessesComplete = false;

            // Independently recognize the requested
            // signature-result -> status/boolean -> object
            // field chain. A raw verifier status is accepted
            // only for an exact nonzero-is-success contract;
            // zero/one status APIs must first select a proven
            // true branch which stores a nonzero field value.
            if (!derivedWrite &&
                accessKind ==
                    AuthorizationTrailFieldAccessKind::Write &&
                fieldPredicateIsNonzeroTrue &&
                fieldInstruction) {
                const BasicBlock* writeBlock =
                    authorizationBlockForAddress(
                        summary.graph,
                        access.instructionVA,&poll);
                const size_t writeBlockIndex = writeBlock
                    ? static_cast<size_t>(
                          writeBlock -
                          summary.graph.blocks.data())
                    : summary.graph.blocks.size();
                for (const ApiCallObservation& call :
                     summary.annotations.apiCalls) { poll.tick(); 
                    const auto verifier = verificationFor(call);
                    if (!verifier ||
                        !verifier->directSignatureVerdict ||
                        !call.callVAValid ||
                        call.callVA >= access.instructionVA)
                        continue;

                    const bool directNonzeroResult =
                        verifier->returnRule ==
                            VerificationReturnRule::NonzeroIsVerified &&
                        !writeSourceExpression.empty() &&
                        authorizationExpressionsShareLineage(
                            summary.graph, call.callVA,
                            "rax", access.instructionVA,
                            writeSourceExpression,64,&poll);
                    bool verifiedTrueBranch = false;
                    AuthorizationBooleanBranchDestinations
                        destinations;
                    if (!directNonzeroResult &&
                        writesLogicalTrueConstant &&
                        writeBlock) {
                        AuthorizationTrailBooleanContract
                            verifierContract =
                                AuthorizationTrailBooleanContract::Unknown;
                        switch (verifier->returnRule) {
                        case VerificationReturnRule::ZeroIsVerified:
                            verifierContract =
                                AuthorizationTrailBooleanContract::ZeroIsTrue;
                            break;
                        case VerificationReturnRule::NonzeroIsVerified:
                            verifierContract =
                                AuthorizationTrailBooleanContract::NonzeroIsTrue;
                            break;
                        case VerificationReturnRule::OneIsVerified:
                            verifierContract =
                                AuthorizationTrailBooleanContract::OneIsTrue;
                            break;
                        }
                        destinations =
                            authorizationBooleanDestinations(
                                summary.graph, call,
                                verifierContract,&poll);
                        const BasicBlock* decisionBlock =
                            destinations.trueDestinationValid &&
                                    destinations.falseDestinationValid &&
                                    call.decisionVAValid
                                ? authorizationBlockForAddress(
                                      summary.graph,
                                      call.decisionVA,&poll)
                                : nullptr;
                        if (decisionBlock) {
                            const size_t forbidden =
                                static_cast<size_t>(
                                    decisionBlock -
                                    summary.graph.blocks.data());
                            const AuthorizationReachability truth =
                                authorizationReachableBlocks(
                                    summary.graph,
                                    destinations.trueDestination,
                                    true, forbidden, 96,&poll);
                            const AuthorizationReachability falsity =
                                authorizationReachableBlocks(
                                    summary.graph,
                                    destinations.falseDestination,
                                    true, forbidden, 96,&poll);
                            verifiedTrueBranch = truth.complete &&
                                falsity.complete &&
                                truth.blocks.count(
                                    writeBlockIndex) &&
                                !falsity.blocks.count(
                                    writeBlockIndex);
                        }
                    }
                    if (!directNonzeroResult &&
                        !verifiedTrueBranch)
                        continue;

                    derivedWrite = true;
                    appendSourceHop(
                        ValueProvenanceHopKind::Origin,
                        call.callVA, true,
                        "call " + verifier->canonicalName,
                        "signature/message",
                        "rax",
                        verifier->meaning,
                        0.96f);
                    if (verifiedTrueBranch) {
                        appendSourceHop(
                            ValueProvenanceHopKind::Compare,
                            call.returnUseVA,
                            call.returnUseVAValid,
                            call.returnUseInstruction,
                            "rax", "verification status",
                            destinations.evidence,
                            0.95f);
                        appendSourceHop(
                            ValueProvenanceHopKind::Branch,
                            call.decisionVA,
                            call.decisionVAValid,
                            call.decisionInstruction,
                            "verification status",
                            "verified path",
                            "the exact documented verifier result selects this branch",
                            0.95f);
                    }
                    appendSourceHop(
                        ValueProvenanceHopKind::Store,
                        access.instructionVA, true,
                        authorizationInstructionText(
                            *fieldInstruction,&poll),
                        writeSourceExpression,
                        identity.display,
                        directNonzeroResult
                            ? "the exact nonzero-is-verified result reaches this field store"
                            : "the verifier-success-only path stores the nonzero status/boolean consumed by the field-backed predicate",
                        0.95f);
                    break;
                }
            }

            // Object identity and field displacement prove that
            // two accesses name the same storage, but do not
            // prove that this particular authorization-derived
            // write is the value later observed by IsPro().  For
            // the strong source link, require one exact sequence:
            //
            //   store field; ...; direct call Predicate(same root)
            //                         Predicate: load field; ret
            //
            // The store and call must share one basic block,
            // there may be no intervening call or field write,
            // the accepted formal binding must pass the unchanged
            // object root, and every predicate return must depend
            // on that exact entry load.  More general lifecycle
            // relationships stay visible as candidates rather
            // than being promoted from spatial coincidence.
            bool reachesPredicateRead = false;
            size_t reachedReadAliasInputIndex = 0;
            size_t reachedPredicateInputIndex = 0;
            bool temporalProofScopeComplete = true;
            if (derivedWrite &&
                accessKind ==
                    AuthorizationTrailFieldAccessKind::Write &&
                access.instructionVAValid &&
                stableField.complete && object.complete &&
                summary.graph.complete &&
                summary.annotations.fieldAccessesComplete &&
                summary.annotations
                    .directCallFormalBindingsComplete) {
                constexpr size_t kTemporalReadScanCap = 256;
                constexpr size_t kTemporalBindingScanCap = 256;
                if (stableField.reads.size() >
                        kTemporalReadScanCap ||
                    object.acceptedBindingInputIndices.size() >
                        kTemporalBindingScanCap) {
                    temporalProofScopeComplete = false;
                } else {
                    const BasicBlock* writeBlock =
                        authorizationBlockForAddress(
                            summary.graph,
                            access.instructionVA,&poll);
                    size_t writeInstructionIndex =
                        (std::numeric_limits<size_t>::max)();
                    if (writeBlock) {
                        for (size_t i = 0;
                             i < writeBlock->insns.size(); ++i)
                            { poll.tick(); if (writeBlock->insns[i].address ==
                                access.instructionVA) {
                                writeInstructionIndex = i;
                                break;
                            } }
                    }

                    for (const AuthorizationStableFieldAccess& read :
                         stableField.reads) { poll.tick(); 
                        if (reachesPredicateRead) break;
                        if (!read.exact ||
                            !read.instructionVAValid ||
                            read.inputIndex >=
                                aliasAccessContexts.size())
                            continue;
                        const AuthorizationFieldAccessContext&
                            readContext = aliasAccessContexts[
                                read.inputIndex];
                        if (readContext.summaryIndex >=
                            authorizationSummaries.size()) {
                            temporalProofScopeComplete = false;
                            continue;
                        }
                        const AuthorizationFunctionSummary&
                            readSummary = authorizationSummaries[
                                readContext.summaryIndex];
                        const auto readCandidate =
                            trailCandidateByFunction.find(
                                readSummary.address);
                        if (readCandidate ==
                                trailCandidateByFunction.end() ||
                            readCandidate->second >=
                                trail.predicateCandidates.size() ||
                            trail.predicateCandidates[
                                readCandidate->second]
                                    .returnContract !=
                                AuthorizationTrailBooleanContract::
                                    NonzeroIsTrue)
                            continue;
                        if (!readSummary.graph.complete ||
                            !readSummary.annotations.complete ||
                            !readSummary.annotations
                                 .fieldAccessesComplete ||
                            !readSummary.annotations
                                 .returnObservation.complete ||
                            readSummary.annotations
                                .returnObservation.exits.empty()) {
                            temporalProofScopeComplete = false;
                            continue;
                        }

                        // Every reachable return must use this
                        // exact field access. A predicate with a
                        // constant/alternate exit is not wholly
                        // sourced by the stored entitlement bit.
                        bool everyExitUsesRead = true;
                        for (const FunctionReturnExitObservation& exit :
                             readSummary.annotations
                                 .returnObservation.exits)
                            { poll.tick(); everyExitUsesRead &=
                                exit.fieldAccessIndexValid &&
                                exit.fieldAccessIndex ==
                                    readContext.fieldIndex; }
                        if (!everyExitUsesRead) continue;

                        // The predicate itself must load before
                        // any unknown call and must not write the
                        // same stable field anywhere in its
                        // retained complete body.
                        const BasicBlock* readBlock =
                            authorizationBlockForAddress(
                                readSummary.graph,
                                read.instructionVA,&poll);
                        if (!readBlock ||
                            readBlock->start !=
                                readSummary.address)
                            continue;
                        size_t readInstructionIndex =
                            (std::numeric_limits<size_t>::max)();
                        for (size_t i = 0;
                             i < readBlock->insns.size(); ++i) { poll.tick(); 
                            if (readBlock->insns[i].address ==
                                read.instructionVA) {
                                readInstructionIndex = i;
                                break;
                            }
                        }
                        if (readInstructionIndex ==
                            (std::numeric_limits<size_t>::max)())
                            continue;
                        bool predicateClobberRisk = false;
                        for (size_t i = 0;
                             i < readInstructionIndex; ++i)
                            { poll.tick(); predicateClobberRisk |=
                                readBlock->insns[i].isCall; }
                        for (const AuthorizationStableFieldAccess&
                                 otherWrite : stableField.writes) { poll.tick(); 
                            if (otherWrite.inputIndex >=
                                aliasAccessContexts.size()) {
                                temporalProofScopeComplete = false;
                                predicateClobberRisk = true;
                                break;
                            }
                            const AuthorizationFieldAccessContext&
                                otherContext =
                                    aliasAccessContexts[
                                        otherWrite.inputIndex];
                            if (otherContext.summaryIndex ==
                                readContext.summaryIndex) {
                                predicateClobberRisk = true;
                                break;
                            }
                        }
                        if (predicateClobberRisk) continue;

                        for (size_t bindingInputIndex :
                             object.acceptedBindingInputIndices) { poll.tick(); 
                            if (reachesPredicateRead) break;
                            const auto accepted =
                                acceptedBindingByInput.find(
                                    bindingInputIndex);
                            if (accepted ==
                                acceptedBindingByInput.end()) {
                                temporalProofScopeComplete = false;
                                continue;
                            }
                            const AuthorizationFieldRootBindingInput&
                                binding = accepted->second->binding;
                            if (!AuthorizationFieldRootEquivalentExact(
                                    binding.callerRoot,
                                    access.observedRoot) ||
                                !AuthorizationFieldRootEquivalentExact(
                                    binding.calleeFormal,
                                    read.observedRoot) ||
                                !binding.callVAValid ||
                                !binding.directTargetVAValid ||
                                binding.directTargetVA !=
                                    readSummary.address ||
                                binding.callVA <=
                                    access.instructionVA ||
                                !writeBlock ||
                                writeInstructionIndex ==
                                    (std::numeric_limits<size_t>::max)())
                                continue;

                            const BasicBlock* callBlock =
                                authorizationBlockForAddress(
                                    summary.graph,
                                    binding.callVA,&poll);
                            if (callBlock != writeBlock) continue;
                            size_t callInstructionIndex =
                                (std::numeric_limits<size_t>::max)();
                            for (size_t i = 0;
                                 i < writeBlock->insns.size(); ++i)
                                { poll.tick(); if (writeBlock->insns[i].address ==
                                    binding.callVA) {
                                    callInstructionIndex = i;
                                    break;
                                } }
                            if (callInstructionIndex <=
                                    writeInstructionIndex ||
                                callInstructionIndex ==
                                    (std::numeric_limits<size_t>::max)())
                                continue;

                            bool clobberedBetween = false;
                            for (size_t i =
                                     writeInstructionIndex + 1;
                                 i < callInstructionIndex; ++i)
                                { poll.tick(); clobberedBetween |=
                                    writeBlock->insns[i].isCall; }
                            for (const AuthorizationStableFieldAccess&
                                     otherWrite : stableField.writes) { poll.tick(); 
                                if (!otherWrite.instructionVAValid ||
                                    otherWrite.inputIndex >=
                                        aliasAccessContexts.size())
                                    continue;
                                const AuthorizationFieldAccessContext&
                                    otherContext =
                                        aliasAccessContexts[
                                            otherWrite.inputIndex];
                                if (otherContext.summaryIndex ==
                                        context.summaryIndex &&
                                    otherWrite.instructionVA >
                                        access.instructionVA &&
                                    otherWrite.instructionVA <
                                        binding.callVA)
                                    clobberedBetween = true;
                            }
                            if (clobberedBetween) continue;

                            reachesPredicateRead = true;
                            reachedReadAliasInputIndex =
                                read.inputIndex;
                            reachedPredicateInputIndex =
                                readCandidate->second;
                            ValueProvenanceHop pass;
                            pass.kind =
                                ValueProvenanceHopKind::PassArgument;
                            pass.address = binding.callVA;
                            pass.addressValid = true;
                            pass.functionAddress = summary.address;
                            pass.functionAddressValid = true;
                            pass.functionName = summary.name;
                            pass.instruction =
                                "direct call passes unchanged object root";
                            pass.fromExpression = identity.display;
                            pass.toExpression = "arg" +
                                std::to_string(
                                    binding.argumentIndex + 1) +
                                " of " + readSummary.name;
                            pass.evidence =
                                "the authorization-derived store and exact predicate call are ordered in one basic block with no intervening call or write";
                            pass.confidence = 0.96f;
                            sourceHops.push_back(std::move(pass));

                            ValueProvenanceHop reload;
                            reload.kind =
                                ValueProvenanceHopKind::Reload;
                            reload.address = read.instructionVA;
                            reload.addressValid = true;
                            reload.functionAddress =
                                readSummary.address;
                            reload.functionAddressValid = true;
                            reload.functionName = readSummary.name;
                            if (const Instruction* instruction =
                                    authorizationInstructionAt(
                                        readSummary.graph,
                                        read.instructionVA,&poll))
                                reload.instruction =
                                    authorizationInstructionText(
                                        *instruction,&poll);
                            reload.fromExpression = identity.display;
                            reload.toExpression = "predicate return";
                            reload.evidence =
                                "every retained predicate return depends on this exact entry field load, with no predicate-side field write or preceding call";
                            reload.confidence = 0.96f;
                            sourceHops.push_back(std::move(reload));
                        }
                    }
                }
            }
            AuthorizationTrailFieldAccessInput input;
            input.field = identity;
            input.access = accessKind;
            input.location = authorizationLocation(
                *passInputs.bin, access.instructionVA,
                access.instructionVAValid, summary.address,
                true, summary.name,&poll);
            input.authorizationDerived = derivedWrite;
            if (reachesPredicateRead) {
                const auto reachedRead =
                    trailFieldAccessByAliasInput.find(
                        reachedReadAliasInputIndex);
                if (reachedRead ==
                    trailFieldAccessByAliasInput.end()) {
                    temporalProofScopeComplete = false;
                } else {
                    input.reachedReadAccessInputIndex =
                        reachedRead->second;
                    input.reachedReadAccessInputIndexValid =
                        true;
                    input.reachedPredicateInputIndex =
                        reachedPredicateInputIndex;
                    input.reachedPredicateInputIndexValid =
                        true;
                }
            }
            input.predicateIndex = candidate !=
                    trailCandidateByFunction.end()
                ? candidate->second : 0;
            input.predicateIndexValid =
                candidate != trailCandidateByFunction.end() &&
                contributesToReturn;
            input.contributesToPredicateReturn =
                input.predicateIndexValid &&
                accessKind ==
                    AuthorizationTrailFieldAccessKind::Read;
            input.provenance = bindingHops;
            input.provenance.insert(input.provenance.end(),
                sourceHops.begin(), sourceHops.end());
            input.complete = stableField.complete &&
                object.complete && access.exact &&
                summary.annotations.fieldAccessesComplete &&
                summary.annotations
                    .directCallFormalBindingsComplete &&
                summary.graph.complete && sourcePathComplete &&
                temporalProofScopeComplete;
            input.evidence = access.evidence;
            if (!object.stableId.empty()) {
                if (!input.evidence.empty())
                    input.evidence += "; ";
                input.evidence +=
                    "stable object root " + object.stableId;
            }
            if (derivedWrite) {
                if (!input.evidence.empty())
                    input.evidence += "; ";
                input.evidence +=
                    "typed authorization-result provenance reaches the stored logical-true value";
                input.evidence += reachesPredicateRead
                    ? "; an exact ordered clobber-free object binding carries that stored value into every return of the field predicate"
                    : "; no exact ordered clobber-free path from this write into every predicate return was proved";
            }
            if (!temporalProofScopeComplete)
                trail.completeness.fieldAccessesComplete = false;
            const size_t trailAccessInputIndex =
                trail.fieldAccesses.size();
            trail.fieldAccesses.push_back(std::move(input));
            if (!trailFieldAccessByAliasInput.emplace(
                    access.inputIndex,
                    trailAccessInputIndex).second)
                trail.completeness.fieldAccessesComplete = false;
        };
        for (const AuthorizationStableFieldAccess& access :
             stableField.reads)
            { poll.tick(); retainStableAccess(
                access,
                AuthorizationTrailFieldAccessKind::Read); }
        for (const AuthorizationStableFieldAccess& access :
             stableField.writes)
            { poll.tick(); retainStableAccess(
                access,
                AuthorizationTrailFieldAccessKind::Write); }
    }

    struct AuthorizationUseReachability {
        AuthorizationReachability truth;
        AuthorizationReachability falsity;
        size_t forbidden = 0;
        bool valid = false;
    };
    std::vector<AuthorizationUseReachability> useReachability(
        trailUseContexts.size());
    for (size_t contextIndex = 0;
         contextIndex < trailUseContexts.size();
         ++contextIndex) { poll.tick(); 
        const AuthorizationTrailUseContext& context =
            trailUseContexts[contextIndex];
        if (context.inputIndex >= trail.predicateUses.size() ||
            context.summaryIndex >= authorizationSummaries.size())
            continue;
        const AuthorizationTrailPredicateUseInput& use =
            trail.predicateUses[context.inputIndex];
        if (!use.branchUseProven ||
            !use.trueDestination.addressValid ||
            !use.falseDestination.addressValid ||
            !use.branch.addressValid)
            continue;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[context.summaryIndex];
        const BasicBlock* decision =
            authorizationBlockForAddress(summary.graph,
                                         use.branch.address,&poll);
        if (!decision) {
            trail.completeness.operationsComplete = false;
            trail.completeness.predicateRelationsComplete = false;
            continue;
        }
        AuthorizationUseReachability& reach =
            useReachability[contextIndex];
        reach.forbidden = static_cast<size_t>(
            decision - summary.graph.blocks.data());
        reach.truth = authorizationReachableBlocks(
            summary.graph, use.trueDestination.address, true,
            reach.forbidden, 96,&poll);
        reach.falsity = authorizationReachableBlocks(
            summary.graph, use.falseDestination.address, true,
            reach.forbidden, 96,&poll);
        reach.valid = reach.truth.complete &&
            reach.falsity.complete && summary.graph.complete;
        if (!reach.valid) {
            trail.completeness.operationsComplete = false;
            trail.completeness.operationGuardsComplete = false;
            trail.completeness.predicateRelationsComplete = false;
        }
    }

    auto cosmeticName = [&](std::string name) {
        name = authorizationLower(std::move(name),&poll);
        return name.find("brand") != std::string::npos ||
               name.find("title") != std::string::npos ||
               name.find("label") != std::string::npos ||
               name.find("banner") != std::string::npos;
    };
    auto cleanupName = [&](std::string name) {
        name = authorizationLower(std::move(name),&poll);
        static constexpr std::string_view rejected[] = {
            "free", "delete", "destroy", "close", "release",
            "cleanup", "cookie", "fail", "error", "throw",
            "abort"
        };
        for (std::string_view token : rejected)
            { poll.tick(); if (name.find(token) != std::string::npos) return true; }
        return false;
    };


    for (size_t contextIndex = 0;
         contextIndex < trailUseContexts.size();
         ++contextIndex) { poll.tick(); 
        const AuthorizationTrailUseContext& context =
            trailUseContexts[contextIndex];
        if (context.inputIndex >= trail.predicateUses.size() ||
            context.summaryIndex >= authorizationSummaries.size())
            continue;
        const AuthorizationTrailPredicateUseInput& use =
            trail.predicateUses[context.inputIndex];
        const AuthorizationUseReachability& reach =
            useReachability[contextIndex];
        if (!use.branchUseProven || !reach.valid) continue;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[context.summaryIndex];

        const Instruction* selectedOperation = nullptr;
        uint64_t selectedOwner = 0;
        std::string selectedName;
        bool selectedProtectedImport = false;
        for (size_t blockIndex : reach.truth.blocks) { poll.tick(); 
            if (reach.falsity.blocks.count(blockIndex) ||
                blockIndex >= summary.graph.blocks.size())
                continue;
            for (const Instruction& instruction :
                 summary.graph.blocks[blockIndex].insns) { poll.tick(); 
                if (!instruction.isCall) continue;
                uint64_t target = 0;
                if (!TryGetDirectTarget(instruction, target))
                    continue;
                std::string protectedLabel;
                bool protectedImport =
                    exactProtectedImport(target,
                                         protectedLabel);
                if (protectedImport) {
                    for (const PersistentStateOperation& state :
                         report.authorization.stateOperations) { poll.tick(); 
                        if (state.location.addressValid &&
                            state.location.address ==
                                instruction.address) {
                            // A license/config write belongs in
                            // State persistence; its side
                            // effect alone is not a protected
                            // feature operation.
                            protectedImport = false;
                            break;
                        }
                    }
                }
                if (authorizationImports.count(target)) {
                    if (!protectedImport) continue;
                    if (!selectedOperation ||
                        !selectedProtectedImport ||
                        instruction.address <
                            selectedOperation->address) {
                        selectedOperation = &instruction;
                        selectedOwner = target;
                        selectedName =
                            std::move(protectedLabel);
                        selectedProtectedImport = true;
                    }
                    continue;
                }
                uint64_t owner = 0;
                std::string name;
                if (!authorizationOwner(target, owner, name) ||
                    trailCandidateByFunction.count(owner) ||
                    cleanupName(name))
                    continue;
                if ((!selectedOperation ||
                     (!selectedProtectedImport &&
                    instruction.address <
                        selectedOperation->address))) {
                    selectedOperation = &instruction;
                    selectedOwner = owner;
                    selectedName = name;
                    selectedProtectedImport = false;
                }
            }
        }

        AuthorizationTrailFeatureOperationInput operation;
        if (selectedOperation) {
            operation.location = authorizationLocation(
                *passInputs.bin, selectedOperation->address, true,
                summary.address, true, summary.name,&poll);
            operation.kind = selectedProtectedImport
                ? AuthorizationTrailOperationKind::ProtectedOperation
                : (cosmeticName(selectedName)
                    ? AuthorizationTrailOperationKind::BrandingOrCosmetic
                    : AuthorizationTrailOperationKind::FeatureAction);
            operation.feature = selectedName.empty()
                ? "gated call at " +
                      std::to_string(selectedOwner)
                : selectedName;
            operation.evidence = selectedProtectedImport
                ? "this exact DLL-qualified state-changing API call is reachable only from the proved predicate-true edge"
                : "this direct internal call is reachable only from the proved predicate-true edge; its application semantics remain analyst-reviewable";
            operation.confidence = selectedProtectedImport
                ? 0.96f : 0.88f;
        } else {
            operation.location = use.trueDestination;
            operation.kind =
                AuthorizationTrailOperationKind::UserInterface;
            operation.feature = "gated path in " + summary.name;
            operation.evidence =
                "the true successor is branch-exclusive, but no non-cleanup internal feature call was identified";
            operation.confidence = 0.62f;
        }
        operation.complete = true;
        const size_t operationIndex = trail.operations.size();
        trail.operations.push_back(std::move(operation));

        AuthorizationTrailOperationGuardInput guard;
        guard.predicateIndex = use.predicateIndex;
        guard.predicateIndexValid = true;
        guard.operationIndex = operationIndex;
        guard.operationIndexValid = true;
        guard.location = use.branch;
        guard.branchExclusive = true;
        guard.permitsOperation = true;
        guard.complete = true;
        guard.evidence =
            "exact boolean branch maps the predicate-true edge to this exclusive downstream path";
        trail.operationGuards.push_back(std::move(guard));

        if (trail.operations.back().kind ==
                AuthorizationTrailOperationKind::FeatureAction ||
            trail.operations.back().kind ==
                AuthorizationTrailOperationKind::ProtectedOperation) {
            AuthorizationTrailConclusionEvidenceInput conclusion;
            conclusion.conclusion =
                AuthorizationTrailConclusionKind::FeaturePermitted;
            conclusion.kind =
                AuthorizationTrailEvidenceKind::FeatureControl;
            conclusion.location =
                trail.operations.back().location;
            conclusion.evidence =
                trail.operations.back().evidence;
            conclusion.confidence =
                trail.operations.back().confidence;
            conclusion.complete = true;
            if(trail.conclusionEvidence.size()<=trail.limits.maxConclusionEvidence)
                trail.conclusionEvidence.push_back(std::move(conclusion));
            else trail.completeness.conclusionEvidenceComplete=false;
        }
    }

    // A secondary gate may live in a helper reached from the
    // first predicate's logical true arm.  Compute paired
    // true/false closures over exact direct internal calls and
    // retain only downstream predicate uses absent from the
    // false closure.  Function summaries are deliberately an
    // over-approximation after a helper boundary: every block
    // reachable from the callee entry participates.  This can
    // reject a real relation, but cannot promote a gate merely
    // because of a name or an unproved argument condition.
    struct AuthorizationInterprocReachability {
        std::vector<uint8_t> reachableUses;
        std::vector<size_t> reachedUseIndices;
        std::vector<std::vector<uint64_t>> callChains;
        bool complete = true;
    };
    struct AuthorizationInterprocScope {
        size_t summaryIndex = 0;
        size_t depth = 0;
        std::vector<size_t> blocks;
        std::vector<uint64_t> callChain;
    };
    constexpr size_t kMaxSecondaryHelperDepth = 6;
    constexpr size_t kMaxSecondarySummaries = 256;
    constexpr size_t kMaxSecondaryCallEdges = 2048;
    constexpr size_t kMaxSecondaryBlocksPerSummary = 128;

    std::vector<std::vector<size_t>> useContextsBySummary(
        authorizationSummaries.size());
    for (size_t contextIndex = 0;
         contextIndex < trailUseContexts.size(); ++contextIndex) { poll.tick(); 
        if (trailUseContexts[contextIndex].summaryIndex <
            useContextsBySummary.size())
            useContextsBySummary[
                trailUseContexts[contextIndex].summaryIndex]
                .push_back(contextIndex);
    }

    auto executableAddress = [&](uint64_t address) {
        for (const Section& section : passInputs.bin->sections()) { poll.tick(); 
            if (!section.executable ||
                section.virtualAddress >
                    UINT64_MAX - passInputs.bin->imageBase())
                continue;
            const uint64_t begin = passInputs.bin->imageBase() +
                                   section.virtualAddress;
            const uint64_t size = (std::max)(
                section.virtualSize, section.rawSize);
            if (size && begin <= address &&
                address - begin < size)
                return true;
        }
        return false;
    };
    auto addressText = [&](uint64_t address) {
        char text[32]{};
        std::snprintf(text, sizeof(text), "0x%llx",
            static_cast<unsigned long long>(address));
        return std::string(text);
    };

    auto traverseSecondaryClosure = [&] (
            size_t rootSummaryIndex,
            const std::unordered_set<size_t>& rootBlocks) {
        AuthorizationInterprocReachability result;
        result.reachableUses.assign(
            trailUseContexts.size(), uint8_t{0});
        result.callChains.resize(trailUseContexts.size());
        if (rootSummaryIndex >= authorizationSummaries.size()) {
            result.complete = false;
            return result;
        }

        AuthorizationInterprocScope root;
        root.summaryIndex = rootSummaryIndex;
        root.blocks.assign(rootBlocks.begin(), rootBlocks.end());
        std::sort(root.blocks.begin(), root.blocks.end());
        std::deque<AuthorizationInterprocScope> pending;
        pending.push_back(std::move(root));
        std::set<std::pair<size_t, uint64_t>> expandedEntries;
        size_t callEdgesExamined = 0;

        while (!pending.empty()) { poll.tick(); 
            if (superseded()) {
                result.complete = false;
                break;
            }
            AuthorizationInterprocScope scope =
                std::move(pending.front());
            pending.pop_front();
            if (scope.summaryIndex >=
                authorizationSummaries.size()) {
                result.complete = false;
                continue;
            }
            const AuthorizationFunctionSummary& summary =
                authorizationSummaries[scope.summaryIndex];
            if (!summary.graph.complete ||
                !summary.annotations.complete ||
                summary.annotations.ownershipTruncated) {
                result.complete = false;
                continue;
            }

            for (size_t contextIndex :
                 useContextsBySummary[scope.summaryIndex]) { poll.tick(); 
                if (contextIndex >= trailUseContexts.size()) {
                    result.complete = false;
                    continue;
                }
                const AuthorizationTrailUseContext& context =
                    trailUseContexts[contextIndex];
                if (!context.call ||
                    !context.call->callVAValid ||
                    context.inputIndex >=
                        trail.predicateUses.size()) {
                    result.complete = false;
                    continue;
                }
                const BasicBlock* block =
                    authorizationBlockForAddress(
                        summary.graph,
                        context.call->callVA,&poll);
                if (!block) {
                    result.complete = false;
                    continue;
                }
                const size_t blockIndex =
                    static_cast<size_t>(
                        block - summary.graph.blocks.data());
                if (!std::binary_search(scope.blocks.begin(),
                                        scope.blocks.end(),
                                        blockIndex))
                    continue;
                const AuthorizationTrailPredicateUseInput& use =
                    trail.predicateUses[context.inputIndex];
                if (!use.complete || !use.branchUseProven ||
                    contextIndex >= useReachability.size() ||
                    !useReachability[contextIndex].valid) {
                    if (use.branchUseProven)
                        result.complete = false;
                    continue;
                }
                if (!result.reachableUses[contextIndex]) {
                    result.reachableUses[contextIndex] = 1;
                    result.reachedUseIndices.push_back(
                        contextIndex);
                }
                if (result.callChains[contextIndex].empty())
                    result.callChains[contextIndex] =
                        scope.callChain;
            }

            for (size_t blockIndex : scope.blocks) { poll.tick(); 
                if (blockIndex >= summary.graph.blocks.size()) {
                    result.complete = false;
                    continue;
                }
                for (const Instruction& instruction :
                     summary.graph.blocks[blockIndex].insns) { poll.tick(); 
                    if (!instruction.isCall) continue;
                    uint64_t target = 0;
                    if (!TryGetDirectTarget(instruction, target)) {
                        // An indirect call on either closure can
                        // conceal a downstream gate.
                        result.complete = false;
                        continue;
                    }
                    if (authorizationImports.count(target) ||
                        !executableAddress(target))
                        continue;
                    if (++callEdgesExamined >
                        kMaxSecondaryCallEdges) {
                        result.complete = false;
                        continue;
                    }

                    uint64_t owner = 0;
                    std::string ignored;
                    if (!authorizationOwner(target, owner,
                                            ignored)) {
                        result.complete = false;
                        continue;
                    }
                    size_t calleeSummary = 0;
                    if (!summaryForTarget(target,
                                          calleeSummary) ||
                        calleeSummary >=
                            authorizationSummaries.size()) {
                        // The target is internal, but its
                        // retained summary was capped or lost.
                        result.complete = false;
                        continue;
                    }
                    if (scope.depth >=
                        kMaxSecondaryHelperDepth) {
                        result.complete = false;
                        continue;
                    }
                    const AuthorizationFunctionSummary& callee =
                        authorizationSummaries[calleeSummary];
                    const BasicBlock* calleeEntry =
                        authorizationBlockForAddress(
                            callee.graph, target,&poll);
                    if (!callee.graph.complete ||
                        !callee.annotations.complete ||
                        callee.annotations.ownershipTruncated ||
                        !calleeEntry ||
                        calleeEntry->start != target) {
                        result.complete = false;
                        continue;
                    }
                    const auto entryKey = std::make_pair(
                        calleeSummary, target);
                    if (expandedEntries.count(entryKey))
                        continue;
                    if (expandedEntries.size() >=
                        kMaxSecondarySummaries) {
                        result.complete = false;
                        continue;
                    }
                    const AuthorizationReachability entryReach =
                        authorizationReachableBlocks(
                            callee.graph, target, true,
                            (std::numeric_limits<size_t>::max)(),
                            kMaxSecondaryBlocksPerSummary,&poll);
                    if (!entryReach.complete ||
                        entryReach.blocks.empty()) {
                        result.complete = false;
                        continue;
                    }

                    AuthorizationInterprocScope next;
                    next.summaryIndex = calleeSummary;
                    next.depth = scope.depth + 1;
                    next.blocks.assign(entryReach.blocks.begin(),
                                       entryReach.blocks.end());
                    std::sort(next.blocks.begin(),
                              next.blocks.end());
                    next.callChain = scope.callChain;
                    next.callChain.push_back(
                        instruction.address);
                    expandedEntries.insert(entryKey);
                    pending.push_back(std::move(next));
                }
            }
        }
        if (!pending.empty()) result.complete = false;
        return result;
    };

    constexpr size_t kMaxSecondaryUpstreamUses = 512;
    std::vector<size_t> secondaryUpstreamUses;
    secondaryUpstreamUses.reserve((std::min)(
        trailUseContexts.size(),
        kMaxSecondaryUpstreamUses));
    for (size_t contextIndex = 0;
         contextIndex < trailUseContexts.size();
         ++contextIndex) { poll.tick(); 
        const AuthorizationTrailUseContext& context =
            trailUseContexts[contextIndex];
        if (context.inputIndex >= trail.predicateUses.size() ||
            contextIndex >= useReachability.size() ||
            !useReachability[contextIndex].valid ||
            !trail.predicateUses[context.inputIndex]
                 .branchUseProven)
            continue;
        secondaryUpstreamUses.push_back(contextIndex);
    }
    std::stable_sort(secondaryUpstreamUses.begin(),
        secondaryUpstreamUses.end(),
        [&](size_t left, size_t right) {
            const size_t leftPredicate = trail.predicateUses[
                trailUseContexts[left].inputIndex].predicateIndex;
            const size_t rightPredicate = trail.predicateUses[
                trailUseContexts[right].inputIndex].predicateIndex;
            const bool leftLinked = leftPredicate <
                    trail.predicateCandidates.size() &&
                trail.predicateCandidates[leftPredicate]
                    .authorizationSourceLinked;
            const bool rightLinked = rightPredicate <
                    trail.predicateCandidates.size() &&
                trail.predicateCandidates[rightPredicate]
                    .authorizationSourceLinked;
            return leftLinked != rightLinked
                ? leftLinked : left < right;
        });
    if (secondaryUpstreamUses.size() >
        kMaxSecondaryUpstreamUses) {
        secondaryUpstreamUses.resize(
            kMaxSecondaryUpstreamUses);
        trail.completeness.predicateRelationsComplete = false;
    }

    std::set<std::pair<size_t, size_t>> retainedRelations;
    for (size_t upstreamIndex : secondaryUpstreamUses) { poll.tick(); 
        const AuthorizationTrailUseContext& upstream =
            trailUseContexts[upstreamIndex];
        if (upstream.inputIndex >= trail.predicateUses.size() ||
            upstream.summaryIndex >=
                authorizationSummaries.size() ||
            !useReachability[upstreamIndex].valid)
            continue;
        const AuthorizationTrailPredicateUseInput& upstreamUse =
            trail.predicateUses[upstream.inputIndex];
        if (!upstreamUse.branchUseProven) continue;

        const AuthorizationInterprocReachability truth =
            traverseSecondaryClosure(
                upstream.summaryIndex,
                useReachability[upstreamIndex].truth.blocks);
        const AuthorizationInterprocReachability falsity =
            traverseSecondaryClosure(
                upstream.summaryIndex,
                useReachability[upstreamIndex].falsity.blocks);
        if (!truth.complete || !falsity.complete)
            trail.completeness.predicateRelationsComplete =
                false;

        for (size_t downstreamIndex :
             truth.reachedUseIndices) { poll.tick(); 
            if (downstreamIndex == upstreamIndex ||
                downstreamIndex >= truth.reachableUses.size() ||
                downstreamIndex >= falsity.reachableUses.size() ||
                !truth.reachableUses[downstreamIndex] ||
                falsity.reachableUses[downstreamIndex])
                continue;
            const AuthorizationTrailUseContext& downstream =
                trailUseContexts[downstreamIndex];
            if (downstream.inputIndex >=
                trail.predicateUses.size())
                continue;
            const AuthorizationTrailPredicateUseInput& downstreamUse =
                trail.predicateUses[downstream.inputIndex];
            if (!downstreamUse.branchUseProven ||
                upstreamUse.predicateIndex ==
                    downstreamUse.predicateIndex)
                continue;
            if (!retainedRelations.emplace(
                    upstreamUse.predicateIndex,
                    downstreamUse.predicateIndex).second)
                continue;
            if (trail.predicateRelations.size() >=
                trail.limits.maxPredicateRelations) {
                trail.completeness.predicateRelationsComplete =
                    false;
                break;
            }

            AuthorizationTrailPredicateRelationInput relation;
            relation.upstreamPredicateIndex =
                upstreamUse.predicateIndex;
            relation.upstreamPredicateIndexValid = true;
            relation.downstreamPredicateIndex =
                downstreamUse.predicateIndex;
            relation.downstreamPredicateIndexValid = true;
            relation.location = downstreamUse.callsite;
            relation.branchExclusive = true;
            relation.onPermittedPath = true;
            relation.downstreamResultRequired = true;
            relation.complete = truth.complete &&
                                falsity.complete;
            relation.evidence =
                "exact predicate branch " +
                addressText(upstreamUse.branch.address) +
                " reaches the downstream call only through its proved logical-true closure; the paired logical-false closure does not reach that call";
            const std::vector<uint64_t>& chain =
                truth.callChains[downstreamIndex];
            if (!chain.empty()) {
                relation.evidence += "; exact direct-internal helper chain";
                for (uint64_t callsite : chain)
                    { poll.tick(); relation.evidence += " -> " +
                                         addressText(callsite); }
            }
            relation.evidence +=
                "; the downstream predicate return controls branch " +
                addressText(downstreamUse.branch.address);
            if (relation.complete &&
                downstreamUse.predicateIndex <
                    trail.predicateCandidates.size()) {
                AuthorizationTrailPredicateCandidateInput& candidate =
                    trail.predicateCandidates[
                        downstreamUse.predicateIndex];
                if (!candidate.evidence.empty())
                    candidate.evidence += "; ";
                candidate.evidence +=
                    "secondary-path proof: " +
                    relation.evidence;
            }
            trail.predicateRelations.push_back(
                std::move(relation));
        }
    }
    poll.checkpoint();evidence->usage=work.finish(TriageRetainedStorage(*evidence,&poll));return evidence;
}
} // namespace ds::detail
