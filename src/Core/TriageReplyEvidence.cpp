#include "TriageEvidenceStorage.h"
//
// AnalysisService.cpp â€” see AnalysisService.h.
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

std::shared_ptr<const TriageReplyEvidence> BuildTriageReplyEvidence(
    const TriageSourceOwner& runSource,std::shared_ptr<const TriageScalarEvidence> scalar,
    IDisassembler& decoder,const std::function<bool()>& superseded,TriageReducerLimits budget) {
    if(!scalar || !scalar->index) throw std::invalid_argument("missing reply scalar prerequisite");
    const auto& index=scalar->index;

    const auto& local=index->local;
    if(!local || !local->functions || !local->functions->image) throw std::invalid_argument("missing lineage source");
    RequireTriageSource(local->source,runSource);
    RequireTriageSource(local->functions->source,runSource);
    RequireTriageSource(local->functions->image->source,runSource);
    if(decoder.engine()!=EffectiveDisasmEngine(runSource->inputs().decoder.engine,runSource->inputs().decoder.arch)) throw std::invalid_argument("triage decoder mismatch");
    TriageReducerWork work(superseded,budget);auto& poll=work.poll();poll.checkpoint();
    const auto& passInputs=runSource->inputs();
    const auto& image=*local->functions->image;
    const auto& authorizationSummaries=local->functions->functions;
    const auto& namesByVA=image.namesByVA;
    const auto& stringsByVA=image.stringsByVA;
    const auto& summaryByFunction=index->summaryByFunction;
    const auto summaryForTarget=[&](uint64_t target,size_t& summaryIndex) {
        return index->summaryForTarget(runSource,target,summaryIndex);
    };
    using AuthorizationFunctionSummary=TriageFunctionFacts;
    auto* dis=&decoder;
    CodeByteSignatureBuilder codeSignatures(*passInputs.bin);

    auto evidence=std::make_shared<TriageReplyEvidence>();evidence->scalar=std::move(scalar);
    evidence->apiCallsComplete=evidence->scalar->apiCallsComplete;evidence->decisionsComplete=evidence->scalar->decisionsComplete;
    evidence->stateLinks.resize(local->stateOperations.size());
    const size_t decisionBase=local->decisions.size()+evidence->scalar->decisions.size();
    size_t interproceduralSources = 0;
    constexpr size_t kMaxInterproceduralSources = 64;
    constexpr size_t kMaxHelperStatesPerSource = 64;
    constexpr size_t kMaxBlockStatesPerHelper = 64;
    constexpr size_t kMaxHelperDepth = 4;
    for (size_t sourceIndex=0;sourceIndex<local->apiCalls.size();++sourceIndex) { poll.tick(); 
        const CrackmeTriageApiCallInput& source=local->apiCalls[sourceIndex];
        const auto network = LookupNetworkApi(source.dll, source.name);
        if (!network || network->stage != NetworkStage::Read ||
            !source.callsiteValid || !source.functionAddressValid)
            continue;
        const auto contract = LookupNetworkApiReturnContract(
            source.dll, source.name);
        if (!contract) continue;
        std::vector<NetworkApiOutParameter> contentOutputs;
        for (uint8_t outputIndex = 0;
             outputIndex < contract->outParameterCount; ++outputIndex) { poll.tick(); 
            const NetworkApiOutParameter& output =
                contract->outParameters[outputIndex];
            if (output.role == NetworkOutParameterRole::PayloadBuffer ||
                output.role == NetworkOutParameterRole::HeaderBuffer)
                contentOutputs.push_back(output);
        }
        if (contentOutputs.empty()) continue;
        evidence->calls.push_back({{local,sourceIndex}});
        auto& updated=evidence->calls.back();
        updated.replyDecisionsComplete=source.replyDecisionsComplete;
        updated.replyDecisionIncompleteReason=source.replyDecisionIncompleteReason;
        updated.replyDecisions=source.replyDecisions;
        updated.replyDecisionAnalysisAttempted = true;
        if (interproceduralSources++ >= kMaxInterproceduralSources) {
            updated.replyDecisionsComplete = false;
            updated.replyDecisionIncompleteReason =
                "interprocedural reply-source cap retained the first 64 read callsites";
            evidence->apiCallsComplete = false;
            continue;
        }
        const auto sourceSummaryFound =
            summaryByFunction.find(source.functionAddress);
        if (sourceSummaryFound == summaryByFunction.end()) {
            updated.replyDecisionsComplete = false;
            updated.replyDecisionIncompleteReason =
                "reply producer function was outside the retained authorization candidates";
            continue;
        }
        const size_t sourceSummaryIndex = sourceSummaryFound->second;
        const AuthorizationFunctionSummary& sourceSummary =
            authorizationSummaries[sourceSummaryIndex];
        const ApiCallObservation* sourceObservation = nullptr;
        for (const ApiCallObservation& observation :
             sourceSummary.annotations.apiCalls) { poll.tick(); 
            if (observation.callVAValid &&
                observation.callVA == source.callsite) {
                sourceObservation = &observation;
                break;
            }
        }
        if (!sourceObservation) {
            updated.replyDecisionsComplete = false;
            updated.replyDecisionIncompleteReason =
                "typed reply producer observation was not retained";
            continue;
        }

        for (const NetworkApiOutParameter& output : contentOutputs) { poll.tick(); 
            const auto originArgument = std::find_if(
                sourceObservation->arguments.begin(),
                sourceObservation->arguments.end(),
                [&](const ApiArgumentObservation& argument) {
                    return argument.index == output.argumentIndex;
                });
            if (originArgument == sourceObservation->arguments.end()) {
                updated.replyDecisionsComplete = false;
                if (updated.replyDecisionIncompleteReason.empty())
                    updated.replyDecisionIncompleteReason =
                        "cataloged reply output argument was not recovered";
                continue;
            }
            const std::string provenStorage =
                authorizationOutputStorageExpression(
                    &*originArgument,&poll);
            if (provenStorage.empty()) {
                updated.replyDecisionsComplete = false;
                if (updated.replyDecisionIncompleteReason.empty())
                    updated.replyDecisionIncompleteReason =
                        "cataloged reply output was recovered only as an unproven pointer, not pointee storage";
                continue;
            }
            const std::vector<std::string> origins{provenStorage};
            const std::string originDisplay = provenStorage;

            struct ReplyTraceState {
                size_t summaryIndex = 0;
                uint64_t startAddress = 0;
                bool fromEntry = false;
                bool derivedResult = false;
                size_t depth = 0;
                std::set<std::string> tainted;
                std::set<std::string> pointers;
            };
            struct ReturnedState {
                size_t summaryIndex = 0;
                size_t depth = 0;
            };
            bool traceComplete=true;
            constexpr size_t kMaxReplyAliases=16;
            auto trimReplyAliases=[&](std::set<std::string>& aliases) {
                while(aliases.size()>kMaxReplyAliases) {
                    poll.tick();aliases.erase(std::prev(aliases.end()));traceComplete=false;
                    if(updated.replyDecisionIncompleteReason.empty())
                        updated.replyDecisionIncompleteReason="reply lineage alias cap retained the first 16 exact expressions";
                }
            };
            size_t scheduledHelperStates=0;
            std::deque<ReplyTraceState> traceQueue;
            std::deque<ReturnedState> returnedQueue;
            auto enqueueTrace=[&](ReplyTraceState value) {
                if(scheduledHelperStates>=kMaxHelperStatesPerSource) {traceComplete=false;return;}
                trimReplyAliases(value.tainted);trimReplyAliases(value.pointers);
                ++scheduledHelperStates;traceQueue.push_back(std::move(value));
            };
            auto enqueueReturn=[&](ReturnedState value) {
                if(scheduledHelperStates>=kMaxHelperStatesPerSource) {traceComplete=false;return;}
                ++scheduledHelperStates;returnedQueue.push_back(std::move(value));
            };
            enqueueTrace({sourceSummaryIndex, source.callsite,
                                  false, false, 0,
                                  std::set<std::string>(origins.begin(),
                                                        origins.end()),
                                  {}});

            std::unordered_set<std::string> traceVisited;
            std::unordered_set<std::string> returnedVisited;
            size_t helperStates = 0;


            auto retainSynthetic = [&]
                (size_t sinkSummaryIndex,
                 CrackmeTriageReplyDecisionInput candidate) {
                if (!candidate.decisionAddressValid ||
                    sinkSummaryIndex >= authorizationSummaries.size())
                    return;
                if (candidate.comparisonAddressValid)
                    candidate.comparisonSignature =
                        codeSignatures.capture(
                            *dis, candidate.comparisonAddress);
                if (candidate.decisionAddressValid)
                    candidate.decisionSignature =
                        codeSignatures.capture(
                            *dis, candidate.decisionAddress);
                for (const CrackmeTriageReplyDecisionInput& existing :
                     updated.replyDecisions) { poll.tick(); 
                    if (existing.outputArgumentIndex ==
                            candidate.outputArgumentIndex &&
                        existing.comparisonAddressValid ==
                            candidate.comparisonAddressValid &&
                        (!existing.comparisonAddressValid ||
                         existing.comparisonAddress ==
                             candidate.comparisonAddress) &&
                        existing.decisionAddressValid &&
                        existing.decisionAddress ==
                            candidate.decisionAddress)
                        return;
                }
                if (updated.replyDecisions.size() >= 4) {
                    traceComplete = false;
                    if (updated.replyDecisionIncompleteReason.empty())
                        updated.replyDecisionIncompleteReason =
                            "reply comparison sink cap retained the four strongest candidates";
                    return;
                }
                const AuthorizationFunctionSummary& sink =
                    authorizationSummaries[sinkSummaryIndex];
                AuthorizationPathPairScan paths =
                    scanAuthorizationPathPair(
                        *passInputs.bin, sink.graph,
                        candidate.decisionAddress,
                        candidate.decisionAddressValid,
                        candidate.decisionTarget,
                        candidate.decisionTargetValid,
                        candidate.fallthroughAddress,
                        candidate.fallthroughAddressValid,
                        sink.address, sink.name, namesByVA,
                        stringsByVA,
                        index->writes(sink.address),64,&poll);
                AuthorizationDecisionInput decision;
                decision.location = authorizationLocation(
                    *passInputs.bin, candidate.decisionAddress, true,
                    sink.address, true, sink.name,&poll);
                decision.comparison = candidate.comparisonSummary.empty()
                    ? candidate.comparisonInstruction
                    : candidate.comparisonSummary;
                decision.takenPath = paths.taken.path;
                decision.fallthroughPath = paths.fallthrough.path;
                decision.evidence = candidate.evidence;
                if ((decisionBase+evidence->decisions.size()) >=
                    local->limits.authorization.maxDecisions) {
                    evidence->decisionsComplete = false;
                    traceComplete = false;
                    return;
                }
                const size_t decisionIndex =
                    (decisionBase+evidence->decisions.size());
                evidence->decisions.push_back(std::move(decision));
                evidence->replyKeys.push_back({
                    decisionIndex, source.callsite,
                    candidate.comparisonAddressValid
                        ? candidate.comparisonAddress : 0,
                    candidate.decisionAddress,
                    source.functionAddress});
                for (size_t operationIndex=0;operationIndex<local->stateOperations.size();++operationIndex) { poll.tick(); 
                    const auto& operation=local->stateOperations[operationIndex];
                    if (!paths.taken.path.complete ||
                        !paths.fallthrough.path.complete) break;
                    if (operation.access != PersistentStateAccess::Write ||
                        !operation.location.addressValid ||
                        !operation.location.functionAddressValid ||
                        operation.location.functionAddress != sink.address)
                        continue;
                    const BasicBlock* owner =
                        authorizationBlockForAddress(
                            sink.graph, operation.location.address,&poll);
                    if (!owner) continue;
                    const bool inTaken =
                        paths.taken.blockStarts.count(owner->start) != 0;
                    const bool inFallthrough =
                        paths.fallthrough.blockStarts.count(owner->start) != 0;
                    if (inTaken == inFallthrough) continue;
                    auto& link=evidence->stateLinks[operationIndex];
                    link.operation={local,operationIndex};
                    link.decisionIndex = decisionIndex;
                    link.valid = true;
                    link.branch = inTaken
                        ? AuthorizationBranch::Taken
                        : AuthorizationBranch::Fallthrough;
                }
                updated.replyDecisions.push_back(std::move(candidate));
            };

            auto candidateForCall = [&](size_t sinkSummaryIndex,
                                        const ApiCallObservation& call,
                                        size_t depth,
                                        bool derivedResult) {
                CrackmeTriageReplyDecisionInput candidate;
                candidate.kind = NetworkReplyDecisionKind::ComparisonCall;
                candidate.outputArgumentIndex = output.argumentIndex;
                candidate.outputRole = NetworkOutParameterRoleText(output.role);
                candidate.outputExpression = originDisplay;
                candidate.comparisonAddress = call.callVA;
                candidate.comparisonAddressValid = call.callVAValid;
                candidate.comparisonInstruction = "call " + call.resolvedName;
                candidate.comparisonSummary = "reply-derived " +
                    candidate.outputRole + " reaches " + call.resolvedName +
                    "; its return controls a conditional branch";
                candidate.decisionAddress = call.decisionVA;
                candidate.decisionAddressValid = call.decisionVAValid;
                candidate.decisionTarget = call.decisionTarget;
                candidate.decisionTargetValid = call.decisionTargetValid;
                candidate.decisionInstruction = call.decisionInstruction;
                if (sinkSummaryIndex < authorizationSummaries.size()) {
                    const AuthorizationFunctionSummary& sink =
                        authorizationSummaries[sinkSummaryIndex];
                    candidate.fallthroughAddress = authorizationFallthrough(
                        sink.graph, call.decisionVA,
                        call.decisionTarget,
                        candidate.fallthroughAddressValid,&poll);
                }
                candidate.takenPathSummary =
                    "helper result takes the conditional branch";
                candidate.fallthroughPathSummary =
                    "helper result follows the fallthrough path";
                for (const ApiArgumentObservation& argument : call.arguments) { poll.tick(); 
                    bool isOrigin = false;
                    for (const std::string& expression :
                         authorizationArgumentExpressions(argument,&poll))
                        { poll.tick(); isOrigin |= authorizationExpressionTainted(
                            expression, std::set<std::string>(
                                origins.begin(), origins.end()),&poll); }
                    if (!isOrigin && !argument.stringLiteral.empty()) {
                        candidate.expectedValue =
                            "\"" + argument.stringLiteral + "\"";
                        break;
                    }
                }
                candidate.evidence = source.dll + "!" + source.name +
                    " writes cataloged " + candidate.outputRole +
                    "; exact expression lineage reaches a direct helper" +
                    (depth ? " at bounded depth " + std::to_string(depth)
                           : std::string()) +
                    (derivedResult
                        ? "; a helper-derived return value is checked"
                        : "; the helper return controls this branch") +
                    "; helper semantics alone do not prove authorization";
                candidate.confidence = depth <= 1 ? 0.78f : 0.68f;
                retainSynthetic(sinkSummaryIndex, std::move(candidate));
            };

            auto enqueueReturnedCallers = [&](size_t returnedSummary,
                                              size_t depth) {
                if (depth >= kMaxHelperDepth) {
                    traceComplete = false;
                    return;
                }
                enqueueReturn({returnedSummary, depth});
            };

            while ((!traceQueue.empty() || !returnedQueue.empty()) &&
                   helperStates < kMaxHelperStatesPerSource &&
                   !superseded()) { poll.tick(); 
                while (!returnedQueue.empty() &&
                       helperStates < kMaxHelperStatesPerSource) { poll.tick(); 
                    const ReturnedState returned = returnedQueue.front();
                    returnedQueue.pop_front();
                    const std::string returnedKey =
                        std::to_string(returned.summaryIndex) + ':' +
                        std::to_string(returned.depth);
                    if (!returnedVisited.insert(returnedKey).second ||
                        returned.summaryIndex >=
                            authorizationSummaries.size()) continue;
                    for (size_t callerIndex = 0;
                         callerIndex < authorizationSummaries.size();
                         ++callerIndex) { poll.tick(); 
                        const auto& caller =
                            authorizationSummaries[callerIndex];
                        for (const ApiCallObservation& call :
                             caller.annotations.apiCalls) { poll.tick(); 
                            size_t targetSummary = 0;
                            if (!call.targetVAValid ||
                                !summaryForTarget(call.targetVA,
                                                  targetSummary) ||
                                targetSummary != returned.summaryIndex)
                                continue;
                            if (call.resultInfluencesDecision &&
                                call.decisionVAValid) {
                                candidateForCall(callerIndex, call,
                                    returned.depth + 1, true);
                                continue;
                            }
                            const std::vector<std::string> destinations =
                                authorizationReturnDestinations(call,&poll);
                            if (!destinations.empty()) {
                                enqueueTrace({
                                    callerIndex, call.callVA, false, true,
                                    returned.depth + 1,
                                    std::set<std::string>(
                                        destinations.begin(),
                                        destinations.end()),
                                    {}});
                            } else if (call.returnUseKind ==
                                       ApiReturnUseKind::Returned) {
                                enqueueReturnedCallers(
                                    callerIndex, returned.depth + 1);
                            }
                        }
                    }
                }
                if (traceQueue.empty()) continue;
                ReplyTraceState trace =
                    std::move(traceQueue.front());
                traceQueue.pop_front();
                ++helperStates;
                if (trace.summaryIndex >= authorizationSummaries.size())
                    continue;
                std::string traceKey =
                    std::to_string(trace.summaryIndex) + ':' +
                    std::to_string(trace.startAddress) + ':' +
                    std::to_string(trace.depth) + ':' +
                    (trace.derivedResult ? "r" : "b");
                for (const std::string& expression : trace.tainted)
                    { poll.tick(); traceKey += "|c:" + expression; }
                for (const std::string& expression : trace.pointers)
                    { poll.tick(); traceKey += "|p:" + expression; }
                if (!traceVisited.insert(std::move(traceKey)).second)
                    continue;
                const AuthorizationFunctionSummary& summary =
                    authorizationSummaries[trace.summaryIndex];
                size_t firstBlock = summary.graph.blocks.size();
                for (size_t blockIndex = 0;
                     blockIndex < summary.graph.blocks.size(); ++blockIndex) { poll.tick(); 
                    const BasicBlock& block = summary.graph.blocks[blockIndex];
                    if (trace.startAddress >= block.start &&
                        trace.startAddress < block.end) {
                        firstBlock = blockIndex;
                        break;
                    }
                }
                if (firstBlock >= summary.graph.blocks.size()) {
                    traceComplete = false;
                    continue;
                }
                struct BlockTraceState {
                    size_t block = 0;
                    bool first = false;
                    std::set<std::string> tainted;
                    std::set<std::string> pointers;
                };
                std::deque<BlockTraceState> blocks;
                size_t scheduledBlockStates=0;
                auto enqueueBlock=[&](BlockTraceState value) {
                    if(scheduledBlockStates>=kMaxBlockStatesPerHelper) {traceComplete=false;return;}
                    trimReplyAliases(value.tainted);trimReplyAliases(value.pointers);
                    ++scheduledBlockStates;blocks.push_back(std::move(value));
                };
                enqueueBlock({firstBlock, true, trace.tainted,
                                  trace.pointers});
                std::unordered_set<std::string> blockVisited;
                size_t blockStates = 0;
                while (!blocks.empty() &&
                       blockStates++ < kMaxBlockStatesPerHelper) { poll.tick(); 
                    BlockTraceState state = std::move(blocks.front());
                    blocks.pop_front();
                    if (state.block >= summary.graph.blocks.size()) continue;
                    std::string blockStateKey = std::to_string(state.block);
                    for (const std::string& expression : state.tainted)
                        { poll.tick(); blockStateKey += "|c:" + expression; }
                    for (const std::string& expression : state.pointers)
                        { poll.tick(); blockStateKey += "|p:" + expression; }
                    if (!blockVisited.insert(std::move(blockStateKey)).second)
                        continue;
                    const BasicBlock& block = summary.graph.blocks[state.block];
                    for (size_t instructionIndex = 0;
                         instructionIndex < block.insns.size();
                         ++instructionIndex) { poll.tick(); 
                        trimReplyAliases(state.tainted);trimReplyAliases(state.pointers);
                        const Instruction& instruction =
                            block.insns[instructionIndex];
                        if (state.first && !trace.fromEntry &&
                            instruction.address <= trace.startAddress)
                            continue;
                        if (instruction.isRet &&
                            state.tainted.count("rax") != 0) {
                            // This is a proven scalar content return: unlike
                            // passing a reply-buffer pointer, the ABI return
                            // register itself was loaded from reply storage.
                            enqueueReturnedCallers(trace.summaryIndex,
                                                   trace.depth);
                        }
                        if ((instruction.mnemonic == "cmp" ||
                             instruction.mnemonic == "test") &&
                            (!state.tainted.empty() ||
                             !state.pointers.empty())) {
                            const std::vector<std::string> operands =
                                authorizationSplitOperands(
                                    instruction.operands,&poll);
                            int matched = -1;
                            for (size_t operandIndex = 0;
                                 operandIndex < operands.size(); ++operandIndex)
                                { poll.tick(); if (authorizationReplyContentExpression(
                                        operands[operandIndex],
                                        state.tainted,
                                        state.pointers,&poll)) {
                                    matched = static_cast<int>(operandIndex);
                                    break;
                                } }
                            const Instruction* branch = matched >= 0
                                ? authorizationNearbyConditionalBranch(
                                    block, instructionIndex,&poll)
                                : nullptr;
                            if (branch) {
                                CrackmeTriageReplyDecisionInput candidate;
                                candidate.kind =
                                    NetworkReplyDecisionKind::DirectComparison;
                                candidate.outputArgumentIndex =
                                    output.argumentIndex;
                                candidate.outputRole =
                                    NetworkOutParameterRoleText(output.role);
                                candidate.outputExpression = originDisplay;
                                candidate.comparisonAddress = instruction.address;
                                candidate.comparisonAddressValid = true;
                                candidate.comparisonInstruction =
                                    instruction.mnemonic + " " +
                                    instruction.operands;
                                candidate.comparisonSummary =
                                    "reply-derived value is checked by `" +
                                    candidate.comparisonInstruction + "`";
                                if (operands.size() == 2)
                                    candidate.expectedValue = operands[
                                        matched == 0 ? 1 : 0];
                                candidate.decisionAddress = branch->address;
                                candidate.decisionAddressValid = true;
                                candidate.decisionTarget = branch->branchTarget;
                                candidate.decisionTargetValid =
                                    HasBranchTarget(*branch);
                                candidate.fallthroughAddress =
                                    authorizationFallthrough(
                                        summary.graph, branch->address,
                                        branch->branchTarget,
                                        candidate.fallthroughAddressValid,&poll);
                                candidate.decisionInstruction =
                                    branch->mnemonic + " " +
                                    branch->operands;
                                candidate.takenPathSummary =
                                    "reply-derived comparison takes the branch";
                                candidate.fallthroughPathSummary =
                                    "reply-derived comparison follows fallthrough";
                                candidate.evidence = source.dll + "!" +
                                    source.name + " writes cataloged " +
                                    candidate.outputRole +
                                    "; bounded direct-helper expression lineage reaches this comparison at depth " +
                                    std::to_string(trace.depth) +
                                    "; branch direction is classified only from downstream effects";
                                candidate.confidence = trace.depth <= 1
                                    ? 0.82f : 0.70f;
                                retainSynthetic(trace.summaryIndex,
                                                std::move(candidate));
                            }
                        }

                        if (instruction.isCall) {
                            const ApiCallObservation* call = nullptr;
                            for (const ApiCallObservation& candidate :
                                 summary.annotations.apiCalls)
                                { poll.tick(); if (candidate.callVAValid &&
                                    candidate.callVA == instruction.address) {
                                    call = &candidate;
                                    break;
                                } }
                            std::vector<size_t> taintedArguments;
                            std::vector<size_t> contentArguments;
                            std::vector<size_t> pointerArguments;
                            if (call) {
                                for (const ApiArgumentObservation& argument :
                                     call->arguments) { poll.tick(); 
                                    bool contentArgument = false;
                                    bool pointerArgument = false;
                                    for (const std::string& expression :
                                         authorizationArgumentExpressions(argument,&poll)) { poll.tick(); 
                                        if (argument.sourceIsAddress) {
                                            pointerArgument |=
                                                state.tainted.count(expression) != 0 ||
                                                state.pointers.count(expression) != 0 ||
                                                authorizationExpressionUsesTaintedAddress(
                                                    expression,
                                                    state.pointers,&poll);
                                        } else {
                                            contentArgument |=
                                                authorizationReplyContentExpression(
                                                    expression,
                                                    state.tainted,
                                                    state.pointers,&poll);
                                            pointerArgument |=
                                                state.pointers.count(expression) != 0;
                                        }
                                    }
                                    if (pointerArgument) {
                                        pointerArguments.push_back(argument.index);
                                        taintedArguments.push_back(argument.index);
                                    } else if (contentArgument) {
                                        contentArguments.push_back(argument.index);
                                        taintedArguments.push_back(
                                            argument.index);
                                    }
                                }
                            }
                            if (call && !taintedArguments.empty()) {
                                // A pointer-only argument proves only that the helper can
                                // address the reply buffer.  It does not prove that an
                                // arbitrary helper's return is derived from reply content.
                                // Exact comparison helpers are the narrow exception because
                                // their cataloged semantics consume the pointee bytes.
                                const bool exactEqualityComparator =
                                    authorizationEqualityHelper(
                                        *passInputs.bin, *call,&poll);
                                const bool callResultContentDerived =
                                    exactEqualityComparator &&
                                    (!contentArguments.empty() ||
                                     !pointerArguments.empty());
                                if (callResultContentDerived &&
                                    call->resultInfluencesDecision &&
                                    call->decisionVAValid)
                                    candidateForCall(trace.summaryIndex,
                                        *call, trace.depth + 1,
                                        trace.derivedResult);
                                size_t targetSummary = 0;
                                if (call->targetVAValid &&
                                    summaryForTarget(call->targetVA,
                                                     targetSummary)) {
                                    if (trace.depth >= kMaxHelperDepth) {
                                        traceComplete = false;
                                    } else {
                                        std::set<std::string> incomingContent;
                                        std::set<std::string> incomingPointers;
                                        for (size_t argumentIndex : contentArguments) { poll.tick(); 
                                            const auto values =
                                                authorizationIncomingParameterExpressions(
                                                    argumentIndex,
                                                    passInputs.decoder.arch == Arch::X64,&poll);
                                            incomingContent.insert(values.begin(),
                                                                   values.end());
                                        }
                                        for (size_t argumentIndex : pointerArguments) { poll.tick(); 
                                            const auto values =
                                                authorizationIncomingParameterExpressions(
                                                    argumentIndex,
                                                    passInputs.decoder.arch == Arch::X64,&poll);
                                            incomingPointers.insert(values.begin(),
                                                                    values.end());
                                        }
                                        enqueueTrace({
                                            targetSummary,
                                            authorizationSummaries[targetSummary]
                                                .address,
                                            true, trace.derivedResult,
                                            trace.depth + 1,
                                            std::move(incomingContent),
                                            std::move(incomingPointers)});
                                    }
                                }
                                if (callResultContentDerived &&
                                    call->returnUseKind ==
                                    ApiReturnUseKind::Returned)
                                    enqueueReturnedCallers(
                                        trace.summaryIndex,
                                        trace.depth + 1);
                            } else if (!HasBranchTarget(instruction) &&
                                       (authorizationReplyContentExpression(
                                            authorizationExpressionKey(
                                                instruction.operands,&poll),
                                            state.tainted,
                                            state.pointers,&poll) ||
                                        state.pointers.count(
                                            authorizationExpressionKey(
                                                instruction.operands,&poll)) != 0)) {
                                traceComplete = false;
                            }
                            authorizationApplyReplyLineageInstruction(
                                instruction, state.tainted,
                                state.pointers,&poll);
                            if (call && !taintedArguments.empty() &&
                                authorizationEqualityHelper(
                                    *passInputs.bin, *call,&poll) &&
                                (!contentArguments.empty() ||
                                 !pointerArguments.empty())) {
                                const std::vector<std::string> destinations =
                                    authorizationReturnDestinations(*call,&poll);
                                for (const std::string& destination : destinations) { poll.tick(); 
                                    state.pointers.erase(destination);
                                    state.tainted.insert(destination);
                                }
                            }
                            continue;
                        }
                        authorizationApplyReplyLineageInstruction(
                            instruction, state.tainted,
                            state.pointers,&poll);
                    }
                    for (size_t successor : block.succ)
                        { poll.tick(); if (successor < summary.graph.blocks.size())
                            enqueueBlock({successor, false,
                                              state.tainted,
                                              state.pointers}); }
                }
                if (!blocks.empty()) traceComplete = false;
            }
            if (!traceQueue.empty() || !returnedQueue.empty())
                traceComplete = false;
            updated.replyDecisionsComplete =
                updated.replyDecisionsComplete && traceComplete;
            if (!traceComplete &&
                updated.replyDecisionIncompleteReason.empty())
                updated.replyDecisionIncompleteReason =
                    "bounded four-helper reply lineage reached an indirect call, depth, state, or sink cap";
        }
    }
    poll.checkpoint();evidence->usage=work.finish(TriageRetainedStorage(*evidence,&poll));return evidence;
}
} // namespace ds::detail
