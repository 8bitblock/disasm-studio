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

std::shared_ptr<const TriageScalarEvidence> BuildTriageScalarEvidence(
    const TriageSourceOwner& runSource,std::shared_ptr<const TriageLineageIndex> index,
    IDisassembler& decoder,const std::function<bool()>& superseded,TriageReducerLimits budget) {
    if(!index) throw std::invalid_argument("missing scalar lineage index");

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

    auto evidence=std::make_shared<TriageScalarEvidence>();evidence->index=index;
    evidence->apiCallsComplete=local->apiCallsComplete;evidence->decisionsComplete=local->decisionsComplete;
    const size_t decisionBase=local->decisions.size();
    struct ScalarDecisionRecord {
        CrackmeTriageReturnDecisionInput decision;
        size_t sinkSummaryIndex = 0;
    };
    struct ScalarTraceResult {
        std::vector<ScalarDecisionRecord> decisions;
        bool complete = true;
        std::string incompleteReason;
    };
    auto traceScalarLineage = [&]
        (size_t sourceSummaryIndex,
         uint64_t sourceAddress,
         std::set<std::string> origins,
         const NetworkApiReturnContract* networkContract,
         std::string sourceEvidence) {
        constexpr size_t kMaxTraceStates = 64;
        constexpr size_t kMaxBlockStates = 64;
        constexpr size_t kMaxHelperDepth = 4;
        constexpr size_t kMaxAliases = 16;
        constexpr size_t kMaxHops = 32;
        constexpr size_t kMaxSinks = 4;
        ScalarTraceResult result;
        auto incomplete = [&](std::string reason) {
            result.complete = false;
            if (result.incompleteReason.empty())
                result.incompleteReason = std::move(reason);
        };
        auto instructionFor = [&](const AuthorizationFunctionSummary& summary,
                                 uint64_t address)
            -> const Instruction* {
            for (const BasicBlock& block : summary.graph.blocks)
                { poll.tick(); for (const Instruction& instruction : block.insns)
                    { poll.tick(); if (instruction.address == address) return &instruction; } }
            return nullptr;
        };
        auto makeHop = [&](ValueProvenanceHopKind kind,
                           size_t summaryIndex,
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
            if (summaryIndex < authorizationSummaries.size()) {
                const auto& summary =
                    authorizationSummaries[summaryIndex];
                hop.functionAddress = summary.address;
                hop.functionAddressValid = true;
                hop.functionName = summary.name;
            }
            hop.instruction = std::move(instruction);
            hop.fromExpression = std::move(from);
            hop.toExpression = std::move(to);
            hop.evidence = std::move(evidence);
            hop.confidence = confidence;
            return hop;
        };
        auto appendHop = [&](std::vector<ValueProvenanceHop>& hops,
                             ValueProvenanceHop hop) {
            if (hops.size() >= kMaxHops) {
                incomplete("scalar provenance hop cap retained the first 32 hops");
                return false;
            }
            hops.push_back(std::move(hop));
            return true;
        };
        auto trimAliases = [&](std::set<std::string>& aliases) {
            while (aliases.size() > kMaxAliases) { poll.tick(); 
                aliases.erase(std::prev(aliases.end()));
                incomplete("scalar provenance alias cap retained 16 expressions");
            }
        };
        auto callObservationAt = [&](const AuthorizationFunctionSummary& summary,
                                    uint64_t address)
            -> const ApiCallObservation* {
            for (const ApiCallObservation& call :
                 summary.annotations.apiCalls)
                { poll.tick(); if (call.callVAValid && call.callVA == address)
                    return &call; }
            return nullptr;
        };

        std::vector<ValueProvenanceHop> initialHops;
        const AuthorizationFunctionSummary* sourceSummary =
            sourceSummaryIndex < authorizationSummaries.size()
            ? &authorizationSummaries[sourceSummaryIndex] : nullptr;
        const Instruction* sourceInstruction = sourceSummary
            ? instructionFor(*sourceSummary, sourceAddress) : nullptr;
        appendHop(initialHops, makeHop(
            ValueProvenanceHopKind::Origin, sourceSummaryIndex,
            sourceAddress, true,
            sourceInstruction
                ? authorizationInstructionText(*sourceInstruction,&poll)
                : std::string(),
            {}, origins.empty() ? std::string() : *origins.begin(),
            std::move(sourceEvidence), 1.0f));

        struct TraceState {
            size_t summaryIndex = 0;
            uint64_t startAddress = 0;
            bool fromEntry = false;
            size_t depth = 0;
            std::set<std::string> tainted;
            std::vector<ValueProvenanceHop> hops;
        };
        struct ReturnedState {
            size_t summaryIndex = 0;
            size_t depth = 0;
            std::vector<ValueProvenanceHop> hops;
        };
        std::deque<TraceState> traces;
        std::deque<ReturnedState> returned;
        std::unordered_set<std::string> visitedTraces;
        std::unordered_set<std::string> visitedReturns;
        std::unordered_set<std::string> retainedSinks;
        size_t scheduledTraceStates = 0;
        size_t processedTraceStates = 0;
        auto enqueueTrace = [&](TraceState state) {
            if (scheduledTraceStates >= kMaxTraceStates) {
                incomplete("scalar provenance state cap retained 64 scheduled states");
                return false;
            }
            ++scheduledTraceStates;
            traces.push_back(std::move(state));
            return true;
        };
        auto enqueueReturned = [&](ReturnedState state) {
            if (scheduledTraceStates >= kMaxTraceStates) {
                incomplete("scalar provenance state cap retained 64 scheduled states");
                return false;
            }
            ++scheduledTraceStates;
            returned.push_back(std::move(state));
            return true;
        };
        enqueueTrace({sourceSummaryIndex, sourceAddress, false, 0,
                      std::move(origins), initialHops});

        auto dispositionAddress = [&](NetworkReturnDisposition disposition,
                                      uint64_t address,
                                      bool addressValid,
                                      CrackmeTriageReturnDecisionInput& decision) {
            if (!addressValid) return;
            if (disposition == NetworkReturnDisposition::Success) {
                decision.successAddress = address;
                decision.successAddressValid = true;
            } else if (disposition == NetworkReturnDisposition::Failure) {
                decision.failureAddress = address;
                decision.failureAddressValid = true;
            }
        };
        auto retainDecision = [&](size_t summaryIndex,
                                  CrackmeTriageReturnDecisionInput decision) {
            if (!decision.decisionAddressValid) return;
            const std::string key = std::to_string(summaryIndex) + ':' +
                std::to_string(decision.comparisonAddress) + ':' +
                std::to_string(decision.decisionAddress);
            if (retainedSinks.find(key) != retainedSinks.end()) return;
            if (result.decisions.size() >= kMaxSinks) {
                incomplete("scalar provenance sink cap retained the first four checks");
                return;
            }
            retainedSinks.insert(key);
            result.decisions.push_back(
                {std::move(decision), summaryIndex});
        };
        auto decisionFromComparison = [&]
            (size_t summaryIndex,
             const Instruction& comparison,
             const Instruction& branch,
             int matchedOperand,
             std::vector<ValueProvenanceHop> hops,
             size_t depth) {
            if (summaryIndex >= authorizationSummaries.size()) return;
            const auto& summary = authorizationSummaries[summaryIndex];
            const std::vector<std::string> operands =
                authorizationSplitOperands(comparison.operands,&poll);
            CrackmeTriageReturnDecisionInput decision;
            decision.comparisonAddress = comparison.address;
            decision.comparisonAddressValid = true;
            decision.comparisonInstruction =
                authorizationInstructionText(comparison,&poll);
            decision.comparisonSignature =
                codeSignatures.capture(*dis, comparison.address);
            decision.predicate = decision.comparisonInstruction;
            if (operands.size() == 2 && matchedOperand >= 0)
                decision.expectedValue = operands[
                    matchedOperand == 0 ? 1 : 0];
            decision.decisionAddress = branch.address;
            decision.decisionAddressValid = true;
            decision.decisionInstruction =
                authorizationInstructionText(branch,&poll);
            decision.decisionSignature =
                codeSignatures.capture(*dis, branch.address);
            decision.decisionTarget = branch.branchTarget;
            decision.decisionTargetValid = HasBranchTarget(branch);
            decision.fallthroughAddress = authorizationFallthrough(
                summary.graph, branch.address, branch.branchTarget,
                decision.fallthroughAddressValid,&poll);
            if (networkContract) {
                const StaticNetworkBranchOutcome outcomes =
                    authorizationClassifyNetworkBranch(
                        *networkContract, comparison.mnemonic,
                        decision.expectedValue, branch.mnemonic,
                        passInputs.decoder.arch == Arch::X64 ? 64u : 32u,
                        operands.size() == 2 &&
                            operands[0] == operands[1],
                        matchedOperand,
                        matchedOperand >= 0
                            ? authorizationOperandWidthBits(
                                comparison,
                                static_cast<size_t>(matchedOperand),&poll)
                            : 0,&poll);
                decision.takenDisposition = outcomes.taken;
                decision.fallthroughDisposition = outcomes.fallthrough;
            }
            dispositionAddress(decision.takenDisposition,
                               decision.decisionTarget,
                               decision.decisionTargetValid,
                               decision);
            dispositionAddress(decision.fallthroughDisposition,
                               decision.fallthroughAddress,
                               decision.fallthroughAddressValid,
                               decision);
            appendHop(hops, makeHop(
                ValueProvenanceHopKind::Compare, summaryIndex,
                comparison.address, true,
                decision.comparisonInstruction,
                matchedOperand >= 0 &&
                    static_cast<size_t>(matchedOperand) < operands.size()
                    ? operands[static_cast<size_t>(matchedOperand)]
                    : std::string(),
                decision.expectedValue,
                "comparison reads the tracked scalar provenance",
                depth <= 1 ? 0.90f : 0.78f));
            appendHop(hops, makeHop(
                ValueProvenanceHopKind::Branch, summaryIndex,
                branch.address, true, decision.decisionInstruction,
                decision.comparisonInstruction, {},
                "conditional branch consumes the comparison flags",
                depth <= 1 ? 0.90f : 0.78f));
            decision.hops = std::move(hops);
            decision.evidence =
                "bounded exact-expression lineage reaches this comparison at helper/caller depth " +
                std::to_string(depth);
            decision.confidence = depth <= 1 ? 0.90f : 0.76f;
            retainDecision(summaryIndex, std::move(decision));
        };
        auto decisionFromCall = [&]
            (size_t summaryIndex,
             const ApiCallObservation& call,
             const std::vector<size_t>& taintedArguments,
             std::vector<ValueProvenanceHop> hops,
             size_t depth) {
            if (!authorizationEqualityHelper(*passInputs.bin, call,&poll) ||
                !call.resultInfluencesDecision ||
                !call.decisionVAValid ||
                summaryIndex >= authorizationSummaries.size()) return;
            const auto& summary = authorizationSummaries[summaryIndex];
            CrackmeTriageReturnDecisionInput decision;
            decision.comparisonAddress = call.callVA;
            decision.comparisonAddressValid = call.callVAValid;
            decision.comparisonInstruction = "call " + call.resolvedName;
            if (call.callVAValid)
                decision.comparisonSignature =
                    codeSignatures.capture(*dis, call.callVA);
            decision.predicate = call.returnUseSummary;
            for (const ApiArgumentObservation& argument : call.arguments) { poll.tick(); 
                if (std::find(taintedArguments.begin(),
                              taintedArguments.end(), argument.index) !=
                    taintedArguments.end()) continue;
                if (!argument.stringLiteral.empty()) {
                    decision.expectedValue =
                        "\"" + argument.stringLiteral + "\"";
                    break;
                }
                if (decision.expectedValue.empty() &&
                    argument.immediateValid)
                    decision.expectedValue =
                        std::to_string(argument.immediate);
            }
            decision.decisionAddress = call.decisionVA;
            decision.decisionAddressValid = call.decisionVAValid;
            decision.decisionInstruction = call.decisionInstruction;
            decision.decisionSignature =
                codeSignatures.capture(*dis, call.decisionVA);
            decision.decisionTarget = call.decisionTarget;
            decision.decisionTargetValid = call.decisionTargetValid;
            decision.fallthroughAddress = authorizationFallthrough(
                summary.graph, call.decisionVA, call.decisionTarget,
                decision.fallthroughAddressValid,&poll);
            // The helper returns zero on equality, but when this is
            // tracing a network status scalar the relation between
            // equality and the API contract may still be unknown.
            appendHop(hops, makeHop(
                ValueProvenanceHopKind::Compare, summaryIndex,
                call.callVA, call.callVAValid,
                decision.comparisonInstruction, {},
                decision.expectedValue,
                "exact equality helper consumes the tracked value",
                depth <= 1 ? 0.84f : 0.72f));
            appendHop(hops, makeHop(
                ValueProvenanceHopKind::Branch, summaryIndex,
                call.decisionVA, true, call.decisionInstruction,
                call.returnUseInstruction, {},
                "conditional branch consumes the equality-helper result",
                depth <= 1 ? 0.84f : 0.72f));
            decision.hops = std::move(hops);
            decision.evidence =
                "tracked scalar reaches exact equality helper " +
                call.resolvedName;
            decision.confidence = depth <= 1 ? 0.84f : 0.72f;
            retainDecision(summaryIndex, std::move(decision));
        };

        while ((!traces.empty() || !returned.empty()) &&
               processedTraceStates < kMaxTraceStates && !superseded()) { poll.tick(); 
            while (!returned.empty() &&
                   processedTraceStates < kMaxTraceStates) { poll.tick(); 
                ReturnedState value = std::move(returned.front());
                returned.pop_front();
                ++processedTraceStates;
                const std::string returnKey =
                    std::to_string(value.summaryIndex) + ':' +
                    std::to_string(value.depth);
                if (!visitedReturns.insert(returnKey).second ||
                    value.summaryIndex >= authorizationSummaries.size())
                    continue;
                if (value.depth >= kMaxHelperDepth) {
                    incomplete("scalar provenance reached the four-helper/caller depth cap");
                    continue;
                }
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
                            targetSummary != value.summaryIndex)
                            continue;
                        std::vector<ValueProvenanceHop> hops =
                            value.hops;
                        appendHop(hops, makeHop(
                            ValueProvenanceHopKind::ReturnToCaller,
                            callerIndex, call.callVA,
                            call.callVAValid,
                            "call " + call.resolvedName, "rax", "rax",
                            "direct caller receives the tracked helper return",
                            0.82f));
                        enqueueTrace({callerIndex, call.callVA,
                            false, value.depth + 1, {"rax"},
                            std::move(hops)});
                    }
                }
            }
            if (traces.empty()) continue;
            TraceState trace = std::move(traces.front());
            traces.pop_front();
            ++processedTraceStates;
            if (trace.summaryIndex >= authorizationSummaries.size()) {
                incomplete("scalar provenance function summary was unavailable");
                continue;
            }
            trimAliases(trace.tainted);
            std::string traceKey =
                std::to_string(trace.summaryIndex) + ':' +
                std::to_string(trace.startAddress) + ':' +
                std::to_string(trace.depth);
            for (const std::string& alias : trace.tainted)
                { poll.tick(); traceKey += '|' + alias; }
            if (!visitedTraces.insert(std::move(traceKey)).second)
                continue;
            const auto& summary =
                authorizationSummaries[trace.summaryIndex];
            size_t firstBlock = summary.graph.blocks.size();
            for (size_t i = 0; i < summary.graph.blocks.size(); ++i) { poll.tick(); 
                const BasicBlock& block = summary.graph.blocks[i];
                if (trace.startAddress >= block.start &&
                    trace.startAddress < block.end) {
                    firstBlock = i;
                    break;
                }
            }
            if (firstBlock >= summary.graph.blocks.size()) {
                incomplete("scalar provenance start was outside the retained CFG");
                continue;
            }
            struct BlockState {
                size_t block = 0;
                bool first = false;
                bool flagsTainted = false;
                std::set<std::string> tainted;
                std::vector<ValueProvenanceHop> hops;
            };
            std::deque<BlockState> blocks;
            std::unordered_set<std::string> visitedBlocks;
            size_t scheduledBlockStates = 0;
            size_t blockStates = 0;
            auto enqueueBlock = [&](BlockState state) {
                if (scheduledBlockStates >= kMaxBlockStates) {
                    incomplete("scalar provenance block-state cap retained 64 scheduled states");
                    return false;
                }
                ++scheduledBlockStates;
                blocks.push_back(std::move(state));
                return true;
            };
            enqueueBlock({firstBlock, true, false,
                          trace.tainted, trace.hops});
            while (!blocks.empty() &&
                   blockStates++ < kMaxBlockStates) { poll.tick(); 
                BlockState state = std::move(blocks.front());
                blocks.pop_front();
                if (state.block >= summary.graph.blocks.size())
                    continue;
                trimAliases(state.tainted);
                std::string blockKey = std::to_string(state.block) +
                    (state.flagsTainted ? ":f" : ":n");
                for (const std::string& alias : state.tainted)
                    { poll.tick(); blockKey += '|' + alias; }
                if (!visitedBlocks.insert(std::move(blockKey)).second)
                    continue;
                const BasicBlock& block = summary.graph.blocks[state.block];
                for (size_t instructionIndex = 0;
                     instructionIndex < block.insns.size();
                     ++instructionIndex) { poll.tick(); 
                    const Instruction& instruction =
                        block.insns[instructionIndex];
                    if (state.first && !trace.fromEntry &&
                        instruction.address <= trace.startAddress)
                        continue;
                    const std::string mnemonic =
                        authorizationLower(instruction.mnemonic,&poll);
                    const std::vector<std::string> operands =
                        authorizationSplitOperands(instruction.operands,&poll);

                    if ((mnemonic == "cmp" || mnemonic == "test") &&
                        !state.tainted.empty()) {
                        int matched = -1;
                        bool trackedAddressOnly = false;
                        for (size_t operandIndex = 0;
                             operandIndex < operands.size();
                             ++operandIndex) { poll.tick(); 
                            const bool addressOnly =
                                authorizationExpressionUsesTaintedAddress(
                                    operands[operandIndex],
                                    state.tainted,&poll);
                            trackedAddressOnly |= addressOnly;
                            if (networkContract && addressOnly)
                                continue;
                            if (authorizationExpressionTainted(
                                    operands[operandIndex],
                                    state.tainted,&poll)) {
                                matched = static_cast<int>(operandIndex);
                                break;
                            }
                        }
                        if (trackedAddressOnly && networkContract)
                            incomplete(
                                "network return was used only as a pointee address; pointee contents do not inherit the API return contract");
                        state.flagsTainted = matched >= 0;
                        const Instruction* branch = matched >= 0
                            ? authorizationNearbyConditionalBranch(
                                block, instructionIndex,&poll)
                            : nullptr;
                        if (branch)
                            decisionFromComparison(
                                trace.summaryIndex, instruction,
                                *branch, matched, state.hops,
                                trace.depth);
                        continue;
                    }

                    if (state.flagsTainted &&
                        mnemonic.rfind("set", 0) == 0 &&
                        !operands.empty()) {
                        const std::string destination = operands[0];
                        if (networkContract) {
                            state.tainted.erase(destination);
                            state.flagsTainted = false;
                            incomplete(
                                "setcc transformed tracked status flags without preserving the original API contract");
                            continue;
                        }
                        state.tainted.insert(destination);
                        appendHop(state.hops, makeHop(
                            ValueProvenanceHopKind::Copy,
                            trace.summaryIndex,
                            instruction.address, true,
                            authorizationInstructionText(instruction,&poll),
                            "comparison flags", destination,
                            "setcc materializes a tracked comparison result",
                            0.72f));
                        trimAliases(state.tainted);
                        continue;
                    }

                    if (instruction.isRet) {
                        if (authorizationExpressionTainted(
                                "rax", state.tainted,&poll)) {
                            std::vector<ValueProvenanceHop> hops =
                                state.hops;
                            appendHop(hops, makeHop(
                                ValueProvenanceHopKind::ReturnFromHelper,
                                trace.summaryIndex,
                                instruction.address, true,
                                authorizationInstructionText(instruction,&poll),
                                "rax", "caller rax",
                                "function returns the tracked scalar",
                                0.82f));
                            enqueueReturned({trace.summaryIndex,
                                             trace.depth,
                                             std::move(hops)});
                        }
                        continue;
                    }

                    if (instruction.isCall) {
                        const ApiCallObservation* call =
                            callObservationAt(summary,
                                              instruction.address);
                        std::vector<size_t> taintedArguments;
                        if (call) {
                            for (const ApiArgumentObservation& argument :
                                 call->arguments) { poll.tick(); 
                                bool tainted = false;
                                bool addressOnly = false;
                                for (const std::string& expression :
                                     authorizationArgumentExpressions(argument,&poll)) { poll.tick(); 
                                    const bool usesTrackedAddress =
                                        authorizationExpressionUsesTaintedAddress(
                                            expression,
                                            state.tainted,&poll);
                                    addressOnly |= usesTrackedAddress;
                                    if (networkContract &&
                                        usesTrackedAddress)
                                        continue;
                                    tainted |=
                                        authorizationExpressionTainted(
                                            expression,
                                            state.tainted,&poll);
                                }
                                if (networkContract && addressOnly &&
                                    !tainted)
                                    incomplete(
                                        "network return reached a call argument only as a pointee address");
                                if (tainted)
                                    taintedArguments.push_back(
                                        argument.index);
                            }
                        }
                        if (call && !taintedArguments.empty()) {
                            std::vector<ValueProvenanceHop> callHops =
                                state.hops;
                            appendHop(callHops, makeHop(
                                ValueProvenanceHopKind::PassArgument,
                                trace.summaryIndex,
                                instruction.address, true,
                                authorizationInstructionText(instruction,&poll),
                                *state.tainted.begin(),
                                "arg" + std::to_string(
                                    taintedArguments.front() + 1),
                                "tracked scalar is passed to this direct call",
                                0.78f));
                            decisionFromCall(trace.summaryIndex,
                                             *call,
                                             taintedArguments,
                                             callHops,
                                             trace.depth);
                            size_t targetSummary = 0;
                            if (call->targetVAValid &&
                                summaryForTarget(call->targetVA,
                                                 targetSummary)) {
                                if (trace.depth >= kMaxHelperDepth) {
                                    incomplete("scalar provenance reached the four-helper depth cap");
                                } else {
                                    std::set<std::string> incoming;
                                    for (size_t argumentIndex :
                                         taintedArguments) { poll.tick(); 
                                        const auto expressions =
                                            authorizationIncomingParameterExpressions(
                                                argumentIndex,
                                                passInputs.decoder.arch == Arch::X64,&poll);
                                        incoming.insert(expressions.begin(),
                                                        expressions.end());
                                    }
                                    appendHop(callHops, makeHop(
                                        ValueProvenanceHopKind::EnterHelper,
                                        targetSummary,
                                        authorizationSummaries[targetSummary]
                                            .address,
                                        true, {}, {},
                                        incoming.empty()
                                            ? std::string()
                                            : *incoming.begin(),
                                        "direct helper receives the tracked argument",
                                        0.78f));
                                    enqueueTrace({targetSummary,
                                        authorizationSummaries[targetSummary]
                                            .address,
                                        true, trace.depth + 1,
                                        std::move(incoming),
                                        std::move(callHops)});
                                }
                            } else if (!authorizationEqualityHelper(
                                           *passInputs.bin, *call,&poll)) {
                                incomplete("tracked scalar reached an unresolved or indirect call");
                            }
                        } else if (!HasBranchTarget(instruction) &&
                                   authorizationExpressionTainted(
                                       authorizationExpressionKey(
                                           instruction.operands,&poll),
                                       state.tainted,&poll)) {
                            incomplete("tracked scalar reached an unresolved indirect call");
                        }
                        authorizationApplyLineageInstruction(
                            instruction, state.tainted,&poll);
                        state.flagsTainted = false;
                        continue;
                    }

                    const bool zeroingSelf =
                        (mnemonic == "xor" || mnemonic == "sub") &&
                        operands.size() == 2 &&
                        operands[0] == operands[1];
                    if (!networkContract && mnemonic == "lea" &&
                        operands.size() >= 2 &&
                        authorizationExpressionTainted(
                            operands[1], state.tainted,&poll)) {
                        // LEA materializes the address of persisted
                        // storage, not the value read from it. Keep
                        // the storage origin live for a later MOV/
                        // MOVZX load, but never taint the pointer.
                        state.tainted.erase(operands[0]);
                        state.flagsTainted = false;
                        continue;
                    }
                    if (networkContract && mnemonic == "mov" &&
                        operands.size() >= 2 &&
                        authorizationExpressionUsesTaintedAddress(
                            operands[1], state.tainted,&poll)) {
                        state.tainted.erase(operands[0]);
                        state.flagsTainted = false;
                        incomplete(
                            "network return was dereferenced; pointee contents do not inherit the API return contract");
                        continue;
                    }
                    if (networkContract && mnemonic == "mov" &&
                        operands.size() >= 2 &&
                        authorizationExpressionTainted(
                            operands[1], state.tainted,&poll)) {
                        const uint16_t contractWidth =
                            networkContract->returnKind ==
                                    NetworkReturnKind::SocketHandle ||
                                networkContract->returnKind ==
                                    NetworkReturnKind::InternetHandle ||
                                networkContract->returnKind ==
                                    NetworkReturnKind::Pointer
                            ? (passInputs.decoder.arch == Arch::X64 ? 64u : 32u)
                            : 32u;
                        uint16_t destinationWidth =
                            authorizationOperandWidthBits(
                                instruction, 0,&poll);
                        uint16_t sourceWidth =
                            authorizationOperandWidthBits(
                                instruction, 1,&poll);
                        if (!destinationWidth) destinationWidth = sourceWidth;
                        if (!sourceWidth) sourceWidth = destinationWidth;
                        if (!destinationWidth || !sourceWidth ||
                            destinationWidth < contractWidth ||
                            sourceWidth < contractWidth) {
                            state.tainted.erase(operands[0]);
                            state.flagsTainted = false;
                            incomplete(
                                "tracked network return was narrowed or copied at an unknown width");
                            continue;
                        }
                    }
                    if (networkContract && mnemonic == "xchg" &&
                        operands.size() == 2 &&
                        (authorizationExpressionUsesTaintedAddress(
                             operands[0], state.tainted,&poll) ||
                         authorizationExpressionUsesTaintedAddress(
                             operands[1], state.tainted,&poll))) {
                        state.tainted.clear();
                        state.flagsTainted = false;
                        incomplete(
                            "network return participated in an address-dependent exchange; scalar provenance was discarded");
                        continue;
                    }
                    if (networkContract && mnemonic == "xchg" &&
                        operands.size() == 2 &&
                        (authorizationExpressionTainted(
                             operands[0], state.tainted,&poll) ||
                         authorizationExpressionTainted(
                             operands[1], state.tainted,&poll))) {
                        const uint16_t contractWidth =
                            networkContract->returnKind ==
                                    NetworkReturnKind::SocketHandle ||
                                networkContract->returnKind ==
                                    NetworkReturnKind::InternetHandle ||
                                networkContract->returnKind ==
                                    NetworkReturnKind::Pointer
                            ? (passInputs.decoder.arch == Arch::X64 ? 64u : 32u)
                            : 32u;
                        uint16_t leftWidth =
                            authorizationOperandWidthBits(
                                instruction, 0,&poll);
                        uint16_t rightWidth =
                            authorizationOperandWidthBits(
                                instruction, 1,&poll);
                        if (!leftWidth) leftWidth = rightWidth;
                        if (!rightWidth) rightWidth = leftWidth;
                        if (!leftWidth || !rightWidth ||
                            leftWidth < contractWidth ||
                            rightWidth < contractWidth) {
                            state.tainted.erase(operands[0]);
                            state.tainted.erase(operands[1]);
                            state.flagsTainted = false;
                            incomplete(
                                "tracked network return reached a narrowed or unknown-width exchange");
                            continue;
                        }
                    }
                    const bool valueTransform =
                        (networkContract &&
                         (mnemonic == "movzx" ||
                          mnemonic == "movsx" ||
                          mnemonic == "movsxd")) ||
                        mnemonic == "add" ||
                        mnemonic == "adc" || mnemonic == "sub" ||
                        mnemonic == "sbb" || mnemonic == "and" ||
                        mnemonic == "or" || mnemonic == "xor" ||
                        mnemonic == "imul" || mnemonic == "mul" ||
                        mnemonic == "idiv" || mnemonic == "div" ||
                        mnemonic == "shl" || mnemonic == "sal" ||
                        mnemonic == "shr" || mnemonic == "sar" ||
                        mnemonic == "rol" || mnemonic == "ror" ||
                        mnemonic == "inc" || mnemonic == "dec" ||
                        mnemonic == "neg" || mnemonic == "not" ||
                        mnemonic == "bswap" ||
                        (networkContract && mnemonic == "lea");
                    bool transformsTrackedValue = false;
                    if (valueTransform && !zeroingSelf) {
                        for (const std::string& operand : operands)
                            { poll.tick(); transformsTrackedValue |=
                                authorizationExpressionTainted(
                                    operand, state.tainted,&poll); }
                    }
                    if (transformsTrackedValue) {
                        if (!operands.empty())
                            state.tainted.erase(operands[0]);
                        state.flagsTainted = false;
                        incomplete(
                            "tracked scalar was transformed before a contract-safe comparison");
                        continue;
                    }

                    const bool modeledInstruction =
                        mnemonic == "mov" || mnemonic == "lea" ||
                        mnemonic == "xchg" || mnemonic == "push" ||
                        mnemonic == "pop" || mnemonic == "nop" ||
                        mnemonic == "endbr32" ||
                        mnemonic == "endbr64" ||
                        (!networkContract &&
                         (mnemonic == "movzx" ||
                          mnemonic == "movsx" ||
                          mnemonic == "movsxd")) ||
                        zeroingSelf;
                    if (!modeledInstruction) {
                        bool touchesTrackedValue = false;
                        for (const std::string& operand : operands)
                            { poll.tick(); touchesTrackedValue |=
                                authorizationExpressionTainted(
                                    operand, state.tainted,&poll); }
                        if (touchesTrackedValue) {
                            bool erasedDestination = false;
                            for (size_t operandIndex = 0;
                                 operandIndex <
                                     instruction.typedOperands.size();
                                 ++operandIndex) { poll.tick(); 
                                const TypedOperand& typed =
                                    instruction.typedOperands[
                                        operandIndex];
                                if (!OperandWrites(typed.access))
                                    continue;
                                std::string destination;
                                if (typed.kind == OperandKind::Register)
                                    destination =
                                        authorizationExpressionKey(
                                            typed.registerName,&poll);
                                else if (operandIndex < operands.size())
                                    destination = operands[operandIndex];
                                if (!destination.empty()) {
                                    state.tainted.erase(destination);
                                    erasedDestination = true;
                                }
                            }
                            if (!erasedDestination &&
                                !operands.empty() &&
                                (mnemonic.rfind("cmov", 0) == 0 ||
                                 mnemonic.rfind("set", 0) == 0))
                                state.tainted.erase(operands[0]);
                            state.flagsTainted = false;
                            incomplete(
                                "tracked scalar reached an unsupported read/write transformation");
                            continue;
                        }
                    }

                    bool copied = false;
                    if ((mnemonic == "mov" || mnemonic == "lea" ||
                         (!networkContract &&
                          (mnemonic == "movzx" ||
                           mnemonic == "movsx" ||
                           mnemonic == "movsxd"))) &&
                        operands.size() >= 2 &&
                        authorizationExpressionTainted(
                            operands[1], state.tainted,&poll)) {
                        ValueProvenanceHopKind kind =
                            ValueProvenanceHopKind::Copy;
                        if (operands[0].find('[') != std::string::npos)
                            kind = ValueProvenanceHopKind::Store;
                        else if (operands[1].find('[') !=
                                 std::string::npos)
                            kind = ValueProvenanceHopKind::Reload;
                        appendHop(state.hops, makeHop(
                            kind, trace.summaryIndex,
                            instruction.address, true,
                            authorizationInstructionText(instruction,&poll),
                            operands[1], operands[0],
                            "simple exact-expression transfer",
                            0.88f));
                        copied = true;
                    }
                    authorizationApplyLineageInstruction(
                        instruction, state.tainted,&poll);
                    if (copied) trimAliases(state.tainted);
                    if (mnemonic == "add" || mnemonic == "sub" ||
                        mnemonic == "and" || mnemonic == "or" ||
                        mnemonic == "xor")
                        state.flagsTainted = false;
                }
                for (size_t successor : block.succ) { poll.tick(); 
                    if (successor < summary.graph.blocks.size())
                        enqueueBlock({successor, false,
                            state.flagsTainted, state.tainted,
                            state.hops});
                }
            }
            if (!blocks.empty())
                incomplete("scalar provenance reached the 64-block-state cap");
        }
        if (!traces.empty() || !returned.empty())
            incomplete("scalar provenance reached the 64-state cap");
        if (superseded()) incomplete("scalar provenance was cancelled");
        std::stable_sort(result.decisions.begin(),
            result.decisions.end(), [&](const auto& left,
                                       const auto& right) {
                if (left.decision.confidence !=
                    right.decision.confidence)
                    return left.decision.confidence >
                           right.decision.confidence;
                if (left.decision.comparisonAddress !=
                    right.decision.comparisonAddress)
                    return left.decision.comparisonAddress <
                           right.decision.comparisonAddress;
                return left.decision.decisionAddress <
                       right.decision.decisionAddress;
            });
        return result;
    };

    size_t networkStatusSources = 0;
    constexpr size_t kMaxNetworkStatusSources = 64;
    for (size_t sourceIndex=0;sourceIndex<local->apiCalls.size();++sourceIndex) { poll.tick(); 
        const CrackmeTriageApiCallInput& source=local->apiCalls[sourceIndex];
        const auto network = LookupNetworkApi(source.dll,
                                              source.name);
        const auto contract = LookupNetworkApiReturnContract(
            source.dll, source.name);
        if (!network || !contract || !source.callsiteValid ||
            !source.functionAddressValid) continue;
        evidence->calls.push_back({{local,sourceIndex}});
        auto& updated=evidence->calls.back();
        updated.returnLineageAnalysisAttempted = true;
        if (networkStatusSources++ >= kMaxNetworkStatusSources) {
            updated.returnLineageComplete = false;
            updated.returnLineageIncompleteReason =
                "network status provenance cap retained the first 64 callsites";
            evidence->apiCallsComplete = false;
            continue;
        }
        const auto summary = summaryByFunction.find(
            source.functionAddress);
        if (summary == summaryByFunction.end()) {
            updated.returnLineageComplete = false;
            updated.returnLineageIncompleteReason =
                "network API owner was outside the retained authorization candidates";
            continue;
        }
        ScalarTraceResult traced = traceScalarLineage(
            summary->second, source.callsite, {"rax"}, &*contract,
            source.dll + "!" + source.name +
                " immediate ABI return register");
        updated.returnLineageComplete = traced.complete;
        updated.returnLineageIncompleteReason =
            traced.incompleteReason;
        for (ScalarDecisionRecord& decision : traced.decisions)
            { poll.tick(); updated.returnDecisions.push_back(
                std::move(decision.decision)); }
    }

    // State API output values are authorization candidates only
    // when their exact expression reaches a comparison/branch.
    // RunAuthorizationAnalysis later enforces startup reachability
    // and classifies allow/deny solely from downstream effects.
    for (size_t operationIndex = 0;
         operationIndex < local->stateOperations.size();
         ++operationIndex) { poll.tick(); 
        const PersistentStateOperationInput& operation =
            local->stateOperations[operationIndex];
        if ((operation.access != PersistentStateAccess::Read &&
             operation.access != PersistentStateAccess::Open) ||
            operation.outputExpression.empty() ||
            !operation.location.addressValid ||
            !operation.location.functionAddressValid)
            continue;
        const auto summary = summaryByFunction.find(
            operation.location.functionAddress);
        if (summary == summaryByFunction.end()) {
            evidence->decisionsComplete = false;
            continue;
        }
        ScalarTraceResult traced = traceScalarLineage(
            summary->second, operation.location.address,
            {authorizationExpressionKey(operation.outputExpression,&poll)},
            nullptr,
            operation.apiDll + "!" + operation.apiName +
                " persisted output expression");
        for (ScalarDecisionRecord& terminal : traced.decisions) { poll.tick(); 
            if (terminal.sinkSummaryIndex >=
                authorizationSummaries.size()) continue;
            if ((decisionBase+evidence->decisions.size()) >=
                local->limits.authorization.maxDecisions) {
                evidence->decisionsComplete = false;
                break;
            }
            const auto& sink = authorizationSummaries[
                terminal.sinkSummaryIndex];
            AuthorizationPathPairScan paths =
                scanAuthorizationPathPair(
                    *passInputs.bin, sink.graph,
                    terminal.decision.decisionAddress,
                    terminal.decision.decisionAddressValid,
                    terminal.decision.decisionTarget,
                    terminal.decision.decisionTargetValid,
                    terminal.decision.fallthroughAddress,
                    terminal.decision.fallthroughAddressValid,
                    sink.address, sink.name, namesByVA, stringsByVA,
                    index->writes(sink.address),64,&poll);
            AuthorizationDecisionInput decision;
            decision.location = authorizationLocation(
                *passInputs.bin, terminal.decision.decisionAddress, true,
                sink.address, true, sink.name,&poll);
            decision.comparison =
                terminal.decision.comparisonInstruction;
            decision.takenPath = std::move(paths.taken.path);
            decision.fallthroughPath =
                std::move(paths.fallthrough.path);
            decision.stateReadOperationIndex = operationIndex;
            decision.stateReadOperationIndexValid = true;
            decision.gateSource =
                AuthorizationGateSource::PersistentOutput;
            decision.originExpression = operation.outputExpression;
            decision.expectedValue =
                terminal.decision.expectedValue;
            decision.entitlementKind = authorizationEntitlementKind({
                operation.identity.canonicalKey,
                operation.identity.canonicalValue,
                operation.identity.display,
                decision.expectedValue},&poll);
            if (decision.entitlementKind !=
                AuthorizationEntitlementKind::Unknown)
                decision.entitlementLabel =
                    AuthorizationEntitlementKindText(
                        decision.entitlementKind);
            decision.provenance =
                std::move(terminal.decision.hops);
            decision.provenanceComplete = traced.complete;
            decision.provenanceIncompleteReason =
                traced.incompleteReason;
            decision.evidence = operation.apiDll + "!" +
                operation.apiName + " output " +
                operation.outputExpression +
                " reaches a bounded comparison/branch";
            if (decision.entitlementKind !=
                AuthorizationEntitlementKind::Unknown)
                decision.evidence += "; exact token/compared value labels this as " +
                    decision.entitlementLabel;
            evidence->decisions.push_back(
                std::move(decision));
        }
    }
    poll.checkpoint();evidence->usage=work.finish(TriageRetainedStorage(*evidence,&poll));return evidence;
}
} // namespace ds::detail
