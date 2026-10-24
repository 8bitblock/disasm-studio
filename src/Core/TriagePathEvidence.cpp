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

#include "TriagePathEvidence.h"
namespace ds::detail {


void authorizationMarkPathIncomplete(AuthorizationPathInput& path,
                                            std::string_view reason,TriageFactPoll* poll) {
    path.complete = false;
    if (reason.empty()) return;
    if (!path.incompleteReason.empty()) {
        if (path.incompleteReason.find(reason) == std::string::npos) {
            path.incompleteReason += "; ";
            path.incompleteReason.append(reason);
        }
    } else {
        path.incompleteReason.assign(reason);
    }
}

bool authorizationApplicationContinuationContract(
    std::string_view qualifiedName,TriageFactPoll* poll) {
    const size_t bang = qualifiedName.rfind('!');
    if (bang == std::string_view::npos || bang == 0 ||
        bang + 1 >= qualifiedName.size()) return false;
    const std::string dll = NormalizeValidationDll(qualifiedName.substr(0, bang));
    const std::string name = NormalizeValidationApiName(
        qualifiedName.substr(bang + 1));
    if (dll != "user32") return false;
    static constexpr std::string_view kExactUser32Continuations[] = {
        "getmessagea", "getmessagew",
        "dispatchmessagea", "dispatchmessagew",
        "createwindowexa", "createwindowexw",
        "dialogboxparama", "dialogboxparamw",
        "showwindow",
    };
    return std::find(std::begin(kExactUser32Continuations),
                     std::end(kExactUser32Continuations), name) !=
           std::end(kExactUser32Continuations);
}

AuthorizationPathScan scanAuthorizationPath(
    const BinaryFile& binary,
    const ControlFlowGraph& graph,
    uint64_t startAddress,
    bool startValid,
    uint64_t functionAddress,
    const std::string& functionName,
    const std::unordered_map<uint64_t, std::string>& namesByVA,
    const std::unordered_map<uint64_t, std::string>& stringsByVA,
    const std::unordered_set<uint64_t>& stateWriteCallsites,
    size_t maxBlocks,
    const std::unordered_set<size_t>* excludedBlocks,TriageFactPoll* poll) {
    AuthorizationPathScan result;
    result.path.entry = authorizationLocation(binary, startAddress, startValid,
                                              functionAddress, true, functionName,poll);
    if (!startValid) {
        result.path.complete = false;
        result.path.incompleteReason = "branch successor address was unavailable";
        return result;
    }
    const BasicBlock* first = authorizationBlockForAddress(graph, startAddress,poll);
    if (!first) {
        result.path.complete = false;
        result.path.incompleteReason = "branch successor was outside the retained CFG";
        return result;
    }
    const size_t firstIndex = static_cast<size_t>(first - graph.blocks.data());
    if (excludedBlocks && excludedBlocks->count(firstIndex)) return result;
    std::deque<size_t> queue{firstIndex};
    std::unordered_set<size_t> visited;
    std::unordered_set<std::string> evidenceKeys;
    auto addEvidence = [&](AuthorizationEvidenceKind kind,
                           const Instruction& instruction,
                           std::string text, float strength = 0.0f) {
        const std::string key = std::to_string(static_cast<unsigned>(kind)) + ':' +
                                std::to_string(instruction.address);
        if (!evidenceKeys.insert(key).second) return;
        if (result.path.evidence.size() >= 64) {
            authorizationMarkPathIncomplete(
                result.path, "64-effect outcome budget reached",poll);
            return;
        }
        AuthorizationEvidence evidence;
        evidence.kind = kind;
        evidence.location = authorizationLocation(binary, instruction.address, true,
                                                   functionAddress, true, functionName,poll);
        evidence.text = std::move(text);
        evidence.strength = strength;
        result.path.evidence.push_back(std::move(evidence));
    };
    bool successIndicatorFound = false;
    auto inspectLiteral = [&](uint64_t ref, const Instruction& instruction) {
        const auto found = stringsByVA.find(ref);
        if (found == stringsByVA.end()) return;
        const std::string lower = authorizationLower(found->second,poll);
        static constexpr std::string_view failureWords[] = {
            "invalid", "denied", "failed", "failure", "rejected", "expired",
            "wrong", "unauthorized", "not valid"
        };
        static constexpr std::string_view successWords[] = {
            "access granted", "welcome", "activated", "valid license", "success",
            "accepted", "authorized"
        };
        for (std::string_view word : failureWords) { if(poll) poll->tick(); 
            if (lower.find(word) == std::string::npos) continue;
            addEvidence(AuthorizationEvidenceKind::FailureIndicator, instruction,
                        "references failure text: " + found->second, 0.65f);
            break;
        }
        for (std::string_view word : successWords) { if(poll) poll->tick(); 
            if (lower.find(word) == std::string::npos) continue;
            successIndicatorFound = true;
            addEvidence(AuthorizationEvidenceKind::SuccessIndicator, instruction,
                        "references success text: " + found->second, 0.65f);
            break;
        }
    };
    std::vector<std::pair<const Instruction*, std::string>> pendingContinuations;
    pendingContinuations.reserve(8);

    while (!queue.empty()) { if(poll) poll->tick(); 
        const size_t blockIndex = queue.front();
        queue.pop_front();
        if (excludedBlocks && excludedBlocks->count(blockIndex)) continue;
        if (blockIndex >= graph.blocks.size() || !visited.insert(blockIndex).second) continue;
        if (visited.size() > maxBlocks) {
            authorizationMarkPathIncomplete(
                result.path, "64-block outcome budget reached",poll);
            break;
        }
        const BasicBlock& block = graph.blocks[blockIndex];
        result.blockStarts.insert(block.start);
        for (size_t instructionIndex = 0; instructionIndex < block.insns.size();
             ++instructionIndex) { if(poll) poll->tick(); 
            const Instruction& instruction = block.insns[instructionIndex];
            if (stateWriteCallsites.count(instruction.address))
                addEvidence(AuthorizationEvidenceKind::PersistentStateWrite, instruction,
                            "executes a cataloged durable-state write; written value and authorization direction are unproven");
            if (instruction.isCall && HasBranchTarget(instruction)) {
                const auto named = namesByVA.find(instruction.branchTarget);
                if (named != namesByVA.end()) {
                    if (IsKnownNoreturnApi(named->second))
                        addEvidence(AuthorizationEvidenceKind::ProcessTermination,
                                    instruction,
                                    "calls known non-returning terminator " + named->second,
                                    0.95f);
                    if (authorizationApplicationContinuationContract(named->second,poll)) {
                        if (pendingContinuations.size() < 65)
                            pendingContinuations.emplace_back(&instruction,
                                                              named->second);
                        else
                            authorizationMarkPathIncomplete(
                                result.path,
                                "64-effect outcome budget reached",poll);
                    }
                }
            }
            uint64_t ref = 0;
            if (TryGetInstrDataRef(instruction, ref) || TryGetInstrImmRef(instruction, ref))
                inspectLiteral(ref, instruction);
            if (!instruction.isRet || instructionIndex == 0) continue;
            const Instruction& previous = block.insns[instructionIndex - 1];
            if (authorizationReturnsInteger(previous, 0,poll))
                addEvidence(AuthorizationEvidenceKind::Unknown, previous,
                            "returns integer zero; authorization direction is unknown without a proven caller contract");
            else if (authorizationReturnsInteger(previous, 1,poll))
                addEvidence(AuthorizationEvidenceKind::Unknown, previous,
                            "returns integer one; authorization direction is unknown without a proven caller contract");
        }
        for (size_t successor : block.succ)
            { if(poll) poll->tick(); if (successor < graph.blocks.size() &&
                (!excludedBlocks || !excludedBlocks->count(successor)) &&
                !visited.count(successor))
                queue.push_back(successor); }
    }
    // UI-loop APIs are not intrinsically an allow effect: a denial dialog uses
    // the same APIs. Promote only an exact qualified User32 contract when this
    // same edge-exclusive path independently references explicit success text.
    if (successIndicatorFound) {
        for (const auto& [instruction, name] : pendingContinuations) { if(poll) poll->tick(); 
            addEvidence(AuthorizationEvidenceKind::ApplicationContinuation,
                        *instruction,
                        "continues into application/UI initialization via " + name +
                            "; corroborated by explicit success text on this path",
                        0.85f);
        }
    }
    return result;
}



AuthorizationReachability authorizationReachableBlocks(
    const ControlFlowGraph& graph,
    uint64_t startAddress,
    bool startValid,
    size_t forbiddenBlock,
    size_t maxBlocks,TriageFactPoll* poll) {
    AuthorizationReachability result;
    if (!startValid) return result;
    const BasicBlock* first = authorizationBlockForAddress(graph, startAddress,poll);
    if (!first) return result;
    std::deque<size_t> queue{
        static_cast<size_t>(first - graph.blocks.data())};
    while (!queue.empty()) { if(poll) poll->tick(); 
        const size_t block = queue.front();
        queue.pop_front();
        if (block >= graph.blocks.size() || block == forbiddenBlock ||
            result.blocks.count(block)) continue;
        if (result.blocks.size() >= maxBlocks) {
            result.complete = false;
            break;
        }
        result.blocks.insert(block);
        for (size_t successor : graph.blocks[block].succ)
            { if(poll) poll->tick(); if (successor < graph.blocks.size() && successor != forbiddenBlock &&
                !result.blocks.count(successor))
                queue.push_back(successor); }
    }
    if (!queue.empty()) result.complete = false;
    return result;
}



AuthorizationPathPairScan scanAuthorizationPathPair(
    const BinaryFile& binary,
    const ControlFlowGraph& graph,
    uint64_t decisionAddress,
    bool decisionValid,
    uint64_t takenAddress,
    bool takenValid,
    uint64_t fallthroughAddress,
    bool fallthroughValid,
    uint64_t functionAddress,
    const std::string& functionName,
    const std::unordered_map<uint64_t, std::string>& namesByVA,
    const std::unordered_map<uint64_t, std::string>& stringsByVA,
    const std::unordered_set<uint64_t>& stateWriteCallsites,
    size_t maxBlocks,TriageFactPoll* poll) {
    const BasicBlock* decisionBlock = decisionValid
        ? authorizationBlockForAddress(graph, decisionAddress,poll) : nullptr;
    const size_t forbidden = decisionBlock
        ? static_cast<size_t>(decisionBlock - graph.blocks.data())
        : graph.blocks.size();
    const AuthorizationReachability takenReach = authorizationReachableBlocks(
        graph, takenAddress, takenValid, forbidden, maxBlocks,poll);
    const AuthorizationReachability fallthroughReach =
        authorizationReachableBlocks(graph, fallthroughAddress,
                                     fallthroughValid, forbidden, maxBlocks,poll);

    std::unordered_set<size_t> excluded;
    excluded.reserve((std::min)(takenReach.blocks.size(),
                                fallthroughReach.blocks.size()) + 1);
    for (size_t block : takenReach.blocks)
        { if(poll) poll->tick(); if (fallthroughReach.blocks.count(block)) excluded.insert(block); }
    if (decisionBlock) excluded.insert(forbidden);

    AuthorizationPathPairScan result;
    result.taken = scanAuthorizationPath(
        binary, graph, takenAddress, takenValid, functionAddress, functionName,
        namesByVA, stringsByVA, stateWriteCallsites, maxBlocks, &excluded,poll);
    result.fallthrough = scanAuthorizationPath(
        binary, graph, fallthroughAddress, fallthroughValid, functionAddress,
        functionName, namesByVA, stringsByVA, stateWriteCallsites, maxBlocks,
        &excluded,poll);
    if (!takenReach.complete || !fallthroughReach.complete) {
        authorizationMarkPathIncomplete(
            result.taken.path,
            "edge-exclusive reachability exceeded the 64-block outcome budget",poll);
        authorizationMarkPathIncomplete(
            result.fallthrough.path,
            "edge-exclusive reachability exceeded the 64-block outcome budget",poll);
    }
    return result;
}

} // namespace ds::detail
