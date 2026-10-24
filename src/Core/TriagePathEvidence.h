#pragma once
#include "TriageFunctionEvidence.h"
#include "NetworkApiCatalog.h"
#include <set>
#include <string_view>
#include "TriageInstructionFacts.h"

namespace ds::detail {
struct AuthorizationPathScan {
    AuthorizationPathInput path;
    std::unordered_set<uint64_t> blockStarts;
};

struct AuthorizationReachability {
    std::unordered_set<size_t> blocks;
    bool complete = true;
};

struct AuthorizationPathPairScan {
    AuthorizationPathScan taken;
    AuthorizationPathScan fallthrough;
};

void authorizationMarkPathIncomplete(AuthorizationPathInput& path,
                                            std::string_view reason,TriageFactPoll* poll=nullptr);

bool authorizationApplicationContinuationContract(
    std::string_view qualifiedName,TriageFactPoll* poll=nullptr);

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
    size_t maxBlocks = 64,
    const std::unordered_set<size_t>* excludedBlocks = nullptr,TriageFactPoll* poll=nullptr);

AuthorizationReachability authorizationReachableBlocks(
    const ControlFlowGraph& graph,
    uint64_t startAddress,
    bool startValid,
    size_t forbiddenBlock,
    size_t maxBlocks,TriageFactPoll* poll=nullptr);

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
    size_t maxBlocks = 64,TriageFactPoll* poll=nullptr);
} // namespace ds::detail
