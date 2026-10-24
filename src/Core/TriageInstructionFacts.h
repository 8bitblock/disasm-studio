#pragma once
#include "TriageFunctionEvidence.h"
#include "NetworkApiCatalog.h"
#include <set>
#include <string_view>

namespace ds::detail {
struct AuthorizationIntegerLiteral {
    uint64_t bits = 0;
};

struct AuthorizationBooleanBranchDestinations {
    uint64_t trueDestination = 0;
    bool trueDestinationValid = false;
    uint64_t falseDestination = 0;
    bool falseDestinationValid = false;
    uint8_t comparedWidthBits = 0;
    bool complete = false;
    std::string evidence;
};

struct StaticNetworkBranchOutcome {
    NetworkReturnDisposition taken = NetworkReturnDisposition::Indeterminate;
    NetworkReturnDisposition fallthrough =
        NetworkReturnDisposition::Indeterminate;
};

std::string authorizationLower(std::string value,TriageFactPoll* poll=nullptr);

std::string authorizationExpressionKey(std::string value,TriageFactPoll* poll=nullptr);

std::vector<std::string> authorizationSplitOperands(std::string_view text,TriageFactPoll* poll=nullptr);

std::string authorizationRawOperand(std::string_view text, size_t wanted,TriageFactPoll* poll=nullptr);

uint16_t authorizationRegisterWidthBits(std::string value,TriageFactPoll* poll=nullptr);

uint16_t authorizationOperandWidthBits(const Instruction& instruction,
                                              size_t operandIndex,TriageFactPoll* poll=nullptr);

std::string authorizationOutputStorageExpression(
    const ApiArgumentObservation* argument,TriageFactPoll* poll=nullptr);

bool authorizationTokenContains(std::string_view expression,
                                       std::string_view token,TriageFactPoll* poll=nullptr);

bool authorizationExpressionTainted(
    std::string_view expression,
    const std::set<std::string>& tainted,TriageFactPoll* poll=nullptr);

bool authorizationExpressionUsesTaintedAddress(
    std::string_view expression,
    const std::set<std::string>& tainted,TriageFactPoll* poll=nullptr);

bool authorizationConditionalBranch(const Instruction& instruction,TriageFactPoll* poll=nullptr);

void authorizationApplyLineageInstruction(
    const Instruction& instruction,
    std::set<std::string>& tainted,TriageFactPoll* poll=nullptr);

bool authorizationReplyContentExpression(
    std::string_view expression,
    const std::set<std::string>& content,
    const std::set<std::string>& pointers,TriageFactPoll* poll=nullptr);

void authorizationApplyReplyLineageInstruction(
    const Instruction& instruction,
    std::set<std::string>& content,
    std::set<std::string>& pointers,TriageFactPoll* poll=nullptr);

std::vector<std::string> authorizationReturnDestinations(
    const ApiCallObservation& observation,TriageFactPoll* poll=nullptr);

bool authorizationExpressionsShareLineage(
    const ControlFlowGraph& graph,
    uint64_t fromAddress,
    std::string fromExpression,
    uint64_t toAddress,
    std::string toExpression,
    size_t maxStates = 64,TriageFactPoll* poll=nullptr);

PersistentStateAccess authorizationCustomPersistenceHint(
    std::string name,TriageFactPoll* poll=nullptr);

std::vector<std::string> authorizationArgumentExpressions(
    const ApiArgumentObservation& argument,TriageFactPoll* poll=nullptr);

std::vector<std::string> authorizationIncomingParameterExpressions(
    size_t argumentIndex, bool x64,TriageFactPoll* poll=nullptr);

const Instruction* authorizationNearbyConditionalBranch(
    const BasicBlock& block, size_t comparisonIndex,TriageFactPoll* poll=nullptr);

bool authorizationReturnsInteger(const Instruction& instruction,
                                        uint64_t expected,TriageFactPoll* poll=nullptr);

AuthorizationLocation authorizationLocation(const BinaryFile& binary,
                                                    uint64_t address,
                                                    bool addressValid,
                                                    uint64_t functionAddress,
                                                    bool functionAddressValid,
                                                    const std::string& functionName,TriageFactPoll* poll=nullptr);

const BasicBlock* authorizationBlockForAddress(const ControlFlowGraph& graph,
                                                       uint64_t address,TriageFactPoll* poll=nullptr);

uint64_t authorizationFallthrough(const ControlFlowGraph& graph,
                                         uint64_t decisionAddress,
                                         uint64_t branchTarget,
                                         bool& valid,TriageFactPoll* poll=nullptr);

std::string authorizationInstructionText(const Instruction& instruction,TriageFactPoll* poll=nullptr);

bool authorizationParseInteger(std::string value,
                                      AuthorizationIntegerLiteral& result,TriageFactPoll* poll=nullptr);

bool authorizationEqualityHelper(const BinaryFile& binary,
                                        const ApiCallObservation& call,TriageFactPoll* poll=nullptr);

AuthorizationEntitlementKind authorizationEntitlementKind(
    std::initializer_list<std::string_view> values,TriageFactPoll* poll=nullptr);

const Instruction* authorizationInstructionAt(
    const ControlFlowGraph& graph, uint64_t address,TriageFactPoll* poll=nullptr);

AuthorizationBooleanBranchDestinations
authorizationBooleanDestinations(
    const ControlFlowGraph& graph,
    const ApiCallObservation& call,
    AuthorizationTrailBooleanContract contract,TriageFactPoll* poll=nullptr);

bool authorizationPredicateSideEffectLight(
    const ControlFlowGraph& graph, const FuncAnnotations& annotations,TriageFactPoll* poll=nullptr);

bool authorizationIsHexToken32(std::string_view value,TriageFactPoll* poll=nullptr);

NetworkReturnDisposition authorizationFailureDisposition(
    const NetworkApiReturnContract& contract,TriageFactPoll* poll=nullptr);

StaticNetworkBranchOutcome authorizationClassifyNetworkBranch(
    const NetworkApiReturnContract& contract,
    std::string comparisonMnemonic,
    std::string expectedExpression,
    std::string branchMnemonic,
    uint8_t pointerWidthBits,
    bool selfTest,
    int matchedOperand,
    uint16_t comparedWidthBits,TriageFactPoll* poll=nullptr);
} // namespace ds::detail
