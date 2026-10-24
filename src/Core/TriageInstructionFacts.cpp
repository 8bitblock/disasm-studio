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

#include "TriageInstructionFacts.h"
namespace ds::detail {
std::string authorizationLower(std::string value,TriageFactPoll* poll) {
    for (char& c : value)
        { if(poll) poll->tick(); c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); }
    return value;
}

std::string authorizationExpressionKey(std::string value,TriageFactPoll* poll) {
    value = authorizationLower(std::move(value),poll);
    static constexpr std::string_view decorators[] = {
        // Longest first: "word ptr" is a suffix of dword/qword/xmmword.
        "xmmword ptr", "qword ptr", "dword ptr", "word ptr", "byte ptr"
    };
    for (std::string_view decorator : decorators) { if(poll) poll->tick(); 
        const size_t at = value.find(decorator);
        if (at != std::string::npos) value.erase(at, decorator.size());
    }
    value.erase(std::remove_if(value.begin(), value.end(), [&](char c) {
        return std::isspace(static_cast<unsigned char>(c)) != 0;
    }), value.end());
    // Register width aliases describe the same pointer/value lineage for this
    // bounded x86/x64 adapter. Memory expressions remain textually exact.
    if (value.find('[') == std::string::npos) {
        static constexpr std::pair<std::string_view, std::string_view> aliases[] = {
            {"eax", "rax"}, {"ax", "rax"}, {"al", "rax"}, {"ah", "rax"},
            {"ebx", "rbx"}, {"bx", "rbx"}, {"bl", "rbx"}, {"bh", "rbx"},
            {"ecx", "rcx"}, {"cx", "rcx"}, {"cl", "rcx"}, {"ch", "rcx"},
            {"edx", "rdx"}, {"dx", "rdx"}, {"dl", "rdx"}, {"dh", "rdx"},
            {"esi", "rsi"}, {"si", "rsi"}, {"sil", "rsi"},
            {"edi", "rdi"}, {"di", "rdi"}, {"dil", "rdi"},
            {"ebp", "rbp"}, {"bp", "rbp"}, {"bpl", "rbp"},
            {"esp", "rsp"}, {"sp", "rsp"}, {"spl", "rsp"},
            {"r8d", "r8"}, {"r8w", "r8"}, {"r8b", "r8"},
            {"r9d", "r9"}, {"r9w", "r9"}, {"r9b", "r9"},
            {"r10d", "r10"}, {"r10w", "r10"}, {"r10b", "r10"},
            {"r11d", "r11"}, {"r11w", "r11"}, {"r11b", "r11"},
            {"r12d", "r12"}, {"r12w", "r12"}, {"r12b", "r12"},
            {"r13d", "r13"}, {"r13w", "r13"}, {"r13b", "r13"},
            {"r14d", "r14"}, {"r14w", "r14"}, {"r14b", "r14"},
            {"r15d", "r15"}, {"r15w", "r15"}, {"r15b", "r15"},
        };
        for (const auto& [alias, canonical] : aliases)
            { if(poll) poll->tick(); if (value == alias) return std::string(canonical); }
    }
    return value;
}

std::vector<std::string> authorizationSplitOperands(std::string_view text,TriageFactPoll* poll) {
    std::vector<std::string> result;
    size_t start = 0;
    int brackets = 0;
    for (size_t i = 0; i <= text.size(); ++i) { if(poll) poll->tick(); 
        const char c = i < text.size() ? text[i] : ',';
        if (c == '[' || c == '(') ++brackets;
        else if ((c == ']' || c == ')') && brackets > 0) --brackets;
        if (c != ',' || brackets != 0) continue;
        result.push_back(authorizationExpressionKey(
            std::string(text.substr(start, i - start)),poll));
        start = i + 1;
    }
    return result;
}

std::string authorizationRawOperand(std::string_view text, size_t wanted,TriageFactPoll* poll) {
    size_t start = 0;
    size_t ordinal = 0;
    int brackets = 0;
    for (size_t i = 0; i <= text.size(); ++i) { if(poll) poll->tick(); 
        const char c = i < text.size() ? text[i] : ',';
        if (c == '[' || c == '(') ++brackets;
        else if ((c == ']' || c == ')') && brackets > 0) --brackets;
        if (c != ',' || brackets != 0) continue;
        if (ordinal++ == wanted) {
            std::string result(text.substr(start, i - start));
            while (!result.empty() && std::isspace(
                       static_cast<unsigned char>(result.front())))
                { if(poll) poll->tick(); result.erase(result.begin()); }
            while (!result.empty() && std::isspace(
                       static_cast<unsigned char>(result.back())))
                { if(poll) poll->tick(); result.pop_back(); }
            return authorizationLower(std::move(result),poll);
        }
        start = i + 1;
    }
    return {};
}

uint16_t authorizationRegisterWidthBits(std::string value,TriageFactPoll* poll) {
    value = authorizationLower(std::move(value),poll);
    value.erase(std::remove_if(value.begin(), value.end(), [&](char c) {
        return std::isspace(static_cast<unsigned char>(c)) != 0 || c == '%';
    }), value.end());
    static constexpr std::string_view r64[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    static constexpr std::string_view r32[] = {
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"
    };
    static constexpr std::string_view r16[] = {
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
        "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"
    };
    static constexpr std::string_view r8[] = {
        "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh",
        "sil", "dil", "bpl", "spl", "r8b", "r9b", "r10b", "r11b",
        "r12b", "r13b", "r14b", "r15b"
    };
    auto contains = [&](const auto& values) {
        return std::find(std::begin(values), std::end(values), value) !=
               std::end(values);
    };
    if (contains(r64)) return 64;
    if (contains(r32)) return 32;
    if (contains(r16)) return 16;
    if (contains(r8)) return 8;
    return 0;
}

uint16_t authorizationOperandWidthBits(const Instruction& instruction,
                                              size_t operandIndex,TriageFactPoll* poll) {
    if (operandIndex < instruction.typedOperands.size() &&
        instruction.typedOperands[operandIndex].widthBits)
        return instruction.typedOperands[operandIndex].widthBits;
    const std::string raw = authorizationRawOperand(instruction.operands,
                                                    operandIndex,poll);
    if (raw.empty()) return 0;
    if (raw.find("xmmword ptr") != std::string::npos) return 128;
    if (raw.find("qword ptr") != std::string::npos) return 64;
    if (raw.find("dword ptr") != std::string::npos) return 32;
    if (raw.find("word ptr") != std::string::npos) return 16;
    if (raw.find("byte ptr") != std::string::npos) return 8;
    if (raw.find('[') == std::string::npos)
        return authorizationRegisterWidthBits(raw,poll);
    return 0;
}

std::string authorizationOutputStorageExpression(
    const ApiArgumentObservation* argument,TriageFactPoll* poll) {
    if (!argument || !argument->sourceIsAddress) return {};
    std::string expression = authorizationExpressionKey(
        argument->sourceExpression.empty()
            ? argument->renderedValue
            : argument->sourceExpression,poll);
    if (expression.find('[') != std::string::npos) return expression;
    if (authorizationRegisterWidthBits(expression,poll) != 0)
        return '[' + expression + ']';
    if (argument->referencedAddressValid)
        return "va:" + std::to_string(argument->referencedAddress);
    if (argument->immediateValid && argument->immediate != 0)
        return "va:" + std::to_string(argument->immediate);
    return {};
}

bool authorizationTokenContains(std::string_view expression,
                                       std::string_view token,TriageFactPoll* poll) {
    if (token.empty() || expression.size() < token.size()) return false;
    size_t at = expression.find(token);
    while (at != std::string_view::npos) { if(poll) poll->tick(); 
        const auto identifier = [&](char c) {
            const unsigned char value = static_cast<unsigned char>(c);
            return std::isalnum(value) || c == '_';
        };
        const bool left = at == 0 || !identifier(expression[at - 1]);
        const size_t end = at + token.size();
        const bool right = end == expression.size() || !identifier(expression[end]);
        if (left && right) return true;
        at = expression.find(token, at + 1);
    }
    return false;
}

bool authorizationExpressionTainted(
    std::string_view expression,
    const std::set<std::string>& tainted,TriageFactPoll* poll) {
    if (expression.empty()) return false;
    if (tainted.count(std::string(expression))) return true;
    for (const std::string& origin : tainted) { if(poll) poll->tick(); 
        if (origin.empty() || origin.find('[') != std::string::npos) continue;
        if (authorizationTokenContains(expression, origin,poll)) return true;
    }
    return false;
}

bool authorizationExpressionUsesTaintedAddress(
    std::string_view expression,
    const std::set<std::string>& tainted,TriageFactPoll* poll) {
    if (expression.find('[') == std::string_view::npos) return false;
    for (const std::string& origin : tainted) { if(poll) poll->tick(); 
        if (origin.empty() || origin.find('[') != std::string::npos) continue;
        if (authorizationTokenContains(expression, origin,poll)) return true;
    }
    return false;
}

bool authorizationConditionalBranch(const Instruction& instruction,TriageFactPoll* poll) {
    if (instruction.flow.kind == FlowKind::ConditionalBranch) return true;
    if (!instruction.isBranch || instruction.isCall || instruction.isRet) return false;
    const std::string mnemonic = authorizationLower(instruction.mnemonic,poll);
    return mnemonic.size() > 1 && mnemonic.front() == 'j' && mnemonic != "jmp";
}

void authorizationApplyLineageInstruction(
    const Instruction& instruction,
    std::set<std::string>& tainted,TriageFactPoll* poll) {
    const std::string mnemonic = authorizationLower(instruction.mnemonic,poll);
    const std::vector<std::string> operands =
        authorizationSplitOperands(instruction.operands,poll);
    if ((mnemonic == "mov" || mnemonic == "movzx" || mnemonic == "movsx" ||
         mnemonic == "movsxd" || mnemonic == "lea") && operands.size() >= 2) {
        const bool sourceTainted = authorizationExpressionTainted(operands[1], tainted,poll);
        if (sourceTainted) tainted.insert(operands[0]);
        else tainted.erase(operands[0]);
    } else if (mnemonic == "xchg" && operands.size() == 2) {
        const bool left = authorizationExpressionTainted(operands[0], tainted,poll);
        const bool right = authorizationExpressionTainted(operands[1], tainted,poll);
        if (right) tainted.insert(operands[0]); else tainted.erase(operands[0]);
        if (left) tainted.insert(operands[1]); else tainted.erase(operands[1]);
    } else if ((mnemonic == "xor" || mnemonic == "sub") && operands.size() == 2 &&
               operands[0] == operands[1]) {
        tainted.erase(operands[0]);
    } else if (mnemonic == "pop" && !operands.empty()) {
        tainted.erase(operands[0]);
    }

    if (instruction.isCall) {
        static constexpr std::string_view volatileRegisters[] = {
            "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"
        };
        for (std::string_view reg : volatileRegisters)
            { if(poll) poll->tick(); tainted.erase(std::string(reg)); }
    }
}

// Reply-buffer lineage distinguishes values loaded from the cataloged output
// storage from addresses that merely point at that storage.  The generic
// scalar helper above intentionally treats LEA like a copy; that is useful for
// address lineage, but would let `lea rax, [reply]; test rax, rax` masquerade as
// a reply-content decision.
bool authorizationReplyContentExpression(
    std::string_view expression,
    const std::set<std::string>& content,
    const std::set<std::string>& pointers,TriageFactPoll* poll) {
    if (expression.empty()) return false;
    const std::string key = authorizationExpressionKey(std::string(expression),poll);
    if (content.count(key)) return true;
    return key.find('[') != std::string::npos &&
           authorizationExpressionUsesTaintedAddress(key, pointers,poll);
}

void authorizationApplyReplyLineageInstruction(
    const Instruction& instruction,
    std::set<std::string>& content,
    std::set<std::string>& pointers,TriageFactPoll* poll) {
    const std::string mnemonic = authorizationLower(instruction.mnemonic,poll);
    const std::vector<std::string> operands =
        authorizationSplitOperands(instruction.operands,poll);
    const auto clear = [&](const std::string& destination) {
        content.erase(destination);
        pointers.erase(destination);
    };

    if ((mnemonic == "mov" || mnemonic == "movzx" ||
         mnemonic == "movsx" || mnemonic == "movsxd") &&
        operands.size() >= 2) {
        const bool sourceContent = authorizationReplyContentExpression(
            operands[1], content, pointers,poll);
        // Width-changing loads preserve reply-content provenance, but not a
        // pointer value whose width/meaning was changed.
        const bool sourcePointer = mnemonic == "mov" &&
                                   pointers.count(operands[1]) != 0;
        clear(operands[0]);
        if (sourceContent) content.insert(operands[0]);
        else if (sourcePointer) pointers.insert(operands[0]);
    } else if (mnemonic == "lea" && operands.size() >= 2) {
        // LEA constructs an address.  It may propagate a pointer within the
        // recovered reply window, but never turns that address into content.
        const bool pointsAtReply = content.count(operands[1]) != 0 ||
            authorizationExpressionUsesTaintedAddress(operands[1], pointers,poll);
        clear(operands[0]);
        if (pointsAtReply) pointers.insert(operands[0]);
    } else if (mnemonic == "xchg" && operands.size() == 2) {
        const bool leftContent = authorizationReplyContentExpression(
            operands[0], content, pointers,poll);
        const bool rightContent = authorizationReplyContentExpression(
            operands[1], content, pointers,poll);
        const bool leftPointer = pointers.count(operands[0]) != 0;
        const bool rightPointer = pointers.count(operands[1]) != 0;
        clear(operands[0]);
        clear(operands[1]);
        if (rightContent) content.insert(operands[0]);
        else if (rightPointer) pointers.insert(operands[0]);
        if (leftContent) content.insert(operands[1]);
        else if (leftPointer) pointers.insert(operands[1]);
    } else if ((mnemonic == "xor" || mnemonic == "sub") &&
               operands.size() == 2 && operands[0] == operands[1]) {
        clear(operands[0]);
    } else if (mnemonic == "pop" && !operands.empty()) {
        clear(operands[0]);
    }

    if (instruction.isCall) {
        static constexpr std::string_view volatileRegisters[] = {
            "rax", "rcx", "rdx", "r8", "r9", "r10", "r11"
        };
        for (std::string_view reg : volatileRegisters) { if(poll) poll->tick(); 
            content.erase(std::string(reg));
            pointers.erase(std::string(reg));
        }
    }
}

std::vector<std::string> authorizationReturnDestinations(
    const ApiCallObservation& observation,TriageFactPoll* poll) {
    std::vector<std::string> result;
    if (observation.returnUseKind != ApiReturnUseKind::Stored &&
        observation.returnUseKind != ApiReturnUseKind::Propagated)
        return result;
    const std::string instruction = authorizationLower(
        observation.returnUseInstruction,poll);
    const size_t space = instruction.find(' ');
    if (space == std::string::npos) return result;
    const std::string mnemonic = instruction.substr(0, space);
    const std::vector<std::string> operands =
        authorizationSplitOperands(instruction.substr(space + 1),poll);
    if (operands.empty()) return result;
    if (mnemonic == "push") {
        // FuncAnnotate's x86 argument recovery retains the pushed source
        // expression, so keeping the ABI return alias is useful and bounded.
        result.push_back(authorizationExpressionKey(operands[0],poll));
    } else {
        result.push_back(authorizationExpressionKey(operands[0],poll));
    }
    result.erase(std::remove_if(result.begin(), result.end(),
        [&](const std::string& item) { return item.empty(); }), result.end());
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

bool authorizationExpressionsShareLineage(
    const ControlFlowGraph& graph,
    uint64_t fromAddress,
    std::string fromExpression,
    uint64_t toAddress,
    std::string toExpression,
    size_t maxStates,TriageFactPoll* poll) {
    fromExpression = authorizationExpressionKey(std::move(fromExpression),poll);
    toExpression = authorizationExpressionKey(std::move(toExpression),poll);
    if (fromExpression.empty() || toExpression.empty() || fromAddress > toAddress)
        return false;
    if (fromExpression == toExpression) return true;
    size_t firstBlock = graph.blocks.size();
    for (size_t i = 0; i < graph.blocks.size(); ++i) { if(poll) poll->tick(); 
        const BasicBlock& block = graph.blocks[i];
        if (fromAddress >= block.start && fromAddress < block.end) {
            firstBlock = i;
            break;
        }
    }
    if (firstBlock >= graph.blocks.size()) return false;
    struct State { size_t block = 0; std::set<std::string> tainted; };
    std::deque<State> queue;
    queue.push_back({firstBlock, {fromExpression}});
    std::unordered_set<std::string> visited;
    size_t states = 0;
    while (!queue.empty() && states++ < maxStates) { if(poll) poll->tick(); 
        State state = std::move(queue.front());
        queue.pop_front();
        if (state.block >= graph.blocks.size()) continue;
        std::string key = std::to_string(state.block);
        for (const std::string& value : state.tainted) { if(poll) poll->tick(); key += '|' + value; }
        if (!visited.insert(std::move(key)).second) continue;
        const BasicBlock& block = graph.blocks[state.block];
        for (const Instruction& instruction : block.insns) { if(poll) poll->tick(); 
            if (state.block == firstBlock && instruction.address <= fromAddress) continue;
            if (instruction.address == toAddress)
                return authorizationExpressionTainted(toExpression, state.tainted,poll);
            if (instruction.address > toAddress) break;
            authorizationApplyLineageInstruction(instruction, state.tainted,poll);
        }
        for (size_t successor : block.succ)
            { if(poll) poll->tick(); if (successor < graph.blocks.size())
                queue.push_back({successor, state.tainted}); }
    }
    return false;
}

PersistentStateAccess authorizationCustomPersistenceHint(
    std::string name,TriageFactPoll* poll) {
    name = authorizationLower(std::move(name),poll);
    if (const size_t bang = name.rfind('!'); bang != std::string::npos)
        name.erase(0, bang + 1);
    while (!name.empty() && (name.front() == '_' || name.front() == '@'))
        { if(poll) poll->tick(); name.erase(name.begin()); }
    static constexpr std::string_view reads[] = {
        "load_license", "read_license", "load_config", "read_config",
        "load_state", "read_state", "load_token", "read_token",
        "load_credentials", "read_credentials", "read_registry", "read_file"
    };
    static constexpr std::string_view writes[] = {
        "save_license", "write_license", "save_config", "write_config",
        "save_state", "write_state", "save_token", "store_token",
        "save_credentials", "store_credentials", "write_registry", "write_file"
    };
    for (std::string_view value : reads)
        { if(poll) poll->tick(); if (name == value) return PersistentStateAccess::Read; }
    for (std::string_view value : writes)
        { if(poll) poll->tick(); if (name == value) return PersistentStateAccess::Write; }
    return PersistentStateAccess::Unknown;
}

std::vector<std::string> authorizationArgumentExpressions(
    const ApiArgumentObservation& argument,TriageFactPoll* poll) {
    std::vector<std::string> result;
    if (!argument.sourceExpression.empty())
        result.push_back(authorizationExpressionKey(argument.sourceExpression,poll));
    if (!argument.renderedValue.empty())
        result.push_back(authorizationExpressionKey(argument.renderedValue,poll));
    if (argument.referencedAddressValid)
        result.push_back("va:" + std::to_string(argument.referencedAddress));
    result.erase(std::remove_if(result.begin(), result.end(),
        [&](const std::string& value) { return value.empty(); }), result.end());
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

std::vector<std::string> authorizationIncomingParameterExpressions(
    size_t argumentIndex, bool x64,TriageFactPoll* poll) {
    std::vector<std::string> result;
    if (x64) {
        static constexpr std::string_view registers[] = {"rcx", "rdx", "r8", "r9"};
        if (argumentIndex < std::size(registers))
            result.push_back(std::string(registers[argumentIndex]));
        else {
            const uint64_t offset = UINT64_C(0x28) +
                                    (argumentIndex - std::size(registers)) * 8;
            char stack[48]{};
            std::snprintf(stack, sizeof(stack), "[rsp+0x%llx]",
                          static_cast<unsigned long long>(offset));
            result.emplace_back(stack);
            // Conventional frame-pointer prologues add the saved RBP slot.
            std::snprintf(stack, sizeof(stack), "[rbp+0x%llx]",
                          static_cast<unsigned long long>(offset + 8));
            result.emplace_back(stack);
        }
    } else {
        const uint64_t stackOffset = UINT64_C(4) + argumentIndex * 4;
        const uint64_t frameOffset = UINT64_C(8) + argumentIndex * 4;
        char stack[48]{};
        std::snprintf(stack, sizeof(stack), "[esp+0x%llx]",
                      static_cast<unsigned long long>(stackOffset));
        result.emplace_back(stack);
        std::snprintf(stack, sizeof(stack), "[ebp+0x%llx]",
                      static_cast<unsigned long long>(frameOffset));
        result.emplace_back(stack);
    }
    result.push_back("arg" + std::to_string(argumentIndex + 1));
    for (std::string& value : result)
        { if(poll) poll->tick(); value = authorizationExpressionKey(std::move(value),poll); }
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

const Instruction* authorizationNearbyConditionalBranch(
    const BasicBlock& block, size_t comparisonIndex,TriageFactPoll* poll) {
    const size_t stop = (std::min)(block.insns.size(), comparisonIndex + 5);
    for (size_t i = comparisonIndex + 1; i < stop; ++i) { if(poll) poll->tick(); 
        const Instruction& instruction = block.insns[i];
        if (authorizationConditionalBranch(instruction,poll)) return &instruction;
        const std::string mnemonic = authorizationLower(instruction.mnemonic,poll);
        if (instruction.flagsWritten || instruction.isCall ||
            mnemonic == "cmp" || mnemonic == "test" ||
            mnemonic == "add" || mnemonic == "adc" ||
            mnemonic == "sub" || mnemonic == "sbb" ||
            mnemonic == "and" || mnemonic == "or" ||
            mnemonic == "xor" || mnemonic == "inc" ||
            mnemonic == "dec" || mnemonic == "imul" ||
            mnemonic == "mul" || mnemonic == "idiv" ||
            mnemonic == "div" || mnemonic == "shl" ||
            mnemonic == "sal" || mnemonic == "shr" ||
            mnemonic == "sar" || mnemonic == "rol" ||
            mnemonic == "ror" || mnemonic == "neg") break;
        if (instruction.isBranch) break;
    }
    return nullptr;
}

bool authorizationReturnsInteger(const Instruction& instruction,
                                        uint64_t expected,TriageFactPoll* poll) {
    const std::string mnemonic = authorizationLower(instruction.mnemonic,poll);
    if (mnemonic == "xor" && expected == 0) {
        std::vector<std::string> registers;
        for (const TypedOperand& operand : instruction.typedOperands) { if(poll) poll->tick(); 
            if (operand.kind != OperandKind::Register) continue;
            registers.push_back(authorizationExpressionKey(
                operand.registerName,poll));
        }
        if (registers.size() >= 2 && registers[0] == "rax" &&
            registers[0] == registers[1]) return true;
    }
    if (mnemonic == "mov") {
        bool writesReturn = false;
        bool hasImmediate = false;
        uint64_t immediate = 0;
        for (const TypedOperand& operand : instruction.typedOperands) { if(poll) poll->tick(); 
            if (operand.kind == OperandKind::Register &&
                OperandWrites(operand.access) &&
                authorizationExpressionKey(operand.registerName,poll) == "rax")
                writesReturn = true;
            if (operand.kind == OperandKind::Immediate) {
                hasImmediate = true;
                immediate = operand.immediate;
            }
        }
        if (writesReturn && hasImmediate) return immediate == expected;
    }

    // Compatibility for simple fixture/legacy decoders without typed operands.
    const std::vector<std::string> operands =
        authorizationSplitOperands(instruction.operands,poll);
    if (mnemonic == "xor" && expected == 0 && operands.size() == 2)
        return operands[0] == "rax" && operands[1] == "rax";
    if (mnemonic != "mov" || operands.size() != 2 || operands[0] != "rax")
        return false;
    if (expected == 0) return operands[1] == "0" || operands[1] == "0x0";
    if (expected == 1) return operands[1] == "1" || operands[1] == "0x1";
    return false;
}

AuthorizationLocation authorizationLocation(const BinaryFile& binary,
                                                    uint64_t address,
                                                    bool addressValid,
                                                    uint64_t functionAddress,
                                                    bool functionAddressValid,
                                                    const std::string& functionName,TriageFactPoll* poll) {
    AuthorizationLocation location;
    location.address = address;
    location.addressValid = addressValid;
    location.functionAddress = functionAddress;
    location.functionAddressValid = functionAddressValid;
    location.functionName = functionName;
    location.fileOffsetValid = addressValid &&
        binary.vaToOffset(address, location.fileOffset);
    return location;
}

const BasicBlock* authorizationBlockForAddress(const ControlFlowGraph& graph,
                                                       uint64_t address,TriageFactPoll* poll) {
    for (const BasicBlock& block : graph.blocks)
        { if(poll) poll->tick(); if (address >= block.start && address < block.end) return &block; }
    return nullptr;
}

uint64_t authorizationFallthrough(const ControlFlowGraph& graph,
                                         uint64_t decisionAddress,
                                         uint64_t branchTarget,
                                         bool& valid,TriageFactPoll* poll) {
    valid = false;
    for (const BasicBlock& block : graph.blocks) { if(poll) poll->tick(); 
        bool owns = false;
        for (const Instruction& instruction : block.insns)
            { if(poll) poll->tick(); if (instruction.address == decisionAddress) { owns = true; break; } }
        if (!owns) continue;
        for (size_t successor : block.succ) { if(poll) poll->tick(); 
            if (successor >= graph.blocks.size()) continue;
            const uint64_t candidate = graph.blocks[successor].start;
            if (candidate == branchTarget) continue;
            valid = true;
            return candidate;
        }
        for (const Instruction& instruction : block.insns) { if(poll) poll->tick(); 
            if (instruction.address != decisionAddress || !instruction.length) continue;
            valid = instruction.address <= UINT64_MAX - instruction.length;
            return valid ? instruction.address + instruction.length : 0;
        }
    }
    return 0;
}

std::string authorizationInstructionText(const Instruction& instruction,TriageFactPoll* poll) {
    return instruction.operands.empty()
         ? instruction.mnemonic
         : instruction.mnemonic + " " + instruction.operands;
}



bool authorizationParseInteger(std::string value,
                                      AuthorizationIntegerLiteral& result,TriageFactPoll* poll) {
    value = authorizationExpressionKey(std::move(value),poll);
    if (value.empty()) return false;
    bool negative = false;
    size_t start = 0;
    if (value.front() == '+' || value.front() == '-') {
        negative = value.front() == '-';
        start = 1;
    }
    if (start == value.size()) return false;
    errno = 0;
    char* end = nullptr;
    const unsigned long long magnitude = std::strtoull(
        value.c_str() + static_cast<std::ptrdiff_t>(start), &end, 0);
    if (errno == ERANGE || !end ||
        end == value.c_str() + static_cast<std::ptrdiff_t>(start) ||
        *end != '\0')
        return false;
    result.bits = negative
        ? UINT64_C(0) - static_cast<uint64_t>(magnitude)
        : static_cast<uint64_t>(magnitude);
    return true;
}

bool authorizationEqualityHelper(const BinaryFile& binary,
                                        const ApiCallObservation& call,TriageFactPoll* poll) {
    // Prefer the loader's exact IAT identity. A bare/local symbol named
    // `strcmp` has no contract: only a catalogued DLL+symbol pair may consume
    // pointer provenance as equality-comparison contents.
    if (call.targetVAValid) {
        for (const auto& imported : binary.imports()) { if(poll) poll->tick(); 
            if (!imported.addressKnown || imported.iatVA != call.targetVA) continue;
            return LookupValidationEqualityComparator(imported.dll,
                                                       imported.name).has_value();
        }
    }
    // Directly qualified resolver names are also accepted by the exact
    // catalog. Lookup rejects bare names and conflicting module qualifiers.
    return LookupValidationEqualityComparator({}, call.resolvedName).has_value();
}

AuthorizationEntitlementKind authorizationEntitlementKind(
    std::initializer_list<std::string_view> values,TriageFactPoll* poll) {
    std::vector<std::string> tokens;
    for (std::string_view value : values) { if(poll) poll->tick(); 
        std::string token;
        auto flush = [&] {
            if (!token.empty()) tokens.push_back(std::move(token));
            token.clear();
        };
        for (size_t i = 0; i < value.size(); ++i) { if(poll) poll->tick(); 
            const char c = value[i];
            const unsigned char byte = static_cast<unsigned char>(c);
            if (!std::isalnum(byte)) {
                flush();
                continue;
            }
            if (!token.empty()) {
                const unsigned char previous =
                    static_cast<unsigned char>(value[i - 1]);
                const bool lowerToUpper = std::islower(previous) &&
                                          std::isupper(byte);
                const bool alphaToDigit = std::isalpha(previous) &&
                                          std::isdigit(byte);
                const bool digitToAlpha = std::isdigit(previous) &&
                                          std::isalpha(byte);
                const bool acronymToWord = std::isupper(previous) &&
                    std::isupper(byte) && i + 1 < value.size() &&
                    std::islower(static_cast<unsigned char>(value[i + 1]));
                if (lowerToUpper || alphaToDigit || digitToAlpha ||
                    acronymToWord)
                    flush();
            }
            token.push_back(static_cast<char>(std::tolower(byte)));
        }
        flush();
    }
    auto has = [&](std::string_view wanted) {
        return std::find(tokens.begin(), tokens.end(), wanted) != tokens.end();
    };
    // Canonical persistent identities are intentionally case-folded, so retain
    // a small exact allowlist for common camel-case predicates after folding.
    // These are whole tokens only; names such as process/profile/provenance do
    // not match.
    if (has("pro") || has("ispro"))
        return AuthorizationEntitlementKind::Pro;
    if (has("validated") || has("isvalidated"))
        return AuthorizationEntitlementKind::Validated;
    if (has("licensed") || has("islicensed"))
        return AuthorizationEntitlementKind::Licensed;
    if (has("activated") || has("isactivated"))
        return AuthorizationEntitlementKind::Activated;
    if (has("premium") || has("ispremium"))
        return AuthorizationEntitlementKind::Premium;
    if (has("1") || has("true"))
        return AuthorizationEntitlementKind::BooleanTrue;
    return AuthorizationEntitlementKind::Unknown;
}

const Instruction* authorizationInstructionAt(
    const ControlFlowGraph& graph, uint64_t address,TriageFactPoll* poll) {
    for (const BasicBlock& block : graph.blocks)
        { if(poll) poll->tick(); for (const Instruction& instruction : block.insns)
            { if(poll) poll->tick(); if (instruction.address == address) return &instruction; } }
    return nullptr;
}



// Resolve only the canonical x86 call-result shapes the UI can explain and a
// live experiment can reproduce: test result,result / cmp result,0|1 followed
// by JE/JZ/JNE/JNZ. Other conditions remain navigable uses, but are not assigned
// a true edge.
AuthorizationBooleanBranchDestinations
authorizationBooleanDestinations(
    const ControlFlowGraph& graph,
    const ApiCallObservation& call,
    AuthorizationTrailBooleanContract contract,TriageFactPoll* poll) {
    AuthorizationBooleanBranchDestinations result;
    if (!call.returnUseVAValid || !call.decisionVAValid ||
        !call.decisionTargetValid ||
        contract == AuthorizationTrailBooleanContract::Unknown)
        return result;
    const Instruction* comparison = authorizationInstructionAt(
        graph, call.returnUseVA,poll);
    const Instruction* branch = authorizationInstructionAt(
        graph, call.decisionVA,poll);
    if (!comparison || !branch ||
        !authorizationConditionalBranch(*branch,poll))
        return result;

    const std::string compareMnemonic =
        authorizationLower(comparison->mnemonic,poll);
    const std::string branchMnemonic = authorizationLower(branch->mnemonic,poll);
    const std::vector<std::string> operands =
        authorizationSplitOperands(comparison->operands,poll);
    if (operands.size() != 2 ||
        (compareMnemonic != "test" && compareMnemonic != "cmp"))
        return result;

    int resultOperand = -1;
    for (size_t i = 0; i < operands.size(); ++i)
        { if(poll) poll->tick(); if (operands[i] == "rax") resultOperand = static_cast<int>(i); }
    if (resultOperand < 0) return result;
    const size_t resultIndex = static_cast<size_t>(resultOperand);
    const size_t otherIndex = resultIndex == 0 ? 1 : 0;
    result.comparedWidthBits = static_cast<uint8_t>((std::min<uint16_t>)(
        authorizationOperandWidthBits(*comparison, resultIndex,poll), 255));
    if (result.comparedWidthBits != 8 && result.comparedWidthBits != 32 &&
        result.comparedWidthBits != 64)
        return result;

    bool takenMeansTrue = false;
    if (compareMnemonic == "test") {
        if (operands[0] != "rax" || operands[1] != "rax") return result;
        if (contract == AuthorizationTrailBooleanContract::OneIsTrue)
            return result;
        const bool takenWhenNonzero =
            branchMnemonic == "jne" || branchMnemonic == "jnz";
        if (!takenWhenNonzero && branchMnemonic != "je" &&
            branchMnemonic != "jz")
            return result;
        const bool nonzeroMeansTrue =
            contract != AuthorizationTrailBooleanContract::ZeroIsTrue;
        takenMeansTrue = takenWhenNonzero == nonzeroMeansTrue;
    } else {
        AuthorizationIntegerLiteral literal;
        if (!authorizationParseInteger(operands[otherIndex], literal,poll) ||
            (literal.bits != 0 && literal.bits != 1))
            return result;
        const bool equalTaken = branchMnemonic == "je" || branchMnemonic == "jz";
        const bool notEqualTaken =
            branchMnemonic == "jne" || branchMnemonic == "jnz";
        if (!equalTaken && !notEqualTaken) return result;
        if (contract == AuthorizationTrailBooleanContract::OneIsTrue) {
            if (literal.bits != 1) return result;
            takenMeansTrue = equalTaken;
        } else {
            // Zero/nonzero API contracts partition the full ABI result only
            // when compared with zero.  `cmp eax, 1; jne ...` is not an exact
            // zero-success test: every other nonzero error code also takes the
            // not-equal edge.  A literal-one comparison is exact only for a
            // canonical 0/1 value (or the OneIsTrue case above).
            if (literal.bits == 1 &&
                contract !=
                    AuthorizationTrailBooleanContract::CanonicalZeroOrOne)
                return result;
            const bool equalValueIsTrue = literal.bits == 0
                ? contract == AuthorizationTrailBooleanContract::ZeroIsTrue
                : contract != AuthorizationTrailBooleanContract::ZeroIsTrue;
            takenMeansTrue = equalTaken ? equalValueIsTrue
                                       : !equalValueIsTrue;
        }
    }

    bool fallthroughValid = false;
    const uint64_t fallthrough = authorizationFallthrough(
        graph, call.decisionVA, call.decisionTarget, fallthroughValid,poll);
    if (!fallthroughValid) return result;
    result.trueDestination = takenMeansTrue
        ? call.decisionTarget : fallthrough;
    result.trueDestinationValid = true;
    result.falseDestination = takenMeansTrue
        ? fallthrough : call.decisionTarget;
    result.falseDestinationValid = true;
    result.complete = graph.complete;
    result.evidence = "exact " + authorizationInstructionText(*comparison,poll) +
        " / " + authorizationInstructionText(*branch,poll) +
        " pair maps the callee boolean to true and false successors";
    return result;
}

bool authorizationPredicateSideEffectLight(
    const ControlFlowGraph& graph, const FuncAnnotations& annotations,TriageFactPoll* poll) {
    if (!graph.complete || !annotations.returnObservation.complete ||
        graph.decodedInstructions > 96)
        return false;
    for (const ObjectFieldAccessObservation& field : annotations.fieldAccesses)
        { if(poll) poll->tick(); if (field.access == ObjectFieldAccessKind::Write ||
            field.access == ObjectFieldAccessKind::ReadWrite)
            return false; }
    for (const BasicBlock& block : graph.blocks) { if(poll) poll->tick(); 
        for (const Instruction& instruction : block.insns) { if(poll) poll->tick(); 
            if (InstructionIsCall(instruction) || instruction.isRepString)
                return false;
            const std::string mnemonic =
                authorizationLower(instruction.mnemonic,poll);
            // These instructions have process-, kernel-, device-, transaction-,
            // or exception-visible behavior even when no explicit memory-write
            // operand is exposed by the decoder.  A direct-return patch would
            // skip that behavior, so this narrow advisor must fail closed.
            static constexpr std::string_view kObservableInstructions[] = {
                "syscall", "sysenter", "sysexit", "sysret", "sysretq",
                "int", "int1", "int3", "into", "icebp", "ud0", "ud1",
                "ud2", "hlt", "cli", "sti", "clac", "stac", "clts",
                "in", "ins", "insb", "insw", "insd", "out", "outs",
                "outsb", "outsw", "outsd", "invd", "wbinvd", "wbnoinvd",
                "invlpg", "invpcid", "lgdt", "lidt", "lldt", "ltr",
                "lmsw", "wrmsr", "xsetbv", "wrpkru", "wrfsbase",
                "wrgsbase", "xabort", "xbegin", "xend", "xtest",
                "monitor", "monitorx", "mwait", "mwaitx", "umonitor",
                "umwait", "tpause", "vmcall", "vmmcall", "vmlaunch",
                "vmresume", "vmxon", "vmxoff", "vmclear", "vmptrld",
                "invept", "invvpid", "vmrun", "vmload", "vmsave",
                "stgi", "clgi", "skinit", "rsm", "swapgs", "setssbsy",
                "clrssbsy", "rstorssp", "saveprevssp", "incsspq",
                "incsspd", "movdir64b", "enqcmd", "enqcmds", "pcommit",
                "stos", "stosb", "stosw", "stosd", "stosq", "movs",
                "movsb", "movsw", "movsd", "movsq"
            };
            if (std::find(std::begin(kObservableInstructions),
                          std::end(kObservableInstructions), mnemonic) !=
                std::end(kObservableInstructions))
                return false;
            for (InstructionPrefix prefix : instruction.prefixes)
                { if(poll) poll->tick(); if (prefix == InstructionPrefix::Lock ||
                    prefix == InstructionPrefix::XAcquire ||
                    prefix == InstructionPrefix::XRelease)
                    return false; }
            // An indirect/tail transfer can invoke behavior which the local CFG
            // and call annotations do not model as a call.  Switch and call
            // transfers are likewise outside this deliberately tiny proof.
            // A normal return is required by the candidate contract and is safe.
            if (instruction.flow.kind == FlowKind::IndirectBranch ||
                instruction.flow.kind == FlowKind::Switch ||
                instruction.flow.kind == FlowKind::SubroutineCall)
                return false;
            bool typedMemoryWrite = false;
            for (const TypedOperand& operand : instruction.typedOperands)
                { if(poll) poll->tick(); typedMemoryWrite |= operand.kind == OperandKind::Memory &&
                                    OperandWrites(operand.access); }
            if (typedMemoryWrite) return false;
            if (instruction.typedOperands.empty()) {
                const std::vector<std::string> operands =
                    authorizationSplitOperands(instruction.operands,poll);
                if (!operands.empty() && operands.front().find('[') !=
                        std::string::npos &&
                    mnemonic != "cmp" && mnemonic != "test" &&
                    mnemonic != "lea")
                    return false;
            }
        }
    }
    return true;
}

bool authorizationIsHexToken32(std::string_view value,TriageFactPoll* poll) {
    if (value.size() != 32) return false;
    return std::all_of(value.begin(), value.end(), [&](unsigned char c) {
        return std::isxdigit(c) != 0;
    });
}



NetworkReturnDisposition authorizationFailureDisposition(
    const NetworkApiReturnContract& contract,TriageFactPoll* poll) {
    return contract.asyncPendingPossible
         ? NetworkReturnDisposition::Indeterminate
         : NetworkReturnDisposition::Failure;
}

StaticNetworkBranchOutcome authorizationClassifyNetworkBranch(
    const NetworkApiReturnContract& contract,
    std::string comparisonMnemonic,
    std::string expectedExpression,
    std::string branchMnemonic,
    uint8_t pointerWidthBits,
    bool selfTest,
    int matchedOperand,
    uint16_t comparedWidthBits,TriageFactPoll* poll) {
    StaticNetworkBranchOutcome result;
    comparisonMnemonic = authorizationLower(std::move(comparisonMnemonic),poll);
    branchMnemonic = authorizationLower(std::move(branchMnemonic),poll);
    const NetworkReturnDisposition failure =
        authorizationFailureDisposition(contract,poll);
    auto assign = [&](NetworkReturnDisposition conditionTrue,
                      NetworkReturnDisposition conditionFalse) {
        result.taken = conditionTrue;
        result.fallthrough = conditionFalse;
    };

    const bool zeroBranch = branchMnemonic == "je" || branchMnemonic == "jz";
    const bool nonzeroBranch = branchMnemonic == "jne" || branchMnemonic == "jnz";
    const bool negativeBranch = branchMnemonic == "js" || branchMnemonic == "jl" ||
                                branchMnemonic == "jnge";
    const bool nonnegativeBranch = branchMnemonic == "jns" ||
                                   branchMnemonic == "jge" ||
                                   branchMnemonic == "jnl";

    const bool pointerValue =
        contract.returnKind == NetworkReturnKind::SocketHandle ||
        contract.returnKind == NetworkReturnKind::InternetHandle ||
        contract.returnKind == NetworkReturnKind::Pointer;
    const uint16_t contractWidthBits = pointerValue
        ? pointerWidthBits : 32u;
    if (comparedWidthBits != 32 && comparedWidthBits != 64)
        return result;
    // Win32 scalar returns occupy the low 32 bits and are zero-extended by the
    // x64 ABI.  A 32- or 64-bit zero/equality check can therefore observe the
    // complete value, but a byte/word test cannot. Pointer contracts require
    // the exact native width because truncation can turn a non-NULL value into
    // zero or hide INVALID_SOCKET's upper bits.
    const bool observesCompleteValue = comparedWidthBits != 0 &&
        (pointerValue ? comparedWidthBits == contractWidthBits
                      : comparedWidthBits >= contractWidthBits);
    if (!observesCompleteValue) return result;

    // `test value,mask` is a bit test, not a zero/sign test of the complete
    // status value.  Only the canonical `test value,value` form is eligible
    // for documented return-contract classification.
    if (comparisonMnemonic == "test" && !selfTest) return result;

    if (negativeBranch || nonnegativeBranch) {
        AuthorizationIntegerLiteral boundary;
        const bool signBoundary =
            (comparisonMnemonic == "test" && selfTest) ||
            (comparisonMnemonic == "cmp" && matchedOperand == 0 &&
             authorizationParseInteger(expectedExpression, boundary,poll) &&
             boundary.bits == 0);
        // Signed Win32/HRESULT rules apply to bit 31. Testing zero-extended
        // RAX/RBX would instead inspect bit 63 and can never detect a negative
        // 32-bit return unless an explicit sign-extension was proven.
        if (!signBoundary || comparedWidthBits != contractWidthBits)
            return result;
        if (contract.successRule == NetworkReturnSuccessRule::NonNegative ||
            contract.successRule == NetworkReturnSuccessRule::HResultSucceeded) {
            if (negativeBranch) assign(failure, NetworkReturnDisposition::Success);
            else assign(NetworkReturnDisposition::Success, failure);
        }
        return result;
    }

    AuthorizationIntegerLiteral expected;
    if (comparisonMnemonic == "test") {
        expected.bits = 0;
    } else if (!authorizationParseInteger(expectedExpression, expected,poll)) {
        return result;
    }
    if (!zeroBranch && !nonzeroBranch) return result;

    NetworkReturnDisposition equal = NetworkReturnDisposition::Indeterminate;
    NetworkReturnDisposition different = NetworkReturnDisposition::Indeterminate;
    const uint64_t operandMask = comparedWidthBits == 64
        ? UINT64_MAX
        : comparedWidthBits == 32
        ? UINT64_C(0xFFFFFFFF)
        : (UINT64_C(1) << comparedWidthBits) - 1;
    const uint64_t expectedBits = expected.bits & operandMask;
    switch (contract.successRule) {
    case NetworkReturnSuccessRule::NonZero:
    case NetworkReturnSuccessRule::NonNull:
        if (expectedBits == 0) {
            equal = failure;
            different = NetworkReturnDisposition::Success;
        }
        break;
    case NetworkReturnSuccessRule::Zero:
        if (expectedBits == 0) {
            equal = NetworkReturnDisposition::Success;
            different = failure;
        }
        break;
    case NetworkReturnSuccessRule::NonNegative:
        // A 32-bit API return is zero-extended on x64. `cmp eax,-1` and
        // `cmp rax,0xffffffff` test SOCKET_ERROR; `cmp rax,-1` does not.
        if (expectedBits == UINT32_MAX) {
            equal = failure;
            // A not-equal predicate alone does not prove nonnegative: keep
            // other negative values conservative even when -1 is the API's
            // documented sentinel.
            different = NetworkReturnDisposition::Indeterminate;
        }
        break;
    case NetworkReturnSuccessRule::NotInvalidSocket:
        if (expectedBits == operandMask) {
            equal = failure;
            different = NetworkReturnDisposition::Success;
        }
        break;
    case NetworkReturnSuccessRule::HResultSucceeded:
        break;
    }
    if (zeroBranch) assign(equal, different);
    else assign(different, equal);
    return result;
}


} // namespace ds::detail
