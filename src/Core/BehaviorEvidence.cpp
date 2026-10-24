#include "BehaviorEvidence.h"
#include "BinaryFile.h"
#include "DataFlow.h"
#include "Decompiler.h"
#include "InstructionReference.h"
#include <cctype>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {
bool addChecked(int64_t a, int64_t b, int64_t& out) {
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) return false;
    out = a + b; return true;
}
bool multiplyChecked(int64_t a, int64_t b, int64_t& out) {
    if (!a || !b) { out = 0; return true; }
    if (a == INT64_MIN || b == INT64_MIN) {
        if (a == 1) { out = b; return true; }
        if (b == 1) { out = a; return true; }
        return false;
    }
    const uint64_t aa = static_cast<uint64_t>(a < 0 ? -a : a);
    const uint64_t bb = static_cast<uint64_t>(b < 0 ? -b : b);
    if (aa > static_cast<uint64_t>(INT64_MAX) / bb) return false;
    out = a * b; return true;
}
std::string hex(uint64_t va) { std::ostringstream out; out << std::hex << va; return out.str(); }
std::string lower(std::string text) {
    for (char& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return text;
}
std::string searchKey(const std::string& text) {
    std::string key;
    for (unsigned char c : text) if (std::isalnum(c)) key += static_cast<char>(std::tolower(c));
    return key;
}
std::string entryToken(uint64_t f, const std::string& storage) { return "@" + hex(f) + ":" + storage + ";"; }
void limitation(BehaviorReport& report, const std::string& text) {
    report.complete = false;
    if (report.limitations.size() < 32 &&
        std::find(report.limitations.begin(), report.limitations.end(), text) == report.limitations.end())
        report.limitations.push_back(text);
}
BehaviorLimits bounded(BehaviorLimits limits) {
    limits.maxFunctions = std::clamp<size_t>(limits.maxFunctions, 1, 256);
    limits.maxInstructionsPerFunction = std::clamp<size_t>(limits.maxInstructionsPerFunction, 1, 8192);
    limits.maxTotalInstructions = std::clamp<size_t>(limits.maxTotalInstructions, 1, 131072);
    limits.maxOperations = std::clamp<size_t>(limits.maxOperations, 1, 32768);
    limits.maxSubjects = std::clamp<size_t>(limits.maxSubjects, 1, 2048);
    limits.maxCandidates = std::clamp<size_t>(limits.maxCandidates, 1, 2048);
    limits.maxDepth = std::min<size_t>(limits.maxDepth, 4);
    limits.maxDataFlowSteps = std::clamp<size_t>(limits.maxDataFlowSteps, 64, 131072);
    return limits;
}

// Affine expressions retain a semantic family key and a separate exact value
// key. Two loads of playerIndex describe the same family, but cannot prove an
// individual read-modify-write after an intervening memory mutation.
struct Atom {
    std::string key, exact;
    int64_t scale = 1;
    bool operator==(const Atom&) const = default;
};
struct Expression {
    bool valid = false;
    int64_t constant = 0;
    std::vector<Atom> terms;
};
Expression constant(int64_t value) { return {true, value, {}}; }
Expression atom(std::string key, std::string exact = {}) {
    if (exact.empty()) exact = key;
    return {true, 0, {{std::move(key), std::move(exact), 1}}};
}
Expression combine(Expression a, const Expression& b, int64_t scale = 1) {
    if (!a.valid || !b.valid || a.terms.size() + b.terms.size() > 8) return {};
    int64_t number = 0;
    if (!multiplyChecked(b.constant, scale, number) || !addChecked(a.constant, number, a.constant)) return {};
    for (const auto& term : b.terms) {
        if (!multiplyChecked(term.scale, scale, number)) return {};
        auto found = std::find_if(a.terms.begin(), a.terms.end(), [&](const Atom& existing) {
            return existing.key == term.key && existing.exact == term.exact;
        });
        if (found == a.terms.end()) a.terms.push_back({term.key, term.exact, number});
        else if (!addChecked(found->scale, number, found->scale)) return {};
    }
    a.terms.erase(std::remove_if(a.terms.begin(), a.terms.end(), [](const auto& term) { return term.scale == 0; }), a.terms.end());
    std::sort(a.terms.begin(), a.terms.end(), [](const auto& left, const auto& right) {
        return std::tie(left.key, left.exact) < std::tie(right.key, right.exact);
    });
    return a;
}
std::string expressionKey(const Expression& e, bool exact = false) {
    if (!e.valid) return {};
    std::string key = std::to_string(e.constant);
    for (const auto& term : e.terms) {
        key += "+" + std::to_string(term.scale) + "*(" + (exact ? term.exact : term.key) + ")";
        if (key.size() > 2048) return {};
    }
    return key;
}
BehaviorFieldIdentity fieldOf(const Expression& address, uint16_t width, uint64_t function) {
    BehaviorFieldIdentity field;
    if (!address.valid || !width || width > 64 || expressionKey(address).empty()) return field;
    field.displacement = address.constant; field.widthBits = width;
    if (address.terms.empty()) { field.global = true; field.root = "global"; }
    else {
        // Prefer the non-index pointer term. Terms originating in a memory load
        // are retained structurally; a load of a global object pointer is shared.
        auto root = std::find_if(address.terms.begin(), address.terms.end(), [](const auto& term) {
            return term.scale == 1;
        });
        if (root == address.terms.end()) {
            field.global = true; field.root = "global";
            for (const auto& term : address.terms) field.indices.push_back({term.key, term.scale});
        } else {
            field.root = root->key;
            for (const auto& term : address.terms) if (&term != &*root)
                field.indices.push_back({term.key, term.scale});
        }
        const std::string key = expressionKey(address);
        field.rootFunctionVA = key.find('@') == std::string::npos ? 0 : function;
    }
    field.valid = true; return field;
}
std::string fieldKey(const BehaviorFieldIdentity& field) {
    if (!field.valid) return {};
    std::string result = std::to_string(field.widthBits) + ":" + field.root + ":" + std::to_string(field.displacement);
    for (const auto& index : field.indices) result += ":" + std::to_string(index.scale) + "*(" + index.value + ")";
    return result;
}
std::string entityName(const std::string& text) {
    if (text.size() < 3 || text.size() > 64) return {};
    std::vector<std::string> words;
    std::string word;
    for (size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = text[i];
        if (std::isalpha(c) || std::isdigit(c)) {
            if (std::isupper(c) && !word.empty() && std::islower(static_cast<unsigned char>(text[i - 1]))) {
                words.push_back(word); word.clear();
            }
            word += static_cast<char>(c);
        } else if (c == '_' || c == ' ' || c == '-') {
            if (!word.empty()) { words.push_back(word); word.clear(); }
        } else return {}; // messages, format strings and file paths are not entities
    }
    if (!word.empty()) words.push_back(word);
    if (words.empty() || words.size() > 4) return {};
    static const std::set<std::string> noise = {"yes", "no", "true", "false", "ok", "cancel", "error", "failed", "success", "warning", "none", "unknown", "enabled", "disabled", "loading", "please", "not", "cannot", "invalid"};
    std::string result;
    for (auto value : words) {
        if (noise.count(lower(value)) || !std::isalpha(static_cast<unsigned char>(value.front()))) return {};
        value[0] = static_cast<char>(std::toupper(static_cast<unsigned char>(value[0])));
        if (!result.empty()) result += '_';
        result += value;
    }
    return result;
}
struct Value {
    Expression expression;
    BehaviorFieldIdentity loadedField;
    std::string loadedAddress;
    uint32_t memory = 0;
    uint16_t width = 0;
    Expression delta = constant(0);
    bool arithmetic = false;
};
struct Binding { std::string formal, actual; uint64_t callVA = 0, callerVA = 0; };
struct FunctionFacts {
    ControlFlowGraph graph;
    DecompileIRFunction ir;
    std::unordered_map<uint32_t, const DecompileIROperation*> producers;
    std::unordered_map<uint64_t, const DecompileIROperation*> at;
    std::unordered_map<uint64_t, X86StackInstructionCoordinate> stack;
    std::unordered_map<uint32_t, Value> cache;
    std::unordered_set<uint32_t> visiting;
    std::vector<char> reachable;
    std::vector<Binding> bindings;
    std::vector<size_t> operations;
    const std::unordered_map<uint64_t, FunctionFacts*>* functions = nullptr;
    std::set<std::string> provedPreserved;
    Value getterResult;
    size_t steps = 0;
    bool exhausted = false;
    bool behaviorComplete = true;
    Arch arch = Arch::X86;
    const BehaviorAnalysisOptions* options = nullptr;
    BehaviorLimits limits;

    Value evaluate(uint32_t id, size_t depth = 0) {
        if (!id || id > ir.values.size() || depth > 48 || ++steps > limits.maxDataFlowSteps ||
            (options->cancelled && options->cancelled())) { exhausted = true; return {}; }
        if (const auto found = cache.find(id); found != cache.end()) return found->second;
        if (!visiting.insert(id).second) return {};
        const auto& input = ir.values[id - 1];
        Value result;
        if (input.kind == DecompileIRValueKind::Constant && input.constantValid && input.constant <= INT64_MAX)
            result.expression = constant(static_cast<int64_t>(input.constant));
        else if (input.kind == DecompileIRValueKind::Undefined &&
                 input.hasRegisterLocation && input.location.offsetBits == 0) {
            const auto& reg = input.location.storage;
            if (input.origin.valid && functions) {
                const auto producer = producers.find(id);
                if (producer != producers.end() && producer->second->directCalleeValid) {
                    const auto callee = functions->find(producer->second->directCallee);
                    if (callee != functions->end()) {
                        if (callee->second->provedPreserved.count(reg)) {
                            for (const auto& binding : producer->second->registers)
                                if (binding.slice.storage == reg && binding.input)
                                    result = evaluate(binding.input, depth + 1);
                        } else if (reg == (arch == Arch::X86 ? "eax" : "rax") && callee->second->getterResult.expression.valid) {
                            result = getterAtCall(*producer->second, *callee->second, depth + 1);
                        }
                    }
                }
            }
            if (reg != "esp" && reg != "rsp" && reg != "ebp" && reg != "rbp")
                if (!result.expression.valid) result.expression = atom(entryToken(graph.funcStart, input.origin.valid
                    ? "opaque_" + hex(input.origin.va) + "_" + reg : reg));
            result.width = input.location.widthBits;
        } else if (input.kind == DecompileIRValueKind::Phi) {
            bool first = true;
            for (const auto& edge : input.phiInputs) {
                if (edge.value == id) continue;
                if (edge.externalEntry && (edge.blockIndex >= graph.blocks.size() ||
                    graph.blocks[edge.blockIndex].start != graph.funcStart)) { result = {}; first = false; break; }
                const auto value = evaluate(edge.value, depth + 1);
                if (first) { result = value; first = false; }
                else if (expressionKey(result.expression, true) != expressionKey(value.expression, true)) { result = {}; break; }
            }
        } else if (const auto found = producers.find(id); found != producers.end()) {
            const auto& operation = *found->second;
            const auto& operands = operation.machine.operands;
            const auto code = operation.machine.opcode;
            const auto& instruction = graph.blocks[operation.blockIndex].insns[operation.instructionIndex];
            bool exactWrite = false;
            for (const auto& binding : operation.registers)
                if (binding.output == id && !binding.preservesUnwrittenBits) exactWrite = true;
            if (exactWrite && !operation.machine.predicated && !operation.machine.repeated &&
                !operation.machine.unknownRegisterEffects && !operands.empty() &&
                operands.front().decoded.kind == OperandKind::Register) {
                if ((code == IntermediateOpcode::Copy || code == IntermediateOpcode::ZeroExtend ||
                     code == IntermediateOpcode::SignExtend) && operands.size() == 2) {
                    result = operand(operation, 1, depth + 1);
                    if (code != IntermediateOpcode::Copy && result.expression.valid) {
                        // Signed and unsigned extension can select different
                        // elements. Keep the conversion in both identity keys.
                        const std::string conversion = std::string(code == IntermediateOpcode::SignExtend ? "sext" : "zext") +
                            std::to_string(operands[1].decoded.widthBits) + "to" + std::to_string(operands[0].decoded.widthBits);
                        result.expression = atom(conversion + "(" + expressionKey(result.expression) + ")",
                            conversion + "(" + expressionKey(result.expression, true) + ")");
                        result.loadedField = {}; result.arithmetic = false;
                    }
                } else if (code == IntermediateOpcode::Address && operands.size() == 2) {
                    result.expression = address(operation, operands[1].decoded, depth + 1);
                } else if (code == IntermediateOpcode::Add || code == IntermediateOpcode::Subtract) {
                    result = operand(operation, 0, depth + 1);
                    Value rhs;
                    rhs.expression = constant(1);
                    if (operands.size() >= 2) rhs = operand(operation, 1, depth + 1);
                    const int64_t sign = code == IntermediateOpcode::Subtract ? -1 : 1;
                    result.expression = combine(result.expression, rhs.expression, sign);
                    result.delta = combine(result.delta, rhs.expression, sign);
                    result.arithmetic = true;
                    if (!result.expression.valid || result.width != operands.front().decoded.widthBits) result.loadedField = {};
                } else if (code == IntermediateOpcode::Xor && operands.size() == 2 &&
                           operands[0].decoded.registerName == operands[1].decoded.registerName) {
                    result.expression = constant(0);
                } else if ((instruction.mnemonic == "shl" || instruction.mnemonic == "sal" || instruction.mnemonic == "imul") && operands.size() >= 2) {
                    const size_t source = operands.size() == 3 ? 1 : 0;
                    const auto amount = operand(operation, operands.size() - 1, depth + 1);
                    result = operand(operation, source, depth + 1);
                    if (!amount.expression.valid || !amount.expression.terms.empty()) result = {};
                    else {
                        int64_t scale = amount.expression.constant;
                        if (instruction.mnemonic != "imul") {
                            if (scale < 0 || scale > 3) result = {};
                            else scale = int64_t{1} << scale;
                        }
                        result.expression = combine(constant(0), result.expression, scale);
                        result.loadedField = {}; result.arithmetic = false;
                    }
                }
                result.width = operands.front().decoded.widthBits;
            }
        }
        visiting.erase(id);
        cache.emplace(id, result);
        return result;
    }
    Value reg(const DecompileIROperation& operation, const std::string& name, uint16_t width, size_t depth) {
        const auto slice = DescribeRegisterSlice(name, width, arch);
        if (slice.offsetBits) return {};
        for (const auto& binding : operation.registers) {
            if (binding.slice.storage != slice.storage || !binding.input) continue;
            Value value = evaluate(binding.input, depth + 1);
            if (slice.widthBits && value.width && slice.widthBits != value.width) {
                value.loadedField = {}; value.arithmetic = false;
                // Truncating a pointer or counter cannot preserve its affine identity.
                if (slice.widthBits < value.width) value.expression = {};
            }
            return value;
        }
        return {};
    }
    Value getterAtCall(const DecompileIROperation& call, const FunctionFacts& callee, size_t depth) {
        Value result = callee.getterResult;
        if (!result.expression.valid) return {};
        std::map<std::string, std::string> replacements;
        const std::vector<std::string> argumentRegisters = arch == Arch::X86
            ? std::vector<std::string>{"ecx"} : std::vector<std::string>{"rcx", "rdx", "r8", "r9"};
        for (const auto& name : argumentRegisters) {
            const auto value = reg(call, name, arch == Arch::X86 ? 32 : 64, depth + 1);
            if (value.expression.valid && !value.expression.constant && value.expression.terms.size() == 1 &&
                value.expression.terms[0].scale == 1)
                replacements.emplace(entryToken(callee.graph.funcStart, name), value.expression.terms[0].key);
        }
        for (auto& term : result.expression.terms) {
            for (const auto& [from, to] : replacements) {
                size_t at = 0;
                while ((at = term.key.find(from, at)) != std::string::npos) {
                    term.key.replace(at, from.size(), to); at += to.size();
                    if (term.key.size() > 2048) return {};
                }
            }
            if (term.key.find("@" + hex(callee.graph.funcStart) + ":") != std::string::npos) return {};
            term.exact = term.key + "#return" + hex(call.machine.sourceVA);
        }
        // Returned expression supports address/argument lineage. It cannot
        // grant read-modify-write across the caller's conservative memory barrier.
        result.loadedField = {}; result.loadedAddress.clear(); result.arithmetic = false;
        return result;
    }
    Expression address(const DecompileIROperation& operation, const TypedOperand& memory, size_t depth) {
        if (memory.kind != OperandKind::Memory) return {};
        // Native Windows x86/x64 uses flat DS/ES/SS. Zydis retains those default
        // segment names even without a prefix; FS/GS thread bases are not FILE VAs.
        const std::string segment = lower(memory.segmentRegister);
        if (!segment.empty() && segment != "ds" && segment != "es" && segment != "ss") return {};
        const auto& instruction = graph.blocks[operation.blockIndex].insns[operation.instructionIndex];
        uint64_t absolute = 0;
        if (TryGetStaticMemoryAddress(instruction, memory, absolute) && absolute <= INT64_MAX)
            return constant(static_cast<int64_t>(absolute));
        if (memory.pcRelative) return {};
        Expression result = constant(memory.displacementValid ? memory.displacement : 0);
        if (!memory.baseRegister.empty())
            result = combine(result, reg(operation, memory.baseRegister, arch == Arch::X86 ? 32 : 64, depth + 1).expression);
        if (!memory.indexRegister.empty()) {
            if (memory.scale != 1 && memory.scale != 2 && memory.scale != 4 && memory.scale != 8) return {};
            result = combine(result, reg(operation, memory.indexRegister, arch == Arch::X86 ? 32 : 64, depth + 1).expression, memory.scale);
        }
        return result;
    }
    Value operand(const DecompileIROperation& operation, size_t index, size_t depth = 0) {
        if (index >= operation.machine.operands.size() || depth > 48) return {};
        const auto& op = operation.machine.operands[index].decoded;
        Value result; result.width = op.widthBits;
        if (op.kind == OperandKind::Register) return reg(operation, op.registerName, op.widthBits, depth + 1);
        if (op.kind == OperandKind::Immediate) {
            uint64_t bits = op.immediate;
            if (op.immediateSigned && op.widthBits && op.widthBits < 64 &&
                (bits & (uint64_t{1} << (op.widthBits - 1)))) bits |= ~((uint64_t{1} << op.widthBits) - 1);
            if (bits <= INT64_MAX || op.immediateSigned) result.expression = constant(static_cast<int64_t>(bits));
            return result;
        }
        if (op.kind != OperandKind::Memory) return {};
        if (const auto found = stack.find(operation.machine.sourceVA); found != stack.end())
            for (const auto& coordinate : found->second.operands)
                if (coordinate.operandIndex == index && coordinate.incomingValue && coordinate.entryEspOffset >= 4 &&
                    coordinate.entryEspOffset <= 256 && coordinate.entryEspOffset % 4 == 0 && coordinate.widthBits == 32) {
                    result.expression = atom(entryToken(graph.funcStart, "stack" + std::to_string(coordinate.entryEspOffset)));
                    return result;
                }
        const Expression location = address(operation, op, depth + 1);
        result.loadedField = fieldOf(location, op.widthBits, graph.funcStart);
        result.loadedAddress = expressionKey(location, true);
        if (result.loadedField.valid && !result.loadedAddress.empty()) {
            const std::string key = "load" + std::to_string(op.widthBits) + "(" + expressionKey(location) + ")";
            result.expression = atom(key, key + "#" + std::to_string(operation.memoryInput));
            result.memory = operation.memoryInput;
        }
        return result;
    }
};

bool closedReturningScope(const FunctionFacts& facts) {
    if (!facts.graph.complete) return false;
    for (uint64_t root : facts.graph.roots) if (root != facts.graph.funcStart) return false;
    bool returned = false;
    for (size_t b = 0; b < facts.graph.blocks.size(); ++b) {
        if (!facts.reachable[b]) continue;
        const auto& block = facts.graph.blocks[b];
        if (block.insns.empty()) return false;
        const auto& transfer = BlockTransferInstruction(block);
        const auto ownsTarget = [&](uint64_t target) {
            return std::any_of(block.succ.begin(), block.succ.end(), [&](size_t next) {
                return next < facts.graph.blocks.size() && facts.graph.blocks[next].start == target;
            });
        };
        for (size_t next : block.succ) if (next >= facts.graph.blocks.size()) return false;
        if (InstructionIsReturn(transfer)) {
            if (!block.succ.empty()) return false;
            returned = true;
            continue;
        }
        // A complete CFG may deliberately end at a tail call or an external
        // branch. Neither proves what that omitted destination does to registers.
        if (block.succ.empty() || block.isNoReturnCall) return false;
        if (transfer.flow.kind == FlowKind::IndirectBranch || transfer.flow.kind == FlowKind::Switch) return false;
        if (InstructionEndsBlock(transfer) && !InstructionIsCall(transfer)) {
            uint64_t target = 0;
            if (!TryGetDirectTarget(transfer, target) || !ownsTarget(target)) return false;
            if (transfer.flow.kind == FlowKind::ConditionalBranch && block.succ.size() < 2) return false;
        }
        if (block.fallthroughTargetValid && !ownsTarget(block.fallthroughTarget)) return false;
    }
    return returned;
}

void proveCallSummaries(const std::vector<std::unique_ptr<FunctionFacts>>& all,
    const std::unordered_map<uint64_t, FunctionFacts*>& functions, size_t depth) {
    for (size_t round = 0; round <= depth; ++round) {
        bool changed = false;
        for (const auto& facts : all) {
            if (facts->options->cancelled && facts->options->cancelled()) return;
            if (!closedReturningScope(*facts)) continue;
            const std::vector<std::string> registers = facts->arch == Arch::X86
                ? std::vector<std::string>{"eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"}
                : std::vector<std::string>{"rax", "rcx", "rdx", "rbx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
            for (const auto& name : registers) {
                if (facts->provedPreserved.count(name)) continue;
                bool preserved = true, returns = false;
                for (size_t b = 0; b < facts->ir.blocks.size() && preserved; ++b) {
                    if (!facts->reachable[b]) continue;
                    for (const auto& operation : facts->ir.blocks[b].operations) {
                        returns |= operation.machine.opcode == IntermediateOpcode::Return;
                        if (operation.machine.opcode == IntermediateOpcode::Call) {
                            const auto callee = operation.directCalleeValid ? functions.find(operation.directCallee) : functions.end();
                            if (callee == functions.end() || !callee->second->provedPreserved.count(name)) { preserved = false; break; }
                            continue;
                        }
                        if (operation.machine.unknownRegisterEffects && operation.machine.opcode != IntermediateOpcode::Return &&
                            operation.machine.opcode != IntermediateOpcode::Branch) { preserved = false; break; }
                        for (const auto& binding : operation.registers)
                            if (binding.writes && binding.slice.storage == name) preserved = false;
                    }
                }
                if (preserved && returns) { facts->provedPreserved.insert(name); changed = true; }
            }
        }
        if (!changed) break;
    }
    for (const auto& facts : all) {
        if (facts->options->cancelled && facts->options->cancelled()) return;
        if (!closedReturningScope(*facts)) continue;
        bool pure = true, sawReturn = false;
        Value returned;
        for (size_t b = 0; b < facts->ir.blocks.size() && pure; ++b) {
            if (!facts->reachable[b]) continue;
            for (const auto& operation : facts->ir.blocks[b].operations) {
                const bool transfer = operation.machine.opcode == IntermediateOpcode::Return || operation.machine.opcode == IntermediateOpcode::Branch;
                if (operation.machine.opcode == IntermediateOpcode::Call || operation.machine.writesMemory ||
                    (!transfer && operation.machine.unknownMemoryEffects) || operation.machine.repeated || operation.machine.predicated) { pure = false; break; }
                if (operation.machine.opcode != IntermediateOpcode::Return) continue;
                auto value = facts->reg(operation, facts->arch == Arch::X86 ? "eax" : "rax", facts->arch == Arch::X86 ? 32 : 64, 0);
                if (!value.expression.valid || (sawReturn && expressionKey(value.expression) != expressionKey(returned.expression))) { pure = false; break; }
                returned = std::move(value); sawReturn = true;
            }
        }
        if (pure && sawReturn) facts->getterResult = std::move(returned);
        facts->cache.clear(); facts->visiting.clear(); facts->steps = 0;
    }
}

bool reachableFrom(const FunctionFacts& facts, size_t start, size_t target, size_t budget = 256) {
    std::deque<size_t> pending{start}; std::set<size_t> seen;
    while (!pending.empty() && budget--) {
        const size_t block = pending.front(); pending.pop_front();
        if (block == target) return true;
        if (block >= facts.graph.blocks.size() || !seen.insert(block).second) continue;
        for (size_t next : facts.graph.blocks[block].succ) pending.push_back(next);
    }
    return false;
}
std::vector<std::pair<uint64_t, std::string>> stringsAt(const Instruction& instruction,
    const BehaviorAnalysisOptions& options) {
    std::vector<std::pair<uint64_t, std::string>> result;
    if (!options.stringFor || InstructionIsCall(instruction) || InstructionEndsBlock(instruction)) return result;
    for (const auto& operand : instruction.typedOperands) {
        uint64_t target = 0; bool valid = false;
        if (operand.kind == OperandKind::Immediate && OperandReads(operand.access)) { target = operand.immediate; valid = true; }
        else if (operand.kind == OperandKind::Memory && instruction.mnemonic == "lea")
            valid = TryGetStaticMemoryAddress(instruction, operand, target);
        if (valid) {
            std::string text = options.stringFor(target);
            if (!entityName(text).empty()) result.emplace_back(target, std::move(text));
        }
    }
    return result;
}
void collectSubjects(FunctionFacts& facts, BehaviorReport& report) {
    const auto& options = *facts.options;
    for (size_t branchBlock = 0; branchBlock < facts.ir.blocks.size(); ++branchBlock) {
        if (!facts.reachable[branchBlock]) continue;
        const auto& block = facts.ir.blocks[branchBlock];
        if (block.successors.size() != 2 || block.operations.size() < 2) continue;
        const auto& branch = block.operations.back();
        if (branch.machine.flow.kind != FlowKind::ConditionalBranch) continue;
        const DecompileIROperation* compare = nullptr;
        for (size_t i = block.operations.size() - 1; i-- > 0;) {
            const auto& operation = block.operations[i];
            if (!operation.machine.flagsWritten && !operation.machine.unknownFlagEffects) continue;
            if (operation.machine.opcode == IntermediateOpcode::Compare || operation.machine.opcode == IntermediateOpcode::Test) compare = &operation;
            break;
        }
        if (!compare || compare->machine.operands.size() != 2) continue;
        auto lhs = facts.operand(*compare, 0), rhs = facts.operand(*compare, 1);
        Value tested;
        // A nonzero enum/state comparison names one value, not the whole field.
        // Only an enabled/nonzero/positive field predicate grounds this noun.
        if (lhs.loadedField.valid && rhs.expression.valid && rhs.expression.terms.empty() && rhs.expression.constant == 0) tested = lhs;
        else if (rhs.loadedField.valid && lhs.expression.valid && lhs.expression.terms.empty() && lhs.expression.constant == 0) tested = rhs;
        else if (compare->machine.opcode == IntermediateOpcode::Test && lhs.loadedField.valid &&
                 lhs.loadedAddress == rhs.loadedAddress && lhs.memory == rhs.memory) tested = lhs;
        if (!tested.loadedField.valid || tested.arithmetic) continue;
        for (size_t target : block.successors) {
            if (target >= facts.graph.blocks.size()) continue;
            if (!facts.reachable[target]) continue;
            const bool armA = reachableFrom(facts, block.successors[0], target);
            const bool armB = reachableFrom(facts, block.successors[1], target);
            if (armA == armB) continue;
            // A second decision between this predicate and the text can select
            // a different field. Restrict the proof to the immediate selected block.
            if (target != block.successors[0] && target != block.successors[1]) continue;
            for (const auto& instruction : facts.graph.blocks[target].insns) {
                for (const auto& [stringVA, text] : stringsAt(instruction, options)) {
                    if (report.subjects.size() >= facts.limits.maxSubjects) { limitation(report, "Entity evidence limit reached."); return; }
                    BehaviorSubjectEvidence subject;
                    subject.field = tested.loadedField; subject.entity = entityName(text);
                    subject.functionVA = facts.graph.funcStart; subject.instructionVA = compare->machine.sourceVA;
                    subject.stringVA = stringVA; subject.stringVAValid = true;
                    subject.evidence = "The decoded field predicate selects the branch referencing \"" + text + "\"; this grounds an entity candidate, not a recovered source member name.";
                    subject.path = {{compare->machine.sourceVA, facts.graph.funcStart, "Tests this exact indexed field"},
                        {branch.machine.sourceVA, facts.graph.funcStart, "Conditional branch selects the text arm"},
                        {instruction.address, facts.graph.funcStart, "References " + text}};
                    report.subjects.push_back(std::move(subject));
                }
            }
        }
    }
}

BehaviorOperationKind deltaKind(const Expression& delta) {
    if (!delta.valid || !delta.terms.empty() || !delta.constant) return BehaviorOperationKind::Adjust;
    return delta.constant > 0 ? BehaviorOperationKind::Increment : BehaviorOperationKind::Decrement;
}
void collectOperations(FunctionFacts& facts, BehaviorReport& report) {
    for (size_t b = 0; b < facts.ir.blocks.size(); ++b) {
        if (!facts.reachable[b]) continue;
        for (const auto& operation : facts.ir.blocks[b].operations) {
            const auto code = operation.machine.opcode;
            if (operation.machine.writesMemory) {
                const bool explicitWrite = std::any_of(operation.machine.operands.begin(), operation.machine.operands.end(), [](const auto& operand) {
                    return operand.decoded.kind == OperandKind::Memory && OperandWrites(operand.decoded.access);
                });
                const auto& instruction = facts.graph.blocks[b].insns[operation.instructionIndex];
                const auto coordinate = facts.stack.find(operation.machine.sourceVA);
                const bool knownPrivatePush = instruction.mnemonic == "push" && facts.arch == Arch::X86 &&
                    operation.machine.typedOperandsAvailable && operation.machine.operands.size() == 1 &&
                    (operation.machine.operands[0].decoded.kind == OperandKind::Register ||
                     operation.machine.operands[0].decoded.kind == OperandKind::Immediate) &&
                    coordinate != facts.stack.end() && coordinate->second.stackValid;
                if (!operation.machine.typedOperandsAvailable || (!explicitWrite && !knownPrivatePush))
                    facts.behaviorComplete = false;
            }
            if (operation.machine.repeated || operation.machine.predicated || !operation.machine.typedOperandsAvailable ||
                code == IntermediateOpcode::Address) continue;
            for (size_t oi = 0; oi < operation.machine.operands.size(); ++oi) {
                const auto& operand = operation.machine.operands[oi].decoded;
                if (operand.kind != OperandKind::Memory || operand.access == OperandAccess::None) continue;
                const Expression address = facts.address(operation, operand, 0);
                auto field = fieldOf(address, operand.widthBits, facts.graph.funcStart);
                if (!field.valid) {
                    if (OperandWrites(operand.access)) {
                        facts.behaviorComplete = false;
                        limitation(report, "A typed write has unresolved field identity; the containing function cannot receive a narrow operation name.");
                    }
                    continue;
                }
                if (report.operations.size() >= facts.limits.maxOperations) {
                    facts.behaviorComplete = false;
                    limitation(report, "Behavior operation limit reached.");
                    return;
                }
                BehaviorOperation observation;
                observation.functionVA = facts.graph.funcStart; observation.instructionVA = operation.machine.sourceVA;
                observation.field = std::move(field); observation.instruction = operation.machine.instructionText;
                observation.kind = BehaviorOperationKind::Read;
                observation.exact = true;
                observation.evidence = "Decoder-typed memory operand with exact affine address provenance.";
                if (OperandWrites(operand.access)) {
                    observation.kind = BehaviorOperationKind::Set;
                    if (oi == 0 && (code == IntermediateOpcode::Add || code == IntermediateOpcode::Subtract) && OperandReads(operand.access)) {
                        auto delta = operation.machine.operands.size() > 1 ? facts.operand(operation, 1).expression : constant(1);
                        if (code == IntermediateOpcode::Subtract) delta = combine(constant(0), delta, -1);
                        observation.kind = deltaKind(delta);
                        observation.constantDeltaValid = delta.valid && delta.terms.empty();
                        observation.constantDelta = delta.constant;
                        observation.evidence = "The decoder proves read-modify-write of this exact field; delta sign determines increment/decrement, otherwise adjust.";
                    } else if (oi == 0 && code == IntermediateOpcode::Copy && operation.machine.operands.size() == 2) {
                        const auto value = facts.operand(operation, 1);
                        if (value.arithmetic && value.loadedField.valid && value.width == operand.widthBits &&
                            value.loadedAddress == expressionKey(address, true) && value.memory == operation.memoryInput) {
                            observation.kind = deltaKind(value.delta);
                            observation.constantDeltaValid = value.delta.valid && value.delta.terms.empty();
                            observation.constantDelta = value.delta.constant;
                            observation.evidence = "A same-width load of this exact address reaches arithmetic and this store with the same memory version.";
                        } else {
                            observation.exact = value.expression.valid;
                            observation.evidence = value.expression.valid ? "A proved value is assigned to this field; no read-modify-write is implied." :
                                "The destination is exact, but the assigned value is unresolved.";
                        }
                    } else {
                        observation.exact = false;
                        observation.evidence = "A write destination is known; this operation is not a supported setter or arithmetic transformation.";
                    }
                }
                facts.operations.push_back(report.operations.size());
                report.operations.push_back(std::move(observation));
            }
        }
    }
}

void collectBindings(FunctionFacts& facts, const std::unordered_set<uint64_t>& entries) {
    for (size_t b = 0; b < facts.ir.blocks.size(); ++b) {
        if (!facts.reachable[b]) continue;
        const auto& block = facts.ir.blocks[b];
        for (size_t i = 0; i < block.operations.size(); ++i) {
            const auto& call = block.operations[i];
            if (!call.directCalleeValid || !entries.count(call.directCallee) || call.directCallee == facts.graph.funcStart) continue;
            const auto bind = [&](const std::string& formal, const Value& actual) {
                // Preserve exact unchanged roots; adjusted pointers need a richer
                // checked translation and are deliberately not aliased here.
                if (!actual.expression.valid || actual.expression.constant || actual.expression.terms.size() != 1 ||
                    actual.expression.terms[0].scale != 1 || facts.bindings.size() >= 4096) return;
                facts.bindings.push_back({entryToken(call.directCallee, formal), actual.expression.terms[0].key,
                    call.machine.sourceVA, facts.graph.funcStart});
            };
            if (facts.arch == Arch::X64) {
                for (const char* reg : {"rcx", "rdx", "r8", "r9"}) bind(reg, facts.reg(call, reg, 64, 0));
            } else {
                bind("ecx", facts.reg(call, "ecx", 32, 0));
                // A bounded PUSH chain may contain register-only argument setup.
                // Entry-ESP coordinates prove each pushed slot actually occupies
                // the corresponding outgoing position; calls/pivots stop the walk.
                size_t ordinal = 1;
                const auto callStack = facts.stack.find(call.machine.sourceVA);
                if (callStack == facts.stack.end() || !callStack->second.stackValid) continue;
                size_t distance = 0;
                for (size_t before = i; before > 0 && ordinal <= 8 && distance++ < 16;) {
                    const auto& push = block.operations[--before];
                    const auto& instruction = facts.graph.blocks[b].insns[push.instructionIndex];
                    if (instruction.mnemonic != "push") {
                        bool safeSetup = (push.machine.opcode == IntermediateOpcode::Copy ||
                            push.machine.opcode == IntermediateOpcode::Address || push.machine.opcode == IntermediateOpcode::Xor) &&
                            !push.machine.writesMemory && !push.machine.unknownRegisterEffects;
                        for (const auto& binding : push.registers)
                            if (binding.writes && (binding.slice.storage == "esp" || binding.slice.storage == "ebp")) safeSetup = false;
                        if (safeSetup) continue;
                        break;
                    }
                    if (push.machine.operands.size() != 1 || push.machine.operands[0].decoded.widthBits == 16) break;
                    const auto pushedStack = facts.stack.find(push.machine.sourceVA);
                    int64_t expected = 0;
                    if (pushedStack == facts.stack.end() || !pushedStack->second.stackValid ||
                        !addChecked(callStack->second.entryEspOffset, static_cast<int64_t>(4 * ordinal), expected) ||
                        pushedStack->second.entryEspOffset != expected) break;
                    bind("stack" + std::to_string(4 * ordinal++), facts.operand(push, 0));
                }
            }
        }
    }
}
std::string replaceAll(std::string value, const std::string& from, const std::string& to) {
    for (size_t at = 0; (at = value.find(from, at)) != std::string::npos;) {
        value.replace(at, from.size(), to); at += to.size();
        if (value.size() > 2048) return {};
    }
    return value;
}
void canonicalize(BehaviorFieldIdentity& field, const std::map<std::string, Binding>& aliases, size_t depth) {
    if (!field.valid) return;
    for (size_t step = 0; step < depth; ++step) {
        const std::string previous = fieldKey(field);
        for (const auto& [formal, binding] : aliases) {
            field.root = replaceAll(std::move(field.root), formal, binding.actual);
            for (auto& index : field.indices) index.value = replaceAll(std::move(index.value), formal, binding.actual);
            if (field.root.empty() || std::any_of(field.indices.begin(), field.indices.end(), [](const auto& index) { return index.value.empty(); })) {
                field.valid = false; return;
            }
        }
        if (previous == fieldKey(field)) break;
    }
    // rootFunctionVA is display ownership; expression tokens carry exact scope.
}

void collectTableSubjects(FunctionFacts& facts, BehaviorReport& report) {
    if (!facts.options->pointerFor || !facts.options->stringFor) return;
    const int64_t pointerBytes = facts.arch == Arch::X86 ? 4 : 8;
    for (size_t b = 0; b < facts.ir.blocks.size(); ++b) {
        if (!facts.reachable[b]) continue;
        for (const auto& operation : facts.ir.blocks[b].operations) {
            if (operation.machine.opcode != IntermediateOpcode::Copy || operation.machine.operands.size() != 2) continue;
            const auto& source = operation.machine.operands[1].decoded;
            if (source.kind != OperandKind::Memory || source.widthBits != pointerBytes * 8) continue;
            const auto table = facts.address(operation, source, 0);
            if (!table.valid || table.constant < 0 || table.terms.size() != 1 || table.terms[0].scale != pointerBytes) continue;
            // Require at least three contiguous noun-like names so random pointers
            // and a lone nearby string do not turn into a name table.
            std::vector<std::pair<uint64_t, std::string>> names;
            for (size_t n = 0; n < 32; ++n) {
                uint64_t pointer = 0;
                int64_t address = 0;
                if (!addChecked(table.constant, static_cast<int64_t>(n) * pointerBytes, address) ||
                    !facts.options->pointerFor(static_cast<uint64_t>(address), static_cast<uint16_t>(pointerBytes * 8), pointer)) break;
                const std::string text = facts.options->stringFor(pointer);
                auto name = entityName(text);
                if (name.empty() && !(n == 0 && lower(text) == "none")) break;
                names.emplace_back(pointer, std::move(name));
            }
            if (std::count_if(names.begin(), names.end(), [](const auto& name) { return !name.second.empty(); }) < 3) continue;
            for (size_t oi : facts.operations) {
                const auto& mutation = report.operations[oi];
                if (mutation.kind == BehaviorOperationKind::Read || !mutation.exact) continue;
                for (size_t term = 0; term < mutation.field.indices.size(); ++term) {
                    if (mutation.field.indices[term].value != table.terms[0].key) continue;
                    for (size_t index = 0; index < names.size(); ++index) {
                        if (names[index].second.empty()) continue;
                        if (report.subjects.size() >= facts.limits.maxSubjects) { limitation(report, "Entity evidence limit reached."); return; }
                        auto selected = mutation.field;
                        int64_t offset = 0;
                        if (!multiplyChecked(static_cast<int64_t>(index), selected.indices[term].scale, offset) ||
                            !addChecked(selected.displacement, offset, selected.displacement)) continue;
                        selected.indices.erase(selected.indices.begin() + static_cast<std::ptrdiff_t>(term));
                        BehaviorSubjectEvidence subject;
                        subject.field = std::move(selected); subject.entity = names[index].second;
                        subject.functionVA = facts.graph.funcStart; subject.instructionVA = operation.machine.sourceVA;
                        subject.stringVA = names[index].first; subject.stringVAValid = true;
                        subject.evidence = "The same proved index selects a FILE-backed name-table entry and this indexed write family; the selected element remains a candidate.";
                        subject.path = {{operation.machine.sourceVA, facts.graph.funcStart, "Uses a checked pointer table with the same index"},
                            {mutation.instructionVA, facts.graph.funcStart, "Indexed write family at selected element " + std::to_string(index)}};
                        report.subjects.push_back(std::move(subject));
                    }
                }
            }
        }
    }
}
} // namespace

const char* BehaviorOperationName(BehaviorOperationKind kind) {
    switch (kind) {
        case BehaviorOperationKind::Read: return "read";
        case BehaviorOperationKind::Set: return "setter";
        case BehaviorOperationKind::Adjust: return "adjust";
        case BehaviorOperationKind::Increment: return "increment";
        case BehaviorOperationKind::Decrement: return "decrement";
    }
    return "unknown";
}
bool BehaviorEntityText(const std::string& text) { return !entityName(text).empty(); }
std::string BehaviorFieldText(const BehaviorFieldIdentity& field) {
    if (!field.valid) return "unresolved field";
    std::string result = field.root;
    if (field.displacement) result += (field.displacement > 0 ? " + " : " - ") +
        (field.displacement == INT64_MIN ? std::string("9223372036854775808") : std::to_string(field.displacement < 0 ? -field.displacement : field.displacement));
    for (const auto& index : field.indices) result += " + " + std::to_string(index.scale) + " * " + index.value;
    return result + " (" + std::to_string(field.widthBits) + " bits)";
}

BehaviorReport AnalyzeBehaviorEvidence(const std::vector<BehaviorFunction>& functions,
    Arch arch, const BehaviorAnalysisOptions& options) {
    BehaviorReport report;
    if (!ArchIsX86_32Or64(arch)) { report.status = "Behavior tracing currently supports native x86/x64."; return report; }
    const BehaviorLimits limits = bounded(options.limits);
    const auto stopped = [&] {
        if (!options.cancelled || !options.cancelled()) return false;
        report = {}; report.cancelled = true; report.status = "Behavior tracing cancelled."; return true;
    };
    if (stopped()) return report;
    report.valid = true; report.complete = true;
    std::unordered_set<uint64_t> entries;
    for (size_t i = 0; i < std::min(functions.size(), limits.maxFunctions); ++i) entries.insert(functions[i].graph.funcStart);
    std::vector<std::unique_ptr<FunctionFacts>> all;
    std::unordered_map<uint64_t, bool> functionComplete;
    size_t total = 0;
    for (size_t f = 0; f < std::min(functions.size(), limits.maxFunctions); ++f) {
        if (stopped()) return report;
        size_t count = 0;
        for (const auto& block : functions[f].graph.blocks) count += block.insns.size();
        if (count > limits.maxInstructionsPerFunction || count > limits.maxTotalInstructions - total || functions[f].graph.blocks.size() > 4096) {
            limitation(report, "Decoded function/instruction scope exceeded the bounded budget."); continue;
        }
        total += count;
        auto facts = std::make_unique<FunctionFacts>();
        facts->graph = functions[f].graph; facts->arch = arch; facts->options = &options; facts->limits = limits;
        facts->behaviorComplete = facts->graph.complete;
        for (uint64_t root : facts->graph.roots) if (root != facts->graph.funcStart) facts->behaviorComplete = false;
        if (!facts->graph.complete) limitation(report, "One or more function CFGs are incomplete; missing behavior remains unknown.");
        // Explicit logical ABI inputs authorize bindings only where the callee
        // actually uses that entry lifetime. All call-clobber barriers remain.
        for (auto& block : facts->graph.blocks) for (auto& instruction : block.insns)
            if (InstructionIsCall(instruction)) {
                if (arch == Arch::X86) for (const char* reg : {"eax", "ecx", "edx", "ebx", "esi", "edi", "ebp"}) instruction.registersRead.push_back(reg);
                else for (const char* reg : {"rax", "rcx", "rdx", "rbx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"}) instruction.registersRead.push_back(reg);
            }
        facts->ir = BuildNormalizedDecompilerIR(facts->graph,
            {arch, arch == Arch::X86 ? DecompileABI::X86Cdecl : DecompileABI::Win64}, options.cancelled);
        if (arch == Arch::X86)
            for (auto& row : AnalyzeX86StackCoordinates(facts->graph, options.cancelled)) facts->stack.emplace(row.instructionVA, std::move(row));
        facts->reachable.assign(facts->graph.blocks.size(), false);
        std::deque<size_t> pending;
        for (size_t b = 0; b < facts->graph.blocks.size(); ++b)
            if (facts->graph.blocks[b].start == facts->graph.funcStart) pending.push_back(b);
        while (!pending.empty()) {
            const size_t b = pending.front(); pending.pop_front();
            if (b >= facts->reachable.size() || facts->reachable[b]) continue;
            facts->reachable[b] = true;
            for (size_t next : facts->graph.blocks[b].succ) pending.push_back(next);
        }
        for (const auto& block : facts->ir.blocks) for (const auto& operation : block.operations) {
            const bool supportedTransfer = operation.machine.opcode == IntermediateOpcode::Return ||
                operation.machine.opcode == IntermediateOpcode::Branch;
            if (!supportedTransfer && (operation.machine.unknownMemoryEffects || operation.machine.repeated ||
                operation.machine.predicated || operation.machine.unknownRegisterEffects))
                facts->behaviorComplete = false;
            facts->at[operation.machine.sourceVA] = &operation;
            if (facts->reachable[operation.blockIndex] && report.traceSites.size() < 1024) {
                if (operation.machine.sourceVA == facts->graph.funcStart)
                    report.traceSites.push_back({facts->graph.funcStart, operation.machine.sourceVA, BehaviorTraceSiteKind::Entry});
                if (report.traceSites.size() < 1024 && operation.machine.opcode == IntermediateOpcode::Call)
                    report.traceSites.push_back({facts->graph.funcStart, operation.machine.sourceVA, BehaviorTraceSiteKind::Call});
                else if (report.traceSites.size() < 1024 && operation.machine.opcode == IntermediateOpcode::Return)
                    report.traceSites.push_back({facts->graph.funcStart, operation.machine.sourceVA, BehaviorTraceSiteKind::Return});
            }
            for (auto id : operation.outputs) if (id <= facts->ir.values.size() && facts->ir.values[id - 1].hasRegisterLocation)
                facts->producers[id] = &operation;
        }
        all.push_back(std::move(facts));
    }
    std::unordered_map<uint64_t, FunctionFacts*> factByEntry;
    for (const auto& facts : all) factByEntry.emplace(facts->graph.funcStart, facts.get());
    for (const auto& facts : all) facts->functions = &factByEntry;
    proveCallSummaries(all, factByEntry, limits.maxDepth);
    for (const auto& facts : all) {
        if (stopped()) return report;
        facts->behaviorComplete = facts->behaviorComplete && closedReturningScope(*facts);
        collectOperations(*facts, report);
        collectSubjects(*facts, report);
        collectTableSubjects(*facts, report);
        collectBindings(*facts, entries);
        if (facts->exhausted) limitation(report, "A value-provenance budget was exhausted; unresolved relationships were not inferred.");
        functionComplete[facts->graph.funcStart] = facts->behaviorComplete && !facts->exhausted;
    }
    if (stopped()) return report;
    if (functions.size() > limits.maxFunctions) limitation(report, "Function scope limit reached.");
    for (size_t i = 0; i < std::min(options.namedFields.size(), limits.maxSubjects); ++i) {
        auto seed = options.namedFields[i];
        if (!seed.field.valid || seed.entity.empty() || seed.entity.size() > 64 ||
            seed.field.root.size() > 2048 || seed.field.indices.size() > 8 ||
            (!seed.analystSupplied && !seed.symbolSupplied)) continue;
        if (report.subjects.size() >= limits.maxSubjects) { limitation(report, "Entity evidence limit reached."); break; }
        seed.entity = entityName(seed.entity);
        if (!seed.entity.empty()) report.subjects.push_back(std::move(seed));
    }
    std::map<std::string, Binding> aliases;
    std::set<std::string> ambiguous;
    for (const auto& facts : all) for (const auto& binding : facts->bindings) {
        const auto [at, inserted] = aliases.emplace(binding.formal, binding);
        if (!inserted && at->second.actual != binding.actual) ambiguous.insert(binding.formal);
    }
    for (const auto& key : ambiguous) aliases.erase(key);
    // Cycles cannot confer object identity. Remove every edge in a cycle.
    for (auto it = aliases.begin(); it != aliases.end();) {
        std::set<std::string> visited{it->first}; std::string next = it->second.actual;
        bool cycle = false;
        for (size_t depth = 0; depth <= aliases.size(); ++depth) {
            const auto found = aliases.find(next); if (found == aliases.end()) break;
            if (!visited.insert(next).second) { cycle = true; break; }
            next = found->second.actual;
        }
        if (cycle) it = aliases.erase(it); else ++it;
    }
    for (auto& operation : report.operations) canonicalize(operation.field, aliases, limits.maxDepth);
    for (auto& subject : report.subjects) canonicalize(subject.field, aliases, limits.maxDepth);
    std::map<std::string, std::vector<const BehaviorSubjectEvidence*>> named;
    for (const auto& subject : report.subjects) if (subject.field.valid) named[fieldKey(subject.field)].push_back(&subject);
    std::set<std::pair<uint64_t, std::string>> added;
    for (const auto& operation : report.operations) {
        if (stopped()) return report;
        if (!operation.exact || !operation.field.valid) continue;
        if (operation.kind == BehaviorOperationKind::Read && std::any_of(report.operations.begin(), report.operations.end(), [&](const auto& other) {
            return other.functionVA == operation.functionVA && other.kind != BehaviorOperationKind::Read &&
                fieldKey(other.field) == fieldKey(operation.field);
        })) continue;
        const auto found = named.find(fieldKey(operation.field)); if (found == named.end()) continue;
        const auto* subject = found->second.front(); bool conflict = false;
        for (const auto* other : found->second) if (lower(other->entity) != lower(subject->entity)) conflict = true;
        if (conflict) { limitation(report, "Conflicting entity names refer to the same field; no name was selected."); continue; }
        if (!added.emplace(operation.functionVA, fieldKey(operation.field)).second) continue;
        FunctionNameCandidate candidate;
        candidate.functionVA = operation.functionVA; candidate.instructionVA = operation.instructionVA;
        candidate.entity = subject->entity; candidate.operation = operation.kind; candidate.field = operation.field;
        candidate.complete = functionComplete[operation.functionVA] &&
            (subject->analystSupplied || subject->symbolSupplied || functionComplete[subject->functionVA]);
        candidate.exactOperation = true;
        // Combine every observed write to the same family: a routine accepting
        // both positive and negative deltas is an adjuster, not an incrementer.
        for (const auto& other : report.operations) if (other.functionVA == operation.functionVA && other.kind != BehaviorOperationKind::Read) {
            if (fieldKey(other.field) != fieldKey(operation.field) || !other.exact) candidate.complete = false;
            else if (other.kind != candidate.operation) candidate.operation = BehaviorOperationKind::Adjust;
        }
        candidate.suggestedName = candidate.entity + "_" +
            (candidate.complete ? BehaviorOperationName(candidate.operation) : "handler");
        candidate.evidence = subject->evidence + " " + operation.evidence;
        if (!candidate.complete) candidate.evidence += " This identifies a supported operation inside a broader or incompletely inspected function.";
        candidate.confidence = candidate.complete ? 0.86f : 0.72f;
        candidate.path = subject->path;
        if (subject->functionVA != operation.functionVA)
            for (const auto& [formal, binding] : aliases)
                if (candidate.path.size() < 16) candidate.path.push_back({binding.callVA, binding.callerVA, "Exact unchanged direct-call argument binding in the inspected scope"});
        candidate.path.push_back({operation.instructionVA, operation.functionVA, std::string("Proved ") + BehaviorOperationName(operation.kind) + " operation"});
        report.candidates.push_back(std::move(candidate));
        if (report.candidates.size() >= limits.maxCandidates) { limitation(report, "Name-candidate limit reached."); break; }
    }
    std::sort(report.candidates.begin(), report.candidates.end(), [](const auto& a, const auto& b) {
        if (a.confidence != b.confidence) return a.confidence > b.confidence;
        return std::tie(a.functionVA, a.instructionVA, a.suggestedName) < std::tie(b.functionVA, b.instructionVA, b.suggestedName);
    });
    report.status = std::to_string(report.candidates.size()) + " evidence-backed name candidate(s); " +
        std::to_string(report.operations.size()) + " typed field operation(s).";
    if (!report.complete) report.status += " Partial scope; review limitations.";
    return report;
}

BehaviorReport BuildBehaviorEvidence(const BinaryFile& bin, IDisassembler& decoder, Arch arch,
    const BehaviorTraceRequest& request, const std::function<bool()>& cancelled) {
    BehaviorReport rejected;
    const BehaviorLimits limits = bounded(request.limits);
    const auto stopped = [&] { return (cancelled && cancelled()) ||
        (request.cancellation && request.cancellation->load(std::memory_order_acquire)); };
    if (stopped()) { rejected.cancelled = true; rejected.status = "Behavior tracing cancelled."; return rejected; }
    if (!ArchIsX86_32Or64(arch) || request.functions.size() > 100000 || request.namedFields.size() > 2048 || request.entity.size() > 128) {
        rejected.status = "Behavior tracing requires bounded native x86/x64 function ownership."; return rejected;
    }
    BehaviorAnalysisOptions options;
    options.limits = limits; options.cancelled = stopped; options.namedFields = request.namedFields;
    options.stringFor = [&bin](uint64_t va) {
        size_t available = 0; const auto* data = bin.ptrFromVA(va, available);
        if (!data) return std::string();
        std::string text;
        for (size_t i = 0; i < std::min<size_t>(available, 65); ++i) {
            if (!data[i]) return text;
            if (data[i] < 32 || data[i] > 126) return std::string();
            text += static_cast<char>(data[i]);
        }
        return std::string();
    };
    options.pointerFor = [&bin](uint64_t va, uint16_t width, uint64_t& out) {
        if (width != 32 && width != 64) return false;
        size_t available = 0; const auto* bytes = bin.ptrFromVA(va, available);
        if (!bytes || available < width / 8) return false;
        out = 0; std::memcpy(&out, bytes, width / 8); return true;
    };
    std::unordered_map<uint64_t, size_t> entries;
    for (size_t i = 0; i < request.functions.size(); ++i) entries.emplace(request.functions[i].address, i);
    struct Extent { uint64_t first = 0, last = 0, prefixLast = 0; size_t owner = 0; };
    std::vector<Extent> extents;
    bool ownerLimited = false;
    for (size_t f = 0; f < request.functions.size(); ++f) {
        if ((f & 255u) == 0 && stopped()) { rejected.cancelled = true; rejected.status = "Behavior tracing cancelled."; return rejected; }
        const auto& function = request.functions[f];
        const auto append = [&](uint64_t start, uint32_t count) {
            if (!count) return;
            if (extents.size() >= 262144) { ownerLimited = true; return; }
            extents.push_back({start, start + std::min<uint64_t>(count - 1, UINT64_MAX - start), 0, f});
        };
        if (function.chunks.empty()) append(function.address, function.size);
        else for (size_t c = 0; c < std::min<size_t>(function.chunks.size(), 256); ++c) append(function.chunks[c].address, function.chunks[c].size);
    }
    std::sort(extents.begin(), extents.end(), [](const auto& a, const auto& b) { return std::tie(a.first, a.owner) < std::tie(b.first, b.owner); });
    uint64_t last = 0;
    for (auto& extent : extents) { last = std::max(last, extent.last); extent.prefixLast = last; }
    size_t ownerWork = 0;
    const auto owner = [&](uint64_t va) -> size_t {
        size_t found = request.functions.size();
        auto at = std::upper_bound(extents.begin(), extents.end(), va,
            [](uint64_t address, const auto& extent) { return address < extent.first; });
        while (at != extents.begin()) {
            if (++ownerWork > 1048576) { ownerLimited = true; return request.functions.size(); }
            --at;
            if (at->prefixLast < va) break;
            if (at->last < va) continue;
            if (found != request.functions.size() && found != at->owner) return request.functions.size();
            found = at->owner;
        }
        if (found == request.functions.size()) {
            const auto entry = entries.find(va); if (entry != entries.end()) found = entry->second;
        }
        return found;
    };
    std::deque<std::pair<size_t, size_t>> pending;
    std::set<size_t> seen;
    bool limited = false;
    auto enqueue = [&](size_t index, size_t depth) {
        if (index >= request.functions.size() || seen.count(index)) return;
        if (seen.size() >= limits.maxFunctions) { limited = true; return; }
        seen.insert(index); pending.emplace_back(index, depth);
    };
    if (request.functionVAValid) {
        const auto found = entries.find(request.functionVA);
        if (found == entries.end()) { rejected.status = "The selected function no longer belongs to this image."; return rejected; }
        enqueue(found->second, 0);
    } else if (!request.entity.empty() && request.xrefs) {
        const std::string query = searchKey(request.entity);
        std::vector<uint64_t> matchingTargets;
        size_t searched = 0;
        for (const auto& [target, sources] : request.xrefs->toTarget) {
            if ((++searched & 255u) == 0 && stopped()) { rejected.cancelled = true; rejected.status = "Behavior tracing cancelled."; return rejected; }
            if (searched > 262144) { limited = true; break; }
            if (sources.empty()) continue;
            const std::string text = options.stringFor(target);
            if (!text.empty() && !query.empty() && searchKey(text).find(query) != std::string::npos)
                matchingTargets.push_back(target);
        }
        std::sort(matchingTargets.begin(), matchingTargets.end());
        for (uint64_t target : matchingTargets) {
            const auto* sources = request.xrefs->sources(target);
            if (!sources) continue;
            for (size_t s = 0; s < std::min<size_t>(sources->size(), 64); ++s) {
                const size_t function = owner((*sources)[s]);
                if (function >= request.functions.size()) limited = true;
                else enqueue(function, 0);
            }
        }
        if (pending.empty()) {
            rejected.valid = true; rejected.complete = false;
            rejected.status = "No indexed FILE string references match this entity. Select a relevant function or label a known field to trace it.";
            rejected.limitations.push_back("Entity searches require grounded string references; absent or runtime-generated names remain unknown.");
            return rejected;
        }
    } else {
        // A bounded general pass; entity text is only a result filter. Discovery
        // never consults an executable filename or a known-game address table.
        for (size_t i = 0; i < request.functions.size(); ++i) enqueue(i, 0);
    }
    std::vector<BehaviorFunction> functions; size_t total = 0;
    while (!pending.empty() && total < limits.maxTotalInstructions) {
        if (stopped()) { rejected.cancelled = true; rejected.status = "Behavior tracing cancelled."; return rejected; }
        const auto [index, depth] = pending.front(); pending.pop_front();
        const auto& function = request.functions[index];
        std::vector<CFGCodeChunk> chunks;
        bool incomplete = function.ownershipTruncated || function.chunks.size() > 256;
        auto append = [&](uint64_t va, uint32_t size) {
            size_t available = 0; const auto* bytes = bin.ptrFromVA(va, available);
            if (!bytes || !size) { incomplete = true; return; }
            const size_t count = std::min<size_t>(available, size); incomplete |= count != size;
            chunks.push_back({bytes, count, va});
        };
        if (function.chunks.empty()) append(function.address, function.size);
        else for (size_t c = 0; c < std::min<size_t>(256, function.chunks.size()); ++c) append(function.chunks[c].address, function.chunks[c].size);
        auto graph = BuildCFG(chunks, decoder, std::min(limits.maxInstructionsPerFunction, limits.maxTotalInstructions - total), {}, {},
            [&bin](const Instruction& instruction, uint64_t& target) { return bin.resolveInstructionTarget(instruction, target); });
        graph.funcStart = function.address;
        if (incomplete) { graph.complete = false; graph.incompleteReason += " incomplete function ownership"; }
        for (const auto& block : graph.blocks) {
            total += block.insns.size();
            if (depth >= limits.maxDepth) continue;
            for (const auto& instruction : block.insns) {
                uint64_t target = 0;
                if (InstructionIsCall(instruction) && TryGetDirectTarget(instruction, target)) {
                    const auto callee = entries.find(target); if (callee != entries.end()) enqueue(callee->second, depth + 1);
                }
            }
        }
        if (depth < limits.maxDepth && request.xrefs)
            if (const auto* callers = request.xrefs->sources(function.address)) {
                limited |= callers->size() > 64;
                for (size_t i = 0; i < std::min<size_t>(64, callers->size()); ++i) enqueue(owner((*callers)[i]), depth + 1);
            }
        functions.push_back({std::move(graph)});
    }
    auto report = AnalyzeBehaviorEvidence(functions, arch, options);
    if (report.cancelled) return report;
    if (limited || ownerLimited || !pending.empty()) limitation(report, "Function-neighborhood/decode scope was bounded; additional functions were not inspected.");
    if (!request.entity.empty()) {
        std::string query = lower(request.entity); query.erase(std::remove_if(query.begin(), query.end(), [](unsigned char c) { return !std::isalnum(c); }), query.end());
        report.candidates.erase(std::remove_if(report.candidates.begin(), report.candidates.end(), [&](const auto& candidate) {
            std::string entity = lower(candidate.entity); entity.erase(std::remove(entity.begin(), entity.end(), '_'), entity.end());
            return entity.find(query) == std::string::npos;
        }), report.candidates.end());
    }
    report.status = std::to_string(report.candidates.size()) + " name candidate(s) in " + std::to_string(functions.size()) + " inspected function(s).";
    if (!report.complete) report.status += " Partial scope; review limitations.";
    return report;
}
} // namespace ds
