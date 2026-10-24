#include "BehaviorSearch.h"
#include "BinaryFile.h"
#include "InstructionReference.h"
#include "StringActionEvidence.h"
#include "BehaviorSearchNamedWrites.h"
#include <algorithm>
#include <cctype>
#include <deque>
#include <iomanip>
#include <limits>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace ds {
const char* BehaviorSearchActionName(BehaviorSearchAction action) {
    switch (action) {
        case BehaviorSearchAction::Add: return "Adds to a stored value";
        case BehaviorSearchAction::Subtract: return "Subtracts from a stored value";
        case BehaviorSearchAction::Check: return "Checks a stored value";
        default: return "Writes a stored value";
    }
}
const char* BehaviorSearchCandidateName(const BehaviorSearchCandidate& candidate) {
    return candidate.evidenceKind == BehaviorSearchEvidenceKind::NamedRegistryWrite
        ? "Writes a saved setting" : BehaviorSearchActionName(candidate.action);
}
std::string NormalizeBehaviorSearchText(const std::string& text) {
    std::string result;
    result.reserve(std::min<size_t>(text.size(), 4096));
    for (size_t i = 0; i < std::min<size_t>(text.size(), 4096); ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isalnum(c)) result += static_cast<char>(std::tolower(c));
    }
    return result;
}
bool BehaviorSearchTextMatches(const std::string& query, const std::string& text) {
    const auto normalized = NormalizeBehaviorSearchText(query);
    return !normalized.empty() && NormalizeBehaviorSearchText(text).find(normalized) != std::string::npos;
}
namespace {
std::string hex(uint64_t value) {
    std::ostringstream out; out << "0x" << std::hex << std::uppercase << value; return out.str();
}
std::string signedValue(int64_t value) {
    return value < 0 ? "-" + hex(uint64_t{0} - static_cast<uint64_t>(value)) : hex(static_cast<uint64_t>(value));
}
bool stringReference(const Instruction& in, uint64_t va) {
    if (InstructionIsCall(in) || InstructionEndsBlock(in)) return false;
    for (const auto& operand : in.typedOperands) {
        uint64_t address = 0;
        if ((OperandReads(operand.access) || in.mnemonic == "lea") &&
            TryGetStaticMemoryAddress(in, operand, address) && address == va) return true;
    }
    uint64_t immediate = 0;
    return TryGetInstrImmRef(in, immediate) && immediate == va;
}
struct Expression {
    std::string text;
    uint16_t width = 0;
    bool stackAddress = false;
    std::set<std::string> dependencies;
    bool readsMemory = false;
    bool valid = true;
};
using Values = std::unordered_map<std::string, Expression>;
std::string storage(const std::string& reg, uint16_t width, Arch arch) {
    return DescribeRegisterSlice(reg, width, arch).storage;
}
Expression registerValue(const std::string& name, uint16_t width, const Values& values, Arch arch) {
    const auto slice = DescribeRegisterSlice(name, width, arch);
    const auto found = values.find(slice.storage);
    if (found != values.end() && !found->second.text.empty() && found->second.valid && !slice.offsetBits) {
        if (found->second.width == slice.widthBits) return found->second;
        if (found->second.width == 64 && slice.widthBits == 32) {
            auto narrowed = found->second; narrowed.width = 32;
            narrowed.text = "(" + narrowed.text + ") & 0xFFFFFFFF"; return narrowed;
        }
    }
    Expression out{name.empty() ? "unknown_register" : name, slice.widthBits,
        StringActionStackRegister(name) || (found != values.end() && found->second.stackAddress)};
    out.dependencies.insert(slice.storage); return out;
}
void includeDependencies(Expression& into, const Expression& from) {
    into.dependencies.insert(from.dependencies.begin(), from.dependencies.end());
    into.readsMemory |= from.readsMemory;
    into.valid &= from.valid;
}
Expression addressValue(const Instruction& in, const TypedOperand& operand, const Values& values, Arch arch) {
    const uint16_t pointerBits = arch == Arch::X64 ? 64 : 32;
    Expression out{"", pointerBits, false};
    if ((operand.baseRegister.empty() && operand.indexRegister.empty() && !operand.displacementValid) ||
        (!operand.indexRegister.empty() && operand.scale != 1 && operand.scale != 2 && operand.scale != 4 && operand.scale != 8)) {
        out.valid = false; return out;
    }
    // Resolve the effective offset first. LEA ignores segment overrides; a real
    // FS/GS access adds the segment base only after effective-address wrapping.
    auto effective = operand; effective.segmentRegister.clear();
    uint64_t absolute = 0;
    if (TryGetStaticMemoryAddress(in, effective, absolute)) out.text = hex(absolute);
    else {
        for (const auto* name : {&operand.baseRegister, &operand.indexRegister}) {
            if (!name->empty() && DescribeRegisterSlice(*name, 0, arch).widthBits != pointerBits) {
                out.valid = false; return out; // address-size overrides need a separate model
            }
        }
        if (!operand.baseRegister.empty()) {
            auto base = registerValue(operand.baseRegister, pointerBits, values, arch);
            out.text = base.text; out.stackAddress = base.stackAddress; includeDependencies(out, base);
        }
        if (!operand.indexRegister.empty()) {
            auto index = registerValue(operand.indexRegister, pointerBits, values, arch);
            if (!out.text.empty()) out.text = "(" + out.text + ") + ";
            out.text += "(" + index.text + ")";
            if (operand.scale > 1) out.text += " * " + std::to_string(operand.scale);
            out.stackAddress |= index.stackAddress; includeDependencies(out, index);
        }
        if (operand.displacementValid && operand.displacement) {
            if (out.text.empty()) out.text = signedValue(operand.displacement);
            else if (operand.displacement < 0) out.text = "(" + out.text + ") - " + hex(uint64_t{0} - static_cast<uint64_t>(operand.displacement));
            else out.text = "(" + out.text + ") + " + hex(static_cast<uint64_t>(operand.displacement));
        }
    }
    if (out.text.empty()) out.text = "0";
    if (in.mnemonic != "lea" && !operand.segmentRegister.empty() && operand.segmentRegister != "ds" && operand.segmentRegister != "ss") {
        if (operand.segmentRegister != "fs" && operand.segmentRegister != "gs") { out.valid = false; return out; }
        out.text = operand.segmentRegister + "_base + ((" + out.text + ") & " +
            (pointerBits == 64 ? "0xFFFFFFFFFFFFFFFF" : "0xFFFFFFFF") + ")";
        out.dependencies.insert(operand.segmentRegister);
    }
    if (out.text.size() > 384) out.valid = false;
    return out;
}
Expression operandValue(const Instruction& in, const TypedOperand& operand, const Values& values, Arch arch) {
    if (operand.kind == OperandKind::Register) return registerValue(operand.registerName, operand.widthBits, values, arch);
    if (operand.kind == OperandKind::Memory) {
        const auto address = addressValue(in, operand, values, arch);
        Expression out{"read_u" + std::to_string(operand.widthBits) + "((" + address.text + ") & " +
            (arch == Arch::X64 ? "0xFFFFFFFFFFFFFFFF" : "0xFFFFFFFF") + ")", operand.widthBits, false};
        includeDependencies(out, address); out.readsMemory = true;
        out.valid &= operand.widthBits == 8 || operand.widthBits == 16 || operand.widthBits == 32 || operand.widthBits == 64;
        return out;
    }
    if (operand.kind == OperandKind::Immediate) {
        uint64_t value = operand.immediate;
        if (operand.immediateSigned && operand.widthBits && operand.widthBits <= 64 &&
            (value & (uint64_t{1} << (operand.widthBits - 1)))) {
            const uint64_t mask = operand.widthBits == 64 ? UINT64_MAX : (uint64_t{1} << operand.widthBits) - 1;
            return {"-" + hex((uint64_t{0} - value) & mask), operand.widthBits, false};
        }
        return {hex(value), operand.widthBits, false};
    }
    return {"unknown_value", operand.widthBits, false};
}
void updateValues(const Instruction& in, Values& values, Arch arch) {
    const auto effects = LiftInstructionSemantics(in, arch);
    const auto retire = [](Expression& value) {
        // Keep possible stack ancestry even when the printable expression can
        // no longer be re-evaluated. A later write through that register must
        // not suddenly be advertised as application state.
        value.text.clear(); value.dependencies.clear(); value.readsMemory = false;
    };
    if (InstructionIsCall(in) || InstructionEndsBlock(in) || effects.repeated || effects.unknownRegisterEffects ||
        effects.opcode == IntermediateOpcode::Unknown) {
        for (auto& value : values) retire(value.second);
        return;
    }
    // Includes implicit PUSH/string stores, not only visible memory operands.
    if (effects.writesMemory || effects.unknownMemoryEffects)
        for (auto& value : values) if (value.second.readsMemory) retire(value.second);
    Expression assigned; bool hasAssignment = false;
    if (!in.typedOperands.empty()) {
        const auto& dst = in.typedOperands.front();
        if (dst.kind == OperandKind::Register && OperandWrites(dst.access) && dst.widthBits) {
            if (in.typedOperands.size() == 2) {
                const auto& source = in.typedOperands[1];
                if (in.mnemonic == "mov" && source.widthBits == dst.widthBits) {
                    assigned = operandValue(in, source, values, arch); hasAssignment = true;
                } else if (in.mnemonic == "lea" && source.kind == OperandKind::Memory) {
                    assigned = addressValue(in, source, values, arch); assigned.width = dst.widthBits; hasAssignment = true;
                } else if ((in.mnemonic == "add" || in.mnemonic == "sub") && OperandReads(dst.access)) {
                    const auto before = operandValue(in, dst, values, arch), after = operandValue(in, source, values, arch);
                    assigned = {"((" + before.text + (in.mnemonic == "add" ? ") + (" : ") - (") + after.text + "))", dst.widthBits,
                                before.stackAddress || after.stackAddress};
                    includeDependencies(assigned, before); includeDependencies(assigned, after); hasAssignment = true;
                }
            }
        }
    }
    std::set<std::string> written;
    for (const auto& reg : effects.registersWritten) written.insert(storage(reg, 0, arch));
    for (auto& value : values) {
        bool invalidated = written.count(value.first) != 0;
        for (const auto& dependency : value.second.dependencies) invalidated |= written.count(dependency) != 0;
        if (invalidated) retire(value.second);
    }
    if (hasAssignment) {
        const auto& dst = in.typedOperands.front();
        // Expressions are a local explanation. Do not propagate partial slices.
        const auto slice = DescribeRegisterSlice(dst.registerName, dst.widthBits, arch);
        if (!slice.offsetBits && (dst.widthBits == 32 || dst.widthBits == 64)) {
            // Native arithmetic/LEA wraps at the destination width. A 32-bit
            // x64 write then zero-extends that captured value to the whole RAX.
            if (in.mnemonic != "mov" || in.typedOperands[1].kind == OperandKind::Immediate)
                assigned.text = "(" + assigned.text + ") & " + (dst.widthBits == 64 ? "0xFFFFFFFFFFFFFFFF" : "0xFFFFFFFF");
            if (slice.zeroExtendsStorage) assigned.width = 64;
            for (const auto& dependency : assigned.dependencies)
                if (written.count(dependency)) { assigned.valid = false; break; }
            if (!assigned.valid || assigned.text.size() > 384) retire(assigned);
            values[slice.storage] = std::move(assigned);
        }
    }
}
// Pull a maximum of two explicit memory inputs out of the effective-address
// explanation. These generated names express their role in address arithmetic,
// not guessed game/application semantics; every original read remains visible.
std::pair<std::string, std::string> namedAddressInputs(const std::string& expression) {
    std::string address = expression, prelude;
    for (size_t input = 1; input <= 2; ++input) {
        const size_t begin = address.find("read_u");
        if (begin == std::string::npos) break;
        size_t open = begin + 6;
        while (open < address.size() && std::isdigit(static_cast<unsigned char>(address[open]))) ++open;
        if (open == begin + 6 || open >= address.size() || address[open] != '(') break;
        size_t end = open; unsigned depth = 0;
        for (; end < address.size(); ++end) {
            if (address[end] == '(') ++depth;
            else if (address[end] == ')' && --depth == 0) { ++end; break; }
        }
        if (depth || end > address.size()) break;
        const auto read = address.substr(begin, end - begin);
        const auto name = "address_input_" + std::to_string(input);
        prelude += name + " = " + read + "\n";
        size_t at = 0;
        while ((at = address.find(read, at)) != std::string::npos) {
            address.replace(at, read.size(), name); at += name.size();
        }
    }
    return {std::move(prelude), std::move(address)};
}
bool classify(const Instruction& in, const Values& values, Arch arch, BehaviorSearchCandidate& out) {
    if (in.isRepString || in.typedOperands.empty() || InstructionIsCall(in) || InstructionEndsBlock(in)) return false;
    for (const auto prefix : in.prefixes)
        if (prefix == InstructionPrefix::Rep || prefix == InstructionPrefix::Repe || prefix == InstructionPrefix::Repne) return false;
    size_t index = 0;
    for (; index < in.typedOperands.size(); ++index) {
        const auto& operand = in.typedOperands[index];
        if (operand.kind == OperandKind::Memory && (operand.widthBits == 8 || operand.widthBits == 16 ||
            operand.widthBits == 32 || operand.widthBits == 64)) {
            const auto address = addressValue(in, operand, values, arch);
            if (!address.valid || address.stackAddress) continue;
            const bool write = OperandWrites(operand.access);
            const bool check = (in.mnemonic == "cmp" || in.mnemonic == "test") && OperandReads(operand.access);
            if (!write && !check) continue;
            // Support only operations whose stored-value semantics are explicit.
            if (write && in.mnemonic != "mov" && in.mnemonic != "add" && in.mnemonic != "sub" &&
                in.mnemonic != "inc" && in.mnemonic != "dec") continue;
            if (write && in.mnemonic != "mov" && !OperandReads(operand.access)) continue;
            out.widthBits = operand.widthBits;
            out.targetExpression = address.text;
            const auto value = in.typedOperands.size() > 1 ? operandValue(in, in.typedOperands[index == 0 ? 1 : 0], values, arch) : Expression{"unknown_value"};
            out.valueExpression = (in.mnemonic == "inc" || in.mnemonic == "dec") ? "1" : value.valid ? value.text : "unknown_value";
            out.action = check ? BehaviorSearchAction::Check :
                (in.mnemonic == "add" || in.mnemonic == "inc") ? BehaviorSearchAction::Add :
                (in.mnemonic == "sub" || in.mnemonic == "dec") ? BehaviorSearchAction::Subtract : BehaviorSearchAction::Write;
            if (write && (in.mnemonic == "add" || in.mnemonic == "sub") && in.typedOperands.size() > 1) {
                const auto& amount = in.typedOperands[index == 0 ? 1 : 0];
                if (amount.kind == OperandKind::Immediate && amount.widthBits && amount.widthBits <= 64) {
                    const uint64_t mask = amount.widthBits == 64 ? UINT64_MAX : (uint64_t{1} << amount.widthBits) - 1;
                    const uint64_t bits = amount.immediate & mask;
                    if (!bits) continue; // ADD/SUB zero is not an award/consume operation
                    if (amount.immediateSigned && (bits & (uint64_t{1} << (amount.widthBits - 1)))) {
                        out.action = out.action == BehaviorSearchAction::Add ? BehaviorSearchAction::Subtract : BehaviorSearchAction::Add;
                        out.valueExpression = hex((uint64_t{0} - bits) & mask);
                    }
                }
            }
            const auto bits = std::to_string(out.widthBits);
            const auto targetMask = arch == Arch::X64 ? "0xFFFFFFFFFFFFFFFF" : "0xFFFFFFFF";
            out.pythonPreview = "# Explanatory names; the string identifies context, not a proven field name.\n";
            const auto addressInputs = namedAddressInputs(out.targetExpression);
            out.pythonPreview += addressInputs.first;
            out.pythonPreview += "target_address = (" + addressInputs.second + ") & " + targetMask + "\n";
            if (check) {
                out.pythonPreview += "stored_value = read_u" + bits + "(target_address)\n";
                out.pythonPreview += "comparison_value = " + out.valueExpression + "\n";
                out.pythonPreview += in.mnemonic == "test" ? "# Tests bits; does not change stored_value.\n" : "# Compares these values; does not change stored_value.\n";
                out.rank = 100;
            } else if (out.action == BehaviorSearchAction::Write) {
                out.pythonPreview += "new_value = " + out.valueExpression + "\n";
                out.pythonPreview += "write_u" + bits + "(target_address, new_value)\n";
                out.rank = 500;
            } else {
                const bool add = out.action == BehaviorSearchAction::Add;
                const auto amount = add ? "amount_to_add" : "amount_to_subtract";
                out.pythonPreview += std::string(amount) + " = " + out.valueExpression + "\n";
                const bool atomic = std::find(in.prefixes.begin(), in.prefixes.end(), InstructionPrefix::Lock) != in.prefixes.end();
                if (atomic) out.pythonPreview += std::string(add ? "atomic_add_u" : "atomic_subtract_u") + bits + "(target_address, " + amount + ")\n";
                else {
                    out.pythonPreview += "stored_value = read_u" + bits + "(target_address)\n";
                    const uint64_t mask = out.widthBits == 64 ? UINT64_MAX : (uint64_t{1} << out.widthBits) - 1;
                    out.pythonPreview += "write_u" + bits + "(target_address, (stored_value " + (add ? "+ " : "- ") + amount + ") & " + hex(mask) + ")\n";
                }
                out.rank = add ? 1000 : 850;
            }
            return true;
        }
    }
    return false;
}
} // namespace

BehaviorSearchResult BuildBehaviorSearch(const BinaryFile& bin, IDisassembler& decoder,
    Arch arch, const BehaviorSearchRequest& request, const std::function<bool()>& cancelled) {
    BehaviorSearchResult result; result.query = request.query.substr(0, 256); result.complete = true;
    const auto limited = [&](const std::string& reason) {
        result.complete = false;
        if (std::find(result.limitations.begin(), result.limitations.end(), reason) == result.limitations.end()) result.limitations.push_back(reason);
    };
    const auto stopped = [&] {
        if (!(cancelled && cancelled()) && !(request.cancellation && request.cancellation->load(std::memory_order_acquire))) return false;
        result.cancelled = true; result.complete = false; result.candidates.clear(); result.status = "Behavior search cancelled."; return true;
    };
    if (stopped()) return result;
    if (!ArchIsX86_32Or64(arch)) { result.complete = false; result.status = "Behavior write search currently supports x86/x64 decoded operands."; return result; }
    if (!request.xrefs || NormalizeBehaviorSearchText(result.query).empty()) {
        result.complete = false; result.status = request.xrefs ? "Enter a word or phrase to search." : "Reference analysis is needed before behavior search."; return result;
    }
    auto limits = request.limits;
    limits.maxInputStrings = std::min<size_t>(limits.maxInputStrings, 250000);
    limits.maxInputFunctions = std::min<size_t>(limits.maxInputFunctions, 100000);
    limits.maxMatchedStrings = std::min<size_t>(limits.maxMatchedStrings, 32);
    limits.maxReferences = std::min<size_t>(limits.maxReferences, 128);
    limits.maxInstructions = std::min<size_t>(limits.maxInstructions, 65536);
    limits.maxOriginInstructions = std::min<size_t>(limits.maxOriginInstructions, 4096);
    limits.maxPathInstructions = std::min<size_t>(limits.maxPathInstructions, 768);
    limits.maxCandidates = std::min<size_t>(limits.maxCandidates, 128);
    if (request.functions.size() > limits.maxInputFunctions || request.strings.size() > limits.maxInputStrings) {
        result.complete = false; result.status = "Behavior-search input exceeds the bounded inventory limit."; return result;
    }
    if (!request.xrefs->complete || request.xrefs->classificationTruncated) limited("The reference index is partial; unseen references remain unknown.");
    struct Extent { uint64_t start, end, prefixEnd; size_t owner; };
    std::vector<Extent> extents;
    std::unordered_set<uint64_t> noreturn;
    for (size_t f = 0; f < request.functions.size(); ++f) {
        if ((f & 63u) == 0 && stopped()) return result;
        const auto& fn = request.functions[f]; if (fn.noreturn) noreturn.insert(fn.address);
        const auto append = [&](uint64_t va, uint32_t size) {
            if (!size || size > UINT64_MAX - va || extents.size() >= 262144) { limited("Function ownership is incomplete or exceeded the extent budget."); return; }
            extents.push_back({va, va + size, 0, f});
        };
        if (fn.chunks.empty()) append(fn.address, fn.size);
        else {
            if (fn.chunks.size() > 256) limited("Function chunk limit reached.");
            for (size_t c = 0; c < std::min<size_t>(fn.chunks.size(), 256); ++c) append(fn.chunks[c].address, fn.chunks[c].size);
        }
    }
    std::sort(extents.begin(), extents.end(), [](const auto& a, const auto& b) { return a.start < b.start; });
    uint64_t prefixEnd = 0;
    for (auto& extent : extents) { prefixEnd = std::max(prefixEnd, extent.end); extent.prefixEnd = prefixEnd; }
    size_t ownerWork = 0;
    const auto ownerAt = [&](uint64_t va, Extent& found, bool referenceOrigin = false) {
        auto at = std::upper_bound(extents.begin(), extents.end(), va, [](uint64_t value, const Extent& extent) { return value < extent.start; });
        bool valid = false;
        while (at != extents.begin()) {
            --at;
            if (++ownerWork > 1048576) { limited("Function-owner lookup budget reached."); return false; }
            if (at->prefixEnd <= va) break;
            if (at->end <= va) continue;
            if (valid && found.owner != at->owner) {
                limited("Shared or ambiguous function ownership remains unnamed; references are checked from an owned instruction stream.");
                if (!referenceOrigin) return false;
            }
            if (!valid) found = *at;
            valid = true;
        }
        return valid;
    };
    const auto executable = [&](uint64_t va) {
        for (const auto& section : bin.sections()) {
            if (!section.executable || section.virtualAddress > UINT64_MAX - bin.imageBase()) continue;
            const uint64_t start = bin.imageBase() + section.virtualAddress;
            if (va >= start && va - start < section.virtualSize) return true;
        }
        return false;
    };
    const auto decode = [&](uint64_t va, Instruction& in) {
        if (result.decodedInstructions >= limits.maxInstructions || stopped()) { limited("Decode budget reached or search was cancelled."); return false; }
        if (!executable(va)) return false;
        size_t available = 0; const auto* bytes = bin.ptrFromVA(va, available);
        ++result.decodedInstructions;
        if (!bytes || !available || !decoder.decodeOne(bytes, available, va, in) || !in.length || in.length > available ||
            in.address != va || in.length > UINT64_MAX - va) return false;
        return true;
    };
    // A shared helper can write several distinct named settings. Preserve each
    // proven value-name binding instead of merging only by the terminal call VA.
    std::map<std::pair<uint64_t, uint64_t>, BehaviorSearchCandidate> candidates;
    const auto retain = [&](BehaviorSearchCandidate candidate) {
        const auto key = std::make_pair(candidate.instructionVA, candidate.stringVA);
        auto previous = candidates.find(key);
        if (previous != candidates.end()) {
            if (candidate.rank > previous->second.rank) previous->second = std::move(candidate);
        } else if (candidates.size() < limits.maxCandidates) candidates.emplace(key, std::move(candidate));
        else {
            limited("Candidate limit reached; only the strongest retained operations are shown.");
            auto weakest = std::min_element(candidates.begin(), candidates.end(), [](const auto& a, const auto& b) { return a.second.rank < b.second.rank; });
            if (weakest != candidates.end() && candidate.rank > weakest->second.rank) {
                candidates.erase(weakest); candidates.emplace(key, std::move(candidate));
            }
        }
    };
    size_t references = 0;
    for (size_t s = 0; s < request.strings.size(); ++s) {
        if ((s & 63u) == 0 && stopped()) return result;
        const auto& text = request.strings[s];
        if (!BehaviorSearchTextMatches(result.query, text.text)) continue;
        if (result.matchedStrings >= limits.maxMatchedStrings) { limited("Matched-string limit reached; narrow the query for more coverage."); break; }
        ++result.matchedStrings;
        const auto* sources = request.xrefs->sources(text.va);
        if (!sources) continue;
        for (size_t ref = 0; ref < sources->size(); ++ref) {
            if (stopped()) return result;
            if (references >= limits.maxReferences) { limited("String-reference limit reached."); break; }
            ++references;
            const uint64_t source = (*sources)[ref];
            Extent origin{};
            if (!ownerAt(source, origin, true)) { limited("A string reference has no bounded decoded function origin."); continue; }
            if (request.functions[origin.owner].ownershipTruncated) limited("The selected function origin has partial ownership coverage.");
            // Indexed hits may be interior bytes. Re-decode from a known owned
            // chunk start, and require the exact instruction and string operand.
            uint64_t position = origin.start; Instruction anchor; size_t count = 0;
            std::deque<uint64_t> precedingBlock;
            for (; position <= source && count < limits.maxOriginInstructions; ++count) {
                if (!decode(position, anchor) || anchor.length > origin.end - position) break;
                if (position == source) break;
                if (InstructionIsCall(anchor) || InstructionEndsBlock(anchor)) precedingBlock.clear();
                else {
                    precedingBlock.push_back(position);
                    if (precedingBlock.size() > 64) precedingBlock.pop_front();
                }
                position += anchor.length;
            }
            if (position != source || count >= limits.maxOriginInstructions || anchor.address != source || !anchor.length || !stringReference(anchor, text.va)) {
                limited("An indexed reference could not be verified at an owned instruction boundary."); continue;
            }
            ++result.verifiedReferences;
            for (auto& namedWrite : FindBehaviorNamedWrites(bin, arch, origin.start, source, text.va,
                text.text, decode, stopped, limited, [&](uint64_t target) { return noreturn.count(target) != 0; })) {
                Extent destination{};
                if (ownerAt(namedWrite.instructionVA, destination)) {
                    namedWrite.functionVA = request.functions[destination.owner].address;
                    namedWrite.functionVAValid = true;
                }
                retain(std::move(namedWrite));
            }
            struct State { uint64_t va; size_t distance; Values values; std::vector<BehaviorSearchStep> path; bool precedes = false; };
            std::deque<State> queue;
            queue.push_back({source, 0, {}, {{text.va, "Matched string: " + text.text.substr(0, 160)}, {source, "Instruction references the matched string"}}});
            // Messages often follow the change they describe. Inspect at most
            // 64 preceding straight-line instructions, stopping at calls/flow
            // boundaries; never infer a predecessor through a conditional join.
            if (!precedingBlock.empty())
                queue.push_back({precedingBlock.front(), 0, {}, {{text.va, "Matched string: " + text.text.substr(0, 160)},
                    {source, "String reference follows this bounded straight-line block"}}, true});
            std::unordered_set<uint64_t> visited;
            while (!queue.empty()) {
                if (stopped()) return result;
                auto state = std::move(queue.front()); queue.pop_front();
                if (!visited.insert(state.va).second) continue;
                if (state.distance >= limits.maxPathInstructions) { limited("Control-flow distance limit reached."); continue; }
                Instruction in;
                if (!decode(state.va, in)) { limited("Some referenced control flow could not be decoded within the current scope."); continue; }
                BehaviorSearchCandidate candidate;
                if (classify(in, state.values, arch, candidate)) {
                    candidate.instructionVA = in.address; candidate.instructionVAValid = true;
                    Extent destination{};
                    if (ownerAt(in.address, destination)) { candidate.functionVA = request.functions[destination.owner].address; candidate.functionVAValid = true; }
                    candidate.stringVA = text.va; candidate.stringRefVA = source;
                    candidate.matchedText = text.text.substr(0, 2048); candidate.instruction = InstructionText(in);
                    candidate.rank -= static_cast<int>(std::min<size_t>(state.distance, 200));
                    if (state.precedes) candidate.rank -= 120;
                    candidate.explanation = std::string(BehaviorSearchActionName(candidate.action)) + " (" + std::to_string(candidate.widthBits) + " bits). " +
                        (state.precedes ? "This instruction occurs in the bounded straight-line block before a reference to \"" :
                         "A decoded control-flow path reaches this instruction after a reference to \"") + text.text.substr(0, 160) + "\". " +
                        (candidate.action == BehaviorSearchAction::Check ? "This instruction does not grant or change the stored value. " : "This is a real memory write; the domain meaning of its destination remains a candidate. ") +
                        "Paths through conditions are possible paths, not proof of runtime execution. Calls are not expanded.";
                    if (candidate.action == BehaviorSearchAction::Add || candidate.action == BehaviorSearchAction::Subtract)
                        candidate.explanation += " The sign and range of the amount determine whether the numerical value increases or decreases.";
                    candidate.path = state.path;
                    candidate.path.push_back({in.address, BehaviorSearchActionName(candidate.action)});
                    retain(std::move(candidate));
                }
                const bool ends = InstructionEndsBlock(in);
                updateValues(in, state.values, arch);
                const auto enqueue = [&](uint64_t va, bool branch) {
                    if (queue.size() >= 256) { limited("Control-flow frontier limit reached."); return; }
                    auto path = state.path;
                    if (branch && path.size() < 16) path.push_back({in.address, "Decoded branch to " + hex(va)});
                    queue.push_back({va, state.distance + 1, state.values, std::move(path), state.precedes});
                };
                uint64_t target = 0; const bool direct = TryGetDirectTarget(in, target);
                if (InstructionIsReturn(in) || InstructionIsSubroutineReturn(in)) continue;
                if (InstructionIsCall(in)) {
                    if (direct && noreturn.count(target)) continue;
                    enqueue(in.address + in.length, false); continue;
                }
                if (ends) {
                    if (direct) enqueue(target, true);
                    else limited("An indirect control-flow target remains unresolved.");
                    if (in.flow.kind == FlowKind::ConditionalBranch) enqueue(in.address + in.length, false);
                    continue;
                }
                enqueue(in.address + in.length, false);
            }
        }
    }
    if (stopped()) return result;
    for (auto& item : candidates) result.candidates.push_back(std::move(item.second));
    std::sort(result.candidates.begin(), result.candidates.end(), [](const auto& a, const auto& b) {
        if (a.rank != b.rank) return a.rank > b.rank;
        return std::make_pair(a.instructionVA, a.stringVA) < std::make_pair(b.instructionVA, b.stringVA);
    });
    result.status = result.candidates.empty() ? "No supported stored-value operation was found on the inspected paths." :
        std::to_string(result.candidates.size()) + " operations found; writes are ranked before checks.";
    if (!result.matchedStrings) result.status = "No matching strings in the current inventory. Try a shorter label or an exact message from the app.";
    if (!result.complete) result.status += " Search scope is partial.";
    return result;
}
} // namespace ds
