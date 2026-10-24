#pragma once
// Bounded Windows x64 argument lineage for named registry writes. This follows
// actual decoded calls, never source names or application-specific signatures.
#include "BehaviorSearch.h"
#include "BinaryFile.h"
#include "InstructionReference.h"
#include "InstructionSemantics.h"
#include <deque>
#include <map>
#include <set>
#include <sstream>
#include <unordered_map>

namespace ds::behavior_named_write_detail {
inline std::string hex(uint64_t value) { std::ostringstream s; s << "0x" << std::hex << std::uppercase << value; return s.str(); }
inline uint64_t mask(unsigned bits) { return bits >= 64 ? UINT64_MAX : bits ? (uint64_t{1} << bits) - 1 : 0; }
inline std::string quoted(const std::string& text) {
    std::string out = "\"";
    for (unsigned char c : text.substr(0, 2048)) {
        if (c == '\\' || c == '"') { out += '\\'; out += char(c); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 32 || c == 127) { const char* digits = "0123456789ABCDEF"; out += "\\x"; out += digits[c >> 4]; out += digits[c & 15]; }
        else out += char(c);
    }
    return out + "\"";
}
inline bool stringBytesMatch(const BinaryFile& bin, uint64_t va, const std::string& text, bool wide) {
    if (text.empty() || text.size() > 2048) return false;
    std::vector<uint8_t> expected;
    const auto unit = [&](uint16_t value) { expected.push_back(uint8_t(value)); expected.push_back(uint8_t(value >> 8)); };
    for (size_t i = 0; i < text.size();) {
        uint32_t cp = static_cast<unsigned char>(text[i++]);
        if (!wide) {
            // Non-ASCII ANSI strings depend on a runtime code page. Do not
            // invent a Unicode value name from the display inventory.
            if (!cp || cp >= 128) return false;
            expected.push_back(uint8_t(cp)); continue;
        }
        if (cp >= 128) {
            unsigned trailing = 0; uint32_t minimum = 0;
            if (cp >= 0xC2 && cp <= 0xDF) { trailing = 1; cp &= 0x1F; minimum = 0x80; }
            else if (cp >= 0xE0 && cp <= 0xEF) { trailing = 2; cp &= 0x0F; minimum = 0x800; }
            else if (cp >= 0xF0 && cp <= 0xF4) { trailing = 3; cp &= 7; minimum = 0x10000; }
            else return false;
            if (text.size() - i < trailing) return false;
            while (trailing--) { const auto c = static_cast<unsigned char>(text[i++]); if ((c & 0xC0) != 0x80) return false; cp = (cp << 6) | (c & 0x3F); }
            if (cp < minimum || cp > 0x10FFFF || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
        }
        if (!cp) return false;
        if (cp < 0x10000) unit(uint16_t(cp));
        else { cp -= 0x10000; unit(uint16_t(0xD800 + (cp >> 10))); unit(uint16_t(0xDC00 + (cp & 0x3FF))); }
    }
    expected.push_back(0); if (wide) expected.push_back(0);
    size_t available = 0; const auto* actual = bin.ptrFromVA(va, available);
    return actual && available >= expected.size() && std::equal(expected.begin(), expected.end(), actual);
}
struct Value {
    std::string expression;
    uint16_t bits = 0;
    bool constant = false;
    uint64_t number = 0;
    bool stack = false;
    int64_t offset = 0;
};
inline Value number(uint64_t n, uint16_t bits = 64) { n &= mask(bits); return {hex(n), bits, true, n}; }
struct Slot { uint16_t bits = 0; Value value; };
struct State {
    uint64_t va = 0;
    unsigned depth = 0;
    std::unordered_map<std::string, Value> registers;
    std::map<int64_t, Slot> stack;
    std::vector<BehaviorSearchStep> path;
    std::set<std::pair<uint64_t, unsigned>> visited;
    std::string prelude;
    std::string nonzeroCondition;
    bool conditional = false;
    size_t nextInput = 0;
};
inline State initial(uint64_t va) {
    State s; s.va = va;
    for (const char* reg : {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"})
        s.registers[reg] = {std::string("caller_") + reg, 64};
    s.registers["rsp"] = {"caller_stack", 64, false, 0, true, 0};
    return s;
}
inline Value regValue(const State& s, const std::string& name, uint16_t bits = 0) {
    const auto slice = DescribeRegisterSlice(name, bits, Arch::X64);
    const auto found = s.registers.find(slice.storage);
    if (found == s.registers.end() || found->second.bits < slice.widthBits + slice.offsetBits) return {};
    Value value = found->second;
    if (slice.offsetBits || slice.widthBits < value.bits) {
        if (value.constant) return number(value.number >> slice.offsetBits, slice.widthBits);
        value.stack = false;
        if (!value.expression.empty()) {
            if (slice.offsetBits) value.expression = "(" + value.expression + " >> " + std::to_string(slice.offsetBits) + ")";
            value.expression = "(" + value.expression + " & " + hex(mask(slice.widthBits)) + ")";
        }
    }
    value.bits = slice.widthBits; return value;
}
inline void putReg(State& s, const TypedOperand& reg, Value value) {
    const auto slice = DescribeRegisterSlice(reg.registerName, reg.widthBits, Arch::X64);
    const auto old = regValue(s, slice.storage, 64);
    if (value.bits < slice.widthBits) value = {};
    if (slice.offsetBits || slice.widthBits < 32) {
        // Partial writes never carry a full pointer. Preserve the known zero
        // upper bits used by normal bool normalization; otherwise narrow only.
        if (!slice.offsetBits && old.constant && !(old.number & ~mask(slice.widthBits))) {
            value.bits = 64; value.stack = false;
        } else if (slice.offsetBits) value = {};
        else value.bits = slice.widthBits;
    } else if (slice.widthBits == 32) {
        value.bits = 64; value.stack = false;
        if (value.constant) value.number &= UINT32_MAX;
    }
    if (value.expression.size() > 512) value.expression.clear();
    s.registers[slice.storage] = std::move(value);
}
inline Value address(const State& s, const Instruction& in, const TypedOperand& op) {
    if (InstructionUsesRuntimeSegment(in, op) ||
        (!op.segmentRegister.empty() && op.segmentRegister != "ds" && op.segmentRegister != "ss" && in.mnemonic != "lea")) return {};
    uint64_t absolute = 0;
    if (TryGetStaticMemoryAddress(in, op, absolute)) return number(absolute);
    if (!op.indexRegister.empty() || op.baseRegister.empty() ||
        DescribeRegisterSlice(op.baseRegister, 0, Arch::X64).widthBits != 64) return {};
    auto base = regValue(s, op.baseRegister, 64);
    const int64_t displacement = op.displacementValid ? op.displacement : 0;
    if (base.constant) return number(base.number + static_cast<uint64_t>(displacement));
    if (base.stack) {
        if ((displacement > 0 && base.offset > INT64_MAX - displacement) ||
            (displacement < 0 && base.offset < INT64_MIN - displacement)) return {};
        base.offset += displacement;
    }
    if (!base.expression.empty() && displacement)
        base.expression = "(" + base.expression + (displacement < 0 ? " - " : " + ") + hex(displacement < 0 ? uint64_t{0} - uint64_t(displacement) : uint64_t(displacement)) + ")";
    return base;
}
inline Value stackValue(const State& s, int64_t offset, uint16_t bits) {
    const auto at = s.stack.find(offset);
    if (at == s.stack.end() || at->second.bits < bits) return {};
    auto value = at->second.value;
    if (value.bits < bits) return {};
    if (value.bits != bits) {
        if (value.constant) return number(value.number, bits);
        value.stack = false;
        if (!value.expression.empty()) value.expression = "(" + value.expression + " & " + hex(mask(bits)) + ")";
    }
    value.bits = bits; return value;
}
inline void storeStack(State& s, int64_t offset, uint16_t bits, const Value& value) {
    if (!bits || bits > 64 || offset > INT64_MAX - 8) { s.stack.clear(); return; }
    for (auto at = s.stack.begin(); at != s.stack.end();) {
        if (at->first < offset + bits / 8 && offset < at->first + at->second.bits / 8) at = s.stack.erase(at);
        else ++at;
    }
    if (s.stack.size() >= 128) { s.stack.clear(); return; }
    s.stack[offset] = {bits, value};
}
inline Value operand(State& s, const Instruction& in, const TypedOperand& op) {
    if (op.kind == OperandKind::Register) return regValue(s, op.registerName, op.widthBits);
    if (op.kind == OperandKind::Immediate) return number(op.immediate, op.widthBits ? op.widthBits : 64);
    if (op.kind != OperandKind::Memory || !op.widthBits || op.widthBits > 64) return {};
    const auto at = address(s, in, op);
    if (at.stack) return stackValue(s, at.offset, op.widthBits);
    // Capture the read at its source instruction. The resulting temporary is
    // immutable, so later calls/stores cannot silently re-evaluate old memory.
    if (at.expression.empty() || s.prelude.size() > 3072) return {};
    const auto name = "input_at_" + hex(in.address).substr(2) + "_" + std::to_string(++s.nextInput);
    s.prelude += name + " = read_u" + std::to_string(op.widthBits) + "(" + at.expression + ")  # at " + hex(in.address) + "\n";
    return {name, op.widthBits};
}
inline void opaqueCall(State& s) {
    for (const char* name : {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"}) s.registers.erase(name);
    // An unknown callee can modify escaped stack storage. Nonvolatile values
    // already captured in registers remain valid under the Windows x64 ABI.
    s.stack.clear(); s.nonzeroCondition.clear();
}
inline void update(State& s, const Instruction& in) {
    const auto& operands = in.typedOperands;
    const auto effects = LiftInstructionSemantics(in, Arch::X64);
    if (effects.repeated) { s.registers.clear(); s.stack.clear(); s.nonzeroCondition.clear(); return; }
    if ((in.mnemonic == "push" || in.mnemonic == "pop") && operands.size() == 1) {
        if (operands[0].widthBits != 64 ||
            (in.mnemonic == "pop" && (operands[0].kind != OperandKind::Register ||
                DescribeRegisterSlice(operands[0].registerName, operands[0].widthBits, Arch::X64).storage == "rsp"))) {
            s.registers.clear(); s.stack.clear(); s.nonzeroCondition.clear(); return;
        }
        auto sp = regValue(s, "rsp", 64);
        if (!sp.stack || sp.offset < INT64_MIN + 8 || sp.offset > INT64_MAX - 8) { s.registers.erase("rsp"); s.stack.clear(); return; }
        if (in.mnemonic == "push") {
            auto value = operand(s, in, operands[0]); sp.offset -= 8;
            storeStack(s, sp.offset, 64, value);
        } else {
            if (operands[0].kind == OperandKind::Register) putReg(s, operands[0], stackValue(s, sp.offset, operands[0].widthBits));
            sp.offset += 8;
        }
        sp.expression = "(caller_stack " + std::string(sp.offset < 0 ? "- " : "+ ") + hex(sp.offset < 0 ? uint64_t{0} - uint64_t(sp.offset) : uint64_t(sp.offset)) + ")";
        s.registers["rsp"] = sp; return;
    }
    Value value; bool assignment = false;
    if (operands.size() == 2 && (in.mnemonic == "cmp" || in.mnemonic == "test")) {
        const auto lhs = operand(s, in, operands[0]), rhs = operand(s, in, operands[1]);
        s.nonzeroCondition.clear();
        if (lhs.bits && lhs.bits == rhs.bits && !lhs.expression.empty() && !rhs.expression.empty())
            s.nonzeroCondition = in.mnemonic == "cmp" ? "(" + lhs.expression + " != " + rhs.expression + ")" :
                "((" + lhs.expression + " & " + rhs.expression + ") != 0)";
        return;
    }
    if (operands.size() == 1 && (in.mnemonic == "setnz" || in.mnemonic == "setne" || in.mnemonic == "setz" || in.mnemonic == "sete")) {
        value = {s.nonzeroCondition.empty() ? "" : "int(" + std::string(in.mnemonic == "setz" || in.mnemonic == "sete" ? "not " : "") + s.nonzeroCondition + ")", 8};
        assignment = true;
    }
    if (operands.size() == 2) {
        const auto& dst = operands[0]; const auto& src = operands[1];
        if ((in.mnemonic == "mov" || in.mnemonic == "movabs") && dst.widthBits == src.widthBits) { value = operand(s, in, src); assignment = true; }
        else if (in.mnemonic == "movzx" && src.widthBits < dst.widthBits) { value = operand(s, in, src); value.bits = dst.widthBits; assignment = true; }
        else if (in.mnemonic == "lea" && dst.widthBits == 64 && src.kind == OperandKind::Memory) { value = address(s, in, src); assignment = true; }
        else if (in.mnemonic == "xor" && dst.kind == OperandKind::Register && src.kind == OperandKind::Register && dst.registerName == src.registerName) {
            value = number(0, dst.widthBits); assignment = true;
        } else if ((in.mnemonic == "add" || in.mnemonic == "sub") && dst.kind == OperandKind::Register && src.kind == OperandKind::Immediate) {
            auto before = operand(s, in, dst);
            int64_t change = static_cast<int64_t>(src.immediate);
            if (src.immediateSigned && src.widthBits && src.widthBits < 64 && (src.immediate & (uint64_t{1} << (src.widthBits - 1))))
                change = static_cast<int64_t>(src.immediate | ~mask(src.widthBits));
            if (in.mnemonic == "sub") { if (change == INT64_MIN) before = {}; else change = -change; }
            if (before.stack && dst.widthBits == 64 && change >= -1048576 && change <= 1048576 &&
                before.offset >= INT64_MIN + 1048576 && before.offset <= INT64_MAX - 1048576) {
                before.offset += change; value = before;
                value.expression = "(caller_stack " + std::string(value.offset < 0 ? "- " : "+ ") + hex(value.offset < 0 ? uint64_t{0} - uint64_t(value.offset) : uint64_t(value.offset)) + ")";
            } else if (before.constant) value = number(before.number + static_cast<uint64_t>(change), dst.widthBits);
            assignment = true;
        }
    }
    const bool conditionalSet = in.mnemonic == "setnz" || in.mnemonic == "setne" || in.mnemonic == "setz" || in.mnemonic == "sete";
    if (effects.flagsWritten || effects.unknownFlagEffects || (effects.opcode == IntermediateOpcode::Unknown && !conditionalSet)) s.nonzeroCondition.clear();
    // Compute assignment before invalidating the old register family.
    const std::string assignedStorage = assignment && !operands.empty() && operands[0].kind == OperandKind::Register ?
        DescribeRegisterSlice(operands[0].registerName, operands[0].widthBits, Arch::X64).storage : "";
    for (const auto& name : effects.registersWritten) {
        const auto family = DescribeRegisterSlice(name, 0, Arch::X64).storage;
        if (family != assignedStorage) s.registers.erase(family);
    }
    if (effects.unknownRegisterEffects) s.registers.clear();
    if (!operands.empty() && assignment && OperandWrites(operands[0].access)) {
        const auto& dst = operands[0];
        if (dst.kind == OperandKind::Register) putReg(s, dst, value);
        else if (dst.kind == OperandKind::Memory) {
            const auto at = address(s, in, dst);
            if (at.stack) storeStack(s, at.offset, dst.widthBits, value); else s.stack.clear();
        }
    } else if (effects.writesMemory || effects.unknownMemoryEffects) s.stack.clear();
}
inline bool matched(const Value& value, uint64_t stringVA) { return value.bits == 64 && value.constant && value.number == stringVA; }
inline bool identifierStart(unsigned char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_'; }
inline bool identifierPart(unsigned char c) { return identifierStart(c) || (c >= '0' && c <= '9'); }
template<typename Visitor> inline void visitIdentifiers(const std::string& text, const Visitor& visitor) {
    for (size_t at = 0; at < text.size();) {
        if (!identifierStart(static_cast<unsigned char>(text[at]))) { ++at; continue; }
        const size_t begin = at++;
        while (at < text.size() && identifierPart(static_cast<unsigned char>(text[at]))) ++at;
        visitor(begin, at - begin);
    }
}
inline std::string renameInputs(const std::string& text, const std::map<std::string, std::string>& names) {
    std::string out; size_t copied = 0;
    visitIdentifiers(text, [&](size_t begin, size_t length) {
        const auto found = names.find(text.substr(begin, length));
        if (found == names.end()) return;
        out.append(text, copied, begin - copied); out += found->second; copied = begin + length;
    });
    out.append(text, copied, text.size() - copied); return out;
}
// Presentation only: captured machine values above remain immutable. Show just
// the reads needed by this result, retaining transitive address dependencies,
// original source order and instruction comments. Token replacement avoids
// confusing names such as input_at_1 and input_at_10 or similarly named helpers.
inline std::pair<std::string, std::string> readableInputs(const std::string& prelude, const std::string& expression) {
    struct Line { std::string name, text, rhs; bool needed = false; };
    std::vector<Line> lines;
    for (size_t begin = 0; begin < prelude.size();) {
        const size_t end = prelude.find('\n', begin);
        const auto line = prelude.substr(begin, end == std::string::npos ? std::string::npos : end - begin);
        const size_t assignment = line.find(" = ");
        if (assignment != std::string::npos && line.rfind("input_at_", 0) == 0)
            lines.push_back({line.substr(0, assignment), line, line.substr(assignment + 3)});
        if (end == std::string::npos) break;
        begin = end + 1;
    }
    std::set<std::string> needed;
    const auto require = [&](const std::string& text) {
        visitIdentifiers(text, [&](size_t begin, size_t length) { needed.insert(text.substr(begin, length)); });
    };
    require(expression);
    for (auto at = lines.rbegin(); at != lines.rend(); ++at) {
        if (!needed.count(at->name)) continue;
        at->needed = true; require(at->rhs);
    }
    std::map<std::string, std::string> names;
    for (const auto& line : lines) if (line.needed) names.emplace(line.name, "input_value_" + std::to_string(names.size() + 1));
    std::string out;
    for (const auto& line : lines) if (line.needed) out += renameInputs(line.text, names) + "\n";
    return {std::move(out), renameInputs(expression, names)};
}
inline bool argumentCarriesName(const State& s, uint64_t stringVA) {
    for (const char* reg : {"rcx", "rdx", "r8", "r9"}) if (matched(regValue(s, reg, 64), stringVA)) return true;
    const auto sp = regValue(s, "rsp", 64);
    if (sp.stack && sp.offset <= INT64_MAX - 96)
        for (int64_t offset = 32; offset < 96; offset += 8) if (matched(stackValue(s, sp.offset + offset, 64), stringVA)) return true;
    return false;
}
inline std::string namedImport(const std::vector<BinaryFile::Import>& imports, const Instruction& in) {
    if (in.typedOperands.size() != 1 || in.typedOperands[0].kind != OperandKind::Memory || in.typedOperands[0].widthBits != 64) return {};
    uint64_t slot = 0; if (!TryGetStaticMemoryAddress(in, in.typedOperands[0], slot)) return {};
    std::string name;
    for (const auto& import : imports) {
        if (!import.addressKnown || import.iatVA != slot) continue;
        std::string dll = import.dll;
        std::transform(dll.begin(), dll.end(), dll.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        if (dll != "advapi32.dll" && dll != "advapi32") return {};
        if (import.name != "RegSetValueExW" && import.name != "RegSetValueExA") return {};
        if (!name.empty() && name != import.name) return {};
        name = import.name;
    }
    return name;
}
inline std::vector<BehaviorSearchCandidate> trace(const std::vector<BinaryFile::Import>& imports,
    uint64_t originStart, uint64_t sourceVA, uint64_t stringVA, const std::string& matchedText,
    const std::function<bool(uint64_t, Instruction&)>& decode, const std::function<bool()>& stopped,
    const std::function<void(const std::string&)>& limited,
    const std::function<bool(const std::string&)>& nameEncodingMatches = {},
    const std::function<bool(uint64_t)>& isNoReturn = {}) {
    std::vector<BehaviorSearchCandidate> out;
    State seed = initial(originStart); size_t work = 0;
    // The caller has verified the anchor boundary. Preserve bounded straight-
    // line inputs before it, clearing uncertain flow rather than inventing joins.
    while (seed.va < sourceVA && work++ < 256) {
        if (stopped && stopped()) return {};
        Instruction in;
        if (!decode(seed.va, in) || !in.length || in.length > sourceVA - seed.va) return {};
        if (InstructionIsCall(in)) {
            uint64_t target = 0;
            if (isNoReturn && TryGetDirectTarget(in, target) && isNoReturn(target)) return {};
            opaqueCall(seed);
        }
        else if (InstructionEndsBlock(in)) seed = initial(seed.va);
        else update(seed, in);
        seed.va += in.length;
    }
    if (seed.va != sourceVA) { limited("Named-write origin scan reached its bounded instruction limit."); return out; }
    seed.path = {{stringVA, "Matched setting name: " + matchedText.substr(0, 160)}, {sourceVA, "Decoded instruction references this string"}};
    std::deque<State> queue; queue.push_back(std::move(seed));
    std::set<uint64_t> emitted;
    while (!queue.empty() && work++ < 768) {
        if (stopped && stopped()) return {};
        State s = std::move(queue.front()); queue.pop_front();
        if (!s.visited.emplace(s.va, s.depth).second) { limited("Named-write loop path was bounded; unvisited iterations remain unknown."); continue; }
        Instruction in; if (!decode(s.va, in) || !in.length || in.length > UINT64_MAX - in.address) continue;
        const auto next = in.address + in.length;
        const bool call = InstructionIsCall(in), branch = InstructionEndsBlock(in);
        const auto api = (call || branch) ? namedImport(imports, in) : std::string{};
        if (!api.empty() && matched(regValue(s, "rdx", 64), stringVA) &&
            (!nameEncodingMatches || nameEncodingMatches(api))) {
            if (emitted.insert(in.address).second) {
                BehaviorSearchCandidate c; c.instructionVA = in.address; c.instructionVAValid = true;
                c.stringVA = stringVA; c.stringRefVA = sourceVA; c.matchedText = matchedText.substr(0, 2048);
                c.action = BehaviorSearchAction::Write; c.evidenceKind = BehaviorSearchEvidenceKind::NamedRegistryWrite;
                c.apiName = api; c.rank = 2000 - int(s.depth * 10); c.instruction = InstructionText(in);
                c.targetExpression = quoted(matchedText);
                c.path = s.path; c.path.push_back({in.address, api + ": writes this exact named registry value"});
                c.explanation = "The matched string reaches the value-name argument of ADVAPI32!" + api +
                    " through decoded Windows x64 register/stack copies and direct calls, assuming callees follow the Windows x64 register-preservation convention. This call writes the saved setting; it is not a read or availability check. "
                    "The call must return ERROR_SUCCESS (0) to confirm the write. Runtime success and when the app applies the setting are not observed.";
                if (s.conditional) c.explanation += " This is a possible conditional path, not proof that it executes.";
                auto sp = regValue(s, "rsp", 64);
                Value data, count;
                const int64_t stackShift = call ? 0 : 8; // tail-call entry retains a return address
                if (sp.stack && sp.offset <= INT64_MAX - 48) {
                    data = stackValue(s, sp.offset + 32 + stackShift, 64);
                    count = stackValue(s, sp.offset + 40 + stackShift, 32);
                }
                auto type = regValue(s, "r9d", 32);
                auto reserved = regValue(s, "r8d", 32);
                c.pythonPreview = "# Explanatory names for a Windows registry write; original source names are not recovered.\n";
                c.pythonPreview += "# caller_* captures registers at the beginning of this decoded path.\n";
                const size_t inputPosition = c.pythonPreview.size();
                c.pythonPreview += "registry_key = rcx  # handle at this API call; full key path not proved\n";
                c.pythonPreview += "setting_name = " + quoted(matchedText) + "\n";
                c.pythonPreview += "value_type = " + (type.constant ? hex(type.number) : "r9d") + (type.constant && type.number == 4 ? "  # REG_DWORD: a 32-bit value\n" : "  # API argument at this call\n");
                c.pythonPreview += "reserved = " + (reserved.constant ? hex(reserved.number) : "r8d") + "\n";
                const std::string spText = stackShift ? "rsp + 0x28" : "rsp + 0x20";
                c.pythonPreview += "value_data_address = read_u64(" + spText + ")\n";
                c.pythonPreview += "value_size = " + (count.constant ? hex(count.number) : "read_u32(rsp + " + std::string(stackShift ? "0x30" : "0x28") + ")") + "\n";
                if (type.constant && type.number == 4 && count.constant && count.number == 4) {
                    const auto stored = data.stack ? stackValue(s, data.offset, 32) : Value{};
                    c.widthBits = 32;
                    c.valueExpression = stored.expression.empty() ? "read_u32(value_data_address)" : stored.expression;
                    auto inputs = readableInputs(s.prelude, c.valueExpression);
                    c.pythonPreview.insert(inputPosition, inputs.first);
                    c.valueExpression = std::move(inputs.second);
                    c.pythonPreview += "new_value = " + c.valueExpression + "  # bytes supplied to the write\n";
                }
                c.pythonPreview += "status = " + api + "(registry_key, setting_name, reserved, value_type, value_data_address, value_size)\n";
                c.pythonPreview += "# status == 0 means the saved setting was written; success is not observed here.\n";
                out.push_back(std::move(c));
            }
        }
        const auto enqueue = [&](State state) { if (queue.size() < 32) queue.push_back(std::move(state)); else limited("Named-write control-flow frontier limit reached."); };
        if (InstructionIsReturn(in) || InstructionIsSubroutineReturn(in)) continue;
        uint64_t target = 0; const bool direct = TryGetDirectTarget(in, target);
        if (call) {
            if (direct && isNoReturn && isNoReturn(target)) continue;
            if (direct && argumentCarriesName(s, stringVA)) {
                if (s.depth < 4) {
                    State child = s; child.va = target; ++child.depth;
                    const auto sp = regValue(child, "rsp", 64);
                    if (sp.stack && sp.offset > INT64_MIN + 8) { child.registers["rsp"].offset -= 8; storeStack(child, sp.offset - 8, 64, {}); }
                    else child.registers.erase("rsp");
                    if (child.path.size() < 16) child.path.push_back({in.address, "Direct call carrying the matched setting name to " + hex(target)});
                    enqueue(std::move(child));
                } else limited("Named-write wrapper depth limit reached.");
            }
            opaqueCall(s); s.va = next; enqueue(std::move(s)); continue;
        }
        if (branch) {
            if (direct) {
                State child = s; child.va = target;
                if (child.path.size() < 16) child.path.push_back({in.address, "Decoded branch to " + hex(target)});
                child.conditional |= in.flow.kind == FlowKind::ConditionalBranch;
                enqueue(std::move(child));
            }
            if (in.flow.kind == FlowKind::ConditionalBranch) { s.va = next; s.conditional = true; enqueue(std::move(s)); }
            continue;
        }
        update(s, in); s.va = next; enqueue(std::move(s));
    }
    if (!queue.empty()) limited("Named-write instruction budget reached; additional paths remain unknown.");
    return out;
}
} // namespace ds::behavior_named_write_detail

namespace ds {
inline std::vector<BehaviorSearchCandidate> FindBehaviorNamedWrites(const BinaryFile& bin, Arch arch,
    uint64_t originStart, uint64_t sourceVA, uint64_t stringVA, const std::string& matchedText,
    const std::function<bool(uint64_t, Instruction&)>& decode, const std::function<bool()>& stopped,
    const std::function<void(const std::string&)>& limited,
    const std::function<bool(uint64_t)>& isNoReturn = {}) {
    if (arch != Arch::X64 || bin.format() != BinFormat::PE32Plus) return {};
    bool supportedImport = false;
    for (const auto& import : bin.imports()) {
        std::string dll = import.dll;
        std::transform(dll.begin(), dll.end(), dll.begin(), [](unsigned char c) { return char(std::tolower(c)); });
        supportedImport |= import.addressKnown && (dll == "advapi32" || dll == "advapi32.dll") &&
            (import.name == "RegSetValueExW" || import.name == "RegSetValueExA");
    }
    if (!supportedImport) return {};
    const auto encodingMatches = [&](const std::string& api) {
        const bool matches = behavior_named_write_detail::stringBytesMatch(bin, stringVA, matchedText, api.back() == 'W');
        if (!matches) limited("A registry value-name argument did not match the complete string bytes in the API's encoding.");
        return matches;
    };
    return behavior_named_write_detail::trace(bin.imports(), originStart, sourceVA, stringVA, matchedText, decode, stopped, limited, encodingMatches, isNoReturn);
}
} // namespace ds
