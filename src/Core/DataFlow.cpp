#include "DataFlow.h"
#include "DataFlowTyped.h"

#include <algorithm>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <exception>
#include <limits>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ds {

namespace {

enum class X86Cond { E, NE, A, AE, B, BE, G, GE, L, LE, S, NS, O, NO, P, NP, Unknown };

template<class F> struct FinishTypedFlags {
    F finish;
    ~FinishTypedFlags() noexcept(false) { if (!std::uncaught_exceptions()) finish(); }
};

X86Cond decodeCond(const std::string& m) {
    if (m == "je" || m == "jz") return X86Cond::E;
    if (m == "jne" || m == "jnz") return X86Cond::NE;
    if (m == "ja" || m == "jnbe") return X86Cond::A;
    if (m == "jae" || m == "jnb" || m == "jnc") return X86Cond::AE;
    if (m == "jb" || m == "jc" || m == "jnae") return X86Cond::B;
    if (m == "jbe" || m == "jna") return X86Cond::BE;
    if (m == "jg" || m == "jnle") return X86Cond::G;
    if (m == "jge" || m == "jnl") return X86Cond::GE;
    if (m == "jl" || m == "jnge") return X86Cond::L;
    if (m == "jle" || m == "jng") return X86Cond::LE;
    if (m == "js") return X86Cond::S;
    if (m == "jns") return X86Cond::NS;
    if (m == "jo") return X86Cond::O;
    if (m == "jno") return X86Cond::NO;
    if (m == "jp" || m == "jpe") return X86Cond::P;
    if (m == "jnp" || m == "jpo") return X86Cond::NP;
    return X86Cond::Unknown;
}

X86Cond invertCond(X86Cond c) {
    switch (c) {
        case X86Cond::E: return X86Cond::NE; case X86Cond::NE: return X86Cond::E;
        case X86Cond::A: return X86Cond::BE; case X86Cond::BE: return X86Cond::A;
        case X86Cond::AE: return X86Cond::B; case X86Cond::B: return X86Cond::AE;
        case X86Cond::G: return X86Cond::LE; case X86Cond::LE: return X86Cond::G;
        case X86Cond::GE: return X86Cond::L; case X86Cond::L: return X86Cond::GE;
        case X86Cond::S: return X86Cond::NS; case X86Cond::NS: return X86Cond::S;
        case X86Cond::O: return X86Cond::NO; case X86Cond::NO: return X86Cond::O;
        case X86Cond::P: return X86Cond::NP; case X86Cond::NP: return X86Cond::P;
        default: return X86Cond::Unknown;
    }
}

uint16_t flagWidth(const FlagProvenance& p) {
    return !p.widthBits ? 64 : p.widthBits <= 8 ? 8 : p.widthBits <= 16 ? 16 :
           p.widthBits <= 32 ? 32 : 64;
}

bool wholeParenthesized(const std::string& value) {
    if (value.size() < 2 || value.front() != '(' || value.back() != ')') return false;
    int depth = 0;
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '(') ++depth;
        else if (value[i] == ')' && (--depth == 0)) return i + 1 == value.size();
        if (depth < 0) return false;
    }
    return false;
}

std::string flagCast(bool isSigned, uint16_t width, const std::string& value) {
    std::string operand = value;
    while (wholeParenthesized(operand)) operand = operand.substr(1, operand.size() - 2);
    const std::string cast = "(" + std::string(isSigned ? "int" : "uint") +
                             std::to_string(width) + "_t)";
    if (operand.rfind(cast, 0) == 0 &&
        wholeParenthesized(operand.substr(cast.size())))
        return operand;
    const std::string opposite = "(" + std::string(isSigned ? "uint" : "int") +
                                 std::to_string(width) + "_t)";
    if (operand.rfind(opposite, 0) == 0 &&
        wholeParenthesized(operand.substr(opposite.size())))
        return cast + operand.substr(opposite.size());
    return cast + "(" + operand + ")";
}

std::string signMask(uint16_t width) {
    if (width == 64) return "0x8000000000000000ULL";
    char text[24];
    std::snprintf(text, sizeof(text), "0x%llXU",
                  static_cast<unsigned long long>(uint64_t{1} << (width - 1)));
    return text;
}

std::string resultValue(const FlagProvenance& p, uint16_t width) {
    if (p.kind == CmpKind::Cmp)
        return flagCast(false, width, flagCast(false, width, p.lhs) + " - " +
                                    flagCast(false, width, p.rhs));
    if (p.kind == CmpKind::TestAnd)
        return flagCast(false, width, flagCast(false, width, p.lhs) + " & " +
                                      flagCast(false, width, p.rhs));
    return flagCast(false, width, p.lhs);
}

std::string flagExpression(X86Flag flag, const FlagProvenance& p) {
    if (!p.valid) return {};
    const uint16_t width = flagWidth(p);
    const std::string uResult = flagCast(false, width, p.lhs);
    const std::string uRhs = flagCast(false, width, p.rhs);
    const std::string result = resultValue(p, width);
    switch (flag) {
        case X86Flag::Zero:
            if (p.kind == CmpKind::Cmp) return uResult + " == " + uRhs;
            return result + " == 0";
        case X86Flag::Sign:
            return flagCast(true, width, result) + " < 0";
        case X86Flag::Carry:
            switch (p.kind) {
                case CmpKind::Cmp:
                    return flagCast(false, width, p.lhs) + " < " + uRhs;
                case CmpKind::TestZero: case CmpKind::TestAnd: case CmpKind::LogicResult:
                    return "false"; // TEST/AND/OR/XOR clear CF.
                case CmpKind::AddResult:
                    // With result and either addend, carry is result < addend.
                    return uResult + " < " + uRhs;
                case CmpKind::SubResult: {
                    // Reconstruct the old destination modulo the operation width.
                    const std::string old = flagCast(false, width, uResult + " + " + uRhs);
                    return old + " < " + uRhs;
                }
                case CmpKind::NegResult:
                    return uResult + " != 0";
                default: return {};
            }
        case X86Flag::Overflow:
            switch (p.kind) {
                case CmpKind::TestZero: case CmpKind::TestAnd: case CmpKind::LogicResult:
                    return "false"; // TEST/AND/OR/XOR clear OF.
                case CmpKind::IncResult:
                case CmpKind::NegResult:
                    return uResult + " == " + signMask(width);
                case CmpKind::DecResult: {
                    const uint64_t maxSigned = width == 64 ? 0x7FFFFFFFFFFFFFFFull :
                        ((uint64_t{1} << (width - 1)) - 1);
                    char text[24]; std::snprintf(text, sizeof(text), width == 64 ? "0x%llXULL" : "0x%llXU",
                                                static_cast<unsigned long long>(maxSigned));
                    return uResult + " == " + text;
                }
                case CmpKind::AddResult: {
                    const std::string old = flagCast(false, width, uResult + " - " + uRhs);
                    return "((~(" + old + " ^ " + uRhs + ") & (" + old + " ^ " + uResult +
                           ") & " + signMask(width) + ") != 0)";
                }
                case CmpKind::Cmp: {
                    const std::string left = flagCast(false, width, p.lhs);
                    const std::string value = flagCast(false, width, left + " - " + uRhs);
                    return "(((" + left + " ^ " + uRhs + ") & (" + left + " ^ " + value +
                           ") & " + signMask(width) + ") != 0)";
                }
                case CmpKind::SubResult: {
                    const std::string old = flagCast(false, width, uResult + " + " + uRhs);
                    return "(((" + old + " ^ " + uRhs + ") & (" + old + " ^ " + uResult +
                           ") & " + signMask(width) + ") != 0)";
                }
                default: return {};
            }
        case X86Flag::Parity:
            return {}; // No invented parity helper: expose jp_cc/jnp_cc instead.
        default:
            return {};
    }
}

bool sameCmpOrigin(const FlagState& state, uint8_t needed,
                   const FlagProvenance*& origin) {
    origin = nullptr;
    for (uint8_t index = 0; index < static_cast<uint8_t>(X86Flag::Count); ++index) {
        if (!(needed & static_cast<uint8_t>(1u << index))) continue;
        const X86Flag flag = static_cast<X86Flag>(index);
        const FlagProvenance& p = state.get(flag);
        if (!p.valid || p.kind != CmpKind::Cmp) return false;
        if (!origin) origin = &p;
        else if (!origin->sameOrigin(p)) return false;
    }
    return origin != nullptr;
}

} // namespace

DataFlowCondition DecodeDataFlowCondition(const std::string& mnemonic) {
    const auto code = decodeCond(mnemonic);
    return code == X86Cond::Unknown ? DataFlowCondition::Unknown :
        static_cast<DataFlowCondition>(static_cast<unsigned>(code) + 1);
}

std::string RenderX86Condition(const std::string& mnemonic, const FlagState& state, bool negate) {
    const std::string fallback = negate ? "!" + mnemonic + "_cc" : mnemonic + "_cc";
    X86Cond cond = decodeCond(mnemonic);
    if (cond == X86Cond::Unknown) return fallback;
    if (negate) cond = invertCond(cond);

    // Preserve the compact, readable relation when all required flags came
    // from one CMP. The cast encodes the Jcc's signedness and exact width.
    const FlagProvenance* cmp = nullptr;
    uint8_t needed = 0;
    switch (cond) {
        case X86Cond::E: case X86Cond::NE: needed = kX86FlagZF; break;
        case X86Cond::A: case X86Cond::BE: needed = kX86FlagCF | kX86FlagZF; break;
        case X86Cond::AE: case X86Cond::B: needed = kX86FlagCF; break;
        case X86Cond::G: case X86Cond::LE: needed = kX86FlagZF | kX86FlagSF | kX86FlagOF; break;
        case X86Cond::GE: case X86Cond::L: needed = kX86FlagSF | kX86FlagOF; break;
        case X86Cond::S: case X86Cond::NS: needed = kX86FlagSF; break;
        case X86Cond::O: case X86Cond::NO: needed = kX86FlagOF; break;
        case X86Cond::P: case X86Cond::NP: needed = kX86FlagPF; break;
        default: break;
    }
    if (cond == X86Cond::E || cond == X86Cond::NE) {
        const FlagProvenance& zero = state.get(X86Flag::Zero);
        if (zero.valid) {
            if (zero.kind == CmpKind::Cmp)
                return flagCast(false, flagWidth(zero), zero.lhs) +
                       (cond == X86Cond::E ? " == " : " != ") +
                       flagCast(false, flagWidth(zero), zero.rhs);
            return resultValue(zero, flagWidth(zero)) +
                   (cond == X86Cond::E ? " == 0" : " != 0");
        }
    }
    if (sameCmpOrigin(state, needed, cmp)) {
        const char* op = nullptr;
        bool unsignedRelation = false, signedRelation = false;
        switch (cond) {
            case X86Cond::E: op = "=="; break; case X86Cond::NE: op = "!="; break;
            case X86Cond::A: op = ">"; unsignedRelation = true; break;
            case X86Cond::AE: op = ">="; unsignedRelation = true; break;
            case X86Cond::B: op = "<"; unsignedRelation = true; break;
            case X86Cond::BE: op = "<="; unsignedRelation = true; break;
            case X86Cond::G: op = ">"; signedRelation = true; break;
            case X86Cond::GE: op = ">="; signedRelation = true; break;
            case X86Cond::L: op = "<"; signedRelation = true; break;
            case X86Cond::LE: op = "<="; signedRelation = true; break;
            default: break; // JS/JO/JP are individual flag tests, not comparisons.
        }
        if (op) {
            if (unsignedRelation)
                return flagCast(false, flagWidth(*cmp), cmp->lhs) + " " + op + " " +
                       flagCast(false, flagWidth(*cmp), cmp->rhs);
            if (signedRelation)
                return flagCast(true, flagWidth(*cmp), cmp->lhs) + " " + op + " " +
                       flagCast(true, flagWidth(*cmp), cmp->rhs);
            return flagCast(false, flagWidth(*cmp), cmp->lhs) + " " + op + " " +
                   flagCast(false, flagWidth(*cmp), cmp->rhs);
        }
    }

    auto expression = [&](X86Flag flag) { return flagExpression(flag, state.get(flag)); };
    std::string cf = expression(X86Flag::Carry), zf = expression(X86Flag::Zero);
    std::string sf = expression(X86Flag::Sign), of = expression(X86Flag::Overflow);
    std::string pf = expression(X86Flag::Parity);
    switch (cond) {
        case X86Cond::E:  return zf.empty() ? fallback : "(" + zf + ")";
        case X86Cond::NE: return zf.empty() ? fallback : "!(" + zf + ")";
        case X86Cond::A:  return cf.empty() || zf.empty() ? fallback : "!(" + cf + ") && !(" + zf + ")";
        case X86Cond::AE: return cf.empty() ? fallback : "!(" + cf + ")";
        case X86Cond::B:  return cf.empty() ? fallback : "(" + cf + ")";
        case X86Cond::BE: return cf.empty() || zf.empty() ? fallback : "(" + cf + ") || (" + zf + ")";
        case X86Cond::G:  return zf.empty() || sf.empty() || of.empty() ? fallback :
                                "!(" + zf + ") && ((" + sf + ") == (" + of + "))";
        case X86Cond::GE: return sf.empty() || of.empty() ? fallback : "(" + sf + ") == (" + of + ")";
        case X86Cond::L:  return sf.empty() || of.empty() ? fallback : "(" + sf + ") != (" + of + ")";
        case X86Cond::LE: return zf.empty() || sf.empty() || of.empty() ? fallback :
                                "(" + zf + ") || ((" + sf + ") != (" + of + "))";
        case X86Cond::S:  return sf.empty() ? fallback : "(" + sf + ")";
        case X86Cond::NS: return sf.empty() ? fallback : "!(" + sf + ")";
        case X86Cond::O:  return of.empty() ? fallback : "(" + of + ")";
        case X86Cond::NO: return of.empty() ? fallback : "!(" + of + ")";
        case X86Cond::P:  return pf.empty() ? fallback : "(" + pf + ")";
        case X86Cond::NP: return pf.empty() ? fallback : "!(" + pf + ")";
        default: return fallback;
    }
}

BranchConditionExplanation ExplainX86Condition(const std::string& mnemonic,
                                               const FlagState& flags,
                                               uint64_t branchVA, bool negate) {
    BranchConditionExplanation result;
    result.branchVA = branchVA;
    result.condition = RenderX86Condition(mnemonic, flags, negate);
    X86Cond condition = decodeCond(mnemonic);
    if (negate) condition = invertCond(condition);
    const char* relation = nullptr;
    switch (condition) {
        case X86Cond::E: result.requiredFlags = kX86FlagZF; relation = "equals"; break;
        case X86Cond::NE: result.requiredFlags = kX86FlagZF; relation = "does not equal"; break;
        case X86Cond::A: result.requiredFlags = kX86FlagCF | kX86FlagZF; relation = "is above"; break;
        case X86Cond::AE: result.requiredFlags = kX86FlagCF; relation = "is at least"; break;
        case X86Cond::B: result.requiredFlags = kX86FlagCF; relation = "is below"; break;
        case X86Cond::BE: result.requiredFlags = kX86FlagCF | kX86FlagZF; relation = "is at most"; break;
        case X86Cond::G: result.requiredFlags = kX86FlagZF | kX86FlagSF | kX86FlagOF; relation = "is greater than"; break;
        case X86Cond::GE: result.requiredFlags = kX86FlagSF | kX86FlagOF; relation = "is at least"; break;
        case X86Cond::L: result.requiredFlags = kX86FlagSF | kX86FlagOF; relation = "is less than"; break;
        case X86Cond::LE: result.requiredFlags = kX86FlagZF | kX86FlagSF | kX86FlagOF; relation = "is at most"; break;
        case X86Cond::S: case X86Cond::NS: result.requiredFlags = kX86FlagSF; break;
        case X86Cond::O: case X86Cond::NO: result.requiredFlags = kX86FlagOF; break;
        case X86Cond::P: case X86Cond::NP: result.requiredFlags = kX86FlagPF; break;
        default: break;
    }
    if (condition == X86Cond::G || condition == X86Cond::GE ||
        condition == X86Cond::L || condition == X86Cond::LE)
        result.signedness = IntermediateSignedness::Signed;
    else if (condition == X86Cond::A || condition == X86Cond::AE ||
             condition == X86Cond::B || condition == X86Cond::BE)
        result.signedness = IntermediateSignedness::Unsigned;
    result.resolved = result.requiredFlags != 0;
    const FlagProvenance* common = nullptr;
    bool same = true;
    for (size_t index = 0; index < flags.flags.size(); ++index) {
        if (!(result.requiredFlags & (1u << index))) continue;
        const auto& provenance = flags.flags[index];
        if (!provenance.valid || flagExpression(static_cast<X86Flag>(index), provenance).empty())
            result.resolved = false;
        if (!common) { common = &provenance; result.widthBits = provenance.widthBits; }
        else if (!common->sameOrigin(provenance)) same = false;
        if (provenance.sourceValid &&
            std::find(result.contributingSources.begin(), result.contributingSources.end(),
                      provenance.sourceVA) == result.contributingSources.end())
            result.contributingSources.push_back(provenance.sourceVA);
    }
    if (result.contributingSources.size() == 1) {
        result.producerVA = result.contributingSources.front(); result.producerValid = true;
    }
    if (!result.resolved) {
        result.summary = "The jump tests CPU flags whose producing value is unresolved; the high-level condition is unknown.";
        return result;
    }
    if (same && common && relation && common->kind == CmpKind::Cmp) {
        result.summary = common->lhs + " " + relation + " " + common->rhs;
    } else if (same && common && (condition == X86Cond::E || condition == X86Cond::NE)) {
        const bool zero = condition == X86Cond::E;
        if (common->kind == CmpKind::TestZero)
            result.summary = common->lhs + (zero ? " is zero" : " is nonzero");
        else if (common->kind == CmpKind::TestAnd)
            result.summary = "the bits shared by " + common->lhs + " and " + common->rhs +
                             (zero ? " are zero" : " are nonzero");
        else result.summary = "the arithmetic result " + common->lhs +
                              (zero ? " is zero" : " is nonzero");
    } else result.summary = "the flag condition " + result.condition + " holds";
    if (result.widthBits) {
        result.summary += " (" + std::to_string(result.widthBits) + "-bit";
        if (result.signedness == IntermediateSignedness::Signed) result.summary += " signed";
        if (result.signedness == IntermediateSignedness::Unsigned) result.summary += " unsigned";
        result.summary += ")";
    }
    result.summary = "Jump when " + result.summary + "; otherwise continue to the next instruction.";
    return result;
}

namespace {

// ------------------------------------------------------------------ utils ---

std::string trim(const std::string& x) {
    size_t s = x.find_first_not_of(" \t");
    size_t e = x.find_last_not_of(" \t");
    return s == std::string::npos ? std::string() : x.substr(s, e - s + 1);
}
std::string lower(std::string s) {
    for (char& c : s) c = (char)std::tolower((unsigned char)c);
    return s;
}
// Split "a, b" at the first top-level comma (ignoring commas inside []/()).
bool split2(const std::string& ops, std::string& a, std::string& b) {
    int depth = 0;
    for (size_t i = 0; i < ops.size(); ++i) {
        char c = ops[i];
        if (c == '[' || c == '(') ++depth;
        else if (c == ']' || c == ')') --depth;
        else if (c == ',' && depth == 0) { a = trim(ops.substr(0, i)); b = trim(ops.substr(i + 1)); return true; }
    }
    a = trim(ops);
    return false;
}

// ------------------------------------------------------------- registers ---
// Canonical general-purpose register index 0..15 (x86 encoding order), -1 =
// untracked (rip / xmm / segment / unknown).  Register operands retain their
// exact architectural slice; `canon` is used only to key the backing storage.
enum { RAX=0, RCX=1, RDX=2, RBX=3, RSP=4, RBP=5, RSI=6, RDI=7 };

struct RegInfo {
    int canon = -1;
    RegisterSlice slice;
};

const std::unordered_map<std::string, int>& regTable() {
    static const std::unordered_map<std::string, int> t = [] {
        std::unordered_map<std::string, int> m;
        const char* r64[16] = {"rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi",
                               "r8","r9","r10","r11","r12","r13","r14","r15"};
        const char* r32[8]  = {"eax","ecx","edx","ebx","esp","ebp","esi","edi"};
        const char* r16[8]  = {"ax","cx","dx","bx","sp","bp","si","di"};
        const char* r8l[8]  = {"al","cl","dl","bl","spl","bpl","sil","dil"};
        const char* r8h[4]  = {"ah","ch","dh","bh"};
        for (int i = 0; i < 16; ++i) m[r64[i]] = i;
        for (int i = 0; i < 8;  ++i) { m[r32[i]] = i; m[r16[i]] = i; m[r8l[i]] = i; }
        for (int i = 0; i < 4;  ++i) m[r8h[i]] = i;
        for (int i = 8; i < 16; ++i) {
            std::string b = "r" + std::to_string(i);
            m[b + "d"] = i; m[b + "w"] = i; m[b + "b"] = i;
        }
        return m;
    }();
    return t;
}
bool lookupReg(const std::string& tok, RegInfo& out, Arch architecture = Arch::X64,
               uint16_t decodedWidth = 0) {
    auto& t = regTable();
    const std::string name = lower(tok);
    auto it = t.find(name);
    if (it == t.end()) return false;
    out.canon = it->second;
    out.slice = DescribeRegisterSlice(name, decodedWidth, architecture);
    return out.slice.widthBits != 0;
}

// --------------------------------------------------------------- operands ---

enum class OK { None, Reg, Imm, Mem, Sym };
struct BitPattern {
    uint64_t bits = 0;
    uint16_t widthBits = 64;
    bool signedInterpretation = false;
};

uint16_t normalizedBitWidth(uint16_t width) {
    if (!width || width > 64) return 64;
    return width;
}
uint64_t bitMask(uint16_t width) {
    width = normalizedBitWidth(width);
    return width == 64 ? (std::numeric_limits<uint64_t>::max)()
                       : ((uint64_t{1} << width) - 1);
}
uint64_t registerSliceMask(const RegisterSlice& slice, uint16_t storageBits) {
    const uint16_t width = slice.widthBits > storageBits ? storageBits : slice.widthBits;
    if (!width || slice.offsetBits >= storageBits) return 0;
    const uint16_t available = static_cast<uint16_t>(storageBits - slice.offsetBits);
    const uint16_t selected = width > available ? available : width;
    const uint64_t low = selected == 64 ? (std::numeric_limits<uint64_t>::max)()
                                        : ((uint64_t{1} << selected) - 1);
    return low << slice.offsetBits;
}
BitPattern makeBits(uint64_t bits, uint16_t width = 64, bool signedValue = false) {
    BitPattern value;
    value.widthBits = normalizedBitWidth(width);
    value.bits = bits & bitMask(value.widthBits);
    value.signedInterpretation = signedValue;
    return value;
}
bool bitPatternNegative(const BitPattern& value) {
    const uint16_t width = normalizedBitWidth(value.widthBits);
    return value.signedInterpretation &&
           (value.bits & (uint64_t{1} << (width - 1))) != 0;
}
uint64_t bitPatternMagnitude(const BitPattern& value) {
    return ((~value.bits) + 1u) & bitMask(value.widthBits);
}

struct Mem {
    bool baseReg = false; int baseCanon = -1; RegisterSlice baseSlice;
    bool hasIndex = false; int idxCanon = -1; RegisterSlice indexSlice; int scale = 1;
    long long disp = 0; bool ripRel = false; bool dispOnly = false;
    int width = 8; std::string raw;
};
struct Operand {
    size_t sourceIndex = 0;
    OK kind = OK::None;
    OperandAccess access = OperandAccess::None;
    RegInfo reg;
    BitPattern imm;
    Mem mem;
    std::string sym;     // symbol / unparsed token
    std::string raw;     // original text
    bool parsed = false;
};

bool parseSigned64(const std::string& s, int64_t& out) {
    std::string t = trim(s);
    if (t.empty()) return false;
    bool neg = false; size_t i = 0;
    if (t[0] == '+' || t[0] == '-') { neg = (t[0] == '-'); i = 1; }
    if (i == t.size()) return false;
    char* end = nullptr;
    errno = 0;
    unsigned long long v = std::strtoull(t.c_str() + i, &end, 0);
    if (errno == ERANGE || end == t.c_str() + i || *end != '\0') return false;
    const uint64_t maxPositive = static_cast<uint64_t>((std::numeric_limits<int64_t>::max)());
    const uint64_t maxNegativeMagnitude = maxPositive + 1u;
    if ((!neg && v > maxPositive) || (neg && v > maxNegativeMagnitude)) return false;
    if (!neg) out = static_cast<int64_t>(v);
    else if (v == maxNegativeMagnitude) out = (std::numeric_limits<int64_t>::min)();
    else out = -static_cast<int64_t>(v);
    return true;
}

bool parseImm(const std::string& s, BitPattern& out) {
    std::string t = trim(s);
    if (t.empty()) return false;
    bool neg = false; size_t i = 0;
    if (t[0] == '+' || t[0] == '-') { neg = t[0] == '-'; i = 1; }
    if (i == t.size()) return false;
    char* end = nullptr;
    errno = 0;
    const uint64_t magnitude = std::strtoull(t.c_str() + i, &end, 0);
    if (errno == ERANGE || end == t.c_str() + i || *end != '\0') return false;
    out = makeBits(neg ? uint64_t{0} - magnitude : magnitude, 64, neg);
    return true;
}

bool parseMem(const std::string& inside, Mem& m, Arch architecture) {
    // Tokenize on top-level + / - keeping the sign with each term.
    std::string s = trim(inside);
    m.baseReg = m.hasIndex = m.ripRel = false; m.disp = 0; m.scale = 1; m.baseCanon = m.idxCanon = -1;
    bool sawReg = false, sawDisp = false;
    size_t i = 0; int sign = 1;
    auto eat = [&](size_t from, size_t to) {
        std::string term = trim(s.substr(from, to - from));
        if (term.empty()) return;
        // reg*scale ?
        size_t star = term.find('*');
        if (star != std::string::npos) {
            std::string r = trim(term.substr(0, star));
            std::string sc = trim(term.substr(star + 1));
            RegInfo ri; int64_t scv = 1;
            if (lookupReg(r, ri, architecture) && parseSigned64(sc, scv) && scv > 0 && scv <= 8) {
                m.hasIndex = true; m.idxCanon = ri.canon; m.indexSlice = ri.slice;
                m.scale = static_cast<int>(scv);
                sawReg = true; return;
            }
        }
        RegInfo ri;
        if (lower(term) == "rip") { m.ripRel = true; sawReg = true; return; }
        if (lookupReg(term, ri, architecture)) {
            if (!m.baseReg) { m.baseReg = true; m.baseCanon = ri.canon; m.baseSlice = ri.slice; }
            else { m.hasIndex = true; m.idxCanon = ri.canon; m.indexSlice = ri.slice; }
            sawReg = true; return;
        }
        int64_t v = 0;
        if (parseSigned64(term, v)) {
            if (sign < 0) {
                if (v == (std::numeric_limits<int64_t>::min)()) { m.raw = "?"; return; }
                v = -v;
            }
            if ((v > 0 && m.disp > (std::numeric_limits<int64_t>::max)() - v) ||
                (v < 0 && m.disp < (std::numeric_limits<int64_t>::min)() - v)) {
                m.raw = "?"; return;
            }
            m.disp += v; sawDisp = true; return;
        }
        // Unrecognized term -> bail (handled by caller via return value).
        m.raw = "?";
    };
    size_t start = 0;
    for (i = 0; i < s.size(); ++i) {
        if (s[i] == '+' || s[i] == '-') {
            eat(start, i);
            sign = (s[i] == '-') ? -1 : 1;
            start = i + 1;
        }
    }
    eat(start, s.size());
    if (m.raw == "?") return false;
    m.dispOnly = (!m.baseReg && !m.hasIndex && !m.ripRel && sawDisp);
    (void)sawReg;
    return true;
}

bool parseOperand(const std::string& in, Operand& out, Arch architecture) {
    out = Operand{};
    out.raw = trim(in);
    std::string s = out.raw;
    if (s.empty()) return false;
    // Strip a leading size keyword and segment override.
    static const struct { const char* kw; int w; } sizes[] = {
        {"byte ptr",1},{"word ptr",2},{"dword ptr",4},{"qword ptr",8},{"xmmword ptr",16},{"ptr",0} };
    int memWidth = 0;
    std::string ls = lower(s);
    for (const auto& sz : sizes) {
        size_t kl = std::string(sz.kw).size();
        if (ls.rfind(sz.kw, 0) == 0) { memWidth = sz.w; s = trim(s.substr(kl)); ls = lower(s); break; }
    }
    if (ls.rfind("fs:", 0) == 0 || ls.rfind("gs:", 0) == 0) { s = s.substr(3); ls = lower(s); }

    if (!s.empty() && s.front() == '[' && s.back() == ']') {
        Mem m; m.width = memWidth ? memWidth : 8;
        if (!parseMem(s.substr(1, s.size() - 2), m, architecture)) { out.kind = OK::Sym; out.sym = out.raw; return false; }
        out.kind = OK::Mem; out.mem = m; out.parsed = true; return true;
    }
    RegInfo ri;
    if (lookupReg(s, ri, architecture)) { out.kind = OK::Reg; out.reg = ri; out.parsed = true; return true; }
    BitPattern v;
    if (parseImm(s, v)) { out.kind = OK::Imm; out.imm = v; out.parsed = true; return true; }
    out.kind = OK::Sym; out.sym = s; out.parsed = true; return true;   // symbol / label / fn name
}

bool operandFromTyped(const TypedOperand& typed, Operand& out, Arch architecture) {
    out = Operand{};
    out.access = typed.access;
    out.parsed = true;
    switch (typed.kind) {
        case OperandKind::Register: {
            out.raw = lower(typed.registerName);
            RegInfo reg;
            if (!lookupReg(out.raw, reg, architecture, typed.widthBits)) {
                // SIMD/control registers are intentionally outside the symbolic
                // register model. Keep the exact decoder spelling, but do not
                // pretend it aliases a general-purpose register.
                out.kind = OK::Sym;
                out.sym = out.raw;
                return true;
            }
            out.kind = OK::Reg;
            out.reg = reg;
            return true;
        }
        case OperandKind::Immediate:
        case OperandKind::Pointer:
            out.kind = OK::Imm;
            out.imm = makeBits(typed.immediate, typed.widthBits, typed.immediateSigned);
            return true;
        case OperandKind::Memory: {
            Mem memory;
            memory.width = typed.widthBits ? std::max<int>(1, typed.widthBits / 8) : 8;
            memory.disp = typed.displacement;
            memory.dispOnly = typed.displacementValid;
            const std::string base = lower(typed.baseRegister);
            const std::string index = lower(typed.indexRegister);
            if (base == "rip" || base == "eip") {
                memory.ripRel = true;
                memory.dispOnly = false;
            } else if (!base.empty()) {
                RegInfo reg;
                if (!lookupReg(base, reg, architecture)) return false;
                memory.baseReg = true;
                memory.baseCanon = reg.canon;
                memory.baseSlice = reg.slice;
                memory.dispOnly = false;
            }
            if (!index.empty()) {
                RegInfo reg;
                if (!lookupReg(index, reg, architecture)) return false;
                memory.hasIndex = true;
                memory.idxCanon = reg.canon;
                memory.indexSlice = reg.slice;
                memory.scale = typed.scale > 0 ? typed.scale : 1;
                memory.dispOnly = false;
            }
            out.kind = OK::Mem;
            out.mem = std::move(memory);
            return true;
        }
        default:
            return false;
    }
}

std::vector<std::string> splitOperands(const std::string& operands) {
    std::vector<std::string> result;
    int depth = 0;
    size_t begin = 0;
    for (size_t i = 0; i <= operands.size(); ++i) {
        const char c = i < operands.size() ? operands[i] : ',';
        if (c == '[' || c == '(') ++depth;
        else if (c == ']' || c == ')') --depth;
        else if (c == ',' && depth == 0) {
            const std::string token = trim(operands.substr(begin, i - begin));
            if (!token.empty()) result.push_back(token);
            begin = i + 1;
        }
    }
    return result;
}

// Production decoders provide typedOperands; never reparse their formatted
// operand string. Text parsing remains only for deliberately minimal test and
// compatibility decoders that expose no typed model at all.
bool decodeOperands(const Instruction& instruction, std::vector<Operand>& out,
                    Arch architecture) {
    out.clear();
    if (!instruction.typedOperands.empty()) {
        out.reserve(instruction.typedOperands.size());
        for (const TypedOperand& typed : instruction.typedOperands) {
            Operand operand;
            if (!operandFromTyped(typed, operand, architecture)) return false;
            operand.sourceIndex = out.size();
            out.push_back(std::move(operand));
        }
        return !out.empty();
    }
    const std::vector<std::string> tokens = splitOperands(instruction.operands);
    out.reserve(tokens.size());
    for (const std::string& token : tokens) {
        Operand operand;
        if (!parseOperand(token, operand, architecture)) return false;
        operand.sourceIndex = out.size();
        out.push_back(std::move(operand));
    }
    return !out.empty();
}

uint16_t operandWidthBits(const Operand& operand) {
    if (operand.kind == OK::Reg) return operand.reg.slice.widthBits;
    if (operand.kind == OK::Mem) return static_cast<uint16_t>(operand.mem.width * 8);
    if (operand.kind == OK::Imm) return operand.imm.widthBits;
    return 0;
}

bool sameOperand(const Operand& a, const Operand& b) {
    if (a.kind != b.kind) return false;
    if (a.kind == OK::Reg)
        return a.reg.canon == b.reg.canon &&
               a.reg.slice.widthBits == b.reg.slice.widthBits &&
               a.reg.slice.offsetBits == b.reg.slice.offsetBits;
    if (a.kind == OK::Imm)
        return a.imm.bits == b.imm.bits && a.imm.widthBits == b.imm.widthBits;
    if (a.kind == OK::Mem)
        return a.mem.baseReg == b.mem.baseReg && a.mem.baseCanon == b.mem.baseCanon &&
               a.mem.hasIndex == b.mem.hasIndex && a.mem.idxCanon == b.mem.idxCanon &&
               a.mem.baseSlice.widthBits == b.mem.baseSlice.widthBits &&
               a.mem.baseSlice.offsetBits == b.mem.baseSlice.offsetBits &&
               a.mem.indexSlice.widthBits == b.mem.indexSlice.widthBits &&
               a.mem.indexSlice.offsetBits == b.mem.indexSlice.offsetBits &&
               a.mem.scale == b.mem.scale && a.mem.disp == b.mem.disp &&
               a.mem.ripRel == b.mem.ripRel;
    return a.raw == b.raw && a.sym == b.sym;
}

std::string immText(const BitPattern& value) {
    char b[32];
    if (bitPatternNegative(value))
        std::snprintf(b, sizeof(b), "-0x%llX",
                      static_cast<unsigned long long>(bitPatternMagnitude(value)));
    else if (value.bits < 16)
        std::snprintf(b, sizeof(b), "%llu", static_cast<unsigned long long>(value.bits));
    else
        std::snprintf(b, sizeof(b), "0x%llX", static_cast<unsigned long long>(value.bits));
    return b;
}
std::string signedMagnitudeText(int64_t value) {
    const uint64_t magnitude = value < 0
        ? uint64_t(-(value + 1)) + 1u : static_cast<uint64_t>(value);
    return immText(makeBits(magnitude, 64, false));
}
std::string addressText(uint64_t value) {
    if (!value) return "0";
    char b[32]; std::snprintf(b, sizeof(b), "0x%llX", (unsigned long long)value); return b;
}

// The assignment target for a (possibly partial) register write. A 32-bit write
// zeroes the upper 32 bits, so it's a full def; an 8/16-bit write only touches
// the low byte/word, rendered LOBYTE/LOWORD/BYTE1 so the high bits aren't lost.
std::string lhsFor(const std::string& nm, int width, bool high8) {
    if (width >= 4) return nm;
    if (high8)      return "BYTE1(" + nm + ")";
    return width == 2 ? "LOWORD(" + nm + ")" : "LOBYTE(" + nm + ")";
}

// ---- tiny constant-expression evaluator (folded-constant comments) ----------
// When inter-block const-prop inlines only constants into an assignment's RHS
// (e.g. "v1 = (0x1000 + 0x234);"), the human still has to do the arithmetic.
// This evaluates such an expression so the emitter can append "/* = 0x1234 */".
// Strictly numeric: identifiers, dereferences, comparisons, and strings make it
// bail (no comment). Fixed-width integer casts emitted by this file are honored
// so RegisterSlice narrowing does not hide otherwise foldable arithmetic.
// `lits` counts numeric literals so a bare constant (or a parenthesized one)
// never gets a redundant comment.
struct ConstEval {
    const char* p; const char* e; bool ok = true; int lits = 0;
    uint16_t widthBits = 64;
    uint64_t mask = (std::numeric_limits<uint64_t>::max)();
    explicit ConstEval(const std::string& s, uint16_t width)
        : p(s.c_str()), e(s.c_str() + s.size()),
          widthBits(normalizedBitWidth(width)), mask(bitMask(widthBits)) {}
    void ws() { while (p < e && *p == ' ') ++p; }
    bool eat(char c) { ws(); if (p < e && *p == c) { ++p; return true; } return false; }
    bool peek2(const char* two) { ws(); return p + 1 < e && p[0] == two[0] && p[1] == two[1]; }
    bool integerCast(uint16_t& bits, bool& isSigned) {
        const char* save = p;
        ws();
        if (p >= e || *p != '(') { p = save; return false; }
        const char* begin = ++p;
        while (p < e && *p != ')' && *p != '(') ++p;
        if (p >= e || *p != ')') { p = save; return false; }
        std::string type(begin, p);
        ++p;
        type.erase(std::remove_if(type.begin(), type.end(), [](unsigned char c) {
            return std::isspace(c) != 0;
        }), type.end());
        struct CastType { const char* name; uint16_t width; bool sign; };
        static constexpr CastType casts[] = {
            { "uint8_t", 8, false }, { "uint16_t", 16, false },
            { "uint32_t", 32, false }, { "uint64_t", 64, false },
            { "int8_t", 8, true }, { "int16_t", 16, true },
            { "int32_t", 32, true }, { "int64_t", 64, true },
            { "unsigned__int8", 8, false }, { "unsigned__int16", 16, false },
            { "unsigned__int32", 32, false }, { "unsigned__int64", 64, false },
            { "__int8", 8, true }, { "__int16", 16, true },
            { "__int32", 32, true }, { "__int64", 64, true },
            { "unsignedint", 32, false }, { "int", 32, true },
        };
        for (const CastType& cast : casts) {
            if (type == cast.name) {
                bits = cast.width;
                isSigned = cast.sign;
                return true;
            }
        }
        p = save;
        return false;
    }
    uint64_t prim() {
        ws();
        if (eat('(')) { uint64_t v = expr(); if (!eat(')')) ok = false; return v; }
        if (p < e && (std::isdigit((unsigned char)*p))) {
            char* endp = nullptr;
            errno = 0;
            const uint64_t v = std::strtoull(p, &endp, 0);   // 0x-aware
            if (errno == ERANGE || endp == p || v > mask) { ok = false; return 0; }
            p = endp; ++lits;
            return v;
        }
        ok = false; return 0;
    }
    uint64_t unary() {
        ws();
        if (eat('-')) return (uint64_t{0} - unary()) & mask;
        if (eat('~')) return (~unary()) & mask;
        uint16_t castBits = 0;
        bool castSigned = false;
        if (integerCast(castBits, castSigned)) {
            uint64_t value = unary();
            const uint64_t castMask = bitMask(castBits);
            value &= castMask;
            if (castSigned && castBits < 64 &&
                (value & (uint64_t{1} << (castBits - 1))))
                value |= ~castMask;
            return value & mask;
        }
        return prim();
    }
    uint64_t mul() {
        uint64_t v = unary();
        for (;;) {
            ws();
            if (p < e && *p == '*' && (p + 1 >= e || p[1] != '(')) {
                ++p; const uint64_t r = unary();
                if (!ok || (r && v > mask / r)) { ok = false; return 0; }
                v *= r;
            }
            else if (p < e && *p == '/') { ++p; uint64_t r = unary(); if (!r) { ok = false; return 0; } v /= r; }
            else if (p < e && *p == '%') { ++p; uint64_t r = unary(); if (!r) { ok = false; return 0; } v %= r; }
            else return v;
        }
    }
    uint64_t add() {
        uint64_t v = mul();
        for (;;) {
            ws();
            if (p < e && *p == '+') {
                ++p; const uint64_t r = mul();
                if (!ok || v > mask - r) { ok = false; return 0; }
                v += r;
            }
            else if (p < e && *p == '-') {
                ++p; const uint64_t r = mul();
                if (!ok || v < r) { ok = false; return 0; }
                v -= r;
            }
            else return v;
        }
    }
    uint64_t shift() {
        uint64_t v = add();
        for (;;) {
            if (peek2("<<")) {
                p += 2; const uint64_t r = add();
                if (r >= widthBits || (r && v > (mask >> r))) { ok = false; return 0; }
                v = (v << r) & mask;
            }
            else if (peek2(">>")) {
                p += 2; const uint64_t r = add();
                if (r >= widthBits) { ok = false; return 0; }
                v >>= r;
            }
            else return v;
        }
    }
    uint64_t band() { uint64_t v = shift(); while (ok) { ws(); if (p < e && *p == '&' && (p + 1 >= e || p[1] != '&')) { ++p; v &= shift(); } else break; } return v & mask; }
    uint64_t bxor() { uint64_t v = band();  while (ok) { ws(); if (p < e && *p == '^') { ++p; v ^= band(); } else break; } return v & mask; }
    uint64_t expr() { uint64_t v = bxor();  while (ok) { ws(); if (p < e && *p == '|' && (p + 1 >= e || p[1] != '|')) { ++p; v |= bxor(); } else break; } return v & mask; }
};

// Evaluate `s` as a pure constant expression. True only when the WHOLE string
// parses and at least two literals took part (folding actually happened).
static bool tryFoldConst(const std::string& s, uint16_t widthBits, BitPattern& out) {
    if (s.empty() || s.size() > 128) return false;
    ConstEval ev(s, widthBits);
    const uint64_t v = ev.expr();
    ev.ws();
    if (!ev.ok || ev.p != ev.e || ev.lits < 2) return false;
    out = makeBits(v, widthBits, false);
    return true;
}

// ----------------------------------------------------------- the analyzer ---

struct Val {
    // Final-pass producer identity only; dry string fixpoint never grants it.
    DataFlowExpressionId typedExpression = 0;
    DecompileIRValueId typedValue = 0;
    std::vector<DataFlowStoreWitness> typedStores;
    std::vector<DataFlowPredecessorWitness> typedPredecessors;
    std::string expr;
    std::set<std::string> reads;
    std::set<std::string> deps;
    uint16_t widthBits = 0; // width at which the expression was produced
};

struct Stmt {
    size_t typedOperation = static_cast<size_t>(-1);
    std::string dst;                 // variable defined ("" if none)
    std::string text;                // rendered statement
    std::vector<std::string> reads;  // variable names read
    bool side = false;               // store/call: never DCE'd (but a dead call-dst is stripped)
    std::string callRhs;             // for a call: RHS without "dst = " (to strip a dead result)
    uint64_t sourceVA = 0;
    bool sourceValid = false;
};

struct Analyzer {
    std::vector<X86StackInstructionCoordinate>* stackCoordinates_ = nullptr;
    const ControlFlowGraph& g;
    const std::function<std::string(uint64_t)>& nameFor;
    const std::function<std::string(uint64_t)>& dataRefFor;
    bool callArgs_;                                       // recover/inline call arguments
    Arch targetArch_ = Arch::X64;
    DecompileABI targetABI_ = DecompileABI::Auto;
    bool exactArch_ = false;
    bool is32_ = false;                                   // 32-bit (x86) calling convention
    const FunctionPrototype* prototype_ = nullptr;
    std::function<bool()> cancelled_;
    std::function<std::string(uint64_t, uint16_t)> typedDataNameFor_;
    std::unordered_set<std::string> reservedNames_;
    const Instruction* currentInstruction_ = nullptr;
    detail::DataFlowTypedBuilder* typed_ = nullptr;
    bool typedActive_ = false;
    DataFlowExpressionId typedRhs_ = 0;
    bool typedPair_ = false;

    DataFlowExpressionId typedOperation(IntermediateOpcode code, DataFlowExpressionId a,
                                       DataFlowExpressionId b, uint16_t bits) {
        return typedActive_ ? typed_->operation(code, a, b, bits) : 0;
    }
    int N;

    // A pending pushed value (32-bit cdecl/stdcall arg marshalling). Collected
    // since the last call / frame manipulation, consumed (reversed: last push =
    // first arg) at the next call. `reads` keeps the def alive through DCE.
    struct PushArg { std::string text; std::set<std::string> reads; DataFlowSnapshotId snapshot = 0; };
    std::vector<DataFlowSnapshotId> typedArguments_;
    std::vector<PushArg> pendingPush_;

    std::unordered_map<std::string, std::string> name_;   // loc id -> variable name
    std::unordered_map<std::string, std::string> argName_; // reg loc -> a1..a4
    std::unordered_set<std::string> pointerStackArguments_;
    std::unordered_map<std::string, int>  width_;          // var name -> max access width
    std::unordered_set<std::string>       ptr_;            // var names that are pointers
    std::unordered_set<std::string>       assigned_;       // var names ever defined (declared as locals)
    std::vector<std::string>              order_;          // local declaration order
    int vCounter_ = 1, localCounter_ = 0;
    int argCount_ = 0;                                     // number of detected parameters (a1..aN)

    std::vector<std::vector<Stmt>> blockStmts_;
    std::vector<std::vector<IntermediateOperation>> blockOperations_;
    std::vector<FlagState>         termFlag_;

    // Return-value recovery: the inlined rax expression captured at the end of each
    // return block (if rax still had a propagated value there).
    std::vector<bool>                  retHasInline_;
    std::vector<std::string>           retInline_;
    std::vector<std::set<std::string>> retInlineReads_;
    std::vector<uint16_t>              retInlineWidth_;
    std::vector<std::string>           retExpr_;     // final per-block "return <expr>" text
    std::vector<std::set<std::string>> retReads_;    // vars a return reads (liveness seed)

    Analyzer(const ControlFlowGraph& cfg, const std::function<std::string(uint64_t)>& nf,
             const std::function<std::string(uint64_t)>& dr, bool callArgs, Arch targetArch,
             DecompileABI targetABI)
        : g(cfg), nameFor(nf), dataRefFor(dr),
          callArgs_(callArgs && targetABI != DecompileABI::Unknown),
          targetArch_(targetArch), targetABI_(targetABI),
          exactArch_(true), N((int)cfg.blocks.size()) {}
    Analyzer(const ControlFlowGraph& cfg, const std::function<std::string(uint64_t)>& nf,
             const std::function<std::string(uint64_t)>& dr, bool callArgs)
        : g(cfg), nameFor(nf), dataRefFor(dr), callArgs_(callArgs), N((int)cfg.blocks.size()) {}

    // Resolve a constant data address to a display token (quoted string / import /
    // global name), or "" if not meaningful.
    static bool safeDataRefIdentifier(const std::string& text) {
        if (text.empty()) return false;
        static const std::set<std::string> reserved = {
            "False", "None", "True", "and", "as", "assert", "async", "await",
            "break", "class", "continue", "def", "del", "elif", "else", "except",
            "finally", "for", "from", "global", "if", "import", "in", "is",
            "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
            "while", "with", "yield"
        };
        size_t i = 0;
        while (i < text.size()) {
            if (!(std::isalpha((unsigned char)text[i]) || text[i] == '_')) return false;
            const size_t begin = i++;
            while (i < text.size() && (std::isalnum((unsigned char)text[i]) || text[i] == '_')) ++i;
            if (reserved.count(text.substr(begin, i - begin))) return false;
            if (i == text.size()) return true;
            if (text[i] == '.') { ++i; continue; }
            if (i + 1 < text.size() && text[i] == ':' && text[i + 1] == ':') { i += 2; continue; }
            return false;
        }
        return false;
    }

    static bool hexDigit(unsigned char c) {
        return std::isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
    }

    // Accept only one complete double-quoted literal. The callback is analyst-
    // facing and therefore untrusted: matching first/last quotes alone would let
    // `"x"; injected(); "y"` escape into the generated expression. Restrict
    // escapes to the C/Python intersection and reject raw controls or trailing
    // expression text.
    static bool safeQuotedDataRefLiteral(const std::string& text) {
        if (text.size() < 2 || text.front() != '"' || text.back() != '"') return false;
        const size_t end = text.size() - 1;
        for (size_t i = 1; i < end;) {
            const unsigned char c = static_cast<unsigned char>(text[i++]);
            if (c == '"' || c < 0x20 || c == 0x7F) return false;
            if (c != '\\') continue;
            if (i >= end) return false;
            const unsigned char escape = static_cast<unsigned char>(text[i++]);
            if (std::strchr("\\\"'abfnrtv", escape)) continue;
            if (escape >= '0' && escape <= '7') {
                for (int digits = 1; digits < 3 && i < end && text[i] >= '0' && text[i] <= '7'; ++digits)
                    ++i;
                continue;
            }
            size_t digits = 0;
            if (escape == 'x') digits = 2;
            else if (escape == 'u') digits = 4;
            else if (escape == 'U') digits = 8;
            else return false;
            if (i + digits > end) return false;
            for (size_t d = 0; d < digits; ++d)
                if (!hexDigit(static_cast<unsigned char>(text[i + d]))) return false;
            if (escape == 'u' || escape == 'U') {
                uint32_t codePoint = 0;
                for (size_t d = 0; d < digits; ++d) {
                    const unsigned char h = static_cast<unsigned char>(text[i + d]);
                    codePoint = (codePoint << 4) | (h <= '9' ? h - '0' :
                                h <= 'F' ? h - 'A' + 10 : h - 'a' + 10);
                }
                if (codePoint > 0x10FFFF || (codePoint >= 0xD800 && codePoint <= 0xDFFF))
                    return false;
            }
            i += digits;
            // Python consumes exactly two hex digits after \x while C consumes
            // an unbounded run; reject an ambiguous following hex digit.
            if (escape == 'x' && i < end && hexDigit(static_cast<unsigned char>(text[i])))
                return false;
        }
        return true;
    }

    static std::string quotedDataRef(const std::string& text) {
        std::string quoted = "\"";
        char hex[5];
        for (unsigned char c : text) {
            if (c == '\\' || c == '"') { quoted += '\\'; quoted += static_cast<char>(c); }
            else if (c == '\n') quoted += "\\n";
            else if (c == '\r') quoted += "\\r";
            else if (c == '\t') quoted += "\\t";
            else if (c < 0x20 || c == 0x7F) {
                std::snprintf(hex, sizeof(hex), "\\x%02X", static_cast<unsigned>(c));
                quoted += hex;
            } else quoted += static_cast<char>(c);
        }
        quoted += '"';
        return quoted;
    }

    std::string dref(uint64_t addr, const Operand* memory = nullptr) {
        std::string token = dataRefFor ? dataRefFor(addr) : std::string();
        if (typedActive_ && memory && !token.empty()) typed_->memoryDisplay(memory->sourceIndex, token, false);
        if (typedActive_ && !token.empty())
            typedRhs_ = typed_->address(addr, token, safeQuotedDataRefLiteral(token));
        if (token.empty() || safeQuotedDataRefLiteral(token) ||
            safeDataRefIdentifier(token))
            return token;
        // Analyst/user symbols may contain spaces, dashes, punctuation, or a
        // Python keyword. Preserve their exact identity without injecting them
        // as executable expression text.
        return "symbol_ref(" + quotedDataRef(token) + ")";
    }

    static bool addSigned(uint64_t base, int64_t displacement, uint64_t& result) {
        if (displacement >= 0) {
            const uint64_t d = static_cast<uint64_t>(displacement);
            if (base > (std::numeric_limits<uint64_t>::max)() - d) return false;
            result = base + d; return true;
        }
        const uint64_t d = uint64_t(-(displacement + 1)) + 1;
        if (base < d) return false;
        result = base - d; return true;
    }

    // Resolve a memory operand to an absolute data address without using zero
    // as an invalid sentinel. Prefer the parsed RIP form, then decoder-provided
    // typed metadata, then a plain displacement-only address.
    bool constantAddress(const Operand& op, uint64_t& address) const {
        if (op.kind != OK::Mem) return false;
        if (op.mem.ripRel && currentInstruction_) {
            uint64_t next = currentInstruction_->address;
            if (next > (std::numeric_limits<uint64_t>::max)() - currentInstruction_->length) return false;
            next += currentInstruction_->length;
            return addSigned(next, op.mem.disp, address);
        }
        if (currentInstruction_) {
            const TypedOperand* onlyMemory = nullptr;
            for (const TypedOperand& typed : currentInstruction_->typedOperands) {
                if (typed.kind != OperandKind::Memory) continue;
                if (onlyMemory) { onlyMemory = nullptr; break; }
                onlyMemory = &typed;
            }
            if (onlyMemory && onlyMemory->displacementValid) {
                const bool pcRelative = onlyMemory->pcRelative || lower(onlyMemory->baseRegister) == "rip";
                if (pcRelative) {
                    uint64_t next = currentInstruction_->address;
                    if (next > (std::numeric_limits<uint64_t>::max)() - currentInstruction_->length) return false;
                    next += currentInstruction_->length;
                    return addSigned(next, onlyMemory->displacement, address);
                }
                if (onlyMemory->baseRegister.empty() && onlyMemory->indexRegister.empty()) {
                    address = static_cast<uint64_t>(onlyMemory->displacement);
                    return true;
                }
            }
        }
        if (op.mem.dispOnly) { address = static_cast<uint64_t>(op.mem.disp); return true; }
        return false;
    }

    static std::string regLoc(int canon)  { return "r" + std::to_string(canon); }

    // Stack memory is identified by its physical byte range relative to the
    // entry RSP, not by the spelling of the addressing operand.  This makes
    // [rsp+N] follow known stack-pointer adjustments and lets an RBP frame alias
    // the same bytes.  `epoch` separates facts after an uncertain stack pivot;
    // an old value can never leak into the new, unrelated stack.
    struct StackState {
        bool rspKnown = true;
        int64_t rspDelta = 0;
        uint64_t rspEpoch = 0;
        // Entry RBP is a stable but otherwise unknown pointer. Give it a
        // different symbolic root so repeated [rbp+N] accesses can be tracked
        // without falsely aliasing entry RSP before a frame setup copies it.
        bool rbpKnown = true;
        int64_t rbpDelta = 0;
        uint64_t rbpEpoch = 0x5242505F454E5452ull; // "RBP_ENTR"
        uint64_t memoryEpoch = 0;

        bool operator==(const StackState& other) const {
            return rspKnown == other.rspKnown && rspDelta == other.rspDelta &&
                   rspEpoch == other.rspEpoch && rbpKnown == other.rbpKnown &&
                   rbpDelta == other.rbpDelta && rbpEpoch == other.rbpEpoch &&
                   memoryEpoch == other.memoryEpoch;
        }
        bool operator!=(const StackState& other) const { return !(*this == other); }
    };
    struct StackSlot {
        uint64_t epoch = 0;       // symbolic address root
        uint64_t generation = 0;  // memory contents version
        int64_t offset = 0;
        uint32_t width = 0;
    };

    static bool addStackOffset(int64_t base, int64_t displacement, int64_t& result) {
        if (displacement > 0 && base > (std::numeric_limits<int64_t>::max)() - displacement)
            return false;
        if (displacement < 0 && base < (std::numeric_limits<int64_t>::min)() - displacement)
            return false;
        result = base + displacement;
        return true;
    }
    static std::string stackLoc(const StackSlot& slot) {
        return "k:" + std::to_string(slot.epoch) + ":" +
               std::to_string(slot.generation) + ":" +
               std::to_string(slot.offset) + ":" + std::to_string(slot.width);
    }
    static bool parseStackLoc(const std::string& loc, StackSlot& slot) {
        if (loc.rfind("k:", 0) != 0) return false;
        const size_t epochEnd = loc.find(':', 2);
        const size_t generationEnd = epochEnd == std::string::npos
            ? std::string::npos : loc.find(':', epochEnd + 1);
        const size_t offsetEnd = generationEnd == std::string::npos
            ? std::string::npos : loc.find(':', generationEnd + 1);
        if (epochEnd == std::string::npos || generationEnd == std::string::npos ||
            offsetEnd == std::string::npos) return false;
        char* end = nullptr;
        errno = 0;
        const std::string epochText = loc.substr(2, epochEnd - 2);
        const unsigned long long epoch = std::strtoull(epochText.c_str(), &end, 10);
        if (errno == ERANGE || end != epochText.c_str() + epochText.size()) return false;
        errno = 0;
        const std::string generationText = loc.substr(epochEnd + 1,
                                                       generationEnd - epochEnd - 1);
        const unsigned long long generation = std::strtoull(generationText.c_str(), &end, 10);
        if (errno == ERANGE || end != generationText.c_str() + generationText.size()) return false;
        errno = 0;
        const std::string offsetText = loc.substr(generationEnd + 1,
                                                   offsetEnd - generationEnd - 1);
        const long long offset = std::strtoll(offsetText.c_str(), &end, 10);
        if (errno == ERANGE || end != offsetText.c_str() + offsetText.size()) return false;
        errno = 0;
        const std::string widthText = loc.substr(offsetEnd + 1);
        const unsigned long width = std::strtoul(widthText.c_str(), &end, 10);
        if (errno == ERANGE || end != widthText.c_str() + widthText.size() ||
            width == 0 || width > (std::numeric_limits<uint32_t>::max)()) return false;
        slot = { static_cast<uint64_t>(epoch), static_cast<uint64_t>(generation),
                 static_cast<int64_t>(offset), static_cast<uint32_t>(width) };
        return true;
    }
    static bool stackRangesOverlap(const StackSlot& a, const StackSlot& b) {
        if (a.epoch != b.epoch) return false;
        int64_t aEnd = 0, bEnd = 0;
        if (!addStackOffset(a.offset, static_cast<int64_t>(a.width), aEnd) ||
            !addStackOffset(b.offset, static_cast<int64_t>(b.width), bEnd))
            return true; // malformed/overflowing ranges are never proof of disjointness
        return a.offset < bEnd && b.offset < aEnd;
    }
    bool stackLoc(const Mem& m, const StackState& state,
                  std::string& loc, StackSlot* decoded = nullptr) const {
        if (m.hasIndex || m.ripRel || !m.baseReg) return false;
        if (m.baseCanon != RBP && m.baseCanon != RSP) return false;
        if (m.baseSlice.offsetBits != 0 ||
            m.baseSlice.widthBits != static_cast<uint16_t>(stackPointerBytes() * 8))
            return false;
        const bool baseKnown = m.baseCanon == RSP ? state.rspKnown : state.rbpKnown;
        const int64_t base = m.baseCanon == RSP ? state.rspDelta : state.rbpDelta;
        if (!baseKnown || m.width <= 0) return false;
        int64_t offset = 0;
        if (!addStackOffset(base, static_cast<int64_t>(m.disp), offset)) return false;
        StackSlot slot { m.baseCanon == RSP ? state.rspEpoch : state.rbpEpoch,
                         state.memoryEpoch, offset, static_cast<uint32_t>(m.width) };
        loc = stackLoc(slot);
        if (decoded) *decoded = slot;
        return true;
    }
    static bool immediateAsInt64(const Operand& operand, int64_t& value) {
        if (operand.kind != OK::Imm) return false;
        const uint16_t width = normalizedBitWidth(operand.imm.widthBits);
        const uint64_t bits = operand.imm.bits & bitMask(width);
        if (operand.imm.signedInterpretation &&
            (bits & (uint64_t{1} << (width - 1)))) {
            const uint64_t magnitude = ((~bits) + 1u) & bitMask(width);
            if (magnitude > uint64_t{1} << 63) return false;
            value = magnitude == (uint64_t{1} << 63)
                ? (std::numeric_limits<int64_t>::min)()
                : -static_cast<int64_t>(magnitude);
            return true;
        }
        if (bits > static_cast<uint64_t>((std::numeric_limits<int64_t>::max)())) return false;
        value = static_cast<int64_t>(bits);
        return true;
    }
    static uint64_t nextStackEpoch(uint64_t epoch, uint64_t sourceVA) {
        // Deterministic across the fixpoint/final lifts, and path-sensitive: two
        // different pivots cannot accidentally create interchangeable slots.
        uint64_t value = epoch ^ (sourceVA + 0x9E3779B97F4A7C15ull +
                                  (epoch << 6) + (epoch >> 2));
        value ^= value >> 30; value *= 0xBF58476D1CE4E5B9ull;
        value ^= value >> 27; value *= 0x94D049BB133111EBull;
        value ^= value >> 31;
        return value ? value : 1;
    }
    static void abandonStackPointer(StackState& state, uint64_t sourceVA) {
        state.rspEpoch = nextStackEpoch(state.rspEpoch, sourceVA);
        state.rspDelta = 0;
        state.rspKnown = true;
        // RBP can still address the old frame; only RSP starts a fresh symbolic
        // root. Facts before the pivot therefore cannot alias the new stack.
    }
    static void abandonFramePointer(StackState& state, uint64_t sourceVA) {
        state.rbpEpoch = nextStackEpoch(state.rbpEpoch, sourceVA);
        state.rbpDelta = 0;
        state.rbpKnown = true;
    }
    int stackPointerBytes() const { return is32_ ? 4 : 8; }
    // PUSH/POP use the architectural stack operand size, not the encoded
    // immediate width.  In 32/64-bit mode only an explicit 16-bit register,
    // memory operand, or decoder-reported 16-bit immediate selects the
    // operand-size-override form; every other immediate uses the mode default.
    int stackTransferBytes(const Operand& operand) const {
        const uint16_t width = operandWidthBits(operand);
        return width == 16 ? 2 : stackPointerBytes();
    }
    static BitPattern extendStackImmediate(const BitPattern& immediate,
                                           uint16_t destinationBits) {
        const uint16_t sourceBits = normalizedBitWidth(immediate.widthBits);
        destinationBits = normalizedBitWidth(destinationBits);
        uint64_t bits = immediate.bits & bitMask(sourceBits);
        const bool widened = sourceBits < destinationBits;
        if (widened && (bits & (uint64_t{1} << (sourceBits - 1))))
            bits |= ~bitMask(sourceBits);
        // x86 PUSH sign-extends a narrower immediate to its effective stack
        // operand width even when a producer omitted the signedness hint.
        return makeBits(bits, destinationBits,
                        widened ? true : immediate.signedInterpretation);
    }
    bool fullStackRegister(const Operand& operand, int canon) const {
        return operand.kind == OK::Reg && operand.reg.canon == canon &&
               operand.reg.slice.offsetBits == 0 &&
               operand.reg.slice.widthBits == static_cast<uint16_t>(stackPointerBytes() * 8);
    }
    // Compute the post-instruction RSP/RBP state for an explicit destination
    // write. The caller commits it after lifting the instruction so a source
    // such as `mov rsp, [rsp+8]` still reads through the pre-instruction RSP.
    // Unsupported/pivoting writes deliberately move to a fresh epoch.
    bool applyStackRegisterMutation(StackState& state, const std::string& mnemonic,
                                    const std::vector<Operand>& operands,
                                    uint64_t sourceVA) const {
        if (operands.empty() || operands[0].kind != OK::Reg) return false;
        const int destination = operands[0].reg.canon;
        if (destination != RSP && destination != RBP) return false;
        if (mnemonic == "push" || mnemonic == "pop" || mnemonic == "leave") return false;
        const bool writesDestination =
            mnemonic == "mov" || mnemonic == "movabs" || mnemonic == "movq" ||
            mnemonic == "movd" || mnemonic == "movzx" || mnemonic == "movsx" ||
            mnemonic == "movsxd" || mnemonic == "lea" || mnemonic == "add" ||
            mnemonic == "sub" || mnemonic == "and" || mnemonic == "or" ||
            mnemonic == "xor" || mnemonic == "shl" || mnemonic == "sal" ||
            mnemonic == "shr" || mnemonic == "sar" || mnemonic == "inc" ||
            mnemonic == "dec" || mnemonic == "neg" || mnemonic == "not" ||
            mnemonic == "imul" ||
            mnemonic.rfind("cmov", 0) == 0 || mnemonic.rfind("set", 0) == 0;
        if (!writesDestination) return false;

        const StackState before = state;
        const bool fullDestination = fullStackRegister(operands[0], destination);
        bool known = false;
        int64_t value = 0;
        uint64_t valueEpoch = destination == RSP ? before.rspEpoch : before.rbpEpoch;
        if (fullDestination && operands.size() >= 2) {
            const Operand& source = operands[1];
            if ((mnemonic == "mov" || mnemonic == "movabs" || mnemonic == "movq") &&
                source.kind == OK::Reg &&
                fullStackRegister(source, source.reg.canon) &&
                (source.reg.canon == RSP || source.reg.canon == RBP)) {
                known = source.reg.canon == RSP ? before.rspKnown : before.rbpKnown;
                value = source.reg.canon == RSP ? before.rspDelta : before.rbpDelta;
                valueEpoch = source.reg.canon == RSP ? before.rspEpoch : before.rbpEpoch;
            } else if (mnemonic == "lea" && source.kind == OK::Mem &&
                       !source.mem.hasIndex && !source.mem.ripRel && source.mem.baseReg &&
                       source.mem.baseSlice.offsetBits == 0 &&
                       source.mem.baseSlice.widthBits == static_cast<uint16_t>(stackPointerBytes() * 8) &&
                       (source.mem.baseCanon == RSP || source.mem.baseCanon == RBP)) {
                const bool baseKnown = source.mem.baseCanon == RSP
                    ? before.rspKnown : before.rbpKnown;
                const int64_t base = source.mem.baseCanon == RSP
                    ? before.rspDelta : before.rbpDelta;
                known = baseKnown && addStackOffset(base, source.mem.disp, value);
                valueEpoch = source.mem.baseCanon == RSP ? before.rspEpoch : before.rbpEpoch;
            } else if ((mnemonic == "add" || mnemonic == "sub") &&
                       operands[0].reg.canon == destination) {
                int64_t amount = 0;
                const bool destinationKnown = destination == RSP
                    ? before.rspKnown : before.rbpKnown;
                const int64_t base = destination == RSP
                    ? before.rspDelta : before.rbpDelta;
                if (immediateAsInt64(source, amount)) {
                    if (mnemonic == "sub") {
                        if (amount == (std::numeric_limits<int64_t>::min)()) amount = 0;
                        else amount = -amount;
                    }
                    known = destinationKnown &&
                            !(mnemonic == "sub" && source.imm.signedInterpretation &&
                              source.imm.bits == (uint64_t{1} << 63)) &&
                            addStackOffset(base, amount, value);
                }
            }
        }
        if (fullDestination && (mnemonic == "inc" || mnemonic == "dec")) {
            const bool destinationKnown = destination == RSP
                ? before.rspKnown : before.rbpKnown;
            const int64_t base = destination == RSP ? before.rspDelta : before.rbpDelta;
            known = destinationKnown && addStackOffset(base, mnemonic == "inc" ? 1 : -1, value);
        }

        if (destination == RSP) {
            if (known) {
                state.rspKnown = true; state.rspDelta = value;
                state.rspEpoch = valueEpoch;
            }
            else abandonStackPointer(state, sourceVA);
        } else {
            if (known) {
                state.rbpKnown = true; state.rbpDelta = value;
                state.rbpEpoch = valueEpoch;
            } else abandonFramePointer(state, sourceVA);
        }
        return true;
    }

    std::string nameOf(const std::string& loc) {
        auto it = name_.find(loc);
        if (it != name_.end()) return it->second;
        std::string nm;
        auto a = argName_.find(loc);
        if (a != argName_.end())      nm = a->second;
        else if (!loc.empty() && loc[0] == 'r') {
            do { nm = "v" + std::to_string(vCounter_++); } while (reservedNames_.count(nm));
        } else {
            do { nm = "local_" + std::to_string(localCounter_++); } while (reservedNames_.count(nm));
        }
        name_[loc] = nm;
        return nm;
    }
    void bindPrototypeArguments() {
        if (!prototype_ || targetABI_ == DecompileABI::Unknown) return;
        std::vector<FunctionParameterBinding> parameters;
        for (const std::string& declaration : prototype_->parameters) {
            auto parameter = DescribeFunctionParameter(declaration, is32_ ? 32 : 64);
            if (!parameter.name.empty()) reservedNames_.insert(parameter.name);
            parameters.push_back(std::move(parameter));
        }
        // Unknown argument classes can change register/stack allocation. Do not
        // attach subsequent names by ordinal when that allocation is unproved.
        if (std::any_of(parameters.begin(), parameters.end(), [&](const auto& parameter) {
                return !parameter.integerClass || (is32_ && parameter.widthBits > 32);
            })) return;
        std::unordered_set<std::string> unique;
        for (const auto& parameter : parameters)
            if (parameter.name.empty() || !unique.insert(parameter.name).second) return;
        if (is32_) {
            if (!g.complete || (targetABI_ != DecompileABI::X86Cdecl && targetABI_ != DecompileABI::X86Stdcall)) return;
            const std::string convention = lower(prototype_->callingConvention);
            if (!convention.empty() && convention != "__cdecl" && convention != "cdecl" &&
                convention != "__stdcall" && convention != "stdcall") return;
            const auto returnType = DescribeFunctionParameter(prototype_->returnType + " result", 32);
            if (prototype_->returnType != "void" && !returnType.integerClass) return; // an aggregate may add a hidden return pointer
            std::vector<std::vector<int>> predecessors;
            std::vector<char> independentRoot, reachable;
            argumentGraph(predecessors, independentRoot, reachable);
            size_t roots = 0;
            for (size_t i = 0; i < independentRoot.size(); ++i) if (independentRoot[i]) {
                if (g.blocks[i].start != g.funcStart) return;
                ++roots;
            }
            if (roots != 1) return;
            for (auto& [location, name] : argName_) {
                StackSlot slot;
                // Only entry ESP proves an ABI slot. A snippet's unestablished
                // EBP root, a pivot, or a widened join cannot supply this fact.
                if (!parseStackLoc(location, slot) || slot.epoch != 0 || slot.generation != 0 ||
                    slot.offset < 4 || (slot.offset - 4) % 4 != 0) continue;
                const uint64_t ordinal = static_cast<uint64_t>((slot.offset - 4) / 4);
                if (ordinal >= parameters.size()) continue;
                const auto& parameter = parameters[static_cast<size_t>(ordinal)];
                if (!parameter.widthBits || slot.width * 8 != parameter.widthBits) continue;
                name = parameter.name;
                if (parameter.pointer) pointerStackArguments_.insert(name);
            }
        }
        // The renderer binds names to the entry IR lifetime. Keep the neutral
        // storage spelling here: a later full overwrite of RCX must not inherit
        // the source parameter's name merely because the allocator reused RCX.
    }
    bool isArg(const std::string& loc) const { return argName_.count(loc) != 0; }

    void noteWidth(const std::string& nm, int w) { int& cur = width_[nm]; if (w > cur) cur = w; }
    void markAssigned(const std::string& nm) {
        if (assigned_.insert(nm).second && !nm.empty() && nm[0] != 'a') order_.push_back(nm);
    }

    void appendStatement(std::vector<Stmt>& statements, Stmt statement) const {
        if (typedActive_) statement.typedOperation = typed_->current();
        if (currentInstruction_) {
            statement.sourceVA = currentInstruction_->address;
            statement.sourceValid = true;
        }
        statements.push_back(std::move(statement));
    }

    // Does this mnemonic write its first operand, and does it also read it?
    static void classifyDst(const std::string& m, bool& writesA, bool& readsA) {
        writesA = readsA = false;
        if (m == "mov" || m == "lea" || m == "movzx" || m == "movsx" || m == "movsxd" ||
            m == "movabs" || m == "movq" || m == "movd" || m == "pop" || m == "setcc") { writesA = true; return; }
        if (m.rfind("set", 0) == 0) { writesA = true; return; }
        if (m == "add" || m == "sub" || m == "and" || m == "or" || m == "xor" || m == "shl" ||
            m == "shr" || m == "sar" || m == "sal" || m == "inc" || m == "dec" || m == "neg" ||
            m == "not" || m == "imul" || m.rfind("cmov", 0) == 0) { writesA = true; readsA = true; return; }
        if (m == "cmp" || m == "test" || m == "push") { readsA = true; return; }
    }

    // Heuristically classify the function as 32-bit (x86) vs 64-bit (x64) from the
    // operands seen. Any genuine 64-bit register (rax.., r8..r15, rip) settles it as
    // 64-bit. For 32-bit we key specifically on a 32-bit STACK/BASE pointer (esp/ebp):
    // a 64-bit function commonly does 32-bit data math on eax/ecx, so a bare e-register
    // must NOT force the 32-bit model (that would lose Win64 register-arg detection) —
    // only the frame pointer's width reliably distinguishes the ABI.
    bool looksLike32() const {
        bool saw64 = false, saw32Frame = false;
        const std::unordered_map<std::string, int>& t = regTable();
        auto scanTok = [&](const std::string& tok) {
            std::string lt = lower(trim(tok));
            if (lt == "rip") { saw64 = true; return; }
            auto it = t.find(lt);
            if (it == t.end()) return;
            const RegisterSlice slice = DescribeRegisterSlice(lt, 0, Arch::X64);
            if (slice.widthBits == 64) saw64 = true;                  // any 64-bit register
            else if (slice.widthBits == 32 && (it->second == RSP || it->second == RBP))
                saw32Frame = true;                                    // esp / ebp -> 32-bit frame
        };
        // Walk operand tokens (splitting on the separators that can frame a register).
        for (const BasicBlock& blk : g.blocks)
            for (const Instruction& in : blk.insns) {
                const std::string& o = in.operands;
                std::string cur;
                for (size_t i = 0; i <= o.size(); ++i) {
                    char c = (i < o.size()) ? o[i] : ',';
                    if (std::isalnum((unsigned char)c) || c == '_') cur += c;
                    else { if (!cur.empty()) scanTok(cur); cur.clear(); }
                }
                if (saw64) return false;   // a single 64-bit operand settles it
            }
        return saw32Frame && !saw64;
    }

    using RegisterMasks = std::array<uint64_t, 16>;

    struct RegisterEffects {
        RegisterMasks reads{};
        RegisterMasks mustWrites{};
    };

    static uint64_t writtenRegisterMask(const RegInfo& reg, uint16_t storageBits) {
        return reg.slice.zeroExtendsStorage
            ? bitMask(storageBits) : registerSliceMask(reg.slice, storageBits);
    }

    // Decoder access metadata is authoritative when present, while the mnemonic
    // fallback keeps the deliberately text-only test/compatibility decoders useful.
    // The result is deliberately phrased as MUST-writes: conditional destinations
    // such as CMOV/CMPXCHG cannot hide an incoming argument on the not-written arm.
    RegisterEffects registerEffects(const Instruction& in, Arch architecture) const {
        RegisterEffects effects;
        const uint16_t storageBits = architecture == Arch::X86 ? 32 : 64;
        const std::string mnemonic = lower(in.mnemonic);
        const bool conditionalDestination = mnemonic.rfind("cmov", 0) == 0 ||
                                            mnemonic.rfind("cmpxchg", 0) == 0;
        auto addRead = [&](const RegInfo& reg) {
            if (reg.canon >= 0)
                effects.reads[reg.canon] |= registerSliceMask(reg.slice, storageBits);
        };
        auto addWrite = [&](const RegInfo& reg) {
            if (reg.canon >= 0 && !conditionalDestination)
                effects.mustWrites[reg.canon] |= writtenRegisterMask(reg, storageBits);
        };
        auto readOperand = [&](const Operand& operand) {
            if (operand.kind == OK::Reg) addRead(operand.reg);
            else if (operand.kind == OK::Mem) {
                if (operand.mem.baseReg) {
                    RegInfo base{ operand.mem.baseCanon, operand.mem.baseSlice };
                    addRead(base);
                }
                if (operand.mem.hasIndex) {
                    RegInfo index{ operand.mem.idxCanon, operand.mem.indexSlice };
                    addRead(index);
                }
            }
        };
        auto writeOperand = [&](const Operand& operand) {
            if (operand.kind == OK::Reg) addWrite(operand.reg);
        };

        std::vector<Operand> operands;
        const bool decoded = decodeOperands(in, operands, architecture);
        const bool two = decoded && operands.size() >= 2;
        const bool threeImul = mnemonic == "imul" && decoded && operands.size() >= 3;
        bool writesFirst = false, readsFirst = false;
        classifyDst(mnemonic, writesFirst, readsFirst);
        if (threeImul) readsFirst = false;
        if (decoded && operands.size() == 1 &&
            (mnemonic == "mul" || mnemonic == "imul" ||
             mnemonic == "div" || mnemonic == "idiv")) {
            writesFirst = false;
            readsFirst = true;
        }
        const bool selfZero = two && sameOperand(operands[0], operands[1]) &&
                              (mnemonic == "xor" || mnemonic == "sub");

        if (decoded) {
            // Every memory addressing register is an input even for a write-only
            // memory destination. Explicit access bits add value reads/writes.
            for (const Operand& operand : operands) {
                if (operand.kind == OK::Mem) readOperand(operand);
                if (OperandReads(operand.access)) readOperand(operand);
                if (OperandWrites(operand.access)) writeOperand(operand);
            }

            if (!operands.empty()) {
                if (readsFirst && !selfZero) readOperand(operands[0]);
                if (writesFirst) writeOperand(operands[0]);
                if ((InstructionIsCall(in) || mnemonic == "jmp") && !two)
                    readOperand(operands[0]); // indirect control-transfer target
            }
            for (size_t operand = 1; operand < operands.size(); ++operand)
                if (!selfZero || operand > 1) readOperand(operands[operand]);

            if (mnemonic == "xchg") {
                for (const Operand& operand : operands) {
                    readOperand(operand);
                    writeOperand(operand);
                }
            } else if (mnemonic == "bswap" && !operands.empty()) {
                readOperand(operands[0]);
                writeOperand(operands[0]);
            }
        }

        // Production decoders also publish implicit register effects. Preserve
        // their exact slices instead of widening AH/AX/EAX to the whole storage.
        for (const std::string& name : in.registersRead) {
            RegInfo reg;
            if (lookupReg(name, reg, architecture)) addRead(reg);
        }
        for (const std::string& name : in.registersWritten) {
            RegInfo reg;
            if (lookupReg(name, reg, architecture)) addWrite(reg);
        }

        // Text-only decoders have no implicit operands. Supply the architectural
        // accumulator pair for the one-operand integer multiply/divide forms.
        if (decoded && operands.size() == 1 &&
            (mnemonic == "mul" || mnemonic == "imul" ||
             mnemonic == "div" || mnemonic == "idiv")) {
            readOperand(operands[0]);
            const uint16_t operandBits = operandWidthBits(operands[0]);
            const uint16_t bits = operandBits <= 8 ? 8 : operandBits <= 16 ? 16 :
                                  operandBits <= 32 ? 32 : 64;
            RegInfo low{ RAX, DescribeRegisterSlice(
                bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax",
                bits, architecture) };
            addRead(low);
            addWrite(low);
            if (bits == 8) {
                RegInfo high{ RAX, DescribeRegisterSlice("ah", 8, architecture) };
                if (mnemonic == "div" || mnemonic == "idiv") addRead(high);
                addWrite(high);
            } else {
                RegInfo high{ RDX, DescribeRegisterSlice(
                    bits == 16 ? "dx" : bits == 32 ? "edx" : "rdx",
                    bits, architecture) };
                if (mnemonic == "div" || mnemonic == "idiv") addRead(high);
                addWrite(high);
            }
        }

        if (selfZero && operands[0].kind == OK::Reg) {
            const RegInfo& zeroed = operands[0].reg;
            effects.reads[zeroed.canon] &=
                ~writtenRegisterMask(zeroed, storageBits);
        }
        return effects;
    }

    void argumentGraph(std::vector<std::vector<int>>& predecessors,
                       std::vector<char>& independentRoot,
                       std::vector<char>& reachable) const {
        predecessors.assign(N, {});
        independentRoot.assign(N, 0);
        reachable.assign(N, 0);
        if (!N) return;
        for (int block = 0; block < N; ++block)
            for (size_t successor : g.blocks[block].succ)
                if (successor < static_cast<size_t>(N))
                    predecessors[successor].push_back(block);
        bool resolvedRoot = false;
        auto markRoot = [&](uint64_t rootVA) {
            for (int block = 0; block < N; ++block) {
                if (g.blocks[block].start != rootVA) continue;
                independentRoot[block] = 1;
                resolvedRoot = true;
                return;
            }
        };
        markRoot(g.funcStart);
        for (uint64_t rootVA : g.roots)
            markRoot(rootVA);
        // Hand-built/legacy graphs often omit both funcStart and roots. Only
        // those graphs fall back to storage position zero; an authoritative
        // root can live at any block index.
        if (!resolvedRoot) independentRoot[0] = 1;
        // A detached predecessor-free component is independently enterable even
        // when a legacy/synthetic caller omitted ControlFlowGraph::roots.
        for (int block = 0; block < N; ++block)
            if (predecessors[block].empty()) independentRoot[block] = 1;

        std::vector<int> work;
        for (int block = 0; block < N; ++block) {
            if (!independentRoot[block]) continue;
            reachable[block] = 1;
            work.push_back(block);
        }
        for (size_t cursor = 0; cursor < work.size(); ++cursor) {
            if (cancelled_ && cancelled_()) return;
            const int block = work[cursor];
            for (size_t successor : g.blocks[block].succ) {
                if (successor >= static_cast<size_t>(N) || reachable[successor]) continue;
                reachable[successor] = 1;
                work.push_back(static_cast<int>(successor));
            }
        }
        // Conservatively retain malformed/synthetic detached closed components.
        // With no declared entry and no predecessor-free block, every remaining
        // block is potentially enterable. Treating only the first stored block as
        // the entry would merely move the original order-dependence into cycles.
        for (int block = 0; block < N; ++block) {
            if (reachable[block]) continue;
            independentRoot[block] = 1;
            reachable[block] = 1;
        }
    }

    // ---- per-function argument detection (read-before-must-write) ----
    // A register is an incoming argument when some reachable path reads one of
    // its bits before every path to that point has written those bits. This is a
    // forward must analysis over the actual CFG, independent of block storage
    // order; authoritative hot/cold roots each begin with no prior writes.
    void detectArgs() {
        if (N == 0) return;
        if (exactArch_ && targetABI_ == DecompileABI::Unknown) return;
        if (is32_) { detectArgsX86(); return; }

        const int win64[4] = { RCX, RDX, 8, 9 };
        const int sysv64[6] = { RDI, RSI, RDX, RCX, 8, 9 };
        const int* argRegs = targetABI_ == DecompileABI::SysV64 ? sysv64 : win64;
        const int argRegCount = targetABI_ == DecompileABI::SysV64 ? 6 : 4;
        std::vector<std::vector<int>> predecessors;
        std::vector<char> independentRoot, reachable;
        argumentGraph(predecessors, independentRoot, reachable);
        std::vector<RegisterMasks> blockWrites(N), in(N), out(N);
        RegisterMasks top;
        top.fill((std::numeric_limits<uint64_t>::max)());
        for (int block = 0; block < N; ++block) {
            for (const Instruction& instruction : g.blocks[block].insns) {
                const RegisterEffects effects = registerEffects(instruction, Arch::X64);
                for (int reg = 0; reg < 16; ++reg)
                    blockWrites[block][reg] |= effects.mustWrites[reg];
            }
            in[block] = independentRoot[block] ? RegisterMasks{} : top;
            out[block] = in[block];
            for (int reg = 0; reg < 16; ++reg)
                out[block][reg] |= blockWrites[block][reg];
        }

        // Starting at TOP and intersecting predecessor facts is monotone: each
        // bit can be removed only once, so this worklist reaches a true fixpoint
        // without an arbitrary traversal/iteration limit.
        std::vector<int> work;
        std::vector<char> queued(N, 0);
        for (int block = 0; block < N; ++block) {
            if (!reachable[block]) continue;
            work.push_back(block);
            queued[block] = 1;
        }
        for (size_t cursor = 0; cursor < work.size(); ++cursor) {
            const int block = work[cursor];
            if (cancelled_ && cancelled_()) return;
            queued[block] = 0;
            RegisterMasks nextIn{};
            if (!independentRoot[block]) {
                nextIn = top;
                bool sawPredecessor = false;
                for (int predecessor : predecessors[block]) {
                    if (!reachable[predecessor]) continue;
                    sawPredecessor = true;
                    for (int reg = 0; reg < 16; ++reg)
                        nextIn[reg] &= out[predecessor][reg];
                }
                if (!sawPredecessor) nextIn = {};
            }
            RegisterMasks nextOut = nextIn;
            for (int reg = 0; reg < 16; ++reg)
                nextOut[reg] |= blockWrites[block][reg];
            if (nextIn == in[block] && nextOut == out[block]) continue;
            in[block] = nextIn;
            out[block] = nextOut;
            for (size_t successor : g.blocks[block].succ) {
                if (successor >= static_cast<size_t>(N) || !reachable[successor] || queued[successor])
                    continue;
                queued[successor] = 1;
                work.push_back(static_cast<int>(successor));
            }
        }

        bool isArg[16] = { false };
        for (int block = 0; block < N; ++block) {
            if (!reachable[block]) continue;
            RegisterMasks written = in[block];
            for (const Instruction& instruction : g.blocks[block].insns) {
                const RegisterEffects effects = registerEffects(instruction, Arch::X64);
                for (int argument = 0; argument < argRegCount; ++argument) {
                    const int reg = argRegs[argument];
                    if (effects.reads[reg] & ~written[reg]) isArg[reg] = true;
                }
                for (int reg = 0; reg < 16; ++reg)
                    written[reg] |= effects.mustWrites[reg];
            }
        }
        // Win64 args are contiguous a1..aN: if a later reg is an arg, name the earlier ones too.
        int maxArg = 0;
        for (int k = 0; k < argRegCount; ++k) if (isArg[argRegs[k]]) maxArg = k + 1;
        int n = 0;
        for (int k = 0; k < maxArg; ++k) argName_[regLoc(argRegs[k])] = "a" + std::to_string(++n);
        argCount_ = n;
    }

    // 32-bit cdecl/stdcall argument detection. Incoming arguments are identified by
    // their physical range above entry ESP, so a push/mov-ebp/sub-esp prologue and a
    // frameless leaf name the same slots. The separate entry-RBP symbolic root keeps
    // compatibility with snippets that begin after their omitted frame setup.
    void detectArgsX86() {
        struct ArgumentUse { StackSlot slot; bool entryFrameRoot = false; };
        struct State {
            bool valid = false;
            StackState stack;
            std::vector<StackSlot> mustWritten;
            std::vector<StackSlot> mayWritten; // optional exact-evidence export only
            bool mayClobberArguments = false;
        };
        std::vector<std::vector<int>> predecessors;
        std::vector<char> independentRoot, reachable;
        argumentGraph(predecessors, independentRoot, reachable);
        const uint64_t entryFrameEpoch = StackState{}.rbpEpoch;
        std::vector<ArgumentUse> arguments;

        auto sameSlot = [](const StackSlot& left, const StackSlot& right) {
            return left.epoch == right.epoch && left.offset == right.offset &&
                   left.width == right.width;
        };
        auto sameState = [&](const State& left, const State& right) {
            if (left.valid != right.valid) return false;
            if (!left.valid) return true;
            if (stackCoordinates_ && (left.mayClobberArguments != right.mayClobberArguments ||
                left.mayWritten.size() != right.mayWritten.size())) return false;
            if (stackCoordinates_) for (const auto& slot : left.mayWritten)
                if (std::none_of(right.mayWritten.begin(), right.mayWritten.end(),
                    [&](const auto& other) { return sameSlot(slot, other); })) return false;
            if (left.stack != right.stack || left.mustWritten.size() != right.mustWritten.size())
                return false;
            for (const StackSlot& slot : left.mustWritten)
                if (std::find_if(right.mustWritten.begin(), right.mustWritten.end(),
                    [&](const StackSlot& candidate) { return sameSlot(slot, candidate); }) ==
                    right.mustWritten.end())
                    return false;
            return true;
        };
        auto stableJoinStack = [&](StackState& joined, const StackState& candidate,
                                   uint64_t identity) {
            if (joined.rspKnown != candidate.rspKnown ||
                joined.rspDelta != candidate.rspDelta ||
                joined.rspEpoch != candidate.rspEpoch) {
                joined.rspKnown = true;
                joined.rspDelta = 0;
                joined.rspEpoch = nextStackEpoch(0x4152475F5253504Aull, identity);
            }
            if (joined.rbpKnown != candidate.rbpKnown ||
                joined.rbpDelta != candidate.rbpDelta ||
                joined.rbpEpoch != candidate.rbpEpoch) {
                joined.rbpKnown = true;
                joined.rbpDelta = 0;
                joined.rbpEpoch = nextStackEpoch(0x4152475F5242504Aull, identity);
            }
            joined.memoryEpoch = 0;
        };
        // Must-write facts are normalized to individual bytes. Intersecting
        // exact source stores is insufficient: one predecessor may cover a
        // dword with one store while another covers the same range with bytes.
        auto markWritten = [&](State& state, const StackSlot& range) {
            if (stackCoordinates_ && std::none_of(state.mayWritten.begin(), state.mayWritten.end(),
                [&](const auto& old) { return sameSlot(old, range); })) {
                if (state.mayWritten.size() < 4096) state.mayWritten.push_back(range);
                else state.mayClobberArguments = true;
            }
            if (!range.width || range.width > 64) return;
            for (uint32_t byte = 0; byte < range.width; ++byte) {
                int64_t offset = 0;
                if (!addStackOffset(range.offset, static_cast<int64_t>(byte), offset)) return;
                StackSlot unit{ range.epoch, 0, offset, 1 };
                const bool duplicate = std::any_of(state.mustWritten.begin(),
                    state.mustWritten.end(), [&](const StackSlot& existing) {
                        return sameSlot(existing, unit);
                    });
                if (!duplicate) state.mustWritten.push_back(unit);
            }
        };

        auto transfer = [&](State state, const BasicBlock& block, bool collect) {
            if (!state.valid) return state;
            state.stack.memoryEpoch = 0;
            for (const Instruction& in : block.insns) {
                const std::string m = lower(in.mnemonic);
                std::vector<Operand> operands;
                const bool decoded = decodeOperands(in, operands, Arch::X86);
                const bool two = decoded && operands.size() >= 2;
                const bool threeImul = m == "imul" && decoded && operands.size() >= 3;
                Operand da, sb;
                const bool okA = decoded && !operands.empty() && (da = operands[0], true);
                const bool okB = two && (sb = operands[1], true);
                bool writesA = false, readsA = false;
                classifyDst(m, writesA, readsA);
                if (threeImul) readsA = false;
                if (decoded && operands.size() == 1 &&
                    (m == "mul" || m == "imul" || m == "div" || m == "idiv")) {
                    writesA = false;
                    readsA = true;
                }
                if (m == "xchg") writesA = readsA = true;

                auto resolve = [&](const Operand& operand, StackSlot& slot) {
                    std::string location;
                    if (operand.kind != OK::Mem ||
                        !stackLoc(operand.mem, state.stack, location, &slot))
                        return false;
                    slot.generation = 0;
                    return true;
                };
                if (collect && stackCoordinates_) {
                    X86StackInstructionCoordinate coordinate;
                    coordinate.instructionVA = in.address;
                    coordinate.stackValid = state.stack.rspKnown && state.stack.rspEpoch == 0;
                    coordinate.entryEspOffset = state.stack.rspDelta;
                    // Only explicit typed memory operands authorize consumers.
                    for (size_t oi = 0; oi < operands.size() && oi < in.typedOperands.size(); ++oi) {
                        StackSlot slot;
                        if (in.typedOperands[oi].kind == OperandKind::Memory &&
                            resolve(operands[oi], slot) && slot.epoch == 0 && slot.width <= 64)
                            coordinate.operands.push_back({oi, slot.offset,
                                static_cast<uint16_t>(slot.width * 8), !state.mayClobberArguments &&
                                std::none_of(state.mayWritten.begin(), state.mayWritten.end(),
                                    [&](const auto& old) { return stackRangesOverlap(old, slot); })});
                    }
                    stackCoordinates_->push_back(std::move(coordinate));
                }
                auto covered = [&](const StackSlot& slot) {
                    if (!slot.width || slot.width > 64) return false;
                    for (uint32_t byte = 0; byte < slot.width; ++byte) {
                        int64_t address = 0;
                        if (!addStackOffset(slot.offset, static_cast<int64_t>(byte), address))
                            return false;
                        const bool byteWritten = std::any_of(
                            state.mustWritten.begin(), state.mustWritten.end(),
                            [&](const StackSlot& prior) {
                                if (prior.epoch != slot.epoch) return false;
                                int64_t end = 0;
                                return addStackOffset(prior.offset,
                                                      static_cast<int64_t>(prior.width), end) &&
                                       address >= prior.offset && address < end;
                            });
                        if (!byteWritten) return false;
                    }
                    return true;
                };
                auto noteRead = [&](const Operand& operand) {
                    StackSlot slot;
                    if (!resolve(operand, slot) || covered(slot) || !collect) return;
                    const bool entryStack = slot.epoch == 0 && slot.offset >= 4;
                    const bool entryFrame = slot.epoch == entryFrameEpoch &&
                                            operand.mem.baseCanon == RBP && slot.offset >= 8;
                    if (!entryStack && !entryFrame) return;
                    const auto duplicate = std::find_if(arguments.begin(), arguments.end(),
                        [&](const ArgumentUse& existing) { return sameSlot(existing.slot, slot); });
                    if (duplicate == arguments.end()) arguments.push_back({ slot, entryFrame });
                };
                auto noteWrite = [&](const Operand& operand) {
                    StackSlot slot;
                    if (!resolve(operand, slot)) {
                        if (stackCoordinates_ && operand.kind == OK::Mem) state.mayClobberArguments = true;
                        return;
                    }
                    markWritten(state, slot);
                };

                if (okB && m != "lea") noteRead(sb);
                if (okA && da.kind == OK::Mem) {
                    if (readsA || !writesA) noteRead(da);
                    if (writesA && m != "pop") noteWrite(da);
                }

                if (m == "push") {
                    const int bytes = okA ? stackTransferBytes(da) : 4;
                    int64_t next = 0;
                    if (state.stack.rspKnown &&
                        addStackOffset(state.stack.rspDelta, -bytes, next)) {
                        state.stack.rspDelta = next;
                        StackSlot pushed{ state.stack.rspEpoch, 0, next,
                                          static_cast<uint32_t>(bytes) };
                        markWritten(state, pushed);
                    } else abandonStackPointer(state.stack, in.address);
                } else if (m == "pop") {
                    const int bytes = okA ? stackTransferBytes(da) : 4;
                    if (state.stack.rspKnown) {
                        Operand implicit;
                        implicit.kind = OK::Mem;
                        implicit.mem.baseReg = true;
                        implicit.mem.baseCanon = RSP;
                        implicit.mem.baseSlice = implicitRegisterSlice(RSP, 32);
                        implicit.mem.width = bytes;
                        noteRead(implicit);
                    }
                    if (okA && da.kind == OK::Reg && da.reg.canon == RSP) {
                        abandonStackPointer(state.stack, in.address);
                    } else {
                        int64_t next = 0;
                        if (state.stack.rspKnown &&
                            addStackOffset(state.stack.rspDelta, bytes, next))
                            state.stack.rspDelta = next;
                        else abandonStackPointer(state.stack, in.address);
                        if (okA && da.kind == OK::Mem) noteWrite(da);
                        if (okA && da.kind == OK::Reg && da.reg.canon == RBP)
                            abandonFramePointer(state.stack, in.address);
                    }
                } else if (m == "leave") {
                    if (state.stack.rbpKnown) {
                        int64_t next = 0;
                        if (addStackOffset(state.stack.rbpDelta, 4, next)) {
                            state.stack.rspKnown = true;
                            state.stack.rspDelta = next;
                            state.stack.rspEpoch = state.stack.rbpEpoch;
                        } else abandonStackPointer(state.stack, in.address);
                    } else abandonStackPointer(state.stack, in.address);
                    abandonFramePointer(state.stack, in.address);
                } else if (decoded) {
                    (void)applyStackRegisterMutation(state.stack, m, operands, in.address);
                    if (m == "xchg") {
                        for (const Operand& operand : operands) {
                            if (operand.kind != OK::Reg) continue;
                            if (operand.reg.canon == RSP)
                                abandonStackPointer(state.stack, in.address);
                            else if (operand.reg.canon == RBP)
                                abandonFramePointer(state.stack, in.address);
                        }
                    }
                }
                state.stack.memoryEpoch = 0;
                if (stackCoordinates_ && InstructionIsCall(in)) {
                    state.mayClobberArguments = true;
                    // Unknown callee cleanup cannot preserve an exact ESP coordinate.
                    abandonStackPointer(state.stack, in.address);
                }
            }
            return state;
        };

        std::vector<State> inState(N), outState(N);
        for (int block = 0; block < N; ++block) {
            if (!independentRoot[block]) continue;
            inState[block].valid = true;
            outState[block] = transfer(inState[block], g.blocks[block], false);
        }
        std::vector<int> work;
        std::vector<char> queued(N, 0);
        for (int block = 0; block < N; ++block) if (reachable[block]) {
            work.push_back(block);
            queued[block] = 1;
        }
        for (size_t cursor = 0; cursor < work.size(); ++cursor) {
            if (stackCoordinates_ && cursor >= 32768) { stackCoordinates_->clear(); return; }
            const int block = work[cursor];
            if (cancelled_ && cancelled_()) return;
            queued[block] = 0;
            State nextIn;
            if (independentRoot[block]) nextIn.valid = true;
            else {
                bool first = true;
                for (int predecessor : predecessors[block]) {
                    if (!reachable[predecessor] || !outState[predecessor].valid) continue;
                    if (first) { nextIn = outState[predecessor]; first = false; continue; }
                    stableJoinStack(nextIn.stack, outState[predecessor].stack,
                                    g.blocks[block].start);
                    if (stackCoordinates_) {
                        nextIn.mayClobberArguments |= outState[predecessor].mayClobberArguments;
                        for (const auto& slot : outState[predecessor].mayWritten)
                            if (std::none_of(nextIn.mayWritten.begin(), nextIn.mayWritten.end(),
                                [&](const auto& old) { return sameSlot(old, slot); })) {
                                if (nextIn.mayWritten.size() < 4096) nextIn.mayWritten.push_back(slot);
                                else nextIn.mayClobberArguments = true;
                            }
                    }
                    nextIn.mustWritten.erase(std::remove_if(nextIn.mustWritten.begin(),
                        nextIn.mustWritten.end(), [&](const StackSlot& slot) {
                            return std::none_of(outState[predecessor].mustWritten.begin(),
                                outState[predecessor].mustWritten.end(),
                                [&](const StackSlot& candidate) { return sameSlot(slot, candidate); });
                        }), nextIn.mustWritten.end());
                }
            }
            if (!nextIn.valid) continue;
            State nextOut = transfer(nextIn, g.blocks[block], false);
            const bool changed = !sameState(nextIn, inState[block]) ||
                                 !sameState(nextOut, outState[block]);
            inState[block] = std::move(nextIn);
            outState[block] = std::move(nextOut);
            if (!changed) continue;
            for (size_t successor : g.blocks[block].succ) {
                if (successor >= static_cast<size_t>(N) || !reachable[successor] || queued[successor])
                    continue;
                queued[successor] = 1;
                work.push_back(static_cast<int>(successor));
            }
        }
        for (int block = 0; block < N; ++block)
            if (reachable[block] && inState[block].valid)
                (void)transfer(inState[block], g.blocks[block], true);

        std::sort(arguments.begin(), arguments.end(), [](const ArgumentUse& left,
                                                         const ArgumentUse& right) {
            if (left.entryFrameRoot != right.entryFrameRoot)
                return left.entryFrameRoot < right.entryFrameRoot;
            if (left.slot.offset != right.slot.offset) return left.slot.offset < right.slot.offset;
            return left.slot.width < right.slot.width;
        });
        int number = 0;
        uint64_t priorEpoch = (std::numeric_limits<uint64_t>::max)();
        int64_t priorOffset = 0;
        for (const ArgumentUse& argument : arguments) {
            if (argument.slot.epoch != priorEpoch || argument.slot.offset != priorOffset) {
                ++number;
                priorEpoch = argument.slot.epoch;
                priorOffset = argument.slot.offset;
            }
            argName_[stackLoc(argument.slot)] = "a" + std::to_string(number);
        }
        argCount_ = number;
    }

    // ---- operand value rendering (with intra-block propagation) ----
    struct Env {
        std::unordered_map<std::string, Val> v;
        StackState stack;
    };

    DataFlowExpressionId typedAddress(const Operand& op) {
        if (!typedActive_ || op.kind != OK::Mem) return 0;
        uint16_t addressBits = 0;
        if (currentInstruction_ && op.sourceIndex < currentInstruction_->typedOperands.size()) {
            const auto& decoded = currentInstruction_->typedOperands[op.sourceIndex];
            addressBits = decoded.addressWidthBits;
            if (!detail::DataFlowFlatMemorySegment(decoded, targetArch_)) {
                typed_->pending(DataFlowPendingKind::Binding); return 0;
            }
        }
        const uint16_t arithmeticBits = addressBits ? addressBits : registerStorageBits();
        uint64_t absolute = 0;
        if (constantAddress(op, absolute)) return typed_->constant(absolute, arithmeticBits);
        if (op.mem.ripRel) { typed_->pending(DataFlowPendingKind::Binding); return 0; }
        auto result = typed_->constant(static_cast<uint64_t>(op.mem.disp), arithmeticBits);
        if (op.mem.baseReg) {
            const auto base = typed_->read(op.mem.baseSlice);
            if (!base) return 0;
            result = typedOperation(IntermediateOpcode::Add, result, base, arithmeticBits);
        }
        if (op.mem.hasIndex) {
            auto index = typed_->read(op.mem.indexSlice);
            if (!index || op.mem.scale <= 0 || op.mem.scale > 8) return 0;
            if (op.mem.scale != 1) index = typedOperation(IntermediateOpcode::Multiply, index,
                typed_->constant(static_cast<uint64_t>(op.mem.scale), arithmeticBits), arithmeticBits);
            result = typedOperation(IntermediateOpcode::Add, result, index, arithmeticBits);
        }
        return result;
    }
    DataFlowMemoryPlace typedMemory(const Operand& op, const StackState& stack, bool reads, bool writes) {
        if (!typedActive_ || op.kind != OK::Mem) return {};
        const auto address = typedAddress(op);
        uint16_t addressBits = 0;
        if (currentInstruction_ && op.sourceIndex < currentInstruction_->typedOperands.size())
            addressBits = currentInstruction_->typedOperands[op.sourceIndex].addressWidthBits;
        DataFlowStackCoordinate coordinate;
        StackSlot slot; std::string ignored;
        if (stackLoc(op.mem, stack, ignored, &slot))
            coordinate = {slot.epoch, slot.generation, slot.offset, slot.width, true};
        return typed_->memory(op.sourceIndex, address, static_cast<uint16_t>(op.mem.width * 8),
                              addressBits, reads, writes, coordinate);
    }
    DataFlowExpressionId typedOperand(const Operand& op, const StackState& stack) {
        if (!typedActive_) return 0;
        if (op.kind == OK::Reg) return typed_->read(op.reg.slice);
        if (op.kind == OK::Sym) return typed_->symbol(op.sym);
        if (op.kind == OK::Imm) {
            uint64_t bits = op.imm.bits;
            if (bitPatternNegative(op.imm)) bits |= ~bitMask(op.imm.widthBits);
            return typed_->constant(bits, registerStorageBits());
        }
        if (op.kind == OK::Mem) return typed_->load(typedMemory(op, stack, true, false));
        typed_->pending(DataFlowPendingKind::Binding);
        return 0;
    }

    // Render a tracked location (reg or stack slot) as a value expression.
    std::string renderLoc(Env& e, const std::string& loc, std::set<std::string>& reads, std::set<std::string>& deps) {
        auto it = e.v.find(loc);
        if (it != e.v.end()) {
            reads.insert(it->second.reads.begin(), it->second.reads.end());
            deps.insert(it->second.deps.begin(), it->second.deps.end());
            return it->second.expr;
        }
        std::string nm = nameOf(loc);
        reads.insert(nm); deps.insert(loc);
        if (isArg(loc) && pointerStackArguments_.count(nm)) return "((uintptr_t)" + nm + ")";
        return nm;
    }

    uint16_t registerStorageBits() const { return is32_ ? 32 : 64; }

    RegisterSlice implicitRegisterSlice(int canon, uint16_t widthBits,
                                        uint16_t offsetBits = 0) const {
        RegisterSlice slice;
        slice.widthBits = widthBits;
        slice.offsetBits = offsetBits;
        slice.zeroExtendsStorage = !is32_ && widthBits == 32 && offsetBits == 0;
        const char* storage64[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                      "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
        const char* storage32[8] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
        if (canon >= 0 && canon < 16) {
            slice.storage = is32_ && canon < 8 ? storage32[canon] : storage64[canon];
            slice.name = slice.storage;
        }
        return slice;
    }

    std::string selectRegisterSlice(const RegisterSlice& slice,
                                    const std::string& storageValue) const {
        const uint16_t storageBits = registerStorageBits();
        if (!slice.widthBits || (slice.offsetBits == 0 && slice.widthBits >= storageBits))
            return storageValue;
        const std::string shifted = slice.offsetBits
            ? "((" + storageValue + ") >> " + std::to_string(slice.offsetBits) + ")"
            : "(" + storageValue + ")";
        return "(uint" + std::to_string(slice.widthBits) + "_t)" + shifted;
    }

    static std::string narrowRegisterValue(uint16_t widthBits,
                                           const std::string& value) {
        BitPattern immediate;
        if (parseImm(value, immediate))
            return immText(makeBits(immediate.bits, widthBits, false));
        const std::string cast = "(uint" + std::to_string(widthBits) + "_t)";
        // A cast prefix is not enough: `(uint32_t)x + 1` still needs the
        // complete result narrowed before it becomes x64's zero-extended EAX.
        if (value.rfind(cast, 0) == 0 &&
            wholeParenthesized(value.substr(cast.size())))
            return value;
        return cast + "(" + value + ")";
    }

    std::string applyRegisterWrite(const RegisterSlice& slice,
                                   const std::string& oldStorage,
                                   const std::string& replacement) const {
        const uint16_t storageBits = registerStorageBits();
        if (slice.offsetBits == 0 && slice.widthBits >= storageBits)
            return replacement;
        if (slice.zeroExtendsStorage)
            return narrowRegisterValue(slice.widthBits, replacement);

        const uint64_t mask = registerSliceMask(slice, storageBits);
        char maskText[32];
        std::snprintf(maskText, sizeof(maskText), storageBits == 64 ? "0x%llXULL" : "0x%llXU",
                      static_cast<unsigned long long>(mask));
        std::string inserted = narrowRegisterValue(slice.widthBits, replacement);
        if (slice.offsetBits)
            inserted = "(" + inserted + " << " + std::to_string(slice.offsetBits) + ")";
        return "((" + oldStorage + " & ~" + maskText + ") | (" + inserted +
               " & " + maskText + "))";
    }

    std::string renderRegister(Env& e, const RegInfo& reg,
                               std::set<std::string>& reads,
                               std::set<std::string>& deps) {
        const std::string loc = regLoc(reg.canon);
        noteWidth(nameOf(loc), static_cast<int>((reg.slice.widthBits + 7) / 8));
        auto known = e.v.find(loc);
        const bool alreadyNarrow = reg.slice.offsetBits == 0 &&
            known != e.v.end() && known->second.widthBits != 0 &&
            known->second.widthBits <= reg.slice.widthBits;
        const std::string storage = renderLoc(e, loc, reads, deps);
        return alreadyNarrow ? storage : selectRegisterSlice(reg.slice, storage);
    }

    // Render an operand as an r-value. Sets isMemLoad if it dereferences untracked memory.
    std::string renderRValue(Env& e, const Operand& op, std::set<std::string>& reads,
                             std::set<std::string>& deps, bool& isMemLoad) {
        isMemLoad = false;
        switch (op.kind) {
            case OK::Imm: return immText(op.imm);
            case OK::Sym: return op.sym;
            case OK::Reg:
                if (op.reg.canon < 0) { reads.insert(op.raw); return op.raw; }   // untracked reg (xmm/rip)
                return renderRegister(e, op.reg, reads, deps);
            case OK::Mem: {
                std::string sloc;
                if (stackLoc(op.mem, e.stack, sloc)) { noteWidth(nameOf(sloc), op.mem.width); return renderLoc(e, sloc, reads, deps); }
                uint64_t address = 0;
                if (constantAddress(op, address)) { // absolute/RIP-relative global or import slot
                    if (typedDataNameFor_) {
                        const std::string typed = typedDataNameFor_(address, static_cast<uint16_t>(op.mem.width * 8));
                        if (!typed.empty()) { if (typedActive_) typed_->memoryDisplay(op.sourceIndex, typed, true); isMemLoad = true; deps.insert("MEM"); return typed; }
                    }
                    std::string tok = dref(address, &op);
                    if (!tok.empty() && tok.front() != '"') { isMemLoad = true; deps.insert("MEM"); return tok; }
                    if (tok.empty()) {
                        isMemLoad = true; deps.insert("MEM");
                        return "*(" + addressText(address) + ")";
                    }
                }
                isMemLoad = true; deps.insert("MEM");
                return "*(" + renderAddr(e, op.mem, reads, deps) + ")";
            }
            default: return op.raw;
        }
    }

    // Render a memory address expression (base + index*scale + disp), pointer-tagging base.
    std::string renderAddr(Env& e, const Mem& m, std::set<std::string>& reads, std::set<std::string>& deps) {
        std::string s; bool first = true;
        auto add = [&](const std::string& t, bool sub) {
            if (first) { s = (sub ? "-" + t : t); first = false; }
            else       { s += (sub ? " - " : " + ") + t; }
        };
        if (m.ripRel)  add("rip", false);
        if (m.baseReg) {
            std::string nm = nameOf(regLoc(m.baseCanon));
            ptr_.insert(nm);                               // used as a pointer base
            RegInfo base{ m.baseCanon, m.baseSlice };
            add(renderRegister(e, base, reads, deps), false);
        }
        if (m.hasIndex) {
            RegInfo index{ m.idxCanon, m.indexSlice };
            std::string idx = renderRegister(e, index, reads, deps);
            add(m.scale > 1 ? (idx + " * " + std::to_string(m.scale)) : idx, false);
        }
        if (m.disp || first) add(signedMagnitudeText(m.disp), m.disp < 0);
        return s;
    }

    // Recover the argument list passed to a call at the current program point and
    // render it as the inside of "callee(...)". Heuristic, no callee prototypes:
    //   x86 (cdecl/stdcall): the values pushed since the last call/frame setup, in
    //     call order (cdecl/stdcall push right-to-left, so the last push is arg1).
    //   Win64/SysV64: the propagated values still live in the ABI integer arg
    //     registers, followed by contiguous eight-byte outgoing stack slots.
    //     Win64 slots begin after 32 bytes of shadow space; SysV slots begin at
    //     the caller's current RSP. A gap ends recovery rather than fabricating
    //     arguments from stale stack contents.
    // Volatile registers are cleared after every call, so a value in an arg
    // register here was set since the last call (or must-reach from predecessors)
    // — strong evidence it is being passed. Each argument's reads are unioned into
    // `reads` so the value (incl. a string literal) survives DCE and folds in.
    std::string renderCallArgs(Env& e, std::set<std::string>& reads) {
        if (typedActive_) typedArguments_.clear();
        if (!callArgs_) return "";
        std::vector<std::string> argv;
        if (is32_) {
            for (auto it = pendingPush_.rbegin(); it != pendingPush_.rend() && argv.size() < 8; ++it) {
                argv.push_back(it->text);
                if (typedActive_) typedArguments_.push_back(it->snapshot);
                reads.insert(it->reads.begin(), it->reads.end());
            }
        } else {
            const int win64[4] = { RCX, RDX, 8, 9 };
            const int sysv64[6] = { RDI, RSI, RDX, RCX, 8, 9 };
            const int* argRegs = targetABI_ == DecompileABI::SysV64 ? sysv64 : win64;
            const int argRegCount = targetABI_ == DecompileABI::SysV64 ? 6 : 4;
            for (int k = 0; k < argRegCount; ++k) {
                auto it = e.v.find(regLoc(argRegs[k]));
                if (it == e.v.end() || it->second.expr.empty()) break;   // contiguity from rcx
                argv.push_back(it->second.expr);
                if (typedActive_) typedArguments_.push_back(typed_->registerArgument(
                    implicitRegisterSlice(argRegs[k], registerStorageBits()), it->second.widthBits));
                reads.insert(it->second.reads.begin(), it->second.reads.end());
            }
            // A stack argument implies that every preceding register argument
            // exists. Do not use an isolated slot to fill a gap in the call.
            if (argv.size() == static_cast<size_t>(argRegCount)) {
                const int64_t firstStack = targetABI_ == DecompileABI::SysV64 ? 0 : 0x20;
                for (int stackIndex = 0; stackIndex < 16; ++stackIndex) {
                    int64_t displacement = 0;
                    if (!addStackOffset(firstStack, int64_t{8} * stackIndex, displacement)) break;
                    std::string value;
                    if (!outgoingStackValue(e, displacement, value, reads)) break;
                    argv.push_back(std::move(value));
                }
            }
        }
        std::string s;
        for (size_t i = 0; i < argv.size(); ++i) { if (i) s += ", "; s += argv[i]; }
        return s;
    }

    // Invalidate cached values when something they depend on changes.
    void killDep(Env& e, const std::string& dep) {
        for (auto it = e.v.begin(); it != e.v.end();) {
            if (it->second.deps.count(dep)) it = e.v.erase(it); else ++it;
        }
    }
    void killMemory(Env& e) { killDep(e, "MEM"); }
    // A write through a computed pointer (or a call) may alias a tracked stack
    // slot, so conservatively drop all cached stack-slot values.
    void killStackSlots(Env& e) {
        for (auto it = e.v.begin(); it != e.v.end();)
            if (it->first.rfind("k:", 0) == 0) it = e.v.erase(it); else ++it;
    }
    void killStackRange(Env& e, StackSlot& written, FlagState& flags) {
        for (FlagProvenance& flag : flags.flags) {
            if (!flag.valid) continue;
            bool aliases = false;
            for (const std::string& dependency : flag.dependencies) {
                StackSlot slot;
                if (parseStackLoc(dependency, slot) && stackRangesOverlap(slot, written)) {
                    aliases = true;
                    break;
                }
            }
            if (aliases) flag = {};
        }
        const uint64_t sourceVA = currentInstruction_ ? currentInstruction_->address : 0;
        const uint64_t newGeneration = nextStackEpoch(
            e.stack.memoryEpoch, sourceVA ^ 0x535441434B5F5752ull); // "STACK_WR"
        std::vector<std::pair<std::string, Val>> carried;
        std::vector<std::pair<std::string, std::string>> carriedNames;
        std::vector<std::pair<std::string, std::string>> carriedArgs;
        for (auto it = e.v.begin(); it != e.v.end();) {
            bool aliases = false;
            StackSlot slot;
            const bool stackFact = parseStackLoc(it->first, slot);
            if (stackFact && stackRangesOverlap(slot, written)) aliases = true;
            if (!aliases) {
                for (const std::string& dependency : it->second.deps) {
                    if (parseStackLoc(dependency, slot) && stackRangesOverlap(slot, written)) {
                        aliases = true;
                        break;
                    }
                }
            }
            if (aliases) { it = e.v.erase(it); continue; }
            if (stackFact) {
                slot.generation = newGeneration;
                const std::string newLoc = stackLoc(slot);
                carried.emplace_back(newLoc, std::move(it->second));
                it = e.v.erase(it);
            } else ++it;
        }
        // Names are facts too: an unknown incoming argument/local may have no
        // propagated Val yet. Preserve its identity across a disjoint write,
        // while an overlapping write deliberately starts a new version.
        auto carryNames = [&](const auto& source, auto& destination) {
            for (const auto& named : source) {
                StackSlot slot;
                if (!parseStackLoc(named.first, slot) ||
                    slot.generation != e.stack.memoryEpoch ||
                    stackRangesOverlap(slot, written))
                    continue;
                slot.generation = newGeneration;
                destination.emplace_back(stackLoc(slot), named.second);
            }
        };
        carryNames(name_, carriedNames);
        carryNames(argName_, carriedArgs);
        for (auto& fact : carried) e.v[std::move(fact.first)] = std::move(fact.second);
        for (auto& named : carriedNames) name_[std::move(named.first)] = std::move(named.second);
        for (auto& argument : carriedArgs) argName_[std::move(argument.first)] = std::move(argument.second);
        e.stack.memoryEpoch = newGeneration;
        written.generation = newGeneration;
    }
    void invalidateStackMemory(Env& e, FlagState& flags, uint64_t sourceVA) {
        flags.invalidateDependencyPrefix("k:");
        e.stack.memoryEpoch = nextStackEpoch(
            e.stack.memoryEpoch, sourceVA ^ 0x535441434B5F554Eull); // "STACK_UN"
        killStackSlots(e);
    }
    bool outgoingStackValue(Env& e, int64_t displacement,
                            std::string& value, std::set<std::string>& reads) {
        if (!e.stack.rspKnown) return false;
        int64_t offset = 0;
        if (!addStackOffset(e.stack.rspDelta, displacement, offset)) return false;
        const Val* best = nullptr;
        std::string bestLoc;
        uint32_t bestWidth = 0;
        for (const auto& fact : e.v) {
            StackSlot slot;
            if (!parseStackLoc(fact.first, slot) || slot.epoch != e.stack.rspEpoch ||
                slot.generation != e.stack.memoryEpoch ||
                slot.offset != offset || slot.width > 8 || slot.width < bestWidth)
                continue;
            best = &fact.second;
            bestLoc = fact.first;
            bestWidth = slot.width;
        }
        if (!best || best->expr.empty()) return false;
        value = best->expr;
        reads.insert(best->reads.begin(), best->reads.end());
        // The call consumes the physical outgoing slot even when propagation
        // inlines a constant into its rendered argument list. Keep the reaching
        // stack-store definition live rather than treating the slot as dead.
        reads.insert(nameOf(bestLoc));
        if (typedActive_) {
            StackSlot slot; parseStackLoc(bestLoc, slot);
            DataFlowSnapshotUse use;
            use.kind = DataFlowSnapshotUse::Kind::Stack;
            use.widthBits = static_cast<uint16_t>(slot.width * 8);
            use.stack = {slot.epoch, slot.generation, slot.offset, slot.width, true};
            const auto& op = typed_->model.operations[typed_->current()];
            use.memory = typed_->model.ir->blocks[op.block].operations[op.instruction].memoryInput;
            use.stores = best->typedStores; use.predecessors = best->typedPredecessors;
            if (use.stores.empty()) { use = {}; use.widthBits = static_cast<uint16_t>(slot.width * 8); }
            typedArguments_.push_back(typed_->snapshot(std::move(use)));
        }
        return true;
    }

    // ---- lift one block ----
    // `inEnv` seeds the block with constant/copy values that reach it from its
    // predecessors (inter-block propagation; empty for the legacy intra-block lift).
    // In `dry` mode no statements are recorded (the lift is used purely as the
    // data-flow transfer function during the reaching-definitions fixpoint) and the
    // resulting exit environment is written to *outEnv; name/width/ptr bookkeeping is
    // idempotent so it is safe to run in either mode.
    void liftBlock(int bi, const Env& inEnv = {}, bool dry = false, Env* outEnv = nullptr) {
        const BasicBlock& b = g.blocks[bi];
        std::vector<Stmt> scratch;
        std::vector<Stmt>& out = dry ? scratch : blockStmts_[bi];
        if (!dry) out.clear();
        Env e = inEnv;
        typedActive_ = typed_ && !dry;
        if (typedActive_) typed_->model.stackBlocks[bi] = {e.stack.memoryEpoch, e.stack.memoryEpoch, true};
        FlagState fl;
        pendingPush_.clear();   // x86 pushed-arg accumulator is per-block

        for (size_t k = 0; k < b.insns.size(); ++k) {
            if (cancelled_ && cancelled_()) return;
            if (typedActive_) {
                typed_->begin(static_cast<size_t>(bi), k);
                typed_->flagsBefore(fl);
                auto& observed = typed_->model.operations[typed_->current()];
                observed.stackStateCaptured = true;
                observed.stackMemoryBefore = observed.stackMemoryAfter = e.stack.memoryEpoch;
                typedRhs_ = 0;
                typedPair_ = false;
                const auto& effect = blockOperations_[bi][k];
                typed_->pending(effect.opcode == IntermediateOpcode::Call ? DataFlowPendingKind::Call :
                    effect.opcode == IntermediateOpcode::Branch || effect.opcode == IntermediateOpcode::Return ? DataFlowPendingKind::Control :
                    effect.readsMemory || effect.writesMemory ? DataFlowPendingKind::Memory :
                    effect.flagsRead || effect.opcode == IntermediateOpcode::Compare || effect.opcode == IntermediateOpcode::Test ? DataFlowPendingKind::Predicate : DataFlowPendingKind::Unknown);
            }
            // Calls explicitly classified as noreturn are both the block transfer
            // and an observable operation. Keep the call statement, then let the
            // structurer emit the no-fallthrough terminator.
            if (k == b.transferIndex && !b.isNoReturnCall) {
                if (typedActive_) typed_->model.operations[typed_->current()].flagsAfter =
                    typed_->model.operations[typed_->current()].flagsBefore;
                if (typedActive_ && blockOperations_[bi][k].opcode == IntermediateOpcode::Branch)
                    typed_->consume(DataFlowPredicateConsumer::Kind::Branch, lower(b.insns[k].mnemonic), fl);
                continue; // delay slots still execute
            }
            const Instruction& in = b.insns[k];
            const IntermediateOperation& effects = blockOperations_[bi][k];
            currentInstruction_ = &in;
            fl.setSource(in.address);
            const std::string m = lower(in.mnemonic);
            std::vector<Operand> operands;
            const bool operandsDecoded = decodeOperands(in, operands, is32_ ? Arch::X86 : Arch::X64);
            const bool two = operandsDecoded && operands.size() >= 2;
            const bool threeImul = m == "imul" && operandsDecoded && operands.size() >= 3;
            Operand da, sb, third;
            const bool okA = operandsDecoded && !operands.empty() && (da = operands[0], true);
            const bool okB = two && (sb = operands[1], true);
            const bool okThird = threeImul && (third = operands[2], true);

            DataFlowExpressionId flagLeft = 0, flagRight = 0;
            if (typedActive_ && okA && (m == "cmp" || m == "test" || m == "add" || m == "sub" ||
                m == "and" || m == "or" || m == "xor" || m == "inc" || m == "dec" || m == "neg")) {
                flagLeft = typedOperand(da, e.stack);
                if (okB) flagRight = typedOperand(sb, e.stack);
            }
            FinishTypedFlags flagCapture{[&] {
                if (typedActive_) {
                    typed_->flagsAfter(fl, flagLeft, flagRight, typedRhs_);
                    typed_->model.operations[typed_->current()].stackMemoryAfter = e.stack.memoryEpoch;
                }
            }};

            StackState stackAfter = e.stack;
            bool commitStackAfter = operandsDecoded &&
                applyStackRegisterMutation(stackAfter, m, operands, in.address);
            if (operandsDecoded && m == "xchg") {
                for (const Operand& operand : operands) {
                    if (operand.kind != OK::Reg) continue;
                    if (operand.reg.canon == RSP) {
                        abandonStackPointer(stackAfter, in.address);
                        commitStackAfter = true;
                    } else if (operand.reg.canon == RBP) {
                        abandonFramePointer(stackAfter, in.address);
                        commitStackAfter = true;
                    }
                }
            }
            struct StackCommit {
                StackState& current;
                StackState& after;
                bool& active;
                ~StackCommit() { if (active) current = after; }
            } stackCommit { e.stack, stackAfter, commitStackAfter };

            // Destination location id (tracked reg or stack slot), if any.
            auto dstLoc = [&](const Operand& d, std::string& loc, int& width) -> bool {
                if (d.kind == OK::Reg && d.reg.canon >= 0) {
                    loc = regLoc(d.reg.canon);
                    width = static_cast<int>((d.reg.slice.widthBits + 7) / 8);
                    return true;
                }
                if (d.kind == OK::Mem) {
                    std::string s;
                    if (stackLoc(d.mem, e.stack, s)) { loc = s; width = d.mem.width; return true; }
                }
                return false;
            };

            std::set<std::string> reads, deps; bool ml = false;
            auto flagOperandValue = [](const Operand&, std::string value) { return value; };

            auto emitDef = [&](std::string& loc, int width, bool high8, const std::string& rhsExpr,
                               std::set<std::string>& rd, std::set<std::string>& dp) {
                (void)high8; // Generic definitions are exact stack byte ranges.
                if (typedActive_) typed_->pending(DataFlowPendingKind::Memory);
                StackSlot written;
                if (parseStackLoc(loc, written)) {
                    killStackRange(e, written, fl);
                    loc = stackLoc(written);
                }
                std::string nm = nameOf(loc);
                noteWidth(nm, width); markAssigned(nm);
                fl.invalidateDependency(loc);              // preserved flags may print this old value
                killDep(e, loc);                          // invalidate anything depending on this loc
                Stmt s; s.dst = nm; s.text = nm + " = " + rhsExpr + ";";
                // A stack slot's width is its complete identity. A byte/word
                // store is not a partial write of some invented wider local.
                if (BitPattern cv; tryFoldConst(rhsExpr, static_cast<uint16_t>(width * 8), cv))
                    s.text += " /* = " + immText(cv) + " */";
                s.reads.assign(rd.begin(), rd.end());
                appendStatement(out, std::move(s));
                if (dp.count(loc) || rd.count(nm)) {
                    Val v; v.expr = nm; v.reads = { nm }; v.deps = { loc };
                    v.widthBits = static_cast<uint16_t>(width * 8);
                    e.v[loc] = std::move(v);
                } else {
                    Val v; v.expr = rhsExpr; v.reads = rd; v.deps = dp;
                    v.widthBits = static_cast<uint16_t>(width * 8);
                    e.v[loc] = std::move(v);
                }
                if (typed_) {
                    StackSlot coordinate;
                    if (parseStackLoc(loc, coordinate)) e.v[loc].typedStores = {{static_cast<size_t>(bi), k,
                        {coordinate.epoch, coordinate.generation, coordinate.offset, coordinate.width, true}}};
                }
            };
            auto emitRegisterDef = [&](int canon, const RegisterSlice& slice,
                                       const std::string& rhsExpr,
                                       std::set<std::string>& rd,
                                       std::set<std::string>& dp) {
                if (typedActive_ && !typedPair_) typed_->assign(slice, typedRhs_);
                const std::string loc = regLoc(canon);
                const std::string nm = nameOf(loc);
                const int width = static_cast<int>((slice.widthBits + 7) / 8);
                noteWidth(nm, static_cast<int>(registerStorageBits() / 8));
                markAssigned(nm);
                fl.invalidateDependency(loc);
                killDep(e, loc);

                const bool fullDefinition =
                    (slice.offsetBits == 0 && slice.widthBits >= registerStorageBits()) ||
                    slice.zeroExtendsStorage;
                if (fullDefinition) {
                    const std::string stored = slice.zeroExtendsStorage
                        ? narrowRegisterValue(slice.widthBits, rhsExpr) : rhsExpr;
                    Stmt s;
                    s.dst = nm;
                    s.text = nm + " = " + stored + ";";
                    if (BitPattern cv; tryFoldConst(rhsExpr, slice.widthBits, cv))
                        s.text += " /* = " + immText(cv) + " */";
                    s.reads.assign(rd.begin(), rd.end());
                    appendStatement(out, std::move(s));
                    if (dp.count(loc) || rd.count(nm)) {
                        Val v; v.expr = nm; v.reads = { nm }; v.deps = { loc };
                        v.widthBits = slice.widthBits;
                        if (typedActive_) { const auto& produced = typed_->model.operations[typed_->current()];
                            v.typedExpression = produced.effects[0].expression; v.typedValue = produced.effects[0].output; }
                        e.v[loc] = std::move(v);
                    } else {
                        Val v; v.expr = stored; v.reads = rd; v.deps = dp;
                        v.widthBits = slice.widthBits;
                        if (typedActive_) { const auto& produced = typed_->model.operations[typed_->current()];
                            v.typedExpression = produced.effects[0].expression; v.typedValue = produced.effects[0].output; }
                        e.v[loc] = std::move(v);
                    }
                    return;
                }

                Stmt s;
                s.dst = nm;
                s.text = lhsFor(nm, width, slice.offsetBits == 8) + " = " + rhsExpr + ";";
                s.reads.assign(rd.begin(), rd.end());
                s.reads.push_back(nm); // every untouched storage bit reaches the result
                appendStatement(out, std::move(s));
                e.v.erase(loc);
            };
            auto emitOperandDef = [&](const Operand& destination,
                                      std::string& loc, int width,
                                      const std::string& rhsExpr,
                                      std::set<std::string>& rd,
                                      std::set<std::string>& dp) {
                if (destination.kind == OK::Reg)
                    emitRegisterDef(destination.reg.canon, destination.reg.slice,
                                    rhsExpr, rd, dp);
                else {
                    if (typedActive_) typed_->store(typedMemory(destination, e.stack, false, true), typedRhs_);
                    emitDef(loc, width, false, rhsExpr, rd, dp);
                }
            };
            auto emitStore = [&](const Operand& d, const std::string& rhsExpr, std::set<std::string>& rd) {
                if (typedActive_) typed_->store(typedMemory(d, e.stack, false, true), typedRhs_);
                std::string addr = renderAddr(e, d.mem, rd, deps);
                Stmt s; s.side = true; s.text = "*(" + addr + ") = " + rhsExpr + ";";
                uint64_t absolute = 0;
                if (typedDataNameFor_ && constantAddress(d, absolute)) {
                    const std::string name = typedDataNameFor_(absolute, static_cast<uint16_t>(d.mem.width * 8));
                    if (typedActive_ && !name.empty()) typed_->memoryDisplay(d.sourceIndex, name, true);
                    if (!name.empty()) s.text = name + " = " + rhsExpr + ";";
                }
                s.reads.assign(rd.begin(), rd.end());
                appendStatement(out, std::move(s));
                // An untracked pointer may alias a global or a modeled stack
                // slot. Without alias proof no prior printable flag expression
                // is safe, even though the physical EFLAGS bits are preserved.
                fl.clear();
                killMemory(e);
                invalidateStackMemory(e, fl, in.address);  // may alias any stack byte
            };
            auto emitRaw = [&](const std::string& text) {
                Stmt s; s.side = true; s.text = text;
                // Inline assembly still consumes its physical input locations.
                // Keep their actual definitions live even when propagation has
                // substituted constants into the surrounding C expressions.
                std::set<std::string> rawReads;
                for (const std::string& read : effects.registersRead) {
                    RegInfo reg;
                    if (lookupReg(read, reg, is32_ ? Arch::X86 : Arch::X64) && reg.canon >= 0)
                        rawReads.insert(nameOf(regLoc(reg.canon)));
                }
                for (const IntermediateOperand& operand : effects.operands) {
                    if (operand.decoded.kind != OperandKind::Memory ||
                        operand.addressOnly || !OperandReads(operand.decoded.access)) continue;
                    Operand decoded;
                    std::string loc;
                    if (operandFromTyped(operand.decoded, decoded, is32_ ? Arch::X86 : Arch::X64) &&
                        stackLoc(decoded.mem, e.stack, loc))
                        rawReads.insert(nameOf(loc));
                }
                if (effects.unknownRegisterEffects || effects.readsMemory || effects.unknownMemoryEffects) {
                    // Unknown code and computed loads may consume a tracked
                    // stack value through an alias; no proven input may vanish.
                    for (const auto& named : name_)
                        if (effects.unknownRegisterEffects || named.first.rfind("k:", 0) == 0)
                            rawReads.insert(named.second);
                }
                s.reads.assign(rawReads.begin(), rawReads.end());
                appendStatement(out, std::move(s));
            };
            auto emitRawReads = [&](const std::string& text,
                                     const std::set<std::string>& trackedReads) {
                Stmt s; s.side = true; s.text = text;
                s.reads.assign(trackedReads.begin(), trackedReads.end());
                appendStatement(out, std::move(s));
            };
            auto markStackRangeRead = [&](const StackSlot& source,
                                          std::set<std::string>& trackedReads) {
                // Keep every definition whose physical bytes can feed the raw
                // read. Exact-key lookup is insufficient when POP/LEAVE reads a
                // pointer-sized range assembled from narrower stores. Historical
                // generations are intentionally retained here: after a partial
                // overwrite, untouched bytes can still come from an older store.
                for (const auto& fact : e.v) {
                    StackSlot slot;
                    if (parseStackLoc(fact.first, slot) && stackRangesOverlap(slot, source))
                        trackedReads.insert(nameOf(fact.first));
                }
                for (const auto& named : name_) {
                    StackSlot slot;
                    if (parseStackLoc(named.first, slot) && stackRangesOverlap(slot, source))
                        trackedReads.insert(named.second);
                }
            };

            // An unmodelled instruction invalidates only the outputs reported by
            // the decoder. When a legacy decoder reports no semantics at all we
            // retain the old fail-closed behavior and discard the whole cache.
            auto invalidateUnmodelled = [&]() {
                bool preciseStackWrite = false;
                for (const TypedOperand& typed : in.typedOperands) {
                    if (!OperandWrites(typed.access)) continue;
                    Operand output;
                    if (!operandFromTyped(typed, output, is32_ ? Arch::X86 : Arch::X64)) continue;
                    if (output.kind == OK::Reg && output.reg.canon >= 0) {
                        const std::string loc = regLoc(output.reg.canon);
                        fl.invalidateDependency(loc);
                        killDep(e, loc); e.v.erase(loc);
                        if (output.reg.canon == RSP) {
                            abandonStackPointer(stackAfter, in.address);
                            commitStackAfter = true;
                        } else if (output.reg.canon == RBP) {
                            abandonFramePointer(stackAfter, in.address);
                            commitStackAfter = true;
                        }
                    } else if (output.kind == OK::Mem) {
                        std::string loc;
                        StackSlot slot;
                        if (stackLoc(output.mem, e.stack, loc, &slot)) {
                            killStackRange(e, slot, fl);
                            preciseStackWrite = true;
                        } else {
                            fl.clear(); killMemory(e);
                            invalidateStackMemory(e, fl, in.address);
                        }
                    }
                }
                for (const std::string& written : effects.registersWritten) {
                    RegInfo reg;
                    if (!lookupReg(written, reg, is32_ ? Arch::X86 : Arch::X64) || reg.canon < 0) continue;
                    const std::string loc = regLoc(reg.canon);
                    fl.invalidateDependency(loc);
                    killDep(e, loc); e.v.erase(loc);
                    if (reg.canon == RSP) {
                        abandonStackPointer(stackAfter, in.address);
                        commitStackAfter = true;
                    } else if (reg.canon == RBP) {
                        abandonFramePointer(stackAfter, in.address);
                        commitStackAfter = true;
                    }
                }
                if (effects.unknownRegisterEffects) {
                    e.v.clear(); fl.clear();
                    abandonStackPointer(stackAfter, in.address);
                    abandonFramePointer(stackAfter, in.address);
                    commitStackAfter = true;
                }
                if (effects.writesMemory || effects.unknownMemoryEffects) {
                    fl.clear(); killMemory(e);
                    if (!preciseStackWrite || effects.unknownMemoryEffects)
                        invalidateStackMemory(e, fl, in.address);
                }
                if (effects.unknownFlagEffects)
                    fl = {};
                else {
                    uint8_t written = 0;
                    if (effects.flagsWritten & SemanticFlagBit(SemanticFlag::Carry)) written |= kX86FlagCF;
                    if (effects.flagsWritten & SemanticFlagBit(SemanticFlag::Zero)) written |= kX86FlagZF;
                    if (effects.flagsWritten & SemanticFlagBit(SemanticFlag::Sign)) written |= kX86FlagSF;
                    if (effects.flagsWritten & SemanticFlagBit(SemanticFlag::Overflow)) written |= kX86FlagOF;
                    if (effects.flagsWritten & SemanticFlagBit(SemanticFlag::Parity)) written |= kX86FlagPF;
                    fl.clear(written);
                }
            };

            // The scalar C lifter does not model atomic ordering or REP loops.
            // Preserve the complete decoded instruction and its effects rather
            // than silently rendering a prefixed operation as one scalar step.
            if (!in.prefixes.empty() || effects.repeated) {
                emitRaw("__asm { " + effects.instructionText + " };");
                invalidateUnmodelled();
                continue;
            }

            // Unparseable operands -> fall back to a faithful asm comment (never lose it).
            const bool hasEncodedOperands = !in.typedOperands.empty() || !in.operands.empty();
            if ((hasEncodedOperands && !operandsDecoded) ||
                (two && (!okA || !okB || (threeImul && !okThird)))) {
                emitRaw(in.operands.empty() ? ("__asm { " + m + " };")
                                            : ("__asm { " + m + " " + in.operands + " };"));
                invalidateUnmodelled();
                continue;
            }

            // --- x86 call-arg marshalling (32-bit) ---
            // A write to esp/ebp ends a pushed-argument group: the prologue's
            // `mov ebp,esp` / `sub esp,N`, or the post-call `add esp,N` cleanup. So
            // the next call only sees the pushes that follow this point.
            if (is32_ && callArgs_ && okA && da.kind == OK::Reg &&
                (da.reg.canon == RSP || da.reg.canon == RBP)) {
                bool w = false, rmw = false; classifyDst(m, w, rmw);
                if (w) pendingPush_.clear();
            }
            // A pushed value is a candidate cdecl/stdcall argument and, on
            // SysV64, an ordinary outgoing stack-argument store. Render it
            // before changing RSP, then record the exact newly written bytes.
            if (m == "push") {
                std::set<std::string> rd, dp; bool ml2 = false;
                std::string val;
                const int transferBytes = okA ? stackTransferBytes(da) : stackPointerBytes();
                if (okA) {
                    if (da.kind == OK::Imm) {
                        const BitPattern effective = extendStackImmediate(
                            da.imm, static_cast<uint16_t>(transferBytes * 8));
                        if (!bitPatternNegative(effective))
                            val = dref(effective.bits); // string/global, including VA zero
                        if (val.empty()) val = immText(effective);
                    } else val = renderRValue(e, da, rd, dp, ml2);
                }
                DataFlowSnapshotId pushedSnapshot = 0;
                if (typedActive_ && okA) {
                    DataFlowSnapshotUse use;
                    use.widthBits = static_cast<uint16_t>(transferBytes * 8);
                    use.expression = da.kind == OK::Imm
                        ? typed_->constant(extendStackImmediate(da.imm, use.widthBits).bits, use.widthBits)
                        : typedOperand(da, e.stack);
                    if (use.expression) use.kind = DataFlowSnapshotUse::Kind::Expression;
                    pushedSnapshot = typed_->snapshot(std::move(use));
                    auto& produced = typed_->model.operations[typed_->current()];
                    produced.payload = DataFlowTypedOperation::Payload::Snapshot;
                    produced.converted = true;
                }
                if (is32_ && callArgs_ && okA)
                    pendingPush_.push_back({ val, rd, pushedSnapshot });
                // Argument recovery is additive metadata, not permission to erase
                // the real stack mutation from the pseudocode.
                emitRaw(in.operands.empty() ? "__asm { push };" : "__asm { push " + in.operands + " };" );
                fl.invalidateDependency(regLoc(RSP));
                killDep(e, regLoc(RSP)); e.v.erase(regLoc(RSP));
                int64_t pushedOffset = 0;
                if (e.stack.rspKnown && addStackOffset(e.stack.rspDelta,
                                                       -transferBytes, pushedOffset)) {
                    e.stack.rspDelta = pushedOffset;
                    StackSlot slot { e.stack.rspEpoch, e.stack.memoryEpoch, pushedOffset,
                                     static_cast<uint32_t>(transferBytes) };
                    killStackRange(e, slot, fl);
                    if (okA) {
                        Val pushed;
                        pushed.expr = val;
                        pushed.reads = rd;
                        pushed.deps = dp;
                        pushed.widthBits = static_cast<uint16_t>(transferBytes * 8);
                        if (typed_) pushed.typedStores = {{static_cast<size_t>(bi), k,
                            {slot.epoch, slot.generation, slot.offset, slot.width, true}}};
                        e.v[stackLoc(slot)] = std::move(pushed);
                    }
                } else {
                    abandonStackPointer(e.stack, in.address);
                }
                continue;
            }

            // --- mnemonic dispatch ---
            if (m == "nop" || m == "endbr64" || m == "endbr32") continue;
            if (m == "pop" || m == "leave" || m == "hlt" || m == "int3" ||
                m == "cdqe" || m == "cdq" || m == "cqo") {
                std::set<std::string> mutationReads, mutationDeps;
                if (m == "cdqe" || m == "cdq" || m == "cqo") {
                    const RegisterSlice sourceSlice = implicitRegisterSlice(
                        RAX, m == "cqo" ? 64 : 32);
                    RegInfo sourceReg{ RAX, sourceSlice };
                    const std::string source = renderRegister(e, sourceReg, mutationReads,
                                                              mutationDeps);
                    const int targetCanon = m == "cdqe" ? RAX : RDX;
                    const RegisterSlice targetSlice = implicitRegisterSlice(
                        targetCanon, m == "cdq" ? 32 : 64);
                    const std::string expression = m == "cdqe"
                        ? "(int64_t)(int32_t)(" + source + ")"
                        : m == "cdq" ? "(int32_t)(" + source + ") >> 31"
                                     : "(int64_t)(" + source + ") >> 63";
                    if (typedActive_) {
                        auto value = typed_->read(sourceSlice);
                        typedRhs_ = typedOperation(IntermediateOpcode::SignExtend, value, 0, sourceSlice.widthBits);
                        if (m != "cdqe") typedRhs_ = typedOperation(IntermediateOpcode::ArithmeticShiftRight, typedRhs_,
                            typed_->constant(sourceSlice.widthBits-1, 64), sourceSlice.widthBits);
                    }
                    emitRegisterDef(targetCanon, targetSlice, expression,
                                    mutationReads, mutationDeps);
                    continue;
                }
                const int popBytes = m == "pop" && okA
                    ? stackTransferBytes(da) : stackPointerBytes();
                if (m == "pop") {
                    (void)renderLoc(e, regLoc(RSP), mutationReads, mutationDeps);
                    // A word POP changes only its destination slice. The raw
                    // operation still needs the preceding upper-register bits.
                    if (okA && da.kind == OK::Reg &&
                        da.reg.slice.widthBits < registerStorageBits() &&
                        !da.reg.slice.zeroExtendsStorage)
                        mutationReads.insert(nameOf(regLoc(da.reg.canon)));
                    // POP consumes the value at the old stack pointer even
                    // when the destination is memory and aliases that value.
                    if (e.stack.rspKnown) {
                        StackSlot source { e.stack.rspEpoch, e.stack.memoryEpoch,
                                           e.stack.rspDelta,
                                           static_cast<uint32_t>(popBytes) };
                        markStackRangeRead(source, mutationReads);
                    }
                }
                if (m == "leave") {
                    (void)renderLoc(e, regLoc(RBP), mutationReads, mutationDeps);
                    if (e.stack.rbpKnown) {
                        StackSlot source { e.stack.rbpEpoch, e.stack.memoryEpoch,
                                           e.stack.rbpDelta,
                                           static_cast<uint32_t>(stackPointerBytes()) };
                        markStackRangeRead(source, mutationReads);
                    }
                }
                if (m == "leave") {
                    emitRawReads(in.operands.empty() ? "__asm { leave };"
                                                     : ("__asm { leave " + in.operands + " };"),
                                 mutationReads);
                    fl.invalidateDependency(regLoc(RSP)); fl.invalidateDependency(regLoc(RBP));
                    e.v.erase(regLoc(RSP)); e.v.erase(regLoc(RBP)); pendingPush_.clear();
                    if (e.stack.rbpKnown) {
                        int64_t restored = 0;
                        if (addStackOffset(e.stack.rbpDelta, stackPointerBytes(), restored)) {
                            e.stack.rspKnown = true;
                            e.stack.rspDelta = restored;
                            e.stack.rspEpoch = e.stack.rbpEpoch;
                        } else {
                            abandonStackPointer(e.stack, in.address);
                        }
                    } else {
                        abandonStackPointer(e.stack, in.address);
                    }
                    abandonFramePointer(e.stack, in.address);
                } else if (m == "pop" && okA) {
                    fl.invalidateDependency(regLoc(RSP));
                    killDep(e, regLoc(RSP)); e.v.erase(regLoc(RSP));
                    if (da.kind == OK::Reg && da.reg.canon == RSP) {
                        abandonStackPointer(e.stack, in.address);
                    } else {
                        int64_t poppedOffset = 0;
                        if (e.stack.rspKnown && addStackOffset(e.stack.rspDelta,
                                                               popBytes, poppedOffset))
                            e.stack.rspDelta = poppedOffset;
                        else {
                            abandonStackPointer(e.stack, in.address);
                        }
                        if (da.kind == OK::Reg) {
                            const std::string loc = regLoc(da.reg.canon);
                            fl.invalidateDependency(loc); killDep(e, loc); e.v.erase(loc);
                            if (da.reg.canon == RBP)
                                abandonFramePointer(e.stack, in.address);
                        } else if (da.kind == OK::Mem) {
                            // Intel computes an RSP-based POP destination after
                            // advancing RSP.  Resolve and invalidate the exact
                            // post-increment byte range, including overlaps.
                            (void)renderAddr(e, da.mem, mutationReads, mutationDeps);
                            std::string loc;
                            StackSlot written;
                            if (stackLoc(da.mem, e.stack, loc, &written))
                                killStackRange(e, written, fl);
                            else {
                                fl.clear(); killMemory(e);
                                invalidateStackMemory(e, fl, in.address);
                            }
                        }
                    }
                    emitRawReads(in.operands.empty() ? "__asm { pop };"
                                                     : ("__asm { pop " + in.operands + " };"),
                                 mutationReads);
                } else {
                    emitRawReads(in.operands.empty() ? ("__asm { " + m + " };")
                                                     : ("__asm { " + m + " " + in.operands + " };"),
                                 mutationReads);
                }
                continue;
            }

            if (m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd" || m == "movabs" ||
                m == "movq" || m == "movd") {
                if (!two) { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); continue; }
                std::string rhs;
                if (sb.kind == OK::Imm) rhs = dref(sb.imm.bits); // string/global address, including VA zero
                if (rhs.empty()) { rhs = renderRValue(e, sb, reads, deps, ml); typedRhs_ = typedOperand(sb, e.stack); }
                // movzx/movsx make the source width explicit so a later read isn't wrong.
                if (m == "movzx" || m == "movsx" || m == "movsxd") {
                    int sw = sb.kind == OK::Reg
                        ? static_cast<int>((sb.reg.slice.widthBits + 7) / 8)
                        : (sb.kind == OK::Mem ? sb.mem.width : 4);
                    bool uns = (m == "movzx");
                    const char* cast = nullptr;
                    if      (sw == 1) cast = uns ? "(unsigned __int8)"  : "(__int8)";
                    else if (sw == 2) cast = uns ? "(unsigned __int16)" : "(__int16)";
                    else if (sw == 4 && !uns) cast = "(int)";
                    if (cast) rhs = cast + rhs;
                    if (typedActive_) typedRhs_ = typedOperation(uns ? IntermediateOpcode::ZeroExtend : IntermediateOpcode::SignExtend,
                        typedRhs_, 0, static_cast<uint16_t>(sw * 8));
                }
                std::string loc; int w;
                if (dstLoc(da, loc, w)) emitOperandDef(da, loc, w, rhs, reads, deps);
                else if (da.kind == OK::Mem) emitStore(da, rhs, reads);
                else { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            if (m == "lea") {
                if (!two || sb.kind != OK::Mem) { emitRaw("__asm { lea " + in.operands + " };"); invalidateUnmodelled(); continue; }
                std::string loc; int w;
                if (dstLoc(da, loc, w)) {
                    std::string nm = nameOf(loc); ptr_.insert(nm);
                    // lea of a constant address -> resolve to a string/symbol token.
                    uint64_t address = 0;
                    std::string tok = constantAddress(sb, address) ? dref(address) : std::string();
                    if (!tok.empty()) { std::set<std::string> rd, dp; emitOperandDef(da, loc, w, tok, rd, dp); }
                    else if (constantAddress(sb, address)) {
                        if (typedActive_) typedRhs_ = typed_->constant(address, registerStorageBits());
                        std::set<std::string> rd, dp; emitOperandDef(da, loc, w, addressText(address), rd, dp);
                    }
                    else { if (typedActive_) typedRhs_ = typedAddress(sb);
                        std::string addr = renderAddr(e, sb.mem, reads, deps); emitOperandDef(da, loc, w, "(" + addr + ")", reads, deps); }
                } else { emitRaw("__asm { lea " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            // Arithmetic / logic: compound assignment, sets flags for a following Jcc.
            auto compound = [&](const char* op, CmpKind flagKind, IntermediateOpcode typedCode) {
                if (!two) {
                    emitRaw("__asm { " + m + (in.operands.empty() ? std::string() : " " + in.operands) + " };");
                    invalidateUnmodelled(); return;
                }
                // Polish: `x += -k` -> `x -= k`; `x -= -k` -> `x += k`.
                const char* useOp = op;
                Operand src = sb;
                const std::string semanticRhs = renderRValue(e, sb, reads, deps, ml);
                if (src.kind == OK::Imm && bitPatternNegative(src.imm) &&
                    (op[0] == '+' || op[0] == '-') && op[1] == '\0') {
                    useOp = (op[0] == '+') ? "-" : "+";
                    src.imm = makeBits(bitPatternMagnitude(src.imm), src.imm.widthBits, false);
                }
                std::string rhs = (useOp == op) ? semanticRhs : renderRValue(e, src, reads, deps, ml);
                std::string loc; int w;
                if (dstLoc(da, loc, w)) {
                    bool oldLoad = false;
                    const std::string oldValue = renderRValue(e, da, reads, deps, oldLoad);
                    const std::string expression = oldValue + " " + useOp + " " + rhs;
                    const auto typedLeft = typedOperand(da, e.stack), typedRight = typedOperand(sb, e.stack);
                    typedRhs_ = typedLeft && typedRight ? typedOperation(typedCode, typedLeft, typedRight, static_cast<uint16_t>(w * 8)) : 0;
                    emitOperandDef(da, loc, w, expression, reads, deps);
                    const std::string nm = nameOf(loc);
                    const std::string result = da.kind == OK::Reg
                        ? selectRegisterSlice(da.reg.slice, nm) : nm;
                    fl.clear();
                    if (flagKind != CmpKind::None) {
                        std::vector<std::string> flagReads(reads.begin(), reads.end());
                        flagReads.push_back(nm);
                        std::vector<std::string> flagDeps(deps.begin(), deps.end());
                        flagDeps.push_back(loc);
                        const bool aliasedArithmetic =
                            (flagKind == CmpKind::AddResult || flagKind == CmpKind::SubResult) &&
                            sameOperand(da, sb);
                        const uint8_t modeled = aliasedArithmetic
                            ? static_cast<uint8_t>(kX86FlagZF | kX86FlagSF)
                            : static_cast<uint8_t>(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF);
                        fl.write(modeled,
                                 flagKind, result, semanticRhs, flagReads,
                                 static_cast<uint16_t>(w * 8), flagDeps);
                    }
                } else if (da.kind == OK::Mem) {
                    std::set<std::string> rd = reads;
                    std::string lhs = renderRValue(e, da, rd, deps, ml);
                    if (typedActive_) {
                        const auto a = typedOperand(da, e.stack), b = typedOperand(sb, e.stack);
                        typedRhs_ = a && b ? typedOperation(typedCode, a, b, operandWidthBits(da)) : 0;
                        typed_->store(typedMemory(da, e.stack, false, true), typedRhs_);
                    }
                    Stmt s; s.side = true; s.text = lhs + " " + op + "= " + rhs + ";";
                    s.reads.assign(rd.begin(), rd.end()); appendStatement(out, std::move(s));
                    killMemory(e);
                    invalidateStackMemory(e, fl, in.address);
                    fl.clear();
                    if (flagKind != CmpKind::None)
                        fl.write(((flagKind == CmpKind::AddResult || flagKind == CmpKind::SubResult) &&
                                  sameOperand(da, sb))
                                     ? static_cast<uint8_t>(kX86FlagZF | kX86FlagSF)
                                     : static_cast<uint8_t>(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF),
                                 flagKind, lhs, semanticRhs,
                                 std::vector<std::string>(rd.begin(), rd.end()),
                                 operandWidthBits(da),
                                 std::vector<std::string>(deps.begin(), deps.end()));
                } else {
                    emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled();
                }
            };
            if (m == "add") { compound("+", CmpKind::AddResult, IntermediateOpcode::Add); continue; }
            if (m == "sub") { compound("-", CmpKind::SubResult, IntermediateOpcode::Subtract); continue; }
            if (m == "and") { compound("&", CmpKind::LogicResult, IntermediateOpcode::And); continue; }
            if (m == "or")  { compound("|", CmpKind::LogicResult, IntermediateOpcode::Or); continue; }
            if (m == "shl" || m == "sal" || m == "shr" || m == "sar") {
                const uint16_t bits = operandWidthBits(da);
                std::string loc; int w = 0;
                const bool tracked = dstLoc(da, loc, w);
                if (!two || (bits != 8 && bits != 16 && bits != 32 && bits != 64) ||
                    (!tracked && da.kind != OK::Mem)) {
                    emitRaw("__asm { " + m + " " + in.operands + " };");
                    invalidateUnmodelled(); continue;
                }
                // Intel SDM Vol. 2B, SAL/SAR/SHL/SHR: byte/word/dword
                // operands use a five-bit count; qwords use six bits. A zero
                // masked count preserves flags, including an encoded 32/64.
                const uint64_t countMask = bits == 64 ? 63 : 31;
                const bool countKnown = sb.kind == OK::Imm;
                const uint64_t maskedCount = countKnown ? sb.imm.bits & countMask : 0;
                const bool unchanged = countKnown && maskedCount == 0;
                const auto typedValue = typedOperand(da, e.stack), typedCount = typedOperand(sb, e.stack);
                typedRhs_ = typedValue && typedCount ? typedOperation(m == "sar" ? IntermediateOpcode::ArithmeticShiftRight :
                    m == "shr" ? IntermediateOpcode::ShiftRight : IntermediateOpcode::ShiftLeft, typedValue, typedCount, bits) : 0;
                if (unchanged && (da.kind != OK::Reg || bits != 32 || is32_)) {
                    // Keep memory access visible, but there is no memory
                    // mutation or flag writer when the count is zero.
                    if (da.kind == OK::Mem)
                        emitRaw("__asm { " + m + " " + in.operands + " };");
                    else if (typedActive_) typed_->assign(da.reg.slice, typedRhs_);
                    continue;
                }

                std::string value = flagOperandValue(da, renderRValue(e, da, reads, deps, ml));
                std::string count = countKnown ? std::to_string(maskedCount) :
                    "((" + renderRValue(e, sb, reads, deps, ml) + ") & " +
                    std::to_string(countMask) + ")";
                // Canonical variables can be wider than the operand. Select
                // the native input width before sign extension (SAR) or zero
                // extension (SHR/SHL), then calculate in 64 bits. All masked
                // counts are below 64, so even byte/word shifts past their
                // width avoid C's promoted-int overflow/overshift hazards.
                const bool arithmetic = m == "sar";
                std::string input = flagCast(arithmetic, bits, value);
                if (bits < 64) input = flagCast(arithmetic, 64, input);
                const std::string expression = unchanged
                    ? flagCast(false, bits, value)
                    : flagCast(false, bits, input +
                        (m == "shl" || m == "sal" ? " << " : " >> ") + count);
                if (tracked) emitOperandDef(da, loc, w, expression, reads, deps);
                else emitStore(da, expression, reads);

                // Nonzero/unknown counts need independent CF/OF modeling;
                // do not reuse a previous CMP as this shift's branch condition.
                // At zero, keep all still-printable provenance. The x64 EAX
                // write still zero-extends RAX, so emitDef may invalidate a
                // prior flag expression that depended on its old upper bits.
                if (!unchanged) fl.clear();
                continue;
            }
            if (m == "xor") {
                if (two && sameOperand(da, sb)) {   // xor x,x -> x = 0 (constant; enables propagation)
                    std::string loc; int w;
                    if (dstLoc(da, loc, w)) {
                        std::set<std::string> rd, dp;
                        if (typedActive_) typedRhs_ = typed_->constant(0, static_cast<uint16_t>(w * 8));
                        emitOperandDef(da, loc, w, "0", rd, dp);
                        const std::string nm = nameOf(loc);
                        const std::string result = da.kind == OK::Reg
                            ? selectRegisterSlice(da.reg.slice, nm) : nm;
                        fl.clear();
                        fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF,
                                 CmpKind::LogicResult, result, "", { nm },
                                 static_cast<uint16_t>(w * 8), { loc });
                    }
                    else { emitRaw("__asm { xor " + in.operands + " };"); invalidateUnmodelled(); }
                    continue;
                }
                compound("^", CmpKind::LogicResult, IntermediateOpcode::Xor); continue;
            }
            if (m == "inc" || m == "dec") {
                std::string loc; int w;
                if (dstLoc(da, loc, w)) {
                    const std::string oldValue = renderRValue(e, da, reads, deps, ml);
                    if (typedActive_) typedRhs_ = typedOperation(m == "inc" ? IntermediateOpcode::Add : IntermediateOpcode::Subtract,
                        typedOperand(da, e.stack), typed_->constant(1, static_cast<uint16_t>(w * 8)), static_cast<uint16_t>(w * 8));
                    emitOperandDef(da, loc, w, oldValue + (m == "inc" ? " + 1" : " - 1"),
                                   reads, deps);
                    const std::string nm = nameOf(loc);
                    const std::string result = da.kind == OK::Reg
                        ? selectRegisterSlice(da.reg.slice, nm) : nm;
                    // INC/DEC deliberately preserve CF; the other tracked flags
                    // come from the increment/decrement result.
                    fl.clear(kX86FlagZF | kX86FlagSF | kX86FlagOF | kX86FlagPF);
                    fl.write(kX86FlagZF | kX86FlagSF | kX86FlagOF,
                             m == "inc" ? CmpKind::IncResult : CmpKind::DecResult,
                             result, "", { nm }, static_cast<uint16_t>(w * 8), { loc });
                } else { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            if (m == "neg" || m == "not") {
                std::string loc; int w;
                if (dstLoc(da, loc, w)) { std::string cur = renderRValue(e, da, reads, deps, ml);
                    typedRhs_ = typedOperation(m == "neg" ? IntermediateOpcode::Negate : IntermediateOpcode::Not,
                        typedOperand(da, e.stack), 0, static_cast<uint16_t>(w * 8));
                    emitOperandDef(da, loc, w, std::string(m == "neg" ? "-" : "~") + "(" + cur + ")", reads, deps);
                    if (m == "neg") { const std::string nm = nameOf(loc); const std::string result = da.kind == OK::Reg ? selectRegisterSlice(da.reg.slice, nm) : nm; fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::NegResult, result, "", { nm }, static_cast<uint16_t>(w * 8), { loc }); }
                } else { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            if (m == "imul" && threeImul) {
                std::string lhs = renderRValue(e, sb, reads, deps, ml);
                std::set<std::string> thirdReads, thirdDeps; bool thirdLoad = false;
                std::string rhs = renderRValue(e, third, thirdReads, thirdDeps, thirdLoad);
                reads.insert(thirdReads.begin(), thirdReads.end());
                deps.insert(thirdDeps.begin(), thirdDeps.end());
                std::string loc; int w;
                if (dstLoc(da, loc, w)) { const auto a = typedOperand(sb, e.stack), b = typedOperand(third, e.stack);
                    typedRhs_ = a && b ? typedOperation(IntermediateOpcode::Multiply, a, b, static_cast<uint16_t>(w * 8)) : 0;
                    emitOperandDef(da, loc, w, lhs + " * " + rhs, reads, deps); }
                else { emitRaw("__asm { imul " + in.operands + " };"); invalidateUnmodelled(); }
                fl = {}; // IMUL does not define the relational Z/S flag provenance we model.
                continue;
            }
            if (m == "imul" && two) {
                std::string rhs = renderRValue(e, sb, reads, deps, ml);
                std::string loc; int w;
                if (dstLoc(da, loc, w)) { std::string cur = renderRValue(e, da, reads, deps, ml);
                    const auto a = typedOperand(da, e.stack), b = typedOperand(sb, e.stack);
                    typedRhs_ = a && b ? typedOperation(IntermediateOpcode::Multiply, a, b, static_cast<uint16_t>(w * 8)) : 0;
                    std::set<std::string> rd = reads; emitOperandDef(da, loc, w, cur + " * " + rhs, rd, deps); }
                else { emitRaw("__asm { imul " + in.operands + " };"); invalidateUnmodelled(); }
                fl = {};
                continue;
            }
            // One-operand mul/imul/div/idiv use the implicit rdx:rax accumulator pair.
            if ((m == "mul" || m == "imul" || m == "div" || m == "idiv") && !two && okA) {
                if (typedActive_) typed_->pending(DataFlowPendingKind::Pair);
                const uint16_t decodedBits = operandWidthBits(da);
                bool widthKnown = da.kind == OK::Reg;
                if (da.kind == OK::Mem) {
                    if (!in.typedOperands.empty()) {
                        widthKnown = in.typedOperands[0].widthBits != 0;
                    } else {
                        const std::string spelling = lower(da.raw);
                        widthKnown = spelling.rfind("byte ptr", 0) == 0 ||
                                     spelling.rfind("word ptr", 0) == 0 ||
                                     spelling.rfind("dword ptr", 0) == 0 ||
                                     spelling.rfind("qword ptr", 0) == 0;
                    }
                }
                const bool supportedWidth = decodedBits == 8 || decodedBits == 16 ||
                                            decodedBits == 32 || decodedBits == 64;
                if (!widthKnown || !supportedWidth) {
                    emitRaw("__asm { " + m + " " + in.operands + " };");
                    invalidateUnmodelled();
                    continue;
                }
                const int bits = decodedBits;
                const RegisterSlice lowInputSlice = implicitRegisterSlice(RAX, static_cast<uint16_t>(bits));
                RegInfo lowInput{ RAX, lowInputSlice };
                std::string opnd = renderRValue(e, da, reads, deps, ml);     // multiplier / divisor
                std::string loVal = renderRegister(e, lowInput, reads, deps);
                if (typedActive_) {
                    typedPair_ = true;
                    const bool division = m == "div" || m == "idiv";
                    const auto low = typed_->read(lowInputSlice);
                    const auto source = typedOperand(da, e.stack);
                    const auto high = division ? typed_->read(bits == 8 ? implicitRegisterSlice(RAX, 8, 8) :
                        implicitRegisterSlice(RDX, static_cast<uint16_t>(bits))) : 0;
                    typed_->pair(m == "mul" ? DataFlowPairKind::UnsignedMultiply : m == "imul" ? DataFlowPairKind::SignedMultiply :
                        m == "div" ? DataFlowPairKind::UnsignedDivide : DataFlowPairKind::SignedDivide,
                        low, high, source, static_cast<uint16_t>(bits));
                }
                if (m == "mul" || m == "imul") {
                    // One-operand MUL/IMUL produce a double-width result. Both
                    // halves are architectural outputs: r/m8 writes AH:AL,
                    // while the wider forms write DX:AX, EDX:EAX, or RDX:RAX.
                    // Snapshot both inputs first because the explicit source may
                    // itself alias either output (for example `mul rdx`).
                    char address[24];
                    std::snprintf(address, sizeof(address), "%llX",
                                  static_cast<unsigned long long>(in.address));
                    auto snapshotInput = [&](const char* suffix, const std::string& value) {
                        const std::string temporary = "local_mul_" + std::string(suffix) + "_" + address;
                        noteWidth(temporary, bits / 8);
                        markAssigned(temporary);
                        Stmt snapshot;
                        snapshot.dst = temporary;
                        snapshot.text = temporary + " = " + value + ";";
                        snapshot.reads.assign(reads.begin(), reads.end());
                        appendStatement(out, std::move(snapshot));
                        return temporary;
                    };
                    const std::string accumulatorSnapshot = snapshotInput("acc", loVal);
                    const std::string sourceSnapshot = snapshotInput("src", opnd);
                    const std::string intrinsic = m == "imul" ? "smul" : "umul";
                    const std::string arguments = accumulatorSnapshot + ", " + sourceSnapshot;
                    std::set<std::string> productReads = reads;
                    productReads.insert(accumulatorSnapshot);
                    productReads.insert(sourceSnapshot);
                    std::set<std::string> productDeps;

                    const int highCanon = bits == 8 ? RAX : RDX;
                    const RegisterSlice highSlice = bits == 8
                        ? implicitRegisterSlice(RAX, 8, 8)
                        : implicitRegisterSlice(RDX, static_cast<uint16_t>(bits));
                    emitRegisterDef(highCanon, highSlice,
                                    intrinsic + "hi" + std::to_string(bits) +
                                        "(" + arguments + ")",
                                    productReads, productDeps);
                    if (!out.empty()) out.back().side = true;

                    std::set<std::string> lowReads = productReads;
                    const RegisterSlice lowSlice = implicitRegisterSlice(
                        RAX, static_cast<uint16_t>(bits));
                    emitRegisterDef(RAX, lowSlice,
                                    intrinsic + "lo" + std::to_string(bits) +
                                        "(" + arguments + ")",
                                    lowReads, productDeps);
                    if (!out.empty()) out.back().side = true;
                } else {
                    // Native division consumes the full high:low dividend. Keep
                    // signedness and source width explicit: Python's / and //
                    // model neither IDIV truncation nor the implicit high half.
                    const std::string kind = m == "idiv" ? "s" : "u";
                    std::string hiVal;
                    RegisterSlice highOutputSlice;
                    int highOutputCanon = RDX;
                    RegisterSlice lowOutputSlice = implicitRegisterSlice(RAX, static_cast<uint16_t>(bits));
                    if (bits == 8) {
                        // DIV/IDIV r/m8 consumes AX and writes AL (quotient) and
                        // AH (remainder); RDX is not part of this form.
                        RegInfo highInput{ RAX, implicitRegisterSlice(RAX, 8, 8) };
                        hiVal = renderRegister(e, highInput, reads, deps);
                        highOutputCanon = RAX;
                        highOutputSlice = highInput.slice;
                    } else {
                        RegInfo highInput{ RDX, implicitRegisterSlice(RDX, static_cast<uint16_t>(bits)) };
                        hiVal = renderRegister(e, highInput, reads, deps);
                        highOutputSlice = highInput.slice;
                    }
                    char address[24];
                    std::snprintf(address, sizeof(address), "%llX",
                                  static_cast<unsigned long long>(in.address));
                    auto snapshotInput = [&](const char* suffix, const std::string& value) {
                        const std::string temporary = "local_div_" + std::string(suffix) + "_" + address;
                        noteWidth(temporary, bits / 8);
                        markAssigned(temporary);
                        Stmt snapshot;
                        snapshot.dst = temporary;
                        snapshot.text = temporary + " = " + value + ";";
                        snapshot.reads.assign(reads.begin(), reads.end());
                        appendStatement(out, std::move(snapshot));
                        return temporary;
                    };
                    // All three inputs are pre-state snapshots. Besides the
                    // high/low output alias, the divisor itself may be AL/AX/EAX/RAX.
                    const std::string highSnapshot = snapshotInput("hi", hiVal);
                    const std::string lowSnapshot = snapshotInput("lo", loVal);
                    const std::string sourceSnapshot = snapshotInput("src", opnd);
                    const std::string args = highSnapshot + ", " + lowSnapshot + ", " + sourceSnapshot;
                    std::set<std::string> rd = reads;
                    rd.insert(highSnapshot); rd.insert(lowSnapshot); rd.insert(sourceSnapshot);
                    emitRegisterDef(highOutputCanon, highOutputSlice,
                                    kind + "rem" + std::to_string(bits) + "(" + args + ")", rd, deps);
                    if (!out.empty()) out.back().side = true; // one indivisible native DIV/IDIV result pair
                    std::set<std::string> rd2 = reads;
                    rd2.insert(highSnapshot); rd2.insert(lowSnapshot); rd2.insert(sourceSnapshot);
                    emitRegisterDef(RAX, lowOutputSlice,
                                    kind + "div" + std::to_string(bits) + "(" + args + ")", rd2, deps);
                    if (!out.empty()) out.back().side = true;
                }
                fl = {};
                continue;
            }
            if (m == "cmp") {
                std::string A = flagOperandValue(da, renderRValue(e, da, reads, deps, ml));
                std::set<std::string> rb; bool ml2 = false;
                std::string B = two ? flagOperandValue(sb, renderRValue(e, sb, rb, deps, ml2)) : "0";
                reads.insert(rb.begin(), rb.end());
                fl.clear();
                fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF,
                         CmpKind::Cmp, A, B,
                         std::vector<std::string>(reads.begin(), reads.end()),
                         operandWidthBits(da),
                         std::vector<std::string>(deps.begin(), deps.end()));
                continue;
            }
            if (m == "test") {
                std::string A = flagOperandValue(da, renderRValue(e, da, reads, deps, ml));
                if (two && sameOperand(da, sb)) { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::TestZero, A, "", std::vector<std::string>(reads.begin(), reads.end()), operandWidthBits(da), std::vector<std::string>(deps.begin(), deps.end())); }
                else { std::set<std::string> rb; bool ml2 = false; std::string B = two ? flagOperandValue(sb, renderRValue(e, sb, rb, deps, ml2)) : "0";
                    reads.insert(rb.begin(), rb.end());
                    fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::TestAnd, A, B, std::vector<std::string>(reads.begin(), reads.end()), operandWidthBits(da), std::vector<std::string>(deps.begin(), deps.end())); }
                continue;
            }
            if (m == "call") {
                // Recover the call's arguments BEFORE clobbering the volatile arg
                // registers below (rcx/rdx/r8/r9 hold the Win64 integer args here).
                std::string args = renderCallArgs(e, reads);
                std::string callee;
                DataFlowCallEvent event;
                event.recoverArguments = callArgs_;
                event.noReturn = b.isNoReturnCall && k == b.transferIndex;
                if (typedActive_) event.arguments = typedArguments_;
                uint64_t callTarget = 0;
                if (TryGetDirectTarget(in, callTarget)) { std::string nm = nameFor ? nameFor(callTarget) : std::string();
                    event.kind = DataFlowCallTargetKind::Direct; event.target = callTarget; event.targetValid = true;
                    event.provider = nm;
                    if (nm.empty()) { char c[24]; std::snprintf(c, sizeof(c), "sub_%llX", (unsigned long long)callTarget); nm = c; }
                    callee = nm; }
                else {
                    // Indirect call: resolve `call [iat]` to the import name when known.
                    uint64_t address = 0;
                    std::string tok = constantAddress(da, address) ? dref(address) : std::string();
                    if (!tok.empty() && tok.front() != '"') {
                        callee = tok; event.kind = DataFlowCallTargetKind::ImportSlot;
                        event.target = address; event.targetValid = true;
                        if (typedActive_ && typedRhs_) event.provider = typed_->model.expressions[typedRhs_ - 1].display;
                    } else {
                        std::set<std::string> rd; bool ml2 = false;
                        callee = "(*" + renderRValue(e, da, rd, deps, ml2) + ")";
                        reads.insert(rd.begin(), rd.end());
                        if (typedActive_) event.indirect = typedOperand(da, e.stack);
                        event.kind = event.indirect ? DataFlowCallTargetKind::Indirect : DataFlowCallTargetKind::Unknown;
                    }
                }
                if (typedActive_) typed_->call(std::move(event));
                std::string callExpr = callee + "(" + args + ")";
                // A call returns in eax for x86 and rax for x64. This width feeds
                // declaration inference even when the result cannot be folded.
                const int returnBytes = is32_ ? 4 : 8;
                std::string raxNm = nameOf(regLoc(RAX)); markAssigned(raxNm); noteWidth(raxNm, returnBytes);
                Stmt s; s.side = true; s.dst = raxNm; s.callRhs = callExpr; s.text = raxNm + " = " + callExpr + ";";
                s.reads.assign(reads.begin(), reads.end());
                appendStatement(out, std::move(s));
                const int winVol[] = { RAX, RCX, RDX, 8, 9, 10, 11 };
                const int sysvVol[] = { RAX, RCX, RDX, RSI, RDI, 8, 9, 10, 11 };
                if (targetABI_ == DecompileABI::Unknown) {
                    for (int reg = 0; reg < 16; ++reg) { e.v.erase(regLoc(reg)); killDep(e, regLoc(reg)); }
                } else {
                    const int* vol = targetABI_ == DecompileABI::SysV64 ? sysvVol : winVol;
                    const size_t volCount = targetABI_ == DecompileABI::SysV64
                        ? sizeof(sysvVol) / sizeof(sysvVol[0]) : sizeof(winVol) / sizeof(winVol[0]);
                    for (size_t vr = 0; vr < volCount; ++vr) {
                        const int reg = vol[vr]; e.v.erase(regLoc(reg)); killDep(e, regLoc(reg));
                    }
                }
                killMemory(e);
                invalidateStackMemory(e, fl, in.address); // callee may write through a passed &local
                pendingPush_.clear();               // consumed: the next call starts a fresh group
                fl = {};                            // calls clobber x86 condition flags
                continue;
            }
            if (m.size() > 3 && m.rfind("set", 0) == 0) {        // setcc (8-bit dst)
                std::string loc; int w;
                const std::vector<std::string> flagReads = fl.allReads();
                reads.insert(flagReads.begin(), flagReads.end());
                if (dstLoc(da, loc, w)) {
                    if (typedActive_) typed_->consume(DataFlowPredicateConsumer::Kind::Set,
                        "j" + m.substr(3), fl, da.kind == OK::Reg ? da.reg.slice : RegisterSlice{}, 0,
                        da.kind == OK::Mem ? typedMemory(da, e.stack, false, true) : DataFlowMemoryPlace{});
                    emitOperandDef(da, loc, w,
                        "(" + RenderX86Condition("j" + m.substr(3), fl, false) + ")", reads, deps);
                }
                else { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            if (m.size() > 4 && two && m.rfind("cmov", 0) == 0) { // cmovcc
                std::string rhs = renderRValue(e, sb, reads, deps, ml);
                const std::vector<std::string> flagReads = fl.allReads();
                reads.insert(flagReads.begin(), flagReads.end());
                std::string loc; int w;
                if (dstLoc(da, loc, w) && da.kind == OK::Reg) {
                    if (typedActive_) typed_->consume(DataFlowPredicateConsumer::Kind::Move,
                        "j" + m.substr(4), fl, da.reg.slice, typedOperand(sb, e.stack));
                    const std::string oldStorage = renderLoc(e, loc, reads, deps);
                    std::string nm = nameOf(loc);
                    markAssigned(nm);
                    noteWidth(nm, static_cast<int>(registerStorageBits() / 8));
                    const std::string condition = RenderX86Condition("j" + m.substr(4), fl, false);
                    const std::string selected = applyRegisterWrite(
                        da.reg.slice, oldStorage, rhs);
                    // CMOV r32 zero-extends in long mode on both paths, even
                    // when its condition is false (Intel CMOVcc operation).
                    const std::string unselected = da.reg.slice.zeroExtendsStorage
                        ? narrowRegisterValue(da.reg.slice.widthBits, oldStorage)
                        : oldStorage;
                    Stmt s;
                    s.dst = nm;
                    s.text = nm + " = (" + condition + ") ? (" + selected +
                             ") : (" + unselected + ");";
                    s.reads.assign(reads.begin(), reads.end());
                    appendStatement(out, std::move(s));
                    fl.invalidateDependency(loc);
                    killDep(e, loc);
                    e.v.erase(loc);
                } else { emitRaw("__asm { " + m + " " + in.operands + " };"); invalidateUnmodelled(); }
                continue;
            }
            // Anything unmodeled: keep as an inline-asm comment so nothing is lost.
            // The general typed shadow also owns the existing lightweight
            // exchange family. Decode operands and pre-state values directly;
            // the legacy deep statement/reference remains unchanged.
            if (typedActive_ && m == "xchg" && two) typed_->exchangeOperands();
            emitRaw(in.operands.empty() ? ("__asm { " + m + " };") : ("__asm { " + m + " " + in.operands + " };"));
            invalidateUnmodelled();
        }
        termFlag_[bi] = fl;
        // For a return block, remember rax's propagated value (the return value). Reset
        // first so a prior (dry-run) lift with a different entry env can't leave a stale
        // inline value when the final lift no longer has one.
        if (g.blocks[bi].isReturn) {
            retHasInline_[bi] = false; retInline_[bi].clear(); retInlineReads_[bi].clear();
            retInlineWidth_[bi] = 0;
            auto it = e.v.find(regLoc(RAX));
            if (it != e.v.end()) {
                retHasInline_[bi] = true;
                retInline_[bi] = it->second.expr;
                retInlineReads_[bi] = it->second.reads;
                retInlineWidth_[bi] = it->second.widthBits;
            }
        }
        if (typedActive_) typed_->model.stackBlocks[bi].after = e.stack.memoryEpoch;
        if (outEnv) *outEnv = std::move(e);
    }

    // A value is safe to carry across a basic-block boundary only if it is a pure
    // constant or a copy of a register/argument (no memory load): two predecessors
    // could observe different memory for the same address expression, so MEM-tagged
    // values are never propagated inter-block.
    static bool crossBlockSafe(const Val& v) { return v.deps.find("MEM") == v.deps.end(); }

    // Meet of predecessor exit environments at a block entry: ordinary values are
    // retained only when EVERY predecessor agrees on a byte-identical,
    // boundary-safe value. A stack byte range has one additional safe state: when
    // every predecessor defines the same physical range but its value differs (or
    // came from memory), retain the range as its named snapshot. This is a small
    // phi-like fact, not value propagation; it keeps outgoing stack-argument stores
    // live across branches without re-reading or inventing either predecessor RHS.
    Env meetPreds(const std::vector<int>& preds, const std::vector<Env>& outEnv,
                  uint64_t joinIdentity) {
        Env e;
        if (preds.empty()) return e;
        if (typed_) {
            // The legacy meet still decides display propagation. Bound its
            // comparisons/copies without using text equality as typed identity.
            for (int predecessor : preds) {
                const auto& values = outEnv[predecessor].v;
                if (outEnv[preds[0]].v.size() && values.size() >
                    (std::numeric_limits<size_t>::max)() / outEnv[preds[0]].v.size())
                    throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
                typed_->charge(values.size() * outEnv[preds[0]].v.size());
                for (const auto& [key, value] : values)
                    typed_->charge(key.size() + value.expr.size() + value.reads.size() + value.deps.size());
            }
        }
        const Env& first = outEnv[preds[0]];
        bool sameRsp = true, sameRbp = true, sameMemory = true;
        for (size_t p = 1; p < preds.size(); ++p) {
            const StackState& candidate = outEnv[preds[p]].stack;
            sameRsp &= candidate.rspKnown == first.stack.rspKnown &&
                       candidate.rspDelta == first.stack.rspDelta &&
                       candidate.rspEpoch == first.stack.rspEpoch;
            sameRbp &= candidate.rbpKnown == first.stack.rbpKnown &&
                       candidate.rbpDelta == first.stack.rbpDelta &&
                       candidate.rbpEpoch == first.stack.rbpEpoch;
            sameMemory &= candidate.memoryEpoch == first.stack.memoryEpoch;
        }
        e.stack = first.stack;
        if (!sameRsp) {
            // Widen path-dependent pointer values to one stable symbolic root
            // owned by this join. Hashing predecessor epochs recursively made a
            // stack-adjusting loop manufacture a new state on every solver pass.
            const uint64_t joinedEpoch = nextStackEpoch(
                0x5253505F4A4F494Eull, joinIdentity); // "RSP_JOIN"
            e.stack.rspKnown = true;
            e.stack.rspDelta = 0;
            e.stack.rspEpoch = joinedEpoch;
        }
        if (!sameRbp) {
            const uint64_t joinedEpoch = nextStackEpoch(
                0x5242505F4A4F494Eull, joinIdentity); // "RBP_JOIN"
            e.stack.rbpKnown = true;
            e.stack.rbpDelta = 0;
            e.stack.rbpEpoch = joinedEpoch;
        }
        if (!sameMemory) {
            e.stack.memoryEpoch = nextStackEpoch(
                0x4D454D5F4A4F494Eull, joinIdentity); // "MEM_JOIN"
        }
        for (const auto& kv : first.v) {
            StackSlot firstSlot;
            const bool stackFact = parseStackLoc(kv.first, firstSlot);
            if (!stackFact) {
                if (!crossBlockSafe(kv.second)) continue;
                bool all = true;
                for (size_t p = 1; p < preds.size(); ++p) {
                    auto it = outEnv[preds[p]].v.find(kv.first);
                    if (it == outEnv[preds[p]].v.end() || it->second.expr != kv.second.expr ||
                        it->second.widthBits != kv.second.widthBits) { all = false; break; }
                }
                if (all) e.v[kv.first] = kv.second;
                continue;
            }

            // A physical stack fact is usable only while one of the joined stack
            // bases still names its root. Differing RSP/RBP states deliberately
            // create fresh roots above and therefore cannot alias this range.
            if (firstSlot.epoch != e.stack.rspEpoch && firstSlot.epoch != e.stack.rbpEpoch)
                continue;

            std::vector<std::string> reachingLocs;
            std::vector<const Val*> reachingValues;
            reachingLocs.reserve(preds.size());
            reachingValues.reserve(preds.size());
            bool allDefined = true;
            for (int predecessor : preds) {
                const Env& candidate = outEnv[predecessor];
                const Val* foundValue = nullptr;
                std::string foundLoc;
                for (const auto& fact : candidate.v) {
                    StackSlot slot;
                    if (!parseStackLoc(fact.first, slot) ||
                        slot.generation != candidate.stack.memoryEpoch ||
                        slot.epoch != firstSlot.epoch || slot.offset != firstSlot.offset ||
                        slot.width != firstSlot.width)
                        continue;
                    foundLoc = fact.first;
                    foundValue = &fact.second;
                    break;
                }
                if (!foundValue) { allDefined = false; break; }
                reachingLocs.push_back(std::move(foundLoc));
                reachingValues.push_back(foundValue);
            }
            if (!allDefined) continue;

            StackSlot joinedSlot = firstSlot;
            joinedSlot.generation = e.stack.memoryEpoch;
            const std::string joinedLoc = stackLoc(joinedSlot);
            const std::string canonicalName = nameOf(reachingLocs.front());
            name_[joinedLoc] = canonicalName;
            for (const std::string& reachingLoc : reachingLocs)
                name_[reachingLoc] = canonicalName;

            bool identical = crossBlockSafe(*reachingValues.front());
            for (size_t p = 1; p < reachingValues.size(); ++p) {
                identical &= crossBlockSafe(*reachingValues[p]) &&
                             reachingValues[p]->expr == reachingValues.front()->expr &&
                             reachingValues[p]->widthBits == reachingValues.front()->widthBits;
            }
            if (identical) {
                e.v[joinedLoc] = *reachingValues.front();
            } else {
                Val snapshot;
                snapshot.expr = canonicalName;
                snapshot.reads = { canonicalName };
                snapshot.deps = { joinedLoc };
                snapshot.widthBits = reachingValues.front()->widthBits;
                e.v[joinedLoc] = std::move(snapshot);
            }
            if (typed_) {
                auto& joined = e.v[joinedLoc];
                joined.typedStores.clear(); joined.typedPredecessors.clear();
                for (size_t p = 0; p < preds.size(); ++p) {
                    StackSlot slot; parseStackLoc(reachingLocs[p], slot);
                    DataFlowPredecessorWitness witness;
                    witness.predecessor = static_cast<size_t>(preds[p]);
                    witness.stack = {slot.epoch, slot.generation, slot.offset, slot.width, true};
                    witness.stores = reachingValues[p]->typedStores;
                    typed_->charge(witness.stores.size() + 1);
                    joined.typedStores.insert(joined.typedStores.end(), witness.stores.begin(), witness.stores.end());
                    joined.typedPredecessors.push_back(std::move(witness));
                }
                std::sort(joined.typedStores.begin(), joined.typedStores.end(), [](const auto& a, const auto& b) {
                    return std::tie(a.block, a.instruction) < std::tie(b.block, b.instruction);
                });
                joined.typedStores.erase(std::unique(joined.typedStores.begin(), joined.typedStores.end(),
                    [](const auto& a, const auto& b) { return a.block == b.block && a.instruction == b.instruction; }), joined.typedStores.end());
            }
        }
        return e;
    }

    static bool sameValue(const Val& left, const Val& right) {
        return left.expr == right.expr && left.reads == right.reads &&
               left.deps == right.deps && left.widthBits == right.widthBits;
    }
    static bool sameEnvironment(const Env& left, const Env& right) {
        if (left.stack != right.stack || left.v.size() != right.v.size()) return false;
        for (const auto& value : left.v) {
            const auto found = right.v.find(value.first);
            if (found == right.v.end() || !sameValue(value.second, found->second))
                return false;
        }
        return true;
    }

    // ---- global live-variable analysis + dead-assignment elimination ----
    void eliminateDead() {
        std::vector<std::set<std::string>> gen(N), kill(N), liveIn(N), liveOut(N);
        for (int i = 0; i < N; ++i) {
            std::set<std::string> defined;
            for (const Stmt& s : blockStmts_[i]) {
                if (typed_) typed_->charge(s.reads.size() + s.text.size() + 1);
                for (const std::string& r : s.reads) if (!defined.count(r)) gen[i].insert(r);
                if (!s.dst.empty()) { defined.insert(s.dst); kill[i].insert(s.dst); }
            }
            // A terminator consumes the cmp/test operands even though the flag-
            // setting instruction itself emits no statement. Seed those reads so
            // DCE cannot delete the reaching definitions that make the condition.
            for (const std::string& r : termFlag_[i].allReads())
                if (!defined.count(r)) gen[i].insert(r);
        }
        bool changed = true;
        while (changed) {
            changed = false;
            for (int i = N - 1; i >= 0; --i) {
                if (typed_) {
                    typed_->charge(gen[i].size() + liveIn[i].size() + liveOut[i].size() + 1);
                    for (size_t successor : g.blocks[i].succ)
                        if (successor < static_cast<size_t>(N)) typed_->charge(liveIn[successor].size() + 1);
                }
                std::set<std::string> out;
                for (size_t s : g.blocks[i].succ) if (s < (size_t)N) out.insert(liveIn[s].begin(), liveIn[s].end());
                if (g.blocks[i].isReturn) out.insert(retReads_[i].begin(), retReads_[i].end());
                std::set<std::string> in = gen[i];
                for (const std::string& v : out) if (!kill[i].count(v)) in.insert(v);
                if (out != liveOut[i] || in != liveIn[i]) { liveOut[i] = std::move(out); liveIn[i] = std::move(in); changed = true; }
            }
        }
        for (int i = 0; i < N; ++i) {
            std::set<std::string> live = liveOut[i];
            const std::vector<std::string> flagReads = termFlag_[i].allReads();
            live.insert(flagReads.begin(), flagReads.end());
            std::vector<Stmt>& v = blockStmts_[i];
            for (int k = (int)v.size() - 1; k >= 0; --k) {
                Stmt& s = v[k];
                if (typed_) typed_->charge(s.reads.size() + v.size() - static_cast<size_t>(k));
                bool dstLive = s.dst.empty() ? true : live.count(s.dst) != 0;
                if (!s.side && !s.dst.empty() && !dstLive) { v.erase(v.begin() + k); continue; }   // dead assignment
                if (s.side && !s.dst.empty() && !dstLive && !s.callRhs.empty()) {                    // dead call result
                    s.text = s.callRhs + ";"; s.dst.clear();
                }
                if (!s.dst.empty()) live.erase(s.dst);
                for (const std::string& r : s.reads) live.insert(r);
            }
        }
    }

    DataFlowResult run() {
        DataFlowResult r;
        if (N == 0 || (cancelled_ && cancelled_())) return r;
        blockStmts_.assign(N, {});
        termFlag_.assign(N, {});
        retHasInline_.assign(N, false); retInline_.assign(N, {}); retInlineReads_.assign(N, {});
        retInlineWidth_.assign(N, 0);
        retExpr_.assign(N, {}); retReads_.assign(N, {});
        r.retComment.assign(N, {});
        is32_ = exactArch_ ? targetArch_ == Arch::X86 : looksLike32();
        blockOperations_.assign(N, {});
        for (int i = 0; i < N; ++i) {
            blockOperations_[i].reserve(g.blocks[i].insns.size());
            for (const Instruction& instruction : g.blocks[i].insns)
                blockOperations_[i].push_back(LiftInstructionSemantics(
                    instruction, is32_ ? Arch::X86 : Arch::X64, targetABI_));
        }
        detectArgs();
        if (cancelled_ && cancelled_()) return {};
        bindPrototypeArguments();

        // ---- inter-block reaching-definitions (sparse constant/copy propagation) ----
        // A constant/copy defined in one block and used in a successor should render
        // folded (e.g. `mov rax,5` then a later block's `mov rbx,rax` -> `rbx = 5`).
        // We run the per-block lift as a data-flow transfer function: starting from a
        // baseline (empty-inEnv) lift to allocate names, then iterate `inEnv = meet of
        // predecessors' outEnv` to a fixpoint. The final lift below is seeded with the
        // converged inEnv so values fold across boundaries; the meet (must-reach with
        // identical expr) keeps this sound through joins and loop back-edges.
        std::vector<std::vector<int>> preds;
        std::vector<char> independentRoot, reachable;
        argumentGraph(preds, independentRoot, reachable);
        (void)reachable; // every detached component was conservatively rooted

        std::vector<Env> inEnv(N), outEnv(N);
        // Baseline (legacy) transfer: empty inEnv -> seeds names + initial outEnv.
        for (int i = 0; i < N; ++i) {
            if (cancelled_ && cancelled_()) return {};
            liftBlock(i, Env{}, /*dry=*/true, &outEnv[i]);
        }
        // Chaotic worklist iteration follows changed edges to an actual fixpoint.
        // The old global 16-round cap silently truncated long reverse-ordered CFGs.
        // Stack joins above use stable per-block widening roots, so even loops that
        // adjust RSP/RBP have a finite abstract state instead of relying on a cap.
        std::vector<int> work;
        std::vector<char> queued(N, 1);
        work.reserve(static_cast<size_t>(N) * 2);
        for (int block = 0; block < N; ++block) work.push_back(block);
        for (size_t cursor = 0; cursor < work.size(); ++cursor) {
            if (cancelled_ && cancelled_()) return {};
            const int block = work[cursor];
            queued[block] = 0;
            Env nextIn;
            if (!independentRoot[block])
                nextIn = meetPreds(preds[block], outEnv, g.blocks[block].start);
            const bool inputChanged = !sameEnvironment(nextIn, inEnv[block]);
            if (inputChanged) inEnv[block] = nextIn;

            Env nextOut;
            liftBlock(block, inEnv[block], /*dry=*/true, &nextOut);
            if (sameEnvironment(nextOut, outEnv[block])) continue;
            outEnv[block] = std::move(nextOut);
            for (size_t successor : g.blocks[block].succ) {
                if (successor >= static_cast<size_t>(N) || queued[successor]) continue;
                queued[successor] = 1;
                work.push_back(static_cast<int>(successor));
            }
        }
        if (typed_) {
            // Transport only store identities to a separate finite fixpoint.
            // No instruction lift or provider callback is repeated here. The
            // legacy expression solver's iterations and callback order stay exact.
            bool changed = true;
            while (changed) {
                changed = false;
                for (int block = 0; block < N; ++block) {
                    typed_->charge();
                    if (independentRoot[block]) continue;
                    auto joined = meetPreds(preds[block], outEnv, g.blocks[block].start);
                    for (auto& [loc, value] : inEnv[block].v) {
                        const auto found = joined.v.find(loc);
                        if (found == joined.v.end()) continue;
                        value.typedStores = found->second.typedStores;
                        value.typedPredecessors = found->second.typedPredecessors;
                    }
                    for (auto& [loc, value] : outEnv[block].v) {
                        StackSlot outputSlot;
                        if (!parseStackLoc(loc, outputSlot)) continue;
                        if (std::any_of(value.typedStores.begin(), value.typedStores.end(),
                            [&](const auto& origin) { return origin.block == static_cast<size_t>(block); })) continue;
                        for (const auto& [inputLoc, incoming] : inEnv[block].v) {
                            typed_->charge();
                            StackSlot inputSlot;
                            if (!parseStackLoc(inputLoc, inputSlot) || inputSlot.epoch != outputSlot.epoch ||
                                inputSlot.offset != outputSlot.offset || inputSlot.width != outputSlot.width) continue;
                            const auto sameStores = [&] {
                                if (value.typedStores.size() != incoming.typedStores.size()) return false;
                                for (size_t i = 0; i < value.typedStores.size(); ++i)
                                    if (value.typedStores[i].block != incoming.typedStores[i].block ||
                                        value.typedStores[i].instruction != incoming.typedStores[i].instruction) return false;
                                return true;
                            };
                            if (!sameStores()) { value.typedStores = incoming.typedStores; changed = true; }
                            value.typedPredecessors = incoming.typedPredecessors;
                            break;
                        }
                    }
                }
            }
        }
        // Final lift with the converged entry environments (records statements).
        for (int i = 0; i < N; ++i) liftBlock(i, inEnv[i], /*dry=*/false, nullptr);
        if (cancelled_ && cancelled_()) return {};

        // Recover return values: a function returns in rax (Win64). If rax is ever
        // assigned, each return reports rax's value (inlined when known, else its
        // variable name); otherwise it's a bare `return;`.
        std::string raxNm = name_.count(regLoc(RAX)) ? name_[regLoc(RAX)] : "";
        bool raxAssigned = false;
        if (!raxNm.empty())
            for (const auto& blk : blockStmts_) { for (const Stmt& s : blk) if (s.dst == raxNm) { raxAssigned = true; break; } if (raxAssigned) break; }
        if (raxAssigned)
            for (int i = 0; i < N; ++i) {
                if (!g.blocks[i].isReturn) continue;
                if (retHasInline_[i]) { retExpr_[i] = retInline_[i]; retReads_[i] = retInlineReads_[i]; }
                else                  { retExpr_[i] = raxNm; retReads_[i] = { raxNm }; }
                // The inlined return expression folded to pure constant math:
                // spell out the value as a trailing comment (display-only).
                const uint16_t returnWidth = retHasInline_[i] && retInlineWidth_[i]
                    ? retInlineWidth_[i] : static_cast<uint16_t>(is32_ ? 32 : 64);
                if (BitPattern cv; tryFoldConst(retExpr_[i], returnWidth, cv))
                    r.retComment[i] = " /* = " + immText(cv) + " */";
            }

        eliminateDead();
        if (typed_) {
            for (const auto& statements : blockStmts_) for (const auto& statement : statements)
                if (statement.typedOperation != static_cast<size_t>(-1)) {
                    typed_->retained(statement.typedOperation);
                    typed_->callResultRetained(statement.typedOperation, !statement.dst.empty());
                }
            typed_->finish();
        }

        // Declare every local/temp that survives DCE, in first-appearance order.
        // Arguments (a*) live in the header; untracked names (xmm*, etc.) are skipped.
        auto declarable = [&](const std::string& nm) {
            if (std::any_of(argName_.begin(), argName_.end(), [&](const auto& named) {
                    return named.second == nm; })) return false;
            if (nm.rfind("local_", 0) == 0) return true;
            return nm.size() >= 2 && nm[0] == 'v' && std::isdigit((unsigned char)nm[1]) != 0;
        };
        std::set<std::string> seen;
        auto considerDeclaration = [&](const std::string& nm) {
            if (!declarable(nm) || !seen.insert(nm).second) return;
            std::string type = ptr_.count(nm) ? "void *" : (width_[nm] && width_[nm] <= 4 ? "int " : "__int64 ");
            r.decls.push_back(type + nm + ";");
        };
        for (int i = 0; i < N; ++i) {
            for (const Stmt& s : blockStmts_[i]) {
                if (!s.dst.empty()) considerDeclaration(s.dst);
                for (const std::string& rd : s.reads) considerDeclaration(rd);
            }
            // A return can be the only surviving read of an invalidated stack
            // range.  It still names a real unknown local and must be declared.
            for (const std::string& rd : retReads_[i]) considerDeclaration(rd);
        }
        r.blockStmts.assign(N, {});
        for (int i = 0; i < N; ++i) {
            for (Stmt& s : blockStmts_[i])
                r.blockStmts[i].push_back({std::move(s.text), s.sourceVA, s.sourceValid});
            r.termFlag.push_back(termFlag_[i]);
            if (!g.blocks[i].insns.empty()) {
                const Instruction& branch = BlockTransferInstruction(g.blocks[i]);
                const FlowInfo flow = blockOperations_[i][g.blocks[i].transferIndex < blockOperations_[i].size()
                    ? g.blocks[i].transferIndex : blockOperations_[i].size() - 1].flow;
                if (flow.kind == FlowKind::ConditionalBranch) {
                    auto explanation = ExplainX86Condition(lower(branch.mnemonic), termFlag_[i], branch.address);
                    explanation.takenTarget = flow.directTarget;
                    explanation.takenTargetValid = flow.directTargetValid;
                    if (branch.address <= (std::numeric_limits<uint64_t>::max)() - branch.length) {
                        explanation.fallthroughTarget = branch.address + branch.length;
                        explanation.fallthroughTargetValid = true;
                    }
                    r.branchExplanations.push_back(std::move(explanation));
                }
            }
        }
        r.retExpr = std::move(retExpr_);
        r.blockOperations = std::move(blockOperations_);
        for (int k = 1; k <= argCount_; ++k) r.args.push_back("a" + std::to_string(k));  // header parameter list
        static constexpr const char* registers64[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
        static constexpr const char* registers32[] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
        for (const auto& [location, name] : name_) {
            if (location.size() < 2 || location.front() != 'r') continue;
            const size_t reg = static_cast<size_t>(std::strtoul(location.c_str() + 1, nullptr, 10));
            if (reg < (is32_ ? 8u : 16u)) r.registerNames[name] = is32_ ? registers32[reg] : registers64[reg];
        }
        r.ok = true;
        return r;
    }
};

} // namespace

std::vector<X86StackInstructionCoordinate> AnalyzeX86StackCoordinates(
    const ControlFlowGraph& graph, const std::function<bool()>& cancelled) {
    if (!graph.complete || graph.blocks.empty() || graph.blocks.size() > 4096 ||
        (cancelled && cancelled())) return {};
    // An independent secondary root has no established relation to entry ESP.
    for (uint64_t root : graph.roots) if (root != graph.funcStart) return {};
    const std::function<std::string(uint64_t)> none;
    Analyzer analyzer(graph, none, none, false, Arch::X86, DecompileABI::X86Cdecl);
    analyzer.is32_ = true;
    std::vector<X86StackInstructionCoordinate> result;
    analyzer.stackCoordinates_ = &result;
    analyzer.cancelled_ = cancelled;
    analyzer.detectArgsX86();
    if (cancelled && cancelled()) result.clear();
    return result;
}

DataFlowResult AnalyzeDataFlow(const ControlFlowGraph& g,
                               const std::function<std::string(uint64_t)>& nameFor,
                               const std::function<std::string(uint64_t)>& dataRefFor,
                               bool recoverCallArgs) {
    if (g.blocks.empty()) return {};
    Analyzer a(g, nameFor, dataRefFor, recoverCallArgs);
    return a.run();
}

DataFlowResult AnalyzeDataFlow(const ControlFlowGraph& g,
                               const std::function<std::string(uint64_t)>& nameFor,
                               const std::function<std::string(uint64_t)>& dataRefFor,
                               bool recoverCallArgs,
                               Arch targetArch,
                               DecompileABI targetABI,
                               const FunctionPrototype* prototype,
                               const std::function<bool()>& cancelled,
                               const std::function<std::string(uint64_t, uint16_t)>& typedDataNameFor) {
    if (g.blocks.empty() || (targetArch != Arch::X86 && targetArch != Arch::X64)) return {};
    if (targetArch == Arch::X86 && targetABI != DecompileABI::Auto && targetABI != DecompileABI::Unknown &&
        targetABI != DecompileABI::X86Cdecl && targetABI != DecompileABI::X86Stdcall) return {};
    if (targetArch == Arch::X64 && targetABI != DecompileABI::Auto && targetABI != DecompileABI::Unknown &&
        targetABI != DecompileABI::Win64 && targetABI != DecompileABI::SysV64) return {};
    Analyzer a(g, nameFor, dataRefFor, recoverCallArgs, targetArch, targetABI);
    a.prototype_ = prototype;
    a.cancelled_ = cancelled;
    a.typedDataNameFor_ = typedDataNameFor;
    return a.run();
}


std::shared_ptr<const DecompileIRFunction> detail::PrepareDataFlowTypedIR(
    const ControlFlowGraph& graph, const DecompileTarget& target,
    const DataFlowTypedControl& control, const std::function<bool()>& cancelled,
    std::shared_ptr<const DecompileIRFunction> prepared) {
    size_t operations = 0, inputBytes = 0, edges = 0;
    std::unordered_set<std::string> registerNames;
    auto addControlBytes = [&](size_t count, size_t width) {
        cancelled();
        if (count && width > (control.limits.retainedBytes-inputBytes)/count)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        inputBytes += count*width;
    };
    addControlBytes(graph.roots.size(),sizeof(uint64_t));
    addControlBytes(graph.diagnostics.size(),sizeof(CFGDiagnostic));
    addControlBytes(graph.incompleteReason.size(),1);
    for(const auto& diagnostic:graph.diagnostics) addControlBytes(diagnostic.message.size(),1);
        cancelled();
        if (graph.blocks.size() > 4096 || graph.roots.size() > 4096)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        if (graph.blocks.empty() || (target.architecture != Arch::X86 && target.architecture != Arch::X64))
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
        if ((target.architecture == Arch::X86 && target.abi != DecompileABI::Auto && target.abi != DecompileABI::Unknown && target.abi != DecompileABI::X86Cdecl && target.abi != DecompileABI::X86Stdcall) ||
            (target.architecture == Arch::X64 && target.abi != DecompileABI::Auto && target.abi != DecompileABI::Unknown && target.abi != DecompileABI::Win64 && target.abi != DecompileABI::SysV64))
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
        for (const auto& block : graph.blocks) {
            cancelled();
            if (block.insns.size() > control.limits.operations - operations)
                throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
            operations += block.insns.size();
            if (block.succ.size() > control.limits.operations - edges ||
                block.caseTargets.size() > control.limits.operations ||
                block.switchCases.size() > control.limits.operations)
                throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
            edges += block.succ.size();
            addControlBytes(block.caseTargets.size(),sizeof(uint64_t));
            addControlBytes(block.switchCases.size(),sizeof(DecompileIRSwitchCase));
            for (size_t successor : block.succ) {
                cancelled();
                if (successor >= graph.blocks.size())
                    throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
            }
            for (const auto& instruction : block.insns) {
                cancelled();
                auto add = [&](size_t bytes) {
                    if (bytes > control.limits.retainedBytes - inputBytes)
                        throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
                    inputBytes += bytes;
                };
                add(sizeof(instruction));add(instruction.mnemonic.capacity());add(instruction.operands.capacity());
                auto rememberRegister = [&](const std::string& name) {
                    if (name.empty()) return;
                    if (registerNames.size() >= 256 && !registerNames.count(name))
                        throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
                    registerNames.insert(name);
                };
                if (instruction.typedOperands.size() > 64 || instruction.registersRead.size() > 64 || instruction.registersWritten.size() > 64 || instruction.prefixes.size() > 16)
                    throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
                for (const auto& operand : instruction.typedOperands) {
                    cancelled();add(sizeof(operand));add(operand.registerName.capacity());add(operand.baseRegister.capacity());
                    add(operand.indexRegister.capacity());add(operand.segmentRegister.capacity());
                    rememberRegister(operand.registerName);rememberRegister(operand.baseRegister);
                    rememberRegister(operand.indexRegister);rememberRegister(operand.segmentRegister);
                }
                for (const auto& name : instruction.registersRead) {cancelled();add(name.capacity());rememberRegister(name);}
                for (const auto& name : instruction.registersWritten) {cancelled();add(name.capacity());rememberRegister(name);}
            }
        }
        // Bound entry-Phi/edge expansion before the existing normalizer owns
        // its tables. The small allowance covers implicit integer/flag/memory
        // locations; retained capacities are measured again on the actual IR.
        const size_t locations = registerNames.size() + 32;
        const size_t phiBytes = graph.blocks.size() * locations * sizeof(DecompileIRValue) +
            edges * locations * sizeof(DecompileIRPhiInput);
        if (phiBytes > control.limits.retainedBytes)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        if (prepared) {
            // This is an internal invocation-owned reuse contract, not a public
            // admission path for caller-authored IR. Still reject mismatched
            // owners before any resolver callbacks or producer construction.
            if (prepared->architecture != target.architecture || prepared->abi != target.abi ||
                prepared->entry != graph.funcStart || prepared->blocks.size() != graph.blocks.size() ||
                prepared->complete != graph.complete || prepared->incompleteReason != graph.incompleteReason ||
                prepared->roots != graph.roots || prepared->decodedBytes != graph.decodedBytes ||
                prepared->decodedInstructions != graph.decodedInstructions)
                throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
            for (size_t b = 0; b < graph.blocks.size(); ++b) {
                cancelled();
                const auto& source = graph.blocks[b];
                const auto& normalized = prepared->blocks[b];
                if (normalized.start != source.start || normalized.operations.size() != source.insns.size())
                    throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
                for (size_t i = 0; i < source.insns.size(); ++i) {
                    cancelled();
                    const auto& operation = normalized.operations[i];
                    if (operation.blockIndex != b || operation.instructionIndex != i ||
                        operation.machine.sourceVA != source.insns[i].address)
                        throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
                }
            }
            return prepared;
        }
        return std::make_shared<const DecompileIRFunction>(BuildNormalizedDecompilerIR(graph,target,cancelled));
}

bool detail::TryAnalyzeDataFlowTypedPrepared(const ControlFlowGraph& graph, const DecompileTarget& target,
    std::shared_ptr<const DecompileIRFunction> normalizedIR,
    DataFlowTypedResult& result, DecompileOutputStatus& status,
    const DataFlowTypedControl& control,
    const std::function<std::string(uint64_t)>& nameFor,
    const std::function<std::string(uint64_t)>& dataRefFor,
    bool recoverCallArgs, const FunctionPrototype* prototype,
    const std::function<std::string(uint64_t,uint16_t)>& typedDataNameFor) {
    try {
        size_t work = 0;
        auto cancelled = [&] {
            if (control.cancelled && control.cancelled()) throw detail::DataFlowTypedRefusal{DecompileOutputStatus::Cancelled};
            if (++work > control.limits.work) throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
            return false;
        };
        auto ir = detail::PrepareDataFlowTypedIR(graph, target, control, cancelled, std::move(normalizedIR));
        detail::DataFlowTypedBuilder builder(std::move(ir),control);
        Analyzer analyzer(graph,nameFor,dataRefFor,recoverCallArgs,target.architecture,target.abi);
        analyzer.prototype_=prototype;analyzer.cancelled_=cancelled;analyzer.typedDataNameFor_=typedDataNameFor;
        analyzer.typed_=&builder;
        DataFlowTypedResult prepared;prepared.reference=analyzer.run();cancelled();
        if (!prepared.reference.ok) throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
        prepared.model=std::make_shared<const DataFlowTypedModel>(std::move(builder.model));
        cancelled();result=std::move(prepared);status=DecompileOutputStatus::Ready;return true;
    } catch (const detail::DataFlowTypedRefusal& e) {status=e.status;}
      catch (const std::bad_alloc&) {status=DecompileOutputStatus::AllocationFailure;}
      catch (...) {status=DecompileOutputStatus::Failed;}
    return false;
}
bool TryAnalyzeDataFlowTyped(const ControlFlowGraph& graph, const DecompileTarget& target,
    DataFlowTypedResult& result, DecompileOutputStatus& status,
    const DataFlowTypedControl& control,
    const std::function<std::string(uint64_t)>& nameFor,
    const std::function<std::string(uint64_t)>& dataRefFor,
    bool recoverCallArgs, const FunctionPrototype* prototype,
    const std::function<std::string(uint64_t,uint16_t)>& typedDataNameFor) {
    return detail::TryAnalyzeDataFlowTypedPrepared(graph, target, {}, result, status, control,
        nameFor, dataRefFor, recoverCallArgs, prototype, typedDataNameFor);
}
} // namespace ds
