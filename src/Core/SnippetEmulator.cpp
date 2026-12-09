#include "SnippetEmulator.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>

namespace ds {

namespace {

constexpr uint64_t kSentinelReturnVA = 0x00007FFF0000ull;
constexpr uint64_t kScratchHeapBase  = 0x000020000000ull;

std::string toLowerAscii(std::string_view sv) {
    std::string out(sv);
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string trimAscii(std::string_view sv) {
    size_t b = 0;
    while (b < sv.size() && std::isspace(static_cast<unsigned char>(sv[b]))) ++b;
    size_t e = sv.size();
    while (e > b && std::isspace(static_cast<unsigned char>(sv[e - 1]))) --e;
    return std::string(sv.substr(b, e - b));
}

std::string hex64(uint64_t v) {
    char buf[24]{};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(v));
    return buf;
}

enum class CanonRegId : uint8_t {
    None = 0,
    Rip, Rsp, Rbp, Rax, Rbx, Rcx, Rdx, Rsi, Rdi, R8, R9
};

struct RegRef {
    CanonRegId id = CanonRegId::None;
    uint16_t widthBits = 64;
};

RegRef resolveReg(std::string_view raw) {
    const std::string r = toLowerAscii(trimAscii(raw));
    if (r == "rip") return { CanonRegId::Rip, 64 };
    if (r == "eip") return { CanonRegId::Rip, 32 };
    if (r == "rsp") return { CanonRegId::Rsp, 64 };
    if (r == "esp") return { CanonRegId::Rsp, 32 };
    if (r == "spl") return { CanonRegId::Rsp, 8 };
    if (r == "rbp") return { CanonRegId::Rbp, 64 };
    if (r == "ebp") return { CanonRegId::Rbp, 32 };
    if (r == "bpl") return { CanonRegId::Rbp, 8 };
    if (r == "rax") return { CanonRegId::Rax, 64 };
    if (r == "eax") return { CanonRegId::Rax, 32 };
    if (r == "ax")  return { CanonRegId::Rax, 16 };
    if (r == "al")  return { CanonRegId::Rax, 8 };
    if (r == "rbx") return { CanonRegId::Rbx, 64 };
    if (r == "ebx") return { CanonRegId::Rbx, 32 };
    if (r == "bl")  return { CanonRegId::Rbx, 8 };
    if (r == "rcx") return { CanonRegId::Rcx, 64 };
    if (r == "ecx") return { CanonRegId::Rcx, 32 };
    if (r == "cl")  return { CanonRegId::Rcx, 8 };
    if (r == "rdx") return { CanonRegId::Rdx, 64 };
    if (r == "edx") return { CanonRegId::Rdx, 32 };
    if (r == "dl")  return { CanonRegId::Rdx, 8 };
    if (r == "rsi") return { CanonRegId::Rsi, 64 };
    if (r == "esi") return { CanonRegId::Rsi, 32 };
    if (r == "sil") return { CanonRegId::Rsi, 8 };
    if (r == "rdi") return { CanonRegId::Rdi, 64 };
    if (r == "edi") return { CanonRegId::Rdi, 32 };
    if (r == "dil") return { CanonRegId::Rdi, 8 };
    if (r == "r8")  return { CanonRegId::R8,  64 };
    if (r == "r8d") return { CanonRegId::R8,  32 };
    if (r == "r8b") return { CanonRegId::R8,  8 };
    if (r == "r9")  return { CanonRegId::R9,  64 };
    if (r == "r9d") return { CanonRegId::R9,  32 };
    if (r == "r9b") return { CanonRegId::R9,  8 };
    return {};
}

uint64_t* regSlot(SnippetEmulatorRegisters& regs, CanonRegId id) {
    switch (id) {
    case CanonRegId::Rip: return &regs.rip;
    case CanonRegId::Rsp: return &regs.rsp;
    case CanonRegId::Rbp: return &regs.rbp;
    case CanonRegId::Rax: return &regs.rax;
    case CanonRegId::Rbx: return &regs.rbx;
    case CanonRegId::Rcx: return &regs.rcx;
    case CanonRegId::Rdx: return &regs.rdx;
    case CanonRegId::Rsi: return &regs.rsi;
    case CanonRegId::Rdi: return &regs.rdi;
    case CanonRegId::R8:  return &regs.r8;
    case CanonRegId::R9:  return &regs.r9;
    case CanonRegId::None: break;
    }
    return nullptr;
}

uint64_t readReg(const SnippetEmulatorRegisters& regs, RegRef ref) {
    auto copy = regs;
    uint64_t* p = regSlot(copy, ref.id);
    if (!p) return 0;
    if (ref.widthBits == 8) return *p & 0xFFull;
    if (ref.widthBits == 16) return *p & 0xFFFFull;
    if (ref.widthBits == 32) return *p & 0xFFFFFFFFull;
    return *p;
}

void writeReg(SnippetEmulatorRegisters& regs, RegRef ref, uint64_t val) {
    uint64_t* p = regSlot(regs, ref.id);
    if (!p) return;
    if (ref.widthBits == 8) {
        *p = (*p & ~0xFFull) | (val & 0xFFull);
    } else if (ref.widthBits == 16) {
        *p = (*p & ~0xFFFFull) | (val & 0xFFFFull);
    } else if (ref.widthBits == 32) {
        *p = val & 0xFFFFFFFFull; // x64 32-bit GPR write zero-extends
    } else {
        *p = val;
    }
}

class CowSandboxMemory {
public:
    explicit CowSandboxMemory(const BinaryFile& bin) : bin_(bin) {}

    uint8_t readU8(uint64_t va) const {
        const auto it = overlay_.find(va);
        if (it != overlay_.end()) return it->second;
        size_t avail = 0;
        const uint8_t* ptr = bin_.ptrFromVA(va, avail);
        if (ptr && avail >= 1) return *ptr;
        return 0;
    }

    void writeU8(uint64_t va, uint8_t v) {
        overlay_[va] = v;
    }

    uint64_t readUint(uint64_t va, size_t byteWidth) const {
        uint64_t acc = 0;
        const size_t n = std::min<size_t>(byteWidth, 8);
        for (size_t i = 0; i < n; ++i) {
            acc |= static_cast<uint64_t>(readU8(va + i)) << (i * 8);
        }
        return acc;
    }

    void writeUint(uint64_t va, size_t byteWidth, uint64_t v) {
        const size_t n = std::min<size_t>(byteWidth, 8);
        for (size_t i = 0; i < n; ++i) {
            writeU8(va + i, static_cast<uint8_t>((v >> (i * 8)) & 0xFFu));
        }
    }

    uint64_t allocCString(std::string_view s) {
        const uint64_t base = nextHeap_;
        for (size_t i = 0; i < s.size(); ++i) {
            writeU8(base + i, static_cast<uint8_t>(s[i]));
        }
        writeU8(base + s.size(), 0);
        nextHeap_ = (base + s.size() + 16ull) & ~0xFull;
        return base;
    }

    std::string readPreviewCString(uint64_t va, size_t maxChars = 40) const {
        if (va <= 0x1000ull) return {};
        std::string s;
        for (size_t i = 0; i < maxChars; ++i) {
            const uint8_t b = readU8(va + i);
            if (b == 0) return s;
            if (b >= 0x20u && b <= 0x7Eu) {
                s.push_back(static_cast<char>(b));
            } else {
                return {};
            }
        }
        return s.size() >= 2 ? (s + "...") : std::string{};
    }

private:
    const BinaryFile& bin_;
    std::unordered_map<uint64_t, uint8_t> overlay_;
    uint64_t nextHeap_ = kScratchHeapBase;
};

uint64_t widthMask(uint16_t bits) {
    if (bits == 8) return 0xFFull;
    if (bits == 16) return 0xFFFFull;
    if (bits == 32) return 0xFFFFFFFFull;
    return ~0ull;
}

uint64_t signBitFor(uint16_t bits) {
    if (bits == 8) return 0x80ull;
    if (bits == 16) return 0x8000ull;
    if (bits == 32) return 0x80000000ull;
    return 0x8000000000000000ull;
}

uint64_t updateSubFlags(uint64_t a, uint64_t b, uint16_t bits, SnippetEmulatorRegisters& regs) {
    const uint64_t mask = widthMask(bits);
    const uint64_t sbit = signBitFor(bits);
    const uint64_t ua = a & mask;
    const uint64_t ub = b & mask;
    const uint64_t res = (ua - ub) & mask;
    regs.zf = (res == 0);
    regs.cf = (ua < ub);
    regs.sf = (res & sbit) != 0;
    const bool sa = (ua & sbit) != 0;
    const bool sb = (ub & sbit) != 0;
    regs.of = (sa != sb) && (regs.sf != sa);
    return res;
}

void updateLogicFlags(uint64_t val, uint16_t bits, SnippetEmulatorRegisters& regs) {
    const uint64_t mask = widthMask(bits);
    const uint64_t v = val & mask;
    regs.zf = (v == 0);
    regs.sf = (v & signBitFor(bits)) != 0;
    regs.cf = false;
    regs.of = false;
}

bool evalCond(std::string_view cc, const SnippetEmulatorRegisters& regs) {
    const std::string c = toLowerAscii(cc);
    if (c == "e" || c == "z") return regs.zf;
    if (c == "ne" || c == "nz") return !regs.zf;
    if (c == "b" || c == "c" || c == "nae") return regs.cf;
    if (c == "ae" || c == "nb" || c == "nc") return !regs.cf;
    if (c == "be" || c == "na") return regs.cf || regs.zf;
    if (c == "a" || c == "nbe") return !regs.cf && !regs.zf;
    if (c == "s") return regs.sf;
    if (c == "ns") return !regs.sf;
    if (c == "l" || c == "nge") return regs.sf != regs.of;
    if (c == "ge" || c == "nl") return regs.sf == regs.of;
    if (c == "le" || c == "ng") return regs.zf || (regs.sf != regs.of);
    if (c == "g" || c == "nle") return !regs.zf && (regs.sf == regs.of);
    if (c == "o") return regs.of;
    if (c == "no") return !regs.of;
    return !regs.zf;
}

uint64_t evalTypedMemoryAddress(const TypedOperand& op,
                                const SnippetEmulatorRegisters& regs,
                                uint64_t nextRip) {
    uint64_t addr = 0;
    if (op.pcRelative || toLowerAscii(op.baseRegister) == "rip" || toLowerAscii(op.baseRegister) == "eip") {
        addr = nextRip;
    } else if (!op.baseRegister.empty()) {
        addr = readReg(regs, resolveReg(op.baseRegister));
    }
    if (!op.indexRegister.empty()) {
        const uint64_t idx = readReg(regs, resolveReg(op.indexRegister));
        const int32_t sc = op.scale > 0 ? op.scale : 1;
        addr += idx * static_cast<uint64_t>(sc);
    }
    if (op.displacementValid || op.displacement != 0) {
        addr = static_cast<uint64_t>(static_cast<int64_t>(addr) + op.displacement);
    }
    return addr;
}

uint64_t readTypedOperand(const TypedOperand& op,
                          const SnippetEmulatorRegisters& regs,
                          const CowSandboxMemory& mem,
                          uint64_t nextRip,
                          uint16_t fallbackBits,
                          uint16_t* widthOut = nullptr) {
    const uint16_t bits = op.widthBits ? op.widthBits : fallbackBits;
    if (widthOut) *widthOut = bits;
    switch (op.kind) {
    case OperandKind::Register: {
        const RegRef r = resolveReg(op.registerName);
        if (widthOut && r.id != CanonRegId::None) *widthOut = r.widthBits;
        return readReg(regs, r);
    }
    case OperandKind::Immediate:
        return op.immediate & widthMask(bits);
    case OperandKind::Memory: {
        const uint64_t ea = evalTypedMemoryAddress(op, regs, nextRip);
        const size_t bw = std::clamp<size_t>(bits / 8u, 1u, 8u);
        return mem.readUint(ea, bw);
    }
    default:
        return 0;
    }
}

void writeTypedOperand(const TypedOperand& op,
                       uint64_t val,
                       SnippetEmulatorRegisters& regs,
                       CowSandboxMemory& mem,
                       uint64_t nextRip,
                       uint16_t fallbackBits) {
    const uint16_t bits = op.widthBits ? op.widthBits : fallbackBits;
    if (op.kind == OperandKind::Register) {
        writeReg(regs, resolveReg(op.registerName), val);
    } else if (op.kind == OperandKind::Memory) {
        const uint64_t ea = evalTypedMemoryAddress(op, regs, nextRip);
        const size_t bw = std::clamp<size_t>(bits / 8u, 1u, 8u);
        mem.writeUint(ea, bw, val);
    }
}

std::string formatFlagsSummary(const SnippetEmulatorRegisters& r) {
    char buf[48]{};
    std::snprintf(buf, sizeof(buf), "ZF=%d CF=%d SF=%d OF=%d",
                  r.zf ? 1 : 0, r.cf ? 1 : 0, r.sf ? 1 : 0, r.of ? 1 : 0);
    return buf;
}

std::string diffRegisters(const SnippetEmulatorRegisters& before,
                          const SnippetEmulatorRegisters& after) {
    struct Entry { const char* name; uint64_t b; uint64_t a; };
    const Entry entries[] = {
        { "RAX", before.rax, after.rax },
        { "RBX", before.rbx, after.rbx },
        { "RCX", before.rcx, after.rcx },
        { "RDX", before.rdx, after.rdx },
        { "RSI", before.rsi, after.rsi },
        { "RDI", before.rdi, after.rdi },
        { "R8",  before.r8,  after.r8  },
        { "R9",  before.r9,  after.r9  },
        { "RSP", before.rsp, after.rsp },
        { "RBP", before.rbp, after.rbp },
    };
    std::string out;
    for (const auto& e : entries) {
        if (e.b != e.a) {
            if (!out.empty()) out += ", ";
            out += std::string(e.name) + "=" + hex64(e.a);
        }
    }
    return out;
}

bool parseIntLiteral(std::string_view tok, int64_t& out) {
    std::string s = trimAscii(tok);
    if (s.empty()) return false;
    bool neg = false;
    if (s[0] == '-') { neg = true; s.erase(s.begin()); }
    else if (s[0] == '+') { s.erase(s.begin()); }
    if (s.empty()) return false;
    int base = 10;
    if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s = s.substr(2);
    } else if (s.back() == 'h' || s.back() == 'H') {
        base = 16;
        s.pop_back();
    }
    if (s.empty()) return false;
    uint64_t acc = 0;
    for (char ch : s) {
        int d = -1;
        if (ch >= '0' && ch <= '9') d = ch - '0';
        else if (base == 16 && ch >= 'a' && ch <= 'f') d = 10 + (ch - 'a');
        else if (base == 16 && ch >= 'A' && ch <= 'F') d = 10 + (ch - 'A');
        else return false;
        acc = acc * static_cast<uint64_t>(base) + static_cast<uint64_t>(d);
    }
    out = neg ? -static_cast<int64_t>(acc) : static_cast<int64_t>(acc);
    return true;
}

std::vector<TypedOperand> parseTextOperandsFallback(std::string_view text, uint16_t ptrBits) {
    std::vector<TypedOperand> out;
    if (text.empty()) return out;
    size_t start = 0;
    int bracketDepth = 0;
    for (size_t i = 0; i <= text.size(); ++i) {
        if (i < text.size()) {
            if (text[i] == '[') ++bracketDepth;
            else if (text[i] == ']' && bracketDepth > 0) --bracketDepth;
        }
        if (i == text.size() || (text[i] == ',' && bracketDepth == 0)) {
            std::string part = trimAscii(text.substr(start, i - start));
            start = i + 1;
            if (part.empty()) continue;

            TypedOperand op{};
            std::string low = toLowerAscii(part);
            uint16_t memWidth = ptrBits;
            if (low.rfind("byte ptr ", 0) == 0) { memWidth = 8; part = trimAscii(part.substr(9)); low = toLowerAscii(part); }
            else if (low.rfind("word ptr ", 0) == 0) { memWidth = 16; part = trimAscii(part.substr(9)); low = toLowerAscii(part); }
            else if (low.rfind("dword ptr ", 0) == 0) { memWidth = 32; part = trimAscii(part.substr(10)); low = toLowerAscii(part); }
            else if (low.rfind("qword ptr ", 0) == 0) { memWidth = 64; part = trimAscii(part.substr(10)); low = toLowerAscii(part); }

            const size_t lb = part.find('[');
            const size_t rb = part.rfind(']');
            if (lb != std::string::npos && rb != std::string::npos && rb > lb) {
                op.kind = OperandKind::Memory;
                op.widthBits = memWidth;
                std::string inner = trimAscii(part.substr(lb + 1, rb - lb - 1));
                int64_t disp = 0;
                bool hasDisp = false;
                // Tokenize + / - terms
                size_t pos = 0;
                int sign = 1;
                while (pos < inner.size()) {
                    while (pos < inner.size() && std::isspace(static_cast<unsigned char>(inner[pos]))) ++pos;
                    if (pos >= inner.size()) break;
                    if (inner[pos] == '+') { sign = 1; ++pos; continue; }
                    if (inner[pos] == '-') { sign = -1; ++pos; continue; }
                    size_t next = pos;
                    while (next < inner.size() && inner[next] != '+' && inner[next] != '-') ++next;
                    std::string tok = trimAscii(inner.substr(pos, next - pos));
                    pos = next;
                    if (tok.empty()) continue;
                    int64_t immVal = 0;
                    if (parseIntLiteral(tok, immVal)) {
                        disp += sign * immVal;
                        hasDisp = true;
                    } else {
                        const size_t star = tok.find('*');
                        if (star != std::string::npos) {
                            op.indexRegister = trimAscii(tok.substr(0, star));
                            int64_t sc = 1;
                            if (parseIntLiteral(tok.substr(star + 1), sc)) op.scale = static_cast<int32_t>(sc);
                        } else if (op.baseRegister.empty()) {
                            op.baseRegister = tok;
                            const std::string bl = toLowerAscii(tok);
                            if (bl == "rip" || bl == "eip") op.pcRelative = true;
                        } else {
                            op.indexRegister = tok;
                            op.scale = 1;
                        }
                    }
                    sign = 1;
                }
                op.displacement = disp;
                op.displacementValid = hasDisp;
                out.push_back(std::move(op));
                continue;
            }

            const RegRef reg = resolveReg(part);
            if (reg.id != CanonRegId::None) {
                op.kind = OperandKind::Register;
                op.registerName = part;
                op.widthBits = reg.widthBits;
                out.push_back(std::move(op));
                continue;
            }

            int64_t immVal = 0;
            if (parseIntLiteral(part, immVal)) {
                op.kind = OperandKind::Immediate;
                op.immediate = static_cast<uint64_t>(immVal);
                op.widthBits = ptrBits;
                out.push_back(std::move(op));
                continue;
            }

            out.push_back(std::move(op));
        }
    }
    return out;
}

} // namespace

SnippetEmulatorResult EmulateBinarySnippet(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const SnippetEmulatorRequest& request) {

    SnippetEmulatorResult result;
    result.startVA = request.startVA;
    result.finalVA = request.startVA;
    if (!binary.loaded() || !decoder || !decoder->ready()) {
        return result;
    }

    const size_t ptrBytes = binary.is64Bit() ? 8u : 4u;
    const uint16_t ptrBits = static_cast<uint16_t>(ptrBytes * 8u);
    const uint32_t budget = std::clamp<uint32_t>(request.maxSteps ? request.maxSteps : 128u, 1u, 512u);

    CowSandboxMemory mem(binary);
    SnippetEmulatorRegisters regs = request.useCustomInitialRegisters
        ? request.initialRegisters
        : SnippetEmulatorRegisters{};
    regs.rip = request.startVA;

    // Seed sentinel return address at entry RSP
    mem.writeUint(regs.rsp, ptrBytes, kSentinelReturnVA);

    for (const auto& seed : request.stringSeeds) {
        if (seed.value.empty()) continue;
        const RegRef ref = resolveReg(seed.registerName);
        if (ref.id == CanonRegId::None) continue;
        const uint64_t strVa = mem.allocCString(seed.value);
        writeReg(regs, { ref.id, ptrBits }, strVa);
        result.allocatedStrings.emplace_back(seed.registerName, strVa);
    }

    // Build quick IAT import lookup table
    std::unordered_map<uint64_t, std::string> importByVa;
    for (const auto& imp : binary.imports()) {
        if (imp.iatVA != 0) {
            importByVa[imp.iatVA] = imp.dll + "!" + imp.name;
        }
    }

    result.ok = true;
    result.initialRegisters = regs;
    result.stopReason = SnippetStopReason::StepBudgetReached;

    for (uint32_t step = 1; step <= budget; ++step) {
        const uint64_t curVa = regs.rip;
        if (curVa == kSentinelReturnVA) {
            result.stopReason = SnippetStopReason::Returned;
            break;
        }
        if (request.hasStopVA && step > 1 && curVa == request.stopVA) {
            result.stopReason = SnippetStopReason::ReachedStopVA;
            break;
        }

        size_t avail = 0;
        const uint8_t* codePtr = binary.ptrFromVA(curVa, avail);
        if (!codePtr || avail == 0) {
            result.stopReason = SnippetStopReason::UnmappedOrDecodeError;
            break;
        }

        // Materialize up to 15 bytes from CowSandboxMemory in case self-writes occurred
        uint8_t window[16]{};
        const size_t winLen = std::min<size_t>(15u, avail);
        for (size_t i = 0; i < winLen; ++i) window[i] = mem.readU8(curVa + i);

        Instruction insn;
        if (!decoder->decodeOne(window, winLen, curVa, insn) || insn.length == 0) {
            result.stopReason = SnippetStopReason::UnmappedOrDecodeError;
            break;
        }

        const uint64_t nextRip = curVa + insn.length;
        const SnippetEmulatorRegisters before = regs;
        const std::string mnem = toLowerAscii(insn.mnemonic);
        std::vector<TypedOperand> parsedFallbackOps;
        if (insn.typedOperands.empty() && !insn.operands.empty()) {
            parsedFallbackOps = parseTextOperandsFallback(insn.operands, ptrBits);
        }
        const auto& ops = insn.typedOperands.empty() ? parsedFallbackOps : insn.typedOperands;
        std::string note;

        if (mnem == "nop") {
            regs.rip = nextRip;
        } else if (mnem == "int3" || mnem == "ud2") {
            result.trace.push_back({
                step, curVa, InstructionText(insn), {}, formatFlagsSummary(regs), "Trap"
            });
            result.stopReason = SnippetStopReason::Trap;
            break;
        } else if (mnem == "push" && !ops.empty()) {
            const uint64_t v = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits);
            regs.rsp -= ptrBytes;
            mem.writeUint(regs.rsp, ptrBytes, v);
            regs.rip = nextRip;
        } else if (mnem == "pop" && !ops.empty()) {
            const uint64_t v = mem.readUint(regs.rsp, ptrBytes);
            regs.rsp += ptrBytes;
            writeTypedOperand(ops[0], v, regs, mem, nextRip, ptrBits);
            regs.rip = nextRip;
        } else if (mnem == "leave") {
            regs.rsp = regs.rbp;
            regs.rbp = mem.readUint(regs.rsp, ptrBytes);
            regs.rsp += ptrBytes;
            regs.rip = nextRip;
        } else if (InstructionIsReturn(insn) || mnem == "ret") {
            const uint64_t retVa = mem.readUint(regs.rsp, ptrBytes);
            const uint64_t extraPop = (!ops.empty() && ops[0].kind == OperandKind::Immediate)
                ? ops[0].immediate
                : 0ull;
            regs.rsp += ptrBytes + extraPop;
            regs.rip = retVa;
            note = (retVa == kSentinelReturnVA) ? "return to caller" : ("ret -> " + hex64(retVa));
        } else if (mnem == "lea" && ops.size() >= 2 && ops[1].kind == OperandKind::Memory) {
            const uint64_t ea = evalTypedMemoryAddress(ops[1], regs, nextRip);
            writeTypedOperand(ops[0], ea, regs, mem, nextRip, ptrBits);
            const std::string preview = mem.readPreviewCString(ea);
            if (!preview.empty()) note = "-> \"" + preview + "\"";
            regs.rip = nextRip;
        } else if ((mnem == "mov" || mnem == "movzx" || mnem == "movsx" || mnem == "movsxd") && ops.size() >= 2) {
            uint16_t srcBits = ptrBits;
            uint64_t v = readTypedOperand(ops[1], regs, mem, nextRip, ptrBits, &srcBits);
            if ((mnem == "movsx" || mnem == "movsxd") && (v & signBitFor(srcBits)) != 0) {
                if (srcBits == 8) v = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(v & 0xFFu)));
                else if (srcBits == 16) v = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int16_t>(v & 0xFFFFu)));
                else if (srcBits == 32) v = static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(v & 0xFFFFFFFFu)));
            }
            writeTypedOperand(ops[0], v, regs, mem, nextRip, ptrBits);
            regs.rip = nextRip;
        } else if ((mnem == "add" || mnem == "sub" || mnem == "xor" || mnem == "and" || mnem == "or" || mnem == "imul") &&
                   ops.size() >= 2) {
            uint16_t dstBits = ptrBits;
            const uint64_t lhs = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits, &dstBits);
            const uint64_t rhs = readTypedOperand(ops[1], regs, mem, nextRip, dstBits);
            uint64_t outVal = lhs;
            if (mnem == "add") {
                outVal = (lhs + rhs) & widthMask(dstBits);
                updateLogicFlags(outVal, dstBits, regs);
            } else if (mnem == "sub") {
                outVal = updateSubFlags(lhs, rhs, dstBits, regs);
            } else if (mnem == "xor") {
                outVal = (lhs ^ rhs) & widthMask(dstBits);
                updateLogicFlags(outVal, dstBits, regs);
            } else if (mnem == "and") {
                outVal = (lhs & rhs) & widthMask(dstBits);
                updateLogicFlags(outVal, dstBits, regs);
            } else if (mnem == "or") {
                outVal = (lhs | rhs) & widthMask(dstBits);
                updateLogicFlags(outVal, dstBits, regs);
            } else if (mnem == "imul") {
                outVal = static_cast<uint64_t>(static_cast<int64_t>(lhs) * static_cast<int64_t>(rhs)) & widthMask(dstBits);
                updateLogicFlags(outVal, dstBits, regs);
            }
            writeTypedOperand(ops[0], outVal, regs, mem, nextRip, dstBits);
            regs.rip = nextRip;
        } else if ((mnem == "inc" || mnem == "dec" || mnem == "neg" || mnem == "not") && !ops.empty()) {
            uint16_t bits = ptrBits;
            const uint64_t cur = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits, &bits);
            uint64_t outVal = cur;
            if (mnem == "inc") outVal = (cur + 1ull) & widthMask(bits);
            else if (mnem == "dec") outVal = (cur - 1ull) & widthMask(bits);
            else if (mnem == "neg") outVal = (~cur + 1ull) & widthMask(bits);
            else if (mnem == "not") outVal = (~cur) & widthMask(bits);
            updateLogicFlags(outVal, bits, regs);
            writeTypedOperand(ops[0], outVal, regs, mem, nextRip, bits);
            regs.rip = nextRip;
        } else if (mnem == "cmp" && ops.size() >= 2) {
            uint16_t bits = ptrBits;
            const uint64_t lhs = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits, &bits);
            const uint64_t rhs = readTypedOperand(ops[1], regs, mem, nextRip, bits);
            (void)updateSubFlags(lhs, rhs, bits, regs);
            regs.rip = nextRip;
        } else if (mnem == "test" && ops.size() >= 2) {
            uint16_t bits = ptrBits;
            const uint64_t lhs = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits, &bits);
            const uint64_t rhs = readTypedOperand(ops[1], regs, mem, nextRip, bits);
            updateLogicFlags(lhs & rhs, bits, regs);
            regs.rip = nextRip;
        } else if (mnem.rfind("set", 0) == 0 && mnem.size() >= 4 && !ops.empty()) {
            const uint64_t b = evalCond(std::string_view(mnem).substr(3), regs) ? 1ull : 0ull;
            writeTypedOperand(ops[0], b, regs, mem, nextRip, 8);
            regs.rip = nextRip;
        } else if (mnem.rfind("cmov", 0) == 0 && mnem.size() >= 5 && ops.size() >= 2) {
            if (evalCond(std::string_view(mnem).substr(4), regs)) {
                const uint64_t v = readTypedOperand(ops[1], regs, mem, nextRip, ptrBits);
                writeTypedOperand(ops[0], v, regs, mem, nextRip, ptrBits);
            }
            regs.rip = nextRip;
        } else if (mnem == "jmp" || insn.flow.kind == FlowKind::UnconditionalBranch) {
            uint64_t target = 0;
            if (TryGetDirectTarget(insn, target)) {
                regs.rip = target;
            } else if (!ops.empty()) {
                regs.rip = readTypedOperand(ops[0], regs, mem, nextRip, ptrBits);
            } else {
                regs.rip = nextRip;
            }
        } else if (insn.flow.kind == FlowKind::ConditionalBranch || (mnem.size() >= 2 && mnem[0] == 'j')) {
            const bool taken = evalCond(std::string_view(mnem).substr(1), regs);
            uint64_t target = nextRip;
            if (taken && TryGetDirectTarget(insn, target)) {
                regs.rip = target;
                note = "branch taken -> " + hex64(target);
            } else {
                regs.rip = nextRip;
                note = "branch not taken";
            }
        } else if (InstructionIsCall(insn) || mnem == "call") {
            uint64_t target = 0;
            bool hasDirect = TryGetDirectTarget(insn, target);
            uint64_t iatSlot = 0;
            if (!hasDirect && !ops.empty() && ops[0].kind == OperandKind::Memory) {
                iatSlot = evalTypedMemoryAddress(ops[0], regs, nextRip);
            }
            const auto impIt = importByVa.find(hasDirect ? target : iatSlot);
            size_t calleeAvail = 0;
            const bool internalCode =
                hasDirect && impIt == importByVa.end() && binary.ptrFromVA(target, calleeAvail) && calleeAvail > 0;

            if (request.followInternalCalls && internalCode) {
                regs.rsp -= ptrBytes;
                mem.writeUint(regs.rsp, ptrBytes, nextRip);
                regs.rip = target;
                note = "call " + hex64(target);
            } else {
                const std::string sym = (impIt != importByVa.end())
                    ? impIt->second
                    : (hasDirect ? hex64(target) : insn.operands);
                std::string argsPreview;
                const std::string s1 = mem.readPreviewCString(regs.rcx);
                const std::string s2 = mem.readPreviewCString(regs.rdx);
                argsPreview = "RCX=" + (s1.empty() ? hex64(regs.rcx) : ("\"" + s1 + "\"")) +
                              ", RDX=" + (s2.empty() ? hex64(regs.rdx) : ("\"" + s2 + "\""));

                uint64_t retVal = request.defaultExternalStubReturn;
                if (sym.find("IsDebuggerPresent") != std::string::npos) {
                    retVal = 0;
                } else if (sym.find("GetLocalTime") != std::string::npos && regs.rcx > 0x1000ull) {
                    mem.writeUint(regs.rcx, 2, 2026);
                    mem.writeUint(regs.rcx + 2, 2, 12);
                    mem.writeUint(regs.rcx + 6, 2, 8);
                    retVal = 1;
                }
                regs.rax = retVal;
                result.stubbedCalls.push_back({
                    step, curVa, hasDirect ? target : iatSlot, sym, argsPreview, retVal
                });
                note = "stubbed " + sym + " -> RAX=" + hex64(retVal);
                regs.rip = nextRip;
            }
        } else {
            regs.rip = nextRip;
        }

        result.trace.push_back({
            step,
            curVa,
            InstructionText(insn),
            diffRegisters(before, regs),
            formatFlagsSummary(regs),
            note
        });

        if (regs.rip == kSentinelReturnVA) {
            result.stopReason = SnippetStopReason::Returned;
            break;
        }
        if (request.hasStopVA && regs.rip == request.stopVA) {
            result.stopReason = SnippetStopReason::ReachedStopVA;
            break;
        }
    }

    result.stepsExecuted = static_cast<uint32_t>(result.trace.size());
    result.finalRegisters = regs;
    result.finalVA = regs.rip;
    return result;
}

} // namespace ds
