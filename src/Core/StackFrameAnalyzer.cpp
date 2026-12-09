#include "StackFrameAnalyzer.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <map>

namespace ds {
namespace {

std::string toLowerAscii(const std::string& s) {
    std::string out = s;
    for (char& c : out) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return out;
}

uint32_t inferAccessSize(const std::string& lowerOps, uint32_t defaultPtrSize) {
    if (lowerOps.find("xmmword") != std::string::npos) return 16;
    if (lowerOps.find("qword") != std::string::npos) return 8;
    if (lowerOps.find("dword") != std::string::npos) return 4;
    if (lowerOps.find("word") != std::string::npos) return 2;
    if (lowerOps.find("byte") != std::string::npos) return 1;
    return defaultPtrSize;
}

const char* typeForSize(uint32_t sizeBytes) {
    switch (sizeBytes) {
    case 1:  return "uint8_t";
    case 2:  return "uint16_t";
    case 4:  return "uint32_t";
    case 8:  return "uint64_t";
    case 16: return "__m128i";
    default: return "uint8_t[]";
    }
}

bool parseSignedDisplacement(
    const std::string& lowerOps,
    const std::string& baseReg,
    int64_t& dispOut) {
    const size_t bracketOpen = lowerOps.find('[');
    if (bracketOpen == std::string::npos) return false;
    const size_t bracketClose = lowerOps.find(']', bracketOpen);
    if (bracketClose == std::string::npos) return false;

    const std::string expr = lowerOps.substr(bracketOpen + 1, bracketClose - bracketOpen - 1);
    const size_t regPos = expr.find(baseReg);
    if (regPos == std::string::npos) return false;

    size_t pos = regPos + baseReg.size();
    while (pos < expr.size() && std::isspace(static_cast<unsigned char>(expr[pos]))) ++pos;
    if (pos >= expr.size()) {
        dispOut = 0;
        return true;
    }
    if (expr[pos] != '+' && expr[pos] != '-') return false;
    const int64_t sign = (expr[pos] == '-') ? -1 : 1;
    ++pos;
    while (pos < expr.size() && std::isspace(static_cast<unsigned char>(expr[pos]))) ++pos;
    if (pos >= expr.size()) return false;

    // Ignore scaled index terms like [rsp + rcx*8 + 0x20] if first token isn't numeric.
    if (!std::isdigit(static_cast<unsigned char>(expr[pos]))) {
        // Look for a trailing +/- constant
        const size_t lastPlus = expr.find_last_of("+-");
        if (lastPlus == std::string::npos || lastPlus <= regPos) return false;
        const int64_t tailSign = (expr[lastPlus] == '-') ? -1 : 1;
        size_t tPos = lastPlus + 1;
        while (tPos < expr.size() && std::isspace(static_cast<unsigned char>(expr[tPos]))) ++tPos;
        if (tPos >= expr.size() || !std::isdigit(static_cast<unsigned char>(expr[tPos]))) return false;
        char* endPtr = nullptr;
        const unsigned long long mag = std::strtoull(expr.c_str() + tPos, &endPtr, 0);
        dispOut = tailSign * static_cast<int64_t>(mag);
        return true;
    }

    char* endPtr = nullptr;
    const unsigned long long mag = std::strtoull(expr.c_str() + pos, &endPtr, 0);
    dispOut = sign * static_cast<int64_t>(mag);
    return true;
}

} // namespace

FunctionStackFrameLayout AnalyzeFunctionStackFrame(
    uint64_t functionVA,
    bool is64Bit,
    bool isWin64Abi,
    const std::vector<Instruction>& instructions) {
    FunctionStackFrameLayout layout;
    layout.functionVA = functionVA;
    layout.is64Bit = is64Bit;

    const uint32_t ptrSize = is64Bit ? 8u : 4u;
    const std::string spName = is64Bit ? "rsp" : "esp";
    const std::string bpName = is64Bit ? "rbp" : "ebp";

    // Entry return address sits at [entry_RSP + 0].
    layout.slots.push_back(StaticStackSlot{
        0,
        ptrSize,
        StackSlotRole::ReturnAddress,
        "return_address",
        is64Bit ? "void*" : "uint32_t",
        1,
        0,
        functionVA
    });

    if (is64Bit && isWin64Abi) {
        layout.hasShadowSpace = true;
        const char* shadowNames[4] = {"home_rcx", "home_rdx", "home_r8", "home_r9"};
        for (int i = 0; i < 4; ++i) {
            layout.slots.push_back(StaticStackSlot{
                static_cast<int64_t>((i + 1) * 8),
                8,
                StackSlotRole::ShadowSpace,
                shadowNames[i],
                "uint64_t",
                0,
                0,
                functionVA
            });
        }
    }

    int64_t currentSpDelta = 0; // negative as stack grows downward
    int64_t fpCanonicalOffset = 0;
    bool inPrologue = true;
    size_t prologueCountdown = 14;

    std::map<int64_t, StaticStackSlot> discoveredSlots;

    for (size_t idx = 0; idx < instructions.size(); ++idx) {
        const auto& in = instructions[idx];
        const std::string mnem = toLowerAscii(in.mnemonic);
        const std::string ops = toLowerAscii(in.operands);

        if (ops.find("__security_cookie") != std::string::npos ||
            ops.find("gs:[0x28]") != std::string::npos ||
            ops.find("fs:[0x14]") != std::string::npos) {
            layout.hasStackCanary = true;
        }

        if (inPrologue && prologueCountdown > 0) {
            --prologueCountdown;
            if (mnem == "push" && ops.find('[') == std::string::npos && !ops.empty()) {
                currentSpDelta -= static_cast<int64_t>(ptrSize);
                layout.pushedRegisterBytes += ptrSize;
                layout.savedRegisters.push_back(ops);
                StaticStackSlot saved;
                saved.frameOffset = currentSpDelta;
                saved.sizeBytes = ptrSize;
                saved.role = StackSlotRole::SavedRegister;
                saved.name = "saved_" + ops;
                saved.typeHint = typeForSize(ptrSize);
                saved.writeCount = 1;
                saved.firstAccessVA = in.address;
                discoveredSlots[saved.frameOffset] = std::move(saved);
                continue;
            }
            if (mnem == "mov" &&
                (ops.find(bpName + ", " + spName) == 0 || ops.find(bpName + "," + spName) == 0)) {
                layout.usesFramePointer = true;
                fpCanonicalOffset = currentSpDelta;
                continue;
            }
            if (mnem == "sub") {
                const std::string prefix = spName + ",";
                if (ops.find(prefix) == 0) {
                    size_t p = prefix.size();
                    while (p < ops.size() && std::isspace(static_cast<unsigned char>(ops[p]))) ++p;
                    if (p < ops.size() && std::isdigit(static_cast<unsigned char>(ops[p]))) {
                        const uint64_t alloc = std::strtoull(ops.c_str() + p, nullptr, 0);
                        if (alloc > 0 && alloc <= 0x100000ull) {
                            layout.localAllocationBytes += static_cast<uint32_t>(alloc);
                            currentSpDelta -= static_cast<int64_t>(alloc);
                            inPrologue = false;
                            continue;
                        }
                    }
                }
            }
            if (mnem.rfind("j", 0) == 0 || mnem == "call" || in.isRet || in.flow.kind == FlowKind::Return) {
                inPrologue = false;
            }
        }

        // Inspect memory operand against frame pointer or stack pointer.
        int64_t disp = 0;
        bool matched = false;
        int64_t canonicalOffset = 0;
        if (layout.usesFramePointer && parseSignedDisplacement(ops, bpName, disp)) {
            canonicalOffset = fpCanonicalOffset + disp;
            matched = true;
        } else if (parseSignedDisplacement(ops, spName, disp)) {
            canonicalOffset = currentSpDelta + disp;
            matched = true;
        }

        if (matched && canonicalOffset != 0) {
            const uint32_t accessBytes = inferAccessSize(ops, ptrSize);
            const size_t commaPos = ops.find(',');
            const size_t bracketPos = ops.find('[');
            const bool isWrite = (mnem != "lea") &&
                                 (bracketPos != std::string::npos) &&
                                 (commaPos == std::string::npos || bracketPos < commaPos);

            // Check if already a shadow space slot
            bool updatedHeaderSlot = false;
            for (auto& existing : layout.slots) {
                if (existing.frameOffset == canonicalOffset) {
                    if (isWrite) ++existing.writeCount;
                    else ++existing.readCount;
                    updatedHeaderSlot = true;
                    break;
                }
            }
            if (updatedHeaderSlot) continue;

            auto it = discoveredSlots.find(canonicalOffset);
            if (it == discoveredSlots.end()) {
                StaticStackSlot slot;
                slot.frameOffset = canonicalOffset;
                slot.sizeBytes = accessBytes;
                slot.firstAccessVA = in.address;
                if (canonicalOffset > 0) {
                    slot.role = StackSlotRole::IncomingArg;
                    char buf[32];
                    std::snprintf(buf, sizeof(buf), "arg_%llX",
                                  static_cast<unsigned long long>(canonicalOffset));
                    slot.name = buf;
                } else {
                    const bool isCanarySlot = layout.hasStackCanary &&
                                              (ops.find("rax") != std::string::npos || ops.find("rcx") != std::string::npos) &&
                                              (mnem == "xor" || idx < 12);
                    slot.role = isCanarySlot ? StackSlotRole::StackCanary : StackSlotRole::LocalVariable;
                    char buf[32];
                    if (slot.role == StackSlotRole::StackCanary) {
                        std::snprintf(buf, sizeof(buf), "stack_cookie_%llX",
                                      static_cast<unsigned long long>(-canonicalOffset));
                    } else {
                        std::snprintf(buf, sizeof(buf), "local_%llX",
                                      static_cast<unsigned long long>(-canonicalOffset));
                    }
                    slot.name = buf;
                }
                slot.typeHint = typeForSize(accessBytes);
                if (isWrite) slot.writeCount = 1;
                else slot.readCount = 1;
                discoveredSlots.emplace(canonicalOffset, std::move(slot));
            } else {
                if (accessBytes > it->second.sizeBytes) {
                    it->second.sizeBytes = accessBytes;
                    it->second.typeHint = typeForSize(accessBytes);
                }
                if (isWrite) ++it->second.writeCount;
                else ++it->second.readCount;
            }
        }
    }

    for (auto& [off, slot] : discoveredSlots) {
        layout.slots.push_back(std::move(slot));
    }

    // Sort descending by canonical offset (highest stack addresses at top, locals below).
    std::sort(layout.slots.begin(), layout.slots.end(),
              [](const StaticStackSlot& a, const StaticStackSlot& b) {
                  return a.frameOffset > b.frameOffset;
              });

    layout.totalFrameBytes = layout.pushedRegisterBytes + layout.localAllocationBytes;
    return layout;
}

FunctionStackFrameLayout AnalyzeFunctionStackFrameFromBinary(
    const BinaryFile& binary,
    IDisassembler& decoder,
    uint64_t functionVA,
    size_t maxInstructions) {
    std::vector<Instruction> insns;
    if (!binary.loaded()) {
        return AnalyzeFunctionStackFrame(functionVA, true, true, insns);
    }
    size_t avail = 0;
    const uint8_t* ptr = binary.ptrFromVA(functionVA, avail);
    if (ptr && avail > 0) {
        const size_t window = std::min<size_t>(avail, maxInstructions * 15);
        insns = decoder.disassemble(ptr, window, functionVA, maxInstructions);
        // Trim at first unambiguous return if followed by int3 padding
        for (size_t i = 0; i < insns.size(); ++i) {
            if (insns[i].isRet || insns[i].flow.kind == FlowKind::Return) {
                if (i + 1 < insns.size() &&
                    (insns[i + 1].mnemonic == "int3" || insns[i + 1].mnemonic == "nop")) {
                    insns.resize(i + 1);
                    break;
                }
            }
        }
    }
    const bool isWin = (binary.format() == BinFormat::PE32 || binary.format() == BinFormat::PE32Plus);
    return AnalyzeFunctionStackFrame(functionVA, binary.is64Bit(), isWin && binary.is64Bit(), insns);
}

} // namespace ds
