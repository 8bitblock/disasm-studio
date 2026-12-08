#include "AntiDebug.h"
#include "BinaryFile.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <limits>

namespace ds {

namespace {
constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusInvalidHandle = 0xC0000008u;
constexpr uint32_t kStatusPortNotSet = 0xC0000353u;

uint64_t saturatingAdd(uint64_t a, uint64_t b) {
    if (b > std::numeric_limits<uint64_t>::max() - a)
        return std::numeric_limits<uint64_t>::max();
    return a + b;
}

} // namespace

bool AntiDebugPolicy::enabled() const {
    return normalizePeb || hideBeingDebugged || normalizeProcessHeap ||
           hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || hardwareEntryBreakpoint || preserveCodeIntegrity ||
           byteCleanNtdllDrHooks || interceptDirectSyscalls ||
           !pinnedDirectSyscallRvas.empty() || !virtualPatchRules.empty() ||
           syntheticClock || rdtsc != RdtscInterception::Off;
}

AntiDebugPolicy RecommendedAntiDebugPolicy() {
    AntiDebugPolicy p;
    p.normalizePeb = true;
    p.hideBeingDebugged = true;
    p.normalizeProcessHeap = true;
    p.hideProcessDebugQueries = true;
    p.hideKernelDebuggerQuery = true;
    p.acceptThreadHideRequests = true;
    p.neutralizeInvalidHandleClose = true;
    p.maskDebugRegisters = true;
    p.hardwareEntryBreakpoint = true;
    p.preserveCodeIntegrity = true;
    p.byteCleanNtdllDrHooks = true;
    p.interceptDirectSyscalls = true;
    p.rdtsc = RdtscInterception::Off;
    return p;
}

AntiDebugPolicy ApiHookAntiDebugPolicy() {
    AntiDebugPolicy p;
    p.normalizePeb = true;
    p.hideBeingDebugged = true;
    p.normalizeProcessHeap = true;
    p.hideProcessDebugQueries = true;
    p.hideKernelDebuggerQuery = true;
    p.acceptThreadHideRequests = true;
    p.neutralizeInvalidHandleClose = true;
    p.maskDebugRegisters = true;
    p.hardwareEntryBreakpoint = true;
    p.preserveCodeIntegrity = false;
    p.byteCleanNtdllDrHooks = false;
    p.interceptDirectSyscalls = false;
    p.syntheticClock = true;
    p.rdtsc = RdtscInterception::Off;
    return p;
}

bool AntiDebugPolicy::requiresNtdllHooks() const {
    if (preserveCodeIntegrity) return false;
    return hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || syntheticClock;
}

bool AntiDebugPolicy::mediatesCalls() const {
    return hideProcessDebugQueries || hideKernelDebuggerQuery ||
           acceptThreadHideRequests || neutralizeInvalidHandleClose ||
           maskDebugRegisters || syntheticClock;
}

bool AntiDebugPolicy::usesDirectSyscallMediation() const {
    return byteCleanNtdllDrHooks || interceptDirectSyscalls ||
           !pinnedDirectSyscallRvas.empty() || !virtualPatchRules.empty();
}

bool EvaluateX86Jcc(uint8_t cc0to15, uint32_t eflags) noexcept {
    const bool cf = (eflags & (1u << 0)) != 0;
    const bool pf = (eflags & (1u << 2)) != 0;
    const bool zf = (eflags & (1u << 6)) != 0;
    const bool sf = (eflags & (1u << 7)) != 0;
    const bool of = (eflags & (1u << 11)) != 0;
    switch (cc0to15 & 0x0Fu) {
    case 0x0u: return of;
    case 0x1u: return !of;
    case 0x2u: return cf;
    case 0x3u: return !cf;
    case 0x4u: return zf;
    case 0x5u: return !zf;
    case 0x6u: return cf || zf;
    case 0x7u: return !cf && !zf;
    case 0x8u: return sf;
    case 0x9u: return !sf;
    case 0xAu: return pf;
    case 0xBu: return !pf;
    case 0xCu: return sf != of;
    case 0xDu: return sf == of;
    case 0xEu: return zf || (sf != of);
    case 0xFu: return !zf && (sf == of);
    default:   return false;
    }
}

namespace {

size_t leadingCanonicalNopLength(std::span<const uint8_t> s) noexcept {
    if (s.empty()) return 0;
    if (s[0] == 0x90u) return 1;
    if (s.size() >= 2 && s[0] == 0x66u && s[1] == 0x90u) return 2;
    if (s.size() >= 3 && s[0] == 0x0Fu && s[1] == 0x1Fu) {
        const uint8_t modrm = s[2];
        const uint8_t mod = (modrm >> 6) & 3u;
        const uint8_t rm = modrm & 7u;
        if (mod == 0 && rm == 0) return 3;                               // 0F 1F 00
        if (mod == 1 && rm != 4 && s.size() >= 4) return 4;              // 0F 1F 40 d8
        if (mod == 1 && rm == 4 && s.size() >= 5) return 5;              // 0F 1F 44 sib d8
        if (mod == 2 && rm != 4 && s.size() >= 7) return 7;              // 0F 1F 80 d32
        if (mod == 2 && rm == 4 && s.size() >= 8) return 8;              // 0F 1F 84 sib d32
    }
    if (s.size() >= 4 && s[0] == 0x66u && s[1] == 0x0Fu && s[2] == 0x1Fu) {
        const uint8_t modrm = s[3];
        const uint8_t mod = (modrm >> 6) & 3u;
        const uint8_t rm = modrm & 7u;
        if (mod == 1 && rm == 4 && s.size() >= 6) return 6;              // 66 0F 1F 44 sib d8
        if (mod == 2 && rm == 4 && s.size() >= 9) return 9;              // 66 0F 1F 84 sib d32
    }
    return 0;
}

bool allCanonicalNops(std::span<const uint8_t> s) noexcept {
    size_t pos = 0;
    while (pos < s.size()) {
        const size_t n = leadingCanonicalNopLength(s.subspan(pos));
        if (n == 0) return false;
        pos += n;
    }
    return true;
}

std::string formatBytesBrief(std::span<const uint8_t> s) {
    std::string out;
    const size_t lim = (std::min)(s.size(), size_t{12});
    for (size_t i = 0; i < lim; ++i) {
        if (i) out.push_back(' ');
        char buf[4]{};
        std::snprintf(buf, sizeof(buf), "%02X", static_cast<unsigned>(s[i]));
        out += buf;
    }
    if (s.size() > lim) out += " ...";
    return out;
}

} // namespace

bool CompileVirtualPatchRule(uint32_t rva,
                             std::span<const uint8_t> origBytes,
                             std::span<const uint8_t> patchedBytes,
                             bool is64,
                             VirtualPatchRule& out,
                             std::string* reasonOut) {
    out = {};
    auto fail = [&](std::string msg) {
        if (reasonOut) *reasonOut = std::move(msg);
        return false;
    };
    if (rva == 0)
        return fail("Virtual patch RVA must be non-zero.");
    if (origBytes.empty() || origBytes.size() != patchedBytes.size())
        return fail("Virtual patch original and patched byte spans must be non-empty and equal length.");
    if (origBytes.size() > static_cast<size_t>(std::numeric_limits<uint32_t>::max() - rva))
        return fail("Virtual patch RVA + span length overflows 32-bit RVA range.");
    if (std::equal(origBytes.begin(), origBytes.end(), patchedBytes.begin()))
        return fail("Virtual patch span contains no byte changes.");

    const uint32_t spanEndRva = rva + static_cast<uint32_t>(origBytes.size());

    auto readU16Le = [](const uint8_t* p) noexcept -> uint16_t {
        return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
    };
    auto readU32Le = [](const uint8_t* p) noexcept -> uint32_t {
        return static_cast<uint32_t>(p[0]) |
               (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) |
               (static_cast<uint32_t>(p[3]) << 24);
    };
    auto readU64Le = [&](const uint8_t* p) noexcept -> uint64_t {
        return static_cast<uint64_t>(readU32Le(p)) |
               (static_cast<uint64_t>(readU32Le(p + 4)) << 32);
    };
    auto computeRelTarget = [&](uint32_t insnRva, size_t insnLen, int64_t rel, uint32_t& dstOut) -> bool {
        const int64_t dst = static_cast<int64_t>(insnRva) + static_cast<int64_t>(insnLen) + rel;
        if (dst <= 0 || dst > static_cast<int64_t>(std::numeric_limits<uint32_t>::max()))
            return false;
        dstOut = static_cast<uint32_t>(dst);
        return true;
    };

    out.rva = rva;
    out.origBytes.assign(origBytes.begin(), origBytes.end());

    size_t pos = 0;
    auto skipNops = [&]() {
        while (pos < patchedBytes.size()) {
            const size_t n = leadingCanonicalNopLength(patchedBytes.subspan(pos));
            if (n == 0) break;
            pos += n;
        }
    };

    skipNops();
    // Case A: All canonical NOPs -> advance RIP past the original instruction span.
    if (pos == patchedBytes.size()) {
        out.kind = VirtualPatchKind::RedirectRip;
        out.targetRva = spanEndRva;
        return true;
    }

    // Optional state-modifying prefix instructions (CLC/STC and at most one GPR write / SETcc).
    bool hasGprWrite = false;
    while (pos < patchedBytes.size()) {
        skipNops();
        if (pos >= patchedBytes.size()) break;
        const std::span<const uint8_t> cur = patchedBytes.subspan(pos);

        if (cur[0] == 0xF8u || cur[0] == 0xF9u) {
            out.writeCarryFlag = true;
            out.carryFlagValue = (cur[0] == 0xF9u);
            pos += 1;
            continue;
        }
        if (hasGprWrite) break;

        size_t p = 0;
        bool hasRex = false;
        bool rexW = false, rexR = false, rexB = false;
        if (is64 && (cur[0] & 0xF0u) == 0x40u) {
            hasRex = true;
            rexW = (cur[0] & 0x08u) != 0;
            rexR = (cur[0] & 0x04u) != 0;
            rexB = (cur[0] & 0x01u) != 0;
            p = 1;
            if (p >= cur.size()) break;
        }

        const uint8_t op = cur[p];
        auto acceptReg = [&](uint8_t r) noexcept -> bool {
            if (r == 4u) return false; // Never clobber RSP via GPR write
            if (!is64 && r >= 8u) return false;
            return r < 16u;
        };

        // xor/sub r32/r64, r32/r64 (same reg, mod==3) -> zero register
        if ((op == 0x31u || op == 0x33u || op == 0x29u || op == 0x2Bu) && p + 2 <= cur.size()) {
            const uint8_t modrm = cur[p + 1];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t reg = static_cast<uint8_t>(((modrm >> 3) & 7u) | (rexR ? 8u : 0u));
            const uint8_t rm  = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && reg == rm && acceptReg(reg)) {
                out.writeRax = true;
                out.regIndex = reg;
                out.regWidth = 8;
                out.immValue = 0;
                hasGprWrite = true;
                pos += p + 2;
                continue;
            }
        }
        // xor/sub r8, r8 (same reg, mod==3, low byte)
        if ((op == 0x30u || op == 0x32u || op == 0x28u || op == 0x2Au) && p + 2 <= cur.size()) {
            const uint8_t modrm = cur[p + 1];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t reg = static_cast<uint8_t>(((modrm >> 3) & 7u) | (rexR ? 8u : 0u));
            const uint8_t rm  = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && reg == rm && (hasRex || reg < 4u) && acceptReg(reg)) {
                out.writeRax = true;
                out.regIndex = reg;
                out.regWidth = 1;
                out.immValue = 0;
                hasGprWrite = true;
                pos += p + 2;
                continue;
            }
        }
        // mov r32/r64, imm32 / imm64 (B8+rd)
        if (op >= 0xB8u && op <= 0xBFu) {
            const uint8_t reg = static_cast<uint8_t>((op - 0xB8u) | (rexB ? 8u : 0u));
            if (acceptReg(reg)) {
                if (rexW && p + 9 <= cur.size()) {
                    out.writeRax = true;
                    out.regIndex = reg;
                    out.regWidth = 8;
                    out.immValue = readU64Le(cur.data() + p + 1);
                    hasGprWrite = true;
                    pos += p + 9;
                    continue;
                }
                if (!rexW && p + 5 <= cur.size()) {
                    out.writeRax = true;
                    out.regIndex = reg;
                    out.regWidth = 8;
                    out.immValue = static_cast<uint64_t>(readU32Le(cur.data() + p + 1));
                    hasGprWrite = true;
                    pos += p + 5;
                    continue;
                }
            }
        }
        // mov r32/r64, signext imm32 (C7 /0, mod==3)
        if (op == 0xC7u && p + 6 <= cur.size()) {
            const uint8_t modrm = cur[p + 1];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t subop = (modrm >> 3) & 7u;
            const uint8_t rm = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && subop == 0u && acceptReg(rm)) {
                const uint32_t u32 = readU32Le(cur.data() + p + 2);
                out.writeRax = true;
                out.regIndex = rm;
                out.regWidth = 8;
                out.immValue = rexW ? static_cast<uint64_t>(static_cast<int64_t>(static_cast<int32_t>(u32)))
                                    : static_cast<uint64_t>(u32);
                hasGprWrite = true;
                pos += p + 6;
                continue;
            }
        }
        // mov r8, imm8 (B0+rb)
        if (op >= 0xB0u && op <= 0xB7u && p + 2 <= cur.size()) {
            const uint8_t reg = static_cast<uint8_t>((op - 0xB0u) | (rexB ? 8u : 0u));
            if ((hasRex || reg < 4u) && acceptReg(reg)) {
                out.writeRax = true;
                out.regIndex = reg;
                out.regWidth = 1;
                out.immValue = cur[p + 1];
                hasGprWrite = true;
                pos += p + 2;
                continue;
            }
        }
        // mov r8, imm8 (C6 /0, mod==3)
        if (op == 0xC6u && p + 3 <= cur.size()) {
            const uint8_t modrm = cur[p + 1];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t subop = (modrm >> 3) & 7u;
            const uint8_t rm = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && subop == 0u && (hasRex || rm < 4u) && acceptReg(rm)) {
                out.writeRax = true;
                out.regIndex = rm;
                out.regWidth = 1;
                out.immValue = cur[p + 2];
                hasGprWrite = true;
                pos += p + 3;
                continue;
            }
        }
        // or r32/r64, -1 (83 /1 FF, mod==3)
        if (op == 0x83u && p + 3 <= cur.size() && cur[p + 2] == 0xFFu) {
            const uint8_t modrm = cur[p + 1];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t subop = (modrm >> 3) & 7u;
            const uint8_t rm = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && subop == 1u && acceptReg(rm)) {
                out.writeRax = true;
                out.regIndex = rm;
                out.regWidth = 8;
                out.immValue = rexW ? UINT64_MAX : 0xFFFFFFFFULL;
                hasGprWrite = true;
                pos += p + 3;
                continue;
            }
        }
        // setcc r8 (0F 90..9F /r, mod==3)
        if (op == 0x0Fu && p + 3 <= cur.size() && cur[p + 1] >= 0x90u && cur[p + 1] <= 0x9Fu) {
            const uint8_t modrm = cur[p + 2];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t rm = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && (hasRex || rm < 4u) && acceptReg(rm)) {
                out.writeSetcc = true;
                out.setccCondition = static_cast<uint8_t>(cur[p + 1] & 0x0Fu);
                out.regIndex = rm;
                out.regWidth = 1;
                hasGprWrite = true;
                pos += p + 3;
                continue;
            }
        }
        break;
    }

    // Optional post-GPR modifiers (`movzx reg, reg_lo` after `setcc`, `inc reg` after `xor reg, reg`,
    // and positive `add esp/rsp, imm8/imm32` stack cleanup for stdcall call-site replacements).
    bool hasStackAdjust = false;
    while (pos < patchedBytes.size()) {
        skipNops();
        if (pos >= patchedBytes.size()) break;
        const std::span<const uint8_t> cur = patchedBytes.subspan(pos);

        size_t p = 0;
        bool hasRex = false;
        bool rexR = false, rexB = false;
        if (is64 && (cur[0] & 0xF0u) == 0x40u) {
            hasRex = true;
            rexR = (cur[0] & 0x04u) != 0;
            rexB = (cur[0] & 0x01u) != 0;
            p = 1;
            if (p >= cur.size()) break;
        }
        const uint8_t op = cur[p];

        // movzx r32/r64, r8 (0F B6 /r, mod==3) widening the just-written setcc byte register
        if (out.writeSetcc && out.regWidth == 1 &&
            op == 0x0Fu && p + 3 <= cur.size() && cur[p + 1] == 0xB6u) {
            const uint8_t modrm = cur[p + 2];
            const uint8_t mod = (modrm >> 6) & 3u;
            const uint8_t reg = static_cast<uint8_t>(((modrm >> 3) & 7u) | (rexR ? 8u : 0u));
            const uint8_t rm  = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
            if (mod == 3u && reg == out.regIndex && rm == out.regIndex && (hasRex || rm < 4u)) {
                out.regWidth = 8;
                pos += p + 3;
                continue;
            }
        }

        // inc r32/r64 (`FF /0` or x86 `40+rd`) immediately following `xor reg, reg` (`immValue == 0`)
        if (out.writeRax && out.regWidth == 8 && out.immValue == 0) {
            if (!is64 && !hasRex && op >= 0x40u && op <= 0x47u && (op - 0x40u) == out.regIndex) {
                out.immValue = 1;
                pos += 1;
                continue;
            }
            if (op == 0xFFu && p + 2 <= cur.size()) {
                const uint8_t modrm = cur[p + 1];
                const uint8_t mod = (modrm >> 6) & 3u;
                const uint8_t subop = (modrm >> 3) & 7u;
                const uint8_t rm = static_cast<uint8_t>((modrm & 7u) | (rexB ? 8u : 0u));
                if (mod == 3u && subop == 0u && rm == out.regIndex) {
                    out.immValue = 1;
                    pos += p + 2;
                    continue;
                }
            }
        }

        // add esp/rsp, imm8 (`83 C4 ib`, positive imm8) or imm32 (`81 C4 id`, <= 0xFFFF)
        if (!hasStackAdjust && !rexB) {
            if (op == 0x83u && p + 3 <= cur.size() && cur[p + 1] == 0xC4u && cur[p + 2] <= 0x7Fu) {
                out.stackPopExtra = cur[p + 2];
                hasStackAdjust = true;
                pos += p + 3;
                continue;
            }
            if (op == 0x81u && p + 6 <= cur.size() && cur[p + 1] == 0xC4u) {
                const uint32_t imm = readU32Le(cur.data() + p + 2);
                if (imm <= 0xFFFFu) {
                    out.stackPopExtra = static_cast<uint16_t>(imm);
                    hasStackAdjust = true;
                    pos += p + 6;
                    continue;
                }
            }
        }
        break;
    }

    skipNops();
    const uint32_t restRva = rva + static_cast<uint32_t>(pos);
    const std::span<const uint8_t> rest = patchedBytes.subspan(pos);

    if (rest.empty()) {
        if (out.writeRax || out.writeSetcc || out.writeCarryFlag || out.stackPopExtra != 0) {
            out.kind = VirtualPatchKind::WriteRaxAndAdvance;
            out.targetRva = spanEndRva;
            return true;
        }
        out.kind = VirtualPatchKind::RedirectRip;
        out.targetRva = spanEndRva;
        return true;
    }

    // If `add esp/rsp` was already consumed as an inline adjustment, disallow also combining `ret imm16`
    // because both share `stackPopExtra`.
    if (hasStackAdjust && !rest.empty() && (rest[0] == 0xC2u || rest[0] == 0xC3u))
        return fail("Cannot combine explicit stack adjustment with RET in one virtual patch rule.");

    // Unconditional JMP rel8 (EB) or JMP rel32 (E9) + trailing canonical NOPs.
    if (rest.size() >= 2 && rest[0] == 0xEBu && allCanonicalNops(rest.subspan(2))) {
        const int64_t rel = static_cast<int8_t>(rest[1]);
        if (!computeRelTarget(restRva, 2, rel, out.targetRva))
            return fail("Short JMP target RVA is out of range.");
        out.kind = VirtualPatchKind::RedirectRip;
        return true;
    }
    if (rest.size() >= 5 && rest[0] == 0xE9u && allCanonicalNops(rest.subspan(5))) {
        const int64_t rel = static_cast<int32_t>(readU32Le(rest.data() + 1));
        if (!computeRelTarget(restRva, 5, rel, out.targetRva))
            return fail("Near JMP target RVA is out of range.");
        out.kind = VirtualPatchKind::RedirectRip;
        return true;
    }

    // Conditional Jcc rel8 (70..7F) or Jcc rel32 (0F 80..8F) + trailing canonical NOPs.
    if (rest.size() >= 2 && rest[0] >= 0x70u && rest[0] <= 0x7Fu && allCanonicalNops(rest.subspan(2))) {
        const int64_t rel = static_cast<int8_t>(rest[1]);
        if (!computeRelTarget(restRva, 2, rel, out.targetRva))
            return fail("Short Jcc target RVA is out of range.");
        out.kind = VirtualPatchKind::ConditionalRip;
        out.jccCondition = static_cast<uint8_t>(rest[0] & 0x0Fu);
        out.fallthroughRva = spanEndRva;
        return true;
    }
    if (rest.size() >= 6 && rest[0] == 0x0Fu && rest[1] >= 0x80u && rest[1] <= 0x8Fu &&
        allCanonicalNops(rest.subspan(6))) {
        const int64_t rel = static_cast<int32_t>(readU32Le(rest.data() + 2));
        if (!computeRelTarget(restRva, 6, rel, out.targetRva))
            return fail("Near Jcc target RVA is out of range.");
        out.kind = VirtualPatchKind::ConditionalRip;
        out.jccCondition = static_cast<uint8_t>(rest[1] & 0x0Fu);
        out.fallthroughRva = spanEndRva;
        return true;
    }

    // RET (C3) or RET imm16 (C2) + trailing canonical NOPs.
    if (rest.size() >= 1 && rest[0] == 0xC3u && allCanonicalNops(rest.subspan(1))) {
        out.kind = VirtualPatchKind::ReturnImm;
        out.stackPopExtra = 0;
        return true;
    }
    if (rest.size() >= 3 && rest[0] == 0xC2u && allCanonicalNops(rest.subspan(3))) {
        out.kind = VirtualPatchKind::ReturnImm;
        out.stackPopExtra = readU16Le(rest.data() + 1);
        return true;
    }

    return fail("Unsupported instruction bytes [" + formatBytesBrief(patchedBytes) +
                "] for zero-byte DR virtual patching "
                "(supported: NOPs, JMP, Jcc, GPR mov/xor/sub/or/setcc, clc/stc, and ret).");
}

AntiDebugDecision DecideAntiDebugCall(const AntiDebugPolicy& p,
                                      AntiDebugCall call,
                                      uint32_t infoClass,
                                      size_t outputLength,
                                      bool invalidHandle,
                                      size_t pointerSize,
                                      bool sameTargetHandle,
                                      bool informationBufferPresent) {
    AntiDebugDecision d;
    pointerSize = pointerSize == 4 ? 4 : 8;
    switch (call) {
        case AntiDebugCall::NtQueryInformationProcess:
            if (!p.hideProcessDebugQueries || !sameTargetHandle || !informationBufferPresent) break;
            if (infoClass == 7 && outputLength == pointerSize) { // ProcessDebugPort
                d = { true, kStatusSuccess, AntiDebugOutput::ZeroPointer, pointerSize,
                      "ProcessDebugPort concealed" };
            } else if (infoClass == 30 && outputLength == pointerSize) { // ProcessDebugObjectHandle
                d = { true, kStatusPortNotSet, AntiDebugOutput::ZeroPointer, pointerSize,
                      "ProcessDebugObjectHandle concealed" };
            } else if (infoClass == 31 && outputLength == 4) { // ProcessDebugFlags
                d = { true, kStatusSuccess, AntiDebugOutput::OneU32, 4,
                      "ProcessDebugFlags reports no debugger" };
            }
            break;
        case AntiDebugCall::NtQuerySystemInformation:
            if (p.hideKernelDebuggerQuery && informationBufferPresent && outputLength <= 1024) {
                if (infoClass == 35 && outputLength >= 2) {
                    d = { true, kStatusSuccess, AntiDebugOutput::KernelDebuggerInfo, 2,
                          "kernel debugger reported absent" };
                } else if (infoClass == 149 && outputLength >= 3) {
                    d = { true, kStatusSuccess, AntiDebugOutput::ZeroThreeBytes, 3,
                          "SystemKernelDebuggerInformationEx reported absent" };
                } else if (infoClass == 163 && outputLength >= 1) {
                    d = { true, kStatusSuccess, AntiDebugOutput::FalseByte, 1,
                          "SystemKernelDebuggerFlags reported absent" };
                }
            }
            break;
        case AntiDebugCall::NtQueryInformationThread:
            if (p.acceptThreadHideRequests && sameTargetHandle && infoClass == 17 &&
                outputLength == 1 && informationBufferPresent) {
                d = { true, kStatusSuccess, AntiDebugOutput::FalseByte, 1,
                      "ThreadHideFromDebugger reported clear" };
            }
            break;
        case AntiDebugCall::NtSetInformationThread:
            if (p.acceptThreadHideRequests && sameTargetHandle && infoClass == 17 &&
                outputLength == 0 && !informationBufferPresent) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "ThreadHideFromDebugger accepted without hiding events" };
            }
            break;
        case AntiDebugCall::NtClose:
            if (p.neutralizeInvalidHandleClose && invalidHandle) {
                d = { true, kStatusInvalidHandle, AntiDebugOutput::None, 0,
                      "invalid NtClose returned status without debugger exception" };
            }
            break;
        case AntiDebugCall::NtGetContextThread:
        case AntiDebugCall::NtSetContextThread:
        case AntiDebugCall::NtContinue:
            if (p.maskDebugRegisters && sameTargetHandle) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "thread context mediated with owned DR state hidden" };
            }
            break;
        case AntiDebugCall::NtQueryObject:
            if (p.hideProcessDebugQueries && (infoClass == 2 || infoClass == 3) &&
                informationBufferPresent && outputLength >= 104) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "DebugObject kernel object counts concealed" };
            }
            break;
        case AntiDebugCall::NtQueryPerformanceCounter:
        case AntiDebugCall::NtQuerySystemTime:
            if (p.syntheticClock) {
                d = { true, kStatusSuccess, AntiDebugOutput::None, 0,
                      "synthetic monotonic clock" };
            }
            break;
        case AntiDebugCall::NtQueryVirtualMemory:
            break;
    }
    return d;
}

size_t AntiDebugX86StackArgumentBytes(AntiDebugCall call) {
    switch (call) {
        case AntiDebugCall::NtQueryVirtualMemory:
            return 24;
        case AntiDebugCall::NtQueryInformationProcess:
        case AntiDebugCall::NtQueryInformationThread:
        case AntiDebugCall::NtQueryObject:
            return 20;
        case AntiDebugCall::NtQuerySystemInformation:
        case AntiDebugCall::NtSetInformationThread:
            return 16;
        case AntiDebugCall::NtGetContextThread:
        case AntiDebugCall::NtSetContextThread:
        case AntiDebugCall::NtContinue:
        case AntiDebugCall::NtQueryPerformanceCounter:
            return 8;
        case AntiDebugCall::NtClose:
        case AntiDebugCall::NtQuerySystemTime:
            return 4;
    }
    return 0;
}

uint32_t NormalizeNtGlobalFlag(uint32_t value) {
    // FLG_HEAP_ENABLE_TAIL_CHECK | FLG_HEAP_ENABLE_FREE_CHECK |
    // FLG_HEAP_VALIDATE_PARAMETERS
    return value & ~uint32_t{0x70};
}

uint32_t NormalizeHeapFlags(uint32_t value) {
    // Keep all application heap policy, remove only the three debugger-induced
    // validation bits, and preserve/force HEAP_GROWABLE as ordinary process heaps do.
    constexpr uint32_t kDebugHeapBits = 0x40000060u;
    constexpr uint32_t kHeapGrowable = 0x00000002u;
    return (value & ~kDebugHeapBits) | kHeapGrowable;
}

uint32_t NormalizeHeapForceFlags(uint32_t value) {
    // ForceFlags is a policy mask, not a boolean. Preserve target-selected heap
    // behavior and remove only the debugger-induced validation bits.
    constexpr uint32_t kDebugHeapBits = 0x40000060u;
    return value & ~kDebugHeapBits;
}

bool PristinePatchSet::remember(uint64_t address,
                                const std::vector<uint8_t>& original,
                                const std::vector<uint8_t>& concealed,
                                std::string_view label) noexcept {
    constexpr size_t kPatchCap = 64;
    if (!address || original.empty() || original.size() != concealed.size()) return false;
    if (find(address) || patches_.size() >= kPatchCap) return false;
    try {
        patches_.push_back({ address, original, concealed, std::string(label) });
        return true;
    } catch (...) {
        return false;
    }
}

bool PristinePatchSet::forget(uint64_t address) noexcept {
    auto it = std::find_if(patches_.begin(), patches_.end(),
                           [address](const PristineMemoryPatch& patch) {
                               return patch.address == address;
                           });
    if (it == patches_.end()) return false;
    patches_.erase(it);
    return true;
}

const PristineMemoryPatch* PristinePatchSet::find(uint64_t address) const {
    auto it = std::find_if(patches_.begin(), patches_.end(),
                           [address](const PristineMemoryPatch& p) { return p.address == address; });
    return it == patches_.end() ? nullptr : &*it;
}

bool PristinePatchSet::shouldRestore(const PristineMemoryPatch& patch,
                                     const std::vector<uint8_t>& current) {
    // Do not overwrite a value the target legitimately changed after concealment.
    return current == patch.concealed;
}

DebugRegisterState MaskDebugRegisters(const DebugRegisterState& /*in*/) {
    return {};
}

bool CanMediateSetContext(bool targetsCurrentEventThread, uint32_t contextFlags) {
    // The low 16 bits are CONTEXT group selections on both i386 and AMD64;
    // 0x10 is CONTEXT_DEBUG_REGISTERS. Synthesizing the function return writes
    // the event thread's control/integer state, so only debug-only self updates
    // can be mediated without undoing requested non-DR groups.
    constexpr uint32_t kDebugRegistersGroup = 0x10u;
    const uint32_t groups = contextFlags & 0xFFFFu;
    return !targetsCurrentEventThread || (groups & ~kDebugRegistersGroup) == 0;
}

bool AntiDebugTrapRangeValid(uint64_t ownerImageBase, uint64_t ownerImageSize,
                             uint64_t address, size_t instructionLength) {
    if (!ownerImageBase || !ownerImageSize || !instructionLength ||
        ownerImageSize > std::numeric_limits<uint64_t>::max() - ownerImageBase)
        return false;
    const uint64_t ownerEnd = ownerImageBase + ownerImageSize;
    if (address < ownerImageBase || address >= ownerEnd ||
        instructionLength > std::numeric_limits<uint64_t>::max() - address)
        return false;
    return address + instructionLength <= ownerEnd;
}

bool AntiDebugRearmState::begin(uint32_t tid, uint64_t address,
                                uint64_t ownerImageBase) noexcept {
    constexpr size_t kPendingThreadCap = 4096;
    if (!tid || !address || find(tid) || pending_.size() >= kPendingThreadCap) return false;
    try {
        pending_.push_back({ tid, address, ownerImageBase });
        return true;
    } catch (...) {
        return false;
    }
}

const PendingAntiDebugRearm* AntiDebugRearmState::find(uint32_t tid) const noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingAntiDebugRearm& pending) {
                               return pending.tid == tid;
                           });
    return it == pending_.end() ? nullptr : &*it;
}

bool AntiDebugRearmState::hasAddress(uint64_t address) const noexcept {
    return std::any_of(pending_.begin(), pending_.end(),
                       [address](const PendingAntiDebugRearm& pending) {
                           return pending.address == address;
                       });
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::take(uint32_t tid) noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingAntiDebugRearm& pending) {
                               return pending.tid == tid;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingAntiDebugRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::takeOwner(
    uint64_t ownerImageBase) noexcept {
    if (!ownerImageBase) return std::nullopt;
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [ownerImageBase](const PendingAntiDebugRearm& pending) {
                               return pending.ownerImageBase == ownerImageBase;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingAntiDebugRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingAntiDebugRearm> AntiDebugRearmState::takeAny() noexcept {
    if (pending_.empty()) return std::nullopt;
    PendingAntiDebugRearm result = pending_.back();
    pending_.pop_back();
    return result;
}

bool IsExecutablePageProtect(uint32_t protect) noexcept {
    constexpr uint32_t kPageNoAccess = 0x01u;
    constexpr uint32_t kPageGuard = 0x100u;
    constexpr uint32_t kPageExecuteMask = 0xF0u; // PAGE_EXECUTE | _READ | _READWRITE | _WRITECOPY
    if (protect & (kPageNoAccess | kPageGuard)) return false;
    const uint32_t base = protect & 0xFFu;
    return (base & kPageExecuteMask) != 0 &&
           (base == 0x10u || base == 0x20u || base == 0x40u || base == 0x80u);
}

uint32_t StripExecutePageProtect(uint32_t protect) noexcept {
    constexpr uint32_t kPageNoAccess = 0x01u;
    constexpr uint32_t kPageReadOnly = 0x02u;
    constexpr uint32_t kPageReadWrite = 0x04u;
    constexpr uint32_t kPageWriteCopy = 0x08u;
    constexpr uint32_t kPageExecuteRead = 0x20u;
    constexpr uint32_t kPageExecuteReadWrite = 0x40u;
    constexpr uint32_t kPageExecuteWriteCopy = 0x80u;
    constexpr uint32_t kPageGuard = 0x100u;
    constexpr uint32_t kPreservedModifiers = 0x600u; // PAGE_NOCACHE | PAGE_WRITECOMBINE
    if (protect & (kPageNoAccess | kPageGuard)) return 0;
    const uint32_t base = protect & 0xFFu;
    uint32_t demoted = 0;
    switch (base) {
        case kPageExecuteRead:      demoted = kPageReadOnly;  break;
        case kPageExecuteReadWrite: demoted = kPageReadWrite; break;
        case kPageExecuteWriteCopy: demoted = kPageWriteCopy; break;
        default: return 0; // PAGE_EXECUTE (0x10) has no readable non-exec equivalent; skip safely
    }
    return demoted | (protect & kPreservedModifiers);
}

std::optional<uint32_t> ParseX64NtdllSyscallNumber(const uint8_t* bytes, size_t len) noexcept {
    if (!bytes || len < 10) return std::nullopt;
    // Reject software/trampoline hooks at stub entry.
    if (bytes[0] == 0xE9u || bytes[0] == 0xEBu || bytes[0] == 0xCCu ||
        (bytes[0] == 0xFFu && bytes[1] == 0x25u))
        return std::nullopt;
    const size_t scanLimit = std::min<size_t>(len, 32);
    auto hasSyscallAfter = [&](size_t start) -> bool {
        for (size_t i = start; i + 1 < scanLimit; ++i) {
            if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) return true;
        }
        return false;
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return uint32_t{bytes[off]} |
               (uint32_t{bytes[off + 1]} << 8) |
               (uint32_t{bytes[off + 2]} << 16) |
               (uint32_t{bytes[off + 3]} << 24);
    };
    // Canonical x64 Windows ntdll stub: 4C 8B D1 B8 <ssn:u32> ... 0F 05
    if (bytes[0] == 0x4Cu && bytes[1] == 0x8Bu && bytes[2] == 0xD1u && bytes[3] == 0xB8u) {
        const uint32_t ssn = readU32(4);
        if (ssn < 0x1000u && hasSyscallAfter(8)) return ssn;
        return std::nullopt;
    }
    // Tolerate `mov eax, imm32` before `mov r10, rcx` if both precede `syscall`.
    for (size_t i = 0; i + 5 <= std::min<size_t>(scanLimit, 12); ++i) {
        if (bytes[i] == 0xB8u) {
            const uint32_t ssn = readU32(i + 1);
            if (ssn < 0x1000u && hasSyscallAfter(i + 5)) return ssn;
            break;
        }
    }
    return std::nullopt;
}

std::optional<size_t> FindX64NtdllSyscallOffset(const uint8_t* bytes, size_t len) noexcept {
    if (!ParseX64NtdllSyscallNumber(bytes, len)) return std::nullopt;
    const size_t scanLimit = std::min<size_t>(len, 32);
    for (size_t i = 5; i + 1 < scanLimit; ++i) {
        if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) return i;
    }
    return std::nullopt;
}

size_t CountX64NtdllSyscallStubsOnPage(const uint8_t* pageBytes, size_t len) noexcept {
    if (!pageBytes || len < 16) return 0;
    size_t count = 0;
    for (size_t off = 0; off + 16 <= len; off += 16) {
        const size_t rem = std::min<size_t>(32, len - off);
        if (ParseX64NtdllSyscallNumber(pageBytes + off, rem) &&
            FindX64NtdllSyscallOffset(pageBytes + off, rem)) {
            ++count;
        }
    }
    return count;
}

size_t ScrubX64DebugObjectTypesBuffer(uint8_t* buffer, size_t bytesWritten, uint32_t infoClass) noexcept {
    // x64 OBJECT_TYPE_INFORMATION header is 104 bytes before inline TypeName string;
    // TypeName is UNICODE_STRING { USHORT Length; USHORT MaximumLength; pad32; PWSTR Buffer; }.
    // L"DebugObject" is 11 UTF-16LE code units (22 bytes).
    if (!buffer || bytesWritten < 104) return 0;
    static constexpr uint8_t kDebugObjectUtf16[22] = {
        'D',0, 'e',0, 'b',0, 'u',0, 'g',0, 'O',0, 'b',0, 'j',0, 'e',0, 'c',0, 't',0
    };
    auto readU16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(buffer[off] | (uint16_t{buffer[off + 1]} << 8));
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return uint32_t{buffer[off]} |
               (uint32_t{buffer[off + 1]} << 8) |
               (uint32_t{buffer[off + 2]} << 16) |
               (uint32_t{buffer[off + 3]} << 24);
    };
    auto zeroEntryCounts = [&](size_t hdrOff) {
        // Zero TotalNumberOfObjects/Handles, pool/handle-table usage, and HighWaterObjects/Handles (+16..+44).
        for (size_t field : { size_t{16}, size_t{20}, size_t{24}, size_t{28},
                              size_t{32}, size_t{36}, size_t{40}, size_t{44} }) {
            if (hdrOff + field + 4 <= bytesWritten) {
                buffer[hdrOff + field + 0] = 0;
                buffer[hdrOff + field + 1] = 0;
                buffer[hdrOff + field + 2] = 0;
                buffer[hdrOff + field + 3] = 0;
            }
        }
    };
    size_t scrubbed = 0;
    if (infoClass == 2) { // ObjectTypeInformation: single OBJECT_TYPE_INFORMATION at offset 0
        const uint16_t nameBytes = readU16(0);
        if (nameBytes == sizeof(kDebugObjectUtf16) && 104 + nameBytes <= bytesWritten &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + 104)) {
            zeroEntryCounts(0);
            ++scrubbed;
        }
        return scrubbed;
    }
    if (infoClass != 3 || bytesWritten < 8 + 104) return 0; // ObjectTypesInformation
    const uint32_t count = readU32(0);
    size_t off = 8; // 4-byte NumberOfTypes + 4-byte pointer alignment padding on x64
    for (uint32_t i = 0; i < count && i < 512 && off + 104 <= bytesWritten; ++i) {
        const uint16_t nameBytes = readU16(off);
        const uint16_t maxBytes = readU16(off + 2);
        if (maxBytes < nameBytes || off + 104 + maxBytes > bytesWritten) break;
        if (nameBytes == sizeof(kDebugObjectUtf16) &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + off + 104)) {
            zeroEntryCounts(off);
            ++scrubbed;
        }
        const size_t alignedMax = (static_cast<size_t>(maxBytes) + 7u) & ~size_t{7u};
        if (104 + alignedMax > bytesWritten - off) break;
        off += 104 + alignedMax;
    }
    return scrubbed;
}

std::optional<uint32_t> ParseX86NtdllSyscallNumber(const uint8_t* bytes, size_t len) noexcept {
    if (!bytes || len < 7) return std::nullopt;
    if (bytes[0] == 0xE9u || bytes[0] == 0xEBu || bytes[0] == 0xCCu ||
        (bytes[0] == 0xFFu && bytes[1] == 0x25u))
        return std::nullopt;
    if (bytes[0] != 0xB8u) return std::nullopt;
    const uint32_t ssn = uint32_t{bytes[1]} |
                         (uint32_t{bytes[2]} << 8) |
                         (uint32_t{bytes[3]} << 16) |
                         (uint32_t{bytes[4]} << 24);
    if (ssn >= 0x1000u) return std::nullopt;
    const size_t scanLimit = std::min<size_t>(len, 32);
    // Win10/11 WOW64 / native x86 stub: B8 <ssn:u32> BA <thunk:u32> FF D2 (or FF 12)
    if (scanLimit >= 12 && bytes[5] == 0xBAu &&
        bytes[10] == 0xFFu && (bytes[11] == 0xD2u || bytes[11] == 0x12u)) {
        return ssn;
    }
    for (size_t i = 5; i + 1 < scanLimit; ++i) {
        // sysenter (0F 34) or int 2Eh (CD 2E)
        if ((bytes[i] == 0x0Fu && bytes[i + 1] == 0x34u) ||
            (bytes[i] == 0xCDu && bytes[i + 1] == 0x2Eu)) {
            return ssn;
        }
        // Win7/8 WOW64: call dword ptr fs:[0xC0] (64 FF 15 C0 00 00 00)
        if (i + 6 < scanLimit &&
            bytes[i] == 0x64u && bytes[i + 1] == 0xFFu && bytes[i + 2] == 0x15u &&
            bytes[i + 3] == 0xC0u && bytes[i + 4] == 0x00u &&
            bytes[i + 5] == 0x00u && bytes[i + 6] == 0x00u) {
            return ssn;
        }
    }
    return std::nullopt;
}

size_t ScrubX86DebugObjectTypesBuffer(uint8_t* buffer, size_t bytesWritten, uint32_t infoClass) noexcept {
    // 32-bit OBJECT_TYPE_INFORMATION header is 96 bytes before inline TypeName string;
    // TypeName is UNICODE_STRING32 { USHORT Length; USHORT MaximumLength; ULONG Buffer; }.
    if (!buffer || bytesWritten < 96) return 0;
    static constexpr uint8_t kDebugObjectUtf16[22] = {
        'D',0, 'e',0, 'b',0, 'u',0, 'g',0, 'O',0, 'b',0, 'j',0, 'e',0, 'c',0, 't',0
    };
    auto readU16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(buffer[off] | (uint16_t{buffer[off + 1]} << 8));
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return uint32_t{buffer[off]} |
               (uint32_t{buffer[off + 1]} << 8) |
               (uint32_t{buffer[off + 2]} << 16) |
               (uint32_t{buffer[off + 3]} << 24);
    };
    auto zeroEntryCounts = [&](size_t hdrOff) {
        // Zero TotalNumberOfObjects/Handles, pool/handle-table usage, and HighWaterObjects/Handles (+8..+36).
        for (size_t field : { size_t{8}, size_t{12}, size_t{16}, size_t{20},
                              size_t{24}, size_t{28}, size_t{32}, size_t{36} }) {
            if (hdrOff + field + 4 <= bytesWritten) {
                buffer[hdrOff + field + 0] = 0;
                buffer[hdrOff + field + 1] = 0;
                buffer[hdrOff + field + 2] = 0;
                buffer[hdrOff + field + 3] = 0;
            }
        }
    };
    size_t scrubbed = 0;
    if (infoClass == 2) {
        const uint16_t nameBytes = readU16(0);
        if (nameBytes == sizeof(kDebugObjectUtf16) && 96 + nameBytes <= bytesWritten &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + 96)) {
            zeroEntryCounts(0);
            ++scrubbed;
        }
        return scrubbed;
    }
    if (infoClass != 3 || bytesWritten < 4 + 96) return 0;
    const uint32_t count = readU32(0);
    size_t off = 4;
    if ((readU16(4) == 0 || readU16(6) < readU16(4)) &&
        bytesWritten >= 8 + 96 && readU16(8) != 0 && readU16(10) >= readU16(8)) {
        off = 8;
    }
    for (uint32_t i = 0; i < count && i < 512 && off + 96 <= bytesWritten; ++i) {
        const uint16_t nameBytes = readU16(off);
        const uint16_t maxBytes = readU16(off + 2);
        if (maxBytes < nameBytes || off + 96 + maxBytes > bytesWritten) break;
        if (nameBytes == sizeof(kDebugObjectUtf16) &&
            std::equal(std::begin(kDebugObjectUtf16), std::end(kDebugObjectUtf16), buffer + off + 96)) {
            zeroEntryCounts(off);
            ++scrubbed;
        }
        const size_t step4 = 96 + ((static_cast<size_t>(maxBytes) + 3u) & ~size_t{3u});
        const size_t step8 = 96 + ((static_cast<size_t>(maxBytes) + 7u) & ~size_t{7u});
        size_t step = step4;
        const uint32_t curBufPtr = readU32(off + 4);
        if (curBufPtr != 0 && step8 != step4 && off + step8 + 96 <= bytesWritten) {
            if (readU32(off + step4 + 4) != curBufPtr + static_cast<uint32_t>(step4) &&
                readU32(off + step8 + 4) == curBufPtr + static_cast<uint32_t>(step8)) {
                step = step8;
            }
        }
        if (step > bytesWritten - off) break;
        off += step;
    }
    return scrubbed;
}

namespace {
bool isPlausibleTwoByte0FOpcode(uint8_t b1) noexcept {
    if (b1 >= 0x80u && b1 <= 0x8Fu) return true; // jcc rel32
    if (b1 >= 0x40u && b1 <= 0x4Fu) return true; // cmovcc
    if (b1 >= 0x90u && b1 <= 0x9Fu) return true; // setcc
    switch (b1) {
        case 0x1Fu: // multi-byte nop
        case 0xA3u: case 0xABu: case 0xB3u: case 0xBAu: case 0xBBu: // bt/bts/btr/btc
        case 0xB6u: case 0xB7u: case 0xBEu: case 0xBFu: // movzx / movsx
        case 0xAFu: // imul
            return true;
        default:
            return false;
    }
}

bool isPlausibleDirectPostOpcode(uint8_t b0, const uint8_t* tail, size_t tailLen) noexcept {
    if (b0 >= 0x50u && b0 <= 0x5Fu) return true; // push / pop r64
    if (b0 >= 0x70u && b0 <= 0x7Fu) return true; // jcc rel8
    if (b0 >= 0xB8u && b0 <= 0xBFu) return true; // mov r32/64, imm
    switch (b0) {
        case 0x01u: case 0x03u: case 0x09u: case 0x0Bu: // add / or
        case 0x21u: case 0x23u: case 0x29u: case 0x2Bu: // and / sub
        case 0x31u: case 0x33u: case 0x39u: case 0x3Bu: case 0x3Du: // xor / cmp
        case 0x63u: // movsxd
        case 0x81u: case 0x83u: case 0x84u: case 0x85u: // ALU imm / test
        case 0x89u: case 0x8Bu: case 0x8Du: // mov / lea
        case 0x90u: case 0x98u: case 0x99u: case 0x9Cu: case 0x9Du: // nop / cdqe / pushfq / popfq
        case 0xA8u: case 0xA9u: // test al/eax, imm
        case 0xC1u: case 0xC2u: case 0xC3u: case 0xC7u: case 0xC9u: // shift / ret / mov / leave
        case 0xD1u: case 0xD3u: // shift by 1 / cl
        case 0xE8u: case 0xE9u: case 0xEBu: // call / jmp
        case 0xF7u: // test / not / neg
            return true;
        case 0xFFu: {
            if (tailLen < 1) return false;
            const uint8_t reg = (tail[0] >> 3) & 7u;
            return reg == 0 || reg == 1 || reg == 2 || reg == 4 || reg == 6;
        }
        case 0x0Fu:
            return tailLen >= 1 && isPlausibleTwoByte0FOpcode(tail[0]);
        default:
            return false;
    }
}
} // namespace

bool LooksLikeDirectSyscallFollowBytes(const uint8_t* afterSyscall, size_t len) noexcept {
    if (!afterSyscall || len == 0) return false;
    const uint8_t b0 = afterSyscall[0];
    // REX prefix (0x40..0x4F) followed by a plausible 64-bit opcode.
    if (b0 >= 0x40u && b0 <= 0x4Fu) {
        if (len < 2) return false;
        const uint8_t b1 = afterSyscall[1];
        // REX + short jcc/ret/jmp/call isn't standard; allow ALU/mov/push/pop/0F/FF.
        if (b1 == 0xC2u || b1 == 0xC3u || b1 == 0xE8u || b1 == 0xE9u || b1 == 0xEBu ||
            (b1 >= 0x70u && b1 <= 0x7Fu))
            return false;
        return isPlausibleDirectPostOpcode(b1, afterSyscall + 2, len - 2);
    }
    // 16-bit operand-size prefix (0x66) for common multi-byte NOP / test / cmp / mov.
    if (b0 == 0x66u) {
        if (len < 2) return false;
        const uint8_t b1 = afterSyscall[1];
        if (b1 == 0x90u || b1 == 0x85u || b1 == 0x39u || b1 == 0x3Bu || b1 == 0x89u || b1 == 0x8Bu)
            return true;
        if (b1 == 0x0Fu && len >= 3 && afterSyscall[2] == 0x1Fu) return true;
        return false;
    }
    return isPlausibleDirectPostOpcode(b0, afterSyscall + 1, len - 1);
}

std::vector<uint64_t> FindDirectSyscallCandidates(uint64_t baseVa,
                                                  const uint8_t* bytes,
                                                  size_t len,
                                                  size_t maxCandidates) {
    std::vector<uint64_t> out;
    if (!bytes || len < 3 || !maxCandidates) return out;
    for (size_t i = 0; i + 2 < len && out.size() < maxCandidates; ++i) {
        if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) {
            if (LooksLikeDirectSyscallFollowBytes(bytes + i + 2, len - (i + 2))) {
                if (i <= std::numeric_limits<uint64_t>::max() - baseVa)
                    out.push_back(baseVa + i);
            }
        }
    }
    return out;
}

namespace {
struct CleanX64Ins {
    size_t len = 0;
    bool isPush = false;
    bool isPop = false;
    bool isPushfq = false;
    bool isPopfq = false;
    bool writesR10 = false;
    bool writesRax = false;
    bool savesRaxToMem = false;
    bool consumesRax = false;
    bool isJmp = false;
    bool isIndirectJmp = false;
    bool isRet = false;
    int64_t jmpDisp = 0;
};

size_t decodeCleanModRm(const uint8_t* p, size_t avail,
                        uint8_t& mod, uint8_t& reg, uint8_t& rm) noexcept {
    if (avail < 1) return 0;
    mod = static_cast<uint8_t>((p[0] >> 6) & 3u);
    reg = static_cast<uint8_t>((p[0] >> 3) & 7u);
    rm  = static_cast<uint8_t>(p[0] & 7u);
    if (mod == 3u) return 1;
    size_t len = 1;
    const bool hasSib = (rm == 4u);
    uint8_t sibBase = 0;
    if (hasSib) {
        if (avail < 2) return 0;
        sibBase = static_cast<uint8_t>(p[1] & 7u);
        len = 2;
    }
    if (mod == 0u) {
        if ((!hasSib && rm == 5u) || (hasSib && sibBase == 5u)) len += 4;
    } else if (mod == 1u) {
        len += 1;
    } else {
        len += 4;
    }
    return len <= avail ? len : 0;
}

uint32_t readLeU32(const uint8_t* p) noexcept {
    return uint32_t{p[0]} |
           (uint32_t{p[1]} << 8) |
           (uint32_t{p[2]} << 16) |
           (uint32_t{p[3]} << 24);
}

CleanX64Ins decodeCleanX64GprIns(const uint8_t* p, size_t avail) noexcept {
    CleanX64Ins ins;
    if (!p || avail == 0) return ins;
    if (avail >= 2 && p[0] == 0x00u && p[1] == 0x00u) return ins; // zero-padding noise

    // Canonical 0x66 NOPs (`66 90` or `66 0F 1F /0`)
    if (p[0] == 0x66u) {
        if (avail >= 2 && p[1] == 0x90u) { ins.len = 2; return ins; }
        if (avail >= 4 && p[1] == 0x0Fu && p[2] == 0x1Fu) {
            uint8_t mod = 0, reg = 0, rm = 0;
            const size_t ml = decodeCleanModRm(p + 3, avail - 3, mod, reg, rm);
            if (ml && reg == 0u) ins.len = 3 + ml;
        }
        return ins;
    }

    size_t pos = 0;
    bool hasRex = false, rexW = false, rexR = false, rexB = false;
    uint8_t rex = 0;
    if ((p[0] & 0xF0u) == 0x40u) {
        hasRex = true;
        rex = p[0];
        rexW = (rex & 0x08u) != 0;
        rexR = (rex & 0x04u) != 0;
        rexB = (rex & 0x01u) != 0;
        pos = 1;
        if (pos >= avail) return ins;
    }

    const uint8_t op = p[pos];
    const size_t rem = avail - pos;

    // Single-byte non-REX stack / flag / nop / ret instructions
    if (op >= 0x50u && op <= 0x57u) {
        if (hasRex && (rex & 0x0Eu) != 0) return ins; // only 0x41 is valid on push r64
        const uint8_t regId = static_cast<uint8_t>((op - 0x50u) | (rexB ? 8u : 0u));
        ins.len = pos + 1;
        ins.isPush = true;
        if (regId == 0u) ins.savesRaxToMem = true;
        return ins;
    }
    if (op >= 0x58u && op <= 0x5Fu) {
        if (hasRex && (rex & 0x0Eu) != 0) return ins; // only 0x41 is valid on pop r64
        const uint8_t regId = static_cast<uint8_t>((op - 0x58u) | (rexB ? 8u : 0u));
        ins.len = pos + 1;
        ins.isPop = true;
        if (regId == 10u) ins.writesR10 = true;
        if (regId == 0u) ins.writesRax = true;
        return ins;
    }
    if (!hasRex) {
        if (op == 0x90u || op == 0xF5u || op == 0xF8u || op == 0xF9u || op == 0xFCu) {
            ins.len = 1; return ins;
        }
        if (op == 0x9Cu) { ins.len = 1; ins.isPushfq = true; return ins; }
        if (op == 0x9Du) { ins.len = 1; ins.isPopfq = true; return ins; }
        if (op == 0xC3u) { ins.len = 1; ins.isRet = true; return ins; }
        if (op == 0xC2u && rem >= 3) {
            const uint16_t popBytes = static_cast<uint16_t>(p[pos + 1] | (uint16_t{p[pos + 2]} << 8));
            if (popBytes <= 0x80u && (popBytes & 7u) == 0u) {
                ins.len = 3; ins.isRet = true;
            }
            return ins;
        }
        if (op == 0xEBu && rem >= 2) {
            ins.len = 2; ins.isJmp = true;
            ins.jmpDisp = static_cast<int8_t>(p[pos + 1]);
            return ins;
        }
        if (op == 0xE9u && rem >= 5) {
            ins.len = 5; ins.isJmp = true;
            ins.jmpDisp = static_cast<int32_t>(readLeU32(p + pos + 1));
            return ins;
        }
        if (op >= 0x70u && op <= 0x7Fu && rem >= 2) {
            ins.len = 2; return ins;
        }
        if (op == 0xE8u && rem >= 5) {
            ins.len = 5; return ins;
        }
        if (op == 0xA8u && rem >= 2) {
            ins.len = 2; ins.consumesRax = true; return ins;
        }
    }
    if ((op == 0xA9u || op == 0x3Du) && rem >= 5 && (!hasRex || rex == 0x48u)) {
        ins.len = pos + 5; ins.consumesRax = true; return ins;
    }
    if (op == 0x98u && rex == 0x48u) { // cdqe
        ins.len = 2; return ins;
    }

    // mov reg, imm32/64 (B8..BF)
    if (op >= 0xB8u && op <= 0xBFu) {
        const size_t immLen = rexW ? 8u : 4u;
        if (rem < 1 + immLen) return ins;
        const uint8_t dst = static_cast<uint8_t>((op - 0xB8u) | (rexB ? 8u : 0u));
        ins.len = pos + 1 + immLen;
        if (dst == 10u) ins.writesR10 = true;
        if (dst == 0u) ins.writesRax = true;
        return ins;
    }

    // Two-byte 0F opcodes
    if (op == 0x0Fu) {
        if (rem < 2) return ins;
        const uint8_t op2 = p[pos + 1];
        if (!hasRex && op2 >= 0x80u && op2 <= 0x8Fu && rem >= 6) {
            ins.len = 6; return ins; // jcc rel32
        }
        if (op2 >= 0xC8u && op2 <= 0xCFu) { // bswap
            ins.len = pos + 2; return ins;
        }
        if (op2 == 0x1Fu || (op2 >= 0x40u && op2 <= 0x4Fu) ||
            (op2 >= 0x90u && op2 <= 0x9Fu) ||
            op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu ||
            op2 == 0xAFu || op2 == 0xA3u || op2 == 0xABu || op2 == 0xB3u || op2 == 0xBBu) {
            uint8_t mod = 0, reg = 0, rm = 0;
            const size_t ml = decodeCleanModRm(p + pos + 2, rem - 2, mod, reg, rm);
            if (!ml) return ins;
            if (op2 == 0x1Fu && reg != 0u) return ins;
            if (op2 >= 0x90u && op2 <= 0x9Fu && reg != 0u) return ins;
            ins.len = pos + 2 + ml;
            if ((op2 >= 0x40u && op2 <= 0x4Fu) ||
                op2 == 0xB6u || op2 == 0xB7u || op2 == 0xBEu || op2 == 0xBFu) {
                const uint8_t dst = static_cast<uint8_t>(reg | (rexR ? 8u : 0u));
                if (dst == 10u) ins.writesR10 = true;
                if (dst == 0u) ins.writesRax = true;
            }
            return ins;
        }
        if (op2 == 0xBAu) { // bt/bts/btr/btc imm8
            uint8_t mod = 0, reg = 0, rm = 0;
            const size_t ml = decodeCleanModRm(p + pos + 2, rem - 2, mod, reg, rm);
            if (ml && reg >= 4u && rem >= 2 + ml + 1) ins.len = pos + 2 + ml + 1;
            return ins;
        }
        return ins;
    }

    // Standard ModR/M GPR instructions
    uint8_t mod = 0, reg = 0, rm = 0;
    const size_t ml = decodeCleanModRm(p + pos + 1, rem - 1, mod, reg, rm);
    if (!ml) return ins;
    const uint8_t regFull = static_cast<uint8_t>(reg | (rexR ? 8u : 0u));
    const uint8_t rmFull  = static_cast<uint8_t>(rm | (rexB ? 8u : 0u));

    switch (op) {
        case 0x89u: // mov r/m, r
            ins.len = pos + 1 + ml;
            if (mod == 3u) {
                if (rmFull == 10u) ins.writesR10 = true;
                if (rmFull == 0u) ins.writesRax = true;
                if (regFull == 0u) ins.consumesRax = true;
            } else if (regFull == 0u) {
                ins.savesRaxToMem = true;
            }
            return ins;
        case 0x8Bu: // mov r, r/m
            ins.len = pos + 1 + ml;
            if (regFull == 10u) ins.writesR10 = true;
            if (regFull == 0u) ins.writesRax = true;
            return ins;
        case 0x8Du: // lea r, m
            if (mod == 3u) return ins;
            ins.len = pos + 1 + ml;
            if (regFull == 10u) ins.writesR10 = true;
            if (regFull == 0u) ins.writesRax = true;
            return ins;
        case 0x87u: // xchg r/m, r
            ins.len = pos + 1 + ml;
            if (regFull == 10u || (mod == 3u && rmFull == 10u)) ins.writesR10 = true;
            if (regFull == 0u || (mod == 3u && rmFull == 0u)) ins.writesRax = true;
            if (mod != 3u && regFull == 0u) ins.savesRaxToMem = true;
            return ins;
        case 0x63u: // movsxd
            if (!rexW) return ins;
            ins.len = pos + 1 + ml;
            if (regFull == 10u) ins.writesR10 = true;
            if (regFull == 0u) ins.writesRax = true;
            return ins;
        case 0x01u: case 0x09u: case 0x21u: case 0x29u: case 0x31u: // ALU r/m, r
            ins.len = pos + 1 + ml;
            if (mod == 3u) {
                if (rmFull == 10u) ins.writesR10 = true;
                if (rmFull == 0u) ins.writesRax = true;
            }
            return ins;
        case 0x03u: case 0x0Bu: case 0x23u: case 0x2Bu: case 0x33u: // ALU r, r/m
            ins.len = pos + 1 + ml;
            if (regFull == 10u) ins.writesR10 = true;
            if (regFull == 0u) ins.writesRax = true;
            return ins;
        case 0x39u: case 0x3Bu: case 0x84u: case 0x85u: // cmp / test
            ins.len = pos + 1 + ml;
            if (regFull == 0u || (mod == 3u && rmFull == 0u)) ins.consumesRax = true;
            return ins;
        case 0x81u: // ALU r/m, imm32
            if (rem < 1 + ml + 4) return ins;
            ins.len = pos + 1 + ml + 4;
            if (reg == 7u && mod == 3u && rmFull == 0u) ins.consumesRax = true;
            return ins;
        case 0x83u: // ALU r/m, imm8
            if (rem < 1 + ml + 1) return ins;
            ins.len = pos + 1 + ml + 1;
            if (reg == 7u && mod == 3u && rmFull == 0u) ins.consumesRax = true;
            return ins;
        case 0xC7u: // mov r/m, imm32
            if (reg != 0u || rem < 1 + ml + 4) return ins;
            ins.len = pos + 1 + ml + 4;
            if (mod == 3u) {
                if (rmFull == 10u) ins.writesR10 = true;
                if (rmFull == 0u) ins.writesRax = true;
            }
            return ins;
        case 0xC1u: // shift r/m, imm8
            if (reg == 6u || rem < 1 + ml + 1) return ins;
            ins.len = pos + 1 + ml + 1;
            return ins;
        case 0xD1u: case 0xD3u: // shift r/m, 1 / cl
            if (reg == 6u) return ins;
            ins.len = pos + 1 + ml;
            return ins;
        case 0xF7u: // not / neg / test imm32
            if (reg == 2u || reg == 3u) { ins.len = pos + 1 + ml; return ins; }
            if (reg == 0u && rem >= 1 + ml + 4) {
                ins.len = pos + 1 + ml + 4;
                if (mod == 3u && rmFull == 0u) ins.consumesRax = true;
            }
            return ins;
        case 0xFFu:
            if (reg == 0u || reg == 1u) { ins.len = pos + 1 + ml; return ins; } // inc/dec
            if (reg == 4u && (!hasRex || (rex & 0x0Eu) == 0)) {
                ins.len = pos + 1 + ml;
                ins.isIndirectJmp = true;
                return ins;
            }
            if (reg == 6u && (!hasRex || (rex & 0x0Eu) == 0)) {
                ins.len = pos + 1 + ml;
                ins.isPush = true;
                return ins;
            }
            return ins;
        default:
            return ins;
    }
}
} // namespace

uint32_t ScoreHighConfidenceDirectSyscallSite(const uint8_t* bytes,
                                              size_t len,
                                              size_t syscallOffset) noexcept {
    if (!bytes || syscallOffset + 2 >= len) return 0;
    if (bytes[syscallOffset] != 0x0Fu || bytes[syscallOffset + 1] != 0x05u) return 0;

    const size_t afterStart = syscallOffset + 2;
    const uint8_t* after = bytes + afterStart;
    const size_t afterAvail = len - afterStart;
    if (!LooksLikeDirectSyscallFollowBytes(after, afterAvail)) return 0;

    // 1. Canonical / Hell's Gate / SysWhispers / inline x64 syscall stub:
    //    `mov r10, rcx` (`4C 8B D1` or `49 89 CA`) within 32 bytes before `0F 05`.
    const size_t preWindowStart = syscallOffset > 32u ? (syscallOffset - 32u) : 0u;
    bool hasMovR10Rcx = false;
    bool hasPlausibleSsnImm = false;
    for (size_t k = preWindowStart; k + 3 <= syscallOffset; ++k) {
        if ((bytes[k] == 0x4Cu && bytes[k + 1] == 0x8Bu && bytes[k + 2] == 0xD1u) ||
            (bytes[k] == 0x49u && bytes[k + 1] == 0x89u && bytes[k + 2] == 0xCAu)) {
            hasMovR10Rcx = true;
        }
        if (k + 5 <= syscallOffset && bytes[k] == 0xB8u) {
            const uint32_t imm = readLeU32(bytes + k + 1);
            if (imm > 0u && imm < 0x0800u) hasPlausibleSsnImm = true;
        }
    }
    if (hasMovR10Rcx) {
        // Reject wild random `E9 rel32` jumps outside +/-64 MiB.
        if (after[0] == 0xE9u) {
            if (afterAvail < 5) return 0;
            const int64_t rel = static_cast<int32_t>(readLeU32(after + 1));
            if (rel < -(64LL << 20) || rel > (64LL << 20)) return 0;
        }
        uint32_t score = 115;
        if (hasPlausibleSsnImm) score += 25;
        if (after[0] == 0xC3u ||
            (afterAvail >= 2 && after[0] == 0x85u && after[1] == 0xC0u) ||
            (afterAvail >= 5 && after[0] == 0x48u && after[1] == 0x83u &&
             after[2] == 0xC4u && after[4] == 0xC3u)) {
            score += 20;
        }
        return score;
    }

    // 2. Obfuscated / VMProtect VMSyscall VM exit-entry handler:
    //    Step forward from `syscallOffset + 2`, following up to 3 in-bounds `EB`/`E9`
    //    unconditional jumps, requiring strictly clean GPR/stack x64 instructions
    //    that save/consume `RAX` (e.g. `push rax` + VM frame pushes, `mov [rsp+..], rax`,
    //    `test eax, eax`, or `ret`).
    size_t cur = afterStart;
    size_t postSteps = 0;
    size_t jmpHops = 0;
    size_t postPushCount = 0;
    bool postSavesRax = false;
    bool postConsumesRax = false;
    bool postTerminatedCleanly = false;
    std::array<size_t, 8> visited{};
    size_t visitedCount = 0;

    while (postSteps < 7 && cur < len) {
        bool seen = false;
        for (size_t v = 0; v < visitedCount; ++v)
            if (visited[v] == cur) { seen = true; break; }
        if (seen) break;
        if (visitedCount < visited.size()) visited[visitedCount++] = cur;

        const CleanX64Ins ins = decodeCleanX64GprIns(bytes + cur, len - cur);
        if (ins.len == 0) return 0;
        ++postSteps;
        if (ins.isPush || ins.isPushfq) ++postPushCount;
        if (ins.savesRaxToMem) postSavesRax = true;
        if (ins.consumesRax) postConsumesRax = true;
        if (ins.isRet) {
            postTerminatedCleanly = true;
            break;
        }
        if (ins.isIndirectJmp) {
            postTerminatedCleanly = postSteps >= 3;
            break;
        }
        if (ins.isJmp) {
            if (++jmpHops > 3) break;
            const int64_t nextOff = static_cast<int64_t>(cur + ins.len) + ins.jmpDisp;
            if (nextOff < 0 || static_cast<uint64_t>(nextOff) >= len) return 0;
            cur = static_cast<size_t>(nextOff);
            continue;
        }
        cur += ins.len;
    }

    const bool postValid =
        (postTerminatedCleanly || postSteps >= 5) &&
        (postTerminatedCleanly || postConsumesRax ||
         (postSavesRax && postPushCount >= 2) ||
         (postSavesRax && postSteps >= 5));
    if (!postValid) return 0;

    // 3. Verify a clean backward-aligned GPR/stack instruction sequence landing
    //    exact-to-byte at `syscallOffset` with explicit `R10` setup or VM register-frame pops.
    const size_t maxBack = std::min<size_t>(syscallOffset, 24u);
    uint32_t bestPreScore = 0;
    for (size_t back = 4; back <= maxBack; ++back) {
        size_t p = syscallOffset - back;
        size_t insCount = 0;
        size_t popCount = 0;
        bool writesR10 = false;
        bool writesRax = false;
        bool sawPopfq = false;
        bool exact = true;
        while (p < syscallOffset) {
            const CleanX64Ins ins = decodeCleanX64GprIns(bytes + p, syscallOffset - p);
            if (ins.len == 0 || ins.isJmp || ins.isIndirectJmp || ins.isRet) {
                exact = false;
                break;
            }
            ++insCount;
            if (ins.isPop) ++popCount;
            if (ins.isPopfq) sawPopfq = true;
            if (ins.writesR10) writesR10 = true;
            if (ins.writesRax) writesRax = true;
            p += ins.len;
        }
        if (!exact || p != syscallOffset || insCount < 3) continue;

        const bool strongFrame =
            (writesR10 && (writesRax || hasPlausibleSsnImm || popCount >= 1)) ||
            (popCount >= 3 && (writesR10 || writesRax || sawPopfq));
        if (strongFrame) {
            const uint32_t sc = 85u +
                static_cast<uint32_t>(std::min<size_t>(25u, (popCount + postPushCount) * 4u)) +
                (writesR10 ? 12u : 0u) +
                (postSavesRax ? 8u : 0u);
            if (sc > bestPreScore) bestPreScore = sc;
        }
    }
    return bestPreScore;
}

std::vector<HighConfidenceDirectSyscall> FindHighConfidenceDirectSyscalls(
    uint64_t baseVa,
    const uint8_t* bytes,
    size_t len,
    size_t maxResults) {
    std::vector<HighConfidenceDirectSyscall> found;
    if (!bytes || len < 6 || !maxResults) return found;
    for (size_t i = 0; i + 2 < len; ++i) {
        if (bytes[i] == 0x0Fu && bytes[i + 1] == 0x05u) {
            const uint32_t score = ScoreHighConfidenceDirectSyscallSite(bytes, len, i);
            if (score > 0 && i <= std::numeric_limits<uint64_t>::max() - baseVa) {
                found.push_back({ baseVa + i, score });
            }
        }
    }
    std::stable_sort(found.begin(), found.end(),
                     [](const HighConfidenceDirectSyscall& a,
                        const HighConfidenceDirectSyscall& b) {
                         return a.score > b.score;
                     });
    if (found.size() > maxResults) found.resize(maxResults);
    return found;
}

bool NxPageRearmState::begin(uint32_t tid, uint64_t pageBase,
                             uint64_t ownerImageBase,
                             uint8_t stepsOnPage) noexcept {
    constexpr size_t kPendingThreadCap = 4096;
    if (!tid || !pageBase || find(tid) || pending_.size() >= kPendingThreadCap) return false;
    try {
        pending_.push_back({ tid, pageBase, ownerImageBase, stepsOnPage });
        return true;
    } catch (...) {
        return false;
    }
}

const PendingNxPageRearm* NxPageRearmState::find(uint32_t tid) const noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingNxPageRearm& pending) {
                               return pending.tid == tid;
                           });
    return it == pending_.end() ? nullptr : &*it;
}

bool NxPageRearmState::hasPage(uint64_t pageBase) const noexcept {
    return std::any_of(pending_.begin(), pending_.end(),
                       [pageBase](const PendingNxPageRearm& pending) {
                           return pending.pageBase == pageBase;
                       });
}

std::optional<PendingNxPageRearm> NxPageRearmState::take(uint32_t tid) noexcept {
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [tid](const PendingNxPageRearm& pending) {
                               return pending.tid == tid;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingNxPageRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingNxPageRearm> NxPageRearmState::takeOwner(
    uint64_t ownerImageBase) noexcept {
    if (!ownerImageBase) return std::nullopt;
    auto it = std::find_if(pending_.begin(), pending_.end(),
                           [ownerImageBase](const PendingNxPageRearm& pending) {
                               return pending.ownerImageBase == ownerImageBase;
                           });
    if (it == pending_.end()) return std::nullopt;
    PendingNxPageRearm result = *it;
    pending_.erase(it);
    return result;
}

std::optional<PendingNxPageRearm> NxPageRearmState::takeAny() noexcept {
    if (pending_.empty()) return std::nullopt;
    PendingNxPageRearm result = pending_.back();
    pending_.pop_back();
    return result;
}

bool ParsePinnedDirectSyscallRvas(std::string_view text,
                                  std::vector<uint64_t>& out,
                                  std::string* error) {
    out.clear();
    if (error) error->clear();
    auto isSep = [](unsigned char c) {
        return c == ',' || c == ';' || std::isspace(c) != 0;
    };
    size_t pos = 0;
    while (pos < text.size()) {
        while (pos < text.size() && isSep(static_cast<unsigned char>(text[pos]))) ++pos;
        if (pos >= text.size()) break;
        size_t end = pos;
        while (end < text.size() && !isSep(static_cast<unsigned char>(text[end]))) ++end;
        std::string_view tok = text.substr(pos, end - pos);
        pos = end;

        // Strip optional "main+" or leading "+" prefix (case-insensitive for "main+").
        if (tok.size() >= 5) {
            bool isMainPlus =
                (tok[0] == 'm' || tok[0] == 'M') &&
                (tok[1] == 'a' || tok[1] == 'A') &&
                (tok[2] == 'i' || tok[2] == 'I') &&
                (tok[3] == 'n' || tok[3] == 'N') &&
                tok[4] == '+';
            if (isMainPlus) tok.remove_prefix(5);
        }
        if (!tok.empty() && tok[0] == '+') tok.remove_prefix(1);
        if (tok.size() >= 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X'))
            tok.remove_prefix(2);
        if (tok.empty() || tok.size() > 16) {
            if (error) *error = "invalid hex RVA token (expected e.g. 0x2FF2313)";
            out.clear();
            return false;
        }
        uint64_t val = 0;
        for (char ch : tok) {
            uint64_t digit = 0;
            if (ch >= '0' && ch <= '9') digit = static_cast<uint64_t>(ch - '0');
            else if (ch >= 'a' && ch <= 'f') digit = static_cast<uint64_t>(10 + ch - 'a');
            else if (ch >= 'A' && ch <= 'F') digit = static_cast<uint64_t>(10 + ch - 'A');
            else {
                if (error) *error = "invalid hex digit in pinned direct-syscall RVA";
                out.clear();
                return false;
            }
            val = (val << 4) | digit;
        }
        if (val == 0) {
            if (error) *error = "pinned direct-syscall RVA must be non-zero";
            out.clear();
            return false;
        }
        if (std::find(out.begin(), out.end(), val) != out.end()) continue;
        if (out.size() >= 3) {
            if (error) *error = "at most 3 pinned direct-syscall RVAs fit alongside entry BP";
            out.clear();
            return false;
        }
        out.push_back(val);
    }
    return true;
}

std::string FormatPinnedDirectSyscallRvas(const std::vector<uint64_t>& rvas) {
    std::string out;
    char buf[32]{};
    for (size_t i = 0; i < rvas.size(); ++i) {
        if (i) out += ", ";
        std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(rvas[i]));
        out += buf;
    }
    return out;
}

SyntheticClock::SyntheticClock(SyntheticClockConfig config) { reset(config); }

void SyntheticClock::reset(SyntheticClockConfig config) {
    if (!config.qpcFrequency) config.qpcFrequency = 10'000'000;
    if (!config.qpcQuantum) config.qpcQuantum = 1;
    if (!config.tscQuantum) config.tscQuantum = 1;
    config_ = config;
    elapsedQpcTicks_ = 0;
}

void SyntheticClock::advanceRunningQpcTicks(uint64_t ticks) {
    elapsedQpcTicks_ = saturatingAdd(elapsedQpcTicks_, ticks);
}

void SyntheticClock::advanceQueryQuantum() {
    elapsedQpcTicks_ = saturatingAdd(elapsedQpcTicks_, config_.qpcQuantum);
}

uint64_t SyntheticClock::nextQpc() {
    const uint64_t result = saturatingAdd(config_.qpcStart, elapsedQpcTicks_);
    advanceQueryQuantum();
    return result;
}

uint64_t SyntheticClock::nextSystemTime100ns() {
    // All time sources sample one shared virtual elapsed timeline. Thus an RDTSC
    // query advances subsequent QPC/system-time results rather than maintaining
    // three independently detectable counters.
    const uint64_t elapsed = elapsedQpcTicks_;
    uint64_t delta100ns = 0;
    if (config_.qpcFrequency) {
        const uint64_t whole = elapsed / config_.qpcFrequency;
        const uint64_t rem = elapsed % config_.qpcFrequency;
        const uint64_t wholePart = whole > std::numeric_limits<uint64_t>::max() / 10'000'000ULL
                                 ? std::numeric_limits<uint64_t>::max()
                                 : whole * 10'000'000ULL;
        const uint64_t remScaled = rem > std::numeric_limits<uint64_t>::max() / 10'000'000ULL
                                 ? std::numeric_limits<uint64_t>::max()
                                 : rem * 10'000'000ULL;
        delta100ns = saturatingAdd(wholePart, remScaled / config_.qpcFrequency);
    }
    const uint64_t result = saturatingAdd(config_.systemTimeStart100ns, delta100ns);
    advanceQueryQuantum();
    return result;
}

RdtscValue SyntheticClock::nextTsc(bool rdtscp) {
    uint64_t tscDelta = 0;
    if (elapsedQpcTicks_ &&
        config_.tscQuantum <= std::numeric_limits<uint64_t>::max() / elapsedQpcTicks_) {
        tscDelta = (elapsedQpcTicks_ * config_.tscQuantum) / config_.qpcQuantum;
    } else if (elapsedQpcTicks_) {
        // The production values stay on the exact integer path for many days.
        // Keep hostile/test configurations bounded instead of overflowing.
        const long double scaled = static_cast<long double>(elapsedQpcTicks_) *
                                   static_cast<long double>(config_.tscQuantum) /
                                   static_cast<long double>(config_.qpcQuantum);
        tscDelta = scaled >= static_cast<long double>(std::numeric_limits<uint64_t>::max())
                 ? std::numeric_limits<uint64_t>::max()
                 : static_cast<uint64_t>(scaled);
    }
    const uint64_t value = saturatingAdd(config_.tscStart, tscDelta);
    advanceQueryQuantum();
    RdtscValue out;
    out.eax = static_cast<uint32_t>(value);
    out.edx = static_cast<uint32_t>(value >> 32);
    out.ecx = rdtscp ? config_.rdtscpAux : 0;
    return out;
}

AntiDebugCapabilityReport BuildAntiDebugCapabilityReport(const AntiDebugPolicy& p) {
    AntiDebugCapabilityReport r;
    if (!p.enabled()) {
        r.userModeCoverage.push_back("concealment is off (default)");
    } else {
        if (p.hideBeingDebugged) {
            r.userModeCoverage.push_back(
                "reversible PEB.BeingDebugged concealment with wake-mediated Pause/Detach");
        }
        if (p.normalizePeb) {
            r.userModeCoverage.push_back("reversible PEB.NtGlobalFlag normalization");
            if (!p.hideBeingDebugged) {
                r.userModeCoverage.push_back(
                    "PEB.BeingDebugged remains visible to preserve Windows initial-break/Pause/Detach controls");
            }
        }
        if (p.hardwareEntryBreakpoint) {
            r.userModeCoverage.push_back(
                "byte-clean hardware execute entry breakpoint (preserves packed stub CRC)");
        }
        if (p.preserveCodeIntegrity) {
            r.userModeCoverage.push_back(
                "byte-clean protector mode (no INT3 patches in ntdll.dll or target code; preserves VMProtect/Themida memory-integrity CRCs)");
        }
        if (p.byteCleanNtdllDrHooks) {
            r.userModeCoverage.push_back(
                "byte-clean DR0-DR3 traps on ntdll syscall stubs (NtQueryInformationProcess, NtQueryObject DebugObject, NtContinue/KiUserExceptionDispatcher DR masking, NtGetContextThread)");
        }
        if (!p.pinnedDirectSyscallRvas.empty()) {
            r.userModeCoverage.push_back(
                "pinned DR0-DR3 hardware execute traps on " +
                std::to_string(p.pinnedDirectSyscallRvas.size()) +
                " main-image direct-syscall RVA(s) (0 page faults, survives VirtualProtect)");
        }
        if (p.interceptDirectSyscalls) {
            r.userModeCoverage.push_back(
                "byte-clean x64 direct-syscall (0F 05) interception via NX-only pages (zero data-read faults) + DR0-DR3 hardware promotion");
        }
        if (p.normalizeProcessHeap) r.userModeCoverage.push_back("reversible process-heap debug-flag normalization");
        if (!p.preserveCodeIntegrity &&
            (p.hideProcessDebugQueries || p.hideKernelDebuggerQuery || p.acceptThreadHideRequests ||
             p.neutralizeInvalidHandleClose))
            r.userModeCoverage.push_back("breakpoint-mediated selected ntdll anti-debug calls");
        if (p.neutralizeInvalidHandleClose)
            r.userModeCoverage.push_back("first-chance STATUS_INVALID_HANDLE concealment for NtClose / direct-syscall probes");
        if ((!p.preserveCodeIntegrity || p.usesDirectSyscallMediation()) && p.maskDebugRegisters)
            r.userModeCoverage.push_back("NtGet/SetContextThread debug-register mediation with owned DR re-arm");
        if (!p.preserveCodeIntegrity && p.syntheticClock)
            r.userModeCoverage.push_back(
                "session-seeded, target-run-time-accounted QPC/system-time virtualization");
        if (!p.preserveCodeIntegrity && p.rdtsc != RdtscInterception::Off)
            r.userModeCoverage.push_back(
                "software traps only at recursively reachable, loader-proven RDTSC/RDTSCP instruction starts");
    }

    // Be explicit: these guarantees cannot truthfully be made by a Win32 debugger
    // and are out of scope for this tool.
    r.beyondUserMode = {
        "trap every RDTSC/RDTSCP, including generated/self-modifying code, without patching target bytes",
        "virtualize KUSER_SHARED_DATA time reads or intercept dynamically generated direct syscalls on unguarded private pages",
        "eliminate the one-instruction restore/single-step/re-arm window used for ntdll pass-through calls",
        "hide kernel debug objects, debug ports, process instrumentation and debugger event side effects",
        "make debug-register state invisible to kernel-mode code and cross-process/kernel inspections",
        "provide instruction-perfect time across every core/thread and every timing source",
    };
    return r;
}

bool AddAntiDebugWarning(AntiDebugSessionStats& stats, std::string warning, size_t cap) {
    // The caller may be inspecting hostile module metadata. Keep both cardinality
    // and per-message storage bounded before the snapshot is copied to the UI.
    cap = std::min(cap, kAntiDebugWarningCap);
    constexpr size_t kMessageCap = 256;
    if (warning.size() > kMessageCap) {
        warning.resize(kMessageCap - 3);
        warning += "...";
    }
    if (std::find(stats.warnings.begin(), stats.warnings.end(), warning) != stats.warnings.end()) {
        ++stats.warningsDeduplicated;
        return false;
    }
    if (!cap || stats.warnings.size() >= cap) {
        ++stats.warningsDropped;
        return false;
    }
    stats.warnings.push_back(std::move(warning));
    return true;
}

void RecordDirectSyscallEvent(AntiDebugSessionStats& stats,
                              DirectSyscallEventSummary event,
                              size_t cap) {
    cap = std::min(cap, kDirectSyscallRecentEventCap);
    if (!cap) return;
    for (auto& existing : stats.recentDirectSyscalls) {
        if (existing.va == event.va && existing.ssn == event.ssn &&
            existing.infoClass == event.infoClass && existing.concealed == event.concealed) {
            ++existing.count;
            existing.viaDr = existing.viaDr || event.viaDr;
            if (!event.reason.empty()) existing.reason = std::move(event.reason);
            return;
        }
    }
    if (stats.recentDirectSyscalls.size() >= cap) {
        stats.recentDirectSyscalls.erase(stats.recentDirectSyscalls.begin());
    }
    if (event.count == 0) event.count = 1;
    stats.recentDirectSyscalls.push_back(std::move(event));
}

uint64_t ComputeStealthHostSeed(std::string_view executablePathUtf8) noexcept {
    uint64_t h = 14695981039346656037ull;
    for (unsigned char c : executablePathUtf8) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
        if (c == '/') c = '\\';
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ull;
    }
    return h ? h : 0x9E3779B97F4A7C15ull;
}

std::string BuildStealthHostExecutableName(uint64_t seed) noexcept {
    // Mix the 64-bit seed down to a deterministic 32-bit suffix so repeated
    // launches from the same install reuse one neutral %TEMP% host filename.
    uint64_t z = (seed ? seed : 0x9E3779B97F4A7C15ull) + 0x9E3779B97F4A7C15ull;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
    z ^= (z >> 31);
    const uint32_t tag = static_cast<uint32_t>(z ^ (z >> 32));
    static constexpr char kHex[] = "0123456789ABCDEF";
    std::string name = "WinWorkspaceHost_";
    name.reserve(name.size() + 8 + 4);
    for (int shift = 28; shift >= 0; shift -= 4)
        name.push_back(kHex[(tag >> shift) & 0xFu]);
    name += ".exe";
    return name;
}

std::string BuildStealthWindowTitle(uint64_t /*seed*/) noexcept {
    return "Workspace Host";
}

bool ContainsDebuggerSignatureToken(std::string_view text) noexcept {
    if (text.empty()) return false;
    std::string lower;
    lower.reserve(text.size());
    for (unsigned char c : text) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
        lower.push_back(static_cast<char>(c));
    }
    static constexpr std::string_view kTokens[] = {
        "disasm",
        "x64dbg",
        "x32dbg",
        "ollydbg",
        "windbg",
        "ida64",
        "ida.exe",
        "cheatengine",
        "processhacker",
        "ghidra",
        "radare",
        "cutter",
    };
    for (std::string_view tok : kTokens) {
        if (lower.find(tok) != std::string::npos) return true;
    }
    return false;
}

bool IsObfuscatedStealthProcessName(std::string_view exePathOrLeaf) noexcept {
    const size_t slash = exePathOrLeaf.find_last_of("/\\");
    const std::string_view leaf =
        slash == std::string_view::npos ? exePathOrLeaf : exePathOrLeaf.substr(slash + 1);
    if (leaf.empty()) return false;
    if (ContainsDebuggerSignatureToken(leaf)) return false;
    std::string lower;
    lower.reserve(leaf.size());
    for (unsigned char c : leaf) {
        if (c >= 'A' && c <= 'Z') c = static_cast<unsigned char>(c + ('a' - 'A'));
        lower.push_back(static_cast<char>(c));
    }
    if (lower.find("debug") != std::string::npos || lower.find("dbg") != std::string::npos)
        return false;
    return true;
}

std::vector<StaticAntiDebugFinding> ScanStaticAntiDebugFindings(
    const BinaryFile& binary,
    const AntiDebugPolicy& policy,
    size_t maxFindings,
    bool stealthModeActive) {

    std::vector<StaticAntiDebugFinding> out;
    if (!binary.loaded() || !maxFindings) return out;

    auto lowerAscii = [](std::string_view s) {
        std::string r(s.size(), '\0');
        for (size_t i = 0; i < s.size(); ++i)
            r[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(s[i])));
        return r;
    };

    auto push = [&](StaticAntiDebugFinding f) {
        if (out.size() < maxFindings) out.push_back(std::move(f));
    };

    // 1. Static imports
    for (const auto& im : binary.imports()) {
        if (out.size() >= maxFindings) break;
        const std::string ln = lowerAscii(im.name);
        if (ln == "isdebuggerpresent") {
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "PEB Flag",
                   "Reads PEB.BeingDebugged via kernel32!IsDebuggerPresent.",
                   policy.hideBeingDebugged,
                   policy.hideBeingDebugged ? "Concealed by PEB BeingDebugged normalization."
                                            : "Enable 'Hide PEB BeingDebugged' to conceal." });
        } else if (ln == "checkremotedebuggerpresent" || ln == "ntqueryinformationprocess") {
            const bool cov = policy.hideProcessDebugQueries &&
                             (!policy.preserveCodeIntegrity || policy.usesDirectSyscallMediation());
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Process Query",
                   "Queries DebugPort / DebugObjectHandle / DebugFlags.",
                   cov,
                   cov ? "Concealed by process debug-query mediation."
                       : "Enable 'Hide process debug queries' (with DR/syscall or ntdll hooks)." });
        } else if (ln == "ntquerysysteminformation") {
            const bool cov = policy.hideKernelDebuggerQuery &&
                             (!policy.preserveCodeIntegrity || policy.usesDirectSyscallMediation());
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "System Query",
                   "May query SystemKernelDebuggerInformation (class 35) or enumerate running processes.",
                   cov,
                   cov ? "Concealed by kernel-debugger query mediation."
                       : "Enable 'Hide kernel-debugger system query'." });
        } else if (ln == "ntsetinformationthread" || ln == "ntqueryinformationthread") {
            const bool cov = policy.acceptThreadHideRequests &&
                             (!policy.preserveCodeIntegrity || policy.usesDirectSyscallMediation());
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Thread Hide",
                   "Can invoke ThreadHideFromDebugger (class 17) to detach events.",
                   cov,
                   cov ? "Neutralized by ThreadHideFromDebugger mediation."
                       : "Enable 'Accept ThreadHideFromDebugger without losing control'." });
        } else if (ln == "ntclose" || ln == "closehandle") {
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Handle Probe",
                   "Invalid-handle close raises 0xC0000008 under a debugger.",
                   policy.neutralizeInvalidHandleClose,
                   policy.neutralizeInvalidHandleClose ? "Neutralized by invalid-handle close handler."
                                                       : "Enable 'Neutralize invalid-handle close probes'." });
        } else if (ln == "ntgetcontextthread" || ln == "getthreadcontext") {
            const bool cov = policy.maskDebugRegisters &&
                             (!policy.preserveCodeIntegrity || policy.usesDirectSyscallMediation());
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Debug Registers",
                   "Can inspect DR0-DR7 hardware breakpoint registers.",
                   cov,
                   cov ? "Masked by DR0-DR7 context mediation."
                       : "Enable 'Mask target-visible DR0-DR7 context queries'." });
        } else if (ln == "queryperformancecounter" || ln == "ntqueryperformancecounter" ||
                   ln == "gettickcount" || ln == "gettickcount64") {
            const bool cov = policy.syntheticClock && !policy.preserveCodeIntegrity;
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Timing Check",
                   "Timing API frequently used to detect single-step or breakpoint stalls.",
                   cov,
                   cov ? "Smoothed by synthetic monotonic clock."
                       : "Enable 'Synthetic monotonic QPC and system time' (non-CRC mode)." });
        } else if (ln == "outputdebugstringa" || ln == "outputdebugstringw") {
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Debug Output",
                   "OutputDebugString can be used as a legacy debugger-presence probe.",
                   false,
                   "Observed via debugger event loop; no automatic suppression." });
        } else if (ln == "createtoolhelp32snapshot" || ln == "process32first" ||
                   ln == "process32firstw" || ln == "process32next" || ln == "process32nextw" ||
                   ln == "enumprocesses" || ln == "k32enumprocesses" ||
                   ln == "queryfullprocessimagenamea" || ln == "queryfullprocessimagenamew" ||
                   ln == "getmodulebasenamea" || ln == "getmodulebasenamew" ||
                   ln == "k32getmodulebasenamea" || ln == "k32getmodulebasenamew" ||
                   ln == "getprocessimagefilenamea" || ln == "getprocessimagefilenamew") {
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Process Scan",
                   "Enumerates running process image names to detect active disassemblers or debuggers.",
                   stealthModeActive,
                   stealthModeActive
                       ? "Concealed by Stealth Mode process-name obfuscation (neutral host .exe)."
                       : "Enable 'Stealth Mode' in Settings to obfuscate process naming during analysis." });
        } else if (ln == "findwindowa" || ln == "findwindoww" ||
                   ln == "findwindowexa" || ln == "findwindowexw" ||
                   ln == "enumwindows" || ln == "getwindowtexta" || ln == "getwindowtextw" ||
                   ln == "getclassnamea" || ln == "getclassnamew") {
            push({ im.addressKnown ? im.iatVA : 0, im.addressKnown,
                   im.name, "Window Scan",
                   "Scans top-level window classes or titles for known debugger/disassembler UI signatures.",
                   stealthModeActive,
                   stealthModeActive
                       ? "Concealed by Stealth Mode neutral window identity & suppressed UI branding."
                       : "Enable 'Stealth Mode' in Settings to hide debugger window titles and UI signatures." });
        }
    }

    // 2. Bounded scan of sections for PEB reads, RDTSC/RDTSCP, direct 0F 05 syscalls,
    //    and embedded ASCII / UTF-16LE debugger signature strings.
    struct SignaturePattern {
        std::string_view lowerToken;
        const char* label;
    };
    static constexpr SignaturePattern kDebuggerSignatures[] = {
        { "disasmstudio",  "\"DisasmStudio\" signature" },
        { "x64dbg",        "\"x64dbg\" signature" },
        { "x32dbg",        "\"x32dbg\" signature" },
        { "ollydbg",       "\"OllyDbg\" signature" },
        { "windbg",        "\"WinDbg\" signature" },
        { "ida64.exe",     "\"ida64.exe\" signature" },
        { "cheatengine",   "\"CheatEngine\" signature" },
        { "processhacker", "\"ProcessHacker\" signature" },
    };

    constexpr size_t kMaxBytesPerSection = 2u * 1024u * 1024u;
    size_t pebHits = 0, rdtscHits = 0, sigHits = 0;
    for (const auto& sec : binary.sections()) {
        if (out.size() >= maxFindings) break;
        size_t avail = 0;
        const uint64_t secVa = binary.imageBase() + sec.virtualAddress;
        const uint8_t* ptr = binary.ptrFromVA(secVa, avail);
        if (!ptr || !avail) continue;
        const size_t scanLen = std::min(avail, kMaxBytesPerSection);
        // Skip high-entropy (>= 7.2) encrypted/packed sections so 80+ MB protector
        // sections neither stall dialog opening nor emit random-byte 0F 05 / 0F 31 hits.
        if (scanLen >= 4096 && sec.name != ".text" && sec.name != "CODE" &&
            sec.name != ".rdata" && sec.name != ".data") {
            const size_t sampleLen = std::min<size_t>(scanLen, 65536u);
            std::array<uint32_t, 256> freq{};
            for (size_t k = 0; k < sampleLen; ++k) ++freq[ptr[k]];
            double entropy = 0.0;
            const double inv = 1.0 / static_cast<double>(sampleLen);
            for (uint32_t c : freq) {
                if (!c) continue;
                const double p = static_cast<double>(c) * inv;
                entropy -= p * std::log2(p);
            }
            if (entropy >= 7.2) continue;
        }

        if (sigHits < 16 && out.size() < maxFindings) {
            for (size_t i = 0; i + 6 <= scanLen && sigHits < 16 && out.size() < maxFindings; ++i) {
                unsigned char c0 = ptr[i];
                if (c0 >= 'A' && c0 <= 'Z') c0 = static_cast<unsigned char>(c0 + ('a' - 'A'));
                if (c0 != 'd' && c0 != 'x' && c0 != 'o' && c0 != 'w' &&
                    c0 != 'i' && c0 != 'c' && c0 != 'p') {
                    continue;
                }
                for (const auto& pat : kDebuggerSignatures) {
                    const size_t n = pat.lowerToken.size();
                    if (c0 != static_cast<unsigned char>(pat.lowerToken[0])) continue;
                    // Check ASCII match
                    if (i + n <= scanLen) {
                        bool matchAscii = true;
                        for (size_t k = 1; k < n; ++k) {
                            unsigned char ck = ptr[i + k];
                            if (ck >= 'A' && ck <= 'Z') ck = static_cast<unsigned char>(ck + ('a' - 'A'));
                            if (ck != static_cast<unsigned char>(pat.lowerToken[k])) {
                                matchAscii = false;
                                break;
                            }
                        }
                        if (matchAscii) {
                            ++sigHits;
                            push({ secVa + i, true,
                                   std::string(pat.label) + " (ASCII)", "Debugger Signature",
                                   "Embedded debugger/disassembler process or window signature literal scanned by anti-analysis checks.",
                                   stealthModeActive,
                                   stealthModeActive
                                       ? "Concealed by Stealth Mode process-name obfuscation and signature suppression."
                                       : "Enable 'Stealth Mode' in Settings to obfuscate process naming and hide debugger signatures." });
                            i += n - 1;
                            break;
                        }
                    }
                    // Check UTF-16LE match
                    if (i + n * 2 <= scanLen && ptr[i + 1] == 0u) {
                        bool matchWide = true;
                        for (size_t k = 1; k < n; ++k) {
                            if (ptr[i + k * 2 + 1] != 0u) { matchWide = false; break; }
                            unsigned char ck = ptr[i + k * 2];
                            if (ck >= 'A' && ck <= 'Z') ck = static_cast<unsigned char>(ck + ('a' - 'A'));
                            if (ck != static_cast<unsigned char>(pat.lowerToken[k])) {
                                matchWide = false;
                                break;
                            }
                        }
                        if (matchWide) {
                            ++sigHits;
                            push({ secVa + i, true,
                                   std::string(pat.label) + " (UTF-16)", "Debugger Signature",
                                   "Embedded wide-character debugger/disassembler process or window signature literal.",
                                   stealthModeActive,
                                   stealthModeActive
                                       ? "Concealed by Stealth Mode process-name obfuscation and signature suppression."
                                       : "Enable 'Stealth Mode' in Settings to obfuscate process naming and hide debugger signatures." });
                            i += n * 2 - 1;
                            break;
                        }
                    }
                }
            }
        }

        if (!sec.executable) continue;

        for (size_t i = 0; i + 2 <= scanLen && out.size() < maxFindings; ++i) {
            // x64 PEB read: 65 48 8B .. 60 (e.g. mov rax, gs:[0x60])
            if (binary.is64Bit() && pebHits < 8 && i + 9 <= scanLen &&
                ptr[i] == 0x65u && ptr[i + 1] == 0x48u && ptr[i + 2] == 0x8Bu &&
                ptr[i + 3] == 0x04u && ptr[i + 4] == 0x25u &&
                ptr[i + 5] == 0x60u && ptr[i + 6] == 0x00u && ptr[i + 7] == 0x00u && ptr[i + 8] == 0x00u) {
                ++pebHits;
                const bool cov = policy.hideBeingDebugged && policy.normalizePeb;
                push({ secVa + i, true,
                       "gs:[0x60] PEB read", "PEB Direct Read",
                       "Direct x64 Thread Environment Block -> PEB access (BeingDebugged / NtGlobalFlag / ProcessHeap).",
                       cov,
                       cov ? "Covered by PEB BeingDebugged + NtGlobalFlag normalization."
                           : "Enable PEB BeingDebugged & NtGlobalFlag normalization." });
                i += 8;
                continue;
            }
            // x86 PEB read: 64 A1 30 00 00 00 (mov eax, fs:[0x30])
            if (!binary.is64Bit() && pebHits < 8 && i + 6 <= scanLen &&
                ptr[i] == 0x64u && ptr[i + 1] == 0xA1u &&
                ptr[i + 2] == 0x30u && ptr[i + 3] == 0x00u && ptr[i + 4] == 0x00u && ptr[i + 5] == 0x00u) {
                ++pebHits;
                const bool cov = policy.hideBeingDebugged && policy.normalizePeb;
                push({ secVa + i, true,
                       "fs:[0x30] PEB read", "PEB Direct Read",
                       "Direct x86 TEB -> PEB access (BeingDebugged / NtGlobalFlag / ProcessHeap).",
                       cov,
                       cov ? "Covered by PEB BeingDebugged + NtGlobalFlag normalization."
                           : "Enable PEB BeingDebugged & NtGlobalFlag normalization." });
                i += 5;
                continue;
            }
            // RDTSC (0F 31) / RDTSCP (0F 01 F9)
            if (rdtscHits < 8 && ptr[i] == 0x0Fu) {
                if (ptr[i + 1] == 0x31u) {
                    ++rdtscHits;
                    const bool cov = !policy.preserveCodeIntegrity && policy.rdtsc != RdtscInterception::Off;
                    push({ secVa + i, true,
                           "RDTSC (0F 31)", "Timing Check",
                           "Direct CPU timestamp counter read; often used for delta-time debugger checks.",
                           cov,
                           cov ? "Covered by RDTSC interception (statically reachable sites)."
                               : "Enable RDTSC interception (requires non-CRC mode)." });
                    ++i;
                    continue;
                }
                if (i + 2 < scanLen && ptr[i + 1] == 0x01u && ptr[i + 2] == 0xF9u) {
                    ++rdtscHits;
                    const bool cov = !policy.preserveCodeIntegrity && policy.rdtsc != RdtscInterception::Off;
                    push({ secVa + i, true,
                           "RDTSCP (0F 01 F9)", "Timing Check",
                           "Serializing CPU timestamp counter read.",
                           cov,
                           cov ? "Covered by RDTSC/RDTSCP interception."
                               : "Enable RDTSC interception (requires non-CRC mode)." });
                    i += 2;
                    continue;
                }
            }
        }

        if (binary.is64Bit() && out.size() < maxFindings) {
            const auto syscalls = FindDirectSyscallCandidates(secVa, ptr, scanLen, 16);
            for (uint64_t scVa : syscalls) {
                if (out.size() >= maxFindings) break;
                const bool cov = policy.usesDirectSyscallMediation();
                push({ scVa, true,
                       "Direct SYSCALL (0F 05)", "Direct Syscall",
                       "Direct x64 syscall bypasses user-mode ntdll API hooks.",
                       cov,
                       cov ? "Mediated by byte-clean NX+DR0-DR3 direct-syscall interception."
                           : "Enable 'Intercept direct x64 syscalls (0F 05)' for byte-clean mediation." });
            }
        }
    }

    return out;
}

} // namespace ds

