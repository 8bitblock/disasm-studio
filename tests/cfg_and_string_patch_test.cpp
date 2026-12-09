//
// cfg_and_string_patch_test.cpp
// Pure C++20 Foundation regression & feature tests for:
//   1. Safe string-literal patching ("OMG YOU FOUND ME" -> "OOOOOOOO") via
//      ds::DetectStaticStringSpan and ds::PlanStringLiteralPatch (strict 0x00
//      zero-fill, zero 0x90 NOP leakage, interior VA alignment, UTF-16LE,
//      escape sequences, and slot capacity overflow guards).
//   2. Atomic span consolidation via ds::ReplaceSpanDocumentPatch on
//      ds::DocumentContext (consolidating overlapping single-byte edits into
//      a single pristine-backed PjPatch with full undo/redo).
//   3. Interactive Visual CFG model via ds::BuildCfgVisualModel &
//      ds::RecomputeCfgEdgesAndBounds (Sugiyama layering, Assembly / SSA IR /
//      Python block modes, True/False/Loop back-edges, node folding, inline
//      search, and SnippetEmulator execution-path overlay).
//   4. DSPM v2 & JSON patch manifest round-trip, 64KB-aligned ASLR live
//      matching/rebasing (ds::MatchAndRebasePatchSpanForLiveBase), and
//      offline PE patching with CheckSum repair (ds::ApplyPatchManifestOfflineToPeBytes).
//   5. Static stack-frame analyzer (ds::AnalyzeFunctionStackFrame) and
//      96-bin disassembly minimap + breakpoint cycling (ds::BuildDisassemblyMinimap).
//
#include "Core/BinaryFile.h"
#include "Core/CFG.h"
#include "Core/CfgLayout.h"
#include "Core/Decompiler.h"
#include "Core/Demangle.h"
#include "Core/DisassemblyMinimap.h"
#include "Core/DocumentContext.h"
#include "Core/DocumentPatch.h"
#include "Core/PeRepack.h"
#include "Core/SnippetEmulator.h"
#include "Core/StackFrameAnalyzer.h"
#include "Core/StartupRequirements.h"
#include "Core/StringPatchPlanner.h"
#include "Disasm/IDisassembler.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef _WIN32
#include <csignal>
#include <execinfo.h>
#include <unistd.h>
#endif

#ifndef _WIN32
namespace ds {
DemangleResult DemangleSymbol(std::string_view raw) {
    DemangleResult r;
    r.text.assign(raw);
    r.label = r.text;
    return r;
}
std::string DemangleForDisplay(std::string_view raw) { return std::string(raw); }
std::string DemangleForLabel(std::string_view raw) { return std::string(raw); }
size_t DemangleCacheSize() { return 0; }
void ClearDemangleCache() {}
} // namespace ds
#endif

using namespace ds;

namespace {

int g_failures = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);           \
            ++g_failures;                                                         \
        }                                                                         \
    } while (0)

struct MockDisassembler final : IDisassembler {
    std::unordered_map<uint64_t, Instruction> table;

    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "mock-x64"; }

    bool decodeOne(const uint8_t* data, size_t len, uint64_t va, Instruction& out) override {
        auto it = table.find(va);
        if (it != table.end()) {
            // Honor explicit 0x90 NOP patches only if underlying byte was patched to 0x90
            // when the mock instruction carries original non-0x90 bytes.
            if (!it->second.bytes.empty() && it->second.bytes != "90" &&
                data && len > 0 && data[0] == 0x90) {
                Instruction nop{};
                nop.address = va;
                nop.length = 1;
                nop.mnemonic = "nop";
                nop.bytes = "90";
                out = nop;
                return true;
            }
            out = it->second;
            return true;
        }
        if (data && len > 0 && data[0] == 0x90) {
            Instruction nop{};
            nop.address = va;
            nop.length = 1;
            nop.mnemonic = "nop";
            nop.bytes = "90";
            out = nop;
            return true;
        }
        return false;
    }

    std::vector<Instruction> disassemble(const uint8_t* data, size_t len, uint64_t va, size_t maxI) override {
        std::vector<Instruction> res;
        uint64_t cur = va;
        size_t off = 0;
        while ((!maxI || res.size() < maxI) && off < len) {
            Instruction ins{};
            if (!decodeOne(data + off, len - off, cur, ins) || ins.length == 0) break;
            res.push_back(ins);
            cur += ins.length;
            off += ins.length;
        }
        return res;
    }
};

TypedOperand parseMockTypedOperand(std::string tok) {
    auto trim = [](std::string& s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
    };
    trim(tok);
    TypedOperand op{};
    if (tok.empty()) return op;

    uint16_t memWidth = 0;
    if (tok.rfind("byte ptr ", 0) == 0) { memWidth = 8; tok.erase(0, 9); }
    else if (tok.rfind("word ptr ", 0) == 0) { memWidth = 16; tok.erase(0, 9); }
    else if (tok.rfind("dword ptr ", 0) == 0) { memWidth = 32; tok.erase(0, 10); }
    else if (tok.rfind("qword ptr ", 0) == 0) { memWidth = 64; tok.erase(0, 10); }
    trim(tok);

    if (tok.size() >= 2 && tok.front() == '[' && tok.back() == ']') {
        op.kind = OperandKind::Memory;
        op.widthBits = memWidth ? memWidth : 64;
        std::string inner = tok.substr(1, tok.size() - 2);
        trim(inner);
        const size_t plusPos = inner.find('+');
        const size_t minusPos = inner.find('-', 1);
        if (plusPos != std::string::npos) {
            std::string lhs = inner.substr(0, plusPos);
            std::string rhs = inner.substr(plusPos + 1);
            trim(lhs); trim(rhs);
            op.baseRegister = lhs;
            char* endp = nullptr;
            const unsigned long long v = std::strtoull(rhs.c_str(), &endp, 0);
            if (endp && *endp == '\0') {
                op.displacement = static_cast<int64_t>(v);
                op.displacementValid = true;
            } else {
                op.indexRegister = rhs;
                op.scale = 1;
            }
        } else if (minusPos != std::string::npos) {
            std::string lhs = inner.substr(0, minusPos);
            std::string rhs = inner.substr(minusPos + 1);
            trim(lhs); trim(rhs);
            op.baseRegister = lhs;
            char* endp = nullptr;
            const unsigned long long v = std::strtoull(rhs.c_str(), &endp, 0);
            if (endp && *endp == '\0') {
                op.displacement = -static_cast<int64_t>(v);
                op.displacementValid = true;
            }
        } else {
            op.baseRegister = inner;
        }
        return op;
    }

    char* endp = nullptr;
    if (tok[0] == '-' || (tok[0] >= '0' && tok[0] <= '9')) {
        if (tok[0] == '-') {
            const long long sv = std::strtoll(tok.c_str(), &endp, 0);
            if (endp && *endp == '\0') {
                op.kind = OperandKind::Immediate;
                op.immediate = static_cast<uint64_t>(sv);
                op.immediateSigned = true;
                return op;
            }
        } else {
            const unsigned long long uv = std::strtoull(tok.c_str(), &endp, 0);
            if (endp && *endp == '\0') {
                op.kind = OperandKind::Immediate;
                op.immediate = static_cast<uint64_t>(uv);
                return op;
            }
        }
    }

    op.kind = OperandKind::Register;
    op.registerName = tok;
    if (!tok.empty() && (tok[0] == 'r' && (tok.back() != 'd' && tok.back() != 'w' && tok.back() != 'b')))
        op.widthBits = 64;
    else if (!tok.empty() && (tok[0] == 'e' || tok.back() == 'd'))
        op.widthBits = 32;
    else if (tok.size() >= 2 && (tok.back() == 'l' || tok.back() == 'h' || tok.back() == 'b'))
        op.widthBits = 8;
    else
        op.widthBits = 64;
    return op;
}

Instruction mkInsn(uint64_t va, uint32_t len, const char* mnem, const char* ops,
                   bool branch = false, bool ret = false, uint64_t target = 0) {
    Instruction in{};
    in.address = va;
    in.length = len;
    in.mnemonic = mnem;
    in.operands = ops;
    const std::string m(mnem);
    in.isCall = (m == "call");
    in.isBranch = branch || in.isCall;
    in.isRet = ret;
    in.branchTarget = target;
    if (ret) {
        in.flow.kind = FlowKind::Return;
    } else if (in.isCall) {
        in.flow.kind = FlowKind::DirectCall;
        in.flow.directTargetValid = (target != 0);
        in.flow.directTarget = target;
    } else if (branch) {
        in.flow.kind = (m == "jmp") ? FlowKind::UnconditionalBranch : FlowKind::ConditionalBranch;
        in.flow.directTargetValid = true;
        in.flow.directTarget = target;
    }

    const std::string opsStr(ops ? ops : "");
    size_t start = 0;
    int depth = 0;
    for (size_t i = 0; i <= opsStr.size(); ++i) {
        if (i < opsStr.size()) {
            if (opsStr[i] == '[') ++depth;
            else if (opsStr[i] == ']' && depth > 0) --depth;
        }
        if (i == opsStr.size() || (opsStr[i] == ',' && depth == 0)) {
            const std::string part = opsStr.substr(start, i - start);
            TypedOperand parsed = parseMockTypedOperand(part);
            if (parsed.kind != OperandKind::Invalid) {
                in.typedOperands.push_back(std::move(parsed));
            }
            start = i + 1;
        }
    }
    return in;
}

void writeU16LE(std::vector<uint8_t>& buf, size_t off, uint16_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void writeU32LE(std::vector<uint8_t>& buf, size_t off, uint32_t v) {
    buf[off + 0] = static_cast<uint8_t>(v & 0xFFu);
    buf[off + 1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    buf[off + 2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    buf[off + 3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void writeU64LE(std::vector<uint8_t>& buf, size_t off, uint64_t v) {
    writeU32LE(buf, off, static_cast<uint32_t>(v & 0xFFFFFFFFull));
    writeU32LE(buf, off + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFull));
}

// Builds a valid minimal PE32+ x64 image with `.text` (RVA 0x1000, raw 0x400)
// and `.rdata` (RVA 0x2000, raw 0x800) containing "OMG YOU FOUND ME\0".
std::vector<uint8_t> buildTestPe64(bool useUpxSectionNames = false) {
    std::vector<uint8_t> pe(0x1000, 0);
    pe[0] = 'M';
    pe[1] = 'Z';
    writeU32LE(pe, 0x3C, 0x80);

    const size_t nt = 0x80;
    pe[nt + 0] = 'P';
    pe[nt + 1] = 'E';
    writeU16LE(pe, nt + 4, 0x8664); // AMD64
    writeU16LE(pe, nt + 6, 2);      // 2 sections
    writeU16LE(pe, nt + 20, 0xF0);  // SizeOfOptionalHeader
    writeU16LE(pe, nt + 22, 0x0022);

    const size_t opt = nt + 24;
    writeU16LE(pe, opt + 0, 0x020B); // PE32+
    writeU32LE(pe, opt + 4, 0x400);
    writeU32LE(pe, opt + 8, 0x400);
    writeU32LE(pe, opt + 16, 0x1000); // AddressOfEntryPoint
    writeU32LE(pe, opt + 20, 0x1000);
    writeU64LE(pe, opt + 24, 0x140000000ull);
    writeU32LE(pe, opt + 32, 0x1000); // SectionAlignment
    writeU32LE(pe, opt + 36, 0x0200); // FileAlignment
    writeU16LE(pe, opt + 40, 6);
    writeU16LE(pe, opt + 48, 6);
    writeU32LE(pe, opt + 56, 0x3000); // SizeOfImage
    writeU32LE(pe, opt + 60, 0x0400); // SizeOfHeaders
    writeU16LE(pe, opt + 68, 3);      // CUI
    writeU32LE(pe, opt + 108, 16);

    const size_t sh0 = opt + 0xF0;
    const char* s0Name = useUpxSectionNames ? "UPX0" : ".text";
    std::memcpy(pe.data() + sh0, s0Name, std::strlen(s0Name));
    writeU32LE(pe, sh0 + 8, 0x0400);
    writeU32LE(pe, sh0 + 12, 0x1000);
    writeU32LE(pe, sh0 + 16, 0x0400);
    writeU32LE(pe, sh0 + 20, 0x0400);
    writeU32LE(pe, sh0 + 36, 0x60000020u);

    const size_t sh1 = sh0 + 40;
    const char* s1Name = useUpxSectionNames ? "UPX1" : ".rdata";
    std::memcpy(pe.data() + sh1, s1Name, std::strlen(s1Name));
    writeU32LE(pe, sh1 + 8, 0x0400);
    writeU32LE(pe, sh1 + 12, 0x2000);
    writeU32LE(pe, sh1 + 16, 0x0400);
    writeU32LE(pe, sh1 + 20, 0x0800);
    writeU32LE(pe, sh1 + 36, 0x40000040u);

    // .text @ raw 0x400: simple prologue + ret
    const uint8_t code[] = { 0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0, 0x5D, 0xC3 };
    std::memcpy(pe.data() + 0x400, code, sizeof(code));

    // .rdata @ raw 0x820 (VA 0x140002020): "OMG YOU FOUND ME\0" followed by 7 zero pad bytes and next string
    const char* secret = "OMG YOU FOUND ME";
    std::memcpy(pe.data() + 0x820, secret, std::strlen(secret) + 1);
    const char* neighbor = "NEXT_ADJACENT_LITERAL";
    std::memcpy(pe.data() + 0x838, neighbor, std::strlen(neighbor) + 1);

    // UTF-16LE string @ raw 0x880 (VA 0x140002080): L"WIDE_KEY"
    const char* wideAscii = "WIDE_KEY";
    for (size_t i = 0; i <= std::strlen(wideAscii); ++i) {
        pe[0x880 + i * 2] = static_cast<uint8_t>(wideAscii[i]);
        pe[0x880 + i * 2 + 1] = 0;
    }

    size_t csOff = 0;
    const uint32_t cs = ComputePeFileCheckSum(pe, &csOff);
    if (csOff > 0) writeU32LE(pe, csOff, cs);
    return pe;
}

bool writeTempTestPeFile(const std::vector<uint8_t>& bytes, const char* path) {
    FILE* f = std::fopen(path, "wb");
    if (!f) return false;
    const size_t n = std::fwrite(bytes.data(), 1, bytes.size(), f);
    std::fclose(f);
    return n == bytes.size();
}

void testStringLiteralPatchingAndZeroFill() {
    const std::vector<uint8_t> peBytes = buildTestPe64();
    const char* tmpPath = "build/Tests/string_patch_unit.exe";
    CHECK(writeTempTestPeFile(peBytes, tmpPath));
    BinaryFile bin;
    CHECK(bin.load(tmpPath));

    constexpr uint64_t kSecretVA = 0x140002020ull;
    // Detect from interior byte (+4, pointing at 'Y') -> must align back to kSecretVA!
    const DetectedStringSlot slot = DetectStaticStringSpan(bin, kSecretVA + 4);
    CHECK(slot.found);
    CHECK(slot.startVA == kSecretVA);
    CHECK(slot.encoding == StringPatchEncoding::AsciiUtf8);
    CHECK(slot.decodedUtf8 == "OMG YOU FOUND ME");
    CHECK(slot.payloadBytes == 16u);
    CHECK(slot.slotCapacityBytes >= 17u);
    CHECK(!slot.inExecutableSection);

    // Plan "OMG YOU FOUND ME" -> "OOOOOOOO" with default NullAndZeroFill
    StringPatchPlanRequest req{};
    req.startVA = slot.startVA;
    req.replacementText = "OOOOOOOO";
    req.parseEscapeSequences = true;
    req.encoding = slot.encoding;
    req.nullPolicy = StringPatchNullPolicy::NullAndZeroFill;
    req.slotCapacityBytes = slot.slotCapacityBytes;
    req.allowOverflowIntoFileBackedSpan = false;

    const StringPatchPlanResult plan = PlanStringLiteralPatch(bin, req);
    CHECK(plan.ok);
    CHECK(plan.patchVA == kSecretVA);
    CHECK(plan.encodedPayloadBytes == 8u);
    CHECK(plan.terminatorBytes == 1u);
    CHECK(plan.patchedBytes.size() == slot.slotCapacityBytes);

    // First 8 bytes must be 'O', remaining bytes through slotCapacityBytes MUST be 0x00 (NEVER 0x90!)
    for (size_t i = 0; i < 8; ++i) {
        CHECK(plan.patchedBytes[i] == static_cast<uint8_t>('O'));
    }
    for (size_t i = 8; i < plan.patchedBytes.size(); ++i) {
        CHECK(plan.patchedBytes[i] == 0x00u);
    }
    const bool anyNop90 = std::any_of(
        plan.patchedBytes.begin(), plan.patchedBytes.end(),
        [](uint8_t b) { return b == 0x90u; });
    CHECK(!anyNop90);

    // Overflow guard: replacement exceeding slotCapacityBytes must refuse when overflow is locked
    StringPatchPlanRequest overflowReq = req;
    overflowReq.replacementText = std::string(slot.slotCapacityBytes + 12, 'Z');
    overflowReq.allowOverflowIntoFileBackedSpan = false;
    const StringPatchPlanResult blocked = PlanStringLiteralPatch(bin, overflowReq);
    CHECK(!blocked.ok);
    CHECK(!blocked.error.empty());

    // Explicit overflow unlock permits writing into file-backed section bytes with warning
    overflowReq.allowOverflowIntoFileBackedSpan = true;
    const StringPatchPlanResult unlocked = PlanStringLiteralPatch(bin, overflowReq);
    CHECK(unlocked.ok);

    // UTF-16LE detection and patching
    constexpr uint64_t kWideVA = 0x140002080ull;
    const DetectedStringSlot wideSlot = DetectStaticStringSpan(bin, kWideVA);
    CHECK(wideSlot.found);
    CHECK(wideSlot.encoding == StringPatchEncoding::Utf16LE);
    CHECK(wideSlot.decodedUtf8 == "WIDE_KEY");

    StringPatchPlanRequest wideReq{};
    wideReq.startVA = wideSlot.startVA;
    wideReq.replacementText = "OK";
    wideReq.encoding = StringPatchEncoding::Utf16LE;
    wideReq.nullPolicy = StringPatchNullPolicy::NullAndZeroFill;
    wideReq.slotCapacityBytes = wideSlot.slotCapacityBytes;
    const StringPatchPlanResult widePlan = PlanStringLiteralPatch(bin, wideReq);
    CHECK(widePlan.ok);
    CHECK(widePlan.encodedPayloadBytes == 4u);
    CHECK(widePlan.terminatorBytes == 2u);
    CHECK(widePlan.patchedBytes[0] == 'O' && widePlan.patchedBytes[1] == 0);
    CHECK(widePlan.patchedBytes[2] == 'K' && widePlan.patchedBytes[3] == 0);
    CHECK(widePlan.patchedBytes[4] == 0 && widePlan.patchedBytes[5] == 0);
}

void testAtomicReplaceSpanDocumentPatchConsolidation() {
    const char* tmpPath = "build/Tests/doc_span_patch.exe";
    CHECK(writeTempTestPeFile(buildTestPe64(), tmpPath));
    BinaryFile staged;
    CHECK(staged.load(tmpPath));

    DocumentContext doc(
        DocumentId{1},
        "doc_span_patch.exe",
        [](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<MockDisassembler>();
        });
    CHECK(doc.replaceImage(
        std::move(staged),
        ProjectState{},
        Engine::Zydis,
        Arch::X64,
        DocumentInstallPersistence::Ephemeral));

    constexpr uint64_t kSecretVA = 0x140002020ull;
    // Simulate typing 4 single-byte hex edits across kSecretVA..kSecretVA+3
    for (uint64_t i = 0; i < 4; ++i) {
        UpsertDocumentPatch single{ ImageVA{kSecretVA + i}, 0, { static_cast<uint8_t>('X') } };
        const DocumentEditResult r = doc.editPatches(doc.editTicket(), single, "Hex byte");
        CHECK(r.accepted());
    }
    CHECK(doc.project().patches.size() == 4u);

    // Now apply one atomic ReplaceSpanDocumentPatch covering the entire 17-byte "OMG YOU FOUND ME\0" slot
    std::vector<uint8_t> spanBytes(17, 0x00);
    for (size_t i = 0; i < 8; ++i) spanBytes[i] = static_cast<uint8_t>('O');

    ReplaceSpanDocumentPatch replaceSpan{ ImageVA{kSecretVA}, 0, spanBytes };

    const DocumentEditResult spanRes = doc.editPatches(
        doc.editTicket(), replaceSpan, "String literal patch");
    CHECK(spanRes.accepted());

    // All 4 overlapping single-byte patches must be consolidated into 1 atomic PjPatch
    // whose `orig` preserves the TRUE pristine original bytes ("OMG YOU FOUND ME\0", NOT "XXXX...")!
    CHECK(doc.project().patches.size() == 1u);
    const PjPatch& consolidated = doc.project().patches[0];
    CHECK(consolidated.address == kSecretVA);
    CHECK(consolidated.bytes.size() == 17u);
    CHECK(consolidated.orig.size() == 17u);
    CHECK(std::memcmp(consolidated.orig.data(), "OMG YOU FOUND ME", 17) == 0);
    size_t avail = 0;
    const uint8_t* ptr1 = doc.binary().ptrFromVA(kSecretVA, avail);
    CHECK(ptr1 != nullptr && avail >= 17u);
    CHECK(std::memcmp(ptr1, "OOOOOOOO\0\0\0\0\0\0\0\0", 17) == 0);

    // Undo restores the previous 4-byte 'XXXX' state; Redo re-applies the consolidated 17-byte span!
    const DocumentEditResult undoRes = doc.replayProjectEdit(doc.editTicket(), false);
    CHECK(undoRes.accepted());
    CHECK(doc.project().patches.size() == 4u);
    const uint8_t* ptrUndo = doc.binary().ptrFromVA(kSecretVA, avail);
    CHECK(ptrUndo != nullptr && std::memcmp(ptrUndo, "XXXXYOU FOUND ME", 16) == 0);

    const DocumentEditResult redoRes = doc.replayProjectEdit(doc.editTicket(), true);
    CHECK(redoRes.accepted());
    CHECK(doc.project().patches.size() == 1u);
    const uint8_t* ptrRedo = doc.binary().ptrFromVA(kSecretVA, avail);
    CHECK(ptrRedo != nullptr && std::memcmp(ptrRedo, "OOOOOOOO\0\0\0\0\0\0\0\0", 17) == 0);
}

void testCfgVisualModelModesLoopsAndEmulatorOverlay() {
    constexpr uint64_t kBase = 0x140001000ull;
    std::vector<uint8_t> rawImage(0x100, 0x90);
    BinaryFile bin;
    CHECK(bin.loadFromMemory(rawImage, kBase, "cfg_loop.bin"));

    MockDisassembler dis;
    // Build a 4-block function with a loop back-edge and conditional exit:
    //   Block 0 (0x00..0x07): xor ecx, ecx; jmp 0x07
    //   Block 1 (0x07..0x10): add ecx, 1; cmp ecx, 3; jl 0x07 (loop back-edge!)
    //   Block 2 (0x10..0x17): cmp ecx, 3; je 0x1E
    //   Block 3 (0x17..0x1E): xor eax, eax; ret
    //   Block 4 (0x1E..0x24): mov eax, 1; ret
    dis.table[kBase + 0x00] = mkInsn(kBase + 0x00, 2, "xor", "ecx, ecx");
    dis.table[kBase + 0x02] = mkInsn(kBase + 0x02, 5, "jmp", "0x140001007", true, false, kBase + 0x07);
    dis.table[kBase + 0x07] = mkInsn(kBase + 0x07, 3, "add", "ecx, 1");
    dis.table[kBase + 0x0A] = mkInsn(kBase + 0x0A, 3, "cmp", "ecx, 3");
    dis.table[kBase + 0x0D] = mkInsn(kBase + 0x0D, 3, "jl", "0x140001007", true, false, kBase + 0x07);
    dis.table[kBase + 0x10] = mkInsn(kBase + 0x10, 3, "cmp", "ecx, 3");
    dis.table[kBase + 0x13] = mkInsn(kBase + 0x13, 4, "je", "0x14000101E", true, false, kBase + 0x1E);
    dis.table[kBase + 0x17] = mkInsn(kBase + 0x17, 2, "xor", "eax, eax");
    dis.table[kBase + 0x19] = mkInsn(kBase + 0x19, 1, "ret", "", true, true, 0);
    dis.table[kBase + 0x1E] = mkInsn(kBase + 0x1E, 5, "mov", "eax, 1");
    dis.table[kBase + 0x23] = mkInsn(kBase + 0x23, 1, "ret", "", true, true, 0);

    const ControlFlowGraph cfg = BuildCFG(rawImage.data(), rawImage.size(), kBase, dis, 128);
    CHECK(cfg.blocks.size() >= 4u);

    DecompileOptions dopt{};
    dopt.target = { Arch::X64, DecompileABI::Win64 };
    const DecompResult cDec = DecompileWithMap(cfg, dopt);
    DecompilePythonOptions pyOpt{};
    pyOpt.emitTypeHints = true;
    const DecompResult pyDec = DecompileToPython(cDec, pyOpt);
    const DecompileIRFunction irFn = BuildNormalizedDecompilerIR(cfg, dopt.target);

    SnippetEmulatorRequest emuReq{};
    emuReq.startVA = kBase;
    emuReq.maxSteps = 64;
    const SnippetEmulatorResult emuRun = EmulateBinarySnippet(bin, &dis, emuReq);
    CHECK(emuRun.ok);

    CfgLayoutOptions lopt{};
    lopt.displayMode = CfgBlockDisplayMode::Assembly;
    lopt.hasActiveCursorVA = true;
    lopt.activeCursorVA = kBase + 0x0A;
    lopt.searchQuery = "mov";

    CfgVisualModel model = BuildCfgVisualModel(cfg, &cDec, &pyDec, &irFn, &emuRun, lopt);
    CHECK(model.nodes.size() == cfg.blocks.size());
    CHECK(model.edges.size() >= 4u);
    CHECK(model.loopBackEdgeCount >= 1u);
    CHECK(model.searchMatchBlockCount >= 1u);
    CHECK(model.activeBlockIndex < model.nodes.size());

    bool sawTrueEdge = false;
    bool sawFalseEdge = false;
    bool sawLoopEdge = false;
    bool sawEmulatedNode = false;
    for (const CfgVisualNode& n : model.nodes) {
        CHECK(!n.assemblyLines.empty());
        CHECK(!n.ssaIrLines.empty());
        CHECK(!n.pythonLines.empty());
        if (n.visitedByEmulator) sawEmulatedNode = true;
    }
    for (const CfgVisualEdge& e : model.edges) {
        CHECK(e.waypoints.size() >= 2u);
        if (e.polarity == CfgEdgePolarity::TrueBranch) sawTrueEdge = true;
        if (e.polarity == CfgEdgePolarity::FalseFallthrough) sawFalseEdge = true;
        if (e.isBackEdge || e.polarity == CfgEdgePolarity::LoopBackEdge) sawLoopEdge = true;
    }
    CHECK(sawTrueEdge);
    CHECK(sawFalseEdge);
    CHECK(sawLoopEdge);
    CHECK(sawEmulatedNode);

    // Drag a node and verify RecomputeCfgEdgesAndBounds updates waypoints and bounds cleanly
    const float oldX = model.nodes[0].x;
    model.nodes[0].x += 180.0f;
    RecomputeCfgEdgesAndBounds(model);
    CHECK(model.nodes[0].x > oldX);
    CHECK(model.canvasMaxX >= model.nodes[0].x + model.nodes[0].width);

    // Folded block option shrinks card height
    CfgLayoutOptions foldOpt = lopt;
    foldOpt.foldedBlockStartVAs.insert(model.nodes[0].startVA);
    const CfgVisualModel foldedModel = BuildCfgVisualModel(cfg, &cDec, &pyDec, &irFn, &emuRun, foldOpt);
    CHECK(foldedModel.nodes[0].isFolded);
    CHECK(foldedModel.nodes[0].height < model.nodes[0].height);
}

void testDspmV2AslrRebasingAndOfflinePePatching() {
    PatchLauncherManifest m{};
    m.targetFileName = "upx_packed_client.exe";
    m.targetFallbackPath = "C:\\Targets\\upx_packed_client.exe";
    m.targetIs64 = true;
    m.useMemoryWriteFallback = true;
    m.preferUnpackedTarget = false;
    m.isUnpackedTarget = true;
    m.sourceImageBase = 0x140000000ull;
    m.sourceSizeOfImage = 0x3000u;
    m.settleDelayMs = 0u;
    m.timeoutMs = 25000u;

    // Span 1: plain string patch at RVA 0x2020 ("OMG YOU FOUND ME" -> "OOOOOOOO\0...")
    PeRepackPatchSpan s1{};
    s1.rva = 0x2020u;
    s1.origBytes.assign("OMG YOU FOUND ME", "OMG YOU FOUND ME" + 17);
    s1.patchedBytes.assign(17, 0);
    for (size_t i = 0; i < 8; ++i) s1.patchedBytes[i] = 'O';
    m.memoryWriteSpans.push_back(s1);

    // Span 2: 8-byte embedded VA pointer relocated by Windows ASLR from 0x140000000 -> 0x7FF720000000
    PeRepackPatchSpan ptrSpan{};
    ptrSpan.rva = 0x2060u;
    ptrSpan.origBytes.resize(8, 0);
    ptrSpan.patchedBytes.resize(8, 0);
    const uint64_t staticOrigPtr = 0x140002020ull;
    const uint64_t staticNewPtr  = 0x140002038ull;
    writeU64LE(ptrSpan.origBytes, 0, staticOrigPtr);
    writeU64LE(ptrSpan.patchedBytes, 0, staticNewPtr);

    constexpr uint64_t kLiveBase = 0x7FF720000000ull; // 64KB-aligned ASLR delta
    const int64_t delta = static_cast<int64_t>(kLiveBase - m.sourceImageBase);
    std::vector<uint8_t> liveRamPtr(8, 0);
    writeU64LE(liveRamPtr, 0, static_cast<uint64_t>(static_cast<int64_t>(staticOrigPtr) + delta));

    std::vector<uint8_t> rebasedOut;
    const PatchSpanLiveMatchStatus st = MatchAndRebasePatchSpanForLiveBase(
        ptrSpan,
        liveRamPtr,
        true,
        m.sourceImageBase,
        m.sourceSizeOfImage,
        kLiveBase,
        rebasedOut);
    CHECK(st == PatchSpanLiveMatchStatus::MatchedOriginal);
    CHECK(rebasedOut.size() == 8u);

    std::vector<uint8_t> expectedRebased(8, 0);
    writeU64LE(expectedRebased, 0, static_cast<uint64_t>(static_cast<int64_t>(staticNewPtr) + delta));
    CHECK(rebasedOut == expectedRebased);

    // Already-patched live RAM must return AlreadyPatched
    const PatchSpanLiveMatchStatus stAlready = MatchAndRebasePatchSpanForLiveBase(
        ptrSpan,
        expectedRebased,
        true,
        m.sourceImageBase,
        m.sourceSizeOfImage,
        kLiveBase,
        rebasedOut);
    CHECK(stAlready == PatchSpanLiveMatchStatus::AlreadyPatched);

    // DSPM v2 round-trip serialization preserves v2 fields (isUnpackedTarget, sourceImageBase, settleDelayMs=0, timeoutMs)
    std::vector<uint8_t> dspmBytes;
    std::string err;
    CHECK(SerializePatchLauncherManifest(m, dspmBytes, &err));
    PatchLauncherManifest parsedBin{};
    CHECK(ParsePatchLauncherManifest(dspmBytes, parsedBin, &err));
    CHECK(parsedBin.isUnpackedTarget == true);
    CHECK(parsedBin.sourceImageBase == 0x140000000ull);
    CHECK(parsedBin.sourceSizeOfImage == 0x3000u);
    CHECK(parsedBin.settleDelayMs == 0u);
    CHECK(parsedBin.timeoutMs == 25000u);
    CHECK(parsedBin.memoryWriteSpans.size() == 1u);

    // JSON manifest parser round-trip (so web-exported `.patch.json` runs natively in `DisasmStudio.exe --run-patch-manifest`)
    const std::string webJson = R"({
      "schema": "disasmstudio.patch_bundle.v2",
      "realNormalTarget": "session_portal_x64.exe",
      "isUnpackedApp": false,
      "imageBase": "0x140000000",
      "sizeOfImage": 12288,
      "settleDelayMs": 0,
      "timeoutMs": 20000,
      "patches": [
        {
          "rva": "0x2020",
          "originalHex": "4f 4d 47 20 59 4f 55 20 46 4f 55 4e 44 20 4d 45 00",
          "patchedHex": "4f 4f 4f 4f 4f 4f 4f 4f 00 00 00 00 00 00 00 00 00"
        }
      ]
    })";
    PatchLauncherManifest parsedJson{};
    CHECK(ParseJsonPatchLauncherManifest(webJson, parsedJson, &err));
    CHECK(parsedJson.targetFileName == "session_portal_x64.exe");
    CHECK(parsedJson.sourceImageBase == 0x140000000ull);
    CHECK(parsedJson.memoryWriteSpans.size() == 1u);
    if (!parsedJson.memoryWriteSpans.empty()) {
        CHECK(parsedJson.memoryWriteSpans[0].rva == 0x2020u);
    }

    // Offline PE application: refuses UPX-packed disk PE when `isUnpackedTarget == true`
    std::vector<uint8_t> upxDiskPe = buildTestPe64(/*useUpxSectionNames=*/true);
    size_t appliedCount = 0;
    CHECK(!ApplyPatchManifestOfflineToPeBytes(m, upxDiskPe, false, &appliedCount, &err));

    // Offline PE application on normal unpacked PE succeeds and updates OptionalHeader.CheckSum!
    std::vector<uint8_t> normalPe = buildTestPe64(/*useUpxSectionNames=*/false);
    CHECK(ApplyPatchManifestOfflineToPeBytes(parsedJson, normalPe, false, &appliedCount, &err));
    CHECK(appliedCount == 1u);
    CHECK(std::memcmp(normalPe.data() + 0x820, "OOOOOOOO\0\0\0\0\0\0\0\0", 17) == 0);
    size_t csOff = 0;
    const uint32_t expectedCs = ComputePeFileCheckSum(normalPe, &csOff);
    const uint32_t stampedCs =
        static_cast<uint32_t>(normalPe[csOff]) |
        (static_cast<uint32_t>(normalPe[csOff + 1]) << 8) |
        (static_cast<uint32_t>(normalPe[csOff + 2]) << 16) |
        (static_cast<uint32_t>(normalPe[csOff + 3]) << 24);
    CHECK(expectedCs == stampedCs);
}

void testStackFrameAndDisassemblyMinimap() {
    constexpr uint64_t kFnVA = 0x140001000ull;
    std::vector<Instruction> insns = {
        mkInsn(kFnVA + 0x00, 1, "push", "rbp"),
        mkInsn(kFnVA + 0x01, 3, "mov", "rbp, rsp"),
        mkInsn(kFnVA + 0x04, 1, "push", "rbx"),
        mkInsn(kFnVA + 0x05, 4, "sub", "rsp, 0x30"),
        mkInsn(kFnVA + 0x09, 4, "mov", "qword ptr [rbp - 0x18], rcx"),
        mkInsn(kFnVA + 0x0D, 5, "call", "0x140001080", true, false, 0x140001080ull),
        mkInsn(kFnVA + 0x12, 4, "add", "rsp, 0x30"),
        mkInsn(kFnVA + 0x16, 1, "pop", "rbx"),
        mkInsn(kFnVA + 0x17, 1, "pop", "rbp"),
        mkInsn(kFnVA + 0x18, 1, "ret", "", true, true, 0),
    };
    const FunctionStackFrameLayout frame = AnalyzeFunctionStackFrame(kFnVA, true, true, insns);
    CHECK(frame.usesFramePointer);
    CHECK(frame.hasShadowSpace);
    CHECK(frame.localAllocationBytes == 0x30u);
    CHECK(frame.savedRegisters.size() >= 2u);
    CHECK(!frame.slots.empty());

    const char* mmPath = "build/Tests/minimap_unit.exe";
    CHECK(writeTempTestPeFile(buildTestPe64(), mmPath));
    BinaryFile bin;
    CHECK(bin.load(mmPath));
    const std::vector<uint64_t> bps = { 0x140001000ull, 0x140001010ull, 0x140002020ull };
    const DisassemblyMinimapModel mm = BuildDisassemblyMinimap(
        bin,
        0x140001004ull,
        { 0x140001000ull },
        { 0x140002020ull },
        bps,
        { 0x140002020ull },
        48);
    CHECK(mm.bins.size() == 48u);
    CHECK(MinimapRatioToVA(mm, 0.0f) == mm.minVA);

    uint64_t nextBp = 0;
    CHECK(CycleBreakpointVA(bps, 0x140001000ull, +1, nextBp) && nextBp == 0x140001010ull);
    CHECK(CycleBreakpointVA(bps, 0x140002020ull, +1, nextBp) && nextBp == 0x140001000ull);
    CHECK(CycleBreakpointVA(bps, 0x140001000ull, -1, nextBp) && nextBp == 0x140002020ull);
}

void testStartupPrerequisitesLengthHashAndAutoBypasses() {
    // 1. Verify ComputeKnownPrerequisiteHash for FNV-1a 32-bit, CRC32, and DJB2
    uint64_t fnvDigest = 0;
    CHECK(ComputeKnownPrerequisiteHash("FNV-1a 32-bit", "DS-2026-PRO-OK", fnvDigest));
    CHECK(fnvDigest != 0);

    uint64_t crcDigest = 0;
    CHECK(ComputeKnownPrerequisiteHash("CRC32", "123456789", crcDigest));
    CHECK(crcDigest == 0xCBF43926ull);

    // 2. Build a minimal PE32+ image whose `.text` function at 0x140001000 checks:
    //    - non-null RCX,
    //    - strlen(RCX) >= 8,
    //    - FNV-1a 32-bit hash of RCX == fnvDigest ("DS-2026-PRO-OK")
    std::vector<uint8_t> pe = buildTestPe64();
    const char* tokenStr = "DS-2026-PRO-OK";
    std::memcpy(pe.data() + 0x850, tokenStr, std::strlen(tokenStr) + 1);

    // Stamp real conditional branch bytes at gate VAs in `.text` (raw 0x400 = VA 0x140001000)
    // Put a 2-byte `jne fail` (`75 07`) at RVA 0x1022 (raw 0x422) and `74 07` at RVA 0x1040 (raw 0x440)
    pe[0x422] = 0x75; // jne +7 (jumps to fail)
    pe[0x423] = 0x07;
    pe[0x440] = 0x75; // jne +5 (jumps OVER fail to accept!)
    pe[0x441] = 0x05;

    const char* tmpPath = "build/Tests/prereq_hash_len.exe";
    CHECK(writeTempTestPeFile(pe, tmpPath));
    BinaryFile bin;
    CHECK(bin.load(tmpPath));

    constexpr uint64_t kFnVA = 0x140001000ull;
    MockDisassembler dis;
    dis.table[kFnVA + 0x00] = mkInsn(kFnVA + 0x00, 3, "test", "rcx, rcx");
    dis.table[kFnVA + 0x03] = mkInsn(kFnVA + 0x03, 2, "je", "0x14000102B", true, false, kFnVA + 0x2B);
    dis.table[kFnVA + 0x05] = mkInsn(kFnVA + 0x05, 5, "call", "strlen", true, false, 0x140001200ull);
    dis.table[kFnVA + 0x0A] = mkInsn(kFnVA + 0x0A, 4, "cmp", "rax, 8");
    dis.table[kFnVA + 0x0E] = mkInsn(kFnVA + 0x0E, 2, "jb", "0x14000102B", true, false, kFnVA + 0x2B);
    dis.table[kFnVA + 0x10] = mkInsn(kFnVA + 0x10, 5, "mov", "eax, 0x811c9dc5");
    dis.table[kFnVA + 0x15] = mkInsn(kFnVA + 0x15, 3, "movzx", "edx, byte ptr [rcx]");
    dis.table[kFnVA + 0x18] = mkInsn(kFnVA + 0x18, 2, "xor", "eax, edx");
    dis.table[kFnVA + 0x1A] = mkInsn(kFnVA + 0x1A, 3, "imul", "eax, 0x01000193");
    char cmpHashOps[64];
    std::snprintf(cmpHashOps, sizeof(cmpHashOps), "eax, 0x%llx",
                  static_cast<unsigned long long>(fnvDigest));
    dis.table[kFnVA + 0x1D] = mkInsn(kFnVA + 0x1D, 5, "cmp", cmpHashOps);
    Instruction gateInsn = mkInsn(kFnVA + 0x22, 2, "jne", "0x14000102B", true, false, kFnVA + 0x2B);
    gateInsn.bytes = "75 07";
    dis.table[kFnVA + 0x22] = gateInsn;
    dis.table[kFnVA + 0x24] = mkInsn(kFnVA + 0x24, 5, "mov", "eax, 1");
    dis.table[kFnVA + 0x29] = mkInsn(kFnVA + 0x29, 2, "ret", "", true, true, 0);
    dis.table[kFnVA + 0x2B] = mkInsn(kFnVA + 0x2B, 2, "xor", "eax, eax");
    dis.table[kFnVA + 0x2D] = mkInsn(kFnVA + 0x2D, 1, "ret", "", true, true, 0);

    const std::vector<StartupFunctionSpan> funcs = {
        { kFnVA, 0x30, "verify_license_hash" },
    };
    const std::vector<StartupStringRef> strs = {
        { 0x140002050ull, "DS-2026-PRO-OK" },
    };
    PackerReport cleanPacker{};
    const StartupRequirementsReport rep = AnalyzeStartupRequirements(
        bin, &dis, cleanPacker, {}, funcs, strs);
    CHECK(rep.applicable);
    CHECK(!rep.requirements.empty());
    if (rep.requirements.empty()) return;

    const StartupRequirement& req = rep.requirements[0];
    CHECK(req.kind == StartupReqKind::HashChecksum);
    CHECK(req.hasHashCheck);
    CHECK(req.hashAlgorithmName == "FNV-1a 32-bit");
    CHECK(req.hasExpectedHashValue);
    CHECK(req.expectedHashValue == fnvDigest);
    CHECK(req.minLength == 8u);
    CHECK(req.validExample == "DS-2026-PRO-OK");
    CHECK(!req.checkCategoryLabel.empty());
    CHECK(!req.whatItChecks.empty());
    CHECK(req.plainRuleSteps.size() >= 2u);
    CHECK(!req.onPassOutcome.empty());
    CHECK(!req.onFailOutcome.empty());
    CHECK(!req.bypassSuggestions.empty());

    // 3. ValidateStartupCandidate: too short -> length diagnostic; wrong hash -> hash diagnostic; valid -> pass!
    StartupCandidateInput shortIn{};
    shortIn.licenseKey = "ABC";
    const StartupValidationResult vShort = ValidateStartupCandidate(rep, shortIn);
    CHECK(!vShort.allPassed);
    CHECK(!vShort.checks.empty());
    CHECK(vShort.checks[0].detail.find("Length check failed") != std::string::npos);

    StartupCandidateInput badHashIn{};
    badHashIn.licenseKey = "DS-2026-WRONG1";
    const StartupValidationResult vBadHash = ValidateStartupCandidate(rep, badHashIn);
    CHECK(!vBadHash.allPassed);
    CHECK(vBadHash.checks[0].detail.find("FNV-1a 32-bit mismatch") != std::string::npos);

    StartupCandidateInput validIn{};
    validIn.licenseKey = "DS-2026-PRO-OK";
    const StartupValidationResult vOk = ValidateStartupCandidate(rep, validIn);
    CHECK(vOk.allPassed);

    // 4. Verify all 3 auto-patch strategies:
    //    (a) SmartBypassGate on jump-to-reject (`gateJumpsToAccept == false`) -> NOPs (`90 90`)
    const StartupRequirementPatchPlan bypassReject = BuildStartupRequirementPatchPlan(
        bin, &dis, req, req.validExample, StartupPatchStrategy::SmartBypassGate);
    CHECK(bypassReject.ok);
    CHECK(bypassReject.patchedBytes == std::vector<uint8_t>({ 0x90, 0x90 }));

    //    (b) SmartBypassGate on jump-to-accept (`gateJumpsToAccept == true`) -> unconditional JMP (`EB 05`)
    StartupRequirement acceptGateReq = req;
    acceptGateReq.gateVA = kFnVA + 0x40;
    acceptGateReq.hasGateVA = true;
    acceptGateReq.gateJumpsToAccept = true;
    Instruction acceptInsn = mkInsn(kFnVA + 0x40, 2, "jne", "0x140001047", true, false, kFnVA + 0x47);
    acceptInsn.bytes = "75 05";
    dis.table[kFnVA + 0x40] = acceptInsn;
    const StartupRequirementPatchPlan bypassAccept = BuildStartupRequirementPatchPlan(
        bin, &dis, acceptGateReq, req.validExample, StartupPatchStrategy::SmartBypassGate);
    CHECK(bypassAccept.ok);
    CHECK(bypassAccept.patchedBytes == std::vector<uint8_t>({ 0xEB, 0x05 }));

    //    (c) ForceValidatorReturnTrue -> `mov eax, 1; ret` (`B8 01 00 00 00 C3`) at `req.checkVA`
    const StartupRequirementPatchPlan forceRet1 = BuildStartupRequirementPatchPlan(
        bin, &dis, req, req.validExample, StartupPatchStrategy::ForceValidatorReturnTrue);
    CHECK(forceRet1.ok);
    CHECK(forceRet1.targetVA == kFnVA);
    CHECK(forceRet1.patchedBytes == std::vector<uint8_t>({ 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 }));
}

#ifndef _WIN32
void crashSignalHandler(int sig) {
    void* frames[32];
    const int n = ::backtrace(frames, 32);
    std::fprintf(stderr, "\nFATAL SIGNAL %d in cfg_and_string_patch_test:\n", sig);
    ::backtrace_symbols_fd(frames, n, STDERR_FILENO);
    ::_exit(128 + sig);
}
#endif

} // namespace

int main() {
#ifndef _WIN32
    std::signal(SIGSEGV, crashSignalHandler);
    std::signal(SIGABRT, crashSignalHandler);
#endif
    testStringLiteralPatchingAndZeroFill();
    testAtomicReplaceSpanDocumentPatchConsolidation();
    testCfgVisualModelModesLoopsAndEmulatorOverlay();
    testDspmV2AslrRebasingAndOfflinePePatching();
    testStackFrameAndDisassemblyMinimap();
    testStartupPrerequisitesLengthHashAndAutoBypasses();

    if (g_failures == 0) {
        std::printf("PASS cfg_and_string_patch_test (all checks green)\n");
        return 0;
    }
    std::printf("FAILED cfg_and_string_patch_test (%d failures)\n", g_failures);
    return 1;
}
