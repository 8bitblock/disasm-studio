// Dependency-light UINT64_MAX address-span and CFG containment regression test.
#include "Core/AddressSpan.h"
#include "Core/PatchTarget.h"
#include "Core/CFG.h"
#include "Core/FunctionOwnershipIndex.h"

#include <cstdint>
#include <cstdio>
#include <limits>
#include <string>
#include <type_traits>
#include <vector>

using namespace ds;

static_assert(!std::is_convertible_v<uint64_t, ImageVA>);
static_assert(!std::is_convertible_v<ImageVA, RuntimeVA>);
static_assert(!std::is_convertible_v<FileOffset, ImageVA>);
static_assert(!std::is_convertible_v<ImageVA, uint64_t>);
static_assert(!std::is_constructible_v<PatchTarget, uint64_t>);
static_assert(!std::is_constructible_v<PatchTarget, RuntimeVA>);
static_assert(!std::is_constructible_v<PatchTarget, FileOffset>);

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

struct ByteDis final : IDisassembler {
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "byte-test"; }

    bool decodeOne(const uint8_t* data, size_t size, uint64_t va,
                   Instruction& out) override {
        if (!data || !size) return false;
        out = Instruction{};
        out.address = 0; // CFG must normalize a misbehaving custom backend.
        out.length = 1;
        out.mnemonic = "nop";
        if (*data == 1) {
            out.mnemonic = "jne";
            out.isBranch = true;
            out.branchTarget = (std::numeric_limits<uint64_t>::max)();
            out.branchTargetValid = true;
        } else if (*data == 2) {
            out.mnemonic = "ret";
            out.isBranch = out.isRet = true;
        } else if (*data == 3) {
            out.mnemonic = "bne";
            out.isBranch = true;
            out.branchTarget = va + 4;
            out.branchTargetValid = true;
            out.flow.kind = FlowKind::ConditionalBranch;
            out.flow.directTarget = va + 4;
            out.flow.directTargetValid = true;
            out.flow.delaySlots = 1;
        } else if (*data == 4) {
            out.mnemonic = "addiu";
        } else if (*data == 5) {
            out.mnemonic = "jmp";
            out.isBranch = true;
            out.switchInfo.cases.push_back({7, 0, false});
        } else if (*data == 6) {
            out.mnemonic = "jmp";
            out.isBranch = true;
            out.branchTarget = 0x9000;
            out.branchTargetValid = true;
        } else if (*data == 7 || *data == 8) {
            out.mnemonic = *data == 7 ? "b" : "bx";
            out.isBranch = true;
            out.flow.kind = FlowKind::ConditionalBranch;
            out.flow.directTarget = va + 2;
            out.flow.directTargetValid = *data == 7;
        }
        (void)va;
        return true;
    }

    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t,
                                         size_t) override { return {}; }
};

struct StoppingDis final : IDisassembler {
    uint64_t stopVA = 0;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "stopping-test"; }
    bool decodeOne(const uint8_t*, size_t size, uint64_t va,
                   Instruction& out) override {
        if (!size || va == stopVA) return false;
        out = Instruction{};
        out.address = va;
        out.length = 1;
        out.mnemonic = "nop";
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t,
                                         size_t) override { return {}; }
};

static bool hasDiagnostic(const ControlFlowGraph& graph, CFGDiagnosticKind kind) {
    for (const CFGDiagnostic& diagnostic : graph.diagnostics)
        if (diagnostic.kind == kind) return true;
    return false;
}

int main() {
    {
        const auto zero = RebaseAddress(RuntimeVA{0x1000}, RuntimeVA{0x1000}, ImageVA{0}, 16);
        CHECK(zero.has_value() && zero->value() == 0);
        CHECK(!RebaseAddress(RuntimeVA{0xfff}, RuntimeVA{0x1000}, ImageVA{0}, 16));
        CHECK(!RebaseAddress(RuntimeVA{0x1010}, RuntimeVA{0x1000}, ImageVA{0}, 16));
        CHECK(!RebaseAddress(RuntimeVA{0x1000}, RuntimeVA{0x1000}, ImageVA{0}, 0));
        const auto maximum = (std::numeric_limits<uint64_t>::max)();
        const auto tail = RebaseAddress(ImageVA{1}, ImageVA{0}, RuntimeVA{maximum - 1}, 3);
        CHECK(tail && tail->value() == maximum);
        CHECK(!RebaseAddress(ImageVA{2}, ImageVA{0}, RuntimeVA{maximum - 1}, 3));
        const PatchTarget file{ImageVA{0}};
        CHECK(!file.live() && file.address() == 0 && file.acceptsSession({}));
        const PatchTarget live{LivePatchTarget{RuntimeVA{0}, {77, 123}}};
        CHECK(live.live() && live.address() == 0 && live.acceptsSession({77, 123}));
        CHECK(!live.acceptsSession({77, 124}) && !live.acceptsSession({78, 123}));
        CHECK(!live.acceptsSession({}));
        const PatchTarget invalid{LivePatchTarget{RuntimeVA{0}, {}}};
        CHECK(!invalid.acceptsSession({}) && !invalid.acceptsSession({77, 123}));
    }
    constexpr uint64_t kMax = (std::numeric_limits<uint64_t>::max)();
    uint64_t out = 0;

    CHECK(CheckedAddressAdd(kMax - 1, 1, out) && out == kMax);
    CHECK(!CheckedAddressAdd(kMax - 1, 2, out));
    CHECK(CheckedAddressAddSigned(5, -5, out) && out == 0);
    CHECK(!CheckedAddressAddSigned(0, -1, out));
    CHECK(CheckedAddressAddSigned(uint64_t{1} << 63,
                                  (std::numeric_limits<int64_t>::min)(), out) && out == 0);
    CHECK(!CheckedAddressAddSigned(kMax, 1, out));

    CHECK(ClampAddressableBytes(0, 17) == 17);
    CHECK(ClampAddressableBytes(kMax - 1, 17) == 2);
    CHECK(ClampAddressableBytes(kMax, 17) == 1);
    CHECK(AddressInSpan(kMax - 1, 2, kMax - 1));
    CHECK(AddressInSpan(kMax - 1, 2, kMax));
    CHECK(!AddressInSpan(kMax - 1, 2, 0));
    CHECK(SaturatingAddressAdd(kMax, 1) == kMax);

    // Exact function ownership is not ordered by the logical entry. A compiler
    // may place a cold chunk below it; entry-only binary search used to miss this
    // chunk and made current-function export/pseudocode reject its cursor.
    {
        FunctionOwnershipIndex ownership;
        ownership.reserve(7);
        ownership.add(0, 0x3000, 0x3000, 0x20);
        ownership.add(0, 0x3000, 0x1000, 0x10); // cold chunk below entry
        ownership.add(1, 0x5000, 0x1008, 0x10); // deterministic overlap winner
        ownership.add(2, 0x5000, 0x1008, 0x04); // equal entry: stable later owner wins
        ownership.add(3, kMax - 1, kMax - 1, 2); // inclusive UINT64_MAX tail
        ownership.finalize();

        CHECK(ownership.owner(0x1002) == 0);
        CHECK(ownership.owner(0x1009) == 2);
        CHECK(ownership.owner(0x1010) == 1);
        CHECK(ownership.owner(0x3001) == 0);
        CHECK(ownership.owner(kMax) == 3);
        CHECK(ownership.owner(0x2000) == FunctionOwnershipIndex::kNoOwner);
    }

    // The supplied buffer is four bytes, but only two byte addresses exist from
    // UINT64_MAX-1. CFG must decode those two and never manufacture VA 0.
    const uint8_t code[] = {1, 2, 0, 0};
    ByteDis dis;
    for (uint8_t opcode : {uint8_t{7}, uint8_t{8}}) {
        const uint8_t conditionalAlias[] = {opcode, 2, 2};
        const auto graph = BuildCFG(conditionalAlias, sizeof(conditionalAlias), 0x1000, dis, 16);
        CHECK(!graph.blocks.empty() && !graph.blocks[0].isUncond);
        bool fallthrough = false;
        if (!graph.blocks.empty())
            for (size_t successor : graph.blocks[0].succ)
                fallthrough |= graph.blocks[successor].start == 0x1001;
        CHECK(fallthrough); // Typed conditional flow overrides mnemonic b/bx.
    }
    ControlFlowGraph g = BuildCFG(code, sizeof(code), kMax - 1, dis, 16);
    CHECK(g.blocks.size() == 2);
    size_t instructionCount = 0;
    bool sawPenultimate = false, sawMax = false, sawZero = false;
    for (const BasicBlock& block : g.blocks) {
        CHECK(block.start >= kMax - 1);
        CHECK(block.end == kMax); // true exclusive 2^64 is represented by saturation
        for (const Instruction& in : block.insns) {
            ++instructionCount;
            sawPenultimate |= in.address == kMax - 1;
            sawMax |= in.address == kMax;
            sawZero |= in.address == 0;
        }
    }
    CHECK(instructionCount == 2 && sawPenultimate && sawMax && !sawZero);

    // A delayed branch owns its architectural delay slot. Its fallthrough edge
    // starts after that slot, while the direct edge still uses the decoder's
    // structured target. The transfer need not be the block's final instruction.
    const uint8_t delayed[] = {3, 4, 2, 0, 2};
    ControlFlowGraph delayedGraph = BuildCFG(delayed, sizeof(delayed), 0x100, dis, 16);
    const BasicBlock* entry = nullptr;
    for (const BasicBlock& block : delayedGraph.blocks)
        if (block.start == 0x100) entry = &block;
    CHECK(entry != nullptr);
    if (entry) {
        CHECK(entry->insns.size() == 2);
        CHECK(entry->transferIndex == 0);
        CHECK(entry->insns[1].address == 0x101);
        CHECK(entry->end == 0x102);
        CHECK(BlockTransferInstruction(*entry).address == 0x100);
        bool sawFallthrough = false, sawTarget = false;
        for (size_t successor : entry->succ) {
            CHECK(successor < delayedGraph.blocks.size());
            if (successor >= delayedGraph.blocks.size()) continue;
            sawFallthrough |= delayedGraph.blocks[successor].start == 0x102;
            sawTarget |= delayedGraph.blocks[successor].start == 0x104;
        }
        CHECK(sawFallthrough && sawTarget);
    }

    // Completeness reasons are typed at the CFG boundary. Consumers must not
    // recover these categories by matching the legacy reason prose.
    {
        const uint8_t bytes[] = {0, 0};
        const ControlFlowGraph limited = BuildCFG(bytes, sizeof(bytes), 0x2000, dis, 1);
        CHECK(!limited.complete);
        CHECK(hasDiagnostic(limited, CFGDiagnosticKind::InstructionLimit));
        CHECK(!limited.incompleteReason.empty());

        StoppingDis stopped;
        stopped.stopVA = 0x2101;
        const ControlFlowGraph failed = BuildCFG(bytes, sizeof(bytes), 0x2100, stopped, 16);
        CHECK(!failed.complete);
        CHECK(hasDiagnostic(failed, CFGDiagnosticKind::DecodeFailure));
        CHECK(failed.diagnostics.front().addressValid);
        CHECK(failed.diagnostics.front().address == 0x2101);

        const uint8_t invalidSwitch[] = {5};
        const ControlFlowGraph missingTarget =
            BuildCFG(invalidSwitch, sizeof(invalidSwitch), 0x2200, dis, 16);
        CHECK(hasDiagnostic(missingTarget, CFGDiagnosticKind::MissingTarget));

        const uint8_t externalJump[] = {6};
        const ControlFlowGraph externalTarget =
            BuildCFG(externalJump, sizeof(externalJump), 0x2300, dis, 16);
        CHECK(hasDiagnostic(externalTarget, CFGDiagnosticKind::ExternalTarget));

        const ControlFlowGraph missingChunk = BuildCFG(
            std::vector<CFGCodeChunk>{{nullptr, 1, 0x3000}}, dis, 16);
        CHECK(hasDiagnostic(missingChunk, CFGDiagnosticKind::MissingChunk));
        const ControlFlowGraph missingWindow = BuildCFG(nullptr, 1, 0x3100, dis, 16);
        CHECK(hasDiagnostic(missingWindow, CFGDiagnosticKind::MissingChunk));

        const uint8_t firstChunk[] = {0, 0};
        const uint8_t secondChunk[] = {0, 0};
        const ControlFlowGraph overlap = BuildCFG(
            std::vector<CFGCodeChunk>{{firstChunk, sizeof(firstChunk), 0x4000},
                                      {secondChunk, sizeof(secondChunk), 0x4001}},
            dis, 16);
        CHECK(hasDiagnostic(overlap, CFGDiagnosticKind::OverlappingChunk));

        const ControlFlowGraph chunkLimited = BuildCFG(
            std::vector<CFGCodeChunk>{{firstChunk, sizeof(firstChunk), 0x5000}},
            dis, 1);
        CHECK(hasDiagnostic(chunkLimited, CFGDiagnosticKind::InstructionLimit));

        stopped.stopVA = 0x6001;
        const ControlFlowGraph chunkDecodeFailure = BuildCFG(
            std::vector<CFGCodeChunk>{{firstChunk, sizeof(firstChunk), 0x6000}},
            stopped, 16);
        CHECK(hasDiagnostic(chunkDecodeFailure, CFGDiagnosticKind::DecodeFailure));

        const ControlFlowGraph chunkMissingTarget = BuildCFG(
            std::vector<CFGCodeChunk>{{invalidSwitch, sizeof(invalidSwitch), 0x7000}},
            dis, 16);
        CHECK(hasDiagnostic(chunkMissingTarget, CFGDiagnosticKind::MissingTarget));
        const ControlFlowGraph chunkExternalTarget = BuildCFG(
            std::vector<CFGCodeChunk>{{externalJump, sizeof(externalJump), 0x7100}},
            dis, 16);
        CHECK(hasDiagnostic(chunkExternalTarget, CFGDiagnosticKind::ExternalTarget));
    }

    if (!g_fail) std::printf("address_span_test: all checks passed\n");
    return g_fail ? 1 : 0;
}
