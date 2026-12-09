#pragma once
//
// CfgLayout.h
// Pure C++20 Foundation Sugiyama hierarchical Control-Flow Graph layout,
// edge polarity classifier (True/False/Unconditional/SwitchCase/LoopBackEdge),
// multi-representation block card formatter (Assembly, SSA Micro-IR, Python 3),
// node folding, inline basic-block search, and SnippetEmulator execution-path
// overlay engine.
//
#include "CFG.h"
#include "Decompiler.h"
#include "SnippetEmulator.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ds {

enum class CfgBlockDisplayMode : uint8_t {
    Assembly = 0,
    SsaIr = 1,
    Python = 2,
};

inline const char* CfgBlockDisplayModeName(CfgBlockDisplayMode mode) noexcept {
    switch (mode) {
    case CfgBlockDisplayMode::Assembly: return "Assembly";
    case CfgBlockDisplayMode::SsaIr:    return "SSA IR";
    case CfgBlockDisplayMode::Python:   return "Python";
    }
    return "Assembly";
}

enum class CfgEdgePolarity : uint8_t {
    Unconditional = 0,
    TrueBranch,
    FalseFallthrough,
    SwitchCase,
    LoopBackEdge,
};

inline const char* CfgEdgePolarityLabel(CfgEdgePolarity p) noexcept {
    switch (p) {
    case CfgEdgePolarity::Unconditional:    return "jmp";
    case CfgEdgePolarity::TrueBranch:       return "T";
    case CfgEdgePolarity::FalseFallthrough: return "F";
    case CfgEdgePolarity::SwitchCase:       return "case";
    case CfgEdgePolarity::LoopBackEdge:     return "loop";
    }
    return "";
}

struct CfgBlockLine {
    uint64_t va = 0;
    bool vaValid = false;
    std::string addressLabel;
    std::string text;
    bool isBranchOrTerminator = false;
    bool isEmulatedStep = false;
    uint32_t emulatedHitCount = 0;
};

struct CfgVisualPoint {
    float x = 0.0f;
    float y = 0.0f;
};

struct CfgVisualNode {
    size_t blockIndex = 0;
    uint64_t startVA = 0;
    uint64_t endVA = 0;
    std::string title;
    std::string badge;
    int layer = 0;
    int orderInLayer = 0;
    float x = 0.0f;
    float y = 0.0f;
    float width = 300.0f;
    float height = 96.0f;

    bool isEntry = false;
    bool isReturn = false;
    bool isLoopHeader = false;
    bool isSwitch = false;
    bool isFolded = false;
    bool matchesSearch = false;
    bool containsActiveCursor = false;
    bool visitedByEmulator = false;
    uint32_t emulatorVisitCount = 0;

    std::vector<size_t> predecessors;
    std::vector<size_t> successors;

    std::vector<CfgBlockLine> assemblyLines;
    std::vector<CfgBlockLine> ssaIrLines;
    std::vector<CfgBlockLine> pythonLines;

    const std::vector<CfgBlockLine>& linesForMode(CfgBlockDisplayMode mode) const noexcept {
        switch (mode) {
        case CfgBlockDisplayMode::SsaIr:  return ssaIrLines;
        case CfgBlockDisplayMode::Python: return pythonLines;
        case CfgBlockDisplayMode::Assembly:
        default:                          return assemblyLines;
        }
    }
};

struct CfgVisualEdge {
    size_t fromBlock = 0;
    size_t toBlock = 0;
    uint64_t fromVA = 0;
    uint64_t toVA = 0;
    CfgEdgePolarity polarity = CfgEdgePolarity::Unconditional;
    bool isBackEdge = false;
    bool traversedByEmulator = false;
    uint32_t emulatorTraversalCount = 0;
    std::string label;
    std::vector<CfgVisualPoint> waypoints;
};

struct CfgLayoutOptions {
    CfgBlockDisplayMode displayMode = CfgBlockDisplayMode::Assembly;
    uint64_t activeCursorVA = 0;
    bool hasActiveCursorVA = false;
    std::string searchQuery;
    std::unordered_set<uint64_t> foldedBlockStartVAs;
    std::unordered_map<uint64_t, std::pair<float, float>> manualNodeOffsets;
    float charWidthPx = 7.4f;
    float lineHeightPx = 18.0f;
    float headerHeightPx = 30.0f;
    float horizontalGapPx = 56.0f;
    float verticalGapPx = 64.0f;
    float minBlockWidthPx = 248.0f;
    float maxBlockWidthPx = 520.0f;
};

struct CfgVisualModel {
    uint64_t functionStartVA = 0;
    bool complete = true;
    std::string incompleteReason;
    std::vector<CfgVisualNode> nodes;
    std::vector<CfgVisualEdge> edges;
    float canvasMinX = 0.0f;
    float canvasMinY = 0.0f;
    float canvasMaxX = 640.0f;
    float canvasMaxY = 480.0f;
    uint32_t loopBackEdgeCount = 0;
    uint32_t searchMatchBlockCount = 0;
    size_t activeBlockIndex = SIZE_MAX;
};

CfgVisualModel BuildCfgVisualModel(
    const ControlFlowGraph& cfg,
    const DecompResult* cDecomp = nullptr,
    const DecompResult* pyDecomp = nullptr,
    const DecompileIRFunction* normalizedIr = nullptr,
    const SnippetEmulatorResult* emulatedRun = nullptr,
    const CfgLayoutOptions& options = {});

// Re-routes edges and canvas bounds in O(V + E) after interactive node dragging
// without re-running Sugiyama layering or decompiler line projection.
void RecomputeCfgEdgesAndBounds(CfgVisualModel& model);

} // namespace ds
