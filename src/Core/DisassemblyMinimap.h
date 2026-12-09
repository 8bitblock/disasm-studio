#pragma once
//
// DisassemblyMinimap.h
// Pure C++20 Foundation 96-bin structural overview minimap model for binary
// images: classifies bins by executable/read-only/writable section coverage,
// estimates Shannon byte entropy, overlays patch/function/string/breakpoint
// markers, and supports wrap-around breakpoint cycling.
//
#include "BinaryFile.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace ds {

enum class MinimapBinKind : uint8_t {
    Unmapped = 0,
    Code,
    ReadOnlyData,
    WritableData,
};

struct DisassemblyMinimapBin {
    uint32_t index = 0;
    uint64_t startVA = 0;
    uint64_t endVA = 0;
    MinimapBinKind kind = MinimapBinKind::Unmapped;
    float entropyNormalized = 0.0f; // 0.0 .. 1.0 (Shannon entropy / 8.0)
    uint32_t functionCount = 0;
    uint32_t patchCount = 0;
    uint32_t breakpointCount = 0;
    uint32_t stringCount = 0;
    std::string sectionName;
};

struct DisassemblyMinimapModel {
    uint64_t minVA = 0;
    uint64_t maxVA = 0;
    std::vector<DisassemblyMinimapBin> bins;
    float cursorRatio = 0.0f;
};

DisassemblyMinimapModel BuildDisassemblyMinimap(
    const BinaryFile& binary,
    uint64_t cursorVA,
    const std::vector<uint64_t>& functionVAs,
    const std::vector<uint64_t>& patchVAs,
    const std::vector<uint64_t>& breakpointVAs,
    const std::vector<uint64_t>& stringVAs = {},
    size_t binCount = 96);

uint64_t MinimapRatioToVA(const DisassemblyMinimapModel& model, float ratio) noexcept;

// Cycles forward (+1) or backward (-1) across sorted breakpoint VAs with wrap-around.
// Returns false when `breakpointVAs` is empty.
bool CycleBreakpointVA(
    const std::vector<uint64_t>& breakpointVAs,
    uint64_t currentVA,
    int direction,
    uint64_t& nextVAOut);

} // namespace ds
