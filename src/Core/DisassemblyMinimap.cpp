#include "DisassemblyMinimap.h"

#include <algorithm>
#include <array>
#include <cmath>

namespace ds {
namespace {

bool isSectionWritable(BinFormat fmt, const Section& sec) noexcept {
    if (fmt == BinFormat::PE32 || fmt == BinFormat::PE32Plus) {
        return (sec.characteristics & 0x80000000u) != 0; // IMAGE_SCN_MEM_WRITE
    }
    if (fmt == BinFormat::ELF) {
        return (sec.characteristics & 0x1u) != 0; // SHF_WRITE
    }
    return (sec.characteristics & 0x2u) != 0; // VM_PROT_WRITE
}

float computeSampledEntropyNormalized(const uint8_t* ptr, size_t len) noexcept {
    if (!ptr || len == 0) return 0.0f;
    std::array<uint32_t, 256> counts{};
    const size_t maxSamples = 256;
    const size_t stride = std::max<size_t>(1, len / maxSamples);
    size_t sampled = 0;
    for (size_t i = 0; i < len && sampled < maxSamples; i += stride) {
        ++counts[ptr[i]];
        ++sampled;
    }
    if (sampled <= 1) return 0.0f;
    const double invN = 1.0 / static_cast<double>(sampled);
    double h = 0.0;
    for (uint32_t c : counts) {
        if (c == 0) continue;
        const double p = static_cast<double>(c) * invN;
        h -= p * std::log2(p);
    }
    return static_cast<float>(std::clamp(h / 8.0, 0.0, 1.0));
}

} // namespace

DisassemblyMinimapModel BuildDisassemblyMinimap(
    const BinaryFile& binary,
    uint64_t cursorVA,
    const std::vector<uint64_t>& functionVAs,
    const std::vector<uint64_t>& patchVAs,
    const std::vector<uint64_t>& breakpointVAs,
    const std::vector<uint64_t>& stringVAs,
    size_t binCount) {
    DisassemblyMinimapModel model;
    if (!binary.loaded() || binCount == 0) return model;

    const uint64_t base = binary.imageBase();
    uint64_t lo = UINT64_MAX;
    uint64_t hi = 0;
    for (const auto& sec : binary.sections()) {
        const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
        if (span == 0) continue;
        const uint64_t s = base + sec.virtualAddress;
        const uint64_t e = s + span;
        lo = std::min(lo, s);
        hi = std::max(hi, e);
    }
    if (lo == UINT64_MAX || hi <= lo) {
        lo = base;
        hi = base + std::max<uint64_t>(1, binary.bytes().size());
    }

    model.minVA = lo;
    model.maxVA = hi;
    const uint64_t totalSpan = hi - lo;

    if (cursorVA <= lo) model.cursorRatio = 0.0f;
    else if (cursorVA >= hi) model.cursorRatio = 1.0f;
    else model.cursorRatio = static_cast<float>(static_cast<double>(cursorVA - lo) / static_cast<double>(totalSpan));

    model.bins.resize(binCount);
    for (size_t i = 0; i < binCount; ++i) {
        auto& b = model.bins[i];
        b.index = static_cast<uint32_t>(i);
        b.startVA = lo + static_cast<uint64_t>((static_cast<double>(i) / static_cast<double>(binCount)) * static_cast<double>(totalSpan));
        b.endVA = (i + 1 == binCount)
                      ? hi
                      : lo + static_cast<uint64_t>((static_cast<double>(i + 1) / static_cast<double>(binCount)) * static_cast<double>(totalSpan));
        if (b.endVA <= b.startVA) b.endVA = b.startVA + 1;

        const uint64_t midVA = b.startVA + (b.endVA - b.startVA) / 2;
        for (const auto& sec : binary.sections()) {
            const uint64_t span = std::max<uint64_t>(sec.virtualSize, sec.rawSize);
            if (span == 0) continue;
            const uint64_t s = base + sec.virtualAddress;
            const uint64_t e = s + span;
            if (midVA >= s && midVA < e) {
                b.sectionName = sec.name;
                if (sec.executable) b.kind = MinimapBinKind::Code;
                else if (isSectionWritable(binary.format(), sec)) b.kind = MinimapBinKind::WritableData;
                else b.kind = MinimapBinKind::ReadOnlyData;
                break;
            }
        }

        size_t avail = 0;
        const uint8_t* ptr = binary.ptrFromVA(b.startVA, avail);
        if (ptr && avail > 0) {
            const size_t sampleSpan = static_cast<size_t>(
                std::min<uint64_t>(avail, std::max<uint64_t>(1, b.endVA - b.startVA)));
            b.entropyNormalized = computeSampledEntropyNormalized(ptr, sampleSpan);
        }
    }

    auto vaToBinIndex = [&](uint64_t va) -> size_t {
        if (va < lo || va >= hi) return SIZE_MAX;
        const double r = static_cast<double>(va - lo) / static_cast<double>(totalSpan);
        const size_t idx = static_cast<size_t>(r * static_cast<double>(binCount));
        return std::min<size_t>(idx, binCount - 1);
    };

    for (uint64_t va : functionVAs) {
        const size_t idx = vaToBinIndex(va);
        if (idx < binCount) ++model.bins[idx].functionCount;
    }
    for (uint64_t va : patchVAs) {
        const size_t idx = vaToBinIndex(va);
        if (idx < binCount) ++model.bins[idx].patchCount;
    }
    for (uint64_t va : breakpointVAs) {
        const size_t idx = vaToBinIndex(va);
        if (idx < binCount) ++model.bins[idx].breakpointCount;
    }
    for (uint64_t va : stringVAs) {
        const size_t idx = vaToBinIndex(va);
        if (idx < binCount) ++model.bins[idx].stringCount;
    }

    return model;
}

uint64_t MinimapRatioToVA(const DisassemblyMinimapModel& model, float ratio) noexcept {
    if (model.maxVA <= model.minVA) return model.minVA;
    const double clamped = std::clamp(static_cast<double>(ratio), 0.0, 1.0);
    return model.minVA + static_cast<uint64_t>(clamped * static_cast<double>(model.maxVA - model.minVA));
}

bool CycleBreakpointVA(
    const std::vector<uint64_t>& breakpointVAs,
    uint64_t currentVA,
    int direction,
    uint64_t& nextVAOut) {
    if (breakpointVAs.empty()) return false;
    std::vector<uint64_t> sorted = breakpointVAs;
    std::sort(sorted.begin(), sorted.end());
    sorted.erase(std::unique(sorted.begin(), sorted.end()), sorted.end());

    if (direction >= 0) {
        auto it = std::upper_bound(sorted.begin(), sorted.end(), currentVA);
        nextVAOut = (it != sorted.end()) ? *it : sorted.front();
    } else {
        auto it = std::lower_bound(sorted.begin(), sorted.end(), currentVA);
        nextVAOut = (it != sorted.begin()) ? *std::prev(it) : sorted.back();
    }
    return true;
}

} // namespace ds
