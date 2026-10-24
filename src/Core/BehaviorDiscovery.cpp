#include "BehaviorDiscovery.h"
#include <algorithm>
#include <map>
#include <set>
#include <cmath>

namespace ds {
namespace {
struct Key {
    uint64_t address; bool file;
    bool operator<(const Key& b) const { return file != b.file ? file < b.file : address < b.address; }
};
Key keyFor(const PrismFuncStat& f, const std::vector<BehaviorSampleRange>& ranges) {
    bool found = false; uint64_t owner = 0;
    auto it = std::upper_bound(ranges.begin(), ranges.end(), f.address,
        [](uint64_t va, const auto& r) { return va < r.begin; });
    unsigned searched = 0;
    while (it != ranges.begin() && searched++ < 32) {
        const auto& r = *--it;
        if (f.address < r.begin || f.address - r.begin >= r.size) continue;
        if (found && owner != r.functionVA) return {f.address, false};
        found = true; owner = r.functionVA;
    }
    return {found ? owner : f.address, found};
}
double coverage(const PrismReport& r) {
    const auto& q = r.quality;
    if (!q.sampledEvents || !q.samplesWithStacks) return 0;
    const double delivered = static_cast<double>(q.sampledEvents);
    const double stacks = std::min(1.0, q.samplesWithStacks / delivered);
    const double retained = std::min(1.0, std::max(0, r.totalSamples) / static_cast<double>(q.samplesWithStacks));
    return stacks * retained * delivered / (delivered + q.lostEvents);
}
}
BehaviorActivityReport CompareBehaviorActivity(const std::vector<BehaviorSampleTrial>& trials,
                                                const std::vector<BehaviorSampleRange>& ranges) {
    BehaviorActivityReport result;
    struct Sum { BehaviorActivityCandidate candidate; double baselineTime=0, actionTime=0; };
    std::map<Key, Sum> sums;
    auto ordered = ranges;
    std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) { return a.begin < b.begin; });
    // An overlapping ownership range is not a proof of function membership.
    std::vector<BehaviorSampleRange> exact;
    uint64_t previousEnd = 0;
    for (size_t i = 0; i < ordered.size(); ++i) {
        const auto& r = ordered[i];
        const bool valid = r.size && r.begin <= UINT64_MAX - r.size;
        const uint64_t end = valid ? r.begin + r.size : UINT64_MAX;
        const bool nextOverlap = i + 1 < ordered.size() && ordered[i + 1].begin < end;
        if (valid && r.begin >= previousEnd && !nextOverlap) exact.push_back(r);
        previousEnd = std::max(previousEnd, end);
    }
    double totalBaselineTime = 0, totalActionTime = 0;
    const size_t count = std::min<size_t>(8, trials.size());
    if (trials.size() > count) result.partial = true;
    for (size_t i = 0; i < count; ++i) {
        const auto& t = trials[i];
        if (!t.baseline.report || !t.action.report || !t.baseline.durationMs || !t.action.durationMs) {
            result.partial = true; continue;
        }
        const auto& b = *t.baseline.report; const auto& a = *t.action.report;
        const double bc = coverage(b), ac = coverage(a);
        if (bc <= 0 || ac <= 0 || b.quality.collector != a.quality.collector) {
            result.partial = true; continue;
        }
        ++result.comparedTrials;
        if (b.quality.degraded || a.quality.degraded || b.quality.lostBuffers || a.quality.lostBuffers ||
            b.quality.lostEvents || a.quality.lostEvents ||
            b.quality.samplesWithStacks > static_cast<uint64_t>(std::max(0,b.totalSamples)) ||
            a.quality.samplesWithStacks > static_cast<uint64_t>(std::max(0,a.totalSamples)))
            result.partial = true;
        std::map<Key, double> bm, am;
        const auto collect = [&](const PrismReport& r, std::map<Key,double>& hits) {
            for (const auto& f : r.functions) {
                const Key key = keyFor(f, exact);
                // Self samples are disjoint; summing inclusive symbols can
                // double count recursion or multiple offsets of one function.
                hits[key] += std::max(0, f.self);
                if (sums.size() >= 1024 && !sums.contains(key)) { result.partial = true; continue; }
                auto& c = sums[key].candidate;
                c.address = key.address; c.fileFunction = key.file;
                if (c.symbol.empty()) c.symbol = f.symbol;
            }
        };
        collect(b, bm); collect(a, am);
        const double bt = t.baseline.durationMs * bc / 1000.0;
        const double at = t.action.durationMs * ac / 1000.0;
        totalBaselineTime += bt; totalActionTime += at;
        for (auto& [key, sum] : sums) {
            const double bh = bm[key], ah = am[key];
            sum.candidate.baselinePerSecond += bh;
            sum.candidate.actionPerSecond += ah;
            sum.baselineTime += bt; sum.actionTime += at;
            sum.candidate.baselineShare += b.totalSamples > 0 ? bh / b.totalSamples : 0;
            sum.candidate.actionShare += a.totalSamples > 0 ? ah / a.totalSamples : 0;
            ++sum.candidate.comparedTrials;
            if (ah >= 2 && ah / at > bh / bt) ++sum.candidate.supportingTrials;
        }
    }
    for (auto& [key, sum] : sums) {
        auto& c = sum.candidate;
        if (!c.comparedTrials) continue;
        c.comparedTrials = result.comparedTrials;
        c.baselinePerSecond /= totalBaselineTime; c.actionPerSecond /= totalActionTime;
        c.excessPerSecond = c.actionPerSecond - c.baselinePerSecond;
        c.baselineShare /= c.comparedTrials; c.actionShare /= c.comparedTrials;
        result.candidates.push_back(std::move(c));
    }
    std::sort(result.candidates.begin(), result.candidates.end(), [](const auto& a, const auto& b) {
        if (a.supportingTrials != b.supportingTrials) return a.supportingTrials > b.supportingTrials;
        if (a.excessPerSecond != b.excessPerSecond) return a.excessPerSecond > b.excessPerSecond;
        if (a.fileFunction != b.fileFunction) return a.fileFunction > b.fileFunction;
        return a.address < b.address;
    });
    result.limitations.push_back("Sampled activity establishes correlation, not exact call order or causation. Short functions can be missed; use value scans or focused traces.");
    if (result.partial) result.limitations.push_back("Partial collection or bounds: missing stack coverage, mismatched collectors and untimed windows are excluded. Retained rolling samples and lost events reduce measured coverage; lost buffers cannot be numerically corrected.");
    if (!result.comparedTrials) result.limitations.push_back("No baseline/action pair has measurable time and stack coverage.");
    return result;
}
bool BindBehaviorObservedElement(const BehaviorOperation& operation,
    const ActionCaptureEvent& event, bool is32,
    uint64_t selectedAddress, uint8_t selectedBytes, const std::string& label,
    BehaviorObservedElement& result) {
    result = {};
    if (!operation.exact || !operation.field.valid || operation.kind == BehaviorOperationKind::Read ||
        !event.writerKnown || !event.completed || event.kind != ActionCaptureEventKind::Write ||
        !event.beforeValid || !event.afterValid || event.memoryAddress != selectedAddress ||
        event.valueSize != selectedBytes || selectedBytes * 8 != operation.field.widthBits ||
        !event.addressComponentsValid || (event.addressWidthBits != 32 && event.addressWidthBits != 64) ||
        (is32 && event.addressWidthBits != 32) || label.empty() || label.size() > 96) return false;
    if (!event.indexRegister.empty() && event.scale != 1 && event.scale != 2 && event.scale != 4 && event.scale != 8) return false;
    const uint64_t scaled = event.indexValue * static_cast<uint64_t>(event.scale);
    uint64_t computed = event.baseValue + scaled + static_cast<uint64_t>(event.displacement);
    if (event.addressWidthBits == 32) computed &= UINT32_MAX;
    if (computed != selectedAddress) return false;
    result.family=operation.field; result.functionVA=operation.functionVA; result.instructionVA=operation.instructionVA;
    result.address=selectedAddress; result.sequence=event.sequence; result.bytes=selectedBytes; result.label=label;
    result.machineBase=event.baseValue;result.machineIndex=event.indexValue;result.machineIndexValid=!event.indexRegister.empty();
    result.scale=event.scale;result.displacement=event.displacement;
    switch (operation.kind) {
        case BehaviorOperationKind::Set: result.operation="setter";break;
        case BehaviorOperationKind::Increment: result.operation="increment";break;
        case BehaviorOperationKind::Decrement: result.operation="decrement";break;
        default: result.operation="adjust";break;
    }
    return true;
}
} // namespace ds
