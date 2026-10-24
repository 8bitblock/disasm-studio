#pragma once
#include "Prism.h"
#include "ActionCapture.h"
#include "BehaviorEvidence.h"
#include <memory>

namespace ds {
// Ranges are captured from the exact analyzed image and translated once for the
// recording owner. Sampling correlation never promotes a guessed name to proof.
struct BehaviorSampleRange { uint64_t begin = 0, size = 0, functionVA = 0; };
struct BehaviorSampleWindow {
    uint64_t durationMs = 0;
    std::shared_ptr<const PrismReport> report;
};
struct BehaviorSampleTrial { BehaviorSampleWindow baseline, action; };
struct BehaviorActivityCandidate {
    uint64_t address = 0;
    bool fileFunction = false;
    std::string symbol;
    double baselinePerSecond = 0, actionPerSecond = 0, excessPerSecond = 0;
    double baselineShare = 0, actionShare = 0;
    unsigned supportingTrials = 0, comparedTrials = 0;
};
struct BehaviorActivityReport {
    std::vector<BehaviorActivityCandidate> candidates;
    std::vector<std::string> limitations;
    unsigned comparedTrials = 0;
    bool partial = false;
};
// Historical identity of one observed live element. This is deliberately not a
// BehaviorSubjectEvidence: a labeled array element never names its entire family.
struct BehaviorObservedElement {
    BehaviorFieldIdentity family;
    uint64_t functionVA = 0, instructionVA = 0, address = 0, sequence = 0, captureGeneration = 0;
    uint64_t machineBase = 0, machineIndex = 0;
    int32_t scale = 0;
    int64_t displacement = 0;
    bool machineIndexValid = false;
    uint8_t bytes = 0;
    std::string label, operation;
};
bool BindBehaviorObservedElement(const BehaviorOperation& operation,
    const ActionCaptureEvent& event,
    bool is32, uint64_t selectedAddress, uint8_t selectedBytes,
    const std::string& label, BehaviorObservedElement& result);
// Bounded to eight paired trials and 1024 candidates. Both elapsed time and
// delivered stack coverage are normalized; missing coverage is never guessed.
BehaviorActivityReport CompareBehaviorActivity(
    const std::vector<BehaviorSampleTrial>& trials,
    const std::vector<BehaviorSampleRange>& ranges = {});
} // namespace ds
