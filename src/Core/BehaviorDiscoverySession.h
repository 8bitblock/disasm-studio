#pragma once
#include "BehaviorDiscovery.h"
#include "PrismSampler.h"
#include "AttachImagePolicy.h"
#include "DebugTargetIdentity.h"
#include "OwnedTask.h"

namespace ds {
enum class BehaviorDiscoveryPhase { Idle, Countdown, Baseline, FinishBaseline, Ready, Action, FinishAction, Comparing, Complete, Failed };
class BehaviorDiscoverySession {
public:
    ~BehaviorDiscoverySession();
    bool start(DebugTargetIdentity target, uint64_t creationTime, uint64_t nowMs,
               PrismStartMode mode, bool prismBusy, std::vector<BehaviorSampleRange> ranges,
               std::string& error);
    void tick(DebugTargetIdentity current, uint64_t nowMs);
    void recordAction(uint64_t nowMs);
    void stopWindow(uint64_t nowMs);
    void cancel(const std::string& reason);
    bool busy() const;
    BehaviorDiscoveryPhase phase = BehaviorDiscoveryPhase::Idle;
    DebugTargetIdentity target{};
    uint64_t creationTime = 0, phaseStartedMs = 0;
    std::string status;
    std::vector<BehaviorSampleTrial> trials;
    BehaviorActivityReport activity;
private:
    void startWindow(bool action, uint64_t nowMs);
    PrismSampler sampler_;
    PrismStartMode mode_ = PrismStartMode::EtwOnly;
    BehaviorSampleTrial pending_;
    std::vector<BehaviorSampleRange> ranges_;
    uint64_t durationMs_ = 0, finishingAt_ = 0;
    bool startComparison();
    void pollComparison(bool closing = false);
    detail::OwnedTask<BehaviorActivityReport> comparison_;
    DebugTargetIdentity comparisonTarget_{};
    uint64_t comparisonBirth_ = 0;
    bool comparisonRetired_ = false;
    friend struct BehaviorDiscoverySessionTestAccess;
};
} // namespace ds
