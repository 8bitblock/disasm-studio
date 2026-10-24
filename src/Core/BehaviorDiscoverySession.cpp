#include "BehaviorDiscoverySession.h"
#include <algorithm>
namespace ds {
BehaviorDiscoverySession::~BehaviorDiscoverySession() {
    comparisonRetired_ = true;
    pollComparison(true);
}
bool BehaviorDiscoverySession::startComparison() {
    if (comparison_.valid()) return false;
    try {
        const auto windows = trials;
        const auto ranges = ranges_;
        std::string status = "Comparing activity and collection coverage...";
        if (!comparison_.start([windows, ranges] { return CompareBehaviorActivity(windows, ranges); })) return false;
        comparisonTarget_ = target;
        comparisonBirth_ = creationTime;
        comparisonRetired_ = false;
        phase = BehaviorDiscoveryPhase::Comparing;
        this->status.swap(status);
        return true;
    } catch (...) {
        sampler_.requestStop(); phase = BehaviorDiscoveryPhase::Failed;
        try { status = "Could not start activity comparison; recorded windows remain available."; }
        catch (...) { status.clear(); }
        return false;
    }
}
void BehaviorDiscoverySession::pollComparison(bool closing) {
    if (!comparison_.valid() || (!closing && !comparison_.ready())) return;
    try {
        auto result = comparison_.get();
        if (!closing && !comparisonRetired_ && phase == BehaviorDiscoveryPhase::Comparing &&
            DebugTargetIdentityMatches(comparisonTarget_, target) && comparisonBirth_ == creationTime) {
            std::string next = "Action comparison ready. Repeat a baseline/action pair to strengthen the ranking.";
            activity = std::move(result);
            phase = BehaviorDiscoveryPhase::Complete;
            status.swap(next);
        }
    } catch (const std::exception& failure) {
        phase = BehaviorDiscoveryPhase::Failed;
        try { status = std::string("Activity comparison failed: ") + failure.what(); } catch (...) { status.clear(); }
    } catch (...) {
        phase = BehaviorDiscoveryPhase::Failed;
        try { status = "Activity comparison failed; retained recordings remain available for a retry."; } catch (...) { status.clear(); }
    }
    comparisonRetired_ = false;
}
bool BehaviorDiscoverySession::busy() const {
    return phase == BehaviorDiscoveryPhase::Countdown || phase == BehaviorDiscoveryPhase::Baseline ||
        phase == BehaviorDiscoveryPhase::FinishBaseline || phase == BehaviorDiscoveryPhase::Ready ||
        phase == BehaviorDiscoveryPhase::Action || phase == BehaviorDiscoveryPhase::FinishAction ||
        phase == BehaviorDiscoveryPhase::Comparing || sampler_.running() || comparison_.valid();
}
bool BehaviorDiscoverySession::start(DebugTargetIdentity owner, uint64_t birth, uint64_t nowMs,
    PrismStartMode mode, bool prismBusy, std::vector<BehaviorSampleRange> ranges, std::string& error) {
    pollComparison();
    if (comparison_.valid()) { error = "The previous activity comparison is still retiring; wait before recording again."; return false; }
    if (busy() || prismBusy) { error = "Stop the active Prism/discovery collection before starting another recording."; return false; }
    if (!owner.valid() || !birth) { error = "Attach the matching process before recording an action."; return false; }
    if (!DebugTargetIdentityMatches(target, owner) || creationTime != birth) { trials.clear(); activity = {}; }
    target = owner; creationTime = birth; mode_ = mode; ranges_ = std::move(ranges); pending_ = {};
    phase = BehaviorDiscoveryPhase::Countdown; phaseStartedMs = nowMs;
    status = "Baseline starts after a 3-second countdown. Play normally without the selected action.";
    return true;
}
void BehaviorDiscoverySession::startWindow(bool action, uint64_t nowMs) {
    std::string error;
    if (!sampler_.start(target.pid, mode_, error)) { cancel(error); return; }
    phaseStartedMs = nowMs; phase = action ? BehaviorDiscoveryPhase::Action : BehaviorDiscoveryPhase::Baseline;
    status = action ? "Perform the action now (15 seconds)." : "Recording ordinary activity (5 seconds).";
}
void BehaviorDiscoverySession::recordAction(uint64_t nowMs) {
    if (phase == BehaviorDiscoveryPhase::Ready) startWindow(true, nowMs);
}
void BehaviorDiscoverySession::stopWindow(uint64_t nowMs) {
    const bool action = phase == BehaviorDiscoveryPhase::Action;
    if (!action && phase != BehaviorDiscoveryPhase::Baseline) return;
    durationMs_ = nowMs > phaseStartedMs ? nowMs - phaseStartedMs : 1;
    finishingAt_ = nowMs; sampler_.requestStop();
    phase = action ? BehaviorDiscoveryPhase::FinishAction : BehaviorDiscoveryPhase::FinishBaseline;
    status = "Finalizing sampled activity...";
}
void BehaviorDiscoverySession::cancel(const std::string& reason) {
    sampler_.requestStop(); pending_ = {}; phase = BehaviorDiscoveryPhase::Failed;
    comparisonRetired_ = comparison_.valid();
    status = reason;
}
void BehaviorDiscoverySession::tick(DebugTargetIdentity current, uint64_t nowMs) {
    if (busy() && !DebugTargetIdentityMatches(current, target)) {
        cancel("Recording retired because the debugger session changed.");
        pollComparison();
        return;
    }
    if (comparison_.valid()) { pollComparison(); return; }
    if (phase == BehaviorDiscoveryPhase::Comparing) { cancel("Activity comparison did not start."); return; }
    if (phase == BehaviorDiscoveryPhase::Countdown) {
        if (nowMs - phaseStartedMs >= 3000) startWindow(false, nowMs);
        return;
    }
    const uint64_t actualBirth = sampler_.creationTime100ns();
    if (busy() && actualBirth && actualBirth != creationTime) { cancel("Recording retired because the process creation identity changed."); return; }
    if (phase == BehaviorDiscoveryPhase::Baseline || phase == BehaviorDiscoveryPhase::Action) {
        if (!sampler_.running()) {
            const std::string error = sampler_.lastError();
            cancel(error.empty() ? "Collector stopped before completing the window." : error); return;
        }
        const uint64_t limit = phase == BehaviorDiscoveryPhase::Baseline ? 5000 : 15000;
        if (nowMs - phaseStartedMs >= limit) stopWindow(nowMs);
    }
    if (phase != BehaviorDiscoveryPhase::FinishBaseline && phase != BehaviorDiscoveryPhase::FinishAction) return;
    if (sampler_.running() || sampler_.reportGeneration() != sampler_.sampleGeneration()) {
        if (nowMs - finishingAt_ > 10000) cancel("Collector did not finish publishing; retry after it stops.");
        return;
    }
    const auto report = sampler_.report();
    if (!report || !report->totalSamples) {
        const auto error = sampler_.lastError();
        cancel(error.empty() ? "No samples were collected. Run the process and retry, or explicitly select compatibility collection." : error); return;
    }
    BehaviorSampleWindow window{durationMs_, report};
    if (phase == BehaviorDiscoveryPhase::FinishBaseline) {
        pending_.baseline = std::move(window); phase = BehaviorDiscoveryPhase::Ready;
        status = "Baseline ready. Start the action window when ready, then perform the described action.";
    } else {
        pending_.action = std::move(window);
        if (trials.size() == 8) trials.erase(trials.begin());
        trials.push_back(std::move(pending_));
        (void)startComparison();
    }
}
} // namespace ds
