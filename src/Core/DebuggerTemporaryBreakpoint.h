#pragma once
#include "DebuggerStepOff.h"
#include "DebuggerParkedBreakpoint.h"
#include "DebuggerSoftwareBreakpointCommands.h"
#include <optional>

namespace ds::debugger_detail {
struct BreakpointModuleOwner {
    DebugTargetIdentity target{};
    DebugBreakpointModule module{};
    bool identified() const noexcept { return target.valid() && module.loadGeneration; }
    bool matches(const BreakpointModuleOwner& other) const noexcept {
        return identified() && other.identified() &&
            DebugTargetIdentityMatches(target, other.target) && module == other.module;
    }
};
struct TemporaryBreakpointPlan {
    DebugTargetIdentity target;
    RuntimeVA address;
    uint8_t original = 0;
    TempKind kind = TempKind::None;
    std::optional<DebugThreadIdentity> thread; // absent means an explicit process-wide target
    uint64_t checkedRunToToken = 0;
    std::optional<uint64_t> antiImageBase;
    std::optional<BreakpointModuleOwner> dllOwner;
};
enum class TemporaryBreakpointPhase { Vacant, Installed, ForeignStep, RecoveryRequired };
// The immutable plan is prepared before native effects and adopted only after
// confirmed installation. Failed removal/rearm keeps the original/provenance.
class TemporaryBreakpointState {
public:
    bool available() const noexcept { return !plan_; }
    explicit operator bool() const noexcept { return plan_.has_value(); }
    TemporaryBreakpointPhase phase() const noexcept { return phase_; }
    bool recoveryRequired() const noexcept { return phase_ == TemporaryBreakpointPhase::RecoveryRequired; }
    static bool valid(const TemporaryBreakpointPlan& plan) noexcept {
        return plan.target.valid() && plan.kind != TempKind::None && plan.kind <= TempKind::JvmInit &&
            (!plan.thread || (plan.thread->valid() && DebugTargetIdentityMatches(plan.thread->target, plan.target))) &&
            (!plan.checkedRunToToken || (plan.kind == TempKind::RunTo && plan.thread)) &&
            (!plan.dllOwner || (plan.dllOwner->identified() && DebugTargetIdentityMatches(plan.dllOwner->target, plan.target) &&
                plan.dllOwner->module.contains(plan.address)));
    }
    bool installed(TemporaryBreakpointPlan plan) noexcept {
        if (!available() || !valid(plan)) return false;
        plan_ = plan; phase_ = TemporaryBreakpointPhase::Installed; return true;
    }
    const TemporaryBreakpointPlan& plan() const noexcept { return *plan_; }
    bool matches(DebugThreadIdentity thread) const noexcept {
        return plan_ && thread.valid() && DebugTargetIdentityMatches(thread.target, plan_->target) &&
            (!plan_->thread || *plan_->thread == thread);
    }
    bool beginForeign(DebugThreadIdentity thread) noexcept {
        if (phase_ != TemporaryBreakpointPhase::Installed || !thread.valid() ||
            !DebugTargetIdentityMatches(thread.target, plan_->target) || matches(thread)) return false;
        foreign_ = thread; phase_ = TemporaryBreakpointPhase::ForeignStep; return true;
    }
    bool foreignMatches(DebugThreadIdentity thread) const noexcept { return foreign_ && *foreign_ == thread; }
    const std::optional<DebugThreadIdentity>& foreign() const noexcept { return foreign_; }
    void rearmAttempted(bool restored) noexcept {
        if (!plan_ || !foreign_) return;
        if (restored) { foreign_.reset(); phase_ = TemporaryBreakpointPhase::Installed; }
        else phase_ = TemporaryBreakpointPhase::RecoveryRequired;
    }
    void requireRecovery() noexcept { if (plan_) phase_ = TemporaryBreakpointPhase::RecoveryRequired; }
    void release() noexcept { plan_.reset(); foreign_.reset(); phase_ = TemporaryBreakpointPhase::Vacant; }
private:
    std::optional<TemporaryBreakpointPlan> plan_;
    std::optional<DebugThreadIdentity> foreign_;
    TemporaryBreakpointPhase phase_ = TemporaryBreakpointPhase::Vacant;
};
// Separate because a consumed/retired temporary byte can leave its original
// parked breakpoint needing repair. Zero is a valid address, not a sentinel.
class DeferredBreakpointRearm {
public:
    bool prepare(BreakpointStepOffPlan plan) noexcept {
        if (plan_ || !plan.thread.valid() || plan.owner > BreakpointRearmOwner::AuthorizationReturn) return false;
        plan_ = plan; return true;
    }
    explicit operator bool() const noexcept { return plan_.has_value(); }
    const BreakpointStepOffPlan& plan() const noexcept { return *plan_; }
    bool at(uint64_t address) const noexcept { return plan_ && plan_->address == address; }
    bool at(uint64_t address, BreakpointRearmOwner owner) const noexcept { return at(address) && plan_->owner == owner; }
    void transferOwner(BreakpointRearmOwner owner) noexcept { if (plan_) plan_->owner = owner; }
    // Called only before the held event was continued. The original instruction
    // has not run, so transfer its still-displaced byte back to the parked plan
    // BEFORE clearing the newly installed return trap. Otherwise that cleanup
    // would re-arm an instruction which the restored parked plan exposes.
    bool restoreUnexecuted(ParkedBreakpointState& parked, const ParkedBreakpointPlan& captured) noexcept {
        if (!plan_ || recovery_ || plan_->thread != captured.thread ||
            plan_->address != captured.address || plan_->owner != captured.owner ||
            !parked.park(captured)) return false;
        release(); return true;
    }
    bool rearmAttempted(bool restored) noexcept { if (restored) release(); else recovery_ = true; return restored; }
    bool recoveryRequired() const noexcept { return plan_ && recovery_; }
    void release() noexcept { plan_.reset(); recovery_ = false; }
private:
    std::optional<BreakpointStepOffPlan> plan_;
    bool recovery_ = false;
};
} // namespace ds::debugger_detail

