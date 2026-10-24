#pragma once
#include "DebuggerStepOff.h"
#include <optional>

namespace ds::debugger_detail {
struct ParkedBreakpointPlan {
    DebugThreadIdentity thread;
    uint64_t address=0;
    BreakpointRearmOwner owner=BreakpointRearmOwner::User;
    bool operator==(const ParkedBreakpointPlan&) const noexcept=default;
};
class ParkedBreakpointState {
public:
    bool park(ParkedBreakpointPlan value) noexcept {
        if(!value.thread.valid() || static_cast<unsigned>(value.owner)>static_cast<unsigned>(BreakpointRearmOwner::AuthorizationReturn))return false;
        if(plan_)return *plan_==value;
        plan_=value;return true;
    }
    explicit operator bool() const noexcept {return plan_.has_value();}
    bool internal() const noexcept {return plan_ && plan_->owner!=BreakpointRearmOwner::User;}
    bool matches(DebugThreadIdentity thread) const noexcept {return plan_ && plan_->thread==thread;}
    uint64_t address() const noexcept {return plan_->address;}
    BreakpointRearmOwner owner() const noexcept {return plan_->owner;}
    const std::optional<ParkedBreakpointPlan>& snapshot() const noexcept {return plan_;}
    bool transferOwner(BreakpointRearmOwner owner) noexcept {
        if(!plan_ || static_cast<unsigned>(owner)>static_cast<unsigned>(BreakpointRearmOwner::AuthorizationReturn))return false;
        plan_->owner=owner;return true;
    }
    std::optional<ParkedBreakpointPlan> take(DebugThreadIdentity thread) noexcept {
        if(!matches(thread))return {};
        auto value=plan_;plan_.reset();return value;
    }
    void release() noexcept {plan_.reset();} // caller established native restoration, disabled owner, or mapping/thread retirement
private:
    std::optional<ParkedBreakpointPlan> plan_;
};
} // namespace ds::debugger_detail
