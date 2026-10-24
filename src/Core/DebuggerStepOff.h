#pragma once
#include "DebuggerThreadCommands.h"
#include "StepLogic.h"
#include <optional>

namespace ds::debugger_detail {
enum class BreakpointRearmOwner { User, NetworkProbe, NetworkReturn, Authorization, AuthorizationReturn };
enum class BreakpointStepOffPhase { Empty, InstructionPending, RecoveryRequired };
struct BreakpointStepOffPlan {
    DebugThreadIdentity thread;
    uint64_t address=0; // zero is an address, never the absence sentinel
    BreakpointRearmOwner owner=BreakpointRearmOwner::User;
    AfterReArm after=AfterReArm::FreeRun;
    StepCmd command=StepCmd::Continue;
};
// Sole native event-owner state. The physical breakpoint maps continue owning
// originals; this object owns the one-instruction exposure and continuation.
class BreakpointStepOff {
public:
    bool begin(BreakpointStepOffPlan plan) noexcept {
        if(plan_ || !plan.thread.valid() || !valid(plan.owner) ||
           static_cast<unsigned>(plan.after)>static_cast<unsigned>(AfterReArm::ContinueStepOut) ||
           static_cast<unsigned>(plan.command)>static_cast<unsigned>(StepCmd::StepOut))return false;
        plan_=plan;phase_=BreakpointStepOffPhase::InstructionPending;return true;
    }
    explicit operator bool() const noexcept {return plan_.has_value();}
    BreakpointStepOffPhase phase() const noexcept {return phase_;}
    bool recoveryRequired() const noexcept {return phase_==BreakpointStepOffPhase::RecoveryRequired;}
    bool matchesThread(DebugThreadIdentity thread) const noexcept {return plan_ && plan_->thread==thread;}
    bool at(uint64_t address,BreakpointRearmOwner owner) const noexcept {return plan_ && plan_->address==address && plan_->owner==owner;}
    const BreakpointStepOffPlan& plan() const noexcept {return *plan_;} // callers prove presence
    uint64_t address() const noexcept {return plan().address;}
    BreakpointRearmOwner owner() const noexcept {return plan().owner;}
    AfterReArm after() const noexcept {return plan().after;}
    const char* label() const noexcept {
        switch(plan().command) {
            case StepCmd::StepInto:return "step into";
            case StepCmd::StepOver:return "step over";
            case StepCmd::StepOut:return "step out";
            default:return "step";
        }
    }
    bool transferOwner(uint64_t address,BreakpointRearmOwner from,BreakpointRearmOwner to) noexcept {
        if(!at(address,from) || !valid(to))return false;plan_->owner=to;return true;
    }
    // Failed native writes retain the complete obligation until a repair retry
    // succeeds; a newer command cannot replace it or adopt its continuation.
    bool rearmAttempted(bool verified) noexcept {
        if(!plan_)return false;
        if(verified)reset();else phase_=BreakpointStepOffPhase::RecoveryRequired;
        return true;
    }
    bool transferToParked() noexcept {
        if(phase_!=BreakpointStepOffPhase::InstructionPending)return false;reset();return true;
    }
    bool cancelBeforeExecution() noexcept {
        if(phase_!=BreakpointStepOffPhase::InstructionPending)return false;reset();return true;
    }
    bool retireUserMapping(uint64_t address) noexcept {
        if(!at(address,BreakpointRearmOwner::User))return false;reset();return true;
    }
private:
    static bool valid(BreakpointRearmOwner owner) noexcept {
        return static_cast<unsigned>(owner)<=static_cast<unsigned>(BreakpointRearmOwner::AuthorizationReturn);
    }
    void reset() noexcept {plan_.reset();phase_=BreakpointStepOffPhase::Empty;}
    std::optional<BreakpointStepOffPlan> plan_;
    BreakpointStepOffPhase phase_=BreakpointStepOffPhase::Empty;
};
} // namespace ds::debugger_detail
