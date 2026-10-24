#pragma once
#include "DebuggerThreadCommands.h"
#include <optional>
#include <cstddef>

namespace ds::debugger_detail {
enum class StepExecutionPhase { Empty, SingleInstruction, SeekingFrameExit, AwaitingReturn, AwaitingTemporaryReturn };
class StepExecutionState {
public:
    bool beginSingle(DebugThreadIdentity thread) noexcept {return begin(thread,0,StepExecutionPhase::SingleInstruction);}
    bool beginOut(DebugThreadIdentity thread,uint64_t capturedStackPointer) noexcept {return begin(thread,capturedStackPointer,StepExecutionPhase::SeekingFrameExit);}
    explicit operator bool() const noexcept {return owner_.has_value();}
    bool matches(DebugThreadIdentity thread) const noexcept {return owner_ && *owner_==thread;}
    std::optional<DebugThreadIdentity> thread() const noexcept {return owner_;}
    StepExecutionPhase phase() const noexcept {return phase_;}
    bool single() const noexcept {return phase_==StepExecutionPhase::SingleInstruction;}
    bool seeking() const noexcept {return phase_==StepExecutionPhase::SeekingFrameExit;}
    bool returning() const noexcept {return phase_==StepExecutionPhase::AwaitingReturn;}
    bool stepOut() const noexcept {return seeking() || returning() || phase_==StepExecutionPhase::AwaitingTemporaryReturn;}
    bool tick(DebugThreadIdentity thread,size_t limit) noexcept {
        if(!matches(thread) || (!seeking() && phase_!=StepExecutionPhase::AwaitingTemporaryReturn))return false;
        phase_=StepExecutionPhase::SeekingFrameExit;
        if(iterations_==limit){cancel();return false;}
        ++iterations_;return true;
    }
    bool awaitReturn(DebugThreadIdentity thread) noexcept {
        if(!matches(thread) || !seeking())return false;phase_=StepExecutionPhase::AwaitingReturn;return true;
    }
    bool awaitTemporary(DebugThreadIdentity thread) noexcept {
        if(!matches(thread) || !seeking())return false;phase_=StepExecutionPhase::AwaitingTemporaryReturn;return true;
    }
    std::optional<bool> returned(DebugThreadIdentity thread,uint64_t capturedStackPointer) noexcept {
        if(!matches(thread) || !returning())return {};
        if(capturedStackPointer>anchor_){cancel();return true;}
        phase_=StepExecutionPhase::SeekingFrameExit;return false;
    }
    bool completeSingle(DebugThreadIdentity thread) noexcept {
        if(!matches(thread) || !single())return false;cancel();return true;
    }
    void observedThreadExit(DebugThreadIdentity thread) noexcept {if(matches(thread))cancel();}
    void cancel() noexcept {owner_.reset();phase_=StepExecutionPhase::Empty;anchor_=0;iterations_=0;}
    size_t iterations() const noexcept {return iterations_;}
private:
    bool begin(DebugThreadIdentity thread,uint64_t anchor,StepExecutionPhase phase) noexcept {
        if(owner_ || !thread.valid())return false;owner_=thread;anchor_=anchor;iterations_=0;phase_=phase;return true;
    }
    std::optional<DebugThreadIdentity> owner_;
    StepExecutionPhase phase_=StepExecutionPhase::Empty;
    uint64_t anchor_=0;
    size_t iterations_=0;
};
} // namespace ds::debugger_detail
