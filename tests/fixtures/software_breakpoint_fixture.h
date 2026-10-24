#pragma once
#include "Core/Debugger.h"
#include <chrono>
#include <thread>
#include <cstdio>

namespace ds::test {
template<class T> concept HasAmbientBreakpointQuery = requires(T& debugger) { debugger.hasBreakpoint(uint64_t{}); };
template<class T> concept HasImageBreakpointQuery = requires(T& debugger,DebugTargetIdentity target) { debugger.hasBreakpoint(target,ImageVA{}); };
static_assert(!HasAmbientBreakpointQuery<Debugger> && !HasImageBreakpointQuery<Debugger>);
inline bool HasFixtureBreakpoint(Debugger& debugger,uint64_t address) {
    const auto snapshot=debugger.snapshot();
    return debugger.hasBreakpoint({snapshot.pid,snapshot.sessionGeneration},RuntimeVA{address});
}
inline DebugSoftwareBreakpointId BreakpointIdAt(const DbgSnapshot& snapshot,RuntimeVA address) {
    for(const auto& row:snapshot.breakpoints)if(row.address==address.value())return row.id;
    return {};
}
inline DebugSoftwareBreakpointCreate BreakpointCreate(const DbgSnapshot& snapshot,RuntimeVA address,
    std::string condition={},uint32_t everyN=0,bool enabled=true) {
    DebugSoftwareBreakpointCreate create{address,DebugBreakpointProcessAddress{},std::move(condition),everyN,enabled};
    for(const auto& module:snapshot.modules)if(module.size&&address.value()>=module.base&&address.value()-module.base<module.size) {
        create.binding=DebugBreakpointModule{RuntimeVA{module.base},module.size,module.loadGeneration};break;
    }
    return create;
}
inline DebugCommandObservation AwaitSoftwareBreakpoint(Debugger& debugger,DebugAdmission admitted) {
    if(!admitted) {
        DebugCommandObservation refused;refused.phase=DebugCommandPhase::Terminal;
        refused.outcome=DebugCommandOutcome::Failed;refused.error=admitted.error;return refused;
    }
    const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    for(;;) {
        auto result=debugger.observe(admitted.id);
        if(result.terminal()||result.phase==DebugCommandPhase::Expired)return result;
        if(std::chrono::steady_clock::now()>=until) { debugger.cancel(admitted.id);return result; }
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
// Fixture actions capture one snapshot, construct the exact operation from it,
// and retain the full receipt. Production UI polls instead of waiting. Tests of
// stale IDs/queued ordering submit their retained envelopes directly.
template<class Prepare>
DebugCommandObservation CompleteBreakpointEdit(Debugger& debugger,DebugTargetIdentity expected,Prepare prepare) {
    const auto snapshot=debugger.snapshot();
    if(!expected.valid())expected={snapshot.pid,snapshot.sessionGeneration};
    DebugSoftwareBreakpointRequest request{{expected,snapshot.controlEpoch}};
    if(snapshot.state==DbgState::Paused) {
        request.heldStop=snapshot.heldStopIdentity();
        request.heldStop->session.target=expected;
        request.heldStop->selected.target=expected;
    }
    request.edits.push_back(prepare(snapshot));
    return AwaitSoftwareBreakpoint(debugger,debugger.submit(std::move(request)));
}
inline bool BreakpointSucceeded(const DebugCommandObservation& result) {
    const bool succeeded=result.terminal()&&result.outcome==DebugCommandOutcome::Succeeded&&result.softwareBreakpointResult&&
        DebugSoftwareBreakpointReportSettled(*result.softwareBreakpointResult);
    if(!succeeded)std::printf("[software-breakpoint] id=%llu phase=%u outcome=%u effect=%u error=%s rows=%zu completed=%zu\n",
        result.id,unsigned(result.phase),unsigned(result.outcome),unsigned(result.effect),DebugCommandErrorText(result.error),
        result.softwareBreakpointResult?result.softwareBreakpointResult->rowCount:0,
        result.softwareBreakpointResult?result.softwareBreakpointResult->completedRows:0);
    return succeeded;
}
inline bool BreakpointRefused(const DebugCommandObservation& result,DebugCommandError error) {
    return result.terminal() && !result.id && result.outcome==DebugCommandOutcome::Failed && result.error==error;
}
} // namespace ds::test
