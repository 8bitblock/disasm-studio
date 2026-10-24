#pragma once
#include "Core/Debugger.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <thread>

namespace ds::test {
// Capture once before admission. A caller-supplied target is never replaced by
// a newer debugger session. Private/JIT pages explicitly use process scope.
inline DebugObserverRequest TraceRequest(const DbgSnapshot& snapshot, DebugTargetIdentity target,
    const std::vector<uint64_t>& sites, size_t limit=65536) {
    DebugObserverRequest request;request.session={target,snapshot.controlEpoch};
    request.operation=DebugObserverOperation::TraceStart;request.traceSites=sites;request.traceLimit=limit;
    request.traceBinding=DebugBreakpointProcessAddress{};
    for(const auto& module:snapshot.modules) {
        if(!sites.empty() && std::all_of(sites.begin(),sites.end(),[&](uint64_t address) {
            return address>=module.base && address-module.base<module.size;
        })) {request.traceBinding=DebugBreakpointModule{RuntimeVA{module.base},module.size,module.loadGeneration};break;}
    }
    return request;
}
inline DebugObserverRequest ObserverRequest(const DbgSnapshot& snapshot, DebugTargetIdentity target,
    DebugObserverOperation operation) {
    DebugObserverRequest request;request.session={target,snapshot.controlEpoch};request.operation=operation;return request;
}
// A timeout returns the actual pending receipt. It neither implies completion
// nor cancels retained repair. Recovery tests keep this same ID until repaired.
inline DebugCommandObservation AwaitObserver(Debugger& debugger, DebugAdmission admitted,
    bool returnOnRecovery=false) {
    if(!admitted) {
        DebugCommandObservation refused;refused.phase=DebugCommandPhase::Terminal;
        refused.outcome=DebugCommandOutcome::Failed;refused.error=admitted.error;return refused;
    }
    const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    for(;;) {
        auto result=debugger.observe(admitted.id);
        if(result.terminal() || result.phase==DebugCommandPhase::Expired ||
           (returnOnRecovery && result.phase==DebugCommandPhase::Recovering))return result;
        if(std::chrono::steady_clock::now()>=until)return result;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
inline DebugCommandObservation CompleteTraceStart(Debugger& debugger,DebugTargetIdentity target,
    const std::vector<uint64_t>& sites,size_t limit=65536) {
    return AwaitObserver(debugger,debugger.submit(TraceRequest(debugger.snapshot(),target,sites,limit)));
}
inline DebugCommandObservation CompleteObserver(Debugger& debugger,DebugTargetIdentity target,
    DebugObserverOperation operation) {
    return AwaitObserver(debugger,debugger.submit(ObserverRequest(debugger.snapshot(),target,operation)));
}
inline bool ObserverSucceeded(const DebugCommandObservation& result) {
    const bool settled=result.observerResult &&
        (result.observerResult->effect==DebugObserverEffect::PolicyApplied ||
         result.observerResult->effect==DebugObserverEffect::VerifiedRestored);
    const bool succeeded=result.terminal() && result.outcome==DebugCommandOutcome::Succeeded && settled;
    if(!succeeded)std::printf("[observer-command] id=%llu phase=%u outcome=%u error=%s observerEffect=%u installed=%zu\n",
        result.id,unsigned(result.phase),unsigned(result.outcome),DebugCommandErrorText(result.error),
        result.observerResult?unsigned(result.observerResult->effect):0,
        result.observerResult?result.observerResult->installed:0);
    return succeeded;
}
} // namespace ds::test
