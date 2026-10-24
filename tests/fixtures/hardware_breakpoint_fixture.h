#pragma once
#include "Core/Debugger.h"
#include <chrono>
#include <thread>
#include <cstdio>

namespace ds::test {
inline DebugHardwareBreakpointCreate HardwareCreate(const DbgSnapshot& snapshot,RuntimeVA address,HwKind kind=HwKind::Execute,uint8_t size=1) {
    DebugHardwareBreakpointCreate create{{address,DebugBreakpointProcessAddress{},kind,size}};
    for(const auto& module:snapshot.modules)if(module.size&&address.value()>=module.base&&address.value()-module.base<module.size) {
        create.specification.binding=DebugBreakpointModule{RuntimeVA{module.base},module.size,module.loadGeneration};break;
    }
    return create;
}
inline DebugHardwareBreakpointRemove HardwareRemove(const DbgSnapshot& snapshot,RuntimeVA address) {
    for(const auto& row:snapshot.hwBreakpoints)if(row.address==address.value())return {row.id,row.configurationRevision};
    return {}; // caller can assert the typed invalid request; no address re-acquisition on the owner
}
template<class Prepare>
DebugHardwareBreakpointRequest HardwareRequest(Debugger& debugger,DebugTargetIdentity expected,Prepare prepare) {
    const auto snapshot=debugger.snapshot();
    DebugHardwareBreakpointRequest request;request.session={expected,snapshot.controlEpoch};request.is32=snapshot.is32;
    if(snapshot.state==DbgState::Paused) {
        request.heldStop=snapshot.heldStopIdentity();request.heldStop->session.target=expected;request.heldStop->selected.target=expected;
    }
    request.edit=prepare(snapshot);return request;
}
template<class Prepare>
DebugCommandObservation CompleteHardwareEdit(Debugger& debugger,DebugTargetIdentity expected,Prepare prepare) {
    const auto admission=debugger.submit(HardwareRequest(debugger,expected,prepare));
    if(!admission) {
        DebugCommandObservation refused;refused.phase=DebugCommandPhase::Terminal;refused.outcome=DebugCommandOutcome::Failed;refused.error=admission.error;return refused;
    }
    const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(5);
    for(;;) {
        const auto receipt=debugger.observe(admission.id);
        if(receipt.terminal()||receipt.phase==DebugCommandPhase::Expired)return receipt;
        if(std::chrono::steady_clock::now()>=until) {debugger.cancel(admission.id);return receipt;}
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
inline bool HardwareSucceeded(const DebugCommandObservation& receipt) {
    const bool succeeded=receipt.id&&receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded&&receipt.hardwareResult&&
        DebugHardwareBreakpointReportSettled(*receipt.hardwareResult);
    if(!succeeded)std::printf("[hardware-breakpoint] id=%llu phase=%u outcome=%u effect=%u error=%s threads=%zu verified=%zu exited=%zu\n",
        receipt.id,unsigned(receipt.phase),unsigned(receipt.outcome),unsigned(receipt.effect),DebugCommandErrorText(receipt.error),
        receipt.hardwareResult?receipt.hardwareResult->capturedThreads:0,receipt.hardwareResult?receipt.hardwareResult->verifiedThreads:0,
        receipt.hardwareResult?receipt.hardwareResult->exitedThreads:0);
    return succeeded;
}
} // namespace ds::test
