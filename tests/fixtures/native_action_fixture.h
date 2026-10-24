#pragma once
#include "software_breakpoint_fixture.h"
#include "hardware_breakpoint_fixture.h"
#include "memory_command_fixture.h"
#include <cstdio>

namespace ds::test {
// Test drivers capture a fresh operation envelope and wait for terminal edit
// receipts. Production callers retain their original snapshot and poll instead.
inline DebugPauseIdentity FixturePause(Debugger& debugger,DebugTargetIdentity target,uint32_t tid=0) {
    auto pause=debugger.snapshot().pauseIdentity();pause.target=target;if(tid)pause.tid=tid;return pause;
}
inline bool ExecuteFixture(Debugger& debugger,DebugExecutionCommand operation,DebugTargetIdentity target) {
    return static_cast<bool>(debugger.submit(DebugExecutionRequest{operation,FixturePause(debugger,target)}));
}
inline bool RecordFixture(Debugger& debugger,DebugTargetIdentity target,uint32_t tid) {
    return static_cast<bool>(debugger.submit(DebugRecordingRequest{FixturePause(debugger,target,tid)}));
}
inline bool RunToFixture(Debugger& debugger,DebugTargetIdentity target,uint32_t tid,
    uint64_t destination,uint64_t correlation,std::string* error=nullptr) {
    const auto result=debugger.submit(DebugRunToRequest{FixturePause(debugger,target,tid),
        RuntimeVA{destination},correlation,DebugRunToSharing::AllowSupportedOwners});
    if(error)*error=result?"":DebugCommandErrorText(result.error);return static_cast<bool>(result);
}
inline bool RunToFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t destination) {
    return RunToFixture(debugger,target,0,destination,0);
}
inline size_t ReadFixture(Debugger& debugger,uint32_t pid,uint64_t generation,uint64_t address,void* bytes,size_t size) {
    return debugger.readMemory({pid,generation},RuntimeVA{address},{static_cast<uint8_t*>(bytes),size});
}
inline size_t ReadMaskedFixture(Debugger& debugger,uint32_t pid,uint64_t generation,uint64_t address,void* bytes,size_t size) {
    return debugger.readMemoryMasked({pid,generation},RuntimeVA{address},{static_cast<uint8_t*>(bytes),size});
}
inline size_t WriteFixture(Debugger& debugger,uint32_t pid,uint64_t generation,uint64_t address,const void* bytes,size_t size) {
    const auto receipt=CompleteMemoryWrite(debugger,MemoryAuthority(debugger.snapshot(),{pid,generation}),RuntimeVA{address},bytes,size);
    return MemoryCommitted(receipt)?size:0;
}
inline bool AddBreakpointFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t address) {
    return BreakpointSucceeded(CompleteBreakpointEdit(debugger,target,[&](const auto& snapshot) {
        return BreakpointCreate(snapshot,RuntimeVA{address});
    }));
}
inline bool RemoveBreakpointFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t address) {
    return BreakpointSucceeded(CompleteBreakpointEdit(debugger,target,[&](const auto& snapshot) {
        return DebugSoftwareBreakpointRemove{BreakpointIdAt(snapshot,RuntimeVA{address})};
    }));
}
inline bool EnableBreakpointFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t address,bool enabled) {
    return BreakpointSucceeded(CompleteBreakpointEdit(debugger,target,[&](const auto& snapshot) {
        return DebugSoftwareBreakpointEnabled{BreakpointIdAt(snapshot,RuntimeVA{address}),enabled};
    }));
}
inline bool AddHardwareFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t address,HwKind kind=HwKind::Execute,uint8_t size=1) {
    return HardwareSucceeded(CompleteHardwareEdit(debugger,target,[&](const auto& snapshot) {
        return HardwareCreate(snapshot,RuntimeVA{address},kind,size);
    }));
}
inline bool RemoveHardwareFixture(Debugger& debugger,DebugTargetIdentity target,uint64_t address) {
    return HardwareSucceeded(CompleteHardwareEdit(debugger,target,[&](const auto& snapshot) {
        return HardwareRemove(snapshot,RuntimeVA{address});
    }));
}
inline bool ReadRegistersFixture(Debugger& debugger,DebugTargetIdentity target,uint32_t tid,PausedRegisterSnapshot& out,std::string* error=nullptr) {
    const auto result=debugger.readPausedRegistersForPause(FixturePause(debugger,target,tid),out);
    if(error)*error=result?"":DebugCommandErrorText(result.error);return static_cast<bool>(result);
}
inline bool SelectThreadFixture(Debugger& debugger,DebugTargetIdentity target,uint32_t tid) {
    const auto snapshot=debugger.snapshot();DebugThreadRequest request;
    request.session={target,snapshot.controlEpoch};request.operation=DebugThreadOperation::Select;
    request.heldStop=snapshot.heldStopIdentity();request.heldStop.session.target=target;
    request.heldStop.selected.target=target;
    for(const auto& thread:snapshot.threads)if(thread.tid==tid)request.thread=thread.identity(target);
    const auto admitted=debugger.submit(request);if(!admitted)return false;
    for(unsigned i=0;i<2500;++i) {
        const auto receipt=debugger.observe(admitted.id);
        if(receipt.terminal())return receipt.outcome==DebugCommandOutcome::Succeeded;
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
    debugger.cancel(admitted.id);return false;
}
}
