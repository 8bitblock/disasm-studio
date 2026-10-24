#include "fixtures/observer_command_fixture.h"
#include "fixtures/native_allocation_fixture.h"
// Target-free regression: no external process is launched, attached, or modified.
// The sole Win32 attach failure uses UINT32_MAX (an invalid Windows PID).
#include "Core/Debugger.h"
#include "Core/DebuggerInternal.h"
#include "Core/DebuggerStepSuspension.h"
#include "fixtures/register_command_fixture.h"
#include "fixtures/hardware_breakpoint_fixture.h"
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <future>
#include <iterator>
#include <stdexcept>
#include <thread>
#include <cstdlib>
#include <new>

static thread_local int allocationFailureAfter = -1;
void* operator new(size_t size) {
    if (allocationFailureAfter == 0) throw std::bad_alloc();
    if (allocationFailureAfter > 0) --allocationFailureAfter;
    if (void* result = std::malloc(size ? size : 1)) return result;
    throw std::bad_alloc();
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value, size_t) noexcept { std::free(value); }

namespace ds::debugger_detail {
struct LifecycleTestAccess {
#include "fixtures/execution_sampler_fixture.inc"
    static bool typedCollectionAndStackOwners() {
        Debugger debugger;
        syntheticSession(debugger, true);
        const DebugTargetIdentity target{17,19};
        DebugHeldStopIdentity held;
        {
            std::lock_guard lock(debugger.mtx_);
            held=debugger.heldStopIdentityLocked();
            debugger.disabledBps_.try_emplace(0);
            debugger.disabledBps_.try_emplace(UINT64_MAX);
            DbgModule module;module.base=0;module.size=1;module.loadGeneration=7;
            debugger.dbgModules_.push_back(module);
        }
        bool ok=held.valid() && debugger.hasBreakpoint(target,RuntimeVA{0}) &&
            debugger.hasBreakpoint(target,RuntimeVA{UINT64_MAX}) &&
            !debugger.hasBreakpoint(target,RuntimeVA{1}) && debugger.modules(target).size()==1;
        for(const auto stale : {DebugTargetIdentity{},DebugTargetIdentity{17,20},DebugTargetIdentity{18,19}}) {
            ok &= !debugger.hasBreakpoint(stale,RuntimeVA{0}) && debugger.modules(stale).empty();
        }
        // Admission and dispatch use the same exact captured stop. Nothing may
        // silently recapture a newer selected thread or same-TID incarnation.
        ok &= debugger.refreshCallStack(held);
        Debugger::CommandEnvelope accepted;
        {
            std::lock_guard lock(debugger.mtx_);
            accepted=debugger.pendingCommand_;
            ok &= debugger.stackRefreshCurrentLocked(accepted) && accepted.stackRefresh==held;
        }
        ok &= !debugger.refreshCallStack(held);
        for(unsigned field=0;field<6;++field) {
            auto stale=held;
            if(field==0)++stale.session.target.sessionGeneration;
            if(field==1)++stale.session.controlEpoch;
            if(field==2)++stale.generation;
            if(field==3)++stale.selected.tid;
            if(field==4)++stale.selected.incarnation;
            if(field==5)stale.selected.target={};
            ok &= !debugger.refreshCallStack(stale);
            std::lock_guard lock(debugger.mtx_);
            ok &= debugger.pendingCommand_.stackRefresh==held;
        }
        {
            std::lock_guard lock(debugger.mtx_);
            ++debugger.stopGeneration_;ok &= !debugger.stackRefreshCurrentLocked(accepted);--debugger.stopGeneration_;
            ++debugger.controlEpoch_;ok &= !debugger.stackRefreshCurrentLocked(accepted);--debugger.controlEpoch_;
            ++debugger.threadHandles_[0].incarnation;ok &= !debugger.stackRefreshCurrentLocked(accepted);--debugger.threadHandles_[0].incarnation;
            debugger.lifecycleCommandPending_=true;ok &= !debugger.stackRefreshCurrentLocked(accepted);debugger.lifecycleCommandPending_=false;
            debugger.pendingCommand_={};debugger.disabledBps_.clear();debugger.dbgModules_.clear();
        }
        syntheticSession(debugger, false);
        ok &= !debugger.refreshCallStack(held) && !debugger.hasBreakpoint(target,RuntimeVA{0}) && debugger.modules(target).empty();
        return ok;
    }
    // Controlled fixture event owner; positive results still require settled receipts.
    static DebugRegisterRequest registerRequest(Debugger& debugger, DebugPauseIdentity pause,
        std::string_view name, uint64_t value) {
        DebugRegisterRequest request;request.pause=pause;request.thread={pause.target,pause.tid,1};
        request.field=DebugRegisterByName(name).value_or(DebugRegister::Count);request.value=DebugRegisterScalar{value};
        std::lock_guard lock(debugger.mtx_);request.is32=debugger.isWow64_;
        for(const auto& row:debugger.threadHandles_)if(row.first==pause.tid)request.thread.incarnation=row.incarnation;
        return request;
    }
    static DebugCommandResult writeRegister(Debugger& debugger, DebugPauseIdentity pause,
        std::string_view name, uint64_t value) {
        return ds::test::CompleteRegister(debugger,registerRequest(debugger,pause,name,value),nullptr,
            [&]{debugger.serviceRegisterCommands(pause.controlEpoch);});
    }
    static DebugCommandResult writeAccumulator(Debugger& debugger, DebugPauseIdentity pause,
        uint64_t original,uint64_t mask,uint64_t value,PausedRegisterSnapshot& observed) {
        auto request=registerRequest(debugger,pause,"rax",value);request.original=DebugRegisterCompare{original,mask};
        DebugCommandObservation receipt;const auto result=ds::test::CompleteRegister(debugger,std::move(request),&receipt,
            [&]{debugger.serviceRegisterCommands(pause.controlEpoch);});
        ds::test::RegisterObservation(receipt,observed);return result;
    }
    static bool writeText(Debugger& debugger,DebugPauseIdentity pause,std::string_view name,
        const std::vector<uint8_t>& bytes,uint64_t& address,std::string* error) {
        address=0;if(error)error->clear();auto request=registerRequest(debugger,pause,name,0);
        request.value=DebugRegisterText{bytes,DebugRegisterTextEncoding::Bytes};
        DebugCommandObservation receipt;const auto result=ds::test::CompleteRegister(debugger,std::move(request),&receipt,
            [&]{debugger.serviceRegisterCommands(pause.controlEpoch);});
        if(receipt.registerResult&&receipt.registerResult->buffer&&
            receipt.registerResult->bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget)
            address=receipt.registerResult->buffer->value();
        if(!result&&error)*error=DebugCommandErrorText(result.error);return static_cast<bool>(result);
    }
    static bool maskedReadsRequireOwner() {
        Debugger debugger;
        const DebugTargetIdentity target{GetCurrentProcessId(), 101};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = target.pid; debugger.sessionGeneration_ = target.sessionGeneration;
            debugger.state_ = DbgState::Paused;
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_ = GetCurrentProcess(); debugger.hProcessIdentity_ = target;
        }
        const uint64_t zero = 0;
        const auto address = reinterpret_cast<uint64_t>(&zero);
        constexpr uint64_t untouched = UINT64_C(0xA5A5A5A5A5A5A5A5);
        uint64_t output = untouched;
        bool ok = true;
        // Keeping the process-handle lock unavailable proves invalid identity
        // refuses before attempting native handle selection/read, not only after
        // masking. Release before joining even if this regression blocks.
        std::promise<bool> completion;
        auto completed = completion.get_future();
        std::thread reader;
        {
            std::lock_guard processLock(debugger.hProcMtx_);
            reader = std::thread([&] {
                bool refused = true;
                for (const auto invalid : {DebugTargetIdentity{}, DebugTargetIdentity{target.pid, 0},
                                           DebugTargetIdentity{0, target.sessionGeneration}}) {
                    output = untouched;
                    refused &= debugger.readMemoryMasked(DebugTargetIdentity{invalid.pid, invalid.sessionGeneration}, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&output), sizeof(output)}) == 0 && output == untouched;
                    auto bytes=std::span<uint8_t>(reinterpret_cast<uint8_t*>(&output),sizeof(output));
                    refused &= debugger.readMemory(invalid,RuntimeVA{address},bytes)==0 && output==untouched;
                    refused &= debugger.readMemoryMasked(invalid,RuntimeVA{address},bytes)==0 && output==untouched;
                    const auto map=debugger.queryRegions(invalid);
                    refused &= map.regions.empty()&&!map.complete&&!map.error.empty();
                }
                auto bytes=std::span<uint8_t>(reinterpret_cast<uint8_t*>(&output),sizeof(output));
                refused &= debugger.readMemory(target,RuntimeVA{UINT64_MAX},bytes)==0&&output==untouched;
                refused &= debugger.readMemoryMasked(target,RuntimeVA{UINT64_MAX},bytes)==0&&output==untouched;
                completion.set_value(refused);
            });
            ok &= completed.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        }
        reader.join();
        ok &= completed.get();
        output = untouched;
        ok &= debugger.readMemoryMasked(DebugTargetIdentity{target.pid, target.sessionGeneration + 1}, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&output), sizeof(output)}) == 0 && output == untouched;
        // An actual complete zero-valued read is known data, independently of
        // invalid ownership or an unreadable address returning zero bytes.
        output = untouched;
        ok &= debugger.readMemoryMasked(DebugTargetIdentity{target.pid, target.sessionGeneration}, RuntimeVA{address}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(&output), sizeof(output)}) == sizeof(output) && output == 0;
        output = untouched;
        ok &= debugger.readMemoryMasked(address, &output, sizeof(output)) == sizeof(output) && output == 0;
        output=untouched;
        ok &= debugger.readMemoryMasked(target,RuntimeVA{address},
            {reinterpret_cast<uint8_t*>(&output),sizeof(output)})==sizeof(output)&&output==0;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = 0;
        }
        output = untouched;
        ok &= debugger.readMemoryMasked(address, &output, sizeof(output)) == 0 && output == untouched;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Detached;
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_ = nullptr; debugger.hProcessIdentity_ = {};
        }
        return ok;
    }
    static bool capturedReadsSerializeRollover() {
        Debugger debugger;const DebugTargetIdentity old{GetCurrentProcessId(),201}, replacement{old.pid,202};
        const uint64_t zero=0;uint64_t output=UINT64_MAX;size_t got=99;DbgRegionResult regions;
        for(bool map:{false,true}) {
            std::promise<void> entering;auto entered=entering.get_future();std::thread worker;
            {
                std::lock_guard stateLock(debugger.mtx_);std::lock_guard processLock(debugger.hProcMtx_);
                debugger.pid_=old.pid;debugger.sessionGeneration_=old.sessionGeneration;debugger.state_=DbgState::Running;
                debugger.hProcessShared_=GetCurrentProcess();debugger.hProcessIdentity_=old;
                worker=std::thread([&]{entering.set_value();
                    if(map)regions=debugger.queryRegions(old);
                    else got=debugger.readMemoryMasked(old,RuntimeVA{reinterpret_cast<uint64_t>(&zero)},
                        {reinterpret_cast<uint8_t*>(&output),sizeof(output)});});
                entered.wait();
                // Both requests are blocked before native handle selection. A
                // replacement at the same PID cannot lend them its authority.
                debugger.sessionGeneration_=replacement.sessionGeneration;debugger.hProcessIdentity_=replacement;
            }
            worker.join();
        }
        const bool ok=got==0&&output==UINT64_MAX&&DebugTargetIdentityMatches(regions.target,old)&&regions.regions.empty()&&!regions.complete&&!regions.error.empty();
        {std::lock_guard stateLock(debugger.mtx_);std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_=nullptr;debugger.hProcessIdentity_={};debugger.state_=DbgState::Detached;debugger.pid_=0;}
        return ok;
    }
    static bool actualRegisterBuffer() {
        DWORD tid = 0;
        HANDLE thread = CreateThread(nullptr,0,[](LPVOID)->DWORD{return 0;},nullptr,CREATE_SUSPENDED,&tid);
        if (!thread) return false;
        Debugger debugger;
        const DebugTargetIdentity target{GetCurrentProcessId(),71};
        Registers before;
        bool ok = debugger.ctxReadFull(thread,before);
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.pid_ = target.pid; debugger.sessionGeneration_ = target.sessionGeneration;
            debugger.controlEpoch_ = 73; debugger.stopGeneration_ = 79;
            debugger.activeTid_ = debugger.tid_ = tid; debugger.state_ = DbgState::Paused;
            debugger.threadHandles_.push_back({tid,thread,83});
            debugger.publishRegisterContextLocked(tid,before);
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_ = GetCurrentProcess(); debugger.hProcessIdentity_ = target;
        }
        const std::vector<uint8_t> bytes{'o','w','n','e','d',0};
        const auto pause = debugger.snapshot().pauseIdentity();
        uint64_t address = 0;
        std::string error;
        ok &= writeText(debugger,pause,"rax",bytes,address,&error);
        Registers observed;
        ok &= address && debugger.ctxReadFull(thread,observed) && observed.rax == address;
        if (address) {
            ok &= debugger.remoteAllocs_.size() == 1 && debugger.remoteRegisterBuffers_.contains(address);
            ok &= std::memcmp(reinterpret_cast<void*>(address),bytes.data(),bytes.size()) == 0;
            ok &= writeRegister(debugger,debugger.snapshot().pauseIdentity(),"rax",before.rax).status == DebugCommandStatus::Applied;
            ds::test::FreeFixtureMemory(debugger, address);
            MEMORY_BASIC_INFORMATION region{};
            ok &= VirtualQuery(reinterpret_cast<void*>(address),&region,sizeof(region)) == sizeof(region) && region.State == MEM_FREE;
            ok &= debugger.remoteAllocs_.empty() && debugger.remoteRegisterBuffers_.empty();
        }
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.threadHandles_.clear(); debugger.state_ = DbgState::Detached; debugger.pid_ = 0;
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_ = nullptr; debugger.hProcessIdentity_ = {};
        }
        ok &= ResumeThread(thread) == 1;
        ok &= WaitForSingleObject(thread,5000) == WAIT_OBJECT_0;
        CloseHandle(thread);
        return ok;
    }
    // Tests consume the same admitted envelope on their controlled owner. This
    // helper is not a production synchronous compatibility API.
    static bool selectThread(Debugger& debugger, DebugTargetIdentity expected, uint32_t tid) {
        DebugThreadRequest request;
        {
            std::lock_guard lock(debugger.mtx_);
            request.session = {expected,debugger.controlEpoch_};
            request.operation = DebugThreadOperation::Select;
            request.heldStop = debugger.heldStopIdentityLocked();
            for (const auto& row : debugger.threadHandles_) if (row.first == tid)
                request.thread = {expected,tid,row.incarnation};
        }
        const auto admitted = debugger.submit(request);
        if (!admitted) return false;
        debugger.serviceThreadCommands(request.session.controlEpoch);
        return debugger.observe(admitted.id).outcome == DebugCommandOutcome::Succeeded;
    }
    static bool threadAdmission(Debugger& debugger, DebugTargetIdentity target, uint32_t tid, DebugThreadOperation operation) {
        DebugThreadRequest request{{target,debugger.controlEpoch_},{target,tid,1},operation,{},
            operation == DebugThreadOperation::Thaw ? uint64_t{1} : uint64_t{0}};
        return static_cast<bool>(debugger.submit(request));
    }

    static inline thread_local unsigned analystWriteCalls = 0;
    static inline thread_local bool analystRollbackFails = true;
    static BOOL WINAPI failingAnalystWrite(HANDLE process, LPVOID address, LPCVOID bytes,
                                           SIZE_T size, SIZE_T* put) {
        if (++analystWriteCalls == 1) {
            const BOOL copied = WriteProcessMemory(process, address, bytes, 1, put);
            if (!copied) return FALSE;
            SetLastError(ERROR_PARTIAL_COPY); return FALSE;
        }
        if (analystRollbackFails) { *put = 0; SetLastError(ERROR_ACCESS_DENIED); return FALSE; }
        return WriteProcessMemory(process, address, bytes, size, put);
    }
    static bool exactPauseCommands(Debugger& debugger) {
        const auto original = debugger.snapshot();
        const DebugPauseIdentity captured{{17, 19}, 23, 29, 31, 0};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Paused;
            debugger.pid_ = 17; debugger.sessionGeneration_ = 19;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29;
            debugger.activeTid_ = 31; debugger.regs_.rip = 0;
            debugger.registersOwner_ = captured;
        }
        const auto rejects = [&](DebugPauseIdentity request, DebugCommandError error) {
            PausedRegisterSnapshot observation;
            return debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, request}).error == error &&
                writeRegister(debugger,request, "rax", 1).error == error &&
                writeAccumulator(debugger,request, 0, UINT64_MAX, 1, observation).error == error &&
                debugger.readPausedRegistersForPause(request, observation).error == error &&
                debugger.submit(DebugRunToRequest{request, RuntimeVA{0x1000}, 7}).error == error &&
                debugger.submit(DebugRecordingRequest{request}).error == error;
        };
        bool ok = rejects({}, DebugCommandError::InvalidPause);
        auto changed = captured; ++changed.target.sessionGeneration;
        ok &= rejects(changed, DebugCommandError::SessionChanged);
        changed = captured; ++changed.controlEpoch;
        ok &= rejects(changed, DebugCommandError::ControlEpochChanged);
        changed = captured; ++changed.stopGeneration;
        ok &= rejects(changed, DebugCommandError::StopChanged);
        changed = captured; ++changed.tid;
        ok &= rejects(changed, DebugCommandError::ThreadChanged);
        changed = captured; ++changed.rip;
        ok &= rejects(changed, DebugCommandError::InstructionChanged);
        ok &= writeRegister(debugger,captured, "rax", 1).error == DebugCommandError::ThreadUnavailable;
        { std::lock_guard lock(debugger.mtx_); debugger.threadHandles_.push_back({31,reinterpret_cast<void*>(1),1}); }
        for (auto operation : {DebugExecutionCommand::Continue, DebugExecutionCommand::StepInto,
                               DebugExecutionCommand::StepOver, DebugExecutionCommand::StepOut}) {
            const auto result = debugger.submit(DebugExecutionRequest{operation, captured});
            ok &= result && debugger.observe(result.id).phase == DebugCommandPhase::Queued;
            if (!result) break; // keep a failure target-free and bounded
            ok &= debugger.submit(DebugExecutionRequest{operation, captured}).error == DebugCommandError::Busy;
            ok &= writeRegister(debugger,captured, "rax", 1).error == DebugCommandError::Busy;
            PausedRegisterSnapshot observation;
            ok &= writeAccumulator(debugger,captured, 0, UINT64_MAX, 1, observation).error == DebugCommandError::Busy;
            ok &= debugger.submit(DebugRecordingRequest{captured}).error == DebugCommandError::Busy;
            const auto command = debugger.waitForCommand(23);
            std::lock_guard lock(debugger.mtx_);
            ok &= command.ownerTid == 31 && command.epoch == 23 && command.exactPause.has_value();
            ok &= debugger.validateCommandPauseLocked(command, 0) == DebugCommandError::None;
            ok &= debugger.validateCommandPauseLocked(command, 1) == DebugCommandError::InstructionChanged;
            ++debugger.stopGeneration_;
            ok &= debugger.validateCommandPauseLocked(command, 0) == DebugCommandError::StopChanged;
            --debugger.stopGeneration_;
            ++debugger.activeTid_;
            ok &= debugger.validateCommandPauseLocked(command, 0) == DebugCommandError::ThreadChanged;
            --debugger.activeTid_;
            // The real owner reserves Running before reading the native context.
            // Validation must accept that reservation without admitting public
            // submissions, and a stale native RIP must restore a real pause.
            debugger.state_ = DbgState::Running;
            Registers observed = debugger.regs_;
            ok &= debugger.validateCommandPauseLocked(command, 0) == DebugCommandError::NotPaused;
            ok &= debugger.revalidateReservedCommandLocked(command, 31, observed) == DebugCommandError::None;
            ok &= debugger.state_ == DbgState::Running;
            observed.rip = 1; observed.rax = 0x1234;
            ok &= debugger.revalidateReservedCommandLocked(command, 31, observed) == DebugCommandError::InstructionChanged;
            ok &= debugger.state_ == DbgState::Paused && debugger.regs_ == observed &&
                debugger.activeTid_ == 31 && debugger.stopGeneration_ == 30;
            debugger.regs_.rip = 0;
            debugger.stopGeneration_ = 29;
            debugger.registersOwner_ = captured;
            debugger.commandJournal_.complete(command.commandId, DebugCommandOutcome::Failed,
                DebugCommandError::InstructionChanged);
            debugger.activeExecutionCommand_ = 0;
        }
        {
            std::lock_guard lock(debugger.mtx_);
            Debugger::CommandEnvelope command{Debugger::Cmd::Continue, 0, 23, 31};
            command.exactPause = captured;
            Registers observed = debugger.regs_;
            observed.rax = 0x5678;
            const auto checkReserved = [&](DebugCommandError expected, bool ownsState = true) {
                debugger.state_ = DbgState::Running;
                const auto priorStop = debugger.stopGeneration_;
                const auto priorRegisters = debugger.regs_;
                const auto actual = debugger.revalidateReservedCommandLocked(command, 31, observed);
                return actual == expected && (ownsState
                    ? debugger.state_ == DbgState::Paused && debugger.stopGeneration_ == priorStop + 1 &&
                        debugger.regs_ == observed
                    : debugger.state_ == DbgState::Running && debugger.stopGeneration_ == priorStop &&
                        debugger.regs_ == priorRegisters);
            };
            ++debugger.sessionGeneration_;
            ok &= checkReserved(DebugCommandError::SessionChanged, false);
            --debugger.sessionGeneration_; debugger.stopGeneration_ = 29;
            ++debugger.controlEpoch_;
            ok &= checkReserved(DebugCommandError::ControlEpochChanged, false);
            --debugger.controlEpoch_; debugger.stopGeneration_ = 30;
            ok &= checkReserved(DebugCommandError::StopChanged);
            debugger.stopGeneration_ = 29; ++debugger.activeTid_;
            ok &= checkReserved(DebugCommandError::ThreadChanged);
            debugger.stopGeneration_ = 29; // rejection restores observed TID 31
        }
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Running;
        }
        ok &= rejects(captured, DebugCommandError::NotPaused);
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = original.state;
            debugger.pid_ = original.pid; debugger.sessionGeneration_ = original.sessionGeneration;
            debugger.controlEpoch_ = original.controlEpoch; debugger.stopGeneration_ = original.stopGeneration;
            debugger.activeTid_ = original.activeTid; debugger.regs_ = original.regs;
            debugger.registersOwner_ = original.pauseIdentity();
            debugger.pendingCommand_ = {}; debugger.threadHandles_.clear();
        }
        return ok;
    }
    static bool registerCaptureValidity(Debugger& debugger) {
        const auto original = debugger.snapshot();
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Running;
            debugger.pid_ = 17; debugger.sessionGeneration_ = 19;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29;
            debugger.tid_ = debugger.activeTid_ = 31;
            Registers captured; captured.rip = 0; captured.rax = 99;
            debugger.publishRegisterContextLocked(31, captured);
        }
        bool ok = !debugger.snapshot().registersValid;
        { std::lock_guard lock(debugger.mtx_); debugger.enterPausedStateLocked(); }
        const auto known = debugger.snapshot();
        ok &= known.registersValid && known.pauseIdentity().valid() && known.regs.rip == 0;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.checkedRunTo_.state = CheckedRunToState::Armed;
            debugger.checkedRunTo_.requestToken = debugger.checkedRunToHitPending_ = 7;
            debugger.checkedRunTo_.target = known.pauseIdentity().target;
            debugger.checkedRunTo_.tid = known.activeTid;
            debugger.checkedRunTo_.address = 0;
            debugger.completeCheckedRunToHitLocked();
            ok &= debugger.checkedRunTo_.state == CheckedRunToState::Hit &&
                debugger.checkedRunTo_.hitPause == known.pauseIdentity();
        }
        debugger.captureContext(31); // absent thread must retire the old zero-valued capture
        const auto missing = debugger.snapshot();
        ok &= !missing.registersValid && !missing.pauseIdentity().valid() && missing.regs.rax == 99;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.checkedRunTo_.hitPause = {};
            debugger.checkedRunTo_.state = CheckedRunToState::Armed;
            debugger.checkedRunToHitPending_ = 7;
            debugger.completeCheckedRunToHitLocked();
            ok &= debugger.checkedRunTo_.state == CheckedRunToState::Failed && !debugger.checkedRunTo_.hitPause.valid();
            debugger.checkedRunTo_ = {};
        }
        ok &= debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, known.pauseIdentity()}).error ==
            DebugCommandError::ContextUnavailable;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.publishRegisterContextLocked(31, known.regs);
            debugger.threads_[31] = nullptr; // GetThreadContext fails on a null handle; no real target
        }
        debugger.captureContext(31);
        ok &= !debugger.snapshot().registersValid;
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.threads_.erase(31);
            debugger.publishRegisterContextLocked(31, known.regs);
            debugger.state_ = DbgState::Running;
            debugger.enterPausedStateLocked(); // later same-RIP stop without capture is unknown
        }
        ok &= !debugger.snapshot().registersValid;
        // Explicitly reselecting a paused thread is the recovery path. Use a
        // suspended local helper, never attach to or modify an external target.
        DWORD helperTid = 0;
        HANDLE helper = CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return 0; },
                                     nullptr, CREATE_SUSPENDED, &helperTid);
        ok &= helper != nullptr;
        if (helper) {
            { std::lock_guard lock(debugger.mtx_);
              debugger.threadHandles_.push_back({helperTid, helper, ++debugger.nextThreadIncarnation_});
              debugger.activeTid_ = debugger.tid_ = helperTid; }
            ok &= selectThread(debugger,{17, 19}, helperTid);
            const auto recovered = debugger.snapshot();
            ok &= recovered.registersValid && recovered.pauseIdentity().valid() && recovered.activeTid == helperTid;
            { std::lock_guard lock(debugger.mtx_); debugger.threadHandles_.clear(); }
            ok &= ResumeThread(helper) != DWORD(-1);
            ok &= WaitForSingleObject(helper, 5000) == WAIT_OBJECT_0;
            CloseHandle(helper);
        }
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = original.state;
            debugger.pid_ = original.pid; debugger.sessionGeneration_ = original.sessionGeneration;
            debugger.controlEpoch_ = original.controlEpoch; debugger.stopGeneration_ = original.stopGeneration;
            debugger.tid_ = original.tid; debugger.activeTid_ = original.activeTid;
            debugger.regs_ = original.regs; debugger.registersOwner_ = original.pauseIdentity();
            debugger.lastEvent_ = original.lastEvent;
        }
        return ok;
    }
    static bool exactPauseMemoryWrites(Debugger& debugger) {
        const auto original = debugger.snapshot();
        DWORD helperTid = 0;
        HANDLE helper = CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return 0; },
                                     nullptr, CREATE_SUSPENDED, &helperTid);
        auto* memory = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096,
            MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!helper || !memory) {
            if (helper) { ResumeThread(helper); WaitForSingleObject(helper, 5000); CloseHandle(helper); }
            if (memory) VirtualFree(memory, 0, MEM_RELEASE);
            return false;
        }
        *memory = 0x90;
        void* originalProcess = nullptr;
        void* originalShared = nullptr; DebugTargetIdentity originalHandleIdentity;
        {
            std::lock_guard lock(debugger.mtx_);
            originalProcess = debugger.hProcess_;
            debugger.hProcess_ = GetCurrentProcess();
            debugger.state_ = DbgState::Paused;
            debugger.pid_ = GetCurrentProcessId(); debugger.sessionGeneration_ = 19;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29;
            debugger.tid_ = debugger.activeTid_ = helperTid;
            debugger.threadHandles_.push_back({helperTid, helper, ++debugger.nextThreadIncarnation_});
            std::lock_guard processLock(debugger.hProcMtx_);
            originalShared=debugger.hProcessShared_.load();originalHandleIdentity=debugger.hProcessIdentity_;
            debugger.hProcessShared_=GetCurrentProcess();debugger.hProcessIdentity_={GetCurrentProcessId(),19};
        }
        bool ok = selectThread(debugger,{GetCurrentProcessId(), 19}, helperTid);
        const auto verify = [](bool value, int line) {
            if (!value) std::printf("exactPauseMemoryWrites failed line %d\n",line);
            return value;
        };
        const auto known = debugger.snapshot();
        const auto initialObservation = debugger.memoryObservationForPause(known.pauseIdentity());
        ok &= verify((initialObservation.valid && !initialObservation.pending &&
            initialObservation.revision == known.memoryObservationRevision),__LINE__);
        std::future<DebugMemoryObservation> probe;
        {
            std::lock_guard lock(debugger.mtx_);
            probe = std::async(std::launch::async,[&] { return debugger.memoryObservationForPause(known.pauseIdentity()); });
            ok &= verify((probe.wait_for(std::chrono::seconds(2)) == std::future_status::ready),__LINE__);
        }
        // Join only after releasing the lock, including if a regression makes
        // the supposedly nonblocking probe wait behind native mutation work.
        ok &= verify((!probe.get().valid),__LINE__);
        // A scalar edit keeps the exact stop/thread/RIP but invalidates warm
        // register-derived memory descriptions without another context read.
        const auto beforeRegister = debugger.snapshot();
        ok &= verify((writeRegister(debugger,beforeRegister.pauseIdentity(), "rax", beforeRegister.regs.rax ^ 1).status == DebugCommandStatus::Applied),__LINE__);
        const auto afterScalar = debugger.snapshot();
        ok &= verify((afterScalar.pauseIdentity() == beforeRegister.pauseIdentity() &&
            afterScalar.memoryObservationRevision > beforeRegister.memoryObservationRevision &&
            !afterScalar.memoryMutationPending && afterScalar.regs.rax == (beforeRegister.regs.rax ^ 1)),__LINE__);
        ok &= verify((writeRegister(debugger,afterScalar.pauseIdentity(), "rax", beforeRegister.regs.rax).status == DebugCommandStatus::Applied),__LINE__);
        const auto afterFull = debugger.snapshot();
        ok &= verify((afterFull.pauseIdentity() == beforeRegister.pauseIdentity() &&
            afterFull.memoryObservationRevision > afterScalar.memoryObservationRevision &&
            !afterFull.memoryMutationPending && afterFull.regs == beforeRegister.regs),__LINE__);
        auto staleRegister = afterFull.pauseIdentity(); ++staleRegister.stopGeneration;
        ok &= verify((writeRegister(debugger,staleRegister, "rax", 0).status == DebugCommandStatus::Rejected &&
            debugger.snapshot().memoryObservationRevision == afterFull.memoryObservationRevision),__LINE__);
        const auto beforeGmlPoll = debugger.snapshot().memoryObservationRevision;
        debugger.serviceGameMaker(false);
        debugger.serviceGameMaker(true);
        debugger.cleanupGameMakerOwned(true);
        ok &= verify((debugger.snapshot().memoryObservationRevision == beforeGmlPoll),__LINE__);
        {
            std::lock_guard lock(debugger.mtx_);
            const auto before = debugger.memoryObservationRevision_;
            {
                Debugger::MemoryObservationEditLocked outer(debugger);
                ok &= verify((debugger.memoryMutationPendingLocked()),__LINE__);
                try {
                    Debugger::MemoryObservationEditLocked inner(debugger);
                    ok &= verify((debugger.nativeMemoryMutationDepth_ == 2),__LINE__);
                    throw 1; // a failed native adapter cannot strand pending
                } catch (int) {}
                ok &= verify((debugger.nativeMemoryMutationDepth_ == 1 && debugger.memoryMutationPendingLocked()),__LINE__);
            }
            ok &= verify((!debugger.memoryMutationPendingLocked() && debugger.memoryObservationRevision_ == before + 4),__LINE__);
        }
        const uint8_t replacement = 0xC3;
        const RuntimeVA address{reinterpret_cast<uint64_t>(memory)};
        const auto request = [&](DebugMemoryAuthority authority, bool batch = false) {
            DebugMemoryWriteRequest value{authority,DebugMemoryWritePolicy::Immediate,{{address,{replacement},false}}};
            if (batch) value.spans.push_back({RuntimeVA{address.value()+1},{replacement},false});
            return value;
        };
        const DebugSessionAuthority session{{GetCurrentProcessId(),19},23};
        const auto originalLifecycle = debugger.lifecycleSnapshot();
        for (const auto state : {DbgLifecycleState::Starting, DbgLifecycleState::Stopping}) {
            {
                std::lock_guard lifecycleLock(debugger.lifecycleMtx_);
                std::lock_guard lock(debugger.mtx_);
                debugger.state_ = DbgState::Paused;
                debugger.lifecycle_.state = state; debugger.lifecycle_.busy = true;
            }
            ok &= verify((debugger.submit(request(known.pauseIdentity())).error == DebugCommandError::LifecycleBusy),__LINE__);
            ok &= verify((debugger.submit(request(session)).error == DebugCommandError::LifecycleBusy),__LINE__);
            ok &= verify((debugger.submit(request(session,true)).error == DebugCommandError::LifecycleBusy),__LINE__);
            { std::lock_guard lock(debugger.mtx_); ok &= verify((debugger.pendingMemoryCommands_.empty() && *memory == 0x90),__LINE__); }
        }
        {
            std::lock_guard lifecycleLock(debugger.lifecycleMtx_);
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Paused; debugger.lifecycle_ = originalLifecycle;
        }
        auto stale = known.pauseIdentity(); ++stale.stopGeneration;
        ok &= verify((debugger.submit(request(stale)).error == DebugCommandError::StopChanged && *memory == 0x90),__LINE__);
        { std::lock_guard lock(debugger.mtx_); debugger.registersOwner_ = {}; }
        ok &= verify((debugger.submit(request(known.pauseIdentity())).error == DebugCommandError::ContextUnavailable && *memory == 0x90),__LINE__);
        { std::lock_guard lock(debugger.mtx_); debugger.publishRegisterContextLocked(helperTid, known.regs); }
        DebugCommandId lastWrite = 0;
        const auto queued = [&](const std::function<void()>& beforeConsume,
                                DebugCommandError expected, size_t bytes, const NativeMemoryApi* api = nullptr) {
            const auto pause = debugger.snapshot().pauseIdentity();
            const auto beforeRevision = debugger.snapshot().memoryObservationRevision;
            const auto admitted = debugger.submit(request(pause));
            if (!admitted) return !bytes && admitted.error == expected;
            lastWrite = admitted.id;
            const bool pending = debugger.observe(admitted.id).phase == DebugCommandPhase::Queued;
            beforeConsume();
            debugger.serviceMemoryCommands(23, api);
            const auto completed = debugger.observe(admitted.id);
            const bool effect = expected == DebugCommandError::RollbackFailed
                ? completed.phase == DebugCommandPhase::Recovering && completed.effect == DebugCommandEffect::RecoveryRequired
                : completed.terminal() && (bytes ? completed.effect == DebugCommandEffect::VerifiedCommitted &&
                    completed.memoryResult && completed.memoryResult->rows[0].committedBytes == bytes
                    : completed.effect == DebugCommandEffect::Unchanged);
            return pending && effect && completed.error == expected &&
                debugger.snapshot().memoryObservationRevision > beforeRevision;
        };
        ok &= verify((queued([&] {
            std::lock_guard lock(debugger.mtx_);
            ++debugger.stopGeneration_; // same thread/RIP, different held stop
            debugger.publishRegisterContextLocked(helperTid, known.regs);
        }, DebugCommandError::StopChanged, 0) && *memory == 0x90),__LINE__);
        ok &= verify((queued([&] {
            std::lock_guard lock(debugger.mtx_); debugger.registersOwner_ = {};
        }, DebugCommandError::ContextUnavailable, 0) && *memory == 0x90),__LINE__);
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.publishRegisterContextLocked(helperTid, known.regs);
        }
        ok &= verify((queued([&] { debugger.setLifecycleCommandPending(true); },
                     DebugCommandError::SessionChanged, 0) && *memory == 0x90),__LINE__);
        ok &= verify(debugger.observe(lastWrite).outcome == DebugCommandOutcome::Retired,__LINE__);
        debugger.setLifecycleCommandPending(false);
        {
            std::lock_guard lock(debugger.mtx_);
            auto synthetic = known.regs; ++synthetic.rip;
            debugger.publishRegisterContextLocked(helperTid, synthetic);
        }
        // Even a coherent published token is insufficient if the real native
        // context changed: consumption must read it before touching memory.
        ok &= verify((queued([] {}, DebugCommandError::InstructionChanged, 0) && *memory == 0x90),__LINE__);
        ok &= verify((queued([] {}, DebugCommandError::None, 1) && *memory == replacement),__LINE__);
        *memory = 0x90;
        NativeMemoryApi api; api.write = &failingAnalystWrite;
        analystWriteCalls = 0; analystRollbackFails = true;
        ok &= verify((queued([] {}, DebugCommandError::RollbackFailed, 0, &api)),__LINE__);
        ok &= verify((*memory == replacement && nativeMutationsPending()),__LINE__);
        {
            const auto current = debugger.snapshot();
            const auto observation = debugger.memoryObservationForPause(current.pauseIdentity());
            PausedRegisterSnapshot registers;
            ok &= verify((current.memoryMutationPending && observation.valid && observation.pending &&
                observation.revision == current.memoryObservationRevision),__LINE__);
            ok &= verify((debugger.readPausedRegistersForPause(current.pauseIdentity(),registers).status == DebugCommandStatus::Applied &&
                registers.memoryMutationPending && registers.memoryObservationRevision == current.memoryObservationRevision),__LINE__);
        }
        // A later request is refused by the earlier repair; do not attribute
        // another physical write or rollback failure to this unchanged request.
        ok &= verify((queued([] {}, DebugCommandError::CleanupOnly, 0)),__LINE__);
        ok &= verify((*memory == replacement && nativeMutationsPending()),__LINE__);
        void* savedShared = nullptr;
        {
            std::lock_guard lock(debugger.mtx_);
            std::lock_guard processLock(debugger.hProcMtx_);
            ok &= verify((debugger.nativeWriteRecoveryPending_),__LINE__);
            savedShared = debugger.hProcessShared_.load();
            debugger.hProcessShared_ = GetCurrentProcess();
            debugger.remoteAllocs_.push_back(address.value());
        }
        // A paused mapping change cannot destroy the retained original bytes.
        ok &= verify((ds::test::AllocateFixtureMemory(debugger, 64) == 0),__LINE__);
        ds::test::FreeFixtureMemory(debugger, address.value()); ds::test::FreeAllFixtureMemory(debugger);
        MEMORY_BASIC_INFORMATION stillMapped{};
        ok &= verify((VirtualQuery(memory, &stillMapped, sizeof(stillMapped)) == sizeof(stillMapped) &&
              stillMapped.State == MEM_COMMIT),__LINE__);
        {
            std::lock_guard lock(debugger.mtx_);
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.remoteAllocs_.pop_back(); debugger.hProcessShared_ = savedShared;
        }
        analystRollbackFails = false;
        // The same command remains nonterminal until its original-process
        // ledger verifies repair; a generic mutation retry cannot steal it.
        debugger.serviceMemoryCommands(23,&api);
        const auto repaired = debugger.observe(lastWrite);
        ok &= verify((repaired.terminal() && repaired.effect == DebugCommandEffect::VerifiedRestored && *memory == 0x90),__LINE__);
        (void)consumeNativeMutationFailure();
        ok &= verify((queued([] {}, DebugCommandError::None, 1) && *memory == replacement),__LINE__);
        { std::lock_guard lock(debugger.mtx_); ok &= verify((!debugger.nativeWriteRecoveryPending_),__LINE__); }
        ok &= verify((!debugger.snapshot().memoryMutationPending),__LINE__);
        {
            { std::lock_guard lock(debugger.hProcMtx_); debugger.hProcessShared_ = GetCurrentProcess(); }
            const auto before = debugger.snapshot();
            const uint64_t allocation = ds::test::AllocateFixtureMemory(debugger, 64);
            const auto allocated = debugger.snapshot();
            ok &= verify((allocation && allocated.memoryObservationRevision > before.memoryObservationRevision &&
                allocated.pauseIdentity() == before.pauseIdentity() && !allocated.memoryMutationPending),__LINE__);
            ds::test::FreeFixtureMemory(debugger, allocation);
            const auto freed = debugger.snapshot();
            ok &= verify((freed.memoryObservationRevision > allocated.memoryObservationRevision),__LINE__);
            ok &= verify((ds::test::AllocateFixtureMemory(debugger, 64) != 0),__LINE__);
            const auto beforeFreeAll = debugger.snapshot().memoryObservationRevision;
            ds::test::FreeAllFixtureMemory(debugger);
            ok &= verify((debugger.snapshot().memoryObservationRevision > beforeFreeAll),__LINE__);
            { std::lock_guard lock(debugger.hProcMtx_); debugger.hProcessShared_ = savedShared; }
        }
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.threadHandles_.clear(); debugger.hProcess_ = originalProcess;
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_=originalShared;debugger.hProcessIdentity_=originalHandleIdentity;
            debugger.state_ = original.state;
            debugger.pid_ = original.pid; debugger.sessionGeneration_ = original.sessionGeneration;
            debugger.controlEpoch_ = original.controlEpoch; debugger.stopGeneration_ = original.stopGeneration;
            debugger.tid_ = original.tid; debugger.activeTid_ = original.activeTid;
            debugger.regs_ = original.regs; debugger.registersOwner_ = original.pauseIdentity();
            debugger.lastEvent_ = original.lastEvent; debugger.mutationError_ = original.mutationError;
        }
        ok &= verify((ResumeThread(helper) != DWORD(-1)),__LINE__);
        ok &= verify((WaitForSingleObject(helper, 5000) == WAIT_OBJECT_0),__LINE__);
        CloseHandle(helper); VirtualFree(memory, 0, MEM_RELEASE);
        return ok;
    }
    static bool memoryReceiptsFollowOwner(Debugger& debugger) {
        const auto original = debugger.snapshot();
        DWORD helperTid = 0;
        HANDLE helper = CreateThread(nullptr, 0, [](LPVOID) -> DWORD { return 0; }, nullptr, CREATE_SUSPENDED, &helperTid);
        auto* bytes = static_cast<uint8_t*>(VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE));
        if (!helper || !bytes) {
            if (helper) { ResumeThread(helper); WaitForSingleObject(helper, 5000); CloseHandle(helper); }
            if (bytes) VirtualFree(bytes, 0, MEM_RELEASE);
            return false;
        }
        void* oldProcess = nullptr; void* oldShared = nullptr; DebugTargetIdentity oldIdentity;
        const DebugTargetIdentity target{GetCurrentProcessId(), 19};
        const RuntimeVA address{reinterpret_cast<uint64_t>(bytes)};
        {
            std::lock_guard lock(debugger.mtx_); std::lock_guard processLock(debugger.hProcMtx_);
            oldProcess = debugger.hProcess_; oldShared = debugger.hProcessShared_.load(); oldIdentity = debugger.hProcessIdentity_;
            debugger.hProcess_ = debugger.hProcessShared_ = GetCurrentProcess(); debugger.hProcessIdentity_ = target;
            debugger.state_ = DbgState::Paused; debugger.pid_ = target.pid; debugger.sessionGeneration_ = target.sessionGeneration;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29;
            debugger.tid_ = debugger.activeTid_ = helperTid;
            debugger.threadHandles_.push_back({helperTid, helper, ++debugger.nextThreadIncarnation_});
        }
        const auto verify=[](bool value,int line) { if(!value)std::printf("Memory receipt failure line %d\n",line);return value; };
        bool ok = selectThread(debugger,target, helperTid);
        const auto captured = debugger.snapshot().pauseIdentity();
        auto request = [&] (DebugMemoryWritePolicy policy = DebugMemoryWritePolicy::Provisional) {
            return DebugMemoryWriteRequest{captured, policy, {{address, {0x11, 0x12}, false, std::vector<uint8_t>{0x90,0x91}}}, 73};
        };
        auto resetBytes = [&] { bytes[0] = 0x90; bytes[1] = 0x91; };
        resetBytes();
        auto stale = request(); std::get<DebugPauseIdentity>(stale.authority).stopGeneration++;
        ok &= verify((debugger.submit(std::move(stale)).error == DebugCommandError::StopChanged),__LINE__);
        auto module = request(); module.spans[0].module = DebugMemoryModuleIdentity{address,4096,1};
        ok &= verify((debugger.submit(std::move(module)).error == DebugCommandError::ModuleChanged),__LINE__);
        {
            DbgModule source; source.base = 0x1000; source.size = 0x1000; source.loadGeneration = 7;
            { std::lock_guard lock(debugger.mtx_); debugger.dbgModules_.push_back(source); }
            auto resolvedPointer = request(DebugMemoryWritePolicy::Immediate);
            resolvedPointer.spans[0].resolutionModule = DebugMemoryModuleIdentity{RuntimeVA{source.base},source.size,source.loadGeneration};
            const auto accepted = debugger.submit(std::move(resolvedPointer));
            ok &= verify((bool(accepted)),__LINE__);
            { std::lock_guard lock(debugger.mtx_); ++debugger.dbgModules_.back().loadGeneration; }
            debugger.serviceMemoryCommands(23);
            const auto refused = debugger.observe(accepted.id);
            ok &= verify((refused.terminal() && refused.error == DebugCommandError::ModuleChanged &&
                refused.effect == DebugCommandEffect::Unchanged && bytes[0] == 0x90 && bytes[1] == 0x91),__LINE__);
            { std::lock_guard lock(debugger.mtx_); debugger.dbgModules_.pop_back(); }
        }
        const auto queued = debugger.submit(request());
        ok &= verify((queued && debugger.observe(queued.id).phase == DebugCommandPhase::Queued && bytes[0] == 0x90),__LINE__);
        ok &= verify((debugger.cancel(queued.id) == DebugCommandCancelResult::Cancelled),__LINE__);
        ok &= verify((debugger.observe(queued.id).effect == DebugCommandEffect::Unchanged),__LINE__);

        auto immediate = request(DebugMemoryWritePolicy::Immediate);
        immediate.authority = DebugSessionAuthority{target,23};
        immediate.spans.push_back({RuntimeVA{address.value()+1}, {0x22}, false, std::vector<uint8_t>{0x99}});
        immediate.spans.push_back({address, {0x33}, false, std::vector<uint8_t>{0x11}});
        auto admitted = debugger.submit(std::move(immediate));
        debugger.serviceMemoryCommands(23);
        auto result = debugger.observe(admitted.id);
        ok &= verify((admitted && result.terminal() && result.outcome == DebugCommandOutcome::Failed &&
            result.effect == DebugCommandEffect::PartiallyCommitted && result.error == DebugCommandError::OriginalMismatch &&
            result.memoryResult && result.memoryResult->rows[0].committedBytes == 2 &&
            !result.memoryResult->rows[1].attempted && result.memoryResult->rows[2].committedBytes == 1 &&
            bytes[0] == 0x33 && bytes[1] == 0x12),__LINE__);
        (void)consumeNativeMutationFailure();
        resetBytes();
        immediate = request(DebugMemoryWritePolicy::Immediate);
        immediate.authority = DebugSessionAuthority{target,23};
        immediate.spans[0].expectedOriginal = std::vector<uint8_t>{0x99,0x99};
        immediate.spans.push_back({address, {0x44,0x45}, false, std::vector<uint8_t>{0x90,0x91}});
        admitted = debugger.submit(std::move(immediate)); debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.effect == DebugCommandEffect::PartiallyCommitted &&
            !result.memoryResult->rows[0].attempted && result.memoryResult->rows[1].committedBytes == 2 &&
            bytes[0] == 0x44 && bytes[1] == 0x45),__LINE__);
        (void)consumeNativeMutationFailure(); resetBytes();
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.bps_[address.value()] = Debugger::SwBp{};
            debugger.bps_[address.value()].orig = 0x90;
            debugger.bpAddrs_.push_back(address.value());
        }
        bytes[0] = 0xCC;
        auto shadowRefusal = request();
        shadowRefusal.spans = {{RuntimeVA{address.value()+1},{0x22}}, {address,{0xCC}},
                              {RuntimeVA{address.value()+1},{0x33}}};
        admitted = debugger.submit(std::move(shadowRefusal)); debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((admitted && result.terminal() && result.effect == DebugCommandEffect::Unchanged &&
            result.memoryResult && result.memoryResult->rows[0].error == DebugCommandError::None &&
            result.memoryResult->rows[1].error == DebugCommandError::BreakpointConflict &&
            result.memoryResult->rows[2].error == DebugCommandError::None &&
            !result.memoryResult->rows[0].attempted && !result.memoryResult->rows[1].attempted &&
            bytes[0] == 0xCC && bytes[1] == 0x91 && !nativeMutationsPending()),__LINE__);
        admitted = debugger.submit(request());
        debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((admitted && result.phase == DebugCommandPhase::AwaitingDecision && !result.terminal()),__LINE__);
        ok &= verify((bytes[0] == 0xCC && bytes[1] == 0x12 && nativeMutationsPending()),__LINE__);
        { std::lock_guard lock(debugger.mtx_); ok &= verify((debugger.bps_.at(address.value()).orig == 0x90),__LINE__); }
        uint8_t masked[2]{};
        ok &= verify((debugger.readMemoryMasked(DebugTargetIdentity{target.pid, target.sessionGeneration}, RuntimeVA{address.value()}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(masked), 2}) == 0),__LINE__);
        ok &= verify((debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,captured}).error == DebugCommandError::Busy),__LINE__);
        ok &= verify((writeRegister(debugger,captured,"rax",1).error == DebugCommandError::Busy),__LINE__);
        ok &= verify((!selectThread(debugger,target,helperTid) && ds::test::AllocateFixtureMemory(debugger, 64) == 0),__LINE__);
        ok &= verify((!threadAdmission(debugger,target,helperTid,DebugThreadOperation::Thaw) && !threadAdmission(debugger,target,helperTid,DebugThreadOperation::Freeze)),__LINE__);
        DebugSoftwareBreakpointRequest blockedBreakpoint{{target,debugger.controlEpoch_}};
        blockedBreakpoint.heldStop=debugger.heldStopIdentityLocked();
        blockedBreakpoint.edits.push_back(DebugSoftwareBreakpointCreate{RuntimeVA{address.value()+2}});
        // Provisional bytes retain the native rollback ledger until decision;
        // this family reports that retained obligation as CleanupOnly, before
        // its ordinary queued-command Busy check. Neither operation admits work.
        auto blockedAdmission=debugger.submit(blockedBreakpoint);
        ok &= verify((!blockedAdmission.id && blockedAdmission.error==DebugCommandError::CleanupOnly),__LINE__);
        blockedBreakpoint.edits[0]=DebugSoftwareBreakpointRemove{{1,1,address}};
        blockedAdmission=debugger.submit(blockedBreakpoint);
        ok &= verify((!blockedAdmission.id && blockedAdmission.error==DebugCommandError::CleanupOnly),__LINE__);
        ok &= verify((!debugger.submit(ds::test::TraceRequest(debugger.snapshot(),target,{address.value()+2}))),__LINE__);
        bool published = false;
        auto publish = [](void* flag) noexcept { *static_cast<bool*>(flag) = true; return true; };
        ok &= verify((debugger.publishMemoryDecision(admitted.id,publish,&published) == DebugCommandError::None && published),__LINE__);
        debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.outcome == DebugCommandOutcome::Succeeded &&
            result.effect == DebugCommandEffect::VerifiedCommitted && result.memoryResult->filePublicationApplied &&
            !nativeMutationsPending()),__LINE__);
        ok &= verify((result.memoryResult && result.memoryResult->rows[0].observedChangedBytes == 2 &&
            result.memoryResult->rows[0].physicalObservedChangedBytes == 1 &&
            result.memoryResult->rows[0].observed == DebugMemoryObservedBytes::Replacement),__LINE__);
        { std::lock_guard lock(debugger.mtx_); ok &= verify((debugger.bps_.at(address.value()).orig == 0x11),__LINE__);
          debugger.bps_.at(address.value()).orig = 0x90; }
        bytes[1] = 0x91;
        auto trapOverlap = request();
        trapOverlap.spans = {{address,{0x11},false,std::vector<uint8_t>{0x90}},
                            {address,{0x90},false,std::vector<uint8_t>{0x11}}};
        admitted = debugger.submit(std::move(trapOverlap)); debugger.serviceMemoryCommands(23);
        ok &= verify((debugger.observe(admitted.id).phase == DebugCommandPhase::AwaitingDecision && bytes[0] == 0xCC),__LINE__);
        published = false;
        ok &= verify((debugger.publishMemoryDecision(admitted.id,publish,&published) == DebugCommandError::None),__LINE__);
        debugger.serviceMemoryCommands(23); result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.outcome == DebugCommandOutcome::Succeeded &&
            result.memoryResult->rows[0].observedChangedBytes == 1 && result.memoryResult->rows[1].observedChangedBytes == 1 &&
            result.memoryResult->rows[1].observationBoundary == DebugMemoryObservationBoundary::SpanPreparation),__LINE__);
        { std::lock_guard lock(debugger.mtx_); ok &= verify((debugger.bps_.at(address.value()).orig == 0x90),__LINE__); }
        admitted = debugger.submit(request()); debugger.serviceMemoryCommands(23);
        ok &= verify((debugger.cancel(admitted.id) == DebugCommandCancelResult::Pending),__LINE__);
        published = false;
        ok &= verify((debugger.publishMemoryDecision(admitted.id,publish,&published) != DebugCommandError::None && !published),__LINE__);
        debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.outcome == DebugCommandOutcome::Cancelled &&
              result.effect == DebugCommandEffect::VerifiedRestored && bytes[0] == 0xCC && bytes[1] == 0x91),__LINE__);
        { std::lock_guard lock(debugger.mtx_); ok &= verify((debugger.bps_.at(address.value()).orig == 0x90),__LINE__); }

        // A native context change during the decision wait cannot publish FILE
        // from a still-valid cached pause. Only the owned bytes roll back.
        admitted = debugger.submit(request()); debugger.serviceMemoryCommands(23);
        Registers beforeExternal;
        ok &= verify((debugger.ctxReadFull(helper,beforeExternal)),__LINE__);
        auto external = beforeExternal; ++external.rip;
        ok &= verify((debugger.ctxWriteFull(helper,external)),__LINE__);
        published = false;
        ok &= verify((debugger.publishMemoryDecision(admitted.id,publish,&published) == DebugCommandError::InstructionChanged && !published),__LINE__);
        debugger.serviceMemoryCommands(23);
        result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.effect == DebugCommandEffect::VerifiedRestored &&
            !result.memoryResult->filePublicationApplied && bytes[0] == 0xCC && bytes[1] == 0x91),__LINE__);
        ok &= verify((debugger.ctxWriteFull(helper,beforeExternal)),__LINE__);
        { std::lock_guard lock(debugger.mtx_); debugger.publishRegisterContextLocked(helperTid,beforeExternal); }

        // Drive the real public claim/cancel/lifecycle entrypoints across an
        // inline callback boundary. The callback itself never calls Debugger.
        struct PublicationGate { std::mutex mutex; std::condition_variable cv; bool entered=false,release=false; } gate;
        admitted = debugger.submit(request()); debugger.serviceMemoryCommands(23);
        auto publication = std::async(std::launch::async,[&] {
            return debugger.publishMemoryDecision(admitted.id,[](void* context) noexcept {
                auto& gate = *static_cast<PublicationGate*>(context);
                std::unique_lock lock(gate.mutex); gate.entered=true; gate.cv.notify_all();
                gate.cv.wait(lock,[&] { return gate.release; }); return true;
            },&gate);
        });
        { std::unique_lock lock(gate.mutex); ok &= verify((gate.cv.wait_for(lock,std::chrono::seconds(3),[&]{return gate.entered;})),__LINE__); }
        ok &= verify((debugger.cancel(admitted.id) == DebugCommandCancelResult::TooLate),__LINE__);
        debugger.setLifecycleCommandPending(true);
        debugger.serviceMemoryCommands(23);
        ok &= verify((!debugger.observe(admitted.id).terminal() && bytes[1] == 0x12 && nativeMutationsPending()),__LINE__);
        { std::lock_guard lock(gate.mutex); gate.release=true; gate.cv.notify_all(); }
        ok &= verify((publication.get() == DebugCommandError::None),__LINE__);
        debugger.serviceMemoryCommands(23);
        ok &= verify((debugger.observe(admitted.id).outcome == DebugCommandOutcome::Succeeded && !nativeMutationsPending()),__LINE__);
        debugger.setLifecycleCommandPending(false);
        { std::lock_guard lock(debugger.mtx_); debugger.bps_.erase(address.value()); debugger.bpAddrs_.clear(); }
        resetBytes();
        NativeMemoryApi api; api.write=&failingAnalystWrite;
        analystWriteCalls=0; analystRollbackFails=true;
        admitted = debugger.submit(request()); debugger.serviceMemoryCommands(23,&api);
        result = debugger.observe(admitted.id);
        ok &= verify((result.phase == DebugCommandPhase::Recovering && !result.terminal() && nativeMutationsPending()),__LINE__);
        ok &= verify((debugger.submit(request()).error == DebugCommandError::CleanupOnly),__LINE__);
        analystRollbackFails=false;
        debugger.serviceMemoryCommands(23,&api);
        result = debugger.observe(admitted.id);
        ok &= verify((result.terminal() && result.outcome == DebugCommandOutcome::Failed &&
              result.effect == DebugCommandEffect::VerifiedRestored && bytes[0] == 0x90 && bytes[1] == 0x91 && !nativeMutationsPending()),__LINE__);
        (void)consumeNativeMutationFailure();
        {
            std::lock_guard lock(debugger.mtx_); std::lock_guard processLock(debugger.hProcMtx_);
            ok &= verify((!debugger.memoryCommandsBlockLocked() && debugger.memoryCommandBytes_ == 0),__LINE__);
            debugger.threadHandles_.clear(); debugger.hProcess_ = oldProcess;
            debugger.hProcessShared_ = oldShared; debugger.hProcessIdentity_ = oldIdentity;
            debugger.state_ = original.state; debugger.pid_ = original.pid; debugger.sessionGeneration_ = original.sessionGeneration;
            debugger.controlEpoch_ = original.controlEpoch; debugger.stopGeneration_ = original.stopGeneration;
            debugger.tid_ = original.tid; debugger.activeTid_ = original.activeTid;
            debugger.regs_ = original.regs; debugger.registersOwner_ = original.pauseIdentity();
            debugger.lastEvent_ = original.lastEvent; debugger.mutationError_ = original.mutationError;
        }
        ok &= verify((ResumeThread(helper) != DWORD(-1) && WaitForSingleObject(helper,5000) == WAIT_OBJECT_0),__LINE__);
        CloseHandle(helper); VirtualFree(bytes,0,MEM_RELEASE);
        return ok;
    }

    static bool commandReceiptsFollowOwner(Debugger& debugger) {
        const auto original = debugger.snapshot();
        const DebugPauseIdentity captured{{17,19},23,29,31,0};
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.state_ = DbgState::Paused; debugger.pid_ = 17; debugger.sessionGeneration_ = 19;
            debugger.controlEpoch_ = 23; debugger.stopGeneration_ = 29;
            debugger.activeTid_ = debugger.tid_ = 31; debugger.regs_.rip = 0;
            debugger.registersOwner_ = captured; debugger.activeExecutionCommand_ = 0;
        }
        const auto dispatch = [&](DebugExecutionCommand operation, bool completeStep) {
            const auto owner = debugger.snapshot().pauseIdentity();
            const auto accepted = debugger.submit(DebugExecutionRequest{operation,owner});
            if (!accepted || debugger.observe(accepted.id).phase != DebugCommandPhase::Queued) return false;
            auto worker = std::async(std::launch::async, [&] {
                const auto envelope = debugger.waitForCommand(23);
                // Dequeue does not grant a second submitter the same pause.
                // This window used to overwrite the first RunTo's ownership.
                if (debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,owner}).error != DebugCommandError::Busy ||
                    debugger.submit(DebugRunToRequest{owner,RuntimeVA{41},7}).error != DebugCommandError::Busy ||
                    debugger.submit(DebugRecordingRequest{owner}).error != DebugCommandError::Busy) return false;
                std::lock_guard lock(debugger.mtx_);
                if (envelope.commandId != accepted.id ||
                    debugger.validateCommandPauseLocked(envelope) != DebugCommandError::None) return false;
                if (debugger.commandJournal_.observe(accepted.id).phase != DebugCommandPhase::Executing) return false;
                debugger.state_ = DbgState::Running;
                debugger.executionResumedLocked(); // injected successful owner continuation
                if (operation != DebugExecutionCommand::Continue) {
                    const auto awaiting = debugger.commandJournal_.observe(accepted.id);
                    if (awaiting.phase != DebugCommandPhase::AwaitingStop || awaiting.terminal()) return false;
                    debugger.enterPausedStateLocked();
                    debugger.publishRegisterContextLocked(31, debugger.regs_);
                    debugger.completeExecutionPauseLocked(completeStep);
                } else {
                    debugger.enterPausedStateLocked();
                    debugger.publishRegisterContextLocked(31, debugger.regs_);
                }
                return true;
            });
            if (!worker.get()) return false;
            const auto completed = debugger.observe(accepted.id);
            return completed.terminal() && completed.effect == DebugCommandEffect::ExecutionResumed &&
                completed.outcome == (completeStep || operation == DebugExecutionCommand::Continue
                    ? DebugCommandOutcome::Succeeded : DebugCommandOutcome::Interrupted) &&
                (operation == DebugExecutionCommand::Continue || completed.stop == debugger.snapshot().pauseIdentity());
        };
        bool ok = dispatch(DebugExecutionCommand::Continue, false);
        ok &= dispatch(DebugExecutionCommand::StepInto, true);
        ok &= dispatch(DebugExecutionCommand::StepOver, false); // unrelated real stop never reports completion
        auto pending = debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()});
        ok &= pending && debugger.cancel(pending.id) == DebugCommandCancelResult::Cancelled;
        ok &= debugger.observe(pending.id).outcome == DebugCommandOutcome::Cancelled;
        ok &= debugger.observe(pending.id).effect == DebugCommandEffect::Unchanged;
        pending = debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()});
        debugger.setLifecycleCommandPending(true);
        ok &= pending && debugger.observe(pending.id).outcome == DebugCommandOutcome::Retired;
        ok &= debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()}).error == DebugCommandError::LifecycleBusy;
        debugger.setLifecycleCommandPending(false);
        {
            // The owner catches an exact pause mismatch after dequeue without
            // target mutation. Preserve its typed error and close the receipt.
            const auto admission = debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()});
            auto worker = std::async(std::launch::async, [&] {
                const auto envelope = debugger.waitForCommand(23);
                DebugCommandError refusal;
                { std::lock_guard lock(debugger.mtx_);
                  ++debugger.stopGeneration_;
                  debugger.publishRegisterContextLocked(31,debugger.regs_);
                  refusal = debugger.validateCommandPauseLocked(envelope); }
                debugger.rejectExecutionCommand(envelope,refusal,"fixture stale stop");
            });
            worker.get();
            const auto result = debugger.observe(admission.id);
            ok &= admission && result.terminal() && result.outcome == DebugCommandOutcome::Failed &&
                  result.error == DebugCommandError::StopChanged && result.effect == DebugCommandEffect::Unchanged;
        }
        {
            // Initial recording preflight can refuse without ever installing
            // TF. Its consumed receipt must not remain Executing forever.
            DebugAdmission admission;
            { std::lock_guard lock(debugger.mtx_);
              admission = debugger.commandJournal_.admit(DebugRecordingRequest{debugger.registersOwner_});
              debugger.pendingCommand_ = {Debugger::Cmd::RecordExecution,0,23,31};
              debugger.pendingCommand_.commandId = admission.id;
              debugger.pendingCommand_.exactPause = debugger.registersOwner_; }
            const auto envelope = debugger.waitForCommand(23);
            debugger.rejectExecutionCommand(envelope,DebugCommandError::Busy,"another one-shot owns the pause");
            const auto result = debugger.observe(admission.id);
            ok &= result.terminal() && result.error == DebugCommandError::Busy &&
                  result.effect == DebugCommandEffect::Unchanged;
        }
        {
            const auto admission = debugger.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto,debugger.snapshot().pauseIdentity()});
            const auto envelope = debugger.waitForCommand(23);
            { std::lock_guard lock(debugger.mtx_); debugger.commandJournal_.dispatching(envelope.commandId); }
            debugger.recordExecutionFailure("fixture primary setup failure");
            ok &= debugger.observe(admission.id).phase == DebugCommandPhase::Recovering;
            ok &= debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,debugger.snapshot().pauseIdentity()}).error == DebugCommandError::Busy;
            // Later cleanup discovered a retained peer suspend count. No early
            // terminal publication may conceal that obligation.
            { std::lock_guard lock(debugger.mtx_); debugger.finishExecutionFailuresLocked(true); }
            const auto result = debugger.observe(admission.id);
            ok &= result.terminal() && result.outcome == DebugCommandOutcome::Failed &&
                  result.effect == DebugCommandEffect::RecoveryRequired;
            debugger.executionFailure_.clear();
        }
        {
            // A RunTo hit is provisional until cleanup releases every peer.
            // The physical one-shot, not activeExecutionCommand_, owns its ID.
            DebugAdmission admission;
            { std::lock_guard lock(debugger.mtx_);
              const auto owner = debugger.registersOwner_;
              admission = debugger.commandJournal_.admit(DebugRunToRequest{owner,RuntimeVA{owner.rip},7});
              debugger.commandJournal_.phase(admission.id,DebugCommandPhase::Executing);
              debugger.commandJournal_.resumed(admission.id);
              debugger.checkedRunTo_.state = CheckedRunToState::Armed;
              debugger.checkedRunTo_.requestToken = debugger.checkedRunToHitPending_ = admission.id;
              debugger.checkedRunTo_.target = owner.target;
              debugger.checkedRunTo_.tid = owner.tid; debugger.checkedRunTo_.address = owner.rip; }
            debugger.recordExecutionFailure("fixture late peer release failed");
            { std::lock_guard lock(debugger.mtx_);
              debugger.completeCheckedRunToHitLocked();
              ok &= debugger.commandJournal_.observe(admission.id).phase == DebugCommandPhase::Recovering;
              debugger.finishExecutionFailuresLocked(true); }
            const auto result = debugger.observe(admission.id);
            ok &= result.terminal() && result.outcome == DebugCommandOutcome::Failed &&
                  result.error == DebugCommandError::ExecutionFailed && result.effect == DebugCommandEffect::RecoveryRequired;
            debugger.executionFailure_.clear();
            { std::lock_guard lock(debugger.mtx_); debugger.checkedRunTo_ = {}; debugger.checkedRunToHitPending_ = 0; }
        }
        {
            std::lock_guard lock(debugger.mtx_);
            debugger.commandJournal_.retire({17,19},23,"fixture retired");
            debugger.state_ = original.state; debugger.pid_ = original.pid;
            debugger.sessionGeneration_ = original.sessionGeneration; debugger.controlEpoch_ = original.controlEpoch;
            debugger.stopGeneration_ = original.stopGeneration; debugger.activeTid_ = original.activeTid;
            debugger.tid_ = original.tid; debugger.regs_ = original.regs;
            debugger.registersOwner_ = original.pauseIdentity(); debugger.activeExecutionCommand_ = 0;
            debugger.lastEvent_ = original.lastEvent; debugger.mutationError_ = original.mutationError;
        }
        return ok;
    }
    static bool transientThreadCommandsRejected(Debugger& debugger) {
        const auto original = debugger.snapshot();
        const auto originalLifecycle = debugger.lifecycleSnapshot();
        bool ok = true;
        for (const auto lifecycle : {DbgLifecycleState::Starting, DbgLifecycleState::Stopping}) {
          for (const auto state : {DbgState::Running, DbgState::Paused}) {
            {
                std::lock_guard lifecycleLock(debugger.lifecycleMtx_);
                std::lock_guard lock(debugger.mtx_);
                debugger.lifecycle_.state = lifecycle;
                debugger.lifecycle_.busy = true;
                debugger.state_ = state;
                debugger.pid_ = 17; debugger.sessionGeneration_ = 19;
                debugger.suspended_.insert(31);
            }
            // An already-frozen thread normally succeeds without a native call;
            // transitional state must still refuse and preserve its ownership.
            ok &= !threadAdmission(debugger,{17, 19},31,DebugThreadOperation::Freeze);
            {
                std::lock_guard lock(debugger.mtx_);
                ok &= debugger.suspended_.count(31) == 1;
                debugger.suspended_.erase(31);
            }
            // An already-thawed thread must not turn an invalid owner into a
            // successful no-op either. Neither case needs a target handle.
            ok &= !threadAdmission(debugger,{17, 19},31,DebugThreadOperation::Thaw);
          }
        }
        // Actual Running/Paused duplicate leases and exact native counts are
        // exercised by debugger_thread_command_test; missing handles grant no authority.
        {
            std::lock_guard lifecycleLock(debugger.lifecycleMtx_);
            std::lock_guard lock(debugger.mtx_);
            debugger.lifecycle_ = originalLifecycle;
            debugger.state_ = original.state;
            debugger.pid_ = original.pid; debugger.sessionGeneration_ = original.sessionGeneration;
        }
        return ok;
    }
    static auto holdOwner(Debugger& debugger) {
        return std::unique_lock<std::recursive_mutex>(debugger.lifecycleOwnerMtx_);
    }
    static void record(Debugger& debugger, const NetworkObservationEvent& event) {
        debugger.writeNetworkObservationLog(event);
    }
    static bool observerCommandOwnership(Debugger& debugger) {
        const auto snapshot=debugger.snapshot();
        DebugObserverRequest request;request.session={{snapshot.pid,snapshot.sessionGeneration},snapshot.controlEpoch};request.operation=DebugObserverOperation::NetworkStart;
        if(debugger.submitNetworkObservation(true,{}) || debugger.submitObserverStop(DebugObserverOperation::NetworkStop,{},0))return false;
        auto staleAuthority=request.session;++staleAuthority.controlEpoch;
        if(debugger.submitNetworkObservation(true,staleAuthority))return false;
        const auto first=debugger.submit(request);if(!first)return false;
        const bool untouched=!debugger.netTapEnabled() && debugger.observe(first.id).phase==DebugCommandPhase::Queued;
        const auto refused=debugger.submit(request);
        if(refused || refused.error!=DebugCommandError::Busy || !untouched)return false;
        if(debugger.cancel(first.id)!=DebugCommandCancelResult::Cancelled || debugger.observe(first.id).outcome!=DebugCommandOutcome::Cancelled)return false;
        const auto stale=debugger.submit(request);if(!stale)return false;
        {std::lock_guard lock(debugger.mtx_);++debugger.controlEpoch_;}
        debugger.prepareObserverCommand(1);
        {std::lock_guard lock(debugger.mtx_);--debugger.controlEpoch_;}
        if(debugger.observe(stale.id).outcome!=DebugCommandOutcome::Retired || debugger.netTapEnabled())return false;
        const auto oldTrace=debugger.traceCoverageSnapshot();
        request.operation=DebugObserverOperation::TraceStart;request.traceSites={0x1000};request.traceBinding=DebugBreakpointModule{RuntimeVA{0x1000},0x100,7};
        {std::lock_guard lock(debugger.mtx_);DbgModule module;module.base=0x1000;module.size=0x100;module.loadGeneration=8;debugger.dbgModules_.push_back(module);}
        const auto wrongMapping=debugger.submit(request);if(wrongMapping || wrongMapping.error!=DebugCommandError::ModuleChanged)return false;
        {std::lock_guard lock(debugger.mtx_);debugger.dbgModules_.back().loadGeneration=7;}
        const auto trace=debugger.submit(request);if(!trace)return false;
        {std::lock_guard lock(debugger.mtx_);debugger.dbgModules_.back().loadGeneration=8;}
        debugger.prepareObserverCommand(0);
        {std::lock_guard lock(debugger.mtx_);debugger.dbgModules_.pop_back();}
        if(debugger.observe(trace.id).error!=DebugCommandError::ModuleChanged || debugger.traceCoverageSnapshot().generation!=oldTrace.generation)return false;
        request.traceSites.clear();request.traceBinding=DebugBreakpointProcessAddress{};
        auto plan=std::make_shared<AuthorizationWatchPlan>();plan->requireExactModuleIdentity=true;plan->documentId=3;plan->documentImageGeneration=5;
        plan->expectedModule={0x1000,0x1000,"fixture.exe","C:/fixture.exe",7};plan->sites.resize(1);plan->sites.front().moduleRva=64;
        request.operation=DebugObserverOperation::AuthorizationStart;request.authorization=plan;
        const auto auth=debugger.submit(request);if(!auth)return false;
        plan->sites.front().moduleRva=99;
        {std::lock_guard lock(debugger.mtx_);if(debugger.observerCommands_[2]->request.authorization->sites.front().moduleRva!=64)return false;}
        debugger.prepareObserverCommand(2); // no exact native mapping; fail before any effect
        const auto rejected=debugger.observe(auth.id);
        return rejected.terminal() && rejected.outcome==DebugCommandOutcome::Failed && rejected.error==DebugCommandError::ModuleChanged && rejected.effect==DebugCommandEffect::Unchanged;
    }
    static bool queueWakesHeldEvent(Debugger& debugger, const std::function<void()>& submit) {
        auto waiter = std::async(std::launch::async, [&] {
            return debugger.waitForCommand(debugger.controlEpoch_).command;
        });
        submit();
        const bool woke = waiter.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
        if (!woke) debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}); // bounded failure: release the test waiter
        const bool service = waiter.get() == Debugger::Cmd::ServiceWrites;
        std::lock_guard lock(debugger.mtx_);
        debugger.retireHardwareBreakpointCommandsLocked();
        debugger.retireObserverCommandsLocked(); // fixture retires its queued policy receipt too
        debugger.pendingNetworkSync_ = false; debugger.pendingCommand_ = {};
        return woke && service && debugger.state_ == DbgState::Paused;
    }
    static bool hardwareCommandsPreserveOrder(Debugger& debugger) {
        auto request=ds::test::HardwareRequest(debugger,{17,19},[](const auto& snapshot) {
            return ds::test::HardwareCreate(snapshot,RuntimeVA{0x2000});
        });
        const auto create=debugger.submit(request);if(!create)return false;
        request.edit=DebugHardwareBreakpointRemove{{create.id},1};
        const auto remove=debugger.submit(request);if(!remove)return false;
        request.edit=DebugHardwareBreakpointCreate{{RuntimeVA{0x2000},DebugBreakpointProcessAddress{},HwKind::Write,4}};
        const auto recreate=debugger.submit(request);if(!recreate)return false;
        std::lock_guard lock(debugger.mtx_);
        const bool ordered=debugger.pendingHardwareCommandCount_==3 &&
            debugger.pendingHardwareCommands_[0]->id==create.id && debugger.pendingHardwareCommands_[1]->id==remove.id &&
            debugger.pendingHardwareCommands_[2]->id==recreate.id && create.id!=recreate.id;
        debugger.retireHardwareBreakpointCommandsLocked();
        return ordered && debugger.commandJournal_.observe(create.id).terminal() &&
            debugger.commandJournal_.observe(remove.id).terminal() && debugger.commandJournal_.observe(recreate.id).terminal();
    }
    static bool mutationCancelsEarlierExecution(Debugger& debugger) {
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()});
        debugger.recordExecutionFailure("injected mutation failure; target remains paused");
        { std::lock_guard lock(debugger.mtx_);
          if (debugger.pendingCommand_.command != Debugger::Cmd::None ||
              debugger.mutationError_.empty() || debugger.state_ != DbgState::Paused) return false; }
        debugger.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, debugger.snapshot().pauseIdentity()}); // explicit command after the visible failure remains legal
        const auto command = debugger.waitForCommand(debugger.controlEpoch_);
        debugger.executionFailure_.clear();
        return command.command == Debugger::Cmd::Continue;
    }
    static constexpr size_t byteCap() { return Debugger::kNetLogQueueBytes; }
    static bool stopGenerationIsMonotonic(Debugger& debugger) {
        std::lock_guard lock(debugger.mtx_);
        debugger.state_ = DbgState::Running;
        const uint64_t before = debugger.stopGeneration_;
        debugger.enterPausedStateLocked();
        const uint64_t first = debugger.stopGeneration_;
        debugger.enterPausedStateLocked();
        const uint64_t repeated = debugger.stopGeneration_;
        debugger.state_ = DbgState::Running;
        debugger.enterPausedStateLocked();
        const uint64_t second = debugger.stopGeneration_;
        return first == before + 1 && repeated == first && second == first + 1;
    }
    static bool liveCodeContention() {
        Debugger debugger; syntheticSession(debugger,true);
        const auto snapshot=debugger.snapshot();
        LiveCodeReadOwner owner;owner.stop=snapshot.heldStopIdentity();
        owner.memoryRevision=snapshot.memoryObservationRevision;owner.bytes=1;
        bool ok=debugger.inspectLiveCodeObservation(owner)==LiveCodeObservationState::Current;
        std::future<bool> probe;
        {
            std::lock_guard lock(debugger.mtx_);
            probe=std::async(std::launch::async,[&] {
                return debugger.inspectLiveCodeObservation(owner)==LiveCodeObservationState::Busy &&
                    !debugger.liveCodeObservationCurrent(owner) &&
                    debugger.inspectLiveCodeObservation({})==LiveCodeObservationState::Retired;
            });
            ok &= probe.wait_for(std::chrono::seconds(2))==std::future_status::ready;
        }
        ok &= probe.get();
        ok &= debugger.inspectLiveCodeObservation(owner)==LiveCodeObservationState::Current;
        {std::lock_guard lock(debugger.mtx_);++debugger.memoryObservationRevision_;}
        ok &= debugger.inspectLiveCodeObservation(owner)==LiveCodeObservationState::Retired;
        syntheticSession(debugger,false);return ok;
    }
    static void syntheticSession(Debugger& debugger, bool present) {
        std::lock_guard lock(debugger.mtx_);
        debugger.state_ = present ? DbgState::Paused : DbgState::Detached;
        debugger.pid_ = present ? 17 : 0;
        debugger.sessionGeneration_ = present ? 19 : 0;
        debugger.controlEpoch_ = present ? 23 : 0;
        debugger.stopGeneration_ = present ? 29 : 0;
        debugger.activeTid_ = present ? 31 : 0;
        debugger.threadHandles_.clear();debugger.threadList_.clear();
        if(present) {
            debugger.threadHandles_.push_back({31,nullptr,37});
            debugger.threadList_.push_back({31,0,false,37});
        }
        debugger.registersOwner_ = present ? DebugPauseIdentity{{17, 19}, 23, 29, 31, debugger.regs_.rip}
                                          : DebugPauseIdentity{};
    }
    static bool registerObservationFailures(Debugger& debugger) {
        // Real missing-handle and native context-read refusal paths, without
        // opening an external target. The synthetic handle is never closed.
        bool passed = true;
        const auto original = debugger.snapshot();
        uint64_t lastRevision = 0;
        Registers registers; registers.rip = 0; registers.rax = 7;
        auto recapture = [&] {
            std::lock_guard lock(debugger.mtx_);
            debugger.publishRegisterContextLocked(31, registers);
            passed &= debugger.registerContextCurrentLocked() &&
                debugger.registerObservationRevision_ > lastRevision;
            lastRevision = debugger.registerObservationRevision_;
        };
        auto unavailable = [&] {
            const auto snapshot = debugger.snapshot();
            return !snapshot.registersValid && !snapshot.registerObservationRevision;
        };
        { std::lock_guard lock(debugger.mtx_); debugger.registersOwner_ = {}; }
        recapture();
        const auto first = debugger.snapshot();
        { std::lock_guard lock(debugger.mtx_); debugger.publishRegisterContextLocked(31, registers); }
        passed &= debugger.snapshot().registerObservationRevision == first.registerObservationRevision;
        debugger.captureContext(31); // missing event-owner handle
        passed &= unavailable(); recapture();
        for (bool wow64 : {false, true}) {
            debugger.isWow64_.store(wow64);
            debugger.threads_[31] = reinterpret_cast<void*>(uintptr_t{1});
            debugger.threadHandles_[0].second = reinterpret_cast<void*>(uintptr_t{1});
            debugger.captureContext(31); // failed Get/Wow64GetThreadContext
            passed &= unavailable(); recapture();
            PausedRegisterSnapshot read;
            auto stale = debugger.snapshot().pauseIdentity(); ++stale.target.sessionGeneration;
            passed &= !debugger.readPausedRegistersForPause(stale, read);
            passed &= debugger.snapshot().registerObservationRevision == lastRevision;
            passed &= !debugger.readPausedRegistersForPause(debugger.snapshot().pauseIdentity(), read);
            passed &= unavailable(); recapture();
            debugger.threads_.clear();
            debugger.threadHandles_[0].second = nullptr;
            passed &= !debugger.readPausedRegistersForPause(debugger.snapshot().pauseIdentity(), read);
            passed &= unavailable(); recapture();
        }
        debugger.isWow64_.store(original.is32);
        { std::lock_guard lock(debugger.mtx_);
          debugger.regs_ = original.regs; debugger.registersOwner_ = original.pauseIdentity(); }
        return passed;
    }
};
}

using namespace ds;
using Clock = std::chrono::steady_clock;
static void check(bool condition, const char* message) {
    if (!condition) throw std::runtime_error(message);
}
template<class Predicate> static void waitUntil(Predicate predicate, const char* message) {
    const auto deadline = Clock::now() + std::chrono::seconds(8);
    while (!predicate()) {
        check(Clock::now() < deadline, message);
        std::this_thread::sleep_for(std::chrono::milliseconds(2));
    }
}
static std::string read(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}

static void constrainedThreadExitChecks() {
    struct OwnedThread {
        HANDLE release = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        DWORD tid = 0;
        HANDLE thread = release ? CreateThread(nullptr, 0,
            [](void* event) -> DWORD { WaitForSingleObject(event, 5000); return 7; },
            release, 0, &tid) : nullptr;
        HANDLE limited = nullptr;
        ~OwnedThread() {
            if (release) SetEvent(release);
            if (thread) { WaitForSingleObject(thread, 6000); CloseHandle(thread); }
            if (limited) CloseHandle(limited);
            if (release) CloseHandle(release);
        }
    } live, other;
    check(live.thread && other.thread, "create local native exit-proof fixtures");
    check(DuplicateHandle(GetCurrentProcess(), live.thread, GetCurrentProcess(), &live.limited,
                         THREAD_GET_CONTEXT | THREAD_SET_CONTEXT | THREAD_SUSPEND_RESUME, FALSE, 0),
          "duplicate exact thread with only debug-event guaranteed rights");
    DWORD status = STILL_ACTIVE;
    check(WaitForSingleObject(live.limited, 0) == WAIT_FAILED &&
          !GetExitCodeThread(live.limited, &status),
          "event-rights handle cannot directly prove exit through wait or query");
    check(!exactThreadHasExited(live.limited, live.tid),
          "reopened exact live thread must never be treated as exited");
    const auto acquired = suspendThreadExact(live.limited);
    const DWORD priorCount = acquired.state == debugger_detail::ThreadSuspendState::Acquired
        ? ResumeThread(live.limited) : DWORD(-1);
    check(acquired.state == debugger_detail::ThreadSuspendState::Acquired &&
          acquired.previousCount == 0 && priorCount == 1,
          "native exact-handle acquisition owns exactly one balanced suspension");
    SetEvent(other.release);
    check(WaitForSingleObject(other.thread, 2000) == WAIT_OBJECT_0,
          "retire other native fixture while original remains live");
    check(!exactThreadHasExited(live.limited, other.tid),
          "an exited thread with a mismatched TID cannot retire the original handle");
    // A peer can be unsuspendable for access reasons while genuinely live.
    // Neither ERROR_ACCESS_DENIED nor inability to query is exit evidence.
    HANDLE noSuspend = nullptr;
    check(DuplicateHandle(GetCurrentProcess(), live.thread, GetCurrentProcess(), &noSuspend,
                         THREAD_GET_CONTEXT, FALSE, 0), "create unsuspendable live peer handle");
    const bool refused = SuspendThread(noSuspend) == DWORD(-1) && GetLastError() == ERROR_ACCESS_DENIED;
    const bool stillLive = !exactThreadHasExited(noSuspend, live.tid);
    const auto denied = suspendThreadExact(noSuspend);
    CloseHandle(noSuspend);
    check(refused && stillLive && denied.state == debugger_detail::ThreadSuspendState::Failed &&
          denied.error == ERROR_ACCESS_DENIED,
          "unsuspendable live peer must retain strict execution refusal");
    SetEvent(live.release);
    check(WaitForSingleObject(live.thread, 2000) == WAIT_OBJECT_0,
          "retire original thread while constrained exact handle remains owned");
    check(exactThreadHasExited(live.limited, live.tid),
          "exact-object query handle proves exited event-rights thread");
    const auto terminated = suspendThreadExact(live.limited);
    check(terminated.state == debugger_detail::ThreadSuspendState::Terminating &&
          terminated.nativeStatusValid && terminated.nativeStatus == UINT32_C(0xC000004B),
          "exact native suspension distinguishes termination from access denial");
    check(!exactThreadHasExited(live.limited, other.tid) &&
          !exactThreadHasExited(live.limited, 0) && !exactThreadHasExited(nullptr, live.tid),
          "unknown or mismatched query ownership never proves thread exit");
}

static void regionCoverageChecks(Debugger& debugger) {
    using namespace ds::debugger_detail;
    auto region = [](uint64_t at, MemRegion& out) {
        out.base = at; out.size = 0x1000; out.state = 0x1000; out.read = true;
    };
    auto failure = CollectMemoryRegions(0xffff,
        [&](uint64_t at, MemRegion& out, std::string& error) {
            if (at == 0x2000) {
                error = "injected query failure";
                return RegionQueryStatus::Failed;
            }
            region(at, out); return RegionQueryStatus::Region;
        });
    check(!failure.complete && failure.regions.size() == 2 &&
          failure.coveredUntil == 0x2000 && failure.error == "injected query failure",
          "query failure must retain a labelled useful prefix");
    const auto capped = CollectMemoryRegions(0xffff,
        [&](uint64_t at, MemRegion& out, std::string&) {
            region(at, out); return RegionQueryStatus::Region;
        }, 2);
    check(!capped.complete && capped.regions.size() == 2 &&
          capped.coveredUntil == 0x2000 && !capped.error.empty(),
          "region cap must never report complete scope");
    const auto ended = CollectMemoryRegions(0xffff,
        [&](uint64_t at, MemRegion& out, std::string&) {
            if (at == 0x2000) return RegionQueryStatus::End;
            region(at, out); return RegionQueryStatus::Region;
        }, 2);
    check(ended.complete && ended.regions.size() == 2 && ended.error.empty(),
          "normal address-space end at the exact cap must remain complete");
    const auto bounded = CollectMemoryRegions(0x1fff,
        [&](uint64_t at, MemRegion& out, std::string&) {
            region(at, out); return RegionQueryStatus::Region;
        });
    check(bounded.complete && bounded.coveredUntil == 0x2000,
          "native address-space bound must complete normally");
    const auto invalid = CollectMemoryRegions(UINT64_MAX,
        [](uint64_t, MemRegion& out, std::string&) {
            out.base = UINT64_MAX - 5; out.size = 10;
            return RegionQueryStatus::Region;
        });
    check(!invalid.complete && invalid.regions.empty() && !invalid.error.empty(),
          "overflow/non-advancing ranges must not become complete scope");
    const auto stale = debugger.queryRegions(DebugTargetIdentity{17, 19});
    check(!stale.complete && stale.regions.empty() && !stale.error.empty() &&
          DebugTargetIdentityMatches(stale.target, {17, 19}),
          "stale memory map request must retain identity and report failure");
}

struct AllocationFaultNative {
    static inline unsigned allocations = 0, releases = 0;
    static inline bool failRelease = false, failNative = false;
    static inline HANDLE lastReleaseProcess = nullptr;
    static constexpr uint64_t base = 0x12340000;
    static LPVOID WINAPI allocate(HANDLE,LPVOID,SIZE_T,DWORD,DWORD) {
        ++allocations;
        // No C++ allocation may occur after the simulated native side effect,
        // including ledger insertion and target-buffer ownership publication.
        allocationFailureAfter = 0;
        return failNative ? nullptr : reinterpret_cast<void*>(base);
    }
    static BOOL WINAPI release(HANDLE process,LPVOID address,SIZE_T,DWORD) {
        ++releases; lastReleaseProcess = process;
        return !failRelease && address == reinterpret_cast<void*>(base);
    }
};

static void allocationOwnershipChecks() {
    using Native = AllocationFaultNative;
    const HANDLE original = reinterpret_cast<HANDLE>(0x4567);
    const NativeAllocationApi api{&Native::allocate,&Native::release};
    unsigned refused = 0;
    for (int fault = 0; fault < 12; ++fault) {
        std::vector<uint64_t> allocations;
        std::unordered_set<uint64_t> targetBuffers;
        Native::allocations = 0;
        PreparedRemoteAllocation prepared(allocations,targetBuffers,original,api);
        allocationFailureAfter = fault;
        const bool ready = prepared.prepare(true);
        allocationFailureAfter = -1;
        check(!Native::allocations && allocations.empty() && targetBuffers.empty(),
              "allocation preflight failure must have no native effect");
        if (ready) break;
        ++refused;
    }
    check(refused >= 3,"fault sweep must reach vector, buckets and detached node preparation");
    std::vector<uint64_t> allocations;
    std::unordered_set<uint64_t> targetBuffers;
    {
        PreparedRemoteAllocation owner(allocations,targetBuffers,original,api);
        check(owner.prepare(true),"prepare retained target allocation");
        const bool allocated = owner.allocate(64,PAGE_READWRITE);
        const bool transferred = owner.keepForTarget();
        const bool allPostNativeAllocationsRefused = allocationFailureAfter == 0;
        allocationFailureAfter = -1;
        check(allocated && transferred && allPostNativeAllocationsRefused &&
              allocations == std::vector<uint64_t>{Native::base} && targetBuffers.contains(Native::base),
              "native allocation and target publication must use prepared ledger storage");
        // This is the failed write / limit / restored-register cleanup edge.
        Native::failRelease = true;
        allocationFailureAfter = 0;
        const bool released = owner.discard();
        allocationFailureAfter = -1;
        check(!released && allocations.size() == 1 && targetBuffers.empty() &&
              Native::lastReleaseProcess == original,"failed free must retain original-process cleanup ownership");
        Native::failRelease = false;
        check(owner.discard() && allocations.empty(),"retry must release the same retained mapping");
    }
    Native::failRelease = true;
    try {
        PreparedRemoteAllocation owner(allocations,targetBuffers,original,api);
        check(owner.prepare(true),"prepare unwind owner");
        const bool allocated = owner.allocate(64,PAGE_READWRITE);
        allocationFailureAfter = -1;
        check(allocated,"allocate unwind owner");
        throw 17;
    } catch (int) {}
    check(allocations.size() == 1 && targetBuffers.empty(),"exception plus failed free must not lose mapping ownership");
    // A successful fresh allocation proves a former mapping at that same base
    // is gone. Replace every stale occurrence without allocating new nodes.
    allocations.push_back(Native::base); targetBuffers.insert(Native::base);
    Native::failRelease = false;
    {
        PreparedRemoteAllocation owner(allocations,targetBuffers,original,api);
        check(owner.prepare(false),"prepare reusable allocation base");
        const bool allocated = owner.allocate(64,PAGE_EXECUTE_READWRITE);
        owner.keepForDebugger();
        allocationFailureAfter = -1;
        check(allocated && allocations.size() == 1 && targetBuffers.empty(),"fresh debugger mapping must retire stale transferred ownership");
        check(owner.discard() && allocations.empty(),"release reused allocation");
    }
    // Pointer-publication uncertainty must preserve target lifetime on unwind.
    const auto priorReleases = Native::releases;
    try {
        PreparedRemoteAllocation owner(allocations,targetBuffers,original,api);
        check(owner.prepare(true),"prepare uncertain pointer owner");
        const bool allocated = owner.allocate(64,PAGE_READWRITE);
        const bool transferred = owner.keepForTarget();
        allocationFailureAfter = -1;
        check(allocated && transferred,"publish possible target pointer ownership");
        throw 23;
    } catch (int) {}
    check(Native::releases == priorReleases && allocations.size() == 1 && targetBuffers.contains(Native::base),
          "an uncertain installed pointer must retain its backing allocation");
    std::printf("Allocation retention: %u preflight faults; failed-free, unwind and noalloc publication checked\n",refused);
}

static bool failStepResume=false;
static bool nativeStepSuspensionOwnership() {
    using namespace ds;
    using namespace ds::debugger_detail;
    DWORD tid=0;
    HANDLE original=CreateThread(nullptr,0,[](LPVOID)->DWORD{return 0;},nullptr,CREATE_SUSPENDED,&tid);
    if(!original)return false;
    HANDLE witness=nullptr;
    if(!DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&witness,0,FALSE,DUPLICATE_SAME_ACCESS)) {
        ResumeThread(original);WaitForSingleObject(original,5000);CloseHandle(original);return false;
    }
    StepSuspensionIo io;
    io.duplicate=[](void* source)->void* {HANDLE copy=nullptr;return DuplicateHandle(GetCurrentProcess(),static_cast<HANDLE>(source),GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS)?copy:nullptr;};
    io.close=[](void* handle){CloseHandle(static_cast<HANDLE>(handle));};
    io.suspend=&suspendThreadExact;
    io.resume=[](void* handle){return !failStepResume && ResumeThread(static_cast<HANDLE>(handle))!=DWORD(-1);};
    io.exited=&exactThreadHasExited;
    StepSuspensionOwner state(io);
    const DebugThreadIdentity owner{{GetCurrentProcessId(),101},GetCurrentThreadId(),103},peer{{GetCurrentProcessId(),101},tid,107};
    bool ok=state.begin(owner),allocationRefused=false;
    allocationFailureAfter=0;
    try {(void)state.acquire(peer,original);}catch(const std::bad_alloc&) {allocationRefused=true;}
    allocationFailureAfter=-1;
    const DWORD preparedProbe=SuspendThread(witness);
    if(preparedProbe!=DWORD(-1))ok=ResumeThread(witness)!=DWORD(-1) && ok;
    ok=allocationRefused && preparedProbe==1 && state.empty() && ok;
    const auto acquired=state.acquire(peer,original);
    ok=acquired.state==ThreadSuspendState::Acquired && acquired.previousCount==1 && state.count(peer)==1 && ok;
    CloseHandle(original);original=nullptr; // all later repair must use the retained duplicate
    auto reused=peer;++reused.incarnation;
    state.observedThreadExit(reused);
    failStepResume=true;ok=!state.releaseAll() && state.count(peer)==1 && ok;
    failStepResume=false;
    allocationFailureAfter=0;const bool released=state.releaseAll();allocationFailureAfter=-1;
    ok=released && state.empty() && ok;
    const DWORD afterProbe=SuspendThread(witness);
    if(afterProbe!=DWORD(-1))ok=ResumeThread(witness)!=DWORD(-1) && ok;
    ok=afterProbe==1 && ok; // our count balanced; initial fixture count remains
    const DWORD finalResume=ResumeThread(witness);
    const bool exited=WaitForSingleObject(witness,5000)==WAIT_OBJECT_0;
    ok=finalResume==1 && exited && ok;
    CloseHandle(witness);
    std::printf("Step suspension native owned thread: allocation-refused=%d original-closed=1 retained-repair=%d initial-prior=%lu final-prior=%lu exact-exit=%d\n",allocationRefused,released,preparedProbe,afterProbe,exited);
    return ok;
}

int main() {
    try {
        check(nativeStepSuspensionOwnership(),"native original-thread step suspension ownership failed");
        check(debugger_detail::LifecycleTestAccess::executionSamplerOwnership(),
              "execution samples retain exact owner/bitness/validity and every failed-resume increment");
        check(debugger_detail::LifecycleTestAccess::executionSamplerNativeThread(),
              "real original-handle sampling releases exactly its increment and the owned thread keeps running");
        check(debugger_detail::LifecycleTestAccess::liveCodeContention(),
            "LIVE ownership contention is nonblocking, unknown and distinct from retirement");
        check(debugger_detail::LifecycleTestAccess::maskedReadsRequireOwner(),
              "invalid masked-read owners refuse before native reads and preserve output; actual zero bytes stay known");
        check(debugger_detail::LifecycleTestAccess::capturedReadsSerializeRollover(),
              "typed read/map requests cannot select a replacement session while waiting for native ownership");
        check(debugger_detail::LifecycleTestAccess::typedCollectionAndStackOwners(),
              "typed breakpoint/module queries and stack refresh preserve exact captured session, stop and selected incarnation");
        allocationOwnershipChecks();
        check(debugger_detail::LifecycleTestAccess::actualRegisterBuffer(),
              "actual native register text allocation, pointer restoration and mapping release");
        constrainedThreadExitChecks();
        Debugger debugger;
        check(debugger_detail::LifecycleTestAccess::exactPauseCommands(debugger),
              "exact pause controls must reject stale authority before native context access");
        check(debugger_detail::LifecycleTestAccess::commandReceiptsFollowOwner(debugger),
              "receipts must follow owner dispatch, attributable completion, cancellation and lifecycle retirement");
        check(debugger_detail::LifecycleTestAccess::registerCaptureValidity(debugger),
              "unknown register captures must not inherit stopped instruction authority");
        check(debugger_detail::LifecycleTestAccess::exactPauseMemoryWrites(debugger),
              "queued memory writes must revalidate the exact pause and real native context before mutation");
        check(debugger_detail::LifecycleTestAccess::memoryReceiptsFollowOwner(debugger),
              "canonical memory receipts must retain effects, rollback, FILE decision and exact owner reservations");
        check(debugger_detail::LifecycleTestAccess::transientThreadCommandsRejected(debugger),
              "Starting and Stopping must refuse session-bound thread freeze and thaw");
        regionCoverageChecks(debugger);
        check(debugger_detail::LifecycleTestAccess::stopGenerationIsMonotonic(debugger) &&
              debugger.snapshot().stopGeneration == 2,
              "distinct Running-to-Paused stops must have monotonic snapshot identity");
        debugger_detail::LifecycleTestAccess::syntheticSession(debugger, true);
        check(debugger_detail::LifecycleTestAccess::registerObservationFailures(debugger),
              "unavailable contexts must retire observation authority without reusing a revision");
        check(debugger_detail::LifecycleTestAccess::queueWakesHeldEvent(debugger, [&] {
            (void)debugger.submit(ds::test::HardwareRequest(debugger,{17,19},[](const auto& snapshot) {
                return ds::test::HardwareCreate(snapshot,RuntimeVA{0x1000});
            }));
        }), "paused hardware edits must wake the held event without execution");
        check(debugger_detail::LifecycleTestAccess::observerCommandOwnership(debugger),
              "observer admission must preserve pending work, freeze payloads, retire stale dispatch and reject changed modules before effect");
        check(debugger_detail::LifecycleTestAccess::queueWakesHeldEvent(debugger, [&] {
            const auto owner=debugger.snapshot();
            (void)debugger.submit(ds::test::ObserverRequest(owner,{owner.pid,owner.sessionGeneration},DebugObserverOperation::NetworkStart));
        }), "paused observer start must wake the held event without execution");
        check(debugger_detail::LifecycleTestAccess::queueWakesHeldEvent(debugger, [&] {
            const auto owner=debugger.snapshot();
            (void)debugger.submit(ds::test::ObserverRequest(owner,{owner.pid,owner.sessionGeneration},DebugObserverOperation::NetworkStop));
        }), "paused observer stop/retry must wake the held event without execution");
        check(debugger_detail::LifecycleTestAccess::hardwareCommandsPreserveOrder(debugger),
              "hardware Create/Remove/Create must preserve FIFO order, distinct installed identity and terminal retirement");
        check(debugger_detail::LifecycleTestAccess::mutationCancelsEarlierExecution(debugger),
              "a failed mutation must cancel an earlier queued Continue and permit an explicit later retry");
        debugger_detail::LifecycleTestAccess::syntheticSession(debugger, false);
        check(debugger.requestAttach(0) == 0, "invalid PID must be rejected immediately");
        {
            // A real query handle with deliberately wrong creation identity
            // must be rejected by the queued worker before native attachment
            // or teardown of the earlier session. No target is executed.
            FILETIME created{}, exited{}, kernel{}, user{};
            check(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user) != FALSE,
                  "self process creation time was unavailable");
            const uint64_t creation = (uint64_t{created.dwHighDateTime} << 32) | created.dwLowDateTime;
            debugger_detail::LifecycleTestAccess::syntheticSession(debugger, true);
            uint64_t staleRequest = 0;
            {
                auto owner = debugger_detail::LifecycleTestAccess::holdOwner(debugger);
                staleRequest = debugger.requestAttach(GetCurrentProcessId(), creation + 1);
                check(staleRequest != 0 && debugger.lifecycleSnapshot().expectedCreationTime == creation + 1,
                      "queued picker request did not retain its exact process identity");
            }
            waitUntil([&] { return !debugger.lifecycleSnapshot().busy; }, "identity rejection did not finish");
            const auto rejected = debugger.lifecycleSnapshot();
            check(rejected.requestId == staleRequest && !rejected.succeeded && !rejected.target.valid() &&
                  rejected.error.find("PID was reused") != std::string::npos,
                  "stale queued process identity must be refused before native attach");
            check(debugger.snapshot().state == DbgState::Paused && debugger.snapshot().pid == 17,
                  "identity rejection replaced the previous debugger session");
            debugger_detail::LifecycleTestAccess::syntheticSession(debugger, false);
        }
        uint64_t cancelledRequest = 0;
        {
            // Keep the owner busy without invoking Windows: request/cancel/poll
            // must remain responsive while worker startup cannot yet proceed.
            auto owner = debugger_detail::LifecycleTestAccess::holdOwner(debugger);
            debugger_detail::LifecycleTestAccess::syntheticSession(debugger, true);
            const auto start = Clock::now();
            cancelledRequest = debugger.requestAttach(UINT32_MAX);
            check(cancelledRequest != 0, "attach request was not accepted");
            check(debugger.lifecycleSnapshot().state == DbgLifecycleState::Starting,
                  "queued attachment must expose Starting");
            check(debugger.requestAttach(UINT32_MAX) == 0, "queue must be single-flight");
            check(debugger.requestDetach() == 0, "detach must not replace an in-flight request");
            std::string error;
            check(!debugger.launchAndAttach("never-launched.exe", error),
                  "synchronous launch must fail fast behind queued lifecycle work");
            check(error == "debugger lifecycle is busy", "busy failure must explain the cause");
            check(!debugger.cancelLifecycle(cancelledRequest + 1), "stale cancellation accepted");
            check(debugger.cancelLifecycle(cancelledRequest), "cancellation rejected");
            check(debugger.lifecycleSnapshot().state == DbgLifecycleState::Stopping,
                  "cancellation must expose Stopping until cleanup finishes");
            check(Clock::now() - start < std::chrono::milliseconds(500),
                  "UI lifecycle APIs waited for the busy owner");
        }
        waitUntil([&] { return !debugger.lifecycleSnapshot().busy; }, "cancelled request did not finish");
        auto result = debugger.lifecycleSnapshot();
        check(result.requestId == cancelledRequest && result.completed && result.cancelled &&
              !result.succeeded && !result.target.valid(), "cancellation completion is not identity-safe");
        check(debugger.snapshot().state == DbgState::Paused && debugger.snapshot().pid == 17,
              "cancelling a queued attachment must preserve the previous session");
        debugger_detail::LifecycleTestAccess::syntheticSession(debugger, false);

        // Both launch variants return immediately even while the lifecycle owner
        // is unavailable. Cancellation before ownership never creates a target.
        for (const bool dll : {false, true}) {
            uint64_t launchId = 0;
            {
                auto owner = debugger_detail::LifecycleTestAccess::holdOwner(debugger);
                const auto start = Clock::now();
                std::string error;
                if (dll) {
                    DllDebugLaunchPlan plan;
                    plan.valid = true;
                    plan.executable = "never-launched-host.exe";
                    plan.commandLine = "never-launched-host.exe fixture.dll";
                    launchId = debugger.requestLaunchDll(plan, &error);
                    plan.commandLine.clear();
                } else {
                    DbgLaunchRequest request;
                    request.executable = "never-launched.exe";
                    request.containedJob = true;
                    request.prelaunchNetworkObservation = true;
                    launchId = debugger.requestLaunch(request, &error);
                    request.executable.clear();
                }
                check(launchId && error.empty(), "launch request was not admitted");
                const auto pending = debugger.lifecycleSnapshot();
                check(pending.busy && pending.state == DbgLifecycleState::Starting &&
                      pending.command == (dll ? DbgLifecycleCommand::LaunchDll : DbgLifecycleCommand::Launch),
                      "queued launch must publish its startup state");
                check(debugger.requestAttach(UINT32_MAX) == 0, "launch queue must be single-flight");
                check(!debugger.cancelLifecycle(launchId + 1), "stale launch cancellation accepted");
                check(debugger.cancelLifecycle(launchId), "queued launch cancellation rejected");
                check(Clock::now() - start < std::chrono::milliseconds(500),
                      "launch request/cancellation blocked behind owner");
            }
            waitUntil([&] { return !debugger.lifecycleSnapshot().busy; },
                      "cancelled launch did not finish");
            const auto cancelled = debugger.lifecycleSnapshot();
            check(cancelled.requestId == launchId && cancelled.cancelled &&
                  !cancelled.succeeded && !cancelled.target.valid(),
                  "cancelled launch acquired target authority");
        }
        {
            debugger_detail::LifecycleTestAccess::syntheticSession(debugger, true);
            std::string error;
            check(debugger.requestLaunch({"never-launched.exe"}, &error) == 0,
                  "async launch must not replace an existing attachment");
            check(!debugger.launchAndAttachDll({}, error), "invalid DLL plan accepted");
            check(debugger.snapshot().state == DbgState::Paused && debugger.snapshot().pid == 17,
                  "invalid DLL plan must not tear down the existing session");
            debugger_detail::LifecycleTestAccess::syntheticSession(debugger, false);
        }
        {
            std::string error;
            const auto missing = std::filesystem::temp_directory_path() /
                ("ds_missing_launch_" + std::to_string(Clock::now().time_since_epoch().count())) /
                "never.exe";
            check(!std::filesystem::exists(missing), "missing-executable fixture unexpectedly exists");
            const auto id = debugger.requestLaunch({missing.string()}, &error);
            check(id != 0, "invalid executable startup was not queued");
            waitUntil([&] { return !debugger.lifecycleSnapshot().busy; },
                      "invalid executable startup did not finish");
            const auto failed = debugger.lifecycleSnapshot();
            check(failed.requestId == id && failed.completed && !failed.succeeded &&
                  !failed.cancelled && !failed.target.valid() && !failed.error.empty(),
                  "launch failure must retain an actionable completion");
        }

        const auto failedRequest = debugger.requestAttach(UINT32_MAX);
        check(failedRequest > cancelledRequest, "request IDs must be monotone");
        waitUntil([&] { return !debugger.lifecycleSnapshot().busy; }, "invalid PID failure did not finish");
        result = debugger.lifecycleSnapshot();
        check(result.requestId == failedRequest && result.completed && !result.succeeded &&
              !result.cancelled && result.state == DbgLifecycleState::Failed && !result.error.empty(),
              "failed attachment did not retain an actionable completion");
        check(debugger.requestDetach({1, 1}) == 0, "stale target detached another session");
        const auto detachRequest = debugger.requestDetach();
        check(detachRequest != 0, "detached cleanup request not accepted");
        waitUntil([&] { return !debugger.lifecycleSnapshot().busy; }, "detach did not finish");
        check(debugger.lifecycleSnapshot().succeeded, "detach completion failed");

        const auto root = std::filesystem::temp_directory_path() /
            ("ds_lifecycle_" + std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directory(root);
        const auto first = root / "first.log";
        const auto second = root / "second.log";
        std::string error;
        check(debugger.setNetCaptureLogFile(first.string(), false, &error), "log open request rejected");
        NetworkObservationEvent a;
        a.pid = 17;
        a.api = NetworkProbeApi::Send;
        a.payload = {'F', 'I', 'R', 'S', 'T'};
        debugger_detail::LifecycleTestAccess::record(debugger, a);
        NetworkObservationEvent tooLarge;
        tooLarge.payload.resize(debugger_detail::LifecycleTestAccess::byteCap());
        debugger_detail::LifecycleTestAccess::record(debugger, tooLarge);
        check(debugger.netCaptureLogStatus().droppedRecords == 1,
              "oversized records must be dropped with explicit accounting");
        debugger.closeNetCaptureLogFile();
        check(debugger.setNetCaptureLogFile(second.string(), false, &error), "second log request rejected");
        a.payload = {'S', 'E', 'C', 'O', 'N', 'D'};
        debugger_detail::LifecycleTestAccess::record(debugger, a);
        debugger.closeNetCaptureLogFile();
        waitUntil([&] { return !debugger.netCaptureLogStatus().draining; }, "log close did not drain");
        check(!debugger.netCaptureLogEnabled(), "closed log is still enabled");
        check(debugger.netCaptureLogStatus().error.empty(), "valid log write failed");
        check(read(first).find("FIRST") != std::string::npos && read(first).find("SECOND") == std::string::npos,
              "first file lost or mixed records across file changes");
        check(read(second).find("SECOND") != std::string::npos && read(second).find("FIRST") == std::string::npos,
              "second file lost or mixed records across file changes");
        check(debugger.setNetCaptureLogFile((root / "missing" / "bad.log").string(), false, &error),
              "asynchronous file-open request should be accepted");
        waitUntil([&] { return !debugger.netCaptureLogStatus().opening; }, "file failure was not published");
        check(!debugger.netCaptureLogEnabled() && !debugger.netCaptureLogStatus().error.empty(),
              "storage failure was not surfaced to the UI");
        std::filesystem::remove(first);
        std::filesystem::remove(second);
        std::filesystem::remove(root);
        std::puts("debugger_lifecycle_test: passed (no target launched or attached)");
        return 0;
    } catch (const std::exception& error) {
        std::fprintf(stderr, "debugger_lifecycle_test: %s\n", error.what());
        return 1;
    }
}
