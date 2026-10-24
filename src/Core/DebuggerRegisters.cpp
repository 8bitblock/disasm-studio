#include "Debugger.h"
#include "DebuggerInternal.h"
#include <algorithm>

namespace ds {
struct Debugger::RegisterCommandWork {
    DebugCommandId id = 0;
    DebugRegisterRequest request;
    std::shared_ptr<DebugRegisterReport> report;
    DebugRegisterMutation mutation;
    NativeRegisterApi native;
    std::vector<uint8_t> readback;
    HANDLE thread = nullptr, process = nullptr;
    bool retired = false, threadExited = false;
    DebugCommandError failure = DebugCommandError::None;
    ~RegisterCommandWork() {
        if (thread) CloseHandle(thread);
        if (process) CloseHandle(process);
    }
};

DebugCommandError Debugger::validateRegisterAuthorityLocked(const DebugRegisterRequest& request) const {
    if (const auto checked = ValidateDebugRegisterRequest(request); !checked) return checked.error;
    if (const auto error = ValidateDebugPause(request.pause,pauseStateLocked()); error != DebugCommandError::None) return error;
    if (nativeWriteRecoveryPending_ && !memoryCommandsBlockLocked()) return DebugCommandError::CleanupOnly;
    if (request.is32 != isWow64_.load()) return DebugCommandError::ValueOutOfRange;
    const auto thread = std::find_if(threadHandles_.begin(),threadHandles_.end(),
        [&](const auto& value) { return value.first == request.thread.tid; });
    if (thread == threadHandles_.end() || !thread->second) return DebugCommandError::ThreadUnavailable;
    if (thread->incarnation != request.thread.incarnation) return DebugCommandError::ThreadChanged;
    if (request.sourceModule && std::none_of(dbgModules_.begin(),dbgModules_.end(),[&](const auto& module) {
        return module.base == request.sourceModule->base.value() && module.size == request.sourceModule->size &&
            module.loadGeneration == request.sourceModule->loadGeneration;
    })) return DebugCommandError::ModuleChanged;
    return DebugCommandError::None;
}

DebugAdmission Debugger::admitRegister(DebugRegisterRequest request) {
    const auto checked = ValidateDebugRegisterRequest(request);
    if (!checked) return {0,checked.error};
    std::shared_ptr<RegisterCommandWork> work;
    try {
        work = std::make_shared<RegisterCommandWork>();
        work->request = std::move(request);
        work->report = std::make_shared<DebugRegisterReport>();
        work->report->thread = work->request.thread;
        work->report->field = work->request.field;
        work->report->is32 = work->request.is32;
        if (checked.description.text) work->readback.resize(checked.description.byteCount);
    } catch (...) { return {0,DebugCommandError::AllocationFailed}; }
    DebugAdmission admission;
    {
        std::lock_guard lock(mtx_);
        if (const auto error = validateRegisterAuthorityLocked(work->request); error != DebugCommandError::None)
            return {0,error};
        if (executionDispatchBusyLocked() || hardwareCommandsBlockLocked() ||
            pendingTraceStart_ || pendingTraceStop_ || pendingAuthorizationStart_ || pendingAuthorizationStop_ ||
            pendingNetworkSync_ || pendingActionSync_) return {0,DebugCommandError::Busy};
        // All optional native failure diagnostics fit these prepared buffers.
        try { mutationError_.reserve(256); lastEvent_.reserve(256); }
        catch (...) { return {0,DebugCommandError::AllocationFailed}; }
        admission = commandJournal_.admitDescription(checked.description);
        if (!admission) return admission;
        work->id = admission.id;
        pendingRegisterCommand_ = std::move(work); // one exact pause reservation; no coalescing
    }
    cmdCv_.notify_all();
    return admission;
}

DebugCommandCancelResult Debugger::cancelRegisterCommandLocked(DebugCommandId id, bool retire) {
    if (pendingRegisterCommand_ && pendingRegisterCommand_->id == id) {
        const auto& work = pendingRegisterCommand_;
        if (!commandJournal_.completeRegister(id,retire ? DebugCommandOutcome::Retired : DebugCommandOutcome::Cancelled,
            retire ? DebugCommandError::LifecycleBusy : DebugCommandError::None,work->report))
            return DebugCommandCancelResult::Pending;
        pendingRegisterCommand_.reset();
        return DebugCommandCancelResult::Cancelled;
    }
    if (activeRegisterCommand_ && activeRegisterCommand_->id == id) {
        // Only retained repair can survive owner dispatch. Cancellation never
        // erases its context or backing mapping and never changes the cause.
        if (retire) activeRegisterCommand_->retired = true;
        cmdCv_.notify_all();
        return DebugCommandCancelResult::Pending;
    }
    return DebugCommandCancelResult::TooLate;
}

void Debugger::retireRegisterCommandsLocked() {
    if (pendingRegisterCommand_) cancelRegisterCommandLocked(pendingRegisterCommand_->id,true);
    if (activeRegisterCommand_) activeRegisterCommand_->retired = true;
}

void Debugger::retireRegisterThreadLocked(DebugThreadIdentity thread) {
    if (pendingRegisterCommand_ && pendingRegisterCommand_->request.thread == thread)
        cancelRegisterCommandLocked(pendingRegisterCommand_->id,true);
    if (activeRegisterCommand_ && activeRegisterCommand_->request.thread == thread)
        activeRegisterCommand_->threadExited = true; // exact EXIT event, never a missing/reused TID inference
}

bool Debugger::finishRegisterCommandLocked(DebugCommandOutcome outcome, DebugCommandError error) {
    auto& work = *activeRegisterCommand_;
    work.report->memoryObservationRevision = memoryObservationRevision_;
    if (!commandJournal_.completeRegister(work.id,outcome,error,work.report)) return false;
    if (error != DebugCommandError::None) {
        // These bounded strings were reserved before admission. Optional
        // diagnostics cannot turn an accepted native result into an exception.
        try { mutationError_.assign(DebugCommandErrorText(error)); lastEvent_ = mutationError_; }
        catch (...) {}
        ++mutationErrorRevision_;
    }
    activeRegisterCommand_.reset();
    return true;
}

void Debugger::serviceRegisterCommands(uint64_t controlEpoch, bool eventHeld, const NativeRegisterApi* supplied) {
    std::lock_guard lock(mtx_);
    if (!activeRegisterCommand_ && !pendingRegisterCommand_) return;
    if (!activeRegisterCommand_) {
        if (!eventHeld) return;
        activeRegisterCommand_ = std::move(pendingRegisterCommand_);
        auto& work = *activeRegisterCommand_;
        if (supplied) work.native = *supplied;
        commandJournal_.beginRegister(work.id);
        DebugCommandError refusal = validateRegisterAuthorityLocked(work.request);
        if (refusal == DebugCommandError::None && controlEpoch != work.request.pause.controlEpoch)
            refusal = DebugCommandError::ControlEpochChanged;
        if (refusal == DebugCommandError::None && (memoryCommandsBlockLocked() || softwareBreakpointCommandsBlockLocked() ||
            threadCommandsBlockLocked() || pendingCommand_.command != Cmd::None)) refusal = DebugCommandError::Busy;
        if (refusal != DebugCommandError::None) {
            finishRegisterCommandLocked(DebugCommandOutcome::Failed,refusal); return;
        }
        const auto thread = std::find_if(threadHandles_.begin(),threadHandles_.end(),
            [&](const auto& value) { return value.first == work.request.thread.tid; });
        // Duplicate the original kernel handles before effect. A later EXIT or
        // replacement cannot turn a retained TID into a different repair owner.
        if (!DuplicateHandle(GetCurrentProcess(),static_cast<HANDLE>(thread->second),GetCurrentProcess(),
            &work.thread,0,FALSE,DUPLICATE_SAME_ACCESS)) {
            finishRegisterCommandLocked(DebugCommandOutcome::Failed,DebugCommandError::ThreadUnavailable); return;
        }
        {
            std::lock_guard processLock(hProcMtx_);
            HANDLE process = static_cast<HANDLE>(hProcessShared_.load());
            if (!process || !DebugTargetIdentityMatches(hProcessIdentity_,work.request.thread.target) ||
                !DuplicateHandle(GetCurrentProcess(),process,GetCurrentProcess(),&work.process,0,FALSE,DUPLICATE_SAME_ACCESS)) {
                finishRegisterCommandLocked(DebugCommandOutcome::Failed,DebugCommandError::SessionChanged); return;
            }
        }
        try { retireActionCaptureEvidenceLocked("Capture retired before an analyst register edit"); }
        catch (...) { finishRegisterCommandLocked(DebugCommandOutcome::Failed,DebugCommandError::AllocationFailed); return; }
    }
    auto& work = *activeRegisterCommand_;
    auto& report = *work.report;
    const auto& request = work.request;
    const auto read = [&](Registers& value) { return work.native.read ? work.native.read(work.thread,value) : ctxReadFull(work.thread,value); };
    const auto write = [&](const Registers& value) { return work.native.write ? work.native.write(work.thread,value) : ctxWriteFull(work.thread,value); };
    bool processExited = false;
    DWORD exitCode = STILL_ACTIVE;
    processExited = WaitForSingleObject(work.process,0) == WAIT_OBJECT_0 ||
        (GetExitCodeProcess(work.process,&exitCode) && exitCode != STILL_ACTIVE);
    const bool exited = processExited || work.threadExited ||
        (work.native.threadExited ? work.native.threadExited(work.thread,request.thread.tid) : exactThreadHasExited(work.thread,request.thread.tid));
    const bool sameProcess = DebugTargetIdentityMatches(request.thread.target,{pid_,sessionGeneration_}) &&
        request.pause.controlEpoch == controlEpoch_ && controlEpoch == controlEpoch_;
    const bool sameThread = std::any_of(threadHandles_.begin(),threadHandles_.end(),[&](const auto& current) {
        return current.first == request.thread.tid && current.incarnation == request.thread.incarnation;
    });
    if (!exited && (!eventHeld || !sameProcess || !sameThread)) return; // preserve debt, never repair a replacement
    MemoryObservationEditLocked observation(*this);
    const auto finish = [&](DebugCommandOutcome outcome, DebugCommandError error) {
        observation.finish();
        return finishRegisterCommandLocked(outcome,error);
    };
    std::lock_guard processLock(hProcMtx_);
    const bool sameLedger = DebugTargetIdentityMatches(hProcessIdentity_,request.thread.target);
    auto releaseBuffer = [&]() noexcept {
        if (!report.buffer || report.bufferOwnership == DebugRegisterBufferOwnership::Released ||
            report.bufferOwnership == DebugRegisterBufferOwnership::ProcessExited) return true;
        if (!sameLedger) return false;
        const auto address = report.buffer->value();
        remoteRegisterBuffers_.erase(address);
        bool released = processExited;
        if (!released) {
            try { released = work.native.allocation.release(work.process,reinterpret_cast<void*>(address),0,MEM_RELEASE) != FALSE; }
            catch (...) { released = false; }
        }
        if (!released) { report.allocationRepairPending = true; return false; }
        std::erase(remoteAllocs_,address);
        report.allocationRepairPending = false;
        report.bufferOwnership = processExited ? DebugRegisterBufferOwnership::ProcessExited : DebugRegisterBufferOwnership::Released;
        return true;
    };
    auto publish = [&]() noexcept {
        report.phase = work.mutation.phase();
        report.contextRepairPending = work.mutation.repairPending();
        report.observedValid = work.mutation.observedValid();
        if (report.observedValid) {
            report.observed = work.mutation.observed(); report.pause = request.pause; report.pause.rip = report.observed.rip;
            if (!report.contextRepairPending && sameProcess && sameThread) publishRegisterContextLocked(request.thread.tid,report.observed,true);
        }
        if (report.contextRepairPending || !report.observedValid) registersOwner_ = {};
    };
    if (exited) {
        if (work.mutation.phase() == DebugRegisterMutationPhase::Empty && !report.beforeValid) {
            // No context was captured or touched. This is a no-effect refusal.
            finish(DebugCommandOutcome::Retired,DebugCommandError::ThreadUnavailable); return;
        }
        if (work.mutation.phase() == DebugRegisterMutationPhase::Restored) {
            report.observedValid = false; // restoration was verified before this later exit
        } else {
            work.mutation.retireAfterProvenThreadExit(request.thread);
            publish();
        }
        if (!releaseBuffer()) {
            commandJournal_.registerRecovering(work.id,DebugCommandError::RollbackFailed); return;
        }
        // Keep the original identity/before context but never grant current
        // pause authority after its exact native thread/process has exited.
        report.phase = DebugRegisterMutationPhase::ThreadExited; report.observedValid = false;
        report.contextRepairPending = false;
        finish(DebugCommandOutcome::Retired,DebugCommandError::ThreadUnavailable); return;
    }
    if (work.mutation.repairPending()) {
        const auto result = work.mutation.restore(request.thread,read,write);
        publish();
        if (!result.restored) { commandJournal_.registerRecovering(work.id,DebugCommandError::RollbackFailed); return; }
        work.failure = result.error;
    } else if (work.mutation.phase() == DebugRegisterMutationPhase::Empty && work.failure == DebugCommandError::None) {
        Registers before;
        bool captured = false;
        try { captured = read(before); } catch (...) {}
        if (!captured) {
            registersOwner_ = {};
            finish(DebugCommandOutcome::Failed,DebugCommandError::ReadFailed); return;
        }
        report.before = report.observed = before; report.beforeValid = report.observedValid = true;
        report.pause = request.pause; report.pause.rip = before.rip;
        publishRegisterContextLocked(request.thread.tid,before);
        if (before.rip != request.pause.rip) {
            finish(DebugCommandOutcome::Failed,DebugCommandError::InstructionChanged); return;
        }
        const auto field = kDebugRegisters[static_cast<size_t>(request.field)].f;
        if (request.original && ((before.*field & request.original->mask) != (request.original->value & request.original->mask))) {
            finish(DebugCommandOutcome::Failed,request.field == DebugRegister::Rax ?
                DebugCommandError::AccumulatorChanged : DebugCommandError::OriginalMismatch); return;
        }
        Registers intended = before;
        if (const auto* scalar = std::get_if<DebugRegisterScalar>(&request.value)) intended.*field = scalar->value;
        else {
            const auto& bytes = std::get<DebugRegisterText>(request.value).bytes;
            PreparedRemoteAllocation allocation(remoteAllocs_,remoteRegisterBuffers_,work.process,work.native.allocation);
            if (!sameLedger || !allocation.prepare(true)) work.failure = DebugCommandError::AllocationFailed;
            else if (!allocation.allocate(bytes.size(),PAGE_READWRITE)) work.failure = DebugCommandError::AllocationFailed;
            else {
                allocation.keepForDebugger(); // every following branch retains explicit cleanup ownership
                report.buffer = allocation.address(); report.bufferBytes = bytes.size();
                report.bufferOwnership = DebugRegisterBufferOwnership::RetainedForRepair;
                report.allocationRepairPending = true;
                const auto address = report.buffer->value();
                if (request.is32 && (address > UINT32_MAX || bytes.size()-1 > UINT32_MAX-address))
                    work.failure = DebugCommandError::ValueOutOfRange;
                else if (remoteRegisterBuffers_.size() >= kDebugRegisterTransferredBuffers) work.failure = DebugCommandError::Busy;
                else {
                    SIZE_T count = 0;
                    try {
                        if (!work.native.memory.write(work.process,reinterpret_cast<void*>(address),bytes.data(),bytes.size(),&count) || count != bytes.size())
                            work.failure = DebugCommandError::MemoryWriteFailed;
                        else if (!work.native.memory.read(work.process,reinterpret_cast<void*>(address),work.readback.data(),work.readback.size(),&count) ||
                            count != bytes.size() || work.readback != bytes) work.failure = DebugCommandError::VerificationFailed;
                    } catch (...) { work.failure = DebugCommandError::MemoryWriteFailed; }
                }
                if (work.failure == DebugCommandError::None) {
                    if (!allocation.keepForTarget()) work.failure = DebugCommandError::AllocationFailed;
                    else intended.*field = address;
                }
            }
        }
        if (work.failure == DebugCommandError::None) {
            intended.rflags = debugger_detail::CanonicalContextFlags(intended.rflags);
            work.mutation.prepare(request.thread,before,intended);
            retireCallStackLocked();
            returnHistory_.invalidateThread(request.thread.tid);
            commandJournal_.registerDispatching(work.id);
            const auto result = work.mutation.apply(request.thread,read,write);
            work.failure = result.error;
            publish();
            if (work.mutation.repairPending()) {
                commandJournal_.registerRecovering(work.id,DebugCommandError::RollbackFailed); return;
            }
            if (result) {
                if (report.buffer) { report.bufferOwnership = DebugRegisterBufferOwnership::TransferredToTarget; report.allocationRepairPending = false; }
                if (request.field == DebugRegister::Rip) pendingInstructionRewinds_.erase(request.thread.tid);
                finish(DebugCommandOutcome::Succeeded,DebugCommandError::None); return;
            }
        }
    }
    if (!releaseBuffer()) {
        commandJournal_.registerRecovering(work.id,DebugCommandError::RollbackFailed); return;
    }
    finish(DebugCommandOutcome::Failed,work.failure);
}
} // namespace ds
