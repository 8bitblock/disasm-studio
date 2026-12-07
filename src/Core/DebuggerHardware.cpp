#include "Debugger.h"
#include "DebuggerInternal.h"
#include <algorithm>

namespace ds {
namespace {
using debugger_detail::HardwareContext;
void* DuplicateHardwareHandle(void* handle) noexcept {
    HANDLE duplicate=nullptr;
    return DuplicateHandle(GetCurrentProcess(),static_cast<HANDLE>(handle),GetCurrentProcess(),
        &duplicate,0,FALSE,DUPLICATE_SAME_ACCESS) ? duplicate : nullptr;
}
void CloseHardwareHandle(void* handle) noexcept { if(handle)CloseHandle(static_cast<HANDLE>(handle)); }
bool ReadHardwareContext(void* handle,HardwareContext& value) noexcept {
    // Hardware debug registers are programmed through native CONTEXT on WOW64
    // too. No general register group is read or written by this adapter.
    CONTEXT context{};context.ContextFlags=CONTEXT_DEBUG_REGISTERS;
    if(!GetThreadContext(static_cast<HANDLE>(handle),&context))return false;
    value={{context.Dr0,context.Dr1,context.Dr2,context.Dr3},context.Dr7,context.Dr6};return true;
}
bool WriteHardwareContext(void* handle,const HardwareContext& value) noexcept {
    CONTEXT context{};context.ContextFlags=CONTEXT_DEBUG_REGISTERS;
    context.Dr0=value.address[0];context.Dr1=value.address[1];context.Dr2=value.address[2];context.Dr3=value.address[3];
    context.Dr7=value.control;context.Dr6=value.status;
    return SetThreadContext(static_cast<HANDLE>(handle),&context)!=FALSE;
}
bool HardwareProcessExited(void* handle) noexcept {
    // Only WAIT_OBJECT_0 proves process termination. During RtlExitUserProcess,
    // NtTerminateProcess(NULL, code) sets EPROCESS.ExitStatus before LdrShutdownProcess
    // finishes running on the main thread, so GetExitCodeProcess != STILL_ACTIVE
    // falsely classifies a still-executing main thread as exited.
    return WaitForSingleObject(static_cast<HANDLE>(handle), 0) == WAIT_OBJECT_0;
}
bool IsThreadHiddenFromDebugger(void* handle, uint32_t tid) noexcept {
    if (!handle) return false;
    using NtQueryInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto queryThread = reinterpret_cast<NtQueryInfoThreadFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!queryThread) return false;
    uint8_t hidden = 0;
    ULONG retLen = 0;
    if (queryThread(static_cast<HANDLE>(handle), 17u /*ThreadHideFromDebugger*/,
                    &hidden, sizeof(hidden), &retLen) >= 0) {
        return hidden != 0;
    }
    // CREATE_THREAD_DEBUG_INFO handles lack THREAD_QUERY_INFORMATION; reopen by
    // TID and verify exact kernel-object identity via CompareObjectHandles.
    if (!tid) return false;
    using CompareFn = BOOL(WINAPI*)(HANDLE, HANDLE);
    static const auto compare = []() -> CompareFn {
        auto m = GetModuleHandleW(L"kernelbase.dll");
        auto fn = m ? GetProcAddress(m, "CompareObjectHandles") : nullptr;
        if (!fn) {
            m = GetModuleHandleW(L"kernel32.dll");
            fn = m ? GetProcAddress(m, "CompareObjectHandles") : nullptr;
        }
        return reinterpret_cast<CompareFn>(fn);
    }();
    if (!compare) return false;
    const HANDLE q = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    if (!q) return false;
    bool result = false;
    if (compare(static_cast<HANDLE>(handle), q)) {
        hidden = 0;
        retLen = 0;
        result = queryThread(q, 17u /*ThreadHideFromDebugger*/,
                             &hidden, sizeof(hidden), &retLen) >= 0 && hidden != 0;
    }
    CloseHandle(q);
    return result;
}
bool HardwareThreadExitedOrTerminating(void* raw, uint32_t tid) noexcept {
    if (exactThreadHasExited(raw, tid)) return true;
    const HANDLE handle = static_cast<HANDLE>(raw);
    if (!handle) return false;
    using NtQueryInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto queryThread = reinterpret_cast<NtQueryInfoThreadFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!queryThread) return false;
    ULONG terminated = 0;
    ULONG retLen = 0;
    if (queryThread(handle, 20u /*ThreadIsTerminated*/,
                    &terminated, sizeof(terminated), &retLen) >= 0) {
        return terminated != 0;
    }
    if (!tid) return false;
    using CompareFn = BOOL(WINAPI*)(HANDLE, HANDLE);
    static const auto compare = []() -> CompareFn {
        auto m = GetModuleHandleW(L"kernelbase.dll");
        auto fn = m ? GetProcAddress(m, "CompareObjectHandles") : nullptr;
        if (!fn) {
            m = GetModuleHandleW(L"kernel32.dll");
            fn = m ? GetProcAddress(m, "CompareObjectHandles") : nullptr;
        }
        return reinterpret_cast<CompareFn>(fn);
    }();
    if (!compare) return false;
    const HANDLE q = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!q) return false;
    bool result = false;
    if (compare(handle, q)) {
        terminated = 0;
        retLen = 0;
        result = queryThread(q, 20u /*ThreadIsTerminated*/,
                             &terminated, sizeof(terminated), &retLen) >= 0 && terminated != 0;
    }
    CloseHandle(q);
    return result;
}
NativeHardwareApi HardwareApi(const NativeHardwareApi* supplied) noexcept {
    auto api=supplied?*supplied:NativeHardwareApi{};
    if(!api.duplicate)api.duplicate=&DuplicateHardwareHandle;
    if(!api.close)api.close=&CloseHardwareHandle;
    if(!api.read)api.read=&ReadHardwareContext;
    if(!api.write)api.write=&WriteHardwareContext;
    if(!api.processExited)api.processExited=&HardwareProcessExited;
    return api;
}
}

struct Debugger::HardwareMutationWork {
    NativeHardwareApi native;
    DebugSessionAuthority session;
    HardwareSlots desired;
    std::array<debugger_detail::HardwareThreadMutation,kDebugHardwareThreadLimit> rows{};
    std::array<bool,kDebugHardwareThreadLimit> hidden{};
    size_t count=0;
    void* process=nullptr;
    bool required=false;
    std::shared_ptr<HardwareCauseLedger> causes;
    ~HardwareMutationWork() {
        for(size_t i=0;i<count;++i)if(rows[i].handle)native.close(rows[i].handle);
        if(process)native.close(process);
    }
};

DebugHardwareCause Debugger::captureHardwareCauseLocked(DebugThreadIdentity thread,
    const HardwareContext& context) const noexcept {
    DebugHardwareCause cause;
    cause.session={{pid_,sessionGeneration_},controlEpoch_};cause.thread=thread;
    cause.stopGeneration=stopGeneration_;cause.rawStatus=context.status;
    cause.addresses=context.address;cause.control=context.control;
    for(size_t i=0;i<hwSlots_.size();++i) {
        if(!(context.status&(UINT64_C(1)<<i)))continue;
        const auto& slot=hwSlots_[i];
        const uint64_t kind=slot.kind==HwKind::Execute?0:slot.kind==HwKind::Write?1:3;
        const uint64_t length=slot.kind==HwKind::Execute||slot.size==1?0:slot.size==2?1:slot.size==4?3:2;
        const bool nativeMatches=context.address[i]==slot.addr &&
            (context.control&(UINT64_C(1)<<(2*i))) &&
            ((context.control>>(16+4*i))&15)==(kind|(length<<2));
        auto& captured=cause.slots[i];
        captured.specification={RuntimeVA{slot.addr},slot.binding,slot.kind,slot.size};
        captured.breakpoint=slot.id;captured.configurationRevision=slot.configurationRevision;
        captured.actionOwner=slot.actionOwner;
        captured.internalEntryOwner=slot.internalEntryOwner;
        captured.internalSyscallOwner=slot.internalSyscallOwner;
        captured.actionGeneration=slot.actionOwner?actionCapture_.generation:0;
        captured.known=slot.used&&!slot.mappingRetired&&nativeMatches&&
            softwareBreakpointBindingCurrentLocked(slot.binding)&&
            ((slot.internalEntryOwner||slot.internalSyscallOwner)?true:(slot.actionOwner?captured.actionGeneration!=0:slot.id.valid()));
    }
    return cause;
}

bool Debugger::prepareHardwareCausesLocked(HardwareMutationWork& work,DebugCommandError& error) {
    bool any=false;
    for(size_t i=0;i<work.count;++i)any|=!work.rows[i].exited&&
        (work.rows[i].before.status&debugger_detail::kHardwareStatusMask)!=0;
    if(!any)return true;
    // Copy/reserve the bounded ledger before native effects. Inactive entries
    // are reservations only; a failed preparation cannot invent consumed DR6.
    try {
        work.causes=hardwareCauses_?std::make_shared<HardwareCauseLedger>(*hardwareCauses_):
            std::make_shared<HardwareCauseLedger>();
    }catch(...){error=DebugCommandError::AllocationFailed;return false;}
    for(auto& entry:work.causes->rows)if(!entry.active)entry.occupied=false;
    for(size_t i=0;i<work.count;++i) {
        auto& row=work.rows[i];if(row.exited||!(row.before.status&debugger_detail::kHardwareStatusMask))continue;
        const auto cause=captureHardwareCauseLocked(row.thread,row.before);
        size_t found=kDebugHardwareThreadLimit,free=kDebugHardwareThreadLimit;
        for(size_t j=0;j<work.causes->rows.size();++j) {
            const auto& entry=work.causes->rows[j];
            if(entry.occupied&&entry.cause.thread==row.thread){found=j;break;}
            if(!entry.occupied&&free==kDebugHardwareThreadLimit)free=j;
        }
        if(found!=kDebugHardwareThreadLimit) {
            const auto& prior=work.causes->rows[found].cause;
            if(prior.session!=cause.session||prior.stopGeneration!=cause.stopGeneration||prior.addresses!=cause.addresses||
                ((prior.control^cause.control)&debugger_detail::kHardwareControlMask)||
                ((prior.rawStatus^cause.rawStatus)&debugger_detail::kHardwareStatusMask)||prior.slots!=cause.slots) {
                error=DebugCommandError::Busy;return false; // never overwrite an unresolved cause
            }
        }else {
            if(free==kDebugHardwareThreadLimit){error=DebugCommandError::ThreadLimitExceeded;return false;}
            found=free;work.causes->rows[found]={cause,true,false};
        }
        row.causeIndex=found;row.capturedStatus=row.before.status;
        // Only the write callback below publishes the cause transfer. From
        // that boundary both apply and rollback explicitly verify cleared DR6.
        row.before.status&=~debugger_detail::kHardwareStatusMask;
        row.desired.status&=~debugger_detail::kHardwareStatusMask;
    }
    return true;
}

void Debugger::transferHardwareCauseLocked(HardwareMutationWork& work,void* handle) noexcept {
    if(!work.causes)return;
    for(size_t i=0;i<work.count;++i) {
        auto& row=work.rows[i];
        if(row.handle!=handle)continue;
        if(row.causeIndex==kDebugHardwareThreadLimit)return;
        work.causes->rows[row.causeIndex].active=true;row.causeTransferred=true;
        hardwareCauses_=work.causes;return; // shared ownership publication cannot allocate
    }
}

void Debugger::consumeHardwareCauseLocked(DebugThreadIdentity thread,
    const HardwareContext& context,DebugHardwareEventEvidence& evidence,bool consume) noexcept {
    evidence={};evidence.session={{pid_,sessionGeneration_},controlEpoch_};
    evidence.thread=thread;evidence.nativeStatus=context.status;evidence.effectiveStatus=context.status;
    if(!thread.valid()||!DebugTargetIdentityMatches(thread.target,evidence.session.target))return;
    const auto current=captureHardwareCauseLocked(thread,context);
    evidence.observed=current;
    if(hardwareCauses_)for(auto& entry:hardwareCauses_->rows) {
        if(!entry.active||entry.cause.thread!=thread)continue;
        if(entry.cause.session==evidence.session)evidence.retained=entry.cause;
        if(consume)entry={};
        break; // exact event/thread consumes at most once, including stale epoch retirement
    }
    if(evidence.retained)evidence.effectiveStatus|=evidence.retained->rawStatus;
    for(size_t i=0;i<4;++i) {
        const uint8_t bit=uint8_t(1u<<i);if(!(evidence.effectiveStatus&bit))continue;
        const auto& captured=evidence.retained&&(evidence.retained->rawStatus&bit)?
            evidence.retained->slots[i]:current.slots[i];
        if(!captured.known){evidence.unknownSlots|=bit;continue;}
        const auto& slot=hwSlots_[i];
        const bool same=slot.used&&!slot.mappingRetired&&slot.actionOwner==captured.actionOwner&&
            slot.internalEntryOwner==captured.internalEntryOwner&&
            slot.internalSyscallOwner==captured.internalSyscallOwner&&
            slot.id==captured.breakpoint&&slot.configurationRevision==captured.configurationRevision&&
            DebugHardwareBreakpointSpec{RuntimeVA{slot.addr},slot.binding,slot.kind,slot.size}==captured.specification&&
            softwareBreakpointBindingCurrentLocked(slot.binding)&&
            (!slot.actionOwner||(actionCapture_.active&&actionCapture_.generation==captured.actionGeneration));
        if(!same){evidence.retiredSlots|=bit;continue;}
        if(slot.internalEntryOwner)evidence.entrySlots|=bit;
        else if(slot.internalSyscallOwner)evidence.syscallSlots|=bit;
        else if(slot.actionOwner)evidence.actionSlots|=bit;
        else evidence.userSlots|=bit;
    }
    // A retained BS cannot complete a newly issued step. BD/BT have no owned
    // command interpretation here and always remain explicit unmatched stops.
    evidence.unmatchedStatus=(context.status&UINT64_C(0xa000))!=0 ||
        (evidence.retained&&(evidence.retained->rawStatus&UINT64_C(0xe000))!=0);
    evidence.complete=consume;hardwareEvent_=evidence;
}

bool Debugger::retireHardwareCauseAtOtherEventLocked(DebugThreadIdentity thread) noexcept {
    if(!hardwareCauses_)return false;
    const auto found=std::find_if(hardwareCauses_->rows.begin(),hardwareCauses_->rows.end(),[&](const auto& entry) {
        return entry.active&&entry.cause.thread==thread;
    });
    if(found==hardwareCauses_->rows.end())return false;
    DebugHardwareEventEvidence evidence;
    consumeHardwareCauseLocked(thread,{},evidence);
    if(!evidence.retained)return false;
    evidence.complete=false;evidence.unmatchedStatus=true;evidence.actionSlots=0;evidence.userSlots=0;evidence.entrySlots=0;evidence.syscallSlots=0;
    hardwareEvent_=evidence;return true;
}

void Debugger::retireHardwareCausesLocked(std::optional<DebugThreadIdentity> thread) noexcept {
    if(!thread){hardwareCauses_.reset();hardwareEvent_.reset();return;}
    if(hardwareCauses_)for(auto& entry:hardwareCauses_->rows)
        if(entry.occupied&&entry.cause.thread==*thread)entry={};
    if(hardwareEvent_&&hardwareEvent_->thread==*thread)hardwareEvent_.reset();
    if(hardwareEventClear_&&hardwareEventClear_->thread==*thread) {
        hardwareEventClear_.reset(); // exact EXIT_THREAD event, before its handle is closed
        hardwareReconciliationRequired_=hardwareMutation_||requiredHardware_;
    }
}

bool Debugger::reconcileHardwareEventClearLocked(bool eventHeld) {
    if(!hardwareEventClear_)return true;
    auto& work=*hardwareEventClear_;
    const auto retired=[&] {
        hardwareEventClear_.reset();
        hardwareReconciliationRequired_=hardwareMutation_||requiredHardware_;
        return true;
    };
    // Exit is checked on the retained original objects before current-session
    // rejection. Neither retirement nor an unheld service pass may write DRs.
    if(work.process&&work.native.processExited(work.process))return retired();
    if(work.handle&&(work.native.threadExited?work.native.threadExited(work.handle,work.thread.tid):
        HardwareThreadExitedOrTerminating(work.handle,work.thread.tid)))return retired();
    if(!work.process) {
        std::lock_guard processLock(hProcMtx_);
        void* process=hProcessShared_.load();
        if(!process&&cleanupOnly_)process=hProcess_;
        if(process&&DebugTargetIdentityMatches(hProcessIdentity_,work.session.target)&&
            work.native.processExited(process))return retired();
    }
    if(!eventHeld)return false;
    if(work.session!=DebugSessionAuthority{{pid_,sessionGeneration_},controlEpoch_}||
        work.eventSequence!=exceptionSequence_)return false;
    if(!work.process) {
        std::lock_guard processLock(hProcMtx_);
        void* process=hProcessShared_.load();
        if(!process&&cleanupOnly_)process=hProcess_;
        if(!process||!DebugTargetIdentityMatches(hProcessIdentity_,work.session.target))return false;
        if(!(work.process=work.native.duplicate(process)))return false;
    }
    const auto thread=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& value) {
        return value.first==work.thread.tid&&value.incarnation==work.thread.incarnation&&value.second;
    });
    if(!work.thread.valid()||thread==threadHandles_.end())return false;
    if(!work.handle&&!(work.handle=work.native.duplicate(thread->second)))return false;
    if(!work.capturedValid) {
        if(!debugger_detail::HardwareRead(work.native.read,work.handle,work.captured))return false;
        work.capturedValid=true;
        // The debug event has already arrived. Consume its saved peer cause
        // once even when the native clear fails, never leave it for a new #DB.
        consumeHardwareCauseLocked(work.thread,work.captured,work.evidence);
        work.evidence.observed->stopGeneration=work.stopGeneration;
        work.evidence.complete=false;
        if(work.deferred) {
            // A later read repairs this failed event; it cannot retroactively
            // dispatch ActionCapture hits or complete a step.
            work.evidence.unmatchedStatus=true;
            work.evidence.userSlots=work.evidence.actionSlots=work.evidence.entrySlots=work.evidence.syscallSlots=0;
        }
        hardwareEvent_=work.evidence;
    }
    if(!debugger_detail::ClearCapturedHardwareStatus(work.handle,work.captured,work.native.read,work.native.write))return false;
    work.evidence.complete=true;hardwareEvent_=work.evidence;
    return retired();
}

bool Debugger::readDr6Clear(uint32_t tid,uint64_t& dr6,DebugHardwareEventEvidence& evidence,const NativeHardwareApi* supplied) {
    std::lock_guard lock(mtx_);
    dr6=0;evidence={};
    const auto found=threads_.find(tid);
    if(hardwareEventClear_)return false; // no second dispatch may replace current-event repair
    const auto thread=found==threads_.end()?std::optional<DebugThreadIdentity>{}:hardwareThreadIdentityLocked(found->second,supplied==nullptr);
    auto& work=hardwareEventClear_.emplace();
    work.native=HardwareApi(supplied);work.session={{pid_,sessionGeneration_},controlEpoch_};
    // Unknown incarnation grants no native thread access and cannot be rebound
    // later. Its held-event barrier can only retire with the original process.
    work.thread=thread.value_or(DebugThreadIdentity{work.session.target,tid,0});
    work.eventSequence=exceptionSequence_;work.stopGeneration=stopGeneration_;
    work.evidence.session=work.session;work.evidence.thread=work.thread;
    hardwareEvent_=work.evidence;hardwareReconciliationRequired_=true;
    const bool cleared=reconcileHardwareEventClearLocked();
    if(hardwareEventClear_)hardwareEventClear_->deferred=true;
    evidence=*hardwareEvent_;dr6=evidence.effectiveStatus;
    return cleared&&evidence.complete;
}

DebugCommandError Debugger::validateHardwareAuthorityLocked(const DebugHardwareBreakpointRequest& request) const {
    if(lifecycleCommandPending_||(state_!=DbgState::Running&&state_!=DbgState::Paused))return DebugCommandError::LifecycleBusy;
    if(!DebugTargetIdentityMatches(request.session.target,{pid_,sessionGeneration_}))return DebugCommandError::SessionChanged;
    if(request.session.controlEpoch!=controlEpoch_)return DebugCommandError::ControlEpochChanged;
    if(cleanupOnly_||nativeWriteRecoveryPending_)return DebugCommandError::CleanupOnly;
    if(gmlSnapshot_.stop)return DebugCommandError::ManagedPause;
    if(request.is32!=isWow64_.load())return DebugCommandError::ValueOutOfRange;
    if(request.heldStop) {
        if(state_!=DbgState::Paused)return DebugCommandError::NotPaused;
        const auto held=heldStopIdentityLocked();
        if(held.generation!=request.heldStop->generation)return DebugCommandError::StopChanged;
        if(held.selected!=request.heldStop->selected)return DebugCommandError::ThreadChanged;
    }
    return DebugCommandError::None;
}

DebugCommandError Debugger::validateHardwareSpecificationLocked(const DebugHardwareBreakpointSpec& specification) const {
    if(!DebugHardwareSpecificationValid(specification,isWow64_.load()))return DebugCommandError::InvalidArgument;
    if(gameMakerOwnsRangeLocked(specification.address.value(),specification.size))return DebugCommandError::BreakpointConflict;
    if(!softwareBreakpointBindingCurrentLocked(specification.binding))return DebugCommandError::ModuleChanged;
    if(std::holds_alternative<DebugBreakpointProcessAddress>(specification.binding)) {
        // Address scope deliberately permits currently unmapped/private memory.
        // A known image must instead retain its actual LOAD incarnation.
        if(std::any_of(dbgModules_.begin(),dbgModules_.end(),[&](const auto& module) {
            return module.size&&specification.address.value()>=module.base&&specification.address.value()-module.base<module.size;
        }))return DebugCommandError::ModuleChanged;
        MEMORY_BASIC_INFORMATION region{};
        if(hProcess_&&VirtualQueryEx(static_cast<HANDLE>(hProcess_),reinterpret_cast<LPCVOID>(specification.address.value()),
            &region,sizeof(region))==sizeof(region)&&region.Type==MEM_IMAGE)return DebugCommandError::ModuleChanged;
    }
    return DebugCommandError::None;
}

DebugAdmission Debugger::admitHardwareBreakpoint(const DebugHardwareBreakpointRequest& request,
    bool captureStart, uint64_t captureStop) {
    if(const auto error=ValidateDebugHardwareBreakpointRequest(request);error!=DebugCommandError::None)return {0,error};
    std::shared_ptr<HardwareCommandWork> work;
    MemoryAccessCaptureSnapshot preparedCapture;
    std::string preparedStop;
    try {
        work=std::make_shared<HardwareCommandWork>();work->request=request;
        work->report=std::make_shared<DebugHardwareBreakpointReport>();
        work->report->session=request.session;
        work->report->operation=static_cast<DebugHardwareBreakpointOperation>(request.edit.index());
        std::visit([&](const auto& edit) {
            if constexpr(requires{edit.breakpoint;})work->report->breakpoint=edit.breakpoint;
            if constexpr(requires{edit.specification;})work->report->specification=edit.specification;
        },request.edit);
        if (captureStart) {
            preparedCapture.status.reserve(512);
            preparedCapture.status = "Arming checked hardware capture; paused execution stays paused.";
        } else if (captureStop) preparedStop = "Removing the capture breakpoint; execution state is preserved.";
    }catch(...){return {0,DebugCommandError::AllocationFailed};}
    DebugAdmission admission;
    {
        std::lock_guard lock(mtx_);
        if(const auto error=validateHardwareAuthorityLocked(request);error!=DebugCommandError::None)return {0,error};
        if(state_==DbgState::Paused&&!request.heldStop)return {0,DebugCommandError::InvalidPause};
        if (captureStart && (memoryAccessCapture_.ownsSlot() ||
            !std::holds_alternative<DebugHardwareBreakpointCreate>(request.edit)))
            return {0,DebugCommandError::BreakpointConflict};
        if (captureStop && (captureStop != memoryAccessCapture_.token || !memoryAccessCapture_.ownsSlot()))
            return {0,DebugCommandError::BreakpointConflict};
        if (!captureStart && !captureStop && memoryAccessCapture_.ownsSlot()) {
            const bool conflict = std::visit([&](const auto& edit) {
                if constexpr (requires { edit.breakpoint; }) if (edit.breakpoint == memoryAccessBreakpoint_) return true;
                if constexpr (requires { edit.specification; }) if (edit.specification.address.value() == memoryAccessCapture_.address) return true;
                return false;
            },request.edit);
            if (conflict) return {0,DebugCommandError::BreakpointConflict};
        }
        const auto execution=commandJournal_.observe(activeExecutionCommand_);
        if(observerCommandsBlockLocked()||gmlNumericCommandsBlockLocked()||
            memoryCommandsBlockLocked()||registerCommandsBlockLocked()||softwareBreakpointCommandsBlockLocked()||
            executionSamples_||threadCommandsBlockLocked()||pendingCommand_.command!=Cmd::None||
            (execution.phase!=DebugCommandPhase::Expired&&!execution.terminal())||hardwareMutation_||requiredHardware_||hardwareEventClear_||
            pendingTraceStart_||pendingTraceStop_||pendingAuthorizationStart_||pendingAuthorizationStop_||pendingNetworkSync_||pendingActionSync_||
            pendingHardwareCommandCount_==pendingHardwareCommands_.size())return {0,DebugCommandError::Busy};
        admission=commandJournal_.admit(DebugCommand{request});if(!admission)return admission;
        work->id=admission.id;
        if(std::holds_alternative<DebugHardwareBreakpointCreate>(request.edit))work->report->breakpoint={admission.id};
        if (captureStart) {
            const auto& spec = std::get<DebugHardwareBreakpointCreate>(request.edit).specification;
            if (!++nextMemoryAccessToken_) ++nextMemoryAccessToken_;
            memoryAccessCapture_ = std::move(preparedCapture);
            memoryAccessCapture_.target = request.session.target;
            memoryAccessCapture_.token = nextMemoryAccessToken_;
            memoryAccessCapture_.address = spec.address.value(); memoryAccessCapture_.size = spec.size;
            memoryAccessCapture_.readWrite = spec.kind == HwKind::ReadWrite;
            memoryAccessCapture_.state = MemoryAccessCaptureState::Pending;
            ++memoryAccessCapture_.revision;
            memoryAccessPrevious_ = {};
            memoryAccessBreakpoint_ = work->report->breakpoint;
            work->captureToken = memoryAccessCapture_.token;
        } else if (captureStop) {
            work->captureToken = captureStop;
            memoryAccessCapture_.state = MemoryAccessCaptureState::Stopping;
            memoryAccessCapture_.status.assign(preparedStop);
            ++memoryAccessCapture_.revision;
        }
        pendingHardwareCommands_[pendingHardwareCommandCount_++]=std::move(work);
    }
    // Only the existing verified wake owner may consume an internal stop.
    // Failed injection leaves an explicit queued receipt for the next event.
    requestTraceSyncBreak(request.session.target);cmdCv_.notify_all();return admission;
}

DebugCommandCancelResult Debugger::cancelHardwareBreakpointLocked(DebugCommandId id,bool retire) {
    for(size_t i=0;i<pendingHardwareCommandCount_;++i) {
        auto& work=pendingHardwareCommands_[i];if(work->id!=id)continue;
        if(!commandJournal_.completeHardware(id,retire?DebugCommandOutcome::Retired:DebugCommandOutcome::Cancelled,
            retire?DebugCommandError::LifecycleBusy:DebugCommandError::None,work->report))return DebugCommandCancelResult::Pending;
        completeMemoryAccessHardwareLocked(*work,retire?DebugCommandOutcome::Retired:DebugCommandOutcome::Cancelled,
            retire?DebugCommandError::LifecycleBusy:DebugCommandError::None);
        std::move(pendingHardwareCommands_.begin()+i+1,pendingHardwareCommands_.begin()+pendingHardwareCommandCount_,pendingHardwareCommands_.begin()+i);
        pendingHardwareCommands_[--pendingHardwareCommandCount_].reset();return DebugCommandCancelResult::Cancelled;
    }
    if(activeHardwareCommand_&&activeHardwareCommand_->id==id) {
        activeHardwareCommand_->retired|=retire;return DebugCommandCancelResult::Pending;
    }
    return DebugCommandCancelResult::Unknown;
}
void Debugger::retireHardwareBreakpointCommandsLocked() {
    while(pendingHardwareCommandCount_)cancelHardwareBreakpointLocked(pendingHardwareCommands_[0]->id,true);
    if(activeHardwareCommand_)activeHardwareCommand_->retired=true;
}

void Debugger::completeMemoryAccessHardwareLocked(const HardwareCommandWork& work,
    DebugCommandOutcome outcome, DebugCommandError error) {
    if (!work.captureToken || work.captureToken != memoryAccessCapture_.token) return;
    const bool installed = std::any_of(hwSlots_.begin(),hwSlots_.end(),[&](const auto& slot) {
        return slot.used && !slot.mappingRetired && slot.id == memoryAccessBreakpoint_;
    });
    if (installed) {
        memoryAccessCapture_.state = MemoryAccessCaptureState::Armed;
        memoryAccessCapture_.status = outcome == DebugCommandOutcome::Succeeded ?
            "Armed. Continue if paused; matching memory access pauses execution." :
            "Capture remains installed. Stop capture failed; retry after resolving the command error.";
    } else {
        memoryAccessCapture_.state = std::holds_alternative<DebugHardwareBreakpointRemove>(work.request.edit) ?
            MemoryAccessCaptureState::Stopped : MemoryAccessCaptureState::Failed;
        if (memoryAccessCapture_.state == MemoryAccessCaptureState::Stopped)
            memoryAccessCapture_.status = "Capture stopped; observations belong only to this debugger session.";
        else {
            memoryAccessCapture_.status = "Capture could not be armed: ";
            memoryAccessCapture_.status += DebugCommandErrorText(error);
        }
    }
    ++memoryAccessCapture_.revision;
}

bool Debugger::applyHardwareConfigurationLocked(const HardwareSlots& desired,bool required,
    std::optional<DebugThreadIdentity> only,DebugCommandError& error,
    DebugHardwareBreakpointReport* report,const NativeHardwareApi* supplied) {
    error=DebugCommandError::None;
    if(hardwareMutation_||hardwareEventClear_) {error=DebugCommandError::Busy;return false;}
    const DebugSessionAuthority session{{pid_,sessionGeneration_},controlEpoch_};
    if(required) {
        requiredHardware_=HardwareRequiredConfiguration{session,desired,only,HardwareApi(supplied)};
        hardwareReconciliationRequired_=true; // preparation failure also retains the required event barrier
    }
    const auto selected=[&](const auto& thread) {return !only||(thread.first==only->tid&&thread.incarnation==only->incarnation);};
    size_t count=0;
    for(const auto& thread:threadHandles_)if(selected(thread)) {
        if(!thread.second||!thread.incarnation) {error=DebugCommandError::ThreadUnavailable;return false;}
        if(++count>kDebugHardwareThreadLimit) {error=DebugCommandError::ThreadLimitExceeded;return false;}
    }
    if(!session.valid()||(only&&(!only->valid()||!DebugTargetIdentityMatches(only->target,session.target)))) {
        error=DebugCommandError::ThreadUnavailable;return false;
    }
    if(!count) {
        if(required&&!only) {hwSlots_=desired;requiredHardware_.reset();hardwareReconciliationRequired_=false;return true;}
        error=DebugCommandError::ThreadUnavailable;return false;
    }
    std::shared_ptr<HardwareMutationWork> prepared;
    try {prepared=std::make_shared<HardwareMutationWork>();}catch(...) {error=DebugCommandError::AllocationFailed;return false;}
    prepared->native=HardwareApi(supplied);prepared->session=session;prepared->desired=desired;prepared->required=required;
    {
        std::lock_guard processLock(hProcMtx_);
        void* process=hProcessShared_.load();
        // Cleanup hides public admission but retains this exact ledger owner.
        if(!process&&cleanupOnly_)process=hProcess_;
        if(!process||!DebugTargetIdentityMatches(hProcessIdentity_,session.target)||
            !(prepared->process=prepared->native.duplicate(process))) {error=DebugCommandError::SessionChanged;return false;}
    }
    uint64_t control=0;std::array<uint64_t,4> addresses{};
    for(size_t i=0;i<desired.size();++i) {
        const auto& slot=desired[i];if(!slot.used||slot.mappingRetired)continue;
        addresses[i]=slot.addr;control|=UINT64_C(1)<<(2*i);
        const uint64_t kind=slot.kind==HwKind::Execute?0:slot.kind==HwKind::Write?1:3;
        const uint64_t length=slot.kind==HwKind::Execute||slot.size==1?0:slot.size==2?1:slot.size==4?3:2;
        control|=(kind|(length<<2))<<(16+4*i);
    }
    for(const auto& thread:threadHandles_)if(selected(thread)) {
        const size_t rowIndex=prepared->count++;
        auto& row=prepared->rows[rowIndex];row.thread={session.target,thread.first,thread.incarnation};
        row.handle=prepared->native.duplicate(thread.second);
        if(!row.handle){error=DebugCommandError::ThreadUnavailable;return false;}
        row.exited=prepared->native.threadExited?prepared->native.threadExited(row.handle,row.thread.tid):HardwareThreadExitedOrTerminating(row.handle,row.thread.tid);
        if(row.exited)continue;
        if(!debugger_detail::HardwareRead(prepared->native.read,row.handle,row.before)) {error=DebugCommandError::ReadFailed;return false;}
        // Never arm DR7 on a thread that already has kernel ThreadHideFromDebugger
        // set: any #DB on a hidden thread causes ntoskrnl to terminate the process.
        const bool hiddenThread=!supplied&&IsThreadHiddenFromDebugger(row.handle,row.thread.tid);
        prepared->hidden[rowIndex]=hiddenThread;
        row.verified=true;row.desired=row.before;
        row.desired.address=hiddenThread?std::array<uint64_t,4>{}:addresses;
        row.desired.control=(row.before.control&~debugger_detail::kHardwareControlMask)|(hiddenThread?0:control);
    }
    if(!prepareHardwareCausesLocked(*prepared,error))return false;
    // No allocation/native-handle acquisition follows this publication. The
    // same lock excludes command/lifecycle admission throughout native effect.
    hardwareMutation_=std::move(prepared);requiredHardware_.reset();
    auto& mutation=*hardwareMutation_;
    const auto exited=[&](void* handle,DebugThreadIdentity thread) {
        return mutation.native.threadExited?mutation.native.threadExited(handle,thread.tid):HardwareThreadExitedOrTerminating(handle,thread.tid);
    };
    const auto write=[&](void* handle,const HardwareContext& value) {
        transferHardwareCauseLocked(mutation,handle);
        return mutation.native.write(handle,value);
    };
    const auto result=debugger_detail::ApplyHardwareMutation(std::span{mutation.rows.data(),mutation.count},required,
        mutation.native.read,write,exited);
    if(report) {
        report->capturedThreads=mutation.count;report->exactThreadSet=true;
        report->attempted=true;report->verifiedThreads=report->exitedThreads=report->retainedCauseThreads=0;
        for(size_t i=0;i<mutation.count;++i) {
            const auto& row=mutation.rows[i];report->verifiedThreads+=row.verified;report->exitedThreads+=row.exited;
            report->retainedCauseThreads+=row.causeTransferred;
            if(row.pending)report->failedThread=row.thread;
        }
        report->effect=result==debugger_detail::HardwareMutationResult::Applied?DebugHardwareBreakpointEffect::Applied:
            result==debugger_detail::HardwareMutationResult::VerifiedRestored?DebugHardwareBreakpointEffect::VerifiedRestored:DebugHardwareBreakpointEffect::RecoveryRequired;
    }
    if(result==debugger_detail::HardwareMutationResult::RecoveryRequired) {
        hardwareReconciliationRequired_=true;error=DebugCommandError::RollbackFailed;return false;
    }
    if(result==debugger_detail::HardwareMutationResult::Applied)hwSlots_=mutation.desired;
    hardwareMutation_.reset();hardwareReconciliationRequired_=false;
    if(result!=debugger_detail::HardwareMutationResult::Applied){error=DebugCommandError::VerificationFailed;return false;}
    return true;
}

bool Debugger::reconcileHardwareLocked(DebugCommandError& error,DebugHardwareBreakpointReport* report) {
    error=DebugCommandError::None;
    if(!reconcileHardwareEventClearLocked()) {error=DebugCommandError::RollbackFailed;return false;}
    if(!hardwareMutation_) {
        if(!requiredHardware_) {hardwareReconciliationRequired_=false;return true;}
        const auto required=*requiredHardware_;
        {std::lock_guard processLock(hProcMtx_);
          void* process=hProcessShared_.load();
          if(!process&&cleanupOnly_)process=hProcess_;
          if(DebugTargetIdentityMatches(required.session.target,hProcessIdentity_)&&process&&
              (required.native.processExited?required.native.processExited(process):HardwareProcessExited(process))) {
              if(report) {report->effect=DebugHardwareBreakpointEffect::TargetExited;report->present=false;}
              requiredHardware_.reset();hardwareReconciliationRequired_=false;hwSlots_={};return true;
          }}
        if(required.session!=DebugSessionAuthority{{pid_,sessionGeneration_},controlEpoch_}) {
            error=DebugCommandError::SessionChanged;return false;
        }
        return applyHardwareConfigurationLocked(required.desired,true,required.only,error,report,&required.native);
    }
    auto& mutation=*hardwareMutation_;
    if(mutation.native.processExited(mutation.process)) {
        if(report) {
            report->effect=DebugHardwareBreakpointEffect::TargetExited;report->present=false;
            report->verifiedThreads=0;report->exitedThreads=mutation.count;
        }
        hardwareMutation_.reset();requiredHardware_.reset();hardwareReconciliationRequired_=false;hwSlots_={};return true;
    }
    if(mutation.session!=DebugSessionAuthority{{pid_,sessionGeneration_},controlEpoch_}) {
        error=DebugCommandError::SessionChanged;return false;
    }
    const auto exited=[&](void* handle,DebugThreadIdentity thread) {
        return mutation.native.threadExited?mutation.native.threadExited(handle,thread.tid):HardwareThreadExitedOrTerminating(handle,thread.tid);
    };
    const auto current=[&](void* handle) {
        const auto row=std::find_if(mutation.rows.begin(),mutation.rows.begin()+mutation.count,[&](const auto& value){return value.handle==handle;});
        return row!=mutation.rows.begin()+mutation.count&&std::any_of(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread) {
            return thread.first==row->thread.tid&&thread.incarnation==row->thread.incarnation;
        });
    };
    const auto read=[&](void* handle,HardwareContext& value){return current(handle)&&mutation.native.read(handle,value);};
    const auto write=[&](void* handle,const HardwareContext& value){
        if(!current(handle))return false;
        transferHardwareCauseLocked(mutation,handle);
        return mutation.native.write(handle,value);
    };
    const bool complete=debugger_detail::RestoreHardwareMutation(std::span{mutation.rows.data(),mutation.count},mutation.required,read,write,exited);
    if(report) {
        report->verifiedThreads=report->exitedThreads=report->retainedCauseThreads=0;
        for(size_t i=0;i<mutation.count;++i) {
            report->verifiedThreads+=mutation.rows[i].verified;report->exitedThreads+=mutation.rows[i].exited;
            report->retainedCauseThreads+=mutation.rows[i].causeTransferred;
        }
        report->effect=complete?(mutation.required?DebugHardwareBreakpointEffect::VerifiedCleared:DebugHardwareBreakpointEffect::VerifiedRestored):DebugHardwareBreakpointEffect::RecoveryRequired;
        if(complete&&mutation.required)report->present=false;
    }
    if(!complete){error=DebugCommandError::RollbackFailed;return false;}
    if(mutation.required)hwSlots_=mutation.desired;
    hardwareMutation_.reset();hardwareReconciliationRequired_=false;return true;
}

bool Debugger::settleHardwareCommandRepairLocked() {
    if(!activeHardwareCommand_)return true;
    auto& work=*activeHardwareCommand_;DebugCommandError error;
    if(!reconcileHardwareLocked(error,work.report.get()))return false;
    const bool exited=work.report->effect==DebugHardwareBreakpointEffect::TargetExited;
    if(!commandJournal_.completeHardware(work.id,exited?DebugCommandOutcome::Retired:DebugCommandOutcome::Failed,
        exited?DebugCommandError::SessionChanged:DebugCommandError::VerificationFailed,work.report))return false;
    completeMemoryAccessHardwareLocked(work,exited?DebugCommandOutcome::Retired:DebugCommandOutcome::Failed,
        exited?DebugCommandError::SessionChanged:DebugCommandError::VerificationFailed);
    activeHardwareCommand_.reset();return true;
}

void Debugger::serviceHardwareBreakpointCommands(uint64_t epoch,const NativeHardwareApi* native,bool eventHeld) {
    std::lock_guard lock(mtx_);
    if(!reconcileHardwareEventClearLocked(eventHeld))return;
    if(!eventHeld) {
        // Initialization/emergency teardown owns no held event. Only confirmed
        // exit of the original object can settle debt there; never write DRs.
        if(hardwareMutation_&&!hardwareMutation_->native.processExited(hardwareMutation_->process))return;
        if(requiredHardware_) {
            const auto& required=*requiredHardware_;
            std::lock_guard processLock(hProcMtx_);
            void* process=hProcessShared_.load();
            if(!process&&cleanupOnly_)process=hProcess_;
            if(!DebugTargetIdentityMatches(required.session.target,hProcessIdentity_)||!process||
               !(required.native.processExited?required.native.processExited(process):HardwareProcessExited(process)))return;
        }
        if(!activeHardwareCommand_) {
            DebugCommandError error;
            if(hardwareMutation_||requiredHardware_)(void)reconcileHardwareLocked(error);
            return;
        }
    }
    const auto finish=[&](DebugCommandOutcome outcome,DebugCommandError error) {
        if(commandJournal_.completeHardware(activeHardwareCommand_->id,outcome,error,activeHardwareCommand_->report)) {
            completeMemoryAccessHardwareLocked(*activeHardwareCommand_,outcome,error);
            activeHardwareCommand_.reset();
        }
    };
    if(activeHardwareCommand_) {
        settleHardwareCommandRepairLocked();
        return;
    }
    if(hardwareMutation_||requiredHardware_) {
        // Internal inheritance/unload/cleanup also owns repair even without an
        // analyst receipt. A held event may retry it; exact original-process
        // exit retires debt without touching any replacement target.
        DebugCommandError error;(void)reconcileHardwareLocked(error);return;
    }
    if(!pendingHardwareCommandCount_)return;
    activeHardwareCommand_=std::move(pendingHardwareCommands_[0]);
    std::move(pendingHardwareCommands_.begin()+1,pendingHardwareCommands_.begin()+pendingHardwareCommandCount_,pendingHardwareCommands_.begin());
    pendingHardwareCommands_[--pendingHardwareCommandCount_].reset();
    auto& work=*activeHardwareCommand_;auto& report=*work.report;
    commandJournal_.beginHardware(work.id);
    auto error=validateHardwareAuthorityLocked(work.request);
    if(error==DebugCommandError::None&&epoch!=work.request.session.controlEpoch)error=DebugCommandError::ControlEpochChanged;
    if(error==DebugCommandError::None&&(memoryCommandsBlockLocked()||registerCommandsBlockLocked()||softwareBreakpointCommandsBlockLocked()||
        executionSamples_||threadCommandsBlockLocked()||pendingCommand_.command!=Cmd::None))error=DebugCommandError::Busy;
    if(error!=DebugCommandError::None){finish(DebugCommandOutcome::Failed,error);return;}
    HardwareSlots desired=hwSlots_;
    uint64_t evictedSyscallVa=0;
    bool evictedWasNtdll=false;
    const auto prepare=std::visit([&](const auto& edit)->DebugCommandError {
        using T=std::decay_t<decltype(edit)>;
        auto slot=desired.end();
        if constexpr(std::is_same_v<T,DebugHardwareBreakpointCreate>) {
            slot=std::find_if(desired.begin(),desired.end(),[](const auto& value){return !value.used;});
            if(slot==desired.end()&&!native) {
                // Allow explicit user HW breakpoints to borrow an internal syscall DR
                // slot (preferring speculative first, then reverse-priority ntdll slots
                // while keeping NtQueryInformationProcess armed longest).
                for(size_t i=desired.size();i-- > 0;) {
                    if(desired[i].used&&desired[i].internalSyscallOwner&&desired[i].internalSyscallSpeculative&&!desired[i].internalSyscallPinned) {
                        slot=desired.begin()+i;break;
                    }
                }
                if(slot==desired.end()) {
                    for(size_t i=desired.size();i-- > 0;) {
                        const auto& cand=desired[i];
                        const bool inNtdll=antiDebugNtdllBase_&&cand.addr>=antiDebugNtdllBase_&&cand.addr-antiDebugNtdllBase_<antiDebugNtdllSize_;
                        if(cand.used&&cand.internalSyscallOwner&&inNtdll&&cand.addr!=ntdllQueryInfoProcessVa_) {
                            slot=desired.begin()+i;break;
                        }
                    }
                }
                if(slot==desired.end()) {
                    for(size_t i=desired.size();i-- > 0;) {
                        const auto& cand=desired[i];
                        const bool inNtdll=antiDebugNtdllBase_&&cand.addr>=antiDebugNtdllBase_&&cand.addr-antiDebugNtdllBase_<antiDebugNtdllSize_;
                        if(cand.used&&cand.internalSyscallOwner&&inNtdll) {
                            slot=desired.begin()+i;break;
                        }
                    }
                }
                if(slot!=desired.end()) {
                    evictedSyscallVa=slot->addr;
                    evictedWasNtdll=antiDebugNtdllBase_&&evictedSyscallVa>=antiDebugNtdllBase_&&
                                    evictedSyscallVa-antiDebugNtdllBase_<antiDebugNtdllSize_;
                }
            }
            if(slot==desired.end())return DebugCommandError::HardwareSlotsFull;
        }else {
            slot=std::find_if(desired.begin(),desired.end(),[&](const auto& value){return value.used&&!value.actionOwner&&!value.internalEntryOwner&&!value.internalSyscallOwner&&value.id==edit.breakpoint;});
            if(slot==desired.end()||slot->configurationRevision!=edit.configurationRevision)return DebugCommandError::OriginalMismatch;
            report.present=true;report.configurationRevision=slot->configurationRevision;
            report.specification={RuntimeVA{slot->addr},slot->binding,slot->kind,slot->size};
            if(slot->mappingRetired||!softwareBreakpointBindingCurrentLocked(slot->binding))return DebugCommandError::ModuleChanged;
        }
        if constexpr(std::is_same_v<T,DebugHardwareBreakpointRemove>){*slot={};return DebugCommandError::None;}
        else {
            if(const auto refusal=validateHardwareSpecificationLocked(edit.specification);refusal!=DebugCommandError::None)return refusal;
            if(std::any_of(desired.begin(),desired.end(),[&](const auto& value){return &value!=&*slot&&value.used&&value.addr==edit.specification.address.value();}))
                return DebugCommandError::BreakpointConflict;
            const uint64_t revision=std::is_same_v<T,DebugHardwareBreakpointCreate>?uint64_t{1}:
                (slot->configurationRevision==UINT64_MAX?uint64_t{0}:slot->configurationRevision+1);
            if(!revision)return DebugCommandError::InvalidArgument;
            *slot={true,edit.specification.address.value(),edit.specification.kind,edit.specification.size,false,
                report.breakpoint,revision,edit.specification.binding,false};
            return DebugCommandError::None;
        }
    },work.request.edit);
    if(prepare!=DebugCommandError::None){finish(DebugCommandOutcome::Failed,prepare);return;}
    if(!applyHardwareConfigurationLocked(desired,false,{},error,&report,native)) {
        if(hardwareMutation_)commandJournal_.hardwareRecovering(work.id,error);
        else finish(DebugCommandOutcome::Failed,error);
        return;
    }
    if(evictedSyscallVa) {
        promotedSyscallAddrs_.erase(evictedSyscallVa);
        if(evictedWasNtdll) {
            if(std::find(pendingNtdllSyscallDrs_.begin(),pendingNtdllSyscallDrs_.end(),evictedSyscallVa)==pendingNtdllSyscallDrs_.end())
                pendingNtdllSyscallDrs_.insert(pendingNtdllSyscallDrs_.begin(),evictedSyscallVa);
            if(antiDebugStats_.directSyscallNtdllDrsArmed>0)
                --antiDebugStats_.directSyscallNtdllDrsArmed;
        }
    }
    if(const auto* remove=std::get_if<DebugHardwareBreakpointRemove>(&work.request.edit))report.present=false;
    else for(const auto& slot:hwSlots_)if(slot.used&&slot.id==report.breakpoint) {
        report.present=true;report.configurationRevision=slot.configurationRevision;
        report.specification={RuntimeVA{slot.addr},slot.binding,slot.kind,slot.size};break;
    }
    finish(DebugCommandOutcome::Succeeded,DebugCommandError::None);
}

void Debugger::retireHardwareModuleLocked(DebugBreakpointModule module) noexcept {
    bool changed=false;HardwareSlots desired=hwSlots_;
    for(size_t i=0;i<hwSlots_.size();++i) {
        const auto* owner=std::get_if<DebugBreakpointModule>(&hwSlots_[i].binding);
        if(hwSlots_[i].used&&owner&&*owner==module) {
            hwSlots_[i].mappingRetired=true;desired[i]={};changed=true;
        }
    }
    if(!changed)return;
    requiredHardware_=HardwareRequiredConfiguration{{{pid_,sessionGeneration_},controlEpoch_},desired,{}};
    hardwareReconciliationRequired_=true;
    // A held-event repair cannot normally overlap a new UNLOAD event. Still
    // retire every expired desired/original address if cleanup is already owed;
    // subsequent repair must never reinstall this mapping's hardware slot.
    if(hardwareMutation_) {
        hardwareMutation_->desired=desired;hardwareMutation_->required=true;
        uint64_t control=0;std::array<uint64_t,4> addresses{};
        for(size_t i=0;i<desired.size();++i)if(desired[i].used) {
            const auto& slot=desired[i];addresses[i]=slot.addr;control|=UINT64_C(1)<<(2*i);
            const uint64_t kind=slot.kind==HwKind::Execute?0:slot.kind==HwKind::Write?1:3;
            const uint64_t length=slot.kind==HwKind::Execute||slot.size==1?0:slot.size==2?1:slot.size==4?3:2;
            control|=(kind|(length<<2))<<(16+4*i);
        }
        for(size_t i=0;i<hardwareMutation_->count;++i) {
            auto& row=hardwareMutation_->rows[i];if(row.exited)continue;
            const bool hiddenThread=hardwareMutation_->hidden[i];
            row.desired.address=hiddenThread?std::array<uint64_t,4>{}:addresses;
            row.desired.control=(row.before.control&~debugger_detail::kHardwareControlMask)|(hiddenThread?0:control);
            row.pending=true;row.verified=false;
        }
        requiredHardware_.reset();
    }
}

bool Debugger::applyHwAllThreads() {
    std::lock_guard lock(mtx_);DebugCommandError error;
    if(!reconcileHardwareEventClearLocked())return false;
    if(activeHardwareCommand_&&!settleHardwareCommandRepairLocked())return false;
    if(hardwareMutation_||requiredHardware_)return reconcileHardwareLocked(error);
    return true;
}
std::optional<DebugThreadIdentity> Debugger::hardwareThreadIdentityLocked(void* handle,bool allowKernelCompare) const noexcept {
    auto found=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread) {
        return thread.second==handle;
    });
    if(found==threadHandles_.end()&&allowKernelCompare&&handle) {
        using CompareFn=BOOL(WINAPI*)(HANDLE,HANDLE);
        static const auto compare=reinterpret_cast<CompareFn>(GetProcAddress(GetModuleHandleW(L"kernelbase.dll"),"CompareObjectHandles"));
        if(compare) {
            found=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread) {
                return thread.second&&compare(static_cast<HANDLE>(thread.second),static_cast<HANDLE>(handle));
            });
        }
    }
    if(found==threadHandles_.end()||!found->incarnation)return {};
    return DebugThreadIdentity{{pid_,sessionGeneration_},found->first,found->incarnation};
}
bool Debugger::applyHwToThread(void* handle) {
    std::lock_guard lock(mtx_);DebugCommandError error;
    if(hardwareMutation_||requiredHardware_||hardwareEventClear_)return false;
    const auto thread=hardwareThreadIdentityLocked(handle);
    if(!thread)return false;
    return applyHardwareConfigurationLocked(hwSlots_,true,*thread,error);
}
bool Debugger::armInternalEntryHardwareBp(uint64_t addr,uint64_t moduleBase,
                                          uint64_t moduleSize,uint64_t moduleGen) {
    if(!addr)return false;
    std::lock_guard lock(mtx_);
    if(hardwareMutation_||requiredHardware_||hardwareEventClear_)return false;
    if(!debugger_detail::ValidHardwareBreakpoint(addr,true,1,isWow64_.load()))return false;
    HardwareSlots desired=hwSlots_;
    auto slot=std::find_if(desired.begin(),desired.end(),[](const auto& value){return !value.used;});
    if(slot==desired.end())return false;
    if(std::any_of(desired.begin(),desired.end(),[&](const auto& value){return value.used&&value.addr==addr;}))
        return false;
    const uint64_t revision=slot->configurationRevision==UINT64_MAX?1:slot->configurationRevision+1;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    if(moduleBase&&moduleSize&&moduleGen&&addr>=moduleBase&&addr-moduleBase<moduleSize)
        binding=DebugBreakpointModule{RuntimeVA{moduleBase},moduleSize,moduleGen};
    *slot={true,addr,HwKind::Execute,1,false,{},revision,binding,false,true};
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,false,{},error);
}
bool Debugger::clearInternalEntryHardwareBp() {
    std::lock_guard lock(mtx_);
    bool any=false;
    HardwareSlots desired=hwSlots_;
    for(auto& slot:desired) {
        if(slot.used&&slot.internalEntryOwner){slot={};any=true;}
    }
    if(!any)return true;
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,true,{},error);
}
bool Debugger::armInternalSyscallHardwareBp(uint64_t addr,uint64_t moduleBase,
                                            uint64_t moduleSize,uint64_t moduleGen,
                                            bool speculative,
                                            bool pinned,
                                            uint64_t* evictedSpeculativeAddr) {
    if(evictedSpeculativeAddr)*evictedSpeculativeAddr=0;
    if(!addr||(isWow64_.load()&&!pinned))return false;
    if(pinned)speculative=false;
    std::lock_guard lock(mtx_);
    if(hardwareMutation_||requiredHardware_||hardwareEventClear_)return false;
    if(!debugger_detail::ValidHardwareBreakpoint(addr,true,1,isWow64_.load()))return false;
    // Already covered? Upgrade speculative -> confirmed/pinned in place without touching DRs.
    for(auto& slot:hwSlots_) {
        if(!slot.used||slot.addr!=addr)continue;
        if(slot.internalSyscallOwner) {
            if(!speculative&&slot.internalSyscallSpeculative)
                slot.internalSyscallSpeculative=false;
            if(pinned)slot.internalSyscallPinned=true;
            return true;
        }
        return false; // occupied by user/entry/action slot
    }
    size_t syscallCount=0, speculativeCount=0;
    for(const auto& slot:hwSlots_) {
        if(slot.used&&slot.internalSyscallOwner) {
            ++syscallCount;
            if(slot.internalSyscallSpeculative)++speculativeCount;
        }
    }
    HardwareSlots desired=hwSlots_;
    auto target=desired.end();
    if(speculative) {
        if(speculativeCount>=kDirectSyscallMaxSpeculativeDrSlots||
           syscallCount>=kDirectSyscallMaxDrSlots)
            return false;
        target=std::find_if(desired.begin(),desired.end(),[](const auto& value){return !value.used;});
    } else {
        if(syscallCount<kDirectSyscallMaxDrSlots) {
            target=std::find_if(desired.begin(),desired.end(),[](const auto& value){return !value.used;});
        }
        if(target==desired.end()) {
            // Confirmed/pinned syscall may evict a speculative hot-page slot, never a user/entry/action/confirmed slot.
            target=std::find_if(desired.begin(),desired.end(),[](const auto& value) {
                return value.used&&value.internalSyscallOwner&&value.internalSyscallSpeculative&&!value.internalSyscallPinned;
            });
            if(target!=desired.end()&&evictedSpeculativeAddr)
                *evictedSpeculativeAddr=target->addr;
        }
    }
    if(target==desired.end())return false;
    const uint64_t revision=target->configurationRevision==UINT64_MAX?1:target->configurationRevision+1;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    if(moduleBase&&moduleSize&&moduleGen&&addr>=moduleBase&&addr-moduleBase<moduleSize)
        binding=DebugBreakpointModule{RuntimeVA{moduleBase},moduleSize,moduleGen};
    *target={true,addr,HwKind::Execute,1,false,{},revision,binding,false,false,true,speculative,pinned};
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,false,{},error);
}
bool Debugger::confirmInternalSyscallHardwareBp(uint64_t addr) {
    if(!addr)return false;
    std::lock_guard lock(mtx_);
    for(auto& slot:hwSlots_) {
        if(slot.used&&slot.internalSyscallOwner&&slot.addr==addr) {
            slot.internalSyscallSpeculative=false;
            return true;
        }
    }
    return false;
}
bool Debugger::clearInternalSyscallHardwareBp(uint64_t addr) {
    if(!addr)return true;
    std::lock_guard lock(mtx_);
    bool any=false;
    HardwareSlots desired=hwSlots_;
    for(auto& slot:desired) {
        if(slot.used&&slot.internalSyscallOwner&&slot.addr==addr){slot={};any=true;}
    }
    if(!any)return true;
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,true,{},error);
}
bool Debugger::clearAllInternalSyscallHardwareBps() {
    std::lock_guard lock(mtx_);
    hasSavedKiExceptionSlot_=false;
    hasSavedKiExceptionUnwindSlot_=false;
    savedKiExceptionSlot_={};
    savedKiExceptionUnwindSlot_={};
    activeExceptionMaskVa_=0;
    activeExceptionUnwindVa_=0;
    bool any=false;
    HardwareSlots desired=hwSlots_;
    for(auto& slot:desired) {
        if(slot.used&&slot.internalSyscallOwner){slot={};any=true;}
    }
    if(!any)return true;
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,true,{},error);
}
bool Debugger::isVirtualPatchVaLocked(uint64_t va) const noexcept {
    if(!va||!antiDebugMainImageBase_||activeAntiDebugPolicy_.virtualPatchRules.empty())
        return false;
    for(const auto& rule:activeAntiDebugPolicy_.virtualPatchRules) {
        if(rule.rva<=UINT64_MAX-antiDebugMainImageBase_&&
           antiDebugMainImageBase_+rule.rva==va) {
            return true;
        }
    }
    return false;
}
bool Debugger::anyHardwareSlotUsedLocked() const noexcept {
    return std::any_of(hwSlots_.begin(),hwSlots_.end(),[](const auto& slot){return slot.used;});
}
bool Debugger::armInternalKiExceptionHardwareBp(uint64_t addr,uint64_t moduleBase,
                                                uint64_t moduleSize,uint64_t moduleGen) {
    if(!addr||isWow64_.load())return false;
    std::lock_guard lock(mtx_);
    if(hardwareMutation_||requiredHardware_||hardwareEventClear_)return false;
    if(!anyHardwareSlotUsedLocked())return false; // DR0-DR7 already zero; nothing to mask
    if(!debugger_detail::ValidHardwareBreakpoint(addr,true,1,false))return false;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    if(moduleBase&&moduleSize&&moduleGen&&addr>=moduleBase&&addr-moduleBase<moduleSize)
        binding=DebugBreakpointModule{RuntimeVA{moduleBase},moduleSize,moduleGen};

    if(hasSavedKiExceptionSlot_) {
        HardwareSlots desired=hwSlots_;
        if(hasSavedKiExceptionUnwindSlot_) {
            for(size_t j=0;j<desired.size();++j) {
                if(desired[j].used&&desired[j].internalSyscallOwner&&
                   (desired[j].addr==activeExceptionUnwindVa_||
                    (rtlRestoreContextVa_&&desired[j].addr==rtlRestoreContextVa_))) {
                    HwSlot restoredUnwind=savedKiExceptionUnwindSlot_;
                    if(restoredUnwind.used) {
                        restoredUnwind.configurationRevision=
                            desired[j].configurationRevision==UINT64_MAX?1:desired[j].configurationRevision+1;
                    }
                    desired[j]=restoredUnwind;
                    break;
                }
            }
        }
        for(size_t i=0;i<desired.size();++i) {
            if(desired[i].used&&desired[i].internalSyscallOwner&&
               (desired[i].addr==activeExceptionMaskVa_||
                desired[i].addr==kiUserExceptionDispatcherVa_||
                (ntdllContinueSyscallVa_&&desired[i].addr==ntdllContinueSyscallVa_))) {
                if(desired[i].addr==addr&&!hasSavedKiExceptionUnwindSlot_) {
                    activeExceptionMaskVa_=addr;
                    return true;
                }
                const uint64_t revision=desired[i].configurationRevision==UINT64_MAX?1:desired[i].configurationRevision+1;
                desired[i]={true,addr,HwKind::Execute,1,false,{},revision,binding,false,false,true,false,true};
                DebugCommandError error=DebugCommandError::None;
                if(!applyHardwareConfigurationLocked(desired,false,{},error))return false;
                activeExceptionMaskVa_=addr;
                hasSavedKiExceptionUnwindSlot_=false;
                savedKiExceptionUnwindSlot_={};
                activeExceptionUnwindVa_=0;
                return true;
            }
        }
        hasSavedKiExceptionSlot_=false;
        hasSavedKiExceptionUnwindSlot_=false;
        savedKiExceptionSlot_={};
        savedKiExceptionUnwindSlot_={};
        activeExceptionMaskVa_=0;
        activeExceptionUnwindVa_=0;
    }

    // Prefer a free slot; otherwise borrow an internalSyscallOwner slot that is not
    // holding a user-requested VirtualPatchRule (never user/entry/action).
    size_t idx=hwSlots_.size();
    for(size_t i=0;i<hwSlots_.size();++i) {
        if(!hwSlots_[i].used){idx=i;break;}
    }
    if(idx==hwSlots_.size()) {
        for(size_t i=hwSlots_.size();i-- > 0;) {
            if(hwSlots_[i].used&&hwSlots_[i].internalSyscallOwner&&
               !isVirtualPatchVaLocked(hwSlots_[i].addr)){idx=i;break;}
        }
    }
    if(idx==hwSlots_.size()) {
        for(size_t i=hwSlots_.size();i-- > 0;) {
            if(hwSlots_[i].used&&hwSlots_[i].internalSyscallOwner){idx=i;break;}
        }
    }
    if(idx==hwSlots_.size())return false;
    HardwareSlots desired=hwSlots_;
    savedKiExceptionSlot_=hwSlots_[idx];
    const uint64_t revision=desired[idx].configurationRevision==UINT64_MAX?1:desired[idx].configurationRevision+1;
    desired[idx]={true,addr,HwKind::Execute,1,false,{},revision,binding,false,false,true,false,true};
    DebugCommandError error=DebugCommandError::None;
    if(!applyHardwareConfigurationLocked(desired,false,{},error)) {
        savedKiExceptionSlot_={};
        return false;
    }
    hasSavedKiExceptionSlot_=true;
    activeExceptionMaskVa_=addr;
    return true;
}
bool Debugger::transitionInternalKiExceptionToContinueHardwareBp(uint64_t continueVa,
                                                                 uint64_t unwindVa,
                                                                 uint64_t moduleBase,
                                                                 uint64_t moduleSize,
                                                                 uint64_t moduleGen) {
    if(!continueVa||isWow64_.load())return false;
    std::lock_guard lock(mtx_);
    if(!hasSavedKiExceptionSlot_||hardwareMutation_||requiredHardware_||hardwareEventClear_)return false;
    if(!debugger_detail::ValidHardwareBreakpoint(continueVa,true,1,false))return false;

    size_t borrowedIdx=hwSlots_.size();
    bool alreadyCoveredElsewhere=false;
    for(size_t i=0;i<hwSlots_.size();++i) {
        if(!hwSlots_[i].used||!hwSlots_[i].internalSyscallOwner)continue;
        if(borrowedIdx==hwSlots_.size()&&
           (hwSlots_[i].addr==activeExceptionMaskVa_||hwSlots_[i].addr==kiUserExceptionDispatcherVa_)) {
            borrowedIdx=i;
        } else if(hwSlots_[i].addr==continueVa) {
            alreadyCoveredElsewhere=true;
        }
    }
    if(borrowedIdx==hwSlots_.size())return false;

    HardwareSlots desired=hwSlots_;
    if(alreadyCoveredElsewhere&&!unwindVa) {
        HwSlot restored=savedKiExceptionSlot_;
        if(restored.used) {
            restored.configurationRevision=
                desired[borrowedIdx].configurationRevision==UINT64_MAX?1:desired[borrowedIdx].configurationRevision+1;
        }
        desired[borrowedIdx]=restored;
        DebugCommandError error=DebugCommandError::None;
        if(!applyHardwareConfigurationLocked(desired,true,{},error))return false;
        hasSavedKiExceptionSlot_=false;
        savedKiExceptionSlot_={};
        activeExceptionMaskVa_=0;
        return true;
    }

    auto moduleBindFor=[&](uint64_t va)->DebugBreakpointBinding {
        if(moduleBase&&moduleSize&&moduleGen&&va>=moduleBase&&va-moduleBase<moduleSize)
            return DebugBreakpointModule{RuntimeVA{moduleBase},moduleSize,moduleGen};
        return DebugBreakpointProcessAddress{};
    };

    const uint64_t revision=desired[borrowedIdx].configurationRevision==UINT64_MAX?1:desired[borrowedIdx].configurationRevision+1;
    desired[borrowedIdx]={true,continueVa,HwKind::Execute,1,false,{},revision,moduleBindFor(continueVa),false,false,true,false,true};

    bool armedUnwind=false;
    HwSlot candidateSavedUnwind{};
    if(unwindVa&&unwindVa!=continueVa&&debugger_detail::ValidHardwareBreakpoint(unwindVa,true,1,false)&&!hasSavedKiExceptionUnwindSlot_) {
        size_t unwindIdx=desired.size();
        for(size_t i=0;i<desired.size();++i) {
            if(i!=borrowedIdx&&!desired[i].used){unwindIdx=i;break;}
        }
        // Prefer borrowing an internalSyscallOwner slot that is not a VirtualPatchRule,
        // NtQueryInformationProcess, or NtGetContextThread so virtual patches and core
        // concealment remain live inside VEH/SEH filters.
        if(unwindIdx==desired.size()) {
            for(size_t i=desired.size();i-- > 0;) {
                if(i!=borrowedIdx&&desired[i].used&&desired[i].internalSyscallOwner&&
                   !isVirtualPatchVaLocked(desired[i].addr)&&
                   desired[i].addr!=ntdllQueryInfoProcessVa_&&
                   desired[i].addr!=ntdllGetContextThreadVa_) {
                    unwindIdx=i;break;
                }
            }
        }
        if(unwindIdx==desired.size()) {
            for(size_t i=desired.size();i-- > 0;) {
                if(i!=borrowedIdx&&desired[i].used&&desired[i].internalSyscallOwner&&
                   !isVirtualPatchVaLocked(desired[i].addr)&&
                   desired[i].addr!=ntdllQueryInfoProcessVa_) {
                    unwindIdx=i;break;
                }
            }
        }
        if(unwindIdx==desired.size()) {
            for(size_t i=desired.size();i-- > 0;) {
                if(i!=borrowedIdx&&desired[i].used&&desired[i].internalSyscallOwner&&
                   !isVirtualPatchVaLocked(desired[i].addr)){unwindIdx=i;break;}
            }
        }
        if(unwindIdx==desired.size()) {
            for(size_t i=desired.size();i-- > 0;) {
                if(i!=borrowedIdx&&desired[i].used&&desired[i].internalSyscallOwner){unwindIdx=i;break;}
            }
        }
        if(unwindIdx<desired.size()) {
            candidateSavedUnwind=desired[unwindIdx];
            const uint64_t urev=desired[unwindIdx].configurationRevision==UINT64_MAX?1:desired[unwindIdx].configurationRevision+1;
            desired[unwindIdx]={true,unwindVa,HwKind::Execute,1,false,{},urev,moduleBindFor(unwindVa),false,false,true,false,true};
            armedUnwind=true;
        }
    }

    DebugCommandError error=DebugCommandError::None;
    if(!applyHardwareConfigurationLocked(desired,true,{},error))return false;
    activeExceptionMaskVa_=continueVa;
    if(armedUnwind) {
        savedKiExceptionUnwindSlot_=candidateSavedUnwind;
        hasSavedKiExceptionUnwindSlot_=true;
        activeExceptionUnwindVa_=unwindVa;
    }
    return true;
}
bool Debugger::restoreInternalKiExceptionHardwareBp() {
    std::lock_guard lock(mtx_);
    if(!hasSavedKiExceptionSlot_&&!hasSavedKiExceptionUnwindSlot_)return true;
    HardwareSlots desired=hwSlots_;
    bool found=false;
    if(hasSavedKiExceptionSlot_) {
        for(size_t i=0;i<desired.size();++i) {
            if(desired[i].used&&desired[i].internalSyscallOwner&&
               (desired[i].addr==activeExceptionMaskVa_||
                desired[i].addr==kiUserExceptionDispatcherVa_||
                (ntdllContinueSyscallVa_&&desired[i].addr==ntdllContinueSyscallVa_))) {
                HwSlot restored=savedKiExceptionSlot_;
                if(restored.used) {
                    restored.configurationRevision=
                        desired[i].configurationRevision==UINT64_MAX?1:desired[i].configurationRevision+1;
                }
                desired[i]=restored;
                found=true;
                break;
            }
        }
    }
    if(hasSavedKiExceptionUnwindSlot_) {
        for(size_t i=0;i<desired.size();++i) {
            if(desired[i].used&&desired[i].internalSyscallOwner&&
               (desired[i].addr==activeExceptionUnwindVa_||
                (rtlRestoreContextVa_&&desired[i].addr==rtlRestoreContextVa_))) {
                HwSlot restored=savedKiExceptionUnwindSlot_;
                if(restored.used) {
                    restored.configurationRevision=
                        desired[i].configurationRevision==UINT64_MAX?1:desired[i].configurationRevision+1;
                }
                desired[i]=restored;
                found=true;
                break;
            }
        }
    }
    hasSavedKiExceptionSlot_=false;
    hasSavedKiExceptionUnwindSlot_=false;
    savedKiExceptionSlot_={};
    savedKiExceptionUnwindSlot_={};
    activeExceptionMaskVa_=0;
    activeExceptionUnwindVa_=0;
    if(!found)return true;
    DebugCommandError error=DebugCommandError::None;
    return applyHardwareConfigurationLocked(desired,true,{},error);
}
bool Debugger::clearHardwareForCleanup(const NativeHardwareApi* native) {
    std::lock_guard lock(mtx_);DebugCommandError error;
    if(!reconcileHardwareEventClearLocked())return false;
    if(hardwareMutation_) {
        hardwareMutation_->desired={};hardwareMutation_->required=true;
        for(size_t i=0;i<hardwareMutation_->count;++i) {
            auto& row=hardwareMutation_->rows[i];if(row.exited)continue;
            row.desired.address={};row.desired.control=row.before.control&~debugger_detail::kHardwareControlMask;
            row.pending=true;row.verified=false;
        }
        if(activeHardwareCommand_) {if(!settleHardwareCommandRepairLocked())return false;}
        else if(!reconcileHardwareLocked(error))return false;
    }
    // Every currently event-owned thread must be cleared, including any thread
    // absent from an earlier per-thread inheritance/anti-debug repair owner.
    return applyHardwareConfigurationLocked({},true,{},error,nullptr,native);
}
} // namespace ds
