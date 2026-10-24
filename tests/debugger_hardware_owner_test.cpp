#include "Core/Debugger.h"
#include "Core/DebuggerInternal.h"
#include <cstdio>
#include <cstdlib>
#include <new>
#include <chrono>

static long allocationFailure=-1;
void* operator new(size_t size) {
    if(allocationFailure==0)throw std::bad_alloc{};
    if(allocationFailure>0)--allocationFailure;
    if(void* value=std::malloc(size?size:1))return value;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept {std::free(value);}
void operator delete(void* value,size_t) noexcept {std::free(value);}
static unsigned failures=0;
#define CHECK(...) do {if(!(__VA_ARGS__)){++failures;std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__);}}while(0)

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    struct Thread {HardwareContext actual;bool exited=false;};
    static inline std::array<Thread,3> threads;
    static inline unsigned reads=0,writes=0,duplicates=0,closes=0;
    static inline unsigned failWrite=0,failReadAt=0,failDuplicateAt=0;
    static inline bool refuseWrite=false;
    static inline bool mismatchStatus=false,mismatchControl=false;
    static inline bool failRead=false,failRollback=false,armAllocation=false,processExited=false,normalizeStatus=false;
    static void* duplicate(void* handle) {++duplicates;return duplicates==failDuplicateAt?nullptr:handle;}
    static void close(void*) {++closes;}
    static bool read(void* handle,HardwareContext& value) {++reads;value=static_cast<Thread*>(handle)->actual;return !failRead&&reads!=failReadAt;}
    static bool write(void* handle,const HardwareContext& value) {
        ++writes;if(refuseWrite)return false;
        auto& thread=*static_cast<Thread*>(handle);thread.actual=value;
        if(normalizeStatus)thread.actual.status&=~kHardwareStatusMask;
        if(mismatchStatus)thread.actual.status|=UINT64_C(0x4000);
        if(mismatchControl)thread.actual.control^=1;
        if(armAllocation)allocationFailure=0;
        if(failWrite==writes)return false;
        if(failRollback&&writes>failWrite){thread.actual.address[3]^=1;return false;}
        return true;
    }
    static bool exited(void* handle,uint32_t){return static_cast<Thread*>(handle)->exited;}
    static bool exitedProcess(void*){return processExited;}
    static void run() {
        auto owner=std::make_unique<Debugger>();auto& d=*owner;
        const DebugTargetIdentity target{GetCurrentProcessId(),19};
        const DebugSessionAuthority session{target,23};
        NativeHardwareApi native{&duplicate,&close,&read,&write,&exited,&exitedProcess};
        const HardwareContext original{{0x1110,0x2220,0x3330,0x4440},0x400,0xffff0ff0};
        const auto resetNative=[&]{
            reads=writes=duplicates=closes=failWrite=failReadAt=failDuplicateAt=0;refuseWrite=failRead=failRollback=armAllocation=processExited=normalizeStatus=false;allocationFailure=-1;
            mismatchStatus=mismatchControl=false;
            for(auto& thread:threads)thread={original,false};
        };
        resetNative();
        {
            std::lock_guard lock(d.mtx_);
            d.pid_=target.pid;d.sessionGeneration_=target.sessionGeneration;d.controlEpoch_=session.controlEpoch;
            d.state_=DbgState::Paused;d.activeTid_=d.tid_=31;d.stopGeneration_=29;
            for(size_t i=0;i<threads.size();++i) {
                d.threadHandles_.push_back({static_cast<uint32_t>(31+i),&threads[i],37+i});
                d.threadList_.push_back({static_cast<uint32_t>(31+i),0,false,37+i});
            }
            Registers captured;captured.rip=0;captured.rflags=0x202;d.publishRegisterContextLocked(31,captured);
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=GetCurrentProcess();d.hProcessIdentity_=target;
        }
        const auto request=[&](uint64_t address=0) {
            DebugHardwareBreakpointRequest result;result.session=session;result.heldStop=d.snapshot().heldStopIdentity();
            result.edit=DebugHardwareBreakpointCreate{{RuntimeVA{address},DebugBreakpointProcessAddress{},HwKind::Execute,1}};
            return result;
        };
        const auto consume=[&]{d.serviceHardwareBreakpointCommands(session.controlEpoch,&native);};
        // Distinguish a queued memory command from the retained-native state
        // published by serviceMemoryCommands before AwaitingDecision. This
        // deterministic seam models that boundary without native target I/O;
        // breakpoint_intent_fixture exercises the real provisional reservation.
        DebugMemoryWriteRequest memoryReservation;
        memoryReservation.authority=d.snapshot().pauseIdentity();
        memoryReservation.policy=DebugMemoryWritePolicy::Provisional;
        memoryReservation.spans.push_back({RuntimeVA{0x1000},{0x46},true});
        const auto reservation=d.submit(std::move(memoryReservation));CHECK(reservation);
        const auto queuedMemory=d.observe(reservation.id);
        auto hardwareRefusal=d.submit(request(0x8000));
        CHECK(!hardwareRefusal&&hardwareRefusal.error==DebugCommandError::Busy);
        CHECK(d.observe(reservation.id).phase==DebugCommandPhase::Queued&&d.observe(reservation.id).revision==queuedMemory.revision);
        std::shared_ptr<Debugger::MemoryCommandWork> memoryOwner;
        {
            std::lock_guard lock(d.mtx_);
            CHECK(d.pendingMemoryCommands_.size()==1&&!d.activeMemoryCommand_);
            memoryOwner=d.pendingMemoryCommands_.front();
            d.activeMemoryCommand_=memoryOwner;d.pendingMemoryCommands_.pop_front();
            CHECK(d.commandJournal_.memoryProgress(reservation.id,DebugCommandPhase::Executing,0,DebugCommandEffect::Unchanged));
            CHECK(memoryOwner->decision&&memoryOwner->decision->beginApply()&&memoryOwner->decision->prepared(UINT64_MAX));
            memoryOwner->nativePrepared=true;d.nativeWriteRecoveryPending_=true;
            CHECK(d.commandJournal_.memoryProgress(reservation.id,DebugCommandPhase::AwaitingDecision,1,DebugCommandEffect::MemoryPrepared));
        }
        const auto preparedMemory=d.observe(reservation.id);
        hardwareRefusal=d.submit(request(0x8000));
        CHECK(!hardwareRefusal&&hardwareRefusal.error==DebugCommandError::CleanupOnly);
        CHECK(d.observe(reservation.id).phase==DebugCommandPhase::AwaitingDecision&&d.observe(reservation.id).revision==preparedMemory.revision);
        consume();
        CHECK(!duplicates&&!reads&&!writes&&d.snapshot().hwBreakpoints.empty());
        for(const auto& thread:threads)CHECK(thread.actual==original);
        {
            std::lock_guard lock(d.mtx_);
            CHECK(d.activeMemoryCommand_==memoryOwner&&memoryOwner->nativePrepared&&d.nativeWriteRecoveryPending_);
            CHECK(!d.pendingHardwareCommandCount_&&!d.activeHardwareCommand_&&!d.hardwareMutation_);
            // No native memory operation ran in this seam; settle its untouched
            // report and restore the owner before the ordinary hardware cases.
            memoryOwner->nativePrepared=false;d.nativeWriteRecoveryPending_=false;
            d.finishMemoryCommandLocked(memoryOwner,DebugCommandOutcome::Cancelled);
            CHECK(!d.memoryCommandsBlockLocked());
        }
        CHECK(d.observe(reservation.id).terminal());
        std::printf("Hardware memory exclusion: queued Busy; prepared CleanupOnly; no admission or native effects\n");
        auto first=d.submit(request());CHECK(first);armAllocation=true;consume();allocationFailure=-1;armAllocation=false;
        CHECK(first.id==reservation.id+1); // neither refusal admitted a hidden command
        auto receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded&&receipt.hardwareResult);
        CHECK(receipt.hardwareResult->breakpoint==DebugHardwareBreakpointId{first.id});
        CHECK(receipt.hardwareResult->capturedThreads==3&&receipt.hardwareResult->verifiedThreads==3);
        CHECK(writes==3&&duplicates==4&&closes==4);
        for(const auto& thread:threads)CHECK(thread.actual.address[0]==0&&(thread.actual.control&1)&&thread.actual.status==original.status);
        auto snapshot=d.snapshot();CHECK(snapshot.hwBreakpoints.size()==1&&snapshot.hwBreakpoints[0].id.creationCommand==first.id);
        auto replace=request();replace.edit=DebugHardwareBreakpointReplace{{first.id},1,{RuntimeVA{0x8000},DebugBreakpointProcessAddress{},HwKind::Write,4}};
        auto second=d.submit(replace);CHECK(second);consume();receipt=d.observe(second.id);
        CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded&&receipt.hardwareResult->configurationRevision==2);
        auto stale=d.submit(replace);CHECK(stale);writes=0;consume();CHECK(d.observe(stale.id).error==DebugCommandError::OriginalMismatch&&!writes);
        auto remove=request();remove.edit=DebugHardwareBreakpointRemove{{first.id},2};
        auto removed=d.submit(remove);CHECK(removed);consume();CHECK(d.observe(removed.id).outcome==DebugCommandOutcome::Succeeded&&d.snapshot().hwBreakpoints.empty());
        auto recreated=d.submit(request(0x8000));CHECK(recreated);consume();CHECK(d.observe(recreated.id).outcome==DebugCommandOutcome::Succeeded);
        removed=d.submit(remove);CHECK(removed);writes=0;consume();CHECK(d.observe(removed.id).error==DebugCommandError::OriginalMismatch&&!writes);
        {
            std::lock_guard lock(d.mtx_);d.hwSlots_={};
        }
        // A late write failure restores every attempted original; untouched
        // rows remain known captured originals. Zero-byte/boolean inference is
        // never used to declare hardware rollback.
        resetNative();first=d.submit(request());CHECK(first);failWrite=2;consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Failed&&receipt.effect==DebugCommandEffect::VerifiedRestored);
        CHECK(writes==4&&d.snapshot().hwBreakpoints.empty());
        for(const auto& thread:threads)CHECK(thread.actual==original);
        // Original duplicated thread objects retain repair across a refused
        // rollback. A reused TID cannot become a repair destination.
        resetNative();first=d.submit(request());CHECK(first);failWrite=2;failRollback=true;consume();
        CHECK(d.observe(first.id).phase==DebugCommandPhase::Recovering);
        CHECK(!d.submit(request(0x40)));
        const auto waitStart=std::chrono::steady_clock::now();
        CHECK(d.waitForCommand(session.controlEpoch).command==Debugger::Cmd::ServiceWrites);
        CHECK(std::chrono::steady_clock::now()-waitStart>=std::chrono::milliseconds(50));
        failRollback=false;failWrite=0;writes=0;
        {std::lock_guard lock(d.mtx_);d.threadHandles_[0].incarnation++;}
        consume();CHECK(d.observe(first.id).phase==DebugCommandPhase::Recovering&&writes==1);
        threads[0].exited=true;writes=0;consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.effect==DebugCommandEffect::VerifiedRestored&&!writes);
        CHECK(receipt.hardwareResult->exitedThreads==1&&receipt.hardwareResult->verifiedThreads==2);
        {std::lock_guard lock(d.mtx_);d.threadHandles_[0].incarnation=37;}
        // The consumed thread count is a distinct native storage bound. It is
        // checked before duplication, context reads, or native effects.
        resetNative();
        {
            std::lock_guard lock(d.mtx_);
            for(size_t i=3;i<=kDebugHardwareThreadLimit;++i)d.threadHandles_.push_back({static_cast<uint32_t>(100+i),&threads[0],100+i});
        }
        first=d.submit(request());CHECK(first);consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.error==DebugCommandError::ThreadLimitExceeded&&!duplicates&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);d.threadHandles_.resize(3);}
        resetNative();first=d.submit(request());CHECK(first);
        {std::lock_guard lock(d.mtx_);d.threadHandles_[1].incarnation=0;}
        consume();CHECK(d.observe(first.id).terminal()&&d.observe(first.id).error==DebugCommandError::ThreadUnavailable&&!duplicates&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);d.threadHandles_[1].incarnation=38;}
        // Fixed FIFO capacity, no coalescing, and first-terminal immutability.
        std::array<DebugCommandId,kDebugHardwareCommandQueueLimit> queue{};
        for(size_t i=0;i<queue.size();++i){const auto admitted=d.submit(request(i*16));CHECK(admitted);queue[i]=admitted.id;}
        CHECK(d.submit(request(0x9000)).error==DebugCommandError::Busy);
        for(const auto id:queue){CHECK(d.cancel(id)==DebugCommandCancelResult::Cancelled);CHECK(d.observe(id).effect==DebugCommandEffect::Unchanged);}
        CHECK(d.cancel(queue[0])==DebugCommandCancelResult::AlreadyTerminal);
        // Native context capture failure yields no fabricated DR state or write.
        resetNative();first=d.submit(request());CHECK(first);failRead=true;consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.error==DebugCommandError::ReadFailed&&!writes&&d.snapshot().hwBreakpoints.empty());
        // Allocation refusal at native preparation leaves admission's retained
        // report sufficient for a no-effect terminal result.
        resetNative();first=d.submit(request());CHECK(first);allocationFailure=0;consume();allocationFailure=-1;
        receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.error==DebugCommandError::AllocationFailed&&!writes&&!duplicates);
        // Consumption rechecks exact control/stop and module incarnation. It
        // neither follows a replacement at the same base nor writes DR zeroes.
        resetNative();first=d.submit(request());CHECK(first);
        {std::lock_guard lock(d.mtx_);++d.stopGeneration_;}
        consume();CHECK(d.observe(first.id).error==DebugCommandError::StopChanged&&!writes);
        {
            std::lock_guard lock(d.mtx_);d.stopGeneration_=29;
            DbgModule module;module.base=0x8000;module.size=0x1000;module.loadGeneration=11;d.dbgModules_.push_back(module);
        }
        auto moduleRequest=request(0x8000);
        std::get<DebugHardwareBreakpointCreate>(moduleRequest.edit).specification.binding=DebugBreakpointModule{RuntimeVA{0x8000},0x1000,11};
        first=d.submit(moduleRequest);CHECK(first);
        {std::lock_guard lock(d.mtx_);d.dbgModules_[0].loadGeneration=12;}
        consume();CHECK(d.observe(first.id).error==DebugCommandError::ModuleChanged&&!writes);
        {std::lock_guard lock(d.mtx_);d.dbgModules_.clear();}
        // Required inheritance/unload work retries its desired configuration;
        // a failed native clear never restores an unloaded module's old slot.
        resetNative();Debugger::HardwareSlots slots;
        slots[0]={true,0x8000,HwKind::Write,4,false,{100},1,DebugBreakpointModule{RuntimeVA{0x8000},0x1000,11}};
        DebugCommandError error;
        {
            std::lock_guard lock(d.mtx_);
            CHECK(d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));
            allocationFailure=0;d.retireHardwareModuleLocked({RuntimeVA{0x8000},0x1000,11});allocationFailure=-1;
            CHECK(d.requiredHardware_&&d.hwSlots_[0].mappingRetired);
            failWrite=writes+2;
            CHECK(!d.applyHardwareConfigurationLocked(d.requiredHardware_->desired,true,{},error,nullptr,&native));
            CHECK(d.hardwareReconciliationRequired_&&d.hardwareMutation_);
            failWrite=0;writes=0;CHECK(d.reconcileHardwareLocked(error));
            CHECK(!d.hwSlots_[0].used&&!d.hardwareMutation_&&!d.requiredHardware_);
        }
        for(const auto& thread:threads)CHECK(thread.actual.address[0]==0&&!(thread.actual.control&1));
        // Inheritance preparation cannot silently discard a required clear
        // after a native read refusal, and retries only its captured new thread.
        resetNative();failRead=true;
        {
            std::lock_guard lock(d.mtx_);
            CHECK(!d.applyHardwareConfigurationLocked(slots,true,DebugThreadIdentity{target,32,38},error,nullptr,&native));
            CHECK(error==DebugCommandError::ReadFailed&&d.requiredHardware_&&!writes);
            failRead=false;CHECK(d.reconcileHardwareLocked(error));
        }
        CHECK(writes==1&&threads[1].actual.address[0]==0x8000&&threads[0].actual==original&&threads[2].actual==original);
        {std::lock_guard lock(d.mtx_);d.hwSlots_={};}
        // Required internal work has no analyst receipt. Unheld service must
        // never retry native writes, but exact original-process exit must
        // discharge both prepared debt and an already-started transaction.
        resetNative();failRead=true;
        {std::lock_guard lock(d.mtx_);
          CHECK(!d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));}
        failRead=false;reads=writes=0;
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(d.requiredHardware_&&d.hardwareReconciliationRequired_&&!reads&&!writes);
        processExited=true;
        {std::lock_guard processLock(d.hProcMtx_);++d.hProcessIdentity_.sessionGeneration;}
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(d.requiredHardware_&&!reads&&!writes);
        {std::lock_guard processLock(d.hProcMtx_);d.hProcessIdentity_=target;}
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(!d.requiredHardware_&&!d.hardwareReconciliationRequired_&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);CHECK(d.reconcileHardwareLocked(error));}
        resetNative();failWrite=2;
        {std::lock_guard lock(d.mtx_);
          CHECK(!d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));}
        CHECK(d.hardwareMutation_&&!d.activeHardwareCommand_);
        failWrite=0;reads=writes=0;
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(d.hardwareMutation_&&!reads&&!writes);
        processExited=true;
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(!d.hardwareMutation_&&!d.hardwareReconciliationRequired_&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);CHECK(d.reconcileHardwareLocked(error));}
        // The ordinary held-event service also retries receipt-free required
        // preparation rather than retaining an otherwise repairable barrier.
        resetNative();failRead=true;
        {std::lock_guard lock(d.mtx_);
          CHECK(!d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));}
        failRead=false;reads=writes=0;consume();
        CHECK(!d.requiredHardware_&&!d.hardwareReconciliationRequired_&&writes==3);
        {std::lock_guard lock(d.mtx_);CHECK(d.reconcileHardwareLocked(error));}
        {std::lock_guard lock(d.mtx_);d.hwSlots_={};}
        // Detach supersedes a failed analyst transaction with verified all-slot
        // removal, retaining honest changed-state evidence instead of claiming
        // that this later cleanup restored the original configuration.
        resetNative();first=d.submit(request());CHECK(first);failWrite=2;failRollback=true;consume();
        {std::lock_guard lock(d.mtx_);d.beginTargetCommandTeardownLocked();}
        failWrite=0;failRollback=false;CHECK(d.clearHardwareForCleanup(&native));
        receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Failed&&receipt.effect==DebugCommandEffect::HardwareBreakpointCleared);
        CHECK(receipt.hardwareResult&&!receipt.hardwareResult->present);
        for(const auto& thread:threads)CHECK(thread.actual.address==std::array<uint64_t,4>{}&&!(thread.actual.control&kHardwareControlMask));
        {std::lock_guard lock(d.mtx_);d.cleanupOnly_=false;}
        // A peer can already carry B0 while another thread's #DB is held.
        // The observed Windows boundary clears that status on both removal
        // and attempted rollback; removal must retain the cause rather than
        // trying indefinitely to recreate a status bit through SetContext.
        resetNative();first=d.submit(request());CHECK(first);consume();
        threads[1].actual.status|=1;normalizeStatus=true;
        auto peerRemove=request();peerRemove.edit=DebugHardwareBreakpointRemove{{first.id},1};
        const auto peerRemoval=d.submit(peerRemove);CHECK(peerRemoval);armAllocation=true;consume();allocationFailure=-1;armAllocation=false;
        receipt=d.observe(peerRemoval.id);
        std::printf("[peer-DR6] phase=%u outcome=%u writes=%u supported=%llX\n",
            unsigned(receipt.phase),unsigned(receipt.outcome),writes,threads[1].actual.status&kHardwareStatusMask);
        CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded);
        if(!receipt.terminal()){processExited=true;consume();processExited=false;}
        CHECK(receipt.hardwareResult&&receipt.hardwareResult->retainedCauseThreads==1);
        CHECK(d.snapshot().retainedHardwareCauseThreads==1);
        const auto newSlot=d.submit(request());CHECK(newSlot);consume();
        CHECK(d.observe(newSlot.id).outcome==DebugCommandOutcome::Succeeded);
        DebugHardwareEventEvidence cause;
        {
            std::lock_guard lock(d.mtx_);
            // Reused TID cannot borrow a prior incarnation's pending B0.
            d.consumeHardwareCauseLocked({target,32,999},threads[1].actual,cause);
            CHECK(!cause.retained&&!(cause.effectiveStatus&kHardwareStatusMask));
            allocationFailure=0;
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            allocationFailure=-1;
            CHECK(cause.complete&&cause.retained&&cause.retiredSlots==1&&!cause.userSlots&&!cause.actionSlots);
            CHECK(cause.retained->slots[0].breakpoint==DebugHardwareBreakpointId{first.id});
            CHECK(cause.retained->slots[0].configurationRevision==1&&cause.retained->stopGeneration==29);
            CHECK((cause.retained->rawStatus&1)&&cause.retained->thread==DebugThreadIdentity{target,32,38});
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(!cause.retained&&!(cause.effectiveStatus&kHardwareStatusMask)); // one event only
            d.hwSlots_={};d.retireHardwareCausesLocked();
        }
        // A failing write/rollback retains the same raw evidence alongside the
        // original duplicated repair handles. Recovery never reinstalls DR6.
        resetNative();first=d.submit(request());CHECK(first);consume();
        threads[1].actual.status|=1;normalizeStatus=true;writes=0;failWrite=2;failRollback=true;
        peerRemove.edit=DebugHardwareBreakpointRemove{{first.id},1};
        const auto failedRemoval=d.submit(peerRemove);CHECK(failedRemoval);consume();
        CHECK(d.observe(failedRemoval.id).phase==DebugCommandPhase::Recovering);
        {
            std::lock_guard lock(d.mtx_);
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause,false);
            CHECK(!cause.complete&&cause.retained&&(cause.retained->rawStatus&1));
        }
        failWrite=0;failRollback=false;consume();receipt=d.observe(failedRemoval.id);
        CHECK(receipt.terminal()&&receipt.effect==DebugCommandEffect::VerifiedRestored);
        CHECK(receipt.hardwareResult&&receipt.hardwareResult->retainedCauseThreads==1);
        {
            std::lock_guard lock(d.mtx_);
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(cause.retained&&cause.userSlots==1&&!cause.retiredSlots);
            d.hwSlots_={};d.retireHardwareCausesLocked();
        }
        // Native control/address mismatch still fails; the supported-status
        // transfer is not a looser configuration comparison.
        resetNative();first=d.submit(request());CHECK(first);failWrite=1;failRollback=true;consume();
        CHECK(d.observe(first.id).phase==DebugCommandPhase::Recovering);
        failWrite=0;failRollback=false;consume();CHECK(d.observe(first.id).terminal());
        // Retained ActionCapture provenance cannot be borrowed by a new capture
        // generation, nor by a module replacement at the same address.
        resetNative();
        {
            std::lock_guard lock(d.mtx_);
            DbgModule module;module.base=0x8000;module.size=0x1000;module.loadGeneration=11;d.dbgModules_.push_back(module);
            d.actionCapture_.generation=51;d.actionCapture_.active=true;
            slots={};slots[0]={true,0x8000,HwKind::Write,4,true,{},0,DebugBreakpointModule{RuntimeVA{0x8000},0x1000,11}};
            CHECK(d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));
            threads[1].actual.status|=1;normalizeStatus=true;
            CHECK(d.applyHardwareConfigurationLocked({},true,{},error,nullptr,&native));
            ++d.actionCapture_.generation;
            CHECK(d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(cause.retained&&cause.retained->slots[0].actionGeneration==51&&cause.retiredSlots==1&&!cause.actionSlots);
            // Same action generation alone cannot authorize a new module load.
            threads[1].actual.status|=1;
            CHECK(d.applyHardwareConfigurationLocked({},true,{},error,nullptr,&native));
            d.dbgModules_[0].loadGeneration=12;slots[0].binding=DebugBreakpointModule{RuntimeVA{0x8000},0x1000,12};
            CHECK(d.applyHardwareConfigurationLocked(slots,true,{},error,nullptr,&native));
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(cause.retained&&cause.retiredSlots==1&&!cause.actionSlots);
            CHECK(std::get<DebugBreakpointModule>(cause.retained->slots[0].specification.binding).loadGeneration==11);
            d.actionCapture_.active=false;d.hwSlots_={};d.dbgModules_.clear();d.retireHardwareCausesLocked();
        }
        // Non-slot supported causes remain observations, never a completion for
        // an unrelated new step. A non-#DB next event consumes them as unmatched.
        resetNative();threads[1].actual.status|=UINT64_C(0x4000);normalizeStatus=true;
        {
            std::lock_guard lock(d.mtx_);
            CHECK(d.applyHardwareConfigurationLocked({},true,{},error,nullptr,&native));
            CHECK(d.retireHardwareCauseAtOtherEventLocked({target,32,38}));
            CHECK(d.hardwareEvent_&&d.hardwareEvent_->retained&&d.hardwareEvent_->unmatchedStatus&&!d.hardwareEvent_->complete);
            CHECK(!d.retireHardwareCauseAtOtherEventLocked({target,32,38}));
            threads[1].actual.status|=UINT64_C(0x4000);
            CHECK(d.applyHardwareConfigurationLocked({},true,{},error,nullptr,&native));
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(cause.retained&&cause.unmatched()&&!cause.userSlots&&!cause.actionSlots);
        }
        // Full ledger refuses before mutation; exact exited incarnation frees
        // capacity. Neither a different incarnation nor a stale epoch replays.
        resetNative();
        {
            std::lock_guard lock(d.mtx_);
            d.hardwareCauses_=std::make_shared<Debugger::HardwareCauseLedger>();
            for(size_t i=0;i<kDebugHardwareThreadLimit;++i) {
                auto& entry=d.hardwareCauses_->rows[i];entry.occupied=entry.active=true;
                entry.cause.session=session;entry.cause.thread={target,uint32_t(100+i),100+i};entry.cause.rawStatus=1;
            }
            threads[1].actual.status|=1;
            CHECK(!d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
            CHECK(error==DebugCommandError::ThreadLimitExceeded&&!writes);
            d.retireHardwareCausesLocked(DebugThreadIdentity{target,100,100});
            CHECK(d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
            d.retireHardwareCausesLocked(DebugThreadIdentity{target,32,999});
            CHECK(d.hardwareCauses_);
            ++d.controlEpoch_;
            d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(!cause.retained&&!(cause.effectiveStatus&kHardwareStatusMask));
            d.controlEpoch_=session.controlEpoch;d.retireHardwareCausesLocked();
        }
        // Allocation refusal in cause-ledger preparation cannot clear status or
        // publish a phantom retained cause. Retry remains an explicit command.
        for(long budget=0;budget<2;++budget) {
            resetNative();threads[1].actual.status|=1;
            std::lock_guard lock(d.mtx_);allocationFailure=budget;
            const bool applied=d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native);
            allocationFailure=-1;
            CHECK(!applied&&error==DebugCommandError::AllocationFailed&&!writes&&!d.hardwareCauses_);
            CHECK(threads[1].actual.status&1);
        }
        // A dispatched event whose status clear failed must not become a new
        // pending cause through the next hardware configuration write.
        for(unsigned failure=0;failure<4;++failure) {
            resetNative();first=d.submit(request());CHECK(first);consume();
            threads[1].actual.status|=1;reads=writes=0;
            refuseWrite=failure==0;failReadAt=failure==1?2:0;
            mismatchStatus=failure==2;mismatchControl=failure==3;
            {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
            uint64_t status=0;
            allocationFailure=0; // event repair owns fixed storage before native effects
            CHECK(!d.readDr6Clear(32,status,cause,&native));
            allocationFailure=-1;
            CHECK(!cause.complete&&(status&1)&&cause.userSlots==1);
            CHECK(cause.observed&&cause.observed->rawStatus==status&&cause.observed->thread==DebugThreadIdentity{target,32,38});
            CHECK(cause.observed&&cause.observed->slots[0].breakpoint==DebugHardwareBreakpointId{first.id});
            CHECK(cause.observed&&cause.observed->slots[0].configurationRevision==1&&cause.observed->stopGeneration==29);
            CHECK(d.hardwareEventClear_&&d.hardwareReconciliationRequired_);
            CHECK(d.submit(request(0x8000)).error==DebugCommandError::Busy);
            CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,d.snapshot().pauseIdentity()}).error==DebugCommandError::Busy);
            const auto clearWrites=writes;
            const auto clearReads=reads;
            d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
            CHECK(writes==clearWrites&&reads==clearReads&&d.hardwareEventClear_);
            {
                std::lock_guard lock(d.mtx_);
                CHECK(d.hardwareCommandsBlockLocked());
                CHECK(!d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
                CHECK(error==DebugCommandError::Busy&&writes==clearWrites&&!d.hardwareCauses_);
                CHECK(!d.applyHardwareConfigurationLocked({},true,{},error,nullptr,&native));
                CHECK(error==DebugCommandError::Busy&&writes==clearWrites&&!d.requiredHardware_);
            }
            const auto waitStart=std::chrono::steady_clock::now();
            CHECK(d.waitForCommand(session.controlEpoch).command==Debugger::Cmd::ServiceWrites);
            CHECK(std::chrono::steady_clock::now()-waitStart>=std::chrono::milliseconds(50));
            refuseWrite=mismatchStatus=mismatchControl=false;failReadAt=0;
            {
                std::lock_guard lock(d.mtx_);++d.stopGeneration_; // display pause changes do not retarget this held event
            }
            allocationFailure=0;consume();allocationFailure=-1;
            {
                std::lock_guard lock(d.mtx_);--d.stopGeneration_;
                CHECK(!d.hardwareEventClear_&&!d.hardwareReconciliationRequired_&&!d.hardwareCommandsBlockLocked());
                CHECK(d.hardwareEvent_&&d.hardwareEvent_->complete&&d.hardwareEvent_->nativeStatus==status);
                CHECK(d.hardwareEvent_&&d.hardwareEvent_->observed&&d.hardwareEvent_->observed->stopGeneration==29);
                CHECK(!(threads[1].actual.status&kHardwareStatusMask));
                CHECK(d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
                CHECK(!d.hardwareCauses_); // clear repair cannot become next-event evidence
                d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
                CHECK(!cause.retained&&!(cause.effectiveStatus&kHardwareStatusMask));
                d.hwSlots_={};d.retireHardwareCausesLocked();d.threads_.erase(32);
            }
        }
        // Initial read or handle preparation failure also blocks the event.
        // Its later observation stays unmatched and cannot dispatch a hit.
        for(unsigned failure=0;failure<3;++failure) {
            resetNative();first=d.submit(request());CHECK(first);consume();
            threads[1].actual.status|=1;reads=writes=duplicates=0;
            failReadAt=failure==0?1:0;failDuplicateAt=failure;
            {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
            uint64_t status=99;
            CHECK(!d.readDr6Clear(32,status,cause,&native)&&!status&&!cause.complete&&!writes);
            CHECK(d.hardwareEventClear_&&d.hardwareCommandsBlockLocked());
            const auto previousReads=reads,previousWrites=writes;
            d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
            CHECK(reads==previousReads&&writes==previousWrites&&d.hardwareEventClear_);
            failReadAt=failDuplicateAt=0;consume();
            CHECK(!d.hardwareEventClear_&&d.hardwareEvent_&&d.hardwareEvent_->complete&&d.hardwareEvent_->unmatchedStatus);
            CHECK(!d.hardwareEvent_->userSlots&&!d.hardwareEvent_->actionSlots&&d.hardwareEvent_->observed&&(d.hardwareEvent_->nativeStatus&1));
            {
                std::lock_guard lock(d.mtx_);
                CHECK(d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native)&&!d.hardwareCauses_);
                d.hwSlots_={};d.retireHardwareCausesLocked();d.threads_.erase(32);
            }
        }
        // The exact retained cause is consumed even when this event's clear
        // fails. Repair preserves its old slot, never a later replacement row.
        resetNative();first=d.submit(request());CHECK(first);consume();
        threads[1].actual.status|=1;normalizeStatus=true;
        peerRemove.edit=DebugHardwareBreakpointRemove{{first.id},1};
        const auto pendingRemoval=d.submit(peerRemove);CHECK(pendingRemoval);consume();
        CHECK(d.observe(pendingRemoval.id).terminal()&&d.snapshot().retainedHardwareCauseThreads==1);
        threads[1].actual.status|=UINT64_C(0x4000);refuseWrite=true;
        {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
        uint64_t retainedStatus=0;
        CHECK(!d.readDr6Clear(32,retainedStatus,cause,&native));
        CHECK(cause.retained&&cause.retiredSlots==1&&!cause.userSlots&&(retainedStatus&1));
        CHECK(d.snapshot().retainedHardwareCauseThreads==0);
        refuseWrite=false;consume();
        CHECK(!d.hardwareEventClear_&&d.hardwareEvent_&&d.hardwareEvent_->retained&&d.hardwareEvent_->retiredSlots==1);
        {
            std::lock_guard lock(d.mtx_);d.consumeHardwareCauseLocked({target,32,38},threads[1].actual,cause);
            CHECK(!cause.retained&&!(cause.effectiveStatus&kHardwareStatusMask));
            d.hwSlots_={};d.retireHardwareCausesLocked();d.threads_.erase(32);
        }
        // Original-object repair refuses changed sessions, epochs, event
        // sequences and reused TIDs. A proven old-object exit settles without IO.
        for(unsigned changed=0;changed<4;++changed) {
            resetNative();threads[1].actual.status|=1;refuseWrite=true;
            {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
            uint64_t status=0;CHECK(!d.readDr6Clear(32,status,cause,&native));
            refuseWrite=false;reads=writes=0;
            {
                std::lock_guard lock(d.mtx_);
                if(changed==0)++d.sessionGeneration_;
                if(changed==1)++d.controlEpoch_;
                if(changed==2)++d.exceptionSequence_;
                if(changed==3)++d.threadHandles_[1].incarnation;
            }
            consume();CHECK(d.hardwareEventClear_&&!reads&&!writes);
            if(changed&1)threads[1].exited=true;else processExited=true;
            d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
            CHECK(!d.hardwareEventClear_&&!reads&&!writes&&!d.hardwareReconciliationRequired_);
            {
                std::lock_guard lock(d.mtx_);
                if(changed==0)--d.sessionGeneration_;
                if(changed==1)--d.controlEpoch_;
                if(changed==2)--d.exceptionSequence_;
                if(changed==3)--d.threadHandles_[1].incarnation;
                d.retireHardwareCausesLocked();d.threads_.erase(32);
            }
        }
        // A missing duplicate has no retained process handle; only the exact
        // current process identity may prove its exit on an unheld service pass.
        resetNative();failDuplicateAt=1;
        {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
        uint64_t missingHandleStatus=0;CHECK(!d.readDr6Clear(32,missingHandleStatus,cause,&native));
        processExited=true;
        {std::lock_guard lock(d.hProcMtx_);++d.hProcessIdentity_.sessionGeneration;}
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(d.hardwareEventClear_&&!reads&&!writes);
        {std::lock_guard lock(d.hProcMtx_);d.hProcessIdentity_=target;}
        d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(!d.hardwareEventClear_&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);d.retireHardwareCausesLocked();d.threads_.erase(32);}
        // Detach keeps the exact event debt until clear verification succeeds;
        // it cannot bypass it by disabling hardware slots first.
        resetNative();threads[1].actual.status|=1;refuseWrite=true;
        {std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];}
        uint64_t cleanupStatus=0;CHECK(!d.readDr6Clear(32,cleanupStatus,cause,&native));
        {std::lock_guard lock(d.mtx_);d.beginTargetCommandTeardownLocked();}
        CHECK(!d.clearHardwareForCleanup(&native)&&d.hardwareEventClear_);
        refuseWrite=false;CHECK(d.clearHardwareForCleanup(&native)&&!d.hardwareEventClear_&&!d.hardwareCauses_);
        {std::lock_guard lock(d.mtx_);d.cleanupOnly_=false;d.retireHardwareCausesLocked();d.threads_.erase(32);}
        // Unknown incarnation grants no native thread access and cannot be
        // rebound to a later incarnation. Exact process exit retires its barrier.
        resetNative();
        {
            std::lock_guard lock(d.mtx_);d.threads_[32]=&threads[1];d.threadHandles_[1].incarnation=0;
        }
        uint64_t eventStatus=0;
        CHECK(!d.readDr6Clear(32,eventStatus,cause,&native)&&!reads&&!writes&&d.hardwareEventClear_);
        {
            std::lock_guard lock(d.mtx_);d.threadHandles_[1].incarnation=38;
        }
        consume();CHECK(d.hardwareEventClear_&&!reads&&!writes);
        processExited=true;d.serviceHardwareBreakpointCommands(session.controlEpoch,&native,false);
        CHECK(!d.hardwareEventClear_&&!reads&&!writes);
        {std::lock_guard lock(d.mtx_);d.threads_.erase(32);d.retireHardwareCausesLocked();}
        // Do not coalesce another stopped observation into an earlier event's
        // owner, even if its physical cause bits and address happen to match.
        resetNative();threads[1].actual.status|=1;
        {
            std::lock_guard lock(d.mtx_);
            CHECK(d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
            threads[1].actual=original;threads[1].actual.status|=1;
            ++d.stopGeneration_;writes=0;
            CHECK(!d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
            CHECK(error==DebugCommandError::Busy&&!writes);
            --d.stopGeneration_;
            // An unknown/foreign slot remains explicit evidence, not a new row.
            d.consumeHardwareCauseLocked({target,32,38},{},cause);
            CHECK(cause.retained&&cause.unknownSlots==1&&cause.unmatched()&&!cause.userSlots&&!cause.actionSlots);
            threads[1].actual=original;threads[1].actual.status|=1;
            CHECK(d.applyHardwareConfigurationLocked({},false,{},error,nullptr,&native));
            const auto newer=DebugTargetIdentity{target.pid,target.sessionGeneration+1};
            ++d.sessionGeneration_;
            d.consumeHardwareCauseLocked({newer,32,38},{},cause);
            CHECK(!cause.retained&&!cause.effectiveStatus);
            --d.sessionGeneration_;
            allocationFailure=0;d.retireHardwareCausesLocked(DebugThreadIdentity{target,32,38});allocationFailure=-1;
            d.consumeHardwareCauseLocked({target,32,38},{},cause);
            CHECK(!cause.retained); // exact original-thread exit retires its cause
            d.retireHardwareCausesLocked();
        }
        // Replacing the process/session never writes through old work into its
        // new target. Only exact original object exit may discharge that debt.
        resetNative();first=d.submit(request());CHECK(first);failWrite=2;failRollback=true;consume();
        {std::lock_guard lock(d.mtx_);++d.sessionGeneration_;}
        failRollback=false;failWrite=0;writes=0;consume();CHECK(d.observe(first.id).phase==DebugCommandPhase::Recovering&&!writes);
        processExited=true;consume();CHECK(d.observe(first.id).effect==DebugCommandEffect::TargetExited&&!writes);
        {
            std::lock_guard lock(d.mtx_);CHECK(!d.hardwareCommandsBlockLocked());
            d.threadHandles_.clear();d.threadList_.clear();d.hwSlots_={};d.activeTid_=d.tid_=0;d.state_=DbgState::Detached;
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=nullptr;d.hProcessIdentity_={};
        }
    }
};
}
int main(){ds::debugger_detail::LifecycleTestAccess::run();std::printf("hardware owner: %u failure(s)\n",failures);return failures?1:0;}
