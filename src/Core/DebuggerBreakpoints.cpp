#include "Debugger.h"
#include "DebuggerInternal.h"
#include "NetworkApiCatalog.h"
#include "DbgHelpLock.h"
#include "StepLogic.h"
#include "DebuggerExecutionPolicy.h"
#include "../Disasm/IDisassembler.h"
#include <windows.h>
#include <dbghelp.h>
#include <algorithm>
#include <chrono>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <iterator>
#include <limits>
#include <cassert>

namespace ds {
namespace {
// Diagnostics cannot become a second failure after preparation or native work.
// Keep the typed receipt authoritative when this row never acquired capacity.
void SetPreparedBreakpointError(std::string& destination,std::string_view message) noexcept {
    if (message.size()>destination.capacity()) { destination.clear();return; }
    try { destination.assign(message.data(),message.size()); }
    catch (...) { destination.clear(); }
}
}
DebugCommandError Debugger::validateSoftwareBreakpointAuthorityLocked(
    const DebugSoftwareBreakpointRequest& request) const {
    if (lifecycleCommandPending_ || (state_ != DbgState::Running && state_ != DbgState::Paused))
        return DebugCommandError::LifecycleBusy;
    if (!DebugTargetIdentityMatches(request.session.target,{pid_,sessionGeneration_}))
        return DebugCommandError::SessionChanged;
    if (request.session.controlEpoch != controlEpoch_) return DebugCommandError::ControlEpochChanged;
    if (cleanupOnly_) return DebugCommandError::CleanupOnly;
    if (gmlSnapshot_.stop) return DebugCommandError::ManagedPause;
    if (request.heldStop) {
        if (state_ != DbgState::Paused) return DebugCommandError::NotPaused;
        const auto current = heldStopIdentityLocked();
        if (current.generation != request.heldStop->generation) return DebugCommandError::StopChanged;
        if (!(current.selected == request.heldStop->selected)) return DebugCommandError::ThreadChanged;
    }
    return DebugCommandError::None;
}

DebugAdmission Debugger::admitSoftwareBreakpoint(DebugSoftwareBreakpointRequest request) {
    const auto checked = ValidateDebugSoftwareBreakpointRequest(request);
    if (!checked) return {0,checked.error};
    std::unique_ptr<SoftwareBreakpointWork> work;
    try {
        work = std::make_unique<SoftwareBreakpointWork>();
        work->request = std::move(request); work->payloadBytes = checked.payloadBytes;
        work->report = std::make_shared<DebugSoftwareBreakpointReport>();
        work->report->rowCount = work->request.edits.size();
        for (size_t i=0;i<work->request.edits.size();++i) {
            auto& row=work->report->rows[i];
            const auto error=std::visit([&](const auto& edit) {
                using T=std::decay_t<decltype(edit)>;
                if constexpr (std::is_same_v<T,DebugSoftwareBreakpointCreate>) {
                    row.operation=DebugSoftwareBreakpointOperation::Create;
                    row.address=edit.address; row.addressKnown=true;
                } else {
                    row.breakpoint=edit.breakpoint;
                    row.address=edit.breakpoint.address; row.addressKnown=true;
                    if constexpr (std::is_same_v<T,DebugSoftwareBreakpointRemove>) row.operation=DebugSoftwareBreakpointOperation::Remove;
                    else if constexpr (std::is_same_v<T,DebugSoftwareBreakpointEnabled>) row.operation=DebugSoftwareBreakpointOperation::Enabled;
                    else if constexpr (std::is_same_v<T,DebugSoftwareBreakpointCondition>) row.operation=DebugSoftwareBreakpointOperation::Condition;
                    else row.operation=DebugSoftwareBreakpointOperation::EveryN;
                }
                if constexpr (requires { edit.condition; }) {
                    if (!ValidateBreakpointCondition(edit.condition)) return DebugCommandError::InvalidArgument;
                    work->conditions[i]=CompileCondition(edit.condition);
                    if (!work->conditions[i].valid) return DebugCommandError::InvalidArgument;
                    const size_t compiledBytes=work->conditions[i].lhs.reg.capacity()+work->conditions[i].rhs.reg.capacity();
                    if (compiledBytes>kDebugSoftwareBreakpointMaxRequestBytes-work->payloadBytes)
                        return DebugCommandError::InvalidArgument;
                    work->payloadBytes+=compiledBytes;
                }
                return DebugCommandError::None;
            },work->request.edits[i]);
            if (error!=DebugCommandError::None) return {0,error};
        }
    } catch (...) { return {0,DebugCommandError::AllocationFailed}; }
    DebugAdmission admission;
    {
        std::lock_guard lock(mtx_);
        if (const auto error=validateSoftwareBreakpointAuthorityLocked(work->request);error!=DebugCommandError::None)
            return {0,error};
        // Paused producers retain the actual held-stop generation, including
        // capture-failure stops; it is a stale-stop guard, not register authority.
        if (state_==DbgState::Paused && !work->request.heldStop) return {0,DebugCommandError::InvalidPause};
        if (nativeWriteRecoveryPending_) return {0,DebugCommandError::CleanupOnly};
        const auto execution=commandJournal_.observe(activeExecutionCommand_);
        if (memoryCommandsBlockLocked() || registerCommandsBlockLocked() || threadCommandsBlockLocked() || pendingCommand_.command!=Cmd::None ||
            (execution.phase!=DebugCommandPhase::Expired && !execution.terminal()) ||
            hardwareCommandsBlockLocked() || pendingTraceStart_ || pendingTraceStop_ ||
            pendingAuthorizationStart_ || pendingAuthorizationStop_ || pendingNetworkSync_ || pendingActionSync_ ||
            pendingSoftwareBreakpointCount_==pendingSoftwareBreakpointCommands_.size() ||
            work->request.edits.size()>kDebugSoftwareBreakpointMaxQueuedRows-pendingSoftwareBreakpointRows_ ||
            work->payloadBytes>kDebugSoftwareBreakpointMaxQueuedBytes-pendingSoftwareBreakpointBytes_)
            return {0,DebugCommandError::Busy};
        admission=commandJournal_.admitDescription(checked.description);
        if (!admission) return admission;
        work->id=admission.id;
        for (size_t i=0;i<work->request.edits.size();++i)
            if (const auto* create=std::get_if<DebugSoftwareBreakpointCreate>(&work->request.edits[i]))
                work->report->rows[i].breakpoint={admission.id,static_cast<uint32_t>(i+1),create->address};
        pendingSoftwareBreakpointRows_+=work->request.edits.size();
        pendingSoftwareBreakpointBytes_+=work->payloadBytes;
        pendingSoftwareBreakpointCommands_[pendingSoftwareBreakpointCount_++]=std::move(work);
    }
    // A failed injection does not cancel accepted work: its receipt remains
    // queued, and the next real held event (or explicit cancellation) owns it.
    requestTraceSyncBreak(checked.description.session.target);
    cmdCv_.notify_all();
    return admission;
}

DebugCommandCancelResult Debugger::cancelSoftwareBreakpointCommandLocked(DebugCommandId id,bool retire) {
    for (size_t i=0;i<pendingSoftwareBreakpointCount_;++i) {
        auto& work=pendingSoftwareBreakpointCommands_[i];
        if (work->id!=id) continue;
        commandJournal_.completeSoftwareBreakpoint(id,
            retire?DebugCommandOutcome::Retired:DebugCommandOutcome::Cancelled,
            retire?DebugCommandError::LifecycleBusy:DebugCommandError::None,work->report);
        pendingSoftwareBreakpointRows_-=work->request.edits.size();
        pendingSoftwareBreakpointBytes_-=work->payloadBytes;
        std::move(pendingSoftwareBreakpointCommands_.begin()+i+1,
            pendingSoftwareBreakpointCommands_.begin()+pendingSoftwareBreakpointCount_,pendingSoftwareBreakpointCommands_.begin()+i);
        pendingSoftwareBreakpointCommands_[--pendingSoftwareBreakpointCount_].reset();
        return DebugCommandCancelResult::Cancelled;
    }
    if (!activeSoftwareBreakpointCommand_ || activeSoftwareBreakpointCommand_->id!=id)
        return DebugCommandCancelResult::Unknown;
    activeSoftwareBreakpointCommand_->cancelRequested=true;
    activeSoftwareBreakpointCommand_->retireRequested|=retire;
    cmdCv_.notify_all();
    return DebugCommandCancelResult::Pending; // the owner settles current native repair first
}

void Debugger::retireSoftwareBreakpointCommandsLocked() {
    while (pendingSoftwareBreakpointCount_)
        cancelSoftwareBreakpointCommandLocked(pendingSoftwareBreakpointCommands_[0]->id,true);
    if (activeSoftwareBreakpointCommand_)
        cancelSoftwareBreakpointCommandLocked(activeSoftwareBreakpointCommand_->id,true);
}

bool Debugger::softwareBreakpointBindingCurrentLocked(const DebugBreakpointBinding& binding) const noexcept {
    const auto* module=std::get_if<DebugBreakpointModule>(&binding);
    if(!module)return true;
    bool matched=false;
    for(const auto& current:dbgModules_) if(current.base==module->base.value()) {
        if(matched||current.size!=module->size||current.loadGeneration!=module->loadGeneration)return false;
        matched=true;
    }
    return matched;
}

bool Debugger::disabledSoftwareBreakpointHitCurrentLocked(const DisabledSoftwareBreakpointHit& hit) const noexcept {
    return hit.breakpoint.valid()&&DebugTargetIdentityMatches(hit.thread.target,{pid_,sessionGeneration_})&&
        softwareBreakpointBindingCurrentLocked(hit.binding)&&
        std::any_of(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread) {
            return thread.first==hit.thread.tid&&thread.incarnation==hit.thread.incarnation;
        });
}

void Debugger::retireSoftwareBreakpointModuleLocked(DebugBreakpointModule module,SoftwareBreakpointEventState& event) noexcept {
    const auto matches=[&](const SwBp& bp) {
        const auto* captured=std::get_if<DebugBreakpointModule>(&bp.binding);
        return captured&&*captured==module;
    };
    const auto retire=[&](auto& records) {
        for (auto at=records.begin();at!=records.end();) {
            if (!matches(at->second)) { ++at;continue; }
            const auto address=at->first;
            auto node=records.extract(at++);
            auto& record=node.mapped();
            record.mappingRetired=true;record.ownsByte=record.armed=false;record.error.clear();
            // Capacity for every retained row is reserved before each Create.
            // Node transfer on an unload event cannot allocate or write bytes.
            assert(!failedSoftwareBps_.count(address)); // Create refuses any record; Enable transfers one existing node
            failedSoftwareBps_.insert(std::move(node));
            if (pausedUserBpAddr_&&*pausedUserBpAddr_==address) pausedUserBpAddr_.reset();
            if (event.parked&&!event.parked.internal()&&event.parked.address()==address) {
                event.parked.release();
            }
            (void)event.stepOff.retireUserMapping(address);
            if (event.temporaryRearm.at(address,ReArmOwner::User)) event.temporaryRearm.release();
        }
    };
    retire(bps_);retire(disabledBps_);
    for (auto& [address,record]:failedSoftwareBps_) if (matches(record)) {
        record.mappingRetired=true;record.ownsByte=record.armed=false;record.error.clear();
    }
    std::erase_if(bpAddrs_,[&](uint64_t address) { return bps_.count(address)==0; });
    std::erase_if(event.queuedDisabledHits,[&](const auto& entry) {
        const auto* captured=std::get_if<DebugBreakpointModule>(&entry.second.binding);
        return captured&&*captured==module;
    });
}

void Debugger::serviceSoftwareBreakpointCommands(SoftwareBreakpointEventState& event,
    const NativeMemoryApi* supplied) {
    const NativeMemoryApi defaults;
    const auto& native=supplied?*supplied:defaults;
    // The event owner holds the target. Admission, mutation and publication
    // share this lock; neither a second command nor teardown can steal a row
    // between its last authority check and the no-throw metadata publication.
    std::lock_guard lock(mtx_);
    constexpr size_t rowBudget=64;
    size_t serviced=0;
    const auto readByte=[&](uint64_t address,uint8_t& byte) {
        SIZE_T count=0;
        return native.read((HANDLE)hProcess_,reinterpret_cast<LPCVOID>(address),&byte,1,&count) && count==1;
    };
    const auto mappingError=[&](const DebugBreakpointBinding& binding,RuntimeVA address) {
        if (isWow64_ && address.value()>UINT32_MAX) return DebugCommandError::ValueOutOfRange;
        MEMORY_BASIC_INFORMATION region{};
        if (native.query((HANDLE)hProcess_,reinterpret_cast<LPCVOID>(address.value()),&region,sizeof(region))!=sizeof(region) ||
            region.State!=MEM_COMMIT || (region.Protect&(PAGE_GUARD|PAGE_NOACCESS)))
            return DebugCommandError::DestinationUnavailable;
        const auto protection=region.Protect&0xff;
        if (protection!=PAGE_EXECUTE && protection!=PAGE_EXECUTE_READ &&
            protection!=PAGE_EXECUTE_READWRITE && protection!=PAGE_EXECUTE_WRITECOPY)
            return DebugCommandError::DestinationUnavailable;
        if (const auto* module=std::get_if<DebugBreakpointModule>(&binding)) {
            if (!module->contains(address) || region.Type!=MEM_IMAGE ||
                reinterpret_cast<uintptr_t>(region.AllocationBase)!=module->base.value() ||
                !softwareBreakpointBindingCurrentLocked(binding)) return DebugCommandError::ModuleChanged;
        } else {
            // A known/mapped image never falls back to address-only authority.
            if (region.Type==MEM_IMAGE || std::any_of(dbgModules_.begin(),dbgModules_.end(),[&](const auto& current) {
                return current.size && address.value()>=current.base && address.value()-current.base<current.size;
            })) return DebugCommandError::ModuleChanged;
        }
        return DebugCommandError::None;
    };
    const auto finish=[&](SoftwareBreakpointWork& work,DebugCommandOutcome outcome,DebugCommandError error) {
        commandJournal_.completeSoftwareBreakpoint(work.id,outcome,error,work.report);
        pendingSoftwareBreakpointRows_-=work.request.edits.size();
        pendingSoftwareBreakpointBytes_-=work.payloadBytes;
        activeSoftwareBreakpointCommand_.reset();
    };
    while (serviced<rowBudget || (activeSoftwareBreakpointCommand_ &&
        activeSoftwareBreakpointCommand_->nextRow==activeSoftwareBreakpointCommand_->report->rowCount)) {
        if (!activeSoftwareBreakpointCommand_) {
            if (!pendingSoftwareBreakpointCount_ || activeMemoryCommand_ || registerCommandsBlockLocked()) return;
            activeSoftwareBreakpointCommand_=std::move(pendingSoftwareBreakpointCommands_[0]);
            std::move(pendingSoftwareBreakpointCommands_.begin()+1,
                pendingSoftwareBreakpointCommands_.begin()+pendingSoftwareBreakpointCount_,pendingSoftwareBreakpointCommands_.begin());
            pendingSoftwareBreakpointCommands_[--pendingSoftwareBreakpointCount_].reset();
            commandJournal_.beginSoftwareBreakpoint(activeSoftwareBreakpointCommand_->id);
        }
        auto& work=*activeSoftwareBreakpointCommand_;
        if (work.nextRow<work.report->rowCount &&
            work.report->rows[work.nextRow].effect==DebugSoftwareBreakpointEffect::RecoveryRequired) {
            const auto recovered=rollbackRemoteAnalystBatch({work.id,work.request.session});
            if (recovered.phase!=NativeMemoryBatchPhase::RolledBack && recovered.phase!=NativeMemoryBatchPhase::TargetExited) {
                nativeWriteRecoveryPending_=true;
                return;
            }
            auto& row=work.report->rows[work.nextRow];
            row.effect=recovered.phase==NativeMemoryBatchPhase::TargetExited
                ?DebugSoftwareBreakpointEffect::TargetExited:work.recoveredEffect;
            if (row.error==DebugCommandError::RollbackFailed) row.error=DebugCommandError::MemoryWriteFailed;
            row.nativeFailures|=consumeNativeMutationFailureForCommand(work.id);
            row.physicalByteKnown=readByte(row.address.value(),row.physicalByte);
            nativeWriteRecoveryPending_=false;
            ++work.nextRow; work.report->completedRows=work.nextRow;
        }
        if (work.nextRow==work.report->rowCount) {
            auto error=DebugCommandError::None;
            for (size_t i=0;i<work.nextRow;++i) if (work.report->rows[i].error!=DebugCommandError::None) {
                error=work.report->rows[i].error;break;
            }
            finish(work,work.retireRequested?DebugCommandOutcome::Retired:work.cancelRequested?DebugCommandOutcome::Cancelled:
                error==DebugCommandError::None?DebugCommandOutcome::Succeeded:DebugCommandOutcome::Failed,error);
            continue;
        }
        const auto authority=validateSoftwareBreakpointAuthorityLocked(work.request);
        if (work.cancelRequested || authority!=DebugCommandError::None || !hProcess_) {
            finish(work,work.retireRequested?DebugCommandOutcome::Retired:
                work.cancelRequested?DebugCommandOutcome::Cancelled:DebugCommandOutcome::Failed,
                authority!=DebugCommandError::None?authority:!hProcess_?DebugCommandError::SessionChanged:DebugCommandError::None);
            continue;
        }
        auto& row=work.report->rows[work.nextRow];
        auto& edit=work.request.edits[work.nextRow];
        const auto va=row.address.value();
        auto active=bps_.find(va),disabled=disabledBps_.find(va),failed=failedSoftwareBps_.find(va);
        SwBp* record=active!=bps_.end()?&active->second:disabled!=disabledBps_.end()?&disabled->second:
            failed!=failedSoftwareBps_.end()?&failed->second:nullptr;
        const bool retiredMapping=record&&record->mappingRetired;
        const auto* create=std::get_if<DebugSoftwareBreakpointCreate>(&edit);
        const bool remove=std::holds_alternative<DebugSoftwareBreakpointRemove>(edit);
        const auto* enable=std::get_if<DebugSoftwareBreakpointEnabled>(&edit);
        const bool installing=create?create->enabled:enable&&enable->enabled;
        const bool disabling=enable&&!enable->enabled;
        row.attempted=true;
        row.effect=DebugSoftwareBreakpointEffect::Unchanged;
        auto resultError=DebugCommandError::None;
        const char* errorDetail=nullptr;
        if (create && record) resultError=DebugCommandError::BreakpointConflict;
        else if (!create && (!record || !(record->id==row.breakpoint))) resultError=DebugCommandError::BreakpointConflict;
        else if (record && record->mappingRetired && !remove) resultError=DebugCommandError::ModuleChanged;
        else if (!remove && (create || installing)) resultError=mappingError(create?create->binding:record->binding,row.address);
        else if (record && !record->mappingRetired && active!=bps_.end()) resultError=mappingError(record->binding,row.address);
        if (resultError==DebugCommandError::None && (create||installing) && gameMakerOwnsRangeLocked(va,1))
            resultError=DebugCommandError::BreakpointConflict;
        if (resultError==DebugCommandError::None && create &&
            ((event.parked&&event.parked.address()==va) || (event.stepOff && event.stepOff.address()==va) || event.temporaryRearm.at(va) ||
             std::any_of(event.queuedDisabledHits.begin(),event.queuedDisabledHits.end(),[&](const auto& hit) { return hit.second.address.value()==va; })))
            resultError=DebugCommandError::BreakpointConflict; // never adopt an old row's step-off lease
        if (resultError==DebugCommandError::None && record && !remove && record->configurationRevision==UINT64_MAX)
            resultError=DebugCommandError::Busy;
        // All row-local preparation precedes byte transitions. Nodes can move
        // between the compatible maps without allocation after native success.
        std::optional<std::unordered_map<uint64_t,SwBp>> prepared;
        std::optional<DisabledSoftwareBreakpointHits> preparedPeerHits;
        if (resultError==DebugCommandError::None || (create&&!record)) try {
            prepared.emplace();preparedPeerHits.emplace();
            bps_.reserve(bps_.size()+1);disabledBps_.reserve(disabledBps_.size()+1);
            failedSoftwareBps_.reserve(bps_.size()+disabledBps_.size()+failedSoftwareBps_.size()+1);
            bpAddrs_.reserve(bps_.size()+1);
            lastEvent_.reserve(256);
            if (create) {
                if (bps_.size()+disabledBps_.size()+failedSoftwareBps_.size()>=kDebugSoftwareBreakpointMaxRecords)
                    resultError=DebugCommandError::Busy;
                else {
                    auto& candidate=prepared->try_emplace(va).first->second;
                    candidate.id=row.breakpoint;candidate.binding=create->binding;candidate.configurationRevision=1;
                    candidate.cond=std::move(std::get<DebugSoftwareBreakpointCreate>(edit).condition);
                    candidate.prog=std::move(work.conditions[work.nextRow]);candidate.everyN=create->everyN;
                    candidate.enabledIntent=create->enabled;
                    candidate.mappingRetired=std::holds_alternative<DebugBreakpointModule>(candidate.binding)&&
                        !softwareBreakpointBindingCurrentLocked(candidate.binding);
                    candidate.armed=candidate.ownsByte=false;candidate.error.reserve(256);
                    record=&candidate;
                }
            } else if (record) record->error.reserve(256);
            if ((remove||disabling) && active!=bps_.end()) {
                *preparedPeerHits=event.queuedDisabledHits;
                if (va!=UINT64_MAX) for (const auto& [tid,handle]:threads_)
                    if (handle && ctxReadRip(handle)==va+1) {
                        const auto thread=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& value) { return value.first==tid; });
                        if (thread!=threadHandles_.end())
                            (*preparedPeerHits)[tid]={RuntimeVA{va},record->id,{{pid_,sessionGeneration_},tid,thread->incarnation},record->binding};
                    }
            }
        } catch (...) { resultError=DebugCommandError::AllocationFailed; }
        // reserve() may rehash; reacquire map iterators before using them.
        active=bps_.find(va);disabled=disabledBps_.find(va);failed=failedSoftwareBps_.find(va);
        bool removed=false;
        const auto transition=[&](uint8_t expected,uint8_t replacement) {
            uint8_t current=0;
            if (!readByte(va,current)) { resultError=DebugCommandError::ReadFailed;return false; }
            if (current!=expected) { resultError=DebugCommandError::OriginalMismatch;return false; }
            if (expected==replacement) return true;
            MemoryObservationEditLocked observation(*this);
            const NativeMemoryCommandOwner owner{work.id,work.request.session};
            const NativeMemoryWriteSpan span{RuntimeVA{va},{&replacement,1},{&expected,1},true};
            auto batch=prepareRemoteAnalystBatch(owner,(HANDLE)hProcess_,{&span,1},true,{},native);
            if (batch.phase==NativeMemoryBatchPhase::Prepared) batch=commitRemoteAnalystBatch(owner);
            const auto& result=batch.rows[0];
            row.nativeFailures|=result.failures;
            row.nativeFailures|=consumeNativeMutationFailureForCommand(work.id);
            if (batch.phase==NativeMemoryBatchPhase::Committed&&result.committed) return true;
            resultError=batch.blockedByPriorOwner||result.blockedByRecovery?DebugCommandError::CleanupOnly:
                result.recoveryRequired?DebugCommandError::RollbackFailed:DebugCommandError::MemoryWriteFailed;
            if (result.recoveryRequired) {
                row.effect=DebugSoftwareBreakpointEffect::RecoveryRequired;
                work.recoveredEffect=DebugSoftwareBreakpointEffect::VerifiedRestored;
                nativeWriteRecoveryPending_=true;
            } else if (result.originalKnown && result.observedComplete &&
                result.observed==debugger_detail::AnalystWriteBytes::Original)
                row.effect=DebugSoftwareBreakpointEffect::VerifiedRestored;
            return false;
        };
        if (resultError==DebugCommandError::None) {
            // Full native/shared-owner installation and removal are implemented
            // below this preparation boundary; no prepared record is published
            // merely because a request entered the queue.
            if (const auto* condition=std::get_if<DebugSoftwareBreakpointCondition>(&edit)) {
                record->cond=std::move(std::get<DebugSoftwareBreakpointCondition>(edit).condition);
                record->prog=std::move(work.conditions[work.nextRow]);++record->configurationRevision;
                row.effect=DebugSoftwareBreakpointEffect::Applied;
            } else if (const auto* every=std::get_if<DebugSoftwareBreakpointEveryN>(&edit)) {
                record->everyN=every->everyN;++record->configurationRevision;
                row.effect=DebugSoftwareBreakpointEffect::Applied;
            } else if (installing && active!=bps_.end()) {
                // Re-enabling the exact active record does not reset counters
                // or install a second trap.
            } else if (installing) {
                enum class Owner { None,Trace,Dll,Anti,Network,NetworkReturn,Authorization,AuthorizationReturn };
                Owner owner=Owner::None;
                uint8_t original=0;
                uint64_t traceGeneration=0,authorizationGeneration=0;
                if (const auto at=traceBps_.find(va);at!=traceBps_.end()) {
                    owner=Owner::Trace;original=at->second.orig;traceGeneration=at->second.generation;
                }
                if (const auto at=dllTargetBps_.find(va);owner==Owner::None&&at!=dllTargetBps_.end()) {
                    owner=Owner::Dll;original=at->second.orig;
                }
                if (const auto at=antiTraps_.find(va);owner==Owner::None&&at!=antiTraps_.end()) {
                    owner=Owner::Anti;original=at->second.orig;
                }
                if (const auto at=networkProbeBps_.find(va);owner==Owner::None&&at!=networkProbeBps_.end()) {
                    owner=Owner::Network;original=at->second.orig;
                }
                if (const auto at=networkReturnBps_.find(va);owner==Owner::None&&at!=networkReturnBps_.end()) {
                    owner=Owner::NetworkReturn;original=at->second.orig;
                }
                if (const auto at=authorizationBps_.find(va);owner==Owner::None&&at!=authorizationBps_.end()) {
                    owner=Owner::Authorization;original=at->second.orig;authorizationGeneration=at->second.generation;
                }
                if (const auto at=authorizationReturnBps_.find(va);owner==Owner::None&&at!=authorizationReturnBps_.end()) {
                    owner=Owner::AuthorizationReturn;original=at->second.orig;
                }
                if (event.temporary&&event.temporary.plan().address.value()==va) resultError=DebugCommandError::BreakpointConflict;
                else if (owner==Owner::None&&!readByte(va,original)) resultError=DebugCommandError::ReadFailed;
                else if (original==0xcc) {
                    resultError=DebugCommandError::BreakpointConflict;
                    errorDetail="destination contains a native INT3; no byte ownership acquired";
                }
                else if (create&&create->expectedLogicalByte&&*create->expectedLogicalByte!=original)
                    resultError=DebugCommandError::OriginalMismatch;
                const bool parked=!create&&event.parked.internal()&&event.parked&&event.parked.address()==va&&
                    (owner==Owner::Network||owner==Owner::NetworkReturn||owner==Owner::Authorization||owner==Owner::AuthorizationReturn);
                const bool exposed=!create&&owner==Owner::None&&
                    ((event.parked&&!event.parked.internal()&&event.parked.address()==va)||
                     event.stepOff.at(va,ReArmOwner::User)||
                     (event.temporaryRearm.at(va,ReArmOwner::User)));
                if (resultError==DebugCommandError::None) {
                    record->orig=original;record->originalKnown=true;
                    if (owner==Owner::None&&!exposed) (void)transition(original,0xcc);
                    else {
                        uint8_t current=0;
                        if (!readByte(va,current)) resultError=DebugCommandError::ReadFailed;
                        else if (current!=((parked||exposed)?original:0xcc)) resultError=DebugCommandError::OriginalMismatch;
                    }
                }
                if (resultError==DebugCommandError::None) {
                    auto node=create?prepared->extract(va):disabled!=disabledBps_.end()?disabledBps_.extract(va):failedSoftwareBps_.extract(va);
                    auto& accepted=node.mapped();
                    accepted.enabledIntent=true;
                    accepted.ownsByte=owner!=Owner::Anti;accepted.armed=!parked&&!exposed;accepted.error.clear();
                    if (!create) ++accepted.configurationRevision;
                    record=&bps_.insert(std::move(node)).position->second;
                    active=bps_.find(va);disabled=disabledBps_.end();failed=failedSoftwareBps_.end();
                    const auto position=std::lower_bound(bpAddrs_.begin(),bpAddrs_.end(),va);
                    if (position==bpAddrs_.end()||*position!=va) bpAddrs_.insert(position,va);
                    if (parked) { (void)event.parked.transferOwner(ReArmOwner::User);pausedUserBpAddr_=va; }
                    if (exposed&&event.parked&&event.parked.address()==va) pausedUserBpAddr_=va;
                    if (owner==Owner::Trace) {
                        traceBps_.erase(va);
                        const auto at=std::lower_bound(traceBpAddrs_.begin(),traceBpAddrs_.end(),va);
                        if (at!=traceBpAddrs_.end()&&*at==va) traceBpAddrs_.erase(at);
                        traceCoverage_.markSkipped(traceGeneration,va);
                    } else if (owner==Owner::Dll) dllTargetBps_.find(va)->second.ownsByte=false;
                    else if (owner==Owner::Network) networkProbeBps_.find(va)->second.ownsByte=false;
                    else if (owner==Owner::NetworkReturn) networkReturnBps_.find(va)->second.ownsByte=false;
                    else if (owner==Owner::Authorization) {
                        authorizationBps_.find(va)->second.ownsByte=false;
                        if (const auto at=authorizationReturnBps_.find(va);at!=authorizationReturnBps_.end()) at->second.sharedWithUserBreakpoint=true;
                        authorizationWatch_.markArmed(authorizationGeneration,va,true);
                    } else if (owner==Owner::AuthorizationReturn) {
                        auto& shared=authorizationReturnBps_.find(va)->second;
                        shared.ownsByte=false;shared.sharedWithUserBreakpoint=true;
                    }
                    row.effect=DebugSoftwareBreakpointEffect::Applied;
                }
            } else if (create) {
                // Disabled creation preserves the complete intent without
                // owning/masking a physical byte.
                record=&disabledBps_.insert(prepared->extract(va)).position->second;
                disabled=disabledBps_.find(va);
                row.effect=DebugSoftwareBreakpointEffect::Applied;
            } else if (active==bps_.end()) {
                if (remove) {
                    disabledBps_.erase(va);failedSoftwareBps_.erase(va);record=nullptr;removed=true;
                    row.effect=DebugSoftwareBreakpointEffect::Applied;
                } else if (disabling&&failed!=failedSoftwareBps_.end()) {
                    auto node=failedSoftwareBps_.extract(va);node.mapped().error.clear();++node.mapped().configurationRevision;
                    node.mapped().enabledIntent=false;
                    record=&disabledBps_.insert(std::move(node)).position->second;
                    disabled=disabledBps_.find(va);failed=failedSoftwareBps_.end();
                    row.effect=DebugSoftwareBreakpointEffect::Applied;
                }
            } else {
                const auto dll=dllTargetBps_.find(va);
                const auto network=networkProbeBps_.find(va);
                const auto networkReturn=networkReturnBps_.find(va);
                const auto authorization=authorizationBps_.find(va);
                const auto authorizationReturn=authorizationReturnBps_.find(va);
                const bool toDll=dll!=dllTargetBps_.end()&&!dll->second.ownsByte;
                const bool toNetwork=network!=networkProbeBps_.end()&&!network->second.ownsByte;
                const bool toNetworkReturn=networkReturn!=networkReturnBps_.end()&&!networkReturn->second.ownsByte;
                const bool toAuthorization=authorization!=authorizationBps_.end()&&!authorization->second.ownsByte;
                const bool toAuthorizationReturn=!toAuthorization&&authorizationReturn!=authorizationReturnBps_.end()&&!authorizationReturn->second.ownsByte;
                const bool anti=antiTraps_.count(va)!=0;
                const bool transfer=toDll||toNetwork||toNetworkReturn||toAuthorization||toAuthorizationReturn;
                const bool persistent=toNetwork||toNetworkReturn||toAuthorization||toAuthorizationReturn;
                const bool parked=pausedUserBpAddr_&&*pausedUserBpAddr_==va;
                const bool rearming=event.stepOff.at(va,ReArmOwner::User)||
                    (event.temporaryRearm.at(va,ReArmOwner::User));
                uint8_t ownedPhysical=0;
                const bool provedUserTrap=record->ownsByte&&(parked||rearming||
                    (record->armed&&readByte(va,ownedPhysical)&&ownedPhysical==0xcc));
                if (parked&&toDll&&!persistent) (void)transition(record->orig,0xcc);
                else if (record->ownsByte&&!transfer&&!anti&&!parked) {
                    uint8_t current=0;
                    if (!readByte(va,current)) { if (record->armed) resultError=DebugCommandError::ReadFailed; }
                    else if (current==0xcc) (void)transition(0xcc,record->orig);
                    // A non-INT3 superseded our byte. Never overwrite it merely
                    // because an old record still exists at the address.
                }
                if (resultError==DebugCommandError::None) {
                    const uint8_t original=record->orig;
                    if (toDll) { dll->second.orig=original;dll->second.ownsByte=true; }
                    if (toNetwork) { network->second.orig=original;network->second.ownsByte=true;network->second.armed=!parked&&!rearming; }
                    if (toNetworkReturn) { networkReturn->second.orig=original;networkReturn->second.ownsByte=true;networkReturn->second.armed=!parked&&!rearming; }
                    if (toAuthorization) {
                        authorization->second.orig=original;authorization->second.ownsByte=true;authorization->second.armed=!parked&&!rearming;
                        if (authorizationReturn!=authorizationReturnBps_.end()) authorizationReturn->second.sharedWithUserBreakpoint=false;
                        authorizationWatch_.markArmed(authorization->second.generation,va,false);
                    }
                    if (toAuthorizationReturn) {
                        authorizationReturn->second.orig=original;authorizationReturn->second.ownsByte=true;
                        authorizationReturn->second.armed=!parked&&!rearming;authorizationReturn->second.sharedWithUserBreakpoint=false;
                    }
                    auto node=bps_.extract(va);
                    if (disabling) {
                        auto& inactive=node.mapped();inactive.ownsByte=inactive.armed=false;inactive.error.clear();++inactive.configurationRevision;
                        inactive.enabledIntent=false;
                        record=&disabledBps_.insert(std::move(node)).position->second;
                        disabled=disabledBps_.find(va);
                    } else { record=nullptr;removed=true; }
                    active=bps_.end();
                    const auto at=std::lower_bound(bpAddrs_.begin(),bpAddrs_.end(),va);
                    if (at!=bpAddrs_.end()&&*at==va) bpAddrs_.erase(at);
                    if (!transfer&&!anti&&provedUserTrap) event.queuedDisabledHits.swap(*preparedPeerHits);
                    if (parked) pausedUserBpAddr_.reset();
                    const auto nextOwner=toNetwork?ReArmOwner::NetworkProbe:toNetworkReturn?ReArmOwner::NetworkReturn:
                        toAuthorization?ReArmOwner::Authorization:ReArmOwner::AuthorizationReturn;
                    if (rearming&&persistent) {
                        (void)event.stepOff.transferOwner(va,ReArmOwner::User,nextOwner);
                        if (event.temporaryRearm.at(va,ReArmOwner::User)) event.temporaryRearm.transferOwner(nextOwner);
                    }
                    if (parked&&persistent) { (void)event.parked.transferOwner(nextOwner); }
                    else if (parked&&!(disabling&&!transfer&&!anti)) { event.parked.release(); }
                    row.effect=DebugSoftwareBreakpointEffect::Applied;
                }
            }
        }
        row.error=resultError;
        if (create&&prepared&&!prepared->empty()&&resultError!=DebugCommandError::AllocationFailed) {
            // Failed native installation remains an exact, editable diagnostic
            // record. It cannot mask reads or own the unsettled physical byte;
            // the original-process repair ledger and receipt retain that debt.
            auto node=prepared->extract(va);
            SetPreparedBreakpointError(node.mapped().error,errorDetail?errorDetail:
                resultError==DebugCommandError::DestinationUnavailable?"destination is unreadable or not executable":DebugCommandErrorText(resultError));
            record=&failedSoftwareBps_.insert(std::move(node)).position->second;
            failed=failedSoftwareBps_.find(va);
        } else if (record&&resultError!=DebugCommandError::None&&record->id==row.breakpoint)
            SetPreparedBreakpointError(record->error,errorDetail?errorDetail:DebugCommandErrorText(resultError));
        if (removed) row.physical=DebugSoftwareBreakpointPhysical::Removed;
        if (record && record->id==row.breakpoint) {
            row.present=!record->mappingRetired;row.breakpoint=record->id;row.enabled=record->enabledIntent;
            row.configurationRevision=record->configurationRevision;row.original=record->orig;row.originalKnown=record->originalKnown;
            row.physical=disabled!=disabledBps_.end()?DebugSoftwareBreakpointPhysical::Disabled:
                active!=bps_.end()?!record->ownsByte?DebugSoftwareBreakpointPhysical::Shared:
                    record->armed?DebugSoftwareBreakpointPhysical::Armed:DebugSoftwareBreakpointPhysical::Parked:
                DebugSoftwareBreakpointPhysical::Unknown;
            if (record->mappingRetired) {
                row.physical=DebugSoftwareBreakpointPhysical::MappingRetired;row.enabled=false;
                row.effect=DebugSoftwareBreakpointEffect::MappingRetired;
            }
        }
        row.physicalByteKnown=!retiredMapping&&resultError!=DebugCommandError::ModuleChanged&&readByte(va,row.physicalByte);
        if (row.effect==DebugSoftwareBreakpointEffect::RecoveryRequired) {
            commandJournal_.softwareBreakpointRecovering(work.id,row.error);
            return;
        }
        ++work.nextRow;work.report->completedRows=work.nextRow;++serviced;
    }
}

bool Debugger::hasBreakpoint(DebugTargetIdentity expected, RuntimeVA address) {
    std::lock_guard<std::mutex> lk(mtx_);
    return expected.valid() && DebugTargetIdentityMatches(expected, {pid_, sessionGeneration_}) &&
        (state_ == DbgState::Running || state_ == DbgState::Paused) &&
        (bps_.count(address.value()) != 0 || disabledBps_.count(address.value()) != 0);
}






bool Debugger::armBreakpoint(uint64_t va) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (gameMakerOwnsRangeLocked(va,1)) return false;
    auto it = bps_.find(va);
    if (it == bps_.end() || it->second.mappingRetired ||
        !softwareBreakpointBindingCurrentLocked(it->second.binding)) return false;
    auto& breakpoint=it->second;
    if (!breakpoint.ownsByte) {
        breakpoint.armed = true;
        breakpoint.error.clear();
        return true;
    }
    MemoryObservationEditLocked observation(*this);
    const bool ok = breakpoint.orig != 0xCC &&
        replaceByteIfEqual((HANDLE)hProcess_, va, breakpoint.orig, 0xCC);
    breakpoint.armed = ok;
    SetPreparedBreakpointError(breakpoint.error,ok?"":"could not re-arm owned breakpoint byte");
    return ok;
}
bool Debugger::disarmBreakpoint(uint64_t va) {
    std::lock_guard<std::mutex> lk(mtx_);
    auto it = bps_.find(va);
    if (it == bps_.end() || it->second.mappingRetired ||
        !softwareBreakpointBindingCurrentLocked(it->second.binding)) return false;
    auto& breakpoint=it->second;
    if (!breakpoint.ownsByte) return true; // the shared anti-debug hook mediates the byte
    MemoryObservationEditLocked observation(*this);
    uint8_t current = 0;
    const bool ok = readByteRPM((HANDLE)hProcess_, va, current) &&
        (current == breakpoint.orig || replaceByteIfEqual((HANDLE)hProcess_, va, 0xCC, breakpoint.orig));
    breakpoint.armed = false;
    SetPreparedBreakpointError(breakpoint.error,ok?"":"could not restore owned breakpoint byte");
    return ok;
}

bool Debugger::disarmAuthorizationBreakpoint(uint64_t va) {
    AuthorizationBp site;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = authorizationBps_.find(va);
        if (it == authorizationBps_.end()) return false;
        site = it->second;
        it->second.armed = false;
        if (auto completion = authorizationReturnBps_.find(va);
            completion != authorizationReturnBps_.end())
            completion->second.armed = false;
    }
    return !site.ownsByte ||
           replaceByteIfEqual((HANDLE)hProcess_, va, 0xCC, site.orig);
}

bool Debugger::rearmAuthorizationBreakpoint(uint64_t va) {
    AuthorizationBp site;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = authorizationBps_.find(va);
        if (it == authorizationBps_.end()) return false;
        site = it->second;
    }
    const bool ok = !site.ownsByte ||
                    replaceByteIfEqual((HANDLE)hProcess_, va, site.orig, 0xCC);
    if (ok) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (auto it = authorizationBps_.find(va); it != authorizationBps_.end())
            it->second.armed = true;
        if (auto it = authorizationReturnBps_.find(va);
            it != authorizationReturnBps_.end())
            it->second.armed = true;
    }
    return ok;
}

bool Debugger::disarmAuthorizationReturn(uint64_t va) {
    AuthorizationReturnBp site;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = authorizationReturnBps_.find(va);
        if (it == authorizationReturnBps_.end()) return false;
        site = it->second;
        it->second.armed = false;
    }
    return !site.ownsByte ||
           replaceByteIfEqual((HANDLE)hProcess_, va, 0xCC, site.orig);
}

bool Debugger::rearmAuthorizationReturn(uint64_t va) {
    AuthorizationReturnBp site;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = authorizationReturnBps_.find(va);
        if (it == authorizationReturnBps_.end()) return false;
        site = it->second;
    }
    const bool ok = !site.ownsByte ||
                    replaceByteIfEqual((HANDLE)hProcess_, va, site.orig, 0xCC);
    if (ok) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (auto it = authorizationReturnBps_.find(va);
            it != authorizationReturnBps_.end())
            it->second.armed = true;
    }
    return ok;
}

// Rebuild the UI-visible thread list (debug thread; debuggee is stopped here).
bool Debugger::evalConditionFor(uint64_t addr, uint32_t tid) {
    // Use the condition compiled once when the breakpoint was set/changed, instead
    // of re-parsing the string on every hit. An empty (unconditional) program is
    // {valid,empty} -> always true.
    CondProgram prog;
    DebugSoftwareBreakpointId identity;
    { std::lock_guard<std::mutex> lk(mtx_);
      auto it = bps_.find(addr);
      if (it==bps_.end() || it->second.mappingRetired || !softwareBreakpointBindingCurrentLocked(it->second.binding)) return false;
      prog=it->second.prog;identity=it->second.id; }
    const auto diagnostic=[&](std::string_view message) {
        std::lock_guard lock(mtx_);
        if(const auto at=bps_.find(addr);at!=bps_.end()&&at->second.id==identity)
            SetPreparedBreakpointError(at->second.error,message);
    };
    // Invalid programs are never supposed to enter bps_ (the public command
    // boundary rejects them). Fail closed here as defense in depth: malformed
    // legacy/corrupt state must not become an unconditional breakpoint.
    if (!prog.valid) { diagnostic("condition could not be evaluated: invalid program");return false; }
    if (prog.empty) return true;

    auto th = threads_.find(tid);
    if (th == threads_.end()) { diagnostic("condition could not be evaluated: thread context unavailable");return true; }
    Registers rg;
    if (!ctxReadFull(th->second, rg)) {
        diagnostic("condition could not be evaluated: thread context unavailable");return true;
    } // Preserve the visible stop on unavailable context, without claiming a match.

    CondContext cc;
    cc.reg = [&rg](const std::string& n, uint64_t& out) -> bool {
        // Accept both 64-bit and 32-bit register names (eax/eip/esp/... alias rax/rip/rsp).
        if      (n == "rax" || n == "eax") out = rg.rax; else if (n == "rbx" || n == "ebx") out = rg.rbx;
        else if (n == "rcx" || n == "ecx") out = rg.rcx; else if (n == "rdx" || n == "edx") out = rg.rdx;
        else if (n == "rsi" || n == "esi") out = rg.rsi; else if (n == "rdi" || n == "edi") out = rg.rdi;
        else if (n == "rbp" || n == "ebp") out = rg.rbp; else if (n == "rsp" || n == "esp") out = rg.rsp;
        else if (n == "rip" || n == "eip") out = rg.rip;
        else if (n == "rflags" || n == "eflags") out = rg.rflags;
        else if (n == "r8")  out = rg.r8;  else if (n == "r9")  out = rg.r9;
        else if (n == "r10") out = rg.r10; else if (n == "r11") out = rg.r11;
        else if (n == "r12") out = rg.r12; else if (n == "r13") out = rg.r13;
        else if (n == "r14") out = rg.r14; else if (n == "r15") out = rg.r15;
        else return false;
        return true;
    };
    // Read pointer-width: a 32-bit (WOW64) target's [addr] must not pull 4 adjacent bytes into the high dword.
    bool memoryKnown=true;
    cc.mem = [this,&memoryKnown](uint64_t a) -> uint64_t {
        uint64_t value=0;
        const size_t width=isWow64_.load()?4:8;
        memoryKnown=readMemory(a,&value,width)==width&&memoryKnown;
        return value;
    };
    const bool matched=EvalCompiled(prog,cc,/*onError*/false);
    diagnostic(memoryKnown?"":"condition could not be evaluated: memory read incomplete");
    return memoryKnown&&matched; // partial/unknown bytes never become a zero value
}


} // namespace ds
