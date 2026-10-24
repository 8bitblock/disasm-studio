// Controlled native boundary: this fixture writes only its own allocated,
// non-executing page. No external process is attached or modified.
#include "Core/Debugger.h"
#include "Core/DebuggerInternal.h"
#include "Core/DebuggerStepSuspension.h"
#include <cstdio>
#include <cstdlib>
#include <new>

static int failures=0;
#define CHECK(...) do { if(!(__VA_ARGS__)) { ++failures;std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__); } } while(0)
thread_local ptrdiff_t allocationFailure=-1;
thread_local bool stickyAllocationFailure=false;
void* operator new(size_t size) {
    if (allocationFailure==0) { if(!stickyAllocationFailure)allocationFailure=-1;throw std::bad_alloc{}; }
    if (allocationFailure>0) --allocationFailure;
    if (auto* p=std::malloc(size?size:1)) return p;
    throw std::bad_alloc{};
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p,size_t) noexcept { std::free(p); }

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static inline thread_local unsigned writes=0;
    static inline thread_local bool failWrite=false,failRollback=false,armPostWriteAllocation=false,imageRegion=false;
    static BOOL WINAPI write(HANDLE process,LPVOID address,LPCVOID bytes,SIZE_T size,SIZE_T* count) {
        ++writes;
        if (failWrite&&writes>1&&failRollback) { *count=0;SetLastError(ERROR_ACCESS_DENIED);return FALSE; }
        const auto result=WriteProcessMemory(process,address,bytes,size,count);
        if (armPostWriteAllocation) allocationFailure=0;
        if (failWrite&&writes==1) { SetLastError(ERROR_PARTIAL_COPY);return FALSE; }
        return result;
    }
    static SIZE_T WINAPI query(HANDLE process,LPCVOID address,PMEMORY_BASIC_INFORMATION region,SIZE_T size) {
        const auto result=VirtualQueryEx(process,address,region,size);
        if (result&&imageRegion) region->Type=MEM_IMAGE;
        return result;
    }
    static void queuedStepPeer(Debugger& debugger,uint8_t* page,DWORD peerTid,HANDLE handle,const CONTEXT& original) {
        const DebugTargetIdentity target{debugger.pid_,debugger.sessionGeneration_};
        const DebugThreadIdentity owner{target,GetCurrentThreadId(),29},peer{target,peerTid,30};
        const uint64_t source=reinterpret_cast<uintptr_t>(page+800),destination=source+16;
        Debugger::NetworkProbeBp sourceSite;sourceSite.orig=0x90;sourceSite.armed=false;
        Debugger::NetworkProbeBp peerSite;peerSite.orig=0x90;peerSite.armed=true;
        debugger.networkProbeBps_.emplace(source,sourceSite);
        debugger.networkProbeBps_.emplace(destination,peerSite);
        page[800]=0x90;page[816]=0xCC;
        StepSuspensionIo io;
        io.duplicate=[](void* original)->void* { HANDLE copy=nullptr;return DuplicateHandle(GetCurrentProcess(),original,GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS)?copy:nullptr; };
        io.close=[](void* original){CloseHandle(original);};
        io.suspend=&suspendThreadExact;
        io.resume=[](void* original){return ResumeThread(original)!=DWORD(-1);};
        io.exited=&exactThreadHasExited;
        StepSuspensionOwner suspensions(io);BreakpointStepOff pending;
        CHECK(pending.begin({owner,source,BreakpointRearmOwner::NetworkProbe}));
        CHECK(suspensions.begin(owner));
        auto context=original;context.Rip=destination+1;
        CHECK(SetThreadContext(handle,&context));
        const auto replay=[&](uint64_t address=0,bool first=true) {
            return debugger.deferSuspendedBreakpointPeer(peerTid,address?address:destination,first,pending,suspensions);
        };
        CHECK(!replay()); // a merely suspended peer is not a debugger-owned count
        const auto acquired=suspensions.acquire(peer,handle);
        CHECK(acquired.state==ThreadSuspendState::Acquired && acquired.previousCount==1);
        CHECK(!replay(destination,false));
        CHECK(!replay(UINT64_MAX));
        CHECK(!debugger.deferSuspendedBreakpointPeer(owner.tid,destination,true,pending,suspensions));
        ++debugger.threadHandles_.back().incarnation;CHECK(!replay());--debugger.threadHandles_.back().incarnation;
        ++debugger.threadHandles_.front().incarnation;CHECK(!replay());--debugger.threadHandles_.front().incarnation;
        CHECK(!replay(destination+8)); // unknown trap is not consumed
        const auto deferred=replay();
        Registers observed{};CHECK(debugger.ctxReadFull(handle,observed));
        CHECK(deferred && *deferred && observed.rip==destination);
        CHECK(page[800]==0x90 && page[816]==0xCC && pending.matchesThread(owner) &&
            pending.address()==source && !pending.recoveryRequired() && suspensions.count(peer)==1);
        CHECK(debugger.networkPendingReturns_.total()==0); // replay did not capture a second entry

        const uint64_t userAddress=source+32;page[832]=0xCC;
        Debugger::SwBp user;user.orig=0x90;user.originalKnown=true;user.mappingRetired=true;
        debugger.bps_.emplace(userAddress,user);
        context.Rip=userAddress+1;CHECK(SetThreadContext(handle,&context));
        CHECK(!replay(userAddress));
        debugger.bps_.at(userAddress).mappingRetired=false;
        debugger.bps_.at(userAddress).binding=DebugBreakpointModule{RuntimeVA{reinterpret_cast<uintptr_t>(page)},4096,73};
        CHECK(!replay(userAddress)); // no matching LOAD incarnation
        DbgModule module;module.base=reinterpret_cast<uintptr_t>(page);module.size=4096;module.loadGeneration=74;
        debugger.dbgModules_.push_back(module);CHECK(!replay(userAddress));
        debugger.dbgModules_.back().loadGeneration=73;
        const auto userReplay=replay(userAddress);CHECK(userReplay && *userReplay);
        CHECK(debugger.ctxReadFull(handle,observed) && observed.rip==userAddress);
        CHECK(debugger.bps_.at(userAddress).hits==0 && debugger.bps_.at(userAddress).stops==0);
        debugger.bps_.erase(userAddress);debugger.dbgModules_.clear();page[832]=0x90;

        // Exact source-site peers can also be queued before its byte is exposed.
        context.Rip=source+1;CHECK(SetThreadContext(handle,&context));
        const auto sourceReplay=replay(source);CHECK(debugger.ctxReadFull(handle,observed));
        CHECK(sourceReplay && *sourceReplay && observed.rip==source && page[800]==0x90 && suspensions.count(peer)==1);

        // Mismatching byte/context evidence is a held failure, never a guessed rewind.
        context.Rip=destination+1;CHECK(SetThreadContext(handle,&context));page[816]=0x91;
        const auto wrongByte=replay();CHECK(wrongByte && !*wrongByte);
        CHECK(debugger.ctxReadFull(handle,observed) && observed.rip==destination+1 && pending && suspensions.count(peer)==1);
        page[816]=0xCC;context.Rip=destination+2;CHECK(SetThreadContext(handle,&context));
        const auto wrongRip=replay();CHECK(wrongRip && !*wrongRip);
        CHECK(debugger.ctxReadFull(handle,observed) && observed.rip==destination+2);
        CHECK(pending.rearmAttempted(false));CHECK(!replay()); // repair cannot become a fresh step
        debugger.executionFailure_.clear();
        CHECK(pending.rearmAttempted(true));CHECK(!replay());
        CHECK(SetThreadContext(handle,&original));CHECK(suspensions.releaseAll());
        CHECK(SuspendThread(handle)==1);CHECK(ResumeThread(handle)==2);
        debugger.networkProbeBps_.erase(source);debugger.networkProbeBps_.erase(destination);
        page[800]=page[816]=0x90;
        std::puts("queued step peer: exact native rewind, original owner/count preservation, source-site replay and refusal checks passed");
    }
    static void dllUnloadOwnership(Debugger& debugger, uint8_t* page) {
        const auto base = RuntimeVA{reinterpret_cast<uintptr_t>(page)};
        const DebugTargetIdentity target{debugger.pid_, debugger.sessionGeneration_};
        const Debugger::DllTargetOwner old{target, {base, 4096, 71}};
        auto replacement = old; ++replacement.module.loadGeneration;
        auto other = old; other.module.base = RuntimeVA{base.value() + 8192};
        const auto publish = [&](const Debugger::DllTargetOwner& owner) {
            debugger.dllTargetMatched_ = true;
            debugger.dllTargetBase_ = owner.module.base.value();
            debugger.dllTargetSize_ = owner.module.size;
            debugger.dllTargetLoadGeneration_ = owner.module.loadGeneration;
        };
        const auto add = [&](size_t offset, const Debugger::DllTargetOwner& owner) {
            Debugger::DllTargetBp row; row.owner = owner; row.orig = 0x90; row.ownsByte = true;
            row.labels.push_back("owned DLL target");
            debugger.dllTargetBps_.emplace(base.value() + offset, std::move(row));
            debugger.dllTargetBpAddrs_.push_back(base.value() + offset);
            page[offset] = 0xcc;
        };
        publish(old);
        add(500, old); add(501, replacement); add(502, other);
        std::optional<Debugger::DllTargetOwner> borrowed = old;
        debugger.runtimeTempBpAddr_ = base.value() + 500;
        debugger.runtimeTempBpOriginal_ = 0x90;
        debugger.runtimeTempBpDllOwner_ = borrowed;
        ++debugger.runtimeTempBpRevision_;
        uint8_t observed = 0;
        CHECK(debugger.readMemoryMasked(target, RuntimeVA{base.value() + 500}, std::span{&observed, 1}) == 1 && observed == 0x90);
        CHECK(debugger.dllTargetOwnerCurrentLocked(old)); // exact LOAD witness even with capped inventory
        CHECK(debugger.dllTemporaryAccessAllowedLocked(borrowed, base.value() + 500));
        CHECK(!debugger.dllTemporaryAccessAllowedLocked(borrowed, base.value() + 4096));
        CHECK(debugger.dllTemporaryAccessAllowedLocked({}, 0)); // ordinary temporary has no invented DLL owner
        auto staleSession = old; ++staleSession.target.sessionGeneration;
        auto wrongSize = old; --wrongSize.module.size;
        auto unknownSize = old; unknownSize.module.size = 0;
        CHECK(!debugger.dllTargetOwnerCurrentLocked(staleSession));
        CHECK(!debugger.dllTargetOwnerCurrentLocked(wrongSize));
        CHECK(!debugger.dllTargetOwnerCurrentLocked(unknownSize));
        CHECK(!debugger.retireDllTargetModuleLocked(staleSession, borrowed).targets);
        CHECK(!debugger.retireDllTargetModuleLocked(wrongSize, borrowed).targets);
        CHECK(!debugger.retireDllTargetModuleLocked(unknownSize, borrowed).targets);
        CHECK(borrowed && debugger.runtimeTempBpAddr_ && debugger.dllTargetMatched_);
        // A replacement observed at the same base invalidates restoration and
        // masked reads even before the old event metadata is retired.
        DbgModule module; module.base = base.value(); module.size = 4096; module.loadGeneration = 72;
        debugger.dbgModules_.push_back(module);
        CHECK(!debugger.dllTargetOwnerCurrentLocked(old));
        CHECK(!debugger.dllTemporaryAccessAllowedLocked(borrowed, base.value() + 500));
        CHECK(!debugger.restoreDllTargetByteLocked(base.value() + 500, debugger.dllTargetBps_.at(base.value() + 500)));
        CHECK(page[500] == 0xcc); // replacement's real INT3 is never old original 0x90
        observed = 0;
        CHECK(debugger.readMemoryMasked(target, RuntimeVA{base.value() + 500}, std::span{&observed, 1}) == 1 && observed == 0xcc);
        publish(replacement);
        allocationFailure = 0; stickyAllocationFailure = true;
        const auto retired = debugger.retireDllTargetModuleLocked(old, borrowed);
        const bool noAllocation = allocationFailure == 0;
        allocationFailure = -1; stickyAllocationFailure = false;
        CHECK(noAllocation && retired.targets == 1 && retired.temporary && !retired.handoff);
        CHECK(!borrowed && !debugger.runtimeTempBpAddr_ && !debugger.runtimeTempBpDllOwner_ && page[500] == 0xcc);
        CHECK(debugger.dllTargetMatched_ && debugger.dllTargetLoadGeneration_ == 72);
        CHECK(debugger.dllTargetBps_.size() == 2 && debugger.dllTargetBpAddrs_.size() == 2);
        CHECK(debugger.dllTargetBps_.count(base.value() + 501) && debugger.dllTargetBps_.count(base.value() + 502));
        // A still-mapped exact owner must retain normal checked restoration.
        CHECK(debugger.restoreDllTargetByteLocked(base.value() + 501, debugger.dllTargetBps_.at(base.value() + 501)));
        CHECK(page[501] == 0x90);
        page[501] = 0xcc;
        borrowed = other; debugger.runtimeTempBpAddr_ = base.value() + 502;
        debugger.runtimeTempBpDllOwner_ = borrowed;
        allocationFailure = 0; stickyAllocationFailure = true;
        const auto exact = debugger.retireDllTargetModuleLocked(replacement, borrowed);
        const bool exactNoAllocation = allocationFailure == 0;
        allocationFailure = -1; stickyAllocationFailure = false;
        CHECK(exactNoAllocation && exact.targets == 1 && !exact.temporary && exact.handoff);
        CHECK(page[501] == 0xcc && borrowed && borrowed->matches(other) && debugger.runtimeTempBpAddr_);
        CHECK(!debugger.dllTargetMatched_ && !debugger.dllTargetBase_ && !debugger.dllTargetSize_ && !debugger.dllTargetLoadGeneration_);
        // Unknown size does not turn an unload into an open-ended address range;
        // it can still retire an exactly matching captured handoff witness.
        publish(unknownSize);
        const auto unknown = debugger.retireDllTargetModuleLocked(unknownSize, borrowed);
        CHECK(unknown.handoff && !unknown.targets && !unknown.temporary && debugger.dllTargetBps_.size() == 1);
        const Debugger::DllTargetOwner zero{target, {RuntimeVA{0}, 4096, 73}};
        publish(zero); debugger.dbgModules_.clear();
        CHECK(debugger.dllTargetOwnerCurrentLocked(zero));
        CHECK(debugger.dllTemporaryAccessAllowedLocked(zero, 0)); // known address zero remains valid
        std::optional<Debugger::DllTargetOwner> zeroBorrowed=zero;
        const auto zeroRetired=debugger.retireDllTargetModuleLocked(zero,zeroBorrowed);
        CHECK(zeroRetired.handoff&&zeroRetired.temporary&&!zeroBorrowed);
        debugger.dllTargetBps_.clear(); debugger.dllTargetBpAddrs_.clear();
        debugger.retireRuntimeTempBreakpointLocked(); debugger.dbgModules_.clear();
        page[500] = page[501] = page[502] = 0x90;
        std::puts("DLL ownership: exact unload, replacement INT3, no allocation, borrowed temporary and mapped restoration passed");
    }
    static void run() {
        auto* page=static_cast<uint8_t*>(VirtualAlloc(nullptr,8192,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE));
        CHECK(page);if(!page)return;
        std::fill_n(page,4096,uint8_t{0x90});
        DWORD oldProtection=0;
        CHECK(VirtualProtect(page+4096,4096,PAGE_NOACCESS,&oldProtection));
        struct HeldPeer {
            HANDLE handle=nullptr;
            CONTEXT original{};
            ~HeldPeer() {
                if(!handle)return;
                if(!SetThreadContext(handle,&original)) TerminateThread(handle,1);
                else ResumeThread(handle);
                CHECK(WaitForSingleObject(handle,5000)==WAIT_OBJECT_0);
                CloseHandle(handle);
            }
        } peer;
        DWORD peerTid=0;
        peer.handle=CreateThread(nullptr,0,[](void*)->DWORD { return 0; },nullptr,CREATE_SUSPENDED,&peerTid);
        CHECK(peer.handle);if(!peer.handle){VirtualFree(page,0,MEM_RELEASE);return;}
        peer.original.ContextFlags=CONTEXT_CONTROL;
        CHECK(GetThreadContext(peer.handle,&peer.original));
        Debugger debugger;
        debugger.pid_=GetCurrentProcessId();debugger.sessionGeneration_=17;debugger.controlEpoch_=19;
        debugger.stopGeneration_=23;debugger.tid_=debugger.activeTid_=GetCurrentThreadId();
        debugger.state_=DbgState::Paused;debugger.hProcess_=GetCurrentProcess();
        {
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_=GetCurrentProcess();
            debugger.hProcessIdentity_={debugger.pid_,debugger.sessionGeneration_};
        }
        debugger.threadHandles_.push_back({GetCurrentThreadId(),GetCurrentThread(),29});
        debugger.threadHandles_.push_back({peerTid,peer.handle,30});
        debugger.threads_.emplace(peerTid,peer.handle);
        queuedStepPeer(debugger,page,peerTid,peer.handle,peer.original);
        dllUnloadOwnership(debugger, page);
        const DebugSessionAuthority session{{debugger.pid_,17},19};
        const auto held=debugger.heldStopIdentityLocked();
        bool transitionFailed=false;
        debugger_detail::TemporaryBreakpointState temporary;
        debugger_detail::ParkedBreakpointState parked;
        debugger_detail::DeferredBreakpointRearm tempRearm;
        debugger_detail::BreakpointStepOff rearm;
        const DebugThreadIdentity parkedThread{{debugger.pid_,17},GetCurrentThreadId(),29};
        Debugger::DisabledSoftwareBreakpointHits queued;
        Debugger::SoftwareBreakpointEventState event{parked,rearm,
            tempRearm,temporary,transitionFailed,queued};
        NativeMemoryApi api;api.write=&write;api.query=&query;
        const auto address=[&](size_t offset) { return RuntimeVA{reinterpret_cast<uintptr_t>(page+offset)}; };
        const auto request=[&](DebugSoftwareBreakpointEdit edit) {
            DebugSoftwareBreakpointRequest value{session};value.heldStop=held;value.edits.push_back(std::move(edit));return value;
        };
        const auto create=[&](size_t offset) {
            return DebugSoftwareBreakpointCreate{address(offset),DebugBreakpointProcessAddress{},"",0,true,uint8_t{0x90}};
        };
        // An already armed row does not prove an admitted Continue has left
        // the held event. New mutation must refuse that undispatched gap.
        debugger.pendingCommand_.command=Debugger::Cmd::Continue;
        const auto executingGap=debugger.submit(request(create(16)));
        CHECK(!executingGap && !executingGap.id && executingGap.error==DebugCommandError::Busy);
        CHECK(page[16]==0x90 && debugger.pendingSoftwareBreakpointCount_==0);
        debugger.pendingCommand_={};
        debugger.cleanupOnly_=true;
        auto cleanupRequest=request(create(16));cleanupRequest.heldStop.reset();
        const auto cleanupRefused=debugger.submit(std::move(cleanupRequest));
        CHECK(!cleanupRefused && !cleanupRefused.id && cleanupRefused.error==DebugCommandError::CleanupOnly);
        debugger.cleanupOnly_=false;
        const auto apply=[&](DebugSoftwareBreakpointRequest value) {
            auto admitted=debugger.submit(std::move(value));CHECK(admitted);
            debugger.serviceSoftwareBreakpointCommands(event,&api);
            return debugger.observe(admitted.id);
        };
        auto created=apply(request(create(16)));
        CHECK(created.outcome==DebugCommandOutcome::Succeeded&&created.softwareBreakpointResult);
        CHECK(page[16]==0xcc&&debugger.bps_.size()==1);
        auto firstId=created.softwareBreakpointResult->rows[0].breakpoint;
        CHECK(firstId.address==address(16));
        debugger.bps_.at(address(16).value()).hits=7;
        auto changed=apply(request(DebugSoftwareBreakpointCondition{firstId,"rax == 3"}));
        CHECK(changed.outcome==DebugCommandOutcome::Succeeded&&debugger.bps_.at(address(16).value()).cond=="rax == 3");
        changed=apply(request(DebugSoftwareBreakpointEveryN{firstId,3}));
        CHECK(changed.outcome==DebugCommandOutcome::Succeeded);
        changed=apply(request(DebugSoftwareBreakpointEnabled{firstId,false}));
        CHECK(changed.outcome==DebugCommandOutcome::Succeeded&&page[16]==0x90);
        CHECK(debugger.disabledBps_.at(address(16).value()).hits==7);
        changed=apply(request(DebugSoftwareBreakpointEnabled{firstId,true}));
        CHECK(changed.outcome==DebugCommandOutcome::Succeeded&&page[16]==0xcc);
        CHECK(debugger.bps_.at(address(16).value()).id==firstId&&debugger.bps_.at(address(16).value()).hits==7);
        auto removal=debugger.submit(request(DebugSoftwareBreakpointRemove{firstId}));
        auto replacement=debugger.submit(request(create(16)));
        CHECK(removal&&replacement);debugger.serviceSoftwareBreakpointCommands(event,&api);
        CHECK(debugger.observe(removal.id).outcome==DebugCommandOutcome::Succeeded);
        CHECK(debugger.observe(replacement.id).outcome==DebugCommandOutcome::Succeeded);
        auto secondId=debugger.bps_.at(address(16).value()).id;
        CHECK(!(secondId==firstId)&&debugger.bps_.at(address(16).value()).hits==0);
        changed=apply(request(DebugSoftwareBreakpointRemove{firstId}));
        CHECK(changed.outcome==DebugCommandOutcome::Failed&&page[16]==0xcc&&debugger.bps_.at(address(16).value()).id==secondId);

        auto stale=request(create(32));++stale.heldStop->generation;
        CHECK(debugger.submit(std::move(stale)).error==DebugCommandError::StopChanged);
        auto cancelled=debugger.submit(request(create(32)));CHECK(cancelled);
        CHECK(debugger.cancel(cancelled.id)==DebugCommandCancelResult::Cancelled&&page[32]==0x90);
        CHECK(debugger.observe(cancelled.id).effect==DebugCommandEffect::Unchanged);

        auto partial=request(create(48));
        std::get<DebugSoftwareBreakpointCreate>(partial.edits[0]).address=RuntimeVA{1};
        partial.edits.push_back(create(64));
        changed=apply(std::move(partial));
        CHECK(changed.outcome==DebugCommandOutcome::Failed&&changed.effect==DebugCommandEffect::SoftwareBreakpointPartiallyApplied);
        CHECK(changed.softwareBreakpointResult->completedRows==2&&page[64]==0xcc);
        CHECK(debugger.failedSoftwareBps_.count(1)&&!debugger.failedSoftwareBps_.at(1).ownsByte);
        CHECK(apply(request(DebugSoftwareBreakpointRemove{changed.softwareBreakpointResult->rows[0].breakpoint})).outcome==DebugCommandOutcome::Succeeded);
        CHECK(!debugger.failedSoftwareBps_.count(1));

        imageRegion=true;
        DbgModule module;module.base=address(0).value();module.size=4096;module.loadGeneration=31;
        debugger.dbgModules_.push_back(module);
        auto mapped=create(80);mapped.binding=DebugBreakpointModule{address(0),4096,31};
        auto mapping=debugger.submit(request(mapped));CHECK(mapping);
        ++debugger.dbgModules_[0].loadGeneration;writes=0;
        debugger.serviceSoftwareBreakpointCommands(event,&api);
        CHECK(debugger.observe(mapping.id).error==DebugCommandError::ModuleChanged&&writes==0&&page[80]==0x90);
        CHECK(debugger.failedSoftwareBps_.at(address(80).value()).mappingRetired);
        CHECK(apply(request(DebugSoftwareBreakpointRemove{{mapping.id,1,address(80)}})).outcome==DebugCommandOutcome::Succeeded);
        mapped.binding=DebugBreakpointModule{address(0),4096,32};
        auto installed=apply(request(mapped));
        CHECK(installed.outcome==DebugCommandOutcome::Succeeded&&page[80]==0xcc);
        const auto mappedId=installed.softwareBreakpointResult->rows[0].breakpoint;
        mapped.address=address(81);mapped.enabled=false;
        auto installedDisabled=apply(request(mapped));
        CHECK(installedDisabled.outcome==DebugCommandOutcome::Succeeded&&page[81]==0x90);
        const auto disabledId=installedDisabled.softwareBreakpointResult->rows[0].breakpoint;
        Debugger::DisabledSoftwareBreakpointHit late{address(80),mappedId,
            {session.target,GetCurrentThreadId(),29},DebugBreakpointModule{address(0),4096,32}};
        CHECK(debugger.disabledSoftwareBreakpointHitCurrentLocked(late));
        ++debugger.threadHandles_[0].incarnation;
        CHECK(!debugger.disabledSoftwareBreakpointHitCurrentLocked(late)); // same TID is a different thread
        --debugger.threadHandles_[0].incarnation;
        queued.emplace(GetCurrentThreadId(),late);
        CHECK(parked.park({parkedThread,address(80).value()}));debugger.pausedUserBpAddr_=parked.address();
        CHECK(tempRearm.prepare({parkedThread,parked.address()}));
        CHECK(rearm.begin({{{debugger.pid_,17},GetCurrentThreadId(),29},parked.address()}));
        // Simulate address reuse before retirement: the old owner must neither
        // restore nor re-arm a byte belonging to the replacement mapping.
        page[80]=0x42;++debugger.dbgModules_[0].loadGeneration;
        CHECK(!debugger.armBreakpoint(address(80).value())&&!debugger.disarmBreakpoint(address(80).value()));
        CHECK(page[80]==0x42&&!debugger.disabledSoftwareBreakpointHitCurrentLocked(late));
        writes=0;allocationFailure=0;stickyAllocationFailure=true;
        debugger.retireSoftwareBreakpointModuleLocked({address(0),4096,32},event);
        const bool unloadNoAllocation=allocationFailure==0;
        allocationFailure=-1;stickyAllocationFailure=false;
        CHECK(unloadNoAllocation&&writes==0&&page[80]==0x42&&page[81]==0x90);
        CHECK(!parked&&!debugger.pausedUserBpAddr_&&!rearm&&!tempRearm&&queued.empty());
        CHECK(debugger.failedSoftwareBps_.at(address(80).value()).id==mappedId);
        CHECK(debugger.failedSoftwareBps_.at(address(81).value()).id==disabledId);
        CHECK(!debugger.bps_.count(address(80).value())&&!debugger.disabledBps_.count(address(81).value()));
        mapped.address=address(80);mapped.binding=DebugBreakpointModule{address(0),4096,33};mapped.enabled=true;
        auto collision=apply(request(mapped));
        CHECK(collision.error==DebugCommandError::BreakpointConflict&&page[80]==0x42);
        CHECK(debugger.failedSoftwareBps_.at(address(80).value()).id==mappedId); // no old-ID node collision
        auto oldRemoval=apply(request(DebugSoftwareBreakpointRemove{mappedId}));
        CHECK(oldRemoval.outcome==DebugCommandOutcome::Succeeded&&page[80]==0x42);
        CHECK(!oldRemoval.softwareBreakpointResult->rows[0].physicalByteKnown);
        CHECK(apply(request(DebugSoftwareBreakpointRemove{disabledId})).outcome==DebugCommandOutcome::Succeeded);
        debugger.dbgModules_.clear();imageRegion=false;

        writes=0;failWrite=failRollback=true;
        auto repairing=debugger.submit(request(create(96)));CHECK(repairing);
        debugger.serviceSoftwareBreakpointCommands(event,&api);
        auto receipt=debugger.observe(repairing.id);
        CHECK(receipt.phase==DebugCommandPhase::Recovering&&!receipt.terminal());
        CHECK(nativeMutationsPending()&&debugger.activeSoftwareBreakpointCommand_&&page[96]==0xcc);
        CHECK(debugger.cancel(repairing.id)==DebugCommandCancelResult::Pending);
        failRollback=false;
        debugger.serviceSoftwareBreakpointCommands(event,&api);
        receipt=debugger.observe(repairing.id);
        CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Cancelled);
        CHECK(receipt.effect==DebugCommandEffect::VerifiedRestored&&!nativeMutationsPending()&&page[96]==0x90);
        CHECK(!debugger.activeSoftwareBreakpointCommand_);
        failWrite=false;

        writes=0;armPostWriteAllocation=true;
        auto noalloc=debugger.submit(request(create(112)));CHECK(noalloc);
        try { debugger.serviceSoftwareBreakpointCommands(event,&api); }
        catch (...) { CHECK(false); }
        const bool noAllocationAfterWrite=allocationFailure==0;
        allocationFailure=-1;armPostWriteAllocation=false;
        CHECK(noAllocationAfterWrite&&page[112]==0xcc);
        CHECK(debugger.observe(noalloc.id).outcome==DebugCommandOutcome::Succeeded);

        size_t preparationRefusals=0;
        bool preparationCompleted=false;
        for (ptrdiff_t boundary=0;boundary<128&&!preparationCompleted;++boundary) {
            auto sweep=debugger.submit(request(create(256)));CHECK(sweep);
            writes=0;allocationFailure=boundary;
            bool escaped=false;
            try { debugger.serviceSoftwareBreakpointCommands(event,&api); }
            catch (...) { escaped=true; }
            allocationFailure=-1;
            auto observed=debugger.observe(sweep.id);
            CHECK(!escaped&&observed.terminal());
            if (!observed.terminal()) { debugger.cancel(sweep.id);debugger.serviceSoftwareBreakpointCommands(event,&api); }
            observed=debugger.observe(sweep.id);
            CHECK(observed.softwareBreakpointResult);
            if (observed.outcome==DebugCommandOutcome::Succeeded) {
                CHECK(page[256]==0xcc);preparationCompleted=true;
            } else {
                ++preparationRefusals;
                CHECK(page[256]==0x90&&!nativeMutationsPending());
                CHECK(observed.effect==DebugCommandEffect::Unchanged||observed.effect==DebugCommandEffect::VerifiedRestored);
            }
            const auto id=observed.softwareBreakpointResult->rows[0].breakpoint;
            if (debugger.bps_.count(address(256).value())||debugger.failedSoftwareBps_.count(address(256).value())) {
                auto cleared=apply(request(DebugSoftwareBreakpointRemove{id}));
                CHECK(cleared.outcome==DebugCommandOutcome::Succeeded&&page[256]==0x90);
            }
            CHECK(!debugger.activeSoftwareBreakpointCommand_&&debugger.pendingSoftwareBreakpointCount_==0&&
                debugger.pendingSoftwareBreakpointRows_==0&&debugger.pendingSoftwareBreakpointBytes_==0);
        }
        CHECK(preparationCompleted&&preparationRefusals>=8);
        std::printf("software breakpoint owner preparation: %zu allocation refusals\n",preparationRefusals);

        // Existing rows must survive failure of their diagnostic reserve. Keep
        // allocation failure armed so a second unguarded diagnostic assignment
        // cannot hide the error by succeeding on the next allocation.
        size_t editRefusals=0;
        for (const bool enabling:{false,true}) {
            const auto offset=enabling?288:272;
            auto initial=create(offset);initial.enabled=!enabling;
            const auto installedEdit=apply(request(initial));
            const auto editId=installedEdit.softwareBreakpointResult->rows[0].breakpoint;
            bool completed=false;
            for(ptrdiff_t boundary=0;boundary<128&&!completed;++boundary) {
                auto& before=enabling?debugger.disabledBps_.at(address(offset).value()):debugger.bps_.at(address(offset).value());
                std::string{}.swap(before.error);
                const auto revision=before.configurationRevision;
                auto editRequest=enabling?request(DebugSoftwareBreakpointEnabled{editId,true}):
                    request(DebugSoftwareBreakpointCondition{editId,"rax == 17"});
                auto admitted=debugger.submit(std::move(editRequest));CHECK(admitted);
                writes=0;allocationFailure=boundary;stickyAllocationFailure=true;
                bool escaped=false;
                try { debugger.serviceSoftwareBreakpointCommands(event,&api); }
                catch (...) { escaped=true; }
                allocationFailure=-1;stickyAllocationFailure=false;
                const auto result=debugger.observe(admitted.id);
                CHECK(!escaped&&result.terminal());
                if(result.outcome==DebugCommandOutcome::Succeeded) {
                    completed=true;
                    CHECK(debugger.bps_.at(address(offset).value()).configurationRevision==revision+1);
                } else {
                    ++editRefusals;
                    CHECK(result.error==DebugCommandError::AllocationFailed||result.error==DebugCommandError::MemoryWriteFailed);
                    CHECK(before.configurationRevision==revision);
                    CHECK(before.error.empty()||before.error.capacity()>=std::string_view(DebugCommandErrorText(result.error)).size());
                    CHECK(page[offset]==(enabling?0x90:0xcc)&&!nativeMutationsPending());
                }
            }
            CHECK(completed);
            CHECK(apply(request(DebugSoftwareBreakpointRemove{editId})).outcome==DebugCommandOutcome::Succeeded);
        }
        CHECK(editRefusals>=4);
        std::printf("software breakpoint existing edits: %zu allocation refusals\n",editRefusals);

        // A trace owner yields its trap to the explicit user row. Disabling a
        // parked row leaves its original instruction exposed and retains only
        // an exact-incarnation candidate for a peer already at RIP+1.
        page[336]=0xcc;
        debugger.traceBps_.emplace(address(336).value(),Debugger::TraceBp{0x90,1,0});
        debugger.traceBpAddrs_.push_back(address(336).value());
        const auto traced=apply(request(create(336)));
        const auto traceUser=traced.softwareBreakpointResult->rows[0].breakpoint;
        CHECK(traced.outcome==DebugCommandOutcome::Succeeded&&!debugger.traceBps_.count(address(336).value()));
        CHECK(debugger.bps_.at(address(336).value()).ownsByte);
        page[336]=0x90;debugger.bps_.at(address(336).value()).armed=false;
        CHECK(parked.park({parkedThread,address(336).value()}));debugger.pausedUserBpAddr_=parked.address();
        auto peerAtTrap=peer.original;peerAtTrap.Rip=parked.address()+1;
        CHECK(SetThreadContext(peer.handle,&peerAtTrap));
        writes=0;
        const auto traceDisabled=apply(request(DebugSoftwareBreakpointEnabled{traceUser,false}));
        CHECK(traceDisabled.outcome==DebugCommandOutcome::Succeeded&&writes==0&&page[336]==0x90);
        CHECK(queued.count(peerTid)&&queued.at(peerTid).breakpoint==traceUser);
        CHECK(debugger.disabledSoftwareBreakpointHitCurrentLocked(queued.at(peerTid)));
        ++debugger.threadHandles_[1].incarnation;
        CHECK(!debugger.disabledSoftwareBreakpointHitCurrentLocked(queued.at(peerTid)));
        --debugger.threadHandles_[1].incarnation;
        CHECK(apply(request(DebugSoftwareBreakpointRemove{traceUser})).outcome==DebugCommandOutcome::Succeeded);
        CHECK(page[336]==0x90&&queued.at(peerTid).breakpoint==traceUser);
        CHECK(apply(request(create(336))).error==DebugCommandError::BreakpointConflict);
        queued.clear();parked.release();debugger.pausedUserBpAddr_.reset();
        CHECK(SetThreadContext(peer.handle,&peer.original));

        // Persistent service traps retain ownership while the user row is
        // disabled/removed with its original byte parked. No extra INT3 write,
        // rewind or late-user-hit candidate may steal the service's step-off.
        for (const bool returning:{false,true}) {
            const size_t offset=returning?368:352;
            const auto va=address(offset).value();page[offset]=0xcc;
            if(returning)debugger.networkReturnBps_.emplace(va,Debugger::NetworkReturnBp{0x90,true,true});
            else debugger.networkProbeBps_.emplace(va,Debugger::NetworkProbeBp{0x90,NetworkProbeApi::Unknown,0,true,true});
            const auto shared=apply(request(create(offset)));
            const auto id=shared.softwareBreakpointResult->rows[0].breakpoint;
            CHECK(shared.outcome==DebugCommandOutcome::Succeeded);
            CHECK(returning?!debugger.networkReturnBps_.at(va).ownsByte:!debugger.networkProbeBps_.at(va).ownsByte);
            page[offset]=0x90;debugger.bps_.at(va).armed=false;
            CHECK(parked.park({parkedThread,va}));debugger.pausedUserBpAddr_=va;CHECK(tempRearm.prepare({parkedThread,va}));
            CHECK(rearm.begin({{{debugger.pid_,17},GetCurrentThreadId(),29},va}));
            writes=0;
            CHECK(apply(request(DebugSoftwareBreakpointEnabled{id,false})).outcome==DebugCommandOutcome::Succeeded);
            const auto expectedOwner=returning?Debugger::ReArmOwner::NetworkReturn:Debugger::ReArmOwner::NetworkProbe;
            CHECK(writes==0&&page[offset]==0x90&&parked.internal()&&parked.owner()==expectedOwner);
            CHECK(rearm.owner()==expectedOwner&&tempRearm.plan().owner==expectedOwner&&queued.empty());
            CHECK(returning?debugger.networkReturnBps_.at(va).ownsByte:debugger.networkProbeBps_.at(va).ownsByte);
            CHECK(apply(request(DebugSoftwareBreakpointRemove{id})).outcome==DebugCommandOutcome::Succeeded);
            CHECK(page[offset]==0x90&&parked.internal()&&parked&&rearm.owner()==expectedOwner);
            debugger.networkProbeBps_.erase(va);debugger.networkReturnBps_.erase(va);
            parked.release();tempRearm.release();CHECK(rearm.cancelBeforeExecution());
        }
        // Late preparation failure after a return trap was installed must not
        // turn the original parked CALL back into INT3. Exercise the production
        // owner-transfer helper against this fixture's real checked native bytes,
        // with both a cleanup failure and success before a subsequent retry.
        for (bool cleanupFails : {true, false}) {
            const size_t origin=432, continuation=448;
            auto created=apply(request(create(origin)));
            CHECK(created.outcome==DebugCommandOutcome::Succeeded);
            const auto id=created.softwareBreakpointResult->rows[0].breakpoint;
            CHECK(debugger.disarmBreakpoint(address(origin).value()));
            CHECK(page[origin]==0x90 && !debugger.bps_.at(address(origin).value()).armed);
            const debugger_detail::ParkedBreakpointPlan captured{parkedThread,address(origin).value()};
            CHECK(parked.park(captured));
            CHECK(parked.take(parkedThread)==captured);
            debugger_detail::TemporaryBreakpointPlan plan;
            plan.target=session.target;plan.thread=parkedThread;
            plan.address=address(continuation);plan.original=0x90;plan.kind=TempKind::StepOver;
            CHECK(ds::replaceByteIfEqual(GetCurrentProcess(),plan.address.value(),0x90,0xcc));
            CHECK(temporary.installed(plan));
            CHECK(tempRearm.prepare({parkedThread,captured.address,captured.owner}));
            allocationFailure=0;stickyAllocationFailure=true;
            const bool restored=tempRearm.restoreUnexecuted(parked,captured);
            const bool didNotAllocate=allocationFailure==0;
            allocationFailure=-1;stickyAllocationFailure=false;
            CHECK(restored && didNotAllocate && !tempRearm && parked.snapshot()==captured);
            debugger.pausedUserBpAddr_=captured.address;
            if(cleanupFails) temporary.requireRecovery();
            else {
                CHECK(ds::restoreDebuggerOwnedByte(GetCurrentProcess(),plan.address.value(),plan.original));
                temporary.release();
            }
            // The cleanup's deferred-rearm branch now has no instruction owner
            // to re-arm. Even failed return-trap cleanup retains the original
            // parked byte and exact identity for a later retry.
            CHECK(page[origin]==0x90 && !debugger.bps_.at(captured.address).armed);
            CHECK(page[continuation]==(cleanupFails?0xcc:0x90));
            CHECK(parked.matches(parkedThread) && parked.address()==captured.address);
            if(cleanupFails) {
                CHECK(temporary.recoveryRequired());
                CHECK(ds::restoreDebuggerOwnedByte(GetCurrentProcess(),plan.address.value(),plan.original));
                temporary.release();
            }
            CHECK(debugger.armBreakpoint(captured.address) && page[origin]==0xcc);
            parked.release();debugger.pausedUserBpAddr_.reset();
            CHECK(apply(request(DebugSoftwareBreakpointRemove{id})).outcome==DebugCommandOutcome::Succeeded);
            CHECK(page[origin]==0x90 && page[continuation]==0x90);
        }
        std::puts("failed temporary-step preparation: parked original byte and exact owner retained through cleanup failure/success");

        page[384]=0xcc;
        debugger.antiTraps_.emplace(address(384).value(),Debugger::AntiTrap{0x90});
        const auto antiShared=apply(request(create(384)));
        CHECK(antiShared.outcome==DebugCommandOutcome::Succeeded);
        CHECK(antiShared.softwareBreakpointResult->rows[0].physical==DebugSoftwareBreakpointPhysical::Shared);
        CHECK(apply(request(DebugSoftwareBreakpointRemove{antiShared.softwareBreakpointResult->rows[0].breakpoint})).outcome==DebugCommandOutcome::Succeeded);
        CHECK(page[384]==0xcc&&debugger.antiTraps_.count(address(384).value()));
        debugger.antiTraps_.erase(address(384).value());

        auto conditioned=apply(request(create(400)));
        const auto conditionId=conditioned.softwareBreakpointResult->rows[0].breakpoint;
        std::fill_n(page+4088,8,uint8_t{0});
        const auto conditionAt=[&](size_t offset) {
            return "["+std::to_string(address(offset).value())+"] == 0";
        };
        CHECK(apply(request(DebugSoftwareBreakpointCondition{conditionId,conditionAt(4088)})).outcome==DebugCommandOutcome::Succeeded);
        // A process handle alone cannot authorize a typed read. This fixture
        // must publish the same exact handle/identity pair as CREATE_PROCESS.
        {
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessIdentity_={};
        }
        CHECK(!debugger.evalConditionFor(address(400).value(),peerTid));
        CHECK(debugger.bps_.at(address(400).value()).error.find("memory read incomplete")!=std::string::npos);
        uint64_t knownZero=UINT64_MAX;
        auto knownBytes=std::span<uint8_t>(reinterpret_cast<uint8_t*>(&knownZero),sizeof(knownZero));
        CHECK(debugger.readMemory(session.target,address(4088),knownBytes)==0&&knownZero==UINT64_MAX);
        {
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessIdentity_=session.target;
        }
        const DebugTargetIdentity staleTarget{session.target.pid,session.target.sessionGeneration+1};
        CHECK(debugger.readMemory(staleTarget,address(4088),knownBytes)==0&&knownZero==UINT64_MAX);
        CHECK(debugger.readMemory(session.target,address(4088),knownBytes)==sizeof(knownZero)&&knownZero==0);
        CHECK(debugger.evalConditionFor(address(400).value(),peerTid)); // eight known zero bytes
        CHECK(debugger.bps_.at(address(400).value()).error.empty());
        CHECK(apply(request(DebugSoftwareBreakpointCondition{conditionId,conditionAt(4092)})).outcome==DebugCommandOutcome::Succeeded);
        CHECK(!debugger.evalConditionFor(address(400).value(),peerTid)); // four readable zero bytes, four unknown
        CHECK(debugger.bps_.at(address(400).value()).error.find("memory read incomplete")!=std::string::npos);
        CHECK(apply(request(DebugSoftwareBreakpointCondition{conditionId,conditionAt(4096)})).outcome==DebugCommandOutcome::Succeeded);
        CHECK(!debugger.evalConditionFor(address(400).value(),peerTid)); // no readable bytes
        CHECK(debugger.evalConditionFor(address(400).value(),UINT32_MAX)); // preserve explicit visible context-failure stop
        CHECK(debugger.bps_.at(address(400).value()).error.find("thread context unavailable")!=std::string::npos);
        CHECK(apply(request(DebugSoftwareBreakpointRemove{conditionId})).outcome==DebugCommandOutcome::Succeeded);

        auto retired=debugger.submit(request(create(128)));CHECK(retired);
        { std::lock_guard lock(debugger.mtx_);debugger.beginTargetCommandTeardownLocked(); }
        CHECK(debugger.observe(retired.id).outcome==DebugCommandOutcome::Retired&&page[128]==0x90);
        CHECK(debugger.pendingSoftwareBreakpointCount_==0&&debugger.pendingSoftwareBreakpointRows_==0&&debugger.pendingSoftwareBreakpointBytes_==0);
        debugger.threadHandles_.clear();debugger.threads_.clear();debugger.bps_.clear();debugger.disabledBps_.clear();debugger.failedSoftwareBps_.clear();
        debugger.hProcess_=nullptr;
        {
            std::lock_guard processLock(debugger.hProcMtx_);
            debugger.hProcessShared_=nullptr;debugger.hProcessIdentity_={};
        }
        debugger.pid_=0;debugger.state_=DbgState::Detached;debugger.cleanupOnly_=false;
        CHECK(VirtualFree(page,0,MEM_RELEASE));
    }
};
}
int main() {
    ds::debugger_detail::LifecycleTestAccess::run();
    std::printf("debugger_breakpoint_owner_test: %d failure(s)\n",failures);
    return failures?1:0;
}

