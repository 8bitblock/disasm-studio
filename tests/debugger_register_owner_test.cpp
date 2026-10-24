#include "Core/Debugger.h"
#include "Core/DebuggerInternal.h"
#include <cstdio>
#include <cstdlib>
#include <new>

static bool refuseAllocation = false;
void* operator new(size_t size) {
    if (refuseAllocation) throw std::bad_alloc{};
    if (void* value=std::malloc(size?size:1)) return value;
    throw std::bad_alloc{};
}
void operator delete(void* value) noexcept { std::free(value); }
void operator delete(void* value,size_t) noexcept { std::free(value); }
static unsigned failures=0;
#define CHECK(...) do { if(!(__VA_ARGS__)) { ++failures;std::printf("FAIL %d: %s\n",__LINE__,#__VA_ARGS__); } } while(0)

namespace ds::debugger_detail {
struct LifecycleTestAccess {
    static inline Registers actual;
    static inline unsigned reads=0,writes=0,allocations=0,releases=0;
    static inline bool badRollback=false,failRead=false,failRelease=false,partialText=false,exited=false,armAfterEffect=false;
    static inline std::array<uint8_t,64> text;
    static bool read(void*,Registers& value) { ++reads;value=actual;return !failRead; }
    static bool write(void*,const Registers& value) {
        ++writes;actual=value;
        if(armAfterEffect)refuseAllocation=true;
        if(badRollback) {actual.r15^=1;return writes!=1;}
        return true;
    }
    static bool threadExited(void*,uint32_t) { return exited; }
    static LPVOID WINAPI allocate(HANDLE,LPVOID,SIZE_T,DWORD,DWORD) {
        ++allocations;if(armAfterEffect)refuseAllocation=true;return reinterpret_cast<void*>(0x400000);
    }
    static BOOL WINAPI release(HANDLE,LPVOID,SIZE_T,DWORD) {++releases;return !failRelease;}
    static BOOL WINAPI writeBytes(HANDLE,LPVOID,LPCVOID source,SIZE_T size,SIZE_T* count) {
        *count=partialText?size-1:size;std::copy_n(static_cast<const uint8_t*>(source),*count,text.begin());return TRUE;
    }
    static BOOL WINAPI readBytes(HANDLE,LPCVOID,LPVOID output,SIZE_T size,SIZE_T* count) {
        *count=size;std::copy_n(text.begin(),size,static_cast<uint8_t*>(output));return TRUE;
    }
    static void run() {
        auto debugger=std::make_unique<Debugger>();auto& d=*debugger;
        HANDLE thread=CreateEventW(nullptr,TRUE,FALSE,nullptr);CHECK(thread);
        const DebugTargetIdentity target{GetCurrentProcessId(),19};
        const DebugThreadIdentity owner{target,31,37};
        actual.rip=0;actual.rsp=0x1000;actual.rax=0x1234;actual.rflags=0x202;actual.r15=99;
        const Registers before=actual;
        {
            std::lock_guard lock(d.mtx_);
            d.pid_=target.pid;d.sessionGeneration_=target.sessionGeneration;d.controlEpoch_=23;
            d.stopGeneration_=29;d.activeTid_=d.tid_=owner.tid;d.state_=DbgState::Paused;
            d.threadHandles_.push_back({owner.tid,thread,owner.incarnation});
            d.threadList_.push_back({owner.tid,0,false,owner.incarnation});
            d.publishRegisterContextLocked(owner.tid,actual);
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=GetCurrentProcess();d.hProcessIdentity_=target;
        }
        NativeRegisterApi native{&read,&write,&threadExited};
        native.allocation={&allocate,&release};native.memory.write=&writeBytes;native.memory.read=&readBytes;
        auto request=[&] {
            DebugRegisterRequest r;r.pause=d.snapshot().pauseIdentity();r.thread=owner;r.value=DebugRegisterScalar{0x5678};return r;
        };
        auto consume=[&](bool held=true){d.serviceRegisterCommands(23,held,&native);};
        auto reset=[&] {
            actual=before;badRollback=failRead=failRelease=partialText=exited=armAfterEffect=false;writes=reads=0;
            std::lock_guard lock(d.mtx_);d.cleanupOnly_=false;d.lifecycleCommandPending_=false;
            d.threadHandles_[0].incarnation=owner.incarnation;
            d.publishRegisterContextLocked(owner.tid,actual);
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=GetCurrentProcess();d.hProcessIdentity_=target;
        };
        // Preserve the unserviced HW-removal/register admission barrier
        // deterministically, without a worker consuming the queue by chance.
        const auto hardwarePause=d.snapshot().pauseIdentity();
        DebugHardwareBreakpointRequest removal;removal.session={target,23};removal.heldStop=d.snapshot().heldStopIdentity();
        removal.edit=DebugHardwareBreakpointRemove{{2020},1};
        const auto hardwareRemoval=d.submit(removal);CHECK(hardwareRemoval);
        const auto hardwareBusy=d.submit(request());
        CHECK(!hardwareBusy&&hardwareBusy.id==0&&hardwareBusy.error==DebugCommandError::Busy);
        CHECK(!writes&&!reads&&actual==before&&d.snapshot().pauseIdentity()==hardwarePause);
        {std::lock_guard lock(d.mtx_);CHECK(d.pendingHardwareCommandCount_==1&&d.pendingHardwareCommands_[0]->id==hardwareRemoval.id);}
        d.serviceHardwareBreakpointCommands(23); // unknown installed ID: typed refusal, no native DR write
        {std::lock_guard lock(d.mtx_);CHECK(!d.hardwareCommandsBlockLocked());}
        CHECK(d.observe(hardwareRemoval.id).terminal()&&d.observe(hardwareRemoval.id).error==DebugCommandError::OriginalMismatch);
        std::printf("queued HW removal/register admission: id=%llu error=%d(%s), unchanged exact pause/context\n",
            static_cast<unsigned long long>(hardwareBusy.id),static_cast<int>(hardwareBusy.error),DebugCommandErrorText(hardwareBusy.error));
        // Queue receipt is pending; a second mutation cannot replace its owner.
        auto first=d.submit(request());CHECK(first);CHECK(d.observe(first.id).phase==DebugCommandPhase::Queued);
        CHECK(d.submit(request()).error==DebugCommandError::Busy);
        CHECK(d.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,request().pause}).error==DebugCommandError::Busy);
        CHECK(!writes&&!reads);const auto revision=d.snapshot().memoryObservationRevision;
        armAfterEffect=true;consume();refuseAllocation=false;armAfterEffect=false;
        auto receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded);
        CHECK(receipt.effect==DebugCommandEffect::RegisterApplied&&receipt.registerResult);
        CHECK(actual.rax==0x5678&&actual.r15==before.r15&&actual.rflags==before.rflags);
        CHECK(receipt.registerResult->pause.rip==0&&receipt.registerResult->thread==owner);
        CHECK(receipt.registerResult->memoryObservationRevision==d.snapshot().memoryObservationRevision);
        CHECK(d.snapshot().memoryObservationRevision>revision&&!d.snapshot().memoryMutationPending);
        reset();first=d.submit(request());CHECK(first);CHECK(d.cancel(first.id)==DebugCommandCancelResult::Cancelled);
        consume();CHECK(!writes&&!reads&&d.observe(first.id).effect==DebugCommandEffect::Unchanged);
        // Same TID/stop/RIP never substitutes a replacement incarnation.
        first=d.submit(request());CHECK(first);{std::lock_guard lock(d.mtx_);++d.threadHandles_[0].incarnation;}
        consume();receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.error==DebugCommandError::ThreadChanged&&!writes);
        reset();first=d.submit(request());CHECK(first);{std::lock_guard lock(d.mtx_);++d.stopGeneration_;}
        consume();receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.error==DebugCommandError::StopChanged&&!writes);
        reset();
        {std::lock_guard lock(d.mtx_);DbgModule module;module.base=0;module.size=4096;module.loadGeneration=41;d.dbgModules_.push_back(module);}
        auto moduleRequest=request();moduleRequest.sourceModule=DebugRegisterModule{RuntimeVA{0},4096,41};
        first=d.submit(moduleRequest);CHECK(first);
        {std::lock_guard lock(d.mtx_);++d.dbgModules_.back().loadGeneration;}
        consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.error==DebugCommandError::ModuleChanged&&receipt.effect==DebugCommandEffect::Unchanged&&!writes);
        {std::lock_guard lock(d.mtx_);d.dbgModules_.clear();}
        reset();first=d.submit(request());CHECK(first);d.setLifecycleCommandPending(true);consume();
        CHECK(d.observe(first.id).outcome==DebugCommandOutcome::Retired&&!writes);reset();
        failRead=true;first=d.submit(request());CHECK(first);consume();
        CHECK(d.observe(first.id).error==DebugCommandError::ReadFailed&&!d.snapshot().pauseIdentity().valid()&&!writes);reset();
        auto checked=request();checked.original=DebugRegisterCompare{0x9999,UINT64_MAX};first=d.submit(checked);CHECK(first);consume();
        receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.error==DebugCommandError::AccumulatorChanged&&!writes);
        CHECK(receipt.registerResult->observedValid&&receipt.registerResult->observed==before);reset();
        // A readable wrong full rollback remains nonterminal. No admission or
        // stale teardown/selection may discard or repair a replacement thread.
        first=d.submit(request());CHECK(first);badRollback=true;consume();
        CHECK(d.observe(first.id).phase==DebugCommandPhase::Recovering&&writes==2);
        CHECK(!d.snapshot().pauseIdentity().valid()&&d.snapshot().memoryMutationPending);
        CHECK(d.cancel(first.id)==DebugCommandCancelResult::Pending);
        {std::lock_guard lock(d.mtx_);++d.threadHandles_[0].incarnation;d.beginTargetCommandTeardownLocked();}
        {std::lock_guard lock(d.mtx_);d.quit_=true;}
        CHECK(d.waitForCommand(23).command==Debugger::Cmd::Detach);
        {std::lock_guard lock(d.mtx_);d.quit_=false;}
        badRollback=false;consume();CHECK(writes==2&&d.observe(first.id).phase==DebugCommandPhase::Recovering);
        {std::lock_guard lock(d.mtx_);d.threadHandles_[0].incarnation=owner.incarnation;}
        consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.effect==DebugCommandEffect::VerifiedRestored&&actual==before);
        CHECK(receipt.registerResult->thread==owner&&receipt.registerResult->observed==before);reset();
        first=d.submit(request());CHECK(first);badRollback=true;consume();const auto previousWrites=writes;
        {std::lock_guard lock(d.mtx_);d.retireRegisterThreadLocked({target,owner.tid,owner.incarnation+1});}
        consume(false);CHECK(writes==previousWrites&&d.observe(first.id).phase==DebugCommandPhase::Recovering);
        {std::lock_guard lock(d.mtx_);d.retireRegisterThreadLocked(owner);}
        consume(false);receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.effect==DebugCommandEffect::ThreadExited&&!receipt.registerResult->observedValid);
        CHECK(writes==previousWrites);reset();
        auto textRequest=request();DebugRegisterText value;value.bytes={'a','b',0};textRequest.value=std::move(value);
        first=d.submit(textRequest);CHECK(first);badRollback=failRelease=true;consume();
        CHECK(allocations==1&&releases==0&&d.observe(first.id).phase==DebugCommandPhase::Recovering);
        CHECK(d.remoteAllocs_.size()==1&&d.remoteRegisterBuffers_.size()==1);
        badRollback=false;consume();CHECK(actual==before&&releases==1&&d.observe(first.id).phase==DebugCommandPhase::Recovering);
        CHECK(d.remoteAllocs_.size()==1&&d.remoteRegisterBuffers_.empty());
        {std::lock_guard lock(d.mtx_);d.beginTargetCommandTeardownLocked();}
        d.hideProcessHandleForCleanup();
        CHECK(d.duplicateProcessHandleForSession(target)==nullptr);
        {std::lock_guard lock(d.hProcMtx_);CHECK(DebugTargetIdentityMatches(d.hProcessIdentity_,target)&&!d.hProcessShared_);}
        // The actual teardown boundary hides public access without discarding
        // the original ledger owner needed for a later successful free.
        failRelease=false;consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.effect==DebugCommandEffect::VerifiedRestored);
        CHECK(receipt.registerResult->bufferOwnership==DebugRegisterBufferOwnership::Released&&d.remoteAllocs_.empty());reset();
        // A partial text write never points the register at the allocation;
        // failed free remains observable repair even without a context write.
        first=d.submit(textRequest);CHECK(first);partialText=failRelease=true;consume();
        CHECK(!writes&&d.observe(first.id).phase==DebugCommandPhase::Recovering&&d.remoteAllocs_.size()==1);
        failRelease=false;consume();receipt=d.observe(first.id);
        CHECK(receipt.terminal()&&receipt.error==DebugCommandError::MemoryWriteFailed&&receipt.effect==DebugCommandEffect::Unchanged);
        CHECK(d.remoteAllocs_.empty()&&actual==before);reset();
        // Allocation, node publication, pointer verification and immutable
        // completion need no allocation after the first native effect.
        first=d.submit(textRequest);CHECK(first);armAfterEffect=true;consume();refuseAllocation=false;armAfterEffect=false;
        receipt=d.observe(first.id);CHECK(receipt.terminal()&&receipt.outcome==DebugCommandOutcome::Succeeded);
        CHECK(receipt.registerResult->buffer==RuntimeVA{0x400000}&&actual.rax==0x400000);
        CHECK(receipt.registerResult->bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget);
        CHECK(d.remoteRegisterBuffers_.size()==1&&d.remoteAllocs_.size()==1);
        {
            std::lock_guard lock(d.mtx_);CHECK(!d.registerCommandsBlockLocked());
            d.threadHandles_.clear();d.threadList_.clear();d.activeTid_=d.tid_=0;d.state_=DbgState::Detached;
            std::lock_guard processLock(d.hProcMtx_);d.hProcessShared_=nullptr;d.hProcessIdentity_={};
            d.remoteAllocs_.clear();d.remoteRegisterBuffers_.clear();
        }
        CloseHandle(thread);
    }
};
}
int main() {
    ds::debugger_detail::LifecycleTestAccess::run();
    std::printf("register owner faults: %u failure(s)\n",failures);
    return failures?1:0;
}
