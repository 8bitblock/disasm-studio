#include "Debugger.h"
#include "DebuggerInternal.h"
#include "NetworkApiCatalog.h"
#include "DbgHelpLock.h"
#include "StepLogic.h"
#include "DebuggerExecutionPolicy.h"
#include "DebuggerStepSuspension.h"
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

namespace ds {
// A peer can have queued INT3 before its exclusive-step suspension was acquired.
// Rewind that proved event while retaining its count; it will hit the still-owned
// trap after the original step finishes. Do not capture/disarm/count it twice.
std::optional<bool> Debugger::deferSuspendedBreakpointPeer(uint32_t tid, uint64_t address,
    bool firstChance, const debugger_detail::BreakpointStepOff& stepOff,
    const debugger_detail::StepSuspensionOwner& suspensions) {
    using Owner=debugger_detail::BreakpointRearmOwner;
    if(!firstChance || address==UINT64_MAX || !stepOff || stepOff.recoveryRequired() ||
       !suspensions.owns(stepOff.plan().thread))return std::nullopt;
    DebugThreadIdentity peer;
    uint8_t expected=0;
    bool known=false;
    {
        std::lock_guard lock(mtx_);
        const DebugTargetIdentity target{pid_,sessionGeneration_};
        const auto current=[&](DebugThreadIdentity identity) {
            return identity.target.pid==target.pid && identity.target.sessionGeneration==target.sessionGeneration &&
                std::any_of(threadHandles_.begin(),threadHandles_.end(),
                [&](const auto& entry){return entry.first==identity.tid && entry.incarnation==identity.incarnation;});
        };
        if(!current(stepOff.plan().thread))return std::nullopt;
        const auto found=std::find_if(threadHandles_.begin(),threadHandles_.end(),
            [&](const auto& entry){return entry.first==tid;});
        if(found==threadHandles_.end())return std::nullopt;
        peer={target,tid,found->incarnation};
        if(!peer.valid() || stepOff.matchesThread(peer) || !suspensions.count(peer))return std::nullopt;
        const auto inspect=[&](const auto& sites,Owner owner) {
            const auto site=sites.find(address);
            if(site==sites.end() || site->second.orig==0xCC)return false;
            if(site->second.armed){expected=0xCC;return true;}
            if(stepOff.at(address,owner)){expected=site->second.orig;return true;}
            return false;
        };
        const auto user=bps_.find(address);
        const bool userCurrent=user!=bps_.end() && user->second.originalKnown && !user->second.mappingRetired &&
            softwareBreakpointBindingCurrentLocked(user->second.binding);
        known=(userCurrent && inspect(bps_,Owner::User)) || inspect(networkProbeBps_,Owner::NetworkProbe) ||
            inspect(networkReturnBps_,Owner::NetworkReturn) || inspect(authorizationBps_,Owner::Authorization) ||
            inspect(authorizationReturnBps_,Owner::AuthorizationReturn);
    }
    if(!known)return std::nullopt;
    const auto thread=threads_.find(tid);
    Registers observed{};uint8_t actual=0;
    if(thread==threads_.end() || !ctxReadFull(thread->second,observed) || observed.rip!=address+1 ||
       !readByteRPM(static_cast<HANDLE>(hProcess_),address,actual) || actual!=expected) {
        recordExecutionFailure("Queued breakpoint peer could not prove its suspended replay; target remains paused");
        return false;
    }
    if(!ctxSetRip(thread->second,address))return false;
    return true;
}

debugger_detail::ThreadSuspendAttempt suspendThreadExact(void* raw) {
    using NativeSuspend = LONG (NTAPI*)(HANDLE, PULONG);
    using StatusToError = ULONG (WINAPI*)(LONG);
    static const auto native = reinterpret_cast<NativeSuspend>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSuspendThread"));
    static const auto translate = reinterpret_cast<StatusToError>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
    auto result = debugger_detail::TrySuspendThread(native != nullptr,
        [&](uint32_t& previous) -> int32_t {
            ULONG count = 0;
            const LONG status = native(static_cast<HANDLE>(raw), &count);
            previous = count;
            return status;
        },
        [&](uint32_t& previous, uint32_t& error) {
            const DWORD count = SuspendThread(static_cast<HANDLE>(raw));
            if (count == DWORD(-1)) { error = GetLastError(); return false; }
            previous = count;
            return true;
        });
    if (result.state == debugger_detail::ThreadSuspendState::Failed && result.nativeStatusValid)
        result.error = translate ? translate(static_cast<LONG>(result.nativeStatus)) : ERROR_GEN_FAILURE;
    return result;
}

bool exactThreadHasExited(void* raw, uint32_t tid) {
    const HANDLE handle = static_cast<HANDLE>(raw);
    if (!handle) return false;
    const DWORD wait = WaitForSingleObject(handle, 0);
    if (wait == WAIT_OBJECT_0) return true;
    DWORD status = STILL_ACTIVE;
    const bool queried = GetExitCodeThread(handle, &status) != FALSE;
    if (queried && status != STILL_ACTIVE) return true;
    if (wait == WAIT_TIMEOUT && queried) return false;

    // CREATE_THREAD_DEBUG_INFO guarantees context and suspend rights, not the
    // query/synchronize rights these exit probes require. Reopen only for read
    // access and prove it is the exact retained kernel object: an exited TID
    // alone cannot authorize retiring a recycled thread's suspension/repair.
    using CompareHandles = BOOL (WINAPI*)(HANDLE, HANDLE);
    static const auto compare = []() -> CompareHandles {
        auto module = GetModuleHandleW(L"kernelbase.dll");
        auto result = module ? GetProcAddress(module, "CompareObjectHandles") : nullptr;
        if (!result) {
            module = GetModuleHandleW(L"kernel32.dll");
            result = module ? GetProcAddress(module, "CompareObjectHandles") : nullptr;
        }
        return reinterpret_cast<CompareHandles>(result);
    }();
    if (!tid || !compare) return false;
    const HANDLE query = OpenThread(SYNCHRONIZE | THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    if (!query) return false;
    bool exited = false;
    if (compare(handle, query)) {
        status = STILL_ACTIVE;
        exited = WaitForSingleObject(query, 0) == WAIT_OBJECT_0 ||
            (GetExitCodeThread(query, &status) && status != STILL_ACTIVE);
    }
    CloseHandle(query);
    return exited;
}

static constexpr uint32_t TRAP_FLAG = 0x100;
// ---- arch-aware thread-context access ---------------------------------------
// A 32-bit (WOW64) target's registers live in a WOW64_CONTEXT reached via
// Wow64Get/SetThreadContext; a native 64-bit target uses the normal CONTEXT.
// 32-bit values are zero-extended into the 64-bit Registers fields so the rest of
// the engine (stepping, conditions, UI) is arch-agnostic.

bool Debugger::ctxReadFull(void* hThread, Registers& out) {
    return ctxReadFullForBitness(hThread, isWow64_.load(), out);
}

bool Debugger::ctxReadFullForBitness(void* hThread, bool is32, Registers& out) {
    out = Registers{};
    if (is32) {
        WOW64_CONTEXT c{}; c.ContextFlags = WOW64_CONTEXT_FULL;
        if (!Wow64GetThreadContext((HANDLE)hThread, &c)) return false;
        out.rip = c.Eip; out.rsp = c.Esp; out.rbp = c.Ebp; out.rflags = debugger_detail::CanonicalContextFlags(c.EFlags);
        out.rax = c.Eax; out.rbx = c.Ebx; out.rcx = c.Ecx; out.rdx = c.Edx;
        out.rsi = c.Esi; out.rdi = c.Edi;   // r8-r15 don't exist in 32-bit mode
        return true;
    }
    CONTEXT c{}; c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext((HANDLE)hThread, &c)) return false;
    out.rip = c.Rip; out.rsp = c.Rsp; out.rbp = c.Rbp; out.rflags = debugger_detail::CanonicalContextFlags(c.EFlags);
    out.rax = c.Rax; out.rbx = c.Rbx; out.rcx = c.Rcx; out.rdx = c.Rdx;
    out.rsi = c.Rsi; out.rdi = c.Rdi;
    out.r8  = c.R8;  out.r9  = c.R9;  out.r10 = c.R10; out.r11 = c.R11;
    out.r12 = c.R12; out.r13 = c.R13; out.r14 = c.R14; out.r15 = c.R15;
    return true;
}

bool Debugger::ctxWriteFull(void* hThread, const Registers& r) {
    if (isWow64_.load()) {
        WOW64_CONTEXT c{}; c.ContextFlags = WOW64_CONTEXT_FULL;
        if (!Wow64GetThreadContext((HANDLE)hThread, &c)) return false;   // preserve seg/FP/debug
        c.Eip = (DWORD)r.rip; c.Esp = (DWORD)r.rsp; c.Ebp = (DWORD)r.rbp; c.EFlags = (DWORD)r.rflags;
        c.Eax = (DWORD)r.rax; c.Ebx = (DWORD)r.rbx; c.Ecx = (DWORD)r.rcx; c.Edx = (DWORD)r.rdx;
        c.Esi = (DWORD)r.rsi; c.Edi = (DWORD)r.rdi;
        c.ContextFlags = WOW64_CONTEXT_FULL;
        return Wow64SetThreadContext((HANDLE)hThread, &c) != 0;
    }
    CONTEXT c{}; c.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext((HANDLE)hThread, &c)) return false;
    c.Rip = r.rip; c.Rsp = r.rsp; c.Rbp = r.rbp; c.EFlags = (DWORD)r.rflags;
    c.Rax = r.rax; c.Rbx = r.rbx; c.Rcx = r.rcx; c.Rdx = r.rdx; c.Rsi = r.rsi; c.Rdi = r.rdi;
    c.R8  = r.r8;  c.R9  = r.r9;  c.R10 = r.r10; c.R11 = r.r11;
    c.R12 = r.r12; c.R13 = r.r13; c.R14 = r.r14; c.R15 = r.r15;
    c.ContextFlags = CONTEXT_FULL;
    return SetThreadContext((HANDLE)hThread, &c) != 0;
}

uint64_t Debugger::ctxReadRip(void* hThread) {
    if (isWow64_.load()) {
        WOW64_CONTEXT c{}; c.ContextFlags = WOW64_CONTEXT_CONTROL;
        return Wow64GetThreadContext((HANDLE)hThread, &c) ? (uint64_t)c.Eip : 0;
    }
    CONTEXT c{}; c.ContextFlags = CONTEXT_CONTROL;
    return GetThreadContext((HANDLE)hThread, &c) ? (uint64_t)c.Rip : 0;
}

bool Debugger::ctxSetRip(void* hThread, uint64_t rip) {
    uint32_t ownerTid = 0;
    for (const auto& [tid, handle] : threads_) if (handle == hThread) { ownerTid = tid; break; }
    if (ownerTid) {
        std::lock_guard lock(mtx_);
        pendingInstructionRewinds_[ownerTid] = {hThread, rip}; // allocate before native mutation
    }
    const auto fail = [&]() {
        recordExecutionFailure("instruction-pointer rewind could not be verified; target remains paused and rewind is retained");
        return false;
    };
    if (isWow64_.load()) {
        if (rip > UINT32_MAX) return fail();
        WOW64_CONTEXT context{}; context.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext((HANDLE)hThread, &context)) return fail();
        context.Eip = static_cast<DWORD>(rip);
        if (!Wow64SetThreadContext((HANDLE)hThread, &context)) return fail();
        WOW64_CONTEXT verify{}; verify.ContextFlags = WOW64_CONTEXT_CONTROL;
        if (!Wow64GetThreadContext((HANDLE)hThread, &verify) || verify.Eip != rip) return fail();
    } else {
        CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext((HANDLE)hThread, &context)) return fail();
        context.Rip = rip;
        if (!SetThreadContext((HANDLE)hThread, &context)) return fail();
        CONTEXT verify{}; verify.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext((HANDLE)hThread, &verify) || verify.Rip != rip) return fail();
    }
    if (ownerTid) { std::lock_guard lock(mtx_); pendingInstructionRewinds_.erase(ownerTid); }
    return true;
}

bool Debugger::retryPendingInstructionRewinds() {
    std::vector<std::pair<uint32_t, InstructionRewind>> pending;
    { std::lock_guard lock(mtx_);
      pending.assign(pendingInstructionRewinds_.begin(), pendingInstructionRewinds_.end()); }
    bool complete = true;
    for (const auto& [tid, rewind] : pending) {
        const auto owner = threads_.find(tid);
        if (owner == threads_.end() || owner->second != rewind.thread || exactThreadHasExited(rewind.thread, tid)) {
            // An exited thread's old handle/address grants no authority over a
            // replacement thread or a recycled native handle.
            std::lock_guard lock(mtx_);
            pendingInstructionRewinds_.erase(tid);
            continue;
        }
        complete = ctxSetRip(rewind.thread, rewind.address) && complete;
    }
    return complete;
}

void Debugger::recordExecutionFailure(std::string error) {
    if (executionFailure_.empty()) executionFailure_ = std::move(error);
    std::lock_guard lock(mtx_);
    mutationError_ = executionFailure_;
    commandJournal_.fail(activeExecutionCommand_, DebugCommandError::ExecutionFailed, executionFailure_);
    // A queued operation did not cause this failure and never reached native
    // dispatch. Retire its permission without attributing target repair to it.
    commandJournal_.complete(pendingCommand_.commandId, DebugCommandOutcome::Interrupted,
        DebugCommandError::ExecutionFailed, {}, "native owner failure retired the queued command");
    finishExecutionHistoryLocked(executionFailure_);
    lastEvent_ = executionFailure_;
    ++mutationErrorRevision_;
    if (checkedRunTo_.state == CheckedRunToState::Pending)
        transitionCheckedRunToLocked(CheckedRunToState::Failed, executionFailure_);
    // The queued command was authorized before this failure was visible. It
    // must not silently become permission to resume a failed mutation. Detach
    // keeps its lifecycle priority; a new explicit command can retry afterward.
    if (pendingCommand_.command != Cmd::None && pendingCommand_.command != Cmd::Detach) {
        pendingCommand_ = {};
    }
}

bool Debugger::updateControlFlag(uint32_t tid, uint32_t mask, bool on, const char* operation) {
    const auto thread = threads_.find(tid);
    if (thread == threads_.end()) {
        recordExecutionFailure(std::string(operation) + ": thread no longer exists; target remains paused");
        return false;
    }
    const HANDLE handle = static_cast<HANDLE>(thread->second);
    if (exactThreadHasExited(thread->second, tid)) {
        pendingControlFlagRepairs_.erase((uint64_t{tid} << 32) | mask);
        return true;
    }
    const bool wow64 = isWow64_.load();
    const auto read = [&](uint32_t& flags) {
        if (wow64) {
            WOW64_CONTEXT context{}; context.ContextFlags = WOW64_CONTEXT_CONTROL;
            if (!Wow64GetThreadContext(handle, &context)) return false;
            flags = context.EFlags;
        } else {
            CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL;
            if (!GetThreadContext(handle, &context)) return false;
            flags = context.EFlags;
        }
        return true;
    };
    const auto write = [&](uint32_t flags) {
        if (wow64) {
            WOW64_CONTEXT context{}; context.ContextFlags = WOW64_CONTEXT_CONTROL;
            if (!Wow64GetThreadContext(handle, &context)) return false;
            context.EFlags = flags;
            return Wow64SetThreadContext(handle, &context) != FALSE;
        }
        CONTEXT context{}; context.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(handle, &context)) return false;
        context.EFlags = flags;
        return SetThreadContext(handle, &context) != FALSE;
    };
    const uint64_t repairKey = (uint64_t{tid} << 32) | mask;
    // Publish an exact-handle repair record before any native write. Allocation
    // failure cannot strand an unrecorded TF/RF mutation on an unselected thread.
    pendingControlFlagRepairs_[repairKey] = {thread->second, tid, mask, on};
    const auto result = debugger_detail::UpdateControlBits(mask, on, read, write);
    if (result == debugger_detail::ControlMutationResult::Applied) {
        pendingControlFlagRepairs_.erase(repairKey);
        return true;
    }
    if (exactThreadHasExited(thread->second, tid)) {
        pendingControlFlagRepairs_.erase(repairKey);
        return true;
    }
    const char* reason = result == debugger_detail::ControlMutationResult::ReadFailed ? "context read failed"
        : result == debugger_detail::ControlMutationResult::WriteFailed ? "context write failed (restored)"
        : result == debugger_detail::ControlMutationResult::VerifyFailed ? "context verification failed (restored)"
        : "context mutation and rollback could not be verified";
    recordExecutionFailure(std::string(operation) + ": " + reason + "; target remains paused");
    return false;
}

bool Debugger::retryPendingControlFlags() {
    std::vector<ControlFlagRepair> repairs;
    repairs.reserve(pendingControlFlagRepairs_.size());
    for (const auto& [key, repair] : pendingControlFlagRepairs_) repairs.push_back(repair);
    bool complete = true;
    for (const auto& repair : repairs) {
        const auto owner = threads_.find(repair.tid);
        if (owner == threads_.end() || owner->second != repair.thread ||
            exactThreadHasExited(repair.thread, repair.tid)) {
            pendingControlFlagRepairs_.erase((uint64_t{repair.tid} << 32) | repair.mask);
            continue;
        }
        complete = updateControlFlag(repair.tid, repair.mask, repair.on,
            "repair retained control flags") && complete;
    }
    return complete;
}

bool Debugger::setTrapFlag(uint32_t tid, bool on) {
    const bool applied = updateControlFlag(tid, TRAP_FLAG, on, on ? "enable single step" : "disable single step");
    if (applied && on) captureMemoryAccessStep(tid);
    else if (memoryAccessStep_.tid == tid) memoryAccessStep_ = {};
    return applied;
}

bool Debugger::setResumeFlag(uint32_t tid) {
    return updateControlFlag(tid, 0x10000, true, "resume hardware execution breakpoint");
}

void Debugger::captureContext(uint32_t tid) {
    std::lock_guard<std::mutex> lk(mtx_);
    advanceObservationLocked();
    auto it = threads_.find(tid);
    Registers r;
    const bool read = it != threads_.end() && ctxReadFull(it->second, r);
    if (read) publishRegisterContextLocked(tid, r, true);
    else {
        registersOwner_ = {}; // retain values for inspection, never current pause authority
        lastEvent_ = "Paused register capture failed (error " +
            std::to_string(it == threads_.end() ? ERROR_INVALID_HANDLE : GetLastError()) +
            "); reselect the paused thread to retry";
    }
}

Debugger::StepDecode Debugger::decodeAt(uint64_t va) {
    StepDecode d;
    // 32-bit (WOW64) code must be measured/classified with an x86 decoder.
    IDisassembler* dis = isWow64_.load() ? ownDis32_.get() : ownDis_.get();
    if (!dis) return d;
    uint8_t buf[16] = {0};
    size_t n = readMemoryMasked(va, buf, sizeof(buf));
    if (!n) return d;
    Instruction in;
    if (dis->decodeOne(buf, n, va, in) && in.length && in.length <= n && in.length <= 15) {
        d.valid       = true;
        d.length      = in.length;
        d.isCall      = in.isCall;
        d.isRet       = in.isRet;
        d.isRepString = in.isRepString;
    }
    return d;
}


} // namespace ds
