#pragma once
#include "DebuggerHardwareCommands.h"
#include <array>
#include <span>

namespace ds::debugger_detail {
// The transaction owns the four address registers and their enable/kind/length
// fields. Native adapters submit the captured remaining DR7/DR6 bits, but
// Windows may normalize reserved/OS-controlled bits. Verify all supported DR6
// causes (B0-B3, BD, BS, BT); no match claim is made for reserved bits, RTM or
// bus-lock status managed by the OS. This debugger does not enable those modes.
inline constexpr uint64_t kHardwareControlMask = UINT64_C(0xffff00ff);
inline constexpr uint64_t kHardwareStatusMask = UINT64_C(0x0000e00f);
struct HardwareContext {
    std::array<uint64_t,4> address{};
    uint64_t control = 0, status = 0;
    friend bool operator==(const HardwareContext&,const HardwareContext&) noexcept = default;
};
inline bool HardwareContextMatches(const HardwareContext& a,const HardwareContext& b) noexcept {
    return a.address==b.address && ((a.control^b.control)&kHardwareControlMask)==0 &&
        ((a.status^b.status)&kHardwareStatusMask)==0;
}
struct HardwareThreadMutation {
    DebugThreadIdentity thread;
    void* handle = nullptr; // original duplicated object, never a TID lookup
    HardwareContext before, desired;
    uint64_t capturedStatus = 0;
    size_t causeIndex = kDebugHardwareThreadLimit;
    bool causeTransferred = false;
    bool attempted = false, pending = false, verified = false, exited = false;
};
enum class HardwareMutationResult { Applied, VerifiedRestored, RecoveryRequired };
template<class Read> bool HardwareRead(Read& read,void* handle,HardwareContext& result) noexcept {
    try {return read(handle,result);}catch(...){return false;}
}
template<class Write> bool HardwareWrite(Write& write,void* handle,const HardwareContext& value) noexcept {
    try {return write(handle,value);}catch(...){return false;}
}
template<class Exited> bool HardwareExited(Exited& exited,void* handle,DebugThreadIdentity thread) noexcept {
    try {return exited(handle,thread);}catch(...){return false;}
}

// The event owner consumes all supported DR6 causes once, including BS from
// an ordinary single step. Leaving BS behind made a later hardware removal
// try to preserve that already-consumed status; Windows reports zero status
// once debug registers are disabled. Keep the captured cause for dispatch and
// verify the clear, without changing any breakpoint address/control field.
template<class Read,class Write>
bool ClearCapturedHardwareStatus(void* handle,const HardwareContext& captured,Read&& read,Write&& write) noexcept {
    if(!(captured.status&kHardwareStatusMask))return true;
    auto desired=captured;desired.status=0;
    if(!HardwareWrite(write,handle,desired))return false;
    HardwareContext after;
    return HardwareRead(read,handle,after)&&HardwareContextMatches(after,desired);
}

template<class Read,class Write>
bool ReadAndClearHardwareStatus(void* handle,Read&& read,Write&& write,uint64_t& status,
    HardwareContext* captured = nullptr, bool* capturedValid = nullptr) noexcept {
    status=0;
    if(capturedValid)*capturedValid=false;
    HardwareContext before;
    if(!HardwareRead(read,handle,before))return false;
    if(captured)*captured=before;
    if(capturedValid)*capturedValid=true;
    status=before.status;
    return ClearCapturedHardwareStatus(handle,before,read,write);
}

// Every row's original/desired context and duplicate handle must already exist.
// The caller publishes this retained owner before entering either operation.
// Production adapters cannot allocate. A fault adapter exception is a refusal,
// never an implicit restoration or original-thread exit.
template<class Read,class Write,class Exited>
bool RestoreHardwareMutation(std::span<HardwareThreadMutation> rows,
    bool desired,Read&& read,Write&& write,Exited&& exited) noexcept {
    bool complete=true;
    for(size_t i=rows.size();i--;) {
        auto& row=rows[i];if(!row.pending)continue;
        if(HardwareExited(exited,row.handle,row.thread)) {row.pending=false;row.exited=true;row.verified=false;continue;}
        const auto& expected=desired?row.desired:row.before;
        row.attempted=true;
        const bool written=HardwareWrite(write,row.handle,expected);
        HardwareContext observed;
        const bool observedValid=HardwareRead(read,row.handle,observed);
        if(written&&observedValid&&HardwareContextMatches(observed,expected)) {
            row.pending=false;row.verified=true;
        } else complete=false;
    }
    return complete;
}
template<class Read,class Write,class Exited>
HardwareMutationResult ApplyHardwareMutation(std::span<HardwareThreadMutation> rows,
    bool required,Read&& read,Write&& write,Exited&& exited) noexcept {
    // Required inheritance/unload/cleanup may only recover toward the requested
    // configuration. Restoring an unloaded mapping's old address is not repair.
    for(auto& row:rows) {
        if(row.exited||HardwareExited(exited,row.handle,row.thread)) {row.exited=true;row.verified=false;continue;}
        row.attempted=row.pending=true;row.verified=false;
        const bool written=HardwareWrite(write,row.handle,row.desired);
        HardwareContext observed;
        const bool observedValid=HardwareRead(read,row.handle,observed);
        if(written&&observedValid&&HardwareContextMatches(observed,row.desired)) {
            row.verified=true;
            if(required)row.pending=false;
            continue;
        }
        if(required) {
            // All remaining live rows still owe this desired installation.
            bool reached=false;
            for(auto& later:rows) {
                if(&later==&row)reached=true;
                if(reached&&!later.exited) {later.pending=true;later.verified=false;}
            }
            return HardwareMutationResult::RecoveryRequired;
        }
        for(auto& previous:rows)if(previous.attempted)previous.verified=false;
        return RestoreHardwareMutation(rows,false,read,write,exited)?
            HardwareMutationResult::VerifiedRestored:HardwareMutationResult::RecoveryRequired;
    }
    for(auto& row:rows)row.pending=false;
    return HardwareMutationResult::Applied;
}
} // namespace ds::debugger_detail

namespace ds {
// Fixed native boundary copied into retained preparation/repair. Production
// callbacks allocate no storage, never throw, and keep handles with this owner.
struct NativeHardwareApi {
    void* (*duplicate)(void*) = nullptr;
    void (*close)(void*) = nullptr;
    bool (*read)(void*, debugger_detail::HardwareContext&) = nullptr;
    bool (*write)(void*, const debugger_detail::HardwareContext&) = nullptr;
    bool (*threadExited)(void*, uint32_t) = nullptr;
    bool (*processExited)(void*) = nullptr;
};
}
