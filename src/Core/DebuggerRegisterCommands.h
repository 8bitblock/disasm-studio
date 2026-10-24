#pragma once
#include "DebuggerRegisterMutation.h"
#include "DebuggerExecutionPolicy.h"
#include <array>
#include <optional>
#include <string_view>
#include <variant>
#include <vector>

namespace ds {
inline std::optional<DebugRegister> DebugRegisterByName(std::string_view name) noexcept {
    for(size_t i=0;i<kDebugRegisters.size();++i)if(kDebugRegisters[i].low==name)return static_cast<DebugRegister>(i);
    return std::nullopt;
}
struct DebugRegisterCompare { uint64_t value=0, mask=0; };
struct DebugRegisterModule {
    RuntimeVA base{};
    uint64_t size=0, loadGeneration=0;
    friend bool operator==(const DebugRegisterModule&,const DebugRegisterModule&) noexcept = default;
};
struct DebugRegisterScalar { uint64_t value=0; };
enum class DebugRegisterTextEncoding { Bytes, Utf16LE };
struct DebugRegisterText { std::vector<uint8_t> bytes; DebugRegisterTextEncoding encoding=DebugRegisterTextEncoding::Bytes; };
struct DebugRegisterRequest {
    DebugPauseIdentity pause;
    DebugThreadIdentity thread;
    bool is32=false;
    DebugRegister field=DebugRegister::Rax;
    std::variant<DebugRegisterScalar,DebugRegisterText> value;
    std::optional<DebugRegisterCompare> original;
    std::optional<DebugRegisterModule> sourceModule; // optional exact instruction-source incarnation, never a hash
    uint64_t correlation=0; // draft/experiment attempt metadata, never native authority
};
struct DebugRegisterDescription {
    DebugPauseIdentity pause;
    DebugThreadIdentity thread;
    bool is32=false;
    DebugRegister field=DebugRegister::Rax;
    bool text=false;
    DebugRegisterTextEncoding encoding=DebugRegisterTextEncoding::Bytes;
    uint64_t scalar=0;
    size_t byteCount=0;
    std::optional<DebugRegisterCompare> original;
    std::optional<DebugRegisterModule> sourceModule;
    uint64_t correlation=0;
};
inline constexpr size_t kDebugRegisterTextCapacity=64u*1024;
inline constexpr size_t kDebugRegisterTransferredBuffers=256;
struct DebugRegisterValidation {
    DebugCommandError error=DebugCommandError::None;
    DebugRegisterDescription description;
    size_t retainedBytes=0;
    explicit operator bool()const noexcept{return error==DebugCommandError::None;}
};
inline DebugRegisterValidation ValidateDebugRegisterRequest(const DebugRegisterRequest& request) noexcept {
    DebugRegisterValidation result;
    const auto fail=[&](DebugCommandError error){result.error=error;return result;};
    if(!request.pause.valid())return fail(DebugCommandError::InvalidPause);
    if(!request.thread.valid()||request.thread.tid!=request.pause.tid||
        !DebugTargetIdentityMatches(request.thread.target,request.pause.target))return fail(DebugCommandError::ThreadChanged);
    const auto index=static_cast<size_t>(request.field);
    if(index>=kDebugRegisters.size())return fail(DebugCommandError::InvalidRegister);
    if(request.is32&&index>=static_cast<size_t>(DebugRegister::R8))return fail(DebugCommandError::ValueOutOfRange);
    if(request.original&&!request.original->mask)return fail(DebugCommandError::InvalidArgument);
    if(request.sourceModule) {
        const auto& module=*request.sourceModule;
        if(!module.size||!module.loadGeneration||module.size-1>UINT64_MAX-module.base.value()||
            request.pause.rip<module.base.value()||request.pause.rip-module.base.value()>=module.size)
            return fail(DebugCommandError::ModuleChanged);
    }
    if(request.value.valueless_by_exception())return fail(DebugCommandError::InvalidArgument);
    auto& out=result.description;
    out.pause=request.pause;out.thread=request.thread;out.is32=request.is32;out.field=request.field;
    out.original=request.original;out.sourceModule=request.sourceModule;out.correlation=request.correlation;
    if(const auto* scalar=std::get_if<DebugRegisterScalar>(&request.value)) {
        if(request.is32&&scalar->value>UINT32_MAX)return fail(DebugCommandError::ValueOutOfRange);
        out.scalar=scalar->value;
    } else {
        const auto& text=std::get<DebugRegisterText>(request.value);
        if(index<static_cast<size_t>(DebugRegister::Rax))return fail(DebugCommandError::InvalidRegister);
        if(text.bytes.empty()||text.bytes.size()>kDebugRegisterTextCapacity||text.bytes.capacity()>kDebugRegisterTextCapacity||text.bytes.back()!=0)
            return fail(DebugCommandError::InvalidArgument);
        if(text.encoding!=DebugRegisterTextEncoding::Bytes&&text.encoding!=DebugRegisterTextEncoding::Utf16LE)
            return fail(DebugCommandError::InvalidArgument);
        if(text.encoding==DebugRegisterTextEncoding::Utf16LE&&(text.bytes.size()<2||text.bytes.size()%2||text.bytes[text.bytes.size()-2]!=0))
            return fail(DebugCommandError::InvalidArgument);
        out.text=true;out.encoding=text.encoding;out.byteCount=text.bytes.size();result.retainedBytes=text.bytes.capacity();
    }
    return result;
}
enum class DebugRegisterBufferOwnership { None, RetainedForRepair, TransferredToTarget, Released, ProcessExited };
struct DebugRegisterReport {
    DebugThreadIdentity thread;
    DebugPauseIdentity pause;
    bool is32=false;
    DebugRegister field=DebugRegister::Rax;
    Registers before,observed;
    bool beforeValid=false,observedValid=false;
    DebugRegisterMutationPhase phase=DebugRegisterMutationPhase::Empty;
    bool contextRepairPending=false,allocationRepairPending=false;
    std::optional<RuntimeVA> buffer;
    size_t bufferBytes=0;
    DebugRegisterBufferOwnership bufferOwnership=DebugRegisterBufferOwnership::None;
    uint64_t memoryObservationRevision=0;
};
inline bool DebugRegisterReportSettled(const DebugRegisterReport& report) noexcept {
    if(static_cast<size_t>(report.field)>=kDebugRegisters.size())return false;
    if(report.is32&&static_cast<size_t>(report.field)>=static_cast<size_t>(DebugRegister::R8))return false;
    if(report.bufferBytes>kDebugRegisterTextCapacity)return false;
    switch(report.bufferOwnership) {
    case DebugRegisterBufferOwnership::None: case DebugRegisterBufferOwnership::RetainedForRepair:
    case DebugRegisterBufferOwnership::TransferredToTarget: case DebugRegisterBufferOwnership::Released:
    case DebugRegisterBufferOwnership::ProcessExited: break;
    default:return false;
    }
    switch(report.phase) {
    case DebugRegisterMutationPhase::Empty: case DebugRegisterMutationPhase::Applied:
    case DebugRegisterMutationPhase::Restored: case DebugRegisterMutationPhase::Cancelled:
    case DebugRegisterMutationPhase::ThreadExited: break;
    default:return false;
    }
    if(report.contextRepairPending||report.allocationRepairPending||report.phase==DebugRegisterMutationPhase::Recovering)
        return false;
    if(report.observedValid&&(!report.beforeValid||!report.thread.valid()||!report.pause.valid()||
        report.pause.tid!=report.thread.tid||!DebugTargetIdentityMatches(report.pause.target,report.thread.target)||
        report.pause.rip!=report.observed.rip))return false;
    if(report.phase==DebugRegisterMutationPhase::Applied&&(!report.beforeValid||!report.observedValid))return false;
    if(report.phase==DebugRegisterMutationPhase::Restored&&(!report.beforeValid||!report.observedValid||report.observed!=report.before))return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::RetainedForRepair)return false;
    if(report.bufferOwnership!=DebugRegisterBufferOwnership::None&&(!report.buffer||!report.bufferBytes))return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::None&&(report.buffer||report.bufferBytes))return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget&&report.phase!=DebugRegisterMutationPhase::Applied)return false;
    if(report.phase==DebugRegisterMutationPhase::Applied&&report.buffer&&report.bufferOwnership!=DebugRegisterBufferOwnership::TransferredToTarget)return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::ProcessExited&&report.phase!=DebugRegisterMutationPhase::ThreadExited)return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget&&
        report.observed.*kDebugRegisters[static_cast<size_t>(report.field)].f!=report.buffer->value())return false;
    if(report.bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget&&report.is32&&report.buffer->value()>UINT32_MAX)return false;
    if(report.phase==DebugRegisterMutationPhase::ThreadExited&&(!report.thread.valid()||!report.beforeValid||report.observedValid))return false;
    return report.phase!=DebugRegisterMutationPhase::Prepared;
}
} // namespace ds
