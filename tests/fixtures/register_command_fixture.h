#pragma once
#include "Core/Debugger.h"
#include <chrono>
#include <stdexcept>
#include <thread>

namespace ds::test {
// Test-only waiting adapter. Production uses submit/observe; a positive test
// result means terminal verified success, never merely queue admission.
inline DebugRegisterRequest RegisterRequest(Debugger& debugger, DebugPauseIdentity pause,
    std::string_view name, uint64_t value) {
    DebugRegisterRequest request;request.pause=pause;request.is32=debugger.snapshot().is32;
    request.field=DebugRegisterByName(name).value_or(DebugRegister::Count);
    request.value=DebugRegisterScalar{value};request.thread={pause.target,pause.tid,0};
    for(const auto& thread:debugger.snapshot().threads)if(thread.tid==pause.tid)request.thread=thread.identity(pause.target);
    return request;
}
template<class Service=std::nullptr_t>
DebugCommandResult CompleteRegister(Debugger& debugger, DebugRegisterRequest request,
    DebugCommandObservation* output=nullptr, Service service=nullptr) {
    if(output)*output={};
    const auto admitted=debugger.submit(std::move(request));
    if(!admitted)return {DebugCommandStatus::Rejected,admitted.error};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(10);
    for(;;) {
        if constexpr(!std::is_same_v<Service,std::nullptr_t>)service();
        const auto receipt=debugger.observe(admitted.id);
        if(receipt.terminal()) {
            if(!receipt.registerResult||!DebugRegisterReportSettled(*receipt.registerResult))
                throw std::runtime_error("register fixture received an incoherent terminal report");
            if(output)*output=receipt;
            return {receipt.outcome==DebugCommandOutcome::Succeeded?DebugCommandStatus::Applied:DebugCommandStatus::Failed,
                receipt.error,receipt.effect==DebugCommandEffect::VerifiedRestored};
        }
        if(receipt.phase==DebugCommandPhase::Expired||std::chrono::steady_clock::now()>=deadline) {
            (void)debugger.cancel(admitted.id);
            // A negative assertion must never pass because a request timed out
            // or its active owner/report disappeared.
            throw std::runtime_error("register fixture did not observe terminal completion within 10 seconds");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
}
inline void RegisterObservation(const DebugCommandObservation& receipt,PausedRegisterSnapshot& out) {
    out={};if(!receipt.registerResult||!receipt.registerResult->observedValid)return;
    const auto& report=*receipt.registerResult;out.pause=report.pause;out.thread=report.thread;
    out.target=report.thread.target;out.tid=report.thread.tid;out.is32=report.is32;out.regs=report.observed;
    out.eax=static_cast<uint32_t>(out.regs.rax);out.al=static_cast<uint8_t>(out.regs.rax);
    out.memoryObservationRevision=report.memoryObservationRevision;
}
inline DebugCommandResult WriteRegister(Debugger& debugger,DebugPauseIdentity pause,std::string_view name,uint64_t value) {
    return CompleteRegister(debugger,RegisterRequest(debugger,pause,name,value));
}
inline DebugCommandResult WriteAccumulator(Debugger& debugger,DebugPauseIdentity pause,uint64_t original,
    uint64_t mask,uint64_t value,PausedRegisterSnapshot& observed) {
    observed={};auto request=RegisterRequest(debugger,pause,"rax",value);request.original=DebugRegisterCompare{original,mask};
    DebugCommandObservation receipt;const auto result=CompleteRegister(debugger,std::move(request),&receipt);
    RegisterObservation(receipt,observed);return result;
}
inline bool WriteRegisterText(Debugger& debugger,DebugPauseIdentity pause,std::string_view name,
    const std::vector<uint8_t>& bytes,uint64_t& address,std::string* error=nullptr) {
    address=0;if(error)error->clear();auto request=RegisterRequest(debugger,pause,name,0);
    request.value=DebugRegisterText{bytes,DebugRegisterTextEncoding::Bytes};
    DebugCommandObservation receipt;const auto result=CompleteRegister(debugger,std::move(request),&receipt);
    if(receipt.registerResult&&receipt.registerResult->buffer&&
        receipt.registerResult->bufferOwnership==DebugRegisterBufferOwnership::TransferredToTarget)
        address=receipt.registerResult->buffer->value();
    if(!result&&error)*error=DebugCommandErrorText(result.error);
    return static_cast<bool>(result);
}
} // namespace ds::test
