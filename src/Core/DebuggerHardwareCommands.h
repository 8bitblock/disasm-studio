#pragma once
#include "DebuggerSoftwareBreakpointCommands.h"
#include "DebuggerExecutionPolicy.h"
#include <array>
#include <optional>
#include <variant>

namespace ds {
enum class HwKind { Execute, Write, ReadWrite };
struct DebugHardwareBreakpointId {
    uint64_t creationCommand = 0;
    bool valid() const noexcept { return creationCommand != 0; }
    friend bool operator==(const DebugHardwareBreakpointId&, const DebugHardwareBreakpointId&) noexcept = default;
};
struct DebugHardwareBreakpointSpec {
    RuntimeVA address{};
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    HwKind kind = HwKind::Execute;
    uint8_t size = 1;
    friend bool operator==(const DebugHardwareBreakpointSpec&, const DebugHardwareBreakpointSpec&) noexcept = default;
};
// DR6 is observation evidence, not desired breakpoint configuration. A native
// configuration write may clear it even when Windows accepted the write. Keep
// the exact pre-write owner and slot provenance until that thread's next event.
struct DebugHardwareCauseSlot {
    DebugHardwareBreakpointId breakpoint;
    uint64_t configurationRevision = 0, actionGeneration = 0;
    DebugHardwareBreakpointSpec specification;
    bool known = false, actionOwner = false, internalEntryOwner = false, internalSyscallOwner = false;
    friend bool operator==(const DebugHardwareCauseSlot&,const DebugHardwareCauseSlot&) noexcept = default;
};
struct DebugHardwareCause {
    DebugSessionAuthority session;
    DebugThreadIdentity thread;
    uint64_t stopGeneration = 0, rawStatus = 0, control = 0;
    std::array<uint64_t,4> addresses{};
    std::array<DebugHardwareCauseSlot,4> slots{};
};
struct DebugHardwareEventEvidence {
    DebugSessionAuthority session;
    DebugThreadIdentity thread;
    uint64_t nativeStatus = 0, effectiveStatus = 0;
    std::optional<DebugHardwareCause> observed; // immutable native cause, including a failed clear
    std::optional<DebugHardwareCause> retained;
    uint8_t userSlots = 0, actionSlots = 0, entrySlots = 0, syscallSlots = 0, retiredSlots = 0, unknownSlots = 0;
    bool unmatchedStatus = false, complete = false;
    bool unmatched() const noexcept { return retiredSlots || unknownSlots || unmatchedStatus; }
};
struct DebugHardwareBreakpointCreate { DebugHardwareBreakpointSpec specification; };
struct DebugHardwareBreakpointReplace {
    DebugHardwareBreakpointId breakpoint;
    uint64_t configurationRevision = 0;
    DebugHardwareBreakpointSpec specification;
};
struct DebugHardwareBreakpointRemove {
    DebugHardwareBreakpointId breakpoint;
    uint64_t configurationRevision = 0;
};
using DebugHardwareBreakpointEdit = std::variant<DebugHardwareBreakpointCreate,
    DebugHardwareBreakpointReplace,DebugHardwareBreakpointRemove>;
struct DebugHardwareBreakpointRequest {
    DebugSessionAuthority session;
    std::optional<DebugHeldStopIdentity> heldStop;
    DebugHardwareBreakpointEdit edit;
    bool is32 = false;
    uint64_t correlation = 0; // matching only, never native authority
};
inline constexpr size_t kDebugHardwareCommandQueueLimit = 32;
inline constexpr size_t kDebugHardwareThreadLimit = 4096;
inline bool DebugHardwareSpecificationValid(const DebugHardwareBreakpointSpec& spec,bool is32) noexcept {
    if (spec.kind!=HwKind::Execute&&spec.kind!=HwKind::Write&&spec.kind!=HwKind::ReadWrite) return false;
    if (spec.kind==HwKind::Execute&&spec.size!=1) return false;
    if (!debugger_detail::ValidHardwareBreakpoint(spec.address.value(),spec.kind==HwKind::Execute,spec.size,is32)) return false;
    if (const auto* module=std::get_if<DebugBreakpointModule>(&spec.binding)) {
        if (!module->contains(spec.address) || spec.size>module->size-(spec.address.value()-module->base.value())) return false;
    }
    return true;
}
inline DebugCommandError ValidateDebugHardwareBreakpointRequest(const DebugHardwareBreakpointRequest& request) noexcept {
    if (!request.session.valid() || (request.heldStop &&
        (!request.heldStop->valid() || request.heldStop->session!=request.session))) return DebugCommandError::InvalidArgument;
    return std::visit([&](const auto& edit) {
        if constexpr (requires { edit.breakpoint; })
            if (!edit.breakpoint.valid() || !edit.configurationRevision) return DebugCommandError::InvalidArgument;
        if constexpr (requires { edit.specification; })
            if (!DebugHardwareSpecificationValid(edit.specification,request.is32)) return DebugCommandError::InvalidArgument;
        return DebugCommandError::None;
    },request.edit);
}
enum class DebugHardwareBreakpointOperation { Create, Replace, Remove };
enum class DebugHardwareBreakpointEffect { NotAttempted, Unchanged, Applied, VerifiedRestored, RecoveryRequired, TargetExited, VerifiedCleared };
struct DebugHardwareBreakpointReport {
    DebugSessionAuthority session;
    DebugHardwareBreakpointOperation operation = DebugHardwareBreakpointOperation::Create;
    DebugHardwareBreakpointId breakpoint;
    DebugHardwareBreakpointSpec specification;
    uint64_t configurationRevision = 0;
    size_t capturedThreads = 0, verifiedThreads = 0, exitedThreads = 0;
    size_t retainedCauseThreads = 0; // raw DR6 transferred before its verified clear
    DebugThreadIdentity failedThread;
    DebugHardwareBreakpointEffect effect = DebugHardwareBreakpointEffect::NotAttempted;
    bool attempted = false, present = false, exactThreadSet = false;
};
inline bool DebugHardwareBreakpointReportSettled(const DebugHardwareBreakpointReport& report) noexcept {
    if(report.operation!=DebugHardwareBreakpointOperation::Create&&report.operation!=DebugHardwareBreakpointOperation::Replace&&report.operation!=DebugHardwareBreakpointOperation::Remove)return false;
    switch(report.effect) {
    case DebugHardwareBreakpointEffect::NotAttempted:case DebugHardwareBreakpointEffect::Unchanged:
    case DebugHardwareBreakpointEffect::Applied:case DebugHardwareBreakpointEffect::VerifiedRestored:
    case DebugHardwareBreakpointEffect::RecoveryRequired:case DebugHardwareBreakpointEffect::TargetExited:
    case DebugHardwareBreakpointEffect::VerifiedCleared:break;
    default:return false;
    }
    if (!report.session.valid() || report.effect==DebugHardwareBreakpointEffect::RecoveryRequired ||
        report.capturedThreads>kDebugHardwareThreadLimit || report.retainedCauseThreads>report.capturedThreads || report.verifiedThreads>report.capturedThreads ||
        report.exitedThreads>report.capturedThreads-report.verifiedThreads) return false;
    if (report.present && (!report.breakpoint.valid()||!report.configurationRevision)) return false;
    if (report.effect==DebugHardwareBreakpointEffect::Applied || report.effect==DebugHardwareBreakpointEffect::VerifiedRestored || report.effect==DebugHardwareBreakpointEffect::VerifiedCleared) {
        if (!report.attempted || !report.exactThreadSet || !report.capturedThreads ||
            report.verifiedThreads+report.exitedThreads!=report.capturedThreads) return false;
    }
    if (report.effect==DebugHardwareBreakpointEffect::Applied &&
        (report.operation==DebugHardwareBreakpointOperation::Remove ? report.present : !report.present)) return false;
    if (report.effect==DebugHardwareBreakpointEffect::NotAttempted && report.attempted) return false;
    if (report.effect==DebugHardwareBreakpointEffect::VerifiedCleared && report.present) return false;
    if (report.effect==DebugHardwareBreakpointEffect::TargetExited && (!report.attempted||!report.exactThreadSet||
        !report.capturedThreads||report.verifiedThreads||report.exitedThreads!=report.capturedThreads)) return false;
    return true;
}
} // namespace ds
