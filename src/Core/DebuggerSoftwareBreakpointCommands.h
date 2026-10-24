#pragma once
#include "DebuggerCommand.h"
#include "DebuggerThreadCommands.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace ds {

// Minted from the admitted creation row, never recovered from an address/hash.
// The command journal's monotonically increasing IDs never reset on attach.
struct DebugSoftwareBreakpointId {
    uint64_t creationCommand = 0;
    uint32_t creationRow = 0; // one based; zero is not an owned record
    RuntimeVA address{}; // index hint only; consumers also compare the full unique ID
    bool valid() const noexcept { return creationCommand && creationRow; }
    friend bool operator==(const DebugSoftwareBreakpointId&, const DebugSoftwareBreakpointId&) noexcept = default;
};

struct DebugBreakpointModule {
    RuntimeVA base{};
    uint64_t size = 0, loadGeneration = 0;
    bool contains(RuntimeVA address) const noexcept {
        return loadGeneration && size && address.value() >= base.value() &&
            address.value() - base.value() < size;
    }
    friend bool operator==(const DebugBreakpointModule&, const DebugBreakpointModule&) noexcept = default;
};
// This is explicit process-address authority. Region/byte observations can
// refuse a changed site; they cannot identify an external private allocation.
struct DebugBreakpointProcessAddress {
    friend bool operator==(const DebugBreakpointProcessAddress&, const DebugBreakpointProcessAddress&) noexcept = default;
};
using DebugBreakpointBinding = std::variant<DebugBreakpointModule, DebugBreakpointProcessAddress>;

struct DebugSoftwareBreakpointCreate {
    RuntimeVA address{};
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    std::string condition;
    uint32_t everyN = 0;
    bool enabled = true;
    std::optional<uint8_t> expectedLogicalByte; // absent means explicit current-address intent
};
struct DebugSoftwareBreakpointRemove { DebugSoftwareBreakpointId breakpoint; };
struct DebugSoftwareBreakpointEnabled { DebugSoftwareBreakpointId breakpoint; bool enabled = true; };
struct DebugSoftwareBreakpointCondition { DebugSoftwareBreakpointId breakpoint; std::string condition; };
struct DebugSoftwareBreakpointEveryN { DebugSoftwareBreakpointId breakpoint; uint32_t everyN = 0; };
using DebugSoftwareBreakpointEdit = std::variant<DebugSoftwareBreakpointCreate,
    DebugSoftwareBreakpointRemove, DebugSoftwareBreakpointEnabled,
    DebugSoftwareBreakpointCondition, DebugSoftwareBreakpointEveryN>;

struct DebugSoftwareBreakpointRequest {
    DebugSessionAuthority session;
    std::vector<DebugSoftwareBreakpointEdit> edits; // exact FIFO order, including repeated IDs
    uint64_t correlation = 0; // result matching only, never ownership
    std::optional<DebugHeldStopIdentity> heldStop; // required when prepared from a held native event
};
struct DebugSoftwareBreakpointDescription {
    DebugSessionAuthority session;
    size_t rowCount = 0;
    uint64_t correlation = 0;
    std::optional<DebugHeldStopIdentity> heldStop;
};
inline constexpr size_t kDebugSoftwareBreakpointMaxRows = 64;
inline constexpr size_t kDebugSoftwareBreakpointMaxQueuedRows = 1024;
inline constexpr size_t kDebugSoftwareBreakpointMaxCondition = 4096;
inline constexpr size_t kDebugSoftwareBreakpointMaxRequestBytes = 512u * 1024u;
inline constexpr size_t kDebugSoftwareBreakpointMaxQueuedBytes = 4u * 1024u * 1024u;
inline constexpr size_t kDebugSoftwareBreakpointMaxRecords = 65536;

struct DebugSoftwareBreakpointValidation {
    DebugCommandError error = DebugCommandError::InvalidArgument;
    DebugSoftwareBreakpointDescription description;
    size_t payloadBytes = 0;
    explicit operator bool() const noexcept { return error == DebugCommandError::None; }
};
inline DebugSoftwareBreakpointValidation ValidateDebugSoftwareBreakpointRequest(
    const DebugSoftwareBreakpointRequest& request) noexcept {
    DebugSoftwareBreakpointValidation result;
    if (!request.session.valid() || request.edits.empty() ||
        request.edits.size() > kDebugSoftwareBreakpointMaxRows ||
        request.edits.capacity() > kDebugSoftwareBreakpointMaxRequestBytes / sizeof(DebugSoftwareBreakpointEdit))
        return result;
    if (request.heldStop && (!request.heldStop->valid() || request.heldStop->session != request.session))
        return result;
    result.payloadBytes = request.edits.capacity() * sizeof(DebugSoftwareBreakpointEdit);
    for (const auto& edit : request.edits) {
        const bool valid = std::visit([&](const auto& operation) {
            if constexpr (requires { operation.address; }) {
                if (const auto* module = std::get_if<DebugBreakpointModule>(&operation.binding);
                    module && !module->contains(operation.address)) return false;
            } else if (!operation.breakpoint.valid()) return false;
            if constexpr (requires { operation.condition; }) {
                if (operation.condition.size() > kDebugSoftwareBreakpointMaxCondition ||
                    operation.condition.find('\0') != std::string::npos ||
                    operation.condition.capacity() > kDebugSoftwareBreakpointMaxRequestBytes - result.payloadBytes)
                    return false;
                result.payloadBytes += operation.condition.capacity();
            }
            return true;
        }, edit);
        if (!valid) return result;
    }
    result.description = {request.session,request.edits.size(),request.correlation,request.heldStop};
    result.error = DebugCommandError::None;
    return result;
}

enum class DebugSoftwareBreakpointOperation { Create, Remove, Enabled, Condition, EveryN };
// Shared means an internal owner mediates the physical trap; physicalByteKnown
// separately reports the byte observed at the receipt boundary.
enum class DebugSoftwareBreakpointPhysical { Unknown, Armed, Parked, Shared, Disabled, Removed, MappingRetired };
enum class DebugSoftwareBreakpointEffect {
    NotAttempted, Unchanged, Applied, VerifiedRestored, RecoveryRequired, MappingRetired, TargetExited
};
struct DebugSoftwareBreakpointRowResult {
    DebugSoftwareBreakpointOperation operation = DebugSoftwareBreakpointOperation::Create;
    DebugSoftwareBreakpointId breakpoint;
    RuntimeVA address{};
    DebugCommandError error = DebugCommandError::None;
    DebugSoftwareBreakpointEffect effect = DebugSoftwareBreakpointEffect::NotAttempted;
    DebugSoftwareBreakpointPhysical physical = DebugSoftwareBreakpointPhysical::Unknown;
    uint64_t configurationRevision = 0;
    bool addressKnown = false, attempted = false, present = false, enabled = false;
    bool originalKnown = false, physicalByteKnown = false;
    uint8_t original = 0, physicalByte = 0;
    uint32_t nativeFailures = 0;
};
struct DebugSoftwareBreakpointReport {
    size_t rowCount = 0, completedRows = 0;
    std::array<DebugSoftwareBreakpointRowResult,kDebugSoftwareBreakpointMaxRows> rows{};
};
inline bool DebugSoftwareBreakpointReportSettled(const DebugSoftwareBreakpointReport& report) noexcept {
    if (!report.rowCount || report.rowCount > report.rows.size() || report.completedRows > report.rowCount) return false;
    for (size_t i = 0; i < report.rowCount; ++i) {
        const auto& row = report.rows[i];
        if (row.effect == DebugSoftwareBreakpointEffect::RecoveryRequired) return false;
        if (i < report.completedRows && row.effect == DebugSoftwareBreakpointEffect::NotAttempted) return false;
        if (i >= report.completedRows && row.effect != DebugSoftwareBreakpointEffect::NotAttempted) return false;
        if (row.present && (!row.breakpoint.valid() || !row.addressKnown || !row.configurationRevision)) return false;
        if ((row.physical == DebugSoftwareBreakpointPhysical::Armed ||
             row.physical == DebugSoftwareBreakpointPhysical::Parked ||
             row.physical == DebugSoftwareBreakpointPhysical::Shared) && (!row.present || !row.enabled || !row.originalKnown))
            return false;
        if (row.physical == DebugSoftwareBreakpointPhysical::Disabled && (!row.present || row.enabled)) return false;
        if ((row.physical == DebugSoftwareBreakpointPhysical::Removed ||
             row.physical == DebugSoftwareBreakpointPhysical::MappingRetired) && row.present) return false;
        if (row.effect == DebugSoftwareBreakpointEffect::Applied && (!row.attempted || !row.addressKnown)) return false;
    }
    return true;
}
} // namespace ds
