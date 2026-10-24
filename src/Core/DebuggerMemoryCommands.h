#pragma once
#include "DebuggerCommand.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <variant>
#include <vector>

namespace ds {

using DebugMemoryAuthority = std::variant<DebugSessionAuthority, DebugPauseIdentity>;

enum class DebugMemoryWritePolicy { Immediate, Provisional };
struct DebugMemoryModuleIdentity {
    RuntimeVA base{};
    uint64_t size = 0;
    uint64_t loadGeneration = 0;
    friend bool operator==(const DebugMemoryModuleIdentity&, const DebugMemoryModuleIdentity&) noexcept = default;
};
struct DebugMemoryWriteSpan {
    RuntimeVA address{};
    std::vector<uint8_t> bytes;
    bool allowProtectionChange = false;
    // Complete logical bytes immediately before this row. Earlier successful
    // rows in the same ordered request have already taken effect.
    std::optional<std::vector<uint8_t>> expectedOriginal;
    std::optional<DebugMemoryModuleIdentity> module;
    // A module-relative pointer chain may end outside its source image. This
    // validates that source incarnation without claiming a stable allocation
    // or that the pointer still has the previously sampled value.
    std::optional<DebugMemoryModuleIdentity> resolutionModule;
};
struct DebugMemoryWriteRequest {
    DebugMemoryAuthority authority;
    DebugMemoryWritePolicy policy = DebugMemoryWritePolicy::Immediate;
    std::vector<DebugMemoryWriteSpan> spans;
    uint64_t correlation = 0; // result matching only; never ownership
};
// This small value enters the bounded journal. Owned byte payloads leave the
// queue when execution settles; terminal entries never retain those payloads.
struct DebugMemoryWriteDescription {
    DebugMemoryAuthority authority;
    DebugMemoryWritePolicy policy = DebugMemoryWritePolicy::Immediate;
    size_t spanCount = 0, requestedBytes = 0;
    uint64_t correlation = 0;
};

inline constexpr size_t kDebugMemoryMaxSpans = 64;
inline constexpr size_t kDebugMemoryMaxSpanBytes = 16u * 1024u * 1024u;
inline constexpr size_t kDebugMemoryMaxPayloadBytes = 32u * 1024u * 1024u;

enum class DebugMemoryRowEffect {
    NotAttempted, Prepared, VerifiedCommitted, VerifiedRestored,
    ChangedOrUnknown, RecoveryRequired, TargetExited
};
enum class DebugMemoryObservedBytes { Unknown, Original, Replacement, Other };
enum class DebugMemoryObservationBoundary { None, SpanPreparation, TransactionRollback };
struct DebugMemoryRowResult {
    RuntimeVA address{};
    size_t requestedBytes = 0;
    size_t committedBytes = 0; // whole verified span or zero; never a native partial count
    size_t observedChangedBytes = 0; // meaningful only with complete original and observation
    DebugMemoryRowEffect effect = DebugMemoryRowEffect::NotAttempted;
    DebugMemoryObservedBytes observed = DebugMemoryObservedBytes::Unknown;
    DebugCommandError error = DebugCommandError::None;
    uint32_t nativeFailures = 0;
    bool attempted = false;
    bool originalKnown = false;
    bool observedComplete = false;
    // Logical evidence above accounts for displaced breakpoint bytes. Native
    // evidence stays separate when a superseding physical byte prevents that
    // logical interpretation from being established completely.
    DebugMemoryObservedBytes physicalObserved = DebugMemoryObservedBytes::Unknown;
    size_t physicalObservedChangedBytes = 0;
    bool physicalObservedComplete = false;
    // A commit freezes the verified preparation observation; it does not claim
    // a later post-FILE read. Rollback observations use the transaction original.
    DebugMemoryObservationBoundary observationBoundary = DebugMemoryObservationBoundary::None;
};
// Allocated before queue admission, filled by the owner, then published once as
// shared const storage. The owner relinquishes its mutable reference on publish.
// Receipt copies therefore do not allocate or retain the command byte payload.
struct DebugMemoryWriteReport {
    size_t rowCount = 0;
    std::array<DebugMemoryRowResult, kDebugMemoryMaxSpans> rows{};
    bool filePublicationApplied = false;
    bool originalProcessExited = false;
};

inline bool DebugMemoryReportSettled(const DebugMemoryWriteReport& report) noexcept {
    if (!report.rowCount || report.rowCount > report.rows.size()) return false;
    for (size_t i = 0; i < report.rowCount; ++i) {
        const auto& row = report.rows[i];
        if (!row.requestedBytes || row.effect == DebugMemoryRowEffect::Prepared ||
            row.effect == DebugMemoryRowEffect::RecoveryRequired) return false;
        if (row.committedBytes && (row.effect != DebugMemoryRowEffect::VerifiedCommitted ||
                                  row.committedBytes != row.requestedBytes)) return false;
        if (row.observedComplete == (row.observed == DebugMemoryObservedBytes::Unknown)) return false;
        if (row.physicalObservedComplete == (row.physicalObserved == DebugMemoryObservedBytes::Unknown)) return false;
        if (row.observedChangedBytes > row.requestedBytes || row.physicalObservedChangedBytes > row.requestedBytes) return false;
        if ((!row.originalKnown || !row.observedComplete) && row.observedChangedBytes) return false;
        if ((!row.originalKnown || !row.physicalObservedComplete) && row.physicalObservedChangedBytes) return false;
        if ((row.observed == DebugMemoryObservedBytes::Original && (!row.originalKnown || row.observedChangedBytes)) ||
            (row.physicalObserved == DebugMemoryObservedBytes::Original && (!row.originalKnown || row.physicalObservedChangedBytes))) return false;
        if ((row.observationBoundary == DebugMemoryObservationBoundary::None) !=
            (!row.observedComplete && !row.physicalObservedComplete)) return false;
        if (row.effect == DebugMemoryRowEffect::NotAttempted && row.attempted) return false;
        if (row.effect == DebugMemoryRowEffect::VerifiedCommitted &&
            (!row.attempted || !row.originalKnown || !row.observedComplete || !row.physicalObservedComplete ||
             row.observationBoundary != DebugMemoryObservationBoundary::SpanPreparation ||
             (row.observed != DebugMemoryObservedBytes::Replacement &&
              !(row.observed == DebugMemoryObservedBytes::Original && !row.observedChangedBytes)) ||
             row.committedBytes != row.requestedBytes)) return false;
        if (row.effect == DebugMemoryRowEffect::VerifiedRestored &&
            (!row.originalKnown || !row.observedComplete || !row.physicalObservedComplete ||
             row.observationBoundary != DebugMemoryObservationBoundary::TransactionRollback ||
             row.observed != DebugMemoryObservedBytes::Original || row.physicalObserved != DebugMemoryObservedBytes::Original ||
             row.observedChangedBytes)) return false;
        if (row.effect == DebugMemoryRowEffect::TargetExited && !report.originalProcessExited) return false;
    }
    return true;
}

inline DebugSessionAuthority DebugMemorySession(const DebugMemoryAuthority& authority) noexcept {
    return std::visit([](const auto& owner) { return DebugSessionAuthority{owner.target, owner.controlEpoch}; }, authority);
}
inline DebugPauseIdentity DebugMemoryPause(const DebugMemoryAuthority& authority) noexcept {
    if (const auto* pause = std::get_if<DebugPauseIdentity>(&authority)) return *pause;
    return {};
}
struct DebugMemoryRequestValidation {
    DebugCommandError error = DebugCommandError::InvalidArgument;
    size_t payloadBytes = 0;
    DebugMemoryWriteDescription description;
    explicit operator bool() const noexcept { return error == DebugCommandError::None; }
};

// Structural validation is allocation-free and cannot infer native authority.
// Admission/consumption still check lifecycle, actual target, epoch, module
// incarnation and native pause/context. Session requests never grant execution
// memory permission merely because their target is currently stopped.
inline DebugMemoryRequestValidation ValidateDebugMemoryRequest(const DebugMemoryWriteRequest& request) noexcept {
    DebugMemoryRequestValidation checked;
    if (const auto* pause = std::get_if<DebugPauseIdentity>(&request.authority); pause && !pause->valid()) {
        checked.error = DebugCommandError::InvalidPause;
        return checked;
    }
    if (!DebugMemorySession(request.authority).valid() ||
        (request.policy != DebugMemoryWritePolicy::Immediate && request.policy != DebugMemoryWritePolicy::Provisional))
        return checked;
    if (request.policy == DebugMemoryWritePolicy::Provisional && !DebugMemoryPause(request.authority).valid()) {
        checked.error = DebugCommandError::InvalidPause;
        return checked;
    }
    if (request.spans.empty() || request.spans.size() > kDebugMemoryMaxSpans || request.spans.capacity() > kDebugMemoryMaxSpans) return checked;
    size_t requestedBytes = 0;
    for (const auto& span : request.spans) {
        const auto size = span.bytes.size();
        const auto address = span.address.value();
        if (!size || size > kDebugMemoryMaxSpanBytes || size - 1 > UINT64_MAX - address) return checked;
        // The queue takes these vectors by move. Retained spare capacity is
        // owned storage too; accounting only size permits unbounded admission.
        if (span.bytes.capacity() > kDebugMemoryMaxSpanBytes ||
            span.bytes.capacity() > kDebugMemoryMaxPayloadBytes - checked.payloadBytes) return checked;
        checked.payloadBytes += span.bytes.capacity();
        requestedBytes += size;
        if (span.expectedOriginal) {
            if (span.expectedOriginal->size() != size || span.expectedOriginal->capacity() > kDebugMemoryMaxSpanBytes ||
                span.expectedOriginal->capacity() > kDebugMemoryMaxPayloadBytes - checked.payloadBytes)
                return checked;
            checked.payloadBytes += span.expectedOriginal->capacity();
        }
        if (span.module) {
            const auto& module = *span.module;
            const auto base = module.base.value();
            if (!module.loadGeneration || !module.size || module.size - 1 > UINT64_MAX - base ||
                address < base || address - base >= module.size || size > module.size - (address - base))
                return checked;
        }
        if (span.resolutionModule) {
            const auto& module = *span.resolutionModule;
            if (!module.loadGeneration || !module.size || module.size - 1 > UINT64_MAX - module.base.value())
                return checked;
        }
    }
    checked.description = {request.authority, request.policy, request.spans.size(), requestedBytes, request.correlation};
    checked.error = DebugCommandError::None;
    return checked;
}

} // namespace ds
