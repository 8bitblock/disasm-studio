#include "RegisterInspectionController.h"
#include <cstdio>
#include <iterator>

namespace ds {
namespace {
constexpr const auto& rows = kDebugRegisters;
bool valid(const RegisterObservation& observation) {
    return observation.values.rip == observation.authority.identity.rip &&
        ValidateDebugPause(observation.authority.identity, observation.authority) == DebugCommandError::None;
}
bool sameThread(const DebugPauseIdentity& a, const DebugPauseIdentity& b) {
    return DebugTargetIdentityMatches(a.target, b.target) && a.controlEpoch == b.controlEpoch && a.tid == b.tid;
}
}
const char* RegisterInspectionController::nameForRow(int row) noexcept {
    return row >= 0 && row < static_cast<int>(std::size(rows)) ? rows[row].low : nullptr;
}
int RegisterInspectionController::rowForField(uint64_t Registers::* field) noexcept {
    for (size_t i = 0; i < std::size(rows); ++i) if (rows[i].f == field) return static_cast<int>(i);
    return -1;
}
std::span<const RegisterDescriptor> RegisterInspectionController::descriptors() noexcept { return rows; }
void RegisterInspectionController::retireDraft() {
    row_ = -1; draftPause_ = {}; draftIncarnation_ = 0;
    attemptPending_ = false; attemptedInput_.clear();
    if (!++generation_) ++generation_;
}
void RegisterInspectionController::reset() {
    retireDraft(); observedTarget_ = {}; capturedStop_ = {}; displayedOwner_ = {};
    capturedIncarnation_ = displayedIncarnation_ = 0;
    currentStop_ = {}; previousStop_ = {}; observedValues_ = {};
    capturedIs32_ = currentValid_ = havePrevious_ = false;
    input_[0] = '\0'; status_.clear(); statusError_ = false;
}
void RegisterInspectionController::error(std::string message) {
    if (message.size() > 4096) message.resize(4096);
    status_ = std::move(message); statusError_ = true;
}
bool RegisterInspectionController::matchesDraft(const RegisterObservation& observation) const {
    return row_ >= 0 && draftIs32_ == observation.is32 && valid(observation) &&
        draftPause_ == observation.authority.identity && draftIncarnation_ == observation.threadIncarnation;
}
void RegisterInspectionController::observe(const RegisterObservation& observation) {
    if (!DebugTargetIdentityMatches(observedTarget_, observation.authority.identity.target)) {
        observedTarget_ = observation.authority.identity.target;
        capturedStop_ = {}; capturedIncarnation_ = 0; havePrevious_ = false;
    }
    currentValid_ = valid(observation);
    displayedOwner_ = observation.authority.identity;
    displayedIncarnation_ = observation.threadIncarnation;
    displayedIs32_ = observation.is32;
    if (row_ >= 0 && !matchesDraft(observation)) {
        retireDraft();
        error("Edit cancelled: the target, thread, or paused instruction changed.");
    }
    if (!currentValid_) return;
    observedValues_ = observation.values;
    if (observation.authority.identity != capturedStop_ || capturedIs32_ != observation.is32 ||
        capturedIncarnation_ != observation.threadIncarnation) {
        havePrevious_ = capturedStop_.valid() && sameThread(capturedStop_, observation.authority.identity) &&
            capturedIs32_ == observation.is32 && capturedIncarnation_ &&
            capturedIncarnation_ == observation.threadIncarnation;
        previousStop_ = currentStop_;
        currentStop_ = observation.values;
        capturedStop_ = observation.authority.identity;
        capturedIs32_ = observation.is32;
        capturedIncarnation_ = observation.threadIncarnation;
    }
}
bool RegisterInspectionController::changed(uint64_t Registers::* field) const {
    if (!field || !currentValid_ || !havePrevious_) return false;
    const uint64_t mask = capturedIs32_ ? UINT64_C(0xffffffff) : UINT64_MAX;
    return (observedValues_.*field & mask) != (previousStop_.*field & mask);
}
RegisterInspectionView RegisterInspectionController::inspection() const noexcept {
    if (!capturedStop_.valid() || !sameThread(capturedStop_, displayedOwner_) ||
        capturedIs32_ != displayedIs32_ || capturedIncarnation_ != displayedIncarnation_ ||
        (!currentValid_ && !capturedIncarnation_)) return {};
    return {&observedValues_, capturedStop_, currentValid_, capturedIncarnation_};
}
bool RegisterInspectionController::begin(int row, const RegisterObservation& observation) {
    observe(observation);
    if (!currentValid_ || !nameForRow(row) || (observation.is32 && row >= 10)) return false;
    retireDraft(); row_ = row; draftPause_ = observation.authority.identity; draftIs32_ = observation.is32;
    draftIncarnation_ = observation.threadIncarnation;
    const auto value = observation.values.*rows[row].f & (draftIs32_ ? UINT64_C(0xffffffff) : UINT64_MAX);
    std::snprintf(input_.data(), input_.size(), "%llX", static_cast<unsigned long long>(value));
    status_.clear(); statusError_ = false;
    return true;
}
void RegisterInspectionController::cancel(bool dispatched) {
    if (row_ < 0) return;
    std::string message = rows[row_].disp;
    if (draftIs32_ && !message.empty() && message[0] == 'R') message[0] = 'E';
    message += dispatched ? " editor closed; the submitted write is still pending." : " edit cancelled. The register was not changed.";
    retireDraft(); status_ = std::move(message); statusError_ = false;
}
std::optional<PreparedRegisterEdit> RegisterInspectionController::prepare(const RegisterObservation& observation) {
    attemptPending_ = false; attemptedInput_.clear();
    if (!++generation_) ++generation_;
    observe(observation);
    if (!matchesDraft(observation)) return {};
    // InputText receives exactly this bounded buffer. Also refuse a malformed
    // nonterminated adapter write instead of scanning beyond the allocation.
    const auto end = std::find(input_.begin(), input_.end(), '\0');
    if (end == input_.end()) { error("Register input exceeds its bounded buffer."); return {}; }
    auto value = ParseRegisterEdit(std::string_view(input_.data(), static_cast<size_t>(end - input_.begin())));
    if (!value.valid()) { error("Register edit: " + value.error); return {}; }
    if (value.kind == RegisterEditKind::HexValue) {
        value.value = RegisterEditValueForTarget(value, draftIs32_);
        if (!RegisterValueFitsTarget(value.value, draftIs32_)) {
            error("Register value does not fit in a 32-bit target."); return {};
        }
    } else if (!RegisterCanHoldTextPointer(nameForRow(row_), draftIs32_)) {
        error("This is control state; text pointers are limited to data registers."); return {};
    }
    attemptedInput_.assign(input_.data(), static_cast<size_t>(end - input_.begin()));
    attemptPending_ = true;
    return PreparedRegisterEdit{generation_, draftPause_, draftIs32_, row_, nameForRow(row_), std::move(value), draftIncarnation_};
}
bool RegisterInspectionController::complete(uint64_t generation, bool applied, std::string message) {
    if (row_ < 0 || generation != generation_ || !attemptPending_) return false;
    attemptPending_ = false;
    const auto end = std::find(input_.begin(), input_.end(), '\0');
    const bool unchangedInput = end != input_.end() && attemptedInput_ ==
        std::string_view(input_.data(), static_cast<size_t>(end - input_.begin()));
    attemptedInput_.clear();
    if (!unchangedInput) return false;
    if (message.size() > 4096) message.resize(4096);
    status_ = std::move(message); statusError_ = !applied;
    if (applied) retireDraft();
    return true;
}
} // namespace ds
