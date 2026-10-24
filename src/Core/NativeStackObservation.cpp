#include "NativeStackObservation.h"
#include "AddressSpan.h"
#include <algorithm>
#include <cstring>
#include <limits>

namespace ds {
void NativeStackObservation::beginFrame(uint64_t frame) noexcept {
    if (haveFrame_ && frame == frame_) return;
    haveFrame_ = true; frame_ = frame; reads_ = fullChecks_ = probes_ = 0;
    diagnostic_ = "";
}
void NativeStackObservation::reset() noexcept {
    owner_ = {}; rows_ = {}; validatedGeneration_ = 0;
    if (!++generation_) ++generation_;
}
bool NativeStackObservation::observe(const NativeStackOwner& owner) noexcept {
    if (!owner.valid()) { reset(); diagnostic_ = "Stack requires the exact captured thread incarnation."; return false; }
    if (!(owner_ == owner)) { reset(); owner_ = owner; }
    return true;
}
std::optional<RuntimeVA> NativeStackObservation::address(const NativeStackOwner& owner, size_t row) noexcept {
    if (!owner.valid() || row >= maxRows) return {};
    const uint64_t width = owner.inspection.owner.is32 ? 4 : 8;
    uint64_t result = 0, last = 0;
    if (!CheckedAddressAdd(owner.inspection.owner.registers.rsp, row * width, result) ||
        !CheckedAddressAdd(result, width - 1, last) ||
        (owner.inspection.owner.is32 && last > UINT32_MAX)) return {};
    return RuntimeVA{result};
}
bool NativeStackObservation::current(const NativeStackScope& scope, Reader reader, bool full) {
    if (!owns(scope) || !haveFrame_ || !reader.current) return false;
    auto& count = full ? fullChecks_ : probes_;
    const auto limit = full ? limits_.fullChecksPerFrame : limits_.probesPerFrame;
    if (count >= limit) { diagnostic_ = "Stack observation deferred by the per-frame validation budget."; return false; }
    ++count;
    bool valid = false;
    try { valid = reader.current(reader.context, full); } catch (...) { valid = false; }
    if (!valid || !owns(scope)) {
        if (owns(scope)) reset();
        diagnostic_ = "Stack observation retired: current native ownership is unavailable.";
        return false;
    }
    if (full) { validatedGeneration_ = generation_; validatedFrame_ = frame_; }
    return true;
}
NativeStackValue NativeStackObservation::capture(const NativeStackScope& scope, size_t row, Reader reader, bool fresh) {
    NativeStackValue result;
    result.width = scope.owner.inspection.owner.is32 ? 4 : 8;
    result.address = address(scope.owner, row);
    if (!result.address) { result.state = NativeStackState::OutOfRange; return result; }
    if (!owns(scope)) { result.state = NativeStackState::Stale; return result; }
    if (!current(scope,reader,false)) { result.state = owns(scope) ? NativeStackState::Deferred : NativeStackState::Stale; return result; }
    if (!fresh && rows_[row].retained && (rows_[row].value.known() || rows_[row].frame == frame_)) {
        if ((validatedGeneration_ != generation_ || validatedFrame_ != frame_) && !current(scope,reader,true)) {
            result.state = owns(scope) ? NativeStackState::Deferred : NativeStackState::Stale; return result;
        }
        // Copy only after callbacks; same-owner reentrancy may replace a row.
        return rows_[row].value;
    }
    if (reads_ >= limits_.readsPerFrame || fullChecks_ + uint64_t{2} > limits_.fullChecksPerFrame) {
        diagnostic_ = "Stack observation deferred by the per-frame read budget.";
        result.state = NativeStackState::Deferred; return result;
    }
    if (!reader.read || !current(scope,reader,true)) {
        result.state = owns(scope) ? NativeStackState::Deferred : NativeStackState::Stale; return result;
    }
    // A validator may reenter under the same owner and consume the last read
    // or postcheck allowance. Reserve neither by trusting the earlier count.
    if (reads_ >= limits_.readsPerFrame || fullChecks_ >= limits_.fullChecksPerFrame) {
        diagnostic_ = "Stack observation deferred by the per-frame read budget.";
        result.state = NativeStackState::Deferred; return result;
    }
    ++reads_;
    uint8_t bytes[8]{}; size_t got = 0;
    try { got = reader.read(reader.context,*result.address,bytes,result.width); }
    catch (...) { reset(); diagnostic_ = "Stack read failed; observations were retired."; result.state = NativeStackState::Unavailable; return result; }
    if (!current(scope,reader,true)) {
        result.state = owns(scope) ? NativeStackState::Deferred : NativeStackState::Stale; return result;
    }
    if (got > result.width) { reset(); diagnostic_ = "Stack reader returned an invalid byte count."; result.state = NativeStackState::Unavailable; return result; }
    result.bytesRead = static_cast<uint8_t>(got);
    result.state = got == result.width ? NativeStackState::Known : got ? NativeStackState::Partial : NativeStackState::Unavailable;
    if (result.known()) std::memcpy(&result.value,bytes,result.width);
    rows_[row] = {result, frame_, true};
    return result;
}
NativeStackValue NativeStackObservation::value(const NativeStackScope& scope, size_t row, Reader reader) {
    return capture(scope,row,reader,false);
}
std::optional<NativeStackAction> NativeStackObservation::prepareAction(const NativeStackScope& scope, size_t row, Reader reader) {
    if (!owns(scope) || row >= maxRows || !rows_[row].retained || !rows_[row].value.known()) {
        diagnostic_ = "A complete current displayed stack slot is required before acting."; return {};
    }
    const auto displayed = rows_[row].value;
    const auto observed = capture(scope,row,reader,true);
    if (!observed.known() || !owns(scope) || observed.address != displayed.address ||
        observed.value != displayed.value || observed.width != displayed.width) {
        diagnostic_ = "Stack slot changed or is unavailable; inspect it again before acting."; return {};
    }
    return NativeStackAction{scope,*observed.address,observed.value,observed.width,row};
}
bool NativeStackObservation::validateAction(const NativeStackAction& action, Reader reader) {
    if (!owns(action.scope) || address(action.scope.owner,action.row) != action.address) return false;
    const auto observed = capture(action.scope,action.row,reader,true);
    if (!observed.known() || observed.width != action.width || observed.value != action.original) {
        diagnostic_ = "Stack slot changed or is unavailable; inspect it again before acting."; return false;
    }
    return true;
}
size_t NativeStackObservation::retainedCount() const noexcept {
    return static_cast<size_t>(std::count_if(rows_.begin(),rows_.end(),[](const auto& row){return row.retained;}));
}
} // namespace ds
