#include "NativeWatchObservation.h"
#include "InstructionSemantics.h"
#include "RegisterInspectionController.h"
#include <algorithm>
#include <bit>
#include <new>

namespace ds {
namespace {
uint64_t mask(unsigned bits) noexcept { return bits == 64 ? UINT64_MAX : (uint64_t{1} << bits) - 1; }
}
int64_t NativeWatchValue::signedValue() const noexcept {
    if (!known() || !width || width > 64) return 0;
    uint64_t bits = value & mask(width);
    if (width < 64 && (bits & (uint64_t{1} << (width - 1)))) bits |= ~mask(width);
    return std::bit_cast<int64_t>(bits);
}
NativeWatchObservation::BoundOperand NativeWatchObservation::bindOperand(const CondOperand& op, bool parsed) {
    BoundOperand result; result.kind = op.kind; result.number = op.number;
    result.displacement = op.disp; result.baseIsRegister = op.baseIsReg; result.parsed = parsed;
    if (!parsed || (op.kind != CondTerm::Number && op.kind != CondTerm::Register && op.kind != CondTerm::Memory)) { result.parsed = false; return result; }
    if (op.kind == CondTerm::Number || (op.kind == CondTerm::Memory && !op.baseIsReg)) return result;
    auto slice = DescribeRegisterSlice(op.reg, 0, Arch::X64);
    if (slice.name == "rip" || slice.name == "eip" || slice.name == "ip") {
        slice.storage = "rip"; slice.widthBits = slice.name == "rip" ? 64 : slice.name == "eip" ? 32 : 16;
    } else if (slice.name == "rflags" || slice.name == "eflags" || slice.name == "flags") {
        slice.storage = "rflags"; slice.widthBits = slice.name == "rflags" ? 64 : slice.name == "eflags" ? 32 : 16;
    }
    if (!slice.widthBits || slice.widthBits > 64 || slice.offsetBits + slice.widthBits > 64) return result;
    for (const auto& descriptor : RegisterInspectionController::descriptors()) {
        if (slice.storage == descriptor.low) {
            result.field = descriptor.f; result.width = static_cast<uint8_t>(slice.widthBits);
            result.offset = static_cast<uint8_t>(slice.offsetBits);
            result.available32 = descriptor.f != &Registers::r8 && descriptor.f != &Registers::r9 &&
                descriptor.f != &Registers::r10 && descriptor.f != &Registers::r11 && descriptor.f != &Registers::r12 &&
                descriptor.f != &Registers::r13 && descriptor.f != &Registers::r14 && descriptor.f != &Registers::r15;
            return result;
        }
    }
    return result;
}
void NativeWatchObservation::retire() noexcept {
    owner_ = {}; results_.clear();
    retainedBytes_ = sizeof(*this) + programs_.capacity() * sizeof(BoundOperand);
    if (!++generation_) ++generation_;
    validatedGeneration_ = 0;
}
void NativeWatchObservation::reset() noexcept {
    intent_ = {}; std::vector<BoundOperand>().swap(programs_); retire(); diagnostic_ = "";
}
void NativeWatchObservation::beginFrame(uint64_t frame) noexcept {
    if (!haveFrame_ || frame_ != frame) {
        haveFrame_ = true; frame_ = frame; evaluations_ = reads_ = validations_ = 0;
        diagnostic_ = "";
    }
}
bool NativeWatchObservation::bind(WatchIntentIdentity intent, std::span<const CondOperand> programs,
    const std::vector<bool>& parsed) {
    if (!intent.valid() || programs.size() != parsed.size() || programs.size() > limits_.expressions ||
        limits_.retainedBytes < sizeof(*this) || programs.size() > (limits_.retainedBytes-sizeof(*this))/sizeof(BoundOperand)) {
        retire(); diagnostic_ = "Watch expression ownership or bounded storage is unavailable."; return false;
    }
    if (intent == intent_ && programs.size() == programs_.size()) return true;
    try {
        std::vector<BoundOperand> prepared; prepared.reserve(programs.size());
        for (size_t i=0;i<programs.size();++i) {
            if (programs[i].reg.size() > 4096) { retire(); diagnostic_ = "Watch register token exceeds its text limit."; return false; }
            prepared.push_back(bindOperand(programs[i], parsed[i]));
        }
        if (prepared.capacity() > (limits_.retainedBytes-sizeof(*this))/sizeof(BoundOperand)) {
            retire(); diagnostic_ = "Watch operand capacity exceeds its retained limit."; return false;
        }
        programs_.swap(prepared); intent_ = intent; retire(); diagnostic_ = ""; return true;
    } catch (const std::bad_alloc&) { retire(); diagnostic_ = "Watch bindings could not be prepared; prior observations retired."; return false; }
}
bool NativeWatchObservation::observe(const NativeWatchOwner& owner) {
    if (!owner.valid() || owner.intent != intent_) {
        retire(); diagnostic_ = owner.memoryPending ? "Watch memory mutation or repair is pending." : "Watch has no current native owner."; return false;
    }
    if (owner_ == owner) return true;
    retire(); owner_ = owner; diagnostic_ = ""; return true;
}
bool NativeWatchObservation::validateMemory(const NativeWatchScope& scope, uint64_t revision, bool pending, bool valid) noexcept {
    if (valid && !pending) {
        if (!owns(scope)) return false;
        if (revision == scope.owner.memoryRevision) return true;
    }
    retire(); diagnostic_ = pending ? "Watch memory mutation or repair is pending." : "Watch memory changed or its native observation is unavailable."; return false;
}
uint64_t NativeWatchObservation::touch() noexcept {
    if (!++clock_) { for (auto& entry : results_) entry.second.use = 0; clock_ = 1; }
    return clock_;
}
void NativeWatchObservation::retain(size_t row, NativeWatchValue value) {
    constexpr size_t cost = sizeof(std::pair<const size_t, Result>) + 8*sizeof(void*) + 32;
    const auto found = results_.find(row);
    if (found != results_.end()) { found->second = {value, frame_, touch()}; return; }
    const size_t fixed = sizeof(*this) + programs_.capacity()*sizeof(BoundOperand);
    if (!limits_.results || limits_.retainedBytes < fixed || cost > limits_.retainedBytes-fixed) {
        diagnostic_ = "Watch result exceeds its retained storage limit."; return;
    }
    std::map<size_t, Result> prepared; prepared.emplace(row, Result{value,frame_,touch()});
    while (!results_.empty() && (results_.size() >= limits_.results || retainedBytes_ > limits_.retainedBytes-cost)) {
        const auto oldest = std::min_element(results_.begin(), results_.end(), [](const auto& a,const auto& b){return a.second.use<b.second.use;});
        results_.erase(oldest); retainedBytes_ -= cost;
    }
    results_.insert(prepared.extract(prepared.begin())); retainedBytes_ += cost;
}
NativeWatchValue NativeWatchObservation::evaluate(const NativeWatchScope& scope, size_t row, Reader reader) {
    if (!owns(scope) || !haveFrame_ || row >= programs_.size()) return {WatchValueState::Stale};
    if (auto found=results_.find(row);found!=results_.end() &&
        (found->second.value.state != WatchValueState::Unavailable || found->second.frame == frame_)) {
        found->second.use=touch();return found->second.value;
    }
    if (evaluations_ >= limits_.evaluationsPerFrame) { diagnostic_ = "Visible Watch evaluations deferred by the frame budget."; return {WatchValueState::Deferred}; }
    if (reader.current) {
        if (validations_ > limits_.nativeChecksPerFrame || 2u > limits_.nativeChecksPerFrame-validations_) {
            diagnostic_ = "Visible Watch context checks deferred by the frame budget.";
            return {WatchValueState::Deferred};
        }
        ++validations_;
        if (!reader.current(reader.context)) {
            if (owns(scope)) { retire(); diagnostic_ = "Watch native context changed before capture."; }
            return {WatchValueState::Stale};
        }
        if (!owns(scope)) return {WatchValueState::Stale};
    }
    ++evaluations_;
    const auto op = programs_[row]; // reentrant native callback cannot invalidate this operand
    NativeWatchValue value;
    if (!op.parsed) value.state = WatchValueState::ParseError;
    else {
        uint64_t base = op.number;
        unsigned width = 64;
        const bool usesRegister = op.kind == CondTerm::Register || (op.kind == CondTerm::Memory && op.baseIsRegister);
        if (usesRegister) {
            if (!op.field || (scope.owner.is32 && !op.available32)) value.state = WatchValueState::UnsupportedRegister;
            else {
                // Historical 64-bit spelling on WOW64 reads the captured 32-bit
                // storage; it never grants knowledge of a native 64-bit register.
                width = scope.owner.is32 ? (std::min)(unsigned(op.width),32u) : op.width;
                base = (scope.owner.registers.*op.field >> op.offset) & mask(width);
                value = {WatchValueState::Known,base,static_cast<uint8_t>(width)};
            }
        } else value = {WatchValueState::Known,base,64};
        if (value.known() && op.kind == CondTerm::Memory) {
            const uint64_t address = base + static_cast<uint64_t>(op.displacement); // defined wrap, never signed overflow
            const unsigned bytes = scope.owner.is32 ? 4u : 8u;
            const uint64_t maximum = scope.owner.is32 ? UINT32_MAX : UINT64_MAX;
            value = {};
            if (address <= maximum && bytes-1 <= maximum-address && reader.read) {
                if (reads_ >= limits_.readsPerFrame) { diagnostic_ = "Visible Watch reads deferred by the frame budget."; return {WatchValueState::Deferred}; }
                ++reads_;
                try {
                    const auto observed = reader.read(reader.context,RuntimeVA{address},bytes);
                    if (!owns(scope)) return {WatchValueState::Stale};
                    if (observed) value = {WatchValueState::Known,*observed & mask(bytes*8),static_cast<uint8_t>(bytes*8)};
                } catch (const std::bad_alloc&) { diagnostic_ = "Watch native observation allocation failed."; return {}; }
            }
        }
    }
    if (reader.current) {
        // A reentrant provider may have consumed the remaining shared budget.
        if (validations_ >= limits_.nativeChecksPerFrame) {
            diagnostic_ = "Watch final context check deferred by the frame budget.";
            return {WatchValueState::Deferred};
        }
        ++validations_;
        if (!reader.current(reader.context)) {
            if (owns(scope)) { retire(); diagnostic_ = "Watch native context changed during capture."; }
            return {WatchValueState::Stale};
        }
    }
    if (!owns(scope)) return {WatchValueState::Stale};
    try { retain(row,value); } catch (const std::bad_alloc&) { diagnostic_ = "Watch result allocation failed; previous observations retained."; }
    return value;
}
} // namespace ds
