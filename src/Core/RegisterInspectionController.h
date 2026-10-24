#pragma once
#include "DebuggerCommand.h"
#include "RegisterEdit.h"
#include "RegisterState.h"
#include <optional>
#include <span>

namespace ds {
struct RegisterObservation {
    DebugPauseState authority;
    Registers values;
    bool is32 = false;
    uint64_t threadIncarnation = 0; // zero permits current display, never historical continuity
};

struct PreparedRegisterEdit {
    uint64_t generation = 0;
    DebugPauseIdentity pause;
    bool is32 = false;
    int row = -1;
    const char* name = nullptr; // canonical static register name
    RegisterEditValue value;
    uint64_t threadIncarnation = 0;
};
struct RegisterInspectionView {
    const Registers* values = nullptr;
    DebugPauseIdentity capturedAt;
    bool current = false;
    uint64_t threadIncarnation = 0;
};

// Owns captured-stop comparisons and one bounded analyst draft. Neither render
// order nor a retained display register can grant this controller authority.
// Native mutation stays with Debugger's exact-pause serialized command owner.
class RegisterInspectionController {
public:
    void reset();
    void observe(const RegisterObservation& observation);
    bool changed(uint64_t Registers::* field) const;
    RegisterInspectionView inspection() const noexcept;
    bool begin(int row, const RegisterObservation& observation);
    void cancel(bool dispatched = false);
    std::optional<PreparedRegisterEdit> prepare(const RegisterObservation& observation);
    bool complete(uint64_t generation, bool applied, std::string message);

    int row() const noexcept { return row_; }
    const DebugPauseIdentity& pause() const noexcept { return draftPause_; }
    bool is32() const noexcept { return draftIs32_; }
    char* input() noexcept { return input_.data(); }
    const char* input() const noexcept { return input_.data(); }
    size_t inputCapacity() const noexcept { return input_.size(); }
    const std::string& status() const noexcept { return status_; }
    bool statusError() const noexcept { return statusError_; }
    static const char* nameForRow(int row) noexcept;
    static int rowForField(uint64_t Registers::* field) noexcept;
    static std::span<const RegisterDescriptor> descriptors() noexcept;
private:
    bool matchesDraft(const RegisterObservation& observation) const;
    void retireDraft();
    void error(std::string message);
    DebugTargetIdentity observedTarget_;
    DebugPauseIdentity capturedStop_;
    DebugPauseIdentity displayedOwner_;
    uint64_t capturedIncarnation_ = 0, displayedIncarnation_ = 0;
    Registers currentStop_, previousStop_, observedValues_;
    bool capturedIs32_ = false, currentValid_ = false, havePrevious_ = false;
    bool displayedIs32_ = false;
    int row_ = -1;
    DebugPauseIdentity draftPause_;
    uint64_t draftIncarnation_ = 0;
    bool draftIs32_ = false;
    uint64_t generation_ = 0;
    bool attemptPending_ = false;
    std::string attemptedInput_;
    std::vector<char> input_ = std::vector<char>(kRegisterEditMaxInputBytes + 1, '\0');
    std::string status_;
    bool statusError_ = false;
};
} // namespace ds
