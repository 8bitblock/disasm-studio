#pragma once
#include "DebuggerThreadCommands.h"
#include "RegisterState.h"
#include <array>
#include <cstddef>

namespace ds {
inline constexpr size_t kDebugExecutionSampleLimit = 32;
struct DebugExecutionSample {
    DebugThreadIdentity thread;
    Registers registers;
    DebugCommandError error = DebugCommandError::None;
    bool valid = false;
    bool suspensionRetained = false;
};
// Observations only: this result never grants execution or register-write
// authority. Failed/stale rows are explicitly invalid, including zero values.
struct DebugExecutionSamples {
    DebugTargetIdentity target;
    uint64_t controlEpoch = 0;
    uint64_t stopGeneration = 0;
    std::array<DebugExecutionSample,kDebugExecutionSampleLimit> rows{};
    size_t count = 0;
    DebugCommandError error = DebugCommandError::None;
    bool is32 = false;
    bool sampledWhileRunning = false;
    bool current = false;
    bool limited = false;
};
} // namespace ds
