#pragma once
#include "../Disasm/IDisassembler.h"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace ds {

// Documented input roles, supplied only after the caller resolves the exact
// imported API. Display names and heuristic function names are not contracts.
enum class DecompilePointeeAccess { Input, Output, InputOutput };
struct DecompileCallValueCondition {
    size_t parameterIndex = 0;
    uint64_t equalsValue = 0;
};
struct DecompileCallPointee {
    std::string name;
    uint16_t widthBits = 0;
    DecompilePointeeAccess access = DecompilePointeeAccess::Input;
    // All conditions must be proved at this call before the pointed-to scalar
    // can receive this role. Unknown types/sizes never establish a scalar role.
    std::vector<DecompileCallValueCondition> conditions;
};
struct DecompileCallParameter {
    std::string name;
    uint16_t widthBits = 0;
    std::optional<DecompileCallPointee> pointee;
};
struct DecompileCallContract {
    std::string callableName;
    std::vector<DecompileCallParameter> parameters;
    std::string resultName;
    uint16_t resultWidthBits = 0;
};
using DecompileCallResolver =
    std::function<std::optional<DecompileCallContract>(const Instruction&)>;

} // namespace ds
