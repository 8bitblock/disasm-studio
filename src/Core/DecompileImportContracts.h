#pragma once
#include "BinaryFile.h"
#include "DecompileCallContract.h"
#include "InstructionSemantics.h"
#include "InstructionReference.h"
#include <algorithm>
#include <cctype>
#include <unordered_map>
#include <unordered_set>

namespace ds {

// Deliberately small exact-contract catalog. A similarly named user function or
// a different DLL never qualifies. Roles describe documented API parameters,
// not recovered source identifiers or proof of successful runtime execution.
// Sources: Microsoft Learn winreg/RegSetValueEx, winreg/RegQueryValueEx and
// fileapi/ReadFile, fileapi/WriteFile. All pointer widths below are Win64 only.
inline std::optional<DecompileCallContract> Win64DecompileImportContract(
    std::string dll, const std::string& name) {
    std::transform(dll.begin(), dll.end(), dll.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (dll == "advapi32.dll" || dll == "advapi32") {
        if (name == "RegSetValueExW" || name == "RegSetValueExA")
            return DecompileCallContract{name,
                {{"registry_key", 64}, {"setting_name", 64}, {"reserved", 32},
                 {"value_type", 32},
                 {"value_data_address", 64, DecompileCallPointee{"value_to_write", 32,
                     DecompilePointeeAccess::Input, {{3, 4}, {5, 4}}}},
                 {"value_size", 32}},
                "status", 32};
        if (name == "RegQueryValueExW" || name == "RegQueryValueExA")
            return DecompileCallContract{name,
                {{"registry_key", 64}, {"setting_name", 64}, {"reserved_address", 64},
                 {"value_type_address", 64, DecompileCallPointee{"value_type", 32,
                     DecompilePointeeAccess::Output, {}}},
                 {"value_buffer", 64},
                 {"value_size_address", 64, DecompileCallPointee{"value_size", 32,
                     DecompilePointeeAccess::InputOutput, {}}}},
                "status", 32};
    }
    if (dll == "kernel32.dll" || dll == "kernel32") {
        if (name == "WriteFile")
            return DecompileCallContract{name,
                {{"file_handle", 64}, {"data_buffer", 64}, {"bytes_to_write", 32},
                 {"bytes_written_address", 64, DecompileCallPointee{"bytes_written", 32,
                     DecompilePointeeAccess::Output, {}}}, {"overlapped_address", 64}},
                "write_result", 32};
        if (name == "ReadFile")
            return DecompileCallContract{name,
                {{"file_handle", 64}, {"data_buffer", 64}, {"bytes_to_read", 32},
                 {"bytes_read_address", 64, DecompileCallPointee{"bytes_read", 32,
                     DecompilePointeeAccess::Output, {}}}, {"overlapped_address", 64}},
                "read_result", 32};
    }
    return {};
}

inline DecompileCallResolver MakeDecompileCallResolver(const BinaryFile& bin, Arch arch) {
    if (arch != Arch::X64 || bin.format() != BinFormat::PE32Plus) return {};
    std::unordered_map<uint64_t, DecompileCallContract> contracts;
    std::unordered_map<uint64_t, std::pair<std::string, std::string>> identities;
    std::unordered_set<uint64_t> conflicts;
    for (const auto& imported : bin.imports()) {
        if (!imported.addressKnown) continue;
        std::string dll = imported.dll;
        std::transform(dll.begin(), dll.end(), dll.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        const auto identity = std::make_pair(dll, imported.name);
        const auto [it, inserted] = identities.emplace(imported.iatVA, identity);
        if (!inserted && it->second != identity) conflicts.insert(imported.iatVA);
        if (auto contract = Win64DecompileImportContract(dll, imported.name))
            contracts.emplace(imported.iatVA, std::move(*contract));
    }
    for (const auto address : conflicts) contracts.erase(address);
    if (contracts.empty()) return {};
    return [contracts = std::move(contracts)](const Instruction& in)
        -> std::optional<DecompileCallContract> {
        if (!InstructionIsCall(in) || in.typedOperands.size() != 1) return {};
        const auto& operand = in.typedOperands.front();
        if (operand.kind != OperandKind::Memory || operand.widthBits != 64 ||
            (!operand.segmentRegister.empty() && operand.segmentRegister != "ds")) return {};
        uint64_t slot = 0;
        if (!TryGetStaticMemoryAddress(in, operand, slot)) return {};
        const auto found = contracts.find(slot);
        if (found == contracts.end()) return {};
        return found->second;
    };
}

} // namespace ds
