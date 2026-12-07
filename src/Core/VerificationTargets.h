#pragma once
//
// VerificationTargets.h
// Pure Foundation deterministic builders for bundled, Windows-loader-compliant
// x64 PE32+ verification executables (activation_demo.exe,
// session_portal_app.exe, upx_packed_loader.exe, telemetry_agent_v2.exe).
//
// Pure C++20: no Win32, filesystem, or UI dependencies.
//
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

struct VerificationTargetSpec {
    const char* slug;         // filename, e.g. "session_portal_app.exe"
    const char* title;
    const char* category;     // "Unpacked PE64", "UPX Packed PE64", "Anti-Debug PE64"
    const char* description;
};

std::span<const VerificationTargetSpec> GetVerificationTargets() noexcept;

bool BuildVerificationTargetBytes(std::string_view slug,
                                  std::vector<uint8_t>& outBytes,
                                  std::string* error = nullptr);

} // namespace ds
