#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ds {

// Static hypotheses only. These fields never authorize execution, an OEP
// rewrite, or removal of the loader, TLS callbacks, or protected import stubs.
struct PeEntryCandidate {
    uint32_t entryRva = 0;
    uint32_t cookieInitRva = 0;
    uint32_t crtStartupRva = 0;
    uint32_t securityCookieRva = 0;
    uint32_t loadConfigRva = 0;
    uint32_t runtimeFunctionRecordRva = 0;
    uint32_t cookieRuntimeFunctionRecordRva = 0;
    uint32_t crtRuntimeFunctionRecordRva = 0;
    uint32_t cookieLoadRva = 0;
    uint32_t cookieCompareRva = 0;
    // Optional follow-on startup targets inside __scrt_common_main_seh -> main
    // -> std::rt::lang_start_internal(rust_main). Zero when absent or outside
    // the recognized exact x64 instruction shapes.
    uint32_t mainRva = 0;
    uint32_t rustMainRva = 0;
    uint32_t rustLangStartRva = 0;
    float confidence = 0.0f;
    std::string evidence;
};

struct PeEntryRecoveryOptions {
    size_t maxImageBytes = 512u * 1024u * 1024u;
    size_t maxRuntimeFunctions = 131072;
};

struct PeEntryRecoveryResult {
    // At most one candidate is returned. An ambiguous or incomplete search
    // never publishes the first match as if it were uniquely established.
    std::vector<PeEntryCandidate> candidates;
    bool cancelled = false;
    bool truncated = false;
    bool ambiguous = false;
    uint32_t runtimeFunctionsInspected = 0;
    std::vector<std::string> diagnostics;
};

// Input must be a complete RVA-layout mapping, never a disk-layout PE. This
// pure bounded x64 recognizer supports one standard MSVC CRT startup shape;
// unsupported shapes remain unknown. No filesystem or process access occurs.
PeEntryRecoveryResult RecoverPeEntryCandidates(
    const std::vector<uint8_t>& mappedImage,
    const PeEntryRecoveryOptions& options = {},
    const std::function<bool()>& cancelled = {});

} // namespace ds

