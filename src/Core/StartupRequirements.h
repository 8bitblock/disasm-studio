#pragma once
//
// StartupRequirements.h
// Pure Foundation analysis of startup prerequisites, pristine-vs-patched gate
// states, candidate input validation, static gate smoke testing, and
// plain-English ABI function guides.
//
// All predicates, gate addresses, and examples are derived from decoded
// machine instructions, imports, strings, and pristine-vs-patched byte diffs
// — never hardcoded demo addresses. Static gate simulation is explicitly
// distinct from runtime OS execution proof.
//
// Pure C++20: no Win32, filesystem, Project, FunctionAnalyzer, or UI includes.
//
#include "BinaryFile.h"
#include "PackerDetect.h"
#include "PeRepack.h"
#include "../Disasm/IDisassembler.h"

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace ds {

enum class StartupReqKind : uint8_t {
    LoginName = 0,
    LoginDate,
    LicenseKey,
    CommandLineArg,
    ConfigFile,
    RegistryState,
    NetworkEndpoint,
    EnvironmentCheck,
    PackedHidden,
};

enum class StartupByteOp : uint8_t {
    Eq = 0,
    Ne,
    Ge,
    Le,
    NonZero,
};

struct StartupByteConstraint {
    uint32_t offset = 0;
    StartupByteOp op = StartupByteOp::Eq;
    uint8_t value = 0;
    uint64_t insnVA = 0;
};

enum class StartupGateMode : uint8_t {
    Enforced = 0,
    BypassedByPatch,
    InvertedByPatch,
    ModifiedByPatch,
    NotApplicable,
};

struct StartupFunctionSpan {
    uint64_t address = 0;
    uint32_t size = 0;
    std::string name;
};

struct StartupStringRef {
    uint64_t address = 0;
    std::string text;
};

struct StartupRequirement {
    std::string id;
    StartupReqKind kind = StartupReqKind::LoginName;
    std::string title;
    std::string plainSummary;
    std::string parameterLocation;
    std::string expectedFormat;
    std::string validExample;
    float confidence = 0.0f;
    bool proven = false;
    uint64_t checkVA = 0;
    bool hasCheckVA = false;
    uint64_t gateVA = 0;
    bool hasGateVA = false;
    StartupGateMode gateMode = StartupGateMode::NotApplicable;
    bool rejectNonNullRequired = false;
    uint32_t minLength = 0;
    std::vector<StartupByteConstraint> byteConstraints;
    std::vector<std::string> requiredSubstrings;
    std::vector<std::string> evidence;
};

struct StartupGateSummary {
    uint64_t gateVA = 0;
    std::string name;
    StartupGateMode mode = StartupGateMode::Enforced;
    std::string originalInsn;
    std::string currentInsn;
    std::string plainImpact;
};

struct StartupRequirementsReport {
    bool applicable = false;
    bool packedHidden = false;
    std::string summary;
    std::vector<StartupRequirement> requirements;
    std::vector<StartupGateSummary> gates;
};

struct StartupCandidateInput {
    std::string loginName;
    std::string loginDate;
    std::string licenseKey;
    std::string commandLineArgs;
};

struct StartupCheckVerdict {
    std::string requirementId;
    std::string title;
    bool passed = false;
    bool bypassedByPatch = false;
    std::string detail;
    uint64_t va = 0;
    bool hasVA = false;
};

struct StartupValidationResult {
    bool allPassed = false;
    bool packedBlocked = false;
    std::string summary;
    std::vector<StartupCheckVerdict> checks;
};

struct StartupSmokeTestResult {
    bool ran = false;
    bool usedStaticUnpack = false;
    bool startupAllowed = false;
    std::string headline;
    std::vector<std::string> traceSteps;
    StartupValidationResult validation;
};

struct PlainFunctionGuide {
    uint64_t functionVA = 0;
    std::string displayName;
    bool heuristicName = false;
    std::string jobSummary;
    std::string abiConvention;
    std::vector<std::string> parameters;
    std::string returnContract;
    std::vector<std::string> callerExpectations;
};

inline const char* StartupReqKindName(StartupReqKind kind) noexcept {
    switch (kind) {
    case StartupReqKind::LoginName:        return "Login Name";
    case StartupReqKind::LoginDate:        return "Login Date";
    case StartupReqKind::LicenseKey:       return "License Key";
    case StartupReqKind::CommandLineArg:   return "Command-Line Arg";
    case StartupReqKind::ConfigFile:       return "Config File";
    case StartupReqKind::RegistryState:    return "Registry State";
    case StartupReqKind::NetworkEndpoint:  return "Network Endpoint";
    case StartupReqKind::EnvironmentCheck: return "Environment Check";
    case StartupReqKind::PackedHidden:     return "Packed Image";
    }
    return "Prerequisite";
}

inline const char* StartupGateModeName(StartupGateMode mode) noexcept {
    switch (mode) {
    case StartupGateMode::Enforced:        return "ENFORCED";
    case StartupGateMode::BypassedByPatch: return "BYPASSED BY PATCH";
    case StartupGateMode::InvertedByPatch: return "INVERTED BY PATCH";
    case StartupGateMode::ModifiedByPatch: return "MODIFIED BY PATCH";
    case StartupGateMode::NotApplicable:   return "N/A";
    }
    return "UNKNOWN";
}

// Analyze startup prerequisites and pristine-vs-patched gate states.
// `pristineBytes` may be empty (in which case current binary bytes are treated
// as pristine). `functions` and `strings` may be empty (bounded discovery runs
// automatically from entry/exports and readable sections).
StartupRequirementsReport AnalyzeStartupRequirements(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {});

// Evaluate user-supplied candidate inputs against every extracted requirement,
// honoring patched gate bypass/inversion states.
StartupValidationResult ValidateStartupCandidate(
    const StartupRequirementsReport& report,
    const StartupCandidateInput& input);

// Run a bounded static gate smoke test. If the loaded binary is UPX/UPX1-packed
// and statically unpackable in memory, unpacks in memory first and evaluates
// the recovered gates honestly (labeled static simulation, never OS runtime proof).
StartupSmokeTestResult SimulateStartupGateSmokeTest(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer,
    std::span<const uint8_t> pristineBytes,
    const StartupCandidateInput& input,
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {});

// Convenience overload for raw disk-layout packed PE bytes (such as an in-memory
// PeRepackResult::packedPe buffer) that unpacks in memory and evaluates startup gates.
StartupSmokeTestResult SimulatePackedPeBytesSmokeTest(
    std::span<const uint8_t> packedDiskPeBytes,
    const StartupCandidateInput& input);

// Build a plain-English ABI & job guide for a specific function.
PlainFunctionGuide BuildPlainFunctionGuide(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t functionVA,
    uint32_t functionSize,
    const std::string& displayName,
    bool heuristicName,
    const StartupRequirementsReport* reqReport = nullptr);

enum class IntegritySanitizeKind : uint8_t {
    ForceIntegrityFlag = 0,
    InvalidatedAuthenticode,
    PeHeaderCheckSum,
    WinVerifyTrustCall,
    ProtectorCrcApiCall,
    ImagehlpCheckSumCall,
    TamperStringBranch,
    VirtualizedSelfCrcAdvisory,
};

struct IntegritySanitizeFinding {
    IntegritySanitizeKind kind = IntegritySanitizeKind::PeHeaderCheckSum;
    bool proven = false;          // true = Proven header/import contract; false = Candidate heuristic
    bool canAutoPatch = false;    // true = code patch bytes ready to stage into ProjectState::patches
    bool headerHandledByInPlaceRepack = false;
    bool defaultSelected = false; // Proven safe neutralizations true; Candidate heuristics false
    uint64_t va = 0;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> sanitizedBytes;
    std::string title;
    std::string detail;
};

struct IntegritySanitizeReport {
    bool applicable = false;
    bool hasVirtualizedSelfCrc = false;
    std::string summary;
    std::vector<IntegritySanitizeFinding> findings;
};

// Bounded scan of PE headers, imported integrity/CRC APIs, tamper error string
// branches, and commercial protector self-CRC advisories.
IntegritySanitizeReport ScanPeIntegrityChecks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const PackerReport& packer);

struct VirtualPatchInputRange {
    uint64_t va = 0;
    uint32_t length = 0;
};

// Build instruction-complete patch spans from enabled logical patch ranges without
// splitting an instruction across internal unchanged bytes (such as matching 0x00
// displacement bytes in `0F 84 21 03 00 00 -> E9 22 03 00 00 90`) and snapping
// single-byte Hex View edits to synchronized instruction boundaries when possible.
std::vector<PeRepackPatchSpan> BuildInstructionAlignedPatchSpans(
    const BinaryFile& binary,
    std::span<const uint8_t> activeFileBytes,
    std::span<const uint8_t> pristineFileBytes,
    std::span<const VirtualPatchInputRange> patchRanges,
    IDisassembler* decoder);

struct StartupRequirementPatchPlan {
    bool ok = false;
    bool patchedLiteral = false;
    uint64_t targetVA = 0;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
    std::string summary;
    std::string error;
};

// Build a checked FILE patch plan from a discovered StartupRequirement:
//  - When `preferLiteralPatch` is true and `candidateExample` is non-empty, attempts
//    an in-place NUL-padded data-section string slot replacement or verified `cmp ..., imm8`
//    immediate update matching `candidateExample`, falling back to conditional gate NOP bypass
//    only if no literal/immediate slot is available.
//  - When `preferLiteralPatch` is false, builds an instruction-exact NOP bypass at `req.gateVA`.
StartupRequirementPatchPlan BuildStartupRequirementPatchPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const StartupRequirement& req,
    std::string_view candidateExample,
    bool preferLiteralPatch);

} // namespace ds
