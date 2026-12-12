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
#include <string_view>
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
    InputLength,
    HashChecksum,
    StateGate,
    ProcessLock,
    MutexLock,
    DllDependency,
    IntegrityCheck,
    PrivilegeCheck,
    GenericGate,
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

enum class StartupPatchStrategy : uint8_t {
    PatchValidExample = 0,
    SmartBypassGate,
    ForceValidatorReturnTrue,
};

struct StartupBypassSuggestion {
    StartupPatchStrategy strategy = StartupPatchStrategy::SmartBypassGate;
    std::string label;
    std::string plainExplanation;
    uint64_t targetVA = 0;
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

struct StartupStateWriter {
    uint64_t writeVA = 0;
    uint64_t functionVA = 0;
    std::string functionName;
    std::string instructionText;
    std::string valueWritten;
    bool isEnablingWrite = true;
    uint64_t enablerGateVA = 0;
    bool hasEnablerGate = false;
    uint32_t enablerGateSize = 0;
    bool enablerGateJumpsToAccept = false;
    std::string enablerGateInsn;
    std::string enablerSummary;
    int hopDepth = 0;
    std::vector<std::string> callerChain;
};

struct StartupFunctionLockRisk {
    bool mayLockProcessIfSkipped = false;
    bool hasBlockingWaitOrSpinLoop = false;
    uint64_t spinWaitFlagVA = 0;
    bool hasSpinWaitFlagVA = false;
    std::vector<std::string> criticalSideEffects;
    std::vector<std::string> blockingPrimitives;
    std::string plainRiskReason;
};

struct StartupDependencyTrace {
    bool valid = false;
    bool isFunctionStartTrace = false;
    uint64_t targetFunctionVA = 0;
    std::string targetFunctionName;
    uint64_t checkedVarVA = 0;
    bool hasCheckedVarVA = false;
    std::string checkedVarLabel;
    uint64_t errorCheckVA = 0;
    bool hasErrorCheckVA = false;
    std::string errorString;
    std::string whyNaivePatchFails;
    std::string lockImpactSummary;
    std::vector<std::string> blockingPrimitives;
    std::vector<StartupStateWriter> writers;
    std::vector<std::string> stepByStepGuide;
};

struct StartupRequirement {
    std::string id;
    StartupReqKind kind = StartupReqKind::LoginName;
    std::string title;
    std::string checkCategoryLabel;
    std::string whatItChecks;
    std::string plainSummary;
    std::vector<std::string> plainRuleSteps;
    std::string onPassOutcome;
    std::string onFailOutcome;
    std::string parameterLocation;
    std::string expectedFormat;
    std::string validExample;
    float confidence = 0.0f;
    bool proven = false;
    uint64_t checkVA = 0;
    bool hasCheckVA = false;
    uint64_t gateVA = 0;
    bool hasGateVA = false;
    bool gateJumpsToAccept = false;
    StartupGateMode gateMode = StartupGateMode::NotApplicable;
    bool rejectNonNullRequired = false;
    uint32_t minLength = 0;
    uint32_t exactLength = 0;
    bool hasHashCheck = false;
    std::string hashAlgorithmName;
    uint64_t expectedHashValue = 0;
    bool hasExpectedHashValue = false;
    bool mayLockProcessIfSkipped = false;
    std::string lockRiskReason;
    std::vector<std::string> criticalSideEffects;
    int stageOrder = 0;
    std::vector<StartupByteConstraint> byteConstraints;
    std::vector<std::string> requiredSubstrings;
    std::vector<StartupBypassSuggestion> bypassSuggestions;
    std::vector<std::string> evidence;
    std::string decodedConditionInsn;
    uint64_t branchPassVA = 0;
    uint64_t branchFailVA = 0;
    bool hasBranchTargets = false;
    std::vector<std::string> callers;
    std::vector<std::string> referencedApis;
    std::string downstreamImpact;
    StartupDependencyTrace dependencyTrace;
};

struct StartupFunctionDependent {
    uint64_t functionVA = 0;
    std::string functionName;
    uint64_t stateVarVA = 0;
};

struct StartupFunctionReadiness {
    uint64_t functionVA = 0;
    std::string functionName;
    std::vector<std::string> callers;
    uint32_t callerGateCount = 0;
    uint64_t primaryGateVA = 0;
    bool hasPrimaryGate = false;
    uint32_t primaryGateSize = 0;
    std::string primaryGateInsn;
    bool primaryGateJumpsToAccept = false;
    std::vector<uint64_t> stateVarsRead;
    std::vector<uint64_t> stateVarsWritten;
    std::vector<StartupFunctionDependent> downstreamDependents;
    std::vector<std::string> blockingPrimitives;
    bool mayLockProcess = false;
    std::string startConditionSummary;
    std::string ifNotStartedImpact;
    std::string recommendedAction;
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
    std::vector<StartupFunctionReadiness> functionReadiness;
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
    case StartupReqKind::InputLength:      return "Length Check";
    case StartupReqKind::HashChecksum:     return "Hash / Checksum";
    case StartupReqKind::StateGate:        return "State / Init Gate";
    case StartupReqKind::ProcessLock:      return "Process Lock / Wait";
    case StartupReqKind::MutexLock:        return "Mutex / Sync Lock";
    case StartupReqKind::DllDependency:    return "Dynamic DLL Dep";
    case StartupReqKind::IntegrityCheck:   return "Integrity / Tamper";
    case StartupReqKind::PrivilegeCheck:   return "Privilege / Admin";
    case StartupReqKind::GenericGate:      return "Conditional Gate";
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

// Inspect a function for critical initialization side effects (global state writes,
// worker thread creation, sync-object signaling/unlocking, or blocking waits/spin-loops)
// so prerequisites can warn when skipping or early-returning would lock the process.
StartupFunctionLockRisk AnalyzeFunctionStartLockRisk(
    const BinaryFile& binary,
    uint64_t functionVA,
    uint32_t functionSize = 0);

// Inter-procedural Function Start Readiness & Process-Lock Audit across discovered
// functions: maps callers, controlling gates, global state writes/reads, cross-referenced
// downstream dependents, and blocking primitives.
std::vector<StartupFunctionReadiness> BuildFunctionStartReadinessAudit(
    const BinaryFile& binary,
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {});

// Trace backward from a downstream state/error check (string VA, branch VA,
// state variable VA, or a function VA that fails to start) to locate the checked
// global state variable, upstream writers/callers (multi-hop), blocking locks,
// and every upstream enabler branch gate controlling execution.
StartupDependencyTrace TracePrerequisiteStateDependency(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t targetVA,
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {},
    std::string_view errorHint = {});

struct UnstartedStageDependency {
    uint64_t stateVarVA = 0;
    std::string stateVarLabel;
    uint64_t checkSiteVA = 0;
    uint64_t checkFunctionVA = 0;
    std::string checkFunctionName;
    std::string checkInsn;
    bool guardedEarlyExit = false;
    std::vector<StartupStateWriter> writers;
    bool bypassedByActivePatch = false;
    uint64_t conflictingPatchVA = 0;
    std::string conflictDetail;
};

struct StagePrerequisiteDiagnosis {
    bool valid = false;
    uint64_t targetFunctionVA = 0;
    std::string targetFunctionName;
    std::string summary;
    bool resolvedStaticCodeRef = true;
    std::string refResolutionNote;
    bool hasActivePatchConflict = false;
    std::vector<std::string> activePatchConflicts;
    std::vector<StartupStateWriter> callerStartGates;
    std::vector<UnstartedStageDependency> stateDependencies;
    std::vector<std::string> orderedFixPlan;
};

struct KeywordFunctionCandidate {
    uint64_t functionVA = 0;
    uint32_t functionSize = 0;
    std::string functionName;
    int matchScore = 0;
    std::vector<std::string> matchedTokens;
};

// Rank functions whose names match domain keywords extracted from an error string
// (e.g. "platform manager not initialized" -> "platform", "manager", "init") so
// Stage & String Tracer can pivot directly to candidate initializers/checkers even
// when a string has no direct static code xref (packed/dynamic/indirect table).
std::vector<KeywordFunctionCandidate> FindKeywordRelatedFunctions(
    std::string_view queryText,
    std::span<const StartupFunctionSpan> functions,
    size_t maxResults = 12);

// Diagnose why a stage or feature function (e.g., a username-hashing routine on a
// second UI page) has not started or fails because its upstream prerequisites were
// never initialized. Collects ALL required global state variables/flags/pointers
// (including 1-hop helper callees), traces every upstream writer and starter/callback
// registration (direct call, CreateThread/_beginthreadex, SetTimer, function-pointer
// store), and flags active patches that skip or early-return past an initializer.
StagePrerequisiteDiagnosis DiagnoseUnstartedFunctionPrerequisites(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t targetFunctionOrStringVA,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {},
    std::span<const uint64_t> knownRefCodeVAs = {});

struct StringGateRoute {
    uint64_t stringVA = 0;
    std::string stringText;
    uint64_t refCodeVA = 0;
    uint64_t refFunctionVA = 0;
    std::string refFunctionName;
    uint64_t gateVA = 0;
    uint32_t gateSize = 0;
    std::string gateInsn;
    std::string compareInsn;
    uint64_t gateFunctionVA = 0;
    std::string gateFunctionName;
    bool gateJumpsToString = false;
    bool cfgVerified = false;
    int callerHops = 0;
    std::string summary;
};

// Locate the controlling conditional branch(es) that route execution to a given
// string VA (either within the referencing function itself, or up to 3 caller hops
// when the string is referenced unconditionally inside a helper/UI-page function).
// When pristineBytes is supplied, already-patched gates remain discoverable so
// post-patch re-analysis can verify remaining paths accurately.
std::vector<StringGateRoute> FindGatesRoutingToString(
    const BinaryFile& binary,
    IDisassembler* decoder,
    uint64_t stringVA,
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const uint64_t> knownRefCodeVAs = {},
    std::string_view stringHint = {},
    std::span<const uint8_t> pristineBytes = {});

enum class StartupStateGraphNodeKind : uint8_t {
    PrerequisiteGate = 0,   // Upstream conditional branch controlling whether an initializer/caller runs
    CallerFunction,         // Upstream caller/dispatcher function that invokes or registers an initializer
    InitFunction,           // Initialization function that sets a state variable or starts a stage
    StateVariable,          // Global state flag/pointer checked before the uninitialized error path
    StringCheckSite,        // Function + conditional check guarding an uninitialized error string
    UninitializedString,    // Error string literal (e.g. "platform manager not initialized")
    PatchConflict,          // Active analyst patch that prematurely skips an initializer
};

inline const char* StartupStateGraphNodeKindName(StartupStateGraphNodeKind kind) noexcept {
    switch (kind) {
    case StartupStateGraphNodeKind::PrerequisiteGate:    return "PREREQ GATE";
    case StartupStateGraphNodeKind::CallerFunction:      return "CALLER";
    case StartupStateGraphNodeKind::InitFunction:        return "INITIALIZER";
    case StartupStateGraphNodeKind::StateVariable:       return "STATE VAR";
    case StartupStateGraphNodeKind::StringCheckSite:     return "CHECK SITE";
    case StartupStateGraphNodeKind::UninitializedString: return "UNINIT STRING";
    case StartupStateGraphNodeKind::PatchConflict:       return "PATCH CONFLICT";
    }
    return "NODE";
}

enum class StartupStateGraphEdgeKind : uint8_t {
    ControlsCaller = 0, // PrerequisiteGate -> CallerFunction or InitFunction
    CallsInit,          // CallerFunction -> InitFunction or StringCheckSite
    WritesState,        // InitFunction -> StateVariable
    ReadsState,         // StateVariable -> StringCheckSite
    TriggersString,     // StringCheckSite -> UninitializedString
    BlocksByPatch,      // PatchConflict -> InitFunction / StateVariable
};

struct StartupStateGraphNode {
    uint32_t id = 0;
    StartupStateGraphNodeKind kind = StartupStateGraphNodeKind::InitFunction;
    uint64_t address = 0;      // Primary VA (gate VA, function VA, state var VA, or string VA)
    uint64_t functionVA = 0;   // Enclosing function VA when applicable
    std::string label;         // Concise header title shown inside the node
    std::string subtitle;      // Secondary line (e.g. instruction, VA, or function name)
    std::string detail;        // Plain-English explanation shown in the inspector & tooltip
    int layer = 0;             // Compacted left-to-right column index (0 = earliest prerequisite)
    bool hasBypassGate = false;
    uint64_t gateVA = 0;
    bool gateJumpsToAccept = false;
    bool hasPatchConflict = false;
    float x = 0.0f;
    float y = 0.0f;
    float width = 220.0f;
    float height = 74.0f;
};

struct StartupStateGraphEdge {
    uint32_t fromId = 0;
    uint32_t toId = 0;
    StartupStateGraphEdgeKind kind = StartupStateGraphEdgeKind::CallsInit;
    std::string label;
};

struct StartupStateDependencyGraph {
    bool valid = false;
    std::string summary;
    std::vector<StartupStringRef> discoveredStrings;
    std::vector<StartupStateGraphNode> nodes;
    std::vector<StartupStateGraphEdge> edges;
    size_t uninitStringCount = 0;
    size_t initializerCount = 0;
    size_t gateCount = 0;
    size_t conflictCount = 0;
    float boundsWidth = 0.0f;
    float boundsHeight = 0.0f;
};

// Automatically inspect references to uninitialized/not-started error strings
// (e.g. "platform manager not initialized", "hasn't started", or a specific seeded
// string/function VA) and build a layered dependency graph of caller prerequisites,
// initialization functions, checked state variables, check sites, and patch conflicts.
StartupStateDependencyGraph BuildStartupStateDependencyGraph(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {},
    uint64_t seedTargetVA = 0,
    std::string_view seedLabelHint = {},
    size_t maxAutoStrings = 12,
    std::span<const uint64_t> knownRefCodeVAs = {});

enum class BranchSteeringGoal : uint8_t {
    AvoidTarget = 0, // Steer execution AWAY from this string/area (e.g. avoid "wrong crack me input")
    ReachTarget,     // Steer execution INTO this string/area (e.g. reach "Access Granted" or a stage)
};

inline const char* BranchSteeringGoalName(BranchSteeringGoal goal) noexcept {
    return goal == BranchSteeringGoal::ReachTarget ? "Reach Area (Must Hit)" : "Avoid Area (Don't Hit)";
}

enum class BranchPathVerdict : uint8_t {
    RecommendedUpstreamInit = 0, // Best: upstream initializer gate exists — patching it initializes state so all branches pass cleanly
    SafeDirectBypass,            // Direct branch bypass is clean (no null-deref or critical lock side effects detected)
    ObserveAtRuntime,            // Multiple plausible paths / no static initializer proof — verify which branch hits live
    CautionSideEffects,          // Branch shares function with stateful writes or sync/lock side effects
    AvoidNullDerefOrCrash,       // Success fallthrough dereferences the tested pointer/register — direct bypass risks crash
    AlreadyPatched,              // Gate bytes already modified vs pristine bytes
};

inline const char* BranchPathVerdictName(BranchPathVerdict verdict) noexcept {
    switch (verdict) {
    case BranchPathVerdict::RecommendedUpstreamInit: return "PATCH UPSTREAM INIT";
    case BranchPathVerdict::SafeDirectBypass:        return "SAFE DIRECT PATCH";
    case BranchPathVerdict::ObserveAtRuntime:        return "VERIFY LIVE";
    case BranchPathVerdict::CautionSideEffects:      return "CAUTION: SIDE EFFECTS";
    case BranchPathVerdict::AvoidNullDerefOrCrash:   return "AVOID: CRASH RISK";
    case BranchPathVerdict::AlreadyPatched:          return "ALREADY PATCHED";
    }
    return "INSPECT";
}

inline const char* BranchPathGoalVerdictName(BranchSteeringGoal goal, BranchPathVerdict verdict) noexcept {
    if (goal == BranchSteeringGoal::ReachTarget) {
        switch (verdict) {
        case BranchPathVerdict::RecommendedUpstreamInit: return "PATCH UPSTREAM INIT";
        case BranchPathVerdict::SafeDirectBypass:        return "FORCE REACH PATH";
        case BranchPathVerdict::ObserveAtRuntime:        return "VERIFY LIVE -> REACH";
        case BranchPathVerdict::CautionSideEffects:      return "CAUTION: FORCE REACH";
        case BranchPathVerdict::AvoidNullDerefOrCrash:   return "AVOID: CRASH RISK";
        case BranchPathVerdict::AlreadyPatched:          return "ALREADY PATCHED";
        }
    } else {
        switch (verdict) {
        case BranchPathVerdict::RecommendedUpstreamInit: return "PATCH UPSTREAM INIT";
        case BranchPathVerdict::SafeDirectBypass:        return "AVOID THIS PATH";
        case BranchPathVerdict::ObserveAtRuntime:        return "VERIFY LIVE -> AVOID";
        case BranchPathVerdict::CautionSideEffects:      return "CAUTION: SIDE EFFECTS";
        case BranchPathVerdict::AvoidNullDerefOrCrash:   return "AVOID: CRASH RISK";
        case BranchPathVerdict::AlreadyPatched:          return "ALREADY PATCHED";
        }
    }
    return BranchPathVerdictName(verdict);
}

struct BranchPathAssessment {
    uint32_t pathIndex = 0;                 // 1-based rank after decision sorting
    uint64_t stringVA = 0;
    std::string stringText;                 // Exact case-preserved string text
    uint64_t refCodeVA = 0;                 // Code VA referencing the string
    uint64_t gateVA = 0;                    // Controlling conditional branch (Jcc) VA
    uint32_t gateSize = 0;
    bool gateJumpsToError = false;          // true = taken branch goes to target string/area; false = fallthrough goes to target
    std::string gateInsn;                   // e.g. "je 0x14000118F"
    std::string conditionInsn;              // e.g. "cmp byte [0x140002340], 0" or "test rax, rax"
    uint64_t functionVA = 0;
    std::string functionName;
    int callerHops = 0;
    std::vector<std::string> callerNames;   // Callers that enter this function
    std::vector<uint64_t> callerVAs;

    // Static evidence
    uint64_t testedStateVarVA = 0;          // Global state variable VA tested right before gateVA (if any)
    uint64_t getterFnVA = 0;                // Singleton getter function called right before null test (if any)
    bool testsNullPointer = false;          // true if `test reg, reg` / `cmp reg, 0` / `cmp qword [rip+...], 0` precedes gate
    bool successPathDerefsTestedReg = false;// true if non-error path immediately derefs that pointer -> crash risk
    bool hasStatefulSideEffects = false;
    bool alreadyPatched = false;
    bool cfgVerified = false;               // true when bounded function CFG proved exactly one edge enters target
    bool patchEffectVerified = false;       // true when post-patch CFG simulation proved the patch changes target reachability
    bool isPartOfMultiGateChain = false;    // true when sibling active gates also guard/route to this target
    uint32_t siblingActiveGatesInFn = 0;    // count of other active controlling gates for the same target/function
    bool matchesExactSeedString = false;    // true when this path belongs to the user's exact VA / exact-case string

    // Upstream initializer link
    bool hasUpstreamInit = false;
    uint64_t upstreamInitFnVA = 0;
    std::string upstreamInitFnName;
    uint64_t upstreamGateVA = 0;
    uint32_t upstreamGateSize = 0;
    bool upstreamGateJumpsToAccept = false;
    std::string upstreamGateInsn;
    bool hasActivePatchConflict = false;
    uint64_t conflictPatchVA = 0;

    // Decision & verified patch proposal
    BranchPathVerdict verdict = BranchPathVerdict::ObserveAtRuntime;
    int priorityScore = 0;
    std::string whenItTriggers;             // Plain-English explanation of when this branch fires
    std::string whyVerdict;                 // Plain-English rationale for patching / avoiding / observing
    uint64_t recommendedPatchVA = 0;        // Upstream gate VA if available, else direct gateVA (0 if avoid)
    std::string recommendedPatchSummary;
    std::vector<uint8_t> recommendedOrigBytes;
    std::vector<uint8_t> recommendedPatchedBytes;
};

struct MultiBranchPathReport {
    bool valid = false;
    BranchSteeringGoal goal = BranchSteeringGoal::AvoidTarget;
    bool exactCaseOnly = false;             // true when restricted strictly to exact VA / exact-case text
    bool exactSeedHadZeroStaticRefs = false;// true when exact-case seed had 0 static refs while a case-variant sibling had refs
    std::string exactSeedDiagnostic;        // Explicit diagnostic when exact-case string had 0 static refs
    std::string queryLabel;
    std::string decisionSummary;
    std::vector<StartupStringRef> matchedStrings; // All case-variant / matching strings grouped together
    std::vector<BranchPathAssessment> paths;
    int bestPathIndex = -1;
    size_t upstreamInitCount = 0;
    size_t safeDirectCount = 0;
    size_t avoidCrashCount = 0;
    size_t activeActionableCount = 0;       // Unpatched actionable non-crash gates still active
    size_t alreadyPatchedCount = 0;         // Controlling gates already modified by active patches
    bool allStaticPathsSatisfied = false;   // Static CFG confirms 0 remaining active gates contradict goal
    std::vector<int> completePatchPathIndices; // Ordered path indices for complete multi-gate bypass / reach chain
    std::string completePatchSummary;       // Plain-English explanation of the complete multi-gate plan
};

// Inspect a string or code area (optionally grouping case-insensitive variants such as
// "platform manager not initialized" and "Platform Manager not initialized") and
// analyze every separate branch/path that leads to it: when each branch triggers,
// whether bypassing it risks a null-pointer crash, whether an upstream initializer
// gate fixes all downstream branches cleanly, and what exact patch either steers
// execution AWAY from (`AvoidTarget`) or INTO (`ReachTarget`) that area.
MultiBranchPathReport AnalyzeMultiBranchStringPaths(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {},
    uint64_t seedTargetVA = 0,
    std::string_view seedTextHint = {},
    std::span<const uint64_t> knownRefCodeVAs = {},
    BranchSteeringGoal goal = BranchSteeringGoal::AvoidTarget,
    bool exactCaseOnly = false);

enum class CrackmePatchStepRole : uint8_t {
    RevertConflictingPatch = 0,
    PreserveLoginAndBypassGate,
    EnableHashStageStart,
    ForceHashComparePass,
    FixNullDerefUpstreamInit,
};

inline const char* CrackmePatchStepRoleName(CrackmePatchStepRole role) noexcept {
    switch (role) {
    case CrackmePatchStepRole::RevertConflictingPatch:     return "REVERT CONFLICT";
    case CrackmePatchStepRole::PreserveLoginAndBypassGate: return "UPSTREAM GATE";
    case CrackmePatchStepRole::EnableHashStageStart:       return "START STAGE";
    case CrackmePatchStepRole::ForceHashComparePass:       return "FINAL GATE";
    case CrackmePatchStepRole::FixNullDerefUpstreamInit:   return "NULLPTR FIX";
    }
    return "PATCH";
}

struct NullptrCrashFinding {
    uint64_t checkGateVA = 0;
    uint32_t checkGateSize = 0;
    uint64_t functionVA = 0;
    std::string functionName;
    uint64_t stringVA = 0;
    std::string stringText;
    uint64_t testedPointerVA = 0;
    uint64_t getterFnVA = 0;
    std::string conditionSummary;
    bool bypassAlreadyPatched = false; // Active patch bypassed this null-pointer guard -> crash risk!
    bool hasUpstreamInit = false;
    uint64_t upstreamInitFnVA = 0;
    std::string upstreamInitFnName;
    uint64_t upstreamGateVA = 0;
    uint32_t upstreamGateSize = 0;
    std::string upstreamFixSummary;
    std::vector<uint8_t> upstreamOrigBytes;
    std::vector<uint8_t> upstreamPatchedBytes;
    bool hasActivePatchConflict = false;
    uint64_t conflictPatchVA = 0;
    std::string diagnosis;
    std::string remediation;
};

struct CrackmeGateDiscovery {
    bool found = false;
    uint64_t functionVA = 0;
    std::string functionName;
    uint64_t compareVA = 0;
    std::string compareInsn;
    uint64_t gateVA = 0;
    uint32_t gateSize = 0;
    std::string gateInsn;
    uint64_t passTargetVA = 0;
    uint64_t failTargetVA = 0;
    bool gateJumpsToPass = false;
    bool hasStatefulSideEffects = false;
    std::vector<uint64_t> stateVarsWritten;
    std::vector<uint64_t> stateVarsRead;
    std::string matchedEvidence;
};

struct CrackmePatchStep {
    int order = 0;
    CrackmePatchStepRole role = CrackmePatchStepRole::ForceHashComparePass;
    bool safeDefault = true;
    bool alreadySatisfied = false;
    uint64_t targetVA = 0;
    uint64_t functionVA = 0;
    std::string functionName;
    std::string title;
    std::string rationale;
    std::string originalInsn;
    std::string patchedInsn;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
    std::vector<std::string> preservedSideEffects;
};

struct CrackmeLoginHashHelperRequest {
    uint64_t loginHintVA = 0;
    uint64_t hashStageHintVA = 0;
    uint64_t compareGateHintVA = 0;
    std::string passStringHint;
    std::string failStringHint;
};

struct CrackmeLoginHashHelperReport {
    bool valid = false;
    std::string summary;
    CrackmeGateDiscovery loginGate;
    CrackmeGateDiscovery hashStage;
    CrackmeGateDiscovery compareGate;
    StagePrerequisiteDiagnosis hashStageDiagnosis;
    std::vector<std::string> warnings;
    std::vector<CrackmePatchStep> patchSteps;
    std::vector<NullptrCrashFinding> nullptrFindings;
    std::vector<std::string> verificationSteps;
};

// Dedicated Crackme Login & Username-Hashing Gate Prerequisite Helper and
// ordered multi-step Patch Generator.
// Discovers (or accepts analyst overrides for) the Login Gate, Username Hashing
// Stage (including upstream state/thread/timer prerequisites and active-patch
// conflicts), and final Username Hash / Login Comparison Gate, then emits an
// ordered, byte-verified patch bundle that preserves stateful login/init writes
// while ensuring the username hashing stage starts and the comparison passes.
CrackmeLoginHashHelperReport AnalyzeAndBuildCrackmeLoginHashPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {},
    const CrackmeLoginHashHelperRequest& request = {});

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

// Compute a recognized 32/64-bit hash or rolling checksum ("FNV-1a 32-bit",
// "FNV-1a 64-bit", "DJB2 32-bit", "CRC32", "Additive Byte Sum", "XOR Byte Checksum")
// over `text`. Returns true when `algorithmName` is supported.
bool ComputeKnownPrerequisiteHash(
    std::string_view algorithmName,
    std::string_view text,
    uint64_t& digestOut) noexcept;

// Build a checked FILE patch plan from a discovered StartupRequirement using an
// explicit strategy:
//  - PatchValidExample: writes `candidateExample` into an in-place 0x00-padded
//    data string slot or verified `cmp ..., imm8` immediate sequence.
//  - SmartBypassGate: polarity-aware gate neutralization at `req.gateVA` (NOPs a
//    jump-to-reject branch, or rewrites a jump-to-accept branch into unconditional JMP).
//  - ForceValidatorReturnTrue: rewrites the validator function entry at `req.checkVA`
//    with `mov eax, 1; ret` (`B8 01 00 00 00 C3`) so every caller sees success.
StartupRequirementPatchPlan BuildStartupRequirementPatchPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const StartupRequirement& req,
    std::string_view candidateExample,
    StartupPatchStrategy strategy);

StartupRequirementPatchPlan BuildStartupRequirementPatchPlan(
    const BinaryFile& binary,
    IDisassembler* decoder,
    const StartupRequirement& req,
    std::string_view candidateExample,
    bool preferLiteralPatch);

enum class DisasmBranchRowRole : uint8_t {
    None = 0,
    UpstreamGate,     // Upstream prerequisite branch controlling an initializer
    UpstreamInit,     // Upstream initializer function entry
    PrecursorCond,    // Precursor condition/test window immediately feeding a gate
    BranchGate,       // Controlling conditional branch (Jcc) for a precursor path
    ErrorStringRef,   // Instruction referencing the initialization error string
};

inline const char* DisasmBranchRowRoleLabel(DisasmBranchRowRole role) noexcept {
    switch (role) {
    case DisasmBranchRowRole::UpstreamGate:   return "UPSTREAM GATE";
    case DisasmBranchRowRole::UpstreamInit:   return "INIT FN";
    case DisasmBranchRowRole::PrecursorCond:  return "COND";
    case DisasmBranchRowRole::BranchGate:     return "BRANCH GATE";
    case DisasmBranchRowRole::ErrorStringRef: return "ERROR REF";
    default:                                  return "";
    }
}

struct DisasmBranchPathTrack {
    uint32_t pathIndex = 0;         // 1-based index matching BranchPathAssessment::pathIndex
    uint32_t lane = 0;              // 0-based side-by-side gutter rail lane
    BranchPathVerdict verdict = BranchPathVerdict::ObserveAtRuntime;
    uint64_t functionVA = 0;
    std::string functionName;
    uint64_t stringVA = 0;
    std::string stringText;
    uint64_t conditionStartVA = 0;  // Start of precursor test/cmp window before gateVA
    uint64_t gateVA = 0;            // Controlling conditional branch (Jcc) VA
    uint32_t gateSize = 0;
    uint64_t gateTargetVA = 0;      // Decoded taken target of gateVA (0 if unresolved)
    bool gateJumpsToError = false;
    uint64_t refCodeVA = 0;         // Code VA referencing the initialization check string
    uint64_t upstreamGateVA = 0;    // Upstream prerequisite gate VA (0 if none)
    uint64_t upstreamInitFnVA = 0;  // Upstream initializer entry VA (0 if none)
    std::string gateInsn;
    std::string conditionInsn;
    std::string whenItTriggers;
    std::string whyVerdict;
    uint64_t recommendedPatchVA = 0;
    std::vector<uint64_t> waypoints; // Ordered key VAs for stepping along this path
};

struct DisasmBranchOverlay {
    bool valid = false;
    std::string queryText;
    std::string summary;
    std::vector<DisasmBranchPathTrack> tracks;
    struct RowMark {
        uint64_t va = 0;
        uint32_t trackIndex = 0;
        DisasmBranchRowRole role = DisasmBranchRowRole::None;
    };
    std::vector<RowMark> marks; // Sorted by va for bounded O(log N) clipper lookup
};

// Build a clipper-friendly disassembly highlight & gutter-rail model from a
// MultiBranchPathReport so separate precursor paths leading into initialization
// check strings can be visualized side-by-side directly in the disassembly view.
DisasmBranchOverlay BuildDisasmBranchOverlay(
    const BinaryFile& binary,
    const MultiBranchPathReport& report);

// Bounded lookup for a visible disassembly VA against `overlay`. Returns true if
// `va` belongs to one or more precursor paths; sets `primaryTrackOut` (preferring
// `selectedTrack` if it touches `va`), `roleOut`, and `trackMaskOut` (bit i set
// when track i <= 31 touches `va`).
bool LookupDisasmBranchOverlayAtVA(
    const DisasmBranchOverlay& overlay,
    uint64_t va,
    int selectedTrack,
    int& primaryTrackOut,
    DisasmBranchRowRole& roleOut,
    uint32_t& trackMaskOut) noexcept;

// =============================================================================
// Patch Verification & Diagnostic Console
// =============================================================================
struct PatchVerificationInputRecord {
    size_t patchIndex = 0;
    uint64_t address = 0;
    uint64_t patchSetId = 0;
    std::string patchSetName;
    bool setEnabled = true;
    std::vector<uint8_t> orig;
    std::vector<uint8_t> bytes;
};

enum class PatchVerifySeverity : uint8_t {
    Ok = 0,
    Info,
    Warning,
    CrashRisk,
    Error,
};

inline const char* PatchVerifySeverityName(PatchVerifySeverity sev) noexcept {
    switch (sev) {
    case PatchVerifySeverity::Ok:        return "OK";
    case PatchVerifySeverity::Info:      return "INFO";
    case PatchVerifySeverity::Warning:   return "WARN";
    case PatchVerifySeverity::CrashRisk: return "CRASH RISK";
    case PatchVerifySeverity::Error:     return "ERROR";
    }
    return "INFO";
}

enum class PatchIssueCode : uint8_t {
    None = 0,
    EmptyPatch,
    LengthMismatch,
    UnmappedAddress,
    SectionBoundsOverflow,
    CurrentImageByteMismatch,
    PristineOverlapMismatch,
    ActiveOverlapConflict,
    InstructionBoundarySplit,
    BrokenRelativeBranchTarget,
    NonExecutableSectionCodeWrite,
    NullDerefCrashBypass,
    SkippedUpstreamInitializer,
    DisabledPatchSet,
};

inline const char* PatchIssueCodeName(PatchIssueCode code) noexcept {
    switch (code) {
    case PatchIssueCode::None:                          return "OK";
    case PatchIssueCode::EmptyPatch:                    return "EMPTY PATCH";
    case PatchIssueCode::LengthMismatch:                return "LENGTH MISMATCH";
    case PatchIssueCode::UnmappedAddress:               return "UNMAPPED VA";
    case PatchIssueCode::SectionBoundsOverflow:         return "SECTION OVERFLOW";
    case PatchIssueCode::CurrentImageByteMismatch:      return "BYTE MISMATCH";
    case PatchIssueCode::PristineOverlapMismatch:       return "ORIG OVERLAP MISMATCH";
    case PatchIssueCode::ActiveOverlapConflict:         return "OVERLAP CONFLICT";
    case PatchIssueCode::InstructionBoundarySplit:      return "INSN ALIGN SPLIT";
    case PatchIssueCode::BrokenRelativeBranchTarget:    return "BROKEN BRANCH TARGET";
    case PatchIssueCode::NonExecutableSectionCodeWrite: return "NON-EXEC CODE WRITE";
    case PatchIssueCode::NullDerefCrashBypass:          return "NULLPTR CRASH BYPASS";
    case PatchIssueCode::SkippedUpstreamInitializer:    return "SKIPS INITIALIZER";
    case PatchIssueCode::DisabledPatchSet:              return "SET DISABLED";
    }
    return "ISSUE";
}

struct PatchVerificationEntry {
    size_t patchIndex = 0;
    uint64_t va = 0;
    uint64_t rva = 0;
    uint64_t fileOffset = 0;
    bool hasFileOffset = false;
    uint64_t patchSetId = 0;
    std::string patchSetName;
    bool setEnabled = true;
    std::string sectionName;
    bool sectionExecutable = false;
    bool sectionWritable = false;
    uint64_t functionVA = 0;
    uint64_t functionOffset = 0;
    std::string functionName;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
    std::vector<uint8_t> currentImageBytes;
    std::string origDisasm;
    std::string patchedDisasm;
    PatchVerifySeverity severity = PatchVerifySeverity::Ok;
    std::vector<PatchIssueCode> issueCodes;
    std::string statusLabel;
    std::string diagnosticSummary;
    std::string remediationHint;
    bool hasAutoFix = false;
    bool autoFixRevertsThisPatch = false;
    uint64_t autoFixTargetVA = 0;
    std::vector<uint8_t> autoFixOrigBytes;
    std::vector<uint8_t> autoFixPatchedBytes;
    std::string autoFixLabel;
    uint64_t relatedInitFnVA = 0;
    std::string relatedInitFnName;
    uint64_t relatedStateVarVA = 0;
    uint64_t relatedGetterFnVA = 0;
    size_t overlappingPatchIndex = ~size_t{0};
};

struct PatchDiagnosticLogLine {
    PatchVerifySeverity severity = PatchVerifySeverity::Info;
    PatchIssueCode code = PatchIssueCode::None;
    size_t patchIndex = ~size_t{0};
    uint64_t va = 0;
    uint64_t fileOffset = 0;
    std::string tag;
    std::string message;
};

struct PatchVerificationReport {
    bool valid = false;
    uint64_t imageBase = 0;
    size_t totalPatches = 0;
    size_t activePatches = 0;
    size_t disabledPatches = 0;
    size_t okCount = 0;
    size_t warningCount = 0;
    size_t crashRiskCount = 0;
    size_t errorCount = 0;
    bool safeToRun = true;
    std::string headline;
    std::vector<PatchVerificationEntry> entries;
    std::vector<NullptrCrashFinding> nullptrFindings;
    std::vector<PatchDiagnosticLogLine> consoleLines;
};

// Bounded scan of uninitialized-singleton null-pointer checks across the binary,
// identifying guards whose direct bypass crashes (null deref), active patches that
// already bypassed such guards or broke their upstream initializer, and safe upstream
// initializer gate patches suitable for mass-patch bundles.
std::vector<NullptrCrashFinding> ScanNullPointerCrashRisks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes = {},
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {});

// Comprehensive pre-flight patch verification and diagnostic audit: validates VA/RVA/file
// offset mapping, section permissions, byte length & current-image sync, overlap/conflict
// semantics, instruction boundary alignment, patched relative branch targets, null-pointer
// guard bypasses, and skipped upstream initializers before execution.
PatchVerificationReport VerifyAppliedPatchesAndCrashRisks(
    const BinaryFile& binary,
    IDisassembler* decoder,
    std::span<const uint8_t> pristineBytes,
    std::span<const PatchVerificationInputRecord> patches,
    std::span<const StartupFunctionSpan> functions = {},
    std::span<const StartupStringRef> strings = {});

} // namespace ds
