#pragma once
//
// AntiDebug.h
// Pure policy and state for the opt-in "Hide Debugger" layer.  This file has no
// Win32 dependency: the debugger event loop supplies the actual memory/context
// operations, while this module owns conservative decisions, pristine-byte
// bookkeeping, and deterministic virtual time.
//
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

class BinaryFile;

enum class RdtscInterception : uint8_t {
    Off,
    MainExecutable,
    AllExecutableImages,
};

enum class VirtualPatchKind : uint8_t {
    RedirectRip = 0,       // Unconditional RIP = ImageBase + targetRva (NOPs, JMP rel8/rel32)
    ConditionalRip,        // Jcc: if EvaluateX86Jcc(jccCondition, eflags) -> targetRva else fallthroughRva
    WriteRaxAndAdvance,    // RAX/AL = immValue; RIP = ImageBase + targetRva (inline mov/xor + NOPs)
    ReturnImm,             // [optional RAX/AL = immValue]; RIP = [RSP]; RSP += ptrSize + stackPopExtra
};

struct VirtualPatchRule {
    uint32_t rva = 0;
    VirtualPatchKind kind = VirtualPatchKind::RedirectRip;
    uint32_t targetRva = 0;
    uint32_t fallthroughRva = 0;
    uint8_t jccCondition = 0;   // 0x0..0xF standard x86 condition code
    uint8_t regIndex = 0;       // 0=RAX, 1=RCX, 2=RDX, 3=RBX, 5=RBP, 6=RSI, 7=RDI, 8..15=R8..R15
    uint8_t regWidth = 8;       // 1 = low byte, 8 = full 32/64-bit GPR
    bool writeRax = false;      // true when writing `immValue` to GPR `regIndex`
    bool writeSetcc = false;    // true when writing EvaluateX86Jcc(setccCondition, rflags) to low byte of `regIndex`
    uint8_t setccCondition = 0;
    bool writeCarryFlag = false;
    bool carryFlagValue = false;
    uint16_t stackPopExtra = 0; // C2 imm16 extra stack pop bytes
    uint64_t immValue = 0;
    std::vector<uint8_t> origBytes;
};

bool EvaluateX86Jcc(uint8_t cc0to15, uint32_t eflags) noexcept;
bool CompileVirtualPatchRule(uint32_t rva,
                             std::span<const uint8_t> origBytes,
                             std::span<const uint8_t> patchedBytes,
                             bool is64,
                             VirtualPatchRule& out,
                             std::string* reasonOut = nullptr);

// Every switch is deliberately false/off by default.  The policy is captured at
// attach/launch time so a session cannot become half-concealed while it is running.
struct AntiDebugPolicy {
    bool normalizePeb = false;               // PEB NtGlobalFlag normalization
    bool hideBeingDebugged = false;          // PEB BeingDebugged = 0 (with wake-mediated Pause/Detach)
    bool normalizeProcessHeap = false;       // process-heap Flags + ForceFlags
    bool hideProcessDebugQueries = false;    // NtQueryInformationProcess debug classes
    bool hideKernelDebuggerQuery = false;    // NtQuerySystemInformation class 35
    bool acceptThreadHideRequests = false;   // Nt[Query/Set]InformationThread class 17
    bool neutralizeInvalidHandleClose = false;// NtClose + direct-syscall invalid-handle probe
    bool maskDebugRegisters = false;         // NtGet/SetContextThread mediation
    bool hardwareEntryBreakpoint = false;    // byte-clean DR execute entry breakpoint for packed stubs
    bool preserveCodeIntegrity = false;      // skip all INT3 code patches in ntdll/images (VMProtect/Themida CRC safe)
    bool byteCleanNtdllDrHooks = false;      // byte-clean DR0-DR3 traps on ntdll NtQueryInformationProcess/GetContext/SetThread/SystemInfo (0xCC-free)
    bool interceptDirectSyscalls = false;    // byte-clean NX-only page guard + DR0-DR3 promotion for direct x64 0F 05 syscalls
    std::vector<uint64_t> pinnedDirectSyscallRvas; // up to 3 main-image RVAs armed directly on DR0-DR3 (0 page faults, survives VirtualProtect)
    std::vector<VirtualPatchRule> virtualPatchRules; // zero-byte DR0-DR3 CONTEXT-only virtual patches
    bool syntheticClock = false;             // NtQueryPerformanceCounter/SystemTime
    RdtscInterception rdtsc = RdtscInterception::Off;

    bool enabled() const;
    bool requiresNtdllHooks() const;
    bool mediatesCalls() const;
    bool usesDirectSyscallMediation() const;
};

// Protector-safe default: conceals PEB BeingDebugged/NtGlobalFlag, heap flags,
// hardware entry BP, first-chance invalid-handle exceptions, and byte-clean
// direct-syscall interception (NX-only pages + DR0-DR3 promotion) WITHOUT
// writing any 0xCC patches into ntdll.dll or target code (VMProtect/Themida safe).
AntiDebugPolicy RecommendedAntiDebugPolicy();

// Full user-mode API hook preset: adds INT3 traps on ntdll query/thread/context/clock
// exports for targets that do not hash ntdll.dll in memory.
AntiDebugPolicy ApiHookAntiDebugPolicy();

enum class AntiDebugCall : uint8_t {
    NtQueryInformationProcess,
    NtQuerySystemInformation,
    NtQueryInformationThread,
    NtSetInformationThread,
    NtClose,
    NtGetContextThread,
    NtSetContextThread,
    NtContinue,
    NtQueryObject,
    NtQueryVirtualMemory,
    NtQueryPerformanceCounter,
    NtQuerySystemTime,
};

enum class AntiDebugOutput : uint8_t {
    None,
    ZeroPointer,
    OneU32,
    KernelDebuggerInfo, // {DebuggerEnabled=FALSE, DebuggerNotPresent=TRUE}
    FalseByte,
    ZeroThreeBytes,     // SystemKernelDebuggerInformationEx {Allowed=0, Enabled=0, Present=0}
};

struct AntiDebugDecision {
    bool intercept = false;
    uint32_t status = 0;              // NTSTATUS bit pattern
    AntiDebugOutput output = AntiDebugOutput::None;
    size_t requiredOutputBytes = 0;
    const char* reason = "pass through";
};

// infoClass/outputLength are ignored for calls that do not use them.  `invalidHandle`
// must come from a real handle-table probe; the pure policy never guesses validity.
AntiDebugDecision DecideAntiDebugCall(const AntiDebugPolicy& policy,
                                      AntiDebugCall call,
                                      uint32_t infoClass = 0,
                                      size_t outputLength = 0,
                                      bool invalidHandle = false,
                                      size_t pointerSize = sizeof(uint64_t),
                                      bool sameTargetHandle = true,
                                      bool informationBufferPresent = true);

// Bytes removed by the callee's `ret N` for 32-bit NTAPI/stdcall exports.
// x64 uses caller-owned shadow space and therefore never uses this value.
size_t AntiDebugX86StackArgumentBytes(AntiDebugCall call);

// Stable normalizers used by the Win32 adapter after it has read the pristine fields.
uint32_t NormalizeNtGlobalFlag(uint32_t value);
uint32_t NormalizeHeapFlags(uint32_t value);
uint32_t NormalizeHeapForceFlags(uint32_t value);

struct PristineMemoryPatch {
    uint64_t address = 0;
    std::vector<uint8_t> original;
    std::vector<uint8_t> concealed;
    std::string label;
};

// First observation wins.  This prevents a repeated normalization tick from
// accidentally treating its own concealed bytes as the pristine detach value.
class PristinePatchSet {
public:
    bool remember(uint64_t address,
                  const std::vector<uint8_t>& original,
                  const std::vector<uint8_t>& concealed,
                  std::string_view label) noexcept;
    bool forget(uint64_t address) noexcept;
    const std::vector<PristineMemoryPatch>& patches() const { return patches_; }
    const PristineMemoryPatch* find(uint64_t address) const;
    static bool shouldRestore(const PristineMemoryPatch& patch,
                              const std::vector<uint8_t>& current);
    void clear() { patches_.clear(); }

private:
    std::vector<PristineMemoryPatch> patches_;
};

struct DebugRegisterState {
    std::array<uint64_t, 4> address{};
    uint64_t dr6 = 0;
    uint64_t dr7 = 0;
};

DebugRegisterState MaskDebugRegisters(const DebugRegisterState& in);
bool CanMediateSetContext(bool targetsCurrentEventThread, uint32_t contextFlags);
bool AntiDebugTrapRangeValid(uint64_t ownerImageBase, uint64_t ownerImageSize,
                             uint64_t address, size_t instructionLength);

struct PendingAntiDebugRearm {
    uint32_t tid = 0;
    uint64_t address = 0;
    uint64_t ownerImageBase = 0;
};

// Debug events resume every thread, so several threads can simultaneously be
// trap-stepping different restored hook entries. Keep one non-overwritable
// pending re-arm per thread and consume it only on that thread's #DB.
class AntiDebugRearmState {
public:
    bool begin(uint32_t tid, uint64_t address, uint64_t ownerImageBase) noexcept;
    const PendingAntiDebugRearm* find(uint32_t tid) const noexcept;
    bool hasAddress(uint64_t address) const noexcept;
    std::optional<PendingAntiDebugRearm> take(uint32_t tid) noexcept;
    std::optional<PendingAntiDebugRearm> takeOwner(uint64_t ownerImageBase) noexcept;
    std::optional<PendingAntiDebugRearm> takeAny() noexcept;
    bool empty() const noexcept { return pending_.empty(); }
    size_t size() const { return pending_.size(); }

private:
    std::vector<PendingAntiDebugRearm> pending_;
};

// Pure helpers for byte-clean x64 direct-syscall (`0F 05`) interception via
// NX-only page demotion (data reads/writes run at native speed with 0 faults)
// paired with DR0-DR3 hardware execute breakpoint promotion.
bool IsExecutablePageProtect(uint32_t protect) noexcept;
uint32_t StripExecutePageProtect(uint32_t protect) noexcept;
std::optional<uint32_t> ParseX64NtdllSyscallNumber(const uint8_t* bytes, size_t len) noexcept;
std::optional<uint32_t> ParseX86NtdllSyscallNumber(const uint8_t* bytes, size_t len) noexcept;
std::optional<size_t> FindX64NtdllSyscallOffset(const uint8_t* bytes, size_t len) noexcept;
size_t CountX64NtdllSyscallStubsOnPage(const uint8_t* pageBytes, size_t len) noexcept;
bool LooksLikeDirectSyscallFollowBytes(const uint8_t* afterSyscall, size_t len) noexcept;
std::vector<uint64_t> FindDirectSyscallCandidates(uint64_t baseVa,
                                                  const uint8_t* bytes,
                                                  size_t len,
                                                  size_t maxCandidates = 4096);

struct HighConfidenceDirectSyscall {
    uint64_t va = 0;
    uint32_t score = 0;
};

// Scores a `0F 05` site at `bytes[syscallOffset]` within `[0, len)` for packed or
// virtualized images (such as VMProtect/Themida) where high-entropy sections produce
// >32 noisy raw `0F 05` pages. Returns 0 unless surrounding bytes match a canonical
// x64 syscall stub (`mov r10, rcx; ...; syscall`) or a clean GPR/stack VM exit/entry
// `syscall` handler (`pop .../mov r10,...; syscall; [in-bounds jmp ->] save rax/...`).
uint32_t ScoreHighConfidenceDirectSyscallSite(const uint8_t* bytes,
                                              size_t len,
                                              size_t syscallOffset) noexcept;
std::vector<HighConfidenceDirectSyscall> FindHighConfidenceDirectSyscalls(
    uint64_t baseVa,
    const uint8_t* bytes,
    size_t len,
    size_t maxResults = 8);

// Zero TotalNumberOfObjects/Handles and HighWaterNumberOfObjects/Handles for any
// "DebugObject" entry inside an x64 or x86 NtQueryObject(ObjectType[s]Information) buffer.
// Returns the number of DebugObject entries scrubbed in-place.
size_t ScrubX64DebugObjectTypesBuffer(uint8_t* buffer, size_t bytesWritten, uint32_t infoClass) noexcept;
size_t ScrubX86DebugObjectTypesBuffer(uint8_t* buffer, size_t bytesWritten, uint32_t infoClass) noexcept;

inline constexpr uint32_t kDirectSyscallSpeculativePromoteFaults = 8;
inline constexpr uint32_t kDirectSyscallHotPagePruneFaults = 64;
inline constexpr size_t   kDirectSyscallMaxGuardedPages = 512;
inline constexpr size_t   kDirectSyscallMaxDrSlots = 4;
inline constexpr size_t   kDirectSyscallMaxSpeculativeDrSlots = 2;
inline constexpr size_t   kDirectSyscallRecentEventCap = 16;

// Parse comma/space/semicolon-separated hex RVAs (optional "0x", "main+", or "+"
// prefix), deduplicated and capped at kDirectSyscallMaxDrSlots.
bool ParsePinnedDirectSyscallRvas(std::string_view text,
                                  std::vector<uint64_t>& out,
                                  std::string* error = nullptr);
std::string FormatPinnedDirectSyscallRvas(const std::vector<uint64_t>& rvas);

struct DirectSyscallEventSummary {
    uint64_t va = 0;
    uint64_t rva = 0;
    uint32_t ssn = 0;
    uint32_t infoClass = 0;
    std::string callName;
    std::string reason;
    bool concealed = false;
    bool viaDr = false;
    uint64_t count = 1;
};

struct PendingNxPageRearm {
    uint32_t tid = 0;
    uint64_t pageBase = 0;
    uint64_t ownerImageBase = 0;
    uint8_t  stepsOnPage = 0;
};

// Multi-thread lease tracker for temporarily-executable NX direct-syscall pages.
// While any thread holds a lease on `pageBase`, the page stays executable; the
// last thread to finish its single-step owns re-stripping EXECUTE.
class NxPageRearmState {
public:
    bool begin(uint32_t tid, uint64_t pageBase, uint64_t ownerImageBase,
               uint8_t stepsOnPage = 0) noexcept;
    const PendingNxPageRearm* find(uint32_t tid) const noexcept;
    bool hasPage(uint64_t pageBase) const noexcept;
    std::optional<PendingNxPageRearm> take(uint32_t tid) noexcept;
    std::optional<PendingNxPageRearm> takeOwner(uint64_t ownerImageBase) noexcept;
    std::optional<PendingNxPageRearm> takeAny() noexcept;
    bool empty() const noexcept { return pending_.empty(); }
    size_t size() const { return pending_.size(); }
    void clear() { pending_.clear(); }

private:
    std::vector<PendingNxPageRearm> pending_;
};

struct SyntheticClockConfig {
    uint64_t qpcStart = 10'000'000;
    uint64_t qpcFrequency = 10'000'000;       // 10 MHz
    uint64_t qpcQuantum = 1'000;              // 100 microseconds/query
    uint64_t systemTimeStart100ns = 132'000'000'000'000'000ULL;
    uint64_t tscStart = 3'000'000'000ULL;
    uint64_t tscQuantum = 300'000;             // ~100 microseconds at 3 GHz
    uint32_t rdtscpAux = 0;
};

struct RdtscValue {
    uint32_t eax = 0;
    uint32_t edx = 0;
    uint32_t ecx = 0;
};

// One correlated virtual timeline. The debugger advances it by the time for which
// the target was actually resumed, while each intercepted query adds a small
// monotonic call-cost quantum. Time spent stopped in a debug event is excluded.
class SyntheticClock {
public:
    explicit SyntheticClock(SyntheticClockConfig config = {});
    void reset(SyntheticClockConfig config = {});
    void advanceRunningQpcTicks(uint64_t ticks);
    uint64_t nextQpc();
    uint64_t qpcFrequency() const { return config_.qpcFrequency; }
    uint64_t nextSystemTime100ns();
    RdtscValue nextTsc(bool rdtscp);

private:
    void advanceQueryQuantum();
    SyntheticClockConfig config_{};
    uint64_t elapsedQpcTicks_ = 0;
};

struct AntiDebugCapabilityReport {
    std::vector<std::string> userModeCoverage;
    std::vector<std::string> beyondUserMode;
};

AntiDebugCapabilityReport BuildAntiDebugCapabilityReport(const AntiDebugPolicy& policy);

struct AntiDebugSessionStats {
    bool active = false;
    AntiDebugPolicy policy{};
    uint64_t memoryFieldsNormalized = 0;
    uint64_t memoryFieldsRestored = 0;
    uint64_t memoryFieldNormalizeFailures = 0;
    uint64_t memoryFieldRestoreFailures = 0;
    uint64_t antiTrapRestoreFailures = 0;
    uint64_t ntdllHooksArmed = 0;
    uint64_t queryCallsConcealed = 0;
    uint64_t contextCallsMediated = 0;
    uint64_t clockCallsSynthesized = 0;
    uint64_t clockRunIntervals = 0;
    uint64_t clockRunningQpcTicks = 0;
    uint64_t clockRunIntervalsClamped = 0;
    uint64_t clockQpcFrequency = 0;
    uint64_t rdtscSitesArmed = 0;
    uint64_t rdtscInstructionsEmulated = 0;
    uint64_t rdtscDiscoveryInstructions = 0;
    uint64_t rdtscDiscoveryImagesCapped = 0;
    bool rdtscDiscoveryBudgetExhausted = false;
    uint64_t rdtscDiscoveryBudgetTotal = 0;
    uint64_t rdtscDiscoveryBudgetRemaining = 0;
    uint64_t directSyscallCandidateSites = 0;
    uint64_t directSyscallPagesArmed = 0;
    uint64_t directSyscallPinnedArmed = 0;
    uint64_t directSyscallNtdllDrsArmed = 0;
    uint64_t directSyscallNxExecFaults = 0;
    uint64_t directSyscallNonSyscallFaults = 0;
    uint64_t directSyscallDrHits = 0;
    uint64_t directSyscallDrPromotions = 0;
    uint64_t directSyscallPagesRetired = 0;
    uint64_t directSyscallPagesPruned = 0;
    uint64_t directSyscallsObserved = 0;
    uint64_t directSyscallsConcealed = 0;
    uint64_t exceptionContextsMasked = 0;
    uint64_t debugObjectQueriesScrubbed = 0;
    uint64_t virtualPatchesArmed = 0;
    uint64_t virtualPatchHits = 0;
    std::vector<DirectSyscallEventSummary> recentDirectSyscalls;
    std::vector<std::string> warnings;
    uint64_t warningsDropped = 0;       // distinct warnings rejected by the cap
    uint64_t warningsDeduplicated = 0;  // repeated warning occurrences suppressed
};

inline constexpr size_t kAntiDebugWarningCap = 32;
bool AddAntiDebugWarning(AntiDebugSessionStats& stats, std::string warning,
                         size_t cap = kAntiDebugWarningCap);
void RecordDirectSyscallEvent(AntiDebugSessionStats& stats,
                              DirectSyscallEventSummary event,
                              size_t cap = kDirectSyscallRecentEventCap);

struct StaticAntiDebugFinding {
    uint64_t va = 0;
    bool hasVA = false;
    std::string indicator;
    std::string category;
    std::string detail;
    bool concealedByPolicy = false;
    std::string mitigationNote;
};

// Pure helpers for Stealth Mode process-naming obfuscation and debugger-signature
// checks during static binary analysis (no Win32 dependencies).
uint64_t ComputeStealthHostSeed(std::string_view executablePathUtf8) noexcept;
std::string BuildStealthHostExecutableName(uint64_t seed) noexcept;
std::string BuildStealthWindowTitle(uint64_t seed = 0) noexcept;
bool ContainsDebuggerSignatureToken(std::string_view text) noexcept;
bool IsObfuscatedStealthProcessName(std::string_view exePathOrLeaf) noexcept;

// Bounded static scan of loaded binary imports and sections for anti-debug APIs,
// process/window debugger-signature scanners, PEB BeingDebugged/NtGlobalFlag reads,
// RDTSC/RDTSCP, and direct x64 syscalls, evaluated against `policy` and `stealthModeActive`.
std::vector<StaticAntiDebugFinding> ScanStaticAntiDebugFindings(
    const BinaryFile& binary,
    const AntiDebugPolicy& policy,
    size_t maxFindings = 128,
    bool stealthModeActive = false);

} // namespace ds

