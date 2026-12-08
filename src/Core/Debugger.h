#pragma once
//
// Debugger.h
// A real Win32 user-mode debugger. Owns the debug session for one process and
// runs the debug-event loop on a dedicated thread (Windows requires the same
// thread that called DebugActiveProcess to service WaitForDebugEvent). The UI
// thread posts commands (continue/step/...) and reads a thread-safe snapshot.
//
// Implements:
//   - attach / detach via the Win32 debug API
//   - software breakpoints (0xCC) with the restore + single-step + re-arm dance
//   - step into  (trap flag, EFLAGS.TF)
//   - step over  (temporary breakpoint after a CALL, else single-step)
//   - step out   (call-depth-counting single-step until the matching RET)
//   - register capture via Get/SetThreadContext
//   - process memory reads for disassembly
//
#include <atomic>
#include <array>
#include <condition_variable>
#include <cstdio>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "Cond.h"   // CondProgram (pre-compiled breakpoint conditions)
#include "DebuggerWakePolicy.h"
#include "AntiDebug.h"
#include "AuthorizationWatch.h"
#include "ActionCapture.h"
#include "MemoryAccessCapture.h"
#include "AttachImagePolicy.h"
#include "DebugTargetIdentity.h"
#include "DebuggerCommand.h"
#include "DebuggerStepOff.h"
#include "DebuggerParkedBreakpoint.h"
#include "DebuggerTemporaryBreakpoint.h"
#include "LiveCodeObservation.h"
#include "LiveListingObservation.h"
#include "DebuggerMemoryCommandPolicy.h"
#include "ProcessMemoryOwnership.h"
#include "RegisterState.h"
#include "DebuggerCommands.h"
#include "DebuggerExecutionSamples.h"
#include "DebuggerHardwareMutation.h"
#include "DebuggerMemoryMutation.h"
#include "DllDebugPlan.h"
#include "NetworkObservation.h"
#include "TraceCoverage.h"
#include "ReturnHistory.h"
#include "GameMakerSession.h"
#include "OwnedTask.h"

namespace ds {
struct OwnedModuleReadIdentity;

class IDisassembler;
struct NativeMemoryApi;
struct NativeThreadControlApi;
struct NativeRegisterApi;
struct NativeExecutionSampleApi;
struct NativeHardwareApi;

enum class DbgState { Detached, Running, Paused, Terminated };

// Lifecycle work has its own state: Starting/Stopping never grant authority to
// read or modify a target. DbgState continues to describe the actual session.
enum class DbgLifecycleState { Detached, Starting, Attached, Paused, Stopping, Failed };
enum class DbgLifecycleCommand { None, Attach, Detach, Launch, LaunchDll };

// Values are retained by the lifecycle queue; no caller-owned plan or path is
// borrowed after requestLaunch returns.
struct DbgLaunchRequest {
    std::string executable;
    // Ordinary EXE launches with normalizePeb and breakAtEntry=false hold the
    // CREATE_PROCESS event before TLS, because clearing BeingDebugged may omit
    // the loader's initial breakpoint. Entry/hosted/watch plans remain separate.
    bool breakAtEntry = true;
    bool runFreely = false; // launch and run immediately without initial/entry stop (e.g. Hide & Run)
    bool containedJob = false;
    bool runAsInvoker = false; // pass __COMPAT_LAYER=RunAsInvoker to launch requireAdministrator EXEs without UAC
    std::optional<AuthorizationWatchPlan> authorizationPlan;
    AuthorizationWatchOptions authorizationOptions{};
    bool prelaunchNetworkObservation = false;
};
struct DbgLifecycleSnapshot {
    DbgLifecycleState state = DbgLifecycleState::Detached;
    DbgLifecycleCommand command = DbgLifecycleCommand::None;
    uint64_t requestId = 0;
    uint32_t requestedPid = 0;
    uint64_t expectedCreationTime = 0; // optional FILETIME captured by the process picker
    DebugTargetIdentity target{}; // exact successful completion owner
    bool busy = false;
    bool completed = false;
    bool succeeded = false;
    bool cancelled = false;
    std::string error;
};

struct NetCaptureLogStatus {
    bool enabled = false;
    bool opening = false;
    bool draining = false;
    size_t queuedRecords = 0;
    size_t queuedBytes = 0;
    uint64_t droppedRecords = 0;
    std::string error;
};


// Ordered observations from an explicitly recorded native user-mode run. Each
// row is the state BEFORE its instruction executes; the last row is the held
// stop. These values are inspection evidence, never a restorable process state.
struct ExecutionHistoryEntry {
    uint64_t sequence = 0;
    bool fromPreviousSingleStep = false; // event-owner verified TF completion, never inferred from RIP
    Registers regs;
    std::array<uint8_t, 15> bytes{};
    uint8_t byteCount = 0; // only this contiguous prefix was actually readable
};

struct ExecutionHistorySnapshot {
    DebugTargetIdentity target{};
    uint32_t tid = 0;
    bool is32 = false;
    bool recording = false;
    uint64_t generation = 0;
    uint64_t revision = 0;
    std::vector<ExecutionHistoryEntry> entries;
    std::string status;
};

// Stable register evidence from one exact user-visible debugger stop.  EAX and
// AL are derived while the same lock protects the whole RAX value, preventing a
// UI adapter from accidentally combining aliases from different stops.
struct PausedRegisterSnapshot {
    DebugPauseIdentity   pause;
    DebugTargetIdentity target{};
    uint32_t             tid = 0;
    bool                 is32 = false;
    Registers            regs;
    uint32_t             eax = 0;
    uint8_t              al = 0;
    uint64_t             memoryObservationRevision = 0;
    bool                 memoryMutationPending = false;
    DebugThreadIdentity  thread; // exact captured native record; zero incarnation remains unknown
};

struct DebugMemoryObservation {
    uint64_t revision = 0;
    bool pending = false;
    bool valid = false; // false also means a busy lock; callers must not reuse a prior cache hit
};


struct MemRegion {
    uint64_t base = 0, size = 0;
    uint64_t allocationBase = 0;
    uint32_t protect = 0, state = 0, type = 0;
    bool     read = false, write = false, exec = false;
};

struct DbgRegionResult {
    DebugTargetIdentity target{};
    std::vector<MemRegion> regions;
    bool complete = false; // false retains only a useful prefix, never full scope
    uint64_t coveredUntil = 0;
    std::string error;
};

namespace debugger_detail {
enum class RegionQueryStatus { Region, End, Failed };
using RegionQuery = std::function<RegionQueryStatus(uint64_t, MemRegion&, std::string&)>;
// Shared enumeration policy, injectable for failure/limit tests without a target.
DbgRegionResult CollectMemoryRegions(uint64_t maximumAddress, const RegionQuery& query,
                                     size_t regionLimit = 100'000);
}

struct ThreadInfo {
    uint32_t tid = 0;
    uint64_t rip = 0;
    bool     suspended = false;   // owns exactly one user suspension increment
    uint64_t incarnation = 0;
    uint64_t suspensionLease = 0;
    bool ripValid = false;
    DebugThreadIdentity identity(DebugTargetIdentity target) const noexcept {
        return {target, tid, incarnation};
    }
};

struct SwBreakpointInfo {
    uint64_t    address = 0;
    std::string condition;   // empty = unconditional
    uint32_t    hits  = 0;   // every time the 0xCC fired (incl. condition-false passes)
    uint32_t    stops = 0;   // hits where the condition held and we parked
    uint32_t    everyN = 0;  // 0/1 = stop on every (condition-true) hit; N = every Nth
    bool        armed = true; // false on install/re-arm failure or while stepped off a held breakpoint
    std::string error;        // asynchronous install/re-arm failure, when present
    bool        enabled = true; // analyst intent; false retains the breakpoint without owning a trap
    DebugSoftwareBreakpointId id;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    uint64_t configurationRevision = 0;
    bool mappingRetired = false;
};

// One loaded module of the debuggee, tracked live from LOAD_DLL/UNLOAD_DLL
// debug events (the Communications tab's Toolhelp list is a one-shot snapshot;
// this one follows dynamic loads/unloads during the session).
struct DbgModule {
    std::string name;        // file name (e.g. "jvm.dll")
    std::string path;        // full path when resolvable (may be empty)
    uint64_t    base = 0;
    uint64_t    size = 0;    // SizeOfImage read from the mapped header (0 if unreadable)
    AttachedFileIdentity fileIdentity; // exact CREATE_PROCESS/LOAD_DLL backing file
    uint64_t    loadGeneration = 0; // mapping incarnation within session
};

struct HwBreakpointInfo {
    uint64_t address = 0;
    HwKind   kind    = HwKind::Execute;
    uint8_t  size    = 1;    // 1/2/4/8 bytes (forced to 1 for Execute)
    DebugHardwareBreakpointId id;
    uint64_t configurationRevision = 0;
    DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    bool mappingRetired = false;
};

// One unwound call-stack frame, produced by the real DbgHelp StackWalk64 walk of
// the stopped debuggee (see Debugger::unwindStack). pc is the frame's instruction
// pointer; frameSp/stackPtr are AddrFrame/AddrStack from the walk; name is a
// best-effort DbgHelp symbol (the UI may re-resolve it through its own namer).
struct CallStackFrame {
    uint64_t    pc = 0;
    uint64_t    frameSp = 0;   // STACKFRAME64::AddrFrame  (frame base, ~rbp)
    uint64_t    stackPtr = 0;  // STACKFRAME64::AddrStack  (stack pointer at the frame)
    std::string name;          // best-effort symbol (may be empty)
};

// Typed lifecycle for the narrow, identity-checked RunTo used by an
// Authorization Trail return experiment.  requestToken is supplied by the
// experiment owner and is opaque to the debugger; revision is debugger-owned
// and increases on every published transition.  Ordinary RunTo commands do
// not create or modify this record.
enum class CheckedRunToState : uint8_t {
    None = 0,
    Pending,
    Armed,
    Failed,
    Hit,
    Cancelled,
};

struct CheckedRunToSnapshot {
    CheckedRunToState state = CheckedRunToState::None;
    uint64_t revision = 0;
    uint64_t requestToken = 0;
    DebugTargetIdentity target{};
    uint32_t tid = 0;
    uint64_t address = 0;
    DebugPauseIdentity hitPause; // populated only after the actual native stop is captured
    std::string error;
};

namespace debugger_detail {
struct LifecycleTestAccess; // deterministic worker/lifetime regression fixture
struct HeapInventoryEvidence;

// Pure reconciliation model for abandoning a temporary software breakpoint.
// A failed byte transition may release metadata only when another persistent
// breakpoint owner accepts responsibility, the byte is proved not to be an
// INT3, or its mapping is proved gone.  Unknown/remaining INT3 state keeps the
// temporary owner live so cleanup can be retried or the trap can be consumed.
enum class TempBreakpointByteState : uint8_t {
    Unknown = 0,
    Int3,
    Other,
    Unmapped,
};

enum class TempBreakpointCleanupDisposition : uint8_t {
    Release = 0,
    Retain,
};

TempBreakpointCleanupDisposition ClassifyTempBreakpointCleanup(
    bool persistentOwner,
    bool transitionSucceeded,
    TempBreakpointByteState byteState) noexcept;

} // namespace debugger_detail

enum class DebugProcessExitSource { None, DebugEvent, ProcessHandle };
struct DebugProcessExitSnapshot {
    // Source distinguishes a debug event from a signaled exact process handle.
    // Neither observation identifies the terminating caller or explains why.
    bool observed = false;
    DebugTargetIdentity target;
    uint32_t eventTid = 0;
    uint32_t code = 0;
    DebugProcessExitSource source = DebugProcessExitSource::None;
    bool codeKnown = false;
};

struct DbgSnapshot {
    size_t traceOwnedSites = 0; // physical owners, including a failed older-generation restore
    DbgState                 state = DbgState::Detached;
    bool                     cleanupOnly = false; // only Retry Detach is allowed after incomplete cleanup
    uint32_t                 pid = 0, tid = 0;     // tid = active/displayed thread
    uint64_t                 sessionGeneration = 0; // changes on every successful attach/launch
    uint64_t                 stopGeneration = 0; // advances on each new stop or displayed-thread switch
    uint64_t                 controlEpoch = 0; // command authority, independent of display revision
    uint64_t                 memoryObservationRevision = 0; // invalidates cached bytes even at the same native stop
    uint64_t                 observationRevision = 0; // session-owned code/context observation
    bool                     memoryMutationPending = false; // no prior cached memory observation is current
    Registers                regs;
    bool                     registersValid = false; // current captured native pause, never retained/guessed values
    uint64_t                 registerObservationRevision = 0; // captured context/edit; reads and memory-only changes do not advance it
    std::string              lastEvent = "idle";
    // Survives cleanup and UI auto-detach; reset by the next successful session.
    DebugProcessExitSnapshot processExit;
    // Retained until the next session; a later ordinary event cannot erase why
    // an execution mutation was refused. Revision identifies new failures.
    std::string              mutationError;
    uint64_t                 mutationErrorRevision = 0;
    std::vector<SwBreakpointInfo> breakpoints;     // software (0xCC), with conditions
    std::vector<HwBreakpointInfo> hwBreakpoints;   // DR0-DR3 (address + kind + size)
    std::optional<DebugHardwareEventEvidence> hardwareEvent; // last held #DB, exact cause provenance
    size_t retainedHardwareCauseThreads = 0; // bounded pending observations for this exact session/control
    std::vector<ThreadInfo>  threads;
    std::vector<CallStackFrame> frames;             // real StackWalk64 unwind of the active thread
    uint64_t stackRevision = 0;                    // changes for every attempted unwind
    uint32_t stackTid = 0;                         // exact context used by the unwind
    uint64_t stackRip = 0, stackRsp = 0, stackRbp = 0;
    std::vector<ReturnObservation> returns; // bounded observed RET history for this session
    std::vector<CallObservation> calls; // observed call instances and matched return links
    std::vector<DbgModule>   modules;               // live module list (LOAD/UNLOAD_DLL events)
    std::vector<std::string> debugOutput;           // OutputDebugString capture (bounded ring)
    uint32_t                 activeTid = 0;
    bool                     is32 = false;          // target is a 32-bit (WOW64) process
    // JVM awareness (Java EXEs): set once a jvm.dll/j9vm.dll loads in the debuggee.
    bool                     jvmLoaded = false;
    std::string              jvmPath;               // path of the loaded VM module
    uint64_t                 jvmExceptionsPassed = 0; // JVM-internal AVs passed through silently
    uint64_t                 exceptionSequence = 0;   // increments for each non-break/step exception
    uint32_t                 exceptionCode = 0;
    uint64_t                 exceptionAddress = 0;
    bool                     exceptionFirstChance = false;
    // Hosted-DLL launch state. The path/base identify the exact ASLR-loaded
    // module so the App can replace its preferred-base image with live memory.
    bool                     dllHostedLaunch = false;
    bool                     dllTargetMatched = false;
    std::string              dllTargetPath;
    uint64_t                 dllTargetBase = 0;
    uint64_t                 dllTargetSize = 0;
    uint64_t                 dllTargetLoadGeneration = 0; // minted by the matching LOAD_DLL event
    std::string              dllTargetLabel;  // armed targets or most recent target hit
    std::string              dllTargetError;  // planting/retargeting failure, if any
    CheckedRunToSnapshot     checkedRunTo;    // Authorization Trail one-shot lifecycle
    bool                     containedJob = false; // kill-on-close, one-process unpack containment
    AntiDebugSessionStats    antiDebug;       // opt-in concealment coverage/telemetry
    bool                     attached() const { return state != DbgState::Detached; }
    DebugTargetIdentity targetIdentity() const noexcept {
        return attached() ? DebugTargetIdentity{pid, sessionGeneration} : DebugTargetIdentity{};
    }
    DebugHeldStopIdentity heldStopIdentity() const {
        if (state != DbgState::Paused || cleanupOnly) return {};
        const uint32_t selected = activeTid ? activeTid : tid;
        for (const auto& thread : threads) if (thread.tid == selected)
            return {{{pid, sessionGeneration}, controlEpoch}, stopGeneration,
                    thread.identity({pid, sessionGeneration})};
        return {};
    }
    DebugPauseIdentity pauseIdentity() const {
        if (state != DbgState::Paused || cleanupOnly || !registersValid) return {};
        return {{pid, sessionGeneration}, controlEpoch, stopGeneration,
                activeTid ? activeTid : tid, regs.rip};
    }
};

namespace debugger_detail { struct AllocationFixtureAccess; class StepSuspensionOwner; }

class Debugger {
    friend struct AdaptiveUnpackUiTestAccess;
    friend struct debugger_detail::LifecycleTestAccess;
    friend struct debugger_detail::AllocationFixtureAccess;
public:
    Debugger();
    ~Debugger();

    bool attach(uint32_t pid, std::string& err, bool runFreely = false);

    // UI lifecycle commands are bounded to one outstanding operation. Zero
    // means rejected (busy, stale identity, or invalid input). No join, Win32
    // attach, or cleanup executes on the caller. Poll completion by requestId.
    uint64_t requestAttach(uint32_t pid, uint64_t expectedCreationTime = 0, bool runFreely = false);
    uint64_t requestLaunch(DbgLaunchRequest request, std::string* error = nullptr);
    uint64_t requestLaunchDll(DllDebugLaunchPlan plan, std::string* error = nullptr);
    uint64_t requestDetach(DebugTargetIdentity expected = {});
    bool cancelLifecycle(uint64_t requestId);
    DbgLifecycleSnapshot lifecycleSnapshot();

    // Launch a new process under the debugger (CreateProcess with DEBUG flags) and
    // begin a debug session. With breakAtEntry, the session pauses at the program's
    // entry point (a one-shot breakpoint past the loader breakpoint) so you can
    // debug from the first instruction. exePath is a UTF-8 filesystem path.
    bool launchAndAttach(const std::string& exePath, std::string& err,
                         bool breakAtEntry = true, bool containedJob = false,
                         const AuthorizationWatchPlan* authorizationPlan = nullptr,
                         AuthorizationWatchOptions authorizationOptions = {},
                         bool prelaunchNetworkObservation = false,
                         bool runAsInvoker = false,
                         bool runFreely = false);

    // Launch a validated bitness-compatible DLL host. lpApplicationName comes
    // from plan.executable while the already Windows-quoted argv is passed as
    // the mutable lpCommandLine. Requested DllMain/export breakpoints are
    // retargeted from RVAs when the exact DLL appears in LOAD_DLL.
    bool launchAndAttachDll(const DllDebugLaunchPlan& plan, std::string& err);

    bool detach(); // false retains a cleanup-only paused owner for Retry Detach
    bool detachForSession(DebugTargetIdentity expected);

    // Execution control (posted to the debug thread; return immediately).
    void pause();   // best-effort async break
    bool pauseForSession(DebugTargetIdentity expected);
    // Admission and retained completion share one bounded request identity.
    DebugAdmission submit(DebugCommand request);
    DebugAdmission submitTraceCoverage(DebugSessionAuthority, DebugBreakpointBinding, const std::vector<uint64_t>&, size_t limit=65536);
    DebugAdmission submitObserverStop(DebugObserverOperation operation, DebugTargetIdentity expected, uint64_t expectedEpoch);
    DebugAdmission submitNetworkObservation(bool start, DebugSessionAuthority expected);
    DebugAdmission submitAuthorizationWatch(const AuthorizationWatchPlan&, DebugTargetIdentity, const AuthorizationWatchOptions&, uint64_t expectedEpoch);
    DebugAdmission submitGameMakerNumeric(GmlPauseIdentity, uint64_t revision, uint32_t slot, std::string_view value);

    DebugCommandObservation observe(DebugCommandId id) const;
    DebugMemoryObservation memoryObservationForPause(DebugPauseIdentity expected) const;
    // Nonblocking exact held-stop byte observation, including failed register
    // capture. It grants no execution/register/write authority and performs no I/O.
    LiveCodeObservationState inspectLiveCodeObservation(const LiveCodeReadOwner& expected) const noexcept;
    LiveCodeObservationState inspectLiveListingObservation(const LiveListingReadOwner& expected) const noexcept;
    bool liveCodeObservationCurrent(const LiveCodeReadOwner& expected) const noexcept;
    DebugCommandCancelResult cancel(DebugCommandId id);
    // Runs a prepared, allocation-free FILE publication inline on its owner.
    // The callback must not throw, block, perform native I/O or call Debugger.
    // A successful claim reserves the native transaction until owner settlement.
    DebugCommandError publishMemoryDecision(DebugCommandId id,
        bool (*publish)(void*) noexcept, void* context);
    static constexpr size_t kExecutionHistoryMaxEntries = 10000;
    bool executionHistorySnapshotIfChanged(ExecutionHistorySnapshot& retained) const;


    // Execution coverage. The supplied basic-block starts are planted as an
    // invisible, bounded set of one-shot internal software breakpoints by the
    // debug-event thread through submit/observe. Snapshots are thread-safe.
    void clearTraceCoverage();
    bool clearTraceCoverageForSession(DebugTargetIdentity expected);
    TraceCoverageSnapshot traceCoverageSnapshot() const;
    bool traceCoverageSnapshotIfChanged(TraceCoverageSnapshot& retained) const;

    // Explicit bounded gameplay/action observation. Uses the existing event
    // owner and exact instruction signatures; never writes analyst values.
    bool startActionCapture(const ActionCapturePlan& plan, DebugTargetIdentity expected,
                            std::string* error = nullptr);
    bool stopActionCaptureForSession(DebugTargetIdentity expected);
    bool actionCaptureSnapshotIfChanged(ActionCaptureReport& retained) const;

    // ---- authorization / remembered-access observation --------------------
    // Plans use main-image RVAs and are bound atomically to a PID + debugger
    // session generation. Attached starts reject stale identities. The optional
    // launch plan is prepared before CreateProcess and planted at the
    // CREATE_PROCESS_DEBUG_EVENT, before TLS callbacks or the PE entry execute.
    void clearAuthorizationWatch();
    AuthorizationWatchSnapshot authorizationWatchSnapshot();

    // Queue an unwind on the existing paused debug-event owner. The held event
    // remains paused; this never executes an instruction or calls DbgHelp on UI.
    bool refreshCallStack(DebugHeldStopIdentity expected);

    // Scalar, text-buffer and checked accumulator mutations use the exact
    // thread-incarnation DebugRegisterRequest family through submit/observe.
    // Capture RIP/RAX and its EAX/AL aliases from the exact native pause.
    DebugCommandResult readPausedRegistersForPause(DebugPauseIdentity expected,
        PausedRegisterSnapshot& out);

    // Software breakpoint mutations use submit(DebugSoftwareBreakpointRequest)
    // and exact per-row receipts. Conditions are validated before admission;
    // enabled/every-N edits retain the installed ID and its counters.
    bool hasBreakpoint(DebugTargetIdentity expected, RuntimeVA address);

    // ---- JVM-aware debugging (Java EXEs) ----
    // Arm a one-shot break on jvm.dll!JNI_CreateJavaVM when the VM module loads.
    // Must be set BEFORE the JVM loads (i.e. before launch) to take effect.
    void setBreakOnJvmInit(bool on)     { breakOnJvmInit_ = on; }
    bool breakOnJvmInit() const         { return breakOnJvmInit_.load(); }

    // ---- first-chance exception filter ----
    // Default off: first-chance exceptions pass straight to the debuggee (the
    // JVM-internal ones are additionally counted, not shown). When enabled (or
    // for codes on the whitelist), the debugger pauses on first chance instead.
    void setBreakOnFirstChance(bool on) { breakOnFirstChance_ = on; }
    bool breakOnFirstChanceEnabled() const { return breakOnFirstChance_.load(); }
    void addFirstChanceCode(uint32_t code);
    void removeFirstChanceCode(uint32_t code);
    std::vector<uint32_t> firstChanceCodes();

    // Clear the captured OutputDebugString ring (Debug Output tab's Clear).
    void clearDebugOutput();

    // ---- guided live network observation -----------------------------------
    // Internal probes follow Winsock resolution/connect/send/recv plus bounded
    // WinHTTP/WinINet handle lineage. They are not exposed as user breakpoints;
    // an analyst breakpoint at the same address retains visible-stop priority.
    // Events and coverage are tagged with the debugger session generation.
    NetworkObservation networkObservationSnapshot();
    NetworkProbeCoverage networkProbeCoverage();
    void clearNetworkObservation();

    bool netTapEnabled() const { return networkObservationWant_.load(); }
    // Accept an asynchronous open request. Check netCaptureLogStatus() for
    // completion/errors; all file operations are owned by the bounded writer.
    bool setNetCaptureLogFile(const std::string& utf8Path, bool append, std::string* err = nullptr);
    void closeNetCaptureLogFile();
    NetCaptureLogStatus netCaptureLogStatus();
    bool netCaptureLogEnabled();
    std::string netCaptureLogPath();

    // Hardware breakpoint mutations use submit(DebugHardwareBreakpointRequest).
    bool startMemoryAccessCaptureForSession(DebugTargetIdentity expected, uint64_t va,
        uint8_t size, bool readWrite, std::string* error = nullptr);
    bool stopMemoryAccessCaptureForSession(DebugTargetIdentity expected, uint64_t token);
    MemoryAccessCaptureSnapshot memoryAccessCaptureSnapshot();

    // ---- opt-in anti-anti-debug policy ----
    // Configuration is intentionally session-atomic: set it while detached, then
    // attach/launch.  Every field defaults off.  Detach restores pristine memory
    // fields and trap bytes.  The capability report explicitly separates what the
    // Win32 event loop can cover from guarantees that require the Hv backend.
    bool setAntiDebugPolicy(const AntiDebugPolicy& policy, std::string* error = nullptr);
    AntiDebugPolicy antiDebugPolicy();
    AntiDebugCapabilityReport antiDebugCapabilityReport();
    bool requestVirtualPatchSync(DebugTargetIdentity expected);
    void setStealthMode(bool enabled) noexcept { stealthMode_.store(enabled, std::memory_order_release); }
    bool stealthMode() const noexcept { return stealthMode_.load(std::memory_order_acquire); }

    // Captured-target memory observation is the public boundary. Runtime address
    // zero is valid; malformed or overflowing spans refuse before touching output
    // or selecting a handle. Masked reads substitute only this owner's trap bytes.
    size_t readMemory(DebugTargetIdentity expected, RuntimeVA address, std::span<uint8_t> output);
    size_t readMemoryMasked(DebugTargetIdentity expected, RuntimeVA address, std::span<uint8_t> output);
    // Bounded active-first observations of this captured target only. Running
    // samples own balanced suspension increments; paused sampling copies only
    // an actually captured current context. No observation is write authority.
    DebugExecutionSamples sampleExecutionContexts(DebugTargetIdentity expected,
        size_t maxThreads = kDebugExecutionSampleLimit);

    // Captured-session committed-region walk with explicit completeness/error.
    // Selection, identity validation and native I/O retain the original process
    // handle; detach/reattach cannot relabel a replacement target's regions.
    DbgRegionResult queryRegions(DebugTargetIdentity expected);
    // Focused live-module snapshot for long-lived memory-table resolution.
    // Unlike a render-frame snapshot, callers can refresh it on a background
    // freeze tick and fail closed after detach/reattach.
    std::vector<DbgModule> modules(DebugTargetIdentity expected);
    // Allocation-free observation of an already captured module. No base/name
    // lookup may replace its target, extent or event-minted incarnation.
    bool moduleReadOwnerMatches(const OwnedModuleReadIdentity& expected,
                                uint64_t memoryRevision = 0);


    // Returns an owned DuplicateHandle copy only when the currently published
    // process still belongs to `expected`, or null otherwise. Identity checking
    // and duplication share hProcMtx_, so a frame snapshot cannot accidentally
    // acquire a reattached target's handle and label it with the old generation.
    // The caller closes the returned handle.
    void* duplicateProcessHandleForSession(DebugTargetIdentity expected);
    // Cheap identity check for already sampled display data. No process read or
    // handle duplication; publication and comparison share hProcMtx_.
    bool memorySessionMatches(DebugTargetIdentity expected);
    // Validate a bounded display read against the exact snapshot it started
    // from. A matching session alone cannot detect writes or same-RIP stops.
    bool memoryObservationMatches(const DbgSnapshot& expected);
    uint64_t processCreationTimeForSession(DebugTargetIdentity expected);

    DbgSnapshot snapshot();

    // Built-in GML connection. File verification/extraction runs on a worker;
    // bootstrap, hooks, stop authentication and writes belong to the event loop.
    // allowUnverified lets a signature-discovered (unpinned) adapter instrument
    // the runner. Such a session is marked unverified and never gets numeric-edit
    // authority. Default false keeps only exact pinned adapters.
    bool connectGameMaker(std::shared_ptr<const GameMakerArchive> archive,
        const std::string& archivePath, uint64_t archiveHash,
        const std::vector<GmlSavedBreakpoint>& breakpoints, std::string& error,
        bool allowUnverified = false);
    GameMakerSessionSnapshot gameMakerSnapshot();
    bool setGameMakerBreakpoints(DebugTargetIdentity expectedTarget, uint64_t expectedGeneration, uint64_t archiveHash,
        const std::vector<GmlSavedBreakpoint>& breakpoints, std::string& error);
    bool gameMakerCommand(GmlControlCommand command, GmlPauseIdentity expected,
        std::string& error);
    bool editGameMakerNumeric(GmlPauseIdentity expected, uint64_t snapshotRevision, uint32_t slotIndex,
        std::string value, std::string& error);
    bool inspectGameMakerInstance(GmlPauseIdentity expected, uint32_t objectIndex,
        uint64_t instanceId, std::string& error);
    void disconnectGameMaker();

private:
    // Serialized event-owner compatibility only. External readers must retain
    // a captured target and use the typed public overloads above.
    size_t readMemory(uint64_t va, void* out, size_t n);
    size_t readMemoryMasked(uint64_t va, void* out, size_t n);
    // Legacy allocation mechanics have no product callers. Keep them private
    // for native ownership/cleanup regression fixtures; product text buffers
    // are allocated by their serialized exact-owner register commands.
    uint64_t allocRemote(size_t n);
    void     freeRemote(uint64_t addr);
    void     freeAllRemote();

    enum class Cmd {
        None,
        ServiceWrites, // wake the paused debug thread without resuming its held event
        RefreshStack,  // refresh one checked paused thread without releasing the event
        GmlResume,
        Continue,
        StepInto,
        RecordExecution,
        StepOver,
        StepOut,
        RunTo,
        Detach,
    };

    struct CommandEnvelope {
        Cmd      command = Cmd::None;
        uint64_t argument = 0;
        uint64_t epoch = 0;
        // Non-zero for an exact-thread checked run-to or recording request. Ordinary
        // execution controls continue to resolve the currently displayed
        // thread when the debug thread consumes them.
        uint32_t ownerTid = 0;
        // Non-zero only for the Authorization Trail checked RunTo API. It is
        // copied into the temp-breakpoint owner and its typed snapshot status.
        uint64_t checkedRunToToken = 0;
        std::optional<DebugPauseIdentity> exactPause;
        DebugCommandId commandId = 0;
        DebugHeldStopIdentity stackRefresh; // never recaptured from an ambient TID
    };
    bool stackRefreshCurrentLocked(const CommandEnvelope&) const;

    enum class MemoryShadowKind { User, Trace, Dll, Network, NetworkReturn, Authorization, AuthorizationReturn };
    struct MemoryShadowEdit {
        MemoryShadowKind kind;
        uint64_t address = 0;
        uint8_t before = 0, after = 0, logicalBefore = 0;
        size_t spanIndex = 0;
        bool physicalTrap = false;
    };
    struct MemoryCommandWork {
        DebugCommandId id = 0;
        DebugMemoryWriteRequest request;
        size_t payloadBytes = 0, nextSpan = 0, preparedBegin = 0, preparedCount = 0;
        std::shared_ptr<DebugMemoryWriteReport> report;
        std::optional<debugger_detail::ProvisionalMemoryDecision> decision;
        std::vector<std::vector<uint8_t>> physical, expectedPhysical;
        std::vector<MemoryShadowEdit> shadows;
        bool cancelRequested = false, retirementRequested = false, nativePrepared = false, rollbackRequired = false, authorityLost = false;
        DebugCommandError error = DebugCommandError::None;
    };

    struct ObserverCommandWork {
        DebugCommandId id=0;
        DebugObserverRequest request;
        struct Module {uint64_t base=0,size=0,generation=0;};
        std::vector<Module> modules; // only mappings containing submitted trace sites; at most 4096
        bool executing=false, cancel=false, retired=false;
        DebugCommandError error=DebugCommandError::None;
    };
    std::array<std::shared_ptr<ObserverCommandWork>,kDebugObserverFamilyCount> observerCommands_{};
    DebugAdmission admitObserver(DebugObserverRequest request);
    bool observerCommandsBlockLocked() const { for(const auto& work:observerCommands_)if(work)return true;return false; }
    void prepareObserverCommand(size_t family);
    void finishObserverCommand(size_t family);
    void retireObserverCommandsLocked();
    void releaseObserverCommandsLocked(bool exited);
    DebugCommandCancelResult cancelObserverCommandLocked(DebugCommandId id, bool retire);
    DebugAdmission admitGmlNumeric(const DebugGmlNumericRequest& request);
    DebugCommandCancelResult cancelGmlNumericLocked(DebugCommandId id, bool retire);
    void retireGmlNumericLocked();
    bool gmlNumericCommandsBlockLocked() const;
    bool gmlNumericRepairPendingLocked() const;
    bool repairGmlNumericLocked(bool exited=false);
    DebugAdmission admitThread(const DebugThreadRequest& request);
    DebugCommandError validateThreadRequestLocked(const DebugThreadRequest& request) const;
    DebugHeldStopIdentity heldStopIdentityLocked() const;
    void serviceThreadCommands(uint64_t controlEpoch, const NativeThreadControlApi* api = nullptr);
    DebugCommandCancelResult cancelThreadCommandLocked(DebugCommandId id, bool retire);
    void retireThreadCommandsLocked();
    void beginTargetCommandTeardownLocked();
    void retireThreadIncarnationLocked(DebugThreadIdentity thread);
    bool threadCommandsBlockLocked() const { return pendingThreadCommandCount_ != 0; }
    DebugAdmission admitMemory(DebugMemoryWriteRequest request);
    DebugCommandError validateMemoryAuthorityLocked(const DebugMemoryWriteRequest& request, bool readContext);
    bool memoryCommandsBlockLocked() const;
    bool otherMutationCommandsBlockLocked() const {
        return memoryCommandsBlockLocked() || softwareBreakpointCommandsBlockLocked() || registerCommandsBlockLocked() || executionSamples_ || hardwareCommandsBlockLocked();
    }
    bool mutationCommandsBlockLocked() const {
        return otherMutationCommandsBlockLocked() || observerCommandsBlockLocked() || gmlNumericCommandsBlockLocked();
    }
    struct RegisterCommandWork;
    std::shared_ptr<RegisterCommandWork> pendingRegisterCommand_, activeRegisterCommand_;
    DebugAdmission admitRegister(DebugRegisterRequest request);
    DebugCommandError validateRegisterAuthorityLocked(const DebugRegisterRequest& request) const;
    bool registerCommandsBlockLocked() const { return pendingRegisterCommand_ || activeRegisterCommand_; }
    struct ExecutionSampleWork;
    std::unique_ptr<ExecutionSampleWork> executionSamples_;
    DebugExecutionSamples sampleExecutionContextsImpl(DebugTargetIdentity expected,
        size_t maxThreads, const NativeExecutionSampleApi& native);
    bool reconcileExecutionSamples();
    void serviceRegisterCommands(uint64_t controlEpoch, bool eventHeld = true, const NativeRegisterApi* api = nullptr);
    DebugCommandCancelResult cancelRegisterCommandLocked(DebugCommandId id, bool retire);
    void retireRegisterCommandsLocked();
    void retireRegisterThreadLocked(DebugThreadIdentity thread);
    bool finishRegisterCommandLocked(DebugCommandOutcome outcome, DebugCommandError error);
    bool pendingMemoryConflictsLocked() const;
    DebugCommandError prepareMemoryShadowLocked(MemoryCommandWork& work, size_t first, size_t count, size_t& failedRow);
    bool validateMemoryShadowLocked(const MemoryCommandWork& work) const noexcept;
    void commitMemoryShadowLocked(const MemoryCommandWork& work) noexcept;
    void finishMemoryCommandLocked(const std::shared_ptr<MemoryCommandWork>& work, DebugCommandOutcome outcome);
    DebugCommandCancelResult cancelMemoryCommandLocked(DebugCommandId id, bool retire);
    void retireMemoryCommandsLocked();
    void serviceMemoryCommands(uint64_t controlEpoch, const NativeMemoryApi* api = nullptr);

    void   threadEntry(uint32_t pid, bool launch, std::wstring applicationPath,
                       std::wstring commandLine, bool breakAtEntry,
                       std::optional<DllDebugLaunchPlan> dllPlan,
                       bool containedJob, uint64_t controlEpoch,
                       bool runAsInvoker = false,
                       bool runFreely = false) noexcept;
    void   threadMain(uint32_t pid, bool launch, std::wstring applicationPath,
                      std::wstring commandLine, bool breakAtEntry,
                      std::optional<DllDebugLaunchPlan> dllPlan,
                      bool containedJob, uint64_t controlEpoch,
                      bool runAsInvoker = false,
                      bool runFreely = false);
    void   emergencyThreadCleanup(const char* reason) noexcept;
    uint64_t beginSessionControl();
    bool   waitForStartup(std::string& err);
    void   lifecycleWorkerLoop();
    void   captureContext(uint32_t tid);
    void   hideProcessHandleForCleanup(); // retains allocation-ledger identity until verified close
    void   publishRegisterContextLocked(uint32_t tid, const Registers& registers, bool forceObservation = false);
    bool   registerContextCurrentLocked() const;
    void   enterPausedStateLocked(); // caller owns mtx_; advances exact stop identity
    void   completeCheckedRunToHitLocked();
    void   resetExecutionHistoryLocked(); // caller owns mtx_
    void   finishExecutionHistoryLocked(std::string status); // caller owns mtx_
    void   applyContext(uint32_t tid);
    CommandEnvelope waitForCommand(uint64_t controlEpoch); // blocks until an epoch-valid UI command
    DebugAdmission admitExecution(const DebugCommand& request, const DebugExecutionRequest& execution);
    DebugAdmission admitRecording(const DebugCommand& request, DebugPauseIdentity expected);
    DebugAdmission admitRunTo(const DebugCommand& request, DebugPauseIdentity expected, RuntimeVA destination);
    void executionResumedLocked();
    void completeExecutionPauseLocked(bool completedStep);
    void finishExecutionFailuresLocked(bool localRecoveryRequired);
    void rejectExecutionCommand(const CommandEnvelope& command, DebugCommandError error,
                                std::string detail);
    void setLifecycleCommandPending(bool pending);
    bool executionDispatchBusyLocked() const;
    DebugPauseState pauseStateLocked() const; // caller owns mtx_
    DebugCommandError validateCommandPauseLocked(const CommandEnvelope& command,
        std::optional<uint64_t> observedRip = {}) const; // caller owns mtx_
    DebugCommandError revalidateReservedCommandLocked(const CommandEnvelope& command,
        uint32_t observedTid, const Registers& observed); // retained-event owner, caller owns mtx_
    bool   requestTraceSyncBreak(DebugTargetIdentity expected = {}, bool userPause = false);
    void   refreshThreadList();           // debug thread: rebuild thread list + rips
    void   unwindStack(uint32_t tid);     // debug thread: DbgHelp StackWalk64 -> frames_
    bool   evalConditionFor(uint64_t addr, uint32_t tid); // debug thread

    bool   writeByte(uint64_t va, uint8_t b, uint8_t* prev);
    void   serviceGameMaker(bool eventHeld); // event owner; never waits for a target thread
    bool   acceptGameMakerException(uint32_t code, bool firstChance, uint32_t tid,
        uint32_t parameterCount, const uint64_t* parameters);
    bool   resumeGameMakerOwned(GmlControlCommand command);
    void   invalidateGameMakerPause();
    void   cleanupGameMakerOwned(bool alive);
    void   retireGameMakerSessionLocked() noexcept;
    void   reapGameMakerPreparation(bool closing = false);
    bool   gameMakerOwnsRangeLocked(uint64_t address, uint64_t size) const;
    bool   gameMakerBreakpointConflictLocked(uint64_t address, uint64_t size) const;
    void   transitionCheckedRunToLocked(CheckedRunToState state,
                                        std::string error = {});
    void   cancelCheckedRunToLocked(std::string error);
    void   failCheckedRunToLocked(std::string error);
    bool   armBreakpoint(uint64_t va);
    bool   disarmBreakpoint(uint64_t va);
    bool   disarmAuthorizationBreakpoint(uint64_t va);
    bool   startAuthorizationWatchImpl(const AuthorizationWatchPlan& plan,
        DebugTargetIdentity expected, const AuthorizationWatchOptions& options,
        std::string* error, bool actionBackend);
    void   serviceActionCapture(bool eventHeld);
    void   actionCaptureProbe(uint64_t va, uint32_t tid, bool canCompleteWrite);
    void   completeActionCaptureWrite(uint64_t va, uint32_t tid);
    uint64_t captureActionHardwareHits(uint64_t dr6, uint32_t tid);
    void   finishActionCaptureLocked(const char* reason, bool complete);
    void   retireActionCaptureEvidenceLocked(const char* reason);
    bool   rearmAuthorizationBreakpoint(uint64_t va);
    bool   disarmAuthorizationReturn(uint64_t va);
    bool   rearmAuthorizationReturn(uint64_t va);
    bool   setTrapFlag(uint32_t tid, bool on);
    bool   updateControlFlag(uint32_t tid, uint32_t mask, bool on, const char* operation);
    bool   retryPendingControlFlags();
    struct ControlFlagRepair { void* thread = nullptr; uint32_t tid = 0, mask = 0; bool on = false; };
    std::unordered_map<uint64_t, ControlFlagRepair> pendingControlFlagRepairs_; // event owner
    void   recordExecutionFailure(std::string error); // event owner; publishes under mtx_
    bool   setResumeFlag(uint32_t tid);   // EFLAGS.RF, to step past a fault-class hw exec bp

    // Arch-aware thread-context access: native x64 CONTEXT for 64-bit targets, or
    // WOW64_CONTEXT (Wow64Get/SetThreadContext) for 32-bit (WOW64) targets. The
    // 32-bit registers are zero-extended into the low halves of the Registers fields
    // (Eip->rip, Esp->rsp, ..., Edi->rdi; r8-r15 stay 0), so the rest of the engine
    // and the UI keep working unchanged. hThread is a raw HANDLE.
    bool     ctxReadFull(void* hThread, Registers& out);
    static bool ctxReadFullForBitness(void* hThread, bool is32, Registers& out);
    bool     ctxWriteFull(void* hThread, const Registers& r);   // get-modify-set
    uint64_t ctxReadRip(void* hThread);
    bool     ctxSetRip(void* hThread, uint64_t rip);
    std::optional<bool> deferSuspendedBreakpointPeer(uint32_t tid, uint64_t address,
        bool firstChance, const debugger_detail::BreakpointStepOff& stepOff,
        const debugger_detail::StepSuspensionOwner& suspensions);
    bool     retryPendingInstructionRewinds(); // event owner, before accepting execution
    struct InstructionRewind { void* thread = nullptr; uint64_t address = 0; };
    std::unordered_map<uint32_t, InstructionRewind> pendingInstructionRewinds_; // mtx_

    // Decode just enough about the instruction at `va` to drive stepping
    // (length + call/ret/rep classification). Reads debuggee memory.
    struct StepDecode { bool valid = false; uint32_t length = 0; bool isCall = false; bool isRet = false; bool isRepString = false; };
    StepDecode decodeAt(uint64_t va);

    // Hardware-breakpoint helpers (debug thread).
    struct HwSlot {
        bool used = false; uint64_t addr = 0; HwKind kind = HwKind::Execute; uint8_t size = 1; bool actionOwner = false;
        DebugHardwareBreakpointId id;
        uint64_t configurationRevision = 0;
        DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
        bool mappingRetired = false;
        bool internalEntryOwner = false;
        bool internalSyscallOwner = false;
        bool internalSyscallSpeculative = false;
        bool internalSyscallPinned = false;
    };
    using HardwareSlots = std::array<HwSlot,4>;
    struct HardwareCauseLedger {
        struct Entry { DebugHardwareCause cause; bool occupied=false, active=false; };
        std::array<Entry,kDebugHardwareThreadLimit> rows{};
    };
    struct HardwareMutationWork;
    struct HardwareEventClearWork {
        NativeHardwareApi native;
        DebugSessionAuthority session;
        DebugThreadIdentity thread;
        uint64_t eventSequence = 0, stopGeneration = 0;
        void* process = nullptr;
        void* handle = nullptr;
        debugger_detail::HardwareContext captured;
        DebugHardwareEventEvidence evidence;
        bool capturedValid = false, deferred = false;
        ~HardwareEventClearWork() {
            if(handle)native.close(handle);
            if(process)native.close(process);
        }
    };
    struct HardwareCommandWork {
        DebugCommandId id = 0;
        DebugHardwareBreakpointRequest request;
        std::shared_ptr<DebugHardwareBreakpointReport> report;
        bool retired = false;
        uint64_t captureToken = 0;
    };
    struct HardwareRequiredConfiguration {
        DebugSessionAuthority session;
        HardwareSlots desired;
        std::optional<DebugThreadIdentity> only;
        NativeHardwareApi native;
    };
    DebugAdmission admitHardwareBreakpoint(const DebugHardwareBreakpointRequest& request,
        bool captureStart = false, uint64_t captureStop = 0);
    void completeMemoryAccessHardwareLocked(const HardwareCommandWork& work,
        DebugCommandOutcome outcome, DebugCommandError error);
    void captureMemoryAccessHit(uint32_t tid, uint64_t validatedSlots);
    void captureMemoryAccessStep(uint32_t tid);
    void captureMemoryAccessCaller(uint32_t tid);
    MemoryAccessValue readMemoryAccessValue(uint64_t address, uint8_t size);
    DebugCommandError validateHardwareAuthorityLocked(const DebugHardwareBreakpointRequest& request) const;
    DebugCommandError validateHardwareSpecificationLocked(const DebugHardwareBreakpointSpec& specification) const;
    DebugCommandCancelResult cancelHardwareBreakpointLocked(DebugCommandId id, bool retire);
    void retireHardwareBreakpointCommandsLocked();
    void serviceHardwareBreakpointCommands(uint64_t controlEpoch, const NativeHardwareApi* native = nullptr, bool eventHeld = true);
    bool hardwareCommandsBlockLocked() const { return pendingHardwareCommandCount_ || activeHardwareCommand_ || hardwareMutation_ || requiredHardware_ || hardwareEventClear_; }
    bool applyHardwareConfigurationLocked(const HardwareSlots& desired, bool required,
        std::optional<DebugThreadIdentity> only, DebugCommandError& error,
        DebugHardwareBreakpointReport* report = nullptr, const NativeHardwareApi* native = nullptr);
    bool reconcileHardwareLocked(DebugCommandError& error, DebugHardwareBreakpointReport* report = nullptr);
    bool reconcileHardwareEventClearLocked(bool eventHeld = true);
    bool settleHardwareCommandRepairLocked();
    void retireHardwareModuleLocked(DebugBreakpointModule module) noexcept;
    bool clearHardwareForCleanup(const NativeHardwareApi* native = nullptr);
    DebugHardwareCause captureHardwareCauseLocked(DebugThreadIdentity thread,
        const debugger_detail::HardwareContext& context) const noexcept;
    bool prepareHardwareCausesLocked(HardwareMutationWork& work, DebugCommandError& error);
    void transferHardwareCauseLocked(HardwareMutationWork& work, void* handle) noexcept;
    void consumeHardwareCauseLocked(DebugThreadIdentity thread,
        const debugger_detail::HardwareContext& context, DebugHardwareEventEvidence& evidence, bool consume = true) noexcept;
    bool retireHardwareCauseAtOtherEventLocked(DebugThreadIdentity thread) noexcept;
    void retireHardwareCausesLocked(std::optional<DebugThreadIdentity> thread = {}) noexcept;
    std::optional<DebugThreadIdentity> hardwareThreadIdentityLocked(void* handle, bool allowKernelCompare = true) const noexcept;
    bool   applyHwToThread(void* hThread);
    bool   applyHwAllThreads();
    bool   armInternalEntryHardwareBp(uint64_t addr, uint64_t moduleBase,
                                      uint64_t moduleSize, uint64_t moduleGen);
    bool   clearInternalEntryHardwareBp();
    bool   armInternalSyscallHardwareBp(uint64_t addr, uint64_t moduleBase,
                                        uint64_t moduleSize, uint64_t moduleGen,
                                        bool speculative,
                                        bool pinned = false,
                                        uint64_t* evictedSpeculativeAddr = nullptr);
    bool   confirmInternalSyscallHardwareBp(uint64_t addr);
    bool   clearInternalSyscallHardwareBp(uint64_t addr);
    bool   clearAllInternalSyscallHardwareBps();
    bool   armInternalKiExceptionHardwareBp(uint64_t addr, uint64_t moduleBase,
                                            uint64_t moduleSize, uint64_t moduleGen);
    bool   transitionInternalKiExceptionToContinueHardwareBp(uint64_t continueVa,
                                                             uint64_t unwindVa,
                                                             uint64_t moduleBase,
                                                             uint64_t moduleSize,
                                                             uint64_t moduleGen);
    bool   restoreInternalKiExceptionHardwareBp();
    bool   anyHardwareSlotUsedLocked() const noexcept;
    bool   readDr6Clear(uint32_t tid, uint64_t& dr6, DebugHardwareEventEvidence& evidence, const NativeHardwareApi* native = nullptr);

    enum class AntiTrapKind : uint8_t {
        QueryProcess, QuerySystem, QueryThread, SetThread, CloseHandle,
        GetContext, SetContext, QueryPerformanceCounter, QuerySystemTime,
        Rdtsc, Rdtscp,
    };
    struct AntiTrap {
        uint8_t orig = 0;
        AntiTrapKind kind = AntiTrapKind::QueryProcess;
        uint8_t instructionLength = 1;
        uint64_t ownerImageBase = 0;
        uint64_t ownerImageSize = 0;
    };
    bool   installAntiTrap(uint64_t va, AntiTrapKind kind, uint8_t instructionLength,
                           uint64_t ownerImageBase, uint64_t ownerImageSize);
    bool   handleAntiTrap(uint64_t va, uint32_t tid);
    bool   handleAntiTrapDescriptor(uint64_t va, const AntiTrap& trap, uint32_t tid);
    bool   normalizeAntiDebugEnvironment(bool deferHeapUnavailableWarning = false,
                    const debugger_detail::HeapInventoryEvidence* heapInventory = nullptr,
                    bool allowHideBeingDebugged = true,
                    bool allowLaunchPebHeapFallback = false);
    void   reConcealWakeBeingDebugged();
    bool   verifyAntiDebugSyntheticReturns();
    void   armAntiDebugForImage(uint64_t base, uint64_t size, bool mainImage,
                                const std::string& moduleName,
                                const std::string& modulePath,
                                bool modulePathTrusted,
                                uint64_t moduleGen = 0);
    void   populateDirectSyscallSsns(uint64_t ntdllBase, uint64_t ntdllSize);
    size_t countHiddenFromDebuggerThreads() const noexcept;
    void   prepareByteCleanNtdllSyscallDrs(uint64_t ntdllBase, uint64_t ntdllSize, uint64_t ntdllGen);
    void   armByteCleanNtdllSyscallDrs();
    void   armPinnedDirectSyscallsForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen);
    void   armVirtualPatchDrsForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen);
    void   tryArmPendingVirtualPatchDrs();
    void   pollRetiredNtdllSyscallCooldowns();
    bool   exceptionDrMaskInFlight() const noexcept;
    void   syncEvictedNtdllSyscallNxPages();
    void   redirectInjectedBreakinThreadToKernelExit(uint32_t tid);
    bool   isVirtualPatchVaLocked(uint64_t va) const noexcept;
    void   armDirectSyscallGuardForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen);
    bool   handleDirectSyscall(uint64_t va, uint32_t tid, bool viaDr, Registers* preReadRegs = nullptr);
    bool   tryHandleNxDirectSyscallFault(uint32_t tid, uint64_t faultAddr, uint64_t rip,
                                         bool& needPause);
    bool   handleNxRearmSingleStep(uint32_t tid);
    void   releaseNxRearmForExitingThread(uint32_t tid);
    bool   handlePromotedDirectSyscallHit(uint32_t tid, uint8_t syscallSlots,
                                          bool willPause, bool& needResumeFlag);
    bool   completePendingNtQueryObjectFilter(uint32_t tid);
    void   writeAntiDebugDiagnosticLog(const char* phase, uint32_t excCode = 0, uint64_t excVa = 0);
    void   restoreAntiDebugState(bool targetAlive);
    void   retireAntiDebugImage(uint64_t imageBase);
    void   addAntiDebugWarning(std::string warning);
    uint64_t resolveMappedExport(uint64_t moduleBase, uint64_t moduleSize,
                                 const char* name);
    void   rebuildAntiTrapAddrs_() noexcept;

    // Private disassembler used only by the debug thread (instruction length /
    // call detection for step-over/out). Owning its own instance avoids sharing
    // the UI's engine across threads - Capstone's handle is not concurrency-safe.
    std::unique_ptr<IDisassembler> ownDis_;     // x64 length/flow decoder (native targets)
    std::unique_ptr<IDisassembler> ownDis32_;   // x86 length/flow decoder (WOW64 targets)
    std::atomic<bool>  isWow64_{false};         // target is a 32-bit (WOW64) process
    std::atomic<bool>  stealthMode_{false};     // suppresses on-disk diagnostic signature files

    std::thread        thread_;
    // Serializes every synchronous lifecycle API and ownership of thread_. The
    // async worker uses those same APIs; nested detach during attach is valid.
    std::recursive_mutex lifecycleOwnerMtx_;
    std::mutex lifecycleMtx_;
    std::condition_variable lifecycleCv_;
    std::thread lifecycleThread_;
    DbgLifecycleSnapshot lifecycle_{};
    DebugTargetIdentity lifecycleExpected_{};
    std::optional<DbgLaunchRequest> lifecycleLaunch_;
    std::optional<DllDebugLaunchPlan> lifecycleDllLaunch_;
    bool lifecycleAttachRunFreely_ = false;
    uint64_t nextLifecycleRequest_ = 0;
    bool lifecycleQueued_ = false;
    bool lifecycleShutdown_ = false;
    std::atomic<bool> lifecycleCancel_{false};
    std::atomic<bool> lifecycleAttaching_{false};
    std::atomic<bool>  quit_{false};
    std::atomic<bool>  startupOk_{false};
    std::atomic<bool>  startupDone_{false};
    std::atomic<bool>  breakRequested_{false};   // UI pressed Pause -> break into user code
    std::atomic<bool>  traceSyncBreakRequested_{false}; // coalesced target-mutation DebugBreakProcess wake-up
    std::atomic<bool>  retiredWakeVisibility_{false}; // one unmatched INT3 remains visible after lost wake proof; never authorizes consumption
    uint64_t internalWakeRequest_ = 0; // mtx_; monotonically increasing within exact control owner
    struct InternalWakeExports {
        debugger_detail::DebugWakeExport start, breakpoint;
    };
    std::array<InternalWakeExports,2> internalWakeExports_{}; // native and WOW64 system ntdll
    std::array<debugger_detail::DebugWakeWitness,4> internalWakeThreads_{};
    void rememberInternalWakeModule(const DbgModule& module, bool trustedPath);
    void captureInternalWakeThread(uint32_t tid, RuntimeVA start);
    bool consumeInternalWake(uint32_t tid, RuntimeVA address, bool firstChance);
    bool retireInternalWakeThreadLocked(DebugThreadIdentity thread);
    bool retireInternalWakeModuleLocked(uint64_t base);
    std::string        startupErr_;
    bool               initialProcessEventReady_ = false; // mtx_: bitness/main module published
    // Friend-only regression sequencing, set before launch. Empty in production;
    // the event owner moves/calls it once without holding a debugger lock.
    std::function<void()> initialBreakpointTestBarrier_;
    std::function<void()> initialBreakpointContinueTestBarrier_;
    // Friend-only missing-delivery regression, set before startup. Consumes one
    // real exit event only after successful acknowledgement; false in production.
    bool omitNextExitEventForTest_ = false;
    uint8_t failDebugHandleDuplicationForTest_ = 0; // process / initial thread / new thread

    // Shared state (guarded by mtx_).
    mutable std::mutex               mtx_;
    std::condition_variable          cmdCv_;
    CommandEnvelope                  pendingCommand_{};
    DebugCommandJournal              commandJournal_;
    DebugCommandId                   activeExecutionCommand_ = 0;
    bool                             lifecycleCommandPending_ = false; // guarded by mtx_
    DebugCommandOutcome              recordingEndOutcome_ = DebugCommandOutcome::Interrupted;
    uint64_t                         controlEpoch_ = 0; // invalidates commands/mutations at each session boundary
    std::deque<std::shared_ptr<MemoryCommandWork>> pendingMemoryCommands_;
    std::shared_ptr<MemoryCommandWork> activeMemoryCommand_;
    size_t memoryCommandBytes_ = 0;
    bool nativeWriteRecoveryPending_ = false; // owner publishes under mtx_; also gates mapping changes
    uint64_t memoryObservationRevision_ = 1;
    size_t nativeMemoryMutationDepth_ = 0;
    void advanceMemoryObservationLocked() noexcept {
        if (++memoryObservationRevision_ == 0) ++memoryObservationRevision_;
    }
    bool memoryMutationPendingLocked() const noexcept { return observerCommandsBlockLocked() || gmlNumericCommandsBlockLocked() || activeMemoryCommand_ || activeSoftwareBreakpointCommand_ || registerCommandsBlockLocked() || nativeWriteRecoveryPending_ || nativeMemoryMutationDepth_; }
    struct MemoryObservationEditLocked {
        Debugger& owner;
        bool active = true;
        explicit MemoryObservationEditLocked(Debugger& debugger) noexcept : owner(debugger) {
            ++owner.nativeMemoryMutationDepth_; owner.advanceMemoryObservationLocked();
        }
        void finish() noexcept {
            if (!active) return;
            active = false; --owner.nativeMemoryMutationDepth_; owner.advanceMemoryObservationLocked();
        }
        ~MemoryObservationEditLocked() { finish(); }
        MemoryObservationEditLocked(const MemoryObservationEditLocked&) = delete;
        MemoryObservationEditLocked& operator=(const MemoryObservationEditLocked&) = delete;
    }; // mtx_ must remain held for this scope
    NativeDebugMemoryOwner nativeMemoryOwner_; // original process ownership, retained through failed cleanup
    DbgState                         state_   = DbgState::Detached;
    uint64_t                         stopGeneration_ = 0;
    uint32_t                         pid_ = 0, tid_ = 0;
    uint64_t                         sessionGeneration_ = 0;
    uint64_t                         observationRevision_ = 0;
    void advanceObservationLocked() {
        ++observationRevision_;
        if (!observationRevision_) ++observationRevision_;
    }
    ExecutionHistorySnapshot         executionHistory_; // guarded by mtx_
    ReturnHistory                    returnHistory_; // guarded by mtx_; debug owner records
    uint32_t                         activeTid_ = 0;
    Registers                        regs_;
    DebugPauseIdentity               registersOwner_; // absent after an unknown/failed capture
    uint64_t                         registerObservationRevision_ = 0; // display serial; validity comes only from registersOwner_
    uint64_t                        checkedRunToHitPending_ = 0;
    std::string                      lastEvent_ = "idle";
    DebugProcessExitSnapshot         processExit_; // guarded by mtx_; retained through detach
    std::string                      mutationError_; // guarded by mtx_
    uint64_t                         mutationErrorRevision_ = 0;
    std::string                      executionFailure_; // debug-event owner only
    bool                             cleanupOnly_ = false; // mtx_: owner retained after failed detach
    bool                             ownerFinished_ = true; // mtx_: safe to join only after this publication
    bool                             destroying_ = false; // mtx_: terminal cleanup keeps ownership until repaired/exited
    uint64_t                         detachAttempt_ = 0;
    uint64_t                         detachCompletedAttempt_ = 0;
    bool                             nativeDebugObjectOwned_ = false; // event owner, checked native detach boundary
    bool                             hardwareReconciliationRequired_ = false; // event owner; never resume unknown DR state
    std::shared_ptr<GameMakerSession> gmlSession_; // native fields used only on event thread
    // At most one active/retired preparation. Reconnect refuses while a retired
    // job is unfinished; only an outside-lock reaper may consume/join it.
    std::shared_ptr<GameMakerSession> gmlRetiredPreparation_;
    bool gmlPreparationReaping_ = false;
    std::string gmlRetiredPreparationError_;
    detail::OwnedTaskHooks gmlPreparationHooks_; // private per-instance fixture seam
    GameMakerSessionSnapshot          gmlSnapshot_; // mtx_ protects publications and requests
    uint64_t                         gmlGeneration_ = 0;
    std::vector<std::pair<uint64_t, uint64_t>> gmlOwnedRanges_;
    CheckedRunToSnapshot             checkedRunTo_{};
    uint64_t                         checkedRunToRevision_ = 0;
    bool                             containedJob_ = false;
    std::vector<ThreadInfo>          threadList_;        // guarded snapshot for UI
    struct ThreadHandleRecord {
        uint32_t first = 0;
        void* second = nullptr;
        uint64_t incarnation = 0;
        uint64_t suspensionLease = 0, lastReleasedSuspension = 0;
    };
    std::vector<ThreadHandleRecord> threadHandles_; // mtx_: exact event-owned handles
    uint64_t nextThreadIncarnation_ = 0, nextSuspensionLease_ = 0; // never reset
    std::array<DebugCommandId, DebugCommandJournal::capacity> pendingThreadCommands_{};
    size_t pendingThreadCommandCount_ = 0;
    std::vector<CallStackFrame>      frames_;            // guarded: last StackWalk64 unwind
    uint64_t stackRevision_ = 0;
    uint32_t stackTid_ = 0;
    uint64_t stackRip_ = 0, stackRsp_ = 0, stackRbp_ = 0;
    void retireCallStackLocked() {
        // These callers retire a memory/context/module observation. Publishing
        // a new unwind alone does not change the code observation revision.
        advanceObservationLocked();
        frames_.clear(); stackTid_ = 0;
        ++stackRevision_;
        if (!stackRevision_) ++stackRevision_;
    }
    std::unordered_set<uint32_t>     suspended_;         // user-frozen tids (guarded by mtx_)

    struct SwBp { uint8_t orig = 0; std::string cond; CondProgram prog;
                  uint32_t hits = 0, stops = 0;         // counters mutate under mtx_ (snapshot reads)
                  uint32_t everyN = 0;                  // stop on every Nth hit (0/1 = every)
                  bool     ownsByte = true;             // false when an anti-debug trap owns the shared int3
                  bool     armed = true;
                  std::string error;
                  DebugSoftwareBreakpointId id;
                  DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
                  uint64_t configurationRevision = 0;
                  bool originalKnown = false, mappingRetired = false, enabledIntent = true; };
    struct SoftwareBreakpointWork {
        DebugCommandId id = 0;
        DebugSoftwareBreakpointRequest request;
        std::shared_ptr<DebugSoftwareBreakpointReport> report;
        std::array<CondProgram,kDebugSoftwareBreakpointMaxRows> conditions;
        size_t payloadBytes = 0, nextRow = 0;
        bool cancelRequested = false, retireRequested = false;
        DebugSoftwareBreakpointEffect recoveredEffect = DebugSoftwareBreakpointEffect::Unchanged;
    };
    std::array<std::unique_ptr<SoftwareBreakpointWork>,DebugCommandJournal::capacity> pendingSoftwareBreakpointCommands_{};
    size_t pendingSoftwareBreakpointCount_ = 0, pendingSoftwareBreakpointRows_ = 0, pendingSoftwareBreakpointBytes_ = 0;
    std::unique_ptr<SoftwareBreakpointWork> activeSoftwareBreakpointCommand_;
    DebugAdmission admitSoftwareBreakpoint(DebugSoftwareBreakpointRequest request);
    DebugCommandError validateSoftwareBreakpointAuthorityLocked(const DebugSoftwareBreakpointRequest& request) const;
    DebugCommandCancelResult cancelSoftwareBreakpointCommandLocked(DebugCommandId id, bool retire);
    void retireSoftwareBreakpointCommandsLocked();
    bool softwareBreakpointCommandsBlockLocked() const {
        return activeSoftwareBreakpointCommand_ || pendingSoftwareBreakpointCount_;
    }
    std::unordered_map<uint64_t, SwBp> bps_;            // va -> {original byte, condition, compiled}
    // Disabled records retain conditions/counters but own no displaced byte.
    // Keeping these outside bps_ prevents masking reads, detachment restoration,
    // or internal-hook priority from treating an inactive record as an INT3.
    std::unordered_map<uint64_t, SwBp> disabledBps_;
    std::unordered_map<uint64_t, SwBp> failedSoftwareBps_; // exact-ID failed/retired records; never mask reads or own a trap
    using ReArmOwner = debugger_detail::BreakpointRearmOwner;
    struct DisabledSoftwareBreakpointHit {
        RuntimeVA address;
        DebugSoftwareBreakpointId breakpoint;
        DebugThreadIdentity thread;
        DebugBreakpointBinding binding{DebugBreakpointProcessAddress{}};
    };
    using DisabledSoftwareBreakpointHits = std::unordered_map<uint32_t,DisabledSoftwareBreakpointHit>;
    struct SoftwareBreakpointEventState {
        debugger_detail::ParkedBreakpointState& parked;
        debugger_detail::BreakpointStepOff& stepOff;
        debugger_detail::DeferredBreakpointRearm& temporaryRearm;
        const debugger_detail::TemporaryBreakpointState& temporary;
        bool& transitionFailed;
        DisabledSoftwareBreakpointHits& queuedDisabledHits;
    };
    void serviceSoftwareBreakpointCommands(SoftwareBreakpointEventState& event,
        const NativeMemoryApi* supplied = nullptr);
    void retireSoftwareBreakpointModuleLocked(DebugBreakpointModule module, SoftwareBreakpointEventState& event) noexcept;
    bool softwareBreakpointBindingCurrentLocked(const DebugBreakpointBinding& binding) const noexcept;
    bool disabledSoftwareBreakpointHitCurrentLocked(const DisabledSoftwareBreakpointHit& hit) const noexcept;
    // Maintained sorted vector of breakpoint addresses, mirroring bps_'s key set,
    // so readMemoryMasked can fix up its 0xCC bytes in O(log n) per read (binary
    // search of the read range) instead of scanning the whole map per byte. Kept in
    // sync wherever bps_ is mutated (debug thread) and snapshotted under mtx_.
    std::vector<uint64_t>            bpAddrs_;
    void   rebuildBpAddrs_();                            // refill bpAddrs_ from bps_ (under mtx_)
    std::optional<uint64_t>         pausedUserBpAddr_; // physically restored while parked in the UI
    std::optional<uint64_t>         runtimeTempBpAddr_; // rejects live writes that would stale temp ownership
    uint8_t                        runtimeTempBpOriginal_ = 0; // paired with address under mtx_
    std::optional<debugger_detail::BreakpointModuleOwner> runtimeTempBpDllOwner_;
    uint64_t                       runtimeTempBpRevision_ = 0; // monotonic across sessions
    void retireRuntimeTempBreakpointLocked() noexcept;

    // ---- invisible one-shot execution coverage breakpoints ----
    TraceCoverage                    traceCoverage_;
    struct TraceBp {
        uint8_t orig = 0;
        uint64_t generation = 0;
        uint64_t imageBase = 0; // MEM_IMAGE allocation, retired without writes on unload
    };
    std::unordered_map<uint64_t, TraceBp> traceBps_;      // guarded by mtx_, not UI-visible bps_
    std::vector<uint64_t>            traceBpAddrs_;       // sorted mirror for readMemoryMasked
    bool                             pendingTraceStart_ = false;
    bool                             pendingTraceStop_ = false;

    // ---- repeatable authorization-watch probes ----------------------------
    std::recursive_mutex             observerStartMtx_;
    ActionCaptureReport             actionCapture_; // mtx_, immutable copied publications
    bool                            actionCaptureBackend_ = false;
    bool                            pendingActionSync_ = false;
    struct PendingActionWrite {
        uint64_t generation = 0, site = 0, expectedNext = 0;
        uint64_t stackAddress = 0, expectedStackAfter = 0;
        uint32_t tid = 0;
        size_t eventIndex = 0;
    };
    std::optional<PendingActionWrite> pendingActionWrite_; // event owner, mtx_ publications
    struct ActionCallFrame { uint64_t stackAddress = 0, returnAddress = 0, sequence = 0; };
    std::unordered_map<uint32_t, std::vector<ActionCallFrame>> actionCallFrames_; // bounded 64 threads x 64 frames
    AuthorizationWatch               authorizationWatch_;
    struct AuthorizationBp {
        uint8_t orig = 0;
        uint64_t generation = 0;
        CodeByteSignature signature;
        bool ownsByte = true;
        bool armed = true;
    };
    std::unordered_map<uint64_t, AuthorizationBp> authorizationBps_;
    std::vector<uint64_t>            authorizationBpAddrs_;
    struct AuthorizationReturnBp {
        uint8_t orig = 0;
        bool ownsByte = true;
        bool armed = true;
        bool sharedWithUserBreakpoint = false;
    };
    std::unordered_map<uint64_t, AuthorizationReturnBp> authorizationReturnBps_;
    std::vector<uint64_t>            authorizationReturnBpAddrs_;
    AuthorizationWatchReturnTracker  authorizationPendingReturns_; // debug thread only
    size_t                           authorizationPendingReturnCount_ = 0;
    uint64_t                         authorizationPendingReturnsDropped_ = 0;
    bool                             pendingAuthorizationStart_ = false;
    bool                             pendingAuthorizationStop_ = false;

    // ---- hosted-DLL one-shot target breakpoints ----
    // A target can share an existing user/temp byte. ownsByte records which
    // mechanism must restore the byte, preventing double-restores and stale 0xCC.
    using DllTargetOwner = debugger_detail::BreakpointModuleOwner;
    struct DllTargetRetirement { size_t targets = 0; bool temporary = false, handoff = false; };
    bool dllTargetOwnerCurrentLocked(const DllTargetOwner& owner) const noexcept;
    bool dllTemporaryAccessAllowedLocked(const std::optional<DllTargetOwner>& owner,
        uint64_t address) const noexcept;
    DllTargetRetirement retireDllTargetModuleLocked(const DllTargetOwner& owner,
        std::optional<DllTargetOwner>& borrowedTemporary) noexcept;
    struct DllTargetBp {
        DllTargetOwner owner{};
        uint8_t orig = 0;
        bool ownsByte = false;
        std::vector<std::string> labels;
    };
    bool restoreDllTargetByteLocked(uint64_t address, const DllTargetBp& breakpoint);
    std::unordered_map<uint64_t, DllTargetBp> dllTargetBps_; // guarded by mtx_
    std::vector<uint64_t>            dllTargetBpAddrs_;       // sorted mirror for masked reads
    bool                             dllHostedLaunch_ = false;
    bool                             dllTargetMatched_ = false;
    std::string                      dllTargetPath_;
    uint64_t                         dllTargetBase_ = 0;
    uint64_t                         dllTargetSize_ = 0;
    uint64_t                         dllTargetLoadGeneration_ = 0;
    std::string                      dllTargetLabel_;
    std::string                      dllTargetError_;

    // ---- guided network observation (internal, never UI-visible breakpoints) -
    std::atomic<bool> networkObservationWant_{false};
    bool              netTapArmed_ = false;
    bool              pendingNetworkSync_ = false; // mtx_: wake the held event for Start/Stop/retry
    struct NetworkProbeBp {
        uint8_t orig = 0;
        NetworkProbeApi api = NetworkProbeApi::Unknown;
        uint64_t moduleBase = 0;
        bool ownsByte = true;
        bool armed = true;
    };
    struct NetworkReturnBp {
        uint8_t orig = 0;
        bool ownsByte = true;
        bool armed = true;
    };
    struct NetworkPendingFrame {
        uint64_t returnAddress = 0; // required by NetworkReturnTracker
        NetworkProbeApi api = NetworkProbeApi::Unknown;
        uint64_t caller = 0;
        uint64_t handle = 0;
        uint64_t parent = 0;
        uint64_t buffer = 0;
        uint64_t buffers = 0;
        uint64_t countOrLength = 0;
        uint64_t requestedLength = 0; // input/body bytes before the 64-KiB evidence cap
        bool requestedLengthValid = false;
        uint64_t transferredPtr = 0;
        uint64_t addressPtr = 0;
        uint64_t addressLengthPtr = 0;
        std::array<uint64_t, 9> args{};
        uint16_t port = 0;
        bool portValid = false;
        bool wide = false;
        bool async = false;
        bool payloadTruncated = false;
        std::string hostname;
        std::string ip;
        std::string endpoint;
        std::string method;
        std::string path;
        std::string object;
        std::string detail;
        std::vector<uint8_t> payload;
    };
    std::unordered_map<uint64_t, NetworkProbeBp> networkProbeBps_;
    std::vector<uint64_t> networkProbeBpAddrs_;
    std::unordered_map<uint64_t, NetworkReturnBp> networkReturnBps_;
    std::vector<uint64_t> networkReturnBpAddrs_;
    NetworkReturnTracker<NetworkPendingFrame> networkPendingReturns_;
    NetworkHandleLineage networkHandleLineage_;
    std::deque<NetworkObservationEvent> networkEvents_;
    NetworkProbeCoverage networkCoverage_;
    uint64_t networkEventSequence_ = 0;
    uint64_t networkPendingPayloadBytes_ = 0; // charged against the shared 32-MiB cap
    void   armNetTap();
    void   disarmNetTap();
    void   retireNetworkModule(uint64_t base, uint64_t size);
    void   netTapCapture(uint64_t addr, uint32_t tid, NetworkProbeApi api);
    bool   netTapOnReturn(uint64_t addr, uint32_t tid,
                          bool* transitionFailed = nullptr); // true when shared site still needs re-arm
    bool   disarmNetworkProbe(uint64_t addr);
    bool   rearmNetworkProbe(uint64_t addr);
    bool   rearmNetworkReturn(uint64_t addr);
    void   decorateNetworkEvent(NetworkObservationEvent& event);
    void   pushNetworkEvent(NetworkObservationEvent&& event);
    void   writeNetworkObservationLog(const NetworkObservationEvent& event);
    void   networkLogWorkerLoop();
    struct NetLogWork {
        enum class Kind { Open, Record, Close } kind = Kind::Record;
        std::string path;
        bool append = false;
        uint64_t generation = 0;
        uint64_t timestamp = 0; // UTC FILETIME captured at observation time
        size_t bytes = 0;
        NetworkObservationEvent event;
    };
    static constexpr size_t kNetLogQueueRecords = 256;
    static constexpr size_t kNetLogQueueBytes = 4 * 1024 * 1024;
    static constexpr size_t kNetLogQueueControls = 16;
    std::mutex                       netLogMtx_;
    std::condition_variable          netLogCv_;
    std::thread                      netLogThread_;
    std::deque<NetLogWork>            netLogQueue_;
    NetCaptureLogStatus              netLogStatus_;
    size_t                           netLogQueuedControls_ = 0;
    uint64_t                         netLogGeneration_ = 0;
    bool                             netLogShutdown_ = false;
    std::string                      netLogPath_;

    // ---- live module list (LOAD_DLL/UNLOAD_DLL), guarded by mtx_ ----
    std::vector<DbgModule>           dbgModules_;

    // ---- JVM awareness (published for the snapshot; jvm base/size live on the
    //      debug thread inside threadMain). Guarded by mtx_ unless atomic. ----
    std::atomic<bool>                breakOnJvmInit_{false};
    bool                             jvmLoaded_ = false;
    std::string                      jvmPath_;
    uint64_t                         jvmExceptionsPassed_ = 0;
    uint64_t                         exceptionSequence_ = 0;
    uint32_t                         exceptionCode_ = 0;
    uint64_t                         exceptionAddress_ = 0;
    bool                             exceptionFirstChance_ = false;

    // ---- first-chance exception filter (whitelist guarded by mtx_) ----
    std::atomic<bool>                breakOnFirstChance_{false};
    std::unordered_set<uint32_t>     fcWhitelist_;

    // ---- OutputDebugString capture (bounded ring, guarded by mtx_) ----
    std::deque<std::string>          dbgOutput_;

    // Hardware breakpoints: up to 4 slots (DR0-DR3).
    HardwareSlots                    hwSlots_{};
    MemoryAccessCaptureSnapshot memoryAccessCapture_;
    MemoryAccessValue memoryAccessPrevious_{};
    DebugHardwareBreakpointId memoryAccessBreakpoint_;
    uint64_t nextMemoryAccessToken_ = 0;
    struct MemoryAccessStep {
        uint32_t tid = 0; uint64_t token = 0;
        MemoryAccessInstruction instruction;
        MemoryAccessValue before;
    } memoryAccessStep_;
    std::array<std::shared_ptr<HardwareCommandWork>,kDebugHardwareCommandQueueLimit> pendingHardwareCommands_{};
    size_t pendingHardwareCommandCount_ = 0;
    std::shared_ptr<HardwareCommandWork> activeHardwareCommand_;
    std::shared_ptr<HardwareMutationWork> hardwareMutation_;
    std::shared_ptr<HardwareCauseLedger> hardwareCauses_;
    std::optional<DebugHardwareEventEvidence> hardwareEvent_;
    std::optional<HardwareEventClearWork> hardwareEventClear_; // one exact held event; no future cause authority
    std::optional<HardwareRequiredConfiguration> requiredHardware_;

    // Hide-Debugger configuration (configured while detached) and per-session
    // runtime. antiTraps_/antiTrapAddrs_/stats are guarded by mtx_ because live
    // disassembly and snapshot() read them from the UI thread.
    AntiDebugPolicy                 antiDebugPolicy_{};
    AntiDebugPolicy                 activeAntiDebugPolicy_{}; // debug-thread session copy
    AntiDebugSessionStats           antiDebugStats_{};
    PristinePatchSet                antiDebugPatches_;
    SyntheticClock                  antiDebugClock_{};
    std::unordered_map<uint64_t, AntiTrap> antiTraps_;
    std::vector<uint64_t>            antiTrapAddrs_;
    size_t                           antiDebugRdtscBudgetRemaining_ = 0; // debug-thread only
    bool                             antiDebugCallHooksAllowed_ = true; // false when CET/unknown mitigation makes synthetic RET unsafe

    // Byte-clean x64 direct-syscall (`0F 05`) guard state (debug-thread only).
    struct NxSyscallPage {
        uint64_t pageBase = 0;
        uint64_t ownerImageBase = 0;
        uint64_t ownerImageSize = 0;
        uint64_t ownerModuleGen = 0;
        uint32_t originalProtect = 0;
        uint32_t demotedProtect = 0;
        bool armed = false;
        bool retired = false;
        bool persistentNtdllPage = false;
        uint32_t nonSyscallExecFaults = 0;
        uint32_t syscallHits = 0;
        uint64_t cooldownUntilTickMs = 0;
        uint64_t burstWindowStartMs = 0;
        uint32_t burstPassThroughCount = 0;
        std::vector<uint64_t> candidates;
    };
    std::unordered_map<uint32_t, AntiDebugCall> directSyscallSsns_;
    std::unordered_map<uint64_t, NxSyscallPage> nxSyscallPages_;
    std::unordered_set<uint64_t>                promotedSyscallAddrs_;
    NxPageRearmState                            pendingNxRearms_;
    uint64_t                                    antiDebugMainImageBase_ = 0;
    uint64_t                                    antiDebugMainImageSize_ = 0;
    uint64_t                                    antiDebugMainImageGen_ = 0;
    uint64_t                                    antiDebugNtdllBase_ = 0;
    uint64_t                                    antiDebugNtdllSize_ = 0;
    uint64_t                                    antiDebugNtdllGen_ = 0;
    uint64_t                                    kiUserExceptionDispatcherVa_ = 0;
    uint64_t                                    ntdllContinueSyscallVa_ = 0;
    uint64_t                                    rtlRestoreContextVa_ = 0;
    uint64_t                                    ntdllQueryInfoProcessVa_ = 0;
    uint64_t                                    ntdllGetContextThreadVa_ = 0;
    uint64_t                                    activeExceptionMaskVa_ = 0;
    uint64_t                                    activeExceptionUnwindVa_ = 0;
    uint32_t                                    pendingKiExceptionMaskTid_ = 0;
    HwSlot                                      savedKiExceptionSlot_{};
    HwSlot                                      savedKiExceptionUnwindSlot_{};
    bool                                        hasSavedKiExceptionSlot_ = false;
    bool                                        hasSavedKiExceptionUnwindSlot_ = false;
    bool                                        sessionIsLaunch_ = false;
    uint32_t                                    antiDebugExplorerPid_ = 0;
    enum class PostSyscallFilterKind : uint8_t {
        DebugObjectTypes = 0,
        ParentPid = 1,
        ThreadWin32StartAddress = 2,
        VirtualMemoryProtect = 3,
    };
    struct PendingNtQueryObjectFilter {
        PostSyscallFilterKind kind = PostSyscallFilterKind::DebugObjectTypes;
        uint64_t bufferVa = 0;
        size_t   bufferLen = 0;
        uint64_t returnLengthVa = 0;
        uint32_t infoClass = 0;
        uint32_t spoofParentPid = 0;
        uint64_t targetPageBase = 0;
    };
    std::unordered_map<uint32_t, PendingNtQueryObjectFilter> pendingNtQueryObjectFilters_;
    std::vector<std::string>                    antiDebugDiagEvents_;
    std::vector<uint64_t>                       coreNtdllSyscallVas_;
    std::vector<uint64_t>                       pendingNtdllSyscallDrs_;
    std::unordered_map<uint64_t, AntiTrap>      wow64ByteCleanDrTraps_;
    std::vector<size_t>                         pendingVirtualPatchIndices_;
    uint64_t                                    lastPendingVirtualPatchCheckMs_ = 0;
    struct RetiredNtdllSyscallCooldown {
        uint64_t va = 0;
        uint64_t retiredTickMs = 0;
        uint32_t rearmCount = 0;
    };
    std::vector<RetiredNtdllSyscallCooldown>    retiredNtdllSyscalls_;
    std::unordered_set<uint32_t>                injectedBreakinTids_;
    uint64_t                                    syscallBurstSlotAddr_ = 0;
    uint64_t                                    syscallBurstStartTickMs_ = 0;
    uint32_t                                    syscallBurstPassThroughCount_ = 0;

    // Debug-thread-local handles (only touched on the debug thread).
    void*  hProcess_ = nullptr;                         // HANDLE
    bool   dbgHelpSessionInited_ = false;                // debug-thread-owned unwind session
    std::unordered_map<uint32_t, void*> threads_;       // tid -> HANDLE

    // Process handle shared with the UI thread for async-break (pause()).
    std::atomic<void*> hProcessShared_{nullptr};
    // Serializes use of hProcess_/hProcessShared_ by the UI thread
    // (pause/readMemory/writeMemory/regions) against the debug thread closing it at
    // teardown, closing the load-then-use TOCTOU window.
    std::mutex hProcMtx_;

    // VAs of VirtualAllocEx regions created by the debugger. Executable F2
    // detours are freed during a stopped detach; successful register text
    // buffers are filtered out because a live target may retain their pointer.
    // All local tracking is cleared at the session boundary. Guarded by hProcMtx_.
    std::vector<uint64_t> remoteAllocs_;
    // PAGE_READWRITE allocations transferred by verified register commands.  This
    // subset bounds repeated text-pointer edits without constraining F2 detours.
    std::unordered_set<uint64_t> remoteRegisterBuffers_;
    // Identity of hProcessShared_. Published and cleared in the same
    // hProcMtx_ critical section as that handle. Never infer this from a later
    // snapshot: a detach/reattach can occur between the two observations.
    DebugTargetIdentity hProcessIdentity_{};
    std::array<uint64_t, 2> concealedBeingDebuggedAddrs_{}; // guarded by hProcMtx_
    size_t concealedBeingDebuggedCount_ = 0;                // guarded by hProcMtx_
    std::atomic<bool> wakeExposedBeingDebugged_{false};
    std::atomic<bool> x64DirectBreakPointWakeReady_{false};
};

} // namespace ds
