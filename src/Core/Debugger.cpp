#include "OwnedModuleRead.h"
#include "Debugger.h"
#include "DebuggerHeldEvent.h"
#include "DebuggerStepSuspension.h"
#include "DebuggerStepExecution.h"
#include "DebuggerInternal.h"
#include "AddressSpan.h"
#include "DebuggerHeapInventory.h"
#include "NetworkApiCatalog.h"
#include "Cond.h"
#include "DbgHelpLock.h"      // serialize DbgHelp against the UI thread's SymbolResolver
#include "ExcName.h"          // semantic exception-code names for lastEvent_
#include "JvmAware.h"         // JVM module detection / JNI_CreateJavaVM resolution
#include "StepLogic.h"
#include "DebuggerExecutionPolicy.h"
#include "DebuggerThreadControl.h"
#include "../Disasm/IDisassembler.h"
#include "../Disasm/ZydisDisassembler.h"

#include <windows.h>
#include <dbghelp.h>          // StackWalk64 + Sym* callbacks for real call-stack unwinding
#include <tlhelp32.h>         // authoritative target heap-list provenance
#include "WindowsPrivilege.h"

#include <algorithm>          // std::sort / std::lower_bound (breakpoint-address cache)
#include <cctype>
#include <chrono>
#include <cwctype>
#include <cstdio>
#include <cstring>
#include <exception>
#include <stdexcept>
#include <iterator>
#include <limits>
#include <intrin.h>
#include <Zydis/Zydis.h>

#pragma comment(lib, "dbghelp.lib")

namespace ds {

struct OwnedDebugEventHandle {
    HANDLE value = nullptr;
    OwnedDebugEventHandle() = default;
    OwnedDebugEventHandle(const OwnedDebugEventHandle&) = delete;
    OwnedDebugEventHandle& operator=(const OwnedDebugEventHandle&) = delete;
    ~OwnedDebugEventHandle() { if (value) CloseHandle(value); }
    HANDLE release() { return std::exchange(value,nullptr); }
};

struct Debugger::ExecutionSampleWork {
    struct Lease { DebugThreadIdentity thread; void* handle = nullptr; bool owed = false; };
    NativeExecutionSampleApi native;
    DebugTargetIdentity target;
    void* process = nullptr;
    std::array<Lease,kDebugExecutionSampleLimit> leases{};
    size_t count = 0;
    bool inFlight = true;
    ~ExecutionSampleWork() {
        for (auto& lease : leases) if (lease.handle) native.close(lease.handle);
        if (process) native.close(process);
    }
};

static constexpr uint32_t TRAP_FLAG = 0x100;
static constexpr size_t   kStepOutCap = 500000; // safety cap for depth stepping
static constexpr size_t   kMaxDbgModules = 2048;   // live-module list bound
static constexpr size_t   kDbgOutputCap  = 1000;   // OutputDebugString ring bound
static constexpr size_t   kDbgOutputLine = 8192;   // per-message read cap (bytes)
static constexpr size_t   kAntiDebugRdtscSessionBudget = 250000;
static constexpr size_t   kAntiDebugRdtscPerImageBudget = 50000;
static constexpr uint64_t kAntiDebugMaxRunIntervalSeconds = 24ull * 60 * 60;
static constexpr auto     kDebuggerStartupTimeout = std::chrono::seconds(30);
static constexpr auto     kMemoryWriteTimeout = std::chrono::seconds(10);

static std::string debugWindowsFailure(const char* operation, DWORD error) {
    std::string text = std::string(operation) + " failed (Windows error " + std::to_string(error) + ")";
    wchar_t message[512]{};
    DWORD length = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                                  nullptr, error, 0, message, static_cast<DWORD>(std::size(message)), nullptr);
    while (length && std::iswspace(message[length - 1])) --length;
    const int bytes = length ? WideCharToMultiByte(CP_UTF8, 0, message, static_cast<int>(length),
                                                   nullptr, 0, nullptr, nullptr) : 0;
    if (bytes > 0) {
        std::string description(static_cast<size_t>(bytes), '\0');
        if (WideCharToMultiByte(CP_UTF8, 0, message, static_cast<int>(length),
                                description.data(), bytes, nullptr, nullptr) == bytes)
            text += ": " + description;
    }
    return text;
}

static std::string processExitMessage(const DebugProcessExitSnapshot& exit) {
    char message[64]{};
    if (exit.codeKnown)
        std::snprintf(message, sizeof(message), "process exited (code 0x%08X)", exit.code);
    else std::snprintf(message, sizeof(message), "process exited (exit code unavailable)");
    return std::string(message) + (exit.source == DebugProcessExitSource::ProcessHandle
        ? " [confirmed by process handle; no exit debug event observed]" : "");
}


static AttachedFileIdentity attachedFileIdentity(HANDLE file) {
    AttachedFileIdentity identity;
    if (!file || file == INVALID_HANDLE_VALUE) return identity;
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(file, &info)) return identity;
    identity.valid = true;
    identity.volumeSerial = info.dwVolumeSerialNumber;
    identity.fileIndex = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
                         info.nFileIndexLow;
    identity.fileSize = (static_cast<uint64_t>(info.nFileSizeHigh) << 32) |
                        info.nFileSizeLow;
    identity.lastWriteTime =
        (static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
        info.ftLastWriteTime.dwLowDateTime;
    return identity;
}

std::wstring widenUtf8(const std::string& s) {
    if (s.empty() || s.size() > 32767 || s.find('\0') != std::string::npos) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), (int)s.size(), nullptr, 0);
    std::wstring w(n > 0 ? n : 0, L'\0');
    if (n > 0) MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.c_str(), (int)s.size(), w.data(), n);
    return w;
}

// lpApplicationName removes executable-search ambiguity, but the debuggee still
// receives argv[0] from lpCommandLine. Keep that token intact when the path has
// spaces. A Windows filesystem path cannot contain a quote, so this is sufficient
// for the single argv[0] token used by the normal executable-launch path.
static std::wstring quotedArgv0(const std::wstring& path) {
    if (path.empty()) return {};
    return L"\"" + path + L"\"";
}

// Use the executable's directory as the normal launch working directory when it
// names a real directory. This avoids inheriting DisasmStudio's own cwd without
// changing hosted-DLL plans, whose pre-built command line may intentionally rely
// on the caller's environment.
static std::wstring executableDirectory(const std::wstring& path) {
    const size_t slash = path.find_last_of(L"/\\");
    if (slash == std::wstring::npos) return {};

    std::wstring directory = slash == 0 ? path.substr(0, 1)
                                         : path.substr(0, slash);
    // Preserve the separator for drive roots, including extended paths such as
    // \\?\C:\app.exe; bare "C:" has drive-relative semantics on Windows.
    if (!directory.empty() && directory.back() == L':') directory.push_back(path[slash]);

    const DWORD attrs = GetFileAttributesW(directory.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || !(attrs & FILE_ATTRIBUTE_DIRECTORY)) return {};
    return directory;
}

static std::wstring normalizedWindowsPath(const std::string& utf8Path) {
    std::wstring path = widenUtf8(utf8Path);
    if (path.empty()) return {};
    std::vector<wchar_t> full(32768, L'\0');
    const DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(full.size()),
                                     full.data(), nullptr);
    if (n > 0 && n < full.size()) path.assign(full.data(), n);
    if (path.rfind(L"\\\\?\\", 0) == 0) path.erase(0, 4);
    std::replace(path.begin(), path.end(), L'/', L'\\');
    std::transform(path.begin(), path.end(), path.begin(), [](wchar_t c) {
        return static_cast<wchar_t>(std::towlower(c));
    });
    return path;
}

static bool sameWindowsPath(const std::string& a, const std::string& b) {
    const std::wstring left = normalizedWindowsPath(a);
    const std::wstring right = normalizedWindowsPath(b);
    return !left.empty() && !right.empty() && left == right;
}

static uint32_t lookupSessionExplorerPid() noexcept {
    DWORD mySession = 0;
    const bool haveSession = ProcessIdToSessionId(GetCurrentProcessId(), &mySession) != FALSE;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    uint32_t found = 0;
    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0 && pe.th32ProcessID != 0) {
                DWORD candSession = 0;
                if (!haveSession ||
                    (ProcessIdToSessionId(pe.th32ProcessID, &candSession) &&
                     candSession == mySession)) {
                    found = pe.th32ProcessID;
                    break;
                }
                if (!found) found = pe.th32ProcessID;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return found;
}

static bool isTrustedSystemNtdllPath(const std::string& utf8Path, bool wow64Target) {
    if (utf8Path.empty()) return false;
    wchar_t systemDir[1024]{};
    UINT count = wow64Target
               ? GetSystemWow64DirectoryW(systemDir, static_cast<UINT>(std::size(systemDir)))
               : GetSystemDirectoryW(systemDir, static_cast<UINT>(std::size(systemDir)));
    if (!count || count >= std::size(systemDir)) return false;
    std::wstring expected(systemDir, count);
    if (!expected.empty() && expected.back() != L'\\' && expected.back() != L'/') expected.push_back(L'\\');
    expected += L"ntdll.dll";
    std::wstring actual = widenUtf8(utf8Path);
    if (actual.rfind(L"\\\\?\\", 0) == 0) actual.erase(0, 4);
    auto normalize = [](std::wstring& value) {
        std::replace(value.begin(), value.end(), L'/', L'\\');
        std::transform(value.begin(), value.end(), value.begin(),
                       [](wchar_t c) { return static_cast<wchar_t>(std::towlower(c)); });
    };
    normalize(actual);
    normalize(expected);
    return actual == expected;
}

static SyntheticClockConfig productionSyntheticClockConfig() {
    SyntheticClockConfig config;
    LARGE_INTEGER qpc{}, frequency{};
    if (QueryPerformanceCounter(&qpc)) config.qpcStart = static_cast<uint64_t>(qpc.QuadPart);
    if (QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0)
        config.qpcFrequency = static_cast<uint64_t>(frequency.QuadPart);
    // The run-interval accountant supplies real elapsed time. Keep only a small
    // monotonic call-cost here so tight query loops are not inflated by 100 us
    // per interception.
    config.qpcQuantum = (std::max)(uint64_t{1}, config.qpcFrequency / 1000000u); // ~1 us

    FILETIME fileTime{};
    GetSystemTimeAsFileTime(&fileTime);
    config.systemTimeStart100ns = (uint64_t{fileTime.dwHighDateTime} << 32) |
                                  fileTime.dwLowDateTime;
    config.tscStart = __rdtsc();
    config.rdtscpAux = GetCurrentProcessorNumber();

    uint64_t tscFrequency = 0;
    int cpu[4]{};
    __cpuid(cpu, 0);
    const int maxLeaf = cpu[0];
    if (maxLeaf >= 0x15) {
        __cpuid(cpu, 0x15);
        const uint32_t denominator = static_cast<uint32_t>(cpu[0]);
        const uint32_t numerator = static_cast<uint32_t>(cpu[1]);
        const uint32_t crystalHz = static_cast<uint32_t>(cpu[2]);
        if (denominator && numerator && crystalHz)
            tscFrequency = (uint64_t{crystalHz} * numerator) / denominator;
    }
    if (!tscFrequency && maxLeaf >= 0x16) {
        __cpuid(cpu, 0x16);
        const uint32_t baseMHz = static_cast<uint32_t>(cpu[0]);
        if (baseMHz) tscFrequency = uint64_t{baseMHz} * 1000000u;
    }
    if (!tscFrequency) tscFrequency = 3000000000ULL; // disclosed best-effort fallback
    const long double tscStep = static_cast<long double>(config.qpcQuantum) *
                                static_cast<long double>(tscFrequency) /
                                static_cast<long double>(config.qpcFrequency);
    config.tscQuantum = tscStep >= static_cast<long double>(UINT64_MAX)
                      ? UINT64_MAX
                      : (std::max)(uint64_t{1}, static_cast<uint64_t>(tscStep));
    return config;
}

// In a 32-bit (WOW64) target, int3 / single-step in the 32-bit code are reported as
// these WX86 status codes, not the usual EXCEPTION_BREAKPOINT / EXCEPTION_SINGLE_STEP.
static constexpr uint32_t kStatusWx86Breakpoint = 0x4000001FUL;
static constexpr uint32_t kStatusWx86SingleStep = 0x4000001EUL;

// The debugger handles both native 64-bit and 32-bit (WOW64) targets: it reads the
// x64 CONTEXT or the WOW64_CONTEXT as appropriate (see isWow64_ / the ctx* helpers).
// Two private step decoders measure instruction lengths and spot calls - x64 for
// native targets, x86 for WOW64 - independent of whichever engine the UI is showing.
Debugger::Debugger()
    : ownDis_(std::make_unique<ZydisDisassembler>(Arch::X64)),
      ownDis32_(std::make_unique<ZydisDisassembler>(Arch::X86)) {
    lifecycleThread_ = std::thread([this] { lifecycleWorkerLoop(); });
    try {
        netLogThread_ = std::thread([this] { networkLogWorkerLoop(); });
    } catch (...) {
        { std::lock_guard lock(lifecycleMtx_); lifecycleShutdown_ = true; }
        lifecycleCv_.notify_one();
        lifecycleThread_.join();
        throw;
    }
}
Debugger::~Debugger() {
    {
        std::lock_guard lock(lifecycleMtx_);
        lifecycleShutdown_ = true;
        lifecycleQueued_ = false;
        lifecycleCancel_.store(true);
    }
    lifecycleCv_.notify_all();
    cmdCv_.notify_all();
    if (lifecycleThread_.joinable()) lifecycleThread_.join();
    { std::lock_guard lock(mtx_); destroying_ = true; }
    (void)detach();
    // Forced destruction has no UI left to approve abandoning repair. Keep the
    // owning thread alive until its retained cleanup succeeds or the target exits.
    if (thread_.joinable()) { cmdCv_.notify_all(); thread_.join(); }
    while (!reconcileExecutionSamples()) Sleep(25); // never abandon an original sampling increment
    // Native event ownership is gone. Wait for immutable preparation inputs
    // outside mtx_ and hProcMtx_; ordinary retirement never joins this worker.
    reapGameMakerPreparation(true);
    { std::lock_guard lock(netLogMtx_); netLogShutdown_ = true; }
    netLogCv_.notify_one();
    if (netLogThread_.joinable()) netLogThread_.join();
}

uint64_t Debugger::requestAttach(uint32_t pid, uint64_t expectedCreationTime, bool runFreely) {
    if (!pid) return 0;
    std::lock_guard lock(lifecycleMtx_);
    if (lifecycleShutdown_ || lifecycle_.busy) return 0;
    lifecycle_ = {};
    lifecycle_.requestId = ++nextLifecycleRequest_;
    if (!lifecycle_.requestId) lifecycle_.requestId = ++nextLifecycleRequest_;
    lifecycle_.requestedPid = pid;
    lifecycle_.expectedCreationTime = expectedCreationTime;
    lifecycle_.command = DbgLifecycleCommand::Attach;
    lifecycle_.state = DbgLifecycleState::Starting;
    lifecycle_.busy = true;
    setLifecycleCommandPending(true);
    lifecycleExpected_ = {};
    lifecycleLaunch_.reset();
    lifecycleDllLaunch_.reset();
    lifecycleAttachRunFreely_ = runFreely;
    lifecycleCancel_.store(false);
    lifecycleQueued_ = true;
    lifecycleCv_.notify_one();
    return lifecycle_.requestId;
}

uint64_t Debugger::requestLaunch(DbgLaunchRequest request, std::string* error) {
    if (error) error->clear();
    auto reject = [&](const char* reason) -> uint64_t {
        if (error) *error = reason;
        return 0;
    };
    if (request.executable.empty() || request.executable.size() > 32767 ||
        request.executable.find('\0') != std::string::npos)
        return reject("the debugger launch requires a valid executable path");
    if (request.authorizationPlan &&
        (request.authorizationPlan->sites.empty() ||
         !CompleteAuthorizationWatchSourceEvidence(request.authorizationPlan->launchSource)))
        return reject("authorization watch plan has no complete retained source-file evidence");
    std::lock_guard lock(lifecycleMtx_);
    if (lifecycleShutdown_ || lifecycle_.busy) return reject("debugger lifecycle is busy");
    {
        std::lock_guard sessionLock(mtx_);
        if (state_ == DbgState::Running || state_ == DbgState::Paused)
            return reject("detach the current debugger target before launching another process");
    }
    lifecycle_ = {};
    lifecycle_.requestId = ++nextLifecycleRequest_;
    if (!lifecycle_.requestId) lifecycle_.requestId = ++nextLifecycleRequest_;
    lifecycle_.command = DbgLifecycleCommand::Launch;
    lifecycle_.state = DbgLifecycleState::Starting;
    lifecycle_.busy = true;
    setLifecycleCommandPending(true);
    lifecycleExpected_ = {};
    lifecycleLaunch_ = std::move(request);
    lifecycleDllLaunch_.reset();
    lifecycleCancel_.store(false);
    lifecycleQueued_ = true;
    lifecycleCv_.notify_one();
    return lifecycle_.requestId;
}

uint64_t Debugger::requestLaunchDll(DllDebugLaunchPlan plan, std::string* error) {
    if (error) error->clear();
    auto reject = [&](const char* reason) -> uint64_t {
        if (error) *error = reason;
        return 0;
    };
    if (!plan.valid || plan.executable.empty() || plan.commandLine.empty() ||
        plan.executable.size() > 32767 || plan.commandLine.size() > 32767 ||
        plan.executable.find('\0') != std::string::npos ||
        plan.commandLine.find('\0') != std::string::npos)
        return reject("invalid DLL debug launch plan");
    std::lock_guard lock(lifecycleMtx_);
    if (lifecycleShutdown_ || lifecycle_.busy) return reject("debugger lifecycle is busy");
    {
        std::lock_guard sessionLock(mtx_);
        if (state_ == DbgState::Running || state_ == DbgState::Paused)
            return reject("detach the current debugger target before launching a DLL host");
    }
    lifecycle_ = {};
    lifecycle_.requestId = ++nextLifecycleRequest_;
    if (!lifecycle_.requestId) lifecycle_.requestId = ++nextLifecycleRequest_;
    lifecycle_.command = DbgLifecycleCommand::LaunchDll;
    lifecycle_.state = DbgLifecycleState::Starting;
    lifecycle_.busy = true;
    setLifecycleCommandPending(true);
    lifecycleExpected_ = {};
    lifecycleLaunch_.reset();
    lifecycleDllLaunch_ = std::move(plan);
    lifecycleCancel_.store(false);
    lifecycleQueued_ = true;
    lifecycleCv_.notify_one();
    return lifecycle_.requestId;
}

uint64_t Debugger::requestDetach(DebugTargetIdentity expected) {
    std::lock_guard lock(lifecycleMtx_);
    if (lifecycleShutdown_ || lifecycle_.busy) return 0;
    if (expected.valid()) {
        std::lock_guard sessionLock(mtx_);
        if (state_ == DbgState::Detached ||
            !DebugTargetIdentityMatches({pid_, sessionGeneration_}, expected))
            return 0;
    }
    lifecycle_ = {};
    lifecycle_.requestId = ++nextLifecycleRequest_;
    if (!lifecycle_.requestId) lifecycle_.requestId = ++nextLifecycleRequest_;
    lifecycle_.command = DbgLifecycleCommand::Detach;
    lifecycle_.state = DbgLifecycleState::Stopping;
    lifecycle_.busy = true;
    setLifecycleCommandPending(true);
    lifecycleExpected_ = expected;
    lifecycleLaunch_.reset();
    lifecycleDllLaunch_.reset();
    lifecycleCancel_.store(false);
    lifecycleQueued_ = true;
    lifecycleCv_.notify_one();
    return lifecycle_.requestId;
}

bool Debugger::cancelLifecycle(uint64_t requestId) {
    std::lock_guard lock(lifecycleMtx_);
    // Detach cleanup must finish restoring target-owned state; cancellation is
    // only meaningful while starting an attachment or launch.
    if (!requestId || requestId != lifecycle_.requestId || !lifecycle_.busy ||
        lifecycle_.command == DbgLifecycleCommand::Detach) return false;
    lifecycleCancel_.store(true);
    lifecycle_.state = DbgLifecycleState::Stopping;
    cmdCv_.notify_all();
    return true;
}

DbgLifecycleSnapshot Debugger::lifecycleSnapshot() {
    std::lock_guard lock(lifecycleMtx_);
    auto result = lifecycle_;
    if (!result.busy) {
        std::lock_guard sessionLock(mtx_);
        if (state_ == DbgState::Paused) result.state = DbgLifecycleState::Paused;
        else if (state_ == DbgState::Running) result.state = DbgLifecycleState::Attached;
        else if (result.state != DbgLifecycleState::Failed) result.state = DbgLifecycleState::Detached;
    }
    return result;
}

void Debugger::lifecycleWorkerLoop() {
    for (;;) {
        DbgLifecycleSnapshot request;
        DebugTargetIdentity expected;
        std::optional<DbgLaunchRequest> launch;
        std::optional<DllDebugLaunchPlan> dllLaunch;
        bool attachRunFreely = false;
        {
            std::unique_lock lock(lifecycleMtx_);
            lifecycleCv_.wait(lock, [this] { return lifecycleShutdown_ || lifecycleQueued_; });
            if (lifecycleShutdown_) return;
            request = lifecycle_;
            expected = lifecycleExpected_;
            launch = std::move(lifecycleLaunch_);
            dllLaunch = std::move(lifecycleDllLaunch_);
            attachRunFreely = lifecycleAttachRunFreely_;
            lifecycleLaunch_.reset();
            lifecycleDllLaunch_.reset();
            lifecycleAttachRunFreely_ = false;
            lifecycleQueued_ = false;
        }
        bool succeeded = false;
        bool cancellationCleanupFailed = false;
        std::string error;
        DebugTargetIdentity target;
        std::lock_guard ownerLock(lifecycleOwnerMtx_);
        try {
            if (request.command != DbgLifecycleCommand::Detach) {
                lifecycleAttaching_.store(true);
                bool attemptedAttach = false;
                if (!lifecycleCancel_.load()) {
                    if (request.command == DbgLifecycleCommand::Attach) {
                        // Validate only after acquiring the lifecycle owner.
                        // Retain the process object until attach has completed:
                        // an exit cannot free its PID for a replacement between
                        // this identity check and DebugActiveProcess on the event thread.
                        const auto closeProcess = [](void* handle) { if (handle) CloseHandle(static_cast<HANDLE>(handle)); };
                        std::unique_ptr<void, decltype(closeProcess)> selected(nullptr, closeProcess);
                        bool identityMatches = true;
                        if (request.expectedCreationTime) {
                            selected.reset(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, request.requestedPid));
                            FILETIME created{}, exited{}, kernel{}, user{}; DWORD exitCode = 0;
                            identityMatches = selected && GetProcessTimes(static_cast<HANDLE>(selected.get()), &created, &exited, &kernel, &user) &&
                                GetExitCodeProcess(static_cast<HANDLE>(selected.get()), &exitCode) && exitCode == STILL_ACTIVE &&
                                ((uint64_t{created.dwHighDateTime} << 32) | created.dwLowDateTime) == request.expectedCreationTime;
                            if (!identityMatches) error = "Selected process exited, its PID was reused, or its identity is no longer queryable. Refresh and select the current game.";
                        }
                        if (identityMatches && !lifecycleCancel_.load()) {
                            attemptedAttach = true;
                            succeeded = attach(request.requestedPid, error, attachRunFreely);
                        }
                    } else if (request.command == DbgLifecycleCommand::Launch && launch) {
                        attemptedAttach = true;
                        succeeded = launchAndAttach(launch->executable, error,
                            launch->breakAtEntry, launch->containedJob,
                            launch->authorizationPlan ? &*launch->authorizationPlan : nullptr,
                            launch->authorizationOptions, launch->prelaunchNetworkObservation,
                            launch->runAsInvoker, launch->runFreely);
                    } else if (request.command == DbgLifecycleCommand::LaunchDll && dllLaunch) {
                        attemptedAttach = true;
                        succeeded = launchAndAttachDll(*dllLaunch, error);
                    } else error = "debugger launch request is missing its owned plan";
                }
                // Cancellation also covers the race after Win32 succeeded but
                // before completion publication. Only the owner performs cleanup.
                if (lifecycleCancel_.load()) {
                    // A queued request cancelled before it acquires ownership
                    // never tears down an existing unrelated attachment.
                    cancellationCleanupFailed = attemptedAttach && !detach();
                    succeeded = false;
                    if (cancellationCleanupFailed) {
                        std::lock_guard sessionLock(mtx_);
                        error = lastEvent_; target = {pid_, sessionGeneration_};
                    } else error = "debugger startup cancelled";
                }
                if (succeeded) {
                    std::lock_guard sessionLock(mtx_);
                    target = {pid_, sessionGeneration_};
                }
                lifecycleAttaching_.store(false);
            } else {
                succeeded = expected.valid() ? detachForSession(expected) : detach();
                if (!succeeded) {
                    std::lock_guard sessionLock(mtx_);
                    error = cleanupOnly_ ? lastEvent_ : "the debugger session changed before detach";
                }
            }
        } catch (const std::exception& e) {
            error = std::string("debugger lifecycle failed: ") + e.what();
            lifecycleAttaching_.store(false);
        } catch (...) {
            error = "debugger lifecycle failed";
            lifecycleAttaching_.store(false);
        }
        std::unique_lock lock(lifecycleMtx_);
        if (succeeded && request.command != DbgLifecycleCommand::Detach &&
            lifecycleCancel_.load()) {
            // Commit and cancellation share this lock. Keep the operation busy
            // while cleanup runs, but release it so UI polling never waits on IO.
            lock.unlock();
            cancellationCleanupFailed = !detach();
            succeeded = false;
            if (cancellationCleanupFailed) {
                std::lock_guard sessionLock(mtx_);
                error = lastEvent_; target = {pid_, sessionGeneration_};
            } else { target = {}; error = "debugger startup cancelled"; }
            lock.lock();
        }
        lifecycle_.busy = false;
        setLifecycleCommandPending(false);
        lifecycle_.completed = true;
        lifecycle_.succeeded = succeeded;
        lifecycle_.cancelled = !cancellationCleanupFailed && lifecycleCancel_.load() &&
            request.command != DbgLifecycleCommand::Detach;
        lifecycle_.error = std::move(error);
        lifecycle_.target = target;
        lifecycle_.state = succeeded ? (request.command != DbgLifecycleCommand::Detach
            ? DbgLifecycleState::Attached : DbgLifecycleState::Detached)
            : lifecycle_.cancelled ? DbgLifecycleState::Detached : DbgLifecycleState::Failed;
    }
}

// ---- UI-thread API ----------------------------------------------------------

void Debugger::transitionCheckedRunToLocked(CheckedRunToState state,
                                             std::string error) {
    if (++checkedRunToRevision_ == 0) ++checkedRunToRevision_;
    checkedRunTo_.state = state;
    checkedRunTo_.revision = checkedRunToRevision_;
    checkedRunTo_.error = std::move(error);
    if (state != CheckedRunToState::Armed) checkedRunToHitPending_ = 0;
    const auto id = checkedRunTo_.requestToken;
    if (state == CheckedRunToState::Hit)
        commandJournal_.complete(id, DebugCommandOutcome::Succeeded, DebugCommandError::None,
            checkedRunTo_.hitPause);
    else if (state == CheckedRunToState::Failed)
        commandJournal_.fail(id, DebugCommandError::ExecutionFailed, checkedRunTo_.error);
    else if (state == CheckedRunToState::Cancelled && !cleanupOnly_)
        commandJournal_.complete(id, DebugCommandOutcome::Cancelled, DebugCommandError::None,
            {}, checkedRunTo_.error);

}

void Debugger::completeCheckedRunToHitLocked() {
    if (!checkedRunToHitPending_ || checkedRunTo_.requestToken != checkedRunToHitPending_ ||
        checkedRunTo_.state != CheckedRunToState::Armed) return;
    if (executionFailure_.empty() && state_ == DbgState::Paused && registerContextCurrentLocked() &&
        activeTid_ == checkedRunTo_.tid && regs_.rip == checkedRunTo_.address) {
        checkedRunTo_.hitPause = registersOwner_;
        transitionCheckedRunToLocked(CheckedRunToState::Hit, {});
    } else {
        const auto error = executionFailure_.empty() ? DebugCommandError::ContextUnavailable
                                                   : DebugCommandError::ExecutionFailed;
        const std::string detail = executionFailure_.empty()
            ? "the checked RunTo fired, but its exact paused context could not be captured" : executionFailure_;
        commandJournal_.fail(checkedRunTo_.requestToken, error, detail);
        transitionCheckedRunToLocked(CheckedRunToState::Failed, detail);
    }
}

void Debugger::cancelCheckedRunToLocked(std::string error) {
    if (checkedRunTo_.state != CheckedRunToState::Pending &&
        checkedRunTo_.state != CheckedRunToState::Armed)
        return;
    if (error.empty()) error = "the checked RunTo request was abandoned";
    transitionCheckedRunToLocked(CheckedRunToState::Cancelled,
                                 std::move(error));
}

void Debugger::failCheckedRunToLocked(std::string error) {
    if (checkedRunTo_.state == CheckedRunToState::Pending ||
        checkedRunTo_.state == CheckedRunToState::Armed)
        transitionCheckedRunToLocked(CheckedRunToState::Failed, std::move(error));
}

uint64_t Debugger::beginSessionControl() {
    std::lock_guard<std::mutex> lk(mtx_);
    advanceMemoryObservationLocked();
    retireThreadCommandsLocked();
    retireRegisterCommandsLocked();
    retireSoftwareBreakpointCommandsLocked();
    retireHardwareBreakpointCommandsLocked(); retireObserverCommandsLocked();
    retireHardwareCausesLocked();
    commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, "debugger session replaced");
    cancelCheckedRunToLocked(
        "the debugger session changed before the checked RunTo request fired");
    activeExecutionCommand_ = 0;
    ++controlEpoch_;
    if (!controlEpoch_) ++controlEpoch_;
    pendingCommand_ = {};
    registersOwner_ = {};
    retireGameMakerSessionLocked();
    gmlSnapshot_ = {};
    gmlOwnedRanges_.clear();
    failedSoftwareBps_.clear();
    disabledBps_.clear();
    retireHardwareBreakpointCommandsLocked(); retireObserverCommandsLocked();
    pendingNetworkSync_ = false;
    pendingInstructionRewinds_.clear();
    pendingControlFlagRepairs_.clear();
    pausedUserBpAddr_.reset();
    retireRuntimeTempBreakpointLocked();
    startupErr_.clear();
    quit_ = false;
    startupOk_ = false;
    startupDone_ = false;
    initialProcessEventReady_ = false;
    ownerFinished_ = false;
    cleanupOnly_ = false;
    breakRequested_ = false;
    traceSyncBreakRequested_ = false;
    internalWakeExports_ = {};
    internalWakeThreads_ = {};
    retiredWakeVisibility_ = false;
    x64DirectBreakPointWakeReady_.store(false, std::memory_order_release);
    return controlEpoch_;
}

bool Debugger::waitForStartup(std::string& err) {
    bool timedOut = false;
    bool cancelled = false;
    {
        std::unique_lock<std::mutex> lk(mtx_);
        if (!cmdCv_.wait_for(lk, kDebuggerStartupTimeout,
                             [this] { return (startupDone_.load() &&
                                 (!startupOk_.load() || !lifecycleAttaching_.load() ||
                                  initialProcessEventReady_ || state_ == DbgState::Terminated)) ||
                                 (lifecycleAttaching_.load() && lifecycleCancel_.load()); })) {
            timedOut = true;
            startupErr_ = "debugger startup timed out after 30 seconds";
        }
        cancelled = lifecycleAttaching_.load() && lifecycleCancel_.load();
        if (!timedOut && !cancelled && lifecycleAttaching_.load() &&
            startupOk_.load() && !initialProcessEventReady_) {
            startupOk_ = false;
            startupErr_ = "the target ended before debugger initialization completed";
        }
        if (timedOut || cancelled) {
            if (cancelled) startupErr_ = "attachment cancelled";
            startupOk_ = false;
            startupDone_ = true;
            quit_ = true;
            pendingCommand_ = { Cmd::Detach, 0, controlEpoch_ };
        }
        err = startupErr_;
        if (!timedOut && !cancelled && startupOk_) return true;
    }

    cmdCv_.notify_all();
    if ((timedOut || cancelled) && thread_.joinable()) {
        // All startup operations are synchronous Win32 calls. Ask Windows to
        // cancel any cancellable call and wake a target that was attached just
        // before the timeout so the worker can reach its cleanup boundary.
        CancelSynchronousIo(thread_.native_handle());
        requestTraceSyncBreak();
    }
    if (thread_.joinable() && !detach()) {
        std::lock_guard lock(mtx_);
        err += "; " + lastEvent_;
    }
    return false;
}

bool Debugger::attach(uint32_t pid, std::string& err, bool runFreely) {
    std::unique_lock ownerLock(lifecycleOwnerMtx_, std::try_to_lock);
    if (!ownerLock.owns_lock()) { err = "debugger lifecycle is busy"; return false; }
    {
        std::lock_guard lock(lifecycleMtx_);
        if (lifecycle_.busy && std::this_thread::get_id() != lifecycleThread_.get_id()) {
            err = "debugger lifecycle is busy";
            return false;
        }
    }
    if (!detach()) { err = "previous debugger cleanup is incomplete; Retry Detach before replacing the target"; return false; }
    const uint64_t controlEpoch = beginSessionControl();
    try {
        thread_ = std::thread([this, pid, controlEpoch, runFreely] {
            threadEntry(pid, /*launch=*/false, std::wstring(), std::wstring(),
                        /*breakAtEntry=*/false, std::nullopt, /*containedJob=*/false,
                        controlEpoch, /*runAsInvoker=*/false, runFreely);
        });
    } catch (const std::exception& e) {
        err = std::string("could not start debugger worker: ") + e.what();
        return false;
    }
    return waitForStartup(err);
}

bool Debugger::launchAndAttach(const std::string& exePath, std::string& err,
                               bool breakAtEntry, bool containedJob,
                               const AuthorizationWatchPlan* authorizationPlan,
                               AuthorizationWatchOptions authorizationOptions,
                               bool prelaunchNetworkObservation,
                               bool runAsInvoker,
                               bool runFreely) {
    std::unique_lock ownerLock(lifecycleOwnerMtx_, std::try_to_lock);
    if (!ownerLock.owns_lock()) { err = "debugger lifecycle is busy"; return false; }
    {
        std::lock_guard lock(lifecycleMtx_);
        if (lifecycle_.busy && std::this_thread::get_id() != lifecycleThread_.get_id()) {
            err = "debugger lifecycle is busy"; return false;
        }
    }
    // UTF-8 path -> UTF-16 for CreateProcessW.
    std::wstring wpath;
    if (!exePath.empty()) {
        int n = MultiByteToWideChar(CP_UTF8, 0, exePath.c_str(), (int)exePath.size(), nullptr, 0);
        wpath.resize(n > 0 ? n : 0);
        if (n > 0) MultiByteToWideChar(CP_UTF8, 0, exePath.c_str(), (int)exePath.size(), wpath.data(), n);
    }
    if (wpath.empty()) { err = "no binary path to launch"; return false; }
    if (authorizationPlan) {
        if (authorizationPlan->sites.empty()) {
            err = "authorization watch plan has no sites";
            return false;
        }
        if (!authorizationPlan->imagePath.empty() &&
            !sameWindowsPath(authorizationPlan->imagePath, exePath)) {
            err = "authorization watch plan belongs to a different executable";
            return false;
        }
        if (!CompleteAuthorizationWatchSourceEvidence(
                authorizationPlan->launchSource)) {
            err = "authorization watch plan has no complete retained source-file evidence";
            return false;
        }
    }

    // Invalid authorization evidence must not tear down an unrelated live
    // debugger session. Once every launch input is complete, establish the new
    // session and retain the plan before the worker can receive CREATE_PROCESS.
    if (!detach()) { err = "previous debugger cleanup is incomplete; Retry Detach before replacing the target"; return false; }
    const uint64_t controlEpoch = beginSessionControl();
    if (authorizationPlan) {
        authorizationWatch_.prepare(*authorizationPlan, authorizationOptions);
        std::lock_guard<std::mutex> lk(mtx_);
        pendingAuthorizationStop_ = false;
        pendingAuthorizationStart_ = true;
    }
    // Publish the optional Server Watch request before the worker starts. Its
    // first CREATE_PROCESS/LOAD_DLL events can then arm every available module
    // export before that event is continued into startup code.
    networkObservationWant_.store(prelaunchNetworkObservation);
    const std::wstring commandLine = quotedArgv0(wpath);
    try {
        thread_ = std::thread([this, wpath, commandLine, breakAtEntry, containedJob, controlEpoch, runAsInvoker, runFreely] {
            threadEntry(0, /*launch=*/true, wpath, commandLine, breakAtEntry, std::nullopt,
                        containedJob, controlEpoch, runAsInvoker, runFreely);
        });
    } catch (const std::exception& e) {
        networkObservationWant_.store(false);
        authorizationWatch_.reset();
        { std::lock_guard<std::mutex> lk(mtx_);
          pendingAuthorizationStart_ = pendingAuthorizationStop_ = false; }
        err = std::string("could not start debugger worker: ") + e.what();
        return false;
    }
    const bool started = waitForStartup(err);
    if (!started) {
        networkObservationWant_.store(false);
        if (authorizationPlan) {
            authorizationWatch_.reset();
            std::lock_guard<std::mutex> lk(mtx_);
            pendingAuthorizationStart_ = pendingAuthorizationStop_ = false;
        }
    }
    return started;
}

bool Debugger::launchAndAttachDll(const DllDebugLaunchPlan& plan, std::string& err) {
    std::unique_lock ownerLock(lifecycleOwnerMtx_, std::try_to_lock);
    if (!ownerLock.owns_lock()) { err = "debugger lifecycle is busy"; return false; }
    {
        std::lock_guard lock(lifecycleMtx_);
        if (lifecycle_.busy && std::this_thread::get_id() != lifecycleThread_.get_id()) {
            err = "debugger lifecycle is busy"; return false;
        }
    }
    if (!plan.valid || plan.executable.find('\0') != std::string::npos ||
        plan.commandLine.find('\0') != std::string::npos ||
        plan.executable.size() > 32767 || plan.commandLine.size() > 32767) {
        err = plan.errors.empty() ? "invalid DLL debug launch plan" : plan.errors.front();
        return false;
    }
    const std::wstring applicationPath = widenUtf8(plan.executable);
    const std::wstring commandLine = widenUtf8(plan.commandLine);
    if (applicationPath.empty() || commandLine.empty()) {
        err = "DLL debug plan has no executable or command line";
        return false;
    }

    if (!detach()) { err = "previous debugger cleanup is incomplete; Retry Detach before replacing the target"; return false; }
    const uint64_t controlEpoch = beginSessionControl();
    try {
        thread_ = std::thread([this, applicationPath, commandLine, plan, controlEpoch] {
            threadEntry(0, /*launch=*/true, applicationPath, commandLine,
                        /*breakAtEntry=*/false, plan, /*containedJob=*/false,
                        controlEpoch);
        });
    } catch (const std::exception& e) {
        err = std::string("could not start debugger worker: ") + e.what();
        return false;
    }
    return waitForStartup(err);
}

bool Debugger::detach() {
    std::lock_guard ownerLock(lifecycleOwnerMtx_);
    // Observation is session-scoped. Never carry an old opt-in into a later
    // attach, even when detach is called while no worker is running.
    networkObservationWant_.store(false);
    {
        std::lock_guard<std::mutex> lk(mtx_);
        retireThreadCommandsLocked();
        retireRegisterCommandsLocked();
        retireSoftwareBreakpointCommandsLocked();
    retireHardwareBreakpointCommandsLocked(); retireObserverCommandsLocked();
        // Intent retires queued permission only. The event owner still owes
        // native cleanup for a dispatched step/trap before its terminal result.
        commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, "debugger detached",
            DebugRetirementBoundary::QueuedOnly);
    }
    if (!thread_.joinable()) {
        traceCoverage_.reset();
        authorizationWatch_.reset();
        closeNetCaptureLogFile();
    } else {
        // If the process is running, acquire a real debug event before teardown.
        // threadMain keeps that event outstanding while it restores debugger-owned
        // bytes and DR state, so cleanup never races executing target threads.
        requestTraceSyncBreak();
        uint64_t attempt = 0;
        {
            std::lock_guard lock(mtx_);
            attempt = ++detachAttempt_;
            quit_ = true;
            commandJournal_.complete(pendingCommand_.commandId, DebugCommandOutcome::Retired,
                DebugCommandError::LifecycleBusy, {}, "detach replaced queued execution");
            pendingCommand_ = {Cmd::Detach, 0, controlEpoch_};
        }
        cmdCv_.notify_all();
        {
            std::unique_lock lock(mtx_);
            cmdCv_.wait(lock, [&] { return ownerFinished_ || detachCompletedAttempt_ >= attempt; });
            if (!ownerFinished_) return false;
        }
        thread_.join();
        closeNetCaptureLogFile();
    }
    if (!reconcileExecutionSamples()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, "debugger detached");
    activeExecutionCommand_ = 0;
    ++controlEpoch_;                 // invalidate every command from the old owner
    if (!controlEpoch_) ++controlEpoch_;
    traceSyncBreakRequested_ = false;
    internalWakeExports_ = {};
    internalWakeThreads_ = {};
    retiredWakeVisibility_ = false;
    pendingCommand_ = {};
    state_ = DbgState::Detached;
    actionCaptureBackend_ = pendingActionSync_ = false;
    pendingActionWrite_.reset();
    resetExecutionHistoryLocked();
    bps_.clear();
    disabledBps_.clear();
    failedSoftwareBps_.clear();
    bpAddrs_.clear();
    retireHardwareBreakpointCommandsLocked(); retireObserverCommandsLocked();
    pendingNetworkSync_ = false;
    pendingInstructionRewinds_.clear();
    pausedUserBpAddr_.reset();
    retireRuntimeTempBreakpointLocked();
    traceBps_.clear();
    traceBpAddrs_.clear();
    pendingTraceStart_ = pendingTraceStop_ = false;
    traceCoverage_.reset();
    authorizationBps_.clear();
    authorizationBpAddrs_.clear();
    authorizationReturnBps_.clear();
    authorizationReturnBpAddrs_.clear();
    authorizationPendingReturns_.clear();
    authorizationPendingReturnCount_ = 0;
    authorizationPendingReturnsDropped_ = 0;
    pendingAuthorizationStart_ = pendingAuthorizationStop_ = false;
    authorizationWatch_.reset();
    dllTargetBps_.clear();
    dllTargetBpAddrs_.clear();
    dllHostedLaunch_ = false;
    dllTargetMatched_ = false;
    dllTargetPath_.clear();
    dllTargetBase_ = dllTargetSize_ = dllTargetLoadGeneration_ = 0;
    dllTargetLabel_.clear();
    dllTargetError_.clear();
    networkProbeBps_.clear();
    networkProbeBpAddrs_.clear();
    networkReturnBps_.clear();
    networkReturnBpAddrs_.clear();
    networkPendingReturns_.clear();
    networkHandleLineage_.clear();
    networkEvents_.clear();
    networkCoverage_ = {};
    networkEventSequence_ = 0;
    networkPendingPayloadBytes_ = 0;
    netTapArmed_ = false;
    threadList_.clear();
    threadHandles_.clear();
    frames_.clear();
    suspended_.clear();
    dbgModules_.clear();
    dbgOutput_.clear();
    jvmLoaded_ = false;
    jvmPath_.clear();
    jvmExceptionsPassed_ = 0;
    exceptionSequence_ = 0;
    exceptionCode_ = 0;
    exceptionAddress_ = 0;
    exceptionFirstChance_ = false;
    activeTid_ = 0;
    containedJob_ = false;
    isWow64_.store(false);
    cleanupOnly_ = false;
    return true;
}

bool Debugger::detachForSession(DebugTargetIdentity expected) {
    std::unique_lock ownerLock(lifecycleOwnerMtx_, std::try_to_lock);
    if (!ownerLock.owns_lock()) return false;
    if (!expected.valid()) return false;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (state_ == DbgState::Detached ||
            !DebugTargetIdentityMatches({ pid_, sessionGeneration_ }, expected))
            return false;
    }
    // UI lifecycle calls are serialized. The identity check prevents a retained
    // control (for example Ctrl+K) from detaching a later session.
    return detach();
}

DebugPauseState Debugger::pauseStateLocked() const {
    return {{{pid_, sessionGeneration_}, controlEpoch_, stopGeneration_,
             activeTid_ ? activeTid_ : tid_, regs_.rip},
            state_ == DbgState::Paused, cleanupOnly_, static_cast<bool>(gmlSnapshot_.stop),
            registerContextCurrentLocked(), lifecycleCommandPending_};
}

bool Debugger::registerContextCurrentLocked() const {
    return registersOwner_.valid() && registersOwner_ == DebugPauseIdentity{
        {pid_, sessionGeneration_}, controlEpoch_, stopGeneration_,
        activeTid_ ? activeTid_ : tid_, regs_.rip};
}

void Debugger::publishRegisterContextLocked(uint32_t tid, const Registers& registers, bool forceObservation) {
    uint64_t stop = stopGeneration_;
    if (state_ != DbgState::Paused && ++stop == 0) ++stop;
    const DebugPauseIdentity owner{{pid_, sessionGeneration_}, controlEpoch_, stop, tid, registers.rip};
    Registers prior = regs_, observed = registers;
    prior.rflags &= ~uint64_t{0x10100}; observed.rflags &= ~uint64_t{0x10100};
    if (forceObservation || owner != registersOwner_ || prior != observed || !registerObservationRevision_) {
        if (++registerObservationRevision_ == 0) ++registerObservationRevision_;
    }
    regs_ = registers;
    registersOwner_ = owner;
}

DebugCommandError Debugger::validateCommandPauseLocked(const CommandEnvelope& command,
    std::optional<uint64_t> observedRip) const {
    if (!command.exactPause) return DebugCommandError::None;
    auto current = pauseStateLocked();
    if (observedRip) current.identity.rip = *observedRip;
    return ValidateDebugPause(*command.exactPause, current);
}

DebugCommandError Debugger::revalidateReservedCommandLocked(const CommandEnvelope& command,
    uint32_t observedTid, const Registers& observed) {
    if (!command.exactPause) return DebugCommandError::None;
    auto current = pauseStateLocked();
    // Only the retained-event owner calls this, after reserving Running under
    // mtx_ to close the write/breakpoint enqueue race. The event is still held;
    // public callers must continue to require an actual Paused state.
    current.paused = state_ == DbgState::Running;
    current.identity.rip = observed.rip;
    current.contextAvailable = true; // this owner just read the real held-event thread
    auto error = ValidateDebugPause(*command.exactPause, current);
    if (error == DebugCommandError::None && observedTid != command.exactPause->tid)
        error = DebugCommandError::ThreadChanged;
    const bool sameOwner = DebugTargetIdentityMatches(command.exactPause->target,
        {pid_, sessionGeneration_}) && command.exactPause->controlEpoch == controlEpoch_ &&
        command.epoch == controlEpoch_;
    if (error != DebugCommandError::None && state_ == DbgState::Running && sameOwner) {
        // No command instruction has run. Publish the actual context and a new
        // stop identity before waiting again, rather than leaving public state
        // Running while this same debug event remains held.
        tid_ = activeTid_ = observedTid;
        enterPausedStateLocked();
        publishRegisterContextLocked(observedTid, observed);
    }
    // If target/control ownership changed, the newer lifecycle owns public
    // state. This old event owner's context must not be relabeled as its pause.
    return error;
}

DebugAdmission Debugger::submit(DebugCommand request) {
    std::lock_guard lifecycleLock(lifecycleMtx_);
    if (lifecycle_.busy) return {0, DebugCommandError::LifecycleBusy};
    if(auto* observer=std::get_if<DebugObserverRequest>(&request))return admitObserver(std::move(*observer));
    if(auto* numeric=std::get_if<DebugGmlNumericRequest>(&request))return admitGmlNumeric(*numeric);
    {std::lock_guard lock(mtx_);if(observerCommandsBlockLocked() || gmlNumericCommandsBlockLocked())return {0,DebugCommandError::Busy};}
    if (auto* memory = std::get_if<DebugMemoryWriteRequest>(&request))
        return admitMemory(std::move(*memory));
    if (const auto* thread = std::get_if<DebugThreadRequest>(&request)) return admitThread(*thread);
    if (auto* breakpoint = std::get_if<DebugSoftwareBreakpointRequest>(&request))
        return admitSoftwareBreakpoint(std::move(*breakpoint));
    if (auto* registers = std::get_if<DebugRegisterRequest>(&request)) return admitRegister(std::move(*registers));
    if (const auto* hardware = std::get_if<DebugHardwareBreakpointRequest>(&request)) return admitHardwareBreakpoint(*hardware);
    return std::visit([&](const auto& operation) -> DebugAdmission {
        using T = std::decay_t<decltype(operation)>;
        if constexpr (std::is_same_v<T, DebugRecordingRequest>)
            return admitRecording(request, operation.pause);
        else if constexpr (std::is_same_v<T, DebugRunToRequest>)
            return admitRunTo(request, operation.pause, operation.destination);
        else if constexpr (std::is_same_v<T, DebugExecutionRequest>) {
            return admitExecution(request, operation);
        } else return {0, DebugCommandError::InvalidArgument};
    }, request);
}

DebugCommandObservation Debugger::observe(DebugCommandId id) const {
    std::lock_guard lock(mtx_);
    return commandJournal_.observe(id);
}

DebugMemoryObservation Debugger::memoryObservationForPause(DebugPauseIdentity expected) const {
    std::unique_lock lock(mtx_, std::try_to_lock);
    if (!lock.owns_lock() || ValidateDebugPause(expected, pauseStateLocked()) != DebugCommandError::None) return {};
    return {memoryObservationRevision_, memoryMutationPendingLocked(), true};
}

LiveCodeObservationState Debugger::inspectLiveCodeObservation(const LiveCodeReadOwner& expected) const noexcept {
    if(!expected.valid())return LiveCodeObservationState::Retired;
    try {
        std::unique_lock lock(mtx_,std::try_to_lock);
        if(!lock.owns_lock())return LiveCodeObservationState::Busy;
        if(lifecycleCommandPending_||cleanupOnly_)return LiveCodeObservationState::Retired;
        return LiveCodeReadOwnerMatches(expected,heldStopIdentityLocked(),memoryObservationRevision_,
            memoryMutationPendingLocked(),isWow64_.load(),dbgModules_.size(),[&](size_t i) noexcept {
                const auto& module=dbgModules_[i];
                return LiveCodeModule{RuntimeVA{module.base},module.size,module.loadGeneration};
            }) ? LiveCodeObservationState::Current : LiveCodeObservationState::Retired;
    }catch(...){return LiveCodeObservationState::Retired;}
}
LiveCodeObservationState Debugger::inspectLiveListingObservation(const LiveListingReadOwner& expected) const noexcept {
    if(!expected.valid())return LiveCodeObservationState::Retired;
    try {
        std::unique_lock lock(mtx_,std::try_to_lock);
        if(!lock.owns_lock())return LiveCodeObservationState::Busy;
        if(lifecycleCommandPending_ || cleanupOnly_ || gmlSnapshot_.stop)return LiveCodeObservationState::Retired;
        const auto execution=state_==DbgState::Running?LiveListingExecution::Running:
            state_==DbgState::Paused?LiveListingExecution::Paused:LiveListingExecution::Unavailable;
        const uint32_t selectedTid=activeTid_?activeTid_:tid_;
        DebugThreadIdentity selected;bool known=false;
        for(const auto& thread:threadHandles_)if(thread.first==selectedTid){
            selected={{pid_,sessionGeneration_},selectedTid,thread.incarnation};known=true;break;
        }
        return LiveListingReadOwnerMatches(expected,{{pid_,sessionGeneration_},controlEpoch_},execution,
            stopGeneration_,selectedTid,selected,known,memoryObservationRevision_,memoryMutationPendingLocked(),
            isWow64_.load(),dbgModules_.size(),[&](size_t i) noexcept {
                const auto& module=dbgModules_[i];
                return LiveCodeModule{RuntimeVA{module.base},module.size,module.loadGeneration};
            })?LiveCodeObservationState::Current:LiveCodeObservationState::Retired;
    }catch(...){return LiveCodeObservationState::Retired;}
}

bool Debugger::liveCodeObservationCurrent(const LiveCodeReadOwner& expected) const noexcept {
    return inspectLiveCodeObservation(expected)==LiveCodeObservationState::Current;
}

bool Debugger::executionDispatchBusyLocked() const {
    const auto active = commandJournal_.observe(activeExecutionCommand_);
    return mutationCommandsBlockLocked() || threadCommandsBlockLocked() || pendingCommand_.command != Cmd::None ||
        (active.phase != DebugCommandPhase::Expired && !active.terminal());
}

void Debugger::rejectExecutionCommand(const CommandEnvelope& command,
    DebugCommandError error, std::string detail) {
    std::lock_guard lock(mtx_);
    commandJournal_.complete(command.commandId, DebugCommandOutcome::Failed, error, {}, detail);
    if (activeExecutionCommand_ == command.commandId) activeExecutionCommand_ = 0;
    if (command.command == Cmd::RecordExecution) finishExecutionHistoryLocked(detail);
    if (command.checkedRunToToken == checkedRunTo_.requestToken && command.checkedRunToToken)
        transitionCheckedRunToLocked(CheckedRunToState::Failed, detail);
    lastEvent_ = std::move(detail);
}

DebugCommandCancelResult Debugger::cancel(DebugCommandId id) {
    std::lock_guard lifecycleLock(lifecycleMtx_);
    std::lock_guard lock(mtx_);
    const auto result = commandJournal_.observe(id);
    if (result.phase == DebugCommandPhase::Expired) return DebugCommandCancelResult::Unknown;
    if (result.terminal()) return DebugCommandCancelResult::AlreadyTerminal;
    if(std::holds_alternative<DebugObserverDescription>(result.request))return cancelObserverCommandLocked(id,false);
    if(std::holds_alternative<DebugGmlNumericRequest>(result.request))return cancelGmlNumericLocked(id,false);
    if (std::holds_alternative<DebugMemoryWriteDescription>(result.request))
        return cancelMemoryCommandLocked(id, false);
    if (std::holds_alternative<DebugThreadRequest>(result.request))
        return cancelThreadCommandLocked(id, false);
    if (std::holds_alternative<DebugSoftwareBreakpointDescription>(result.request))
        return cancelSoftwareBreakpointCommandLocked(id, false);
    if (std::holds_alternative<DebugHardwareBreakpointRequest>(result.request))
        return cancelHardwareBreakpointLocked(id, false);
    if (std::holds_alternative<DebugRegisterDescription>(result.request))
        return cancelRegisterCommandLocked(id, false);
    // Native dispatch is the cancellation boundary. An active trap/step needs
    // an owner-serviced Pause/Detach, never a metadata-only cancellation.
    if (result.phase != DebugCommandPhase::Queued || pendingCommand_.commandId != id)
        return DebugCommandCancelResult::TooLate;
    commandJournal_.complete(id, DebugCommandOutcome::Cancelled);
    if (pendingCommand_.command == Cmd::RecordExecution)
        finishExecutionHistoryLocked("Recording cancelled before dispatch");
    if (pendingCommand_.checkedRunToToken) cancelCheckedRunToLocked("RunTo cancelled before dispatch");
    pendingCommand_ = {};
    return DebugCommandCancelResult::Cancelled;
}

void Debugger::setLifecycleCommandPending(bool pending) {
    std::lock_guard lock(mtx_);
    lifecycleCommandPending_ = pending;
    if (pending) {
        retireMemoryCommandsLocked(); retireThreadCommandsLocked();
        retireRegisterCommandsLocked(); retireSoftwareBreakpointCommandsLocked(); retireHardwareBreakpointCommandsLocked(); retireObserverCommandsLocked();
    }
    if (!pending || !pendingCommand_.commandId) return;
    commandJournal_.complete(pendingCommand_.commandId, DebugCommandOutcome::Retired,
        DebugCommandError::LifecycleBusy, {}, "lifecycle work retired queued execution");
    if (pendingCommand_.command == Cmd::RecordExecution)
        finishExecutionHistoryLocked("Recording retired before lifecycle work");
    if (pendingCommand_.checkedRunToToken) cancelCheckedRunToLocked("lifecycle work retired queued RunTo");
    pendingCommand_ = {};
}

void Debugger::executionResumedLocked() {
    if (activeExecutionCommand_) {
        const auto result = commandJournal_.observe(activeExecutionCommand_);
        if (result.terminal() || result.phase == DebugCommandPhase::Expired) activeExecutionCommand_ = 0;
        else {
            commandJournal_.resumed(result.id);
            const auto* execution = std::get_if<DebugExecutionRequest>(&result.request);
            if (execution && execution->operation == DebugExecutionCommand::Continue) {
                commandJournal_.complete(result.id, DebugCommandOutcome::Succeeded);
                activeExecutionCommand_ = 0;
            } else if (std::holds_alternative<DebugRunToRequest>(result.request)) {
                activeExecutionCommand_ = 0; // retained by the physical checked one-shot
            }
        }
    }
    if (checkedRunTo_.state == CheckedRunToState::Armed) {
        const auto result = commandJournal_.observe(checkedRunTo_.requestToken);
        if (result.phase == DebugCommandPhase::PausedBeforeGoal)
            commandJournal_.resumed(result.id);
    }
}

void Debugger::completeExecutionPauseLocked(bool completedStep) {
    const auto stop = state_ == DbgState::Paused && registerContextCurrentLocked()
        ? registersOwner_ : DebugPauseIdentity{};
    if (checkedRunTo_.state == CheckedRunToState::Armed) {
        const auto result = commandJournal_.observe(checkedRunTo_.requestToken);
        if (result.phase == DebugCommandPhase::AwaitingStop)
            commandJournal_.phase(result.id, DebugCommandPhase::PausedBeforeGoal, stop);
    }
    if (!activeExecutionCommand_) return;
    const auto result = commandJournal_.observe(activeExecutionCommand_);
    if (result.terminal() || result.phase == DebugCommandPhase::Expired) {
        activeExecutionCommand_ = 0; return;
    }
    if (result.phase != DebugCommandPhase::AwaitingStop) return;
    const auto expected = DebugCommandPause(result.request);
    if (!stop.valid()) {
        commandJournal_.complete(result.id, DebugCommandOutcome::Failed,
            DebugCommandError::ContextUnavailable, {}, "execution stopped without a readable native context");
    } else if (std::holds_alternative<DebugRecordingRequest>(result.request)) {
        if (executionHistory_.recording) return;
        commandJournal_.complete(result.id, recordingEndOutcome_, DebugCommandError::None,
            stop, executionHistory_.status);
    } else {
        commandJournal_.complete(result.id,
            completedStep && stop.tid == expected.tid ? DebugCommandOutcome::Succeeded : DebugCommandOutcome::Interrupted,
            DebugCommandError::None, stop, lastEvent_);
    }
    activeExecutionCommand_ = 0;
}

void Debugger::finishExecutionFailuresLocked(bool localRecoveryRequired) {
    const bool recovery = localRecoveryRequired || nativeMutationsPending() || hardwareReconciliationRequired_ ||
        !pendingInstructionRewinds_.empty() || !pendingControlFlagRepairs_.empty() || executionSamples_;
    commandJournal_.finishFailures({pid_, sessionGeneration_}, controlEpoch_, recovery,
        state_ == DbgState::Paused && registerContextCurrentLocked() ? registersOwner_ : DebugPauseIdentity{});
    if (commandJournal_.observe(activeExecutionCommand_).terminal()) activeExecutionCommand_ = 0;
}

DebugAdmission Debugger::admitExecution(const DebugCommand& request, const DebugExecutionRequest& execution) {
    const auto command = execution.operation;
    const auto expected = execution.pause;
    DebugAdmission admission;
    Cmd native = Cmd::None;
    switch (command) {
    case DebugExecutionCommand::Continue: native = Cmd::Continue; break;
    case DebugExecutionCommand::StepInto: native = Cmd::StepInto; break;
    case DebugExecutionCommand::StepOver: native = Cmd::StepOver; break;
    case DebugExecutionCommand::StepOut: native = Cmd::StepOut; break;
    }
    if (native == Cmd::None)
        return {0, DebugCommandError::InvalidPause};
    {
        std::lock_guard lock(mtx_);
        const auto error = ValidateDebugPause(expected, pauseStateLocked());
        if (error != DebugCommandError::None) return {0, error};
        if (executionDispatchBusyLocked())
            return {0, DebugCommandError::Busy};
        admission = commandJournal_.admit(request);
        if (!admission) return admission;
        pendingCommand_ = {native, 0, controlEpoch_, expected.tid};
        pendingCommand_.commandId = admission.id;
        pendingCommand_.exactPause = expected;
    }
    cmdCv_.notify_all();
    return admission;
}

void Debugger::enterPausedStateLocked() {
    if (state_ != DbgState::Paused) {
        ++stopGeneration_;
        if (!stopGeneration_) ++stopGeneration_;
    }
    state_ = DbgState::Paused;
}

void Debugger::resetExecutionHistoryLocked() {
    returnHistory_.clear();
    const uint64_t generation = executionHistory_.generation + 1;
    const uint64_t revision = executionHistory_.revision + 1;
    executionHistory_ = {};
    executionHistory_.generation = generation ? generation : 1;
    executionHistory_.revision = revision ? revision : 1;
}

void Debugger::finishExecutionHistoryLocked(std::string status) {
    if (!executionHistory_.recording) return;
    executionHistory_.recording = false;
    executionHistory_.status = std::move(status);
    ++executionHistory_.revision;
}

bool Debugger::executionHistorySnapshotIfChanged(ExecutionHistorySnapshot& retained) const {
    std::lock_guard lock(mtx_);
    if (retained.generation == executionHistory_.generation &&
        retained.revision == executionHistory_.revision) return false;
    retained = executionHistory_;
    return true;
}

DebugAdmission Debugger::admitRecording(const DebugCommand& request, DebugPauseIdentity expected) {
    DebugAdmission admission;
    const uint32_t expectedTid = expected.tid;
    {
        std::lock_guard lock(mtx_);
        const auto error = ValidateDebugPause(expected, pauseStateLocked());
        if (error != DebugCommandError::None) return {0, error};
        if (suspended_.count(expectedTid) ||
            executionDispatchBusyLocked() || executionHistory_.recording || actionCaptureBackend_)
            return {0, DebugCommandError::Busy};
        const auto owner = std::find_if(threadHandles_.begin(), threadHandles_.end(),
            [expectedTid](const auto& thread) { return thread.first == expectedTid; });
        Registers current;
        if (owner == threadHandles_.end()) return {0, DebugCommandError::ThreadUnavailable};
        if (!ctxReadFull(owner->second, current)) {
            registersOwner_ = {};
            return {0, DebugCommandError::ReadFailed};
        }
        publishRegisterContextLocked(expectedTid, current);
        if (current.rip != expected.rip) return {0, DebugCommandError::InstructionChanged};
        // Allocate the bounded inventory before publishing the command. A failed
        // allocation cannot begin an unrecorded run or discard the prior path.
        ExecutionHistorySnapshot fresh;
        try { fresh.entries.reserve(kExecutionHistoryMaxEntries); }
        catch (const std::bad_alloc&) { return {0, DebugCommandError::AllocationFailed}; }
        fresh.target = expected.target; fresh.tid = expectedTid; fresh.is32 = isWow64_.load();
        fresh.generation = executionHistory_.generation + 1;
        if (!fresh.generation) ++fresh.generation;
        fresh.revision = executionHistory_.revision + 1;
        fresh.recording = true;
        fresh.status = "Recording queued; selected thread, user-mode observations only";
        admission = commandJournal_.admit(request);
        if (!admission) return admission;
        executionHistory_ = std::move(fresh);
        recordingEndOutcome_ = DebugCommandOutcome::Interrupted;
        pendingCommand_ = {Cmd::RecordExecution, current.rip, controlEpoch_, expectedTid};
        pendingCommand_.exactPause = expected;
        pendingCommand_.commandId = admission.id;
    }
    cmdCv_.notify_all();
    return admission;
}

DebugAdmission Debugger::admitRunTo(const DebugCommand& request, DebugPauseIdentity expected, RuntimeVA destination) {
    const uint64_t runtimeContinuation = destination.value();
    const uint32_t expectedTid = expected.tid;
    const bool exclusive = std::get<DebugRunToRequest>(request).sharing == DebugRunToSharing::RequireExclusive;
    auto fail = [&](const char* message, DebugCommandError code = DebugCommandError::InvalidArgument) {
        (void)message;
        return DebugAdmission{0, code};
    };

    // Lock order intentionally matches the register-buffer transaction:
    // debugger state first, then the independently lifetime-guarded process
    // handle.  The user-visible pause keeps the queried page and byte stable.
    std::unique_lock<std::mutex> stateLock(mtx_);
    const auto refusal = ValidateDebugPause(expected, pauseStateLocked());
    if (refusal != DebugCommandError::None) return fail(DebugCommandErrorText(refusal), refusal);
    if (executionDispatchBusyLocked())
        return fail("another debugger execution command owns dispatch", DebugCommandError::Busy);
    if (std::none_of(threadHandles_.begin(), threadHandles_.end(),
                     [expectedTid](const auto& entry) {
                         return entry.first == expectedTid && entry.second;
                     }))
        return fail("the active debugger thread handle is unavailable", DebugCommandError::ThreadUnavailable);
    if (isWow64_.load() && runtimeContinuation > UINT32_MAX)
        return fail("the runtime continuation does not fit the 32-bit target", DebugCommandError::ValueOutOfRange);
    if (runtimeTempBpAddr_)
        return fail("another one-shot debugger breakpoint is already active", DebugCommandError::Busy);
    if (pausedUserBpAddr_ && *pausedUserBpAddr_ == runtimeContinuation)
        return fail("the continuation is the breakpoint currently being stepped off", DebugCommandError::BreakpointConflict);

    const bool sharesAntiTrap = antiTraps_.count(runtimeContinuation) != 0;
    const bool sharesSupportedOwner = !exclusive &&
        (traceBps_.count(runtimeContinuation) || dllTargetBps_.count(runtimeContinuation));
    if (bps_.count(runtimeContinuation) ||
        (exclusive && traceBps_.count(runtimeContinuation)) ||
        (exclusive && dllTargetBps_.count(runtimeContinuation)) ||
        networkProbeBps_.count(runtimeContinuation) ||
        networkReturnBps_.count(runtimeContinuation) ||
        authorizationBps_.count(runtimeContinuation) ||
        authorizationReturnBps_.count(runtimeContinuation))
        return fail("the continuation is already owned by another debugger breakpoint", DebugCommandError::BreakpointConflict);

    std::lock_guard<std::mutex> processLock(hProcMtx_);
    HANDLE process = static_cast<HANDLE>(hProcessShared_.load());
    if (!process || !DebugTargetIdentityMatches(hProcessIdentity_, expected.target))
        return fail("the debugger process handle no longer belongs to this session", DebugCommandError::SessionChanged);

    MEMORY_BASIC_INFORMATION mbi{};
    if (VirtualQueryEx(process,
                       reinterpret_cast<LPCVOID>(runtimeContinuation),
                       &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
        return fail("the runtime continuation is not committed executable memory", DebugCommandError::DestinationUnavailable);
    const DWORD protection = mbi.Protect & 0xFFu;
    if (protection != PAGE_EXECUTE && protection != PAGE_EXECUTE_READ &&
        protection != PAGE_EXECUTE_READWRITE &&
        protection != PAGE_EXECUTE_WRITECOPY)
        return fail("the runtime continuation is not executable", DebugCommandError::DestinationUnavailable);

    uint8_t byte = 0;
    if (!readByteRPM(process, runtimeContinuation, byte))
        return fail("the runtime continuation byte is unreadable", DebugCommandError::ReadFailed);
    if (byte == 0xCC && !sharesAntiTrap && !sharesSupportedOwner)
        return fail("the runtime continuation already contains an unowned INT3", DebugCommandError::BreakpointConflict);
    if (byte != 0xCC && sharesAntiTrap)
        return fail("the shared Hide Debugger trap is no longer armed", DebugCommandError::BreakpointConflict);

    const auto admission = commandJournal_.admit(request);
    if (!admission) return admission;
    const auto requestToken = admission.id;
    pendingCommand_ = {
        Cmd::RunTo, runtimeContinuation, controlEpoch_, expectedTid,
        requestToken
    };
    pendingCommand_.exactPause = expected;
    pendingCommand_.commandId = admission.id;
    checkedRunTo_ = {};
    checkedRunTo_.requestToken = requestToken;
    checkedRunTo_.target = expected.target;
    checkedRunTo_.tid = expectedTid;
    checkedRunTo_.address = runtimeContinuation;
    transitionCheckedRunToLocked(CheckedRunToState::Pending, {});
    stateLock.unlock();
    cmdCv_.notify_all();
    return admission;
}

DebugExecutionSamples Debugger::sampleExecutionContexts(DebugTargetIdentity expected, size_t maxThreads) {
    NativeExecutionSampleApi native;
    native.duplicate = [](void* handle) -> void* {
        HANDLE copy = nullptr;
        return DuplicateHandle(GetCurrentProcess(), static_cast<HANDLE>(handle),
            GetCurrentProcess(), &copy, 0, FALSE, DUPLICATE_SAME_ACCESS) ? copy : nullptr;
    };
    native.close = [](void* handle) { CloseHandle(static_cast<HANDLE>(handle)); };
    native.suspend = [](void* handle) -> uint32_t { return SuspendThread(static_cast<HANDLE>(handle)); };
    native.resume = [](void* handle) -> uint32_t { return ResumeThread(static_cast<HANDLE>(handle)); };
    native.threadExited = &exactThreadHasExited;
    native.processExited = [](void* handle) { return WaitForSingleObject(static_cast<HANDLE>(handle),0) == WAIT_OBJECT_0; };
    native.read = &Debugger::ctxReadFullForBitness;
    return sampleExecutionContextsImpl(expected,maxThreads,native);
}

DebugExecutionSamples Debugger::sampleExecutionContextsImpl(DebugTargetIdentity expected,
    size_t maxThreads, const NativeExecutionSampleApi& native) {
    DebugExecutionSamples result; result.target = expected;
    if (!expected.valid() || !maxThreads) { result.error = DebugCommandError::InvalidArgument; return result; }
    maxThreads = (std::min)(maxThreads,kDebugExecutionSampleLimit);
    auto admissionError = [&]() {
        if (!DebugTargetIdentityMatches(expected,{pid_,sessionGeneration_})) return DebugCommandError::SessionChanged;
        if (lifecycleCommandPending_ || quit_ || (state_ != DbgState::Running && state_ != DbgState::Paused))
            return DebugCommandError::LifecycleBusy;
        if (cleanupOnly_ || nativeWriteRecoveryPending_) return DebugCommandError::CleanupOnly;
        if (gmlSnapshot_.stop) return DebugCommandError::ManagedPause;
        return DebugCommandError::None;
    };
    std::unique_ptr<ExecutionSampleWork> prepared;
    {
        std::lock_guard lock(mtx_);
        result.error = admissionError();
        if (result.error != DebugCommandError::None) return result;
        if (mutationCommandsBlockLocked() || threadCommandsBlockLocked() ||
            (state_==DbgState::Paused && executionDispatchBusyLocked())) {
            result.error=DebugCommandError::Busy;return result;
        } // A Running Continue/step receipt does not forbid a bounded observation.
        result.controlEpoch=controlEpoch_; result.stopGeneration=stopGeneration_;
        result.is32=isWow64_.load(); result.sampledWhileRunning=state_==DbgState::Running;
        { std::lock_guard processLock(hProcMtx_);
          if (!hProcessShared_.load() || !DebugTargetIdentityMatches(expected,hProcessIdentity_)) {
              result.error=DebugCommandError::SessionChanged;return result;
          } }
        if (state_==DbgState::Paused) {
            if (!registerContextCurrentLocked()) { result.error=DebugCommandError::ContextUnavailable; return result; }
            const auto owner=std::find_if(threadHandles_.begin(),threadHandles_.end(),
                [&](const auto& thread){return thread.first==activeTid_;});
            if (owner==threadHandles_.end() || !owner->second || !owner->incarnation) { result.error=DebugCommandError::ThreadUnavailable; return result; }
            result.rows[0].thread={expected,owner->first,owner->incarnation};
            result.rows[0].registers=regs_; result.rows[0].valid=true;
            result.count=1; result.current=true; return result;
        }
        try { prepared=std::make_unique<ExecutionSampleWork>(); }
        catch (...) { result.error=DebugCommandError::AllocationFailed; return result; }
        prepared->native=native;prepared->target=expected;
        std::lock_guard processLock(hProcMtx_);
        const auto process=hProcessShared_.load();
        if (!process || !DebugTargetIdentityMatches(expected,hProcessIdentity_)) {
            result.error=DebugCommandError::SessionChanged;return result;
        }
        prepared->process=native.duplicate(process);
        if (!prepared->process) { result.error=DebugCommandError::ThreadUnavailable;return result; }
        const uint32_t wanted=activeTid_?activeTid_:tid_;
        const auto capture=[&](const ThreadHandleRecord& thread) {
            if (result.count==maxThreads) { result.limited=true;return; }
            auto& row=result.rows[result.count];auto& lease=prepared->leases[result.count++];
            row.thread=lease.thread={expected,thread.first,thread.incarnation};
            if (!row.thread.valid()) { row.error=DebugCommandError::ThreadUnavailable; return; }
            lease.handle=thread.second?native.duplicate(thread.second):nullptr;
            if (!lease.handle) row.error=DebugCommandError::ThreadUnavailable;
        };
        const auto active=std::find_if(threadHandles_.begin(),threadHandles_.end(),
            [&](const auto& thread){return thread.first==wanted;});
        if(active!=threadHandles_.end())capture(*active);
        for(const auto& thread:threadHandles_)if(thread.first!=wanted)capture(thread);
        prepared->count=result.count;
        if (!result.count) { result.error=DebugCommandError::ThreadUnavailable; return result; }
        executionSamples_=std::move(prepared); // fixed repair ownership before the first suspend
    }
    // This work cannot be released by the event owner until inFlight is cleared.
    // No allocation follows suspension; every native adapter is nonthrowing.
    auto& work=*executionSamples_;
    for(size_t index=0;index<work.count;++index) {
        auto& row=result.rows[index];auto& lease=work.leases[index];
        if(!lease.handle)continue;
        {
            std::lock_guard lock(mtx_);
            auto error=admissionError();
            if(error==DebugCommandError::None && (controlEpoch_!=result.controlEpoch ||
                stopGeneration_!=result.stopGeneration || state_!=DbgState::Running)) error=DebugCommandError::StopChanged;
            const auto owner=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread){
                return thread.first==lease.thread.tid&&thread.incarnation==lease.thread.incarnation;});
            if(error==DebugCommandError::None&&owner==threadHandles_.end())error=DebugCommandError::ThreadChanged;
            if(error!=DebugCommandError::None){row.error=error;result.error=error;break;}
        }
        if(native.threadExited(lease.handle,lease.thread.tid)) { row.error=DebugCommandError::ThreadUnavailable;continue; }
        if(native.suspend(lease.handle)==UINT32_MAX) { row.error=DebugCommandError::SuspendFailed;continue; }
        lease.owed=true;
        row.valid=native.read(lease.handle,result.is32,row.registers);
        if(!row.valid)row.error=DebugCommandError::ReadFailed;
        if(native.resume(lease.handle)!=UINT32_MAX || native.threadExited(lease.handle,lease.thread.tid)) {
            lease.owed=false;
        } else {
            row.suspensionRetained=true;row.valid=false;row.error=DebugCommandError::ResumeFailed;
            result.error=DebugCommandError::ResumeFailed;
            break; // retain this exact +1; never suspend more threads behind repair
        }
    }
    bool needsRepair=false;
    {
        std::lock_guard lock(mtx_);
        work.inFlight=false;
        needsRepair=std::any_of(work.leases.begin(),work.leases.end(),[](const auto& lease){return lease.owed;});
        auto currentError=admissionError();
        if(currentError==DebugCommandError::None&&controlEpoch_!=result.controlEpoch)currentError=DebugCommandError::ControlEpochChanged;
        if(currentError==DebugCommandError::None&&(stopGeneration_!=result.stopGeneration||state_!=DbgState::Running))currentError=DebugCommandError::StopChanged;
        if(currentError==DebugCommandError::None&&isWow64_.load()!=result.is32)currentError=DebugCommandError::SessionChanged;
        if(currentError==DebugCommandError::None&&native.processExited(work.process))currentError=DebugCommandError::SessionChanged;
        result.current=currentError==DebugCommandError::None&&!needsRepair;
        if(currentError!=DebugCommandError::None)result.error=currentError;
        for(size_t index=0;index<result.count;++index) {
            auto& row=result.rows[index];
            const bool present=std::any_of(threadHandles_.begin(),threadHandles_.end(),[&](const auto& thread){
                return thread.first==row.thread.tid&&thread.incarnation==row.thread.incarnation;});
            const bool exited=work.leases[index].handle&&native.threadExited(work.leases[index].handle,row.thread.tid);
            if(!result.current||!present||exited) {
                row.valid=false;
                if(row.error==DebugCommandError::None)row.error=exited?DebugCommandError::ThreadUnavailable:
                    present?result.error:DebugCommandError::ThreadChanged;
            }
        }
        if(!needsRepair)executionSamples_.reset();
    }
    cmdCv_.notify_all();
    if(needsRepair)try { requestTraceSyncBreak(expected); } catch (...) {} // optional wake/diagnostics cannot discard repair
    return result;
}

bool Debugger::reconcileExecutionSamples() {
    std::unique_lock lock(mtx_);
    // The bounded sampling owner needs only this same lock to publish its end.
    // Release it while draining; never close a handle used by an in-flight read.
    cmdCv_.wait(lock,[&]{return !executionSamples_||!executionSamples_->inFlight;});
    if(!executionSamples_)return true;
    auto& work=*executionSamples_;
    const bool processExited=work.native.processExited(work.process);
    bool complete=true;
    for(auto& lease:work.leases) {
        if(!lease.owed)continue;
        if(processExited||work.native.threadExited(lease.handle,lease.thread.tid)||
            work.native.resume(lease.handle)!=UINT32_MAX)lease.owed=false;
        else complete=false;
    }
    if(complete)executionSamples_.reset();
    return complete;
}

bool Debugger::requestTraceSyncBreak(DebugTargetIdentity expected, bool userPause) {
    uint64_t request = 0;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (expected.valid() && !DebugTargetIdentityMatches(
                { pid_, sessionGeneration_ }, expected))
            return false;
        if (cleanupOnly_ || (userPause && lifecycleCommandPending_)) return false;
        if (state_ == DbgState::Paused) {
            // Service under this held event; completion never resumes it.
            cmdCv_.notify_all();
            return !userPause;
        }
        if (state_ != DbgState::Running) return false;
        if (traceSyncBreakRequested_) {
            if (userPause) breakRequested_=true;
            return true;
        }
        if (internalWakeRequest_ == UINT64_MAX) return false;
        expected = {pid_,sessionGeneration_};
        request = ++internalWakeRequest_;
        if (userPause) breakRequested_=true;
        traceSyncBreakRequested_ = true; // before native injection can publish CREATE_THREAD
    }
    bool injected = false;
    {
        std::lock_guard<std::mutex> lk(hProcMtx_);
        void* h = hProcessShared_.load();
        if (h && DebugTargetIdentityMatches(hProcessIdentity_, expected)) {
            // On native x64 with verified ntdll!DbgBreakPoint (`CC C3`), CREATE_THREAD
            // redirects the injected DbgUiRemoteBreakin thread directly to DbgBreakPoint
            // so PEB->BeingDebugged stays 0 continuously with zero exposure window.
            // Fall back to temporary BeingDebugged=1 only for WOW64 or custom stubs.
            const bool needTemporaryExposure =
                concealedBeingDebuggedCount_ > 0 &&
                !x64DirectBreakPointWakeReady_.load(std::memory_order_acquire);
            if (needTemporaryExposure) {
                const uint8_t one = 1;
                for (size_t i = 0; i < concealedBeingDebuggedCount_; ++i)
                    (void)writeByteRPM((HANDLE)h, concealedBeingDebuggedAddrs_[i], one);
                wakeExposedBeingDebugged_.store(true, std::memory_order_release);
            }
            injected = DebugBreakProcess((HANDLE)h) != FALSE;
            if (!injected && wakeExposedBeingDebugged_.exchange(false, std::memory_order_acq_rel)) {
                const uint8_t zero = 0;
                for (size_t i = 0; i < concealedBeingDebuggedCount_; ++i)
                    (void)writeByteRPM((HANDLE)h, concealedBeingDebuggedAddrs_[i], zero);
            }
        }
    }
    if (!injected) {
        std::lock_guard lock(mtx_);
        if (internalWakeRequest_ == request && DebugTargetIdentityMatches({pid_,sessionGeneration_},expected)) {
            traceSyncBreakRequested_ = false;
            breakRequested_ = false; // no injected helper owns this coalesced pause intent
            lastEvent_ = "Debugger wake was not injected; queued work awaits a held event or cancellation";
        }
    }
    return injected;
}

void Debugger::rememberInternalWakeModule(const DbgModule& module, bool trustedPath) {
    if (!trustedPath || !module.fileIdentity.valid || !module.loadGeneration || !module.size ||
        (!isTrustedSystemNtdllPath(module.path,false) && !isTrustedSystemNtdllPath(module.path,true))) return;
    try {
        const uint64_t start = resolveMappedExport(module.base,module.size,"DbgUiRemoteBreakin");
        const uint64_t breakpoint = resolveMappedExport(module.base,module.size,"DbgBreakPoint");
        if (!start || !breakpoint) return;
        const debugger_detail::DebugWakeModule identity{RuntimeVA{module.base},module.size,module.loadGeneration};
        InternalWakeExports exports{{identity,RuntimeVA{start}},{identity,RuntimeVA{breakpoint}}};
        if (!exports.start.valid() || !exports.breakpoint.valid()) return;
        if (!isWow64_.load() && hProcess_) {
            uint8_t bpBytes[2]{};
            if (readRemoteExact((HANDLE)hProcess_, breakpoint, bpBytes, sizeof(bpBytes)) &&
                bpBytes[0] == 0xCCu && bpBytes[1] == 0xC3u) {
                x64DirectBreakPointWakeReady_.store(true, std::memory_order_release);
            }
        }
        std::lock_guard lock(mtx_);
        for (auto& slot : internalWakeExports_) {
            if (slot.start.valid() && slot.start.module.base != identity.base) continue;
            slot=exports; return;
        }
    } catch (...) { /* Missing export evidence never permits automatic continuation. */ }
}

void Debugger::captureInternalWakeThread(uint32_t tid, RuntimeVA start) {
    std::lock_guard lock(mtx_);
    if (!traceSyncBreakRequested_ || !internalWakeRequest_) return;
    const auto thread=std::find_if(threadHandles_.begin(),threadHandles_.end(),
        [tid](const auto& value) { return value.first==tid; });
    if (thread==threadHandles_.end()) return;
    for (const auto& exports : internalWakeExports_) {
        if (!exports.start.valid() || exports.start.address!=start) continue;
        for (auto& witness : internalWakeThreads_) {
            if (witness.valid()) continue;
            witness={}; witness.session={{pid_,sessionGeneration_},controlEpoch_};
            witness.request=internalWakeRequest_;
            witness.thread={{pid_,sessionGeneration_},tid,thread->incarnation};
            witness.start=exports.start;
            for (size_t i=0;i<internalWakeExports_.size();++i)
                witness.breakpoints[i]=internalWakeExports_[i].breakpoint;
            return;
        }
    }
}

bool Debugger::consumeInternalWake(uint32_t tid, RuntimeVA address, bool firstChance) {
    if (!firstChance) return false;
    std::lock_guard lock(mtx_);
    const auto thread=std::find_if(threadHandles_.begin(),threadHandles_.end(),
        [tid](const auto& value) { return value.first==tid; });
    if (thread==threadHandles_.end()) return false;
    const DebugThreadIdentity identity{{pid_,sessionGeneration_},tid,thread->incarnation};
    const auto currentModule=[&](const debugger_detail::DebugWakeExport& site) {
        return site.valid() && std::any_of(dbgModules_.begin(),dbgModules_.end(),[&](const auto& module) {
            return module.base==site.module.base.value() && module.size==site.module.size &&
                module.loadGeneration==site.module.generation;
        });
    };
    for (auto& witness : internalWakeThreads_) {
        if (!witness.valid() || !(witness.thread==identity)) continue;
        for (const auto& start : internalWakeExports_) {
            if (!(start.start==witness.start) || !currentModule(start.start)) continue;
            for (const auto& site : internalWakeExports_) {
                if (site.breakpoint.address!=address || !currentModule(site.breakpoint)) continue;
                uint8_t byte=0;
                const bool complete=readByteRPM((HANDLE)hProcess_,address.value(),byte) && byte==0xCC;
                if (!debugger_detail::ProvesDebugWake(witness,{{pid_,sessionGeneration_},controlEpoch_},
                    internalWakeRequest_,identity,address,start.start,site.breakpoint,complete)) continue;
                witness={}; traceSyncBreakRequested_=false; return true;
            }
        }
    }
    return false;
}

bool Debugger::retireInternalWakeThreadLocked(DebugThreadIdentity thread) {
    bool retired=false;
    for (auto& witness : internalWakeThreads_) {
        if (!(witness.thread==thread)) continue;
        retired|=witness.request==internalWakeRequest_;
        witness={};
    }
    if (retired && traceSyncBreakRequested_ && std::none_of(internalWakeThreads_.begin(),internalWakeThreads_.end(),
        [&](const auto& witness) { return witness.valid() && witness.request==internalWakeRequest_; })) {
        traceSyncBreakRequested_=false;
        breakRequested_=false;
        retiredWakeVisibility_=true;
        lastEvent_="Debugger wake helper exited before a verified wake breakpoint; target remains paused";
        return true;
    }
    return false;
}

bool Debugger::retireInternalWakeModuleLocked(uint64_t base) {
    bool affected=false;
    for (auto& exports : internalWakeExports_)
        if (exports.start.valid() && exports.start.module.base.value()==base) { exports={}; affected=true; }
    for (auto& witness : internalWakeThreads_) {
        if (witness.start.module.base.value()==base) witness={};
        else for (auto& site : witness.breakpoints) if (site.module.base.value()==base) site={};
    }
    const bool unprovable=affected && traceSyncBreakRequested_ &&
        std::none_of(internalWakeThreads_.begin(),internalWakeThreads_.end(),
            [&](const auto& witness) { return witness.valid() && witness.request==internalWakeRequest_; });
    if (unprovable) {
        traceSyncBreakRequested_=false;
        breakRequested_=false; // the current unload event will remain held instead
        retiredWakeVisibility_=true;
        lastEvent_="Debugger wake module retired; target remains paused and queued work is revalidated";
    }
    return unprovable;
}


void* Debugger::duplicateProcessHandleForSession(DebugTargetIdentity expected) {
    std::lock_guard<std::mutex> lk(hProcMtx_);
    HANDLE source = static_cast<HANDLE>(hProcessShared_.load());
    if (!source || !DebugTargetIdentityMatches(hProcessIdentity_, expected)) return nullptr;
    HANDLE duplicate = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(),
                         &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
        return nullptr;
    return duplicate;
}

bool Debugger::memorySessionMatches(DebugTargetIdentity expected) {
    if (!expected.valid()) return false;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    return hProcessShared_.load() != nullptr &&
           DebugTargetIdentityMatches(hProcessIdentity_, expected);
}

bool Debugger::memoryObservationMatches(const DbgSnapshot& expected) {
    const DebugTargetIdentity target{expected.pid, expected.sessionGeneration};
    if (!expected.observationRevision || !memorySessionMatches(target)) return false;
    std::lock_guard<std::mutex> lock(mtx_);
    return !cleanupOnly_ && (state_ == DbgState::Paused || state_ == DbgState::Running) &&
           state_ == expected.state &&
           DebugTargetIdentityMatches({pid_, sessionGeneration_}, target) &&
           observationRevision_ == expected.observationRevision &&
           activeTid_ == expected.activeTid && tid_ == expected.tid &&
           isWow64_.load() == expected.is32;
}

uint64_t Debugger::processCreationTimeForSession(DebugTargetIdentity expected) {
    if (!expected.valid()) return 0;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    HANDLE process = static_cast<HANDLE>(hProcessShared_.load());
    if (!process || !DebugTargetIdentityMatches(hProcessIdentity_, expected)) return 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
    return (uint64_t{ created.dwHighDateTime } << 32) | created.dwLowDateTime;
}

void Debugger::clearTraceCoverage() { traceCoverage_.clearHits(); }

bool Debugger::clearTraceCoverageForSession(DebugTargetIdentity expected) {
    if (!expected.valid()) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    if (cleanupOnly_ || (state_ != DbgState::Running && state_ != DbgState::Paused) ||
        !DebugTargetIdentityMatches({ pid_, sessionGeneration_ }, expected))
        return false;
    traceCoverage_.clearHits();
    return true;
}

TraceCoverageSnapshot Debugger::traceCoverageSnapshot() const {
    return traceCoverage_.snapshot();
}

bool Debugger::traceCoverageSnapshotIfChanged(TraceCoverageSnapshot& retained) const {
    return traceCoverage_.snapshotIfChanged(retained);
}

bool Debugger::startAuthorizationWatchImpl(
    const AuthorizationWatchPlan& plan, DebugTargetIdentity expected,
    const AuthorizationWatchOptions& options, std::string* error, bool actionBackend) {
    if (error) error->clear();
    if (plan.sites.empty()) {
        if (error) *error = "authorization watch plan has no sites";
        return false;
    }

    if (!plan.requireExactModuleIdentity ||
        plan.documentId == 0 || plan.documentImageGeneration == 0) {
        if (error) *error =
            "authorization watch plan has no exact document/module binding";
        return false;
    }

    DbgModule main;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (mutationCommandsBlockLocked()) {
            if (error) *error = "A memory command owns the current target mutation";
            return false;
        }
        const DebugTargetIdentity current{ pid_, sessionGeneration_ };
        if (cleanupOnly_ || !DebugTargetIdentityMatches(current, expected) ||
            (state_ != DbgState::Running && state_ != DbgState::Paused)) {
            if (error) *error = "debug target changed before Authorization Watch could start";
            return false;
        }
        if ((!actionBackend && actionCaptureBackend_) || authorizationWatch_.active() || !authorizationBps_.empty() ||
            !authorizationReturnBps_.empty() ||
            pendingAuthorizationStart_ || pendingAuthorizationStop_) {
            if (error) *error =
                "Authorization Watch is already active or still retiring; stop and resume once before restarting";
            return false;
        }
        if (dbgModules_.empty() || !dbgModules_.front().base) {
            if (error) *error = "the attached process main image is not available yet";
            return false;
        }
        main = dbgModules_.front();
    }

    // The App stamps this plan only after its exact document -> live-image
    // validator succeeds. Re-check every module property here so an intervening
    // document switch, detach, or mapping replacement cannot plant stale RVAs.
    const AttachedModuleIdentity actualMain{
        main.base, main.size, main.name, main.path, main.loadGeneration
    };
    if (!ExactAuthorizationWatchModuleMatch(plan.expectedModule, actualMain)) {
        if (error) *error =
            "authorization watch plan does not match the exact attached main-image mapping";
        return false;
    }

    authorizationWatch_.prepare(plan, options);
    {
        std::lock_guard<std::mutex> lk(mtx_);
        const DebugTargetIdentity current{ pid_, sessionGeneration_ };
        if (mutationCommandsBlockLocked() || cleanupOnly_ || !DebugTargetIdentityMatches(current, expected) ||
            (state_ != DbgState::Running && state_ != DbgState::Paused)) {
            authorizationWatch_.reset();
            if (error) *error = "debug target changed while Authorization Watch was starting";
            return false;
        }
        pendingAuthorizationStop_ = false;
        pendingAuthorizationStart_ = true;
    }
    requestTraceSyncBreak();
    return true;
}


void Debugger::clearAuthorizationWatch() {
    { std::lock_guard lock(mtx_); if (actionCaptureBackend_) return; }
    authorizationWatch_.clearEvents();
}

AuthorizationWatchSnapshot Debugger::authorizationWatchSnapshot() {
    { std::lock_guard lock(mtx_); if (actionCaptureBackend_) return {}; }
    AuthorizationWatchSnapshot snapshot = authorizationWatch_.snapshot();
    std::lock_guard<std::mutex> lk(mtx_);
    snapshot.coverage.pendingReturns = authorizationPendingReturnCount_;
    snapshot.coverage.pendingReturnsDropped = authorizationPendingReturnsDropped_;
    for (const auto& [_, site] : authorizationReturnBps_) {
        if (site.armed) ++snapshot.coverage.returnSitesArmed;
        if (site.sharedWithUserBreakpoint)
            ++snapshot.coverage.returnSitesSharedWithUserBreakpoints;
    }
    return snapshot;
}

bool Debugger::stackRefreshCurrentLocked(const CommandEnvelope& command) const {
    return command.command == Cmd::RefreshStack && command.stackRefresh.valid() &&
        command.epoch == controlEpoch_ && command.stackRefresh == heldStopIdentityLocked() &&
        !mutationCommandsBlockLocked() && !lifecycleCommandPending_;
}

bool Debugger::refreshCallStack(DebugHeldStopIdentity expected) {
    if (!expected.valid()) return false;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        CommandEnvelope command{Cmd::RefreshStack, 0, expected.session.controlEpoch, expected.selected.tid};
        command.stackRefresh = expected;
        if (!stackRefreshCurrentLocked(command) || pendingCommand_.command != Cmd::None) return false;
        pendingCommand_ = command;
    }
    cmdCv_.notify_all();
    return true;
}

static void publishPausedRegisterSnapshot(PausedRegisterSnapshot& out,
                                          DebugPauseIdentity pause,
                                          bool is32,
                                          const Registers& registers,
                                          DebugThreadIdentity thread) {
    out = {};
    out.pause = pause;
    out.target = pause.target;
    out.tid = pause.tid;
    out.is32 = is32;
    out.regs = registers;
    out.eax = static_cast<uint32_t>(registers.rax);
    out.al = static_cast<uint8_t>(registers.rax);
    out.thread = thread;
}

DebugCommandResult Debugger::readPausedRegistersForPause(DebugPauseIdentity expected,
    PausedRegisterSnapshot& out) {
    out = {};
    std::lock_guard lock(mtx_);
    const auto error = ValidateDebugPause(expected, pauseStateLocked());
    if (error != DebugCommandError::None) return {DebugCommandStatus::Rejected, error};
    void* thread = nullptr;
    uint64_t incarnation = 0;
    for (const auto& candidate : threadHandles_)
        if (candidate.first == expected.tid) { thread = candidate.second; incarnation = candidate.incarnation; break; }
    if (!thread) {
        registersOwner_ = {};
        return {DebugCommandStatus::Rejected, DebugCommandError::ThreadUnavailable};
    }
    Registers actual;
    if (!ctxReadFull(thread, actual)) {
        registersOwner_ = {};
        return {DebugCommandStatus::Failed, DebugCommandError::ReadFailed};
    }
    publishRegisterContextLocked(expected.tid, actual);
    if (actual.rip != expected.rip)
        return {DebugCommandStatus::Rejected, DebugCommandError::InstructionChanged};
    publishPausedRegisterSnapshot(out, registersOwner_, isWow64_.load(), actual,
                                  {expected.target, expected.tid, incarnation});
    out.memoryObservationRevision = memoryObservationRevision_;
    out.memoryMutationPending = memoryMutationPendingLocked();
    return {DebugCommandStatus::Applied, DebugCommandError::None};
}

void Debugger::pause() {
    (void)requestTraceSyncBreak({},true);
}

bool Debugger::pauseForSession(DebugTargetIdentity expected) {
    if (!expected.valid()) return false;
    return requestTraceSyncBreak(expected,true);
}

void Debugger::addFirstChanceCode(uint32_t code) {
    std::lock_guard<std::mutex> lk(mtx_);
    fcWhitelist_.insert(code);
}
void Debugger::removeFirstChanceCode(uint32_t code) {
    std::lock_guard<std::mutex> lk(mtx_);
    fcWhitelist_.erase(code);
}
std::vector<uint32_t> Debugger::firstChanceCodes() {
    std::lock_guard<std::mutex> lk(mtx_);
    return std::vector<uint32_t>(fcWhitelist_.begin(), fcWhitelist_.end());
}

void Debugger::clearDebugOutput() {
    std::lock_guard<std::mutex> lk(mtx_);
    dbgOutput_.clear();
}

// Defined further down (the RPM byte helpers); forward-declared so the net-tap
// methods above their definitions can use them.

bool Debugger::setAntiDebugPolicy(const AntiDebugPolicy& policy, std::string* error) {
    std::unique_lock ownerLock(lifecycleOwnerMtx_, std::try_to_lock);
    if (!ownerLock.owns_lock()) {
        if (error) *error = "Hide Debugger policy cannot change during debugger lifecycle work";
        return false;
    }
    {
        std::lock_guard lock(lifecycleMtx_);
        if (lifecycle_.busy) {
            if (error) *error = "Hide Debugger policy cannot change during debugger lifecycle work";
            return false;
        }
    }
    std::lock_guard<std::mutex> lk(mtx_);
    if (state_ != DbgState::Detached || thread_.joinable()) {
        if (error) *error = "Hide Debugger policy can only be changed while detached";
        return false;
    }
    antiDebugPolicy_ = policy;
    if (error) error->clear();
    return true;
}

AntiDebugPolicy Debugger::antiDebugPolicy() {
    std::lock_guard<std::mutex> lk(mtx_);
    return antiDebugPolicy_;
}

AntiDebugCapabilityReport Debugger::antiDebugCapabilityReport() {
    return BuildAntiDebugCapabilityReport(antiDebugPolicy());
}

bool Debugger::requestVirtualPatchSync(DebugTargetIdentity expected) {
    if (!expected.valid()) return false;
    return requestTraceSyncBreak(expected, /*userPause=*/false);
}

void Debugger::addAntiDebugWarning(std::string warning) {
    std::lock_guard<std::mutex> lk(mtx_);
    AddAntiDebugWarning(antiDebugStats_, std::move(warning));
}

static size_t readProcessMemoryFromHandle(HANDLE h, uint64_t va, void* out, size_t n) {
    if (!h || !out || !n) return 0;
    SIZE_T got = 0;
    if (ReadProcessMemory(h, (LPCVOID)va, out, n, &got) || got > 0)
        return (size_t)got;

    // On x64 Windows, ReadProcessMemory returns FALSE with got == 0 when a
    // multi-page span crosses into an unmapped or PAGE_NOACCESS page. Read the
    // contiguous readable prefix page-by-page without zero-filling unread pages.
    constexpr uint64_t kPageSize = 4096;
    if (n <= 1 || (n - 1) > (std::numeric_limits<uint64_t>::max)() - va ||
        (va >> 12) == ((va + (n - 1)) >> 12)) {
        return 0;
    }

    uint8_t* dst = static_cast<uint8_t*>(out);
    size_t total = 0;
    while (total < n) {
        const uint64_t cur = va + total;
        const size_t rem = n - total;
        const size_t toPageEnd = static_cast<size_t>(kPageSize - (cur & (kPageSize - 1)));
        const size_t step = (total == 0)
            ? (std::min)(rem, toPageEnd)
            : (rem >= 65536 && (cur & (kPageSize - 1)) == 0
                   ? size_t{65536}
                   : (std::min)(rem, static_cast<size_t>(kPageSize)));
        SIZE_T chunkGot = 0;
        if (!ReadProcessMemory(h, (LPCVOID)cur, dst + total, step, &chunkGot) || chunkGot == 0) {
            if (step > kPageSize && chunkGot == 0) {
                const size_t singlePage = (std::min)(rem, static_cast<size_t>(kPageSize));
                chunkGot = 0;
                if (ReadProcessMemory(h, (LPCVOID)cur, dst + total, singlePage, &chunkGot) && chunkGot > 0) {
                    total += static_cast<size_t>(chunkGot);
                    if (chunkGot < singlePage) break;
                    continue;
                }
            }
            if (chunkGot > 0) total += static_cast<size_t>(chunkGot);
            break;
        }
        total += static_cast<size_t>(chunkGot);
        if (chunkGot < step) break;
    }
    return total;
}

static bool processHandleMatchesIdentity(HANDLE h, DebugTargetIdentity current,
                                         DebugTargetIdentity expected) {
    return h && DebugTargetIdentityMatches(current, expected);
}

size_t Debugger::readMemory(uint64_t va, void* out, size_t n) {
    if (!out && n) return 0;
    DebugTargetIdentity captured;
    { std::lock_guard lock(hProcMtx_); captured = hProcessIdentity_; }
    return readMemory(captured, RuntimeVA{va}, {static_cast<uint8_t*>(out), n});
}

size_t Debugger::readMemory(DebugTargetIdentity expected, RuntimeVA address, std::span<uint8_t> output) {
    if (!expected.valid() || output.empty() || !output.data() ||
        ClampAddressableBytes(address.value(), output.size()) != output.size()) return 0;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    HANDLE h = static_cast<HANDLE>(hProcessShared_.load());
    if (!processHandleMatchesIdentity(h, hProcessIdentity_, expected)) return 0;
    return readProcessMemoryFromHandle(h, address.value(), output.data(), output.size());
}

// Refill the sorted breakpoint-address cache from bps_. Caller holds mtx_.
void Debugger::rebuildBpAddrs_() {
    bpAddrs_.clear();
    bpAddrs_.reserve(bps_.size());
    for (auto& kv : bps_) bpAddrs_.push_back(kv.first);
    std::sort(bpAddrs_.begin(), bpAddrs_.end());
}

size_t Debugger::readMemoryMasked(uint64_t va, void* out, size_t n) {
    if (!out && n) return 0;
    DebugTargetIdentity captured;
    {
        std::lock_guard lock(mtx_);
        captured = {pid_, sessionGeneration_};
    }
    return readMemoryMasked(captured, RuntimeVA{va}, {static_cast<uint8_t*>(out), n});
}

void Debugger::retireRuntimeTempBreakpointLocked() noexcept {
    runtimeTempBpAddr_.reset(); runtimeTempBpOriginal_ = 0;
    runtimeTempBpDllOwner_.reset();
    if (!++runtimeTempBpRevision_) ++runtimeTempBpRevision_;
}

size_t Debugger::readMemoryMasked(DebugTargetIdentity expected, RuntimeVA address, std::span<uint8_t> output) {
    // Invalid ownership must not select the ambient target or touch the output.
    if (!expected.valid()) return 0;
    const uint64_t va = address.value();
    uint64_t tempRevision = 0;
    { std::lock_guard lock(mtx_); tempRevision = runtimeTempBpRevision_; }
    size_t got = readMemory(expected, address, output);
    if (!got) return got;
    uint8_t* p = output.data();
    std::lock_guard<std::mutex> lk(mtx_);           // bps_ / bpAddrs_ are guarded by mtx_
    if (activeMemoryCommand_) {
        for (const auto& span : activeMemoryCommand_->request.spans) {
            const auto start = span.address.value();
            if ((start >= va && start - va < got) || (va >= start && va - start < span.bytes.size())) return 0;
        }
    }
    if (!DebugTargetIdentityMatches({pid_, sessionGeneration_}, expected))
        return 0;
    // The owner is published before its physical INT3 is armed and retired
    // after restoration. Reject a read spanning either transition, including
    // address reuse, rather than applying a newer original to older bytes.
    if (tempRevision != runtimeTempBpRevision_) return 0;
    if (bpAddrs_.empty() && traceBpAddrs_.empty() && dllTargetBpAddrs_.empty() &&
        antiTrapAddrs_.empty() && networkProbeBpAddrs_.empty() &&
        networkReturnBpAddrs_.empty() && authorizationBpAddrs_.empty() &&
        authorizationReturnBpAddrs_.empty() && !runtimeTempBpAddr_) return got;
    // Binary-search the maintained sorted address list for only the breakpoints that
    // fall inside [va, va+got): the read range, not the whole bp table, drives the
    // work, so a read with no in-range breakpoints does O(log n) and stops.
    auto lo = std::lower_bound(bpAddrs_.begin(), bpAddrs_.end(), va);
    uint64_t end = va + (uint64_t)got;              // got <= n, no overflow vs a real read
    if (runtimeTempBpAddr_ && *runtimeTempBpAddr_ >= va &&
        *runtimeTempBpAddr_ < end &&
        dllTemporaryAccessAllowedLocked(runtimeTempBpDllOwner_, *runtimeTempBpAddr_))
        p[(size_t)(*runtimeTempBpAddr_ - va)] = runtimeTempBpOriginal_;
    for (auto it = lo; it != bpAddrs_.end() && *it < end; ++it) {
        auto b = bps_.find(*it);
        // Membership is logical ownership.  Mask unconditionally so an RPM
        // racing the physical disarm/re-arm transition cannot leak a transient
        // 0xCC into scanners, viewers, or table baselines.
        if (b != bps_.end())
            p[(size_t)(*it - va)] = b->second.orig;
    }
    // Trace sites are intentionally absent from the ordinary breakpoint snapshot,
    // but live disassembly must still see their pristine bytes rather than int3.
    auto tlo = std::lower_bound(traceBpAddrs_.begin(), traceBpAddrs_.end(), va);
    for (auto it = tlo; it != traceBpAddrs_.end() && *it < end; ++it) {
        auto b = traceBps_.find(*it);
        if (b != traceBps_.end()) p[(size_t)(*it - va)] = b->second.orig;
    }
    // Hosted-DLL DllMain/export targets are likewise invisible one-shots.
    auto dlo = std::lower_bound(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(), va);
    for (auto it = dlo; it != dllTargetBpAddrs_.end() && *it < end; ++it) {
        auto b = dllTargetBps_.find(*it);
        if (b != dllTargetBps_.end() && dllTargetOwnerCurrentLocked(b->second.owner))
            p[(size_t)(*it - va)] = b->second.orig;
    }
    // Hide-Debugger hooks and decoded RDTSC sites are persistent internal int3s.
    auto alo = std::lower_bound(antiTrapAddrs_.begin(), antiTrapAddrs_.end(), va);
    for (auto it = alo; it != antiTrapAddrs_.end() && *it < end; ++it) {
        auto b = antiTraps_.find(*it);
        if (b != antiTraps_.end()) p[(size_t)(*it - va)] = b->second.orig;
    }
    auto nplo = std::lower_bound(networkProbeBpAddrs_.begin(), networkProbeBpAddrs_.end(), va);
    for (auto it = nplo; it != networkProbeBpAddrs_.end() && *it < end; ++it) {
        auto b = networkProbeBps_.find(*it);
        if (b != networkProbeBps_.end()) p[(size_t)(*it - va)] = b->second.orig;
    }
    auto nrlo = std::lower_bound(networkReturnBpAddrs_.begin(), networkReturnBpAddrs_.end(), va);
    for (auto it = nrlo; it != networkReturnBpAddrs_.end() && *it < end; ++it) {
        auto b = networkReturnBps_.find(*it);
        if (b != networkReturnBps_.end()) p[(size_t)(*it - va)] = b->second.orig;
    }
    auto awlo = std::lower_bound(authorizationBpAddrs_.begin(),
                                 authorizationBpAddrs_.end(), va);
    for (auto it = awlo; it != authorizationBpAddrs_.end() && *it < end; ++it) {
        auto b = authorizationBps_.find(*it);
        if (b != authorizationBps_.end()) p[(size_t)(*it - va)] = b->second.orig;
    }
    auto arlo = std::lower_bound(authorizationReturnBpAddrs_.begin(),
                                 authorizationReturnBpAddrs_.end(), va);
    for (auto it = arlo; it != authorizationReturnBpAddrs_.end() && *it < end; ++it) {
        auto b = authorizationReturnBps_.find(*it);
        if (b != authorizationReturnBps_.end())
            p[(size_t)(*it - va)] = b->second.orig;
    }
    return got;
}

DbgRegionResult debugger_detail::CollectMemoryRegions(
    uint64_t maximumAddress, const RegionQuery& query, size_t regionLimit) {
    DbgRegionResult result;
    if (!query || !regionLimit) {
        result.error = "invalid memory-region enumeration request";
        return result;
    }
    uint64_t address = 0;
    while (address <= maximumAddress) {
        MemRegion region;
        std::string error;
        const auto status = query(address, region, error);
        if (status == RegionQueryStatus::End) {
            result.complete = true;
            return result;
        }
        if (status == RegionQueryStatus::Failed) {
            result.error = error.empty() ? "memory-region query failed" : std::move(error);
            return result;
        }
        if (!region.size || region.base > address ||
            region.base > UINT64_MAX - region.size || region.base + region.size <= address) {
            result.error = "memory-region query returned a non-advancing or invalid range";
            return result;
        }
        if (region.state == MEM_COMMIT) {
            if (result.regions.size() == regionLimit) {
                result.error = "memory-region enumeration reached the defensive region limit";
                return result;
            }
            result.regions.push_back(region);
        }
        address = region.base + region.size;
        result.coveredUntil = address;
    }
    result.complete = true;
    return result;
}

static DbgRegionResult enumerateCommittedRegions(HANDLE process) {
    if (!process) {
        DbgRegionResult result;
        result.error = "the debugger memory target is unavailable";
        return result;
    }
    if (WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
        DbgRegionResult result;
        result.error = "the debugger process exited or cannot be queried";
        return result;
    }
    SYSTEM_INFO info{};
    GetNativeSystemInfo(&info);
    auto result = debugger_detail::CollectMemoryRegions(
        reinterpret_cast<uint64_t>(info.lpMaximumApplicationAddress),
        [process](uint64_t address, MemRegion& region, std::string& error) {
            MEMORY_BASIC_INFORMATION mbi{};
            SetLastError(ERROR_SUCCESS);
            if (VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi,
                               sizeof(mbi)) != sizeof(mbi)) {
                const DWORD code = GetLastError();
                if (code == ERROR_INVALID_PARAMETER && address &&
                    WaitForSingleObject(process, 0) == WAIT_TIMEOUT)
                    return debugger_detail::RegionQueryStatus::End;
                error = "VirtualQueryEx failed (error " + std::to_string(code) + ")";
                return debugger_detail::RegionQueryStatus::Failed;
            }
            region.base = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            region.size = mbi.RegionSize;
            region.allocationBase = reinterpret_cast<uint64_t>(mbi.AllocationBase);
            region.protect = mbi.Protect;
            region.state = mbi.State;
            region.type = mbi.Type;
            const DWORD p = mbi.Protect & 0xFF;
            region.read = p & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY |
                PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
            region.write = p & (PAGE_READWRITE | PAGE_WRITECOPY |
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
            region.exec = p & (PAGE_EXECUTE | PAGE_EXECUTE_READ |
                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY);
            return debugger_detail::RegionQueryStatus::Region;
        });
    if (result.complete && WaitForSingleObject(process, 0) != WAIT_TIMEOUT) {
        result.complete = false;
        result.error = "the debugger process exited during memory-region enumeration";
    }
    return result;
}

DbgRegionResult Debugger::queryRegions(DebugTargetIdentity expected) {
    DbgRegionResult result;
    result.target = expected;
    if (!expected.valid()) {
        result.error = "memory-region query requires a captured debugger target";
        return result;
    }
    std::lock_guard<std::mutex> lk(hProcMtx_);
    HANDLE process = static_cast<HANDLE>(hProcessShared_.load());
    if (!processHandleMatchesIdentity(process, hProcessIdentity_, expected)) {
        result.error = "memory-region query no longer owns the debugger target session";
        return result;
    }
    result = enumerateCommittedRegions(process);
    result.target = expected;
    return result;
}

bool Debugger::moduleReadOwnerMatches(const OwnedModuleReadIdentity& expected, uint64_t memoryRevision) {
    if (!expected.valid()) return false;
    std::lock_guard stateLock(mtx_);
    if (!DebugTargetIdentityMatches({pid_, sessionGeneration_}, expected.target) ||
        (state_ != DbgState::Running && state_ != DbgState::Paused)) return false;
    if (memoryRevision && (memoryRevision != memoryObservationRevision_ || memoryMutationPendingLocked())) return false;
    std::lock_guard processLock(hProcMtx_);
    HANDLE process = static_cast<HANDLE>(hProcessShared_.load());
    if (!processHandleMatchesIdentity(process, hProcessIdentity_, expected.target)) return false;
    return std::any_of(dbgModules_.begin(), dbgModules_.end(), [&](const DbgModule& module) {
        return OwnedModuleReadMatches(expected, {expected.target, RuntimeVA{module.base},
                                                module.size, module.loadGeneration});
    });
}

bool Debugger::dllTargetOwnerCurrentLocked(const DllTargetOwner& owner) const noexcept {
    if (!owner.identified() || !owner.module.size ||
        !DebugTargetIdentityMatches(owner.target, {pid_, sessionGeneration_}) ||
        !dllTargetMatched_ || dllTargetBase_ != owner.module.base.value() ||
        dllTargetSize_ != owner.module.size || dllTargetLoadGeneration_ != owner.module.loadGeneration)
        return false;
    // The dedicated LOAD witness also covers a capped module inventory. An
    // observed replacement in that inventory always wins over the old witness.
    for (const auto& module : dbgModules_)
        if (module.base == owner.module.base.value())
            return module.size == owner.module.size && module.loadGeneration == owner.module.loadGeneration;
    return true;
}

bool Debugger::dllTemporaryAccessAllowedLocked(const std::optional<DllTargetOwner>& owner,
    uint64_t address) const noexcept {
    return !owner || (dllTargetOwnerCurrentLocked(*owner) && owner->module.contains(RuntimeVA{address}));
}

bool Debugger::restoreDllTargetByteLocked(uint64_t address, const DllTargetBp& breakpoint) {
    return dllTargetOwnerCurrentLocked(breakpoint.owner) &&
        breakpoint.owner.module.contains(RuntimeVA{address}) &&
        (!breakpoint.ownsByte || restoreDebuggerOwnedByte((HANDLE)hProcess_, address, breakpoint.orig));
}

Debugger::DllTargetRetirement Debugger::retireDllTargetModuleLocked(
    const DllTargetOwner& owner, std::optional<DllTargetOwner>& borrowedTemporary) noexcept {
    DllTargetRetirement result;
    if (!owner.identified() || !DebugTargetIdentityMatches(owner.target, {pid_, sessionGeneration_}))
        return result;
    // UNLOAD has already removed the mapping. Erase exact ownership only:
    // no byte inspection/restoration and no allocating mirror rebuild.
    for (auto at = dllTargetBps_.begin(); at != dllTargetBps_.end();) {
        if (at->second.owner.matches(owner)) { at = dllTargetBps_.erase(at); ++result.targets; }
        else ++at;
    }
    dllTargetBpAddrs_.erase(std::remove_if(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(),
        [&](uint64_t address) { return !dllTargetBps_.count(address); }), dllTargetBpAddrs_.end());
    if (borrowedTemporary && borrowedTemporary->matches(owner)) {
        borrowedTemporary.reset();
        retireRuntimeTempBreakpointLocked();
        result.temporary = true;
    }
    const DllTargetOwner handoff{{pid_, sessionGeneration_},
        {RuntimeVA{dllTargetBase_}, dllTargetSize_, dllTargetLoadGeneration_}};
    if (dllTargetMatched_ && handoff.matches(owner)) {
        dllTargetMatched_ = false;
        dllTargetBase_ = dllTargetSize_ = dllTargetLoadGeneration_ = 0;
        result.handoff = true;
    }
    return result;
}

std::vector<DbgModule> Debugger::modules(DebugTargetIdentity expected) {
    std::lock_guard<std::mutex> stateLock(mtx_);
    if (!expected.valid() || !DebugTargetIdentityMatches({ pid_, sessionGeneration_ }, expected) ||
        (state_ != DbgState::Paused && state_ != DbgState::Running))
        return {};
    return dbgModules_;
}

uint64_t Debugger::allocRemote(size_t n) {
    std::unique_lock<std::mutex> stateLock(mtx_);
    if (cleanupOnly_ || nativeWriteRecoveryPending_ || mutationCommandsBlockLocked() || state_ != DbgState::Paused) return 0;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    void* h = hProcessShared_.load();
    if (!h || n == 0) return 0;
    PreparedRemoteAllocation ownership(remoteAllocs_, remoteRegisterBuffers_, (HANDLE)h);
    if (!ownership.prepare(false)) return 0;
    MemoryObservationEditLocked memoryObservation(*this);
    if (!ownership.allocate(n, PAGE_EXECUTE_READWRITE)) return 0;
    advanceObservationLocked();
    ownership.keepForDebugger();
    return ownership.address().value();
}

void Debugger::freeRemote(uint64_t addr) {
    std::unique_lock<std::mutex> stateLock(mtx_);
    if (cleanupOnly_ || nativeWriteRecoveryPending_ || mutationCommandsBlockLocked() || state_ != DbgState::Paused) return;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    void* h = hProcessShared_.load();
    auto tracked = std::find(remoteAllocs_.begin(), remoteAllocs_.end(), addr);
    if (!h || !addr || tracked == remoteAllocs_.end()) return;
    MemoryObservationEditLocked memoryObservation(*this);
    if (!VirtualFreeEx((HANDLE)h, (LPVOID)addr, 0, MEM_RELEASE)) return;
    remoteRegisterBuffers_.erase(addr);
    advanceObservationLocked();
    remoteAllocs_.erase(tracked);
}

void Debugger::freeAllRemote() {
    std::unique_lock<std::mutex> stateLock(mtx_);
    if (cleanupOnly_ || nativeWriteRecoveryPending_ || mutationCommandsBlockLocked() || state_ != DbgState::Paused) return;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    void* h = hProcessShared_.load();
    if (!h) return;
    MemoryObservationEditLocked memoryObservation(*this);
    for (auto it = remoteAllocs_.begin(); it != remoteAllocs_.end(); ) {
        const uint64_t address = *it;
        if (VirtualFreeEx((HANDLE)h, (LPVOID)address, 0, MEM_RELEASE)) {
            advanceObservationLocked();
            remoteRegisterBuffers_.erase(address);
            it = remoteAllocs_.erase(it);
        } else {
            ++it; // retain ownership so stopped-session cleanup can retry
        }
    }
}

DbgSnapshot Debugger::snapshot() {
    std::lock_guard<std::mutex> lk(mtx_);
    DbgSnapshot s;
    s.state = state_;
    s.cleanupOnly = cleanupOnly_;
    s.pid = pid_; s.tid = tid_;
    s.sessionGeneration = sessionGeneration_;
    s.stopGeneration = stopGeneration_;
    s.controlEpoch = controlEpoch_;
    s.observationRevision = observationRevision_;
    s.processExit = processExit_;
    s.returns = returnHistory_.entries();
    s.calls = returnHistory_.calls();
    s.regs = regs_;
    s.registersValid = state_ == DbgState::Paused && registerContextCurrentLocked();
    s.registerObservationRevision = s.registersValid && !cleanupOnly_ ? registerObservationRevision_ : 0;
    s.memoryObservationRevision = memoryObservationRevision_;
    s.memoryMutationPending = memoryMutationPendingLocked();
    s.lastEvent = lastEvent_;
    if(s.state==DbgState::Paused)s.hardwareEvent = hardwareEvent_;
    if(hardwareCauses_)for(const auto& entry:hardwareCauses_->rows)
        if(entry.active&&entry.cause.session==DebugSessionAuthority{{pid_,sessionGeneration_},controlEpoch_})
            ++s.retainedHardwareCauseThreads;
    s.mutationError = mutationError_;
    s.mutationErrorRevision = mutationErrorRevision_;
    s.traceOwnedSites = traceBps_.size();
    s.breakpoints.reserve(bps_.size() + disabledBps_.size()+failedSoftwareBps_.size());
    for (auto& kv : bps_)
        s.breakpoints.push_back({ kv.first, kv.second.cond, kv.second.hits,
                                  kv.second.stops, kv.second.everyN,
                                  kv.second.armed, kv.second.error, true, kv.second.id, kv.second.binding,kv.second.configurationRevision,kv.second.mappingRetired });
    for (const auto& [address, bp] : disabledBps_)
        s.breakpoints.push_back({ address, bp.cond, bp.hits, bp.stops, bp.everyN,
                                  false, bp.error, false,bp.id,bp.binding,bp.configurationRevision,bp.mappingRetired });
    for (const auto& [address,bp]:failedSoftwareBps_)
        s.breakpoints.push_back({address,bp.cond,bp.hits,bp.stops,bp.everyN,false,bp.error,bp.enabledIntent,bp.id,bp.binding,bp.configurationRevision,bp.mappingRetired});
    for (auto& hs : hwSlots_) if (hs.used && !hs.actionOwner && !hs.internalEntryOwner && !hs.internalSyscallOwner) s.hwBreakpoints.push_back({ hs.addr, hs.kind, hs.size, hs.id, hs.configurationRevision, hs.binding, hs.mappingRetired });
    s.threads = threadList_;
    for (auto& t : s.threads) {
        t.suspended = suspended_.count(t.tid) != 0;
        const auto native = std::find_if(threadHandles_.begin(), threadHandles_.end(),
            [&](const auto& value) { return value.first == t.tid; });
        if (native != threadHandles_.end()) {
            t.incarnation = native->incarnation;
            t.suspensionLease = t.suspended ? native->suspensionLease : 0;
        } else { t.incarnation = t.suspensionLease = 0; t.ripValid = false; }
    }
    // A displayed-thread switch or a stack/context register edit retires the
    // old unwind immediately, even before the UI asks its worker to refresh.
    s.stackRevision = stackRevision_;
    s.stackTid = stackTid_;
    s.stackRip = stackRip_; s.stackRsp = stackRsp_; s.stackRbp = stackRbp_;
    if (s.registersValid && activeTid_ == stackTid_ &&
        regs_.rip == stackRip_ && regs_.rsp == stackRsp_ && regs_.rbp == stackRbp_)
        s.frames = frames_;
    s.modules = dbgModules_;
    s.debugOutput.assign(dbgOutput_.begin(), dbgOutput_.end());
    s.activeTid = activeTid_;
    s.is32 = isWow64_.load();
    s.jvmLoaded = jvmLoaded_;
    s.jvmPath = jvmPath_;
    s.jvmExceptionsPassed = jvmExceptionsPassed_;
    s.exceptionSequence = exceptionSequence_;
    s.exceptionCode = exceptionCode_;
    s.exceptionAddress = exceptionAddress_;
    s.exceptionFirstChance = exceptionFirstChance_;
    s.dllHostedLaunch = dllHostedLaunch_;
    s.dllTargetMatched = dllTargetMatched_;
    s.dllTargetPath = dllTargetPath_;
    s.dllTargetBase = dllTargetBase_;
    s.dllTargetSize = dllTargetSize_;
    s.dllTargetLoadGeneration = dllTargetLoadGeneration_;
    s.dllTargetLabel = dllTargetLabel_;
    s.dllTargetError = dllTargetError_;
    s.checkedRunTo = checkedRunTo_;
    s.containedJob = containedJob_;
    s.antiDebug = antiDebugStats_;
    return s;
}

Debugger::CommandEnvelope Debugger::waitForCommand(uint64_t controlEpoch) {
    std::unique_lock<std::mutex> lk(mtx_);
    const auto hasBreakpointEdits = [this, controlEpoch] {
        return controlEpoch_ == controlEpoch &&
            (std::any_of(observerCommands_.begin(),observerCommands_.end(),[](const auto& w){return w && !w->executing;}) || softwareBreakpointCommandsBlockLocked() ||
             pendingHardwareCommandCount_ ||
             pendingTraceStart_ || pendingTraceStop_ ||
             pendingAuthorizationStart_ || pendingAuthorizationStop_ || pendingNetworkSync_ || pendingActionSync_);
    };
    const auto ready = [this, controlEpoch, &hasBreakpointEdits] {
        if (threadCommandsBlockLocked() || pendingRegisterCommand_ || !pendingMemoryCommands_.empty()) return true;
        if (activeMemoryCommand_) {
            if (!activeMemoryCommand_->decision) return true;
            const auto phase = activeMemoryCommand_->decision->phase();
            return phase == debugger_detail::MemoryDecisionPhase::CommitRequested ||
                phase == debugger_detail::MemoryDecisionPhase::RollbackRequested ||
                phase == debugger_detail::MemoryDecisionPhase::RetirementPending;
        }
        return quit_ || (pendingCommand_.command != Cmd::None &&
                         pendingCommand_.epoch == controlEpoch) ||
               hasBreakpointEdits();
    };
    // A helper bootstrap may finish host-side preparation while the analyst
    // holds a native pause. Poll its state without waiting for any target work.
    if (observerCommandsBlockLocked() || gmlSession_ || actionCaptureBackend_ || activeMemoryCommand_ || activeRegisterCommand_ || executionSamples_ || activeHardwareCommand_ || hardwareMutation_ || requiredHardware_ || hardwareEventClear_) {
        if (!cmdCv_.wait_for(lk, std::chrono::milliseconds(100), ready))
            return {Cmd::ServiceWrites,0,controlEpoch};
    } else cmdCv_.wait(lk, ready);
    CommandEnvelope result{};
    if (quit_ && (observerCommandsBlockLocked() || gmlNumericCommandsBlockLocked() || activeRegisterCommand_ || executionSamples_ || hardwareCommandsBlockLocked())) {
        // Transfer retained register/sampling repair to the ordinary cleanup attempt.
        // Otherwise quit keeps the wait predicate ready and a failed rollback
        // spins here forever without acknowledging Retry Detach to the UI.
        result = {Cmd::Detach,0,controlEpoch};
    } else if (mutationCommandsBlockLocked() || threadCommandsBlockLocked()) {
        result = {Cmd::ServiceWrites, 0, controlEpoch};
    } else if (quit_) {
        result = { Cmd::Detach, 0, controlEpoch };
    } else {
        // Mutations take priority so a Continue queued in the same frame cannot
        // resume the held event before breakpoint changes/writes are serviced.
        if (hasBreakpointEdits()) result = { Cmd::ServiceWrites, 0, controlEpoch };
        else {
            result = pendingCommand_;
            pendingCommand_ = {};
            if (result.commandId) {
                activeExecutionCommand_ = result.commandId;
                commandJournal_.phase(result.commandId, DebugCommandPhase::Executing);
            }
        }
    }
    return result;
}

// ---- debug-thread helpers ---------------------------------------------------

void Debugger::rebuildAntiTrapAddrs_() noexcept {
    try {
        std::vector<uint64_t> rebuilt;
        rebuilt.reserve(antiTraps_.size());
        for (const auto& [va, trap] : antiTraps_) {
            (void)trap;
            rebuilt.push_back(va);
        }
        std::sort(rebuilt.begin(), rebuilt.end());
        antiTrapAddrs_.swap(rebuilt);
    } catch (...) {
        // Rebuilds follow erasure; the existing index already contains every
        // surviving address. Allocation-free pruning keeps it conservative.
        antiTrapAddrs_.erase(
            std::remove_if(antiTrapAddrs_.begin(), antiTrapAddrs_.end(),
                           [&](uint64_t va) { return antiTraps_.count(va) == 0; }),
            antiTrapAddrs_.end());
        std::sort(antiTrapAddrs_.begin(), antiTrapAddrs_.end());
    }
}

bool Debugger::installAntiTrap(uint64_t va, AntiTrapKind kind, uint8_t instructionLength,
                               uint64_t ownerImageBase, uint64_t ownerImageSize) {
    if (!hProcess_ ||
        !AntiDebugTrapRangeValid(ownerImageBase, ownerImageSize, va, instructionLength))
        return false;
    MEMORY_BASIC_INFORMATION mbi{};
    auto executableProtection = [](DWORD protection) {
        if (protection & (PAGE_GUARD | PAGE_NOACCESS)) return false;
        switch (protection & 0xFFu) {
            case PAGE_EXECUTE:
            case PAGE_EXECUTE_READ:
            case PAGE_EXECUTE_READWRITE:
            case PAGE_EXECUTE_WRITECOPY: return true;
            default: return false;
        }
    };
    if (VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)va, &mbi, sizeof(mbi)) != sizeof(mbi) ||
        mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE ||
        !executableProtection(mbi.Protect) ||
        (uint64_t)(uintptr_t)mbi.AllocationBase != ownerImageBase ||
        !AntiDebugTrapRangeValid((uint64_t)(uintptr_t)mbi.BaseAddress,
                                 static_cast<uint64_t>(mbi.RegionSize),
                                 va, instructionLength))
        return false;
    uint8_t original = 0;
    if (!readByteRPM((HANDLE)hProcess_, va, original) || original == 0xCC) return false;

    // Stage all potentially allocating metadata before mutating target code.
    // If either container rejects/throws, no untracked int3 can be stranded.
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (gameMakerOwnsRangeLocked(va,instructionLength)) return false;
        if (antiTraps_.count(va)) return true;
        if (bps_.count(va) || traceBps_.count(va) || dllTargetBps_.count(va) ||
            authorizationBps_.count(va) || authorizationReturnBps_.count(va))
            return false;
        try {
            auto [it, inserted] = antiTraps_.emplace(
                va, AntiTrap{ original, kind, instructionLength,
                              ownerImageBase, ownerImageSize });
            if (!inserted) return true;
            try {
                antiTrapAddrs_.insert(
                    std::lower_bound(antiTrapAddrs_.begin(), antiTrapAddrs_.end(), va), va);
            } catch (...) {
                antiTraps_.erase(it);
                return false;
            }
        } catch (...) {
            return false;
        }
    }
    if (!writeByteRPM((HANDLE)hProcess_, va, 0xCC)) {
        uint8_t current = 0;
        if (!readByteRPM((HANDLE)hProcess_, va, current) || current != 0xCC) {
            const bool rolledBack = writeByteRPM((HANDLE)hProcess_, va, original);
            if (rolledBack) {
                std::lock_guard<std::mutex> lk(mtx_);
                antiTraps_.erase(va);
                auto indexed = std::lower_bound(antiTrapAddrs_.begin(), antiTrapAddrs_.end(), va);
                if (indexed != antiTrapAddrs_.end() && *indexed == va)
                    antiTrapAddrs_.erase(indexed);
            } else {
                addAntiDebugWarning(
                    "anti-debug trap write and rollback both failed; metadata retained for cleanup");
            }
            return false;
        }
    }

    std::lock_guard<std::mutex> lk(mtx_);
    if (kind == AntiTrapKind::Rdtsc || kind == AntiTrapKind::Rdtscp)
        ++antiDebugStats_.rdtscSitesArmed;
    else
        ++antiDebugStats_.ntdllHooksArmed;
    return true;
}

uint64_t Debugger::resolveMappedExport(uint64_t moduleBase, uint64_t moduleSize,
                                       const char* wanted) {
    if (!hProcess_ || !moduleBase || !moduleSize || !wanted || !*wanted ||
        moduleSize > UINT64_MAX - moduleBase)
        return 0;
    HANDLE hp = (HANDLE)hProcess_;
    auto within = [&](uint64_t offset, uint64_t bytes) {
        return offset <= moduleSize && bytes <= moduleSize - offset;
    };
    auto readAt = [&](uint64_t offset, void* out, size_t bytes) {
        return within(offset, bytes) &&
               readRemoteExact(hp, moduleBase + offset, out, bytes);
    };
    IMAGE_DOS_HEADER dos{};
    if (!readAt(0, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000)
        return 0;
    const uint64_t ntOffset = static_cast<uint32_t>(dos.e_lfanew);
    uint32_t signature = 0;
    IMAGE_FILE_HEADER file{};
    if (!readAt(ntOffset, &signature, sizeof(signature)) || signature != IMAGE_NT_SIGNATURE ||
        !readAt(ntOffset + 4, &file, sizeof(file)))
        return 0;
    uint16_t magic = 0;
    if (!readAt(ntOffset + 24, &magic, sizeof(magic))) return 0;
    const uint64_t dataDirectoryOffset = magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? 112u :
                                         magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC ? 96u : 0u;
    if (!dataDirectoryOffset || file.SizeOfOptionalHeader < dataDirectoryOffset + 8 ||
        !within(ntOffset + 24, file.SizeOfOptionalHeader))
        return 0;
    const uint64_t dd = ntOffset + 24 + dataDirectoryOffset;
    uint32_t exportRva = 0, exportSize = 0;
    if (!readAt(dd, &exportRva, 4) || !readAt(dd + 4, &exportSize, 4) ||
        !exportRva || !exportSize || !within(exportRva, exportSize) ||
        exportSize < sizeof(IMAGE_EXPORT_DIRECTORY))
        return 0;
    IMAGE_EXPORT_DIRECTORY ex{};
    if (!readAt(exportRva, &ex, sizeof(ex)) ||
        !ex.NumberOfNames || ex.NumberOfNames > 65536 || !ex.NumberOfFunctions ||
        ex.NumberOfFunctions > 65536)
        return 0;

    const uint32_t count = ex.NumberOfNames;
    if (!within(ex.AddressOfNames, uint64_t{count} * sizeof(uint32_t)) ||
        !within(ex.AddressOfNameOrdinals, uint64_t{count} * sizeof(uint16_t)) ||
        !within(ex.AddressOfFunctions,
                uint64_t{ex.NumberOfFunctions} * sizeof(uint32_t)))
        return 0;
    std::vector<uint32_t> names(count);
    std::vector<uint16_t> ordinals(count);
    std::vector<uint32_t> functions(ex.NumberOfFunctions);
    if (!readAt(ex.AddressOfNames, names.data(), names.size() * sizeof(uint32_t)) ||
        !readAt(ex.AddressOfNameOrdinals, ordinals.data(), ordinals.size() * sizeof(uint16_t)) ||
        !readAt(ex.AddressOfFunctions, functions.data(), functions.size() * sizeof(uint32_t)))
        return 0;

    for (uint32_t i = 0; i < count; ++i) {
        if (!within(names[i], 1)) continue;
        char name[128]{};
        SIZE_T got = 0;
        const size_t maxName = static_cast<size_t>((std::min<uint64_t>)(
            sizeof(name) - 1, moduleSize - names[i]));
        if (!ReadProcessMemory(hp, (LPCVOID)(moduleBase + names[i]), name,
                               maxName, &got) || !got)
            continue;
        name[sizeof(name) - 1] = 0;
        if (!std::memchr(name, 0, got)) continue; // reject an unterminated/truncated export name
        if (std::strcmp(name, wanted) != 0) continue;
        const uint16_t ordinal = ordinals[i];
        if (ordinal >= functions.size()) return 0;
        const uint32_t rva = functions[ordinal];
        // A function RVA inside the export directory is a forwarder string.
        const uint64_t exportEnd = uint64_t{exportRva} + exportSize;
        if (!rva || !within(rva, 1) ||
            (rva >= exportRva && uint64_t{rva} < exportEnd))
            return 0;
        return moduleBase + rva;
    }
    return 0;
}

bool Debugger::verifyAntiDebugSyntheticReturns() {
    if (!hProcess_ || !activeAntiDebugPolicy_.requiresNtdllHooks() ||
        !antiDebugCallHooksAllowed_)
        return antiDebugCallHooksAllowed_;

    // SDK-independent ProcessUserShadowStackPolicy layout (enum 15).
    struct ShadowStackPolicyFlags { DWORD Flags = 0; } shadow;
    constexpr auto kUserShadowStackPolicy = static_cast<PROCESS_MITIGATION_POLICY>(15);
    if (GetProcessMitigationPolicy((HANDLE)hProcess_, kUserShadowStackPolicy,
                                   &shadow, sizeof(shadow))) {
        if (shadow.Flags & ((1u << 0) | (1u << 2))) {
            antiDebugCallHooksAllowed_ = false;
            addAntiDebugWarning(
                "CET shadow-stack/IP validation is active; ntdll call concealment was disabled");
        }
    } else {
        const DWORD mitigationError = GetLastError();
        if (mitigationError != ERROR_INVALID_PARAMETER &&
            mitigationError != ERROR_NOT_SUPPORTED) {
            antiDebugCallHooksAllowed_ = false;
            addAntiDebugWarning(
                "could not verify CET shadow-stack policy; ntdll call concealment was disabled");
        }
    }
    return antiDebugCallHooksAllowed_;
}

namespace {
// Toolhelp's remote heap query may need target-side work. Never wait for it
// while a debug event stops the process. At most one read-only OS query can be
// outstanding process-wide; a timed-out worker owns only its handle and data.
std::atomic<bool> heapInventoryJobActive{false};

uint64_t heapInventoryCreationTime(HANDLE process) {
    FILETIME created{}, exited{}, kernel{}, user{};
    if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
    return (uint64_t{created.dwHighDateTime} << 32) | created.dwLowDateTime;
}
}

std::shared_ptr<const debugger_detail::HeapInventoryEvidence> debugger_detail::CaptureHeapInventory(
    uint32_t pid, const std::function<bool()>& cancelled) {
    using Evidence = debugger_detail::HeapInventoryEvidence;
    auto unavailable = [](const char* reason) {
        auto evidence = std::make_shared<Evidence>();
        evidence->unavailable = reason;
        return std::shared_ptr<const Evidence>(std::move(evidence));
    };
    if (cancelled()) return unavailable("OS heap inventory was cancelled");
    bool idle = false;
    if (!heapInventoryJobActive.compare_exchange_strong(idle, true))
        return unavailable("a previous OS heap inventory query is still pending");

    struct Job {
        HANDLE process = nullptr;
        uint32_t pid = 0;
        uint64_t creationTime = 0;
        std::mutex mutex;
        std::condition_variable ready;
        std::shared_ptr<const Evidence> result;
        bool done = false;
        ~Job() { if (process) CloseHandle(process); }
    };
    std::shared_ptr<Job> job;
    try {
        job = std::make_shared<Job>();
        HANDLE opened = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
        if (opened) {
            DuplicateHandle(GetCurrentProcess(), opened, GetCurrentProcess(), &job->process,
                            0, FALSE, DUPLICATE_SAME_ACCESS);
            CloseHandle(opened);
        }
        if (!job->process || GetProcessId(job->process) != pid ||
            WaitForSingleObject(job->process, 0) != WAIT_TIMEOUT ||
            !(job->creationTime = heapInventoryCreationTime(job->process))) {
            heapInventoryJobActive = false;
            return unavailable("the exact process identity for OS heap inventory was unavailable");
        }
        job->pid = pid;
        std::thread([job] {
            std::shared_ptr<const Evidence> result;
            HANDLE snapshot = INVALID_HANDLE_VALUE;
            try {
                auto evidence = std::make_shared<Evidence>();
                evidence->pid = job->pid;
                evidence->creationTime = job->creationTime;
                snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPHEAPLIST, job->pid);
                if (snapshot == INVALID_HANDLE_VALUE) {
                    evidence->unavailable = "the OS heap inventory query failed";
                } else {
                    HEAPLIST32 item{};
                    item.dwSize = sizeof(item);
                    if (!Heap32ListFirst(snapshot, &item)) {
                        evidence->unavailable = "the OS heap inventory was unreadable";
                    } else {
                        constexpr size_t kHeapListCap = 65536;
                        for (;;) {
                            if (item.th32ProcessID != job->pid) {
                                evidence->unavailable = "the OS heap inventory owner changed";
                                break;
                            }
                            evidence->heaps.push_back(static_cast<uint64_t>(item.th32HeapID));
                            item.dwSize = sizeof(item);
                            if (!Heap32ListNext(snapshot, &item)) {
                                if (GetLastError() != ERROR_NO_MORE_FILES)
                                    evidence->unavailable = "the OS heap inventory was incomplete";
                                break;
                            }
                            if (evidence->heaps.size() >= kHeapListCap) {
                                evidence->unavailable = "the OS heap inventory reached its bounded limit";
                                break;
                            }
                        }
                    }
                }
                if (WaitForSingleObject(job->process, 0) != WAIT_TIMEOUT ||
                    GetProcessId(job->process) != job->pid ||
                    heapInventoryCreationTime(job->process) != job->creationTime)
                    evidence->unavailable = "the process ended or changed during OS heap inventory";
                std::sort(evidence->heaps.begin(), evidence->heaps.end());
                evidence->heaps.erase(std::unique(evidence->heaps.begin(), evidence->heaps.end()),
                                      evidence->heaps.end());
                result = std::move(evidence);
            } catch (...) {
                // A null completed result is an explicit unavailable result;
                // allocation failure must also release the single-worker slot.
            }
            if (snapshot != INVALID_HANDLE_VALUE) CloseHandle(snapshot);
            {
                std::lock_guard lock(job->mutex);
                job->result = std::move(result);
                job->done = true;
            }
            heapInventoryJobActive = false;
            job->ready.notify_all();
        }).detach();
    } catch (...) {
        heapInventoryJobActive = false;
        return unavailable("the OS heap inventory worker could not start");
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(250);
    std::unique_lock lock(job->mutex);
    for (;;) {
        if (cancelled()) return unavailable("OS heap inventory was cancelled");
        if (std::chrono::steady_clock::now() >= deadline)
            return unavailable("OS heap inventory exceeded 250 ms; one read-only OS query may still be pending");
        if (job->done) return job->result ? job->result :
            unavailable("the OS heap inventory worker could not produce a result");
        job->ready.wait_for(lock, std::chrono::milliseconds(10));
    }
}

void Debugger::reConcealWakeBeingDebugged() {
    if (!wakeExposedBeingDebugged_.exchange(false, std::memory_order_acq_rel)) return;
    std::lock_guard<std::mutex> lk(hProcMtx_);
    HANDLE h = static_cast<HANDLE>(hProcess_);
    if (!h) return;
    const uint8_t zero = 0;
    for (size_t i = 0; i < concealedBeingDebuggedCount_; ++i) {
        if (concealedBeingDebuggedAddrs_[i])
            (void)replaceByteIfEqual(h, concealedBeingDebuggedAddrs_[i], 1, zero);
    }
}

bool Debugger::normalizeAntiDebugEnvironment(bool deferHeapUnavailableWarning,
                    const debugger_detail::HeapInventoryEvidence* heapInventory,
                    bool allowHideBeingDebugged,
                    bool allowLaunchPebHeapFallback) {
    if (!hProcess_ || (!activeAntiDebugPolicy_.normalizePeb &&
                       !activeAntiDebugPolicy_.hideBeingDebugged &&
                       !activeAntiDebugPolicy_.normalizeProcessHeap))
        return true;

    using NtQueryInformationProcessFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    auto ntQuery = reinterpret_cast<NtQueryInformationProcessFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
    if (!ntQuery) {
        addAntiDebugWarning("NtQueryInformationProcess is unavailable; PEB normalization was skipped");
        return true; // a loader retry cannot make the debugger's own ntdll export appear
    }

    struct BasicInfo {
        PVOID reserved1;
        PVOID pebBase;
        PVOID reserved2[2];
        ULONG_PTR processId;
        PVOID reserved3;
    } bi{};
    uint64_t nativePeb = 0;
    if (ntQuery((HANDLE)hProcess_, 0, &bi, sizeof(bi), nullptr) >= 0)
        nativePeb = (uint64_t)(uintptr_t)bi.pebBase;

    uint64_t peb = 0;
    if (isWow64_.load()) {
        ULONG_PTR wowPeb = 0;
        if (ntQuery((HANDLE)hProcess_, 26, &wowPeb, sizeof(wowPeb), nullptr) >= 0) peb = wowPeb;
    } else {
        peb = nativePeb;
    }
    if (!peb) {
        if (!deferHeapUnavailableWarning)
            addAntiDebugWarning("could not locate the target PEB");
        return false;
    }

    bool complete = true;
    auto reportPatchFailure = [&](const char* label, const char* reason) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            ++antiDebugStats_.memoryFieldNormalizeFailures;
        }
        addAntiDebugWarning(std::string("could not normalize ") + label + ": " + reason);
    };
    auto patchBytes = [&](uint64_t address, const void* replacement, size_t size,
                          const char* label) -> bool {
        std::vector<uint8_t> original(size), concealed(size);
        std::memcpy(concealed.data(), replacement, size);
        if (!readRemoteExact((HANDLE)hProcess_, address, original.data(), size)) {
            reportPatchFailure(label, "read failed");
            return false;
        }
        if (const PristineMemoryPatch* prior = antiDebugPatches_.find(address)) {
            // A retry must not replace the first observation or overwrite a
            // legitimate target-side mutation made after concealment.
            if (original == prior->concealed) return true;
            reportPatchFailure(label, "target changed the field after concealment; left intact");
            return false;
        }
        if (original == concealed) return true;
        // Save pristine bytes before target mutation. On a failed write, attempt
        // immediate rollback and remove the record only after rollback succeeds.
        if (!antiDebugPatches_.remember(address, original, concealed, label)) {
            reportPatchFailure(label, "pristine-state allocation/capacity failed");
            return false;
        }
        if (!writeRemoteExact((HANDLE)hProcess_, address, concealed.data(), size)) {
            if (writeRemoteExact((HANDLE)hProcess_, address, original.data(), size))
                antiDebugPatches_.forget(address);
            reportPatchFailure(label, "write failed");
            return false;
        }
        std::lock_guard<std::mutex> lk(mtx_);
        ++antiDebugStats_.memoryFieldsNormalized;
        return true;
    };

    if (activeAntiDebugPolicy_.hideBeingDebugged && allowHideBeingDebugged) {
        auto concealBeingDebuggedAt = [&](uint64_t targetPeb, const char* label) {
            if (!targetPeb) return;
            const uint64_t addr = targetPeb + 2u;
            const uint8_t zero = 0;
            if (patchBytes(addr, &zero, sizeof(zero), label)) {
                std::lock_guard<std::mutex> lk(hProcMtx_);
                bool known = false;
                for (size_t i = 0; i < concealedBeingDebuggedCount_; ++i)
                    if (concealedBeingDebuggedAddrs_[i] == addr) known = true;
                if (!known && concealedBeingDebuggedCount_ < concealedBeingDebuggedAddrs_.size())
                    concealedBeingDebuggedAddrs_[concealedBeingDebuggedCount_++] = addr;
            } else {
                complete = false;
            }
        };
        concealBeingDebuggedAt(peb, "PEB.BeingDebugged");
        if (isWow64_.load() && nativePeb && nativePeb != peb)
            concealBeingDebuggedAt(nativePeb, "PEB64.BeingDebugged");
    }

    if (activeAntiDebugPolicy_.normalizePeb) {
        if (!activeAntiDebugPolicy_.hideBeingDebugged) {
            // Windows' standard attach/break helper may omit its INT3 when this
            // flag is clear. Leave it intact when hideBeingDebugged is not selected.
            addAntiDebugWarning(
                "PEB.BeingDebugged was left unchanged to preserve Windows initial breaks, Pause, and Detach");
        }
        const uint64_t ntGlobalAddress = peb + (isWow64_.load() ? 0x68u : 0xBCu);
        uint32_t pristine = 0;
        if (readRemoteExact((HANDLE)hProcess_, ntGlobalAddress, &pristine, sizeof(pristine))) {
            const uint32_t normalized = NormalizeNtGlobalFlag(pristine);
            complete = patchBytes(ntGlobalAddress, &normalized, sizeof(normalized),
                                  "PEB.NtGlobalFlag") && complete;
        } else {
            reportPatchFailure("PEB.NtGlobalFlag", "read failed");
            complete = false;
        }
        if (isWow64_.load() && nativePeb && nativePeb != peb) {
            const uint64_t ntGlobal64 = nativePeb + 0xBCu;
            uint32_t pristine64 = 0;
            if (readRemoteExact((HANDLE)hProcess_, ntGlobal64, &pristine64, sizeof(pristine64))) {
                const uint32_t normalized64 = NormalizeNtGlobalFlag(pristine64);
                complete = patchBytes(ntGlobal64, &normalized64, sizeof(normalized64),
                                      "PEB64.NtGlobalFlag") && complete;
            }
        }
    }

    if (activeAntiDebugPolicy_.normalizeProcessHeap) {
        // Inventory must finish while an attach target is runnable. Launches
        // already own a stopped CREATE_PROCESS event, and a late/timed-out job
        // grants no authority to this or a later debugger session. On stealth
        // launches (hideBeingDebugged), validate PEB.ProcessHeap directly against
        // the kernel-populated PEB.ProcessHeaps array once LdrpInitializeProcess
        // creates the process heap (before any TLS callback executes).
        const bool useLaunchPebFallback =
            (!heapInventory || !heapInventory->unavailable.empty()) && allowLaunchPebHeapFallback;
        if (!useLaunchPebFallback) {
            if (!heapInventory || !heapInventory->unavailable.empty()) {
                addAntiDebugWarning((heapInventory ? heapInventory->unavailable :
                    "OS heap inventory is unavailable while the launch debug event is held") +
                    std::string("; heap fields were left untouched"));
                return complete;
            }
            if (heapInventory->pid != pid_ || GetProcessId((HANDLE)hProcess_) != heapInventory->pid ||
                heapInventoryCreationTime((HANDLE)hProcess_) != heapInventory->creationTime) {
                addAntiDebugWarning("OS heap inventory belongs to a different process instance; heap fields were left untouched");
                return complete;
            }
        }
        const uint64_t heapPtrAddress = peb + (isWow64_.load() ? 0x18u : 0x30u);
        uint64_t heap = 0;
        const size_t ptrSize = isWow64_.load() ? 4u : 8u;
        if (readRemoteExact((HANDLE)hProcess_, heapPtrAddress, &heap, ptrSize) && heap) {
            if (useLaunchPebFallback) {
                uint32_t numHeaps = 0;
                uint64_t heapsArrayVa = 0;
                const uint64_t numHeapsAddr = peb + (isWow64_.load() ? 0x88u : 0xE8u);
                const uint64_t heapsArrayAddr = peb + (isWow64_.load() ? 0x90u : 0xF0u);
                bool listedInPeb = false;
                if (readRemoteExact((HANDLE)hProcess_, numHeapsAddr, &numHeaps, sizeof(numHeaps)) &&
                    numHeaps >= 1u && numHeaps <= 512u &&
                    readRemoteExact((HANDLE)hProcess_, heapsArrayAddr, &heapsArrayVa, ptrSize) &&
                    heapsArrayVa != 0) {
                    for (uint32_t hi = 0; hi < numHeaps; ++hi) {
                        uint64_t entry = 0;
                        if (!readRemoteExact((HANDLE)hProcess_, heapsArrayVa + uint64_t{hi} * ptrSize,
                                             &entry, ptrSize))
                            break;
                        if (entry == heap) {
                            listedInPeb = true;
                            break;
                        }
                    }
                }
                if (!listedInPeb) {
                    if (!deferHeapUnavailableWarning)
                        addAntiDebugWarning("PEB.ProcessHeap did not match PEB.ProcessHeaps; heap fields were left untouched");
                    return false;
                }
            } else if (!std::binary_search(heapInventory->heaps.begin(), heapInventory->heaps.end(), heap)) {
                addAntiDebugWarning("PEB.ProcessHeap did not match the OS heap list; heap fields were left untouched");
                return complete;
            }

            uint32_t signature = 0;
            const uint64_t maximumHeapFieldOffset = isWow64_.load() ? 0x48u : 0x78u;
            if (heap > UINT64_MAX - maximumHeapFieldOffset) {
                addAntiDebugWarning(
                    "process-heap field addresses overflowed; heap fields were left untouched");
                return complete;
            }
            const uint64_t signatureAddress = heap + (isWow64_.load() ? 0x08u : 0x10u);
            const uint64_t flagsAddress = heap + (isWow64_.load() ? 0x40u : 0x70u);
            const uint64_t forceAddress = heap + (isWow64_.load() ? 0x44u : 0x74u);
            MEMORY_BASIC_INFORMATION heapRegion{};
            if (VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)heap, &heapRegion,
                               sizeof(heapRegion)) != sizeof(heapRegion) ||
                heapRegion.State != MEM_COMMIT || heapRegion.Type != MEM_PRIVATE ||
                !heapRegion.AllocationBase) {
                addAntiDebugWarning(
                    "the OS-listed process heap had no committed private allocation; heap fields were left untouched");
                return complete;
            }
            const uint64_t heapAllocation =
                static_cast<uint64_t>(reinterpret_cast<uintptr_t>(heapRegion.AllocationBase));
            auto validHeapField = [&](uint64_t address, size_t bytes) {
                if (!address || !bytes || bytes > UINT64_MAX - address) return false;
                MEMORY_BASIC_INFORMATION fieldRegion{};
                if (VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)address, &fieldRegion,
                                   sizeof(fieldRegion)) != sizeof(fieldRegion) ||
                    fieldRegion.State != MEM_COMMIT || fieldRegion.Type != MEM_PRIVATE ||
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fieldRegion.AllocationBase)) !=
                        heapAllocation ||
                    (fieldRegion.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
                    return false;
                const uint64_t regionBase =
                    static_cast<uint64_t>(reinterpret_cast<uintptr_t>(fieldRegion.BaseAddress));
                const uint64_t regionSize = static_cast<uint64_t>(fieldRegion.RegionSize);
                return regionBase <= address && regionSize <= UINT64_MAX - regionBase &&
                       address + bytes <= regionBase + regionSize;
            };
            if (!validHeapField(signatureAddress, sizeof(uint32_t)) ||
                !validHeapField(flagsAddress, sizeof(uint32_t)) ||
                !validHeapField(forceAddress, sizeof(uint32_t))) {
                addAntiDebugWarning(
                    "legacy heap fields were not in one committed OS-listed heap allocation; heap fields were left untouched");
                return complete;
            }
            if (!readRemoteExact((HANDLE)hProcess_, signatureAddress, &signature, sizeof(signature)) ||
                signature != 0xEEFFEEFFu) {
                // Segment heaps (0xDDEEDDEE) and future layouts do not share legacy
                // _HEAP Flags/ForceFlags offsets. Refuse to guess and corrupt them.
                if (signature != 0xDDEEDDEEu || !useLaunchPebFallback) {
                    addAntiDebugWarning(
                        "process heap is not a validated legacy NT heap; heap fields were left untouched");
                }
                return complete;
            }
            uint32_t flags = 0;
            if (readRemoteExact((HANDLE)hProcess_, flagsAddress, &flags, sizeof(flags))) {
                const uint32_t normalized = NormalizeHeapFlags(flags);
                complete = patchBytes(flagsAddress, &normalized, sizeof(normalized),
                                      "ProcessHeap.Flags") && complete;
            } else {
                reportPatchFailure("ProcessHeap.Flags", "read failed");
                complete = false;
            }
            uint32_t forceFlags = 0;
            if (readRemoteExact((HANDLE)hProcess_, forceAddress, &forceFlags, sizeof(forceFlags))) {
                const uint32_t normalizedForceFlags = NormalizeHeapForceFlags(forceFlags);
                complete = patchBytes(forceAddress, &normalizedForceFlags,
                                      sizeof(normalizedForceFlags),
                                      "ProcessHeap.ForceFlags") && complete;
            } else {
                reportPatchFailure("ProcessHeap.ForceFlags", "read failed");
                complete = false;
            }
        } else {
            if (!deferHeapUnavailableWarning)
                addAntiDebugWarning("could not read the process-heap pointer after the loader breakpoint");
            return false;
        }
    }
    return complete;
}

void Debugger::armAntiDebugForImage(uint64_t base, uint64_t size, bool mainImage,
                                    const std::string& moduleName,
                                    const std::string& modulePath,
                                    bool modulePathTrusted,
                                    uint64_t moduleGen) {
    if (!hProcess_ || !activeAntiDebugPolicy_.enabled() || !base)
        return;
    IMAGE_DOS_HEADER architectureDos{};
    uint32_t architectureSignature = 0;
    IMAGE_FILE_HEADER architectureFile{};
    uint16_t architectureMagic = 0;
    if (!readRemoteExact((HANDLE)hProcess_, base, &architectureDos, sizeof(architectureDos)) ||
        architectureDos.e_magic != IMAGE_DOS_SIGNATURE || architectureDos.e_lfanew <= 0 ||
        architectureDos.e_lfanew > 0x100000 ||
        !readRemoteExact((HANDLE)hProcess_, base + architectureDos.e_lfanew,
                         &architectureSignature, sizeof(architectureSignature)) ||
        architectureSignature != IMAGE_NT_SIGNATURE ||
        !readRemoteExact((HANDLE)hProcess_, base + architectureDos.e_lfanew + 4,
                         &architectureFile, sizeof(architectureFile)) ||
        !readRemoteExact((HANDLE)hProcess_, base + architectureDos.e_lfanew + 24,
                         &architectureMagic, sizeof(architectureMagic)))
        return;
    // A WOW64 debug session reports both its 32-bit image set and native 64-bit
    // support modules.  Only instrument the architecture represented by ctxReadFull;
    // otherwise an event in the native transition layer would be emulated with the
    // wrong registers/calling convention.
    if ((isWow64_.load() &&
         (architectureMagic != IMAGE_NT_OPTIONAL_HDR32_MAGIC ||
          architectureFile.Machine != IMAGE_FILE_MACHINE_I386)) ||
        (!isWow64_.load() &&
         (architectureMagic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
          architectureFile.Machine != IMAGE_FILE_MACHINE_AMD64)))
        return;
    std::string lower = moduleName;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    // moduleName is the basename derived from the loader's trusted file handle.
    // Require an exact match: suffix matching would instrument evilntdll.dll.
    // Protectors like VMProtect also map temporary secondary SEC_IMAGE views of
    // C:\Windows\System32\ntdll.dll via NtMapViewOfSection to inspect clean bytes:
    // lock onto the primary KnownDlls ntdll mapping so secondary views never
    // overwrite antiDebugNtdllBase_ or kiUserExceptionDispatcherVa_.
    const uint64_t localSystemNtdllBase = !isWow64_.load()
        ? reinterpret_cast<uint64_t>(GetModuleHandleW(L"ntdll.dll"))
        : 0;
    const bool ntdllPathMatch = modulePathTrusted && lower == "ntdll.dll" &&
                                isTrustedSystemNtdllPath(modulePath, isWow64_.load());
    const bool ntdll = ntdllPathMatch &&
                       (antiDebugNtdllBase_ == 0 || antiDebugNtdllBase_ == base) &&
                       (isWow64_.load() || !localSystemNtdllBase || base == localSystemNtdllBase);

    // Byte-clean direct-syscall (`0F 05`) guarding operates without writing any
    // 0xCC bytes into ntdll.dll or target code, so it runs even when
    // preserveCodeIntegrity is enabled.
    if (!isWow64_.load() && activeAntiDebugPolicy_.usesDirectSyscallMediation()) {
        // Pre-existing ThreadHideFromDebugger threads cannot tolerate process-wide NX
        // page demotion, whereas per-thread DR0-DR3 installation skips hidden threads
        // individually so normal threads retain full ntdll syscall concealment.
        const size_t hiddenThreads = countHiddenFromDebuggerThreads();
        if (ntdll) {
            populateDirectSyscallSsns(base, size);
            if (activeAntiDebugPolicy_.byteCleanNtdllDrHooks &&
                !activeAntiDebugPolicy_.requiresNtdllHooks()) {
                prepareByteCleanNtdllSyscallDrs(base, size, moduleGen);
                armByteCleanNtdllSyscallDrs();
            }
        }
        if (mainImage) {
            antiDebugMainImageBase_ = base;
            antiDebugMainImageSize_ = size;
            antiDebugMainImageGen_ = moduleGen;
            armPinnedDirectSyscallsForMainImage(base, size, moduleGen);
            if (hiddenThreads > 0) {
                addAntiDebugWarning(
                    std::to_string(hiddenThreads) +
                    " thread(s) already had ThreadHideFromDebugger set before attach; skipped NX page demotion and left DR7 disabled on hidden thread(s) while keeping ntdll syscall DRs active on normal threads");
            } else if (activeAntiDebugPolicy_.interceptDirectSyscalls) {
                armDirectSyscallGuardForMainImage(base, size, moduleGen);
            }
            armVirtualPatchDrsForMainImage(base, size, moduleGen);
            if (activeAntiDebugPolicy_.byteCleanNtdllDrHooks &&
                !activeAntiDebugPolicy_.requiresNtdllHooks()) {
                armByteCleanNtdllSyscallDrs();
            }
        }
    } else if (isWow64_.load()) {
        if (ntdll && activeAntiDebugPolicy_.byteCleanNtdllDrHooks &&
            !activeAntiDebugPolicy_.requiresNtdllHooks()) {
            prepareByteCleanNtdllSyscallDrs(base, size, moduleGen);
            armByteCleanNtdllSyscallDrs();
        }
        if (mainImage) {
            antiDebugMainImageBase_ = base;
            antiDebugMainImageSize_ = size;
            antiDebugMainImageGen_ = moduleGen;
            if (!activeAntiDebugPolicy_.virtualPatchRules.empty())
                armVirtualPatchDrsForMainImage(base, size, moduleGen);
            if (activeAntiDebugPolicy_.byteCleanNtdllDrHooks &&
                !activeAntiDebugPolicy_.requiresNtdllHooks()) {
                armByteCleanNtdllSyscallDrs();
            }
        }
    }

    if (activeAntiDebugPolicy_.preserveCodeIntegrity)
        return;
    if (antiDebugCallHooksAllowed_ && activeAntiDebugPolicy_.requiresNtdllHooks() &&
        lower == "ntdll.dll" && !ntdll) {
        addAntiDebugWarning(modulePathTrusted
            ? "an ntdll-like module was not at the trusted system path; call concealment was skipped"
            : "ntdll loaded without a canonical loader-file path; call concealment was skipped");
    }
    std::vector<uint64_t> trustedFunctionRoots;

    if (ntdll && antiDebugCallHooksAllowed_) {
        const struct Hook { const char* name; AntiTrapKind kind; bool enabled; } hooks[] = {
            { "NtQueryInformationProcess", AntiTrapKind::QueryProcess,
              activeAntiDebugPolicy_.hideProcessDebugQueries },
            { "NtQuerySystemInformation", AntiTrapKind::QuerySystem,
              activeAntiDebugPolicy_.hideKernelDebuggerQuery },
            { "NtQueryInformationThread", AntiTrapKind::QueryThread,
              activeAntiDebugPolicy_.acceptThreadHideRequests },
            { "NtSetInformationThread", AntiTrapKind::SetThread,
              activeAntiDebugPolicy_.acceptThreadHideRequests },
            { "NtClose", AntiTrapKind::CloseHandle,
              activeAntiDebugPolicy_.neutralizeInvalidHandleClose },
            { "NtGetContextThread", AntiTrapKind::GetContext,
              activeAntiDebugPolicy_.maskDebugRegisters },
            { "NtSetContextThread", AntiTrapKind::SetContext,
              activeAntiDebugPolicy_.maskDebugRegisters },
            { "NtQueryPerformanceCounter", AntiTrapKind::QueryPerformanceCounter,
              activeAntiDebugPolicy_.syntheticClock },
            { "NtQuerySystemTime", AntiTrapKind::QuerySystemTime,
              activeAntiDebugPolicy_.syntheticClock },
        };
        for (const Hook& hook : hooks) {
            if (!hook.enabled) continue;
            const uint64_t va = resolveMappedExport(base, size, hook.name);
            if (va) trustedFunctionRoots.push_back(va); // exact trusted ntdll function export
            if (!va || !installAntiTrap(va, hook.kind, 1, base, size)) {
                addAntiDebugWarning(std::string("could not arm ") + hook.name);
            }
        }
    }

    const bool scanTsc = activeAntiDebugPolicy_.rdtsc == RdtscInterception::AllExecutableImages ||
                         (mainImage && activeAntiDebugPolicy_.rdtsc == RdtscInterception::MainExecutable);
    if (!scanTsc) return;
    if (!size || size > UINT64_MAX - base) {
        addAntiDebugWarning("RDTSC discovery skipped an image with an invalid mapped extent");
        return;
    }
    if (!antiDebugRdtscBudgetRemaining_) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            antiDebugStats_.rdtscDiscoveryBudgetExhausted = true;
            ++antiDebugStats_.rdtscDiscoveryImagesCapped;
            antiDebugStats_.rdtscDiscoveryBudgetRemaining = 0;
        }
        addAntiDebugWarning(
            "session RDTSC discovery budget exhausted; additional images are not covered");
        return;
    }
    const size_t imageBudget = (std::min)(kAntiDebugRdtscPerImageBudget,
                                          antiDebugRdtscBudgetRemaining_);

    IMAGE_DOS_HEADER dos{};
    uint32_t signature = 0;
    IMAGE_FILE_HEADER file{};
    if (!readRemoteExact((HANDLE)hProcess_, base, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000 ||
        !readRemoteExact((HANDLE)hProcess_, base + dos.e_lfanew, &signature, 4) ||
        signature != IMAGE_NT_SIGNATURE ||
        !readRemoteExact((HANDLE)hProcess_, base + dos.e_lfanew + 4, &file, sizeof(file)) ||
        !file.NumberOfSections || file.NumberOfSections > 96)
        return;
    const uint64_t ntOffset = static_cast<uint32_t>(dos.e_lfanew);
    const uint64_t optionalOffset = ntOffset + 24;
    if (optionalOffset > size || file.SizeOfOptionalHeader > size - optionalOffset)
        return;
    const uint64_t sectionsOffset = optionalOffset + file.SizeOfOptionalHeader;
    const uint64_t sectionBytes = uint64_t{file.NumberOfSections} * sizeof(IMAGE_SECTION_HEADER);
    if (sectionsOffset > size || sectionBytes > size - sectionsOffset) return;
    const uint64_t sectionsAt = base + sectionsOffset;
    std::vector<IMAGE_SECTION_HEADER> sections(file.NumberOfSections);
    if (!readRemoteExact((HANDLE)hProcess_, sectionsAt, sections.data(),
                         sections.size() * sizeof(IMAGE_SECTION_HEADER)))
        return;

    struct ExecRange { uint64_t begin = 0, end = 0; };
    std::vector<ExecRange> executable;
    executable.reserve(sections.size());
    for (const auto& section : sections) {
        if (!(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t span = std::max<uint32_t>(section.Misc.VirtualSize, section.SizeOfRawData);
        if (size && section.VirtualAddress >= size) continue;
        if (size) span = std::min<uint64_t>(span, size - section.VirtualAddress);
        if (!span || base > UINT64_MAX - section.VirtualAddress) continue;
        const uint64_t begin = base + section.VirtualAddress;
        if (span > UINT64_MAX - begin) continue;
        executable.push_back({ begin, begin + span });
    }
    auto isExecutable = [&](uint64_t va) {
        for (const ExecRange& range : executable)
            if (va >= range.begin && va < range.end) return true;
        return false;
    };
    auto isExecutableExtent = [&](uint64_t begin, uint64_t end) {
        if (begin >= end) return false;
        for (const ExecRange& range : executable)
            if (begin >= range.begin && end <= range.end) return true;
        return false;
    };
    if (executable.empty()) return;

    // Seed recursive descent only from loader-proven entry points: the image
    // AddressOfEntryPoint, x64 unwind-function starts, and exact trusted ntdll
    // function exports used above. Never linearly sweep an
    // executable section: packed images commonly mix data/padding with code, and
    // treating a coincidental 0F 31 as an instruction would corrupt the target.
    std::vector<uint64_t> work;
    uint32_t entryRva = 0;
    if (readRemoteExact((HANDLE)hProcess_, base + dos.e_lfanew + 24 + 16,
                        &entryRva, sizeof(entryRva)) && entryRva &&
        base <= UINT64_MAX - entryRva && isExecutable(base + entryRva))
        work.push_back(base + entryRva);
    for (uint64_t root : trustedFunctionRoots)
        if (isExecutable(root)) work.push_back(root);

    const uint64_t dataDirectoryOffset =
        architectureMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? 112u : 96u;
    const uint64_t numberOfDirectoriesOffset =
        architectureMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC ? 108u : 92u;
    uint32_t numberOfDirectories = 0;
    const bool exceptionDirectoryPresent =
        file.SizeOfOptionalHeader >= dataDirectoryOffset + 4 * 8 &&
        file.SizeOfOptionalHeader >= numberOfDirectoriesOffset + sizeof(uint32_t) &&
        readRemoteExact((HANDLE)hProcess_, base + optionalOffset + numberOfDirectoriesOffset,
                        &numberOfDirectories, sizeof(numberOfDirectories)) &&
        numberOfDirectories >= 4;
    const uint64_t dataDirectory = base + optionalOffset + dataDirectoryOffset;
    uint32_t exceptionRva = 0, exceptionSize = 0;
    if (architectureMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC && exceptionDirectoryPresent &&
        readRemoteExact((HANDLE)hProcess_, dataDirectory + 3 * 8, &exceptionRva, 4) &&
        readRemoteExact((HANDLE)hProcess_, dataDirectory + 3 * 8 + 4, &exceptionSize, 4) &&
        exceptionRva && exceptionSize >= sizeof(RUNTIME_FUNCTION) &&
        exceptionSize % sizeof(RUNTIME_FUNCTION) == 0 &&
        (!size || (exceptionRva < size && exceptionSize <= size - exceptionRva)) &&
        exceptionSize / sizeof(RUNTIME_FUNCTION) <= 65536) {
        const size_t count = std::min<size_t>(exceptionSize / sizeof(RUNTIME_FUNCTION), imageBudget);
        std::vector<RUNTIME_FUNCTION> functions(count);
        if (readRemoteExact((HANDLE)hProcess_, base + exceptionRva,
                            functions.data(), functions.size() * sizeof(RUNTIME_FUNCTION))) {
            for (const RUNTIME_FUNCTION& function : functions) {
                if (!function.BeginAddress || function.BeginAddress >= function.EndAddress ||
                    function.EndAddress > size || !function.UnwindData ||
                    (function.UnwindData & 3u) != 0 || function.UnwindData > size - 4)
                    continue;
                const uint64_t begin = base + function.BeginAddress;
                const uint64_t end = base + function.EndAddress;
                if (!isExecutableExtent(begin, end)) continue;
                uint8_t unwindHeader[4]{};
                if (!readRemoteExact((HANDLE)hProcess_, base + function.UnwindData,
                                     unwindHeader, sizeof(unwindHeader)))
                    continue;
                const uint8_t unwindVersion = unwindHeader[0] & 0x7u;
                const uint8_t unwindFlags = unwindHeader[0] >> 3;
                const uint8_t prologSize = unwindHeader[1];
                const uint8_t codeCount = unwindHeader[2];
                if ((unwindVersion != 1 && unwindVersion != 2) ||
                    (unwindFlags != 0 && unwindFlags != 1 &&
                     unwindFlags != 2 && unwindFlags != 4) ||
                    prologSize > function.EndAddress - function.BeginAddress)
                    continue;
                const uint64_t alignedCodeCount = (uint64_t{codeCount} + 1u) & ~uint64_t{1};
                const uint64_t tailOffset = 4u + alignedCodeCount * 2u;
                if (tailOffset > size - function.UnwindData) continue;
                uint8_t unwindCodes[512]{};
                const size_t unwindCodeBytes = static_cast<size_t>(alignedCodeCount * 2u);
                if (unwindCodeBytes &&
                    !readRemoteExact((HANDLE)hProcess_, base + function.UnwindData + 4,
                                     unwindCodes, unwindCodeBytes))
                    continue;
                const uint64_t tailRva = uint64_t{function.UnwindData} + tailOffset;
                if (unwindFlags == 4) {
                    if (tailRva > size || sizeof(RUNTIME_FUNCTION) > size - tailRva) continue;
                    RUNTIME_FUNCTION chained{};
                    if (!readRemoteExact((HANDLE)hProcess_, base + tailRva,
                                         &chained, sizeof(chained)) ||
                        !chained.BeginAddress || chained.BeginAddress >= chained.EndAddress ||
                        chained.EndAddress > size || !chained.UnwindData ||
                        (chained.UnwindData & 3u) != 0 || chained.UnwindData > size - 4 ||
                        !isExecutableExtent(base + chained.BeginAddress,
                                            base + chained.EndAddress))
                        continue;
                } else if (unwindFlags == 1 || unwindFlags == 2) {
                    if (tailRva > size || sizeof(uint32_t) > size - tailRva) continue;
                    uint32_t handlerRva = 0;
                    if (!readRemoteExact((HANDLE)hProcess_, base + tailRva,
                                         &handlerRva, sizeof(handlerRva)) ||
                        !handlerRva || handlerRva >= size ||
                        !isExecutable(base + handlerRva))
                        continue;
                }
                work.push_back(begin);
            }
        }
    }

    constexpr size_t kTrapCap = 4096;
    IDisassembler* decoder = isWow64_.load() ? ownDis32_.get() : ownDis_.get();
    std::unordered_set<uint64_t> visited;
    visited.reserve(std::min<size_t>(imageBudget, work.size() * 64 + 256));
    size_t cursor = 0;
    size_t consumed = 0;
    bool trapCapHit = false;
    while (decoder && !trapCapHit && cursor < work.size() && visited.size() < imageBudget) {
        uint64_t pc = work[cursor++];
        while (!trapCapHit && isExecutable(pc) && visited.size() < imageBudget) {
            if (!visited.insert(pc).second) break;
            ++consumed;
            --antiDebugRdtscBudgetRemaining_;
            uint8_t bytes[16]{};
            const size_t got = readMemoryMasked(pc, bytes, sizeof(bytes));
            Instruction ins;
            if (!got || !decoder->decodeOne(bytes, got, pc, ins) || !ins.length || ins.length > 15)
                break; // no heuristic byte-by-byte resynchronization
            if (ins.mnemonic == "rdtsc" || ins.mnemonic == "rdtscp") {
                size_t trapCount = 0;
                { std::lock_guard<std::mutex> lk(mtx_); trapCount = antiTraps_.size(); }
                if (trapCount >= kTrapCap) {
                    addAntiDebugWarning(
                        "RDTSC trap cap reached; remaining sites are not covered");
                    trapCapHit = true;
                    antiDebugRdtscBudgetRemaining_ = 0; // no useful future discovery work remains
                    break;
                }
                installAntiTrap(ins.address,
                    ins.mnemonic == "rdtscp" ? AntiTrapKind::Rdtscp : AntiTrapKind::Rdtsc,
                    static_cast<uint8_t>(ins.length), base, size);
            }
            const uint64_t next = pc <= UINT64_MAX - ins.length ? pc + ins.length : 0;
            if (ins.isCall) {
                if (HasBranchTarget(ins) && isExecutable(ins.branchTarget))
                    work.push_back(ins.branchTarget);
                if (!next) break;
                pc = next;
                continue;
            }
            if (ins.isRet) break;
            if (ins.isBranch) {
                if (HasBranchTarget(ins) && isExecutable(ins.branchTarget))
                    work.push_back(ins.branchTarget);
                // Only a direct/indirect unconditional jump has no fallthrough.
                if (ins.mnemonic == "jmp" || ins.mnemonic == "ljmp") break;
            }
            if (!next) break;
            pc = next;
        }
    }
    const bool imageCapped = visited.size() >= imageBudget;
    const bool sessionExhausted = antiDebugRdtscBudgetRemaining_ == 0;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.rdtscDiscoveryInstructions += consumed;
        if (imageCapped) ++antiDebugStats_.rdtscDiscoveryImagesCapped;
        if (sessionExhausted) antiDebugStats_.rdtscDiscoveryBudgetExhausted = true;
        antiDebugStats_.rdtscDiscoveryBudgetRemaining = antiDebugRdtscBudgetRemaining_;
    }
    if (imageCapped)
        addAntiDebugWarning(
            "per-image reachable RDTSC discovery cap reached; undiscovered sites were skipped");
    if (sessionExhausted)
        addAntiDebugWarning(
            "session RDTSC discovery budget exhausted; additional images are not covered");
}

bool Debugger::handleAntiTrap(uint64_t va, uint32_t tid) {
    AntiTrap trap;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = antiTraps_.find(va);
        if (it == antiTraps_.end()) return false;
        trap = it->second;
    }
    return handleAntiTrapDescriptor(va, trap, tid);
}

bool Debugger::handleAntiTrapDescriptor(uint64_t va, const AntiTrap& trap, uint32_t tid) {
    auto thread = threads_.find(tid);
    if (thread == threads_.end()) return false;
    Registers regs;
    if (!ctxReadFull(thread->second, regs)) return false;
    HANDLE hp = (HANDLE)hProcess_;
    const bool wow64 = isWow64_.load();
    const size_t ptrSize = wow64 ? 4u : 8u;
    size_t x86StackArgumentBytes = 0;

    auto argument = [&](size_t index, uint64_t& value) -> bool {
        value = 0;
        if (!wow64) {
            if (index == 0) { value = regs.rcx; return true; }
            if (index == 1) { value = regs.rdx; return true; }
            if (index == 2) { value = regs.r8;  return true; }
            if (index == 3) { value = regs.r9;  return true; }
            return readRemoteExact(hp, regs.rsp + 0x28 + (index - 4) * 8, &value, 8);
        }
        uint32_t value32 = 0;
        if (!readRemoteExact(hp, regs.rsp + 4 + index * 4, &value32, 4)) return false;
        value = value32;
        return true;
    };
    auto returnAddress = [&]() -> uint64_t {
        uint64_t result = 0;
        return readRemoteExact(hp, regs.rsp, &result, ptrSize) ? result : 0;
    };
    auto skipFunction = [&](uint32_t status) -> bool {
        const uint64_t ret = returnAddress();
        if (!ret) return false;
        regs.rax = status; // NTSTATUS is returned through EAX (zero-extended on x64)
        regs.rip = ret;
        regs.rsp += ptrSize + (wow64 ? x86StackArgumentBytes : 0);
        return ctxWriteFull(thread->second, regs);
    };
    auto writeDecision = [&](const AntiDebugDecision& decision, uint64_t output) -> bool {
        switch (decision.output) {
            case AntiDebugOutput::None: return true;
            case AntiDebugOutput::ZeroPointer: {
                const uint64_t zero = 0;
                return output && writeRemoteExact(hp, output, &zero, ptrSize);
            }
            case AntiDebugOutput::OneU32: {
                const uint32_t one = 1;
                return output && writeRemoteExact(hp, output, &one, sizeof(one));
            }
            case AntiDebugOutput::KernelDebuggerInfo: {
                const uint8_t value[2] = { 0, 1 };
                return output && writeRemoteExact(hp, output, value, sizeof(value));
            }
            case AntiDebugOutput::FalseByte: {
                const uint8_t zero = 0;
                return output && writeRemoteExact(hp, output, &zero, sizeof(zero));
            }
            case AntiDebugOutput::ZeroThreeBytes: {
                const uint8_t zero3[3] = { 0, 0, 0 };
                return output && writeRemoteExact(hp, output, zero3, sizeof(zero3));
            }
        }
        return false;
    };
    auto publishConcealed = [&](uint64_t AntiDebugSessionStats::*counter) {
        std::lock_guard<std::mutex> lk(mtx_);
        ++(antiDebugStats_.*counter);
    };

    if (trap.kind == AntiTrapKind::Rdtsc || trap.kind == AntiTrapKind::Rdtscp) {
        const bool rdtscp = trap.kind == AntiTrapKind::Rdtscp;
        const RdtscValue value = antiDebugClock_.nextTsc(rdtscp);
        regs.rax = value.eax;
        regs.rdx = value.edx;
        if (rdtscp) regs.rcx = value.ecx;
        regs.rip = va + trap.instructionLength;
        if (!ctxWriteFull(thread->second, regs)) return false;
        publishConcealed(&AntiDebugSessionStats::rdtscInstructionsEmulated);
        return true;
    }

    // The target may enable CET after CREATE_PROCESS. Re-check immediately
    // before every synthetic function return; on change, fail open through the
    // original ntdll instruction instead of risking shadow-stack divergence.
    if (!verifyAntiDebugSyntheticReturns()) return false;

    AntiDebugCall call = AntiDebugCall::NtQueryInformationProcess;
    const size_t requiredArguments = [&]() -> size_t {
        switch (trap.kind) {
            case AntiTrapKind::QueryProcess:
            case AntiTrapKind::QueryThread: return 5;
            case AntiTrapKind::QuerySystem:
            case AntiTrapKind::SetThread: return 4;
            case AntiTrapKind::GetContext:
            case AntiTrapKind::SetContext:
            case AntiTrapKind::QueryPerformanceCounter: return 2;
            case AntiTrapKind::CloseHandle:
            case AntiTrapKind::QuerySystemTime: return 1;
            case AntiTrapKind::Rdtsc:
            case AntiTrapKind::Rdtscp: return 0;
        }
        return 0;
    }();
    uint64_t args[5]{};
    for (size_t i = 0; i < requiredArguments; ++i) {
        // In WOW64 every argument is stack-backed. Never turn an unreadable
        // stack into plausible zero values (notably a false invalid NtClose).
        if (!argument(i, args[i])) return false;
    }
    const uint64_t arg0 = args[0], arg1 = args[1], arg2 = args[2];
    const uint64_t arg3 = args[3], arg4 = args[4];
    uint32_t infoClass = 0;
    size_t outputLength = 0;
    uint64_t output = 0;
    bool invalidHandle = false;
    bool sameTargetHandle = true;
    bool informationBufferPresent = true;
    const uint64_t currentProcess = wow64 ? 0xFFFFFFFFu : UINT64_MAX;
    const uint64_t currentThread = wow64 ? 0xFFFFFFFEu : UINT64_MAX - 1;
    using CompareObjectHandlesFn = BOOL (WINAPI*)(HANDLE, HANDLE);
    auto compareObjectHandles = reinterpret_cast<CompareObjectHandlesFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CompareObjectHandles"));
    if (!compareObjectHandles) {
        compareObjectHandles = reinterpret_cast<CompareObjectHandlesFn>(
            GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles"));
    }
    auto sameProcessHandle = [&](uint64_t raw) -> bool {
        if (raw == currentProcess) return true;
        if (!raw) return false;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(hp, (HANDLE)(uintptr_t)raw, GetCurrentProcess(), &duplicate,
                             0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        const bool sameObject = compareObjectHandles &&
                                compareObjectHandles(duplicate, (HANDLE)hProcess_) != FALSE;
        const DWORD owner = sameObject ? pid_ : GetProcessId(duplicate);
        CloseHandle(duplicate);
        return owner != 0 && owner == pid_;
    };
    auto sameThreadHandle = [&](uint64_t raw) -> bool {
        if (raw == currentThread) return true;
        if (!raw) return false;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(hp, (HANDLE)(uintptr_t)raw, GetCurrentProcess(), &duplicate,
                             0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        bool sameObject = false;
        if (compareObjectHandles) {
            for (const auto& [knownTid, knownHandle] : threads_) {
                (void)knownTid;
                if (compareObjectHandles(duplicate, (HANDLE)knownHandle)) {
                    sameObject = true;
                    break;
                }
            }
        }
        const DWORD owner = sameObject ? pid_ : GetProcessIdOfThread(duplicate);
        CloseHandle(duplicate);
        return owner != 0 && owner == pid_;
    };
    switch (trap.kind) {
        case AntiTrapKind::QueryProcess:
            call = AntiDebugCall::NtQueryInformationProcess;
            infoClass = static_cast<uint32_t>(arg1); output = arg2; outputLength = static_cast<size_t>(arg3);
            sameTargetHandle = sameProcessHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiTrapKind::QuerySystem:
            call = AntiDebugCall::NtQuerySystemInformation;
            infoClass = static_cast<uint32_t>(arg0); output = arg1; outputLength = static_cast<size_t>(arg2);
            informationBufferPresent = output != 0;
            break;
        case AntiTrapKind::QueryThread:
            call = AntiDebugCall::NtQueryInformationThread;
            infoClass = static_cast<uint32_t>(arg1); output = arg2; outputLength = static_cast<size_t>(arg3);
            sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiTrapKind::SetThread:
            call = AntiDebugCall::NtSetInformationThread;
            infoClass = static_cast<uint32_t>(arg1);
            output = arg2;
            outputLength = static_cast<size_t>(arg3);
            sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiTrapKind::CloseHandle: {
            call = AntiDebugCall::NtClose;
            if (arg0 != currentProcess && arg0 != currentThread) {
                HANDLE duplicate = nullptr;
                if (!arg0) invalidHandle = true;
                else if (DuplicateHandle(hp, (HANDLE)(uintptr_t)arg0, GetCurrentProcess(), &duplicate,
                                         0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    CloseHandle(duplicate);
                } else {
                    invalidHandle = GetLastError() == ERROR_INVALID_HANDLE;
                }
            }
            break;
        }
        case AntiTrapKind::GetContext:
            call = AntiDebugCall::NtGetContextThread;
            sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = arg1 != 0;
            break;
        case AntiTrapKind::SetContext:
            call = AntiDebugCall::NtSetContextThread;
            sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = arg1 != 0;
            break;
        case AntiTrapKind::QueryPerformanceCounter: call = AntiDebugCall::NtQueryPerformanceCounter; break;
        case AntiTrapKind::QuerySystemTime: call = AntiDebugCall::NtQuerySystemTime; break;
        case AntiTrapKind::Rdtsc:
        case AntiTrapKind::Rdtscp: break;
    }
    const AntiDebugDecision decision = DecideAntiDebugCall(activeAntiDebugPolicy_, call,
                                                            infoClass, outputLength,
                                                            invalidHandle, ptrSize,
                                                            sameTargetHandle,
                                                            informationBufferPresent);
    x86StackArgumentBytes = AntiDebugX86StackArgumentBytes(call);
    if (!decision.intercept && wow64 &&
        trap.kind == AntiTrapKind::QueryProcess && infoClass == 0u &&
        activeAntiDebugPolicy_.hideProcessDebugQueries &&
        sessionIsLaunch_ && antiDebugExplorerPid_ != 0 &&
        sameTargetHandle && informationBufferPresent && outputLength == 24u &&
        returnAddress()) {
        using NtQueryInformationProcessFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        if (auto ntQuery = reinterpret_cast<NtQueryInformationProcessFn>(
                GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"))) {
            struct NativePbi {
                LONG_PTR exitStatus;
                PVOID    pebBase;
                ULONG_PTR affinityMask;
                LONG_PTR basePriority;
                ULONG_PTR uniqueProcessId;
                ULONG_PTR inheritedFromPid;
            } pbi{};
            ULONG_PTR wowPeb = 0;
            if (ntQuery(hp, 0, &pbi, sizeof(pbi), nullptr) >= 0 &&
                ntQuery(hp, 26, &wowPeb, sizeof(wowPeb), nullptr) >= 0 && wowPeb != 0) {
                uint32_t parentPid32 = static_cast<uint32_t>(pbi.inheritedFromPid);
                if (parentPid32 == GetCurrentProcessId())
                    parentPid32 = antiDebugExplorerPid_;
                struct WowPbi32 {
                    uint32_t exitStatus;
                    uint32_t pebBaseAddress;
                    uint32_t affinityMask;
                    uint32_t basePriority;
                    uint32_t uniqueProcessId;
                    uint32_t inheritedFromUniqueProcessId;
                } out32{
                    static_cast<uint32_t>(pbi.exitStatus),
                    static_cast<uint32_t>(wowPeb),
                    static_cast<uint32_t>(pbi.affinityMask),
                    static_cast<uint32_t>(pbi.basePriority),
                    static_cast<uint32_t>(pbi.uniqueProcessId),
                    parentPid32
                };
                if (writeRemoteExact(hp, output, &out32, sizeof(out32))) {
                    const uint32_t retLen32 = sizeof(out32);
                    if (!arg4 || writeRemoteExact(hp, arg4, &retLen32, sizeof(retLen32))) {
                        if (skipFunction(0)) {
                            publishConcealed(&AntiDebugSessionStats::queryCallsConcealed);
                            return true;
                        }
                    }
                }
            }
        }
    }
    if (!decision.intercept || !returnAddress()) return false;

    if (trap.kind == AntiTrapKind::GetContext || trap.kind == AntiTrapKind::SetContext) {
        const uint64_t rawHandle = arg0;
        HANDLE target = nullptr, duplicate = nullptr;
        bool targetsEventThread = false;
        if (rawHandle == currentThread) {
            target = (HANDLE)thread->second;
            targetsEventThread = true;
        } else if (DuplicateHandle(hp, (HANDLE)(uintptr_t)rawHandle, GetCurrentProcess(), &duplicate,
                                   0, FALSE, DUPLICATE_SAME_ACCESS)) {
            target = duplicate;
            targetsEventThread = compareObjectHandles
                ? compareObjectHandles(duplicate, (HANDLE)thread->second) != FALSE
                : GetThreadId(duplicate) == tid;
        }
        bool mediated = false;
        if(target&&trap.kind==AntiTrapKind::SetContext) {
            bool owned=false;
            {std::lock_guard lock(mtx_);owned=hardwareThreadIdentityLocked(target).has_value();}
            if(!owned) {
                // The debuggee's call may have its own authority over a foreign
                // thread. Pass that call through; never apply our DR table to
                // a handle outside the event-owned thread inventory.
                if(duplicate)CloseHandle(duplicate);
                return false;
            }
        }
        if (target && arg1) {
            if (wow64) {
                WOW64_CONTEXT context{};
                if (readRemoteExact(hp, arg1, &context, sizeof(context))) {
                    if (trap.kind == AntiTrapKind::GetContext) {
                        if (Wow64GetThreadContext(target, &context)) {
                            context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
                            context.Dr6 = context.Dr7 = 0;
                            mediated = writeRemoteExact(hp, arg1, &context, sizeof(context));
                        }
                    } else {
                        if (!CanMediateSetContext(targetsEventThread, context.ContextFlags)) {
                            addAntiDebugWarning(
                                "self NtSetContextThread requested non-DR groups; call passed through to preserve semantics");
                        } else {
                            context.ContextFlags &= ~DWORD{0x10}; // DEBUG_REGISTERS group only
                            const DWORD groups = context.ContextFlags & 0xFFFFu;
                            mediated = !groups || Wow64SetThreadContext(target, &context) != 0;
                            if (mediated && !applyHwToThread(target))
                                recordExecutionFailure("anti-debug hardware reapply failed; original-thread repair retained");
                        }
                    }
                }
            } else {
                CONTEXT context{};
                if (readRemoteExact(hp, arg1, &context, sizeof(context))) {
                    if (trap.kind == AntiTrapKind::GetContext) {
                        if (GetThreadContext(target, &context)) {
                            context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
                            context.Dr6 = context.Dr7 = 0;
                            mediated = writeRemoteExact(hp, arg1, &context, sizeof(context));
                        }
                    } else {
                        if (!CanMediateSetContext(targetsEventThread, context.ContextFlags)) {
                            addAntiDebugWarning(
                                "self NtSetContextThread requested non-DR groups; call passed through to preserve semantics");
                        } else {
                            context.ContextFlags &= ~DWORD{0x10};
                            const DWORD groups = context.ContextFlags & 0xFFFFu;
                            mediated = !groups || SetThreadContext(target, &context) != 0;
                            if (mediated && !applyHwToThread(target))
                                recordExecutionFailure("anti-debug hardware reapply failed; original-thread repair retained");
                        }
                    }
                }
            }
        }
        if (duplicate) CloseHandle(duplicate);
        if (!mediated || !skipFunction(0)) return false;
        publishConcealed(&AntiDebugSessionStats::contextCallsMediated);
        return true;
    }

    if (trap.kind == AntiTrapKind::QueryPerformanceCounter) {
        const int64_t counter = static_cast<int64_t>(antiDebugClock_.nextQpc());
        const int64_t frequency = static_cast<int64_t>(antiDebugClock_.qpcFrequency());
        if (!arg0 || !writeRemoteExact(hp, arg0, &counter, sizeof(counter)) ||
            (arg1 && !writeRemoteExact(hp, arg1, &frequency, sizeof(frequency))) ||
            !skipFunction(0))
            return false;
        publishConcealed(&AntiDebugSessionStats::clockCallsSynthesized);
        return true;
    }
    if (trap.kind == AntiTrapKind::QuerySystemTime) {
        const int64_t time = static_cast<int64_t>(antiDebugClock_.nextSystemTime100ns());
        if (!arg0 || !writeRemoteExact(hp, arg0, &time, sizeof(time)) || !skipFunction(0)) return false;
        publishConcealed(&AntiDebugSessionStats::clockCallsSynthesized);
        return true;
    }

    if (!writeDecision(decision, output)) return false;
    // ReturnLength is arg4 for process/thread queries and arg3 for system queries.
    uint64_t returnLength = 0;
    if (trap.kind == AntiTrapKind::QueryProcess || trap.kind == AntiTrapKind::QueryThread)
        returnLength = arg4;
    else if (trap.kind == AntiTrapKind::QuerySystem)
        returnLength = arg3;
    if (returnLength && decision.requiredOutputBytes) {
        const uint32_t length = static_cast<uint32_t>(decision.requiredOutputBytes);
        if (!writeRemoteExact(hp, returnLength, &length, sizeof(length))) return false;
    }
    if (!skipFunction(decision.status)) return false;
    publishConcealed(&AntiDebugSessionStats::queryCallsConcealed);
    return true;
}

void Debugger::populateDirectSyscallSsns(uint64_t ntdllBase, uint64_t ntdllSize) {
    if (isWow64_.load()) return;
    const struct ExportSpec { const char* name; AntiDebugCall call; } specs[] = {
        { "NtQueryInformationProcess", AntiDebugCall::NtQueryInformationProcess },
        { "NtQuerySystemInformation",  AntiDebugCall::NtQuerySystemInformation },
        { "NtQueryInformationThread",  AntiDebugCall::NtQueryInformationThread },
        { "NtSetInformationThread",    AntiDebugCall::NtSetInformationThread },
        { "NtClose",                   AntiDebugCall::NtClose },
        { "NtGetContextThread",        AntiDebugCall::NtGetContextThread },
        { "NtSetContextThread",        AntiDebugCall::NtSetContextThread },
        { "NtContinue",                AntiDebugCall::NtContinue },
        { "NtContinueEx",              AntiDebugCall::NtContinue },
        { "NtQueryObject",             AntiDebugCall::NtQueryObject },
        { "NtQueryPerformanceCounter", AntiDebugCall::NtQueryPerformanceCounter },
        { "NtQuerySystemTime",         AntiDebugCall::NtQuerySystemTime },
        { "NtQueryVirtualMemory",      AntiDebugCall::NtQueryVirtualMemory },
    };
    HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll");
    const uint64_t localNtdllBase = reinterpret_cast<uint64_t>(localNtdll);
    const bool matchesPrimaryNtdll = hProcess_ && ntdllBase && ntdllSize &&
                                     (!localNtdllBase || ntdllBase == localNtdllBase);
    if (!kiUserExceptionDispatcherVa_ && matchesPrimaryNtdll) {
        if (const uint64_t kiVa = resolveMappedExport(ntdllBase, ntdllSize, "KiUserExceptionDispatcher")) {
            uint8_t firstByte = 0;
            // Windows kernel enters KiUserExceptionDispatcher with RFLAGS.RF=1, which
            // suppresses hardware execute traps on byte +0 (`0xFC` = `cld`). Byte +1
            // executes immediately after `cld` clears RF, with RSP still pointing at CONTEXT.
            if (readRemoteExact((HANDLE)hProcess_, kiVa, &firstByte, 1) && firstByte == 0xFCu)
                kiUserExceptionDispatcherVa_ = kiVa + 1u;
            else
                kiUserExceptionDispatcherVa_ = kiVa;
        }
    }
    if (!kiUserExceptionDispatcherVa_ && localNtdll) {
        if (const auto* fn = reinterpret_cast<const uint8_t*>(
                GetProcAddress(localNtdll, "KiUserExceptionDispatcher"))) {
            kiUserExceptionDispatcherVa_ = (*fn == 0xFCu)
                ? (reinterpret_cast<uint64_t>(fn) + 1u)
                : reinterpret_cast<uint64_t>(fn);
        }
    }
    if (!ntdllContinueSyscallVa_ && matchesPrimaryNtdll) {
        const uint64_t contExport = resolveMappedExport(ntdllBase, ntdllSize, "NtContinue");
        uint8_t stub[32]{};
        if (contExport && readRemoteExact((HANDLE)hProcess_, contExport, stub, sizeof(stub))) {
            if (const auto off = FindX64NtdllSyscallOffset(stub, sizeof(stub)))
                ntdllContinueSyscallVa_ = contExport + *off;
        }
    }
    if (!ntdllContinueSyscallVa_ && localNtdll) {
        if (const auto* fn = reinterpret_cast<const uint8_t*>(GetProcAddress(localNtdll, "NtContinue"))) {
            uint8_t stub[32]{};
            SIZE_T got = 0;
            if (ReadProcessMemory(GetCurrentProcess(), fn, stub, sizeof(stub), &got) && got >= 10) {
                if (const auto off = FindX64NtdllSyscallOffset(stub, static_cast<size_t>(got)))
                    ntdllContinueSyscallVa_ = reinterpret_cast<uint64_t>(fn) + *off;
            }
        }
    }
    if (!rtlRestoreContextVa_ && matchesPrimaryNtdll) {
        rtlRestoreContextVa_ = resolveMappedExport(ntdllBase, ntdllSize, "RtlUnwindEx");
    }
    if (!rtlRestoreContextVa_ && localNtdll) {
        rtlRestoreContextVa_ = reinterpret_cast<uint64_t>(
            GetProcAddress(localNtdll, "RtlUnwindEx"));
    }
    for (const ExportSpec& spec : specs) {
        std::optional<uint32_t> ssn;
        if (hProcess_ && ntdllBase && ntdllSize) {
            const uint64_t va = resolveMappedExport(ntdllBase, ntdllSize, spec.name);
            uint8_t stub[32]{};
            if (va && readRemoteExact((HANDLE)hProcess_, va, stub, sizeof(stub)))
                ssn = ParseX64NtdllSyscallNumber(stub, sizeof(stub));
        }
        if (!ssn && localNtdll) {
            if (const auto* fn = reinterpret_cast<const uint8_t*>(GetProcAddress(localNtdll, spec.name))) {
                uint8_t stub[32]{};
                SIZE_T got = 0;
                if (ReadProcessMemory(GetCurrentProcess(), fn, stub, sizeof(stub), &got) && got >= 10)
                    ssn = ParseX64NtdllSyscallNumber(stub, static_cast<size_t>(got));
            }
        }
        if (ssn) directSyscallSsns_[*ssn] = spec.call;
    }
}

size_t Debugger::countHiddenFromDebuggerThreads() const noexcept {
    if (threads_.empty()) return 0;
    HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll");
    if (!localNtdll) return 0;
    using NtQueryInfoThreadFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    const auto queryThread = reinterpret_cast<NtQueryInfoThreadFn>(
        GetProcAddress(localNtdll, "NtQueryInformationThread"));
    if (!queryThread) return 0;
    using CompareFn = BOOL (WINAPI*)(HANDLE, HANDLE);
    auto compare = reinterpret_cast<CompareFn>(
        GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles"));
    if (!compare) {
        compare = reinterpret_cast<CompareFn>(
            GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CompareObjectHandles"));
    }
    size_t hiddenCount = 0;
    for (const auto& [tid, rawHandle] : threads_) {
        if (!rawHandle) continue;
        uint8_t hidden = 0;
        ULONG retLen = 0;
        if (queryThread(static_cast<HANDLE>(rawHandle), 17u /*ThreadHideFromDebugger*/,
                        &hidden, sizeof(hidden), &retLen) >= 0) {
            if (hidden != 0) ++hiddenCount;
            continue;
        }
        if (tid && compare) {
            if (const HANDLE q = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)) {
                if (compare(static_cast<HANDLE>(rawHandle), q) &&
                    queryThread(q, 17u /*ThreadHideFromDebugger*/,
                                &hidden, sizeof(hidden), &retLen) >= 0 &&
                    hidden != 0) {
                    ++hiddenCount;
                }
                CloseHandle(q);
            }
        }
    }
    return hiddenCount;
}

void Debugger::prepareByteCleanNtdllSyscallDrs(uint64_t ntdllBase, uint64_t ntdllSize, uint64_t ntdllGen) {
    if (!hProcess_ || !ntdllBase || !ntdllSize) return;
    antiDebugNtdllBase_ = ntdllBase;
    antiDebugNtdllSize_ = ntdllSize;
    antiDebugNtdllGen_ = ntdllGen;
    ntdllQueryInfoProcessVa_ = 0;
    ntdllGetContextThreadVa_ = 0;
    coreNtdllSyscallVas_.clear();
    pendingNtdllSyscallDrs_.clear();
    wow64ByteCleanDrTraps_.clear();

    if (isWow64_.load()) {
        const struct WowTarget { const char* name; AntiTrapKind kind; bool enabled; } wowTargets[] = {
            { "NtQueryInformationProcess", AntiTrapKind::QueryProcess, activeAntiDebugPolicy_.hideProcessDebugQueries },
            { "NtSetInformationThread",    AntiTrapKind::SetThread,    activeAntiDebugPolicy_.acceptThreadHideRequests },
            { "NtGetContextThread",        AntiTrapKind::GetContext,   activeAntiDebugPolicy_.maskDebugRegisters },
            { "NtQuerySystemInformation",  AntiTrapKind::QuerySystem,  activeAntiDebugPolicy_.hideKernelDebuggerQuery },
            { "NtClose",                   AntiTrapKind::CloseHandle,  activeAntiDebugPolicy_.neutralizeInvalidHandleClose },
        };
        for (const WowTarget& t : wowTargets) {
            if (!t.enabled) continue;
            const uint64_t exportVa = resolveMappedExport(ntdllBase, ntdllSize, t.name);
            uint8_t stub[32]{};
            if (!exportVa || exportVa > 0xFFFFFFFFULL ||
                !readRemoteExact((HANDLE)hProcess_, exportVa, stub, sizeof(stub)))
                continue;
            if (!ParseX86NtdllSyscallNumber(stub, sizeof(stub))) continue;
            if (std::strcmp(t.name, "NtQueryInformationProcess") == 0)
                ntdllQueryInfoProcessVa_ = exportVa;
            else if (std::strcmp(t.name, "NtGetContextThread") == 0)
                ntdllGetContextThreadVa_ = exportVa;
            wow64ByteCleanDrTraps_[exportVa] = AntiTrap{ stub[0], t.kind, 1, ntdllBase, ntdllSize };
            if (std::find(pendingNtdllSyscallDrs_.begin(), pendingNtdllSyscallDrs_.end(), exportVa) ==
                pendingNtdllSyscallDrs_.end()) {
                pendingNtdllSyscallDrs_.push_back(exportVa);
            }
        }
        return;
    }

    // Priority order fits the 4 core protector anti-debug exports into DR0-DR3 without
    // writing a single 0xCC byte into ntdll.dll (while KiUserExceptionDispatcher + 1
    // dynamically chains into NtContinue across exceptions):
    //   1. NtQueryInformationProcess (ProcessDebugPort / ObjectHandle / Flags / ParentPID)
    //   2. NtSetInformationThread    (blocks ThreadHideFromDebugger before thread hides)
    //   3. NtGetContextThread        (hides DR0-DR3 from GetThreadContext)
    //   4. NtQueryObject             (scrubs DebugObject kernel object counts)
    //   5. NtQuerySystemInformation  (kernel debugger query when a slot is free)
    //   6. NtContinue                (also chained dynamically during SEH/VEH dispatch)
    const struct TargetExport { const char* name; bool enabled; bool coreBacking; } targets[] = {
        { "NtQueryInformationProcess", activeAntiDebugPolicy_.hideProcessDebugQueries,  true  },
        { "NtSetInformationThread",    activeAntiDebugPolicy_.acceptThreadHideRequests, true  },
        { "NtGetContextThread",        activeAntiDebugPolicy_.maskDebugRegisters,       true  },
        { "NtQueryObject",             activeAntiDebugPolicy_.hideProcessDebugQueries,  true  },
        { "NtQuerySystemInformation",  activeAntiDebugPolicy_.hideKernelDebuggerQuery,  false },
        { "NtContinue",                activeAntiDebugPolicy_.maskDebugRegisters,       false },
    };
    for (const TargetExport& t : targets) {
        if (!t.enabled) continue;
        const uint64_t exportVa = resolveMappedExport(ntdllBase, ntdllSize, t.name);
        uint8_t stub[32]{};
        if (!exportVa || !readRemoteExact((HANDLE)hProcess_, exportVa, stub, sizeof(stub))) continue;
        const auto off = FindX64NtdllSyscallOffset(stub, sizeof(stub));
        if (!off) continue;
        const uint64_t syscallVa = exportVa + *off;
        if (std::strcmp(t.name, "NtQueryInformationProcess") == 0)
            ntdllQueryInfoProcessVa_ = syscallVa;
        else if (std::strcmp(t.name, "NtGetContextThread") == 0)
            ntdllGetContextThreadVa_ = syscallVa;
        if (t.coreBacking &&
            std::find(coreNtdllSyscallVas_.begin(), coreNtdllSyscallVas_.end(), syscallVa) ==
                coreNtdllSyscallVas_.end()) {
            coreNtdllSyscallVas_.push_back(syscallVa);
        }
        if (std::find(pendingNtdllSyscallDrs_.begin(), pendingNtdllSyscallDrs_.end(), syscallVa) ==
            pendingNtdllSyscallDrs_.end()) {
            pendingNtdllSyscallDrs_.push_back(syscallVa);
        }
    }
}

void Debugger::armByteCleanNtdllSyscallDrs() {
    if (!hProcess_ || !antiDebugNtdllBase_ ||
        !activeAntiDebugPolicy_.byteCleanNtdllDrHooks ||
        activeAntiDebugPolicy_.requiresNtdllHooks() ||
        exceptionDrMaskInFlight() ||
        pendingNtdllSyscallDrs_.empty())
        return;
    const size_t maxNtdllDrs = kDirectSyscallMaxDrSlots;
    size_t currentNtdllArmed = 0;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        currentNtdllArmed = static_cast<size_t>(antiDebugStats_.directSyscallNtdllDrsArmed);
    }
    uint64_t newlyArmed = 0;
    for (auto it = pendingNtdllSyscallDrs_.begin();
         it != pendingNtdllSyscallDrs_.end() && currentNtdllArmed + newlyArmed < maxNtdllDrs; ) {
        const uint64_t syscallVa = *it;
        if (promotedSyscallAddrs_.count(syscallVa) != 0) {
            it = pendingNtdllSyscallDrs_.erase(it);
            continue;
        }
        // Keep the 4th ntdll DR slot evictable (`speculative=true, pinned=false`) when
        // NX direct-syscall discovery is also active, so a confirmed main-image `0F 05`
        // can promote into DR3 while all 4 slots stay productive from OEP onward.
        const bool evictableFourthSlot = activeAntiDebugPolicy_.interceptDirectSyscalls &&
                                         (currentNtdllArmed + newlyArmed >= 3u);
        if (armInternalSyscallHardwareBp(syscallVa, antiDebugNtdllBase_, antiDebugNtdllSize_,
                                         antiDebugNtdllGen_,
                                         /*speculative=*/evictableFourthSlot,
                                         /*pinned=*/!evictableFourthSlot)) {
            promotedSyscallAddrs_.insert(syscallVa);
            ++newlyArmed;
            it = pendingNtdllSyscallDrs_.erase(it);
        } else {
            // Remaining DR slots are currently occupied (e.g. temporary entry HW BP);
            // keep remaining ntdll targets queued until a slot frees at entry point.
            break;
        }
    }
    if (newlyArmed) {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.directSyscallNtdllDrsArmed += newlyArmed;
    }
}

void Debugger::armPinnedDirectSyscallsForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen) {
    if (!hProcess_ || isWow64_.load() || !base ||
        activeAntiDebugPolicy_.pinnedDirectSyscallRvas.empty())
        return;
    if (directSyscallSsns_.empty()) populateDirectSyscallSsns(0, 0);
    if (directSyscallSsns_.empty()) {
        addAntiDebugWarning("pinned direct-syscall DR trap could not resolve ntdll SSNs");
        return;
    }
    uint64_t armedCount = 0;
    uint64_t evictedNtdllCount = 0;
    for (uint64_t rva : activeAntiDebugPolicy_.pinnedDirectSyscallRvas) {
        if (!rva || (size && rva >= size) || rva > UINT64_MAX - base) {
            addAntiDebugWarning("pinned direct-syscall RVA was outside main image bounds; skipped");
            continue;
        }
        const uint64_t va = base + rva;
        uint64_t evictedSpeculativeVa = 0;
        if (armInternalSyscallHardwareBp(va, base, size, moduleGen,
                                         /*speculative=*/false, /*pinned=*/true,
                                         &evictedSpeculativeVa)) {
            if (evictedSpeculativeVa != 0) {
                promotedSyscallAddrs_.erase(evictedSpeculativeVa);
                if (antiDebugNtdllBase_ && antiDebugNtdllSize_ &&
                    evictedSpeculativeVa >= antiDebugNtdllBase_ &&
                    evictedSpeculativeVa - antiDebugNtdllBase_ < antiDebugNtdllSize_) {
                    ++evictedNtdllCount;
                    if (std::find(pendingNtdllSyscallDrs_.begin(),
                                  pendingNtdllSyscallDrs_.end(),
                                  evictedSpeculativeVa) == pendingNtdllSyscallDrs_.end()) {
                        pendingNtdllSyscallDrs_.insert(pendingNtdllSyscallDrs_.begin(),
                                                       evictedSpeculativeVa);
                    }
                }
            }
            promotedSyscallAddrs_.insert(va);
            ++armedCount;
        } else {
            addAntiDebugWarning(
                "could not arm pinned direct-syscall DR execute slot (all internal DR slots busy)");
        }
    }
    if (armedCount || evictedNtdllCount) {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.directSyscallPinnedArmed += armedCount;
        if (antiDebugStats_.directSyscallNtdllDrsArmed >= evictedNtdllCount)
            antiDebugStats_.directSyscallNtdllDrsArmed -= evictedNtdllCount;
        else
            antiDebugStats_.directSyscallNtdllDrsArmed = 0;
    }
}

void Debugger::armVirtualPatchDrsForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen) {
    if (!hProcess_ || !base || activeAntiDebugPolicy_.virtualPatchRules.empty())
        return;

    antiDebugMainImageBase_ = base;
    antiDebugMainImageSize_ = size;
    antiDebugMainImageGen_ = moduleGen;
    pendingVirtualPatchIndices_.clear();

    const auto& rules = activeAntiDebugPolicy_.virtualPatchRules;
    if (rules.size() > kDirectSyscallMaxDrSlots) {
        addAntiDebugWarning(
            "zero-byte DR virtual patching supports at most 4 rules (DR0-DR3); extra rules were skipped");
    }
    if (rules.size() >= kDirectSyscallMaxDrSlots && activeAntiDebugPolicy_.usesDirectSyscallMediation()) {
        addAntiDebugWarning(
            "4 zero-byte DR virtual patches occupy all 4 CPU debug registers (DR0-DR3); evicted ntdll syscall stubs will fall back to byte-clean ntdll syscall-page NX mediation once unpacked");
    }

    const size_t limit = (std::min)(rules.size(), kDirectSyscallMaxDrSlots);
    for (size_t i = 0; i < limit; ++i) {
        const auto& rule = rules[i];
        if (!rule.rva || rule.origBytes.empty() ||
            (size && (rule.rva >= size || rule.origBytes.size() > size - rule.rva)) ||
            rule.rva > UINT64_MAX - base) {
            addAntiDebugWarning("zero-byte virtual patch RVA was outside main image bounds; skipped");
            continue;
        }
        pendingVirtualPatchIndices_.push_back(i);
    }
    tryArmPendingVirtualPatchDrs();
}

bool Debugger::exceptionDrMaskInFlight() const noexcept {
    return hasSavedKiExceptionSlot_ || hasSavedKiExceptionUnwindSlot_ ||
           pendingKiExceptionMaskTid_ != 0;
}

void Debugger::tryArmPendingVirtualPatchDrs() {
    if (!hProcess_ || !antiDebugMainImageBase_ || pendingVirtualPatchIndices_.empty() ||
        activeAntiDebugPolicy_.virtualPatchRules.empty() ||
        exceptionDrMaskInFlight())
        return;

    const uint64_t base = antiDebugMainImageBase_;
    const uint64_t size = antiDebugMainImageSize_;
    const uint64_t moduleGen = antiDebugMainImageGen_;
    const auto& rules = activeAntiDebugPolicy_.virtualPatchRules;

    const auto isNtdllVa = [&](uint64_t va) noexcept {
        return antiDebugNtdllBase_ && antiDebugNtdllSize_ &&
               va >= antiDebugNtdllBase_ && va - antiDebugNtdllBase_ < antiDebugNtdllSize_;
    };
    const auto isProtectedExceptionSlot = [&](uint64_t va) noexcept {
        return (kiUserExceptionDispatcherVa_ && va == kiUserExceptionDispatcherVa_) ||
               (rtlRestoreContextVa_ && va == rtlRestoreContextVa_) ||
               (activeExceptionMaskVa_ && va == activeExceptionMaskVa_) ||
               (activeExceptionUnwindVa_ && va == activeExceptionUnwindVa_);
    };

    auto pickEvictableInternalSlot = [&]() -> uint64_t {
        std::lock_guard<std::mutex> lk(mtx_);
        // 1. Evict lower-priority ntdll internal slots first (NtContinue, NtQuerySystemInformation,
        //    NtQueryObject, NtSetInformationThread).
        for (size_t i = hwSlots_.size(); i-- > 0;) {
            const auto& slot = hwSlots_[i];
            if (slot.used && slot.internalSyscallOwner && !isVirtualPatchVaLocked(slot.addr) &&
                !isProtectedExceptionSlot(slot.addr) &&
                isNtdllVa(slot.addr) &&
                slot.addr != ntdllQueryInfoProcessVa_ &&
                slot.addr != ntdllGetContextThreadVa_) {
                return slot.addr;
            }
        }
        // 2. Evict ntdll!NtGetContextThread next while keeping NtQueryInformationProcess and
        //    pinned main-image direct-syscall DRs armed.
        for (size_t i = hwSlots_.size(); i-- > 0;) {
            const auto& slot = hwSlots_[i];
            if (slot.used && slot.internalSyscallOwner && !isVirtualPatchVaLocked(slot.addr) &&
                !isProtectedExceptionSlot(slot.addr) &&
                isNtdllVa(slot.addr) &&
                slot.addr != ntdllQueryInfoProcessVa_) {
                return slot.addr;
            }
        }
        // 3. Evict ntdll!NtQueryInformationProcess before a pinned main-image direct-syscall DR
        //    (when a packed target uses inline `.vmp` `0F 05`, its runtime debug queries bypass ntdll).
        for (size_t i = hwSlots_.size(); i-- > 0;) {
            const auto& slot = hwSlots_[i];
            if (slot.used && slot.internalSyscallOwner && !isVirtualPatchVaLocked(slot.addr) &&
                !isProtectedExceptionSlot(slot.addr) &&
                isNtdllVa(slot.addr)) {
                return slot.addr;
            }
        }
        // 4. Last resort (4 virtual patches enabled): evict any remaining internal syscall DR.
        for (size_t i = hwSlots_.size(); i-- > 0;) {
            const auto& slot = hwSlots_[i];
            if (slot.used && slot.internalSyscallOwner && !isVirtualPatchVaLocked(slot.addr) &&
                !isProtectedExceptionSlot(slot.addr)) {
                return slot.addr;
            }
        }
        return 0;
    };

    uint64_t armedCount = 0;
    uint64_t evictedNtdllCount = 0;
    uint64_t evictedPinnedCount = 0;
    std::vector<uint8_t> curBytes;
    for (auto it = pendingVirtualPatchIndices_.begin();
         it != pendingVirtualPatchIndices_.end(); ) {
        const size_t ruleIdx = *it;
        if (ruleIdx >= rules.size()) {
            it = pendingVirtualPatchIndices_.erase(it);
            continue;
        }
        const auto& rule = rules[ruleIdx];
        const uint64_t va = base + rule.rva;
        if (promotedSyscallAddrs_.count(va) != 0) {
            it = pendingVirtualPatchIndices_.erase(it);
            continue;
        }
        // Defer consuming a DR0-DR3 slot while `.text` is still encrypted/packed so all 4
        // DR slots stay available for anti-debug concealment during TLS and unpacking.
        curBytes.assign(rule.origBytes.size(), 0);
        if (!readRemoteExact((HANDLE)hProcess_, va, curBytes.data(), curBytes.size()) ||
            curBytes != rule.origBytes) {
            ++it;
            continue;
        }

        uint64_t evictedSpeculativeVa = 0;
        bool armed = armInternalSyscallHardwareBp(va, base, size, moduleGen,
                                                  /*speculative=*/false, /*pinned=*/true,
                                                  &evictedSpeculativeVa);
        auto recordEvicted = [&](uint64_t evictedVa) {
            if (!evictedVa) return;
            promotedSyscallAddrs_.erase(evictedVa);
            if (isNtdllVa(evictedVa)) {
                ++evictedNtdllCount;
                if (std::find(pendingNtdllSyscallDrs_.begin(),
                              pendingNtdllSyscallDrs_.end(),
                              evictedVa) == pendingNtdllSyscallDrs_.end()) {
                    pendingNtdllSyscallDrs_.insert(pendingNtdllSyscallDrs_.begin(), evictedVa);
                }
            } else if (antiDebugMainImageBase_ && antiDebugMainImageSize_ &&
                       evictedVa >= antiDebugMainImageBase_ &&
                       evictedVa - antiDebugMainImageBase_ < antiDebugMainImageSize_) {
                ++evictedPinnedCount;
            }
        };
        recordEvicted(evictedSpeculativeVa);

        if (!armed) {
            if (const uint64_t evictVa = pickEvictableInternalSlot(); evictVa != 0) {
                (void)clearInternalSyscallHardwareBp(evictVa);
                recordEvicted(evictVa);
                evictedSpeculativeVa = 0;
                armed = armInternalSyscallHardwareBp(va, base, size, moduleGen,
                                                     /*speculative=*/false, /*pinned=*/true,
                                                     &evictedSpeculativeVa);
                recordEvicted(evictedSpeculativeVa);
            }
        }
        if (armed) {
            promotedSyscallAddrs_.insert(va);
            ++armedCount;
            it = pendingVirtualPatchIndices_.erase(it);
        } else {
            addAntiDebugWarning(
                "could not arm zero-byte DR virtual patch slot (all 4 hardware DR slots busy)");
            ++it;
        }
    }
    if (armedCount || evictedNtdllCount || evictedPinnedCount) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            antiDebugStats_.virtualPatchesArmed += armedCount;
            if (antiDebugStats_.directSyscallNtdllDrsArmed >= evictedNtdllCount)
                antiDebugStats_.directSyscallNtdllDrsArmed -= evictedNtdllCount;
            else
                antiDebugStats_.directSyscallNtdllDrsArmed = 0;
            if (antiDebugStats_.directSyscallPinnedArmed >= evictedPinnedCount)
                antiDebugStats_.directSyscallPinnedArmed -= evictedPinnedCount;
            else
                antiDebugStats_.directSyscallPinnedArmed = 0;
        }
        syncEvictedNtdllSyscallNxPages();
    }
}

void Debugger::pollRetiredNtdllSyscallCooldowns() {
    if (!hProcess_ ||
        !antiDebugNtdllBase_ || !activeAntiDebugPolicy_.byteCleanNtdllDrHooks ||
        activeAntiDebugPolicy_.requiresNtdllHooks() ||
        exceptionDrMaskInFlight())
        return;

    const uint64_t nowMs = GetTickCount64();
    bool nxCooldownExpired = false;
    for (const auto& [pageBase, page] : nxSyscallPages_) {
        (void)pageBase;
        if (page.persistentNtdllPage && !page.retired && !page.armed &&
            page.cooldownUntilTickMs != 0 && nowMs >= page.cooldownUntilTickMs) {
            nxCooldownExpired = true;
            break;
        }
    }

    if (!retiredNtdllSyscalls_.empty()) {
        constexpr uint64_t kBurstRearmCooldownMs = 600u;
        bool queuedAny = false;
        for (auto& entry : retiredNtdllSyscalls_) {
            if (!entry.va || entry.retiredTickMs == 0 || entry.rearmCount >= 2u) continue;
            if (nowMs - entry.retiredTickMs < kBurstRearmCooldownMs) continue;
            entry.retiredTickMs = 0;
            ++entry.rearmCount;
            if (promotedSyscallAddrs_.count(entry.va) == 0 &&
                std::find(pendingNtdllSyscallDrs_.begin(),
                          pendingNtdllSyscallDrs_.end(),
                          entry.va) == pendingNtdllSyscallDrs_.end()) {
                // Re-insert NtQueryInformationProcess at the front so post-benchmark runtime
                // ProcessDebugPort / ProcessDebugObjectHandle queries are concealed again.
                if (entry.va == ntdllQueryInfoProcessVa_)
                    pendingNtdllSyscallDrs_.insert(pendingNtdllSyscallDrs_.begin(), entry.va);
                else
                    pendingNtdllSyscallDrs_.push_back(entry.va);
                queuedAny = true;
            }
        }
        if (queuedAny) armByteCleanNtdllSyscallDrs();
    }
    if (nxCooldownExpired) syncEvictedNtdllSyscallNxPages();
}

void Debugger::syncEvictedNtdllSyscallNxPages() {
    if (!hProcess_ || isWow64_.load() || !antiDebugNtdllBase_ || !antiDebugNtdllSize_ ||
        !activeAntiDebugPolicy_.byteCleanNtdllDrHooks ||
        activeAntiDebugPolicy_.requiresNtdllHooks() ||
        !activeAntiDebugPolicy_.mediatesCalls() ||
        coreNtdllSyscallVas_.empty() ||
        exceptionDrMaskInFlight())
        return;

    HANDLE hp = (HANDLE)hProcess_;

    // Reap any pendingNxRearms_ lease whose thread cleared TF via NtContinue/APC and already
    // left the guarded ntdll page so the page does not remain permanently exposed.
    if (!pendingNxRearms_.empty()) {
        std::vector<uint32_t> staleTids;
        for (const auto& [tid, rawHandle] : threads_) {
            const auto* pending = pendingNxRearms_.find(tid);
            if (!pending || !rawHandle) continue;
            Registers r{};
            if (ctxReadFull(rawHandle, r) &&
                (r.rflags & TRAP_FLAG) == 0 &&
                (r.rip & ~uint64_t{0xFFFull}) != pending->pageBase) {
                staleTids.push_back(tid);
            }
        }
        for (uint32_t tid : staleTids) (void)handleNxRearmSingleStep(tid);
    }

    std::unordered_set<uint64_t> neededPages;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        for (uint64_t coreVa : coreNtdllSyscallVas_) {
            bool coveredInDr = false;
            for (const auto& slot : hwSlots_) {
                if (slot.used && slot.internalSyscallOwner && slot.addr == coreVa) {
                    coveredInDr = true;
                    break;
                }
            }
            if (!coveredInDr) neededPages.insert(coreVa & ~uint64_t{0xFFFull});
        }
    }

    // Disarm and drop any persistent ntdll syscall NX pages whose core syscalls are all back in DR0-DR3.
    uint64_t disarmedCount = 0;
    for (auto it = nxSyscallPages_.begin(); it != nxSyscallPages_.end(); ) {
        NxSyscallPage& page = it->second;
        if (!page.persistentNtdllPage || neededPages.count(page.pageBase) != 0) {
            ++it;
            continue;
        }
        if (pendingNxRearms_.hasPage(page.pageBase)) {
            ++it;
            continue;
        }
        if (page.armed && !page.retired) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx(hp, reinterpret_cast<LPCVOID>(page.pageBase), &mbi, sizeof(mbi)) &&
                mbi.State == MEM_COMMIT && mbi.Protect == page.demotedProtect) {
                DWORD oldProt = 0;
                (void)VirtualProtectEx(hp, reinterpret_cast<LPVOID>(page.pageBase),
                                       0x1000u, page.originalProtect, &oldProt);
            }
            ++disarmedCount;
        }
        it = nxSyscallPages_.erase(it);
    }
    if (disarmedCount) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (antiDebugStats_.directSyscallPagesArmed >= disarmedCount)
            antiDebugStats_.directSyscallPagesArmed -= disarmedCount;
        else
            antiDebugStats_.directSyscallPagesArmed = 0;
    }

    if (neededPages.empty()) return;

    // Never arm NX pages when a thread is already ThreadHideFromDebugger: kernel suppresses
    // exception delivery on hidden threads and terminates them on unhandled DEP faults.
    if (countHiddenFromDebuggerThreads() > 0) return;

    HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll");
    const uint64_t localBreakPt = localNtdll
        ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgBreakPoint")) : 0;
    const uint64_t localBreakin = localNtdll
        ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgUiRemoteBreakin")) : 0;

    const uint64_t nowMs = GetTickCount64();
    uint64_t newlyArmed = 0;
    for (uint64_t pageBase : neededPages) {
        if ((kiUserExceptionDispatcherVa_ && (kiUserExceptionDispatcherVa_ & ~uint64_t{0xFFFull}) == pageBase) ||
            (rtlRestoreContextVa_ && (rtlRestoreContextVa_ & ~uint64_t{0xFFFull}) == pageBase) ||
            (localBreakPt && (localBreakPt & ~uint64_t{0xFFFull}) == pageBase) ||
            (localBreakin && (localBreakin & ~uint64_t{0xFFFull}) == pageBase)) {
            continue;
        }
        auto existing = nxSyscallPages_.find(pageBase);
        if (existing != nxSyscallPages_.end()) {
            NxSyscallPage& page = existing->second;
            if (!page.persistentNtdllPage || page.retired || page.armed ||
                pendingNxRearms_.hasPage(pageBase))
                continue;
            if (page.cooldownUntilTickMs != 0 && nowMs < page.cooldownUntilTickMs)
                continue;
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQueryEx(hp, reinterpret_cast<LPCVOID>(pageBase), &mbi, sizeof(mbi)) ||
                mbi.State != MEM_COMMIT || mbi.Protect != page.originalProtect) {
                page.retired = true;
                continue;
            }
            DWORD oldProt = 0;
            if (VirtualProtectEx(hp, reinterpret_cast<LPVOID>(pageBase), 0x1000u,
                                 page.demotedProtect, &oldProt)) {
                page.armed = true;
                page.cooldownUntilTickMs = 0;
            }
            continue;
        }

        uint8_t pageBytes[4096]{};
        if (!readRemoteExact(hp, pageBase, pageBytes, sizeof(pageBytes))) continue;
        // Require a pure ntdll syscall-stub page (>=16 canonical Nt*/Zw* stubs, zero bytes modified).
        if (CountX64NtdllSyscallStubsOnPage(pageBytes, sizeof(pageBytes)) < 16u) continue;

        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hp, reinterpret_cast<LPCVOID>(pageBase), &mbi, sizeof(mbi)) ||
            mbi.State != MEM_COMMIT)
            continue;
        const uint32_t demoted = StripExecutePageProtect(mbi.Protect);
        if (!demoted) continue;
        DWORD oldProt = 0;
        if (!VirtualProtectEx(hp, reinterpret_cast<LPVOID>(pageBase), 0x1000u, demoted, &oldProt))
            continue;

        NxSyscallPage page{};
        page.pageBase = pageBase;
        page.ownerImageBase = antiDebugNtdllBase_;
        page.ownerImageSize = antiDebugNtdllSize_;
        page.ownerModuleGen = antiDebugNtdllGen_;
        page.originalProtect = oldProt;
        page.demotedProtect = demoted;
        page.armed = true;
        page.retired = false;
        page.persistentNtdllPage = true;
        nxSyscallPages_.emplace(pageBase, std::move(page));
        ++newlyArmed;
    }
    if (newlyArmed) {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.directSyscallPagesArmed += newlyArmed;
    }
}

void Debugger::armDirectSyscallGuardForMainImage(uint64_t base, uint64_t size, uint64_t moduleGen) {
    if (!hProcess_ || isWow64_.load() || !base ||
        !activeAntiDebugPolicy_.interceptDirectSyscalls ||
        !activeAntiDebugPolicy_.mediatesCalls())
        return;
    if (directSyscallSsns_.empty()) populateDirectSyscallSsns(0, 0);
    if (directSyscallSsns_.empty()) {
        addAntiDebugWarning("direct-syscall guard could not resolve ntdll SSNs; skipped");
        return;
    }

    HANDLE hp = (HANDLE)hProcess_;
    IMAGE_DOS_HEADER dos{};
    uint32_t signature = 0;
    IMAGE_FILE_HEADER file{};
    if (!readRemoteExact(hp, base, &dos, sizeof(dos)) ||
        dos.e_magic != IMAGE_DOS_SIGNATURE || dos.e_lfanew <= 0 || dos.e_lfanew > 0x100000 ||
        !readRemoteExact(hp, base + dos.e_lfanew, &signature, 4) ||
        signature != IMAGE_NT_SIGNATURE ||
        !readRemoteExact(hp, base + dos.e_lfanew + 4, &file, sizeof(file)) ||
        !file.NumberOfSections || file.NumberOfSections > 96)
        return;

    const uint64_t optionalOffset = static_cast<uint32_t>(dos.e_lfanew) + 24u;
    if (size && (optionalOffset > size || file.SizeOfOptionalHeader > size - optionalOffset))
        return;
    const uint64_t sectionsOffset = optionalOffset + file.SizeOfOptionalHeader;
    const uint64_t sectionBytes = uint64_t{file.NumberOfSections} * sizeof(IMAGE_SECTION_HEADER);
    if (size && (sectionsOffset > size || sectionBytes > size - sectionsOffset))
        return;
    std::vector<IMAGE_SECTION_HEADER> sections(file.NumberOfSections);
    if (!readRemoteExact(hp, base + sectionsOffset, sections.data(),
                         sections.size() * sizeof(IMAGE_SECTION_HEADER)))
        return;

    auto isPlausiblePostSyscallMnemonic = [](const std::string& m) -> bool {
        if (m.empty()) return false;
        static const std::unordered_set<std::string_view> kRejected = {
            "hlt", "in", "out", "insb", "insw", "insd", "outsb", "outsw", "outsd",
            "cli", "sti", "iret", "iretd", "iretq", "ud0", "ud1", "ud2",
            "int", "int1", "int3", "into", "syscall", "sysenter", "sysexit", "sysret",
            "wrmsr", "rdmsr", "lgdt", "lidt", "lldt", "ltr", "invd", "wbinvd", "invlpg",
            "arpl", "bound", "aaa", "aad", "aam", "aas", "daa", "das",
            "rsm", "vmcall", "vmlaunch", "vmresume", "vmxoff", "vmxon",
            "xsetbv", "swapgs", "clts", "invalid",
        };
        return kRejected.count(m) == 0;
    };

    IDisassembler* decoder = ownDis_.get();
    std::unordered_map<uint64_t, std::vector<uint64_t>> pageCandidates;
    uint64_t totalCandidates = 0;
    bool pageCapHit = false;
    constexpr size_t kChunkBytes = 256u * 1024u;
    constexpr size_t kMaxCandidatesPerImage = 4096u;

    for (const auto& section : sections) {
        if (!(section.Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        uint64_t span = std::max<uint32_t>(section.Misc.VirtualSize, section.SizeOfRawData);
        if (size && section.VirtualAddress >= size) continue;
        if (size) span = std::min<uint64_t>(span, size - section.VirtualAddress);
        if (!span || base > UINT64_MAX - section.VirtualAddress) continue;
        const uint64_t secBegin = base + section.VirtualAddress;
        if (span > UINT64_MAX - secBegin) continue;
        const uint64_t secEnd = secBegin + span;

        uint64_t cursor = secBegin & ~uint64_t{0xFFFull};
        while (cursor < secEnd && totalCandidates < kMaxCandidatesPerImage &&
               !(activeAntiDebugPolicy_.byteCleanNtdllDrHooks && pageCandidates.size() > 32u)) {
            MEMORY_BASIC_INFORMATION mbi{};
            if (!VirtualQueryEx(hp, reinterpret_cast<LPCVOID>(cursor), &mbi, sizeof(mbi)) ||
                !mbi.RegionSize) {
                cursor += 0x1000u;
                continue;
            }
            const uint64_t regBase = reinterpret_cast<uint64_t>(mbi.BaseAddress);
            const uint64_t regEnd = regBase > UINT64_MAX - mbi.RegionSize
                                  ? UINT64_MAX : regBase + mbi.RegionSize;
            const uint64_t walkEnd = std::min<uint64_t>(regEnd, secEnd);
            if (mbi.State == MEM_COMMIT && StripExecutePageProtect(mbi.Protect) != 0) {
                uint64_t chunkStart = std::max<uint64_t>(cursor, secBegin);
                std::vector<uint8_t> buf;
                while (chunkStart < walkEnd && totalCandidates < kMaxCandidatesPerImage &&
                       !(activeAntiDebugPolicy_.byteCleanNtdllDrHooks && pageCandidates.size() > 32u)) {
                    const size_t chunkLen = static_cast<size_t>(
                        std::min<uint64_t>(walkEnd - chunkStart, kChunkBytes));
                    // Read up to 16 trailing bytes so follow-instruction decoding works at chunk edges.
                    const size_t readLen = static_cast<size_t>(
                        std::min<uint64_t>(walkEnd - chunkStart, chunkLen + 16u));
                    buf.resize(readLen);
                    SIZE_T got = 0;
                    if (!ReadProcessMemory(hp, reinterpret_cast<LPCVOID>(chunkStart),
                                           buf.data(), buf.size(), &got) || got < 3) {
                        chunkStart += chunkLen;
                        continue;
                    }
                    buf.resize(static_cast<size_t>(got));
                    const size_t scanLen = std::min<size_t>(buf.size(), chunkLen + 2u);
                    const auto matches = FindDirectSyscallCandidates(
                        chunkStart, buf.data(), scanLen, kMaxCandidatesPerImage - totalCandidates);
                    for (uint64_t va : matches) {
                        if (va >= chunkStart + chunkLen) continue;
                        const size_t relAfter = static_cast<size_t>((va - chunkStart) + 2u);
                        if (relAfter >= buf.size()) continue;
                        if (decoder) {
                            Instruction nextIns;
                            const size_t avail = std::min<size_t>(15u, buf.size() - relAfter);
                            if (!decoder->decodeOne(buf.data() + relAfter, avail, va + 2u, nextIns) ||
                                !nextIns.length || nextIns.length > 15 ||
                                !isPlausiblePostSyscallMnemonic(nextIns.mnemonic))
                                continue;
                        }
                        if (promotedSyscallAddrs_.count(va) != 0) continue;
                        const uint64_t pageBase = va & ~uint64_t{0xFFFull};
                        if (nxSyscallPages_.count(pageBase)) continue;
                        auto it = pageCandidates.find(pageBase);
                        if (it == pageCandidates.end()) {
                            if (nxSyscallPages_.size() + pageCandidates.size() >= kDirectSyscallMaxGuardedPages) {
                                pageCapHit = true;
                                continue;
                            }
                            it = pageCandidates.emplace(pageBase, std::vector<uint64_t>{}).first;
                        }
                        if (std::find(it->second.begin(), it->second.end(), va) == it->second.end()) {
                            it->second.push_back(va);
                            ++totalCandidates;
                        }
                    }
                    chunkStart += chunkLen;
                }
            }
            if (regEnd <= cursor) break;
            cursor = regEnd;
        }
    }

    // High-entropy packed/virtualized executables (e.g. VMProtect/Themida) contain hundreds of
    // random `0F 05` byte pairs across encrypted VM sections. Demoting >32 main-image pages to NX
    // alters section page protections and trap-steps VM handlers where `pushfq` detects TF=1, while
    // speculatively auto-pinning a heuristic `0F 05` match before ntdll loads steals DR0 and evicts
    // ntdll!NtQueryObject during TLS startup. Keep all 4 DR0-DR3 slots dedicated to the 4 core
    // ntdll anti-debug syscalls during TLS/unpacking (explicit user pinnedDirectSyscallRvas remain
    // supported via armPinnedDirectSyscallsForMainImage).
    if (pageCandidates.size() > 32u && activeAntiDebugPolicy_.byteCleanNtdllDrHooks) {
        addAntiDebugWarning(
            "skipped bulk NX page demotion on high-density packed image to preserve page protections, avoid TF exposure, and keep all 4 DR0-DR3 slots on ntdll during TLS/unpacking");
        return;
    }

    uint64_t pagesArmed = 0;
    uint64_t sitesArmed = 0;
    for (auto& [pageBase, candidates] : pageCandidates) {
        if (candidates.empty()) continue;
        std::sort(candidates.begin(), candidates.end());
        MEMORY_BASIC_INFORMATION mbi{};
        if (!VirtualQueryEx(hp, reinterpret_cast<LPCVOID>(pageBase), &mbi, sizeof(mbi)) ||
            mbi.State != MEM_COMMIT)
            continue;
        const uint32_t demoted = StripExecutePageProtect(mbi.Protect);
        if (!demoted) continue;
        DWORD oldProt = 0;
        if (!VirtualProtectEx(hp, reinterpret_cast<LPVOID>(pageBase), 0x1000u, demoted, &oldProt))
            continue;
        NxSyscallPage page;
        page.pageBase = pageBase;
        page.ownerImageBase = base;
        page.ownerImageSize = size;
        page.ownerModuleGen = moduleGen;
        page.originalProtect = oldProt;
        page.demotedProtect = demoted;
        page.armed = true;
        page.retired = false;
        page.candidates = std::move(candidates);
        sitesArmed += page.candidates.size();
        nxSyscallPages_.emplace(pageBase, std::move(page));
        ++pagesArmed;
    }

    if (pagesArmed || sitesArmed) {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.directSyscallCandidateSites += sitesArmed;
        antiDebugStats_.directSyscallPagesArmed += pagesArmed;
    }
    if (pageCapHit) {
        addAntiDebugWarning(
            "direct-syscall NX page cap reached; additional candidate pages were not guarded");
    }
}

bool Debugger::handleDirectSyscall(uint64_t va, uint32_t tid, bool viaDr, Registers* preReadRegs) {
    if (!hProcess_ || isWow64_.load()) return false;
    auto thread = threads_.find(tid);
    if (thread == threads_.end()) return false;
    Registers localRegs;
    if (!preReadRegs && !ctxReadFull(thread->second, localRegs)) return false;
    Registers& regs = preReadRegs ? *preReadRegs : localRegs;

    const uint32_t ssn = static_cast<uint32_t>(regs.rax);
    const uint64_t rva = (antiDebugMainImageBase_ && va >= antiDebugMainImageBase_ &&
                          (!antiDebugMainImageSize_ || va - antiDebugMainImageBase_ < antiDebugMainImageSize_))
                       ? (va - antiDebugMainImageBase_) : 0;
    const bool inNtdll = antiDebugNtdllBase_ && antiDebugNtdllSize_ &&
                         va >= antiDebugNtdllBase_ && va - antiDebugNtdllBase_ < antiDebugNtdllSize_;
    auto callDisplayName = [&](AntiDebugCall c) -> std::string {
        const char* base = "NtUnknown";
        switch (c) {
            case AntiDebugCall::NtQueryInformationProcess: base = "NtQueryInformationProcess"; break;
            case AntiDebugCall::NtQuerySystemInformation:  base = "NtQuerySystemInformation"; break;
            case AntiDebugCall::NtQueryInformationThread:  base = "NtQueryInformationThread"; break;
            case AntiDebugCall::NtSetInformationThread:    base = "NtSetInformationThread"; break;
            case AntiDebugCall::NtClose:                   base = "NtClose"; break;
            case AntiDebugCall::NtGetContextThread:        base = "NtGetContextThread"; break;
            case AntiDebugCall::NtSetContextThread:        base = "NtSetContextThread"; break;
            case AntiDebugCall::NtContinue:                base = "NtContinue"; break;
            case AntiDebugCall::NtQueryObject:             base = "NtQueryObject"; break;
            case AntiDebugCall::NtQueryPerformanceCounter: base = "NtQueryPerformanceCounter"; break;
            case AntiDebugCall::NtQuerySystemTime:         base = "NtQuerySystemTime"; break;
            case AntiDebugCall::NtQueryVirtualMemory:      base = "NtQueryVirtualMemory"; break;
        }
        return inNtdll ? (std::string("ntdll!") + base) : std::string(base);
    };
    auto recordObserved = [&](std::string name, uint32_t cls, bool concealed, const char* reason) {
        DirectSyscallEventSummary ev;
        ev.va = va;
        ev.rva = rva;
        ev.ssn = ssn;
        ev.infoClass = cls;
        ev.callName = std::move(name);
        ev.reason = reason ? reason : "";
        ev.concealed = concealed;
        ev.viaDr = viaDr;
        std::lock_guard<std::mutex> lk(mtx_);
        RecordDirectSyscallEvent(antiDebugStats_, std::move(ev));
    };

    const auto ssnIt = directSyscallSsns_.find(ssn);
    if (ssnIt == directSyscallSsns_.end()) {
        char buf[32]{};
        std::snprintf(buf, sizeof(buf), "SSN 0x%X", ssn);
        recordObserved(buf, 0, false, "pass through (untracked SSN)");
        return false;
    }
    const AntiDebugCall call = ssnIt->second;

    HANDLE hp = (HANDLE)hProcess_;
    // At x64 Windows `syscall` (`0F 05`), the kernel reads arg0 from R10
    // (because `syscall` saves return RIP into RCX), arg1..3 from RDX/R8/R9,
    // and arg4+ from [RSP + 0x28 + (i-4)*8].
    const uint64_t arg0 = regs.r10;
    const uint64_t arg1 = regs.rdx;
    const uint64_t arg2 = regs.r8;
    const uint64_t arg3 = regs.r9;
    const uint32_t rawInfoClass = static_cast<uint32_t>(arg1);

    // Fast short-circuit for high-frequency pass-through info classes before
    // issuing cross-process ReadProcessMemory([RSP+0x28]) or DuplicateHandle.
    const bool needsArg4 =
        (call == AntiDebugCall::NtQueryInformationProcess &&
         (rawInfoClass == 0u || rawInfoClass == 7u || rawInfoClass == 30u || rawInfoClass == 31u)) ||
        (call == AntiDebugCall::NtQueryInformationThread && rawInfoClass == 17u) ||
        (call == AntiDebugCall::NtQueryObject && (rawInfoClass == 2u || rawInfoClass == 3u)) ||
        (call == AntiDebugCall::NtQueryVirtualMemory && static_cast<uint32_t>(arg2) == 0u &&
         !nxSyscallPages_.empty());
    uint64_t arg4 = 0;
    if (needsArg4) {
        if (!readRemoteExact(hp, regs.rsp + 0x28u, &arg4, sizeof(arg4))) {
            recordObserved(callDisplayName(call), rawInfoClass, false,
                           "pass through (stack arg4 unreadable)");
            return false;
        }
    }

    constexpr uint64_t kCurrentProcess = UINT64_MAX;
    constexpr uint64_t kCurrentThread = UINT64_MAX - 1;
    using CompareObjectHandlesFn = BOOL (WINAPI*)(HANDLE, HANDLE);
    auto compareObjectHandles = reinterpret_cast<CompareObjectHandlesFn>(
        GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "CompareObjectHandles"));
    if (!compareObjectHandles) {
        compareObjectHandles = reinterpret_cast<CompareObjectHandlesFn>(
            GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "CompareObjectHandles"));
    }
    auto sameProcessHandle = [&](uint64_t raw) -> bool {
        if (raw == kCurrentProcess) return true;
        if (!raw) return false;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(hp, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(raw)),
                             GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        const bool sameObject = compareObjectHandles &&
                                compareObjectHandles(duplicate, hp) != FALSE;
        const DWORD owner = sameObject ? pid_ : GetProcessId(duplicate);
        CloseHandle(duplicate);
        return owner != 0 && owner == pid_;
    };
    auto sameThreadHandle = [&](uint64_t raw) -> bool {
        if (raw == kCurrentThread) return true;
        if (!raw) return false;
        HANDLE duplicate = nullptr;
        if (!DuplicateHandle(hp, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(raw)),
                             GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS))
            return false;
        bool sameObject = false;
        if (compareObjectHandles) {
            for (const auto& [knownTid, knownHandle] : threads_) {
                (void)knownTid;
                if (compareObjectHandles(duplicate, static_cast<HANDLE>(knownHandle))) {
                    sameObject = true;
                    break;
                }
            }
        }
        const DWORD owner = sameObject ? pid_ : GetProcessIdOfThread(duplicate);
        CloseHandle(duplicate);
        return owner != 0 && owner == pid_;
    };

    uint32_t infoClass = 0;
    size_t outputLength = 0;
    uint64_t output = 0;
    bool invalidHandle = false;
    bool sameTargetHandle = true;
    bool informationBufferPresent = true;

    switch (call) {
        case AntiDebugCall::NtQueryInformationProcess:
            infoClass = static_cast<uint32_t>(arg1);
            output = arg2;
            outputLength = static_cast<size_t>(arg3);
            if (infoClass == 0u || infoClass == 7u || infoClass == 30u || infoClass == 31u)
                sameTargetHandle = sameProcessHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtQuerySystemInformation:
            infoClass = static_cast<uint32_t>(arg0);
            output = arg1;
            outputLength = static_cast<size_t>(arg2);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtQueryInformationThread:
            infoClass = static_cast<uint32_t>(arg1);
            output = arg2;
            outputLength = static_cast<size_t>(arg3);
            if (infoClass == 17u || infoClass == 9u) sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtSetInformationThread:
            infoClass = static_cast<uint32_t>(arg1);
            output = arg2;
            outputLength = static_cast<size_t>(arg3);
            if (infoClass == 17u) sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtClose:
            if (arg0 != kCurrentProcess && arg0 != kCurrentThread) {
                HANDLE duplicate = nullptr;
                if (!arg0) invalidHandle = true;
                else if (DuplicateHandle(hp, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(arg0)),
                                         GetCurrentProcess(), &duplicate, 0, FALSE,
                                         DUPLICATE_SAME_ACCESS)) {
                    CloseHandle(duplicate);
                } else {
                    invalidHandle = GetLastError() == ERROR_INVALID_HANDLE;
                }
            }
            break;
        case AntiDebugCall::NtGetContextThread:
        case AntiDebugCall::NtSetContextThread:
            sameTargetHandle = sameThreadHandle(arg0);
            informationBufferPresent = arg1 != 0;
            break;
        case AntiDebugCall::NtContinue:
            sameTargetHandle = true;
            informationBufferPresent = arg0 != 0;
            break;
        case AntiDebugCall::NtQueryObject:
            infoClass = static_cast<uint32_t>(arg1);
            output = arg2;
            outputLength = static_cast<size_t>(arg3);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtQueryVirtualMemory:
            infoClass = static_cast<uint32_t>(arg2);
            output = arg3;
            outputLength = static_cast<size_t>(arg4);
            informationBufferPresent = output != 0;
            break;
        case AntiDebugCall::NtQueryPerformanceCounter:
        case AntiDebugCall::NtQuerySystemTime:
            break;
    }

    const AntiDebugDecision decision = DecideAntiDebugCall(
        activeAntiDebugPolicy_, call, infoClass, outputLength, invalidHandle,
        8, sameTargetHandle, informationBufferPresent);
    if (!decision.intercept) {
        // On stealth launches and untouched-launch -> settle -> attach flows, protectors
        // query ProcessBasicInformation (cls=0) to inspect InheritedFromUniqueProcessId
        // and flag debugger parent processes. Run the real syscall once and replace our
        // debugger PID (when parentField == GetCurrentProcessId()) with explorer.exe's PID.
        if (activeAntiDebugPolicy_.hideBeingDebugged &&
            activeAntiDebugPolicy_.hideProcessDebugQueries &&
            call == AntiDebugCall::NtQueryInformationProcess &&
            sameTargetHandle && infoClass == 0u &&
            informationBufferPresent && outputLength == 48u) {
            const DWORD explorerPid = antiDebugExplorerPid_;
            if (explorerPid != 0 && explorerPid != pid_ &&
                explorerPid != GetCurrentProcessId() && setTrapFlag(tid, true)) {
                PendingNtQueryObjectFilter f{};
                f.kind = PostSyscallFilterKind::ParentPid;
                f.bufferVa = output;
                f.bufferLen = outputLength;
                f.returnLengthVa = arg4;
                f.infoClass = infoClass;
                f.spoofParentPid = explorerPid;
                pendingNtQueryObjectFilters_[tid] = f;
                recordObserved(callDisplayName(call), infoClass, true,
                               "ProcessBasicInformation parent PID concealed");
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.queryCallsConcealed;
                ++antiDebugStats_.directSyscallsConcealed;
                return false;
            }
        }
        // Conceal DbgUiRemoteBreakin / DbgBreakPoint Win32StartAddress (cls=9) on any
        // attach/wake thread enumerated before kernel exit completes.
        if (activeAntiDebugPolicy_.hideBeingDebugged &&
            activeAntiDebugPolicy_.hideProcessDebugQueries &&
            call == AntiDebugCall::NtQueryInformationThread &&
            sameTargetHandle && infoClass == 9u &&
            informationBufferPresent && outputLength == 8u &&
            setTrapFlag(tid, true)) {
            PendingNtQueryObjectFilter f{};
            f.kind = PostSyscallFilterKind::ThreadWin32StartAddress;
            f.bufferVa = output;
            f.bufferLen = outputLength;
            f.infoClass = infoClass;
            pendingNtQueryObjectFilters_[tid] = f;
            recordObserved(callDisplayName(call), infoClass, true,
                           "ThreadQuerySetWin32StartAddress mediated");
            return false;
        }
        // Conceal temporary PAGE_READONLY protection on armed NX-guarded syscall pages
        // when target calls VirtualQuery / NtQueryVirtualMemory(MemoryBasicInformation=0).
        if (!nxSyscallPages_.empty() &&
            call == AntiDebugCall::NtQueryVirtualMemory &&
            infoClass == 0u && informationBufferPresent &&
            outputLength >= sizeof(MEMORY_BASIC_INFORMATION)) {
            const uint64_t queriedPage = arg1 & ~uint64_t{0xFFFull};
            auto nxIt = nxSyscallPages_.find(queriedPage);
            if (nxIt != nxSyscallPages_.end() && nxIt->second.armed && !nxIt->second.retired &&
                sameProcessHandle(arg0) && setTrapFlag(tid, true)) {
                PendingNtQueryObjectFilter f{};
                f.kind = PostSyscallFilterKind::VirtualMemoryProtect;
                f.bufferVa = output;
                f.bufferLen = outputLength;
                f.infoClass = infoClass;
                f.targetPageBase = queriedPage;
                pendingNtQueryObjectFilters_[tid] = f;
                recordObserved(callDisplayName(call), infoClass, true,
                               "MemoryBasicInformation NX guard protection concealed");
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.queryCallsConcealed;
                ++antiDebugStats_.directSyscallsConcealed;
                return false;
            }
        }
        recordObserved(callDisplayName(call), infoClass, false, decision.reason);
        return false;
    }

    auto advancePastSyscall = [&](uint32_t status) -> bool {
        // Match x64 hardware `syscall` / `sysret` semantics without popping RSP
        // or requiring a trailing `ret` (safe under CET and inside VM handlers).
        regs.rax = status;
        regs.rip = va + 2u;
        regs.rcx = va + 2u;
        regs.r11 = regs.rflags;
        return ctxWriteFull(thread->second, regs);
    };
    auto publishConcealed = [&](uint64_t AntiDebugSessionStats::*counter) {
        recordObserved(callDisplayName(call), infoClass, true, decision.reason);
        std::lock_guard<std::mutex> lk(mtx_);
        ++(antiDebugStats_.*counter);
        ++antiDebugStats_.directSyscallsConcealed;
    };

    if (call == AntiDebugCall::NtContinue) {
        // Prevent SEH/VEH handlers (e.g. VMProtect) from wiping CPU DR0-DR3 via
        // NtContinue(ContextRecord, ...) while letting the real NtContinue restore
        // RIP/RSP/GPRs/XMMs/CET shadow-stack state natively.
        uint32_t ctxFlags = 0;
        if (arg0 && readRemoteExact(hp, arg0 + offsetof(CONTEXT, ContextFlags),
                                    &ctxFlags, sizeof(ctxFlags)) &&
            (ctxFlags & 0x100010u) == 0x100010u) {
            ctxFlags &= ~uint32_t{0x10u};
            if (writeRemoteExact(hp, arg0 + offsetof(CONTEXT, ContextFlags),
                                 &ctxFlags, sizeof(ctxFlags))) {
                publishConcealed(&AntiDebugSessionStats::contextCallsMediated);
                return false; // execute real NtContinue via RF=1 with DR overwrite stripped
            }
        }
        recordObserved(callDisplayName(call), 0, false, "pass through (no DR group)");
        return false;
    }

    if (call == AntiDebugCall::NtQueryObject) {
        // Post-syscall scrub: run the real NtQueryObject once via RF=1 + TF=1, then
        // zero DebugObject counts inside the output buffer on the immediate #DB.
        if (outputLength <= (4u * 1024u * 1024u) && setTrapFlag(tid, true)) {
            PendingNtQueryObjectFilter f{};
            f.kind = PostSyscallFilterKind::DebugObjectTypes;
            f.bufferVa = output;
            f.bufferLen = outputLength;
            f.returnLengthVa = arg4;
            f.infoClass = infoClass;
            pendingNtQueryObjectFilters_[tid] = f;
            publishConcealed(&AntiDebugSessionStats::queryCallsConcealed);
            return false;
        }
        recordObserved(callDisplayName(call), infoClass, false, "pass through (buffer too large)");
        return false;
    }

    if (call == AntiDebugCall::NtGetContextThread || call == AntiDebugCall::NtSetContextThread) {
        HANDLE target = nullptr, duplicate = nullptr;
        bool targetsEventThread = false;
        if (arg0 == kCurrentThread) {
            target = static_cast<HANDLE>(thread->second);
            targetsEventThread = true;
        } else if (DuplicateHandle(hp, reinterpret_cast<HANDLE>(static_cast<uintptr_t>(arg0)),
                                   GetCurrentProcess(), &duplicate, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            target = duplicate;
            targetsEventThread = compareObjectHandles
                ? compareObjectHandles(duplicate, static_cast<HANDLE>(thread->second)) != FALSE
                : GetThreadId(duplicate) == tid;
        }
        bool mediated = false;
        if (target && call == AntiDebugCall::NtSetContextThread) {
            bool owned = false;
            { std::lock_guard<std::mutex> lk(mtx_); owned = hardwareThreadIdentityLocked(target).has_value(); }
            if (!owned) {
                if (duplicate) CloseHandle(duplicate);
                return false;
            }
        }
        if (target && arg1) {
            CONTEXT context{};
            if (readRemoteExact(hp, arg1, &context, sizeof(context))) {
                if (call == AntiDebugCall::NtGetContextThread) {
                    if (GetThreadContext(target, &context)) {
                        context.Dr0 = context.Dr1 = context.Dr2 = context.Dr3 = 0;
                        context.Dr6 = context.Dr7 = 0;
                        mediated = writeRemoteExact(hp, arg1, &context, sizeof(context));
                    }
                } else {
                    if (!CanMediateSetContext(targetsEventThread, context.ContextFlags)) {
                        addAntiDebugWarning(
                            "direct-syscall self NtSetContextThread requested non-DR groups; call passed through");
                    } else {
                        context.ContextFlags &= ~DWORD{0x10};
                        const DWORD groups = context.ContextFlags & 0xFFFFu;
                        mediated = !groups || SetThreadContext(target, &context) != 0;
                        if (mediated && !applyHwToThread(target))
                            recordExecutionFailure("anti-debug hardware reapply failed; original-thread repair retained");
                    }
                }
            }
        }
        if (duplicate) CloseHandle(duplicate);
        if (!mediated || !advancePastSyscall(0)) return false;
        publishConcealed(&AntiDebugSessionStats::contextCallsMediated);
        return true;
    }

    if (call == AntiDebugCall::NtQueryPerformanceCounter) {
        const int64_t counter = static_cast<int64_t>(antiDebugClock_.nextQpc());
        const int64_t frequency = static_cast<int64_t>(antiDebugClock_.qpcFrequency());
        if (!arg0 || !writeRemoteExact(hp, arg0, &counter, sizeof(counter)) ||
            (arg1 && !writeRemoteExact(hp, arg1, &frequency, sizeof(frequency))) ||
            !advancePastSyscall(0))
            return false;
        publishConcealed(&AntiDebugSessionStats::clockCallsSynthesized);
        return true;
    }
    if (call == AntiDebugCall::NtQuerySystemTime) {
        const int64_t time = static_cast<int64_t>(antiDebugClock_.nextSystemTime100ns());
        if (!arg0 || !writeRemoteExact(hp, arg0, &time, sizeof(time)) || !advancePastSyscall(0))
            return false;
        publishConcealed(&AntiDebugSessionStats::clockCallsSynthesized);
        return true;
    }

    bool wroteOutput = false;
    switch (decision.output) {
        case AntiDebugOutput::None: wroteOutput = true; break;
        case AntiDebugOutput::ZeroPointer: {
            const uint64_t zero = 0;
            wroteOutput = output && writeRemoteExact(hp, output, &zero, sizeof(zero));
            break;
        }
        case AntiDebugOutput::OneU32: {
            const uint32_t one = 1;
            wroteOutput = output && writeRemoteExact(hp, output, &one, sizeof(one));
            break;
        }
        case AntiDebugOutput::KernelDebuggerInfo: {
            const uint8_t value[2] = { 0, 1 };
            wroteOutput = output && writeRemoteExact(hp, output, value, sizeof(value));
            break;
        }
        case AntiDebugOutput::FalseByte: {
            const uint8_t zero = 0;
            wroteOutput = output && writeRemoteExact(hp, output, &zero, sizeof(zero));
            break;
        }
        case AntiDebugOutput::ZeroThreeBytes: {
            const uint8_t zero3[3] = { 0, 0, 0 };
            wroteOutput = output && writeRemoteExact(hp, output, zero3, sizeof(zero3));
            break;
        }
    }
    if (!wroteOutput) return false;
    uint64_t returnLength = 0;
    if (call == AntiDebugCall::NtQueryInformationProcess ||
        call == AntiDebugCall::NtQueryInformationThread)
        returnLength = arg4;
    else if (call == AntiDebugCall::NtQuerySystemInformation)
        returnLength = arg3;
    if (returnLength && decision.requiredOutputBytes) {
        const uint32_t length = static_cast<uint32_t>(decision.requiredOutputBytes);
        if (!writeRemoteExact(hp, returnLength, &length, sizeof(length))) return false;
    }
    if (!advancePastSyscall(decision.status)) return false;
    publishConcealed(&AntiDebugSessionStats::queryCallsConcealed);
    return true;
}

bool Debugger::tryHandleNxDirectSyscallFault(uint32_t tid, uint64_t faultAddr, uint64_t rip,
                                             bool& needPause) {
    needPause = false;
    if (!hProcess_ || isWow64_.load() || nxSyscallPages_.empty()) return false;
    const uint64_t pageBase = faultAddr & ~uint64_t{0xFFFull};
    auto it = nxSyscallPages_.find(pageBase);
    if (it == nxSyscallPages_.end()) return false;
    NxSyscallPage& page = it->second;

    {
        std::lock_guard<std::mutex> lk(mtx_);
        ++antiDebugStats_.directSyscallNxExecFaults;
    }

    HANDLE hp = (HANDLE)hProcess_;
    auto isSyscallAt = [&](uint64_t va) -> bool {
        uint8_t op[2]{};
        return readRemoteExact(hp, va, op, sizeof(op)) && op[0] == 0x0Fu && op[1] == 0x05u;
    };
    auto restorePageExecute = [&]() -> bool {
        if (!page.armed) return true;
        DWORD oldProt = 0;
        if (!VirtualProtectEx(hp, reinterpret_cast<LPVOID>(page.pageBase), 0x1000u,
                              page.originalProtect, &oldProt))
            return false;
        page.armed = false;
        return true;
    };
    auto retirePagePermanently = [&](bool pruned) -> bool {
        const bool ok = restorePageExecute();
        page.retired = true;
        std::lock_guard<std::mutex> lk(mtx_);
        if (pruned) ++antiDebugStats_.directSyscallPagesPruned;
        else ++antiDebugStats_.directSyscallPagesRetired;
        return ok;
    };
    auto pruneStaleCandidates = [&]() {
        page.candidates.erase(
            std::remove_if(page.candidates.begin(), page.candidates.end(),
                           [&](uint64_t va) {
                               return promotedSyscallAddrs_.count(va) != 0 || !isSyscallAt(va);
                           }),
            page.candidates.end());
    };

    // Another thread may have already promoted/pruned/retired this page while
    // this thread's DEP exception was queued on another core. Never forward a
    // stale NX fault to the target as an unhandled access violation.
    if (page.retired) {
        if (isSyscallAt(rip) && promotedSyscallAddrs_.count(rip) == 0) {
            {
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.directSyscallsObserved;
            }
            (void)handleDirectSyscall(rip, tid, /*viaDr=*/false);
        }
        return true;
    }

    // Persistent byte-clean ntdll syscall-stub NX backing guard: mediates evicted core
    // ntdll anti-debug syscalls (NtGetContextThread, NtQueryObject, NtSetInformationThread,
    // NtQueryInformationProcess) without touching DR0-DR3 (reserved for VirtualPatchRules)
    // and without modifying a single byte in ntdll.dll.
    if (page.persistentNtdllPage) {
        auto threadIt = threads_.find(tid);
        if (threadIt == threads_.end() || !threadIt->second) {
            (void)retirePagePermanently(/*pruned=*/false);
            return true;
        }
        uint8_t stub[32]{};
        const size_t remOnPage = (rip >= pageBase && rip < pageBase + 0x1000u)
            ? static_cast<size_t>((pageBase + 0x1000u) - rip) : 0;
        const size_t readLen = std::min<size_t>(sizeof(stub), remOnPage);
        uint8_t kuserSysCall = 0;
        (void)readRemoteExact(hp, 0x7FFE0308ull, &kuserSysCall, 1);

        if (readLen >= 10u && (kuserSysCall & 1u) == 0u &&
            readRemoteExact(hp, rip, stub, readLen)) {
            const auto ssn = ParseX64NtdllSyscallNumber(stub, readLen);
            const auto sysOff = FindX64NtdllSyscallOffset(stub, readLen);
            if (ssn && sysOff && rip + *sysOff < pageBase + 0x1000u) {
                Registers regs{};
                if (ctxReadFull(threadIt->second, regs)) {
                    const uint64_t syscallVa = rip + *sysOff;
                    // Fast-forward canonical ntdll prologue (`mov r10, rcx; mov eax, <ssn>; test ...; jnz ...`)
                    // directly to `0F 05` in a single context update (zero prologue single-steps).
                    regs.r10 = regs.rcx;
                    regs.rax = *ssn;
                    regs.rip = syscallVa;
                    ++page.syscallHits;
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        ++antiDebugStats_.directSyscallsObserved;
                    }
                    const bool tracked = directSyscallSsns_.count(*ssn) != 0;
                    const bool concealed = tracked &&
                        handleDirectSyscall(syscallVa, tid, /*viaDr=*/false, &regs);
                    const bool hasPostFilter = pendingNtQueryObjectFilters_.count(tid) != 0;
                    if (concealed) {
                        page.burstPassThroughCount = 0;
                        // `regs.rip` is now at `syscallVa + 2` (ntdll's real `C3` ret, CET shadow-stack safe).
                        // Expose EXECUTE for 1 step (`C3`) to return off the ntdll syscall page.
                        if (!restorePageExecute()) {
                            addAntiDebugWarning("could not expose ntdll NX syscall page after concealed call");
                            needPause = true;
                            return true;
                        }
                        if (!pendingNxRearms_.begin(tid, page.pageBase, page.ownerImageBase, 1u) ||
                            !setTrapFlag(tid, true)) {
                            (void)pendingNxRearms_.take(tid);
                            page.retired = true;
                        }
                        return true;
                    }
                    if (!hasPostFilter) {
                        const uint64_t nowMs = GetTickCount64();
                        if (page.burstWindowStartMs == 0 || nowMs - page.burstWindowStartMs > 200u) {
                            page.burstWindowStartMs = nowMs;
                            page.burstPassThroughCount = 1;
                        } else {
                            ++page.burstPassThroughCount;
                        }
                        if (page.burstPassThroughCount >= 256u &&
                            !pendingNxRearms_.hasPage(page.pageBase) &&
                            restorePageExecute()) {
                            page.burstPassThroughCount = 0;
                            page.burstWindowStartMs = 0;
                            page.cooldownUntilTickMs = nowMs + 600u;
                            regs.rflags &= ~uint64_t{TRAP_FLAG};
                            (void)ctxWriteFull(threadIt->second, regs);
                            return true;
                        }
                    } else {
                        page.burstPassThroughCount = 0;
                    }

                    if (!restorePageExecute()) {
                        addAntiDebugWarning("could not expose ntdll NX syscall page for pass-through step");
                        needPause = true;
                        return true;
                    }
                    regs.rflags |= TRAP_FLAG;
                    if (!pendingNxRearms_.begin(tid, page.pageBase, page.ownerImageBase, 0u) ||
                        !ctxWriteFull(threadIt->second, regs)) {
                        (void)pendingNxRearms_.take(tid);
                        page.retired = true;
                    }
                    return true;
                }
            }
        }

        // Mid-stub `0F 05` or helper instruction on the ntdll syscall page (e.g. peer thread
        // resuming `C3` after page re-armed): mediate if at `0F 05`, never promote into DRs
        // or permanently prune, and step off the page.
        if (isSyscallAt(rip)) {
            ++page.syscallHits;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.directSyscallsObserved;
            }
            (void)handleDirectSyscall(rip, tid, /*viaDr=*/false);
        } else {
            ++page.nonSyscallExecFaults;
        }
        if (!restorePageExecute()) {
            needPause = true;
            return true;
        }
        if (!pendingNxRearms_.begin(tid, page.pageBase, page.ownerImageBase, 1u) ||
            !setTrapFlag(tid, true)) {
            (void)pendingNxRearms_.take(tid);
            page.retired = true;
        }
        return true;
    }

    if (isSyscallAt(rip)) {
        ++page.syscallHits;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            ++antiDebugStats_.directSyscallsObserved;
        }
        const bool concealed = handleDirectSyscall(rip, tid, /*viaDr=*/false);

        uint64_t evictedSpeculative = 0;
        const bool promoted = armInternalSyscallHardwareBp(
            rip, page.ownerImageBase, page.ownerImageSize, page.ownerModuleGen,
            /*speculative=*/false, /*pinned=*/false, &evictedSpeculative);
        if (evictedSpeculative) promotedSyscallAddrs_.erase(evictedSpeculative);
        if (promoted && promotedSyscallAddrs_.insert(rip).second) {
            std::lock_guard<std::mutex> lk(mtx_);
            ++antiDebugStats_.directSyscallDrPromotions;
        }
        pruneStaleCandidates();

        if (promoted && page.candidates.empty()) {
            // Every active syscall on this page is now covered by DR0-DR3:
            // permanently restore EXECUTE so this page never faults again.
            if (!retirePagePermanently(/*pruned=*/false)) {
                addAntiDebugWarning("could not restore EXECUTE on promoted direct-syscall page");
                needPause = true;
                return true;
            }
            if (!concealed) (void)setResumeFlag(tid);
            return true;
        }

        // Either DR slots are full or additional candidates remain on this page:
        // temporarily restore EXECUTE for one instruction, then re-strip on #DB.
        if (!restorePageExecute()) {
            addAntiDebugWarning("could not expose NX direct-syscall page for single-step");
            needPause = true;
            return true;
        }
        if (promoted && !concealed) (void)setResumeFlag(tid);
        if (!pendingNxRearms_.begin(tid, page.pageBase, page.ownerImageBase) ||
            !setTrapFlag(tid, true)) {
            (void)pendingNxRearms_.take(tid);
            page.retired = true;
            addAntiDebugWarning("direct-syscall NX step-off failed; retired page to fail open");
        }
        return true;
    }

    // Non-syscall instruction fetch on an NX-guarded page.
    ++page.nonSyscallExecFaults;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        ++antiDebugStats_.directSyscallNonSyscallFaults;
    }

    if (page.nonSyscallExecFaults == kDirectSyscallSpeculativePromoteFaults ||
        (page.nonSyscallExecFaults > kDirectSyscallSpeculativePromoteFaults &&
         page.nonSyscallExecFaults % 16u == 0u)) {
        pruneStaleCandidates();
        if (page.candidates.empty()) {
            if (!retirePagePermanently(/*pruned=*/false)) needPause = true;
            return true;
        }
        // If this hot page has only 1-2 surviving candidates and enough free
        // speculative DR slots exist, offload them to DRs and restore EXECUTE
        // permanently so the hot loop runs at native speed.
        size_t freeSpecSlots = 0;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            size_t totalSyscall = 0, specCount = 0, freeRaw = 0;
            for (const auto& slot : hwSlots_) {
                if (!slot.used) ++freeRaw;
                else if (slot.internalSyscallOwner) {
                    ++totalSyscall;
                    if (slot.internalSyscallSpeculative) ++specCount;
                }
            }
            const size_t specCap = specCount < kDirectSyscallMaxSpeculativeDrSlots
                ? kDirectSyscallMaxSpeculativeDrSlots - specCount : 0;
            const size_t totalCap = totalSyscall < kDirectSyscallMaxDrSlots
                ? kDirectSyscallMaxDrSlots - totalSyscall : 0;
            freeSpecSlots = std::min<size_t>(freeRaw, std::min<size_t>(specCap, totalCap));
        }
        if (page.candidates.size() <= freeSpecSlots) {
            std::vector<uint64_t> offloaded;
            bool allOffloaded = true;
            for (uint64_t cand : page.candidates) {
                if (armInternalSyscallHardwareBp(cand, page.ownerImageBase, page.ownerImageSize,
                                                 page.ownerModuleGen, /*speculative=*/true)) {
                    offloaded.push_back(cand);
                } else {
                    allOffloaded = false;
                    break;
                }
            }
            if (allOffloaded) {
                uint64_t added = 0;
                for (uint64_t cand : offloaded)
                    if (promotedSyscallAddrs_.insert(cand).second) ++added;
                if (added) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    antiDebugStats_.directSyscallDrPromotions += added;
                }
                page.candidates.clear();
                if (!retirePagePermanently(/*pruned=*/false)) needPause = true;
                return true;
            } else {
                for (uint64_t cand : offloaded) (void)clearInternalSyscallHardwareBp(cand);
            }
        }
    }

    if (page.nonSyscallExecFaults >= kDirectSyscallHotPagePruneFaults && page.syscallHits == 0) {
        if (!retirePagePermanently(/*pruned=*/true)) needPause = true;
        return true;
    }

    if (!restorePageExecute()) {
        addAntiDebugWarning("could not expose NX direct-syscall page for single-step");
        needPause = true;
        return true;
    }
    if (!pendingNxRearms_.begin(tid, page.pageBase, page.ownerImageBase) ||
        !setTrapFlag(tid, true)) {
        (void)pendingNxRearms_.take(tid);
        page.retired = true;
        addAntiDebugWarning("direct-syscall NX step-off failed; retired page to fail open");
    }
    return true;
}

bool Debugger::handleNxRearmSingleStep(uint32_t tid) {
    const auto completed = pendingNxRearms_.take(tid);
    if (!completed) return false;
    if (!hProcess_) return true;
    auto it = nxSyscallPages_.find(completed->pageBase);
    if (it != nxSyscallPages_.end() && it->second.persistentNtdllPage && !it->second.retired) {
        auto threadIt = threads_.find(tid);
        if (threadIt != threads_.end() && threadIt->second) {
            Registers regs{};
            if (ctxReadFull(threadIt->second, regs)) {
                bool dirty = false;
                if ((regs.r11 & TRAP_FLAG) != 0) {
                    regs.r11 &= ~uint64_t{TRAP_FLAG};
                    dirty = true;
                }
                // Keep stepping (up to 6 instructions) until `C3` (`ret`) leaves the ntdll syscall page
                // so re-arming PAGE_READONLY does not immediately fault on `syscallVa + 2`.
                if ((regs.rip & ~uint64_t{0xFFFull}) == completed->pageBase &&
                    completed->stepsOnPage < 6u &&
                    !quit_.load() && !breakRequested_.load()) {
                    if (pendingNxRearms_.begin(tid, completed->pageBase, completed->ownerImageBase,
                                               static_cast<uint8_t>(completed->stepsOnPage + 1u))) {
                        regs.rflags |= TRAP_FLAG;
                        (void)ctxWriteFull(threadIt->second, regs);
                        return true;
                    }
                }
                if (dirty) (void)ctxWriteFull(threadIt->second, regs);
            }
        }
    }
    if (pendingNxRearms_.hasPage(completed->pageBase)) return true;
    if (it == nxSyscallPages_.end() || it->second.retired || it->second.armed) return true;
    NxSyscallPage& page = it->second;
    MEMORY_BASIC_INFORMATION mbi{};
    if (!VirtualQueryEx((HANDLE)hProcess_, reinterpret_cast<LPCVOID>(page.pageBase),
                        &mbi, sizeof(mbi)) ||
        mbi.State != MEM_COMMIT || mbi.Protect != page.originalProtect) {
        // Target modified this page's protection itself; respect its ownership and retire.
        page.retired = true;
        return true;
    }
    DWORD oldProt = 0;
    if (VirtualProtectEx((HANDLE)hProcess_, reinterpret_cast<LPVOID>(page.pageBase),
                         0x1000u, page.demotedProtect, &oldProt)) {
        page.armed = true;
    } else {
        page.retired = true;
        addAntiDebugWarning("could not re-arm NX direct-syscall page; page retired");
    }
    return true;
}

void Debugger::releaseNxRearmForExitingThread(uint32_t tid) {
    (void)handleNxRearmSingleStep(tid);
}

bool Debugger::handlePromotedDirectSyscallHit(uint32_t tid, uint8_t syscallSlots,
                                              bool willPause, bool& needResumeFlag) {
    if (!hProcess_ || !syscallSlots) return false;
    auto thread = threads_.find(tid);
    if (thread == threads_.end()) return false;
    Registers regs{};
    if (!ctxReadFull(thread->second, regs) || !regs.rip) return false;
    const uint64_t rip = regs.rip;

    uint64_t matchedSlotAddr = 0;
    bool matchedSpeculative = false;
    bool matchedPinned = false;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        for (size_t i = 0; i < hwSlots_.size(); ++i) {
            if (!((syscallSlots >> i) & 1u)) continue;
            if (hwSlots_[i].used && hwSlots_[i].internalSyscallOwner && hwSlots_[i].addr == rip) {
                matchedSlotAddr = hwSlots_[i].addr;
                matchedSpeculative = hwSlots_[i].internalSyscallSpeculative;
                matchedPinned = hwSlots_[i].internalSyscallPinned;
                break;
            }
        }
    }
    if (!matchedSlotAddr) return false;

    if (kiUserExceptionDispatcherVa_ && matchedSlotAddr == kiUserExceptionDispatcherVa_) {
        // Hit on byte +1 of ntdll!KiUserExceptionDispatcher: [RSP] holds the
        // kernel-populated user CONTEXT. Zero Dr0-Dr7 on the user stack so SEH/VEH
        // handlers see all-zero debug registers, then chain this borrowed DR slot
        // onto ntdll!NtContinue (preserving genuine ContextFlags on the stack!).
        const bool chainedToContinue =
            ntdllContinueSyscallVa_ != 0 &&
            transitionInternalKiExceptionToContinueHardwareBp(
                ntdllContinueSyscallVa_, rtlRestoreContextVa_, antiDebugNtdllBase_,
                antiDebugNtdllSize_, antiDebugNtdllGen_);
        if (regs.rsp) {
            uint32_t ctxFlags = 0;
            if (readRemoteExact((HANDLE)hProcess_, regs.rsp + offsetof(CONTEXT, ContextFlags),
                                &ctxFlags, sizeof(ctxFlags)) &&
                (ctxFlags & 0x100000u) == 0x100000u) {
                if (!chainedToContinue) {
                    const uint32_t strippedFlags = ctxFlags & ~uint32_t{0x10u};
                    (void)writeRemoteExact((HANDLE)hProcess_, regs.rsp + offsetof(CONTEXT, ContextFlags),
                                           &strippedFlags, sizeof(strippedFlags));
                }
                const uint64_t zeros[6]{};
                if (writeRemoteExact((HANDLE)hProcess_, regs.rsp + offsetof(CONTEXT, Dr0),
                                     zeros, sizeof(zeros))) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    ++antiDebugStats_.exceptionContextsMasked;
                    ++antiDebugStats_.contextCallsMediated;
                }
            }
        }
        if (!chainedToContinue) {
            (void)restoreInternalKiExceptionHardwareBp();
        }
        pendingKiExceptionMaskTid_ = 0;
        return true;
    }

    if (rtlRestoreContextVa_ && matchedSlotAddr == rtlRestoreContextVa_) {
        // Phase-2 SEH/C++ unwind entry (`ntdll!RtlUnwindEx`): the exception filter has
        // already inspected the masked ContextRecord, and RtlUnwindEx unwinds in user
        // mode without calling ZwContinue. Strip any DR bit on OriginalContext ([R9+...],
        // fifth/sixth arg at [RSP+0x28]) and restore all 4 permanent DRs immediately.
        if (regs.rsp) {
            uint64_t origCtxVa = 0;
            if (readRemoteExact((HANDLE)hProcess_, regs.rsp + 0x28u, &origCtxVa, sizeof(origCtxVa)) &&
                origCtxVa) {
                uint32_t ctxFlags = 0;
                if (readRemoteExact((HANDLE)hProcess_, origCtxVa + offsetof(CONTEXT, ContextFlags),
                                    &ctxFlags, sizeof(ctxFlags)) &&
                    (ctxFlags & 0x100010u) == 0x100010u) {
                    const uint32_t stripped = ctxFlags & ~uint32_t{0x10u};
                    (void)writeRemoteExact((HANDLE)hProcess_, origCtxVa + offsetof(CONTEXT, ContextFlags),
                                           &stripped, sizeof(stripped));
                }
            }
        }
        (void)restoreInternalKiExceptionHardwareBp();
        if (willPause) needResumeFlag = true;
        else (void)setResumeFlag(tid);
        return true;
    }

    // Zero-byte hardware DR virtual patches execute purely in CPU CONTEXT without
    // modifying a single byte on disk or in RAM (defeats continuous in-memory CRCs).
    if (antiDebugMainImageBase_ && !activeAntiDebugPolicy_.virtualPatchRules.empty()) {
        const VirtualPatchRule* matchedRule = nullptr;
        for (const auto& rule : activeAntiDebugPolicy_.virtualPatchRules) {
            if (rule.rva <= UINT64_MAX - antiDebugMainImageBase_ &&
                antiDebugMainImageBase_ + rule.rva == matchedSlotAddr) {
                matchedRule = &rule;
                break;
            }
        }
        if (matchedRule) {
            std::vector<uint8_t> curBytes(matchedRule->origBytes.size(), 0);
            if (curBytes.empty() ||
                !readRemoteExact((HANDLE)hProcess_, rip, curBytes.data(), curBytes.size()) ||
                curBytes != matchedRule->origBytes) {
                // Target bytes are not yet unpacked/decrypted; step past without modifying state.
                if (willPause) needResumeFlag = true;
                else (void)setResumeFlag(tid);
                return true;
            }

            const bool wow64 = isWow64_.load();
            auto gprSlot = [&](uint8_t idx) -> uint64_t* {
                if (wow64 && idx >= 8u) return nullptr;
                switch (idx) {
                case 0:  return &regs.rax;
                case 1:  return &regs.rcx;
                case 2:  return &regs.rdx;
                case 3:  return &regs.rbx;
                case 5:  return &regs.rbp;
                case 6:  return &regs.rsi;
                case 7:  return &regs.rdi;
                case 8:  return &regs.r8;
                case 9:  return &regs.r9;
                case 10: return &regs.r10;
                case 11: return &regs.r11;
                case 12: return &regs.r12;
                case 13: return &regs.r13;
                case 14: return &regs.r14;
                case 15: return &regs.r15;
                default: return nullptr;
                }
            };
            auto applyStateWrites = [&]() {
                if (matchedRule->writeCarryFlag) {
                    regs.rflags = matchedRule->carryFlagValue
                        ? (regs.rflags | uint64_t{1u})
                        : (regs.rflags & ~uint64_t{1u});
                }
                if (matchedRule->writeSetcc) {
                    if (uint64_t* dst = gprSlot(matchedRule->regIndex)) {
                        const uint64_t bit = EvaluateX86Jcc(
                            matchedRule->setccCondition, static_cast<uint32_t>(regs.rflags)) ? 1u : 0u;
                        if (matchedRule->regWidth == 8) {
                            *dst = bit;
                        } else {
                            *dst = (*dst & ~uint64_t{0xFFu}) | bit;
                        }
                    }
                } else if (matchedRule->writeRax) {
                    if (uint64_t* dst = gprSlot(matchedRule->regIndex)) {
                        if (matchedRule->regWidth == 1) {
                            *dst = (*dst & ~uint64_t{0xFFu}) | (matchedRule->immValue & 0xFFu);
                        } else {
                            *dst = wow64 ? static_cast<uint32_t>(matchedRule->immValue) : matchedRule->immValue;
                        }
                    }
                }
            };
            auto applyInlineStackAdjust = [&]() {
                if (matchedRule->stackPopExtra != 0) {
                    const uint64_t nextSp = regs.rsp + uint64_t{matchedRule->stackPopExtra};
                    regs.rsp = wow64 ? static_cast<uint32_t>(nextSp) : nextSp;
                }
            };

            bool applied = false;
            switch (matchedRule->kind) {
            case VirtualPatchKind::RedirectRip:
                applyStateWrites();
                applyInlineStackAdjust();
                regs.rip = antiDebugMainImageBase_ + matchedRule->targetRva;
                applied = true;
                break;
            case VirtualPatchKind::ConditionalRip: {
                applyStateWrites();
                applyInlineStackAdjust();
                const bool taken = EvaluateX86Jcc(
                    matchedRule->jccCondition, static_cast<uint32_t>(regs.rflags));
                regs.rip = antiDebugMainImageBase_ +
                    (taken ? matchedRule->targetRva : matchedRule->fallthroughRva);
                applied = true;
                break;
            }
            case VirtualPatchKind::WriteRaxAndAdvance:
                applyStateWrites();
                applyInlineStackAdjust();
                regs.rip = antiDebugMainImageBase_ + matchedRule->targetRva;
                applied = true;
                break;
            case VirtualPatchKind::ReturnImm: {
                uint64_t retAddr = 0;
                bool readOk = false;
                if (wow64) {
                    uint32_t ret32 = 0;
                    readOk = readRemoteExact((HANDLE)hProcess_, static_cast<uint32_t>(regs.rsp),
                                             &ret32, sizeof(ret32));
                    retAddr = ret32;
                } else {
                    readOk = readRemoteExact((HANDLE)hProcess_, regs.rsp, &retAddr, sizeof(retAddr));
                }
                if (readOk && retAddr != 0) {
                    applyStateWrites();
                    regs.rip = retAddr;
                    const uint64_t popBytes = (wow64 ? 4u : 8u) + uint64_t{matchedRule->stackPopExtra};
                    regs.rsp = wow64 ? static_cast<uint32_t>(regs.rsp + popBytes) : (regs.rsp + popBytes);
                    applied = true;
                }
                break;
            }
            }

            if (!applied) {
                if (willPause) needResumeFlag = true;
                else (void)setResumeFlag(tid);
                return true;
            }

            regs.rflags = (regs.rflags & ~uint64_t{TRAP_FLAG}) | uint64_t{0x10000u}; // clear TF, set RF
            (void)ctxWriteFull(thread->second, regs);
            {
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.virtualPatchHits;
            }
            return true;
        }
    }

    if (isWow64_.load()) {
        auto wowIt = wow64ByteCleanDrTraps_.find(matchedSlotAddr);
        if (wowIt == wow64ByteCleanDrTraps_.end() || rip != matchedSlotAddr)
            return false;
        if (matchedSpeculative) (void)confirmInternalSyscallHardwareBp(matchedSlotAddr);
        {
            std::lock_guard<std::mutex> lk(mtx_);
            ++antiDebugStats_.directSyscallDrHits;
            ++antiDebugStats_.directSyscallsObserved;
        }
        const bool concealed = handleAntiTrapDescriptor(rip, wowIt->second, tid);
        if (concealed) {
            {
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.directSyscallsConcealed;
            }
            syscallBurstSlotAddr_ = 0;
            syscallBurstStartTickMs_ = 0;
            syscallBurstPassThroughCount_ = 0;
        } else {
            const uint64_t nowMs = GetTickCount64();
            if (syscallBurstSlotAddr_ != matchedSlotAddr ||
                nowMs - syscallBurstStartTickMs_ > 250u) {
                syscallBurstSlotAddr_ = matchedSlotAddr;
                syscallBurstStartTickMs_ = nowMs;
                syscallBurstPassThroughCount_ = 1;
            } else if (++syscallBurstPassThroughCount_ >= 96u) {
                (void)clearInternalSyscallHardwareBp(matchedSlotAddr);
                promotedSyscallAddrs_.erase(matchedSlotAddr);
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    if (antiDebugStats_.directSyscallNtdllDrsArmed > 0)
                        --antiDebugStats_.directSyscallNtdllDrsArmed;
                }
                auto existing = std::find_if(retiredNtdllSyscalls_.begin(),
                                             retiredNtdllSyscalls_.end(),
                                             [&](const auto& e) { return e.va == matchedSlotAddr; });
                if (existing == retiredNtdllSyscalls_.end()) {
                    retiredNtdllSyscalls_.push_back({ matchedSlotAddr, nowMs, 0 });
                } else if (existing->rearmCount < 2u) {
                    existing->retiredTickMs = nowMs;
                }
                syscallBurstSlotAddr_ = 0;
                syscallBurstStartTickMs_ = 0;
                syscallBurstPassThroughCount_ = 0;
            }
        }
        if (!pendingVirtualPatchIndices_.empty() || !retiredNtdllSyscalls_.empty()) {
            const uint64_t nowMs = GetTickCount64();
            if (lastPendingVirtualPatchCheckMs_ == 0 ||
                nowMs - lastPendingVirtualPatchCheckMs_ >= 15u) {
                lastPendingVirtualPatchCheckMs_ = nowMs;
                pollRetiredNtdllSyscallCooldowns();
                tryArmPendingVirtualPatchDrs();
            }
        }
        if (!concealed) {
            if (willPause) needResumeFlag = true;
            else (void)setResumeFlag(tid);
        }
        return true;
    }

    const bool knownImmutableNtdllSyscall =
        antiDebugNtdllBase_ && antiDebugNtdllSize_ &&
        rip >= antiDebugNtdllBase_ && rip - antiDebugNtdllBase_ < antiDebugNtdllSize_;
    if (!knownImmutableNtdllSyscall) {
        uint8_t op[2]{};
        if (!readRemoteExact((HANDLE)hProcess_, rip, op, sizeof(op)) ||
            op[0] != 0x0Fu || op[1] != 0x05u) {
            if (matchedPinned) {
                // A pinned RVA may execute before unpacking/decryption writes `0F 05`.
                // Keep the DR armed and resume past this instruction with EFLAGS.RF=1.
                if (willPause) needResumeFlag = true;
                else (void)setResumeFlag(tid);
                return true;
            }
            // Code at an auto-promoted/speculative slot is no longer `0F 05`; release the slot.
            (void)clearInternalSyscallHardwareBp(matchedSlotAddr);
            promotedSyscallAddrs_.erase(matchedSlotAddr);
            return true;
        }
    }

    if (matchedSpeculative) (void)confirmInternalSyscallHardwareBp(matchedSlotAddr);
    {
        std::lock_guard<std::mutex> lk(mtx_);
        ++antiDebugStats_.directSyscallDrHits;
        ++antiDebugStats_.directSyscallsObserved;
    }
    const bool concealed = handleDirectSyscall(rip, tid, /*viaDr=*/true, &regs);
    if (ntdllContinueSyscallVa_ && matchedSlotAddr == ntdllContinueSyscallVa_ &&
        hasSavedKiExceptionSlot_ && activeExceptionMaskVa_ == ntdllContinueSyscallVa_) {
        (void)restoreInternalKiExceptionHardwareBp();
    }
    if (knownImmutableNtdllSyscall) {
        if (concealed) {
            syscallBurstSlotAddr_ = 0;
            syscallBurstStartTickMs_ = 0;
            syscallBurstPassThroughCount_ = 0;
        } else {
            const uint64_t nowMs = GetTickCount64();
            if (syscallBurstSlotAddr_ != matchedSlotAddr ||
                nowMs - syscallBurstStartTickMs_ > 250u) {
                syscallBurstSlotAddr_ = matchedSlotAddr;
                syscallBurstStartTickMs_ = nowMs;
                syscallBurstPassThroughCount_ = 1;
            } else if (++syscallBurstPassThroughCount_ >= 96u) {
                (void)clearInternalSyscallHardwareBp(matchedSlotAddr);
                promotedSyscallAddrs_.erase(matchedSlotAddr);
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    if (antiDebugStats_.directSyscallNtdllDrsArmed > 0)
                        --antiDebugStats_.directSyscallNtdllDrsArmed;
                }
                auto existing = std::find_if(retiredNtdllSyscalls_.begin(),
                                             retiredNtdllSyscalls_.end(),
                                             [&](const auto& e) { return e.va == matchedSlotAddr; });
                if (existing == retiredNtdllSyscalls_.end()) {
                    retiredNtdllSyscalls_.push_back({ matchedSlotAddr, nowMs, 0 });
                } else if (existing->rearmCount < 2u) {
                    existing->retiredTickMs = nowMs;
                }
                syscallBurstSlotAddr_ = 0;
                syscallBurstStartTickMs_ = 0;
                syscallBurstPassThroughCount_ = 0;
                char msg[192]{};
                std::snprintf(msg, sizeof(msg),
                    "auto-retired ntdll syscall DR trap at 0x%llX after >=96 benign pass-through calls in <=250 ms (timing-benchmark protection)",
                    static_cast<unsigned long long>(matchedSlotAddr));
                addAntiDebugWarning(msg);
            }
        }
    }
    if (!pendingVirtualPatchIndices_.empty() || !retiredNtdllSyscalls_.empty()) {
        const uint64_t nowMs = GetTickCount64();
        if (lastPendingVirtualPatchCheckMs_ == 0 ||
            nowMs - lastPendingVirtualPatchCheckMs_ >= 15u) {
            lastPendingVirtualPatchCheckMs_ = nowMs;
            pollRetiredNtdllSyscallCooldowns();
            tryArmPendingVirtualPatchDrs();
        }
    }
    if (!concealed) {
        // Pass-through syscall: set EFLAGS.RF=1 so the CPU executes this `0F 05`
        // once without re-triggering the execute DR breakpoint (zero extra #DB).
        if (willPause) needResumeFlag = true;
        else (void)setResumeFlag(tid);
    }
    return true;
}

bool Debugger::completePendingNtQueryObjectFilter(uint32_t tid) {
    auto it = pendingNtQueryObjectFilters_.find(tid);
    if (it == pendingNtQueryObjectFilters_.end()) return false;
    const PendingNtQueryObjectFilter pending = it->second;
    pendingNtQueryObjectFilters_.erase(it);
    if (!hProcess_ || isWow64_.load()) return true;
    auto thread = threads_.find(tid);
    if (thread == threads_.end()) return true;
    Registers regs;
    if (!ctxReadFull(thread->second, regs)) return true;
    if ((regs.r11 & TRAP_FLAG) != 0) {
        // `syscall` copies RFLAGS (including our temporary TF) into R11; scrub TF
        // from R11 immediately so post-syscall inspection sees clean R11 even on error.
        regs.r11 &= ~uint64_t{TRAP_FLAG};
        (void)ctxWriteFull(thread->second, regs);
    }
    if (static_cast<int32_t>(regs.rax) < 0) return true;

    HANDLE hp = (HANDLE)hProcess_;
    if (pending.kind == PostSyscallFilterKind::ParentPid || pending.spoofParentPid != 0) {
        if (pending.bufferLen >= 48u) {
            uint64_t parentField = 0;
            if (readRemoteExact(hp, pending.bufferVa + 40u, &parentField, sizeof(parentField)) &&
                parentField == static_cast<uint64_t>(GetCurrentProcessId())) {
                const uint64_t spoofed = static_cast<uint64_t>(pending.spoofParentPid);
                (void)writeRemoteExact(hp, pending.bufferVa + 40u, &spoofed, sizeof(spoofed));
            }
        }
        return true;
    }
    if (pending.kind == PostSyscallFilterKind::ThreadWin32StartAddress) {
        if (pending.bufferLen == sizeof(uint64_t)) {
            uint64_t startAddr = 0;
            HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll");
            const uint64_t localBreakin = localNtdll
                ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgUiRemoteBreakin")) : 0;
            const uint64_t localBreakPt = localNtdll
                ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgBreakPoint")) : 0;
            const uint64_t userThreadStart = localNtdll
                ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "RtlUserThreadStart")) : 0;
            if (userThreadStart &&
                readRemoteExact(hp, pending.bufferVa, &startAddr, sizeof(startAddr)) &&
                startAddr != 0 &&
                (startAddr == localBreakin || startAddr == localBreakPt)) {
                if (writeRemoteExact(hp, pending.bufferVa, &userThreadStart, sizeof(userThreadStart))) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    ++antiDebugStats_.queryCallsConcealed;
                    ++antiDebugStats_.directSyscallsConcealed;
                }
            }
        }
        return true;
    }
    if (pending.kind == PostSyscallFilterKind::VirtualMemoryProtect) {
        if (pending.bufferLen >= sizeof(MEMORY_BASIC_INFORMATION)) {
            auto nxIt = nxSyscallPages_.find(pending.targetPageBase);
            if (nxIt != nxSyscallPages_.end() && nxIt->second.originalProtect != 0) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (readRemoteExact(hp, pending.bufferVa, &mbi, sizeof(mbi)) &&
                    mbi.Protect == nxIt->second.demotedProtect) {
                    mbi.Protect = nxIt->second.originalProtect;
                    (void)writeRemoteExact(hp, pending.bufferVa, &mbi, sizeof(mbi));
                }
            }
        }
        return true;
    }
    size_t readBytes = std::min<size_t>(pending.bufferLen, 512u * 1024u);
    if (pending.returnLengthVa) {
        uint32_t retLen = 0;
        if (readRemoteExact(hp, pending.returnLengthVa, &retLen, sizeof(retLen)) &&
            retLen >= 104u && retLen <= readBytes) {
            readBytes = retLen;
        }
    }
    if (readBytes < 104u) return true;
    std::vector<uint8_t> buf(readBytes);
    SIZE_T got = 0;
    if (!ReadProcessMemory(hp, reinterpret_cast<LPCVOID>(pending.bufferVa),
                           buf.data(), buf.size(), &got) || got < 104u)
        return true;
    const size_t scrubbed = ScrubX64DebugObjectTypesBuffer(
        buf.data(), static_cast<size_t>(got), pending.infoClass);
    if (scrubbed > 0 && writeRemoteExact(hp, pending.bufferVa, buf.data(), static_cast<size_t>(got))) {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.debugObjectQueriesScrubbed += scrubbed;
    }
    return true;
}

void Debugger::writeAntiDebugDiagnosticLog(const char* phase, uint32_t excCode, uint64_t excVa) {
    if (!activeAntiDebugPolicy_.enabled() || stealthMode_.load(std::memory_order_acquire)) return;
    wchar_t exePath[MAX_PATH]{};
    const DWORD n = GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    if (!n || n >= MAX_PATH) return;
    std::wstring path(exePath, n);
    // Only emit the diagnostic log from the GUI workbench (DisasmStudio.exe), never test binaries.
    const size_t slash = path.find_last_of(L"\\/");
    const std::wstring baseName = slash == std::wstring::npos ? path : path.substr(slash + 1);
    if (_wcsicmp(baseName.c_str(), L"DisasmStudio.exe") != 0) return;
    const std::wstring logPath = (slash == std::wstring::npos ? std::wstring{} : path.substr(0, slash + 1)) +
                                 L"hide_debugger_diag.txt";

    const bool isSessionEnd = phase && std::strcmp(phase, "session_end") == 0;
    if (excCode != 0) {
        if (antiDebugDiagEvents_.size() >= 48) return;
        char line[160]{};
        const uint64_t rva = (antiDebugMainImageBase_ && excVa >= antiDebugMainImageBase_ &&
                              (!antiDebugMainImageSize_ || excVa - antiDebugMainImageBase_ < antiDebugMainImageSize_))
                           ? (excVa - antiDebugMainImageBase_) : 0;
        if (rva) {
            std::snprintf(line, sizeof(line), "%s exc=0x%08X at main+0x%llX (0x%llX)",
                          phase ? phase : "event", excCode,
                          static_cast<unsigned long long>(rva),
                          static_cast<unsigned long long>(excVa));
        } else {
            std::snprintf(line, sizeof(line), "%s exc=0x%08X at 0x%llX",
                          phase ? phase : "event", excCode,
                          static_cast<unsigned long long>(excVa));
        }
        if (!antiDebugDiagEvents_.empty() && antiDebugDiagEvents_.back() == line) return;
        antiDebugDiagEvents_.emplace_back(line);
        if (!isSessionEnd && antiDebugDiagEvents_.size() > 4) return;
    }

    AntiDebugSessionStats s;
    DebugProcessExitSnapshot exitSnap;
    std::string lastEv;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        s = antiDebugStats_;
        exitSnap = processExit_;
        lastEv = lastEvent_;
    }

    std::string text;
    text.reserve(2048);
    char hdr[512]{};
    std::snprintf(hdr, sizeof(hdr),
        "phase=%s pid=%u lastEvent=\"%s\" exited=%d exitCode=0x%08X\n"
        "policy: preserveInt=%d hideBeingDbg=%d ntdllDr=%d nxDirect=%d pinned=%zu maskDr=%d\n"
        "stats: fieldsNorm=%llu queryConcealed=%llu ctxMediated=%llu excCtxMasked=%llu dbgObjScrubbed=%llu vpatchArmed=%llu vpatchHits=%llu\n"
        "syscall: ntdllDrArmed=%llu pinnedArmed=%llu nxSites=%llu nxPages=%llu nxFaults=%llu nonSyscall=%llu drPromo=%llu drHits=%llu retired=%llu pruned=%llu obs=%llu concealed=%llu\n",
        phase ? phase : "", pid_, lastEv.c_str(),
        exitSnap.observed ? 1 : 0, exitSnap.code,
        s.policy.preserveCodeIntegrity ? 1 : 0,
        s.policy.hideBeingDebugged ? 1 : 0,
        s.policy.byteCleanNtdllDrHooks ? 1 : 0,
        s.policy.interceptDirectSyscalls ? 1 : 0,
        s.policy.pinnedDirectSyscallRvas.size(),
        s.policy.maskDebugRegisters ? 1 : 0,
        static_cast<unsigned long long>(s.memoryFieldsNormalized),
        static_cast<unsigned long long>(s.queryCallsConcealed),
        static_cast<unsigned long long>(s.contextCallsMediated),
        static_cast<unsigned long long>(s.exceptionContextsMasked),
        static_cast<unsigned long long>(s.debugObjectQueriesScrubbed),
        static_cast<unsigned long long>(s.virtualPatchesArmed),
        static_cast<unsigned long long>(s.virtualPatchHits),
        static_cast<unsigned long long>(s.directSyscallNtdllDrsArmed),
        static_cast<unsigned long long>(s.directSyscallPinnedArmed),
        static_cast<unsigned long long>(s.directSyscallCandidateSites),
        static_cast<unsigned long long>(s.directSyscallPagesArmed),
        static_cast<unsigned long long>(s.directSyscallNxExecFaults),
        static_cast<unsigned long long>(s.directSyscallNonSyscallFaults),
        static_cast<unsigned long long>(s.directSyscallDrPromotions),
        static_cast<unsigned long long>(s.directSyscallDrHits),
        static_cast<unsigned long long>(s.directSyscallPagesRetired),
        static_cast<unsigned long long>(s.directSyscallPagesPruned),
        static_cast<unsigned long long>(s.directSyscallsObserved),
        static_cast<unsigned long long>(s.directSyscallsConcealed));
    text += hdr;
    if (!s.recentDirectSyscalls.empty()) {
        text += "recentDirectSyscalls:\n";
        for (const auto& ev : s.recentDirectSyscalls) {
            char row[200]{};
            std::snprintf(row, sizeof(row),
                "  va=0x%llX rva=0x%llX ssn=0x%X %s cls=%u %s (%s) x%llu %s\n",
                static_cast<unsigned long long>(ev.va),
                static_cast<unsigned long long>(ev.rva),
                ev.ssn, ev.callName.c_str(), ev.infoClass,
                ev.concealed ? "CONCEALED" : "pass-through",
                ev.viaDr ? "DR" : "NX",
                static_cast<unsigned long long>(ev.count),
                ev.reason.c_str());
            text += row;
        }
    }
    if (!antiDebugDiagEvents_.empty()) {
        text += "exceptions:\n";
        for (const auto& e : antiDebugDiagEvents_) {
            text += "  " + e + "\n";
        }
    }
    if (!s.warnings.empty()) {
        text += "warnings:\n";
        for (const auto& w : s.warnings) text += "  " + w + "\n";
    }
    text += "------------------------------------------------------------\n";

    // Preserve a rolling multi-session history (up to ~64 KiB) on session_end so
    // testing Launch and then Attach keeps both complete traces in the file.
    std::string existing;
    if (phase && std::strcmp(phase, "session_end") == 0) {
        HANDLE rf = CreateFileW(logPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (rf != INVALID_HANDLE_VALUE) {
            DWORD sz = GetFileSize(rf, nullptr);
            if (sz > 0 && sz != INVALID_FILE_SIZE) {
                const DWORD keep = std::min<DWORD>(sz, 48u * 1024u);
                if (sz > keep) (void)SetFilePointer(rf, static_cast<LONG>(sz - keep), nullptr, FILE_BEGIN);
                existing.resize(keep);
                DWORD got = 0;
                if (ReadFile(rf, existing.data(), keep, &got, nullptr)) existing.resize(got);
                else existing.clear();
            }
            CloseHandle(rf);
        }
    } else {
        // Don't overwrite previous session_end logs with mid-session snapshots if a log already exists;
        // write mid-session snapshots to hide_debugger_live.txt and append completed sessions to hide_debugger_diag.txt.
        const std::wstring livePath = (slash == std::wstring::npos ? std::wstring{} : path.substr(0, slash + 1)) +
                                      L"hide_debugger_live.txt";
        HANDLE lf = CreateFileW(livePath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (lf != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            (void)WriteFile(lf, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
            CloseHandle(lf);
        }
        return;
    }

    const std::string combined = existing + text;
    HANDLE f = CreateFileW(logPath.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        (void)WriteFile(f, combined.data(), static_cast<DWORD>(combined.size()), &written, nullptr);
        CloseHandle(f);
    }
}

void Debugger::restoreAntiDebugState(bool targetAlive) {
    if (!hProcess_) return;
    if (targetAlive) reConcealWakeBeingDebugged();
    {
        std::lock_guard<std::mutex> lk(hProcMtx_);
        concealedBeingDebuggedAddrs_ = {};
        concealedBeingDebuggedCount_ = 0;
        wakeExposedBeingDebugged_.store(false, std::memory_order_release);
        x64DirectBreakPointWakeReady_.store(false, std::memory_order_release);
    }
    std::vector<std::pair<uint64_t, AntiTrap>> traps;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        traps.reserve(antiTraps_.size());
        for (const auto& entry : antiTraps_) traps.push_back(entry);
    }
    uint64_t trapRestoreFailures = 0;
    uint64_t memoryRestoreFailures = 0;
    if (targetAlive) {
        for (const auto& [va, trap] : traps) {
            uint8_t current = 0;
            // Conditional restore avoids overwriting self-modified code that replaced
            // our int3 after it was armed.
            if (!readByteRPM((HANDLE)hProcess_, va, current)) {
                ++trapRestoreFailures;
            } else if (current == 0xCC &&
                       !writeByteRPM((HANDLE)hProcess_, va, trap.orig)) {
                ++trapRestoreFailures;
            }
        }
        for (const PristineMemoryPatch& patch : antiDebugPatches_.patches()) {
            std::vector<uint8_t> current(patch.concealed.size());
            if (!readRemoteExact((HANDLE)hProcess_, patch.address,
                                 current.data(), current.size())) {
                ++memoryRestoreFailures;
                continue;
            }
            if (!PristinePatchSet::shouldRestore(patch, current)) continue;
            if (writeRemoteExact((HANDLE)hProcess_, patch.address,
                                 patch.original.data(), patch.original.size())) {
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.memoryFieldsRestored;
            } else {
                ++memoryRestoreFailures;
            }
        }
        for (const auto& [pageBase, page] : nxSyscallPages_) {
            if (!page.armed || page.retired) continue;
            MEMORY_BASIC_INFORMATION mbi{};
            if (VirtualQueryEx((HANDLE)hProcess_, reinterpret_cast<LPCVOID>(pageBase),
                               &mbi, sizeof(mbi)) &&
                mbi.State == MEM_COMMIT && mbi.Protect == page.demotedProtect) {
                DWORD oldProt = 0;
                if (!VirtualProtectEx((HANDLE)hProcess_, reinterpret_cast<LPVOID>(pageBase),
                                      0x1000u, page.originalProtect, &oldProt))
                    ++trapRestoreFailures;
            }
        }
        (void)clearAllInternalSyscallHardwareBps();
    }
    if (trapRestoreFailures || memoryRestoreFailures) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            antiDebugStats_.antiTrapRestoreFailures += trapRestoreFailures;
            antiDebugStats_.memoryFieldRestoreFailures += memoryRestoreFailures;
        }
        if (trapRestoreFailures)
            addAntiDebugWarning("one or more anti-debug trap bytes could not be restored");
        if (memoryRestoreFailures)
            addAntiDebugWarning("one or more PEB/heap fields could not be restored");
    }
    antiDebugPatches_.clear();
    directSyscallSsns_.clear();
    nxSyscallPages_.clear();
    promotedSyscallAddrs_.clear();
    pendingNxRearms_.clear();
    antiDebugMainImageBase_ = 0;
    antiDebugMainImageSize_ = 0;
    antiDebugMainImageGen_ = 0;
    antiDebugNtdllBase_ = 0;
    antiDebugNtdllSize_ = 0;
    antiDebugNtdllGen_ = 0;
    kiUserExceptionDispatcherVa_ = 0;
    ntdllContinueSyscallVa_ = 0;
    rtlRestoreContextVa_ = 0;
    ntdllQueryInfoProcessVa_ = 0;
    ntdllGetContextThreadVa_ = 0;
    activeExceptionMaskVa_ = 0;
    activeExceptionUnwindVa_ = 0;
    pendingKiExceptionMaskTid_ = 0;
    savedKiExceptionSlot_ = {};
    savedKiExceptionUnwindSlot_ = {};
    hasSavedKiExceptionSlot_ = false;
    hasSavedKiExceptionUnwindSlot_ = false;
    sessionIsLaunch_ = false;
    antiDebugExplorerPid_ = 0;
    pendingNtQueryObjectFilters_.clear();
    antiDebugDiagEvents_.clear();
    coreNtdllSyscallVas_.clear();
    pendingNtdllSyscallDrs_.clear();
    wow64ByteCleanDrTraps_.clear();
    pendingVirtualPatchIndices_.clear();
    lastPendingVirtualPatchCheckMs_ = 0;
    retiredNtdllSyscalls_.clear();
    injectedBreakinTids_.clear();
    syscallBurstSlotAddr_ = 0;
    syscallBurstStartTickMs_ = 0;
    syscallBurstPassThroughCount_ = 0;
    antiDebugCallHooksAllowed_ = true;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        antiTraps_.clear();
        antiTrapAddrs_.clear();
        antiDebugStats_.active = false;
    }
    activeAntiDebugPolicy_ = {};
    antiDebugRdtscBudgetRemaining_ = 0;
}

void Debugger::redirectInjectedBreakinThreadToKernelExit(uint32_t tid) {
    if (!hProcess_ || isWow64_.load() || !tid) return;
    if (injectedBreakinTids_.erase(tid) == 0) return;
    if (!activeAntiDebugPolicy_.hideBeingDebugged ||
        !activeAntiDebugPolicy_.preserveCodeIntegrity)
        return;
    auto threadIt = threads_.find(tid);
    if (threadIt == threads_.end() || !threadIt->second) return;
    uint64_t termVa = 0;
    if (antiDebugNtdllBase_ && antiDebugNtdllSize_) {
        termVa = resolveMappedExport(antiDebugNtdllBase_, antiDebugNtdllSize_, "NtTerminateThread");
    }
    if (!termVa) {
        if (HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll")) {
            termVa = reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "NtTerminateThread"));
        }
    }
    if (!termVa) return;
    uint8_t stub[32]{};
    if (!readRemoteExact((HANDLE)hProcess_, termVa, stub, sizeof(stub))) return;
    if (!ParseX64NtdllSyscallNumber(stub, sizeof(stub))) return;
    Registers r{};
    if (!ctxReadFull(threadIt->second, r)) return;
    // NtTerminateThread(NtCurrentThread() = -2, STATUS_SUCCESS = 0) terminates the
    // injected break-in helper directly in ring 0 so RtlExitUserThread / LdrShutdownThread
    // never runs target DLL_THREAD_DETACH TLS callbacks on a DbgUiRemoteBreakin thread.
    r.rcx = UINT64_MAX - 1u;
    r.rdx = 0;
    r.rip = termVa;
    r.rflags &= ~uint64_t{TRAP_FLAG};
    (void)ctxWriteFull(threadIt->second, r);
}

void Debugger::retireAntiDebugImage(uint64_t imageBase) {
    if (!imageBase) return;
    for (auto it = nxSyscallPages_.begin(); it != nxSyscallPages_.end(); ) {
        if (it->second.ownerImageBase == imageBase) it = nxSyscallPages_.erase(it);
        else ++it;
    }
    while (pendingNxRearms_.takeOwner(imageBase)) {}
    for (auto it = wow64ByteCleanDrTraps_.begin(); it != wow64ByteCleanDrTraps_.end(); ) {
        if (it->second.ownerImageBase == imageBase) it = wow64ByteCleanDrTraps_.erase(it);
        else ++it;
    }
    std::lock_guard<std::mutex> lk(mtx_);
    for (auto it = antiTraps_.begin(); it != antiTraps_.end(); ) {
        if (it->second.ownerImageBase == imageBase) it = antiTraps_.erase(it);
        else ++it;
    }
    // UNLOAD_DLL is delivered for an image whose mapping is going away. Never
    // write a saved byte here: the VA may already be inaccessible and may be
    // reused before detach. Retirement alone prevents stale masking/restoration.
    rebuildAntiTrapAddrs_();
}

void Debugger::refreshThreadList() {
    std::vector<ThreadInfo> list;
    for (auto& kv : threads_) {
        ThreadInfo ti; ti.tid = kv.first;
        Registers captured{};
        ti.ripValid = ctxReadFull(kv.second, captured);
        ti.rip = captured.rip;
        list.push_back(ti);
    }
    std::lock_guard<std::mutex> lk(mtx_);
    threadList_.swap(list);

}

// Real call-stack unwind of the stopped debuggee (debug thread only; the target is
// frozen at an event here, so its memory/contexts are stable). Uses DbgHelp's
// StackWalk64, driven by:
//   - ReadProcessMemory       -> read the debuggee's frames/return addresses
//   - SymFunctionTableAccess64 -> the .pdata unwind tables (function table access)
//   - SymGetModuleBase64       -> the image base covering a given address
// The debug thread owns a separate local-only DbgHelp session on the original
// process handle. Binary View's asynchronous symbol worker intentionally uses a
// duplicated handle so its network/PDB lifetime cannot race debugger teardown;
// sharing that worker session here would therefore be both incorrect and unsafe.
//
// WOW64-aware: a 32-bit target is walked as IMAGE_FILE_MACHINE_I386 over its
// WOW64_CONTEXT (same field layout as a 32-bit CONTEXT); a native target as
// IMAGE_FILE_MACHINE_AMD64 over the x64 CONTEXT. Names are filled best-effort here
// (SymFromAddr); the UI may re-resolve through its own heuristic namer.
void Debugger::unwindStack(uint32_t tid) {
    std::vector<CallStackFrame> frames;
    uint64_t seedRip = 0, seedRsp = 0, seedRbp = 0;
    uint64_t startingRevision = 0;
    {
        std::lock_guard<std::mutex> lock(mtx_);
        startingRevision = stackRevision_;
    }
    auto publish = [&] {
        std::lock_guard<std::mutex> lock(mtx_);
        // Direct context edits can run while DbgHelp owns its separate lock.
        // Never republish a walk across a retired context or memory observation.
        if (stackRevision_ != startingRevision) return;
        frames_.swap(frames);
        ++stackRevision_;
        if (!stackRevision_) ++stackRevision_;
        stackTid_ = tid;
        stackRip_ = seedRip; stackRsp_ = seedRsp; stackRbp_ = seedRbp;
    };
    auto it = threads_.find(tid);
    HANDLE hProc = (HANDLE)hProcess_;
    if (it == threads_.end() || !hProc) {
        publish(); return;
    }
    HANDLE hThread = (HANDLE)it->second;

    // The frame/stack/instruction seeds come from the thread's live context.
    STACKFRAME64 sf{};
    DWORD machine;
    // The CONTEXT StackWalk64 reads+updates. For WOW64 we keep a WOW64_CONTEXT and
    // hand its address in (StackWalk64 treats the pointer opaquely per `machine`).
    CONTEXT       ctx64{};
    WOW64_CONTEXT ctx32{};
    void* ctxPtr = nullptr;

    if (isWow64_.load()) {
        machine = IMAGE_FILE_MACHINE_I386;
        ctx32.ContextFlags = WOW64_CONTEXT_FULL;
        if (!Wow64GetThreadContext(hThread, &ctx32)) {
            publish(); return;
        }
        sf.AddrPC.Offset    = ctx32.Eip;  sf.AddrPC.Mode    = AddrModeFlat;
        sf.AddrFrame.Offset = ctx32.Ebp;  sf.AddrFrame.Mode = AddrModeFlat;
        sf.AddrStack.Offset = ctx32.Esp;  sf.AddrStack.Mode = AddrModeFlat;
        ctxPtr = &ctx32;
    } else {
        machine = IMAGE_FILE_MACHINE_AMD64;
        ctx64.ContextFlags = CONTEXT_FULL;
        if (!GetThreadContext(hThread, &ctx64)) {
            publish(); return;
        }
        sf.AddrPC.Offset    = ctx64.Rip; sf.AddrPC.Mode    = AddrModeFlat;
        sf.AddrFrame.Offset = ctx64.Rbp; sf.AddrFrame.Mode = AddrModeFlat;  // ignored by x64 walk, seeded anyway
        sf.AddrStack.Offset = ctx64.Rsp; sf.AddrStack.Mode = AddrModeFlat;
        ctxPtr = &ctx64;
    }

    seedRip = sf.AddrPC.Offset; seedRsp = sf.AddrStack.Offset; seedRbp = sf.AddrFrame.Offset;
    // StackWalk64's first successful result differs across machines. Always
    // retain the captured current instruction explicitly, even if unwind fails.
    frames.push_back({seedRip, seedRbp, seedRsp, {}});
    const size_t kMaxFrames = 256;
    {
        // DbgHelp's Sym*/StackWalk64 are process-global single-threaded: serialize the
        // whole walk against the asynchronous symbol worker (see DbgHelpLock.h).
        // The debug-owned session invades/refreshes the process module list so
        // .pdata unwind tables are available without depending on UI activity.
        std::lock_guard<std::recursive_mutex> dhlk(DbgHelpMutex());
        const DWORD previousOptions = SymGetOptions();
        struct RestoreDbgHelpOptions {
            DWORD value;
            ~RestoreDbgHelpOptions() { SymSetOptions(value); }
        } restoreOptions{previousOptions};
        DWORD localOptions = previousOptions | SYMOPT_DEFERRED_LOADS |
                             SYMOPT_UNDNAME | SYMOPT_FAIL_CRITICAL_ERRORS |
                             SYMOPT_NO_PROMPTS;
#ifdef SYMOPT_DISABLE_SYMSRV_AUTODETECT
        localOptions |= SYMOPT_DISABLE_SYMSRV_AUTODETECT;
#endif
        SymSetOptions(localOptions);
        if (!dbgHelpSessionInited_) {
            dbgHelpSessionInited_ = SymInitialize(hProc, ".", TRUE) != FALSE;
        }
        if (dbgHelpSessionInited_) SymRefreshModuleList(hProc);
    for (size_t n = 0; n < kMaxFrames && frames.size() < kMaxFrames; ++n) {
        if (!StackWalk64(machine, hProc, hThread, &sf, ctxPtr,
                         /*ReadMemoryRoutine*/        nullptr,  // null -> StackWalk64 uses ReadProcessMemory(hProc)
                         /*FunctionTableAccess*/      dbgHelpSessionInited_ ? SymFunctionTableAccess64 : nullptr,
                         /*GetModuleBase*/            dbgHelpSessionInited_ ? SymGetModuleBase64 : nullptr,
                         /*TranslateAddress*/         nullptr))
            break;
        uint64_t pc = sf.AddrPC.Offset;
        if (!pc) break;   // unwound off the top of the stack
        if (n == 0 && pc == seedRip && sf.AddrStack.Offset == seedRsp) continue;
        if (!frames.empty() && frames.back().pc == pc &&
            frames.back().stackPtr == sf.AddrStack.Offset) break;

        CallStackFrame f;
        f.pc       = pc;
        f.frameSp  = sf.AddrFrame.Offset;
        f.stackPtr = sf.AddrStack.Offset;
        // Best-effort symbol (the UI re-resolves through its own namer anyway).
        ULONG64 buf[(sizeof(SYMBOL_INFO) + 256 + sizeof(ULONG64) - 1) / sizeof(ULONG64)] = {0};
        SYMBOL_INFO* si = reinterpret_cast<SYMBOL_INFO*>(buf);
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen   = 255;
        DWORD64 disp = 0;
        // Older PCs are continuations: use the byte before the continuation to
        // identify the caller when the return lands exactly on a symbol boundary.
        if (dbgHelpSessionInited_ && SymFromAddr(hProc, pc - 1, &disp, si) && si->NameLen)
            f.name.assign(si->Name, si->NameLen < si->MaxNameLen ? si->NameLen : si->MaxNameLen);
        frames.push_back(std::move(f));

        // A self-referential frame (AddrPC unchanged with zero frame movement) means
        // the walk stalled; stop rather than spin to the cap.
        if (n > 0 && sf.AddrReturn.Offset == sf.AddrPC.Offset && !sf.AddrFrame.Offset) break;
    }
    }   // release DbgHelpMutex before taking mtx_

    publish();
}

// Evaluate a breakpoint's condition for the stopped thread (debug thread).
// ---- debug-thread main loop -------------------------------------------------

void Debugger::threadEntry(uint32_t pid, bool launch, std::wstring applicationPath,
                           std::wstring commandLine, bool breakAtEntry,
                           std::optional<DllDebugLaunchPlan> dllPlan,
                           bool containedJob, uint64_t controlEpoch,
                           bool runAsInvoker, bool runFreely) noexcept {
    try {
        threadMain(pid, launch, std::move(applicationPath), std::move(commandLine),
                   breakAtEntry, std::move(dllPlan), containedJob, controlEpoch,
                   runAsInvoker, runFreely);
    } catch (const std::exception& e) {
        emergencyThreadCleanup("debugger worker initialization exception; cleanup required");
        (void)e;
    } catch (...) {
        emergencyThreadCleanup("debugger worker exception: unknown failure");
    }
    { std::lock_guard lock(mtx_); ownerFinished_ = true; detachCompletedAttempt_ = detachAttempt_; }
    cmdCv_.notify_all();
}

void Debugger::hideProcessHandleForCleanup() {
    std::lock_guard lock(hProcMtx_);
    // Public reads lose their handle immediately; the exact allocation ledger
    // owner survives until retained native repair and final close finish.
    hProcessShared_ = nullptr;
    concealedBeingDebuggedAddrs_ = {};
    concealedBeingDebuggedCount_ = 0;
    wakeExposedBeingDebugged_.store(false, std::memory_order_release);
}

void Debugger::emergencyThreadCleanup(const char* reason) noexcept {
    // Mutating event dispatch and retryable cleanup have their own catches while
    // their local ownership survives. This outer boundary handles initialization
    // failures only; even here a rejected native detach retains its event owner.
    try {
        hideProcessHandleForCleanup();
        { std::lock_guard lock(mtx_); beginTargetCommandTeardownLocked(); }
        for (;;) {
            serviceMemoryCommands(controlEpoch_);
            serviceRegisterCommands(controlEpoch_,false);
            serviceHardwareBreakpointCommands(controlEpoch_,nullptr,false);
            { std::unique_lock lock(mtx_);
              if (activeMemoryCommand_ || activeRegisterCommand_ || hardwareCommandsBlockLocked()) { cmdCv_.wait_for(lock, std::chrono::milliseconds(100)); continue; } }
            const bool samplesComplete=reconcileExecutionSamples();
            bool safe = samplesComplete && !nativeDebugObjectOwned_;
            if (!safe && samplesComplete && !nativeMutationsPending()) {
                safe = DebugActiveProcessStop(pid_) != FALSE;
                if (safe) nativeDebugObjectOwned_ = false;
            }
            if (!safe && hProcess_ && WaitForSingleObject((HANDLE)hProcess_, 0) == WAIT_OBJECT_0) {
                std::string error;
                safe = reconcileNativeMutations(error) && reconcileExecutionSamples();
                if (safe) nativeDebugObjectOwned_ = false;
            }
            if (safe) break;
            std::unique_lock lock(mtx_);
            cleanupOnly_ = true;
            enterPausedStateLocked();
            quit_ = false;
            pendingCommand_ = {};
            startupOk_ = false; startupDone_ = true;
            try { lastEvent_ = "Debugger initialization cleanup failed; Retry Detach"; startupErr_ = reason; }
            catch (...) {} // formatting cannot release native ownership
            detachCompletedAttempt_ = detachAttempt_;
            const uint64_t completed = detachCompletedAttempt_;
            cmdCv_.notify_all();
            do {
                cmdCv_.wait_for(lock, std::chrono::milliseconds(250));
            } while (detachAttempt_ == completed && !destroying_);
            quit_ = true;
        }
        {
            std::lock_guard lock(mtx_);
            commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, "initialization cleanup");
            activeExecutionCommand_ = 0;
            pendingCommand_ = {};
            releaseObserverCommandsLocked(hProcess_ && WaitForSingleObject((HANDLE)hProcess_,0)==WAIT_OBJECT_0);
            threadHandles_.clear(); threadList_.clear(); activeTid_ = 0;
            state_ = DbgState::Detached; cleanupOnly_ = false;
            startupOk_ = false; startupDone_ = true;
            try { lastEvent_ = reason; startupErr_ = reason; } catch (...) {}
        }
        for (auto& [tid, handle] : threads_) if (handle) CloseHandle((HANDLE)handle);
        threads_.clear();
        {
            std::lock_guard lock(hProcMtx_);
            if (hProcess_) CloseHandle((HANDLE)hProcess_);
            hProcess_ = nullptr; hProcessShared_ = nullptr; hProcessIdentity_ = {};
            nativeMemoryOwner_.reset(); // only after native cleanup proved release
            remoteAllocs_.clear(); remoteRegisterBuffers_.clear();
        }
    } catch (...) {
        // A mutex/runtime failure cannot be made safe by dropping a live native
        // owner. Keep the thread and process authority until forced destruction
        // can be resolved externally, without releasing the debug object.
        while (nativeDebugObjectOwned_) Sleep(250);
    }
    startupOk_ = false; startupDone_ = true;
    cmdCv_.notify_all();
}

void Debugger::threadMain(uint32_t pid, bool launch, std::wstring applicationPath,
                          std::wstring commandLine, bool breakAtEntry,
                          std::optional<DllDebugLaunchPlan> dllPlan,
                          bool containedJob, uint64_t controlEpoch,
                          bool runAsInvoker, bool runFreely) {
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (controlEpoch != controlEpoch_ || quit_.load() ||
            (lifecycleAttaching_.load() && lifecycleCancel_.load())) {
            startupErr_ = "debugger session was cancelled or superseded before startup";
            startupOk_ = false;
            startupDone_ = true;
            cmdCv_.notify_all();
            return;
        }
        activeAntiDebugPolicy_ = antiDebugPolicy_;
        antiDebugStats_ = {};
        antiDebugStats_.active = activeAntiDebugPolicy_.enabled();
        antiDebugStats_.policy = activeAntiDebugPolicy_;
        antiTraps_.clear();
        antiTrapAddrs_.clear();
    }
    directSyscallSsns_.clear();
    nxSyscallPages_.clear();
    promotedSyscallAddrs_.clear();
    pendingNxRearms_.clear();
    antiDebugMainImageBase_ = 0;
    antiDebugMainImageSize_ = 0;
    antiDebugMainImageGen_ = 0;
    antiDebugNtdllBase_ = 0;
    antiDebugNtdllSize_ = 0;
    antiDebugNtdllGen_ = 0;
    kiUserExceptionDispatcherVa_ = 0;
    ntdllContinueSyscallVa_ = 0;
    rtlRestoreContextVa_ = 0;
    ntdllQueryInfoProcessVa_ = 0;
    ntdllGetContextThreadVa_ = 0;
    activeExceptionMaskVa_ = 0;
    activeExceptionUnwindVa_ = 0;
    pendingKiExceptionMaskTid_ = 0;
    savedKiExceptionSlot_ = {};
    savedKiExceptionUnwindSlot_ = {};
    hasSavedKiExceptionSlot_ = false;
    hasSavedKiExceptionUnwindSlot_ = false;
    sessionIsLaunch_ = launch;
    antiDebugExplorerPid_ = (activeAntiDebugPolicy_.hideBeingDebugged &&
                             activeAntiDebugPolicy_.hideProcessDebugQueries)
                          ? lookupSessionExplorerPid()
                          : 0;
    pendingNtQueryObjectFilters_.clear();
    antiDebugDiagEvents_.clear();
    coreNtdllSyscallVas_.clear();
    pendingNtdllSyscallDrs_.clear();
    wow64ByteCleanDrTraps_.clear();
    pendingVirtualPatchIndices_.clear();
    lastPendingVirtualPatchCheckMs_ = 0;
    retiredNtdllSyscalls_.clear();
    injectedBreakinTids_.clear();
    antiDebugRdtscBudgetRemaining_ =
        activeAntiDebugPolicy_.rdtsc == RdtscInterception::Off
        ? 0 : kAntiDebugRdtscSessionBudget;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.rdtscDiscoveryBudgetTotal = antiDebugRdtscBudgetRemaining_;
        antiDebugStats_.rdtscDiscoveryBudgetRemaining = antiDebugRdtscBudgetRemaining_;
    }
    antiDebugPatches_.clear();
    if (activeAntiDebugPolicy_.syntheticClock ||
        activeAntiDebugPolicy_.rdtsc != RdtscInterception::Off)
        antiDebugClock_.reset(productionSyntheticClockConfig());
    else
        antiDebugClock_.reset();
    {
        std::lock_guard<std::mutex> lk(mtx_);
        antiDebugStats_.clockQpcFrequency = antiDebugClock_.qpcFrequency();
    }
    std::shared_ptr<const debugger_detail::HeapInventoryEvidence> heapInventory;
    if (!launch && activeAntiDebugPolicy_.normalizeProcessHeap) {
        heapInventory = debugger_detail::CaptureHeapInventory(pid, [this] {
            return quit_.load() || (lifecycleAttaching_.load() && lifecycleCancel_.load());
        });
    }
    if (quit_.load() || (lifecycleAttaching_.load() && lifecycleCancel_.load())) {
        std::lock_guard lock(mtx_);
        startupErr_ = "debugger session was cancelled before native startup";
        startupOk_ = false;
        startupDone_ = true;
        cmdCv_.notify_all();
        return;
    }
    HANDLE sandboxJob = nullptr;
    (void)EnableCurrentProcessDebugPrivilege();
    if (launch) {
        // The thread that creates a DEBUG-flagged process must be the same one that
        // pumps WaitForDebugEvent, so the process is created here on the debug thread.
        STARTUPINFOW si{}; si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        // CreateProcessW may write to the command-line buffer, so pass a mutable copy.
        std::vector<wchar_t> cmd(commandLine.begin(), commandLine.end());
        cmd.push_back(L'\0');
        const std::wstring workingDirectory = dllPlan ? std::wstring{}
                                                       : executableDirectory(applicationPath);
        DWORD creationFlags = DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_CONSOLE;
        if (containedJob) creationFlags |= CREATE_SUSPENDED;
        std::vector<wchar_t> customEnv;
        if (runAsInvoker) {
            if (LPWCH envBlock = GetEnvironmentStringsW()) {
                const wchar_t* cur = envBlock;
                while (*cur) {
                    const size_t len = std::wcslen(cur);
                    if (_wcsnicmp(cur, L"__COMPAT_LAYER=", 15) != 0) {
                        customEnv.insert(customEnv.end(), cur, cur + len + 1);
                    }
                    cur += len + 1;
                }
                FreeEnvironmentStringsW(envBlock);
            }
            const wchar_t compat[] = L"__COMPAT_LAYER=RunAsInvoker";
            customEnv.insert(customEnv.end(), compat, compat + std::size(compat));
            customEnv.push_back(L'\0');
            creationFlags |= CREATE_UNICODE_ENVIRONMENT;
        }
        BOOL ok = CreateProcessW(applicationPath.c_str(), cmd.data(), nullptr, nullptr, FALSE,
                                 creationFlags,
                                 customEnv.empty() ? nullptr : customEnv.data(),
                                 workingDirectory.empty() ? nullptr : workingDirectory.c_str(),
                                 &si, &pi);
        if (!ok) {
            const DWORD error = GetLastError();
            std::lock_guard<std::mutex> lk(mtx_);
            startupErr_ = error == ERROR_ELEVATION_REQUIRED
                ? "This executable requires administrator rights (Windows error 740). Restart DisasmStudio as administrator, or retry with Launch as Invoker."
                : "CreateProcess failed (err " + std::to_string(error) +
                  ") - check the path / bitness, or run as Administrator.";
            startupOk_ = false; startupDone_ = true; cmdCv_.notify_all();
            return;
        }
        if (containedJob) {
            sandboxJob = CreateJobObjectW(nullptr, nullptr);
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
            limits.BasicLimitInformation.LimitFlags =
                JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
            // Allow helper/updater/conhost child processes spawned during unpack
            // startup while still bounding the job and killing all on close.
            limits.BasicLimitInformation.ActiveProcessLimit = 32;
            if (!sandboxJob ||
                !SetInformationJobObject(sandboxJob, JobObjectExtendedLimitInformation,
                                         &limits, sizeof(limits)) ||
                !AssignProcessToJobObject(sandboxJob, pi.hProcess)) {
                const DWORD e = GetLastError();
                // The target is still CREATE_SUSPENDED. Never resume an uncontained
                // target on this failure path; request termination while it cannot run.
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                if (sandboxJob) CloseHandle(sandboxJob);
                std::lock_guard<std::mutex> lk(mtx_);
                startupErr_ = "Could not contain the unpack target in a Windows job (err " +
                              std::to_string(e) + ").";
                startupOk_ = false; startupDone_ = true; cmdCv_.notify_all();
                return;
            }
            if (ResumeThread(pi.hThread) == static_cast<DWORD>(-1)) {
                const DWORD e = GetLastError();
                // Assignment already succeeded, so terminate through the job as
                // well as the direct process handle before releasing ownership.
                TerminateJobObject(sandboxJob, 1);
                TerminateProcess(pi.hProcess, 1);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                CloseHandle(sandboxJob);
                sandboxJob = nullptr;
                std::lock_guard<std::mutex> lk(mtx_);
                startupErr_ = "Could not resume the contained unpack target (err " +
                              std::to_string(e) + ").";
                startupOk_ = false; startupDone_ = true; cmdCv_.notify_all();
                return;
            }
        }
        pid = pi.dwProcessId;
        // We receive our own process/thread handles via the debug events; the ones
        // CreateProcess returned are redundant.
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else if (!DebugActiveProcess(pid)) {
        const DWORD error = GetLastError();
        std::string message = debugWindowsFailure("DebugActiveProcess", error);
        if (error == ERROR_ACCESS_DENIED)
            message += " Check the target's elevation and whether another debugger already owns it.";
        std::lock_guard<std::mutex> lk(mtx_);
        startupErr_ = std::move(message);
        startupOk_ = false; startupDone_ = true; cmdCv_.notify_all();
        return;
    }
    nativeDebugObjectOwned_ = true;
    DebugSetProcessKillOnExit(FALSE);
    executionFailure_.clear();
    hardwareReconciliationRequired_ = false;
    { std::lock_guard lock(mtx_); mutationError_.clear(); }
    uint64_t activeSessionGeneration = 0;
    uint64_t moduleLoadGeneration = 0;
    { std::lock_guard<std::mutex> lk(mtx_); pid_ = pid; state_ = DbgState::Running;
      ++sessionGeneration_;
      if (!sessionGeneration_) ++sessionGeneration_;
      observationRevision_ = 1;
      processExit_ = {};
      resetExecutionHistoryLocked();
      memoryAccessCapture_ = {};
      memoryAccessPrevious_ = {};
      memoryAccessStep_ = {};
      activeSessionGeneration = sessionGeneration_;
      networkProbeBps_.clear(); networkProbeBpAddrs_.clear();
      networkReturnBps_.clear(); networkReturnBpAddrs_.clear();
      networkEvents_.clear(); networkEventSequence_ = 0;
      networkCoverage_ = {};
      networkCoverage_.sessionGeneration = sessionGeneration_;
      networkCoverage_.pid = pid;
      networkCoverage_.requested = false;
      netTapArmed_ = false;
      authorizationBps_.clear(); authorizationBpAddrs_.clear();
      authorizationReturnBps_.clear(); authorizationReturnBpAddrs_.clear();
      authorizationPendingReturnCount_ = 0;
      authorizationPendingReturnsDropped_ = 0;
      containedJob_ = containedJob;
      dllHostedLaunch_ = dllPlan.has_value();
      lastEvent_ = launch ? "launched" : "attached";
      // The startup flags MUST be published under mtx_. The waiter in attach()/
      // launchAndAttach() evaluates `startupDone_` while holding mtx_ and then blocks
      // on cmdCv_; setting the flag + notifying outside the lock races with that
      // check-then-wait and can drop the wakeup, hanging the UI forever on attach.
      startupOk_ = true; startupDone_ = true; }
    networkPendingReturns_.clear();
    authorizationPendingReturns_.clear();
    { std::lock_guard<std::mutex> lk(mtx_); networkPendingPayloadBytes_ = 0; }
    networkHandleLineage_.clear();
    cmdCv_.notify_all();

    // Launch + break-at-entry: don't stop on the loader breakpoint; instead arm a
    // one-shot breakpoint at the program entry and continue, landing the user on
    // the first instruction of their code. Captured on CREATE_PROCESS_DEBUG_EVENT.
    bool     wantEntryBreak = launch && breakAtEntry && !runFreely;
    uint64_t entryAddr      = 0;

    // --- parked on a user breakpoint (byte restored, RIP backed up) ---
    debugger_detail::ParkedBreakpointState parkedBreakpoint;

    debugger_detail::BreakpointStepOff stepOff;
    const auto stepThreadIdentity=[&](uint32_t tid) {
        std::lock_guard lock(mtx_);
        const auto found=std::find_if(threadHandles_.begin(),threadHandles_.end(),[&](const auto& value){return value.first==tid;});
        return found==threadHandles_.end()?DebugThreadIdentity{}:DebugThreadIdentity{{pid,activeSessionGeneration},found->first,found->incarnation};
    };
    const auto beginStepOff=[&](uint64_t address,ReArmOwner owner,uint32_t tid,
        AfterReArm after=AfterReArm::FreeRun,StepCmd command=StepCmd::Continue) {
        if(!stepOff.begin({stepThreadIdentity(tid),address,owner,after,command})) {
            recordExecutionFailure("Breakpoint step-off owner is unavailable or still pending; target remains paused");
            return false;
        }
        return true;
    };
    const auto parkBreakpoint=[&](uint64_t address,ReArmOwner owner,uint32_t tid) {
        if(parkedBreakpoint.park({stepThreadIdentity(tid),address,owner}))return true;
        recordExecutionFailure("parked breakpoint belongs to another native thread; target remains paused");return false;
    };

    debugger_detail::StepExecutionState stepExecution;
    const auto beginStepOut=[&](uint32_t tid) {
        const auto found=threads_.find(tid);Registers observed{};
        const auto identity=stepThreadIdentity(tid);
        if(found==threads_.end() || !ctxReadFull(found->second,observed) || !identity.valid()) {
            recordExecutionFailure("Step out requires the current thread and captured stack pointer; target remains paused");return false;
        }
        stepExecution.cancel();
        return stepExecution.beginOut(identity,observed.rsp);
    };

    bool recordingPath = false; // event-owner state; UI only receives copied observations
    uint32_t recordingTid = 0;
    uint64_t recordingGeneration = 0;
    auto finishRecordingPath = [&](std::string reason) {
        recordingPath = false;
        std::lock_guard lock(mtx_);
        if (executionHistory_.generation == recordingGeneration)
            finishExecutionHistoryLocked(std::move(reason));
    };
    auto captureExecutionHistory = [&](bool terminal, bool completedSingleStep = false) -> std::string {
        const auto thread = threads_.find(recordingTid);
        ExecutionHistoryEntry entry;
        entry.fromPreviousSingleStep = completedSingleStep && !terminal;
        if (thread == threads_.end() || !ctxReadFull(thread->second, entry.regs))
            return "Recording stopped: selected thread context is unavailable";
        size_t wanted = entry.bytes.size();
        if (UINT64_MAX - entry.regs.rip < wanted) wanted = size_t(UINT64_MAX - entry.regs.rip);
        size_t got = wanted ? readMemoryMasked(entry.regs.rip, entry.bytes.data(), wanted) : 0;
        // ReadProcessMemory can reject an entire cross-page request. Retain
        // only the prefix that can actually be read, never zero-filled guesses.
        if (!got) {
            while (got < wanted && readMemoryMasked(entry.regs.rip + got,
                    entry.bytes.data() + got, 1) == 1) ++got;
        }
        entry.byteCount = static_cast<uint8_t>(got);
        size_t count = 0;
        {
            std::lock_guard lock(mtx_);
            if (executionHistory_.generation != recordingGeneration || !executionHistory_.recording)
                return "Recording cancelled";
            auto& entries = executionHistory_.entries;
            // TF already observed the destination before an INT3 at that same
            // address. The breakpoint event refines that terminal observation;
            // it does not mean the original instruction executed twice.
            if (terminal && !entries.empty() && entries.back().regs.rip == entry.regs.rip) {
                entry.sequence = entries.back().sequence;
                // Preserve verified adjacency only if this refinement did not
                // change the captured register state (debugger TF/RF aside).
                Registers previous = entries.back().regs, current = entry.regs;
                previous.rflags &= ~uint64_t{0x10100}; current.rflags &= ~uint64_t{0x10100};
                entry.fromPreviousSingleStep = entries.back().fromPreviousSingleStep &&
                    previous == current;
                entries.back() = entry;
            } else if (entries.size() < kExecutionHistoryMaxEntries) {
                entry.sequence = entries.size() + 1;
                entries.push_back(entry);
            }
            count = entries.size();
            ++executionHistory_.revision;
        }
        if (terminal) return {};
        if (count == kExecutionHistoryMaxEntries) {
            std::lock_guard lock(mtx_); recordingEndOutcome_ = DebugCommandOutcome::Succeeded;
            return "Recording stopped at the 10,000-observation limit";
        }
        IDisassembler* dis = isWow64_.load() ? ownDis32_.get() : ownDis_.get();
        Instruction instruction;
        if (!dis || !got || !dis->decodeOne(entry.bytes.data(), got, entry.regs.rip, instruction) ||
            !instruction.length || instruction.length > got || instruction.length > 15)
            return "Recording stopped before unreadable or undecodable instruction bytes";
        if (instruction.isBranch || instruction.isCall || instruction.isRet) {
            // The decoder's branch type covers immediate pointers, RETF, and
            // FF /3 and /5 memory operands after their actual legacy/REX
            // prefixes. Byte-position guesses can confuse these with near
            // transfers or even with a prefix byte inside another instruction.
            ZydisDecoder decoder;
            ZydisDecodedInstruction native{};
            const bool is32 = isWow64_.load();
            if (ZYAN_FAILED(ZydisDecoderInit(&decoder,
                    is32 ? ZYDIS_MACHINE_MODE_LEGACY_32 : ZYDIS_MACHINE_MODE_LONG_64,
                    is32 ? ZYDIS_STACK_WIDTH_32 : ZYDIS_STACK_WIDTH_64)) ||
                ZYAN_FAILED(ZydisDecoderDecodeInstruction(&decoder, nullptr,
                    entry.bytes.data(), got, &native)) || native.length != instruction.length)
                return "Recording stopped: native branch encoding could not be verified";
            if (native.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR)
                return "Recording stopped before a far control transfer; execution-mode changes are unrecorded";
        }
        // These instructions can change privilege/mode, save/restore our TF, or
        // suppress the next #DB. In particular, PUSHF must not leave a saved
        // debugger stepping bit that a later POPF could restore after recording.
        const std::string& mnemonic = instruction.mnemonic;
        if (mnemonic == "syscall" || mnemonic == "sysenter" || mnemonic == "sysexit" ||
            mnemonic == "sysret" || mnemonic == "int" || mnemonic == "int1" ||
            mnemonic == "icebp" || mnemonic == "iret" || mnemonic == "iretd" ||
            mnemonic == "iretq" || mnemonic == "pushf" || mnemonic == "pushfd" ||
            mnemonic == "pushfq" || mnemonic == "popf" || mnemonic == "popfd" ||
            mnemonic == "popfq" || mnemonic == "lss" || mnemonic == "xbegin" ||
            ((mnemonic == "mov" || mnemonic == "pop") &&
                instruction.operands.rfind("ss", 0) == 0))
            return "Recording stopped before a system or control-state transition; kernel execution is unrecorded";
        return {};
    };

    // A selected ntdll hook only conceals selected information classes. Calls
    // outside policy are passed through by restoring the entry byte for exactly
    // one instruction, trap-stepping it, then re-arming the internal hook.
    AntiDebugRearmState antiRearms;
    auto abandonAntiRearms = [&](bool reportFailures) {
        while (auto pending = antiRearms.takeAny()) {
            if (!setTrapFlag(pending->tid, false) && reportFailures)
                addAntiDebugWarning(
                    "could not clear TF while abandoning a pending Hide Debugger hook");
        }
    };

    // An internal trace breakpoint restores its byte and trap-steps that original
    // instruction once. Unlike a user breakpoint it is never re-armed.
    uint32_t traceStepTid = 0;
    bool     traceStepFreeRun = false;

    // --- one-shot temporary breakpoint (run-to / step-over return / step-out skip) ---
    debugger_detail::TemporaryBreakpointState temporary;
    debugger_detail::DeferredBreakpointRearm deferredRearm;
    bool   breakpointTransitionFailed = false;
    bool   breakpointCleanupComplete = true;
    bool   traceEventCleanupComplete = true;

    // A software breakpoint is process-wide. While its original instruction is
    // exposed for one owner thread, suspend peers so none can execute through the
    // temporarily disarmed address. The set contains only suspend counts acquired
    // here; user-frozen threads keep their independent count.
    debugger_detail::StepSuspensionIo stepSuspensionIo;
    stepSuspensionIo.duplicate=[](void* original)->void* {
        HANDLE copy=nullptr;
        return DuplicateHandle(GetCurrentProcess(),static_cast<HANDLE>(original),GetCurrentProcess(),&copy,0,FALSE,DUPLICATE_SAME_ACCESS)?copy:nullptr;
    };
    stepSuspensionIo.close=[](void* original){CloseHandle(static_cast<HANDLE>(original));};
    stepSuspensionIo.suspend=&suspendThreadExact;
    stepSuspensionIo.resume=[](void* original){return ResumeThread(static_cast<HANDLE>(original))!=DWORD(-1);};
    stepSuspensionIo.exited=&exactThreadHasExited;
    debugger_detail::StepSuspensionOwner stepSuspensions(stepSuspensionIo);

    bool   firstBreakpoint = true;
    bool   heldPreTlsInitialStop = false;
    // A WOW64 (32-bit) target raises MORE than one loader breakpoint during startup
    // (the x64 ntdll one, then the 32-bit wow64 ntdll one). They must be swallowed,
    // not passed back as unhandled (which terminates the process). loaderPhase stays
    // true until the first user-visible stop.
    bool   loaderPhase = true;
    uint32_t mainTid = 0;   // the process main thread (shown when the user hits Pause)
    uint64_t mainImageBase = 0, mainImageSize = 0;
    uint64_t mainImageLoadGeneration = 0;
    std::string mainImageName, mainImagePath;
    bool mainAntiDebugArmed = false;
    bool antiDebugHeapRetryPending = false;
    std::vector<HANDLE> attachFrozenThreads;
    auto resumeAttachFrozenThreads = [&]() {
        for (HANDLE h : attachFrozenThreads) {
            if (h) (void)ResumeThread(h);
        }
        attachFrozenThreads.clear();
    };

    // --- JVM awareness (Java EXEs) ---
    // The VM module's mapped range, captured from its LOAD_DLL event; bounds
    // IsJvmInternalException so HotSpot's intentional AVs (null checks, safepoint
    // polls) pass through without pausing or spamming events.
    uint64_t jvmBase = 0, jvmSize = 0;
    // JNI_CreateJavaVM one-shot waiting for the single temp-bp slot to free up
    // (a step's temp bp may be in flight when jvm.dll loads).
    uint64_t pendingJvmInitVA = 0;

    // Keep module identity after a one-shot is consumed: its historical hit must
    // never color a later image loaded at the same address.
    std::unordered_set<uint64_t> traceImageBases;
    struct QueuedTraceHit { uint64_t address = 0; TraceBp site; };
    // Windows can queue another thread's INT3 before the first event freezes
    // the process. Retain only peers proved to be at this exact trap's RIP+1.
    // One outstanding event per known thread bounds this metadata by the target's
    // existing thread set, independently of trace restarts and plan length.
    std::unordered_map<uint32_t, QueuedTraceHit> queuedTraceHits;
    // A paused user breakpoint may already have trapped other threads before
    // Windows froze the first event. Disabling it must retire those exact queued
    // exceptions too, without forwarding our old INT3 to the target as native.
    DisabledSoftwareBreakpointHits queuedDisabledBreakpointHits;
    std::unordered_map<uint64_t, size_t> queuedTraceAddressRefs;
    auto retireQueuedTraceHit = [&](uint32_t tid) {
        const auto it = queuedTraceHits.find(tid);
        if (it == queuedTraceHits.end()) return;
        if (auto refs = queuedTraceAddressRefs.find(it->second.address);
            refs != queuedTraceAddressRefs.end() && --refs->second == 0)
            queuedTraceAddressRefs.erase(refs);
        queuedTraceHits.erase(it);
    };
    auto captureQueuedTracePeers = [&](uint32_t excludedTid = 0) {
        for (const auto& [peerTid, peerHandle] : threads_) {
            if (peerTid == excludedTid || !peerHandle || queuedTraceHits.count(peerTid)) continue;
            const uint64_t rip = ctxReadRip(peerHandle);
            if (!rip) continue;
            TraceBp site;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                const auto owned = traceBps_.find(rip - 1);
                if (owned == traceBps_.end()) continue;
                site = owned->second;
            }
            queuedTraceHits.emplace(peerTid, QueuedTraceHit{rip - 1, site});
            ++queuedTraceAddressRefs[rip - 1];
        }
    };

    auto removeAllTraceBps = [&]() -> bool {
        // A Stop/Restart/Detach event may arrive before any peer's trace event.
        // Capture these already-trapped contexts before bulk byte restoration.
        captureQueuedTracePeers();
        std::vector<std::pair<uint64_t, TraceBp>> owned;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            owned.reserve(traceBps_.size());
            for (const auto& kv : traceBps_) owned.push_back(kv);
        }
        bool complete = true;
        for (const auto& [va, bp] : owned) {
            bool restored = restoreDebuggerOwnedByte((HANDLE)hProcess_, va, bp.orig);
            if (!restored) {
                // A proved unmap has no byte left to restore. A temporarily
                // unreadable committed page must retain its sole metadata owner.
                MEMORY_BASIC_INFORMATION region{};
                restored = VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)va,
                    &region, sizeof(region)) == sizeof(region) &&
                    region.State != MEM_COMMIT;
            }
            if (!restored) {
                complete = false;
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(mtx_);
                traceBps_.erase(va);
            }
            traceCoverage_.markDisarmed(bp.generation, va);
        }
        {
            std::lock_guard<std::mutex> lk(mtx_);
            traceBpAddrs_.erase(std::remove_if(traceBpAddrs_.begin(), traceBpAddrs_.end(),
                [&](uint64_t va) { return !traceBps_.count(va); }), traceBpAddrs_.end());
        }
        return complete;
    };
    auto prepareTraceDetach = [&]() {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            pendingTraceStart_ = pendingTraceStop_ = false;
            traceCoverage_.stop();
        }
        breakpointCleanupComplete = removeAllTraceBps() && breakpointCleanupComplete;
    };

    // Consume UI trace requests only on the debug-event thread, while the target
    // is stopped at an event. This keeps all process-memory mutation off the UI.
    auto applyPendingTrace = [&]() {
        prepareObserverCommand(0);
        const int exceptionDepth=std::uncaught_exceptions();
        const auto publishReceipt=[&](void*){
            if(std::uncaught_exceptions()>exceptionDepth){std::lock_guard lock(mtx_);if(observerCommands_[0])observerCommands_[0]->error=DebugCommandError::AllocationFailed;}
            finishObserverCommand(0);
        };
        std::unique_ptr<void,decltype(publishReceipt)> receipt(reinterpret_cast<void*>(1),publishReceipt);
        bool start = false, stop = false;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            start = pendingTraceStart_;
            stop = pendingTraceStop_;
            pendingTraceStart_ = pendingTraceStop_ = false;
        }
        if (!start && !stop) return;

        // A restart owns a new generation, so restore every site from the old one
        // before planting the replacement plan. Stop is restoration-only.
        if (!removeAllTraceBps()) {
            traceCoverage_.stop();
            std::lock_guard<std::mutex> lk(mtx_);
            lastEvent_ = "trace restore incomplete; byte ownership retained; retry Stop Trace";
            return;
        }
        if (!start || !traceCoverage_.active()) return;
        traceImageBases.clear();

        const uint64_t generation = traceCoverage_.generation();
        const std::vector<uint64_t> sites = traceCoverage_.pendingSites(generation);
        for (uint64_t va : sites) {
            if (!traceCoverage_.active() || traceCoverage_.generation() != generation) break;

            MEMORY_BASIC_INFORMATION region{};
            const bool queried = VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)va,
                &region, sizeof(region)) == sizeof(region);
            const DWORD protection = region.Protect & 0xFFu;
            const bool executable = protection == PAGE_EXECUTE ||
                protection == PAGE_EXECUTE_READ || protection == PAGE_EXECUTE_READWRITE ||
                protection == PAGE_EXECUTE_WRITECOPY;
            if (!queried || region.State != MEM_COMMIT || !executable ||
                (region.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
                traceCoverage_.markSkipped(generation, va);
                continue;
            }
            const uint64_t imageBase = region.Type == MEM_IMAGE
                ? (uint64_t)(uintptr_t)region.AllocationBase : 0;
            if (imageBase) traceImageBases.insert(imageBase);

            // Never borrow a byte already owned by another debugger mechanism.
            // A user breakpoint at a planned block is counted when that bp fires.
            bool ownedConflict = false;
            { std::lock_guard<std::mutex> lk(mtx_);
              ownedConflict = gameMakerOwnsRangeLocked(va,1) || bps_.count(va) != 0 || dllTargetBps_.count(va) != 0 ||
                              antiTraps_.count(va) != 0 ||
                              networkProbeBps_.count(va) != 0 ||
                              networkReturnBps_.count(va) != 0 ||
                              authorizationBps_.count(va) != 0 ||
                              authorizationReturnBps_.count(va) != 0; }
            if (ownedConflict || queuedTraceAddressRefs.count(va) ||
                (temporary && temporary.plan().address.value() == va)) {
                traceCoverage_.markSkipped(generation, va);
                continue;
            }

            uint8_t orig = 0;
            if (!readByteRPM((HANDLE)hProcess_, va, orig) || orig == 0xCC) {
                traceCoverage_.markSkipped(generation, va);
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(mtx_);
                // Allocate ownership before changing the byte so an allocation
                // failure cannot strand an INT3 without teardown metadata.
                traceBps_.emplace(va, TraceBp{ orig, generation, imageBase });
                try {
                    traceBpAddrs_.push_back(va); // sites is sorted
                } catch (...) {
                    traceBps_.erase(va);
                    throw;
                }
            }
            if (!replaceByteIfEqual((HANDLE)hProcess_, va, orig, 0xCC)) {
                if (restoreDebuggerOwnedByte((HANDLE)hProcess_, va, orig)) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    traceBps_.erase(va);
                    traceBpAddrs_.pop_back();
                    traceCoverage_.markSkipped(generation, va);
                } else {
                    traceCoverage_.markArmed(generation, va);
                    traceCoverage_.stop();
                    std::lock_guard<std::mutex> lk(mtx_);
                    lastEvent_ = "trace install verification failed; byte ownership retained; retry Stop Trace";
                    break;
                }
                continue;
            }
            traceCoverage_.markArmed(generation, va);
        }
    };

    auto removeAllAuthorizationBps = [&]() {
        std::vector<std::pair<uint64_t, AuthorizationBp>> removed;
        std::vector<std::pair<uint64_t, AuthorizationReturnBp>> returns;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            removed.reserve(authorizationBps_.size());
            for (const auto& value : authorizationBps_) removed.push_back(value);
            returns.reserve(authorizationReturnBps_.size());
            for (const auto& value : authorizationReturnBps_) returns.push_back(value);
        }
        for (const auto& [va, bp] : removed) {
            if (bp.ownsByte && bp.armed &&
                !restoreDebuggerOwnedByte((HANDLE)hProcess_, va, bp.orig)) {
                breakpointCleanupComplete = false;
                recordExecutionFailure("observer breakpoint cleanup failed; byte ownership retained and target remains paused");
                continue;
            }
            { std::lock_guard lock(mtx_);
              authorizationBps_.erase(va);
              std::erase(authorizationBpAddrs_,va); }
            authorizationWatch_.markDisarmed(bp.generation, va);
        }
        for (const auto& [va, site] : returns) {
            if (site.ownsByte && site.armed &&
                !restoreDebuggerOwnedByte((HANDLE)hProcess_, va, site.orig)) {
                breakpointCleanupComplete = false;
                recordExecutionFailure("observer return cleanup failed; byte ownership retained and target remains paused");
                continue;
            }
            { std::lock_guard lock(mtx_);
              authorizationReturnBps_.erase(va);
              std::erase(authorizationReturnBpAddrs_,va); }
        }
        const size_t abandoned = authorizationPendingReturns_.total();
        authorizationPendingReturns_.clear();
        {
            std::lock_guard<std::mutex> lk(mtx_);
            authorizationPendingReturnCount_ = 0;
            if (UINT64_MAX - authorizationPendingReturnsDropped_ < abandoned)
                authorizationPendingReturnsDropped_ = UINT64_MAX;
            else
                authorizationPendingReturnsDropped_ += abandoned;
        }
    };

    // Apply both attached and pre-launch plans only while Windows holds a debug
    // event. On launch, CREATE_PROCESS has already published the main image base,
    // so these RVA probes are live before the event is continued into TLS/entry.
    auto applyPendingAuthorization = [&]() {
        prepareObserverCommand(2);
        const int exceptionDepth=std::uncaught_exceptions();
        const auto publishReceipt=[&](void*){
            if(std::uncaught_exceptions()>exceptionDepth){std::lock_guard lock(mtx_);if(observerCommands_[2])observerCommands_[2]->error=DebugCommandError::AllocationFailed;}
            finishObserverCommand(2);
        };
        std::unique_ptr<void,decltype(publishReceipt)> receipt(reinterpret_cast<void*>(1),publishReceipt);
        bool start = false, stop = false;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            start = pendingAuthorizationStart_;
            stop = pendingAuthorizationStop_;
            pendingAuthorizationStart_ = pendingAuthorizationStop_ = false;
        }
        if (!start && !stop) return;

        removeAllAuthorizationBps();
        { std::lock_guard lock(mtx_);
          if(!authorizationBps_.empty() || !authorizationReturnBps_.empty()) {
              authorizationWatch_.stop();return;
          } }
        if (parkedBreakpoint.internal() &&
            parkedBreakpoint.owner() == ReArmOwner::Authorization) {
            // The original instruction is already exposed at RIP. Retiring the
            // watch while paused means it must execute normally, without a stale
            // attempt to re-arm metadata that no longer exists.
            parkedBreakpoint.release();
        }
        if (!start || !authorizationWatch_.active() || !mainImageBase) return;

        const uint64_t generation = authorizationWatch_.generation();
        const DebugTargetIdentity target{ pid, activeSessionGeneration };
        const AttachedModuleIdentity mainIdentity{
            mainImageBase, mainImageSize, mainImageName, mainImagePath,
            mainImageLoadGeneration
        };
        if (!authorizationWatch_.bindTarget(generation, target, mainIdentity)) {
            std::lock_guard lock(mtx_);if(observerCommands_[2])observerCommands_[2]->error=DebugCommandError::ModuleChanged;return;
        }
        const AuthorizationWatchSnapshot prepared = authorizationWatch_.snapshot();
        const bool imageExtentMismatch =
            prepared.imageSize && mainImageSize && prepared.imageSize != mainImageSize;
        const std::vector<AuthorizationWatchRuntimeSite> sites =
            authorizationWatch_.pendingSites(generation);

        auto executableMainImageRange = [&](uint64_t va, size_t length) {
            if (imageExtentMismatch || va < mainImageBase ||
                !AuthorizationWatchRangeWithinImage(
                    va - mainImageBase, length, mainImageSize) ||
                va > UINT64_MAX - static_cast<uint64_t>(length))
                return false;
            const uint64_t end = va + static_cast<uint64_t>(length);
            uint64_t cursor = va;
            while (cursor < end) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQueryEx((HANDLE)hProcess_,
                                   reinterpret_cast<LPCVOID>(cursor),
                                   &mbi, sizeof(mbi)) != sizeof(mbi) ||
                    mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE ||
                    reinterpret_cast<uint64_t>(mbi.AllocationBase) !=
                        mainImageBase ||
                    (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)))
                    return false;
                switch (mbi.Protect & 0xFFu) {
                    case PAGE_EXECUTE:
                    case PAGE_EXECUTE_READ:
                    case PAGE_EXECUTE_READWRITE:
                    case PAGE_EXECUTE_WRITECOPY:
                        break;
                    default:
                        return false;
                }
                const uint64_t regionBase =
                    reinterpret_cast<uint64_t>(mbi.BaseAddress);
                if (regionBase > cursor ||
                    mbi.RegionSize > UINT64_MAX - regionBase)
                    return false;
                const uint64_t regionEnd =
                    regionBase + static_cast<uint64_t>(mbi.RegionSize);
                if (regionEnd <= cursor) return false;
                cursor = (std::min)(end, regionEnd);
            }
            return true;
        };

        for (const AuthorizationWatchRuntimeSite& planned : sites) {
            const uint64_t va = planned.runtimeVa;
            // Windows is holding a debug event here, so the target cannot race
            // this check.  Compare the complete decoded instruction immediately
            // before planting the site's int3. readMemoryMasked restores any
            // debugger-owned breakpoint bytes that already overlap the range.
            if (!ValidCodeByteSignature(planned.signature)) {
                authorizationWatch_.markSkipped(
                    generation, va,
                    AuthorizationWatchSkipReason::SignatureUnavailable);
                continue;
            }
            std::array<uint8_t, kCodeByteSignatureMax> liveInstruction{};
            const size_t signatureBytes = planned.signature.length;
            if (!executableMainImageRange(va, signatureBytes)) {
                authorizationWatch_.markSkipped(generation, va);
                continue;
            }
            const size_t liveBytes = readMemoryMasked(
                va, liveInstruction.data(), signatureBytes);
            if (liveBytes != signatureBytes) {
                authorizationWatch_.markSkipped(
                    generation, va,
                    AuthorizationWatchSkipReason::SignatureUnavailable);
                continue;
            }
            if (!CodeByteSignatureMatches(planned.signature,
                                          liveInstruction.data(), liveBytes)) {
                authorizationWatch_.markSkipped(
                    generation, va,
                    AuthorizationWatchSkipReason::SignatureMismatch);
                continue;
            }

            AuthorizationBp bp;
            bp.generation = generation;
            bp.signature = planned.signature;
            bool sharedWithUser = false;
            bool conflict = false;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (auto user = bps_.find(va);
                    user != bps_.end() && user->second.armed) {
                    bp.orig = user->second.orig;
                    bp.ownsByte = false;
                    sharedWithUser = true;
                } else if (bps_.count(va) || traceBps_.count(va) ||
                           dllTargetBps_.count(va) || antiTraps_.count(va) ||
                           networkProbeBps_.count(va) || networkReturnBps_.count(va) ||
                           authorizationReturnBps_.count(va) ||
                           (runtimeTempBpAddr_ && *runtimeTempBpAddr_ == va)) {
                    conflict = true;
                }
            }
            if (conflict || (bp.ownsByte &&
                (!readByteRPM((HANDLE)hProcess_, va, bp.orig) || bp.orig == 0xCC))) {
                authorizationWatch_.markSkipped(generation, va);
                continue;
            }

            bp.armed = false;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                authorizationBps_.emplace(va, bp);
                auto at = std::lower_bound(authorizationBpAddrs_.begin(),
                                           authorizationBpAddrs_.end(), va);
                try { authorizationBpAddrs_.insert(at, va); }
                catch(...) { authorizationBps_.erase(va);throw; }
                authorizationBps_.at(va).armed=true; // retain possible partial write
            }
            const bool armed = !bp.ownsByte ||
                replaceByteIfEqual((HANDLE)hProcess_, va, bp.orig, 0xCC);
            if (!armed) {
                if(!restoreDebuggerOwnedByte((HANDLE)hProcess_,va,bp.orig)) {
                    authorizationWatch_.stop();
                    recordExecutionFailure("Authorization Watch install failed; original byte repair retained");
                    break;
                }
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    authorizationBps_.erase(va);
                    auto at = std::lower_bound(authorizationBpAddrs_.begin(),
                                               authorizationBpAddrs_.end(), va);
                    if (at != authorizationBpAddrs_.end() && *at == va)
                        authorizationBpAddrs_.erase(at);
                }
                authorizationWatch_.markSkipped(generation, va);
                continue;
            }
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (auto it = authorizationBps_.find(va); it != authorizationBps_.end())
                    it->second.armed = true;
            }
            authorizationWatch_.markArmed(generation, va, sharedWithUser);
        }
        if (imageExtentMismatch) {
            std::lock_guard<std::mutex> lk(mtx_);
            lastEvent_ = "Authorization Watch image-size identity mismatch";
            if(observerCommands_[2])observerCommands_[2]->error=DebugCommandError::ModuleChanged;
        }
    };

    auto applyPendingBps = [&]() {
        prepareObserverCommand(1);
        const int exceptionDepth=std::uncaught_exceptions();
        const auto publishReceipt=[&](void*){
            if(std::uncaught_exceptions()>exceptionDepth){std::lock_guard lock(mtx_);if(observerCommands_[1])observerCommands_[1]->error=DebugCommandError::AllocationFailed;}
            finishObserverCommand(1);
        };
        std::unique_ptr<void,decltype(publishReceipt)> receipt(reinterpret_cast<void*>(1),publishReceipt);
        SoftwareBreakpointEventState event{parkedBreakpoint,
            stepOff,deferredRearm,temporary,breakpointTransitionFailed,queuedDisabledBreakpointHits};
        serviceSoftwareBreakpointCommands(event);
        bool moreSoftware=false;
        { std::lock_guard lock(mtx_);
          if (activeSoftwareBreakpointCommand_ && nativeWriteRecoveryPending_) return;
          moreSoftware=softwareBreakpointCommandsBlockLocked(); }
        if (moreSoftware) requestTraceSyncBreak(); // bounded next drain; no unrelated event is consumed
        serviceHardwareBreakpointCommands(controlEpoch);
        if (!pendingNtdllSyscallDrs_.empty()) armByteCleanNtdllSyscallDrs();
        if (hardwareReconciliationRequired_) recordExecutionFailure("hardware breakpoint repair remains pending; target stays paused");

        // Consume desired observer work under the same lock as the paused
        // command predicate. Requests that arrive during this pass stay queued.
        bool wantNetworkObservation = false;
        { std::lock_guard lock(mtx_);
          pendingNetworkSync_ = false;
          wantNetworkObservation = networkObservationWant_.load(); }
        // Re-scan on every stopped debug event so late module loads gain probes.
        if (wantNetworkObservation) {
            armNetTap();
        } else if (netTapArmed_ || !networkProbeBps_.empty() ||
                   !networkReturnBps_.empty()) {
            disarmNetTap();
            if (parkedBreakpoint.internal() &&
                (parkedBreakpoint.owner() == ReArmOwner::NetworkProbe || parkedBreakpoint.owner() == ReArmOwner::NetworkReturn) &&
                !networkProbeBps_.count(parkedBreakpoint.address()) && !networkReturnBps_.count(parkedBreakpoint.address())) {
                // A queued user-breakpoint removal can transfer a currently
                // parked shared byte to a network probe earlier in this same
                // mutation pass. If Server Watch is also being stopped, the
                // disarm above retires that new owner before resume. Do not
                // single-step and then try to re-arm the now-nonexistent probe:
                // the original instruction is already restored and the removed
                // user breakpoint intentionally has no successor owner.
                parkedBreakpoint.release();
                std::lock_guard<std::mutex> lk(mtx_);
                pausedUserBpAddr_.reset();
            }
        }
    };

    // Publish a one-line status for the UI (locks mtx_; never called while held).
    auto setEvent = [&](const char* s) { std::lock_guard<std::mutex> lk(mtx_); lastEvent_ = s; };

    auto suspendExclusivePeer = [&](uint32_t tid, void* handle) {
        const auto attempt=stepSuspensions.acquire(stepThreadIdentity(tid),handle);
        if(attempt.state==debugger_detail::ThreadSuspendState::Acquired ||
           attempt.state==debugger_detail::ThreadSuspendState::Terminating)return true;
        char nativeDetail[48]{};
        if(attempt.nativeStatusValid)
            std::snprintf(nativeDetail,sizeof(nativeDetail),"; native status 0x%08X",attempt.nativeStatus);
        recordExecutionFailure("could not suspend peer " + std::to_string(tid) +
            " for exclusive stepping (error " + std::to_string(attempt.error) + nativeDetail +
            "); target remains paused");
        return false;
    };
    auto endExclusiveStep = [&]() {
        if(!stepSuspensions.releaseAll())
            recordExecutionFailure("could not release debugger step suspension; original thread handles retained");
    };
    auto beginExclusiveStep = [&](uint32_t ownerTid) {
        const auto owner=stepThreadIdentity(ownerTid);
        if(stepSuspensions.owns(owner))return;
        endExclusiveStep();
        if(!stepSuspensions.empty())return;
        if(!stepSuspensions.begin(owner)) {
            recordExecutionFailure("exclusive step requires the current thread incarnation; target remains paused");return;
        }
        for(const auto& [tid,handle]:threads_) {
            if(tid==ownerTid || !handle)continue; // own an independent count even on an analyst-frozen peer
            if(!suspendExclusivePeer(tid,handle)) {endExclusiveStep();break;}
        }
    };
    auto rearmUserBreakpoint = [&](uint64_t va) {
        bool inactive = false;
        std::optional<uint8_t> dllOriginal;
        { std::lock_guard<std::mutex> lk(mtx_);
          // A pause command can retire the user INT3 while its one-instruction
          // step-off lease is still in flight. Finish that lease without
          // resurrecting the paused breakpoint or marking shared probes armed.
          inactive = !bps_.count(va);
          if (inactive) {
              if (const auto dll = dllTargetBps_.find(va);
                  dll != dllTargetBps_.end() && dll->second.ownsByte &&
                  dllTargetOwnerCurrentLocked(dll->second.owner))
                  dllOriginal = dll->second.orig;
          } }
        if (inactive) {
            if (!dllOriginal || replaceByteIfEqual((HANDLE)hProcess_, va, *dllOriginal, 0xCC))
                return true;
            breakpointTransitionFailed = true;
            setEvent("shared DLL breakpoint re-arm failed");
            return false;
        }
        if (armBreakpoint(va)) {
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto probe = networkProbeBps_.find(va); probe != networkProbeBps_.end())
                probe->second.armed = true;
            if (auto site = networkReturnBps_.find(va); site != networkReturnBps_.end())
                site->second.armed = true;
            if (auto site = authorizationBps_.find(va); site != authorizationBps_.end())
                site->second.armed = true;
            if (auto site = authorizationReturnBps_.find(va);
                site != authorizationReturnBps_.end())
                site->second.armed = true;
            return true;
        }
        breakpointTransitionFailed = true;
        setEvent("breakpoint re-arm failed");
        return false;
    };
    auto rearmOwnedBreakpoint = [&](uint64_t va, ReArmOwner owner) {
        return owner == ReArmOwner::NetworkProbe ? rearmNetworkProbe(va)
             : owner == ReArmOwner::NetworkReturn ? rearmNetworkReturn(va)
             : owner == ReArmOwner::Authorization ? rearmAuthorizationBreakpoint(va)
             : owner == ReArmOwner::AuthorizationReturn ? rearmAuthorizationReturn(va)
                                                   : rearmUserBreakpoint(va);
    };
    auto hasArmedUserBreakpoint = [&](uint64_t va) {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = bps_.find(va);
        return it != bps_.end() && it->second.armed;
    };
    auto authorizationEntrySignatureMatches = [&](uint64_t va,
                                                   uint64_t generation) {
        CodeByteSignature signature;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = authorizationBps_.find(va);
            if (it == authorizationBps_.end() ||
                it->second.generation != generation)
                return false;
            signature = it->second.signature;
        }
        if (!ValidCodeByteSignature(signature)) return false;
        std::array<uint8_t, kCodeByteSignatureMax> liveInstruction{};
        const size_t liveBytes = readMemoryMasked(
            va, liveInstruction.data(), signature.length);
        return liveBytes == signature.length &&
               CodeByteSignatureMatches(signature, liveInstruction.data(),
                                        liveBytes);
    };
    auto retireAuthorizationEntryForSignatureMismatch = [&] (
        uint64_t va, uint64_t generation) {
        bool retired = false;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto entry = authorizationBps_.find(va);
            if (entry == authorizationBps_.end() ||
                entry->second.generation != generation)
                return;
            if (actionCaptureBackend_)
                retireActionCaptureEvidenceLocked("Capture retired because an instruction signature changed");

            // The hit path has already exposed the original first byte. If a
            // pending completion probe shares this physical address, transfer
            // ownership to it before retiring the stale entry metadata. A user
            // breakpoint remains the owner when the entry was only side-band.
            if (auto completion = authorizationReturnBps_.find(va);
                completion != authorizationReturnBps_.end()) {
                completion->second.armed = false;
                if (entry->second.ownsByte && !completion->second.ownsByte) {
                    completion->second.orig = entry->second.orig;
                    completion->second.ownsByte = true;
                    completion->second.sharedWithUserBreakpoint = false;
                }
            }
            authorizationBps_.erase(entry);
            auto at = std::lower_bound(authorizationBpAddrs_.begin(),
                                       authorizationBpAddrs_.end(), va);
            if (at != authorizationBpAddrs_.end() && *at == va)
                authorizationBpAddrs_.erase(at);
            retired = true;
        }
        if (retired)
            authorizationWatch_.markHitSignatureMismatch(generation, va);
    };

    auto noteAuthorizationReturnDropped = [&](size_t count = 1) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (UINT64_MAX - authorizationPendingReturnsDropped_ < count)
            authorizationPendingReturnsDropped_ = UINT64_MAX;
        else
            authorizationPendingReturnsDropped_ += count;
    };
    auto queueAuthorizationReturn = [&] (
        uint64_t entryAddress, uint32_t ownerTid,
        std::vector<AuthorizationWatchReturnRequest> requests) {
        if (requests.empty()) return true;
        const size_t requestCount = requests.size();
        const StepDecode decoded = decodeAt(entryAddress);
        if (!decoded.isCall || !decoded.length ||
            entryAddress > UINT64_MAX - decoded.length) {
            noteAuthorizationReturnDropped(requestCount);
            return false;
        }
        const uint64_t returnAddress = entryAddress + decoded.length;
        const bool first = authorizationPendingReturns_.references(returnAddress) == 0;
        if (first) {
            AuthorizationReturnBp site;
            bool conflict = false;
            bool sharedOwnerArmed = true;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (auto user = bps_.find(returnAddress);
                    user != bps_.end()) {
                    site.orig = user->second.orig;
                    site.ownsByte = false;
                    site.sharedWithUserBreakpoint = true;
                    sharedOwnerArmed = user->second.armed;
                } else if (auto authorization = authorizationBps_.find(returnAddress);
                           authorization != authorizationBps_.end()) {
                    site.orig = authorization->second.orig;
                    site.ownsByte = false;
                    sharedOwnerArmed = authorization->second.armed;
                } else if (traceBps_.count(returnAddress) ||
                           dllTargetBps_.count(returnAddress) ||
                           antiTraps_.count(returnAddress) ||
                           networkProbeBps_.count(returnAddress) ||
                           networkReturnBps_.count(returnAddress) ||
                           authorizationReturnBps_.count(returnAddress) ||
                           (runtimeTempBpAddr_ &&
                            *runtimeTempBpAddr_ == returnAddress)) {
                    conflict = true;
                }
            }
            if (conflict || (site.ownsByte &&
                (!readByteRPM((HANDLE)hProcess_, returnAddress, site.orig) ||
                 site.orig == 0xCC))) {
                noteAuthorizationReturnDropped(requestCount);
                return false;
            }
            site.armed = false;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                authorizationReturnBps_.emplace(returnAddress, site);
                auto at = std::lower_bound(authorizationReturnBpAddrs_.begin(),
                                           authorizationReturnBpAddrs_.end(),
                                           returnAddress);
                authorizationReturnBpAddrs_.insert(at, returnAddress);
            }
            const bool armed = !site.ownsByte ||
                replaceByteIfEqual((HANDLE)hProcess_, returnAddress,
                                   site.orig, 0xCC);
            if (!armed) {
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    authorizationReturnBps_.erase(returnAddress);
                    auto at = std::lower_bound(authorizationReturnBpAddrs_.begin(),
                                               authorizationReturnBpAddrs_.end(),
                                               returnAddress);
                    if (at != authorizationReturnBpAddrs_.end() &&
                        *at == returnAddress)
                        authorizationReturnBpAddrs_.erase(at);
                }
                noteAuthorizationReturnDropped(requestCount);
                return false;
            }
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (auto siteIt = authorizationReturnBps_.find(returnAddress);
                    siteIt != authorizationReturnBps_.end())
                    siteIt->second.armed = site.ownsByte || sharedOwnerArmed;
            }
        }

        AuthorizationWatchPendingReturn pending;
        pending.entryAddress = entryAddress;
        pending.requests = std::move(requests);
        if (!authorizationPendingReturns_.push(ownerTid, returnAddress,
                                               std::move(pending))) {
            if (first) {
                AuthorizationReturnBp site;
                bool found = false;
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    if (auto it = authorizationReturnBps_.find(returnAddress);
                        it != authorizationReturnBps_.end()) {
                        site = it->second;
                        authorizationReturnBps_.erase(it);
                        found = true;
                    }
                    auto at = std::lower_bound(authorizationReturnBpAddrs_.begin(),
                                               authorizationReturnBpAddrs_.end(),
                                               returnAddress);
                    if (at != authorizationReturnBpAddrs_.end() &&
                        *at == returnAddress)
                        authorizationReturnBpAddrs_.erase(at);
                }
                if (found && site.ownsByte && site.armed)
                    (void)replaceByteIfEqual((HANDLE)hProcess_, returnAddress,
                                             0xCC, site.orig);
            }
            noteAuthorizationReturnDropped(requestCount);
            return false;
        }
        {
            std::lock_guard<std::mutex> lk(mtx_);
            authorizationPendingReturnCount_ =
                authorizationPendingReturns_.total();
        }
        return true;
    };
    auto authorizationReturnOnHit = [&] (
        uint64_t returnAddress, uint32_t ownerTid, bool ownerAlreadyDisarmed,
        bool* transitionFailed, bool* pauseRequested) {
        if (transitionFailed) *transitionFailed = false;
        if (pauseRequested) *pauseRequested = false;
        const auto returnThread = threads_.find(ownerTid);
        if (returnThread == threads_.end() || !ctxSetRip(returnThread->second, returnAddress)) {
            if (transitionFailed) *transitionFailed = true;
            if (returnThread == threads_.end()) recordExecutionFailure("authorization return thread disappeared; target remains paused");
            return false;
        }
        if (!ownerAlreadyDisarmed &&
            !disarmAuthorizationReturn(returnAddress)) {
            if (transitionFailed) *transitionFailed = true;
            return false;
        }
        if (ownerAlreadyDisarmed) {
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto site = authorizationReturnBps_.find(returnAddress);
                site != authorizationReturnBps_.end())
                site->second.armed = false;
        }
        AuthorizationWatchPendingReturn pending;
        const bool popped = authorizationPendingReturns_.pop(
            ownerTid, returnAddress, pending);
        {
            std::lock_guard<std::mutex> lk(mtx_);
            authorizationPendingReturnCount_ =
                authorizationPendingReturns_.total();
        }
        if (popped) {
            Registers registers;
            const bool contextValid = [&] {
                auto thread = threads_.find(ownerTid);
                return thread != threads_.end() &&
                       ctxReadFull(thread->second, registers);
            }();
            const uint8_t pointerBits = contextValid
                ? (isWow64_.load() ? uint8_t{32} : uint8_t{64}) : uint8_t{0};
            bool completionPause = false;
            for (const AuthorizationWatchReturnRequest& request : pending.requests)
                completionPause = authorizationWatch_.recordStateReturn(
                    request, returnAddress, ownerTid, GetTickCount64(),
                    contextValid ? registers.rax : 0, pointerBits) ||
                    completionPause;
            if (pauseRequested) *pauseRequested = completionPause;
        }

        const bool needsRearm =
            authorizationPendingReturns_.references(returnAddress) != 0;
        if (!needsRearm) {
            std::lock_guard<std::mutex> lk(mtx_);
            authorizationReturnBps_.erase(returnAddress);
            auto at = std::lower_bound(authorizationReturnBpAddrs_.begin(),
                                       authorizationReturnBpAddrs_.end(),
                                       returnAddress);
            if (at != authorizationReturnBpAddrs_.end() &&
                *at == returnAddress)
                authorizationReturnBpAddrs_.erase(at);
        }
        return needsRearm;
    };
    auto takeTraceSite = [&](uint64_t addr, TraceBp& out) -> bool {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = traceBps_.find(addr);
        if (it == traceBps_.end()) return false;
        out = it->second;
        traceBps_.erase(it);
        auto ai = std::lower_bound(traceBpAddrs_.begin(), traceBpAddrs_.end(), addr);
        if (ai != traceBpAddrs_.end() && *ai == addr) traceBpAddrs_.erase(ai);
        return true;
    };
    auto dllTargetText = [](const DllTargetBp& bp) {
        std::string text;
        for (const auto& label : bp.labels) {
            if (!text.empty()) text += " / ";
            text += label;
        }
        return text.empty() ? std::string("DLL target") : text;
    };
    auto takeDllTarget = [&](uint64_t addr, DllTargetBp& out) -> bool {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = dllTargetBps_.find(addr);
        if (it == dllTargetBps_.end() || !dllTargetOwnerCurrentLocked(it->second.owner)) return false;
        out = std::move(it->second);
        dllTargetBps_.erase(it);
        auto ai = std::lower_bound(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(), addr);
        if (ai != dllTargetBpAddrs_.end() && *ai == addr) dllTargetBpAddrs_.erase(ai);
        return true;
    };
    auto peekTraceSite = [&](uint64_t addr, TraceBp& out) {
        std::lock_guard lock(mtx_);
        const auto at = traceBps_.find(addr);
        if (at == traceBps_.end()) return false;
        out = at->second;
        return true;
    };
    auto isDllTarget = [&](uint64_t addr) {
        std::lock_guard<std::mutex> lk(mtx_);
        const auto at = dllTargetBps_.find(addr);
        return at != dllTargetBps_.end() && dllTargetOwnerCurrentLocked(at->second.owner);
    };
    auto publishDllTargetHit = [&](const DllTargetBp& target) {
        std::lock_guard<std::mutex> lk(mtx_);
        dllTargetLabel_ = dllTargetText(target);
        lastEvent_ = "DLL target: " + dllTargetLabel_;
    };
    auto appendDllTargetError = [&](const std::string& error) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (!dllTargetError_.empty()) dllTargetError_ += "; ";
        dllTargetError_ += error;
    };
    auto armDllTarget = [&](const DllBreakpointTarget& target, const DllTargetOwner& owner) -> bool {
        const uint64_t addr = target.runtimeVA;
        if (!owner.identified() || !owner.module.contains(RuntimeVA{addr})) {
            appendDllTargetError("target has no complete loaded image range: " + target.label);
            return false;
        }
        {   // Two requested labels can legitimately resolve to one entry point.
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto it = dllTargetBps_.find(addr); it != dllTargetBps_.end()) {
                if (!it->second.owner.matches(owner)) return false;
                if (std::find(it->second.labels.begin(), it->second.labels.end(), target.label) ==
                    it->second.labels.end())
                    it->second.labels.push_back(target.label);
                return true;
            }
        }

        DllTargetBp bp;
        bp.owner = owner;
        bp.labels.push_back(target.label);
        bool userOwns = false;
        { std::lock_guard<std::mutex> lk(mtx_);
          if (auto user = bps_.find(addr); user != bps_.end()) {
              bp.orig = user->second.orig;
              userOwns = true;
          } }

        TraceBp trace;
        const bool inheritsTrace = !userOwns && peekTraceSite(addr, trace);
        if (inheritsTrace) {
            bp.orig = trace.orig;
        } else if (!userOwns && temporary && temporary.plan().address.value() == addr) {
            bp.orig = temporary.plan().original; // the temp mechanism continues owning the int3
            userOwns = true;
        } else if (!userOwns) {
            bool networkConflict = false;
            { std::lock_guard<std::mutex> lk(mtx_);
              networkConflict = networkProbeBps_.count(addr) || networkReturnBps_.count(addr) ||
                                authorizationBps_.count(addr) ||
                                authorizationReturnBps_.count(addr); }
            if (networkConflict) {
                appendDllTargetError("target conflicts with an active internal observation probe: " + target.label);
                return false;
            }
            if (!readByteRPM((HANDLE)hProcess_, addr, bp.orig) || bp.orig == 0xCC) {
                appendDllTargetError("could not read a pristine byte for " + target.label);
                return false;
            }
        }

        bp.ownsByte = !userOwns;
        {
            std::lock_guard lock(mtx_);
            dllTargetBpAddrs_.reserve(dllTargetBpAddrs_.size() + 1);
            dllTargetBps_.emplace(addr, bp); // ownership allocation precedes mutation
            auto at = std::lower_bound(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(), addr);
            dllTargetBpAddrs_.insert(at, addr);
        }
        uint8_t physicalByte = 0;
        const bool physicalReady = !bp.ownsByte || (inheritsTrace
            ? readByteRPM((HANDLE)hProcess_, addr, physicalByte) && physicalByte == 0xCC
            : replaceByteIfEqual((HANDLE)hProcess_, addr, bp.orig, 0xCC));
        if (!physicalReady) {
            // A failed low-level write retains its own rollback ledger. This
            // unsuccessful breakpoint must not mask or claim a byte.
            { std::lock_guard lock(mtx_);
              dllTargetBps_.erase(addr);
              auto at = std::lower_bound(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(), addr);
              if (at != dllTargetBpAddrs_.end() && *at == addr) dllTargetBpAddrs_.erase(at); }
            appendDllTargetError("could not arm " + target.label);
            return false;
        }
        if (inheritsTrace) {
            TraceBp transferred;
            (void)takeTraceSite(addr, transferred);
            traceCoverage_.markSkipped(trace.generation, addr);
        }
        return true;
    };
    // Arm a one-shot temp breakpoint at `addr`, remembering what it stands for.
    auto setTempBp = [&](uint64_t addr, TempKind kind, uint32_t ownerTid,
                         uint64_t checkedToken = 0) -> bool {
        if (!temporary.available() || deferredRearm) return false;
        debugger_detail::TemporaryBreakpointPlan plan;
        plan.target = {pid, activeSessionGeneration};
        plan.address = RuntimeVA{addr}; plan.kind = kind;
        if (ownerTid) plan.thread = stepThreadIdentity(ownerTid);
        plan.checkedRunToToken = checkedToken;
        if (!debugger_detail::TemporaryBreakpointState::valid(plan)) return false;
        { std::lock_guard lock(mtx_);
          if (gameMakerOwnsRangeLocked(addr,1)) return false; }
        bool inheritedInt3 = false;
        TraceBp trace;
        bool inheritsTrace = false;
        { std::lock_guard lock(mtx_);
          if (auto anti = antiTraps_.find(addr); anti != antiTraps_.end()) {
              plan.original = anti->second.orig;
              plan.antiImageBase = anti->second.ownerImageBase;
              inheritedInt3 = true;
          } }
        inheritsTrace = !plan.antiImageBase && peekTraceSite(addr, trace);
        if (inheritsTrace) {
            plan.original = trace.orig; inheritedInt3 = true;
        } else if (!plan.antiImageBase) {
            { std::lock_guard lock(mtx_);
              if (auto dll = dllTargetBps_.find(addr);
                  dll != dllTargetBps_.end() && dll->second.ownsByte &&
                  dllTargetOwnerCurrentLocked(dll->second.owner)) {
                  plan.original = dll->second.orig;
                  plan.dllOwner = dll->second.owner;
                  inheritedInt3 = true;
              } }
            if (!plan.dllOwner &&
                (!readByteRPM((HANDLE)hProcess_, addr, plan.original) || plan.original == 0xCC))
                return false;
        }
        {
            std::lock_guard lock(mtx_);
            runtimeTempBpAddr_ = addr; runtimeTempBpOriginal_ = plan.original;
            runtimeTempBpDllOwner_ = plan.dllOwner;
            if (!++runtimeTempBpRevision_) ++runtimeTempBpRevision_;
        }
        uint8_t live = 0;
        const bool armed = inheritedInt3
            ? (readByteRPM((HANDLE)hProcess_, addr, live) && live == 0xCC)
            : replaceByteIfEqual((HANDLE)hProcess_, addr, plan.original, 0xCC);
        if (!armed) {
            std::lock_guard lock(mtx_); retireRuntimeTempBreakpointLocked();
            return false;
        }
        // Preparation and validation are complete. Adoption cannot allocate;
        // only now may this slot and a shared owner change ownership.
        const bool adopted = temporary.installed(plan);
        assert(adopted);
        if (plan.dllOwner) {
            std::lock_guard lock(mtx_);
            auto dll = dllTargetBps_.find(addr);
            assert(dll != dllTargetBps_.end() && dll->second.owner.matches(*plan.dllOwner));
            dll->second.ownsByte = false;
        }
        if (inheritsTrace) {
            TraceBp transferred;
            (void)takeTraceSite(addr, transferred);
            traceCoverage_.markSkipped(trace.generation, addr);
        }
        return true;
    };
    const auto repairDeferredRearm = [&]() {
        if (!deferredRearm) return true;
        const auto plan = deferredRearm.plan();
        const bool complete = rearmOwnedBreakpoint(plan.address, plan.owner);
        (void)deferredRearm.rearmAttempted(complete);
        if (!complete) breakpointTransitionFailed = true;
        return complete;
    };
    const auto clearForeignTrap = [&]() {
        if (!temporary.foreign()) return true;
        const auto owner = *temporary.foreign();
        // EXIT retires TF with the original thread. Never clear a reused TID.
        if (stepThreadIdentity(owner.tid) != owner) return true;
        return setTrapFlag(owner.tid, false);
    };
    // Retire the complete borrowed byte owner before any fallible diagnostic
    // or control cleanup. No instruction byte is touched after its LOAD owner
    // expires. TF and acquired peer counts remain real native cleanup duties.
    auto retireDllTemporary = [&](const DllTargetOwner& expired) {
        const auto command = temporary ? temporary.plan().checkedRunToToken : 0;
        (void)clearForeignTrap();
        temporary.release();
        { std::lock_guard lock(mtx_); retireRuntimeTempBreakpointLocked(); }
        if (deferredRearm && expired.module.contains(RuntimeVA{deferredRearm.plan().address}))
            deferredRearm.release(); // exact unload retired the instruction mapping
        else (void)repairDeferredRearm();
        stepExecution.cancel();
        endExclusiveStep();
        return command;
    };
    auto retireStaleDllTemporary = [&]() {
        if (!temporary || !temporary.plan().dllOwner) return false;
        { std::lock_guard lock(mtx_);
          if (dllTemporaryAccessAllowedLocked(temporary.plan().dllOwner, temporary.plan().address.value())) return false; }
        const auto expired = *temporary.plan().dllOwner;
        const auto command = retireDllTemporary(expired);
        if (command) {
            std::lock_guard lock(mtx_);
            if (checkedRunTo_.requestToken == command)
                failCheckedRunToLocked("checked RunTo DLL continuation owner retired");
        }
        setEvent("temporary DLL target owner retired; execution interrupted");
        return true;
    };
    // Tear down any outstanding temp breakpoint and honor a deferred user-bp re-arm.
    // Called whenever an in-progress step is abandoned (a different bp/HW bp fires),
    // so we never leak a 0xCC into the target or strand a disarmed user breakpoint.
    auto clearTempBp = [&]() -> bool {
        if (retireStaleDllTemporary()) return !breakpointTransitionFailed && executionFailure_.empty();
        const uint64_t abandonedCheckedRunTo = temporary ? temporary.plan().checkedRunToToken : 0;
        const auto abandonedAddress = temporary ? std::optional{temporary.plan().address} : std::nullopt;
        const bool foreignCleared = clearForeignTrap();
        if (!foreignCleared) temporary.requireRecovery();
        std::string abandonmentReason =
            "the checked RunTo breakpoint was abandoned before it fired";
        bool released = true;
        if (temporary) {
            enum class PersistentOwner { None, AntiTrap, User, DllTarget };
            PersistentOwner owner = PersistentOwner::None;
            {
                std::lock_guard<std::mutex> lk(mtx_);
                if (temporary.plan().antiImageBase) {
                    auto anti = antiTraps_.find(temporary.plan().address.value());
                    if (anti != antiTraps_.end() &&
                        anti->second.ownerImageBase == *temporary.plan().antiImageBase)
                        owner = PersistentOwner::AntiTrap;
                }
                // A user breakpoint can depend on the same Hide Debugger byte.
                // If that anti owner was retired while the temp operation was
                // live, make the user row the next persistent owner.
                if (owner == PersistentOwner::None) {
                    auto user = bps_.find(temporary.plan().address.value());
                    if (user != bps_.end() && user->second.armed)
                        owner = PersistentOwner::User;
                }
                if (owner == PersistentOwner::None) {
                    auto dll = dllTargetBps_.find(temporary.plan().address.value());
                    if (dll != dllTargetBps_.end() && !dll->second.ownsByte &&
                        dllTargetOwnerCurrentLocked(dll->second.owner) &&
                        (!temporary.plan().dllOwner || dll->second.owner.matches(*temporary.plan().dllOwner)))
                        owner = PersistentOwner::DllTarget;
                }
            }

            const bool persistentOwner = owner != PersistentOwner::None;
            bool transitioned = replaceByteIfEqual(
                (HANDLE)hProcess_, temporary.plan().address.value(), 0xCC,
                persistentOwner ? uint8_t{0xCC} : temporary.plan().original);
            debugger_detail::TempBreakpointByteState byteState =
                persistentOwner
                    ? debugger_detail::TempBreakpointByteState::Int3
                    : debugger_detail::TempBreakpointByteState::Other;
            uint8_t live = 0;
            if (!transitioned) {
                if (readByteRPM((HANDLE)hProcess_, temporary.plan().address.value(), live)) {
                    byteState = live == 0xCC
                        ? debugger_detail::TempBreakpointByteState::Int3
                        : debugger_detail::TempBreakpointByteState::Other;
                    // A persistent owner still needs its trap. If a temporary
                    // exposure left the exact displaced byte live, re-arm only
                    // that proved byte; never overwrite self-modified code.
                    if (persistentOwner && live == temporary.plan().original &&
                        replaceByteIfEqual((HANDLE)hProcess_, temporary.plan().address.value(),
                                           temporary.plan().original, 0xCC)) {
                        transitioned = true;
                        byteState =
                            debugger_detail::TempBreakpointByteState::Int3;
                    }
                } else {
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (VirtualQueryEx((HANDLE)hProcess_,
                                       reinterpret_cast<LPCVOID>(temporary.plan().address.value()),
                                       &mbi, sizeof(mbi)) == sizeof(mbi) &&
                        mbi.State != MEM_COMMIT) {
                        byteState =
                            debugger_detail::TempBreakpointByteState::Unmapped;
                    } else {
                        byteState =
                            debugger_detail::TempBreakpointByteState::Unknown;
                    }
                }
            }

            released = debugger_detail::ClassifyTempBreakpointCleanup(
                persistentOwner, transitioned, byteState) ==
                debugger_detail::TempBreakpointCleanupDisposition::Release;

            if (released && persistentOwner) {
                // Commit the metadata handoff only after the physical state has
                // been classified. Anti traps already own their shared byte;
                // user/DLL rows inherit the displaced original here.
                std::lock_guard<std::mutex> lk(mtx_);
                if (owner == PersistentOwner::User) {
                    if (auto user = bps_.find(temporary.plan().address.value());
                        user != bps_.end()) {
                        user->second.orig = temporary.plan().original;
                        user->second.ownsByte = true;
                    }
                } else if (owner == PersistentOwner::DllTarget) {
                    if (auto dll = dllTargetBps_.find(temporary.plan().address.value());
                        dll != dllTargetBps_.end()) {
                        dll->second.orig = temporary.plan().original;
                        dll->second.ownsByte = true;
                    }
                }
            }

            released = released && foreignCleared;
            if (released) {
                if (!transitioned) {
                    if (persistentOwner) {
                        abandonmentReason =
                            "the checked RunTo breakpoint was abandoned; its persistent breakpoint owner retained responsibility after the live byte could not be verified";
                    } else if (byteState ==
                               debugger_detail::TempBreakpointByteState::Unmapped) {
                        abandonmentReason =
                            "the checked RunTo breakpoint was abandoned after its continuation mapping disappeared";
                    } else {
                        abandonmentReason =
                            "the checked RunTo breakpoint was abandoned after its INT3 was superseded by another byte";
                    }
                }
                temporary.release();
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    retireRuntimeTempBreakpointLocked();
                }
            } else {
                // The byte is still, or may still be, our INT3. Keep every
                // ownership field intact so a later hit/cleanup can reconcile
                // it. Running with forgotten metadata would expose an unowned
                // breakpoint exception to the target.
                temporary.requireRecovery();
                breakpointTransitionFailed = true;
                abandonmentReason =
                    "the checked RunTo breakpoint was abandoned, but its INT3 could not be restored; debugger ownership was retained";
                setEvent("temporary breakpoint cleanup failed; debugger ownership retained");
            }
        }
        (void)repairDeferredRearm();
        endExclusiveStep();
        if (abandonedCheckedRunTo) {
            std::lock_guard<std::mutex> lk(mtx_);
            if (checkedRunTo_.requestToken == abandonedCheckedRunTo &&
                abandonedAddress && checkedRunTo_.address == abandonedAddress->value() &&
                (checkedRunTo_.state == CheckedRunToState::Pending ||
                 checkedRunTo_.state == CheckedRunToState::Armed)) {
                if (released && !breakpointTransitionFailed && executionFailure_.empty())
                    cancelCheckedRunToLocked(std::move(abandonmentReason));
                else failCheckedRunToLocked(executionFailure_.empty()
                    ? std::move(abandonmentReason) : executionFailure_);
            }
        }
        return released && !deferredRearm.recoveryRequired();
    };
    // Handle a hit on the user software breakpoint at `a`: cancel any step, restore
    // the original byte, back RIP over the int3, then either park on it (condition
    // holds) or silently step+re-arm+run (condition false). Returns true to pause.
    auto handleUserBp = [&](uint64_t a, uint32_t tid) -> bool {
        const auto stoppedThread = threads_.find(tid);
        if (stoppedThread == threads_.end() || !ctxSetRip(stoppedThread->second, a)) {
            if (stoppedThread == threads_.end()) recordExecutionFailure("breakpoint thread disappeared; target remains paused");
            return true;
        }
        if (!clearTempBp()) return true;
        stepExecution.cancel();
        if (!disarmBreakpoint(a)) {
            breakpointTransitionFailed = true;
            setEvent("breakpoint restore failed");
            return true;
        }
        uint64_t authorizationGeneration = 0;
        bool authorizationReturn = false;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto authorization = authorizationBps_.find(a);
                authorization != authorizationBps_.end()) {
                authorization->second.armed = false;
                authorizationGeneration = authorization->second.generation;
            }
            if (auto completion = authorizationReturnBps_.find(a);
                completion != authorizationReturnBps_.end()) {
                completion->second.armed = false;
                authorizationReturn = true;
            }
        }
        // A pre-existing/user breakpoint may have shadowed a planned trace site.
        // Count it without changing any user condition, hit, or stop semantics.
        traceCoverage_.recordBlockHit(traceCoverage_.generation(), a);
        const bool authorizationEntryCurrent = !authorizationGeneration ||
            authorizationEntrySignatureMatches(a, authorizationGeneration);
        if (authorizationGeneration && !authorizationEntryCurrent)
            retireAuthorizationEntryForSignatureMismatch(
                a, authorizationGeneration);
        // Internal observation is side-band metadata. Observe a colliding entry or
        // return, then preserve the analyst breakpoint's normal condition/stop policy.
        NetworkProbeApi networkApi = NetworkProbeApi::Unknown;
        bool networkReturn = false;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto probe = networkProbeBps_.find(a); probe != networkProbeBps_.end())
                networkApi = probe->second.api;
            networkReturn = networkReturnBps_.count(a) != 0;
        }
        if (networkApi != NetworkProbeApi::Unknown) netTapCapture(a, tid, networkApi);
        if (networkReturn) (void)netTapOnReturn(a, tid);
        bool authorizationReturnPause = false;
        if (authorizationReturn) {
            bool returnTransitionFailed = false;
            (void)authorizationReturnOnHit(a, tid, true,
                                            &returnTransitionFailed,
                                            &authorizationReturnPause);
            if (returnTransitionFailed) {
                breakpointTransitionFailed = true;
                setEvent("authorization return probe restore failed");
                return true;
            }
        }
        AuthorizationWatchHitResult authorizationHit;
        if (authorizationGeneration && authorizationEntryCurrent) {
            actionCaptureProbe(a, tid, false);
            authorizationHit = authorizationWatch_.recordEntryHit(
                authorizationGeneration, a, tid, GetTickCount64());
            (void)queueAuthorizationReturn(
                a, tid, std::move(authorizationHit.returnRequests));
        }
        const bool authorizationPause = authorizationReturnPause ||
                                        authorizationHit.pauseRequested;
        bool stop = evalConditionFor(a, tid);
        {   // Hit accounting (under mtx_: snapshot() reads bps_ concurrently). The
            // every-Nth gate composes with the condition: the bp parks only when the
            // condition holds AND this is the Nth raw hit (hits counts every fire).
            std::lock_guard<std::mutex> lk(mtx_);
            if (auto it = bps_.find(a); it != bps_.end()) {
                ++it->second.hits;
                if (stop && it->second.everyN > 1 && (it->second.hits % it->second.everyN) != 0)
                    stop = false;
                if (stop) ++it->second.stops;
            }
        }
        if (stop || authorizationPause || recordingPath) {
            // Park on it; how we step off + re-arm is decided by the next command.
            (void)parkBreakpoint(a,ReArmOwner::User,tid);
            { std::lock_guard<std::mutex> lk(mtx_); pausedUserBpAddr_ = a; }
            setEvent(stop ? "breakpoint" : authorizationPause ? "authorization watch"
                                                    : "recorded path reached breakpoint");
            return true;
        }
        // Condition false: single-step the original instruction, re-arm, keep running.
        if(!beginStepOff(a,ReArmOwner::User,tid))return true;
        beginExclusiveStep(tid);
        setTrapFlag(tid, true);
        return false;
    };
    // One decision tick of a step-out, evaluated against the instruction at the
    // current RIP. Sets the trap flag or a temp breakpoint as needed. Returns true
    // only when the caller should pause immediately (the iteration cap tripped).
    auto stepOutStep = [&](uint32_t tid) -> bool {
        const auto identity=stepThreadIdentity(tid);
        if(!stepExecution.matches(identity)) {recordExecutionFailure("step out: thread incarnation changed; target remains paused");return true;}
        endExclusiveStep(); // no displaced instruction is exposed at this Step Out decision
        if(!stepExecution.tick(identity,kStepOutCap)) {setEvent("step out (capped)");return true;}
        const auto current=threads_.find(tid);Registers observed{};
        if(current==threads_.end() || !ctxReadFull(current->second,observed)) {
            recordExecutionFailure("step out: instruction context is unavailable; target remains paused");return true;
        }
        const uint64_t rip=observed.rip;
        StepDecode d = decodeAt(rip);
        if (!d.valid) {
            stepExecution.cancel();
            recordExecutionFailure("step out: instruction could not be decoded; target remains paused");
            return true;
        }
        switch (DecideStepOut(ClassifyInsn(d.isCall, d.isRet, d.isRepString))) {
            case StepOutAction::StepOverUnit:
                // Skip the call/rep entirely: break at the return point and continue.
                {
                    uint64_t continuation = 0;
                    if (!debugger_detail::CheckedInstructionContinuation(rip, d.length, d.valid,
                            isWow64_.load(), continuation) ||
                        !setTempBp(continuation, TempKind::StepOutSkip, tid)) {
                        stepExecution.cancel();
                        recordExecutionFailure("step out: temporary return breakpoint could not be armed; target remains paused");
                        return true;
                    }
                }
                (void)stepExecution.awaitTemporary(identity);
                return !setTrapFlag(tid, false);
            case StepOutAction::FinishAfterRet:
                // Let the ret execute; the following single-step lands in the caller.
                (void)stepExecution.awaitReturn(identity);
                setTrapFlag(tid, true);
                return false;
            case StepOutAction::SingleStep:
            default:
                setTrapFlag(tid, true);
                return false;
        }
    };

    auto reportNativeMutationFailure = [&]() {
        bool policyRepair=stepOff.recoveryRequired() || temporary.recoveryRequired() || deferredRearm.recoveryRequired();
        { std::lock_guard lock(mtx_);
          policyRepair=policyRepair || gmlNumericRepairPendingLocked() || std::any_of(observerCommands_.begin(),observerCommands_.end(),[](const auto& work){return work && work->executing;});
          const bool pending = nativeMutationsPending() || policyRepair;
          if (pending != nativeWriteRecoveryPending_) advanceMemoryObservationLocked();
          nativeWriteRecoveryPending_ = pending;
          if (activeMemoryCommand_ || activeSoftwareBreakpointCommand_ || activeRegisterCommand_) return; } // canonical mutation receipt owns its repair
        if(policyRepair) {recordExecutionFailure("Step-off/observer/numeric repair retains the original owner; target remains paused");return;}
        std::string error = consumeNativeMutationFailure();
        if (!error.empty()) recordExecutionFailure(std::move(error));
        else if (nativeMutationsPending())
            recordExecutionFailure("native memory mutation requires verified recovery; target remains paused");
    };
    auto reconcileNativeMutationState = [&]() {
        {std::lock_guard lock(mtx_);if(!repairGmlNumericLocked())return false;}
        if (!reconcileExecutionSamples()) {
            recordExecutionFailure("A sampled thread suspension could not be released; original-handle repair retained");
            return false;
        }
        { std::lock_guard lock(mtx_);
          if (activeMemoryCommand_ || activeSoftwareBreakpointCommand_ || activeRegisterCommand_) return false;
          if (nativeWriteRecoveryPending_) advanceMemoryObservationLocked(); }
        std::string error;
        bool complete = reconcileNativeMutations(error);
        { std::lock_guard lock(mtx_);
          if (nativeWriteRecoveryPending_ || nativeMutationsPending()) advanceMemoryObservationLocked();
          nativeWriteRecoveryPending_ = nativeMutationsPending(); }
        if (complete && temporary.recoveryRequired()) complete = clearTempBp();
        if (complete && deferredRearm.recoveryRequired()) complete = repairDeferredRearm();
        if (complete && stepOff.recoveryRequired()) {
            const bool restored=rearmOwnedBreakpoint(stepOff.address(),stepOff.owner());
            (void)stepOff.rearmAttempted(restored);
            complete=restored;
        }
        if (!complete)
            recordExecutionFailure(error.empty()
                ? "native memory mutation recovery is incomplete; target remains paused"
                : std::move(error));
        complete = retryPendingInstructionRewinds() && complete;
        complete = retryPendingControlFlags() && complete;
        if (hardwareReconciliationRequired_)
            complete = applyHwAllThreads() && complete;
        if (!stepSuspensions.active() && !stepSuspensions.empty()) {
            endExclusiveStep();
            complete = stepSuspensions.empty() && complete;
        }
        return complete;
    };

    auto finishOwnerCommandFailures = [&]() {
        std::lock_guard lock(mtx_);
        finishExecutionFailuresLocked((!stepSuspensions.active() && !stepSuspensions.empty()) || temporary.recoveryRequired() || deferredRearm.recoveryRequired() || breakpointTransitionFailed ||
            (temporary && temporary.plan().checkedRunToToken == checkedRunTo_.requestToken &&
             checkedRunTo_.state == CheckedRunToState::Failed));
    };

    auto reportOwnerException = [&](const char* reason) noexcept {
        try { recordExecutionFailure(reason); } catch (...) {
            // cleanupOnly and the retained event are sufficient to reject new
            // execution even when memory is unavailable for error formatting.
            try { std::lock_guard lock(mtx_); cleanupOnly_ = true; ++mutationErrorRevision_; }
            catch (...) {}
        }
    };

    DEBUG_EVENT ev{};
    bool alive = true;
    debugger_detail::HeldDebugEvent heldEvent;
    using EventDisposition=debugger_detail::HeldDebugDisposition;
    using EventReleasePurpose=debugger_detail::HeldDebugReleasePurpose;
    const auto dispositionOf=[](DWORD status) noexcept {return status==DBG_EXCEPTION_NOT_HANDLED?EventDisposition::NotHandled:EventDisposition::Handled;};
    const auto nativeDisposition=[](EventDisposition status) noexcept -> DWORD {return status==EventDisposition::NotHandled?DBG_EXCEPTION_NOT_HANDLED:DBG_CONTINUE;};
    const auto rememberDisposition=[&](DWORD status) noexcept {
        (void)heldEvent.setDisposition(dispositionOf(status));return status;
    };
    const auto retainHeldEvent=[&](DWORD status) noexcept {return heldEvent.retainForCleanup(dispositionOf(status));};
    const auto continueHeldEvent=[&](DWORD status,EventReleasePurpose purpose=EventReleasePurpose::Execution) {
        if(status!=DBG_CONTINUE && status!=DBG_EXCEPTION_NOT_HANDLED) {SetLastError(ERROR_INVALID_PARAMETER);return false;}
        if(purpose==EventReleasePurpose::VerifiedCleanup && !heldEvent.preparedForRelease()) {SetLastError(ERROR_INVALID_STATE);return false;}
        const auto ticket=heldEvent.beginRelease(dispositionOf(status),purpose);
        if(!ticket){SetLastError(ERROR_INVALID_STATE);return false;}
        const bool continued=ContinueDebugEvent(ticket->owner.processId,ticket->owner.threadId,status)!=FALSE;
        (void)heldEvent.finishRelease(*ticket,continued); // success alone relinquishes this exact event
        return continued;
    };
    auto observeProcessHandleExit = [&]() {
        const HANDLE process = static_cast<HANDLE>(hProcess_);
        if (!process || GetProcessId(process) != pid ||
            WaitForSingleObject(process, 0) != WAIT_OBJECT_0) return false;
        DWORD code = 0;
        const bool codeKnown = GetExitCodeProcess(process, &code) != FALSE;
        {
            std::lock_guard lock(mtx_);
            // A real exit event is stronger evidence and retains its event TID.
            if (!processExit_.observed || processExit_.source != DebugProcessExitSource::DebugEvent)
                processExit_ = {true, {pid, activeSessionGeneration}, 0, code,
                                DebugProcessExitSource::ProcessHandle, codeKnown};
            state_ = DbgState::Terminated;
            failedSoftwareBps_.clear();
            cancelCheckedRunToLocked("the process exited before the checked RunTo request fired");
            lastEvent_ = processExitMessage(processExit_);
        }
        alive = false;
        return true;
    };
    const bool accountAntiDebugRunTime = activeAntiDebugPolicy_.syntheticClock ||
        activeAntiDebugPolicy_.rdtsc != RdtscInterception::Off;
    LARGE_INTEGER antiDebugRunStarted{};
    bool antiDebugRunActive = false;
ownerEventPump:
    try {
    while (alive) {
        if(!heldEvent.canAcquire()){recordExecutionFailure("A retained native event prevents acquiring another event");break;}
        if (!WaitForDebugEvent(&ev, 100)) {
            if (observeProcessHandleExit()) break;
            if (!reconcileExecutionSamples()) requestTraceSyncBreak();
            serviceThreadCommands(controlEpoch);
            serviceActionCapture(false);
            serviceGameMaker(false);
            // A timeout does not prove that an exception has drained. Retire a
            // conservative RIP+1 candidate only after a balanced thread sample
            // proves that it moved, or its thread is proved to have exited.
            for (auto it = queuedTraceHits.begin(); it != queuedTraceHits.end(); ) {
                const uint32_t pendingTid = it->first;
                const uint64_t pendingRip = it->second.address + 1;
                ++it;
                const auto thread = threads_.find(pendingTid);
                bool retired = thread == threads_.end();
                if (!retired) {
                    retired = exactThreadHasExited(thread->second, pendingTid);
                    if (!retired) {
                        const auto identity=stepThreadIdentity(pendingTid);
                        const auto attempt=stepSuspensions.acquire(identity,thread->second,true);
                        if(attempt.state==debugger_detail::ThreadSuspendState::Acquired) {
                            Registers context{};
                            const bool read=ctxReadFull(thread->second,context);
                            const bool resumed=stepSuspensions.releaseOne(identity);
                            retired=read && context.rip!=pendingRip;
                            if(!resumed)requestTraceSyncBreak();
                        }
                    }
                }
                if (retired) retireQueuedTraceHit(pendingTid);
            }
            for (auto it = queuedDisabledBreakpointHits.begin(); it != queuedDisabledBreakpointHits.end();) {
                const auto thread = threads_.find(it->first);
                bool current=false;
                { std::lock_guard lock(mtx_);current=disabledSoftwareBreakpointHitCurrentLocked(it->second); }
                bool retired = !current || thread == threads_.end() || exactThreadHasExited(thread->second, it->first);
                if (!retired) {
                    const auto identity=stepThreadIdentity(it->first);
                    const auto attempt=stepSuspensions.acquire(identity,thread->second,true);
                    if(attempt.state==debugger_detail::ThreadSuspendState::Acquired) {
                        Registers context{};
                        const bool read=ctxReadFull(thread->second,context);
                        const bool resumed=stepSuspensions.releaseOne(identity);
                        retired=read && context.rip!=it->second.address.value()+1;
                        if(!resumed)requestTraceSyncBreak();
                    }
                }
                if (retired) it = queuedDisabledBreakpointHits.erase(it);
                else ++it;
            }
            // Running detach requests an internal debug break first. Wait for
            // that event so cleanup owns a stopped process; if injection failed,
            // cleanup reports a failed attempt without mutating the running target.
            if (quit_ && !traceSyncBreakRequested_.load()) {
                // The existing lifecycle always completes detach after bounded
                // cleanup. Preserve that contract while making any unresolved
                // event ownership explicit instead of claiming a proven drain.
                if (!queuedTraceHits.empty() || !queuedDisabledBreakpointHits.empty()) traceEventCleanupComplete = false;
                break;
            }
            continue;
        }
        if(!heldEvent.acquire({{pid,activeSessionGeneration},controlEpoch},ev.dwProcessId,ev.dwThreadId,ev.dwDebugEventCode))
            throw std::runtime_error("Native event identity could not be retained");
        if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT && omitNextExitEventForTest_) {
            omitNextExitEventForTest_ = false;
            if (!continueHeldEvent(DBG_CONTINUE,EventReleasePurpose::TargetTerminating))
                throw std::runtime_error("Fixture exit-event acknowledgement failed");
            continue; // the owned process handle must now prove exit independently
        }
        // ContinueDebugEvent resumes the target; WaitForDebugEvent stops it again.
        // Advance the virtual clocks only across that interval, before doing any
        // potentially slow debugger-side event processing or waiting for the user.
        if (antiDebugRunActive) {
            antiDebugRunActive = false;
            LARGE_INTEGER stopped{};
            if (QueryPerformanceCounter(&stopped) &&
                stopped.QuadPart >= antiDebugRunStarted.QuadPart) {
                uint64_t elapsed = static_cast<uint64_t>(
                    stopped.QuadPart - antiDebugRunStarted.QuadPart);
                const uint64_t frequency = antiDebugClock_.qpcFrequency();
                const uint64_t maximum =
                    frequency > UINT64_MAX / kAntiDebugMaxRunIntervalSeconds
                    ? UINT64_MAX : frequency * kAntiDebugMaxRunIntervalSeconds;
                const bool clamped = elapsed > maximum;
                if (clamped) elapsed = maximum;
                antiDebugClock_.advanceRunningQpcTicks(elapsed);
                std::lock_guard<std::mutex> lk(mtx_);
                ++antiDebugStats_.clockRunIntervals;
                if (elapsed > UINT64_MAX - antiDebugStats_.clockRunningQpcTicks)
                    antiDebugStats_.clockRunningQpcTicks = UINT64_MAX;
                else
                    antiDebugStats_.clockRunningQpcTicks += elapsed;
                if (clamped) ++antiDebugStats_.clockRunIntervalsClamped;
            }
        }
        DWORD contStatus = rememberDisposition(DBG_CONTINUE);
        {std::lock_guard lock(mtx_);hardwareEvent_.reset();}
        std::optional<uint64_t> delayedDisabledBreakpoint;
        if (const auto queued = queuedDisabledBreakpointHits.find(ev.dwThreadId);
            queued != queuedDisabledBreakpointHits.end()) {
            const uint64_t address = queued->second.address.value();
            bool exact=false;
            { std::lock_guard lock(mtx_);exact=disabledSoftwareBreakpointHitCurrentLocked(queued->second); }
            const auto thread = threads_.find(ev.dwThreadId);
            uint8_t current = 0;
            if (exact && ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT && ev.u.Exception.dwFirstChance &&
                (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT ||
                 ev.u.Exception.ExceptionRecord.ExceptionCode == kStatusWx86Breakpoint) &&
                (uint64_t)ev.u.Exception.ExceptionRecord.ExceptionAddress == address &&
                thread != threads_.end() && ctxReadRip(thread->second) == address + 1 &&
                readByteRPM((HANDLE)hProcess_, address, current) && current != 0xCC)
                delayedDisabledBreakpoint = address;
            queuedDisabledBreakpointHits.erase(queued);
        }
        std::optional<QueuedTraceHit> delayedTraceHit;
        if (const auto queued = queuedTraceHits.find(ev.dwThreadId);
            queued != queuedTraceHits.end()) {
            const auto& saved = queued->second;
            const bool breakpoint = ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
                ev.u.Exception.dwFirstChance &&
                (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT ||
                 ev.u.Exception.ExceptionRecord.ExceptionCode == kStatusWx86Breakpoint);
            uint8_t current = 0;
            const auto thread = threads_.find(ev.dwThreadId);
            if (breakpoint &&
                (uint64_t)ev.u.Exception.ExceptionRecord.ExceptionAddress == saved.address &&
                thread != threads_.end() && saved.address != UINT64_MAX &&
                ctxReadRip(thread->second) == saved.address + 1 &&
                readByteRPM((HANDLE)hProcess_, saved.address, current) && current == saved.site.orig)
                delayedTraceHit = saved;
            // Any other event proves this thread's old window no longer applies.
            retireQueuedTraceHit(ev.dwThreadId);
        }
        executionFailure_.clear();
        bool  pause = false;
        bool  recordingStepCompleted = false;
        bool  commandStepCompleted = false;
        if (ev.dwThreadId != memoryAccessStep_.tid || ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
            (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP &&
             ev.u.Exception.ExceptionRecord.ExceptionCode != kStatusWx86SingleStep)) memoryAccessStep_ = {};
        if (ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
            (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP &&
             ev.u.Exception.ExceptionRecord.ExceptionCode != kStatusWx86SingleStep)) {
            std::lock_guard lock(mtx_); returnHistory_.cancelPending();
            if (ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
                (ev.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT &&
                 ev.u.Exception.ExceptionRecord.ExceptionCode != kStatusWx86Breakpoint)) returnHistory_.invalidateActive();
        }

        bool  gmlEvent = false;
        bool  preserveLoaderPhaseOnPause = false;
        bool  initialBreakpointForTest = false;
        bool  antiTrapTransitionFailed = false;
        bool  antiTrapFatalFailure = false;
        breakpointTransitionFailed = false;
        bool  retryableInstructionRewindEvent = false; // stays handled across repeated failed command retries
        bool  needResumeFlag = false;   // set when stopped on a fault-class hw execute bp
        uint32_t breakDisplayTid = 0;   // !=0 => a Pause break; show/step this thread, not the helper
        bool unmatchedHardwareBoundary=false;
        const bool hardwareStepEvent=ev.dwDebugEventCode==EXCEPTION_DEBUG_EVENT&&
            (ev.u.Exception.ExceptionRecord.ExceptionCode==EXCEPTION_SINGLE_STEP||
             ev.u.Exception.ExceptionRecord.ExceptionCode==kStatusWx86SingleStep);
        if (pendingKiExceptionMaskTid_ == ev.dwThreadId && !hardwareStepEvent) {
            (void)restoreInternalKiExceptionHardwareBp();
            pendingKiExceptionMaskTid_ = 0;
        }
        if(!hardwareStepEvent&&ev.dwDebugEventCode!=EXIT_THREAD_DEBUG_EVENT&&ev.dwDebugEventCode!=EXIT_PROCESS_DEBUG_EVENT) {
            std::lock_guard lock(mtx_);
            for(const auto& thread:threadHandles_)if(thread.first==ev.dwThreadId) {
                unmatchedHardwareBoundary=retireHardwareCauseAtOtherEventLocked(
                    {{pid_,sessionGeneration_},thread.first,thread.incarnation});break;
            }
        }

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                OwnedDebugEventHandle retainedProcess, retainedThread;
                const bool forceProcess = failDebugHandleDuplicationForTest_ == 1;
                const bool forceThread = failDebugHandleDuplicationForTest_ == 2;
                if (forceProcess || forceThread) failDebugHandleDuplicationForTest_ = 0;
                const bool processRetained = !forceProcess && DuplicateHandle(GetCurrentProcess(),ev.u.CreateProcessInfo.hProcess,
                    GetCurrentProcess(),&retainedProcess.value,0,FALSE,DUPLICATE_SAME_ACCESS);
                if (!processRetained || forceThread || !DuplicateHandle(GetCurrentProcess(),ev.u.CreateProcessInfo.hThread,
                    GetCurrentProcess(),&retainedThread.value,0,FALSE,DUPLICATE_SAME_ACCESS)) {
                    const DWORD error = forceProcess || forceThread ? ERROR_NOT_ENOUGH_MEMORY : GetLastError();
                    recordExecutionFailure(debugWindowsFailure(processRetained
                        ? "Retaining the debugger initial thread handle" : "Retaining the debugger process handle",error));
                    { std::lock_guard lock(mtx_); startupErr_ = mutationError_;
                      startupOk_ = false; startupDone_ = true; cmdCv_.notify_all(); }
                    quit_ = true; (void)heldEvent.retainForCleanup();
                    if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                    goto ownerCleanup;
                }
                hProcess_ = retainedProcess.release();
                {
                    FILETIME created{}, exited{}, kernel{}, user{};
                    const bool known = GetProcessTimes(static_cast<HANDLE>(hProcess_), &created, &exited, &kernel, &user) != FALSE;
                    const uint64_t creation = known ? (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime : 0;
                    nativeMemoryOwner_ = NativeDebugMemoryOwner::acquire({ev.dwProcessId, creation});
                    if (!nativeMemoryOwner_.established()) {
                        if (ev.u.CreateProcessInfo.hFile) { CloseHandle(ev.u.CreateProcessInfo.hFile); ev.u.CreateProcessInfo.hFile = nullptr; }
                        { std::lock_guard lock(mtx_); startupErr_ = "native process memory identity or ownership capacity is unavailable"; }
                        throw std::runtime_error("native process memory identity or ownership capacity is unavailable");
                    }
                }
                {   // Publish the handle and the session it belongs to atomically.
                    // Memory Tools can then validate a captured scan/table owner
                    // without racing a detach followed by PID/handle reuse.
                    std::lock_guard<std::mutex> lk(hProcMtx_);
                    hProcessShared_ = hProcess_;
                    hProcessIdentity_ = { ev.dwProcessId, activeSessionGeneration };
                }
                // A 32-bit (WOW64) target needs the WOW64_CONTEXT register set and an
                // x86 step decoder. Detect it once, before any context access below.
                { BOOL w = FALSE; if (IsWow64Process((HANDLE)hProcess_, &w)) isWow64_.store(w != 0); }
                { std::lock_guard<std::mutex> lk(mtx_); networkCoverage_.wow64 = isWow64_.load(); }
                (void)verifyAntiDebugSyntheticReturns();
                mainTid = ev.dwThreadId;
                threads_[ev.dwThreadId] = retainedThread.value;
                const HANDLE initialThread = retainedThread.release();
                { std::lock_guard<std::mutex> lk(mtx_);
                  if (nextThreadIncarnation_ == UINT64_MAX) throw std::overflow_error("thread incarnation exhausted");
                  threadHandles_.push_back({ ev.dwThreadId, initialThread, ++nextThreadIncarnation_ });
                  activeTid_ = tid_ = ev.dwThreadId; }
                // Program entry for break-at-entry. lpStartAddress is unreliable for
                // packed/managed images, so prefer the PE AddressOfEntryPoint read from
                // the mapped image (AddressOfEntryPoint sits at e_lfanew+24+16 in both
                // PE32 and PE32+); fall back to lpStartAddress.
                entryAddr = (uint64_t)ev.u.CreateProcessInfo.lpStartAddress;
                {
                    uint64_t imgBase = (uint64_t)ev.u.CreateProcessInfo.lpBaseOfImage;
                    IMAGE_DOS_HEADER dos{}; DWORD sig = 0, aoe = 0;
                    if (imgBase && readMemory(imgBase, &dos, sizeof(dos)) == sizeof(dos) &&
                        dos.e_magic == IMAGE_DOS_SIGNATURE &&
                        readMemory(imgBase + dos.e_lfanew, &sig, 4) == 4 && sig == IMAGE_NT_SIGNATURE &&
                        readMemory(imgBase + dos.e_lfanew + 24 + 16, &aoe, 4) == 4 && aoe)
                        entryAddr = imgBase + aoe;
                }
                {   // Publish the main executable as a real module too. LOAD_DLL
                    // events do not repeat it, and unpack/live-image workflows
                    // must never mistake the first system DLL for the target.
                    DbgModule main;
                    main.base = (uint64_t)(uintptr_t)ev.u.CreateProcessInfo.lpBaseOfImage;
                    main.loadGeneration = ++moduleLoadGeneration;
                    if (ev.u.CreateProcessInfo.hFile) {
                        main.fileIdentity = attachedFileIdentity(
                            ev.u.CreateProcessInfo.hFile);
                        wchar_t wpath[1024]{};
                        DWORD n = GetFinalPathNameByHandleW(ev.u.CreateProcessInfo.hFile, wpath,
                            (DWORD)(sizeof(wpath) / sizeof(wpath[0])), FILE_NAME_NORMALIZED);
                        if (n > 0 && n < sizeof(wpath) / sizeof(wpath[0])) {
                            const wchar_t* p = wpath;
                            if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;
                            char buf[2048]{};
                            if (WideCharToMultiByte(CP_UTF8, 0, p, -1, buf, sizeof(buf), nullptr, nullptr) > 0)
                                main.path = buf;
                        }
                    }
                    if (main.path.empty() && !applicationPath.empty()) {
                        char buf[2048]{};
                        if (WideCharToMultiByte(CP_UTF8, 0, applicationPath.c_str(), -1,
                                               buf, sizeof(buf), nullptr, nullptr) > 0)
                            main.path = buf;
                    }
                    size_t slash = main.path.find_last_of("/\\");
                    main.name = main.path.empty() ? std::string()
                              : (slash == std::string::npos ? main.path : main.path.substr(slash + 1));
                    if (main.name.empty()) {
                        char label[32];
                        std::snprintf(label, sizeof(label), "<main@0x%llX>",
                                      (unsigned long long)main.base);
                        main.name = label;
                    }
                    IMAGE_DOS_HEADER dos{}; DWORD soi = 0;
                    if (main.base && readMemory(main.base, &dos, sizeof(dos)) == sizeof(dos) &&
                        dos.e_magic == IMAGE_DOS_SIGNATURE && dos.e_lfanew > 0 && dos.e_lfanew < 0x100000 &&
                        readMemory(main.base + dos.e_lfanew + 24 + 56, &soi, 4) == 4)
                        main.size = soi;

                    // Launch & Watch retained the exact immutable analysis
                    // bytes and identity before CreateProcess. Validate both
                    // through Windows' CREATE_PROCESS handle while this event
                    // is stopped. No authorization bind or probe is possible
                    // until acceptSourceEvidence publishes this gate.
                    const uint64_t sourceGeneration =
                        authorizationWatch_.generation();
                    if (const auto expectedSource =
                            authorizationWatch_.pendingSourceEvidence(
                                sourceGeneration)) {
                        const HANDLE sourceFile =
                            ev.u.CreateProcessInfo.hFile;
                        const AuthorizationWatchSourceReader readSource =
                            [sourceFile](uint64_t offset, uint8_t* out,
                                         size_t size) {
                                if (!sourceFile ||
                                    sourceFile == INVALID_HANDLE_VALUE ||
                                    !out || !size || size > MAXDWORD ||
                                    offset > static_cast<uint64_t>(
                                        (std::numeric_limits<LONGLONG>::max)()))
                                    return false;
                                LARGE_INTEGER position{};
                                position.QuadPart =
                                    static_cast<LONGLONG>(offset);
                                if (!SetFilePointerEx(sourceFile, position,
                                                      nullptr, FILE_BEGIN))
                                    return false;
                                DWORD got = 0;
                                const DWORD requested =
                                    static_cast<DWORD>(size);
                                return ReadFile(sourceFile, out, requested,
                                                &got, nullptr) &&
                                       got == requested;
                            };
                        const bool exactSource =
                            AuthorizationWatchSourceEvidenceMatches(
                                *expectedSource, main.fileIdentity,
                                readSource);
                        const bool acceptedSource = exactSource &&
                            authorizationWatch_.acceptSourceEvidence(
                                sourceGeneration);
                        if (!acceptedSource &&
                            authorizationWatch_.rejectSourceEvidence(
                                sourceGeneration)) {
                            // startupDone may already have released the UI
                            // waiter. Cancel the queued start explicitly so it
                            // cannot later bind when this event reaches the
                            // common pending-operation drain.
                            // The optional prelaunch Server Watch belongs to
                            // this same source-authorized action. Revoke it
                            // before applyPendingBps reaches its network drain;
                            // no probe/event from the rejected image may be
                            // published under either watch.
                            networkObservationWant_.store(false);
                            // Hold the CREATE_PROCESS event itself. The rejected
                            // image cannot execute TLS callbacks, DllMain, or
                            // its entry point until the user explicitly decides
                            // what to do with this ordinary debugger session.
                            pause = true;
                            preserveLoaderPhaseOnPause = true;
                            std::lock_guard<std::mutex> lk(mtx_);
                            pendingAuthorizationStart_ = false;
                            pendingAuthorizationStop_ = false;
                            networkCoverage_.requested = false;
                            networkEvents_.clear();
                            networkEventSequence_ = 0;
                            lastEvent_ =
                                kAuthorizationWatchSourceRejectionMessage;
                        }
                    }
                    // A freshly created process can report PEB.ProcessHeap == 0
                    // at CREATE_PROCESS. Defer that warning and retry exactly once
                    // at the loader breakpoint, after ntdll initialized the heap.
                    // On native x64 Attach (!launch && !isWow64_), CREATE_THREAD redirects
                    // the injected DbgUiRemoteBreakin thread directly to ntdll!DbgBreakPoint
                    // (`CC C3`), which never inspects PEB->BeingDebugged. Clear BeingDebugged
                    // immediately at CREATE_PROCESS before any target thread can run between
                    // synthetic attach debug events; fall back to deferred concealment only
                    // on WOW64 or non-standard ntdll stubs.
                    bool allowImmediateHideBeingDebugged = launch;
                    if (!launch && !isWow64_.load() && activeAntiDebugPolicy_.hideBeingDebugged) {
                        if (HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll")) {
                            const uint64_t localBreakPt = reinterpret_cast<uint64_t>(
                                GetProcAddress(localNtdll, "DbgBreakPoint"));
                            uint8_t bpBytes[2]{};
                            if (localBreakPt &&
                                readRemoteExact((HANDLE)hProcess_, localBreakPt, bpBytes, sizeof(bpBytes)) &&
                                bpBytes[0] == 0xCCu && bpBytes[1] == 0xC3u) {
                                x64DirectBreakPointWakeReady_.store(true, std::memory_order_release);
                                allowImmediateHideBeingDebugged = true;
                            }
                        }
                    }
                    const bool stealthLaunchHeapFallback =
                        launch && activeAntiDebugPolicy_.hideBeingDebugged;
                    antiDebugHeapRetryPending = !normalizeAntiDebugEnvironment(
                        true, heapInventory.get(), allowImmediateHideBeingDebugged,
                        stealthLaunchHeapFallback);
                    mainImageBase = main.base;
                    mainImageSize = main.size;
                    mainImageName = main.name;
                    mainImagePath = main.path;
                    mainImageLoadGeneration = main.loadGeneration;
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        retireCallStackLocked();
                        if (dbgModules_.size() < kMaxDbgModules) dbgModules_.push_back(std::move(main));
                        // Async Attach completes only when the bitness and main
                        // mapping are ready; otherwise a WOW64 target could open a
                        // transient x64 live view before this first event arrived.
                        initialProcessEventReady_ = true;
                        cmdCv_.notify_all();
                    }
                    // When BeingDebugged is cleared at CREATE_PROCESS on Launch,
                    // ntdll skips the optional loader DbgBreakPoint. Arm the
                    // requested entry breakpoint and main-image anti-debug here
                    // so TLS callbacks run concealed and execution stops at OEP/entry.
                    if (launch && wantEntryBreak && entryAddr && !dllPlan &&
                        activeAntiDebugPolicy_.hideBeingDebugged && !pause) {
                        wantEntryBreak = false;
                        bool entryArmed = false;
                        if (activeAntiDebugPolicy_.hardwareEntryBreakpoint) {
                            entryArmed = armInternalEntryHardwareBp(
                                entryAddr, mainImageBase, mainImageSize, mainImageLoadGeneration);
                        }
                        if (!entryArmed && !temporary &&
                            !activeAntiDebugPolicy_.preserveCodeIntegrity) {
                            entryArmed = setTempBp(entryAddr, TempKind::EntryPoint, mainTid);
                        }
                        if (!entryArmed) {
                            if (activeAntiDebugPolicy_.preserveCodeIntegrity) {
                                addAntiDebugWarning(
                                    "entry hardware breakpoint was unavailable; skipped software INT3 to preserve protector code integrity");
                            } else {
                                char message[192]{};
                                std::snprintf(message, sizeof(message),
                                    "entry breakpoint could not be armed at 0x%llX; "
                                    "target remains paused at the current debug event",
                                    static_cast<unsigned long long>(entryAddr));
                                recordExecutionFailure(message);
                                pause = true;
                                preserveLoaderPhaseOnPause = true;
                            }
                        } else if (!mainAntiDebugArmed && mainImageBase) {
                            armAntiDebugForImage(mainImageBase, mainImageSize, true,
                                                 mainImageName, mainImagePath, false,
                                                 mainImageLoadGeneration);
                            mainAntiDebugArmed = true;
                        }
                    }
                    if (launch && activeAntiDebugPolicy_.hideBeingDebugged &&
                        !mainAntiDebugArmed && mainImageBase &&
                        (!wantEntryBreak || activeAntiDebugPolicy_.preserveCodeIntegrity)) {
                        armAntiDebugForImage(mainImageBase, mainImageSize, true,
                                             mainImageName, mainImagePath, false,
                                             mainImageLoadGeneration);
                        mainAntiDebugArmed = true;
                    }
                    // On Attach (!launch) with BeingDebugged concealment, freeze
                    // pre-existing target threads during the LOAD_DLL burst until
                    // DbgUiRemoteBreakin delivers the initial break and BeingDebugged
                    // is cleared, preventing anti-debug watchdog threads from seeing
                    // BeingDebugged==1 and self-terminating (e.g. 0xDEADC0DE).
                    if (!launch && activeAntiDebugPolicy_.hideBeingDebugged && initialThread) {
                        if (SuspendThread(initialThread) != static_cast<DWORD>(-1))
                            attachFrozenThreads.push_back(initialThread);
                    }
                }
                if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
                // Clearing BeingDebugged before the loader runs can suppress
                // its optional initial breakpoint. An ordinary launch that
                // requested the initial stop must therefore retain this real
                // CREATE_PROCESS event, after source/module publication and
                // normalization, before a TLS callback can execute. Use the
                // ordinary paused control epoch; never fabricate an entry RIP
                // or plant a code breakpoint in an unpacked/empty destination.
                if (launch && !breakAtEntry && !runFreely && !dllPlan &&
                    (activeAntiDebugPolicy_.normalizePeb || activeAntiDebugPolicy_.hideBeingDebugged) &&
                    !pause) {
                    const auto watch = authorizationWatch_.snapshot();
                    if (!watch.active && !watch.sourceValidationFailed) {
                        heldPreTlsInitialStop = true;
                        pause = true;
                        preserveLoaderPhaseOnPause = true;
                        breakDisplayTid = mainTid;
                        setEvent("initial break before TLS (PEB normalization)");
                    }
                }
                break;
            }
            case CREATE_THREAD_DEBUG_EVENT: {
                OwnedDebugEventHandle retainedThread;
                const bool forceFailure = failDebugHandleDuplicationForTest_ == 3;
                if (forceFailure) failDebugHandleDuplicationForTest_ = 0;
                if (forceFailure || !DuplicateHandle(GetCurrentProcess(), ev.u.CreateThread.hThread,
                        GetCurrentProcess(), &retainedThread.value, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    const DWORD error = forceFailure ? ERROR_NOT_ENOUGH_MEMORY : GetLastError();
                    recordExecutionFailure(debugWindowsFailure("Retaining the debugger thread handle", error));
                    quit_ = true;
                    (void)heldEvent.retainForCleanup();
                    goto ownerCleanup;
                }
                threads_[ev.dwThreadId] = retainedThread.value;
                const HANDLE thread = retainedThread.release();
                { std::lock_guard<std::mutex> lk(mtx_);
                  auto known = std::find_if(threadHandles_.begin(), threadHandles_.end(),
                      [&](const auto& value) { return value.first == ev.dwThreadId; });
                  if (known != threadHandles_.end()) throw std::runtime_error("duplicate live native thread identity");
                  if (nextThreadIncarnation_ == UINT64_MAX) throw std::overflow_error("thread incarnation exhausted");
                  threadHandles_.push_back({ ev.dwThreadId, thread, ++nextThreadIncarnation_ }); }
                captureInternalWakeThread(ev.dwThreadId,RuntimeVA{reinterpret_cast<uint64_t>(ev.u.CreateThread.lpStartAddress)});
                if (activeAntiDebugPolicy_.hideBeingDebugged) {
                    const uint64_t startVa = reinterpret_cast<uint64_t>(ev.u.CreateThread.lpStartAddress);
                    HMODULE localNtdll = GetModuleHandleW(L"ntdll.dll");
                    const uint64_t localBreakin = localNtdll
                        ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgUiRemoteBreakin")) : 0;
                    const uint64_t localBreakPt = localNtdll
                        ? reinterpret_cast<uint64_t>(GetProcAddress(localNtdll, "DbgBreakPoint")) : 0;
                    if (localBreakin && startVa == localBreakin) {
                        injectedBreakinTids_.insert(ev.dwThreadId);
                        // Injected attach or Pause/Detach/Breakpoint wake thread: on x64,
                        // redirect directly to ntdll!DbgBreakPoint (`CC C3`) so PEB->BeingDebugged
                        // never needs to be exposed as 1 AND patched DbgUiRemoteBreakin anti-attach
                        // stubs (`ExitProcess(0xDEADC0DE)`) are bypassed cleanly.
                        uint8_t remoteBytes[16]{}, localBytes[16]{}, bpBytes[2]{};
                        SIZE_T gotLocal = 0;
                        if (!isWow64_.load() && localBreakPt &&
                            readRemoteExact((HANDLE)hProcess_, localBreakPt, bpBytes, sizeof(bpBytes)) &&
                            bpBytes[0] == 0xCCu && bpBytes[1] == 0xC3u) {
                            const bool patchedStub =
                                readRemoteExact((HANDLE)hProcess_, localBreakin, remoteBytes, sizeof(remoteBytes)) &&
                                ReadProcessMemory(GetCurrentProcess(), reinterpret_cast<LPCVOID>(localBreakin),
                                                  localBytes, sizeof(localBytes), &gotLocal) &&
                                gotLocal == sizeof(localBytes) &&
                                !std::equal(std::begin(remoteBytes), std::end(remoteBytes), std::begin(localBytes));
                            Registers r;
                            if (ctxReadFull(thread, r)) {
                                if (r.rcx == localBreakin) r.rcx = localBreakPt;
                                if (r.rip == localBreakin) r.rip = localBreakPt;
                                if (ctxWriteFull(thread, r) && patchedStub) {
                                    addAntiDebugWarning(
                                        "neutralized patched ntdll!DbgUiRemoteBreakin anti-attach stub");
                                }
                            }
                        }
                    } else if (!launch && firstBreakpoint &&
                               SuspendThread(thread) != static_cast<DWORD>(-1)) {
                        attachFrozenThreads.push_back(thread);
                    }
                }
                if (!applyHwToThread(thread)) {
                    recordExecutionFailure("hardware breakpoint inheritance failed; required installation retained");
                    pause = true;
                }
                if (!quit_ && stepSuspensions.active() && !stepSuspensions.owns(stepThreadIdentity(ev.dwThreadId)))
                    (void)suspendExclusivePeer(ev.dwThreadId, thread);
                break;
            }
            case EXIT_THREAD_DEBUG_EVENT: {
                { std::lock_guard lock(mtx_); returnHistory_.clear(); }
                const auto exitingStepThread=stepThreadIdentity(ev.dwThreadId);
                stepExecution.observedThreadExit(exitingStepThread);
                if (temporary && ((temporary.plan().thread && *temporary.plan().thread == exitingStepThread) ||
                    temporary.foreignMatches(exitingStepThread))) {
                    if (!clearTempBp()) breakpointTransitionFailed = true;
                }
                if(parkedBreakpoint.matches(exitingStepThread)) {
                    const auto parked=*parkedBreakpoint.snapshot();
                    const bool restored=rearmOwnedBreakpoint(parked.address,parked.owner);
                    if(!restored) {
                        breakpointTransitionFailed=true;
                        if(stepOff.begin({parked.thread,parked.address,parked.owner}))(void)stepOff.rearmAttempted(false);
                    }
                    parkedBreakpoint.release();
                    {std::lock_guard lock(mtx_);pausedUserBpAddr_.reset();}
                }
                const bool exclusiveOwnerExited=stepSuspensions.owns(exitingStepThread);
                stepSuspensions.observedThreadExit(exitingStepThread);
                if(exclusiveOwnerExited)endExclusiveStep();
                if (stepOff && stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId))) {
                    const bool rearmed = stepOff.owner() == ReArmOwner::NetworkProbe
                                       ? rearmNetworkProbe(stepOff.address())
                                       : stepOff.owner() == ReArmOwner::NetworkReturn
                                       ? rearmNetworkReturn(stepOff.address())
                                       : stepOff.owner() == ReArmOwner::Authorization
                                       ? rearmAuthorizationBreakpoint(stepOff.address())
                                       : stepOff.owner() == ReArmOwner::AuthorizationReturn
                                       ? rearmAuthorizationReturn(stepOff.address()) : rearmUserBreakpoint(stepOff.address());
                    if (!rearmed) breakpointTransitionFailed = true;
                    (void)stepOff.rearmAttempted(rearmed);

                }
                uint64_t retiredThreadPayload = 0;
                const std::vector<uint64_t> retiredThreadReturns =
                    networkPendingReturns_.eraseThread(ev.dwThreadId,
                        [&](const NetworkPendingFrame& frame) {
                            retiredThreadPayload += frame.payload.size();
                        });
                if (retiredThreadPayload) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    networkPendingPayloadBytes_ -= (std::min<uint64_t>)(
                        networkPendingPayloadBytes_, retiredThreadPayload);
                }
                for (uint64_t returnAddress : retiredThreadReturns) {
                    NetworkReturnBp site;
                    bool found = false;
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        if (auto it = networkReturnBps_.find(returnAddress);
                            it != networkReturnBps_.end()) {
                            site = it->second;
                            networkReturnBps_.erase(it);
                            found = true;
                        }
                        auto at = std::lower_bound(networkReturnBpAddrs_.begin(),
                                                   networkReturnBpAddrs_.end(), returnAddress);
                        if (at != networkReturnBpAddrs_.end() && *at == returnAddress)
                            networkReturnBpAddrs_.erase(at);
                    }
                    if (found && site.ownsByte && site.armed)
                        (void)replaceByteIfEqual((HANDLE)hProcess_, returnAddress, 0xCC, site.orig);
                }
                size_t retiredAuthorizationAttempts = 0;
                const std::vector<uint64_t> retiredAuthorizationReturns =
                    authorizationPendingReturns_.eraseThread(
                        ev.dwThreadId, &retiredAuthorizationAttempts);
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    authorizationPendingReturnCount_ =
                        authorizationPendingReturns_.total();
                    if (UINT64_MAX - authorizationPendingReturnsDropped_ <
                        retiredAuthorizationAttempts)
                        authorizationPendingReturnsDropped_ = UINT64_MAX;
                    else
                        authorizationPendingReturnsDropped_ +=
                            retiredAuthorizationAttempts;
                }
                for (uint64_t returnAddress : retiredAuthorizationReturns) {
                    AuthorizationReturnBp site;
                    bool found = false;
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        if (auto it = authorizationReturnBps_.find(returnAddress);
                            it != authorizationReturnBps_.end()) {
                            site = it->second;
                            authorizationReturnBps_.erase(it);
                            found = true;
                        }
                        auto at = std::lower_bound(
                            authorizationReturnBpAddrs_.begin(),
                            authorizationReturnBpAddrs_.end(), returnAddress);
                        if (at != authorizationReturnBpAddrs_.end() &&
                            *at == returnAddress)
                            authorizationReturnBpAddrs_.erase(at);
                    }
                    if (found && site.ownsByte && site.armed)
                        (void)replaceByteIfEqual(
                            (HANDLE)hProcess_, returnAddress, 0xCC, site.orig);
                }
                if (auto pending = antiRearms.take(ev.dwThreadId)) {
                    // A different thread can terminate a trap-stepping thread
                    // before its #DB. Re-arm its restored hook now or retire it
                    // explicitly; never leave a silently disarmed entry behind.
                    bool retiredForCet = false;
                    if (!antiRearms.hasAddress(pending->address) &&
                        !antiDebugCallHooksAllowed_) {
                        std::lock_guard<std::mutex> lk(mtx_);
                        if (auto trapIt = antiTraps_.find(pending->address);
                            trapIt != antiTraps_.end() &&
                            trapIt->second.kind != AntiTrapKind::Rdtsc &&
                            trapIt->second.kind != AntiTrapKind::Rdtscp) {
                            antiTraps_.erase(trapIt);
                            rebuildAntiTrapAddrs_();
                            retiredForCet = true;
                        }
                    }
                    if (!antiRearms.hasAddress(pending->address) && !retiredForCet &&
                        !writeByteRPM((HANDLE)hProcess_, pending->address, 0xCC)) {
                        {
                            std::lock_guard<std::mutex> lk(mtx_);
                            antiTraps_.erase(pending->address);
                            rebuildAntiTrapAddrs_();
                        }
                        addAntiDebugWarning(
                            "a thread exited before its Hide Debugger hook could be re-armed; hook retired");
                    }
                }
                releaseNxRearmForExitingThread(ev.dwThreadId);
                pendingNtQueryObjectFilters_.erase(ev.dwThreadId);
                injectedBreakinTids_.erase(ev.dwThreadId);
                if (auto it = threads_.find(ev.dwThreadId); it != threads_.end()) {
                    {   // Drop the UI-visible copy under mtx_ BEFORE closing the handle, so a
                        // concurrent native command admission can never resolve a
                        // now-closed (possibly recycled) handle.
                        std::lock_guard<std::mutex> lk(mtx_);
                        for (const auto& thread : threadHandles_) if (thread.first == ev.dwThreadId) {
                            if (retireInternalWakeThreadLocked({{pid_,sessionGeneration_},thread.first,thread.incarnation})) pause=true;
                            retireThreadIncarnationLocked({{pid_,sessionGeneration_},thread.first,thread.incarnation});
                            retireHardwareCausesLocked(DebugThreadIdentity{{pid_,sessionGeneration_},thread.first,thread.incarnation});
                        }
                        for (size_t i = 0; i < threadHandles_.size(); )
                            if (threadHandles_[i].first == ev.dwThreadId) threadHandles_.erase(threadHandles_.begin() + i);
                            else ++i;
                        for (size_t i = 0; i < threadList_.size(); )
                            if (threadList_[i].tid == ev.dwThreadId) threadList_.erase(threadList_.begin() + i);
                            else ++i;
                        if (activeTid_ == ev.dwThreadId) {
                            registersOwner_ = {};
                            if (state_ == DbgState::Paused) {
                                if (++stopGeneration_ == 0) ++stopGeneration_;
                            }
                            uint32_t nextTid = 0;
                            if (mainTid) {
                                for (const auto& t : threadHandles_)
                                    if (t.first == mainTid) { nextTid = mainTid; break; }
                            }
                            if (!nextTid && !threadHandles_.empty())
                                nextTid = threadHandles_.front().first;
                            activeTid_ = nextTid;
                            if (tid_ == ev.dwThreadId) tid_ = activeTid_;
                        }
                        suspended_.erase(ev.dwThreadId);   // a frozen thread that exits is no longer frozen
                    }
                    CloseHandle((HANDLE)it->second);   // we own thread handles from the debug API
                    threads_.erase(it);
                }
                break;
            }
            case LOAD_DLL_DEBUG_EVENT: {
                { std::lock_guard lock(mtx_); returnHistory_.clear(); }
                DbgModule m;
                bool modulePathTrusted = false;
                m.base = (uint64_t)(uintptr_t)ev.u.LoadDll.lpBaseOfDll;
                m.loadGeneration = ++moduleLoadGeneration;
                // Resolve the path from the file handle Windows hands us (most
                // reliable); fall back to the debuggee-side lpImageName pointer.
                if (ev.u.LoadDll.hFile) {
                    m.fileIdentity = attachedFileIdentity(ev.u.LoadDll.hFile);
                    wchar_t wpath[1024];
                    DWORD n = GetFinalPathNameByHandleW(ev.u.LoadDll.hFile, wpath,
                                                        (DWORD)(sizeof(wpath) / sizeof(wpath[0])), FILE_NAME_NORMALIZED);
                        if (n > 0 && n < sizeof(wpath) / sizeof(wpath[0])) {
                        const wchar_t* p = wpath;
                        if (wcsncmp(p, L"\\\\?\\", 4) == 0) p += 4;   // strip the NT prefix
                        char buf[2048] = {0};
                            if (WideCharToMultiByte(CP_UTF8, 0, p, -1, buf, sizeof(buf), nullptr, nullptr) > 0)
                                m.path = buf;
                            modulePathTrusted = !m.path.empty();
                        }
                    CloseHandle(ev.u.LoadDll.hFile);
                }
                if (m.path.empty() && ev.u.LoadDll.lpImageName) {
                    // lpImageName points (in DEBUGGEE memory) to a pointer to the name.
                    uint64_t namePtr = 0;
                    const size_t psz = isWow64_.load() ? 4 : 8;
                    if (readMemory((uint64_t)(uintptr_t)ev.u.LoadDll.lpImageName, &namePtr, psz) == psz && namePtr) {
                        if (ev.u.LoadDll.fUnicode) {
                            wchar_t wbuf[512] = {0};
                            readMemory(namePtr, wbuf, sizeof(wbuf) - sizeof(wchar_t));
                            char buf[2048] = {0};
                            if (wbuf[0] && WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, buf, sizeof(buf), nullptr, nullptr) > 0)
                                m.path = buf;
                        } else {
                            char abuf[1024] = {0};
                            readMemory(namePtr, abuf, sizeof(abuf) - 1);
                            m.path = abuf;
                        }
                    }
                }
                {   // File name from the path; a nameless module is labelled by base.
                    size_t s = m.path.find_last_of("/\\");
                    m.name = m.path.empty() ? std::string()
                           : (s == std::string::npos ? m.path : m.path.substr(s + 1));
                    if (m.name.empty()) {
                        char b[32]; std::snprintf(b, sizeof(b), "<0x%llX>", (unsigned long long)m.base);
                        m.name = b;
                    }
                }
                {   // SizeOfImage from the mapped PE header (same slot in PE32/PE32+).
                    IMAGE_DOS_HEADER dos{}; DWORD soi = 0;
                    if (m.base && readMemory(m.base, &dos, sizeof(dos)) == sizeof(dos) &&
                        dos.e_magic == IMAGE_DOS_SIGNATURE &&
                        readMemory(m.base + dos.e_lfanew + 24 + 56, &soi, 4) == 4)
                        m.size = soi;
                }
                // A hosted-DLL launch starts in rundll32/custom-host code. Match the
                // exact requested DLL only when its LOAD_DLL event arrives, then add
                // the ASLR base to every validated target RVA and plant all one-shots
                // before this event is continued.
                if (dllPlan && !dllPlan->retarget.matched) {
                    DllDebugLaunchPlan candidate = *dllPlan;
                    const std::string reportedPath = m.path.empty() ? m.name : m.path;
                    if (modulePathTrusted && m.fileIdentity.valid &&
                        RetargetDllDebugLaunchPlan(candidate, reportedPath, m.base)) {
                        *dllPlan = std::move(candidate);
                        { std::lock_guard<std::mutex> lk(mtx_);
                          dllTargetMatched_ = true;
                          dllTargetPath_ = reportedPath;
                          dllTargetBase_ = m.base;
                          dllTargetSize_ = m.size;
                          dllTargetLoadGeneration_ = m.loadGeneration;
                          dllTargetError_.clear(); }

                        size_t armed = 0;
                        for (const auto& target : dllPlan->breakpoints) {
                            if (m.size && target.rva >= m.size) {
                                appendDllTargetError("target RVA is outside the loaded image: " + target.label);
                                continue;
                            }
                            if (armDllTarget(target, {{pid, activeSessionGeneration},
                                {RuntimeVA{m.base}, m.size, m.loadGeneration}})) ++armed;
                        }
                        std::string status = "loaded; armed " + std::to_string(armed) +
                                             "/" + std::to_string(dllPlan->breakpoints.size()) +
                                             " target(s)";
                        { std::lock_guard<std::mutex> lk(mtx_); dllTargetLabel_ = std::move(status); }
                    } else if (jvmdetail::baseNameLower(reportedPath) ==
                               jvmdetail::baseNameLower(dllPlan->retarget.requestedDllPath)) {
                        appendDllTargetError(!modulePathTrusted || !m.fileIdentity.valid
                            ? "same-named DLL has no authoritative backing-file path; target remains unresolved"
                            : "same-named DLL full path does not match the launch target; target remains unresolved");
                    }
                }
                // JVM awareness: capture the VM module's range and (when armed) plant
                // the one-shot JNI_CreateJavaVM breakpoint. jli.dll lights the badge
                // but doesn't bound exceptions (IsJvmVmModuleName excludes it).
                if (IsJvmVmModuleName(m.name)) {
                    jvmBase = m.base;
                    jvmSize = m.size ? m.size : (32ull << 20);   // header unreadable: generous bound
                    { std::lock_guard<std::mutex> lk(mtx_);
                      jvmLoaded_ = true; jvmPath_ = m.path.empty() ? m.name : m.path; }
                    if (breakOnJvmInit_.load()) {
                        RemoteReader rr = [this](uint64_t va, void* out, size_t n) {
                            return readMemory(va, out, n) == n;
                        };
                        if (uint32_t rva = FindExportRVA(rr, m.base, "JNI_CreateJavaVM")) {
                            // Only one temp-bp slot exists; if a step's temp bp is in
                            // flight, defer arming until the slot frees (see the
                            // armDeferredJvmInit ticks after applyPendingBps below).
                            if (!temporary) setTempBp(m.base + rva, TempKind::JvmInit, 0);
                            else            pendingJvmInitVA = m.base + rva;
                        }
                    }
                } else if (IsJvmModuleName(m.name)) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    jvmLoaded_ = true;
                    if (jvmPath_.empty()) jvmPath_ = m.path.empty() ? m.name : m.path;
                }
                if (launch && loaderPhase && antiDebugHeapRetryPending &&
                    activeAntiDebugPolicy_.hideBeingDebugged) {
                    if (normalizeAntiDebugEnvironment(/*deferHeapUnavailableWarning=*/true,
                                                      heapInventory.get(),
                                                      /*allowHideBeingDebugged=*/true,
                                                      /*allowLaunchPebHeapFallback=*/true)) {
                        antiDebugHeapRetryPending = false;
                    }
                }
                armAntiDebugForImage(m.base, m.size, false, m.name, m.path,
                                     modulePathTrusted, m.loadGeneration);
                rememberInternalWakeModule(m,modulePathTrusted);
                {   // Publish to the UI-visible list (bounded against load/unload churn).
                    std::lock_guard<std::mutex> lk(mtx_);
                    retireCallStackLocked();
                    if (dbgModules_.size() < kMaxDbgModules) dbgModules_.push_back(std::move(m));
                }
                break;
            }
            case UNLOAD_DLL_DEBUG_EVENT: {
                DebugCommandId unloadedRunTo = 0;
                const uint64_t b = (uint64_t)(uintptr_t)ev.u.UnloadDll.lpBaseOfDll;
                uint64_t unloadedSize = 0;
                DllTargetRetirement dllRetirement;
                std::optional<DllTargetOwner> unloadedDllOwner;
                auto borrowedTemporary = temporary ? temporary.plan().dllOwner : std::nullopt;
                { std::lock_guard<std::mutex> lk(mtx_);
                  if (retireInternalWakeModuleLocked(b)) pause=true;
                  SoftwareBreakpointEventState breakpointEvent{parkedBreakpoint,
                      stepOff,deferredRearm,temporary,breakpointTransitionFailed,queuedDisabledBreakpointHits};
                  for (const auto& module:dbgModules_) if (module.base==b) {
                      retireHardwareModuleLocked({RuntimeVA{module.base},module.size,module.loadGeneration});
                      retireSoftwareBreakpointModuleLocked({RuntimeVA{module.base},module.size,module.loadGeneration},breakpointEvent);
                  }
                  if (auto module = std::find_if(dbgModules_.begin(), dbgModules_.end(),
                          [b](const DbgModule& value) { return value.base == b; });
                      module != dbgModules_.end()) {
                      unloadedSize = module->size;
                      unloadedDllOwner = DllTargetOwner{{pid, activeSessionGeneration},
                          {RuntimeVA{module->base}, module->size, module->loadGeneration}};
                      dllRetirement = retireDllTargetModuleLocked(*unloadedDllOwner, borrowedTemporary);
                  } else if (dllTargetMatched_ && dllTargetBase_ == b) {
                      // The module inventory is capped; the dedicated actual
                      // LOAD witness still identifies this one-shot target.
                      unloadedSize = dllTargetSize_;
                      unloadedDllOwner = DllTargetOwner{{pid, activeSessionGeneration},
                          {RuntimeVA{b}, dllTargetSize_, dllTargetLoadGeneration_}};
                      dllRetirement = retireDllTargetModuleLocked(*unloadedDllOwner, borrowedTemporary);
                  } }
                if (hardwareReconciliationRequired_ && !applyHwAllThreads()) {
                    pause = true;
                    recordExecutionFailure("unloaded hardware breakpoint slots could not be cleared; required removal retained");
                }
                if (dllRetirement.temporary) {
                    unloadedRunTo = retireDllTemporary(*unloadedDllOwner);
                    pause = true;
                    setEvent("temporary DLL target unloaded; execution interrupted");
                }
                if (b && traceImageBases.count(b)) {
                    // The unload event has already retired these physical bytes.
                    // Never restore them into a disappearing or reused mapping.
                    // Retire the full report because address-only historical hits
                    // cannot distinguish this image from its next incarnation.
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        for (auto it = traceBps_.begin(); it != traceBps_.end(); ) {
                            if (it->second.imageBase == b) it = traceBps_.erase(it);
                            else ++it;
                        }
                        traceBpAddrs_.erase(std::remove_if(traceBpAddrs_.begin(),
                            traceBpAddrs_.end(), [&](uint64_t va) {
                                return !traceBps_.count(va);
                            }), traceBpAddrs_.end());
                        traceCoverage_.reset();
                        pendingTraceStart_ = false;
                        pendingTraceStop_ = true;
                    }
                    traceImageBases.erase(b);
                    setEvent("trace cleared: a traced module unloaded");
                }
                for (auto it = queuedTraceHits.begin(); it != queuedTraceHits.end(); ) {
                    if (it->second.site.imageBase == b) {
                        const uint32_t pendingTid = it->first;
                        ++it;
                        retireQueuedTraceHit(pendingTid);
                    } else ++it;
                }
                for (auto it = queuedDisabledBreakpointHits.begin(); it != queuedDisabledBreakpointHits.end();) {
                    if (b && unloadedSize && it->second.address.value() >= b && it->second.address.value() - b < unloadedSize)
                        it = queuedDisabledBreakpointHits.erase(it);
                    else ++it;
                }
                if (b && b == jvmBase) { jvmBase = 0; jvmSize = 0; }
                if (dllRetirement.targets)
                    appendDllTargetError("target DLL unloaded before all requested breakpoints fired");
                if (temporary && temporary.plan().antiImageBase && *temporary.plan().antiImageBase == b) {
                    // The physical int3 belonged to the unloading image. Drop only
                    // our temporary metadata; never touch the disappearing/reusable VA.
                    const uint64_t unloadedCheckedRunToToken = temporary.plan().checkedRunToToken;
                    (void)clearForeignTrap();
                    temporary.release();
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        retireRuntimeTempBreakpointLocked();
                        if (unloadedCheckedRunToToken &&
                            checkedRunTo_.requestToken ==
                                unloadedCheckedRunToToken &&
                            checkedRunTo_.state == CheckedRunToState::Armed)
                            unloadedRunTo = unloadedCheckedRunToToken;
                    }
                    (void)repairDeferredRearm();
                    endExclusiveStep();
                } else if (temporary && temporary.plan().checkedRunToToken && b &&
                           unloadedSize && temporary.plan().address.value() >= b &&
                           temporary.plan().address.value() - b < unloadedSize) {
                    // UNLOAD_DLL has already retired this mapping. Drop the
                    // checked one-shot metadata without writing to a VA that
                    // can now be free or reused, and publish the abandonment.
                    const uint64_t unloadedCheckedRunToToken =
                        temporary.plan().checkedRunToToken;
                    (void)clearForeignTrap();
                    temporary.release();
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        retireRuntimeTempBreakpointLocked();
                        if (checkedRunTo_.requestToken ==
                                unloadedCheckedRunToToken &&
                            checkedRunTo_.state ==
                                CheckedRunToState::Armed)
                            unloadedRunTo = unloadedCheckedRunToToken;
                    }
                    (void)repairDeferredRearm();
                    endExclusiveStep();
                }
                while (auto pending = antiRearms.takeOwner(b)) {
                    // The mapping is disappearing, so there is nothing to re-arm.
                    // Clear this thread's internal TF to prevent a later stray #DB.
                    if (!setTrapFlag(pending->tid, false))
                        addAntiDebugWarning(
                            "could not clear TF for a pending hook in an unloading image");
                }
                retireAntiDebugImage(b);
                retireNetworkModule(b, unloadedSize);
                std::lock_guard<std::mutex> lk(mtx_);
                if (unloadedRunTo && checkedRunTo_.requestToken == unloadedRunTo) {
                    if (breakpointTransitionFailed || !executionFailure_.empty())
                        failCheckedRunToLocked(executionFailure_.empty()
                            ? "checked RunTo module unload cleanup failed" : executionFailure_);
                    else {
                        commandJournal_.complete(unloadedRunTo, DebugCommandOutcome::Retired,
                            DebugCommandError::DestinationUnavailable, {}, "checked RunTo continuation mapping unloaded");
                        cancelCheckedRunToLocked("checked RunTo continuation mapping unloaded");
                    }
                }
                retireCallStackLocked();
                for (size_t i = 0; i < dbgModules_.size(); )
                    if (dbgModules_[i].base == b) dbgModules_.erase(dbgModules_.begin() + i);
                    else ++i;
                break;
            }
            case OUTPUT_DEBUG_STRING_EVENT: {
                const OUTPUT_DEBUG_STRING_INFO& od = ev.u.DebugString;
                if (od.lpDebugStringData && od.nDebugStringLength) {
                    std::string text;
                    if (od.fUnicode) {
                        size_t chars = od.nDebugStringLength;        // length in WCHARs
                        if (chars * 2 > kDbgOutputLine) chars = kDbgOutputLine / 2;
                        std::vector<wchar_t> wb(chars + 1, 0);
                        size_t got = readMemory((uint64_t)(uintptr_t)od.lpDebugStringData, wb.data(), chars * 2);
                        int wn = (int)(got / 2);
                        while (wn > 0 && wb[wn - 1] == 0) --wn;
                        if (wn > 0) {
                            int k = WideCharToMultiByte(CP_UTF8, 0, wb.data(), wn, nullptr, 0, nullptr, nullptr);
                            if (k > 0) {
                                text.resize(k);
                                WideCharToMultiByte(CP_UTF8, 0, wb.data(), wn, text.data(), k, nullptr, nullptr);
                            }
                        }
                    } else {
                        size_t len = od.nDebugStringLength;          // length in bytes
                        if (len > kDbgOutputLine) len = kDbgOutputLine;
                        text.resize(len);
                        text.resize(readMemory((uint64_t)(uintptr_t)od.lpDebugStringData, text.data(), len));
                        while (!text.empty() && text.back() == '\0') text.pop_back();
                    }
                    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) text.pop_back();
                    if (!text.empty()) {
                        std::lock_guard<std::mutex> lk(mtx_);
                        dbgOutput_.push_back(std::move(text));
                        while (dbgOutput_.size() > kDbgOutputCap) dbgOutput_.pop_front();
                    }
                }
                break;
            }
            case EXIT_PROCESS_DEBUG_EVENT:
                if (dllPlan && !dllPlan->retarget.matched)
                    appendDllTargetError("host process exited before the target DLL was loaded");
                else if (dllPlan) {
                    bool pendingTargets = false;
                    { std::lock_guard<std::mutex> lk(mtx_); pendingTargets = !dllTargetBps_.empty(); }
                    if (pendingTargets)
                        appendDllTargetError("host process exited before all requested DLL targets fired");
                }
                {
                    std::lock_guard<std::mutex> lk(mtx_);
                    commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, "target exited");
                    cancelCheckedRunToLocked(
                        "the process exited before the checked RunTo request fired");
                    networkObservationWant_.store(false);
                    networkCoverage_.requested = false;
                    state_ = DbgState::Terminated;
                    processExit_ = {true,{ev.dwProcessId,activeSessionGeneration},ev.dwThreadId,
                        ev.u.ExitProcess.dwExitCode,DebugProcessExitSource::DebugEvent,true};
                    lastEvent_ = processExitMessage(processExit_);
                }
                alive = false;
                break;

            case EXCEPTION_DEBUG_EVENT: {
                const EXCEPTION_RECORD& er = ev.u.Exception.ExceptionRecord;
                const uint64_t addr = (uint64_t)er.ExceptionAddress;
                if (acceptGameMakerException(er.ExceptionCode,
                        ev.u.Exception.dwFirstChance != 0,ev.dwThreadId,
                        er.NumberParameters,er.ExceptionInformation)) {
                    pause = true; gmlEvent = true; contStatus = rememberDisposition(DBG_CONTINUE);
                    setEvent("GML instruction breakpoint / step");
                    break;
                }
                if (er.ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
                    ev.u.Exception.dwFirstChance != 0 &&
                    er.NumberParameters >= 2 &&
                    er.ExceptionInformation[0] == 8u) {
                    bool nxNeedPause = false;
                    if (tryHandleNxDirectSyscallFault(
                            ev.dwThreadId,
                            static_cast<uint64_t>(er.ExceptionInformation[1]),
                            addr, nxNeedPause)) {
                        contStatus = rememberDisposition(DBG_CONTINUE);
                        if (nxNeedPause) {
                            pause = true;
                            setEvent("Hide Debugger NX direct-syscall guard fault");
                        }
                        break;
                    }
                }
                // WOW64 reports 32-bit int3/single-step under WX86 status codes.
                const bool isBpExc = er.ExceptionCode == EXCEPTION_BREAKPOINT ||
                                     er.ExceptionCode == kStatusWx86Breakpoint;
                const bool isSsExc = er.ExceptionCode == EXCEPTION_SINGLE_STEP ||
                                     er.ExceptionCode == kStatusWx86SingleStep;

                if (!isBpExc && !isSsExc) {
                    std::lock_guard<std::mutex> lk(mtx_);
                    ++exceptionSequence_;
                    exceptionCode_ = er.ExceptionCode;
                    exceptionAddress_ = addr;
                    exceptionFirstChance_ = ev.u.Exception.dwFirstChance != 0;
                }

                if (isBpExc) {
                    if(const auto replay=deferSuspendedBreakpointPeer(ev.dwThreadId,addr,
                            ev.u.Exception.dwFirstChance!=0,stepOff,stepSuspensions)) {
                        if(!*replay)pause=true;
                        break;
                    }
                    if (delayedDisabledBreakpoint) {
                        const auto thread = threads_.find(ev.dwThreadId);
                        if (thread == threads_.end() || !ctxSetRip(thread->second, *delayedDisabledBreakpoint)) {
                            pause = true;
                            recordExecutionFailure("paused breakpoint peer could not be rewound; target remains paused");
                        }
                        break; // no hit/stop count and no resurrection of the paused breakpoint
                    }
                    const bool knownAntiTrap = [&]() {
                        std::lock_guard<std::mutex> lk(mtx_);
                        return antiTraps_.count(addr) != 0;
                    }();
                    initialBreakpointForTest = firstBreakpoint && !knownAntiTrap &&
                        static_cast<bool>(initialBreakpointContinueTestBarrier_);
                    if (firstBreakpoint && !knownAntiTrap && initialBreakpointTestBarrier_) {
                        auto barrier = std::exchange(initialBreakpointTestBarrier_, {});
                        barrier();
                    }
                    // Once CREATE_PROCESS supplied the initial stop, a later
                    // loader breakpoint is redundant. Only a trusted ntdll's
                    // exact exported break site qualifies; an application INT3
                    // must not be swallowed because the optional loader stop
                    // never happened. Explicit/internal requested breaks retain
                    // their own meaning and clear their request flags first.
                    bool redundantLoaderBreak = false;
                    bool knownInitialMainLoaderBreak = false;
                    const bool entryHwPending = [&]() {
                        std::lock_guard<std::mutex> lk(mtx_);
                        return std::any_of(hwSlots_.begin(), hwSlots_.end(),
                            [](const auto& slot) { return slot.used && slot.internalEntryOwner; });
                    }();
                    if ((heldPreTlsInitialStop || entryHwPending) && firstBreakpoint && !knownAntiTrap &&
                        !breakRequested_.load() && !traceSyncBreakRequested_.load() ||
                        firstBreakpoint && !knownAntiTrap && (wantEntryBreak || breakRequested_.load())) {
                        const auto modules = snapshot().modules;
                        for (const auto& module : modules) {
                            if (!module.fileIdentity.valid ||
                                !isTrustedSystemNtdllPath(module.path, isWow64_.load())) continue;
                            if (ev.dwThreadId == mainTid && addr >= module.base &&
                                addr - module.base < module.size)
                                knownInitialMainLoaderBreak = true;
                            const auto breakpoint = resolveMappedExport(module.base, module.size, "DbgBreakPoint");
                            const auto userBreakpoint = resolveMappedExport(module.base, module.size, "DbgUserBreakPoint");
                            if ((breakpoint && breakpoint == addr) || (userBreakpoint && userBreakpoint == addr)) {
                                redundantLoaderBreak = true;
                                break;
                            }
                        }
                    }
                    // LOAD_DLL can arm ntdll hooks before the loader's canonical
                    // DbgBreakPoint. A hooked startup call must be mediated first,
                    // never consumed as the positional initial breakpoint.
                    if (knownInitialMainLoaderBreak && breakRequested_.exchange(false)) {
                        // A real primary loader event can satisfy an early Pause.
                        // Keep the independently verified helper request pending.
                        firstBreakpoint = false;
                        if (wantEntryBreak && entryAddr && !temporary) {
                            wantEntryBreak = false;
                            const bool armed = (activeAntiDebugPolicy_.hardwareEntryBreakpoint &&
                                armInternalEntryHardwareBp(entryAddr, mainImageBase, mainImageSize, mainImageLoadGeneration)) ||
                                setTempBp(entryAddr,TempKind::EntryPoint,mainTid);
                            if (!armed)
                                recordExecutionFailure("entry breakpoint could not be armed during early Pause");
                        }
                        pause = true; breakDisplayTid = mainTid;
                        preserveLoaderPhaseOnPause = true;
                        setEvent("paused");
                    } else if (!knownAntiTrap && wantEntryBreak && entryAddr && !temporary &&
                               !breakRequested_.load() &&
                               (!traceSyncBreakRequested_.load() || knownInitialMainLoaderBreak)) {
                        // Arm a one-shot bp at the program entry and continue, landing the
                        // user on their first instruction. Done independently of the
                        // positional `firstBreakpoint` so a stray early int3 (TLS callback /
                        // static initializer) can't consume the chance to arm it.
                        if (antiDebugHeapRetryPending) {
                            (void)normalizeAntiDebugEnvironment(
                                false, heapInventory.get(), true,
                                launch && activeAntiDebugPolicy_.hideBeingDebugged);
                            antiDebugHeapRetryPending = false;
                        }
                        firstBreakpoint = false;
                        wantEntryBreak = false;
                        const bool entryArmed = (activeAntiDebugPolicy_.hardwareEntryBreakpoint &&
                            armInternalEntryHardwareBp(entryAddr, mainImageBase, mainImageSize, mainImageLoadGeneration)) ||
                            setTempBp(entryAddr, TempKind::EntryPoint, mainTid);
                        if (!entryArmed) {
                            char message[192]{};
                            std::snprintf(message, sizeof(message),
                                "entry breakpoint could not be armed at 0x%llX; "
                                "target remains paused at the current debug event",
                                static_cast<unsigned long long>(entryAddr));
                            recordExecutionFailure(message);
                            pause = true;
                            // Retain the actual event/context rather than
                            // silently running past a requested stop. WOW64 may
                            // still deliver another loader breakpoint after an
                            // explicit Continue, so preserve startup handling.
                            preserveLoaderPhaseOnPause = true;
                            break;
                        }
                        if (!mainAntiDebugArmed && mainImageBase) {
                            // Plant the requested entry one-shot first.  The RDTSC
                            // scanner then sees that byte as owned and skips it,
                            // preserving break-at-entry semantics.
                            armAntiDebugForImage(mainImageBase, mainImageSize, true,
                                                 mainImageName, mainImagePath, false,
                                                 mainImageLoadGeneration);
                            mainAntiDebugArmed = true;
                        }
                        setEvent("launching");
                    } else if (!knownAntiTrap && firstBreakpoint &&
                               !breakRequested_.load() && !traceSyncBreakRequested_.load() &&
                               !(temporary && temporary.plan().address.value() == addr) &&
                               (!heldPreTlsInitialStop || redundantLoaderBreak)) {
                        firstBreakpoint = false; // initial system breakpoint (loader)
                        initialBreakpointForTest = true;
                        if (antiDebugHeapRetryPending || (!launch && activeAntiDebugPolicy_.hideBeingDebugged)) {
                            (void)normalizeAntiDebugEnvironment(
                                false, heapInventory.get(), true,
                                launch && activeAntiDebugPolicy_.hideBeingDebugged);
                            antiDebugHeapRetryPending = false;
                        }
                        if (!mainAntiDebugArmed && mainImageBase) {
                            armAntiDebugForImage(mainImageBase, mainImageSize, true,
                                                 mainImageName, mainImagePath, false,
                                                 mainImageLoadGeneration);
                            mainAntiDebugArmed = true;
                        }
                        resumeAttachFrozenThreads();
                        if (heldPreTlsInitialStop || (entryHwPending && redundantLoaderBreak)) {
                            setEvent(entryHwPending ? "launching" : "loader breakpoint after pre-TLS initial stop");
                        } else if (dllPlan) {
                            // Hosted-DLL launches are goal-directed: run through
                            // the host's loader break and stop at DllMain/export.
                            setEvent("waiting for target DLL");
                        } else {
                            const AuthorizationWatchSnapshot authorizationState =
                                authorizationWatch_.snapshot();
                            if (authorizationState.sourceValidationFailed) {
                                // Preserve the asynchronous CREATE_PROCESS
                                // rejection as the user-visible stop reason;
                                // launchAndAttach may already have returned true.
                                pause = true;
                                // This is still a startup loader breakpoint.
                                // A WOW64 target can raise another loader INT3
                                // after the user continues this stop, so keep
                                // the loader swallowing phase intact here too.
                                preserveLoaderPhaseOnPause = true;
                                setEvent(kAuthorizationWatchSourceRejectionMessage);
                            } else if (authorizationState.active) {
                                // Launch & Watch is goal-directed. Its main-image
                                // probes were planted on CREATE_PROCESS, so continue
                                // through the loader break without requiring a manual
                                // Continue before startup/TLS authorization code runs.
                                setEvent("authorization watch running");
                            } else if (runFreely) {
                                loaderPhase = false;
                                setEvent("running");
                            } else {
                                pause = true;
                                setEvent("initial break");
                            }
                        }
                        if (!launch && !pause) {
                            redirectInjectedBreakinThreadToKernelExit(ev.dwThreadId);
                        }
                    } else if (knownAntiTrap) {
                        bool userStop = false;
                        const bool sharedTemp = temporary && temporary.plan().address.value() == addr &&
                            temporary.matches(stepThreadIdentity(ev.dwThreadId));
                        const TempKind sharedTempKind = sharedTemp ? temporary.plan().kind : TempKind::None;
                        const uint64_t sharedCheckedRunToToken =
                            sharedTemp ? temporary.plan().checkedRunToToken : 0;
                        if (hasArmedUserBreakpoint(addr)) {
                            userStop = evalConditionFor(addr, ev.dwThreadId);
                            std::lock_guard<std::mutex> lk(mtx_);
                            if (auto user = bps_.find(addr); user != bps_.end()) {
                                ++user->second.hits;
                                if (userStop && user->second.everyN > 1 &&
                                    (user->second.hits % user->second.everyN) != 0)
                                    userStop = false;
                                if (userStop) ++user->second.stops;
                            }
                        }
                        traceCoverage_.recordBlockHit(traceCoverage_.generation(), addr);
                        if (!handleAntiTrap(addr, ev.dwThreadId)) {
                            AntiTrap trap;
                            { std::lock_guard<std::mutex> lk(mtx_); trap = antiTraps_.at(addr); }
                            // The policy intentionally passes this class/call through.
                            // Prepare RIP+TF as one checked context update, then expose
                            // the original byte. If the byte write fails, roll the
                            // context back so the real breakpoint exception can be
                            // delivered without skipping or entering mid-instruction.
                            bool prepared = false;
                            bool rollbackFailed = false;
                            auto th = threads_.find(ev.dwThreadId);
                            Registers originalContext;
                            if (th != threads_.end() &&
                                ctxReadFull(th->second, originalContext)) {
                                Registers passContext = originalContext;
                                passContext.rip = addr;
                                passContext.rflags |= TRAP_FLAG;
                                if (ctxWriteFull(th->second, passContext)) {
                                    if (writeByteRPM((HANDLE)hProcess_, addr, trap.orig)) {
                                        prepared = true;
                                    } else {
                                        rollbackFailed = !ctxWriteFull(th->second, originalContext);
                                    }
                                }
                            }
                            if (prepared) {
                                if (!antiRearms.begin(ev.dwThreadId, addr,
                                                      trap.ownerImageBase)) {
                                    // A thread cannot execute a second instruction
                                    // before its TF #DB. Refuse to overwrite state if
                                    // hostile/corrupt event ordering violates that.
                                    addAntiDebugWarning(
                                        "could not record pending Hide Debugger re-arm (duplicate/capacity failure)");
                                    setEvent("Hide Debugger re-arm state conflict");
                                    if (TerminateProcess((HANDLE)hProcess_,
                                                         ERROR_DEBUGGER_INACTIVE)) {
                                        antiTrapFatalFailure = true;
                                    } else {
                                        antiTrapTransitionFailed = true;
                                        pause = true;
                                        contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                                    }
                                }
                            } else if (rollbackFailed) {
                                // Continuing with RIP backed up onto an int3 would
                                // loop forever. This requires two independent context/
                                // memory failures; terminate instead of corrupting flow.
                                addAntiDebugWarning(
                                    "Hide Debugger pass-through rollback failed; target was terminated safely");
                                setEvent("Hide Debugger pass-through rollback failed");
                                if (TerminateProcess((HANDLE)hProcess_, ERROR_DEBUGGER_INACTIVE)) {
                                    antiTrapFatalFailure = true;
                                } else {
                                    addAntiDebugWarning(
                                        "Hide Debugger could not terminate after an unrecoverable rollback failure");
                                    antiTrapTransitionFailed = true;
                                    pause = true;
                                    contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                                }
                            } else {
                                addAntiDebugWarning(
                                    "Hide Debugger could not prepare a pass-through call; hook exception was exposed");
                                setEvent("Hide Debugger pass-through failed");
                                antiTrapTransitionFailed = true;
                                pause = true;
                                contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                            }
                        } else if (stepExecution.single() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                            userStop = true;
                        }
                        if (sharedTemp) {
                            temporary.release();
                            { std::lock_guard<std::mutex> lk(mtx_); retireRuntimeTempBreakpointLocked(); }
                            (void)repairDeferredRearm();
                            if (sharedTempKind == TempKind::StepOutSkip) {
                                userStop = false;
                                if (!antiRearms.find(ev.dwThreadId) &&
                                    stepOutStep(ev.dwThreadId))
                                    userStop = true;
                            } else {
                                userStop = true;
                            }
                        }
                        if (antiTrapFatalFailure || antiTrapTransitionFailed) userStop = false;
                        if (sharedCheckedRunToToken &&
                            sharedTempKind == TempKind::RunTo) {
                            std::lock_guard<std::mutex> lk(mtx_);
                            if (checkedRunTo_.requestToken ==
                                    sharedCheckedRunToToken &&
                                checkedRunTo_.target.pid == pid_ &&
                                checkedRunTo_.target.sessionGeneration ==
                                    sessionGeneration_ &&
                                checkedRunTo_.tid == ev.dwThreadId &&
                                checkedRunTo_.address == addr &&
                                checkedRunTo_.state ==
                                    CheckedRunToState::Armed) {
                                if (antiTrapFatalFailure ||
                                    antiTrapTransitionFailed) {
                                    failCheckedRunToLocked(
                                        "Hide Debugger could not complete the shared checked RunTo stop");
                                } else {
                                    checkedRunToHitPending_ = sharedCheckedRunToToken;
                                }
                            }
                        }
                        if (userStop) {
                            pause = true;
                            commandStepCompleted = sharedTempKind == TempKind::StepOver;
                            setEvent(sharedTempKind == TempKind::RunTo ? "run to cursor (Hide Debugger mediated)"
                                   : sharedTempKind == TempKind::StepOver ? "step over (Hide Debugger mediated)"
                                   : sharedTempKind == TempKind::EntryPoint ? "entry point (Hide Debugger mediated)"
                                   : "breakpoint (Hide Debugger mediated)");
                        }
                        if (!antiTrapTransitionFailed) contStatus = rememberDisposition(DBG_CONTINUE);
                    } else if (temporary && addr == temporary.plan().address.value() &&
                               !temporary.matches(stepThreadIdentity(ev.dwThreadId))) {
                        if (retireStaleDllTemporary()) { pause = true; contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED); break; }
                        // A process-wide int3 can be reached by a non-owner thread.
                        // Step that thread across the pristine instruction without
                        // consuming the selected thread's run-to/step operation.
                        if (temporary.phase() != debugger_detail::TemporaryBreakpointPhase::Installed) {
                            temporary.requireRecovery(); pause = true; break;
                        }
                        const auto foreignThread = threads_.find(ev.dwThreadId);
                        if (foreignThread == threads_.end() || !ctxSetRip(foreignThread->second, temporary.plan().address.value())) {
                            if (foreignThread == threads_.end()) recordExecutionFailure("temporary breakpoint thread disappeared; target remains paused");
                            pause = true;
                            break;
                        }
                        if (replaceByteIfEqual((HANDLE)hProcess_, temporary.plan().address.value(), 0xCC,
                                               temporary.plan().original)) {
                            const bool recorded = temporary.beginForeign(stepThreadIdentity(ev.dwThreadId));
                            assert(recorded);
                            beginExclusiveStep(ev.dwThreadId);
                            setTrapFlag(ev.dwThreadId, true);
                        } else {
                            if (temporary.plan().checkedRunToToken) {
                                std::lock_guard<std::mutex> lk(mtx_);
                                if (checkedRunTo_.requestToken ==
                                        temporary.plan().checkedRunToToken &&
                                    checkedRunTo_.state ==
                                        CheckedRunToState::Armed)
                                    failCheckedRunToLocked(
                                        "a foreign-thread checked RunTo breakpoint transition failed");
                            }
                            breakpointTransitionFailed = true;
                            pause = true;
                            temporary.requireRecovery();
                            setEvent("temporary breakpoint ownership transition failed");
                        }
                    } else if (temporary && addr == temporary.plan().address.value()) {
                        if (retireStaleDllTemporary()) { pause = true; contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED); break; }
                        // A temp breakpoint fired (run-to-cursor, step-over return, or a
                        // call/rep skipped during step-out). Remove it and back RIP onto
                        // the target instruction.
                        const auto ownerThread = threads_.find(ev.dwThreadId);
                        if (ownerThread == threads_.end() || !ctxSetRip(ownerThread->second, temporary.plan().address.value())) {
                            if (ownerThread == threads_.end()) recordExecutionFailure("temporary breakpoint thread disappeared; target remains paused");
                            pause = true;
                            break;
                        }
                        if (!restoreDebuggerOwnedByte((HANDLE)hProcess_, temporary.plan().address.value(),
                                                      temporary.plan().original)) {
                            if (temporary.plan().checkedRunToToken) {
                                std::lock_guard<std::mutex> lk(mtx_);
                                if (checkedRunTo_.requestToken ==
                                        temporary.plan().checkedRunToToken &&
                                    checkedRunTo_.state ==
                                        CheckedRunToState::Armed)
                                    failCheckedRunToLocked(
                                        "the checked RunTo fired but its breakpoint byte could not be restored");
                            }
                            breakpointTransitionFailed = true;
                            pause = true;
                            temporary.requireRecovery();
                            setEvent("temporary breakpoint restore failed");
                            break;
                        }
                        const auto hitTemporary = temporary.plan();
                        const uint64_t hitCheckedRunToToken = hitTemporary.checkedRunToToken;
                        const TempKind tk = hitTemporary.kind;
                        temporary.release();
                        { std::lock_guard lock(mtx_); retireRuntimeTempBreakpointLocked(); }
                        DllTargetBp dllTarget;
                        const bool dllTargetHit = takeDllTarget(hitTemporary.address.value(), dllTarget);
                        // A temp operation may have taken ownership of a planned
                        // trace site (run-to/step-over wins). Reaching it still
                        // contributes coverage without altering temp semantics.
                        traceCoverage_.recordBlockHit(traceCoverage_.generation(), hitTemporary.address.value());
                        // If this temp bp also stood in for a user bp we stepped off of,
                        // re-arm that user bp now (its 0xCC was withheld during the run).
                        (void)repairDeferredRearm();
                        if (hasArmedUserBreakpoint(hitTemporary.address.value())) {
                            // A real user breakpoint also lives at this address: it takes
                            // priority over the step (don't silently skip past it).
                            if (handleUserBp(hitTemporary.address.value(), ev.dwThreadId)) pause = true;
                        } else if (tk == TempKind::StepOutSkip) {
                            if (stepOutStep(ev.dwThreadId)) pause = true; // keep stepping out
                        } else {
                            pause = true;
                            commandStepCompleted = tk == TempKind::StepOver;
                            setEvent(tk == TempKind::RunTo      ? "run to cursor"
                                   : tk == TempKind::EntryPoint ? "entry point"
                                   : tk == TempKind::JvmInit    ? "JVM init (JNI_CreateJavaVM)"
                                                                : "step over");
                        }
                        // A temp operation and a requested DLL target can share one
                        // physical int3. Preserve the temp/user bookkeeping above,
                        // but the explicit DllMain/export target determines the
                        // user-visible stop and consumes its one-shot metadata.
                        if (dllTargetHit) {
                            publishDllTargetHit(dllTarget);
                            pause = true;
                        }
                        if (hitCheckedRunToToken &&
                            tk == TempKind::RunTo) {
                            std::lock_guard<std::mutex> lk(mtx_);
                            if (checkedRunTo_.requestToken ==
                                    hitCheckedRunToToken &&
                                checkedRunTo_.target.pid == pid_ &&
                                checkedRunTo_.target.sessionGeneration ==
                                    sessionGeneration_ &&
                                checkedRunTo_.tid == ev.dwThreadId &&
                                checkedRunTo_.address == hitTemporary.address.value() &&
                                checkedRunTo_.state ==
                                    CheckedRunToState::Armed) {
                                if (pause && !breakpointTransitionFailed && executionFailure_.empty()) {
                                    checkedRunToHitPending_ = hitCheckedRunToToken;
                                } else {
                                    failCheckedRunToLocked(
                                        "the checked RunTo fired without retaining its exact pause");
                                }
                            }
                        }
                    } else if (isDllTarget(addr)) {
                        DllTargetBp target;
                        if (takeDllTarget(addr, target)) {
                            bool restored = false;
                            { std::lock_guard lock(mtx_); restored = restoreDllTargetByteLocked(addr, target); }
                            if (!restored) {
                                { std::lock_guard lock(mtx_);
                                  dllTargetBps_[addr] = target;
                                  auto at = std::lower_bound(dllTargetBpAddrs_.begin(), dllTargetBpAddrs_.end(), addr);
                                  if (at == dllTargetBpAddrs_.end() || *at != addr)
                                      dllTargetBpAddrs_.insert(at, addr); }
                                breakpointTransitionFailed = true;
                                pause = true;
                                setEvent("DLL target breakpoint restore failed; ownership retained");
                                break;
                            }
                            if (!clearTempBp()) {
                                pause = true;
                                break;
                            }
                            stepExecution.cancel();
                            const auto th = threads_.find(ev.dwThreadId);
                            if (th == threads_.end() || !ctxSetRip(th->second, addr) || ctxReadRip(th->second) != addr) {
                                breakpointTransitionFailed = true;
                                pause = true;
                                appendDllTargetError("DLL target instruction-pointer rewind failed");
                                setEvent("DLL target instruction-pointer rewind failed");
                                break;
                            }

                            // A user bp added after launch may share this exact byte.
                            // Treat the requested DLL target as an unconditional stop,
                            // while parking through the ordinary user-bp resume path so
                            // its original instruction is stepped and the bp is re-armed.
                            if (auto user = bps_.find(addr);
                                user != bps_.end() && user->second.armed) {
                                if (disarmBreakpoint(addr)) {
                                    (void)parkBreakpoint(addr,ReArmOwner::User,ev.dwThreadId);
                                    std::lock_guard<std::mutex> lk(mtx_);
                                    pausedUserBpAddr_ = addr;
                                    ++user->second.hits;
                                    ++user->second.stops;
                                } else {
                                    breakpointTransitionFailed = true;
                                }
                            }
                            traceCoverage_.recordBlockHit(traceCoverage_.generation(), addr);
                            publishDllTargetHit(target);
                            pause = true;
                        }
                    } else if (delayedTraceHit) {
                        // A peer had already executed our now-restored INT3.
                        // Rewind only the exact saved thread/address/byte tuple;
                        // stale generations may resume safely but never gain hits.
                        const auto th = threads_.find(ev.dwThreadId);
                        if (th == threads_.end() || !ctxSetRip(th->second, addr) ||
                            ctxReadRip(th->second) != addr) {
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("queued trace breakpoint instruction-pointer rewind failed");
                        } else {
                            traceCoverage_.recordBlockHit(delayedTraceHit->site.generation, addr);
                        }
                    } else if (traceBps_.count(addr)) {
                        // Invisible one-shot coverage bp: restore the pristine byte,
                        // back up RIP, and account the hit. There is no re-arm, so
                        // no extra TF step is needed. Preserve any pre-existing TF
                        // owned by a user step; creating a new process-global trace
                        // step here lets simultaneous hits overwrite its owner.
                        TraceBp trace;
                        captureQueuedTracePeers(ev.dwThreadId);
                        if (takeTraceSite(addr, trace)) {
                            if (!restoreDebuggerOwnedByte((HANDLE)hProcess_, addr, trace.orig)) {
                                {
                                    std::lock_guard<std::mutex> lk(mtx_);
                                    traceBps_[addr] = trace;
                                    auto at = std::lower_bound(traceBpAddrs_.begin(),
                                                               traceBpAddrs_.end(), addr);
                                    traceBpAddrs_.insert(at, addr);
                                }
                                breakpointTransitionFailed = true;
                                pause = true;
                                setEvent("trace breakpoint restore failed");
                                break;
                            }
                            const auto th = threads_.find(ev.dwThreadId);
                            if (th == threads_.end() || !ctxSetRip(th->second, addr) ||
                                ctxReadRip(th->second) != addr) {
                                traceCoverage_.markDisarmed(trace.generation, addr);
                                breakpointTransitionFailed = true;
                                pause = true;
                                setEvent("trace breakpoint instruction-pointer rewind failed");
                                break;
                            }
                            traceCoverage_.recordBlockHit(trace.generation, addr);
                        }
                    } else if (hasArmedUserBreakpoint(addr)) {
                        if (handleUserBp(addr, ev.dwThreadId)) pause = true;
                    } else if ([&] {
                        std::lock_guard<std::mutex> lk(mtx_);
                        auto it = authorizationBps_.find(addr);
                        return it != authorizationBps_.end() && it->second.armed;
                    }()) {
                        uint64_t generation = 0;
                        {
                            std::lock_guard<std::mutex> lk(mtx_);
                            generation = authorizationBps_.at(addr).generation;
                        }
                        const auto probeThread = threads_.find(ev.dwThreadId);
                        if (probeThread == threads_.end() || !ctxSetRip(probeThread->second, addr)) {
                            if (probeThread == threads_.end()) recordExecutionFailure("authorization probe thread disappeared; target remains paused");
                            pause = true;
                            break;
                        }
                        if (!disarmAuthorizationBreakpoint(addr)) {
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("authorization probe restore failed");
                        } else {
                            // A trace plan may have skipped this byte because the
                            // repeatable authorization probe already owned it. The
                            // actual execution still counts, without consuming or
                            // replacing any other trace site.
                            traceCoverage_.recordBlockHit(
                                traceCoverage_.generation(), addr);
                            const bool authorizationEntryCurrent =
                                authorizationEntrySignatureMatches(addr, generation);
                            if (!authorizationEntryCurrent)
                                retireAuthorizationEntryForSignatureMismatch(
                                    addr, generation);
                            bool returnTransitionFailed = false;
                            bool completionPause = false;
                            {
                                std::lock_guard<std::mutex> lk(mtx_);
                                if (authorizationReturnBps_.count(addr))
                                    authorizationReturnBps_[addr].armed = false;
                            }
                            const bool hasCompletion = [&] {
                                std::lock_guard<std::mutex> lk(mtx_);
                                return authorizationReturnBps_.count(addr) != 0;
                            }();
                            bool completionNeedsRearm = false;
                            if (hasCompletion)
                                completionNeedsRearm = authorizationReturnOnHit(
                                    addr, ev.dwThreadId, true,
                                    &returnTransitionFailed,
                                    &completionPause);
                            if (returnTransitionFailed) {
                                breakpointTransitionFailed = true;
                                pause = true;
                                setEvent("authorization return probe restore failed");
                                break;
                            }
                            AuthorizationWatchHitResult authorizationHit;
                            if (authorizationEntryCurrent) {
                                actionCaptureProbe(addr, ev.dwThreadId, true);
                                authorizationHit = authorizationWatch_.recordEntryHit(
                                    generation, addr, ev.dwThreadId,
                                    GetTickCount64());
                                (void)queueAuthorizationReturn(
                                    addr, ev.dwThreadId,
                                    std::move(authorizationHit.returnRequests));
                            }
                            const bool pauseOnHit = completionPause ||
                                authorizationHit.pauseRequested;
                            if (pauseOnHit) {
                                if (authorizationEntryCurrent ||
                                    completionNeedsRearm) {
                                    (void)parkBreakpoint(addr,authorizationEntryCurrent?ReArmOwner::Authorization:ReArmOwner::AuthorizationReturn,ev.dwThreadId);
                                }
                                pause = true;
                                setEvent(authorizationEntryCurrent
                                    ? "authorization watch"
                                    : "authorization watch completion");
                            } else if (authorizationEntryCurrent ||
                                       completionNeedsRearm) {
                                if(!beginStepOff(addr,authorizationEntryCurrent
                                    ? ReArmOwner::Authorization : ReArmOwner::AuthorizationReturn,ev.dwThreadId)) {pause=true;break;}
                                beginExclusiveStep(ev.dwThreadId);
                                setTrapFlag(ev.dwThreadId, true);
                            } else {
                                // The stale entry was retired and no completion
                                // probe remains. Execute the safely restored
                                // instruction once, with no breakpoint to re-arm.
                                traceStepTid = ev.dwThreadId;
                                traceStepFreeRun = !(stepOff || stepExecution.single() ||
                                    stepExecution.stepOut());
                                setTrapFlag(ev.dwThreadId, true);
                            }
                        }
                    } else if ([&] {
                        std::lock_guard<std::mutex> lk(mtx_);
                        auto it = authorizationReturnBps_.find(addr);
                        return it != authorizationReturnBps_.end() &&
                               it->second.armed;
                    }()) {
                        bool returnTransitionFailed = false;
                        bool completionPause = false;
                        const bool needsRearm = authorizationReturnOnHit(
                            addr, ev.dwThreadId, false,
                            &returnTransitionFailed, &completionPause);
                        if (returnTransitionFailed) {
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("authorization return probe restore failed");
                        } else if (completionPause) {
                            if (needsRearm) {
                                (void)parkBreakpoint(addr,ReArmOwner::AuthorizationReturn,ev.dwThreadId);
                            }
                            pause = true;
                            setEvent("authorization watch completion");
                        } else if (needsRearm) {
                            if(!beginStepOff(addr,ReArmOwner::AuthorizationReturn,ev.dwThreadId)) {pause=true;break;}
                            beginExclusiveStep(ev.dwThreadId);
                            setTrapFlag(ev.dwThreadId, true);
                        } else {
                            // The last pending call consumed this one-shot return
                            // site. Execute the restored caller instruction once;
                            // no breakpoint metadata remains to re-arm.
                            traceStepTid = ev.dwThreadId;
                            traceStepFreeRun =
                                !(stepOff || stepExecution.single() || stepExecution.stepOut());
                            beginExclusiveStep(ev.dwThreadId);
                            setTrapFlag(ev.dwThreadId, true);
                        }
                    } else if ([&] {
                        std::lock_guard<std::mutex> lk(mtx_);
                        auto it = networkProbeBps_.find(addr);
                        return it != networkProbeBps_.end() && it->second.armed;
                    }()) {
                        NetworkProbeApi api = NetworkProbeApi::Unknown;
                        { std::lock_guard<std::mutex> lk(mtx_); api = networkProbeBps_.at(addr).api; }
                        const auto probeThread = threads_.find(ev.dwThreadId);
                        if (probeThread == threads_.end() || !ctxSetRip(probeThread->second, addr)) {
                            if (probeThread == threads_.end()) recordExecutionFailure("network probe thread disappeared; target remains paused");
                            pause = true;
                            break;
                        }
                        if (!disarmNetworkProbe(addr)) {
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("network probe restore failed");
                        } else {
                            netTapCapture(addr, ev.dwThreadId, api);
                            if(!beginStepOff(addr,ReArmOwner::NetworkProbe,ev.dwThreadId)) {pause=true;break;}
                            beginExclusiveStep(ev.dwThreadId);
                            setTrapFlag(ev.dwThreadId, true);
                        }
                    } else if ([&] {
                        std::lock_guard<std::mutex> lk(mtx_);
                        auto it = networkReturnBps_.find(addr);
                        return it != networkReturnBps_.end() && it->second.armed;
                    }()) {
                        bool transitionFailed = false;
                        const bool rearm = netTapOnReturn(addr, ev.dwThreadId,
                                                          &transitionFailed);
                        if (transitionFailed) {
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("network return probe restore failed");
                        } else if (rearm) {
                            if(!beginStepOff(addr,ReArmOwner::NetworkReturn,ev.dwThreadId)) {pause=true;break;}
                            beginExclusiveStep(ev.dwThreadId);
                            setTrapFlag(ev.dwThreadId, true);
                        }
                    } else if (consumeInternalWake(ev.dwThreadId,RuntimeVA{addr},ev.u.Exception.dwFirstChance!=0)) {
                        // Only an event-minted helper incarnation at the exact
                        // verified system breakpoint can be consumed internally.
                        contStatus = rememberDisposition(DBG_CONTINUE);
                        if (breakRequested_.exchange(false)) {
                            pause=true;
                            const auto usable = [&](uint32_t candidate) {
                                if (!candidate || candidate == ev.dwThreadId) return false;
                                const auto thread = threads_.find(candidate);
                                if (thread == threads_.end() || exactThreadHasExited(thread->second,candidate)) return false;
                                Registers actual; return ctxReadFull(thread->second,actual);
                            };
                            uint32_t selected = 0;
                            { std::lock_guard lock(mtx_); selected = activeTid_; }
                            if (usable(selected)) breakDisplayTid = selected;
                            else if (usable(mainTid)) breakDisplayTid = mainTid;
                            else for (const auto& [candidate,handle] : threads_)
                                if ((!breakDisplayTid || candidate < breakDisplayTid) && usable(candidate)) breakDisplayTid = candidate;
                            if (!breakDisplayTid) breakDisplayTid = ev.dwThreadId;
                            preserveLoaderPhaseOnPause = heldPreTlsInitialStop && firstBreakpoint;
                            setEvent("paused");
                        }
                        if (!pause || breakDisplayTid != ev.dwThreadId) {
                            redirectInjectedBreakinThreadToKernelExit(ev.dwThreadId);
                        }
                    } else if (retiredWakeVisibility_.exchange(false) ||
                               traceSyncBreakRequested_.load() || breakRequested_.load()) {
                        // Pending intent is not evidence that this is our injected
                        // event. Keep the unrelated/unknown exception and stop.
                        pause = true;
                        contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                        setEvent("Unattributed breakpoint while debugger wake is pending; target remains paused");
                    } else if (isWow64_.load() && loaderPhase) {
                        // An extra WOW64 loader breakpoint (e.g. wow64 ntdll init) before
                        // the program is running: swallow it so the process isn't killed.
                        contStatus = rememberDisposition(DBG_CONTINUE);
                    } else {
                        // Preserve the established ordinary INT3 pass-through
                        // policy when no active or retired wake needs visibility.
                        contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                    }
                } else if (isSsExc) {
                    // A single-step exception is raised both by the trap flag (DR6.BS)
                    // and by a hardware breakpoint hit (DR6 bits 0-3). Read + clear DR6.
                    uint64_t dr6 = 0;
                    DebugHardwareEventEvidence hardwareCause;
                    const bool dr6ReadOk = readDr6Clear(ev.dwThreadId, dr6, hardwareCause);
                    if (!dr6ReadOk) {
                        pause = true;
                        setEvent("could not read/clear hardware-breakpoint state");
                    }
                    if(dr6ReadOk)(void)captureActionHardwareHits(hardwareCause.actionSlots,ev.dwThreadId);
                    const bool entryHwHit = dr6ReadOk && hardwareCause.entrySlots != 0;
                    const bool syscallHwHit = dr6ReadOk && hardwareCause.syscallSlots != 0;
                    const bool hwHit = entryHwHit || hardwareCause.userSlots || hardwareCause.unmatched() || hardwareCause.retained.has_value();
                    const bool completedObjFilter = completePendingNtQueryObjectFilter(ev.dwThreadId);
                    if (dr6ReadOk) captureMemoryAccessHit(ev.dwThreadId, hardwareCause.userSlots);
                    else memoryAccessStep_ = {};
                    bool pendingReturn = false;
                    { std::lock_guard lock(mtx_); pendingReturn = returnHistory_.hasPending(); }
                    if (pendingReturn) {
                        Registers returned;
                        const auto returnThread = threads_.find(ev.dwThreadId);
                        const bool observedReturn = dr6ReadOk && !hwHit && !syscallHwHit && returnThread != threads_.end() &&
                            ctxReadFull(returnThread->second,returned);
                        std::lock_guard lock(mtx_);
                        returnHistory_.complete(ev.dwThreadId,returned.rip,returned.rsp,observedReturn);
                    }

                    // Windows can omit DR6.BS from the exposed context. Use the
                    // exact thread-bound TF command/re-arm owner that this loop
                    // itself armed, while hardware hits always remain stops.
                    commandStepCompleted = dr6ReadOk && !hwHit && !hardwareCause.retained && ((stepExecution.single() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) || (stepOff && !stepOff.recoveryRequired() && stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId)) && stepOff.after() == AfterReArm::Pause));
                    recordingStepCompleted = recordingPath && commandStepCompleted && ev.dwThreadId == recordingTid;
                    const bool traceFreeStep = !hwHit && traceStepTid == ev.dwThreadId &&
                                               traceStepFreeRun;
                    if (traceStepTid == ev.dwThreadId) {
                        traceStepTid = 0;
                        traceStepFreeRun = false;
                    }

                    // Thread binding: only the owning thread may consume temporary
                    // or user-step state. Peers are suspended during the short
                    // process-wide byte exposure window.
                    // single-step from any other thread is a stray (ContinueDebugEvent resumes the
                    // whole process). Don't let it consume the stepped thread's pending state â€” clear
                    // that thread's trap flag and continue; the stepped thread's own #DB still arrives
                    // and is handled. Nothing is suspended, so (unlike "freeze other threads") this
                    // can't deadlock a thread blocked on a peer's lock/syscall.
                    if (!hwHit && temporary.foreignMatches(stepThreadIdentity(ev.dwThreadId))) {
                        if (retireStaleDllTemporary()) { pause = true; break; }
                        const bool rearmed = temporary &&
                            replaceByteIfEqual((HANDLE)hProcess_, temporary.plan().address.value(),
                                               temporary.plan().original, 0xCC);
                        const bool flagsCleared = setTrapFlag(ev.dwThreadId, false);
                        temporary.rearmAttempted(rearmed && flagsCleared);
                        endExclusiveStep();
                        if (!rearmed || !flagsCleared) {
                            const auto failedCheckedRunToToken = temporary.plan().checkedRunToToken;
                            { std::lock_guard lock(mtx_);
                              if (failedCheckedRunToToken && checkedRunTo_.requestToken == failedCheckedRunToToken &&
                                  checkedRunTo_.state == CheckedRunToState::Armed)
                                  failCheckedRunToLocked("temporary breakpoint rearm retained original ownership for repair"); }
                            breakpointTransitionFailed = true;
                            pause = true;
                            setEvent("temporary breakpoint re-arm failed; original ownership retained");
                        }
                    } else if (traceFreeStep) {
                        setTrapFlag(ev.dwThreadId, false);
                    } else if (completedObjFilter && !pendingNxRearms_.find(ev.dwThreadId) &&
                               !syscallHwHit && !antiRearms.find(ev.dwThreadId)) {
                        const bool singleStepStop = stepExecution.single() &&
                            stepExecution.matches(stepThreadIdentity(ev.dwThreadId));
                        if (hwHit) {
                            const bool tempCleared = clearTempBp();
                            const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                            if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                            setTrapFlag(ev.dwThreadId, false);
                            stepExecution.cancel();
                            if (!entryCleared) needResumeFlag = true;
                            for (int i = 0; i < 4; ++i)
                                if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used &&
                                    hwSlots_[i].kind == HwKind::Execute)
                                    needResumeFlag = true;
                            pause = true;
                            if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                        } else if (singleStepStop) {
                            (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                            setTrapFlag(ev.dwThreadId, false);
                            pause = true; setEvent("step");
                        } else if (stepExecution.seeking() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            if (stepOutStep(ev.dwThreadId)) pause = true;
                        } else {
                            setTrapFlag(ev.dwThreadId, false);
                        }
                    } else if (pendingNxRearms_.find(ev.dwThreadId)) {
                        (void)handleNxRearmSingleStep(ev.dwThreadId);
                        const bool singleStepStop = stepExecution.single() &&
                            stepExecution.matches(stepThreadIdentity(ev.dwThreadId));
                        if (syscallHwHit) {
                            (void)handlePromotedDirectSyscallHit(
                                ev.dwThreadId, hardwareCause.syscallSlots,
                                hwHit || singleStepStop, needResumeFlag);
                        }
                        if (hwHit) {
                            const bool tempCleared = clearTempBp();
                            const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                            if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                            setTrapFlag(ev.dwThreadId, false);
                            stepExecution.cancel();
                            if (!entryCleared) needResumeFlag = true;
                            for (int i = 0; i < 4; ++i)
                                if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used &&
                                    hwSlots_[i].kind == HwKind::Execute)
                                    needResumeFlag = true;
                            pause = true;
                            if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                        } else if (singleStepStop) {
                            (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                            setTrapFlag(ev.dwThreadId, false);
                            pause = true; setEvent("step");
                        } else if (stepExecution.seeking() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            if (stepOutStep(ev.dwThreadId)) pause = true;
                        } else {
                            if (!pendingNxRearms_.find(ev.dwThreadId))
                                setTrapFlag(ev.dwThreadId, false);
                        }
                    } else if (syscallHwHit && !antiRearms.find(ev.dwThreadId) &&
                               !(stepOff && !stepOff.recoveryRequired() &&
                                 stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId)))) {
                        const bool singleStepStop = stepExecution.single() &&
                            stepExecution.matches(stepThreadIdentity(ev.dwThreadId));
                        (void)handlePromotedDirectSyscallHit(
                            ev.dwThreadId, hardwareCause.syscallSlots,
                            hwHit || singleStepStop, needResumeFlag);
                        if (hwHit) {
                            const bool tempCleared = clearTempBp();
                            const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                            if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                            stepExecution.cancel();
                            if (!entryCleared) needResumeFlag = true;
                            for (int i = 0; i < 4; ++i)
                                if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used &&
                                    hwSlots_[i].kind == HwKind::Execute)
                                    needResumeFlag = true;
                            pause = true;
                            if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                        } else if (singleStepStop) {
                            (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                            setTrapFlag(ev.dwThreadId, false);
                            pause = true; setEvent("step");
                        } else if (stepExecution.seeking() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            if (stepOutStep(ev.dwThreadId)) pause = true;
                        }
                    } else if (antiRearms.find(ev.dwThreadId)) {
                        // Finish the one-instruction pass-through window for an
                        // unselected ntdll information class and close the race as
                        // soon as the CPU gives control back to the debugger.
                        const PendingAntiDebugRearm completed =
                            *antiRearms.take(ev.dwThreadId);
                        const uint64_t completedAntiReArm = completed.address;
                        // Two threads can have queued the same int3 before the
                        // first event restores its byte. The last lease to finish
                        // owns the physical re-arm; earlier #DBs leave it original.
                        const bool addressStillLeased = antiRearms.hasAddress(completedAntiReArm);
                        bool retireForCet = false;
                        if (!addressStillLeased && !antiDebugCallHooksAllowed_) {
                            std::lock_guard<std::mutex> lk(mtx_);
                            if (auto trapIt = antiTraps_.find(completedAntiReArm);
                                trapIt != antiTraps_.end()) {
                                retireForCet = trapIt->second.kind != AntiTrapKind::Rdtsc &&
                                               trapIt->second.kind != AntiTrapKind::Rdtscp;
                                if (retireForCet) {
                                    antiTraps_.erase(trapIt);
                                    rebuildAntiTrapAddrs_();
                                }
                            }
                        }
                        const bool antiHookRearmed = addressStillLeased || retireForCet ||
                            writeByteRPM((HANDLE)hProcess_, completedAntiReArm, 0xCC);
                        if (!antiHookRearmed) {
                            // The original byte is still live, so fail open: retire
                            // this hook and clear TF. Never keep stepping forever or
                            // pretend a missing int3 is armed.
                            {
                                std::lock_guard<std::mutex> lk(mtx_);
                                antiTraps_.erase(completedAntiReArm);
                                rebuildAntiTrapAddrs_();
                            }
                            addAntiDebugWarning(
                                "Hide Debugger could not re-arm a pass-through hook; that hook was retired");
                            const bool trapCleared = setTrapFlag(ev.dwThreadId, false);
                            pause = true;
                            setEvent("Hide Debugger hook re-arm failed");
                            if (!trapCleared) {
                                addAntiDebugWarning(
                                    "Hide Debugger could not clear TF after hook re-arm failure");
                                contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
                                antiTrapTransitionFailed = true;
                            }
                        } else if (hwHit) {
                            const bool tempCleared = clearTempBp();
                            const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                            if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                            stepExecution.cancel();
                            if (!entryCleared) needResumeFlag = true;
                            for (int i = 0; i < 4; ++i)
                                if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used &&
                                    hwSlots_[i].kind == HwKind::Execute)
                                    needResumeFlag = true;
                            pause = true;
                            if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                        } else if (stepExecution.single() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                            setTrapFlag(ev.dwThreadId, false);
                            pause = true; setEvent("step");
                        } else if (stepExecution.seeking() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                            if (stepOutStep(ev.dwThreadId)) pause = true;
                        } else {
                            setTrapFlag(ev.dwThreadId, false);
                        }
                    } else if (!hwHit && (stepOff || stepExecution) &&
                        !(stepOff && stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId))) &&
                        !stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                        setTrapFlag(ev.dwThreadId, false);
                    } else if (stepOff && !stepOff.recoveryRequired() && stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId))) {
                        // We just single-stepped the original instruction of a user
                        // breakpoint; re-arm its 0xCC, then realize the pending command
                        // from the new RIP (this is what makes Step Over / Step Out /
                        // Continue work correctly even when issued while parked on a bp).
                        if (stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId)))
                            completeActionCaptureWrite(stepOff.address(), ev.dwThreadId);
                        bool breakpointRearmed = false;
                        switch (stepOff.owner()) {
                            case ReArmOwner::NetworkProbe:
                                breakpointRearmed = rearmNetworkProbe(stepOff.address());
                                break;
                            case ReArmOwner::NetworkReturn:
                                breakpointRearmed = rearmNetworkReturn(stepOff.address());
                                break;
                            case ReArmOwner::Authorization:
                                breakpointRearmed = rearmAuthorizationBreakpoint(stepOff.address());
                                break;
                            case ReArmOwner::AuthorizationReturn:
                                breakpointRearmed = rearmAuthorizationReturn(stepOff.address());
                                break;
                            case ReArmOwner::User:
                            default:
                                breakpointRearmed = rearmUserBreakpoint(stepOff.address());
                                break;
                        }
                        const AfterReArm after = stepOff.after();
                        const char* label = stepOff.label();
                        if (breakpointRearmed && deferredRearm &&
                            deferredRearm.at(stepOff.address(),stepOff.owner()) &&
                            deferredRearm.plan().thread == stepOff.plan().thread)
                            deferredRearm.release(); // CALL completed its short exposure before the callee ran
                        (void)stepOff.rearmAttempted(breakpointRearmed);
                        if (!breakpointRearmed) {
                            breakpointTransitionFailed = true;
                            setEvent("breakpoint re-arm failed");
                            pause = true;
                        } else if (hwHit) {
                            const bool tempCleared = clearTempBp();
                            const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                            if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                            setTrapFlag(ev.dwThreadId,false);
                            stepExecution.cancel();
                            if (!entryCleared) needResumeFlag = true;
                            for (int i = 0; i < 4; ++i)
                                if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used && hwSlots_[i].kind == HwKind::Execute) needResumeFlag = true;
                            pause = true;
                            if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                        } else switch (after) {
                            case AfterReArm::Pause:
                                pause = true; setEvent(label);
                                break;
                            case AfterReArm::BeginStepOut:
                                (void)beginStepOut(ev.dwThreadId);
                                if (stepOutStep(ev.dwThreadId)) pause = true;
                                break;
                            case AfterReArm::ContinueStepOut: // only reached via the temp-bp path
                            case AfterReArm::FreeRun:
                            default:
                                setTrapFlag(ev.dwThreadId, false);
                                endExclusiveStep();
                                break;
                        }
                    } else if (hwHit) {
                        const bool tempCleared = clearTempBp(); // abandon any outstanding step-over/step-out temp bp
                        const bool entryCleared = !entryHwHit || clearInternalEntryHardwareBp();
                        if (entryHwHit) { firstBreakpoint = false; loaderPhase = false; if (entryCleared) armByteCleanNtdllSyscallDrs(); }
                        stepExecution.cancel();
                        if (!entryCleared) needResumeFlag = true;
                        for (int i = 0; i < 4; ++i)
                            if (((hardwareCause.userSlots >> i) & 1) && hwSlots_[i].used && hwSlots_[i].kind == HwKind::Execute) needResumeFlag = true;
                        pause = true;
                        if (tempCleared) setEvent(entryHwHit && !hardwareCause.userSlots ? "entry point" : "hw breakpoint");
                    } else if (stepExecution.returning() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                        // A ret just executed. Only stop if RSP actually rose above the
                        // step-out anchor (we truly left the frame); a stack-neutral
                        // ret-trick (push/ret) or a deeper recursion level leaves RSP at
                        // or below the anchor, so keep stepping out in that case.
                        const auto current=threads_.find(ev.dwThreadId);Registers observed{};
                        if(current==threads_.end() || !ctxReadFull(current->second,observed)) {
                            recordExecutionFailure("step out: return context is unavailable; target remains paused");pause=true;
                        } else {
                            const auto returned=stepExecution.returned(stepThreadIdentity(ev.dwThreadId),observed.rsp);
                            if(!returned) {recordExecutionFailure("step out: return thread changed; target remains paused");pause=true;}
                            else if(*returned) {pause=true;commandStepCompleted=true;setEvent("step out");}
                            else if(stepOutStep(ev.dwThreadId))pause=true;
                        }
                    } else if (stepExecution.seeking() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                        if (stepOutStep(ev.dwThreadId)) pause = true;
                    } else if (stepExecution.single() && stepExecution.matches(stepThreadIdentity(ev.dwThreadId))) {
                        (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId)); pause = true; setEvent("step");
                    }
                    if(dr6ReadOk&&hardwareCause.unmatched()) {
                        pause=true;commandStepCompleted=false;recordingStepCompleted=false;
                        setEvent(hardwareCause.retiredSlots?
                            "Retired hardware breakpoint cause; original thread/slot evidence retained":
                            "Unmatched hardware debug cause; target remains paused");
                    }
                    if(!dr6ReadOk) {
                        pause=true;commandStepCompleted=false;recordingStepCompleted=false;
                        recordExecutionFailure("Hardware debug cause could not be read/cleared; exact event repair retained");
                    }
                } else {
                    // A real exception. Always passed back to the app (we never
                    // swallow it), but three policies decide what the USER sees:
                    //   1. JVM-internal faults (HotSpot null checks / safepoint polls
                    //      inside jvm.dll) are counted and passed through silently.
                    //   2. A whitelisted code, or break-on-first-chance, pauses on
                    //      the first chance with a semantic label.
                    //   3. A second-chance exception always pauses before the
                    //      semantics-preserving DBG_EXCEPTION_NOT_HANDLED continue.
                    const uint32_t code = er.ExceptionCode;
                    bool whitelisted = false;
                    { std::lock_guard<std::mutex> lk(mtx_); whitelisted = fcWhitelist_.count(code) != 0; }
                    if (ev.u.Exception.dwFirstChance &&
                        code == 0xC0000008u &&
                        activeAntiDebugPolicy_.neutralizeInvalidHandleClose &&
                        !whitelisted && !breakOnFirstChance_.load()) {
                        // Direct-syscall NtClose(invalid) bypasses ntdll!NtClose
                        // software hooks; under a kernel debug port it raises a
                        // first-chance STATUS_INVALID_HANDLE in KiRaiseUserExceptionDispatcher.
                        // Returning DBG_CONTINUE resumes after RtlRaiseException
                        // without entering the target's SEH debugger-detection handler.
                        {
                            std::lock_guard<std::mutex> lk(mtx_);
                            ++antiDebugStats_.queryCallsConcealed;
                        }
                        contStatus = rememberDisposition(DBG_CONTINUE);
                    } else {
                        if (ev.u.Exception.dwFirstChance &&
                            IsJvmInternalException(code, addr, jvmBase, jvmSize) && !whitelisted) {
                            std::lock_guard<std::mutex> lk(mtx_);
                            ++jvmExceptionsPassed_;
                        } else if (ev.u.Exception.dwFirstChance &&
                                   (breakOnFirstChance_.load() || whitelisted)) {
                            char lbl[128];
                            std::snprintf(lbl, sizeof(lbl), "first-chance %s at 0x%llX",
                                          ExceptionCodeLabel(code).c_str(), (unsigned long long)addr);
                            setEvent(lbl);
                            pause = true;
                        } else if (!ev.u.Exception.dwFirstChance) {
                            char lbl[128];
                            std::snprintf(lbl, sizeof(lbl), "unhandled %s at 0x%llX",
                                          ExceptionCodeLabel(code).c_str(), (unsigned long long)addr);
                            setEvent(lbl);
                            pause = true;
                        }
                        contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED); // real exception -> let app handle
                        if (ev.u.Exception.dwFirstChance) {
                            writeAntiDebugDiagnosticLog("first_chance", code, addr);
                            if (!pause && !isWow64_.load() &&
                                activeAntiDebugPolicy_.maskDebugRegisters &&
                                kiUserExceptionDispatcherVa_ != 0 &&
                                pendingKiExceptionMaskTid_ == 0) {
                                if (armInternalKiExceptionHardwareBp(
                                        kiUserExceptionDispatcherVa_, antiDebugNtdllBase_,
                                        antiDebugNtdllSize_, antiDebugNtdllGen_)) {
                                    pendingKiExceptionMaskTid_ = ev.dwThreadId;
                                }
                            }
                        }
                    }
                }
                break;
            }
            default: break;
        }

        if(unmatchedHardwareBoundary) {
            pause=true;commandStepCompleted=false;recordingStepCompleted=false;
            setEvent("Retained hardware cause did not match the next thread event; target remains paused");
        }

        if (alive && !traceSyncBreakRequested_.load(std::memory_order_acquire))
            reConcealWakeBeingDebugged();
        // We are stopped at an event here, so it's safe to touch debuggee memory.
        if (pause) {
            std::lock_guard lock(mtx_);
            if (actionCapture_.active && !actionCapture_.starting)
                finishActionCaptureLocked("Capture stopped at a debugger stop; unfinished instructions remain incomplete",false);
        }
        serviceGameMaker(true);
        serviceActionCapture(true);
        applyPendingBps();
        applyPendingTrace();
        applyPendingAuthorization();
        serviceActionCapture(true);
        serviceMemoryCommands(controlEpoch);
        serviceRegisterCommands(controlEpoch);
        serviceHardwareBreakpointCommands(controlEpoch);
        pollRetiredNtdllSyscallCooldowns();
        if (!pendingVirtualPatchIndices_.empty()) tryArmPendingVirtualPatchDrs();
        if (!pendingNtdllSyscallDrs_.empty()) armByteCleanNtdllSyscallDrs();
        syncEvictedNtdllSyscallNxPages();
        serviceThreadCommands(controlEpoch);
        // A JNI_CreateJavaVM one-shot that was deferred because the single temp-bp
        // slot was busy: arm it as soon as the slot is free.
        if (pendingJvmInitVA && !temporary) {
            setTempBp(pendingJvmInitVA, TempKind::JvmInit, 0);
            pendingJvmInitVA = 0;
        }

        reportNativeMutationFailure();
        { std::lock_guard lock(mtx_);
          // A policy or numeric command may retain repair outside the generic
          // byte-write ledger. Keep this exact event held until its owner settles.
          if(observerCommandsBlockLocked() || gmlNumericCommandsBlockLocked())pause=true;
          retryableInstructionRewindEvent = !pendingInstructionRewinds_.empty(); }
        if (!executionFailure_.empty() && alive) {
            pause = true;
            setEvent(executionFailure_.c_str());
            // Preserve the step-off obligation when an automatic conditional
            // pass failed before executing the restored instruction.
            if (stepOff && !stepOff.recoveryRequired() && stepOff.matchesThread(stepThreadIdentity(ev.dwThreadId)) && [&] {
                const auto found=threads_.find(ev.dwThreadId);Registers observed{};
                return found!=threads_.end() && ctxReadFull(found->second,observed) && observed.rip==stepOff.address();
            }()) {
                if(parkBreakpoint(stepOff.address(),stepOff.owner(),ev.dwThreadId)) {
                    {std::lock_guard lock(mtx_);pausedUserBpAddr_=stepOff.address();}
                    (void)stepOff.transferToParked();
                }
            }
        }
        bool autoRecordingStep = false;
        bool recordingCommandInFlight = false;
        if (recordingPath) {
            std::string stopReason;
            if (!alive) stopReason = "Recording stopped: target exited";
            else if (!executionFailure_.empty()) stopReason = executionFailure_;
            else if (quit_) stopReason = "Recording stopped: detach requested";
            else if (breakRequested_.load()) stopReason = "Recording stopped: Pause requested";
            else if (!recordingStepCompleted) {
                std::lock_guard lock(mtx_);
                const char* eventKind = ev.dwDebugEventCode == CREATE_THREAD_DEBUG_EVENT ? "thread creation"
                    : ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT ? "thread exit"
                    : ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT ? "DLL load"
                    : ev.dwDebugEventCode == UNLOAD_DLL_DEBUG_EVENT ? "DLL unload"
                    : ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT ? "debug output"
                    : ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT ? "exception" : "debug event";
                std::string eventDetail = std::string(eventKind) + " (event " + std::to_string(ev.dwDebugEventCode) + ")";
                if (ev.dwDebugEventCode == EXCEPTION_DEBUG_EVENT)
                    eventDetail += ": " + ExceptionCodeLabel(ev.u.Exception.ExceptionRecord.ExceptionCode);
                if (ev.dwDebugEventCode == EXIT_THREAD_DEBUG_EVENT)
                    eventDetail += ", exit code " + std::to_string(ev.u.ExitThread.dwExitCode);
                stopReason = ev.dwThreadId != recordingTid
                    ? "Recording stopped: thread " + std::to_string(ev.dwThreadId) +
                        " interrupted recorded thread " + std::to_string(recordingTid) + "; " + eventDetail
                    : pause ? "Recording stopped: " + lastEvent_
                    : "Recording stopped: " + eventDetail + " interrupted instruction stepping";
            } else {
                stopReason = captureExecutionHistory(false, true);
                if (stopReason.empty()) {
                    // The ordinary TF/re-arm handler has already completed its
                    // physical ownership work. Reuse normal Step Into dispatch
                    // without stack unwinding, frame snapshots or a UI wait.
                    autoRecordingStep = true;
                    pause = true;
                }
            }
            if (!stopReason.empty()) {
                if (alive && threads_.count(recordingTid)) {
                    setTrapFlag(recordingTid, false);
                    // A non-step event may interrupt the source breakpoint's
                    // one-instruction exposure. Restore its physical owner
                    // before yielding a normal user pause on any thread.
                    if (stepOff && stepOff.matchesThread(stepThreadIdentity(recordingTid))) {
                        (void)stepOff.rearmAttempted(rearmOwnedBreakpoint(stepOff.address(),stepOff.owner()));
                    }
                    const std::string captureError = captureExecutionHistory(true);
                    if (!captureError.empty()) stopReason += "; " + captureError;
                    // Nonexception events have no user-selected stopping thread.
                    // Keep the recorded thread visible instead of a new helper.
                    if (ev.dwDebugEventCode != EXCEPTION_DEBUG_EVENT)
                        breakDisplayTid = recordingTid;
                    (void)stepExecution.completeSingle(stepThreadIdentity(ev.dwThreadId));
                }
                if (!executionFailure_.empty()) stopReason = executionFailure_;
                finishRecordingPath(stopReason);
                if (alive) { pause = true; setEvent(stopReason.c_str()); }
            }
        }
        if (pause && alive) {
            if (!gmlEvent) invalidateGameMakerPause();
            endExclusiveStep();
            if (autoRecordingStep && !executionFailure_.empty()) {
                // An automatic next step is never authorization to retry a
                // failed suspension release or native control mutation.
                autoRecordingStep = false;
                finishRecordingPath(executionFailure_);
                setTrapFlag(recordingTid, false);
            }
            // A source-rejection stop is held on CREATE_PROCESS, before even
            // the canonical loader break. Preserve WOW64 startup handling so
            // an explicit Continue still swallows its later loader INT3s.
            if (!preserveLoaderPhaseOnPause) {
                loaderPhase = false;
                if (heldPreTlsInitialStop) firstBreakpoint = false;
            }
            // On a Pause break, present a user thread (not the DebugBreak helper).
            uint32_t showTid = breakDisplayTid ? breakDisplayTid : ev.dwThreadId;
            if (!autoRecordingStep) {
                captureContext(showTid);
                refreshThreadList();
                unwindStack(showTid);   // real DbgHelp StackWalk64 of the stopped thread
                captureMemoryAccessCaller(showTid);
                { std::lock_guard<std::mutex> lk(mtx_); enterPausedStateLocked(); tid_ = showTid; activeTid_ = showTid;
                  completeCheckedRunToHitLocked();
                  completeExecutionPauseLocked(commandStepCompleted); }
            }
            recordingCommandInFlight = autoRecordingStep;

        waitForPausedCommand:
            {
                uint32_t recaptureTid = 0;
                { std::lock_guard lock(mtx_);
                  if (state_ == DbgState::Paused && !cleanupOnly_ && !registerCommandsBlockLocked() && !registerContextCurrentLocked())
                      recaptureTid = activeTid_ ? activeTid_ : showTid; }
                if (recaptureTid) captureContext(recaptureTid);
            }
            if (recordingCommandInFlight && !autoRecordingStep) {
                // Every retry edge after a synthetic command rejoins an actual
                // user pause. Retire its local owner as well as its snapshot,
                // and publish the real current context before waiting for input.
                if (recordingPath)
                    finishRecordingPath(executionFailure_.empty()
                        ? "Recording stopped before the next instruction could be dispatched"
                        : executionFailure_);
                setTrapFlag(recordingTid, false);
                endExclusiveStep();
                captureContext(showTid);
                refreshThreadList();
                unwindStack(showTid);
                captureMemoryAccessCaller(showTid);
                { std::lock_guard lock(mtx_);
                  enterPausedStateLocked(); tid_ = showTid; activeTid_ = showTid;
                  completeCheckedRunToHitLocked();
                  completeExecutionPauseLocked(commandStepCompleted); }
                recordingCommandInFlight = false;
            }
            finishOwnerCommandFailures();
            CommandEnvelope command{};
            bool processExitPending=false;
            if (autoRecordingStep) {
                command = {Cmd::StepInto, 0, controlEpoch, recordingTid};
                autoRecordingStep = false;
            } else for (;;) {
                command = waitForCommand(controlEpoch);
                DWORD observedExit=STILL_ACTIVE;
                // TerminateProcess can publish an exit status while the held
                // debug event keeps the process handle unsignaled. Release that
                // event without any target writes so EXIT_PROCESS can drain.
                if(hProcess_ && GetExitCodeProcess((HANDLE)hProcess_,&observedExit) && observedExit!=STILL_ACTIVE) {
                    { std::lock_guard lock(mtx_); beginTargetCommandTeardownLocked(); }
                    serviceMemoryCommands(controlEpoch);
                    serviceRegisterCommands(controlEpoch);
                serviceHardwareBreakpointCommands(controlEpoch);
                    { std::lock_guard lock(mtx_); if (otherMutationCommandsBlockLocked()) continue; }
                    processExitPending=true;break;
                }
                if (command.command == Cmd::RefreshStack) {
                    bool owned = false;
                    {
                        std::lock_guard<std::mutex> lock(mtx_);
                        owned = stackRefreshCurrentLocked(command);
                    }
                    if (owned) unwindStack(command.ownerTid);
                    continue; // retain the exact held event and instruction
                }
                if (command.command != Cmd::ServiceWrites) {
                    DebugCommandError refusal;
                    { std::lock_guard lock(mtx_); refusal = validateCommandPauseLocked(command); }
                    if (refusal == DebugCommandError::None) break;
                    rejectExecutionCommand(command, refusal,
                        std::string("Execution command refused: ") + DebugCommandErrorText(refusal));
                    continue; // keep the same event held; do not reinterpret a stale command
                }
                // Preserve submission order with breakpoint ownership changes,
                // then service the write without releasing the held event.
                executionFailure_.clear();
                (void)reconcileNativeMutationState();
                serviceActionCapture(true);
                applyPendingBps();
                applyPendingTrace();
                applyPendingAuthorization();
                serviceActionCapture(true);
                serviceMemoryCommands(controlEpoch);
                serviceRegisterCommands(controlEpoch);
                serviceHardwareBreakpointCommands(controlEpoch);
        serviceThreadCommands(controlEpoch);
                serviceGameMaker(true);
                reportNativeMutationFailure();
                finishOwnerCommandFailures();
            }
            if(processExitPending) {
                cleanupGameMakerOwned(false);
                {std::lock_guard<std::mutex> lk(mtx_);state_=DbgState::Running;pausedUserBpAddr_.reset();}
                if (!continueHeldEvent(contStatus,EventReleasePurpose::TargetTerminating)) {
                    recordExecutionFailure("ContinueDebugEvent failed while draining process exit (error " + std::to_string(GetLastError()) + ")");
                    (void)retainHeldEvent(contStatus);
                    break;
                }

                continue;
            }
            Cmd c = command.command;
            if (c == Cmd::Detach || quit_) {
                abandonAntiRearms(true);
                prepareTraceDetach();
                if (traceSyncBreakRequested_.load() || !queuedTraceHits.empty() || !queuedDisabledBreakpointHits.empty()) {
                    // A running detach may have raced an already-pending event.
                    // Drain both the injected DbgBreakPoint and proved queued
                    // trace peers before detaching; otherwise an unserviced INT3
                    // could be delivered after DebugActiveProcessStop.
                    parkedBreakpoint.release();
                    { std::lock_guard<std::mutex> lk(mtx_);
                      pausedUserBpAddr_.reset(); state_ = DbgState::Running; }
                    if (!reconcileNativeMutationState()) {
                        (void)retainHeldEvent(contStatus);
                        break;
                    }
                    if (!continueHeldEvent(contStatus,EventReleasePurpose::Drain)) {
                        recordExecutionFailure("ContinueDebugEvent failed during detach drain (error " + std::to_string(GetLastError()) + ")");
                        (void)retainHeldEvent(contStatus);
                        break;
                    }

                    continue;
                }
                (void)retainHeldEvent(contStatus);
                break;
            }
            bool retryingInstructionRewind = false;
            { std::lock_guard lock(mtx_);
              retryableInstructionRewindEvent = retryableInstructionRewindEvent || !pendingInstructionRewinds_.empty();
              retryingInstructionRewind = retryableInstructionRewindEvent; }
            executionFailure_.clear();
            (void)reconcileNativeMutationState();
            serviceActionCapture(true);
            applyPendingBps();
            applyPendingTrace();
            applyPendingAuthorization();
            serviceActionCapture(true);
            serviceMemoryCommands(controlEpoch);
            serviceRegisterCommands(controlEpoch);
                serviceHardwareBreakpointCommands(controlEpoch);
        serviceThreadCommands(controlEpoch);
            serviceGameMaker(true);
            if (pendingJvmInitVA && !temporary) {   // deferred JVM-init one-shot (see above)
                setTempBp(pendingJvmInitVA, TempKind::JvmInit, 0);
                pendingJvmInitVA = 0;
            }
            reportNativeMutationFailure();
            if (!executionFailure_.empty()) {
                { std::lock_guard lock(mtx_); enterPausedStateLocked(); }
                goto waitForPausedCommand;
            }
            if (gmlEvent) {
                // A GML notification is inside the helper's preserved native
                // context. Never single-step those save/restore instructions.
                const bool explicitGml = c == Cmd::GmlResume;
                const bool nativeContinue = c == Cmd::Continue;
                if ((!explicitGml && !nativeContinue) ||
                    !resumeGameMakerOwned(explicitGml ? GmlControlCommand::None : GmlControlCommand::Continue)) {
                    setEvent("Use GML execution controls at a GML instruction stop");
                    goto waitForPausedCommand;
                }
                { std::lock_guard<std::mutex> lk(mtx_); state_ = DbgState::Running; }
                if (!reconcileNativeMutationState()) {
                    { std::lock_guard lock(mtx_); enterPausedStateLocked(); }
                    goto waitForPausedCommand;
                }
                if (continueHeldEvent(DBG_CONTINUE)) {

                    if (accountAntiDebugRunTime && QueryPerformanceCounter(&antiDebugRunStarted))
                        antiDebugRunActive = true;
                } else {
                    recordExecutionFailure("ContinueDebugEvent failed at GML resume (error " + std::to_string(GetLastError()) + ")");
                    (void)retainHeldEvent(DBG_CONTINUE);
                    break;
                }
                continue;
            }
            // Close the paused->running enqueue race atomically. A request that
            // wins mtx_ first is drained under this event; one that loses sees
            // Running and asks DebugBreakProcess for a fresh event.
            bool serviceBreakpointEdits = false;
            for (;;) {
                if (serviceBreakpointEdits) {
                    serviceActionCapture(true);
                    applyPendingBps();
                    applyPendingTrace();
                    applyPendingAuthorization();
                    serviceActionCapture(true);
                }
                serviceMemoryCommands(controlEpoch);
                serviceRegisterCommands(controlEpoch);
                serviceHardwareBreakpointCommands(controlEpoch);
        serviceThreadCommands(controlEpoch);
                std::lock_guard<std::mutex> lk(mtx_);
                if (mutationCommandsBlockLocked()) goto waitForPausedCommand;
                serviceBreakpointEdits = softwareBreakpointCommandsBlockLocked() || hardwareCommandsBlockLocked() || pendingTraceStart_ || pendingTraceStop_ ||
                    pendingAuthorizationStart_ || pendingAuthorizationStop_ || pendingNetworkSync_ || pendingActionSync_;
                if (!serviceBreakpointEdits) {
                    state_ = DbgState::Running;
                    break;
                }
            }

            reportNativeMutationFailure();
            // A failed internal trap transition is surfaced as the original
            // breakpoint exception. Do not layer a user step command on top of
            // a context whose concealment setup did not complete.
            if (antiTrapTransitionFailed) c = Cmd::Continue;
            if (breakpointTransitionFailed && !retryingInstructionRewind) {
                c = Cmd::Continue;
                contStatus = rememberDisposition(DBG_EXCEPTION_NOT_HANDLED);
            }

            // Step/continue commands act on the displayed thread; ContinueDebugEvent still
            // resumes via the event's own thread (the helper just returns and exits).
            uint32_t tid = command.ownerTid ? command.ownerTid : showTid;
            if (!command.ownerTid) {
                std::lock_guard<std::mutex> lk(mtx_);
                if (activeTid_ && threads_.count(activeTid_)) tid = activeTid_;
            }

            endExclusiveStep(); // retry any retained release counts before any execution
            (void)retryPendingInstructionRewinds();
            if (hardwareReconciliationRequired_ && !applyHwAllThreads())
                recordExecutionFailure("hardware breakpoint reconciliation failed; target remains paused");
            {
                std::lock_guard<std::mutex> lk(mtx_);
                // Retain the held instruction until this dispatch so an
                // immediate re-enable can restore its step-off lease. If the
                // breakpoint is still disabled now, execution is ordinary:
                // Continue needs neither an exclusive step nor a later re-arm.
                if (parkedBreakpoint && !parkedBreakpoint.internal() && disabledBps_.count(parkedBreakpoint.address())) {
                    parkedBreakpoint.release();
                    pausedUserBpAddr_.reset();
                }
            }
            const auto commandParked=parkedBreakpoint.snapshot();
            const bool commandWasOnBreakpoint=commandParked.has_value();
            const bool commandHadTemp = bool(temporary);
            Registers commandContext;
            const auto commandThread = threads_.find(tid);
            if (commandThread == threads_.end() || !ctxReadFull(commandThread->second, commandContext))
                recordExecutionFailure("execution command: thread context could not be read; target remains paused");
            if (command.exactPause && executionFailure_.empty()) {
                DebugCommandError refusal;
                { std::lock_guard lock(mtx_); refusal = revalidateReservedCommandLocked(command, tid, commandContext); }
                if (refusal != DebugCommandError::None) {
                    rejectExecutionCommand(command, refusal,
                        std::string("Execution command refused: ") + DebugCommandErrorText(refusal));
                    goto waitForPausedCommand;
                }
            }

            if (c == Cmd::RecordExecution) {
                recordingCommandInFlight = true;
                recordingTid = tid;
                {
                    std::lock_guard lock(mtx_);
                    recordingGeneration = executionHistory_.generation;
                    recordingPath = executionHistory_.recording &&
                        executionHistory_.tid == tid &&
                        DebugTargetIdentityMatches(executionHistory_.target, {pid_, sessionGeneration_});
                }
                std::string refusal;
                DebugCommandError refusalCode = DebugCommandError::ExecutionFailed;
                if (!executionFailure_.empty()) refusal = executionFailure_;
                else if (!recordingPath || commandContext.rip != command.argument) {
                    refusalCode = DebugCommandError::InstructionChanged;
                    refusal = "Recording cancelled: the queued native pause changed";
                } else if (temporary || stepExecution.stepOut()) {
                    refusalCode = DebugCommandError::Busy;
                    refusal = "Recording cannot start while another execution operation owns the pause";
                } else refusal = captureExecutionHistory(false);
                if (!refusal.empty()) {
                    finishRecordingPath(refusal);
                    // Initial preflight never installed TF or resumed. Do not
                    // enter the synthetic-step cleanup path or leak Executing.
                    recordingCommandInFlight = false;
                    if (executionFailure_.empty()) rejectExecutionCommand(command, refusalCode, refusal);
                    { std::lock_guard lock(mtx_); enterPausedStateLocked(); lastEvent_ = refusal; }
                    goto waitForPausedCommand;
                }
                { std::lock_guard lock(mtx_);
                  executionHistory_.status = "Recording selected-thread user-mode observations; other threads and kernel execution are unrecorded";
                  ++executionHistory_.revision; }
                c = Cmd::StepInto;
            }

            if (c != Cmd::RunTo) {
                std::lock_guard lock(mtx_); commandJournal_.dispatching(command.commandId);
            }

            // Run-to-cursor: arm a one-shot temp breakpoint at the target, then resume
            // exactly like Continue (which also steps off / re-arms a bp we are parked
            // on). Skip if the target is the very breakpoint we are sitting on.
            if (c == Cmd::RunTo && executionFailure_.empty()) {
                const uint64_t target = command.argument;
                bool destinationOwned = false;
                { std::lock_guard lock(mtx_);
                  const auto observation = commandJournal_.observe(command.commandId);
                  const auto* runTo = std::get_if<DebugRunToRequest>(&observation.request);
                  // Breakpoint service ran after admission. Recheck strict
                  // experiment sharing before transferring any physical byte.
                  destinationOwned = bps_.count(target) || networkProbeBps_.count(target) ||
                      networkReturnBps_.count(target) || authorizationBps_.count(target) ||
                      authorizationReturnBps_.count(target) ||
                      (runTo && runTo->sharing == DebugRunToSharing::RequireExclusive &&
                       (traceBps_.count(target) || dllTargetBps_.count(target))); }
                if (destinationOwned) {
                    rejectExecutionCommand(command, DebugCommandError::BreakpointConflict,
                        "RunTo refused: breakpoint ownership changed before dispatch");
                    { std::lock_guard lock(mtx_); enterPausedStateLocked();
                      tid_ = activeTid_ = tid; publishRegisterContextLocked(tid,commandContext); }
                    goto waitForPausedCommand;
                }
                { std::lock_guard lock(mtx_); commandJournal_.dispatching(command.commandId); }
                const bool armed = !temporary &&
                    !(parkedBreakpoint && target == parkedBreakpoint.address()) &&
                    setTempBp(target, TempKind::RunTo, tid, command.checkedRunToToken);
                if (!armed) {
                    char message[192]{};
                    std::snprintf(message, sizeof(message),
                                  "run to cursor failed at 0x%llX: temporary breakpoint "
                                  "could not be armed; target remains paused",
                                  static_cast<unsigned long long>(target));
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        if (command.checkedRunToToken &&
                            checkedRunTo_.requestToken ==
                                command.checkedRunToToken &&
                            checkedRunTo_.target.pid == pid_ &&
                            checkedRunTo_.target.sessionGeneration ==
                                sessionGeneration_ &&
                            checkedRunTo_.tid == tid &&
                            checkedRunTo_.address == target &&
                            checkedRunTo_.state ==
                                CheckedRunToState::Pending)
                            transitionCheckedRunToLocked(
                                CheckedRunToState::Failed, message);
                        enterPausedStateLocked();
                        tid_ = activeTid_ = tid;
                        if (executionFailure_.empty()) publishRegisterContextLocked(tid, commandContext);
                        lastEvent_ = message;
                    }
                    goto waitForPausedCommand;
                }
                if (command.checkedRunToToken) {
                    bool accepted = false;
                    {
                        std::lock_guard<std::mutex> lk(mtx_);
                        accepted = checkedRunTo_.requestToken ==
                                command.checkedRunToToken &&
                            checkedRunTo_.target.pid == pid_ &&
                            checkedRunTo_.target.sessionGeneration ==
                                sessionGeneration_ &&
                            checkedRunTo_.tid == tid &&
                            checkedRunTo_.address == target &&
                            checkedRunTo_.state ==
                                CheckedRunToState::Pending;
                        if (accepted) {
                            transitionCheckedRunToLocked(
                                CheckedRunToState::Armed, {});
                        }
                    }
                    if (!accepted) {
                        // A detach/replacement can cancel the checked owner
                        // while the debug thread is planting the byte. Remove
                        // it without resuming an unowned one-shot.
                        const bool tempCleared = clearTempBp();
                        {
                            std::lock_guard<std::mutex> lk(mtx_);
                            commandJournal_.fail(command.commandId, DebugCommandError::SessionChanged,
                                "checked RunTo ownership changed while arming");
                            enterPausedStateLocked();
                            tid_ = activeTid_ = tid;
                            if (executionFailure_.empty()) publishRegisterContextLocked(tid, commandContext);
                            if (tempCleared)
                                lastEvent_ =
                                    "checked run to cursor was cancelled while arming; target remains paused";
                        }
                        goto waitForPausedCommand;
                    }
                }
                c = Cmd::Continue;
            }

            if (executionFailure_.empty() && parkedBreakpoint) {
                // Parked on a user breakpoint (original byte restored, RIP backed up).
                // Decide how to step off it, re-arm it, and then realize the command.
                const auto resumed=parkedBreakpoint.take(stepThreadIdentity(tid));
                if(!resumed) {
                    rejectExecutionCommand(command,DebugCommandError::ThreadChanged,"Breakpoint step-off still belongs to its original thread; select that thread to resume");
                    {std::lock_guard lock(mtx_);enterPausedStateLocked();}
                    goto waitForPausedCommand;
                }
                const uint64_t A=resumed->address;
                const ReArmOwner resumeOwner=resumed->owner;
                { std::lock_guard<std::mutex> lk(mtx_); pausedUserBpAddr_.reset(); }
                StepDecode od = decodeAt(A);
                if (!od.valid)
                    recordExecutionFailure("breakpoint step-off: instruction could not be decoded; target remains paused");
                InsnKind   k  = ClassifyInsn(od.isCall, od.isRet, od.isRepString);
                StepCmd    sc = (c == Cmd::StepInto) ? StepCmd::StepInto
                              : (c == Cmd::StepOver) ? StepCmd::StepOver
                              : (c == Cmd::StepOut)  ? StepCmd::StepOut
                                                     : StepCmd::Continue;
                OnBpResume plan = DecideOnBpResume(sc, k);
                if (plan.method == ReArmMethod::SingleStep) {
                    if(beginStepOff(A,resumeOwner,tid,plan.after,sc)) {
                        beginExclusiveStep(tid);
                        setTrapFlag(tid, true);
                    }   // step the original insn; re-arm + resume on #DB
                } else {
                    // A call/rep sits on the breakpoint. Keep a temporary return
                    // breakpoint, but close a CALL's exposed-byte window as soon
                    // as the CALL transfers to its callee, before peers can run.
                    uint64_t continuation = 0;
                    const bool continuationValid = debugger_detail::CheckedInstructionContinuation(
                        A, od.length, od.valid, isWow64_.load(), continuation);
                    bool continuationArmed = false;
                    if (plan.after == AfterReArm::ContinueStepOut) {
                        continuationArmed=beginStepOut(tid) && continuationValid && setTempBp(continuation,TempKind::StepOutSkip,tid);
                        if(continuationArmed)(void)stepExecution.awaitTemporary(stepThreadIdentity(tid));
                    } else {
                        continuationArmed = continuationValid && setTempBp(continuation, TempKind::StepOver, tid);
                    }
                    if (continuationArmed) {
                        const bool prepared = deferredRearm.prepare({stepThreadIdentity(tid),A,resumeOwner});
                        assert(prepared); // empty slot and exact thread were validated before arming
                        beginExclusiveStep(tid);
                        if (od.isCall) {
                            if (!stepOff.begin({stepThreadIdentity(tid),A,resumeOwner,AfterReArm::FreeRun}))
                                recordExecutionFailure("CALL step-off owner could not be retained");
                            setTrapFlag(tid, true);
                        } else {
                            // REP can report #DB with RIP still on the original
                            // instruction. Retain its lease until completion.
                            setTrapFlag(tid, false);
                        }
                    } else {
                        // No instruction ran. Keep the restored-byte ownership
                        // and parked RIP available for a retry of the command.
                        recordExecutionFailure("breakpoint step-off: temporary return breakpoint could not be armed; target remains paused");
                        stepExecution.cancel();
                    }
                }
            } else if (executionFailure_.empty()) {
                switch (c) {
                    case Cmd::StepInto:
                        stepExecution.cancel();
                        if(!stepExecution.beginSingle(stepThreadIdentity(tid)))recordExecutionFailure("step into thread unavailable");
                        endExclusiveStep();setTrapFlag(tid, true);break;
                    case Cmd::StepOver: {
                        stepExecution.cancel();
                        StepDecode d = decodeAt(commandContext.rip);
                        if (!d.valid) {
                            recordExecutionFailure("step over: instruction could not be decoded; target remains paused");
                            break;
                        }
                        if (DecideStepOver(ClassifyInsn(d.isCall, d.isRet, d.isRepString))
                                == StepOverAction::StepOverUnit) {
                            uint64_t continuation = 0;
                            if (!debugger_detail::CheckedInstructionContinuation(commandContext.rip, d.length,
                                    d.valid, isWow64_.load(), continuation) ||
                                !setTempBp(continuation, TempKind::StepOver, tid)) {
                                recordExecutionFailure("step over: temporary return breakpoint could not be armed; target remains paused");
                                break;
                            }
                            setTrapFlag(tid, false); // run to the return point, don't single-step
                        } else { if(!stepExecution.beginSingle(stepThreadIdentity(tid)))recordExecutionFailure("step over thread unavailable");
                                 endExclusiveStep();setTrapFlag(tid, true); }
                        break;
                    }
                    case Cmd::StepOut:
                        (void)beginStepOut(tid);
                        // The first tick cannot trip the iteration cap, so its pause hint
                        // (too late to act on here anyway) is intentionally not checked.
                        stepOutStep(tid);   // inspect the current instruction and act
                        break;
                    case Cmd::Continue:
                    default:
                        setTrapFlag(tid, false); break;
                }
            }

            // We were parked on a fault-class hardware execute breakpoint: RIP is
            // still on the trapping instruction and the DR slot is still armed, so
            // any forward resume would immediately re-trap. Set RF so this one
            // instruction runs; the CPU clears RF afterward, keeping the bp live.
            if (needResumeFlag) setResumeFlag(tid);
            // Continuing from a user breakpoint that shares an ntdll pass-through
            // hook must retain TF until the hook's first original instruction has
            // executed and the internal int3 is re-armed.
            if (antiRearms.find(tid)) setTrapFlag(tid, true);
            if (pendingNxRearms_.find(tid)) setTrapFlag(tid, true);
            reportNativeMutationFailure();
            if (!executionFailure_.empty()) {
                if (recordingPath) finishRecordingPath(executionFailure_);
                if (commandWasOnBreakpoint && !commandHadTemp && deferredRearm) {
                    // This command has not released its held event. Preserve the
                    // original exposure before clearing the new return trap.
                    if (!deferredRearm.restoreUnexecuted(parkedBreakpoint, *commandParked))
                        recordExecutionFailure("failed step preparation could not restore its exact parked owner");
                }
                if (!commandHadTemp && temporary && !clearTempBp())
                    recordExecutionFailure("failed execution command retained its temporary breakpoint; target remains paused");
                endExclusiveStep();
                stepExecution.cancel();
                if (commandWasOnBreakpoint) {
                    (void)parkedBreakpoint.park(*commandParked);
                    (void)stepOff.cancelBeforeExecution();
                    if (!commandHadTemp && !deferredRearm.recoveryRequired()) deferredRearm.release();
                }
                { std::lock_guard lock(mtx_);
                  enterPausedStateLocked();
                  if (commandWasOnBreakpoint) pausedUserBpAddr_ = commandParked->address;
                  lastEvent_ = executionFailure_; }
                captureContext(tid);
                goto waitForPausedCommand;
            }
        }

        if (quit_ && alive) {
            prepareTraceDetach();
            if (!traceSyncBreakRequested_.load() && queuedTraceHits.empty() && queuedDisabledBreakpointHits.empty()) {
                (void)retainHeldEvent(contStatus);
                break;
            }
        }
        if (alive && !reconcileNativeMutationState()) {
            (void)retainHeldEvent(contStatus);
            break;
        }
        // Capture near CALL/RET transitions under a debugger-owned TF.
        // No additional stepping or breakpoint is introduced by this observer.
        {
            std::lock_guard lock(mtx_);
            returnHistory_.cancelPending();
        }
        bool continuousCallObservation = false;
        const auto stepOwner = stepExecution.thread();
        const uint32_t stepTid = stepOff ? stepOff.plan().thread.tid : stepOwner ? stepOwner->tid : 0;
        if (alive && !quit_ && contStatus != DBG_EXCEPTION_NOT_HANDLED && stepTid &&
            (stepExecution || stepOff)) {
            Registers before;
            const auto thread = threads_.find(stepTid);
            if (thread != threads_.end() && ctxReadFull(thread->second, before) &&
                (before.rflags & 0x100)) {
                uint8_t bytes[15]{};
                const size_t wanted = static_cast<size_t>(std::min<uint64_t>(
                    sizeof(bytes), UINT64_MAX - before.rip));
                size_t got = readMemoryMasked(before.rip, bytes, wanted);
                // A cross-page read may fail; preserve a readable RET prefix.
                if (!got) for (; got < wanted; ++got)
                    if (readMemoryMasked(before.rip + got, bytes + got, 1) != 1) break;
                ZydisDecoder decoder;
                ZydisDecodedInstruction native{};
                ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT]{};
                const bool is32 = isWow64_.load();
                if (ZYAN_SUCCESS(ZydisDecoderInit(&decoder,
                        is32 ? ZYDIS_MACHINE_MODE_LEGACY_32 : ZYDIS_MACHINE_MODE_LONG_64,
                        is32 ? ZYDIS_STACK_WIDTH_32 : ZYDIS_STACK_WIDTH_64)) &&
                    ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoder, bytes, got, &native, operands))) {
                    continuousCallObservation = native.meta.branch_type != ZYDIS_BRANCH_TYPE_FAR;
                    // These can cross unobserved execution or restore/suppress TF.
                    switch (native.mnemonic) {
                    case ZYDIS_MNEMONIC_SYSCALL: case ZYDIS_MNEMONIC_SYSENTER:
                    case ZYDIS_MNEMONIC_SYSEXIT: case ZYDIS_MNEMONIC_SYSRET:
                    case ZYDIS_MNEMONIC_INT: case ZYDIS_MNEMONIC_INT1: case ZYDIS_MNEMONIC_INT3:
                    case ZYDIS_MNEMONIC_IRET: case ZYDIS_MNEMONIC_IRETD: case ZYDIS_MNEMONIC_IRETQ:
                    case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ:
                    case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ:
                    case ZYDIS_MNEMONIC_LSS: case ZYDIS_MNEMONIC_XBEGIN:
                        continuousCallObservation = false; break;
                    default: break;
                    }
                    if ((native.mnemonic == ZYDIS_MNEMONIC_MOV || native.mnemonic == ZYDIS_MNEMONIC_POP) &&
                        native.operand_count_visible && operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                        operands[0].reg.value == ZYDIS_REGISTER_SS)
                        continuousCallObservation = false;
                    if (continuousCallObservation && native.meta.branch_type == ZYDIS_BRANCH_TYPE_NEAR) {
                        std::lock_guard lock(mtx_);
                        if (native.mnemonic == ZYDIS_MNEMONIC_RET)
                            returnHistory_.arm(stepTid, before.rip, before.rsp);
                        else if (native.mnemonic == ZYDIS_MNEMONIC_CALL) {
                            uint64_t continuation = 0;
                            if (debugger_detail::CheckedInstructionContinuation(before.rip,
                                    native.length, true, is32, continuation)) {
                                // Operand-size-overridden x86 near CALL pushes
                                // a 16-bit continuation consumed by a 16-bit RET.
                                if (is32 && native.operand_width == 16) continuation &= 0xffff;
                                returnHistory_.armCall(stepTid, before.rip, before.rsp,
                                    continuation, native.operand_width / 8);
                            }
                            else continuousCallObservation = false;
                        }
                    }
                }
            }
        }
        {
            std::lock_guard lock(mtx_);
            if (!continuousCallObservation) returnHistory_.invalidateActive();
            else for (const auto& call : returnHistory_.calls())
                if (call.tid != stepTid && call.state == CallObservation::State::Active)
                    returnHistory_.invalidateThread(call.tid);
        }
        if (initialBreakpointForTest && initialBreakpointContinueTestBarrier_) {
            auto barrier = std::exchange(initialBreakpointContinueTestBarrier_, {});
            barrier();
        }
        if (!continueHeldEvent(contStatus)) {
            recordExecutionFailure("ContinueDebugEvent failed (error " + std::to_string(GetLastError()) + "); closing the held debug session");
            (void)retainHeldEvent(contStatus);
            break;
        }

        { std::lock_guard lock(mtx_); executionResumedLocked(); }
        if (alive && accountAntiDebugRunTime && QueryPerformanceCounter(&antiDebugRunStarted))
            antiDebugRunActive = true;
    }

    } catch (const std::exception& error) {
        (void)heldEvent.retainForCleanup();
        quit_ = true;
        reportOwnerException("debug event owner failed; retaining cleanup authority");
        (void)error;
    } catch (...) {
        (void)heldEvent.retainForCleanup();
        quit_ = true;
        reportOwnerException("debug event owner failed; retaining cleanup authority");
    }

ownerCleanup:
    resumeAttachFrozenThreads();
    writeAntiDebugDiagnosticLog("session_end");
    // Cleanup has the same event owner as execution. A failed attempt publishes
    // completion to the lifecycle worker but retains every handle and restoration
    // record, so Retry Detach cannot accidentally release an uncertain target.
    {
        std::lock_guard lock(mtx_);
        beginTargetCommandTeardownLocked();
        networkObservationWant_.store(false);
        networkCoverage_.requested = false;
        commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_, alive ? "debugger cleanup" : "target exited",
            DebugRetirementBoundary::QueuedOnly);
        finishExecutionHistoryLocked(alive ? "Recording stopped during debugger cleanup"
                                          : "Recording stopped: target exited");
        if (alive) enterPausedStateLocked();
        if (checkedRunTo_.state == CheckedRunToState::Pending || checkedRunTo_.state == CheckedRunToState::Armed)
            transitionCheckedRunToLocked(CheckedRunToState::Cancelled, {});
        pendingCommand_ = {};
    }
    hideProcessHandleForCleanup();
    breakRequested_ = false;
    traceCoverage_.stop();
    authorizationWatch_.stop();
    { std::lock_guard lock(mtx_);
      retireActionCaptureEvidenceLocked("Capture retired because the debugger session closed");
      pendingActionWrite_.reset(); }

    // Every ownership map remains intact until native detach succeeds. Walking
    // those records also avoids an allocation failure losing a cleanup inventory.
    bool debuggerDetached = false;
    bool cleanupPrepared = false; // once acknowledged, retries never mutate the running target
    auto targetExited = [&]() {
        return hProcess_ && WaitForSingleObject((HANDLE)hProcess_, 0) == WAIT_OBJECT_0;
    };
    auto targetTerminating = [&]() {
        DWORD status = STILL_ACTIVE;
        return hProcess_ && GetExitCodeProcess((HANDLE)hProcess_, &status) && status != STILL_ACTIVE;
    };
    auto threadExited = [&](uint32_t tid) {
        const auto found = threads_.find(tid);
        return found == threads_.end() || !found->second || exactThreadHasExited(found->second, tid);
    };
    auto restoreCleanupByte = [&](uint64_t address, uint8_t original) {
        if (restoreDebuggerOwnedByte((HANDLE)hProcess_, address, original)) return true;
        MEMORY_BASIC_INFORMATION region{};
        return VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)address, &region, sizeof(region)) == sizeof(region) &&
            region.State != MEM_COMMIT;
    };
    auto resumeOwnedCounts = [&](auto& counts) {
        bool complete = true;
        for (auto it = counts.begin(); it != counts.end(); ) {
            const uint32_t tid = *it;
            if (threadExited(tid) || ResumeThread((HANDLE)threads_.at(tid)) != DWORD(-1))
                it = counts.erase(it);
            else { complete = false; ++it; }
        }
        return complete;
    };
    for (;;) {
        if (alive) (void)observeProcessHandleExit();
        serviceMemoryCommands(controlEpoch);
        serviceRegisterCommands(controlEpoch,heldEvent.cleanupHeld());
        serviceHardwareBreakpointCommands(controlEpoch,nullptr,heldEvent.cleanupHeld());
        serviceThreadCommands(controlEpoch);
        SoftwareBreakpointEventState breakpointEvent{parkedBreakpoint,
            stepOff,deferredRearm,temporary,breakpointTransitionFailed,queuedDisabledBreakpointHits};
        serviceSoftwareBreakpointCommands(breakpointEvent);
        bool memoryBlocked = false;
        {
            std::unique_lock lock(mtx_);
            memoryBlocked = static_cast<bool>(activeMemoryCommand_) || static_cast<bool>(activeSoftwareBreakpointCommand_) || static_cast<bool>(activeRegisterCommand_);
            if (activeMemoryCommand_ && activeMemoryCommand_->decision &&
                activeMemoryCommand_->decision->phase() == debugger_detail::MemoryDecisionPhase::DecisionClaimed) {
                // FILE publication is inline and bounded. Lifecycle records
                // intent, then waits without touching mappings or trap shadows.
                // Retained native repair remains on this same event owner.
                cmdCv_.wait_for(lock, std::chrono::milliseconds(100));
                continue;
            }
        }
        executionFailure_.clear();
        bool complete = reconcileExecutionSamples() && !memoryBlocked;
        if (memoryBlocked) recordExecutionFailure("memory command retains native repair; Retry Detach");
        try {
        DWORD terminatingStatus = STILL_ACTIVE;
        if (complete && alive && heldEvent.cleanupHeld() && hProcess_ &&
            GetExitCodeProcess((HANDLE)hProcess_, &terminatingStatus) && terminatingStatus != STILL_ACTIVE) {
            if (continueHeldEvent(nativeDisposition(heldEvent.disposition()),EventReleasePurpose::TargetTerminating)) {

                goto ownerEventPump;
            }
            complete = false;
        }
        if (alive && !heldEvent.cleanupHeld() && !debuggerDetached && !cleanupPrepared) {
            // A known thread list is not proof of a process-wide stop: Windows
            // may have an unconsumed CREATE_THREAD. No target mutation is legal
            // until WaitForDebugEvent has supplied a real held event.
            complete = false;
            recordExecutionFailure("could not acquire a debug event; target is still running");
        }
        if (alive && complete && !debuggerDetached && !cleanupPrepared) {
            // Detach supersedes execution preparation: repair toward disabled
            // TF/RF and empty DR slots, never retry an abandoned enable request.
            for (auto& [key, repair] : pendingControlFlagRepairs_) repair.on = false;
            complete = clearHardwareForCleanup();
            complete = reconcileNativeMutationState() && complete;
            if (complete) {
                cleanupGameMakerOwned(true);
                { std::lock_guard lock(mtx_);
                  if (gmlSnapshot_.state == GameMakerSessionState::Failed || gmlNumericCommandsBlockLocked()) complete = false; }
                // A queued trace INT3 is discarded by detach. Rewind its exact
                // stopped context before Windows releases the debug object.
                for (const auto& [tid, hit] : queuedTraceHits) {
                    if (threadExited(tid)) continue;
                    Registers context{};
                    if (!ctxReadFull(threads_.at(tid), context)) { complete = false; continue; }
                    if (context.rip == hit.address + 1 && !ctxSetRip(threads_.at(tid), hit.address))
                        complete = false;
                }
                for (const auto& [tid, hit] : queuedDisabledBreakpointHits) {
                    { std::lock_guard lock(mtx_);if(!disabledSoftwareBreakpointHitCurrentLocked(hit))continue; }
                    if (threadExited(tid)) continue;
                    Registers context{};
                    if (!ctxReadFull(threads_.at(tid), context)) { complete = false; continue; }
                    // A RIP+1 sample is only a candidate until its matching
                    // exception arrives. Never rewind an ordinary instruction
                    // boundary on detach merely because it resembles a trap.
                    if (context.rip == hit.address.value() + 1) {
                        complete = false;
                        recordExecutionFailure("a paused breakpoint peer exception has not drained; retry detach");
                    }
                }
                complete = retryPendingInstructionRewinds() && complete;
                (void)retireStaleDllTemporary();
                {
                    std::lock_guard lock(mtx_);
                    auto restoreOwned = [&](const auto& owners) {
                        for (const auto& [address, bp] : owners)
                            if (bp.ownsByte) complete = restoreCleanupByte(address, bp.orig) && complete;
                    };
                    // Installed user authority is bound to its original module
                    // lifetime. Never restore into an unobserved replacement.
                    for (const auto& [address,bp]:bps_)
                        if (bp.ownsByte && !bp.mappingRetired && softwareBreakpointBindingCurrentLocked(bp.binding))
                            complete=restoreCleanupByte(address,bp.orig)&&complete;
                    for (const auto& [address, bp] : dllTargetBps_)
                        if (bp.ownsByte && dllTargetOwnerCurrentLocked(bp.owner))
                            complete = restoreDllTargetByteLocked(address, bp) && complete;
                    restoreOwned(networkProbeBps_); restoreOwned(networkReturnBps_);
                    restoreOwned(authorizationBps_); restoreOwned(authorizationReturnBps_);
                    for (const auto& [address, bp] : traceBps_)
                        complete = restoreCleanupByte(address, bp.orig) && complete;
                    for (const auto& [address, bp] : antiTraps_)
                        complete = restoreCleanupByte(address, bp.orig) && complete;
                    if (temporary) complete = restoreCleanupByte(temporary.plan().address.value(), temporary.plan().original) && complete;
                    for (const auto& patch : antiDebugPatches_.patches()) {
                        std::vector<uint8_t> current(patch.concealed.size());
                        if (!readRemoteExact((HANDLE)hProcess_, patch.address, current.data(), current.size())) {
                            MEMORY_BASIC_INFORMATION region{};
                            const bool unmapped = VirtualQueryEx((HANDLE)hProcess_, (LPCVOID)patch.address,
                                &region, sizeof(region)) == sizeof(region) && region.State != MEM_COMMIT;
                            complete = unmapped && complete;
                        } else if (PristinePatchSet::shouldRestore(patch, current)) {
                            complete = writeRemoteExact((HANDLE)hProcess_, patch.address,
                                patch.original.data(), patch.original.size()) && complete;
                        }
                    }
                }
                for (auto& [pageBase, page] : nxSyscallPages_) {
                    if (!page.armed || page.retired) continue;
                    MEMORY_BASIC_INFORMATION mbi{};
                    if (VirtualQueryEx((HANDLE)hProcess_, reinterpret_cast<LPCVOID>(pageBase),
                                       &mbi, sizeof(mbi)) &&
                        mbi.State == MEM_COMMIT && mbi.Protect == page.demotedProtect) {
                        DWORD oldProt = 0;
                        if (VirtualProtectEx((HANDLE)hProcess_, reinterpret_cast<LPVOID>(pageBase),
                                             0x1000u, page.originalProtect, &oldProt))
                            page.armed = false;
                        else
                            complete = false;
                    } else {
                        page.armed = false;
                    }
                }
                complete = clearHardwareForCleanup() && complete;
                for (const auto& [tid, handle] : threads_) {
                    if (threadExited(tid)) continue;
                    complete = setTrapFlag(tid, false) && complete;
                }
                complete = reconcileNativeMutationState() && complete;
                // Diagnostic history can survive a verified repair; pending
                // recovery and checked postconditions decide release authority.
                (void)consumeNativeMutationFailure();
            }
        }
        if (alive && complete && !debuggerDetached && !cleanupPrepared) {
            // Remote register buffers may be referenced by target code and are
            // intentionally transferred to the target. Other allocations remain
            // owned until VirtualFreeEx succeeds.
            {
                std::lock_guard lock(hProcMtx_);
                for (auto it = remoteAllocs_.begin(); it != remoteAllocs_.end(); ) {
                    if (remoteRegisterBuffers_.count(*it) ||
                        VirtualFreeEx((HANDLE)hProcess_, (LPVOID)*it, 0, MEM_RELEASE))
                        it = remoteAllocs_.erase(it);
                    else { complete = false; ++it; }
                }
            }
            // The held event still freezes the process while explicit suspend
            // counts are released. Every failed ResumeThread retains its count.
            { std::lock_guard lock(mtx_); complete = resumeOwnedCounts(suspended_) && complete; }
            endExclusiveStep();
            complete = stepSuspensions.empty() && complete;
        }
        if (alive && complete && !cleanupPrepared) {
            if (sandboxJob && !TerminateJobObject(sandboxJob, 1)) complete = false;
            if (complete) cleanupPrepared = true;
        }
        if (complete && cleanupPrepared && heldEvent.cleanupHeld()) {
            // A debug object removal does not acknowledge an owned INT3. Mark
            // the final exception handled only after every byte, context, cache
            // and suspend-count postcondition has been verified. Target execution
            // is safe after this boundary even if native detach itself fails.
            if (!continueHeldEvent(nativeDisposition(heldEvent.disposition()),EventReleasePurpose::VerifiedCleanup)) {
                complete = false;
                recordExecutionFailure("could not acknowledge the cleaned debug event (error " +
                    std::to_string(GetLastError()) + "); Retry Detach");
            }
        }
        if (complete && !debuggerDetached) {
            // After event acknowledgement, retries only release the debug
            // attachment. Reapplying saved originals to a now-running target
            // could overwrite target changes, so cleanupPrepared is irreversible.
            debuggerDetached = DebugActiveProcessStop(pid) != FALSE;
            if (debuggerDetached) nativeDebugObjectOwned_ = false;
            if (!debuggerDetached && !targetExited()) complete = false;
            else {
                (void)heldEvent.retire(debuggerDetached?debugger_detail::HeldDebugReleaseEvidence::DebugObjectReleased:debugger_detail::HeldDebugReleaseEvidence::OriginalProcessExited);
            }
        }
        if (alive) (void)observeProcessHandleExit();
        if (!alive) {
            stepSuspensions.observedOriginalProcessExit();
            (void)heldEvent.retire(debugger_detail::HeldDebugReleaseEvidence::OriginalProcessExited);
            std::string ignored;
            (void)reconcileNativeMutations(ignored); // signaled process retires the ledger
            nativeDebugObjectOwned_ = false;
            complete = reconcileExecutionSamples();
        }
        } catch (const std::exception& error) {
            complete = false;
            reportOwnerException("cleanup attempt failed; ownership retained");
            (void)error;
        } catch (...) {
            complete = false;
            reportOwnerException("cleanup attempt failed; ownership retained");
        }
        { std::lock_guard lock(mtx_);
          commandJournal_.finishFailures({pid_, sessionGeneration_}, controlEpoch_, alive && !complete);
          commandJournal_.retire({pid_, sessionGeneration_}, controlEpoch_,
              alive && !complete ? "native cleanup failed; ownership retained" : "debugger owner retired",
              alive && !complete ? DebugRetirementBoundary::RecoveryRequired : DebugRetirementBoundary::OwnerReleased);
          activeExecutionCommand_ = 0; }
        if (complete) break;
        {
            std::unique_lock lock(mtx_);
            cleanupOnly_ = true;
            if (heldEvent.cleanupHeld()) enterPausedStateLocked();
            else state_ = DbgState::Running;
            quit_ = false;
            pendingCommand_ = {};
            detachCompletedAttempt_ = detachAttempt_;
            try {
                lastEvent_ = cleanupPrepared && !heldEvent.cleanupHeld()
                    ? "Detach failed after verified cleanup: target is running; Retry Detach to release attachment"
                    : "Detach failed: target ownership retained; Retry Detach to verify cleanup";
                if (!executionFailure_.empty()) lastEvent_ += "; " + executionFailure_;
                mutationError_ = lastEvent_;
            } catch (...) {} // failed diagnostics must not discard the held event
            ++mutationErrorRevision_;
            const uint64_t completedAttempt = detachCompletedAttempt_;
            cmdCv_.notify_all();
            // Normal callers receive a failed attempt immediately. Destruction
            // cannot abandon a joinable owner or release uncertain target state;
            // it keeps retrying until cleanup succeeds or the target exits.
            while (detachAttempt_ == completedAttempt && !targetExited() && !targetTerminating()) {
                if (destroying_) {
                    cmdCv_.wait_for(lock, std::chrono::milliseconds(250));
                    break;
                }
                cmdCv_.wait_for(lock, std::chrono::milliseconds(250));
            }
            quit_ = true;
        }
        if (alive && !heldEvent.cleanupHeld() && !debuggerDetached && !cleanupPrepared) {
            if (!hProcess_) goto ownerEventPump; // await the initial CREATE_PROCESS handle
            bool requested=traceSyncBreakRequested_.load();
            if (!requested) {
                { std::lock_guard lock(mtx_);
                  if (internalWakeRequest_!=UINT64_MAX) {
                      ++internalWakeRequest_;
                      traceSyncBreakRequested_=true;
                      requested=true;
                  } }
                if (requested && !DebugBreakProcess((HANDLE)hProcess_)) {
                    traceSyncBreakRequested_=false; requested=false;
                }
            }
            if (requested) {
                goto ownerEventPump;
            }
        }
    }
    if (sandboxJob) { CloseHandle(sandboxJob); sandboxJob = nullptr; }
    {
        std::lock_guard<std::recursive_mutex> dhlk(DbgHelpMutex());
        if (dbgHelpSessionInited_ && hProcess_) SymCleanup((HANDLE)hProcess_);
        dbgHelpSessionInited_ = false;
    }
    {
        std::lock_guard lock(mtx_);
        releaseObserverCommandsLocked(!alive);
        threadHandles_.clear(); threadList_.clear(); activeTid_ = 0;
        memoryAccessCapture_ = {}; memoryAccessPrevious_ = {}; memoryAccessStep_ = {};
        memoryAccessBreakpoint_ = {};
        retireHardwareCausesLocked();
        pausedUserBpAddr_.reset(); retireRuntimeTempBreakpointLocked();
        suspended_.clear(); pendingInstructionRewinds_.clear();
        nativeWriteRecoveryPending_ = false; // cleanup already proved repair or process exit
        cleanupOnly_ = false;
        if (state_ != DbgState::Terminated) state_ = DbgState::Detached;
        lastEvent_ = processExit_.observed ? processExitMessage(processExit_)
                   : alive ? "Detached after verified cleanup" : "Target exited";
        antiDebugStats_.active = false;
    }
    directSyscallSsns_.clear();
    nxSyscallPages_.clear();
    promotedSyscallAddrs_.clear();
    pendingNxRearms_.clear();
    antiDebugMainImageBase_ = 0;
    antiDebugMainImageSize_ = 0;
    antiDebugNtdllBase_ = 0;
    antiDebugNtdllSize_ = 0;
    antiDebugNtdllGen_ = 0;
    kiUserExceptionDispatcherVa_ = 0;
    ntdllContinueSyscallVa_ = 0;
    rtlRestoreContextVa_ = 0;
    ntdllQueryInfoProcessVa_ = 0;
    ntdllGetContextThreadVa_ = 0;
    activeExceptionMaskVa_ = 0;
    activeExceptionUnwindVa_ = 0;
    pendingKiExceptionMaskTid_ = 0;
    savedKiExceptionSlot_ = {};
    savedKiExceptionUnwindSlot_ = {};
    hasSavedKiExceptionSlot_ = false;
    hasSavedKiExceptionUnwindSlot_ = false;
    sessionIsLaunch_ = false;
    antiDebugExplorerPid_ = 0;
    pendingNtQueryObjectFilters_.clear();
    antiDebugDiagEvents_.clear();
    coreNtdllSyscallVas_.clear();
    pendingNtdllSyscallDrs_.clear();
    wow64ByteCleanDrTraps_.clear();
    pendingVirtualPatchIndices_.clear();
    lastPendingVirtualPatchCheckMs_ = 0;
    retiredNtdllSyscalls_.clear();
    injectedBreakinTids_.clear();
    for (auto& [tid, handle] : threads_) if (handle) CloseHandle((HANDLE)handle);
    threads_.clear();
    {
        std::lock_guard lock(hProcMtx_);
        if (hProcess_) { CloseHandle((HANDLE)hProcess_); hProcess_ = nullptr; }
        nativeMemoryOwner_.reset(); // failed detach retains the lease until this proven release boundary
        hProcessShared_ = nullptr; hProcessIdentity_ = {};
        remoteAllocs_.clear(); remoteRegisterBuffers_.clear();
    }

}

} // namespace ds
