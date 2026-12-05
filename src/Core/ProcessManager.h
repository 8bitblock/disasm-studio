#pragma once
//
// ProcessManager.h
// Real Win32 process enumeration, attach/detach (debug API), and memory reads.
// This is the native-process backend for the Communications + Memory tabs.
//
#include "BinaryMetadataTypes.h"
#include <cstdint>
#include <atomic>
#include <condition_variable>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace ds {

struct ProcessInfo {
    uint32_t    pid    = 0;
    uint32_t    ppid   = 0;
    std::string name;
    bool        is64   = false;  // meaningful only when bitnessKnown
    bool        canOpen = false; // had rights to open for query
    bool        bitnessKnown = false;
    uint16_t    machine = 0;     // IMAGE_FILE_MACHINE_*; zero means unknown
    uint64_t    creationTime = 0; // FILETIME identity, zero means unavailable
    uint32_t    queryError = 0;
    std::string path;
    std::string windowTitle;     // visible top-level titles, bounded
    std::string parentName;      // present only when creation times prove no PID reuse
};

bool MatchProcessFilter(const ProcessInfo& process, std::string_view query);
const char* ProcessArchitectureLabel(const ProcessInfo& process);
std::string ProcessDescription(const ProcessInfo& process);
bool SameProcessSelection(const ProcessInfo& previous, const ProcessInfo& current);
// Recheck the captured PID/creation identity immediately before an explicit action.
bool ValidateProcessSelection(const ProcessInfo& process, std::string& error);

struct ModuleInfo {
    std::string name;
    uint64_t    base = 0;
    uint64_t    size = 0;
    std::string path;
};

// Enumerates and attaches to live processes. Attach uses the Win32 debug API
// (DebugActiveProcess); memory reads use ReadProcessMemory. A real debug-event
// pump would build on pumpDebugEvent() to deliver breakpoints/single-steps.
class ProcessManager {
public:
    ~ProcessManager();

    // Worker-only bounded snapshot. Metadata failures remain explicit per row.
    std::vector<ProcessInfo> enumerate(std::string* status = nullptr,
                                       std::stop_token stop = {}) const;

    // List loaded modules for a pid (Toolhelp32 module snapshot).
    std::vector<ModuleInfo> modules(uint32_t pid) const;

    // Attach the debugger to a pid. Returns false on failure (sets lastError()).
    bool attach(uint32_t pid);
    void detach();
    bool attached() const { return attachedPid_ != 0; }
    uint32_t attachedPid() const { return attachedPid_; }

    // Read process memory into out (resized to size). Returns bytes read.
    size_t readMemory(uint64_t address, void* out, size_t size) const;
    bool   readMemory(uint64_t address, std::vector<uint8_t>& out, size_t size) const;

    // Pump one debug event (non-blocking-ish; uses a 0ms wait). Returns true if
    // an event was processed. Continues the debuggee automatically.
    bool pumpDebugEvent(std::string& eventDesc);

    const std::string& lastError() const { return lastError_; }

private:
    void   close();

    uint32_t   attachedPid_ = 0;
    void*      hProcess_    = nullptr; // HANDLE
    std::string lastError_;
};

// Reusable asynchronous catalog for process pickers. One pending refresh at most;
// callers keep the last list visible until poll() publishes a complete snapshot.
class ProcessCatalog {
public:
    ProcessCatalog();
    ~ProcessCatalog();
    void requestRefresh();
    bool poll(std::vector<ProcessInfo>& processes, std::string& status);
    bool busy() const { return busy_.load(std::memory_order_acquire); }
private:
    struct Result { std::vector<ProcessInfo> processes; std::string status; };
    void run(std::stop_token stop);
    std::mutex mutex_;
    std::condition_variable cv_;
    bool requested_ = false;
    std::optional<Result> ready_;
    std::atomic<bool> busy_{false};
    std::jthread worker_;
};

// Resolve a Windows Shell Link (.lnk) or 0-byte WindowsApps AppExecLink reparse
// stub to its backing target binary when that target exists on disk. Preserves
// `utf8Path` unchanged when the input is already a direct file or cannot be
// resolved to an existing file.
bool ResolveOpenBinaryPath(const std::string& utf8Path,
                           std::string& resolvedUtf8Out,
                           std::string* noteOut = nullptr);

// Win32 shared-file reader compatible with BinaryLoadOptions::sharedFileFallback.
// Opens files with FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE (so
// running or self-updating binaries held with DELETE share mode still open) and
// transparently follows 0-byte AppExecLink reparse stubs or .lnk shortcuts.
bool ReadWindowsFileShared(const std::string& utf8Path,
                           uint64_t maxBytes,
                           size_t readChunkBytes,
                           const std::function<bool()>& cancelled,
                           std::vector<uint8_t>& bytesOut,
                           std::string& resolvedUtf8PathOut,
                           BinaryLoadError& errorOut,
                           std::string& errorTextOut);

struct InstalledAppInfo {
    std::string displayName;
    std::string exeName;
    std::string path;
    std::string source;       // Running, LocalAppData, Start Menu, Desktop, Registry
    std::string windowTitle;
    uint32_t    pid = 0;
    uint64_t    creationTime = 0;
    bool        running = false;
    bool        is64 = false;
    bool        bitnessKnown = false;
};

bool MatchInstalledAppFilter(const InstalledAppInfo& app, std::string_view query);
std::vector<InstalledAppInfo> EnumerateInstalledAndRunningApps(
    std::string* status = nullptr,
    std::stop_token stop = {});

class InstalledAppCatalog {
public:
    InstalledAppCatalog();
    ~InstalledAppCatalog();
    void requestRefresh();
    bool poll(std::vector<InstalledAppInfo>& apps, std::string& status);
    bool busy() const { return busy_.load(std::memory_order_acquire); }
private:
    struct Result { std::vector<InstalledAppInfo> apps; std::string status; };
    void run(std::stop_token stop);
    std::mutex mutex_;
    std::condition_variable cv_;
    bool requested_ = false;
    std::optional<Result> ready_;
    std::atomic<bool> busy_{false};
    std::jthread worker_;
};

} // namespace ds
