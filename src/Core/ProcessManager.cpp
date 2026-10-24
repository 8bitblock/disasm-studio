#include "ProcessManager.h"

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace ds {

static std::string narrow(const wchar_t* w) {
    if (!w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s.data(), n, nullptr, nullptr);
    s.resize(n - 1);
    return s;
}

namespace {
uint64_t processCreation(HANDLE process) {
    FILETIME creation{}, exit{}, kernel{}, user{};
    return GetProcessTimes(process, &creation, &exit, &kernel, &user)
        ? (uint64_t{creation.dwHighDateTime} << 32) | creation.dwLowDateTime : 0;
}
bool containsFolded(std::string_view text, std::string_view needle) {
    return std::search(text.begin(), text.end(), needle.begin(), needle.end(),
        [](unsigned char a, unsigned char b) { return std::tolower(a) == std::tolower(b); }) != text.end();
}
struct WindowInventory {
    std::unordered_map<uint32_t, ProcessInfo*> rows;
    std::stop_token stop;
    size_t visited = 0;
    bool capped = false;
};
BOOL CALLBACK collectWindow(HWND window, LPARAM param) {
    auto& inventory = *reinterpret_cast<WindowInventory*>(param);
    if (inventory.stop.stop_requested()) return FALSE;
    if (++inventory.visited > 8192) { inventory.capped = true; return FALSE; }
    if (!IsWindowVisible(window)) return TRUE;
    DWORD pid = 0; GetWindowThreadProcessId(window, &pid);
    const auto found = inventory.rows.find(pid);
    if (found == inventory.rows.end() || found->second->windowTitle.size() >= 1024) return TRUE;
    wchar_t title[512]{};
    if (pid == GetCurrentProcessId()) {
        // GetWindowText sends WM_GETTEXT to same-process windows. Bound that
        // case so a closing UI cannot deadlock while joining this worker.
        DWORD_PTR count = 0;
        if (!SendMessageTimeoutW(window, WM_GETTEXT, std::size(title), reinterpret_cast<LPARAM>(title),
                SMTO_ABORTIFHUNG | SMTO_BLOCK, 25, &count) || !count) return TRUE;
    } else if (!GetWindowTextW(window, title, static_cast<int>(std::size(title)))) return TRUE;
    auto& row = *found->second;
    title[std::size(title) - 1] = 0;
    const std::string text = narrow(title);
    if (!text.empty() && row.windowTitle.find(text) == std::string::npos) {
        if (!row.windowTitle.empty()) row.windowTitle.append(" | ", (std::min)(size_t{3}, 1024 - row.windowTitle.size()));
        row.windowTitle += text.substr(0, 1024 - row.windowTitle.size());
    }
    return TRUE;
}
}

bool MatchProcessFilter(const ProcessInfo& process, std::string_view query) {
    // Every whitespace-delimited term must occur in one real metadata field.
    // Searching "Peggle" therefore finds both a launcher and its game child.
    const std::string pid = std::to_string(process.pid);
    const std::string parentPid = process.ppid ? std::to_string(process.ppid) : std::string();
    size_t start = 0;
    while (start < query.size()) {
        while (start < query.size() && std::isspace(static_cast<unsigned char>(query[start]))) ++start;
        size_t end = start;
        while (end < query.size() && !std::isspace(static_cast<unsigned char>(query[end]))) ++end;
        if (end == start) break;
        const auto term = query.substr(start, end - start);
        if (!containsFolded(process.name, term) && !containsFolded(process.path, term) &&
            !containsFolded(process.windowTitle, term) && !containsFolded(process.parentName, term) &&
            !containsFolded(pid, term) && !containsFolded(parentPid, term)) return false;
        start = end;
    }
    return true;
}

const char* ProcessArchitectureLabel(const ProcessInfo& process) {
    if (!process.bitnessKnown) return "Unknown";
    switch (process.machine) {
        case IMAGE_FILE_MACHINE_I386: return "x86";
        case IMAGE_FILE_MACHINE_AMD64: return "x64";
        case IMAGE_FILE_MACHINE_ARMNT: return "ARM32";
        case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
        default: return process.is64 ? "64-bit" : "32-bit";
    }
}

std::string ProcessDescription(const ProcessInfo& process) {
    std::string text = process.name + " (PID " + std::to_string(process.pid) + ")";
    text += "\nWindow: " + (process.windowTitle.empty() ? std::string("No visible title reported") : process.windowTitle);
    text += "\nPath: " + (process.path.empty() ? std::string("Unavailable") : process.path);
    if (process.ppid) text += "\nParent PID " + std::to_string(process.ppid) +
        (process.parentName.empty() ? " (identity unavailable)" : " - " + process.parentName);
    text += "\nArchitecture: "; text += ProcessArchitectureLabel(process);
    text += process.canOpen ? "\nQuery access only; debugger/memory access is checked on use."
                           : "\nQuery unavailable (Windows error " + std::to_string(process.queryError) + ").";
    return text;
}

bool SameProcessSelection(const ProcessInfo& previous, const ProcessInfo& current) {
    return previous.pid && previous.pid == current.pid && previous.creationTime &&
        previous.creationTime == current.creationTime;
}

bool ValidateProcessSelection(const ProcessInfo& process, std::string& error) {
    error.clear();
    if (!process.pid || !process.creationTime) {
        error = "Process identity is unavailable. Refresh the list and select an accessible process."; return false;
    }
    HANDLE handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, process.pid);
    if (!handle) { error = "Selected process cannot be queried (Windows error " + std::to_string(GetLastError()) + "). Refresh the list."; return false; }
    const uint64_t creation = processCreation(handle);
    DWORD exitCode = 0;
    const bool active = GetExitCodeProcess(handle, &exitCode) && exitCode == STILL_ACTIVE;
    CloseHandle(handle);
    if (!active || creation != process.creationTime) {
        error = "Selected process exited or its PID was reused. Refresh the list and select the current game."; return false;
    }
    return true;
}

ProcessManager::~ProcessManager() { detach(); }

void ProcessManager::close() {
    if (hProcess_) { CloseHandle((HANDLE)hProcess_); hProcess_ = nullptr; }
}

std::vector<ProcessInfo> ProcessManager::enumerate(std::string* status, std::stop_token stop) const {
    std::vector<ProcessInfo> out;
    if (status) status->clear();
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) {
        if (status) *status = "Process snapshot failed (Windows error " + std::to_string(GetLastError()) + ").";
        return out;
    }
    using IsWow64Process2Fn = BOOL(WINAPI*)(HANDLE, USHORT*, USHORT*);
    const auto queryMachine = reinterpret_cast<IsWow64Process2Fn>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "IsWow64Process2"));
    SYSTEM_INFO native{}; GetNativeSystemInfo(&native);
    std::vector<wchar_t> path(32768);

    PROCESSENTRY32W pe{}; pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (stop.stop_requested()) break;
            if (out.size() >= 16384) { if (status) *status = "Partial process list: 16,384-process limit reached."; break; }
            ProcessInfo p;
            p.pid  = pe.th32ProcessID;
            p.ppid = pe.th32ParentProcessID;
            p.name = narrow(pe.szExeFile);

            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, p.pid);
            if (h) {
                p.canOpen = true;
                p.creationTime = processCreation(h);
                DWORD length = static_cast<DWORD>(path.size());
                if (QueryFullProcessImageNameW(h, 0, path.data(), &length)) {
                    path[(std::min)(static_cast<size_t>(length), path.size() - 1)] = 0;
                    p.path = narrow(path.data());
                }
                USHORT processMachine = 0, nativeMachine = 0;
                if (queryMachine && queryMachine(h, &processMachine, &nativeMachine)) {
                    p.machine = processMachine ? processMachine : nativeMachine;
                    p.is64 = p.machine == IMAGE_FILE_MACHINE_AMD64 || p.machine == IMAGE_FILE_MACHINE_ARM64;
                    p.bitnessKnown = p.machine == IMAGE_FILE_MACHINE_I386 || p.machine == IMAGE_FILE_MACHINE_ARMNT || p.is64;
                } else {
                    BOOL wow64 = FALSE;
                    if (IsWow64Process(h, &wow64)) {
                        if (wow64 || native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL) p.machine = IMAGE_FILE_MACHINE_I386;
                        else if (native.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64) p.machine = IMAGE_FILE_MACHINE_AMD64;
                        // The legacy API cannot distinguish ARM64 emulation.
                        p.bitnessKnown = p.machine != 0;
                        p.is64 = p.machine == IMAGE_FILE_MACHINE_AMD64;
                    }
                }
                CloseHandle(h);
            } else p.queryError = GetLastError();
            out.push_back(std::move(p));
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    WindowInventory windows; windows.stop = stop;
    for (auto& process : out) windows.rows.emplace(process.pid, &process);
    for (auto& process : out) {
        const auto parent = windows.rows.find(process.ppid);
        if (parent != windows.rows.end() && parent->second != &process && process.creationTime &&
            parent->second->creationTime && parent->second->creationTime <= process.creationTime)
            process.parentName = parent->second->name;
    }
    if (!stop.stop_requested()) EnumWindows(collectWindow, reinterpret_cast<LPARAM>(&windows));
    if (windows.capped && status) *status += " Window titles are partial (8,192-window limit).";
    std::sort(out.begin(), out.end(), [](const ProcessInfo& a, const ProcessInfo& b) {
        if (a.windowTitle.empty() != b.windowTitle.empty()) return !a.windowTitle.empty();
        const int nameOrder = _stricmp(a.name.c_str(), b.name.c_str());
        return nameOrder ? nameOrder < 0 : a.pid < b.pid;
    });
    return out;
}

ProcessCatalog::ProcessCatalog() : worker_([this](std::stop_token stop) { run(stop); }) {}
ProcessCatalog::~ProcessCatalog() { worker_.request_stop(); cv_.notify_all(); }
void ProcessCatalog::requestRefresh() {
    std::lock_guard lock(mutex_);
    if (busy_.load(std::memory_order_acquire)) return;
    ready_.reset(); requested_ = true; busy_.store(true, std::memory_order_release); cv_.notify_one();
}
bool ProcessCatalog::poll(std::vector<ProcessInfo>& processes, std::string& status) {
    std::lock_guard lock(mutex_);
    if (!ready_) return false;
    processes = std::move(ready_->processes); status = std::move(ready_->status); ready_.reset();
    return true;
}
void ProcessCatalog::run(std::stop_token stop) {
    for (;;) {
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return requested_ || stop.stop_requested(); });
            if (stop.stop_requested()) return;
            requested_ = false;
        }
        Result result;
        try { result.processes = ProcessManager().enumerate(&result.status, stop); }
        catch (const std::exception& error) { result.status = std::string("Process refresh failed: ") + error.what(); }
        catch (...) { result.status = "Process refresh failed."; }
        if (stop.stop_requested()) return;
        std::lock_guard lock(mutex_);
        ready_ = std::move(result); busy_.store(false, std::memory_order_release);
    }
}

std::vector<ModuleInfo> ProcessManager::modules(uint32_t pid) const {
    std::vector<ModuleInfo> out;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
    if (snap == INVALID_HANDLE_VALUE) return out;

    MODULEENTRY32W me{}; me.dwSize = sizeof(me);
    if (Module32FirstW(snap, &me)) {
        do {
            ModuleInfo m;
            m.name = narrow(me.szModule);
            m.path = narrow(me.szExePath);
            m.base = (uint64_t)me.modBaseAddr;
            m.size = me.modBaseSize;
            out.push_back(std::move(m));
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
    return out;
}

bool ProcessManager::attach(uint32_t pid) {
    detach();
    if (!DebugActiveProcess(pid)) {
        lastError_ = "DebugActiveProcess failed (err " + std::to_string(GetLastError()) +
                     ") - try running as Administrator.";
        return false;
    }
    // Don't kill the debuggee when we detach/exit.
    DebugSetProcessKillOnExit(FALSE);

    HANDLE h = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!h) {
        lastError_ = "OpenProcess failed (err " + std::to_string(GetLastError()) + ").";
        DebugActiveProcessStop(pid);
        return false;
    }
    hProcess_   = h;
    attachedPid_ = pid;
    lastError_.clear();
    return true;
}

void ProcessManager::detach() {
    if (attachedPid_) {
        DebugActiveProcessStop(attachedPid_);
        attachedPid_ = 0;
    }
    close();
}

size_t ProcessManager::readMemory(uint64_t address, void* out, size_t size) const {
    if (!hProcess_) return 0;
    SIZE_T read = 0;
    if (!ReadProcessMemory((HANDLE)hProcess_, (LPCVOID)address, out, size, &read))
        return (size_t)read;
    return (size_t)read;
}

bool ProcessManager::readMemory(uint64_t address, std::vector<uint8_t>& out, size_t size) const {
    out.assign(size, 0);
    size_t n = readMemory(address, out.data(), size);
    out.resize(n);
    return n > 0;
}

bool ProcessManager::pumpDebugEvent(std::string& eventDesc) {
    if (!attachedPid_) return false;
    DEBUG_EVENT ev{};
    if (!WaitForDebugEvent(&ev, 0)) return false;

    switch (ev.dwDebugEventCode) {
        case CREATE_PROCESS_DEBUG_EVENT:
            eventDesc = "process created";
            // This passive pump keeps none of the handles the debug API hands us, so
            // close them here — otherwise a process/thread/file kernel handle leaks per
            // create-process event (our own ReadProcessMemory handle is separate).
            if (ev.u.CreateProcessInfo.hFile)    CloseHandle(ev.u.CreateProcessInfo.hFile);
            if (ev.u.CreateProcessInfo.hThread)  CloseHandle(ev.u.CreateProcessInfo.hThread);
            if (ev.u.CreateProcessInfo.hProcess) CloseHandle(ev.u.CreateProcessInfo.hProcess);
            break;
        case EXIT_PROCESS_DEBUG_EVENT:   eventDesc = "process exited";  break;
        case CREATE_THREAD_DEBUG_EVENT:
            eventDesc = "thread created";
            if (ev.u.CreateThread.hThread) CloseHandle(ev.u.CreateThread.hThread);   // leaked per thread create otherwise
            break;
        case EXIT_THREAD_DEBUG_EVENT:    eventDesc = "thread exited";   break;
        case LOAD_DLL_DEBUG_EVENT:
            eventDesc = "dll loaded";
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);   // leaked per DLL load otherwise
            break;
        case UNLOAD_DLL_DEBUG_EVENT:     eventDesc = "dll unloaded";    break;
        case OUTPUT_DEBUG_STRING_EVENT:  eventDesc = "debug string";    break;
        case EXCEPTION_DEBUG_EVENT: {
            DWORD code = ev.u.Exception.ExceptionRecord.ExceptionCode;
            eventDesc = (code == EXCEPTION_BREAKPOINT)      ? "breakpoint"
                      : (code == EXCEPTION_SINGLE_STEP)     ? "single step"
                      : ("exception 0x" + [](DWORD c){ char b[16]; sprintf_s(b,"%08X",c); return std::string(b); }(code));
            break;
        }
        default: eventDesc = "event"; break;
    }
    ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    return true;
}

} // namespace ds
