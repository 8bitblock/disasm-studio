#include "ProcessManager.h"
#include "WindowsPrivilege.h"

#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <winioctl.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <limits>
#include <new>
#include <unordered_map>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "uuid.lib")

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
    (void)EnableCurrentProcessDebugPrivilege();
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
    (void)EnableCurrentProcessDebugPrivilege();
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

namespace {

bool wideFromUtf8Strict(std::string_view utf8, std::wstring& wide) {
    wide.clear();
    if (utf8.empty()) return false;
    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) return false;
    wide.assign(static_cast<size_t>(needed), L'\0');
    return MultiByteToWideChar(
               CP_UTF8, MB_ERR_INVALID_CHARS,
               utf8.data(), static_cast<int>(utf8.size()),
               wide.data(), needed) == needed;
}

std::wstring expandEnvWide(const std::wstring& input) {
    if (input.find(L'%') == std::wstring::npos) return input;
    const DWORD needed = ExpandEnvironmentStringsW(input.c_str(), nullptr, 0);
    if (needed == 0 || needed > 32768) return input;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const DWORD written = ExpandEnvironmentStringsW(input.c_str(), out.data(), needed);
    if (written == 0 || written > needed) return input;
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

bool existingFileWide(const std::wstring& path) {
    if (path.empty()) return false;
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool endsWithFolded(std::string_view s, std::string_view suffix) {
    if (s.size() < suffix.size()) return false;
    const size_t base = s.size() - suffix.size();
    for (size_t i = 0; i < suffix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(s[base + i])) !=
            std::tolower(static_cast<unsigned char>(suffix[i])))
            return false;
    }
    return true;
}

uint16_t readLe16(const uint8_t* p) {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t readLe32(const uint8_t* p) {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

std::wstring wideFromAnsi(const char* s, size_t maxBytes) {
    size_t len = 0;
    while (len < maxBytes && s[len] != '\0') ++len;
    if (len == 0) return {};
    const int needed = MultiByteToWideChar(CP_ACP, 0, s, static_cast<int>(len), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring out(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(CP_ACP, 0, s, static_cast<int>(len), out.data(), needed);
    return out;
}

std::wstring wideFromUnalignedUtf16(const uint8_t* bytes, size_t maxBytes) {
    std::wstring out;
    for (size_t off = 0; off + 1 < maxBytes; off += 2) {
        const wchar_t ch = static_cast<wchar_t>(readLe16(bytes + off));
        if (ch == L'\0') break;
        out.push_back(ch);
    }
    return out;
}

bool skipShellLinkStringData(const std::vector<uint8_t>& buf, size_t& pos, bool unicode) {
    if (pos + 2 > buf.size()) return false;
    const size_t chars = readLe16(buf.data() + pos);
    pos += 2;
    const size_t bytes = unicode ? chars * 2 : chars;
    if (bytes > buf.size() - pos) return false;
    pos += bytes;
    return true;
}

bool readShellLinkStringData(const std::vector<uint8_t>& buf, size_t& pos, bool unicode,
                             std::wstring& out) {
    out.clear();
    if (pos + 2 > buf.size()) return false;
    const size_t chars = readLe16(buf.data() + pos);
    pos += 2;
    const size_t bytes = unicode ? chars * 2 : chars;
    if (bytes > buf.size() - pos) return false;
    if (unicode) {
        out.reserve(chars);
        for (size_t i = 0; i < chars; ++i)
            out.push_back(static_cast<wchar_t>(readLe16(buf.data() + pos + i * 2)));
    } else {
        out = wideFromAnsi(reinterpret_cast<const char*>(buf.data() + pos), bytes);
    }
    pos += bytes;
    return true;
}

// Pure bounded [MS-SHLLINK] parser with optional COM IShellLinkW fallback.
bool resolveShellLinkTargetWide(const std::wstring& lnkPath, std::wstring& targetOut) {
    targetOut.clear();
    HANDLE h = CreateFileW(
        lnkPath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        LARGE_INTEGER size{};
        std::vector<uint8_t> buf;
        if (GetFileSizeEx(h, &size) && size.QuadPart >= 0x4C && size.QuadPart <= 1024 * 1024) {
            buf.resize(static_cast<size_t>(size.QuadPart));
            DWORD got = 0;
            if (!ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &got, nullptr) ||
                got != buf.size()) {
                buf.clear();
            }
        }
        CloseHandle(h);

        static constexpr uint8_t kShellLinkClsid[16] = {
            0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
            0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46
        };
        if (buf.size() >= 0x4C && readLe32(buf.data()) == 0x4Cu &&
            std::memcmp(buf.data() + 4, kShellLinkClsid, sizeof(kShellLinkClsid)) == 0) {
            const uint32_t flags = readLe32(buf.data() + 0x14);
            const bool hasIdList       = (flags & 0x00000001u) != 0;
            const bool hasLinkInfo     = (flags & 0x00000002u) != 0;
            const bool hasName         = (flags & 0x00000004u) != 0;
            const bool hasRelativePath = (flags & 0x00000008u) != 0;
            const bool hasWorkingDir   = (flags & 0x00000010u) != 0;
            const bool hasArguments    = (flags & 0x00000020u) != 0;
            const bool hasIconLocation = (flags & 0x00000040u) != 0;
            const bool isUnicode       = (flags & 0x00000080u) != 0;

            size_t pos = 0x4C;
            bool ok = true;
            if (hasIdList) {
                if (pos + 2 > buf.size()) ok = false;
                else {
                    const uint16_t idSize = readLe16(buf.data() + pos);
                    pos += 2;
                    if (idSize > buf.size() - pos) ok = false;
                    else pos += idSize;
                }
            }

            std::wstring linkInfoTarget;
            if (ok && hasLinkInfo) {
                if (pos + 0x1C > buf.size()) {
                    ok = false;
                } else {
                    const uint32_t infoSize = readLe32(buf.data() + pos);
                    const uint32_t infoHdrSize = readLe32(buf.data() + pos + 4);
                    const uint32_t infoFlags = readLe32(buf.data() + pos + 8);
                    if (infoSize < 0x1Cu || infoHdrSize < 0x1Cu || infoSize > buf.size() - pos) {
                        ok = false;
                    } else {
                        if ((infoFlags & 0x01u) != 0) {
                            const uint32_t baseOff = readLe32(buf.data() + pos + 16);
                            const uint32_t suffixOff = readLe32(buf.data() + pos + 24);
                            const uint32_t baseOffW = infoHdrSize >= 0x24u ? readLe32(buf.data() + pos + 28) : 0u;
                            const uint32_t suffixOffW = infoHdrSize >= 0x24u ? readLe32(buf.data() + pos + 32) : 0u;
                            if (baseOffW > 0 && baseOffW < infoSize) {
                                linkInfoTarget = wideFromUnalignedUtf16(
                                    buf.data() + pos + baseOffW, infoSize - baseOffW);
                                if (suffixOffW > 0 && suffixOffW < infoSize) {
                                    linkInfoTarget += wideFromUnalignedUtf16(
                                        buf.data() + pos + suffixOffW, infoSize - suffixOffW);
                                }
                            } else if (baseOff > 0 && baseOff < infoSize) {
                                linkInfoTarget = wideFromAnsi(
                                    reinterpret_cast<const char*>(buf.data() + pos + baseOff),
                                    infoSize - baseOff);
                                if (suffixOff > 0 && suffixOff < infoSize) {
                                    linkInfoTarget += wideFromAnsi(
                                        reinterpret_cast<const char*>(buf.data() + pos + suffixOff),
                                        infoSize - suffixOff);
                                }
                            }
                        }
                        pos += infoSize;
                    }
                }
            }

            std::wstring relativeTarget;
            if (ok && hasName) ok = skipShellLinkStringData(buf, pos, isUnicode);
            if (ok && hasRelativePath) ok = readShellLinkStringData(buf, pos, isUnicode, relativeTarget);
            if (ok && hasWorkingDir) ok = skipShellLinkStringData(buf, pos, isUnicode);
            if (ok && hasArguments) ok = skipShellLinkStringData(buf, pos, isUnicode);
            if (ok && hasIconLocation) ok = skipShellLinkStringData(buf, pos, isUnicode);

            std::wstring envTarget;
            while (ok && pos + 8 <= buf.size()) {
                const uint32_t blockSize = readLe32(buf.data() + pos);
                if (blockSize < 4) break;
                if (blockSize < 8 || blockSize > buf.size() - pos) break;
                const uint32_t sig = readLe32(buf.data() + pos + 4);
                if (sig == 0xA0000001u && blockSize >= 0x00000314u) {
                    envTarget = wideFromUnalignedUtf16(buf.data() + pos + 268, 520);
                    if (envTarget.empty()) {
                        envTarget = wideFromAnsi(
                            reinterpret_cast<const char*>(buf.data() + pos + 8), 260);
                    }
                }
                pos += blockSize;
            }

            if (!envTarget.empty()) {
                const std::wstring expanded = expandEnvWide(envTarget);
                if (existingFileWide(expanded)) {
                    targetOut = expanded;
                    return true;
                }
            }
            if (!linkInfoTarget.empty()) {
                const std::wstring expanded = expandEnvWide(linkInfoTarget);
                if (existingFileWide(expanded)) {
                    targetOut = expanded;
                    return true;
                }
            }
            if (!relativeTarget.empty()) {
                std::error_code ec;
                const auto combined = (std::filesystem::path(lnkPath).parent_path() /
                                       std::filesystem::path(expandEnvWide(relativeTarget)))
                                          .lexically_normal();
                if (existingFileWide(combined.wstring())) {
                    targetOut = combined.wstring();
                    return true;
                }
            }
        }
    }

    // Fallback to COM IShellLinkW (handles MSI/advertised or IDList-only links).
    const HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    const bool mustUninit = SUCCEEDED(coHr);
    bool resolved = false;
    IShellLinkW* shellLink = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                   IID_IShellLinkW, reinterpret_cast<void**>(&shellLink))) &&
        shellLink) {
        IPersistFile* persist = nullptr;
        if (SUCCEEDED(shellLink->QueryInterface(IID_IPersistFile,
                                                reinterpret_cast<void**>(&persist))) &&
            persist) {
            if (SUCCEEDED(persist->Load(lnkPath.c_str(), STGM_READ))) {
                (void)shellLink->Resolve(nullptr,
                    SLR_NO_UI | SLR_NOSEARCH | SLR_NOTRACK | (100u << 16));
                wchar_t gotPath[MAX_PATH * 4]{};
                if (SUCCEEDED(shellLink->GetPath(gotPath, static_cast<int>(std::size(gotPath)),
                                                 nullptr, SLGP_RAWPATH)) &&
                    gotPath[0] != L'\0') {
                    const std::wstring expanded = expandEnvWide(gotPath);
                    if (existingFileWide(expanded)) {
                        targetOut = expanded;
                        resolved = true;
                    }
                }
            }
            persist->Release();
        }
        shellLink->Release();
    }
    if (mustUninit) CoUninitialize();
    return resolved;
}

// Resolves Windows 10/11 AppExecLink (0x8000001B) 0-byte reparse points in
// %LOCALAPPDATA%\Microsoft\WindowsApps to their real target executable.
bool resolveAppExecLinkWide(const std::wstring& stubPath, std::wstring& targetOut) {
    targetOut.clear();
    const DWORD attrs = GetFileAttributesW(stubPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
        return false;

    HANDLE h = CreateFileW(
        stubPath.c_str(), 0,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    std::vector<uint8_t> buffer(16384, 0);
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(
        h, FSCTL_GET_REPARSE_POINT, nullptr, 0,
        buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr);
    CloseHandle(h);
    if (!ok || returned < 12) return false;

    const uint32_t tag = readLe32(buffer.data());
    const uint16_t dataLen = readLe16(buffer.data() + 4);
    if (tag != 0x8000001Bu) return false; // IO_REPARSE_TAG_APPEXECLINK
    const size_t totalBytes = (std::min)(static_cast<size_t>(returned),
                                         static_cast<size_t>(8) + dataLen);
    if (totalBytes <= 12) return false;

    // Payload at +8: uint32_t version, followed by NUL-terminated UTF-16LE strings:
    // [0] Package ID, [1] AppUserModelID, [2] Target executable path.
    size_t off = 12;
    int stringIndex = 0;
    while (off + 1 < totalBytes) {
        std::wstring current;
        while (off + 1 < totalBytes) {
            const wchar_t ch = static_cast<wchar_t>(readLe16(buffer.data() + off));
            off += 2;
            if (ch == L'\0') break;
            current.push_back(ch);
        }
        if (stringIndex == 2) {
            const std::wstring expanded = expandEnvWide(current);
            if (existingFileWide(expanded)) {
                targetOut = expanded;
                return true;
            }
            return false;
        }
        ++stringIndex;
    }
    return false;
}

std::wstring normalizePathKeyWide(const std::wstring& path) {
    if (path.empty()) return {};
    std::vector<wchar_t> full(32768, L'\0');
    const DWORD n = GetFullPathNameW(path.c_str(), static_cast<DWORD>(full.size()),
                                     full.data(), nullptr);
    std::wstring key = (n > 0 && n < full.size()) ? std::wstring(full.data(), n) : path;
    for (wchar_t& ch : key) {
        if (ch == L'/') ch = L'\\';
    }
    if (!key.empty())
        CharLowerBuffW(key.data(), static_cast<DWORD>(key.size()));
    return key;
}

std::string leafNameUtf8(const std::string& path) {
    const size_t s = path.find_last_of("/\\");
    return s == std::string::npos ? path : path.substr(s + 1);
}

std::string stemNameUtf8(const std::string& leaf) {
    const size_t dot = leaf.find_last_of('.');
    return (dot == std::string::npos || dot == 0) ? leaf : leaf.substr(0, dot);
}

bool startsWithFolded(std::string_view text, std::string_view prefix) {
    if (text.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(text[i])) !=
            std::tolower(static_cast<unsigned char>(prefix[i])))
            return false;
    }
    return true;
}

bool isIgnoredHelperExe(std::string_view leaf) {
    return startsWithFolded(leaf, "unins") ||
           containsFolded(leaf, "uninstall") ||
           containsFolded(leaf, "vc_redist") ||
           containsFolded(leaf, "crashpad_handler") ||
           containsFolded(leaf, "unitycrashhandler") ||
           endsWithFolded(leaf, "squirrel.exe") ||
           (leaf.size() == 10 && containsFolded(leaf, "update.exe"));
}

} // namespace

bool ResolveOpenBinaryPath(const std::string& utf8Path,
                           std::string& resolvedUtf8Out,
                           std::string* noteOut) {
    if (noteOut) noteOut->clear();
    resolvedUtf8Out = utf8Path;
    std::wstring wide;
    if (!wideFromUtf8Strict(utf8Path, wide)) return false;

    std::wstring resolvedWide;
    if (endsWithFolded(utf8Path, ".lnk") && resolveShellLinkTargetWide(wide, resolvedWide)) {
        // A shortcut may itself point to an AppExecLink alias.
        std::wstring aliasTarget;
        if (resolveAppExecLinkWide(resolvedWide, aliasTarget))
            resolvedWide = std::move(aliasTarget);
        const std::string out = narrow(resolvedWide.c_str());
        if (!out.empty()) {
            resolvedUtf8Out = out;
            if (noteOut) *noteOut = "Resolved Windows shortcut (.lnk) to target executable.";
            return true;
        }
    }

    if (resolveAppExecLinkWide(wide, resolvedWide)) {
        const std::string out = narrow(resolvedWide.c_str());
        if (!out.empty()) {
            resolvedUtf8Out = out;
            if (noteOut) *noteOut = "Resolved Windows AppExecLink stub to backing executable.";
            return true;
        }
    }
    return false;
}

bool ReadWindowsFileShared(const std::string& utf8Path,
                           uint64_t maxBytes,
                           size_t readChunkBytes,
                           const std::function<bool()>& cancelled,
                           std::vector<uint8_t>& bytesOut,
                           std::string& resolvedUtf8PathOut,
                           BinaryLoadError& errorOut,
                           std::string& errorTextOut) {
    bytesOut.clear();
    errorOut = BinaryLoadError::None;
    errorTextOut.clear();
    (void)ResolveOpenBinaryPath(utf8Path, resolvedUtf8PathOut);

    if (cancelled && cancelled()) {
        errorOut = BinaryLoadError::Cancelled;
        errorTextOut = "Binary load cancelled.";
        return false;
    }

    std::wstring widePath;
    if (!wideFromUtf8Strict(resolvedUtf8PathOut, widePath)) {
        errorOut = BinaryLoadError::OpenFailed;
        errorTextOut = "File path is not valid UTF-8.";
        return false;
    }

    HANDLE h = CreateFileW(
        widePath.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        const DWORD err = GetLastError();
        errorOut = BinaryLoadError::OpenFailed;
        if (err == ERROR_ACCESS_DENIED) {
            errorTextOut = IsCurrentProcessElevated()
                ? "Access denied while opening the file (Windows error 5)."
                : "Access denied while opening the file (Windows error 5). Try Debug > Restart as Administrator.";
        } else if (err == ERROR_SHARING_VIOLATION) {
            errorTextOut = "The file is locked exclusively without read sharing by another process (Windows error 32).";
        } else if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) {
            errorTextOut = "The specified file path does not exist (Windows error " + std::to_string(err) + ").";
        } else {
            errorTextOut = "Could not open file (Windows error " + std::to_string(err) + ").";
        }
        return false;
    }

    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(h, &fileSize)) {
        const DWORD err = GetLastError();
        CloseHandle(h);
        errorOut = BinaryLoadError::ReadFailed;
        errorTextOut = "Could not query file size (Windows error " + std::to_string(err) + ").";
        return false;
    }
    if (fileSize.QuadPart <= 0) {
        CloseHandle(h);
        errorOut = BinaryLoadError::EmptyFile;
        errorTextOut = "File is empty (0 bytes).";
        return false;
    }
    const uint64_t totalSize = static_cast<uint64_t>(fileSize.QuadPart);
    if (totalSize > maxBytes || totalSize > static_cast<uint64_t>((std::numeric_limits<size_t>::max)())) {
        CloseHandle(h);
        errorOut = BinaryLoadError::FileTooLarge;
        char msg[160]{};
        std::snprintf(msg, sizeof(msg),
                      "File is %.1f MiB, exceeding the %.1f MiB structured-load limit.",
                      static_cast<double>(totalSize) / (1024.0 * 1024.0),
                      static_cast<double>(maxBytes) / (1024.0 * 1024.0));
        errorTextOut = msg;
        return false;
    }

    try {
        bytesOut.resize(static_cast<size_t>(totalSize));
    } catch (const std::bad_alloc&) {
        CloseHandle(h);
        errorOut = BinaryLoadError::AllocationFailed;
        errorTextOut = "Could not allocate memory for the file image.";
        return false;
    }

    const size_t chunk = (std::min)(
        readChunkBytes ? readChunkBytes : (4ull * 1024ull * 1024ull),
        static_cast<size_t>(64ull * 1024ull * 1024ull));
    size_t offset = 0;
    while (offset < bytesOut.size()) {
        if (cancelled && cancelled()) {
            CloseHandle(h);
            bytesOut.clear();
            errorOut = BinaryLoadError::Cancelled;
            errorTextOut = "Binary load cancelled.";
            return false;
        }
        const DWORD want = static_cast<DWORD>((std::min)(chunk, bytesOut.size() - offset));
        DWORD got = 0;
        if (!ReadFile(h, bytesOut.data() + offset, want, &got, nullptr) || got == 0) {
            const DWORD err = GetLastError();
            CloseHandle(h);
            bytesOut.clear();
            errorOut = BinaryLoadError::ReadFailed;
            errorTextOut = "File read failed after " + std::to_string(offset) +
                           " bytes (Windows error " + std::to_string(err) + ").";
            return false;
        }
        offset += got;
    }
    CloseHandle(h);
    return true;
}

bool MatchInstalledAppFilter(const InstalledAppInfo& app, std::string_view query) {
    const std::string pid = app.pid ? std::to_string(app.pid) : std::string();
    size_t start = 0;
    while (start < query.size()) {
        while (start < query.size() && std::isspace(static_cast<unsigned char>(query[start]))) ++start;
        size_t end = start;
        while (end < query.size() && !std::isspace(static_cast<unsigned char>(query[end]))) ++end;
        if (end == start) break;
        const auto term = query.substr(start, end - start);
        if (!containsFolded(app.displayName, term) &&
            !containsFolded(app.exeName, term) &&
            !containsFolded(app.path, term) &&
            !containsFolded(app.source, term) &&
            !containsFolded(app.windowTitle, term) &&
            (pid.empty() || !containsFolded(pid, term))) {
            return false;
        }
        start = end;
    }
    return true;
}

std::vector<InstalledAppInfo> EnumerateInstalledAndRunningApps(
    std::string* status, std::stop_token stop) {
    if (status) status->clear();
    std::vector<InstalledAppInfo> apps;
    std::unordered_map<std::wstring, size_t> indexByKey;

    auto upsertApp = [&](InstalledAppInfo candidate) {
        if (candidate.path.empty()) return;
        std::wstring widePath;
        if (!wideFromUtf8Strict(candidate.path, widePath)) return;
        const std::wstring key = normalizePathKeyWide(widePath);
        if (key.empty()) return;
        if (candidate.exeName.empty())
            candidate.exeName = leafNameUtf8(candidate.path);
        if (candidate.displayName.empty())
            candidate.displayName = stemNameUtf8(candidate.exeName);

        const auto found = indexByKey.find(key);
        if (found == indexByKey.end()) {
            if (apps.size() >= 4096) return;
            indexByKey.emplace(key, apps.size());
            apps.push_back(std::move(candidate));
            return;
        }
        InstalledAppInfo& existing = apps[found->second];
        if (!existing.running && candidate.running) {
            existing.running = true;
            existing.pid = candidate.pid;
            existing.creationTime = candidate.creationTime;
            existing.windowTitle = candidate.windowTitle;
            existing.is64 = candidate.is64;
            existing.bitnessKnown = candidate.bitnessKnown;
        }
        if ((existing.displayName.empty() || existing.displayName == stemNameUtf8(existing.exeName)) &&
            !candidate.displayName.empty() &&
            candidate.displayName != stemNameUtf8(candidate.exeName)) {
            existing.displayName = candidate.displayName;
        }
        if (existing.source == "Running" && !candidate.source.empty() && candidate.source != "Running") {
            existing.source = "Running (" + candidate.source + ")";
        }
    };

    // 1. Live processes (captures running games/tools even from custom folders).
    std::string procStatus;
    const auto procs = ProcessManager().enumerate(&procStatus, stop);
    for (const ProcessInfo& p : procs) {
        if (stop.stop_requested()) return apps;
        if (p.path.empty()) continue;
        InstalledAppInfo item;
        item.exeName = p.name.empty() ? leafNameUtf8(p.path) : p.name;
        item.displayName = p.windowTitle.empty() ? stemNameUtf8(item.exeName) : p.windowTitle;
        item.path = p.path;
        item.source = "Running";
        item.windowTitle = p.windowTitle;
        item.pid = p.pid;
        item.creationTime = p.creationTime;
        item.running = true;
        item.is64 = p.is64;
        item.bitnessKnown = p.bitnessKnown;
        upsertApp(std::move(item));
    }

    // 2. Start Menu and Desktop shortcuts (.lnk).
    auto scanShortcutTree = [&](const std::wstring& rootEnv, const char* sourceLabel, int maxDepth) {
        if (stop.stop_requested()) return;
        const std::wstring root = expandEnvWide(rootEnv);
        if (root.empty()) return;
        std::error_code ec;
        if (!std::filesystem::exists(root, ec)) return;
        size_t visited = 0;
        std::filesystem::recursive_directory_iterator it(
            root, std::filesystem::directory_options::skip_permission_denied, ec);
        const std::filesystem::recursive_directory_iterator end;
        for (; !ec && it != end; it.increment(ec)) {
            if (stop.stop_requested() || ++visited > 1536) break;
            if (it.depth() > maxDepth) {
                it.disable_recursion_pending();
                continue;
            }
            std::error_code entryEc;
            if (!it->is_regular_file(entryEc)) continue;
            const std::wstring ext = it->path().extension().wstring();
            if (_wcsicmp(ext.c_str(), L".lnk") != 0) continue;

            std::wstring resolvedWide;
            if (!resolveShellLinkTargetWide(it->path().wstring(), resolvedWide)) continue;
            std::wstring aliasWide;
            if (resolveAppExecLinkWide(resolvedWide, aliasWide))
                resolvedWide = std::move(aliasWide);
            const std::string targetUtf8 = narrow(resolvedWide.c_str());
            if (!endsWithFolded(targetUtf8, ".exe")) continue;
            const std::string leaf = leafNameUtf8(targetUtf8);
            if (isIgnoredHelperExe(leaf)) continue;

            InstalledAppInfo item;
            item.displayName = narrow(it->path().stem().c_str());
            item.exeName = leaf;
            item.path = targetUtf8;
            item.source = sourceLabel;
            upsertApp(std::move(item));
        }
    };
    scanShortcutTree(L"%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs", "Start Menu", 4);
    scanShortcutTree(L"%PROGRAMDATA%\\Microsoft\\Windows\\Start Menu\\Programs", "Start Menu", 4);
    scanShortcutTree(L"%USERPROFILE%\\Desktop", "Desktop", 2);
    scanShortcutTree(L"%PUBLIC%\\Desktop", "Desktop", 2);

    // 3. Per-user %LOCALAPPDATA% and %LOCALAPPDATA%\Programs app folders (finds
    // tools like %LOCALAPPDATA%\CheatGear\cheatgear.exe, Velopack/Squirrel/Tauri/Rust apps).
    auto scanAppRoot = [&](const std::wstring& rootEnv, const char* sourceLabel, bool skipSystemCaches) {
        if (stop.stop_requested()) return;
        const std::wstring root = expandEnvWide(rootEnv);
        if (root.empty()) return;
        std::error_code ec;
        if (!std::filesystem::exists(root, ec)) return;
        size_t dirsVisited = 0;
        for (std::filesystem::directory_iterator top(
                 root, std::filesystem::directory_options::skip_permission_denied, ec);
             !ec && top != std::filesystem::directory_iterator{}; top.increment(ec)) {
            if (stop.stop_requested() || ++dirsVisited > 512) break;
            std::error_code dirEc;
            if (!top->is_directory(dirEc)) continue;
            const std::string folderName = narrow(top->path().filename().c_str());
            if (skipSystemCaches &&
                (folderName.empty() || folderName[0] == '.' ||
                 _stricmp(folderName.c_str(), "Temp") == 0 ||
                 _stricmp(folderName.c_str(), "Microsoft") == 0 ||
                 _stricmp(folderName.c_str(), "Packages") == 0 ||
                 _stricmp(folderName.c_str(), "ConnectedDevicesPlatform") == 0 ||
                 _stricmp(folderName.c_str(), "D3DSCache") == 0 ||
                 _stricmp(folderName.c_str(), "CrashDumps") == 0 ||
                 _stricmp(folderName.c_str(), "Diagnostics") == 0 ||
                 _stricmp(folderName.c_str(), "Comms") == 0 ||
                 _stricmp(folderName.c_str(), "Publishers") == 0 ||
                 _stricmp(folderName.c_str(), "VirtualStore") == 0 ||
                 _stricmp(folderName.c_str(), "pip") == 0 ||
                 _stricmp(folderName.c_str(), "npm-cache") == 0 ||
                 _stricmp(folderName.c_str(), "NuGet") == 0 ||
                 _stricmp(folderName.c_str(), "Programs") == 0)) {
                continue;
            }
            std::error_code subEc;
            size_t entriesInApp = 0;
            std::filesystem::recursive_directory_iterator sub(
                top->path(), std::filesystem::directory_options::skip_permission_denied, subEc);
            for (; !subEc && sub != std::filesystem::recursive_directory_iterator{};
                 sub.increment(subEc)) {
                if (stop.stop_requested() || ++entriesInApp > 128) break;
                if (sub.depth() > 1) {
                    sub.disable_recursion_pending();
                    continue;
                }
                std::error_code fileEc;
                if (!sub->is_regular_file(fileEc)) continue;
                if (_wcsicmp(sub->path().extension().c_str(), L".exe") != 0) continue;
                const std::string fullUtf8 = narrow(sub->path().c_str());
                const std::string leaf = leafNameUtf8(fullUtf8);
                if (isIgnoredHelperExe(leaf)) continue;
                InstalledAppInfo item;
                item.displayName = folderName;
                item.exeName = leaf;
                item.path = fullUtf8;
                item.source = sourceLabel;
                upsertApp(std::move(item));
            }
        }
    };
    scanAppRoot(L"%LOCALAPPDATA%\\Programs", "LocalAppData", false);
    scanAppRoot(L"%LOCALAPPDATA%", "LocalAppData", true);

    // 4. Uninstall registry keys (HKCU + HKLM native and WOW6432Node).
    struct RegSource { HKEY root; const wchar_t* subkey; REGSAM sam; };
    const RegSource regSources[] = {
        { HKEY_CURRENT_USER,  L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_64KEY },
        { HKEY_LOCAL_MACHINE, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", KEY_READ | KEY_WOW64_32KEY },
    };
    auto readRegString = [](HKEY key, const wchar_t* valueName) -> std::wstring {
        DWORD type = 0, bytes = 0;
        if (RegQueryValueExW(key, valueName, nullptr, &type, nullptr, &bytes) != ERROR_SUCCESS ||
            (type != REG_SZ && type != REG_EXPAND_SZ) || bytes < sizeof(wchar_t) || bytes > 16384) {
            return {};
        }
        std::wstring buf(bytes / sizeof(wchar_t), L'\0');
        if (RegQueryValueExW(key, valueName, nullptr, &type,
                             reinterpret_cast<LPBYTE>(buf.data()), &bytes) != ERROR_SUCCESS) {
            return {};
        }
        while (!buf.empty() && buf.back() == L'\0') buf.pop_back();
        return type == REG_EXPAND_SZ ? expandEnvWide(buf) : buf;
    };
    auto cleanIconExePath = [](std::wstring raw) -> std::wstring {
        while (!raw.empty() && (raw.front() == L' ' || raw.front() == L'\t')) raw.erase(raw.begin());
        if (raw.empty()) return {};
        if (raw.front() == L'"') {
            const size_t endQuote = raw.find(L'"', 1);
            if (endQuote != std::wstring::npos) return raw.substr(1, endQuote - 1);
        }
        const size_t comma = raw.rfind(L',');
        if (comma != std::wstring::npos) raw.resize(comma);
        while (!raw.empty() && (raw.back() == L' ' || raw.back() == L'\t')) raw.pop_back();
        return expandEnvWide(raw);
    };

    size_t regVisited = 0;
    for (const RegSource& src : regSources) {
        if (stop.stop_requested()) break;
        HKEY parent = nullptr;
        if (RegOpenKeyExW(src.root, src.subkey, 0, src.sam, &parent) != ERROR_SUCCESS) continue;
        for (DWORD idx = 0; !stop.stop_requested() && regVisited < 1536; ++idx, ++regVisited) {
            wchar_t childName[256]{};
            DWORD childLen = static_cast<DWORD>(std::size(childName));
            if (RegEnumKeyExW(parent, idx, childName, &childLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS)
                break;
            HKEY child = nullptr;
            if (RegOpenKeyExW(parent, childName, 0, src.sam, &child) != ERROR_SUCCESS) continue;
            const std::wstring displayName = readRegString(child, L"DisplayName");
            std::wstring iconExe = cleanIconExePath(readRegString(child, L"DisplayIcon"));
            const std::wstring installDir = expandEnvWide(readRegString(child, L"InstallLocation"));
            RegCloseKey(child);
            if (displayName.empty()) continue;

            std::string chosenUtf8;
            if (!iconExe.empty() && existingFileWide(iconExe)) {
                const std::string cand = narrow(iconExe.c_str());
                if (endsWithFolded(cand, ".exe") && !isIgnoredHelperExe(leafNameUtf8(cand)))
                    chosenUtf8 = cand;
            }
            if (chosenUtf8.empty() && !installDir.empty()) {
                std::error_code ec;
                size_t checked = 0;
                for (std::filesystem::directory_iterator it(
                         installDir, std::filesystem::directory_options::skip_permission_denied, ec);
                     !ec && it != std::filesystem::directory_iterator{} && checked < 32;
                     it.increment(ec), ++checked) {
                    std::error_code fileEc;
                    if (!it->is_regular_file(fileEc) ||
                        _wcsicmp(it->path().extension().c_str(), L".exe") != 0) continue;
                    const std::string cand = narrow(it->path().c_str());
                    if (isIgnoredHelperExe(leafNameUtf8(cand))) continue;
                    chosenUtf8 = cand;
                    break;
                }
            }
            if (!chosenUtf8.empty()) {
                InstalledAppInfo item;
                item.displayName = narrow(displayName.c_str());
                item.exeName = leafNameUtf8(chosenUtf8);
                item.path = chosenUtf8;
                item.source = "Registry";
                upsertApp(std::move(item));
            }
        }
        RegCloseKey(parent);
    }

    std::sort(apps.begin(), apps.end(), [](const InstalledAppInfo& a, const InstalledAppInfo& b) {
        if (a.running != b.running) return a.running > b.running;
        if (a.running && (a.windowTitle.empty() != b.windowTitle.empty()))
            return !a.windowTitle.empty();
        const int dispOrder = _stricmp(a.displayName.c_str(), b.displayName.c_str());
        if (dispOrder != 0) return dispOrder < 0;
        return _stricmp(a.exeName.c_str(), b.exeName.c_str()) < 0;
    });
    if (status && !procStatus.empty()) *status = procStatus;
    return apps;
}

InstalledAppCatalog::InstalledAppCatalog()
    : worker_([this](std::stop_token stop) { run(stop); }) {}
InstalledAppCatalog::~InstalledAppCatalog() {
    worker_.request_stop();
    cv_.notify_all();
}
void InstalledAppCatalog::requestRefresh() {
    std::lock_guard lock(mutex_);
    if (busy_.load(std::memory_order_acquire)) return;
    ready_.reset();
    requested_ = true;
    busy_.store(true, std::memory_order_release);
    cv_.notify_one();
}
bool InstalledAppCatalog::poll(std::vector<InstalledAppInfo>& apps, std::string& status) {
    std::lock_guard lock(mutex_);
    if (!ready_) return false;
    apps = std::move(ready_->apps);
    status = std::move(ready_->status);
    ready_.reset();
    return true;
}
void InstalledAppCatalog::run(std::stop_token stop) {
    for (;;) {
        {
            std::unique_lock lock(mutex_);
            cv_.wait(lock, [&] { return requested_ || stop.stop_requested(); });
            if (stop.stop_requested()) return;
            requested_ = false;
        }
        Result result;
        try {
            result.apps = EnumerateInstalledAndRunningApps(&result.status, stop);
        } catch (const std::exception& error) {
            result.status = std::string("Application discovery failed: ") + error.what();
        } catch (...) {
            result.status = "Application discovery failed.";
        }
        if (stop.stop_requested()) return;
        std::lock_guard lock(mutex_);
        ready_ = std::move(result);
        busy_.store(false, std::memory_order_release);
    }
}

} // namespace ds
