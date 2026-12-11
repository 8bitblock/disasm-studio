//
// main.cpp
// Win32 + DirectX 11 host for the ImGui-based disassembler workbench.
// Based on the canonical Dear ImGui example_win32_directx11 backend, with
// docking + 3D-accelerated (hardware) rendering enabled.
//
#include "App.h"
#include "Core/ArtifactWrite.h"
#include "Core/PeRepack.h"
#include "Core/Preferences.h"
#include "Core/ProcessManager.h"
#include "Core/ProcessMemorySession.h"
#include "Core/UpxUnpack.h"
#include "Core/WindowsPrivilege.h"
#include "Ui/Fonts.h"
#include "resource.h"

#include "imgui.h"
#include "imgui_impl_dx11.h"
#include "imgui_impl_win32.h"

#include <d3d11.h>
#include <dwmapi.h>
#include <windows.h>
#include <tlhelp32.h>
#include <windowsx.h>
#include <shellapi.h>
#include <algorithm>
#include <cwchar>
#include <exception>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <tchar.h>
#include <utility>
#include <vector>

// --- Direct3D 11 globals -----------------------------------------------------
static ID3D11Device*           g_pd3dDevice          = nullptr;
static ID3D11DeviceContext*    g_pd3dDeviceContext   = nullptr;
static IDXGISwapChain*         g_pSwapChain          = nullptr;
static bool                    g_SwapChainOccluded   = false;
static UINT                    g_ResizeWidth = 0, g_ResizeHeight = 0;
static ID3D11RenderTargetView* g_mainRenderTargetView = nullptr;
static HWND                    g_MainWindow            = nullptr;
static ds::App*                g_App                   = nullptr;

// Keep DWM's shadow/system integration aligned with the Midnight shell. The
// visible title row is rendered by App, but the window retains the ordinary
// overlapped styles so Windows still owns snap, minimize/maximize and Alt+Space.
// The attribute is supported by current Windows 10/11 builds; the older value
// is retained as a best-effort fallback for early Windows 10 runtimes.
static void ApplyNativeWindowChrome(HWND hwnd) {
    if (!hwnd) return;
    BOOL dark = TRUE;
    constexpr DWORD kImmersiveDarkMode = 20;
    constexpr DWORD kImmersiveDarkModeLegacy = 19;
    if (FAILED(::DwmSetWindowAttribute(hwnd, kImmersiveDarkMode,
                                       &dark, sizeof(dark))))
        (void)::DwmSetWindowAttribute(hwnd, kImmersiveDarkModeLegacy,
                                      &dark, sizeof(dark));
}
// WndProc and the render loop run on the same UI thread. WM_DPICHANGED stores
// only the newest requested DPI here; ImGui/font/DX11 work happens later,
// between frames, after the message queue has drained.
static constexpr UINT          kDefaultDpi = 96;
static UINT                    g_AppliedDpi = kDefaultDpi;
static int                     g_AppliedZoomPercent = 100;
static UINT                    g_PendingDpi = 0;
static bool                    g_CloseRequested = false;
// Separate from g_AppliedDpi: a failed B-scale rebuild has already destroyed
// the prior A-scale texture even though A remains the last successfully applied
// DPI. Equality is only a safe fast path while these resources are valid.
static bool                    g_DpiResourcesValid = true;

bool CreateDeviceD3D(HWND hWnd);
void CleanupDeviceD3D();
bool CreateRenderTarget();
void CleanupRenderTarget();
bool ApplyPendingDpiChange();
LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

// ImGui's Win32 backend message handler.
extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND, UINT, WPARAM, LPARAM);

// CommandLineToArgvW preserves quoted paths and non-ASCII characters. The rest
// of the application uses UTF-8 paths, matching the Win32 file-dialog bridge in
// App.cpp, so convert exactly once at the process boundary.
static std::string Utf8FromWide(const wchar_t* text) {
    if (!text || !*text) return {};
    int n = ::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                                  nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out((size_t)n, '\0');
    if (!::WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1,
                               out.data(), n, nullptr, nullptr))
        return {};
    out.pop_back();   // drop the converted NUL terminator
    return out;
}

static std::wstring WideFromUtf8(const std::string& text) {
    if (text.empty()) return {};
    const int n = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                        text.c_str(), -1, nullptr, 0);
    if (n <= 1) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    if (!::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                text.c_str(), -1, out.data(), n))
        return {};
    out.pop_back();
    return out;
}

static std::wstring QuoteWin32CommandArg(const wchar_t* arg) {
    if (!arg || !*arg) return L"\"\"";
    bool needsQuotes = false;
    for (const wchar_t* p = arg; *p; ++p) {
        if (*p == L' ' || *p == L'\t' || *p == L'"') {
            needsQuotes = true;
            break;
        }
    }
    if (!needsQuotes) return std::wstring(arg);
    std::wstring out = L"\"";
    size_t backslashes = 0;
    for (const wchar_t* p = arg; *p; ++p) {
        if (*p == L'\\') {
            ++backslashes;
        } else if (*p == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(*p);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

static bool TargetHasHiddenThread(uint32_t pid) noexcept {
    if (!pid) return false;
    using NtQueryInformationThreadFn = long(WINAPI*)(HANDLE, uint32_t, void*, uint32_t, ULONG*);
    static NtQueryInformationThreadFn queryThread = []() -> NtQueryInformationThreadFn {
        if (const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll")) {
            return reinterpret_cast<NtQueryInformationThreadFn>(
                ::GetProcAddress(ntdll, "NtQueryInformationThread"));
        }
        return nullptr;
    }();
    if (!queryThread) return false;
    const HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;
    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    bool anyHidden = false;
    if (::Thread32First(snap, &te)) {
        do {
            if (te.dwSize >= offsetof(THREADENTRY32, th32OwnerProcessID) + sizeof(te.th32OwnerProcessID) &&
                te.th32OwnerProcessID == pid) {
                if (const HANDLE th = ::OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID)) {
                    uint8_t hidden = 0;
                    ULONG retLen = 0;
                    if (queryThread(th, 17u, &hidden, sizeof(hidden), &retLen) >= 0 && hidden != 0)
                        anyHidden = true;
                    ::CloseHandle(th);
                    if (anyHidden) break;
                }
            }
            te.dwSize = sizeof(te);
        } while (::Thread32Next(snap, &te));
    }
    ::CloseHandle(snap);
    return anyHidden;
}

static void TerminateProcessMatchingCreationTime(uint32_t pid, uint64_t expectedCreationTime100ns) noexcept {
    if (!pid || !expectedCreationTime100ns) return;
    const HANDLE hp = ::OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return;
    FILETIME createFt{}, exitFt{}, kernelFt{}, userFt{};
    if (::GetProcessTimes(hp, &createFt, &exitFt, &kernelFt, &userFt)) {
        const uint64_t actualCreate =
            (static_cast<uint64_t>(createFt.dwHighDateTime) << 32) |
            static_cast<uint64_t>(createFt.dwLowDateTime);
        if (actualCreate == expectedCreationTime100ns)
            (void)::TerminateProcess(hp, 0);
    }
    ::CloseHandle(hp);
}

static bool PromptCloseActiveDebuggerToolsIfPresent() {
    ds::ProcessManager pm;
    const auto procs = pm.enumerate();
    const uint32_t selfPid = ::GetCurrentProcessId();
    static const char* const kKnownTools[] = {
        "disasmstudio.exe", "x64dbg.exe", "x32dbg.exe", "ollydbg.exe",
        "windbg.exe", "windbgx.exe", "ida.exe", "ida64.exe",
        "cheatengine-x86_64.exe", "cheatengine-i386.exe", "cheatengine-x86_64-sse4-avx2.exe",
        "processhacker.exe", "systeminformer.exe", "dnspy.exe", "ilspy.exe",
        "binaryninja.exe", "cutter.exe", "procmon.exe", "procmon64.exe", "pestudio.exe"
    };
    std::vector<uint32_t> toolPids;
    std::wstring summary;
    for (const auto& p : procs) {
        if (p.pid == 0 || p.pid == selfPid || p.name.empty()) continue;
        std::string lower = p.name;
        for (char& ch : lower) {
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
        }
        bool matched = false;
        for (const char* tool : kKnownTools) {
            if (lower == tool) { matched = true; break; }
        }
        if (!matched) continue;
        toolPids.push_back(p.pid);
        if (toolPids.size() <= 6) {
            summary += L"  - " + WideFromUtf8(p.name) + L" (PID " + std::to_wstring(p.pid) + L")\n";
        }
    }
    if (toolPids.empty()) return true;

    std::wstring msg =
        L"The following reverse-engineering / debugger process(es) are currently open in memory:\n\n" +
        summary +
        L"\nProtectors that scan running processes will display 'A debugger has been found running in your system' "
        L"while these tools remain open.\n\n"
        L"Request graceful close of these window(s) before launching the target?\n"
        L"(Choose No to launch anyway, or Cancel to abort.)";
    const int choice = ::MessageBoxW(nullptr, msg.c_str(), L"Patch Launcher",
                                     MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
    if (choice == IDCANCEL) return false;
    if (choice == IDYES) {
        struct CloseCtx { const std::vector<uint32_t>* pids; } closeCtx{ &toolPids };
        ::EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
            const auto* ctx = reinterpret_cast<const CloseCtx*>(lp);
            DWORD winPid = 0;
            ::GetWindowThreadProcessId(hwnd, &winPid);
            for (uint32_t pid : *ctx->pids) {
                if (pid == winPid && ::GetWindow(hwnd, GW_OWNER) == nullptr) {
                    ::PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    break;
                }
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&closeCtx));

        const uint64_t waitStart = ::GetTickCount64();
        while (::GetTickCount64() - waitStart < 4000u) {
            bool anyAlive = false;
            for (uint32_t pid : toolPids) {
                if (HANDLE hp = ::OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid)) {
                    const DWORD wr = ::WaitForSingleObject(hp, 50);
                    ::CloseHandle(hp);
                    if (wr == WAIT_TIMEOUT) anyAlive = true;
                }
            }
            if (!anyAlive) break;
            ::Sleep(80);
        }
    }
    return true;
}

namespace {

class PatchLauncherAuditLogger {
public:
    PatchLauncherAuditLogger(const std::wstring& manifestPathW,
                             const std::wstring& explicitLogPathW)
        : pid_(::GetCurrentProcessId()) {
        std::vector<std::filesystem::path> candidates;
        if (!explicitLogPathW.empty()) {
            candidates.emplace_back(explicitLogPathW);
        }
        wchar_t envBuf[2048] = {0};
        const DWORD envLen = ::GetEnvironmentVariableW(L"DS_PATCH_LOG", envBuf,
                                                       static_cast<DWORD>(std::size(envBuf)));
        if (envLen > 0 && envLen < std::size(envBuf)) {
            candidates.emplace_back(std::wstring(envBuf, envLen));
        }
        const std::filesystem::path manifestFs(manifestPathW);
        std::wstring stemW = manifestFs.stem().wstring();
        if (stemW.empty()) stemW = L"patch_launcher";
        if (!manifestFs.parent_path().empty()) {
            candidates.push_back(manifestFs.parent_path() / (stemW + L".patch.log"));
        }
        wchar_t tempBuf[MAX_PATH + 1] = {0};
        const DWORD tempLen = ::GetTempPathW(MAX_PATH, tempBuf);
        if (tempLen > 0 && tempLen <= MAX_PATH) {
            candidates.push_back(std::filesystem::path(std::wstring(tempBuf, tempLen)) /
                                 (stemW + L".patch.log"));
        }
        for (const auto& candidate : candidates) {
            if (candidate.empty()) continue;
            stream_.open(candidate, std::ios::out | std::ios::app | std::ios::binary);
            if (stream_.is_open()) {
                resolvedPathW_ = candidate.wstring();
                break;
            }
            stream_.clear();
        }
    }

    const std::wstring& pathW() const { return resolvedPathW_; }

    void write(const char* level, const char* stage, const std::string& message) {
        if (!stream_.is_open()) return;
        SYSTEMTIME st{};
        ::GetSystemTime(&st);
        char header[128] = {0};
        std::snprintf(header, sizeof(header),
                      "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ [%s] [pid=%lu] [%s] ",
                      static_cast<unsigned>(st.wYear),
                      static_cast<unsigned>(st.wMonth),
                      static_cast<unsigned>(st.wDay),
                      static_cast<unsigned>(st.wHour),
                      static_cast<unsigned>(st.wMinute),
                      static_cast<unsigned>(st.wSecond),
                      static_cast<unsigned>(st.wMilliseconds),
                      level ? level : "INFO",
                      static_cast<unsigned long>(pid_),
                      stage ? stage : "SESSION");
        std::string safeMsg;
        safeMsg.reserve(message.size());
        for (unsigned char c : message) {
            if (c == '\r' || c == '\n' || c == '\t') {
                safeMsg.push_back(' ');
            } else if (c < 0x20u || c == 0x7Fu) {
                continue;
            } else {
                safeMsg.push_back(static_cast<char>(c));
            }
        }
        stream_ << header << safeMsg << "\r\n";
        stream_.flush();
    }

private:
    DWORD pid_ = 0;
    std::wstring resolvedPathW_;
    std::ofstream stream_;
};

static std::string FormatHexU64(uint64_t value) {
    char buf[32] = {0};
    std::snprintf(buf, sizeof(buf), "0x%llX", static_cast<unsigned long long>(value));
    return std::string(buf);
}

static std::string DescribeChildExitCode(uint32_t childPid) {
    HANDLE hProc = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, childPid);
    if (!hProc) {
        return "exitCode=unavailable(win32=" + std::to_string(::GetLastError()) + ")";
    }
    DWORD exitCode = 0;
    const BOOL ok = ::GetExitCodeProcess(hProc, &exitCode);
    const DWORD err = ok ? 0 : ::GetLastError();
    ::CloseHandle(hProc);
    if (!ok) {
        return "exitCode=query_failed(win32=" + std::to_string(err) + ")";
    }
    char hexBuf[32] = {0};
    std::snprintf(hexBuf, sizeof(hexBuf), "0x%08lX", static_cast<unsigned long>(exitCode));
    return "exitCode=" + std::to_string(exitCode) + "(" + hexBuf + ")";
}

} // namespace

struct PatchLauncherCliOptions {
    bool forceDrMode = false;
    bool forceRamMode = false;
    bool forcePreEntry = false;
    bool forcePostInit = false;
    bool skipProcCheck = false;
    bool verifyOnly = false;
    bool dryRunOnly = false;
    bool listOnly = false;
    bool copyOffline = false;
    bool inPlaceOffline = false;
    bool rollbackOffline = false;
    bool preferUnpackedCli = false;
    std::optional<uint32_t> overrideSettleMs;
    std::optional<uint32_t> overrideTimeoutMs;
    std::wstring explicitTargetPathW;
    std::wstring copyOutputPathW;
    std::wstring explicitLogPathW;
};

static void EmitPatchLauncherConsoleText(const std::string& text) {
    bool attachedConsole = false;
    if (::GetStdHandle(STD_OUTPUT_HANDLE) == nullptr ||
        ::GetStdHandle(STD_OUTPUT_HANDLE) == INVALID_HANDLE_VALUE) {
        attachedConsole = (::AttachConsole(ATTACH_PARENT_PROCESS) != FALSE);
    }
    HANDLE hOut = ::GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut != nullptr && hOut != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        (void)::WriteFile(hOut, text.data(), static_cast<DWORD>(text.size()), &written, nullptr);
    }
    if (attachedConsole) {
        ::FreeConsole();
    }
}

static int RunPatchLauncherManifestSession(const std::wstring& manifestPathW,
                                           const std::wstring& forwardedArgsW,
                                           const PatchLauncherCliOptions& cliOpts) {
    const bool headlessMode =
        cliOpts.verifyOnly || cliOpts.dryRunOnly || cliOpts.listOnly ||
        cliOpts.copyOffline || cliOpts.inPlaceOffline || cliOpts.rollbackOffline;
    PatchLauncherAuditLogger audit(manifestPathW, cliOpts.explicitLogPathW);
    audit.write("INFO", "INIT",
                "Starting patch manifest session manifest=\"" + Utf8FromWide(manifestPathW.c_str()) +
                "\" forceDr=" + (cliOpts.forceDrMode ? "1" : "0") +
                " forceRam=" + (cliOpts.forceRamMode ? "1" : "0") +
                " skipProcCheck=" + (cliOpts.skipProcCheck ? "1" : "0") +
                " verifyOnly=" + (cliOpts.verifyOnly ? "1" : "0") +
                " dryRunOnly=" + (cliOpts.dryRunOnly ? "1" : "0") +
                " listOnly=" + (cliOpts.listOnly ? "1" : "0") +
                " copyOffline=" + (cliOpts.copyOffline ? "1" : "0") +
                " inPlaceOffline=" + (cliOpts.inPlaceOffline ? "1" : "0") +
                " rollbackOffline=" + (cliOpts.rollbackOffline ? "1" : "0") +
                " preferUnpackedCli=" + (cliOpts.preferUnpackedCli ? "1" : "0") +
                " forwardedArgsLen=" + std::to_string(forwardedArgsW.size()));

    const std::filesystem::path manifestFs(manifestPathW);
    std::ifstream in(manifestFs, std::ios::binary | std::ios::ate);
    if (!in) {
        audit.write("ERROR", "MANIFEST_OPEN",
                    "Could not open patch manifest at \"" + Utf8FromWide(manifestPathW.c_str()) + "\"");
        if (!headlessMode) {
            std::wstring msg = L"Could not open patch manifest:\n" + manifestPathW;
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        } else {
            EmitPatchLauncherConsoleText("ERROR: Could not open patch manifest: " +
                                         Utf8FromWide(manifestPathW.c_str()) + "\r\n");
        }
        return 1;
    }
    const std::streamsize fileLen = in.tellg();
    if (fileLen <= 0 || fileLen > 64 * 1024 * 1024) {
        audit.write("ERROR", "MANIFEST_SIZE",
                    "Invalid manifest byte length: " + std::to_string(static_cast<long long>(fileLen)));
        if (!headlessMode) {
            ::MessageBoxW(nullptr, L"Patch manifest is empty or exceeds the maximum supported size.",
                          L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        }
        return 1;
    }
    std::vector<uint8_t> rawBytes(static_cast<size_t>(fileLen));
    in.seekg(0, std::ios::beg);
    if (!in.read(reinterpret_cast<char*>(rawBytes.data()), fileLen)) {
        audit.write("ERROR", "MANIFEST_READ",
                    "Failed reading " + std::to_string(static_cast<long long>(fileLen)) + " bytes from manifest");
        if (!headlessMode) {
            ::MessageBoxW(nullptr, L"Could not read patch manifest bytes.",
                          L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        }
        return 1;
    }
    in.close();

    ds::PatchLauncherManifest manifest;
    std::string parseErr;
    if (!ds::ParsePatchLauncherManifest(rawBytes, manifest, &parseErr)) {
        audit.write("ERROR", "MANIFEST_PARSE", "Manifest parse failed: " + parseErr);
        if (!headlessMode) {
            std::wstring msg = L"Invalid patch manifest:\n" + WideFromUtf8(parseErr);
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        } else {
            EmitPatchLauncherConsoleText("ERROR: Invalid patch manifest: " + parseErr + "\r\n");
        }
        return 1;
    }
    if (cliOpts.overrideSettleMs.has_value())
        manifest.settleDelayMs = *cliOpts.overrideSettleMs;
    if (cliOpts.overrideTimeoutMs.has_value())
        manifest.timeoutMs = *cliOpts.overrideTimeoutMs;

    audit.write("INFO", "MANIFEST_PARSED",
                "Parsed manifest targetFile=\"" + manifest.targetFileName +
                "\" isUnpacked=" + (manifest.isUnpackedTarget ? "1" : "0") +
                " sourceBase=" + FormatHexU64(manifest.sourceImageBase) +
                " sourceSize=" + FormatHexU64(manifest.sourceSizeOfImage) +
                " memSpans=" + std::to_string(manifest.memoryWriteSpans.size()) +
                " virtualRules=" + std::to_string(manifest.virtualRules.size()) +
                " baselineSpans=" + std::to_string(manifest.baselineSpans.size()) +
                " settleMs=" + std::to_string(manifest.settleDelayMs) +
                " timeoutMs=" + std::to_string(manifest.timeoutMs));

    if (cliOpts.listOnly) {
        std::ostringstream oss;
        oss << "DisasmStudio Patch Manifest Summary\r\n"
            << "  Target File     : " << manifest.targetFileName << "\r\n"
            << "  Fallback Path   : " << manifest.targetFallbackPath << "\r\n"
            << "  Architecture    : " << (manifest.targetIs64 ? "x64 (PE32+)" : "x86 (PE32)") << "\r\n"
            << "  Unpacked Source : " << (manifest.isUnpackedTarget ? "yes (targets real normal .exe in RAM)" : "no") << "\r\n"
            << "  Source ImageBase: " << FormatHexU64(manifest.sourceImageBase)
            << " (SizeOfImage " << FormatHexU64(manifest.sourceSizeOfImage) << ")\r\n"
            << "  Settle / Timeout: " << manifest.settleDelayMs << " ms / " << manifest.timeoutMs << " ms\r\n"
            << "  RAM Patch Spans : " << manifest.memoryWriteSpans.size() << "\r\n";
        for (size_t idx = 0; idx < manifest.memoryWriteSpans.size(); ++idx) {
            const auto& sp = manifest.memoryWriteSpans[idx];
            oss << "    [" << idx << "] RVA " << FormatHexU64(sp.rva)
                << " (" << sp.patchedBytes.size() << " byte(s))\r\n";
        }
        oss << "  DR Virtual Rules: " << manifest.virtualRules.size() << "\r\n";
        EmitPatchLauncherConsoleText(oss.str());
        audit.write("INFO", "LIST_OK", "Listed manifest spans and metadata");
        return 0;
    }

    const bool explicitUnpackedCli = cliOpts.preferUnpackedCli;
    std::filesystem::path targetFs;
    std::error_code ec;
    bool redirectedUnpackedToNormal = false;

    if (!cliOpts.explicitTargetPathW.empty()) {
        const std::filesystem::path explicitCandidate(cliOpts.explicitTargetPathW);
        if (std::filesystem::exists(explicitCandidate, ec) && !ec) {
            targetFs = explicitCandidate;
            audit.write("INFO", "EXPLICIT_TARGET_OVERRIDE",
                        "Using explicit --target=\"" + Utf8FromWide(targetFs.wstring().c_str()) + "\"");
        }
    } else if (explicitUnpackedCli) {
        const auto unpackedCandidates = ds::BuildOrderedUnpackedCandidateNames(
            !manifest.targetFileName.empty() ? manifest.targetFileName : manifest.targetFallbackPath);
        for (const auto& candName : unpackedCandidates) {
            ec.clear();
            const std::filesystem::path candPath = manifestFs.parent_path() / WideFromUtf8(candName);
            if (std::filesystem::exists(candPath, ec) && !ec) {
                targetFs = candPath;
                audit.write("INFO", "UNPACKED_OPT_IN_RESOLVE",
                            "Explicit --unpacked requested: selected \"" + candName + "\"");
                break;
            }
        }
    } else {
        // Default behavior: ALWAYS prioritize the real normal executable (e.g. `MyApp.exe`)
        // over any unpacked analysis artifact (`MyApp.unpacked.exe`, `MyApp.static-unpacked.exe`,
        // `MyApp.passive-reconstructed.exe`, etc.), even if an older manifest recorded the unpacked name.
        bool targetWasUnpackedName = false;
        const std::string normalTargetName =
            ds::ResolveRealNormalExecutableName(manifest.targetFileName, &targetWasUnpackedName);

        bool fallbackWasUnpackedName = false;
        const std::string normalFallbackPath =
            ds::ResolveRealNormalExecutablePath(manifest.targetFallbackPath, &fallbackWasUnpackedName);

        if (!normalTargetName.empty()) {
            ec.clear();
            const std::filesystem::path normalSibling = manifestFs.parent_path() / WideFromUtf8(normalTargetName);
            if (std::filesystem::exists(normalSibling, ec) && !ec) {
                targetFs = normalSibling;
                if (targetWasUnpackedName || manifest.isUnpackedTarget) {
                    redirectedUnpackedToNormal = true;
                    audit.write("INFO", "NORMAL_TARGET_RESOLVE",
                                "Resolved real normal executable \"" + normalTargetName + "\"");
                }
            }
        }
        if (targetFs.empty() && !normalFallbackPath.empty()) {
            ec.clear();
            const std::filesystem::path normalFb(WideFromUtf8(normalFallbackPath));
            const std::filesystem::path normalFbSibling = manifestFs.parent_path() / normalFb.filename();
            if (std::filesystem::exists(normalFbSibling, ec) && !ec) {
                targetFs = normalFbSibling;
                if (targetWasUnpackedName || fallbackWasUnpackedName || manifest.isUnpackedTarget) {
                    redirectedUnpackedToNormal = true;
                    audit.write("INFO", "NORMAL_TARGET_RESOLVE",
                                "Resolved real normal executable sibling \"" +
                                Utf8FromWide(normalFbSibling.wstring().c_str()) + "\"");
                }
            } else if (std::filesystem::exists(normalFb, ec) && !ec) {
                targetFs = normalFb;
                if (targetWasUnpackedName || fallbackWasUnpackedName || manifest.isUnpackedTarget) {
                    redirectedUnpackedToNormal = true;
                    audit.write("INFO", "NORMAL_TARGET_RESOLVE",
                                "Resolved real normal executable fallback \"" + normalFallbackPath + "\"");
                }
            }
        }
    }

    if (targetFs.empty() && !manifest.targetFileName.empty()) {
        ec.clear();
        const std::filesystem::path sibling = manifestFs.parent_path() / WideFromUtf8(manifest.targetFileName);
        if (std::filesystem::exists(sibling, ec) && !ec) targetFs = sibling;
    }
    if (targetFs.empty() && !manifest.targetFallbackPath.empty()) {
        ec.clear();
        const std::filesystem::path fallback(WideFromUtf8(manifest.targetFallbackPath));
        if (std::filesystem::exists(fallback, ec) && !ec) targetFs = fallback;
    }
    if (targetFs.empty()) {
        audit.write("ERROR", "TARGET_LOCATE",
                    "Could not locate target executable \"" + manifest.targetFileName +
                    "\" (fallback=\"" + manifest.targetFallbackPath + "\")");
        std::wstring msg = L"Could not locate target executable '" +
                           WideFromUtf8(manifest.targetFileName) +
                           L"' next to the manifest or at its original path.";
        if (!headlessMode) {
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        } else {
            EmitPatchLauncherConsoleText("ERROR: Could not locate target executable '" +
                                         manifest.targetFileName + "'.\r\n");
        }
        return 1;
    }

    const std::wstring targetW = targetFs.wstring();
    const std::string targetUtf8 = Utf8FromWide(targetW.c_str());
    audit.write("INFO", "TARGET_RESOLVED", "Resolved target executable=\"" + targetUtf8 + "\"");

    if (cliOpts.rollbackOffline) {
        std::filesystem::path bakFs = targetFs;
        bakFs += L".bak";
        std::ifstream bakIn(bakFs, std::ios::binary | std::ios::ate);
        if (!bakIn) {
            audit.write("ERROR", "ROLLBACK_NO_BAK",
                        "No .bak backup file found for \"" + targetUtf8 + "\"");
            EmitPatchLauncherConsoleText("ERROR: Backup file not found: " +
                                         Utf8FromWide(bakFs.wstring().c_str()) + "\r\n");
            return 1;
        }
        const std::streamsize bakLen = bakIn.tellg();
        if (bakLen <= 0) return 1;
        std::vector<uint8_t> bakBytes(static_cast<size_t>(bakLen));
        bakIn.seekg(0, std::ios::beg);
        if (!bakIn.read(reinterpret_cast<char*>(bakBytes.data()), bakLen)) return 1;
        bakIn.close();
        const auto res = ds::WriteArtifactBytes(targetFs, bakBytes);
        if (!res.success) {
            const std::string& writeMsg = res.diagnosticMessage();
            audit.write("ERROR", "ROLLBACK_WRITE_FAIL", writeMsg);
            EmitPatchLauncherConsoleText("ERROR: Could not restore backup: " + writeMsg + "\r\n");
            return 1;
        }
        audit.write("INFO", "ROLLBACK_OK", "Restored pristine executable from .bak backup");
        EmitPatchLauncherConsoleText("Restored original executable from backup: " + targetUtf8 + "\r\n");
        return 0;
    }

    if (cliOpts.copyOffline || cliOpts.inPlaceOffline) {
        std::ifstream peIn(targetFs, std::ios::binary | std::ios::ate);
        if (!peIn) {
            audit.write("ERROR", "OFFLINE_OPEN_FAIL", "Could not read target PE \"" + targetUtf8 + "\"");
            EmitPatchLauncherConsoleText("ERROR: Could not read target executable: " + targetUtf8 + "\r\n");
            return 1;
        }
        const std::streamsize peLen = peIn.tellg();
        if (peLen <= 0) return 1;
        std::vector<uint8_t> peBytes(static_cast<size_t>(peLen));
        peIn.seekg(0, std::ios::beg);
        if (!peIn.read(reinterpret_cast<char*>(peBytes.data()), peLen)) return 1;
        peIn.close();

        const std::vector<uint8_t> originalDiskBytes = peBytes;
        size_t appliedSpans = 0;
        std::string offlineErr;
        if (!ds::ApplyPatchManifestOfflineToPeBytes(
                manifest, peBytes, explicitUnpackedCli, &appliedSpans, &offlineErr)) {
            audit.write("ERROR", "OFFLINE_PATCH_FAIL", offlineErr);
            EmitPatchLauncherConsoleText("ERROR: " + offlineErr + "\r\n");
            return 1;
        }
        std::filesystem::path outFs = targetFs;
        if (cliOpts.inPlaceOffline) {
            std::filesystem::path bakFs = targetFs;
            bakFs += L".bak";
            if (!std::filesystem::exists(bakFs, ec)) {
                const auto bakWrite = ds::WriteArtifactBytes(bakFs, originalDiskBytes);
                if (!bakWrite.success) {
                    const std::string& bakMsg = bakWrite.diagnosticMessage();
                    audit.write("ERROR", "OFFLINE_BAK_FAIL", bakMsg);
                    EmitPatchLauncherConsoleText("ERROR: Failed creating .bak backup: " + bakMsg + "\r\n");
                    return 1;
                }
            }
        } else {
            if (!cliOpts.copyOutputPathW.empty()) {
                outFs = std::filesystem::path(cliOpts.copyOutputPathW);
            } else {
                outFs = targetFs.parent_path() /
                        (targetFs.stem().wstring() + L"_patched" + targetFs.extension().wstring());
            }
        }
        const auto writeRes = ds::WriteArtifactBytes(outFs, peBytes);
        if (!writeRes.success) {
            const std::string& outMsg = writeRes.diagnosticMessage();
            audit.write("ERROR", "OFFLINE_WRITE_FAIL", outMsg);
            EmitPatchLauncherConsoleText("ERROR: Failed writing patched executable: " + outMsg + "\r\n");
            return 1;
        }
        const std::string outUtf8 = Utf8FromWide(outFs.wstring().c_str());
        audit.write("INFO", "OFFLINE_PATCH_OK",
                    "Wrote offline patched PE=\"" + outUtf8 +
                    "\" spans=" + std::to_string(appliedSpans));
        EmitPatchLauncherConsoleText("Wrote patched executable (" + std::to_string(appliedSpans) +
                                     " span(s), PE CheckSum repaired): " + outUtf8 + "\r\n");
        return 0;
    }

    if (!manifest.baselineSpans.empty() && !redirectedUnpackedToNormal && !manifest.isUnpackedTarget) {
        std::ifstream diskIn(targetFs, std::ios::binary);
        if (!diskIn) {
            audit.write("ERROR", "BASELINE_OPEN",
                        "Could not open target executable for baseline verification: \"" + targetUtf8 + "\"");
            if (!headlessMode) {
                std::wstring msg = L"Could not open target executable to verify baseline integrity:\n" + targetFs.wstring();
                ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
            }
            return 1;
        }
        bool baselineMismatch = false;
        uint64_t mismatchOffset = 0;
        size_t mismatchLen = 0;
        for (const auto& bs : manifest.baselineSpans) {
            if (bs.pristineBytes.empty()) continue;
            std::vector<uint8_t> cur(bs.pristineBytes.size(), 0);
            diskIn.seekg(static_cast<std::streamoff>(bs.fileOffset));
            if (!diskIn.read(reinterpret_cast<char*>(cur.data()), static_cast<std::streamsize>(cur.size())) ||
                cur != bs.pristineBytes) {
                baselineMismatch = true;
                mismatchOffset = bs.fileOffset;
                mismatchLen = bs.pristineBytes.size();
                break;
            }
        }
        diskIn.close();
        if (baselineMismatch) {
            audit.write("WARN", "BASELINE_MISMATCH",
                        "On-disk target differs from expected baseline at fileOffset=" +
                        FormatHexU64(mismatchOffset) + " spanLen=" +
                        std::to_string(mismatchLen));
            bool shouldHeal = false;
            if (!headlessMode) {
                std::wostringstream oss;
                oss << L"The on-disk executable contains modified bytes at file offset 0x"
                    << std::hex << mismatchOffset
                    << L", which causes self-integrity checks ('file is corrupted / manipulated') to fail.\n\n"
                    << L"Restore the untouched original bytes back to the .exe on disk now and continue launching "
                    << L"with zero-byte runtime patches?";
                const int ans = ::MessageBoxW(
                    nullptr, oss.str().c_str(), L"DisasmStudio Patch Launcher",
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON1);
                shouldHeal = (ans == IDYES);
            }
            if (shouldHeal) {
                std::vector<uint8_t> diskBytes;
                std::string readErr;
                bool healed = false;
                const std::filesystem::path bakPath = targetFs.wstring() + L".bak";
                std::error_code bakEc;
                if (std::filesystem::is_regular_file(bakPath, bakEc) && !bakEc) {
                    std::ifstream bakIn(bakPath, std::ios::binary | std::ios::ate);
                    if (bakIn) {
                        const auto sz = bakIn.tellg();
                        if (sz > 0) {
                            diskBytes.resize(static_cast<size_t>(sz));
                            bakIn.seekg(0);
                            if (bakIn.read(reinterpret_cast<char*>(diskBytes.data()), sz)) {
                                const auto w = ds::WriteArtifactBytes(targetFs, diskBytes);
                                healed = w.success;
                                readErr = w.error;
                            }
                        }
                    }
                }
                if (!healed) {
                    std::ifstream origIn(targetFs, std::ios::binary | std::ios::ate);
                    if (origIn) {
                        const auto sz = origIn.tellg();
                        if (sz > 0) {
                            diskBytes.resize(static_cast<size_t>(sz));
                            origIn.seekg(0);
                            if (origIn.read(reinterpret_cast<char*>(diskBytes.data()), sz)) {
                                bool spansFit = true;
                                for (const auto& bs : manifest.baselineSpans) {
                                    if (bs.fileOffset <= diskBytes.size() &&
                                        bs.pristineBytes.size() <= diskBytes.size() - static_cast<size_t>(bs.fileOffset)) {
                                        std::memcpy(diskBytes.data() + static_cast<size_t>(bs.fileOffset),
                                                    bs.pristineBytes.data(), bs.pristineBytes.size());
                                    } else {
                                        spansFit = false;
                                        break;
                                    }
                                }
                                if (spansFit) {
                                    const auto w = ds::WriteArtifactBytes(targetFs, diskBytes);
                                    healed = w.success;
                                    readErr = w.error;
                                }
                            }
                        }
                    }
                }
                if (!healed) {
                    audit.write("ERROR", "BASELINE_HEAL_FAIL", readErr);
                    if (!headlessMode) {
                        std::wstring msg = L"Could not restore untouched baseline bytes to target .exe:\n" +
                                           WideFromUtf8(readErr);
                        ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
                    }
                    return 1;
                }
                audit.write("INFO", "BASELINE_HEALED",
                            "Restored untouched pristine bytes on disk before zero-byte launch");
            } else {
                return 1;
            }
        }
        audit.write("INFO", "BASELINE_OK",
                    "Verified " + std::to_string(manifest.baselineSpans.size()) + " baseline integrity span(s)");
    } else if (!manifest.baselineSpans.empty() && (redirectedUnpackedToNormal || manifest.isUnpackedTarget)) {
        audit.write("INFO", "BASELINE_SKIP_REDIRECTED",
                    "Skipped unpacked disk-offset baseline check on real normal executable; "
                    "ASLR-aware runtime RVA verification will gate live patch writes after unpack.");
    }

    if (cliOpts.verifyOnly || cliOpts.dryRunOnly) {
        audit.write("INFO", cliOpts.dryRunOnly ? "DRY_RUN_OK" : "VERIFY_OK",
                    "Preflight succeeded without spawning target=\"" + targetUtf8 +
                    "\" baselineSpans=" + std::to_string(manifest.baselineSpans.size()) +
                    " memSpans=" + std::to_string(manifest.memoryWriteSpans.size()) +
                    " virtualRules=" + std::to_string(manifest.virtualRules.size()));
        EmitPatchLauncherConsoleText("OK: Verified patch manifest against target: " + targetUtf8 + "\r\n");
        return 0;
    }

    const std::wstring workDirW = targetFs.parent_path().wstring();
    const uint32_t settleDelayMs = std::clamp<uint32_t>(manifest.settleDelayMs, 0u, 60000u);
    const uint32_t timeoutMs = std::clamp<uint32_t>(manifest.timeoutMs, 1000u, 120000u);

    if (!cliOpts.skipProcCheck && !PromptCloseActiveDebuggerToolsIfPresent()) {
        audit.write("WARN", "PROC_CHECK_ABORT",
                    "Launch cancelled by user during active debugger process preflight check");
        return 0;
    }

    // Build a clean Unicode environment block that strips all `DS_*` batch launcher variables
    // (`DS_HOST`, `DS_MANIFEST`, `DS_PATCH_LOG`, `DS_RUNNER`, etc.) so target anti-debug /
    // environment scans never find "DisasmStudio.exe" or patch-launcher artifacts in PEB.
    auto buildSanitizedChildEnvBlock = []() -> std::vector<wchar_t> {
        std::vector<wchar_t> block;
        LPWCH rawEnv = ::GetEnvironmentStringsW();
        if (!rawEnv) return block;
        const wchar_t* cur = rawEnv;
        while (*cur != L'\0') {
            const size_t len = std::wcslen(cur);
            bool strip = false;
            if (len >= 3 &&
                (cur[0] == L'D' || cur[0] == L'd') &&
                (cur[1] == L'S' || cur[1] == L's') &&
                cur[2] == L'_') {
                strip = true;
            }
            if (!strip) {
                block.insert(block.end(), cur, cur + len + 1);
            }
            cur += len + 1;
        }
        ::FreeEnvironmentStringsW(rawEnv);
        if (!block.empty()) {
            block.push_back(L'\0');
        }
        return block;
    };

    // Locate explorer.exe PID so launched target processes appear with normal shell parentage
    // (`InheritedFromUniqueProcessId == explorer.exe`) instead of `WinAppPatchHost.exe`.
    auto findExplorerPid = []() -> DWORD {
        if (HWND shellWnd = ::GetShellWindow()) {
            DWORD pid = 0;
            ::GetWindowThreadProcessId(shellWnd, &pid);
            if (pid != 0) return pid;
        }
        return 0;
    };

    // Query the target PEB ImageBaseAddress even while the primary thread is CREATE_SUSPENDED
    // (before LdrInitializeThunk runs, when CreateToolhelp32Snapshot would return 0 modules).
    auto querySuspendedProcessImageBase = [](HANDLE hProcess, bool targetIs64) -> uint64_t {
        if (!hProcess) return 0;
        using NtQueryInfoProcFn = LONG (NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
        static const NtQueryInfoProcFn fnNtQuery = reinterpret_cast<NtQueryInfoProcFn>(
            ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess"));
        if (!fnNtQuery) return 0;

        if (!targetIs64) {
            constexpr ULONG kProcessWow64Information = 26;
            ULONG_PTR peb32Addr = 0;
            if (fnNtQuery(hProcess, kProcessWow64Information, &peb32Addr, sizeof(peb32Addr), nullptr) >= 0 &&
                peb32Addr != 0) {
                uint32_t imgBase32 = 0;
                SIZE_T got = 0;
                if (::ReadProcessMemory(hProcess,
                                        reinterpret_cast<LPCVOID>(peb32Addr + 0x08u),
                                        &imgBase32, sizeof(imgBase32), &got) &&
                    got == sizeof(imgBase32) && imgBase32 != 0) {
                    return static_cast<uint64_t>(imgBase32);
                }
            }
        }

        struct DsProcessBasicInfo {
            PVOID Reserved1;
            PVOID PebBaseAddress;
            PVOID Reserved2[2];
            ULONG_PTR UniqueProcessId;
            PVOID Reserved3;
        };
        DsProcessBasicInfo pbi{};
        if (fnNtQuery(hProcess, 0 /*ProcessBasicInformation*/, &pbi, sizeof(pbi), nullptr) < 0 ||
            !pbi.PebBaseAddress) {
            return 0;
        }
        uint64_t imgBase64 = 0;
        SIZE_T got = 0;
        // 64-bit PEB::ImageBaseAddress is at +0x10
        if (::ReadProcessMemory(hProcess,
                                reinterpret_cast<const uint8_t*>(pbi.PebBaseAddress) + 0x10u,
                                &imgBase64, sizeof(imgBase64), &got) &&
            got == sizeof(imgBase64)) {
            return imgBase64;
        }
        return 0;
    };

    // RAII guard guaranteeing a CREATE_SUSPENDED primary thread is ALWAYS resumed (or
    // explicitly terminated on fatal abort) so no error path can ever lock/hang the target.
    struct SuspendedThreadGuard {
        HANDLE hThread = nullptr;
        HANDLE hProcess = nullptr;
        bool resumed = false;
        void resumeNow() noexcept {
            if (hThread && !resumed) {
                ::ResumeThread(hThread);
                resumed = true;
            }
        }
        void closeHandles() noexcept {
            if (hThread) { ::CloseHandle(hThread); hThread = nullptr; }
            if (hProcess) { ::CloseHandle(hProcess); hProcess = nullptr; }
        }
        ~SuspendedThreadGuard() {
            resumeNow();
            closeHandles();
        }
    };

    // RAII guard that briefly suspends all threads of a live running target during multi-byte
    // unpacked RAM patching, verifies no thread's RIP/EIP sits strictly inside a target patch
    // span (preventing mid-instruction corruption or process lockups), and ALWAYS resumes every
    // suspended thread on scope exit.
    struct ProcessThreadsFreezeGuard {
        std::vector<HANDLE> suspendedThreads;
        bool freezeAll(uint32_t pid) {
            const HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if (snap == INVALID_HANDLE_VALUE) return false;
            THREADENTRY32 te{};
            te.dwSize = sizeof(te);
            if (::Thread32First(snap, &te)) {
                do {
                    if (te.th32OwnerProcessID == pid) {
                        HANDLE ht = ::OpenThread(
                            THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION,
                            FALSE, te.th32ThreadID);
                        if (ht) {
                            if (::SuspendThread(ht) != static_cast<DWORD>(-1)) {
                                suspendedThreads.push_back(ht);
                            } else {
                                ::CloseHandle(ht);
                            }
                        }
                    }
                } while (::Thread32Next(snap, &te));
            }
            ::CloseHandle(snap);
            return !suspendedThreads.empty();
        }
        bool anyThreadInsideSpans(uint64_t moduleBase,
                                  const std::vector<ds::PeRepackPatchSpan>& spans,
                                  bool targetIs64) const {
            for (HANDLE ht : suspendedThreads) {
                uint64_t ip = 0;
                bool ok = false;
                if (targetIs64) {
                    CONTEXT ctx{};
                    ctx.ContextFlags = CONTEXT_CONTROL;
                    if (::GetThreadContext(ht, &ctx)) {
                        ip = ctx.Rip;
                        ok = true;
                    }
                } else {
                    WOW64_CONTEXT wctx{};
                    wctx.ContextFlags = WOW64_CONTEXT_CONTROL;
                    if (::Wow64GetThreadContext(ht, &wctx)) {
                        ip = static_cast<uint64_t>(wctx.Eip);
                        ok = true;
                    }
                }
                if (!ok) continue;
                for (const auto& sp : spans) {
                    const uint64_t lo = moduleBase + sp.rva;
                    const uint64_t hi = lo + sp.patchedBytes.size();
                    if (ip >= lo && ip < hi) return true;
                }
            }
            return false;
        }
        void resumeAll() noexcept {
            for (HANDLE ht : suspendedThreads) {
                ::ResumeThread(ht);
                ::CloseHandle(ht);
            }
            suspendedThreads.clear();
        }
        ~ProcessThreadsFreezeGuard() { resumeAll(); }
    };

    auto launchUntouchedChild = [&](uint32_t& childPidOut,
                                    bool startSuspended = false,
                                    HANDLE* hProcessOut = nullptr,
                                    HANDLE* hThreadOut = nullptr) -> bool {
        if (hProcessOut) *hProcessOut = nullptr;
        if (hThreadOut) *hThreadOut = nullptr;

        std::wstring cmdLine = L"\"" + targetW + L"\"";
        if (!forwardedArgsW.empty()) {
            cmdLine.push_back(L' ');
            cmdLine += forwardedArgsW;
        }
        std::vector<wchar_t> cleanEnv = buildSanitizedChildEnvBlock();
        LPVOID envPtr = cleanEnv.empty() ? nullptr : static_cast<LPVOID>(cleanEnv.data());
        DWORD baseFlags = CREATE_UNICODE_ENVIRONMENT | (startSuspended ? CREATE_SUSPENDED : 0u);

        PROCESS_INFORMATION pi{};
        bool created = false;
        bool spoofedParent = false;

        // Best-effort parent-process spoofing to explorer.exe (zero-debugger, normal parentage).
        const DWORD explorerPid = findExplorerPid();
        if (explorerPid != 0) {
            HANDLE hParent = ::OpenProcess(PROCESS_CREATE_PROCESS, FALSE, explorerPid);
            if (hParent) {
                SIZE_T attrSize = 0;
                ::InitializeProcThreadAttributeList(nullptr, 1, 0, &attrSize);
                if (attrSize > 0) {
                    std::vector<uint8_t> attrBuf(attrSize, 0);
                    auto* attrList = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attrBuf.data());
                    if (::InitializeProcThreadAttributeList(attrList, 1, 0, &attrSize)) {
                        if (::UpdateProcThreadAttribute(
                                attrList, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
                                &hParent, sizeof(hParent), nullptr, nullptr)) {
                            STARTUPINFOEXW siEx{};
                            siEx.StartupInfo.cb = sizeof(siEx);
                            siEx.lpAttributeList = attrList;
                            if (::CreateProcessW(
                                    targetW.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                                    baseFlags | EXTENDED_STARTUPINFO_PRESENT, envPtr,
                                    workDirW.empty() ? nullptr : workDirW.c_str(),
                                    &siEx.StartupInfo, &pi)) {
                                created = true;
                                spoofedParent = true;
                            }
                        }
                        ::DeleteProcThreadAttributeList(attrList);
                    }
                }
                ::CloseHandle(hParent);
            }
        }

        if (!created) {
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            created = ::CreateProcessW(
                targetW.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                baseFlags, envPtr,
                workDirW.empty() ? nullptr : workDirW.c_str(), &si, &pi) != FALSE;
        }

        if (!created) {
            const DWORD err = ::GetLastError();
            audit.write("ERROR", "CHILD_LAUNCH",
                        "CreateProcessW failed win32=" + std::to_string(err) + " target=\"" + targetUtf8 + "\"");
            std::wstring msg = L"Failed to launch target executable (Win32 error " +
                               std::to_wstring(err) + L"):\n" + targetW;
            ::MessageBoxW(nullptr, msg.c_str(), L"Patch Launcher", MB_OK | MB_ICONERROR);
            return false;
        }
        childPidOut = pi.dwProcessId;
        if (hProcessOut) {
            *hProcessOut = pi.hProcess;
        } else {
            ::CloseHandle(pi.hProcess);
        }
        if (hThreadOut) {
            *hThreadOut = pi.hThread;
        } else {
            ::CloseHandle(pi.hThread);
        }
        audit.write("INFO", "CHILD_LAUNCH",
                    "Spawned untouched target childPid=" + std::to_string(childPidOut) +
                    " suspended=" + (startSuspended ? "1" : "0") +
                    " explorerParent=" + (spoofedParent ? "1" : "0") +
                    " cleanEnv=" + (envPtr ? "1" : "0"));
        return true;
    };

    const std::string expectedLeafLower = [&]() {
        std::string s = Utf8FromWide(targetFs.filename().wstring().c_str());
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    }();

    auto tryAdoptRespawnedChild = [&](ds::ProcessManager& pm,
                                      uint32_t exitedPid,
                                      uint64_t parentCreationTime100ns,
                                      uint32_t& adoptedPidOut) -> bool {
        const auto procs = pm.enumerate();
        uint32_t bestPid = 0;
        uint64_t bestCreation = 0;
        for (const auto& proc : procs) {
            if (proc.pid == 0 || proc.pid == exitedPid) continue;
            std::string nameLower = proc.name;
            std::transform(nameLower.begin(), nameLower.end(), nameLower.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            const bool directChild = (proc.ppid == exitedPid);
            const bool sameImageRecent =
                !expectedLeafLower.empty() && nameLower == expectedLeafLower &&
                parentCreationTime100ns != 0 && proc.creationTime >= parentCreationTime100ns;
            if (!directChild && !sameImageRecent) continue;
            if (bestPid == 0 || proc.creationTime >= bestCreation) {
                bestPid = proc.pid;
                bestCreation = proc.creationTime;
            }
        }
        if (bestPid == 0) return false;
        adoptedPidOut = bestPid;
        return true;
    };

    // Inspect visible top-level windows/dialogs owned by `pid` for self-integrity /
    // "File corrupted" tamper alerts so Phase A/B do not mistake a blocking MessageBox
    // for a successful launch.
    auto detectChildTamperDialog = [](uint32_t pid, std::string& matchedOut) -> bool {
        matchedOut.clear();
        if (pid == 0) return false;
        struct TamperScanCtx {
            uint32_t pid = 0;
            bool found = false;
            std::string matched;
        };
        auto matchesTamperText = [](const std::wstring& w) -> bool {
            if (w.empty()) return false;
            std::string low;
            low.reserve(w.size());
            for (wchar_t ch : w) {
                if (ch >= L'A' && ch <= L'Z') low.push_back(static_cast<char>(ch - L'A' + L'a'));
                else if (ch >= 0x20 && ch < 0x7F) low.push_back(static_cast<char>(ch));
            }
            static constexpr const char* kNeedles[] = {
                "file corrupt", "is corrupt", "corrupted", "manipulated",
                "tampered", "integrity check", "checksum", "binary has been modified",
                "file has been modified", "executable has been modified",
            };
            for (const char* n : kNeedles) {
                if (low.find(n) != std::string::npos) return true;
            }
            return false;
        };
        TamperScanCtx ctx{ pid, false, {} };
        auto checkHwndText = [&](HWND hwnd) {
            if (ctx.found) return;
            wchar_t buf[512]{};
            const int len = ::GetWindowTextW(hwnd, buf, static_cast<int>(std::size(buf)) - 1);
            if (len > 0) {
                std::wstring w(buf, static_cast<size_t>(len));
                if (matchesTamperText(w)) {
                    ctx.found = true;
                    ctx.matched = Utf8FromWide(w.c_str());
                }
            }
        };
        struct EnumBundle {
            TamperScanCtx* ctx;
            decltype(checkHwndText)* check;
        } bundle{ &ctx, &checkHwndText };

        ::EnumWindows([](HWND hwnd, LPARAM lp) -> BOOL {
            auto* b = reinterpret_cast<EnumBundle*>(lp);
            if (!::IsWindowVisible(hwnd)) return TRUE;
            DWORD wpid = 0;
            ::GetWindowThreadProcessId(hwnd, &wpid);
            if (wpid != b->ctx->pid) return TRUE;
            (*b->check)(hwnd);
            if (!b->ctx->found) {
                ::EnumChildWindows(hwnd, [](HWND child, LPARAM clp) -> BOOL {
                    auto* cb = reinterpret_cast<EnumBundle*>(clp);
                    (*cb->check)(child);
                    return cb->ctx->found ? FALSE : TRUE;
                }, lp);
            }
            return b->ctx->found ? FALSE : TRUE;
        }, reinterpret_cast<LPARAM>(&bundle));

        if (ctx.found) matchedOut = std::move(ctx.matched);
        return ctx.found;
    };

    const bool useNonDebugRamMode =
        !cliOpts.forceDrMode &&
        (cliOpts.forceRamMode ||
         manifest.useMemoryWriteFallback ||
         manifest.virtualRules.empty());

    audit.write("INFO", "MODE_SELECT",
                useNonDebugRamMode
                    ? "Selected mode=non_debug_ram_patch (0 debuggers attached, DebugPort=0)"
                    : "Selected mode=hardware_dr_virtual_patch (zero-byte .text DR0-DR3)");

    if (useNonDebugRamMode) {
        if (manifest.memoryWriteSpans.empty()) {
            audit.write("ERROR", "RAM_NO_SPANS", "Non-debug RAM mode selected with 0 memoryWriteSpans");
            ::MessageBoxW(nullptr, L"Patch manifest contains no runtime memory patch spans.",
                          L"Patch Launcher", MB_OK | MB_ICONERROR);
            return 1;
        }
        uint32_t effectiveSettleMs = settleDelayMs;
        bool allowPreEntryPatch =
            cliOpts.forcePreEntry ||
            (!cliOpts.forcePostInit &&
             !manifest.hasSelfIntegrityCheck &&
             !manifest.isUnpackedTarget &&
             effectiveSettleMs == 0);
        if (!allowPreEntryPatch && effectiveSettleMs == 0 &&
            (manifest.hasSelfIntegrityCheck || manifest.isUnpackedTarget || cliOpts.forcePostInit)) {
            effectiveSettleMs = manifest.hasSelfIntegrityCheck ? 1200 : 600;
        }
        audit.write("INFO", "RAM_TIMING_POLICY",
                    "allowPreEntry=" + std::string(allowPreEntryPatch ? "1" : "0") +
                    " hasSelfIntegrityCheck=" + (manifest.hasSelfIntegrityCheck ? "1" : "0") +
                    " isUnpackedTarget=" + (manifest.isUnpackedTarget ? "1" : "0") +
                    " effectiveSettleMs=" + std::to_string(effectiveSettleMs));

        for (int attempt = 0; attempt < 2; ++attempt) {
            uint32_t childPid = 0;
            SuspendedThreadGuard suspGuard;
            if (!launchUntouchedChild(childPid, /*startSuspended=*/true,
                                      &suspGuard.hProcess, &suspGuard.hThread)) {
                return 1;
            }

            // Phase A — Zero-Race Pre-Entry Patching (CREATE_SUSPENDED, 0 debugger attached):
            // Only used when no self-integrity check or packer unpack verification is expected
            // to hash `.text` during startup (or when explicitly forced via `--pre-entry`).
            const uint64_t preEntryBase =
                querySuspendedProcessImageBase(suspGuard.hProcess, manifest.targetIs64);
            if (allowPreEntryPatch && preEntryBase != 0 && effectiveSettleMs == 0) {
                ds::ProcessMemorySession preSession;
                ds::ProcessMemoryOpenOptions preOpen;
                preOpen.requestWrite = true;
                preOpen.allowReadOnlyFallback = false;
                std::string preErr;
                if (preSession.open(childPid, preOpen, &preErr)) {
                    const auto preId = preSession.snapshot().identity;
                    bool allMatchedPreEntry = true;
                    std::vector<uint8_t> probeBuf;
                    std::vector<uint8_t> rebasedScratch;
                    for (const auto& sp : manifest.memoryWriteSpans) {
                        probeBuf.assign(sp.origBytes.size(), 0);
                        if (preSession.read(preId, preEntryBase + sp.rva,
                                            probeBuf.data(), probeBuf.size()) != probeBuf.size()) {
                            allMatchedPreEntry = false;
                            break;
                        }
                        const auto st = ds::MatchAndRebasePatchSpanForLiveBase(
                            sp, probeBuf, manifest.targetIs64,
                            manifest.sourceImageBase, manifest.sourceSizeOfImage,
                            preEntryBase, rebasedScratch);
                        if (st == ds::PatchSpanLiveMatchStatus::Mismatch) {
                            allMatchedPreEntry = false;
                            break;
                        }
                    }

                    if (allMatchedPreEntry) {
                        ds::ProcessMemoryWriteOptions writeOpts;
                        writeOpts.allowProtectionChange = true;
                        size_t appliedPre = 0;
                        size_t skippedPre = 0;
                        bool preWriteOk = true;
                        std::vector<uint8_t> rebasedPatched;
                        for (const auto& sp : manifest.memoryWriteSpans) {
                            std::vector<uint8_t> cur(sp.origBytes.size(), 0);
                            if (preSession.read(preId, preEntryBase + sp.rva, cur.data(), cur.size()) != cur.size()) {
                                preWriteOk = false;
                                audit.write("WARN", "PRE_ENTRY_VERIFY_READ_FAIL",
                                            "Pre-entry verify read failed at rva=" + FormatHexU64(sp.rva) +
                                            "; refusing blind write and falling back to post-init poll");
                                break;
                            }
                            const auto st = ds::MatchAndRebasePatchSpanForLiveBase(
                                sp, cur, manifest.targetIs64,
                                manifest.sourceImageBase, manifest.sourceSizeOfImage,
                                preEntryBase, rebasedPatched);
                            if (st == ds::PatchSpanLiveMatchStatus::AlreadyPatched) {
                                ++skippedPre;
                                continue;
                            }
                            if (st == ds::PatchSpanLiveMatchStatus::Mismatch) {
                                preWriteOk = false;
                                audit.write("WARN", "PRE_ENTRY_VERIFY_MISMATCH",
                                            "Pre-entry bytes changed/mismatched at rva=" + FormatHexU64(sp.rva) +
                                            "; refusing blind overwrite and falling back to post-init poll");
                                break;
                            }
                            const auto res = preSession.write(
                                preId, preEntryBase + sp.rva,
                                rebasedPatched.data(), rebasedPatched.size(), writeOpts);
                            if (!res.ok()) {
                                preWriteOk = false;
                                audit.write("WARN", "PRE_ENTRY_WRITE_FALLBACK",
                                            "Pre-entry write failed at rva=" + FormatHexU64(sp.rva) +
                                            " err=\"" + res.error + "\"; falling back to post-resume poll");
                                break;
                            }
                            ++appliedPre;
                        }
                        preSession.close();
                        if (preWriteOk) {
                            // Resume target and observe briefly without attaching any debugger:
                            // if an undetected startup self-CRC check aborts immediately OR pops a
                            // "File corrupted / manipulated" MessageBox dialog, terminate the failed
                            // pre-entry attempt and retry cleanly in post-init settle mode.
                            suspGuard.resumeNow();
                            bool earlyTamperOrCrash = false;
                            DWORD earlyExitCode = 0;
                            std::string tamperDialogText;
                            if (attempt == 0 && !cliOpts.forcePreEntry && suspGuard.hProcess) {
                                const uint64_t watchStart = ::GetTickCount64();
                                while (::GetTickCount64() - watchStart < 850) {
                                    const DWORD wr = ::WaitForSingleObject(suspGuard.hProcess, 50);
                                    if (wr == WAIT_OBJECT_0) {
                                        if (::GetExitCodeProcess(suspGuard.hProcess, &earlyExitCode) &&
                                            earlyExitCode != 0 && earlyExitCode != STILL_ACTIVE) {
                                            earlyTamperOrCrash = true;
                                        }
                                        break;
                                    }
                                    if (detectChildTamperDialog(childPid, tamperDialogText)) {
                                        earlyTamperOrCrash = true;
                                        (void)::TerminateProcess(suspGuard.hProcess, 1);
                                        break;
                                    }
                                }
                            }
                            suspGuard.closeHandles();
                            if (earlyTamperOrCrash) {
                                audit.write("WARN", "PRE_ENTRY_EARLY_EXIT_RETRY_POST_INIT",
                                            "Child pid=" + std::to_string(childPid) +
                                            (!tamperDialogText.empty()
                                                ? (" displayed tamper dialog \"" + tamperDialogText + "\"")
                                                : (" exited within 850ms (exitCode=" + std::to_string(earlyExitCode) + ")")) +
                                            " after pre-entry patch; retrying with post-init settle=1200ms");
                                allowPreEntryPatch = false;
                                effectiveSettleMs = 1200;
                                continue;
                            }
                            audit.write("INFO", "RAM_PRE_ENTRY_COMPLETE",
                                        "Applied " + std::to_string(appliedPre) +
                                        " pre-entry zero-debugger span(s) (skipped=" +
                                        std::to_string(skippedPre) + ") before instruction #1 at base=" +
                                        FormatHexU64(preEntryBase) + " for childPid=" +
                                        std::to_string(childPid));
                            return 0;
                        }
                    } else {
                        preSession.close();
                    }
                }
            }

            // Phase B — Post-Init / Packed Runtime-Unpacking PE:
            // Immediately resume the primary thread so startup self-CRC / packer verification
            // runs on 100% pristine bytes before we apply any live RAM patches.
            HANDLE hChildWait = nullptr;
            if ((manifest.hasSelfIntegrityCheck || cliOpts.forcePostInit || effectiveSettleMs >= 600) &&
                suspGuard.hProcess) {
                (void)::DuplicateHandle(::GetCurrentProcess(), suspGuard.hProcess,
                                        ::GetCurrentProcess(), &hChildWait,
                                        SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, 0);
            }
            suspGuard.resumeNow();
            suspGuard.closeHandles();
            if (hChildWait) {
                // For GUI apps with self-integrity checks, wait briefly for startup init/idle
                // (WaitForInputIdle returns immediately with WAIT_FAILED on console apps).
                const DWORD idleWait = (std::min)(static_cast<DWORD>(effectiveSettleMs), DWORD{2500});
                if (idleWait > 0) (void)::WaitForInputIdle(hChildWait, idleWait);
                ::CloseHandle(hChildWait);
                hChildWait = nullptr;
            }

            ds::ProcessMemorySession session;
            ds::ProcessMemoryOpenOptions openOpts;
            openOpts.requestWrite = false;
            openOpts.allowReadOnlyFallback = true;
            std::string openErr;
            if (!session.open(childPid, openOpts, &openErr)) {
                audit.write("ERROR", "SESSION_OPEN",
                            "Read-only readiness open failed childPid=" + std::to_string(childPid) +
                            " err=\"" + openErr + "\"");
                std::wstring msg = L"Could not open target process for unpack readiness check:\n" +
                                   WideFromUtf8(openErr);
                ::MessageBoxW(nullptr, msg.c_str(), L"Patch Launcher", MB_OK | MB_ICONERROR);
                return 1;
            }
            auto id = session.snapshot().identity;
            const uint64_t startMs = ::GetTickCount64();
            uint64_t matchedMs = 0;
            bool matchedEver = false;
            uint64_t moduleBase = preEntryBase;
            bool loggedBase = false;
            bool adoptedRespawnedChild = false;
            ds::ProcessManager pm;
            bool retryImmediate = false;

            for (;;) {
                const auto snap = session.snapshot();
                if (!snap.open || !snap.alive) {
                    const uint64_t elapsedMs = ::GetTickCount64() - startMs;
                    const std::string exitDesc = DescribeChildExitCode(childPid);
                    session.close();

                    uint32_t respawnedPid = 0;
                    if (!adoptedRespawnedChild &&
                        tryAdoptRespawnedChild(pm, childPid, id.creationTime100ns, respawnedPid)) {
                        std::string adoptErr;
                        if (session.open(respawnedPid, openOpts, &adoptErr)) {
                            adoptedRespawnedChild = true;
                            audit.write("INFO", "RAM_ADOPT_RESPAWNED_CHILD",
                                        "Initial unpacker wrapper pid=" + std::to_string(childPid) +
                                        " exited (" + exitDesc + "); adopted respawned target pid=" +
                                        std::to_string(respawnedPid));
                            childPid = respawnedPid;
                            id = session.snapshot().identity;
                            moduleBase = 0;
                            loggedBase = false;
                            matchedMs = 0;
                            continue;
                        }
                    }

                    if (attempt == 0 && matchedEver && effectiveSettleMs > 0) {
                        audit.write("WARN", "RAM_RETRY_ZERO_SETTLE",
                                    "Target childPid=" + std::to_string(childPid) +
                                    " exited during settle window (" + std::to_string(elapsedMs) +
                                    "ms, " + exitDesc + "); retrying with settleDelayMs=0");
                        effectiveSettleMs = 0;
                        retryImmediate = true;
                        break;
                    }
                    audit.write("ERROR", "RAM_CHILD_EXITED",
                                "Target childPid=" + std::to_string(childPid) +
                                " exited before runtime patches applied after " +
                                std::to_string(elapsedMs) + "ms (matchedEver=" +
                                (matchedEver ? "1" : "0") + ", moduleBase=" +
                                FormatHexU64(moduleBase) + ", " + exitDesc + ")");
                    return 1;
                }
                if (moduleBase == 0) {
                    const auto mods = pm.modules(childPid);
                    if (!mods.empty() && mods.front().base != 0) {
                        moduleBase = mods.front().base;
                    }
                }
                if (moduleBase != 0 && !loggedBase) {
                    loggedBase = true;
                    audit.write("INFO", "MODULE_BASE",
                                "Observed main moduleBase=" + FormatHexU64(moduleBase) +
                                " (sourceImageBase=" + FormatHexU64(manifest.sourceImageBase) +
                                ") for childPid=" + std::to_string(childPid));
                }
                bool allMatched = false;
                if (moduleBase != 0) {
                    allMatched = true;
                    std::vector<uint8_t> buf;
                    std::vector<uint8_t> rebasedScratch;
                    for (const auto& sp : manifest.memoryWriteSpans) {
                        buf.assign(sp.origBytes.size(), 0);
                        const size_t got = session.read(id, moduleBase + sp.rva, buf.data(), buf.size());
                        if (got != buf.size()) {
                            allMatched = false;
                            break;
                        }
                        const auto status = ds::MatchAndRebasePatchSpanForLiveBase(
                            sp, buf, manifest.targetIs64,
                            manifest.sourceImageBase, manifest.sourceSizeOfImage,
                            moduleBase, rebasedScratch);
                        if (status == ds::PatchSpanLiveMatchStatus::Mismatch) {
                            allMatched = false;
                            break;
                        }
                    }
                }
                const uint64_t nowMs = ::GetTickCount64();
                if (allMatched) {
                    matchedEver = true;
                    if (matchedMs == 0) matchedMs = nowMs;
                } else {
                    matchedMs = 0;
                }

                const bool settled = matchedMs != 0 && (nowMs - matchedMs >= effectiveSettleMs);
                const bool timedOut = (nowMs - startMs >= timeoutMs);
                if (settled || (timedOut && allMatched)) {
                    session.close();

                    ds::ProcessMemorySession writeSession;
                    ds::ProcessMemoryOpenOptions writeOpenOpts;
                    writeOpenOpts.requestWrite = true;
                    writeOpenOpts.allowReadOnlyFallback = false;
                    if (!writeSession.open(childPid, writeOpenOpts, &openErr) ||
                        writeSession.snapshot().identity != id) {
                        writeSession.close();
                        audit.write("ERROR", "RAM_WRITE_OPEN",
                                    "Could not open write session for childPid=" + std::to_string(childPid) +
                                    " err=\"" + openErr + "\"");
                        std::wstring msg = L"Could not open target process memory for runtime patching:\n" +
                                           WideFromUtf8(openErr);
                        ::MessageBoxW(nullptr, msg.c_str(), L"Patch Launcher", MB_OK | MB_ICONERROR);
                        return 1;
                    }

                    // Briefly freeze live threads with RAII guaranteed resume and verify no
                    // thread RIP/EIP sits strictly inside a multi-byte patch span so writes
                    // never shear an executing instruction or lock/deadlock the target process.
                    ProcessThreadsFreezeGuard freezeGuard;
                    for (int ripRetry = 0; ripRetry < 8; ++ripRetry) {
                        if (!freezeGuard.freezeAll(childPid)) break;
                        if (!freezeGuard.anyThreadInsideSpans(
                                moduleBase, manifest.memoryWriteSpans, manifest.targetIs64)) {
                            break;
                        }
                        freezeGuard.resumeAll();
                        ::Sleep(1);
                    }

                    ds::ProcessMemoryWriteOptions writeOpts;
                    writeOpts.allowProtectionChange = true;
                    size_t appliedCount = 0;
                    size_t alreadyPatchedCount = 0;
                    std::vector<uint8_t> rebasedPatched;
                    for (const auto& sp : manifest.memoryWriteSpans) {
                        std::vector<uint8_t> cur(sp.origBytes.size(), 0);
                        const size_t got = writeSession.read(id, moduleBase + sp.rva, cur.data(), cur.size());
                        if (got != cur.size()) {
                            freezeGuard.resumeAll();
                            writeSession.close();
                            audit.write("ERROR", "RAM_SPAN_VERIFY_READ_FAIL",
                                        "Refusing unverified write: read failed at rva=" + FormatHexU64(sp.rva));
                            ::MessageBoxW(nullptr,
                                          L"Aborted runtime RAM patch because live bytes could not be verified before writing.",
                                          L"Patch Launcher", MB_OK | MB_ICONERROR);
                            return 1;
                        }
                        const auto liveStatus = ds::MatchAndRebasePatchSpanForLiveBase(
                            sp, cur, manifest.targetIs64,
                            manifest.sourceImageBase, manifest.sourceSizeOfImage,
                            moduleBase, rebasedPatched);
                        if (liveStatus == ds::PatchSpanLiveMatchStatus::AlreadyPatched) {
                            ++alreadyPatchedCount;
                            continue;
                        }
                        if (liveStatus == ds::PatchSpanLiveMatchStatus::Mismatch) {
                            freezeGuard.resumeAll();
                            writeSession.close();
                            audit.write("ERROR", "RAM_SPAN_VERIFY_MISMATCH",
                                        "Refusing blind overwrite: live bytes mismatched expected origBytes at rva=" +
                                        FormatHexU64(sp.rva) + " (prevents code corruption)");
                            ::MessageBoxW(nullptr,
                                          L"Aborted runtime RAM patch because target bytes at the patch RVA did not match expected original instructions.",
                                          L"Patch Launcher", MB_OK | MB_ICONERROR);
                            return 1;
                        }
                        const auto res = writeSession.write(id, moduleBase + sp.rva,
                                                            rebasedPatched.data(), rebasedPatched.size(),
                                                            writeOpts);
                        if (!res.ok()) {
                            freezeGuard.resumeAll();
                            writeSession.close();
                            audit.write("ERROR", "RAM_SPAN_WRITE_FAIL",
                                        "Failed writing span rva=" + FormatHexU64(sp.rva) +
                                        " len=" + std::to_string(rebasedPatched.size()) +
                                        " err=\"" + res.error + "\"");
                            std::wstring msg = L"Runtime memory patch failed:\n" + WideFromUtf8(res.error);
                            ::MessageBoxW(nullptr, msg.c_str(), L"Patch Launcher", MB_OK | MB_ICONERROR);
                            return 1;
                        }
                        ++appliedCount;
                        audit.write("INFO", "RAM_SPAN_APPLIED",
                                    "Applied runtime memory span rva=" + FormatHexU64(sp.rva) +
                                    " va=" + FormatHexU64(moduleBase + sp.rva) +
                                    " len=" + std::to_string(rebasedPatched.size()));
                    }
                    freezeGuard.resumeAll();
                    writeSession.close();
                    // Stay strictly debugger-free in RAM mode (never auto-attach a Win32 debugger
                    // behind the user's back, which triggers "Debugger detected" on protected apps).
                    // If a tamper dialog or non-zero exit occurs right after patching on attempt 0,
                    // retry once with a longer zero-debugger post-init settle window so startup
                    // integrity checks complete on 100% pristine bytes first.
                    if (attempt == 0 && !cliOpts.forcePreEntry && appliedCount > 0 && effectiveSettleMs < 2500) {
                        HANDLE hWatch = ::OpenProcess(
                            SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                            FALSE, childPid);
                        if (hWatch) {
                            bool postPatchTamper = false;
                            std::string tamperMsg;
                            DWORD exitCode = 0;
                            const uint64_t postStart = ::GetTickCount64();
                            while (::GetTickCount64() - postStart < 750) {
                                const DWORD wr = ::WaitForSingleObject(hWatch, 50);
                                if (wr == WAIT_OBJECT_0) {
                                    if (::GetExitCodeProcess(hWatch, &exitCode) &&
                                        exitCode != 0 && exitCode != STILL_ACTIVE) {
                                        postPatchTamper = true;
                                    }
                                    break;
                                }
                                if (detectChildTamperDialog(childPid, tamperMsg)) {
                                    postPatchTamper = true;
                                    (void)::TerminateProcess(hWatch, 1);
                                    break;
                                }
                            }
                            ::CloseHandle(hWatch);
                            if (postPatchTamper) {
                                audit.write("WARN", "RAM_POST_PATCH_RETRY_LONGER_SETTLE",
                                            "Child pid=" + std::to_string(childPid) +
                                            (!tamperMsg.empty()
                                                ? (" displayed tamper dialog \"" + tamperMsg + "\"")
                                                : (" exited with code=" + std::to_string(exitCode))) +
                                            " after RAM patch; retrying debugger-free with settleDelayMs=2500 "
                                            "(pass --dr explicitly only if the target permits a debugger)");
                                allowPreEntryPatch = false;
                                effectiveSettleMs = 2500;
                                retryImmediate = true;
                                break;
                            }
                        }
                    }
                    audit.write("INFO", "RAM_COMPLETE",
                                "Completed runtime RAM patching for childPid=" + std::to_string(childPid) +
                                " applied=" + std::to_string(appliedCount) +
                                " skippedAlreadyPatched=" + std::to_string(alreadyPatchedCount) +
                                " elapsedMs=" + std::to_string(nowMs - startMs));
                    return 0;
                }
                if (timedOut) {
                    session.close();
                    audit.write("ERROR", "RAM_TIMEOUT",
                                "Timed out after " + std::to_string(nowMs - startMs) +
                                "ms waiting for unpacked bytes in childPid=" + std::to_string(childPid) +
                                " moduleBase=" + FormatHexU64(moduleBase));
                    ::MessageBoxW(nullptr, L"Timed out waiting for unpacked target bytes in memory.",
                                  L"Patch Launcher", MB_OK | MB_ICONWARNING);
                    return 1;
                }
                ::Sleep(2);
            }
            if (!retryImmediate) break;
        }
        return 1;
    }

    if (manifest.virtualRules.empty()) {
        audit.write("ERROR", "DR_NO_RULES", "Hardware DR mode selected with 0 virtualRules");
        ::MessageBoxW(nullptr, L"Patch manifest contains no virtual patch rules.",
                      L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
        return 1;
    }

    ds::Debugger dbg;
    ds::AntiDebugPolicy pol = ds::RecommendedAntiDebugPolicy();
    pol.pinnedDirectSyscallRvas = manifest.pinnedRvas;
    pol.virtualPatchRules = manifest.virtualRules;

    // Hybrid data-only spans (e.g. `.rdata`/`.data` string edits) that are not covered
    // by DR0-DR3 code rules. Applying only non-code spans keeps `.text` 100% zero-byte.
    std::vector<ds::PeRepackPatchSpan> hybridDataSpans;
    for (const auto& sp : manifest.memoryWriteSpans) {
        bool coveredByDr = false;
        for (const auto& rule : manifest.virtualRules) {
            if (rule.rva == sp.rva) { coveredByDr = true; break; }
        }
        if (!coveredByDr) hybridDataSpans.push_back(sp);
    }
    bool hybridDataApplied = hybridDataSpans.empty();
    auto applyHybridDataSpansToPid = [&](uint32_t pid, uint64_t creationTime100ns, uint64_t liveBase) {
        if (hybridDataApplied || hybridDataSpans.empty() || liveBase == 0) return;
        ds::ProcessMemorySession dataSession;
        ds::ProcessMemoryOpenOptions dataOpen;
        dataOpen.requestWrite = true;
        dataOpen.allowReadOnlyFallback = false;
        std::string dataErr;
        if (!dataSession.open(pid, dataOpen, &dataErr)) return;
        const auto dataId = dataSession.snapshot().identity;
        if (creationTime100ns != 0 && dataId.creationTime100ns != creationTime100ns) {
            dataSession.close();
            return;
        }
        ds::ProcessMemoryWriteOptions writeOpts;
        writeOpts.allowProtectionChange = true;
        std::vector<uint8_t> rebased;
        size_t applied = 0;
        for (const auto& sp : hybridDataSpans) {
            std::vector<uint8_t> cur(sp.origBytes.size(), 0);
            if (dataSession.read(dataId, liveBase + sp.rva, cur.data(), cur.size()) == cur.size()) {
                const auto st = ds::MatchAndRebasePatchSpanForLiveBase(
                    sp, cur, manifest.targetIs64,
                    manifest.sourceImageBase, manifest.sourceSizeOfImage,
                    liveBase, rebased);
                if (st == ds::PatchSpanLiveMatchStatus::AlreadyPatched) { ++applied; continue; }
                if (st == ds::PatchSpanLiveMatchStatus::Mismatch) rebased = sp.patchedBytes;
            } else {
                rebased = sp.patchedBytes;
            }
            if (dataSession.write(dataId, liveBase + sp.rva, rebased.data(), rebased.size(), writeOpts).ok())
                ++applied;
        }
        dataSession.close();
        if (applied > 0) {
            hybridDataApplied = true;
            audit.write("INFO", "DR_HYBRID_DATA_APPLIED",
                        "Applied " + std::to_string(applied) +
                        " non-code data/string span(s) while keeping .text 0-byte via DR0-DR3");
        }
    };

    auto startDirectSessionLaunch = [&]() -> bool {
        std::string polErr;
        if (!dbg.setAntiDebugPolicy(pol, &polErr)) {
            audit.write("ERROR", "DR_POLICY", "setAntiDebugPolicy failed: " + polErr);
            std::wstring msg = L"Could not configure virtual patch session:\n" + WideFromUtf8(polErr);
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
            return false;
        }
        ds::DbgLaunchRequest req;
        req.executable = targetUtf8;
        req.breakAtEntry = false;
        req.runFreely = true;
        std::string launchErr;
        if (dbg.requestLaunch(std::move(req), &launchErr) == 0) {
            audit.write("ERROR", "DR_LAUNCH_QUEUE", "requestLaunch failed: " + launchErr);
            std::wstring msg = L"Could not start target session:\n" + WideFromUtf8(launchErr);
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
            return false;
        }
        while (dbg.lifecycleSnapshot().busy) ::Sleep(20);
        const auto ls = dbg.lifecycleSnapshot();
        if (!ls.succeeded) {
            audit.write("ERROR", "DR_LAUNCH", "Direct stealth launch failed: " + ls.error);
            std::wstring msg = L"Target launch failed:\n" + WideFromUtf8(ls.error);
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
            return false;
        }
        audit.write("INFO", "DR_LAUNCH", "Direct stealth virtual-patch session launched");
        return true;
    };

    if (manifest.immediateDebugLaunch) {
        if (!startDirectSessionLaunch()) return 1;
    } else {
        uint32_t childPid = 0;
        if (!launchUntouchedChild(childPid)) return 1;

        ds::ProcessMemorySession session;
        ds::ProcessMemoryOpenOptions openOpts;
        openOpts.requestWrite = false;
        openOpts.allowReadOnlyFallback = true;
        std::string openErr;
        if (!session.open(childPid, openOpts, &openErr)) {
            audit.write("ERROR", "DR_READINESS_OPEN",
                        "Could not open childPid=" + std::to_string(childPid) +
                        " for DR unpack check: " + openErr);
            std::wstring msg = L"Could not open target process for unpack readiness check:\n" +
                               WideFromUtf8(openErr);
            ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
            return 1;
        }
        auto id = session.snapshot().identity;
        const uint64_t startMs = ::GetTickCount64();
        uint64_t matchedMs = 0;
        uint64_t moduleBase = 0;
        bool adoptedRespawnedChild = false;
        ds::ProcessManager pm;

        for (;;) {
            const auto snap = session.snapshot();
            if (!snap.open || !snap.alive) {
                const std::string exitDesc = DescribeChildExitCode(childPid);
                session.close();
                uint32_t respawnedPid = 0;
                if (!adoptedRespawnedChild &&
                    tryAdoptRespawnedChild(pm, childPid, id.creationTime100ns, respawnedPid)) {
                    std::string adoptErr;
                    if (session.open(respawnedPid, openOpts, &adoptErr)) {
                        adoptedRespawnedChild = true;
                        audit.write("INFO", "DR_ADOPT_RESPAWNED_CHILD",
                                    "Initial wrapper pid=" + std::to_string(childPid) +
                                    " exited; adopted respawned pid=" + std::to_string(respawnedPid));
                        childPid = respawnedPid;
                        id = session.snapshot().identity;
                        moduleBase = 0;
                        matchedMs = 0;
                        continue;
                    }
                }
                audit.write("WARN", "DR_CHILD_EXITED_PRE_ATTACH",
                            "ChildPid=" + std::to_string(childPid) +
                            " exited before virtual-patch attach (" + exitDesc + ")");
                return 0;
            }
            if (TargetHasHiddenThread(childPid)) {
                session.close();
                audit.write("WARN", "DR_HIDDEN_THREAD_RELAUNCH",
                            "Detected ThreadHideFromDebugger on childPid=" + std::to_string(childPid) +
                            "; terminating and relaunching under direct stealth session");
                TerminateProcessMatchingCreationTime(childPid, id.creationTime100ns);
                if (!startDirectSessionLaunch()) return 1;
                break;
            }
            if (moduleBase == 0) {
                const auto mods = pm.modules(childPid);
                if (!mods.empty() && mods.front().base != 0)
                    moduleBase = mods.front().base;
            }
            bool unpackedMatched = false;
            if (moduleBase != 0) {
                unpackedMatched = true;
                std::vector<uint8_t> buf;
                std::vector<uint8_t> scratch;
                for (const auto& rule : manifest.virtualRules) {
                    buf.assign(rule.origBytes.size(), 0);
                    const size_t got = session.read(id, moduleBase + rule.rva, buf.data(), buf.size());
                    if (got != buf.size()) {
                        unpackedMatched = false;
                        break;
                    }
                    ds::PeRepackPatchSpan ruleSpan{rule.rva, rule.origBytes, rule.origBytes};
                    if (ds::MatchAndRebasePatchSpanForLiveBase(
                            ruleSpan, buf, manifest.targetIs64,
                            manifest.sourceImageBase, manifest.sourceSizeOfImage,
                            moduleBase, scratch) == ds::PatchSpanLiveMatchStatus::Mismatch) {
                        unpackedMatched = false;
                        break;
                    }
                }
            }
            const uint64_t nowMs = ::GetTickCount64();
            if (unpackedMatched) {
                if (matchedMs == 0) matchedMs = nowMs;
            } else {
                matchedMs = 0;
            }

            const bool settled = matchedMs != 0 && (nowMs - matchedMs >= settleDelayMs);
            const bool timedOut = (nowMs - startMs >= timeoutMs);
            if (settled || (timedOut && unpackedMatched)) {
                session.close();
                applyHybridDataSpansToPid(childPid, id.creationTime100ns, moduleBase);
                std::string polErr;
                if (!dbg.setAntiDebugPolicy(pol, &polErr)) {
                    audit.write("ERROR", "DR_POLICY", "setAntiDebugPolicy failed before attach: " + polErr);
                    std::wstring msg = L"Could not configure virtual patch rules:\n" + WideFromUtf8(polErr);
                    ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
                    return 1;
                }
                if (dbg.requestAttach(childPid, id.creationTime100ns, /*runFreely=*/true) == 0) {
                    audit.write("ERROR", "DR_ATTACH_QUEUE",
                                "requestAttach returned 0 for childPid=" + std::to_string(childPid));
                    ::MessageBoxW(nullptr, L"Could not queue register virtual patch attach.",
                                  L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
                    return 1;
                }
                while (dbg.lifecycleSnapshot().busy) ::Sleep(20);
                const auto ls = dbg.lifecycleSnapshot();
                if (!ls.succeeded) {
                    audit.write("ERROR", "DR_ATTACH",
                                "Virtual patch attach failed for childPid=" + std::to_string(childPid) +
                                ": " + ls.error);
                    std::wstring msg = L"Could not attach virtual patch session:\n" + WideFromUtf8(ls.error);
                    ::MessageBoxW(nullptr, msg.c_str(), L"DisasmStudio Patch Launcher", MB_OK | MB_ICONERROR);
                    return 1;
                }
                audit.write("INFO", "DR_ATTACH",
                            "Attached hardware DR virtual-patch session to childPid=" +
                            std::to_string(childPid) + " moduleBase=" + FormatHexU64(moduleBase));
                break;
            }
            if (timedOut) {
                session.close();
                audit.write("ERROR", "DR_TIMEOUT",
                            "Timed out after " + std::to_string(nowMs - startMs) +
                            "ms waiting for unpacked bytes before DR attach on childPid=" +
                            std::to_string(childPid));
                ::MessageBoxW(nullptr, L"Timed out waiting for unpacked target bytes before virtual patch attach.",
                              L"DisasmStudio Patch Launcher", MB_OK | MB_ICONWARNING);
                return 1;
            }
            ::Sleep(10);
        }
    }

    const size_t expectedArmed = (std::min)(manifest.virtualRules.size(), ds::kDirectSyscallMaxDrSlots);
    uint64_t unpackedObservedTickMs = 0;
    bool syncRequested = false;
    bool detachRequested = false;

    while (dbg.snapshot().attached() || dbg.lifecycleSnapshot().busy) {
        const auto snap = dbg.snapshot();
        if (snap.attached()) {
            const auto targetId = snap.targetIdentity();
            if (snap.state == ds::DbgState::Paused && !detachRequested && targetId.valid()) {
                detachRequested = (dbg.requestDetach(targetId) != 0);
                if (detachRequested) {
                    audit.write("WARN", "DR_UNEXPECTED_PAUSE_DETACH",
                                "Target paused unexpectedly during free-run session; requested clean detach");
                }
            } else if (!syncRequested &&
                       snap.antiDebug.virtualPatchesArmed < expectedArmed &&
                       !snap.modules.empty() &&
                       targetId.valid()) {
                const uint64_t base = snap.modules.front().base;
                if (base != 0) {
                    bool allUnpacked = true;
                    std::vector<uint8_t> buf;
                    std::vector<uint8_t> scratch;
                    for (size_t i = 0; i < expectedArmed; ++i) {
                        const auto& rule = manifest.virtualRules[i];
                        buf.assign(rule.origBytes.size(), 0);
                        const size_t got = dbg.readMemory(
                            targetId, ds::RuntimeVA{base + rule.rva},
                            std::span<uint8_t>(buf.data(), buf.size()));
                        if (got != buf.size()) {
                            allUnpacked = false;
                            break;
                        }
                        ds::PeRepackPatchSpan ruleSpan{rule.rva, rule.origBytes, rule.origBytes};
                        if (ds::MatchAndRebasePatchSpanForLiveBase(
                                ruleSpan, buf, manifest.targetIs64,
                                manifest.sourceImageBase, manifest.sourceSizeOfImage,
                                base, scratch) == ds::PatchSpanLiveMatchStatus::Mismatch) {
                            allUnpacked = false;
                            break;
                        }
                    }
                    if (allUnpacked) {
                        const uint64_t nowMs = ::GetTickCount64();
                        if (unpackedObservedTickMs == 0) {
                            unpackedObservedTickMs = nowMs;
                        }
                        if (nowMs - unpackedObservedTickMs >= settleDelayMs) {
                            applyHybridDataSpansToPid(targetId.pid, dbg.processCreationTimeForSession(targetId), base);
                            syncRequested = dbg.requestVirtualPatchSync(targetId);
                            if (syncRequested) {
                                audit.write("INFO", "DR_SYNC",
                                            "Requested deferred DR virtual-patch arming sync at base=" +
                                            FormatHexU64(base));
                            }
                        }
                    } else {
                        unpackedObservedTickMs = 0;
                    }
                }
            }
        }
        ::Sleep(25);
    }
    audit.write("INFO", "DR_COMPLETE", "Hardware DR virtual-patch session ended cleanly");
    return 0;
}

static int RunApplication(HINSTANCE hInstance) {
    std::vector<std::string> startupPaths;
    size_t omittedStartupPaths = 0;
    bool runManifestMode = false;
    PatchLauncherCliOptions manifestCliOpts;
    bool isStealthHostChild = false;
    bool forceStealthCli = false;
    std::wstring manifestPathW;
    std::wstring forwardedArgsW;
    int argc = 0;
    if (wchar_t** argv = ::CommandLineToArgvW(::GetCommandLineW(), &argc)) {
        for (int i = 1; i < argc; ++i) {
            if (std::wcscmp(argv[i], L"--stealth-host") == 0) {
                isStealthHostChild = true;
                continue;
            }
            if (std::wcscmp(argv[i], L"--stealth") == 0) {
                forceStealthCli = true;
                continue;
            }
            if (std::wcscmp(argv[i], L"--run-patch-manifest") == 0) {
                runManifestMode = true;
                if (i + 1 < argc) {
                    manifestPathW = argv[i + 1];
                    const int nextIdx = i + 2;
                    bool sawDoubleDash = false;
                    for (int j = nextIdx; j < argc; ++j) {
                        if (!sawDoubleDash && std::wcscmp(argv[j], L"--") == 0) {
                            sawDoubleDash = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--unpacked") == 0 ||
                            std::wcscmp(argv[j], L"--prefer-unpacked") == 0) {
                            manifestCliOpts.preferUnpackedCli = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--dr") == 0) {
                            manifestCliOpts.forceDrMode = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--force-ram") == 0) {
                            manifestCliOpts.forceRamMode = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--no-proc-check") == 0) {
                            manifestCliOpts.skipProcCheck = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--verify") == 0 ||
                            std::wcscmp(argv[j], L"--status") == 0) {
                            manifestCliOpts.verifyOnly = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--dry-run") == 0) {
                            manifestCliOpts.dryRunOnly = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--list") == 0) {
                            manifestCliOpts.listOnly = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--pre-entry") == 0) {
                            manifestCliOpts.forcePreEntry = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--post-init") == 0) {
                            manifestCliOpts.forcePostInit = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--in-place") == 0) {
                            manifestCliOpts.inPlaceOffline = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--rollback") == 0 ||
                            std::wcscmp(argv[j], L"--restore") == 0) {
                            manifestCliOpts.rollbackOffline = true;
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--copy") == 0) {
                            manifestCliOpts.copyOffline = true;
                            if (j + 1 < argc && argv[j + 1][0] != L'-') {
                                manifestCliOpts.copyOutputPathW = argv[++j];
                            }
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--target") == 0 && j + 1 < argc) {
                            manifestCliOpts.explicitTargetPathW = argv[++j];
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--settle-ms") == 0 && j + 1 < argc) {
                            wchar_t* endPtr = nullptr;
                            const unsigned long v = std::wcstoul(argv[++j], &endPtr, 10);
                            if (endPtr && *endPtr == L'\0') {
                                manifestCliOpts.overrideSettleMs =
                                    static_cast<uint32_t>(std::min<unsigned long>(v, 60000ul));
                            }
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--timeout-ms") == 0 && j + 1 < argc) {
                            wchar_t* endPtr = nullptr;
                            const unsigned long v = std::wcstoul(argv[++j], &endPtr, 10);
                            if (endPtr && *endPtr == L'\0') {
                                manifestCliOpts.overrideTimeoutMs =
                                    static_cast<uint32_t>(std::clamp<unsigned long>(v, 500ul, 120000ul));
                            }
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--wait") == 0) {
                            continue;
                        }
                        if (std::wcscmp(argv[j], L"--log") == 0 && j + 1 < argc) {
                            manifestCliOpts.explicitLogPathW = argv[++j];
                            continue;
                        }
                        if (!forwardedArgsW.empty()) forwardedArgsW.push_back(L' ');
                        forwardedArgsW += QuoteWin32CommandArg(argv[j]);
                    }
                    if (manifestPathW.empty()) {
                        ::MessageBoxW(nullptr,
                                      L"Usage: DisasmStudio.exe --run-patch-manifest <path.dspatch|path.patch.json> [--prefer-unpacked] [--log <path.log>] [-- [--verify|--status|--dry-run|--list|--copy [out.exe]|--in-place|--rollback|--wait] [--dr|--force-ram] [--settle-ms <N>] [--timeout-ms <N>] [--target <exe>] [--no-proc-check] <target args...>]",
                                      L"Patch Launcher", MB_OK | MB_ICONERROR);
                        ::LocalFree(argv);
                        return 1;
                    }
                    ::LocalFree(argv);
                    return RunPatchLauncherManifestSession(manifestPathW, forwardedArgsW, manifestCliOpts);
                }
                break;
            }
            if (startupPaths.size() == ds::DocumentManager::kMaxDocuments) {
                ++omittedStartupPaths;
                continue;
            }
            auto path = Utf8FromWide(argv[i]);
            if (path.empty()) ++omittedStartupPaths;
            else startupPaths.push_back(std::move(path));
        }
        ::LocalFree(argv);
    }

    if (runManifestMode) {
        if (manifestPathW.empty()) {
            ::MessageBoxW(nullptr,
                          L"Usage: DisasmStudio.exe --run-patch-manifest <path.dspatch|path.patch.json> [--prefer-unpacked] [--log <path.log>] [-- [--verify|--status|--dry-run|--list|--copy [out.exe]|--in-place|--rollback|--wait] [--dr|--force-ram] [--settle-ms <N>] [--timeout-ms <N>] [--target <exe>] [--no-proc-check] <target args...>]",
                          L"Patch Launcher", MB_OK | MB_ICONERROR);
            return 1;
        }
        return RunPatchLauncherManifestSession(manifestPathW, forwardedArgsW, manifestCliOpts);
    }

    // Check persisted Stealth Mode before creating any window so running-process
    // enumerators never observe `DisasmStudio.exe` during static binary analysis.
    bool stealthModeStartup = forceStealthCli;
    if (!stealthModeStartup) {
        char appdataBuf[MAX_PATH] = {0};
        if (::GetEnvironmentVariableA("APPDATA", appdataBuf, sizeof(appdataBuf)) > 0) {
            const std::string prefsFile = std::string(appdataBuf) + "\\DisasmStudio\\prefs.ini";
            ds::PreferencesData defaults;
            const ds::PreferencesBounds bounds{
                static_cast<int>(ds::theme::ThemeId::Count),
                static_cast<int>(ds::theme::Density::Compact),
                static_cast<int>(ds::theme::Density::Spacious),
            };
            ds::PreferencesData loaded;
            if (ds::LoadPreferencesFile(prefsFile, defaults, bounds, loaded) !=
                ds::atomic_file::ReadSource::None) {
                stealthModeStartup = loaded.stealthMode;
            }
        }
    }
    if (stealthModeStartup && !isStealthHostChild && !ds::IsCurrentProcessStealthNamed()) {
        if (ds::StageAndLaunchStealthHost(startupPaths)) {
            return 0;
        }
    }

    // Per-monitor DPI awareness BEFORE any window exists, so Windows hands us
    // real pixels (no blurry bitmap upscaling) on HiDPI/4K displays. We then
    // scale fonts + style by the window's DPI ourselves for a crisp UI.
    ImGui_ImplWin32_EnableDpiAwareness();

    WNDCLASSEXW wc = { sizeof(wc), CS_CLASSDC, WndProc, 0L, 0L,
                       hInstance, nullptr, nullptr,
                       (HBRUSH)::GetStockObject(BLACK_BRUSH), nullptr,
                       L"StudioWorkspaceWnd", nullptr };
    // Application icon (embedded via app.rc): large for alt-tab/taskbar, small
    // for the window caption. Loaded from the multi-resolution app.ico.
    wc.hIcon   = (HICON)::LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
                                     0, 0, LR_DEFAULTSIZE | LR_SHARED);
    wc.hIconSm = (HICON)::LoadImageW(hInstance, MAKEINTRESOURCEW(IDI_APPICON), IMAGE_ICON,
                                     ::GetSystemMetrics(SM_CXSMICON),
                                     ::GetSystemMetrics(SM_CYSMICON), LR_SHARED);
    if (!::RegisterClassExW(&wc)) {
        ::MessageBoxW(nullptr, L"Could not register the application window class.",
                      L"Startup failed", MB_OK | MB_ICONERROR);
        return 1;
    }
    HWND hwnd = ::CreateWindowW(wc.lpszClassName,
                                stealthModeStartup ? L"Workspace Host" : L"Studio Workspace",
                                WS_OVERLAPPEDWINDOW, 100, 100, 1600, 960,
                                nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd) {
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        ::MessageBoxW(nullptr, L"Could not create the application window.",
                      L"Startup failed", MB_OK | MB_ICONERROR);
        return 1;
    }
    g_MainWindow = hwnd;
    ApplyNativeWindowChrome(hwnd);

    if (!CreateDeviceD3D(hwnd)) {
        CleanupDeviceD3D();
        g_MainWindow = nullptr;
        ::DestroyWindow(hwnd);
        ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return 1;
    }

    ::ShowWindow(hwnd, SW_SHOWMAXIMIZED);
    ::UpdateWindow(hwnd);

    // --- ImGui setup ---
    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    // Browser-style single main window. The CFG and pseudocode sub-views can still
    // be popped into their own OS tool windows, so enable multi-viewport. The fixed
    // workbench deliberately does not enable ImGui docking.
    io.ConfigFlags |= ImGuiConfigFlags_ViewportsEnable;
    // Let ImGui preserve logical window/layout sizes when viewport DPI changes.
    // Fonts are deliberately not bitmap-scaled by ImGui: the host rebuilds a
    // crisp atlas at the destination monitor's native DPI instead.
    io.ConfigFlags |= ImGuiConfigFlags_DpiEnableScaleViewports;
    io.ConfigViewportsNoTaskBarIcon = true;   // popped panels are tools, not separate apps

    // Persist the panel layout across sessions in %APPDATA%\DisasmStudio\imgui.ini.
    // ImGui stores the pointer (not a copy), so the path must outlive the context —
    // a function-local static is fine for the program's lifetime.
    static std::string iniPath;
    {
        char appdata[MAX_PATH] = {0};
        if (GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata))) {
            std::string dir = std::string(appdata) + "\\DisasmStudio";
            CreateDirectoryA(dir.c_str(), nullptr);
            iniPath = dir + "\\imgui.ini";
            io.IniFilename = iniPath.c_str();
        } else {
            io.IniFilename = nullptr;   // no APPDATA: don't persist
        }
    }

    ImGui::StyleColorsDark();
    ImGuiStyle& style = ImGui::GetStyle();
    if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable) {
        style.WindowRounding = 0.0f;
        style.Colors[ImGuiCol_WindowBg].w = 1.0f;
    }

    if (!ImGui_ImplWin32_Init(hwnd))
        throw std::runtime_error("Dear ImGui Win32 backend initialization failed");
    if (!ImGui_ImplDX11_Init(g_pd3dDevice, g_pd3dDeviceContext))
        throw std::runtime_error("Dear ImGui DirectX 11 backend initialization failed");

    // DPI scale for the display this window opened on. Fonts are loaded at the
    // scaled pixel size (so glyphs are crisp, not stretched) and the style metrics
    // are scaled to match via theme::SetUiScale (consumed when the theme applies).
    const float dpi = ImGui_ImplWin32_GetDpiScaleForHwnd(hwnd);
    ds::theme::SetUiScale(dpi);
    g_AppliedDpi = static_cast<UINT>(ds::theme::UiScale() * kDefaultDpi + 0.5f);
    g_PendingDpi = 0; // a pre-init notification is already reflected by the HWND

    // UI + mono faces, with the Segoe MDL2 icon font merged in (see Fonts.cpp).
    ds::ui::LoadFonts(ds::theme::UiScale());

    // The shell stages all supplied files through its bounded asynchronous
    // loader and the existing loss-preventing document transition barrier.
    ds::App app;
    app.queueOpenFiles(std::move(startupPaths), omittedStartupPaths);
    g_App = &app;
    ::DragAcceptFiles(hwnd, TRUE);

    bool running = true;
    bool graphicsUnavailable = false;
    bool graphicsFailurePrompted = false;
    const wchar_t* graphicsFailure = L"Rendering is unavailable.";
    auto beginGraphicsShutdown = [&](const wchar_t* reason) {
        if (graphicsUnavailable) return;
        graphicsUnavailable = true;
        graphicsFailure = reason;
        graphicsFailurePrompted = false;
        std::wstring message = reason;
        message += L"\n\nRendering has stopped. DisasmStudio will finish accepted file writes, "
                   L"detach the debugger and save the current document before closing. "
                   L"If any step needs attention, the application will stay open and show the reason.";
        ::MessageBoxW(hwnd, message.c_str(), L"DisasmStudio graphics error",
                      MB_OK | MB_ICONERROR);
        app.requestExit();
    };
    // Idle throttle: when nothing is animating, block waiting for input instead of
    // spinning the GPU at vsync. `framesToRender` keeps a short burst of frames going
    // after any activity so ImGui animations (fades, scrolls) settle, and the finite
    // wait timeout is a backstop so any missed wake (e.g. a late analysis result)
    // self-corrects within a quarter second.
    int framesToRender = 4;
    while (running) {
        // Sleep until an input message arrives (or the fallback elapses) only when
        // fully idle: no queued frames and nothing the app wants animated.
        if (!graphicsUnavailable && framesToRender <= 0 && !app.wantsContinuousRedraw())
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);

        MSG msg;
        bool gotMsg = false;
        while (::PeekMessage(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
            ::TranslateMessage(&msg);
            ::DispatchMessage(&msg);
            if (msg.message == WM_QUIT) running = false;
            gotMsg = true;
        }
        if (g_CloseRequested) {
            g_CloseRequested = false;
            graphicsFailurePrompted = false;
            app.requestExit();
            framesToRender = 4;
        }
        if (!running) break;
        if (gotMsg) framesToRender = 4;   // keep rendering briefly after any input

        // Cleanup and file completions must advance even when rendering is
        // occluded or unavailable. Only App can authorize final teardown.
        if (graphicsUnavailable || app.exitPending())
            app.pollExitWithoutRendering();
        if (app.wantsExit()) break;
        if (graphicsUnavailable) {
            if (!app.exitPending() && !graphicsFailurePrompted) {
                std::wstring message = graphicsFailure;
                message += L"\n\nClosing has stopped because cleanup or document saving "
                           L"still needs attention:\n\n";
                const std::wstring reason = WideFromUtf8(app.exitFailureReason());
                message += reason.empty() ? L"The current document or debugger session needs attention." : reason;
                message += L"\n\nRetry attempts a safe close again. Cancel keeps the application "
                           L"and its retained session open without rendering. Use the window's Close "
                           L"command to retry later.";
                graphicsFailurePrompted = true;
                if (::MessageBoxW(hwnd, message.c_str(), L"DisasmStudio could not close",
                                    MB_RETRYCANCEL | MB_ICONERROR | MB_DEFBUTTON2) == IDRETRY) {
                    graphicsFailurePrompted = false;
                    app.requestExit();
                }
            }
            if (app.wantsExit()) break;
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);
            continue;
        }

        // WM_DPICHANGED may arrive in a burst while the window crosses monitor
        // boundaries. Consume only the latest value, outside any ImGui frame,
        // and rebuild the atlas + its DX11 texture as one operation.
        if (ApplyPendingDpiChange()) framesToRender = 4;
        if (!g_DpiResourcesValid) {
            // Device-object creation failed. Rendering with the atlas texture
            // absent is unsafe, so keep pumping messages and retry at a bounded
            // rate. A newer WM_DPICHANGED replaces the queued DPI naturally.
            ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 250, QS_ALLINPUT);
            continue;
        }

        // Skip rendering when minimized/occluded to save GPU.
        if (g_SwapChainOccluded) {
            const HRESULT visibility = g_pSwapChain->Present(0, DXGI_PRESENT_TEST);
            if (visibility == DXGI_STATUS_OCCLUDED) {
                ::MsgWaitForMultipleObjects(0, nullptr, FALSE, 100, QS_ALLINPUT);
                continue;
            }
            if (FAILED(visibility)) {
                beginGraphicsShutdown(L"The Direct3D display check failed. The graphics device may have been removed or reset.");
                continue;
            }
        }
        g_SwapChainOccluded = false;

        if (g_ResizeWidth != 0 && g_ResizeHeight != 0) {
            CleanupRenderTarget();
            HRESULT hr = g_pSwapChain->ResizeBuffers(0, g_ResizeWidth, g_ResizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_ResizeWidth = g_ResizeHeight = 0;
            // Do not recreate or use resources from a failed swap chain. Keep
            // native message handling and App's safe-close boundary alive.
            if (FAILED(hr) || !CreateRenderTarget()) {
                beginGraphicsShutdown(L"The Direct3D swap chain could not be resized. The graphics device may have been removed or reset.");
                continue;
            }
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();

        app.render();
        ImGui::Render();
        if (app.wantsExit()) break;
        // Skip the main target when it is unavailable (e.g. a failed ResizeBuffers on
        // device-removed) so we never bind/clear a null render-target view.
        if (g_mainRenderTargetView) {
            const ImVec4 clear = ds::theme::col::windowBg();   // match the active theme (incl. Light)
            const float c[4] = { clear.x * clear.w, clear.y * clear.w, clear.z * clear.w, clear.w };
            g_pd3dDeviceContext->OMSetRenderTargets(1, &g_mainRenderTargetView, nullptr);
            g_pd3dDeviceContext->ClearRenderTargetView(g_mainRenderTargetView, c);
            ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        }

        if (io.ConfigFlags & ImGuiConfigFlags_ViewportsEnable) {
            ImGui::UpdatePlatformWindows();
            ImGui::RenderPlatformWindowsDefault();
        }

        HRESULT hr = g_pSwapChain->Present(1, 0); // vsync on
        g_SwapChainOccluded = (hr == DXGI_STATUS_OCCLUDED);
        if (FAILED(hr) && hr != DXGI_STATUS_OCCLUDED) {
            beginGraphicsShutdown(L"The Direct3D device could not present the frame. It may have been removed or reset.");
        }

        // Decide whether to keep rendering: stay at full rate while the app wants
        // animation (background work / debugging) or the user is mid-interaction
        // (an active widget, text input, or a held mouse button — these can animate
        // without generating new window messages); otherwise spend down the burst.
        if (app.wantsContinuousRedraw() || ImGui::IsAnyItemActive() || io.WantTextInput ||
            ImGui::IsMouseDown(ImGuiMouseButton_Left))
            framesToRender = 4;
        else if (framesToRender > 0)
            --framesToRender;
    }

    // Flush the panel layout now: ImGui's ~5 s autosave timer may not have fired for a
    // change made just before exit, and DestroyContext() does not save.
    if (io.IniFilename) ImGui::SaveIniSettingsToDisk(io.IniFilename);

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();

    CleanupDeviceD3D();
    g_App = nullptr;
    ::DestroyWindow(hwnd);
    g_MainWindow = nullptr;
    ::UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int) {
    try {
        return RunApplication(hInstance);
    } catch (const std::exception& exception) {
        std::string message = "DisasmStudio encountered an unrecoverable error and must close.\n\n";
        message += exception.what();
        ::MessageBoxA(nullptr, message.c_str(), "DisasmStudio fatal error", MB_OK | MB_ICONERROR);
    } catch (...) {
        ::MessageBoxW(nullptr,
                      L"DisasmStudio encountered an unknown unrecoverable error and must close.",
                      L"DisasmStudio fatal error", MB_OK | MB_ICONERROR);
    }
    return 1;
}

// --- D3D helpers -------------------------------------------------------------
bool CreateDeviceD3D(HWND hWnd) {
    DXGI_SWAP_CHAIN_DESC sd = {};
    sd.BufferCount        = 2;
    sd.BufferDesc.Width   = 0;
    sd.BufferDesc.Height  = 0;
    sd.BufferDesc.Format  = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator   = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.Flags              = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    sd.BufferUsage        = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow       = hWnd;
    sd.SampleDesc.Count   = 1;
    sd.Windowed           = TRUE;
    sd.SwapEffect         = DXGI_SWAP_EFFECT_DISCARD;

    UINT flags = 0;
#ifdef _DEBUG
    flags |= D3D11_CREATE_DEVICE_DEBUG;
#endif
    D3D_FEATURE_LEVEL fl;
    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };

    // Prefer a hardware (GPU) device for 3D acceleration; fall back to WARP.
    HRESULT hr = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags, levels, 2,
        D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    if (hr == DXGI_ERROR_UNSUPPORTED) {
        hr = D3D11CreateDeviceAndSwapChain(
            nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags, levels, 2,
            D3D11_SDK_VERSION, &sd, &g_pSwapChain, &g_pd3dDevice, &fl, &g_pd3dDeviceContext);
    }
    if (hr != S_OK) return false;
    if (!CreateRenderTarget()) {
        CleanupDeviceD3D();
        return false;
    }
    return true;
}

void CleanupDeviceD3D() {
    CleanupRenderTarget();
    if (g_pSwapChain)        { g_pSwapChain->Release();        g_pSwapChain = nullptr; }
    if (g_pd3dDeviceContext) { g_pd3dDeviceContext->Release(); g_pd3dDeviceContext = nullptr; }
    if (g_pd3dDevice)        { g_pd3dDevice->Release();        g_pd3dDevice = nullptr; }
}

bool CreateRenderTarget() {
    CleanupRenderTarget();
    if (!g_pSwapChain || !g_pd3dDevice) return false;
    ID3D11Texture2D* back = nullptr;
    HRESULT hr = g_pSwapChain->GetBuffer(0, IID_PPV_ARGS(&back));
    if (FAILED(hr) || !back) return false;
    hr = g_pd3dDevice->CreateRenderTargetView(back, nullptr, &g_mainRenderTargetView);
    back->Release();
    if (FAILED(hr)) g_mainRenderTargetView = nullptr;
    return SUCCEEDED(hr) && g_mainRenderTargetView != nullptr;
}

void CleanupRenderTarget() {
    if (g_mainRenderTargetView) { g_mainRenderTargetView->Release(); g_mainRenderTargetView = nullptr; }
}

bool ApplyPendingDpiChange() {
    const UINT nextDpi = g_PendingDpi ? g_PendingDpi : g_AppliedDpi;
    const int nextZoom = ds::theme::UiZoomPercent();
    if (nextDpi == g_AppliedDpi && nextZoom == g_AppliedZoomPercent &&
        g_DpiResourcesValid) {
        g_PendingDpi = 0;
        return false;
    }

    const float requestedScale = static_cast<float>(nextDpi) /
                                 static_cast<float>(kDefaultDpi) *
                                 (static_cast<float>(nextZoom) / 100.0f);

    // The font atlas owns the ImFont pointers used throughout the UI. Invalidate
    // the old GPU texture before clearing/loading the atlas.
    g_DpiResourcesValid = false;
    ImGui_ImplDX11_InvalidateDeviceObjects();
    ds::ui::LoadFonts(requestedScale);

    // ApplyTheme derives every metric from an unscaled baseline and retains the
    // active palette + density. Repeated A->B->A monitor moves therefore return
    // to exactly the original style instead of multiplying previous metrics.
    ds::theme::SetUiScale(requestedScale);
    ds::theme::ApplyTheme();

    // Explicitly create the replacement texture before the next DX11 NewFrame.
    // On failure, clean up any partially-created backend objects and retain the
    // queued DPI. The render loop suppresses drawing and retries after 250 ms.
    if (!ImGui_ImplDX11_CreateDeviceObjects()) {
        ImGui_ImplDX11_InvalidateDeviceObjects();
        return false;
    }

    g_AppliedDpi = nextDpi;
    g_AppliedZoomPercent = nextZoom;
    g_PendingDpi = 0;
    g_DpiResourcesValid = true;
    return true;
}

LRESULT WINAPI WndProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    // Always give the backend the notification (it updates viewport/monitor
    // bookkeeping), but do not let an early return swallow our main-window DPI
    // handling. No ImGui or DX11 objects are mutated in this callback.
    const LRESULT imguiResult = ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam);
    if (msg == WM_DPICHANGED) {
        const UINT dpiX = LOWORD(wParam);
        const UINT dpiY = HIWORD(wParam);
        const UINT nextDpi = dpiY ? dpiY : dpiX;
        if (nextDpi) g_PendingDpi = nextDpi; // last notification wins

        // Windows computes this rectangle so the window keeps the same logical
        // size on the destination monitor. Applying it in WndProc is the
        // documented WM_DPICHANGED contract; expensive resource work is queued.
        const RECT* suggested = reinterpret_cast<const RECT*>(lParam);
        if (suggested && suggested->right > suggested->left &&
            suggested->bottom > suggested->top) {
            ::SetWindowPos(hWnd, nullptr, suggested->left, suggested->top,
                           suggested->right - suggested->left,
                           suggested->bottom - suggested->top,
                           SWP_NOZORDER | SWP_NOACTIVATE);
        }
        return 0;
    }
    switch (msg) {
        case WM_DROPFILES: {
            const HDROP drop = reinterpret_cast<HDROP>(wParam);
            struct FinishDrop { HDROP value; ~FinishDrop() { ::DragFinish(value); } } finish{drop};
            std::vector<std::string> paths;
            const UINT count = ::DragQueryFileW(drop, 0xFFFFFFFF, nullptr, 0);
            size_t omitted = 0;
            const UINT take = (std::min)(count,
                static_cast<UINT>(ds::DocumentManager::kMaxDocuments));
            omitted = count - take;
            for (UINT i = 0; i < take; ++i) {
                const UINT length = ::DragQueryFileW(drop, i, nullptr, 0);
                if (!length || length >= 32768) { ++omitted; continue; }
                std::vector<wchar_t> path(length + 1, L'\0');
                if (::DragQueryFileW(drop, i, path.data(), length + 1) != length) {
                    ++omitted;
                    continue;
                }
                auto converted = Utf8FromWide(path.data());
                if (converted.empty()) ++omitted;
                else paths.push_back(std::move(converted));
            }
            if (g_App) g_App->queueOpenFiles(std::move(paths), omitted);
            return 0;
        }
        case WM_NCCALCSIZE: {
            // Retain WS_OVERLAPPEDWINDOW (and therefore native snap/system
            // semantics), but give the client the former caption/frame area so
            // App's first band is the one and only visible title/menu row.
            RECT* client = wParam
                ? &reinterpret_cast<NCCALCSIZE_PARAMS*>(lParam)->rgrc[0]
                : reinterpret_cast<RECT*>(lParam);
            const LONG_PTR style = ::GetWindowLongPtrW(hWnd, GWL_STYLE);
            if (client && ((style & WS_MAXIMIZE) || ::IsZoomed(hWnd))) {
                MONITORINFO monitor{sizeof(monitor)};
                if (::GetMonitorInfoW(
                        ::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST),
                        &monitor))
                    *client = monitor.rcWork;
            }
            return 0;
        }
        case WM_GETMINMAXINFO: {
            // A custom client frame has no native border inset. Constrain a
            // maximized window to this monitor's work area so it neither hides
            // the taskbar nor leaves a resize-frame gutter on another display.
            auto* limits = reinterpret_cast<MINMAXINFO*>(lParam);
            MONITORINFO monitor{sizeof(monitor)};
            if (limits && ::GetMonitorInfoW(
                    ::MonitorFromWindow(hWnd, MONITOR_DEFAULTTONEAREST),
                    &monitor)) {
                limits->ptMaxPosition.x = monitor.rcWork.left - monitor.rcMonitor.left;
                limits->ptMaxPosition.y = monitor.rcWork.top - monitor.rcMonitor.top;
                limits->ptMaxSize.x = monitor.rcWork.right - monitor.rcWork.left;
                limits->ptMaxSize.y = monitor.rcWork.bottom - monitor.rcWork.top;

                // Below this logical size the fixed three-band workbench chrome
                // stops being useful. Scale the floor with the window DPI, but
                // never demand more space than the current monitor can provide.
                UINT dpi = ::GetDpiForWindow(hWnd);
                if (!dpi) dpi = 96;
                const LONG preferredMinW = ::MulDiv(760, static_cast<int>(dpi), 96);
                const LONG preferredMinH = ::MulDiv(520, static_cast<int>(dpi), 96);
                limits->ptMinTrackSize.x = (std::min)(limits->ptMaxSize.x,
                                                       preferredMinW);
                limits->ptMinTrackSize.y = (std::min)(limits->ptMaxSize.y,
                                                       preferredMinH);
            }
            return 0;
        }
        case WM_NCHITTEST: {
            // Recreate only the native resize hit zones. Everything else stays
            // client input except the deliberately empty menu-to-caption gap,
            // which App publishes in screen pixels once the row is laid out.
            const POINT point{GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            RECT window{};
            if (!::IsZoomed(hWnd) && ::GetWindowRect(hWnd, &window)) {
                const UINT dpi = ::GetDpiForWindow(hWnd);
                const int pad = ::GetSystemMetricsForDpi(SM_CXPADDEDBORDER, dpi);
                const int frameX = ::GetSystemMetricsForDpi(SM_CXFRAME, dpi) + pad;
                const int frameY = ::GetSystemMetricsForDpi(SM_CYFRAME, dpi) + pad;
                const bool left = point.x >= window.left &&
                                  point.x < window.left + frameX;
                const bool right = point.x < window.right &&
                                   point.x >= window.right - frameX;
                const bool top = point.y >= window.top &&
                                 point.y < window.top + frameY;
                const bool bottom = point.y < window.bottom &&
                                    point.y >= window.bottom - frameY;
                if (top && left) return HTTOPLEFT;
                if (top && right) return HTTOPRIGHT;
                if (bottom && left) return HTBOTTOMLEFT;
                if (bottom && right) return HTBOTTOMRIGHT;
                if (left) return HTLEFT;
                if (right) return HTRIGHT;
                if (top) return HTTOP;
                if (bottom) return HTBOTTOM;
            }
            if (g_App && g_App->mainTitleBarDragHit(point.x, point.y))
                return HTCAPTION;
            return HTCLIENT;
        }
    }
    if (imguiResult)
        return true;
    switch (msg) {
        case WM_CLOSE:
            // Defer close to App so an atomic project-save failure can be shown
            // and the window can remain open with all in-memory edits intact.
            g_CloseRequested = true;
            return 0;
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) return 0;
            g_ResizeWidth  = (UINT)LOWORD(lParam);
            g_ResizeHeight = (UINT)HIWORD(lParam);
            return 0;
        case WM_SYSCOMMAND:
            // Suppress the obsolete bare-Alt native menu activation, but keep
            // Alt+Space so the standard move/size/min/max/close menu remains.
            if ((wParam & 0xfff0) == SC_KEYMENU && lParam == 0) return 0;
            break;
        case WM_DESTROY:
            ::PostQuitMessage(0);
            return 0;
    }
    return ::DefWindowProcW(hWnd, msg, wParam, lParam);
}
