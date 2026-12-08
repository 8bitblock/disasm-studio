#pragma once
//
// WindowsPrivilege.h
// Small Win32 token/elevation helpers shared by WindowsServices and UI layers.
// Must never be included by Foundation headers or sources.
//
#include "AntiDebug.h"

#include <windows.h>
#include <shellapi.h>
#include <filesystem>
#include <string>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")

namespace ds {

// Enables SeDebugPrivilege on the current process token when present (for
// example when running elevated). Safe and idempotent when unelevated: returns
// true only when SE_DEBUG_NAME was actually assigned without error.
inline bool EnableCurrentProcessDebugPrivilege() noexcept {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(),
                          TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                          &token)) {
        return false;
    }
    LUID luid{};
    if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
        CloseHandle(token);
        return false;
    }
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    SetLastError(ERROR_SUCCESS);
    const BOOL ok = AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp),
                                          nullptr, nullptr);
    const DWORD err = GetLastError();
    CloseHandle(token);
    return ok && err == ERROR_SUCCESS;
}

inline bool IsCurrentProcessElevated() noexcept {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return false;
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    const BOOL ok = GetTokenInformation(token, TokenElevation, &elevation,
                                        sizeof(elevation), &returned);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated != 0;
}

inline std::wstring QuoteWin32CommandArgument(const std::wstring& arg) {
    if (!arg.empty() && arg.find_first_of(L" \t\n\v\"") == std::wstring::npos)
        return arg;
    std::wstring out;
    out.push_back(L'"');
    for (size_t i = 0; i < arg.size();) {
        size_t backslashes = 0;
        while (i < arg.size() && arg[i] == L'\\') {
            ++backslashes;
            ++i;
        }
        if (i == arg.size()) {
            out.append(backslashes * 2, L'\\');
            break;
        }
        if (arg[i] == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
        } else {
            out.append(backslashes, L'\\');
            out.push_back(arg[i]);
        }
        ++i;
    }
    out.push_back(L'"');
    return out;
}

inline std::string WidePathToUtf8(const std::wstring& wide) {
    if (wide.empty()) return {};
    const int utf8Len = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS,
        wide.data(), static_cast<int>(wide.size()),
        nullptr, 0, nullptr, nullptr);
    if (utf8Len <= 0) return {};
    std::string out(static_cast<size_t>(utf8Len), '\0');
    if (!WideCharToMultiByte(
            CP_UTF8, WC_ERR_INVALID_CHARS,
            wide.data(), static_cast<int>(wide.size()),
            out.data(), utf8Len, nullptr, nullptr))
        return {};
    return out;
}

inline std::wstring Utf8PathToWide(const std::string& utf8) {
    if (utf8.empty()) return {};
    const int wideLen = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS,
        utf8.data(), static_cast<int>(utf8.size()),
        nullptr, 0);
    if (wideLen <= 0) return {};
    std::wstring out(static_cast<size_t>(wideLen), L'\0');
    if (!MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS,
            utf8.data(), static_cast<int>(utf8.size()),
            out.data(), wideLen))
        return {};
    return out;
}

inline std::string CurrentProcessExecutablePathUtf8() {
    std::vector<wchar_t> exeBuf(32768, L'\0');
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf.data(),
                                            static_cast<DWORD>(exeBuf.size()));
    if (exeLen == 0 || exeLen >= exeBuf.size()) return {};
    return WidePathToUtf8(std::wstring(exeBuf.data(), exeLen));
}

inline std::string CurrentProcessExecutableLeafUtf8() {
    const std::string full = CurrentProcessExecutablePathUtf8();
    const size_t slash = full.find_last_of("/\\");
    return slash == std::string::npos ? full : full.substr(slash + 1);
}

inline bool IsCurrentProcessStealthNamed() {
    return IsObfuscatedStealthProcessName(CurrentProcessExecutableLeafUtf8());
}

inline bool StageAndLaunchStealthHost(const std::vector<std::string>& openBinaryUtf8Paths,
                                      std::string* stagedPathUtf8Out = nullptr,
                                      std::string* errorOut = nullptr) {
    if (stagedPathUtf8Out) stagedPathUtf8Out->clear();
    if (errorOut) errorOut->clear();

    std::vector<wchar_t> exeBuf(32768, L'\0');
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf.data(),
                                            static_cast<DWORD>(exeBuf.size()));
    if (exeLen == 0 || exeLen >= exeBuf.size()) {
        if (errorOut) *errorOut = "Could not determine the current executable path.";
        return false;
    }
    const std::wstring selfWide(exeBuf.data(), exeLen);
    const std::string selfUtf8 = WidePathToUtf8(selfWide);
    const uint64_t seed = ComputeStealthHostSeed(selfUtf8);

    std::error_code ec;
    std::filesystem::path tempRoot = std::filesystem::temp_directory_path(ec);
    if (ec || tempRoot.empty()) {
        wchar_t tmpBuf[MAX_PATH + 1]{};
        const DWORD n = GetTempPathW(MAX_PATH, tmpBuf);
        if (n == 0 || n > MAX_PATH) {
            if (errorOut) *errorOut = "Could not locate %TEMP% directory for Stealth Mode host staging.";
            return false;
        }
        tempRoot = std::filesystem::path(std::wstring(tmpBuf, n));
    }

    const std::filesystem::path stageDir = tempRoot / L"WorkspaceHost";
    std::filesystem::create_directories(stageDir, ec);

    std::filesystem::path destPath = stageDir / Utf8PathToWide(BuildStealthHostExecutableName(seed));
    if (!CopyFileW(selfWide.c_str(), destPath.c_str(), FALSE)) {
        // An existing stealth host instance may still have destPath mapped. Reuse
        // it when file sizes match; otherwise stage a per-PID neutral filename.
        ec.clear();
        const auto srcSize = std::filesystem::file_size(selfWide, ec);
        std::error_code dstEc;
        const auto dstSize = std::filesystem::file_size(destPath, dstEc);
        if (ec || dstEc || srcSize != dstSize) {
            const uint64_t fallbackSeed = seed ^ (static_cast<uint64_t>(GetCurrentProcessId()) * 0x9E3779B97F4A7C15ull);
            destPath = stageDir / Utf8PathToWide(BuildStealthHostExecutableName(fallbackSeed));
            if (!CopyFileW(selfWide.c_str(), destPath.c_str(), FALSE)) {
                const DWORD copyErr = GetLastError();
                if (errorOut) {
                    *errorOut = "Could not stage obfuscated host executable (Win32 error " +
                                std::to_string(copyErr) + ").";
                }
                return false;
            }
        }
    }

    std::wstring cmdLine = QuoteWin32CommandArgument(destPath.wstring()) + L" --stealth-host";
    for (const std::string& p : openBinaryUtf8Paths) {
        if (p.empty()) continue;
        const std::wstring wp = Utf8PathToWide(p);
        if (!wp.empty()) {
            cmdLine.push_back(L' ');
            cmdLine += QuoteWin32CommandArgument(wp);
        }
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(destPath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE,
                        0, nullptr, nullptr, &si, &pi)) {
        const DWORD launchErr = GetLastError();
        if (errorOut) {
            *errorOut = "Could not launch obfuscated host executable (Win32 error " +
                        std::to_string(launchErr) + ").";
        }
        return false;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (stagedPathUtf8Out) *stagedPathUtf8Out = WidePathToUtf8(destPath.wstring());
    return true;
}

inline bool RelaunchDisasmStudioElevated(const std::string& openBinaryUtf8Path,
                                         std::string* errorOut = nullptr) {
    if (errorOut) errorOut->clear();
    std::vector<wchar_t> exeBuf(32768, L'\0');
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf.data(),
                                            static_cast<DWORD>(exeBuf.size()));
    if (exeLen == 0 || exeLen >= exeBuf.size()) {
        if (errorOut) *errorOut = "Could not determine the current executable path.";
        return false;
    }

    std::wstring params;
    if (IsCurrentProcessStealthNamed()) {
        params = L"--stealth-host";
    }
    if (!openBinaryUtf8Path.empty()) {
        const std::wstring widePath = Utf8PathToWide(openBinaryUtf8Path);
        if (!widePath.empty()) {
            if (!params.empty()) params.push_back(L' ');
            params += QuoteWin32CommandArgument(widePath);
        }
    }

    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOASYNC;
    sei.hwnd = GetActiveWindow();
    sei.lpVerb = L"runas";
    sei.lpFile = exeBuf.data();
    sei.lpParameters = params.empty() ? nullptr : params.c_str();
    sei.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&sei)) {
        const DWORD err = GetLastError();
        if (errorOut) {
            *errorOut = (err == ERROR_CANCELLED)
                ? "Administrator elevation prompt was cancelled."
                : ("Could not relaunch as Administrator (Windows error " +
                   std::to_string(err) + ").");
        }
        return false;
    }
    return true;
}

} // namespace ds

