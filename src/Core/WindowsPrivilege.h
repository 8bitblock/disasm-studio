#pragma once
//
// WindowsPrivilege.h
// Small Win32 token/elevation helpers shared by WindowsServices and UI layers.
// Must never be included by Foundation headers or sources.
//
#include <windows.h>
#include <shellapi.h>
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

inline bool RelaunchDisasmStudioElevated(const std::string& openBinaryUtf8Path,
                                         std::string* errorOut = nullptr) {
    if (errorOut) errorOut->clear();
    std::vector<wchar_t> exeBuf(32768, L'\0');
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf.data(),
                                            static_cast<DWORD>(exeBuf.size()));
    if (exeLen == 0 || exeLen >= exeBuf.size()) {
        if (errorOut) *errorOut = "Could not determine the current DisasmStudio executable path.";
        return false;
    }

    std::wstring params;
    if (!openBinaryUtf8Path.empty()) {
        const int wideLen = MultiByteToWideChar(
            CP_UTF8, MB_ERR_INVALID_CHARS,
            openBinaryUtf8Path.data(),
            static_cast<int>(openBinaryUtf8Path.size()),
            nullptr, 0);
        if (wideLen > 0) {
            std::wstring widePath(static_cast<size_t>(wideLen), L'\0');
            MultiByteToWideChar(
                CP_UTF8, MB_ERR_INVALID_CHARS,
                openBinaryUtf8Path.data(),
                static_cast<int>(openBinaryUtf8Path.size()),
                widePath.data(), wideLen);
            params = QuoteWin32CommandArgument(widePath);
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
