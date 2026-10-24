#include "ManagedDebuggerPackage.h"
#include <array>
#include <mutex>
#include <string>
#include <vector>
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <sddl.h>
#include <shlobj.h>
#include <objbase.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")

namespace ds {
namespace {
// Keep in step with tools/prepare_managed_debugger.ps1. Only these fixed names
// are ever written; no archive extraction runs in the application.
constexpr std::array<const wchar_t*, 10> Names{
    L"dbgshim.dll", L"ManagedPart.dll", L"Microsoft.CodeAnalysis.CSharp.dll",
    L"Microsoft.CodeAnalysis.CSharp.Scripting.dll", L"Microsoft.CodeAnalysis.dll",
    L"Microsoft.CodeAnalysis.Scripting.dll", L"netcoredbg.exe",
    L"NETCOREDBG-LICENSE.txt", L"DOTNET-LICENSE.txt", L"ROSLYN-LICENSE.txt"};
struct Package {
    std::wstring directory;
    std::vector<std::wstring> files;
    std::string executable;
    ~Package() {
        // Exact files in our freshly-created private directory, never a
        // recursive deletion. Locked files may remain after abnormal shutdown.
        for (const auto& file : files) DeleteFileW(file.c_str());
        if (!directory.empty()) RemoveDirectoryW(directory.c_str());
    }
};
Package package;
std::mutex packageMutex;
bool fail(std::string& error, const char* text) {
    error = std::string(text) + " (Windows error " + std::to_string(GetLastError()) + ")";
    return false;
}
std::string utf8(const std::wstring& value) {
    const int count = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
        value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (count <= 0) return {};
    std::string result(count, '\0');
    if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value.data(),
        static_cast<int>(value.size()), result.data(), count, nullptr, nullptr)) return {};
    return result;
}
}
bool ResolveManagedDebuggerAdapter(std::string& path, std::string& error) {
    std::lock_guard lock(packageMutex);
    error.clear();
    if (!package.executable.empty()) { path = package.executable; return true; }
    std::array<const void*, Names.size()> bytes{};
    std::array<DWORD, Names.size()> sizes{};
    const HMODULE module = GetModuleHandleW(nullptr);
    for (size_t i = 0; i < Names.size(); ++i) {
        const HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(30200 + i), MAKEINTRESOURCEW(10));
        if (!resource) {
            error = "This build has no bundled .NET debugger. Select a netcoredbg.exe adapter or rebuild with the managed debugger resources.";
            return false;
        }
        sizes[i] = SizeofResource(module, resource);
        const HGLOBAL loaded = LoadResource(module, resource);
        bytes[i] = loaded ? LockResource(loaded) : nullptr;
        if (!bytes[i] || !sizes[i] || sizes[i] > 32u * 1024u * 1024u) {
            error = "The bundled .NET debugger resource is invalid.";
            return false;
        }
    }
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
        return fail(error, "Cannot inspect current user for the managed debugger");
    DWORD needed = 0;
    GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
    if (!needed || needed > 65536) { CloseHandle(token); return fail(error, "Invalid user identity"); }
    std::vector<unsigned char> tokenData(needed);
    const BOOL gotToken = GetTokenInformation(token, TokenUser, tokenData.data(), needed, &needed);
    CloseHandle(token);
    if (!gotToken) return fail(error, "Cannot read managed debugger user identity");
    LPWSTR sid = nullptr;
    if (!ConvertSidToStringSidW(reinterpret_cast<TOKEN_USER*>(tokenData.data())->User.Sid, &sid))
        return fail(error, "Cannot format managed debugger user identity");
    const std::wstring descriptor = L"D:P(A;OICI;FA;;;" + std::wstring(sid) + L")(A;OICI;FA;;;SY)";
    LocalFree(sid);
    PSECURITY_DESCRIPTOR security = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(descriptor.c_str(), SDDL_REVISION_1, &security, nullptr))
        return fail(error, "Cannot protect managed debugger files");
    SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), security, FALSE};
    // Use the OS-selected user's local data directory and a fresh unpredictable
    // child. CREATE_NEW below refuses pre-existing files and links.
    PWSTR local = nullptr;
    const HRESULT folderResult = SHGetKnownFolderPath(FOLDERID_LocalAppData, 0, nullptr, &local);
    if (FAILED(folderResult) || !local) { LocalFree(security); error = "Cannot locate the user's local data directory."; return false; }
    const std::wstring parent(local);
    CoTaskMemFree(local);
    GUID id{};
    wchar_t idText[40]{};
    if (FAILED(CoCreateGuid(&id)) || !StringFromGUID2(id, idText, 40)) {
        LocalFree(security); error = "Cannot create a private managed debugger directory."; return false;
    }
    const std::wstring directory = parent + L"\\DisasmStudio-Managed-" + idText;
    const BOOL created = CreateDirectoryW(directory.c_str(), &attributes);
    LocalFree(security);
    if (!created) return fail(error, "Cannot create the private managed debugger directory");
    Package candidate;
    candidate.directory = directory;
    for (size_t i = 0; i < Names.size(); ++i) {
        const std::wstring file = directory + L"\\" + Names[i];
        HANDLE output = CreateFileW(file.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (output == INVALID_HANDLE_VALUE) return fail(error, "Cannot create a bundled managed debugger file");
        candidate.files.push_back(file);
        DWORD written = 0;
        const BOOL wrote = WriteFile(output, bytes[i], sizes[i], &written, nullptr);
        const BOOL flushed = wrote && written == sizes[i] && FlushFileBuffers(output);
        CloseHandle(output);
        if (!flushed) return fail(error, "Cannot write a bundled managed debugger file");
    }
    candidate.executable = utf8(directory + L"\\netcoredbg.exe");
    if (candidate.executable.empty()) { error = "Cannot encode the managed debugger path."; return false; }
    package.directory.swap(candidate.directory);
    package.files.swap(candidate.files);
    package.executable.swap(candidate.executable);
    path = package.executable;
    return true;
}
}
