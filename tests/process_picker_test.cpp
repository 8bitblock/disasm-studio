#include "Core/ProcessManager.h"
#include "Core/BinaryFile.h"
#include <windows.h>
#include <shobjidl.h>
#include <shlguid.h>
#include <algorithm>
#include <cstdio>
#include <filesystem>
#include <fstream>

static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)

int main() {
    ds::ProcessInfo game;
    game.pid = 222; game.ppid = 111; game.name = "popcapgame1.exe";
    game.path = "C:\\Games\\Peggle\\popcapgame1.exe";
    game.windowTitle = "Peggle Deluxe 1.01"; game.parentName = "Peggle.exe";
    game.creationTime = 42;
    CHECK(ds::MatchProcessFilter(game, "PEGGLE"));
    CHECK(ds::MatchProcessFilter(game, "deluxe 222"));
    CHECK(ds::MatchProcessFilter(game, "pegGLE.exe popcap"));
    CHECK(ds::MatchProcessFilter(game, "C:\\Games 111"));
    CHECK(!ds::MatchProcessFilter(game, "Peggle unknown"));
    CHECK(ds::MatchProcessFilter(game, " \t "));
    CHECK(std::string(ds::ProcessArchitectureLabel(game)) == "Unknown");
    game.bitnessKnown = true; game.machine = IMAGE_FILE_MACHINE_I386;
    CHECK(std::string(ds::ProcessArchitectureLabel(game)) == "x86");
    game.machine = IMAGE_FILE_MACHINE_ARM64; game.is64 = true;
    CHECK(std::string(ds::ProcessArchitectureLabel(game)) == "ARM64");
    auto replacement = game;
    CHECK(ds::SameProcessSelection(game, replacement));
    replacement.creationTime++;
    CHECK(!ds::SameProcessSelection(game, replacement));
    replacement.creationTime = game.creationTime = 0;
    CHECK(!ds::SameProcessSelection(game, replacement));
    std::string error;
    CHECK(!ds::ValidateProcessSelection(game, error) && !error.empty());
    CHECK(ds::ProcessDescription(game).find("Parent PID 111 - Peggle.exe") != std::string::npos);
    game.canOpen = true;
    CHECK(ds::ProcessDescription(game).find("Query access only") != std::string::npos);

    // A real read-only OS snapshot proves that the UI metadata is populated,
    // with selection rejection when the PID's captured identity is changed.
    ds::ProcessManager manager;
    auto rows = manager.enumerate(&error);
    auto self = std::find_if(rows.begin(), rows.end(), [](const auto& row) { return row.pid == GetCurrentProcessId(); });
    CHECK(self != rows.end());
    if (self != rows.end()) {
        CHECK(self->canOpen && self->creationTime && self->bitnessKnown);
        CHECK(!self->path.empty() && !self->name.empty());
        CHECK(ds::ValidateProcessSelection(*self, error));
        auto stale = *self; ++stale.creationTime;
        CHECK(!ds::ValidateProcessSelection(stale, error));
    }
    ds::ProcessCatalog catalog;
    catalog.requestRefresh(); catalog.requestRefresh(); // requests coalesce
    bool published = false;
    const ULONGLONG deadline = GetTickCount64() + 10000;
    while (GetTickCount64() < deadline && !(published = catalog.poll(rows, error))) Sleep(5);
    CHECK(published && !catalog.busy());
    CHECK(std::any_of(rows.begin(), rows.end(), [](const auto& row) { return row.pid == GetCurrentProcessId(); }));
    CHECK(!catalog.poll(rows, error));
    { ds::ProcessCatalog cancelled; cancelled.requestRefresh(); }

    // Shared-delete fallback & .lnk shortcut resolution regression:
    // 1. Hold a test file open with DELETE access (simulating a running /
    //    self-updating tool in %LOCALAPPDATA%), which causes std::ifstream to
    //    fail with ERROR_SHARING_VIOLATION unless FILE_SHARE_DELETE is used.
    {
        wchar_t tempDir[MAX_PATH]{};
        CHECK(GetTempPathW(MAX_PATH, tempDir) != 0);
        const std::filesystem::path baseDir =
            std::filesystem::path(tempDir) /
            (L"ds_proc_picker_" + std::to_wstring(GetCurrentProcessId()));
        std::error_code ec;
        std::filesystem::create_directories(baseDir, ec);

        // Copy our own executable bytes as a valid PE64 test target.
        wchar_t selfPathW[MAX_PATH * 4]{};
        CHECK(GetModuleFileNameW(nullptr, selfPathW, static_cast<DWORD>(std::size(selfPathW))) > 0);
        const std::filesystem::path targetExe = baseDir / L"locked_target.exe";
        CHECK(CopyFileW(selfPathW, targetExe.c_str(), FALSE) != FALSE);

        HANDLE deleteHeld = CreateFileW(
            targetExe.c_str(),
            GENERIC_READ | DELETE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(deleteHeld != INVALID_HANDLE_VALUE);

        // Verify std::ifstream fails on delete-shared handles while BinaryFile::load
        // with ReadWindowsFileShared succeeds.
        {
            std::ifstream stdStream(targetExe, std::ios::binary);
            CHECK(!stdStream.is_open());
        }
        ds::BinaryFile bin;
        ds::BinaryLoadOptions opts;
        opts.sharedFileFallback = ds::ReadWindowsFileShared;
        const std::string targetUtf8 = targetExe.string();
        CHECK(bin.load(targetUtf8, opts));
        CHECK(bin.loaded() && bin.format() == ds::BinFormat::PE32Plus);

        // Create a real Windows .lnk shortcut to locked_target.exe and verify
        // ResolveOpenBinaryPath resolves it to targetExe.
        const std::filesystem::path shortcutPath = baseDir / L"CheatGearShortcut.lnk";
        const HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
        IShellLinkW* link = nullptr;
        if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER,
                                       IID_IShellLinkW, reinterpret_cast<void**>(&link))) && link) {
            CHECK(SUCCEEDED(link->SetPath(targetExe.c_str())));
            IPersistFile* pf = nullptr;
            if (SUCCEEDED(link->QueryInterface(IID_IPersistFile, reinterpret_cast<void**>(&pf))) && pf) {
                CHECK(SUCCEEDED(pf->Save(shortcutPath.c_str(), TRUE)));
                pf->Release();
            }
            link->Release();
        }
        if (SUCCEEDED(coHr)) CoUninitialize();

        std::string resolvedUtf8, note;
        CHECK(ds::ResolveOpenBinaryPath(shortcutPath.string(), resolvedUtf8, &note));
        CHECK(_stricmp(resolvedUtf8.c_str(), targetUtf8.c_str()) == 0);

        if (deleteHeld != INVALID_HANDLE_VALUE) CloseHandle(deleteHeld);
        std::filesystem::remove_all(baseDir, ec);
    }

    // Installed/running app filter & async catalog regression.
    {
        ds::InstalledAppInfo app;
        app.displayName = "CheatGear";
        app.exeName = "cheatgear.exe";
        app.path = "C:\\Users\\Test\\AppData\\Local\\CheatGear\\cheatgear.exe";
        app.source = "LocalAppData";
        app.pid = 4242;
        app.running = true;
        CHECK(ds::MatchInstalledAppFilter(app, "cheatgear localappdata"));
        CHECK(ds::MatchInstalledAppFilter(app, "4242"));
        CHECK(!ds::MatchInstalledAppFilter(app, "cheatgear nonmatching"));

        ds::InstalledAppCatalog appCatalog;
        appCatalog.requestRefresh();
        std::vector<ds::InstalledAppInfo> discovered;
        std::string appStatus;
        bool appPublished = false;
        const ULONGLONG appDeadline = GetTickCount64() + 15000;
        while (GetTickCount64() < appDeadline &&
               !(appPublished = appCatalog.poll(discovered, appStatus))) {
            Sleep(10);
        }
        CHECK(appPublished && !appCatalog.busy());
        CHECK(!discovered.empty());
    }

    std::printf("process_picker_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
