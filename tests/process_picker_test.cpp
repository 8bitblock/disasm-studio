#include "Core/ProcessManager.h"
#include <windows.h>
#include <algorithm>
#include <cstdio>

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
    std::printf("process_picker_test: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
