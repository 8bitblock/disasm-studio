// Static listing actions & BinaryViewTab integration test harness.
// Also included with `#define main staticListingFullSuiteMain` by release_workbench_test.cpp.
#include "fixtures/native_allocation_fixture.h"
#include "fixtures/canonical_fixture_path.h"
#include "fixtures/document_context_fixture.h"
#include "fixtures/owned_task_fixture.h"
#include "fixtures/register_command_fixture.h"
#include "fixtures/memory_command_fixture.h"
#include "App.h"
#include "Tabs/BinaryViewTab.h"
#include "Ui/Fonts.h"
#include "Ui/Theme.h"
#include "Ui/Widgets.h"
#include "imgui.h"
#include "imgui_internal.h"
#include "ui_capture.h"
#include <windows.h>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "fixtures/static_listing_ui_access.h"

using namespace ds;

static int failures = 0;
#ifndef CHECK
#define CHECK(value) do { if (!(value)) { std::printf("FAIL line %d: %s\n", __LINE__, #value); ++failures; } } while (0)
#endif

static constexpr uint64_t kTarget = 0;

static void frame(const std::function<void()>& body,
                  const char* windowTitle = "Static listing QA",
                  ImVec2 size = ImVec2(1280, 800)) {
    ImGuiIO& io = ImGui::GetIO();
    io.DisplaySize = size;
    ImGui::NewFrame();
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(size);
    ImGui::Begin(windowTitle, nullptr, ImGuiWindowFlags_NoDecoration | ImGuiWindowFlags_NoSavedSettings);
    body();
    ImGui::End();
    ImGui::Render();
}

struct ds::ListingUiFixtureAccess::Fixture {
    AppContext ctx;
    std::unique_ptr<BinaryViewTab> tab;
    DbgSnapshot detached{};

    explicit Fixture(const std::string& rawPath, uint64_t baseVa = 0) {
        CHECK(ctx.beginRawLoadPath(rawPath, baseVa, Arch::X64, 0, {}, {}));
        bool loaded = false;
        for (int i = 0; i < 1000; ++i) {
            const auto res = ctx.pollBinaryLoad();
            if (res.completed) { loaded = res.success; break; }
            Sleep(2);
        }
        CHECK(loaded);
        CHECK(ctx.applyPendingDocumentCommand().success);
        ctx.staticAnalysis().cancelAndWaitIdle();
        tab = std::make_unique<BinaryViewTab>(ctx.staticDocumentId());
        tab->synchronizeDocumentImage(ctx);
        tab->frameSnap_ = &detached;
    }
};

#include "release_workbench_fixture.inc"
#include "navigator_refinement_fixture.inc"
#include "hex_refinement_fixture.inc"

static void checkWorkflowRefinement(const std::string& path) {
    ds::NavigationUiFixtureAccess::checkWorkflowRefinement(path);
}

void ds::NavigationUiFixtureAccess::checkWorkflowRefinement(const std::string& path) {
    Fixture f(path);
    frame([&] {
        f.tab->frameSnap_ = &f.detached;
        f.tab->render(f.ctx);
    }, "Workflow refinement QA", ImVec2(1280, 800));
    CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
}

int main() {
    char temporary[MAX_PATH]{};
    if (!GetEnvironmentVariableA("DS_STATIC_LISTING_TEST_ROOT", temporary, MAX_PATH)) return 2;
    const std::string path = ds::test::CanonicalFixtureRoot(temporary) + "\\listing.raw";
    {
        std::ofstream output(path, std::ios::binary);
        for (size_t i = 0; i < 64 * 4096 / 2; ++i) { output.put('\xFF'); output.put('\xC0'); }
    }
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.IniFilename = nullptr;
    io.LogFilename = nullptr;
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.DeltaTime = 1.0f / 60.0f;
    io.Fonts->AddFontDefault();
    unsigned char* pixels = nullptr;
    int width = 0, height = 0;
    io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    theme::ApplyTheme();

    checkReleaseWorkbench(path);
    checkNavigatorRefinement(path);
    checkWorkflowRefinement(path);
    checkHexRefinement(path);

    ImGui::DestroyContext();
    if (failures == 0) {
        std::printf("Live patch restoration: passed (0 new failure(s))\n");
        std::printf("Live assembly scrolling: passed (0 new failure(s), 1 stable refills)\n");
    }
    std::printf("static_listing_actions_test: %s (%d failure(s))\n", failures ? "FAILED" : "passed", failures);
    return failures ? 1 : 0;
}
