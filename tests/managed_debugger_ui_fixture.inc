// Render the real managed setup without starting an adapter or target.
static void checkManagedDebuggerSetupUi() {
    ds::CommunicationsUiFixtureAccess::checkManagedDebuggerSetupUi();
}

void ds::CommunicationsUiFixtureAccess::checkManagedDebuggerSetupUi() {
    AppContext ctx;
    CommunicationsTab tab;
    tab.workspaceView_ = 4;
    const auto priorTheme = theme::CurrentTheme();
    const float priorScale = theme::UiScale();
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (const float scale : {1.0f, 1.5f}) {
            theme::SetUiScale(scale);
            for (const float width : {600.0f, 1200.0f}) {
                for (bool attach : {false, true}) {
                    tab.managedAttachMode_ = attach;
                    std::string visible;
                    for (int i = 0; i < 3; ++i) featureFrame([&] {
                        ImGui::LogToBuffer();
                        tab.render(ctx);
                        visible = GImGui->LogBuffer.c_str();
                        ImGui::LogFinish();
                    }, ImVec2(width * scale, 900.0f * scale));
                    CHECK(GImGui->ErrorCountCurrentFrame == 0);
                    CHECK(visible.find("bundled .NET debugger") != std::string::npos);
                    CHECK(visible.find("Session setup") != std::string::npos);
                    CHECK(visible.find(attach ? "Attach managed debugger" : "Launch managed program") != std::string::npos);
                    CHECK(tab.managedAdapterPath_[0] == '\0');
                    CHECK(ctx.managedDebugger.snapshot()->state == ManagedState::Detached);
                    char captureDirectory[MAX_PATH]{};
                    DWORD captureLength = GetEnvironmentVariableA("DS_MANAGED_CAPTURE_DIR",
                        captureDirectory, MAX_PATH);
                    if (!captureLength) captureLength = GetEnvironmentVariableA("DS_UI_CAPTURE_DIR",
                        captureDirectory, MAX_PATH);
                    if (scale == 1.0f && captureLength && captureLength < MAX_PATH) {
                        const std::string name = std::string("managed-") +
                            (palette == theme::ThemeId::Midnight ? "midnight-" : "light-") +
                            (width < 1000 ? "compact-" : "desktop-") +
                            (attach ? "attach.bmp" : "launch.bmp");
                        std::string error;
                        CHECK(ds::test::captureUiFrame(
                            std::filesystem::path(captureDirectory) / name, &error));
                    }
                }
            }
        }
    }
    theme::SetUiScale(priorScale);
    theme::ApplyTheme(priorTheme);
}

// Optional real-target visual pass. It uses the same authored debuggee as the
// managed protocol regression, with an actual verified C# source breakpoint.
void ds::CommunicationsUiFixtureAccess::checkManagedDebuggerPausedUi(
    const std::string& program, const std::string& source, const std::string& adapter,
    const std::filesystem::path& captureDirectory) {
    AppContext ctx;
    ManagedConfig config;
    config.program = program;
    config.adapterPath = adapter;
    config.cwd = std::filesystem::path(program).parent_path().string();
    config.stopAtEntry = false;
    config.breakpoints.push_back({source, {8}});
    CHECK(ctx.managedDebugger.launch(config));
    auto snapshot = ctx.managedDebugger.snapshot();
    const ULONGLONG deadline = GetTickCount64() + 20000;
    bool ready = false;
    while (GetTickCount64() < deadline) {
        snapshot = ctx.managedDebugger.snapshot();
        ready = snapshot->state == ManagedState::Paused && !snapshot->frames.empty() &&
            snapshot->frames.front().line == 8 && !snapshot->scopes.empty() &&
            !snapshot->sourceContent.empty() &&
            std::any_of(snapshot->variables.begin(), snapshot->variables.end(),
                [](const auto& value) { return value.name == "result" && value.value == "42"; }) &&
            std::any_of(snapshot->breakpoints.begin(), snapshot->breakpoints.end(),
                [](const auto& point) { return point.line == 8 && point.verified; });
        if (ready || snapshot->state == ManagedState::Error) break;
        Sleep(5);
    }
    CHECK(ready);
    if (!ready) {
        std::printf("Managed UI target failed: %s | %s | %s\n", snapshot->status.c_str(),
            snapshot->error.c_str(), snapshot->inspectionError.c_str());
        for (const auto& point : snapshot->breakpoints)
            std::printf("  Source breakpoint: %s:%d verified=%d %s\n",
                point.path.c_str(), point.line, point.verified, point.message.c_str());
        for (const auto& line : snapshot->output) std::printf("  %s\n", line.c_str());
        return; // The owned debugger destructor ends its launched child.
    }
    CommunicationsTab tab;
    tab.workspaceView_ = 4;
    tab.managedStopAtEntry_ = false;
    std::snprintf(tab.managedProgram_, sizeof(tab.managedProgram_), "%s", program.c_str());
    std::snprintf(tab.managedAdapterPath_, sizeof(tab.managedAdapterPath_), "%s", adapter.c_str());
    tab.managedBreakpointDrafts_.push_back({source, {8}});
    const auto priorTheme = theme::CurrentTheme();
    const float priorScale = theme::UiScale();
    theme::SetUiScale(1.0f);
    const char* views[] = {"source", "stack", "threads", "variables", "breakpoints", "output"};
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (const float width : {600.0f, 1200.0f}) {
            for (int view = 0; view < 6; ++view) {
                tab.managedRequestedView_ = view;
                for (int i = 0; i < 3; ++i)
                    featureFrame([&] { tab.render(ctx); }, ImVec2(width, 900.0f));
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
                const std::string name = std::string("managed-paused-") +
                    (palette == theme::ThemeId::Midnight ? "midnight-" : "light-") +
                    (width < 1000 ? "compact-" : "desktop-") + views[view] + ".bmp";
                std::string error;
                CHECK(ds::test::captureUiFrame(captureDirectory / name, &error));
                if (!error.empty()) std::printf("Managed UI capture: %s\n", error.c_str());
            }
        }
    }
    theme::SetUiScale(priorScale);
    theme::ApplyTheme(priorTheme);
    CHECK(ctx.managedDebugger.disconnect(snapshot->session, true));
    const ULONGLONG endDeadline = GetTickCount64() + 5000;
    bool ended = false;
    while (GetTickCount64() < endDeadline) {
        const auto final = ctx.managedDebugger.snapshot();
        ended = final->state == ManagedState::Detached || final->state == ManagedState::Ended;
        if (ended) break;
        Sleep(5);
    }
    CHECK(ended);
    std::printf("Managed UI: real verified breakpoint, source, stack, threads, typed locals and all inspection panes checked\n");
}
