// Optional hardware-DX11 pictures of actual capture widgets with explicitly
// authored evidence. No debugger is attached and no process executes or mutates.


static void captureBeginnerMemoryAccessPages(const std::filesystem::path& directory) { ds::MemoryToolsUiFixtureAccess::captureBeginnerMemoryAccessPages(directory); }

void ds::MemoryToolsUiFixtureAccess::captureBeginnerMemoryAccessPages(const std::filesystem::path& directory) {
    const auto priorTheme = theme::CurrentTheme();
    const float priorScale = theme::UiScale();
    theme::SetUiScale(1.0f);
    ui::LoadFonts(1.0f);
    unsigned char* pixels = nullptr; int width = 0, height = 0;
    ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    AppContext ctx;
    struct RestoreOwner {
        Debugger& debugger;
        ~RestoreOwner() { debugger_detail::LifecycleTestAccess::endAuthoredMemoryCapture(debugger); }
    } restore{ctx.debug};
    const auto owner = debugger_detail::LifecycleTestAccess::beginAuthoredMemoryCapture(ctx.debug);
    MemoryToolsTab tab;
    MemoryToolsTab::TargetToken target;
    target.source = MemoryToolsTab::TargetSource::Debugger;
    target.pid = owner.pid; target.generation = owner.sessionGeneration;
    target.is32 = true; target.paused = true; target.name = "Authored capture fixture";
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (const ImVec2 size : {ImVec2(1280, 900), ImVec2(720, 900)}) {
            tab.accessSelectedSequence_ = size.x > 1000 ? 1 : 2;
            auto paint = [&] {
                featureFrame([&] {
                    ImGui::LogToBuffer();
                    tab.renderAccessCapture(ctx, target);
                    const std::string text = GImGui->LogBuffer.c_str();
                    CHECK(text.find("Authored visual fixture") != std::string::npos);
                    CHECK(text.find("Stop capture") != std::string::npos);
                    CHECK(text.find("Continue game") != std::string::npos);
                    CHECK(text.find("Open instruction") != std::string::npos);
                    if (size.x <= 1000) CHECK(text.find("Run to candidate") != std::string::npos);
                    ImGui::LogFinish();
                }, size);
                CHECK(GImGui->ErrorCountCurrentFrame == 0);
            };
            paint(); paint(); paint();
            const std::string label = std::string("memory-access-") +
                (palette == theme::ThemeId::Light ? "light-" : "midnight-") +
                (size.x > 1000 ? "desktop" : "compact");
            std::string error;
            CHECK(ds::test::captureUiFrame(directory / (label + ".bmp"), &error));
            std::printf("Memory capture %s: %s\n", label.c_str(), error.empty() ? "saved" : error.c_str());
        }
    }
    theme::SetUiScale(priorScale); theme::ApplyTheme(priorTheme);
    ui::LoadFonts(priorScale);
    ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
}
