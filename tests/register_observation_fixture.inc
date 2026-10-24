// Authoritative-capture identities are authored here; the actual debugger stays
// detached. Drive production rendering, including real mouse hover tooltips.
void ds::DebuggerViewUiFixtureAccess::checkRegisterObservationUi(const std::string& path) {
    Fixture f(path);
    const auto oldTheme = theme::CurrentTheme();
    const auto oldScale = theme::UiScale();
    theme::SetUiScale(1.0f); theme::ApplyTheme(theme::ThemeId::Midnight);
    ImGuiIO& io = ImGui::GetIO();
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
    io.ClearInputKeys(); io.ClearInputMouse();
    DbgSnapshot snap;
    snap.state = DbgState::Paused; snap.pid = 0xFFFFFFF0; snap.sessionGeneration = 701;
    snap.tid = snap.activeTid = 11; snap.registerObservationRevision = 1;
    snap.controlEpoch = 7; snap.stopGeneration = 13; snap.registersValid = true;
    snap.threads.push_back({11, kTarget, false, 17});
    snap.regs.rip = kTarget; snap.regs.rax = 1;
    f.ctx.frameDebugSnapshot = &snap;
    auto update = [&] {
        frame([&] { f.tab->render(f.ctx); }, "Register observation workbench QA", ImVec2(1440, 900));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        f.tab->frameSnap_ = &snap;
    };
    update(); update();
    CHECK(!f.tab->registerObservation_.hasPrevious);
    ++snap.registerObservationRevision; snap.regs.rax = 2;
    update();
    CHECK(f.tab->registerObservation_.changed(snap, &Registers::rax));
    CHECK(f.tab->registerObservation_.before(&Registers::rax) == 1);
    CHECK(f.tab->registerObservation_.after(&Registers::rax) == 2);
    std::string visible;
    ImVec2 tooltipSize(700, 900);
    auto paint = [&](bool rail) {
        frame([&] {
            ImGui::LogToBuffer();
            if (rail) f.tab->renderEvidenceInspectorContent(f.ctx);
            else f.tab->renderRegisterBox(f.ctx, snap);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, rail ? "Register observation rail QA" : "Register observation box QA", tooltipSize);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    for (int width : {700, 420}) for (bool rail : {false, true}) {
        tooltipSize.x = static_cast<float>(width);
        theme::ApplyTheme(width == 420 ? theme::ThemeId::Light : theme::ThemeId::Midnight);
        io.AddMousePosEvent(-100, -100); paint(rail); paint(rail);
        bool found = false;
        // Text widgets have no stable item ID. Probe the actual value column
        // with mouse motion and require the RAX before/after tooltip to appear.
        for (int y = 45; y < 340 && !found; y += 4) {
            io.AddMousePosEvent(75, static_cast<float>(y)); paint(rail); paint(rail);
            found = visible.find("Before: 0x0000000000000001") != std::string::npos &&
                    visible.find("After:  0x0000000000000002") != std::string::npos;
        }
        CHECK(found);
        CHECK(visible.find("Unknown execution interval") != std::string::npos);
        CHECK(visible.find("verified recorded steps") != std::string::npos);
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == GImGui->FrameCount && (window->Flags & ImGuiWindowFlags_Tooltip))
                CHECK(window->Pos.x >= 0 && window->Pos.x + window->Size.x <= tooltipSize.x + 1);
        char directory[2048]{};
        const DWORD length = GetEnvironmentVariableA("DS_LEARNING_CAPTURE_DIR", directory, sizeof(directory));
        if (found && length && length < sizeof(directory)) {
            std::filesystem::create_directories(directory);
            std::string error;
            const std::string name = std::string("register-observation-") + (rail ? "rail-" : "box-") +
                std::to_string(width) + ".bmp";
            CHECK(ds::test::captureUiFrame(std::filesystem::path(directory) / name, &error));
        }
    }
    io.AddMousePosEvent(-100, -100);
    ++snap.registerObservationRevision; // another real capture, same RIP and values
    update();
    CHECK(f.tab->registerObservation_.hasPrevious && !f.tab->registerObservation_.changed(snap, &Registers::rax));
    snap.activeTid = snap.tid = 12; ++snap.registerObservationRevision; snap.regs.rax = 99;
    snap.threads.front().tid = 12; ++snap.threads.front().incarnation; ++snap.stopGeneration;
    update();
    CHECK(!f.tab->registerObservation_.hasPrevious && !f.tab->registerObservation_.changed(snap, &Registers::rax));
    ++snap.registerObservationRevision; snap.regs.rflags ^= 0x10100;
    update();
    CHECK(!f.tab->registerObservation_.changed(snap, &Registers::rflags));
    const auto beforeRunningRevision = snap.registerObservationRevision;
    snap.state = DbgState::Running; snap.registersValid = false; snap.registerObservationRevision = 0; update();
    CHECK(!f.tab->registerObservation_.matches(snap));
    snap.state = DbgState::Paused; snap.registersValid = true; ++snap.stopGeneration;
    snap.registerObservationRevision = beforeRunningRevision + 1; snap.regs.rax = 100;
    update(); CHECK(f.tab->registerObservation_.changed(snap, &Registers::rax));
    ++snap.sessionGeneration; ++snap.registerObservationRevision;
    update(); CHECK(!f.tab->registerObservation_.hasPrevious);
    snap.is32 = true; ++snap.registerObservationRevision; snap.regs.rax = 0x100000001;
    update(); CHECK(!f.tab->registerObservation_.hasPrevious);
    ++snap.registerObservationRevision; snap.regs.rax = 0x200000001;
    update(); CHECK(!f.tab->registerObservation_.changed(snap, &Registers::rax));
    snap.registersValid = false; snap.registerObservationRevision = 0; // failed capture: retained values have no comparison authority
    update();
    CHECK(!f.tab->registerObservation_.hasPrevious && !f.tab->registerObservation_.matches(snap));
    bool unavailable = false;
    paint(true); paint(true);
    for (int y = 45; y < 340 && !unavailable; y += 4) {
        io.AddMousePosEvent(75, static_cast<float>(y)); paint(true); paint(true);
        unavailable = visible.find("Current register capture is unavailable") != std::string::npos;
    }
    CHECK(unavailable && visible.find("Before:") == std::string::npos);
    snap = {}; update(); CHECK(!f.tab->registerObservation_.hasPrevious);
    CHECK(!f.ctx.debug.snapshot().attached());
    f.ctx.frameDebugSnapshot = nullptr; f.tab->frameSnap_ = &f.detached;
    ImGui::ClearActiveID(); io.ClearInputKeys(); io.ClearInputMouse();
    theme::SetUiScale(oldScale); theme::ApplyTheme(oldTheme);
}
