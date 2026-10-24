// Production provenance and Python presentation, using authored observations
// and source maps. No process is attached and the desktop clipboard is isolated.
#include "ui_capture.h"

static void checkNamingEvidenceWorkbench(const std::string& path) { ds::DecompilerUiFixtureAccess::checkNamingEvidenceWorkbench(path); }

void ds::DecompilerUiFixtureAccess::checkNamingEvidenceWorkbench(const std::string& path) {
    Fixture f(path, false);
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-100, -100);
    f.tab->functions_ = {{0, "read_file", 24, true}, {32, "other_function", 8}};
    ++f.tab->functionsGen_;
    f.tab->funcIndexDirty_ = true;
    f.tab->functionsDirty_ = false;
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);
    f.tab->guessReason_[0] = "calls kernel32.ReadFile; return status is checked";
    NameEvidenceReport report;
    report.confidence = NameConfidence::Medium;
    report.sampledInstructionCount = 7;
    report.bodySampled = true;
    report.evidenceTruncated = true;
    report.observations = {
        {NameEvidenceKind::ImportCall, NameConfidence::High, 0, true,
         0x100, true, "calls kernel32.ReadFile"},
        {NameEvidenceKind::ResultCheck, NameConfidence::High, 8, true,
         0, true, "tests the ReadFile return status before a conditional branch"},
        {NameEvidenceKind::StringReference, NameConfidence::Low, 0, false,
         0, false, "authored observation with no source address"},
    };
    f.tab->nameEvidence_[0] = report;

    const char* title = "Naming evidence QA - authored FILE observations";
    std::string visible;
    ImVec2 size(1100, 640);
    auto paintEvidence = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            ImGui::SetNextItemOpen(true, ImGuiCond_Always);
            f.tab->renderFunctionNameEvidence(f.ctx, 0);
            visible = ImGui::GetCurrentContext()->LogBuffer.c_str();
            ImGui::LogFinish();
        }, title, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paintEvidence(); paintEvidence();
    CHECK(visible.find("Behavior evidence") != std::string::npos);
    CHECK(visible.find("Inferred role: read_file") != std::string::npos);
    CHECK(visible.find("medium") != std::string::npos);
    CHECK(visible.find("calls kernel32.ReadFile") != std::string::npos);
    CHECK(visible.find("return status") != std::string::npos);
    CHECK(visible.find("authored observation with no source address") != std::string::npos);
    CHECK(visible.find("partial body") != std::string::npos);
    CHECK(visible.find("Evidence list capped") != std::string::npos);

    // Activate the submitted table row using its real table-instance ID. The
    // source at address zero is actionable; metadata without validity is not.
    frame([&] { f.tab->navigateToStaticView(ImageVA{32}, DocumentView::Hex); });
    paintEvidence();
    ImGuiWindow* evidenceOwner = ImGui::FindWindowByName(title);
    ImGuiTable* evidenceTable = nullptr;
    for (int i = 0; i < GImGui->Tables.GetMapSize(); ++i) {
        ImGuiTable* table = GImGui->Tables.TryGetMapData(i);
        if (table && table->LastFrameActive == ImGui::GetFrameCount() &&
            table->OuterWindow == evidenceOwner)
            evidenceTable = table;
    }
    CHECK(evidenceTable != nullptr);
    if (evidenceTable) {
        const int row = 0;
        const ImGuiID rowScope = ImHashData(&row, sizeof(row),
            ImGui::TableGetInstanceID(evidenceTable, evidenceTable->InstanceCurrent));
        ImGui::FocusWindow(evidenceTable->InnerWindow);
        ImGui::ActivateItemByID(ImHashStr("0x0", 0, rowScope));
        paintEvidence();
        CHECK(f.tab->mainView_ == 0 && f.tab->cursorValid_ &&
              f.tab->cursorVA_ == 0 && !f.tab->cursorLive_);
        frame([&] { f.tab->navBack(); });
        CHECK(f.tab->mainView_ == 2 && f.tab->cursorVA_ == 32);
    }

    // An analyst label wins without erasing the independently observed calls.
    f.tab->names_[0] = "load_user_document";
    f.tab->invalidateNameDependentCaches();
    paintEvidence();
    CHECK(visible.find("Inferred role:") == std::string::npos);
    CHECK(visible.find("calls kernel32.ReadFile") != std::string::npos);
    f.tab->names_.clear();
    f.tab->invalidateNameDependentCaches();

    // Retained names may still serve other views during reanalysis, but a dirty
    // or unowned pseudocode scope must never present them as current evidence.
    f.tab->functionsDirty_ = true;
    paintEvidence();
    CHECK(visible.find("calls kernel32.ReadFile") == std::string::npos);
    CHECK(visible.find("Inferred role:") == std::string::npos);
    f.tab->functionsDirty_ = false;
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, false);
    paintEvidence();
    CHECK(visible.find("calls kernel32.ReadFile") == std::string::npos);
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);
    f.tab->staticDecompile_.ownershipPending();
    paintEvidence();
    CHECK(visible.find("calls kernel32.ReadFile") == std::string::npos);
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);

    DecompResult c;
    c.text = "int read_file(a1)\n{\n    result = ReadFile(a1);\n"
             "    *(uint32_t*)(a1) = result;\n    if (result == 0) {\n"
             "        return 0;\n    }\n    return result;\n}\n";
    c.lineVA = {0, 0, 0, 6, 8, 10, 0, 14, 0};
    c.lineOrigins = {{}, {}, {0, true, SourceOriginGranularity::Instruction},
        {6, true, SourceOriginGranularity::Instruction},
        {8, true, SourceOriginGranularity::Instruction},
        {10, true, SourceOriginGranularity::Instruction}, {},
        {14, true, SourceOriginGranularity::Instruction}, {}};
    const std::string originalC = c.text;
    // This fixture compares exact source rows while toggling Evidence. The
    // default beautifier can reflow those rows when inline evidence is present;
    // its source-map transport and immutable cache are covered separately by
    // checkNativePseudocodeFormatting.
    f.tab->pseudoBeautify_ = false;
    StaticDecompileUiFixtureAccess::seed(*f.tab, f.ctx, 0, StaticDecompileUiFixtureAccess::context(*f.tab, false), c);
    f.tab->decompVA_ = 0;
    f.tab->decompValid_ = true;
    f.tab->decompPending_ = false;
    f.tab->pseudoLang_ = 1;
    f.tab->pseudoEvidence_ = true;
    f.tab->applyDecompLang(c);
    const auto evidenceText = f.tab->decompText_;
    CHECK(evidenceText.find("def read_file") != std::string::npos);
    CHECK(evidenceText.find("# evidence:") != std::string::npos);
    CHECK(f.tab->decompLines_.size() == f.tab->decompLineOrigins_.size());
    auto instructionRows = [&] {
        std::vector<std::pair<std::string, uint64_t>> rows;
        for (size_t i = 0; i < f.tab->decompLines_.size(); ++i) {
            const auto& line = f.tab->decompLines_[i];
            const auto first = line.find_first_not_of(' ');
            const auto& origin = f.tab->decompLineOrigins_[i];
            if (origin.valid && first != std::string::npos && line[first] != '#') {
                const auto note = line.find("  # evidence:");
                rows.emplace_back(line.substr(0, note), origin.va);
            }
        }
        return rows;
    };
    const auto annotatedRows = instructionRows();
    CHECK(std::any_of(annotatedRows.begin(), annotatedRows.end(), [](const auto& row) {
        return row.second == 0 && row.first.find("ReadFile") != std::string::npos;
    }));
    // Exercise the actual presentation control. It must reuse the pseudo-C
    // cache immediately, including the valid function at address zero.
    const char* controlTitle = "Pseudocode evidence control QA";
    auto paintControl = [&] {
        frame([&] {
            ImGui::TextUnformatted("Python");
            f.tab->renderPseudocodeEvidenceControl();
        }, controlTitle);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paintControl();
    ImGuiWindow* controlWindow = ImGui::FindWindowByName(controlTitle);
    CHECK(controlWindow != nullptr);
    if (controlWindow) {
        ImGui::FocusWindow(controlWindow);
        ImGui::ActivateItemByID(controlWindow->GetID("Evidence"));
        paintControl();
    }
    CHECK(!f.tab->pseudoEvidence_ && f.tab->decompValid_ && !f.tab->decompPending_);
    CHECK(instructionRows() == annotatedRows);
    CHECK(f.tab->decompText_ != evidenceText);
    CHECK(f.tab->decompLines_.size() == f.tab->decompLineOrigins_.size());
    CHECK(c.text == originalC);
    const DecompResult* cached = StaticDecompileUiFixtureAccess::cached(*f.tab, 0, StaticDecompileUiFixtureAccess::context(*f.tab, false));
    CHECK(cached && cached->text == originalC && cached->lineVA == c.lineVA);
    f.tab->pseudoLang_ = 0;
    f.tab->applyDecompLang(c);
    CHECK(f.tab->decompText_ == originalC && f.tab->decompLineVA_ == c.lineVA);
    f.tab->pseudoEvidence_ = true;
    f.tab->applyDecompLang(c);
    CHECK(f.tab->decompText_ == originalC);

    // Optional real-renderer captures preserve a visual record in both themes
    // and widths without displaying a window or touching the target program.
    char captureDirectory[MAX_PATH]{};
    const bool capture = GetEnvironmentVariableA("DS_NAMING_EVIDENCE_CAPTURE_DIR",
                                                 captureDirectory, MAX_PATH) != 0;
    const auto priorTheme = theme::CurrentTheme();
    for (const auto palette : {theme::ThemeId::Light, theme::ThemeId::Midnight}) {
        theme::ApplyTheme(palette);
        for (const bool compact : {false, true}) {
            size = compact ? ImVec2(640, 700) : ImVec2(1100, 640);
            paintEvidence(); paintEvidence();
            CHECK(visible.find("Inferred role: read_file") != std::string::npos);
            CHECK(visible.find("calls kernel32.ReadFile") != std::string::npos);
            if (capture) {
                std::filesystem::create_directories(captureDirectory);
                const std::string label = std::string("naming-evidence-") +
                    (palette == theme::ThemeId::Light ? "light" : "midnight") +
                    (compact ? "-compact.bmp" : "-desktop.bmp");
                std::string error;
                const bool ok = ds::test::captureUiFrame(
                    std::filesystem::path(captureDirectory) / label, &error);
                if (!ok) std::printf("Naming evidence capture: %s\n", error.c_str());
                CHECK(ok);
            }
        }
    }
    theme::ApplyTheme(priorTheme);
    CHECK(!f.ctx.debug.snapshot().attached());
    CHECK(!f.ctx.debug.lifecycleSnapshot().busy);
}
