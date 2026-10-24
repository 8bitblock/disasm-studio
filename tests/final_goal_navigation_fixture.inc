#include "Ui/InvestigationHelp.h"
#include "fixtures/behavior_image_fixture_access.h"

// Exercise the original goal's start/help paths through actual production
// controls. File address zero remains a concrete, valid selection.
void ds::NavigationUiFixtureAccess::checkInvestigationGoalNavigation(const std::string& path) {
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
    Fixture f(path);
    f.tab->functions_ = {{0, "goal_entry", 16}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.tab->mainView_ = 7; f.tab->setStaticCursor(ImageVA{0});
    std::string visible;
    auto overview = [&] {
        frame([&] {
            ImGui::LogToBuffer(); f.tab->renderOverview(f.ctx);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Investigation goals QA", ImVec2(1000, 1000));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    overview(); overview();
    ImGuiWindow* goals = ImGui::FindWindowByName("Investigation goals QA");
    CHECK(goals != nullptr);
    if (goals) {
        const ImGuiID scope = goals->GetID("investigation_goals");
        auto activate = [&](const char* label) {
            ImGui::ClearActiveID(); ImGui::FocusWindow(goals);
            ImGui::ActivateItemByID(ImHashStr(label, 0, scope));
            overview(); overview();
        };
        activate("Find code behind a message");
        CHECK(f.tab->overviewSideRequest_ == 2);
        CHECK(visible.find("Search FILE Strings") != std::string::npos);
        activate("Understand this function");
        CHECK(f.tab->mainView_ == 1);
        CHECK(f.tab->cursorValid_ && !f.tab->cursorLive_ && f.tab->cursorVA_ == 0);
        CHECK(f.ctx.staticNavigation().current().view == DocumentView::Pseudocode);
        activate("Ask Cortex about this function");
        CHECK(f.ctx.requestedTab == "Cortex" && f.ctx.requestedCortexQuestion);
        CHECK(f.ctx.cortexContext.hasFunction && f.ctx.cortexContext.functionAddress == 0);
        CHECK(f.ctx.cortexContext.scope == CortexScope::Function);
        CHECK(f.ctx.cortexContextDecoder == f.ctx.staticDecoderConfig());
        CHECK(SameDocumentResultImage(f.ctx.cortexContextOwner,
            MakeDocumentResultIdentity(f.ctx.staticDocumentId(), f.ctx.staticImageGeneration(), true,
                f.ctx.staticBinary().contentHash(), f.ctx.staticBinary().imageRevision())));
        activate("Find a changing value");
        CHECK(f.ctx.requestedTab == "Memory Tools");
        CHECK(visible.find("Choose the intended process") != std::string::npos);
        activate("Investigate network behavior");
        CHECK(f.ctx.requestedTab == "Binary View" && f.ctx.requestedCrackmeTriage);
        CHECK(f.ctx.requestedTriageView == TriageWorkspaceView::NetworkTrail);
        CHECK(visible.find("API success alone does not prove") != std::string::npos);

        f.tab->functionsDirty_ = true;
        f.tab->mainView_ = 7;
        activate("Understand this function");
        CHECK(f.tab->mainView_ == 7);
        CHECK(visible.find("Select an analyzed function") != std::string::npos);

        // Publish a fresh metadata copy, preserving snapshots already retained
        // by analysis workers while simulating an undefined ELF symbol.
        const auto originalImage = f.ctx.staticBinary().snapshot();
        auto unresolvedImage = BehaviorImageFixtureAccess::withUnresolvedImport(*originalImage);
        CHECK(AppContextFixtureAccess::active(f.ctx).replaceImage(std::move(unresolvedImage),
            f.ctx.staticProject(), f.ctx.staticDecoderConfig(), DocumentInstallPersistence::DurableSnapshot));
        AppContextFixtureAccess::synchronizeProjectSaveMirror(f.ctx);
        f.tab->synchronizeDocumentImage(f.ctx);
        f.tab->mainView_ = 7;
        overview(); overview();
        CHECK(visible.find("Address unresolved") != std::string::npos);
        CHECK(!f.tab->xrefTargetValid_);
        const uint64_t previousToken = f.tab->xrefToken_;
        const ImGuiID evidenceScope = goals->GetID("overview_evidence");
        const int firstImport = 0;
        const ImGuiID row = ImHashData(&firstImport, sizeof(firstImport), evidenceScope);
        ImGui::FocusWindow(goals);
        ImGui::ActivateItemByID(ImHashStr("References", 0, row));
        overview();
        CHECK(!f.tab->xrefTargetValid_ && f.tab->xrefToken_ == previousToken);
        CHECK(originalImage->imports().empty());
    }
    auto glossary = [&] {
        frame([&] {
            ImGui::LogToBuffer(); ui::RenderInvestigationGlossary(f.ctx);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Investigation glossary QA", ImVec2(900, 700));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    f.ctx.hasCursor = true; f.ctx.cursorLive = false; f.ctx.cursorVA = 0;
    glossary(); glossary();
    CHECK(visible.find("Selected FILE VA: 0x0") != std::string::npos);
    CHECK(visible.find("File offset: 0x0") != std::string::npos);
    CHECK(visible.find("pause execution and select its thread") != std::string::npos);
    f.ctx.cursorLive = true; f.ctx.cursorVA = 0x7FFF0000;
    glossary();
    CHECK(visible.find("LIVE session") != std::string::npos);
    CHECK(visible.find("RVA / image-base offset:") == std::string::npos);
    auto* help = ImGui::FindWindowByName("Investigation glossary QA");
    CHECK(help != nullptr);
    if (help) {
        ImGui::FocusWindow(help);
        ImGui::ActivateItemByID(help->GetID("Open process selection")); glossary();
        CHECK(f.ctx.requestedTab == "Communications");
    }
    CHECK(!f.ctx.debug.snapshot().attached());
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
}
