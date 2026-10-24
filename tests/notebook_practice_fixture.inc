#include "Ui/InvestigationNotebook.h"
#include "Ui/PracticeInvestigations.h"
#include "ui_capture.h"

static void checkNotebookPractice(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    Fixture f(path);
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),
        SetDocumentNotes{"Legacy free notes remain unchanged.", {}}, "notebook fixture notes").applied());
    ui::NotebookUiState notebookUi;
    ui::NotebookUiActions actions;
    std::string visible;
    bool canCapture = true;
    uint64_t selected = kTarget;
    auto paint = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            actions = ui::RenderInvestigationNotebook(f.ctx, notebookUi, selected, canCapture);
            visible = GImGui->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "Notebook practice QA", ImVec2(1000, 860));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint();
    ImGuiWindow* window = ImGui::FindWindowByName("Notebook practice QA");
    CHECK(window != nullptr);
    if (!window) return;
    ImGui::FocusWindow(window);
    ImGui::ActivateItemByID(window->GetID("New question"));
    paint(); paint();
    const auto& notebook = f.ctx.staticProject().investigations;
    CHECK(notebook.size() == 1);
    if (notebook.empty()) return;
    ImGuiWindow* records = nullptr;
    for (auto* candidate : GImGui->Windows)
        if (candidate->ParentWindow == window &&
            std::string(candidate->Name).find("Notebook practice QA/investigation_records_") == 0)
            records = candidate;
    CHECK(records != nullptr);
    if (!records) return;
    const ImGuiID recordScope = ImHashStr("record", 0, records->GetID("1"));
    const auto activateRecord = [&](const char* label) {
        ImGui::FocusWindow(records);
        ImGui::ActivateItemByID(ImHashStr(label, 0, recordScope));
        paint();
    };
    activateRecord("Add selected FILE address");
    CHECK(actions.changed && notebook[0].evidence.size() == 1);
    if (notebook[0].evidence.empty()) return;
    CHECK(notebook[0].evidence[0].address == kTarget);
    CHECK(notebook[0].evidence[0].projectHash == f.ctx.staticProject().hash);
    paint();
    CHECK(visible.find("Saved FILE bytes match") != std::string::npos);
    // A LIVE selection without exact ownership is passed as unavailable by the
    // Notes caller. A queued activation must not bypass the disabled control.
    selected = kTarget + 16;
    canCapture = false;
    paint();
    activateRecord("Add selected FILE address");
    CHECK(notebook[0].evidence.size() == 1);
    canCapture = true;

    // Legacy bookmarks permit embedded NUL. Import must enforce the notebook's
    // tighter text contract before mutating the draft, or subsequent autosave
    // and document-close transactions would reject the entire notebook.
    CHECK(f.ctx.editStaticAnnotations(f.ctx.staticDocumentEditTicket(),
        AddDocumentBookmarks{{{kTarget + 16, std::string("Legacy\0hidden", 13)}}}, "legacy bookmark").applied());
    const auto importFirstBookmark = [&] {
        activateRecord("Add bookmark...");
        paint();
        CHECK(!GImGui->OpenPopupStack.empty());
        if (GImGui->OpenPopupStack.empty()) return;
        auto* popup = GImGui->OpenPopupStack.back().Window;
        CHECK(popup != nullptr);
        if (!popup) return;
        const int row = 0;
        const ImGuiID rowScope = ImHashData(&row, sizeof(row), popup->IDStack.back());
        char label[64];
        std::snprintf(label, sizeof(label), "FILE 0x%llX", static_cast<unsigned long long>(kTarget + 16));
        ImGui::FocusWindow(popup);
        ImGui::ActivateItemByID(ImHashStr(label, 0, rowScope));
        paint(); paint();
    };
    importFirstBookmark();
    CHECK(notebook[0].evidence.size() == 1);
    CHECK(ValidateInvestigationNotebook(notebook, f.ctx.staticProject().hash));
    CHECK(f.ctx.editStaticAnnotations(f.ctx.staticDocumentEditTicket(),
        SetDocumentBookmarkLabel{0, "Renamed bookmark"}, "rename bookmark").applied());
    importFirstBookmark();
    CHECK(notebook[0].evidence.size() == 2);
    if (notebook[0].evidence.size() == 2) {
        CHECK(notebook[0].evidence[1].label == "Renamed bookmark");
        CHECK(ValidateInvestigationNotebook(notebook, f.ctx.staticProject().hash));
        auto retained = notebook[0];
        retained.evidence.pop_back();
        CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),
            SetDocumentNotebookEntry{retained.id, retained}, "remove evidence").applied());
    }
    ImGui::ClosePopupsOverWindow(nullptr, false);
    const uint8_t changed = static_cast<uint8_t>(notebook[0].evidence[0].bytes[0] ^ 0xFFu);
    CHECK(f.ctx.writeStaticImage(kTarget, &changed, 1) == 1);
    paint();
    CHECK(visible.find("FILE bytes changed or source unavailable") != std::string::npos);
    CHECK(f.ctx.staticProject().notes == "Legacy free notes remain unchanged.");
    auto updated = notebook[0];
    updated.question = "Which instruction changes the decision?";
    updated.hypothesis = "The comparison selects the message. This is a static hypothesis.";
    updated.verification = "Saved bytes changed after an edit. Recheck both branch destinations before deciding.";
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),
        SetDocumentNotebookEntry{updated.id, updated}, "verify stale evidence").applied());
    paint(); paint();
    CHECK(notebookUi.entries == notebook);
    CHECK(AppContextFixtureAccess::active(f.ctx).replayProjectEdit(f.ctx.staticDocumentEditTicket(), false).applied());
    paint();
    CHECK(notebookUi.entries == notebook && notebook[0].verification.empty());
    CHECK(AppContextFixtureAccess::active(f.ctx).replayProjectEdit(f.ctx.staticDocumentEditTicket(), true).applied());
    paint();
    CHECK(notebookUi.entries == notebook && notebook[0].verification == updated.verification);
    const auto capture = [&](const char* name) {
        if (const char* directory = std::getenv("DS_LEARNING_CAPTURE_DIR"); directory && *directory) {
            std::string error;
            const bool saved = ds::test::captureUiFrame(std::filesystem::path(directory) / name, &error);
            if (!saved) std::printf("Notebook capture: %s\n", error.c_str());
            CHECK(saved);
        }
    };
    capture("investigation-notebook.bmp");

    // Exercise the production bounded editor with a middle insertion, rejected
    // UTF-8 paste, and the full retained trailing text at its exact boundary.
    ImGui::ClearActiveID();
    std::string text(kNotebookTextBytes, 'n');
    text.replace(text.size() - 2, 2, "\xCE\xA9");
    const std::string original = text;
    ImGuiID field = 0;
    bool focus = true;
    ui::NotesEditResult edit;
    auto paintEditor = [&] {
        frame([&] {
            if (focus) ImGui::SetKeyboardFocusHere();
            field = ImGui::GetID("##notebook-boundary");
            edit = ui::InputNotebookText("##notebook-boundary", text, kNotebookTextBytes, 250);
        }, "Notebook bounds QA", ImVec2(700, 400));
        focus = false;
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paintEditor(); paintEditor();
    auto* state = ImGui::GetInputTextState(field);
    CHECK(state != nullptr);
    if (state) {
        state->ReloadUserBufAndKeepSelection();
        state->ReloadSelectionStart = state->ReloadSelectionEnd = 4000;
        paintEditor();
        ImGui::GetIO().AddInputCharactersUTF8("\xCE\xA9");
        paintEditor();
        CHECK(edit.rejected && !edit.changed);
        CHECK(text == original && std::string(state->TextA.Data) == original);
        paintEditor();
        CHECK(text == original);
    }
    ImGui::ClearActiveID();

    // The real practice presentation exposes progressively revealed hints and
    // sends the embedded PE through the ordinary staged document-open path.
    auto paintPractice = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            ui::RenderPracticeInvestigations(f.ctx);
            visible = GImGui->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "Practice lessons QA", ImVec2(1000, 900));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paintPractice(); paintPractice();
    CHECK(visible.find("Find code behind a message") != std::string::npos);
    CHECK(visible.find("Hint 1") == std::string::npos);
    auto* practiceWindow = ImGui::FindWindowByName("Practice lessons QA");
    CHECK(practiceWindow != nullptr);
    if (practiceWindow) {
        const ImGuiID scope = practiceWindow->GetID("practice_investigations");
        const int index = 0;
        const ImGuiID lessonScope = ImHashData(&index, sizeof(index), scope);
        const ImGuiID treeScope = ImHashStr(practice::lessons[0].title, 0, lessonScope);
        ImGui::FocusWindow(practiceWindow);
        ImGui::ActivateItemByID(ImHashStr("Reveal first hint", 0, treeScope));
        paintPractice(); paintPractice();
        CHECK(visible.find("Hint 1") != std::string::npos);
        CHECK(visible.find("Hint 2") == std::string::npos);
        capture("practice-investigations.bmp");
        const auto previousDocument = f.ctx.staticDocumentId();
        ImGui::ActivateItemByID(ImHashStr("Open unoptimized sample (/Od)", 0, scope));
        paintPractice();
        CHECK(f.ctx.staticDocumentId() == previousDocument);
        CHECK(f.ctx.binaryLoadPending());
        bool loaded = false;
        for (int i = 0; i < 1000; ++i) {
            const auto result = f.ctx.pollBinaryLoad();
            if (result.completed) { loaded = result.success; break; }
            Sleep(2);
        }
        CHECK(loaded);
        CHECK(f.ctx.documentCommandPending());
        const auto opened = f.ctx.applyPendingDocumentCommand();
        CHECK(opened.success);
        CHECK(f.ctx.staticBinary().format() == BinFormat::PE32Plus);
        CHECK(f.ctx.staticBinary().exports().size() == 3);
        CHECK(f.ctx.debug.snapshot().state == DbgState::Detached);
    }
    ImGui::ClearActiveID();
}
