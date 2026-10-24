// Drive the actual ImGui/std::string editor so callback ordering, clipboard
// insertion and its retained input buffer are covered at the persistence cap.
static void checkNotesEditorBoundaries() { return ds::AnnotationUiFixtureAccess::checkNotesEditorBoundaries(); }

void ds::AnnotationUiFixtureAccess::checkNotesEditorBoundaries() {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    std::string notes = std::string(20000, 'n') + "\nUTF-8: \xCE\xA9 \xF0\x9F\x94\x8D\n";
    ds::ui::NotesEditResult edit;
    ImGuiID id = 0;
    bool focus = true, reload = false;
    auto paint = [&] {
        frame([&] {
            if (focus) ImGui::SetKeyboardFocusHere();
            id = ImGui::GetID("##notes-boundary");
            edit = ds::ui::InputProjectNotes("##notes-boundary", notes, ImVec2(600, 300), reload);
        }, "Notes boundaries", ImVec2(700, 420));
        focus = reload = false;
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint();
    CHECK(!edit.changed && !edit.rejected);
    auto* state = ImGui::GetInputTextState(id);
    CHECK(state != nullptr);
    if (!state) return;
    auto position = [&](int cursor) {
        state->ReloadUserBufAndKeepSelection();
        state->ReloadSelectionStart = state->ReloadSelectionEnd = cursor;
        paint();
        CHECK(state->GetCursorPos() == cursor && !state->HasSelection());
    };
    position(20000);
    ImGui::GetIO().AddInputCharactersUTF8("edited");
    paint();
    CHECK(edit.changed && !edit.rejected);
    CHECK(notes.substr(20000, 6) == "edited");

    // External note updates become visible even while the input owns focus.
    notes = "external \xCE\xA9 replacement";
    reload = true;
    paint();
    CHECK(std::string(state->TextA.Data) == notes);
    CHECK(!edit.changed && !edit.rejected);

    // 126 ordinary bytes plus a newline occupy 128 encoded JSON bytes.
    const size_t lines = ds::kProjectJsonStringTokenBytes / 128;
    notes.assign(lines * 127, 'n');
    for (size_t i = 126; i < notes.size(); i += 127) notes[i] = '\n';
    notes.replace(notes.size() - 7, 7, "\xCE\xA9\xF0\x9F\x94\x8D\n");
    const std::string full = notes;
    CHECK(ds::ProjectNotesFitPersistenceBudget(full));
    position(0);
    ImGui::GetIO().AddInputCharactersUTF8("x");
    paint();
    CHECK(edit.rejected && !edit.changed);
    CHECK(notes == full && state->TextLen == static_cast<int>(full.size()));
    CHECK(std::string(state->TextA.Data) == full);
    paint();
    CHECK(!edit.changed && !edit.rejected);

    position(static_cast<int>(notes.size() / 2));
    ImGui::SetClipboardText("\xCE\xA9\xF0\x9F\x94\x8D");
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_V, true);
    paint();
    CHECK(edit.rejected && !edit.changed);
    CHECK(notes == full && std::string(state->TextA.Data) == full);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_V, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false);
    paint();
    CHECK(!edit.changed && !edit.rejected);
    // Undo following a rejected paste must also keep the complete old value.
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, true);
    paint();
    CHECK(notes == full);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false);
    paint();
    ImGui::ClearActiveID();
}

static void checkMetadataEditors(const std::string& path) { return ds::AnnotationUiFixtureAccess::checkMetadataEditors(path); }

void ds::AnnotationUiFixtureAccess::checkMetadataEditors(const std::string& path) {
    const int before = failures;
    Fixture f(path);
    auto& ctx = f.ctx; auto& tab = *f.tab;
    const std::string original = std::string(20000, 'N') + "\nUTF-8: \xCE\xA9";
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), SetDocumentNotes{original, {}}, "seed notes").applied());
    CHECK(tab.syncAnalystMetadata(ctx)); ctx.clearStaticProjectHistory();
    ImGui::ClearActiveID(); bool focus = true; ImGuiID id = 0;
    int fault = -1; bool faultConsumed = false; ui::NotesEditResult edit;
    struct Callback { BinaryViewTab& tab; AppContext& ctx; DocumentEditTicket ticket; int point; bool& consumed; };
    auto paint = [&] {
        CHECK(tab.syncAnalystMetadata(ctx));
        frame([&] {
            if (focus) ImGui::SetKeyboardFocusHere();
            id = ImGui::GetID("##owned-notes");
            Callback callback{tab, ctx, ctx.staticDocumentEditTicket(), fault, faultConsumed};
            const bool reload = tab.notesReloadEditor_; tab.notesReloadEditor_ = false;
            edit = ui::InputProjectNotes("##owned-notes", tab.notes_, ImVec2(650, 320), reload,
                {&callback, [](void* value, std::string_view text) {
                    auto& call = *static_cast<Callback*>(value);
                    metadataAllocationFailure = call.point;
                    const bool accepted = call.tab.acceptNotesCandidate(call.ctx, text, call.ticket);
                    call.consumed = call.point >= 0 && metadataAllocationFailure == -1;
                    metadataAllocationFailure = -1;
                    return accepted;
                }});
        }, "Owned Notes", ImVec2(720, 420));
        focus = false; CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint(); auto* state = ImGui::GetInputTextState(id); CHECK(state);
    if (!state) return;
    state->ReloadUserBufAndKeepSelection(); state->ReloadSelectionStart = state->ReloadSelectionEnd = 100;
    paint(); ImGui::GetIO().AddInputCharactersUTF8("a"); paint();
    CHECK(edit.changed && ctx.staticProject().notes == tab.notes_);
    ImGui::GetIO().AddInputCharactersUTF8("b"); paint();
    CHECK(ctx.nextStaticProjectEdit(false)->notesChange && AppContextFixtureAccess::active(ctx).projectUndoCount() == 1);
    const auto edited = tab.notes_;
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, true); paint();
    CHECK(tab.notes_ != edited && ctx.staticProject().notes == tab.notes_);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, false); paint();
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Y, true); paint();
    CHECK(tab.notes_ == edited && ctx.staticProject().notes == edited);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Y, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false); paint();
    CHECK(AppContextFixtureAccess::active(ctx).projectUndoCount() == 1);
    const auto revision = ctx.staticDocumentEditTicket().revision;
    tab.saveProjectState(ctx); CHECK(ctx.staticDocumentEditTicket().revision == revision);
    for (const int point : {0, 3}) {
        fault = point; faultConsumed = false;
        ImGui::GetIO().AddInputCharactersUTF8("rejected"); paint();
        CHECK(faultConsumed && edit.rejected && !edit.changed);
        CHECK(tab.notes_ == edited && ctx.staticProject().notes == edited && std::string(state->TextA.Data) == edited);
        CHECK(ctx.staticDocumentEditTicket().revision == revision);
        fault = -1; paint();
    }
    fault = 3; faultConsumed = false;
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Backspace, true); paint();
    CHECK(faultConsumed && edit.rejected && tab.notes_ == edited && ctx.staticProject().notes == edited);
    CHECK(std::string(state->TextA.Data) == edited && ctx.staticDocumentEditTicket().revision == revision);
    fault = -1; ImGui::GetIO().AddKeyEvent(ImGuiKey_Backspace, false); paint();
    const auto* const retainedBuffer = tab.notes_.data();
    const size_t retainedCapacity = tab.notes_.capacity();
    const std::string oversizedPaste(retainedCapacity + 8192, 'P');
    CHECK(edited.size() + oversizedPaste.size() > retainedCapacity);
    ImGui::SetClipboardText(oversizedPaste.c_str());
    fault = 3; faultConsumed = false;
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_V, true); paint();
    CHECK(faultConsumed && edit.rejected && !edit.changed);
    CHECK(tab.notes_.data() == retainedBuffer && tab.notes_.capacity() == retainedCapacity);
    CHECK(tab.notes_ == edited && ctx.staticProject().notes == edited && std::string(state->TextA.Data) == edited);
    CHECK(ctx.staticDocumentEditTicket().revision == revision);
    fault = -1; ImGui::GetIO().AddKeyEvent(ImGuiKey_V, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false); paint();
    // An unrelated external edit invalidates the retained session ticket. A
    // rejected candidate restores the complete prior editor buffer, not a prefix.
    ImGui::GetIO().AddInputCharactersUTF8("c"); paint();
    const auto priorConflict = tab.notes_;
    CHECK(ctx.editStaticAnnotations(ctx.staticDocumentEditTicket(), SetDocumentComment{ImageVA{77}, "external"}, "external").applied());
    ImGui::GetIO().AddInputCharactersUTF8("stale"); paint();
    CHECK(edit.rejected && tab.notes_ == priorConflict && ctx.staticProject().notes == priorConflict);
    CHECK(tab.notesEditError_.find("revision changed") != std::string::npos);
    paint(); ImGui::ClearActiveID(); tab.notesSession_ = {};
    CHECK(tab.undoProjectEdit(ctx, false)); // external comment
    CHECK(tab.undoProjectEdit(ctx, false)); // last resumed notes session
    CHECK(ctx.staticProject().notes == edited);
    CHECK(tab.undoProjectEdit(ctx, false)); // original contiguous a/b session
    CHECK(ctx.staticProject().notes == original && tab.notes_ == original);
    CHECK(tab.undoProjectEdit(ctx, true)); CHECK(ctx.staticProject().notes == edited);
    // An external replacement is shown before another editing session begins.
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), SetDocumentNotes{"external replacement", {}}, "replace").applied());
    CHECK(tab.syncAnalystMetadata(ctx) && tab.notes_ == "external replacement" && tab.notesReloadEditor_);
    tab.algoOwner_ = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(), true,
        ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    tab.algoDecoder_ = ctx.staticDecoderConfig();
    const std::string label = "confirmed fixture algorithm";
    CHECK(tab.applyAlgorithmLabel(ctx, ImageVA{0}, &label));
    CHECK(ctx.staticProject().algorithmLabels.at(0) == label);
    const auto labelRevision = ctx.staticDocumentEditTicket().revision;
    tab.saveProjectState(ctx); CHECK(ctx.staticDocumentEditTicket().revision == labelRevision);
    metadataAllocationFailure = 0;
    CHECK(!tab.applyAlgorithmLabel(ctx, ImageVA{1}, &label));
    CHECK(metadataAllocationFailure == -1); metadataAllocationFailure = -1;
    CHECK(!ctx.staticProject().algorithmLabels.contains(1) && ctx.staticDocumentEditTicket().revision == labelRevision);
    bool refreshFailure = false;
    for (int point = 0; point < 128 && !refreshFailure; ++point) {
        metadataAllocationFailure = point;
        const bool accepted = tab.applyAlgorithmLabel(ctx, ImageVA{1}, &label);
        const bool consumed = metadataAllocationFailure == -1;
        metadataAllocationFailure = -1;
        if (ctx.staticProject().algorithmLabels.contains(1)) {
            CHECK(accepted && consumed && ctx.staticDocumentEditTicket().revision == labelRevision + 1);
            CHECK(!tab.algoLabels_.contains(1) && tab.analystMetadataGeneration_ != ctx.staticAnalystMetadataGeneration());
            refreshFailure = true;
        } else CHECK(!accepted && consumed && ctx.staticDocumentEditTicket().revision == labelRevision);
    }
    CHECK(refreshFailure && tab.syncAnalystMetadata(ctx) && tab.algoLabels_.at(1) == label);
    const uint8_t changed = 0x90; CHECK(ctx.writeStaticImage(0, &changed, 1) == 1);
    CHECK(!tab.applyAlgorithmLabel(ctx, ImageVA{1}, &label));
    CHECK(tab.applyAlgorithmLabel(ctx, ImageVA{0}, nullptr));
    CHECK(!ctx.staticProject().algorithmLabels.contains(0));
    ProjectState restored; CHECK(DeserializeProject(SerializeProject(ctx.staticProject()), restored));
    CHECK(restored.notes == ctx.staticProject().notes && restored.algorithmLabels == ctx.staticProject().algorithmLabels);
    ImGui::ClearActiveID();
    tab.notesSession_ = {};
    const std::string escapeStart = "escape start";
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), SetDocumentNotes{escapeStart, {}}, "escape seed").applied());
    CHECK(tab.syncAnalystMetadata(ctx)); ctx.clearStaticProjectHistory();
    focus = true; paint(); paint();
    ImGui::GetIO().AddInputCharactersUTF8(" draft"); paint();
    CHECK(tab.notes_ != escapeStart && ctx.staticProject().notes == tab.notes_);
    const auto beforeClear = tab.notes_;
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_A, true); paint();
    CHECK(ImGui::GetInputTextState(id)->HasSelection());
    ImGui::GetIO().AddKeyEvent(ImGuiKey_A, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false); paint();
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Backspace, true); paint();
    CHECK(tab.notes_.empty() && ctx.staticProject().notes.empty());
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Backspace, false); paint();
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, true);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, true); paint();
    CHECK(tab.notes_ == beforeClear && ctx.staticProject().notes == beforeClear);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Z, false);
    ImGui::GetIO().AddKeyEvent(ImGuiMod_Ctrl, false); paint();
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Escape, true); paint();
    CHECK(tab.notes_ == escapeStart && ctx.staticProject().notes == escapeStart);
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Escape, false); paint();
    ImGui::ClearActiveID(); tab.notesSession_ = {};
    std::printf("Document metadata editors: passed (%d new failure(s))\n", failures - before);
}
