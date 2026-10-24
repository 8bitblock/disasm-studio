// Production-object coverage of mutation-only mirroring and document-owned
// history. Kept separate from the shell's keyboard routing tests.
static void checkWorkflowHistory(const std::string& path) { return ds::PatchUiFixtureAccess::checkWorkflowHistory(path); }

void ds::PatchUiFixtureAccess::checkWorkflowHistory(const std::string& path) {
    const int failuresBefore = failures;
    std::puts("Workflow history: starting");
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    auto& tab = *f.tab;
    const auto& project = f.ctx.staticProject();
    auto& document = AppContextFixtureAccess::active(f.ctx);
    CHECK(project.hash == f.ctx.staticBinary().contentHash() && project.binaryPath == path);
    CHECK(f.ctx.saveProject());
    const uint64_t cleanRevision = f.ctx.projectRevision;
    tab.setStaticCursor(ImageVA{kTarget + 2});
    tab.saveProjectState(f.ctx);
    CHECK(f.ctx.projectRevision == cleanRevision && !f.ctx.projectDirty());
    CHECK(project.lastCursorValid && project.lastCursor == kTarget + 2);

    // Every persisted collection retains storage across unchanged frames.
    CHECK(tab.applyProjectEdit(f.ctx, AddDocumentBookmarks{{{kTarget, "first"}}}, "bookmark"));
    CHECK(seedFileBreakpoint(f, kTarget, "rax == 1", 3));
    CHECK(tab.syncWatchExpressions(f.ctx));
    CHECK(tab.appendWatchExpression(f.ctx, "rax"));
    tab.saveProjectState(f.ctx);
    const auto* bookmarkStorage = project.bookmarks.data();
    const auto* breakpointStorage = project.breakpoints.data();
    const auto* conditionStorage = &project.bpConditions.at(kTarget);
    const auto* watchStorage = project.watches.data();
    const uint64_t editRevision = f.ctx.projectRevision;
    for (unsigned frame = 0; frame < 40; ++frame) {
        tab.setStaticCursor(ImageVA{kTarget + (frame % 8) * 2});
        tab.saveProjectState(f.ctx);
    }
    CHECK(project.bookmarks.data() == bookmarkStorage);
    CHECK(project.breakpoints.data() == breakpointStorage);
    CHECK(&project.bpConditions.at(kTarget) == conditionStorage);
    CHECK(project.watches.data() == watchStorage);
    CHECK(f.ctx.projectRevision == editRevision);
    std::puts("Workflow history: unchanged-frame mirroring checked");

    // Actual context action records one bookmark transaction.
    // Hex has a real FILE byte selection and needs no instruction-boundary
    // authority; merely materializing an Assembly page cannot grant that.
    tab.mainView_ = 2;
    tab.setStaticCursor(ImageVA{kTarget + 20});
    const auto target = tab.cursorActionTarget(f.ctx);
    CHECK(tab.dispatchContextAction(f.ctx, BinaryViewTab::ContextAction::Bookmark, target));
    CHECK(tab.bookmarks_.size() == 2);
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(tab.bookmarks_.size() == 1 && project.bookmarks.size() == 1);
    CHECK(tab.undoProjectEdit(f.ctx, true));
    CHECK(tab.bookmarks_.size() == 2 && project.bookmarks.size() == 2);
    const auto* projectRows = project.bookmarks.data();
    const auto* viewRows = tab.bookmarks_.data();
    const auto* firstProjectLabel = project.bookmarks[0].label.data();
    const auto* firstViewLabel = tab.bookmarks_[0].label.data();
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentBookmarkLabel{1, "new label"}, "bookmark label"));
    CHECK(project.bookmarks.data() == projectRows && tab.bookmarks_.data() == viewRows);
    CHECK(project.bookmarks[0].label.data() == firstProjectLabel && tab.bookmarks_[0].label.data() == firstViewLabel);
    CHECK(tab.undoProjectEdit(f.ctx, false));
    std::puts("Workflow history: bookmark replay checked");

    // Rename popup commits through its real editor and invalidates names.
    tab.annPopupVA_ = kTarget;
    std::snprintf(tab.renameBuf_, sizeof(tab.renameBuf_), "%s", "history_name");
    tab.openRenamePopup_ = true;
    frame([&] { tab.renderRenamePopup(f.ctx); });
    frame([&] { tab.renderRenamePopup(f.ctx); });
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, true);
    frame([&] { tab.renderRenamePopup(f.ctx); });
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, false);
    frame([&] { tab.renderRenamePopup(f.ctx); });
    CHECK(tab.names_.count(kTarget) && tab.names_.at(kTarget) == "history_name");
    const auto renamedGeneration = tab.namesGen_;
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(!tab.names_.count(kTarget) && tab.namesGen_ > renamedGeneration);
    CHECK(tab.undoProjectEdit(f.ctx, true));
    CHECK(project.names.count(kTarget) && project.names.at(kTarget) == "history_name");
    std::puts("Workflow history: rename replay checked");

    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, "VA zero"}, "comment"));
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(!tab.comments_.count(0));
    CHECK(tab.undoProjectEdit(f.ctx, true));
    CHECK(project.comments.count(0) && project.comments.at(0) == "VA zero");
    const auto* projectComment = project.comments.at(0).data();
    const auto* viewComment = tab.comments_.at(0).data();
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{kTarget + 2}, "other comment"}, "comment"));
    CHECK(project.comments.at(0).data() == projectComment && tab.comments_.at(0).data() == viewComment);
    BatchDocumentOverrides overrides;
    overrides.operations.push_back(DefineDocumentFunction{ImageVA{kTarget}});
    overrides.operations.push_back(SetDocumentDataOverride{ImageVA{kTarget + 100}, 4, PjDataKind::Data, {}});
    CHECK(tab.applyProjectOverride(f.ctx, overrides, "override"));
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(project.functionOverrides.empty() && project.dataOverrides.empty());
    CHECK(tab.undoProjectEdit(f.ctx, true));
    CHECK(project.functionOverrides.size() == 1 && project.dataOverrides.size() == 1);
    CHECK(document.nextProjectEdit(false)->overrideTransaction);
    const auto overrideRevision = document.revision();
    CHECK(tab.applyProjectOverride(f.ctx, UndefineDocumentFunction{ImageVA{kTarget}}, "function undefinition"));
    CHECK(document.revision() == overrideRevision + 1);
    CHECK(project.functionOverrides[0].action == PjFunctionAction::Undefine);
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(project.functionOverrides[0].action == PjFunctionAction::Define);
    const auto activateOverrideButton = [&](const char* label) {
        auto render = [&] { tab.renderAnalystOverridePopup(f.ctx); };
        frame(render); frame(render);
        ImGuiWindow* popup = ImGui::FindWindowByName("Analyst Override");
        CHECK(popup != nullptr);
        if (popup) { ImGui::FocusWindow(popup); ImGui::ActivateItemByID(popup->GetID(label)); }
        frame(render);
    };
    // The actual combined modal creates one revision and one history entry.
    tab.openAnalystOverrideEditor(f.ctx, kTarget, 1);
    tab.analystExtentEnabled_ = true;
    std::snprintf(tab.analystExtentBuf_, sizeof(tab.analystExtentBuf_), "%s", "16");
    tab.analystDataEnabled_ = true;
    std::snprintf(tab.analystDataSizeBuf_, sizeof(tab.analystDataSizeBuf_), "%s", "8");
    const auto modalRevision = document.revision();
    const auto modalHistory = document.projectUndoCount();
    activateOverrideButton("Apply");
    CHECK(tab.analystOverrideError_.empty() && document.revision() == modalRevision + 1);
    CHECK(document.projectUndoCount() == modalHistory + 1);
    CHECK(project.functionOverrides[0].exactExtentValid && project.functionOverrides[0].exactSize == 16);
    CHECK(project.dataOverrides.size() == 2);
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(!project.functionOverrides[0].exactExtentValid && project.dataOverrides.size() == 1);
    // A function editor inside a larger data span does not display that span
    // and must preserve it unless an explicit data replacement is requested.
    CHECK(tab.applyProjectOverride(f.ctx, SetDocumentDataOverride{ImageVA{kTarget - 4}, 16}, "containing span"));
    tab.openAnalystOverrideEditor(f.ctx, kTarget, 1);
    CHECK(!tab.analystDataEnabled_);
    tab.analystFunctionAction_ = 2;
    activateOverrideButton("Apply");
    CHECK(tab.analystOverrideError_.empty() && project.functionOverrides[0].action == PjFunctionAction::Undefine);
    CHECK(project.dataOverrides.size() == 2 && project.dataOverrides[1].address == kTarget - 4);
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(project.dataOverrides.size() == 1 && project.functionOverrides[0].action == PjFunctionAction::Define);
    // An editor left open on an older revision cannot overwrite a newer edit.
    tab.openAnalystOverrideEditor(f.ctx, kTarget, 1);
    const auto staleOverrideTicket = tab.analystOverrideTicket_;
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{kTarget}, "newer edit"}, "comment"));
    std::string overrideError;
    CHECK(!tab.applyProjectOverride(f.ctx, UndefineDocumentFunction{ImageVA{kTarget}}, "stale override",
        &staleOverrideTicket, &overrideError));
    CHECK(!overrideError.empty() && project.functionOverrides[0].action == PjFunctionAction::Define);
    tab.analystFunctionAction_ = 2;
    activateOverrideButton("Apply");
    CHECK(!tab.analystOverrideError_.empty() && project.functionOverrides[0].action == PjFunctionAction::Define);
    activateOverrideButton("Cancel");
    std::puts("Workflow history: annotation replay checked");

    // Patch undo uses the same validated transaction as edits. Failure leaves
    // bytes, history position, and unrelated dirty annotations unchanged.
    CHECK(tab.applyPatchBytes(f.ctx, ImageVA{kTarget}, {0x90, 0x90}, 2, false));
    CHECK(project.patches.size() == 1);
    const size_t beforeFailure = document.projectUndoCount();
    metadataAllocationFailure = 0;
    tab.hexEditNibble_ = 0xC;
    CHECK(!tab.undoProjectEdit(f.ctx, false));
    CHECK(metadataAllocationFailure == -1);metadataAllocationFailure = -1;
    CHECK(tab.hexEditNibble_ == 0xC);
    CHECK(document.projectUndoCount() == beforeFailure && project.patches.size() == 1);
    CHECK(project.comments.count(0) && project.comments.at(0) == "VA zero");
    tab.hexEditNibble_ = 0xA;
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(tab.hexEditNibble_ == -1);
    CHECK(project.patches.empty());
    size_t available = 0;
    CHECK(f.ctx.staticBinary().ptrFromVA(kTarget, available)[0] == 0xFF);
    tab.hexEditNibble_ = 0xB;
    CHECK(tab.undoProjectEdit(f.ctx, true));
    CHECK(tab.hexEditNibble_ == -1);
    CHECK(project.patches.size() == 1);
    CHECK(f.ctx.staticBinary().ptrFromVA(kTarget, available)[0] == 0x90);
    std::puts("Workflow history: patch replay checked");

    // No-op and rejected transactions keep redo, project revision and state.
    CHECK(tab.undoProjectEdit(f.ctx, false));
    const auto redoBefore = document.projectRedoCount();
    const auto revisionBefore = document.revision();
    const auto stale = document.editTicket();
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, "VA zero"}, "unchanged"));
    CHECK(document.projectRedoCount() == redoBefore && document.revision() == revisionBefore);
    CHECK(!tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, std::string(kDocumentCommentBytes + 1, 'x')}, "too large"));
    CHECK(document.projectRedoCount() == redoBefore && document.revision() == revisionBefore);
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, "changed"}, "comment"));
    CHECK(document.projectRedoCount() == 0 && document.revision() == revisionBefore + 1);
    CHECK(!tab.applyProjectEdit(f.ctx, SetDocumentName{ImageVA{kTarget}, "stale_name"}, "stale", &stale));
    CHECK(project.names.at(kTarget) == "history_name");
    for (unsigned i = 0; i < 160; ++i)
        CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, std::to_string(i)}, "comment"));
    CHECK(document.projectUndoCount() <= BinaryViewTab::kProjectHistoryEntries);
    CHECK(document.projectHistoryBytes() <= BinaryViewTab::kProjectHistoryBytes);

    // A document edit from another controller refreshes the view, and the
    // next unchanged save cannot write the old mirror back over it.
    CHECK(document.editAnnotations(document.editTicket(), SetDocumentName{ImageVA{kTarget}, "external_name"}, "external").applied());
    f.ctx.pollProjectSave();
    CHECK(f.ctx.projectRevision == document.revision());
    tab.saveProjectState(f.ctx);
    CHECK(tab.names_.at(kTarget) == "external_name" && project.names.at(kTarget) == "external_name");
    CHECK(tab.undoProjectEdit(f.ctx, false));
    CHECK(tab.names_.at(kTarget) == "history_name");

    // An open editor retains its original revision, including at the same VA.
    tab.annPopupVA_ = kTarget;
    tab.openRenamePopup_ = true;
    std::snprintf(tab.renameBuf_, sizeof(tab.renameBuf_), "%s", "stale_popup_name");
    frame([&] { tab.renderRenamePopup(f.ctx); });
    frame([&] { tab.renderRenamePopup(f.ctx); });
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{0}, "newer edit"}, "comment"));
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, true);
    frame([&] { tab.renderRenamePopup(f.ctx); });
    ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, false);
    frame([&] { tab.renderRenamePopup(f.ctx); });
    CHECK(project.names.at(kTarget) == "history_name");
    CHECK(!GImGui->OpenPopupStack.empty());
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    std::printf("Workflow history: %s (%d new failure(s))\n",
                failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}
