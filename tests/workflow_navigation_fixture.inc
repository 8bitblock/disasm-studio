// IsPopupOpen(const char*) hashes through CurrentWindow, which is null after
// the headless frame ends. Inspect the retained native popup stack instead.
static bool workflowPopupOpen(const char* name) { return ds::NavigationUiFixtureAccess::workflowPopupOpen(name); }

bool ds::NavigationUiFixtureAccess::workflowPopupOpen(const char* name) {
    for (const auto& popup : GImGui->OpenPopupStack)
        if (popup.Window && std::strcmp(popup.Window->Name, name) == 0) return true;
    return false;
}

static void checkWorkflowNavigation(const std::string& path) { return ds::NavigationUiFixtureAccess::checkWorkflowNavigation(path); }

void ds::NavigationUiFixtureAccess::checkWorkflowNavigation(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    auto& tab = *f.tab;
    auto& io = ImGui::GetIO();
    tab.buildSymbolIndex(f.ctx);
    // Deliberately place more substring hits before the later exact and prefix
    // entries. The picker must rank the complete index before the 500-row cap.
    tab.symbolIndex_.clear();
    for (unsigned i = 0; i < 600; ++i) {
        const std::string name = "before_needle_" + std::to_string(i);
        tab.symbolIndex_.push_back({kTarget + 100 + 2 * i, name, name, {}, false});
    }
    tab.symbolIndex_.push_back({kTarget + 2, "needle_prefix", "needle_prefix", {}, false});
    tab.symbolIndex_.push_back({kTarget + 4, "needle", "needle", {}, false});
    std::snprintf(tab.gotoNameBuf_, sizeof(tab.gotoNameBuf_), "%s", " NeEdLe ");
    tab.filterGotoSymbols();
    CHECK(tab.gotoMatches_.size() == 500);
    CHECK(tab.symbolIndex_[tab.gotoMatches_[0]].addr == kTarget + 4);
    CHECK(tab.symbolIndex_[tab.gotoMatches_[1]].addr == kTarget + 2);
    CHECK(tab.submitGoto(f.ctx, " needle ", true));
    CHECK(tab.cursorVA_ == kTarget + 4);

    tab.openGotoPopup_ = true;
    auto popupFrame = [&] {
        frame([&] { tab.frameSnap_ = &f.detached; tab.renderGotoPopup(f.ctx); });
    };
    popupFrame(); popupFrame();
    io.AddInputCharactersUTF8("needle");
    popupFrame();
    CHECK(tab.gotoSelected_ == 0 && tab.gotoMatches_.size() == 500);
    io.AddKeyEvent(ImGuiKey_DownArrow, true); popupFrame();
    io.AddKeyEvent(ImGuiKey_DownArrow, false); popupFrame();
    CHECK(tab.gotoSelected_ == 1);
    io.AddKeyEvent(ImGuiKey_Enter, true); popupFrame();
    io.AddKeyEvent(ImGuiKey_Enter, false); popupFrame();
    CHECK(tab.cursorVA_ == kTarget + 2); // selected prefix, not hidden exact-match override
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();

    // A rebuilt symbol index resets retained match indices and selection before
    // an Enter key can use entries from the previous generation.
    tab.names_[kTarget + 6] = "new_generation";
    ++tab.namesGen_; tab.gotoSelected_ = 499;
    tab.buildSymbolIndex(f.ctx);
    CHECK(tab.gotoMatches_.empty() && tab.gotoSelected_ == 0);

    // The shell's mirrored function name must use exact ownership in long
    // functions, and cold chunks can precede their logical entry.
    BinaryViewTab::Func longFunction{};
    longFunction.address = kTarget;
    longFunction.size = 0x9000;
    longFunction.name = "long_workflow_function";
    tab.functions_ = {longFunction}; tab.funcIndexDirty_ = true;
    tab.functionsDirty_ = false; ++tab.functionsGen_;
    tab.mainView_ = 2; tab.setStaticCursor(ImageVA{kTarget + 0x7000});
    f.assemblyFrame(true);
    CHECK(f.ctx.cursorFuncName == "long_workflow_function");
    longFunction.chunks = {{kTarget, 16}, {kTarget - 0x5000, 16}};
    tab.functions_ = {longFunction};
    tab.funcIndexDirty_ = true; ++tab.functionsGen_;
    tab.setStaticCursor(ImageVA{kTarget - 0x5000 + 2});
    f.assemblyFrame(true);
    CHECK(f.ctx.cursorFuncName == "long_workflow_function");

    // Hex ASCII owns printable keys; nibble mode can expose comment/rename
    // shortcuts without stealing the hexadecimal digit keys.
    tab.mainView_ = 2; tab.hexAsciiCol_ = true; tab.setStaticCursor(ImageVA{kTarget});
    f.key(ImGuiKey_N);
    CHECK(!workflowPopupOpen("Rename Symbol"));
    tab.hexAsciiCol_ = false;
    ImGui::ClearActiveID();
    f.key(ImGuiKey_N);
    CHECK(workflowPopupOpen("Rename Symbol"));
    CHECK(tab.applyProjectEdit(f.ctx, SetDocumentComment{ImageVA{kTarget}, "keep while editing text"}, "protected comment"));
    const size_t textUndoCount = AppContextFixtureAccess::active(f.ctx).projectUndoCount();
    io.AddKeyEvent(ImGuiMod_Ctrl, true);
    f.key(ImGuiKey_Z);
    io.AddKeyEvent(ImGuiMod_Ctrl, false);
    f.assemblyFrame(true);
    CHECK(AppContextFixtureAccess::active(f.ctx).projectUndoCount() == textUndoCount && tab.comments_.count(kTarget) == 1);
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
    f.assemblyFrame(true);

    // C/D/F/U open an editable override draft and never silently apply it.
    tab.mainView_ = 0; tab.setStaticCursor(ImageVA{kTarget});
    f.key(ImGuiKey_D);
    CHECK(workflowPopupOpen("Analyst Override"));
    CHECK(tab.analystDataEnabled_ && tab.analystDataKind_ == static_cast<int>(PjDataKind::Data));
    CHECK(f.ctx.staticProject().dataOverrides.empty());
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
    f.assemblyFrame(true);

    // Call Graph owns a real function entry; its B action can safely grant the
    // same explicit instruction-boundary authority as Assembly.
    tab.mainView_ = 5; tab.setStaticCursor(ImageVA{kTarget});
    longFunction.chunks.clear(); tab.functions_ = {longFunction}; tab.funcIndexDirty_ = true;
    f.key(ImGuiKey_B);
    CHECK(tab.breakpoints_.count(kTarget) == 1);
    tab.mainView_ = 1;
    tab.setStaticCursor(ImageVA{kTarget + 20});
    tab.decompSelectedLine_ = 0;
    tab.decompLineOrigins_ = {{kTarget + 20, false, SourceOriginGranularity::Synthetic}};
    tab.decompValid_ = false;
    f.key(ImGuiKey_B);
    CHECK(tab.breakpoints_.count(kTarget + 20) == 0);
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
}
