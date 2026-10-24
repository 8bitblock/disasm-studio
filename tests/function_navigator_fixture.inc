// Exercise the production filter caches and explicit FILE handoffs.
static void checkFunctionNavigator(const std::string& path) { return ds::NavigationUiFixtureAccess::checkFunctionNavigator(path); }

void ds::NavigationUiFixtureAccess::checkFunctionNavigator(const std::string& path) {
    Fixture f(path);
    f.tab->functions_ = {{0, "Entry", 8}, {16, "ReadFile", 8}, {32, "ReadThunk", 8}};
    ++f.tab->functionsGen_;
    f.tab->funcIndexDirty_ = true;
    for (bool lower : {false, true}) {
        char* query = lower ? f.tab->funcTabFilter_ : f.tab->fnFilter_;
        auto& visible = lower ? f.tab->funcTabVisible_ : f.tab->fnVisible_;
        std::snprintf(query, 128, "%s", "READ -thunk");
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible == std::vector<int>{1});
        const int* retained = visible.data();
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible.data() == retained && visible == std::vector<int>{1});

        // Interior replacement leaves count/endpoints unchanged; the old
        // approximate cache signature missed this analysis update.
        f.tab->functions_[1].name = "WriteFile";
        ++f.tab->functionsGen_;
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible.empty());
        f.tab->names_[16] = "Read Settings";
        ++f.tab->namesGen_;
        std::snprintf(query, 128, "%s", "\"READ SETTINGS\" 0x10");
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible == std::vector<int>{1});
        std::snprintf(query, 128, "%s", "write 10");
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible == std::vector<int>{1}); // original names stay searchable
        std::snprintf(query, 128, "%s", "0x0");
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible == std::vector<int>{0});
        query[0] = 0;
        f.tab->refreshFunctionFilter(lower);
        CHECK(visible.size() == 3);
        f.tab->functions_[1].name = "ReadFile";
        f.tab->names_.clear();
        ++f.tab->functionsGen_; ++f.tab->namesGen_;
    }

    // Reproduce the real adjacent-PDB path: an exact resolved C++ name replaces
    // a generated analysis label, its snake spelling is searchable/navigable,
    // and a catalog-only function remains a presentation row until the analyst
    // explicitly defines it for CFG/decompiler ownership.
    {
        auto catalog = std::make_shared<SymbolFunctionCatalog>();
        catalog->generation = 17;
        catalog->functions = {
            {16, 8, "isNumber", false},
            {48, 12, "validateNumber", false},
        };
        f.tab->staticFunctionCatalog_ = catalog;
        f.tab->staticFunctionCatalogGeneration_ = catalog->generation;
        f.tab->staticFunctionNames_ = {{16, "isNumber"}, {48, "validateNumber"}};
        f.tab->staticFunctionRowsFunctionsGen_ = ~0ull;
        f.tab->functions_[0].name = "prefix_is_number_helper";
        ++f.tab->functionsGen_;
        ++f.tab->namesGen_;
        f.tab->rebuildPdbOnlyFunctionRows(&f.ctx.staticProject());

        CHECK(f.tab->functionDisplayName(16, "sub_10") == "isNumber");
        CHECK(f.tab->functionInventorySize() == 4);
        CHECK(f.tab->pdbOnlyFunctionSymbols_.size() == 1);
        BinaryViewTab::FunctionListItem pdbOnly;
        CHECK(f.tab->decodeFunctionListRow(-1, pdbOnly));
        CHECK(pdbOnly.address == 48 && pdbOnly.pdb != nullptr &&
              pdbOnly.analyzed == nullptr && pdbOnly.rawName == "validateNumber");

        std::snprintf(f.tab->fnFilter_, sizeof(f.tab->fnFilter_), "%s", "validate_number");
        f.tab->refreshFunctionFilter(false);
        CHECK(f.tab->fnVisible_ == std::vector<int>{-1});

        // A prior fuzzy substring must not win over a later exact snake alias.
        f.tab->symbolIndexSig_ = ~0ull;
        f.tab->buildSymbolIndex(f.ctx);
        CHECK(f.tab->submitGoto(f.ctx, "is_number", false));
        CHECK(f.tab->cursorValid_ && !f.tab->cursorLive_ && f.tab->cursorVA_ == 16);

        CHECK(f.tab->applyProjectOverride(f.ctx, UndefineDocumentFunction{ImageVA{48}}, "function undefinition"));
        f.tab->rebuildPdbOnlyFunctionRows(&f.ctx.staticProject());
        CHECK(f.tab->pdbOnlyFunctionSymbols_.empty());
        ++f.tab->functionsGen_;
        f.tab->refreshFunctionFilter(false); // no project argument: retained suppression still applies
        CHECK(f.tab->pdbOnlyFunctionSymbols_.empty() && f.tab->fnVisible_.empty());

        // Undoing the override re-admits the row and invalidates its cached alias.
        CHECK(f.tab->undoProjectEdit(f.ctx, false));
        f.tab->rebuildPdbOnlyFunctionRows(&f.ctx.staticProject());
        f.tab->refreshFunctionFilter(false);
        CHECK(f.tab->fnVisible_ == std::vector<int>{-1});

        f.tab->functions_[0].name = "Entry";
        f.tab->clearStaticFunctionSymbols();
        ++f.tab->functionsGen_;
        f.tab->fnFilter_[0] = 0;
    }

    auto activateDestination = [&](const char* label) {
        auto render = [&] { f.tab->renderFunctionDestinations(f.ctx, 0); };
        frame(render, "Function destinations");
        ImGuiWindow* window = ImGui::FindWindowByName("Function destinations");
        CHECK(window != nullptr);
        if (window) {
            ImGui::FocusWindow(window);
            ImGui::ActivateItemByID(window->GetID(label));
        }
        frame(render, "Function destinations");
    };
    frame([&] { f.tab->navigateToStaticView(ds::ImageVA{32}, DocumentView::Hex); });
    activateDestination("Open in Pseudocode");
    CHECK(f.tab->mainView_ == 1 && f.tab->cursorValid_ && f.tab->cursorVA_ == 0);
    frame([&] { f.tab->navBack(); });
    CHECK(f.tab->mainView_ == 2 && f.tab->cursorVA_ == 32);
    activateDestination("Open in Control-flow graph");
    CHECK(f.tab->mainView_ == 3 && f.tab->cursorVA_ == 0);
    activateDestination("Open in Assembly");
    CHECK(f.tab->mainView_ == 0 && f.tab->cursorVA_ == 0 && !f.tab->cursorLive_);
    activateDestination("References to function");
    CHECK(f.tab->xrefTargetValid_ && f.tab->xrefPinned_ &&
          f.tab->xrefTarget_ == 0 && !f.tab->xrefHitsLive_);
}
