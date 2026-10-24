// Real SourcesTab worker, package reader, translator and ImGui rendering linked
// from production objects. Only authored JavaScript is read; nothing executes.
static void checkSourcesProductionUi(const std::string& nativePath) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    AppContext ctx;
    featureLoadRaw(ctx, nativePath);
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), SetDocumentNotes{"authored fixture", {}}, "authored notes").applied());
    const auto nativeId = ctx.staticDocumentId();
    const auto nativeGeneration = ctx.staticImageGeneration();
    const auto nativeHash = ctx.staticBinary().contentHash();
    const auto nativeRevision = ctx.staticBinary().imageRevision();
    const auto nativeDecoder = ctx.staticDecoderConfig();
    const auto debugger = ctx.debug.snapshot();
    auto nativeUnchanged = [&] {
        CHECK(ctx.staticDocumentId() == nativeId);
        CHECK(ctx.staticImageGeneration() == nativeGeneration);
        CHECK(ctx.staticBinary().contentHash() == nativeHash);
        CHECK(ctx.staticBinary().imageRevision() == nativeRevision);
        CHECK(ctx.staticDecoderConfig() == nativeDecoder);
        CHECK(ctx.projectDirty());
        CHECK(!ctx.documentCommandPending());
        const auto now = ctx.debug.snapshot();
        CHECK(now.pid == debugger.pid && now.sessionGeneration == debugger.sessionGeneration);
        CHECK(now.state == debugger.state);
    };

    const std::filesystem::path fixture = std::filesystem::absolute("tests/fixtures/javascript_app");
    const std::string standalone = (fixture / "modules/messages.cjs").string();
    std::ifstream input(standalone, std::ios::binary);
    const std::string authored((std::istreambuf_iterator<char>(input)), {});
    CHECK(!authored.empty());
    SourcesTab tab;
    ImVec2 size(1200, 820);
    std::string logged;
    auto paint = [&](bool log = false) {
        featureFrame([&] {
            if (log) ImGui::LogToBuffer();
            tab.render(ctx);
            if (log) {
                logged = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        }, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto settle = [&] {
        paint(); // Consume the context request, if present.
        for (int i = 0; i < 15000 && tab.busy(); ++i) {
            Sleep(2);
            tab.pump();
        }
        CHECK(!tab.busy());
        paint(); paint(); paint(true);
    };
    paint(); paint(true);
    CHECK(!tab.package());
    nativeUnchanged();

    // The same automatic route is shared by normal file-open and command-line
    // loading. Neither route creates, commits or replaces a native document.
    CHECK(ctx.beginBinaryLoadPath(standalone));
    CHECK(ctx.requestedTab == "Sources");
    settle();
    CHECK(tab.error().empty());
    CHECK(tab.package() && tab.package()->kind == SourcePackageKind::Standalone);
    CHECK(tab.sourceText() == authored);
    CHECK(tab.beautified());
    CHECK(tab.pythonStyle() == JavaScriptPythonStyle::Readable);
    CHECK(!tab.displayedSourceText().empty() && !tab.displayedPythonText().empty());
    CHECK(tab.pseudocode());
    if (tab.pseudocode()) {
        CHECK(tab.pseudocode()->pythonStyle == JavaScriptPythonStyle::Readable);
        CHECK(tab.pseudocode()->pythonText.find("this is some text") != std::string::npos);
        CHECK(!tab.pseudocode()->functions.empty());
        CHECK(!tab.pseudocode()->lineSource.empty());
    }
    nativeUnchanged();

    // Generate a standards-shaped archive around the same real fixture content.
    // Its size/header are Chromium Pickles; entry offsets start after both.
    const std::string packageJson = "{\"name\":\"sources-ui-fixture\",\"main\":\"modules/messages.cjs\"}";
    const std::string header = "{\"files\":{\"package.json\":{\"size\":" +
        std::to_string(packageJson.size()) + ",\"offset\":\"0\"},\"modules\":{\"files\":{\"messages.cjs\":{\"size\":" +
        std::to_string(authored.size()) + ",\"offset\":\"" + std::to_string(packageJson.size()) + "\"}}}}}";
    std::string paddedHeader = header;
    paddedHeader.append((4 - paddedHeader.size() % 4) % 4, '\0');
    std::string archive;
    auto u32 = [&](uint32_t value) {
        for (unsigned byte = 0; byte < 4; ++byte)
            archive.push_back(static_cast<char>((value >> (8 * byte)) & 0xFF));
    };
    u32(4);
    u32(static_cast<uint32_t>(8 + paddedHeader.size()));
    u32(static_cast<uint32_t>(4 + paddedHeader.size()));
    u32(static_cast<uint32_t>(header.size()));
    archive += paddedHeader;
    archive += packageJson;
    archive += authored;
    const std::string archivePath = nativePath + ".asar";
    { std::ofstream output(archivePath, std::ios::binary); output.write(archive.data(), archive.size()); }
    CHECK(ctx.loadBinaryPath(archivePath));
    CHECK(ctx.requestedTab == "Sources");
    settle();
    CHECK(tab.error().empty());
    CHECK(tab.package() && tab.package()->kind == SourcePackageKind::Asar);
    if (tab.package()) {
        CHECK(tab.package()->name == "sources-ui-fixture");
        CHECK(tab.package()->entryPath == "modules/messages.cjs");
        CHECK(tab.package()->entries.size() == 2);
        size_t script = tab.package()->entries.size();
        for (size_t i = 0; i < tab.package()->entries.size(); ++i)
            if (tab.package()->entries[i].path == "modules/messages.cjs") script = i;
        CHECK(script < tab.package()->entries.size());
        if (script < tab.package()->entries.size()) tab.selectEntry(script);
    }
    settle();
    CHECK(tab.sourceText() == authored);
    CHECK(tab.pseudocode());
    auto detailWindow = [&]() -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == GImGui->FrameCount &&
                std::strstr(window->Name, "/##source_detail")) return window;
        return nullptr;
    };
    auto selectStyleThroughUi = [&](JavaScriptPythonStyle style) {
        auto* owner = detailWindow();
        CHECK(owner);
        if (!owner) return;
        ImGui::ActivateItemByID(owner->GetID("##python_style"));
        paint();
        ImGuiWindow* combo = nullptr;
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == GImGui->FrameCount &&
                std::strncmp(window->Name, "##Combo_", 8) == 0) { combo = window; break; }
        CHECK(combo);
        if (!combo) return;
        ImGui::ActivateItemByID(combo->GetID(style == JavaScriptPythonStyle::Readable ? "Readable Python" : "Detailed Python"));
        paint(); paint();
        CHECK(tab.pythonStyle() == style);
        CHECK(!tab.busy()); // Both translated/colored styles are already cached.
    };
    auto* detail = detailWindow();
    CHECK(detail);
    if (detail && tab.pseudocode()) {
        // Queue the actual production button actions; clipboard text must come
        // from the current selected entry and its actual translation result.
        ImGui::ActivateItemByID(detail->GetID("Copy original"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()) == authored);
        ImGui::ActivateItemByID(detail->GetID("Copy Python"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()) == tab.displayedPythonText());
        ImGui::ActivateItemByID(detail->GetID("Copy source"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()) == tab.displayedSourceText());

        const std::string prettySource = tab.displayedSourceText();
        const std::string prettyPython = tab.displayedPythonText();
        if (!tab.pseudocode()->functions.empty()) tab.selectFunction(0);
        const size_t sourceSelection = tab.selectedSourceOffset();
        const auto pythonSelection = tab.selectedPythonLine();
        // Toggle the actual production checkbox. Formatting is a reversible
        // presentation choice, preserving authoritative source coordinates.
        ImGui::ActivateItemByID(detail->GetID("Beautify"));
        paint();
        CHECK(!tab.beautified());
        CHECK(tab.displayedSourceText() == authored);
        CHECK(tab.displayedPythonText() == tab.pseudocode()->pythonText);
        CHECK(tab.selectedSourceOffset() == sourceSelection && tab.selectedPythonLine() == pythonSelection);
        ImGui::ActivateItemByID(detail->GetID("Copy Python"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()) == tab.pseudocode()->pythonText);
        ImGui::ActivateItemByID(detail->GetID("Beautify"));
        paint(); paint();
        CHECK(tab.beautified());
        CHECK(tab.displayedSourceText() == prettySource && tab.displayedPythonText() == prettyPython);
        CHECK(tab.selectedSourceOffset() == sourceSelection && tab.selectedPythonLine() == pythonSelection);

        const auto* readable = tab.pseudocode(JavaScriptPythonStyle::Readable);
        const auto* detailed = tab.pseudocode(JavaScriptPythonStyle::Detailed);
        CHECK(readable && detailed);
        if (readable && detailed) {
            CHECK(readable->pythonStyle == JavaScriptPythonStyle::Readable);
            CHECK(detailed->pythonStyle == JavaScriptPythonStyle::Detailed);
            CHECK(readable->pythonText != detailed->pythonText);
            CHECK(readable->pythonText.find("stringsss = \"this is some text\"") != std::string::npos);
            CHECK(readable->functions.size() == detailed->functions.size());
            for (const auto& function : readable->functions) {
                const auto counterpart = std::find_if(detailed->functions.begin(), detailed->functions.end(),
                    [&](const auto& candidate) { return candidate.startByte == function.startByte && candidate.endByte == function.endByte; });
                CHECK(counterpart != detailed->functions.end());
                if (counterpart != detailed->functions.end()) CHECK(counterpart->name == function.name);
            }
            for (const auto* result : {readable, detailed}) {
                CHECK(result->lineSource.size() == result->lineSourceByte.size());
                for (const auto& function : result->functions) {
                    CHECK(function.startByte < function.endByte && function.endByte <= authored.size());
                    CHECK(function.pythonLine && function.pythonLine <= function.pythonEndLine);
                    CHECK(function.pythonEndLine <= result->lineSource.size());
                }
            }
            // Exercise the production selector, preserving the function's real
            // source byte while its generated header has different line numbers.
            selectStyleThroughUi(JavaScriptPythonStyle::Detailed);
            CHECK(tab.pseudocode() == detailed && tab.beautified());
            CHECK(tab.selectedSourceOffset() == sourceSelection);
            for (const auto& function : detailed->functions)
                if (function.startByte == sourceSelection) CHECK(tab.selectedPythonLine() == function.pythonLine);
            ImGui::ActivateItemByID(detail->GetID("Copy Python"));
            paint();
            CHECK(std::string(ImGui::GetClipboardText()) == tab.displayedPythonText());
            CHECK(tab.displayedPythonText() != prettyPython);
            CHECK(tab.displayedSourceText() == prettySource);

            ImGui::ActivateItemByID(detail->GetID("Beautify"));
            paint();
            CHECK(!tab.beautified() && tab.pythonStyle() == JavaScriptPythonStyle::Detailed);
            CHECK(tab.displayedPythonText() == detailed->pythonText);
            CHECK(tab.selectedSourceOffset() == sourceSelection);
            ImGui::ActivateItemByID(detail->GetID("Copy Python"));
            paint();
            CHECK(std::string(ImGui::GetClipboardText()) == detailed->pythonText);
            selectStyleThroughUi(JavaScriptPythonStyle::Readable);
            CHECK(!tab.beautified() && tab.pseudocode() == readable);
            CHECK(tab.displayedPythonText() == readable->pythonText);
            CHECK(tab.selectedSourceOffset() == sourceSelection && tab.selectedPythonLine() == pythonSelection);
            ImGui::ActivateItemByID(detail->GetID("Copy original"));
            paint();
            CHECK(std::string(ImGui::GetClipboardText()) == authored);
            ImGui::ActivateItemByID(detail->GetID("Beautify"));
            paint(); paint();
            CHECK(tab.beautified() && tab.pythonStyle() == JavaScriptPythonStyle::Readable);
            CHECK(tab.displayedPythonText() == prettyPython && tab.displayedSourceText() == prettySource);

            // A point inside a string literal must remain exact even when no
            // generated line starts at that byte in either style.
            const auto literalOffset = authored.find("this is some text") + 5;
            tab.goToSourceOffset(literalOffset);
            tab.setPythonStyle(JavaScriptPythonStyle::Detailed);
            CHECK(tab.selectedSourceOffset() == literalOffset);
            tab.setPythonStyle(JavaScriptPythonStyle::Readable);
            CHECK(tab.selectedSourceOffset() == literalOffset);
            if (!readable->functions.empty()) tab.selectFunction(0);
            nativeUnchanged();
        }
    }
    nativeUnchanged();

    for (const auto selectedTheme : {theme::ThemeId::Light, theme::ThemeId::Midnight}) {
        theme::ApplyTheme(selectedTheme);
        for (const ImVec2 viewport : {ImVec2(1200, 820), ImVec2(600, 760)}) {
            size = viewport;
            paint(); paint(true);
            CHECK(logged.find("messages.cjs") != std::string::npos);
            CHECK(logged.find("Python") != std::string::npos);
            CHECK(logged.find("Readable Python") != std::string::npos);
            CHECK(logged.find("approximates JavaScript") != std::string::npos);
            bool keywordInk = false, stringInk = false;
            const ImU32 keywordColor = ImGui::GetColorU32(theme::col::branchText());
            const ImU32 stringColor = ImGui::GetColorU32(theme::col::stringText());
            for (ImGuiWindow* window : GImGui->Windows) {
                if (window->LastFrameActive != GImGui->FrameCount || !std::strstr(window->Name, "/##lines")) continue;
                for (const ImDrawVert& vertex : window->DrawList->VtxBuffer) {
                    keywordInk |= vertex.col == keywordColor;
                    stringInk |= vertex.col == stringColor;
                }
            }
            CHECK(keywordInk && stringInk);
            nativeUnchanged();
            char captureDirectory[MAX_PATH]{};
            if (GetEnvironmentVariableA("DS_SOURCES_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
                std::filesystem::create_directories(captureDirectory);
                const std::string filename = std::string("sources-") +
                    (selectedTheme == theme::ThemeId::Light ? "light-" : "midnight-") +
                    (viewport.x > 800 ? "desktop.bmp" : "compact.bmp");
                std::string captureError;
                const bool saved = ds::test::captureUiFrame(
                    std::filesystem::path(captureDirectory) / filename, &captureError);
                if (!saved) std::printf("Sources capture failed: %s\n", captureError.c_str());
                CHECK(saved);
            }
        }
    }

    // Directory inspection, superseded requests, cancellation and failures all
    // retain native ownership; an old archive entry must not reappear afterward.
    tab.openPath(fixture.string());
    settle();
    CHECK(tab.package() && tab.package()->kind == SourcePackageKind::Directory);
    if (tab.package()) {
        CHECK(tab.package()->entries.size() == 9);
        size_t module = tab.package()->entries.size();
        for (size_t i = 0; i < tab.package()->entries.size(); ++i)
            if (tab.package()->entries[i].path == "modules/format.mjs") module = i;
        CHECK(module < tab.package()->entries.size());
        if (module < tab.package()->entries.size()) tab.selectEntry(module);
        settle();
        CHECK(tab.sourceText().find("export function decorate") != std::string::npos);
        CHECK(tab.pseudocode());
        if (tab.pseudocode()) {
            bool decorate = false, selectLabel = false;
            for (const auto& function : tab.pseudocode()->functions) {
                decorate |= function.name == "decorate";
                selectLabel |= function.name == "selectLabel";
            }
            CHECK(decorate && selectLabel);
            CHECK(tab.pseudocode()->pythonText.find("Hello") != std::string::npos);
        }
        nativeUnchanged();
    }
    tab.openPath(archivePath);
    tab.openPath(standalone);
    settle();
    CHECK(tab.package() && tab.package()->kind == SourcePackageKind::Standalone);
    CHECK(tab.sourceText() == authored);

    // A minified source beyond the former 2 MiB parser bound produces more
    // than 200,000 output rows. Reach its final real function through both
    // source-byte and Python-line navigation, then copy the entire result.
    const std::string largePath = nativePath + ".large.js";
    std::string large = "const prefix = \"\xc3\xa9\";function first_minified(){return 1;}let counter=0;";
    for (size_t i = 0; i < 220010; ++i) large += "counter=1;";
    const size_t finalFunctionOffset = large.size();
    large += "function last_minified(){return \"TAIL_FULL_PYTHON_VIEW\";}";
    large += "const lastText=\"TAIL_FULL_MODULE_VIEW\";";
    CHECK(large.size() > 2 * 1024 * 1024);
    { std::ofstream output(largePath, std::ios::binary); output.write(large.data(), large.size()); }
    size = ImVec2(1200, 820);
    tab.openPath(largePath);
    settle();
    CHECK(tab.error().empty());
    CHECK(tab.sourceText() == large);
    CHECK(tab.beautified());
    CHECK(tab.displayedSourceText() != large);
    CHECK(std::count(tab.displayedSourceText().begin(), tab.displayedSourceText().end(), '\n') > 200000);
    CHECK(tab.pseudocode());
    if (tab.pseudocode()) {
        const auto& generated = *tab.pseudocode();
        CHECK(generated.complete);
        CHECK(generated.lineSourceByte.size() == generated.lineSource.size());
        CHECK(tab.pythonDisplayRows() > 200000);
        CHECK(tab.sourceDisplayRows() > 200000);
        size_t first = generated.functions.size(), last = generated.functions.size();
        for (size_t i = 0; i < generated.functions.size(); ++i) {
            if (generated.functions[i].name == "first_minified") first = i;
            if (generated.functions[i].name == "last_minified") last = i;
        }
        CHECK(first < generated.functions.size() && last < generated.functions.size());
        if (first < generated.functions.size() && last < generated.functions.size()) {
            CHECK(generated.functions[first].sourceLine == generated.functions[last].sourceLine);
            tab.selectFunction(first);
            const auto firstOffset = tab.selectedSourceOffset();
            tab.selectFunction(last);
            CHECK(firstOffset != tab.selectedSourceOffset());
            CHECK(tab.selectedSourceOffset() == finalFunctionOffset);
            CHECK(tab.selectedPythonLine() == generated.functions[last].pythonLine);
            const auto pythonSelection = tab.selectedPythonLine();
            tab.setBeautified(false);
            CHECK(tab.displayedSourceText() == large);
            CHECK(tab.selectedSourceOffset() == finalFunctionOffset && tab.selectedPythonLine() == pythonSelection);
            tab.setBeautified(true);
            CHECK(tab.selectedSourceOffset() == finalFunctionOffset && tab.selectedPythonLine() == pythonSelection);
            for (const auto style : {JavaScriptPythonStyle::Detailed, JavaScriptPythonStyle::Readable}) {
                tab.setPythonStyle(style);
                CHECK(tab.selectedSourceOffset() == finalFunctionOffset);
                CHECK(tab.pythonDisplayRows() > 200000 && tab.beautified());
                const auto* active = tab.pseudocode();
                CHECK(active && active->pythonStyle == style);
                if (active) {
                    bool foundFinal = false;
                    for (const auto& function : active->functions)
                        if (function.startByte == finalFunctionOffset) {
                            foundFinal = true;
                            CHECK(tab.selectedPythonLine() == function.pythonLine);
                        }
                    CHECK(foundFinal);
                }
                paint();
                auto* largeDetail = detailWindow();
                CHECK(largeDetail);
                if (largeDetail) {
                    ImGui::ActivateItemByID(largeDetail->GetID("Copy Python"));
                    paint();
                    CHECK(std::string(ImGui::GetClipboardText()) == tab.displayedPythonText());
                }
            }
            paint(); paint(); paint(true);
            CHECK(logged.find("TAIL_FULL_PYTHON_VIEW") != std::string::npos);
            tab.goToSourceOffset(finalFunctionOffset);
            CHECK(tab.selectedSourceOffset() == finalFunctionOffset);
        }
        const auto tail = generated.pythonText.find("TAIL_FULL_MODULE_VIEW");
        CHECK(tail != std::string::npos);
        if (tail != std::string::npos) {
            const auto line = static_cast<uint32_t>(1 + std::count(generated.pythonText.begin(),
                generated.pythonText.begin() + tail, '\n'));
            CHECK(line > 200000);
            tab.goToPythonLine(line);
            CHECK(tab.selectedPythonLine() == line);
            CHECK(tab.selectedSourceOffset() == generated.lineSourceByte[line - 1]);
            paint(); paint(); paint(true);
            CHECK(logged.find("TAIL_FULL_MODULE_VIEW") != std::string::npos);
            auto* largeDetail = detailWindow();
            CHECK(largeDetail);
            if (largeDetail) {
                ImGui::ActivateItemByID(largeDetail->GetID("Copy Python"));
                paint();
                CHECK(std::string(ImGui::GetClipboardText()) == tab.displayedPythonText());
                ImGui::ActivateItemByID(largeDetail->GetID("Copy original"));
                paint();
                CHECK(std::string(ImGui::GetClipboardText()) == large);
            }
        }
    }
    nativeUnchanged();
    // Superseding a large translation must never publish its completed work
    // over the subsequent small source selection.
    tab.openPath(largePath);
    tab.openPath(standalone);
    settle();
    CHECK(tab.sourceText() == authored);
    tab.openPath(archivePath);
    tab.cancel();
    settle();
    nativeUnchanged();
    CHECK(ctx.beginBinaryLoadPath(archivePath + ".missing.js"));
    settle();
    CHECK(!tab.error().empty());
    CHECK(!tab.pseudocode() || tab.sourceText().empty());
    nativeUnchanged();
    theme::ApplyTheme(theme::ThemeId::Midnight);
}
