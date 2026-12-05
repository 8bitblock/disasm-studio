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

    // Invalid UTF-8 is decoded as Node/Electron decode it, never refused. The
    // notice reports replacements; an explicit encoding re-reads the entry.
    const std::string latinPath = nativePath + ".latin1.js";
    const std::string latin = "const word = 'caf\xe9';\nfunction shout(){ return word; }\n";
    { std::ofstream output(latinPath, std::ios::binary); output.write(latin.data(), latin.size()); }
    tab.openPath(latinPath);
    settle();
    CHECK(tab.error().empty() && !tab.showingBytes());
    CHECK(tab.decoding() && tab.decoding()->replaced == 1 && tab.decoding()->encoding == SourceTextEncoding::Utf8);
    CHECK(tab.sourceText() == "const word = 'caf\xEF\xBF\xBD';\nfunction shout(){ return word; }\n");
    CHECK(tab.pseudocode() && !tab.pseudocode()->functions.empty());
    CHECK(logged.find("U+FFFD") != std::string::npos);
    tab.setEncoding(SourceTextEncoding::Windows1252);
    settle();
    CHECK(tab.encoding() == SourceTextEncoding::Windows1252 && tab.sourceText().find("caf\xC3\xA9") != std::string::npos);
    tab.setEncoding(SourceTextEncoding::Bytes);
    settle();
    CHECK(tab.showingBytes() && tab.entryBytes() == latin);
    CHECK(logged.find("63 6F 6E 73 74") != std::string::npos); // "const" in a hex row
    nativeUnchanged();

    // A native module is shown as bytes and strings, not as refused source.
    const std::string modulePath = nativePath + ".native.node";
    std::string module(1024, '\0');
    module[0] = 'M'; module[1] = 'Z'; module[60] = static_cast<char>(0x80);
    module.replace(0x80, 4, std::string("PE\0\0", 4));
    module[0x80 + 23] = 0x20;
    module.replace(0x200, 22, "electron_native_marker");
    { std::ofstream output(modulePath, std::ios::binary); output.write(module.data(), module.size()); }
    tab.openPath(modulePath);
    settle();
    CHECK(tab.error().empty() && tab.showingBytes() && tab.entryBytes() == module);
    CHECK(tab.decoding() && tab.decoding()->format == "Windows PE DLL (native module)");
    bool marker = false;
    if (tab.entryStrings())
        for (const auto& item : tab.entryStrings()->strings) marker |= item.text == "electron_native_marker" && item.offset == 0x200;
    CHECK(marker);
    tab.goToByteOffset(0x200);
    CHECK(tab.selectedByteOffset() == 0x200);
    paint(); paint(true);
    CHECK(logged.find("Windows PE DLL") != std::string::npos);
    CHECK(logged.find("00000200") != std::string::npos);
    auto captureSources = [&](const char* filename) {
        char captureDirectory[MAX_PATH]{};
        if (!GetEnvironmentVariableA("DS_SOURCES_CAPTURE_DIR", captureDirectory, MAX_PATH)) return;
        std::filesystem::create_directories(captureDirectory);
        std::string captureError;
        const bool saved = ds::test::captureUiFrame(std::filesystem::path(captureDirectory) / filename, &captureError);
        if (!saved) std::printf("Sources capture failed: %s\n", captureError.c_str());
        CHECK(saved);
    };
    captureSources("sources-bytes.bmp");
    nativeUnchanged();

    // Package-wide search runs on its own worker. Opening a hit selects the
    // entry and navigates to the match without touching the native document.
    tab.openPath(fixture.string());
    settle();
    auto waitSearch = [&] {
        for (int i = 0; i < 15000 && tab.searching(); ++i) { Sleep(2); tab.pump(); }
        CHECK(!tab.searching());
    };
    tab.searchPackage({"contextBridge"});
    waitSearch();
    CHECK(tab.searchResults() && !tab.searchResults()->hits.empty());
    if (tab.searchResults() && !tab.searchResults()->hits.empty()) {
        const auto hit = tab.searchResults()->hits.front();
        CHECK(tab.package()->entries[hit.entry].path == "preload.js" && hit.line == 3);
        tab.openSearchHit(0);
        settle();
        CHECK(tab.selectedEntry() == hit.entry && tab.selectedSourceOffset() == hit.offset);
        CHECK(tab.sourceText().compare(static_cast<size_t>(hit.offset), 13, "contextBridge") == 0);
    }
    tab.searchElectronSurface();
    waitSearch();
    CHECK(tab.searchResults());
    if (tab.searchResults()) {
        CHECK(tab.searchResults()->needleHits.size() > 5);
        CHECK(tab.searchResults()->needleHits[0] >= 1); // ipcMain.handle in main.js
        CHECK(tab.searchResults()->needleHits[5] >= 1); // webPreferences in main.js
    }
    paint(); paint(true);
    CHECK(logged.find("main.js:") != std::string::npos); // The scan opened the Find tab with hits.
    captureSources("sources-search.bmp");
    nativeUnchanged();

    auto writeFile = [](const std::string& path, const std::string& bytes) {
        std::filesystem::create_directories(std::filesystem::path(path).parent_path());
        std::ofstream output(path, std::ios::binary);
        output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    };
    auto readFile = [](const std::string& path) {
        std::ifstream input(path, std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(input)), {});
    };
    auto selectPath = [&](const std::string& path) {
        if (!tab.package()) return;
        for (size_t i = 0; i < tab.package()->entries.size(); ++i)
            if (tab.package()->entries[i].path == path) { tab.selectEntry(i); break; }
        settle();
    };

    // Clicking a name selects it: definitions resolve in the file, uses cycle,
    // and string literals are picked whole.
    selectPath("main.js");
    {
        const std::string& text = tab.sourceText();
        const size_t use = text.find("then(createWindow)");
        CHECK(use != std::string::npos);
        tab.selectSourceToken(use + 7);
        CHECK(tab.token() == "createWindow");
        CHECK(tab.goToDefinition());
        const size_t definition = tab.selectedSourceOffset();
        CHECK(definition < use && text.substr(definition, 40).find("createWindow") != std::string::npos);
        CHECK(tab.goToNextUse(true) && tab.token() == "createWindow");
        tab.selectSourceToken(text.find("fixture:greeting") + 3);
        CHECK(tab.token() == "fixture:greeting");
        CHECK(!tab.goToDefinition());
        paint(); paint(true);
        CHECK(logged.find("Find in native code") != std::string::npos);
    }
    nativeUnchanged();

    // A token found in native bytes: package modules on disk and the image open
    // in Binary View. Opening a hit hands over offset + expected bytes only.
    {
        const std::string appDirectory = nativePath + ".native-app";
        const std::string script = "const addon = require('./build/Release/addon.node');\naddon.openWidget();\n";
        writeFile(appDirectory + "/package.json", "{\"name\":\"native-app\",\"main\":\"index.js\"}");
        writeFile(appDirectory + "/index.js", script);
        std::string addon = module;
        addon.replace(0x240, 11, std::string("openWidget\0", 11));
        writeFile(appDirectory + "/build/Release/addon.node", addon);
        tab.openPath(appDirectory);
        settle();
        selectPath("index.js");
        tab.selectSourceToken(script.find("openWidget") + 2);
        CHECK(tab.token() == "openWidget");
        auto waitNative = [&] {
            paint();
            for (int i = 0; i < 15000 && tab.searchingBinaries(); ++i) { Sleep(2); tab.pump(); }
            CHECK(!tab.searchingBinaries());
        };
        tab.searchBinaries(ctx, tab.token());
        waitNative();
        const auto* modules = tab.nativeModuleResults();
        CHECK(modules && modules->modules.size() == 1 && tab.binaryViewHits() == 0);
        if (modules && modules->modules.size() == 1) {
            CHECK(modules->modules[0].format == "Windows PE DLL (native module)");
            CHECK(modules->modules[0].search.hits.size() == 1);
            if (!modules->modules[0].search.hits.empty())
                CHECK(modules->modules[0].search.hits[0].offset == 0x240 && modules->modules[0].search.hits[0].whole);
        }
        paint(); paint(true);
        CHECK(logged.find("build/Release/addon.node (1 match)") != std::string::npos);
        // The raw fixture image open in Binary View is 4096 x 0xC3.
        tab.searchBinaries(ctx, "\xC3\xC3\xC3\xC3");
        waitNative();
        CHECK(tab.binaryViewHits() == 256);
        ctx.requestedTab.clear();
        CHECK(tab.openBinaryViewHit(ctx, 0, true));
        CHECK(ctx.requestedTab == "Binary View" && ctx.requestedNativeLink.pending && ctx.requestedNativeLink.path.empty());
        CHECK(SameDocumentResultImage(ctx.requestedNativeLink.owner, ctx.staticResultIdentity()));
        CHECK(ctx.requestedNativeLink.fileOffset == 0 && ctx.requestedNativeLink.expected == "\xC3\xC3\xC3\xC3");
        CHECK(ctx.requestedNativeLink.findUses);
        ctx.requestedNativeLink = {};
        ctx.requestedTab.clear();
        paint(); paint(true);
        CHECK(logged.find("Binary View: feature.raw") != std::string::npos);
        captureSources("sources-native.bmp");
    }
    nativeUnchanged();

    // Editing: a loose file is replaced in place (CRLF kept, one backup) and an
    // archived entry rewrites the archive. Both reload at the same entry.
    {
        auto waitSave = [&] {
            for (int i = 0; i < 15000 && tab.savingEdit(); ++i) { Sleep(2); tab.pump(); }
            CHECK(!tab.savingEdit());
            settle();
        };
        const std::string editDirectory = nativePath + ".edit-app";
        const std::string original = "const value = 1;\r\nmodule.exports = value;\r\n";
        writeFile(editDirectory + "/package.json", "{\"name\":\"edit-app\",\"main\":\"main.js\"}");
        writeFile(editDirectory + "/main.js", original);
        tab.openPath(editDirectory);
        settle();
        selectPath("main.js");
        CHECK(tab.sourceText() == original);
        CHECK(tab.beginEdit() && tab.editing() && !tab.editDirty());
        CHECK(tab.editText() == "const value = 1;\nmodule.exports = value;\n");
        paint(); paint(true);
        CHECK(logged.find("Editing") != std::string::npos);
        captureSources("sources-edit.bmp");
        tab.setEditText("const value = 2;\nmodule.exports = value;\n");
        CHECK(tab.editDirty());
        CHECK(tab.saveEdit());
        waitSave();
        CHECK(tab.lastSave() && tab.lastSave()->ok() && !tab.editing());
        CHECK(tab.sourceText() == "const value = 2;\r\nmodule.exports = value;\r\n");
        CHECK(readFile(editDirectory + "/main.js") == "const value = 2;\r\nmodule.exports = value;\r\n");
        CHECK(readFile(editDirectory + "/main.js.disasm-backup") == original);
        paint(); paint(true);
        CHECK(logged.find("Original kept as") != std::string::npos);

        const std::string editArchive = nativePath + ".edit.asar";
        writeFile(editArchive, archive);
        tab.openPath(editArchive);
        settle();
        selectPath("modules/messages.cjs");
        CHECK(tab.sourceText() == authored);
        size_t pairs = 0, lone = 0;
        for (size_t i = 0; i < authored.size(); ++i) {
            if (authored[i] == '\r' && i + 1 < authored.size() && authored[i + 1] == '\n') { ++pairs; ++i; }
            else if (authored[i] == '\r' || authored[i] == '\n') ++lone;
        }
        const bool crlf = pairs && !lone; // The editor shows consistent CRLF as LF.
        CHECK(tab.beginEdit());
        tab.setEditText(tab.editText() + "// edited in the archive\n");
        CHECK(tab.saveEdit());
        waitSave();
        CHECK(tab.lastSave() && tab.lastSave()->ok() && tab.lastSave()->newHeaderSha256.size() == 64);
        CHECK(tab.sourceText() == authored + "// edited in the archive" + (crlf ? "\r\n" : "\n"));
        CHECK(tab.package() && tab.package()->entries.size() == 2 && tab.package()->name == "sources-ui-fixture");
        CHECK(readFile(editArchive + ".disasm-backup") == archive);
        paint(); paint(true);
        CHECK(logged.find("ASAR header SHA-256") != std::string::npos);

        // A lossy decode is never written back silently.
        tab.openPath(latinPath);
        settle();
        CHECK(tab.beginEdit());
        tab.setEditText(tab.editText() + "// more\n");
        CHECK(!tab.saveEdit() && !tab.editError().empty());
        tab.discardEdit();
        CHECK(!tab.editing() && readFile(latinPath) == latin);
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
