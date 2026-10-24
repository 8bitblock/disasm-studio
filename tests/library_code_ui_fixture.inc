// Exercises the real FILE reload/decoder/capture worker and asynchronous atomic
// catalog writer under the integration runner's isolated APPDATA directory.
#include "ui_capture.h"

static void checkLibraryCodeProductionUi(const std::string& rootPath) { ds::SignatureUiFixtureAccess::checkLibraryCodeProductionUi(rootPath); }

void ds::SignatureUiFixtureAccess::checkLibraryCodeProductionUi(const std::string& rootPath) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    const std::string path = rootPath + ".library.raw";
    const uint8_t bytes[] = {0x48, 0x89, 0xC8, 0x48, 0x31, 0xD0, 0x90, 0xC3};
    { std::ofstream file(path, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes), sizeof(bytes)); }
    AppContext ctx;
    featureLoadRaw(ctx, path);
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    tab.codeDatabaseStarted_ = tab.codeDatabaseReady_ = true;
    const auto owner = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
        ctx.staticBinary().loaded(), ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    auto drain = [&] {
        for (int i = 0; i < 1500 && (tab.workerPending_ || tab.codeDatabaseIo_.valid()); ++i) {
            tab.pollWorker(ctx, owner, ctx.debug.snapshot());
            tab.pollCodeDatabase(ctx);
            Sleep(2);
        }
        CHECK(!tab.workerPending_ && !tab.codeDatabaseIo_.valid());
    };
    tab.analyzeFunctions(ctx);
    drain();
    const auto found = std::find_if(tab.functions_.begin(), tab.functions_.end(),
        [](const auto& function) { return function.address == 0; });
    CHECK(found != tab.functions_.end());
    if (found == tab.functions_.end()) return;
    CHECK(found->size == sizeof(bytes) && found->completeBody);
    tab.codeFunctionSelected_ = true;
    tab.codeFunctionAddress_ = found->address;
    tab.codeFunctionSize_ = found->size;
    tab.codeFunctionComplete_ = found->completeBody;
    std::snprintf(tab.codeFunctionName_, sizeof(tab.codeFunctionName_), "known_xor_helper");
    std::snprintf(tab.codeLibraryName_, sizeof(tab.codeLibraryName_), "Authored fixture library");
    tab.captureLibraryCode(ctx);
    CHECK(tab.workerPending_);
    drain();
    CHECK(tab.workerStatus_.empty() && !tab.codeDatabaseFailed_);
    CHECK(tab.codeDatabase_.entries.size() == 1 && ctx.libraryCodeRefreshRequested);
    if (tab.codeDatabase_.entries.empty()) return;
    CHECK(tab.codeDatabase_.entries.front().signature.bytes == std::vector<uint8_t>(std::begin(bytes), std::end(bytes)));
    CHECK(tab.codeDatabase_.entries.front().signature.mask.empty());
    CHECK(tab.codeDatabase_.entries.front().signature.sourceHash.size() == 16);
    LibraryCodeDatabase saved;
    const auto loaded = LoadLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), saved);
    CHECK(loaded.source == atomic_file::ReadSource::Primary && saved.entries.size() == 1);
    LibraryCodeCatalog catalog({saved.entries.front().signature});
    CHECK(catalog.match(Arch::X64, bytes, sizeof(bytes), true).functionName == "known_xor_helper");
    CHECK(!catalog.match(Arch::X86, bytes, sizeof(bytes), true).matched());

    // Follow the durable UI save through the real AnalysisService factory and
    // worker, with heuristic guessing disabled. Reuse the SAME image and epoch
    // while changing the catalog so cache invalidation is independently tested.
    auto analyzeSavedCatalog = [&] {
        auto& service = ctx.staticAnalysis();
        AnalysisResult prior;
        while (service.tryTakeBulk(prior)) {}
        const auto epoch = service.epoch();
        service.requestImageAnalysis({.source = {.binary = &ctx.staticBinary(), .decoder = ctx.staticDecoderConfig(), .epoch = epoch, .guessNames = false}, .passes = K_Funcs});
        AnalysisResult result;
        for (int i = 0; i < 2500; ++i) {
            AnalysisResult next;
            while (service.tryTakeBulk(next)) {
                if (next.epoch != epoch) continue;
                CHECK(!next.has<AnalysisFailure>());
                if (next.has<FunctionsAnalysisOutput>()) result = std::move(next);
            }
            if (result.has<FunctionsAnalysisOutput>() && !service.bulkPending()) break;
            Sleep(2);
        }
        CHECK(result.has<FunctionsAnalysisOutput>());
        return result;
    };
    auto functionAtZero = [](const AnalysisResult& result) -> const FuncResult* {
        const auto foundFunction = std::find_if(result.as<FunctionsAnalysisOutput>().functions.begin(), result.as<FunctionsAnalysisOutput>().functions.end(),
            [](const auto& function) { return function.address == 0; });
        return foundFunction == result.as<FunctionsAnalysisOutput>().functions.end() ? nullptr : &*foundFunction;
    };
    const auto identified = analyzeSavedCatalog();
    const auto* identifiedFunction = functionAtZero(identified);
    CHECK(identifiedFunction && identifiedFunction->libraryMatched && identifiedFunction->name == "known_xor_helper");
    const auto afterMiss = ctx.staticAnalysis().progress();
    const auto repeated = analyzeSavedCatalog();
    CHECK(functionAtZero(repeated) && functionAtZero(repeated)->libraryMatched);
    CHECK(ctx.staticAnalysis().progress().cacheHits > afterMiss.cacheHits);

    if (identifiedFunction) {
        auto binaryView = std::make_unique<BinaryViewTab>(ctx.staticDocumentId());
        BinaryViewTab::Func function{};
        function.address = identifiedFunction->address; function.name = identifiedFunction->name;
        function.size = identifiedFunction->size; function.guessed = identifiedFunction->guessed;
        function.libraryMatched = identifiedFunction->libraryMatched; function.chunks = identifiedFunction->chunks;
        binaryView->functions_.push_back(std::move(function));
        binaryView->guessNames_ = false;
        CHECK(binaryView->symbolFor(ctx, 0, false) == "known_xor_helper");
        binaryView->names_[0] = "analyst_owned_name";
        CHECK(binaryView->symbolFor(ctx, 0, false) == "analyst_owned_name");
        CHECK(binaryView->functions_.front().libraryMatched);

        // Explicit Analyze and catalog refresh share analyzeFunctions(). Old
        // attribution must disappear synchronously, before the render loop can
        // queue replacement analysis, including every name-bearing cache.
        auto seedAttributionCaches = [&] {
            auto& row = binaryView->functions_.front();
            row.name = identifiedFunction->name;
            row.guessed = row.libraryMatched = true;
            binaryView->guessReason_[0] = identifiedFunction->reason;
            binaryView->symCacheFile_[0] = "known_xor_helper";
            binaryView->symCacheLive_[0x1000] = "known_xor_helper";
            binaryView->pseudoText_ = "known_xor_helper()";
            ctx.staticAnalysisCache().functions =
                std::make_shared<const std::vector<FuncResult>>(identified.as<FunctionsAnalysisOutput>().functions);
        };
        auto checkRetiredAttribution = [&] {
            CHECK(!binaryView->functions_.front().libraryMatched && !binaryView->functions_.front().guessed);
            CHECK(binaryView->functions_.front().name == "sub_0");
            CHECK(!binaryView->guessReason_.contains(0));
            CHECK(binaryView->symCacheFile_.empty() && binaryView->symCacheLive_.empty());
            CHECK(binaryView->pseudoText_.empty());
            CHECK(!ctx.staticAnalysisCache().functions);
            CHECK(binaryView->names_.at(0) == "analyst_owned_name");
            CHECK(binaryView->symbolFor(ctx, 0, false) == "analyst_owned_name");
            binaryView->names_.erase(0);
            CHECK(binaryView->symbolFor(ctx, 0, false) == "sub_0");
            binaryView->names_[0] = "analyst_owned_name";
        };
        CHECK(!ctx.staticAnalysis().bulkPending());
        seedAttributionCaches();
        const auto beforeAnalyzeGeneration = binaryView->functionsGen_;
        binaryView->analyzeFunctions(ctx);
        CHECK(binaryView->functionsDirty_ && binaryView->functionsGen_ > beforeAnalyzeGeneration);
        CHECK(!ctx.staticAnalysis().bulkPending());
        checkRetiredAttribution();

        // A patch still retires semantic names when there are no materialized
        // assembly/listing rows: the early empty-list return cannot preserve it.
        seedAttributionCaches();
        CHECK(binaryView->listingTopology_.rows().empty());
        const auto beforePatchGeneration = binaryView->functionsGen_;
        binaryView->invalidatePatchedListingSpan(ctx, 0, 1);
        CHECK(binaryView->functionsGen_ > beforePatchGeneration);
        CHECK(!ctx.staticAnalysis().bulkPending());
        checkRetiredAttribution();
    }

    auto emptyCatalog = saved;
    emptyCatalog.entries.clear();
    const auto beforeDelete = ctx.staticAnalysis().progress();
    tab.saveCodeDatabase(std::move(emptyCatalog), "Fixture removed learned signature"); drain();
    CHECK(!tab.codeDatabaseFailed_ && tab.codeDatabase_.entries.empty());
    const auto retired = analyzeSavedCatalog();
    CHECK(functionAtZero(retired) && !functionAtZero(retired)->libraryMatched &&
        functionAtZero(retired)->name != "known_xor_helper");
    CHECK(ctx.staticAnalysis().progress().cacheMisses > beforeDelete.cacheMisses);
    tab.saveCodeDatabase(saved, "Fixture restored learned signature"); drain();
    const auto restored = analyzeSavedCatalog();
    CHECK(functionAtZero(restored) && functionAtZero(restored)->libraryMatched &&
        functionAtZero(restored)->name == "known_xor_helper");

    // Inspect and exercise the actual controls at desktop and compact sizes.
    for (const ImVec2 size : {ImVec2(1200, 800), ImVec2(520, 700)}) {
        std::string text;
        for (int i = 0; i < 3; ++i) featureFrame([&] {
            ImGui::LogToBuffer();
            tab.renderCodeDatabase(ctx);
            text = GImGui->LogBuffer.c_str();
            ImGui::LogFinish();
        }, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        CHECK(text.find("Learn FILE function at 0x0 (8 bytes)") != std::string::npos);
        CHECK(text.find(std::to_string(BuiltinLibraryCodeCatalog().signatures().size()) + " built-in / 1 custom") != std::string::npos);
        CHECK(text.find("Learn complete function") != std::string::npos);
    }

    // Repeated learning is idempotent. A LIVE switch, incomplete ownership,
    // stale function publication or changed source file cannot enter the corpus.
    tab.captureLibraryCode(ctx); drain();
    CHECK(tab.codeDatabase_.entries.size() == 1);
    tab.live_ = true; tab.captureLibraryCode(ctx); CHECK(!tab.workerPending_);
    tab.live_ = false; tab.codeFunctionComplete_ = false;
    tab.captureLibraryCode(ctx); CHECK(!tab.workerPending_);
    tab.codeFunctionComplete_ = true; ++tab.functionsOwner_.imageRevision;
    tab.captureLibraryCode(ctx); CHECK(!tab.workerPending_);
    tab.functionsOwner_ = owner;
    { std::ofstream file(path, std::ios::binary); file.put('\xCC'); file.write(reinterpret_cast<const char*>(bytes + 1), sizeof(bytes) - 1); }
    tab.captureLibraryCode(ctx); drain();
    CHECK(tab.workerStatus_.find("source file changed") != std::string::npos);
    CHECK(tab.codeDatabase_.entries.size() == 1);
    CHECK(LoadLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), saved).source == atomic_file::ReadSource::Primary);
    CHECK(saved.entries.size() == 1);
}

static void captureLibraryCodePages(const std::string& rootPath, const std::filesystem::path& outputDirectory) { ds::SignatureUiFixtureAccess::captureLibraryCodePages(rootPath, outputDirectory); }

void ds::SignatureUiFixtureAccess::captureLibraryCodePages(const std::string& rootPath, const std::filesystem::path& outputDirectory) {
    const auto priorTheme = theme::CurrentTheme();
    const std::string path = rootPath + ".library-visual.raw";
    const uint8_t bytes[] = {0x48, 0x89, 0xC8, 0x48, 0x31, 0xD0, 0x90, 0xC3};
    { std::ofstream file(path, std::ios::binary); file.write(reinterpret_cast<const char*>(bytes), sizeof(bytes)); }
    AppContext ctx;
    featureLoadRaw(ctx, path);
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    tab.codeDatabaseStarted_ = tab.codeDatabaseReady_ = true;
    CHECK(LoadLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), tab.codeDatabase_).source != atomic_file::ReadSource::None);
    tab.functionsOwner_ = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
        true, ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    tab.functionsDecoder_ = ctx.staticDecoderConfig();
    tab.codeFunctionSelected_ = true; tab.codeFunctionAddress_ = 0; tab.codeFunctionSize_ = sizeof(bytes);
    tab.codeFunctionComplete_ = true;
    std::snprintf(tab.codeFunctionName_, sizeof(tab.codeFunctionName_), "known_xor_helper");
    std::snprintf(tab.codeLibraryName_, sizeof(tab.codeLibraryName_), "Authored fixture library");
    tab.codeDatabaseStatus_ = "Complete authored FILE body saved and identified by the production analysis worker.";
    for (auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light}) {
        theme::ApplyTheme(palette);
        for (bool compact : {false, true}) {
            ImGui::ClosePopupsOverWindow(nullptr, false);
            ImGui::ClearActiveID();
            ImGui::GetIO().ClearInputKeys();
            ImGui::GetIO().ClearInputMouse();
            ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
            const ImVec2 size = compact ? ImVec2(720, 780) : ImVec2(1440, 900);
            tab.requestedSub_ = 4;
            for (int i = 0; i < 3; ++i) featureFrame([&] { tab.render(ctx); }, size);
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
            const auto name = std::string("library-code-") +
                (palette == theme::ThemeId::Light ? "light-" : "midnight-") + (compact ? "compact.bmp" : "desktop.bmp");
            std::string error;
            const auto capturePath = outputDirectory / name;
            const bool captured = ds::test::captureUiFrame(capturePath, &error);
            CHECK(captured);
            std::printf("UI capture %s: %s\n", name.c_str(), captured ? capturePath.string().c_str() : error.c_str());
        }
    }
    theme::ApplyTheme(priorTheme);
}
