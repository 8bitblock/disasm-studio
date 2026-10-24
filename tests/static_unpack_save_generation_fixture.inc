// Real artifact completions exercise the production static-recovery callback.
// Files are authored by automaticUnpack; no debuggee is executed.
void ds::AxiomShellTestAccess::staticUnpackSaveOwnership(const std::string& path) {
    const ImVec2 priorDisplay = ImGui::GetIO().DisplaySize;
    ImGui::GetIO().DisplaySize = ImVec2(1440, 1100);
    auto resetUi = [] {
        ImGui::ClosePopupsOverWindow(nullptr, false);
        ImGui::ClearActiveID();
        ImGui::GetIO().ClearInputKeys();
        ImGui::GetIO().ClearInputMouse();
    };
    auto paint = [](App& app) {
        ImGui::NewFrame();
        app.renderStaticUnpackPopup();
        ImGui::Render();
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto completeLoad = [](App& app, bool expected) {
        bool completed = false;
        for (int i = 0; i < 2000; ++i) {
            const auto result = app.ctx_.pollBinaryLoad();
            if (result.completed) {
                CHECK(result.success == expected);
                if (result.success) app.applyPendingDocumentCommand();
                else app.finishOwnedDocumentLoad(false, result.error);
                completed = true;
                break;
            }
            Sleep(1);
        }
        CHECK(completed);
        app.ctx_.staticAnalysis().cancelAndWaitIdle();
        AppContextFixtureAccess::active(app.ctx_).setSaveCallback([](const auto&, const auto&, std::string&) { return true; });
    };
    auto takeRecovery = [](App& app) {
        StaticUnpackResult result;
        bool taken = false;
        for (int i = 0; i < 5000; ++i) {
            if (app.staticUnpackService_.tryTakeResult(result)) { taken = true; break; }
            Sleep(1);
        }
        CHECK(taken);
        return result;
    };
    std::ifstream input(path, std::ios::binary);
    std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(input)), {});
    CHECK(bytes.size() == 0x400);
    if (bytes.empty()) { ImGui::GetIO().DisplaySize = priorDisplay; return; }
    auto recovered = bytes;
    recovered.back() = 0xc7; // distinct content makes successful navigation observable
    auto other = bytes;
    other.back() = 0xb7;
    const auto otherPath = std::filesystem::path(path + ".save-other.exe");
    CHECK(WriteArtifactBytes(otherPath, other).success);

    // Hold A's actual write while a deterministic UI/request transition occurs.
    // Pending B stays unconsumed, even when its worker has already finished.
    enum Case { Current, PendingB, CompletedB, CloseReopen, SourceBeforeSave,
                SourceAfterSave, ReportWarning };
    for (const Case scenario : {Current, PendingB, CompletedB, CloseReopen,
            SourceBeforeSave, SourceAfterSave, ReportWarning}) {
        resetUi();
        App app;
        auto& ctx = app.ctx_;
        CHECK(ctx.beginBinaryLoadPath(path));
        completeLoad(app, true);
        CHECK(app.requestStaticUnpack(true));
        app.staticUnpackPopup_.result = takeRecovery(app);
        app.staticUnpackPopup_.result.report = "result A";
        app.staticUnpackPopup_.result.image = recovered;
        app.staticUnpackPopup_.result.diskImageReady = true;
        app.staticUnpackPopup_.open = true;
        paint(app);
        const auto aGeneration = app.staticUnpackGeneration_;
        const auto aDocument = ctx.staticDocumentId();
        const auto aImageGeneration = ctx.staticImageGeneration();
        const auto aRevision = ctx.staticBinary().imageRevision();
        if (scenario == SourceBeforeSave) {
            CHECK(ctx.beginBinaryLoadPath(otherPath.string()));
            completeLoad(app, true);
        }
        auto callback = app.staticUnpackSaveCompletion(true, true, false, false);
        auto release = std::make_shared<std::atomic_bool>(false);
        struct ReleaseOnExit {
            std::shared_ptr<std::atomic_bool> flag;
            ~ReleaseOnExit() { flag->store(true); }
        } releaseOnExit{release};
        const auto destination = std::filesystem::path(path + ".saved-" +
            std::to_string(static_cast<int>(scenario)) + ".exe");
        std::string message;
        CHECK(ctx.queueArtifactWrite([release, destination, recovered, scenario] {
            const auto deadline = GetTickCount64() + 5000;
            while (!release->load() && GetTickCount64() < deadline) Sleep(1);
            auto result = WriteArtifactBytes(destination, recovered);
            if (scenario == ReportWarning) result.warning = "Authored report-write failure";
            return result;
        }, message, std::move(callback)));
        CHECK(ctx.artifactWrites.pending());
        if (scenario == PendingB || scenario == CompletedB) {
            CHECK(app.requestStaticUnpack(true));
            CHECK(app.staticUnpackGeneration_ != aGeneration);
            // These were the entire old callback's guard. They remain equal
            // although a different recovery now owns this same source.
            CHECK(ctx.staticDocumentId() == aDocument);
            CHECK(ctx.staticImageGeneration() == aImageGeneration);
            CHECK(ctx.staticBinary().imageRevision() == aRevision);
            if (scenario == CompletedB) {
                app.staticUnpackPopup_.result = takeRecovery(app);
                app.staticUnpackPopup_.result.report = "result B";
                app.staticUnpackPopup_.error = "B's retained diagnostic";
            }
        } else if (scenario == CloseReopen) {
            for (int settle = 0; settle < 3; ++settle) {
                if (auto* window = ImGui::FindWindowByName("Static Packed-PE Recovery"))
                    ImGui::SetScrollY(window, window->ScrollMax.y);
                paint(app);
            }
            releaseActivate(ImGui::FindWindowByName("Static Packed-PE Recovery"), "Close");
            paint(app);
            CHECK(app.staticUnpackGeneration_ != aGeneration);
            CHECK(app.staticUnpackPopup_.result.report.empty());
            app.staticUnpackPopup_.open = true;
            paint(app);
        } else if (scenario == SourceAfterSave) {
            CHECK(ctx.beginBinaryLoadPath(otherPath.string()));
            completeLoad(app, true);
        }
        const auto savedDocument = ctx.staticDocumentId();
        const auto completionRevision = ctx.artifactWriteCompletionRevision;
        release->store(true);
        for (int i = 0; i < 2000 && ctx.artifactWrites.pending(); ++i) {
            ctx.pollArtifactWrites();
            if (ctx.artifactWrites.pending()) Sleep(1);
        }
        CHECK(!ctx.artifactWrites.pending());
        CHECK(ctx.artifactWriteCompletionRevision == completionRevision + 1);
        CHECK(ctx.artifactWriteFailed == (scenario == ReportWarning));
        CHECK(std::filesystem::file_size(destination) == recovered.size());
        if (scenario == Current) {
            CHECK(ctx.binaryLoadPending());
            CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::StaticUnpack);
            completeLoad(app, true);
            CHECK(ctx.staticBinary().path() == destination.string());
            CHECK(app.staticUnpackPopup_.result.report.empty());
            CHECK(app.staticUnpackPopup_.closeAfterDocumentLoad);
        } else {
            CHECK(!ctx.binaryLoadPending());
            CHECK(ctx.staticDocumentId() == savedDocument);
            CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::None);
            CHECK(!app.staticUnpackPopup_.closeAfterDocumentLoad);
            if (scenario == PendingB) {
                CHECK(app.staticUnpackPopup_.result.report.empty());
                (void)takeRecovery(app);
            } else if (scenario == CompletedB) {
                CHECK(app.staticUnpackPopup_.result.report == "result B");
                CHECK(app.staticUnpackPopup_.error == "B's retained diagnostic");
            }
        }
        CHECK(ctx.debug.snapshot().state == DbgState::Detached);
        ctx.staticAnalysis().cancelAndWaitIdle();
    }

    // Already-admitted A navigation may finish; starting B does not cancel it.
    // A's eventual success/failure must nevertheless retain B's result/error.
    for (const bool loadSucceeds : {false, true}) {
        resetUi();
        App app;
        auto& ctx = app.ctx_;
        CHECK(ctx.beginBinaryLoadPath(path));
        completeLoad(app, true);
        CHECK(app.requestStaticUnpack(true));
        app.staticUnpackPopup_.result = takeRecovery(app);
        const auto output = std::filesystem::path(path + (loadSucceeds
            ? ".admitted.exe" : ".admitted-invalid.exe"));
        const std::vector<uint8_t> invalid{0x41, 0x42};
        auto saved = WriteArtifactBytes(output, loadSucceeds ? recovered : invalid);
        CHECK(saved.success);
        app.staticUnpackSaveCompletion(true, true, false, false)(saved);
        CHECK(ctx.binaryLoadPending());
        CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::StaticUnpack);
        CHECK(app.requestStaticUnpack(true));
        app.staticUnpackPopup_.result = takeRecovery(app);
        app.staticUnpackPopup_.result.report = "newer result B after load admission";
        app.staticUnpackPopup_.error = "newer B diagnostic";
        completeLoad(app, loadSucceeds);
        CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::None);
        CHECK(app.staticUnpackPopup_.result.report == "newer result B after load admission");
        CHECK(app.staticUnpackPopup_.error == "newer B diagnostic");
        CHECK(!app.staticUnpackPopup_.closeAfterDocumentLoad);
        CHECK(ctx.debug.snapshot().state == DbgState::Detached);
    }
    resetUi();
    ImGui::GetIO().DisplaySize = priorDisplay;
}
