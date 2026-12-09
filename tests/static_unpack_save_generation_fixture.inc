// Verifies static-unpack save completion generation and source-document ownership
// so stale asynchronous save callbacks cannot auto-load or retire a newer recovery.

void ds::AxiomShellTestAccess::staticUnpackSaveOwnership(const std::string& path) {
    App app;
    auto& ctx = app.ctx_;

    CHECK(ctx.beginBinaryLoadPath(path));
    bool loaded = false;
    for (int attempt = 0; attempt < 1000; ++attempt) {
        const auto outcome = ctx.pollBinaryLoad();
        if (outcome.completed) {
            loaded = outcome.success;
            break;
        }
        Sleep(2);
    }
    CHECK(loaded && ctx.applyPendingDocumentCommand().success);
    ctx.staticAnalysis().cancelAndWaitIdle();

    auto seedCurrentSource = [&] {
        app.staticUnpackGeneration_ = 1;
        app.staticUnpackSourceDocument_ = ctx.staticDocumentId();
        app.staticUnpackSourceImageGeneration_ = ctx.staticImageGeneration();
        app.staticUnpackPopup_.sourcePath = ctx.staticBinary().path();
        app.staticUnpackPopup_.sourceHash = ctx.staticBinary().contentHash();
        app.staticUnpackPopup_.sourceRevision = ctx.staticBinary().imageRevision();
        app.pendingDocumentLoadOwner_ = App::PendingDocumentLoadOwner::None;
        app.pendingStaticUnpackLoadGeneration_ = 0;
    };

    ArtifactWriteResult saved{};
    saved.success = true;
    int wideLen = MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, nullptr, 0);
    if (wideLen > 1) {
        saved.path.resize(static_cast<size_t>(wideLen - 1));
        MultiByteToWideChar(CP_UTF8, 0, path.c_str(), -1, saved.path.data(), wideLen);
    }

    // Retiring save ownership before the disk callback fires must block auto-open.
    seedCurrentSource();
    auto staleCompletion = app.staticUnpackSaveCompletion(true, true, true, false);
    app.invalidateStaticUnpackSaveOwnership();
    CHECK(app.staticUnpackGeneration_ != 1);
    staleCompletion(saved);
    CHECK(!ctx.binaryLoadPending());
    CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::None);

    // Matching source + generation starts the owned background load cleanly.
    seedCurrentSource();
    const uint64_t expectedGen = app.staticUnpackGeneration_;
    auto validCompletion = app.staticUnpackSaveCompletion(true, true, false, false);
    validCompletion(saved);
    CHECK(ctx.binaryLoadPending());
    CHECK(app.pendingDocumentLoadOwner_ == App::PendingDocumentLoadOwner::StaticUnpack);
    CHECK(app.pendingStaticUnpackLoadGeneration_ == expectedGen);

    for (int attempt = 0; attempt < 1000 && ctx.binaryLoadPending(); ++attempt) {
        app.applyPendingDocumentCommand();
        if (ctx.binaryLoadPending()) Sleep(2);
    }
    CHECK(!ctx.binaryLoadPending());
    ctx.staticAnalysis().cancelAndWaitIdle();
    CHECK(ctx.debug.snapshot().state == DbgState::Detached);
}
