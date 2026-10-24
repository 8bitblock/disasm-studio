// Included after AppExitTestAccess by static_listing_actions_test.cpp.
namespace ds {
struct FileWorkflowTestAccess {
    static AppContext& context(App& app) { return app.ctx_; }
    static size_t queued(const App& app) { return app.queuedOpenFiles_.size(); }
    static void clear(App& app) { app.queuedOpenFiles_.clear(); }
    static void advance(App& app) { app.advanceOpenFiles(); }
    static void saveAs(App& app) { app.saveBinaryAs(); }
};
}

static void checkFileWorkflows(const std::string& fixturePath) { return ds::DocumentLifecycleUiFixtureAccess::checkFileWorkflows(fixturePath); }

void ds::DocumentLifecycleUiFixtureAccess::checkFileWorkflows(const std::string& fixturePath) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    App app;
    auto& ctx = FileWorkflowTestAccess::context(app);
    std::vector<std::string> tooMany;
    for (size_t i = 0; i < 12; ++i) tooMany.push_back("bounded-" + std::to_string(i));
    app.queueOpenFiles(std::move(tooMany));
    CHECK(FileWorkflowTestAccess::queued(app) == DocumentManager::kMaxDocuments);
    FileWorkflowTestAccess::clear(app);

    const auto directory = std::filesystem::path(fixturePath).parent_path();
    std::vector<std::string> paths;
    for (unsigned i = 0; i < 2; ++i) {
        paths.push_back((directory / ("file-workflow-" + std::to_string(i) + ".bin")).string());
        std::ofstream out(paths.back(), std::ios::binary);
        for (unsigned j = 0; j < 32; ++j) out.put(static_cast<char>(0x90 + i));
        out.close();
        // Headerless bytes must have a previously approved Raw mapping; the
        // production loader intentionally never invents an ISA for new blobs.
        BinaryFile image;
        CHECK(image.loadRaw(paths.back(), 0));
        ProjectState saved;
        saved.hash = image.contentHash(); saved.binaryPath = image.path();
        saved.rawMappingSaved = true; saved.rawEntryExplicit = true;
        saved.rawImageBase = saved.rawEntry = 0;
        saved.arch = "x64"; saved.engine = "Zydis";
        CHECK(SaveProject(saved));
    }
    app.queueOpenFiles({(directory / "absent-file-workflow.bin").string(),
                        paths[0], paths[0], paths[1]});
    CHECK(FileWorkflowTestAccess::queued(app) == 3);
    unsigned failed = 0, opened = 0;
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while ((FileWorkflowTestAccess::queued(app) || ctx.documentCommandPending()) &&
           std::chrono::steady_clock::now() < deadline) {
        FileWorkflowTestAccess::advance(app);
        const auto load = ctx.pollBinaryLoad();
        if (load.completed && !load.success) ++failed;
        if (load.success) {
            const auto committed = ctx.applyPendingDocumentCommand();
            CHECK(committed.success);
            if (committed.success) ++opened;
        }
        Sleep(1);
    }
    CHECK(failed == 1 && opened == 2);
    CHECK(!ctx.documentCommandPending() && FileWorkflowTestAccess::queued(app) == 0);
    CHECK(ctx.staticDocumentCount() == 2);

    // The batch queue may feed the manager, but must not evade its document cap
    // or replace an existing document when the ninth distinct image arrives.
    std::vector<std::string> more;
    for (unsigned i = 2; i < 9; ++i) {
        paths.push_back((directory / ("file-workflow-" + std::to_string(i) + ".bin")).string());
        { std::ofstream out(paths.back(), std::ios::binary);
          for (unsigned j = 0; j < 32; ++j) out.put(static_cast<char>(0x90 + i)); }
        BinaryFile image; CHECK(image.loadRaw(paths.back(), 0));
        ProjectState saved;
        saved.hash = image.contentHash(); saved.binaryPath = image.path();
        saved.rawMappingSaved = true; saved.rawEntryExplicit = true;
        saved.arch = "x64"; saved.engine = "Zydis";
        CHECK(SaveProject(saved));
        more.push_back(paths.back());
    }
    app.queueOpenFiles(std::move(more));
    unsigned rejected = 0;
    const auto limitDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    while ((FileWorkflowTestAccess::queued(app) || ctx.documentCommandPending()) &&
           std::chrono::steady_clock::now() < limitDeadline) {
        FileWorkflowTestAccess::advance(app);
        const auto load = ctx.pollBinaryLoad();
        if (load.completed) CHECK(load.success);
        if (load.success) {
            const auto committed = ctx.applyPendingDocumentCommand();
            if (!committed.success) ++rejected;
        }
        Sleep(1);
    }
    CHECK(rejected == 1 && ctx.staticDocumentCount() == DocumentManager::kMaxDocuments);
    CHECK(!ctx.documentCommandPending() && FileWorkflowTestAccess::queued(app) == 0);

    // Recovery and an outstanding writer must return before any native dialog.
    ProjectState priorProject=ctx.staticProject();
    ProjectState rejectedProject=priorProject;rejectedProject.patches={{UINT64_MAX,{0x90},{0xCC}}};
    CHECK(installFixtureProject(ctx,&rejectedProject));
    CHECK(ctx.staticProject().patchRecoveryPending);
    FileWorkflowTestAccess::saveAs(app);
    CHECK(!ctx.artifactWrites.pending());
    CHECK(installFixtureProject(ctx,&priorProject));
    CHECK(!ctx.staticProject().patchRecoveryPending);
    std::promise<void> release;
    const auto gate = release.get_future().share();
    std::string error;
    CHECK(ctx.artifactWrites.start([gate] {
        gate.wait(); ArtifactWriteResult result; result.success = true; return result;
    }, error));
    FileWorkflowTestAccess::saveAs(app);
    CHECK(ctx.artifactWrites.pending());
    release.set_value();
    ArtifactWriteResult done;
    while (!ctx.artifactWrites.take(done)) Sleep(1);

    // Navigating alone remains clean; an explicit save persists the cursor.
    CHECK(ctx.saveProject());
    CHECK(ctx.checkpointStaticView(ctx.staticDocumentEditTicket(),ImageVA{7},true).accepted);
    CHECK(!ctx.projectDirty());
    CHECK(ctx.saveProject());
    ProjectState reopened;
    CHECK(LoadProject(ctx.staticProject().hash, reopened));
    CHECK(reopened.lastCursorValid && reopened.lastCursor == 7);
    for (const auto& path : paths) std::filesystem::remove(path);
}
