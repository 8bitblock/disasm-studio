// Drive the production intent entrypoints and compiled mirrors. Native Watch
// evaluation is intentionally outside this saved-intent migration.
static void checkDocumentWatchExpressions(const std::string& path) { return ds::AnnotationUiFixtureAccess::checkDocumentWatchExpressions(path); }

void ds::AnnotationUiFixtureAccess::checkDocumentWatchExpressions(const std::string& path) {
    const int before = failures;
    Fixture f(path); auto& ctx = f.ctx; auto& tab = *f.tab;
    auto& document = AppContextFixtureAccess::active(ctx);
    CHECK(tab.syncWatchExpressions(ctx)); ctx.clearStaticProjectHistory();
    // History retirement invalidates an earlier displayed action ticket. The
    // next normal view refresh can authorize a fresh action on unchanged rows.
    CHECK(!tab.appendWatchExpression(ctx, "retired"));
    CHECK(ctx.staticProject().watches.empty());
    CHECK(tab.syncWatchExpressions(ctx));
    const auto generation = ctx.staticWatchGeneration();
    CHECK(tab.appendWatchExpression(ctx, "rax"));
    CHECK(tab.appendWatchExpression(ctx, "rax"));
    CHECK(tab.appendWatchExpression(ctx, "[rax+???]"));
    CHECK((ctx.staticProject().watches == std::vector<std::string>{"rax","rax","[rax+???]"}));
    CHECK(tab.watches_ == ctx.staticProject().watches && tab.watchOk_.size() == 3 && !tab.watchOk_[2]);
    CHECK(tab.watchProgs_.size() == 3 && ctx.staticWatchGeneration() == generation + 3);
    CHECK(tab.removeWatchExpression(ctx, 1));
    CHECK((tab.watches_ == std::vector<std::string>{"rax","[rax+???]"}));
    CHECK(tab.undoProjectEdit(ctx, false)); CHECK(tab.watches_ == ctx.staticProject().watches && tab.watches_.size() == 3);
    CHECK(tab.undoProjectEdit(ctx, true)); CHECK(tab.watches_.size() == 2 && !tab.watchOk_[1]);
    const auto* expressions = tab.watches_.data(); const auto* programs = tab.watchProgs_.data();
    const auto watchedGeneration = ctx.staticWatchGeneration();
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), SetDocumentNotes{"unrelated typing",{}}, "notes").applied());
    CHECK(tab.syncWatchExpressions(ctx) && ctx.staticWatchGeneration() == watchedGeneration);
    CHECK(tab.watches_.data() == expressions && tab.watchProgs_.data() == programs);
    for (int frame = 0; frame < 20; ++frame) CHECK(tab.syncWatchExpressions(ctx));
    CHECK(tab.watches_.data() == expressions && tab.watchProgs_.data() == programs);
    const auto staleTicket = tab.watchEditTicket_;
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(), AppendDocumentWatch{"external"}, "external watch").applied());
    const auto externalRevision = ctx.staticDocumentEditTicket().revision;
    const auto externalWatches = ctx.staticProject().watches;
    CHECK(!tab.removeWatchExpression(ctx, 0));
    CHECK(ctx.staticDocumentEditTicket().revision == externalRevision && ctx.staticProject().watches == externalWatches);
    tab.watches_ = {"stale view must not be saved"};
    tab.saveProjectState(ctx);
    CHECK(ctx.staticProject().watches == externalWatches && ctx.staticDocumentEditTicket().revision == externalRevision);
    CHECK(tab.syncWatchExpressions(ctx) && tab.watches_ == externalWatches && tab.watchEditTicket_.revision != staleTicket.revision);
    const auto beforeFault = ctx.staticProject().watches;
    const auto beforeRevision = ctx.staticDocumentEditTicket().revision;
    bool published = false;
    for (int point = 0; point < 128 && !published; ++point) {
        metadataAllocationFailure = point;
        const bool accepted = tab.appendWatchExpression(ctx, "[rax+invalid postcommit mirror test]");
        const bool consumed = metadataAllocationFailure == -1; metadataAllocationFailure = -1;
        if (ctx.staticProject().watches.size() != beforeFault.size()) {
            CHECK(accepted && consumed && ctx.staticDocumentEditTicket().revision == beforeRevision + 1);
            CHECK(tab.watches_ == beforeFault && tab.watchGeneration_ != ctx.staticWatchGeneration());
            published = true;
        } else {
            CHECK(!accepted && consumed && ctx.staticProject().watches == beforeFault);
            CHECK(ctx.staticDocumentEditTicket().revision == beforeRevision && tab.watches_ == beforeFault);
        }
    }
    CHECK(published && tab.syncWatchExpressions(ctx));
    CHECK(tab.watches_ == ctx.staticProject().watches && tab.watchProgs_.size() == tab.watches_.size() && !tab.watchOk_.back());
    const auto acceptedRevision = ctx.staticDocumentEditTicket().revision;
    const auto* stored = ctx.staticProject().watches.data();
    tab.saveProjectState(ctx); tab.saveProjectState(ctx);
    CHECK(ctx.staticDocumentEditTicket().revision == acceptedRevision && ctx.staticProject().watches.data() == stored);
    CHECK(tab.undoProjectEdit(ctx, false) && tab.watches_ == beforeFault);
    const auto redo = document.projectRedoCount();
    CHECK(tab.appendWatchExpression(ctx, "") && document.projectRedoCount() == redo);
    CHECK(tab.undoProjectEdit(ctx, true) && tab.watches_.back() == "[rax+invalid postcommit mirror test]");
    ProjectState restored; CHECK(DeserializeProject(SerializeProject(ctx.staticProject()), restored));
    CHECK(restored.watches == tab.watches_);
    const auto previousTicket = tab.watchEditTicket_;
    const auto previousGeneration = ctx.staticWatchGeneration();
    const auto previousRows = tab.watches_;
    restored.watches = {"rbx", "[rbx+invalid replacement ???]", "rbx"};
    CHECK(installFixtureProject(ctx, &restored));
    CHECK(ctx.staticWatchGeneration() == previousGeneration);
    CHECK(ctx.staticDocumentEditTicket().document == previousTicket.document &&
        ctx.staticDocumentEditTicket().imageGeneration != previousTicket.imageGeneration);
    // Replacing an image in the same document may keep the domain generation.
    // Failed mirror preparation must retain both old rows and their old owner.
    metadataAllocationFailure = 0;
    CHECK(!tab.syncWatchExpressions(ctx)); metadataAllocationFailure = -1;
    CHECK(tab.watches_ == previousRows && tab.watchEditTicket_.imageGeneration == previousTicket.imageGeneration);
    CHECK(!tab.removeWatchExpression(ctx, 0) && ctx.staticProject().watches == restored.watches);
    CHECK(tab.syncWatchExpressions(ctx) && tab.watches_ == restored.watches &&
        tab.watchEditTicket_.imageGeneration == ctx.staticDocumentEditTicket().imageGeneration);
    CHECK(tab.watchProgs_.size() == 3 && tab.watchOk_[0] && !tab.watchOk_[1] && tab.watchOk_[2]);
    std::printf("Document Watch intent: passed (%d new failure(s))\n", failures - before);
}
