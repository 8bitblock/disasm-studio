// Selection NOPs prepare every row before committing one production FILE
// transition. A later rejected row must never publish an earlier prefix.
static void checkWorkflowPatchTransactions(const std::string& path) { return ds::PatchUiFixtureAccess::checkWorkflowPatchTransactions(path); }

void ds::PatchUiFixtureAccess::checkWorkflowPatchTransactions(const std::string& path) {
    const int failuresBefore = failures;
    {
        Fixture f(path);
        size_t available = 0;
        const auto* bytes = f.ctx.staticBinary().ptrFromVA(kTarget + 2, available);
        CHECK(bytes && available >= 4);
        if (!bytes || available < 4) return;
        CHECK(f.tab->applyPatchBytes(f.ctx, ImageVA{kTarget + 2},
            std::vector<uint8_t>(bytes, bytes + 4), 4, false));
        f.select({kTarget, kTarget + 2});
        const auto before = f.ctx.staticBinary().bytes();
        const auto revision = f.ctx.staticBinary().imageRevision();
        CHECK(!f.tab->applySelectionNops(f.ctx, f.detached, {kTarget, kTarget + 2}, false));
        CHECK(f.ctx.staticBinary().bytes() == before);
        CHECK(f.ctx.staticBinary().imageRevision() == revision);
        CHECK(f.ctx.staticProject().patches.size() == 1);
        CHECK(f.tab->patchStatus_.find("changing its length") != std::string::npos);
    }
    {
        Fixture f(path);
        // Build a complete second region before rebuilding the descriptor
        // index; changing one descriptor behind that index creates no valid
        // codePageRegionFirst_ entry and cannot be materialized.
        auto rows = f.tab->listingTopology_.rows();
        for (size_t i = 40; i < rows.size(); ++i) rows[i].codeRegion = 2;
        CHECK(f.tab->listingTopology_.publish(f.tab->listingSig(f.ctx), f.tab->listingSig(f.ctx),
            rows, f.tab->listingAuthoritativeRoots(f.ctx)));
        CHECK(f.tab->ensureListingCodePage(f.ctx, 20) != nullptr);
        f.select({kTarget, kTarget + 8}); // preserve the gap between selected rows
        CHECK(f.tab->ensureListingCodePage(f.ctx, 2) != nullptr);
        CHECK(f.tab->ensureListingCodePage(f.ctx, 21) != nullptr);
        CHECK(f.tab->ensureListingCodePage(f.ctx, 40) != nullptr);
        const auto revision = f.ctx.staticBinary().imageRevision();
        const auto before = f.ctx.staticBinary().bytes();
        CHECK(f.tab->applySelectionNops(f.ctx, f.detached, {kTarget, kTarget + 8}, false));
        CHECK(f.ctx.staticProject().patches.size() == 2);
        CHECK(f.ctx.staticBinary().imageRevision() == revision + 1);
        CHECK(f.ctx.staticBinary().bytes()[kTarget] == 0x90 &&
              f.ctx.staticBinary().bytes()[kTarget + 8] == 0x90);
        CHECK(std::equal(before.begin() + kTarget + 2, before.begin() + kTarget + 8,
                         f.ctx.staticBinary().bytes().begin() + kTarget + 2));
        CHECK(f.tab->listingTopology_.pages().count(2) == 1); // predecessor cannot depend on the edit
        CHECK(f.tab->listingTopology_.pages().count(21) == 0); // x86 boundary dependency must retire
        CHECK(f.tab->listingTopology_.pages().count(40) == 1); // unrelated region survives
        CHECK(f.tab->listingInstructions_.analystAccepted(ImageVA{kTarget}));
        CHECK(f.tab->listingInstructions_.analystAccepted(ImageVA{kTarget + 8}));
        CHECK(f.tab->patchStatus_.find("4 static byte(s) changed") != std::string::npos);
    }
    {
        Fixture f(path);
        CHECK(f.tab->ensureListingCodePage(f.ctx, 2) != nullptr);
        f.tab->hexCommitByte(f.ctx, kTarget, 0x90);
        CHECK(f.tab->listingTopology_.pages().count(2) == 1);
        CHECK(f.ctx.staticProject().patches.size() == 1);
        const auto revision = f.ctx.staticBinary().imageRevision();
        const auto cached = f.tab->listingTopology_.pages().size();
        f.tab->hexCommitByte(f.ctx, kTarget, 0x90);
        CHECK(f.ctx.staticBinary().imageRevision() == revision);
        CHECK(f.tab->listingTopology_.pages().size() == cached);
    }
    {
        Fixture f(path);
        const auto revision = f.ctx.staticBinary().imageRevision();
        CHECK(!f.tab->applySelectionNops(f.ctx, f.detached, {kTarget}, true));
        CHECK(f.ctx.staticProject().patches.empty());
        CHECK(f.ctx.staticBinary().imageRevision() == revision);
        CHECK(f.tab->patchStatus_.find("exact selected target") != std::string::npos);
    }
    {
        Fixture f(path);
        auto& document = AppContextFixtureAccess::active(f.ctx);
        {
            const auto before = f.ctx.staticBinary().bytes();
            const auto revision = document.revision();
            const auto history = document.projectUndoCount();
            f.tab->openHotPatch(f.ctx, kTarget, 2);
            f.tab->hotLang_ = 0;
            std::snprintf(f.tab->hotEditor_, sizeof(f.tab->hotEditor_), "%s", "nop");
            f.tab->applyHotPatch(f.ctx);
            CHECK(f.ctx.staticProject().patches.size() == 1);
            CHECK(f.ctx.staticProject().hotPatches.size() == 1);
            CHECK(document.revision() == revision + 1 && document.projectUndoCount() == history + 1);
            f.tab->saveProjectState(f.ctx);
            CHECK(document.revision() == revision + 1); // save mirroring cannot dirty the patch twice
            CHECK(f.tab->undoProjectEdit(f.ctx, false));
            CHECK(f.ctx.staticProject().patches.empty() && f.ctx.staticProject().hotPatches.empty());
            CHECK(f.ctx.staticBinary().bytes() == before);
        }
    }
    std::printf("Workflow patch transactions: %s (%d new failure(s))\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}

// Reuses the contained-child scratch module from patch_restoration_fixture.inc;
// this never writes an existing user process or executable child code.
static void checkLiveWorkflowSelectionNops(Fixture& f, uint64_t scratch) { return ds::PatchUiFixtureAccess::checkLiveWorkflowSelectionNops(f, scratch); }

void ds::PatchUiFixtureAccess::checkLiveWorkflowSelectionNops(Fixture& f, uint64_t scratch) {
    const int failuresBefore = failures;
    constexpr uint64_t fileVA = kTarget + 192;
    const uint64_t runtimeVA = scratch + fileVA;
    const DebugTargetIdentity owner{f.detached.pid, f.detached.sessionGeneration};
    const std::vector<uint8_t> original{0xFF,0xC0,0xFF,0xC0,0xFF,0xC0};
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{runtimeVA}, original.data(), original.size())));
    CHECK(LiveListingFixtureAccess::capture(*f.tab,f.ctx,f.detached,runtimeVA,original.size()));
    f.tab->liveSessionIdentityValid_ = true;
    f.tab->liveSessionPidSeen_ = owner.pid;
    f.tab->liveSessionGenerationSeen_ = owner.sessionGeneration;
    f.tab->mainView_ = 4;
    f.tab->selView_ = 4;
    f.tab->selVAs_ = {runtimeVA, runtimeVA + 4};
    const auto revision = f.ctx.staticBinary().imageRevision();
    // Refuse the complete batch when its final displayed row changed.
    const uint8_t changed = 0x90;
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{runtimeVA + 4}, &changed, 1)));
    CHECK(!f.tab->applySelectionNops(f.ctx, f.detached, {runtimeVA, runtimeVA + 4}, true));
    CHECK(f.ctx.staticProject().patches.empty());
    CHECK(f.tab->livePatchOriginals_.empty());
    CHECK(f.ctx.staticBinary().imageRevision() == revision);
    std::vector<uint8_t> observed(original.size());
    CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{runtimeVA}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observed.data()), observed.size()}) == observed.size());
    CHECK(observed[0] == original[0] && observed[1] == original[1]);
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{runtimeVA}, original.data(), original.size())));
    CHECK(LiveListingFixtureAccess::capture(*f.tab,f.ctx,f.detached,runtimeVA,original.size()));
    DbgSnapshot stale = f.detached;
    ++stale.sessionGeneration;
    CHECK(!f.tab->applySelectionNops(f.ctx, stale, {runtimeVA, runtimeVA + 4}, true));
    CHECK(f.ctx.staticProject().patches.empty());

    CHECK(f.tab->applySelectionNops(f.ctx, f.detached, {runtimeVA, runtimeVA + 4}, true));
    CHECK(waitLivePatch(f));
    CHECK(f.ctx.staticBinary().imageRevision() == revision + 1);
    CHECK(f.ctx.staticProject().patches.size() == 2 && f.tab->livePatchOriginals_.size() == 2);
    CHECK(f.tab->patchStatus_.find("LIVE bytes verified") != std::string::npos);
    CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{runtimeVA}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observed.data()), observed.size()}) == observed.size());
    CHECK(observed == std::vector<uint8_t>({0x90,0x90,0xFF,0xC0,0x90,0x90}));
    f.tab->revertPatchAt(f.ctx, fileVA + 4);
    CHECK(waitLivePatch(f));
    f.tab->revertPatchAt(f.ctx, fileVA);
    CHECK(waitLivePatch(f));
    CHECK(f.ctx.staticProject().patches.empty() && f.tab->livePatchOriginals_.empty());
    CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{runtimeVA}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(observed.data()), observed.size()}) == observed.size());
    CHECK(observed == original);
    f.tab->mainView_ = 0; f.tab->selView_ = 0; f.tab->selVAs_.clear();
    f.tab->liveListing_.retire();
    f.tab->liveSessionIdentityValid_ = false;
    f.tab->liveSessionPidSeen_ = 0; f.tab->liveSessionGenerationSeen_ = 0;
    f.tab->setStaticCursor(ds::ImageVA{kTarget});
    std::printf("Live workflow selection NOPs: %s (%d new failure(s))\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}
