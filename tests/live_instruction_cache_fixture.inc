// Authored heap bytes read by the production owned worker. No process is
// launched or attached and no executable memory is changed by this fixture.
void ds::LiveModuleLoadTestAccess::instructionCache(const std::string& path) {
    Fixture f(path);
    using Session = debugger_detail::LifecycleTestAccess;
    std::vector<uint8_t> memory(8192, 0x90);
    DbgModule module{};
    module.base = reinterpret_cast<uint64_t>(memory.data());
    module.size = static_cast<uint32_t>(memory.size());
    module.loadGeneration = 1;
    Session::publishMemoryFixture(f.ctx.debug, &module);
    struct Reset {
        Debugger& debug;
        ~Reset() { Session::publishMemoryFixture(debug, nullptr); }
    } reset{f.ctx.debug};
    auto snapshot = f.ctx.debug.snapshot();
    const uint64_t focus = module.base + 2048;
    f.tab->followLiveRip_ = false;
    f.tab->liveBrowseValid_ = true;
    f.tab->liveBrowseVA_ = focus;
    f.tab->showRegHints_ = false;
    f.tab->setLiveCursor(RuntimeVA{focus}, {snapshot.pid,snapshot.sessionGeneration});
    auto render = [&] {
        frame([&] {
            f.tab->frameSnap_ = &snapshot;
            f.tab->renderLiveListing(f.ctx, snapshot, focus);
        }, "Live instruction freshness");
    };
    auto mnemonic = [&]() -> std::string {
        for (const auto& instruction : f.tab->liveListing_.rows())
            if (instruction.address == focus) return instruction.mnemonic;
        return {};
    };
    auto settle = [&](const char* expected) {
        const auto deadline = GetTickCount64() + 5000;
        do { render(); Sleep(1); }
        while ((mnemonic() != expected || f.tab->liveListing_.busy()) &&
               GetTickCount64() < deadline);
        CHECK(mnemonic() == expected);
        CHECK(f.tab->liveListing_.current() &&
              f.tab->liveListing_.current()->scope.read.memoryRevision ==
                  snapshot.memoryObservationRevision);
        if (!f.tab->liveListing_.current()) {
            const auto scope=f.tab->liveListingScope(f.ctx,snapshot,RuntimeVA{focus},1);
            std::printf("LIVE cache settle: state=%u epoch=%llu token=%llu scope=%d probe=%u\n",
                static_cast<unsigned>(f.tab->liveListing_.state()),
                static_cast<unsigned long long>(f.ctx.livescan.epoch()),
                static_cast<unsigned long long>(f.tab->liveListing_.token()),scope.valid(),
                static_cast<unsigned>(f.ctx.debug.inspectLiveListingObservation(scope.read)));
            throw std::runtime_error("LIVE instruction cache did not publish");
        }
    };
    settle("nop");
    const uint64_t windowStart = f.tab->liveListing_.start();
    const auto boundaries = f.tab->liveListing_.boundaries();
    // A new real observation refreshes same-RIP bytes without moving the view.
    memory[2048] = 0xC3;
    Session::publishMemoryFixture(f.ctx.debug, &module);
    snapshot = f.ctx.debug.snapshot();
    settle("ret");
    CHECK(f.tab->liveListing_.start() == windowStart);
    CHECK(f.tab->liveListing_.boundaries() == boundaries);
    CHECK(f.tab->liveBrowseVA_ == focus && f.tab->liveBrowseValid_);
    const auto committed = f.tab->liveListing_.current();
    memory[2048] = 0xF4;
    ++snapshot.activeTid;
    render();
    CHECK(f.tab->liveListing_.current() == committed);
    CHECK(mnemonic() == "ret");
    Session::publishMemoryFixture(f.ctx.debug, &module);
    snapshot = f.ctx.debug.snapshot();
    settle("hlt");
    // A new session at the same address never inherits byte authority.
    memory[2048] = 0xCC;
    Session::publishMemoryFixture(f.ctx.debug, &module, 72);
    snapshot = f.ctx.debug.snapshot();
    settle("int3");
    const auto current = f.tab->liveListing_.current();
    ++snapshot.sessionGeneration;
    render();
    CHECK(f.tab->liveListing_.current() == current);
    CHECK(mnemonic() == "int3");
    memory[2048] = 0x90;
    Session::publishMemoryFixture(f.ctx.debug, &module, 72);
    snapshot = f.ctx.debug.snapshot();
    settle("nop");
}
static void checkLiveInstructionCacheFreshness(const std::string& path) {
    ds::LiveModuleLoadTestAccess::instructionCache(path);
}
