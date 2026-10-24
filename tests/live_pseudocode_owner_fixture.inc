// Actual BinaryView request/adoption/rendering and existing LiveScanService
// workers, using only the contained child already owned by live_scroll.
// Native witness perturbations are temporary test metadata, never commands.
// Hold the actual debugger state mutex on another thread so try_lock on the
// UI thread deterministically reports Busy. Every path releases and joins the
// holder; the action must use the already captured frame instead of snapshot().
void ds::debugger_detail::LifecycleTestAccess::withLiveCodeOwnershipBusy(
    Debugger& debugger, const std::function<void()>& action) {
    std::promise<void> locked, release;
    auto held = locked.get_future();
    auto released = release.get_future();
    bool timedOut = false;
    std::thread holder([&] {
        std::lock_guard lock(debugger.mtx_);
        locked.set_value();
        timedOut = released.wait_for(std::chrono::seconds(5)) != std::future_status::ready;
    });
    const bool ready = held.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
    CHECK(ready);
    try { if (ready) action(); }
    catch (...) { release.set_value(); holder.join(); throw; }
    release.set_value();
    holder.join();
    CHECK(!timedOut); // A blocking UI path must fail without hanging this suite.
}

static void withLiveFixtureOwnershipBusy(ds::Debugger& debugger, const std::function<void()>& action) {
    ds::debugger_detail::LifecycleTestAccess::withLiveCodeOwnershipBusy(debugger, action);
}

void ds::debugger_detail::LifecycleTestAccess::withLiveCodeWitnessChanged(
    Debugger& debugger, unsigned field, uint64_t moduleBase,
    const std::function<void()>& action) {
    uint64_t* witness = nullptr;
    uint64_t original = 0;
    DebugPauseIdentity registers;
    {
        std::lock_guard lock(debugger.mtx_);
        switch (field) {
        case 0: witness = &debugger.sessionGeneration_; break;
        case 1: witness = &debugger.stopGeneration_; break;
        case 2:
            for (auto& thread : debugger.threadHandles_)
                if (thread.first == (debugger.activeTid_ ? debugger.activeTid_ : debugger.tid_))
                    witness = &thread.incarnation;
            break;
        case 3:
            for (auto& module : debugger.dbgModules_)
                if (module.base == moduleBase) witness = &module.loadGeneration;
            break;
        case 4: witness = &debugger.memoryObservationRevision_; break;
        case 5: witness = &debugger.controlEpoch_; break;
        case 6: registers = debugger.registersOwner_; debugger.registersOwner_ = {}; break;
        default: CHECK(false); return;
        }
        if (field != 6) {
            CHECK(witness != nullptr);
            if (!witness) return;
            original = *witness;
            ++*witness;
        }
    }
    const auto restore = [&] {
        std::lock_guard lock(debugger.mtx_);
        if (field == 6) debugger.registersOwner_ = registers;
        else *witness = original;
    };
    try { action(); } catch (...) { restore(); throw; }
    restore();
}

void ds::DebuggerViewUiFixtureAccess::checkLivePseudocodeOwner(Fixture& f) {
    const int before = failures;
    auto& debugger = f.ctx.debug;
    const auto initial = debugger.snapshot();
    const DebugTargetIdentity owner{initial.pid, initial.sessionGeneration};
    CHECK(initial.state == DbgState::Paused && initial.containedJob && initial.heldStopIdentity().valid());
    CHECK(initial.registersValid && initial.pauseIdentity().valid());
    if (initial.state != DbgState::Paused || !owner.valid()) return;

    // Keep this fixture's bytes separate from the scrolling allocation, whose
    // exact contents were asserted immediately before this call.
    const uint64_t allocation = ds::test::AllocateFixtureMemory(debugger, 8192);
    CHECK(allocation != 0);
    if (!allocation) return;
    struct Cleanup {
        Fixture& fixture;
        uint64_t allocation;
        HANDLE process = nullptr;
        DWORD protection = 0;
        bool protectedPage = false;
        ~Cleanup() {
            fixture.ctx.livescan.cancelAndWaitIdle();
            if (protectedPage) {
                DWORD ignored = 0;
                CHECK(VirtualProtectEx(process, reinterpret_cast<void*>(allocation + 4096),
                    4096, protection, &ignored) != FALSE);
            }
            if (process) CloseHandle(process);
            ds::test::FreeFixtureMemory(fixture.ctx.debug, allocation);
        }
    } cleanup{f, allocation};
    std::vector<uint8_t> bytes(8192, 0x90);
    bytes[0] = 0xB8; bytes[1] = 7; bytes[2] = bytes[3] = bytes[4] = 0;
    // Keep the unknown-extent capture at a full page without using thousands
    // of one-byte statements that intentionally exceed the output-model cap.
    constexpr uint8_t padding[] = {0x66, 0x0F, 0x1F, 0x84, 0x00, 0, 0, 0, 0};
    for (size_t offset = 6; offset + sizeof(padding) <= 4095; offset += sizeof(padding))
        std::copy(std::begin(padding), std::end(padding), bytes.begin() + offset);
    bytes[5] = 0xC3; bytes[4095] = 0xC3;
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(debugger,
        ds::test::MemoryAuthority(debugger.snapshot(), owner), RuntimeVA{allocation}, bytes.data(), bytes.size())));
    f.ctx.livescan.cancelAndWaitIdle();
    f.tab->livePseudocode_.retire();
    f.tab->mainView_ = 4; f.tab->liveMode_ = 1;
    f.tab->functions_.clear(); f.tab->funcIndex_.clear();
    f.tab->funcIndexDirty_ = true; ++f.tab->functionsGen_;
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
    constexpr const char* title = "LIVE pseudocode owner QA";
    uint64_t address = allocation;
    bool staleFrame = false;
    auto render = [&](bool pump = true) {
        if (!staleFrame) f.detached = debugger.snapshot();
        frame([&] {
            f.tab->frameSnap_ = &f.detached;
            if (pump) f.tab->pumpLivePseudocode(f.ctx, f.detached);
            f.tab->renderLivePseudocode(f.ctx, f.detached, address);
        }, title, ImVec2(720, 360));
    };
    auto settle = [&] {
        const auto deadline = GetTickCount64() + 10000;
        do {
            render();
            const auto state = f.tab->livePseudocode_.state();
            if (state == LivePseudocodeState::Ready || state == LivePseudocodeState::Failed ||
                state == LivePseudocodeState::Overloaded) break;
            Sleep(1);
        } while (GetTickCount64() < deadline);
        return f.tab->livePseudocode_.current();
    };
    auto activate = [&](const char* label) {
        WorkbenchUiFixtureAccess::releaseActivate(ImGui::FindWindowByName(title), label);
        render(false);
    };
    auto requireReady = [&] {
        auto result = settle();
        if (!result) std::printf("[pseudocode diagnostic] state=%u diagnostic=%s token=%llu epoch=%llu scopeValid=%d\n",
            unsigned(f.tab->livePseudocode_.state()), f.tab->livePseudocode_.diagnostic(),
            (unsigned long long)f.tab->livePseudocode_.token(), (unsigned long long)f.ctx.livescan.epoch(),
            f.tab->livePseudocode_.scope().valid());
        CHECK(result != nullptr);
        CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Ready);
        CHECK(result && result->scope.read.stop == debugger.snapshot().heldStopIdentity());
        return result;
    };
    auto child = [&]() -> ImGuiWindow* {
        for (auto* window : GImGui->Windows)
            if (window->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(window->Name, "LIVE pseudocode owner QA/pseudo")) return window;
        return nullptr;
    };

    auto accepted = requireReady();
    if (!accepted) return;
    CHECK(accepted->scope.read.address == RuntimeVA{allocation});
    CHECK(accepted->capture->status == LiveCodeReadStatus::Complete);
    CHECK(accepted->capture->bytes.size() == 4096);
    CHECK(!accepted->scope.extentKnown && !accepted->result.complete);
    CHECK(!accepted->lines.empty() && !accepted->result.lineOrigins.empty());
    CHECK(std::none_of(accepted->scope.read.modules.begin(),
        accepted->scope.read.modules.begin() + accepted->scope.read.moduleCount,
        [&](const auto& module) { return module.base == RuntimeVA{allocation}; }));
    CHECK(child() != nullptr);
    ImGuiWindow* display = child();
    const ImVec2 displaySize = display ? display->Size : ImVec2{};
    const ImVec2 displayScroll = display ? display->Scroll : ImVec2{};

    // Busy is temporary uncertainty: actions are suppressed while the exact
    // accepted owner remains available for the next frame's authority retry.
    const auto readyScope = f.tab->livePseudocode_.scope();
    ImGui::SetClipboardText("busy copy sentinel");
    WorkbenchUiFixtureAccess::releaseActivate(ImGui::FindWindowByName(title), "Copy");
    staleFrame = true;
    debugger_detail::LifecycleTestAccess::withLiveCodeOwnershipBusy(debugger, [&] {
        CHECK(debugger.inspectLiveCodeObservation(readyScope.read) == LiveCodeObservationState::Busy);
        render(); // exercises both the real pump and the real view
        CHECK(std::string(ImGui::GetClipboardText()) == "busy copy sentinel");
        CHECK(f.tab->livePseudocode_.current() == accepted);
        CHECK(f.tab->livePseudocode_.scope() == readyScope);
        CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Ready);
        CHECK(f.tab->livePseudocode_.token() == 0);
        CHECK(child() == nullptr); // no source rows retain action authority
    });
    staleFrame = false;
    CHECK(requireReady() == accepted);

    ImGui::SetClipboardText("fixture copy sentinel");
    activate("Copy");
    CHECK(!f.tab->pseudoText_.empty());
    CHECK(std::string(ImGui::GetClipboardText()) == f.tab->pseudoText_);
    const float delta = ImGui::GetIO().DeltaTime;
    ImGui::GetIO().DeltaTime = 0.6f;
    render(false); // actual view submits; the adoption pump is deliberately later
    ImGui::GetIO().DeltaTime = delta;
    CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Revalidating);
    CHECK(f.tab->livePseudocode_.current() == accepted);
    CHECK(f.tab->livePseudocode_.token() != 0);
    CHECK(child() && child()->Size.x == displaySize.x && child()->Size.y == displaySize.y);
    CHECK(child() && child()->Scroll.x == displayScroll.x && child()->Scroll.y == displayScroll.y);
    CHECK(requireReady() == accepted); // exact unchanged bytes retain the display
    activate("Refresh");
    CHECK(!f.tab->livePseudocode_.current());
    CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Pending);
    const auto pendingScope = f.tab->livePseudocode_.scope();
    const auto pendingToken = f.tab->livePseudocode_.token();
    CHECK(pendingToken != 0);
    staleFrame = true;
    debugger_detail::LifecycleTestAccess::withLiveCodeOwnershipBusy(debugger, [&] {
        CHECK(debugger.inspectLiveCodeObservation(pendingScope.read) == LiveCodeObservationState::Busy);
        render();
        CHECK(f.tab->livePseudocode_.scope() == pendingScope);
        CHECK(f.tab->livePseudocode_.token() == pendingToken);
        CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Pending);
        CHECK(!f.tab->livePseudocode_.current());
    });
    staleFrame = false;
    auto refreshed = requireReady();
    CHECK(refreshed && refreshed != accepted && refreshed->requestId > accepted->requestId);
    if (!refreshed) return;
    CHECK(refreshed->capture->bytes == accepted->capture->bytes);
    CHECK(refreshed->result.text == accepted->result.text);
    accepted.reset(); accepted = refreshed; refreshed.reset();

    // Open the real per-line menu using the same ID path as the rendered row.
    size_t sourceLine = 0;
    while (sourceLine < accepted->result.lineOrigins.size() && !accepted->result.lineOrigins[sourceLine].valid) ++sourceLine;
    CHECK(sourceLine < accepted->lines.size() && sourceLine < accepted->result.lineOrigins.size());
    const auto openLineMenu = [&]() -> ImGuiWindow* {
        render(false);
        auto* window = child(); CHECK(window != nullptr);
        if (!window || sourceLine >= accepted->lines.size()) return nullptr;
        ImGui::SetScrollY(window, static_cast<float>(sourceLine) * ImGui::GetTextLineHeightWithSpacing());
        render(false);
        frame([&] {
            f.tab->frameSnap_ = &f.detached;
            const int row = static_cast<int>(sourceLine);
            const ImGuiID rowSeed = ImHashData(&row, sizeof(row), window->IDStack.back());
            ImGui::OpenPopupEx(ImHashStr("live_pseudo_actions", 0, rowSeed), ImGuiPopupFlags_None);
            f.tab->renderLivePseudocode(f.ctx, f.detached, address);
        }, title, ImVec2(720, 360));
        return GImGui->OpenPopupStack.empty() ? nullptr : GImGui->OpenPopupStack.back().Window;
    };
    if (sourceLine < accepted->result.lineOrigins.size()) {
        auto* menu = openLineMenu(); CHECK(menu != nullptr);
        if (menu) {
            WorkbenchUiFixtureAccess::releaseActivate(menu, "Show in Live Assembly");
            render(false);
            CHECK(f.tab->liveMode_ == 0);
            CHECK(f.tab->cursorLive_ && f.tab->cursorVA_ == accepted->result.lineOrigins[sourceLine].va);
        }
        ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
        f.tab->liveMode_ = 1;
        for (const char* action : {"Copy line", "Show in Live Assembly"}) {
            menu = openLineMenu(); CHECK(menu != nullptr);
            const auto retained = f.tab->livePseudocode_.current();
            const auto retainedScope = f.tab->livePseudocode_.scope();
            const auto retainedState = f.tab->livePseudocode_.state();
            const auto retainedToken = f.tab->livePseudocode_.token();
            const uint64_t unchangedCursor = f.tab->cursorVA_;
            const bool unchangedCursorLive = f.tab->cursorLive_;
            ImGui::SetClipboardText("busy line sentinel");
            if (menu) WorkbenchUiFixtureAccess::releaseActivate(menu, action);
            staleFrame = true;
            debugger_detail::LifecycleTestAccess::withLiveCodeOwnershipBusy(debugger, [&] {
                CHECK(debugger.inspectLiveCodeObservation(retainedScope.read) == LiveCodeObservationState::Busy);
                render();
                CHECK(std::string(ImGui::GetClipboardText()) == "busy line sentinel");
                CHECK(f.tab->liveMode_ == 1 && f.tab->cursorVA_ == unchangedCursor);
                CHECK(f.tab->cursorLive_ == unchangedCursorLive);
                CHECK(f.tab->livePseudocode_.current() == retained);
                CHECK(f.tab->livePseudocode_.scope() == retainedScope);
                CHECK(f.tab->livePseudocode_.state() == retainedState);
                CHECK(f.tab->livePseudocode_.token() == retainedToken);
                CHECK(child() == nullptr);
            });
            staleFrame = false;
            ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
            CHECK(requireReady() == retained);
        }
        menu = openLineMenu(); CHECK(menu != nullptr);
        const uint64_t cursor = f.tab->cursorVA_;
        if (menu) WorkbenchUiFixtureAccess::releaseActivate(menu, "Show in Live Assembly");
        staleFrame = true;
        debugger_detail::LifecycleTestAccess::withLiveCodeWitnessChanged(debugger, 0, 0, [&] { render(false); });
        staleFrame = false;
        CHECK(!f.tab->livePseudocode_.current());
        CHECK(f.tab->liveMode_ == 1 && f.tab->cursorVA_ == cursor);
        ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
        accepted = requireReady();
    }

    // A stale cached frame cannot copy an earlier stop's accepted output.
    ImGui::SetClipboardText("retired copy sentinel");
    WorkbenchUiFixtureAccess::releaseActivate(ImGui::FindWindowByName(title), "Copy");
    staleFrame = true;
    debugger_detail::LifecycleTestAccess::withLiveCodeWitnessChanged(debugger, 1, 0, [&] { render(false); });
    staleFrame = false;
    CHECK(std::string(ImGui::GetClipboardText()) == "retired copy sentinel");
    CHECK(!f.tab->livePseudocode_.current());
    accepted = requireReady();

    // Install an explicit test module witness over this allocation, allowing a
    // same-base reload test without claiming that private/JIT code had one.
    DbgModule module; module.base = allocation; module.size = 8192;
    module.name = "live-pseudocode-owner-fixture"; module.loadGeneration = 901;
    debugger_detail::LifecycleTestAccess::installModule(debugger, module);
    accepted = requireReady();
    CHECK(accepted && std::any_of(accepted->scope.read.modules.begin(),
        accepted->scope.read.modules.begin() + accepted->scope.read.moduleCount,
        [&](const auto& value) { return value.base == RuntimeVA{allocation} && value.incarnation == 901; }));
    for (unsigned field = 0; field < 6; ++field) {
        f.ctx.livescan.cancelAndWaitIdle(); // no worker sees temporary test metadata
        f.tab->livePseudocode_.retire(); accepted = requireReady();
        if (!accepted) break;
        const auto witness = accepted->scope.read;
        staleFrame = true;
        debugger_detail::LifecycleTestAccess::withLiveCodeWitnessChanged(debugger, field, allocation, [&] {
            CHECK(!debugger.liveCodeObservationCurrent(witness));
            frame([&] { f.tab->pumpLivePseudocode(f.ctx, f.detached); }, title);
            CHECK(!f.tab->livePseudocode_.current());
            CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Unavailable);
        });
        staleFrame = false;
        CHECK(accepted->scope.read == witness && !accepted->result.text.empty());
    }
    accepted = requireReady();

    // Failed register capture keeps exact held-stop byte observation eligible,
    // while the ordinary pause/write authority remains invalid.
    f.ctx.livescan.cancelAndWaitIdle(); f.tab->livePseudocode_.retire();
    debugger_detail::LifecycleTestAccess::withLiveCodeWitnessChanged(debugger, 6, allocation, [&] {
        const auto noRegisters = debugger.snapshot();
        CHECK(!noRegisters.registersValid && !noRegisters.pauseIdentity().valid());
        CHECK(noRegisters.heldStopIdentity().valid());
        accepted = requireReady();
        CHECK(accepted && accepted->scope.read.stop == noRegisters.heldStopIdentity());
        f.ctx.livescan.cancelAndWaitIdle(); f.tab->livePseudocode_.retire();
    });
    accepted = requireReady();
    const DecoderConfig originalDecoder = f.ctx.staticDecoderConfig();
    auto changedDecoder = originalDecoder;
    changedDecoder.features.riscvCompressed = !changedDecoder.features.riscvCompressed;
    auto& document = AppContextFixtureAccess::active(f.ctx);
    CHECK(document.setDecoderConfiguration(changedDecoder));
    frame([&] { f.tab->pumpLivePseudocode(f.ctx, f.detached); }, title);
    CHECK(!f.tab->livePseudocode_.current());
    CHECK(document.setDecoderConfiguration(originalDecoder));
    accepted = requireReady();

    cleanup.process = static_cast<HANDLE>(debugger.duplicateProcessHandleForSession(owner));
    CHECK(cleanup.process != nullptr);
    if (cleanup.process) {
        cleanup.protectedPage = VirtualProtectEx(cleanup.process,
            reinterpret_cast<void*>(allocation + 4096), 4096, PAGE_NOACCESS, &cleanup.protection) != FALSE;
        CHECK(cleanup.protectedPage);
        if (cleanup.protectedPage) {
            uint8_t prefix = 0;
            CHECK(debugger.readMemoryMasked(owner, RuntimeVA{allocation + 4095}, std::span<uint8_t>{&prefix, 1}) == 1);
            CHECK(prefix == 0xC3);
            uint8_t unread = 0xAA;
            CHECK(debugger.readMemoryMasked(owner, RuntimeVA{allocation + 4096}, std::span<uint8_t>{&unread, 1}) == 0);
            // The worker reads the confirmed one-byte page prefix separately
            // from the inaccessible page. A platform-zero cross-page RPM is
            // never counted as positive partial-read coverage.
            address = allocation + 4095; f.tab->livePseudocode_.retire();
            auto partial = requireReady();
            CHECK(partial && partial->capture->status == LiveCodeReadStatus::Partial);
            CHECK(partial && partial->capture->bytes == std::vector<uint8_t>{0xC3});
            CHECK(partial && !partial->result.complete && !partial->result.diagnostics.empty());
            address = allocation + 4096; f.tab->livePseudocode_.retire();
            CHECK(!settle());
            CHECK(f.tab->livePseudocode_.state() == LivePseudocodeState::Failed);
            CHECK(*f.tab->livePseudocode_.diagnostic());
            CHECK(!f.tab->livePseudocode_.current());
        }
    }
    f.tab->livePseudocode_.retire(); f.ctx.livescan.cancelAndWaitIdle();
    const auto after = debugger.snapshot();
    CHECK(after.heldStopIdentity() == initial.heldStopIdentity());
    CHECK(after.regs.rip == initial.regs.rip && after.activeTid == initial.activeTid);
    CHECK(after.breakpoints.empty() && after.hwBreakpoints.empty());
    CHECK(f.ctx.staticProject().patches.empty());
    std::printf("LIVE pseudocode owner UI: %s (%d new failure(s))\n",
        failures == before ? "passed" : "FAILED", failures - before);
}
