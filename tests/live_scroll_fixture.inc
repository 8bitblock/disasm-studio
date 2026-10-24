// Exercise a real observation retirement between decoding and publication,
// without introducing a production test hook or a timing-dependent race.
class LiveObservationRaceDecoder final : public IDisassembler {
public:
    std::unique_ptr<IDisassembler> decoder;
    std::function<void()> afterDecode;
    Engine engine() const override { return decoder->engine(); }
    const char* engineName() const override { return decoder->engineName(); }
    uint32_t invalidDecodeWidth() const override { return decoder->invalidDecodeWidth(); }
    uint32_t instructionAlignment() const override { return decoder->instructionAlignment(); }
    bool decodeOne(const uint8_t* data, size_t size, uint64_t va, Instruction& out) override {
        const bool result=decoder->decodeOne(data,size,va,out);
        if(afterDecode) {auto callback=std::move(afterDecode);callback();}
        return result;
    }
    std::vector<Instruction> disassemble(const uint8_t* data, size_t size, uint64_t va,
                                         size_t limit = 0) override {
        auto result = decoder->disassemble(data, size, va, limit);
        if (afterDecode) { auto callback = std::move(afterDecode); callback(); }
        return result;
    }
};

#include "fixtures/native_allocation_fixture.h"
#include "fixtures/register_command_fixture.h"
// Production LIVE listing and xref navigation against memory allocated only in
// a contained copy of this harness. The child never executes the scratch bytes.
#include "Core/XrefIndex.h"

static void withLiveFixtureOwnershipBusy(ds::Debugger& debugger, const std::function<void()>& action);
static ImGuiTable* liveScrollTable() { return ds::ListingUiFixtureAccess::liveScrollTable(); }

ImGuiTable* ds::ListingUiFixtureAccess::liveScrollTable() {
    for (int index = 0; index < GImGui->Tables.GetMapSize(); ++index) {
        ImGuiTable* table = GImGui->Tables.TryGetMapData(index);
        if (table && table->LastFrameActive == ImGui::GetFrameCount() &&
            table->InnerWindow && std::strstr(table->InnerWindow->Name, "/live_asm_"))
            return table;
    }
    return nullptr;
}

static void checkLiveAssemblyScrolling(const std::string& path) { return ds::ListingUiFixtureAccess::checkLiveAssemblyScrolling(path); }

void ds::ListingUiFixtureAccess::checkLiveAssemblyScrolling(const std::string& path) {
    char enabled[8]{};
    char focused[8]{};
    char diagnostics[8]{};
    const bool explicitlyEnabled =
        GetEnvironmentVariableA("DS_LIVE_SCROLL_TEST", enabled, sizeof(enabled)) && enabled[0] == '1';
    const bool focusedRun =
        GetEnvironmentVariableA("DS_LIVE_SCROLL_ONLY", focused, sizeof(focused)) && focused[0] == '1';
    const bool diagnosticOutput = GetEnvironmentVariableA(
        "DS_LIVE_SCROLL_DIAGNOSTICS", diagnostics, sizeof(diagnostics)) && diagnostics[0] == '1';
    if (!explicitlyEnabled && !focusedRun) {
        std::printf("SKIP live assembly scrolling (set DS_LIVE_SCROLL_TEST=1)\n");
        return;
    }
    const int failuresBefore = failures;
    Fixture f(path);
    char executable[MAX_PATH]{};
    const DWORD executableLength = GetModuleFileNameA(nullptr, executable, MAX_PATH);
    CHECK(executableLength && executableLength < MAX_PATH);
    if (!executableLength || executableLength >= MAX_PATH) return;

    // Reuse the bounded child branch, restoring the parent's environment before
    // doing any UI work. The debugger's kill-on-close job owns only this child.
    const DWORD oldLength = GetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD", nullptr, 0);
    std::vector<char> oldMarker(oldLength ? oldLength : 1, '\0');
    if (oldLength)
        GetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD", oldMarker.data(),
                                static_cast<DWORD>(oldMarker.size()));
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD", "1") != FALSE);
    std::string error;
    const bool launched = f.ctx.debug.launchAndAttach(executable, error, true, true);
    CHECK(SetEnvironmentVariableA("DS_PATCH_RESTORATION_CHILD",
                                 oldLength ? oldMarker.data() : nullptr) != FALSE);
    CHECK(launched);
    if (!launched) {
        std::printf("Live scroll child launch failed: %s\n", error.c_str());
        return;
    }
    CHECK(waitPatchRestorationPause(f.ctx.debug));
    f.detached = f.ctx.debug.snapshot();
    if (f.detached.state != DbgState::Paused) return;
    const DebugTargetIdentity owner{f.detached.pid, f.detached.sessionGeneration};
    CHECK(owner.valid() && f.detached.containedJob && !f.detached.is32);
    const uint64_t originalRip = f.detached.regs.rip;
    const uint32_t originalTid = f.detached.activeTid;
    constexpr size_t imageSize = 128 * 4096;
    const uint64_t scratch = ds::test::AllocateFixtureMemory(f.ctx.debug, imageSize);
    CHECK(scratch != 0);
    if (!scratch) return;
    const uint64_t source = scratch + kTarget + 16;
    const uint64_t stringAddress = scratch + 0x70000;
    std::vector<uint8_t> image(imageSize);
    for (size_t offset = 0; offset < image.size(); offset += 2) {
        image[offset] = 0xFF; image[offset + 1] = 0xC0; // inc eax
    }
    const size_t sourceOffset = static_cast<size_t>(source - scratch);
    image[sourceOffset] = 0x48; image[sourceOffset + 1] = 0x8D;
    image[sourceOffset + 2] = 0x0D; // lea rcx, [rip + string]
    const int32_t displacement = static_cast<int32_t>(stringAddress - (source + 7));
    std::memcpy(image.data() + sourceOffset + 3, &displacement, sizeof(displacement));
    image[sourceOffset + 7] = 0x90;
    const char text[] = "Live scrolling string reference";
    std::memcpy(image.data() + (stringAddress - scratch), text, sizeof(text));
    const uint64_t prefixBoundary = scratch + 0x30000;
    std::fill(image.begin() + 0x2FE00, image.begin() + 0x30000, 0x66);
    std::fill(image.begin() + 0x30000, image.begin() + 0x30200, 0x90);
    CHECK(ds::test::MemoryCommitted(ds::test::CompleteMemoryWrite(f.ctx.debug, ds::test::MemoryAuthority(f.ctx.debug.snapshot(), {owner.pid, owner.sessionGeneration}), RuntimeVA{scratch}, image.data(), image.size())));
    f.detached = f.ctx.debug.snapshot(); // write retires the initial stop observation

    DbgModule module;
    module.base = scratch; module.size = imageSize;
    module.name = "live-scroll-scratch"; module.path = path; module.loadGeneration = 1;
    installFixtureDebugModule(f.ctx.debug,module);
    f.detached=f.ctx.debug.snapshot();
    DocumentRuntimeMetadata::LiveImageIdentity identity;
    identity.valid = true; identity.pid = owner.pid;
    identity.sessionGeneration = owner.sessionGeneration;
    identity.moduleBase = scratch; identity.moduleSize = imageSize;
    identity.moduleName = module.name; identity.modulePath = path;
    identity.moduleLoadGeneration = module.loadGeneration;
    f.ctx.setStaticDebugImageIdentity(identity);
    f.tab->frameSnap_ = &f.detached;
    f.tab->showRegBox_ = false;
    f.tab->showMemoryValues_ = false;
    f.tab->showStringComments_ = false;
    f.tab->showHints_ = false;

    // Run the actual targeted-xref decoder over checked child memory, then use
    // the production retained-result handoff that the Strings panel invokes.
    std::vector<uint8_t> referenceBytes(96);
    CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{source - 32}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(referenceBytes.data()), referenceBytes.size()}) == referenceBytes.size());
    f.tab->xrefHits_.clear();
    CHECK(FindRefsInBuffer(referenceBytes.data(), referenceBytes.size(), source - 32,
        stringAddress, *f.tab->liveDecoder(f.ctx, false), f.tab->xrefHits_));
    CHECK(f.tab->xrefHits_ == std::vector<uint64_t>{source});
    f.tab->xrefTarget_ = stringAddress;
    f.tab->xrefTargetValid_ = f.tab->xrefPinned_ = f.tab->xrefHitsLive_ = true;
    f.tab->xrefLiveOwner_ = owner;
    f.tab->xrefLiveModules_ = f.tab->contextActionTarget(f.ctx, source, true).liveModules;
    frame([&] { CHECK(f.tab->followXrefSource(f.ctx, 0)); });
    CHECK(f.tab->mainView_ == 4 && f.tab->cursorLive_ && f.tab->cursorVA_ == source);
    CHECK(!f.tab->followLiveRip_);
    f.tab->selView_ = 4;
    f.tab->selVAs_ = {source, source + 7};
    f.tab->selAnchorVA_ = source;
    f.tab->selAnchorValid_ = true;
    const auto selection = f.tab->selVAs_;
    const auto location = f.tab->navigation_->current();
    const auto back = f.tab->navigation_->backStack();
    const auto forward = f.tab->navigation_->forwardStack();
    auto render = [&] {
        frame([&] { f.tab->renderLiveAssembly(f.ctx); }, "Live scrolling integration",
              ImVec2(1180, 720));
        // Wait only for this frame's actual owned job. Input remains one event
        // per rendered frame; a worker's wall-clock scheduling is not geometry.
        const auto token=f.tab->liveListing_.token();
        const auto deadline=GetTickCount64()+5000;
        while(token && f.tab->liveListing_.token()==token &&
              f.tab->liveListing_.state()!=LiveListingState::Preparing &&
              f.ctx.livescan.busy() && GetTickCount64()<deadline)Sleep(1);
        CHECK(!token || GetTickCount64()<deadline);
    };
    unsigned listingSettle = 0;
    auto settleListing=[&] {
        ++listingSettle;
        const auto deadline=GetTickCount64()+5000;
        do {render();}while((f.tab->liveListing_.busy() || !f.tab->liveListing_.current() ||
            f.tab->liveBrowseRefillDirection_) && GetTickCount64()<deadline);
        const bool ready = f.tab->liveListing_.current() && !f.tab->liveListing_.busy();
        CHECK(ready);
        if (!ready) {
            const auto scope = f.tab->liveListingScope(f.ctx,f.detached,RuntimeVA{source},1);
            std::printf("LIVE settle %u: state=%u epoch=%llu token=%llu rows=%zu scope=%d "
                "probe=%u pending=%d diagnostic=%s\n",
                listingSettle,
                static_cast<unsigned>(f.tab->liveListing_.state()),
                static_cast<unsigned long long>(f.ctx.livescan.epoch()),
                static_cast<unsigned long long>(f.tab->liveListing_.token()),
                f.tab->liveListing_.rows().size(),scope.valid(),
                static_cast<unsigned>(f.ctx.debug.inspectLiveListingObservation(scope.read)),
                f.ctx.livescan.busy(),f.tab->liveListing_.diagnostic());
            // Stop this fixture before later byte/geometry assertions dereference
            // a failed publication. The fixture destructor owns child cleanup.
            throw std::runtime_error("LIVE scroll listing did not settle");
        }
        for(int quiet=0;quiet<4;++quiet)render();
    };
    auto retained = [&] {
        CHECK(f.tab->cursorVA_ == source && f.tab->cursorValid_ && f.tab->cursorLive_);
        CHECK(f.tab->selVAs_ == selection && f.tab->selAnchorVA_ == source &&
              f.tab->selAnchorValid_ && f.tab->selView_ == 4);
        CHECK(f.tab->navigation_->current() == location);
        CHECK(f.tab->navigation_->backStack() == back);
        CHECK(f.tab->navigation_->forwardStack() == forward);
        CHECK(!f.tab->followLiveRip_);
    };
    settleListing();
    CHECK(!f.tab->liveListing_.rows().empty());
    ImGuiTable* table = liveScrollTable();
    CHECK(table && table->InnerWindow);
    if (!table || !table->InnerWindow || f.tab->liveListing_.rows().empty()) return;
    ImGui::GetIO().AddMousePosEvent(table->InnerWindow->InnerClipRect.Min.x + 220,
                                  table->InnerWindow->InnerClipRect.Min.y + 180);
    ImGui::FocusWindow(table->InnerWindow);
    render(); render();

    // The same checked writer used by Memory Tools must refresh both the
    // selected row and another visible instruction without a Binary View edit
    // generation, RIP change, navigation, or scroll reset.
    const auto refreshObservation = [&] {
        f.detached = f.ctx.debug.snapshot();

    };
    const auto originalWindow = f.tab->liveListing_.start();
    const float originalScroll = liveScrollTable()->InnerWindow->Scroll.y;
    const uint32_t originalEditGeneration = f.tab->liveGen_;
    const auto originalObservation = f.detached;
    const auto writeBytes = [&](uint64_t address,const void* bytes,size_t size) {
        return test::MemoryCommitted(test::CompleteMemoryWrite(f.ctx.debug,
            test::MemoryAuthority(f.ctx.debug.snapshot(),owner),RuntimeVA{address},bytes,size)) ? size : 0;
    };
    const auto writeRegister = [&](std::string_view name,uint64_t value) {
        return static_cast<bool>(test::WriteRegister(f.ctx.debug,f.ctx.debug.snapshot().pauseIdentity(),name,value));
    };
    const uint64_t originalStopKey = f.tab->liveStopKey(f.detached);
    const auto* cachedInstructions = f.tab->liveListing_.rows().data();
    render(); render();
    CHECK(f.tab->liveListing_.rows().data() == cachedInstructions); // unchanged observation is a cache hit
    const auto busyOwner = f.tab->liveListing_.current();
    withLiveFixtureOwnershipBusy(f.ctx.debug, [&] {
        render();
        CHECK(f.tab->liveListing_.current() == busyOwner);
        CHECK(liveScrollTable() == nullptr);
    });
    render();
    retained();
    uint8_t edited[10]{};
    std::memcpy(edited, image.data() + sourceOffset, sizeof(edited));
    edited[1] = 0x8B; // same-length mov rcx, [rip+disp], replacing LEA
    edited[9] = 0xC8; // dec eax, replacing the off-cursor inc eax
    CHECK(writeBytes(source, edited, sizeof(edited)) == sizeof(edited));
    CHECK(!f.ctx.debug.memoryObservationMatches(originalObservation));
    // An earlier control can retire the debugger observation after the frame
    // snapshot was captured. A cache hit against that old snapshot must hide
    // its rows without discarding the committed alignment or selection.
    const auto originalBoundaries = f.tab->liveListing_.boundaries();
    const auto originalCacheOwner = f.tab->liveListing_.current()->scope;
    const auto originalCacheFocus = f.tab->liveListing_.focus();
    std::string staleListingText;
    frame([&] {
        ImGui::LogToBuffer();
        f.tab->renderLiveAssembly(f.ctx);
        staleListingText = GImGui->LogBuffer.c_str();
        ImGui::LogFinish();
    }, "Live scrolling integration", ImVec2(1180, 720));
    CHECK(staleListingText.find("Live observation changed. Refreshing...") != std::string::npos);
    CHECK(liveScrollTable() == nullptr);
    CHECK(f.tab->liveListing_.rows().data() == cachedInstructions);
    const auto staleGeometry = f.tab->liveListing_.geometry();
    CHECK(f.tab->liveListing_.current() && staleGeometry &&
          staleGeometry->scope == originalCacheOwner &&
          staleGeometry->start.value() == originalWindow &&
          staleGeometry->intent.focus.value() == originalCacheFocus &&
          f.tab->liveListing_.boundaries() == originalBoundaries);
    retained();
    refreshObservation();
    CHECK(f.detached.observationRevision != originalObservation.observationRevision);
    CHECK(f.detached.regs.rip == originalRip && f.detached.activeTid == originalTid);
    CHECK(f.tab->liveStopKey(f.detached) != originalStopKey);
    settleListing();
    CHECK(f.tab->liveGen_ == originalEditGeneration);
    CHECK(f.tab->liveListing_.start() == originalWindow);
    CHECK(f.tab->liveListing_.current()->scope.read.memoryRevision == f.detached.memoryObservationRevision);
    CHECK(std::fabs(liveScrollTable()->InnerWindow->Scroll.y - originalScroll) <= 0.5f);
    const auto changedSource = f.tab->liveListing_.index().find(source);
    const auto changedNeighbor = f.tab->liveListing_.index().find(source + 8);
    CHECK(changedSource != f.tab->liveListing_.index().end() && changedNeighbor != f.tab->liveListing_.index().end());
    if (changedSource != f.tab->liveListing_.index().end())
        CHECK(f.tab->liveListing_.rows()[changedSource->second].mnemonic == "mov");
    if (changedNeighbor != f.tab->liveListing_.index().end())
        CHECK(f.tab->liveListing_.rows()[changedNeighbor->second].mnemonic == "dec");
    retained();
    CHECK(writeBytes(source, image.data() + sourceOffset, sizeof(edited)) == sizeof(edited));
    refreshObservation();
    settleListing();

    // LIVE pseudocode must also refresh at the same function and RIP. Give the
    // known FILE mapping a six-byte function so the test uses an exact extent.
    constexpr size_t pseudoOffset = 0x68000;
    const uint64_t pseudoStart = scratch + pseudoOffset;
    const uint8_t returnsOne[] = {0xB8, 0x01, 0, 0, 0, 0xC3};
    const uint8_t returnsTwo[] = {0xB8, 0x02, 0, 0, 0, 0xC3};
    const auto savedFunctions = f.tab->functions_;
    BinaryViewTab::Func pseudoFunction{};
    pseudoFunction.address = pseudoOffset; pseudoFunction.size = sizeof(returnsOne);
    pseudoFunction.name = "observation_probe";
    f.tab->functions_.push_back(pseudoFunction);
    f.tab->funcIndexDirty_ = true; ++f.tab->functionsGen_;
    CHECK(writeBytes(pseudoStart, returnsOne, sizeof(returnsOne)) == sizeof(returnsOne));
    refreshObservation();
    const auto renderPseudo = [&](std::string* visibleText = nullptr) {
        frame([&] {
            if (visibleText) ImGui::LogToBuffer();
            f.tab->pumpLivePseudocode(f.ctx,f.detached);
            f.tab->renderLivePseudocode(f.ctx, f.detached, pseudoStart);
            if (visibleText) {
                *visibleText = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        },
              "Live pseudocode observation", ImVec2(1180, 720));
    };
    const auto settlePseudo=[&] {
        const auto deadline=GetTickCount64()+5000;
        do { renderPseudo(); Sleep(1); } while(GetTickCount64()<deadline &&
            (!f.tab->livePseudocode_.current() ||
             f.tab->livePseudocode_.current()->scope.read.memoryRevision!=f.detached.memoryObservationRevision));
        renderPseudo();
        CHECK(f.tab->livePseudocode_.current());
        if (!f.tab->livePseudocode_.current() || !f.tab->livePresentationObservation_)
            throw std::runtime_error("LIVE pseudocode did not publish a current observation");
    };
    settlePseudo();
    CHECK(!f.tab->pseudoText_.empty() && f.tab->livePresentationObservation_->scope.read.address.value() == pseudoStart);
    const auto firstPseudo = f.tab->pseudoText_;
    const auto firstPseudoOwner = f.tab->livePresentationObservation_->scope;
    renderPseudo();
    CHECK(f.tab->livePresentationObservation_->scope == firstPseudoOwner && f.tab->pseudoText_ == firstPseudo);
    CHECK(writeBytes(pseudoStart, returnsTwo, sizeof(returnsTwo)) == sizeof(returnsTwo));
    CHECK(!f.ctx.debug.memoryObservationMatches(f.detached));
    ImGuiWindow* pseudoWindow = ImGui::FindWindowByName("Live pseudocode observation");
    CHECK(pseudoWindow != nullptr);
    const std::string clipboardBeforeStale = ImGui::GetClipboardText();
    ImGui::SetClipboardText("preserve clipboard on stale live pseudocode");
    if (pseudoWindow) ImGui::ActivateItemByID(pseudoWindow->GetID("Copy"));
    std::string stalePseudoText;
    renderPseudo(&stalePseudoText);
    CHECK(stalePseudoText.find("Live observation changed. Refreshing...") != std::string::npos);
    CHECK(stalePseudoText.find("Copy") == std::string::npos);
    CHECK(std::string(ImGui::GetClipboardText()) == "preserve clipboard on stale live pseudocode");
    ImGui::SetClipboardText(clipboardBeforeStale.c_str());
    CHECK(!f.tab->livePseudocode_.current() && !f.tab->livePresentationObservation_ &&
          f.tab->pseudoText_.empty());
    retained();
    refreshObservation();
    settlePseudo();
    CHECK(f.tab->pseudoText_ != firstPseudo);
    CHECK(f.tab->livePresentationObservation_->scope.read.memoryRevision == f.detached.memoryObservationRevision);
    CHECK(f.tab->livePresentationObservation_->scope.read.memoryRevision != firstPseudoOwner.read.memoryRevision);
    CHECK(f.tab->liveGen_ == originalEditGeneration);
    retained();
    CHECK(writeBytes(pseudoStart, image.data() + pseudoOffset, sizeof(returnsOne)) == sizeof(returnsOne));
    f.tab->functions_ = savedFunctions;
    f.tab->funcIndexDirty_ = true; ++f.tab->functionsGen_;
    refreshObservation();
    settleListing();
    CHECK(f.tab->liveListing_.start() == originalWindow);
    CHECK(std::fabs(liveScrollTable()->InnerWindow->Scroll.y - originalScroll) <= 0.5f);

    // Decoder, thread, session and module ownership remain independent inputs
    // even if a snapshot happens to reuse a numeric observation revision.
    const auto cacheOwner = f.tab->liveListingScope(f.ctx,f.detached,RuntimeVA{originalWindow},4096);
    for (int variant = 0; variant < 6; ++variant) {
        DbgSnapshot changed = f.detached;
        if (variant == 0) ++changed.sessionGeneration;
        if (variant == 1) ++changed.activeTid;
        if (variant == 2) ++changed.tid;
        if (variant == 3) changed.is32 = !changed.is32;
        if (variant == 4) ++changed.modules.back().loadGeneration;
        if (variant == 5) { ++changed.observationRevision; ++changed.memoryObservationRevision; }
        if(variant!=2) CHECK(f.tab->liveListingScope(f.ctx,changed,RuntimeVA{originalWindow},4096) != cacheOwner);
        CHECK(f.tab->liveStopKey(changed) != f.tab->liveStopKey(f.detached));
    }

    // A failed refresh cannot stamp old rows as the newly observed bytes. Use
    // a real unreadable page and a same-value checked register edit to retire
    // the observation, then restore protection and explicitly retry the
    // terminal failed read without changing navigation.
    HANDLE observationProcess = static_cast<HANDLE>(f.ctx.debug.duplicateProcessHandleForSession(owner));
    CHECK(observationProcess != nullptr);
    if (observationProcess) {
        const uint64_t page = originalWindow & ~uint64_t{4095};
        DWORD protection = 0;
        if (VirtualProtectEx(observationProcess, reinterpret_cast<void*>(page),
                             4096, PAGE_NOACCESS, &protection)) {
            CHECK(writeRegister("rax",f.detached.regs.rax));
            refreshObservation();
            render();
            CHECK(!f.tab->liveListing_.current() ||
                f.tab->liveListing_.current()->scope.read.memoryRevision != f.detached.memoryObservationRevision);
            CHECK(f.tab->liveListing_.geometry() &&
                f.tab->liveListing_.geometry()->start.value() == originalWindow);
            DWORD ignored = 0;
            CHECK(VirtualProtectEx(observationProcess, reinterpret_cast<void*>(page),
                                   4096, protection, &ignored) != FALSE);
            f.tab->liveListing_.refresh();
            settleListing();
            CHECK(f.tab->liveListing_.current()->scope.read.memoryRevision == f.detached.memoryObservationRevision);
            retained();
        } else CHECK(false);
        CloseHandle(observationProcess);
    }
    table = liveScrollTable();
    CHECK(table && table->InnerWindow);
    if (!table || !table->InnerWindow) return;

    {
        const auto committed=f.tab->liveListing_.current();
        CHECK(committed);
        LiveObservationRaceDecoder race;
        race.decoder=std::move(f.tab->liveDisasm_);
        race.afterDecode=[&]{CHECK(writeBytes(source,image.data()+sourceOffset,1)==1);};
        const auto scope=committed->scope;
        auto ticket=std::make_shared<const LiveListingTicket>(LiveListingTicket{
            scope,{LiveListingIntentKind::Refresh,RuntimeVA{source},{},999},999});
        auto budget=std::make_shared<LiveListingBudget>(LiveListingLimits{});
        auto lease=std::make_shared<LiveListingLease>(budget);
        CHECK(lease->admit(4096));
        OwnedLiveListingRequest request{ticket,committed,f.ctx.livescan.epoch(),
            [&](uint64_t address,void* out,size_t size) {
                return f.ctx.debug.readMemoryMasked(owner,RuntimeVA{address},
                    std::span<uint8_t>{static_cast<uint8_t*>(out),size});
            },[&](const auto& owner){return f.ctx.debug.inspectLiveListingObservation(owner);}};
        const auto result=BuildLiveListing(request,999,lease,race,[]{return false;});
        CHECK(!race.afterDecode && result.status==LiveListingStatus::Retired && !result.window);
        CHECK(f.tab->liveListing_.current()==committed);
        f.tab->liveDisasm_=std::move(race.decoder);
        refreshObservation();settleListing();retained();
    }

    // Exercise the actual LIVE row painter with owned child bytes and context.
    // Scratch code is never resumed: restore both the instruction and registers
    // before continuing the scrolling checks. Trace counts and annotation text
    // are display fixtures attached to the genuinely decoded, owned rows.
    {
        const uint64_t branchAddress = source + 8;
        const uint64_t traceAddress = source + 12;
        const uint8_t branchBytes[] = {0x75, 0x06}; // jne source+16
        const Registers originalRegisters = f.detached.regs;
        const bool oldBrowse = f.tab->liveBrowseValid_;
        const uint64_t oldBrowseVA = f.tab->liveBrowseVA_;
        const bool oldStrings = f.tab->showStringComments_;
        const bool oldRegHints = f.tab->showRegHints_;
        const bool oldNames = f.tab->showNames_;
        const bool oldFlash = f.tab->navFlashValid_;
        const auto oldComments = f.tab->comments_;
        const auto oldTraceHits = f.tab->traceInstructionHitsLive_;
        CHECK(writeBytes(    branchAddress, branchBytes, sizeof(branchBytes)) == sizeof(branchBytes));
        CHECK(writeRegister("rip", branchAddress));
        f.tab->setLiveCursor(RuntimeVA{branchAddress},owner);
        f.tab->liveBrowseValid_ = true; f.tab->liveBrowseVA_ = source;
        f.tab->showStringComments_ = true; f.tab->showRegHints_ = false;
        f.tab->showNames_ = false; f.tab->navFlashValid_ = false;
        f.tab->comments_[sourceOffset] = "Live user annotation retained";
        f.tab->traceInstructionHitsLive_.clear();
        for (bool zeroFlag : {false, true}) {
            const uint64_t flags = (originalRegisters.rflags & ~uint64_t{0x40}) |
                                   (zeroFlag ? 0x40 : 0);
            CHECK(writeRegister("rflags", flags));
            refreshObservation();
            CHECK(f.ctx.debug.memoryObservationMatches(f.detached));
            settleListing();
            const auto branch = f.tab->liveListing_.index().find(branchAddress);
            CHECK(branch != f.tab->liveListing_.index().end());
            if (branch != f.tab->liveListing_.index().end())
                LiveListingFixtureAccess::annotate(*f.tab,branchAddress,"Live decoder annotation retained");
            const auto* ownedRows = f.tab->liveListing_.rows().data();
            int vertexCounts[2]{};
            int traceColorCounts[2]{};
            for (int traced = 0; traced < 2; ++traced) {
                f.tab->traceInstructionHitsLive_.clear();
                if (traced) f.tab->traceInstructionHitsLive_[traceAddress] = 1;
                frame([&] {
                    const int foregroundBefore = ImGui::GetForegroundDrawList()->VtxBuffer.Size;
                    ImGui::LogToBuffer();
                    f.tab->renderLiveAssembly(f.ctx);
                    const std::string text = GImGui->LogBuffer.c_str();
                    ImGui::LogFinish();
                    CHECK(text.find("Live observation changed") == std::string::npos);
                    CHECK(text.find(zeroFlag ? "Captured flags: condition false" :
                                              "Captured flags: condition true") != std::string::npos);
                    CHECK(text.find("Jump will") == std::string::npos);
                    CHECK(text.find("Live scrolling string reference") != std::string::npos);
                    CHECK(text.find("Live user annotation retained") != std::string::npos);
                    CHECK(text.find("Live decoder annotation retained") != std::string::npos);
                    CHECK(f.tab->liveListing_.rows().data() == ownedRows);
                    CHECK(f.tab->rowGlow_.empty()); // post-table painter consumed them
                    ImGuiTable* current = liveScrollTable();
                    CHECK(current && current->InnerWindow &&
                          current->InnerWindow != current->OuterWindow);
                    if (current && current->InnerWindow) {
                        const auto& vertices = current->InnerWindow->DrawList->VtxBuffer;
                        vertexCounts[traced] = vertices.Size;
                        auto colored = [&](ImVec4 color) {
                            int count = 0;
                            const ImU32 rgb = ImGui::GetColorU32(color) & IM_COL32(255, 255, 255, 0);
                            for (const auto& vertex : vertices)
                                if ((vertex.col & IM_COL32(255, 255, 255, 0)) == rgb) ++count;
                            return count;
                        };
                        CHECK(colored(theme::col::accent()) > 0); // real paused execution marker
                        CHECK(colored(theme::col::jump()) > 0);   // decoded branch destination
                        traceColorCounts[traced] = colored(theme::col::good());
                    }
                    CHECK(ImGui::GetForegroundDrawList()->VtxBuffer.Size == foregroundBefore);
                }, "Live scrolling integration", ImVec2(1180, 720));
            }
            CHECK(vertexCounts[1] > vertexCounts[0]);
            CHECK(traceColorCounts[1] > traceColorCounts[0]);
        }
        CHECK(writeRegister("rflags", originalRegisters.rflags));
        CHECK(writeRegister("rip", originalRip));
        CHECK(writeBytes(    branchAddress, image.data() + sourceOffset + 8, sizeof(branchBytes)) == sizeof(branchBytes));
        refreshObservation();
        f.tab->setLiveCursor(RuntimeVA{source},owner);
        f.tab->liveBrowseValid_ = oldBrowse; f.tab->liveBrowseVA_ = oldBrowseVA;
        f.tab->showStringComments_ = oldStrings; f.tab->showRegHints_ = oldRegHints;
        f.tab->showNames_ = oldNames; f.tab->navFlashValid_ = oldFlash;
        f.tab->comments_ = oldComments; f.tab->traceInstructionHitsLive_ = oldTraceHits;
        settleListing();
        CHECK(f.tab->liveListing_.start() == originalWindow);
        retained();
    }
    table = liveScrollTable();
    CHECK(table && table->InnerWindow);
    if (!table || !table->InnerWindow) return;
    ImGui::FocusWindow(table->InnerWindow);
    render(); render();

    // Locate the address's actual rendered glyphs in the address column. Table
    // row heights can differ when cells are clipped; extrapolating from the last
    // row produces a false movement even when the same visible text is stable.
    // This uses normal draw output and does not depend on the private pan state.
    auto rowY = [&](uint64_t address) {
        const ImGuiTable* current = liveScrollTable();
        if (!current || !f.tab->liveListing_.index().count(address)) return -1000000.0f;
        char needle[40];
        std::snprintf(needle, sizeof(needle), "0x%llX", address);
        const size_t length = std::strlen(needle);
        ImFont* font = ui::gMonoFont ? ui::gMonoFont : ImGui::GetFont();
        const auto& vertices = current->InnerWindow->DrawList->VtxBuffer;
        const float left = current->Columns[2].WorkMinX;
        const float right = current->Columns[2].WorkMaxX;
        const ImFontGlyph* zero = font->FindGlyph('0');
        if (!zero) return -1000000.0f;
        for (int i = 0; i + static_cast<int>(length * 4) <= vertices.Size; ++i) {
            const auto& first = vertices[i];
            if (first.pos.x < left || first.pos.x > std::min(right, left + 32.0f) ||
                std::fabs(first.uv.x - zero->U0) > 0.000001f ||
                std::fabs(first.uv.y - zero->V0) > 0.000001f) continue;
            bool matches = true;
            for (size_t c = 0; c < length && matches; ++c) {
                const ImFontGlyph* glyph = font->FindGlyph(static_cast<ImWchar>(needle[c]));
                const auto& top = vertices[i + static_cast<int>(c * 4)];
                const auto& bottom = vertices[i + static_cast<int>(c * 4) + 2];
                matches = glyph && std::fabs(top.uv.x - glyph->U0) < 0.000001f &&
                    std::fabs(top.uv.y - glyph->V0) < 0.000001f &&
                    std::fabs(bottom.uv.x - glyph->U1) < 0.000001f &&
                    std::fabs(bottom.uv.y - glyph->V1) < 0.000001f;
            }
            if (matches) return first.pos.y;
        }
        return -1000000.0f;
    };
    int stableRefills = 0;
    int refillDiagnostics = 0;
    auto finishInput = [&] {
        uint64_t anchor = 0;
        float beforeY = 0;
        const uint64_t beforeStart = f.tab->liveListing_.start();
        const float beforeScroll = liveScrollTable()->InnerWindow->Scroll.y;
        if (f.tab->liveBrowseRefillDirection_ && f.tab->functions_.empty()) {
            const ImGuiTable* current = liveScrollTable();
            for (const Instruction& instruction : f.tab->liveListing_.rows()) {
                const float y = rowY(instruction.address);
                if (y >= current->InnerWindow->InnerClipRect.Min.y +
                         current->InstanceDataFirst.LastTopHeadersRowHeight &&
                    y < current->InnerWindow->InnerClipRect.Max.y - 24) {
                    anchor = instruction.address; beforeY = y; break;
                }
            }
        }
        // ImGui applies scroll targets on the next frame, and freezing the
        // header can reflow visible cells. Allow the bounded correction to
        // settle, then require the same actual glyph position and retired pan.
        settleListing();
        if (anchor) {
            CHECK(f.tab->liveListing_.index().count(anchor) != 0);
            if (std::fabs(rowY(anchor) - beforeY) > 2.0f && refillDiagnostics++ < 2) {
                const auto* current = liveScrollTable();
                std::printf("[live scroll] anchor=%llX y %.2f -> %.2f, scroll %.2f -> %.2f, start=%llX -> %llX\n",
                    anchor, beforeY, rowY(anchor), beforeScroll,
                    current->InnerWindow->Scroll.y, beforeStart, f.tab->liveListing_.start());
            }
            CHECK(std::fabs(rowY(anchor) - beforeY) <= 2.0f);
            CHECK(!f.tab->liveWindowPanScrollValid_);
            ++stableRefills;
        }
        retained();
    };
    auto wheel = [&](float amount) {
        ImGui::GetIO().AddMouseWheelEvent(0, amount);
        render(); finishInput();
    };
    // A short scroll leaves the source decoded in the very same window. The
    // repeat xref handoff must still center it, not treat the old focus as done.
    const float originalSourceY = rowY(source);
    const uint64_t sameWindowStart = f.tab->liveListing_.start();
    wheel(-3);
    CHECK(f.tab->liveListing_.start() == sameWindowStart);
    CHECK(std::fabs(rowY(source) - originalSourceY) > 20.0f);
    frame([&] { CHECK(f.tab->followXrefSource(f.ctx, 0)); });
    settleListing();
    if (std::fabs(rowY(source) - originalSourceY) > 2.0f)
        std::printf("[live scroll] repeat xref Y %.2f -> %.2f, rowheight=%.2f, scroll=%.2f\n",
            originalSourceY, rowY(source), liveScrollTable()->RowPosY2 - liveScrollTable()->RowPosY1,
            liveScrollTable()->InnerWindow->Scroll.y);
    CHECK(std::fabs(rowY(source) - originalSourceY) <= 2.0f);

    const uint64_t initialStart = f.tab->liveListing_.start();
    for (int i = 0; i < 100 && initialStart - f.tab->liveListing_.start() < 2048; ++i)
        wheel(8);
    CHECK(f.tab->liveListing_.start() + 2048 <= initialStart);
    const uint64_t upperStart = f.tab->liveListing_.start();
    for (int i = 0; i < 100 && f.tab->liveListing_.start() < upperStart + 4096; ++i)
        wheel(-8);
    CHECK(f.tab->liveListing_.start() >= upperStart + 4096);
    CHECK(stableRefills >= 8);

    auto page = [&](ImGuiKey key) {
        ImGui::FocusWindow(liveScrollTable()->InnerWindow);
        ImGui::GetIO().AddKeyEvent(key, true);
        render();
        ImGui::GetIO().AddKeyEvent(key, false);
        finishInput();
    };
    const uint64_t pageDownStart = f.tab->liveListing_.start();
    for (int i = 0; i < 60 && f.tab->liveListing_.start() < pageDownStart + 1024; ++i)
        page(ImGuiKey_PageDown);
    CHECK(f.tab->liveListing_.start() >= pageDownStart + 1024);
    const uint64_t pageUpStart = f.tab->liveListing_.start();
    for (int i = 0; i < 80 && f.tab->liveListing_.start() + 1024 > pageUpStart; ++i)
        page(ImGuiKey_PageUp);
    CHECK(f.tab->liveListing_.start() + 1024 <= pageUpStart);

    // Real wheel streams do not insert four quiet frames between events.
    // Refill/correction frames must continue accepting the same gesture, with
    // a bounded cache even after browsing far beyond its original extent.
    auto continuousWheel = [&](float amount) {
        const uint64_t before = f.tab->liveListing_.start();
        uint64_t previous = before;
        for (int i = 0; i < 96; ++i) {
            ImGui::GetIO().AddMouseWheelEvent(0, amount);
            render();
            CHECK(f.tab->liveListing_.rows().size() <= 256);
            CHECK(amount > 0 ? f.tab->liveListing_.start() <= previous
                             : f.tab->liveListing_.start() >= previous);
            previous = f.tab->liveListing_.start();
        }
        settleListing();
        CHECK(amount > 0 ? f.tab->liveListing_.start() + 4096 <= before
                         : f.tab->liveListing_.start() >= before + 4096);
        retained();
    };
    continuousWheel(20);
    continuousWheel(-20);

    auto inputDiagnostic = [&](const char* gesture, bool upward, int inputFrame) {
        if (!diagnosticOutput) return;
        ImGuiTable* current = liveScrollTable();
        if (!current || !current->InnerWindow) return;
        ImGuiWindow* window = current->InnerWindow;
        const ImGuiIO& io = ImGui::GetIO();
        const ImRect track = ImGui::GetWindowScrollbarRect(window, ImGuiAxis_Y);
        std::printf("[live input] %s %s frame=%d active=%08X native-scrollbar=%08X table-scrollbar=%08X "
                    "down=%d mouse=(%.1f,%.1f) track=(%.1f,%.1f)-(%.1f,%.1f) scroll=%.1f/%.1f "
                    "target=%.1f direction=%d start=%llX browse=%llX browse-valid=%d follow=%d pan=%d settle=%u sample=%d\n",
            gesture, upward ? "up" : "down", inputFrame, ImGui::GetActiveID(),
            ImGui::GetWindowScrollbarID(window, ImGuiAxis_Y),
            ImHashStr("#SCROLLY", 0, current->ID), io.MouseDown[0],
            io.MousePos.x, io.MousePos.y, track.Min.x, track.Min.y, track.Max.x, track.Max.y,
            window->Scroll.y, window->ScrollMax.y,
            window->ScrollTarget.y == FLT_MAX ? -1.0f : window->ScrollTarget.y,
            static_cast<int>(f.tab->liveBrowseRefillDirection_),
            static_cast<unsigned long long>(f.tab->liveListing_.start()),
            static_cast<unsigned long long>(f.tab->liveBrowseVA_),
            f.tab->liveBrowseValid_, f.tab->followLiveRip_, f.tab->liveWindowPanScrollValid_,
            static_cast<unsigned>(f.tab->liveWindowScrollSettleFrames_),
            f.tab->liveWindowScrollSampleValid_);
    };

    // Arrow navigation at the decoded extent used to cancel pan corrections
    // without ever requesting another window. Start at the actual scroll edge
    // and exercise the normal key-event path in each direction.
    auto arrowAtEdge = [&](ImGuiKey key, bool upward) {
        ImGuiWindow* window = liveScrollTable()->InnerWindow;
        ImGui::FocusWindow(window);
        // Establish an edge without generating the separate scrollbar-delta
        // gesture under test below. Otherwise these setup frames can themselves
        // refill and anchor the old edge midway through a replacement window.
        const uint64_t setupStart = f.tab->liveListing_.start();
        int settledEdgeFrames = 0;
        for (int i = 0; i < 8; ++i) {
            // Admitting newly visible cells changes ImGui's measured content
            // height (observed: 3550 -> 3551 -> 3632). Reapply the current edge
            // while that layout settles, without generating a scroll gesture.
            f.tab->liveWindowScrollSampleValid_ = false;
            f.tab->liveWindowPanScrollValid_ = false;
            f.tab->liveWindowScrollSettleFrames_ = 0;
            window = liveScrollTable()->InnerWindow;
            ImGui::SetScrollY(window, upward ? 0.0f : window->ScrollMax.y);
            render();
            inputDiagnostic("arrow setup", upward, i);
            CHECK(f.tab->liveListing_.start() == setupStart);
            window = liveScrollTable()->InnerWindow;
            const bool reachedEdge = upward ? window->Scroll.y <= 1.0f
                : window->Scroll.y >= window->ScrollMax.y - 1.0f;
            settledEdgeFrames = reachedEdge ? settledEdgeFrames + 1 : 0;
            if (settledEdgeFrames >= 2) break;
        }
        window = liveScrollTable()->InnerWindow;
        CHECK(upward ? window->Scroll.y <= 1.0f
                     : window->Scroll.y >= window->ScrollMax.y - 1.0f);
        const uint64_t before = f.tab->liveListing_.start();
        page(key);
        inputDiagnostic("arrow result", upward, 0);
        CHECK(upward ? f.tab->liveListing_.start() < before
                     : f.tab->liveListing_.start() > before);
    };
    arrowAtEdge(ImGuiKey_UpArrow, true);
    arrowAtEdge(ImGuiKey_DownArrow, false);

    // Drag the real scrollbar thumb and keep holding it against the end of its
    // track. Rebuilding the window invalidates old scroll-delta samples, so a
    // held gesture must be recognized independently on every subsequent frame.
    auto holdScrollbarAtEdge = [&](bool upward) {
        ImGuiWindow* window = liveScrollTable()->InnerWindow;
        ImGui::SetScrollY(window, window->ScrollMax.y * 0.5f);
        settleListing();
        window = liveScrollTable()->InnerWindow;
        const ImRect track = ImGui::GetWindowScrollbarRect(window, ImGuiAxis_Y);
        ImGui::GetIO().AddMousePosEvent(track.GetCenter().x, track.GetCenter().y);
        render();
        ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Left, true);
        render();
        CHECK(ImGui::GetActiveID() == ImGui::GetWindowScrollbarID(
            liveScrollTable()->InnerWindow, ImGuiAxis_Y));
        const uint64_t before = f.tab->liveListing_.start();
        inputDiagnostic("thumb grabbed", upward, -1);
        ImGui::GetIO().AddMousePosEvent(track.GetCenter().x,
            upward ? track.Min.y + 1.0f : track.Max.y - 1.0f);
        constexpr uint64_t traversalBytes = 65536 + 4096;
        const uint64_t traversalDeadline = GetTickCount64() + 15000;
        for (int i = 0; i < 4096 && GetTickCount64() < traversalDeadline; ++i) {
            render();
            if (i < 8 || i == 20) inputDiagnostic("thumb held", upward, i);
            CHECK(f.tab->liveListing_.rows().size() <= 256);
            CHECK(f.tab->liveListing_.boundaries().size() <= 256);
            const uint64_t current = f.tab->liveListing_.start();
            if (upward ? current < before && before - current >= traversalBytes
                       : current > before && current - before >= traversalBytes)
                break;
        }
        ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Left, false);
        settleListing();
        CHECK(upward ? f.tab->liveListing_.start() + traversalBytes <= before
                     : f.tab->liveListing_.start() >= before + traversalBytes);
        std::printf("[live scroll] held scrollbar %s: %llu bytes\n",
            upward ? "up" : "down", static_cast<unsigned long long>(
                upward ? before - f.tab->liveListing_.start() : f.tab->liveListing_.start() - before));
        retained();
        window = liveScrollTable()->InnerWindow;
        ImGui::GetIO().AddMousePosEvent(window->InnerClipRect.Min.x + 220,
                                      window->InnerClipRect.Min.y + 180);
        render();
    };
    holdScrollbarAtEdge(true);
    holdScrollbarAtEdge(false);

    // Explicitly navigating to the same selected xref must reveal it again,
    // even though ordinary scrolling deliberately keeps that cursor selected.
    frame([&] { f.tab->liveNavigate(ds::RuntimeVA{source}, f.tab->frameLiveTarget()); });
    settleListing();
    CHECK(f.tab->liveListing_.index().count(source) != 0);
    table = liveScrollTable();
    CHECK(rowY(source) >= table->InnerWindow->InnerClipRect.Min.y);
    CHECK(rowY(source) < table->InnerWindow->InnerClipRect.Max.y);

    // The first earlier refill must cross the known function start, and quiet
    // frames must keep that committed start instead of reapplying the function
    // alignment hint and moving the view back down into the function.
    BinaryViewTab::Func function{};
    function.address = kTarget; function.name = "live_scroll_function"; function.size = 4096;
    f.tab->functions_ = {function};
    f.tab->funcIndex_.clear();
    f.tab->funcIndexDirty_ = true;
    ++f.tab->functionsGen_;
    frame([&] { f.tab->liveNavigate(ds::RuntimeVA{source}, f.tab->frameLiveTarget()); });
    settleListing();
    CHECK(f.tab->liveListing_.start() == scratch + kTarget);
    for (int i = 0; i < 20 && f.tab->liveListing_.start() >= scratch + kTarget; ++i) wheel(8);
    CHECK(f.tab->liveListing_.start() < scratch + kTarget);
    const uint64_t committedStart = f.tab->liveListing_.start();
    const float committedScroll = liveScrollTable()->InnerWindow->Scroll.y;
    for (int i = 0; i < 8; ++i) {
        render();
        CHECK(f.tab->liveListing_.start() == committedStart);
        CHECK(std::fabs(liveScrollTable()->InnerWindow->Scroll.y - committedScroll) <= 0.5f);
    }

    // Following the real paused RIP should stop as soon as the analyst wheels
    // within the current window. A later refresh must preserve that viewport.
    f.tab->functions_.clear(); f.tab->funcIndex_.clear();
    f.tab->funcIndexDirty_ = true; ++f.tab->functionsGen_;
    f.tab->followLiveRip_ = true;
    f.tab->liveBrowseValid_ = false;
    f.tab->lastScrolledRipValid_ = false;
    settleListing();
    const uint64_t ripWindowStart = f.tab->liveListing_.start();
    const float ripScroll = liveScrollTable()->InnerWindow->Scroll.y;
    ImGui::GetIO().AddMouseWheelEvent(0, -1);
    render(); render(); render();
    CHECK(!f.tab->followLiveRip_);
    CHECK(f.tab->liveListing_.start() == ripWindowStart);
    const float manualRipScroll = liveScrollTable()->InnerWindow->Scroll.y;
    CHECK(manualRipScroll > ripScroll + 1.0f);
    ++f.tab->liveGen_;
    settleListing();
    CHECK(f.tab->liveListing_.start() == ripWindowStart);
    CHECK(std::fabs(liveScrollTable()->InnerWindow->Scroll.y - manualRipScroll) <= 0.5f);

    // Every normal backward trial before this NOP consumes it as part of a
    // prefixed instruction. The old alignment requirement therefore created an
    // absolute wall despite fully readable memory. Preserve the committed NOP
    // boundary, represent its incomplete preceding prefixes as db, and browse
    // across both the ambiguous bytes and the earlier ordinary instructions.
    frame([&] { f.tab->liveNavigate(ds::RuntimeVA{prefixBoundary}, f.tab->frameLiveTarget()); });
    settleListing();
    CHECK(f.tab->liveListing_.start() == prefixBoundary);
    ImGui::GetIO().AddMouseWheelEvent(0, 20);
    render();
    settleListing();
    CHECK(f.tab->liveListing_.start() < prefixBoundary);
    CHECK(f.tab->liveListing_.index().count(prefixBoundary) != 0);
    if (const auto found = f.tab->liveListing_.index().find(prefixBoundary);
        found != f.tab->liveListing_.index().end()) {
        const Instruction& committed = f.tab->liveListing_.rows()[found->second];
        CHECK(committed.mnemonic == "nop" && committed.length == 1);
    }
    CHECK(std::any_of(f.tab->liveListing_.rows().begin(), f.tab->liveListing_.rows().end(),
        [&](const Instruction& in) { return in.address < prefixBoundary && in.mnemonic == "db"; }));
    ++f.tab->liveGen_;
    settleListing();
    CHECK(f.tab->liveListing_.index().count(prefixBoundary) != 0);
    if (const auto found = f.tab->liveListing_.index().find(prefixBoundary);
        found != f.tab->liveListing_.index().end())
        CHECK(f.tab->liveListing_.rows()[found->second].mnemonic == "nop" &&
              f.tab->liveListing_.rows()[found->second].length == 1);
    for (int i = 0; i < 48; ++i) {
        ImGui::GetIO().AddMouseWheelEvent(0, 20);
        render();
    }
    settleListing();
    CHECK(f.tab->liveListing_.start() + 1024 < prefixBoundary);
    CHECK(f.tab->cursorVA_ == prefixBoundary && !f.tab->followLiveRip_);

    // Give the child an explicit unreadable page, so downward refill cannot
    // advance. Retain the useful preceding rows on repeated attempts and quiet
    // frames, then restore the allocation's original protection.
    HANDLE childProcess = static_cast<HANDLE>(f.ctx.debug.duplicateProcessHandleForSession(owner));
    CHECK(childProcess != nullptr);
    if (childProcess) {
        const uint64_t guard = scratch + 0x40000;
        DWORD oldProtection = 0;
        const BOOL protectedPage = VirtualProtectEx(childProcess,
            reinterpret_cast<void*>(guard), 4096, PAGE_NOACCESS, &oldProtection);
        CHECK(protectedPage != FALSE);
        if (protectedPage) {
            frame([&] { f.tab->liveNavigate(ds::RuntimeVA{guard - 32}, f.tab->frameLiveTarget()); });
            settleListing();
            CHECK(!f.tab->liveListing_.rows().empty());
            const uint64_t boundaryStart = f.tab->liveListing_.start();
            const uint64_t boundaryLast = f.tab->liveListing_.rows().back().address;
            const size_t boundaryCount = f.tab->liveListing_.rows().size();
            int blockedRefills = 0;
            for (int i = 0; i < 8; ++i) {
                ImGui::GetIO().AddMouseWheelEvent(0, -20);
                render();
                if (f.tab->liveBrowseRefillDirection_) ++blockedRefills;
                render(); render();
                CHECK(liveScrollTable() != nullptr);
                CHECK(f.tab->liveListing_.start() == boundaryStart);
                CHECK(f.tab->liveListing_.rows().size() == boundaryCount);
                CHECK(f.tab->liveListing_.rows().back().address == boundaryLast);
            }
            CHECK(blockedRefills >= 2);
            DWORD ignored = 0;
            CHECK(VirtualProtectEx(childProcess, reinterpret_cast<void*>(guard),
                                  4096, oldProtection, &ignored) != FALSE);
        }
        CloseHandle(childProcess);
    }
    const DbgSnapshot after = f.ctx.debug.snapshot();
    CHECK(after.state == DbgState::Paused && after.pid == owner.pid &&
          after.sessionGeneration == owner.sessionGeneration &&
          after.regs.rip == originalRip && after.activeTid == originalTid);
    CHECK(after.breakpoints.empty() && after.hwBreakpoints.empty());
    CHECK(f.ctx.staticProject().patches.empty());
    std::vector<uint8_t> afterBytes(image.size());
    CHECK(f.ctx.debug.readMemoryMasked(DebugTargetIdentity{owner.pid, owner.sessionGeneration}, RuntimeVA{scratch}, std::span<uint8_t>{reinterpret_cast<uint8_t*>(afterBytes.data()), afterBytes.size()}) == afterBytes.size());
    CHECK(afterBytes == image);
    ds::DebuggerViewUiFixtureAccess::checkLivePseudocodeOwner(f);
    f.ctx.debug.detach();
    CHECK(!f.ctx.debug.memorySessionMatches(owner));
    std::printf("Live assembly scrolling: %s (%d new failure(s), %d stable refills)\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore, stableRefills);
}
