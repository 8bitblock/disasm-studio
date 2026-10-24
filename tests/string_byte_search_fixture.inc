// Direct Binary View byte search also retains file-only data. The authored PE
// contains a mapped match, an overlay match, an EOF match and capped overlay hits.
static void checkDirectByteSearchFileOffsets(const std::string& rawPath) { ds::ListingUiFixtureAccess::checkDirectByteSearchFileOffsets(rawPath); }

void ds::ListingUiFixtureAccess::checkDirectByteSearchFileOffsets(const std::string& rawPath) {
    const std::string path = rawPath + ".byte-search.exe";
    std::vector<uint8_t> bytes(0x500 + 1025 * 4 + 16, 0);
    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE; dos.e_lfanew = 0x80;
    std::memcpy(bytes.data(), &dos, sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt.FileHeader.NumberOfSections = 1;
    nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
    nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt.OptionalHeader.ImageBase = 0x140000000;
    nt.OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt.OptionalHeader.BaseOfCode = 0x1000;
    nt.OptionalHeader.SectionAlignment = 0x1000;
    nt.OptionalHeader.FileAlignment = nt.OptionalHeader.SizeOfHeaders = 0x200;
    nt.OptionalHeader.SizeOfImage = 0x2000;
    nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    std::memcpy(bytes.data() + 0x80, &nt, sizeof(nt));
    IMAGE_SECTION_HEADER section{};
    std::memcpy(section.Name, ".text", 5);
    section.Misc.VirtualSize = section.SizeOfRawData = 0x200;
    section.VirtualAddress = 0x1000; section.PointerToRawData = 0x200;
    section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    std::memcpy(bytes.data() + 0x80 + sizeof(nt), &section, sizeof(section));
    bytes[0x200] = 0xc3;
    const uint8_t marker[] = {0xde, 0xad, 0xbe, 0xef};
    for (size_t offset : {size_t{0x220}, size_t{0x410}, bytes.size() - sizeof(marker)})
        std::memcpy(bytes.data() + offset, marker, sizeof(marker));
    const uint8_t capped[] = {0xf1, 0xe2, 0xd3, 0xc4};
    for (size_t i = 0; i < 1025; ++i)
        std::memcpy(bytes.data() + 0x500 + i * sizeof(capped), capped, sizeof(capped));
    { std::ofstream output(path, std::ios::binary);
      output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); CHECK(output.good()); }
    AppContext ctx;
    CHECK(ctx.beginBinaryLoadPath(path));
    bool loaded = false;
    for (int i = 0; i < 1000; ++i) {
        const auto outcome = ctx.pollBinaryLoad();
        if (outcome.completed) { loaded = outcome.success; break; }
        Sleep(2);
    }
    CHECK(loaded && ctx.applyPendingDocumentCommand().success);
    ctx.staticAnalysis().cancelAndWaitIdle();
    BinaryViewTab tab(ctx.staticDocumentId());
    tab.synchronizeDocumentImage(ctx);
    DbgSnapshot detached;
    tab.frameSnap_ = &detached;
    std::snprintf(tab.byteSearch_, sizeof(tab.byteSearch_), "DE AD BE EF");
    frame([&] { tab.runByteSearch(ctx); });
    CHECK(tab.searchHits_.size() == 3);
    CHECK(tab.byteSearchStatus_ == "3 match(es)");
    if (tab.searchHits_.size() == 3) {
        const auto mapped = tab.searchHits_[0];
        const auto overlay = tab.searchHits_[1];
        CHECK(mapped.hasVA && mapped.address == 0x140001020 && mapped.hasFileOffset && mapped.fileOffset == 0x220);
        CHECK(!overlay.hasVA && overlay.hasFileOffset && overlay.fileOffset == 0x410);
        CHECK(!tab.searchHits_[2].hasVA && tab.searchHits_[2].fileOffset == bytes.size() - sizeof(marker));

        // Both row surfaces use this actual selectable/context-menu renderer.
        std::string rendered;
        auto rowFrame = [&] {
            frame([&] {
                ImGui::LogToBuffer();
                tab.renderByteSearchHit(ctx, overlay);
                rendered = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
            }, "Byte result row QA");
        };
        rowFrame(); rowFrame();
        CHECK(rendered.find("File +0x410") != std::string::npos);
        ImGuiWindow* rowWindow = ImGui::FindWindowByName("Byte result row QA");
        CHECK(rowWindow != nullptr);
        if (rowWindow) {
            ImGui::FocusWindow(rowWindow);
            ImGui::ActivateItemByID(rowWindow->GetID("File +0x410"));
            rowFrame();
            CHECK(tab.mainView_ == 2 && tab.hexCursorOff_ == 0x410 && !tab.cursorValid_);
            CHECK(tab.navigation_->current().addressSpace() == DocumentAddressSpace::FileOffset);
            CHECK(tab.navigation_->current().valid() && tab.navigation_->current().va() == 0x410);
        }
        tab.mainView_ = 0;
        frame([&] { tab.navigateByteSearchHit(ctx, mapped); });
        CHECK(tab.mainView_ == 0 && tab.cursorValid_ && tab.cursorVA_ == mapped.address);
        ++tab.byteSearchImageRevision_;
        frame([&] { tab.navigateByteSearchHit(ctx, overlay); });
        CHECK(tab.mainView_ == 0 && tab.cursorVA_ == mapped.address);
        --tab.byteSearchImageRevision_;
        ++tab.observedImageGeneration_;
        frame([&] { tab.navigateByteSearchHit(ctx, overlay); });
        CHECK(tab.mainView_ == 0 && tab.cursorVA_ == mapped.address);
        --tab.observedImageGeneration_;

        for (int i = 0; i < 1000; ++i) {
            tab.advanceInvestigationSnapshot(ctx, {}, 0, 256);
            if (!tab.investigationBuilding_) break;
        }
        CHECK(tab.investigationPublished_ && tab.investigationPublished_->byteResults.size() == 3);
        if (tab.investigationPublished_ && tab.investigationPublished_->byteResults.size() == 3) {
            const auto& result = tab.investigationPublished_->byteResults[1];
            CHECK(!result.location.valid && result.location.identity == InvestigationIdentity::File);
            CHECK(result.fileOffsetValid && result.fileOffset == 0x410);
        }
    }
    std::snprintf(tab.byteSearch_, sizeof(tab.byteSearch_), "F1 E2 D3 C4");
    frame([&] { tab.runByteSearch(ctx); });
    CHECK(tab.searchHits_.size() == 1024);
    CHECK(tab.byteSearchStatus_.find("showing first 1024") != std::string::npos);
    CHECK(!tab.searchHits_.empty() && !tab.searchHits_.front().hasVA && tab.searchHits_.front().fileOffset == 0x500);
    // A changed/rejected query retires the entire typed publication.
    std::snprintf(tab.byteSearch_, sizeof(tab.byteSearch_), "invalid pattern");
    frame([&] { tab.runByteSearch(ctx); });
    CHECK(tab.searchHits_.empty());
    
    tab.frameSnap_ = nullptr;
}

// Literal search is independent of the bounded Strings inventory. These checks
// use production UI methods and owned FILE handoffs, without running a target.
static void checkStringByteSearchWorkflow(const std::string& path) { ds::ListingUiFixtureAccess::checkStringByteSearchWorkflow(path); }

void ds::ListingUiFixtureAccess::checkStringByteSearchWorkflow(const std::string& path) {
    checkDirectByteSearchFileOffsets(path);
    Fixture f(path);
    std::snprintf(f.tab->byteSearch_, sizeof(f.tab->byteSearch_), "%02X", f.ctx.staticBinary().bytes()[0]);
    frame([&] { f.tab->runByteSearch(f.ctx); });
    CHECK(!f.tab->searchHits_.empty());
    if (!f.tab->searchHits_.empty()) {
        const auto first = f.tab->searchHits_.front();
        CHECK(first.hasVA && first.address == 0 && first.hasFileOffset && first.fileOffset == 0);
        frame([&] { f.tab->navigateByteSearchHit(f.ctx, first); });
        CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0);
    }
    const BinaryViewTab::ByteSearchHit liveZero(0);
    CHECK(liveZero.hasVA && liveZero.address == 0 && !liveZero.hasFileOffset);
    f.tab->strings_.clear();
    f.tab->stringsScanned_ = true;
    f.tab->stringsTruncated_ = true;
    f.tab->stringsScanning_ = false;
    f.tab->stringsLive_ = false;
    std::snprintf(f.tab->strFilter_, sizeof(f.tab->strFilter_), "deadbeef");
    frame([&] { f.tab->searchStringBytes(f.ctx, false); });
    CHECK(f.ctx.pendingSignature == "64 65 61 64 62 65 65 66");
    CHECK(f.ctx.requestedTab == "Sig Scanner");
    CHECK(!f.ctx.pendingSignatureLive);
    CHECK(f.ctx.pendingSignatureOwner.document == f.ctx.staticDocumentId());
    CHECK(f.ctx.pendingSignatureOwner.imageRevision == f.ctx.staticBinary().imageRevision());
    CHECK(f.tab->strings_.empty() && f.tab->stringsTruncated_);

    // Non-ASCII UTF-8 becomes actual UTF-16LE, including surrogate pairs. It
    // must not widen each UTF-8 byte or append a terminating zero to the query.
    std::snprintf(f.tab->strFilter_, sizeof(f.tab->strFilter_), "caf\xC3\xA9\xF0\x9F\x98\x80");
    frame([&] { f.tab->searchStringBytes(f.ctx, true); });
    CHECK(f.ctx.pendingSignature == "63 00 61 00 66 00 E9 00 3D D8 00 DE");
    frame([&] { f.tab->searchStringBytes(f.ctx, false); });
    CHECK(f.ctx.pendingSignature == "63 61 66 C3 A9 F0 9F 98 80");

    const std::string previous = f.ctx.pendingSignature;
    std::snprintf(f.tab->strFilter_, sizeof(f.tab->strFilter_), "\xF0\x9F");
    f.ctx.requestedTab.clear();
    frame([&] { f.tab->searchStringBytes(f.ctx, true); });
    CHECK(f.ctx.pendingSignature == previous && f.ctx.requestedTab.empty());
    f.tab->strFilter_[0] = 0;
    frame([&] { f.tab->searchStringBytes(f.ctx, false); });
    CHECK(f.ctx.pendingSignature == previous && f.ctx.requestedTab.empty());

    // A LIVE query cannot silently become a FILE search after detach or when
    // an older frame still advertises a different debugger owner.
    f.tab->stringsLive_ = true;
    f.detached.state = DbgState::Paused;
    f.detached.pid = 12345;
    f.detached.sessionGeneration = 42;
    std::snprintf(f.tab->strFilter_, sizeof(f.tab->strFilter_), "live text");
    frame([&] { f.tab->searchStringBytes(f.ctx, false); });
    CHECK(f.ctx.pendingSignature == previous && f.ctx.requestedTab.empty());
    f.detached = {};
    f.tab->stringsLive_ = false;

    const DocumentResultIdentity owner = f.ctx.pendingSignatureOwner;
    f.ctx.gotoFileOffset(FileOffset{0}, owner);
    f.assemblyFrame(true);
    CHECK(f.ctx.requestedGoto.addressSpace() != DocumentAddressSpace::FileOffset && f.tab->mainView_ == 2);
    CHECK(f.tab->hexCursorOff_ == 0);
    CHECK(f.tab->navigation_->current().addressSpace() == DocumentAddressSpace::FileOffset);
    CHECK(f.tab->navigation_->current().valid() && f.tab->navigation_->current().va() == 0);
    f.ctx.gotoFileOffset(FileOffset{17}, owner);
    f.assemblyFrame(true);
    CHECK(f.tab->hexCursorOff_ == 17);
    DocumentResultIdentity staleOwner = owner;
    ++staleOwner.imageGeneration;
    f.ctx.gotoFileOffset(FileOffset{28}, staleOwner);
    f.assemblyFrame(true);
    CHECK(f.tab->hexCursorOff_ == 17 && f.ctx.requestedGoto.addressSpace() != DocumentAddressSpace::FileOffset);
    f.ctx.gotoFileOffset(FileOffset{f.ctx.staticBinary().bytes().size()}, owner);
    f.assemblyFrame(true);
    CHECK(f.tab->hexCursorOff_ == 17 && f.ctx.requestedGoto.addressSpace() != DocumentAddressSpace::FileOffset);
    f.ctx.gotoFileOffset(FileOffset{30}, owner);
    f.ctx.gotoAddress(ImageVA{19});
    CHECK(f.ctx.requestedGoto.addressSpace() != DocumentAddressSpace::FileOffset);
    f.ctx.gotoFileOffset(FileOffset{31}, owner);
    CHECK(f.ctx.requestedGoto.addressSpace() == DocumentAddressSpace::FileOffset);
    f.assemblyFrame(true);
    CHECK(f.tab->hexCursorOff_ == 31);
    f.ctx.requestedTab.clear();

    // Exercise the discoverable path from a capped, empty filtered list.
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    std::snprintf(f.tab->strFilter_, sizeof(f.tab->strFilter_), "  longer exact text  ");
    auto paint = [&] {
        frame([&] {
            f.tab->frameSnap_ = &f.detached;
            f.tab->renderSidePanel(f.ctx);
        }, "String byte search QA", ImVec2(320, 800));
    };
    paint(); paint();
    ImGuiWindow* strings = releaseWindow("navigator_strings");
    CHECK(strings != nullptr);
    if (strings) {
        releaseActivate(strings, "Search bytes...");
        paint(); paint();
        ImGuiWindow* popup = GImGui->OpenPopupStack.empty() ? nullptr
            : GImGui->OpenPopupStack.back().Window;
        CHECK(popup != nullptr);
        if (popup) {
            releaseActivate(popup, "Search UTF-8 bytes");
            paint();
            CHECK(f.ctx.requestedTab == "Sig Scanner");
            CHECK(f.ctx.pendingSignature ==
                "20 20 6C 6F 6E 67 65 72 20 65 78 61 63 74 20 74 65 78 74 20 20");
        }
    }
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
}
