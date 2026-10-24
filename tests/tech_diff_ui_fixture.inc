// Production tab rendering with immutable synthetic findings/results. No process
// is attached; the final ownership case also exercises the actual diff worker.
static void checkTechDiffProductionUi(const std::string& path) { ds::ComparisonUiFixtureAccess::checkTechDiffProductionUi(path); }

void ds::ComparisonUiFixtureAccess::checkTechDiffProductionUi(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    AppContext ctx;
    featureLoadRaw(ctx, path);
    const float scale = theme::UiScale();
    auto activeWindow = [](const char* fragment) -> ImGuiWindow* {
        for (ImGuiWindow* window : ImGui::GetCurrentContext()->Windows)
            if (window->Active && std::strstr(window->Name, fragment)) return window;
        return nullptr;
    };
    auto identity = [&] {
        return MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
            ctx.staticBinary().loaded(), ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    };

    BinaryTechTab tech;
    tech.owner_ = identity();
    tech.scanned_ = true;
    tech.selected_ = 0;
    Capability network;
    network.name = "Network requests";
    network.category = "network";
    network.detail = "WinHTTP imports provide the request capability.";
    network.analyzer = "TechScan";
    network.confidence = 0.93f;
    network.address = 0;
    network.addressValid = true;
    network.addresses = {0, 16};
    network.hitCount = 3;
    Capability crypto = network;
    crypto.name = "AES constants";
    crypto.category = "crypto";
    crypto.detail = "Recognized constant table in the image.";
    crypto.analyzer = "AlgoScan";
    crypto.confidence = 0.60f;
    crypto.address = 16;
    crypto.addresses = {16};
    tech.caps_ = {network, crypto};
    std::string logged;
    ImVec2 size(1200.0f * scale, 820.0f * scale);
    auto paintTech = [&](bool log = false) {
        featureFrame([&] {
            if (log) ImGui::LogToBuffer();
            tech.render(ctx);
            if (log) {
                logged = ImGui::GetCurrentContext()->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        }, size);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    };
    paintTech(); paintTech(); paintTech(true);
    CHECK(tech.visible_.size() == 2);
    CHECK(tech.selected_ == 0);
    CHECK(logged.find("0x0") != std::string::npos);
    CHECK(logged.find("3 observed occurrences; 2 mapped locations") != std::string::npos);
    CHECK(logged.find("heuristic") != std::string::npos);
    CHECK(SameDocumentResultImage(tech.previewOwner_, identity()));
    CHECK(tech.previewAddress_ == 0);
    CHECK(!tech.previewLines_.empty());
    auto* list = activeWindow("/caplist_");
    auto* detail = activeWindow("/capdetail_");
    CHECK(list && detail);
    if (list && detail) CHECK(detail->Pos.x >= list->Pos.x + list->Size.x);

    // Query both evidence and analyzer provenance; a filtered selection must
    // follow the visible result, and zero matches cannot leave stale details.
    std::snprintf(tech.filter_, sizeof(tech.filter_), "%s", "aLgOsCaN");
    paintTech(); paintTech(true);
    CHECK(tech.visible_.size() == 1 && tech.selected_ == 1);
    CHECK(tech.previewAddress_ == 16);
    CHECK(logged.find("AES constants") != std::string::npos);
    CHECK(logged.find("WinHTTP imports") == std::string::npos);
    std::snprintf(tech.filter_, sizeof(tech.filter_), "%s", "does not occur");
    paintTech(); paintTech(true);
    CHECK(tech.visible_.empty() && tech.selected_ == -1);
    CHECK(logged.find("No matching capabilities") != std::string::npos);
    CHECK(activeWindow("/capdetail_") == nullptr);
    std::snprintf(tech.filter_, sizeof(tech.filter_), "%s", "WINHTTP");
    paintTech(); paintTech();
    CHECK(tech.visible_.size() == 1 && tech.selected_ == 0);

    // The narrow layout gives both surfaces their own visible space and retains
    // access to long disassembly lines through a horizontal preview scrollbar.
    size = ImVec2(560.0f * scale, 850.0f * scale);
    paintTech(); paintTech(); paintTech();
    list = activeWindow("/caplist_");
    detail = activeWindow("/capdetail_");
    CHECK(list && detail);
    if (list && detail) {
        CHECK(detail->Pos.y >= list->Pos.y + list->Size.y);
        CHECK(detail->Size.x > 450.0f * scale);
        CHECK(detail->Size.y > 120.0f * scale);
    }
    auto* preview = activeWindow("/##tech_code_");
    CHECK(preview && (preview->Flags & ImGuiWindowFlags_HorizontalScrollbar));
    CHECK(ctx.setStaticDecoderConfiguration(Engine::Zydis, Arch::X86));
    paintTech(); paintTech();
    CHECK(tech.previewDecoder_ == ctx.staticDecoderConfig());
    CHECK(tech.previewDecoder_.arch == Arch::X86);
    const uint8_t replacement = 0xC3;
    CHECK(ctx.writeStaticImage(0, &replacement, 1) == 1);
    paintTech(); paintTech(true);
    CHECK(!tech.scanned_ && tech.caps_.empty() && tech.visible_.empty());
    CHECK(!tech.previewOwner_);
    CHECK(logged.find("Not scanned yet") != std::string::npos);

    BinaryDiffTab diff;
    diff.computed_ = true;
    diff.semanticMode_ = true;
    diff.semanticComputed_ = true;
    auto semanticLeft = std::make_shared<SemanticImage>();
    auto semanticRight = std::make_shared<SemanticImage>();
    diff.semanticDiff_.complete = true;
    for (int i = 0; i < 3; ++i) {
        SemanticFunction function;
        function.address = static_cast<uint64_t>(i) * 16;
        function.name = i == 0 ? "Startup" : i == 1 ? "ReadRequest" : "RenderView";
        SemanticInstruction instruction;
        instruction.address = function.address;
        instruction.length = 1;
        instruction.mnemonic = "ret";
        instruction.display = "ret";
        function.instructions.push_back(instruction);
        semanticLeft->functions.push_back(function);
        semanticRight->functions.push_back(function);
        SemanticFunctionMatch match;
        match.leftIndex = match.rightIndex = static_cast<size_t>(i);
        match.leftAddress = match.rightAddress = function.address;
        match.confidence = 0.95f;
        match.evidence = i == 1 ? "Matching request call neighborhood" : "Matching instruction semantics";
        if (i == 1) {
            InstructionEditHunk hunk;
            hunk.leftCount = hunk.rightCount = 1;
            match.hunks.push_back(hunk);
        }
        diff.semanticDiff_.matched.push_back(match);
    }
    diff.semanticDiff_.added.push_back({0, 0x100, "NewRequest"});
    diff.semanticTransferSource_.install(*semanticLeft, *semanticRight, {});
    diff.semanticLeft_ = diff.semanticTransferSource_.left(); diff.semanticRight_ = diff.semanticTransferSource_.right();
    diff.semanticDiff_.removed.push_back({0, 0x200, "OldRequest"});
    diff.semanticSelectedMatch_ = 0;
    size = ImVec2(1200.0f * scale, 850.0f * scale);
    ImGuiID semanticBarId = 0;
    auto paintSemantic = [&](bool log = false) {
        featureFrame([&] {
            semanticBarId = ImGui::GetID("SemanticLists");
            if (log) ImGui::LogToBuffer();
            diff.renderSemantic(ctx);
            if (log) {
                logged = ImGui::GetCurrentContext()->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        }, size);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    };
    paintSemantic(); paintSemantic(); paintSemantic(true);
    CHECK(diff.semanticVisibleMatches_.size() == 3);
    CHECK(logged.find("Baseline instructions") != std::string::npos);
    std::snprintf(diff.semanticFilter_, sizeof(diff.semanticFilter_), "%s", "rEqUeSt");
    paintSemantic(); paintSemantic(true);
    CHECK(diff.semanticVisibleMatches_.size() == 1 && diff.semanticSelectedMatch_ == 1);
    CHECK(diff.semanticVisibleAdded_.size() == 1 && diff.semanticVisibleRemoved_.size() == 1);
    CHECK(logged.find("Matching request call neighborhood") != std::string::npos);
    std::snprintf(diff.semanticFilter_, sizeof(diff.semanticFilter_), "%s", "0x20");
    paintSemantic(); paintSemantic();
    CHECK(diff.semanticVisibleMatches_.size() == 1 && diff.semanticSelectedMatch_ == 2);
    CHECK(diff.semanticVisibleRemoved_.size() == 1);
    diff.semanticFilter_[0] = 0;
    diff.semanticChangesOnly_ = true;
    diff.semanticFilterDirty_ = true;
    paintSemantic(); paintSemantic();
    CHECK(diff.semanticVisibleMatches_.size() == 1 && diff.semanticSelectedMatch_ == 1);
    std::snprintf(diff.semanticFilter_, sizeof(diff.semanticFilter_), "%s", "absent_function");
    paintSemantic(); paintSemantic(true);
    CHECK(diff.semanticVisibleMatches_.empty() && diff.semanticSelectedMatch_ == -1);
    CHECK(logged.find("No matches meet these filters") != std::string::npos);
    CHECK(logged.find("Baseline instructions") == std::string::npos);
    diff.semanticFilter_[0] = 0;
    diff.semanticChangesOnly_ = false;
    diff.semanticFilterDirty_ = true;
    paintSemantic(); paintSemantic();

    auto chooseSemanticTab = [&](const char* name) {
        ImGui::ClearActiveID();
        ImGui::FocusWindow(ImGui::FindWindowByName("Feature UI integration"));
        ImGuiTabBar* bar = ImGui::GetCurrentContext()->TabBars.GetByKey(semanticBarId);
        CHECK(bar != nullptr);
        if (!bar) return;
        bool found = false;
        for (ImGuiTabItem& item : bar->Tabs) {
            if (std::strcmp(ImGui::TabBarGetTabName(bar, &item), name) != 0) continue;
            const ImVec2 point(bar->BarRect.Min.x + item.Offset + item.Width * 0.5f,
                               (bar->BarRect.Min.y + bar->BarRect.Max.y) * 0.5f);
            const ImGuiID target = item.ID;
            ImGui::GetIO().AddMousePosEvent(point.x, point.y);
            // Mouse movement and button changes arrive on distinct frames, as
            // they do in the native host; settle hover before the press.
            paintSemantic(); paintSemantic();
            ImGui::GetIO().AddMouseButtonEvent(0, true);
            paintSemantic();
            ImGui::GetIO().AddMouseButtonEvent(0, false);
            paintSemantic(); paintSemantic();
            bar = ImGui::GetCurrentContext()->TabBars.GetByKey(semanticBarId);
            CHECK(bar && bar->SelectedTabId == target);
            found = true;
            break;
        }
        CHECK(found);
        paintSemantic(true);
    };
    chooseSemanticTab("Added");
    CHECK(logged.find("NewRequest") != std::string::npos);
    CHECK(logged.find("Baseline instructions") == std::string::npos);
    chooseSemanticTab("Removed");
    CHECK(logged.find("OldRequest") != std::string::npos);
    CHECK(logged.find("Baseline instructions") == std::string::npos);
    chooseSemanticTab("Transfer metadata (0)");
    CHECK(logged.find("No metadata transfer proposals") != std::string::npos);
    CHECK(logged.find("Baseline instructions") == std::string::npos);
    chooseSemanticTab("Matched");
    size = ImVec2(560.0f * scale, 850.0f * scale);
    paintSemantic(); paintSemantic(); paintSemantic(true);
    CHECK(logged.find("Baseline instructions") != std::string::npos);
    auto* instructions = activeWindow("/SemanticInstructions_");
    CHECK(instructions && instructions->ScrollMax.x > 0);

    // The production Apply-selected entrypoint commits all accepted metadata
    // together, keeps invalid rows selected, and uses document-owned history.
    auto transferLeft = std::make_shared<SemanticImage>(*semanticLeft);
    auto transferRight = std::make_shared<SemanticImage>(*semanticRight);
    transferLeft->arch = transferRight->arch = ctx.staticArch();
    transferLeft->contentIdentity = 0x7755;
    transferRight->contentIdentity = ctx.staticBinary().contentHash();
    auto& transferFunction = transferLeft->functions[0];
    transferFunction.name = "transferred_ui_name"; transferFunction.nameTransferable = true;
    transferFunction.prototype = "uint64_t transferred_ui(uint64_t input)";
    transferFunction.comments = {{0, "transferred UI comment"}};
    transferFunction.bookmarkInstructions = {0};
    std::vector<MetadataTransferProposal> proposals;
    for (auto kind : {MetadataTransferKind::Name, MetadataTransferKind::Comment, MetadataTransferKind::Prototype, MetadataTransferKind::Bookmark}) {
        MetadataTransferProposal proposal; proposal.kind = kind;
        if (kind == MetadataTransferKind::Name) proposal.value = transferFunction.name;
        if (kind == MetadataTransferKind::Prototype) proposal.value = transferFunction.prototype;
        if (kind == MetadataTransferKind::Comment || kind == MetadataTransferKind::Bookmark) {
            proposal.sourceInstructionValid = proposal.targetInstructionValid = true;
            if (kind == MetadataTransferKind::Comment) proposal.value = transferFunction.comments[0].text;
        }
        proposals.push_back(std::move(proposal));
    }
    proposals.push_back(proposals[1]); proposals.back().targetInstructionValid = false;
    diff.semanticTransferSource_.install(*transferLeft, *transferRight, proposals, {}, ctx.captureStaticSemanticTransferImage());
    diff.semanticLeft_ = diff.semanticTransferSource_.left(); diff.semanticRight_ = diff.semanticTransferSource_.right();
    const auto selectTransfers = [&] {
        diff.semanticProposalSelected_.assign(proposals.size(), true);
        diff.semanticProposalSelectionCount_ = proposals.size();
        diff.semanticTransferTarget_ = identity();
        diff.semanticTransferEditTicket_ = ctx.staticDocumentEditTicket();
        diff.semanticTransferSourceTicket_ = diff.semanticTransferSource_.ticket(MetadataTransferDirection::LeftToRight);
    };
    const auto beforeTransfer = SerializeProject(ctx.staticProject());
    const auto transferRevision = ctx.staticDocumentEditTicket().revision;
    selectTransfers(); diff.applySelectedSemanticTransfers(ctx);
    CHECK(ctx.staticDocumentEditTicket().revision == transferRevision + 1);
    CHECK(ctx.staticProject().names.at(0) == transferFunction.name && ctx.staticProject().comments.at(0) == transferFunction.comments[0].text);
    CHECK(ctx.nextStaticProjectEdit(false) && ctx.nextStaticProjectEdit(false)->semanticTransferTransaction);
    CHECK(diff.semanticProposalSelectionCount_ == 1 && diff.semanticProposalSelected_.back());
    CHECK(diff.semanticTransferStatus_.find("4 applied") != std::string::npos && diff.semanticTransferStatus_.find("1 rejected") != std::string::npos);
    CHECK(ctx.replayStaticProjectEdit(ctx.staticDocumentEditTicket(), false).applied());
    CHECK(SerializeProject(ctx.staticProject()) == beforeTransfer);
    selectTransfers();
    CHECK(ctx.editStaticAnnotations(ctx.staticDocumentEditTicket(), SetDocumentComment{ImageVA{80}, "newer UI edit"}, "newer").applied());
    diff.applySelectedSemanticTransfers(ctx);
    CHECK(diff.semanticProposalSelectionCount_ == proposals.size());
    CHECK(diff.semanticTransferStatus_.find("revision changed") != std::string::npos);
    CHECK(ctx.replayStaticProjectEdit(ctx.staticDocumentEditTicket(), false).applied());
    selectTransfers(); diff.semanticTransferSource_.retire(); diff.applySelectedSemanticTransfers(ctx);
    CHECK(diff.semanticProposalSelectionCount_ == proposals.size() && diff.semanticTransferStatus_.find("retired") != std::string::npos);
    CHECK(SerializeProject(ctx.staticProject()) == beforeTransfer);
    diff.invalidateComparison();
    CHECK(diff.semanticFilterDirty_ && !diff.computed_ && !diff.semanticComputed_);

    // Actual byte-pane rendering retains complete rows at narrow widths, stacks
    // the source containers, and places them side by side again when widened.
    CHECK(diff.left_.loadRaw(path, 0));
    CHECK(diff.right_.loadRaw(path, 0));
    diff.selectedLeftPath_ = diff.selectedRightPath_ = path;
    diff.computed_ = true;
    diff.semanticMode_ = false;
    auto paintBytes = [&](bool log = false) {
        featureFrame([&] {
            if (log) ImGui::LogToBuffer();
            diff.render(ctx);
            if (log) {
                logged = ImGui::GetCurrentContext()->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        }, size);
        CHECK(ImGui::GetCurrentContext()->ErrorCountCurrentFrame == 0);
    };
    paintBytes(); paintBytes(); paintBytes();
    auto* leftPane = activeWindow("/Lcont_");
    auto* rightPane = activeWindow("/Rcont_");
    CHECK(leftPane && rightPane);
    if (leftPane && rightPane) CHECK(rightPane->Pos.y >= leftPane->Pos.y + leftPane->Size.y);
    auto* leftHex = activeWindow("/Lhex_");
    auto* rightHex = activeWindow("/Rhex_");
    CHECK(leftHex && (leftHex->Flags & ImGuiWindowFlags_HorizontalScrollbar));
    CHECK(rightHex && (rightHex->Flags & ImGuiWindowFlags_HorizontalScrollbar));
    size = ImVec2(1400.0f * scale, 850.0f * scale);
    paintBytes(); paintBytes();
    leftPane = activeWindow("/Lcont_");
    rightPane = activeWindow("/Rcont_");
    CHECK(leftPane && rightPane);
    if (leftPane && rightPane) CHECK(rightPane->Pos.x >= leftPane->Pos.x + leftPane->Size.x);
    {
        // Matching pristine hashes must not substitute both sides: retain the
        // original disk baseline and only capture the explicit FILE candidate.
        BinaryDiffTab ownedDiff;
        ownedDiff.selectedLeftPath_ = ownedDiff.selectedRightPath_ = path;
        // Capture real fixture-file metadata independently. Calling the tab's
        // private static helper through the legacy private/public harness would
        // require another access-mangled linker alias unrelated to this behavior.
        const auto nativePath = std::filesystem::u8path(path);
        HANDLE fixtureFile = CreateFileW(nativePath.c_str(), FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        CHECK(fixtureFile != INVALID_HANDLE_VALUE);
        BY_HANDLE_FILE_INFORMATION fileInfo{};
        bool fileKnown = false;
        if (fixtureFile != INVALID_HANDLE_VALUE) {
            fileKnown = GetFileInformationByHandle(fixtureFile, &fileInfo) != FALSE;
            CHECK(CloseHandle(fixtureFile) != FALSE);
        }
        CHECK(fileKnown);
        ownedDiff.leftIdentity_ = {
            (uint64_t{fileInfo.nFileSizeHigh} << 32) | fileInfo.nFileSizeLow,
            (uint64_t{fileInfo.ftLastWriteTime.dwHighDateTime} << 32) | fileInfo.ftLastWriteTime.dwLowDateTime,
            (uint64_t{fileInfo.nFileIndexHigh} << 32) | fileInfo.nFileIndexLow,
            fileInfo.dwVolumeSerialNumber, fileKnown};
        ownedDiff.rightIdentity_ = ownedDiff.leftIdentity_;
        ownedDiff.semanticMode_ = true; ownedDiff.semanticTransferTargetSide_ = 2;
        const uint8_t activePatch = 0x90;
        CHECK(ctx.writeStaticImage(0, &activePatch, 1) == 1);
        const auto captured = ctx.staticDocumentEditTicket();
        const auto capturedConfig = ctx.staticDecoderConfig();
        const auto capturedBytes = ctx.staticBinary().ownedBytes();
        ownedDiff.computeDiff(&ctx);
        const uint8_t changedAgain = static_cast<uint8_t>((*capturedBytes)[1] ^ 0xFF);
        CHECK(ctx.writeStaticImage(1, &changedAgain, 1) == 1);
        bool completed = false;
        for (int attempt = 0; attempt < 2000; ++attempt) {
            {
                std::lock_guard lock(ownedDiff.workerMutex_);
                if (ownedDiff.readyResult_) {
                    const auto& ready = *ownedDiff.readyResult_;
                    CHECK(ready.error.empty());
                    CHECK(ready.leftBinary.bytes() == diff.left_.bytes());
                    CHECK(ready.rightBinary.bytes() == *capturedBytes);
                    CHECK(ready.leftBinary.bytes() != ready.rightBinary.bytes());
                    CHECK(!ready.leftImage.image());
                    CHECK(ready.rightImage.matches(captured, capturedConfig));
                    CHECK(!ready.rightImage.matches(ctx.staticDocumentEditTicket(), ctx.staticDecoderConfig()));
                    CHECK(ready.semanticWarning.find("Candidate uses the captured active FILE") != std::string::npos);
                    completed = true;
                }
            }
            if (completed) break;
            Sleep(2);
        }
        CHECK(completed);
    }

    // Patched/rebuilt sections use different file offsets. Selecting the pair
    // must inspect its aligned bytes and translate the same relative change
    // into a separate file offset on each side of the ASM panel.
    const uint8_t changed = 0x90;
    CHECK(diff.right_.writeImage(0x201, &changed, 1) == 1);
    const std::vector<DiffSectionInput> baseline{{".text", 0x1000, 0x100, 32}};
    const std::vector<DiffSectionInput> candidate{{".text", 0x2000, 0x200, 32}, {".patch", 0x3000, 0x300, 16}};
    SectionDiffResult sectionResult;
    CHECK(CompareSectionBytes(diff.left_.bytes(), diff.right_.bytes(), baseline, candidate, sectionResult));
    diff.secDiffs_ = std::move(sectionResult.sections);
    diff.secTotalDiff_ = static_cast<size_t>(sectionResult.totalDiff);
    diff.secUnmatched_ = sectionResult.unmatched;
    diff.sectionAware_ = true;
    featureFrame([&] { diff.selectSection(0); diff.render(ctx); }, size);
    paintBytes(); paintBytes(true);
    CHECK(diff.selectedSection_ == 0 && diff.curRegion_ == 0);
    CHECK(diff.visibleRegions().size() == 1 && diff.visibleRegions()[0].start == 1);
    CHECK(logged.find("Selected section differences: 1") != std::string::npos);
    CHECK(logged.find("File offset 0x101") != std::string::npos);
    CHECK(logged.find("File offset 0x201") != std::string::npos);
    CHECK(logged.find("candidate only") != std::string::npos);

    // Added section inspection retains the candidate byte range and explicitly
    // renders the missing baseline instead of aliasing unrelated file bytes.
    featureFrame([&] { diff.selectSection(1); diff.render(ctx); }, size);
    paintBytes(); paintBytes(true);
    CHECK(logged.find("Selected section differences: 16") != std::string::npos);
    CHECK(logged.find("no bytes on this side of the change") != std::string::npos);
    CHECK(logged.find("File offset 0x300") != std::string::npos);
    size = ImVec2(560.0f * scale, 850.0f * scale);
    paintBytes(); paintBytes();
    leftPane = activeWindow("/Lcont_");
    rightPane = activeWindow("/Rcont_");
    CHECK(leftPane && rightPane);
    if (leftPane && rightPane) CHECK(rightPane->Pos.y >= leftPane->Pos.y + leftPane->Size.y);
    featureFrame([&] { diff.selectSection(-1); diff.render(ctx); }, size);
    CHECK(diff.selectedSection() == nullptr);
    diff.invalidateComparison();
    CHECK(diff.selectedSection_ == -1 && diff.curRegion_ == -1);
    ImGui::ClearActiveID();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
}
