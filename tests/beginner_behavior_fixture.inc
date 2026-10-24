// Production ImGui behavior presentation and metadata invalidation.
#include "ui_capture.h"
static void checkBehaviorSearchWorkbench(const std::string& path) { ds::DecompilerUiFixtureAccess::checkBehaviorSearchWorkbench(path); }

void ds::DecompilerUiFixtureAccess::checkBehaviorSearchWorkbench(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    f.tab->refreshBehaviorMetadata(f.ctx);
    f.tab->functions_ = {{0, "UnrelatedGuess", 4096}};
    f.tab->functions_[0].guessed = true;
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    auto& cache = f.ctx.staticAnalysisCache();
    cache.imageRevision = f.ctx.staticBinary().imageRevision();
    cache.analysisEpoch = f.ctx.staticAnalysis().epoch();
    cache.codeData.reset(); cache.xrefs = std::make_shared<XrefIndex>();
    cache.functions = std::make_shared<const std::vector<FuncResult>>();
    cache.strings = std::make_shared<const std::vector<StrResult>>();
    f.tab->xrefIndexSig_ = f.tab->xrefSig(f.ctx);
    auto arm = [&] {
        auto& state = f.tab->behaviorSearch_; state = {};
        state.pending = true; state.requestId = 52; state.query = "Extra Life";
        state.imageSerial = f.tab->investigationImageSerial_;
        state.imageRevision = f.ctx.staticBinary().imageRevision();
        state.epoch = f.ctx.staticAnalysis().epoch(); state.decoder = f.ctx.staticDecoderConfig();
        state.functionsGeneration = f.tab->functionsGen_; state.typeDigest = f.tab->decompTypeDigest_;
        state.xrefs = cache.xrefs; state.cancellation = std::make_shared<std::atomic<bool>>(false);
        std::snprintf(f.tab->behaviorGuideQuery_, sizeof(f.tab->behaviorGuideQuery_), "Extra Life");
        f.tab->behaviorGuideOpen_ = true;
    };
    auto report = std::make_shared<BehaviorSearchResult>();
    report->query = "Extra Life"; report->matchedStrings = report->verifiedReferences = 1;
    report->complete = true; report->status = "Two operations found.";
    BehaviorSearchCandidate change;
    change.instructionVAValid = change.functionVAValid = true;
    change.instructionVA = change.functionVA = 0;
    change.action = BehaviorSearchAction::Add; change.widthBits = 32;
    change.matchedText = "ExtraLife"; change.instruction = "add [rcx], 1";
    change.pythonPreview = "amount_to_add = 1\nwrite_u32(target_address, stored_value + amount_to_add)";
    change.explanation = "A decoded write after the ExtraLife reference.";
    change.path = {{64, "Matched string"}, {4, "Reference"}, {0, "Stored-value change"}};
    report->candidates.push_back(change);
    auto check = change; check.action = BehaviorSearchAction::Check; check.instructionVA = 8;
    report->candidates.push_back(check);
    AnalysisResult delivery; delivery.kinds = K_BehaviorSearch;
    delivery.epoch = f.ctx.staticAnalysis().epoch(); delivery.requestId = 52;
    delivery.set<BehaviorSearchAnalysisOutput>().behaviorSearch = report;
    arm();
    auto wrong = delivery; wrong.requestId = 51;
    f.tab->adoptBehaviorSearchResult(f.ctx, wrong);
    CHECK(f.tab->behaviorSearch_.pending && !f.tab->behaviorSearch_.result);
    wrong = delivery; ++wrong.epoch; f.tab->adoptBehaviorSearchResult(f.ctx, wrong);
    CHECK(!f.tab->behaviorSearch_.result);
    f.tab->adoptBehaviorSearchResult(f.ctx, delivery);
    CHECK(f.tab->behaviorSearch_.result == report && !f.tab->behaviorSearch_.pending);
    CHECK(f.tab->behaviorCandidateNavigable(f.ctx, report->candidates[0]));
    std::string visible;
    for (const auto size : {ImVec2(600, 720), ImVec2(1280, 900)}) {
        for (int i = 0; i < 3; ++i) frame([&] {
            ImGui::LogToBuffer(); f.tab->renderBehaviorGuide(f.ctx);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Behavior search QA", size);
        CHECK(visible.find("Adds to a stored value") != std::string::npos);
        CHECK(visible.find("Checks a stored value") != std::string::npos);
        CHECK(visible.find("ExtraLife") != std::string::npos);
        CHECK(visible.find("UnrelatedGuess") == std::string::npos);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        char directory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", directory, MAX_PATH)) {
            std::string error;
            CHECK(ds::test::captureUiFrame(std::filesystem::path(directory) /
                (size.x < 1000 ? "search-compact.bmp" : "search-desktop.bmp"), &error));
        }
    }
    f.tab->openBehaviorCandidate(f.ctx, 0);
    CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0 && f.tab->mainView_ == 1 && f.tab->pseudoLang_ == 1);
    CHECK(!f.tab->behaviorGuideOpen_ && f.tab->activeBehaviorCandidate(f.ctx));
    frame([&] {
        ImGui::LogToBuffer(); f.tab->renderBehaviorSearchContext(f.ctx);
        visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
    }, "Behavior explanation QA", ImVec2(600, 500));
    CHECK(visible.find("amount_to_add") != std::string::npos);
    CHECK(visible.find("Why this result?") != std::string::npos);
    CHECK(visible.find("UnrelatedGuess") == std::string::npos);
    // API writers have a precise named-setting explanation, not a fictional
    // zero-width memory field; retain the exact shared helper call selection.
    report->candidates[0].evidenceKind = BehaviorSearchEvidenceKind::NamedRegistryWrite;
    report->candidates[0].action = BehaviorSearchAction::Write;
    report->candidates[0].widthBits = 0;
    report->candidates[0].apiName = "RegSetValueExW";
    report->candidates[0].matchedText = "EnableBackups";
    report->candidates[0].pythonPreview = "setting_name = \"EnableBackups\"\nstatus = RegSetValueExW(registry_key, setting_name, reserved, value_type, value_data_address, value_size)";
    for (const auto size : {ImVec2(600, 500), ImVec2(1280, 700)}) {
        for (int i = 0; i < 3; ++i) frame([&] {
            ImGui::LogToBuffer(); f.tab->renderBehaviorSearchContext(f.ctx);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Named setting writer QA", size);
        CHECK(visible.find("Writes a saved setting") != std::string::npos);
        CHECK(visible.find("runtime success is unknown") != std::string::npos);
        CHECK(visible.find("setting_name") != std::string::npos);
        CHECK(visible.find("0-bit") == std::string::npos && visible.find("read_u0") == std::string::npos);
        char directory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", directory, MAX_PATH)) {
            std::string error;
            CHECK(ds::test::captureUiFrame(std::filesystem::path(directory) /
                (size.x < 1000 ? "named-writer-compact.bmp" : "named-writer-desktop.bmp"), &error));
        }
    }
    report->candidates[0] = change;
    // A new reference publication invalidates even a still-mapped old address.
    cache.xrefs = std::make_shared<XrefIndex>();
    CHECK(!f.tab->behaviorCandidateNavigable(f.ctx, report->candidates[0]));
    f.tab->advanceBehaviorSearch(f.ctx);
    CHECK(!f.tab->behaviorSearch_.result && f.tab->behaviorSearch_.cancellation->load());
    // Enter-to-open accepts the current query only; a delayed older search cannot navigate.
    arm(); f.tab->behaviorSearch_.openBest = true;
    std::snprintf(f.tab->behaviorGuideQuery_, sizeof(f.tab->behaviorGuideQuery_), "Score");
    f.tab->adoptBehaviorSearchResult(f.ctx, delivery);
    CHECK(f.tab->behaviorGuideOpen_);
    arm(); f.tab->behaviorSearch_.openBest = true;
    f.tab->adoptBehaviorSearchResult(f.ctx, delivery);
    CHECK(!f.tab->behaviorGuideOpen_ && f.tab->cursorVA_ == 0);
    ++f.tab->decompTypeDigest_;
    CHECK(!f.tab->activeBehaviorCandidate(f.ctx));
}

static void checkBeginnerBehaviorGuide(const std::string& path) { ds::DecompilerUiFixtureAccess::checkBeginnerBehaviorGuide(path); }

void ds::DecompilerUiFixtureAccess::checkBeginnerBehaviorGuide(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    f.tab->functions_ = {{0, "guide_function", 4096}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);
    f.tab->setStaticCursor(ImageVA{0});
    auto search = [&](const char* query) {
        std::snprintf(f.tab->behaviorGuideQuery_, sizeof(f.tab->behaviorGuideQuery_), "%s", query);
        f.tab->refreshBehaviorMetadata(f.ctx);
        f.tab->refreshBehaviorGuideResults(f.ctx);
    };
    search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_.empty());
    CHECK(f.ctx.staticProject().typeRegistry.empty());
    CHECK(f.tab->decompBehaviors_.empty());

    TypeDefinition scalar; scalar.id = 1; scalar.name = "Counter";
    TypeDefinition counters; counters.id = 2; counters.name = "PlayerCounters";
    counters.kind = TypeKind::Array; counters.targetType = 1; counters.count = 2; counters.sizeBytes = 8;
    TypeDefinition logic; logic.id = 3; logic.name = "GameLogic";
    logic.kind = TypeKind::Structure; logic.sizeBytes = 0x214;
    logic.fields = {{1, "current_player", 1, 0x128}, {2, "zen_charges", 2, 0x20C}};
    TypeDefinition pointer; pointer.id = 4; pointer.name = "GameLogicPtr";
    pointer.kind = TypeKind::Pointer; pointer.targetType = 3; pointer.sizeBytes = 8;
    auto registry = f.ctx.staticProject().typeRegistry;
    auto commitRegistry = [&] { CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{registry}, "authored fixture types").applied()); };
    registry.types = {scalar, counters, logic, pointer};
    TypeBinding binding; binding.id = 1; binding.functionVA = 0;
    binding.kind = TypeBindingKind::RegisterValue; binding.location = "rbx";
    binding.typeId = 4; binding.name = "logic"; binding.definitionVA = 0; binding.definitionValid = true;
    registry.bindings = {binding};
    CHECK(ValidateTypeRegistry(registry));
    commitRegistry();
    const auto savedDigest = TypeRegistryDigest(registry);
    search("zEn BaLl");
    CHECK(f.tab->behaviorGuideResults_.size() == 1);
    if (!f.tab->behaviorGuideResults_.empty()) {
        const auto& match = f.tab->behaviorGuideResults_[0];
        CHECK(match.bindingId == 1 && match.functionVA == 0 && match.sourceVA == 0);
        CHECK(match.fields == "zen_charges" && match.name == "logic (rbx)");
    }
    search("current player");
    CHECK(f.tab->behaviorGuideResults_.size() == 1 && f.tab->behaviorGuideResults_[0].fields == "current_player");
    search("game logic");
    CHECK(f.tab->behaviorGuideResults_.size() == 1);
    search("score");
    CHECK(f.tab->behaviorGuideResults_.empty());
    CHECK(TypeRegistryDigest(registry) == savedDigest && f.tab->decompBehaviors_.empty());

    // Editing authored names retires the search, and the alias only accepts the
    // exact existing charge field. A directly named zen_ball remains searchable.
    registry.types[2].fields[1].name = "not_zen_charges";
    commitRegistry(); search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_.empty());
    registry.types[2].fields.push_back({3, "zen_ball", 1, 0x130});
    commitRegistry(); search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_.size() == 1 && f.tab->behaviorGuideResults_[0].fields == "zen_ball");
    registry.types[2].fields[1].name = "zen_charges";
    commitRegistry(); search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_.size() == 1);
    CHECK(f.tab->behaviorGuideResults_[0].fields == "zen_charges, zen_ball");
    registry.types[2].fields.pop_back(); commitRegistry(); search("Zen Ball");
    // Explicit source zero must not fall back to a nonzero function start.
    registry.bindings[0].functionVA = 8;
    commitRegistry(); search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_[0].sourceVA == 0);
    registry.bindings[0].definitionValid = false;
    commitRegistry(); search("Zen Ball");
    CHECK(f.tab->behaviorGuideResults_[0].sourceVA == 8);
    registry.bindings[0] = binding; commitRegistry(); search("Zen Ball");
    ++f.tab->investigationImageSerial_;
    search("Zen Ball");
    CHECK(f.tab->behaviorGuideImage_ == f.tab->investigationImageSerial_);
    CHECK(f.tab->behaviorGuideResults_.size() == 1 && f.tab->decompBehaviors_.empty());

    std::string visible;
    auto guideWindow = []() -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->Active && std::strstr(window->Name, "Behavior guide QA") &&
                std::strstr(window->Name, "##behavior_guide") && !std::strstr(window->Name, "##behavior_matches")) return window;
        return nullptr;
    };
    ImVec2 size(600, 720);
    auto paint = [&] {
        frame([&] {
            ImGui::LogToBuffer(); f.tab->renderBehaviorGuide(f.ctx);
            visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
        }, "Behavior guide QA", size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    f.tab->behaviorGuideOpen_ = true;
    auto profile = std::make_shared<GameKnowledgeReport>();
    profile->evidence = {
        "The supported layout reads current_player at Logic + 0x128 and a 32-bit per-player zen_charges array at Logic + 0x20C.",
        "Field meanings come from the inspected Peggle helper profile; this scan does not observe gameplay or prove a shot activated."
    };
    f.tab->gameKnowledge_ = profile;
    for (const auto candidate : {ImVec2(600, 720), ImVec2(1280, 900)}) {
        size = candidate; paint(); paint(); paint();
        CHECK(visible.find("1. Search text or a named field") != std::string::npos);
        CHECK(visible.find("2. Open matching code in Python") != std::string::npos);
        CHECK(visible.find("Saved field definitions") != std::string::npos);
        CHECK(visible.find("Fields / Types") != std::string::npos && visible.find("Memory Tools") != std::string::npos);
        CHECK(visible.find("Open Python") != std::string::npos && visible.find("0x0") != std::string::npos);
        auto* guide = guideWindow(); CHECK(guide != nullptr);
        if (guide) {
            if (guide->ScrollMax.x > 2) std::printf("Guide %.0fx%.0f horizontal extent: %.2f\n", size.x, size.y, guide->ScrollMax.x);
            CHECK(guide->ScrollMax.x <= 2); // allow fractional-scale pixel rounding
        }
        CHECK(GImGui->OpenPopupStack.empty());
        char captureDirectory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            std::string error;
            CHECK(ds::test::captureUiFrame(std::filesystem::path(captureDirectory) /
                (size.x < 1000 ? "guide-compact.bmp" : "guide-desktop.bmp"), &error));
            if (!error.empty()) std::printf("Guide capture: %s\n", error.c_str());
        }
    }
    // Evidence from a successful signature scan remains readable in the narrow
    // guide as well. This authored report only checks layout, not recognition.
    size = ImVec2(600, 720);
    paint(); paint();
    if (auto* guide = guideWindow()) {
        guide->StateStorage.SetInt(guide->GetID("Optional known-game field definitions"), 1);
        ImGui::SetScrollY(guide, guide->ScrollMax.y);
    }
    paint(); paint();
    CHECK(visible.find("this scan does not observe gameplay") != std::string::npos);
    if (auto* guide = guideWindow()) CHECK(guide->ScrollMax.x <= 2);
    char profileCaptureDirectory[MAX_PATH]{};
    if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", profileCaptureDirectory, MAX_PATH)) {
        std::string error;
        CHECK(ds::test::captureUiFrame(std::filesystem::path(profileCaptureDirectory) / "guide-profile-compact.bmp", &error));
    }
    f.tab->gameKnowledge_.reset();
    if (auto* guide = guideWindow()) ImGui::SetScrollY(guide, 0);
    size = ImVec2(1280, 900); paint(); paint();
    // Exercise the actual table button; stale or mismatched function ownership
    // must leave the guide open, whereas owned VA zero opens Python explicitly.
    auto activateOpen = [&] {
        auto* guide = guideWindow(); CHECK(guide != nullptr);
        if (!guide) return;
        const ImGuiID tableId = guide->GetID("##behavior_matches");
        auto* table = GImGui->Tables.GetByKey(tableId); CHECK(table != nullptr);
        if (!table) return;
        const int row = 0;
        const ImGuiID rowId = ImHashData(&row, sizeof(row), tableId);
        ImGui::FocusWindow(table->InnerWindow);
        ImGui::ActivateItemByID(ImHashStr("Open Python", 0, rowId));
        paint();
    };
    f.tab->functionsDirty_ = true;
    f.tab->behaviorGuideOpen_ = true;
    CHECK(f.tab->behaviorGuideOpen_);
    activateOpen(); CHECK(f.tab->behaviorGuideOpen_);
    f.tab->functionsDirty_ = false;
    registry.bindings[0].functionVA = 8; commitRegistry(); search("Zen Ball");
    paint(); f.tab->behaviorGuideOpen_ = true; CHECK(f.tab->behaviorGuideOpen_);
    activateOpen(); CHECK(f.tab->behaviorGuideOpen_);
    registry.bindings[0] = binding; commitRegistry(); search("Zen Ball");
    paint();
    f.tab->decompVA_ = 0; f.tab->decompValid_ = true; f.tab->decompPending_ = true;
    f.tab->pseudoLang_ = 0;
    f.tab->behaviorGuideOpen_ = true; CHECK(f.tab->behaviorGuideOpen_);
    activateOpen();
    CHECK(!f.tab->behaviorGuideOpen_ && f.tab->mainView_ == 1 && f.tab->pseudoLang_ == 1);
    CHECK(!f.tab->decompValid_ && !f.tab->decompPending_);
    CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0);
    CHECK(f.tab->decompScrollValid_ && f.tab->decompScrollVA_ == 0);
    CHECK(f.tab->behaviorOpenRequested_);
}
static void checkBeginnerBehavior(const std::string& path) { ds::DecompilerUiFixtureAccess::checkBeginnerBehavior(path); }

void ds::DecompilerUiFixtureAccess::checkBeginnerBehavior(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    f.tab->refreshBehaviorMetadata(f.ctx);
    DecompResult result;
    result.text = "void grant()\n{\n    logic.zen_charges[player] += 1;\n}\n";
    result.lineVA = {0, 0, 0, 0};
    result.lineOrigins = {{}, {}, {0, true, SourceOriginGranularity::Instruction}, {}};
    BehaviorFact effect; effect.functionVA = 0; effect.instructionVA = 0; effect.instructionValid = true;
    effect.fieldId = 17; effect.typeId = 2; effect.bindingId = 4;
    effect.subject = "logic.zen_charges[player]"; effect.value = "1";
    effect.operation = BehaviorFieldOperation::Increase; effect.evidence = "Same-width typed write.";
    result.behaviors.push_back(effect);
    auto read = effect; read.operation = BehaviorFieldOperation::Read; read.instructionVA = 7;
    result.behaviors.push_back(read);
    f.tab->decompVA_ = 0; f.tab->decompValid_ = true;
    f.tab->applyDecompLang(result);
    CHECK(f.tab->decompBehaviors_.size() == 2);
    CHECK(f.tab->decompBehaviorByVA_.count(0) && f.tab->decompBehaviorByVA_.count(7));
    f.tab->pseudoLang_ = 1; f.tab->applyDecompLang(result);
    CHECK(f.tab->decompBehaviors_.size() == 2 && f.tab->decompLineOrigins_[1].valid);
    CHECK(f.tab->decompText_.find("zen_charges") != std::string::npos);
    std::string visible;
    for (const auto size : {ImVec2(600, 500), ImVec2(1280, 800)}) {
        auto paint = [&] {
            frame([&] {
                ImGui::SetNextItemOpen(true, ImGuiCond_Always);
                ImGui::LogToBuffer();
                f.tab->renderBehaviorSummary(f.ctx);
                visible = GImGui->LogBuffer.c_str(); ImGui::LogFinish();
            }, "Beginner behavior", size);
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        };
        paint(); paint();
        CHECK(visible.find("Adds 1 to logic.zen_charges[player]") != std::string::npos);
        CHECK(visible.find("Reads logic.zen_charges[player]") != std::string::npos);
        char captureDirectory[MAX_PATH]{};
        if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
            std::string error;
            const auto capture = std::filesystem::path(captureDirectory) /
                (size.x < 1000 ? "behavior-compact.bmp" : "behavior-desktop.bmp");
            CHECK(ds::test::captureUiFrame(capture, &error));
            if (!error.empty()) std::printf("Behavior capture: %s\n", error.c_str());
        }
        f.tab->behaviorOnlyChanges_ = true;
        paint(); paint();
        CHECK(visible.find("Adds 1 to logic.zen_charges[player]") != std::string::npos);
        CHECK(visible.find("Reads logic.zen_charges[player]") == std::string::npos);
        f.tab->behaviorOnlyChanges_ = false;
    }
    // Unchanged project state retains the cached result; a type edit retires it
    // and any in-flight context so old labels cannot be published again.
    const auto context = f.tab->staticDecompile_.generation();
    f.tab->refreshBehaviorMetadata(f.ctx);
    CHECK(f.tab->decompValid_ && f.tab->staticDecompile_.generation() == context);
    TypeDefinition scalar; scalar.id = 1; scalar.name = "Counter";
    auto registry = f.ctx.staticProject().typeRegistry;
    registry.types.push_back(scalar);
    CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{registry}, "authored fixture types").applied());
    f.tab->refreshBehaviorMetadata(f.ctx);
    CHECK(!f.tab->decompValid_ && f.tab->decompBehaviors_.empty());
    CHECK(f.tab->decompBehaviorByVA_.empty());
    CHECK(f.tab->staticDecompile_.generation() != context);
    // Suggestions belong to the exact image, decoder, epoch and registry.
    auto profile = std::make_shared<GameKnowledgeReport>();
    profile->sourceRevision = f.ctx.staticBinary().imageRevision();
    profile->typeDigest = TypeRegistryDigest(f.ctx.staticProject().typeRegistry);
    f.tab->gameKnowledge_ = profile;
    f.tab->gameKnowledgeImage_ = f.tab->investigationImageSerial_;
    f.tab->gameKnowledgeEpoch_ = f.ctx.staticAnalysis().epoch();
    f.tab->gameKnowledgeDecoder_ = f.ctx.staticDecoderConfig();
    f.tab->refreshBehaviorMetadata(f.ctx);
    CHECK(f.tab->gameKnowledge_ != nullptr);
    ++f.tab->gameKnowledgeEpoch_;
    f.tab->refreshBehaviorMetadata(f.ctx);
    CHECK(!f.tab->gameKnowledge_ && !f.tab->gameKnowledgePending_);
    f.tab->typeBindingDirty_ = true;
    CHECK(f.tab->hasUnsavedTypeDraft());
    std::string transitionError;
    CHECK(!f.tab->prepareDocumentTransition(f.ctx, true, transitionError));
    f.tab->discardTypeDraft(f.ctx);
    CHECK(!f.tab->hasUnsavedTypeDraft());
    char captureDirectory[MAX_PATH]{};
    if (GetEnvironmentVariableA("DS_BEGINNER_CAPTURE_DIR", captureDirectory, MAX_PATH)) {
        // Authored metadata exercises the actual editor; it is not a claim that
        // this raw test image is a game or that a target process was inspected.
        TypeDefinition pointer; pointer.id = 2; pointer.name = "CounterPtr";
        pointer.kind = TypeKind::Pointer; pointer.targetType = 1; pointer.sizeBytes = 8;
        registry.types.push_back(pointer);
        CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{registry}, "authored fixture pointer").applied());
        f.tab->typeDraft_ = pointer;
        f.tab->typeDraftImage_ = f.tab->investigationImageSerial_;
        f.tab->typeBindingDraft_.id = 1; f.tab->typeBindingDraft_.functionVA = 0;
        f.tab->typeBindingDraft_.kind = TypeBindingKind::RegisterValue;
        f.tab->typeBindingDraft_.name = "counter"; f.tab->typeBindingDraft_.location = "rbx";
        f.tab->typeBindingDraft_.typeId = 2;
        f.tab->typeBindingDirty_ = true;
        for (const auto size : {ImVec2(600, 720), ImVec2(1280, 900)}) {
            for (int i = 0; i < 3; ++i) frame([&] {
                if (ImGui::BeginTabBar("##type_capture")) {
                    f.tab->renderTypeWorkbench(f.ctx);
                    ImGui::EndTabBar();
                }
            }, "Types and value bindings - authored fixture", size);
            std::string error;
            CHECK(ds::test::captureUiFrame(std::filesystem::path(captureDirectory) /
                (size.x < 1000 ? "bindings-compact.bmp" : "bindings-desktop.bmp"), &error));
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        }
        f.tab->discardTypeDraft(f.ctx);
    }
    checkBeginnerBehaviorGuide(path);
    checkBehaviorSearchWorkbench(path);
}
