// Actual Cortex rendering over a retained synthetic report. No target executes
// and no worker is started; result identity still follows the production path.
static void checkCortexDocumentReuse(const std::string& basePath) { ds::CortexUiFixtureAccess::checkCortexDocumentReuse(basePath); }

void ds::CortexUiFixtureAccess::checkCortexDocumentReuse(const std::string& basePath) {
    const int failuresBefore = failures;
    const std::string path = basePath + ".cortex-snapshot";
    std::vector<uint8_t> image(256, 0);
    image[0] = 0xC3; // one RET keeps worker annotation and CFG work bounded
    const char diskText[] = "original disk phrase";
    std::copy_n(diskText, sizeof(diskText), image.begin() + 64);
    { std::ofstream file(path, std::ios::binary);
      file.write(reinterpret_cast<const char*>(image.data()), image.size()); }
    AppContext ctx;
    featureLoadRaw(ctx, path);
    auto installCache = [&] {
        auto& cache = ctx.staticAnalysisCache();
        cache.clear();
        cache.imageRevision = ctx.staticBinary().imageRevision();
        cache.analysisEpoch = ctx.staticAnalysis().epoch();
        cache.strings = std::make_shared<const std::vector<StrResult>>(
            std::vector<StrResult>{{64, "CACHE_ONLY_STRING", false, false}});
        cache.functions = std::make_shared<const std::vector<FuncResult>>(
            std::vector<FuncResult>{{0, 1, "CACHE_ONLY_FUNCTION", false, {}, false}});
        auto map = std::make_shared<CodeDataMap>();
        map->imageRevision = cache.imageRevision;
        map->spans.push_back({0, 1, CodeDataKind::Code});
        map->spans.push_back({1, 255, CodeDataKind::Data});
        map->scopeDigest = DigestCodeDataScope(map.get());
        cache.codeData = map;
        auto xrefs = std::make_shared<XrefIndex>();
        const auto plan = PlanXrefRanges(ctx.staticBinary(), map.get());
        xrefs->classificationApplied = plan.classificationApplied;
        xrefs->classificationScopeDigest = plan.scopeDigest;
        xrefs->classificationDataBytes = plan.classifiedDataBytes;
        xrefs->toTarget[0x123456] = {0}; // unique marker proves immutable reuse
        xrefs->complete = false;
        xrefs->stopReason = XrefStopReason::ByteBudget;
        cache.xrefs = xrefs;
        cache.crackmeTriage = std::make_shared<const CrackmeTriageReport>();
        const auto overrides = ctx.staticProject().analysisOverrides();
        const DocumentAnalysisProvenance provenance{
            AnalysisIsaSignature(ctx.staticDecoderConfig()), DigestAnalysisOverrides(&overrides), true};
        cache.functionProvenance = cache.codeDataProvenance = provenance;
        cache.xrefProvenance = cache.triageProvenance = provenance;
    };
    auto wait = [&](CortexTab& tab) {
        const ULONGLONG deadline = GetTickCount64() + 20000;
        do {
            tab.pumpAnalysis(ctx);
            if (!tab.analysisRunning()) break;
            Sleep(2);
        } while (GetTickCount64() < deadline);
        tab.pumpAnalysis(ctx);
        CHECK(!tab.analysisRunning());
    };
    auto run = [&](CortexTab& tab) { tab.analyze(ctx); wait(tab); CHECK(tab.analyzed_); };
    installCache();
    CHECK(std::remove(path.c_str()) == 0); // disk reload would now fail
    {
        CortexTab tab; run(tab);
        CHECK(tab.strings_.size() == 1 && tab.strings_[0].text == "CACHE_ONLY_STRING");
        CHECK(tab.funcs_.size() == 1 && tab.funcs_[0].name == "CACHE_ONLY_FUNCTION");
        CHECK(tab.xref_.toTarget.count(0x123456) == 1);
        CHECK(!tab.xref_.complete && tab.xref_.stopReason == XrefStopReason::ByteBudget);
    }
    {
        // An available empty immutable result differs from a missing pass.
        ctx.staticAnalysisCache().strings = std::make_shared<const std::vector<StrResult>>();
        ctx.staticAnalysisCache().functions = std::make_shared<const std::vector<FuncResult>>();
        CortexTab tab; run(tab);
        CHECK(tab.strings_.empty() && tab.funcs_.empty());
    }
    {
        installCache();
        ++ctx.staticAnalysisCache().functionProvenance.decoderSignature;
        ++ctx.staticAnalysisCache().codeDataProvenance.decoderSignature;
        ++ctx.staticAnalysisCache().xrefProvenance.decoderSignature;
        CortexTab tab; run(tab);
        CHECK(std::none_of(tab.funcs_.begin(), tab.funcs_.end(),
            [](const FuncResult& f) { return f.name == "CACHE_ONLY_FUNCTION"; }));
        CHECK(tab.xref_.toTarget.count(0x123456) == 0);
    }
    {
        installCache();
        const auto priorKnowledge = ctx.staticAnalysisCache();
        PjFunctionOverride decision;
        decision.address = 32;
        decision.action = PjFunctionAction::Define;
        CHECK(ctx.editStaticOverrides(ctx.staticDocumentEditTicket(),SetDocumentFunctionOverride{ImageVA{decision.address},decision},"fixture override").applied());
        // Typed edits retire the cache. Restore the immutable old results with
        // only the current owned epoch, so refusal must check the old knowledge
        // digest rather than succeed merely because no cache remains available.
        ctx.staticAnalysisCache() = priorKnowledge;
        ctx.staticAnalysisCache().analysisEpoch = ctx.staticAnalysis().epoch();
        const auto currentOverrides = ctx.staticProject().analysisOverrides();
        CHECK(ctx.staticAnalysisCache().functionProvenance.overrideDigest != DigestAnalysisOverrides(&currentOverrides));
        CortexTab tab; run(tab);
        CHECK(std::none_of(tab.funcs_.begin(), tab.funcs_.end(),
            [](const FuncResult& f) { return f.name == "CACHE_ONLY_FUNCTION"; }));
        CHECK(tab.xref_.toTarget.count(0x123456) == 0);
        CHECK(ctx.editStaticOverrides(ctx.staticDocumentEditTicket(),SetDocumentFunctionOverride{ImageVA{decision.address},std::nullopt},"remove fixture override").applied());
    }
    {
        installCache();
        auto stale = std::make_shared<XrefIndex>(*ctx.staticAnalysisCache().xrefs);
        ++stale->classificationScopeDigest;
        ctx.staticAnalysisCache().xrefs = stale;
        CortexTab tab; run(tab);
        CHECK(tab.funcs_.size() == 1 && tab.funcs_[0].name == "CACHE_ONLY_FUNCTION");
        CHECK(tab.xref_.toTarget.count(0x123456) == 0);
    }
    {
        ctx.staticAnalysisCache().clear();
        const char current[] = "CURRENT_IMAGE_ONLY";
        CHECK(ctx.writeStaticImage(64, reinterpret_cast<const uint8_t*>(current), sizeof(current)) == sizeof(current));
        CortexTab tab; run(tab);
        CHECK(std::any_of(tab.strings_.begin(), tab.strings_.end(),
            [](const StrResult& s) { return s.text == "CURRENT_IMAGE_ONLY"; }));
    }
    {
        installCache();
        CortexTab tab;
        tab.analyze(ctx);
        const uint8_t changed = 0x90;
        CHECK(ctx.writeStaticImage(0, &changed, 1) == 1);
        wait(tab);
        CHECK(!tab.analyzed_); // changed owner revision retires an in-flight clone
    }

    std::printf("Cortex document reuse: %s (%d new failure(s))\n",
        failures == failuresBefore ? "passed" : "FAILED", failures - failuresBefore);
}

static void checkCortexProductionUi(const std::string& path) { ds::CortexUiFixtureAccess::checkCortexProductionUi(path); }

void ds::CortexUiFixtureAccess::checkCortexProductionUi(const std::string& path) {
    checkCortexDocumentReuse(path);
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    AppContext ctx;
    featureLoadRaw(ctx, path);
    CortexTab tab;
    const auto identity = MakeDocumentResultIdentity(ctx.staticDocumentId(),
        ctx.staticImageGeneration(), true, ctx.staticBinary().contentHash(),
        ctx.staticBinary().imageRevision());
    tab.observedIdentity_ = tab.analyzedIdentity_ = identity;
    tab.analyzed_ = true;
    tab.analyzedEngine_ = ctx.staticEngine();
    tab.analyzedArch_ = ctx.staticArch();
    tab.analyzedDecoder_ = ctx.staticDecoderConfig();
    tab.rep_.headline = "Static Cortex fixture";
    tab.rep_.verdict = "This report contains bounded synthetic evidence for UI verification.";
    tab.rep_.facts = {"Raw", "x64", "Entry 0x0"};
    tab.rep_.coverage = "2 function summaries; bounded static analysis.";
    CortexBehavior behavior;
    behavior.title = "Network##literal communication";
    behavior.confidence = 0.75f;
    behavior.explanation = "A network import suggests communication capability.";
    behavior.evidence = "Exact DLL-qualified import evidence";
    behavior.specifics = {"Winsock"};
    behavior.addresses = {0, 16};
    tab.rep_.behaviors.push_back(behavior);
    tab.behSel_ = 0;
    for (size_t i = 0; i < 16384; ++i) {
        CortexFuncBrief function;
        function.address = i * 16;
        function.name = i == 0 ? "Entry##literal" : i == 1 ? "Read Settings" : "helper_" + std::to_string(i);
        function.brief = i == 1 ? "Reads the configuration file" : "General function brief";
        function.basis = "Synthetic static evidence";
        function.guessed = i != 0;
        tab.rep_.functions.push_back(function);
    }
    tab.rep_.highlights.assign(tab.rep_.functions.begin(), tab.rep_.functions.begin() + 2);
    ImVec2 size(1200, 800);
    std::string visibleText;
    auto paint = [&](bool log = false) {
        featureFrame([&] {
            if (log) ImGui::LogToBuffer();
            tab.render(ctx);
            if (log) {
                visibleText = GImGui->LogBuffer.c_str();
                ImGui::LogFinish();
            }
        }, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto settle = [&] { paint(); paint(); paint(); };
    auto windowWith = [](const char* text) -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == GImGui->FrameCount && std::strstr(window->Name, text))
                return window;
        return nullptr;
    };
    auto directPane = [](const char* label) -> ImGuiWindow* {
        ImGuiWindow* host = ImGui::FindWindowByName("Feature UI integration");
        if (!host) return nullptr;
        const ImGuiID childId = host->GetID(label);
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == GImGui->FrameCount &&
                window->ParentWindow == host && window->ChildId == childId)
                return window;
        return nullptr;
    };
    settle();
    paint(true);
    CHECK(tab.analyzed_);
    CHECK(tab.functionRows_.size() == 2);
    CHECK(visibleText.find("Selected evidence") != std::string::npos);
    CHECK(visibleText.find("Exact DLL-qualified import evidence") != std::string::npos);
    CHECK(visibleText.find("0x0") != std::string::npos);
    CHECK(visibleText.find("Network##literal communication") != std::string::npos);
    CHECK(visibleText.find("Entry##literal") != std::string::npos);
    CHECK(visibleText.find("Analysis coverage:") != std::string::npos);
    CHECK(visibleText.find("Static lead") != std::string::npos);
    CHECK(visibleText.find("75%") == std::string::npos);

    // Evidence is actionable, including valid FILE zero.
    ImGuiWindow* evidence = windowWith("cx_evidence");
    CHECK(evidence != nullptr);
    if (evidence) {
        ImGui::FocusWindow(evidence);
        ImGui::ActivateItemByID(evidence->GetID("Copy evidence"));
        paint();
        CHECK(std::string(ImGui::GetClipboardText()).find("Exact DLL-qualified import evidence") != std::string::npos);
        CHECK(std::string(ImGui::GetClipboardText()).find("Winsock") != std::string::npos);
        CHECK(std::string(ImGui::GetClipboardText()).find("FILE:0x0") != std::string::npos);
        const int firstAddress = 0;
        const ImGuiID seed = ImHashData(&firstAddress, sizeof(firstAddress), evidence->IDStack.back());
        ImGui::ActivateItemByID(ImHashStr("0x0", 0, seed));
        paint();
        CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == 0 && !(ctx.requestedGoto.addressSpace() == DocumentAddressSpace::Live));
        CHECK(ctx.requestedTab == "Binary View");
    }

    // All briefs are available without submitting every row to ImGui each frame.
    tab.allFunctions_ = true;
    tab.functionRowsDirty_ = true;
    settle();
    CHECK(tab.functionRows_.size() == 16384);
    CHECK(ImGui::GetDrawData()->TotalVtxCount < 100000);
    const size_t* retainedRows = tab.functionRows_.data();
    paint();
    CHECK(tab.functionRows_.data() == retainedRows && !tab.functionRowsDirty_);
    std::snprintf(tab.functionFilter_, sizeof(tab.functionFilter_), "%s", "\"READ SETTINGS\" 0x10 -helper");
    tab.functionRowsDirty_ = true;
    paint(true);
    CHECK(tab.functionRows_ == std::vector<size_t>{1});
    CHECK(visibleText.find("Read Settings") != std::string::npos);
    std::snprintf(tab.functionFilter_, sizeof(tab.functionFilter_), "%s", "no-such-function");
    tab.functionRowsDirty_ = true;
    paint(true);
    CHECK(tab.functionRows_.empty());
    CHECK(visibleText.find("No matching functions") != std::string::npos);
    ImGuiWindow* functions = windowWith("##empty_state");
    CHECK(functions != nullptr);
    if (functions) {
        ImGui::FocusWindow(functions);
        ImGui::ActivateItemByID(functions->GetID("Clear filter"));
        settle();
        CHECK(tab.functionFilter_[0] == 0 && tab.functionRows_.size() == 16384);
    }

    // Compact layouts expose every destination and preserve manual wide splits.
    tab.behaviorPaneRatio_ = 0.39f;
    tab.chatPaneRatio_ = 0.36f;
    for (const ImVec2 dimensions : {ImVec2(720, 640), ImVec2(1200, 440)}) {
        size = dimensions;
        for (int pane = 0; pane < 3; ++pane) {
            tab.compactPane_ = pane;
            settle();
            CHECK(directPane("cx_compact_content") != nullptr);
            // Table children named cx_behtbl/cx_hitbl remain valid in compact
            // mode; substring lookup must not mistake them for the wide panes.
            CHECK(directPane("cx_beh") == nullptr);
            CHECK(directPane("cx_hi") == nullptr);
            CHECK(tab.behaviorPaneRatio_ == 0.39f && tab.chatPaneRatio_ == 0.36f);
        }
    }

    // The composer rejects whitespace and retains the newest 64 questions.
    size = ImVec2(720, 640);
    tab.compactPane_ = 2;
    tab.chat_.assign(64, {"Older question", "Older answer"});
    auto submit = [&](const char* question) {
        ImGui::ClearActiveID();
        std::snprintf(tab.input_, sizeof(tab.input_), "%s", question);
        tab.focusQuestion_ = true;
        paint(); paint();
        ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, true);
        paint();
        ImGui::GetIO().AddKeyEvent(ImGuiKey_Enter, false);
        paint();
    };
    submit("   ");
    CHECK(tab.chat_.size() == 64 && tab.chat_.back().first == "Older question");
    submit("  what does it do?  ");
    CHECK(tab.chat_.size() == 64 && tab.chat_.back().first == "what does it do?");
    CHECK(tab.input_[0] == 0);
    CHECK(!tab.chat_.back().second.empty());

    // Field answers retain exact clickable instruction locations, including
    // FILE zero, and do not rerun matching for every painted chat row.
    BehaviorFact field;
    field.functionVA = 0; field.instructionVA = 0; field.instructionValid = true;
    field.subject = "logic.zen_ball"; field.value = "1";
    field.operation = BehaviorFieldOperation::Assign;
    tab.behaviorFacts_.facts = {field};
    tab.behaviorFacts_.scope = "One synthetic named field operation.";
    tab.chat_.clear();
    tab.chatBehaviorLinks_.clear();
    submit("what sets zenball?");
    paint(true);
    CHECK(tab.chat_.size() == 1 && tab.chatBehaviorLinks_.size() == 1);
    CHECK(tab.chatBehaviorLinks_[0] == std::vector<size_t>{0});
    CHECK(visibleText.find("Sets logic.zen_ball to 1") != std::string::npos);
    CHECK(visibleText.find("Show FILE:0x0") != std::string::npos);
    if (ImGuiWindow* history = windowWith("cx_chatlog")) {
        const int first = 0;
        const ImGuiID questionSeed = ImHashData(&first, sizeof(first), history->IDStack.back());
        const ImGuiID factSeed = ImHashData(&first, sizeof(first), questionSeed);
        ctx.requestedGoto = {};
        ImGui::FocusWindow(history);
        ImGui::ActivateItemByID(ImHashStr("Show FILE:0x0", 0, factSeed));
        paint();
        CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == 0 && ctx.requestedGoto.addressSpace() == DocumentAddressSpace::File);
    } else CHECK(false);
    // Exact FILE context is consumed without reinterpreting zero as absent.
    // Evidence links keep FILE navigation and retire with their image/decoder.
    tab.chat_.clear();
    CortexQuestionContext instructionContext;
    instructionContext.scope = CortexScope::Instruction;
    instructionContext.address = 0;
    instructionContext.hasAddress = true;
    instructionContext.functionAddress = 0;
    instructionContext.hasFunction = true;
    instructionContext.instructionText = "movzx eax, al";
    instructionContext.instructionExplanation = "Fixture explanation: zero extends an 8-bit source.";
    ctx.askCortex(instructionContext, "Explain this instruction");
    settle(); paint(true);
    CHECK(!ctx.requestedCortexQuestion);
    CHECK(tab.questionScope_ == CortexScope::Instruction);
    CHECK(tab.chat_.size() == 1);
    CHECK(tab.chat_.back().second.find("zero extends") != std::string::npos);
    CHECK(tab.chat_.back().detail.evidence.size() == 1);
    CHECK(tab.chat_.back().detail.evidence.front().address == 0);
    CHECK(visibleText.find("Selected FILE instruction") != std::string::npos);
    ImGuiWindow* chatWindow = windowWith("cx_chatlog");
    CHECK(chatWindow != nullptr);
    if (chatWindow) {
        const int zeroIndex = 0;
        const ImGuiID questionSeed = ImHashData(&zeroIndex, sizeof(zeroIndex), chatWindow->IDStack.back());
        const ImGuiID linkSeed = ImHashData(&zeroIndex, sizeof(zeroIndex), questionSeed);
        ctx.requestedGoto = {};
        ImGui::FocusWindow(chatWindow);
        ImGui::ActivateItemByID(ImHashStr("FILE:0x0", 0, linkSeed));
        paint();
        CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == 0 && ctx.requestedGoto.addressSpace() == DocumentAddressSpace::File);
    }
    submit("Does this instruction read from memory?");
    CHECK(tab.chat_.size() == 2);
    CHECK(tab.chat_.back().detail.context == "Selected FILE instruction");
    CHECK(tab.chat_.back().second.find("zero extends") != std::string::npos);
    ctx.askCortex(instructionContext, "Must reject stale decoder context");
    ctx.cortexContextDecoder.byteOrder = ByteOrder::Big;
    paint();
    CHECK(!ctx.requestedCortexQuestion && !ctx.cortexContextOwner);
    CHECK(tab.questionScope_ == CortexScope::Binary && tab.chat_.size() == 2);
    ctx.askCortex(instructionContext, "Must reject replaced image context");
    ++ctx.cortexContextOwner.imageGeneration;
    paint();
    CHECK(!ctx.requestedCortexQuestion && !ctx.cortexContextOwner);
    CHECK(tab.chat_.size() == 2);

    // A retired selection cannot turn an explicitly local question into the
    // retained whole-binary network finding.
    submit("Does this function use the network?");
    CHECK(tab.chat_.size() == 3);
    CHECK(tab.chat_.back().detail.context == "Selected FILE function");
    CHECK(tab.chat_.back().second.find("No analyzed brief") != std::string::npos);
    CHECK(tab.chat_.back().detail.evidence.empty());

    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light, theme::ThemeId::Axiom}) {
        for (const float scale : {1.0f, 1.5f, 2.0f}) {
            theme::SetUiScale(scale);
            theme::ApplyTheme(palette);
            size = ImVec2(1200.0f * scale, 800.0f * scale);
            settle();
            CHECK(directPane("cx_beh") != nullptr && directPane("cx_hi") != nullptr);
            size = ImVec2(220.0f * scale, 640.0f * scale);
            tab.compactPane_ = 2;
            settle();
            ImGuiWindow* compact = directPane("cx_compact_content");
            CHECK(compact != nullptr);
            if (compact) {
                CHECK(compact->ScrollMax.x <= 1.0f);
                CHECK(compact->ScrollMax.y <= 1.0f);
            }
        }
    }
    theme::SetUiScale(1.0f);
    theme::ApplyTheme(theme::ThemeId::Midnight);

    size = ImVec2(1200, 800);
    settle();
    CHECK(directPane("cx_beh") != nullptr && directPane("cx_hi") != nullptr);
    CHECK(tab.behaviorPaneRatio_ == 0.39f && tab.chatPaneRatio_ == 0.36f);
    // Same image, changed analyst knowledge: stale results are hidden.
    CHECK(ctx.editStaticAnnotations(ctx.staticDocumentEditTicket(),SetDocumentName{ImageVA{0},"Changed analyst name"},"fixture name").applied());
    paint(true);
    CHECK(!tab.analyzed_);
    CHECK(visibleText.find("Ready to analyze") != std::string::npos);
    CHECK(directPane("cx_hi") == nullptr);
    ImGui::ClearActiveID();
    ImGui::ClosePopupsOverWindow(nullptr, false);

    // End-to-end: the real Cortex worker must decode the analyst-bound field;
    // injecting BehaviorReport into the UI alone would miss a broken pipeline.
    {
        const std::string typedPath = path + ".cortex-field.raw";
        const unsigned char code[] = {0xC6, 0x43, 0x08, 0x01, 0xC3}; // mov byte [rbx+8],1; ret
        { std::ofstream file(typedPath, std::ios::binary); file.write(reinterpret_cast<const char*>(code), sizeof(code)); }
        AppContext typedContext;
        featureLoadRaw(typedContext, typedPath);
        auto types = typedContext.staticProject().typeRegistry;
        auto commitTypes = [&] { CHECK(typedContext.editStaticTypes(typedContext.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{types}, "authored types").applied()); };
        TypeDefinition byte; byte.id = 1; byte.name = "u8"; byte.sizeBytes = 1;
        TypeDefinition logic; logic.id = 2; logic.name = "Logic"; logic.kind = TypeKind::Structure; logic.sizeBytes = 16;
        logic.fields.push_back({1, "zen_ball", 1, 8});
        TypeDefinition pointer; pointer.id = 3; pointer.name = "LogicPtr";
        pointer.kind = TypeKind::Pointer; pointer.sizeBytes = 8; pointer.targetType = 2;
        types.types = {byte, logic, pointer};
        TypeBinding binding; binding.id = 1; binding.functionVA = 0;
        binding.kind = TypeBindingKind::RegisterValue; binding.location = "rbx";
        binding.typeId = 3; binding.name = "logic";
        types.bindings.push_back(binding);
        CHECK(ValidateTypeRegistry(types)); commitTypes();
        CortexTab actual;
        featureFrame([&] { actual.render(typedContext); });
        actual.analyze(typedContext);
        const ULONGLONG deadline = GetTickCount64() + 10000;
        while (!actual.analyzed_ && GetTickCount64() < deadline) {
            featureFrame([&] { actual.render(typedContext); });
            Sleep(2);
        }
        CHECK(actual.analyzed_);
        CHECK(actual.behaviorFacts_.analyzedFunctions == 1);
        CHECK(!actual.behaviorFacts_.facts.empty());
        actual.ask(typedContext, "what sets zenball?");
        CHECK(!actual.chat_.empty());
        if (!actual.chat_.empty()) CHECK(actual.chat_.back().second.find("Sets logic.zen_ball to 1") != std::string::npos);
        types.types[1].fields[0].name = "renamed_zen_ball"; commitTypes();
        featureFrame([&] { actual.render(typedContext); });
        CHECK(!actual.analyzed_); // type-name edits retire the old answers
    }
}
