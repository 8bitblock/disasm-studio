// Production UI lifecycle/navigation checks. Synthetic reports do not attach a target.
static void checkStringTraceWorkbench(const std::string& path) { return ds::DecompilerUiFixtureAccess::checkStringTraceWorkbench(path); }

void ds::DecompilerUiFixtureAccess::checkStringTraceWorkbench(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    Fixture f(path);
    auto& cache = f.ctx.staticAnalysisCache();
    cache.imageRevision = f.ctx.staticBinary().imageRevision();
    cache.analysisEpoch = f.ctx.staticAnalysis().epoch();
    cache.codeData.reset();
    cache.xrefs = std::make_shared<XrefIndex>();
    cache.functions = std::make_shared<const std::vector<FuncResult>>();
    f.tab->xrefIndexSig_ = f.tab->xrefSig(f.ctx);
    auto arm = [&] {
        auto& s = f.tab->stringTrace_;
        s = {};
        s.open = s.pending = true;
        s.requestId = 81;
        s.text = "added!"; s.fileVA = 64; s.sourceVA = 64;
        s.imageSerial = f.tab->investigationImageSerial_;
        s.imageRevision = f.ctx.staticBinary().imageRevision();
        s.epoch = f.ctx.staticAnalysis().epoch();
        s.functionsGeneration = f.tab->functionsGen_;
        s.decoder = f.ctx.staticDecoderConfig();
        s.xrefs = cache.xrefs;
        s.cancellation = std::make_shared<std::atomic<bool>>(false);
    };
    auto report = std::make_shared<StringActionTraceResult>();
    report->valid = true; report->complete = false;
    report->stringVA = 64; report->stringText = "added!";
    report->status = "One candidate; review the evidence path.";
    StringActionTraceCandidate candidate;
    candidate.instructionVA = 0; candidate.functionVA = 0;
    candidate.stringRefVA = kTarget; candidate.instruction = "add dword ptr [rcx], 1";
    candidate.action = "Increment memory"; candidate.evidence = "Memory update on a path to the string reference.";
    candidate.confidence = 0.8f; candidate.suggestedName = "increment_added_candidate";
    candidate.path = {{64, 0, "String"}, {kTarget, 0, "String reference"}, {0, 0, "Candidate update"}};
    report->candidates.push_back(candidate);
    report->limitations.push_back("Static evidence does not establish runtime execution.");
    AnalysisResult delivery; delivery.set<StringActionAnalysisOutput>();
    delivery.kinds = K_StringActionTrace; delivery.epoch = f.ctx.staticAnalysis().epoch();
    delivery.requestId = 81; delivery.as<StringActionAnalysisOutput>().stringActionTrace = report;
    arm();
    auto wrong = delivery; wrong.requestId = 80;
    f.tab->adoptStringActionTraceResult(f.ctx, wrong);
    CHECK(f.tab->stringTrace_.pending && !f.tab->stringTrace_.result);
    wrong = delivery; ++wrong.epoch;
    f.tab->adoptStringActionTraceResult(f.ctx, wrong);
    CHECK(!f.tab->stringTrace_.result);
    ++f.tab->stringTrace_.functionsGeneration;
    f.tab->adoptStringActionTraceResult(f.ctx, delivery);
    CHECK(!f.tab->stringTrace_.result);
    arm(); ++f.tab->stringTrace_.imageRevision;
    f.tab->adoptStringActionTraceResult(f.ctx, delivery);
    CHECK(!f.tab->stringTrace_.result);
    arm();
    f.tab->adoptStringActionTraceResult(f.ctx, delivery);
    CHECK(f.tab->stringTrace_.result == report && !f.tab->stringTrace_.pending);
    std::string text;
    auto paint = [&] {
        frame([&] {
            ImGui::LogToBuffer();
            f.tab->renderStringActionTrace(f.ctx);
            text = GImGui->LogBuffer.c_str();
            ImGui::LogFinish();
        }, "String trace host", ImVec2(1000, 800));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint();
    CHECK(text.find("From clue to behavior") != std::string::npos);
    CHECK(text.find("added!") != std::string::npos);
    CHECK(text.find("Show instruction") != std::string::npos);
    CHECK(text.find("Open Live Assembly") != std::string::npos);
    CHECK(text.find("Name hint") != std::string::npos);
    ImGuiWindow* window = ImGui::FindWindowByName("String action trace");
    CHECK(window != nullptr);
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Show instruction"));
        paint();
        CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0 && !f.tab->cursorLive_ && f.tab->mainView_ == 0);
    }
    // A clue may retain VA zero. AOB preparation is a FILE scanner handoff,
    // never a patch or an invented LIVE pattern, even from the LIVE view.
    Instruction first;
    size_t available = 0;
    const auto* bytes = f.ctx.staticBinary().ptrFromVA(0, available);
    CHECK(bytes && f.ctx.staticDisassembler()->decodeOne(bytes, available, 0, first));
    const std::vector<Instruction> signature{first};
    std::string pattern, error;
    CHECK(f.tab->stringTraceSignature(f.ctx, signature, false, pattern, error));
    CHECK(pattern == "FF C0" && error.empty());
    CHECK(f.tab->stringTraceSignature(f.ctx, signature, true, pattern, error));
    CHECK(pattern == "FF C0");
    f.tab->mainView_ = 4;
    CHECK(f.tab->handoffStringTraceSignature(f.ctx, signature, false));
    CHECK(f.ctx.pendingSignature == "FF C0" && !f.ctx.pendingSignatureLive);
    CHECK(!f.ctx.pendingSignatureTarget.valid() && f.ctx.requestedTab == "Sig Scanner");
    CHECK(SameDocumentResultImage(f.ctx.pendingSignatureOwner,
        MakeDocumentResultIdentity(f.ctx.staticDocumentId(), f.ctx.staticImageGeneration(),
            f.ctx.staticBinary().loaded(), f.ctx.staticBinary().contentHash(),
            f.ctx.staticBinary().imageRevision())));
    CHECK(f.ctx.staticProject().patches.empty());
    f.tab->selVAs_ = {kTarget, kTarget + 2};
    CHECK(f.tab->selectStringTraceInstruction(f.ctx, first));
    CHECK(f.tab->cursorValid_ && !f.tab->cursorLive_ && f.tab->cursorVA_ == 0);
    CHECK(f.tab->selVAs_.empty() && f.tab->listingInstructions_.retainedSelectionInRange(ImageVA{0}, ImageVA{UINT64_MAX}).empty());
    CHECK(f.tab->listingInstructions_.cursorSnapshot() != nullptr);
    CHECK(f.tab->beginStaticInstructionPatch(f.ctx, first.address));
    CHECK(f.tab->patchVA_ == 0 && f.tab->patchLen_ == first.length);
    CHECK(f.tab->patchInstructionRecords_.size() == 1);
    CHECK(f.ctx.staticProject().patches.empty()); // prepare is inert
    f.tab->openPatchPopup_ = false;
    f.tab->closePatchPopup_ = false;
    // Stale/malformed retained bytes cannot replace a prepared handoff.
    auto wrongBytes = signature;
    wrongBytes[0].bytes = "FF C1";
    CHECK(!f.tab->handoffStringTraceSignature(f.ctx, wrongBytes, false));
    CHECK(f.ctx.pendingSignature == "FF C0");
    auto incomplete = signature;
    incomplete[0].bytes = "FF";
    CHECK(!f.tab->stringTraceSignature(f.ctx, incomplete, false, pattern, error));
    CHECK(pattern.empty() && !error.empty());
    auto classified = std::make_shared<CodeDataMap>();
    classified->imageRevision = f.ctx.staticBinary().imageRevision();
    classified->spans.push_back({0, first.length, CodeDataKind::Data});
    f.tab->codeDataMap_ = classified;
    CHECK(!f.tab->stringTraceSignature(f.ctx, signature, false, pattern, error));
    CHECK(!f.tab->selectStringTraceInstruction(f.ctx, first));
    CHECK(pattern.empty() && error.find("classified data") != std::string::npos);
    f.tab->codeDataMap_.reset();
    auto gap = signature;
    gap.push_back(first); gap.back().address = first.length + 2;
    CHECK(!f.tab->stringTraceSignature(f.ctx, gap, false, pattern, error));
    CHECK(pattern.empty() && !error.empty());
    ++f.tab->stringTrace_.imageSerial;
    CHECK(!f.tab->handoffStringTraceSignature(f.ctx, signature, false));
    CHECK(f.ctx.pendingSignature == "FF C0");
    --f.tab->stringTrace_.imageSerial;
    ++f.tab->stringTrace_.imageRevision;
    CHECK(!f.tab->handoffStringTraceSignature(f.ctx, signature, false));
    --f.tab->stringTrace_.imageRevision;
    const auto savedXrefs = cache.xrefs;
    cache.xrefs = std::make_shared<XrefIndex>();
    CHECK(!f.tab->handoffStringTraceSignature(f.ctx, signature, false));
    CHECK(f.ctx.pendingSignature == "FF C0");
    cache.xrefs = savedXrefs;
    f.tab->mainView_ = 0;
    f.tab->stringTrace_.open = true;
    // Navigation leads remain separate from inferred value changes. A zero
    // destination is real when its decoder validity flag is set.
    StringActionTraceLead lead;
    lead.instructionVA = kTarget;
    lead.functionVA = 0;
    lead.instruction = "call 0x0";
    lead.evidence = "Decoder-provided direct destination; effect remains unproved.";
    lead.role = StringActionLeadRole::Call;
    lead.relatedTarget = 0;
    lead.relatedTargetValid = true;
    report->leads.push_back(lead);
    f.tab->stringTrace_.selectedLead = 0;
    f.tab->setStaticCursor(ImageVA{kTarget});
    paint(); paint();
    CHECK(text.find("Calls and conditions") != std::string::npos);
    CHECK(text.find("Follow destination") != std::string::npos);
    CHECK(text.find("Decoder-provided direct destination") != std::string::npos);
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Follow destination"));
        paint();
        CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0 && !f.tab->cursorLive_);
        ImGui::ActivateItemByID(window->GetID("Value changes"));
        paint();
        CHECK(f.tab->stringTrace_.selectedLead == -1);
        CHECK(text.find("Name hint") != std::string::npos);
    }
    // Publication changes retire the report before its address actions are shown.
    cache.xrefs = std::make_shared<XrefIndex>();
    paint();
    CHECK(!f.tab->stringTrace_.result && f.tab->stringTrace_.cancellation->load());
    // A retired address/text cannot be restamped as belonging to a new image by Retry.
    const auto oldOwner = f.tab->stringTrace_.imageSerial;
    const auto oldRequest = f.tab->stringTrace_.requestId;
    ++f.tab->investigationImageSerial_;
    paint();
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Retry trace"));
        paint();
    }
    CHECK(f.tab->stringTrace_.imageSerial == oldOwner && f.tab->stringTrace_.requestId == oldRequest);
    CHECK(!f.tab->stringTrace_.pending && !f.tab->stringTrace_.waiting);
    CHECK(text.find("Select the string again") != std::string::npos);
    --f.tab->investigationImageSerial_;
    // A LIVE string with no matching attachment gives an actionable explanation.
    f.tab->requestStringActionTrace(f.ctx, 64, "added!", true);
    CHECK(f.tab->stringTrace_.open && !f.tab->stringTrace_.pending && !f.tab->stringTrace_.waiting);
    CHECK(f.tab->stringTrace_.status.find("verified mapping") != std::string::npos);
    // Exercise the real worker path with empty, complete reference evidence.
    f.tab->requestStringActionTrace(f.ctx, 64, "added!", false);
    CHECK(f.tab->stringTrace_.pending);
    for (int i = 0; i < 1000 && f.tab->stringTrace_.pending; ++i) {
        AnalysisResult value;
        while (f.ctx.staticAnalysis().tryTakeBulk(value)) f.tab->adoptStringActionTraceResult(f.ctx, value);
        if (f.tab->stringTrace_.pending) Sleep(2);
    }
    CHECK(!f.tab->stringTrace_.pending && f.tab->stringTrace_.result);
    // Instruction clues use the same checked context dispatcher. An address
    // without an instruction origin, or a retired owner, is not a valid seed.
    using Action = BinaryViewTab::ContextAction;
    auto target = f.tab->contextActionTarget(f.ctx, 0, false, true, true);
    CHECK(f.tab->contextualActionAvailable(f.ctx, Action::TraceBehavior, target, error));
    auto invalid = target;
    invalid.instruction = false;
    CHECK(!f.tab->contextualActionAvailable(f.ctx, Action::TraceBehavior, invalid, error));
    invalid = target; ++invalid.imageRevision;
    CHECK(!f.tab->dispatchContextAction(f.ctx, Action::TraceBehavior, invalid));
    invalid = target; invalid.live = true; invalid.liveOwner = {77, 123};
    CHECK(!f.tab->dispatchContextAction(f.ctx, Action::TraceBehavior, invalid));
    frame([&] {
        ImGui::LogToBuffer();
        f.tab->renderContextActionMenu(f.ctx, target, true, true);
        text = GImGui->LogBuffer.c_str();
        ImGui::LogFinish();
    }, "Behavior context actions");
    const auto entry = text.find("Trace behavior from here");
    CHECK(entry != std::string::npos);
    CHECK(entry == std::string::npos || text.find("Trace behavior from here", entry + 1) == std::string::npos);
    CHECK(f.tab->dispatchContextAction(f.ctx, Action::TraceBehavior, target));
    CHECK(f.tab->stringTrace_.instructionSeed && !f.tab->stringTrace_.sourceLive);
    CHECK(f.tab->stringTrace_.fileVA == 0 && f.tab->stringTrace_.sourceVA == 0);
    for (int i = 0; i < 1000 && f.tab->stringTrace_.pending; ++i) {
        AnalysisResult value;
        while (f.ctx.staticAnalysis().tryTakeBulk(value)) f.tab->adoptStringActionTraceResult(f.ctx, value);
        if (f.tab->stringTrace_.pending) Sleep(2);
    }
    CHECK(!f.tab->stringTrace_.pending && f.tab->stringTrace_.result);
    paint(); paint();
    const uint64_t instructionRequest = f.tab->stringTrace_.requestId;
    if (window) {
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(window->GetID("Retry trace"));
        paint();
        CHECK(f.tab->stringTrace_.requestId != instructionRequest);
        CHECK(f.tab->stringTrace_.instructionSeed && f.tab->stringTrace_.sourceVA == 0);
    }
    f.tab->stringTrace_.open = false;
}
