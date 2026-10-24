// Production-object Guided pseudocode contracts. Decoded fixture instructions
// are static FILE input; this never attaches to or executes another process.
#include "ui_capture.h"
#include "Core/DataFlowPresentation.h"
#include <atomic>

class GuidedSymbolBackend final : public ISymbolServiceBackend {
public:
    explicit GuidedSymbolBackend(std::shared_ptr<std::atomic<int>> revision)
        : revision_(std::move(revision)) {}
    void configure(const SymbolResolverOptions&) override {}
    void reset() override {}
    bool useLive(void*) override { return true; }
    bool useBinary(const std::string&, uint64_t) override { return true; }
    void ensureModule(const SymbolModuleSpec&) override {}
    bool resolve(uint64_t, std::string&, uint64_t&) override { return false; }
    bool resolveDetailed(uint64_t address, SymbolRecord& result) override {
        result.found = true;
        result.queryAddress = result.symbolAddress = address;
        result.name = address == kTarget ? "guided_first" : "guided_second";
        result.prototype = "int " + result.name + "(int argument_" +
            std::to_string(revision_->load()) + ")";
        return true;
    }
    bool addressOf(const std::string&, uint64_t&) override { return false; }
private:
    std::shared_ptr<std::atomic<int>> revision_;
};

static void checkDecompilerGuidedWorkbench(const std::string& path) { return ds::DecompilerUiFixtureAccess::checkDecompilerGuidedWorkbench(path); }

void ds::DecompilerUiFixtureAccess::checkDecompilerGuidedWorkbench(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();

    // Repeated independent register lifetimes also give the real source and
    // assembly controls enough rows to exercise narrow scrolling.
    std::vector<uint8_t> instructions;
    for (size_t i = 0; i < 8; ++i) {
        const uint8_t update[] = {0x8B, 0x01, 0x83, 0xC0, 0x64, 0x89, 0x02};
        instructions.insert(instructions.end(), std::begin(update), std::end(update));
    }
    instructions.push_back(0xC3);
    const std::string guidedPath = path + ".guided.raw";
    {
        std::vector<uint8_t> image(128 * 4096, 0xCC);
        std::copy(instructions.begin(), instructions.end(), image.begin() + kTarget);
        std::ofstream output(guidedPath, std::ios::binary);
        output.write(reinterpret_cast<const char*>(image.data()), image.size());
        CHECK(output.good());
    }
    Fixture f(guidedPath);

    CHECK(f.ctx.staticProject().hash == f.ctx.staticBinary().contentHash());
    f.tab->functions_ = {{kTarget, "guided_value_fixture", static_cast<uint32_t>(instructions.size())}};
    ++f.tab->functionsGen_;
    f.tab->funcIndexDirty_ = true;
    StaticDecompileUiFixtureAccess::ownership(*f.tab,f.ctx,true);
    const ControlFlowGraph graph = BuildCFG(instructions.data(), instructions.size(),
                                             kTarget, *f.ctx.staticDisassembler(), 2000);
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    options.representation = DecompileRepresentationLevel::High;
    options.nameFor = [](uint64_t address) {
        return address == kTarget ? std::string("guided_value_fixture") : std::string{};
    };
    const DecompResult original = DecompileWithMap(graph, options);
    CHECK(original.complete && !original.instructions.empty());
    CHECK(!original.tokenRanges.empty() && original.normalizedIR);

    auto install = [&](const DecompResult& result) {
        f.tab->refreshDecompileBindings(f.ctx, kTarget);
        f.tab->decompVA_ = kTarget;
        f.tab->decompValid_ = true;
        f.tab->decompPending_ = false;
        StaticDecompileUiFixtureAccess::seed(*f.tab,f.ctx,kTarget, StaticDecompileUiFixtureAccess::context(*f.tab,false), result);
        f.tab->setDecompContent(result);
    };
    install(original);
    // Every allocating text/source/index field is prepared before publication.
    // Persistent refusal cannot expose a mixed old/new source-map bundle.
    size_t displayPreparationFaults=0;bool displayPreparationCompleted=false;
    for(ptrdiff_t fault=0;fault<2048;++fault) {
        DecompResult prepared=original;
        const auto serial=f.tab->decompDisplaySerial_;
        const auto* lines=f.tab->decompLines_.data();
        const auto* origins=f.tab->decompLineOrigins_.data();
        const auto* tokens=f.tab->decompLineTokenBegin_.data();
        bool published=false;
        metadataAllocationFailure=fault;metadataAllocationPersistent=true;
        try {f.tab->setDecompContent(std::move(prepared));published=true;}catch(const std::bad_alloc&){}
        metadataAllocationFailure=-1;metadataAllocationPersistent=false;
        if(published){displayPreparationCompleted=true;break;}
        ++displayPreparationFaults;
        CHECK(f.tab->decompDisplaySerial_==serial&&f.tab->decompText_==original.text);
        CHECK(f.tab->decompLines_.data()==lines&&f.tab->decompLineOrigins_.data()==origins&&
              f.tab->decompLineTokenBegin_.data()==tokens);
    }
    CHECK(displayPreparationFaults>5&&displayPreparationCompleted);
    std::printf("Static display preparation: %zu allocation refusal positions checked\n",displayPreparationFaults);
    install(original);
    f.tab->requestFunctionDecompile(f.ctx,UINT64_MAX,1,1,false);
    CHECK(!f.tab->decompValid_&&!f.tab->decompPending_&&f.tab->decompText_.empty()&&
          f.tab->staticDecompile_.state()==StaticDecompileState::Unowned);
    install(original);f.tab->staticDecompile_.retireNames();
    metadataAllocationFailure=0;metadataAllocationPersistent=true;
    f.tab->requestFunctionDecompile(f.ctx,kTarget,static_cast<uint32_t>(instructions.size()),instructions.size(),false);
    metadataAllocationFailure=-1;metadataAllocationPersistent=false;
    CHECK(!f.tab->decompValid_&&!f.tab->decompPending_&&f.tab->decompText_.empty()&&
          f.tab->staticDecompile_.state()==StaticDecompileState::Failed);
    install(original);
    const auto eligible = std::find_if(original.values.begin(), original.values.end(),
        [](const DecompileValueInfo& value) { return value.aliasEligible && value.storage.storage == "rax"; });
    CHECK(eligible != original.values.end());
    if (eligible == original.values.end()) return;
    const uint32_t valueId = eligible->id;
    const ValueAnnotationAnchor anchor = eligible->anchor;
    CHECK(std::any_of(original.tokenRanges.begin(), original.tokenRanges.end(),
        [valueId](const DecompileTokenRange& token) {
            return std::any_of(token.values.begin(), token.values.end(),
                [valueId](const DecompileTokenValueBinding& binding) { return binding.valueId == valueId; });
        }));

    auto controls = [&] {
        frame([&] { f.tab->renderDecompileGuidedControls(f.ctx); },
              "Guided decompiler controls", ImVec2(420, 200));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    f.ctx.decompilerGuided = false;
    f.ctx.workbenchPrefsDirty = false;
    const uint64_t epoch = f.ctx.staticAnalysis().epoch();
    const uint64_t context = f.tab->staticDecompile_.generation();
    const uint32_t pending = f.ctx.staticAnalysis().pendingKinds();
    const auto* ir = f.tab->decompDisplay_.normalizedIR.get();
    controls(); controls();
    ImGuiWindow* toolbar = ImGui::FindWindowByName("Guided decompiler controls");
    CHECK(toolbar != nullptr);
    if (toolbar) {
        ImGui::FocusWindow(toolbar);
        ImGui::ActivateItemByID(toolbar->GetID("Guided##decompile_guided"));
        controls();
        CHECK(f.ctx.decompilerGuided && f.ctx.workbenchPrefsDirty);
        CHECK(f.ctx.staticAnalysis().epoch() == epoch && f.ctx.staticAnalysis().pendingKinds() == pending);
        CHECK(f.tab->staticDecompile_.generation() == context && f.tab->decompDisplay_.normalizedIR.get() == ir);
    }

    auto source = [&](ImVec2 size = ImVec2(720, 500)) {
        frame([&] { f.tab->renderDecompileSource(f.ctx, true); }, "Guided source fixture", size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto assembly = [&](ImVec2 size = ImVec2(720, 500)) {
        frame([&] { f.tab->renderDecompileAssembly(f.ctx); }, "Guided assembly fixture", size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto guidance = [&] {
        frame([&] { f.tab->renderDecompileGuidance(f.ctx); },
              "Guided evidence fixture", ImVec2(360, 600));
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    f.tab->selectDecompileValue(f.ctx, valueId);
    CHECK(f.tab->decompSelectedValue_ == valueId);
    CHECK(!f.tab->decompHighlightOrigins_.empty());
    guidance(); guidance();

    // Native source-row activation selects every contributing instruction,
    // including the load folded into the addition/store expression.
    size_t mergedLine = original.lineOriginSets.size();
    for (size_t i = 0; i < original.lineOriginSets.size(); ++i)
        if (original.lineOriginSets[i].size() > 1) { mergedLine = i; break; }
    CHECK(mergedLine < original.lineOriginSets.size());
    source(); source();
    ImGuiWindow* sourceWindow = ImGui::FindWindowByName("Guided source fixture");
    if (sourceWindow && mergedLine < original.lineOriginSets.size()) {
        const int line = static_cast<int>(mergedLine);
        // General output has additional owned declarations. Bring this exact
        // statement into the visible clipper range before activating its item.
        f.tab->decompScrollLine_=line;
        source();source();
        const ImGuiID seed = ImHashData(&line, sizeof(line), sourceWindow->IDStack.back());
        ImGui::FocusWindow(sourceWindow);
        ImGui::ActivateItemByID(ImHashStr("##source_line", 0, seed));
        source();
        CHECK(f.tab->decompSelectedLine_ == line);
        CHECK(f.tab->decompSelectedValue_ == 0); // keyboard activation selects the whole statement
        for (const SourceOrigin& origin : original.lineOriginSets[mergedLine])
            if (origin.valid)
                CHECK(std::find(f.tab->decompHighlightOrigins_.begin(),
                                f.tab->decompHighlightOrigins_.end(), origin.va) !=
                      f.tab->decompHighlightOrigins_.end());
    }
    assembly(); assembly();
    ImGuiWindow* assemblyWindow = nullptr;
    for (ImGuiWindow* window : GImGui->Windows)
        if (window->LastFrameActive == ImGui::GetFrameCount() &&
            std::strstr(window->Name, "Guided assembly fixture/") &&
            std::strstr(window->Name, "##decasm")) assemblyWindow = window;
    CHECK(assemblyWindow != nullptr);
    if (assemblyWindow && !original.instructions.empty()) {
        const int index = 1;
        const ImGuiID seed = ImHashData(&index, sizeof(index), assemblyWindow->IDStack.back());
        ImGui::FocusWindow(assemblyWindow);
        ImGui::ActivateItemByID(ImHashStr("##guided_asm_row", 0, seed));
        assembly();
        CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == original.instructions[index].address);
        CHECK(f.tab->decompSelectedLine_ >= 0);
    }

    // Rendering and scrolling consume retained results without scheduling a
    // decode request or replacing the worker's instruction/IR snapshots.
    const Instruction* retained = f.tab->decompDisplay_.instructions.data();
    for (int i = 0; i < 8; ++i) {
        source(ImVec2(320, 140));
        assembly(ImVec2(320, 140));
        if (sourceWindow) ImGui::SetScrollY(sourceWindow, i % 2 ? 0 : sourceWindow->ScrollMax.y);
        if (assemblyWindow) ImGui::SetScrollY(assemblyWindow, i % 2 ? 0 : assemblyWindow->ScrollMax.y);
        CHECK(f.tab->decompDisplay_.instructions.data() == retained);
        CHECK(f.tab->decompDisplay_.normalizedIR.get() == ir);
        CHECK(f.ctx.staticAnalysis().epoch() == epoch && f.ctx.staticAnalysis().pendingKinds() == pending);
    }

    // A retained child result cannot borrow a different active document's
    // fresh edit ticket, even when its numeric image/project counters match.
    f.tab->saveProjectState(f.ctx);CHECK(f.ctx.saveProject());install(original);
    const auto sourceId=f.ctx.staticDocumentId();
    const auto sourceGeneration=f.ctx.staticImageGeneration();
    const auto sourceRevision=f.ctx.staticDocumentEditTicket().revision;
    const std::string otherPath=path+".guided-other.raw";
    {std::vector<uint8_t> image(128*4096,0xCC);image[0]=0x90;
     std::copy(instructions.begin(),instructions.end(),image.begin()+kTarget);
     std::ofstream output(otherPath,std::ios::binary);output.write(reinterpret_cast<const char*>(image.data()),image.size());}
    CHECK(f.ctx.beginRawLoadPath(otherPath,0,Arch::X64,0,{},{}));
    bool otherLoaded=false;
    for(int attempt=0;attempt<1000;++attempt){const auto result=f.ctx.pollBinaryLoad();if(result.completed){otherLoaded=result.success;break;}Sleep(2);}
    CHECK(otherLoaded&&f.ctx.applyPendingDocumentCommand().success);
    CHECK(f.ctx.staticDocumentId()!=sourceId);
    for(int attempt=0;attempt<8&&f.ctx.staticImageGeneration()<sourceGeneration;++attempt)CHECK(installFixtureProject(f.ctx,nullptr));
    for(int attempt=0;attempt<8&&f.ctx.staticDocumentEditTicket().revision<sourceRevision;++attempt)CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),SetDocumentNotes{"equal-counter fixture "+std::to_string(attempt),{}},"match revision").applied());
    CHECK(f.ctx.staticImageGeneration()==sourceGeneration&&f.ctx.staticDocumentEditTicket().revision==sourceRevision);
    const auto otherBefore=SerializeProject(f.ctx.staticProject());
    CHECK(!f.tab->saveDecompileValueName(f.ctx,valueId,"wrong_document"));
    CHECK(SerializeProject(f.ctx.staticProject())==otherBefore&&f.tab->decompValueNameStatus_.find("different document")!=std::string::npos);
    CHECK(f.ctx.queueActivateStaticDocument(sourceId)&&f.ctx.applyPendingDocumentCommand().success);
    install(original);

    // A byte edit need not replace the image generation or metadata revision.
    // Captured decompiler byte ownership must still refuse the old fingerprint.
    auto& valueOwner=AppContextFixtureAccess::active(f.ctx);
    const auto imageGeneration=f.ctx.staticImageGeneration();const uint8_t changed=0x90,restoredByte=0xCC;
    CHECK(valueOwner.writeImage(64,&changed,1)==1&&f.ctx.staticImageGeneration()==imageGeneration);
    const auto beforeByteRefusal=SerializeProject(f.ctx.staticProject());
    CHECK(!f.tab->saveDecompileValueName(f.ctx,valueId,"old_bytes"));
    CHECK(SerializeProject(f.ctx.staticProject())==beforeByteRefusal&&!f.tab->decompValid_&&f.tab->decompDisplay_.values.empty()&&f.tab->decompLines_.empty());
    CHECK(valueOwner.writeImage(64,&restoredByte,1)==1);install(original);

    // Same-architecture decoder replacement must not let the old fingerprint
    // borrow a fresh project ticket before the normal renderer reset.
    const DecoderConfig originalDecoder=f.ctx.staticDecoderConfig();
    DecoderConfig changedDecoder=originalDecoder;
    changedDecoder.engine=originalDecoder.engine==Engine::Zydis?Engine::Capstone:Engine::Zydis;
    const auto decoderImageRevision=f.ctx.staticBinary().imageRevision();
    CHECK(valueOwner.setDecoderConfiguration(changedDecoder));
    CHECK(f.ctx.staticImageGeneration()==imageGeneration&&f.ctx.staticBinary().imageRevision()==decoderImageRevision);
    const auto decoderBefore=SerializeProject(f.ctx.staticProject());
    CHECK(!f.tab->saveDecompileValueName(f.ctx,valueId,"old_decoder"));
    CHECK(SerializeProject(f.ctx.staticProject())==decoderBefore&&!f.tab->decompValid_&&f.tab->decompDisplay_.values.empty());
    CHECK(valueOwner.setDecoderConfiguration(originalDecoder));install(original);

    changedDecoder=originalDecoder;changedDecoder.features.armV8=!changedDecoder.features.armV8;
    CHECK(valueOwner.setDecoderConfiguration(changedDecoder));
    const auto beforeDecoderRefresh=f.tab->staticDecompile_.generation();
    f.tab->refreshDecompileBindings(f.ctx,kTarget);
    CHECK(f.tab->staticDecompile_.generation()!=beforeDecoderRefresh&&!f.tab->decompValid_&&
          f.tab->decompDisplay_.values.empty()&&f.tab->staticDecompile_.metadata().owner.decoder==changedDecoder);
    CHECK(valueOwner.setDecoderConfiguration(originalDecoder));install(original);

    // Measure the complete producer before sweeping each allocation. Retained
    // substitution evidence adds per-origin payloads to the preview/result
    // copies; the former fixed 8,192 cap stopped before current preparation
    // completed (11,599 allocations with the pinned MSVC toolset).
    f.ctx.clearStaticProjectHistory();const auto measureBefore=SerializeProject(f.ctx.staticProject());
    const std::string allocationSafeName="allocation_safe_value";
    constexpr ptrdiff_t measurementBudget = 1'000'000;
    metadataAllocationFailure = measurementBudget;
    const bool measuredAcceptance = f.tab->saveDecompileValueName(f.ctx, valueId, allocationSafeName);
    const ptrdiff_t producerAllocations = measurementBudget - metadataAllocationFailure;
    metadataAllocationFailure = -1;
    std::printf("Scoped value producer measured: %td allocations, accepted=%d\n", producerAllocations, measuredAcceptance);
    CHECK(measuredAcceptance && producerAllocations > 25 && producerAllocations < measurementBudget);
    if (!measuredAcceptance) return;
    CHECK(f.tab->undoProjectEdit(f.ctx, false));
    install(original); f.ctx.clearStaticProjectHistory();
    CHECK(SerializeProject(f.ctx.staticProject()) == measureBefore);
    const auto faultBefore=SerializeProject(f.ctx.staticProject());
    const auto faultRevision=valueOwner.revision();size_t refusalCount=0;bool accepted=false;
    // Arm every measured producer allocation. The first complete preparation
    // leaves the next allocation armed through commit and display retirement.
    for(ptrdiff_t point=0;point<=producerAllocations&&!accepted;++point) {
        metadataAllocationFailure=point;const bool result=f.tab->saveDecompileValueName(f.ctx,valueId,allocationSafeName);
        const auto remaining=metadataAllocationFailure;metadataAllocationFailure=-1;
        if(!result){++refusalCount;CHECK(remaining==-1&&SerializeProject(f.ctx.staticProject())==faultBefore&&valueOwner.revision()==faultRevision&&valueOwner.projectUndoCount()==0);}
        else {accepted=true;CHECK(remaining==0&&valueOwner.revision()==faultRevision+1&&valueOwner.projectUndoCount()==1);}
    }
    CHECK(accepted&&refusalCount>25&&refusalCount<=static_cast<size_t>(producerAllocations));
    CHECK(!f.tab->decompValid_&&f.tab->decompDisplay_.values.empty()&&f.tab->decompDisplay_.tokenRanges.empty()&&
        !f.tab->decompDisplay_.normalizedIR&&f.tab->decompLines_.empty()&&f.tab->decompLineTokenBegin_.empty());
    CHECK(!f.tab->saveDecompileValueName(f.ctx,valueId,"retired_action"));
    CHECK(f.tab->undoProjectEdit(f.ctx,false)&&f.ctx.staticProject().valueAnnotations.empty());
    install(original);f.tab->decompDisplay_.outputTokensOwned=true;metadataAllocationFailure=0;f.tab->retireStaticDecompilation();
    CHECK(metadataAllocationFailure==0);metadataAllocationFailure=-1;
    CHECK(!f.tab->decompDisplay_.outputTokensOwned);
    CHECK(f.tab->decompDisplay_.text.empty()&&f.tab->decompDisplay_.registerNames.empty()&&f.tab->decompAssemblyExplanations_.empty());
    std::printf("Scoped value names: exact document/bytes/decoder and allocation-free publication passed (%zu preparation refusals)\n",refusalCount);

    // Invalid names never become analyst metadata. A valid acceptance invalidates
    // stale display generations before the newly bound result is installed.
    install(original);
    CHECK(!f.tab->saveDecompileValueName(f.ctx, valueId, "health + 100"));
    CHECK(f.ctx.staticProject().valueAnnotations.empty());
    const uint64_t beforeConflict = f.tab->staticDecompile_.generation();
    CHECK(!f.tab->saveDecompileValueName(f.ctx, valueId, "guided_value_fixture"));
    CHECK(f.ctx.staticProject().valueAnnotations.empty());
    CHECK(f.tab->staticDecompile_.generation() == beforeConflict && f.tab->decompValid_);

    // A formerly accepted name may later collide with symbol/prototype text.
    // Preserve it as inactive instead of claiming a matching anchor applied it.
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),SetDocumentValueAnnotation{anchor,"guided_value_fixture"},"saved inactive alias").applied());
    f.ctx.notifyDocumentProjectEdited();
    install(original);
    guidance();
    CHECK(f.tab->decompInactiveAnnotationIndices_.size() == 1);
    if (!f.tab->decompInactiveAnnotationIndices_.empty())
        CHECK(f.tab->decompInactiveAnnotationIndices_.front() == 0);
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),SetDocumentValueAnnotation{anchor,{}},"reset inactive alias").applied());
    f.ctx.notifyDocumentProjectEdited();
    install(original);
    const uint64_t beforeSave = f.tab->staticDecompile_.generation();
    CHECK(f.tab->saveDecompileValueName(f.ctx, valueId, "health"));
    CHECK(f.ctx.staticProject().valueAnnotations.size() == 1);
    CHECK(f.ctx.projectDirty());
    CHECK(f.tab->staticDecompile_.generation() != beforeSave && !f.tab->decompValid_);
    const auto savedRevision = f.ctx.staticDocumentEditTicket().revision;
    CHECK(f.tab->undoProjectEdit(f.ctx, false));
    CHECK(f.ctx.staticProject().valueAnnotations.empty());
    CHECK(f.ctx.staticDocumentEditTicket().revision == savedRevision + 1);
    CHECK(f.tab->undoProjectEdit(f.ctx, true));
    CHECK(f.ctx.staticProject().valueAnnotations.size() == 1);
    ProjectState restored;
    CHECK(DeserializeProject(SerializeProject(f.ctx.staticProject()), restored));
    CHECK(restored.valueAnnotations.size() == 1 && restored.valueAnnotations[0].anchor == anchor);
    if (!restored.valueAnnotations.empty()) CHECK(restored.valueAnnotations[0].name == "health");
    auto bindings = std::make_shared<DecompileBindingContext>();
    bindings->annotations = restored.valueAnnotations;
    options.bindings = bindings;
    const DecompResult named = DecompileWithMap(graph, options);
    CHECK(std::any_of(named.values.begin(), named.values.end(), [&](const auto& value) {
        return value.anchor == anchor && value.analystNamed && value.displayName == "health";
    }));
    install(named);
    CHECK(f.tab->saveDecompileValueName(f.ctx, valueId, ""));
    CHECK(f.ctx.staticProject().valueAnnotations.empty());
    install(original);

    // Analyzer refusal is respected both by the native disabled action and by
    // the action method, so an ambiguous value cannot acquire a global alias.
    DecompResult ambiguous = original;
    for (auto& value : ambiguous.values) if (value.id == valueId) value.aliasEligible = false;
    install(ambiguous);
    f.tab->selectDecompileValue(f.ctx, valueId);
    CHECK(!f.tab->saveDecompileValueName(f.ctx, valueId, "gold"));
    guidance(); guidance();
    ImGuiWindow* evidence = ImGui::FindWindowByName("Guided evidence fixture");
    if (evidence) {
        ImGui::FocusWindow(evidence);
        ImGui::ActivateItemByID(evidence->GetID("Save name"));
        guidance();
    }
    CHECK(f.ctx.staticProject().valueAnnotations.empty());
    CHECK(!f.tab->saveDecompileValueName(f.ctx, UINT32_MAX, "gold"));

    // Late enclosing-scope incompleteness must refuse save even when an older
    // producer left an individual value marked eligible.
    DecompResult incomplete = original;
    incomplete.complete = false;
    incomplete.incompleteReason = "ownership discovery was truncated";
    install(incomplete);
    CHECK(!f.tab->saveDecompileValueName(f.ctx, valueId, "gold"));
    CHECK(f.ctx.staticProject().valueAnnotations.empty());

    // Function-specific PDB prototypes differ during ordinary navigation; they
    // must not be mistaken for a metadata edit to the previous function.
    auto symbolRevision = std::make_shared<std::atomic<int>>(1);
    f.tab->symbols_.cancelAndWaitIdle();
    std::destroy_at(&f.tab->symbols_);
    std::construct_at(&f.tab->symbols_, SymbolServiceLimits{},
        SymbolServiceBackendFactory([symbolRevision] {
            return std::make_unique<GuidedSymbolBackend>(symbolRevision);
        }));
    f.tab->symbols_.useBinary(guidedPath, 0);
    f.tab->symbolContextValid_ = true;
    f.tab->symbolContextLive_ = false;
    auto awaitSymbols = [&](uint64_t address) {
        SymbolRecord record;
        SymbolLookupState state = SymbolLookupState::Pending;
        for (int attempt = 0; attempt < 1000 && state == SymbolLookupState::Pending; ++attempt) {
            state = f.tab->symbols_.lookupAddress(address, record, true);
            if (state == SymbolLookupState::Pending) Sleep(1);
        }
        CHECK(state == SymbolLookupState::Found);
    };
    const uint64_t secondFunction = kTarget + 0x100;
    awaitSymbols(kTarget);
    awaitSymbols(secondFunction);
    install(original);
    const uint64_t navigationContext = StaticDecompileUiFixtureAccess::context(*f.tab,false);
    f.tab->refreshDecompileBindings(f.ctx, secondFunction);
    CHECK(StaticDecompileUiFixtureAccess::context(*f.tab,false) == navigationContext);
    StaticDecompileUiFixtureAccess::seed(*f.tab,f.ctx,secondFunction, navigationContext, original);
    f.tab->refreshDecompileBindings(f.ctx, kTarget);
    CHECK(StaticDecompileUiFixtureAccess::context(*f.tab,false) == navigationContext);
    CHECK(StaticDecompileUiFixtureAccess::cached(*f.tab,kTarget, navigationContext) != nullptr);
    CHECK(StaticDecompileUiFixtureAccess::cached(*f.tab,secondFunction, navigationContext) != nullptr);

    // Replacing the provider's metadata for that same function must retire the
    // old worker generation and cache, even after visiting another function.
    f.tab->refreshDecompileBindings(f.ctx, secondFunction);
    f.tab->symbols_.reset();
    symbolRevision->store(2);
    f.tab->symbols_.useBinary(guidedPath, 0);
    awaitSymbols(kTarget);
    f.tab->refreshDecompileBindings(f.ctx, kTarget);
    CHECK(StaticDecompileUiFixtureAccess::context(*f.tab,false) != navigationContext);
    CHECK(!f.tab->decompValid_ && StaticDecompileUiFixtureAccess::cache(*f.tab).empty());

    // A global analyst edit also invalidates cached functions when navigation
    // first reaches a function whose local fingerprint has never been seen.
    install(original);
    const uint64_t beforeGlobalEdit = StaticDecompileUiFixtureAccess::context(*f.tab,false);
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),SetDocumentValueAnnotation{anchor,"health_updated"},"global alias edit").applied());
    f.ctx.notifyDocumentProjectEdited();
    f.tab->refreshDecompileBindings(f.ctx, secondFunction + 0x100);
    CHECK(StaticDecompileUiFixtureAccess::context(*f.tab,false) != beforeGlobalEdit);
    CHECK(!f.tab->decompValid_ && StaticDecompileUiFixtureAccess::cache(*f.tab).empty());

    // Exercise the real decoder seam even when optional captures are disabled:
    // RET has no explicit decoded operand, but consumes this ABI return value.
    const uint8_t returningUpdate[] = {0x8B, 0x01, 0x83, 0xC0, 0x64, 0x89, 0x02, 0xC3};
    const ControlFlowGraph returningGraph = BuildCFG(returningUpdate, sizeof(returningUpdate),
        kTarget, *f.ctx.staticDisassembler(), 2000);
    DecompileOptions returningOptions;
    returningOptions.target = {Arch::X64, DecompileABI::Win64};
    returningOptions.representation = DecompileRepresentationLevel::High;
    DecompResult returning = DecompileWithMap(returningGraph, returningOptions);
    CHECK(returning.complete);
    const auto returnValue = std::find_if(returning.values.begin(), returning.values.end(),
        [](const auto& value) { return value.aliasEligible && value.storage.storage == "rax"; });
    CHECK(returnValue != returning.values.end());
    if (returnValue != returning.values.end()) {
        const uint32_t returnId = returnValue->id;
        const ValueAnnotation returnName{returnValue->anchor, "health"};
        CHECK(ApplyDecompileValueAnnotations(returning, {returnName}));
        auto checkNamedReturn = [&](const DecompResult& result) {
            const size_t statement = result.text.find("return health");
            CHECK(statement != std::string::npos);
            if (statement == std::string::npos) return;
            const size_t nameOffset = statement + std::strlen("return ");
            const auto token = std::find_if(result.tokenRanges.begin(), result.tokenRanges.end(),
                [nameOffset](const auto& candidate) {
                    return candidate.byteOffset == nameOffset && candidate.byteLength == std::strlen("health");
                });
            CHECK(token != result.tokenRanges.end());
            if (token != result.tokenRanges.end()) {
                CHECK(token->values.size() == 1);
                if (token->values.size() == 1)
                    CHECK(token->values.front().valueId == returnId && token->values.front().reads);
            }
        };
        checkNamedReturn(returning);
        checkNamedReturn(DecompileToPython(returning));
    }

    // Exercise the strict output contract through the actual language, source,
    // selection and guidance consumers. No target execution or saved edit occurs.
    {
        const uint8_t scalar[]={0x48,0x89,0xc8,0x48,0x83,0xc0,5,0xc3};
        auto scalarGraph=BuildCFG(scalar,sizeof(scalar),kTarget,*f.ctx.staticDisassembler(),2000);
        DecompileOptions scalarOptions;
        scalarOptions.target={Arch::X64,DecompileABI::Win64};
        scalarOptions.representation=DecompileRepresentationLevel::Low;
        auto prototype=std::make_shared<FunctionPrototype>();
        CHECK(ParseFunctionPrototype("uint64_t owned_output(uint64_t input)",*prototype));
        scalarOptions.prototype=prototype;
        auto owned=DecompileWithMap(scalarGraph,scalarOptions);
        CHECK(owned.presentation&&owned.outputTokensOwned&&owned.normalizedIR);
        const auto value=std::find_if(owned.values.begin(),owned.values.end(),[](const auto& item){return item.aliasEligible;});
        CHECK(value!=owned.values.end());
        if(value!=owned.values.end()) {
            const auto id=value->id;
            CHECK(ApplyDecompileValueAnnotations(owned,{{value->anchor,"owned_scalar"}}));
            auto poisoned=owned;poisoned.text="invalid C display text";poisoned.tokenRanges.clear();
            const auto expected=DecompileToPython(owned);
            const int language=f.tab->pseudoLang_;
            const bool beautify=f.tab->pseudoBeautify_;
            f.tab->pseudoBeautify_=false;
            for(int python=0;python<2;++python) {
                f.tab->pseudoLang_=python;
                f.tab->applyDecompLang(python?poisoned:owned);
                CHECK(f.tab->decompDisplay_.outputTokensOwned);
                CHECK(f.tab->decompDisplay_.text==(python?expected.text:owned.text));
                CHECK(std::any_of(f.tab->decompDisplay_.tokenRanges.begin(),f.tab->decompDisplay_.tokenRanges.end(),
                    [id](const auto& token){return std::any_of(token.values.begin(),token.values.end(),
                        [id](const auto& binding){return binding.valueId==id&&binding.irValue;});}));
                f.tab->selectDecompileValue(f.ctx,id);source();guidance();
                CHECK(f.tab->decompSelectedValue_==id&&!f.tab->decompHighlightOrigins_.empty());
            }
            f.tab->pseudoLang_=language;
            f.tab->pseudoBeautify_=beautify;
        }
        metadataAllocationFailure=0;f.tab->retireStaticDecompilation();
        CHECK(metadataAllocationFailure==0);metadataAllocationFailure=-1;
        CHECK(!f.tab->decompDisplay_.outputTokensOwned&&!f.tab->decompDisplay_.presentation&&
              !f.tab->decompDisplay_.generalPresentation);

        // Project a real general model through the same display path. Retirement
        // must release the model even when the next allocation would fail.
        std::weak_ptr<const DataFlowGeneralPresentation> retiredGeneral;
        {
            scalarOptions.representation=DecompileRepresentationLevel::High;
            DecompResult general;
            DecompileOutputStatus status;
            CHECK(TryDecompileGeneralWithMap(scalarGraph,scalarOptions,general,status));
            CHECK(general.generalPresentation&&general.outputTokensOwned);
            general.complete=false;
            general.incompleteReason="retirement fixture incomplete input";
            PrependDecompileWarning(general);
            CHECK(general.incompleteWarningPresent);
            retiredGeneral=general.generalPresentation;
            const int language=f.tab->pseudoLang_;
            for(int python=0;python<2;++python) {
                f.tab->pseudoLang_=python;
                f.tab->applyDecompLang(general);
                CHECK(f.tab->decompDisplay_.generalPresentation==general.generalPresentation);
                CHECK(f.tab->decompDisplay_.incompleteWarningPresent);
                CHECK(f.tab->decompDisplay_.text.find(python?"# WARNING: incomplete decompilation: retirement fixture incomplete input":"// WARNING: incomplete decompilation: retirement fixture incomplete input")==0);
                CHECK(f.tab->decompDisplay_.outputTokensOwned&&!f.tab->decompDisplay_.tokenRanges.empty());
                CHECK(f.tab->decompDisplay_.language==(python?DecompileLanguage::Python:DecompileLanguage::C));
            }
            f.tab->pseudoLang_=language;
        }
        CHECK(!retiredGeneral.expired());
        metadataAllocationFailure=0;f.tab->retireStaticDecompilation();
        CHECK(metadataAllocationFailure==0);metadataAllocationFailure=-1;
        CHECK(retiredGeneral.expired());
        CHECK(!f.tab->decompDisplay_.outputTokensOwned&&!f.tab->decompDisplay_.generalPresentation);
        CHECK(!f.tab->decompDisplay_.incompleteWarningPresent);
    }

    // Retain complete model objects through the real byte-bounded LRU without
    // rendering large text. The byte budget must evict before the entry cap.
    StaticDecompileUiFixtureAccess::cache(*f.tab).clear();
    const uint64_t memoryContext = StaticDecompileUiFixtureAccess::context(*f.tab,false);
    constexpr size_t cacheByteLimit = 32u * 1024u * 1024u;
    {
        DecompResult large;
        large.text.assign(5u * 1024u * 1024u, 'x');
        for (uint64_t i = 0; i < 8; ++i)
            StaticDecompileUiFixtureAccess::seed(*f.tab,f.ctx,kTarget + 0x2000 + i * 0x100, memoryContext, large);
    }
    size_t retainedBytes = 0;
    for (const auto& item : StaticDecompileUiFixtureAccess::cache(*f.tab))
        retainedBytes += EstimateDecompileResultBytes(item.value->result);
    CHECK(retainedBytes <= cacheByteLimit);
    CHECK(!StaticDecompileUiFixtureAccess::cache(*f.tab).empty() && StaticDecompileUiFixtureAccess::cache(*f.tab).size() < 8);
    CHECK(StaticDecompileUiFixtureAccess::cache(*f.tab).size() <= 16);
    const size_t beforeOversized = StaticDecompileUiFixtureAccess::cache(*f.tab).size();
    const uint64_t oversizedVA = kTarget + 0x4000;
    {
        DecompResult oversized;
        oversized.text.assign(33u * 1024u * 1024u, 'x');
        CHECK(EstimateDecompileResultBytes(oversized) > cacheByteLimit);
        StaticDecompileUiFixtureAccess::seed(*f.tab,f.ctx,oversizedVA, memoryContext, oversized);
    }
    CHECK(StaticDecompileUiFixtureAccess::cache(*f.tab).size() == beforeOversized);
    CHECK(StaticDecompileUiFixtureAccess::cached(*f.tab,oversizedVA, memoryContext) == nullptr);
    StaticDecompileUiFixtureAccess::cache(*f.tab).clear();
    ImGui::ClearActiveID();
}

// Optional native DX11 visual evidence. Called after the normal assertions and
// font-matrix cases so loading the production atlas does not alter earlier
// default-font fixtures. No capture is attempted unless explicitly requested.
static void captureDecompilerGuidedWorkbench(const std::string& path) { return ds::DecompilerUiFixtureAccess::captureDecompilerGuidedWorkbench(path); }

void ds::DecompilerUiFixtureAccess::captureDecompilerGuidedWorkbench(const std::string& path) {
    char directory[2048]{};
    const DWORD length = GetEnvironmentVariableA("DS_GUIDED_CAPTURE_DIR", directory,
                                                  static_cast<DWORD>(sizeof(directory)));
    if (!length) return;
    CHECK(length < sizeof(directory));
    if (length >= sizeof(directory)) return;
    const auto previousTheme = theme::CurrentTheme();
    const auto previousDensity = theme::CurrentDensity();
    const float previousScale = theme::UiScale();
    const uint8_t code[] = {0x8B, 0x01, 0x83, 0xC0, 0x64, 0x89, 0x02, 0xC3};
    const std::string fixturePath = path + ".authored-guided-capture.raw";
    {
        std::vector<uint8_t> image(128 * 4096, 0xCC);
        std::copy(std::begin(code), std::end(code), image.begin() + kTarget);
        std::ofstream output(fixturePath, std::ios::binary);
        output.write(reinterpret_cast<const char*>(image.data()), image.size());
        CHECK(output.good());
    }
    Fixture f(fixturePath);

    CHECK(f.ctx.staticProject().hash == f.ctx.staticBinary().contentHash());
    f.ctx.decompilerGuided = true;
    f.tab->functions_ = {{kTarget, "authored_health_update", sizeof(code)}};
    ++f.tab->functionsGen_;
    f.tab->funcIndexDirty_ = true;
    StaticDecompileUiFixtureAccess::ownership(*f.tab,f.ctx,true);
    const ControlFlowGraph graph = BuildCFG(code, sizeof(code), kTarget,
                                             *f.ctx.staticDisassembler(), 2000);
    DecompileOptions options;
    options.target = {Arch::X64, DecompileABI::Win64};
    options.representation = DecompileRepresentationLevel::High;
    options.nameFor = [](uint64_t address) {
        return address == kTarget ? std::string("authored_health_update") : std::string{};
    };
    DecompResult named = DecompileWithMap(graph, options);
    CHECK(named.complete && !named.instructions.empty());
    const auto selected = std::find_if(named.values.begin(), named.values.end(), [](const auto& value) {
        return value.aliasEligible && value.storage.storage == "rax";
    });
    CHECK(selected != named.values.end());
    if (selected == named.values.end()) return;
    const ValueAnnotation annotation{selected->anchor, "health"};
    CHECK(ApplyDecompileValueAnnotations(named, {annotation}));
    CHECK(f.ctx.editStaticAnalystMetadata(f.ctx.staticDocumentEditTicket(),SetDocumentValueAnnotation{annotation.anchor,annotation.name},"authored alias").applied());
    f.tab->refreshDecompileBindings(f.ctx, kTarget);

    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGuiIO& io = ImGui::GetIO();
    io.ClearInputKeys(); io.ClearInputMouse();
    io.AddMousePosEvent(-FLT_MAX, -FLT_MAX);
    theme::SetUiScale(0.9f);
    theme::SetDensity(theme::Density::Compact);
    ui::LoadFonts(theme::UiScale());
    unsigned char* pixels = nullptr;
    int width = 0, height = 0;
    io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    CHECK(pixels && width > 0 && height > 0);

    auto install = [&](bool python) {
        f.tab->pseudoLang_ = python ? 1 : 0;
        f.tab->decompVA_ = kTarget;
        f.tab->decompValid_ = true;
        f.tab->decompPending_ = false;
        f.tab->setDecompContent(python ? DecompileToPython(named) : named);
        const auto value = std::find_if(f.tab->decompDisplay_.values.begin(),
            f.tab->decompDisplay_.values.end(), [&](const auto& candidate) {
                return candidate.anchor == annotation.anchor && candidate.analystNamed &&
                       candidate.displayName == "health";
            });
        CHECK(value != f.tab->decompDisplay_.values.end());
        if (value != f.tab->decompDisplay_.values.end())
            f.tab->selectDecompileValue(f.ctx, value->id);
        f.tab->setStaticCursor(ds::ImageVA{kTarget + 2});
    };
    auto capture = [&](const std::string& name, ImVec2 size, bool python, bool inspector) {
        install(python);
        auto paint = [&] {
            frame([&] {
                ImGui::TextUnformatted("Authored Guided decompiler fixture");
                ImGui::TextDisabled("FILE / authored_health_update / %s / analyst label: health",
                                    python ? "Python pseudocode" : "C pseudocode");
                f.tab->renderDecompileGuidedControls(f.ctx);
                ImGui::Separator();
                const ImVec2 available = ImGui::GetContentRegionAvail();
                const float gap = ImGui::GetStyle().ItemSpacing.x;
                auto source = [&](float paneWidth) {
                    ImGui::BeginChild("##capture_guided_source", ImVec2(paneWidth, available.y),
                                      ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
                    ImGui::TextDisabled("Pseudocode / selected value and its sources");
                    ImGui::Separator();
                    ui::PushMono();
                    f.tab->renderDecompileSource(f.ctx, true);
                    ui::PopMono();
                    ImGui::EndChild();
                };
                auto assembly = [&](float paneWidth) {
                    ImGui::BeginChild("##capture_guided_assembly", ImVec2(paneWidth, available.y),
                                      ImGuiChildFlags_Borders);
                    ImGui::TextDisabled("Assembly / instruction facts");
                    f.tab->renderDecompileAssembly(f.ctx);
                    ImGui::EndChild();
                };
                auto evidence = [&](float paneWidth) {
                    ImGui::BeginChild("##capture_guided_evidence", ImVec2(paneWidth, available.y),
                                      ImGuiChildFlags_Borders);
                    f.tab->renderDecompileGuidance(f.ctx);
                    ImGui::EndChild();
                };
                if (size.x >= 1200) {
                    const float contentWidth = available.x - 2 * gap;
                    source(contentWidth * 0.40f);
                    ImGui::SameLine(); assembly(contentWidth * 0.35f);
                    ImGui::SameLine(); evidence(0);
                } else if (inspector) {
                    evidence((available.x - gap) * 0.55f);
                    ImGui::SameLine(); source(0);
                } else {
                    source((available.x - gap) * 0.55f);
                    ImGui::SameLine(); assembly(0);
                }
            }, "Authored Guided workbench capture", size);
            CHECK(GImGui->ErrorCountCurrentFrame == 0);
        };
        for (int pass = 0; pass < 3; ++pass) paint();
        std::string error;
        const auto output = std::filesystem::path(directory) / (name + ".bmp");
        const bool saved = ds::test::captureUiFrame(output, &error);
        CHECK(saved);
        std::printf("Guided capture %s: %s\n", name.c_str(), saved ? output.string().c_str() : error.c_str());
    };
    for (const auto palette : {theme::ThemeId::Light, theme::ThemeId::Midnight}) {
        theme::ApplyTheme(palette);
        const std::string prefix = palette == theme::ThemeId::Light ? "guided-light-" : "guided-midnight-";
        capture(prefix + "wide", ImVec2(1440, 900), false, false);
        capture(prefix + "compact-code", ImVec2(1000, 720), false, false);
        capture(prefix + "compact-evidence", ImVec2(1000, 720), false, true);
        capture(prefix + "python-wide", ImVec2(1440, 900), true, false);
    }
    theme::SetUiScale(previousScale);
    theme::SetDensity(previousDensity);
    theme::ApplyTheme(previousTheme);
    ui::LoadFonts(previousScale);
    io.Fonts->GetTexDataAsRGBA32(&pixels, &width, &height);
    ImGui::ClearActiveID();
}
