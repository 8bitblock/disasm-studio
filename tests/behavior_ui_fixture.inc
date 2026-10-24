// Production naming publication, ownership and native ImGui action tests.
static void checkBehaviorWorkbench(const std::string& path) { return ds::DebuggerViewUiFixtureAccess::checkBehaviorWorkbench(path); }

void ds::DebuggerViewUiFixtureAccess::checkBehaviorWorkbench(const std::string& path) {
    ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
    Fixture f(path);
    auto& cache = f.ctx.staticAnalysisCache();
    cache.imageRevision = f.ctx.staticBinary().imageRevision(); cache.analysisEpoch = f.ctx.staticAnalysis().epoch();
    cache.codeData.reset(); cache.xrefs = std::make_shared<XrefIndex>();
    cache.functions = std::make_shared<const std::vector<FuncResult>>();
    f.tab->functions_ = {{0,"sub_0",16}, {32,"original_export",16,false,true}, {64,"sub_40",16}};
    f.tab->funcIndexDirty_ = true; ++f.tab->functionsGen_;
    CHECK(f.tab->applyProjectEdit(f.ctx, SetDocumentName{ImageVA{64}, "analyst_name"}, "analyst name"));
    auto arm = [&] {
        f.tab->retireBehaviorGuesses();
        auto& s = f.tab->behavior_; s = {}; s.open = s.pending = true; s.requestId = 93;
        s.imageSerial = f.tab->investigationImageSerial_; s.imageRevision = f.ctx.staticBinary().imageRevision();
        s.epoch = f.ctx.staticAnalysis().epoch(); s.decoder = f.ctx.staticDecoderConfig();
        s.functionsGeneration = f.tab->functionsGen_; s.namesGeneration = f.tab->namesGen_;
        s.typeMetadataRevision = f.ctx.projectRevision;
        s.typeMetadataDigest = f.tab->behaviorTypeMetadataDigest(f.ctx);
        s.xrefs = cache.xrefs; s.cancellation = std::make_shared<std::atomic<bool>>(false);
    };
    auto report = std::make_shared<BehaviorReport>();
    report->valid = report->complete = true; report->status = "Verified field operation with independent subject evidence.";
    FunctionNameCandidate candidate;
    candidate.functionVA = candidate.instructionVA = 0; candidate.suggestedName = "Ball_increment";
    candidate.entity = "Ball"; candidate.evidence = "Read, add one, write the same identified field.";
    candidate.operation = BehaviorOperationKind::Increment; candidate.exactOperation = candidate.complete = true;
    candidate.confidence = 0.9f; candidate.field = {0,"arg0",16,32,{},false,true};
    candidate.path = {{0,0,"Exact increment of the same field"}};
    report->candidates.push_back(candidate);
    auto exported = candidate; exported.functionVA = 32; exported.suggestedName = "Export_increment"; report->candidates.push_back(exported);
    auto analyst = candidate; analyst.functionVA = 64; analyst.suggestedName = "Analyst_increment"; report->candidates.push_back(analyst);
    AnalysisResult delivery; delivery.set<BehaviorAnalysisOutput>(); delivery.kinds = K_Behavior; delivery.epoch = f.ctx.staticAnalysis().epoch();
    delivery.requestId = 93; delivery.as<BehaviorAnalysisOutput>().behavior = report;
    arm(); auto stale = delivery; --stale.requestId;
    f.tab->adoptBehaviorTraceResult(f.ctx, stale);
    CHECK(f.tab->behavior_.pending && !f.tab->behavior_.result);
    f.tab->adoptBehaviorTraceResult(f.ctx, delivery);
    CHECK(f.tab->behavior_.result == report && !f.tab->behavior_.pending);
    CHECK(f.tab->functions_[0].name == "Ball_increment" && f.tab->functions_[0].guessed);
    CHECK(f.tab->symbolFor(f.ctx,0) == "Ball_increment");
    CHECK(f.tab->functions_[1].name == "original_export");
    CHECK(f.tab->symbolFor(f.ctx,64) == "analyst_name");
    CHECK(!f.tab->acceptBehaviorName(f.ctx, exported)); CHECK(!f.tab->acceptBehaviorName(f.ctx, analyst));
    std::string text;
    ImVec2 size(1000,800);
    auto paint = [&] {
        frame([&] { ImGui::LogToBuffer(); f.tab->renderBehaviorDiscovery(f.ctx);
            text = GImGui->LogBuffer.c_str(); ImGui::LogFinish(); }, "Behavior host", size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    paint(); paint();
    CHECK(text.find("Why this name") != std::string::npos && text.find("Ball_increment") != std::string::npos);
    auto activate = [&](const char* label) {
        auto* window = ImGui::FindWindowByName("Discover behavior"); CHECK(window != nullptr);
        if (!window) return;
        auto* tabs = GImGui->TabBars.GetByKey(window->GetID("behavior_steps")); CHECK(tabs != nullptr);
        if (!tabs) return;
        ImGui::FocusWindow(window); ImGui::ActivateItemByID(ImHashStr(label,0,tabs->SelectedTabId)); paint();
    };
    activate("Show function"); CHECK(f.tab->cursorValid_ && f.tab->cursorVA_ == 0 && f.tab->mainView_ == 1);
    activate("Accept name"); CHECK(f.tab->names_.contains(0) && f.tab->names_[0] == "Ball_increment");
    CHECK(f.ctx.projectDirty());
    f.tab->saveProjectState(f.ctx);
    ProjectState saved = f.ctx.staticProject();
    // The isolated persistence profile already separates this fixture from user
    // state. Reopening through the document owner requires the actual image hash.
    saved.hash = f.ctx.staticBinary().contentHash();
    CHECK(SaveProject(saved));
    ProjectState persisted; CHECK(LoadProject(saved.hash,persisted));
    CHECK(persisted.names.contains(0) && persisted.names[0] == "Ball_increment");
    {
        Fixture reopened(path,true,&persisted);
        CHECK(reopened.tab->names_.contains(0) && reopened.tab->names_[0] == "Ball_increment");
        CHECK(!reopened.tab->behavior_.result && reopened.tab->behavior_.observedElements.empty());
    }
    paint(); // metadata generation retires guesses while accepted analyst name survives
    CHECK(!f.tab->behavior_.result && f.tab->names_[0] == "Ball_increment");
    CHECK(f.tab->functions_[0].name == "sub_0" && !f.tab->functions_[0].guessed);
    f.tab->names_.erase(0); arm(); f.tab->adoptBehaviorTraceResult(f.ctx,delivery);
    ++f.tab->investigationImageSerial_;
    paint(); CHECK(!f.tab->behavior_.result && f.tab->behavior_.cancellation->load());
    CHECK(!f.tab->acceptBehaviorName(f.ctx,candidate));
    CHECK(f.tab->functions_[0].name == "sub_0");
    const auto oldId = f.tab->behavior_.requestId;
    auto* window = ImGui::FindWindowByName("Discover behavior");
    if (window) { ImGui::FocusWindow(window); ImGui::ActivateItemByID(window->GetID("Investigate behavior")); paint(); }
    CHECK(f.tab->behavior_.requestId == oldId); // old function cannot be stamped as the new image
    --f.tab->investigationImageSerial_; arm(); f.tab->adoptBehaviorTraceResult(f.ctx,delivery);
    for (ImVec2 viewport : {ImVec2(800,600),ImVec2(1366,800)}) {
        size = viewport; paint(); paint();
        window = ImGui::FindWindowByName("Discover behavior");
        CHECK(window && window->Size.x <= viewport.x && window->Size.y <= viewport.y);
    }
    TypeDefinition changedType;changedType.id=7;changedType.name="ball_counter";changedType.kind=TypeKind::Integer;changedType.sizeBytes=4;
    CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(),UpsertDocumentTypeDefinition{changedType},"fixture type").applied());
    f.ctx.notifyDocumentProjectEdited();paint();
    CHECK(!f.tab->behavior_.result && f.tab->behavior_.appliedGuesses.empty());
    // Retained/default registers must not become a new memory-view request.
    // A successfully captured zero stack pointer is nevertheless a known value.
    window = ImGui::FindWindowByName("Discover behavior");
    auto* tabs = window ? GImGui->TabBars.GetByKey(window->GetID("behavior_steps")) : nullptr;
    CHECK(tabs != nullptr);
    if (tabs) {
        tabs->NextSelectedTabId = ImHashStr("Values and focused traces", 0, tabs->ID);
        paint(); paint();
        DbgSnapshot captured;
        captured.state = DbgState::Paused;
        captured.pid = 7; captured.sessionGeneration = 3;
        captured.activeTid = captured.tid = 11;
        captured.controlEpoch = 5; captured.stopGeneration = 9;
        captured.regs.rsp = 0;
        f.tab->frameSnap_ = &captured;
        auto openValues = [&] {
            f.ctx.requestedMemory = {}; f.ctx.requestedTab.clear();
            activate("Find or narrow a value");
            CHECK(f.ctx.requestedTab == "Memory Tools");
        };
        openValues(); CHECK(!f.ctx.requestedMemory.pending);
        captured.registersValid = true;
        openValues(); CHECK(f.ctx.requestedMemory.pending && f.ctx.requestedMemory.address == RuntimeVA{0});
        CHECK(f.ctx.requestedMemory.target.pid == 7 && f.ctx.requestedMemory.target.sessionGeneration == 3);
        captured.state = DbgState::Running;
        openValues(); CHECK(!f.ctx.requestedMemory.pending);
        captured.state = DbgState::Paused; captured.cleanupOnly = true;
        openValues(); CHECK(!f.ctx.requestedMemory.pending);
        f.tab->frameSnap_ = &f.detached;
    }
    f.tab->behavior_.open = false;
}

static void captureBehaviorWorkbench(const std::string& path) { return ds::DebuggerViewUiFixtureAccess::captureBehaviorWorkbench(path); }

void ds::DebuggerViewUiFixtureAccess::captureBehaviorWorkbench(const std::string& path) {
    char directory[2048]{};
    const DWORD length = GetEnvironmentVariableA("DS_BEHAVIOR_CAPTURE_DIR",directory,sizeof(directory));
    if (!length || length >= sizeof(directory)) return;
    Fixture f(path);
    auto& cache=f.ctx.staticAnalysisCache(); cache.imageRevision=f.ctx.staticBinary().imageRevision();
    cache.analysisEpoch=f.ctx.staticAnalysis().epoch(); cache.codeData.reset();cache.xrefs=std::make_shared<XrefIndex>();
    cache.functions=std::make_shared<const std::vector<FuncResult>>();
    f.tab->functions_={{kTarget,"sub_14008",16}};f.tab->funcIndexDirty_=true;++f.tab->functionsGen_;
    auto report=std::make_shared<BehaviorReport>();report->valid=report->complete=true;
    report->status="Authored fixture: a counter update with independent field identity.";
    FunctionNameCandidate c;c.functionVA=kTarget;c.instructionVA=kTarget+2;c.suggestedName="Ball_increment";c.entity="Ball";
    c.complete=c.exactOperation=true;c.confidence=0.9f;c.operation=BehaviorOperationKind::Increment;
    c.field={kTarget,"player",32,32,{},false,true};c.evidence="The same player counter is read, incremented by one, and written back. The analyst identified that exact scalar field as Ball.";
    c.path={{kTarget,kTarget,"Function entry"},{kTarget+2,kTarget,"Read, arithmetic and write to the same 32-bit field"}};
    report->candidates.push_back(c);report->limitations={"This authored fixture demonstrates native UI behavior. It is not a gameplay recording."};
    auto& state=f.tab->behavior_;state.open=state.pending=true;state.requestId=101;
    state.imageSerial=f.tab->investigationImageSerial_;state.imageRevision=f.ctx.staticBinary().imageRevision();
    state.epoch=f.ctx.staticAnalysis().epoch();state.decoder=f.ctx.staticDecoderConfig();state.functionsGeneration=f.tab->functionsGen_;
    state.namesGeneration=f.tab->namesGen_;state.xrefs=cache.xrefs;state.cancellation=std::make_shared<std::atomic<bool>>(false);
    state.typeMetadataRevision=f.ctx.projectRevision;
    state.typeMetadataDigest=f.tab->behaviorTypeMetadataDigest(f.ctx);
    std::snprintf(state.action,sizeof(state.action),"Gain one ball");
    AnalysisResult delivered; delivered.set<BehaviorAnalysisOutput>();delivered.kinds=K_Behavior;delivered.epoch=state.epoch;delivered.requestId=state.requestId;delivered.as<BehaviorAnalysisOutput>().behavior=report;
    f.tab->adoptBehaviorTraceResult(f.ctx,delivered);
    const auto previousTheme=theme::CurrentTheme();const auto previousDensity=theme::CurrentDensity();const float previousScale=theme::UiScale();
    theme::SetUiScale(0.9f);theme::SetDensity(theme::Density::Compact);ui::LoadFonts(theme::UiScale());
    unsigned char* pixels=nullptr;int width=0,height=0;ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels,&width,&height);
    ImGui::ClosePopupsOverWindow(nullptr,false);ImGui::ClearActiveID();
    for(const auto palette:{theme::ThemeId::Light,theme::ThemeId::Midnight}) {
        theme::ApplyTheme(palette);
        for(const auto size:{ImVec2(1000,720),ImVec2(1440,900)}) {
            for(int i=0;i<3;++i) frame([&]{
                ImGui::TextUnformatted("Authored behavior discovery fixture");
                ImGui::SetNextWindowPos(ImVec2(16,45));
                ImGui::SetNextWindowSize(ImVec2(std::min(850*theme::UiScale(),size.x-32),size.y-65));
                f.tab->renderBehaviorDiscovery(f.ctx);
            },"Behavior capture host",size);
            std::string error;const std::string name=std::string("behavior-")+(palette==theme::ThemeId::Light?"light-":"midnight-")+(size.x<1200?"compact":"desktop");
            const auto output=std::filesystem::path(directory)/(name+".bmp");
            const bool saved=ds::test::captureUiFrame(output,&error);CHECK(saved);
            std::printf("Behavior capture %s: %s\n",name.c_str(),saved?output.string().c_str():error.c_str());
        }
    }
    theme::SetUiScale(previousScale);theme::SetDensity(previousDensity);theme::ApplyTheme(previousTheme);ui::LoadFonts(previousScale);
    ImGui::GetIO().Fonts->GetTexDataAsRGBA32(&pixels,&width,&height);ImGui::ClearActiveID();
}
