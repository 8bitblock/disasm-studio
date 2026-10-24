// Exercise production adoption/Save/replay with explicit deterministic evidence.
// This does not claim optional symbolic execution or solver verification ran.
static void checkDocumentSynthesisIntent(const std::string& path) { return ds::AnnotationUiFixtureAccess::checkDocumentSynthesisIntent(path); }

void ds::AnnotationUiFixtureAccess::checkDocumentSynthesisIntent(const std::string& path) {
    const int before=failures;
    Fixture f(path);auto& ctx=f.ctx;auto& tab=*f.tab;
    auto& document=AppContextFixtureAccess::active(ctx);
    ctx.clearStaticProjectHistory();
    auto begin=[&](uint64_t address,const char* evidence) {
        tab.synthSource_=ctx.beginStaticSynthesisRequest(ImageVA{address},ImageVA{address+8});
        CHECK(static_cast<bool>(tab.synthSource_));tab.synthPending_=true;tab.synthHave_=false;
        AnalysisResult result;result.epoch=tab.synthSource_.epoch();result.requestId=tab.synthSource_.requestId();
        result.imageRevision=tab.synthSource_.imageRevision();result.decoderSignature=AnalysisIsaSignature(tab.synthSource_.decoder());
        result.kinds=K_Synthesis;result.regionLo=address;result.regionHi=address+8;result.regionValid=true;
        auto& value=result.set<SynthesisAnalysisOutput>().synth;
        value.regionStart=address;value.regionSize=8;value.inEnvelope=true;
        value.cleanedPseudoC="value = source + 7; /* deterministic fixture result */";
        value.samplesPassed=7;value.samplesTotal=11;value.confidence=7.0/11.0;value.z3Equivalent=false;value.reasoning=evidence;
        return result;
    };
    ImGuiID saveId=0;
    auto paint=[&] {
        frame([&] {
            if(ImGui::BeginTabBar("synthesis_intent_tabs")) {
                tab.renderSynthesisTab(ctx);
                if(GImGui->CurrentTabBar) saveId=ImHashStr("Save to project",0,GImGui->CurrentTabBar->SelectedTabId);
                ImGui::EndTabBar();
            }
        },"Synthesis intent fixture");
    };
    auto first=begin(64,"fixture samples:7/11; no solver proof");
    auto obsolete=first;auto latest=begin(64,"latest same-region request");
    CHECK(!tab.adoptSynthesisResult(ctx,obsolete)&&tab.synthPending_&&!tab.synthHave_);
    auto mismatch=latest;++mismatch.imageRevision;
    CHECK(!tab.adoptSynthesisResult(ctx,mismatch)&&tab.synthPending_);
    mismatch=latest;++mismatch.decoderSignature;
    CHECK(!tab.adoptSynthesisResult(ctx,mismatch)&&tab.synthPending_);
    CHECK(tab.adoptSynthesisResult(ctx,latest)&&tab.synthHave_&&!tab.synthPending_);
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"unrelated notes",{}},"notes").applied());
    paint();paint();
    auto* window=ImGui::FindWindowByName("Synthesis intent fixture");CHECK(window&&saveId);
    if(window&&saveId){ImGui::FocusWindow(window);ImGui::ActivateItemByID(saveId);paint();}
    CHECK(ctx.staticProject().syntheses.size()==1);
    if(!ctx.staticProject().syntheses.empty()) {
        const auto& row=ctx.staticProject().syntheses.back();
        CHECK(row.address==64&&row.samplesPassed==7&&row.samplesTotal==11&&!row.z3Equivalent&&row.reasoning=="latest same-region request");
    }
    CHECK(tab.saveSynthesisResult(ctx)&&ctx.staticProject().syntheses.size()==2);
    CHECK(tab.undoProjectEdit(ctx,false)&&ctx.staticProject().syntheses.size()==1);
    CHECK(tab.undoProjectEdit(ctx,true)&&ctx.staticProject().syntheses.size()==2);
    auto zero=begin(0,"later VA-zero evidence");CHECK(tab.adoptSynthesisResult(ctx,zero)&&tab.saveSynthesisResult(ctx));
    ProjectState roundtrip;CHECK(DeserializeProject(SerializeProject(ctx.staticProject()),roundtrip));
    CHECK(roundtrip.syntheses.size()==3&&roundtrip.syntheses[0].address==64&&roundtrip.syntheses[1].address==64&&roundtrip.syntheses[2].address==0);
    const auto acceptedRevision=document.revision();tab.saveProjectState(ctx);tab.saveProjectState(ctx);
    CHECK(document.revision()==acceptedRevision&&ctx.saveProject());
    // Exact source facts remain required after an adopted result is displayed.
    const auto saved=SerializeProject(ctx.staticProject());size_t available=0;
    const auto* originalByte=ctx.staticBinary().ptrFromVA(64,available);CHECK(originalByte&&available);
    const uint8_t restore=originalByte?*originalByte:0,patch=restore^0xFF;
    CHECK(document.writeImage(64,&patch,1)==1);CHECK(!tab.saveSynthesisResult(ctx));paint();
    CHECK(SerializeProject(ctx.staticProject())==saved);
    CHECK(document.writeImage(64,&restore,1)==1);
    auto current=begin(0,"current after byte edit");CHECK(tab.adoptSynthesisResult(ctx,current));
    const auto decoder=ctx.staticDecoderConfig();auto changed=decoder;
    changed.engine=decoder.engine==Engine::Zydis?Engine::Capstone:Engine::Zydis;
    CHECK(document.setDecoderConfiguration(changed));CHECK(!tab.saveSynthesisResult(ctx));
    CHECK(document.setDecoderConfiguration(decoder));
    current=begin(0,"current request");CHECK(tab.adoptSynthesisResult(ctx,current));
    (void)ctx.beginStaticSynthesisRequest(ImageVA{0},ImageVA{8});CHECK(!tab.saveSynthesisResult(ctx));
    current=begin(0,"allocation boundary evidence");CHECK(tab.adoptSynthesisResult(ctx,current));
    ctx.clearStaticProjectHistory();const auto faultBefore=SerializeProject(ctx.staticProject());const auto faultRevision=document.revision();
    bool accepted=false;size_t refusals=0;
    for(ptrdiff_t point=0;point<256&&!accepted;++point) {
        metadataAllocationFailure=point;const bool result=tab.saveSynthesisResult(ctx);
        const auto remaining=metadataAllocationFailure;metadataAllocationFailure=-1;
        if(!result){++refusals;CHECK(remaining==-1&&SerializeProject(ctx.staticProject())==faultBefore&&document.revision()==faultRevision&&document.projectUndoCount()==0);}
        else {accepted=true;CHECK(remaining==0&&document.revision()==faultRevision+1&&document.projectUndoCount()==1);}
    }
    CHECK(accepted&&refusals>10&&refusals<256);
    CHECK(tab.synthHave_&&tab.synth_.samplesPassed==7&&tab.synth_.samplesTotal==11&&!tab.synth_.z3Equivalent);
    CHECK(tab.undoProjectEdit(ctx,false)&&SerializeProject(ctx.staticProject())==faultBefore);
    CHECK(tab.undoProjectEdit(ctx,true));
    // A pending failure is adopted only for its exact request.
    auto failed=begin(0,"unused");failed.set<AnalysisFailure>().failure="deterministic producer refusal";
    CHECK(tab.adoptSynthesisResult(ctx,failed)&&!tab.synthHave_&&!tab.synthPending_);
    CHECK(tab.synthStatus_=="deterministic producer refusal"&&failed.as<AnalysisFailure>().failure==tab.synthStatus_);
    CHECK(!tab.saveSynthesisResult(ctx));
    current=begin(0,"retained document evidence");CHECK(tab.adoptSynthesisResult(ctx,current));
    tab.saveProjectState(ctx);CHECK(ctx.saveProject());
    const auto sourceId=ctx.staticDocumentId();const std::string otherPath=path+".synthesis-other.raw";
    {std::ofstream output(otherPath,std::ios::binary);const std::string bytes(512,'\xCC');output.write(bytes.data(),bytes.size());}
    CHECK(ctx.beginRawLoadPath(otherPath,0,Arch::X64,0,{},{}));bool loaded=false;
    for(int attempt=0;attempt<1000;++attempt){const auto result=ctx.pollBinaryLoad();if(result.completed){loaded=result.success;break;}Sleep(2);}
    CHECK(loaded&&ctx.applyPendingDocumentCommand().success&&ctx.staticDocumentId()!=sourceId);
    const auto otherBefore=SerializeProject(ctx.staticProject());CHECK(!tab.saveSynthesisResult(ctx));
    CHECK(SerializeProject(ctx.staticProject())==otherBefore);
    CHECK(ctx.queueActivateStaticDocument(sourceId)&&ctx.applyPendingDocumentCommand().success);
    if(!SymEngineAvailable()) {tab.runSynthesis(ctx,0,8);CHECK(!tab.synthPending_&&!tab.synthHave_);}
    std::printf("Document synthesis intent: %s (%d new failure(s), %zu UI preparation refusals; deterministic evidence, no solver run)\n",
        failures==before?"passed":"FAILED",failures-before,refusals);
}
