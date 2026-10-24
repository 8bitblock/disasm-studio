// Authored data.win + production widgets. No external game/native GML target.
static void checkSavedGameMakerIntent(const std::string& directory) { return ds::GameMakerUiFixtureAccess::checkSavedGameMakerIntent(directory); }

void ds::GameMakerUiFixtureAccess::checkSavedGameMakerIntent(const std::string& directory) {
    const int beforeFailures=failures;
    auto archive=gmltest::BuildArchive();
    gmltest::Set32(archive.bytes,archive.variableRecord+4,static_cast<uint32_t>(-5));
    const std::string path=directory+"\\gml-saved-intent.win";
    {std::ofstream file(path,std::ios::binary);file.write(reinterpret_cast<const char*>(archive.bytes.data()),archive.bytes.size());}
    AppContext ctx;CHECK(ctx.beginBinaryLoadPath(path));bool loaded=false;
    for(int i=0;i<1000;++i){auto result=ctx.pollBinaryLoad();if(result.completed){loaded=result.success;break;}Sleep(2);}
    CHECK(loaded&&ctx.applyPendingDocumentCommand().success);
    ProjectState initial;initial.hash=ctx.staticBinary().contentHash();CHECK(installFixtureProject(ctx,&initial));
    BinaryViewTab tab(ctx.staticDocumentId());tab.synchronizeDocumentImage(ctx);ctx.staticAnalysis().cancelAndWaitIdle();
    auto& document=AppContextFixtureAccess::active(ctx);document.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
    ctx.clearStaticProjectHistory();const auto original=SerializeProject(document.project());const auto revision=document.revision();
    size_t refused=0;
    for(ptrdiff_t at=0;at<64;++at){
        metadataAllocationFailure=at;tab.toggleGmlBreakpoint(ctx,archive.rootOffset);const bool consumed=metadataAllocationFailure==-1;metadataAllocationFailure=-1;
        if(!document.project().gmlBreakpoints.empty())break;
        ++refused;CHECK(consumed&&document.revision()==revision&&document.projectUndoCount()==0&&SerializeProject(document.project())==original);
    }
    CHECK(refused>4&&refused<64&&document.project().gmlBreakpoints.size()==1&&document.projectUndoCount()==1);
    CHECK(tab.undoProjectEdit(ctx,false)&&document.project().gmlBreakpoints.empty());
    CHECK(tab.undoProjectEdit(ctx,true)&&document.project().gmlBreakpoints.size()==1);
    CHECK(tab.undoProjectEdit(ctx,false));ctx.clearStaticProjectHistory();
    size_t postCommitFailures=0;
    // Fail diagnostics repeatedly too. The transaction's accepted result is
    // irrevocable even when the unbound-native notice cannot allocate at all.
    for(ptrdiff_t at=0;at<80;++at){
        const auto oldRevision=document.revision(), oldThrows=metadataAllocationFailuresThrown;
        metadataAllocationFailure=at;metadataAllocationPersistent=true;
        bool escaped=false;try {tab.toggleGmlBreakpoint(ctx,archive.rootOffset);}catch(const std::bad_alloc&){escaped=true;}
        metadataAllocationPersistent=false;metadataAllocationFailure=-1;CHECK(!escaped);
        const bool threw=metadataAllocationFailuresThrown!=oldThrows;
        if(!document.project().gmlBreakpoints.empty()){
            CHECK(document.revision()==oldRevision+1&&document.projectUndoCount()==1);
            if(threw)++postCommitFailures;
            if(!threw)break;
            CHECK(tab.undoProjectEdit(ctx,false));ctx.clearStaticProjectHistory();
        } else CHECK(document.revision()==oldRevision&&document.projectUndoCount()==0);
    }
    CHECK(postCommitFailures>0&&document.project().gmlBreakpoints.size()==1);
    CHECK(ctx.debug.gameMakerSnapshot().state==GameMakerSessionState::Disconnected);
    auto paint=[&]{frame([&]{if(ImGui::BeginTabBar("saved_gml_tabs")){tab.renderGameMakerTab(ctx);ImGui::EndTabBar();}},"GML saved intent");};
    auto windowWith=[&](const char* name)->ImGuiWindow*{
        for(auto* window:GImGui->Windows)if(window->LastFrameActive==ImGui::GetFrameCount()&&std::strstr(window->Name,"GML saved intent")&&std::strstr(window->Name,name))return window;
        return nullptr;
    };
    auto tableRowItem=[&](ImGuiWindow* window,int index,const char* label) {
        ImGuiID scope=0;
        for(int i=0;i<GImGui->Tables.GetMapSize();++i)if(auto* table=GImGui->Tables.TryGetMapData(i))
            if(table->InnerWindow==window&&table->LastFrameActive==ImGui::GetFrameCount())scope=ImGui::TableGetInstanceID(table,table->InstanceCurrent);
        CHECK(scope!=0);
        return ImHashStr(label,0,ImHashData(&index,sizeof(index),scope));
    };
    tab.gmlBrowseKind_=3;paint();paint();auto* breakpointWindow=windowWith("gml_breakpoints");CHECK(breakpointWindow);
    if(breakpointWindow){ImGui::FocusWindow(breakpointWindow);ImGui::ActivateItemByID(ImHashStr("##enabled",0,breakpointWindow->GetID(0)));paint();}
    CHECK(document.project().gmlBreakpoints.size()==1&&!document.project().gmlBreakpoints[0].enabled);
    CHECK(tab.undoProjectEdit(ctx,false)&&document.project().gmlBreakpoints[0].enabled);
    CHECK(tab.undoProjectEdit(ctx,true)&&!document.project().gmlBreakpoints[0].enabled);
    // Actual global Watch button preserves de-duplication and produces exactly
    // one shared-history entry. Object ID zero remains a valid saved selector.
    tab.gmlBrowseKind_=1;paint();paint();auto* variables=windowWith("gml_archive");CHECK(variables);
    const auto watchClick=[&]{if(variables){const auto item=tableRowItem(variables,0,"Watch");ImGui::FocusWindow(variables);ImGui::ActivateItemByID(item);paint();}};
    const auto history=document.projectUndoCount();watchClick();
    CHECK(document.project().gmlWatches.size()==1&&document.projectUndoCount()==history+1);
    const auto afterAdd=document.revision();watchClick();CHECK(document.project().gmlWatches.size()==1&&document.revision()==afterAdd);
    CHECK(tab.undoProjectEdit(ctx,false)&&document.project().gmlWatches.empty());
    CHECK(tab.undoProjectEdit(ctx,true)&&document.project().gmlWatches.size()==1);
    if(document.project().gmlWatches.empty()){return;}
    GmlSavedWatch transient=document.project().gmlWatches[0];transient.target.scope=GmlVariableScope::SessionInstance;transient.target.owner={7,8,9,10,11};transient.target.instanceId=12;transient.label="transient retained";
    tab.gmlTransientWatches_.push_back(transient);
    // Locate the saved row using actual ImGui navigation geometry, then open
    // its context menu with ordinary right-click input before activating Remove.
    tab.gmlBrowseKind_=4;paint();paint();auto* watches=windowWith("gml_watches");CHECK(watches);
    if(watches){
        const ImGuiID row=tableRowItem(watches,0,document.project().gmlWatches[0].label.c_str());
        ImGui::FocusWindow(watches);ImGui::SetNavID(row,ImGuiNavLayer_Main,0,ImRect());GImGui->NavIdIsAlive=false;paint();CHECK(GImGui->NavIdIsAlive);
        ImRect bounds=watches->NavRectRel[ImGuiNavLayer_Main];bounds.Translate(watches->Pos);CHECK(bounds.GetWidth()>0&&bounds.GetHeight()>0);
        ImGui::SetNavID(0,ImGuiNavLayer_Main,0,ImRect());const auto point=bounds.GetCenter();
        ImGui::GetIO().AddMousePosEvent(point.x,point.y);paint();
        ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Right,true);paint();ImGui::GetIO().AddMouseButtonEvent(ImGuiMouseButton_Right,false);paint();
        auto* popup=GImGui->OpenPopupStack.empty()?nullptr:GImGui->OpenPopupStack.back().Window;CHECK(popup);
        if(popup){ImGui::FocusWindow(popup);ImGui::ActivateItemByID(popup->GetID("Remove watch"));paint();}
    }
    CHECK(document.project().gmlWatches.empty()&&tab.gmlTransientWatches_.size()==1&&tab.gmlTransientWatches_[0]==transient);
    CHECK(tab.undoProjectEdit(ctx,false)&&document.project().gmlWatches.size()==1&&tab.gmlTransientWatches_[0]==transient);
    const auto native=ctx.debug.gameMakerSnapshot();CHECK(native.state==GameMakerSessionState::Disconnected&&native.requestedBreakpoints==0);
    bool failSave=true;document.setSaveCallback([&](const auto&,const auto&,std::string& error){if(failSave){error="GML saved-intent fixture refusal";return false;}return true;});
    CHECK(!document.flush()&&document.dirty());CHECK(!document.close()&&document.open());
    failSave=false;CHECK(ctx.saveProject()&&!document.dirty());
    ProjectState decoded;CHECK(DeserializeProject(SerializeProject(document.project()),decoded));
    CHECK(decoded.gmlBreakpoints==document.project().gmlBreakpoints&&decoded.gmlWatches==document.project().gmlWatches&&decoded.gmlWatches[0].target.owner==GmlPauseIdentity{});
    ctx.staticAnalysis().cancelAndWaitIdle();
    std::printf("GML saved-intent UI: %zu allocation refusals / %zu postcommit diagnostic refusals; %d failures (authored archive, no external game)\n",refused,postCommitFailures,failures-beforeFailures);
}
