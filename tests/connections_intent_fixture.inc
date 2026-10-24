static void checkConnectionsIntent(const std::string& path) { return ds::ConnectionsUiFixtureAccess::checkConnectionsIntent(path); }

void ds::ConnectionsUiFixtureAccess::checkConnectionsIntent(const std::string& path) {
    const int before=failures;
    const char* input="{\"type\":\"event\",\"source\":\"tool\",\"address\":\"0x0\",\"method\":\"duplicate\",\"payload\":{\"value\":7},\"timestamp\":\"fixture\"}";
    size_t refusals=0;
    {
        Fixture f(path);auto& ctx=f.ctx;auto& document=AppContextFixtureAccess::active(ctx);ConnectionsTab tab;
        ctx.clearStaticProjectHistory();
        auto paint=[&]{frame([&]{tab.renderLocalApiFramework(ctx);},"Connections intent fixture");};
        auto activate=[&](const char* label){
            paint();auto* window=ImGui::FindWindowByName("Connections intent fixture");CHECK(window);
            if(window){const auto tree=ImHashStr("Event timeline",0,window->ID);ImGui::FocusWindow(window);ImGui::ActivateItemByID(ImHashStr(label,0,tree));paint();}
        };
        paint();std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        activate("Validate + append");CHECK(ctx.staticProject().connectionEvents.size()==1);
        activate("Validate + append");CHECK(ctx.staticProject().connectionEvents.size()==2);
        CHECK(f.tab->undoProjectEdit(ctx,false)&&ctx.staticProject().connectionEvents.size()==1);
        CHECK(f.tab->undoProjectEdit(ctx,true)&&ctx.staticProject().connectionEvents.size()==2);
        // The old input cannot acquire fresh authority over a competing timeline.
        CHECK(!tab.appendConnectionEvent(ctx)&&!tab.retryConnectionDraft(ctx));
        CHECK(std::strcmp(tab.apiEventBuf_,input)==0&&!tab.apiStatus_.empty());
        activate("New draft for this document");CHECK(!*tab.apiEventBuf_);
        std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"unrelated",{}},"notes").applied());
        CHECK(!tab.appendConnectionEvent(ctx));activate("Review and retry draft");
        CHECK(ctx.validStaticConnectionsDraft(tab.apiDraft_)&&std::strcmp(tab.apiEventBuf_,input)==0);
        CHECK(tab.appendConnectionEvent(ctx)&&ctx.staticProject().connectionEvents.size()==3);
        activate("Clear events");CHECK(ctx.staticProject().connectionEvents.empty());
        CHECK(f.tab->undoProjectEdit(ctx,false)&&ctx.staticProject().connectionEvents.size()==3);
        CHECK(f.tab->undoProjectEdit(ctx,true)&&ctx.staticProject().connectionEvents.empty());
        ctx.clearStaticProjectHistory();
        CHECK(tab.newConnectionDraft(ctx));std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        CHECK(ctx.saveProject());const auto config=ctx.staticProject().connection;
        const auto initial=SerializeProject(ctx.staticProject());const auto revision=document.revision();
        bool accepted=false;
        for(ptrdiff_t point=0;point<512&&!accepted;++point) {
            metadataAllocationFailure=point;const bool result=tab.appendConnectionEvent(ctx);
            const auto remaining=metadataAllocationFailure;metadataAllocationFailure=-1;
            if(!result){++refusals;CHECK(remaining==-1&&SerializeProject(ctx.staticProject())==initial&&document.revision()==revision&&document.projectUndoCount()==0);}
            else {accepted=true;CHECK(remaining==0&&document.projectUndoCount()==1&&document.revision()==revision+1);}
            CHECK(std::strcmp(tab.apiEventBuf_,input)==0);
        }
        CHECK(accepted&&refusals>10&&refusals<512);
        CHECK(ctx.staticProject().connection.enabled==config.enabled&&ctx.staticProject().connection.accessToken==config.accessToken);
        CHECK(f.tab->saveProjectState(ctx)&&ctx.saveProject());
        CHECK(f.tab->undoProjectEdit(ctx,false)&&ctx.saveProject());
        CHECK(f.tab->undoProjectEdit(ctx,true)&&ctx.saveProject());
        CHECK(tab.newConnectionDraft(ctx));std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        uint8_t changed=0xCC;CHECK(document.writeImage(0,&changed,1)==1);
        CHECK(!tab.appendConnectionEvent(ctx)&&!tab.retryConnectionDraft(ctx)&&std::strcmp(tab.apiEventBuf_,input)==0);
        CHECK(tab.newConnectionDraft(ctx));std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        const auto originalDocument=ctx.staticDocumentId();CHECK(f.tab->saveProjectState(ctx)&&ctx.saveProject());
        const std::string otherPath=path+".connections-other.raw";
        // FILE loading intentionally reuses a document with the same content
        // hash. Give this routed load distinct bytes; the Core fixture covers
        // foreign documents with identical byte/revision values directly.
        {std::ifstream source(path,std::ios::binary);std::ofstream target(otherPath,std::ios::binary);target<<source.rdbuf();target.put('\xCC');}
        CHECK(ctx.beginRawLoadPath(otherPath,0,Arch::X64,0,{},{}));bool loaded=false;
        for(int i=0;i<1000;++i){const auto result=ctx.pollBinaryLoad();if(result.completed){loaded=result.success;break;}Sleep(2);}
        CHECK(loaded&&ctx.applyPendingDocumentCommand().success&&ctx.staticDocumentId()!=originalDocument);
        const auto switched=SerializeProject(ctx.staticProject());paint();
        CHECK(!tab.appendConnectionEvent(ctx)&&!tab.retryConnectionDraft(ctx)&&SerializeProject(ctx.staticProject())==switched);
        CHECK(std::strcmp(tab.apiEventBuf_,input)==0);activate("New draft for this document");CHECK(!*tab.apiEventBuf_);
        CHECK(ctx.queueActivateStaticDocument(originalDocument)&&ctx.applyPendingDocumentCommand().success);
    }
    {
        ProjectState restored;restored.connection={true,true,true,"inert legacy token"};
        for(size_t i=0;i<8192;++i)restored.connectionEvents.push_back({"event","tool","","","0x0",std::to_string(i),"{}",""});
        // A large loaded payload remains available through explicit Copy while
        // only a bounded preview and visible rows participate in each frame.
        restored.connectionEvents.back().payloadJson="{\"value\":\""+std::string(12000,'x')+"\"}";
        Fixture f(path,true,&restored);ConnectionsTab tab;
        frame([&]{tab.renderLocalApiFramework(f.ctx);},"Connections loaded timeline");
        frame([&]{tab.renderLocalApiFramework(f.ctx);},"Connections loaded timeline");
        CHECK(f.ctx.staticProject().connectionEvents.size()==8192&&std::strcmp(tab.apiTokenBuf_,"inert legacy token")==0);
        std::snprintf(tab.apiEventBuf_,sizeof(tab.apiEventBuf_),"%s",input);
        CHECK(tab.appendConnectionEvent(f.ctx)&&f.ctx.staticProject().connectionEvents.size()==512);
        CHECK(f.ctx.staticProject().connectionEvents.front().method=="7681");
        CHECK(f.tab->undoProjectEdit(f.ctx,false)&&f.ctx.staticProject().connectionEvents.size()==8192);
        CHECK(f.tab->undoProjectEdit(f.ctx,true)&&f.ctx.staticProject().connectionEvents.size()==512);
    }
    std::printf("Connections saved intent: %s (%d new failure(s), %zu UI preparation refusals)\n",failures==before?"passed":"FAILED",failures-before,refusals);
}
