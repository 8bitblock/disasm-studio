static void checkDocumentTypesIntent(const std::string& path) { return ds::AnnotationUiFixtureAccess::checkDocumentTypesIntent(path); }

void ds::AnnotationUiFixtureAccess::checkDocumentTypesIntent(const std::string& path) {
    const int before=failures;
    Fixture f(path);auto& ctx=f.ctx;auto& tab=*f.tab;auto& document=AppContextFixtureAccess::active(ctx);
    ctx.clearStaticProjectHistory();tab.focusTypesTab_=true;
    auto paint=[&] {frame([&] {if(ImGui::BeginTabBar("transaction_types")){tab.renderTypeWorkbench(ctx);ImGui::EndTabBar();}});};
    auto activate=[&](const char* label) {
        paint();ImGuiWindow* workbench=nullptr;
        for(auto* window:GImGui->Windows)if(window->Active&&std::string(window->Name).find("##type_workbench")!=std::string::npos)workbench=window;
        CHECK(workbench);if(workbench){ImGui::FocusWindow(workbench);ImGui::ActivateItemByID(workbench->GetID(label));}paint();
    };
    paint();paint();activate("New type");
    CHECK(tab.typeDraftDirty_&&tab.typeDraft_.id==1&&document.typeDraftPending());
    tab.typeDraft_.name="editor_type";activate("Save definition");
    CHECK(!tab.typeDraftDirty_&&!document.typeDraftPending()&&FindType(ctx.staticProject().typeRegistry,1));
    CHECK(document.projectUndoCount()==1);
    activate("Add scalar types");CHECK(ctx.staticProject().typeRegistry.types.size()==11);
    tab.setStaticCursor(ImageVA{0});std::snprintf(tab.typeApplicationName_,sizeof(tab.typeApplicationName_),"editor_global");
    activate("Apply at selected address");
    CHECK(ctx.staticProject().typeRegistry.applications.size()==1&&ctx.staticProject().typeRegistry.applications[0].address==0);
    const auto application=ctx.staticProject().typeRegistry.applications[0];
    CHECK(tab.applyTypeCommand(ctx,ctx.staticDocumentEditTicket(),RemoveDocumentTypeApplication{application},"remove application"));
    CHECK(ctx.staticProject().typeRegistry.applications.empty()&&tab.undoProjectEdit(ctx,false));
    CHECK(ctx.staticProject().typeRegistry.applications[0]==application);
    const auto redo=document.projectRedoCount();
    CHECK(tab.applyTypeCommand(ctx,ctx.staticDocumentEditTicket(),ApplyDocumentType{ImageVA{0},1,"editor_global"},"unchanged application"));
    CHECK(document.projectRedoCount()==redo);
    const auto staleRemoval=ctx.staticDocumentEditTicket();
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"external metadata",{}},"external").applied());
    CHECK(!tab.applyTypeCommand(ctx,staleRemoval,RemoveDocumentTypeApplication{application},"stale application"));
    CHECK(ctx.staticProject().typeRegistry.applications[0]==application);

    CHECK(tab.openTypeDraft(ctx,1));tab.typeDraft_.name="kept_after_unrelated_change";tab.typeDraftDirty_=true;ctx.setTypeDraftPending(document.id(),true);
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"newer metadata",{}},"external").applied());
    const auto saved=SerializeProject(ctx.staticProject());const auto oldRevision=document.revision();
    std::string error;CHECK(!tab.saveTypeDraft(ctx,false,error));
    CHECK(tab.typeDraftDirty_&&document.typeDraftPending()&&tab.typeDraft_.name=="kept_after_unrelated_change"&&SerializeProject(ctx.staticProject())==saved);
    tab.typeStatus_=error;activate("Review and retry save");
    CHECK(!tab.typeDraftDirty_&&FindType(ctx.staticProject().typeRegistry,1)->name=="kept_after_unrelated_change"&&document.revision()==oldRevision+1);
    CHECK(tab.undoProjectEdit(ctx,false)&&tab.syncTypeDraft(ctx)&&tab.typeDraft_.name=="editor_type");
    CHECK(tab.undoProjectEdit(ctx,true)&&tab.syncTypeDraft(ctx)&&tab.typeDraft_.name=="kept_after_unrelated_change");

    tab.typeDraft_.name="conflicting_draft";tab.typeDraftDirty_=true;ctx.setTypeDraftPending(document.id(),true);
    auto replacement=*FindType(ctx.staticProject().typeRegistry,1);replacement.name="external_definition";
    CHECK(ctx.editStaticTypes(ctx.staticDocumentEditTicket(),UpsertDocumentTypeDefinition{replacement},"external definition").applied());
    CHECK(!tab.retryTypeDraft(ctx,false,error)&&error.find("changed elsewhere")!=std::string::npos);
    CHECK(tab.typeDraft_.name=="conflicting_draft"&&tab.typeDraftDirty_&&FindType(ctx.staticProject().typeRegistry,1)->name=="external_definition");
    tab.discardTypeDraft(ctx);CHECK(tab.openTypeDraft(ctx,1));
    tab.typeDraft_.name="fault_checked_definition_name";tab.typeDraftDirty_=true;ctx.setTypeDraftPending(document.id(),true);
    const auto faultBefore=SerializeProject(ctx.staticProject());const auto faultRevision=document.revision();const auto history=document.projectUndoCount();
    size_t refused=0;bool accepted=false,postCommitFault=false;
    for(ptrdiff_t point=0;point<512&&!accepted;++point) {
        metadataAllocationFailure=point;const bool result=tab.saveTypeDraft(ctx,false,error);
        const bool consumed=metadataAllocationFailure==-1;metadataAllocationFailure=-1;
        if(!result) {
            ++refused;CHECK(consumed&&tab.typeDraftDirty_&&document.typeDraftPending());
            CHECK(SerializeProject(ctx.staticProject())==faultBefore&&document.revision()==faultRevision&&document.projectUndoCount()==history);
        } else {
            accepted=true;postCommitFault=consumed;
            CHECK(!tab.typeDraftDirty_&&!document.typeDraftPending()&&document.revision()==faultRevision+1);
            CHECK(FindType(ctx.staticProject().typeRegistry,1)->name=="fault_checked_definition_name");
        }
    }
    CHECK(accepted&&refused>30&&postCommitFault);
    CHECK(tab.syncTypeDraft(ctx)&&tab.typeDraftSource_.ticket.revision==document.revision());

    tab.typeDraft_.name="durable_definition";tab.typeDraftDirty_=true;ctx.setTypeDraftPending(document.id(),true);
    const auto durableBefore=SerializeProject(ctx.staticProject());
    document.setSaveCallback([](const auto&,const auto&,std::string& why){why="durable failure";return false;});
    CHECK(!tab.saveTypeDraft(ctx,true,error)&&error=="durable failure"&&SerializeProject(ctx.staticProject())==durableBefore);
    CHECK(tab.typeDraftDirty_&&document.typeDraftPending());
    ProjectState stored;
    document.setSaveCallback([&](const auto&,const auto& project,std::string&){stored=project;metadataAllocationFailure=0;return true;});
    CHECK(tab.saveTypeDraft(ctx,true,error));const bool refreshFailed=metadataAllocationFailure==-1;metadataAllocationFailure=-1;
    CHECK(refreshFailed&&!tab.typeDraftDirty_&&!document.typeDraftPending()&&!document.dirty());
    CHECK(stored.typeRegistry==ctx.staticProject().typeRegistry&&tab.syncTypeDraft(ctx));
    document.setSaveCallback([](const auto&,const auto&,std::string&){return true;});
    const auto staleMirror=tab.typeDraft_;metadataAllocationFailure=0;
    CHECK(!tab.openTypeDraft(ctx,1));metadataAllocationFailure=-1;CHECK(tab.typeDraft_==staleMirror);
    tab.typeDraft_.name="byte_stale_draft";tab.typeDraftDirty_=true;ctx.setTypeDraftPending(document.id(),true);
    const uint8_t ret=0xc3;CHECK(document.writeImage(64,&ret,1)==1);
    CHECK(!tab.saveTypeDraft(ctx,false,error)&&!tab.retryTypeDraft(ctx,false,error));
    CHECK(tab.typeDraftDirty_&&tab.typeDraft_.name=="byte_stale_draft");
    tab.discardTypeDraft(ctx);
    ProjectState roundtrip;CHECK(DeserializeProject(SerializeProject(ctx.staticProject()),roundtrip)&&roundtrip.typeRegistry==ctx.staticProject().typeRegistry);
    std::printf("Document Types intent: passed (%d new failure(s), %zu UI preparation refusals)\n",failures-before,refused);
}
