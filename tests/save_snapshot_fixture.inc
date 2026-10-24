static void checkDocumentSaveSnapshot(const std::string& path) { return ds::DocumentLifecycleUiFixtureAccess::checkDocumentSaveSnapshot(path); }

void ds::DocumentLifecycleUiFixtureAccess::checkDocumentSaveSnapshot(const std::string& path) {
    const int before=failures;
    ProjectState seed;seed.rawLandmarks={{999,"old landmark",std::string(500,'E')}};
    Fixture f(path,true,&seed);auto& ctx=f.ctx;auto& document=AppContextFixtureAccess::active(ctx);
    // Deliberately stale serialization-only metadata proves that preparing an
    // async save derives a detached snapshot, never half-rewrites the owner.
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"snapshot old",{}},"save seed").applied());
    const auto original=SerializeProject(ctx.staticProject());
    const auto revision=document.revision();const auto undo=document.projectUndoCount();
    const auto sequence=ctx.projectSaveNextSequence;
    size_t preparationRefusals=0,launchRefusals=0;bool accepted=false;
    for(ptrdiff_t point=0;point<2048&&!accepted;++point) {
        metadataAllocationFailure=point;const bool started=ctx.beginProjectSave();
        const auto remaining=metadataAllocationFailure;metadataAllocationFailure=-1;
        CHECK(SerializeProject(ctx.staticProject())==original&&document.revision()==revision&&document.projectUndoCount()==undo);
        if(started) {
            accepted=true;CHECK(remaining==0&&ctx.projectSaveFuture.valid()&&ctx.projectSaveWorker.joinable());
            CHECK(ctx.projectSaveInFlightTicket.document==ctx.staticDocumentId()&&ctx.projectSaveInFlightTicket.revision==revision);
            CHECK(ctx.projectSaveNextSequence==sequence+1&&ctx.projectSaveInFlightSequence==sequence);
        } else {
            CHECK(remaining==-1&&!ctx.projectSaveFuture.valid()&&!ctx.projectSaveWorker.joinable()&&!ctx.projectSaveInFlightTicket);
            CHECK(ctx.projectSaveInFlightSequence==0&&ctx.projectSaveNextSequence==sequence&&document.dirty());
            if(ctx.projectSaveError.find("worker could not be started")!=std::string::npos)++launchRefusals;
            else ++preparationRefusals;
        }
    }
    CHECK(accepted&&preparationRefusals>10&&launchRefusals>0);
    // An older successful writer cannot make later metadata clean. The receipt
    // retains the snapshot revision rather than adopting current counters.
    CHECK(ctx.editStaticAnalystMetadata(ctx.staticDocumentEditTicket(),SetDocumentNotes{"snapshot newer",{}},"later edit").applied());
    for(int i=0;i<2000&&ctx.projectSaveFuture.valid();++i){ctx.pollProjectSave();Sleep(1);}
    CHECK(!ctx.projectSaveFuture.valid()&&!ctx.projectSaveWorker.joinable()&&document.dirty()&&document.savedRevision()==revision);
    ProjectState saved;CHECK(LoadProject(ctx.staticProject().hash,saved));
    CHECK(saved.notes=="snapshot old"&&saved.rawLandmarks.empty());
    CHECK(ctx.staticProject().notes=="snapshot newer"&&ctx.staticProject().rawLandmarks.size()==1);
    CHECK(ctx.saveProject()&&!document.dirty());
    CHECK(LoadProject(ctx.staticProject().hash,saved)&&saved.notes=="snapshot newer");
    CHECK(document.markViewCheckpointPending(document.editTicket()));
    CHECK(!ctx.beginProjectSave()&&!ctx.saveProject()&&!ctx.projectSaveFuture.valid());
    CHECK(document.viewCheckpointPending());
    CHECK(document.checkpointView(document.editTicket(),ImageVA{0},true,&f.tab->listingLayout_).accepted);
    CHECK(ctx.saveProject());
    std::printf("Document save snapshot UI: %s (%d new failure(s), %zu preparation refusals, %zu worker-launch refusals)\n",
        failures==before?"passed":"FAILED",failures-before,preparationRefusals,launchRefusals);
}
