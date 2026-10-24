#pragma once

// Scenario-specific fixture access; no product getters or mutable accessor API.
#include <filesystem>
#include <string>

namespace ds {
struct ListingUiFixtureAccess {
    static void checkInstructionLearning(const std::string& path);
    static void checkInitialListingAdoption(const std::string& path);
    static void checkDirectByteSearchFileOffsets(const std::string& rawPath);
    static void checkStringByteSearchWorkflow(const std::string& path);
    struct Fixture;
    static void checkInstructionCopy(const std::string& path);
    static ImGuiTable* liveScrollTable();
    static void checkLiveAssemblyScrolling(const std::string& path);
    static bool seedFileBreakpoint(Fixture& fixture, uint64_t address, const char* condition = "",
    uint32_t everyN = 0, bool enabled = true);
    static void checkRetainedActions(const std::string& path);
    static void checkSavedRestore(const std::string& path);
    static void checkInputPaths(const std::string& path, bool full);
    static void checkContextMenu(const std::string& path, bool full);
    static void checkPopupAfterEviction(const std::string& path);
    static void checkSelectionMenu(const std::string& path, bool full);
    static void checkClassifiedSelectionMenu(const std::string& path, bool full);
    static void checkListingColumns(const std::string& path);
    static void checkListingVisualSignals(const std::string& path);
};
}
using Fixture = ds::ListingUiFixtureAccess::Fixture;

namespace ds {
struct NavigationUiFixtureAccess {
    static void checkInvestigationGoalNavigation(const std::string& path);
    static void checkStaticFollowWorkflow(const std::string& originalPath);
    static void checkNavigationSignatures();
    static void checkFunctionNavigator(const std::string& path);
    static void checkLiveGotoWorkflow(Fixture& f);
    static void checkFollowInstructionPointerWorkflow(const std::string& path);
    static void checkNavigationWorkflow(const std::string& path);
    static void checkNavigatorRefinement(const std::string& path);
    static AnalysisResult referenceResult(Fixture& f);
    static void checkReferenceWorkflow(const std::string& path);
    static void checkStaticXrefWorkflow(const std::string& path);
    static void checkTypedNavigationRequests(Fixture& f);
    static void checkIntentWorkflows(const std::string& path);
    static void checkWorkflowRefinement(const std::string& path);
    static bool workflowPopupOpen(const char* name);
    static void checkWorkflowNavigation(const std::string& path);
};
struct PatchUiFixtureAccess {
    static void checkContextActionDispatcher(const std::string& path);
    static void checkLivePatchMappingAndSkippedOutcome(const std::string& path);
    static void checkEffectivePatchPreview(const std::string& path, bool disabledSet);
    static void closeMultiRowPatch(Fixture& f);
    static void multiRowPatchButton(Fixture& f, const char* label);
    static bool multiRowPatchTextPoint(Fixture& f, uint64_t address, int column,
                                  ImVec2& point);
    static void checkMultiRowPatchDrag(const std::string& path, bool full, int firstColumn = 3);
    static void checkMultiRowPatchInput(const std::string& path, bool full);
    static void checkMultiRowPatchBounds(const std::string& path);
    static void checkMultiRowPatchRetained(const std::string& path, bool changeBytes);
    static void checkMultiRowPatchLongDraft(const std::string& path);
    static void checkMultiRowPatchHexFallback(const std::string& path);
    static void checkMultiRowPatch(const std::string& path);
    static void checkLiveMultiRowPatch(Fixture& f, uint64_t scratch);
    static ImGuiTable* patchPanelTable();
    static void checkPatchPanelRestoration(const std::string& path);
    static void checkStaticPatchRestoration(const std::string& path);
    static bool waitPatchRestorationPause(Debugger& debugger);
    static bool waitPatchRestorationBreakpoint(Debugger& debugger,
                                           DebugTargetIdentity owner,
                                           uint64_t address, bool armed);
    static void checkLivePatchByteRestoration(const std::string& path);
    static void checkPatchTabVisibility(const std::string& path);
    static bool waitLivePatch(Fixture& fixture);
    static void checkSavedPatchReopen(const std::string& path);
    static void checkSavedPatchRecovery(const std::string& path);
    static void checkBigEndianPatchPadding(const std::string& path);
    static void checkWorkflowHistory(const std::string& path);
    static void checkWorkflowPatchTransactions(const std::string& path);
    static void checkLiveWorkflowSelectionNops(Fixture& f, uint64_t scratch);
};
struct AnnotationUiFixtureAccess {
    static void checkTypeAnnotationsWorkbench(const std::string& path);
    static void checkNotesEditorBoundaries();
    static void checkMetadataEditors(const std::string& path);
    static void checkDocumentSynthesisIntent(const std::string& path);
    static void checkDocumentTypesIntent(const std::string& path);
    static void checkValueOriginWorkbench(const std::string& path);
    static void checkDocumentWatchExpressions(const std::string& path);
};
struct ConnectionsUiFixtureAccess {
    static void checkConnectionsIntent(const std::string& path);
};
struct GameMakerUiFixtureAccess {
    static void checkSavedGameMakerIntent(const std::string& directory);
    static void checkGameMakerActions(const std::string& directory);
};
struct DecompilerUiFixtureAccess {
    static void checkSubstitutionEvidenceUi(const std::string& path);
    static void checkNamingEvidenceWorkbench(const std::string& path);
    static void checkNativePersistentTypes(const std::string& path);
    static void checkNativePseudocodeFormatting(const std::string& path);
    static void checkPseudocodeSourceScroll(const std::string& path);
    static void checkBehaviorSearchWorkbench(const std::string& path);
    static void checkBeginnerBehaviorGuide(const std::string& path);
    static void checkBeginnerBehavior(const std::string& path);
    static void checkDecompilerGuidedWorkbench(const std::string& path);
    static void captureDecompilerGuidedWorkbench(const std::string& path);
    static void checkStringTraceWorkbench(const std::string& path);
};
struct DebuggerViewUiFixtureAccess {
    static float listingViewportHeight(const ListingTopologyController&);
    static uint64_t listingViewportAnchor(const ListingTopologyController&);
    static void checkLivePseudocodeOwner(Fixture& fixture);
    static void checkBacktraceWorkbench(const std::string& path);
    static void checkBehaviorWorkbench(const std::string& path);
    static void captureBehaviorWorkbench(const std::string& path);
    static void checkDocumentBreakpointIntent(const std::string& path);
    static void checkFileBreakpointNativeReceipts(const std::string& path);
    static void checkExecutionHistoryView();
    static void checkRegisterObservationUi(const std::string& path);
    static void checkMemoryValueHints(const std::string& path);
    static void checkTraceWorkflow(const std::string& path);
};
struct WorkbenchUiFixtureAccess {
    static void checkListingScaleViewport(const std::string& path);
    static void checkPaletteByteOffsetNavigation(const std::string& path);
    static void checkAxiomThemeRetainedDraft(const std::string& path);
    static void checkAxiomReferenceBreakpoints(const std::string& path);
    static void checkAxiomBreakpointEnableUi(const std::string& path);
    static void checkAxiomBinaryView(const std::string& path);
    static void captureAxiomBinaryView(const std::string& fixtureArgument0, const std::string& captureDirectory);
    static DbgSnapshot authoredShellPause();
    static void checkShellFollowInstructionPointer(App& app, const DbgSnapshot& paused);
    static void checkAxiomShellReference();
    static void captureAxiomShellReference(const std::string& outputDirectory);
    static void checkHexRefinement(const std::string& path);
    static ImGuiWindow* releaseWindow(const char* fragment);
    static void releaseActivate(ImGuiWindow* window, const char* label,
                            const char* scope = nullptr);
    static void checkReleaseWorkbench(const std::string& path);
    static void checkRegisterEditorPresentation(const std::string& path);
    static void checkInspectorObservationValidity(const std::string& path);
    static void checkPaletteActionRetention();
    static void checkShellKeyboardNavigation();
    static void checkWorkbenchDestination(const char* name);
    static void checkWorkbenchBounds(ImVec2 size);
    static void checkWorkbenchShell();
    static void checkUiConsistencyMatrix();
};
struct DocumentLifecycleUiFixtureAccess {
    static void checkFileWorkflows(const std::string& fixturePath);
    static void checkOwnedBinaryLoadTasks(const std::string& path);
    static void checkOwnedLiveModuleLoads(const std::string& path);
    static void checkDocumentSaveSnapshot(const std::string& path);
    static void checkNotesAndTypesPreservation(const std::string& path);
    static void checkCompletePinnedReferences(const std::string& path);
    static void checkTypesClosePrompt(const std::string& path);
    static void checkApplicationExit(const std::string& path);
    static void checkDocumentViewCheckpoint(const std::string& path);
};
} // namespace ds

namespace ds {
// Fixture-only adapters use the production request/adoption path. They replace
// the old private-view LRU calls without adding any product mutation API.
struct StaticDecompileUiFixtureAccess {
    static void ownership(BinaryViewTab& tab, AppContext& ctx, bool available) {
        tab.staticDecompile_.synchronize(tab.staticDecompileOwner(ctx));
        tab.staticDecompile_.ownershipAvailable(available);
    }
    static uint64_t context(const BinaryViewTab& tab,bool bounded) {
        return (tab.staticDecompile_.generation()<<3)|(uint64_t(tab.decompRepresentation_)<<1)|uint64_t(bounded);
    }
    static auto& cache(BinaryViewTab& tab) {return tab.staticDecompile_.cache_;}
    static const DecompResult* cached(BinaryViewTab& tab,uint64_t va,uint64_t context) {
        for(const auto& item:cache(tab)) {
            const auto& scope=item.value->scope;
            const auto witness=(scope.generation<<3)|(uint64_t(scope.representation)-1)<<1|uint64_t(scope.bounded);
            if(scope.function==va&&witness==context)return &item.value->result;
        }
        return nullptr;
    }
    static void seed(BinaryViewTab& tab,AppContext& ctx,uint64_t va,uint64_t context,const DecompResult& input) {
        auto& c=tab.staticDecompile_;
        c.synchronize(tab.staticDecompileOwner(ctx));c.ownershipAvailable(true);
        if(context!=StaticDecompileUiFixtureAccess::context(tab,false))return;
        StaticDecompileScope scope;
        scope.owner=c.owner();scope.generation=c.generation();scope.function=va;scope.end=va+16;
        scope.representation=static_cast<DecompileRepresentationLevel>(tab.decompRepresentation_+1);
        for(const auto& function:tab.functions_)if(function.address==va) {
            size_t available=0;ctx.staticBinary().ptrFromVA(va,available);
            scope.end=va+(std::min)({available,size_t(function.size?function.size:4096),size_t(16384)});
            scope.chunks=function.chunks;scope.ownershipTruncated=function.ownershipTruncated;break;
        }
        if(scope.chunks.empty())scope.chunks.push_back({va,static_cast<uint32_t>(scope.end-va)});
        c.selection_.reset();c.current_.reset();c.attempt_.valid=false;
        for(auto it=c.cache_.begin();it!=c.cache_.end();) {
            if(it->value->scope==scope)it=c.cache_.erase(it);else ++it;
        }
        uint64_t id=0;
        if(!c.request(scope,{.source={.binary=c.owner().image,.decoder=c.owner().decoder,.epoch=c.owner().epoch}},[&](auto request){id=request.inputs.context;})||!id)return;
        AnalysisResult output;output.epoch=scope.owner.epoch;output.imageRevision=scope.owner.imageRevision;
        output.decoderSignature=AnalysisIsaSignature(scope.owner.decoder);output.requestId=id;
        output.regionValid=true;output.regionLo=scope.function;output.regionHi=scope.end;output.kinds=K_Decompile;
        auto& value=output.set<DecompileAnalysisOutput>();value.decomp=input;
        value.decompVA=va;value.decompContext=id;value.decompRepresentation=scope.representation;
        (void)c.accept(output,c.owner());
    }
};
}
