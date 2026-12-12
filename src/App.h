#pragma once
//
// App.h
// Top-level application shell: owns shared state (loaded binary, debug
// controller, active disassembler engine) and the collection of tabs. Renders
// the menu bar, the debug-control toolbar, and the docked tab windows.
//
#include <memory>
#include <atomic>
#include <chrono>
#include <functional>
#include <future>
#include <thread>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "Core/AnalysisService.h"
#include "Core/LivePatchWorkflow.h"
#include "Core/BinaryFile.h"
#include "Core/BehaviorDiscoverySession.h"
#include "Core/ArtifactWrite.h"
#include "Core/OwnedTask.h"
#include "Core/CodeExport.h"
#include "Core/Cortex.h"
#include "Core/Debugger.h"
#include "Core/DocumentContext.h"
#include "Core/DocumentResultIdentity.h"
#include "Core/DllDebugPlan.h"
#include "Core/FirmwareSniffer.h"
#include "Core/JavaScan.h"
#include "Core/JdwpClient.h"
#include "Core/ManagedDebugger.h"
#include "Core/InvestigationService.h"
#include "Core/LiveScanService.h"
#include "Core/MemoryScan.h"
#include "Core/ModuleRegistry.h"
#include "Core/PassiveDump.h"
#include "Core/PeUnpack.h"
#include "Core/PeRepack.h"
#include "Core/StartupRequirements.h"
#include "Core/Preferences.h"
#include "Core/ProcessManager.h"
#include "Core/ProcessMemorySession.h"
#include "Core/Project.h"
#include "Core/RuntimeScan.h"
#include "Core/StaticUnpack.h"
#include "Core/SymbolResolver.h"
#include "Core/UnpackEngine.h"
#include "Core/AdaptiveUnpack.h"
#include "Disasm/DisassemblerFactory.h"
#include "Disasm/JvmDisassembler.h"   // AttachJvmClass (JavaClass symbolication)
#include "Ui/CommandPalette.h"
#include "Ui/ExecutionHistoryView.h"
#include "Ui/Theme.h"

namespace ds {

class ITab;
class BinaryViewTab;
class BinaryViewHostTab;

// Programmatic destinations inside Binary View's crackme-triage workspace.
// Keeping this small routing enum in the shell avoids coupling the command
// palette, Binary Tech, Cortex, and Communications to BinaryViewTab internals.
enum class TriageWorkspaceView : uint8_t {
    StartHere = 0,
    NetworkTrail,
    Authorization,
    Strings,
    Functions,
    Runtime,
    Prerequisites,
};

// Why a mapped module document was queued. Manual module browsing has no shell
// reconciliation state; the two automatic paths publish completion only after
// the frame-boundary document transaction succeeds.
enum class LiveDocumentOpenOrigin : uint8_t {
    Manual = 0,
    AttachMain,
    HostedDll,
};

// One-shot, identity-bound navigation into the live-memory workbench. Ordinary
// callers only select bytes in the viewer. An explicit scan-preparation action
// may additionally supply a typed value; Memory Tools applies it only after the
// same debugger PID/session has been revalidated and never starts a scan itself.
struct MemoryToolsRequest {
    bool                pending = false;
    RuntimeVA           address{};
    DebugTargetIdentity target{};
    uint32_t            selectionBytes = 1;
    bool                prepareScan = false;
    MemoryScanValue     scanValue;
};

struct BehaviorDiscoveryRequest {
    bool pending = false, functionVAValid = false, valueValid = false;
    DocumentId document{};
    uint64_t imageGeneration = 0, imageRevision = 0, functionVA = 0, valueAddress = 0;
    uint8_t valueBytes = 0;
    DebugTargetIdentity target{};
    std::string query;
};

// Convert a captured canonical GML numeric payload into the exact value type
// understood by Memory Tools. The flags/type tag beside the payload remain
// inspection evidence and are intentionally not part of the typed scan needle.
bool BuildGmlMemoryScanPreset(const GmlHelperNumericSlot& slot,
                              MemoryScanValue& value,
                              uint32_t& selectionBytes);

// Shared, app-wide state passed by reference to every tab.
struct AppContext {
    AppContext();
    ~AppContext();

    AppContext(const AppContext&) = delete;
    AppContext& operator=(const AppContext&) = delete;

    Debugger                       debug;
    BehaviorDiscoverySession       behaviorDiscovery;
    BehaviorDiscoveryRequest       requestedBehaviorDiscovery;
    PrismSampler*                  activePrismSampler = nullptr; // owned by app-lifetime Prism tab
    DocumentId                     behaviorDocument{};
    uint64_t                       behaviorImageGeneration = 0, behaviorImageRevision = 0;
    AttachedModuleIdentity         behaviorModule{};
    ActionCaptureReport            behaviorCaptureReport;
    std::string                    behaviorActionDescription;
    void discoverBehavior(uint64_t functionVA = 0, bool functionValid = false,
                          const std::string& query = {}) {
        requestedBehaviorDiscovery = {};
        requestedBehaviorDiscovery.pending = true;
        requestedBehaviorDiscovery.document = staticDocumentId();
        requestedBehaviorDiscovery.imageGeneration = staticImageGeneration();
        requestedBehaviorDiscovery.imageRevision = staticBinary().imageRevision();
        requestedBehaviorDiscovery.functionVA = functionVA;
        requestedBehaviorDiscovery.functionVAValid = functionValid;
        requestedBehaviorDiscovery.query = query;
        requestedTab = "Binary View";
    }
    void discoverBehaviorValue(uint64_t address, uint8_t bytes, DebugTargetIdentity target) {
        discoverBehavior();
        requestedBehaviorDiscovery.valueValid = true;
        requestedBehaviorDiscovery.valueAddress = address;
        requestedBehaviorDiscovery.valueBytes = bytes;
        requestedBehaviorDiscovery.target = target;
    }
    bool                           gmlExecutionMode = false;
    bool                           gmlAutoFollow = true;
    GmlPauseIdentity               gmlFollowedStop{};
    bool                           requestedGameMakerConnection = false;
    // Borrowed for the duration of App::render(): lets the active tab reuse the
    // toolbar/status snapshot instead of deep-copying debugger vectors again.
    // Null outside rendering (and in standalone tab tests).
    const DbgSnapshot*             frameDebugSnapshot = nullptr;
    // Borrowed alongside frameDebugSnapshot for one App::render() call. Trace
    // snapshots can contain tens of thousands of hit records, so the toolbar,
    // status bar, and Binary View share this one copy instead of each locking and
    // copying the debugger's coverage store independently.
    const TraceCoverageSnapshot*   frameTraceCoverageSnapshot = nullptr;
    // Live-memory scan worker pool (process string scan / xref sweep / module-image
    // reads, off the render thread). Declared AFTER `debug` so its dtor joins the
    // workers before the Debugger — whose readMemoryMasked the workers call — is gone.
    LiveScanService                livescan{ [](const DecoderConfig& config) {
        return MakeDisassembler(config);
    } };
    std::string                    requestedTab;
    // Static JavaScript/package handoff. This never replaces a native document,
    // changes its decoder, or grants debugger authority to source text.
    std::string                    requestedSourcePath;
    void requestSourcePath(std::string path) {
        requestedSourcePath = std::move(path);
        requestedTab = "Sources";
    }
    // Sources -> Binary View: a source token found in native bytes. A hit in
    // the active image carries that image's identity; a hit in a module that
    // is not open carries its path and waits for that load. Either way the
    // consumer re-checks that `expected` is still at `fileOffset` before it
    // navigates, so text never becomes an address without byte evidence.
    struct NativeStringLink {
        bool pending = false;
        std::string path;
        DocumentResultIdentity owner;
        uint64_t fileOffset = 0;
        std::string expected;
        bool findUses = false; // Also list the code that references the string.
    };
    NativeStringLink               requestedNativeLink;
    void openNativeString(NativeStringLink link) {
        link.pending = true;
        requestedNativeLink = std::move(link);
        requestedTab = "Binary View";
    }
    DocumentResultIdentity staticResultIdentity() const {
        return MakeDocumentResultIdentity(staticDocumentId(), staticImageGeneration(), staticBinary().loaded(),
            staticBinary().loaded() ? staticBinary().contentHash() : 0,
            staticBinary().loaded() ? staticBinary().imageRevision() : 0);
    }
    bool openSourceDialog();
    // FILE Cortex handoffs capture the exact image and decoder. The consumer
    // retires them after replacement, edits or decoder changes.
    CortexQuestionContext          cortexContext;
    DocumentResultIdentity         cortexContextOwner;
    DecoderConfig                  cortexContextDecoder;
    bool                           requestedCortexQuestion = false;
    std::string                    pendingCortexQuestion;
    void askCortex(CortexQuestionContext context, std::string question) {
        cortexContext = std::move(context);
        cortexContextOwner = MakeDocumentResultIdentity(staticDocumentId(),
            staticImageGeneration(), staticBinary().loaded(),
            staticBinary().contentHash(), staticBinary().imageRevision());
        cortexContextDecoder = staticDecoderConfig();
        pendingCortexQuestion = std::move(question);
        requestedCortexQuestion = true;
        requestedTab = "Cortex";
    }
    int                            requestedWorkflow = -1; // Analyze / Debug / Memory / Compare
    uint32_t                       navigatorOptionalMask = 0;
    bool                           analysisQueueCollapsed = false;
    bool                           decompilerGuided = false;
    bool                           workbenchPrefsDirty = false;
    bool                           requestedTypeWorkbench = false;
    bool                           requestedLiveAssembly = false;
    DebugTargetIdentity            requestedLiveAssemblyTarget{};
    bool                           requestedBreakpoints = false;
    bool                           requestedBacktrace = false;
    bool                           libraryCodeRefreshRequested = false; // catalog committed; preserve Binary View's Guess setting
    bool                           requestedCrackmeTriage = false;
    TriageWorkspaceView            requestedTriageView = TriageWorkspaceView::StartHere;
    // Opaque producer-stable identity used to focus one complete authorization
    // chain after a Ctrl+K handoff. Empty opens the view without selection.
    std::string                    requestedTriageAuthorizationFlow;
    bool                           requestedTriageStartupEntitlementLead = false;
    bool                           requestedLiveObservation = false;
    // Identity captured when Triage/Ctrl+K hands the analyst to Server Watch.
    // Communications must not silently observe an unrelated attached process.
    DocumentId                     requestedLiveObservationDocument{};
    uint64_t                       requestedLiveObservationImageGeneration = 0;
    bool                           requestResetDockLayout = false; // View > Reset Layout, consumed by Binary View's dockspace
    bool                           requestedExportAnalysis = false; // File > Export Analysis, consumed by Binary View
    bool                           requestedCodeExport    = false; // File > Save ASM/Pseudocode, consumed by Binary View
    CodeExportFormat               requestedCodeExportFormat = CodeExportFormat::Assembly;
    bool                           requestedTraceToggle   = false; // toolbar/menu/palette -> Binary View seed planner
    DebugTargetIdentity            requestedTraceTarget{};         // debugger owner captured with trace request
    bool                           requestedTraceClear    = false;
    DebugTargetIdentity            requestedTraceClearTarget{};
    bool                           requestedTraceCancel   = false;
    DebugTargetIdentity            requestedTraceCancelTarget{};
    // A DLL cannot be passed directly to CreateProcess. The same request flag is
    // raised by the menu, toolbar, command palette, and Binary View's Run button;
    // App consumes it by opening the hosted-DLL launch modal.
    bool                           requestedDebugDll      = false;
    // Communications can ask the app-owned passive-dump modal to target a
    // selected PID without coupling that tab to file dialogs or worker lifetime.
    bool                           requestedPassiveDump   = false;
    uint32_t                       requestedPassiveDumpPid = 0;
    bool                           requestedOpenAppDialog = false;
    bool                           requestedAntiDebugPopup = false;
    bool                           requestedAutoUnpack    = false;
    bool                           requestedAdaptiveUnpack = false;
    bool                           requestedRepackPopup   = false;
    bool                           requestedSaveBinaryAs  = false;
    bool                           requestedSavePatchLauncher = false;
    bool                           requestedImportPatchCheckpoint = false;
    bool                           requestedAttachRealProcessForUnpacked = false;
    bool                           requestedStartupPrerequisites = false;
    // The Binary View builds trace breakpoint sites in small bounded slices from
    // its already-indexed listing. These mirrors let the global status bar expose
    // that pre-planting phase without reaching into tab-private state.
    bool                           traceSeedPlanning      = false;
    size_t                         traceSeedCurrent       = 0;
    size_t                         traceSeedTotal         = 0;
    size_t                         traceSeedFound         = 0;
    bool                           binaryJustLoaded      = false; // set on load, consumed by Binary View
    DocumentResultIdentity         requestedFileOffsetOwner;
    DocumentLocation               requestedGoto;                // typed cross-tab address, validity and LIVE owner
    DocumentView                   requestedGotoView = DocumentView::Assembly; // honoured only with requestedGotoViewValid
    bool                           requestedGotoViewValid = false;
    bool                           requestedFollowRip = false;
    uint32_t                       requestedFollowRipTid = 0;
    uint64_t                       requestedFollowRipStop = 0;
    MemoryToolsRequest             requestedMemory;              // one-shot live viewer / explicit scan-preparation handoff
    std::string                    pendingSignature;             // Binary View -> Sig Scanner pattern handoff
    bool                           pendingSignatureLive  = false; // pendingSignature was built from live process memory -> scan live, not the file
    DocumentResultIdentity         pendingSignatureOwner;        // exact source for static handoffs; empty for live handoffs
    DebugTargetIdentity            pendingSignatureTarget{};     // exact debugger session for live handoffs

    void clearPendingSignature() {
        pendingSignature.clear();
        pendingSignatureLive = false;
        pendingSignatureOwner = {};
        pendingSignatureTarget = {};
    }

    // Live JVM debugger (JDWP over a socket): attach via the Communications
    // tab's "Java debug (JDWP)" console. Independent of `debug` (the Win32
    // debugger) — a JVM target can have both attached at once (native frames
    // via debug, bytecode-level control via jdwp).
    JdwpClient                     jdwp;
    ManagedDebugger                managedDebugger;
    bool managedDebugActive() const {
        const auto snapshot = managedDebugger.snapshot();
        return snapshot && (snapshot->state == ManagedState::Starting ||
            snapshot->state == ManagedState::Running || snapshot->state == ManagedState::Paused ||
            snapshot->state == ManagedState::Stopping);
    }
    // PID of the JVM the JDWP session is attached to (0 = none). JDWP itself is a
    // socket and carries no PID, so the inject path records it here so other views
    // (e.g. the Connections tab's "attached process only") can scope to it.
    uint32_t                       jdwpTargetPid = 0;

    bool                           requestedExtractJava  = false; // banner button -> App::extractEmbeddedJar (same pattern as requestedExportAnalysis)
    bool                           requestedBrowseArchive = false; // banner/menu -> App opens the archive-entries popup

    // PDB/symbol-server policy is app-wide and persisted in prefs.ini. Network
    // is deliberately false by default; Binary View applies revisions to its
    // asynchronous symbol worker without ever resolving on the render thread.
    SymbolResolverOptions          symbolOptions;
    uint64_t                       symbolOptionsRevision = 1;
    bool                           requestedSymbolSettings = false;
    bool                           stealthMode = false;
    bool                           requestedSettingsPopup = false;

    // A tab sets this true during render() when it needs the UI to keep redrawing
    // even while idle (e.g. the live connection monitor's auto-refresh). Reset to
    // false at the top of every App::render(), so only a tab rendered this frame
    // can keep it on. Read by App::wantsContinuousRedraw().
    bool                           wantContinuousRedraw = false;

    // Binary View cursor, mirrored here each frame so the status bar can show it
    // (the tab's cursorVA_ is private). cursorFuncName is the enclosing function.
    uint64_t                       cursorVA       = 0;
    bool                           hasCursor      = false;
    bool                           cursorLive     = false; // cursorVA is a debugger-session VA, not a FILE VA
    DebugTargetIdentity            cursorTarget{}; // owner of cursorVA when cursorLive
    std::string                    cursorFuncName;
    // Runtime (ASLR-translated) cursor address for the debug toolbar's Run to Cursor.
    // Equals cursorVA in the static view; the live view sets it to the runtime VA.
    uint64_t                       runtimeCursorVA = 0;
    DebugTargetIdentity            runtimeCursorTarget{};

    // Ask the Binary View to focus an address (from another tab). Also switches
    // to the Binary View tab.
    void gotoAddress(ImageVA va) {
        requestedFollowRip = false;
        requestedGotoViewValid = false;
        requestedGoto = DocumentLocation{va};
        requestedTab = "Binary View";
    }
    // Like gotoAddress, and also selects the representation (for example the
    // pseudocode of the function containing a referencing instruction).
    void gotoAddressView(ImageVA va, DocumentView view) {
        gotoAddress(va);
        requestedGotoView = view;
        requestedGotoViewValid = true;
    }

    // Like gotoAddress, but `va` is a live (ASLR-relocated) runtime address — e.g. a
    // live-mode Sig Scanner hit. The Binary View opens the live view at it instead of
    // feeding the runtime VA into the file-VA static listing (which would land on the
    // wrong bytes for a relocated process).
    void gotoAddressLive(RuntimeVA va, DebugTargetIdentity target) {
        if (!target.valid()) return;
        requestedFollowRip = false;
        requestedGotoViewValid = false;
        requestedGoto = DocumentLocation{va, target};
        requestedTab = "Binary View";
    }

    void gotoFileOffset(FileOffset offset, const DocumentResultIdentity& owner) {
        const auto current = MakeDocumentResultIdentity(staticDocumentId(), staticImageGeneration(),
            staticBinary().loaded(), staticBinary().contentHash(), staticBinary().imageRevision());
        if (!SameDocumentResultImage(owner, current)) return;
        requestedFollowRip = false;
        requestedGotoViewValid = false;
        requestedFileOffsetOwner = owner;
        requestedGoto = DocumentLocation{offset};
        requestedTab = "Binary View";
    }
    void gotoFileOffset(FileOffset offset) {
        gotoFileOffset(offset, MakeDocumentResultIdentity(staticDocumentId(), staticImageGeneration(),
            staticBinary().loaded(), staticBinary().contentHash(), staticBinary().imageRevision()));
    }

    // Explicitly return to this stopped native instruction and resume following.
    // The consumer rechecks the complete stop before using a delayed request.
    void followInstructionPointer(const DbgSnapshot& snap) {
        const DebugTargetIdentity target{snap.pid, snap.sessionGeneration};
        if (snap.state != DbgState::Paused || snap.cleanupOnly || !snap.registersValid ||
            !target.valid() || !snap.activeTid) return;
        gotoAddressLive(RuntimeVA{snap.regs.rip}, target);
        requestedFollowRip = true;
        requestedFollowRipTid = snap.activeTid;
        requestedFollowRipStop = snap.stopGeneration;
    }

    // Runtime navigation always carries its captured debugger owner. Opening
    // the tools without a destination only requires selecting requestedTab.
    bool openMemoryToolsAt(RuntimeVA va, DebugTargetIdentity target,
                           uint32_t selectionBytes = 1) {
        if (!target.valid()) return false;
        requestedMemory = {};
        requestedMemory.pending = true;
        requestedMemory.address = va;
        requestedMemory.target = target;
        requestedMemory.selectionBytes = selectionBytes ? selectionBytes : 1;
        requestedTab = "Memory Tools";
        return true;
    }

    // Unlike openMemoryToolsAt, this explicitly replaces the scanner inputs.
    // Requiring a complete debugger identity prevents a delayed GML value from
    // being prepared against a different attachment.
    bool prepareMemoryToolsScanAt(RuntimeVA va, DebugTargetIdentity target,
                                  MemoryScanValue value,
                                  uint32_t selectionBytes = 1) {
        if (!target.valid() || !value.valid()) return false;
        requestedMemory = {};
        requestedMemory.pending = true;
        requestedMemory.address = va;
        requestedMemory.target = target;
        requestedMemory.selectionBytes = selectionBytes ? selectionBytes : 1;
        requestedMemory.prepareScan = true;
        requestedMemory.scanValue = std::move(value);
        requestedTab = "Memory Tools";
        return true;
    }

    // A document transaction outside Binary View accepted annotation changes.
    // Binary View consumes this edge to refresh its read-only annotation mirror.
    bool                           projectAnnotationsExternallyChanged = false;

    enum class ProjectSaveState : uint8_t { Clean, Dirty, Saving, Failed };
    ProjectSaveState               projectSaveState = ProjectSaveState::Clean;
    std::string                    projectSaveError;
    std::string                    projectSaveWarning;
    uint64_t                       projectRevision = 0;
    uint64_t                       projectSavedRevision = 0;
    std::chrono::steady_clock::time_point projectDirtySince{};
    std::future<ProjectSaveResult> projectSaveFuture;
    std::thread projectSaveWorker;
    uint64_t                       projectSaveInFlightRevision = 0;
    DocumentSaveTicket             projectSaveInFlightTicket;
    uint64_t                       projectSaveInFlightSequence = 0;
    uint64_t                       projectSaveNextSequence = 1;
    uint64_t                       projectSaveCompletedSequence = 0;

    // Preserve pending view intent until the document accepts the exact saved
    // layout/cursor checkpoint; it is separate from analyst edit history.
    bool markStaticViewCheckpointPending(const DocumentEditTicket& ticket);
    DocumentViewCheckpointResult checkpointStaticView(const DocumentEditTicket& ticket,
        ImageVA cursor, bool cursorValid, const ListingLayout* layout = nullptr);
    // The document already committed its revision; update only the async-save
    // scheduler/mirror, without turning one transaction into two edits.
    void notifyDocumentProjectEdited();
    bool projectDirty() const;

    // All modules of the attached process (the whole app: EXE + DLLs), each loadable
    // from live memory into the disassembler.  Declaration order is load-bearing:
    // documents_ is destroyed first, moduleAnalysis_ joins second, and only then may
    // this registry release the mapped module images borrowed by that global pool.
    ModuleRegistry                 modules;

private:
    // Live-module analysis must never borrow the currently active document's
    // AnalysisService: changing/closing one static tab may cancel only that tab's
    // work.  This app-global pool instead borrows ModuleRegistry::LoadedModule::bin.
    AnalysisService                moduleAnalysis_;

    // Kept after moduleAnalysis_ and ModuleRegistry so static-document workers join
    // first. DocumentContext itself declares its workers after BinaryFile, so they
    // also join before their own static image storage is destroyed.
    DocumentManager                documents_;
    uint64_t                       moduleAnalysisDroppedSeen_ = 0;
    uint32_t                       moduleRegistryPid_ = 0;
    uint64_t                       moduleRegistrySessionGeneration_ = 0;
    bool                           moduleRegistrySessionValid_ = false;
    uint64_t                       documentRetryRevision_ = 1;

    DocumentContext& activeStaticDocument();
    const DocumentContext& activeStaticDocument() const;

public:
    // Narrow metadata command/history boundary; UI code cannot acquire the
    // mutable document owner merely to submit an edit or read its generation.
    DocumentEditTicket staticDocumentEditTicket() const { return activeStaticDocument().editTicket(); }
    uint64_t staticAnnotationGeneration() const { return activeStaticDocument().annotationGeneration(); }
    uint64_t staticOverrideGeneration() const { return activeStaticDocument().overrideGeneration(); }
    uint64_t staticAnalystMetadataGeneration() const { return activeStaticDocument().analystMetadataGeneration(); }
    uint64_t staticWatchGeneration() const { return activeStaticDocument().watchGeneration(); }
    DocumentEditResult editStaticGameMaker(const DocumentEditTicket& ticket, const DocumentGameMakerCommand& command, std::string label) {
        return activeStaticDocument().editGameMaker(ticket, command, std::move(label));
    }
    uint64_t staticBreakpointGeneration() const { return activeStaticDocument().breakpointGeneration(); }
    uint64_t staticViewLayoutGeneration() const { return activeStaticDocument().viewLayoutGeneration(); }
    PreparedDocumentBreakpoint prepareStaticBreakpointEdit(const DocumentEditTicket& ticket,
        const DocumentBreakpointCommand& command, std::string label) {
        return activeStaticDocument().prepareBreakpointEdit(ticket, command, std::move(label));
    }
    PreparedDocumentBreakpoint prepareStaticBreakpointReplay(const DocumentEditTicket& ticket, bool redo) {
        return activeStaticDocument().prepareBreakpointReplay(ticket, redo);
    }
    DocumentEditResult commitStaticBreakpointEdit(PreparedDocumentBreakpoint&& prepared) {
        return activeStaticDocument().commitBreakpointEdit(std::move(prepared));
    }
    DocumentNotesSession beginStaticNotesSession() { return activeStaticDocument().beginNotesSession(); }
    DocumentSynthesisWitness beginStaticSynthesisRequest(ImageVA begin, ImageVA end) {
        return activeStaticDocument().beginSynthesisRequest(begin, end);
    }
    bool validStaticSynthesisWitness(const DocumentSynthesisWitness& witness) const {
        return activeStaticDocument().validSynthesisWitness(witness);
    }
    DocumentConnectionsDraft beginStaticConnectionsDraft() const { return activeStaticDocument().beginConnectionsDraft(); }
    DocumentConnectionsDraft retryStaticConnectionsDraft(const DocumentConnectionsDraft& draft) const {
        return activeStaticDocument().retryConnectionsDraft(draft);
    }
    bool validStaticConnectionsDraft(const DocumentConnectionsDraft& draft) const {
        return activeStaticDocument().validConnectionsDraft(draft);
    }
    PreparedDocumentConnections prepareStaticConnectionsEdit(const DocumentConnectionsDraft& draft,
        const DocumentConnectionsCommand& command, std::string label) {
        return activeStaticDocument().prepareConnectionsEdit(draft, command, std::move(label));
    }
    DocumentEditResult commitStaticConnectionsEdit(PreparedDocumentConnections&& prepared) {
        return activeStaticDocument().commitConnectionsEdit(std::move(prepared));
    }
    DocumentEditResult editStaticAnalystMetadata(const DocumentEditTicket& ticket,
        const DocumentAnalystMetadataCommand& command, std::string label) {
        return activeStaticDocument().editAnalystMetadata(ticket, command, std::move(label));
    }
    SemanticTransferImageSnapshot captureStaticSemanticTransferImage() const {
        return activeStaticDocument().captureSemanticTransferImage();
    }
    DocumentSemanticTransferResult transferStaticSemanticMetadata(const DocumentEditTicket& ticket,
        const DocumentSemanticTransferSelection& selection, std::string label) {
        return activeStaticDocument().transferSemanticMetadata(ticket, selection, std::move(label));
    }
    DocumentEditResult editStaticOverrides(const DocumentEditTicket& ticket,
        const DocumentOverrideCommand& command, std::string label) {
        return activeStaticDocument().editOverrides(ticket, command, std::move(label));
    }
    DocumentEditResult editStaticAnnotations(const DocumentEditTicket& ticket,
        const DocumentEditCommand& command, std::string label) {
        return activeStaticDocument().editAnnotations(ticket, command, std::move(label));
    }
    PreparedDocumentPatch prepareStaticPatchEdit(const DocumentPatchCommand& command, std::string label) {
        return activeStaticDocument().preparePatchEdit(staticDocumentEditTicket(), command, std::move(label));
    }
    void pollStaticLivePatch(LivePatchWorkflow& workflow) { workflow.poll(&activeStaticDocument()); }
    DocumentEditResult commitStaticPatchEdit(PreparedDocumentPatch&& prepared,
        DocumentLiveImageCommit policy = DocumentLiveImageCommit::InvalidateMappedIdentity) {
        return activeStaticDocument().commitPatchEdit(std::move(prepared), policy);
    }
    DocumentPatchRecoveryResult recoverStaticSavedPatches(
        const DocumentPatchRecoveryCommand& command = RetrySavedDocumentPatches{}) {
        return activeStaticDocument().recoverSavedPatches(staticDocumentEditTicket(), command);
    }
    DocumentEditResult replayStaticProjectEdit(const DocumentEditTicket& ticket, bool redo) {
        return activeStaticDocument().replayProjectEdit(ticket, redo);
    }
    const DocumentProjectEdit* nextStaticProjectEdit(bool redo) const { return activeStaticDocument().nextProjectEdit(redo); }
    void clearStaticProjectHistory() { activeStaticDocument().clearProjectHistory(); }

    // Active-document compatibility boundary used by existing tabs. The fixed
    // single-window shell switches this facade only at a frame boundary; each
    // owner and its workers remain in DocumentManager. Live services stay global.
    const BinaryFile& staticBinary() const { return activeStaticDocument().binary(); }
    const BinaryFile& staticBinary() { return activeStaticDocument().binary(); }
    const ProjectState& staticProject() const { return activeStaticDocument().project(); }
    AnalysisService& staticAnalysis() { return activeStaticDocument().analysis(); }
    const AnalysisService& staticAnalysis() const { return activeStaticDocument().analysis(); }
    DocumentAnalysisCache& staticAnalysisCache() { return activeStaticDocument().cache(); }
    DocumentNavigation& staticNavigation() { return activeStaticDocument().navigation(); }
    const DocumentAnalysisCache& staticAnalysisCache() const { return activeStaticDocument().cache(); }
    CodeExportService& staticCodeExport() { return activeStaticDocument().codeExport(); }
    IDisassembler* staticDisassembler() { return activeStaticDocument().decoder(); }
    const IDisassembler* staticDisassembler() const { return activeStaticDocument().decoder(); }
    Engine staticEngine() const { return activeStaticDocument().engine(); }
    Arch staticArch() const { return activeStaticDocument().arch(); }
    DecoderConfig staticDecoderConfig() const { return activeStaticDocument().decoderConfig(); }
    const JavaScanResult& staticJavaInfo() const { return activeStaticDocument().javaInfo(); }
    const RuntimeScanResult& staticRuntimeInfo() const { return activeStaticDocument().runtimeInfo(); }
    const FirmwareDetection& staticFirmwareInfo() const { return activeStaticDocument().firmwareInfo(); }
    const DocumentRuntimeMetadata& staticRuntimeMetadata() const {
        return activeStaticDocument().runtimeMetadata();
    }
    void setStaticDebugImageIdentity(
        DocumentRuntimeMetadata::LiveImageIdentity identity) {
        activeStaticDocument().setDebugImageIdentity(std::move(identity));
    }
    void invalidateStaticDebugImageIdentity() noexcept {
        activeStaticDocument().invalidateDebugImageIdentity();
    }
    DocumentId staticDocumentId() const { return activeStaticDocument().id(); }
    uint64_t staticImageGeneration() const { return activeStaticDocument().imageGeneration(); }
    uint64_t staticProjectRevision() const { return activeStaticDocument().revision(); }
    uint64_t documentRetryRevision() const { return documentRetryRevision_; }

    struct StaticDocumentSummary {
        DocumentId  id;
        std::string title;
        std::string path;
        std::string format;
        bool        loaded = false;
        bool        mapped = false;
        bool        dirty = false;
        bool        active = false;
    };

    struct DocumentCommandOutcome {
        bool        hadCommand = false;
        bool        success = false;
        bool        activeChanged = false;
        bool        opened = false;
        bool        closed = false;
        bool        browseArchive = false;
        DocumentId  previous;
        DocumentId  current;
        DocumentId  retired;
        bool        liveModule = false;
        bool        liveSourceSuperseded = false;
        LiveDocumentOpenOrigin liveOrigin = LiveDocumentOpenOrigin::Manual;
        uint32_t    livePid = 0;
        uint64_t    liveSessionGeneration = 0;
        uint64_t    liveBase = 0;
        std::string error;
        std::string warning;
        uint64_t    liveModuleGeneration = 0;
        bool        refreshIncomplete = false; // document committed; optional view metadata needs refresh
    };

    struct BinaryLoadPoll {
        bool completed = false;
        bool success = false; // candidate was staged as a document command
        bool cancelled = false;
        bool offerRaw = false;
        bool redirectToSources = false;
        std::string path;
        std::string error;
        DocumentCommandOutcome liveOutcome; // originating live handoff, including worker failure
    };

    using PrepareDocumentUi =
        std::function<bool(DocumentId, bool closing, std::string& error)>;

    // Topology mutations are queued while ImGui is rendering and applied once
    // the frame has released every tab-local reference. This is the narrow UI
    // facade over DocumentManager; callers never retain DocumentContext pointers.
    std::vector<StaticDocumentSummary> staticDocuments() const;
    size_t staticDocumentCount() const { return documents_.size(); }
    void setTypeDraftPending(DocumentId id, bool pending);
    bool captureTypeDraftSource(DocumentId id, TypeId type,
        DocumentTypeDraftSource& source, std::string& error) const;
    bool retryTypeDraftSource(DocumentTypeDraftSource& source, std::string& error) const;
    bool commitTypeDefinition(const DocumentTypeDraftSource& source,
        const TypeDefinition& definition, bool persist, std::string& error);
    bool commitTypeEdits(DocumentId id, uint64_t imageGeneration,
        const TypeDefinition* definition, const TypeBinding* binding, bool persist, std::string& error);
    bool commitTypeBinding(DocumentId id, uint64_t imageGeneration,
        const TypeBinding& binding, bool persist, std::string& error);
    uint64_t staticTypeGeneration() const { return activeStaticDocument().typeGeneration(); }
    DocumentEditResult editStaticTypes(const DocumentEditTicket& ticket,
        const DocumentTypesCommand& command, std::string label) {
        return activeStaticDocument().editTypes(ticket, command, std::move(label));
    }
    bool queueActivateStaticDocument(DocumentId id);
    bool queueCloseStaticDocument(DocumentId id);
    bool documentCommandPending() const;
    const std::string& documentCommandError() const { return documentCommandError_; }
    DocumentCommandOutcome applyPendingDocumentCommand(
        const PrepareDocumentUi& prepareUi = {});
    bool beginBinaryLoadPath(const std::string& path);
    bool beginRawLoadPath(const std::string& path, uint64_t base, Arch arch,
                          uint64_t entryVA,
                          std::vector<AnalysisLandmark> landmarks,
                          FirmwareDetection firmware,
                          bool entryExplicit = true,
                          ByteOrder byteOrder = ByteOrder::Little,
                          bool riscvCompressed = true);
    void cancelBinaryLoad();
    BinaryLoadPoll pollBinaryLoad();
    bool binaryLoadPending() const { return binaryLoadFuture_.valid(); }

    bool setStaticDecoderConfiguration(Engine engine, Arch arch);
    bool setStaticDecoderConfiguration(const DecoderConfig& decoder);
    size_t writeStaticImage(uint64_t va, const uint8_t* bytes, size_t size) {
        return activeStaticDocument().writeImage(va, bytes, size);
    }
    bool commitStaticPatchedImage(
        std::vector<uint8_t>&& replacement,
        DocumentLiveImageCommit liveImageCommit) {
        return activeStaticDocument().commitPatchedImage(
            std::move(replacement), liveImageCommit);
    }
    bool clearStaticImage(std::string* error = nullptr);
    void rebuildDisassembler() {
        (void)setStaticDecoderConfiguration(staticEngine(), staticArch());
    }

    void openLiveAssemblyView(DebugTargetIdentity target = {}) {
        requestedLiveAssembly = false;
        requestedLiveAssemblyTarget = {};
        if (!target.valid()) {
            const auto snapshot = debug.snapshot();
            if (snapshot.state == DbgState::Running || snapshot.state == DbgState::Paused)
                target = {snapshot.pid, snapshot.sessionGeneration};
        }
        if (!target.valid()) return;
        requestedTab = "Binary View";
        requestedLiveAssemblyTarget = target;
        requestedLiveAssembly = true;
    }

    void openCrackmeTriage(
        TriageWorkspaceView view = TriageWorkspaceView::StartHere) {
        requestedTriageView = view;
        requestedTriageAuthorizationFlow.clear();
        requestedTriageStartupEntitlementLead = false;
        requestedCrackmeTriage = true;
        if (requestedGoto.addressSpace() == DocumentAddressSpace::FileOffset)
            requestedGoto = {};
        requestedTab = "Binary View";
    }

    void openCrackmeAuthorization(std::string flowId = {}) {
        openCrackmeTriage(TriageWorkspaceView::Authorization);
        requestedTriageAuthorizationFlow = std::move(flowId);
    }

    void openCrackmeStartupEntitlementLead() {
        openCrackmeAuthorization();
        requestedTriageStartupEntitlementLead = true;
    }

    void openCrackmeAuthorizationAtFileOffset(FileOffset fileOffset,
                                              std::string flowId = {}) {
        openCrackmeAuthorization(std::move(flowId));
        gotoFileOffset(fileOffset);
    }

    void openCrackmeTriageAtFileOffset(FileOffset fileOffset) {
        openCrackmeTriage(TriageWorkspaceView::NetworkTrail);
        gotoFileOffset(fileOffset);
    }

    void openLiveObservation() {
        if (staticBinary().loaded()) {
            requestedLiveObservationDocument = staticDocumentId();
            requestedLiveObservationImageGeneration = staticImageGeneration();
        } else {
            requestedLiveObservationDocument = {};
            requestedLiveObservationImageGeneration = 0;
        }
        requestedLiveObservation = true;
        requestedTab = "Communications";
    }

    bool binaryDebugArchitectureMatches() const {
        return (staticBinary().machine() == MachineArch::X86 && staticArch() == Arch::X86) ||
               (staticBinary().machine() == MachineArch::X64 && staticArch() == Arch::X64);
    }

    // Static breakpoint actions may also be prepared for a raw image, whose
    // architecture is explicitly chosen in Open as Raw and therefore has no
    // MachineArch header value.  Structured images must agree with their
    // recorded machine so changing only the decoder menu cannot expose x86
    // debugger operations for an ARM (or other non-x86) binary.
    bool debuggerActionsMatchImage() const {
        if (!ArchSupportsDebugger(staticArch())) return false;
        return staticBinary().format() == BinFormat::Raw || binaryDebugArchitectureMatches();
    }

    // Resolve the exact loaded module that corresponds to the active static
    // image. Both on-disk and mapped documents require a fresh validated
    // PID/session/base/path stamp; the on-disk stamp is granted only after
    // backing-file identity + byte equality checks. Both enforce target bitness.
    bool debuggerRuntimeImage(const DbgSnapshot& snap, uint64_t& baseOut,
                              uint64_t& sizeOut) const;
    // Checked file-VA -> runtime-VA translation through debuggerRuntimeImage.
    // Returns false instead of guessing when identity/range evidence is absent.
    bool debuggerStaticRuntimeVA(const DbgSnapshot& snap, uint64_t fileVA,
                                 uint64_t& runtimeVA) const;

    // Session-scoped read-only pairing between an open unpacked analysis PE
    // (e.g. `MyApp.static-unpacked.exe`) and the attached real process's main
    // module (`MyApp.exe`). Preserves the analyst's unpacked document, enables
    // live dynamic-string traceback to unpacked VAs/gates, and never widens
    // FILE->LIVE write authority.
    struct UnpackedLivePairing {
        bool        active = false;
        uint32_t    pid = 0;
        uint64_t    sessionGeneration = 0;
        uint64_t    moduleBase = 0;
        uint64_t    moduleSize = 0;
        uint64_t    moduleLoadGeneration = 0;
        std::string moduleName;
        std::string modulePath;
        DocumentId  unpackedDocumentId{};
        uint64_t    unpackedImageGeneration = 0;
    };
    UnpackedLivePairing            unpackedLivePairing;
    bool debuggerPairedUnpackedImage(const DbgSnapshot& snap, uint64_t& baseOut,
                                     uint64_t& sizeOut) const;
    // Checked file-VA -> runtime-VA translation through debuggerPairedUnpackedImage.
    // Used strictly for live breakpoint arming, HW watchpoints, and read-only
    // live-to-unpacked observation/path mapping (never for FILE->LIVE memory writes).
    bool debuggerPairedUnpackedRuntimeVA(const DbgSnapshot& snap, uint64_t fileVA,
                                         uint64_t& runtimeVA) const;
    // Checked live-VA -> unpacked file-VA translation through debuggerPairedUnpackedImage
    // for highlighting live RIP, breakpoint hits, and observed execution paths in
    // the open unpacked disassembly view.
    bool debuggerPairedUnpackedLiveToStaticVA(const DbgSnapshot& snap, uint64_t liveVA,
                                              uint64_t& fileVA) const;

    // True when Launch & Debug can hand the loaded binary to CreateProcess: a PE
    // image opened from disk. Live memory mappings have no launchable file behind
    // them, and Windows can't start ELF/Mach-O/.class/raw images directly.
    bool binaryLaunchable() const {
        return staticBinary().loaded() && !staticBinary().isMappedImage() &&
               (staticBinary().format() == BinFormat::PE32 || staticBinary().format() == BinFormat::PE32Plus) &&
               !staticBinary().isDll() && binaryDebugArchitectureMatches();
    }
    // Capture one coherent pre-launch proof for Authorization Watch: full
    // immutable analyzed bytes plus the exact identity of the handle whose
    // contents were compared. CREATE_PROCESS must validate both again.
    bool captureStaticAuthorizationWatchSourceEvidence(
        AuthorizationWatchPlan& plan) const;

    // True when the active file is a supported on-disk PE DLL. Detailed export,
    // entry-point, and bitness validation is presented by the launch modal.
    bool binaryDllDebuggable() const {
        return staticBinary().loaded() && !staticBinary().isMappedImage() && staticBinary().isDll() &&
               (staticBinary().format() == BinFormat::PE32 || staticBinary().format() == BinFormat::PE32Plus) &&
               binaryDebugArchitectureMatches();
    }

    // Launch the loaded binary under the debugger and open the
    // live view after exact-owner completion. The UI only enqueues startup.
    uint64_t debugLaunchRequest = 0;
    DocumentId debugLaunchDocument{};
    uint64_t debugLaunchImageGeneration = 0;
    std::string lastDebugLaunchExecutable;
    bool lastDebugLaunchBreakAtEntry = true;
    bool lastDebugLaunchRunFreely = false;

    uint64_t requestDebugLaunch(DbgLaunchRequest request, std::string& err) {
        if (managedDebugActive()) { err = "Disconnect the .NET / C# session before starting native debugging."; return 0; }
        const std::string launchedExe = request.executable;
        const bool launchedBreakAtEntry = request.breakAtEntry;
        const bool launchedRunFreely = request.runFreely;
        const uint64_t id = debug.requestLaunch(std::move(request), &err);
        if (id) {
            debugLaunchRequest = id;
            debugLaunchDocument = staticDocumentId();
            debugLaunchImageGeneration = staticImageGeneration();
            lastDebugLaunchExecutable = launchedExe;
            lastDebugLaunchBreakAtEntry = launchedBreakAtEntry;
            lastDebugLaunchRunFreely = launchedRunFreely;
        }
        return id;
    }
    uint64_t requestDebugDllLaunch(DllDebugLaunchPlan plan, std::string& err) {
        if (managedDebugActive()) { err = "Disconnect the .NET / C# session before starting native debugging."; return 0; }
        const uint64_t id = debug.requestLaunchDll(std::move(plan), &err);
        if (id) {
            debugLaunchRequest = id;
            debugLaunchDocument = staticDocumentId();
            debugLaunchImageGeneration = staticImageGeneration();
        }
        return id;
    }
    bool debugLaunchSourceCurrent(uint64_t requestId) const {
        return requestId && requestId == debugLaunchRequest &&
            debugLaunchDocument == staticDocumentId() &&
            debugLaunchImageGeneration == staticImageGeneration();
    }

    // If the active image is a static-recovered residual-protector artifact
    // (e.g. foo.static-unpacked.exe), locate the original packed sibling foo.exe.
    std::string findOriginalPackedExecutable() const;

    // Companion lookup: if the active image is a packed executable (e.g. foo.exe),
    // locate any previously created unpacked artifact (foo.static-unpacked.exe,
    // foo.unpacked.exe, foo.passive-reconstructed.exe, etc.) so the analyst can
    // reopen their saved creation immediately without unpacking again.
    std::string findSavedUnpackedCreation() const;

    // Shared toolbar / command palette / Binary View Run path. True means queued.
    // The default runs to the PE entry; false retains the initial system stop.
    bool launchAndDebug(std::string& err, bool breakAtEntry = true,
                        bool runAsInvoker = false, bool runFreely = false);

    // Opens a Win32 file dialog and loads the chosen binary. Returns true on
    // success. Defined in App.cpp (uses commdlg). Callable from any tab.
    bool openBinaryDialog();

    // Load a binary by path (saving the current project first, picking the arch
    // from the file header, and loading any saved analysis). Shared by the file
    // dialog and the Projects tab. Returns false if the file can't be loaded.
    bool loadBinaryPath(const std::string& path);
    // Load a flat code blob with an explicit architecture and entry point. The
    // entry and named firmware landmarks are validated against the staged image
    // before the current target is replaced, including a legitimate VA 0 entry.
    bool loadRawPath(const std::string& path, uint64_t base, Arch a,
                     uint64_t entryVA,
                     std::vector<AnalysisLandmark> landmarks = {},
                     FirmwareDetection firmware = {},
                     bool entryExplicit = true,
                     ByteOrder byteOrder = ByteOrder::Little,
                     bool riscvCompressed = true);
    // Queue an ephemeral capture of the exact module selected by the caller.
    // Current target/incarnation must match; same-base replacements cannot inherit
    // the selection. True means admitted, not completed or installed.
    bool loadLiveModule(DebugTargetIdentity expected, const DbgModule& selected,
                        LiveDocumentOpenOrigin origin =
                            LiveDocumentOpenOrigin::Manual);
    bool liveModuleLoadPending() const { return binaryLiveLoadOwner_ && binaryLoadFuture_.valid(); }
    void cancelLiveModuleLoad() { if (liveModuleLoadPending()) cancelBinaryLoad(); }
    const char* liveModuleLoadStatus() const { return liveModuleLoadPending() ? (binaryLoadCancelled_ && binaryLoadCancelled_->load(std::memory_order_acquire) ? "Cancelling live-image load" : "Opening live image") : ""; }
    // Kick off background analysis of a registry module whose image is already loaded
    // (its `bin` populated, e.g. by an "analyze all modules" ReadImage). Tags the job
    // with the module base so its results route to the registry's per-module cache.
    void analyzeModule(LoadedModule& m, bool guess);
    // Adopt global module results every App frame, independent of which document
    // or workbench tab is visible. Failures remain on the registry entry and are
    // also surfaced as a toast.
    void drainModuleAnalysisResults();
    bool moduleAnalysisPending() const { return moduleAnalysis_.bulkPending(); }
    ProgressSnapshot moduleAnalysisProgress() const { return moduleAnalysis_.progress(); }
    size_t moduleAnalysesInFlight() const;
    void cancelModuleAnalysisPending();
    void cancelModuleAnalysisAndWait();
    void clearModules();
    void removeModuleByBase(uint64_t base);
    void synchronizeModuleSession(const DbgSnapshot& snapshot);

    // Persist the current project to its sidecar (no-op if nothing is loaded).
    // The debounced path starts and polls an immutable worker-owned snapshot;
    // close/switch/shutdown joins it so state is never discarded on failure.
    bool beginProjectSave();
    void pollProjectSave();
    bool saveProject();

    ArtifactWriteService artifactWrites;
    uint64_t artifactWriteCompletionRevision = 0;
    bool artifactWriteFailed = false;
    std::string artifactWriteFailure;
    std::function<void(const ArtifactWriteResult&)> artifactWriteCompletion;
    bool queueArtifactWrite(std::function<ArtifactWriteResult()> ownedJob,
        std::string& message,
        std::function<void(const ArtifactWriteResult&)> completion = {});
    void pollArtifactWrites();

    // Open a Save dialog (Markdown / HTML) and queue the chosen analysis report.
    // The format is picked from the chosen file's extension. Returns true on
    // admission; completion/error is reported by pollArtifactWrites on the UI thread.
    bool exportAnalysisFile(const std::string& defaultBaseName,
                             const std::string& markdown, const std::string& html,
                             std::string& msg);

    // Pick a Markdown/HTML destination for the per-document report worker.
    // This performs only the native dialog; generation and atomic installation
    // are owned by CodeExportService after an immutable request is admitted.
    bool selectAnalysisExportPath(const std::string& defaultBaseName,
                                  std::string& pathOut, bool& htmlOut,
                                  std::string& msg);

    // Pick the destination for a background ASM/pseudocode export. This only runs the native
    // save dialog; CodeExportService performs generation and file I/O afterward.
    bool selectCodeExportPath(const std::string& defaultName, CodeExportFormat format,
                              std::string& pathOut, std::string& err);

    // Open a Save dialog and queue owned raw bytes for the chosen file. Used by the
    // Resources tab to dump a resource verbatim or save a reconstructed
    // .bmp/.ico. `filterSpec`/`defExt` are Win32 GetSaveFileName strings (a null
    // filter falls back to All Files). True means queued, never durable success.
    // Optional companion reports are independently atomic; a report failure is
    // a warning on a successfully saved artifact and suppresses automatic loading.
    bool saveBytesFile(const std::string& defaultName, const std::vector<uint8_t>& bytes,
                       std::string& msg,
                       const wchar_t* filterSpec = nullptr, const wchar_t* defExt = nullptr,
                       std::function<void(const ArtifactWriteResult&)> completion = {},
                       std::string reportSuffix = {}, std::string report = {});

private:
    struct LiveModuleLoadSelection {
        DebugTargetIdentity target;
        AttachedModuleIdentity module;
        AttachedFileIdentity backingFile;
        uint64_t captureSize = 0;
        LiveDocumentOpenOrigin origin = LiveDocumentOpenOrigin::Manual;
        DocumentId sourceDocument;
        uint64_t sourceGeneration = 0, sourceRevision = 0;
        bool sourceLoaded = false;
        DecoderConfig sourceDecoder;
        DocumentRuntimeMetadata::LiveImageIdentity imageIdentity;
        std::string filePath;
        std::shared_ptr<const std::vector<uint8_t>> fileBytes;
    };
    bool liveModuleLoadSourceCurrent(const LiveModuleLoadSelection&) const;
    enum class PendingDocumentKind : uint8_t { Open, Activate, Close };
    struct PendingDocumentCommand {
        PendingDocumentKind kind = PendingDocumentKind::Activate;
        DocumentId id;
        std::string title;
        BinaryFile image;
        ProjectState project;
        DecoderConfig decoder;
        DocumentInstallPersistence persistence =
            DocumentInstallPersistence::DurableSnapshot;
        DocumentRuntimeMetadata metadata;
        bool browseArchive = false;
        bool ignoredInvalidRawProject = false;
        std::string projectLoadWarning;
        std::shared_ptr<const LiveModuleLoadSelection> liveLoadOwner;
        bool liveModule = false;
        uint32_t livePid = 0;
        uint64_t liveSessionGeneration = 0;
        uint64_t liveBase = 0;
        uint64_t liveSize = 0;          // captured byte span (bounded)
        uint64_t liveReportedSize = 0;  // SizeOfImage from debugger module record
        uint64_t liveLoadGeneration = 0;
        std::string liveName;
        std::string livePath;
        LiveDocumentOpenOrigin liveOrigin = LiveDocumentOpenOrigin::Manual;
        DocumentId liveSourceDocument{};
        uint64_t liveSourceImageGeneration = 0;
        uint64_t liveSourceImageRevision = 0;
        uint64_t liveSourceEpoch = 0;
    };

    struct RawLoadSelection {
        Arch arch = Arch::X64;
        uint64_t entryVA = 0;
        bool entryExplicit = true;
        ByteOrder byteOrder = ByteOrder::Little;
        bool riscvCompressed = true;
        std::vector<AnalysisLandmark> landmarks;
        FirmwareDetection firmware;
    };

    struct BinaryLoadCandidate {
        bool success = false;
        bool keptFile = false;
        bool cancelled = false;
        bool offerRaw = false;
        bool redirectToSources = false;
        std::string path;
        std::string error;
        BinaryFile image;
        DocumentRuntimeMetadata metadata;
        bool browseArchive = false;
        bool ignoredInvalidRawProject = false;
        std::string projectLoadWarning;
        std::optional<RawLoadSelection> rawSelection;
        std::shared_ptr<const LiveModuleLoadSelection> liveLoadOwner;
    };

    struct LiveModuleLoadControl {
        std::atomic_bool cancelled{false};
        std::atomic<int> phase{0}; // queued, file validation, capture, parse
    };
    struct LiveModuleLoadRequest {
        DebugTargetIdentity target{};
        DbgModule module;
        uint64_t captureSize = 0;
        DocumentRuntimeMetadata metadata;
        DocumentId sourceDocument{};
        uint64_t sourceGeneration = 0;
        uint64_t sourceRevision = 0;
        uint64_t sourceEpoch = 0;
        Engine engine = Engine::Zydis;
        LiveDocumentOpenOrigin origin = LiveDocumentOpenOrigin::Manual;
        std::string filePath;
        std::shared_ptr<const std::vector<uint8_t>> fileBytes;
    };
    struct LiveModuleLoadResult {
        LiveModuleLoadRequest request;
        BinaryFile image;
        Arch arch = Arch::X64;
        bool success = false;
        bool keptFile = false;
        bool cancelled = false;
        std::string error;
    };
    LiveModuleLoadResult buildLiveModuleCandidate(LiveModuleLoadRequest request,
        const std::shared_ptr<LiveModuleLoadControl>& control,
        std::function<void()> testBarrier);
    bool queueDocumentOpen(PendingDocumentCommand command);
    static BinaryLoadCandidate buildBinaryLoadCandidate(
        const std::string& path,
        const std::shared_ptr<std::atomic_bool>& cancelled = {});
    static BinaryLoadCandidate buildRawLoadCandidate(
        const std::string& path, uint64_t base, RawLoadSelection selection,
        const std::shared_ptr<std::atomic_bool>& cancelled = {});
    static BinaryLoadCandidate buildLiveModuleLoadCandidate(Debugger& debugger,
        std::shared_ptr<const LiveModuleLoadSelection> selection,
        const std::shared_ptr<std::atomic_bool>& cancelled);
    bool stageBinaryLoadCandidate(BinaryLoadCandidate candidate);
    bool finishProjectSave(bool wait);
    bool prepareStaticDocumentTransition(std::string* error = nullptr);
    void resetProjectSaveMirrorFromActive();
    bool tryResetProjectSaveMirrorFromActive() noexcept;
    // After binary is loaded: hash it, pull any saved sidecar into `project`,
    // and stamp fresh metadata. Resets `project` when there is no sidecar. When
    // `applySavedArchEngine` is true, a saved engine/arch choice is reapplied to
    // the live context (so a binary reopens as last analyzed); the raw-load path
    // passes false so the arch the user just picked in the dialog wins.
    ProjectState projectForBinary(const BinaryFile& binary, Engine& engine,
                                  Arch& arch, bool applySavedArchEngine = true,
                                  bool loadSavedState = true,
                                  std::string* loadWarning = nullptr) const;

    std::optional<PendingDocumentCommand> pendingDocumentCommand_;
    std::string documentCommandError_;
    detail::OwnedTask<BinaryLoadCandidate> binaryLoadFuture_;
    friend struct AppOwnedTaskTestAccess;
    std::shared_ptr<std::atomic_bool> binaryLoadCancelled_;
    std::string binaryLoadPath_;
    std::shared_ptr<const LiveModuleLoadSelection> binaryLiveLoadOwner_;
};

class App {
    friend struct AdaptiveUnpackUiTestAccess;
    friend struct UnpackEvidenceUiFixtureAccess;
    friend struct AppExitTestAccess;
    friend struct AxiomShellTestAccess;
    friend struct LiveModuleLoadTestAccess;
    friend struct FileWorkflowTestAccess;
public:
    // `startupPath` is the optional file supplied as the first command-line
    // argument (`DisasmStudio <path>`). It is loaded through the same path as
    // File > Open so architecture selection, sidecars, and background analysis
    // stay identical regardless of how the file was opened.
    explicit App(std::string startupPath = {});
    ~App();

    // Native drops and startup arguments share the existing asynchronous loader
    // and frame-boundary document transaction. The retained queue is bounded.
    void queueOpenFiles(std::vector<std::string> paths, size_t omitted = 0);

    void render();              // called once per frame
    bool wantsExit() const { return exit_; }
    // File > Exit and the native close button share the same loss-preventing
    // project flush. A failed save leaves the window open.
    void requestExit();
    bool exitPending() const { return exitPending_; }
    void pollExitWithoutRendering();
    std::string exitFailureReason();

    // True when the UI should keep redrawing every frame rather than sleeping until
    // the next input event: background analysis / live-scan in progress (progress
    // spinners + incoming results), or an active debug session (async state changes
    // + the pulsing RIP/selection highlight). Drives the main loop's idle throttle.
    // Non-const: Debugger::snapshot() takes a lock.
    bool wantsContinuousRedraw();

    // Main-window WM_NCHITTEST consults the empty gap in the integrated
    // brand/menu/caption row. Coordinates are Win32 screen pixels; menus and
    // caption buttons are deliberately excluded by renderMenuBar().
    bool mainTitleBarDragHit(int screenX, int screenY) const {
        return titleDragRegionValid_ &&
               screenX >= titleDragMinX_ && screenX < titleDragMaxX_ &&
               screenY >= titleDragMinY_ && screenY < titleDragMaxY_;
    }

private:
    void renderDocumentStrip(float width = 240.0f, float height = 24.0f);
    void applyPendingDocumentCommand();
    void finishOwnedDocumentLoad(bool success, const std::string& error);
    void recordLiveDocumentOutcome(const AppContext::DocumentCommandOutcome& outcome);
    void retireActiveDocumentRequests();
    void renderMenuBar();
    void renderDebugToolbar(const DbgSnapshot& snap);
    void renderDebugSessionControls(const DbgSnapshot& snap, float availableWidth,
                                    float height, bool executionRequested, bool threadOnly = false);
    bool selectDebugToolbarThread(const DbgSnapshot& snap, uint32_t tid);
    void pollExit();
    void resolveWorkbenchNavigation();                 // apply requests/shortcuts before drawing the strip
    void renderMainWindow(const DbgSnapshot& snap);
    void renderTabCardStrip(const DbgSnapshot& snap);  // contiguous primary workbench navigation
    void renderStatusBar(const DbgSnapshot& snap);
    void openCommandPalette(const DbgSnapshot& snap);  // build the Ctrl+K action list + symbol snapshot
    void notifyDebuggerMutationFailure(const DbgSnapshot& snap);
    static std::string debuggerExitMessage(const DbgSnapshot& snap);
    void maintainInvestigationWorkspace();             // sliced snapshot -> background omnibox index
    void rememberInvestigationQuery(std::string query,
                                    InvestigationIdentity identity);
    void renderHelpWindow();                            // grouped F1 shortcut / interaction reference
    bool startExecutionHistory(const DbgSnapshot& captured);
    void refreshExecutionHistory(const DbgSnapshot& live);
    void openFileDialog();
    void advanceOpenFiles();
    void renderRecentFilesMenu();
    void openRawFileDialog();   // pick a file, then prompt for base + arch
    bool prepareRawLoadPath(const std::string& path);
    void renderRawLoadPopup();
    void renderDllDebugPopup();
    void renderUnpackPopup();
    void beginUnpackObservation();
    void sampleUnpackObservation();
    void rebuildUnpackImage(uint64_t oep, bool hasOep);
    bool saveUnpackArtifacts(bool loadAfterSave);
    bool queueUnpackArtifacts(const std::wstring& destination, bool loadAfterSave,
        std::shared_ptr<const UnpackArtifact>, std::shared_ptr<const UnpackObservationResult>);
    bool requestStaticUnpack(bool automatic = false);
    bool useStaticEntryCandidate();
    bool unpackSourceCurrent() const;
    bool resumeUnpackObservation(DebugPauseIdentity expected);
    void retireUnpackObservation(const char* status) noexcept;
    void pumpRetiredUnpackContinue() noexcept;
    void renderStaticUnpackPopup();
    bool saveStaticUnpackArtifact(int artifactKind, bool loadAfterSave);
    void invalidateStaticUnpackSaveOwnership();
    std::function<void(const ArtifactWriteResult&)> staticUnpackSaveCompletion(
        bool loadable, bool loadAfterSave, bool trusted, bool unknownPeType);
    void renderRepackPopup();
    void runRepackBuild();
    bool saveRepackedArtifact(bool loadAfterSave, bool launchUnderDebugger);
    bool saveUntouchedPristineBaseline();
    bool compileActiveVirtualPatchRules(std::vector<VirtualPatchRule>& outRules, std::string& outErr);
    bool launchUntouchedWithZeroByteDrPatches(bool immediateAttach);
    bool launchUntouchedWithLivePatches();
    void pollRepackLivePatch();
    void runIntegritySanitizeScan();
    void applySelectedSanitizePatches();
    void openPassiveDumpForCurrentTarget();
    void renderPassiveDumpPopup();
    void browsePassiveExecutable();
    bool savePassiveDumpArtifacts(bool loadAfterSave);
    void renderAntiDebugPopup();
    void renderOpenAppPopup();
    void renderElevationPromptPopup();
    void relaunchAsAdministrator();
    void renderSettingsPopup();
    void renderSymbolSettingsPopup();
    void setStealthMode(bool enabled, bool offerRelaunchToast = true);
    bool relaunchIntoStealthHost();
    void applyNativeWindowIdentity();
    void browseDllCustomHost();
    void saveBinaryAs();        // splice accumulated patches into a copy on disk (result -> toast)
    bool savePatchLauncher(bool immediateMode = false); // export .cmd + .dspatch keeping target .exe untouched
    bool openImportPatchCheckpointDialog();             // pick a .dspatch / .patch.json checkpoint to inspect & import
    void renderImportPatchCheckpointPopup();            // modal preview & commit for .dspatch checkpoint import
    bool commitImportedPatchCheckpoint(bool createDedicatedSet, bool includeMismatches);
    void attachRealProcessForUnpacked();                // attach protector-safe to the real process while keeping unpacked PE open
    void extractEmbeddedJar();  // carve ctx_.javaInfo's jar/zip span to a file (result -> toast)
    void openArchiveBrowser();  // snapshot ctx_.javaInfo's archive into archiveBrowser_ + open the popup
    void renderArchiveBrowser(); // "Archive Entries" modal: list / open-as-binary / extract one entry
    void extractArchiveEntryToFile(const JavaZipEntry& e);  // Save dialog writing the DECOMPRESSED entry bytes
    void loadPrefs();           // validated primary / .bak recovery from %APPDATA%
    bool savePrefs();           // flushed atomic replace; false stays visible in status
    void setUiZoomPercent(int percent);
    void closeBinary();         // flush + unload the current binary (menu / file tab / palette)

    AppContext                          ctx_;
    std::vector<std::string>             queuedOpenFiles_;
    std::vector<RecentEntry>             recentFilesMenu_;
    bool                                recentFilesMenuOpen_ = false;
    TraceCoverageSnapshot               traceSnapshot_; // retained across unchanged frames
    ExecutionHistorySnapshot            executionHistory_;
    ui::ExecutionHistoryView             executionHistoryView_;
    std::chrono::steady_clock::time_point executionHistoryPoll_{};
    std::vector<std::unique_ptr<ITab>>  tabs_;
    BinaryViewHostTab*                  binaryView_ = nullptr;  // per-document Binary View owner + investigation source
    InvestigationService                investigation_;         // sole worker for unified index build/query
    ui::CommandPalette                  palette_;               // Ctrl+K command palette
    std::vector<InvestigationRecentQuery> investigationRecentQueries_;
    uint64_t                            investigationRecentRevision_ = 1;
    uint64_t                            investigationSubmittedGeneration_ = 0;
    DebugTargetIdentity                 investigationSubmittedLiveTarget_{};
    int                                 activeTab_ = 0;   // index into tabs_ (primary strip selection)
    uint64_t                            lastDebugLifecycleCompletion_ = 0;
    DebugTargetIdentity                 lastDebugMutationTarget_{};
    uint64_t                            lastDebugMutationRevision_ = 0;
    DebugTargetIdentity                 suppressedLaunchNavigation_{};
    bool                                exit_      = false;
    bool                                exitPending_ = false;
    uint64_t                            exitArtifactRevision_ = 0;
    uint64_t                            exitDebugRequestId_ = 0;
    std::string                         exitFailure_;
    bool                                showDemo_  = false;
    bool                                showHelp_  = false;
    bool                                showAbout_ = false;
    theme::ThemeId                      theme_     = theme::ThemeId::Midnight;
    theme::Density                      density_   = theme::Density::Compact;
    bool                                prefsSaveFailed_ = false;
    std::string                         prefsSaveError_;

    float                               titleDragMinX_ = 0.0f;
    float                               titleDragMinY_ = 0.0f;
    float                               titleDragMaxX_ = 0.0f;
    float                               titleDragMaxY_ = 0.0f;
    bool                                titleDragRegionValid_ = false;

    // Browser-style command-bar address control. It follows the Binary View
    // cursor while idle, but stops mirroring while the analyst is typing.
    char                                toolbarAddress_[32] = {};
    uint64_t                            toolbarAddressMirror_ = 0;
    bool                                toolbarAddressMirrorValid_ = false;
    bool                                toolbarAddressMirrorLive_ = false;
    DebugTargetIdentity                 toolbarAddressMirrorTarget_{};
    bool                                toolbarAddressEditing_ = false;
    DebugTargetIdentity                 toolbarThreadPopupTarget_{};
    DebugHeldStopIdentity               toolbarThreadPopupStop_{};
    DebugCommandId                      toolbarThreadCommand_ = 0;
    bool                                toolbarThreadPopupPaused_ = false;

    // Raw-load prompt state.
    bool                                openRawPopup_ = false;
    std::string                         rawPendingPath_;
    uint64_t                            rawPendingSize_ = 0;
    char                                rawBaseBuf_[32] = "0x140000000";
    char                                rawEntryBuf_[32] = "0x140000000";
    int                                 rawArchSel_   = 2;   // see rawArchFromSelection
    bool                                rawBigEndian_ = false;
    bool                                rawRiscvCompressed_ = true;
    bool                                rawSeedFirmwareLandmarks_ = true;
    FirmwareDetection                   rawFirmware_;
    std::string                         rawFirmwareNote_;

    // Debug-a-DLL prompt. Export choices come from the bounded pure inspection
    // model; launch planning is rebuilt from these fields when the user presses
    // Debug so command-line quoting and breakpoint RVAs have one source of truth.
    struct DllDebugPopupState {
        bool          open = false;
        DllInspection inspection;
        int           selectedExport = -1;
        int           hostMode = 0;       // 0 = system rundll32, 1 = custom executable
        int           customBitness = 0;  // 0 = unknown, 1 = x86, 2 = x64
        bool          breakOnDllMain = true;
        bool          breakOnExport = true;
        char          customHost[4096] = {};
        char          userArguments[4096] = {};
        std::string   error;
    };
    DllDebugPopupState                  dllDebugPopup_;
    struct LiveDocumentAttempt {
        bool     valid = false;
        uint32_t pid = 0;
        uint64_t sessionGeneration = 0;
        uint64_t base = 0;
        uint64_t retryRevision = 0;
        uint64_t moduleGeneration = 0;
        bool automaticRetrySuppressed = false;

        bool matches(uint32_t wantedPid, uint64_t wantedGeneration,
                     uint64_t wantedBase, uint64_t wantedModuleGeneration) const {
            return valid && wantedPid && wantedGeneration && wantedModuleGeneration &&
                   pid == wantedPid && sessionGeneration == wantedGeneration &&
                   base == wantedBase && moduleGeneration == wantedModuleGeneration;
        }
        void clear() { *this = {}; }
    };
    uint32_t                            dllRetargetPid_ = 0;
    uint64_t                            dllRetargetGeneration_ = 0;
    uint64_t                            dllRetargetBase_ = 0;
    uint64_t                            dllRetargetModuleGeneration_ = 0;
    LiveDocumentAttempt                 dllRetargetPending_;
    LiveDocumentAttempt                 dllRetargetFailure_;
    // The main-image/document reconciliation is app-global. Binary View children
    // are retained per document, so their local attach edges cannot own this
    // exact-session decision without re-firing on an ordinary document switch.
    bool                                attachMainDocumentSessionValid_ = false;
    uint32_t                            attachMainDocumentPid_ = 0;
    uint64_t                            attachMainDocumentGeneration_ = 0;
    uint64_t                            attachMainDocumentBase_ = 0;
    uint64_t                            attachMainDocumentModuleGeneration_ = 0;
    LiveDocumentAttempt                 attachMainDocumentPending_;
    LiveDocumentAttempt                 attachMainDocumentFailure_;

    // Adaptive generic-unpack workflow. Telemetry/scoring lives in the pure
    // UnpackEngine; this state only owns the live sampler and modal choices.
    struct UnpackPopupState {
        bool open = false;
        bool closeAfterDocumentLoad = false;
        bool observing = false;
        bool waitingForInitialBreak = false;
        uint64_t launchRequestId = 0;
        DebugCommandId continueRequest = 0;
        DocumentId sourceDocument{};
        uint64_t sourceImageGeneration = 0;
        uint64_t sourceImageRevision = 0;
        DecoderConfig sourceDecoder;
        std::shared_ptr<const UnpackFileMetadata> sourceImage;
        uint64_t request = 0;
        bool initialCapturePending = false;
        DebugPauseIdentity initialPause;
        DebugTargetIdentity target{};
        AttachedModuleIdentity moduleIdentity{};
        bool pauseRequested = false;
        bool containedLaunch = true;
        bool autoRun = true;
        bool autoPause = true;
        bool loadAfterSave = true;
        int strategy = 0; // UnpackStrategy enum order
        int intervalMs = 300;
        int timeoutMs = 30000;
        uint64_t moduleBase = 0;
        uint64_t moduleSize = 0;
        uint64_t startedTick = 0;
        uint64_t lastProbeTick = 0;
        uint64_t runStartedTick = 0;
        uint64_t accumulatedRunMs = 0;
        char manualOep[32] = {};
        std::string error;
        const char* status = "";
    };
    UnpackPopupState                   unpackPopup_;
    AdaptiveUnpackService              unpackService_;
    uint64_t                           nextUnpackRequest_ = 1;
    DebugTargetIdentity                retiringUnpackTarget_{};
    DebugCommandId                     retiringUnpackContinue_ = 0;

    // Dependency-free static packed-PE recovery runs on its own worker. The
    // UI keeps both reconstructed and mapped artifacts available so a partial
    // recovery is inspectable instead of being reduced to a success/fail toast.
    struct StaticUnpackPopupState {
        bool open = false;
        bool closeAfterDocumentLoad = false;
        bool rebuildDiskPe = true;
        bool loadAfterSave = true;
        bool carryAnalystContext = true;
        int strategy = static_cast<int>(StaticUnpackStrategy::Auto);
        int maxOutputMiB = 512;
        int maxDictionaryMiB = 64;
        char oep[32] = {};
        std::string sourcePath;
        uint64_t sourceHash = 0;
        uint64_t sourceRevision = 0;
        bool sourceWasDll = false;
        StaticUnpackResult result;
        std::string error;
    };
    StaticUnpackPopupState             staticUnpackPopup_;
    StaticUnpackService                staticUnpackService_;
    uint64_t                          staticUnpackGeneration_ = 0;
    DocumentId                        staticUnpackSourceDocument_{};
    uint64_t                          staticUnpackSourceImageGeneration_ = 0;
    uint64_t                          pendingStaticUnpackLoadGeneration_ = 0;

    struct PassiveDumpPopupState {
        bool open = false;
        bool requestLaunchMode = false;
        bool closeAfterDocumentLoad = false;
        bool launchMode = false;
        bool suspendFinal = true;
        bool rebuildImports = true;
        bool normalizeRelocations = true;
        bool loadAfterSave = true;
        int timing = static_cast<int>(PassiveTiming::AutoSettle);
        int sampleIntervalMs = 250;
        int maxWatchMs = 60000;
        int stableSamples = 4;
        uint32_t selectedPid = 0;
        char processFilter[96] = {};
        char launchPath[4096] = {};
        char launchArguments[8192] = {};
        char workingDirectory[4096] = {};
        char manualOep[32] = {};
        std::vector<PassiveProcessInfo> processes;
        PassiveDumpResult result;
        std::string error;
    };
    PassiveDumpPopupState              passiveDumpPopup_;
    PassiveDumpService                 passiveDumpService_;
    uint64_t                           passiveResultGeneration_ = 0;

    enum class PendingDocumentLoadOwner : uint8_t {
        None = 0,
        AdaptiveUnpack,
        StaticUnpack,
        PassiveDump,
    };
    PendingDocumentLoadOwner           pendingDocumentLoadOwner_ =
        PendingDocumentLoadOwner::None;

    bool                               antiDebugPopupOpen_ = false;
    AntiDebugPolicy                    antiDebugDraft_{};
    std::array<char, 128>              antiDebugPinnedRvasBuf_{};
    std::string                        antiDebugError_;
    DocumentResultIdentity             antiDebugFindingsOwner_;
    uint64_t                           antiDebugFindingsPolicyDigest_ = 0;
    std::vector<StaticAntiDebugFinding> antiDebugFindings_;

    struct RepackPopupState {
        bool open = false;
        int sourceMode = 0; // 0 = Active working (patched), 1 = Pristine baseline
        int strategy = 0;   // 0 = Auto, 1 = UPX0/UPX1 Container, 2 = In-Place PE + CheckSum Repair
        bool stripInvalidatedAuthenticode = true;
        bool carryContext = true;
        bool loadAfterSave = true;
        int liveSettleDelayMs = 0;
        int liveTimeoutMs = 20000;
        DocumentId sourceDocument{};
        uint64_t sourceImageGeneration = 0;
        uint64_t sourceImageRevision = 0;
        PeRepackResult result;
        StartupSmokeTestResult smokeResult;
        IntegritySanitizeReport sanitizeReport;
        std::vector<uint8_t> sanitizeSelected;
        char testLoginName[128] = "Alice";
        char testLoginDate[64]  = "2026-01-15";
        char testLicenseKey[128] = "DS-2026-OK";
        std::string error;
    };
    RepackPopupState                   repackPopup_;

    struct DelayedStealthAttachState {
        bool active = false;
        uint32_t pid = 0;
        ProcessMemoryIdentity identity{};
        uint64_t moduleBase = 0;
        uint64_t startTickMs = 0;
        uint64_t lastPollTickMs = 0;
        uint64_t matchedTickMs = 0;
        uint32_t settleDelayMs = 1500;
        uint32_t timeoutMs = 20000;
        std::string targetExe;
        std::string targetName;
        std::string status;
        std::vector<VirtualPatchRule> rules;
        ProcessMemorySession session;
    };
    DelayedStealthAttachState          delayedStealthAttach_;

    struct StealthVirtualPatchSyncState {
        bool active = false;
        uint64_t startTickMs = 0;
        uint64_t lastPollTickMs = 0;
        uint64_t unpackedObservedTickMs = 0;
        uint32_t timeoutMs = 20000;
        bool syncRequested = false;
        std::vector<VirtualPatchRule> rules;
    };
    StealthVirtualPatchSyncState       stealthVirtualPatchSync_;

    struct RepackLivePatchState {
        bool active = false;
        uint32_t pid = 0;
        ProcessMemoryIdentity identity{};
        uint64_t moduleBase = 0;
        uint64_t startTickMs = 0;
        uint64_t lastPollTickMs = 0;
        uint64_t matchedTickMs = 0;
        uint32_t settleDelayMs = 1500;
        uint32_t timeoutMs = 20000;
        std::string targetName;
        std::string status;
        std::vector<PeRepackPatchSpan> spans;
        ProcessMemorySession session;
    };
    RepackLivePatchState               repackLivePatch_;

    struct OpenAppPopupState {
        bool open = false;
        bool armRecommendedHideDebugger = true;
        int selected = -1;
        char filter[160] = {};
        std::vector<InstalledAppInfo> apps;
        std::string status;
        std::string error;
    };
    OpenAppPopupState                  openAppPopup_;
    InstalledAppCatalog                installedAppCatalog_;
    bool                               elevationPromptOpen_ = false;
    std::string                        elevationPromptExecutable_;
    bool                               elevationPromptBreakAtEntry_ = true;
    bool                               elevationPromptRunFreely_ = false;

    bool                               settingsPopupOpen_ = false;
    bool                               symbolSettingsOpen_ = false;
    bool                               symbolNetworkDraft_ = false;
    bool                               symbolSourceDraft_ = true;
    bool                               symbolTypesDraft_ = true;
    bool                               symbolLocalsDraft_ = true;
    char                               symbolCacheDraft_[4096] = {};
    char                               symbolServerDraft_[2048] = {};
    std::string                        symbolSettingsError_;

    // Archive-entries browser state, snapshotted at open time: "Open as binary"
    // replaces the loaded binary while the popup is up, so entry extraction always
    // retains immutable source bytes instead of touching a replaced document.
    struct ArchiveBrowserState {
        bool        open = false;          // open-request flag, consumed by renderArchiveBrowser
        std::string sourcePath;            // file containing the archive (UTF-8, as BinaryFile::path)
        std::string sourceName;            // display base name of sourcePath
        std::shared_ptr<const std::vector<uint8_t>> sourceBytes;
        uint64_t    zipBase = 0;           // file offset of the zip start (javaInfo.jarOffset)
        std::vector<JavaZipEntry> entries; // central-directory snapshot (capped upstream)
        char        filter[128] = {};
        int         selected = -1;
    };
    ArchiveBrowserState                 archiveBrowser_;

    struct ImportPatchCheckpointState {
        bool open = false;
        bool createDedicatedSet = true;
        bool includeMismatches = false;
        std::string sourcePath;
        std::string sourceName;
        char setNameBuf[128] = {};
        PatchLauncherManifest manifest;
        PatchCheckpointImportPlan plan;
        std::string error;
    };
    ImportPatchCheckpointState          importCheckpoint_;

};

} // namespace ds
