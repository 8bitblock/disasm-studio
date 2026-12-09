#pragma once
//
// DocumentContext.h
// Core ownership boundary for one static-analysis document and a deterministic,
// bounded collection of those documents.  Debugger, JDWP, and Prism targets are
// deliberately absent: they remain app-global while each document owns its
// services; jobs retain immutable image snapshots across document edits.
//
// This is a Core foundation only.  The fixed-window document tab strip and the
// migration of AppContext/BinaryView state onto this owner are separate UI work.

#include "AnalysisService.h"
#include "BinaryFile.h"
#include "CodeExport.h"
#include "DebugTargetIdentity.h"
#include "DocumentNavigation.h"
#include "DocumentEdit.h"
#include "DocumentPatch.h"
#include "DocumentOverride.h"
#include "DocumentSemanticTransfer.h"
#include "DocumentAnalystMetadata.h"
#include "DocumentBreakpoint.h"
#include "DocumentTypes.h"
#include "DocumentGameMaker.h"
#include "DocumentConnections.h"
#include <stdexcept>
#include "FirmwareSniffer.h"
#include "JavaScan.h"
#include "PackerDetect.h"
#include "Project.h"
#include "RuntimeScan.h"
#include "XrefIndex.h"

#include <cstddef>
#include <cstdint>
#include <deque>
#include <list>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace ds {

// Immutable-result holders which otherwise tend to leak back into one app-wide
// cache.  AnalysisService additionally owns its bounded derived-pass LRU; both
// layers therefore follow the document's image lifetime.
// A view checkpoint is not analyst undo history. Failures use static diagnostics
// so allocation refusal can leave both the saved state and pending draft intact.
struct DocumentViewCheckpointResult {
    bool accepted = false;
    bool layoutChanged = false;
    const char* error = nullptr;
};
struct ListingLayout;

struct DocumentAnalysisProvenance {
    uint64_t decoderSignature = 0;
    uint64_t overrideDigest = 0;
    bool valid = false;
    bool matches(uint64_t decoder, uint64_t overrides) const {
        return valid && decoderSignature == decoder && overrideDigest == overrides;
    }
};

struct DocumentAnalysisCache {
    uint64_t imageRevision = 0;
    uint64_t analysisEpoch = 0;
    std::shared_ptr<const std::vector<StrResult>> strings;
    bool stringsTruncated = false; // FILE result coverage, independent of the live Strings view
    std::shared_ptr<const std::vector<FuncResult>> functions;
    std::shared_ptr<const CodeDataMap> codeData;
    std::shared_ptr<const XrefIndex> xrefs;
    std::shared_ptr<const CrackmeTriageReport> crackmeTriage;
    DocumentAnalysisProvenance functionProvenance, codeDataProvenance;
    DocumentAnalysisProvenance xrefProvenance, triageProvenance;

    bool matches(const BinaryFile& binary, uint64_t epoch) const {
        return binary.loaded() && imageRevision == binary.imageRevision() &&
               analysisEpoch == epoch;
    }
    void clear();
};

enum class DocumentLifecycle : uint8_t { Open = 0, Closing, Closed };

struct DocumentRuntimeMetadata {
    struct LiveImageIdentity {
        bool        valid = false;
        uint32_t    pid = 0;
        uint64_t    sessionGeneration = 0;
        uint64_t    moduleBase = 0;
        uint64_t    moduleSize = 0;
        std::string moduleName;
        std::string modulePath;
        uint64_t    moduleLoadGeneration = 0;
    } liveImage;
    JavaScanResult    java;
    RuntimeScanResult runtime;
    FirmwareDetection firmware;
    // Load-time packer/protector triage of the pristine file image. Scored
    // hypotheses only; later patches do not refresh it.
    PackerReport      packer;
    // Provenance carried across unpack / repack workflows (populated from
    // project sidecar provenance lines or live workflow handoff).
    struct UnpackProvenance {
        bool        present = false;
        std::string sourcePath;
        uint64_t    sourceHash = 0;
        std::string method;
        uint64_t    reconstructedOepVA = 0;
        size_t      carriedAnnotations = 0;
    } unpackProvenance;
    struct RepackProvenance {
        bool        present = false;
        std::string parentUnpackedPath;
        uint64_t    parentHash = 0;
        uint32_t    stubEntryRva = 0;
        uint32_t    originalEntryRva = 0;
        size_t      appliedPatchBytes = 0;
        bool        roundTripVerified = false;
        std::vector<std::string> warnings;
    } repackProvenance;
};

enum class DocumentSaveState : uint8_t { Clean = 0, Dirty, Saving, Failed };

// Every installed image states its durable relationship explicitly.  A restored
// sidecar is already durable, a newly synthesized file/raw project must receive
// an initial save even before the analyst edits it, and a live mapped image is
// deliberately session-only.
enum class DocumentInstallPersistence : uint8_t {
    DurableSnapshot = 0,
    RequiresInitialSave,
    Ephemeral,
};

// Ordinary file opens canonicalize by content hash. A debugger memory capture
// instead represents one exact live session and must receive a fresh image
// generation even when an older ephemeral capture has identical bytes.
enum class DocumentOpenReuse : uint8_t {
    ReuseContentHash = 0,
    AlwaysCreate,
};

// A full-image patch commit must state what happened to an already-verified
// mapped debugger image.  File-backed documents retain their existing
// conservative invalidation behavior regardless of this value.  Preserving a
// mapped identity is only valid for an exact live mirror (or a same-turn mirror
// attempt whose caller will invalidate immediately if it does not complete).
enum class DocumentLiveImageCommit : uint8_t {
    PreserveVerifiedIdentity = 0,
    InvalidateMappedIdentity,
};

// Identity carried by an external asynchronous writer.  `imageGeneration`
// prevents a completion for an older image in the same DocumentContext from
// acknowledging (or failing) its replacement; `revision` permits a completed
// older snapshot to coexist with newer in-memory edits.
struct DocumentSaveTicket {
    DocumentId document;
    uint64_t imageGeneration = 0;
    uint64_t revision = 0;
    uint64_t cursor = 0;
    bool cursorValid = false;

    explicit operator bool() const {
        return static_cast<bool>(document) && imageGeneration != 0;
    }
};

// The document stamps the payload and receipt together. Allocation-free moves
// transfer its immutable snapshot to a writer without retaining a document.
class PreparedDocumentSave {
    friend class DocumentContext;
    std::unique_ptr<ProjectState> snapshot_;
    DocumentSaveTicket ticket_;
    const char* error_ = nullptr;
public:
    PreparedDocumentSave() noexcept = default;
    PreparedDocumentSave(PreparedDocumentSave&&) noexcept = default;
    PreparedDocumentSave& operator=(PreparedDocumentSave&&) noexcept = default;
    bool ready() const noexcept { return snapshot_ != nullptr; }
    const ProjectState& snapshot() const noexcept { return *snapshot_; }
    DocumentSaveTicket ticket() const noexcept { return ticket_; }
    const char* error() const noexcept { return error_; }
};

// The UI injects its chosen durable store (normally the atomic Project sidecar
// writer).  The callback receives an immutable, fully stamped snapshot and may
// report a user-facing error.  Keeping the abstraction here avoids coupling the
// Core lifetime owner to Win32 UI or a particular storage location.
using DocumentSaveCallback =
    std::function<bool(const BinaryFile&, const ProjectState&, std::string&)>;

class DocumentContext {
public:
    using DecoderFactory = AnalysisService::DecoderFactory;
    using LegacyDecoderFactory = AnalysisService::LegacyDecoderFactory;

    DocumentContext(DocumentId id, std::string title, DecoderFactory factory,
                    Engine engine = Engine::Zydis, Arch arch = Arch::X64,
                    DocumentSaveCallback saveCallback = {});
    DocumentContext(DocumentId id, std::string title, LegacyDecoderFactory factory,
                    Engine engine = Engine::Zydis, Arch arch = Arch::X64,
                    DocumentSaveCallback saveCallback = {});
    ~DocumentContext();

    DocumentContext(const DocumentContext&) = delete;
    DocumentContext& operator=(const DocumentContext&) = delete;
    DocumentContext(DocumentContext&&) = delete;
    DocumentContext& operator=(DocumentContext&&) = delete;

    DocumentId id() const { return id_; }
    const std::string& title() const { return title_; }
    void setTitle(std::string title) { requirePublicationIdle(); title_ = std::move(title); }
    DocumentLifecycle lifecycle() const { return lifecycle_; }
    bool open() const { return lifecycle_ == DocumentLifecycle::Open && !publishingProject_; }

    const BinaryFile& binary() const { return binary_; }
    const ProjectState& project() const { return project_; }
    DocumentEditTicket editTicket() const { return {id_, imageGeneration_, revision_, binary_.imageRevision(), historyGeneration_}; }
    DocumentEditResult editAnnotations(const DocumentEditTicket& ticket,
        const DocumentEditCommand& command, std::string label);
    PreparedDocumentOverride prepareOverrideEdit(const DocumentEditTicket& ticket,
        const DocumentOverrideCommand& command, std::string label);
    DocumentEditResult commitOverrideEdit(PreparedDocumentOverride&& prepared);
    DocumentEditResult editOverrides(const DocumentEditTicket& ticket,
        const DocumentOverrideCommand& command, std::string label);
    uint64_t overrideGeneration() const { return overrideGeneration_; }
    SemanticTransferImageSnapshot captureSemanticTransferImage() const;
    DocumentNotesSession beginNotesSession() noexcept;
    DocumentSynthesisWitness beginSynthesisRequest(ImageVA begin, ImageVA end) noexcept;
    bool validSynthesisWitness(const DocumentSynthesisWitness&) const noexcept;
    uint64_t analystMetadataGeneration() const { return analystMetadataGeneration_; }
    uint64_t watchGeneration() const { return watchGeneration_; }
    PreparedDocumentAnalystMetadata prepareAnalystMetadata(const DocumentEditTicket& ticket,
        const DocumentAnalystMetadataCommand& command, std::string label);
    DocumentEditResult commitAnalystMetadata(PreparedDocumentAnalystMetadata&& prepared);
    DocumentEditResult editAnalystMetadata(const DocumentEditTicket& ticket,
        const DocumentAnalystMetadataCommand& command, std::string label);
    uint64_t breakpointGeneration() const { return breakpointGeneration_; }
    uint64_t typeGeneration() const { return typeGeneration_; }
    uint64_t connectionGeneration() const { return connectionGeneration_; }
    DocumentConnectionsDraft beginConnectionsDraft() const noexcept;
    DocumentConnectionsDraft retryConnectionsDraft(const DocumentConnectionsDraft&) const noexcept;
    bool validConnectionsDraft(const DocumentConnectionsDraft&) const noexcept;
    PreparedDocumentConnections prepareConnectionsEdit(const DocumentConnectionsDraft&,
        const DocumentConnectionsCommand&, std::string label);
    PreparedDocumentConnections prepareConnectionsReplay(const DocumentEditTicket&, bool redo);
    DocumentEditResult commitConnectionsEdit(PreparedDocumentConnections&&);
    DocumentEditResult editConnections(const DocumentConnectionsDraft&,
        const DocumentConnectionsCommand&, std::string label);
    PreparedDocumentGameMaker prepareGameMakerEdit(const DocumentEditTicket&, const DocumentGameMakerCommand&, std::string label);
    PreparedDocumentGameMaker prepareGameMakerReplay(const DocumentEditTicket&, bool redo);
    DocumentEditResult commitGameMakerEdit(PreparedDocumentGameMaker&&);
    DocumentEditResult editGameMaker(const DocumentEditTicket&, const DocumentGameMakerCommand&, std::string label);
    PreparedDocumentTypes prepareTypesEdit(const DocumentEditTicket& ticket,
        const DocumentTypesCommand& command, std::string label, bool durable = false);
    PreparedDocumentTypes prepareTypesReplay(const DocumentEditTicket& ticket, bool redo);
    DocumentEditResult commitTypesEdit(PreparedDocumentTypes&& prepared);
    DocumentEditResult editTypes(const DocumentEditTicket& ticket,
        const DocumentTypesCommand& command, std::string label, bool durable = false);
    PreparedDocumentBreakpoint prepareBreakpointEdit(const DocumentEditTicket& ticket,
        const DocumentBreakpointCommand& command, std::string label);
    PreparedDocumentBreakpoint prepareBreakpointReplay(const DocumentEditTicket& ticket, bool redo);
    DocumentEditResult commitBreakpointEdit(PreparedDocumentBreakpoint&& prepared);
    DocumentEditResult editBreakpoints(const DocumentEditTicket& ticket,
        const DocumentBreakpointCommand& command, std::string label);
    PreparedDocumentSemanticTransfer prepareSemanticTransfer(const DocumentEditTicket& ticket,
        const DocumentSemanticTransferSelection& selection, std::string label);
    DocumentSemanticTransferResult commitSemanticTransfer(PreparedDocumentSemanticTransfer&& prepared);
    DocumentSemanticTransferResult transferSemanticMetadata(const DocumentEditTicket& ticket,
        const DocumentSemanticTransferSelection& selection, std::string label);
    PreparedDocumentPatch preparePatchEdit(const DocumentEditTicket& ticket,
        const DocumentPatchCommand& command, std::string label);
    DocumentEditResult commitPatchEdit(PreparedDocumentPatch&& prepared,
        DocumentLiveImageCommit liveImageCommit = DocumentLiveImageCommit::InvalidateMappedIdentity);
    // Owner-thread publication for a claimed native decision. Both validation
    // refusal and successful publication are allocation-free; accepted output
    // moves the already prepared result. No native/UI/persistence callback runs.
    DocumentPatchCommitAttempt tryCommitPatchEdit(PreparedDocumentPatch&& prepared,
        DocumentEditResult& result,
        DocumentLiveImageCommit liveImageCommit = DocumentLiveImageCommit::InvalidateMappedIdentity) noexcept;
    DocumentEditResult editPatches(const DocumentEditTicket& ticket,
        const DocumentPatchCommand& command, std::string label,
        DocumentLiveImageCommit liveImageCommit = DocumentLiveImageCommit::InvalidateMappedIdentity);
    PreparedDocumentPatchRecovery prepareSavedPatchRecovery(const DocumentEditTicket& ticket,
        const DocumentPatchRecoveryCommand& command);
    DocumentPatchRecoveryResult commitSavedPatchRecovery(PreparedDocumentPatchRecovery&& prepared);
    DocumentPatchRecoveryResult recoverSavedPatches(const DocumentEditTicket& ticket,
        const DocumentPatchRecoveryCommand& command = RetrySavedDocumentPatches{});
    // Only prepared typed owners can publish into this chronological stream.
    DocumentEditResult replayProjectEdit(const DocumentEditTicket& ticket, bool redo);
    const DocumentProjectEdit* nextProjectEdit(bool redo) const;
    size_t projectUndoCount() const { return projectUndo_.size(); }
    size_t projectRedoCount() const { return projectRedo_.size(); }
    size_t projectHistoryBytes() const;
    void clearProjectHistory();
    uint64_t annotationGeneration() const { return annotationGeneration_; }
    Engine engine() const { return engine_; }
    Arch arch() const { return arch_; }
    DecoderConfig decoderConfig() const {
        DecoderConfig config;
        config.engine = engine_;
        config.arch = arch_;
        config.byteOrder = byteOrder_;
        config.features = decoderFeatures_;
        return config;
    }
    IDisassembler* decoder() { return decoder_.get(); }
    const IDisassembler* decoder() const { return decoder_.get(); }
    AnalysisService& analysis() { return analysis_; }
    const AnalysisService& analysis() const { return analysis_; }
    CodeExportService& codeExport() { return codeExport_; }
    DocumentAnalysisCache& cache() { return cache_; }
    const DocumentAnalysisCache& cache() const { return cache_; }
    DocumentNavigation& navigation() { return navigation_; }
    const DocumentNavigation& navigation() const { return navigation_; }
    const JavaScanResult& javaInfo() const { return metadata_.java; }
    const RuntimeScanResult& runtimeInfo() const { return metadata_.runtime; }
    const FirmwareDetection& firmwareInfo() const { return metadata_.firmware; }
    const DocumentRuntimeMetadata& runtimeMetadata() const { return metadata_; }
    void setDebugImageIdentity(
        DocumentRuntimeMetadata::LiveImageIdentity identity) {
        requirePublicationIdle();
        // Debug-session provenance is ephemeral navigation safety state, not an
        // analyst edit and never belongs in a project sidecar.
        metadata_.liveImage = std::move(identity);
    }
    void setUnpackProvenance(
        DocumentRuntimeMetadata::UnpackProvenance provenance) {
        requirePublicationIdle();
        metadata_.unpackProvenance = std::move(provenance);
    }
    void invalidateDebugImageIdentity() noexcept {
        if (publishingProject_) return;
        // `valid` is the authority bit for the complete PID/session/module
        // stamp.  Retaining the descriptive fields is useful for diagnostics,
        // but no static-to-runtime consumer may use them once this bit is clear.
        metadata_.liveImage.valid = false;
    }

    DocumentSaveState saveState() const { return saveState_; }
    DocumentInstallPersistence persistence() const { return persistence_; }
    const std::string& saveError() const { return saveError_; }
    uint64_t revision() const { return revision_; }
    uint64_t savedRevision() const { return savedRevision_; }
    uint64_t imageGeneration() const { return imageGeneration_; }
    bool dirty() const { return revision_ != savedRevision_; }
    void setSaveCallback(DocumentSaveCallback callback) {
        requirePublicationIdle();
        saveCallback_ = std::move(callback);
    }
    // Navigation is mirrored without dirtying the document. Only an explicit
    // save/close/switch checkpoints it into the next durable snapshot.
    void checkpointNavigationForSave();
    bool markViewCheckpointPending(const DocumentEditTicket& ticket) noexcept;
    bool viewCheckpointPending() const noexcept { return viewCheckpointPending_; }
    uint64_t viewLayoutGeneration() const noexcept { return viewLayoutGeneration_; }
    DocumentViewCheckpointResult checkpointView(const DocumentEditTicket& ticket,
        ImageVA cursor, bool cursorValid, const ListingLayout* layout = nullptr) noexcept;
    bool flush(std::string* error = nullptr);
    // Transient editor state is never serialized as a completed type. Image
    // replacement and close must resolve it before releasing its owner.
    void setTypeDraftPending(bool pending) { requirePublicationIdle(); typeDraftPending_ = pending; }
    bool typeDraftPending() const { return typeDraftPending_; }

    // AppContext retains its existing debounced asynchronous sidecar writer.
    // These two edges let that writer acknowledge exactly the document revision
    // represented by its immutable snapshot without performing a second save.
    DocumentSaveTicket externalSaveTicket() const;
    PreparedDocumentSave prepareSaveSnapshot() const noexcept;
    bool acknowledgeExternalSave(const DocumentSaveTicket& ticket);
    bool rejectExternalSave(const DocumentSaveTicket& ticket,
                            std::string error) noexcept;

    // Stage the new file and decoder before disturbing the current document.  A
    // failed load therefore preserves the previous image and analyst state.
    bool loadFile(const std::string& path, Engine engine, Arch arch);
    bool loadRaw(const std::string& path, uint64_t base, Engine engine, Arch arch,
                 uint64_t entryVA, bool entryExplicit = true,
                 std::vector<AnalysisLandmark> landmarks = {});
    bool loadRaw(const std::string& path, uint64_t base,
                 const DecoderConfig& decoder, uint64_t entryVA,
                 bool entryExplicit = true,
                 std::vector<AnalysisLandmark> landmarks = {});

    // Install a caller-staged image together with the exact persisted analyst
    // state and cheap per-document runtime metadata. Decoder construction and
    // outgoing-save validation both happen before the current image is changed.
    bool replaceImage(BinaryFile&& image, ProjectState project,
                      Engine engine, Arch arch,
                      DocumentInstallPersistence persistence,
                      DocumentRuntimeMetadata metadata = {});
    bool replaceImage(BinaryFile&& image, ProjectState project,
                      const DecoderConfig& decoder,
                      DocumentInstallPersistence persistence,
                      DocumentRuntimeMetadata metadata = {});

    // Configuration changes supersede old-config work before swapping the UI
    // decoder. Returns false without changing state if construction fails.
    bool setDecoderConfiguration(Engine engine, Arch arch);
    bool setDecoderConfiguration(const DecoderConfig& decoder);

    // Safe mutation gateways retire old publication without blocking on jobs
    // which own immutable snapshots of their input bytes and metadata.
    size_t writeImage(uint64_t va, const uint8_t* bytes, size_t size);
    bool commitPatchedImage(std::vector<uint8_t>&& replacement,
                            DocumentLiveImageCommit liveImageCommit);
    bool clearImage(std::string* error = nullptr);

    // Terminal, idempotent close. A dirty document is flushed first. Failure
    // leaves lifecycle, image, decoder, caches, project, and metadata intact.
    bool close(std::string* error = nullptr);

private:
    friend class DocumentManager;
    struct PreparedReset;
    std::unique_ptr<PreparedReset> prepareReset(bool closing, std::string* error) noexcept;
    bool prepareResetSave(PreparedReset&, std::string* error);
    bool resetOwnerCurrent(const PreparedReset&) const noexcept;
    bool savedResetOwnerCurrent(const PreparedReset&) const noexcept;
    bool storePreparedSave(PreparedDocumentSave&, std::string* error);
    bool storeResetSave(PreparedReset&, std::string* error);
    void publishReset(PreparedReset&) noexcept;

    std::unique_ptr<IDisassembler> makeDecoder(const DecoderConfig& decoder,
                                                const BinaryFile& image) const;
    bool installStaged(BinaryFile&& image, ProjectState&& project,
                       const DecoderConfig& decoderConfig,
                       std::unique_ptr<IDisassembler> decoder,
                       DocumentInstallPersistence persistence,
                       DocumentRuntimeMetadata&& metadata);
    void quiesceWorkers();
    void retireWorkers();
    void invalidateDerivedState();
    void markDirty();
    ProjectState saveSnapshot() const;
    // Publish serialization-derived fields without replacing analyst storage.
    void publishSaveDerivedFields(ProjectState& snapshot) noexcept;
    bool validEditTicket(const DocumentEditTicket& ticket) const;
    // The checked store is synchronous and receives const snapshots only.
    // Existing mutable compatibility references are owner-turn borrows and
    // must never be retained across a store callback or document publication.
    void requirePublicationIdle() const {
        if (publishingProject_) throw std::logic_error("Document publication is in progress.");
    }
    DocumentEditResult applyMetadataEdit(DocumentProjectEdit edit, bool forward,
                                        bool replay, bool redo);
    void trimProjectHistory();
    PreparedDocumentPatch preparePatchReplay(bool redo);
    PreparedDocumentOverride prepareOverrideReplay(bool redo);
    PreparedDocumentSemanticTransfer prepareSemanticTransferReplay(bool redo);
    PreparedDocumentAnalystMetadata prepareAnalystMetadataReplay(bool redo);
    bool finishPatchPreparation(PreparedDocumentPatch& prepared);

    DecoderFactory                   factory_;
    BinaryFile                       binary_;
    ProjectState                     project_;
    DocumentId                       id_;
    std::string                      title_;
    Engine                           engine_ = Engine::Zydis;
    Arch                             arch_ = Arch::X64;
    ByteOrder                        byteOrder_ = ByteOrder::Little;
    DecoderFeatures                  decoderFeatures_;
    std::unique_ptr<IDisassembler>   decoder_;
    DocumentAnalysisCache            cache_;
    DocumentNavigation               navigation_;
    DocumentRuntimeMetadata          metadata_;
    DocumentLifecycle                lifecycle_ = DocumentLifecycle::Open;
    DocumentSaveCallback             saveCallback_;
    DocumentSaveState                saveState_ = DocumentSaveState::Clean;
    DocumentInstallPersistence       persistence_ =
        DocumentInstallPersistence::DurableSnapshot;
    std::string                      saveError_;
    uint64_t                         revision_ = 0;
    uint64_t                         historyGeneration_ = 1;
    uint64_t                         savedRevision_ = 0;
    uint64_t                         savedCursor_ = 0;
    bool                             savedCursorValid_ = false;
    uint64_t                         imageGeneration_ = 1;
    bool                             typeDraftPending_ = false;
    std::list<DocumentProjectEdit>    projectUndo_, projectRedo_;
    uint64_t                         annotationGeneration_ = 0;
    uint64_t                         overrideGeneration_ = 0;
    uint64_t                         analystMetadataGeneration_ = 0, nextNotesSession_ = 1;
    uint64_t                         watchGeneration_ = 0;
    uint64_t                         synthesisRequestId_ = 0;
    uint64_t                         breakpointGeneration_ = 0;
    uint64_t                         typeGeneration_ = 0;
    uint64_t                         connectionGeneration_ = 0;
    bool                             publishingProject_ = false;
    bool                             viewCheckpointPending_ = false;
    uint64_t                         viewLayoutGeneration_ = 1;

    // Declared after BinaryFile so reverse destruction joins both workers before
    // the storage they may be reading is destroyed, even if a caller forgets to
    // invoke close explicitly.
    AnalysisService                  analysis_;
    CodeExportService                codeExport_;
};

class DocumentManager {
public:
    using DecoderFactory = DocumentContext::DecoderFactory;
    using LegacyDecoderFactory = DocumentContext::LegacyDecoderFactory;
    using PrepareTransition =
        std::function<bool(DocumentContext&, std::string&)>;
    static constexpr size_t kMaxDocuments = 8;

    explicit DocumentManager(DecoderFactory factory,
                             DocumentSaveCallback saveCallback = {});
    explicit DocumentManager(LegacyDecoderFactory factory,
                             DocumentSaveCallback saveCallback = {});
    ~DocumentManager();

    DocumentManager(const DocumentManager&) = delete;
    DocumentManager& operator=(const DocumentManager&) = delete;

    // New documents receive monotone IDs which are never reused and become the
    // active document.  nullopt reports the fixed eight-document limit.
    std::optional<DocumentId> create(std::string title = {},
                                     PrepareTransition prepare = {});
    bool activate(DocumentId id, PrepareTransition prepare = {},
                  std::string* error = nullptr);
    bool close(DocumentId id, PrepareTransition prepare = {},
               std::string* error = nullptr);
    bool clear(PrepareTransition prepare = {}, std::string* error = nullptr);

    enum class OpenStatus : uint8_t {
        Created = 0,
        ActivatedExisting,
        InvalidImage,
        LimitReached,
        DecoderRejected,
        TransitionBlocked,
    };
    struct OpenResult {
        OpenStatus status = OpenStatus::InvalidImage;
        DocumentId id;
        std::string error;
        explicit operator bool() const {
            return status == OpenStatus::Created ||
                   status == OpenStatus::ActivatedExisting;
        }
    };

    // Production opening path: ordinary file content identity is checked before
    // allocating a ninth context or installing duplicate state. Exact-session
    // live captures opt into AlwaysCreate so stale same-byte mappings cannot be
    // reactivated without a new image-generation/analysis edge.
    OpenResult openStaged(std::string title, BinaryFile&& image,
                          ProjectState project, Engine engine, Arch arch,
                          DocumentInstallPersistence persistence,
                          DocumentRuntimeMetadata metadata = {},
                          PrepareTransition prepare = {},
                          DocumentOpenReuse reuse =
                              DocumentOpenReuse::ReuseContentHash);
    OpenResult openStaged(std::string title, BinaryFile&& image,
                          ProjectState project, const DecoderConfig& decoder,
                          DocumentInstallPersistence persistence,
                          DocumentRuntimeMetadata metadata = {},
                          PrepareTransition prepare = {},
                          DocumentOpenReuse reuse =
                              DocumentOpenReuse::ReuseContentHash);

    const std::string& lastError() const { return lastError_; }
    void setSaveCallback(DocumentSaveCallback callback);

    size_t size() const { return documents_.size(); }
    bool empty() const { return documents_.empty(); }
    std::optional<DocumentId> activeId() const { return activeId_; }
    DocumentContext* active();
    const DocumentContext* active() const;
    DocumentContext* find(DocumentId id);
    const DocumentContext* find(DocumentId id) const;
    DocumentContext* at(size_t index);
    const DocumentContext* at(size_t index) const;

private:
    DocumentContext* canonicalForHash(uint64_t hash,
                                      DocumentId except = {});
    bool prepareAndFlush(DocumentContext& document,
                         const PrepareTransition& prepare,
                         std::string* error);
    void refreshAnalysisPriorities();
    bool closePreparedDocuments(DocumentContext* const* documents, size_t count,
        const PrepareTransition& prepare, std::string* error);
    bool rejectTransition(const char* message, std::string* error = nullptr) noexcept;

    DecoderFactory                                factory_;
    DocumentSaveCallback                         saveCallback_;
    std::vector<std::unique_ptr<DocumentContext>> documents_;
    std::optional<DocumentId>                     activeId_;
    uint64_t                                      nextId_ = 1;
    std::string                                   lastError_;
    bool                                          transitionClaimed_ = false;
};

} // namespace ds
