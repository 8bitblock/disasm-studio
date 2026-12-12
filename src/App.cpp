#include "App.h"
#include "Core/OwnedModuleRead.h"
#include "Core/GameMakerArchive.h"
#include "Core/JavaScriptPackage.h"
#include "Tabs/ITab.h"

#include "Tabs/ProjectsTab.h"
#include "Tabs/CommunicationsTab.h"
#include "Tabs/SigScannerTab.h"
#include "Tabs/BinaryViewHostTab.h"
#include "Tabs/MemoryToolsTab.h"
#include "Tabs/BinaryDiffTab.h"
#include "Tabs/BinaryTechTab.h"
#include "Tabs/CortexTab.h"
#include "Tabs/PrismTab.h"
#include "Tabs/SourcesTab.h"

#include "Core/Demangle.h"
#include "Core/PatchedImage.h"
#include "Core/PatchedOutputProject.h"
#include "Core/PeArtifactType.h"
#include "Core/AttachImagePolicy.h"
#include "Core/AddressInspector.h"
#include "Core/AnalysisDigest.h"
#include "Core/PersistentAnalysisCache.h"
#include "Core/WindowsPrivilege.h"

#include "Ui/Theme.h"
#include "Ui/Fonts.h"
#include "Ui/Icons.h"
#include "Ui/Widgets.h"
#include "Ui/InvestigationHelp.h"
#include "resource.h"
#include "imgui.h"

#include <windows.h>
#include <commdlg.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <algorithm>
#include <cctype>
#include <cfloat>
#include <cmath>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwctype>
#include <cwchar>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <limits>
#include <stdexcept>
#include <sstream>
#include <unordered_map>
#include <unordered_set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ds {

bool BuildGmlMemoryScanPreset(const GmlHelperNumericSlot& slot,
                              MemoryScanValue& value,
                              uint32_t& selectionBytes) {
    MemoryScanValue next;
    uint32_t width = 0;
    switch (slot.kind) {
    case GmlNumericKind::Real:
        next.type = MemoryValueType::Float64;
        width = 8;
        break;
    case GmlNumericKind::Int32:
        next.type = MemoryValueType::Int32;
        width = 4;
        break;
    case GmlNumericKind::Int64:
        next.type = MemoryValueType::Int64;
        width = 8;
        break;
    // The only verified runner adapter represents Boolean payloads as Float64.
    case GmlNumericKind::Boolean:
        next.type = MemoryValueType::Float64;
        width = 8;
        break;
    default:
        value = {};
        selectionBytes = 1;
        return false;
    }
    next.bytes.resize(width);
    std::memcpy(next.bytes.data(), &slot.value.payload, width);
    if (!next.valid()) {
        value = {};
        selectionBytes = 1;
        return false;
    }
    value = std::move(next);
    selectionBytes = width;
    return true;
}

// Keep full dialogs usable on small displays and at high DPI. The window's
// normal scroll path retains every field when its preferred size cannot fit.
static void prepareWorkbenchDialog(float width, float height,
                                   ImGuiCond condition = ImGuiCond_Appearing) {
    const ImGuiViewport* viewport = ImGui::GetMainViewport();
    const float scale = theme::UiScale();
    const ImVec2 available(std::max(1.0f, viewport->WorkSize.x - 24.0f * scale),
                           std::max(1.0f, viewport->WorkSize.y - 24.0f * scale));
    const ImVec2 minimum(std::min(320.0f * scale, available.x),
                         std::min(160.0f * scale, available.y));
    ImGui::SetNextWindowSizeConstraints(minimum, available);
    ImGui::SetNextWindowPos(viewport->GetWorkCenter(), ImGuiCond_Appearing,
                           ImVec2(0.5f, 0.5f));
    ImGui::SetNextWindowSize(ImVec2(std::min(width * scale, available.x),
        height > 0.0f ? std::min(height * scale, available.y) : 0.0f), condition);
}

static bool liveDocumentSessionState(const DbgSnapshot& snapshot) {
    return snapshot.state == DbgState::Running ||
           snapshot.state == DbgState::Paused;
}

static bool hasEnabledProjectPatches(const ProjectState& project) {
    if (project.patchRecoveryPending) return false;
    for (const PjPatch& patch : project.patches) {
        if (patch.patchSetId == kUngroupedPatchSetId) return true;
        const PjPatchSet* set = FindPatchSet(project.patchSets,
                                             patch.patchSetId);
        if (set && set->enabled) return true;
    }
    return false;
}

static AttachedModuleIdentity attachedModuleIdentity(const DbgModule& module) {
    return { module.base, module.size, module.name, module.path,
             module.loadGeneration };
}

static const DbgModule* matchingAttachedModule(
    const DbgSnapshot& snapshot,
    const AttachedModuleIdentity& expected) {
    for (const DbgModule& module : snapshot.modules)
        if (expected.loadGeneration && module.base == expected.base &&
            module.size == expected.size && module.loadGeneration == expected.loadGeneration)
            return &module;
    return nullptr;
}

static DocumentRuntimeMetadata::LiveImageIdentity debugImageIdentity(
    const DbgSnapshot& snapshot, const DbgModule& module) {
    DocumentRuntimeMetadata::LiveImageIdentity identity;
    identity.valid = liveDocumentSessionState(snapshot) &&
                     snapshot.pid != 0 &&
                     snapshot.sessionGeneration != 0 &&
                     module.loadGeneration != 0;
    identity.pid = snapshot.pid;
    identity.sessionGeneration = snapshot.sessionGeneration;
    identity.moduleBase = module.base;
    identity.moduleSize = module.size;
    identity.moduleName = module.name;
    identity.modulePath = module.path;
    identity.moduleLoadGeneration = module.loadGeneration;
    return identity;
}

static void storeRawDecoderFeatures(ProjectState& project,
                                    const DecoderFeatures& features) {
    project.rawDecoderFeatureBits = DecoderFeatureBits(features);
    project.rawRiscvCompressed = features.riscvCompressed;
}

AppContext::AppContext()
    : moduleAnalysis_([](const DecoderConfig& config) {
          return MakeDisassembler(config);
      }),
      documents_(
          [](const DecoderConfig& config) { return MakeDisassembler(config); },
          [](const BinaryFile& binary, const ProjectState& snapshot,
             std::string& error) {
              // Live mapped images intentionally have no durable sidecar.
              if (!binary.loaded() || binary.isMappedImage() || !snapshot.hash)
                  return true;
              if (SaveProject(snapshot)) return true;
              error = "Project save failed; changes remain in memory.";
              return false;
          }) {
    moduleAnalysis_.setActiveDocument(false);
    if (!documents_.create("Untitled"))
        throw std::runtime_error("Unable to create the initial static document: " +
                                 documents_.lastError());
}

AppContext::~AppContext() {
    if (binaryLoadFuture_.valid()) {
        cancelBinaryLoad();
        try { binaryLoadFuture_.join(); (void)pollBinaryLoad(); }
        catch (...) {}
    }
    // Join the owned save worker while DocumentManager is still alive so
    // its completion reaches the exact
    // originating document and preserves its dirty/failure state for the
    // manager's final synchronous flush retry.
    if (projectSaveFuture.valid()) (void)finishProjectSave(true);
}

DocumentContext& AppContext::activeStaticDocument() {
    DocumentContext* document = documents_.active();
    if (!document) throw std::logic_error("AppContext has no active static document");
    return *document;
}

const DocumentContext& AppContext::activeStaticDocument() const {
    const DocumentContext* document = documents_.active();
    if (!document) throw std::logic_error("AppContext has no active static document");
    return *document;
}

std::vector<AppContext::StaticDocumentSummary> AppContext::staticDocuments() const {
    std::vector<StaticDocumentSummary> result;
    result.reserve(documents_.size());
    const std::optional<DocumentId> active = documents_.activeId();
    for (size_t i = 0; i < documents_.size(); ++i) {
        const DocumentContext* document = documents_.at(i);
        if (!document) continue;
        const BinaryFile& binary = document->binary();
        result.push_back({
            document->id(), document->title(), binary.path(),
            binary.loaded() ? binary.formatName() : std::string(),
            binary.loaded(), binary.loaded() && binary.isMappedImage(),
            document->dirty(), active && *active == document->id()
        });
    }
    return result;
}

bool AppContext::documentCommandPending() const {
    return pendingDocumentCommand_.has_value() || binaryLoadFuture_.valid();
}

bool AppContext::queueDocumentOpen(PendingDocumentCommand command) {
    documentCommandError_.clear();
    if (pendingDocumentCommand_) {
        documentCommandError_ =
            "Another document operation is already queued for this frame.";
        return false;
    }
    try {
        cancelLiveModuleLoad();
        pendingDocumentCommand_.emplace(std::move(command));
    } catch (const std::exception& error) {
        documentCommandError_ = std::string("Could not stage the document: ") + error.what();
        return false;
    } catch (...) {
        documentCommandError_ = "Could not stage the document.";
        return false;
    }
    return true;
}

bool AppContext::queueActivateStaticDocument(DocumentId id) {
    documentCommandError_.clear();
    if (!id || !documents_.find(id)) {
        documentCommandError_ = "The selected document is no longer open.";
        return false;
    }
    if (documents_.activeId() && *documents_.activeId() == id) return true;
    PendingDocumentCommand command;
    command.kind = PendingDocumentKind::Activate;
    command.id = id;
    return queueDocumentOpen(std::move(command));
}

void AppContext::setTypeDraftPending(DocumentId id, bool pending) {
    if (auto* document = documents_.find(id)) document->setTypeDraftPending(pending);
}

bool AppContext::captureTypeDraftSource(DocumentId id, TypeId type,
    DocumentTypeDraftSource& source, std::string& error) const {
    const auto* document = documents_.find(id);
    if (!type || !document || !document->open() || !document->binary().loaded()) {
        error = "The Types document is no longer available; the draft was kept."; return false;
    }
    DocumentTypeDraftSource next; next.ticket = document->editTicket(); next.type = type;
    if (const auto* original = FindType(document->project().typeRegistry, type)) next.original = *original;
    source = std::move(next); return true;
}

bool AppContext::retryTypeDraftSource(DocumentTypeDraftSource& source, std::string& error) const {
    const auto* document = documents_.find(source.ticket.document);
    if (!document || !document->open() || !document->binary().loaded() ||
        document->imageGeneration() != source.ticket.imageGeneration ||
        document->binary().imageRevision() != source.ticket.imageRevision) {
        error = "The document image changed. The draft was kept; discard it and reopen the definition to edit this image.";
        return false;
    }
    const auto* current = FindType(document->project().typeRegistry, source.type);
    if (bool(current) != source.original.has_value() || (current && !(*current == *source.original))) {
        error = "This definition changed elsewhere. The draft was kept; review the current definition before replacing it.";
        return false;
    }
    source.ticket = document->editTicket(); return true;
}

bool AppContext::commitTypeDefinition(const DocumentTypeDraftSource& source,
    const TypeDefinition& definition, bool persist, std::string& error) {
    error.clear();
    const auto id = source.ticket.document;
    auto* document = documents_.find(id);
    if (!document || !document->open() || !document->binary().loaded() ||
        document->imageGeneration() != source.ticket.imageGeneration || definition.id != source.type) {
        error = "The Types draft belongs to a different document image; its contents have been retained.";
        return false;
    }
    if (persist && (document->persistence() == DocumentInstallPersistence::Ephemeral ||
                    document->binary().isMappedImage())) {
        error = "This live-image document has no persistent project sidecar. The Types draft cannot be saved for closing; cancel to keep it open, or explicitly discard it.";
        return false;
    }
    // Join any older asynchronous save before committing a closing draft. This
    // applies equally to inactive documents, whose state cannot use active aliases.
    if (persist && projectSaveFuture.valid() && !finishProjectSave(true)) {
        error = projectSaveError;
        return false;
    }
    auto result = document->editTypes(source.ticket, UpsertDocumentTypeDefinition{definition}, "save type definition", persist);
    if (!result.accepted()) { error = std::move(result.error); return false; }
    document->setTypeDraftPending(false);
    // Publication is irrevocable. This mirror contains only scalar state and an
    // empty accepted-save error; optional view refresh happens in the caller.
    if (id == staticDocumentId()) {
        try {
            if (persist) resetProjectSaveMirrorFromActive();
            else if (result.applied()) notifyDocumentProjectEdited();
        } catch (...) {} // An accepted document/store publication stays accepted.
    }
    return true;
}

bool AppContext::commitTypeEdits(DocumentId id, uint64_t imageGeneration,
    const TypeDefinition* definition, const TypeBinding* binding, bool persist, std::string& error) {
    error.clear();
    auto* document = documents_.find(id);
    if (!document || !document->open() || !document->binary().loaded() ||
        document->imageGeneration() != imageGeneration) {
        error = "The Types draft belongs to a different document image; the draft was retained.";
        return false;
    }
    if (persist && projectSaveFuture.valid() && !finishProjectSave(true)) {
        error = projectSaveError; return false;
    }
    UpsertDocumentTypeMetadata command;
    if (definition) command.definition = *definition;
    if (binding) command.binding = *binding;
    const auto result = document->editTypes(document->editTicket(), command, "save type metadata", persist);
    if (!result.accepted()) { error = result.error; return false; }
    document->setTypeDraftPending(false);
    if (id == staticDocumentId()) {
        try {
            if (persist) resetProjectSaveMirrorFromActive();
            else if (result.applied()) notifyDocumentProjectEdited();
        } catch (...) {}
    }
    return true;
}
bool AppContext::commitTypeBinding(DocumentId id, uint64_t imageGeneration,
    const TypeBinding& binding, bool persist, std::string& error) {
    return commitTypeEdits(id, imageGeneration, nullptr, &binding, persist, error);
}

bool AppContext::queueCloseStaticDocument(DocumentId id) {
    documentCommandError_.clear();
    if (!id || !documents_.find(id)) {
        documentCommandError_ = "The selected document is no longer open.";
        return false;
    }
    PendingDocumentCommand command;
    command.kind = PendingDocumentKind::Close;
    command.id = id;
    return queueDocumentOpen(std::move(command));
}

AppContext::DocumentCommandOutcome AppContext::applyPendingDocumentCommand(
    const PrepareDocumentUi& prepareUi) {
    DocumentCommandOutcome outcome;
    if (!pendingDocumentCommand_) return outcome;

    outcome.hadCommand = true;
    PendingDocumentCommand command = std::move(*pendingDocumentCommand_);
    pendingDocumentCommand_.reset();
    documentCommandError_.clear();
    if (const auto active = documents_.activeId()) outcome.previous = *active;
    if (command.liveModule) {
        outcome.liveModule = true;
        outcome.liveOrigin = command.liveOrigin;
        outcome.livePid = command.livePid;
        outcome.liveSessionGeneration = command.liveSessionGeneration;
        outcome.liveBase = command.liveBase;
        outcome.liveModuleGeneration = command.liveLoadGeneration;
    }

    auto callPrepareUi = [&](DocumentId id, bool closing,
                             std::string& error) -> bool {
        if (!prepareUi) return true;
        try {
            if (prepareUi(id, closing, error)) return true;
            if (error.empty()) error = "The document view rejected the transition.";
        } catch (const std::exception& exception) {
            error = exception.what();
        } catch (...) {
            error = "The document view could not prepare for the transition.";
        }
        return false;
    };

    auto liveOwnerCurrent = [&](std::string& error) {
        if (!command.liveLoadOwner) return true;
        if (!liveModuleLoadSourceCurrent(*command.liveLoadOwner)) {
            outcome.liveSourceSuperseded = true;
            error = "The source document or decoder changed before live module publication."; return false;
        }
        const auto snap = debug.snapshot();
        const auto& owner = *command.liveLoadOwner;
        if (!liveDocumentSessionState(snap) ||
            !DebugTargetIdentityMatches(owner.target, {snap.pid, snap.sessionGeneration}) ||
            !matchingAttachedModule(snap, owner.module) ||
            (owner.origin == LiveDocumentOpenOrigin::AttachMain &&
                (snap.modules.empty() || snap.modules.front().base != owner.module.base)) ||
            (owner.origin == LiveDocumentOpenOrigin::HostedDll &&
                (!snap.dllHostedLaunch || !snap.dllTargetMatched || snap.dllTargetBase != owner.module.base ||
                 snap.dllTargetLoadGeneration != owner.module.loadGeneration))) {
            error = "The exact live module changed before document publication."; return false;
        }
        return true;
    };

    // Manager callbacks run while the outgoing document is still the active
    // compatibility target. Mirror its Binary View first, then serialize with
    // the exact asynchronous sidecar ticket before changing activeId().
    DocumentManager::PrepareTransition prepareOutgoing =
        [&](DocumentContext& document, std::string& error) {
            if (!liveOwnerCurrent(error) || !callPrepareUi(document.id(), false, error)) return false;
            return prepareStaticDocumentTransition(&error) && liveOwnerCurrent(error);
        };
    DocumentManager::PrepareTransition persistOutgoing =
        [&](DocumentContext&, std::string& error) {
            return liveOwnerCurrent(error) && prepareStaticDocumentTransition(&error) && liveOwnerCurrent(error);
        };

    auto fail = [&](std::string error) {
        outcome.error = error.empty() ? "The document operation failed." : std::move(error);
        documentCommandError_ = outcome.error;
        if (const auto active = documents_.activeId()) outcome.current = *active;
        outcome.activeChanged = outcome.previous != outcome.current;
        if (outcome.activeChanged && outcome.current) resetProjectSaveMirrorFromActive();
        return outcome;
    };

    if (command.kind == PendingDocumentKind::Open) {
        if (command.liveModule) {
            if (command.liveLoadOwner && !liveModuleLoadSourceCurrent(*command.liveLoadOwner)) {
                outcome.liveSourceSuperseded = true;
                return fail("The source document or decoder changed before the live module could be opened.");
            }
            const DbgSnapshot snapshot = debug.snapshot();
            const AttachedModuleIdentity expected{
                command.liveBase, command.liveReportedSize,
                command.liveName, command.livePath,
                command.liveLoadGeneration
            };
            if (!liveDocumentSessionState(snapshot) ||
                snapshot.pid != command.livePid ||
                snapshot.sessionGeneration != command.liveSessionGeneration) {
                return fail("The debug session changed before the live module could be opened.");
            }
            const DbgModule* current = matchingAttachedModule(snapshot, expected);
            if (!current) {
                return fail(
                    "The exact live module unloaded or changed before its document could be opened.");
            }
            if (command.liveOrigin == LiveDocumentOpenOrigin::AttachMain &&
                (snapshot.modules.empty() ||
                 snapshot.modules.front().base != command.liveBase)) {
                return fail("The process main image changed before its document could be opened.");
            }
            if (command.liveOrigin == LiveDocumentOpenOrigin::HostedDll &&
                (!snapshot.dllHostedLaunch || !snapshot.dllTargetMatched ||
                 snapshot.dllTargetBase != command.liveBase ||
                 snapshot.dllTargetLoadGeneration != command.liveLoadGeneration)) {
                return fail("The hosted DLL target changed before its document could be opened.");
            }
        }

        const bool retireInitialScratch = documents_.size() == 1 &&
            documents_.active() && !documents_.active()->binary().loaded();
        const DocumentId scratchId = retireInitialScratch
                                   ? documents_.active()->id() : DocumentId{};
        DocumentManager::OpenResult opened = documents_.openStaged(
            std::move(command.title), std::move(command.image),
            std::move(command.project), command.decoder,
            command.persistence, std::move(command.metadata),
            std::move(prepareOutgoing),
            command.liveModule ? DocumentOpenReuse::AlwaysCreate
                               : DocumentOpenReuse::ReuseContentHash);
        if (!opened) return fail(std::move(opened.error));

        // Document publication is irrevocable. Keep its scalar outcome even
        // when an optional registry, scratch retirement or warning allocation fails.
        outcome.success = true;
        outcome.opened = true;
        outcome.browseArchive = command.browseArchive;
        binaryJustLoaded = opened.status == DocumentManager::OpenStatus::Created;
        try {
            if (retireInitialScratch && scratchId != opened.id) {
                std::string scratchError;
                if (documents_.close(scratchId, {}, &scratchError)) {
                    outcome.retired = scratchId;
                } else {
                    outcome.warning = scratchError.empty()
                        ? "The initial empty document could not be retired."
                        : "The initial empty document could not be retired: " + scratchError;
                }
            }
        } catch (...) { outcome.refreshIncomplete = true; }

        try {
            if (command.liveModule) {
                modules.addOrUpdate(command.liveName, command.liveBase,
                                    command.liveReportedSize
                                        ? command.liveReportedSize
                                        : command.liveSize,
                                    command.livePath);
                if (LoadedModule* module = modules.byBase(command.liveBase))
                    module->arch = staticBinary().machine();
                modules.setActiveByBase(command.liveBase);
            }
        } catch (...) { outcome.refreshIncomplete = true; }
        try {
            if (command.ignoredInvalidRawProject) {
                if (!outcome.warning.empty()) outcome.warning += " ";
                outcome.warning +=
                    "Ignored an invalid saved raw mapping and used a safe fallback mapping.";
            }
            if (!command.projectLoadWarning.empty()) {
                if (!outcome.warning.empty()) outcome.warning += " ";
                outcome.warning += command.projectLoadWarning;
            }
        } catch (...) { outcome.refreshIncomplete = true; }
    } else if (command.kind == PendingDocumentKind::Activate) {
        std::string error;
        if (!documents_.activate(command.id, std::move(prepareOutgoing), &error))
            return fail(std::move(error));
        outcome.success = true;
    } else {
        DocumentContext* target = documents_.find(command.id);
        if (!target) return fail("The selected document is no longer open.");

        std::string error;
        // Inactive views are already mirrored from their last deactivation, but
        // they may still own a symbol worker. Give every close target this edge
        // before DocumentContext releases its BinaryFile storage.
        if (!callPrepareUi(command.id, true, error)) return fail(std::move(error));

        if (documents_.size() == 1) {
            // Construct the replacement scratch while the old owner is intact.
            // If allocation/decoder construction fails, close is rejected with
            // the original document still active.
            const std::optional<DocumentId> scratch =
                documents_.create("Untitled", std::move(persistOutgoing));
            if (!scratch) return fail(documents_.lastError());

            if (!documents_.close(command.id, {}, &error)) {
                std::string ignored;
                (void)documents_.activate(command.id, {}, &ignored);
                (void)documents_.close(*scratch, {}, &ignored);
                return fail(std::move(error));
            }
        } else if (!documents_.close(command.id, std::move(persistOutgoing), &error)) {
            return fail(std::move(error));
        }
        outcome.success = true;
        outcome.closed = true;
        outcome.retired = command.id;
        binaryJustLoaded = false;
    }

    if (const auto active = documents_.activeId()) outcome.current = *active;
    outcome.activeChanged = outcome.previous != outcome.current;
    ++documentRetryRevision_;
    if (!documentRetryRevision_) ++documentRetryRevision_;
    outcome.refreshIncomplete |= !tryResetProjectSaveMirrorFromActive();
    if (staticBinary().loaded() && staticBinary().isMappedImage())
        modules.setActiveByBase(staticBinary().imageBase());
    return outcome;
}

bool AppContext::markStaticViewCheckpointPending(const DocumentEditTicket& ticket) {
    return activeStaticDocument().markViewCheckpointPending(ticket);
}

DocumentViewCheckpointResult AppContext::checkpointStaticView(const DocumentEditTicket& ticket,
    ImageVA cursor, bool cursorValid, const ListingLayout* layout) {
    auto result = activeStaticDocument().checkpointView(ticket, cursor, cursorValid, layout);
    if (result.accepted && result.layoutChanged) notifyDocumentProjectEdited();
    return result;
}

void AppContext::notifyDocumentProjectEdited() {
    if (!staticBinary().loaded() || staticBinary().isMappedImage() ||
        !staticProject().hash) return;
    projectRevision = activeStaticDocument().revision();
    projectSaveState = projectSaveFuture.valid()
                     ? ProjectSaveState::Saving : ProjectSaveState::Dirty;
    projectSaveError.clear();
    projectDirtySince = std::chrono::steady_clock::now();
}

bool AppContext::projectDirty() const {
    return activeStaticDocument().dirty();
}

bool AppContext::setStaticDecoderConfiguration(Engine engine, Arch arch) {
    DecoderConfig decoder = staticDecoderConfig();
    decoder.engine = engine;
    decoder.arch = arch;
    return setStaticDecoderConfiguration(decoder);
}

bool AppContext::setStaticDecoderConfiguration(const DecoderConfig& decoder) {
    DocumentContext& document = activeStaticDocument();
    const DecoderConfig previous = document.decoderConfig();
    if (!document.setDecoderConfiguration(decoder)) return false;
    const bool changed = document.decoderConfig() != previous;
    if (changed) {
        cancelLiveModuleLoad();
    }
    if (changed && staticBinary().loaded() && staticBinary().isMappedImage()) {
        // Decoder choices for ephemeral live mappings are session-only.
        (void)document.acknowledgeExternalSave(document.externalSaveTicket());
    } else if (changed && staticBinary().loaded() && staticProject().hash) {
        // DocumentContext already marked its own revision while updating the
        // persisted engine/architecture fields. Mirror only the legacy async
        // writer's generation here so one UI action is one document edit.
        ++projectRevision;
        if (!projectRevision) ++projectRevision;
        projectSaveState = projectSaveFuture.valid()
                         ? ProjectSaveState::Saving : ProjectSaveState::Dirty;
        projectSaveError.clear();
        projectDirtySince = std::chrono::steady_clock::now();
    }
    return true;
}

App::App(std::string startupPath) {
    loadPrefs();                 // restore the last-used theme, density and zoom
    theme::SetDensity(density_);
    theme::ApplyTheme(theme_);
    tabs_.emplace_back(std::make_unique<ProjectsTab>());
    tabs_.emplace_back(std::make_unique<CommunicationsTab>());
    tabs_.emplace_back(std::make_unique<SigScannerTab>());
    {   // retained children keep one complete Binary View workspace per document
        auto bv = std::make_unique<BinaryViewHostTab>();
        binaryView_ = bv.get();
        tabs_.emplace_back(std::move(bv));
    }
    tabs_.emplace_back(std::make_unique<MemoryToolsTab>());
    tabs_.emplace_back(std::make_unique<BinaryDiffTab>());
    tabs_.emplace_back(std::make_unique<BinaryTechTab>());
    tabs_.emplace_back(std::make_unique<CortexTab>());   // RE brain (additions.md #3)
    tabs_.emplace_back(std::make_unique<PrismTab>());    // explanatory profiler (additions.md #5)
    tabs_.emplace_back(std::make_unique<SourcesTab>()); // JavaScript and Electron packages

    if (!startupPath.empty()) queueOpenFiles({std::move(startupPath)});
}

App::~App() {
    std::string ignored;
    if (binaryView_)
        (void)binaryView_->prepareDocumentTransition(
            ctx_, ctx_.staticDocumentId(), false, ignored);
    ctx_.saveProject();   // flush analysis on shutdown (window close / Alt+F4)
}

void App::requestExit() {
    if (exit_ || exitPending_) return;
    exitFailure_.clear();
    if (binaryView_ && !binaryView_->prepareTypeDraftsForExit(ctx_)) {
        exitFailure_ = "Pending type edits need a save or discard decision before closing.";
        return;
    }
    exitPending_ = true;
    exitArtifactRevision_ = ctx_.artifactWriteCompletionRevision;
    exitDebugRequestId_ = 0;
    pollExit();
}

void App::pollExitWithoutRendering() {
    ctx_.pollArtifactWrites();
    pollExit();
}

std::string App::exitFailureReason() {
    if (!exitFailure_.empty()) return exitFailure_;
    const auto target = ctx_.debug.snapshot();
    if (target.cleanupOnly) return target.lastEvent;
    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    if (!lifecycle.error.empty()) return lifecycle.error;
    if (!ctx_.projectSaveError.empty()) return ctx_.projectSaveError;
    if (ctx_.artifactWriteFailed && !ctx_.artifactWriteFailure.empty())
        return ctx_.artifactWriteFailure;
    return "The active document still needs attention before it can close.";
}

void App::pollExit() {
    if (!exitPending_) return;
    // Consume accepted file jobs before leaving, including their UI callback.
    // A failed/partial output cancels this close attempt so its error stays visible.
    if (ctx_.artifactWriteCompletionRevision != exitArtifactRevision_ &&
        ctx_.artifactWriteFailed) {
        exitFailure_ = ctx_.artifactWriteFailure;
        exitPending_ = false;
        return;
    }
    if (ctx_.artifactWrites.pending()) return;

    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    if (exitDebugRequestId_) {
        // A different lifecycle request belongs to a newer user action.
        if (lifecycle.requestId != exitDebugRequestId_) {
            exitFailure_ = "A newer debugger operation replaced this close request.";
            exitPending_ = false;
            return;
        }
        if (lifecycle.busy) return;
        if (!lifecycle.completed ||
            (!lifecycle.succeeded && (lifecycle.command == DbgLifecycleCommand::Detach ||
                                     ctx_.debug.snapshot().cleanupOnly))) {
            exitFailure_ = lifecycle.error.empty() ? "Debugger cleanup did not complete." : lifecycle.error;
            exitPending_ = false;
            return;
        }
        exitDebugRequestId_ = 0;
    } else if (lifecycle.busy) {
        exitDebugRequestId_ = lifecycle.requestId;
        if (lifecycle.command != DbgLifecycleCommand::Detach)
            ctx_.debug.cancelLifecycle(lifecycle.requestId);
        return;
    }

    const auto target = ctx_.debug.snapshot();
    if (target.state != DbgState::Detached) {
        exitDebugRequestId_ = ctx_.debug.requestDetach({target.pid, target.sessionGeneration});
        if (!exitDebugRequestId_) {
            exitPending_ = false;
            exitFailure_ = "Could not request debugger cleanup; the application remains open.";
            ui::Toast(ui::ToastKind::Error, exitFailure_);
        }
        return;
    }

    // The document can change while cleanup runs, so validate and save it at the
    // final close boundary. Failed debugger cleanup never reaches destruction.
    exitPending_ = false;
    if (binaryView_ && !binaryView_->prepareTypeDraftsForExit(ctx_)) {
        exitFailure_ = "Pending type edits need a save or discard decision before closing.";
        return;
    }
    std::string error;
    if (binaryView_ && !binaryView_->prepareDocumentTransition(
            ctx_, ctx_.staticDocumentId(), false, error)) {
        exitFailure_ = error.empty() ? "Could not prepare the active document for exit." : error;
        ui::Toast(ui::ToastKind::Error, exitFailure_);
        return;
    }
    if (ctx_.saveProject()) exit_ = true;
    else {
        exitFailure_ = ctx_.projectSaveError;
        ui::Toast(ui::ToastKind::Error, exitFailure_);
    }
}

namespace {
constexpr DWORD kDialogPathChars = 32768;

// Win32's common dialogs return UTF-16 paths. Convert with a sizing pass so
// non-ASCII paths are never truncated into a fixed narrow buffer. Explicit
// source lengths also avoid writing a terminator past std::string's storage.
bool utf8FromWide(const wchar_t* value, std::string& out) {
    out.clear();
    if (!value) return false;
    const size_t len = std::wcslen(value);
    if (len > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
    if (!len) return true;
    const int inputLen = static_cast<int>(len);
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                            value, inputLen, nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    const int written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS,
                                             value, inputLen, out.data(), needed,
                                             nullptr, nullptr);
    if (written != needed) { out.clear(); return false; }
    return true;
}

bool wideFromUtf8(const std::string& value, std::wstring& out) {
    out.clear();
    if (value.size() > static_cast<size_t>((std::numeric_limits<int>::max)())) return false;
    if (value.empty()) return true;
    const int inputLen = static_cast<int>(value.size());
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                           value.data(), inputLen, nullptr, 0);
    if (needed <= 0) return false;
    out.resize(static_cast<size_t>(needed));
    const int written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                                            value.data(), inputLen, out.data(), needed);
    if (written != needed) { out.clear(); return false; }
    return true;
}

std::filesystem::path pathFromUtf8(const std::string& value) {
    std::u8string utf8(value.size(), u8'\0');
    if (!value.empty()) std::memcpy(utf8.data(), value.data(), value.size());
    return std::filesystem::path(utf8);
}

AttachedFileIdentity attachedFileIdentityForHandle(HANDLE file) {
    AttachedFileIdentity identity;
    if (!file || file == INVALID_HANDLE_VALUE) return identity;
    BY_HANDLE_FILE_INFORMATION info{};
    if (GetFileInformationByHandle(file, &info)) {
        identity.valid = true;
        identity.volumeSerial = info.dwVolumeSerialNumber;
        identity.fileIndex =
            (static_cast<uint64_t>(info.nFileIndexHigh) << 32) |
            info.nFileIndexLow;
        identity.fileSize =
            (static_cast<uint64_t>(info.nFileSizeHigh) << 32) |
            info.nFileSizeLow;
        identity.lastWriteTime =
            (static_cast<uint64_t>(info.ftLastWriteTime.dwHighDateTime) << 32) |
            info.ftLastWriteTime.dwLowDateTime;
    }
    return identity;
}

bool ownedBytesStillMatchDisk(const std::string& path, const std::vector<uint8_t>& expected,
                            AttachedFileIdentity* identityOut,
                            const std::function<bool()>& cancelled = {}) {
    if (identityOut) *identityOut = {};
    if (path.empty() || expected.empty() ||
        expected.size() > kAuthorizationWatchSourceByteCap)
        return false;

    std::vector<uint8_t> chunk;
    try {
        chunk.resize((std::min<size_t>)(1024u * 1024u, expected.size()));
    } catch (...) {
        return false;
    }

    std::wstring wide;
    if (!wideFromUtf8(path, wide) || wide.empty()) return false;
    HANDLE file = CreateFileW(
        wide.c_str(), GENERIC_READ | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    const AttachedFileIdentity identity = attachedFileIdentityForHandle(file);
    if (!identity.valid || identity.fileSize != expected.size()) {
        CloseHandle(file);
        return false;
    }

    size_t offset = 0;
    while (offset < expected.size()) {
        if (cancelled && cancelled()) { CloseHandle(file); return false; }
        const size_t count = (std::min)(chunk.size(), expected.size() - offset);
        DWORD got = 0;
        if (!ReadFile(file, chunk.data(), static_cast<DWORD>(count), &got,
                      nullptr) || got != static_cast<DWORD>(count) ||
            std::memcmp(chunk.data(), expected.data() + offset, count) != 0) {
            CloseHandle(file);
            return false;
        }
        offset += count;
    }
    const AttachedFileIdentity identityAfterRead =
        attachedFileIdentityForHandle(file);
    CloseHandle(file);
    if (!SameAttachedFileIdentity(identity, identityAfterRead)) return false;
    if (identityOut) *identityOut = identityAfterRead;
    return true;
}

bool loadedBytesStillMatchDisk(const BinaryFile& binary,
                              AttachedFileIdentity* identityOut = nullptr) {
    if (identityOut) *identityOut = {};
    return binary.loaded() && !binary.isMappedImage() &&
        ownedBytesStillMatchDisk(binary.path(), binary.bytes(), identityOut);
}

const char* dllBitnessName(DllBitness value) {
    switch (value) {
        case DllBitness::X86: return "x86";
        case DllBitness::X64: return "x64";
        default: return "unknown";
    }
}

DllBitness nativeWindowsDllBitness() {
    SYSTEM_INFO info{};
    GetNativeSystemInfo(&info);
    if (info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_AMD64)
        return DllBitness::X64;
    if (info.wProcessorArchitecture == PROCESSOR_ARCHITECTURE_INTEL)
        return DllBitness::X86;
    // An ARM64 System32 host cannot load an x64 DLL even when Windows provides
    // x64 emulation, so do not claim a safely compatible system host here.
    return DllBitness::Unknown;
}

std::optional<std::string> systemRundll32Path(DllSystemHostPath policy) {
    std::vector<wchar_t> dir(kDialogPathChars, L'\0');
    UINT n = 0;
    if (policy == DllSystemHostPath::NativeSystem32) {
        n = GetSystemDirectoryW(dir.data(), static_cast<UINT>(dir.size()));
    } else {
        n = GetWindowsDirectoryW(dir.data(), static_cast<UINT>(dir.size()));
        if (n && n < dir.size()) {
            std::wstring value(dir.data(), n);
            if (!value.empty() && value.back() != L'\\') value.push_back(L'\\');
            value += L"SysWOW64";
            if (value.size() >= dir.size()) return std::nullopt;
            std::copy(value.begin(), value.end(), dir.begin());
            dir[value.size()] = L'\0';
            n = static_cast<UINT>(value.size());
        }
    }
    if (!n || n >= dir.size()) return std::nullopt;
    std::wstring path(dir.data(), n);
    if (!path.empty() && path.back() != L'\\') path.push_back(L'\\');
    path += L"rundll32.exe";
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY))
        return std::nullopt;
    std::string utf8;
    if (!utf8FromWide(path.c_str(), utf8) || utf8.empty()) return std::nullopt;
    return utf8;
}

bool splitWindowsUserArguments(const char* text, std::vector<std::string>& out,
                               std::string& error) {
    out.clear();
    error.clear();
    if (!text || !*text) return true;
    std::wstring args;
    if (!wideFromUtf8(text, args)) {
        error = "The argument text is not valid UTF-8.";
        return false;
    }
    // CommandLineToArgvW applies special parsing to argv[0]. Prefix a harmless
    // executable token so every user-supplied token follows the normal Windows
    // backslash/quote rules, then discard that first result.
    std::wstring command = L"dllhost ";
    command += args;
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(command.c_str(), &argc);
    if (!argv) {
        error = "Windows could not parse the argument text.";
        return false;
    }
    bool ok = true;
    for (int i = 1; i < argc; ++i) {
        std::string value;
        if (!utf8FromWide(argv[i], value)) {
            error = "A parsed argument could not be encoded as UTF-8.";
            ok = false;
            break;
        }
        out.push_back(std::move(value));
    }
    LocalFree(argv);
    if (!ok) out.clear();
    return ok;
}

std::string dllExportLabel(const DllCallableExport& value) {
    if (!value.name.empty()) return DemangleForDisplay(value.name);
    return "#" + std::to_string(value.ordinal);
}

bool parseHexU64(const char* text, uint64_t& out) {
    if (!text) return false;
    while (*text && std::isspace((unsigned char)*text)) ++text;
    if (!*text || *text == '-') return false;
    const char* begin = text;
    errno = 0;
    char* end = nullptr;
    const unsigned long long value = std::strtoull(text, &end, 16);
    while (end && *end && std::isspace((unsigned char)*end)) ++end;
    if (errno == ERANGE || !end || end == begin || *end != '\0') return false;
    out = static_cast<uint64_t>(value);
    return true;
}

void formatHexU64(char* dst, size_t capacity, uint64_t value) {
    if (dst && capacity)
        std::snprintf(dst, capacity, "0x%llX", (unsigned long long)value);
}

int rawArchForFirmwareMode(FirmwareCpuMode mode) {
    switch (mode) {
        case FirmwareCpuMode::X86Real16: return 0;
        case FirmwareCpuMode::X86_32:    return 1;
        case FirmwareCpuMode::X86_64:    return 2;
        case FirmwareCpuMode::ARM_A32:   return 3;
        case FirmwareCpuMode::ARM_Thumb: return 4;
        case FirmwareCpuMode::ARM_AArch64: return 5;
        default:                         return 2;
    }
}

Arch rawArchFromSelection(int selection) {
    switch (selection) {
        case 0: return Arch::X86_16;
        case 1: return Arch::X86;
        case 2: return Arch::X64;
        case 3: return Arch::ARM;
        case 4: return Arch::THUMB;
        case 5: return Arch::ARM64;
        case 6: return Arch::MIPS;
        case 7: return Arch::MIPS64;
        case 8: return Arch::PPC;
        case 9: return Arch::PPC64;
        case 10: return Arch::RISCV32;
        case 11: return Arch::RISCV64;
        default: return Arch::X64;
    }
}

static bool archFitsActiveRawMapping(const AppContext& ctx, Arch arch) {
    return !ctx.staticBinary().loaded() ||
           ctx.staticBinary().format() != BinFormat::Raw ||
           ArchMappingRangeFits(arch, ctx.staticBinary().imageBase(),
                                ctx.staticBinary().bytes().size());
}

// Firmware probing happens after the native file picker but before the modal is
// shown. Raw PC firmware is normally a few MiB; cap the synchronous probe so an
// arbitrarily large blob never turns opening the options dialog into a huge
// allocation. The normal raw loader remains available when probing is skipped.
bool readFirmwareProbe(const std::string& path, uint64_t& sizeOut,
                       FirmwareDetection& detection, std::string& note) {
    sizeOut = 0;
    detection = FirmwareDetection{};
    note.clear();
    std::ifstream f(pathFromUtf8(path), std::ios::binary | std::ios::ate);
    if (!f) return false;
    const std::streamsize n = f.tellg();
    if (n <= 0) return false;
    sizeOut = static_cast<uint64_t>(n);
    constexpr uint64_t kProbeFileCap = 64ull * 1024ull * 1024ull;
    if (sizeOut > kProbeFileCap) {
        note = "Firmware sniff skipped because the file exceeds the 64 MiB interactive probe limit.";
        return true;
    }
    if (sizeOut > static_cast<uint64_t>((std::numeric_limits<size_t>::max)())) return false;
    std::vector<uint8_t> bytes(static_cast<size_t>(sizeOut));
    f.seekg(0);
    if (!f.read(reinterpret_cast<char*>(bytes.data()), n)) return false;
    detection = SniffFirmware(bytes);
    if (detection.scanTruncated)
        note = "Signature scanning used bounded head/tail windows; fixed reset-vector checks still ran.";
    else if (!detection.detected())
        note = "No corroborated PC-firmware structure was detected; raw settings remain manual.";
    return true;
}

std::string pathLeafLower(const std::string& value) {
    size_t slash = value.find_last_of("/\\");
    std::string leaf = slash == std::string::npos ? value : value.substr(slash + 1);
    for (char& c : leaf) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return leaf;
}

std::wstring normalizedWindowsPath(const std::string& value) {
    std::wstring wide;
    if (!wideFromUtf8(value, wide) || wide.empty()) return {};
    if (wide.rfind(L"\\\\?\\", 0) == 0) wide.erase(0, 4);
    std::vector<wchar_t> full(kDialogPathChars, L'\0');
    DWORD n = GetFullPathNameW(wide.c_str(), static_cast<DWORD>(full.size()), full.data(), nullptr);
    if (n && n < full.size()) wide.assign(full.data(), n);
    for (wchar_t& c : wide) {
        if (c == L'/') c = L'\\';
        c = static_cast<wchar_t>(std::towlower(c));
    }
    return wide;
}

const DbgModule* unpackMainModule(const DbgSnapshot& snap, const std::string& sourcePath) {
    const std::wstring wantedPath = normalizedWindowsPath(sourcePath);
    const std::string wantedLeaf = pathLeafLower(sourcePath);
    for (const auto& m : snap.modules) {
        if (!m.path.empty() && !wantedPath.empty() && normalizedWindowsPath(m.path) == wantedPath)
            return &m;
        if (m.path.empty() && !m.name.empty() && pathLeafLower(m.name) == wantedLeaf)
            return &m;
    }
    // The debugger explicitly publishes CREATE_PROCESS as the first module. Use
    // that fallback only when Windows supplied no path at all; a resolved path
    // mismatch means the analyst attached a different process and must not dump it
    // under the loaded file's identity.
    if (!snap.modules.empty() && snap.modules.front().path.empty() &&
        snap.modules.front().name.rfind("<main@", 0) == 0) return &snap.modules.front();
    return nullptr;
}

UnpackNativeReader unpackReader(Debugger& debug) {
    UnpackNativeReader reader;
    reader.moduleCurrent = [&debug](const auto& owner) { return debug.moduleReadOwnerMatches(owner); };
    reader.pauseCurrent = [&debug](DebugPauseIdentity expected) {
        PausedRegisterSnapshot registers;
        return bool(debug.readPausedRegistersForPause(expected, registers));
    };
    reader.query = [&debug](DebugTargetIdentity target) {
        const auto native = debug.queryRegions(target);
        UnpackMemoryMap result;
        result.current = DebugTargetIdentityMatches(native.target, target);
        result.complete = native.complete;
        if (native.regions.size() > 100000) { result.limited = true; return result; }
        result.regions.reserve(native.regions.size());
        for (const auto& region : native.regions) result.regions.push_back({
            {RuntimeVA{region.base}, region.size}, RuntimeVA{region.allocationBase},
            region.state == MEM_COMMIT || region.state == MEM_RESERVE,
            region.protect, region.state, region.type, region.read && !(region.protect & (PAGE_GUARD | PAGE_NOACCESS)), region.exec,
            region.type == MEM_PRIVATE, region.type == MEM_IMAGE});
        return result;
    };
    reader.read = [&debug](DebugTargetIdentity target, RuntimeVA address, std::span<uint8_t> output, bool masked) {
        return masked ? debug.readMemoryMasked(target,address,output) : debug.readMemory(target,address,output);
    };
    reader.samples = [&debug](DebugTargetIdentity target) {
        const auto native = debug.sampleExecutionContexts(target,32);
        UnpackThreadSamples result;
        result.current = native.current && DebugTargetIdentityMatches(native.target,target);
        result.is32 = native.is32; result.limited = native.limited;
        result.count = (std::min)(native.count,result.rows.size());
        for (size_t i=0;i<result.count;++i) result.rows[i] = {
            native.rows[i].thread,native.rows[i].registers,native.rows[i].valid,native.rows[i].suspensionRetained};
        return result;
    };
    return reader;
}

// Small persisted-prefs file alongside the project sidecars in %APPDATA%.
std::string prefsPath() {
    char appdata[MAX_PATH] = {0};
    if (!GetEnvironmentVariableA("APPDATA", appdata, sizeof(appdata))) return "";
    std::string dir = std::string(appdata) + "\\DisasmStudio";
    CreateDirectoryA(dir.c_str(), nullptr);   // ensure it exists (no-op if already there)
    return dir + "\\prefs.ini";
}

std::string defaultSymbolCachePath() {
    char base[MAX_PATH] = {0};
    if (!GetEnvironmentVariableA("LOCALAPPDATA", base, sizeof(base)) &&
        !GetEnvironmentVariableA("APPDATA", base, sizeof(base)))
        return {};
    return std::string(base) + "\\DisasmStudio\\symbols";
}

bool queryEqualsInsensitive(std::string_view left, std::string_view right) {
    if (left.size() != right.size()) return false;
    for (size_t i = 0; i < left.size(); ++i) {
        unsigned char a = static_cast<unsigned char>(left[i]);
        unsigned char b = static_cast<unsigned char>(right[i]);
        if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a + ('a' - 'A'));
        if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b + ('a' - 'A'));
        if (a != b) return false;
    }
    return true;
}
} // namespace

bool AppContext::captureStaticAuthorizationWatchSourceEvidence(
    AuthorizationWatchPlan& plan) const {
    plan.launchSource = {};

    AttachedFileIdentity identity;
    if (!loadedBytesStillMatchDisk(staticBinary(), &identity)) return false;

    try {
        // BinaryFile is immutable after load, while project patches live in a
        // separate overlay. Keep an independent const copy alive until the
        // CREATE_PROCESS file handle has been checked byte-for-byte.
        plan.launchSource.bytes =
            std::make_shared<std::vector<uint8_t>>(staticBinary().bytes());
    } catch (...) {
        plan.launchSource = {};
        return false;
    }
    plan.launchSource.fileIdentity = identity;
    if (!CompleteAuthorizationWatchSourceEvidence(plan.launchSource)) {
        plan.launchSource = {};
        return false;
    }
    return true;
}

void App::loadPrefs() {
    PreferencesData defaults;
    defaults.theme = static_cast<int>(theme_);
    defaults.density = static_cast<int>(density_);
    defaults.uiZoomPercent = theme::UiZoomPercent();
    defaults.symbolNetwork = false;
    defaults.symbolCache = defaultSymbolCachePath();
    defaults.symbolServer = "https://msdl.microsoft.com/download/symbols";
    defaults.symbolSource = defaults.symbolTypes = defaults.symbolLocals = true;
    defaults.stealthMode = false;

    // Defaults are authoritative when no valid copy exists. In particular,
    // malformed prefs can never silently enable network symbol fetching.
    ctx_.stealthMode = defaults.stealthMode;
    ctx_.debug.setStealthMode(ctx_.stealthMode);
    ctx_.symbolOptions.networkEnabled = defaults.symbolNetwork;
    ctx_.symbolOptions.cacheDirectory = defaults.symbolCache;
    ctx_.symbolOptions.serverUrl = defaults.symbolServer;
    ctx_.symbolOptions.collectSourceLines = defaults.symbolSource;
    ctx_.symbolOptions.collectTypes = defaults.symbolTypes;
    ctx_.symbolOptions.collectLocals = defaults.symbolLocals;
    investigationRecentQueries_.clear();

    const std::string path = prefsPath();
    if (path.empty()) return;
    const PreferencesBounds bounds{
        static_cast<int>(theme::ThemeId::Count),
        static_cast<int>(theme::Density::Compact),
        static_cast<int>(theme::Density::Spacious),
    };
    PreferencesData loaded;
    if (LoadPreferencesFile(path, defaults, bounds, loaded) ==
        atomic_file::ReadSource::None)
        return;

    theme_ = static_cast<theme::ThemeId>(loaded.theme);
    density_ = static_cast<theme::Density>(loaded.density);
    theme::SetUiZoomPercent(loaded.uiZoomPercent);
    ctx_.navigatorOptionalMask = static_cast<uint32_t>(loaded.navigatorOptionalMask);
    ctx_.analysisQueueCollapsed = loaded.analysisQueueCollapsed;
    ctx_.decompilerGuided = loaded.decompilerGuided;
    ctx_.stealthMode = loaded.stealthMode;
    ctx_.debug.setStealthMode(ctx_.stealthMode);
    if (ctx_.stealthMode &&
        !ctx_.debug.snapshot().attached() &&
        !ctx_.debug.antiDebugPolicy().enabled()) {
        (void)ctx_.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
    }
    applyNativeWindowIdentity();
    ctx_.symbolOptions.networkEnabled = loaded.symbolNetwork;
    ctx_.symbolOptions.cacheDirectory = std::move(loaded.symbolCache);
    ctx_.symbolOptions.serverUrl = std::move(loaded.symbolServer);
    ctx_.symbolOptions.collectSourceLines = loaded.symbolSource;
    ctx_.symbolOptions.collectTypes = loaded.symbolTypes;
    ctx_.symbolOptions.collectLocals = loaded.symbolLocals;
    investigationRecentQueries_.reserve(loaded.investigationRecent.size());
    for (PreferenceRecentQuery& recent : loaded.investigationRecent) {
        investigationRecentQueries_.push_back({
            recent.identity == PreferenceIdentity::Live
                ? InvestigationIdentity::Live : InvestigationIdentity::File,
            std::move(recent.query),
        });
    }
}

bool App::savePrefs() {
    PreferencesData data;
    data.theme = static_cast<int>(theme_);
    data.density = static_cast<int>(density_);
    data.uiZoomPercent = theme::UiZoomPercent();
    data.navigatorOptionalMask = static_cast<int>(ctx_.navigatorOptionalMask);
    data.analysisQueueCollapsed = ctx_.analysisQueueCollapsed;
    data.decompilerGuided = ctx_.decompilerGuided;
    data.stealthMode = ctx_.stealthMode;
    data.symbolNetwork = ctx_.symbolOptions.networkEnabled;
    data.symbolCache = ctx_.symbolOptions.cacheDirectory;
    data.symbolServer = ctx_.symbolOptions.serverUrl;
    data.symbolSource = ctx_.symbolOptions.collectSourceLines;
    data.symbolTypes = ctx_.symbolOptions.collectTypes;
    data.symbolLocals = ctx_.symbolOptions.collectLocals;
    data.investigationRecent.reserve(
        std::min(investigationRecentQueries_.size(), kMaxPreferenceRecentQueries));
    for (size_t i = 0; i < investigationRecentQueries_.size() &&
                       i < kMaxPreferenceRecentQueries; ++i) {
        const InvestigationRecentQuery& recent = investigationRecentQueries_[i];
        data.investigationRecent.push_back({
            recent.identity == InvestigationIdentity::Live
                ? PreferenceIdentity::Live : PreferenceIdentity::File,
            recent.query,
        });
    }

    const PreferencesBounds bounds{
        static_cast<int>(theme::ThemeId::Count),
        static_cast<int>(theme::Density::Compact),
        static_cast<int>(theme::Density::Spacious),
    };
    const std::string path = prefsPath();
    const bool ok = !path.empty() && SavePreferencesFile(path, data, bounds);
    if (ok) {
        prefsSaveFailed_ = false;
        prefsSaveError_.clear();
        return true;
    }

    const bool firstFailure = !prefsSaveFailed_;
    prefsSaveFailed_ = true;
    prefsSaveError_ = "Preferences save failed; the previous prefs.ini/.bak remain available.";
    if (firstFailure) ui::Toast(ui::ToastKind::Error, prefsSaveError_);
    return false;
}

void App::setUiZoomPercent(int percent) {
    const int previous = theme::UiZoomPercent();
    theme::SetUiZoomPercent(percent);
    if (theme::UiZoomPercent() != previous) savePrefs();
}

void App::applyNativeWindowIdentity() {
    const DWORD selfPid = ::GetCurrentProcessId();
    const wchar_t* title = ctx_.stealthMode ? L"Workspace Host" : L"Studio Workspace";
    HWND hwnd = nullptr;
    while ((hwnd = ::FindWindowExW(nullptr, hwnd, L"StudioWorkspaceWnd", nullptr)) != nullptr) {
        DWORD winPid = 0;
        ::GetWindowThreadProcessId(hwnd, &winPid);
        if (winPid == selfPid) {
            ::SetWindowTextW(hwnd, title);
        }
    }
}

void App::setStealthMode(bool enabled, bool offerRelaunchToast) {
    ctx_.stealthMode = enabled;
    ctx_.debug.setStealthMode(enabled);
    if (enabled &&
        !ctx_.debug.snapshot().attached() &&
        !ctx_.debug.antiDebugPolicy().enabled()) {
        (void)ctx_.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
    }
    applyNativeWindowIdentity();
    antiDebugFindingsPolicyDigest_ = 0;
    savePrefs();
    if (!offerRelaunchToast) return;
    if (enabled) {
        if (IsCurrentProcessStealthNamed()) {
            ui::Toast(ui::ToastKind::Success,
                      "Stealth Mode enabled: debugger signatures hidden and running under obfuscated process name (" +
                          CurrentProcessExecutableLeafUtf8() + ").");
        } else {
            ui::Toast(ui::ToastKind::Info,
                      "Stealth Mode enabled: UI and static-analysis debugger signatures hidden. Open View > Settings... to relaunch under an obfuscated process name now.");
        }
    } else {
        ui::Toast(ui::ToastKind::Info, "Stealth Mode disabled.");
    }
}

bool App::relaunchIntoStealthHost() {
    if (ctx_.debug.snapshot().attached() || ctx_.debug.lifecycleSnapshot().busy) {
        ui::Toast(ui::ToastKind::Warn,
                  "Detach the active debug session before relaunching under an obfuscated process name.");
        return false;
    }
    if (!ctx_.saveProject()) {
        ui::Toast(ui::ToastKind::Error,
                  ctx_.projectSaveError.empty()
                      ? "Could not save the current project before relaunching."
                      : ctx_.projectSaveError);
        return false;
    }
    ctx_.stealthMode = true;
    ctx_.debug.setStealthMode(true);
    savePrefs();

    std::vector<std::string> reopenPaths;
    for (const auto& doc : ctx_.staticDocuments()) {
        if (!doc.mapped && !doc.path.empty())
            reopenPaths.push_back(doc.path);
    }

    std::string stagedPath;
    std::string err;
    if (!StageAndLaunchStealthHost(reopenPaths, &stagedPath, &err)) {
        ui::Toast(ui::ToastKind::Error, err.empty() ? "Could not stage obfuscated host executable." : err);
        return false;
    }
    requestExit();
    return true;
}

void App::renderSettingsPopup() {
    if (ctx_.requestedSettingsPopup) {
        ctx_.requestedSettingsPopup = false;
        settingsPopupOpen_ = true;
        ImGui::OpenPopup("Settings");
    }
    if (!settingsPopupOpen_) return;

    prepareWorkbenchDialog(680.0f, 0.0f);
    if (!ImGui::BeginPopupModal("Settings", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        settingsPopupOpen_ = false;
        return;
    }

    ImGui::SeparatorText("Stealth Mode & Static Analysis Concealment");
    bool stealthDraft = ctx_.stealthMode;
    if (ImGui::Checkbox("Stealth Mode (obfuscate process naming & hide debugger signatures)", &stealthDraft)) {
        setStealthMode(stealthDraft, false);
    }
    ImGui::TextWrapped(
        "Obfuscates the workbench process identity and strips debugger/disassembler signatures during static binary analysis so targets running on the same system cannot detect DisasmStudio via process snapshots, window scans, temp paths, or exported artifacts.");

    const std::string curLeaf = CurrentProcessExecutableLeafUtf8();
    const std::string curFull = CurrentProcessExecutablePathUtf8();
    const bool procObfuscated = IsObfuscatedStealthProcessName(curLeaf);
    const std::string targetHostLeaf = BuildStealthHostExecutableName(ComputeStealthHostSeed(curFull));

    ImGui::Spacing();
    ImGui::TextUnformatted("Active process image:");
    ImGui::SameLine();
    ImGui::TextColored(procObfuscated ? theme::col::good() : theme::col::warn(),
                       "%s (%s)",
                       curLeaf.empty() ? "unknown" : curLeaf.c_str(),
                       procObfuscated ? "obfuscated" : "signature exposed");
    if (!procObfuscated) {
        ImGui::TextDisabled("Next launch / staged host name: %%TEMP%%\\WorkspaceHost\\%s",
                            targetHostLeaf.c_str());
        const bool busySession = ctx_.debug.snapshot().attached() || ctx_.debug.lifecycleSnapshot().busy;
        ImGui::BeginDisabled(busySession);
        if (ImGui::Button("Relaunch Under Obfuscated Process Name Now")) {
            if (relaunchIntoStealthHost()) {
                settingsPopupOpen_ = false;
                ImGui::CloseCurrentPopup();
                ImGui::EndDisabled();
                ImGui::EndPopup();
                return;
            }
        }
        ImGui::EndDisabled();
        if (busySession && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
            ImGui::SetTooltip("Detach the active debug session before relaunching.");
        }
    }

    ImGui::Spacing();
    ImGui::BulletText("Window & UI identity: %s",
                      ctx_.stealthMode ? "Neutral ('WS' / 'Workspace Host')" : "Default ('DS' / 'DisasmStudio')");
    ImGui::BulletText("Static export, unpack & temp paths: %s",
                      ctx_.stealthMode ? "Tool watermarks & diagnostic files suppressed" : "Standard headers");
    ImGui::BulletText("Static anti-debug scanner: flags Process Scan, Window Scan & embedded signature literals");

    ImGui::Spacing();
    ImGui::SeparatorText("Appearance & Layout");
    int curTheme = static_cast<int>(theme_);
    if (ImGui::BeginCombo("Theme", theme::ThemeName(theme_))) {
        for (int i = 0; i < static_cast<int>(theme::ThemeId::Count); ++i) {
            const auto id = static_cast<theme::ThemeId>(i);
            if (ImGui::Selectable(theme::ThemeName(id), curTheme == i)) {
                theme_ = id;
                theme::ApplyTheme(id);
                savePrefs();
            }
        }
        ImGui::EndCombo();
    }
    if (ImGui::BeginCombo("Density", theme::DensityName(density_))) {
        const theme::Density opts[] = {
            theme::Density::Compact,
            theme::Density::Comfortable,
            theme::Density::Spacious
        };
        for (theme::Density d : opts) {
            if (ImGui::Selectable(theme::DensityName(d), density_ == d)) {
                density_ = d;
                theme::SetDensity(d);
                theme::ApplyTheme();
                savePrefs();
            }
        }
        ImGui::EndCombo();
    }
    int zoom = theme::UiZoomPercent();
    if (ImGui::SliderInt("UI Zoom (%)", &zoom, kMinUiZoomPercent, kMaxUiZoomPercent, "%d%%")) {
        setUiZoomPercent(zoom);
    }

    ImGui::Spacing();
    ImGui::Separator();
    if (ImGui::Button("Symbol Settings...")) {
        settingsPopupOpen_ = false;
        ctx_.requestedSymbolSettings = true;
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Hide Debugger / Anti-Anti-Debug...")) {
        settingsPopupOpen_ = false;
        antiDebugPopupOpen_ = true;
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Close", ImVec2(100.0f * theme::UiScale(), 0))) {
        settingsPopupOpen_ = false;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

void App::renderSymbolSettingsPopup() {
    if (ctx_.requestedSymbolSettings) {
        ctx_.requestedSymbolSettings = false;
        symbolSettingsOpen_ = true;
        symbolNetworkDraft_ = ctx_.symbolOptions.networkEnabled;
        symbolSourceDraft_ = ctx_.symbolOptions.collectSourceLines;
        symbolTypesDraft_ = ctx_.symbolOptions.collectTypes;
        symbolLocalsDraft_ = ctx_.symbolOptions.collectLocals;
        std::snprintf(symbolCacheDraft_, sizeof(symbolCacheDraft_), "%s",
                      ctx_.symbolOptions.cacheDirectory.c_str());
        std::snprintf(symbolServerDraft_, sizeof(symbolServerDraft_), "%s",
                      ctx_.symbolOptions.serverUrl.c_str());
        symbolSettingsError_.clear();
        ImGui::OpenPopup("Symbol Settings");
    }
    if (!symbolSettingsOpen_) return;

    prepareWorkbenchDialog(650.0f, 0.0f);
    if (!ImGui::BeginPopupModal("Symbol Settings", nullptr,
                                ImGuiWindowFlags_AlwaysAutoResize)) {
        symbolSettingsOpen_ = false;
        return;
    }

    ImGui::TextWrapped("PDB discovery runs on a dedicated worker. Local PDBs and the configured cache are searched without network access unless you explicitly enable the symbol server below.");
    ImGui::Separator();
    ImGui::Checkbox("Enable network symbol fetching", &symbolNetworkDraft_);
    if (symbolNetworkDraft_)
        ImGui::TextColored(theme::col::warn(),
                           "The worker may contact the configured server and write downloaded PDBs to the cache.");

    ImGui::TextUnformatted("Cache directory");
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("###Cache directory", "absolute local cache path",
                             symbolCacheDraft_, sizeof(symbolCacheDraft_));
    ImGui::TextUnformatted("Symbol server");
    ImGui::SetNextItemWidth(-FLT_MIN);
    ImGui::InputTextWithHint("###Symbol server", "https://... or a trusted symbol store",
                             symbolServerDraft_, sizeof(symbolServerDraft_));
    ImGui::Checkbox("Source lines", &symbolSourceDraft_);
    ui::SameLineIfFits(ImGui::GetFrameHeight() + ImGui::GetStyle().ItemInnerSpacing.x +
                       ImGui::CalcTextSize("PDB prototypes/types").x);
    ImGui::Checkbox("PDB prototypes/types", &symbolTypesDraft_);
    ui::SameLineIfFits(ImGui::GetFrameHeight() + ImGui::GetStyle().ItemInnerSpacing.x +
                       ImGui::CalcTextSize("Parameters/locals").x);
    ImGui::Checkbox("Parameters/locals", &symbolLocalsDraft_);

    if (!symbolSettingsError_.empty())
        ImGui::TextColored(theme::col::bad(), "%s", symbolSettingsError_.c_str());

    auto invalidSearchPart = [](const char* value) {
        return !value || std::strchr(value, '\n') || std::strchr(value, '\r') ||
               std::strchr(value, ';') || std::strchr(value, '*');
    };
    auto remoteCachePath = [](const char* value) {
        return value && ((value[0] == '\\' && value[1] == '\\') ||
                         (value[0] == '/' && value[1] == '/') ||
                         std::strstr(value, "://"));
    };
    if (ImGui::Button("Apply", ImVec2(110.0f * theme::UiScale(), 0))) {
        symbolSettingsError_.clear();
        if (invalidSearchPart(symbolCacheDraft_) || invalidSearchPart(symbolServerDraft_)) {
            symbolSettingsError_ = "Cache and server values cannot contain newlines, semicolons, or '*'.";
        } else if (remoteCachePath(symbolCacheDraft_)) {
            symbolSettingsError_ = "The symbol cache must be a local path, not a UNC path or URL.";
        } else if (symbolNetworkDraft_ && (!symbolCacheDraft_[0] || !symbolServerDraft_[0])) {
            symbolSettingsError_ = "Network fetching requires both an explicit cache and a symbol server.";
        } else if (symbolNetworkDraft_ && !pathFromUtf8(symbolCacheDraft_).is_absolute()) {
            symbolSettingsError_ = "The symbol cache must be an absolute local path.";
        } else {
            ctx_.symbolOptions.networkEnabled = symbolNetworkDraft_;
            ctx_.symbolOptions.cacheDirectory = symbolCacheDraft_;
            ctx_.symbolOptions.serverUrl = symbolServerDraft_;
            ctx_.symbolOptions.collectSourceLines = symbolSourceDraft_;
            ctx_.symbolOptions.collectTypes = symbolTypesDraft_;
            ctx_.symbolOptions.collectLocals = symbolLocalsDraft_;
            ++ctx_.symbolOptionsRevision;
            if (!ctx_.symbolOptionsRevision) ++ctx_.symbolOptionsRevision;
            if (savePrefs()) {
                symbolSettingsOpen_ = false;
                ImGui::CloseCurrentPopup();
            } else {
                symbolSettingsError_ = prefsSaveError_;
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Defaults", ImVec2(110.0f * theme::UiScale(), 0))) {
        symbolNetworkDraft_ = false;
        symbolSourceDraft_ = symbolTypesDraft_ = symbolLocalsDraft_ = true;
        std::snprintf(symbolCacheDraft_, sizeof(symbolCacheDraft_), "%s",
                      defaultSymbolCachePath().c_str());
        std::snprintf(symbolServerDraft_, sizeof(symbolServerDraft_), "%s",
                      "https://msdl.microsoft.com/download/symbols");
        symbolSettingsError_.clear();
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(110.0f * theme::UiScale(), 0))) {
        symbolSettingsOpen_ = false;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

static bool archFromMachine(MachineArch m, Arch& out) {
    switch (m) {
        case MachineArch::X86:     out = Arch::X86; return true;
        case MachineArch::X64:     out = Arch::X64; return true;
        case MachineArch::ARM:     out = Arch::ARM; return true;
        case MachineArch::THUMB:   out = Arch::THUMB; return true;
        case MachineArch::ARM64:   out = Arch::ARM64; return true;
        case MachineArch::MIPS:    out = Arch::MIPS; return true;
        case MachineArch::MIPS64:  out = Arch::MIPS64; return true;
        case MachineArch::PPC:     out = Arch::PPC; return true;
        case MachineArch::PPC64:   out = Arch::PPC64; return true;
        case MachineArch::RISCV:   out = Arch::RISCV32; return true;
        case MachineArch::RISCV64: out = Arch::RISCV64; return true;
        case MachineArch::JVM:     out = Arch::JVM; return true;
        case MachineArch::GML:     out = Arch::GML; return true;
        case MachineArch::Unknown: return false;
    }
    return false;
}

bool AppContext::debuggerRuntimeImage(const DbgSnapshot& snap, uint64_t& baseOut,
                                      uint64_t& sizeOut) const {
    baseOut = sizeOut = 0;
    const BinaryFile& binary = staticBinary();
    const Arch arch = staticArch();
    const bool liveDebuggee = snap.state == DbgState::Running ||
                              snap.state == DbgState::Paused;
    if (!liveDebuggee || !binary.loaded() || !debuggerActionsMatchImage()) return false;
    const bool wants32 = arch == Arch::X86;
    if ((!wants32 && arch != Arch::X64) || snap.is32 != wants32) return false;

    const DocumentRuntimeMetadata::LiveImageIdentity& live =
        staticRuntimeMetadata().liveImage;
    if (!live.valid || live.pid != snap.pid ||
        live.sessionGeneration != snap.sessionGeneration ||
        !live.moduleLoadGeneration)
        return false;
    if (!binary.isMappedImage()) {
        // A session stamp is granted only by the fresh-attach backing-file
        // validation. Any enabled analyst patch makes the file/process byte
        // relationship uncertain again and disables FILE->LIVE writes; disabled
        // experiment records leave the verified pristine image untouched.
        if (hasEnabledProjectPatches(staticProject()) || live.modulePath.empty() ||
            !AttachedImagePathsMatch(binary.path(), live.modulePath))
            return false;
    }
    const AttachedModuleIdentity expected{
        live.moduleBase, live.moduleSize,
        live.moduleName, live.modulePath,
        live.moduleLoadGeneration
    };
    const DbgModule* module = matchingAttachedModule(snap, expected);
    if (!module || !module->size) return false;
    baseOut = module->base;
    sizeOut = module->size;
    return true;
}

bool AppContext::debuggerStaticRuntimeVA(const DbgSnapshot& snap, uint64_t fileVA,
                                         uint64_t& runtimeVA) const {
    runtimeVA = 0;
    const BinaryFile& binary = staticBinary();
    uint64_t runtimeBase = 0, runtimeSize = 0;
    if (!debuggerRuntimeImage(snap, runtimeBase, runtimeSize) ||
        fileVA < binary.imageBase())
        return false;
    // A static address can be mapped without having file bytes (for example,
    // zero-filled PE section padding).  Runtime translation is an image/RVA
    // relationship, so do not incorrectly require ptrFromVA/file backing.
    const AddressInspection inspected = InspectAddress(binary, fileVA);
    if (!inspected.staticMapped || !inspected.rva.valid) return false;
    const uint64_t rva = inspected.rva.value;
    return rva < runtimeSize && CheckedAddressAdd(runtimeBase, rva, runtimeVA);
}

bool AppContext::debuggerPairedUnpackedImage(const DbgSnapshot& snap, uint64_t& baseOut,
                                             uint64_t& sizeOut) const {
    baseOut = sizeOut = 0;
    const BinaryFile& binary = staticBinary();
    const Arch arch = staticArch();
    const bool liveDebuggee = snap.state == DbgState::Running ||
                              snap.state == DbgState::Paused;
    if (!liveDebuggee || !unpackedLivePairing.active || !binary.loaded() ||
        binary.isMappedImage() || !debuggerActionsMatchImage())
        return false;
    const bool wants32 = arch == Arch::X86;
    if ((!wants32 && arch != Arch::X64) || snap.is32 != wants32) return false;
    if (unpackedLivePairing.pid != snap.pid ||
        unpackedLivePairing.sessionGeneration != snap.sessionGeneration ||
        unpackedLivePairing.unpackedDocumentId != staticDocumentId() ||
        unpackedLivePairing.unpackedImageGeneration != staticImageGeneration() ||
        !unpackedLivePairing.moduleLoadGeneration)
        return false;
    const AttachedModuleIdentity expected{
        unpackedLivePairing.moduleBase,
        unpackedLivePairing.moduleSize,
        unpackedLivePairing.moduleName,
        unpackedLivePairing.modulePath,
        unpackedLivePairing.moduleLoadGeneration
    };
    const DbgModule* module = matchingAttachedModule(snap, expected);
    if (!module || !module->size) return false;
    baseOut = module->base;
    sizeOut = module->size;
    return true;
}

bool AppContext::debuggerPairedUnpackedRuntimeVA(const DbgSnapshot& snap, uint64_t fileVA,
                                                 uint64_t& runtimeVA) const {
    runtimeVA = 0;
    const BinaryFile& binary = staticBinary();
    uint64_t pairedBase = 0, pairedSize = 0;
    if (!debuggerPairedUnpackedImage(snap, pairedBase, pairedSize) ||
        fileVA < binary.imageBase())
        return false;
    const AddressInspection inspected = InspectAddress(binary, fileVA);
    if (!inspected.staticMapped || !inspected.rva.valid) return false;
    const uint64_t rva = inspected.rva.value;
    return rva < pairedSize && CheckedAddressAdd(pairedBase, rva, runtimeVA);
}

bool AppContext::debuggerPairedUnpackedLiveToStaticVA(const DbgSnapshot& snap, uint64_t liveVA,
                                                      uint64_t& fileVA) const {
    fileVA = 0;
    const BinaryFile& binary = staticBinary();
    uint64_t pairedBase = 0, pairedSize = 0;
    if (!debuggerPairedUnpackedImage(snap, pairedBase, pairedSize) ||
        liveVA < pairedBase)
        return false;
    const uint64_t rva = liveVA - pairedBase;
    if (rva >= pairedSize ||
        !CheckedAddressAdd(binary.imageBase(), rva, fileVA)) {
        fileVA = 0;
        return false;
    }
    size_t available = 0;
    if (!binary.ptrFromVA(fileVA, available) || !available) {
        fileVA = 0;
        return false;
    }
    return true;
}

ProjectState AppContext::projectForBinary(const BinaryFile& binary, Engine& engine,
                                          Arch& arch, bool applySavedArchEngine,
                                          bool loadSavedState,
                                          std::string* loadWarning) const {
    ProjectState project;
    if (!binary.loaded()) return project;
    const uint64_t h = binary.contentHash();
    ProjectState loaded;
    ProjectLoadResult loadResult;
    if (loadSavedState) loadResult = LoadProjectDetailed(h, loaded);
    if (loadWarning && loadSavedState) {
        if (loadResult.recoveredFromBackup() ||
            (!loadResult.loaded &&
             (ProjectLoadAttemptRequiresWarning(loadResult.primary) ||
              ProjectLoadAttemptRequiresWarning(loadResult.backup)))) {
            *loadWarning = loadResult.error.empty()
                ? (loadResult.recoveredFromBackup()
                    ? "Recovered project analysis from the backup sidecar."
                    : "The saved project sidecar is invalid and was not applied.")
                : loadResult.error;
        }
    }
    if (loadResult.loaded) {
        project = std::move(loaded);   // restore saved analysis
        // Reapply the saved engine/arch so the binary reopens exactly as last
        // analyzed - especially valuable for raw blobs and mis-detected images
        // where the header gives the wrong arch. Skipped on the raw-load path,
        // where the dialog's explicit choice must win.
        if (applySavedArchEngine) {
            Arch   savedArch;   if (ArchFromName(project.arch.c_str(), savedArch))   arch   = savedArch;
            Engine savedEngine; if (EngineFromName(project.engine.c_str(), savedEngine)) engine = savedEngine;
        }
    }
    project.hash       = h;
    project.binaryPath = binary.path();
    project.arch       = ArchName(arch);
    project.engine     = EngineNameOf(engine);
    size_t s = binary.path().find_last_of("/\\");
    project.name       = (s == std::string::npos) ? binary.path() : binary.path().substr(s + 1);
    project.lastOpenedUnix = (int64_t)std::time(nullptr);
    return project;
}

bool AppContext::finishProjectSave(bool wait) {
    if (!projectSaveFuture.valid()) return projectSaveState != ProjectSaveState::Failed;
    if (!wait && projectSaveFuture.wait_for(std::chrono::seconds(0)) !=
                 std::future_status::ready)
        return true;

    const DocumentSaveTicket ticket = projectSaveInFlightTicket;
    const uint64_t appRevision = projectSaveInFlightRevision;
    const uint64_t sequence = projectSaveInFlightSequence;
    ProjectSaveResult result;
    try {
        if (wait) projectSaveFuture.wait();
        if (projectSaveWorker.joinable()) projectSaveWorker.join();
        result = projectSaveFuture.get();
    } catch (...) {
        result.saved = false;
        try { result.error = "Project save worker failed unexpectedly."; } catch (...) {}
    }
    // The result is ready, but the owned worker may still be retiring its
    // snapshot/callable. Complete that lifetime before allowing another writer.
    if (projectSaveWorker.joinable()) projectSaveWorker.join();
    projectSaveInFlightTicket = {};
    projectSaveInFlightRevision = 0;
    projectSaveInFlightSequence = 0;
    if (sequence) projectSaveCompletedSequence =
        (std::max)(projectSaveCompletedSequence, sequence);

    DocumentContext* origin = ticket ? documents_.find(ticket.document) : nullptr;
    if (!result.saved) {
        projectSaveState = ProjectSaveState::Failed;
        projectSaveError = std::move(result.error);
        if (projectSaveError.empty()) try {
            projectSaveError = "Project save failed; your in-memory changes are still dirty.";
        } catch (...) {}
        projectSaveWarning.clear();
        if (origin) {
            try { (void)origin->rejectExternalSave(ticket, projectSaveError); }
            catch (...) { (void)origin->rejectExternalSave(ticket, {}); }
        }
        projectDirtySince = std::chrono::steady_clock::now();
        return false;
    }

    ++documentRetryRevision_;
    if (!documentRetryRevision_) ++documentRetryRevision_;

    // A transition is required to join this writer before replacing/closing its
    // image. Validate anyway so an accidental future caller cannot acknowledge
    // a different image which happens to reuse the same DocumentId/revision.
    const bool acknowledged = origin && origin->acknowledgeExternalSave(ticket);
    if (acknowledged && documents_.activeId() == ticket.document) {
        projectSavedRevision = (std::max)(projectSavedRevision, appRevision);
        projectSaveError.clear();
        projectSaveWarning = std::move(result.warning);
        projectSaveState = origin->dirty() ? ProjectSaveState::Dirty
                                           : ProjectSaveState::Clean;
    } else if (documents_.active()) {
        DocumentContext* active = documents_.active();
        projectSaveState = active->dirty() ? ProjectSaveState::Dirty
                                           : ProjectSaveState::Clean;
        if (active->saveState() != DocumentSaveState::Failed)
            projectSaveError.clear();
        projectSaveWarning = std::move(result.warning);
    }
    return true;
}

void AppContext::pollProjectSave() {
    finishProjectSave(false);
    // Core edits may originate from another controller while Binary View is
    // hidden. The document revision is authoritative for save scheduling too.
    if (projectRevision != activeStaticDocument().revision())
        notifyDocumentProjectEdited();
}

bool AppContext::beginProjectSave() {
    DocumentContext& document = activeStaticDocument();
    const auto fail = [&](const char* message, const DocumentSaveTicket& ticket) noexcept {
        projectSaveState = ProjectSaveState::Failed;
        try { projectSaveError = message; } catch (...) { projectSaveError.clear(); }
        projectSaveWarning.clear();
        try { (void)document.rejectExternalSave(ticket, projectSaveError); }
        catch (...) { (void)document.rejectExternalSave(ticket, {}); }
        projectDirtySince = std::chrono::steady_clock::now();
        return false;
    };
    if (document.viewCheckpointPending()) {
        return fail("The listing layout is still pending; its checkpoint must succeed before saving.", document.externalSaveTicket());
    }
    if (!document.open()) return fail("The document is not available for saving.", document.externalSaveTicket());
    projectRevision = document.revision();
    if (projectSaveFuture.valid()) {
        // The same document's worker is already the latest permitted writer.
        // A different document may never start while it is outstanding: join
        // and publish A's completion before taking B's snapshot.
        if (projectSaveInFlightTicket.document == document.id() &&
            projectSaveInFlightTicket.imageGeneration ==
                document.imageGeneration())
            return true;
        if (!finishProjectSave(true)) return false;
    }

    // Live (memory-mapped) modules are not sidecar-persisted: their content hash is a
    // memory image, not the on-disk file, so a sidecar would never re-match and would
    // litter %APPDATA% with junk keyed to a one-off mapping.
    const BinaryFile& binary = staticBinary();
    const ProjectState& project = staticProject();
    if (!binary.loaded() || !project.hash ||
        document.persistence() == DocumentInstallPersistence::Ephemeral ||
        binary.isMappedImage()) {
        projectSavedRevision = projectRevision;
        (void)document.acknowledgeExternalSave(document.externalSaveTicket());
        projectSaveState = ProjectSaveState::Clean;
        projectSaveError.clear();
        projectSaveWarning.clear();
        return true;
    }
    if (!document.dirty()) {
        projectSavedRevision = projectRevision;
        projectSaveState = ProjectSaveState::Clean;
        projectSaveError.clear();
        projectSaveWarning.clear();
        return true;
    }

    auto prepared = document.prepareSaveSnapshot();
    const auto ticket = prepared.ticket();
    if (!prepared.ready()) return fail(prepared.error(), ticket);
    try {
        // The snapshot and its receipt were minted together by the owner.
        // Start the worker before publishing in-flight state; everything after
        // successful launch is an allocation-free scalar/move operation.
        static_assert(std::is_nothrow_move_constructible_v<PreparedDocumentSave>);
        // MSVC's std::async uses PPL, which can swallow a scheduling allocation
        // failure and leave a valid future permanently unready. An owned thread
        // makes launch refusal synchronous and keeps the existing join barrier.
        std::packaged_task<ProjectSaveResult()> task(
            [snapshot = std::move(prepared)]() { return SaveProjectDetailed(snapshot.snapshot()); });
        auto future = task.get_future();
        std::thread worker(std::move(task));
        projectSaveWorker = std::move(worker);
        projectSaveFuture = std::move(future);
    } catch (...) {
        return fail("Project save worker could not be started; changes remain in memory.", ticket);
    }
    projectSaveInFlightRevision = ticket.revision;
    projectSaveInFlightTicket = ticket;
    projectSaveInFlightSequence = projectSaveNextSequence++;
    if (!projectSaveNextSequence) ++projectSaveNextSequence;
    projectSaveState = ProjectSaveState::Saving;
    projectSaveError.clear();
    projectSaveWarning.clear();
    return true;
}

bool AppContext::saveProject() {
    if (activeStaticDocument().viewCheckpointPending()) return beginProjectSave();
    if (projectSaveFuture.valid() && !finishProjectSave(true)) return false;
    activeStaticDocument().checkpointNavigationForSave();
    projectRevision = activeStaticDocument().revision();
    if (!beginProjectSave()) return false;
    return finishProjectSave(true);
}

bool AppContext::prepareStaticDocumentTransition(std::string* error) {
    if (error) error->clear();
    // This is the serialization point between the render-thread controller and
    // both the async writer and DocumentContext's synchronous transition store.
    // It ensures an older snapshot can never finish after a replacement save.
    if (saveProject()) return true;
    if (error) *error = projectSaveError.empty()
                      ? "Project save failed; the current target was preserved."
                      : projectSaveError;
    return false;
}

void AppContext::resetProjectSaveMirrorFromActive() {
    (void)tryResetProjectSaveMirrorFromActive();
}

bool AppContext::tryResetProjectSaveMirrorFromActive() noexcept {
    const DocumentContext* active = documents_.active();
    if (!active) return false;
    const DocumentContext& document = *active;
    projectRevision = document.revision();
    projectSavedRevision = document.savedRevision();
    bool diagnosticCopied = true;
    try { projectSaveError = document.saveError(); }
    catch (...) { projectSaveError.clear(); diagnosticCopied = false; }
    projectSaveWarning.clear();
    switch (document.saveState()) {
    case DocumentSaveState::Dirty:  projectSaveState = ProjectSaveState::Dirty; break;
    case DocumentSaveState::Saving: projectSaveState = ProjectSaveState::Saving; break;
    case DocumentSaveState::Failed: projectSaveState = ProjectSaveState::Failed; break;
    default:                        projectSaveState = ProjectSaveState::Clean; break;
    }
    if (document.dirty()) projectDirtySince = std::chrono::steady_clock::now();
    return diagnosticCopied;
}

bool AppContext::clearStaticImage(std::string* error) {
    if (!prepareStaticDocumentTransition(error)) return false;
    if (!activeStaticDocument().clearImage(error)) return false;
    resetProjectSaveMirrorFromActive();
    return true;
}

AppContext::BinaryLoadCandidate AppContext::buildBinaryLoadCandidate(
    const std::string& path,
    const std::shared_ptr<std::atomic_bool>& cancelled) {
    BinaryLoadCandidate result;
    (void)ResolveOpenBinaryPath(path, result.path);
    if (IsSourcePackagePath(result.path)) {
        result.redirectToSources = true;
        result.success = true;
        return result;
    }
    const auto cancellationRequested = [&] {
        return cancelled && cancelled->load(std::memory_order_acquire);
    };
    BinaryFile candidate;
    BinaryLoadOptions loadOptions;
    loadOptions.cancelled = cancellationRequested;
    loadOptions.sharedFileFallback = ReadWindowsFileShared;
    if (!candidate.load(result.path, loadOptions)) {
        result.cancelled = candidate.loadError() == BinaryLoadError::Cancelled;
        result.error = candidate.loadErrorText().empty()
                     ? "The binary could not be loaded."
                     : candidate.loadErrorText();
        switch (candidate.loadError()) {
        case BinaryLoadError::UnsupportedMachine:
        case BinaryLoadError::MalformedPE:
        case BinaryLoadError::MalformedELF:
        case BinaryLoadError::MalformedMachO:
        case BinaryLoadError::MalformedJavaClass:
        case BinaryLoadError::MalformedGameMakerArchive:
            result.offerRaw = true;
            result.error +=
                " The format was recognized, so no fallback instruction set was granted. "
                "Use File > Open as Raw only if you intentionally want to choose the mapping and architecture.";
            break;
        default:
            break;
        }
        return result;
    }
    if (cancellationRequested()) {
        result.cancelled = true;
        result.error = "Binary load cancelled.";
        return result;
    }
    if (!candidate.path().empty()) result.path = candidate.path();
    bool ignoredInvalidRawProject = false;
    std::string projectLoadWarning;
    std::optional<RawLoadSelection> restoredRawSelection;

    // A raw file has no self-describing base, entry, or code roots. If its
    // content-hash sidecar carries an exact raw mapping, rebuild that mapping
    // before exposing the target; loading once at the fallback base and only
    // restoring annotations would silently shift every saved VA.
    if (candidate.format() == BinFormat::Raw) {
        ProjectState saved;
        const ProjectLoadResult rawLoad = LoadProjectDetailed(candidate.contentHash(), saved);
        if (rawLoad.recoveredFromBackup() && !rawLoad.error.empty())
            projectLoadWarning = rawLoad.error;
        if (rawLoad.loaded && saved.rawMappingSaved) {
            Arch savedArch;
            bool valid = ArchFromName(saved.arch.c_str(), savedArch) &&
                         ArchMappingRangeFits(savedArch, saved.rawImageBase,
                                              candidate.bytes().size());
            RawLoadSelection selection;
            if (valid) {
                selection.arch = savedArch;
                selection.entryVA = saved.rawEntry;
                selection.entryExplicit = saved.rawEntryExplicit;
                selection.byteOrder = saved.rawBigEndian ? ByteOrder::Big : ByteOrder::Little;
                DecoderFeatures features;
                if (DecoderFeaturesFromBits(saved.rawDecoderFeatureBits, features))
                    selection.riscvCompressed = features.riscvCompressed;
                selection.landmarks.reserve(saved.rawLandmarks.size());
                for (const PjRawLandmark& landmark : saved.rawLandmarks)
                    selection.landmarks.push_back(
                        {landmark.address, landmark.name, landmark.evidence});
                // Restore metadata over the bytes already read and hashed. A
                // second load both wastes I/O and can observe a different file.
                valid = candidate.remapRaw(saved.rawImageBase, saved.rawEntry,
                                            saved.rawEntryExplicit, selection.landmarks);
                if (valid) {
                    restoredRawSelection = std::move(selection);
                }
            }
            ignoredInvalidRawProject = !valid;
        }
        if (cancellationRequested()) {
            result.cancelled = true;
            result.error = "Binary load cancelled.";
            return result;
        }
        if (!restoredRawSelection) {
            result.offerRaw = true;
            result.error = ignoredInvalidRawProject
                ? "The saved Raw mapping or decoder metadata was invalid. Review the mapping and architecture explicitly."
                : "The file has no supported structured format. Review the Raw mapping and architecture explicitly; no fallback instruction set was granted.";
            return result;
        }
    }
    // Prime the pristine identity on this worker first so both persistent
    // static-discovery cache lookup and project staging reuse one file hash.
    const uint64_t pristineHash = candidate.contentHash();
    if (cancellationRequested()) {
        result.cancelled = true;
        result.error = "Binary load cancelled.";
        return result;
    }

    PassDigest mappingDigest;
    mappingDigest.u8(static_cast<uint8_t>(candidate.format()));
    mappingDigest.u64(candidate.imageBase());
    mappingDigest.u8(candidate.hasEntryPoint() ? 1u : 0u);
    mappingDigest.u64(candidate.entryPoint());
    mappingDigest.u64(static_cast<uint64_t>(candidate.sections().size()));
    for (const auto& sec : candidate.sections()) {
        mappingDigest.text(sec.name);
        mappingDigest.u64(sec.virtualAddress);
        mappingDigest.u64(sec.rawOffset);
        mappingDigest.u64(sec.rawSize);
    }
    PersistentStaticDiscoveryKey discoveryKey;
    discoveryKey.pristineHash = pristineHash;
    discoveryKey.orderedPatchDigest = 0;
    discoveryKey.mappingDigest = mappingDigest.finish();

    DocumentRuntimeMetadata metadata;
    PersistentStaticDiscoverySnapshot cachedDiscovery;
    const bool allowDiscoveryCache = !candidate.isMappedImage() && pristineHash != 0;
    if (allowDiscoveryCache && LoadPersistentStaticDiscovery(discoveryKey, cachedDiscovery)) {
        metadata.java = std::move(cachedDiscovery.java);
        metadata.runtime = std::move(cachedDiscovery.runtime);
        metadata.packer = std::move(cachedDiscovery.packer);
        metadata.firmware = std::move(cachedDiscovery.firmware);
    } else {
        // Static application discovery runs on the load worker and is persisted
        // to disk so reopening the binary does not rescan archives/packers/firmware.
        metadata.java = ScanJava(candidate);
        if (cancellationRequested()) {
            result.cancelled = true;
            result.error = "Binary load cancelled.";
            return result;
        }
        metadata.runtime = ScanRuntimes(candidate, metadata.java);
        if (cancellationRequested()) {
            result.cancelled = true;
            result.error = "Binary load cancelled.";
            return result;
        }
        metadata.packer = DetectPacker(candidate, {}, cancellationRequested);
        if (cancellationRequested()) {
            result.cancelled = true;
            result.error = "Binary load cancelled.";
            return result;
        }
        constexpr size_t kFirmwareUiProbeCap = 512ull * 1024ull * 1024ull;
        metadata.firmware = candidate.format() == BinFormat::Raw &&
                            candidate.bytes().size() <= kFirmwareUiProbeCap
                          ? SniffFirmware(candidate.bytes()) : FirmwareDetection{};
        if (cancellationRequested()) {
            result.cancelled = true;
            result.error = "Binary load cancelled.";
            return result;
        }
        if (allowDiscoveryCache && !metadata.packer.cancelled) {
            PersistentStaticDiscoverySnapshot snap;
            snap.java = metadata.java;
            snap.runtime = metadata.runtime;
            snap.packer = metadata.packer;
            snap.firmware = metadata.firmware;
            try { (void)SavePersistentStaticDiscovery(discoveryKey, snap); }
            catch (...) { /* Best-effort persistent discovery cache write. */ }
        }
    }
    result.browseArchive = metadata.runtime.isStandaloneArchive &&
                           !metadata.java.entries.empty();
    result.image = std::move(candidate);
    result.metadata = std::move(metadata);
    result.ignoredInvalidRawProject = ignoredInvalidRawProject;
    result.projectLoadWarning = std::move(projectLoadWarning);
    if (restoredRawSelection) {
        restoredRawSelection->firmware = metadata.firmware;
        result.rawSelection = std::move(restoredRawSelection);
    }
    result.success = true;
    return result;
}

AppContext::BinaryLoadCandidate AppContext::buildRawLoadCandidate(
    const std::string& path, uint64_t base, RawLoadSelection selection,
    const std::shared_ptr<std::atomic_bool>& cancelled) {
    BinaryLoadCandidate result;
    (void)ResolveOpenBinaryPath(path, result.path);
    const auto cancellationRequested = [&] {
        return cancelled && cancelled->load(std::memory_order_acquire);
    };
    BinaryLoadOptions loadOptions;
    loadOptions.cancelled = cancellationRequested;
    loadOptions.sharedFileFallback = ReadWindowsFileShared;
    BinaryFile image;
    if (!image.loadRaw(result.path, base, loadOptions)) {
        result.cancelled = image.loadError() == BinaryLoadError::Cancelled;
        result.error = image.loadErrorText().empty()
                     ? "The Raw image could not be loaded."
                     : image.loadErrorText();
        return result;
    }
    if (!image.path().empty()) result.path = image.path();
    if (cancellationRequested()) {
        result.cancelled = true;
        result.error = "Raw binary load cancelled.";
        return result;
    }
    if (!ArchMappingRangeFits(selection.arch, base, image.bytes().size())) {
        result.error = "The selected architecture cannot address the complete Raw mapping.";
        return result;
    }
    if ((selection.entryExplicit && !image.setRawEntryPointVA(selection.entryVA)) ||
        !image.setAnalysisLandmarks(std::move(selection.landmarks))) {
        result.error = "The Raw entry point or an analysis landmark is outside the mapped file.";
        return result;
    }
    DocumentRuntimeMetadata metadata;
    metadata.runtime = ScanRuntimes(image, metadata.java);
    metadata.firmware = std::move(selection.firmware);
    if (!cancellationRequested()) (void)image.contentHash();
    if (cancellationRequested()) {
        result.cancelled = true;
        result.error = "Raw binary load cancelled.";
        return result;
    }
    result.image = std::move(image);
    result.metadata = std::move(metadata);
    result.rawSelection = std::move(selection);
    result.success = true;
    return result;
}

bool AppContext::stageBinaryLoadCandidate(BinaryLoadCandidate candidate) {
    if (candidate.cancelled) {
        documentCommandError_ = "Binary load cancelled.";
        return false;
    }
    if (!candidate.success) {
        documentCommandError_ = candidate.error.empty()
                              ? "The binary could not be loaded." : candidate.error;
        return false;
    }
    if (candidate.redirectToSources && !candidate.path.empty()) {
        documentCommandError_.clear();
        requestSourcePath(std::move(candidate.path));
        return true;
    }
    if (pendingDocumentCommand_) {
        documentCommandError_ =
            "Another document operation is already queued for this frame.";
        return false;
    }

    if (candidate.liveLoadOwner) {
        const auto& owner = *candidate.liveLoadOwner;
        if (!liveModuleLoadSourceCurrent(owner)) {
            documentCommandError_ = "The source document or decoder changed during live module capture.";
            return false;
        }
        const auto confirmed = debug.snapshot();
        const auto* module = matchingAttachedModule(confirmed, owner.module);
        if (!liveDocumentSessionState(confirmed) ||
            !DebugTargetIdentityMatches(owner.target, {confirmed.pid, confirmed.sessionGeneration}) ||
            !module || module->size != owner.module.size ||
            module->loadGeneration != owner.module.loadGeneration ||
            (owner.origin == LiveDocumentOpenOrigin::AttachMain &&
                (confirmed.modules.empty() || confirmed.modules.front().base != owner.module.base)) ||
            (owner.origin == LiveDocumentOpenOrigin::HostedDll &&
                (!confirmed.dllHostedLaunch || !confirmed.dllTargetMatched ||
                 confirmed.dllTargetBase != owner.module.base ||
                 confirmed.dllTargetLoadGeneration != owner.module.loadGeneration))) {
            documentCommandError_ = "The exact debug session or module changed during live module capture.";
            return false;
        }
        if (candidate.keptFile) {
            // Worker validation is useful only while this exact document, bytes,
            // decoder and attached module remain current.
            if (!owner.fileBytes || hasEnabledProjectPatches(staticProject())) return false;
            setStaticDebugImageIdentity(owner.imageIdentity);
            documentCommandError_.clear();
            return true;
        }
        Arch targetArch = Arch::X64;
        if (!archFromMachine(candidate.image.machine(), targetArch)) {
            documentCommandError_ = "The live module's structured machine architecture is unsupported; no decoder was selected.";
            return false;
        }
        PendingDocumentCommand command;
        command.kind = PendingDocumentKind::Open;
        const std::string& identity = owner.module.name.empty() ? candidate.path : owner.module.name;
        const auto slash = identity.find_last_of("/\\");
        std::string leaf = slash == std::string::npos ? identity : identity.substr(slash + 1);
        command.title = "[LIVE] " + (leaf.empty() ? std::string("module") : leaf);
        command.image = std::move(candidate.image);
        command.decoder.engine = owner.sourceDecoder.engine;
        command.decoder.arch = targetArch;
        command.persistence = DocumentInstallPersistence::Ephemeral;
        command.metadata = std::move(candidate.metadata);
        command.projectLoadWarning = std::move(candidate.projectLoadWarning);
        command.liveModule = true;
        command.livePid = owner.target.pid;
        command.liveSessionGeneration = owner.target.sessionGeneration;
        command.liveBase = owner.module.base;
        command.liveSize = owner.captureSize;
        command.liveReportedSize = owner.module.size;
        command.liveLoadGeneration = owner.module.loadGeneration;
        command.liveName = owner.module.name;
        command.livePath = owner.module.path;
        command.liveOrigin = owner.origin;
        command.liveLoadOwner = std::move(candidate.liveLoadOwner);
        return queueDocumentOpen(std::move(command));
    }

    BinaryFile& image = candidate.image;
    Engine targetEngine = staticEngine();
    Arch targetArch = candidate.rawSelection ? candidate.rawSelection->arch : Arch::X64;
    if (!candidate.rawSelection && !archFromMachine(image.machine(), targetArch)) {
        documentCommandError_ =
            "The structured image has no supported machine architecture. Open it explicitly as Raw to choose a decoder.";
        return false;
    }
    ProjectState targetProject = projectForBinary(
        image, targetEngine, targetArch,
        /*applySavedArchEngine=*/!candidate.rawSelection.has_value(),
        /*loadSavedState=*/!candidate.ignoredInvalidRawProject,
        &candidate.projectLoadWarning);
    DecoderConfig targetDecoder;
    targetDecoder.engine = targetEngine;
    targetDecoder.arch = targetArch;
    if (candidate.rawSelection) {
        const RawLoadSelection& raw = *candidate.rawSelection;
        targetProject.rawBigEndian = raw.byteOrder == ByteOrder::Big;
        DecoderFeatures rawFeatures;
        if (!DecoderFeaturesFromBits(targetProject.rawDecoderFeatureBits,
                                     rawFeatures)) {
            rawFeatures = DecoderFeatures{};
            candidate.projectLoadWarning =
                "The saved Raw decoder feature mask was invalid; default ISA features were used.";
        }
        rawFeatures.riscvCompressed = raw.riscvCompressed;
        storeRawDecoderFeatures(targetProject, rawFeatures);
        targetDecoder.byteOrder = raw.byteOrder;
        targetDecoder.features = rawFeatures;
    } else if (image.format() == BinFormat::Raw) {
        targetDecoder.byteOrder = targetProject.rawBigEndian
                                ? ByteOrder::Big : ByteOrder::Little;
        DecoderFeatures savedFeatures;
        if (DecoderFeaturesFromBits(targetProject.rawDecoderFeatureBits,
                                    savedFeatures)) {
            targetDecoder.features = savedFeatures;
        } else {
            // Deserialization rejects this already; retain a defensive visible
            // fallback for any future programmatic ProjectState producer.
            targetDecoder.features = DecoderFeatures{};
            candidate.projectLoadWarning =
                "The saved Raw decoder feature mask was invalid; default ISA features were used.";
        }
    }
    const size_t slash = candidate.path.find_last_of("/\\");
    PendingDocumentCommand command;
    command.kind = PendingDocumentKind::Open;
    command.title = slash == std::string::npos
                  ? candidate.path : candidate.path.substr(slash + 1);
    if (command.title.empty()) command.title = "Untitled";
    command.image = std::move(candidate.image);
    // Parse carried unpack/repack provenance lines from sidecar notes so
    // provenance survives closing and reopening recovered/repacked artifacts.
    if (!targetProject.notes.empty()) {
        std::istringstream ns(targetProject.notes);
        std::string line;
        while (std::getline(ns, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            if (line.rfind("[Provenance:Unpack] ", 0) == 0) {
                candidate.metadata.unpackProvenance.present = true;
                candidate.metadata.unpackProvenance.method = "Static Packed-PE Recovery";
                const size_t sp = line.find("source=");
                if (sp != std::string::npos) {
                    const size_t end = line.find(" | ", sp);
                    candidate.metadata.unpackProvenance.sourcePath =
                        line.substr(sp + 7, end == std::string::npos ? std::string::npos : end - (sp + 7));
                }
                const size_t op = line.find("oep=0x");
                if (op != std::string::npos) {
                    candidate.metadata.unpackProvenance.reconstructedOepVA =
                        std::strtoull(line.c_str() + op + 6, nullptr, 16);
                }
            } else if (line.rfind("[Provenance:Repack] ", 0) == 0) {
                candidate.metadata.repackProvenance.present = true;
                candidate.metadata.repackProvenance.roundTripVerified =
                    line.find("roundtrip=verified") != std::string::npos;
                const size_t pp = line.find("parent=");
                if (pp != std::string::npos) {
                    const size_t end = line.find(" | ", pp);
                    candidate.metadata.repackProvenance.parentUnpackedPath =
                        line.substr(pp + 7, end == std::string::npos ? std::string::npos : end - (pp + 7));
                }
                const size_t ep = line.find("oep_rva=0x");
                if (ep != std::string::npos) {
                    candidate.metadata.repackProvenance.originalEntryRva =
                        static_cast<uint32_t>(std::strtoul(line.c_str() + ep + 10, nullptr, 16));
                }
                const size_t st = line.find("stub_rva=0x");
                if (st != std::string::npos) {
                    candidate.metadata.repackProvenance.stubEntryRva =
                        static_cast<uint32_t>(std::strtoul(line.c_str() + st + 11, nullptr, 16));
                }
                const size_t pb = line.find("patch_bytes=");
                if (pb != std::string::npos) {
                    candidate.metadata.repackProvenance.appliedPatchBytes =
                        static_cast<size_t>(std::strtoull(line.c_str() + pb + 12, nullptr, 10));
                }
            } else if (line.rfind("[Provenance:RepackWarning] ", 0) == 0) {
                candidate.metadata.repackProvenance.warnings.push_back(line.substr(27));
            }
        }
    }
    command.project = std::move(targetProject);
    command.decoder = targetDecoder;
    command.persistence = DocumentInstallPersistence::RequiresInitialSave;
    command.metadata = std::move(candidate.metadata);
    command.browseArchive = candidate.browseArchive;
    command.ignoredInvalidRawProject = candidate.ignoredInvalidRawProject;
    command.projectLoadWarning = std::move(candidate.projectLoadWarning);
    return queueDocumentOpen(std::move(command));
}

bool AppContext::loadBinaryPath(const std::string& path) {
    if (IsSourcePackagePath(path)) { requestSourcePath(path); return true; }
    return stageBinaryLoadCandidate(buildBinaryLoadCandidate(path));
}

bool AppContext::beginBinaryLoadPath(const std::string& path) {
    documentCommandError_.clear();
    if (IsSourcePackagePath(path)) { requestSourcePath(path); return true; }
    if (path.empty()) {
        documentCommandError_ = "No binary path was supplied.";
        return false;
    }
    if (pendingDocumentCommand_ || binaryLoadFuture_.valid()) {
        documentCommandError_ = "Another document load or operation is already pending.";
        return false;
    }
    try {
        auto cancelled = std::make_shared<std::atomic_bool>(false);
        std::string ownedPath = path;
        if (!binaryLoadFuture_.start(
            [path, cancelled] { return buildBinaryLoadCandidate(path, cancelled); })) return false;
        binaryLoadCancelled_.swap(cancelled);
        binaryLoadPath_.swap(ownedPath);
        return true;
    } catch (const std::exception& exception) {
        try { documentCommandError_ = std::string("Could not start the binary-load worker: ") + exception.what(); }
        catch (...) { documentCommandError_.clear(); }
    } catch (...) {
        try { documentCommandError_ = "Could not start the binary-load worker."; }
        catch (...) { documentCommandError_.clear(); }
    }
    binaryLoadCancelled_.reset();
    binaryLoadPath_.clear();
    return false;
}

bool AppContext::beginRawLoadPath(const std::string& path, uint64_t base, Arch arch,
                                  uint64_t entryVA,
                                  std::vector<AnalysisLandmark> landmarks,
                                  FirmwareDetection firmware,
                                  bool entryExplicit,
                                  ByteOrder byteOrder,
                                  bool riscvCompressed) {
    documentCommandError_.clear();
    if (path.empty()) {
        documentCommandError_ = "No Raw binary path was supplied.";
        return false;
    }
    if (pendingDocumentCommand_ || binaryLoadFuture_.valid()) {
        documentCommandError_ = "Another document load or operation is already pending.";
        return false;
    }
    RawLoadSelection selection;
    selection.arch = arch;
    selection.entryVA = entryVA;
    selection.entryExplicit = entryExplicit;
    selection.byteOrder = byteOrder;
    selection.riscvCompressed = riscvCompressed;
    selection.landmarks = std::move(landmarks);
    selection.firmware = std::move(firmware);
    try {
        auto cancelled = std::make_shared<std::atomic_bool>(false);
        std::string ownedPath = path;
        if (!binaryLoadFuture_.start(
            [path, base, selection = std::move(selection), cancelled]() mutable {
                return buildRawLoadCandidate(path, base, std::move(selection), cancelled);
            })) return false;
        binaryLoadCancelled_.swap(cancelled);
        binaryLoadPath_.swap(ownedPath);
        return true;
    } catch (const std::exception& exception) {
        try { documentCommandError_ = std::string("Could not start the Raw-load worker: ") + exception.what(); }
        catch (...) { documentCommandError_.clear(); }
    } catch (...) {
        try { documentCommandError_ = "Could not start the Raw-load worker."; }
        catch (...) { documentCommandError_.clear(); }
    }
    binaryLoadCancelled_.reset();
    binaryLoadPath_.clear();
    return false;
}

void AppContext::cancelBinaryLoad() {
    if (binaryLoadCancelled_)
        binaryLoadCancelled_->store(true, std::memory_order_release);
}

AppContext::BinaryLoadPoll AppContext::pollBinaryLoad() {
    BinaryLoadPoll poll;
    if (!binaryLoadFuture_.ready()) return poll;

    poll.completed = true;
    if (binaryLiveLoadOwner_) {
        const auto& owner = *binaryLiveLoadOwner_;
        poll.liveOutcome.hadCommand = true;
        poll.liveOutcome.liveModule = true;
        poll.liveOutcome.liveOrigin = owner.origin;
        poll.liveOutcome.livePid = owner.target.pid;
        poll.liveOutcome.liveSessionGeneration = owner.target.sessionGeneration;
        poll.liveOutcome.liveBase = owner.module.base;
        poll.liveOutcome.liveModuleGeneration = owner.module.loadGeneration;
        poll.liveOutcome.liveSourceSuperseded =
            (binaryLoadCancelled_ && binaryLoadCancelled_->load(std::memory_order_acquire)) ||
            !liveModuleLoadSourceCurrent(owner);
    }
    poll.path = std::move(binaryLoadPath_);
    binaryLoadPath_.clear();
    try {
        BinaryLoadCandidate candidate = binaryLoadFuture_.get();
        // Cancellation after the producer finished still retires adoption.
        candidate.cancelled |= binaryLoadCancelled_ && binaryLoadCancelled_->load(std::memory_order_acquire);
        if (binaryLiveLoadOwner_) {
            // A cancelled or superseded automatic attempt stays retired for
            // this module incarnation, including after an unrelated save.
            poll.liveOutcome.liveSourceSuperseded |= candidate.cancelled;
            candidate.cancelled |= poll.liveOutcome.liveSourceSuperseded;
        }
        poll.path = candidate.path;
        poll.cancelled = candidate.cancelled;
        poll.offerRaw = candidate.offerRaw;
        poll.redirectToSources = candidate.redirectToSources && !candidate.cancelled;
        const bool keptFile = candidate.keptFile;
        poll.success = stageBinaryLoadCandidate(std::move(candidate));
        if (keptFile && poll.success) poll.liveOutcome.success = true;
        if (!poll.success)
            poll.error = poll.cancelled ? "Binary load cancelled." : documentCommandError_;
    } catch (const std::exception& exception) {
        try { poll.error = std::string("Binary-load worker failed: ") + exception.what(); documentCommandError_ = poll.error; }
        catch (...) { poll.error.clear(); documentCommandError_.clear(); }
    } catch (...) {
        try { poll.error = "Binary-load worker failed with an unknown exception."; documentCommandError_ = poll.error; }
        catch (...) { poll.error.clear(); documentCommandError_.clear(); }
    }
    binaryLoadCancelled_.reset();
    binaryLiveLoadOwner_.reset();
    return poll;
}

bool AppContext::loadRawPath(const std::string& path, uint64_t base, Arch a,
                             uint64_t entryVA,
                             std::vector<AnalysisLandmark> landmarks,
                             FirmwareDetection firmware,
                             bool entryExplicit,
                             ByteOrder byteOrder,
                             bool riscvCompressed) {
    RawLoadSelection selection;
    selection.arch = a;
    selection.entryVA = entryVA;
    selection.entryExplicit = entryExplicit;
    selection.byteOrder = byteOrder;
    selection.riscvCompressed = riscvCompressed;
    selection.landmarks = std::move(landmarks);
    selection.firmware = std::move(firmware);
    return stageBinaryLoadCandidate(
        buildRawLoadCandidate(path, base, std::move(selection)));
}

bool AppContext::liveModuleLoadSourceCurrent(const LiveModuleLoadSelection& owner) const {
    return owner.sourceDocument && owner.sourceGeneration &&
        staticDocumentId() == owner.sourceDocument && staticImageGeneration() == owner.sourceGeneration &&
        staticBinary().imageRevision() == owner.sourceRevision &&
        staticBinary().loaded() == owner.sourceLoaded && staticDecoderConfig() == owner.sourceDecoder;
}

AppContext::BinaryLoadCandidate AppContext::buildLiveModuleLoadCandidate(Debugger& debugger,
    std::shared_ptr<const LiveModuleLoadSelection> owner,
    const std::shared_ptr<std::atomic_bool>& cancelled) {
    BinaryLoadCandidate candidate;
    candidate.liveLoadOwner = owner;
    candidate.path = owner->module.path.empty() ? owner->module.name : owner->module.path;
    const auto stopped = [&] { return cancelled && cancelled->load(std::memory_order_acquire); };
    if (owner->fileBytes) {
        AttachedFileIdentity verified;
        if (ownedBytesStillMatchDisk(owner->filePath, *owner->fileBytes, &verified, stopped) &&
            SameAttachedFileIdentity(verified, owner->backingFile)) {
            candidate.cancelled = stopped();
            candidate.keptFile = candidate.success = !candidate.cancelled;
            return candidate;
        }
    }
    if (stopped()) { candidate.cancelled = true; return candidate; }
    const OwnedModuleReadIdentity identity{owner->target, RuntimeVA{owner->module.base},
        owner->module.size, owner->module.loadGeneration};
    const OwnedModuleReadRequest request{identity, identity.base, owner->captureSize,
        owner->module.size == 0};
    auto result = ReadOwnedModulePrefix(request, [&](const OwnedModuleReadIdentity& expected) {
        const auto snap = debugger.snapshot();
        if (!liveDocumentSessionState(snap) ||
            !DebugTargetIdentityMatches(expected.target, {snap.pid, snap.sessionGeneration})) return false;
        for (const auto& module : snap.modules)
            if (module.base == expected.base.value() && module.size == expected.size &&
                module.loadGeneration == expected.loadGeneration) return true;
        return false;
    }, [&](DebugTargetIdentity target, RuntimeVA address, std::span<uint8_t> bytes) {
        return debugger.readMemoryMasked(target, address, bytes);
    }, stopped, [](uint64_t, uint64_t) {}, 1024u * 1024u, 256u * 1024u * 1024u);
    if (stopped() || result.status == OwnedModuleReadStatus::Cancelled) {
        candidate.cancelled = true; return candidate;
    }
    if (!result.hasPrefix()) {
        candidate.error = result.status == OwnedModuleReadStatus::Retired
            ? "The exact debug session or module changed during live module capture."
            : "The live module could not be read; no bytes were adopted.";
        return candidate;
    }
    if (!candidate.image.loadFromMemory(std::move(result.bytes), owner->module.base, candidate.path)) {
        candidate.error = "The captured live module has no supported structured image."; return candidate;
    }
    if (result.status == OwnedModuleReadStatus::Partial)
        candidate.projectLoadWarning = "Only the readable prefix of the live module was captured; unread bytes are absent.";
    else if (!owner->module.size)
        candidate.projectLoadWarning = "The module extent is unknown; only a bounded 64 KiB prefix was captured.";
    else if (owner->captureSize < owner->module.size)
        candidate.projectLoadWarning = "Live-module capture was limited to 256 MiB; the remaining bytes are absent.";
    candidate.metadata.liveImage = owner->imageIdentity;
    candidate.cancelled = stopped();
    candidate.success = !candidate.cancelled;
    return candidate;
}

bool AppContext::loadLiveModule(DebugTargetIdentity expected, const DbgModule& selected,
    LiveDocumentOpenOrigin origin) {
    documentCommandError_.clear();
    if (pendingDocumentCommand_ || binaryLoadFuture_.valid()) {
        documentCommandError_ = "Another document load or operation is already pending.";
        return false;
    }
    try {
        const auto session = debug.snapshot();
        if (!liveDocumentSessionState(session) || !expected.valid() || !selected.loadGeneration ||
            !DebugTargetIdentityMatches(expected, {session.pid, session.sessionGeneration})) {
            documentCommandError_ = "The selected live module no longer belongs to the current debug session.";
            return false;
        }
        const auto exactModule = attachedModuleIdentity(selected);
        if (!matchingAttachedModule(session, exactModule) ||
            (origin == LiveDocumentOpenOrigin::HostedDll &&
                (!session.dllHostedLaunch || !session.dllTargetMatched ||
                 session.dllTargetBase != selected.base ||
                 session.dllTargetLoadGeneration != selected.loadGeneration))) {
            documentCommandError_ = "The selected live module unloaded or changed before capture admission.";
            return false;
        }
        auto selection = std::make_shared<LiveModuleLoadSelection>();
        selection->target = expected; selection->module = exactModule;
        selection->backingFile = selected.fileIdentity;
        selection->captureSize = selected.size ? selected.size : 0x10000;
        selection->captureSize = std::min(selection->captureSize, 256ull * 1024 * 1024);
        selection->origin = origin; selection->sourceDocument = staticDocumentId();
        selection->sourceGeneration = staticImageGeneration();
        selection->sourceRevision = staticBinary().imageRevision();
        selection->sourceLoaded = staticBinary().loaded(); selection->sourceDecoder = staticDecoderConfig();
        selection->imageIdentity = debugImageIdentity(session, selected);
        const auto& source = staticBinary();
        if (origin == LiveDocumentOpenOrigin::AttachMain && source.loaded() && !source.isMappedImage() &&
            (source.format() == BinFormat::PE32 || source.format() == BinFormat::PE32Plus) &&
            binaryDebugArchitectureMatches() &&
            ((source.machine() == MachineArch::X86 && session.is32) ||
             (source.machine() == MachineArch::X64 && !session.is32)) &&
            AttachedImagePathsMatch(source.path(), selected.path) && !hasEnabledProjectPatches(staticProject())) {
            selection->filePath = source.path();
            selection->fileBytes = source.ownedBytes();
        }

        std::shared_ptr<const LiveModuleLoadSelection> owned = std::move(selection);
        auto cancelled = std::make_shared<std::atomic_bool>(false);
        std::string label = owned->module.path.empty() ? owned->module.name : owned->module.path;
        if (!binaryLoadFuture_.start([debugger = &debug, owned, cancelled] {
            return buildLiveModuleLoadCandidate(*debugger, owned, cancelled);
        })) return false;
        binaryLiveLoadOwner_.swap(owned);
        binaryLoadCancelled_.swap(cancelled);
        binaryLoadPath_.swap(label);
        return true;
    } catch (const std::exception& error) {
        try { documentCommandError_ = std::string("Could not start the live-module capture: ") + error.what(); }
        catch (...) { documentCommandError_.clear(); }
    } catch (...) {
        try { documentCommandError_ = "Could not start the live-module capture."; }
        catch (...) { documentCommandError_.clear(); }
    }
    return false;
}

void AppContext::analyzeModule(LoadedModule& m, bool guess) {
    if (!m.imageLoaded || !m.bin.loaded()) return;
    if (m.analyzing && m.analysisEpoch == moduleAnalysis_.epoch()) return;
    Arch a = Arch::X64;
    if (!archFromMachine(m.bin.machine(), a)) {
        m.analysisComplete = false;
        m.analysisError =
            "The live module's structured machine architecture is unsupported; analysis was not started.";
        return;
    }
    // This cache represents one coherent request. Partial data from an earlier
    // failed/cancelled attempt must not combine with the retry's final xrefs.
    m.cache.clear();
    m.analysisComplete = false;
    m.analysisError.clear();
    m.analyzing = true;
    m.analysisEpoch = moduleAnalysis_.epoch();
    // moduleBase routes the immutable per-pass results to ModuleRegistry. The
    // service is app-global, so changing the active static document cannot cancel
    // or accidentally consume this live-module work.
    try {
        moduleAnalysis_.requestImageAnalysis({
            .source = {.binary = &m.bin, .decoder = {staticEngine(), a},
                       .epoch = m.analysisEpoch, .moduleBase = m.base, .guessNames = guess},
            .passes = K_Funcs | K_Strings | K_Listing | K_Xref});
    } catch (const std::exception& error) {
        m.analyzing = false;
        m.analysisComplete = false;
        m.analysisError = std::string("Could not queue module analysis: ") + error.what();
        if (m.analysisError.size() > 1024) m.analysisError.resize(1024);
        ui::Toast(ui::ToastKind::Error, m.analysisError);
    } catch (...) {
        m.analyzing = false;
        m.analysisComplete = false;
        m.analysisError = "Could not queue module analysis: unknown error.";
        ui::Toast(ui::ToastKind::Error, m.analysisError);
    }
}

size_t AppContext::moduleAnalysesInFlight() const {
    size_t count = 0;
    for (const auto& module : modules.all())
        if (module && module->analyzing && module->analysisEpoch) ++count;
    return count;
}

void AppContext::drainModuleAnalysisResults() {
    AnalysisResult result;
    while (moduleAnalysis_.tryTakeBulk(result)) {
        if (result.epoch != moduleAnalysis_.epoch()) continue;
        const uint64_t base = result.moduleBase;
        const ModuleAnalysisRoute route = modules.applyAnalysisResult(std::move(result));
        if (route == ModuleAnalysisRoute::Failed) {
            if (LoadedModule* module = modules.byBase(base)) {
                std::string label = module->name;
                if (label.empty()) {
                    char value[32];
                    std::snprintf(value, sizeof(value), "module at 0x%llX",
                                  (unsigned long long)base);
                    label = value;
                }
                ui::Toast(ui::ToastKind::Error,
                          "Background analysis failed for " + label + ": " +
                          module->analysisError);
            }
        }
    }

    const ProgressSnapshot progress = moduleAnalysis_.progress();
    if (progress.resultsDropped > moduleAnalysisDroppedSeen_) {
        moduleAnalysisDroppedSeen_ = progress.resultsDropped;
        ui::Toast(ui::ToastKind::Warn,
                  "One or more live-module analysis results were dropped; incomplete modules can be retried.");
    }

    // The result queue was drained above. If the service is now idle, any module
    // from this epoch which never received its terminal xref result was cancelled,
    // failed before publication, or lost a bounded-queue result. Make that state
    // retryable and visible instead of leaving a permanent spinner.
    if (!moduleAnalysis_.bulkPending()) {
        const uint64_t epoch = moduleAnalysis_.epoch();
        for (const auto& module : modules.all()) {
            if (!module || !module->analyzing || !module->analysisEpoch ||
                module->analysisEpoch != epoch)
                continue;
            module->analyzing = false;
            module->analysisComplete = false;
            if (module->analysisError.empty())
                module->analysisError = "Module analysis ended without a complete result; retry the module.";
        }
    }
}

void AppContext::cancelModuleAnalysisPending() {
    const uint64_t cancelledEpoch = moduleAnalysis_.epoch();
    moduleAnalysis_.cancelPending();
    for (const auto& module : modules.all()) {
        if (!module || !module->analyzing || module->analysisEpoch != cancelledEpoch)
            continue;
        module->analyzing = false;
        module->analysisComplete = false;
        module->analysisEpoch = 0;
        module->analysisError = "Module analysis was cancelled.";
    }
}

void AppContext::cancelModuleAnalysisAndWait() {
    moduleAnalysis_.cancelAndWaitIdle();
    for (const auto& module : modules.all()) {
        if (!module || !module->analyzing || !module->analysisEpoch) continue;
        module->analyzing = false;
        module->analysisComplete = false;
        module->analysisEpoch = 0;
        if (module->analysisError.empty())
            module->analysisError = "Module analysis was cancelled because the live module set changed.";
    }
}

void AppContext::clearModules() {
    cancelModuleAnalysisAndWait();
    modules.clear();
}

void AppContext::removeModuleByBase(uint64_t base) {
    // One global pool may currently read any registry image. Joining the whole
    // bounded pool is required before erasing even one BinaryFile.
    cancelModuleAnalysisAndWait();
    modules.removeByBase(base);
}

void AppContext::synchronizeModuleSession(const DbgSnapshot& snapshot) {
    if (!snapshot.attached()) {
        if (moduleRegistrySessionValid_) livescan.cancelPending();
        if (moduleRegistrySessionValid_ || !modules.empty()) clearModules();
        moduleRegistrySessionValid_ = false;
        moduleRegistryPid_ = 0;
        moduleRegistrySessionGeneration_ = 0;
        return;
    }

    const bool changed = !moduleRegistrySessionValid_ ||
        moduleRegistryPid_ != snapshot.pid ||
        moduleRegistrySessionGeneration_ != snapshot.sessionGeneration;
    if (!changed) return;

    // This gate is app-global because retained Binary View children can all miss
    // a detach/reattach edge while another workbench section is visible. Never
    // carry module BinaryFiles, memory scans, or results into a new debugger
    // generation. This is deliberately app-global: individual retained Binary
    // View children only retire their own result tokens and projections.
    livescan.cancelPending();
    clearModules();
    moduleRegistrySessionValid_ = true;
    moduleRegistryPid_ = snapshot.pid;
    moduleRegistrySessionGeneration_ = snapshot.sessionGeneration;
}

bool AppContext::openBinaryDialog() {
    if (documentCommandPending()) {
        ui::Toast(ui::ToastKind::Info,
                  "Wait for the current document operation to finish, or cancel its load in the status bar.");
        return false;
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = L"Programs, shortcuts, sources and firmware\0*.exe;*.dll;*.sys;*.lnk;*.elf;*.so;*.so.*;*.dylib;*.o;*.macho;*.out;*.bin;*.rom;*.class;*.jar;*.zip;*.win;*.asar;*.js;*.mjs;*.cjs;*.jsx;*.ts;*.tsx;*.json;*.html;*.css;*.\0All Files (including extensionless binaries)\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return false;

    std::string path;
    if (!utf8FromWide(file.data(), path)) {
        ui::Toast(ui::ToastKind::Error, "Open failed: the selected path is not valid Unicode.");
        return false;
    }
    if (beginBinaryLoadPath(path)) return true;
    ui::Toast(ui::ToastKind::Error, documentCommandError_.empty()
        ? "The selected binary could not be opened." : documentCommandError_);
    return false;
}

void App::openFileDialog() {
    if (ctx_.openBinaryDialog()) {
        if (!ctx_.requestedSourcePath.empty()) return;
        // A palette action runs after its render pass. Retire the old immutable
        // session immediately rather than exposing it until the next frame's
        // snapshot collection notices the replacement target.
        investigation_.cancel();
        investigationSubmittedGeneration_ = 0;
        investigationSubmittedLiveTarget_ = {};
        ctx_.requestedTab = "Binary View";
    }
}

bool AppContext::openSourceDialog() {
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ::GetActiveWindow();
    ofn.lpstrTitle = L"Open JavaScript or Electron app sources";
    ofn.lpstrFilter = L"JavaScript / Electron\0*.asar;*.js;*.mjs;*.cjs;*.jsx;*.ts;*.tsx;*.json;*.exe;*.html;*.htm;*.css\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&ofn)) return false;
    std::string path;
    if (!utf8FromWide(file.data(), path)) {
        ui::Toast(ui::ToastKind::Error, "Open sources failed: the selected path is not valid Unicode.");
        return false;
    }
    requestSourcePath(std::move(path));
    return true;
}

void App::openRawFileDialog() {
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = L"Raw / firmware images\0*.bin;*.rom;*.fd;*.cap;*.shc;*.dat\0All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;
    std::string path;
    if (!utf8FromWide(file.data(), path)) {
        ui::Toast(ui::ToastKind::Error, "Open Raw failed: the selected path is not valid Unicode.");
        return;
    }
    if (!prepareRawLoadPath(path))
        ui::Toast(ui::ToastKind::Error, "Open Raw failed while reading the selected file.");
}

bool App::prepareRawLoadPath(const std::string& path) {
    if (path.empty()) return false;
    rawPendingPath_ = path;
    rawBaseBuf_[0] = rawEntryBuf_[0] = '\0';
    formatHexU64(rawBaseBuf_, sizeof(rawBaseBuf_), 0x140000000ull);
    formatHexU64(rawEntryBuf_, sizeof(rawEntryBuf_), 0x140000000ull);
    rawArchSel_ = 2; // manual default: x64
    rawBigEndian_ = false;
    rawRiscvCompressed_ = true;
    rawSeedFirmwareLandmarks_ = true;
    if (!readFirmwareProbe(rawPendingPath_, rawPendingSize_, rawFirmware_, rawFirmwareNote_)) {
        rawPendingPath_.clear();
        return false;
    }
    if (rawFirmware_.detected()) {
        const uint64_t base = rawFirmware_.recommendedImageBaseValid
                            ? rawFirmware_.recommendedImageBase : 0x140000000ull;
        uint64_t entry = base;
        if (rawFirmware_.entry.detected && rawFirmware_.entry.location.valid &&
            rawFirmware_.entry.location.fileOffset < rawPendingSize_ &&
            rawFirmware_.entry.location.fileOffset <=
                (std::numeric_limits<uint64_t>::max)() - base)
            entry = base + rawFirmware_.entry.location.fileOffset;
        formatHexU64(rawBaseBuf_, sizeof(rawBaseBuf_), base);
        formatHexU64(rawEntryBuf_, sizeof(rawEntryBuf_), entry);
    }
    // A flat blob may have a strong instruction-motif architecture hint without
    // claiming a BIOS/UEFI container or changing the editable mapping defaults.
    if (rawFirmware_.architecture.mode != FirmwareCpuMode::Unknown)
        rawArchSel_ = rawArchForFirmwareMode(rawFirmware_.architecture.mode);
    // A recovered entry has its own authoritative mode even if embedded images
    // supplied conflicting machine hints.
    if (rawFirmware_.entry.mode != FirmwareCpuMode::Unknown)
        rawArchSel_ = rawArchForFirmwareMode(rawFirmware_.entry.mode);
    // A32/Thumb have a 32-bit architectural PC and Capstone reports their
    // direct branch targets in that address space. An architecture-only motif
    // hint must therefore replace the generic x64 high-base default with a
    // mapping whose entire file fits below 4 GiB.
    {
        uint64_t base = 0, entry = 0;
        const Arch hinted = rawArchFromSelection(rawArchSel_);
        if (parseHexU64(rawBaseBuf_, base) && parseHexU64(rawEntryBuf_, entry) &&
            !ArchMappingRangeFits(hinted, base, rawPendingSize_) &&
            (hinted == Arch::ARM || hinted == Arch::THUMB)) {
            base = 0;
            entry = rawFirmware_.entry.detected && rawFirmware_.entry.location.valid &&
                    rawFirmware_.entry.location.fileOffset < rawPendingSize_
                  ? rawFirmware_.entry.location.fileOffset : 0;
            formatHexU64(rawBaseBuf_, sizeof(rawBaseBuf_), base);
            formatHexU64(rawEntryBuf_, sizeof(rawEntryBuf_), entry);
        }
    }
    openRawPopup_   = true;   // prompt for base + arch
    return true;
}

void App::saveBinaryAs() {
    if (!ctx_.staticBinary().loaded()) return;
    // Refuse before asking for a filename: recovery means the current byte
    // selection has not been established and cannot be exported honestly.
    if (ctx_.staticProject().patchRecoveryPending) {
        ui::Toast(ui::ToastKind::Error, "Save blocked: resolve saved-patch recovery in Patches first.");
        return;
    }
    if (ctx_.artifactWrites.pending()) {
        ui::Toast(ui::ToastKind::Error, "A file save is still pending; wait for its result.");
        return;
    }

    const bool isOnDiskPe = !ctx_.staticBinary().isMappedImage() &&
        (ctx_.staticBinary().format() == BinFormat::PE32 ||
         ctx_.staticBinary().format() == BinFormat::PE32Plus);
    bool hasEnabledBytePatches = false;
    {
        const auto& proj = ctx_.staticProject();
        for (const auto& p : proj.patches) {
            if (p.orig == p.bytes) continue;
            bool enabled = true;
            if (p.patchSetId) {
                for (const auto& s : proj.patchSets) {
                    if (s.id == p.patchSetId) { enabled = s.enabled; break; }
                }
            }
            if (enabled) {
                hasEnabledBytePatches = true;
                break;
            }
        }
    }

    bool warnIntegrityOnRawSave = false;
    bool hasTamperStringOrSelfCrc = false;
    if (isOnDiskPe) {
        const auto& pk = ctx_.staticRuntimeMetadata().packer;
        if (pk.applicable && pk.verdict == PackerVerdict::Packed) warnIntegrityOnRawSave = true;
        for (const auto& s : ctx_.staticBinary().sections()) {
            if (s.name.rfind(".vmp", 0) == 0 || s.name.rfind(".themida", 0) == 0 ||
                s.name.rfind(".winlic", 0) == 0 || s.name.rfind(".enigma", 0) == 0 ||
                s.name.rfind(".aspack", 0) == 0 || s.name == ".adata" ||
                s.name.rfind(".petite", 0) == 0 || s.name.rfind(".mpress", 0) == 0) {
                warnIntegrityOnRawSave = true;
                hasTamperStringOrSelfCrc = true;
                break;
            }
        }
        if (hasEnabledBytePatches) {
            const auto integrityReport = ScanPeIntegrityChecks(
                ctx_.staticBinary(), ctx_.staticDisassembler(), pk);
            if (integrityReport.hasVirtualizedSelfCrc) {
                warnIntegrityOnRawSave = true;
                hasTamperStringOrSelfCrc = true;
            }
            for (const auto& f : integrityReport.findings) {
                if (f.kind == IntegritySanitizeKind::TamperStringBranch ||
                    f.kind == IntegritySanitizeKind::VirtualizedSelfCrcAdvisory) {
                    hasTamperStringOrSelfCrc = true;
                    warnIntegrityOnRawSave = true;
                    break;
                }
            }
        }
    }

    const HWND ownerHwnd = ::GetActiveWindow();
    if (isOnDiskPe && hasEnabledBytePatches && (warnIntegrityOnRawSave || hasTamperStringOrSelfCrc)) {
        const int modeChoice = ::MessageBoxW(
            ownerHwnd,
            L"This executable contains packer or self-integrity checks (which commonly display "
            L"'The file is corrupted / This program has been manipulated' if any byte of the .exe is modified on disk).\n\n"
            L"How would you like to save your patches?\n\n"
            L"Yes (Recommended): Save a Patch Launcher (.cmd + .dspatch) that keeps the original .exe "
            L"100% unmodified on disk (and restores it if previously overwritten) while applying your patches at runtime.\n\n"
            L"No: Save a modified .exe directly to disk with PE CheckSum & invalidated Authenticode headers repaired.\n\n"
            L"Cancel: Do not save.",
            L"Self-Integrity / Packed Executable Detected",
            MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
        if (modeChoice == IDCANCEL) return;
        if (modeChoice == IDYES) {
            (void)savePatchLauncher(false);
            return;
        }
    }

    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ownerHwnd;
    ofn.lpstrFilter = L"All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;
    try {
        const std::filesystem::path destination(file.data());
        bool replacesOpenFile = false;
        for (const auto& document : ctx_.staticDocuments()) {
            if (!document.loaded || document.path.empty()) continue;
            std::error_code error;
            const auto original = pathFromUtf8(document.path);
            const bool sameFile = std::filesystem::equivalent(destination, original, error);
            // Also recognize a deleted source path: it still names this loaded
            // baseline even when there is no on-disk identity left to compare.
            error.clear();
            const auto normalized = std::filesystem::weakly_canonical(destination, error);
            std::error_code originalError;
            const auto normalizedOriginal = std::filesystem::weakly_canonical(original, originalError);
            const bool samePath = !error && !originalError && ::CompareStringOrdinal(
                normalized.c_str(), -1, normalizedOriginal.c_str(), -1, TRUE) == CSTR_EQUAL;
            if (sameFile || samePath) {
                replacesOpenFile = true;
                break;
            }
        }
        if (replacesOpenFile && ::MessageBoxW(ofn.hwndOwner,
            L"This destination is the source of an open document. Replacing it changes its content hash; the open document keeps its current baseline until reopened.\n\nExisting analysis stays under the original hash unless you copy it to the output in the next step. Replace the source file?",
            L"Replace an open source binary?", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
            return;

        bool copyAnnotations = false;
        if (!ctx_.staticBinary().isMappedImage()) {
            const int choice = ::MessageBoxW(ofn.hwndOwner,
                L"Copy the current saved annotations to the output binary?\n\nYes: copy comments, names, bookmarks and analysis settings if the output retains the same address mapping. Existing output analysis is preserved. Patch records are omitted because the output is a new baseline.\n\nNo: save only the binary; annotations remain under the original content hash.",
                L"Save Binary As - annotations", MB_YESNOCANCEL | MB_ICONQUESTION | MB_DEFBUTTON2);
            if (choice == IDCANCEL) return;
            copyAnnotations = choice == IDYES;
        }
        std::string preparationError;
        if (binaryView_ && !binaryView_->prepareDocumentTransition(
                ctx_, ctx_.staticDocumentId(), false, preparationError)) {
            ui::Toast(ui::ToastKind::Error, preparationError);
            return;
        }
        // Preserve the original sidecar before a possible source replacement
        // and capture the latest view-owned annotations for the worker.
        if (!ctx_.saveProject()) {
            ui::Toast(ui::ToastKind::Error, ctx_.projectSaveError);
            return;
        }
        // Copy mapping/patch metadata and share immutable image storage. Full
        // composition and image allocation happen exclusively on the worker.
        auto image = ctx_.staticBinary();
        auto patches = ctx_.staticProject().patches;
        auto sets = ctx_.staticProject().patchSets;
        auto annotations = copyAnnotations ? ctx_.staticProject() : ProjectState{};
        const bool repairPeHeaders = isOnDiskPe && hasEnabledBytePatches;
        std::string message;
        const bool queued = ctx_.queueArtifactWrite(
            [image = std::move(image), patches = std::move(patches),
             sets = std::move(sets), annotations = std::move(annotations),
             copyAnnotations, repairPeHeaders, destination] {
                auto built = BuildPatchSetImageForSelection(image, patches, sets, {},
                    PatchSetImageSource::CurrentEnabledSets);
                if (!built.success) {
                    ArtifactWriteResult result; result.path = destination;
                    result.error = "Save blocked: " + std::string(PatchSetImageErrorText(built.error));
                    if (built.failedPatch != std::numeric_limits<size_t>::max())
                        result.error += " at patch #" + std::to_string(built.failedPatch + 1);
                    const auto& plan = !built.currentPlan.success ? built.currentPlan : built.desiredPlan;
                    if (plan.error != PjPatchSetPlanError::None)
                        result.error += ": " + std::string(PjPatchSetPlanErrorText(plan.error));
                    return result;
                }
                std::vector<uint8_t> outputBytes = std::move(built.image);
                if (repairPeHeaders) {
                    (void)RepairPatchedPeIntegrityHeadersInPlace(outputBytes, /*binaryWasPatched=*/true, /*stripInvalidatedAuthenticode=*/true);
                }
                auto result = WriteArtifactBytes(destination, outputBytes);
                if (!result.success || !copyAnnotations) return result;
                // Reopening validates header edits too. Copying the in-memory
                // loader model would incorrectly bless a changed VA mapping.
                try {
                    std::string outputPath;
                    if (!utf8FromWide(destination.c_str(), outputPath)) {
                        result.warning = "Binary saved; annotations were not copied because the output path is invalid Unicode.";
                        return result;
                    }
                    BinaryFile output;
                    bool loaded = image.format() == BinFormat::Raw
                        ? output.loadRaw(outputPath, image.imageBase())
                        : output.load(outputPath);
                    if (loaded && image.format() == BinFormat::Raw)
                        loaded = output.remapRaw(image.imageBase(), image.entryPointVA(),
                                                 image.rawEntryExplicit(), image.analysisLandmarks());
                    if (!loaded || output.bytes() != outputBytes ||
                        !PatchedOutputMappingMatches(image, output)) {
                        result.warning = "Binary saved; annotations were not copied because the output's address mapping or bytes changed. Original analysis was preserved.";
                        return result;
                    }
                    // Same bytes already use the original durable project.
                    if (output.contentHash() == annotations.hash) return result;
                    auto copied = ProjectForPatchedOutput(annotations, output);
                    copied.lastOpenedUnix = static_cast<int64_t>(std::time(nullptr));
                    const auto saved = SaveProjectIfAbsentDetailed(copied);
                    if (!saved.saved)
                        result.warning = "Binary saved; annotations were not copied: " + saved.error;
                    else if (!saved.warning.empty())
                        result.warning = "Binary and annotations saved; " + saved.warning;
                } catch (const std::exception& error) {
                    result.warning = std::string("Binary saved; annotation copy failed: ") + error.what();
                }
                return result;
            }, message,
            [warnIntegrityOnRawSave](const ArtifactWriteResult& saved) {
                if (saved.success && warnIntegrityOnRawSave) {
                    ui::Toast(ui::ToastKind::Warn,
                        "Note: Protected PE modified on disk (PE CheckSum & Authenticode updated). If launching still reports 'File corrupted / manipulated', use File > Save Patch Launcher (.cmd)... to run against the untouched original .exe.");
                }
            });
        ui::Toast(queued ? ui::ToastKind::Info : ui::ToastKind::Error, message);
    } catch (const std::exception& error) {
        ui::Toast(ui::ToastKind::Error, std::string("Could not capture save inputs: ") + error.what());
    }
}

bool App::savePatchLauncher(bool immediateMode) {
    repackPopup_.error.clear();
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        repackPopup_.error = "Load an on-disk PE32 or PE32+ executable first.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        repackPopup_.error = "Save blocked: resolve saved-patch recovery in Patches first.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }
    if (ctx_.artifactWrites.pending()) {
        repackPopup_.error = "A file save is still pending; wait for its result.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }

    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        repackPopup_.error = std::string("Patch composition failed: ") + PatchSetImageErrorText(activeBuilt.error);
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }
    std::vector<uint8_t> pristineBytes = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineBytes.size() &&
            p.orig.size() <= pristineBytes.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineBytes.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }

    PatchLauncherManifest manifest;
    manifest.targetIs64 = bin.is64Bit();
    manifest.immediateDebugLaunch = immediateMode;
    manifest.settleDelayMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveSettleDelayMs, 0, 30000));
    manifest.timeoutMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveTimeoutMs, 1000, 60000));
    manifest.pinnedRvas = ctx_.debug.antiDebugPolicy().pinnedDirectSyscallRvas;
    manifest.sourceImageBase = bin.imageBase();
    {
        uint64_t maxEndRva = 0x1000;
        for (const auto& sec : bin.sections()) {
            const uint64_t secSpan = (std::max)(sec.virtualSize, sec.rawSize);
            maxEndRva = (std::max)(maxEndRva, sec.virtualAddress + secSpan);
        }
        maxEndRva = (maxEndRva + 0xFFFu) & ~uint64_t{0xFFFu};
        manifest.sourceSizeOfImage = maxEndRva <= 0xFFFFFFFFull
            ? static_cast<uint32_t>(maxEndRva)
            : 0xFFFFFFFFu;
    }

    const std::string normalSibling = ctx_.findOriginalPackedExecutable();
    bool isUnpackedPathName = false;
    const std::string derivedNormalPath =
        ds::ResolveRealNormalExecutablePath(bin.path(), &isUnpackedPathName);
    const bool isUnpackedBinary =
        ctx_.staticRuntimeMetadata().unpackProvenance.present ||
        !normalSibling.empty() ||
        isUnpackedPathName;
    manifest.isUnpackedTarget = isUnpackedBinary;
    bool hasContinuousSelfCrc = false;
    {
        const IntegritySanitizeReport scan =
            ScanPeIntegrityChecks(bin, ctx_.staticDisassembler(), ctx_.staticRuntimeMetadata().packer);
        const bool hasProtectorCrcApi = std::any_of(
            scan.findings.begin(), scan.findings.end(),
            [](const IntegritySanitizeFinding& f) {
                return f.kind == IntegritySanitizeKind::ProtectorCrcApiCall;
            });
        hasContinuousSelfCrc = scan.hasVirtualizedSelfCrc || hasProtectorCrcApi;
        const bool detectedSelfCheck =
            !repackPopup_.sanitizeSelected.empty() ||
            hasContinuousSelfCrc ||
            !scan.findings.empty();
        manifest.hasSelfIntegrityCheck = detectedSelfCheck;
        if ((manifest.hasSelfIntegrityCheck || manifest.isUnpackedTarget) &&
            manifest.settleDelayMs == 0) {
            // Allow startup self-CRC / unpack verification to run on 100% pristine .text
            // bytes before applying live RAM patches so the target does not abort
            // with "File corrupted / manipulated".
            manifest.settleDelayMs = manifest.hasSelfIntegrityCheck ? 1200 : 600;
        }
    }

    // When exporting a Patch Launcher from an unpacked analysis binary (e.g.
    // `MyApp.unpacked.exe`, `MyApp.static-unpacked.exe`, `MyApp.passive-reconstructed.exe`),
    // ALWAYS target the real normal executable (`MyApp.exe`) so the exported `.cmd` launches
    // the real untouched `.exe` and applies RVA patches live in memory after runtime unpack
    // instead of attempting to launch/patch the unpacked dump.
    std::string targetExe;
    bool usingPackedSibling = false;
    if (isUnpackedBinary) {
        targetExe = !normalSibling.empty() ? normalSibling : derivedNormalPath;
        usingPackedSibling = true;
    } else {
        targetExe = bin.path();
    }
    manifest.preferUnpackedTarget = false;
    if (targetExe.empty()) {
        repackPopup_.error = "Target executable path is empty.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }
    manifest.targetFallbackPath = targetExe;
    {
        const size_t slash = targetExe.find_last_of("/\\");
        manifest.targetFileName = slash == std::string::npos ? targetExe : targetExe.substr(slash + 1);
    }

    std::vector<VirtualPatchInputRange> inputRanges;
    for (const auto& p : proj.patches) {
        bool enabled = true;
        if (p.patchSetId) {
            for (const auto& s : proj.patchSets)
                if (s.id == p.patchSetId) { enabled = s.enabled; break; }
        }
        if (!enabled) continue;
        const size_t len = (std::max)(p.orig.size(), p.bytes.size());
        if (len > 0) inputRanges.push_back({ p.address, static_cast<uint32_t>(len) });
    }
    manifest.memoryWriteSpans = BuildInstructionAlignedPatchSpans(
        bin, activeBuilt.image, pristineBytes, inputRanges, ctx_.staticDisassembler());
    if (manifest.memoryWriteSpans.empty()) {
        PeRepackOptions probeOpt;
        probeOpt.mode = PeRepackSourceMode::ActivePatched;
        probeOpt.strategy = PeRepackStrategy::InPlaceChecksumRepair;
        probeOpt.embedContext = false;
        PeRepackResult probe = BuildRepackedUpxPe(activeBuilt.image, pristineBytes, probeOpt);
        if (probe.ok) manifest.memoryWriteSpans = std::move(probe.mappedPatchSpans);
    }

    // Partition spans by section executability: compile executable (.text) code spans
    // into zero-byte DR0-DR3 virtual rules so 0 bytes are ever modified in `.text` RAM
    // (defeating in-memory self-CRC / "file corrupt" tamper detectors), even when
    // non-executable `.rdata`/`.data` string patches are also present (hybrid mode).
    auto isRvaExecutable = [&](uint32_t rva) -> bool {
        for (const auto& sec : bin.sections()) {
            const uint64_t span = (std::max)(sec.virtualSize, sec.rawSize);
            if (rva >= sec.virtualAddress && rva < sec.virtualAddress + span)
                return sec.executable;
        }
        return true;
    };
    std::string drCompileErr;
    bool allCodeSpansCompiledToDr = false;
    size_t dataSpanCount = 0;
    if (!manifest.memoryWriteSpans.empty()) {
        std::vector<VirtualPatchRule> compiledCodeRules;
        bool codeOk = true;
        for (const auto& sp : manifest.memoryWriteSpans) {
            if (!isRvaExecutable(sp.rva)) {
                ++dataSpanCount;
                continue;
            }
            if (compiledCodeRules.size() >= kDirectSyscallMaxDrSlots) {
                codeOk = false;
                drCompileErr = "More than 4 executable code patch spans exceed hardware DR0-DR3 slots.";
                continue;
            }
            VirtualPatchRule rule;
            std::string reason;
            if (CompileVirtualPatchRule(sp.rva, sp.origBytes, sp.patchedBytes,
                                        bin.is64Bit(), rule, &reason)) {
                compiledCodeRules.push_back(std::move(rule));
            } else {
                codeOk = false;
                drCompileErr = reason;
            }
        }
        if (codeOk && !compiledCodeRules.empty()) {
            manifest.virtualRules = std::move(compiledCodeRules);
            allCodeSpansCompiledToDr = true;
        }
    }
    if (!allCodeSpansCompiledToDr) {
        // Fallback check via standard full-rule compiler in case spans came from custom layout
        manifest.virtualRules.clear();
        allCodeSpansCompiledToDr = compileActiveVirtualPatchRules(manifest.virtualRules, drCompileErr);
    }

    if (!manifest.memoryWriteSpans.empty()) {
        // ALWAYS default to zero-debugger runtime RAM patching (0 Win32 debuggers attached,
        // EPROCESS->DebugPort == 0, 0 kernel DebugObjects, 0 hardware DRx debug registers).
        // Auto-selecting hardware DR0-DR3 (--dr) attaches a Win32 debugger, which triggers
        // "Debugger detected" on anti-debug binaries whenever a code/jump patch is exported.
        // Compiled virtualRules remain embedded in the manifest strictly for explicit `--dr` opt-in.
        manifest.useMemoryWriteFallback = true;
        if (hasContinuousSelfCrc && manifest.settleDelayMs < 1500) {
            manifest.settleDelayMs = 1500;
        }
    } else if (allCodeSpansCompiledToDr && !manifest.virtualRules.empty()) {
        manifest.useMemoryWriteFallback = false;
    } else {
        repackPopup_.error = drCompileErr.empty()
            ? "No enabled byte patches exist in mapped sections to export."
            : drCompileErr;
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }

    if (!usingPackedSibling) {
        for (const auto& p : proj.patches) {
            if (p.orig.empty() || p.orig == p.bytes) continue;
            uint64_t off = 0;
            if (bin.vaToOffset(p.address, off)) {
                manifest.baselineSpans.push_back({ off, p.orig });
            }
        }
    }

    const HWND ownerHwnd = ::GetActiveWindow();
    bool restoreBaselineToTarget = false;
    if (!usingPackedSibling && !manifest.baselineSpans.empty()) {
        std::ifstream diskIn(pathFromUtf8(targetExe), std::ios::binary);
        if (diskIn) {
            bool diskModified = false;
            for (const auto& bs : manifest.baselineSpans) {
                std::vector<uint8_t> cur(bs.pristineBytes.size(), 0);
                diskIn.seekg(static_cast<std::streamoff>(bs.fileOffset));
                if (diskIn.read(reinterpret_cast<char*>(cur.data()), static_cast<std::streamsize>(cur.size())) &&
                    cur != bs.pristineBytes) {
                    diskModified = true;
                    break;
                }
            }
            if (diskModified) {
                const int fixChoice = ::MessageBoxW(
                    ownerHwnd,
                    L"The target .exe on disk currently contains modified patch bytes from an earlier save, "
                    L"which causes self-integrity checks ('The file is corrupted / This program has been manipulated') to fail.\n\n"
                    L"Restore the untouched original baseline bytes back to the target .exe now before writing the Patch Launcher?",
                    L"Restore Untouched Original .exe?",
                    MB_YESNOCANCEL | MB_ICONWARNING | MB_DEFBUTTON1);
                if (fixChoice == IDCANCEL) return false;
                restoreBaselineToTarget = (fixChoice == IDYES);
            }
        }
    }

    std::string stem = targetExe;
    {
        const size_t dot = stem.find_last_of('.');
        const size_t slash = stem.find_last_of("/\\");
        if (dot != std::string::npos && (slash == std::string::npos || dot > slash))
            stem.resize(dot);
    }
    const std::string defaultCmdPath = stem + "_patched.cmd";
    std::wstring defWide;
    if (!wideFromUtf8(defaultCmdPath, defWide)) defWide = L"patched_launcher.cmd";

    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), defWide.c_str(), _TRUNCATE);
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ownerHwnd;
    ofn.lpstrFilter = L"Patch Launcher Script (*.cmd)\0*.cmd\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = L"cmd";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return false;

    std::filesystem::path cmdDest(file.data());
    std::filesystem::path manifestDest = cmdDest;
    manifestDest.replace_extension(L".dspatch");

    std::string manifestLeafUtf8;
    if (!utf8FromWide(manifestDest.filename().c_str(), manifestLeafUtf8) || manifestLeafUtf8.empty()) {
        repackPopup_.error = "Could not encode manifest filename as UTF-8.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }

    std::vector<wchar_t> hostBuf(kDialogPathChars, L'\0');
    const DWORD hostLen = ::GetModuleFileNameW(nullptr, hostBuf.data(), static_cast<DWORD>(hostBuf.size()));
    std::string hostUtf8;
    if (hostLen > 0 && hostLen < hostBuf.size())
        (void)utf8FromWide(hostBuf.data(), hostUtf8);
    if (hostUtf8.empty()) hostUtf8 = "DisasmStudio.exe";

    std::vector<uint8_t> manifestBytes;
    std::string serErr;
    if (!SerializePatchLauncherManifest(manifest, manifestBytes, &serErr)) {
        repackPopup_.error = "Could not serialize patch manifest: " + serErr;
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return false;
    }
    const std::string cmdScript = BuildPatchLauncherBatchScript(
        hostUtf8, manifestLeafUtf8, manifest);
    std::vector<uint8_t> cmdBytes(cmdScript.begin(), cmdScript.end());

    const std::filesystem::path targetPathFs = pathFromUtf8(targetExe);
    const bool usedRamFallback = manifest.useMemoryWriteFallback;
    const size_t drRuleCount = manifest.virtualRules.size();
    const size_t hybridDataSpanCount = usedRamFallback ? 0 : dataSpanCount;
    const size_t patchCount = usedRamFallback ? manifest.memoryWriteSpans.size() : drRuleCount;

    std::string message;
    const bool queued = ctx_.queueArtifactWrite(
        [cmdDest, manifestDest, targetPathFs, restoreBaselineToTarget,
         pristine = std::move(pristineBytes),
         manifestBytes = std::move(manifestBytes),
         cmdBytes = std::move(cmdBytes)] {
            if (restoreBaselineToTarget) {
                auto restored = WriteArtifactBytes(targetPathFs, pristine);
                if (!restored.success) {
                    restored.error = "Could not restore untouched baseline .exe: " + restored.error;
                    return restored;
                }
            }
            auto manRes = WriteArtifactBytes(manifestDest, manifestBytes);
            if (!manRes.success) return manRes;
            return WriteArtifactBytes(cmdDest, cmdBytes);
        },
        message,
        [usedRamFallback, patchCount, hybridDataSpanCount, restoreBaselineToTarget](const ArtifactWriteResult& saved) {
            if (!saved.success) return;
            std::string note = restoreBaselineToTarget
                ? "Restored untouched original .exe and saved Patch Launcher ("
                : "Saved Patch Launcher (";
            note += std::to_string(patchCount);
            if (usedRamFallback) {
                note += " debugger-free runtime patch span(s); disk .exe stays untouched, pass --dr for hardware DR mode).";
            } else if (hybridDataSpanCount > 0) {
                note += " zero-byte .text DR rule(s) + " + std::to_string(hybridDataSpanCount) +
                        " .rdata/.data span(s); disk & .text stay 100% untouched against self-CRC).";
            } else {
                note += " zero-byte hardware DR rule(s); 0 bytes modified on disk or in .text RAM).";
            }
            ui::Toast(ui::ToastKind::Success, note);
        });
    if (!queued && !message.empty()) {
        repackPopup_.error = message;
        ui::Toast(ui::ToastKind::Error, message);
    }
    return queued;
}

// Carve the detected embedded JAR/ZIP (ctx_.javaInfo's [jarOffset, +jarSize)
// span of the loaded file's bytes) out to a file the user picks. The span was
// validated by ScanJava (EOCD + central-directory math, trailing Authenticode
// cert excluded), so this is a plain byte copy -- no re-parsing here.
void App::extractEmbeddedJar() {
    const JavaScanResult& ji = ctx_.staticJavaInfo();
    if (!ctx_.staticBinary().loaded() || !ji.jarSize) return;
    const auto& bytes = ctx_.staticBinary().bytes();
    if (ji.jarOffset >= bytes.size() || ji.jarSize > bytes.size() - ji.jarOffset) {
        ui::Toast(ui::ToastKind::Error, "Extract failed: archive span is out of bounds (stale scan?).");
        return;
    }

    // Default name: "<binary stem>.jar" (".zip" when there is no JAR manifest).
    std::wstring def;
    {
        std::string base = ctx_.staticBinary().path();
        size_t slash = base.find_last_of("/\\");
        if (slash != std::string::npos) base = base.substr(slash + 1);
        size_t dot = base.find_last_of('.');
        if (dot != std::string::npos && dot > 0) base = base.substr(0, dot);
        base += ji.isJar ? ".jar" : ".zip";
        if (!wideFromUtf8(base, def)) def = ji.isJar ? L"embedded.jar" : L"embedded.zip";
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = ji.isJar ? L"JAR archive (*.jar)\0*.jar\0ZIP archive (*.zip)\0*.zip\0All Files\0*.*\0"
                               : L"ZIP archive (*.zip)\0*.zip\0All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = ji.isJar ? L"jar" : L"zip";
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;
    const auto owned = ctx_.staticBinary().ownedBytes();
    const auto offset = ji.jarOffset, count = ji.jarSize;
    const std::filesystem::path destination(file.data());
    std::string message;
    const bool queued = ctx_.queueArtifactWrite([owned, offset, count, destination] {
        return WriteArtifactBytes(destination,
            std::span<const uint8_t>(*owned).subspan(static_cast<size_t>(offset), static_cast<size_t>(count)));
    }, message);
    ui::Toast(queued ? ui::ToastKind::Info : ui::ToastKind::Error, message);
}

// ---- Archive entry browser ("Archive Entries" popup) ------------------------

namespace {

// "lib/app.jar" -> "app.jar" with Windows-invalid filename chars replaced.
std::string sanitizeEntryBaseName(const std::string& entryName) {
    size_t s = entryName.find_last_of("/\\");
    std::string b = (s == std::string::npos) ? entryName : entryName.substr(s + 1);
    for (char& c : b)
        if ((unsigned char)c < 0x20 || std::strchr("<>:\"/\\|?*", c)) c = '_';
    while (!b.empty() && (b.back() == '.' || b.back() == ' ')) b.pop_back();
    if (b.empty()) b = "entry";
    std::string stem = b.substr(0, b.find('.'));
    for (char& c : stem) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    const bool numberedDevice = stem.size() == 4 && stem[3] >= '1' && stem[3] <= '9' &&
        (stem.starts_with("COM") || stem.starts_with("LPT"));
    if (numberedDevice || stem == "CON" || stem == "PRN" || stem == "AUX" || stem == "NUL")
        b.insert(b.begin(), '_');
    return b;
}

// Reserve a private extraction directory with an atomic create. The final
// filename is installed without replacement, preserving every previous entry.
ArtifactWriteResult writeExtractedTemp(const std::string& name,
                                       const std::vector<uint8_t>& bytes,
                                       bool stealthMode = false) {
    static std::atomic<uint64_t> sequence{0};
    const auto root = std::filesystem::temp_directory_path() /
                      (stealthMode ? L"WorkspaceCache" : L"DisasmStudio") /
                      L"extracted";
    std::filesystem::create_directories(root);
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        const auto dir = root / (std::to_wstring(GetCurrentProcessId()) + L"-" +
            std::to_wstring(sequence.fetch_add(1)));
        std::error_code error;
        if (!std::filesystem::create_directory(dir, error)) {
            if (!error || error == std::errc::file_exists) continue;
            ArtifactWriteResult result; result.error = error.message(); return result;
        }
        auto result = WriteArtifactBytes(dir / pathFromUtf8(name), bytes, false);
        if (!result.success) std::filesystem::remove(dir, error);
        return result;
    }
    ArtifactWriteResult result; result.error = "Could not reserve a unique extraction directory.";
    return result;
}

} // namespace

void App::openArchiveBrowser() {
    if (!ctx_.staticBinary().loaded() || ctx_.staticJavaInfo().entries.empty()) return;
    archiveBrowser_ = {};
    archiveBrowser_.sourcePath = ctx_.staticBinary().path();
    archiveBrowser_.sourceBytes = ctx_.staticBinary().ownedBytes();
    size_t s = archiveBrowser_.sourcePath.find_last_of("/\\");
    archiveBrowser_.sourceName = (s == std::string::npos) ? archiveBrowser_.sourcePath
                                                          : archiveBrowser_.sourcePath.substr(s + 1);
    archiveBrowser_.zipBase = ctx_.staticJavaInfo().jarOffset;
    archiveBrowser_.entries = ctx_.staticJavaInfo().entries;
    archiveBrowser_.open    = true;
}

// Save-dialog flow for one archive entry: extractEmbeddedJar's shape, but
// writing the DECOMPRESSED entry bytes rather than the raw archive span.
void App::extractArchiveEntryToFile(const JavaZipEntry& e) {
    std::string base = sanitizeEntryBaseName(e.name);
    std::wstring def;
    {
        if (!wideFromUtf8(base, def)) def = L"entry";
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = L"All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return;
    const auto owned = archiveBrowser_.sourceBytes;
    const auto zipBase = archiveBrowser_.zipBase;
    const std::filesystem::path destination(file.data());
    std::string message;
    const bool queued = ctx_.queueArtifactWrite([owned, zipBase, entry = e, destination] {
        std::vector<uint8_t> bytes;
        ArtifactWriteResult result; result.path = destination;
        if (!owned || !ExtractZipEntry(owned->data(), owned->size(), zipBase, entry, bytes, &result.error)) {
            if (result.error.empty()) result.error = "Archive snapshot is unavailable.";
            return result;
        }
        return WriteArtifactBytes(destination, bytes);
    }, message);
    ui::Toast(queued ? ui::ToastKind::Info : ui::ToastKind::Error, message);
}

void App::renderArchiveBrowser() {
    if (archiveBrowser_.open) { ImGui::OpenPopup("Archive Entries"); archiveBrowser_.open = false; }
    const float s = theme::UiScale();
    prepareWorkbenchDialog(700.0f, 440.0f);
    if (!ImGui::BeginPopupModal("Archive Entries", nullptr, 0)) return;

    ImGui::TextDisabled("%s \xE2\x80\x94 %zu entr%s", archiveBrowser_.sourceName.c_str(),
                        archiveBrowser_.entries.size(),
                        archiveBrowser_.entries.size() == 1 ? "y" : "ies");
    ImGui::SameLine();
    ui::SearchBox("##arcfilter", "filter name...", archiveBrowser_.filter,
                  sizeof(archiveBrowser_.filter), 240.0f * s);

    // Case-insensitive substring filter over entry names.
    auto lc = [](std::string v) { for (char& ch : v) ch = (char)std::tolower((unsigned char)ch); return v; };
    const std::string needle = lc(archiveBrowser_.filter);
    std::vector<int> rows;
    rows.reserve(archiveBrowser_.entries.size());
    for (int i = 0; i < (int)archiveBrowser_.entries.size(); ++i)
        if (needle.empty() || lc(archiveBrowser_.entries[i].name).find(needle) != std::string::npos)
            rows.push_back(i);

    const float footer = ImGui::GetFrameHeightWithSpacing() + 4.0f * s;
    if (ImGui::BeginTable("##arcentries", 4,
                          ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY,
                          ImVec2(0, -footer))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Name");
        ImGui::TableSetupColumn("Method", ImGuiTableColumnFlags_WidthFixed, 64.0f * s);
        ImGui::TableSetupColumn("Size",   ImGuiTableColumnFlags_WidthFixed, 90.0f * s);
        ImGui::TableSetupColumn("Packed", ImGuiTableColumnFlags_WidthFixed, 90.0f * s);
        ImGui::TableHeadersRow();
        ImGuiListClipper clip;
        clip.Begin((int)rows.size());
        while (clip.Step()) {
            for (int r = clip.DisplayStart; r < clip.DisplayEnd; ++r) {
                const int i = rows[r];
                const JavaZipEntry& e = archiveBrowser_.entries[i];
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0);
                ImGui::PushID(i);   // entry names can repeat across directories
                if (ImGui::Selectable(e.name.c_str(), archiveBrowser_.selected == i,
                                      ImGuiSelectableFlags_SpanAllColumns))
                    archiveBrowser_.selected = i;
                ImGui::PopID();
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%s", e.method == 0 ? "stored" : e.method == 8 ? "deflate" : "other");
                ImGui::TableSetColumnIndex(2);
                ImGui::Text("%u", e.uncompSize);
                ImGui::TableSetColumnIndex(3);
                ImGui::TextDisabled("%u", e.compSize);
            }
        }
        ImGui::EndTable();
    }

    const bool hasSel = archiveBrowser_.selected >= 0 &&
                        archiveBrowser_.selected < (int)archiveBrowser_.entries.size();
    ImGui::BeginDisabled(!hasSel);
    if (ImGui::Button("Open as binary") && hasSel) {
        const auto owned = archiveBrowser_.sourceBytes;
        const auto zipBase = archiveBrowser_.zipBase;
        const auto entry = archiveBrowser_.entries[archiveBrowser_.selected];
        const auto document = ctx_.staticDocumentId();
        const auto generation = ctx_.staticImageGeneration();
        const auto revision = ctx_.staticBinary().imageRevision();
        std::string message;
        const bool stealthExtract = ctx_.stealthMode;
        const bool queued = ctx_.queueArtifactWrite([owned, zipBase, entry, stealthExtract] {
            std::vector<uint8_t> bytes;
            ArtifactWriteResult result;
            if (!owned || !ExtractZipEntry(owned->data(), owned->size(), zipBase, entry, bytes, &result.error)) {
                if (result.error.empty()) result.error = "Archive snapshot is unavailable.";
                return result;
            }
            return writeExtractedTemp(sanitizeEntryBaseName(entry.name), bytes, stealthExtract);
        }, message, [this, document, generation, revision](const ArtifactWriteResult& result) {
            if (!result.success || ctx_.staticDocumentId() != document || ctx_.staticImageGeneration() != generation ||
                ctx_.staticBinary().imageRevision() != revision || ctx_.binaryLoadPending()) return;
            std::string path;
            if (utf8FromWide(result.path.c_str(), path) && ctx_.beginBinaryLoadPath(path))
                ctx_.requestedTab = "Binary View";
            else ui::Toast(ui::ToastKind::Error, "Entry saved, but its background load could not start.");
        });
        ui::Toast(queued ? ui::ToastKind::Info : ui::ToastKind::Error, message);
        if (queued) ImGui::CloseCurrentPopup();
    }
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Decompress the selected entry to %%TEMP%% and load it as the active binary.");
    ImGui::SameLine();
    if (ImGui::Button("Extract...") && hasSel)
        extractArchiveEntryToFile(archiveBrowser_.entries[archiveBrowser_.selected]);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Save the selected entry's decompressed bytes to a file you pick.");
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Close")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

bool AppContext::queueArtifactWrite(std::function<ArtifactWriteResult()> ownedJob,
    std::string& message, std::function<void(const ArtifactWriteResult&)> completion) {
    if (!artifactWrites.start(std::move(ownedJob), message)) return false;
    artifactWriteCompletion = std::move(completion);
    message = "File save queued in the background.";
    return true;
}

void AppContext::pollArtifactWrites() {
    ArtifactWriteResult result;
    if (!artifactWrites.take(result)) return;
    ++artifactWriteCompletionRevision;
    artifactWriteFailed = !result.success || !result.warning.empty();
    artifactWriteFailure = !result.success ? result.error : result.warning;
    auto completion = std::move(artifactWriteCompletion);
    artifactWriteCompletion = {};
    if (!result.success) ui::Toast(ui::ToastKind::Error, "Save failed: " + result.error);
    else if (!result.warning.empty()) ui::Toast(ui::ToastKind::Warn, result.warning);
    else {
        std::string path;
        utf8FromWide(result.path.c_str(), path);
        ui::Toast(ui::ToastKind::Success, "Wrote " + std::to_string(result.bytes) + " bytes to " + path);
    }
    if (completion) completion(result);
}

bool AppContext::exportAnalysisFile(const std::string& defaultBaseName,
                                    const std::string& markdown, const std::string& html,
                                    std::string& msg) {
    // Seed the dialog with "<binary>_analysis.md".
    std::wstring def;
    {
        std::string base = defaultBaseName.empty() ? std::string("analysis") : defaultBaseName;
        base += "_analysis.md";
        if (!wideFromUtf8(base, def)) def = L"analysis_analysis.md";
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = L"Markdown (*.md)\0*.md\0HTML (*.html)\0*.html\0All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = L"md";
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) { msg.clear(); return false; }   // cancelled

    std::string p;
    if (!utf8FromWide(file.data(), p)) {
        msg = "Failed to encode the selected path as UTF-8.";
        return false;
    }

    // HTML when the chosen name ends in .htm/.html (case-insensitive), else Markdown.
    auto endsWithCI = [&](const char* suf) {
        size_t ls = std::strlen(suf);
        if (p.size() < ls) return false;
        for (size_t i = 0; i < ls; ++i)
            if (std::tolower((unsigned char)p[p.size() - ls + i]) != (unsigned char)suf[i]) return false;
        return true;
    };
    const std::string& body = (endsWithCI(".html") || endsWithCI(".htm")) ? html : markdown;

    const std::filesystem::path destination(file.data());
    return queueArtifactWrite([destination, body = std::string(body)] {
        return WriteArtifactBytes(destination, std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(body.data()), body.size()));
    }, msg);
}

void App::queueOpenFiles(std::vector<std::string> paths, size_t omitted) {
    if (exit_ || exitPending_) return;
    for (auto& path : paths) {
        if (path.empty()) { ++omitted; continue; }
        if (std::find(queuedOpenFiles_.begin(), queuedOpenFiles_.end(), path) !=
            queuedOpenFiles_.end()) continue;
        if (queuedOpenFiles_.size() >= DocumentManager::kMaxDocuments) {
            ++omitted;
            continue;
        }
        queuedOpenFiles_.push_back(std::move(path));
    }
    if (omitted)
        ui::Toast(ui::ToastKind::Warn, std::to_string(omitted) +
            " file(s) were not queued. Open at most eight files per batch.");
}

void App::advanceOpenFiles() {
    if (queuedOpenFiles_.empty() || ctx_.documentCommandPending() ||
        exit_ || exitPending_ || openRawPopup_ ||
        ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId)) return;
    std::string path = std::move(queuedOpenFiles_.front());
    queuedOpenFiles_.erase(queuedOpenFiles_.begin());
    if (ctx_.beginBinaryLoadPath(path)) {
        ctx_.requestedTab = "Binary View";
    } else {
        ui::Toast(ui::ToastKind::Error, "Could not open " + path + ": " +
                  ctx_.documentCommandError());
    }
}

void App::renderRecentFilesMenu() {
    if (!ImGui::BeginMenu("Recent Files")) {
        recentFilesMenuOpen_ = false;
        return;
    }
    if (!recentFilesMenuOpen_) {
        recentFilesMenu_ = LoadRecents();
        recentFilesMenuOpen_ = true;
    }
    if (recentFilesMenu_.empty()) ImGui::TextDisabled("No recent files");
    ImGui::BeginDisabled(ctx_.documentCommandPending() || !queuedOpenFiles_.empty());
    for (size_t i = 0; i < recentFilesMenu_.size(); ++i) {
        const auto& recent = recentFilesMenu_[i];
        ImGui::PushID(static_cast<int>(i));
        const std::string label = recent.name.empty() ? recent.path : recent.name;
        if (ImGui::MenuItem(label.c_str())) queueOpenFiles({recent.path});
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("%s", recent.path.c_str());
        ImGui::PopID();
    }
    ImGui::EndDisabled();
    ImGui::EndMenu();
}

bool AppContext::selectAnalysisExportPath(const std::string& defaultBaseName,
                                          std::string& pathOut, bool& htmlOut,
                                          std::string& msg) {
    pathOut.clear();
    htmlOut = false;
    msg.clear();

    std::wstring def;
    {
        std::string base = defaultBaseName.empty() ? std::string("analysis")
                                                    : defaultBaseName;
        base += "_analysis.md";
        if (!wideFromUtf8(base, def)) def = L"analysis_analysis.md";
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = L"Markdown (*.md)\0*.md\0HTML (*.html)\0*.html\0All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = L"md";
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return false;

    if (!utf8FromWide(file.data(), pathOut)) {
        msg = "Failed to encode the selected path as UTF-8.";
        return false;
    }
    auto endsWithCI = [&](const char* suffix) {
        const size_t size = std::strlen(suffix);
        if (pathOut.size() < size) return false;
        for (size_t i = 0; i < size; ++i) {
            const unsigned char actual = static_cast<unsigned char>(
                pathOut[pathOut.size() - size + i]);
            const unsigned char expected = static_cast<unsigned char>(suffix[i]);
            if (std::tolower(actual) != expected) return false;
        }
        return true;
    };
    htmlOut = endsWithCI(".html") || endsWithCI(".htm");
    return true;
}

bool AppContext::selectCodeExportPath(const std::string& defaultName,
                                      CodeExportFormat format,
                                      std::string& pathOut, std::string& err) {
    pathOut.clear();
    err.clear();

    std::wstring def;
    const std::string fallback = format == CodeExportFormat::Assembly ? "disassembly.asm" : "decompiled.c";
    if (!wideFromUtf8(defaultName.empty() ? fallback : defaultName, def)) {
        if (!wideFromUtf8(fallback, def)) def = format == CodeExportFormat::Assembly
                                               ? L"disassembly.asm" : L"decompiled.c";
    }
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);
    const bool pythonDefault = format == CodeExportFormat::Pseudocode &&
        defaultName.size() >= 3 &&
        (defaultName.compare(defaultName.size() - 3, 3, ".py") == 0 ||
         defaultName.compare(defaultName.size() - 3, 3, ".PY") == 0);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = format == CodeExportFormat::Assembly
                    ? L"Assembly source (*.asm)\0*.asm\0All Files\0*.*\0"
                    : L"Pseudocode source (*.c;*.py)\0*.c;*.py\0C source (*.c)\0*.c\0Python source (*.py)\0*.py\0All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = format == CodeExportFormat::Assembly ? L"asm"
                    : pythonDefault ? L"py" : L"c";
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return false; // cancelled is not an error

    if (!utf8FromWide(file.data(), pathOut)) {
        err = "Failed to encode the selected path as UTF-8.";
        pathOut.clear();
        return false;
    }
    return true;
}

bool AppContext::saveBytesFile(const std::string& defaultName,
                               const std::vector<uint8_t>& bytes, std::string& msg,
                               const wchar_t* filterSpec, const wchar_t* defExt,
                               std::function<void(const ArtifactWriteResult&)> completion,
                               std::string reportSuffix, std::string report) {
    if (artifactWrites.pending()) { msg = "A file save is still pending; wait for its result."; return false; }
    std::wstring def;
    if (!wideFromUtf8(defaultName.empty() ? std::string("resource.bin") : defaultName, def))
        def = L"resource.bin";
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner   = ::GetActiveWindow();
    ofn.lpstrFilter = filterSpec ? filterSpec : L"All Files\0*.*\0";
    ofn.lpstrFile   = file.data();
    ofn.nMaxFile    = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = defExt;
    ofn.Flags       = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) { msg.clear(); return false; }   // cancelled

    std::string p;
    if (!utf8FromWide(file.data(), p)) {
        msg = "Failed to encode the selected path as UTF-8.";
        return false;
    }
    const std::filesystem::path destination(file.data());
    try {
        return queueArtifactWrite([destination, bytes = std::vector<uint8_t>(bytes),
            suffix = std::move(reportSuffix), report = std::move(report)] {
            auto result = WriteArtifactBytes(destination, bytes);
            if (result.success && !suffix.empty()) {
                auto reportPath = destination;
                reportPath += pathFromUtf8(suffix);
                auto written = WriteArtifactBytes(reportPath, std::span<const uint8_t>(
                    reinterpret_cast<const uint8_t*>(report.data()), report.size()));
                if (!written.success) result.warning = "Artifact saved, but its report failed: " + written.error;
            }
            return result;
        }, msg, std::move(completion));
    } catch (const std::exception& error) { msg = error.what(); return false; }
}

void App::closeBinary() {
    if (!ctx_.queueCloseStaticDocument(ctx_.staticDocumentId())) {
        ui::Toast(ui::ToastKind::Error,
                  ctx_.documentCommandError().empty()
                    ? "Could not queue the document close."
                    : ctx_.documentCommandError());
    }
}

void App::retireActiveDocumentRequests() {
    palette_.close();
    investigation_.cancel();
    investigationSubmittedGeneration_ = 0;
    investigationSubmittedLiveTarget_ = {};

    // Every address-bearing request below was authored against the outgoing
    // document. The debugger/JDWP/Prism targets are intentionally not touched:
    // they are app-global and survive static tab switches.
    ctx_.requestedGoto = {};
    ctx_.requestedGotoViewValid = false;
    ctx_.requestedFollowRip = false;
    ctx_.requestedLiveAssembly = false;
    ctx_.requestedLiveAssemblyTarget = {};
    ctx_.requestedCrackmeTriage = false;
    ctx_.requestedTriageView = TriageWorkspaceView::StartHere;
    ctx_.requestedTriageAuthorizationFlow.clear();
    ctx_.requestedTriageStartupEntitlementLead = false;
    ctx_.hasCursor = false;
    ctx_.cursorVA = 0;
    ctx_.cursorLive = false;
    ctx_.cursorTarget = {};
    ctx_.runtimeCursorVA = 0;
    ctx_.runtimeCursorTarget = {};
    ctx_.cursorFuncName.clear();
    ctx_.clearPendingSignature();
    ctx_.requestedExtractJava = false;
    ctx_.requestedBrowseArchive = false;
    ctx_.requestedExportAnalysis = false;
    ctx_.requestedCodeExport = false;
    ctx_.requestResetDockLayout = false;
    ctx_.projectAnnotationsExternallyChanged = false;
    ctx_.requestedDebugDll = false;
    ctx_.requestedStartupPrerequisites = false;
    ctx_.requestedTraceToggle = false;
    ctx_.requestedTraceTarget = {};
    ctx_.requestedTraceClear = false;
    ctx_.requestedTraceClearTarget = {};
    ctx_.requestedTraceCancel = false;
    ctx_.requestedTraceCancelTarget = {};
    ctx_.traceSeedPlanning = false;
    ctx_.traceSeedCurrent = ctx_.traceSeedTotal = ctx_.traceSeedFound = 0;
    toolbarAddressEditing_ = false;
    toolbarAddressMirrorValid_ = false;
    toolbarAddressMirrorLive_ = false;
    toolbarAddressMirrorTarget_ = {};
    toolbarAddress_[0] = 0;
}

void App::finishOwnedDocumentLoad(bool success, const std::string& error) {
    const PendingDocumentLoadOwner owner = pendingDocumentLoadOwner_;
    const uint64_t staticGeneration = pendingStaticUnpackLoadGeneration_;
    pendingDocumentLoadOwner_ = PendingDocumentLoadOwner::None;
    pendingStaticUnpackLoadGeneration_ = 0;
    switch (owner) {
    case PendingDocumentLoadOwner::AdaptiveUnpack:
        if (success) {
            retireUnpackObservation("Loaded the saved artifact; original target observation retired.");
            unpackPopup_.closeAfterDocumentLoad = true;
        } else unpackPopup_.error = error;
        break;
    case PendingDocumentLoadOwner::StaticUnpack:
        if (staticGeneration != staticUnpackGeneration_) break;
        if (success) {
            invalidateStaticUnpackSaveOwnership();
            staticUnpackPopup_.result = {};
            staticUnpackPopup_.sourcePath.clear();
            staticUnpackPopup_.sourceHash = 0;
            staticUnpackPopup_.sourceRevision = 0;
            staticUnpackPopup_.sourceWasDll = false;
            staticUnpackPopup_.oep[0] = '\0';
            staticUnpackPopup_.closeAfterDocumentLoad = true;
        } else staticUnpackPopup_.error = error;
        break;
    case PendingDocumentLoadOwner::PassiveDump:
        if (success) {
            passiveDumpPopup_.result = {};
            passiveDumpPopup_.closeAfterDocumentLoad = true;
        } else passiveDumpPopup_.error = error;
        break;
    default:
        break;
    }
}

void App::recordLiveDocumentOutcome(const AppContext::DocumentCommandOutcome& outcome) {
    if (outcome.liveModule) {
        auto recordFailure = [&](LiveDocumentAttempt& attempt) {
            attempt.valid = true;
            attempt.pid = outcome.livePid;
            attempt.sessionGeneration = outcome.liveSessionGeneration;
            attempt.base = outcome.liveBase;
            attempt.moduleGeneration = outcome.liveModuleGeneration;
            attempt.retryRevision = ctx_.documentRetryRevision();
            attempt.automaticRetrySuppressed = outcome.liveSourceSuperseded;
        };
        if (outcome.liveOrigin == LiveDocumentOpenOrigin::AttachMain) {
            if (attachMainDocumentPending_.matches(
                    outcome.livePid, outcome.liveSessionGeneration,
                    outcome.liveBase, outcome.liveModuleGeneration))
                attachMainDocumentPending_.clear();
            if (outcome.success) {
                attachMainDocumentSessionValid_ = true;
                attachMainDocumentPid_ = outcome.livePid;
                attachMainDocumentGeneration_ = outcome.liveSessionGeneration;
                attachMainDocumentBase_ = outcome.liveBase;
                attachMainDocumentModuleGeneration_ = outcome.liveModuleGeneration;
                attachMainDocumentFailure_.clear();
            } else {
                recordFailure(attachMainDocumentFailure_);
            }
        } else if (outcome.liveOrigin == LiveDocumentOpenOrigin::HostedDll) {
            if (dllRetargetPending_.matches(
                    outcome.livePid, outcome.liveSessionGeneration,
                    outcome.liveBase, outcome.liveModuleGeneration))
                dllRetargetPending_.clear();
            if (outcome.success) {
                dllRetargetPid_ = outcome.livePid;
                dllRetargetGeneration_ = outcome.liveSessionGeneration;
                dllRetargetBase_ = outcome.liveBase;
                dllRetargetModuleGeneration_ = outcome.liveModuleGeneration;
                dllRetargetFailure_.clear();
                // Exact handoff retirement is already complete. Optional UI
                // allocation must not turn a published document into a failure.
                try {
                    ctx_.requestedTab = "Binary View";
                    ui::Toast(ui::ToastKind::Success,
                              "Loaded the target DLL at its runtime ASLR base for live analysis.");
                } catch (...) {}
            } else {
                recordFailure(dllRetargetFailure_);
            }
        }
    }
}

void App::applyPendingDocumentCommand() {
    const AppContext::DocumentCommandOutcome outcome =
        ctx_.applyPendingDocumentCommand(
            [this](DocumentId id, bool closing, std::string& error) {
                return !binaryView_ ||
                       binaryView_->prepareDocumentTransition(
                           ctx_, id, closing, error);
            });
    if (!outcome.hadCommand) return;
    recordLiveDocumentOutcome(outcome);
    if (!outcome.success) {
        finishOwnedDocumentLoad(false, outcome.error);
        if (outcome.activeChanged) retireActiveDocumentRequests();
        ui::Toast(ui::ToastKind::Error,
                  outcome.error.empty() ? "The document operation failed."
                                        : outcome.error);
        return;
    }

    finishOwnedDocumentLoad(true, {});

    if (outcome.retired && binaryView_)
        binaryView_->retireDocument(ctx_, outcome.retired);
    if (outcome.activeChanged) retireActiveDocumentRequests();
    // The lifecycle handoff may already have been consumed by the outgoing
    // child while capture ran. Route the newly committed automatic image into
    // LIVE only after old-document requests retire, retaining its exact owner.
    if (outcome.liveModule && outcome.liveOrigin != LiveDocumentOpenOrigin::Manual)
        ctx_.openLiveAssemblyView({outcome.livePid, outcome.liveSessionGeneration});
    if (outcome.browseArchive) ctx_.requestedBrowseArchive = true;
    try {
        if (!outcome.warning.empty()) ui::Toast(ui::ToastKind::Warn, outcome.warning);
        if (outcome.refreshIncomplete)
            ui::Toast(ui::ToastKind::Warn,
                "The document opened, but some optional view metadata could not be refreshed.");
    } catch (...) {} // Publication and exact automatic-handoff retirement stand.
}

void App::renderMenuBar() {
    const float k = theme::UiScale();
    titleDragRegionValid_ = false;
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(8.0f * k,
        ((std::max)(32.0f * k, ImGui::GetTextLineHeight() + 8.0f * k) -
            ImGui::GetTextLineHeight()) * 0.5f));
    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(6.0f * k, 4.0f * k));
    ImGui::PushStyleColor(ImGuiCol_MenuBarBg, theme::col::chrome());
    if (ImGui::BeginMainMenuBar()) {
        // Brand, menus, document identity and real debugger state share the
        // reference's single compact title row.
        const ImVec2 brandAt = ImGui::GetCursorScreenPos();
        const float brandSize = 16.0f * k;
        ImGui::Dummy(ImVec2(brandSize, ImGui::GetTextLineHeight()));
        const float brandY = brandAt.y + (ImGui::GetTextLineHeight() - brandSize) * 0.5f;
        ImVec4 brandFill = theme::col::accent(); brandFill.w = 0.22f;
        ImGui::GetWindowDrawList()->AddRectFilled(ImVec2(brandAt.x, brandY),
            ImVec2(brandAt.x + brandSize, brandY + brandSize),
            ImGui::GetColorU32(brandFill), 5.0f * k);
        const char* brandBadge = ctx_.stealthMode ? "WS" : "DS";
        const char* brandTitle = ctx_.stealthMode ? "Workspace" : "DisasmStudio";
        const float brandFont = ImGui::GetFontSize() * 0.62f;
        const ImVec2 brandText = ImGui::GetFont()->CalcTextSizeA(brandFont, FLT_MAX, 0, brandBadge);
        ImGui::GetWindowDrawList()->AddText(ImGui::GetFont(), brandFont,
            ImVec2(brandAt.x + (brandSize - brandText.x) * 0.5f,
                brandY + (brandSize - brandText.y) * 0.5f),
            ImGui::GetColorU32(theme::col::accent()), brandBadge);
        ImGui::SameLine(0.0f, 8.0f * k);
        ImGui::TextUnformatted(brandTitle);
        if (ctx_.stealthMode && ImGui::IsItemHovered()) {
            const std::string curLeaf = CurrentProcessExecutableLeafUtf8();
            ImGui::SetTooltip("Stealth Mode active (%s)%s",
                              curLeaf.empty() ? "host" : curLeaf.c_str(),
                              IsObfuscatedStealthProcessName(curLeaf)
                                  ? " - process & static signatures concealed"
                                  : " - relaunch via View > Settings... to obfuscate process name");
        }
        ImGui::SameLine(0.0f, 12.0f * k);
        if (ImGui::BeginMenu("File")) {
            if (ImGui::MenuItem("Open Binary...", "Ctrl+O")) openFileDialog();
            if (ImGui::MenuItem("Open Installed / Running App...", "Ctrl+Shift+O"))
                openAppPopup_.open = true;
            if (ImGui::MenuItem("Open JavaScript / Electron...")) ctx_.openSourceDialog();
            if (ImGui::MenuItem("Open as Raw...")) openRawFileDialog();
            renderRecentFilesMenu();
            ImGui::Separator();
            const bool canDebugDll = ctx_.binaryDllDebuggable() &&
                                     (!ctx_.frameDebugSnapshot || !ctx_.frameDebugSnapshot->attached());
            if (ImGui::MenuItem("Debug DLL...", nullptr, false, canDebugDll))
                ctx_.requestedDebugDll = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(ctx_.binaryDebugArchitectureMatches()
                    ? "Launch this PE DLL in a bitness-compatible host and break at DllMain or an export."
                    : "Hosted DLL debugging requires a matching x86/x64 PE machine and decoder mode (active: %s).",
                    ArchName(ctx_.staticArch()));
            if (ImGui::MenuItem("Save Binary As...", nullptr, false, ctx_.staticBinary().loaded()))
                saveBinaryAs();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Write a copy of the loaded file with enabled patches applied (repairs PE CheckSum & invalidated Authenticode, or offers non-destructive Patch Launcher on self-checking PEs).");
            const bool canRepackPe = ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
                (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus);
            if (ImGui::MenuItem("Save Patch Launcher (.cmd)...", nullptr, false, canRepackPe))
                (void)savePatchLauncher(false);
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Save a runnable .cmd + .dspatch launcher that keeps the original .exe 100%% unmodified on disk so self-integrity checks ('file is corrupted / manipulated') pass.");
            if (ImGui::MenuItem("Import Patch Checkpoint (.dspatch)...", nullptr, false, canRepackPe))
                openImportPatchCheckpointDialog();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Import a previously exported .dspatch or .patch.json manifest back into this document's patch sets so you can resume from a working checkpoint.");
            if (ImGui::MenuItem("Attach Real Process (Keep Unpacked)...", nullptr, false,
                                canRepackPe && (!ctx_.frameDebugSnapshot || !ctx_.frameDebugSnapshot->attached())))
                attachRealProcessForUnpacked();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Attach the debugger to the real running executable while keeping your unpacked PE analysis open so you can inspect live dynamic strings and trace them back to unpacked gates.");
            if (ImGui::MenuItem("Repack & Continue Testing...", "Ctrl+Shift+R", false, canRepackPe))
                repackPopup_.open = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Package the active patched (or pristine) PE32/PE32+ image into a runnable UPX0/UPX1 container with round-trip verification and context carryover.");
            const bool canCodeExport = ctx_.staticBinary().loaded() && !ctx_.staticCodeExport().pending();
            if (ImGui::MenuItem("Save ASM...", nullptr, false, canCodeExport)) {
                ctx_.requestedCodeExport = true;
                ctx_.requestedCodeExportFormat = CodeExportFormat::Assembly;
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Export the whole program or current function as assembly on a background worker.");
            const bool canPseudocodeExport = canCodeExport &&
                                             ArchSupportsDecompiler(ctx_.staticArch());
            if (ImGui::MenuItem("Save Pseudocode...", nullptr, false,
                                canPseudocodeExport)) {
                ctx_.requestedCodeExport = true;
                ctx_.requestedCodeExportFormat = CodeExportFormat::Pseudocode;
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(ArchSupportsDecompiler(ctx_.staticArch())
                    ? (ArchIsX86_32Or64(ctx_.staticArch())
                        ? "Export readable C-like or Python-style pseudocode, or a self-contained compilable C translation unit."
                        : "Export readable C-like or Python-style pseudocode. Compilable C remains x86/x64-only.")
                    : "Source reconstruction is unavailable for this target; Save ASM remains available.");
            if (ImGui::MenuItem("Export Analysis...", nullptr, false, ctx_.staticBinary().loaded())) {
                ctx_.requestedExportAnalysis = true;
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Export comments, renames, bookmarks, notes and decompiled named functions to Markdown / HTML.");
            if (ImGui::MenuItem(ctx_.staticJavaInfo().isJar ? "Extract Embedded JAR..." : "Extract Embedded ZIP...",
                                nullptr, false, ctx_.staticJavaInfo().jarSize > 0))
                extractEmbeddedJar();
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(ctx_.staticJavaInfo().jarSize > 0
                                      ? "Carve the appended archive a Java launcher embedded in this EXE out to a file."
                                      : "Enabled when an appended JAR/ZIP archive is detected in the loaded binary.");
            if (ImGui::MenuItem("Browse Embedded Archive...", nullptr, false, !ctx_.staticJavaInfo().entries.empty()))
                ctx_.requestedBrowseArchive = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(!ctx_.staticJavaInfo().entries.empty()
                                      ? "List the embedded archive's entries; open one as a binary or extract it decompressed."
                                      : "Enabled when a JAR/ZIP archive with entries is detected in the loaded binary.");
            ImGui::Separator();
            if (ImGui::MenuItem("Close Document", "Ctrl+W", false,
                                ctx_.staticDocumentCount() != 0))
                closeBinary();
            if (ImGui::BeginMenu("Open documents", ctx_.staticDocumentCount() != 0)) {
                const auto documents = ctx_.staticDocuments();
                ImGui::BeginDisabled(ctx_.documentCommandPending() || palette_.isOpen());
                for (const auto& document : documents) {
                    ImGui::PushID(static_cast<int>(document.id.value));
                    const std::string label = (document.mapped ? "[LIVE] " : "") +
                        (document.title.empty() ? std::string("Untitled") : document.title) +
                        (document.dirty ? " *" : "");
                    if (ImGui::MenuItem(label.c_str(), nullptr, document.active) &&
                        !ctx_.queueActivateStaticDocument(document.id))
                        ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
                    if (ImGui::BeginPopupContextItem("##file_document_actions")) {
                        if (!document.path.empty() && ImGui::MenuItem("Copy full path"))
                            ImGui::SetClipboardText(document.path.c_str());
                        if (ImGui::MenuItem("Close document") &&
                            !ctx_.queueCloseStaticDocument(document.id))
                            ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
                        ImGui::EndPopup();
                    }
                    ImGui::PopID();
                }
                ImGui::EndDisabled();
                ImGui::EndMenu();
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Exit", "Alt+F4")) {
                requestExit();
            }
            ImGui::EndMenu();
        } else recentFilesMenuOpen_ = false;
        if (ImGui::BeginMenu("View")) {
            if (ImGui::BeginMenu("Disassembler")) {
                // A32/Thumb/A64 force Capstone (Zydis is x86-only); reflect the
                // effective engine so the menu never disagrees with reality.
                const bool nonX86 = !ArchIsX86(ctx_.staticArch());
                const Engine effective = ctx_.staticDisassembler()
                    ? ctx_.staticDisassembler()->engine() : ctx_.staticEngine();
                const bool z = effective == Engine::Zydis;
                const bool c = effective == Engine::Capstone;
                ImGui::BeginDisabled(nonX86);
                if (ImGui::MenuItem("Zydis", nullptr, z))
                    ctx_.setStaticDecoderConfiguration(Engine::Zydis, ctx_.staticArch());
                ImGui::EndDisabled();
                if (nonX86 && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                    ImGui::SetTooltip("Zydis decodes x86-16/x86/x64 only - Capstone is used for every other architecture.");
                if (ImGui::MenuItem("Capstone", nullptr, c))
                    ctx_.setStaticDecoderConfiguration(Engine::Capstone, ctx_.staticArch());
                ImGui::EndMenu();
            }
            if (ImGui::BeginMenu("Architecture")) {
                auto archItem = [&](const char* label, Arch a) {
                    const bool mappingFits = archFitsActiveRawMapping(ctx_, a);
                    if (ImGui::MenuItem(label, nullptr,
                                        ctx_.staticArch() == a, mappingFits))
                        ctx_.setStaticDecoderConfiguration(ctx_.staticEngine(), a);
                    if (!mappingFits && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                        ImGui::SetTooltip("This raw mapping does not fit the %s address space. Reopen it with a lower base.",
                                          ArchName(a));
                };
                archItem("x86-16",        Arch::X86_16);
                archItem("x86",           Arch::X86);
                archItem("x64",           Arch::X64);
                archItem("ARM",           Arch::ARM);
                archItem("Thumb/Thumb-2", Arch::THUMB);
                archItem("ARM64",         Arch::ARM64);
                archItem("MIPS",          Arch::MIPS);
                archItem("MIPS64",        Arch::MIPS64);
                archItem("PowerPC",       Arch::PPC);
                archItem("PowerPC64",     Arch::PPC64);
                archItem("RISC-V 32",     Arch::RISCV32);
                archItem("RISC-V 64",     Arch::RISCV64);
                ImGui::EndMenu();
            }
            if (ImGui::BeginMenu("Theme")) {
                for (int i = 0; i < (int)theme::ThemeId::Count; ++i) {
                    theme::ThemeId id = (theme::ThemeId)i;
                    if (ImGui::MenuItem(theme::ThemeName(id), nullptr, theme_ == id)) {
                        theme_ = id;
                        theme::ApplyTheme(id);
                        savePrefs();
                    }
                }
                ImGui::EndMenu();
            }
            if (ImGui::BeginMenu("UI Zoom")) {
                const int zoom = theme::UiZoomPercent();
                if (ImGui::MenuItem("Zoom out", "Ctrl+-", false, zoom > kMinUiZoomPercent))
                    setUiZoomPercent(zoom - 5);
                if (ImGui::MenuItem("Zoom in", "Ctrl++", false, zoom < kMaxUiZoomPercent))
                    setUiZoomPercent(zoom + 5);
                if (ImGui::MenuItem("Actual size (100%)", "Ctrl+0", zoom == 100))
                    setUiZoomPercent(100);
                ImGui::Separator();
                for (int percent : {75, 80, 85, 90, 95, 100, 110, 125, 150}) {
                    char label[40];
                    std::snprintf(label, sizeof(label), percent == kDefaultUiZoomPercent
                        ? "%d%% (default)" : "%d%%", percent);
                    if (ImGui::MenuItem(label, nullptr, zoom == percent))
                        setUiZoomPercent(percent);
                }
                ImGui::EndMenu();
            }
            if (ImGui::BeginMenu("Density")) {
                const theme::Density opts[] = { theme::Density::Compact,
                                                theme::Density::Comfortable,
                                                theme::Density::Spacious };
                for (theme::Density density : opts) {
                    if (ImGui::MenuItem(theme::DensityName(density), nullptr,
                                        density_ == density)) {
                        density_ = density;
                        theme::SetDensity(density);
                        theme::ApplyTheme();
                        savePrefs();
                    }
                }
                ImGui::EndMenu();
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Startup Prerequisites & Validator", nullptr, false, ctx_.staticBinary().loaded())) {
                ctx_.requestedStartupPrerequisites = true;
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Inspect decoded startup checks, pristine-vs-patched gate states, and test candidate login/date/license inputs.");
            if (ImGui::MenuItem("Reset Binary View Layout"))
                ctx_.requestResetDockLayout = true;
            ImGui::Separator();
            if (ImGui::MenuItem("Stealth Mode", nullptr, ctx_.stealthMode))
                setStealthMode(!ctx_.stealthMode);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Obfuscate process naming and hide DisasmStudio / debugger signatures in UI, temp paths, and static binary analysis.");
            if (ImGui::MenuItem("Settings..."))
                ctx_.requestedSettingsPopup = true;
            if (ImGui::MenuItem("Symbol Settings..."))
                ctx_.requestedSymbolSettings = true;
#ifdef _DEBUG
            ImGui::MenuItem("ImGui Demo", nullptr, &showDemo_);
#endif
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu("Debug")) {
            const bool canLaunchAtSystem = ctx_.binaryLaunchable() &&
                !ctx_.debug.lifecycleSnapshot().busy &&
                !(ctx_.frameDebugSnapshot ? ctx_.frameDebugSnapshot->attached()
                                         : ctx_.debug.snapshot().attached());
            if (ImGui::MenuItem("Launch at System Breakpoint", nullptr, false, canLaunchAtSystem)) {
                std::string error;
                if (!ctx_.launchAndDebug(error, false))
                    ui::Toast(ui::ToastKind::Error, "Launch failed: " + error);
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Launch under the debugger and stop at the initial Windows system/loader breakpoint instead of running to the PE entry point. TLS initialization may already have occurred.");
            ImGui::Separator();
            if (ImGui::MenuItem("Hide Debugger / Anti-Anti-Debug..."))
                antiDebugPopupOpen_ = true;
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Configure an opt-in, reversible concealment policy for the next debug session.");
            if (ImGui::MenuItem("Stealth Mode (Obfuscate Process & Static Signatures)", nullptr, ctx_.stealthMode))
                setStealthMode(!ctx_.stealthMode);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Obfuscate process naming (%%TEMP%%\\WorkspaceHost\\WinWorkspaceHost_*.exe) and suppress debugger signatures during static binary analysis.");
            if (!IsCurrentProcessElevated()) {
                if (ImGui::MenuItem("Launch as Invoker (Bypass UAC Manifest)", nullptr, false,
                        !ctx_.debug.snapshot().attached() && ctx_.binaryLaunchable())) {
                    std::string err;
                    if (!ctx_.launchAndDebug(err, true, /*runAsInvoker=*/true))
                        ui::Toast(ui::ToastKind::Error, "Launch failed: " + err);
                }
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                    ImGui::SetTooltip("Launch a requireAdministrator-manifested executable without UAC elevation (__COMPAT_LAYER=RunAsInvoker) for user-mode debugging.");
                if (ImGui::MenuItem("Restart as Administrator..."))
                    relaunchAsAdministrator();
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("Relaunch DisasmStudio elevated with SeDebugPrivilege so Administrator or DACL-hardened applications can be opened, dumped or debugged.");
            }
            ImGui::Separator();
            if (ImGui::MenuItem("Passive Process Dump..."))
                passiveDumpPopup_.open = true;
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Snapshot an existing process or launch-and-watch without DebugActiveProcess, injection, or target writes.");
            ImGui::Separator();
            const bool canUnpack = ctx_.binaryLaunchable();
            const bool canStaticUnpack = ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
                (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus);
            if (ImGui::MenuItem("Auto Unpack...", nullptr, false, canStaticUnpack && !staticUnpackService_.pending())) {
                staticUnpackPopup_.open = true;
                requestStaticUnpack(true);
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Start bounded automatic static recovery now, then review recovered sections, evidence and save options. The target is not executed.");
            if (ImGui::MenuItem("Static Packed-PE Recovery...", nullptr, false, canStaticUnpack))
                staticUnpackPopup_.open = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Restore UPX images exactly, parse VMProtect-style PACKER_INFO blocks, or recover bounded embedded LZMA streams without executing the target.");
            if (ImGui::MenuItem("Adaptive Unpack...", nullptr, false, canUnpack))
                unpackPopup_.open = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(ctx_.binaryDebugArchitectureMatches()
                    ? "Observe a live PE unpacking stub, score OEP candidates, rebuild imports/sections/metadata, and save a clean disk image."
                    : "Adaptive Unpack requires a matching x86/x64 PE machine and decoder mode (active: %s). Use Static Packed-PE Recovery otherwise.",
                    ArchName(ctx_.staticArch()));
            if (ImGui::MenuItem("Repack & Continue Testing...", "Ctrl+Shift+R", false, canStaticUnpack))
                repackPopup_.open = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Repack the active patched (or pristine) PE into a runnable UPX0/UPX1 container to continue testing.");
            ImGui::Separator();
            const bool canDebugDll = ctx_.binaryDllDebuggable() &&
                                     (!ctx_.frameDebugSnapshot || !ctx_.frameDebugSnapshot->attached());
            if (ImGui::MenuItem("Debug DLL...", nullptr, false, canDebugDll))
                ctx_.requestedDebugDll = true;
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(ctx_.binaryDebugArchitectureMatches()
                    ? "Choose a callable export and a bitness-compatible DLL host."
                    : "Hosted DLL debugging requires a matching x86/x64 PE machine and decoder mode (active: %s).",
                    ArchName(ctx_.staticArch()));
            ImGui::Separator();
            const DbgSnapshot* historyLive = ctx_.frameDebugSnapshot;
            const bool canRecordPath = historyLive && historyLive->state == DbgState::Paused &&
                !historyLive->cleanupOnly && !ctx_.gmlExecutionMode &&
                !ctx_.debug.lifecycleSnapshot().busy;
            if (ImGui::MenuItem("Record Execution Path", nullptr, false, canRecordPath))
                startExecutionHistory(*historyLive);
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Start before the breakpoint. Single-step the selected native thread, retaining up to 10,000 observed instructions and registers. Slower than Continue; replaces the previous recording.");
            if (ImGui::MenuItem("Step Back in Recorded Path", nullptr, false,
                    !executionHistory_.recording && executionHistoryView_.canStepBack(executionHistory_)))
                executionHistoryView_.stepBack(executionHistory_);
            if (ImGui::MenuItem("Execution History...")) executionHistoryView_.open = true;
            if (ImGui::MenuItem("Backtrace / Call Stack")) {
                ctx_.requestedBacktrace = true;
                ctx_.requestedTab = "Binary View";
            }
            ImGui::Separator();
            const TraceCoverageSnapshot* tr = ctx_.frameTraceCoverageSnapshot;
            const bool traceOn = ctx_.traceSeedPlanning || (tr && tr->active) ||
                (ctx_.frameDebugSnapshot && ctx_.frameDebugSnapshot->traceOwnedSites != 0);
            uint64_t traceRuntimeBase = 0, traceRuntimeSize = 0;
            const bool exactTraceImage = ctx_.frameDebugSnapshot &&
                ctx_.debuggerRuntimeImage(*ctx_.frameDebugSnapshot,
                                          traceRuntimeBase, traceRuntimeSize);
            const bool canStartTrace = ctx_.staticBinary().loaded() &&
                                       ctx_.frameDebugSnapshot &&
                                       ctx_.frameDebugSnapshot->state == DbgState::Paused &&
                                       exactTraceImage;
            if (ImGui::MenuItem(traceOn ? "Stop Trace Coverage" : "Start Trace Coverage",
                                nullptr, traceOn, traceOn || canStartTrace)) {
                ctx_.requestedTraceToggle = true;
                ctx_.requestedTraceTarget = ctx_.frameDebugSnapshot
                    ? DebugTargetIdentity{ctx_.frameDebugSnapshot->pid,
                                          ctx_.frameDebugSnapshot->sessionGeneration}
                    : DebugTargetIdentity{};
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip(exactTraceImage || traceOn
                    ? "Plant one-shot basic-block sites in the background and retain green execution coverage."
                    : "Trace requires the exact matching x86/x64 module and target bitness; no sites are planted for an unrelated or ARM image.");
            const bool haveTrace = tr && (!tr->instructions.empty() || !tr->blocks.empty());
            if (ImGui::MenuItem("Clear Trace Coverage", nullptr, false, haveTrace)) {
                ctx_.requestedTraceClear = true;
                ctx_.requestedTraceClearTarget = ctx_.frameDebugSnapshot
                    ? DebugTargetIdentity{ ctx_.frameDebugSnapshot->pid,
                                           ctx_.frameDebugSnapshot->sessionGeneration }
                    : DebugTargetIdentity{};
                ctx_.requestedTab = "Binary View";
            }
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu("Help")) {
            if (ImGui::MenuItem("Keyboard Shortcuts", "F1")) showHelp_ = true;
            if (ImGui::MenuItem("Command Palette", "Ctrl+K") &&
                ctx_.frameDebugSnapshot)
                openCommandPalette(*ctx_.frameDebugSnapshot);
            ImGui::Separator();
            ImGui::MenuItem("About", nullptr, &showAbout_);
            ImGui::EndMenu();
        }

        const ImVec2 menuPos = ImGui::GetWindowPos();
        const ImVec2 menuSize = ImGui::GetWindowSize();
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const float menusEndX = ImGui::GetCursorScreenPos().x;
        HWND mainHwnd = reinterpret_cast<HWND>(
            ImGui::GetMainViewport()->PlatformHandleRaw);
        const float captionW = 34.0f * k;
        const float captionStart = menuPos.x + menuSize.x - (mainHwnd ? captionW * 3.0f : 0.0f);
        const float captionH = (std::max)(1.0f, menuSize.y - 1.0f);
        const bool maximized = mainHwnd && ::IsZoomed(mainHwnd);

        const auto lifecycle = ctx_.debug.lifecycleSnapshot();
        const DbgSnapshot* debug = ctx_.frameDebugSnapshot;
        const char* state = lifecycle.busy
            ? (lifecycle.state == DbgLifecycleState::Stopping ? "STOPPING" : "STARTING")
            : debug && debug->cleanupOnly ? "CLEANUP"
            : debug && debug->state == DbgState::Paused ? "PAUSED"
            : debug && debug->state == DbgState::Running ? "RUNNING"
            : debug && debug->state == DbgState::Terminated ? "EXITED" : "DETACHED";
        const ImVec4 stateColor = lifecycle.busy || (debug && (debug->cleanupOnly || debug->state == DbgState::Paused))
            ? theme::col::warn() : debug && debug->state == DbgState::Running
                ? theme::col::good() : theme::col::secondaryText();
        const float capsuleH = captionH - 8.0f * k;
        const float stateW = ImGui::CalcTextSize(state).x + 32.0f * k;
        const float stateX = captionStart - stateW - 8.0f * k;
        const float documentW = (std::min)(300.0f * k,
            (std::max)(0.0f, stateX - menusEndX - 32.0f * k));
        float dragEnd = stateX - 8.0f * k;
        if (documentW >= 80.0f * k) {
            const float documentX = stateX - documentW - 8.0f * k;
            ImGui::SetCursorScreenPos(ImVec2(documentX, menuPos.y + 4.0f * k));
            renderDocumentStrip(documentW, capsuleH);
            dragEnd = documentX - 8.0f * k;
        }
        if (stateX >= menusEndX + 6.0f * k) {
            const ImVec2 at(stateX, menuPos.y + 4.0f * k);
            ImGui::SetCursorScreenPos(at);
            ImGui::InvisibleButton("##header_debug_state", ImVec2(stateW, capsuleH));
            ImVec4 fill = stateColor; fill.w = 0.10f;
            ImVec4 border = stateColor; border.w = 0.30f;
            dl->AddRectFilled(at, ImVec2(at.x + stateW, at.y + capsuleH), ImGui::GetColorU32(fill), capsuleH * 0.5f);
            dl->AddRect(at, ImVec2(at.x + stateW, at.y + capsuleH), ImGui::GetColorU32(border), capsuleH * 0.5f);
            dl->AddCircleFilled(ImVec2(at.x + 11.0f * k, at.y + capsuleH * 0.5f), 3.0f * k,
                ImGui::GetColorU32(stateColor));
            dl->AddText(ImVec2(at.x + 21.0f * k, at.y + (capsuleH - ImGui::GetTextLineHeight()) * 0.5f),
                ImGui::GetColorU32(stateColor), state);
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                ImGui::TextColored(stateColor, "%s", state);
                if (debug && !debug->lastEvent.empty()) ImGui::TextWrapped("%s", debug->lastEvent.c_str());
                if (!lifecycle.error.empty()) ImGui::TextWrapped("%s", lifecycle.error.c_str());
                ImGui::EndTooltip();
            }
        }
        // Search remains a compact, keyboard-addressable command when the title
        // row has room; Help and Ctrl+K always retain the complete investigation.
        if (dragEnd - menusEndX >= 105.0f * k) {
            const ImVec2 at(menusEndX + 8.0f * k, menuPos.y + 4.0f * k);
            ImGui::SetCursorScreenPos(at);
            if (ImGui::InvisibleButton("##global_search", ImVec2(78.0f * k, capsuleH), ImGuiButtonFlags_EnableNav) && debug)
                openCommandPalette(*debug);
            dl->AddText(ImVec2(at.x + 8.0f * k, at.y + (capsuleH - ImGui::GetTextLineHeight()) * 0.5f),
                ImGui::GetColorU32(theme::col::secondaryText()), "Search");
            ui::ItemTooltip("Search commands, addresses, functions and references (Ctrl+K).");
        }

        enum class CaptionGlyph { Minimize, Maximize, Close };
        auto captionButton = [&](const char* id, float x, CaptionGlyph glyph,
                                 const char* tip) {
            const ImVec2 a(x, menuPos.y);
            const ImVec2 b(x + captionW, menuPos.y + captionH);
            ImGui::SetCursorScreenPos(a);
            const bool clicked = ImGui::InvisibleButton(id, ImVec2(captionW, captionH));
            const bool hovered = ImGui::IsItemHovered();
            const bool held = ImGui::IsItemActive();
            if (hovered || held) {
                ImVec4 fill = glyph == CaptionGlyph::Close
                    ? theme::col::bad() : theme::col::accent();
                fill.w = glyph == CaptionGlyph::Close
                    ? (held ? 0.95f : 0.78f) : (held ? 0.25f : 0.14f);
                dl->AddRectFilled(a, b, ImGui::GetColorU32(fill));
            }

            const ImU32 ink = ImGui::GetColorU32(
                hovered && glyph == CaptionGlyph::Close
                    ? ImVec4(1, 1, 1, 1)
                    : ImGui::GetStyleColorVec4(ImGuiCol_Text));
            const float cx = (a.x + b.x) * 0.5f;
            const float cy = (a.y + b.y) * 0.5f;
            const float half = 6.0f * k;
            if (glyph == CaptionGlyph::Minimize) {
                dl->AddLine(ImVec2(cx - half, cy + 3.0f * k),
                            ImVec2(cx + half, cy + 3.0f * k), ink, 1.2f * k);
            } else if (glyph == CaptionGlyph::Close) {
                dl->AddLine(ImVec2(cx - half, cy - half),
                            ImVec2(cx + half, cy + half), ink, 1.2f * k);
                dl->AddLine(ImVec2(cx + half, cy - half),
                            ImVec2(cx - half, cy + half), ink, 1.2f * k);
            } else if (maximized) {
                dl->AddRect(ImVec2(cx - 4.0f * k, cy - 6.0f * k),
                            ImVec2(cx + 6.0f * k, cy + 4.0f * k), ink,
                            0.0f, 0, 1.1f * k);
                dl->AddRect(ImVec2(cx - 7.0f * k, cy - 3.0f * k),
                            ImVec2(cx + 3.0f * k, cy + 7.0f * k), ink,
                            0.0f, 0, 1.1f * k);
            } else {
                dl->AddRect(ImVec2(cx - half, cy - half),
                            ImVec2(cx + half, cy + half), ink,
                            0.0f, 0, 1.1f * k);
            }
            if (hovered && tip) ImGui::SetTooltip("%s", tip);
            return clicked;
        };

        if (mainHwnd) {
            if (captionButton("##caption_minimize", captionStart,
                              CaptionGlyph::Minimize, "Minimize"))
                ::ShowWindow(mainHwnd, SW_MINIMIZE);
            if (captionButton("##caption_maximize", captionStart + captionW,
                              CaptionGlyph::Maximize,
                              maximized ? "Restore" : "Maximize"))
                ::ShowWindow(mainHwnd, maximized ? SW_RESTORE : SW_MAXIMIZE);
            if (captionButton("##caption_close", captionStart + captionW * 2.0f,
                              CaptionGlyph::Close, "Close"))
                ::PostMessageW(mainHwnd, WM_CLOSE, 0, 0);

            titleDragMinX_ = menusEndX + (dragEnd - menusEndX >= 105.0f * k ? 94.0f : 8.0f) * k;
            titleDragMinY_ = menuPos.y;
            titleDragMaxX_ = dragEnd;
            titleDragMaxY_ = menuPos.y + captionH;
            titleDragRegionValid_ = titleDragMaxX_ > titleDragMinX_;
        }

        dl->AddLine(
            ImVec2(menuPos.x, menuPos.y + menuSize.y - 1.0f),
            ImVec2(menuPos.x + menuSize.x, menuPos.y + menuSize.y - 1.0f),
            ImGui::GetColorU32(theme::col::line()));
        ImGui::EndMainMenuBar();
    }
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);
}

void App::invalidateStaticUnpackSaveOwnership() {
    ++staticUnpackGeneration_;
    if (!staticUnpackGeneration_) ++staticUnpackGeneration_;
}

std::function<void(const ArtifactWriteResult&)> App::staticUnpackSaveCompletion(
        bool loadable, bool loadAfterSave, bool trusted, bool unknownPeType) {
    const auto document = ctx_.staticDocumentId();
    const auto generation = ctx_.staticImageGeneration();
    const auto revision = ctx_.staticBinary().imageRevision();
    const auto resultGeneration = staticUnpackGeneration_;
    const bool sourceMatches = document == staticUnpackSourceDocument_ &&
        generation == staticUnpackSourceImageGeneration_ &&
        ctx_.staticBinary().loaded() &&
        ctx_.staticBinary().path() == staticUnpackPopup_.sourcePath &&
        ctx_.staticBinary().contentHash() == staticUnpackPopup_.sourceHash &&
        revision == staticUnpackPopup_.sourceRevision;
    return [this, document, generation, revision, resultGeneration, sourceMatches,
            loadable, loadAfterSave, trusted, unknownPeType](const ArtifactWriteResult& saved) {
        if (!saved.success || !saved.warning.empty()) return;
        if (unknownPeType) ui::Toast(ui::ToastKind::Warn,
            "Saved raw recovery artifact; its PE file type could not be verified, so automatic analysis loading was skipped.");
        if (loadable) ui::Toast(ui::ToastKind::Warn, trusted
            ? "Saved reconstructed PE; entry validated, runtime startup unverified."
            : "Saved reconstructed PE for analysis; entry and runtime startup remain unverified.");
        // The disk save still succeeds when the user starts another recovery or
        // closes/reopens its dialog. Only the original result may auto-open or
        // retire that result after the asynchronous document load completes.
        if (!loadable || !loadAfterSave || !sourceMatches ||
            resultGeneration != staticUnpackGeneration_ ||
            ctx_.staticDocumentId() != document || ctx_.staticImageGeneration() != generation ||
            ctx_.staticBinary().imageRevision() != revision || ctx_.binaryLoadPending()) return;
        std::string path;
        if (utf8FromWide(saved.path.c_str(), path) && ctx_.beginBinaryLoadPath(path)) {
            ctx_.requestedTab = "Binary View";
            pendingDocumentLoadOwner_ = PendingDocumentLoadOwner::StaticUnpack;
            pendingStaticUnpackLoadGeneration_ = resultGeneration;
        } else ui::Toast(ui::ToastKind::Error, "Artifact saved, but its background load could not start.");
    };
}

bool App::saveStaticUnpackArtifact(int artifactKind, bool loadAfterSave) {
    const StaticUnpackResult& result = staticUnpackPopup_.result;
    const std::vector<uint8_t>* bytes = nullptr;
    const wchar_t* filter = nullptr;
    const wchar_t* extension = nullptr;
    std::string suffix;
    bool loadable = false;
    switch (artifactKind) {
        case 0: {
            if (result.diskImageReady && !result.image.empty()) bytes = &result.image;
            const PeArtifactType type = IdentifyPeArtifactType(result.image);
            loadable = type != PeArtifactType::Unknown;
            suffix = loadable ? (result.oepTrusted ? ".static-unpacked." : ".static-recovered-analysis.")
                              : ".static-recovered-raw.";
            suffix += PeArtifactExtension(type);
            filter = type == PeArtifactType::Library
                ? L"PE dynamic library\0*.dll\0All Files\0*.*\0"
                : type == PeArtifactType::Executable
                    ? L"PE executable\0*.exe\0All Files\0*.*\0"
                    : L"Raw recovery artifact\0*.bin\0All Files\0*.*\0";
            extension = type == PeArtifactType::Library ? L"dll" :
                        type == PeArtifactType::Executable ? L"exe" : L"bin";
            break;
        }
        case 1:
            if (!result.mappedImage.empty()) bytes = &result.mappedImage;
            suffix = ".static-unpacked-mapped.bin";
            filter = L"Mapped PE image\0*.bin\0All Files\0*.*\0";
            extension = L"bin";
            break;
        default:
            if (!result.rawArtifact.empty()) bytes = &result.rawArtifact;
            suffix = ".static-unpack-raw.bin";
            filter = L"Raw recovery artifact\0*.bin\0All Files\0*.*\0";
            extension = L"bin";
            break;
    }
    if (!bytes) {
        staticUnpackPopup_.error = "That recovery artifact is not available.";
        return false;
    }

    std::string base = staticUnpackPopup_.sourcePath;
    const size_t slash = base.find_last_of("/\\");
    if (slash != std::string::npos) base.erase(0, slash + 1);
    const size_t dot = base.find_last_of('.');
    if (dot != std::string::npos) base.resize(dot);
    if (base.empty()) base = "packed-image";

    const bool trusted = result.oepTrusted;
    const bool unknownPeType = artifactKind == 0 && !loadable;
    // Optionally build a carried ProjectState (comments, renames, bookmarks,
    // embedded UPX1 context, OEP bookmark, and provenance header) saved via
    // SaveProjectIfAbsentDetailed for the unpacked artifact's content hash.
    std::optional<ProjectState> carriedProject;
    if (artifactKind == 0 && loadable && staticUnpackPopup_.carryAnalystContext) {
        ProjectState st;
        uint64_t h = 1469598103934665603ull;
        for (uint8_t b : *bytes) { h ^= b; h *= 1099511628211ull; }
        h ^= bytes->size(); h *= 1099511628211ull;
        st.hash = h;
        st.arch = ArchName(ctx_.staticArch());
        st.engine = ctx_.staticEngine() == Engine::Zydis ? "Zydis" : "Capstone";
        const ProjectState& src = ctx_.staticProject();
        st.comments = src.comments;
        st.names = src.names;
        for (const auto& bm : src.bookmarks) {
            st.bookmarks.push_back({ bm.address, "[From packed] " + bm.label });
        }
        if (result.hasRecoveredContext) {
            for (const auto& it : result.recoveredContext.names)
                if (!it.text.empty()) st.names[it.va] = it.text;
            for (const auto& it : result.recoveredContext.comments)
                if (!it.text.empty()) st.comments[it.va] = it.text;
            for (const auto& it : result.recoveredContext.bookmarks)
                if (!it.text.empty()) st.bookmarks.push_back({ it.va, it.text });
        }
        const uint64_t oepVa = ctx_.staticBinary().imageBase() + result.entryRVA;
        st.bookmarks.push_back({ oepVa, "Original Entry Point (Unpacked)" });
        std::ostringstream notes;
        notes << "[Provenance:Unpack] source=" << staticUnpackPopup_.sourcePath
              << " | oep=0x" << std::hex << std::uppercase << oepVa << std::dec << "\n";
        if (result.hasRecoveredContext && !result.recoveredContext.notes.empty())
            notes << result.recoveredContext.notes << "\n";
        if (!src.notes.empty()) notes << src.notes;
        if (ProjectNotesFitPersistenceBudget(notes.str())) st.notes = notes.str();
        carriedProject = std::move(st);
    }

    auto innerCompletion = staticUnpackSaveCompletion(loadable, loadAfterSave, trusted, unknownPeType);
    std::string message;
    if (carriedProject) {
        if (ctx_.artifactWrites.pending()) {
            staticUnpackPopup_.error = "A file save is still pending; wait for its result.";
            return false;
        }
        std::wstring def;
        if (!wideFromUtf8(base + suffix, def)) def = L"unpacked.exe";
        std::vector<wchar_t> file(kDialogPathChars, L'\0');
        wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);
        OPENFILENAMEW ofn = {};
        ofn.lStructSize = sizeof(ofn);
        ofn.hwndOwner = ::GetActiveWindow();
        ofn.lpstrFilter = filter ? filter : L"All Files\0*.*\0";
        ofn.lpstrFile = file.data();
        ofn.nMaxFile = static_cast<DWORD>(file.size());
        ofn.lpstrDefExt = extension;
        ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (!GetSaveFileNameW(&ofn)) return false;
        const std::filesystem::path destination(file.data());
        std::string utf8Dest;
        if (utf8FromWide(file.data(), utf8Dest)) {
            carriedProject->binaryPath = utf8Dest;
            const size_t sl = utf8Dest.find_last_of("/\\");
            carriedProject->name = sl == std::string::npos ? utf8Dest : utf8Dest.substr(sl + 1);
        }
        const bool queued = ctx_.queueArtifactWrite(
            [destination, rawBytes = std::vector<uint8_t>(*bytes),
             report = result.report, carried = std::move(*carriedProject)] {
                auto written = WriteArtifactBytes(destination, rawBytes);
                if (written.success) {
                    auto repPath = destination;
                    repPath += pathFromUtf8(".static-unpack-report.txt");
                    auto repRes = WriteArtifactBytes(repPath, std::span<const uint8_t>(
                        reinterpret_cast<const uint8_t*>(report.data()), report.size()));
                    if (!repRes.success)
                        written.warning = "Artifact saved, but its report failed: " + repRes.error;
                    (void)SaveProjectIfAbsentDetailed(carried);
                }
                return written;
            }, message, std::move(innerCompletion));
        if (!queued && !message.empty()) staticUnpackPopup_.error = message;
        if (queued) ui::Toast(ui::ToastKind::Info, message);
        return queued;
    }

    const bool queued = ctx_.saveBytesFile(base + suffix, *bytes, message, filter, extension,
        std::move(innerCompletion),
        ".static-unpack-report.txt", result.report);
    if (!queued && !message.empty()) staticUnpackPopup_.error = message;
    if (queued) ui::Toast(ui::ToastKind::Info, message);
    return queued;
}

bool App::requestStaticUnpack(bool automatic) {
    // Both the one-click action and the configured recovery path validate the
    // current source here; a palette action may outlive its original menu frame.
    if (staticUnpackService_.pending()) {
        staticUnpackPopup_.error = "Static recovery is already active; wait for it to finish or cancel it.";
        return false;
    }
    const BinaryFile& source = ctx_.staticBinary();
    if (!staticUnpackPopup_.sourcePath.empty() &&
        (!source.loaded() || source.path() != staticUnpackPopup_.sourcePath ||
         source.contentHash() != staticUnpackPopup_.sourceHash ||
         source.imageRevision() != staticUnpackPopup_.sourceRevision)) {
        invalidateStaticUnpackSaveOwnership();
        staticUnpackPopup_.result = {};
        staticUnpackPopup_.sourcePath.clear();
        staticUnpackPopup_.sourceHash = 0;
        staticUnpackPopup_.sourceRevision = 0;
        staticUnpackPopup_.sourceWasDll = false;
        staticUnpackPopup_.oep[0] = '\0';
    }
    if (!source.loaded() || source.isMappedImage() || source.path().empty() ||
        source.bytes().size() > 512ull * 1024ull * 1024ull ||
        (source.format() != BinFormat::PE32 && source.format() != BinFormat::PE32Plus)) {
        staticUnpackPopup_.error = "Load a disk-layout PE32 or PE32+ image no larger than 512 MiB first.";
        return false;
    }
    if (hasEnabledProjectPatches(ctx_.staticProject())) {
        staticUnpackPopup_.error = "Save the patched binary and reopen it before unpacking; static recovery reads the identity-checked disk file.";
        return false;
    }

    StaticUnpackRequest request;
    // The worker opens and owns the input; never copy a potentially 512-MiB
    // BinaryFile vector on the render thread.
    request.inputPath = source.path();
    request.verifySourceIdentity = true;
    request.expectedSourceSize = source.bytes().size();
    request.expectedSourceHash = source.contentHash();
    request.options.strategy = automatic ? StaticUnpackStrategy::Auto
        : static_cast<StaticUnpackStrategy>(staticUnpackPopup_.strategy);
    request.options.rebuildDiskPe = automatic || staticUnpackPopup_.rebuildDiskPe;
    // Auto Unpack finishes in one pass: apply a uniquely recovered original
    // entry so the result is a complete, entry-validated image to work on,
    // rather than leaving an explicit "use candidate OEP" second step.
    request.options.autoApplyRecoveredOep = automatic;
    request.options.maxInputBytes = 512ull * 1024ull * 1024ull;
    request.options.maxOutputBytes = static_cast<size_t>(std::clamp(staticUnpackPopup_.maxOutputMiB, 16, 512)) * 1024ull * 1024ull;
    request.options.maxDictionaryBytes = static_cast<size_t>(std::clamp(staticUnpackPopup_.maxDictionaryMiB, 1, 64)) * 1024ull * 1024ull;
    request.options.runtimeImageBase = source.imageBase();
    request.options.hideToolSignatures = ctx_.stealthMode;
    if (!automatic && staticUnpackPopup_.oep[0]) {
        if (!parseHexU64(staticUnpackPopup_.oep, request.options.oepVA)) {
            staticUnpackPopup_.error = "The optional OEP must be a hexadecimal virtual address.";
            return false;
        }
        request.options.hasOep = true;
    }
    if (!staticUnpackService_.request(std::move(request))) {
        staticUnpackPopup_.error = "The static recovery request was rejected (a job is already active or a safety cap was exceeded).";
        return false;
    }

    if (automatic) {
        staticUnpackPopup_.strategy = static_cast<int>(StaticUnpackStrategy::Auto);
        staticUnpackPopup_.rebuildDiskPe = true;
        // A retained analyst entry belongs to the previous explicit recovery.
        // Automatic recovery must prove its own OEP, never inherit that trust.
        staticUnpackPopup_.oep[0] = '\0';
    }
    invalidateStaticUnpackSaveOwnership();
    staticUnpackSourceDocument_ = ctx_.staticDocumentId();
    staticUnpackSourceImageGeneration_ = ctx_.staticImageGeneration();
    staticUnpackPopup_.result = {};
    staticUnpackPopup_.error.clear();
    staticUnpackPopup_.sourcePath = source.path();
    staticUnpackPopup_.sourceHash = source.contentHash();
    staticUnpackPopup_.sourceRevision = source.imageRevision();
    staticUnpackPopup_.sourceWasDll = source.isDll();
    staticUnpackPopup_.closeAfterDocumentLoad = false;
    return true;
}

bool App::useStaticEntryCandidate() {
    const auto& recovery = staticUnpackPopup_.result.entryRecovery;
    if (staticUnpackService_.pending() || !staticUnpackPopup_.result.entryRecoveryAttempted ||
        recovery.cancelled || recovery.truncated || recovery.ambiguous ||
        recovery.candidates.size() != 1) {
        staticUnpackPopup_.error = "A single complete static entry candidate is required before reconstruction.";
        return false;
    }
    const BinaryFile& source = ctx_.staticBinary();
    if (!source.loaded() || source.path() != staticUnpackPopup_.sourcePath ||
        source.contentHash() != staticUnpackPopup_.sourceHash ||
        source.imageRevision() != staticUnpackPopup_.sourceRevision ||
        hasEnabledProjectPatches(ctx_.staticProject())) {
        staticUnpackPopup_.error = "The candidate belongs to a different or modified source image. Recover the current saved source again first.";
        return false;
    }
    const uint32_t entryRva = recovery.candidates.front().entryRva;
    if (source.imageBase() > UINT64_MAX - entryRva) {
        staticUnpackPopup_.error = "The candidate entry exceeds the source image address range.";
        return false;
    }
    formatHexU64(staticUnpackPopup_.oep, sizeof(staticUnpackPopup_.oep), source.imageBase() + entryRva);
    staticUnpackPopup_.strategy = static_cast<int>(staticUnpackPopup_.result.strategy);
    staticUnpackPopup_.rebuildDiskPe = true;
    return requestStaticUnpack();
}

void App::renderStaticUnpackPopup() {
    StaticUnpackResult completed;
    if (staticUnpackService_.tryTakeResult(completed)) {
        staticUnpackPopup_.result = std::move(completed);
        if (!staticUnpackPopup_.result.success) {
            staticUnpackPopup_.error = "Static recovery did not produce a complete disk-layout PE; inspect the retained artifacts and evidence below.";
        } else if (staticUnpackPopup_.result.diskImageReady &&
                   !staticUnpackPopup_.result.oepTrusted) {
            staticUnpackPopup_.error = "Sections were recovered and a disk-layout PE was reconstructed, but its entry point is not a verified unpacked OEP. Treat this artifact as analysis-only or provide a validated OEP.";
        } else {
            staticUnpackPopup_.error.clear();
        }
    }
    if (staticUnpackPopup_.open) {
        staticUnpackPopup_.open = false;
        invalidateStaticUnpackSaveOwnership();
        const uint64_t currentHash = ctx_.staticBinary().loaded() ? ctx_.staticBinary().contentHash() : 0;
        if (!staticUnpackService_.pending() && staticUnpackPopup_.sourceHash &&
            (currentHash != staticUnpackPopup_.sourceHash ||
             ctx_.staticBinary().path() != staticUnpackPopup_.sourcePath ||
             ctx_.staticBinary().imageRevision() != staticUnpackPopup_.sourceRevision)) {
            staticUnpackPopup_.result = {};
            staticUnpackPopup_.error.clear();
            staticUnpackPopup_.sourcePath.clear();
            staticUnpackPopup_.sourceHash = 0;
            staticUnpackPopup_.sourceRevision = 0;
            staticUnpackPopup_.sourceWasDll = false;
            staticUnpackPopup_.oep[0] = '\0';
        }
        ImGui::OpenPopup("Static Packed-PE Recovery");
    }

    prepareWorkbenchDialog(860.0f, 730.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Static Packed-PE Recovery", nullptr,
                                ImGuiWindowFlags_NoSavedSettings)) return;
    if (staticUnpackPopup_.closeAfterDocumentLoad) {
        staticUnpackPopup_.closeAfterDocumentLoad = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }

    const bool pending = staticUnpackService_.pending();
    const StaticUnpackProgress progress = staticUnpackService_.progress();
    ImGui::TextWrapped("Recover compressed PE sections without executing the sample. Automatic mode restores UPX images from their checksummed metadata (original header, imports, relocations, exports and resources), then validates VMProtect-style PACKER_INFO descriptors, then falls back to bounded embedded LZMA-alone recovery. All decode, dictionary, block, and output sizes are capped.");
    if (!staticUnpackPopup_.sourcePath.empty())
        ImGui::TextWrapped("Source: %s", staticUnpackPopup_.sourcePath.c_str());

    ImGui::BeginDisabled(pending);
    // Rows map to stored enum values; Upx was appended after ManualBlocks.
    const char* strategies[] = {
        "Automatic: UPX, PACKER_INFO, then LZMA-alone",
        "VMProtect PACKER_INFO only",
        "Embedded LZMA-alone only",
        "UPX only (restore the original PE)"
    };
    const StaticUnpackStrategy strategyValues[] = {
        StaticUnpackStrategy::Auto, StaticUnpackStrategy::VmprotectPackerInfo,
        StaticUnpackStrategy::EmbeddedLzmaAlone, StaticUnpackStrategy::Upx
    };
    int strategyRow = 0;
    for (int row = 0; row < IM_ARRAYSIZE(strategyValues); ++row)
        if (static_cast<int>(strategyValues[row]) == staticUnpackPopup_.strategy) strategyRow = row;
    ImGui::SetNextItemWidth(340.0f * theme::UiScale());
    if (ImGui::Combo("Recovery strategy", &strategyRow, strategies, IM_ARRAYSIZE(strategies)))
        staticUnpackPopup_.strategy = static_cast<int>(strategyValues[strategyRow]);
    ImGui::Checkbox("Reconstruct an aligned disk-layout PE", &staticUnpackPopup_.rebuildDiskPe);
    ImGui::InputInt("Maximum decompressed output (MiB)", &staticUnpackPopup_.maxOutputMiB, 64, 256);
    staticUnpackPopup_.maxOutputMiB = std::clamp(staticUnpackPopup_.maxOutputMiB, 16, 512);
    ImGui::InputInt("Maximum LZMA dictionary (MiB)", &staticUnpackPopup_.maxDictionaryMiB, 8, 32);
    staticUnpackPopup_.maxDictionaryMiB = std::clamp(staticUnpackPopup_.maxDictionaryMiB, 1, 64);
    ImGui::SetNextItemWidth(220.0f * theme::UiScale());
    ImGui::InputText("Optional OEP VA", staticUnpackPopup_.oep,
                     sizeof(staticUnpackPopup_.oep), ImGuiInputTextFlags_CharsHexadecimal);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("For a complete nested PE payload, use that payload's own preferred-base VA; the outer packer's base is not reused.");

    const bool hasPendingPatches =
        hasEnabledProjectPatches(ctx_.staticProject());
    const bool sourceReady = ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
        !ctx_.staticBinary().path().empty() &&
        !hasPendingPatches &&
        ctx_.staticBinary().bytes().size() <= 512ull * 1024ull * 1024ull &&
        (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus);
    ImGui::BeginDisabled(!sourceReady);
    if (ImGui::Button("Recover statically", ImVec2(170.0f * theme::UiScale(), 0)))
        requestStaticUnpack();
    ImGui::EndDisabled();
    ImGui::EndDisabled();
    if (!sourceReady && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        if (hasPendingPatches)
            ImGui::SetTooltip("Static recovery reads an identity-checked disk file. Save the patched binary and reopen it first so in-memory patches cannot be silently ignored.");
        else
            ImGui::SetTooltip("Load a disk-layout PE32 or PE32+ image no larger than 512 MiB first.");
    }

    if (pending) {
        ImGui::SameLine();
        if (ImGui::Button("Cancel static recovery")) staticUnpackService_.cancel();
        ImGui::SeparatorText("Worker progress");
        ImGui::Text("%s | block %u/%u | output %llu bytes",
                    StaticUnpackPhaseName(progress.phase), progress.blockIndex,
                    progress.blockCount, static_cast<unsigned long long>(progress.outputBytes));
        const float fraction = progress.total
            ? std::clamp(static_cast<float>(progress.current) / static_cast<float>(progress.total), 0.0f, 1.0f)
            : 0.0f;
        ImGui::ProgressBar(fraction, ImVec2(-1, 0));
    }

    if (!staticUnpackPopup_.error.empty())
        ImGui::TextColored(theme::col::warn(), "%s", staticUnpackPopup_.error.c_str());

    const StaticUnpackResult& result = staticUnpackPopup_.result;
    if (!result.report.empty() || !result.blocks.empty()) {
        ImGui::SeparatorText("Recovery result");
        const ImVec4 resultColor = result.success &&
                                   (!result.diskImageReady || result.oepTrusted)
                                       ? theme::col::good()
                                       : (result.success || result.decoded)
                                           ? theme::col::warn()
                                           : theme::col::bad();
        if (result.strategy == StaticUnpackStrategy::Upx) {
            // UPX has no PACKER_INFO descriptor or block plan; report its own evidence.
            uint64_t headerOffset = 0;
            for (const auto& evidence : result.probe.evidence)
                if (evidence.code == "upx-pack-header") headerOffset = evidence.fileOffset;
            ImGui::TextColored(resultColor, "%s | confidence %.0f%% | %s",
                               StaticUnpackStrategyName(result.strategy), result.confidence * 100.0f,
                               result.success ? "original PE restored" : "not restored");
            ImGui::Text("Pack header file offset 0x%llX | restored disk image %zu bytes",
                        static_cast<unsigned long long>(headerOffset), result.image.size());
        } else {
            ImGui::TextColored(resultColor, "%s | confidence %.0f%% | %zu block(s)",
                               StaticUnpackStrategyName(result.strategy), result.confidence * 100.0f,
                               result.blocks.size());
            ImGui::Text("Descriptor file offset 0x%llX | mapped %zu bytes | disk artifact %zu bytes",
                        static_cast<unsigned long long>(result.probe.packerInfoOffset),
                        result.mappedImage.size(), result.image.size());
        }
        if (result.diskImageReady) {
            ImGui::TextColored(theme::col::warn(),
                               "Entry RVA 0x%08X | %s / runtime unverified", result.entryRVA,
                               result.oepTrusted ? "Entry validated" : "Entry unverified");
            ImGui::TextWrapped("Static recovery has not verified startup, TLS callbacks, or protected loader initialization.");
            if (!result.oepAssessment.empty())
                ImGui::TextWrapped("%s", result.oepAssessment.c_str());
        }

        if (result.entryRecoveryAttempted || !result.entryRecovery.diagnostics.empty()) {
            ImGui::SeparatorText("Static entry candidate");
            const auto& recovery = result.entryRecovery;
            if (recovery.candidates.size() == 1 && !recovery.cancelled && !recovery.truncated && !recovery.ambiguous) {
                const auto& candidate = recovery.candidates.front();
                ImGui::Text("Candidate RVA 0x%08X | confidence %.0f%%", candidate.entryRva, candidate.confidence * 100.0f);
                ImGui::TextWrapped("%s", candidate.evidence.c_str());
                ImGui::TextWrapped("Using this candidate reconstructs a separate PE with the selected entry. Startup and loader initialization remain unverified.");
                const bool sameSource = ctx_.staticBinary().loaded() &&
                    ctx_.staticBinary().path() == staticUnpackPopup_.sourcePath &&
                    ctx_.staticBinary().contentHash() == staticUnpackPopup_.sourceHash &&
                    ctx_.staticBinary().imageRevision() == staticUnpackPopup_.sourceRevision &&
                    !hasEnabledProjectPatches(ctx_.staticProject());
                ImGui::BeginDisabled(pending || !sameSource);
                if (ImGui::Button("Use candidate OEP for reconstruction")) useStaticEntryCandidate();
                ImGui::EndDisabled();
            } else {
                ImGui::TextWrapped("%s", recovery.ambiguous ? "Multiple supported entries were found; no candidate was selected."
                    : recovery.truncated ? "Entry analysis was incomplete; no candidate was selected."
                    : "No unique supported entry candidate is available.");
            }
            for (const auto& diagnostic : recovery.diagnostics)
                ImGui::TextWrapped("%s", diagnostic.c_str());
        }

        if (!result.blocks.empty() && ImGui::BeginTable("##static_blocks", 8,
                ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerV |
                ImGuiTableFlags_ScrollY | ImGuiTableFlags_SizingFixedFit,
                ImVec2(0, 150.0f * theme::UiScale()))) {
            ImGui::TableSetupColumn("#");
            ImGui::TableSetupColumn("Source RVA");
            ImGui::TableSetupColumn("Destination RVA");
            ImGui::TableSetupColumn("Packed");
            ImGui::TableSetupColumn("Output");
            ImGui::TableSetupColumn("Codec");
            ImGui::TableSetupColumn("Confidence");
            ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            for (size_t i = 0; i < result.blocks.size(); ++i) {
                const StaticUnpackBlock& block = result.blocks[i];
                ImGui::TableNextRow();
                ImGui::TableSetColumnIndex(0); ImGui::Text("%zu", i + 1);
                ImGui::TableSetColumnIndex(1); ImGui::Text("%08X", block.sourceRVA);
                ImGui::TableSetColumnIndex(2); ImGui::Text("%08X", block.destinationRVA);
                ImGui::TableSetColumnIndex(3); ImGui::Text("%llu", static_cast<unsigned long long>(block.compressedSize));
                ImGui::TableSetColumnIndex(4); ImGui::Text("%llu", static_cast<unsigned long long>(block.outputSize));
                ImGui::TableSetColumnIndex(5); ImGui::TextUnformatted(StaticUnpackCodecName(block.codec));
                ImGui::TableSetColumnIndex(6); ImGui::Text("%.0f%%", block.confidence * 100.0f);
                ImGui::TableSetColumnIndex(7); ImGui::TextUnformatted(block.status.c_str());
                if (ImGui::IsItemHovered() && !block.evidence.empty())
                    ImGui::SetTooltip("%s", block.evidence.c_str());
            }
            ImGui::EndTable();
        }

        if (ImGui::BeginChild("##static_evidence", ImVec2(0, 125.0f * theme::UiScale()),
                              ImGuiChildFlags_Borders)) {
            ImGui::PushTextWrapPos(0.0f); // long restoration summaries wrap instead of clipping
            for (const StaticUnpackEvidence& evidence : result.probe.evidence) {
                ImGui::Bullet();
                ImGui::TextWrapped("[%3.0f%%] %s: %s (file +0x%llX)", evidence.confidence * 100.0f,
                                   evidence.code.c_str(), evidence.detail.c_str(),
                                   static_cast<unsigned long long>(evidence.fileOffset));
            }
            for (const StaticUnpackIssue& issue : result.issues) {
                const ImVec4 color = issue.severity == StaticUnpackSeverity::Error ? theme::col::bad() :
                                     issue.severity == StaticUnpackSeverity::Warning ? theme::col::warn() :
                                     theme::col::muted();
                ImGui::PushStyleColor(ImGuiCol_Text, color);
                ImGui::TextWrapped("%s: %s", issue.code.c_str(), issue.message.c_str());
                ImGui::PopStyleColor();
            }
            ImGui::PopTextWrapPos();
        }
        ImGui::EndChild();

        if (result.diskImageReady && !result.image.empty()) {
            ImGui::Checkbox("Carry analyst comments, renames, bookmarks & provenance to unpacked project",
                            &staticUnpackPopup_.carryAnalystContext);
            if (result.hasRecoveredContext) {
                ImGui::SameLine();
                ImGui::TextColored(theme::col::good(), "(embedded UPX1 context found)");
            }
            ImGui::Checkbox("Load saved PE into analysis", &staticUnpackPopup_.loadAfterSave);
            const char* saveLabel = result.oepTrusted
                ? "Save reconstructed PE + report"
                : "Save analysis PE (entry unverified) + report";
            if (ImGui::Button(saveLabel))
                saveStaticUnpackArtifact(0, staticUnpackPopup_.loadAfterSave);
            ImGui::SameLine();
        }
        if (!result.mappedImage.empty()) {
            if (ImGui::Button("Save mapped image + report")) saveStaticUnpackArtifact(1, false);
            ImGui::SameLine();
        }
        if (!result.rawArtifact.empty() && ImGui::Button("Save raw artifact + report"))
            saveStaticUnpackArtifact(2, false);

        if (ImGui::CollapsingHeader("Full static-unpack report")) {
            ImGui::BeginChild("##static_report", ImVec2(0, 150.0f * theme::UiScale()), ImGuiChildFlags_Borders);
            ImGui::TextUnformatted(result.report.c_str());
            ImGui::EndChild();
        }

        if (!pending && !result.cancelled) {
            ImGui::SeparatorText("Further recovery");
            ImGui::TextWrapped("If compression, encryption or virtualization remains unresolved, review the adaptive live unpacker. Opening it does not launch the target.");
            const bool sameSource = ctx_.staticBinary().loaded() &&
                ctx_.staticBinary().path() == staticUnpackPopup_.sourcePath &&
                ctx_.staticBinary().contentHash() == staticUnpackPopup_.sourceHash &&
                ctx_.staticBinary().imageRevision() == staticUnpackPopup_.sourceRevision &&
                !hasEnabledProjectPatches(ctx_.staticProject());
            const bool canContinue = sameSource && ctx_.binaryLaunchable();
            ImGui::BeginDisabled(!canContinue);
            if (ImGui::Button("Review Adaptive Unpack...")) {
                invalidateStaticUnpackSaveOwnership();
                unpackPopup_.open = true;
                ImGui::CloseCurrentPopup();
            }
            ImGui::EndDisabled();
            if (!canContinue && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Keep the original unpatched source active. Adaptive Unpack requires a launchable x86/x64 PE executable with a matching decoder.");
        }
    }

    ImGui::Separator();
    ImGui::BeginDisabled(pending);
    if (ImGui::Button("Close")) {
        invalidateStaticUnpackSaveOwnership();
        staticUnpackPopup_.result = {};
        staticUnpackPopup_.error.clear();
        staticUnpackPopup_.sourcePath.clear();
        staticUnpackPopup_.sourceHash = 0;
        staticUnpackPopup_.sourceRevision = 0;
        staticUnpackPopup_.sourceWasDll = false;
        staticUnpackPopup_.oep[0] = '\0';
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndDisabled();
    ImGui::EndPopup();
}

void App::runRepackBuild() {
    repackPopup_.result = {};
    repackPopup_.smokeResult = {};
    repackPopup_.error.clear();

    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        repackPopup_.error = "Load an on-disk PE32 or PE32+ executable before repacking.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return;
    }
    if (ctx_.staticProject().patchRecoveryPending) {
        repackPopup_.error = "Repack blocked: resolve saved-patch recovery in Patches first.";
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return;
    }
    std::string prepErr;
    if (binaryView_ && !binaryView_->prepareDocumentTransition(
            ctx_, ctx_.staticDocumentId(), false, prepErr)) {
        repackPopup_.error = prepErr;
        ui::Toast(ui::ToastKind::Error, prepErr);
        return;
    }

    const ProjectState& proj = ctx_.staticProject();
    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        repackPopup_.error = std::string("Patch composition failed: ") + PatchSetImageErrorText(activeBuilt.error);
        if (activeBuilt.failedPatch != std::numeric_limits<size_t>::max())
            repackPopup_.error += " at patch #" + std::to_string(activeBuilt.failedPatch + 1);
        ui::Toast(ui::ToastKind::Error, repackPopup_.error);
        return;
    }

    // Reconstruct canonical pristine baseline bytes by restoring validated original spans in reverse order.
    std::vector<uint8_t> pristineBytes = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineBytes.size() &&
            p.orig.size() <= pristineBytes.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineBytes.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }

    const auto& meta = ctx_.staticRuntimeMetadata();
    const auto& packer = meta.packer;
    PeRepackOptions opt;
    opt.mode = repackPopup_.sourceMode == 1
        ? PeRepackSourceMode::PristineBaseline
        : PeRepackSourceMode::ActivePatched;
    opt.strategy = repackPopup_.strategy == 1
        ? PeRepackStrategy::UpxContainer
        : (repackPopup_.strategy == 2 ? PeRepackStrategy::InPlaceChecksumRepair : PeRepackStrategy::Auto);
    opt.stripInvalidatedAuthenticode = repackPopup_.stripInvalidatedAuthenticode;
    opt.embedContext = repackPopup_.carryContext;
    opt.sourceAlreadyPacked = packer.applicable && packer.verdict == PackerVerdict::Packed;
    opt.sourceHasResidualProtector = std::any_of(
        packer.evidence.begin(), packer.evidence.end(),
        [](const PackerEvidence& ev) { return ev.code == "residual-protector-sections"; });
    opt.sourceEntryUnverified =
        bin.path().find(".static-recovered-analysis.") != std::string::npos ||
        proj.notes.find("entry unverified") != std::string::npos ||
        proj.notes.find("Entry unverified") != std::string::npos;
    if (!packer.summary.empty() && opt.sourceAlreadyPacked)
        opt.sourcePackerSummary = packer.summary;
    else if (meta.runtime.wrapperLikely && !meta.runtime.wrapperRuntime.empty())
        opt.sourcePackerSummary = meta.runtime.wrapperRuntime;

    std::vector<uint8_t> parentPackedBytes;
    const std::string parentPackedPath = ctx_.findOriginalPackedExecutable();
    if (!parentPackedPath.empty()) {
        std::error_code ec;
        const auto p = pathFromUtf8(parentPackedPath);
        const auto sz = std::filesystem::file_size(p, ec);
        if (!ec && sz > 0x100 && sz <= 64ull * 1024ull * 1024ull) {
            std::ifstream in(p, std::ios::binary);
            if (in) {
                parentPackedBytes.resize(static_cast<size_t>(sz));
                if (in.read(reinterpret_cast<char*>(parentPackedBytes.data()), static_cast<std::streamsize>(sz)))
                    opt.parentPackedPe = std::span<const uint8_t>(parentPackedBytes);
            }
        }
    }

    if (opt.embedContext) {
        opt.context.sourceName = proj.name.empty() ? bin.path() : proj.name;
        opt.context.sourceHash = bin.contentHash();
        for (const auto& [va, name] : proj.names) opt.context.names.push_back({ va, name });
        for (const auto& [va, cmt]  : proj.comments) opt.context.comments.push_back({ va, cmt });
        for (const auto& bm         : proj.bookmarks) opt.context.bookmarks.push_back({ bm.address, bm.label });
        opt.context.notes = proj.notes;
    }

    repackPopup_.result = BuildRepackedUpxPe(activeBuilt.image, pristineBytes, opt);
    if (meta.runtime.wrapperLikely && !meta.runtime.wrapperRuntime.empty() && repackPopup_.result.ok) {
        repackPopup_.result.warnings.push_back(
            "Source image appears to be a " + meta.runtime.wrapperRuntime +
            " runtime wrapper; verify self-extraction or embedded runtime paths after repacking.");
    }
    repackPopup_.sourceDocument = ctx_.staticDocumentId();
    repackPopup_.sourceImageGeneration = ctx_.staticImageGeneration();
    repackPopup_.sourceImageRevision = bin.imageRevision();
    if (!repackPopup_.result.ok) {
        repackPopup_.error = repackPopup_.result.error;
        ui::Toast(ui::ToastKind::Error, "Repack failed: " + repackPopup_.error);
    } else if (!repackPopup_.result.warnings.empty()) {
        ui::Toast(ui::ToastKind::Warn,
            "Repacked with " + std::to_string(repackPopup_.result.warnings.size()) +
            " warning(s): " + repackPopup_.result.warnings.front());
    } else {
        ui::Toast(ui::ToastKind::Success,
            "Repack verified (100% byte-identical round-trip, " +
            std::to_string(repackPopup_.result.appliedPatchByteCount) + " patched byte(s)).");
    }
}

bool App::saveRepackedArtifact(bool loadAfterSave, bool launchUnderDebugger) {
    if (!repackPopup_.result.ok || repackPopup_.result.packedPe.empty()) {
        repackPopup_.error = "Run Repack & Verify Round-Trip first.";
        return false;
    }
    if (ctx_.artifactWrites.pending()) {
        repackPopup_.error = "A file save is still pending; wait for its result.";
        return false;
    }

    const BinaryFile& bin = ctx_.staticBinary();
    std::string base = bin.path();
    const size_t slash = base.find_last_of("/\\");
    if (slash != std::string::npos) base.erase(0, slash + 1);
    const size_t dot = base.find_last_of('.');
    if (dot != std::string::npos) base.resize(dot);
    if (base.empty()) base = "repacked-image";
    const std::string defaultName = base + ".repacked.exe";

    std::wstring def;
    if (!wideFromUtf8(defaultName, def)) def = L"repacked.exe";
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ::GetActiveWindow();
    ofn.lpstrFilter = L"PE executable (*.exe)\0*.exe\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = L"exe";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return false;

    const std::filesystem::path destination(file.data());
    std::string utf8Dest;
    if (!utf8FromWide(file.data(), utf8Dest)) {
        repackPopup_.error = "Could not encode the selected save path as UTF-8.";
        return false;
    }

    const std::vector<std::string> repackWarnings = repackPopup_.result.warnings;
    std::optional<ProjectState> carriedProject;
    if (repackPopup_.carryContext || !repackWarnings.empty()) {
        ProjectState st;
        const auto& bytes = repackPopup_.result.packedPe;
        uint64_t h = 1469598103934665603ull;
        for (uint8_t b : bytes) { h ^= b; h *= 1099511628211ull; }
        h ^= bytes.size(); h *= 1099511628211ull;
        st.hash = h;
        st.binaryPath = utf8Dest;
        const size_t sl = utf8Dest.find_last_of("/\\");
        st.name = sl == std::string::npos ? utf8Dest : utf8Dest.substr(sl + 1);
        st.arch = repackPopup_.result.is64 ? "x64" : "x86";
        st.engine = ctx_.staticEngine() == Engine::Zydis ? "Zydis" : "Capstone";
        const ProjectState& src = ctx_.staticProject();
        if (repackPopup_.carryContext) {
            st.comments = src.comments;
            st.names = src.names;
            st.bookmarks = src.bookmarks;
        }
        const uint64_t stubVa = repackPopup_.result.imageBase + repackPopup_.result.stubEntryRva;
        st.bookmarks.push_back({ stubVa, "Repacked UPX1 Loader Stub" });
        std::ostringstream notes;
        notes << "[Provenance:Repack] parent=" << bin.path()
              << " | oep_rva=0x" << std::hex << std::uppercase << repackPopup_.result.originalEntryRva
              << " | stub_rva=0x" << repackPopup_.result.stubEntryRva << std::dec
              << " | patch_bytes=" << repackPopup_.result.appliedPatchByteCount
              << " | roundtrip=" << (repackPopup_.result.roundTripVerified ? "verified" : "unverified") << "\n";
        for (const auto& w : repackWarnings)
            notes << "[Provenance:RepackWarning] " << w << "\n";
        if (repackPopup_.carryContext && !src.notes.empty()) notes << src.notes;
        if (ProjectNotesFitPersistenceBudget(notes.str())) st.notes = notes.str();
        carriedProject = std::move(st);
    }

    std::string message;
    const bool queued = ctx_.queueArtifactWrite(
        [destination, bytes = repackPopup_.result.packedPe, carried = std::move(carriedProject)] {
            auto written = WriteArtifactBytes(destination, bytes);
            if (written.success && carried) (void)SaveProjectIfAbsentDetailed(*carried);
            return written;
        },
        message,
        [this, loadAfterSave, launchUnderDebugger, repackWarnings](const ArtifactWriteResult& saved) {
            if (!saved.success) return;
            if (!repackWarnings.empty()) {
                ui::Toast(ui::ToastKind::Warn,
                    "Saved repacked PE with " + std::to_string(repackWarnings.size()) +
                    " warning(s): " + repackWarnings.front());
            }
            std::string path;
            if (!utf8FromWide(saved.path.c_str(), path)) return;
            if (loadAfterSave && !ctx_.binaryLoadPending()) {
                if (ctx_.beginBinaryLoadPath(path)) ctx_.requestedTab = "Binary View";
            }
            if (launchUnderDebugger && !ctx_.debug.snapshot().attached() && !ctx_.debug.lifecycleSnapshot().busy) {
                DbgLaunchRequest req;
                req.executable = path;
                req.breakAtEntry = true;
                std::string launchErr;
                if (!ctx_.requestDebugLaunch(std::move(req), launchErr))
                    ui::Toast(ui::ToastKind::Warn, "Repacked PE saved, but debugger launch failed: " + launchErr);
            }
        });
    if (!queued && !message.empty()) repackPopup_.error = message;
    if (queued) {
        if (!repackWarnings.empty()) {
            ui::Toast(ui::ToastKind::Warn,
                message + " (" + std::to_string(repackWarnings.size()) + " repack warning(s) apply)");
        } else {
            ui::Toast(ui::ToastKind::Info, message);
        }
        ImGui::CloseCurrentPopup();
    }
    return queued;
}

bool App::saveUntouchedPristineBaseline() {
    repackPopup_.error.clear();
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage()) {
        repackPopup_.error = "Load an on-disk binary first.";
        return false;
    }
    if (ctx_.artifactWrites.pending()) {
        repackPopup_.error = "A file save is still pending; wait for its result.";
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        repackPopup_.error = "Resolve saved-patch recovery in Patches first.";
        return false;
    }
    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        repackPopup_.error = std::string("Could not reconstruct baseline: ") + PatchSetImageErrorText(activeBuilt.error);
        return false;
    }
    std::vector<uint8_t> pristineBytes = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineBytes.size() &&
            p.orig.size() <= pristineBytes.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineBytes.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }

    std::wstring def;
    if (!wideFromUtf8(bin.path(), def)) def = L"pristine-baseline.exe";
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    wcsncpy_s(file.data(), file.size(), def.c_str(), _TRUNCATE);

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ::GetActiveWindow();
    ofn.lpstrFilter = L"PE executable (*.exe)\0*.exe\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.lpstrDefExt = L"exe";
    ofn.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
    if (!GetSaveFileNameW(&ofn)) return false;

    const std::filesystem::path destination(file.data());
    std::string message;
    const bool queued = ctx_.queueArtifactWrite(
        [destination, bytes = std::move(pristineBytes)] {
            return WriteArtifactBytes(destination, bytes);
        },
        message,
        [](const ArtifactWriteResult& saved) {
            if (saved.success) {
                ui::Toast(ui::ToastKind::Success,
                    "Restored untouched pristine baseline executable (original signature & checksum intact).");
            }
        });
    if (!queued && !message.empty()) repackPopup_.error = message;
    return queued;
}

void App::openPassiveDumpForCurrentTarget() {
    if (passiveDumpService_.busy()) {
        ui::Toast(ui::ToastKind::Warn, "Passive Process Dump is already running.");
        return;
    }
    std::string targetExe = ctx_.findOriginalPackedExecutable();
    if (targetExe.empty()) targetExe = ctx_.staticBinary().path();
    if (!targetExe.empty()) {
        strncpy_s(passiveDumpPopup_.launchPath, targetExe.c_str(), _TRUNCATE);
        const size_t slash = targetExe.find_last_of("/\\");
        if (slash != std::string::npos) {
            const std::string dir = targetExe.substr(0, slash);
            strncpy_s(passiveDumpPopup_.workingDirectory, dir.c_str(), _TRUNCATE);
        }
        passiveDumpPopup_.requestLaunchMode = true;
    }
    passiveDumpPopup_.open = true;
    ImGui::CloseCurrentPopup();
}

bool App::compileActiveVirtualPatchRules(std::vector<VirtualPatchRule>& outRules, std::string& outErr) {
    outRules.clear();
    outErr.clear();
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        outErr = "Load an on-disk PE32 or PE32+ executable first.";
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        outErr = "Resolve saved-patch recovery in Patches first.";
        return false;
    }
    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        outErr = std::string("Patch composition failed: ") + PatchSetImageErrorText(activeBuilt.error);
        return false;
    }
    std::vector<uint8_t> pristineBytes = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineBytes.size() &&
            p.orig.size() <= pristineBytes.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineBytes.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }

    std::vector<VirtualPatchInputRange> inputRanges;
    inputRanges.reserve(proj.patches.size());
    for (const auto& p : proj.patches) {
        bool enabled = true;
        if (p.patchSetId) {
            for (const auto& s : proj.patchSets)
                if (s.id == p.patchSetId) { enabled = s.enabled; break; }
        }
        if (!enabled) continue;
        const size_t len = (std::max)(p.orig.size(), p.bytes.size());
        if (len > 0) inputRanges.push_back({ p.address, static_cast<uint32_t>(len) });
    }

    std::vector<PeRepackPatchSpan> spans = BuildInstructionAlignedPatchSpans(
        bin, activeBuilt.image, pristineBytes, inputRanges, ctx_.staticDisassembler());
    if (spans.empty()) {
        PeRepackOptions probeOpt;
        probeOpt.mode = PeRepackSourceMode::ActivePatched;
        probeOpt.strategy = PeRepackStrategy::InPlaceChecksumRepair;
        probeOpt.embedContext = false;
        PeRepackResult probe = BuildRepackedUpxPe(activeBuilt.image, pristineBytes, probeOpt);
        if (!probe.ok) {
            outErr = probe.error;
            return false;
        }
        spans = std::move(probe.mappedPatchSpans);
    }
    if (spans.empty()) {
        outErr = "No enabled byte patches exist in mapped virtual sections to compile into DR virtual patch rules.";
        return false;
    }
    if (spans.size() > kDirectSyscallMaxDrSlots) {
        outErr = "Zero-byte hardware DR virtual patching supports up to 4 concurrent patch spans (DR0-DR3), but " +
                 std::to_string(spans.size()) +
                 " distinct spans are enabled. Disable extra patch sets or merge nearby patches into <= 4 spans.";
        return false;
    }

    const bool is64 = bin.is64Bit();
    for (const auto& sp : spans) {
        VirtualPatchRule rule;
        std::string reason;
        if (!CompileVirtualPatchRule(sp.rva, sp.origBytes, sp.patchedBytes, is64, rule, &reason)) {
            char rvaBuf[32]{};
            std::snprintf(rvaBuf, sizeof(rvaBuf), "0x%X", sp.rva);
            outErr = std::string("Patch at RVA ") + rvaBuf + " cannot run zero-byte via DR0-DR3: " + reason;
            outRules.clear();
            return false;
        }
        outRules.push_back(std::move(rule));
    }
    return true;
}

namespace {

bool processHasThreadHiddenFromDebugger(uint32_t pid) noexcept {
    if (!pid) return false;
    using NtQueryInfoThreadFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    static const auto queryThread = reinterpret_cast<NtQueryInfoThreadFn>(
        ::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationThread"));
    if (!queryThread) return false;

    const HANDLE snap = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    if (snap == INVALID_HANDLE_VALUE) return false;

    THREADENTRY32 te{};
    te.dwSize = sizeof(te);
    bool anyHidden = false;
    if (::Thread32First(snap, &te)) {
        do {
            if (te.dwSize >= FIELD_OFFSET(THREADENTRY32, th32OwnerProcessID) + sizeof(DWORD) &&
                te.th32OwnerProcessID == pid) {
                if (const HANDLE th = ::OpenThread(THREAD_QUERY_INFORMATION, FALSE, te.th32ThreadID)) {
                    uint8_t hidden = 0;
                    ULONG retLen = 0;
                    if (queryThread(th, 17u /*ThreadHideFromDebugger*/,
                                    &hidden, sizeof(hidden), &retLen) >= 0 &&
                        hidden != 0) {
                        anyHidden = true;
                    }
                    ::CloseHandle(th);
                    if (anyHidden) break;
                }
            }
            te.dwSize = sizeof(te);
        } while (::Thread32Next(snap, &te));
    }
    ::CloseHandle(snap);
    return anyHidden;
}

void terminateExactProcessByCreationTime(uint32_t pid, uint64_t expectedCreationTime100ns) noexcept {
    if (!pid || !expectedCreationTime100ns) return;
    const HANDLE hp = ::OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!hp) return;
    FILETIME createFt{}, exitFt{}, kernelFt{}, userFt{};
    if (::GetProcessTimes(hp, &createFt, &exitFt, &kernelFt, &userFt)) {
        const uint64_t actualCreate =
            (static_cast<uint64_t>(createFt.dwHighDateTime) << 32) |
            static_cast<uint64_t>(createFt.dwLowDateTime);
        if (actualCreate == expectedCreationTime100ns) {
            (void)::TerminateProcess(hp, 0);
        }
    }
    ::CloseHandle(hp);
}

AntiDebugPolicy buildZeroByteDrStealthPolicy(Debugger& dbg, std::vector<VirtualPatchRule> rules) {
    const AntiDebugPolicy prev = dbg.antiDebugPolicy();
    AntiDebugPolicy pol = RecommendedAntiDebugPolicy();
    pol.pinnedDirectSyscallRvas = prev.pinnedDirectSyscallRvas;
    pol.virtualPatchRules = std::move(rules);
    return pol;
}

} // namespace

bool App::launchUntouchedWithZeroByteDrPatches(bool immediateAttach) {
    repackPopup_.error.clear();
    if (ctx_.debug.snapshot().attached() || ctx_.debug.lifecycleSnapshot().busy) {
        repackPopup_.error = "Detach or finish the current debug session before launching Zero-Byte DR Virtual Patching.";
        return false;
    }
    std::string prepErr;
    if (binaryView_ && !binaryView_->prepareDocumentTransition(
            ctx_, ctx_.staticDocumentId(), false, prepErr)) {
        repackPopup_.error = prepErr;
        return false;
    }

    std::vector<VirtualPatchRule> rules;
    if (!compileActiveVirtualPatchRules(rules, repackPopup_.error))
        return false;

    const BinaryFile& bin = ctx_.staticBinary();
    const ProjectState& proj = ctx_.staticProject();
    std::string targetExe = ctx_.findOriginalPackedExecutable();
    const bool usingPackedSibling = !targetExe.empty();
    if (targetExe.empty()) targetExe = bin.path();
    if (targetExe.empty()) {
        repackPopup_.error = "Target executable path is empty.";
        return false;
    }

    // Verify that the on-disk target was not previously overwritten with patched bytes!
    if (!usingPackedSibling) {
        std::ifstream diskIn(pathFromUtf8(targetExe), std::ios::binary);
        if (diskIn) {
            bool diskHasPatchedBytes = false;
            for (const auto& p : proj.patches) {
                if (p.orig.empty() || p.orig == p.bytes) continue;
                uint64_t off = 0;
                if (bin.vaToOffset(p.address, off)) {
                    std::vector<uint8_t> cur(p.orig.size(), 0);
                    diskIn.seekg(static_cast<std::streamoff>(off));
                    if (diskIn.read(reinterpret_cast<char*>(cur.data()), static_cast<std::streamsize>(cur.size())) &&
                        cur != p.orig) {
                        diskHasPatchedBytes = true;
                        break;
                    }
                }
            }
            if (diskHasPatchedBytes) {
                repackPopup_.error =
                    "On-disk executable already contains modified bytes, which triggers protector 'File corrupted!' checks. Click 'Restore Untouched Baseline to Disk...' first, then launch Zero-Byte DR Virtual Patching.";
                ui::Toast(ui::ToastKind::Warn, repackPopup_.error);
                return false;
            }
        }
    }

    delayedStealthAttach_.session.close();
    delayedStealthAttach_.active = false;
    stealthVirtualPatchSync_.active = false;
    repackLivePatch_.session.close();
    repackLivePatch_.active = false;

    if (immediateAttach) {
        AntiDebugPolicy pol = buildZeroByteDrStealthPolicy(ctx_.debug, rules);
        const size_t ruleCount = pol.virtualPatchRules.size();
        if (!ctx_.debug.setAntiDebugPolicy(pol)) {
            repackPopup_.error = "Could not arm Hide Debugger + Zero-Byte DR virtual patch policy (debugger busy).";
            return false;
        }
        DbgLaunchRequest req;
        req.executable = targetExe;
        req.breakAtEntry = false;
        req.runFreely = true;
        req.runAsInvoker = false;
        std::string launchErr;
        if (ctx_.requestDebugLaunch(std::move(req), launchErr) == 0) {
            repackPopup_.error = "Immediate stealth launch failed: " + launchErr;
            return false;
        }
        stealthVirtualPatchSync_.startTickMs = ::GetTickCount64();
        stealthVirtualPatchSync_.lastPollTickMs = 0;
        stealthVirtualPatchSync_.unpackedObservedTickMs = 0;
        stealthVirtualPatchSync_.timeoutMs =
            static_cast<uint32_t>(std::clamp(repackPopup_.liveTimeoutMs, 1000, 60000));
        stealthVirtualPatchSync_.syncRequested = false;
        stealthVirtualPatchSync_.rules = std::move(rules);
        stealthVirtualPatchSync_.active = true;

        delayedStealthAttach_.status = "Launched untouched target under Byte-Clean Hide Debugger with " +
            std::to_string(ruleCount) +
            " zero-byte DR virtual patch(es) (deferred until unpack completes; 0 bytes written to disk or RAM).";
        ui::Toast(ui::ToastKind::Success, delayedStealthAttach_.status);
        return true;
    }

    // Delayed Non-Debug Launch -> Unpack & Settle -> Free-Running Stealth Hide & Attach + Zero-Byte DR Patches
    std::wstring wideExe;
    if (!wideFromUtf8(targetExe, wideExe)) {
        repackPopup_.error = "Could not encode target executable path as UTF-16.";
        return false;
    }
    std::wstring wideWorkDir;
    const size_t slash = targetExe.find_last_of("/\\");
    if (slash != std::string::npos) (void)wideFromUtf8(targetExe.substr(0, slash), wideWorkDir);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmdLine = L"\"" + wideExe + L"\"";
    if (!::CreateProcessW(wideExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE, 0, nullptr,
                          wideWorkDir.empty() ? nullptr : wideWorkDir.c_str(), &si, &pi)) {
        const DWORD err = ::GetLastError();
        repackPopup_.error = "Failed to launch untouched executable (Win32 error " + std::to_string(err) + ").";
        return false;
    }
    const uint32_t childPid = pi.dwProcessId;
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);

    std::string openErr;
    ProcessMemoryOpenOptions openOpts;
    openOpts.requestWrite = false;
    openOpts.allowReadOnlyFallback = true;
    if (!delayedStealthAttach_.session.open(childPid, openOpts, &openErr)) {
        repackPopup_.error = "Launched PID " + std::to_string(childPid) +
            ", but could not capture process identity for delayed stealth attach: " + openErr;
        ui::Toast(ui::ToastKind::Warn, repackPopup_.error);
        return false;
    }

    const auto snap = delayedStealthAttach_.session.snapshot();
    delayedStealthAttach_.pid = childPid;
    delayedStealthAttach_.identity = snap.identity;
    delayedStealthAttach_.moduleBase = 0;
    delayedStealthAttach_.startTickMs = ::GetTickCount64();
    delayedStealthAttach_.lastPollTickMs = 0;
    delayedStealthAttach_.matchedTickMs = 0;
    delayedStealthAttach_.settleDelayMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveSettleDelayMs, 0, 30000));
    delayedStealthAttach_.timeoutMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveTimeoutMs, 1000, 60000));
    delayedStealthAttach_.targetExe = targetExe;
    delayedStealthAttach_.targetName = slash == std::string::npos ? targetExe : targetExe.substr(slash + 1);
    delayedStealthAttach_.rules = std::move(rules);
    delayedStealthAttach_.status = "Launched untouched " + delayedStealthAttach_.targetName +
        " (PID " + std::to_string(childPid) + ", 0 debug flags). Waiting for unpacked bytes + " +
        std::to_string(delayedStealthAttach_.settleDelayMs) + " ms settle before stealth DR attach...";
    delayedStealthAttach_.active = true;

    ui::Toast(ui::ToastKind::Info, delayedStealthAttach_.status);
    return true;
}

void App::runIntegritySanitizeScan() {
    repackPopup_.error.clear();
    repackPopup_.sanitizeReport = ScanPeIntegrityChecks(
        ctx_.staticBinary(), ctx_.staticDisassembler(), ctx_.staticRuntimeMetadata().packer);
    repackPopup_.sanitizeSelected.clear();
    repackPopup_.sanitizeSelected.reserve(repackPopup_.sanitizeReport.findings.size());
    for (const auto& f : repackPopup_.sanitizeReport.findings)
        repackPopup_.sanitizeSelected.push_back((f.canAutoPatch && f.defaultSelected) ? 1u : 0u);
}

void App::applySelectedSanitizePatches() {
    repackPopup_.error.clear();
    const auto& findings = repackPopup_.sanitizeReport.findings;
    if (findings.empty() || repackPopup_.sanitizeSelected.size() != findings.size()) {
        repackPopup_.error = "Run 'Scan Integrity & Tamper Checks' first.";
        return;
    }
    BatchDocumentPatches batch;
    for (size_t i = 0; i < findings.size(); ++i) {
        if (!repackPopup_.sanitizeSelected[i]) continue;
        const auto& f = findings[i];
        if (!f.canAutoPatch || f.va == 0 || f.sanitizedBytes.empty()) continue;
        UpsertDocumentPatch up;
        up.address = ImageVA{f.va};
        up.setId = 0;
        up.bytes = f.sanitizedBytes;
        batch.writes.push_back(std::move(up));
    }
    if (batch.writes.empty()) {
        repackPopup_.error = "Select at least one code-patchable finding to apply.";
        return;
    }
    auto prepared = ctx_.prepareStaticPatchEdit(std::move(batch), "Sanitize integrity checks");
    if (!prepared.ready()) {
        repackPopup_.error = "Could not prepare sanitization patches: " + prepared.preview().error;
        return;
    }
    const auto res = ctx_.commitStaticPatchEdit(std::move(prepared));
    if (!res.accepted()) {
        repackPopup_.error = "Sanitization patch commit refused: " + res.error;
        return;
    }
    if (res.applied()) {
        ctx_.notifyDocumentProjectEdited();
        ctx_.projectAnnotationsExternallyChanged = true;
    }
    const uint64_t bytesChanged = res.patchTransition ? res.patchTransition->changedByteCount : 0;
    ui::Toast(ui::ToastKind::Success,
        "Staged sanitization patches (" + std::to_string(bytesChanged) +
        " byte(s) updated in project patches). Run Zero-Byte DR Virtual Patching or In-Place PE Repair to test.");
}

namespace {

std::string formatBytesHexPreview(const std::vector<uint8_t>& bytes, size_t maxBytes = 8) {
    if (bytes.empty()) return "(empty)";
    std::string out;
    const size_t n = (std::min)(bytes.size(), maxBytes);
    for (size_t i = 0; i < n; ++i) {
        if (i) out.push_back(' ');
        char buf[4];
        std::snprintf(buf, sizeof(buf), "%02X", static_cast<unsigned>(bytes[i]));
        out += buf;
    }
    if (bytes.size() > maxBytes) out += " ...";
    return out;
}

std::string trimPatchSetName(std::string s) {
    while (!s.empty() && static_cast<unsigned char>(s.front()) <= 0x20u) s.erase(s.begin());
    while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20u) s.pop_back();
    if (s.size() > 128) s.resize(128);
    while (!s.empty() && static_cast<unsigned char>(s.back()) <= 0x20u) s.pop_back();
    return s;
}

bool buildActiveAndPristinePeBytes(const BinaryFile& bin,
                                   const ProjectState& proj,
                                   std::vector<uint8_t>& activeOut,
                                   std::vector<uint8_t>& pristineOut,
                                   std::string& errorOut) {
    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        errorOut = std::string("Patch composition failed: ") + PatchSetImageErrorText(activeBuilt.error);
        return false;
    }
    activeOut = activeBuilt.image;
    pristineOut = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineOut.size() &&
            p.orig.size() <= pristineOut.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineOut.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }
    return true;
}

} // namespace

bool App::openImportPatchCheckpointDialog() {
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        ui::Toast(ui::ToastKind::Warn,
                  "Load an on-disk PE32 or PE32+ executable before importing a .dspatch checkpoint.");
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        ui::Toast(ui::ToastKind::Error,
                  "Import blocked: resolve saved-patch recovery in the Patches panel first.");
        return false;
    }

    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ::GetActiveWindow();
    ofn.lpstrTitle = L"Import Patch Checkpoint (.dspatch / .patch.json)";
    ofn.lpstrFilter = L"DisasmStudio Patch Checkpoints (*.dspatch;*.patch.json)\0*.dspatch;*.patch.json\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!::GetOpenFileNameW(&ofn)) return false;

    std::string chosenPath;
    if (!utf8FromWide(file.data(), chosenPath) || chosenPath.empty()) {
        ui::Toast(ui::ToastKind::Error, "Import failed: selected path is not valid Unicode.");
        return false;
    }

    std::ifstream in(pathFromUtf8(chosenPath), std::ios::binary | std::ios::ate);
    if (!in) {
        ui::Toast(ui::ToastKind::Error, "Import failed: could not open checkpoint file.");
        return false;
    }
    const std::streamoff rawLen = in.tellg();
    if (rawLen <= 0 || rawLen > 32 * 1024 * 1024) {
        ui::Toast(ui::ToastKind::Error,
                  "Import failed: checkpoint file is empty or exceeds the 32 MiB safety limit.");
        return false;
    }
    std::vector<uint8_t> bytes(static_cast<size_t>(rawLen));
    in.seekg(0);
    if (!in.read(reinterpret_cast<char*>(bytes.data()), rawLen)) {
        ui::Toast(ui::ToastKind::Error, "Import failed: could not read checkpoint bytes.");
        return false;
    }

    PatchLauncherManifest manifest;
    std::string parseErr;
    bool parsed = ParsePatchLauncherManifest(bytes, manifest, &parseErr);
    if (!parsed) {
        std::string jsonErr;
        const std::string_view asText(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        if (ParseJsonPatchLauncherManifest(asText, manifest, &jsonErr)) {
            parsed = true;
            parseErr.clear();
        } else if (!jsonErr.empty() && !asText.empty() && asText.front() == '{') {
            parseErr = jsonErr;
        }
    }
    if (!parsed) {
        ui::Toast(ui::ToastKind::Error,
                  "Could not parse patch checkpoint: " + (parseErr.empty() ? "unrecognized format." : parseErr));
        return false;
    }

    std::vector<uint8_t> activeBytes, pristineBytes;
    std::string buildErr;
    if (!buildActiveAndPristinePeBytes(bin, proj, activeBytes, pristineBytes, buildErr)) {
        ui::Toast(ui::ToastKind::Error, buildErr);
        return false;
    }

    importCheckpoint_ = {};
    importCheckpoint_.sourcePath = chosenPath;
    const size_t slash = chosenPath.find_last_of("/\\");
    importCheckpoint_.sourceName =
        slash == std::string::npos ? chosenPath : chosenPath.substr(slash + 1);
    std::string stem = importCheckpoint_.sourceName;
    if (stem.size() > 11 && stem.compare(stem.size() - 11, 11, ".patch.json") == 0)
        stem.resize(stem.size() - 11);
    else if (stem.size() > 8 && stem.compare(stem.size() - 8, 8, ".dspatch") == 0)
        stem.resize(stem.size() - 8);
    const std::string defaultSetName = trimPatchSetName("Checkpoint: " + stem);
    std::snprintf(importCheckpoint_.setNameBuf, sizeof(importCheckpoint_.setNameBuf),
                  "%s", defaultSetName.empty() ? "Imported Checkpoint" : defaultSetName.c_str());
    importCheckpoint_.createDedicatedSet = true;
    importCheckpoint_.includeMismatches = false;
    importCheckpoint_.manifest = std::move(manifest);
    importCheckpoint_.plan = BuildPatchCheckpointImportPlan(
        activeBytes, pristineBytes, importCheckpoint_.manifest, false);
    importCheckpoint_.open = true;
    return true;
}

bool App::commitImportedPatchCheckpoint(bool createDedicatedSet, bool includeMismatches) {
    importCheckpoint_.error.clear();
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        importCheckpoint_.error = "Load an on-disk PE32 or PE32+ executable first.";
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        importCheckpoint_.error = "Resolve saved-patch recovery in the Patches panel first.";
        return false;
    }

    std::vector<uint8_t> activeBytes, pristineBytes;
    std::string buildErr;
    if (!buildActiveAndPristinePeBytes(bin, proj, activeBytes, pristineBytes, buildErr)) {
        importCheckpoint_.error = buildErr;
        return false;
    }

    const PatchCheckpointImportPlan freshPlan = BuildPatchCheckpointImportPlan(
        activeBytes, pristineBytes, importCheckpoint_.manifest, includeMismatches);
    importCheckpoint_.plan = freshPlan;
    if (!freshPlan.ok) {
        importCheckpoint_.error = freshPlan.error.empty()
            ? "Checkpoint is not compatible with the currently loaded binary."
            : freshPlan.error;
        return false;
    }

    std::vector<const PatchCheckpointEntry*> toApply;
    for (const auto& entry : freshPlan.entries) {
        const bool eligible =
            entry.status == PatchCheckpointSpanStatus::Ready ||
            entry.status == PatchCheckpointSpanStatus::OverlapsExistingPatch ||
            (includeMismatches && entry.status == PatchCheckpointSpanStatus::OrigMismatch);
        if (eligible && entry.va != 0 && !entry.patchedBytes.empty())
            toApply.push_back(&entry);
    }
    if (toApply.empty()) {
        if (freshPlan.alreadyAppliedCount > 0) {
            ui::Toast(ui::ToastKind::Info,
                      "All " + std::to_string(freshPlan.alreadyAppliedCount) +
                      " checkpoint span(s) are already applied in the active image.");
            return true;
        }
        importCheckpoint_.error =
            "No importable patch spans matched this binary (enable force-import to override original-byte mismatches).";
        return false;
    }

    uint64_t targetSetId = kUngroupedPatchSetId;
    if (createDedicatedSet) {
        std::string setName = trimPatchSetName(importCheckpoint_.setNameBuf);
        if (!IsValidPatchSetName(setName)) setName = "Imported Checkpoint";
        uint64_t nextId = 0;
        if (!NextPatchSetId(ctx_.staticProject().patchSets, nextId)) {
            importCheckpoint_.error = "No stable patch-set ID remains available.";
            return false;
        }
        auto preparedSet = ctx_.prepareStaticPatchEdit(
            CreateDocumentPatchSet{setName, true}, "Create checkpoint patch set");
        if (!preparedSet.ready()) {
            importCheckpoint_.error = "Could not create checkpoint patch set: " + preparedSet.preview().error;
            return false;
        }
        const auto setRes = ctx_.commitStaticPatchEdit(std::move(preparedSet));
        if (!setRes.accepted()) {
            importCheckpoint_.error = "Checkpoint patch set creation refused: " + setRes.error;
            return false;
        }
        targetSetId = nextId;
        const auto& setsNow = ctx_.staticProject().patchSets;
        bool foundId = false;
        for (const auto& s : setsNow) {
            if (s.id == targetSetId) { foundId = true; break; }
        }
        if (!foundId && !setsNow.empty()) targetSetId = setsNow.back().id;
    }

    BatchDocumentPatches batch;
    batch.writes.reserve(toApply.size());
    for (const PatchCheckpointEntry* entry : toApply) {
        UpsertDocumentPatch up;
        up.address = ImageVA{entry->va};
        up.setId = targetSetId;
        up.bytes = entry->patchedBytes;
        batch.writes.push_back(std::move(up));
    }

    auto prepared = ctx_.prepareStaticPatchEdit(std::move(batch), "Import .dspatch checkpoint");
    if (!prepared.ready()) {
        importCheckpoint_.error = "Could not stage checkpoint patches: " + prepared.preview().error;
        return false;
    }
    const auto res = ctx_.commitStaticPatchEdit(std::move(prepared));
    if (!res.accepted()) {
        importCheckpoint_.error = "Checkpoint patch import refused: " + res.error;
        return false;
    }
    if (res.applied()) {
        ctx_.notifyDocumentProjectEdited();
        ctx_.projectAnnotationsExternallyChanged = true;
    }
    const uint64_t changedBytes = res.patchTransition ? res.patchTransition->changedByteCount : 0;
    std::string msg = "Imported checkpoint '" + importCheckpoint_.sourceName + "': " +
                      std::to_string(toApply.size()) + " span(s) (" +
                      std::to_string(changedBytes) + " byte(s) updated)";
    if (freshPlan.alreadyAppliedCount > 0)
        msg += ", " + std::to_string(freshPlan.alreadyAppliedCount) + " already applied";
    const size_t skipped = freshPlan.outOfBoundsCount +
                           (includeMismatches ? 0u : freshPlan.mismatchCount);
    if (skipped > 0)
        msg += ", " + std::to_string(skipped) + " skipped";
    msg += ". You can now keep editing or re-export a new .cmd/.dspatch.";
    ui::Toast(ui::ToastKind::Success, msg);
    return true;
}

void App::renderImportPatchCheckpointPopup() {
    if (importCheckpoint_.open) {
        importCheckpoint_.open = false;
        importCheckpoint_.error.clear();
        ImGui::OpenPopup("Import Patch Checkpoint (.dspatch)");
    }
    const float scale = theme::UiScale();
    prepareWorkbenchDialog(780.0f, 560.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Import Patch Checkpoint (.dspatch)", nullptr,
                                ImGuiWindowFlags_NoSavedSettings))
        return;

    const PatchCheckpointImportPlan& plan = importCheckpoint_.plan;
    ImGui::TextColored(theme::col::accent(), "%s", importCheckpoint_.sourceName.c_str());
    ImGui::SameLine();
    ImGui::TextDisabled("Target: %s (%s)",
                        plan.targetFileName.empty() ? "(unspecified)" : plan.targetFileName.c_str(),
                        plan.manifestIs64 ? "PE32+ x64" : "PE32 x86");
    if (!importCheckpoint_.sourcePath.empty())
        ImGui::TextDisabled("%s", importCheckpoint_.sourcePath.c_str());

    ImGui::Separator();
    if (!plan.ok) {
        ImGui::TextColored(theme::col::bad(), "Incompatible checkpoint: %s",
                           plan.error.empty() ? "Unknown error." : plan.error.c_str());
    } else {
        ImGui::Text("Spans: %zu total  |  ", plan.entries.size());
        ImGui::SameLine(0.0f, 0.0f);
        ImGui::TextColored(theme::col::good(), "%zu ready", plan.readyCount);
        ImGui::SameLine();
        ImGui::TextDisabled("|  %zu already applied", plan.alreadyAppliedCount);
        if (plan.overlapCount > 0) {
            ImGui::SameLine();
            ImGui::TextColored(theme::col::warn(), "|  %zu overlap", plan.overlapCount);
        }
        if (plan.mismatchCount > 0) {
            ImGui::SameLine();
            ImGui::TextColored(theme::col::bad(), "|  %zu orig mismatch", plan.mismatchCount);
        }
        if (plan.outOfBoundsCount > 0) {
            ImGui::SameLine();
            ImGui::TextColored(theme::col::bad(), "|  %zu out-of-bounds", plan.outOfBoundsCount);
        }
    }

    for (const auto& w : plan.warnings) {
        ImGui::TextColored(theme::col::warn(), "Warning: %s", w.c_str());
    }

    const float tableH = (std::max)(160.0f * scale, ImGui::GetContentRegionAvail().y - 130.0f * scale);
    if (ui::BeginDataTable("##checkpoint_spans_tbl", 5,
                           ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                           ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY,
                           ImVec2(0, tableH))) {
        ImGui::TableSetupColumn("RVA", ImGuiTableColumnFlags_WidthFixed, 92.0f * scale);
        ImGui::TableSetupColumn("VA", ImGuiTableColumnFlags_WidthFixed, 132.0f * scale);
        ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 118.0f * scale);
        ImGui::TableSetupColumn("Bytes (orig -> patched)", ImGuiTableColumnFlags_WidthStretch, 1.2f);
        ImGui::TableSetupColumn("Details", ImGuiTableColumnFlags_WidthStretch, 1.0f);
        ImGui::TableHeadersRow();

        for (size_t i = 0; i < plan.entries.size(); ++i) {
            const auto& e = plan.entries[i];
            ImGui::TableNextRow();
            ImGui::PushID(static_cast<int>(i));

            ImGui::TableNextColumn();
            ui::PushMono();
            ImGui::Text("+0x%X", e.rva);
            ImGui::TableNextColumn();
            if (e.va != 0) ImGui::Text("0x%llX", static_cast<unsigned long long>(e.va));
            else ImGui::TextDisabled("-");
            ui::PopMono();

            ImGui::TableNextColumn();
            const char* stLabel = "Ready";
            ImVec4 stCol = theme::col::good();
            switch (e.status) {
                case PatchCheckpointSpanStatus::Ready:
                    stLabel = "Ready"; stCol = theme::col::good(); break;
                case PatchCheckpointSpanStatus::AlreadyApplied:
                    stLabel = "Applied"; stCol = theme::col::muted(); break;
                case PatchCheckpointSpanStatus::OverlapsExistingPatch:
                    stLabel = "Overlap"; stCol = theme::col::warn(); break;
                case PatchCheckpointSpanStatus::OrigMismatch:
                    stLabel = importCheckpoint_.includeMismatches ? "Mismatch (force)" : "Mismatch (skip)";
                    stCol = importCheckpoint_.includeMismatches ? theme::col::warn() : theme::col::bad();
                    break;
                case PatchCheckpointSpanStatus::OutOfBounds:
                    stLabel = "Out of Bounds"; stCol = theme::col::bad(); break;
            }
            ImGui::TextColored(stCol, "%s", stLabel);

            ImGui::TableNextColumn();
            ui::PushMono();
            const std::string diffStr =
                formatBytesHexPreview(e.origBytes, 6) + " -> " + formatBytesHexPreview(e.patchedBytes, 6);
            ImGui::TextUnformatted(diffStr.c_str());
            ui::PopMono();

            ImGui::TableNextColumn();
            ImGui::TextDisabled("%s", e.note.c_str());
            ImGui::PopID();
        }
        ImGui::EndTable();
    }

    ImGui::Separator();
    ImGui::Checkbox("Import into dedicated patch set", &importCheckpoint_.createDedicatedSet);
    if (importCheckpoint_.createDedicatedSet) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(260.0f * scale);
        ImGui::InputText("##checkpoint_set_name", importCheckpoint_.setNameBuf,
                         sizeof(importCheckpoint_.setNameBuf));
    }
    if (plan.mismatchCount > 0) {
        ImGui::Checkbox("Force-import spans whose pristine bytes differ from the checkpoint",
                        &importCheckpoint_.includeMismatches);
    }

    if (!importCheckpoint_.error.empty())
        ImGui::TextColored(theme::col::bad(), "%s", importCheckpoint_.error.c_str());

    const size_t eligibleCount =
        plan.readyCount + plan.overlapCount +
        (importCheckpoint_.includeMismatches ? plan.mismatchCount : 0u);
    const bool canCommit = plan.ok && (eligibleCount > 0 || plan.alreadyAppliedCount > 0);
    ImGui::BeginDisabled(!canCommit);
    char importBtn[64];
    std::snprintf(importBtn, sizeof(importBtn), "Import Checkpoint (%zu span%s)",
                  eligibleCount, eligibleCount == 1 ? "" : "s");
    if (ui::AccentButton(importBtn, theme::col::good(),
                         "Stage all eligible checkpoint spans into this document's Patches with full Undo/Redo support.")) {
        if (commitImportedPatchCheckpoint(importCheckpoint_.createDedicatedSet,
                                          importCheckpoint_.includeMismatches)) {
            ImGui::CloseCurrentPopup();
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Cancel")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::attachRealProcessForUnpacked() {
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        ui::Toast(ui::ToastKind::Warn,
                  "Open your unpacked PE32 or PE32+ analysis file first, then attach to the real running process.");
        return;
    }
    const DbgSnapshot snap = ctx_.debug.snapshot();
    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    if (snap.attached()) {
        uint64_t b = 0, sz = 0;
        if (ctx_.debuggerPairedUnpackedImage(snap, b, sz)) {
            ui::Toast(ui::ToastKind::Info,
                      "Already attached and paired with the real process — switch Strings to LIVE to inspect & trace dynamic strings.");
        } else {
            ui::Toast(ui::ToastKind::Warn,
                      "A debugger session is already active. Detach first to attach to the real process.");
        }
        return;
    }
    if (lifecycle.busy || ctx_.managedDebugActive()) {
        ui::Toast(ui::ToastKind::Warn, "Wait for the current debugger operation to finish first.");
        return;
    }

    std::string targetName;
    const std::string& provSource = ctx_.staticRuntimeMetadata().unpackProvenance.sourcePath;
    if (!provSource.empty()) {
        const size_t slash = provSource.find_last_of("/\\");
        targetName = slash == std::string::npos ? provSource : provSource.substr(slash + 1);
    }
    if (targetName.empty()) {
        targetName = ResolveRealNormalExecutableName(bin.path());
    }
    if (targetName.empty()) {
        ui::Toast(ui::ToastKind::Error, "Could not determine the real executable filename to attach to.");
        return;
    }

    auto toLowerAscii = [](std::string s) {
        for (char& c : s) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        }
        return s;
    };
    const std::string targetLower = toLowerAscii(targetName);
    const DWORD selfPid = ::GetCurrentProcessId();

    uint32_t bestPid = 0;
    uint64_t bestCreationTime = 0;
    const HANDLE hSnap = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (::Process32FirstW(hSnap, &pe)) {
            do {
                if (pe.th32ProcessID != 0 && pe.th32ProcessID != selfPid) {
                    std::string exeUtf8;
                    if (utf8FromWide(pe.szExeFile, exeUtf8) &&
                        toLowerAscii(exeUtf8) == targetLower) {
                        uint64_t createTime = 0;
                        const HANDLE hp = ::OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                        if (hp) {
                            FILETIME cFt{}, eFt{}, kFt{}, uFt{};
                            if (::GetProcessTimes(hp, &cFt, &eFt, &kFt, &uFt)) {
                                createTime = (static_cast<uint64_t>(cFt.dwHighDateTime) << 32) |
                                             static_cast<uint64_t>(cFt.dwLowDateTime);
                            }
                            ::CloseHandle(hp);
                        }
                        if (bestPid == 0 || createTime >= bestCreationTime) {
                            bestPid = pe.th32ProcessID;
                            bestCreationTime = createTime;
                        }
                    }
                }
                pe.dwSize = sizeof(pe);
            } while (::Process32NextW(hSnap, &pe));
        }
        ::CloseHandle(hSnap);
    }

    if (bestPid == 0) {
        std::snprintf(openAppPopup_.filter, sizeof(openAppPopup_.filter), "%s", targetName.c_str());
        openAppPopup_.open = true;
        ui::Toast(ui::ToastKind::Info,
                  "'" + targetName + "' is not currently running. Start the real executable normally, then click Attach Debugger (your unpacked analysis will stay open and pair automatically).");
        return;
    }

    const auto curPol = ctx_.debug.antiDebugPolicy();
    if (!curPol.enabled() || curPol.requiresNtdllHooks()) {
        (void)ctx_.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
    }
    if (ctx_.debug.requestAttach(bestPid, bestCreationTime, /*runFreely=*/true)) {
        ui::Toast(ui::ToastKind::Success,
                  "Attaching to real process '" + targetName + "' (PID " + std::to_string(bestPid) +
                  ") while keeping unpacked analysis open — live dynamic strings & gate traceback will pair automatically.");
    } else {
        ui::Toast(ui::ToastKind::Error,
                  "Could not attach to '" + targetName + "' (PID " + std::to_string(bestPid) +
                  "). If the process is elevated, restart DisasmStudio as Administrator.");
    }
}

bool App::launchUntouchedWithLivePatches() {
    repackPopup_.error.clear();
    const BinaryFile& bin = ctx_.staticBinary();
    if (!bin.loaded() || bin.isMappedImage() ||
        (bin.format() != BinFormat::PE32 && bin.format() != BinFormat::PE32Plus)) {
        repackPopup_.error = "Load an on-disk PE32 or PE32+ executable first.";
        return false;
    }
    const ProjectState& proj = ctx_.staticProject();
    if (proj.patchRecoveryPending) {
        repackPopup_.error = "Resolve saved-patch recovery in Patches first.";
        return false;
    }
    std::string prepErr;
    if (binaryView_ && !binaryView_->prepareDocumentTransition(
            ctx_, ctx_.staticDocumentId(), false, prepErr)) {
        repackPopup_.error = prepErr;
        return false;
    }

    const auto activeBuilt = BuildPatchSetImageForSelection(
        bin, proj.patches, proj.patchSets, {}, PatchSetImageSource::CurrentEnabledSets);
    if (!activeBuilt.success) {
        repackPopup_.error = std::string("Patch composition failed: ") + PatchSetImageErrorText(activeBuilt.error);
        return false;
    }
    std::vector<uint8_t> pristineBytes = activeBuilt.image;
    for (size_t i = proj.patches.size(); i-- > 0;) {
        const auto& p = proj.patches[i];
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristineBytes.size() &&
            p.orig.size() <= pristineBytes.size() - static_cast<size_t>(off)) {
            std::memcpy(pristineBytes.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }

    std::vector<VirtualPatchInputRange> inputRanges;
    inputRanges.reserve(proj.patches.size());
    for (const auto& p : proj.patches) {
        bool enabled = true;
        if (p.patchSetId) {
            for (const auto& s : proj.patchSets)
                if (s.id == p.patchSetId) { enabled = s.enabled; break; }
        }
        if (!enabled) continue;
        const size_t len = (std::max)(p.orig.size(), p.bytes.size());
        if (len > 0) inputRanges.push_back({ p.address, static_cast<uint32_t>(len) });
    }

    std::vector<PeRepackPatchSpan> liveSpans = BuildInstructionAlignedPatchSpans(
        bin, activeBuilt.image, pristineBytes, inputRanges, ctx_.staticDisassembler());
    if (liveSpans.empty()) {
        PeRepackOptions probeOpt;
        probeOpt.mode = PeRepackSourceMode::ActivePatched;
        probeOpt.strategy = PeRepackStrategy::InPlaceChecksumRepair;
        probeOpt.embedContext = false;
        PeRepackResult probe = BuildRepackedUpxPe(activeBuilt.image, pristineBytes, probeOpt);
        if (!probe.ok) {
            repackPopup_.error = probe.error;
            return false;
        }
        liveSpans = std::move(probe.mappedPatchSpans);
    }
    if (liveSpans.empty()) {
        repackPopup_.error = "No enabled byte patches exist in mapped virtual sections to apply in memory.";
        return false;
    }

    std::string targetExe = ctx_.findOriginalPackedExecutable();
    const bool usingPackedSibling = !targetExe.empty();
    if (targetExe.empty()) targetExe = bin.path();
    if (targetExe.empty()) {
        repackPopup_.error = "Target executable path is empty.";
        return false;
    }

    // Verify that the on-disk target was not previously overwritten with patched bytes!
    if (!usingPackedSibling) {
        std::ifstream diskIn(pathFromUtf8(targetExe), std::ios::binary);
        if (diskIn) {
            bool diskHasPatchedBytes = false;
            for (const auto& p : proj.patches) {
                if (p.orig.empty() || p.orig == p.bytes) continue;
                uint64_t off = 0;
                if (bin.vaToOffset(p.address, off)) {
                    std::vector<uint8_t> cur(p.orig.size(), 0);
                    diskIn.seekg(static_cast<std::streamoff>(off));
                    if (diskIn.read(reinterpret_cast<char*>(cur.data()), static_cast<std::streamsize>(cur.size())) &&
                        cur != p.orig) {
                        diskHasPatchedBytes = true;
                        break;
                    }
                }
            }
            if (diskHasPatchedBytes) {
                repackPopup_.error =
                    "On-disk executable already contains modified bytes, which triggers protector 'File corrupted!' checks. Click 'Restore Untouched Baseline to Disk...' first to restore the clean executable, then click 'Launch Untouched & Apply Patches Live'.";
                ui::Toast(ui::ToastKind::Warn, repackPopup_.error);
                return false;
            }
        }
    }

    std::wstring wideExe;
    if (!wideFromUtf8(targetExe, wideExe)) {
        repackPopup_.error = "Could not encode target executable path as UTF-16.";
        return false;
    }
    std::wstring wideWorkDir;
    const size_t slash = targetExe.find_last_of("/\\");
    if (slash != std::string::npos) (void)wideFromUtf8(targetExe.substr(0, slash), wideWorkDir);

    repackLivePatch_.session.close();
    repackLivePatch_.active = false;

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    std::wstring cmdLine = L"\"" + wideExe + L"\"";
    if (!::CreateProcessW(wideExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE, 0, nullptr,
                          wideWorkDir.empty() ? nullptr : wideWorkDir.c_str(), &si, &pi)) {
        const DWORD err = ::GetLastError();
        repackPopup_.error = "Failed to launch target executable (Win32 error " + std::to_string(err) + ").";
        return false;
    }
    const uint32_t childPid = pi.dwProcessId;
    ::CloseHandle(pi.hThread);
    ::CloseHandle(pi.hProcess);

    std::string openErr;
    ProcessMemoryOpenOptions openOpts;
    openOpts.requestWrite = false;
    openOpts.allowReadOnlyFallback = true;
    if (!repackLivePatch_.session.open(childPid, openOpts, &openErr)) {
        repackPopup_.error = "Launched PID " + std::to_string(childPid) +
            ", but ProcessMemorySession could not open read access: " + openErr;
        ui::Toast(ui::ToastKind::Warn, repackPopup_.error);
        return false;
    }

    const auto snap = repackLivePatch_.session.snapshot();
    const uint64_t nowMs = ::GetTickCount64();
    repackLivePatch_.pid = childPid;
    repackLivePatch_.identity = snap.identity;
    repackLivePatch_.moduleBase = 0;
    repackLivePatch_.startTickMs = nowMs;
    repackLivePatch_.lastPollTickMs = 0;
    repackLivePatch_.matchedTickMs = 0;
    repackLivePatch_.settleDelayMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveSettleDelayMs, 0, 30000));
    repackLivePatch_.timeoutMs = static_cast<uint32_t>(std::clamp(repackPopup_.liveTimeoutMs, 1000, 60000));
    repackLivePatch_.targetName = slash == std::string::npos ? targetExe : targetExe.substr(slash + 1);
    repackLivePatch_.spans = std::move(liveSpans);
    repackLivePatch_.status = "Waiting for unpacked target bytes in PID " + std::to_string(childPid) + "...";
    repackLivePatch_.active = true;

    ui::Toast(ui::ToastKind::Info,
        "Launched untouched " + repackLivePatch_.targetName + " (PID " + std::to_string(childPid) +
        ", zero debugger attach). Waiting for unpack + " + std::to_string(repackLivePatch_.settleDelayMs) +
        " ms settle to apply " + std::to_string(repackLivePatch_.spans.size()) + " patch span(s)...");
    return true;
}

void App::pollRepackLivePatch() {
    const uint64_t nowMs = ::GetTickCount64();

    if (delayedStealthAttach_.active) {
        if (delayedStealthAttach_.lastPollTickMs == 0 || nowMs - delayedStealthAttach_.lastPollTickMs >= 25) {
            delayedStealthAttach_.lastPollTickMs = nowMs;
            const auto snap = delayedStealthAttach_.session.snapshot();
            if (!snap.open || !snap.alive) {
                delayedStealthAttach_.session.close();
                delayedStealthAttach_.active = false;
                delayedStealthAttach_.status = "Target exited during settle delay before stealth DR attach.";
                ui::Toast(ui::ToastKind::Warn, delayedStealthAttach_.status);
            } else if (processHasThreadHiddenFromDebugger(delayedStealthAttach_.pid)) {
                // The protector set kernel ThreadHideFromDebugger during the unmanaged settle
                // window. Attaching DebugActiveProcess to a hidden-thread process sets kernel
                // DebugPort != 0 while DR7 must remain 0 on the hidden thread, causing an
                // immediate "Debugger detected" popup. Cleanly retire the probe child and
                // relaunch under Immediate Byte-Clean Stealth Launch so ThreadHideFromDebugger
                // is intercepted and neutralized from TLS instruction #1.
                const uint32_t probePid = delayedStealthAttach_.pid;
                const uint64_t probeCreateTime = delayedStealthAttach_.identity.creationTime100ns;
                const std::string targetExe = delayedStealthAttach_.targetExe;
                const std::string targetName = delayedStealthAttach_.targetName;
                const uint32_t timeoutMs = delayedStealthAttach_.timeoutMs;
                std::vector<VirtualPatchRule> rules = std::move(delayedStealthAttach_.rules);
                delayedStealthAttach_.session.close();
                delayedStealthAttach_.active = false;
                terminateExactProcessByCreationTime(probePid, probeCreateTime);

                if (ctx_.debug.snapshot().attached() || ctx_.debug.lifecycleSnapshot().busy || targetExe.empty()) {
                    delayedStealthAttach_.status =
                        "Target latched ThreadHideFromDebugger before attach, and debugger was busy for automatic Stealth Launch retry.";
                    ui::Toast(ui::ToastKind::Warn, delayedStealthAttach_.status);
                } else {
                    AntiDebugPolicy pol = buildZeroByteDrStealthPolicy(ctx_.debug, rules);
                    const size_t ruleCount = pol.virtualPatchRules.size();
                    (void)ctx_.debug.setAntiDebugPolicy(pol);
                    DbgLaunchRequest req;
                    req.executable = targetExe;
                    req.breakAtEntry = false;
                    req.runFreely = true;
                    req.runAsInvoker = false;
                    std::string launchErr;
                    if (ctx_.requestDebugLaunch(std::move(req), launchErr) != 0) {
                        stealthVirtualPatchSync_.startTickMs = nowMs;
                        stealthVirtualPatchSync_.lastPollTickMs = 0;
                        stealthVirtualPatchSync_.unpackedObservedTickMs = 0;
                        stealthVirtualPatchSync_.timeoutMs = timeoutMs;
                        stealthVirtualPatchSync_.syncRequested = false;
                        stealthVirtualPatchSync_.rules = std::move(rules);
                        stealthVirtualPatchSync_.active = true;

                        delayedStealthAttach_.status =
                            targetName + " set kernel ThreadHideFromDebugger during untouched startup; automatically relaunched under Byte-Clean Stealth Hide Debugger to intercept ThreadHideFromDebugger and arm " +
                            std::to_string(ruleCount) + " zero-byte DR virtual patch(es) post-unpack.";
                        ui::Toast(ui::ToastKind::Info, delayedStealthAttach_.status);
                    } else {
                        delayedStealthAttach_.status =
                            "Automatic Stealth Launch retry failed after ThreadHideFromDebugger detection: " + launchErr;
                        ui::Toast(ui::ToastKind::Error, delayedStealthAttach_.status);
                    }
                }
            } else {
                if (delayedStealthAttach_.moduleBase == 0) {
                    ProcessManager pm;
                    const auto mods = pm.modules(delayedStealthAttach_.pid);
                    if (!mods.empty() && mods.front().base != 0)
                        delayedStealthAttach_.moduleBase = mods.front().base;
                }

                bool unpackedMatched = false;
                if (delayedStealthAttach_.moduleBase != 0) {
                    unpackedMatched = true;
                    std::vector<uint8_t> buf;
                    for (const auto& rule : delayedStealthAttach_.rules) {
                        buf.assign(rule.origBytes.size(), 0);
                        const size_t got = delayedStealthAttach_.session.read(
                            delayedStealthAttach_.identity,
                            delayedStealthAttach_.moduleBase + rule.rva,
                            buf.data(), buf.size());
                        if (got != buf.size() || buf != rule.origBytes) {
                            unpackedMatched = false;
                            break;
                        }
                    }
                }

                if (unpackedMatched) {
                    if (delayedStealthAttach_.matchedTickMs == 0)
                        delayedStealthAttach_.matchedTickMs = nowMs;
                } else {
                    delayedStealthAttach_.matchedTickMs = 0;
                }

                const bool settleComplete =
                    delayedStealthAttach_.matchedTickMs != 0 &&
                    (nowMs - delayedStealthAttach_.matchedTickMs >= delayedStealthAttach_.settleDelayMs);
                const bool timedOut =
                    (nowMs - delayedStealthAttach_.startTickMs >= delayedStealthAttach_.timeoutMs);

                if (!settleComplete && !timedOut) {
                    if (delayedStealthAttach_.matchedTickMs != 0) {
                        delayedStealthAttach_.status =
                            "Unpacked target bytes verified in PID " + std::to_string(delayedStealthAttach_.pid) +
                            "; waiting post-unpack settle delay before stealth DR attach...";
                    }
                } else if (timedOut && !unpackedMatched) {
                    delayedStealthAttach_.session.close();
                    delayedStealthAttach_.active = false;
                    delayedStealthAttach_.status =
                        "Timed out waiting for unpacked target bytes in PID " +
                        std::to_string(delayedStealthAttach_.pid) + " before stealth DR attach.";
                    ui::Toast(ui::ToastKind::Warn, delayedStealthAttach_.status);
                } else {
                    const uint32_t targetPid = delayedStealthAttach_.pid;
                    const uint64_t targetCreateTime = delayedStealthAttach_.identity.creationTime100ns;
                    const std::string targetName = delayedStealthAttach_.targetName;
                    std::vector<VirtualPatchRule> rules = std::move(delayedStealthAttach_.rules);
                    delayedStealthAttach_.session.close();
                    delayedStealthAttach_.active = false;

                    if (ctx_.debug.snapshot().attached() || ctx_.debug.lifecycleSnapshot().busy) {
                        delayedStealthAttach_.status = "Skipped delayed stealth attach for PID " +
                            std::to_string(targetPid) + ": debugger is busy.";
                        ui::Toast(ui::ToastKind::Warn, delayedStealthAttach_.status);
                    } else {
                        AntiDebugPolicy pol = buildZeroByteDrStealthPolicy(ctx_.debug, std::move(rules));
                        const size_t ruleCount = pol.virtualPatchRules.size();
                        (void)ctx_.debug.setAntiDebugPolicy(pol);
                        const uint64_t reqId = ctx_.debug.requestAttach(targetPid, targetCreateTime, /*runFreely=*/true);
                        if (reqId != 0) {
                            delayedStealthAttach_.status = "Stealth-attached to " + targetName + " (PID " +
                                std::to_string(targetPid) + ") with " + std::to_string(ruleCount) +
                                " zero-byte DR virtual patch(es) armed (0 bytes modified on disk or in RAM).";
                            ui::Toast(ui::ToastKind::Success, delayedStealthAttach_.status);
                        } else {
                            delayedStealthAttach_.status = "Failed to queue stealth attach to PID " +
                                std::to_string(targetPid) + ".";
                            ui::Toast(ui::ToastKind::Error, delayedStealthAttach_.status);
                        }
                    }
                }
            }
        }
    }

    if (stealthVirtualPatchSync_.active) {
        if (stealthVirtualPatchSync_.lastPollTickMs == 0 ||
            nowMs - stealthVirtualPatchSync_.lastPollTickMs >= 50) {
            stealthVirtualPatchSync_.lastPollTickMs = nowMs;
            const auto dbgSnap = ctx_.debug.snapshot();
            const size_t expectedArmed =
                (std::min)(stealthVirtualPatchSync_.rules.size(), kDirectSyscallMaxDrSlots);
            if (nowMs - stealthVirtualPatchSync_.startTickMs > stealthVirtualPatchSync_.timeoutMs) {
                stealthVirtualPatchSync_.active = false;
            } else if (!dbgSnap.attached()) {
                if (!ctx_.debug.lifecycleSnapshot().busy &&
                    nowMs - stealthVirtualPatchSync_.startTickMs > 2000) {
                    stealthVirtualPatchSync_.active = false;
                }
            } else if (dbgSnap.antiDebug.virtualPatchesArmed >= expectedArmed) {
                stealthVirtualPatchSync_.active = false;
            } else if (!stealthVirtualPatchSync_.syncRequested && !dbgSnap.modules.empty()) {
                const uint64_t base = dbgSnap.modules.front().base;
                const auto targetId = dbgSnap.targetIdentity();
                if (base != 0 && targetId.valid()) {
                    bool allUnpacked = true;
                    std::vector<uint8_t> buf;
                    for (size_t i = 0; i < expectedArmed; ++i) {
                        const auto& rule = stealthVirtualPatchSync_.rules[i];
                        buf.assign(rule.origBytes.size(), 0);
                        const size_t got = ctx_.debug.readMemory(
                            targetId, RuntimeVA{base + rule.rva},
                            std::span<uint8_t>(buf.data(), buf.size()));
                        if (got != buf.size() || buf != rule.origBytes) {
                            allUnpacked = false;
                            break;
                        }
                    }
                    if (allUnpacked) {
                        // Let natural debug events (ntdll DR hits, DLL loads, thread events)
                        // arm DR0-DR3 virtual patches with ZERO remote-thread injection; only
                        // fall back to DebugBreakProcess if 1500 ms pass with no organic event.
                        if (stealthVirtualPatchSync_.unpackedObservedTickMs == 0) {
                            stealthVirtualPatchSync_.unpackedObservedTickMs = nowMs;
                        } else if (nowMs - stealthVirtualPatchSync_.unpackedObservedTickMs >= 1500) {
                            stealthVirtualPatchSync_.syncRequested =
                                ctx_.debug.requestVirtualPatchSync(targetId);
                        }
                    } else {
                        stealthVirtualPatchSync_.unpackedObservedTickMs = 0;
                    }
                }
            }
        }
    }

    if (!repackLivePatch_.active) return;
    if (repackLivePatch_.lastPollTickMs != 0 && nowMs - repackLivePatch_.lastPollTickMs < 25) return;
    repackLivePatch_.lastPollTickMs = nowMs;

    const auto snap = repackLivePatch_.session.snapshot();
    if (!snap.open || !snap.alive) {
        repackLivePatch_.session.close();
        repackLivePatch_.active = false;
        repackLivePatch_.status = "Target exited before live patches were applied.";
        ui::Toast(ui::ToastKind::Warn, repackLivePatch_.status);
        return;
    }
    if (nowMs - repackLivePatch_.startTickMs > repackLivePatch_.timeoutMs) {
        repackLivePatch_.session.close();
        repackLivePatch_.active = false;
        repackLivePatch_.status = "Timed out waiting for unpacked target bytes in PID " + std::to_string(repackLivePatch_.pid) + ".";
        ui::Toast(ui::ToastKind::Warn, repackLivePatch_.status);
        return;
    }

    if (repackLivePatch_.moduleBase == 0) {
        ProcessManager pm;
        const auto mods = pm.modules(repackLivePatch_.pid);
        if (!mods.empty() && mods.front().base != 0)
            repackLivePatch_.moduleBase = mods.front().base;
        if (repackLivePatch_.moduleBase == 0) return;
    }

    std::vector<uint8_t> buf;
    for (const auto& sp : repackLivePatch_.spans) {
        buf.assign(sp.origBytes.size(), 0);
        const size_t got = repackLivePatch_.session.read(
            repackLivePatch_.identity, repackLivePatch_.moduleBase + sp.rva, buf.data(), buf.size());
        if (got != buf.size() || (buf != sp.origBytes && buf != sp.patchedBytes)) {
            repackLivePatch_.matchedTickMs = 0;
            return;
        }
    }

    if (repackLivePatch_.matchedTickMs == 0)
        repackLivePatch_.matchedTickMs = nowMs;
    if (nowMs - repackLivePatch_.matchedTickMs < repackLivePatch_.settleDelayMs) {
        repackLivePatch_.status = "Unpacked target bytes matched; waiting post-unpack settle delay...";
        return;
    }

    size_t appliedCount = 0;
    std::string writeErr;
    ProcessMemorySession writeSession;
    ProcessMemoryOpenOptions writeOpenOpts;
    writeOpenOpts.requestWrite = true;
    writeOpenOpts.allowReadOnlyFallback = false;
    if (!writeSession.open(repackLivePatch_.pid, writeOpenOpts, &writeErr)) {
        if (writeErr.empty()) writeErr = "could not open write access to target process";
    } else if (writeSession.snapshot().identity != repackLivePatch_.identity) {
        writeErr = "target process identity changed before patch write";
    } else {
        for (const auto& sp : repackLivePatch_.spans) {
            ProcessMemoryWriteOptions wo;
            wo.allowProtectionChange = true;
            const auto res = writeSession.write(
                repackLivePatch_.identity, repackLivePatch_.moduleBase + sp.rva,
                sp.patchedBytes.data(), sp.patchedBytes.size(), wo);
            if (!res.ok()) {
                writeErr = res.error;
                break;
            }
            ++appliedCount;
        }
    }
    writeSession.close();

    repackLivePatch_.session.close();
    repackLivePatch_.active = false;
    if (!writeErr.empty()) {
        repackLivePatch_.status = "Live patch failed after " + std::to_string(appliedCount) + " span(s): " + writeErr;
        ui::Toast(ui::ToastKind::Error, repackLivePatch_.status);
    } else {
        repackLivePatch_.status = "Applied " + std::to_string(appliedCount) +
            " patch span(s) to live PID " + std::to_string(repackLivePatch_.pid) + " (disk .exe untouched).";
        ui::Toast(ui::ToastKind::Success, repackLivePatch_.status);
    }
}

void App::renderRepackPopup() {
    if (repackPopup_.open) {
        repackPopup_.open = false;
        if (repackPopup_.sourceDocument != ctx_.staticDocumentId() ||
            repackPopup_.sourceImageGeneration != ctx_.staticImageGeneration() ||
            repackPopup_.sourceImageRevision != ctx_.staticBinary().imageRevision()) {
            repackPopup_.result = {};
            repackPopup_.smokeResult = {};
            repackPopup_.sanitizeReport = {};
            repackPopup_.sanitizeSelected.clear();
            repackPopup_.error.clear();
        }
        ImGui::OpenPopup("Repack & Continue Testing");
    }
    prepareWorkbenchDialog(860.0f, 740.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Repack & Continue Testing", nullptr,
                                ImGuiWindowFlags_NoSavedSettings)) return;

    const BinaryFile& bin = ctx_.staticBinary();
    const bool validPe = bin.loaded() && !bin.isMappedImage() &&
        (bin.format() == BinFormat::PE32 || bin.format() == BinFormat::PE32Plus);
    const float k = theme::UiScale();

    ImGui::TextWrapped("Package patches for standard, packed, checksummed, or self-hashing protector executables (such as VMProtect / Themida). Automatic mode repairs PE header checksums & invalidated signatures in-place on protected/.NET/DLL binaries, or builds a full UPX0/UPX1 container on unpacked PEs.");
    bool recoveryBlocked = false;
    size_t enabledPatches = 0;
    bool hasProtectorOrPacked = false;
    if (validPe) {
        const ProjectState& proj = ctx_.staticProject();
        recoveryBlocked = proj.patchRecoveryPending;
        for (const auto& p : proj.patches) {
            bool enabled = true;
            if (p.patchSetId) {
                for (const auto& s : proj.patchSets)
                    if (s.id == p.patchSetId) { enabled = s.enabled; break; }
            }
            if (enabled) ++enabledPatches;
        }
        ImGui::Text("Active image: %s (%s, %zu bytes, %zu enabled patch record(s))",
                    proj.name.empty() ? bin.path().c_str() : proj.name.c_str(),
                    bin.is64Bit() ? "PE32+ x64" : "PE32 x86",
                    bin.bytes().size(), enabledPatches);
        const std::string parentPacked = ctx_.findOriginalPackedExecutable();
        if (!parentPacked.empty())
            ImGui::TextDisabled("Original packed sibling: %s", parentPacked.c_str());

        const auto& meta = ctx_.staticRuntimeMetadata();
        const auto& packer = meta.packer;
        const bool hasResidualProtector = std::any_of(
            packer.evidence.begin(), packer.evidence.end(),
            [](const PackerEvidence& ev) { return ev.code == "residual-protector-sections"; });
        const bool alreadyPacked = packer.applicable && packer.verdict == PackerVerdict::Packed;
        bool hasProtectorSec = hasResidualProtector;
        for (const auto& s : bin.sections()) {
            if (s.name.rfind(".vmp", 0) == 0 || s.name.rfind(".themida", 0) == 0 ||
                s.name.rfind(".winlic", 0) == 0 || s.name.rfind(".enigma", 0) == 0) {
                hasProtectorSec = true;
                break;
            }
        }
        hasProtectorOrPacked = hasProtectorSec || alreadyPacked;

        if (recoveryBlocked) {
            ImGui::TextColored(theme::col::bad(),
                "Blocked: Saved-patch recovery is pending on this project. Resolve it in Patches before repacking.");
        }
        if (hasResidualProtector) {
            ImGui::TextColored(theme::col::warn(),
                "Static-recovered protector image (.vmp/.themida): virtualized imports are uninitialized on disk, so saved .exe files crash (0xC0000005). Use 'Launch Untouched & Apply Patches Live' below to patch the real executable in memory after unpacking, or use 'Unpack via Passive Process Dump...'.");
        } else if (hasProtectorSec) {
            ImGui::TextColored(theme::col::warn(),
                "Commercial protector detected (%s): 'In-Place PE + CheckSum Repair' fixes PE CheckSum & invalidated Authenticode errors. If the protector also enforces an internal VM whole-file hash ('File corrupted!'), keep the original .exe untouched on disk and use 'Launch Untouched & Apply Patches Live' below!",
                packer.summary.empty() ? ".vmp/.themida" : packer.summary.c_str());
        } else if (alreadyPacked) {
            ImGui::TextColored(theme::col::warn(),
                "Packed binary detected (%s): prefer Static/Passive Unpack before container repacking, or use 'In-Place PE + CheckSum Repair' / 'Launch Untouched & Apply Patches Live'.",
                packer.summary.empty() ? "packed image" : packer.summary.c_str());
        }
        if (repackPopup_.sourceMode == 0 && enabledPatches == 0) {
            ImGui::TextColored(theme::col::warn(),
                "Note: 0 enabled byte patches are currently active.");
        }
    } else {
        ImGui::TextColored(theme::col::warn(), "Open an on-disk PE32 or PE32+ executable to use Repack & Continue Testing.");
    }

    ImGui::BeginDisabled(!validPe || recoveryBlocked);
    ImGui::SeparatorText("1. Zero-Byte Hardware Virtual Patching (Defeats Disk & In-Memory 'File corrupted!' CRCs)");
    ImGui::TextWrapped("Keeps the original .exe 100%% untouched on disk AND writes 0 bytes to RAM. Compiles up to 4 control-flow/return patches into CPU DR0-DR3 CONTEXT rules so continuous VMProtect/Themida memory CRC checks see pristine bytes.");
    if (enabledPatches >= 4) {
        ImGui::TextColored(theme::col::secondaryText(),
            "DR0-DR3 budget note: 4 patches occupy all 4 CPU debug registers once unpacked (extra patches beyond 4 are skipped); evicted ntdll anti-debug syscalls automatically fall back to byte-clean ntdll syscall-page NX mediation.");
    }
    ImGui::SetNextItemWidth(110.0f * k);
    ImGui::InputInt("Post-unpack settle (ms)", &repackPopup_.liveSettleDelayMs, 100, 500);
    repackPopup_.liveSettleDelayMs = std::clamp(repackPopup_.liveSettleDelayMs, 0, 30000);
    ImGui::SameLine();
    ImGui::SetNextItemWidth(110.0f * k);
    ImGui::InputInt("Timeout (ms)", &repackPopup_.liveTimeoutMs, 1000, 5000);
    repackPopup_.liveTimeoutMs = std::clamp(repackPopup_.liveTimeoutMs, 1000, 60000);

    const auto liveDbgSnap = ctx_.debug.snapshot();
    const bool debugBusy = liveDbgSnap.attached() || ctx_.debug.lifecycleSnapshot().busy;
    ImGui::BeginDisabled(enabledPatches == 0 || delayedStealthAttach_.active || repackLivePatch_.active || debugBusy);
    if (ImGui::Button("Launch Untouched -> Settle -> Zero-Byte DR Patches (Recommended)"))
        launchUntouchedWithZeroByteDrPatches(false);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip("Launches untouched .exe with ZERO debug flags so startup CRCs & syscall timing loops run natively, automatically pivots to Stealth Launch if ThreadHideFromDebugger is detected, or stealth-attaches post-settle with DR0-DR3 virtual patches.");
    }
    ImGui::SameLine();
    if (ImGui::Button("Immediate Stealth Launch + Zero-Byte DR Patches"))
        launchUntouchedWithZeroByteDrPatches(true);
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
        ImGui::SetTooltip("Use for early OEP checks that execute before the settle delay. Runs immediately under Byte-Clean Hide Debugger, keeping all 4 DRs on ntdll during TLS/unpack and arming DR0-DR3 virtual patches + byte-clean ntdll NX backing post-unpack.");
    }
    ImGui::EndDisabled();

    ImGui::BeginDisabled(enabledPatches == 0 || repackLivePatch_.active || delayedStealthAttach_.active);
    if (ImGui::Button("Write Bytes to RAM (Non-CRC Apps)"))
        launchUntouchedWithLivePatches();
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Writes patched bytes directly into live RAM with no debugger attached. Works against disk-only hash checks, but WILL trigger VMProtect/Themida continuous in-memory .text CRC ('File corrupted!').");
    ImGui::SameLine();
    if (ImGui::Button("Restore Untouched Baseline to Disk..."))
        saveUntouchedPristineBaseline();
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("If you previously overwrote the .exe via Save Binary As (causing 'File corrupted!'), save the reconstructed untouched original executable back to disk.");
    ImGui::SameLine();
    ImGui::BeginDisabled(enabledPatches == 0);
    if (ImGui::Button("Save Patch Launcher (.cmd)..."))
        (void)savePatchLauncher(false);
    ImGui::EndDisabled();
    if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
        ImGui::SetTooltip("Export a double-clickable .cmd + .dspatch launcher that runs with zero debuggers attached (pass --dr for hardware DR mode) while keeping the original .exe 100%% untouched on disk.");
    ImGui::SameLine();
    if (ImGui::Button("Unpack via Passive Process Dump..."))
        openPassiveDumpForCurrentTarget();
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Launch or observe the target without a debugger, wait for unpacking to settle, and rebuild a clean post-OEP PE.");
    if (!delayedStealthAttach_.status.empty()) {
        ImGui::TextColored(delayedStealthAttach_.active ? theme::col::accent() : theme::col::good(),
                           "%s", delayedStealthAttach_.status.c_str());
    }
    if (liveDbgSnap.antiDebug.active && !liveDbgSnap.antiDebug.policy.virtualPatchRules.empty()) {
        const auto& ad = liveDbgSnap.antiDebug;
        ImGui::TextColored(ad.virtualPatchesArmed > 0 ? theme::col::good() : theme::col::accent(),
            "Live Stealth Session (PID %u): DR virtual patches armed %llu/%zu | Patch hits: %llu | Concealed queries: %llu | Contexts masked: %llu | ntdll NX backing pages: %llu",
            liveDbgSnap.pid,
            static_cast<unsigned long long>(ad.virtualPatchesArmed),
            (std::min)(ad.policy.virtualPatchRules.size(), kDirectSyscallMaxDrSlots),
            static_cast<unsigned long long>(ad.virtualPatchHits),
            static_cast<unsigned long long>(ad.queryCallsConcealed),
            static_cast<unsigned long long>(ad.contextCallsMediated),
            static_cast<unsigned long long>(ad.directSyscallPagesArmed));
    }
    if (!repackLivePatch_.status.empty()) {
        ImGui::TextColored(repackLivePatch_.active ? theme::col::accent() : theme::col::secondaryText(),
                           "%s", repackLivePatch_.status.c_str());
    }

    ImGui::SeparatorText("2. Binary Integrity & Tamper Sanitizer");
    ImGui::TextWrapped("Scans PE headers (FORCE_INTEGRITY, Authenticode, CheckSum), imported integrity APIs (WinVerifyTrust, VMProtectIsValidImageCRC, CheckSumMappedFile), and candidate tamper-string branches. Heuristic branches are unchecked by default.");
    if (ImGui::Button("Scan Integrity & Tamper Checks"))
        runIntegritySanitizeScan();
    if (repackPopup_.sanitizeReport.applicable) {
        ImGui::SameLine();
        bool anyCheckedPatch = false;
        for (size_t i = 0; i < repackPopup_.sanitizeReport.findings.size() &&
                           i < repackPopup_.sanitizeSelected.size(); ++i) {
            if (repackPopup_.sanitizeSelected[i] && repackPopup_.sanitizeReport.findings[i].canAutoPatch) {
                anyCheckedPatch = true;
                break;
            }
        }
        ImGui::BeginDisabled(!anyCheckedPatch);
        if (ImGui::Button("Apply Selected Sanitizations to Patches"))
            applySelectedSanitizePatches();
        ImGui::EndDisabled();

        ImGui::TextColored(repackPopup_.sanitizeReport.hasVirtualizedSelfCrc ? theme::col::warn() : theme::col::secondaryText(),
                           "%s", repackPopup_.sanitizeReport.summary.c_str());

        if (!repackPopup_.sanitizeReport.findings.empty()) {
            const float tableH = std::min(180.0f * k, (28.0f + 26.0f * static_cast<float>(repackPopup_.sanitizeReport.findings.size())) * k);
            if (ImGui::BeginTable("SanitizeFindingsTbl", 4,
                                  ImGuiTableFlags_Borders | ImGuiTableFlags_RowBg |
                                  ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                                  ImVec2(0.0f, tableH))) {
                ImGui::TableSetupColumn("Patch", ImGuiTableColumnFlags_WidthFixed, 46.0f * k);
                ImGui::TableSetupColumn("Confidence", ImGuiTableColumnFlags_WidthFixed, 84.0f * k);
                ImGui::TableSetupColumn("Finding & Mitigation", ImGuiTableColumnFlags_WidthStretch);
                ImGui::TableSetupColumn("Location", ImGuiTableColumnFlags_WidthFixed, 128.0f * k);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < repackPopup_.sanitizeReport.findings.size(); ++i) {
                    const auto& f = repackPopup_.sanitizeReport.findings[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));

                    ImGui::TableSetColumnIndex(0);
                    if (f.canAutoPatch && i < repackPopup_.sanitizeSelected.size()) {
                        bool sel = repackPopup_.sanitizeSelected[i] != 0;
                        if (ImGui::Checkbox("##sel", &sel))
                            repackPopup_.sanitizeSelected[i] = sel ? 1u : 0u;
                    } else if (f.headerHandledByInPlaceRepack) {
                        ImGui::TextDisabled("Hdr");
                    } else {
                        ImGui::TextDisabled("-");
                    }

                    ImGui::TableSetColumnIndex(1);
                    if (f.proven)
                        ImGui::TextColored(theme::col::good(), "Proven");
                    else
                        ImGui::TextColored(theme::col::warn(), "Candidate");

                    ImGui::TableSetColumnIndex(2);
                    ImGui::TextWrapped("%s", f.title.c_str());
                    if (!f.detail.empty()) {
                        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::secondaryText());
                        ImGui::TextWrapped("%s", f.detail.c_str());
                        ImGui::PopStyleColor();
                    }

                    ImGui::TableSetColumnIndex(3);
                    if (f.va != 0) {
                        char vaBuf[32]{};
                        std::snprintf(vaBuf, sizeof(vaBuf), "0x%llX", static_cast<unsigned long long>(f.va));
                        ImGui::TextUnformatted(vaBuf);
                        ImGui::SameLine();
                        if (ImGui::SmallButton("View")) {
                            ctx_.gotoAddress(ImageVA{f.va});
                            ImGui::CloseCurrentPopup();
                        }
                    } else {
                        ImGui::TextDisabled("PE Header");
                    }

                    ImGui::PopID();
                }
                ImGui::EndTable();
            }
        }
    }

    ImGui::SeparatorText("3. On-Disk Repack Strategy & Context Carryover");
    const char* stratItems[] = {
        "Automatic (In-Place CheckSum Repair for protectors/.NET/DLLs, UPX0/UPX1 Container for unpacked PEs)",
        "Standalone UPX0/UPX1 Container (loader stub, header/section restore, .pdata, TLS, .rsrc)",
        "In-Place PE + CheckSum & Signature Repair (preserves exact layout/offsets, recalculates PE CheckSum)"
    };
    ImGui::SetNextItemWidth(620.0f * k);
    ImGui::Combo("Strategy", &repackPopup_.strategy, stratItems, IM_ARRAYSIZE(stratItems));
    ImGui::RadioButton("Active working image (include enabled byte patches)", &repackPopup_.sourceMode, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Pristine baseline image (unpatched)", &repackPopup_.sourceMode, 1);
    if (repackPopup_.strategy != 1) {
        ImGui::Checkbox("Strip invalidated Authenticode signature & FORCE_INTEGRITY when patched", &repackPopup_.stripInvalidatedAuthenticode);
    }
    ImGui::Checkbox("Carry analyst comments, renames, bookmarks & provenance", &repackPopup_.carryContext);
    ImGui::SameLine();
    ImGui::Checkbox("Load saved PE into workspace", &repackPopup_.loadAfterSave);

    if (ImGui::Button("Run On-Disk Repack & Verify", ImVec2(240.0f * k, 0)))
        runRepackBuild();
    ImGui::EndDisabled();

    if (!repackPopup_.error.empty())
        ImGui::TextColored(theme::col::bad(), "%s", repackPopup_.error.c_str());

    if (repackPopup_.result.ok) {
        const auto& r = repackPopup_.result;
        if (!r.warnings.empty()) {
            ImGui::SeparatorText("Repack Warnings");
            ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
            ImGui::TextWrapped("Completed with %zu warning(s) — review before running:", r.warnings.size());
            for (const auto& warn : r.warnings) {
                ImGui::Bullet();
                ImGui::TextWrapped("%s", warn.c_str());
            }
            ImGui::PopStyleColor();
        }

        ImGui::SeparatorText("Verified On-Disk Output");
        const char* modeLabel = r.strategyUsed == PeRepackStrategy::InPlaceChecksumRepair
            ? "In-Place CheckSum-Repaired PE"
            : "UPX0/UPX1 Stream Container";
        if (r.warnings.empty()) {
            ImGui::TextColored(theme::col::good(),
                "%s verified (Adler-32 0x%08X, PE CheckSum 0x%08X)",
                modeLabel, r.payloadAdler32, r.peCheckSum);
        } else {
            ImGui::TextColored(theme::col::warn(),
                "%s built (Adler-32 0x%08X, PE CheckSum 0x%08X) — %zu warning(s) above",
                modeLabel, r.payloadAdler32, r.peCheckSum, r.warnings.size());
        }
        ImGui::Text("Arch: %s | Input: %u bytes | Output PE: %zu bytes | Patched bytes: %zu (%zu mapped span(s))",
                    r.is64 ? "PE32+ (x64)" : "PE32 (x86)",
                    r.payloadSize, r.packedSize, r.appliedPatchByteCount, r.mappedPatchSpans.size());
        if (r.strategyUsed == PeRepackStrategy::UpxContainer) {
            ImGui::Text("Stub Entry RVA: 0x%08X | Tail Jump RVA: 0x%08X -> Original Entry RVA: 0x%08X",
                        r.stubEntryRva, r.tailJumpRva, r.originalEntryRva);
        }
        for (const auto& note : r.notes)
            ImGui::BulletText("%s", note.c_str());

        ImGui::SeparatorText("Static Startup Gate Smoke Test");
        ImGui::SetNextItemWidth(160.0f * k);
        ImGui::InputText("Login Name##rp", repackPopup_.testLoginName, sizeof(repackPopup_.testLoginName));
        ImGui::SameLine();
        ImGui::SetNextItemWidth(130.0f * k);
        ImGui::InputText("Login Date##rp", repackPopup_.testLoginDate, sizeof(repackPopup_.testLoginDate));
        ImGui::SameLine();
        ImGui::SetNextItemWidth(140.0f * k);
        ImGui::InputText("License Key##rp", repackPopup_.testLicenseKey, sizeof(repackPopup_.testLicenseKey));
        if (ImGui::Button("Smoke-Test Startup Gates")) {
            StartupCandidateInput cand;
            cand.loginName = repackPopup_.testLoginName;
            cand.loginDate = repackPopup_.testLoginDate;
            cand.licenseKey = repackPopup_.testLicenseKey;
            repackPopup_.smokeResult = SimulatePackedPeBytesSmokeTest(r.packedPe, cand);
        }
        if (repackPopup_.smokeResult.ran) {
            ImGui::TextColored(repackPopup_.smokeResult.startupAllowed ? theme::col::good() : theme::col::warn(),
                               "%s", repackPopup_.smokeResult.headline.c_str());
            for (const auto& step : repackPopup_.smokeResult.traceSteps)
                ImGui::TextDisabled("  %s", step.c_str());
        }

        ImGui::Separator();
        if (ImGui::Button("Save Repacked PE...", ImVec2(180.0f * k, 0)))
            saveRepackedArtifact(repackPopup_.loadAfterSave, false);
        ImGui::SameLine();
        const bool canLaunchNow = !ctx_.debug.snapshot().attached() && !ctx_.debug.lifecycleSnapshot().busy;
        ImGui::BeginDisabled(!canLaunchNow);
        if (ImGui::Button("Save & Launch under Debugger..."))
            saveRepackedArtifact(repackPopup_.loadAfterSave, true);
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button("Open Startup Prerequisites")) {
            ctx_.requestedStartupPrerequisites = true;
            ctx_.requestedTab = "Binary View";
            ImGui::CloseCurrentPopup();
        }
    }

    ImGui::Separator();
    if (ImGui::Button("Close")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::renderAntiDebugPopup() {
    auto syncPinnedRvasText = [&] {
        const std::string formatted = FormatPinnedDirectSyscallRvas(antiDebugDraft_.pinnedDirectSyscallRvas);
        std::snprintf(antiDebugPinnedRvasBuf_.data(), antiDebugPinnedRvasBuf_.size(), "%s", formatted.c_str());
    };
    if (antiDebugPopupOpen_) {
        antiDebugPopupOpen_ = false;
        antiDebugDraft_ = ctx_.debug.antiDebugPolicy();
        syncPinnedRvasText();
        antiDebugError_.clear();
        ImGui::OpenPopup("Hide Debugger / Anti-Anti-Debug");
    }
    prepareWorkbenchDialog(780.0f, 700.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Hide Debugger / Anti-Anti-Debug", nullptr,
                                ImGuiWindowFlags_NoSavedSettings)) return;

    const DbgSnapshot snap = ctx_.debug.snapshot();
    const bool attached = snap.attached();
    ImGui::TextWrapped("This session policy conceals common debugger observations while preserving the workbench's own breakpoints. Every option is off by default. Detach attempts a conditional, best-effort restore; target-modified fields or code are not overwritten.");
    {
        bool stealthToggle = ctx_.stealthMode;
        if (ImGui::Checkbox("Stealth Mode (obfuscate process naming & hide debugger signatures during static analysis)", &stealthToggle)) {
            setStealthMode(stealthToggle, false);
        }
        if (ctx_.stealthMode && !IsCurrentProcessStealthNamed() && !attached) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Relaunch Obfuscated")) {
                if (relaunchIntoStealthHost()) {
                    ImGui::CloseCurrentPopup();
                    ImGui::EndPopup();
                    return;
                }
            }
            if (ImGui::IsItemHovered()) {
                ImGui::SetTooltip("Stage and relaunch immediately under a neutral %%TEMP%%\\WorkspaceHost\\WinWorkspaceHost_*.exe process name.");
            }
        }
    }
    if (attached)
        ImGui::TextColored(theme::col::warn(),
                           "Policy is session-atomic. Detach before changing it; live statistics remain visible below.");

    ImGui::BeginDisabled(attached);
    if (ImGui::Button("Recommended (Protector-Safe)")) {
        const auto savedPinned = antiDebugDraft_.pinnedDirectSyscallRvas;
        antiDebugDraft_ = RecommendedAntiDebugPolicy();
        antiDebugDraft_.pinnedDirectSyscallRvas = savedPinned;
        syncPinnedRvasText();
    }
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Byte-clean stealth: conceals PEB/heap flags, uses hardware entry BP, neutralizes invalid-handle exceptions, and intercepts direct x64 syscalls (0F 05) via NX-only pages + DR0-DR3 promotion WITHOUT writing 0xCC into ntdll.dll or target code (safe for VMProtect / Themida integrity checks).");
    ImGui::SameLine();
    if (ImGui::Button("API Hook Coverage (patches ntdll)")) {
        antiDebugDraft_ = ApiHookAntiDebugPolicy();
        syncPinnedRvasText();
    }
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Installs INT3 traps on ntdll debug-query/context/clock exports. Avoid on protectors like VMProtect that hash ntdll.dll in memory (causes 0xC0000005).");
    ImGui::SameLine();
    if (ImGui::Button("Disable all")) {
        antiDebugDraft_ = {};
        syncPinnedRvasText();
    }

    ImGui::SeparatorText("Environment & integrity protection");
    ImGui::Checkbox("Preserve code & ntdll.dll byte integrity (no INT3 hooks - required for VMProtect / Themida)", &antiDebugDraft_.preserveCodeIntegrity);
    ImGui::Checkbox("Hide PEB BeingDebugged flag (IsDebuggerPresent / direct PEB reads)", &antiDebugDraft_.hideBeingDebugged);
    ImGui::Checkbox("Normalize PEB NtGlobalFlag debug flags", &antiDebugDraft_.normalizePeb);
    ImGui::TextWrapped("%s", antiDebugDraft_.hideBeingDebugged
        ? "PEB BeingDebugged is cleared to 0; Pause and Detach temporarily re-expose it across verified wake breakpoints."
        : "PEB BeingDebugged remains unchanged unless selected above.");
    ImGui::Checkbox("Normalize validated process-heap debug flags", &antiDebugDraft_.normalizeProcessHeap);

    ImGui::SeparatorText("Native query & breakpoint mediation");
    ImGui::Checkbox("Use hardware execute breakpoint for Launch-at-Entry (preserves packed stub CRC)", &antiDebugDraft_.hardwareEntryBreakpoint);
    ImGui::Checkbox("Byte-clean ntdll.dll syscall DR0-DR3 traps (CheckRemoteDebuggerPresent / GetContext / SetThread)", &antiDebugDraft_.byteCleanNtdllDrHooks);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Places hardware execute traps directly on ntdll's 0F 05 syscall instructions (NtQueryInformationProcess, NtGetContextThread, NtSetInformationThread, NtQuerySystemInformation) with ZERO 0xCC patches and ZERO page faults.");
    ImGui::Checkbox("Intercept direct x64 syscalls (0F 05) via NX-only pages + DR0-DR3 promotion (byte-clean)", &antiDebugDraft_.interceptDirectSyscalls);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Strips only EXECUTE (PAGE_READONLY/PAGE_READWRITE) on main-image pages with plausible 0F 05 sites so data reads/writes run at native speed with 0 faults, then promotes active syscall sites to DR0-DR3 and restores EXECUTE permanently.");
    ImGui::SetNextItemWidth(340.0f * theme::UiScale());
    if (ImGui::InputTextWithHint("Pinned direct-syscall RVAs (DR0-DR3)",
                                 "e.g. 0x2FF2313 (up to 3 hex RVAs; 0 page faults)",
                                 antiDebugPinnedRvasBuf_.data(), antiDebugPinnedRvasBuf_.size())) {
        std::vector<uint64_t> parsed;
        std::string parseErr;
        if (ParsePinnedDirectSyscallRvas(antiDebugPinnedRvasBuf_.data(), parsed, &parseErr)) {
            antiDebugDraft_.pinnedDirectSyscallRvas = std::move(parsed);
            antiDebugError_.clear();
        } else {
            antiDebugError_ = parseErr;
        }
    }
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Main-image RVAs armed directly on hardware execute registers (DR0-DR3) at startup: 0 page-protection changes, 0 data/non-syscall faults, survives VirtualProtect. Uncheck NX-only scan above to trap ONLY pinned RVAs.");
    ImGui::Checkbox("Neutralize invalid-handle close probes (first-chance 0xC0000008 + optional ntdll/syscall)", &antiDebugDraft_.neutralizeInvalidHandleClose);
    const bool queryMediationUnavailable = antiDebugDraft_.preserveCodeIntegrity && !antiDebugDraft_.usesDirectSyscallMediation();
    ImGui::BeginDisabled(queryMediationUnavailable);
    ImGui::Checkbox("Hide process debug port/object/flags queries", &antiDebugDraft_.hideProcessDebugQueries);
    ImGui::Checkbox("Hide kernel-debugger system query", &antiDebugDraft_.hideKernelDebuggerQuery);
    ImGui::Checkbox("Accept ThreadHideFromDebugger without losing control", &antiDebugDraft_.acceptThreadHideRequests);
    ImGui::Checkbox("Mask target-visible DR0-DR7 context queries", &antiDebugDraft_.maskDebugRegisters);
    ImGui::EndDisabled();

    ImGui::SeparatorText("Time virtualization");
    ImGui::BeginDisabled(antiDebugDraft_.preserveCodeIntegrity);
    ImGui::Checkbox("Synthetic monotonic QPC and system time (patches ntdll)", &antiDebugDraft_.syntheticClock);
    int rdtsc = static_cast<int>(antiDebugDraft_.rdtsc);
    const char* rdtscModes[] = { "Off", "Main executable", "All executable images" };
    ImGui::SetNextItemWidth(230.0f * theme::UiScale());
    if (ImGui::Combo("RDTSC / RDTSCP interception", &rdtsc, rdtscModes, IM_ARRAYSIZE(rdtscModes)))
        antiDebugDraft_.rdtsc = static_cast<RdtscInterception>(rdtsc);
    if (antiDebugDraft_.rdtsc != RdtscInterception::Off)
        ImGui::TextColored(theme::col::warn(),
                           "Software timing traps patch only statically proven reachable sites; generated/self-modifying code is not covered.");
    ImGui::EndDisabled();
    if (antiDebugDraft_.preserveCodeIntegrity)
        ImGui::TextColored(theme::col::good(),
                           "%s",
                           antiDebugDraft_.usesDirectSyscallMediation()
                               ? "Byte-clean protector mode active: zero 0xCC patches; direct syscalls mediated via DR0-DR3 / NX-only pages."
                               : "Byte-clean protector mode active: zero 0xCC patches will be written to ntdll.dll or target code.");
    else if (antiDebugDraft_.requiresNtdllHooks() || antiDebugDraft_.rdtsc != RdtscInterception::Off)
        ImGui::TextColored(theme::col::warn(),
                           "Note: INT3 patches in ntdll.dll or target code can trigger 0xC0000005 integrity crashes in VMProtect/Themida.");
    ImGui::EndDisabled();

    const AntiDebugCapabilityReport capabilities = BuildAntiDebugCapabilityReport(antiDebugDraft_);
    if (ImGui::BeginChild("##anti_debug_capabilities", ImVec2(0, 150.0f * theme::UiScale()),
                          ImGuiChildFlags_Borders)) {
        ImGui::TextColored(theme::col::good(), "Win32 debugger coverage");
        for (const std::string& line : capabilities.userModeCoverage)
            ImGui::BulletText("%s", line.c_str());
        if (!capabilities.beyondUserMode.empty()) {
            ImGui::TextColored(theme::col::warn(), "Not achievable from user mode (out of scope)");
            for (const std::string& line : capabilities.beyondUserMode)
                ImGui::BulletText("%s", line.c_str());
        }
    }
    ImGui::EndChild();

    // Cached static anti-debug indicator scan for the currently loaded binary.
    if (ctx_.staticBinary().loaded()) {
        auto policyDigest = [this](const AntiDebugPolicy& p) -> uint64_t {
            uint64_t h = 1469598103934665603ull;
            auto mix = [&](uint64_t v) { h ^= v; h *= 1099511628211ull; };
            mix(p.normalizePeb); mix(p.hideBeingDebugged); mix(p.normalizeProcessHeap);
            mix(p.hideProcessDebugQueries); mix(p.hideKernelDebuggerQuery);
            mix(p.acceptThreadHideRequests); mix(p.neutralizeInvalidHandleClose);
            mix(p.maskDebugRegisters); mix(p.hardwareEntryBreakpoint);
            mix(p.preserveCodeIntegrity); mix(p.byteCleanNtdllDrHooks);
            mix(p.interceptDirectSyscalls); mix(p.syntheticClock);
            mix(static_cast<uint64_t>(p.rdtsc));
            mix(p.pinnedDirectSyscallRvas.size());
            mix(ctx_.stealthMode ? 0xA55Au : 0x5AA5u);
            return h;
        };
        const DocumentResultIdentity curOwner = ctx_.staticResultIdentity();
        const uint64_t curPolicyDigest = policyDigest(antiDebugDraft_);
        if (!SameDocumentResultImage(antiDebugFindingsOwner_, curOwner) ||
            antiDebugFindingsPolicyDigest_ != curPolicyDigest) {
            antiDebugFindings_ = ScanStaticAntiDebugFindings(
                ctx_.staticBinary(), antiDebugDraft_, 128, ctx_.stealthMode);
            antiDebugFindingsOwner_ = curOwner;
            antiDebugFindingsPolicyDigest_ = curPolicyDigest;
        }
        ImGui::SeparatorText("Static Anti-Debug Indicators in Loaded Binary");
        if (antiDebugFindings_.empty()) {
            ImGui::TextDisabled("No static anti-debug APIs, PEB reads, RDTSC, or direct syscalls detected in the loaded image.");
        } else if (ImGui::BeginTable("##static_antidebug_tbl", 4,
                                     ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                     ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
                                     ImVec2(0, 120.0f * theme::UiScale()))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("Indicator", ImGuiTableColumnFlags_WidthFixed, 170.0f * theme::UiScale());
            ImGui::TableSetupColumn("Category", ImGuiTableColumnFlags_WidthFixed, 105.0f * theme::UiScale());
            ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 115.0f * theme::UiScale());
            ImGui::TableSetupColumn("Policy Status", ImGuiTableColumnFlags_WidthStretch);
            ImGui::TableHeadersRow();
            for (size_t i = 0; i < antiDebugFindings_.size(); ++i) {
                const auto& f = antiDebugFindings_[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(i));
                ImGui::TableSetColumnIndex(0);
                ImGui::TextUnformatted(f.indicator.c_str());
                if (ImGui::IsItemHovered() && !f.detail.empty())
                    ImGui::SetTooltip("%s", f.detail.c_str());
                ImGui::TableSetColumnIndex(1);
                ImGui::TextDisabled("%s", f.category.c_str());
                ImGui::TableSetColumnIndex(2);
                if (f.hasVA) {
                    char addrBuf[32];
                    std::snprintf(addrBuf, sizeof(addrBuf), "0x%llX", static_cast<unsigned long long>(f.va));
                    if (ImGui::SmallButton(addrBuf)) {
                        ctx_.gotoAddress(ImageVA{f.va});
                        ImGui::CloseCurrentPopup();
                    }
                } else {
                    ImGui::TextDisabled("-");
                }
                ImGui::TableSetColumnIndex(3);
                ImGui::TextColored(f.concealedByPolicy ? theme::col::good() : theme::col::warn(),
                                   "%s", f.concealedByPolicy ? "Concealed" : "Exposed");
                if (ImGui::IsItemHovered() && !f.mitigationNote.empty())
                    ImGui::SetTooltip("%s", f.mitigationNote.c_str());
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    }

    const AntiDebugSessionStats& s = snap.antiDebug;
    if (s.active || s.policy.enabled()) {
        ImGui::Text("%s: %llu field(s) normalized, %llu query call(s), %llu clock call(s), %llu RDTSC/RDTSCP instruction(s)",
                    attached && s.active ? "Live" : "Last session",
                    static_cast<unsigned long long>(s.memoryFieldsNormalized),
                    static_cast<unsigned long long>(s.queryCallsConcealed + s.contextCallsMediated),
                    static_cast<unsigned long long>(s.clockCallsSynthesized),
                    static_cast<unsigned long long>(s.rdtscInstructionsEmulated));
        if (s.memoryFieldsRestored || s.memoryFieldNormalizeFailures ||
            s.memoryFieldRestoreFailures || s.antiTrapRestoreFailures) {
            ImGui::TextDisabled("Environment: %llu field(s) restored; normalize/field-restore/trap-restore failures %llu/%llu/%llu.",
                static_cast<unsigned long long>(s.memoryFieldsRestored),
                static_cast<unsigned long long>(s.memoryFieldNormalizeFailures),
                static_cast<unsigned long long>(s.memoryFieldRestoreFailures),
                static_cast<unsigned long long>(s.antiTrapRestoreFailures));
        }
        if (s.directSyscallPagesArmed || s.directSyscallPinnedArmed ||
            s.directSyscallNtdllDrsArmed || s.directSyscallsObserved ||
            s.directSyscallNxExecFaults || s.exceptionContextsMasked ||
            s.debugObjectQueriesScrubbed) {
            ImGui::TextDisabled("Direct/ntdll syscalls (DR+NX): %llu ntdll DR(s), %llu pinned DR(s), %llu site(s) on %llu NX page(s); %llu NX fault(s) (%llu non-syscall, 0 data), %llu DR promo(s), %llu DR hit(s), %llu exc-CTX masked, %llu DebugObj scrubbed; %llu obs, %llu concealed.",
                static_cast<unsigned long long>(s.directSyscallNtdllDrsArmed),
                static_cast<unsigned long long>(s.directSyscallPinnedArmed),
                static_cast<unsigned long long>(s.directSyscallCandidateSites),
                static_cast<unsigned long long>(s.directSyscallPagesArmed),
                static_cast<unsigned long long>(s.directSyscallNxExecFaults),
                static_cast<unsigned long long>(s.directSyscallNonSyscallFaults),
                static_cast<unsigned long long>(s.directSyscallDrPromotions),
                static_cast<unsigned long long>(s.directSyscallDrHits),
                static_cast<unsigned long long>(s.exceptionContextsMasked),
                static_cast<unsigned long long>(s.debugObjectQueriesScrubbed),
                static_cast<unsigned long long>(s.directSyscallsObserved),
                static_cast<unsigned long long>(s.directSyscallsConcealed));
        }
        if (!s.recentDirectSyscalls.empty()) {
            if (ImGui::BeginChild("##direct_syscall_log", ImVec2(0, 96.0f * theme::UiScale()),
                                  ImGuiChildFlags_Borders)) {
                for (const DirectSyscallEventSummary& ev : s.recentDirectSyscalls) {
                    char loc[40]{};
                    if (ev.rva) std::snprintf(loc, sizeof(loc), "main+0x%llX", static_cast<unsigned long long>(ev.rva));
                    else std::snprintf(loc, sizeof(loc), "0x%llX", static_cast<unsigned long long>(ev.va));
                    ImGui::TextColored(ev.concealed ? theme::col::good() : theme::col::muted(),
                                       "%s  SSN=0x%X %s (class=%u) [%s, %s] x%llu%s%s",
                                       loc, ev.ssn, ev.callName.c_str(), ev.infoClass,
                                       ev.concealed ? "CONCEALED" : "pass-through",
                                       ev.viaDr ? "DR" : "NX",
                                       static_cast<unsigned long long>(ev.count),
                                       ev.reason.empty() ? "" : " - ",
                                       ev.reason.c_str());
                }
            }
            ImGui::EndChild();
        }
        if (s.rdtscDiscoveryBudgetTotal) {
            ImGui::TextDisabled("RDTSC discovery: %llu instruction(s), %llu/%llu budget remaining, %llu image(s) capped%s",
                static_cast<unsigned long long>(s.rdtscDiscoveryInstructions),
                static_cast<unsigned long long>(s.rdtscDiscoveryBudgetRemaining),
                static_cast<unsigned long long>(s.rdtscDiscoveryBudgetTotal),
                static_cast<unsigned long long>(s.rdtscDiscoveryImagesCapped),
                s.rdtscDiscoveryBudgetExhausted ? " (session exhausted)" : "");
        }
        if (s.clockRunIntervals) {
            const double resumedSeconds = s.clockQpcFrequency
                ? static_cast<double>(s.clockRunningQpcTicks) /
                    static_cast<double>(s.clockQpcFrequency)
                : 0.0;
            ImGui::TextDisabled("Synthetic time advanced %.3f s across %llu resumed run interval(s); debugger-paused time excluded%s.",
                                resumedSeconds,
                                static_cast<unsigned long long>(s.clockRunIntervals),
                                s.clockRunIntervalsClamped ? " (one or more intervals safety-clamped)" : "");
        }
        for (const std::string& warning : s.warnings)
            ImGui::TextColored(theme::col::warn(), "%s", warning.c_str());
        if (s.warningsDropped || s.warningsDeduplicated)
            ImGui::TextDisabled("Anti-debug warnings bounded: %llu dropped, %llu duplicate occurrence(s) suppressed.",
                                static_cast<unsigned long long>(s.warningsDropped),
                                static_cast<unsigned long long>(s.warningsDeduplicated));
    }
    if (!antiDebugError_.empty())
        ImGui::TextColored(theme::col::bad(), "%s", antiDebugError_.c_str());

    ImGui::BeginDisabled(attached);
    if (ImGui::Button("Apply for next session", ImVec2(180.0f * theme::UiScale(), 0))) {
        std::vector<uint64_t> parsed;
        std::string error;
        if (!ParsePinnedDirectSyscallRvas(antiDebugPinnedRvasBuf_.data(), parsed, &error)) {
            antiDebugError_ = error;
        } else {
            antiDebugDraft_.pinnedDirectSyscallRvas = std::move(parsed);
            if (ctx_.debug.setAntiDebugPolicy(antiDebugDraft_, &error)) {
                ui::Toast(ui::ToastKind::Success,
                          antiDebugDraft_.enabled() ? "Debugger concealment policy armed for the next session."
                                                    : "Debugger concealment disabled.");
                ImGui::CloseCurrentPopup();
            } else antiDebugError_ = error;
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Close")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

std::string AppContext::findOriginalPackedExecutable() const {
    if (!staticBinary().loaded() || staticBinary().isMappedImage()) return {};
    const std::string& path = staticBinary().path();
    if (path.empty()) return {};

    const auto& prov = staticRuntimeMetadata().unpackProvenance;
    if (prov.present && !prov.sourcePath.empty() && prov.sourcePath != path) {
        std::error_code provEc;
        if (std::filesystem::is_regular_file(pathFromUtf8(prov.sourcePath), provEc) && !provEc)
            return prov.sourcePath;
    }

    static const char* const kRecoveredSuffixes[] = {
        ".static-unpacked.exe",
        ".static-recovered-analysis.exe",
        ".passive-recovered-analysis.exe",
        ".passive-reconstructed.exe",
        ".unpacked.exe",
        "_unpacked.exe",
        ".repacked.exe",
    };
    std::string lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    for (const char* suffix : kRecoveredSuffixes) {
        const size_t suffixLen = std::strlen(suffix);
        if (lower.size() <= suffixLen ||
            lower.compare(lower.size() - suffixLen, suffixLen, suffix) != 0)
            continue;
        const std::string candidate = path.substr(0, path.size() - suffixLen) + ".exe";
        std::error_code ec;
        if (std::filesystem::is_regular_file(pathFromUtf8(candidate), ec))
            return candidate;
    }
    return {};
}

std::string AppContext::findSavedUnpackedCreation() const {
    if (!staticBinary().loaded() || staticBinary().isMappedImage()) return {};
    const std::string& path = staticBinary().path();
    if (path.empty()) return {};
    // Only suggest an unpacked creation when we aren't already inside one.
    if (!findOriginalPackedExecutable().empty()) return {};

    std::string stem = path;
    std::string lower = path;
    std::transform(lower.begin(), lower.end(), lower.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.size() > 4 && lower.compare(lower.size() - 4, 4, ".exe") == 0) {
        stem = path.substr(0, path.size() - 4);
    }
    static const char* const kUnpackedCreations[] = {
        ".static-unpacked.exe",
        ".unpacked.exe",
        ".passive-reconstructed.exe",
        ".static-recovered-analysis.exe",
        ".passive-recovered-analysis.exe",
        "_unpacked.exe",
    };
    for (const char* suffix : kUnpackedCreations) {
        const std::string candidate = stem + suffix;
        std::error_code ec;
        if (std::filesystem::is_regular_file(pathFromUtf8(candidate), ec) && !ec)
            return candidate;
    }
    return {};
}

bool AppContext::launchAndDebug(std::string& err, bool breakAtEntry,
                                bool runAsInvoker, bool runFreely) {
    if (!binaryLaunchable()) {
        err = staticBinary().loaded() && !binaryDebugArchitectureMatches()
            ? std::string("the Win32 debugger requires a matching x86/x64 PE machine and decoder mode; active architecture is ") + ArchName(staticArch())
            : "the active image is not a launchable on-disk PE executable";
        return false;
    }

    const auto& packer = staticRuntimeMetadata().packer;
    const bool hasResidualProtector = std::any_of(
        packer.evidence.begin(), packer.evidence.end(),
        [](const PackerEvidence& ev) { return ev.code == "residual-protector-sections"; });

    bool isProtectorOrVm = false;
    std::string targetExe = staticBinary().path();
    if (hasResidualProtector) {
        isProtectorOrVm = true;
        const std::string origPacked = findOriginalPackedExecutable();
        if (!origPacked.empty()) {
            targetExe = origPacked;
            if (!debug.antiDebugPolicy().enabled() || debug.antiDebugPolicy().requiresNtdllHooks())
                (void)debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
            ui::Toast(ui::ToastKind::Info,
                "Launching original packed executable with Byte-Clean Hide Debugger (static artifact has uninitialized protector imports on disk).");
        } else {
            err = "this static-recovered protector artifact moved the entry past the protector stub, leaving runtime imports uninitialized on disk (launching it directly crashes with 0xC0000005). Open the original packed executable and use Hide & Run, or attach to a running process.";
            return false;
        }
    } else if (packer.applicable && packer.verdict == PackerVerdict::Packed) {
        isProtectorOrVm = std::any_of(
            packer.families.begin(), packer.families.end(),
            [](const PackerIdentification& fam) {
                return fam.cls == PackerClass::Protector || fam.cls == PackerClass::Virtualizer;
            });
        if (isProtectorOrVm) {
            if (!debug.antiDebugPolicy().enabled()) {
                (void)debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
                ui::Toast(ui::ToastKind::Info,
                    "Armed Byte-Clean Hide Debugger automatically for protector-packed target.");
            } else if (debug.antiDebugPolicy().requiresNtdllHooks() ||
                       debug.antiDebugPolicy().rdtsc != RdtscInterception::Off) {
                ui::Toast(ui::ToastKind::Warn,
                    "Active Hide Debugger policy patches ntdll/code with INT3, which can trigger 0xC0000005 in VMProtect/Themida. Switch to 'Recommended (Protector-Safe)' if startup crashes.");
            }
        }
    }

    // On protector/VM targets with Protector-Safe concealment active, run freely
    // through startup instead of occupying DR0 with an outer packer-stub entry BP
    // during TLS anti-debug initialization.
    if (isProtectorOrVm && debug.antiDebugPolicy().preserveCodeIntegrity && breakAtEntry && !runFreely) {
        runFreely = true;
        breakAtEntry = false;
    }

    DbgLaunchRequest request;
    request.executable = std::move(targetExe);
    request.breakAtEntry = breakAtEntry && !runFreely;
    request.runFreely = runFreely;
    request.runAsInvoker = runAsInvoker;
    return requestDebugLaunch(std::move(request), err) != 0;
}

void App::renderElevationPromptPopup() {
    if (elevationPromptOpen_) {
        elevationPromptOpen_ = false;
        ImGui::OpenPopup("Administrator Rights Required (Error 740)");
    }
    prepareWorkbenchDialog(580.0f, 0.0f);
    if (!ImGui::BeginPopupModal("Administrator Rights Required (Error 740)", nullptr,
                                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoSavedSettings))
        return;

    ImGui::TextWrapped("Windows blocked normal startup because this executable's manifest requests Administrator elevation (error 740):");
    if (!elevationPromptExecutable_.empty())
        ImGui::TextColored(theme::col::accent(), "%s", elevationPromptExecutable_.c_str());
    ImGui::Spacing();
    ImGui::TextWrapped("Choose 'Restart as Administrator' for full hardware/driver/SeDebugPrivilege access, or 'Launch as Invoker' to start and debug its user-mode code immediately without UAC elevation.");
    ImGui::Separator();

    if (!IsCurrentProcessElevated()) {
        if (ImGui::Button("Restart as Administrator...")) {
            ImGui::CloseCurrentPopup();
            relaunchAsAdministrator();
        }
        ImGui::SameLine();
    }
    if (ImGui::Button("Launch as Invoker (no UAC)")) {
        DbgLaunchRequest req;
        req.executable = elevationPromptExecutable_;
        req.breakAtEntry = elevationPromptBreakAtEntry_;
        req.runFreely = elevationPromptRunFreely_;
        req.runAsInvoker = true;
        std::string launchErr;
        if (!ctx_.requestDebugLaunch(std::move(req), launchErr))
            ui::Toast(ui::ToastKind::Error, "Launch as Invoker failed: " + launchErr);
        ImGui::CloseCurrentPopup();
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel")) {
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

void App::relaunchAsAdministrator() {
    if (IsCurrentProcessElevated()) {
        ui::Toast(ui::ToastKind::Info, "DisasmStudio is already running as Administrator.");
        return;
    }
    if (!ctx_.saveProject()) {
        ui::Toast(ui::ToastKind::Error, ctx_.projectSaveError.empty()
            ? "Could not save the current project before relaunching." : ctx_.projectSaveError);
        return;
    }
    const std::string reopenPath =
        (ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage())
            ? ctx_.staticBinary().path()
            : std::string();
    std::string error;
    if (RelaunchDisasmStudioElevated(reopenPath, &error)) {
        requestExit();
    } else if (!error.empty()) {
        ui::Toast(ui::ToastKind::Warn, error);
    }
}

void App::renderOpenAppPopup() {
    if (ctx_.requestedOpenAppDialog) {
        ctx_.requestedOpenAppDialog = false;
        openAppPopup_.open = true;
    }
    if (installedAppCatalog_.poll(openAppPopup_.apps, openAppPopup_.status)) {
        if (openAppPopup_.selected >= static_cast<int>(openAppPopup_.apps.size()))
            openAppPopup_.selected = -1;
    }
    if (openAppPopup_.open) {
        openAppPopup_.open = false;
        openAppPopup_.error.clear();
        installedAppCatalog_.requestRefresh();
        ImGui::OpenPopup("Open Installed / Running App");
    }

    const float scale = theme::UiScale();
    prepareWorkbenchDialog(860.0f, 620.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Open Installed / Running App", nullptr,
                                ImGuiWindowFlags_NoSavedSettings)) return;

    ImGui::TextWrapped("Discover running applications, Start Menu/Desktop shortcuts, Registry installs, and hidden %%LOCALAPPDATA%% tools without browsing hidden system folders.");
    ImGui::SetNextItemWidth(380.0f * scale);
    ui::SearchBox("##open_app_filter", "Search app name, exe, window title, PID, or path...",
                  openAppPopup_.filter, sizeof(openAppPopup_.filter));
    ImGui::SameLine();
    ImGui::BeginDisabled(installedAppCatalog_.busy());
    if (ImGui::Button("Refresh")) installedAppCatalog_.requestRefresh();
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Browse Disk...")) {
        ImGui::CloseCurrentPopup();
        openFileDialog();
        ImGui::EndPopup();
        return;
    }
    if (installedAppCatalog_.busy()) {
        ImGui::SameLine();
        ImGui::TextDisabled("Scanning apps...");
    }

    std::vector<int> visible;
    visible.reserve(openAppPopup_.apps.size());
    for (int i = 0; i < static_cast<int>(openAppPopup_.apps.size()); ++i) {
        if (MatchInstalledAppFilter(openAppPopup_.apps[static_cast<size_t>(i)], openAppPopup_.filter))
            visible.push_back(i);
    }
    if (openAppPopup_.selected < 0 && !visible.empty())
        openAppPopup_.selected = visible.front();

    ImGui::TextDisabled("Showing %zu of %zu discovered application(s)",
                        visible.size(), openAppPopup_.apps.size());
    if (!openAppPopup_.status.empty())
        ImGui::TextDisabled("%s", openAppPopup_.status.c_str());

    auto openSelectedBinary = [&](const InstalledAppInfo& app) -> bool {
        if (ctx_.beginBinaryLoadPath(app.path)) {
            openAppPopup_.error.clear();
            investigation_.cancel();
            investigationSubmittedGeneration_ = 0;
            investigationSubmittedLiveTarget_ = {};
            ctx_.requestedTab = "Binary View";
            ImGui::CloseCurrentPopup();
            return true;
        }
        openAppPopup_.error = ctx_.documentCommandError().empty()
            ? "Could not open " + app.path
            : ctx_.documentCommandError();
        return false;
    };

    const float footerReserve = 96.0f * scale;
    if (ImGui::BeginTable("##open_apps_table", 4,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
            ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
            ImVec2(0, (std::max)(140.0f * scale, ImGui::GetContentRegionAvail().y - footerReserve)))) {
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableSetupColumn("Application", ImGuiTableColumnFlags_WidthFixed, 200.0f * scale);
        ImGui::TableSetupColumn("Executable", ImGuiTableColumnFlags_WidthFixed, 145.0f * scale);
        ImGui::TableSetupColumn("Status / Source", ImGuiTableColumnFlags_WidthFixed, 150.0f * scale);
        ImGui::TableSetupColumn("Path", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableHeadersRow();

        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(visible.size()));
        while (clipper.Step()) {
            for (int r = clipper.DisplayStart; r < clipper.DisplayEnd; ++r) {
                const int idx = visible[static_cast<size_t>(r)];
                const InstalledAppInfo& app = openAppPopup_.apps[static_cast<size_t>(idx)];
                ImGui::TableNextRow();
                ImGui::PushID(idx);
                ImGui::TableSetColumnIndex(0);
                if (ImGui::Selectable(app.displayName.c_str(), openAppPopup_.selected == idx,
                                      ImGuiSelectableFlags_SpanAllColumns |
                                      ImGuiSelectableFlags_AllowDoubleClick)) {
                    openAppPopup_.selected = idx;
                    if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) &&
                        !ctx_.documentCommandPending()) {
                        openSelectedBinary(app);
                    }
                }
                if (ImGui::IsItemHovered()) {
                    ImGui::BeginTooltip();
                    ImGui::TextUnformatted(app.displayName.c_str());
                    if (!app.windowTitle.empty())
                        ImGui::Text("Window: %s", app.windowTitle.c_str());
                    if (app.running && app.pid)
                        ImGui::Text("Running PID: %u", app.pid);
                    ImGui::TextWrapped("Path: %s", app.path.c_str());
                    ImGui::EndTooltip();
                }
                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(app.exeName.c_str());
                ImGui::TableSetColumnIndex(2);
                if (app.running) {
                    ImGui::TextColored(theme::col::good(), "PID %u (%s)",
                                       app.pid, app.source.c_str());
                } else {
                    ImGui::TextDisabled("%s", app.source.c_str());
                }
                ImGui::TableSetColumnIndex(3);
                ImGui::TextUnformatted(app.path.c_str());
                ImGui::PopID();
            }
        }
        ImGui::EndTable();
    }

    const InstalledAppInfo* sel =
        (openAppPopup_.selected >= 0 &&
         openAppPopup_.selected < static_cast<int>(openAppPopup_.apps.size()))
            ? &openAppPopup_.apps[static_cast<size_t>(openAppPopup_.selected)]
            : nullptr;
    const DbgSnapshot snap = ctx_.debug.snapshot();
    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    const bool attached = snap.attached();

    ImGui::Checkbox("Arm Recommended Hide Debugger before Launch / Attach",
                    &openAppPopup_.armRecommendedHideDebugger);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Enables PEB/BeingDebugged concealment, hardware entry breakpoint, query/close neutralization and synthetic clock for packed or protected targets (e.g. VMProtect).");

    if (!openAppPopup_.error.empty())
        ImGui::TextColored(theme::col::bad(), "%s", openAppPopup_.error.c_str());

    auto armHideIfRequested = [&] {
        if (!openAppPopup_.armRecommendedHideDebugger || attached) return;
        const auto cur = ctx_.debug.antiDebugPolicy();
        if (!cur.enabled() || cur.requiresNtdllHooks())
            (void)ctx_.debug.setAntiDebugPolicy(RecommendedAntiDebugPolicy());
    };

    ImGui::BeginDisabled(!sel || ctx_.documentCommandPending());
    if (ImGui::Button("Open in Binary View") && sel)
        openSelectedBinary(*sel);
    ImGui::EndDisabled();

    ImGui::SameLine();
    ImGui::BeginDisabled(!sel || attached || lifecycle.busy || ctx_.managedDebugActive());
    if (ImGui::Button("Launch & Debug") && sel) {
        armHideIfRequested();
        DbgLaunchRequest req;
        req.executable = sel->path;
        req.runFreely = openAppPopup_.armRecommendedHideDebugger;
        req.breakAtEntry = !req.runFreely;
        std::string launchErr;
        if (!ctx_.documentCommandPending()) (void)ctx_.beginBinaryLoadPath(sel->path);
        if (ctx_.requestDebugLaunch(std::move(req), launchErr)) {
            openAppPopup_.error.clear();
            ImGui::CloseCurrentPopup();
        } else {
            openAppPopup_.error = "Launch failed: " + launchErr;
        }
    }
    ImGui::EndDisabled();

    ImGui::SameLine();
    ImGui::BeginDisabled(!sel || !sel->running || !sel->pid || attached || lifecycle.busy || ctx_.managedDebugActive());
    if (ImGui::Button("Attach Debugger") && sel) {
        armHideIfRequested();
        if (ctx_.debug.requestAttach(sel->pid, sel->creationTime,
                                     openAppPopup_.armRecommendedHideDebugger)) {
            openAppPopup_.error.clear();
            ImGui::CloseCurrentPopup();
        } else {
            openAppPopup_.error = "Could not start debugger attach.";
        }
    }
    ImGui::EndDisabled();

    ImGui::SameLine();
    ImGui::BeginDisabled(!sel || !sel->running || !sel->pid || attached || lifecycle.busy);
    if (ImGui::Button("Passive Dump...") && sel) {
        ctx_.requestedPassiveDumpPid = sel->pid;
        ctx_.requestedPassiveDump = true;
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndDisabled();

    if (!IsCurrentProcessElevated()) {
        ImGui::SameLine();
        if (ImGui::Button("Restart as Admin...")) {
            ImGui::CloseCurrentPopup();
            relaunchAsAdministrator();
        }
    }

    ImGui::SameLine();
    if (ImGui::Button("Close")) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::browsePassiveExecutable() {
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = GetActiveWindow();
    ofn.lpstrFilter = L"Windows executables and shortcuts\0*.exe;*.lnk\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;
    std::string rawPath;
    if (!utf8FromWide(file.data(), rawPath)) {
        passiveDumpPopup_.error = "Could not encode the selected launch path as UTF-8.";
        return;
    }
    std::string path;
    (void)ResolveOpenBinaryPath(rawPath, path);
    strncpy_s(passiveDumpPopup_.launchPath, path.c_str(), _TRUNCATE);
    const size_t slash = path.find_last_of("/\\");
    if (slash != std::string::npos) {
        const std::string directory = path.substr(0, slash);
        strncpy_s(passiveDumpPopup_.workingDirectory, directory.c_str(), _TRUNCATE);
    }
}

bool App::savePassiveDumpArtifacts(bool loadAfterSave) {
    const bool rebuilt = passiveDumpPopup_.result.rebuilt.success &&
                         !passiveDumpPopup_.result.rebuilt.image.empty();
    const bool manualOepValidated = rebuilt &&
        passiveDumpPopup_.result.oep.trust == PassiveOepTrust::ManualOepValidated;
    const bool capturedEntryValidated = rebuilt &&
        passiveDumpPopup_.result.artifactAssessment == PassiveArtifactAssessment::RebuiltRunnable;
    const std::vector<uint8_t>& bytes = rebuilt ? passiveDumpPopup_.result.rebuilt.image
                                                : passiveDumpPopup_.result.capture.bytes;
    if (bytes.empty()) {
        passiveDumpPopup_.error = "There is no captured image to save.";
        return false;
    }
    std::string baseName;
    utf8FromWide(passiveDumpPopup_.result.module.name.c_str(), baseName);
    if (baseName.empty()) baseName = "process";
    const size_t dot = baseName.find_last_of('.');
    if (dot != std::string::npos) baseName.resize(dot);
    baseName += rebuilt
        ? (capturedEntryValidated ? ".passive-reconstructed.exe" : ".passive-recovered-analysis.exe")
        : ".passive-capture.bin";

    const auto document = ctx_.staticDocumentId();
    const auto generation = ctx_.staticImageGeneration();
    const auto revision = ctx_.staticBinary().imageRevision();
    // Capture whether this request owns a launch; completion must not terminate
    // a later launch that happened to reuse the same popup.
    const auto capturedPid = passiveDumpPopup_.result.pid;
    const auto capturedGeneration = passiveResultGeneration_;
    std::string message;
    const bool queued = ctx_.saveBytesFile(baseName, bytes, message,
        rebuilt ? L"PE executable\0*.exe\0All Files\0*.*\0"
                : L"Mapped process capture\0*.bin\0All Files\0*.*\0",
        rebuilt ? L"exe" : L"bin",
        [this, document, generation, revision, capturedPid, capturedGeneration, rebuilt, manualOepValidated, loadAfterSave]
        (const ArtifactWriteResult& saved) {
            if (!saved.success || !saved.warning.empty()) return;
            if (rebuilt) ui::Toast(ui::ToastKind::Warn, manualOepValidated
                ? "Saved reconstructed PE; entry validated, runtime startup unverified."
                : "Saved reconstructed PE for analysis; entry and runtime startup remain unverified.");
            if (!rebuilt || !loadAfterSave || ctx_.staticDocumentId() != document || ctx_.staticImageGeneration() != generation ||
                ctx_.staticBinary().imageRevision() != revision || ctx_.binaryLoadPending()) return;
            std::string path;
            if (utf8FromWide(saved.path.c_str(), path) && ctx_.beginBinaryLoadPath(path)) {
                if (!passiveDumpService_.busy() && passiveResultGeneration_ == capturedGeneration &&
                    passiveDumpPopup_.result.pid == capturedPid &&
                    passiveDumpPopup_.result.launched && passiveDumpPopup_.result.launchContained) {
                    passiveDumpService_.terminateContainedLaunch();
                    passiveDumpPopup_.result.launchContained = false;
                }
                ctx_.requestedTab = "Binary View";
                pendingDocumentLoadOwner_ = PendingDocumentLoadOwner::PassiveDump;
            } else ui::Toast(ui::ToastKind::Error, "Artifact saved, but its background load could not start.");
        }, ".passive-report.txt", passiveDumpPopup_.result.report);
    if (!queued && !message.empty()) passiveDumpPopup_.error = message;
    if (queued) ui::Toast(ui::ToastKind::Info, message);
    return queued;
}

void App::renderPassiveDumpPopup() {
    if (ctx_.requestedPassiveDump) {
        passiveDumpPopup_.selectedPid = ctx_.requestedPassiveDumpPid;
        passiveDumpPopup_.open = true;
        ctx_.requestedPassiveDump = false;
        ctx_.requestedPassiveDumpPid = 0;
    }
    PassiveDumpResult completed;
    if (passiveDumpService_.tryTakeResult(completed)) {
        passiveDumpPopup_.result = std::move(completed);
        ++passiveResultGeneration_;
        passiveDumpPopup_.error = passiveDumpPopup_.result.error;
    }
    if (passiveDumpPopup_.open) {
        passiveDumpPopup_.open = false;
        if (!passiveDumpService_.busy()) {
            const uint32_t requestedPid = passiveDumpPopup_.selectedPid;
            passiveDumpPopup_.result = {};
            passiveDumpPopup_.error.clear();
            passiveDumpPopup_.processes = EnumeratePassiveProcesses();
            passiveDumpPopup_.selectedPid = requestedPid;
            passiveDumpPopup_.launchMode = passiveDumpPopup_.requestLaunchMode;
            passiveDumpPopup_.requestLaunchMode = false;
            passiveDumpPopup_.suspendFinal = true;
            passiveDumpPopup_.rebuildImports = true;
            passiveDumpPopup_.normalizeRelocations = true;
            passiveDumpPopup_.loadAfterSave = true;
            passiveDumpPopup_.timing = static_cast<int>(PassiveTiming::AutoSettle);
            passiveDumpPopup_.sampleIntervalMs = 250;
            passiveDumpPopup_.maxWatchMs = 60000;
            passiveDumpPopup_.stableSamples = 4;
            passiveDumpPopup_.manualOep[0] = '\0';
            if (passiveDumpPopup_.launchPath[0] == '\0' && ctx_.binaryLaunchable()) {
                strncpy_s(passiveDumpPopup_.launchPath, ctx_.staticBinary().path().c_str(), _TRUNCATE);
                const size_t slash = ctx_.staticBinary().path().find_last_of("/\\");
                if (slash != std::string::npos) {
                    const std::string directory = ctx_.staticBinary().path().substr(0, slash);
                    strncpy_s(passiveDumpPopup_.workingDirectory, directory.c_str(), _TRUNCATE);
                }
            }
        }
        ImGui::OpenPopup("Passive Process Dump");
    }

    prepareWorkbenchDialog(820.0f, 720.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Passive Process Dump", nullptr,
                                ImGuiWindowFlags_NoSavedSettings)) return;
    if (passiveDumpPopup_.closeAfterDocumentLoad) {
        passiveDumpPopup_.closeAfterDocumentLoad = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    const bool busy = passiveDumpService_.busy();
    const PassiveDumpProgress progress = passiveDumpService_.progress();

    ImGui::TextWrapped("Capture an existing process using query/read handles only, or launch normally without DEBUG flags and watch memory until writes and entropy settle. No code is injected and no target bytes are patched.");
    ImGui::BeginDisabled(busy);
    if (ImGui::RadioButton("Existing process", !passiveDumpPopup_.launchMode))
        passiveDumpPopup_.launchMode = false;
    ImGui::SameLine();
    if (ImGui::RadioButton("Launch and watch", passiveDumpPopup_.launchMode))
        passiveDumpPopup_.launchMode = true;

    if (!passiveDumpPopup_.launchMode) {
        if (ImGui::Button("Refresh processes"))
            passiveDumpPopup_.processes = EnumeratePassiveProcesses();
        ImGui::SameLine();
        ui::SearchBox("##passive_filter", "filter process...", passiveDumpPopup_.processFilter,
                      sizeof(passiveDumpPopup_.processFilter), 240.0f * theme::UiScale());
        if (ImGui::BeginChild("##passive_processes", ImVec2(0, 155.0f * theme::UiScale()),
                              ImGuiChildFlags_Borders)) {
            std::string filter = passiveDumpPopup_.processFilter;
            std::transform(filter.begin(), filter.end(), filter.begin(),
                           [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            for (const PassiveProcessInfo& process : passiveDumpPopup_.processes) {
                std::string name, path;
                utf8FromWide(process.imageName.c_str(), name);
                utf8FromWide(process.imagePath.c_str(), path);
                std::string hay = name + " " + path;
                std::transform(hay.begin(), hay.end(), hay.begin(),
                               [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                if (!filter.empty() && hay.find(filter) == std::string::npos) continue;
                char label[512];
                std::snprintf(label, sizeof(label), "%s  (PID %u)##passive%u",
                              name.empty() ? "<unknown>" : name.c_str(), process.pid, process.pid);
                if (ImGui::Selectable(label, passiveDumpPopup_.selectedPid == process.pid))
                    passiveDumpPopup_.selectedPid = process.pid;
                if (ImGui::IsItemHovered() && !path.empty()) ImGui::SetTooltip("%s", path.c_str());
            }
        }
        ImGui::EndChild();
    } else {
        ImGui::SetNextItemWidth(-125.0f * theme::UiScale());
        ImGui::InputText("Executable", passiveDumpPopup_.launchPath,
                         sizeof(passiveDumpPopup_.launchPath));
        ImGui::SameLine();
        if (ImGui::Button("Browse...")) browsePassiveExecutable();
        ImGui::SetNextItemWidth(-1.0f);
        ImGui::InputText("Arguments", passiveDumpPopup_.launchArguments,
                         sizeof(passiveDumpPopup_.launchArguments));
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("Optional Windows command tail. Quotes and backslashes follow CommandLineToArgvW rules; Core re-quotes every parsed argument safely.");
        ImGui::SetNextItemWidth(-145.0f * theme::UiScale());
        ImGui::InputText("Working directory", passiveDumpPopup_.workingDirectory,
                         sizeof(passiveDumpPopup_.workingDirectory));
        ImGui::SameLine();
        if (ImGui::Button("Use exe folder")) {
            const std::string executable = passiveDumpPopup_.launchPath;
            const size_t slash = executable.find_last_of("/\\");
            if (slash != std::string::npos) {
                const std::string directory = executable.substr(0, slash);
                strncpy_s(passiveDumpPopup_.workingDirectory, directory.c_str(), _TRUNCATE);
            }
        }
        ImGui::TextWrapped("Fresh launches are always assigned to a one-process kill-on-close Job while CREATE_SUSPENDED, then resumed. If containment setup fails, the process is terminated before its first instruction. This does not virtualize filesystem or network access.");
    }

    const char* timingModes[] = { "Immediate snapshot", "Manual capture", "Automatic settle" };
    ImGui::SetNextItemWidth(220.0f * theme::UiScale());
    ImGui::Combo("Capture timing", &passiveDumpPopup_.timing, timingModes, IM_ARRAYSIZE(timingModes));
    ImGui::InputInt("Sample interval (ms)", &passiveDumpPopup_.sampleIntervalMs, 50, 250);
    passiveDumpPopup_.sampleIntervalMs = std::clamp(passiveDumpPopup_.sampleIntervalMs, 100, 5000);
    if (passiveDumpPopup_.timing == static_cast<int>(PassiveTiming::AutoSettle)) {
        ImGui::InputInt("Maximum watch time (ms)", &passiveDumpPopup_.maxWatchMs, 1000, 5000);
        passiveDumpPopup_.maxWatchMs = std::clamp(passiveDumpPopup_.maxWatchMs, 1000, 10 * 60 * 1000);
        ImGui::InputInt("Stable samples required", &passiveDumpPopup_.stableSamples, 1, 2);
        passiveDumpPopup_.stableSamples = std::clamp(passiveDumpPopup_.stableSamples, 2, 32);
    }
    ImGui::Checkbox("Briefly suspend for the final coherent capture", &passiveDumpPopup_.suspendFinal);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Uses dynamically resolved NtSuspendProcess/NtResumeProcess only around final capture; failure falls back to read-only live capture.");
    ImGui::Checkbox("Match exact loaded exports and rebuild imports", &passiveDumpPopup_.rebuildImports);
    ImGui::Checkbox("Normalize relocations when transactionally safe", &passiveDumpPopup_.normalizeRelocations);
    ImGui::SetNextItemWidth(200.0f * theme::UiScale());
    ImGui::InputText("Optional OEP VA", passiveDumpPopup_.manualOep,
                     sizeof(passiveDumpPopup_.manualOep), ImGuiInputTextFlags_CharsHexadecimal);
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("A supplied VA is entry-validated only against an exactly captured executable page. Entry validation and zero disk-backfilled pages do not verify runtime startup. The original header entry remains unverified.");
    ImGui::EndDisabled();

    if (!busy) {
        const bool selectedAttached = !passiveDumpPopup_.launchMode &&
            ctx_.frameDebugSnapshot && ctx_.frameDebugSnapshot->attached() &&
            ctx_.frameDebugSnapshot->pid == passiveDumpPopup_.selectedPid;
        const bool sourceReady = passiveDumpPopup_.launchMode
            ? passiveDumpPopup_.launchPath[0] != '\0'
            : passiveDumpPopup_.selectedPid != 0 && !selectedAttached;
        if (selectedAttached)
            ImGui::TextColored(theme::col::warn(),
                               "Detach this PID first; a passive read cannot safely remove debugger-owned int3 bytes.");
        ImGui::BeginDisabled(!sourceReady);
        if (ImGui::Button("Start passive capture", ImVec2(180.0f * theme::UiScale(), 0))) {
            PassiveDumpRequest request;
            request.pid = passiveDumpPopup_.launchMode ? 0 : passiveDumpPopup_.selectedPid;
            bool sourceValid = true;
            if (passiveDumpPopup_.launchMode) {
                if (!wideFromUtf8(passiveDumpPopup_.launchPath, request.executable)) {
                    passiveDumpPopup_.error = "The executable path is not valid UTF-8.";
                    sourceValid = false;
                }
                std::vector<std::string> parsedArguments;
                std::string argumentError;
                if (sourceValid && !splitWindowsUserArguments(
                        passiveDumpPopup_.launchArguments, parsedArguments, argumentError)) {
                    passiveDumpPopup_.error = argumentError;
                    sourceValid = false;
                }
                if (sourceValid && parsedArguments.size() > 256) {
                    passiveDumpPopup_.error = "The launch command contains more than 256 arguments.";
                    sourceValid = false;
                }
                if (sourceValid) {
                    request.arguments.reserve(parsedArguments.size());
                    for (const std::string& argument : parsedArguments) {
                        std::wstring wide;
                        if (!wideFromUtf8(argument, wide)) {
                            passiveDumpPopup_.error = "A parsed launch argument is not valid UTF-8.";
                            sourceValid = false;
                            break;
                        }
                        request.arguments.push_back(std::move(wide));
                    }
                }
                if (sourceValid && passiveDumpPopup_.workingDirectory[0]) {
                    if (!wideFromUtf8(passiveDumpPopup_.workingDirectory,
                                      request.workingDirectory)) {
                        passiveDumpPopup_.error = "The working directory is not valid UTF-8.";
                        sourceValid = false;
                    } else {
                        const DWORD attrs = GetFileAttributesW(request.workingDirectory.c_str());
                        if (attrs == INVALID_FILE_ATTRIBUTES ||
                            !(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
                            passiveDumpPopup_.error = "The working directory does not exist or is not a directory.";
                            sourceValid = false;
                        }
                    }
                }
            }
            if (sourceValid) {
                request.timing = static_cast<PassiveTiming>(passiveDumpPopup_.timing);
                request.sampleIntervalMs = static_cast<uint32_t>(passiveDumpPopup_.sampleIntervalMs);
                request.settle.maxWatchMs = static_cast<uint64_t>(passiveDumpPopup_.maxWatchMs);
                request.settle.stableSamplesRequired = static_cast<uint32_t>(passiveDumpPopup_.stableSamples);
                request.suspendDuringFinalCapture = passiveDumpPopup_.suspendFinal;
                request.observeExactExportImports = passiveDumpPopup_.rebuildImports;
                request.normalizeRelocations = passiveDumpPopup_.normalizeRelocations;
                // A launch created by this modal is our owned, contained analysis
                // target. Cancelling the observation should not strand it running
                // invisibly after the result has no artifact/stop controls.
                request.terminateLaunchedOnCancel = passiveDumpPopup_.launchMode;
                bool optionsValid = true;
                uint64_t oep = 0;
                if (passiveDumpPopup_.manualOep[0]) {
                    if (!parseHexU64(passiveDumpPopup_.manualOep, oep)) {
                        passiveDumpPopup_.error =
                            "The optional OEP must be a complete hexadecimal virtual address.";
                        optionsValid = false;
                    } else {
                        request.hasManualOep = true;
                        request.manualOepVA = oep;
                    }
                }
                if (optionsValid) {
                    std::string error;
                    passiveDumpPopup_.result = {};
                    passiveDumpPopup_.error.clear();
                    if (!passiveDumpService_.start(std::move(request), &error))
                        passiveDumpPopup_.error = error;
                }
            }
        }
        ImGui::EndDisabled();
    } else {
        ImGui::SeparatorText("Capture progress");
        ImGui::Text("%s", progress.status.c_str());
        const float fraction = passiveDumpPopup_.maxWatchMs > 0
            ? std::clamp(static_cast<float>(progress.elapsedMs) /
                         static_cast<float>(passiveDumpPopup_.maxWatchMs), 0.0f, 1.0f) : 0.0f;
        ImGui::ProgressBar(fraction, ImVec2(-1, 0));
        ImGui::Text("PID %u | samples %u | stable %u | readable %u/%u pages | changed %.3f%% | entropy %.3f",
                    progress.pid, progress.samples, progress.stableSamples,
                    progress.readablePages, progress.totalPages,
                    progress.changedPageRatio * 100.0, progress.entropy);
        if (passiveDumpPopup_.timing == static_cast<int>(PassiveTiming::Manual) &&
            progress.phase == PassiveDumpPhase::Watching) {
            if (ImGui::Button("Capture now")) passiveDumpService_.requestCapture();
            ImGui::SameLine();
        }
        if (ImGui::Button("Cancel")) passiveDumpService_.cancel();
    }

    if (!passiveDumpPopup_.error.empty())
        ImGui::TextColored(theme::col::bad(), "%s", passiveDumpPopup_.error.c_str());
    if (!passiveDumpPopup_.result.capture.bytes.empty()) {
        ImGui::SeparatorText("Result");
        const PassiveDumpResult& result = passiveDumpPopup_.result;
        const bool rebuilt = result.rebuilt.success && !result.rebuilt.image.empty();
        const bool manualOepValidated = rebuilt &&
            result.oep.trust == PassiveOepTrust::ManualOepValidated;
        const bool capturedEntryValidated = rebuilt &&
            result.artifactAssessment == PassiveArtifactAssessment::RebuiltRunnable;
        const char* outcome = !rebuilt ? "Raw mapped capture retained"
                            : capturedEntryValidated ? "Reconstructed PE (entry validated; runtime unverified)"
                            : manualOepValidated
                                ? "Reconstructed analysis PE (manual OEP validated; disk backfill used)"
                                : "Reconstructed analysis PE (OEP unverified)";
        ImGui::TextColored(theme::col::warn(), "%s", outcome);
        ImGui::Text("PID %u | image 0x%llX + 0x%llX | readable/unreadable pages %u/%u | imports observed %zu",
                    result.pid, static_cast<unsigned long long>(result.module.base),
                    static_cast<unsigned long long>(result.module.size),
                    result.capture.readablePages, result.capture.unreadablePages,
                    result.observedImports.size());
        if (result.importObservationRequested) {
            ImGui::TextColored(theme::col::warn(),
                "Import identity evidence: %u ambiguous, %u incomplete slots",
                result.ambiguousImportSlots, result.incompleteImportSlots);
            ImGui::TextColored(result.importObservationCoherent ? theme::col::good()
                                                                : theme::col::warn(),
                               "Import snapshot: %s",
                               result.importObservationCoherent
                                   ? "remote exports captured in the final suspension window"
                                   : "best-effort live metadata (target was not suspended)");
        }
        if (result.memory.estimatedPeakBytes) {
            ImGui::TextDisabled("Admitted peak estimate %.1f MiB / %.1f MiB budget",
                static_cast<double>(result.memory.estimatedPeakBytes) / (1024.0 * 1024.0),
                static_cast<double>(result.memory.budgetBytes) / (1024.0 * 1024.0));
        }
        if (rebuilt) {
            ImGui::TextColored(theme::col::warn(),
                               "Entry RVA 0x%08X | Entry %s / runtime unverified", result.oep.entryRVA,
                               manualOepValidated ? "validated" : "UNVERIFIED");
            ImGui::TextWrapped("Reconstruction has not verified a fresh launch, TLS callbacks, or protected loader initialization.");
            if (manualOepValidated && !capturedEntryValidated)
                ImGui::TextWrapped("The manual OEP remains validated, but identity-checked disk backfill was used for missing discardable pages, so this artifact is analysis-only.");
            else if (!manualOepValidated)
                ImGui::TextWrapped("The unchanged PE-header entry may still be a loader/protector stub. A manually selected OEP validates an entry address; runtime startup remains unverified.");
        }
        // A static CRT entry recovered from the capture. For a packed target the
        // header entry is the stub and this is the real OEP; applying it fills
        // the OEP field so the analyst can re-dump with a validated entry.
        const PassiveRecoveredEntry& recovered = result.recoveredEntry;
        if (recovered.unique) {
            const uint64_t recoveredVA = result.module.base + recovered.entryRva;
            ImGui::TextColored(recovered.validatesAgainstCapture ? theme::col::good() : theme::col::warn(),
                "Recovered entry candidate: 0x%llX (static CRT entry, %.0f%%%s)",
                static_cast<unsigned long long>(recoveredVA), recovered.confidence * 100.0f,
                recovered.validatesAgainstCapture ? ", section-backed executable page" : ", unvalidated");
            if (!recovered.evidence.empty()) ImGui::TextWrapped("%s", recovered.evidence.c_str());
            const bool alreadyValidatedAtRecovered = manualOepValidated && result.oep.effectiveVA == recoveredVA;
            const bool alreadyFilled = std::strtoull(passiveDumpPopup_.manualOep, nullptr, 16) == recoveredVA;
            ImGui::BeginDisabled(busy || alreadyValidatedAtRecovered || !recovered.validatesAgainstCapture);
            if (ImGui::Button("Apply recovered OEP to capture")) {
                formatHexU64(passiveDumpPopup_.manualOep, sizeof(passiveDumpPopup_.manualOep), recoveredVA);
                std::string error;
                passiveDumpPopup_.error.clear();
                if (!passiveDumpService_.rebuildFromCapture(
                        passiveDumpPopup_.result, recoveredVA,
                        passiveDumpPopup_.normalizeRelocations, &error)) {
                    passiveDumpPopup_.error = error;
                }
            }
            ImGui::EndDisabled();
            ImGui::SameLine();
            ImGui::BeginDisabled(busy || alreadyFilled || !recovered.validatesAgainstCapture);
            if (ImGui::Button("Use recovered OEP (re-dump to validate)"))
                formatHexU64(passiveDumpPopup_.manualOep, sizeof(passiveDumpPopup_.manualOep), recoveredVA);
            ImGui::EndDisabled();
            if (recovered.validatesAgainstCapture && !alreadyValidatedAtRecovered)
                ImGui::SameLine(), ImGui::TextDisabled("rebuilds retained capture directly, or fills Optional OEP VA");
        } else if (recovered.ambiguous) {
            ImGui::TextDisabled("Entry recovery found multiple candidates; none surfaced. Select an OEP manually.");
        } else if (recovered.attempted) {
            ImGui::TextDisabled("Entry recovery found no supported CRT entry; the header entry may be a protector stub.");
        }
        for (const std::string& warning : result.warnings)
            ImGui::TextColored(theme::col::warn(), "%s", warning.c_str());
        for (const PeUnpackIssue& issue : result.rebuilt.issues) {
            const ImVec4 col = issue.severity == PeUnpackSeverity::Error ? theme::col::bad() :
                               issue.severity == PeUnpackSeverity::Warning ? theme::col::warn() :
                               theme::col::muted();
            ImGui::TextColored(col, "%s: %s", issue.code.c_str(), issue.message.c_str());
        }
        if (rebuilt)
            ImGui::Checkbox("Load saved PE into analysis", &passiveDumpPopup_.loadAfterSave);
        const char* saveLabel = !rebuilt ? "Save raw capture + report"
                              : capturedEntryValidated ? "Save reconstructed PE + report"
                              : manualOepValidated
                                  ? "Save analysis PE (disk backfill) + report"
                                  : "Save analysis PE (OEP unverified) + report";
        if (ImGui::Button(saveLabel))
            savePassiveDumpArtifacts(passiveDumpPopup_.loadAfterSave);
        if (result.launched && result.launchContained) {
            ImGui::SameLine();
            if (ImGui::Button("Terminate contained launch")) {
                passiveDumpService_.terminateContainedLaunch();
                passiveDumpPopup_.result.launchContained = false;
                ui::Toast(ui::ToastKind::Info, "Contained launch terminated.");
            }
        }
    }
    ImGui::Separator();
    ImGui::BeginDisabled(busy);
    const bool ownedLaunch = passiveDumpPopup_.result.launched &&
                             passiveDumpPopup_.result.launchContained;
    if (ImGui::Button(ownedLaunch ? "Close and terminate launch" : "Close")) {
        if (ownedLaunch) {
            passiveDumpService_.terminateContainedLaunch();
            passiveDumpPopup_.result.launchContained = false;
        }
        passiveDumpPopup_.result = {};
        passiveDumpPopup_.error.clear();
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndDisabled();
    ImGui::EndPopup();
}

// Documents are selected in the title capsule; only one navigation band and
// one execution band consume workspace height.
static float DocumentStripHeight() { return 0.0f; }

static float ToolbarRowHeight() {
    const float k = theme::UiScale();
    return std::max({30.0f * k, ImGui::GetFrameHeight(),
        ImGui::GetTextLineHeight() * 2.0f + 4.0f * k});
}

static float ToolbarHeight() {
    const float k = theme::UiScale();
    const float row = ToolbarRowHeight();
    return row + 10.0f * k;
}

// One flat label row, roughly one third shorter than the former two-line cards.
static float TabStripHeight() {
    const float k = theme::UiScale();
    return (std::max)(30.0f * k, ImGui::GetTextLineHeight() + 12.0f * k);
}

static float StatusStripHeight() {
    const float k = theme::UiScale();
    return (std::max)(24.0f * k, ImGui::GetTextLineHeight() + 8.0f * k);
}

void App::renderDocumentStrip(float width, float height) {
    const float k = theme::UiScale();
    const auto documents = ctx_.staticDocuments();
    const auto active = std::find_if(documents.begin(), documents.end(),
        [](const auto& document) { return document.active; });
    const bool documentMenuOpen = ImGui::IsPopupOpen("##all_documents") ||
        ImGui::IsPopupOpen("##document_context");
    const bool topologyBlocked = ctx_.documentCommandPending() || palette_.isOpen() ||
        (!documentMenuOpen && ImGui::IsPopupOpen(nullptr,
            ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel));
    std::optional<DocumentId> activate, close;
    std::string title = active != documents.end()
        ? (active->title.empty() ? "Untitled" : active->title) : "Open binary";
    if (active != documents.end() && active->mapped && title.rfind("[LIVE]", 0) != 0)
        title = "[LIVE] " + title;
    if (active != documents.end() && active->dirty) title += " *";
    const DbgSnapshot* debug = ctx_.frameDebugSnapshot;
    std::string pid;
    if (debug && debug->attached()) pid = "  /  pid " + std::to_string(debug->pid);
    const float pidWidth = ImGui::CalcTextSize(pid.c_str()).x;
    const bool showPid = width > pidWidth + 100.0f * k;
    const float labelRoom = (std::max)(1.0f, width - 34.0f * k - (showPid ? pidWidth : 0));
    std::string shown = title;
    while (shown.size() > 1 && ImGui::CalcTextSize(shown.c_str()).x > labelRoom) {
        size_t last = shown.size() - 1;
        while (last > 0 && (static_cast<unsigned char>(shown[last]) & 0xC0) == 0x80) --last;
        shown.resize(last);
    }
    if (shown != title) {
        while (shown.size() > 1 && ImGui::CalcTextSize((shown + "...").c_str()).x > labelRoom) {
            size_t last = shown.size() - 1;
            while (last > 0 && (static_cast<unsigned char>(shown[last]) & 0xC0) == 0x80) --last;
            shown.resize(last);
        }
        shown += "...";
    }
    const ImVec2 at = ImGui::GetCursorScreenPos();
    ImGui::BeginDisabled(topologyBlocked);
    if (ImGui::InvisibleButton("##document_list", ImVec2(width, height),
                              ImGuiButtonFlags_EnableNav)) ImGui::OpenPopup("##all_documents");
    const bool hovered = ImGui::IsItemHovered(), focused = ImGui::IsItemFocused();
    if (hovered && active != documents.end() && ImGui::IsMouseClicked(ImGuiMouseButton_Middle))
        close = active->id;
    ImDrawList* draw = ImGui::GetWindowDrawList();
    const float radius = height * 0.5f;
    draw->AddRectFilled(at, ImVec2(at.x + width, at.y + height),
        ImGui::GetColorU32(hovered || focused ? ImGuiCol_FrameBgHovered : ImGuiCol_FrameBg), radius);
    draw->AddRect(at, ImVec2(at.x + width, at.y + height),
        ImGui::GetColorU32(focused ? theme::col::accent() : theme::col::paneLine()), radius);
    const float textY = at.y + (height - ImGui::GetTextLineHeight()) * 0.5f;
    const ImVec4 clip(at.x + 10.0f * k, at.y, at.x + width - 23.0f * k, at.y + height);
    draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), ImVec2(at.x + 10.0f * k, textY),
        ImGui::GetColorU32(theme::col::secondaryText()), shown.c_str(), nullptr, 0, &clip);
    if (showPid) draw->AddText(ImVec2(at.x + width - 24.0f * k - pidWidth, textY),
        ImGui::GetColorU32(theme::col::secondaryText()), pid.c_str());
    const float cx = at.x + width - 12.0f * k, cy = at.y + height * 0.5f;
    const ImU32 ink = ImGui::GetColorU32(theme::col::secondaryText());
    draw->AddLine(ImVec2(cx - 3.0f * k, cy - k), ImVec2(cx, cy + 2.0f * k), ink, k);
    draw->AddLine(ImVec2(cx, cy + 2.0f * k), ImVec2(cx + 3.0f * k, cy - k), ink, k);
    if (ImGui::BeginPopupContextItem("##document_context")) {
        if (active != documents.end()) {
            if (!active->path.empty() && ImGui::MenuItem("Copy full path"))
                ImGui::SetClipboardText(active->path.c_str());
            if (ImGui::MenuItem("Close document", "Ctrl+W")) close = active->id;
        }
        if (ImGui::MenuItem("Open another binary...", "Ctrl+O")) openFileDialog();
        if (ImGui::MenuItem("Open installed / running app...", "Ctrl+Shift+O"))
            openAppPopup_.open = true;
        ImGui::EndPopup();
    }
    if (hovered) {
        ImGui::BeginTooltip();
        ImGui::TextUnformatted(title.c_str());
        if (active != documents.end() && !active->path.empty())
            ImGui::TextWrapped("%s", active->path.c_str());
        ImGui::TextDisabled("%zu / %u documents | Ctrl+Tab to switch | right-click for actions",
            documents.size(), (unsigned)DocumentManager::kMaxDocuments);
        ImGui::EndTooltip();
    }
    if (ImGui::BeginPopup("##all_documents")) {
        ImGui::TextDisabled("Open documents (%zu / %u)", documents.size(),
                            (unsigned)DocumentManager::kMaxDocuments);
        ImGui::Separator();
        for (size_t i = 0; i < documents.size(); ++i) {
            const auto& document = documents[i];
            ImGui::PushID((int)document.id.value);
            const std::string label = std::to_string(i + 1) + "  " +
                (document.mapped ? "[LIVE] " : "") +
                (document.title.empty() ? "Untitled" : document.title) + (document.dirty ? " *" : "");
            if (ImGui::MenuItem(label.c_str(), nullptr, document.active)) activate = document.id;
            if (ImGui::IsItemHovered() && ImGui::IsMouseClicked(ImGuiMouseButton_Middle)) close = document.id;
            if (ImGui::BeginPopupContextItem("##document_list_context")) {
                if (!document.path.empty() && ImGui::MenuItem("Copy full path"))
                    ImGui::SetClipboardText(document.path.c_str());
                if (ImGui::MenuItem("Close document")) close = document.id;
                ImGui::EndPopup();
            }
            ImGui::PopID();
        }
        ImGui::Separator();
        if (ImGui::MenuItem("Open another binary...", "Ctrl+O")) openFileDialog();
        if (ImGui::MenuItem("Open installed / running app...", "Ctrl+Shift+O"))
            openAppPopup_.open = true;
        if (ImGui::MenuItem("Open as Raw...")) openRawFileDialog();
        if (ImGui::MenuItem("Close active document", "Ctrl+W", false, active != documents.end()))
            close = active->id;
        ImGui::EndPopup();
    }
    ImGui::EndDisabled();
    // Commit only after the frame releases every document borrower, as before.
    if (close) {
        if (!ctx_.queueCloseStaticDocument(*close))
            ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
    } else if (activate && !ctx_.queueActivateStaticDocument(*activate)) {
        ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
    }
}

bool App::startExecutionHistory(const DbgSnapshot& captured) {
    if (ctx_.gmlExecutionMode || captured.state != DbgState::Paused ||
        captured.cleanupOnly ||
        !ctx_.debug.submit(DebugRecordingRequest{captured.pauseIdentity()})) {
        ui::Toast(ui::ToastKind::Warn,
            "Recording requires the same paused native thread and an idle execution command. Try again at a native stop.");
        return false;
    }
    executionHistoryView_.open = true;
    executionHistoryPoll_ = {};
    return true;
}

void App::refreshExecutionHistory(const DbgSnapshot& live) {
    const auto now = std::chrono::steady_clock::now();
    const bool sameTarget = DebugTargetIdentityMatches(
        executionHistory_.target, {live.pid, live.sessionGeneration});
    // Polling a running recorder is bounded; at a real pause the final path is
    // adopted immediately so Step Back cannot miss the terminal instruction.
    if (!sameTarget || live.state != DbgState::Running ||
        now - executionHistoryPoll_ >= std::chrono::milliseconds(100)) {
        executionHistoryPoll_ = now;
        if (ctx_.debug.executionHistorySnapshotIfChanged(executionHistory_))
            executionHistoryView_.sync(executionHistory_);
    }
}

std::string App::debuggerExitMessage(const DbgSnapshot& snap) {
    std::string message = "Debuggee exited";
    if (snap.processExit.observed && DebugTargetIdentityMatches(
            snap.processExit.target, {snap.pid, snap.sessionGeneration})) {
        if (snap.processExit.codeKnown) {
            char code[32];
            std::snprintf(code, sizeof(code), " (code 0x%08X)", snap.processExit.code);
            message += code;
        } else message += " (exit code unavailable)";
        if (snap.processExit.source == DebugProcessExitSource::ProcessHandle)
            message += " [confirmed by process handle; no exit debug event observed]";
    }
    return message + " - ending debug session";
}

void App::notifyDebuggerMutationFailure(const DbgSnapshot& snap) {
    const DebugTargetIdentity target{snap.pid, snap.sessionGeneration};
    if (!target.valid() || snap.state == DbgState::Detached) {
        lastDebugMutationTarget_ = {};
        lastDebugMutationRevision_ = 0;
        return;
    }
    if (!DebugTargetIdentityMatches(lastDebugMutationTarget_, target)) {
        lastDebugMutationTarget_ = target;
        lastDebugMutationRevision_ = 0;
    }
    if (snap.mutationErrorRevision <= lastDebugMutationRevision_) return;
    lastDebugMutationRevision_ = snap.mutationErrorRevision;
    if (!snap.mutationError.empty()) ui::Toast(ui::ToastKind::Error, snap.mutationError);
}

void App::renderDebugToolbar(const DbgSnapshot& s) {
    const float k    = theme::UiScale();
    const float commandRadius = ImGui::GetStyle().FrameRounding;
    const float docH = DocumentStripHeight();
    const float barH = ToolbarHeight();
    ImGuiViewport* vp = ImGui::GetMainViewport();
    const float toolbarY = vp->WorkPos.y + docH + TabStripHeight();
    const float rowH = ToolbarRowHeight();
    const float toolbarPaddingY = (barH - rowH) * 0.5f;
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x, toolbarY));
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x, barH));
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
                             ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding,
                        ImVec2(8.0f * k, toolbarPaddingY));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, theme::col::tableHeader());
    if (ImGui::Begin("##debugbar", nullptr, flags)) {
        // Bottom border line (wireframe panel chrome).
        ImGui::GetWindowDrawList()->AddLine(
            ImVec2(vp->WorkPos.x, toolbarY + barH - 1.0f),
            ImVec2(vp->WorkPos.x + vp->WorkSize.x,
                   toolbarY + barH - 1.0f),
            ImGui::GetColorU32(theme::col::paneLine()));

        Debugger& d = ctx_.debug;
        const auto lifecycle = d.lifecycleSnapshot();
        const bool attached = s.attached();
        const bool paused   = s.state == DbgState::Paused;
        const bool running  = s.state == DbgState::Running;
        const DebugTargetIdentity frameTarget{ s.pid, s.sessionGeneration };
        const auto gml = d.gameMakerSnapshot();
        const bool gmlTarget = DebugTargetIdentityMatches(gml.target, frameTarget);
        const bool gmlPaused = gmlTarget && paused && gml.state == GameMakerSessionState::Paused &&
            gml.stop && gml.stop->identity.tid == s.activeTid;
        bool executionRequested = false;
        auto nativeCommand = [&](DebugExecutionCommand command) {
            const auto result = d.submit(DebugExecutionRequest{command, s.pauseIdentity()});
            if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            return static_cast<bool>(result);
        };
        auto nativeRunTo = [&](RuntimeVA destination) {
            const auto result = d.submit(DebugRunToRequest{s.pauseIdentity(), destination, 0,
                DebugRunToSharing::AllowSupportedOwners});
            if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            return static_cast<bool>(result);
        };
        auto executionCommand = [&](GmlControlCommand command) {
            executionRequested = true;
            if (ctx_.gmlExecutionMode) {
                std::string error;
                if (!d.gameMakerCommand(command, gmlPaused ? gml.stop->identity : GmlPauseIdentity{}, error))
                    ui::Toast(ui::ToastKind::Warn, error);
            } else {
                switch (command) {
                case GmlControlCommand::Continue: nativeCommand(DebugExecutionCommand::Continue); break;
                case GmlControlCommand::Pause: d.pauseForSession(frameTarget); break;
                case GmlControlCommand::StepInto: nativeCommand(DebugExecutionCommand::StepInto); break;
                case GmlControlCommand::StepOver: nativeCommand(DebugExecutionCommand::StepOver); break;
                case GmlControlCommand::StepOut: nativeCommand(DebugExecutionCommand::StepOut); break;
                default: break;
                }
            }
        };
        if (gmlPaused && ctx_.gmlExecutionMode && ctx_.gmlAutoFollow &&
            ctx_.gmlFollowedStop != gml.stop->identity && gml.archive &&
            ctx_.staticBinary().gameMakerArchive() && ctx_.staticBinary().contentHash() == gml.archiveHash &&
            gml.stop->location.codeIndex < gml.archive->code.size()) {
            const auto& code = gml.archive->code[gml.stop->location.codeIndex];
            const uint64_t offset = code.bytecodeOffset + gml.stop->location.byteOffset;
            if (gml.archive->isInstructionOffset(offset)) {
                ctx_.gotoAddress(ds::ImageVA{offset});
                ctx_.gmlFollowedStop = gml.stop->identity;
            }
        }
        const bool loaded   = ctx_.staticBinary().loaded();
        const float commandH = rowH;
        const bool compactCommands = vp->WorkSize.x < 1000.0f * k;
        ImDrawList* dl = ImGui::GetWindowDrawList();
        auto commandWidth = [&](const char* icon, const char* fallback,
                                const char* label) {
            const char* glyph = compactCommands ? "" : ui::IconsLoaded() && icon ? icon : fallback;
            const float glyphW = (glyph && glyph[0])
                ? ImGui::CalcTextSize(glyph).x : 0.0f;
            const float labelW = ImGui::CalcTextSize(label).x;
            const float gap = glyphW > 0.0f ? 6.0f * k : 0.0f;
            return (std::max)(30.0f * k, 18.0f * k + glyphW + gap + labelW);
        };
        auto commandButton = [&](const char* id, const char* icon,
                                 const char* fallback, const char* label,
                                 const char* tip, bool hot, bool enabled) {
            const char* glyph = compactCommands ? "" : ui::IconsLoaded() && icon ? icon : fallback;
            const ImVec2 glyphSize = ImGui::CalcTextSize(glyph);
            const ImVec2 labelSize = ImGui::CalcTextSize(label);
            const float gap = glyph && glyph[0] ? 6.0f * k : 0.0f;
            const float width = commandWidth(icon, fallback, label);
            const ImVec2 p = ImGui::GetCursorScreenPos();
            if (!enabled) ImGui::BeginDisabled();
            const bool clicked = ImGui::InvisibleButton(id, ImVec2(width, commandH),
                ImGuiButtonFlags_EnableNav);
            const bool hovered = ImGui::IsItemHovered(
                ImGuiHoveredFlags_AllowWhenDisabled);
            const bool focused = ImGui::IsItemFocused();
            const bool held = ImGui::IsItemActive();
            if (!enabled) ImGui::EndDisabled();

            if (enabled) {
                dl->AddRectFilled(p, ImVec2(p.x + width, p.y + commandH),
                    ImGui::GetColorU32(held ? ImGuiCol_FrameBgActive
                        : hovered || focused ? ImGuiCol_FrameBgHovered : ImGuiCol_FrameBg),
                    commandRadius);
                dl->AddRect(p, ImVec2(p.x + width, p.y + commandH),
                    ImGui::GetColorU32(focused ? theme::col::accent() : theme::col::lineSoft()),
                    commandRadius, 0, focused ? 1.5f * k : k);
            } else if (hot) {
                ImVec4 fill = theme::col::accent();
                fill.w = hot ? (held ? 0.30f : 0.18f)
                             : held ? 0.20f : focused ? 0.14f : 0.10f;
                dl->AddRectFilled(p, ImVec2(p.x + width, p.y + commandH),
                                  ImGui::GetColorU32(fill), commandRadius);
            }
            const ImVec4 glyphCol = !enabled ? theme::col::muted()
                                  : hot ? theme::col::accent()
                                        : ImGui::GetStyleColorVec4(ImGuiCol_Text);
            const ImVec4 labelCol = enabled
                ? ImGui::GetStyleColorVec4(ImGuiCol_Text) : theme::col::muted();
            const float glyphY = p.y + (commandH - glyphSize.y) * 0.5f;
            const float labelY = p.y + (commandH - labelSize.y) * 0.5f;
            dl->AddText(ImVec2(p.x + 9.0f * k, glyphY),
                        ImGui::GetColorU32(glyphCol), glyph);
            dl->AddText(ImVec2(p.x + 9.0f * k + glyphSize.x + gap, labelY),
                        ImGui::GetColorU32(labelCol), label);
            if (hovered) ui::ItemTooltip(tip);
            return clicked && enabled;
        };
        auto commandDivider = [&] {
            const ImVec2 p = ImGui::GetCursorScreenPos();
            dl->AddLine(ImVec2(p.x, p.y + 3.0f * k),
                        ImVec2(p.x, p.y + commandH - 3.0f * k),
                        ImGui::GetColorU32(theme::col::lineSoft()), 1.0f * k);
            ImGui::Dummy(ImVec2(1.0f * k, commandH));
        };
        auto nextGroup = [&] {
            ImGui::SameLine(0.0f, 9.0f * k);
            commandDivider();
            ImGui::SameLine(0.0f, 9.0f * k);
        };
        auto nextCommand = [&] { ImGui::SameLine(0.0f, 3.0f * k); };

        const bool modePaused = !s.cleanupOnly && !lifecycle.busy && (ctx_.gmlExecutionMode ? gmlPaused : paused && s.registersValid && !gmlPaused);
        const bool modeRunning = !s.cleanupOnly && !lifecycle.busy && running && (!ctx_.gmlExecutionMode || (gmlTarget && gml.ready()));

        const bool lifecycleIdle = !lifecycle.busy;
        const bool canLaunch = lifecycleIdle && ctx_.binaryLaunchable();
        const bool canDebugDll = lifecycleIdle && ctx_.binaryDllDebuggable();
        const bool canRun = canLaunch || canDebugDll;
        const char* launchTip = canDebugDll
            ? "Debug DLL - choose a compatible host, export, and DLL breakpoint"
            : (loaded && !ctx_.binaryDebugArchitectureMatches())
            ? "Launch & Debug requires a matching x86/x64 PE machine and decoder mode"
            : (canLaunch || !loaded)
            ? "Launch & Debug - launch the loaded binary and break at its entry point"
            : "This image cannot be started directly; attach a process in Communications.";
        if (lifecycle.busy) {
            const bool cancellable = lifecycle.command != DbgLifecycleCommand::Detach &&
                lifecycle.state == DbgLifecycleState::Starting;
            if (commandButton("##cmd_primary", DS_ICON_STOP, "[]",
                    cancellable ? "Cancel startup" : "Stopping...",
                    "Debugger startup and cleanup run in the background",
                    true, cancellable)) d.cancelLifecycle(lifecycle.requestId);
        } else if (s.cleanupOnly) {
            if (commandButton("##cmd_primary", DS_ICON_STOP, "[]", "Retry Detach",
                    "Cleanup is incomplete. Retry restoring the target before ending this session.",
                    true, true)) d.requestDetach(frameTarget);
        } else if (attached) {
            if (running) {
                if (commandButton("##cmd_primary", DS_ICON_PAUSE, "||", "Pause",
                                  "Pause - break into the running process (F5)",
                                  true, modeRunning)) executionCommand(GmlControlCommand::Pause);
            } else if (commandButton("##cmd_primary", DS_ICON_PLAY, ">", "Continue",
                                     "Continue - resume until the next breakpoint (F5)",
                                     true, modePaused)) {
                executionCommand(GmlControlCommand::Continue);
            }
        } else {
            const char* primaryLabel = canDebugDll ? "Debug DLL"
                                     : compactCommands ? "Launch" : "Launch & Debug";
            if (commandButton("##cmd_primary", DS_ICON_PLAY, ">", primaryLabel,
                              launchTip, canRun, canRun)) {
                if (canDebugDll) ctx_.requestedDebugDll = true;
                else {
                    std::string error;
                    if (!ctx_.launchAndDebug(error))
                        ui::Toast(ui::ToastKind::Error, "Launch failed: " + error);
                }
            }
        }

        nextGroup();
        if (commandButton("##cmd_step_into", DS_ICON_DOWN, "v",
                          compactCommands ? "Into" : "Step Into",
                          "Step Into (F11) - one instruction, following calls",
                           false, modePaused)) executionCommand(GmlControlCommand::StepInto);
        nextCommand();
        if (commandButton("##cmd_step_over", DS_ICON_REDO, ">>",
                          compactCommands ? "Over" : "Step Over",
                          "Step Over (F10) - one instruction, stepping over calls",
                           false, modePaused)) executionCommand(GmlControlCommand::StepOver);
        nextCommand();
        if (commandButton("##cmd_step_out", DS_ICON_UP, "^",
                          compactCommands ? "Out" : "Step Out",
                          "Step Out (Shift+F11) - run until the current function returns",
                           false, modePaused)) executionCommand(GmlControlCommand::StepOut);

        nextGroup();
        if (commandButton("##cmd_follow_rip", nullptr, "", s.is32 ? "Follow EIP" : "Follow RIP",
                          "Open Live Assembly at the paused thread's native instruction and resume following it. Manual browsing releases follow.",
                          false, paused && !s.cleanupOnly && lifecycleIdle && !executionRequested &&
                              frameTarget.valid() && s.activeTid && s.registersValid))
            ctx_.followInstructionPointer(s);

        const bool historyCurrent = DebugTargetIdentityMatches(executionHistory_.target, frameTarget);
        const bool canBrowseBack = !ctx_.gmlExecutionMode && historyCurrent &&
            !executionHistory_.recording && executionHistoryView_.canStepBack(executionHistory_);
        const bool runtimeCursorCurrent = ctx_.runtimeCursorTarget.valid() &&
            DebugTargetIdentityMatches(frameTarget, ctx_.runtimeCursorTarget);
        const bool canRunToCursor = modePaused && !ctx_.gmlExecutionMode &&
            ctx_.runtimeCursorVA && runtimeCursorCurrent;
        const TraceCoverageSnapshot* tr = ctx_.frameTraceCoverageSnapshot;
        const bool traceOn = ctx_.traceSeedPlanning || (tr && tr->active) || s.traceOwnedSites != 0;
        uint64_t traceRuntimeBase = 0, traceRuntimeSize = 0;
        const bool exactTraceImage = ctx_.frameDebugSnapshot &&
            ctx_.debuggerRuntimeImage(*ctx_.frameDebugSnapshot,
                                      traceRuntimeBase, traceRuntimeSize);
        const bool traceStartEnabled = !s.cleanupOnly && (traceOn ||
            (modePaused && !ctx_.gmlExecutionMode && loaded && exactTraceImage));
        const bool showTrace = vp->WorkPos.x + vp->WorkSize.x - 8.0f * k - ImGui::GetItemRectMax().x >=
            commandWidth(DS_ICON_LIGHTNING, "tr", "Trace") + 110.0f * k;
        if (showTrace) {
            nextGroup();
            if (commandButton("##cmd_trace", DS_ICON_LIGHTNING, "tr", "Trace",
                          traceOn
                              ? "Stop Trace Coverage; collected coverage remains"
                              : exactTraceImage
                                  ? "Start one-shot basic-block Trace Coverage"
                                  : "Trace requires a paused matching x86/x64 module",
                          traceOn, traceStartEnabled)) {
            ctx_.requestedTraceToggle = true;
            ctx_.requestedTraceTarget = frameTarget;
            ctx_.requestedTab = "Binary View";
            }
        }

        // Secondary execution commands are available in More, leaving the
        // primary command row at one fixed height on every window width.
        const float trailingStart = ImGui::GetItemRectMax().x;
        const float toolbarRight = vp->WorkPos.x + vp->WorkSize.x - 8.0f * k;
        const float available = toolbarRight - trailingStart;
        const bool showAddress = available >= 490.0f * k;
        const bool showThread = available >= 270.0f * k;
        const bool showDetach = attached && available >= 350.0f * k;
        const bool showArmed = available >= 590.0f * k;
        const size_t armedBreakpoints = attached ? static_cast<size_t>(std::count_if(
            s.breakpoints.begin(), s.breakpoints.end(),
            [](const auto& breakpoint) { return breakpoint.enabled && breakpoint.armed; })) : 0;
        auto openBreakpoints = [&] {
            ctx_.requestedBreakpoints = true;
            ctx_.requestedTab = "Binary View";
        };
        if (showArmed) {
            nextGroup();
            char count[32];
            std::snprintf(count, sizeof(count), "%zu", armedBreakpoints);
            const float countW = (std::max)(20.0f * k, ImGui::CalcTextSize(count).x + 12.0f * k);
            const float labelW = ImGui::CalcTextSize("Armed").x;
            const float width = labelW + countW + 28.0f * k;
            const ImVec2 at = ImGui::GetCursorScreenPos();
            if (ImGui::InvisibleButton("##toolbar_armed", ImVec2(width, rowH),
                                      ImGuiButtonFlags_EnableNav)) openBreakpoints();
            ImVec4 tint = theme::col::bad(); tint.w = ImGui::IsItemHovered() ? 0.18f : 0.10f;
            ImVec4 edge = theme::col::bad(); edge.w = ImGui::IsItemFocused() ? 1.0f : 0.28f;
            dl->AddRectFilled(at, ImVec2(at.x + width, at.y + rowH), ImGui::GetColorU32(tint), rowH * 0.5f);
            dl->AddRect(at, ImVec2(at.x + width, at.y + rowH), ImGui::GetColorU32(edge), rowH * 0.5f);
            const float textY = at.y + (rowH - ImGui::GetTextLineHeight()) * 0.5f;
            dl->AddText(ImVec2(at.x + 12.0f * k, textY), ImGui::GetColorU32(theme::col::bad()), "Armed");
            const ImVec2 bubble(at.x + width - countW - 6.0f * k, at.y + (rowH - 20.0f * k) * 0.5f);
            dl->AddRectFilled(bubble, ImVec2(bubble.x + countW, bubble.y + 20.0f * k),
                ImGui::GetColorU32(theme::col::bad()), 10.0f * k);
            dl->AddText(ImVec2(bubble.x + (countW - ImGui::CalcTextSize(count).x) * 0.5f, textY),
                IM_COL32(255, 255, 255, 255), count);
            ui::ItemTooltip("Physically armed, enabled software breakpoints in this native session. Open Breakpoints.");
        }
        auto renderAddressControl = [&](float addressWidth) {
            bool mirrorValid = false;
            bool mirrorLive = false;
            uint64_t mirrorAddress = 0;
            DebugTargetIdentity mirrorTarget{};
            const bool cursorOwnerCurrent = !ctx_.cursorLive ||
                (attached && ctx_.cursorTarget.valid() &&
                 DebugTargetIdentityMatches(frameTarget, ctx_.cursorTarget));
            if (ctx_.hasCursor && cursorOwnerCurrent) {
                mirrorAddress = ctx_.cursorVA;
                mirrorValid = true;
                mirrorLive = ctx_.cursorLive;
                if (mirrorLive) mirrorTarget = frameTarget;
            } else if (loaded && ctx_.staticBinary().hasEntryPoint()) {
                mirrorAddress = ctx_.staticBinary().entryPointVA();
                mirrorValid = true;
            } else if (loaded) {
                mirrorAddress = ctx_.staticBinary().imageBase();
                mirrorValid = true;
            }
            if (!toolbarAddressEditing_ &&
                (mirrorValid != toolbarAddressMirrorValid_ ||
                 (mirrorValid && (mirrorAddress != toolbarAddressMirror_ ||
                                  mirrorLive != toolbarAddressMirrorLive_ ||
                                  mirrorTarget.pid != toolbarAddressMirrorTarget_.pid ||
                                  mirrorTarget.sessionGeneration !=
                                      toolbarAddressMirrorTarget_.sessionGeneration)))) {
                if (mirrorValid)
                    std::snprintf(toolbarAddress_, sizeof(toolbarAddress_), "0x%llX",
                                  (unsigned long long)mirrorAddress);
                else
                    toolbarAddress_[0] = 0;
                toolbarAddressMirror_ = mirrorAddress;
                toolbarAddressMirrorValid_ = mirrorValid;
                toolbarAddressMirrorLive_ = mirrorValid && mirrorLive;
                toolbarAddressMirrorTarget_ = toolbarAddressMirrorLive_
                    ? mirrorTarget : DebugTargetIdentity{};
            }

            ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, commandRadius);
            ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
            ImGui::PushStyleVar(ImGuiStyleVar_FramePadding,
                                ImVec2(10.0f * k, (rowH - ImGui::GetTextLineHeight()) * 0.5f));
            ImGui::PushStyleColor(ImGuiCol_FrameBg, theme::col::panelHeader());
            ImGui::PushStyleColor(ImGuiCol_Border, theme::col::lineSoft());
            ImGui::SetNextItemWidth(addressWidth);
            const bool gotoSubmitted = ImGui::InputTextWithHint(
                "##toolbar_address", "goto address", toolbarAddress_,
                sizeof(toolbarAddress_),
                ImGuiInputTextFlags_EnterReturnsTrue |
                ImGuiInputTextFlags_AutoSelectAll);
            toolbarAddressEditing_ = ImGui::IsItemActive();
            ui::ItemTooltip(toolbarAddressMirrorLive_
                                ? "Go to this live runtime address (Enter); editing it creates a static FILE-address request"
                                : "Go to a static virtual address (Enter)",
                            false);
            if (gotoSubmitted) {
                uint64_t address = 0;
                if (parseHexU64(toolbarAddress_, address)) {
                    const bool submitLive = toolbarAddressMirrorValid_ &&
                        toolbarAddressMirrorLive_ && address == toolbarAddressMirror_ &&
                        attached && toolbarAddressMirrorTarget_.valid() &&
                        DebugTargetIdentityMatches(frameTarget,
                                                   toolbarAddressMirrorTarget_);
                    toolbarAddressMirror_ = address;
                    toolbarAddressMirrorValid_ = true;
                    toolbarAddressMirrorLive_ = submitLive;
                    toolbarAddressMirrorTarget_ = submitLive
                        ? frameTarget : DebugTargetIdentity{};
                    if (submitLive) ctx_.gotoAddressLive(ds::RuntimeVA{address}, frameTarget);
                    else            ctx_.gotoAddress(ds::ImageVA{address});
                } else {
                    ui::Toast(ui::ToastKind::Error,
                              "The command-bar address must be hexadecimal.");
                }
            }
            ImGui::SameLine(0.0f, 0.0f);
            if (ImGui::ArrowButton("##toolbar_address_presets", ImGuiDir_Down))
                ImGui::OpenPopup("##toolbar_address_popup");
            ImGui::PopStyleColor(2);
            ImGui::PopStyleVar(3);

            auto chooseAddress = [&](const char* label, uint64_t address, bool live) {
                if (!ImGui::MenuItem(label)) return;
                std::snprintf(toolbarAddress_, sizeof(toolbarAddress_), "0x%llX",
                              (unsigned long long)address);
                toolbarAddressMirror_ = address;
                toolbarAddressMirrorValid_ = true;
                toolbarAddressMirrorLive_ = live;
                toolbarAddressMirrorTarget_ = live
                    ? frameTarget : DebugTargetIdentity{};
                if (live) ctx_.gotoAddressLive(ds::RuntimeVA{address}, frameTarget);
                else ctx_.gotoAddress(ds::ImageVA{address});
            };
            if (ImGui::BeginPopup("##toolbar_address_popup")) {
                char label[96];
                if (ctx_.hasCursor && cursorOwnerCurrent) {
                    std::snprintf(label, sizeof(label), "Cursor   0x%llX",
                                  (unsigned long long)ctx_.cursorVA);
                    chooseAddress(label, ctx_.cursorVA, ctx_.cursorLive);
                }
                if (loaded && ctx_.staticBinary().hasEntryPoint()) {
                    std::snprintf(label, sizeof(label), "Entry point   0x%llX",
                                  (unsigned long long)ctx_.staticBinary().entryPointVA());
                    chooseAddress(label, ctx_.staticBinary().entryPointVA(), false);
                }
                if (loaded) {
                    std::snprintf(label, sizeof(label), "Image base   0x%llX",
                                  (unsigned long long)ctx_.staticBinary().imageBase());
                    chooseAddress(label, ctx_.staticBinary().imageBase(), false);
                }
                if (attached && s.registersValid && !s.cleanupOnly) {
                    std::snprintf(label, sizeof(label), "Live RIP   0x%llX",
                                  (unsigned long long)s.regs.rip);
                    chooseAddress(label, s.regs.rip, true);
                    std::snprintf(label, sizeof(label), "Inspect RIP in Memory Tools   0x%llX",
                                  (unsigned long long)s.regs.rip);
                    if (ImGui::MenuItem(label))
                        ctx_.openMemoryToolsAt(RuntimeVA{s.regs.rip}, {s.pid, s.sessionGeneration});
                }
                ImGui::EndPopup();
            }
        };
        if (showAddress) {
            nextGroup();
            renderAddressControl(132.0f * k);
        }

        // Keep the thread and Detach group against the right edge, as in the
        // reference. Their popup retains the debugger's checked stop identity.
        char threadLabel[48];
        std::snprintf(threadLabel, sizeof(threadLabel), s.activeTid ? "Thread %u" : "Threads", s.activeTid);
        const float threadW = ImGui::CalcTextSize(threadLabel).x + 46.0f * k;
        const float detachW = showDetach ? commandWidth(DS_ICON_STOP, "X", "Detach") : 0.0f;
        const float moreW = ImGui::CalcTextSize("More").x + 28.0f * k;
        const float rightGroupW = moreW + (showThread ? threadW + 8.0f * k : 0.0f) +
            (showDetach ? detachW + 8.0f * k : 0.0f);
        ImGui::SameLine(0.0f, 8.0f * k);
        ImGui::SetCursorScreenPos(ImVec2((std::max)(ImGui::GetCursorScreenPos().x,
            toolbarRight - rightGroupW), toolbarY + toolbarPaddingY));
        if (showThread) {
            renderDebugSessionControls(s, threadW, rowH, executionRequested, true);
            ImGui::SameLine(0.0f, 8.0f * k);
        }
        if (showDetach) {
            if (commandButton("##cmd_detach", DS_ICON_STOP, "X", "Detach",
                "Stop debugging and detach from the process", false, true)) d.requestDetach(frameTarget);
            ImGui::SameLine(0.0f, 8.0f * k);
        }
        // The address editor establishes the row's taller text baseline. Match
        // that baseline for this native button so ItemSize cannot add an extra
        // invisible line-height offset below the otherwise fixed command band.
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding,
            ImVec2(ImGui::GetStyle().FramePadding.x,
                (rowH - ImGui::GetTextLineHeight()) * 0.5f));
        const bool openMore = ImGui::Button("More##toolbar_more", ImVec2(moreW, rowH));
        ImGui::PopStyleVar();
        if (openMore)
            ImGui::OpenPopup("##toolbar_more_popup");
        std::optional<bool> requestedExecutionMode;
        if (ImGui::BeginPopup("##toolbar_more_popup")) {
            if (ImGui::MenuItem("Launch at System Breakpoint", nullptr, false, !attached && canLaunch)) {
                std::string error;
                if (!ctx_.launchAndDebug(error, false))
                    ui::Toast(ui::ToastKind::Error, "Launch failed: " + error);
            }
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
                ImGui::SetTooltip("Stop at the initial Windows system/loader breakpoint. TLS initialization may already have occurred.");
            ImGui::Separator();
            if (!showTrace && ImGui::MenuItem(traceOn ? "Stop Trace Coverage" : "Trace Coverage",
                                              nullptr, traceOn, traceStartEnabled)) {
                ctx_.requestedTraceToggle = true;
                ctx_.requestedTraceTarget = frameTarget;
                ctx_.requestedTab = "Binary View";
            }
            if (ImGui::MenuItem("Step Back", nullptr, false, canBrowseBack))
                executionHistoryView_.stepBack(executionHistory_);
            if (ImGui::MenuItem("Run to cursor", "Ctrl+F9", false, canRunToCursor)) {
                executionRequested = true;
                nativeRunTo(RuntimeVA{ctx_.runtimeCursorVA});
            }
            if (ImGui::MenuItem("Record execution path", nullptr,
                historyCurrent && executionHistory_.recording,
                modePaused && !ctx_.gmlExecutionMode && !executionRequested))
                executionRequested = startExecutionHistory(s);
            ImGui::Separator();
            if (ImGui::MenuItem("Breakpoints")) openBreakpoints();
            if (ImGui::MenuItem("Backtrace / Call Stack")) {
                ctx_.requestedBacktrace = true;
                ctx_.requestedTab = "Binary View";
            }
            if (!showAddress) {
                ImGui::TextDisabled("Go to address");
                renderAddressControl(180.0f * k);
            }
            if (!showThread) renderDebugSessionControls(s, 280.0f * k, rowH, executionRequested);
            if (attached && !showDetach && ImGui::MenuItem("Detach")) d.requestDetach(frameTarget);
            ImGui::Separator();
            if (ImGui::BeginMenu("Execution mode")) {
                if (ImGui::MenuItem("Native CPU instructions", nullptr, !ctx_.gmlExecutionMode))
                    requestedExecutionMode = false;
                if (ImGui::MenuItem("GameMaker VM instructions", nullptr, ctx_.gmlExecutionMode))
                    requestedExecutionMode = true;
                ImGui::EndMenu();
            }
            if (!attached && loaded && ctx_.staticJavaInfo().kind != JavaWrapKind::None) {
                bool jvmInit = ctx_.debug.breakOnJvmInit();
                if (ImGui::MenuItem("Break on JVM init", nullptr, jvmInit))
                    ctx_.debug.setBreakOnJvmInit(!jvmInit);
            }
            if (ImGui::MenuItem("Search commands...", "Ctrl+K")) openCommandPalette(s);
            ImGui::EndPopup();
        }

        const bool shortcutOverlayOpen = palette_.isOpen() ||
            ImGui::IsPopupOpen(nullptr,
                ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel);
        if (!ImGui::GetIO().WantTextInput && !shortcutOverlayOpen &&
            !requestedExecutionMode.has_value() && attached) {
            if (ImGui::IsKeyPressed(ImGuiKey_F5)) {
                if (modeRunning) executionCommand(GmlControlCommand::Pause);
                else if (modePaused) executionCommand(GmlControlCommand::Continue);
            }
            if (modePaused && ImGui::IsKeyPressed(ImGuiKey_F11) &&
                ImGui::GetIO().KeyShift) executionCommand(GmlControlCommand::StepOut);
            else if (modePaused && ImGui::IsKeyPressed(ImGuiKey_F11)) executionCommand(GmlControlCommand::StepInto);
            if (modePaused && ImGui::IsKeyPressed(ImGuiKey_F10)) executionCommand(GmlControlCommand::StepOver);
            if (canRunToCursor && ImGui::GetIO().KeyCtrl &&
                ImGui::IsKeyPressed(ImGuiKey_F9)) {
                executionRequested = true;
                nativeRunTo(RuntimeVA{ctx_.runtimeCursorVA});
            }
        }
        if (requestedExecutionMode.has_value()) ctx_.gmlExecutionMode = *requestedExecutionMode;
    }
    ImGui::End();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(2);
}

bool App::selectDebugToolbarThread(const DbgSnapshot& captured, uint32_t tid) {
    if (toolbarThreadCommand_ || !toolbarThreadPopupPaused_ ||
        !toolbarThreadPopupStop_.valid() || !(captured.heldStopIdentity() == toolbarThreadPopupStop_)) return false;
    const auto row = std::find_if(captured.threads.begin(), captured.threads.end(),
        [tid](const ThreadInfo& value) { return value.tid == tid; });
    if (row == captured.threads.end()) return false;
    const auto admitted = ctx_.debug.submit(DebugThreadRequest{toolbarThreadPopupStop_.session,
        row->identity(toolbarThreadPopupStop_.session.target), DebugThreadOperation::Select, toolbarThreadPopupStop_});
    if (!admitted) return false;
    toolbarThreadCommand_ = admitted.id;
    return true; // admission only; the owner publishes selection separately
}

void App::renderDebugSessionControls(const DbgSnapshot& snap, float availableWidth,
                                     float height, bool executionRequested, bool threadOnly) {
    const float k = theme::UiScale();
    const float width = (std::max)(1.0f, availableWidth);
    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    const DebugTargetIdentity target{snap.pid, snap.sessionGeneration};
    const bool paused = snap.state == DbgState::Paused && !snap.cleanupOnly && !lifecycle.busy;
    const char* state = lifecycle.busy
        ? (lifecycle.state == DbgLifecycleState::Stopping ? "STOPPING" : "STARTING")
        : snap.cleanupOnly ? "CLEANUP" : snap.state == DbgState::Paused ? "PAUSED"
        : snap.state == DbgState::Running ? "RUNNING"
        : snap.state == DbgState::Terminated ? "EXITED" : "DETACHED";
    const ImVec4 stateColor = lifecycle.busy || snap.cleanupOnly || paused ? theme::col::warn()
        : snap.state == DbgState::Running ? theme::col::good() : theme::col::muted();
    if (toolbarThreadCommand_) {
        const auto receipt = ctx_.debug.observe(toolbarThreadCommand_);
        if (receipt.terminal() || receipt.phase == DebugCommandPhase::Expired) {
            toolbarThreadCommand_ = 0;
            if (receipt.outcome != DebugCommandOutcome::Succeeded)
                ui::Toast(ui::ToastKind::Warn, receipt.phase == DebugCommandPhase::Expired ?
                    "The thread selection receipt expired." : DebugCommandErrorText(receipt.error));
        }
    }
    const bool canSelect = paused && target.valid() && snap.heldStopIdentity().valid() &&
        !executionRequested && !toolbarThreadCommand_;
    char threadLabel[48];
    if (snap.activeTid) std::snprintf(threadLabel, sizeof(threadLabel), "Thread %u", snap.activeTid);
    else std::snprintf(threadLabel, sizeof(threadLabel), "Threads");
    const float threadWidth = ImGui::CalcTextSize(threadLabel).x + 46.0f * k;
    const float minimumStatusWidth = ImGui::CalcTextSize(state).x + 33.0f * k;
    const bool showThread = threadOnly || width >= threadWidth + minimumStatusWidth + 8.0f * k;
    const float statusWidth = (std::min)(200.0f * k,
        showThread ? width - threadWidth - 8.0f * k : width);
    const float radius = height * 0.5f;
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    ImDrawList* draw = ImGui::GetWindowDrawList();
    auto openSessionPopup = [&] {
        toolbarThreadPopupTarget_ = target;
        toolbarThreadPopupStop_ = snap.heldStopIdentity();
        toolbarThreadPopupPaused_ = canSelect;
        ImGui::OpenPopup("##toolbar_session_popup");
    };
    if (!threadOnly) {
        if (ImGui::InvisibleButton("##toolbar_debug_status", ImVec2(statusWidth, height),
                                  ImGuiButtonFlags_EnableNav)) openSessionPopup();
        const bool focused = ImGui::IsItemFocused();
        draw->AddRectFilled(origin, ImVec2(origin.x + statusWidth, origin.y + height),
            ImGui::GetColorU32(paused ? theme::col::pauseSurface() : theme::col::panelHeader()), radius);
        ImVec4 outline = stateColor;
        outline.w = focused ? 1.0f : 0.45f;
        draw->AddRect(origin, ImVec2(origin.x + statusWidth, origin.y + height),
            ImGui::GetColorU32(outline), radius, 0, (std::max)(1.0f, std::round(k)));
        draw->AddCircleFilled(ImVec2(origin.x + 11.0f * k, origin.y + height * 0.5f),
            3.5f * k, ImGui::GetColorU32(stateColor));

        const float stateFontSize = ImGui::GetFontSize();
        const float reasonFontSize = ImGui::GetFontSize();
        const float textX = origin.x + 23.0f * k;
        const float textRight = origin.x + statusWidth - (showThread ? 8.0f : 18.0f) * k;
        const ImVec4 textClip(textX, origin.y, (std::max)(textX, textRight), origin.y + height);
        auto abbreviated = [&](const std::string& value, float fontSize) {
            const float room = (std::max)(0.0f, textRight - textX);
            std::string shown = value;
            if (ImGui::GetFont()->CalcTextSizeA(fontSize, FLT_MAX, 0, shown.c_str()).x <= room)
                return shown;
            while (!shown.empty() && ImGui::GetFont()->CalcTextSizeA(fontSize, FLT_MAX, 0,
                    (shown + "...").c_str()).x > room) {
                size_t last = shown.size() - 1;
                while (last > 0 && (static_cast<unsigned char>(shown[last]) & 0xC0) == 0x80) --last;
                shown.resize(last);
            }
            return shown + "...";
        };
        // lastEvent is observation text from the debugger; never synthesize a stop
        // explanation from the selected command or the reference image.
        const std::string reason = abbreviated(snap.lastEvent, reasonFontSize);
        const bool hasReason = !snap.lastEvent.empty();
        const float blockH = stateFontSize + (hasReason ? reasonFontSize : 0.0f);
        const float textY = origin.y + (height - blockH) * 0.5f;
        draw->AddText(ImGui::GetFont(), stateFontSize, ImVec2(textX, textY),
            ImGui::GetColorU32(stateColor), state, nullptr, 0, &textClip);
        if (hasReason)
            draw->AddText(ImGui::GetFont(), reasonFontSize, ImVec2(textX, textY + stateFontSize),
                ImGui::GetColorU32(theme::col::muted()), reason.c_str(), nullptr, 0, &textClip);
        if (!showThread) {
            const float cx = origin.x + statusWidth - 10.0f * k, cy = origin.y + height * 0.5f;
            draw->AddLine(ImVec2(cx - 3.0f * k, cy - k), ImVec2(cx, cy + 2.0f * k),
                ImGui::GetColorU32(theme::col::muted()), k);
            draw->AddLine(ImVec2(cx, cy + 2.0f * k), ImVec2(cx + 3.0f * k, cy - k),
                ImGui::GetColorU32(theme::col::muted()), k);
        }
        ui::ItemTooltip("Debugger status and full event reason. Open to inspect or select a native thread.", false);
    }
    if (showThread) {
        if (!threadOnly) ImGui::SameLine(0.0f, 8.0f * k);
        const ImVec2 at = ImGui::GetCursorScreenPos();
        if (ImGui::InvisibleButton("##toolbar_thread", ImVec2(threadWidth, height),
                                  ImGuiButtonFlags_EnableNav)) openSessionPopup();
        const bool hover = ImGui::IsItemHovered(), focus = ImGui::IsItemFocused();
        draw->AddRectFilled(at, ImVec2(at.x + threadWidth, at.y + height),
            ImGui::GetColorU32(hover || focus ? ImGuiCol_FrameBgHovered : ImGuiCol_FrameBg),
            radius);
        draw->AddRect(at, ImVec2(at.x + threadWidth, at.y + height),
            ImGui::GetColorU32(focus ? theme::col::accent() : theme::col::lineSoft()),
            radius);
        const ImU32 ink = ImGui::GetColorU32(theme::col::muted());
        const float cy = at.y + height * 0.5f, ix = at.x + 12.0f * k;
        draw->AddCircle(ImVec2(ix, cy - 3.0f * k), 3.0f * k, ink, 0, k);
        draw->AddLine(ImVec2(ix - 5.0f * k, cy + 5.0f * k), ImVec2(ix - 2.0f * k, cy + 2.0f * k), ink, k);
        draw->AddLine(ImVec2(ix - 2.0f * k, cy + 2.0f * k), ImVec2(ix + 2.0f * k, cy + 2.0f * k), ink, k);
        draw->AddLine(ImVec2(ix + 2.0f * k, cy + 2.0f * k), ImVec2(ix + 5.0f * k, cy + 5.0f * k), ink, k);
        draw->AddText(ImVec2(at.x + 24.0f * k, cy - ImGui::GetTextLineHeight() * 0.5f),
            ImGui::GetColorU32(ImGuiCol_Text), threadLabel);
        const float cx = at.x + threadWidth - 11.0f * k;
        draw->AddLine(ImVec2(cx - 3.0f * k, cy - k), ImVec2(cx, cy + 2.0f * k), ink, k);
        draw->AddLine(ImVec2(cx, cy + 2.0f * k), ImVec2(cx + 3.0f * k, cy - k), ink, k);
        ui::ItemTooltip(canSelect ? "Select the native thread to inspect at this pause."
            : "Native thread selection requires a paused debugger session with no pending execution or cleanup.", false);
    }
    if (ImGui::BeginPopup("##toolbar_session_popup")) {
        const bool sameOwner = target.pid == toolbarThreadPopupTarget_.pid &&
            target.sessionGeneration == toolbarThreadPopupTarget_.sessionGeneration;
        const bool sameStop = toolbarThreadPopupStop_ == snap.heldStopIdentity();
        if (!sameOwner || (toolbarThreadPopupPaused_ && (!canSelect || !sameStop))) {
            ImGui::CloseCurrentPopup();
        } else {
            ui::StatePill(state, stateColor);
            ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + (std::min)(
                440.0f * k, ImGui::GetMainViewport()->WorkSize.x - 32.0f * k));
            ImGui::TextUnformatted(snap.lastEvent.c_str());
            if (snap.pid) ImGui::TextDisabled("PID %u | session %llu | %s controls", snap.pid,
                static_cast<unsigned long long>(snap.sessionGeneration), ctx_.gmlExecutionMode ? "GML" : "Native");
            if (!lifecycle.error.empty()) ImGui::TextWrapped("%s", lifecycle.error.c_str());
            ImGui::PopTextWrapPos();
            ImGui::Separator();
            ImGui::TextDisabled("Native threads (%zu)", snap.threads.size());
            if (snap.threads.empty()) ImGui::TextDisabled("No native threads are available.");
            const bool selectionEnabled = canSelect && toolbarThreadPopupPaused_ && sameStop;
            ImGui::BeginDisabled(!selectionEnabled);
            ImGui::BeginChild("##toolbar_threads", ImVec2((std::min)(300.0f * k,
                ImGui::GetMainViewport()->WorkSize.x - 40.0f * k),
                (std::min)(8.0f, (std::max)(1.0f, static_cast<float>(snap.threads.size()))) *
                    ImGui::GetTextLineHeightWithSpacing()), false);
            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(snap.threads.size()));
            while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                const auto& thread = snap.threads[static_cast<size_t>(row)];
                ImGui::PushID(static_cast<int>(thread.tid));
                char label[96];
                std::snprintf(label, sizeof(label), "Thread %u%s", thread.tid,
                    thread.suspended ? " (suspended)" : "");
                if (ImGui::Selectable(label, thread.tid == snap.activeTid)) {
                    if (!selectDebugToolbarThread(snap, thread.tid))
                        ui::Toast(ui::ToastKind::Warn, "The debugger pause or thread changed. Reopen the thread selector.");
                    ImGui::CloseCurrentPopup();
                }
                if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled)) {
                    if (thread.ripValid) ImGui::SetTooltip("Thread %u | captured RIP 0x%llX%s", thread.tid,
                        static_cast<unsigned long long>(thread.rip), thread.suspended ? " | user-suspended" : "");
                    else ImGui::SetTooltip("Thread %u | instruction unavailable%s", thread.tid,
                        thread.suspended ? " | user-suspended" : "");
                }
                ImGui::PopID();
            }
            ImGui::EndChild();
            ImGui::EndDisabled();
        }
        ImGui::EndPopup();
    }
}

void App::resolveWorkbenchNavigation() {
    const bool popupOpen = ImGui::IsPopupOpen(
        nullptr, ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel);

    // Resolve routed navigation before the workbench strip is drawn. This keeps
    // the selected cell and the rendered section in lockstep on the first frame
    // of a cross-tab action (including Ctrl+K results).
    if (!ctx_.requestedTab.empty() && !popupOpen) {
        for (int i = 0; i < static_cast<int>(tabs_.size()); ++i) {
            if (ctx_.requestedTab == tabs_[i]->name()) {
                activeTab_ = i;
                break;
            }
        }
        ctx_.requestedTab.clear();
    }

    if (!ImGui::GetIO().WantTextInput && !popupOpen && !palette_.isOpen() &&
        ImGui::GetIO().KeyCtrl) {
        for (int i = 0; i < static_cast<int>(tabs_.size()) && i < 9; ++i) {
            if (ImGui::IsKeyPressed(static_cast<ImGuiKey>(ImGuiKey_1 + i))) {
                activeTab_ = i;
                break;
            }
        }
    }
    if (activeTab_ < 0 || activeTab_ >= static_cast<int>(tabs_.size()))
        activeTab_ = 0;
}

// Compact, flat workbench tabs. The full labels stay on one line and retain their
// existing IDs, shortcuts, status dots, and click targets; transient sublabels
// move into the tooltip instead of consuming a second row of permanent chrome.
void App::renderTabCardStrip(const DbgSnapshot& dbg) {
    const float k = theme::UiScale();
    const float docH    = DocumentStripHeight();
    const float stripH  = TabStripHeight();
    ImGuiViewport* vp = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x,
                                   vp->WorkPos.y + docH));
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x, stripH));
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
                             ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking |
                             ImGuiWindowFlags_NoBringToFrontOnFocus;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, theme::col::chrome());
    if (ImGui::Begin("##tabstrip", nullptr, flags)) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 win = ImGui::GetWindowPos();
        // Workspaces precede their tools; one shared baseline keeps navigation calm.
        dl->AddLine(ImVec2(win.x, win.y + stripH - 1.0f),
                    ImVec2(win.x + vp->WorkSize.x, win.y + stripH - 1.0f),
                    ImGui::GetColorU32(theme::col::paneLine()));

        // Binary View's tooltip carries the loaded basename; live tabs expose
        // their current state there as well.
        std::string binBase;
        {
            const std::string& bp = ctx_.staticBinary().path();
            if (!bp.empty()) {
                size_t slash = bp.find_last_of("/\\");
                binBase = (slash == std::string::npos) ? bp : bp.substr(slash + 1);
            }
        }
        const char* dbgWord = !dbg.attached()              ? "detached"
                            : dbg.state == DbgState::Paused ? "paused"
                            : dbg.state == DbgState::Running ? "running" : "attached";
        auto subFor = [&](const char* nm) -> std::string {
            if (std::strcmp(nm, "Projects") == 0)       return "recent";
            if (std::strcmp(nm, "Communications") == 0) return dbgWord;
            if (std::strcmp(nm, "Connections") == 0)    return dbg.attached() ? "live" : "tcp/udp";
            if (std::strcmp(nm, "Sig Scanner") == 0)    return "scan";
            if (std::strcmp(nm, "Binary View") == 0)    return binBase.empty() ? "no binary" : binBase;
            if (std::strcmp(nm, "Memory Tools") == 0)   return "scan";
            if (std::strcmp(nm, "Binary Diff") == 0)    return "a/b";
            if (std::strcmp(nm, "Binary Tech") == 0)    return "caps";
            if (std::strcmp(nm, "Cortex") == 0)         return "insight";
            if (std::strcmp(nm, "Prism") == 0)          return "profile";
            if (std::strcmp(nm, "Sources") == 0)        return "JS / Electron";
            return "";
        };

        const ImVec4 acc = theme::col::accent();
        const float sidePad = 8.0f * k;
        const float hpad = 10.0f * k;
        const float cardTop = win.y + 1.0f * k;
        const float cardH = (std::max)(1.0f, stripH - 2.0f * k);
        const float usableW = (std::max)(1.0f, vp->WorkSize.x - sidePad * 2.0f);

        // Preserve every full feature name at the supported design widths. On
        // smaller windows use an explicit inventory, retaining the active tab,
        // instead of progressively squeezing labels into ambiguous fragments.
        std::vector<float> naturalWidths;
        naturalWidths.reserve(tabs_.size());
        float naturalTotal = 0.0f;
        for (const auto& tab : tabs_) {
            const char* nm = tab->name();
            const bool reservesBadge = std::strcmp(nm, "Communications") == 0 ||
                                       std::strcmp(nm, "Binary View") == 0;
            const float width = (std::max)(
                62.0f * k, ImGui::CalcTextSize(nm).x + hpad * 2.0f +
                           (reservesBadge ? 14.0f * k : 0.0f));
            naturalWidths.push_back(width);
            naturalTotal += width;
        }
        const bool overflow = naturalTotal > usableW;
        const float overflowWidth = ImGui::CalcTextSize("All features").x + 36.0f * k;
        const float visibleBudget = overflow
            ? (std::max)(0.0f, usableW - overflowWidth - 8.0f * k) : usableW;
        std::vector<int> visibleTabs;
        visibleTabs.reserve(tabs_.size());
        float visibleWidth = 0.0f;
        for (int i = 0; i < (int)tabs_.size(); ++i) {
            if (visibleWidth + naturalWidths[(size_t)i] > visibleBudget) break;
            visibleTabs.push_back(i);
            visibleWidth += naturalWidths[(size_t)i];
        }
        if (overflow && activeTab_ >= 0 && activeTab_ < (int)tabs_.size() &&
            std::find(visibleTabs.begin(), visibleTabs.end(), activeTab_) == visibleTabs.end()) {
            while (!visibleTabs.empty() &&
                   visibleWidth + naturalWidths[(size_t)activeTab_] > visibleBudget) {
                visibleWidth -= naturalWidths[(size_t)visibleTabs.back()];
                visibleTabs.pop_back();
            }
            if (naturalWidths[(size_t)activeTab_] <= visibleBudget)
                visibleTabs.push_back(activeTab_);
        }
        float x = win.x + sidePad;

        for (int i : visibleTabs) {
            const char* nm = tabs_[i]->name();
            const bool active = (i == activeTab_);
            std::string sub = subFor(nm);
            const float cardW = naturalWidths[(size_t)i];
            const ImVec2 a(x, cardTop);
            const ImVec2 b(x + cardW, cardTop + cardH);

            ImGui::PushID(i);
            ImGui::SetCursorScreenPos(a);
            bool clicked = ImGui::InvisibleButton("##tabcard", ImVec2(cardW, cardH),
                ImGuiButtonFlags_EnableNav);
            bool hovered = ImGui::IsItemHovered();
            const bool focused = ImGui::IsItemFocused();
            const bool held = ImGui::IsItemActive();

            // Keep broad shell surfaces neutral; the active workspace uses a
            // small underline rather than a filled colour card.
            const ImVec4 bodyCol = hovered || focused || held
                ? ImGui::GetStyleColorVec4(ImGuiCol_FrameBgHovered)
                : active ? theme::col::panel() : theme::col::chrome();
            dl->AddRectFilled(a, b, ImGui::GetColorU32(bodyCol));
            if (active)
                dl->AddRectFilled(ImVec2(a.x + 8.0f * k, b.y - 2.0f * k),
                    ImVec2(b.x - 8.0f * k, b.y), ImGui::GetColorU32(acc));
            if (focused)
                dl->AddRect(a, b, ImGui::GetColorU32(acc), 0.0f, 0, k);

            bool badge = false;
            ImVec4 badgeCol(0, 0, 0, 1);
            if (std::strcmp(nm, "Communications") == 0 && dbg.attached()) {
                badge = true;
                badgeCol = dbg.state == DbgState::Paused
                         ? theme::col::warn() : theme::col::good();
            } else if (std::strcmp(nm, "Binary View") == 0 &&
                       (ctx_.staticAnalysis().bulkPending() ||
                        ctx_.moduleAnalysisPending() || ctx_.livescan.busy())) {
                badge = true;
                badgeCol = acc;
                // A steady activity marker keeps the chrome quiet and does not
                // require motion to distinguish active analysis from idle.
            }
            const bool reservesBadge = std::strcmp(nm, "Communications") == 0 ||
                                       std::strcmp(nm, "Binary View") == 0;
            const float badgeSlot = reservesBadge ? 14.0f * k : 0.0f;
            const float textLeft = a.x + 8.0f * k;
            const float textRight = b.x - 8.0f * k - badgeSlot;
            const float textAvail = (std::max)(1.0f, textRight - textLeft);
            const ImVec4 labCol = active || hovered || focused
                ? ImGui::GetStyleColorVec4(ImGuiCol_Text) : theme::col::muted();
            const ImVec2 labelSize = ImGui::CalcTextSize(nm);
            const float labelX = textLeft + (textAvail - labelSize.x) * 0.5f;
            const float labelY = a.y + (cardH - labelSize.y) * 0.5f;
            dl->AddText(ImVec2(labelX, labelY), ImGui::GetColorU32(labCol),
                        nm);
            if (badge)
                dl->AddCircleFilled(ImVec2(b.x - 10.0f * k,
                                           a.y + cardH * 0.5f),
                                    3.0f * k, ImGui::GetColorU32(badgeCol));

            if (clicked) activeTab_ = i;
            if (hovered) {
                char tip[256];
                if (i < 9) std::snprintf(tip, sizeof(tip), "%s\n%s  |  Ctrl+%d",
                                         nm, sub.c_str(), i + 1);
                else       std::snprintf(tip, sizeof(tip), "%s\n%s",
                                         nm, sub.c_str());
                ui::ItemTooltip(tip, false);
            }
            ImGui::PopID();

            x += cardW;
        }

        if (overflow) {
            ImGui::SetCursorScreenPos(ImVec2(
                win.x + sidePad + (std::max)(0.0f, usableW - overflowWidth), cardTop));
            if (ImGui::Button("All features##feature_overflow", ImVec2(
                    (std::min)(overflowWidth, usableW), cardH)))
                ImGui::OpenPopup("##feature_inventory");
            ui::ItemTooltip("All workspaces remain available here. Ctrl+1 through Ctrl+9 switch the first nine; Ctrl+K searches tools.");
        }
        // Keep an already-open inventory alive if a resize restores the full
        // feature strip; otherwise the popup would disappear during selection.
        if (ImGui::BeginPopup("##feature_inventory")) {
            ImGui::TextDisabled("WORKSPACES");
            ImGui::Separator();
            for (int i = 0; i < (int)tabs_.size(); ++i) {
                char shortcut[24]{};
                if (i < 9) std::snprintf(shortcut, sizeof(shortcut), "Ctrl+%d", i + 1);
                if (ImGui::MenuItem(tabs_[i]->name(), shortcut, i == activeTab_))
                    activeTab_ = i;
            }
            ImGui::EndPopup();
        }
    }
    ImGui::End();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(3);   // WindowRounding + WindowPadding
}

void App::renderMainWindow(const DbgSnapshot& dbg) {
    // One fixed, full-size window: the contiguous workbench strip above selects the
    // section, the content fills the rest. No docking, no floating panels - every
    // section always lives in the same place.
    ImGuiViewport* vp = ImGui::GetMainViewport();
    float docH    = DocumentStripHeight();                     // static-document tabs
    float barH    = ToolbarHeight();                           // debug toolbar below them
    float stripH  = TabStripHeight();                          // primary workbench strip
    float statusH = StatusStripHeight();                       // compact status strip
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x,
                                   vp->WorkPos.y + docH + barH + stripH));
    const float contentHeight = (std::max)(
        1.0f, vp->WorkSize.y - docH - barH - stripH - statusH);
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x, contentHeight));
    (void)dbg;   // section switching lives in the primary strip band above

    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoCollapse |
                             ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                             ImGuiWindowFlags_NoBringToFrontOnFocus | ImGuiWindowFlags_NoNavFocus |
                             ImGuiWindowFlags_NoSavedSettings;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    // Zero window padding so the content sits flush against the tab strip/status
    // bar; the content child re-adds the normal padding for the section UIs.
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(0, 0));
    ImGui::Begin("##main", nullptr, flags);
    ImGui::PopStyleVar();   // WindowPadding (only matters at Begin)

    // PushID is load-bearing: BeginTabItem used to scope each tab's
    // "##tabcontent" ID (scroll position, child state); keep that per-section.
    ImGui::PushID(tabs_[activeTab_]->name());
    ImGui::BeginChild("##tabcontent", ImVec2(0, 0), ImGuiChildFlags_AlwaysUseWindowPadding);
    tabs_[activeTab_]->render(ctx_);
    ImGui::EndChild();
    ImGui::PopID();

    ImGui::End();
    ImGui::PopStyleVar();
}

void App::renderStatusBar(const DbgSnapshot& d) {
    ImGuiViewport* vp = ImGui::GetMainViewport();
    float statusH = StatusStripHeight();
    ImGui::SetNextWindowPos(ImVec2(vp->WorkPos.x, vp->WorkPos.y + vp->WorkSize.y - statusH));
    ImGui::SetNextWindowSize(ImVec2(vp->WorkSize.x, statusH));
    ImGuiWindowFlags flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                             ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoScrollbar |
                             ImGuiWindowFlags_NoSavedSettings | ImGuiWindowFlags_NoDocking |
                             ImGuiWindowFlags_NoBringToFrontOnFocus;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowMinSize, ImVec2(1, 1));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding,
                        ImVec2(ImGui::GetStyle().FramePadding.x, 2.0f * theme::UiScale()));
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding,
                        ImVec2(12.0f * theme::UiScale(),
                               (std::max)(0.0f, (statusH - ImGui::GetFrameHeight()) * 0.5f)));
    ImGui::PushStyleColor(ImGuiCol_WindowBg, theme::col::chrome());   // on-palette (incl. Light)
    if (ImGui::Begin("##status", nullptr, flags)) {
        ImDrawList* dl = ImGui::GetWindowDrawList();
        const ImVec2 statusPos = ImGui::GetWindowPos();
        dl->AddLine(statusPos,
                    ImVec2(statusPos.x + ImGui::GetWindowSize().x, statusPos.y),
                    ImGui::GetColorU32(theme::col::line()),
                    (std::max)(1.0f, theme::UiScale()));

        ImGui::AlignTextToFramePadding();
        // Stable left-to-right summary: architecture, format, execution state,
        // then document. Background activity has its own quiet right-edge slot.
        ui::PushMono();
        const float lh = ImGui::GetTextLineHeight();
        const float scale = theme::UiScale();
        const ProgressSnapshot analysisHealth = ctx_.staticAnalysis().progress();
        const ProgressSnapshot moduleHealth = ctx_.moduleAnalysisProgress();
        const bool opening = ctx_.binaryLoadPending();
        const bool liveOpening = ctx_.liveModuleLoadPending();
        const bool analyzing = ctx_.staticAnalysis().bulkPending();
        const bool moduleAnalysis = ctx_.moduleAnalysisPending();
        const size_t modulesInFlight = moduleAnalysis ? ctx_.moduleAnalysesInFlight() : 0;
        const bool liveScanning = ctx_.livescan.busy();
        const LiveProgress liveProgress = liveScanning ? ctx_.livescan.progress() : LiveProgress{};
        const uint32_t liveDone = liveScanning ? ctx_.livescan.batchDone() : 0;
        const uint32_t liveTotal = liveScanning ? ctx_.livescan.batchTotal() : 0;
        const TraceCoverageSnapshot* tr = ctx_.frameTraceCoverageSnapshot;
        const size_t plantedDone = tr ? tr->armedSites + tr->hitSites + tr->skippedSites + tr->retiredSites : 0;
        const bool planting = tr && tr->active && tr->plannedSites > plantedDone;
        const bool exporting = ctx_.staticCodeExport().pending();
        const CodeExportProgress exportProgress = exporting ? ctx_.staticCodeExport().progress() : CodeExportProgress{};
        const bool analysisIssues = analysisHealth.jobsFailed || analysisHealth.resultsDropped ||
                                    moduleHealth.jobsFailed || moduleHealth.resultsDropped;
        const bool saveFailure = prefsSaveFailed_ ||
            ctx_.projectSaveState == AppContext::ProjectSaveState::Failed;
        const bool traceRecovery = d.traceOwnedSites != 0 && tr && !tr->active;
        const bool statusIssues = analysisIssues || saveFailure || traceRecovery || !ctx_.projectSaveWarning.empty();

        // One small activity label owns the right edge. All services keep their
        // separate cancellation routes in its details popup, including when the
        // left summary has to clip on a narrow window. No work runs in this UI.
        enum class StatusActivity { Open, LiveOpen, Static, Modules, Live, Trace, Export };
        struct Activity {
            StatusActivity kind;
            const char* label;
            uint64_t current;
            uint64_t total;
        };
        Activity activities[7]{};
        size_t activityCount = 0;
        auto phaseLabel = [](AnalysisPhase phase) {
            switch (phase) {
                case AnalysisPhase::Strings: return "Scanning strings";
                case AnalysisPhase::Functions: return "Finding functions";
                case AnalysisPhase::Listing: return "Building listing";
                case AnalysisPhase::ListingPrefix: return "Code boundaries";
                case AnalysisPhase::Xref: return "Building xrefs";
                case AnalysisPhase::CrackmeTriage: return "Network trail";
                default: return "Analyzing";
            }
        };
        if (opening) activities[activityCount++] = {StatusActivity::Open, "Opening binary", 0, 0};
        if (liveOpening) activities[activityCount++] = {StatusActivity::LiveOpen, ctx_.liveModuleLoadStatus(), 0, 0};
        if (analyzing) activities[activityCount++] = {
            StatusActivity::Static, phaseLabel(analysisHealth.phase),
            analysisHealth.modulesTotal ? analysisHealth.modulesDone : analysisHealth.current,
            analysisHealth.modulesTotal ? analysisHealth.modulesTotal : analysisHealth.total};
        if (moduleAnalysis) activities[activityCount++] = {
            StatusActivity::Modules, "Analyzing live modules", moduleHealth.current, moduleHealth.total};
        if (liveScanning) activities[activityCount++] = {
            StatusActivity::Live, liveTotal ? "Reading modules"
                : liveProgress.kind == LiveKind::Strings ? "Process strings"
                : liveProgress.kind == LiveKind::Xref ? "Searching references"
                : liveProgress.kind == LiveKind::Pattern ? "Searching process bytes"
                : "Reading module",
            liveTotal ? liveDone : liveProgress.current, liveTotal ? liveTotal : liveProgress.total};
        if (ctx_.traceSeedPlanning || planting) activities[activityCount++] = {
            StatusActivity::Trace, ctx_.traceSeedPlanning ? "Finding trace blocks" : "Planting trace sites",
            ctx_.traceSeedPlanning ? ctx_.traceSeedCurrent : plantedDone,
            ctx_.traceSeedPlanning ? ctx_.traceSeedTotal : tr->plannedSites};
        if (exporting) activities[activityCount++] = {
            StatusActivity::Export, CodeExportPhaseName(exportProgress.phase), exportProgress.current, exportProgress.total};
        auto stopLabel = [](StatusActivity kind) {
            switch (kind) {
                case StatusActivity::Open: return "Stop opening binary";
                case StatusActivity::LiveOpen: return "Cancel live-image load";
                case StatusActivity::Static: return "Stop static analysis";
                case StatusActivity::Modules: return "Stop live-module analysis";
                case StatusActivity::Live: return "Stop live-memory scan";
                case StatusActivity::Trace: return "Stop trace preparation";
                case StatusActivity::Export: return "Stop source export";
            }
            return "Stop";
        };
        auto stopActivity = [&](StatusActivity kind) {
            switch (kind) {
                case StatusActivity::Open: ctx_.cancelBinaryLoad(); break;
                case StatusActivity::LiveOpen: ctx_.cancelLiveModuleLoad(); break;
                case StatusActivity::Static: ctx_.staticAnalysis().cancelPending(); break;
                case StatusActivity::Modules: ctx_.cancelModuleAnalysisPending(); break;
                case StatusActivity::Live: ctx_.livescan.cancelPending(); break;
                case StatusActivity::Export: ctx_.staticCodeExport().cancel(); break;
                case StatusActivity::Trace:
                    ctx_.requestedTraceCancel = true;
                    ctx_.requestedTraceCancelTarget = ctx_.frameDebugSnapshot
                        ? DebugTargetIdentity{ctx_.frameDebugSnapshot->pid,
                                              ctx_.frameDebugSnapshot->sessionGeneration}
                        : DebugTargetIdentity{};
                    break;
            }
        };
        char activityText[128]{};
        if (activityCount > 1)
            std::snprintf(activityText, sizeof(activityText), "%s +%zu", activities[0].label, activityCount - 1);
        else if (activityCount)
            std::snprintf(activityText, sizeof(activityText), "%s", activities[0].label);
        else if (analysisIssues)
            std::snprintf(activityText, sizeof(activityText), "Analysis issues");
        else if (saveFailure)
            std::snprintf(activityText, sizeof(activityText), "Save failed");
        else if (traceRecovery)
            std::snprintf(activityText, sizeof(activityText), "Trace cleanup needed");
        else if (statusIssues)
            std::snprintf(activityText, sizeof(activityText), "Status warning");
        else
            std::snprintf(activityText, sizeof(activityText), "Idle");
        const float activityHeight = ImGui::GetFrameHeight();
        const float stopWidth = activityCount ? activityHeight : 0.0f;
        const float statusRight = statusPos.x + ImGui::GetWindowSize().x - 12.0f * scale;
        const float maxActivityWidth = (std::max)(activityHeight,
            (std::min)(280.0f * scale, ImGui::GetWindowSize().x * 0.45f));
        const float labelWidth = (std::max)(activityHeight,
            (std::min)(ImGui::CalcTextSize(activityText).x + 24.0f * scale,
                       maxActivityWidth - stopWidth));
        const float activityLeft = statusRight - labelWidth - stopWidth;
        const float summaryRight = (std::max)(statusPos.x, activityLeft - 12.0f * scale);
        ImGui::PushClipRect(statusPos, ImVec2(summaryRight, statusPos.y + statusH), true);
        auto statusDot = [&] {
            ImGui::SameLine(0.0f, 9.0f * theme::UiScale());
            const ImVec2 p = ImGui::GetCursorScreenPos();
            dl->AddCircleFilled(ImVec2(p.x + 2.5f * theme::UiScale(),
                                       p.y + lh * 0.5f),
                                2.0f * theme::UiScale(),
                                ImGui::GetColorU32(theme::col::accent()));
            ImGui::Dummy(ImVec2(6.0f * theme::UiScale(), lh));
            ImGui::SameLine(0.0f, 9.0f * theme::UiScale());
        };

        const bool hasBinary = ctx_.staticBinary().loaded();
        if (!hasBinary && !d.attached()) {
            ui::StatePill("Ready", theme::col::muted());
            statusDot();
            ImGui::TextDisabled("Open a binary (Ctrl+O) or attach from Communications");
        } else {
            const char* architecture = hasBinary
                ? ArchName(ctx_.staticArch()) : (d.is32 ? "x86" : "x64");
            ImGui::Text("%s", architecture);
            if (hasBinary) {
                if (ImGui::IsItemHovered()) {
                    ImGui::SetTooltip("Architecture: %s\nDecoder: %s", architecture,
                                      ctx_.staticDisassembler()
                                          ? ctx_.staticDisassembler()->engineName() : "-");
                }
            } else {
                ui::ItemTooltip("Architecture inferred from the attached process", false);
            }
            statusDot();
            if (hasBinary)
                ImGui::TextUnformatted(ctx_.staticBinary().formatName());
            else
                ImGui::TextDisabled("Live process");

            statusDot();
            const char* stateText = !d.attached() ? "Static"
                                  : d.state == DbgState::Running ? "Running"
                                  : d.state == DbgState::Paused ? "Paused"
                                  : d.state == DbgState::Terminated ? "Terminated"
                                  : "Attached";
            const ImVec4 stateCol = !d.attached() ? theme::col::muted()
                                  : d.state == DbgState::Running ? theme::col::good()
                                  : d.state == DbgState::Paused ? theme::col::warn()
                                  : d.state == DbgState::Terminated ? theme::col::bad()
                                  : theme::col::warn();
            ui::StatePill(stateText, stateCol);
            if (ImGui::IsItemHovered() && d.attached()) {
                ImGui::BeginTooltip();
                ImGui::Text("PID %u  %s 0x%llX", d.pid, d.is32 ? "EIP" : "RIP",
                            (unsigned long long)d.regs.rip);
                if (!d.lastEvent.empty()) ImGui::TextWrapped("%s", d.lastEvent.c_str());
                if (!d.dllTargetError.empty())
                    ImGui::TextColored(theme::col::bad(), "%s", d.dllTargetError.c_str());
                if (d.jvmLoaded) ImGui::Text("JVM: %s", d.jvmPath.c_str());
                ImGui::EndTooltip();
            }

            statusDot();
            if (hasBinary) {
                const std::string& p = ctx_.staticBinary().path();
                const size_t slash = p.find_last_of("/\\");
                ImGui::TextUnformatted(slash == std::string::npos
                    ? p.c_str() : p.c_str() + slash + 1);
                if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", p.c_str());
            } else {
                ImGui::Text("PID %u", d.pid);
            }
        }

        if (ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
            (ctx_.projectSaveState != AppContext::ProjectSaveState::Clean ||
             !ctx_.projectSaveWarning.empty())) {
            statusDot();
            switch (ctx_.projectSaveState) {
                case AppContext::ProjectSaveState::Dirty:
                    ImGui::TextColored(theme::col::warn(), "Project: unsaved");
                    break;
                case AppContext::ProjectSaveState::Saving:
                    ImGui::TextColored(theme::col::accent(), "Project: saving...");
                    break;
                case AppContext::ProjectSaveState::Failed:
                    ImGui::TextColored(theme::col::bad(), "Project: save failed");
                    if (ImGui::IsItemHovered() && !ctx_.projectSaveError.empty())
                        ImGui::SetTooltip("%s", ctx_.projectSaveError.c_str());
                    break;
                case AppContext::ProjectSaveState::Clean: break;
            }
            if (!ctx_.projectSaveWarning.empty()) {
                ImGui::SameLine();
                ImGui::TextColored(theme::col::warn(), "(recents warning)");
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s", ctx_.projectSaveWarning.c_str());
            }
        }

        if (prefsSaveFailed_) {
            statusDot();
            ImGui::TextColored(theme::col::bad(), "Prefs: save failed");
            if (ImGui::IsItemHovered() && !prefsSaveError_.empty())
                ImGui::SetTooltip("%s", prefsSaveError_.c_str());
        }

        if (tr && !ctx_.traceSeedPlanning && !planting && (tr->active || tr->blockHitTotal > 0)) {
            statusDot();
            ImGui::TextColored(theme::col::good(), "Trace %s  %zu blocks / %llu hits",
                               tr->active ? "on" : "stopped", tr->hitSites,
                               (unsigned long long)tr->blockHitTotal);
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                ImGui::Text("%zu planned, %zu armed, %zu skipped, %zu cleared",
                    tr->plannedSites, tr->armedSites, tr->skippedSites, tr->retiredSites);
                ImGui::TextUnformatted("One-shot block entry coverage; hit totals are observations, not loop counts.");
                if (tr->planTruncated)
                    ImGui::TextColored(theme::col::warn(), "Additional sites exceeded the trace limit.");
                ImGui::EndTooltip();
            }
        }

        // Keep the analyst's current location anchored at the far edge when
        // there is room. It disappears before colliding with progress/status
        // content and doubles as a one-click copy target.
        if (ctx_.hasCursor) {
            char cursorText[40];
            std::snprintf(cursorText, sizeof(cursorText), "Cursor 0x%llX",
                          (unsigned long long)ctx_.cursorVA);
            const float cursorW = ImGui::CalcTextSize(cursorText).x;
            const float rightX = summaryRight - cursorW;
            const float contentEnd = ImGui::GetItemRectMax().x;
            if (contentEnd + 24.0f * theme::UiScale() < rightX) {
                const ImVec2 cursorPos(
                    rightX, statusPos.y + (statusH - lh) * 0.5f);
                ImGui::SetCursorScreenPos(cursorPos);
                if (ImGui::InvisibleButton("##status_cursor",
                                           ImVec2(cursorW, lh), ImGuiButtonFlags_EnableNav)) {
                    ImGui::SetClipboardText(cursorText + 7); // address only
                    ui::Toast(ui::ToastKind::Success,
                              "Cursor address copied to the clipboard.");
                }
                const bool hovered = ImGui::IsItemHovered();
                const bool focused = ImGui::IsItemFocused();
                dl->AddText(cursorPos,
                            ImGui::GetColorU32(hovered || focused ? theme::col::accent()
                                                      : theme::col::muted()),
                            cursorText);
                if (hovered) ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                ui::ItemTooltip("Click to copy the cursor virtual address", false);
            }
        }
        ImGui::PopClipRect();

        auto activityDetails = [&](bool controls) {
            if (controls && ctx_.staticBinary().loaded()) {
                ImGui::TextWrapped("%s", ctx_.staticBinary().path().c_str());
                ImGui::TextDisabled("%s | %s | %s", ArchName(ctx_.staticArch()),
                    ctx_.staticBinary().formatName(), ctx_.staticDisassembler()
                        ? ctx_.staticDisassembler()->engineName() : "No decoder");
            }
            if (controls && d.attached()) {
                ImGui::Text("PID %u | %s | %s 0x%llX", d.pid,
                    d.state == DbgState::Running ? "Running" : d.state == DbgState::Paused ? "Paused"
                        : d.state == DbgState::Terminated ? "Terminated" : "Attached",
                    d.is32 ? "EIP" : "RIP", (unsigned long long)d.regs.rip);
                if (!d.lastEvent.empty()) ImGui::TextWrapped("%s", d.lastEvent.c_str());
                if (!d.dllTargetError.empty()) {
                    ImGui::PushStyleColor(ImGuiCol_Text, theme::col::bad());
                    ImGui::TextWrapped("%s", d.dllTargetError.c_str());
                    ImGui::PopStyleColor();
                }
                if (d.jvmLoaded) ImGui::TextWrapped("JVM: %s", d.jvmPath.c_str());
            }
            if (controls && ctx_.hasCursor) {
                ImGui::Text("Cursor 0x%llX", (unsigned long long)ctx_.cursorVA);
                if (controls && ImGui::SmallButton("Copy cursor address")) {
                    char cursorAddress[32];
                    std::snprintf(cursorAddress, sizeof(cursorAddress), "0x%llX",
                                  (unsigned long long)ctx_.cursorVA);
                    ImGui::SetClipboardText(cursorAddress);
                }
            }
            for (size_t i = 0; i < activityCount; ++i) {
                const Activity& activity = activities[i];
                ImGui::Separator();
                ImGui::TextUnformatted(activity.label);
                if (activity.total)
                    ImGui::TextDisabled("%.1f%%  (%llu / %llu)",
                        100.0 * (std::min)(1.0, (double)activity.current / (double)activity.total),
                        (unsigned long long)activity.current, (unsigned long long)activity.total);
                else if (activity.current)
                    ImGui::TextDisabled("%llu processed", (unsigned long long)activity.current);
                else
                    ImGui::TextDisabled("In progress");
                if (activity.kind == StatusActivity::Static) {
                    if (analysisHealth.modulesTotal)
                        ImGui::TextDisabled("Modules: %u/%u | %s", analysisHealth.modulesDone,
                                             analysisHealth.modulesTotal, phaseLabel(analysisHealth.phase));
                } else if (activity.kind == StatusActivity::Modules) {
                    ImGui::TextDisabled("%zu live module%s | %s", modulesInFlight,
                                         modulesInFlight == 1 ? "" : "s", phaseLabel(moduleHealth.phase));
                } else if (activity.kind == StatusActivity::Trace && ctx_.traceSeedPlanning) {
                    ImGui::TextDisabled("%zu blocks found", ctx_.traceSeedFound);
                } else if (activity.kind == StatusActivity::Export && exportProgress.bytesWritten) {
                    ImGui::TextDisabled("%llu bytes written", (unsigned long long)exportProgress.bytesWritten);
                }
                if (controls) {
                    ImGui::PushID((int)activity.kind);
                    // A held click cannot transfer to another document's job
                    // when the active document changes between press/release.
                    const void* owner = activity.kind == StatusActivity::Static
                        ? static_cast<const void*>(&ctx_.staticAnalysis())
                        : activity.kind == StatusActivity::Export
                            ? static_cast<const void*>(&ctx_.staticCodeExport()) : static_cast<const void*>(&ctx_);
                    ImGui::PushID(owner);
                    if (ImGui::SmallButton(stopLabel(activity.kind))) stopActivity(activity.kind);
                    ImGui::PopID();
                    ImGui::PopID();
                }
            }
            if (!activityCount) ImGui::TextDisabled("No background work");
            auto healthDetails = [&](const char* owner, const ProgressSnapshot& health, const char* explanation) {
                ImGui::Text("%s: %u running / %u queued", owner, health.runningJobs, health.queuedJobs);
                ImGui::TextDisabled("View requests first  |  %llu yielded  |  %llu cache hits",
                    (unsigned long long)health.jobsYielded, (unsigned long long)health.cacheHits);
                if (!health.jobsFailed && !health.resultsDropped && !health.requestsRejected) return;
                ImGui::Separator();
                ImGui::TextColored(health.jobsFailed ? theme::col::bad() : theme::col::warn(),
                    "%s: %llu failed, %llu dropped", owner,
                    (unsigned long long)health.jobsFailed, (unsigned long long)health.resultsDropped);
                ImGui::TextDisabled("%llu request(s) coalesced", (unsigned long long)health.requestsCoalesced);
                if (controls) ImGui::TextWrapped("%s", explanation);
            };
            healthDetails("Analysis", analysisHealth,
                          "Dropped results mean the bounded UI result queue filled.");
            healthDetails("Modules", moduleHealth, "Incomplete modules remain retryable.");
            if (tr && (tr->active || tr->blockHitTotal > 0))
                ImGui::Text("Trace %s: %zu blocks / %llu hits", tr->active ? "on" : "stopped",
                            tr->hitSites, (unsigned long long)tr->blockHitTotal);
            if (traceRecovery) {
                ImGui::TextColored(theme::col::warn(), "%zu trace byte(s) still require restoration.",
                    d.traceOwnedSites);
                if (!d.lastEvent.empty()) ImGui::TextWrapped("%s", d.lastEvent.c_str());
                if (controls && ImGui::SmallButton("Retry Stop Trace")) {
                    ctx_.requestedTraceToggle = true;
                    ctx_.requestedTraceTarget = {d.pid, d.sessionGeneration};
                    ctx_.requestedTab = "Binary View";
                }
            }
            if (ctx_.projectSaveState == AppContext::ProjectSaveState::Dirty)
                ImGui::TextColored(theme::col::warn(), "Project: unsaved");
            else if (ctx_.projectSaveState == AppContext::ProjectSaveState::Saving)
                ImGui::TextDisabled("Project: saving...");
            else if (ctx_.projectSaveState == AppContext::ProjectSaveState::Failed) {
                ImGui::TextColored(theme::col::bad(), "Project: save failed");
                if (!ctx_.projectSaveError.empty()) ImGui::TextWrapped("%s", ctx_.projectSaveError.c_str());
            }
            if (!ctx_.projectSaveWarning.empty()) ImGui::TextWrapped("%s", ctx_.projectSaveWarning.c_str());
            if (prefsSaveFailed_) {
                ImGui::TextColored(theme::col::bad(), "Prefs: save failed");
                if (!prefsSaveError_.empty()) ImGui::TextWrapped("%s", prefsSaveError_.c_str());
            }
        };

        const ImVec2 activityPos(activityLeft, statusPos.y + (statusH - activityHeight) * 0.5f);
        ImGui::SetCursorScreenPos(activityPos);
        if (ImGui::InvisibleButton("##status_activity_details", ImVec2(labelWidth, activityHeight),
                                  ImGuiButtonFlags_EnableNav))
            ImGui::OpenPopup("##status_activity_popup");
        const bool activityHovered = ImGui::IsItemHovered();
        const bool activityFocused = ImGui::IsItemFocused();
        const ImVec4 issueColor = analysisHealth.jobsFailed || moduleHealth.jobsFailed || saveFailure
            ? theme::col::bad() : theme::col::warn();
        const ImVec4 jobColor = activityCount && (activities[0].kind == StatusActivity::Live ||
                                                  activities[0].kind == StatusActivity::Trace)
            ? theme::col::good()
            : activityCount && activities[0].kind == StatusActivity::Export
                ? theme::col::warn() : theme::col::accent();
        const ImVec4 activityColor = statusIssues ? issueColor
            : activityCount ? jobColor : theme::col::muted();
        const ImVec2 activityEnd(activityPos.x + labelWidth + stopWidth,
                                activityPos.y + activityHeight);
        const float activityRadius = activityHeight * 0.5f;
        dl->AddRectFilled(activityPos, activityEnd,
            ImGui::GetColorU32(theme::col::panelHeader()), activityRadius);
        ImVec4 activityTint = activityColor;
        activityTint.w = activityHovered || activityFocused ? 0.12f : 0.06f;
        dl->AddRectFilled(activityPos, activityEnd,
            ImGui::GetColorU32(activityTint), activityRadius);
        ImVec4 activityOutline = activityFocused ? theme::col::accent() : activityColor;
        activityOutline.w = activityFocused ? 1.0f : 0.45f;
        dl->AddRect(activityPos, activityEnd, ImGui::GetColorU32(activityOutline),
            activityRadius, 0, (std::max)(1.0f, std::round(scale)));
        const float dotX = activityPos.x + 8.0f * scale;
        const float midY = activityPos.y + activityHeight * 0.5f;
        {
            if (statusIssues) {
                dl->AddText(ImVec2(dotX - ImGui::CalcTextSize("!").x * 0.5f,
                                  midY - lh * 0.5f), ImGui::GetColorU32(activityColor), "!");
            } else {
                dl->AddCircleFilled(ImVec2(dotX, midY), 2.5f * scale, ImGui::GetColorU32(activityColor));
            }
            // Keep the stop hit target intact at narrow widths; only the label
            // elides. Complete phase names and counters remain in hover details.
            const float textWidth = (std::max)(0.0f, labelWidth - 19.0f * scale);
            char displayLabel[sizeof(activityText)];
            std::snprintf(displayLabel, sizeof(displayLabel), "%s", activityText);
            const size_t fullLength = std::strlen(displayLabel);
            size_t length = fullLength;
            while (length && ImGui::CalcTextSize(displayLabel).x > textWidth) {
                displayLabel[--length] = 0;
            }
            if (length < fullLength && length >= 3) {
                displayLabel[length - 1] = '.';
                displayLabel[length - 2] = '.';
                displayLabel[length - 3] = '.';
            }
            dl->AddText(ImVec2(activityPos.x + 16.0f * scale, midY - lh * 0.5f),
                        ImGui::GetColorU32(activityHovered || activityFocused
                            ? theme::col::accent() : theme::col::muted()),
                        displayLabel);
        }
        if (activityHovered) {
            ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
            ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * scale, 10.0f * scale));
            ImGui::BeginTooltip();
            ImGui::PushTextWrapPos(ImGui::GetCursorPosX() +
                (std::max)(1.0f, (std::min)(430.0f * scale, vp->WorkSize.x - 48.0f * scale)));
            activityDetails(false);
            ImGui::Separator();
            ImGui::TextDisabled("Click for details and individual stop controls");
            ImGui::PopTextWrapPos();
            ImGui::EndTooltip();
            ImGui::PopStyleVar();
        }
        if (activityCount) {
            const ImVec2 stopPos(activityPos.x + labelWidth, activityPos.y);
            ImGui::SetCursorScreenPos(stopPos);
            ImGui::PushID((int)activities[0].kind);
            const void* owner = activities[0].kind == StatusActivity::Static
                ? static_cast<const void*>(&ctx_.staticAnalysis())
                : activities[0].kind == StatusActivity::Export
                    ? static_cast<const void*>(&ctx_.staticCodeExport()) : static_cast<const void*>(&ctx_);
            ImGui::PushID(owner);
            if (ImGui::InvisibleButton("##status_activity_stop", ImVec2(stopWidth, activityHeight),
                                      ImGuiButtonFlags_EnableNav))
                stopActivity(activities[0].kind);
            const bool stopHovered = ImGui::IsItemHovered();
            const bool stopFocused = ImGui::IsItemFocused();
            if (stopFocused)
                dl->AddRect(stopPos, ImGui::GetItemRectMax(),
                    ImGui::GetColorU32(theme::col::accent()), 2.0f * scale, 0,
                    (std::max)(1.0f, std::round(scale)));
            ImGui::PopID();
            ImGui::PopID();
            const float halfSide = 3.25f * scale;
            const ImVec2 center(stopPos.x + stopWidth * 0.5f, midY);
            dl->AddRectFilled(ImVec2(center.x - halfSide, center.y - halfSide),
                              ImVec2(center.x + halfSide, center.y + halfSide),
                              ImGui::GetColorU32(stopHovered || stopFocused
                                  ? theme::col::bad() : theme::col::muted()), scale);
            if (stopHovered) {
                ImGui::SetMouseCursor(ImGuiMouseCursor_Hand);
                ImGui::SetTooltip("%s", stopLabel(activities[0].kind));
            }
        }
        ImGui::SetNextWindowSizeConstraints(ImVec2(0, 0),
            ImVec2((std::max)(1.0f, (std::min)(480.0f * scale, vp->WorkSize.x - 24.0f * scale)),
                   (std::max)(1.0f, vp->WorkSize.y - statusH - 16.0f * scale)));
        ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(12.0f * scale, 10.0f * scale));
        if (ImGui::BeginPopup("##status_activity_popup", ImGuiWindowFlags_AlwaysAutoResize)) {
            ImGui::PushTextWrapPos(ImGui::GetCursorPosX() +
                (std::max)(1.0f, (std::min)(440.0f * scale, vp->WorkSize.x - 64.0f * scale)));
            activityDetails(true);
            ImGui::PopTextWrapPos();
            ImGui::EndPopup();
        }
        ImGui::PopStyleVar();
        ui::PopMono();
    }
    ImGui::End();
    ImGui::PopStyleColor();
    ImGui::PopStyleVar(4);
}

void App::renderRawLoadPopup() {
    if (openRawPopup_) { ImGui::OpenPopup("Open as Raw"); openRawPopup_ = false; }
    prepareWorkbenchDialog(680.0f, 0.0f);
    if (!ImGui::BeginPopupModal("Open as Raw", nullptr, ImGuiWindowFlags_AlwaysAutoResize)) return;

    ImGui::TextDisabled("Map a flat code blob with an explicit architecture and analysis entry.");
    size_t slash = rawPendingPath_.find_last_of("/\\");
    ImGui::Text("File: %s", slash == std::string::npos ? rawPendingPath_.c_str() : rawPendingPath_.c_str() + slash + 1);
    ImGui::SameLine();
    ImGui::TextDisabled("(%llu bytes)", (unsigned long long)rawPendingSize_);

    auto applyDetectedDefaults = [&] {
        if (!rawFirmware_.detected() && rawFirmware_.architecture.mode == FirmwareCpuMode::Unknown)
            return;
        const FirmwareCpuMode m = rawFirmware_.entry.mode != FirmwareCpuMode::Unknown
                                ? rawFirmware_.entry.mode : rawFirmware_.architecture.mode;
        const Arch detectedArch = rawArchFromSelection(rawArchForFirmwareMode(m));
        uint64_t base = rawFirmware_.recommendedImageBaseValid
                      ? rawFirmware_.recommendedImageBase
                      : ((detectedArch == Arch::ARM || detectedArch == Arch::THUMB)
                            ? 0 : 0x140000000ull);
        if (!ArchMappingRangeFits(detectedArch, base, rawPendingSize_) &&
            (detectedArch == Arch::ARM || detectedArch == Arch::THUMB))
            base = 0;
        uint64_t entry = base;
        if (rawFirmware_.entry.detected && rawFirmware_.entry.location.valid &&
            rawFirmware_.entry.location.fileOffset < rawPendingSize_ &&
            rawFirmware_.entry.location.fileOffset <=
                (std::numeric_limits<uint64_t>::max)() - base)
            entry = base + rawFirmware_.entry.location.fileOffset;
        // Architecture-only evidence never changes a manually edited mapping.
        if (rawFirmware_.detected()) {
            formatHexU64(rawBaseBuf_, sizeof(rawBaseBuf_), base);
            formatHexU64(rawEntryBuf_, sizeof(rawEntryBuf_), entry);
        }
        rawArchSel_ = rawArchForFirmwareMode(m);
    };

    if (rawFirmware_.detected() || rawFirmware_.architecture.mode != FirmwareCpuMode::Unknown) {
        ImGui::SeparatorText(rawFirmware_.detected() ? "Firmware detector" : "Raw architecture probe");
        if (rawFirmware_.detected())
            ImGui::TextColored(theme::col::good(), "%s (%s confidence)",
                               FirmwareKindName(rawFirmware_.primaryKind),
                               FirmwareConfidenceName(rawFirmware_.confidence));
        else
            ImGui::TextColored(theme::col::warn(), "Instruction-set preselection (editable)");
        if (!rawFirmware_.mappingEvidence.empty())
            ImGui::TextWrapped("Mapping: %s", rawFirmware_.mappingEvidence.c_str());
        if (rawFirmware_.architecture.mode != FirmwareCpuMode::Unknown)
            ImGui::TextWrapped("Architecture: %s (%s confidence) - %s",
                               FirmwareCpuModeName(rawFirmware_.architecture.mode),
                               FirmwareConfidenceName(rawFirmware_.architecture.confidence),
                               rawFirmware_.architecture.evidence.c_str());
        if (rawFirmware_.entry.detected)
            ImGui::TextWrapped("Recovered entry: file +0x%llX (%s confidence) - %s",
                               (unsigned long long)rawFirmware_.entry.location.fileOffset,
                               FirmwareConfidenceName(rawFirmware_.entry.confidence),
                               rawFirmware_.entry.evidence.c_str());
        if (rawFirmware_.detected())
            ImGui::TextDisabled("%zu firmware volume(s), %zu option ROM(s), %zu flash descriptor(s)",
                                rawFirmware_.firmwareVolumes.size(), rawFirmware_.optionRoms.size(),
                                rawFirmware_.flashDescriptors.size());
        if (ImGui::SmallButton(rawFirmware_.detected()
                ? "Restore detected mapping / entry / architecture"
                : "Restore detected architecture"))
            applyDetectedDefaults();
        size_t codeLandmarks = 0;
        for (const FirmwareLandmark& lm : rawFirmware_.landmarks) if (lm.code) ++codeLandmarks;
        if (codeLandmarks) {
            ui::SameLineIfFits(ImGui::GetFrameHeight() + ImGui::GetStyle().ItemInnerSpacing.x +
                               ImGui::CalcTextSize("Seed named code landmarks").x);
            ImGui::Checkbox("Seed named code landmarks", &rawSeedFirmwareLandmarks_);
            if (ImGui::IsItemHovered())
                ImGui::SetTooltip("Seed %zu bounded reset/boot/firmware-image root(s) into function discovery.", codeLandmarks);
        }
        if (ImGui::TreeNode("Detector evidence")) {
            const size_t shown = std::min<size_t>(rawFirmware_.evidence.size(), 12);
            for (size_t i = 0; i < shown; ++i) {
                const FirmwareEvidence& e = rawFirmware_.evidence[i];
                ImGui::BulletText("+0x%llX [%s] %s", (unsigned long long)e.fileOffset,
                                  FirmwareConfidenceName(e.confidence), e.summary.c_str());
            }
            if (shown < rawFirmware_.evidence.size())
                ImGui::TextDisabled("... %zu more evidence record(s)", rawFirmware_.evidence.size() - shown);
            ImGui::TreePop();
        }
    } else if (!rawFirmwareNote_.empty()) {
        ImGui::SeparatorText("Firmware detector");
        ImGui::TextColored(theme::col::muted(), "%s", rawFirmwareNote_.c_str());
    }
    if (rawFirmware_.detected() && !rawFirmwareNote_.empty())
        ImGui::TextColored(theme::col::warn(), "%s", rawFirmwareNote_.c_str());

    ImGui::SeparatorText("Raw mapping");
    ImGui::SetNextItemWidth(230.0f * theme::UiScale());
    ImGui::InputText("Base address", rawBaseBuf_, sizeof(rawBaseBuf_));
    ImGui::SetNextItemWidth(230.0f * theme::UiScale());
    ImGui::InputText("Entry point", rawEntryBuf_, sizeof(rawEntryBuf_));
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Editable mapped VA used as the first authoritative function root (VA 0 is valid).");
    ImGui::TextUnformatted("Architecture:");
    auto architectureChoice = [&](const char* label, int selection, bool newRow = false) {
        if (!newRow)
            ui::SameLineIfFits(ImGui::GetFrameHeight() + ImGui::GetStyle().ItemInnerSpacing.x +
                               ImGui::CalcTextSize(label).x);
        ImGui::RadioButton(label, &rawArchSel_, selection);
    };
    architectureChoice("x86-16 real mode", 0, true);
    architectureChoice("x86", 1);
    architectureChoice("x64", 2);
    architectureChoice("ARM", 3);
    architectureChoice("Thumb/Thumb-2", 4);
    architectureChoice("ARM64", 5);
    architectureChoice("MIPS", 6, true);
    architectureChoice("MIPS64", 7);
    architectureChoice("PowerPC", 8);
    architectureChoice("PowerPC64", 9);
    architectureChoice("RISC-V 32", 10, true);
    architectureChoice("RISC-V 64", 11);
    const Arch selectedArch = rawArchFromSelection(rawArchSel_);
    const bool rawCanBeBigEndian = !ArchIsX86(selectedArch) &&
                                   selectedArch != Arch::RISCV32 &&
                                   selectedArch != Arch::RISCV64;
    if (!rawCanBeBigEndian) rawBigEndian_ = false;
    ImGui::BeginDisabled(!rawCanBeBigEndian);
    ImGui::Checkbox("Big-endian byte order", &rawBigEndian_);
    ImGui::EndDisabled();
    if (selectedArch == Arch::RISCV32 || selectedArch == Arch::RISCV64)
        ImGui::Checkbox("Enable compressed (RVC) instructions", &rawRiscvCompressed_);
    if (rawArchSel_ == 0)
        ImGui::TextDisabled("16-bit defaults: real-mode addressing, SP stack width, rel16 near transfers.");

    ImGui::Separator();
    if (ImGui::Button("Load", ImVec2(120, 0))) {
        uint64_t base = 0, entry = 0;
        const Arch a = rawArchFromSelection(rawArchSel_);
        if (!parseHexU64(rawBaseBuf_, base)) {
            ui::Toast(ui::ToastKind::Error, "Open Raw failed: enter a valid 64-bit hexadecimal base address.");
        } else if (!parseHexU64(rawEntryBuf_, entry)) {
            ui::Toast(ui::ToastKind::Error, "Open Raw failed: enter a valid 64-bit hexadecimal entry point.");
        } else if (!rawPendingSize_ || rawPendingSize_ - 1 >
                   (std::numeric_limits<uint64_t>::max)() - base) {
            ui::Toast(ui::ToastKind::Error, "Open Raw failed: base + file size overflows the 64-bit address space.");
        } else if (!ArchMappingRangeFits(a, base, rawPendingSize_)) {
            ui::Toast(ui::ToastKind::Error,
                      "Open Raw failed: ARM/Thumb mappings must fit entirely in the 32-bit address space.");
        } else if (entry < base || entry - base >= rawPendingSize_) {
            ui::Toast(ui::ToastKind::Error, "Open Raw failed: the entry point must be backed by the mapped file.");
        } else {
            std::vector<AnalysisLandmark> seeds;
            if (rawSeedFirmwareLandmarks_ && rawFirmware_.detected()) {
                for (const FirmwareLandmark& lm : rawFirmware_.landmarks) {
                    if (!lm.code || !lm.location.valid || lm.location.fileOffset >= rawPendingSize_)
                        continue;
                    const uint64_t va = base + lm.location.fileOffset; // mapping overflow checked above
                    auto existing = std::find_if(seeds.begin(), seeds.end(),
                        [&](const AnalysisLandmark& x) { return x.address == va; });
                    AnalysisLandmark candidate{va, lm.name, lm.evidence};
                    if (existing == seeds.end()) seeds.push_back(std::move(candidate));
                    else if (lm.kind == FirmwareLandmarkKind::BootEntry) *existing = std::move(candidate);
                }
            }
            if (std::none_of(seeds.begin(), seeds.end(),
                             [&](const AnalysisLandmark& x) { return x.address == entry; }))
                seeds.push_back({entry, rawFirmware_.detected() ? "firmware_entry" : "raw_entry",
                                 "analyst-selected raw entry point"});

            if (ctx_.beginRawLoadPath(rawPendingPath_, base, a, entry, std::move(seeds),
                                     rawFirmware_, true,
                                     rawBigEndian_ ? ByteOrder::Big : ByteOrder::Little,
                                     rawRiscvCompressed_)) {
                ctx_.requestedTab = "Binary View";
                ImGui::CloseCurrentPopup();
            } else {
                ui::Toast(ui::ToastKind::Error,
                          ctx_.documentCommandError().empty()
                              ? "Open Raw failed: the background load could not start."
                              : ctx_.documentCommandError());
            }
        }
    }
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(120, 0))) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

void App::browseDllCustomHost() {
    std::vector<wchar_t> file(kDialogPathChars, L'\0');
    OPENFILENAMEW ofn{};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = ::GetActiveWindow();
    ofn.lpstrFilter = L"Executable files (*.exe)\0*.exe\0All Files\0*.*\0";
    ofn.lpstrFile = file.data();
    ofn.nMaxFile = static_cast<DWORD>(file.size());
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;
    if (!GetOpenFileNameW(&ofn)) return;

    std::string path;
    if (!utf8FromWide(file.data(), path)) {
        dllDebugPopup_.error = "The custom-host path could not be encoded as UTF-8.";
        return;
    }
    if (path.size() >= sizeof(dllDebugPopup_.customHost)) {
        dllDebugPopup_.error = "The selected custom-host path is too long for this dialog.";
        return;
    }
    std::snprintf(dllDebugPopup_.customHost, sizeof(dllDebugPopup_.customHost), "%s", path.c_str());
    dllDebugPopup_.customBitness = 0;
    dllDebugPopup_.error.clear();

    BinaryFile host;
    if (!host.load(path) || host.isDll() ||
        (host.format() != BinFormat::PE32 && host.format() != BinFormat::PE32Plus)) {
        dllDebugPopup_.error =
            "The selected custom host is not a launchable PE executable; its bitness could not be validated.";
        return;
    }
    if (host.format() == BinFormat::PE32 && host.machine() == MachineArch::X86)
        dllDebugPopup_.customBitness = 1;
    else if (host.format() == BinFormat::PE32Plus && host.machine() == MachineArch::X64)
        dllDebugPopup_.customBitness = 2;
    else
        dllDebugPopup_.error = "Only x86 and x64 custom PE hosts are supported by this workflow.";
}

void App::renderDllDebugPopup() {
    if (ctx_.requestedDebugDll) {
        ctx_.requestedDebugDll = false;
        dllDebugPopup_ = {};
        dllDebugPopup_.inspection = InspectDllForDebug(ctx_.staticBinary());
        if (!dllDebugPopup_.inspection.callableExports.empty())
            dllDebugPopup_.selectedExport = 0;
        dllDebugPopup_.breakOnDllMain = dllDebugPopup_.inspection.dllMainRva.has_value();
        dllDebugPopup_.breakOnExport = !dllDebugPopup_.inspection.callableExports.empty();
        dllDebugPopup_.open = true;
    }
    if (dllDebugPopup_.open) {
        ImGui::OpenPopup("Debug DLL");
        dllDebugPopup_.open = false;
    }

    const float scale = theme::UiScale();
    prepareWorkbenchDialog(720.0f, 610.0f);
    if (!ImGui::BeginPopupModal("Debug DLL", nullptr, 0)) return;

    const DllInspection& inspection = dllDebugPopup_.inspection;
    const std::string& targetPath = ctx_.staticBinary().path();
    const size_t slash = targetPath.find_last_of("/\\");
    const char* targetName = slash == std::string::npos ? targetPath.c_str()
                                                         : targetPath.c_str() + slash + 1;
    ImGui::Text("%s", targetName);
    ImGui::SameLine();
    ImGui::TextDisabled("%s PE DLL", dllBitnessName(inspection.bitness));
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("%s", targetPath.c_str());
    ImGui::TextWrapped("A DLL needs a compatible host process. DisasmStudio will debug the host, match the target module at LOAD_DLL, then retarget the disassembly to its ASLR base.");

    if (!inspection.errors.empty()) {
        for (const std::string& value : inspection.errors)
            ImGui::TextColored(theme::col::bad(), "%s", value.c_str());
    }

    ImGui::SeparatorText("Callable export");
    const bool haveExports = !inspection.callableExports.empty();
    const bool validSelection = dllDebugPopup_.selectedExport >= 0 &&
                                dllDebugPopup_.selectedExport < (int)inspection.callableExports.size();
    // Keep the preview string alive across BeginCombo (dllExportLabel returns a temporary).
    const std::string selectedLabel = validSelection
        ? dllExportLabel(inspection.callableExports[dllDebugPopup_.selectedExport])
        : std::string("No callable export");
    ImGui::BeginDisabled(!haveExports);
    ImGui::SetNextItemWidth(-1.0f);
    if (ImGui::BeginCombo("##dllexport", selectedLabel.c_str())) {
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(inspection.callableExports.size()));
        while (clipper.Step()) {
            for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
                const DllCallableExport& value = inspection.callableExports[i];
                const std::string label = dllExportLabel(value);
                char row[768];
                std::snprintf(row, sizeof(row), "%s   (#%llu, RVA %08X)", label.c_str(),
                              (unsigned long long)value.ordinal, value.rva);
                ImGui::PushID(i);
                if (ImGui::Selectable(row, dllDebugPopup_.selectedExport == i))
                    dllDebugPopup_.selectedExport = i;
                if (label != value.name && ImGui::IsItemHovered())
                    ImGui::SetTooltip("Raw export name used for invocation: %s", value.name.c_str());
                ImGui::PopID();
            }
        }
        ImGui::EndCombo();
    }
    ImGui::EndDisabled();
    if (!haveExports)
        ImGui::TextColored(theme::col::warn(),
                           "No non-forwarded, file-backed code export can be invoked by a host.");

    ImGui::SeparatorText("Host process");
    ImGui::RadioButton("Bitness-matched system rundll32", &dllDebugPopup_.hostMode, 0);
    ImGui::SameLine();
    ImGui::RadioButton("Custom executable", &dllDebugPopup_.hostMode, 1);
    if (dllDebugPopup_.hostMode == 0) {
        const DllBitness native = nativeWindowsDllBitness();
        const DllSystemHostPath policy = inspection.bitness == DllBitness::X86 && native == DllBitness::X64
                                       ? DllSystemHostPath::Wow64SysWOW64
                                       : DllSystemHostPath::NativeSystem32;
        const auto systemHost = systemRundll32Path(policy);
        if (systemHost)
            ImGui::TextDisabled("Host: %s", systemHost->c_str());
        else
            ImGui::TextColored(theme::col::bad(),
                               "A trusted bitness-compatible system rundll32.exe was not found.");
        ImGui::TextColored(theme::col::warn(),
                           "The export must implement rundll32's callback ABI; executable code alone cannot prove its signature.");
    } else {
        ImGui::SetNextItemWidth(-108.0f * scale);
        if (ImGui::InputText("##dllcustomhost", dllDebugPopup_.customHost,
                             sizeof(dllDebugPopup_.customHost))) {
            dllDebugPopup_.customBitness = 0;
            dllDebugPopup_.error.clear();
        }
        ImGui::SameLine();
        if (ImGui::Button("Browse...")) browseDllCustomHost();
        const char* customBits = dllDebugPopup_.customBitness == 1 ? "x86"
                               : dllDebugPopup_.customBitness == 2 ? "x64" : "unknown";
        ImGui::TextDisabled("Host bitness: %s. Arguments: <DLL path> <export> [user arguments]",
                            customBits);
        if (dllDebugPopup_.customBitness == 0)
            ImGui::TextColored(theme::col::warn(),
                               "Host bitness is unverified; it must match the target DLL.");
    }

    ImGui::SeparatorText("Arguments and breakpoints");
    ImGui::SetNextItemWidth(-1.0f);
    ImGui::InputText("##dllargs", dllDebugPopup_.userArguments,
                     sizeof(dllDebugPopup_.userArguments));
    if (ImGui::IsItemHovered())
        ImGui::SetTooltip("Optional Windows command-line arguments. Quotes and backslashes use CommandLineToArgvW rules.");
    ImGui::BeginDisabled(!inspection.dllMainRva.has_value());
    ImGui::Checkbox("Break at DllMain", &dllDebugPopup_.breakOnDllMain);
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(!validSelection);
    ImGui::Checkbox("Break at selected export", &dllDebugPopup_.breakOnExport);
    ImGui::EndDisabled();
    if (!inspection.dllMainRva)
        ImGui::TextDisabled("This DLL has no validated executable entry point, so DllMain cannot be armed.");

    std::vector<std::string> userArguments;
    std::string argumentError;
    const bool argsOk = splitWindowsUserArguments(dllDebugPopup_.userArguments,
                                                   userArguments, argumentError);
    DllDebugLaunchRequest request;
    request.dllPath = targetPath;
    request.hostMode = dllDebugPopup_.hostMode == 0 ? DllHostMode::SystemRundll32
                                                    : DllHostMode::CustomExecutable;
    if (validSelection) {
        const DllCallableExport& selected = inspection.callableExports[dllDebugPopup_.selectedExport];
        request.exportToInvoke = selected.name.empty()
            ? DllExportSelector::ByOrdinal(selected.ordinal)
            : DllExportSelector::ByName(selected.name);
    }
    request.userArguments = std::move(userArguments);
    request.breakOnDllMain = dllDebugPopup_.breakOnDllMain;
    request.breakOnExport = dllDebugPopup_.breakOnExport;
    if (request.hostMode == DllHostMode::CustomExecutable) {
        request.customHost.executable = dllDebugPopup_.customHost;
        request.customHost.bitness = dllDebugPopup_.customBitness == 1 ? DllBitness::X86
                                   : dllDebugPopup_.customBitness == 2 ? DllBitness::X64
                                                                      : DllBitness::Unknown;
        request.customHost.arguments = {DllCustomArgument::DllPath(), DllCustomArgument::Export(),
                                        DllCustomArgument::UserArguments()};
    }
    DllHostEnvironment environment;
    environment.nativeWindowsBitness = nativeWindowsDllBitness();
    environment.resolveSystemRundll32 = [](DllSystemHostPath policy) {
        return systemRundll32Path(policy);
    };
    DllDebugLaunchPlan plan = BuildDllDebugLaunchPlan(ctx_.staticBinary(), request, environment);
    if (!argsOk) {
        plan.errors.push_back(argumentError);
        plan.valid = false;
    }
    if (request.hostMode == DllHostMode::CustomExecutable && *dllDebugPopup_.customHost) {
        std::wstring customHostWide;
        const DWORD attrs = wideFromUtf8(dllDebugPopup_.customHost, customHostWide)
                          ? GetFileAttributesW(customHostWide.c_str()) : INVALID_FILE_ATTRIBUTES;
        if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
            plan.errors.emplace_back("The custom host executable does not exist or is not a file.");
            plan.valid = false;
        }
    }

    if (!dllDebugPopup_.error.empty())
        ImGui::TextColored(theme::col::bad(), "%s", dllDebugPopup_.error.c_str());
    if (ImGui::BeginChild("##dllplanmessages", ImVec2(0, 86.0f * scale),
                          ImGuiChildFlags_Borders)) {
        for (const std::string& value : plan.errors)
            ImGui::TextColored(theme::col::bad(), "%s", value.c_str());
        for (const std::string& value : plan.warnings)
            ImGui::TextColored(theme::col::warn(), "%s", value.c_str());
        if (plan.errors.empty() && plan.warnings.empty())
            ImGui::TextColored(theme::col::good(), "Launch plan is valid.");
    }
    ImGui::EndChild();

    const bool alreadyAttached = ctx_.frameDebugSnapshot && ctx_.frameDebugSnapshot->attached();
    ImGui::BeginDisabled(!plan.valid || alreadyAttached || ctx_.debug.lifecycleSnapshot().busy);
    if (ImGui::Button("Debug DLL", ImVec2(130.0f * scale, 0))) {
        std::string error;
        dllRetargetPid_ = 0;
        dllRetargetGeneration_ = 0;
        dllRetargetBase_ = 0;
        dllRetargetModuleGeneration_ = 0;
        dllRetargetPending_.clear();
        dllRetargetFailure_.clear();
        if (ctx_.requestDebugDllLaunch(plan, error)) {
            ui::Toast(ui::ToastKind::Success,
                      "DLL host launch queued.");
            ImGui::CloseCurrentPopup();
        } else {
            dllDebugPopup_.error = "Launch failed: " + error;
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button("Cancel", ImVec2(110.0f * scale, 0))) ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}

bool App::unpackSourceCurrent() const {
    return unpackPopup_.sourceImage && unpackPopup_.sourceDocument == ctx_.staticDocumentId() &&
        unpackPopup_.sourceImageGeneration == ctx_.staticImageGeneration() &&
        unpackPopup_.sourceImageRevision == ctx_.staticBinary().imageRevision() &&
        unpackPopup_.sourceDecoder == ctx_.staticDecoderConfig();
}

void App::pumpRetiredUnpackContinue() noexcept {
    if (!retiringUnpackTarget_.valid()) return;
    try {
        // A terminal receipt must precede the confirming Paused snapshot. The
        // reverse order could observe old Paused, then newly resumed Success.
        const auto receipt = ctx_.debug.observe(retiringUnpackContinue_);
        const auto snapshot = ctx_.debug.snapshot();
        bool settled = !DebugTargetIdentityMatches(retiringUnpackTarget_,{snapshot.pid,snapshot.sessionGeneration}) ||
            snapshot.state == DbgState::Detached || snapshot.state == DbgState::Terminated;
        if (!settled && snapshot.state == DbgState::Running) {
            (void)ctx_.debug.pauseForSession(retiringUnpackTarget_);
        } else if (!settled && snapshot.state == DbgState::Paused) {
            settled = !retiringUnpackContinue_ || receipt.terminal() || receipt.phase == DebugCommandPhase::Expired;
        }
        if (settled) { retiringUnpackTarget_ = {}; retiringUnpackContinue_ = 0; }
    } catch (...) { /* retain the exact stop intent and retry on the next frame */ }
}

void App::retireUnpackObservation(const char* status) noexcept {
    // The single stop obligation survives popup reset/close. Dispatch may have
    // crossed cancellation while still reporting Paused; keep its exact receipt
    // until a subsequent stop, rather than losing the resulting run's bound.
    if (unpackPopup_.observing && unpackPopup_.target.valid()) {
        retiringUnpackTarget_ = unpackPopup_.target;
        retiringUnpackContinue_ = unpackPopup_.continueRequest;
    }
    try {
        if (unpackPopup_.continueRequest) (void)ctx_.debug.cancel(unpackPopup_.continueRequest);
        if (unpackPopup_.launchRequestId) (void)ctx_.debug.cancelLifecycle(unpackPopup_.launchRequestId);
    } catch (...) {}
    unpackPopup_.continueRequest = 0; unpackPopup_.launchRequestId = 0;
    unpackPopup_.observing = unpackPopup_.initialCapturePending = unpackPopup_.waitingForInitialBreak = false;
    unpackService_.retire(); unpackPopup_.status = status;
    pumpRetiredUnpackContinue();
}

void App::beginUnpackObservation() {
    pumpRetiredUnpackContinue();
    if (retiringUnpackTarget_.valid()) { unpackPopup_.status = "Waiting for the previous unpack Continue to stop before starting again."; return; }
    if (unpackService_.busy()) { unpackPopup_.status = "The previous unpack worker is retiring; wait for completion."; return; }
    if (!ctx_.binaryLaunchable()) {
        unpackPopup_.status = "Adaptive Unpack requires an on-disk x86/x64 PE executable and its matching decoder. Static recovery remains available.";
        return;
    }
    try {
        const auto image = unpackService_.captureFile(ctx_.staticBinary());
        if (!image) { unpackPopup_.status = "Source metadata exceeds the unpack ownership budget."; return; }
        const auto snapshot = ctx_.debug.snapshot();
        if (snapshot.attached() && snapshot.state != DbgState::Paused) {
            unpackPopup_.status = "Pause the debuggee before starting unpack observation."; return;
        }
        retireUnpackObservation("");
        unpackPopup_.sourceImage = image;
        unpackPopup_.sourceDocument = ctx_.staticDocumentId();
        unpackPopup_.sourceImageGeneration = ctx_.staticImageGeneration();
        unpackPopup_.sourceImageRevision = image->imageRevision();
        unpackPopup_.sourceDecoder = ctx_.staticDecoderConfig();
        unpackPopup_.request = nextUnpackRequest_++;
        unpackPopup_.target = {};
        unpackPopup_.launchRequestId = 0;
        unpackPopup_.moduleBase = unpackPopup_.moduleSize = 0;
        unpackPopup_.startedTick = unpackPopup_.lastProbeTick = 0;
        unpackPopup_.runStartedTick = unpackPopup_.accumulatedRunMs = 0;
        unpackPopup_.initialCapturePending = unpackPopup_.observing = unpackPopup_.pauseRequested = false;
        unpackPopup_.waitingForInitialBreak = false;
        unpackPopup_.error.clear(); unpackPopup_.status = "";
        if (!snapshot.attached()) {
            DbgLaunchRequest request;
            request.executable = image->path(); request.breakAtEntry = false;
            request.containedJob = unpackPopup_.containedLaunch;
            std::string error;
            unpackPopup_.launchRequestId = ctx_.requestDebugLaunch(std::move(request),error);
            if (!unpackPopup_.launchRequestId) unpackPopup_.error = "Launch failed: " + error;
            return;
        }
        unpackPopup_.target = {snapshot.pid,snapshot.sessionGeneration};
        unpackPopup_.waitingForInitialBreak = true;
    } catch (...) { unpackPopup_.status = "Unpack preparation failed; no worker was started."; }
}

void App::sampleUnpackObservation() {
    pumpRetiredUnpackContinue();
    try {
        // Enforce the run bound even when snapshot allocation or a worker read
        // fails. Only an observed run starts this clock, never queue admission.
        if (unpackPopup_.observing && unpackPopup_.runStartedTick && unpackPopup_.autoPause &&
            !unpackPopup_.pauseRequested && unpackPopup_.accumulatedRunMs + GetTickCount64() - unpackPopup_.runStartedTick >= uint64_t(unpackPopup_.timeoutMs))
            unpackPopup_.pauseRequested = ctx_.debug.pauseForSession(unpackPopup_.target);
        const auto source = unpackService_.source();
        std::optional<UnpackSourceIdentity> current;
        if (source && unpackSourceCurrent() && source->identity.request == unpackPopup_.request)
            current = source->identity;
        unpackService_.pump(current ? &*current : nullptr);
        const bool intent = unpackPopup_.launchRequestId || unpackPopup_.waitingForInitialBreak ||
            unpackPopup_.initialCapturePending || unpackPopup_.observing;
        if (intent && !unpackSourceCurrent()) {
            retireUnpackObservation("The source document, bytes or decoder changed. Retained artifacts still belong to the original source.");
            return;
        }
        if (!intent && !unpackService_.active()) return;
        auto snapshot = ctx_.debug.snapshot();
        if (unpackPopup_.launchRequestId) {
            const auto lifecycle = ctx_.debug.lifecycleSnapshot();
            if (lifecycle.requestId != unpackPopup_.launchRequestId) {
                unpackPopup_.launchRequestId = 0; unpackPopup_.status = "Unpack startup was replaced by another debugger command."; return;
            }
            if (lifecycle.busy) return;
            unpackPopup_.launchRequestId = 0;
            if (!lifecycle.completed || !lifecycle.succeeded || lifecycle.cancelled ||
                !DebugTargetIdentityMatches(lifecycle.target,{snapshot.pid,snapshot.sessionGeneration}) ||
                (snapshot.state != DbgState::Paused && snapshot.state != DbgState::Running)) {
                unpackPopup_.status = "The unpack target ended before startup completed."; return;
            }
            unpackPopup_.target = lifecycle.target; unpackPopup_.waitingForInitialBreak = true;
        }
        if ((unpackPopup_.target.valid() && !DebugTargetIdentityMatches(unpackPopup_.target,{snapshot.pid,snapshot.sessionGeneration})) ||
            (source && unpackService_.active() && !ctx_.debug.moduleReadOwnerMatches(source->identity.module))) {
            retireUnpackObservation("The original target or module retired. Its last capture can still be saved as a raw artifact.");
            return;
        }
        if (unpackPopup_.continueRequest) {
            const auto receipt = ctx_.debug.observe(unpackPopup_.continueRequest);
            // Confirm state after the immutable terminal evidence: a snapshot
            // from before dispatch must not stop the newly resumed observer.
            if (receipt.terminal()) snapshot = ctx_.debug.snapshot();
            if (!DebugTargetIdentityMatches(unpackPopup_.target,{snapshot.pid,snapshot.sessionGeneration})) {
                retireUnpackObservation("The Continue target retired before observation resumed."); return;
            }
            if (snapshot.state == DbgState::Running) {
                unpackPopup_.continueRequest = 0; unpackPopup_.runStartedTick = GetTickCount64();
            } else if (receipt.terminal()) {
                unpackPopup_.continueRequest = 0;
                if (receipt.outcome != DebugCommandOutcome::Succeeded) {
                    retireUnpackObservation(DebugCommandErrorText(receipt.error)); return;
                }
            } else if (receipt.phase == DebugCommandPhase::Expired) {
                retireUnpackObservation("The unpack Continue receipt retired before execution was observed."); return;
            } else return;
        }
        if (unpackPopup_.waitingForInitialBreak) {
            if (snapshot.state != DbgState::Paused || unpackService_.busy()) return;
            const auto* module = unpackMainModule(snapshot,unpackPopup_.sourceImage->path());
            if (!module || !module->loadGeneration) {
                unpackPopup_.waitingForInitialBreak = false;
                unpackPopup_.status = "The paused process main module has no matching source/incarnation witness."; return;
            }
            uint64_t size = module->size;
            if (!size) for (const auto& section : unpackPopup_.sourceImage->sections()) {
                const auto extent = (std::max)(section.virtualSize,section.rawSize);
                if (extent <= UINT64_MAX - section.rva) size = (std::max)(size,section.rva + extent);
            }
            size = (std::min)(size,uint64_t{512ull<<20});
            auto captured = std::make_shared<UnpackCapturedSource>();
            captured->identity = {unpackPopup_.sourceDocument,unpackPopup_.sourceImageGeneration,
                unpackPopup_.sourceImageRevision,unpackPopup_.request,unpackPopup_.sourceDecoder,
                {unpackPopup_.target,RuntimeVA{module->base},module->size,module->loadGeneration}};
            captured->file = unpackPopup_.sourceImage; captured->path = captured->file->path();
            captured->strategy = static_cast<UnpackStrategy>(unpackPopup_.strategy);
            captured->imageRange = {RuntimeVA{module->base},size}; captured->is32 = snapshot.is32;
            if (!unpackService_.begin(captured,unpackReader(ctx_.debug)) || !unpackService_.observe(0,false)) {
                unpackPopup_.waitingForInitialBreak = false; unpackPopup_.status = unpackService_.diagnostic(); return;
            }
            unpackPopup_.moduleBase = module->base; unpackPopup_.moduleSize = size;
            unpackPopup_.initialPause = snapshot.pauseIdentity();
            unpackPopup_.initialCapturePending = true; unpackPopup_.waitingForInitialBreak = false;
            return;
        }
        if (unpackPopup_.initialCapturePending) {
            if (unpackService_.busy()) return;
            unpackPopup_.initialCapturePending = false;
            const auto observation = unpackService_.observation();
            if (!unpackService_.active() || !observation || !observation->initialized) {
                unpackPopup_.status = unpackService_.diagnostic(); return;
            }
            const uint64_t now = GetTickCount64();
            unpackPopup_.startedTick = unpackPopup_.lastProbeTick = now;
            if (observation->source->imageRange.contains(RuntimeVA{observation->previousRip}))
                formatHexU64(unpackPopup_.manualOep,sizeof(unpackPopup_.manualOep),observation->previousRip);
            else unpackPopup_.manualOep[0] = 0;
            if (unpackPopup_.autoRun) resumeUnpackObservation(unpackPopup_.initialPause);
            return;
        }
        if (!unpackPopup_.observing) return;
        if (!unpackService_.active()) {
            retireUnpackObservation(unpackService_.diagnostic()); return;
        }
        const uint64_t now = GetTickCount64();
        const bool paused = snapshot.state == DbgState::Paused;
        if (snapshot.state != DbgState::Running && !paused) {
            retireUnpackObservation("The target ended. The last observed capture remains a raw artifact."); return;
        }
        if (paused && unpackPopup_.runStartedTick) {
            unpackPopup_.accumulatedRunMs += now - unpackPopup_.runStartedTick; unpackPopup_.runStartedTick = 0;
        }
        const uint64_t runningMs = unpackPopup_.accumulatedRunMs +
            (unpackPopup_.runStartedTick ? now - unpackPopup_.runStartedTick : 0);
        const bool timeout = runningMs >= uint64_t(unpackPopup_.timeoutMs);
        const auto observation = unpackService_.observation();
        const bool confident = observation && observation->report.status.hasBestOep &&
            observation->report.status.bestConfidence == UnpackConfidence::High;
        if (!paused && unpackPopup_.autoPause && (timeout || confident) && !unpackPopup_.pauseRequested) {
            unpackPopup_.pauseRequested = ctx_.debug.pauseForSession(unpackPopup_.target);
        }
        // Busy probes coalesce; neither render nor cancellation joins the worker.
        if (unpackService_.busy() || (!paused && now - unpackPopup_.lastProbeTick < uint64_t(unpackPopup_.intervalMs))) return;
        if (unpackService_.observe(runningMs,timeout)) {
            unpackPopup_.lastProbeTick = now;
            if (paused) { unpackPopup_.observing = false; unpackPopup_.pauseRequested = false; }
        } else { unpackPopup_.observing = false; unpackPopup_.status = unpackService_.diagnostic(); }
    } catch (...) {
        retireUnpackObservation("Unpack ownership/preparation failed; retained artifacts were preserved.");
    }
}

bool App::resumeUnpackObservation(DebugPauseIdentity expected) {
    const auto source = unpackService_.source();
    if (retiringUnpackTarget_.valid() || unpackPopup_.continueRequest || !source || !unpackSourceCurrent() || !unpackService_.active() || unpackService_.busy() ||
        !DebugTargetIdentityMatches(expected.target,source->identity.module.target) ||
        !ctx_.debug.moduleReadOwnerMatches(source->identity.module)) {
        unpackPopup_.status = "The original unpack source/target is no longer available for Resume."; return false;
    }
    const auto admission = ctx_.debug.submit(DebugExecutionRequest{DebugExecutionCommand::Continue,expected});
    if (!admission) { unpackPopup_.status = DebugCommandErrorText(admission.error); return false; }
    unpackPopup_.continueRequest = admission.id;
    unpackPopup_.observing = true;
    unpackPopup_.runStartedTick = 0; unpackPopup_.lastProbeTick = GetTickCount64();
    return true;
}

void App::rebuildUnpackImage(uint64_t oep, bool hasOep) {
    if (!unpackSourceCurrent() || !unpackService_.active() || unpackService_.busy()) {
        unpackPopup_.status = "Rebuild requires the original source and an idle, current observation."; return;
    }
    try {
        const auto snapshot = ctx_.debug.snapshot();
        const auto source = unpackService_.source();
        if (snapshot.state != DbgState::Paused || !source ||
            !DebugTargetIdentityMatches(unpackPopup_.target,{snapshot.pid,snapshot.sessionGeneration}) ||
            !ctx_.debug.moduleReadOwnerMatches(source->identity.module)) {
            unpackPopup_.status = "Pause the original target/module before rebuilding."; return;
        }
        if (snapshot.modules.size() > 2048) { unpackPopup_.status = "The module list exceeds the unpack ownership budget."; return; }
        std::vector<UnpackModule> modules; modules.reserve(snapshot.modules.size());
        for (const auto& module : snapshot.modules) modules.push_back({
            {unpackPopup_.target,RuntimeVA{module.base},module.size,module.loadGeneration},
            !module.name.empty() ? module.name : pathLeafLower(module.path)});
        if (!unpackService_.rebuild(snapshot.pauseIdentity(),RuntimeVA{oep},hasOep,std::move(modules),unpackPopup_.accumulatedRunMs)) {
            unpackPopup_.status = unpackService_.diagnostic(); return;
        }
        unpackPopup_.error.clear(); unpackPopup_.status = "Reconstruction queued; review the captured result before saving.";
    } catch (...) { unpackPopup_.status = "Rebuild preparation failed; previous artifacts remain available."; }
}

bool App::saveUnpackArtifacts(bool loadAfterSave) {
    const auto artifact = unpackService_.artifact();
    const auto observation = unpackService_.observation();
    const auto capture = artifact ? artifact->capture : observation ? observation->capture : nullptr;
    const auto source = artifact ? artifact->source : observation ? observation->source : nullptr;
    const bool success = artifact && artifact->rebuilt.success;
    if (!source || !capture || capture->bytes.empty() || ctx_.artifactWrites.pending()) return false;
    try {
        std::string leaf = pathLeafLower(source->path);
        const auto dot = leaf.find_last_of('.'); if (dot != leaf.npos) leaf.resize(dot);
        leaf += success ? ".unpacked.exe" : ".unpack-failure.mapped.bin";
        std::wstring wide; if (!wideFromUtf8(leaf,wide)) return false;
        std::vector<wchar_t> file(kDialogPathChars,L'\0');
        wcsncpy_s(file.data(),file.size(),wide.c_str(),_TRUNCATE);
        OPENFILENAMEW dialog{}; dialog.lStructSize = sizeof(dialog); dialog.hwndOwner = GetActiveWindow();
        dialog.lpstrFile = file.data(); dialog.nMaxFile = static_cast<DWORD>(file.size());
        dialog.lpstrFilter = success ? L"PE executable\0*.exe\0All Files\0*.*\0" : L"Raw mapped image\0*.bin\0All Files\0*.*\0";
        dialog.lpstrDefExt = success ? L"exe" : L"bin"; dialog.Flags = OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST;
        if (!GetSaveFileNameW(&dialog)) return false;
        return queueUnpackArtifacts(file.data(),loadAfterSave,artifact,observation);
    } catch (...) { unpackPopup_.status = "Artifact save preparation failed; retained data remains available."; return false; }
}

bool App::queueUnpackArtifacts(const std::wstring& path, bool loadAfterSave,
    std::shared_ptr<const UnpackArtifact> artifact, std::shared_ptr<const UnpackObservationResult> observation) {
    const auto capture = artifact ? artifact->capture : observation ? observation->capture : nullptr;
    const auto source = artifact ? artifact->source : observation ? observation->source : nullptr;
    const bool success = artifact && artifact->rebuilt.success;
    if (!source || !capture || capture->bytes.empty() || ctx_.artifactWrites.pending()) return false;
    try {
        const std::filesystem::path destination(path);
        std::string message;
        const bool queued = ctx_.queueArtifactWrite([artifact,observation,capture,success,destination] {
            const auto& bytes = success ? artifact->rebuilt.image : capture->bytes;
            // Prepare optional-report diagnostics before durable binary install.
            // Later report allocation/I/O failure cannot revoke that success.
            auto reportPath = destination; reportPath += L".unpack-report.txt";
            std::string reportFailure = "Artifact saved, but its report could not be written. Retained evidence remains available to retry.";
            auto result = WriteArtifactBytes(destination,bytes);
            if (result.success) {
                try {
                    const auto& report = artifact ? artifact->report : observation->reportText;
                    auto written = WriteArtifactBytes(reportPath,{reinterpret_cast<const uint8_t*>(report.data()),report.size()});
                    if (!written.success) result.warning.swap(reportFailure);
                } catch (...) { result.warning.swap(reportFailure); }
            }
            return result;
        },message,[this,source,success,loadAfterSave](const ArtifactWriteResult& saved) {
            if (!saved.success || !saved.warning.empty() || !success || !loadAfterSave ||
                ctx_.staticDocumentId() != source->identity.document ||
                ctx_.staticImageGeneration() != source->identity.imageGeneration ||
                ctx_.staticBinary().imageRevision() != source->identity.imageRevision ||
                ctx_.staticDecoderConfig() != source->identity.decoder || ctx_.binaryLoadPending()) return;
            std::string path;
            if (utf8FromWide(saved.path.c_str(),path) && ctx_.beginBinaryLoadPath(path)) {
                ctx_.requestedTab = "Binary View"; pendingDocumentLoadOwner_ = PendingDocumentLoadOwner::AdaptiveUnpack;
            } else ui::Toast(ui::ToastKind::Error,"Artifact saved, but its background load could not start.");
        });
        if (!queued) { unpackPopup_.error = std::move(message); return false; }
        // Publication is irrevocable; an optional diagnostic cannot undo it.
        unpackPopup_.status = "Artifact save queued for the retained source.";
        return true;
    } catch (...) { unpackPopup_.status = "Artifact save preparation failed; retained data remains available."; return false; }
}

void App::renderUnpackPopup() {
    if (unpackPopup_.open) {
        retireUnpackObservation("");
        const bool contained = unpackPopup_.containedLaunch;
        unpackPopup_ = {};
        unpackPopup_.containedLaunch = contained;
        unpackPopup_.autoRun = unpackPopup_.autoPause = unpackPopup_.loadAfterSave = true;
        unpackPopup_.intervalMs = 300; unpackPopup_.timeoutMs = 30000;
        unpackService_.retire();
        ImGui::OpenPopup("Adaptive Unpacker");
    }
    sampleUnpackObservation();
    prepareWorkbenchDialog(760.0f, 680.0f, ImGuiCond_FirstUseEver);
    if (!ImGui::BeginPopupModal("Adaptive Unpacker", nullptr, ImGuiWindowFlags_NoSavedSettings)) {
        if ((unpackPopup_.launchRequestId || unpackPopup_.observing || unpackPopup_.waitingForInitialBreak) &&
            !ImGui::IsPopupOpen("Adaptive Unpacker")) {
            retireUnpackObservation("Observation closed; captured artifacts retain their original source.");
        }
        return;
    }
    if (unpackPopup_.closeAfterDocumentLoad) {
        unpackPopup_.closeAfterDocumentLoad = false;
        ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
        return;
    }
    const DbgSnapshot snap = ctx_.debug.snapshot();
    const bool active = unpackPopup_.launchRequestId || unpackPopup_.observing || unpackPopup_.waitingForInitialBreak ||
        unpackPopup_.initialCapturePending || unpackService_.busy();
    const auto observation = unpackService_.observation();
    const auto artifact = unpackService_.artifact();
    const UnpackReport emptyTelemetry;
    const UnpackReport& telemetry = observation ? observation->report : emptyTelemetry;
    const bool sourceCurrent = unpackSourceCurrent() && unpackService_.active();
    ImGui::TextWrapped("Adaptive live unpacking fuses stack-return, write-to-execute, entropy-settle and run-free evidence. OEP choices remain scored hypotheses until you approve a dump.");
    const auto displayedSource = artifact ? artifact->source : observation ? observation->source : nullptr;
    if (displayedSource) ImGui::TextWrapped("Captured source: %s%s", displayedSource->path.c_str(),
        sourceCurrent ? "" : " (retired; saving remains available)");
    if (unpackPopup_.launchRequestId) {
        ImGui::TextDisabled("Starting unpack target; waiting for debugger initialization...");
        if (ImGui::SmallButton("Cancel unpack startup"))
            ctx_.debug.cancelLifecycle(unpackPopup_.launchRequestId);
    }
    ImGui::Spacing();
    const char* strategies[] = { "Hybrid (adaptive)", "Stack return (ESP/RSP)", "Write -> execute (NX)",
                                 "Entropy settle", "Run free", "Manual OEP" };
    ImGui::BeginDisabled(active);
    ImGui::Combo("Strategy", &unpackPopup_.strategy, strategies, IM_ARRAYSIZE(strategies));
    const PackerReport& packerTriage = ctx_.staticRuntimeMetadata().packer;
    if (packerTriage.applicable && packerTriage.route != PackerRoute::None) {
        ImGui::TextWrapped("Static triage: %s. %s", packerTriage.summary.c_str(), packerTriage.routeAdvice.c_str());
        const int suggested = static_cast<int>(packerTriage.suggestedStrategy);
        if (packerTriage.route == PackerRoute::AdaptiveUnpack && suggested != unpackPopup_.strategy &&
            suggested >= 0 && suggested < IM_ARRAYSIZE(strategies)) {
            char label[96];
            std::snprintf(label, sizeof(label), "Use suggested strategy (%s)", strategies[suggested]);
            if (ImGui::SmallButton(label)) unpackPopup_.strategy = suggested;
        }
    }
    ImGui::Checkbox("Contain new launch in a Windows job", &unpackPopup_.containedLaunch);
    if (ImGui::IsItemHovered()) ImGui::SetTooltip("One process, kill-on-close containment. This limits child-process escape and lifetime; it does not virtualize filesystem or network access.");
    ImGui::Checkbox("Continue automatically after initial loader capture", &unpackPopup_.autoRun);
    ImGui::Checkbox("Pause on high-confidence evidence / timeout", &unpackPopup_.autoPause);
    ImGui::SetNextItemWidth(180.0f * theme::UiScale());
    ImGui::InputInt("Probe interval (ms)", &unpackPopup_.intervalMs, 50, 250);
    unpackPopup_.intervalMs = std::clamp(unpackPopup_.intervalMs, 100, 5000);
    ImGui::SetNextItemWidth(180.0f * theme::UiScale());
    ImGui::InputInt("Run-free timeout (ms)", &unpackPopup_.timeoutMs, 1000, 5000);
    unpackPopup_.timeoutMs = std::clamp(unpackPopup_.timeoutMs, 1000, 10 * 60 * 1000);
    ImGui::EndDisabled();

    const bool targetOk = ctx_.binaryLaunchable();
    const UnpackState engineState = !unpackService_.active() ? UnpackState::Cancelled : artifact && artifact->rebuilt.success ? UnpackState::Completed : telemetry.status.state;
    const bool canStartFresh = engineState == UnpackState::Idle ||
        engineState == UnpackState::Completed || engineState == UnpackState::Failed ||
        engineState == UnpackState::Cancelled;
    ImGui::BeginDisabled(active || ctx_.debug.lifecycleSnapshot().busy || !canStartFresh || !targetOk ||
                         (snap.attached() && snap.state == DbgState::Running));
    if (ImGui::Button("Start observation", ImVec2(150.0f * theme::UiScale(), 0))) beginUnpackObservation();
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (unpackPopup_.observing && !unpackPopup_.pauseRequested) {
        if (ImGui::Button("Pause and review")) {
            if (unpackPopup_.continueRequest) {
                (void)ctx_.debug.cancel(unpackPopup_.continueRequest);
                unpackPopup_.continueRequest = 0;
            }
            unpackPopup_.pauseRequested = ctx_.debug.pauseForSession(unpackPopup_.target);
        }
    } else if (!active && snap.state == DbgState::Paused && sourceCurrent && engineState != UnpackState::Idle && engineState != UnpackState::Completed) {
        if (ImGui::Button("Resume observation")) {
            resumeUnpackObservation(snap.pauseIdentity());
        }
    }
    if (!targetOk) {
        if (!ctx_.binaryDebugArchitectureMatches())
            ImGui::TextColored(theme::col::warn(),
                "Adaptive Unpack requires a matching x86/x64 PE machine/mode (active: %s). Static recovery remains available.",
                ArchName(ctx_.staticArch()));
        else
            ImGui::TextColored(theme::col::warn(), "Open an on-disk PE executable (not a DLL) to use this workflow.");
    }
    if (snap.containedJob) ImGui::TextColored(theme::col::good(), "Target is running in the unpack containment job.");
    if (unpackService_.busy()) ImGui::TextDisabled("Unpack worker running; capture/rebuild does not block rendering.");
    if (*unpackPopup_.status) ImGui::TextWrapped("%s",unpackPopup_.status);
    if (unpackService_.source()) ImGui::TextWrapped("%s",unpackService_.diagnostic());
    if (!unpackPopup_.error.empty()) ImGui::TextColored(theme::col::bad(), "%s", unpackPopup_.error.c_str());

    ImGui::SeparatorText("Evidence");
    ImGui::Text("State: %s   Samples: %llu   Candidates: %zu", UnpackStateName(telemetry.status.state),
                static_cast<unsigned long long>(telemetry.status.totalSamples), telemetry.candidates.size());
    if (observation && (observation->invalidThreads || observation->threadLimitReached || observation->suspensionRetained))
        ImGui::TextColored(theme::col::warn(), "Thread sampling partial: %zu/%zu invalid%s%s", observation->invalidThreads,
            observation->sampledThreads, observation->threadLimitReached ? "; thread bound reached" : "",
            observation->suspensionRetained ? "; native resume repair retained" : "");
    ImGui::Text("Entropy %.3f..%.3f (spread %.3f)   %s", telemetry.entropy.minimum,
                telemetry.entropy.maximum, telemetry.entropy.spread,
                telemetry.entropy.settled ? "SETTLED" : "changing");
    if (telemetry.vmTrace.vmLike)
        ImGui::TextColored(theme::col::warn(), "VM-like dispatcher/handler behavior: score %d/100", telemetry.vmTrace.score);
    uint64_t selectedCandidateVa = 0;
    const bool hasSelectedCandidate = parseHexU64(unpackPopup_.manualOep, selectedCandidateVa);
    if (ImGui::BeginChild("##unpackCandidates", ImVec2(0, 190.0f * theme::UiScale()), ImGuiChildFlags_Borders)) {
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>(telemetry.candidates.size()));
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const auto& c = telemetry.candidates[i];
            char label[160];
            std::snprintf(label, sizeof(label), "0x%llX  score %d  %s##oep%d",
                          static_cast<unsigned long long>(c.va), c.score,
                          UnpackConfidenceName(c.confidence), i);
            if (ImGui::Selectable(label, hasSelectedCandidate && selectedCandidateVa == c.va)) {
                formatHexU64(unpackPopup_.manualOep, sizeof(unpackPopup_.manualOep), c.va);
            }
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                for (const auto& e : c.evidence)
                    ImGui::Text("+%d %s (%u): %s", e.score, OepEvidenceName(e.kind), e.occurrences, e.detail.c_str());
                ImGui::EndTooltip();
            }
        }
        if (telemetry.candidates.empty()) ImGui::TextDisabled("No OEP candidate yet. Keep running, or enter one manually.");
    }
    ImGui::EndChild();

    if (!packerTriage.oepHints.empty()) {
        // The hint is a FILE VA at the preferred base; only its RVA transfers
        // to the observed runtime module, and only once that base is known.
        const PackerOepHint& hint = packerTriage.oepHints.front();
        const uint64_t fileBase = ctx_.staticBinary().imageBase();
        const bool rebasable = unpackPopup_.moduleSize && hint.targetVA >= fileBase &&
            hint.targetVA - fileBase < unpackPopup_.moduleSize &&
            unpackPopup_.moduleBase <= UINT64_MAX - (hint.targetVA - fileBase);
        ImGui::TextWrapped("Static tail-jump hint: %s transfers to RVA 0x%llX in %s (%.0f%% confidence). Hypothesis: break there, then rebuild once it executes.",
                           hint.pattern.c_str(), static_cast<unsigned long long>(hint.targetVA - fileBase),
                           hint.targetSection.c_str(), hint.confidence * 100.0f);
        ImGui::BeginDisabled(!rebasable);
        if (ImGui::SmallButton("Use static hint as OEP") && rebasable)
            formatHexU64(unpackPopup_.manualOep, sizeof(unpackPopup_.manualOep),
                         unpackPopup_.moduleBase + (hint.targetVA - fileBase));
        ImGui::EndDisabled();
        if (!rebasable && ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Start observation first so the runtime module base is known.");
    }
    ImGui::SetNextItemWidth(220.0f * theme::UiScale());
    ImGui::InputText("OEP VA", unpackPopup_.manualOep, sizeof(unpackPopup_.manualOep), ImGuiInputTextFlags_CharsHexadecimal);
    uint64_t oep = 0;
    const bool hasOep = parseHexU64(unpackPopup_.manualOep, oep);
    const bool oepInOriginal = hasOep && oep >= unpackPopup_.moduleBase &&
        oep - unpackPopup_.moduleBase < unpackPopup_.moduleSize;
    if (hasOep && !oepInOriginal)
        ImGui::TextColored(theme::col::warn(),
            "OEP is outside the original image; only its containing private/mapped allocation will be probed for a PE (otherwise saved raw). ");
    ImGui::BeginDisabled(active || snap.state != DbgState::Paused || !sourceCurrent || !hasOep);
    if (ImGui::Button("Rebuild process image", ImVec2(180.0f * theme::UiScale(), 0))) {
        rebuildUnpackImage(oep, true);
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(active || snap.state != DbgState::Paused || !sourceCurrent);
    if (ImGui::Button("Dump with current entry")) rebuildUnpackImage(0, false);
    ImGui::EndDisabled();

    if (artifact || (observation && observation->capture && !observation->capture->bytes.empty())) {
        const PeUnpackResult emptyResult;
        const auto& result = artifact ? artifact->rebuilt : emptyResult;
        ImGui::SeparatorText("Reconstruction");
        const auto& rr = result.repairs;
        ImGui::TextColored(result.success ? theme::col::warn() : theme::col::bad(),
                           "%s", result.success ? "Disk-layout PE rebuilt; runtime unverified" : "Raw failure artifact only");
        if (result.success) ImGui::TextWrapped("Capture coverage and entry selection do not verify a fresh launch, TLS callbacks, or protected loader initialization.");
        ImGui::Text("Sections %u | relocs %u | imports %u (+%u restored) | load-config fixed/cleared %u/%u",
                    rr.sectionsRebuilt, rr.relocationEntriesNormalized, rr.importsRebuilt,
                    rr.importSlotsRestored, rr.loadConfigPointersRepaired, rr.loadConfigPointersCleared);
        ImGuiListClipper issueClip;
        issueClip.Begin(static_cast<int>(result.issues.size()));
        while (issueClip.Step()) for (int i = issueClip.DisplayStart; i < issueClip.DisplayEnd; ++i) {
            const auto& issue = result.issues[static_cast<size_t>(i)];
            ImVec4 col = issue.severity == PeUnpackSeverity::Error ? theme::col::bad() :
                         issue.severity == PeUnpackSeverity::Warning ? theme::col::warn() : theme::col::muted();
            ImGui::TextColored(col, "%s: %s", issue.code.c_str(), issue.message.c_str());
        }
        if (result.success)
            ImGui::Checkbox("Load saved reconstructed PE into analysis", &unpackPopup_.loadAfterSave);
        if (ImGui::Button(result.success ? "Save reconstructed PE + report" : "Save failure capture + report"))
            saveUnpackArtifacts(unpackPopup_.loadAfterSave);
    }
    ImGui::Separator();
    if (ImGui::Button("Close")) {
        retireUnpackObservation("Observation closed; captured artifacts retain their original source.");
        ImGui::CloseCurrentPopup();
    }
    ImGui::EndPopup();
}

void App::rememberInvestigationQuery(std::string query,
                                     InvestigationIdentity identity) {
    const size_t first = query.find_first_not_of(" \t\r\n");
    if (first == std::string::npos) return;
    const size_t last = query.find_last_not_of(" \t\r\n");
    query = query.substr(first, last - first + 1);
    if (query.size() > 512) query.resize(512);

    investigationRecentQueries_.erase(
        std::remove_if(investigationRecentQueries_.begin(),
                       investigationRecentQueries_.end(),
                       [&](const InvestigationRecentQuery& item) {
                           return item.identity == identity &&
                                  queryEqualsInsensitive(item.query, query);
                       }),
        investigationRecentQueries_.end());
    investigationRecentQueries_.insert(investigationRecentQueries_.begin(),
                                       { identity, std::move(query) });
    if (investigationRecentQueries_.size() > 32)
        investigationRecentQueries_.resize(32);
    ++investigationRecentRevision_;
    if (!investigationRecentRevision_) ++investigationRecentRevision_;
    savePrefs();
}

void App::maintainInvestigationWorkspace() {
    if (!binaryView_) return;
    binaryView_->advanceInvestigationSnapshot(
        ctx_, investigationRecentQueries_, investigationRecentRevision_);

    const uint64_t generation = binaryView_->investigationSnapshotGeneration();
    const auto snapshot = binaryView_->investigationSnapshot();
    if (generation && snapshot && generation != investigationSubmittedGeneration_) {
        investigation_.beginSession(generation, snapshot);
        investigationSubmittedGeneration_ = generation;
        investigationSubmittedLiveTarget_ = snapshot->liveTarget;
    }
    palette_.updateInvestigationSession(&investigation_,
                                        investigationSubmittedGeneration_,
                                        investigationSubmittedLiveTarget_);

    const InvestigationServicePending pending = investigation_.pending();
    if (binaryView_->investigationSnapshotBuilding() || pending.buildQueued ||
        pending.searchQueued || pending.building || pending.searching)
        ctx_.wantContinuousRedraw = true;
}

// Build the Ctrl+K command palette. App actions stay immediate; all target-data
// matching comes from the worker-owned unified investigation index.
void App::openCommandPalette(const DbgSnapshot& dbg) {
    using ui::PaletteItem;
    std::vector<PaletteItem> items;
    const DebugTargetIdentity paletteTarget{ dbg.pid, dbg.sessionGeneration };
    const DebugPauseIdentity palettePause = dbg.pauseIdentity();
    auto add = [&](const char* icon, const char* label, const char* detail,
                   std::function<void()> fn, const char* searchAliases = nullptr) {
        PaletteItem it;
        it.label  = label;
        it.detail = detail ? detail : "";
        it.searchAliases = searchAliases ? searchAliases : "";
        it.icon   = icon;
        it.run    = std::move(fn);
        items.push_back(std::move(it));
    };

    // File
    add(DS_ICON_FOLDER, "Open Binary...", "Ctrl+O", [this] { openFileDialog(); });
    add(DS_ICON_SEARCH, "Open Installed / Running App...", "Ctrl+Shift+O", [this] {
        openAppPopup_.open = true;
    }, "open app process localappdata shortcut lnk cheatgear installed running");
    add(DS_ICON_FOLDER, "Open JavaScript / Electron...", "app.asar / package.json / sources",
        [this] { ctx_.openSourceDialog(); }, "javascript electron node source python asar");
    add(DS_ICON_FOLDER, "Open as Raw...", "shellcode / firmware", [this] { openRawFileDialog(); });
    if (ctx_.staticBinary().loaded()) {
        const DocumentId discoveryDocument = ctx_.staticDocumentId();
        const uint64_t discoveryImage = ctx_.staticImageGeneration();
        add(DS_ICON_SEARCH, "Discover behavior", "function names / baseline and action / value writers", [this, discoveryDocument, discoveryImage] {
            if (ctx_.staticDocumentId() == discoveryDocument && ctx_.staticImageGeneration() == discoveryImage)
                ctx_.discoverBehavior();
        }, "investigate behavior trace function ball increment setter live action");
        add(DS_ICON_SEARCH, "Open Crackme Triage", "auto-search endpoints / server trail", [this] {
            ctx_.openCrackmeTriage(TriageWorkspaceView::StartHere);
        });
        add(DS_ICON_SEARCH, "Open Validation / Pro-State Checks",
            "authorization / existing license", [this] {
                ctx_.openCrackmeStartupEntitlementLead();
            },
            "premium already validated registered existing license entitlement activation remembered access");
        add(DS_ICON_SEARCH, "Startup Prerequisites & Input Validator",
            "login name / login date / license gates / smoke test", [this] {
                ctx_.requestedStartupPrerequisites = true;
                ctx_.requestedTab = "Binary View";
            },
            "startup prerequisites login name date license validator smoke test abi guide gates");
        if (!ctx_.staticBinary().isMappedImage() &&
            (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus)) {
            add(DS_ICON_SAVE, "Save Patch Launcher (.cmd)...",
                "keep .exe untouched on disk (self-integrity safe)", [this] {
                    (void)savePatchLauncher(false);
                },
                "save patch launcher cmd dspatch untouched corrupted manipulated integrity crc");
            add(DS_ICON_FOLDER, "Import Patch Checkpoint (.dspatch)...",
                "restore exported patches & continue editing", [this] {
                    openImportPatchCheckpointDialog();
                },
                "import dspatch patch json checkpoint restore resume continue patches");
            add(DS_ICON_LIGHTNING, "Attach Real Process (Keep Unpacked Analysis)",
                "pair live dynamic strings & traceback with unpacked PE", [this] {
                    attachRealProcessForUnpacked();
                },
                "attach real process unpacked live dynamic strings traceback pair");
            add(DS_ICON_SAVE, "Repack & Continue Testing...",
                "Ctrl+Shift+R  runnable UPX0/UPX1 container", [this] {
                    repackPopup_.open = true;
                },
                "repack pack upx0 upx1 continue testing roundtrip patch save");
        }
        add(DS_ICON_SAVE, "Save Binary As (apply patches)...", "File", [this] { saveBinaryAs(); });
        if (!ctx_.staticCodeExport().pending()) {
            add(DS_ICON_SAVE, "Save ASM...", "whole program / current function", [this] {
                ctx_.requestedCodeExport = true;
                ctx_.requestedCodeExportFormat = CodeExportFormat::Assembly;
                ctx_.requestedTab = "Binary View";
            });
            if (ArchSupportsDecompiler(ctx_.staticArch()))
                add(DS_ICON_SAVE, "Save Pseudocode...",
                    ArchIsX86_32Or64(ctx_.staticArch())
                        ? "C-like / Python-style / compilable C"
                        : "C-like / Python-style", [this] {
                    ctx_.requestedCodeExport = true;
                    ctx_.requestedCodeExportFormat = CodeExportFormat::Pseudocode;
                    ctx_.requestedTab = "Binary View";
                });
        }
        add(nullptr, "Export Analysis (Markdown / HTML)...", "File", [this] {
            ctx_.requestedExportAnalysis = true;
            ctx_.requestedTab = "Binary View";
        });
        add(DS_ICON_CANCEL, "Close Document", "File", [this] { closeBinary(); });
        if (ctx_.staticJavaInfo().jarSize > 0) {
            add(DS_ICON_SAVE, ctx_.staticJavaInfo().isJar ? "Extract Embedded JAR..." : "Extract Embedded ZIP...",
                "Java wrapper", [this] { extractEmbeddedJar(); });
        }
        if (!ctx_.staticJavaInfo().entries.empty()) {
            add(DS_ICON_FOLDER, "Browse Embedded Archive...", "open / extract entries",
                [this] { ctx_.requestedBrowseArchive = true; });
        }
    }

    // Capture the selected source once. Commands opened for one document or
    // debugger session must not silently act on a later cursor/owner.
    if (binaryView_) {
        using Action = BinaryViewTab::ContextAction;
        const auto target = binaryView_->cursorActionTarget(ctx_);
        auto addContext = [&](const char* label, Action action, const char* aliases) {
            std::string reason;
            if (!binaryView_->contextualActionAvailable(ctx_, action, target, reason)) return;
            add(nullptr, label, target.live ? "selected LIVE address" : "selected FILE address",
                [this, target, action] {
                    if (binaryView_) binaryView_->dispatchContextAction(ctx_, action, target);
                }, aliases);
        };
        addContext("Rename selected symbol...", Action::Rename, "name annotation N");
        addContext("Comment on selected address...", Action::Comment, "annotation semicolon");
        addContext("Bookmark selected address", Action::Bookmark, "bookmark annotation");
        addContext("Show selected address in Live Assembly", Action::ShowLive, "runtime ASLR debugger");
        addContext("Show selected address in Assembly", Action::ShowStatic, "static FILE ASLR");
        addContext("Run to cursor", Action::RunToCursor, "Ctrl F9 continue selected instruction");
    }

    // Debug (gated on the snapshot, reusing the toolbar's exact calls)
    const bool attached = dbg.attached();
    const bool paused   = dbg.state == DbgState::Paused;
    const bool running  = dbg.state == DbgState::Running;
    add(nullptr, "Hide Debugger / Anti-Anti-Debug...", "Debug policy", [this] {
        antiDebugPopupOpen_ = true;
    }, "anti debug hide debugger vmprotect themida isdebuggerpresent peb");
    if (!IsCurrentProcessElevated()) {
        add(nullptr, "Restart as Administrator...", "UAC elevation + SeDebugPrivilege", [this] {
            relaunchAsAdministrator();
        }, "admin administrator elevate uac sedebugprivilege access denied 740");
    }
    add(nullptr, "Passive Process Dump...", "read-only capture", [this] {
        passiveDumpPopup_.open = true;
    });
    add(DS_ICON_LIGHTNING, "Open Live Observation", "Communications / Server Watch", [this] {
        ctx_.openLiveObservation();
    });
    add(nullptr, "Open Backtrace / Call Stack", "Where we came from / paused native thread", [this] {
        ctx_.requestedBacktrace = true;
        ctx_.requestedTab = "Binary View";
    }, "backtrace back trace stack trace caller return frames where came from");
    add(nullptr, "Open GameMaker / GML connection", "Communications", [this] {
        ctx_.requestedGameMakerConnection = true;
        ctx_.requestedTab = "Communications";
    }, "gamemaker vm data.win bytecode nubby");
    add(nullptr, ctx_.gmlExecutionMode ? "Use Native execution controls" : "Use GML execution controls",
        "Toolbar / F5 / F10 / F11", [this] { ctx_.gmlExecutionMode = !ctx_.gmlExecutionMode; });
    if (ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
        (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus)) {
        add(DS_ICON_LIGHTNING, "Auto Unpack...", "Automatic static recovery", [this] {
            staticUnpackPopup_.open = true;
            requestStaticUnpack(true);
        }, "automatic unpack packed compressed recover UPX VMProtect PACKER_INFO LZMA");
        add(DS_ICON_LIGHTNING, "Static Packed-PE Recovery...", "UPX / PACKER_INFO / LZMA", [this] {
            staticUnpackPopup_.open = true;
        });
    }
    if (ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() && !ctx_.staticBinary().isDll() &&
        (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus) &&
        ArchSupportsDebugger(ctx_.staticArch())) {
        add(DS_ICON_LIGHTNING, "Adaptive Unpack...", "OEP / dump / IAT repair",
            [this] { unpackPopup_.open = true; });
    }
    if (!attached && !ctx_.debug.lifecycleSnapshot().busy && ctx_.binaryLaunchable()) {
        add(DS_ICON_PLAY, "Launch & Debug", "break at entry", [this] {
            std::string err;
            if (!ctx_.launchAndDebug(err)) ui::Toast(ui::ToastKind::Error, "Launch failed: " + err);
        });
        add(DS_ICON_PLAY, "Launch at System Breakpoint", "initial Windows loader stop", [this] {
            std::string err;
            if (!ctx_.launchAndDebug(err, false)) ui::Toast(ui::ToastKind::Error, "Launch failed: " + err);
        }, "launch startup system loader breakpoint early debug");
    }
    if (!attached && ctx_.binaryDllDebuggable()) {
        add(DS_ICON_PLAY, "Debug DLL...", "hosted launch", [this] {
            ctx_.requestedDebugDll = true;
        });
    }
    if (attached) {
        if (paused && !dbg.cleanupOnly && dbg.activeTid && dbg.registersValid) {
            add(nullptr, dbg.is32 ? "Follow EIP" : "Follow RIP", "Live Assembly / current instruction",
                [this, target = paletteTarget, tid = dbg.activeTid,
                 stop = dbg.stopGeneration, rip = dbg.regs.rip] {
                    DbgSnapshot selected;
                    selected.state = DbgState::Paused;
                    selected.registersValid = true;
                    selected.pid = target.pid; selected.sessionGeneration = target.sessionGeneration;
                    selected.activeTid = tid; selected.stopGeneration = stop; selected.regs.rip = rip;
                    ctx_.followInstructionPointer(selected);
                },
                "follow rip eip instruction pointer sync current native instruction");
        }
        if (dbg.registersValid && !dbg.cleanupOnly) add(DS_ICON_MEMORY, "Inspect Live RIP in Memory Tools",
            "hex editor / regions / pointer scan",
            [this, rip = dbg.regs.rip, pid = dbg.pid,
             generation = dbg.sessionGeneration] {
                ctx_.openMemoryToolsAt(RuntimeVA{rip}, {pid, generation});
            }, "memory viewer hex process address cheat engine");
        add(DS_ICON_STOP, "Detach", "Debug", [this, paletteTarget] {
            ctx_.debug.requestDetach(paletteTarget);
        });
        const auto gml = ctx_.debug.gameMakerSnapshot();
        const bool gmlOwner = DebugTargetIdentityMatches(gml.target, paletteTarget);
        const bool gmlPaused = paused && gmlOwner && gml.state == GameMakerSessionState::Paused &&
            gml.stop && gml.stop->identity.tid == dbg.activeTid;
        if (ctx_.gmlExecutionMode && gmlOwner && gml.ready()) {
            auto addGml = [&](const char* label, const char* hotkey, GmlControlCommand command) {
                const GmlPauseIdentity owner = gmlPaused ? gml.stop->identity : GmlPauseIdentity{};
                add(nullptr, label, hotkey, [this, owner, command] {
                    std::string error;
                    if (!ctx_.debug.gameMakerCommand(command, owner, error)) ui::Toast(ui::ToastKind::Warn, error);
                });
            };
            if (running) addGml("Pause GML", "F5", GmlControlCommand::Pause);
            if (gmlPaused) {
                addGml("Continue GML", "F5", GmlControlCommand::Continue);
                addGml("Step Into GML", "F11", GmlControlCommand::StepInto);
                addGml("Step Over GML", "F10", GmlControlCommand::StepOver);
                addGml("Step Out GML", "Shift+F11", GmlControlCommand::StepOut);
            }
        } else if (!ctx_.gmlExecutionMode) {
            if (running) add(DS_ICON_PAUSE, "Pause Native", "F5", [this, paletteTarget] {
                ctx_.debug.pauseForSession(paletteTarget);
            });
            else if (!gmlPaused && palettePause.valid()) add(DS_ICON_PLAY, "Continue Native", "F5", [this, palettePause] {
                const auto result = ctx_.debug.submit(DebugExecutionRequest{DebugExecutionCommand::Continue, palettePause});
                if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            });
        }
        if (paused && palettePause.valid() && !gmlPaused && !ctx_.gmlExecutionMode) {
            add(nullptr, "Step Into", "F11", [this, palettePause] {
                const auto result = ctx_.debug.submit(DebugExecutionRequest{DebugExecutionCommand::StepInto, palettePause});
                if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            });
            add(nullptr, "Step Over", "F10", [this, palettePause] {
                const auto result = ctx_.debug.submit(DebugExecutionRequest{DebugExecutionCommand::StepOver, palettePause});
                if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            });
            add(nullptr, "Step Out", "Shift+F11", [this, palettePause] {
                const auto result = ctx_.debug.submit(DebugExecutionRequest{DebugExecutionCommand::StepOut, palettePause});
                if (!result) ui::Toast(ui::ToastKind::Warn, DebugCommandErrorText(result.error));
            });
            add(nullptr, "Record Execution Path", "Debug / slower single-step recording", [this, captured = dbg] {
                startExecutionHistory(captured);
            });
        }
        add(nullptr, "Execution History", "Inspect recorded instructions and registers", [this] {
            executionHistoryView_.open = true;
        });
        if (!executionHistory_.recording && executionHistoryView_.canStepBack(executionHistory_)) {
            add(nullptr, "Step Back in Recorded Path", "Inspection only", [this, paletteTarget] {
                if (DebugTargetIdentityMatches(executionHistory_.target, paletteTarget))
                    executionHistoryView_.stepBack(executionHistory_);
            });
        }
        const TraceCoverageSnapshot* tr = ctx_.frameTraceCoverageSnapshot;
        const bool traceOn = ctx_.traceSeedPlanning || (tr && tr->active) || dbg.traceOwnedSites != 0;
        uint64_t traceRuntimeBase = 0, traceRuntimeSize = 0;
        const bool exactTraceImage = ctx_.frameDebugSnapshot &&
            ctx_.debuggerRuntimeImage(*ctx_.frameDebugSnapshot,
                                      traceRuntimeBase, traceRuntimeSize);
        if (traceOn || (paused && !gmlPaused && !ctx_.gmlExecutionMode && ctx_.staticBinary().loaded() && exactTraceImage)) {
            add(DS_ICON_LIGHTNING, traceOn ? "Stop Trace Coverage" : "Start Trace Coverage",
                "Debug", [this, paletteTarget] {
                    ctx_.requestedTraceToggle = true;
                    ctx_.requestedTraceTarget = paletteTarget;
                    ctx_.requestedTab = "Binary View";
                });
        }
        if (tr && (!tr->instructions.empty() || !tr->blocks.empty())) {
            add(DS_ICON_CANCEL, "Clear Trace Coverage", "Debug", [this, paletteTarget] {
                ctx_.requestedTraceClear = true;
                ctx_.requestedTraceClearTarget = paletteTarget;
                ctx_.requestedTab = "Binary View";
            });
        }
    }

    // Open documents are first-class palette destinations as well as tabs. This
    // keeps every target reachable when the window is narrow or the analyst is
    // already working keyboard-first.
    for (const AppContext::StaticDocumentSummary& document :
         ctx_.staticDocuments()) {
        std::string title = document.title.empty() ? "Untitled" : document.title;
        std::string label = "Switch document: " + title;
        std::string detail = document.active ? "active"
            : document.format.empty() ? "document" : document.format;
        const DocumentId id = document.id;
        add(document.mapped ? DS_ICON_NETWORK : DS_ICON_CODE,
            label.c_str(), detail.c_str(), [this, id] {
                if (!ctx_.queueActivateStaticDocument(id))
                    ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
            }, document.path.c_str());
    }

    // Sections (same switch the rail / Ctrl+N does)
    const char* workflows[] = {"Analyze", "Debug", "Memory", "Compare"};
    for (int preset = 0; preset < 4; ++preset) {
        const std::string label = std::string("Workflow: ") + workflows[preset];
        add(nullptr, label.c_str(), "Workspace preset", [this, preset] {
            ctx_.requestedWorkflow = preset;
            ctx_.requestedTab = "Binary View";
        });
    }
    add(nullptr, "Types: open workbench", "Structures, unions and enums", [this] {
        ctx_.requestedTypeWorkbench = true;
        ctx_.requestedTab = "Binary View";
    });
    for (int i = 0; i < (int)tabs_.size(); ++i) {
        char lbl[64], det[16];
        std::snprintf(lbl, sizeof(lbl), "Go to: %s", tabs_[i]->name());
        if (i < 9) std::snprintf(det, sizeof(det), "Ctrl+%d", i + 1);
        else       std::snprintf(det, sizeof(det), "Section");
        std::string nm = tabs_[i]->name();
        add(nullptr, lbl, det, [this, nm] { ctx_.requestedTab = nm; });
    }

    // View controls mirror the menu and persist across sessions.
    add(nullptr, "Zoom out", "Ctrl+-", [this] {
        setUiZoomPercent(theme::UiZoomPercent() - 5);
    });
    add(nullptr, "Zoom in", "Ctrl++", [this] {
        setUiZoomPercent(theme::UiZoomPercent() + 5);
    });
    add(nullptr, "Zoom: actual size (100%)", "Ctrl+0", [this] { setUiZoomPercent(100); });
    add(nullptr, "Zoom: 90% (default)", "View", [this] { setUiZoomPercent(kDefaultUiZoomPercent); });
    for (int i = 0; i < (int)theme::ThemeId::Count; ++i) {
        theme::ThemeId id = (theme::ThemeId)i;
        char lbl[64];
        std::snprintf(lbl, sizeof(lbl), "Theme: %s", theme::ThemeName(id));
        add(nullptr, lbl, "View", [this, id] { theme_ = id; theme::ApplyTheme(id); savePrefs(); });
    }
    {
        const theme::Density opts[] = { theme::Density::Compact,
                                        theme::Density::Comfortable,
                                        theme::Density::Spacious };
        for (theme::Density d : opts) {
            char lbl[64];
            std::snprintf(lbl, sizeof(lbl), "Density: %s", theme::DensityName(d));
            add(nullptr, lbl, "View", [this, d] {
                density_ = d;
                theme::SetDensity(d);
                theme::ApplyTheme();
                savePrefs();
            });
        }
    }
    add(nullptr, "Settings: Open Workbench Settings...", "Stealth Mode, theme & layout", [this] {
        ctx_.requestedSettingsPopup = true;
    });
    add(nullptr,
        ctx_.stealthMode
            ? "Settings: Disable Stealth Mode"
            : "Settings: Enable Stealth Mode (Obfuscate Process & Hide Signatures)",
        "Static analysis & process stealth",
        [this] { setStealthMode(!ctx_.stealthMode); });
    if (!IsCurrentProcessStealthNamed() && !ctx_.debug.snapshot().attached()) {
        add(nullptr,
            "Stealth Mode: Relaunch Under Obfuscated Process Name",
            "Stage neutral WinWorkspaceHost_*.exe in %TEMP%",
            [this] { (void)relaunchIntoStealthHost(); });
    }

    palette_.open(std::move(items), &investigation_,
                  investigationSubmittedGeneration_, investigationRecentQueries_,
                  investigationSubmittedLiveTarget_,
                  [this](std::string query, InvestigationIdentity identity) {
                      rememberInvestigationQuery(std::move(query), identity);
                  });
}

bool App::wantsContinuousRedraw() {
    // Toasts fade out on a timer - freeze-frames would strand them on screen.
    if (exitPending_ || ui::ToastsActive() || !queuedOpenFiles_.empty()) return true;
    // Keep ticking through the short debounce interval so autosave fires even
    // when the user stops interacting immediately after an edit.
    if (ctx_.projectDirty() ||
        ctx_.projectSaveState == AppContext::ProjectSaveState::Saving) return true;
    // Background work in flight: progress spinners animate and results stream in.
    if (ctx_.artifactWrites.pending() || ctx_.binaryLoadPending() || ctx_.liveModuleLoadPending() || ctx_.staticAnalysis().bulkPending() || ctx_.moduleAnalysisPending() ||
        ctx_.livescan.busy() || ctx_.staticCodeExport().pending() ||
        staticUnpackService_.pending() || unpackService_.busy() || passiveDumpService_.busy() ||
        installedAppCatalog_.busy() || repackLivePatch_.active || delayedStealthAttach_.active ||
        ctx_.traceSeedPlanning) return true;
    {
        const InvestigationServicePending pending = investigation_.pending();
        if (pending.buildQueued || pending.searchQueued || pending.building || pending.searching)
            return true;
    }
    ctx_.debug.traceCoverageSnapshotIfChanged(traceSnapshot_);
    const size_t traceDone = traceSnapshot_.armedSites + traceSnapshot_.hitSites +
                             traceSnapshot_.skippedSites + traceSnapshot_.retiredSites;
    if (traceSnapshot_.active && traceSnapshot_.plannedSites > traceDone) return true;
    // An active debug session: the debug thread mutates the snapshot asynchronously
    // (breakpoint hits, steps) and the live view pulses the RIP/selection row.
    if (ctx_.debug.snapshot().attached()) return true;
    // A live JDWP (Java) session: events arrive asynchronously from the VM.
    if (ctx_.jdwp.snapshot().attached()) return true;
    // Managed session state also advances on its adapter worker.
    if (ctx_.managedDebugActive()) return true;
    // A tab asked to keep redrawing this frame (e.g. live connection monitor).
    if (ctx_.wantContinuousRedraw) return true;
    return false;
}

void App::renderHelpWindow() {
    if (!showHelp_) return;

    const float s = theme::UiScale();
    prepareWorkbenchDialog(760.0f, 640.0f, ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Keyboard Shortcuts & View Controls", &showHelp_)) {
        ImGui::TextColored(theme::col::accent(),
                           ctx_.stealthMode ? "Workspace quick reference" : "DisasmStudio quick reference");
        ImGui::SameLine();
        ImGui::TextDisabled("F1 opens this window from anywhere");
        ImGui::Separator();

        ImGui::BeginChild("##help_scroll", ImVec2(0, 0), ImGuiChildFlags_None);
        ui::RenderInvestigationGlossary(ctx_);
        auto group = [&](const char* id, const char* title,
                         std::initializer_list<std::pair<const char*, const char*>> rows) {
            ImGui::SeparatorText(title);
            if (ImGui::BeginTable(id, 2,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                    ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Shortcut / control", ImGuiTableColumnFlags_WidthFixed, 190.0f * s);
                ImGui::TableSetupColumn("Action");
                ImGui::TableHeadersRow();
                for (const auto& row : rows) {
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    ImGui::TextColored(theme::col::accent(), "%s", row.first);
                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextWrapped("%s", row.second);
                }
                ImGui::EndTable();
            }
        };

        group("##help_global", "Global", {
            { "F1",             "Open this grouped shortcut and interaction reference." },
            { "Ctrl+O",         "Open a binary (or .lnk shortcut)." },
            { "Ctrl+Shift+O",   "Browse running processes and installed / %LOCALAPPDATA% apps." },
            { "Ctrl+K",         "Open or close the command palette." },
            { "Ctrl+1 ... 9",   "Switch directly to one of the first nine workbench tabs." },
            { "Ctrl+Tab",       "Switch to the next open document." },
            { "Ctrl+Shift+Tab", "Switch to the previous open document." },
            { "Ctrl+W",         "Close the active document." },
            { "Middle-click document tab", "Close that document without switching first." },
            { "Alt+F4",         "Save the current project sidecar and exit." },
            { "Palette Up/Down", "Move through command-palette matches; Enter runs one and Escape closes it." },
        });
        group("##help_debug", "Debugger", {
            { "F5",             "Continue a paused target, or pause a running target." },
            { "F10",            "Step over the current instruction." },
            { "F11",            "Step into the current instruction." },
            { "Shift+F11",      "Step out of the current function." },
            { "Record",         "Record this native thread to a breakpoint or the 10,000-record limit; slower than Continue." },
            { "Step Back",      "Inspect earlier recorded instructions and registers in Execution History; the target stays at its real stop." },
            { "Ctrl+F9",        "Run to the Binary View cursor." },
            { "Trace toolbar / Debug menu", "Start or stop one-shot basic-block coverage; Clear Trace removes the retained green execution map." },
        });
        group("##help_nav", "Navigation", {
            { "Ctrl+G",         "Open the fuzzy address/symbol picker." },
            { "Ctrl+Shift+F",   "Search disassembly text." },
            { "Alt+Left/Right", "Navigate backward or forward." },
            { "Mouse Back/Fwd", "Navigate backward or forward." },
            { "Double-click assembly/live row", "Follow that row's direct call or branch target." },
        });
        group("##help_asm", "Assembly / linear view", {
            { "Enter",          "Follow the cursor instruction's direct target." },
            { "J / K",          "Move to the next / previous instruction." },
            { "Shift+J / K",    "Move sixteen instructions at a time." },
            { ";",              "Add or edit the cursor instruction's comment." },
            { "N",              "Rename the symbol at the cursor." },
            { "B",              "Toggle a software breakpoint." },
            { "X",              "Find cross-references to the cursor address." },
            { "P",              "Open the instruction patch editor." },
            { "Shift/Ctrl+click","Extend a range selection / toggle a row in the selection." },
            { "Right-click",    "Follow, copy, patch, NOP, bookmark, define a function, or resolve a jump table." },
        });
        group("##help_live", "Live Assembly", {
            { "Ctrl+F",         "Search the attached process's memory." },
            { "Enter",          "Follow the selected live call or branch." },
            { "Backspace",      "Navigate back in the live cursor history." },
            { "Click gutter",   "Toggle a software breakpoint." },
            { "Double-click row","Follow the row's call or branch target." },
            { "Click register", "Follow the register value; right-click it to copy." },
        });
        group("##help_hex", "Hex editor", {
            { "Arrow keys",     "Move the byte caret (up/down moves one 16-byte row)." },
            { "Page Up/Down",   "Move the caret by one visible page." },
            { "Tab",            "Switch between the hex and ASCII caret columns." },
            { "0-9 / A-F",      "Overwrite the selected byte nibble in the hex column." },
            { "Printable text", "Overwrite bytes from the ASCII column." },
            { "Ctrl+C",         "Copy the selected byte range." },
            { "Escape",         "Cancel an in-progress nibble edit." },
            { "Click/drag",     "Select bytes; Shift+click extends the current selection." },
            { "Enter in Goto",  "Submit the file-offset field and move the caret there." },
        });
        group("##help_graph", "Control-flow graph", {
            { "Drag empty space","Pan the graph canvas." },
            { "Drag block",     "Move an individual basic-block card." },
            { "Double-click block", "Re-root the graph at that basic block." },
            { "Reset layout",   "Discard manual block offsets and restore the automatic layout." },
            { "Click caller/callee", "Navigate to that function in the Call Graph view." },
        });
        group("##help_decomp", "Pseudocode / Decompiler", {
            { "Click pseudo line", "Navigate the assembly cursor to the line's mapped source address." },
            { "Click asm row",  "Navigate from the compact synchronized assembly pane." },
            { "Hover either pane", "Cross-highlight the corresponding pseudo/assembly location." },
            { "Language",       "Switch instantly between Pseudo-C and source-oriented, non-executable Python." },
            { "Scope",          "Shows the exact analyzed function and owned chunks; an unowned address requires explicit bounded-range decompilation." },
            { "Python legend",  "Hover the approximation badge for native-memory, integer-width, division, and unresolved-flow notation." },
            { "Copy",           "Copy the complete current decompilation." },
            { "Right-click line", "Copy one pseudo line or show its mapped source in the listing." },
        });
        group("##help_diff", "Binary Diff", {
            { "F3",             "Move to the next changed region while the diff view is focused." },
            { "Shift+F3",       "Move to the previous changed region." },
        });
        ImGui::EndChild();
    }
    ImGui::End();
}

void App::render() {
    if (!ImGui::GetIO().WantTextInput &&
        !ImGui::IsPopupOpen(nullptr, ImGuiPopupFlags_AnyPopupId)) {
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_Minus) ||
            ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_KeypadSubtract))
            setUiZoomPercent(theme::UiZoomPercent() - 5);
        else if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_Equal) ||
                 ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_Equal) ||
                 ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_KeypadAdd))
            setUiZoomPercent(theme::UiZoomPercent() + 5);
        else if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_0))
            setUiZoomPercent(100);
    }
    if (ctx_.workbenchPrefsDirty) {
        ctx_.workbenchPrefsDirty = false;
        savePrefs();
    }
    // Cleared each frame; a tab rendered this frame may set it to request that the
    // idle throttle keep redrawing (e.g. the live connection monitor's auto-refresh).
    ctx_.wantContinuousRedraw = false;
    const AppContext::BinaryLoadPoll binaryLoad = ctx_.pollBinaryLoad();
    if (binaryLoad.completed) {
        if (binaryLoad.liveOutcome.liveModule && (!binaryLoad.success || binaryLoad.liveOutcome.success))
            recordLiveDocumentOutcome(binaryLoad.liveOutcome);
        // A failed/cancelled worker never stages a document command. Retire its
        // artifact owner here so an unrelated later transition cannot consume it.
        if (!binaryLoad.success)
            finishOwnedDocumentLoad(false, binaryLoad.error.empty()
                ? (binaryLoad.cancelled ? "Binary load cancelled." : "The binary could not be loaded.")
                : binaryLoad.error);
        if (binaryLoad.success) {
            ui::Toast(ui::ToastKind::Info, binaryLoad.redirectToSources
                ? ("Opened sources: " + binaryLoad.path)
                : ("Loaded binary; opening document: " + binaryLoad.path));
        }
        else if (binaryLoad.cancelled) {
            queuedOpenFiles_.clear();
            ui::Toast(ui::ToastKind::Info, "Binary load cancelled.");
        }
        else if (binaryLoad.offerRaw) {
            ui::Toast(ui::ToastKind::Warn,
                      binaryLoad.error.empty() ? "Structured load rejected; opening explicit Raw options."
                                               : binaryLoad.error);
            if (!prepareRawLoadPath(binaryLoad.path))
                ui::Toast(ui::ToastKind::Error,
                          "The structured file was rejected and its Raw options could not be prepared.");
        } else
            ui::Toast(ui::ToastKind::Error,
                      binaryLoad.error.empty() ? "The binary could not be loaded."
                                               : binaryLoad.error);
    }
    // One lock-guarded debug snapshot per frame, shared by the toolbar and status bar
    // (each used to take its own deep copy of registers/threads/breakpoints).
    const auto lifecycle = ctx_.debug.lifecycleSnapshot();
    DbgSnapshot dbg = ctx_.debug.snapshot();
    notifyDebuggerMutationFailure(dbg);
    if (lifecycle.busy) ctx_.wantContinuousRedraw = true;
    if (lifecycle.completed && lifecycle.requestId != lastDebugLifecycleCompletion_) {
        lastDebugLifecycleCompletion_ = lifecycle.requestId;
        if (lifecycle.cancelled) ui::Toast(ui::ToastKind::Info, "Debugger startup cancelled.");
        else if (!lifecycle.succeeded) {
            std::string errMsg = lifecycle.error.empty() ? "Debugger command failed." : lifecycle.error;
            if (!IsCurrentProcessElevated() &&
                lifecycle.command == DbgLifecycleCommand::Launch &&
                errMsg.find("740") != std::string::npos &&
                !ctx_.lastDebugLaunchExecutable.empty()) {
                elevationPromptExecutable_ = ctx_.lastDebugLaunchExecutable;
                elevationPromptBreakAtEntry_ = ctx_.lastDebugLaunchBreakAtEntry;
                elevationPromptRunFreely_ = ctx_.lastDebugLaunchRunFreely;
                elevationPromptOpen_ = true;
            } else if (!IsCurrentProcessElevated() &&
                       (errMsg.find("740") != std::string::npos ||
                        errMsg.find("err 5") != std::string::npos ||
                        errMsg.find("error 5") != std::string::npos)) {
                errMsg += " Use Debug > Restart as Administrator for elevated or protected targets.";
            }
            ui::Toast(ui::ToastKind::Error, errMsg);
        }
        else if (lifecycle.command != DbgLifecycleCommand::Detach &&
                 (dbg.state == DbgState::Running || dbg.state == DbgState::Paused) &&
                 DebugTargetIdentityMatches(lifecycle.target, {dbg.pid, dbg.sessionGeneration})) {
            const bool sourceCurrent = lifecycle.command == DbgLifecycleCommand::Attach ||
                ctx_.debugLaunchSourceCurrent(lifecycle.requestId);
            if (sourceCurrent) {
                suppressedLaunchNavigation_ = {};
                if (!ctx_.staticBinary().loaded())
                    ctx_.setStaticDecoderConfiguration(ctx_.staticEngine(), dbg.is32 ? Arch::X86 : Arch::X64);
                ctx_.openLiveAssemblyView(lifecycle.target);
                ui::Toast(ui::ToastKind::Success, lifecycle.command == DbgLifecycleCommand::Attach
                    ? "Debugger attached." : "Debugger launch completed.");
            } else {
                suppressedLaunchNavigation_ = lifecycle.target;
                ui::Toast(ui::ToastKind::Info,
                    "Debugger launch completed; the source document changed, so navigation was kept in place.");
            }
        }
    }
    const bool launchHandoffAllowed =
        !(lifecycle.busy && (lifecycle.command == DbgLifecycleCommand::Launch ||
                             lifecycle.command == DbgLifecycleCommand::LaunchDll)) &&
        !DebugTargetIdentityMatches(suppressedLaunchNavigation_, {dbg.pid, dbg.sessionGeneration}) &&
        // A DLL host can finish initialization long before its target DLL loads.
        // Its delayed handoff still belongs to the document that requested it.
        (lifecycle.command != DbgLifecycleCommand::LaunchDll ||
         !DebugTargetIdentityMatches(lifecycle.target, {dbg.pid, dbg.sessionGeneration}) ||
         ctx_.debugLaunchSourceCurrent(lifecycle.requestId));
    // A debuggee that exited leaves the session "attached" to a dead process: the
    // debug thread is gone but the state stays Terminated, so the toolbar would
    // keep its (now dead) pause/step controls, Launch & Debug would never come
    // back, and the continuous-redraw throttle would spin forever. Finalize the
    // session asynchronously so slow observation cleanup cannot block the UI.
    // This also ensures the UI
    // drops back to the static state and the Binary View's detach edge releases
    // the per-session live caches + module registry.
    if (dbg.state == DbgState::Terminated && !lifecycle.busy) {
        if (ctx_.debug.requestDetach({dbg.pid, dbg.sessionGeneration})) {
            ui::Toast(ui::ToastKind::Info, debuggerExitMessage(dbg));
        }
    }
    ctx_.synchronizeModuleSession(dbg);
    const DbgModule* dllTarget = nullptr;
    if (dbg.dllHostedLaunch && dbg.dllTargetMatched && dbg.dllTargetLoadGeneration)
        for (const auto& module : dbg.modules)
            if (module.base == dbg.dllTargetBase && module.loadGeneration == dbg.dllTargetLoadGeneration) {
                dllTarget = &module; break;
            }
    const DbgModule* observedMain = !dbg.modules.empty() && dbg.modules.front().loadGeneration
        ? &dbg.modules.front() : nullptr;
    if (!dbg.attached()) {
        dllRetargetPid_ = 0;
        dllRetargetGeneration_ = 0;
        dllRetargetBase_ = 0;
        dllRetargetModuleGeneration_ = 0;
        dllRetargetPending_.clear();
        dllRetargetFailure_.clear();
        attachMainDocumentSessionValid_ = false;
        attachMainDocumentPid_ = 0;
        attachMainDocumentGeneration_ = 0;
        attachMainDocumentBase_ = 0;
        attachMainDocumentModuleGeneration_ = 0;
        attachMainDocumentPending_.clear();
        attachMainDocumentFailure_.clear();
        ctx_.unpackedLivePairing = {};
    } else if (launchHandoffAllowed && dllTarget) {
        const bool retargetHandled = dllRetargetPid_ == dbg.pid &&
            dllRetargetGeneration_ == dbg.sessionGeneration &&
            dllRetargetBase_ == dllTarget->base &&
            dllRetargetModuleGeneration_ == dllTarget->loadGeneration;
        const bool retargetPending = dllRetargetPending_.matches(
            dbg.pid, dbg.sessionGeneration, dllTarget->base, dllTarget->loadGeneration);
        const bool retargetFailedWithoutRecovery = dllRetargetFailure_.matches(
            dbg.pid, dbg.sessionGeneration, dllTarget->base, dllTarget->loadGeneration) &&
            (dllRetargetFailure_.automaticRetrySuppressed || dllRetargetFailure_.retryRevision == ctx_.documentRetryRevision());
        if (!retargetHandled && !retargetPending &&
            !retargetFailedWithoutRecovery && !ctx_.documentCommandPending()) {
            if (ctx_.loadLiveModule(
                    {dbg.pid, dbg.sessionGeneration}, *dllTarget,
                    LiveDocumentOpenOrigin::HostedDll)) {
                dllRetargetPending_ = {
                    true, dbg.pid, dbg.sessionGeneration,
                    dllTarget->base, 0, dllTarget->loadGeneration
                };
            } else {
                dllRetargetFailure_ = {
                    true, dbg.pid, dbg.sessionGeneration,
                    dllTarget->base, ctx_.documentRetryRevision(), dllTarget->loadGeneration
                };
                ui::Toast(ui::ToastKind::Error,
                          "The target DLL loaded, but its mapped image could not be read for analysis.");
            }
        }
    }

    // Reconcile the analysis document once per exact debugger session. A normal
    // attach keeps a matching on-disk PE (its full static analysis is richer),
    // while an empty, unrelated, or prior-session mapped document gets a fresh
    // ephemeral capture. The queued open retains the old document and is applied
    // only after this frame releases every tab-local reference.
    const bool mainDocumentSessionHandled = attachMainDocumentSessionValid_ &&
        SameAttachSession(
            {attachMainDocumentPid_, attachMainDocumentGeneration_},
            {dbg.pid, dbg.sessionGeneration}) &&
        (dbg.dllHostedLaunch || (observedMain &&
            attachMainDocumentBase_ == observedMain->base &&
            attachMainDocumentModuleGeneration_ == observedMain->loadGeneration));
    const bool mainDocumentPending = observedMain && attachMainDocumentPending_.matches(
        dbg.pid, dbg.sessionGeneration, observedMain->base, observedMain->loadGeneration);
    const bool mainDocumentFailedWithoutRecovery = observedMain &&
        attachMainDocumentFailure_.matches(dbg.pid, dbg.sessionGeneration,
            observedMain->base, observedMain->loadGeneration) &&
        (attachMainDocumentFailure_.automaticRetrySuppressed || attachMainDocumentFailure_.retryRevision == ctx_.documentRetryRevision());
    if (launchHandoffAllowed && liveDocumentSessionState(dbg) && !mainDocumentSessionHandled &&
        !mainDocumentPending && !mainDocumentFailedWithoutRecovery) {
        if (dbg.dllHostedLaunch) {
            // The host is only a loader. The exact LOAD_DLL retarget path above
            // owns the analysis-document handoff for this session.
            attachMainDocumentSessionValid_ = true;
            attachMainDocumentPid_ = dbg.pid;
            attachMainDocumentGeneration_ = dbg.sessionGeneration;
            attachMainDocumentBase_ = 0;
            attachMainDocumentModuleGeneration_ = 0;
            attachMainDocumentPending_.clear();
            attachMainDocumentFailure_.clear();
        } else if (!ctx_.documentCommandPending() && !ctx_.liveModuleLoadPending() && !dbg.modules.empty()) {
            const DbgModule& main = dbg.modules.front();
            if (main.loadGeneration) {
                if (LoadedModule* registryMain = ctx_.modules.addOrUpdate(
                        main.name, main.base, main.size, main.path))
                    registryMain->isMain = true;
                const BinaryFile& active = ctx_.staticBinary();
                AttachMainImageState state;
                state.activeLoaded = active.loaded();
                state.activeMapped = active.loaded() && active.isMappedImage();
                state.activePe = active.loaded() &&
                    (active.format() == BinFormat::PE32 ||
                     active.format() == BinFormat::PE32Plus);
                state.activeArchitectureMatchesSession = active.loaded() &&
                    ctx_.binaryDebugArchitectureMatches() &&
                    ((active.machine() == MachineArch::X86 && dbg.is32) ||
                     (active.machine() == MachineArch::X64 && !dbg.is32));
                state.activeFullPathMatchesMain = active.loaded() &&
                    AttachedImagePathsMatch(active.path(), main.path);
                // The lifecycle worker verifies the captured FILE bytes against
                // disk and the module's file identity before retaining this document.
                // The render thread only admits that validation/capture request.
                state.activeBackingFileMatchesMain = false;

                const AttachMainImageAction action = DecideAttachMainImage(state);
                const bool keepPairedUnpacked =
                    action == AttachMainImageAction::OpenEphemeralMainImage &&
                    state.activeLoaded && !state.activeMapped && state.activePe &&
                    state.activeArchitectureMatchesSession &&
                    UnpackedDocumentMatchesRealMainModule(
                        active.path(),
                        ctx_.staticRuntimeMetadata().unpackProvenance.sourcePath,
                        main.path);
                const bool handled =
                    action == AttachMainImageAction::KeepMatchingFileDocument;
                if (keepPairedUnpacked) {
                    ctx_.unpackedLivePairing.active = true;
                    ctx_.unpackedLivePairing.pid = dbg.pid;
                    ctx_.unpackedLivePairing.sessionGeneration = dbg.sessionGeneration;
                    ctx_.unpackedLivePairing.moduleBase = main.base;
                    ctx_.unpackedLivePairing.moduleSize = main.size;
                    ctx_.unpackedLivePairing.moduleLoadGeneration = main.loadGeneration;
                    ctx_.unpackedLivePairing.moduleName = main.name;
                    ctx_.unpackedLivePairing.modulePath = main.path;
                    ctx_.unpackedLivePairing.unpackedDocumentId = ctx_.staticDocumentId();
                    ctx_.unpackedLivePairing.unpackedImageGeneration = ctx_.staticImageGeneration();
                    attachMainDocumentSessionValid_ = true;
                    attachMainDocumentPid_ = dbg.pid;
                    attachMainDocumentGeneration_ = dbg.sessionGeneration;
                    attachMainDocumentBase_ = main.base;
                    attachMainDocumentModuleGeneration_ = main.loadGeneration;
                    ui::Toast(ui::ToastKind::Success,
                              "Attached to real process '" + main.name +
                              "' while keeping your unpacked analysis open — live dynamic strings & gate traceback are paired.");
                } else if (action == AttachMainImageAction::OpenEphemeralMainImage) {
                    ctx_.unpackedLivePairing = {};
                    if (ctx_.loadLiveModule(
                            {dbg.pid, dbg.sessionGeneration}, main,
                            LiveDocumentOpenOrigin::AttachMain)) {
                        attachMainDocumentPending_ = {
                            true, dbg.pid, dbg.sessionGeneration,
                            main.base, 0, main.loadGeneration
                        };
                    } else {
                        attachMainDocumentFailure_ = {
                            true, dbg.pid, dbg.sessionGeneration,
                            main.base, ctx_.documentRetryRevision(), main.loadGeneration
                        };
                        ui::Toast(ui::ToastKind::Warn,
                                  "Attached to the process, but its main image could not be opened for static analysis.");
                    }
                }
                if (handled) {
                    ctx_.unpackedLivePairing = {};
                    ctx_.setStaticDebugImageIdentity(
                        debugImageIdentity(dbg, main));
                    attachMainDocumentSessionValid_ = true;
                    attachMainDocumentPid_ = dbg.pid;
                    attachMainDocumentGeneration_ = dbg.sessionGeneration;
                    attachMainDocumentBase_ = main.base;
                    attachMainDocumentModuleGeneration_ = main.loadGeneration;
                }
            }
        }
    }
    if (ctx_.unpackedLivePairing.active &&
        (ctx_.unpackedLivePairing.unpackedDocumentId != ctx_.staticDocumentId() ||
         ctx_.unpackedLivePairing.unpackedImageGeneration != ctx_.staticImageGeneration())) {
        ctx_.unpackedLivePairing = {};
    }
    // Module results are app-global and must be adopted regardless of which
    // workbench tab is currently visible. This also retires incomplete spinners
    // after cancellation or bounded result loss.
    ctx_.drainModuleAnalysisResults();
    ctx_.debug.traceCoverageSnapshotIfChanged(traceSnapshot_);
    refreshExecutionHistory(dbg);
    ctx_.frameDebugSnapshot = &dbg;
    ctx_.debug.actionCaptureSnapshotIfChanged(ctx_.behaviorCaptureReport);
    bool behaviorModuleCurrent = false;
    for (const auto& module : dbg.modules)
        if (AttachedModuleIdentityMatches(ctx_.behaviorModule,
            {module.base, module.size, module.name, module.path, module.loadGeneration})) {
            behaviorModuleCurrent = true; break;
        }
    if (ctx_.behaviorDiscovery.busy() &&
        (!behaviorModuleCurrent || ctx_.behaviorDocument != ctx_.staticDocumentId() ||
         ctx_.behaviorImageGeneration != ctx_.staticImageGeneration() ||
         ctx_.behaviorImageRevision != ctx_.staticBinary().imageRevision()))
        ctx_.behaviorDiscovery.cancel("Recording retired because its document or image changed.");
    if ((ctx_.behaviorCaptureReport.active || ctx_.behaviorCaptureReport.starting) &&
        ctx_.behaviorCaptureReport.plan.documentId == ctx_.behaviorDocument.value &&
        (!behaviorModuleCurrent || ctx_.behaviorDocument != ctx_.staticDocumentId() ||
         ctx_.behaviorImageGeneration != ctx_.staticImageGeneration() ||
         ctx_.behaviorImageRevision != ctx_.staticBinary().imageRevision()))
        ctx_.debug.stopActionCaptureForSession(ctx_.behaviorCaptureReport.target);
    ctx_.behaviorDiscovery.tick(dbg.attached() ? DebugTargetIdentity{dbg.pid, dbg.sessionGeneration} : DebugTargetIdentity{}, GetTickCount64());
    if (ctx_.behaviorDiscovery.busy()) ctx_.wantContinuousRedraw = true;
    ctx_.frameTraceCoverageSnapshot = &traceSnapshot_;
    struct ResetFrameDebugSnapshot {
        AppContext& ctx;
        ~ResetFrameDebugSnapshot() {
            ctx.frameDebugSnapshot = nullptr;
            ctx.frameTraceCoverageSnapshot = nullptr;
        }
    } resetFrameDebugSnapshot{ ctx_ };

    // Application-wide shortcuts live here so they work regardless of the
    // selected workbench tab. F1 intentionally has no text-input guard; it is a
    // help key, not a character-producing key. Ctrl+O is suppressed while any
    // ImGui popup is open: modal editors retain ownership of their target state,
    // and loading another binary cannot leave them applying to a stale address.
    if (ImGui::IsKeyPressed(ImGuiKey_F1)) showHelp_ = true;
    const bool popupOpen = ImGui::IsPopupOpen(nullptr,
        ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel);
    if (!ImGui::GetIO().WantTextInput && !popupOpen && !palette_.isOpen()) {
        if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_O))
            openAppPopup_.open = true;
        else if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_R)) {
            if (ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage() &&
                (ctx_.staticBinary().format() == BinFormat::PE32 || ctx_.staticBinary().format() == BinFormat::PE32Plus))
                repackPopup_.open = true;
        } else if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_O))
            openFileDialog();

        // Browser-style document controls match the visual document strip. All
        // transitions still go through the existing frame-boundary queue, so a
        // shortcut cannot invalidate a tab that is rendering this frame.
        const std::vector<AppContext::StaticDocumentSummary> documents =
            ctx_.staticDocuments();
        if (!ctx_.documentCommandPending() && !documents.empty()) {
            const bool previous = ImGui::IsKeyChordPressed(
                ImGuiMod_Ctrl | ImGuiMod_Shift | ImGuiKey_Tab);
            const bool next = !previous && ImGui::IsKeyChordPressed(
                ImGuiMod_Ctrl | ImGuiKey_Tab);
            if (previous || next) {
                size_t active = 0;
                for (size_t i = 0; i < documents.size(); ++i) {
                    if (documents[i].active) {
                        active = i;
                        break;
                    }
                }
                const size_t target = previous
                    ? (active + documents.size() - 1) % documents.size()
                    : (active + 1) % documents.size();
                if (!ctx_.queueActivateStaticDocument(documents[target].id))
                    ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
            } else if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_W)) {
                auto active = std::find_if(documents.begin(), documents.end(),
                    [](const AppContext::StaticDocumentSummary& document) {
                        return document.active;
                    });
                if (active != documents.end() &&
                    !ctx_.queueCloseStaticDocument(active->id))
                    ui::Toast(ui::ToastKind::Error, ctx_.documentCommandError());
            }
        }
    }

    renderMenuBar();
    renderDebugToolbar(dbg);
    resolveWorkbenchNavigation();
    renderTabCardStrip(dbg);
    renderMainWindow(dbg);
    renderStatusBar(dbg);
    if (ctx_.requestedAntiDebugPopup) {
        ctx_.requestedAntiDebugPopup = false;
        antiDebugPopupOpen_ = true;
    }
    if (ctx_.requestedAutoUnpack) {
        ctx_.requestedAutoUnpack = false;
        staticUnpackPopup_.open = true;
        requestStaticUnpack(true);
    }
    if (ctx_.requestedAdaptiveUnpack) {
        ctx_.requestedAdaptiveUnpack = false;
        unpackPopup_.open = true;
    }
    if (ctx_.requestedRepackPopup) {
        ctx_.requestedRepackPopup = false;
        repackPopup_.open = true;
    }
    if (ctx_.requestedSaveBinaryAs) {
        ctx_.requestedSaveBinaryAs = false;
        saveBinaryAs();
    }
    if (ctx_.requestedSavePatchLauncher) {
        ctx_.requestedSavePatchLauncher = false;
        (void)savePatchLauncher(false);
    }
    if (ctx_.requestedImportPatchCheckpoint) {
        ctx_.requestedImportPatchCheckpoint = false;
        openImportPatchCheckpointDialog();
    }
    if (ctx_.requestedAttachRealProcessForUnpacked) {
        ctx_.requestedAttachRealProcessForUnpacked = false;
        attachRealProcessForUnpacked();
    }
    renderRawLoadPopup();
    renderDllDebugPopup();
    renderUnpackPopup();
    renderStaticUnpackPopup();
    renderRepackPopup();
    renderImportPatchCheckpointPopup();
    renderAntiDebugPopup();
    renderOpenAppPopup();
    renderElevationPromptPopup();
    renderPassiveDumpPopup();
    renderSettingsPopup();
    renderSymbolSettingsPopup();
    executionHistoryView_.render(executionHistory_, dbg);
    if (binaryView_ && binaryView_->renderTypeDraftPrompt(ctx_)) requestExit();

    // Binary View's Java banner can't open the Save dialog itself (it has no
    // access to App); it raises this flag instead (same pattern as
    // requestedExportAnalysis, but consumed here rather than in the tab).
    if (ctx_.requestedExtractJava) {
        ctx_.requestedExtractJava = false;
        extractEmbeddedJar();
    }

    // Same flag pattern for the archive-entries browser (banner button, File menu,
    // palette, and the standalone-.jar/.zip auto-open in loadBinaryPath).
    if (ctx_.requestedBrowseArchive) {
        ctx_.requestedBrowseArchive = false;
        openArchiveBrowser();
    }
    renderArchiveBrowser();
    renderHelpWindow();

    ctx_.pollProjectSave();
    ctx_.pollArtifactWrites();
    pollRepackLivePatch();
    pollExit();

    // Debounced autosave. All serialized state has already been mirrored by the
    // active tab this frame; the atomic Project writer makes each attempt crash-
    // recoverable. A failure stays dirty and is retried after another debounce
    // interval while remaining visible in the global status bar.
    if (ctx_.projectDirty() && ctx_.staticBinary().loaded() && !ctx_.staticBinary().isMappedImage()) {
        constexpr auto kAutosaveDelay = std::chrono::milliseconds(1500);
        const auto now = std::chrono::steady_clock::now();
        if (now - ctx_.projectDirtySince >= kAutosaveDelay) {
            ctx_.beginProjectSave();
            if (ctx_.projectSaveState == AppContext::ProjectSaveState::Failed)
                ctx_.projectDirtySince = now;
        }
    }

    // Run after every target-mutating menu/tab/modal workflow. A replacement or
    // close retires the previous generation before Ctrl+K can open in this same
    // frame; the collector itself is bounded to a small render-time slice.
    maintainInvestigationWorkspace();

    // Modal editors retain ownership of their document and address. Opening the
    // palette above one would expose actions that replace that editor's target.
    if (ImGui::IsKeyChordPressed(ImGuiMod_Ctrl | ImGuiKey_K)) {
        if (palette_.isOpen()) palette_.close();
        else if (!ImGui::IsPopupOpen(nullptr,
                     ImGuiPopupFlags_AnyPopupId | ImGuiPopupFlags_AnyPopupLevel))
            openCommandPalette(dbg);
    }
    palette_.render(ctx_);

    // Commit at the last safe point of the frame: every tab/popup which could
    // have borrowed the active BinaryFile has returned, while toasts and the
    // remaining diagnostic windows do not retain document references.
    applyPendingDocumentCommand();
    advanceOpenFiles();

    // Toast stack, bottom-right just above the status bar.
    ui::RenderToasts(ImGui::GetFrameHeight() + 8.0f);

    if (showDemo_)  ImGui::ShowDemoWindow(&showDemo_);
    if (showAbout_) {
        const char* aboutWinTitle = ctx_.stealthMode ? "About Workspace###AboutWindow" : "About DisasmStudio###AboutWindow";
        if (ImGui::Begin(aboutWinTitle, &showAbout_, ImGuiWindowFlags_AlwaysAutoResize)) {
            ImGui::SetWindowFontScale(1.6f);
            ImGui::TextColored(theme::col::accent(), ctx_.stealthMode ? "Workspace" : "DisasmStudio");
            ImGui::SetWindowFontScale(1.0f);
            ImGui::TextDisabled("Fast, GPU-accelerated reverse-engineering workbench");
            ImGui::Text("Version %s", DS_VERSION_STRING);
            ImGui::Separator();
            ImGui::SeparatorText("Feature overview");
            ImGui::BulletText("Static analysis for PE, ELF, Mach-O, raw blobs, and Java class files");
            ImGui::BulletText("Multi-architecture disassembly, CFGs, xrefs, decompilation, and patching");
            ImGui::BulletText("Live Win32 and JVM/JDWP debugging plus process-memory tools");
            ImGui::SeparatorText("Runtime");
            ImGui::Text("Disassembly   Zydis (x86 family) + Capstone (A32/Thumb/A64/MIPS/PPC/RISC-V)");
            ImGui::Text("Assembler     Keystone (x86/x64/A32/Thumb/A64)");
            ImGui::Text("UI            Dear ImGui + Direct3D 11");
#ifdef _DEBUG
            ImGui::Text("Build         Debug, Windows x64, C++20");
#else
            ImGui::Text("Build         Release, Windows x64, C++20");
#endif
            ImGui::Spacing();
            ImGui::TextDisabled("A static disassembler and a live Win32 debugger in one tool.");
        }
        ImGui::End();
    }
}

} // namespace ds
