#include "DocumentContext.h"

#include "../Disasm/JvmDisassembler.h"
#include "../Disasm/GmlDisassembler.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <utility>
#include <type_traits>

namespace ds {

namespace {
void assignTransitionError(std::string* destination, const char* message) noexcept {
    // Callers may forward the diagnostic already owned by this string. Do not
    // invalidate that source if optional diagnostic allocation is exhausted.
    if (destination && message == destination->c_str()) return;
    if (destination) try { *destination = message ? message : "Document transition failed."; }
    catch (...) { destination->clear(); }
}
struct PublicationClaim {
    bool& flag;
    explicit PublicationClaim(bool& value) noexcept : flag(value) { flag = true; }
    ~PublicationClaim() { flag = false; }
};
}

struct DocumentContext::PreparedReset {
    BinaryFile image;
    ProjectState project;
    DocumentRuntimeMetadata metadata;
    std::unique_ptr<IDisassembler> decoder;
    PreparedDocumentSave save;
    DocumentSaveTicket savedOwner;
    DecoderConfig config;
    uint64_t imageGeneration = 0, imageRevision = 0;
    bool closing = false;
};
static_assert(std::is_nothrow_move_assignable_v<BinaryFile>);
static_assert(std::is_nothrow_move_assignable_v<ProjectState>);
static_assert(std::is_nothrow_move_assignable_v<DocumentRuntimeMetadata>);

static void storeRawDecoderFeatures(ProjectState& project,
                                    const DecoderFeatures& features) {
    project.rawDecoderFeatureBits = DecoderFeatureBits(features);
    project.rawRiscvCompressed = features.riscvCompressed;
}

void DocumentAnalysisCache::clear() {
    imageRevision = 0;
    analysisEpoch = 0;
    strings.reset();
    stringsTruncated = false;
    functions.reset();
    codeData.reset();
    xrefs.reset();
    crackmeTriage.reset();
    functionProvenance = {}; codeDataProvenance = {};
    xrefProvenance = {}; triageProvenance = {};
}

DocumentContext::DocumentContext(DocumentId id, std::string title,
                                 DecoderFactory factory, Engine engine, Arch arch,
                                 DocumentSaveCallback saveCallback)
    : factory_(std::move(factory)),
      id_(id),
      title_(std::move(title)),
      engine_(engine),
      arch_(arch),
      saveCallback_(std::move(saveCallback)),
      analysis_(factory_, 1),
      codeExport_(factory_) {
    if (!id_) throw std::invalid_argument("DocumentContext requires a valid ID");
    if (!factory_) throw std::invalid_argument("DocumentContext requires a decoder factory");
    decoder_ = makeDecoder(decoderConfig(), binary_);
    if (!decoder_ || !decoder_->ready())
        throw std::runtime_error(decoder_ && !decoder_->errorMessage().empty()
            ? std::string(decoder_->errorMessage())
            : "decoder factory rejected the initial configuration");
}

DocumentContext::DocumentContext(DocumentId id, std::string title,
                                 LegacyDecoderFactory factory, Engine engine, Arch arch,
                                 DocumentSaveCallback saveCallback)
    : DocumentContext(id, std::move(title), DecoderFactory(
          [legacy = std::move(factory)](const DecoderConfig& config) {
              return legacy && LegacyDecoderFactoryCanRepresent(config)
                   ? legacy(config.engine, config.arch) : nullptr;
          }), engine, arch, std::move(saveCallback)) {}

DocumentContext::~DocumentContext() {
    if (lifecycle_ == DocumentLifecycle::Closed) return;
    // Terminal destruction preserves the existing draft refusal and attempts
    // the final committed save while its callback/image are still alive.
    // A failed save must not prevent service shutdown during stack unwinding.
    if (open() && !typeDraftPending_) {
        try { (void)flush(nullptr); } catch (...) {}
    }
    lifecycle_ = DocumentLifecycle::Closing;
    quiesceWorkers();
    lifecycle_ = DocumentLifecycle::Closed;
    // Do not reset containers here: even empty MSVC map/list sentinels can
    // allocate. Members die in place; the last-declared services join before
    // decoder, project and image storage are destroyed.
}

std::unique_ptr<IDisassembler> DocumentContext::makeDecoder(
    const DecoderConfig& requested, const BinaryFile& image) const {
    const DecoderConfig config = DecoderConfigForImage(image, requested);
    std::unique_ptr<IDisassembler> decoder = factory_ ? factory_(config) : nullptr;
    if (decoder && config.arch == Arch::JVM && image.javaClass())
        AttachJvmClass(*decoder, image.javaClass());
    if (decoder && config.arch == Arch::GML && image.gameMakerArchive())
        AttachGameMakerArchive(*decoder, image.gameMakerArchive());
    return decoder;
}

void DocumentContext::quiesceWorkers() {
    // Export first matches AppContext's existing mutation barrier.  Both calls
    // are idempotent and discard unpublished results from the superseded image.
    codeExport_.cancelAndWaitIdle();
    analysis_.cancelAndWaitIdle();
}

void DocumentContext::retireWorkers() {
    // Jobs own the bytes and mappings captured at submission. Mutations retire
    // publication without waiting for an old decode/export to release them.
    // Closing still joins workers before the services themselves are destroyed.
    codeExport_.cancelPending();
    analysis_.cancelPending();
}

void DocumentContext::invalidateDerivedState() {
    cache_.clear();
    navigation_.clear();
}

ProjectState DocumentContext::saveSnapshot() const {
    ProjectState snapshot = project_;
    if (binary_.loaded()) {
        snapshot.hash = binary_.contentHash();
        snapshot.binaryPath = binary_.path();
    }
    snapshot.arch = ArchName(arch_);
    snapshot.engine = EngineNameOf(engine_);
    snapshot.rawMappingSaved = binary_.format() == BinFormat::Raw;
    snapshot.rawLandmarks.clear();
    if (snapshot.rawMappingSaved) {
        snapshot.rawImageBase = binary_.imageBase();
        snapshot.rawEntryExplicit = binary_.rawEntryExplicit();
        snapshot.rawEntry = snapshot.rawEntryExplicit ? binary_.entryPointVA() : 0;
        snapshot.rawBigEndian = byteOrder_ == ByteOrder::Big;
        storeRawDecoderFeatures(snapshot, decoderFeatures_);
        snapshot.rawLandmarks.reserve(binary_.analysisLandmarks().size());
        for (const AnalysisLandmark& landmark : binary_.analysisLandmarks())
            snapshot.rawLandmarks.push_back(
                {landmark.address, landmark.name, landmark.evidence});
    } else {
        snapshot.rawImageBase = 0;
        snapshot.rawEntry = 0;
        snapshot.rawEntryExplicit = false;
        snapshot.rawBigEndian = false;
        storeRawDecoderFeatures(snapshot, DecoderFeatures{});
    }
    return snapshot;
}

void DocumentContext::publishSaveDerivedFields(ProjectState& snapshot) noexcept {
    project_.hash = snapshot.hash;
    project_.binaryPath.swap(snapshot.binaryPath);
    project_.arch.swap(snapshot.arch);
    project_.engine.swap(snapshot.engine);
    project_.rawMappingSaved = snapshot.rawMappingSaved;
    project_.rawImageBase = snapshot.rawImageBase;
    project_.rawEntry = snapshot.rawEntry;
    project_.rawEntryExplicit = snapshot.rawEntryExplicit;
    project_.rawBigEndian = snapshot.rawBigEndian;
    project_.rawDecoderFeatureBits = snapshot.rawDecoderFeatureBits;
    project_.rawRiscvCompressed = snapshot.rawRiscvCompressed;
    project_.rawLandmarks.swap(snapshot.rawLandmarks);
}

void DocumentContext::markDirty() {
    if (!open()) return;
    ++revision_;
    if (!revision_) ++revision_;
    saveState_ = DocumentSaveState::Dirty;
    saveError_.clear();
}

bool DocumentContext::validEditTicket(const DocumentEditTicket& ticket) const {
    return open() && binary_.loaded() &&
        ticket.document == id_ && ticket.imageGeneration == imageGeneration_ &&
        ticket.revision == revision_ && ticket.imageRevision == binary_.imageRevision() &&
        ticket.historyGeneration == historyGeneration_;
}

size_t DocumentContext::projectHistoryBytes() const {
    size_t bytes = 0;
    for (const auto& edit : projectUndo_) bytes += edit.retainedBytes;
    for (const auto& edit : projectRedo_) bytes += edit.retainedBytes;
    return bytes;
}

void DocumentContext::clearProjectHistory() {
    if (publishingProject_) return;
    if (!++historyGeneration_) ++historyGeneration_;
    projectUndo_.clear(); projectRedo_.clear();
}

void DocumentContext::trimProjectHistory() {
    size_t bytes = projectHistoryBytes();
    while (bytes > kDocumentHistoryBytes ||
           projectUndo_.size() + projectRedo_.size() > kDocumentHistoryEntries) {
        auto& oldest = !projectUndo_.empty() ? projectUndo_ : projectRedo_;
        bytes -= oldest.front().retainedBytes;
        oldest.pop_front();
    }
}

const DocumentProjectEdit* DocumentContext::nextProjectEdit(bool redo) const {
    const auto& history = redo ? projectRedo_ : projectUndo_;
    return history.empty() ? nullptr : &history.back();
}

namespace {
DocumentEditResult rejectedEdit(const char* error) {
    DocumentEditResult result;
    result.error = error;
    return result;
}
bool sameBookmark(const PjBookmark& a, const PjBookmark& b) {
    return a.address == b.address && a.label == b.label;
}
uint32_t editDomains(DocumentEditKind kind) {
    switch (kind) {
    case DocumentEditKind::Comments: return DocumentComments;
    case DocumentEditKind::Names: return DocumentNames;
    case DocumentEditKind::Bookmarks: return DocumentBookmarks;
    case DocumentEditKind::Annotations: return DocumentComments | DocumentNames | DocumentBookmarks;
    case DocumentEditKind::Overrides: return DocumentOverrides;
    case DocumentEditKind::Patches: return DocumentPatches;
    case DocumentEditKind::AnalystMetadata: return DocumentAlgorithmLabels | DocumentNotes | DocumentWatches | DocumentInvestigations;
    case DocumentEditKind::Breakpoints: return DocumentBreakpoints;
    case DocumentEditKind::Types: return DocumentTypes;
    case DocumentEditKind::GameMaker: return DocumentGmlBreakpoints | DocumentGmlWatches;
    case DocumentEditKind::Connections: return DocumentConnections;
    }
    return 0;
}
}

DocumentEditResult DocumentContext::editAnnotations(const DocumentEditTicket& ticket,
    const DocumentEditCommand& command, std::string label) {
    if (!validEditTicket(ticket))
        return rejectedEdit("The document, image or project revision changed; reopen the edit.");
    try {
        DocumentProjectEdit edit;
        edit.label = std::move(label);
        edit.metadataTransaction = true;
        bool valid = true, historyOverBudget = false;
        std::visit([&](const auto& value) {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, SetDocumentComment> || std::is_same_v<T, SetDocumentName>) {
                constexpr bool comment = std::is_same_v<T, SetDocumentComment>;
                edit.kind = comment ? DocumentEditKind::Comments : DocumentEditKind::Names;
                if (value.text.size() > (comment ? kDocumentCommentBytes : kDocumentNameBytes)) {
                    valid = false; return;
                }
                const auto& values = comment ? project_.comments : project_.names;
                DocumentTextChange change; change.address = value.address;
                if (const auto old = values.find(value.address.value()); old != values.end())
                    change.before = old->second;
                if (!value.text.empty()) change.after = value.text;
                if (change.before != change.after) edit.textChanges.push_back(std::move(change));
            } else {
                edit.kind = DocumentEditKind::Bookmarks;
                if constexpr (std::is_same_v<T, AddDocumentBookmarks>) {
                    if (value.bookmarks.size() > kDocumentAnnotationEntries -
                        (std::min)(project_.bookmarks.size(), kDocumentAnnotationEntries)) {
                        valid = false; return;
                    }
                    const size_t headerBytes = sizeof(edit) + edit.label.capacity() + 1;
                    if (headerBytes > kDocumentHistoryBytes || value.bookmarks.size() >
                        (kDocumentHistoryBytes - headerBytes) / sizeof(DocumentBookmarkChange)) {
                        valid = false; historyOverBudget = true; return;
                    }
                    edit.bookmarkChanges.reserve(value.bookmarks.size());
                    size_t retained = headerBytes + edit.bookmarkChanges.capacity() * sizeof(DocumentBookmarkChange);
                    for (const auto& bookmark : value.bookmarks) {
                        if (bookmark.label.size() > kDocumentBookmarkLabelBytes) { valid = false; return; }
                        // Reject before copying the next label when even its
                        // minimum storage exceeds the remaining history budget.
                        if (retained > kDocumentHistoryBytes || bookmark.label.size() + 1 > kDocumentHistoryBytes - retained) {
                            valid = false; historyOverBudget = true; return;
                        }
                        edit.bookmarkChanges.push_back({project_.bookmarks.size() + edit.bookmarkChanges.size(),
                                                       std::nullopt, bookmark});
                        const size_t labelBytes = edit.bookmarkChanges.back().after->label.capacity() + 1;
                        if (labelBytes > kDocumentHistoryBytes - retained) {
                            valid = false; historyOverBudget = true; return;
                        }
                        retained += labelBytes;
                    }
                } else {
                    if (value.index >= project_.bookmarks.size()) { valid = false; return; }
                    DocumentBookmarkChange change{value.index, project_.bookmarks[value.index], std::nullopt};
                    if constexpr (std::is_same_v<T, SetDocumentBookmarkLabel>) {
                        if (value.label.size() > kDocumentBookmarkLabelBytes) { valid = false; return; }
                        change.after = PjBookmark{change.before->address, value.label};
                        if (sameBookmark(*change.before, *change.after)) return;
                    }
                    edit.bookmarkChanges.push_back(std::move(change));
                }
            }
        }, command);
        if (!valid) return rejectedEdit(historyOverBudget
            ? "The edit was not applied: its transaction exceeds the 8 MiB history budget."
            : "The annotation exceeds the project limits or its bookmark row is stale.");
        if (edit.textChanges.empty() && edit.bookmarkChanges.empty()) {
            DocumentEditResult result; result.status = DocumentEditStatus::Unchanged; return result;
        }
        edit.retainedBytes = sizeof(edit) + 2 * sizeof(void*) + edit.label.capacity() + 1 +
            edit.textChanges.capacity() * sizeof(DocumentTextChange) +
            edit.bookmarkChanges.capacity() * sizeof(DocumentBookmarkChange);
        for (const auto& change : edit.textChanges)
            edit.retainedBytes += (change.before ? change.before->capacity() + 1 : 0) +
                (change.after ? change.after->capacity() + 1 : 0);
        for (const auto& change : edit.bookmarkChanges)
            edit.retainedBytes += (change.before ? change.before->label.capacity() + 1 : 0) +
                (change.after ? change.after->label.capacity() + 1 : 0);
        return applyMetadataEdit(std::move(edit), true, false, false);
    } catch (const std::bad_alloc&) {
        return rejectedEdit("The edit was not applied: insufficient memory to prepare it.");
    }
}

DocumentEditResult DocumentContext::applyMetadataEdit(DocumentProjectEdit edit,
    bool forward, bool replay, bool redo) {
    if (edit.retainedBytes > kDocumentHistoryBytes)
        return rejectedEdit("The edit was not applied: its transaction exceeds the 8 MiB history budget.");
    try {
        DocumentEditResult result;
        result.domains = editDomains(edit.kind);
        std::unordered_map<uint64_t, std::string>* text = nullptr;
        std::unordered_map<uint64_t, std::string> preparedText;
        std::vector<PjBookmark> preparedBookmarks;
        if (edit.kind == DocumentEditKind::Comments || edit.kind == DocumentEditKind::Names) {
            text = edit.kind == DocumentEditKind::Comments ? &project_.comments : &project_.names;
            result.addresses.reserve(edit.textChanges.size());
            preparedText.reserve(edit.textChanges.size());
            std::unordered_set<uint64_t> addresses;
            size_t finalSize = text->size(), insertions = 0;
            for (const auto& change : edit.textChanges) {
                if (!addresses.insert(change.address.value()).second)
                    return rejectedEdit("Annotation history contains duplicate addresses.");
                const auto& expected = forward ? change.before : change.after;
                const auto& replacement = forward ? change.after : change.before;
                const auto found = text->find(change.address.value());
                if ((found != text->end()) != expected.has_value() ||
                    (expected && found->second != *expected))
                    return rejectedEdit("Annotation history no longer matches this document.");
                if (replacement) {
                    preparedText.emplace(change.address.value(), *replacement);
                    if (!expected) { ++finalSize; ++insertions; }
                } else if (expected) --finalSize;
                result.addresses.push_back(change.address);
            }
            if (finalSize > kDocumentAnnotationEntries)
                return rejectedEdit("The project annotation entry limit was exceeded.");
            // Reserve buckets before retaining the history entry. Node insertion
            // below then transfers an already allocated string/node; existing
            // unrelated strings and their storage remain untouched.
            if (insertions) text->reserve(text->size() + insertions);
        } else if (edit.kind == DocumentEditKind::Bookmarks) {
            result.addresses.reserve(edit.bookmarkChanges.size());
            result.bookmarkChanges.reserve(edit.bookmarkChanges.size());
            const auto append = [&](const DocumentBookmarkChange& change) {
                const auto& expected = forward ? change.before : change.after;
                const auto& replacement = forward ? change.after : change.before;
                result.bookmarkChanges.push_back({change.index, expected, replacement});
                result.addresses.emplace_back(replacement ? replacement->address : expected->address);
            };
            if (forward) for (const auto& change : edit.bookmarkChanges) append(change);
            else for (auto at = edit.bookmarkChanges.rbegin(); at != edit.bookmarkChanges.rend(); ++at) append(*at);
            size_t finalSize = 0, insertions = 0;
            if (!ValidateDocumentBookmarkChanges(project_.bookmarks, result.bookmarkChanges, finalSize, insertions))
                return rejectedEdit("Bookmark history no longer matches this document.");
            if (finalSize > kDocumentAnnotationEntries)
                return rejectedEdit("The project bookmark entry limit was exceeded.");
            preparedBookmarks.reserve(result.bookmarkChanges.size());
            for (const auto& change : result.bookmarkChanges)
                preparedBookmarks.push_back(change.after ? *change.after : PjBookmark{});
            if (insertions) project_.bookmarks.reserve(project_.bookmarks.size() + insertions);
        } else return rejectedEdit("This history entry requires its typed transaction owner.");

        // All allocation (including map nodes, row labels, capacity and history)
        // precedes semantic publication. Hash/equality for uint64_t, string swap
        // and prepared row moves do not throw or allocate.
        auto& destination = replay && !redo ? projectRedo_ : projectUndo_;
        destination.push_back(std::move(edit));
        if (text) for (const ImageVA address : result.addresses) {
            auto replacement = preparedText.find(address.value());
            if (replacement == preparedText.end()) text->erase(address.value());
            else if (const auto found = text->find(address.value()); found != text->end())
                found->second.swap(replacement->second);
            else text->insert(preparedText.extract(replacement));
        }
        if (!result.bookmarkChanges.empty())
            ApplyPreparedDocumentBookmarkChanges(project_.bookmarks, result.bookmarkChanges, preparedBookmarks);
        if (replay) (redo ? projectRedo_ : projectUndo_).pop_back();
        else projectRedo_.clear();
        markDirty();
        if (!++annotationGeneration_) ++annotationGeneration_;
        trimProjectHistory();
        result.status = DocumentEditStatus::Applied;
        return result;
    } catch (const std::bad_alloc&) {
        return rejectedEdit("The edit was not applied: insufficient memory to prepare it.");
    }
}

DocumentEditResult DocumentContext::replayProjectEdit(const DocumentEditTicket& ticket,
    bool redo) {
    if (!validEditTicket(ticket)) return rejectedEdit("The document or project revision changed before history replay.");
    auto& source = redo ? projectRedo_ : projectUndo_;
    if (source.empty()) { DocumentEditResult result; result.status = DocumentEditStatus::Unchanged; return result; }
    try {
        if (source.back().patchTransaction)
            return commitPatchEdit(preparePatchReplay(redo));
        if (source.back().overrideTransaction)
            return commitOverrideEdit(prepareOverrideReplay(redo));
        if (source.back().semanticTransferTransaction)
            return commitSemanticTransfer(prepareSemanticTransferReplay(redo)).edit;
        if (source.back().analystMetadataTransaction)
            return commitAnalystMetadata(prepareAnalystMetadataReplay(redo));
        if (source.back().breakpointTransaction)
            return commitBreakpointEdit(prepareBreakpointReplay(ticket, redo));
        if (source.back().typesTransaction)
            return commitTypesEdit(prepareTypesReplay(ticket, redo));
        if (source.back().gameMakerTransaction)
            return commitGameMakerEdit(prepareGameMakerReplay(ticket, redo));
        if (source.back().connectionsTransaction)
            return commitConnectionsEdit(prepareConnectionsReplay(ticket, redo));
        if (source.back().metadataTransaction)
            return applyMetadataEdit(source.back(), redo, true, redo);
        return rejectedEdit("History entry has no typed transaction owner.");
    } catch (const std::bad_alloc&) {
        return rejectedEdit("Undo unchanged: insufficient memory to prepare the complete edit.");
    }
}

DocumentSaveTicket DocumentContext::externalSaveTicket() const {
    return {id_, imageGeneration_, revision_, project_.lastCursor, project_.lastCursorValid};
}

PreparedDocumentSave DocumentContext::prepareSaveSnapshot() const noexcept {
    PreparedDocumentSave prepared;
    prepared.ticket_ = externalSaveTicket();
    if (!open()) {
        prepared.error_ = "The document is not available for saving.";
        return prepared;
    }
    if (viewCheckpointPending_) {
        prepared.error_ = "Save the pending listing layout before saving or leaving this document.";
        return prepared;
    }
    try {
        // ProjectState construction can allocate on MSVC, including empty map
        // sentinels. Keep both construction and derivation inside this boundary.
        prepared.snapshot_ = std::make_unique<ProjectState>();
        *prepared.snapshot_ = saveSnapshot();
    } catch (const std::bad_alloc&) {
        prepared.snapshot_.reset();
        prepared.error_ = "Insufficient memory to prepare the project save; changes remain in memory.";
    } catch (...) {
        prepared.snapshot_.reset();
        prepared.error_ = "The project save snapshot could not be prepared; changes remain in memory.";
    }
    return prepared;
}

bool DocumentContext::markViewCheckpointPending(const DocumentEditTicket& ticket) noexcept {
    if (!validEditTicket(ticket)) return false;
    viewCheckpointPending_ = true;
    return true;
}

DocumentViewCheckpointResult DocumentContext::checkpointView(const DocumentEditTicket& ticket,
    ImageVA cursor, bool cursorValid, const ListingLayout* layout) noexcept {
    if (!validEditTicket(ticket))
        return {false, false, "The document or image changed before the view could be saved."};
    try {
        std::vector<PjSectionView> sections;
        bool changed = false;
        if (layout) {
            // Match the persisted schema, including unique (RVA, name) identity.
            // Allocate and validate everything before touching the live project.
            if (layout->sections.size() > 4096)
                return {false, false, "The listing layout exceeds the 4096 saved-section limit."};
            changed = !project_.listingLayoutSaved ||
                project_.peHeaderVisible != layout->peHeaderVisible ||
                project_.peHeaderFolded != layout->peHeaderFolded ||
                project_.listingSections.size() != layout->sections.size();
            for (size_t i = 0; i < layout->sections.size(); ++i) {
                const auto& row = layout->sections[i];
                if (row.name.size() > 256)
                    return {false, false, "A listing section name exceeds the saved 256-byte limit."};
                if (!changed) {
                    const auto& old = project_.listingSections[i];
                    changed = old.rva != row.rva || old.name != row.name ||
                        old.visible != row.visible || old.folded != row.folded;
                }
            }
            // The usual unchanged frame is allocation-free. Changed layouts are
            // bounded; sorting row pointers validates identities without copies.
            if (changed) {
                std::vector<const ListingSectionState*> identities;
                identities.reserve(layout->sections.size());
                for (const auto& row : layout->sections) identities.push_back(&row);
                std::sort(identities.begin(), identities.end(), [](const auto* a, const auto* b) {
                    return a->rva != b->rva ? a->rva < b->rva : a->name < b->name;
                });
                for (size_t i = 1; i < identities.size(); ++i)
                    if (identities[i - 1]->rva == identities[i]->rva &&
                        identities[i - 1]->name == identities[i]->name)
                        return {false, false, "Duplicate listing section identities cannot be saved."};
                sections.reserve(layout->sections.size());
                for (const auto& row : layout->sections)
                    sections.push_back({row.rva, row.name, row.visible, row.folded});
            }
        }
        if (!validEditTicket(ticket))
            return {false, false, "The document changed while its view checkpoint was being prepared."};
        // Publication has no allocations and leaves analyst undo/redo untouched.
        if (changed) {
            project_.listingSections.swap(sections);
            project_.listingLayoutSaved = true;
            project_.peHeaderVisible = layout->peHeaderVisible;
            project_.peHeaderFolded = layout->peHeaderFolded;
            if (!++viewLayoutGeneration_) ++viewLayoutGeneration_;
            markDirty();
        }
        project_.lastCursor = cursor.value();
        project_.lastCursorValid = cursorValid;
        if (layout) viewCheckpointPending_ = false;
        return {true, changed, nullptr};
    } catch (const std::bad_alloc&) {
        return {false, false, "The listing layout remains unsaved: insufficient memory to prepare its checkpoint."};
    } catch (...) {
        return {false, false, "The listing layout remains unsaved: its checkpoint could not be prepared."};
    }
}

void DocumentContext::checkpointNavigationForSave() {
    if (project_.lastCursorValid != savedCursorValid_ ||
        (project_.lastCursorValid && project_.lastCursor != savedCursor_))
        markDirty();
}

bool DocumentContext::acknowledgeExternalSave(
    const DocumentSaveTicket& ticket) {
    if (!open() || ticket.document != id_ ||
        ticket.imageGeneration != imageGeneration_ ||
        ticket.revision > revision_)
        return false;
    // Never move the durable watermark backward if an older completion is
    // observed after a newer one. Newer UI edits remain dirty.
    if (ticket.revision >= savedRevision_) {
        savedCursor_ = ticket.cursor;
        savedCursorValid_ = ticket.cursorValid;
    }
    savedRevision_ = std::max(savedRevision_, ticket.revision);
    saveState_ = dirty() ? DocumentSaveState::Dirty : DocumentSaveState::Clean;
    saveError_.clear();
    return true;
}

bool DocumentContext::rejectExternalSave(const DocumentSaveTicket& ticket,
                                         std::string error) noexcept {
    if (!open() || ticket.document != id_ ||
        ticket.imageGeneration != imageGeneration_ ||
        ticket.revision > revision_ || ticket.revision <= savedRevision_)
        return false;
    saveState_ = DocumentSaveState::Failed;
    try {
        saveError_ = error.empty()
                   ? "Project save failed; changes remain in memory."
                   : std::move(error);
    } catch (...) { saveError_.clear(); }
    return true;
}

bool DocumentContext::flush(std::string* error) {
    if (error) error->clear();
    const auto fail = [&](const char* message) noexcept {
        saveState_ = DocumentSaveState::Failed;
        try { saveError_ = message; } catch (...) { saveError_.clear(); }
        if (error) try { *error = message; } catch (...) { error->clear(); }
        return false;
    };
    if (!open()) {
        const bool closed = lifecycle_ == DocumentLifecycle::Closed;
        if (!closed && error) try { *error = "document is already closing"; } catch (...) {}
        return closed;
    }
    if (viewCheckpointPending_) {
        return fail("Save the pending listing layout before saving or leaving this document.");
    }
    checkpointNavigationForSave();
    if (persistence_ == DocumentInstallPersistence::Ephemeral) {
        // Live mapped images intentionally have no durable sidecar. Treat a
        // transition as acknowledging session-only edits without invoking a
        // store which could create a misleading one-off project.
        savedRevision_ = revision_;
        savedCursor_ = project_.lastCursor;
        savedCursorValid_ = project_.lastCursorValid;
        saveState_ = DocumentSaveState::Clean;
        saveError_.clear();
        return true;
    }
    if (!dirty()) {
        saveState_ = DocumentSaveState::Clean;
        saveError_.clear();
        return true;
    }
    if (!saveCallback_) {
        return fail("No project save store is configured; changes remain in memory.");
    }

    auto prepared = prepareSaveSnapshot();
    if (!prepared.ready()) return fail(prepared.error());
    PublicationClaim claim(publishingProject_);
    return storePreparedSave(prepared, error);
}

bool DocumentContext::storePreparedSave(PreparedDocumentSave& prepared, std::string* error) {
    std::string callbackError;
    bool saved = false;
    saveState_ = DocumentSaveState::Saving;
    try {
        saved = saveCallback_(binary_, prepared.snapshot(), callbackError);
    } catch (const std::exception& e) {
        try { callbackError = e.what(); } catch (...) {}
        saved = false;
    } catch (...) {
        saved = false;
    }
    if (!saved) {
        saveState_ = DocumentSaveState::Failed;
        const char* message = callbackError.empty() ? "Project save failed; changes remain in memory." : callbackError.c_str();
        assignTransitionError(&saveError_, message); assignTransitionError(error, message);
        return false;
    }

    publishSaveDerivedFields(*prepared.snapshot_);
    savedRevision_ = prepared.ticket_.revision;
    savedCursor_ = prepared.ticket_.cursor;
    savedCursorValid_ = prepared.ticket_.cursorValid;
    saveState_ = DocumentSaveState::Clean;
    saveError_.clear();
    return true;
}

bool DocumentContext::installStaged(BinaryFile&& image, ProjectState&& project,
                                    const DecoderConfig& requestedConfig,
                                    std::unique_ptr<IDisassembler> decoder,
                                    DocumentInstallPersistence persistence,
                                    DocumentRuntimeMetadata&& metadata) {
    if (!open() || !image.loaded() || !decoder || !decoder->ready()) return false;
    if (typeDraftPending_) {
        saveError_ = "Save or discard the unsaved Types draft before replacing this image.";
        return false;
    }
    const DecoderConfig config = DecoderConfigForImage(image, requestedConfig);
    if (!flush()) return false;
    retireWorkers();
    binary_ = std::move(image);
    project_ = std::move(project);
    // Saved patch intent starts unapplied on this exact installed image.
    // Session recovery authority is established by the document owner, never
    // by a tab resetting flags on whichever byte revision it happens to see.
    project_.patchRecoveryPending = !project_.patches.empty() || !project_.patchSets.empty();
    project_.patchRecoveryImageRevision = project_.patchRecoveryPending ? binary_.imageRevision() : 0;
    clearProjectHistory();
    if (!++annotationGeneration_) ++annotationGeneration_;
    engine_ = config.engine;
    if (!++overrideGeneration_) ++overrideGeneration_;
    arch_ = config.arch;
    byteOrder_ = config.byteOrder;
    decoderFeatures_ = config.features;
    decoder_ = std::move(decoder);
    metadata_ = std::move(metadata);
    persistence_ = persistence;
    ++imageGeneration_;
    if (!imageGeneration_) ++imageGeneration_;
    revision_ = savedRevision_ = 0;
    savedCursor_ = project_.lastCursor;
    savedCursorValid_ = project_.lastCursorValid;
    saveState_ = DocumentSaveState::Clean;
    saveError_.clear();
    invalidateDerivedState();
    if (persistence_ == DocumentInstallPersistence::RequiresInitialSave)
        markDirty();
    return true;
}

bool DocumentContext::loadFile(const std::string& path, Engine engine, Arch arch) {
    if (!open()) return false;
    BinaryFile staged;
    if (!staged.load(path)) return false;
    DecoderConfig config;
    config.engine = engine;
    config.arch = arch;
    config = DecoderConfigForImage(staged, config);
    std::unique_ptr<IDisassembler> decoder;
    try {
        decoder = makeDecoder(config, staged);
    } catch (...) {
        return false;
    }
    ProjectState project;
    project.hash = staged.contentHash();
    project.binaryPath = staged.path();
    project.arch = ArchName(config.arch);
    project.engine = EngineNameOf(engine);
    const size_t slash = project.binaryPath.find_last_of("/\\");
    project.name = slash == std::string::npos
                 ? project.binaryPath : project.binaryPath.substr(slash + 1);
    return installStaged(std::move(staged), std::move(project), config,
                         std::move(decoder),
                         DocumentInstallPersistence::RequiresInitialSave, {});
}

bool DocumentContext::loadRaw(const std::string& path, uint64_t base,
                              Engine engine, Arch arch, uint64_t entryVA,
                              bool entryExplicit,
                              std::vector<AnalysisLandmark> landmarks) {
    DecoderConfig config;
    config.engine = engine;
    config.arch = arch;
    return loadRaw(path, base, config, entryVA, entryExplicit,
                   std::move(landmarks));
}

bool DocumentContext::loadRaw(const std::string& path, uint64_t base,
                              const DecoderConfig& config, uint64_t entryVA,
                              bool entryExplicit,
                              std::vector<AnalysisLandmark> landmarks) {
    if (!open()) return false;
    BinaryFile staged;
    if (!staged.loadRaw(path, base) ||
        !ArchMappingRangeFits(config.arch, base, staged.bytes().size()))
        return false;
    if (entryExplicit && !staged.setRawEntryPointVA(entryVA)) return false;
    if (!staged.setAnalysisLandmarks(std::move(landmarks))) return false;
    std::unique_ptr<IDisassembler> decoder;
    try {
        decoder = makeDecoder(config, staged);
    } catch (...) {
        return false;
    }
    ProjectState project;
    project.hash = staged.contentHash();
    project.binaryPath = staged.path();
    project.arch = ArchName(config.arch);
    project.engine = EngineNameOf(config.engine);
    project.rawBigEndian = config.byteOrder == ByteOrder::Big;
    storeRawDecoderFeatures(project, config.features);
    const size_t slash = project.binaryPath.find_last_of("/\\");
    project.name = slash == std::string::npos
                 ? project.binaryPath : project.binaryPath.substr(slash + 1);
    return installStaged(std::move(staged), std::move(project), config,
                         std::move(decoder),
                         DocumentInstallPersistence::RequiresInitialSave, {});
}

bool DocumentContext::replaceImage(BinaryFile&& image, ProjectState project,
                                   Engine engine, Arch arch,
                                   DocumentInstallPersistence persistence,
                                   DocumentRuntimeMetadata metadata) {
    DecoderConfig config;
    config.engine = engine;
    config.arch = arch;
    return replaceImage(std::move(image), std::move(project), config,
                        persistence, std::move(metadata));
}

bool DocumentContext::replaceImage(BinaryFile&& image, ProjectState project,
                                   const DecoderConfig& requestedConfig,
                                   DocumentInstallPersistence persistence,
                                   DocumentRuntimeMetadata metadata) {
    if (!open() || !image.loaded()) return false;
    const DecoderConfig config = DecoderConfigForImage(image, requestedConfig);
    const uint64_t imageHash = image.contentHash();
    if (project.hash && project.hash != imageHash) return false;
    project.hash = imageHash;
    project.binaryPath = image.path();
    project.arch = ArchName(config.arch);
    project.engine = EngineNameOf(config.engine);
    if (image.format() == BinFormat::Raw) {
        project.rawBigEndian = config.byteOrder == ByteOrder::Big;
        storeRawDecoderFeatures(project, config.features);
    }
    if (project.name.empty()) {
        const size_t slash = project.binaryPath.find_last_of("/\\");
        project.name = slash == std::string::npos
                     ? project.binaryPath : project.binaryPath.substr(slash + 1);
    }
    std::unique_ptr<IDisassembler> decoder;
    try {
        decoder = makeDecoder(config, image);
    } catch (...) {
        return false;
    }
    if (!decoder || !decoder->ready()) return false;
    return installStaged(std::move(image), std::move(project), config,
                         std::move(decoder), persistence, std::move(metadata));
}

bool DocumentContext::setDecoderConfiguration(Engine engine, Arch arch) {
    DecoderConfig config = decoderConfig();
    config.engine = engine;
    config.arch = arch;
    return setDecoderConfiguration(config);
}

bool DocumentContext::setDecoderConfiguration(const DecoderConfig& requestedConfig) {
    if (!open()) return false;
    const DecoderConfig config = DecoderConfigForImage(binary_, requestedConfig);
    const bool configurationChanged = config != decoderConfig();
    std::unique_ptr<IDisassembler> decoder;
    try {
        decoder = makeDecoder(config, binary_);
    } catch (...) {
        return false;
    }
    if (!decoder || !decoder->ready()) return false;
    retireWorkers();
    engine_ = config.engine;
    arch_ = config.arch;
    byteOrder_ = config.byteOrder;
    decoderFeatures_ = config.features;
    decoder_ = std::move(decoder);
    cache_.clear();
    if (binary_.loaded() && (configurationChanged ||
        project_.arch != ArchName(arch_) || project_.engine != EngineNameOf(engine_))) {
        project_.arch = ArchName(arch_);
        project_.engine = EngineNameOf(engine_);
        if (binary_.format() == BinFormat::Raw) {
            project_.rawBigEndian = byteOrder_ == ByteOrder::Big;
            storeRawDecoderFeatures(project_, decoderFeatures_);
        }
        markDirty();
    }
    return true;
}

size_t DocumentContext::writeImage(uint64_t va, const uint8_t* bytes, size_t size) {
    if (!open() || !bytes || !size || !binary_.loaded()) return 0;
    retireWorkers();
    const size_t written = binary_.writeImage(va, bytes, size);
    if (written) {
        cache_.clear();
        if (!binary_.isMappedImage()) invalidateDebugImageIdentity();
    }
    return written;
}

bool DocumentContext::commitPatchedImage(
    std::vector<uint8_t>&& replacement,
    DocumentLiveImageCommit liveImageCommit) {
    if (!open() || !binary_.loaded()) return false;
    retireWorkers();
    if (!binary_.commitPatchedImage(std::move(replacement))) return false;
    cache_.clear();
    if (!binary_.isMappedImage() ||
        liveImageCommit == DocumentLiveImageCommit::InvalidateMappedIdentity)
        invalidateDebugImageIdentity();
    return true;
}

std::unique_ptr<DocumentContext::PreparedReset> DocumentContext::prepareReset(
    bool closing, std::string* error) noexcept {
    if (!open() || typeDraftPending_ || viewCheckpointPending_) {
        assignTransitionError(error, typeDraftPending_ ? "Save or discard the unsaved Types draft before leaving this document."
            : viewCheckpointPending_ ? "Save the pending listing layout before leaving this document."
            : "Document publication or closing is already in progress.");
        return {};
    }
    try {
        auto prepared = std::make_unique<PreparedReset>();
        prepared->closing = closing;
        prepared->config = decoderConfig();
        prepared->imageGeneration = imageGeneration_;
        prepared->imageRevision = binary_.imageRevision();
        if (!closing) {
            prepared->decoder = makeDecoder(prepared->config, prepared->image);
            if (!prepared->decoder || !prepared->decoder->ready()) {
                assignTransitionError(error, "Decoder factory rejected the empty document."); return {};
            }
        }
        return prepared;
    } catch (...) {
        assignTransitionError(error, "Insufficient resources to prepare the empty document; the document remains open.");
        return {};
    }
}

bool DocumentContext::resetOwnerCurrent(const PreparedReset& prepared) const noexcept {
    return lifecycle_ == DocumentLifecycle::Open && !typeDraftPending_ && !viewCheckpointPending_ &&
        imageGeneration_ == prepared.imageGeneration && binary_.imageRevision() == prepared.imageRevision &&
        decoderConfig() == prepared.config;
}

bool DocumentContext::prepareResetSave(PreparedReset& prepared, std::string* error) {
    if (!open() || !resetOwnerCurrent(prepared)) {
        assignTransitionError(error, "The document changed while its transition was being prepared."); return false;
    }
    checkpointNavigationForSave();
    prepared.savedOwner = externalSaveTicket();
    if (persistence_ == DocumentInstallPersistence::Ephemeral || !dirty()) return true;
    if (!saveCallback_) {
        assignTransitionError(error, "No project save store is configured; changes remain in memory."); return false;
    }
    prepared.save = prepareSaveSnapshot();
    if (!prepared.save.ready()) { assignTransitionError(error, prepared.save.error()); return false; }
    return true;
}

bool DocumentContext::storeResetSave(PreparedReset& prepared, std::string* error) {
    if (prepared.save.ready()) return storePreparedSave(prepared.save, error);
    savedRevision_ = prepared.savedOwner.revision;
    savedCursor_ = prepared.savedOwner.cursor;
    savedCursorValid_ = prepared.savedOwner.cursorValid;
    saveState_ = DocumentSaveState::Clean; saveError_.clear();
    return true;
}

bool DocumentContext::savedResetOwnerCurrent(const PreparedReset& prepared) const noexcept {
    const auto& saved = prepared.savedOwner;
    return resetOwnerCurrent(prepared) && saved.document == id_ && saved.imageGeneration == imageGeneration_ &&
        saved.revision == revision_ && savedRevision_ == revision_ &&
        saved.cursor == project_.lastCursor && saved.cursorValid == project_.lastCursorValid &&
        saveState_ == DocumentSaveState::Clean;
}

void DocumentContext::publishReset(PreparedReset& prepared) noexcept {
    // All allocating empty-state construction precedes saving. These proven
    // no-throw assignments release old members without constructing sentinels.
    binary_ = std::move(prepared.image);
    project_ = std::move(prepared.project);
    metadata_ = std::move(prepared.metadata);
    decoder_ = std::move(prepared.decoder);
    invalidateDerivedState();
    // Publication holds the usual claim, so clear history directly here.
    if (!++historyGeneration_) ++historyGeneration_;
    projectUndo_.clear(); projectRedo_.clear();
    if (!++annotationGeneration_) ++annotationGeneration_;
    if (!++imageGeneration_) ++imageGeneration_;
    persistence_ = DocumentInstallPersistence::DurableSnapshot;
    revision_ = savedRevision_ = 0;
    savedCursor_ = 0; savedCursorValid_ = false;
    saveState_ = DocumentSaveState::Clean; saveError_.clear();
    if (prepared.closing) lifecycle_ = DocumentLifecycle::Closed;
}

bool DocumentContext::clearImage(std::string* error) {
    if (error) error->clear();
    auto prepared = prepareReset(false, error);
    if (!prepared || !prepareResetSave(*prepared, error)) return false;
    PublicationClaim claim(publishingProject_);
    if (!storeResetSave(*prepared, error)) return false;
    if (!savedResetOwnerCurrent(*prepared)) {
        assignTransitionError(error, "The final saved document no longer owns this transition."); return false;
    }
    retireWorkers();
    publishReset(*prepared);
    return true;
}

bool DocumentContext::close(std::string* error) {
    if (error) error->clear();
    if (lifecycle_ == DocumentLifecycle::Closed) return true;
    auto prepared = prepareReset(true, error);
    if (!prepared || !prepareResetSave(*prepared, error)) return false;
    PublicationClaim claim(publishingProject_);
    if (!storeResetSave(*prepared, error)) return false;
    if (!savedResetOwnerCurrent(*prepared)) {
        assignTransitionError(error, "The final saved document no longer owns this transition."); return false;
    }
    lifecycle_ = DocumentLifecycle::Closing;
    quiesceWorkers();
    publishReset(*prepared);
    return true;
}

DocumentManager::DocumentManager(DecoderFactory factory,
                                 DocumentSaveCallback saveCallback)
    : factory_(std::move(factory)), saveCallback_(std::move(saveCallback)) {
    if (!factory_) throw std::invalid_argument("DocumentManager requires a decoder factory");
}

DocumentManager::DocumentManager(LegacyDecoderFactory factory,
                                 DocumentSaveCallback saveCallback)
    : DocumentManager(DecoderFactory(
          [legacy = std::move(factory)](const DecoderConfig& config) {
              return legacy && LegacyDecoderFactoryCanRepresent(config)
                   ? legacy(config.engine, config.arch) : nullptr;
          }), std::move(saveCallback)) {}

DocumentManager::~DocumentManager() {
    // Each child attempts its own final save even if an earlier child fails.
    // Keep this manager's callbacks and decoder factory alive until all child
    // services have joined; never route destruction through reusable clear().
    documents_.clear();
}

bool DocumentManager::prepareAndFlush(DocumentContext& document,
                                      const PrepareTransition& prepare,
                                      std::string* error) {
    if (transitionClaimed_) return rejectTransition("A document collection transition is already in progress.", error);
    lastError_.clear();
    if (prepare) {
        try {
            if (!prepare(document, lastError_)) {
                if (lastError_.empty()) lastError_ = "Document transition was rejected.";
                if (error) *error = lastError_;
                return false;
            }
        } catch (const std::exception& e) {
            lastError_ = e.what();
            if (error) *error = lastError_;
            return false;
        } catch (...) {
            lastError_ = "Document transition callback failed.";
            if (error) *error = lastError_;
            return false;
        }
    }
    if (!document.flush(&lastError_)) {
        if (error) *error = lastError_;
        return false;
    }
    return true;
}

std::optional<DocumentId> DocumentManager::create(std::string title,
                                                  PrepareTransition prepare) {
    if (transitionClaimed_) { rejectTransition("A document collection transition is already in progress."); return std::nullopt; }
    lastError_.clear();
    if (documents_.size() >= kMaxDocuments || nextId_ == 0) {
        lastError_ = "The eight-document limit has been reached.";
        return std::nullopt;
    }
    const DocumentId id{ nextId_ };
    std::unique_ptr<DocumentContext> candidate;
    try {
        candidate = std::make_unique<DocumentContext>(
            id, std::move(title), factory_, Engine::Zydis, Arch::X64,
            saveCallback_);
    } catch (const std::exception& e) {
        lastError_ = e.what();
        return std::nullopt;
    } catch (...) {
        lastError_ = "Document creation failed.";
        return std::nullopt;
    }
    if (DocumentContext* outgoing = active();
        outgoing && !prepareAndFlush(*outgoing, prepare, nullptr))
        return std::nullopt;

    try {
        documents_.push_back(std::move(candidate));
    } catch (const std::exception& error) {
        lastError_ = std::string("Document publication failed: ") + error.what();
        return std::nullopt;
    } catch (...) {
        lastError_ = "Document publication failed.";
        return std::nullopt;
    }
    if (nextId_ == (std::numeric_limits<uint64_t>::max)()) nextId_ = 0;
    else ++nextId_;
    activeId_ = id;
    refreshAnalysisPriorities();
    return id;
}

DocumentContext* DocumentManager::canonicalForHash(uint64_t hash,
                                                   DocumentId except) {
    for (auto& document : documents_) {
        if (document->id() == except || !document->binary().loaded()) continue;
        if (document->binary().contentHash() == hash) return document.get();
    }
    return nullptr;
}

bool DocumentManager::activate(DocumentId id, PrepareTransition prepare,
                               std::string* error) {
    if (transitionClaimed_) return rejectTransition("A document collection transition is already in progress.", error);
    lastError_.clear();
    if (error) error->clear();
    DocumentContext* target = find(id);
    if (!target) {
        lastError_ = "Document no longer exists.";
        if (error) *error = lastError_;
        return false;
    }
    if (activeId_ && *activeId_ == target->id()) return true;
    if (DocumentContext* outgoing = active();
        outgoing && !prepareAndFlush(*outgoing, prepare, error))
        return false;
    id = target->id();
    activeId_ = id;
    refreshAnalysisPriorities();
    return true;
}

bool DocumentManager::rejectTransition(const char* message, std::string* error) noexcept {
    // Copy an existing manager diagnostic outward before touching its owner.
    // This also handles the same string being supplied as both destinations.
    if (message == lastError_.c_str()) {
        assignTransitionError(error, message);
    } else {
        assignTransitionError(&lastError_, message);
        if (error != &lastError_) assignTransitionError(error, message);
    }
    return false;
}

bool DocumentManager::closePreparedDocuments(DocumentContext* const* owners, size_t count,
    const PrepareTransition& prepare, std::string* error) {
    if (transitionClaimed_) return rejectTransition("A document collection transition is already in progress.", error);
    PublicationClaim collection(transitionClaimed_);
    std::unique_ptr<DocumentContext::PreparedReset> prepared[kMaxDocuments];
    for (size_t i = 0; i < count; ++i) {
        if (owners[i]->lifecycle_ == DocumentLifecycle::Closed) continue;
        // UI preparation may resolve an active draft/layout. Allocate empty
        // containers now, but defer those refusal checks until it has run.
        try {
            prepared[i] = std::make_unique<DocumentContext::PreparedReset>();
            prepared[i]->closing = true;
            prepared[i]->config = owners[i]->decoderConfig();
            prepared[i]->imageGeneration = owners[i]->imageGeneration_;
            prepared[i]->imageRevision = owners[i]->binary_.imageRevision();
        } catch (...) { return rejectTransition("Insufficient resources to prepare every document close; all documents remain open.", error); }
    }
    if (prepare) for (size_t i = 0; i < count; ++i) {
        if (!prepared[i] || !activeId_ || owners[i]->id() != *activeId_) continue;
        try {
            if (!prepare(*owners[i], lastError_))
                return rejectTransition(lastError_.empty() ? "Document transition was rejected." : lastError_.c_str(), error);
        } catch (const std::exception& e) { return rejectTransition(e.what(), error); }
        catch (...) { return rejectTransition("Document transition callback failed.", error); }
    }
    for (size_t i = 0; i < count; ++i)
        if (prepared[i] && !owners[i]->prepareResetSave(*prepared[i], &lastError_))
            return rejectTransition(lastError_.c_str(), error);
    // All final snapshots exist before the first store. Claims cover all
    // children, so a later callback cannot edit an earlier saved child.
    struct Claims {
        bool* flags[kMaxDocuments]{}; size_t count = 0;
        ~Claims() { for (size_t i = 0; i < count; ++i) *flags[i] = false; }
    } claims;
    for (size_t i = 0; i < count; ++i) {
        if (!prepared[i]) continue;
        claims.flags[claims.count++] = &owners[i]->publishingProject_;
        owners[i]->publishingProject_ = true;
    }
    for (size_t i = 0; i < count; ++i)
        if (prepared[i] && !owners[i]->storeResetSave(*prepared[i], &lastError_))
            return rejectTransition(lastError_.c_str(), error);
    for (size_t i = 0; i < count; ++i)
        if (prepared[i] && !owners[i]->savedResetOwnerCurrent(*prepared[i]))
            return rejectTransition("A final saved document no longer owns the collection transition; all documents remain open.", error);
    // No save/prepare callback and no allocating close remains beyond here.
    for (size_t i = 0; i < count; ++i) {
        if (!prepared[i]) continue;
        owners[i]->lifecycle_ = DocumentLifecycle::Closing;
        owners[i]->quiesceWorkers();
    }
    for (size_t i = 0; i < count; ++i) if (prepared[i]) owners[i]->publishReset(*prepared[i]);
    lastError_.clear(); if (error) error->clear();
    return true;
}

bool DocumentManager::close(DocumentId id, PrepareTransition prepare, std::string* error) {
    if (transitionClaimed_) return rejectTransition("A document collection transition is already in progress.", error);
    lastError_.clear(); if (error) error->clear();
    auto it = std::find_if(documents_.begin(), documents_.end(),
        [id](const auto& document) { return document->id() == id; });
    if (it == documents_.end()) return rejectTransition("Document no longer exists.", error);
    const size_t index = static_cast<size_t>(it - documents_.begin());
    const bool wasActive = activeId_ && *activeId_ == id;
    DocumentContext* owner = it->get();
    if (!closePreparedDocuments(&owner, 1, prepare, error)) return false;
    documents_.erase(it);
    if (documents_.empty()) activeId_.reset();
    else if (wasActive) activeId_ = documents_[std::min(index, documents_.size() - 1)]->id();
    refreshAnalysisPriorities();
    return true;
}

bool DocumentManager::clear(PrepareTransition prepare, std::string* error) {
    if (transitionClaimed_) return rejectTransition("A document collection transition is already in progress.", error);
    lastError_.clear(); if (error) error->clear();
    DocumentContext* owners[kMaxDocuments]{};
    for (size_t i = 0; i < documents_.size(); ++i) owners[i] = documents_[i].get();
    if (!closePreparedDocuments(owners, documents_.size(), prepare, error)) return false;
    documents_.clear(); activeId_.reset();
    return true;
}

void DocumentManager::setSaveCallback(DocumentSaveCallback callback) {
    if (transitionClaimed_) throw std::logic_error("Document collection publication is in progress.");
    saveCallback_ = std::move(callback);
    for (auto& document : documents_) document->setSaveCallback(saveCallback_);
}

DocumentManager::OpenResult DocumentManager::openStaged(
    std::string title, BinaryFile&& image, ProjectState project,
    Engine engine, Arch arch, DocumentInstallPersistence persistence,
    DocumentRuntimeMetadata metadata,
    PrepareTransition prepare, DocumentOpenReuse reuse) {
    DecoderConfig config;
    config.engine = engine;
    config.arch = arch;
    return openStaged(std::move(title), std::move(image), std::move(project),
                      config, persistence, std::move(metadata),
                      std::move(prepare), reuse);
}

DocumentManager::OpenResult DocumentManager::openStaged(
    std::string title, BinaryFile&& image, ProjectState project,
    const DecoderConfig& decoderConfig,
    DocumentInstallPersistence persistence,
    DocumentRuntimeMetadata metadata,
    PrepareTransition prepare, DocumentOpenReuse reuse) {
    OpenResult result;
    if (transitionClaimed_) {
        result.status = OpenStatus::TransitionBlocked;
        rejectTransition("A document collection transition is already in progress.", &result.error);
        return result;
    }
    lastError_.clear();
    if (!image.loaded()) {
        result.status = OpenStatus::InvalidImage;
        result.error = "The staged image is not loaded.";
        return result;
    }

    const uint64_t hash = image.contentHash();
    if (reuse == DocumentOpenReuse::ReuseContentHash) {
        if (DocumentContext* existing = canonicalForHash(hash)) {
            std::string transitionError;
            if (!activate(existing->id(), std::move(prepare), &transitionError)) {
                result.status = OpenStatus::TransitionBlocked;
                result.error = std::move(transitionError);
                return result;
            }
            result.status = OpenStatus::ActivatedExisting;
            result.id = existing->id();
            return result;
        }
    }
    if (documents_.size() >= kMaxDocuments || nextId_ == 0) {
        result.status = OpenStatus::LimitReached;
        result.error = "The eight-document limit has been reached.";
        return result;
    }

    const DocumentId id{nextId_};
    std::unique_ptr<DocumentContext> candidate;
    try {
        candidate = std::make_unique<DocumentContext>(
            id, std::move(title), factory_, decoderConfig.engine, decoderConfig.arch,
            DocumentSaveCallback{});
    } catch (const std::exception& e) {
        result.status = OpenStatus::DecoderRejected;
        result.error = e.what();
        return result;
    } catch (...) {
        result.status = OpenStatus::DecoderRejected;
        result.error = "Decoder construction failed.";
        return result;
    }
    if (!candidate->replaceImage(std::move(image), std::move(project),
                                 decoderConfig, persistence,
                                 std::move(metadata))) {
        result.status = OpenStatus::DecoderRejected;
        result.error = candidate->saveError().empty()
                     ? "The staged document could not be installed."
                     : candidate->saveError();
        return result;
    }
    std::string transitionError;
    if (DocumentContext* outgoing = active();
        outgoing && !prepareAndFlush(*outgoing, prepare, &transitionError)) {
        result.status = OpenStatus::TransitionBlocked;
        result.error = std::move(transitionError);
        return result;
    }

    // Publish the owner before enabling its durable store. If vector growth or
    // callback copying throws, the still-unpublished dirty candidate has no save
    // callback, so unwinding cannot create a sidecar for a document the user
    // never actually opened.
    try {
        documents_.push_back(std::move(candidate));
    } catch (const std::exception& e) {
        result.status = OpenStatus::DecoderRejected;
        result.error = std::string("Document publication failed: ") + e.what();
        return result;
    } catch (...) {
        result.status = OpenStatus::DecoderRejected;
        result.error = "Document publication failed.";
        return result;
    }
    try {
        documents_.back()->setSaveCallback(saveCallback_);
    } catch (const std::exception& e) {
        // The callback is still empty if its by-value copy failed. Destroying
        // this unpublished owner therefore remains side-effect free.
        documents_.pop_back();
        result.status = OpenStatus::DecoderRejected;
        result.error = std::string("Document save-store setup failed: ") + e.what();
        return result;
    } catch (...) {
        documents_.pop_back();
        result.status = OpenStatus::DecoderRejected;
        result.error = "Document save-store setup failed.";
        return result;
    }

    if (nextId_ == (std::numeric_limits<uint64_t>::max)()) nextId_ = 0;
    else ++nextId_;
    activeId_ = id;
    refreshAnalysisPriorities();
    result.status = OpenStatus::Created;
    result.id = id;
    return result;
}

void DocumentManager::refreshAnalysisPriorities() {
    for (auto& document : documents_)
        document->analysis().setActiveDocument(activeId_ && document->id() == *activeId_);
}

DocumentContext* DocumentManager::find(DocumentId id) {
    auto it = std::find_if(documents_.begin(), documents_.end(),
                           [id](const auto& document) { return document->id() == id; });
    return it == documents_.end() ? nullptr : it->get();
}

const DocumentContext* DocumentManager::find(DocumentId id) const {
    auto it = std::find_if(documents_.begin(), documents_.end(),
                           [id](const auto& document) { return document->id() == id; });
    return it == documents_.end() ? nullptr : it->get();
}

DocumentContext* DocumentManager::active() {
    return activeId_ ? find(*activeId_) : nullptr;
}

const DocumentContext* DocumentManager::active() const {
    return activeId_ ? find(*activeId_) : nullptr;
}

DocumentContext* DocumentManager::at(size_t index) {
    return index < documents_.size() ? documents_[index].get() : nullptr;
}

const DocumentContext* DocumentManager::at(size_t index) const {
    return index < documents_.size() ? documents_[index].get() : nullptr;
}

} // namespace ds
