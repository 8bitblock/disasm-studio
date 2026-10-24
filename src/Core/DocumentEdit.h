#pragma once

#include "DocumentNavigation.h"
#include "Project.h"
#include <cstddef>
#include <optional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace ds {

struct PatchSetImageResult;

struct DocumentEditTicket {
    DocumentId document;
    uint64_t imageGeneration = 0;
    uint64_t revision = 0;
    uint64_t imageRevision = 0;
    // Clearing transient history retires prepared replay/coalescing without
    // dirtying persisted document contents or advancing their revision.
    uint64_t historyGeneration = 0;
};

struct SetDocumentComment { ImageVA address; std::string text; };
struct SetDocumentName { ImageVA address; std::string text; };
struct AddDocumentBookmarks { std::vector<PjBookmark> bookmarks; };
struct SetDocumentBookmarkLabel { size_t index = 0; std::string label; };
struct RemoveDocumentBookmark { size_t index = 0; };
using DocumentEditCommand = std::variant<SetDocumentComment, SetDocumentName,
    AddDocumentBookmarks, SetDocumentBookmarkLabel, RemoveDocumentBookmark>;

enum class DocumentEditKind { Comments, Names, Bookmarks, Overrides, Annotations, Patches, AnalystMetadata, Breakpoints, Types, GameMaker, Connections };
enum DocumentEditDomain : uint32_t {
    DocumentComments = 1, DocumentNames = 2, DocumentBookmarks = 4,
    DocumentOverrides = 8, DocumentPatches = 16, DocumentAlgorithmLabels = 32, DocumentNotes = 64, DocumentWatches = 128, DocumentBreakpoints = 256, DocumentTypes = 512, DocumentValueAnnotations = 1024, DocumentSyntheses = 2048, DocumentGmlBreakpoints = 8192, DocumentGmlWatches = 16384, DocumentConnections = 4096, DocumentInvestigations = 32768
};
enum class DocumentEditStatus { Applied, Unchanged, Rejected };
// Metadata history keeps changed values, not a copy of every annotation on
// every keystroke. Bookmark indices are protected by the edit revision and by
// exact before/after values during replay; duplicate addresses remain legal.
struct DocumentTextChange {
    ImageVA address;
    std::optional<std::string> before, after;
};
struct DocumentBookmarkChange {
    size_t index = 0;
    std::optional<PjBookmark> before, after;
};
struct DocumentBreakpointIntent {
    bool enabled = true;
    std::string condition;
    uint32_t everyN = 0;
    bool operator==(const DocumentBreakpointIntent&) const = default;
};
struct DocumentBreakpointChange {
    ImageVA address;
    size_t beforeIndex = 0, afterIndex = 0;
    std::optional<DocumentBreakpointIntent> before, after;
};
template<class Row> struct DocumentOverrideChange {
    size_t beforeIndex = 0, afterIndex = 0;
    std::optional<Row> before, after;
};
struct DocumentEditResult {
    DocumentEditStatus status = DocumentEditStatus::Rejected;
    uint32_t domains = 0;
    std::vector<ImageVA> addresses;
    // Actual replay direction, so a current read mirror applies only the rows
    // that changed instead of copying all retained bookmark labels.
    std::vector<DocumentBookmarkChange> bookmarkChanges;
    std::vector<DocumentBreakpointChange> breakpointChanges;
    std::string error;
    std::shared_ptr<const PatchSetImageResult> patchTransition;
    bool historyBarrier = false;
    uint64_t createdPatchSetId = 0;
    bool applied() const { return status == DocumentEditStatus::Applied; }
    bool accepted() const { return status != DocumentEditStatus::Rejected; }
};

// Commands produce a single row edit, a batch append or its reversed tail
// removal. Validate that exact shape without copying the unaffected rows.
template<class Bookmark>
bool ValidateDocumentBookmarkChanges(const std::vector<Bookmark>& values,
    const std::vector<DocumentBookmarkChange>& changes, size_t& finalSize, size_t& insertions) {
    finalSize = values.size(); insertions = 0;
    for (const auto& change : changes) {
        if (!change.before && !change.after) return false;
        if (changes.size() > 1) {
            if (change.before && change.after) return false;
            if (change.before.has_value() != changes.front().before.has_value()) return false;
            if (!change.before && change.index != finalSize) return false;
            if (change.before && (!finalSize || change.index != finalSize - 1)) return false;
        }
        if (change.before) {
            if (change.index >= values.size() || change.index >= finalSize ||
                values[change.index].address != change.before->address ||
                values[change.index].label != change.before->label) return false;
            if (!change.after) --finalSize;
        } else {
            if (change.index > finalSize) return false;
            ++finalSize; ++insertions;
        }
    }
    return true;
}

// The caller reserves capacity and constructs replacement strings before its
// commit boundary. Moving/swapping these standard-allocator rows cannot throw.
template<class Bookmark>
void ApplyPreparedDocumentBookmarkChanges(std::vector<Bookmark>& values,
    const std::vector<DocumentBookmarkChange>& changes, std::vector<Bookmark>& prepared) noexcept {
    static_assert(std::is_nothrow_move_constructible_v<Bookmark> &&
                  std::is_nothrow_move_assignable_v<Bookmark> && std::is_nothrow_swappable_v<Bookmark>);
    for (size_t i = 0; i < changes.size(); ++i) {
        const auto& change = changes[i];
        if (!change.before) values.insert(values.begin() + change.index, std::move(prepared[i]));
        else if (!change.after) values.erase(values.begin() + change.index);
        else std::swap(values[change.index], prepared[i]);
    }
}
struct DocumentProjectEdit {
    DocumentEditKind kind = DocumentEditKind::Comments;
    std::string label;
    size_t retainedBytes = 0;
    bool metadataTransaction = false;
    bool patchTransaction = false;
    bool overrideTransaction = false;
    bool semanticTransferTransaction = false;
    bool analystMetadataTransaction = false;
    bool breakpointTransaction = false;
    bool typesTransaction = false;
    bool connectionsTransaction = false;
    struct ConnectionChange {
        size_t beforeSize = 0;
        std::vector<ConnectionEnvelope> removedPrefix;
        std::optional<ConnectionEnvelope> appended;
    };
    std::optional<ConnectionChange> connectionChange;
    bool gameMakerTransaction = false;
    std::vector<DocumentOverrideChange<GmlSavedBreakpoint>> gmlBreakpointChanges;
    std::vector<DocumentOverrideChange<GmlSavedWatch>> gmlWatchChanges;
    std::vector<DocumentOverrideChange<TypeDefinition>> typeChanges;
    std::vector<DocumentOverrideChange<TypeApplication>> typeApplicationChanges;
    std::vector<DocumentOverrideChange<TypeBinding>> typeBindingChanges;
    std::vector<DocumentOverrideChange<TypeFunctionApplication>> typeFunctionChanges;
    std::vector<DocumentOverrideChange<TypeVariableAnnotation>> typeVariableChanges;
    std::vector<DocumentBreakpointChange> breakpointChanges;
    std::vector<DocumentTextChange> algorithmLabelChanges;
    struct NotesChange { std::string before, after; };
    std::optional<NotesChange> notesChange;
    struct WatchChange { size_t index = 0; std::optional<std::string> before, after; };
    std::vector<WatchChange> watchChanges;
    struct ValueAnnotationChange { size_t index = 0; std::optional<ValueAnnotation> before, after; };
    std::optional<ValueAnnotationChange> valueAnnotationChange;
    struct SynthesisChange { size_t index = 0; std::optional<PjSynthesis> before, after; };
    std::optional<SynthesisChange> synthesisChange;
    struct NotebookChange { size_t index = 0; std::optional<NotebookEntry> before, after; };
    std::optional<NotebookChange> notebookChange;
    uint64_t notesGroup = 0, notesGroupRevision = 0;
    std::vector<DocumentTextChange> nameChanges, commentChanges;
    std::vector<DocumentOverrideChange<PjBookmark>> transferBookmarkChanges;
    std::vector<DocumentOverrideChange<PjFunctionOverride>> functionChanges;
    std::vector<DocumentOverrideChange<PjDataOverride>> dataChanges;
    struct PatchChange { size_t index = 0; std::optional<PjPatch> before, after; };
    struct PatchSetChange { size_t index = 0; std::optional<PjPatchSet> before, after; };
    struct HotPatchChange { size_t index = 0; std::optional<PjHotPatch> before, after; };
    std::vector<PatchChange> patchChanges;
    std::vector<PatchSetChange> patchSetChanges;
    std::vector<HotPatchChange> hotPatchChanges;
    std::vector<DocumentTextChange> textChanges;
    std::vector<DocumentBookmarkChange> bookmarkChanges;
};

inline constexpr size_t kDocumentHistoryBytes = 8u * 1024u * 1024u;
inline constexpr size_t kDocumentHistoryEntries = 128;
inline constexpr size_t kDocumentAnnotationEntries = 65'536;
inline constexpr size_t kDocumentNameBytes = 4096;
inline constexpr size_t kDocumentCommentBytes = 64u * 1024u;
inline constexpr size_t kDocumentBookmarkLabelBytes = 4096;

} // namespace ds
