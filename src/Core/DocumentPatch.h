#pragma once
#include "DocumentEdit.h"
#include <memory>

namespace ds {

struct UpsertDocumentPatch { ImageVA address; uint64_t setId = 0; std::vector<uint8_t> bytes; };
struct RemoveDocumentPatch { size_t index = 0; };
struct CreateDocumentPatchSet { std::string name; bool enabled = true; };
struct RenameDocumentPatchSet { uint64_t id = 0; std::string name; };
struct EnableDocumentPatchSet { uint64_t id = 0; bool enabled = true; };
struct DeleteEmptyDocumentPatchSet { uint64_t id = 0; };
struct ReassignDocumentPatchSet { uint64_t id = 0, destination = 0; };
struct RemoveDocumentPatchSetMembers { uint64_t id = 0; };
struct BatchDocumentPatches {
    std::vector<UpsertDocumentPatch> writes;
    // Hot-patch persistence has canonical SITE then CAVE order independently
    // of the debugger's safe CAVE then SITE write order.
    bool appendAffectedInOrder = false;
    std::optional<PjHotPatch> source;
};
// Atomically replaces an entire file-backed byte span [address, address + bytes.size())
// within `setId`, consolidating or trimming any existing overlapping patches in the same
// patch set while preserving true pristine original bytes and full undo/redo history.
struct ReplaceSpanDocumentPatch {
    ImageVA address;
    uint64_t setId = 0;
    std::vector<uint8_t> bytes;
};
using DocumentPatchCommand = std::variant<UpsertDocumentPatch, RemoveDocumentPatch,
    CreateDocumentPatchSet, RenameDocumentPatchSet, EnableDocumentPatchSet,
    DeleteEmptyDocumentPatchSet, ReassignDocumentPatchSet, RemoveDocumentPatchSetMembers,
    BatchDocumentPatches, ReplaceSpanDocumentPatch>;

class DocumentContext;
// The native provisional-write decision cannot allocate an error string after
// target mutation. Format a refused attempt only after releasing that decision.
enum class DocumentPatchCommitAttempt { Applied, Unchanged, NotPrepared, Stale };
struct RetrySavedDocumentPatches {};
struct ForgetSavedDocumentPatch { size_t index = 0; };
using DocumentPatchRecoveryCommand = std::variant<RetrySavedDocumentPatches, ForgetSavedDocumentPatch>;
enum class DocumentPatchRecoveryStatus { Recovered, Pending, Rejected };
struct DocumentPatchRecoveryResult {
    DocumentPatchRecoveryStatus status = DocumentPatchRecoveryStatus::Rejected;
    bool recordsChanged = false;
    bool imageChanged = false;
    bool historyBarrier = false;
    std::string error;
    std::shared_ptr<const PatchSetImageResult> selection;
    bool recovered() const { return status == DocumentPatchRecoveryStatus::Recovered; }
    bool accepted() const { return status != DocumentPatchRecoveryStatus::Rejected; }
};
// Recovery owns unapplied saved intent, not an ordinary FILE undo snapshot.
// A prepared Pending result may still commit an explicit forget operation.
class PreparedDocumentPatchRecovery {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentPatchRecoveryResult result_;
public:
    PreparedDocumentPatchRecovery();
    ~PreparedDocumentPatchRecovery();
    PreparedDocumentPatchRecovery(PreparedDocumentPatchRecovery&&) noexcept;
    PreparedDocumentPatchRecovery& operator=(PreparedDocumentPatchRecovery&&) noexcept;
    PreparedDocumentPatchRecovery(const PreparedDocumentPatchRecovery&) = delete;
    PreparedDocumentPatchRecovery& operator=(const PreparedDocumentPatchRecovery&) = delete;
    const DocumentPatchRecoveryResult& preview() const { return result_; }
    bool ready() const { return state_ != nullptr && result_.accepted(); }
};

class PreparedDocumentPatch {
    friend class DocumentContext;
    struct State;
    std::unique_ptr<State> state_;
    DocumentEditResult result_;
public:
    PreparedDocumentPatch();
    ~PreparedDocumentPatch();
    PreparedDocumentPatch(PreparedDocumentPatch&&) noexcept;
    PreparedDocumentPatch& operator=(PreparedDocumentPatch&&) noexcept;
    PreparedDocumentPatch(const PreparedDocumentPatch&) = delete;
    PreparedDocumentPatch& operator=(const PreparedDocumentPatch&) = delete;
    // Applied here describes the prepared change, not a published edit.
    const DocumentEditResult& preview() const { return result_; }
    bool ready() const { return state_ != nullptr && result_.accepted(); }
};
} // namespace ds
