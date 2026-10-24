#pragma once
#include "DebuggerCommands.h"
#include "DocumentPatch.h"

namespace ds {
class Debugger;
class DocumentContext;

// One prepared FILE edit and one exact-pause native transaction. The document
// owner polls this object; no callback, document pointer or UI acknowledgement
// escapes an inline decision claim. Destruction requests native retirement;
// retained native repair belongs to Debugger independently of this lifetime.
class LivePatchWorkflow {
public:
    LivePatchWorkflow(Debugger& debugger, DocumentId document, PreparedDocumentPatch&& file,
                      DebugMemoryWriteRequest&& request, bool preserveMappedIdentity = true) noexcept;
    ~LivePatchWorkflow();
    LivePatchWorkflow(const LivePatchWorkflow&) = delete;
    LivePatchWorkflow& operator=(const LivePatchWorkflow&) = delete;
    LivePatchWorkflow(LivePatchWorkflow&&) = delete;
    LivePatchWorkflow& operator=(LivePatchWorkflow&&) = delete;

    DebugAdmission start();
    void poll(DocumentContext* currentDocument);
    void retire();
    DebugCommandId command() const noexcept { return admission_.id; }
    DocumentId document() const noexcept { return document_; }
    bool retired() const noexcept { return retired_; }
    bool filePublished() const noexcept { return fileAttempt_ == DocumentPatchCommitAttempt::Applied || fileAttempt_ == DocumentPatchCommitAttempt::Unchanged; }
    const DocumentEditResult& fileResult() const noexcept { return fileResult_; }
    const DebugCommandObservation& receipt() const noexcept { return receipt_; }
    DebugCommandError decisionError() const noexcept { return decisionError_; }

private:
    Debugger& debugger_;
    DocumentId document_;
    PreparedDocumentPatch file_;
    DebugMemoryWriteRequest request_;
    DebugAdmission admission_;
    DebugCommandObservation receipt_;
    DocumentEditResult fileResult_;
    DocumentPatchCommitAttempt fileAttempt_ = DocumentPatchCommitAttempt::NotPrepared;
    DebugCommandError decisionError_ = DebugCommandError::None;
    bool started_ = false, retired_ = false, decisionAttempted_ = false;
    bool preserveMappedIdentity_ = true;
};
} // namespace ds
