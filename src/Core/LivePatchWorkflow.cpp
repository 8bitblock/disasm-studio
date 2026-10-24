#include "LivePatchWorkflow.h"
#include "Debugger.h"
#include "DocumentContext.h"

namespace ds {
LivePatchWorkflow::LivePatchWorkflow(Debugger& debugger, DocumentId document,
    PreparedDocumentPatch&& file, DebugMemoryWriteRequest&& request, bool preserveMappedIdentity) noexcept
    : debugger_(debugger), document_(document), file_(std::move(file)), request_(std::move(request)),
      preserveMappedIdentity_(preserveMappedIdentity) {}

LivePatchWorkflow::~LivePatchWorkflow() { retire(); }

DebugAdmission LivePatchWorkflow::start() {
    if (started_ || retired_ || !document_ || !file_.ready() ||
        request_.policy != DebugMemoryWritePolicy::Provisional || !DebugMemoryPause(request_.authority).valid())
        return {0,DebugCommandError::InvalidArgument};
    started_ = true;
    admission_ = debugger_.submit(std::move(request_));
    if (admission_) receipt_ = debugger_.observe(admission_.id);
    return admission_;
}

void LivePatchWorkflow::retire() {
    retired_ = true;
    if (admission_ && !receipt_.terminal()) (void)debugger_.cancel(admission_.id);
}

void LivePatchWorkflow::poll(DocumentContext* currentDocument) {
    if (!admission_ || receipt_.terminal()) return;
    if (!currentDocument || currentDocument->id() != document_) retire();
    receipt_ = debugger_.observe(admission_.id);
    if (retired_ || decisionAttempted_ || receipt_.phase != DebugCommandPhase::AwaitingDecision) return;
    decisionAttempted_ = true;
    struct Publication { LivePatchWorkflow& owner; DocumentContext& document; } publication{*this,*currentDocument};
    decisionError_ = debugger_.publishMemoryDecision(admission_.id,[](void* context) noexcept {
        auto& publication = *static_cast<Publication*>(context);
        auto& owner = publication.owner;
        // tryCommit checks the original exact image/project ticket without
        // allocating. A newer FILE edit refuses publication and rolls LIVE back.
        owner.fileAttempt_ = publication.document.tryCommitPatchEdit(std::move(owner.file_),owner.fileResult_,
            owner.preserveMappedIdentity_ ? DocumentLiveImageCommit::PreserveVerifiedIdentity : DocumentLiveImageCommit::InvalidateMappedIdentity);
        return owner.filePublished();
    },&publication);
    receipt_ = debugger_.observe(admission_.id);
}
} // namespace ds
