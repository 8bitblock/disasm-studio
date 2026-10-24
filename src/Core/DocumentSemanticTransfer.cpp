#include "DocumentContext.h"
#include "DocumentEditPreparation.h"
#include <map>
#include <stdexcept>

namespace ds {
using namespace document_edit_detail;

SemanticTransferImageSnapshot DocumentContext::captureSemanticTransferImage() const {
    SemanticTransferImageSnapshot result;
    if (!open() || !binary_.loaded() || binary_.isMappedImage()) return result;
    result.ticket_ = editTicket(); result.decoder_ = decoderConfig(); result.image_ = binary_.snapshot();
    return result;
}
void SemanticTransferSource::install(SemanticImage left, SemanticImage right,
    std::vector<MetadataTransferProposal> proposals,
    SemanticTransferImageSnapshot leftImage, SemanticTransferImageSnapshot rightImage) {
    auto next = std::make_shared<SemanticTransferTicket::Evidence>();
    next->left = std::make_shared<const SemanticImage>(std::move(left));
    next->right = std::make_shared<const SemanticImage>(std::move(right));
    next->leftImage = std::move(leftImage); next->rightImage = std::move(rightImage);
    next->proposals = std::move(proposals);
    retire(); evidence_ = std::move(next);
}
void SemanticTransferSource::retire() noexcept {
    if (evidence_) evidence_->current.store(false, std::memory_order_release);
    evidence_.reset();
}
SemanticTransferTicket SemanticTransferSource::ticket(MetadataTransferDirection direction) const noexcept {
    SemanticTransferTicket result; result.evidence_ = evidence_; result.direction_ = direction; return result;
}
const std::vector<MetadataTransferProposal>& SemanticTransferSource::proposals() const noexcept {
    static const std::vector<MetadataTransferProposal> empty;
    return evidence_ ? evidence_->proposals : empty;
}

namespace {
constexpr size_t transferWorkBudget = 1u << 20;
constexpr size_t transferSelectionLimit = 65'536;
bool sourceTextMatches(const std::string& source, const std::string& proposal) {
    // SemanticDiff explicitly limits displayed/transferred metadata to 4096
    // bytes. Compare that exact displayed value, not an invented source value.
    return proposal.size() == std::min<size_t>(source.size(), 4096) &&
        std::equal(proposal.begin(), proposal.end(), source.begin());
}

} // namespace

struct PreparedDocumentSemanticTransfer::State {
    DocumentEditTicket ticket;
    SemanticTransferTicket source;
    std::string staleError = "The document or source comparison changed after transfer preparation.";
    PreparedText names, comments;
    PreparedRows<PjFunctionOverride> functions;
    PreparedRows<PjBookmark> bookmarks;
    std::list<DocumentProjectEdit> history;
    bool replay = false, redo = false, barrier = false;
    bool prepare(const ProjectState& project, const DocumentProjectEdit& edit,
        bool forward, DocumentEditResult& result) {
        if (!names.prepare(project.names, edit.nameChanges, forward, kDocumentNameBytes) ||
            !comments.prepare(project.comments, edit.commentChanges, forward, kDocumentCommentBytes) ||
            !functions.prepare(project.functionOverrides, edit.functionChanges, forward) ||
            !bookmarks.prepare(project.bookmarks, edit.transferBookmarkChanges, forward)) return false;
        if (functions.changed) {
            std::unordered_set<uint64_t> seen;
            for (size_t i = 0; i < functions.rows.size(); ++i) {
                const auto& row = functions.get(i, project.functionOverrides);
                if (!valid(row) || !seen.insert(row.address).second) return false;
            }
        }
        result.domains = (names.changed ? DocumentNames : 0) | (comments.changed ? DocumentComments : 0) |
            (functions.changed ? DocumentOverrides : 0) | (bookmarks.changed ? DocumentBookmarks : 0);
        result.addresses.reserve(edit.nameChanges.size() + edit.commentChanges.size());
        for (const auto& row : edit.nameChanges) result.addresses.push_back(row.address);
        for (const auto& row : edit.commentChanges) result.addresses.push_back(row.address);
        std::sort(result.addresses.begin(), result.addresses.end(), [](ImageVA a, ImageVA b) { return a.value() < b.value(); });
        result.addresses.erase(std::unique(result.addresses.begin(), result.addresses.end()), result.addresses.end());
        result.bookmarkChanges.reserve(edit.transferBookmarkChanges.size());
        const auto append = [&](const auto& change) {
            // Transfer creates append-only bookmark changes; reversal removes
            // those same tail indices in reverse order.
            result.bookmarkChanges.push_back({change.afterIndex,
                forward ? change.before : change.after, forward ? change.after : change.before});
        };
        if (forward) for (const auto& change : edit.transferBookmarkChanges) append(change);
        else for (auto at = edit.transferBookmarkChanges.rbegin(); at != edit.transferBookmarkChanges.rend(); ++at) append(*at);
        return true;
    }
};
PreparedDocumentSemanticTransfer::PreparedDocumentSemanticTransfer() = default;
PreparedDocumentSemanticTransfer::~PreparedDocumentSemanticTransfer() = default;
PreparedDocumentSemanticTransfer::PreparedDocumentSemanticTransfer(PreparedDocumentSemanticTransfer&&) noexcept = default;
PreparedDocumentSemanticTransfer& PreparedDocumentSemanticTransfer::operator=(PreparedDocumentSemanticTransfer&&) noexcept = default;

PreparedDocumentSemanticTransfer DocumentContext::prepareSemanticTransfer(const DocumentEditTicket& ticket,
    const DocumentSemanticTransferSelection& selection, std::string label) {
    PreparedDocumentSemanticTransfer prepared;
    try {
        if (!validEditTicket(ticket)) throw std::invalid_argument("The target document or edit revision changed; select the proposals again.");
        if (!selection.source.current()) throw std::invalid_argument("The source comparison was retired; select proposals from the current comparison.");
        if (!selection.source.matchesTarget(ticket, decoderConfig()))
            throw std::invalid_argument("The comparison does not own this document image, mapping and decoder; recompute with the target active.");
        if (binary_.isMappedImage()) throw std::invalid_argument("Metadata can only be transferred into an open static binary project.");
        const auto& evidence = *selection.source.evidence_;
        const bool right = selection.source.direction_ == MetadataTransferDirection::LeftToRight;
        if (!right && selection.source.direction_ != MetadataTransferDirection::RightToLeft)
            throw std::invalid_argument("The transfer direction is invalid.");
        const auto& source = right ? evidence.left : evidence.right;
        const auto& target = right ? evidence.right : evidence.left;
        if (!source || !target || !source->contentIdentity || !target->contentIdentity ||
            target->contentIdentity != binary_.contentHash() || project_.hash != target->contentIdentity || target->arch != arch_)
            throw std::invalid_argument("The comparison target is not this exact static document image and decoder.");
        if (selection.indices.size() > transferSelectionLimit || evidence.proposals.size() > 200'000 ||
            source->functions.size() > 100'000 || target->functions.size() > 100'000)
            throw std::invalid_argument("The transfer exceeds the preparation work limit; select fewer proposals.");
        std::unordered_set<size_t> selected;
        for (const auto index : selection.indices) {
            if (index >= evidence.proposals.size() || !selected.insert(index).second ||
                evidence.proposals[index].direction != selection.source.direction_)
                throw std::invalid_argument("The selection no longer belongs to its exact comparison target side.");
        }
        size_t remaining = transferWorkBudget, remainingText = 16u * 1024u * 1024u;
        const auto charge = [&](size_t work) {
            if (work > remaining) throw std::invalid_argument("The transfer exceeds the preparation work limit; select fewer proposals.");
            remaining -= work;
        };
        charge(source->functions.size() + target->functions.size() + selection.indices.size());
        std::unordered_map<uint64_t, const SemanticFunction*> sourceFunctions, targetFunctions;
        for (const auto& row : source->functions) if (!sourceFunctions.emplace(row.address, &row).second)
            throw std::invalid_argument("Source comparison contains ambiguous function addresses.");
        for (const auto& row : target->functions) if (!targetFunctions.emplace(row.address, &row).second)
            throw std::invalid_argument("Target comparison contains ambiguous function addresses.");
        // Reject repeated metadata scans before building any edit/result rows.
        for (const auto index : selection.indices) {
            const auto& proposal = evidence.proposals[index];
            if (proposal.value.size() > remainingText) throw std::invalid_argument("The transfer exceeds the text preparation work limit; select fewer proposals.");
            remainingText -= proposal.value.size();
            const auto found = sourceFunctions.find(proposal.sourceFunction);
            if (found != sourceFunctions.end()) {
                if (proposal.kind == MetadataTransferKind::Comment) charge(found->second->comments.size());
                if (proposal.kind == MetadataTransferKind::Bookmark) charge(found->second->bookmarkInstructions.size());
            }
        }
        prepared.state_ = std::make_unique<PreparedDocumentSemanticTransfer::State>();
        auto& state = *prepared.state_; state.ticket = ticket; state.source = selection.source;
        auto functions = initial(project_.functionOverrides);
        auto bookmarks = initial(project_.bookmarks);
        if (functions.size() > rowLimit || bookmarks.size() > rowLimit)
            throw std::invalid_argument("Existing project metadata exceeds its row limit.");
        std::unordered_map<uint64_t, size_t> functionRows;
        for (size_t i = 0; i < project_.functionOverrides.size(); ++i)
            if (!functionRows.emplace(project_.functionOverrides[i].address, i).second)
                throw std::invalid_argument("Existing function overrides contain duplicate addresses.");
        std::unordered_set<uint64_t> bookmarkAddresses;
        for (const auto& row : project_.bookmarks) bookmarkAddresses.insert(row.address);
        std::map<uint64_t, std::string> names, comments;
        size_t nameCount = project_.names.size(), commentCount = project_.comments.size();
        prepared.result_.rows.reserve(selection.indices.size());
        // Proposal order, rather than checkbox click order, decides conflicts.
        std::vector<size_t> ordered(selection.indices); std::sort(ordered.begin(), ordered.end());
        for (const auto index : ordered) {
            const auto& proposal = evidence.proposals[index];
            SemanticTransferApplyResult result;
            const auto reject = [&](SemanticTransferStatus status, const char* message) { result.status = status; result.message = message; };
            const auto from = sourceFunctions.find(proposal.sourceFunction), to = targetFunctions.find(proposal.targetFunction);
            if (from == sourceFunctions.end() || to == targetFunctions.end()) reject(SemanticTransferStatus::InvalidProposal, "source or target function is absent from the immutable comparison");
            else {
                const bool instruction = proposal.kind == MetadataTransferKind::Comment || proposal.kind == MetadataTransferKind::Bookmark;
                bool sourceValid = proposal.requiresExplicitSelection;
                if (instruction) sourceValid &= proposal.sourceInstructionValid && proposal.targetInstructionValid &&
                    proposal.sourceInstructionIndex < from->second->instructions.size() && proposal.targetInstructionIndex < to->second->instructions.size();
                if (proposal.kind == MetadataTransferKind::Name) sourceValid &= from->second->nameTransferable && sourceTextMatches(from->second->name, proposal.value);
                else if (proposal.kind == MetadataTransferKind::Prototype) sourceValid &= sourceTextMatches(from->second->prototype, proposal.value);
                else if (proposal.kind == MetadataTransferKind::Comment) sourceValid &= std::any_of(from->second->comments.begin(), from->second->comments.end(), [&](const auto& row) {
                    return row.instructionIndex == proposal.sourceInstructionIndex && sourceTextMatches(row.text, proposal.value);
                });
                else if (proposal.kind == MetadataTransferKind::Bookmark) sourceValid &= std::find(from->second->bookmarkInstructions.begin(), from->second->bookmarkInstructions.end(), proposal.sourceInstructionIndex) != from->second->bookmarkInstructions.end();
                else sourceValid = false;
                if (!sourceValid || (proposal.kind != MetadataTransferKind::Bookmark && proposal.value.empty()))
                    reject(SemanticTransferStatus::InvalidProposal, "proposal does not match its retained source metadata and instruction mapping");
                else {
                    const uint64_t address = instruction ? to->second->instructions[proposal.targetInstructionIndex].address : to->second->address;
                    result.targetAddressValid = true; result.targetAddress = address;
                    uint64_t offset = 0;
                    if (!binary_.vaToOffset(address, offset)) reject(SemanticTransferStatus::UnmappedTarget, "target address is not mapped by this document");
                    else if (proposal.kind == MetadataTransferKind::Name || proposal.kind == MetadataTransferKind::Comment) {
                        const bool name = proposal.kind == MetadataTransferKind::Name;
                        auto& updates = name ? names : comments;
                        const auto& original = name ? project_.names : project_.comments;
                        const auto pending = updates.find(address);
                        const auto old = original.find(address);
                        const std::string* value = pending != updates.end() ? &pending->second : old == original.end() ? nullptr : &old->second;
                        auto& finalCount = name ? nameCount : commentCount;
                        if (proposal.value.size() > (name ? kDocumentNameBytes : kDocumentCommentBytes)) reject(SemanticTransferStatus::InvalidProposal, "metadata text exceeds the project limit");
                        else if (value && *value == proposal.value) reject(SemanticTransferStatus::Unchanged, name ? "name already matches" : "comment already matches");
                        else if (!value && finalCount >= kDocumentAnnotationEntries) reject(SemanticTransferStatus::InvalidProposal, "annotation table is full");
                        else {
                            if (old != original.end()) {
                                if (old->second.size() > remainingText) throw std::invalid_argument("The transfer exceeds the text preparation work limit; select fewer proposals.");
                                remainingText -= old->second.size();
                            }
                            if (!value) ++finalCount;
                            updates[address] = proposal.value; reject(SemanticTransferStatus::Applied, "metadata transferred");
                        }
                    } else if (proposal.kind == MetadataTransferKind::Prototype) {
                        const auto found = functionRows.find(address);
                        PjFunctionOverride row; row.address = address;
                        if (found != functionRows.end()) row = functions[found->second].get(project_.functionOverrides);
                        if (row.action == PjFunctionAction::Undefine) reject(SemanticTransferStatus::TargetExplicitlyUndefined, "target function is explicitly undefined by the analyst");
                        else if (row.prototype == proposal.value) reject(SemanticTransferStatus::Unchanged, "prototype already matches");
                        else {
                            row.prototype = proposal.value;
                            if (!valid(row) || !validPrototype(row)) reject(SemanticTransferStatus::InvalidProposal, "prototype conflicts with the target function contract");
                            else if (found == functionRows.end() && functions.size() == rowLimit) reject(SemanticTransferStatus::InvalidProposal, "function override table is full");
                            else {
                                if (found == functionRows.end()) { functionRows.emplace(address, functions.size()); functions.push_back({absent, std::move(row)}); }
                                else functions[found->second].value = std::move(row);
                                reject(SemanticTransferStatus::Applied, "metadata transferred");
                            }
                        }
                    } else if (bookmarkAddresses.contains(address)) reject(SemanticTransferStatus::Unchanged, "bookmark already exists");
                    else if (bookmarks.size() == rowLimit) reject(SemanticTransferStatus::InvalidProposal, "bookmark table is full");
                    else { bookmarkAddresses.insert(address); bookmarks.push_back({absent, PjBookmark{address, "transferred bookmark"}}); reject(SemanticTransferStatus::Applied, "metadata transferred"); }
                }
            }
            prepared.result_.rows.push_back({index, std::move(result)});
        }
        DocumentProjectEdit edit; edit.semanticTransferTransaction = true; edit.label = std::move(label);
        textChanges(project_.names, names, edit.nameChanges); textChanges(project_.comments, comments, edit.commentChanges);
        changes(project_.functionOverrides, functions, edit.functionChanges);
        changes(project_.bookmarks, bookmarks, edit.transferBookmarkChanges);
        edit.kind = edit.functionChanges.empty() ? DocumentEditKind::Annotations : DocumentEditKind::Overrides;
        if (!state.prepare(project_, edit, true, prepared.result_.edit)) throw std::invalid_argument("Prepared transfer no longer matches the project or its metadata limits.");
        if (!prepared.result_.edit.domains) { prepared.result_.edit.status = DocumentEditStatus::Unchanged; return prepared; }
        edit.retainedBytes = sizeof(edit) + 2 * sizeof(void*) + edit.label.capacity() + 1 + textBytes(edit.nameChanges) +
            textBytes(edit.commentChanges) + retainedBytes(edit.functionChanges) + retainedBytes(edit.transferBookmarkChanges);
        state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
        if (!state.barrier) state.history.push_back(std::move(edit));
        prepared.result_.edit.status = DocumentEditStatus::Applied; prepared.result_.edit.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.edit.error = "Insufficient memory to prepare the complete semantic transfer."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.edit.error = error.what(); }
    return prepared;
}

DocumentSemanticTransferResult DocumentContext::commitSemanticTransfer(PreparedDocumentSemanticTransfer&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket) || (!state.replay && !state.source.matchesTarget(state.ticket, decoderConfig()))) {
        DocumentSemanticTransferResult result; result.edit.error = std::move(state.staleError); return result;
    }
    if (prepared.result_.edit.status == DocumentEditStatus::Unchanged) return std::move(prepared.result_);
    const uint32_t domains = prepared.result_.edit.domains;
    // Owner-thread publication: every node, slot, history and result is ready.
    if (domains & (DocumentNames | DocumentOverrides)) { retireWorkers(); cache_.clear(); }
    state.names.commit(project_.names); state.comments.commit(project_.comments);
    state.functions.commit(project_.functionOverrides); state.bookmarks.commit(project_.bookmarks);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& destination = state.redo ? projectUndo_ : projectRedo_;
        destination.splice(destination.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear(); }
    markDirty();
    if (domains & (DocumentNames | DocumentComments | DocumentBookmarks)) if (!++annotationGeneration_) ++annotationGeneration_;
    if (domains & DocumentOverrides) if (!++overrideGeneration_) ++overrideGeneration_;
    trimProjectHistory(); prepared.state_.reset(); return std::move(prepared.result_);
}
DocumentSemanticTransferResult DocumentContext::transferSemanticMetadata(const DocumentEditTicket& ticket,
    const DocumentSemanticTransferSelection& selection, std::string label) {
    return commitSemanticTransfer(prepareSemanticTransfer(ticket, selection, std::move(label)));
}
PreparedDocumentSemanticTransfer DocumentContext::prepareSemanticTransferReplay(bool redo) {
    PreparedDocumentSemanticTransfer prepared;
    try {
        prepared.state_ = std::make_unique<PreparedDocumentSemanticTransfer::State>();
        auto& state = *prepared.state_; state.ticket = editTicket(); state.replay = true; state.redo = redo;
        const auto& edit = (redo ? projectRedo_ : projectUndo_).back();
        if (!state.prepare(project_, edit, redo, prepared.result_.edit)) throw std::invalid_argument("Semantic transfer history no longer matches the document.");
        prepared.result_.edit.status = DocumentEditStatus::Applied;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_.edit.error = "Insufficient memory to prepare semantic transfer history."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_.edit.error = error.what(); }
    return prepared;
}
} // namespace ds
