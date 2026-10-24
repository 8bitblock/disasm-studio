#include "DocumentContext.h"
#include "DocumentEditPreparation.h"
#include <stdexcept>

namespace ds {
using namespace document_edit_detail;
namespace {
bool sameSynthesis(const PjSynthesis& a, const PjSynthesis& b) noexcept {
    return a.address == b.address && a.size == b.size && a.pseudoC == b.pseudoC &&
        a.samplesPassed == b.samplesPassed && a.samplesTotal == b.samplesTotal &&
        a.z3Equivalent == b.z3Equivalent && a.reasoning == b.reasoning;
}
bool synthesisFits(const PjSynthesis& row) noexcept {
    return ProjectNotesFitPersistenceBudget(row.pseudoC) && ProjectNotesFitPersistenceBudget(row.reasoning);
}
struct PreparedSynthesis {
    std::vector<PjSynthesis> rows;
    size_t index = 0;
    bool changed = false, insert = false;
    bool prepare(const std::vector<PjSynthesis>& original,
        const std::optional<DocumentProjectEdit::SynthesisChange>& change, bool forward) {
        if (!change) return true;
        if (original.size() > kDocumentSynthesisEntries) return false;
        const auto& before = forward ? change->before : change->after;
        const auto& after = forward ? change->after : change->before;
        index = change->index;
        if (before.has_value() == after.has_value()) return false;
        if (before && (original.empty() || index != original.size() - 1 || !sameSynthesis(original[index], *before))) return false;
        if (after && (index != original.size() || original.size() == kDocumentSynthesisEntries || !synthesisFits(*after))) return false;
        insert = after.has_value();
        rows.resize(insert ? original.size() + 1 : original.size() - 1);
        if (insert) rows[index] = *after;
        changed = true;
        return true;
    }
    void commit(std::vector<PjSynthesis>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<PjSynthesis>);
        if (!changed) return;
        const size_t count = insert ? destination.size() : destination.size() - 1;
        for (size_t i = 0; i < count; ++i) rows[i] = std::move(destination[i]);
        destination.swap(rows);
    }
};
struct PreparedValueAnnotation {
    std::vector<ValueAnnotation> rows;
    size_t index = 0;
    bool changed = false, hasBefore = false, hasAfter = false;
    bool prepare(const std::vector<ValueAnnotation>& original,
        const std::optional<DocumentProjectEdit::ValueAnnotationChange>& change, bool forward) {
        if (!change) return true;
        if (!ValidateValueAnnotations(original)) return false;
        const auto& before = forward ? change->before : change->after;
        const auto& after = forward ? change->after : change->before;
        index = change->index;
        if ((!before && !after) || index > original.size() ||
            (before && (index == original.size() || original[index] != *before))) return false;
        const size_t finalSize = original.size() - (before ? 1 : 0) + (after ? 1 : 0);
        if (finalSize > kMaxValueAnnotations) return false;
        if (after) {
            if (!ValueAnnotationAnchorValid(after->anchor) || !ValueAnnotationNameValid(after->name)) return false;
            for (size_t i = 0; i < original.size(); ++i)
                if ((!before || i != index) && original[i].anchor == after->anchor) return false;
        }
        rows.resize(finalSize);
        if (after) rows[index] = *after;
        changed = true; hasBefore = before.has_value(); hasAfter = after.has_value();
        return true;
    }
    void commit(std::vector<ValueAnnotation>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<ValueAnnotation>);
        if (!changed) return;
        for (size_t from = 0, to = 0; from < destination.size(); ++from) {
            if (hasBefore && from == index) continue;
            if (hasAfter && to == index) ++to;
            rows[to++] = std::move(destination[from]);
        }
        destination.swap(rows);
    }
};
struct PreparedNotebook {
    std::vector<NotebookEntry> rows;
    size_t index = 0;
    bool changed = false, hasBefore = false, hasAfter = false;
    bool prepare(const std::vector<NotebookEntry>& original, uint64_t projectHash,
        const std::optional<DocumentProjectEdit::NotebookChange>& change, bool forward) {
        if (!change) return true;
        if (!ValidateInvestigationNotebook(original, projectHash)) return false;
        const auto& before = forward ? change->before : change->after;
        const auto& after = forward ? change->after : change->before;
        index = change->index;
        if ((!before && !after) || index > original.size() ||
            (before && (index == original.size() || original[index] != *before))) return false;
        const size_t finalSize = original.size() - (before ? 1 : 0) + (after ? 1 : 0);
        if (finalSize > kNotebookMaxEntries) return false;
        if (after) {
            if ((before && before->id != after->id) ||
                !ValidateInvestigationNotebook(std::vector<NotebookEntry>{*after}, projectHash)) return false;
            for (size_t i = 0; i < original.size(); ++i)
                if ((!before || i != index) && original[i].id == after->id) return false;
        }
        // Reserve the destination before publishing. Unchanged row payloads
        // move at commit; preparation copies only the edited row.
        rows.resize(finalSize);
        if (after) rows[index] = *after;
        changed = true; hasBefore = before.has_value(); hasAfter = after.has_value();
        return true;
    }
    void commit(std::vector<NotebookEntry>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<NotebookEntry>);
        if (!changed) return;
        for (size_t from = 0, to = 0; from < destination.size(); ++from) {
            if (hasBefore && from == index) continue;
            if (hasAfter && to == index) ++to;
            rows[to++] = std::move(destination[from]);
        }
        destination.swap(rows);
    }
};
struct PreparedWatches {
    std::vector<std::string> rows;
    size_t index = 0;
    bool changed = false, insert = false;
    bool prepare(const std::vector<std::string>& original, const std::vector<DocumentProjectEdit::WatchChange>& changes, bool forward) {
        if (changes.empty()) return true;
        if (changes.size() != 1 || original.size() > kDocumentWatchEntries) return false;
        const auto& change = changes.front(); index = change.index;
        const auto& before = forward ? change.before : change.after;
        const auto& after = forward ? change.after : change.before;
        if (before.has_value() == after.has_value()) return false;
        if (before && (index >= original.size() || original[index] != *before)) return false;
        if (after && (index > original.size() || original.size() == kDocumentWatchEntries || after->empty() || after->size() > kDocumentWatchTextBytes)) return false;
        insert = after.has_value(); changed = true;
        rows.resize(insert ? original.size() + 1 : original.size() - 1);
        if (insert) rows[index] = *after;
        return true;
    }
    void commit(std::vector<std::string>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<std::string>);
        if (!changed) return;
        for (size_t from = 0, to = 0; from < destination.size(); ++from) {
            if (!insert && from == index) continue;
            if (insert && to == index) ++to;
            rows[to++] = std::move(destination[from]);
        }
        destination.swap(rows);
    }
};
}
struct PreparedDocumentAnalystMetadata::State {
    DocumentEditTicket ticket;
    PreparedText labels;
    std::optional<std::string> notes;
    PreparedWatches watches;
    PreparedValueAnnotation values;
    PreparedSynthesis syntheses;
    PreparedNotebook notebook;
    std::optional<DocumentSynthesisWitness> synthesisSource;
    std::list<DocumentProjectEdit> history;
    std::string staleError = "The document, image or project changed during the edit; retry from the current value.";
    bool replay = false, redo = false, barrier = false, replaceGroup = false, dropGroup = false;
    bool prepare(const ProjectState& project, const DocumentProjectEdit& edit, bool forward, DocumentEditResult& result) {
        if (!labels.prepare(project.algorithmLabels, edit.algorithmLabelChanges, forward, 4096)) return false;
        if (edit.notesChange) {
            const auto& before = forward ? edit.notesChange->before : edit.notesChange->after;
            const auto& after = forward ? edit.notesChange->after : edit.notesChange->before;
            if (project.notes != before || !ProjectNotesFitPersistenceBudget(after)) return false;
            notes = after;
        }
        if (!watches.prepare(project.watches, edit.watchChanges, forward)) return false;
        if (!values.prepare(project.valueAnnotations, edit.valueAnnotationChange, forward)) return false;
        if (!syntheses.prepare(project.syntheses, edit.synthesisChange, forward)) return false;
        if (!notebook.prepare(project.investigations, project.hash, edit.notebookChange, forward)) return false;
        result.domains = (labels.changed ? DocumentAlgorithmLabels : 0) | (notes ? DocumentNotes : 0) | (watches.changed ? DocumentWatches : 0) |
            (values.changed ? DocumentValueAnnotations : 0) | (syntheses.changed ? DocumentSyntheses : 0) |
            (notebook.changed ? DocumentInvestigations : 0);
        result.addresses.reserve(edit.algorithmLabelChanges.size());
        for (const auto& row : edit.algorithmLabelChanges) result.addresses.push_back(row.address);
        return true;
    }
};
PreparedDocumentAnalystMetadata::PreparedDocumentAnalystMetadata() = default;
PreparedDocumentAnalystMetadata::~PreparedDocumentAnalystMetadata() = default;
PreparedDocumentAnalystMetadata::PreparedDocumentAnalystMetadata(PreparedDocumentAnalystMetadata&&) noexcept = default;
PreparedDocumentAnalystMetadata& PreparedDocumentAnalystMetadata::operator=(PreparedDocumentAnalystMetadata&&) noexcept = default;

DocumentNotesSession DocumentContext::beginNotesSession() noexcept {
    DocumentNotesSession session;
    if (!open() || !binary_.loaded() || nextNotesSession_ == UINT64_MAX) return session;
    session.document_ = id_; session.imageGeneration_ = imageGeneration_;
    session.imageRevision_ = binary_.imageRevision(); session.id_ = nextNotesSession_++;
    return session;
}

DocumentSynthesisWitness DocumentContext::beginSynthesisRequest(ImageVA begin, ImageVA end) noexcept {
    DocumentSynthesisWitness source;
    if (!open() || !binary_.loaded() || binary_.isMappedImage() || !ArchIsX86_32Or64(arch_) ||
        synthesisRequestId_ == UINT64_MAX || end.value() <= begin.value() ||
        end.value() - begin.value() > UINT32_MAX) return source;
    size_t available = 0;
    if (!binary_.ptrFromVA(begin.value(), available) || available < end.value() - begin.value()) return source;
    source.document_ = id_; source.imageGeneration_ = imageGeneration_;
    source.imageRevision_ = binary_.imageRevision(); source.decoder_ = decoderConfig();
    source.epoch_ = analysis_.epoch(); source.requestId_ = ++synthesisRequestId_;
    source.begin_ = begin.value(); source.end_ = end.value();
    return source;
}
bool DocumentContext::validSynthesisWitness(const DocumentSynthesisWitness& source) const noexcept {
    return source && open() && binary_.loaded() && !binary_.isMappedImage() &&
        source.document_ == id_ && source.imageGeneration_ == imageGeneration_ &&
        source.imageRevision_ == binary_.imageRevision() && source.decoder_ == decoderConfig() &&
        source.epoch_ == analysis_.epoch() && source.requestId_ == synthesisRequestId_;
}

PreparedDocumentAnalystMetadata DocumentContext::prepareAnalystMetadata(const DocumentEditTicket& ticket,
    const DocumentAnalystMetadataCommand& command, std::string label) {
    PreparedDocumentAnalystMetadata prepared;
    try {
        if (!validEditTicket(ticket)) throw std::invalid_argument("The document, image or project revision changed; reopen the edit.");
        prepared.state_ = std::make_unique<PreparedDocumentAnalystMetadata::State>();
        auto& state = *prepared.state_; state.ticket = ticket;
        DocumentProjectEdit edit; edit.analystMetadataTransaction = true;
        edit.kind = DocumentEditKind::AnalystMetadata; edit.label = std::move(label);
        std::map<uint64_t, std::optional<std::string>> updates;
        size_t remaining = 16u * 1024u * 1024u;
        const auto changeLabel = [&](const auto& operation) {
            const uint64_t address = operation.address.value();
            if constexpr (std::is_same_v<std::decay_t<decltype(operation)>, SetDocumentAlgorithmLabel>) {
                uint64_t offset = 0;
                if (operation.text.empty() || operation.text.size() > 4096 || !binary_.vaToOffset(address, offset))
                    throw std::invalid_argument("An algorithm label needs mapped FILE data and 1 to 4096 text bytes.");
                if (operation.text.size() > remaining) throw std::invalid_argument("Algorithm label batch exceeds the 16 MiB preparation budget.");
                remaining -= operation.text.size(); updates[address] = operation.text;
            } else updates[address] = std::nullopt;
        };
        std::visit([&](const auto& value) {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, SetDocumentNotes>) {
                if (!ProjectNotesFitPersistenceBudget(value.text)) throw std::invalid_argument("The complete notes text exceeds the saved-project string limit.");
                if (value.session && (value.session.document_ != id_ || value.session.imageGeneration_ != imageGeneration_ ||
                    value.session.imageRevision_ != binary_.imageRevision()))
                    throw std::invalid_argument("The notes editing session belongs to a different document image.");
                if (project_.notes != value.text) {
                    edit.notesChange = DocumentProjectEdit::NotesChange{project_.notes, value.text};
                    edit.notesGroup = value.session.id_;
                }
            } else if constexpr (std::is_same_v<T, AppendDocumentWatch>) {
                if (value.expression.empty()) return;
                if (project_.watches.size() >= kDocumentWatchEntries || value.expression.size() > kDocumentWatchTextBytes)
                    throw std::invalid_argument("Watch expressions are limited to 4,096 ordered rows and 4,096 bytes per expression.");
                edit.watchChanges.push_back({project_.watches.size(), {}, value.expression});
            } else if constexpr (std::is_same_v<T, RemoveDocumentWatch>) {
                if (value.index >= project_.watches.size() || project_.watches[value.index] != value.expectedExpression)
                    throw std::invalid_argument("The selected watch row changed; select it again before removing it.");
                edit.watchChanges.push_back({value.index, project_.watches[value.index], {}});
            } else if constexpr (std::is_same_v<T, AppendDocumentSynthesis>) {
                if (!validSynthesisWitness(value.source) || !project_.hash ||
                    value.result.address != value.source.begin_ || value.result.size != value.source.end_ - value.source.begin_)
                    throw std::invalid_argument("The synthesis result belongs to an older FILE image, decoder or request; run synthesis again.");
                if (project_.syntheses.size() >= kDocumentSynthesisEntries || !synthesisFits(value.result))
                    throw std::invalid_argument("Saved synthesis is limited to 4,096 results and 1 MiB per encoded text field.");
                state.synthesisSource = value.source;
                edit.synthesisChange = DocumentProjectEdit::SynthesisChange{project_.syntheses.size(), {}, value.result};
            } else if constexpr (std::is_same_v<T, SetDocumentValueAnnotation>) {
                if (binary_.isMappedImage() || !project_.hash || !ValueAnnotationAnchorValid(value.anchor) ||
                    (!value.name.empty() && !ValueAnnotationNameValid(value.name)))
                    throw std::invalid_argument("A valid scoped value name requires a saved FILE project.");
                if (!ValidateValueAnnotations(project_.valueAnnotations))
                    throw std::invalid_argument("The saved value annotations are invalid; the edit was not applied.");
                if (!value.name.empty()) {
                    uint64_t offset = 0;
                    if (value.anchor.architecture != arch_ || !binary_.vaToOffset(value.anchor.functionVA, offset) ||
                        (value.anchor.definitionValid && !binary_.vaToOffset(value.anchor.definitionVA, offset)))
                        throw std::invalid_argument("The value anchor does not belong to the current FILE image and decoder.");
                }
                const auto& original = project_.valueAnnotations;
                const auto found = std::find_if(original.begin(), original.end(), [&](const auto& row) { return row.anchor == value.anchor; });
                if ((found == original.end() && value.name.empty()) || (found != original.end() && found->name == value.name)) return;
                const size_t index = static_cast<size_t>(found - original.begin());
                edit.valueAnnotationChange = DocumentProjectEdit::ValueAnnotationChange{index,
                    found == original.end() ? std::nullopt : std::optional(*found),
                    value.name.empty() ? std::nullopt : std::optional(ValueAnnotation{value.anchor, value.name})};
            } else if constexpr (std::is_same_v<T, SetDocumentNotebookEntry>) {
                if (binary_.isMappedImage() || !project_.hash || !value.id ||
                    (value.entry && value.entry->id != value.id))
                    throw std::invalid_argument("Notebook edits require a saved FILE image and a valid stable question ID.");
                const auto& original = project_.investigations;
                const auto found = std::find_if(original.begin(), original.end(), [&](const auto& row) { return row.id == value.id; });
                if ((found == original.end() && !value.entry) ||
                    (found != original.end() && value.entry && *found == *value.entry)) return;
                if (value.entry) {
                    if (!ValidateInvestigationNotebook(std::vector<NotebookEntry>{*value.entry}, project_.hash))
                        throw std::invalid_argument("The complete notebook row or its FILE evidence exceeds the saved-project limits.");
                    for (const auto& evidence : value.entry->evidence) {
                        const bool retained = found != original.end() && std::any_of(found->evidence.begin(), found->evidence.end(),
                            [&](const auto& old) { return old.address == evidence.address && old.projectHash == evidence.projectHash && old.bytes == evidence.bytes; });
                        if (retained) continue; // stale evidence may be annotated, never relabelled as a fresh capture
                        size_t available = 0;
                        const auto* bytes = binary_.ptrFromVA(evidence.address, available);
                        if (!NotebookEvidenceMatches(evidence, project_.hash, bytes, available))
                            throw std::invalid_argument("New notebook evidence must match the current FILE bytes; capture it again.");
                    }
                }
                edit.notebookChange = DocumentProjectEdit::NotebookChange{static_cast<size_t>(found - original.begin()),
                    found == original.end() ? std::nullopt : std::optional(*found), value.entry};
            } else if constexpr (std::is_same_v<T, BatchDocumentAlgorithmLabels>) {
                if (value.operations.size() > kDocumentAnnotationEntries)
                    throw std::invalid_argument("Algorithm label batch exceeds the 65,536 operation limit.");
                for (const auto& operation : value.operations) std::visit(changeLabel, operation);
            } else changeLabel(value);
        }, command);
        for (const auto& [address, after] : updates) {
            const auto found = project_.algorithmLabels.find(address);
            if (found == project_.algorithmLabels.end() && !after) continue;
            if (found != project_.algorithmLabels.end() && after && found->second == *after) continue;
            if (found != project_.algorithmLabels.end()) {
                if (found->second.size() > remaining) throw std::invalid_argument("Algorithm label batch exceeds the 16 MiB preparation budget.");
                remaining -= found->second.size();
            }
            edit.algorithmLabelChanges.push_back({ImageVA{address}, found == project_.algorithmLabels.end() ? std::nullopt : std::optional(found->second), after});
        }
        if (!state.prepare(project_, edit, true, prepared.result_)) throw std::invalid_argument("The metadata no longer matches the document or exceeds project limits.");
        if (!prepared.result_.domains) { prepared.result_.status = DocumentEditStatus::Unchanged; return prepared; }
        // Only consecutive commits in the same owned editing session coalesce.
        // A different document edit or undo/redo breaks the group permanently.
        if (edit.notesChange && edit.notesGroup && projectRedo_.empty() && !projectUndo_.empty()) {
            const auto& previous = projectUndo_.back();
            if (previous.analystMetadataTransaction && previous.notesChange && previous.notesGroup == edit.notesGroup &&
                previous.notesGroupRevision == revision_ && previous.notesChange->after == edit.notesChange->before) {
                state.replaceGroup = true; edit.notesChange->before = previous.notesChange->before;
                state.dropGroup = edit.notesChange->before == edit.notesChange->after;
            }
        }
        edit.retainedBytes = sizeof(edit) + 2 * sizeof(void*) + edit.label.capacity() + 1 + textBytes(edit.algorithmLabelChanges);
        if (edit.notesChange) edit.retainedBytes += edit.notesChange->before.capacity() + edit.notesChange->after.capacity() + 2;
        edit.retainedBytes += edit.watchChanges.capacity() * sizeof(DocumentProjectEdit::WatchChange);
        for (const auto& change : edit.watchChanges)
            edit.retainedBytes += (change.before ? change.before->capacity() + 1 : 0) + (change.after ? change.after->capacity() + 1 : 0);
        if (edit.valueAnnotationChange) {
            const auto bytes = [](const auto& value) { return value ? value->anchor.storage.capacity() + value->name.capacity() + 2 : 0; };
            edit.retainedBytes += bytes(edit.valueAnnotationChange->before) + bytes(edit.valueAnnotationChange->after);
        }
        if (edit.synthesisChange) {
            const auto bytes = [](const auto& value) { return value ? value->pseudoC.capacity() + value->reasoning.capacity() + 2 : 0; };
            edit.retainedBytes += bytes(edit.synthesisChange->before) + bytes(edit.synthesisChange->after);
        }
        if (edit.notebookChange) {
            const auto bytes = [](const std::optional<NotebookEntry>& value) {
                if (!value) return size_t{0};
                size_t result = value->question.capacity() + value->hypothesis.capacity() + value->verification.capacity() + 3 +
                    value->evidence.capacity() * sizeof(NotebookEvidence);
                for (const auto& evidence : value->evidence) result += evidence.label.capacity() + 1 + evidence.bytes.capacity();
                return result;
            };
            edit.retainedBytes += bytes(edit.notebookChange->before) + bytes(edit.notebookChange->after);
        }
        state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
        if (!state.barrier && !state.dropGroup) state.history.push_back(std::move(edit));
        prepared.result_.status = DocumentEditStatus::Applied; prepared.result_.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare the complete metadata edit."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}

DocumentEditResult DocumentContext::commitAnalystMetadata(PreparedDocumentAnalystMetadata&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket) || (state.synthesisSource && !validSynthesisWitness(*state.synthesisSource))) {
        DocumentEditResult result; result.error = std::move(state.staleError); return result;
    }
    if (prepared.result_.status == DocumentEditStatus::Unchanged) return std::move(prepared.result_);
    state.labels.commit(project_.algorithmLabels);
    if (state.notes) project_.notes.swap(*state.notes);
    state.watches.commit(project_.watches);
    state.values.commit(project_.valueAnnotations);
    state.syntheses.commit(project_.syntheses);
    state.notebook.commit(project_.investigations);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& target = state.redo ? projectUndo_ : projectRedo_;
        target.splice(target.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else {
        if (state.replaceGroup) projectUndo_.pop_back();
        projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear();
    }
    markDirty();
    if (!state.replay && !state.barrier && !state.dropGroup && !projectUndo_.empty() && projectUndo_.back().notesGroup)
        projectUndo_.back().notesGroupRevision = revision_;
    if (!++analystMetadataGeneration_) ++analystMetadataGeneration_;
    if ((prepared.result_.domains & DocumentWatches) && !++watchGeneration_) ++watchGeneration_;
    trimProjectHistory(); prepared.state_.reset(); return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editAnalystMetadata(const DocumentEditTicket& ticket,
    const DocumentAnalystMetadataCommand& command, std::string label) {
    return commitAnalystMetadata(prepareAnalystMetadata(ticket, command, std::move(label)));
}
PreparedDocumentAnalystMetadata DocumentContext::prepareAnalystMetadataReplay(bool redo) {
    PreparedDocumentAnalystMetadata prepared;
    try {
        prepared.state_ = std::make_unique<PreparedDocumentAnalystMetadata::State>();
        auto& state = *prepared.state_; state.ticket = editTicket(); state.replay = true; state.redo = redo;
        const auto& edit = (redo ? projectRedo_ : projectUndo_).back();
        if (!state.prepare(project_, edit, redo, prepared.result_)) throw std::invalid_argument("Metadata history does not match the current document.");
        prepared.result_.status = DocumentEditStatus::Applied;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare metadata history."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
} // namespace ds
