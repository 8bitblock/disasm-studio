#include "DocumentContext.h"
#include "PatchedImage.h"
#include <algorithm>
#include <cassert>
#include <limits>
#include <map>
#include <stdexcept>

namespace ds {
namespace {
std::string planError(const PjPatchSetPlan& plan) {
    std::string text = PjPatchSetPlanErrorText(plan.error);
    if (plan.failedPatch != (std::numeric_limits<size_t>::max)())
        text += " (patch #" + std::to_string(plan.failedPatch + 1) + ")";
    if (plan.conflictingPatch != (std::numeric_limits<size_t>::max)())
        text += "; conflicts with patch #" + std::to_string(plan.conflictingPatch + 1);
    return text;
}
std::string imageError(const PatchSetImageResult& result) {
    std::string text = PatchSetImageErrorText(result.error);
    if (result.currentPlan.error != PjPatchSetPlanError::None) text += ": " + planError(result.currentPlan);
    else if (result.desiredPlan.error != PjPatchSetPlanError::None) text += ": " + planError(result.desiredPlan);
    else if (result.failedPatch != (std::numeric_limits<size_t>::max)())
        text += " (patch #" + std::to_string(result.failedPatch + 1) + ")";
    return text;
}
bool same(const PjPatch& a, const PjPatch& b) {
    return a.address == b.address && a.patchSetId == b.patchSetId && a.orig == b.orig && a.bytes == b.bytes;
}
bool same(const PjPatchSet& a, const PjPatchSet& b) {
    return a.id == b.id && a.name == b.name && a.enabled == b.enabled;
}
bool same(const PjHotPatch& a, const PjHotPatch& b) {
    return a.address == b.address && a.lang == b.lang && a.source == b.source;
}
size_t retained(const PjPatch& value) { return value.orig.capacity() + value.bytes.capacity(); }
size_t retained(const PjPatchSet& value) { return value.name.capacity() + 1; }
size_t retained(const PjHotPatch& value) { return value.lang.capacity() + value.source.capacity() + 2; }
template<class T> bool sameRows(const std::vector<T>& a, const std::vector<T>& b) {
    return a.size() == b.size() && std::equal(a.begin(), a.end(), b.begin(), [](const T& x, const T& y) { return same(x, y); });
}
template<class T, class Change>
bool replayRows(std::vector<T>& rows, const std::vector<Change>& changes, bool forward) {
    const auto apply = [&](const Change& change) {
        const auto& before = forward ? change.before : change.after;
        const auto& after = forward ? change.after : change.before;
        if (before && (change.index >= rows.size() || !same(rows[change.index], *before))) return false;
        if (!before && change.index > rows.size()) return false;
        if (!after) rows.erase(rows.begin() + change.index);
        else if (before) rows[change.index] = *after;
        else rows.insert(rows.begin() + change.index, *after);
        return true;
    };
    if (forward) { for (const auto& change : changes) if (!apply(change)) return false; }
    else { for (auto it = changes.rbegin(); it != changes.rend(); ++it) if (!apply(*it)) return false; }
    return true;
}
}

struct PreparedDocumentPatch::State {
    DocumentEditTicket ticket;
    std::vector<PjPatch> patches;
    std::vector<PjPatchSet> sets;
    std::vector<PjHotPatch> hotPatches;
    std::vector<uint8_t> pristine;
    BinaryFile::PreparedPatchImage image;
    std::list<DocumentProjectEdit> history;
    bool potentialImageChange = false, imageChanged = false;
    bool hotPatchesCaptured = false;
    bool barrier = false, replay = false, redo = false;

    template<class T, class Change>
    void change(std::vector<T>& rows, std::vector<Change>& changes,
                size_t index, std::optional<T> after, bool mutate = true) {
        if (after && index < rows.size() && same(rows[index], *after)) return;
        if (!barrier) {
            size_t cost = sizeof(Change);
            if (index < rows.size()) cost += retained(rows[index]);
            if (after) cost += retained(*after);
            auto& edit = history.front();
            if (cost > kDocumentHistoryBytes - (std::min)(edit.retainedBytes, kDocumentHistoryBytes)) {
                barrier = true;
                // Keep the node until preparation finishes: callers hold a
                // reference to its change vector during this operation.
                edit.patchChanges.clear(); edit.patchSetChanges.clear(); edit.hotPatchChanges.clear();
            } else {
                Change delta;
                delta.index = index;
                if (index < rows.size()) delta.before = rows[index];
                delta.after = after;
                changes.push_back(std::move(delta));
                edit.retainedBytes += cost;
            }
        }
        if (!mutate) return;
        if (!after) rows.erase(rows.begin() + index);
        else if (index < rows.size()) rows[index] = std::move(*after);
        else rows.push_back(std::move(*after));
    }
};

PreparedDocumentPatch::PreparedDocumentPatch() = default;
PreparedDocumentPatch::~PreparedDocumentPatch() = default;
PreparedDocumentPatch::PreparedDocumentPatch(PreparedDocumentPatch&&) noexcept = default;
PreparedDocumentPatch& PreparedDocumentPatch::operator=(PreparedDocumentPatch&&) noexcept = default;

PreparedDocumentPatch DocumentContext::preparePatchEdit(const DocumentEditTicket& ticket,
    const DocumentPatchCommand& command, std::string label) {
    PreparedDocumentPatch prepared;
    auto reject = [&](const std::string& error) {
        prepared.result_.error = error;
        prepared.state_.reset();
    };
    if (!validEditTicket(ticket)) { reject("The document or project revision changed before the patch edit."); return prepared; }
    if (project_.patchRecoveryPending) { reject("Recover the retained saved patch records before editing them."); return prepared; }
    try {
        prepared.state_ = std::make_unique<PreparedDocumentPatch::State>();
        auto& state = *prepared.state_;
        state.ticket = ticket;
        state.patches = project_.patches; state.sets = project_.patchSets;
        state.history.emplace_back();
        auto& edit = state.history.front();
        edit.kind = DocumentEditKind::Patches; edit.patchTransaction = true; edit.label = std::move(label);
        edit.retainedBytes = sizeof(DocumentProjectEdit) + edit.label.capacity() + 1;
        auto fail = [](const char* message) { throw std::invalid_argument(message); };
        using PatchKey = std::pair<uint64_t, uint64_t>;
        std::map<PatchKey, size_t> recordIndex;
        bool recordIndexReady = false;
        auto setIndex = [&](uint64_t id) {
            const auto found = std::find_if(state.sets.begin(), state.sets.end(), [=](const auto& s) { return s.id == id; });
            if (!id || found == state.sets.end()) fail("The selected patch set no longer exists.");
            return static_cast<size_t>(found - state.sets.begin());
        };
        auto upsert = [&](const UpsertDocumentPatch& value) {
            if (value.bytes.empty() || value.bytes.size() > kMaxPatchSetRecordBytes) fail("The replacement byte count is outside the patch limit.");
            if (value.setId) (void)setIndex(value.setId);
            if (state.pristine.empty()) {
                PjPatchSetPlan plan;
                std::vector<patched_image_detail::MappedPatchRecord> mapped;
                PatchSetImageResult check;
                if (!patched_image_detail::PreparePatchSetPristine(binary_, project_.patches,
                        project_.patchSets, PatchSetImageSource::CurrentEnabledSets, plan, mapped, state.pristine, check))
                    throw std::invalid_argument(imageError(check));
            }
            size_t available = 0;
            const auto* bytes = binary_.ptrFromVA(value.address.value(), available);
            if (!bytes || available < value.bytes.size()) fail("The complete patch span is not file-backed.");
            const auto offset = static_cast<size_t>(bytes - binary_.bytes().data());
            if (!recordIndexReady) {
                for (size_t i = 0; i < state.patches.size(); ++i)
                    recordIndex.emplace(PatchKey{state.patches[i].address, state.patches[i].patchSetId}, i);
                recordIndexReady = true;
            }
            const auto key = PatchKey{value.address.value(), value.setId};
            const auto found = recordIndex.find(key);
            const size_t index = found == recordIndex.end() ? state.patches.size() : found->second;
            if (index < state.patches.size() && !PatchRecordCanBeReplacedInPlace(state.patches[index], value.bytes.size()))
                fail("Revert the existing same-address patch before changing its length.");
            PjPatch patch{value.address.value(), {}, value.bytes, value.setId};
            patch.orig.assign(state.pristine.begin() + offset, state.pristine.begin() + offset + value.bytes.size());
            if (found == recordIndex.end()) recordIndex.emplace(key, index);
            state.change(state.patches, edit.patchChanges, index, std::optional<PjPatch>{std::move(patch)});
            state.potentialImageChange = true;
        };
        std::visit([&](const auto& value) {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, UpsertDocumentPatch>) upsert(value);
            else if constexpr (std::is_same_v<T, RemoveDocumentPatch>) {
                if (value.index >= state.patches.size()) fail("The selected patch row no longer exists.");
                state.change(state.patches, edit.patchChanges, value.index, std::optional<PjPatch>{});
                state.potentialImageChange = true;
            } else if constexpr (std::is_same_v<T, CreateDocumentPatchSet>) {
                uint64_t id = 0;
                if (!NextPatchSetId(state.sets, id)) fail("No patch set id remains available.");
                state.change(state.sets, edit.patchSetChanges, state.sets.size(), std::optional<PjPatchSet>{{id, value.name, value.enabled}});
                prepared.result_.createdPatchSetId = id;
            } else if constexpr (std::is_same_v<T, RenameDocumentPatchSet> || std::is_same_v<T, EnableDocumentPatchSet>) {
                const size_t index = setIndex(value.id);
                auto set = state.sets[index];
                if constexpr (std::is_same_v<T, RenameDocumentPatchSet>) set.name = value.name;
                else { set.enabled = value.enabled; state.potentialImageChange = set.enabled != state.sets[index].enabled; }
                state.change(state.sets, edit.patchSetChanges, index, std::optional<PjPatchSet>{std::move(set)});
            } else if constexpr (std::is_same_v<T, DeleteEmptyDocumentPatchSet>) {
                const size_t index = setIndex(value.id);
                if (std::any_of(state.patches.begin(), state.patches.end(), [&](const auto& p) { return p.patchSetId == value.id; }))
                    fail("Reassign or revert the set's patches before deleting it.");
                state.change(state.sets, edit.patchSetChanges, index, std::optional<PjPatchSet>{});
            } else if constexpr (std::is_same_v<T, ReassignDocumentPatchSet>) {
                const size_t index = setIndex(value.id);
                if (value.destination == value.id) fail("Choose a different destination patch set.");
                if (value.destination) (void)setIndex(value.destination);
                for (size_t i = 0; i < state.patches.size(); ++i) if (state.patches[i].patchSetId == value.id) {
                    auto patch = state.patches[i]; patch.patchSetId = value.destination;
                    state.change(state.patches, edit.patchChanges, i, std::optional<PjPatch>{std::move(patch)});
                }
                state.change(state.sets, edit.patchSetChanges, index, std::optional<PjPatchSet>{});
                state.potentialImageChange = true;
            } else if constexpr (std::is_same_v<T, RemoveDocumentPatchSetMembers>) {
                if (value.id) (void)setIndex(value.id);
                for (size_t i = state.patches.size(); i-- > 0;) if (state.patches[i].patchSetId == value.id)
                    state.change(state.patches, edit.patchChanges, i, std::optional<PjPatch>{}, false);
                std::erase_if(state.patches, [&](const auto& patch) { return patch.patchSetId == value.id; });
                state.potentialImageChange = true;
            } else if constexpr (std::is_same_v<T, BatchDocumentPatches>) {
                if (value.writes.size() > kMaxPatchSetRecords) fail("The patch batch exceeds the record limit.");
                // Index once: a large selection must not search all existing
                // records separately for every selected instruction.
                std::map<PatchKey, std::pair<size_t, size_t>> planned;
                for (size_t i = 0; i < value.writes.size(); ++i) {
                    const auto& write = value.writes[i];
                    const auto [found, inserted] = planned.emplace(PatchKey{write.address.value(), write.setId},
                        std::pair<size_t, size_t>{write.bytes.size(), i});
                    if (!inserted && found->second.first != write.bytes.size())
                        fail("Same-address batch writes must have equal lengths.");
                    found->second.second = i;
                }
                for (const auto& old : project_.patches)
                    if (const auto found = planned.find({old.address, old.patchSetId}); found != planned.end() &&
                        !PatchRecordCanBeReplacedInPlace(old, found->second.first))
                        fail("Revert the existing same-address patch before changing its length.");
                if (value.appendAffectedInOrder) {
                    for (size_t i = state.patches.size(); i-- > 0;)
                        if (planned.count({state.patches[i].address, state.patches[i].patchSetId}))
                            state.change(state.patches, edit.patchChanges, i, std::optional<PjPatch>{}, false);
                    std::erase_if(state.patches, [&](const auto& patch) { return planned.count({patch.address, patch.patchSetId}); });
                }
                for (size_t i = 0; i < value.writes.size(); ++i) {
                    if (value.appendAffectedInOrder && planned.at({value.writes[i].address.value(), value.writes[i].setId}).second != i) continue;
                    upsert(value.writes[i]);
                }
                if (value.source) {
                    if (project_.hotPatches.size() >= 4096 || value.source->source.empty() ||
                        value.source->lang.empty() || value.source->lang.size() > 64 ||
                        !ProjectNotesFitPersistenceBudget(value.source->source))
                        fail("The hot-patch source exceeds the persistence limit.");
                    state.hotPatches = project_.hotPatches;
                    state.hotPatchesCaptured = true;
                    state.change(state.hotPatches, edit.hotPatchChanges, state.hotPatches.size(), value.source);
                }
            } else if constexpr (std::is_same_v<T, ReplaceSpanDocumentPatch>) {
                if (value.bytes.empty() || value.bytes.size() > kMaxPatchSetRecordBytes)
                    fail("The replacement byte count is outside the patch limit.");
                if (value.setId) (void)setIndex(value.setId);
                if (state.pristine.empty()) {
                    PjPatchSetPlan plan;
                    std::vector<patched_image_detail::MappedPatchRecord> mapped;
                    PatchSetImageResult check;
                    if (!patched_image_detail::PreparePatchSetPristine(binary_, project_.patches,
                            project_.patchSets, PatchSetImageSource::CurrentEnabledSets, plan, mapped, state.pristine, check))
                        throw std::invalid_argument(imageError(check));
                }
                const uint64_t spanStart = value.address.value();
                const uint64_t spanLen = value.bytes.size();
                if (UINT64_MAX - spanStart < spanLen) fail("The replacement span overflows 64-bit VA bounds.");
                const uint64_t spanEnd = spanStart + spanLen;

                size_t available = 0;
                const auto* bytesPtr = binary_.ptrFromVA(spanStart, available);
                if (!bytesPtr || available < value.bytes.size())
                    fail("The complete patch span is not file-backed.");
                const auto offset = static_cast<size_t>(bytesPtr - binary_.bytes().data());

                // Remove or split any existing patches in the same patch set that overlap [spanStart, spanEnd),
                // such as earlier 1-byte hex edits inside a string literal ("OMG YOU FOUND ME" -> "OOOOOOOO").
                std::vector<PjPatch> survivingTailPieces;
                for (size_t i = state.patches.size(); i-- > 0;) {
                    const auto& existing = state.patches[i];
                    if (existing.patchSetId != value.setId || existing.bytes.empty()) continue;
                    const uint64_t exStart = existing.address;
                    const uint64_t exEnd = exStart + existing.bytes.size();
                    if (exEnd <= spanStart || exStart >= spanEnd) continue;

                    // Preserve any prefix before spanStart or suffix after spanEnd if partially overlapping.
                    if (exStart < spanStart) {
                        const size_t prefixLen = static_cast<size_t>(spanStart - exStart);
                        PjPatch prefix{exStart,
                            std::vector<uint8_t>(existing.orig.begin(), existing.orig.begin() + prefixLen),
                            std::vector<uint8_t>(existing.bytes.begin(), existing.bytes.begin() + prefixLen),
                            existing.patchSetId};
                        survivingTailPieces.push_back(std::move(prefix));
                    }
                    if (exEnd > spanEnd) {
                        const size_t suffixOff = static_cast<size_t>(spanEnd - exStart);
                        PjPatch suffix{spanEnd,
                            std::vector<uint8_t>(existing.orig.begin() + suffixOff, existing.orig.end()),
                            std::vector<uint8_t>(existing.bytes.begin() + suffixOff, existing.bytes.end()),
                            existing.patchSetId};
                        survivingTailPieces.push_back(std::move(suffix));
                    }
                    state.change(state.patches, edit.patchChanges, i, std::optional<PjPatch>{}, true);
                }
                for (auto it = survivingTailPieces.rbegin(); it != survivingTailPieces.rend(); ++it) {
                    if (it->orig != it->bytes) {
                        state.change(state.patches, edit.patchChanges, state.patches.size(), std::optional<PjPatch>{std::move(*it)});
                    }
                }

                PjPatch spanPatch{spanStart, {}, value.bytes, value.setId};
                spanPatch.orig.assign(state.pristine.begin() + offset, state.pristine.begin() + offset + value.bytes.size());
                // Only record a patch row if at least one byte differs from pristine; if the user restored
                // the exact pristine string, the overlapping patches were cleanly reverted above!
                if (spanPatch.orig != spanPatch.bytes) {
                    state.change(state.patches, edit.patchChanges, state.patches.size(), std::optional<PjPatch>{std::move(spanPatch)});
                }
                state.potentialImageChange = true;
            }
        }, command);
        // Composition reconstructs its own pristine image; release the capture
        // scratch first so a large edit does not retain two baseline buffers.
        std::vector<uint8_t>().swap(state.pristine);
        if (!finishPatchPreparation(prepared)) prepared.state_.reset();
    } catch (const std::bad_alloc&) { reject("Insufficient memory to prepare the complete patch transaction."); }
      catch (const std::length_error&) { reject("The patch transaction exceeded a bounded container limit."); }
      catch (const std::invalid_argument& error) { reject(error.what()); }
    return prepared;
}

bool DocumentContext::finishPatchPreparation(PreparedDocumentPatch& prepared) {
    auto& state = *prepared.state_;
    auto& result = prepared.result_;
    const auto plan = BuildPatchSetPlan(state.patches, state.sets);
    if (!plan.success) {
        // Removing earlier rows changes desired indices. If the retained
        // source is already malformed, name its visible row before reporting
        // any failure in the unpublished selection.
        const auto currentPlan = BuildPatchSetPlan(project_.patches, project_.patchSets);
        result.error = planError(currentPlan.success ? plan : currentPlan);
        return false;
    }
    const bool changed = !sameRows(state.patches, project_.patches) ||
        !sameRows(state.sets, project_.patchSets) || (state.hotPatchesCaptured && !sameRows(state.hotPatches, project_.hotPatches));
    if (!changed) { result.status = DocumentEditStatus::Unchanged; return true; }
    if (!state.replay && !state.barrier) {
        auto& edit = state.history.front();
        // Charge actual retained capacity, including unused vector slots and
        // the detached list node. Source capacities are only an early bound.
        size_t bytes = sizeof(DocumentProjectEdit) + 2 * sizeof(void*) + edit.label.capacity() + 1;
        const auto charge = [&](size_t count) {
            bytes = count > kDocumentHistoryBytes - (std::min)(bytes, kDocumentHistoryBytes)
                ? kDocumentHistoryBytes + 1 : bytes + count;
        };
        const auto rows = [&](const auto& changes) {
            charge(changes.capacity() * sizeof(typename std::decay_t<decltype(changes)>::value_type));
            for (const auto& change : changes) {
                if (change.before) charge(retained(*change.before));
                if (change.after) charge(retained(*change.after));
            }
        };
        rows(edit.patchChanges); rows(edit.patchSetChanges); rows(edit.hotPatchChanges);
        edit.retainedBytes = bytes;
        state.barrier = bytes > kDocumentHistoryBytes;
    }
    auto transition = std::make_shared<PatchSetImageResult>();
    if (state.potentialImageChange) {
        *transition = BuildPatchSetTransitionImage(binary_, project_.patches, project_.patchSets, state.patches, state.sets);
        if (!transition->success) { result.error = imageError(*transition); return false; }
        state.imageChanged = transition->changedByteCount != 0;
        if (state.imageChanged && !binary_.preparePatchedImage(std::move(transition->image), state.image)) {
            result.error = "Insufficient memory to own the prepared patch image."; return false;
        }
        // Metadata-only transitions must not hide a whole-file allocation in
        // the otherwise small immutable UI result.
        std::vector<uint8_t>().swap(transition->image);
    } else transition->success = true;
    result.patchTransition = std::move(transition);
    result.historyBarrier = state.barrier;
    result.domains = DocumentPatches;
    result.status = DocumentEditStatus::Applied;
    return true;
}

DocumentEditResult DocumentContext::commitPatchEdit(PreparedDocumentPatch&& prepared,
    DocumentLiveImageCommit liveImageCommit) {
    if (!prepared.ready()) return std::move(prepared.result_);
    DocumentEditResult result;
    if (tryCommitPatchEdit(std::move(prepared), result, liveImageCommit) == DocumentPatchCommitAttempt::Stale)
        result.error = "The document or image changed after patch preparation.";
    return result;
}

DocumentPatchCommitAttempt DocumentContext::tryCommitPatchEdit(PreparedDocumentPatch&& prepared,
    DocumentEditResult& result, DocumentLiveImageCommit liveImageCommit) noexcept {
    static_assert(std::is_nothrow_move_assignable_v<DocumentEditResult>);
    result = {};
    if (!prepared.ready()) return DocumentPatchCommitAttempt::NotPrepared;
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket) || project_.patchRecoveryPending ||
        (state.imageChanged && !binary_.acceptsPreparedPatchedImage(state.image)))
        return DocumentPatchCommitAttempt::Stale;
    if (prepared.result_.status == DocumentEditStatus::Unchanged) {
        result = std::move(prepared.result_);
        prepared.state_.reset();
        return DocumentPatchCommitAttempt::Unchanged;
    }
    // Every allocation, validation and history decision is complete. The
    // image, tables and history publish on their sole owner's thread together.
    if (state.imageChanged) retireWorkers();
    if (state.imageChanged) {
        // Owner-thread only: accepts was checked above, and retirement cannot
        // mutate the image. There is no fallible image operation after this.
        const bool installed = binary_.commitPreparedPatchedImage(std::move(state.image));
        assert(installed);
        if (!installed) std::terminate();
        cache_.clear();
        if (!binary_.isMappedImage() || liveImageCommit == DocumentLiveImageCommit::InvalidateMappedIdentity)
            invalidateDebugImageIdentity();
    }
    project_.patches.swap(state.patches); project_.patchSets.swap(state.sets);
    if (state.hotPatchesCaptured) project_.hotPatches.swap(state.hotPatches);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& destination = state.redo ? projectUndo_ : projectRedo_;
        destination.splice(destination.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear(); }
    markDirty(); trimProjectHistory();
    prepared.state_.reset();
    result = std::move(prepared.result_);
    return DocumentPatchCommitAttempt::Applied;
}

DocumentEditResult DocumentContext::editPatches(const DocumentEditTicket& ticket,
    const DocumentPatchCommand& command, std::string label, DocumentLiveImageCommit liveImageCommit) {
    return commitPatchEdit(preparePatchEdit(ticket, command, std::move(label)), liveImageCommit);
}

PreparedDocumentPatch DocumentContext::preparePatchReplay(bool redo) {
    PreparedDocumentPatch prepared;
    try {
        const auto& edit = (redo ? projectRedo_ : projectUndo_).back();
        prepared.state_ = std::make_unique<PreparedDocumentPatch::State>();
        auto& state = *prepared.state_;
        state.ticket = editTicket(); state.replay = true; state.redo = redo;
        state.patches = project_.patches; state.sets = project_.patchSets;
        state.hotPatchesCaptured = !edit.hotPatchChanges.empty();
        if (state.hotPatchesCaptured) state.hotPatches = project_.hotPatches;
        if (!replayRows(state.patches, edit.patchChanges, redo) ||
            !replayRows(state.sets, edit.patchSetChanges, redo) ||
            !replayRows(state.hotPatches, edit.hotPatchChanges, redo)) {
            prepared.result_.error = "The patch history no longer matches the document.";
            prepared.state_.reset(); return prepared;
        }
        state.potentialImageChange = true;
        if (!finishPatchPreparation(prepared)) prepared.state_.reset();
    } catch (const std::bad_alloc&) {
        prepared.state_.reset(); prepared.result_.error = "Insufficient memory to prepare patch history.";
    } catch (const std::length_error&) {
        prepared.state_.reset(); prepared.result_.error = "Patch history exceeded a bounded container limit.";
    }
    return prepared;
}

struct PreparedDocumentPatchRecovery::State {
    DocumentEditTicket ticket;
    uint64_t pristineRevision = 0;
    bool pending = true;
    std::optional<std::vector<PjPatch>> patches;
    BinaryFile::PreparedPatchImage image;
};
PreparedDocumentPatchRecovery::PreparedDocumentPatchRecovery() = default;
PreparedDocumentPatchRecovery::~PreparedDocumentPatchRecovery() = default;
PreparedDocumentPatchRecovery::PreparedDocumentPatchRecovery(PreparedDocumentPatchRecovery&&) noexcept = default;
PreparedDocumentPatchRecovery& PreparedDocumentPatchRecovery::operator=(PreparedDocumentPatchRecovery&&) noexcept = default;

PreparedDocumentPatchRecovery DocumentContext::prepareSavedPatchRecovery(
    const DocumentEditTicket& ticket, const DocumentPatchRecoveryCommand& command) {
    PreparedDocumentPatchRecovery prepared;
    auto reject = [&](const char* error) {
        prepared.state_.reset();
        prepared.result_ = {};
        prepared.result_.error = error;
    };
    if (!validEditTicket(ticket)) {
        reject("The document or image changed before saved patch recovery."); return prepared;
    }
    const auto* forget = std::get_if<ForgetSavedDocumentPatch>(&command);
    if (!project_.patchRecoveryPending) {
        if (forget) reject("There is no unapplied saved patch selection to forget from.");
        else try {
            prepared.state_ = std::make_unique<PreparedDocumentPatchRecovery::State>();
            prepared.state_->ticket = ticket;
            prepared.state_->pending = false;
            prepared.result_.status = DocumentPatchRecoveryStatus::Recovered;
        } catch (const std::bad_alloc&) {
            reject("Insufficient memory to prepare the saved patch recovery check.");
        }
        return prepared;
    }
    if (project_.patchRecoveryImageRevision != binary_.imageRevision()) {
        reject("The pristine recovery image changed; reopen this document before retrying."); return prepared;
    }
    if (forget && forget->index >= project_.patches.size()) {
        reject("The saved patch row no longer exists."); return prepared;
    }
    try {
        prepared.state_ = std::make_unique<PreparedDocumentPatchRecovery::State>();
        auto& state = *prepared.state_;
        state.ticket = ticket;
        state.pristineRevision = project_.patchRecoveryImageRevision;
        if (forget) {
            state.patches = project_.patches;
            state.patches->erase(state.patches->begin() + forget->index);
        }
        auto selection = std::make_shared<PatchSetImageResult>(BuildPatchSetImageForSelection(
            binary_, state.patches ? *state.patches : project_.patches,
            project_.patchSets, {}, PatchSetImageSource::Pristine));
        if (!selection->success && (selection->error == PatchSetImageError::AllocationFailure ||
            selection->currentPlan.error == PjPatchSetPlanError::AllocationFailure ||
            selection->desiredPlan.error == PjPatchSetPlanError::AllocationFailure)) {
            reject("Insufficient memory to prepare the complete saved patch recovery."); return prepared;
        }
        auto& result = prepared.result_;
        result.status = selection->success ? DocumentPatchRecoveryStatus::Recovered : DocumentPatchRecoveryStatus::Pending;
        result.recordsChanged = forget != nullptr;
        result.historyBarrier = forget != nullptr;
        result.imageChanged = selection->success && selection->changedByteCount != 0;
        if (!selection->success) result.error = imageError(*selection);
        if (result.imageChanged && !binary_.preparePatchedImage(std::move(selection->image), state.image)) {
            reject("Insufficient memory to own the prepared saved patch image."); return prepared;
        }
        std::vector<uint8_t>().swap(selection->image);
        result.selection = std::move(selection);
    } catch (const std::bad_alloc&) {
        reject("Insufficient memory to prepare the complete saved patch recovery.");
    } catch (const std::length_error&) {
        reject("Saved patch recovery exceeded a bounded container limit.");
    }
    return prepared;
}

DocumentPatchRecoveryResult DocumentContext::commitSavedPatchRecovery(PreparedDocumentPatchRecovery&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket) || project_.patchRecoveryPending != state.pending ||
        (state.pending && (project_.patchRecoveryImageRevision != state.pristineRevision ||
                           binary_.imageRevision() != state.pristineRevision)) ||
        (prepared.result_.imageChanged && !binary_.acceptsPreparedPatchedImage(state.image))) {
        DocumentPatchRecoveryResult refused;
        refused.error = "The document or pristine image changed after saved patch recovery was prepared.";
        return refused;
    }
    if (!state.pending) return std::move(prepared.result_);
    // Preparation owns every allocation. Publication on the document owner
    // cannot retire work and then discover a fallible image/history operation.
    if (prepared.result_.imageChanged) {
        retireWorkers();
        const bool installed = binary_.commitPreparedPatchedImage(std::move(state.image));
        assert(installed);
        if (!installed) std::terminate();
        cache_.clear();
        invalidateDebugImageIdentity();
    }
    if (state.patches) {
        project_.patches.swap(*state.patches);
        clearProjectHistory();
        markDirty();
    }
    if (prepared.result_.recovered()) {
        project_.patchRecoveryPending = false;
        project_.patchRecoveryImageRevision = 0;
    }
    prepared.state_.reset();
    return std::move(prepared.result_);
}

DocumentPatchRecoveryResult DocumentContext::recoverSavedPatches(const DocumentEditTicket& ticket,
    const DocumentPatchRecoveryCommand& command) {
    return commitSavedPatchRecovery(prepareSavedPatchRecovery(ticket, command));
}
} // namespace ds
