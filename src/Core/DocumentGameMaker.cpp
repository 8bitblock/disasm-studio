#include "DocumentContext.h"
#include "GameMakerArchive.h"
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace ds {
namespace {
constexpr size_t absent = SIZE_MAX;
bool validRow(const GmlSavedBreakpoint& row) noexcept { return GmlLocationHasIdentity(row.location); }
bool validRow(const GmlSavedWatch& row) noexcept {
    return GmlVariableTargetPersistent(row.target) && row.label.size() <= kDocumentGmlWatchLabelBytes;
}
size_t strings(const GmlSavedBreakpoint&) noexcept { return 0; }
size_t strings(const GmlSavedWatch& row) noexcept { return row.target.variableName.capacity() + row.label.capacity() + 2; }
size_t addBytes(size_t a, size_t b) noexcept { return b > SIZE_MAX - a ? SIZE_MAX : a + b; }
template<class Row> size_t retained(const std::vector<DocumentOverrideChange<Row>>& delta) noexcept {
    size_t bytes = delta.capacity() > SIZE_MAX / sizeof(DocumentOverrideChange<Row>) ? SIZE_MAX : delta.capacity() * sizeof(DocumentOverrideChange<Row>);
    for (const auto& change : delta) {
        if (change.before) bytes = addBytes(bytes, strings(*change.before));
        if (change.after) bytes = addBytes(bytes, strings(*change.after));
    }
    return bytes;
}
// Destination storage and only changed strings are prepared before publication.
// Existing strings move once at commit; retained duplicate rows keep their order.
template<class Row> struct PreparedRows {
    std::vector<Row> rows;
    std::vector<size_t> sources;
    bool changed = false;
    bool prepare(const std::vector<Row>& original, const std::vector<DocumentOverrideChange<Row>>& delta, bool forward) {
        if (delta.empty()) return true;
        if (original.size() > 4096 || delta.size() > 4096) return false;
        size_t size = original.size();
        std::vector<bool> removed(size, false);
        for (const auto& change : delta) {
            const auto& before = forward ? change.before : change.after;
            const auto& after = forward ? change.after : change.before;
            const size_t index = forward ? change.beforeIndex : change.afterIndex;
            if (!before && !after) return false;
            if (before) {
                if (index >= original.size() || removed[index] || original[index] != *before) return false;
                removed[index] = true; --size;
            }
            if (after) ++size;
        }
        if (size > 4096) return false;
        rows.resize(size); sources.assign(size, absent);
        std::vector<bool> filled(size, false);
        for (const auto& change : delta) {
            const auto& after = forward ? change.after : change.before;
            if (!after) continue;
            const size_t index = forward ? change.afterIndex : change.beforeIndex;
            if (index >= size || filled[index] || !validRow(*after)) return false;
            rows[index] = *after; filled[index] = true;
        }
        size_t to = 0;
        for (size_t from = 0; from < original.size(); ++from) if (!removed[from]) {
            while (to < size && filled[to]) ++to;
            if (to == size) return false;
            sources[to] = from; filled[to++] = true;
        }
        changed = true; return true;
    }
    void commit(std::vector<Row>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<Row>);
        if (!changed) return;
        for (size_t i = 0; i < rows.size(); ++i)
            if (sources[i] != absent) rows[i] = std::move(destination[sources[i]]);
        destination.swap(rows);
    }
};
bool exactLocation(const BinaryFile& binary, const GmlCodeLocation& location) noexcept {
    const auto archive = binary.gameMakerArchive();
    if (!archive || !archive->ok || !GmlLocationHasIdentity(location) || location.archiveHash != binary.contentHash() ||
        location.codeIndex >= archive->code.size()) return false;
    const auto& code = archive->code[location.codeIndex];
    return code.index == location.codeIndex && code.parentIndex == location.parentCodeIndex &&
        location.byteOffset >= code.entryOffset && location.byteOffset < code.bytecodeLength &&
        code.bytecodeOffset <= UINT64_MAX - location.byteOffset &&
        archive->isInstructionOffset(code.bytecodeOffset + location.byteOffset);
}
}
struct PreparedDocumentGameMaker::State {
    DocumentEditTicket ticket;
    PreparedRows<GmlSavedBreakpoint> breakpoints;
    PreparedRows<GmlSavedWatch> watches;
    std::list<DocumentProjectEdit> history;
    const DocumentProjectEdit* replayEntry = nullptr;
    std::string staleError = "The document, image or project changed during the GML edit; retry from the current row.";
    bool replay = false, redo = false, barrier = false;
    bool prepare(const ProjectState& project, const DocumentProjectEdit& edit, bool forward, DocumentEditResult& result) {
        if (!breakpoints.prepare(project.gmlBreakpoints, edit.gmlBreakpointChanges, forward) ||
            !watches.prepare(project.gmlWatches, edit.gmlWatchChanges, forward)) return false;
        result.domains = (breakpoints.changed ? DocumentGmlBreakpoints : 0) | (watches.changed ? DocumentGmlWatches : 0);
        return true;
    }
};
PreparedDocumentGameMaker::PreparedDocumentGameMaker() = default;
PreparedDocumentGameMaker::~PreparedDocumentGameMaker() = default;
PreparedDocumentGameMaker::PreparedDocumentGameMaker(PreparedDocumentGameMaker&&) noexcept = default;
PreparedDocumentGameMaker& PreparedDocumentGameMaker::operator=(PreparedDocumentGameMaker&&) noexcept = default;

PreparedDocumentGameMaker DocumentContext::prepareGameMakerEdit(const DocumentEditTicket& ticket,
    const DocumentGameMakerCommand& command, std::string label) {
    PreparedDocumentGameMaker prepared;
    try {
        if (!validEditTicket(ticket)) throw std::invalid_argument("The document, image or project revision changed; reopen the GML edit.");
        if (project_.gmlBreakpoints.size() > kGmlMaxBreakpoints || project_.gmlWatches.size() > kGmlMaxWatches)
            throw std::invalid_argument("Saved GML intent exceeds its row limit.");
        prepared.state_ = std::make_unique<PreparedDocumentGameMaker::State>();
        auto& state = *prepared.state_; state.ticket = ticket;
        DocumentProjectEdit edit; edit.kind = DocumentEditKind::GameMaker; edit.gameMakerTransaction = true; edit.label = std::move(label);
        std::visit([&](const auto& value) {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, AddDocumentGmlBreakpoints>) {
                if (value.locations.size() > kGmlMaxBreakpoints) throw std::invalid_argument("The GML breakpoint batch exceeds 4096 locations.");
                size_t appended = 0;
                for (const auto& location : value.locations) {
                    if (!exactLocation(binary_, location)) throw std::invalid_argument("New GML breakpoints require a current exact archive instruction.");
                    const auto& rows = project_.gmlBreakpoints;
                    const auto found = std::find_if(rows.begin(), rows.end(), [&](const auto& row) { return row.location == location; });
                    if (found != rows.end() && found->enabled) continue;
                    if (std::any_of(edit.gmlBreakpointChanges.begin(), edit.gmlBreakpointChanges.end(), [&](const auto& change) { return change.after && change.after->location == location; })) continue;
                    if (found != rows.end()) {
                        const size_t index = static_cast<size_t>(found - rows.begin());
                        edit.gmlBreakpointChanges.push_back({index, index, *found, GmlSavedBreakpoint{location, true}});
                    } else {
                        if (rows.size() + appended == kGmlMaxBreakpoints) {
                            prepared.result_.error = "The GML breakpoint limit was reached; the accepted prefix was saved."; break;
                        }
                        edit.gmlBreakpointChanges.push_back({0, rows.size() + appended++, {}, GmlSavedBreakpoint{location, true}});
                    }
                }
            } else if constexpr (std::is_same_v<T, ToggleDocumentGmlBreakpoint>) {
                if (!exactLocation(binary_, value.location)) throw std::invalid_argument("GML breakpoint toggles require a current exact archive instruction.");
                const auto& rows = project_.gmlBreakpoints;
                const auto found = std::find_if(rows.begin(), rows.end(), [&](const auto& row) { return row.location == value.location; });
                if (found != rows.end()) edit.gmlBreakpointChanges.push_back({static_cast<size_t>(found - rows.begin()), 0, *found, {}});
                else {
                    if (rows.size() == kGmlMaxBreakpoints) throw std::invalid_argument("The GML breakpoint limit has been reached.");
                    edit.gmlBreakpointChanges.push_back({0, rows.size(), {}, GmlSavedBreakpoint{value.location, true}});
                }
            } else if constexpr (std::is_same_v<T, SetDocumentGmlBreakpointEnabled> || std::is_same_v<T, RemoveDocumentGmlBreakpoint>) {
                const auto& rows = project_.gmlBreakpoints;
                if (value.index >= rows.size() || rows[value.index] != value.expected) throw std::invalid_argument("The selected saved GML breakpoint changed; retry from the current row.");
                if constexpr (std::is_same_v<T, RemoveDocumentGmlBreakpoint>) edit.gmlBreakpointChanges.push_back({value.index, 0, value.expected, {}});
                else if (value.expected.enabled != value.enabled) edit.gmlBreakpointChanges.push_back({value.index, value.index, value.expected, GmlSavedBreakpoint{value.expected.location, value.enabled}});
            } else if constexpr (std::is_same_v<T, AppendDocumentGmlWatch>) {
                if (!binary_.gameMakerArchive() || !validRow(value.watch) || value.watch.target.archiveHash != binary_.contentHash())
                    throw std::invalid_argument("Saved GML watches need a current archive and a bounded global or unique-object symbolic target.");
                const auto& rows = project_.gmlWatches;
                if (std::any_of(rows.begin(), rows.end(), [&](const auto& row) { return row.target == value.watch.target; })) return;
                if (rows.size() == kGmlMaxWatches) throw std::invalid_argument("The GML watch limit has been reached.");
                edit.gmlWatchChanges.push_back({0, rows.size(), {}, value.watch});
            } else if constexpr (std::is_same_v<T, RemoveDocumentGmlWatch>) {
                const auto& rows = project_.gmlWatches;
                if (value.index >= rows.size() || rows[value.index] != value.expected) throw std::invalid_argument("The selected saved GML watch changed; retry from the current row.");
                edit.gmlWatchChanges.push_back({value.index, 0, value.expected, {}});
            }
        }, command);
        if (!state.prepare(project_, edit, true, prepared.result_)) throw std::invalid_argument("Saved GML intent no longer matches the document or exceeds its limits.");
        if (!prepared.result_.domains) { prepared.result_.status = DocumentEditStatus::Unchanged; return prepared; }
        edit.retainedBytes = addBytes(sizeof(edit) + 2 * sizeof(void*), edit.label.capacity() + 1);
        edit.retainedBytes = addBytes(edit.retainedBytes, retained(edit.gmlBreakpointChanges));
        edit.retainedBytes = addBytes(edit.retainedBytes, retained(edit.gmlWatchChanges));
        state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
        if (!state.barrier) state.history.push_back(std::move(edit));
        prepared.result_.status = DocumentEditStatus::Applied; prepared.result_.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare the complete saved GML edit."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
DocumentEditResult DocumentContext::commitGameMakerEdit(PreparedDocumentGameMaker&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    const auto& replaySource = state.redo ? projectRedo_ : projectUndo_;
    if (!validEditTicket(state.ticket) || (state.replay && (replaySource.empty() || &replaySource.back() != state.replayEntry))) {
        DocumentEditResult result; result.error = std::move(state.staleError); return result;
    }
    if (prepared.result_.status == DocumentEditStatus::Unchanged) return std::move(prepared.result_);
    state.breakpoints.commit(project_.gmlBreakpoints); state.watches.commit(project_.gmlWatches);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& target = state.redo ? projectUndo_ : projectRedo_;
        target.splice(target.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear(); }
    markDirty(); trimProjectHistory(); prepared.state_.reset(); return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editGameMaker(const DocumentEditTicket& ticket, const DocumentGameMakerCommand& command, std::string label) {
    return commitGameMakerEdit(prepareGameMakerEdit(ticket, command, std::move(label)));
}
PreparedDocumentGameMaker DocumentContext::prepareGameMakerReplay(const DocumentEditTicket& ticket, bool redo) {
    PreparedDocumentGameMaker prepared;
    try {
        const auto& source = redo ? projectRedo_ : projectUndo_;
        if (!validEditTicket(ticket) || source.empty() || !source.back().gameMakerTransaction) throw std::invalid_argument("Saved GML history no longer belongs to the current document.");
        prepared.state_ = std::make_unique<PreparedDocumentGameMaker::State>();
        auto& state = *prepared.state_; state.ticket = ticket; state.replay = true; state.redo = redo;
        state.replayEntry = &source.back();
        if (!state.prepare(project_, source.back(), redo, prepared.result_)) throw std::invalid_argument("Saved GML history does not match the current rows.");
        prepared.result_.status = DocumentEditStatus::Applied;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare saved GML history."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
} // namespace ds
