#include "DocumentContext.h"
#include "ProjectCodecCommon.h"
#include <array>
#include <stdexcept>

namespace ds {
namespace {
using Row = ConnectionEnvelope;
using Change = DocumentProjectEdit::ConnectionChange;
auto strings(const Row& row) noexcept {
    return std::array<const std::string*, 8>{&row.type, &row.source, &row.projectId,
        &row.artifactId, &row.address, &row.method, &row.payloadJson, &row.timestamp};
}
bool same(const Row& a, const Row& b) noexcept {
    const auto left = strings(a), right = strings(b);
    for (size_t i = 0; i < left.size(); ++i) if (*left[i] != *right[i]) return false;
    return true;
}
size_t textBytes(const Row& row, bool capacity) noexcept {
    size_t total = 0;
    for (const auto* field : strings(row)) {
        const auto bytes = capacity ? field->capacity() : field->size();
        if (bytes >= SIZE_MAX - total) return SIZE_MAX;
        total += bytes + 1;
    }
    return total;
}
bool take(size_t& remaining, size_t amount) noexcept {
    if (amount > remaining) return false;
    remaining -= amount; return true;
}
struct JsonBudget {
    size_t nodes = project_codec::kProjectJsonLimits.maxNodes - 2;
    size_t strings = project_codec::kProjectJsonLimits.maxStringBytes;
    bool consume(const json::Value& value) noexcept {
        if (!take(nodes, 1) || !take(strings, value.str.size())) return false;
        for (const auto& child : value.arr) if (!consume(child)) return false;
        for (const auto& [key, child] : value.obj)
            if (!take(strings, key.size()) || !consume(child)) return false;
        return true;
    }
};
// Validate only the prospective retained timeline. Evicted payloads need no
// parser work. A final checked store still validates the complete project.
bool timelineFits(const std::vector<Row>& old, size_t first, const Row& appended) {
    size_t bytes = project_codec::kMaxProjectSidecarBytes;
    for (size_t i = first; i < old.size(); ++i) if (!take(bytes, textBytes(old[i], false))) return false;
    if (!take(bytes, textBytes(appended, false))) return false;
    JsonBudget budget;
    const auto inspect = [&](const Row& row) {
        // Envelope object + seven scalar values. Payload accounts its own root.
        if (!take(budget.nodes, 8) || !take(budget.strings, 60)) return false;
        const auto fields = strings(row);
        for (size_t i = 0; i < fields.size(); ++i) if (i != 6) {
            if (!ProjectNotesFitPersistenceBudget(*fields[i]) || !take(budget.strings, fields[i]->size())) return false;
        }
        auto limits = project_codec::kProjectJsonLimits;
        limits.maxDepth -= 3; // project object, timeline array, envelope object
        limits.maxNodes = budget.nodes; limits.maxStringBytes = budget.strings;
        json::Value payload;
        return json::Parse(row.payloadJson.empty() ? "{}" : row.payloadJson, payload, limits) &&
            payload.isObj() && budget.consume(payload);
    };
    for (size_t i = first; i < old.size(); ++i) if (!inspect(old[i])) return false;
    return inspect(appended);
}
size_t historyBytes(const DocumentProjectEdit& edit, bool capacity) noexcept {
    size_t remaining = kDocumentHistoryBytes;
    if (!take(remaining, sizeof(edit) + 2 * sizeof(void*)) ||
        !take(remaining, edit.label.capacity() + 1)) return kDocumentHistoryBytes + 1;
    const auto& change = *edit.connectionChange;
    if (!take(remaining, (capacity ? change.removedPrefix.capacity() : change.removedPrefix.size()) * sizeof(Row)))
        return kDocumentHistoryBytes + 1;
    for (const auto& row : change.removedPrefix)
        if (!take(remaining, textBytes(row, capacity))) return kDocumentHistoryBytes + 1;
    if (change.appended && !take(remaining, textBytes(*change.appended, capacity))) return kDocumentHistoryBytes + 1;
    return kDocumentHistoryBytes - remaining;
}
} // namespace

struct PreparedDocumentConnections::State {
    DocumentEditTicket ticket;
    uint64_t generation = 0;
    std::vector<Row> rows;
    size_t from = 0, to = 0, count = 0;
    std::list<DocumentProjectEdit> history;
    std::string staleError = "The document or timeline changed; the saved events were kept. Review the current timeline.";
    const DocumentProjectEdit* replayEntry = nullptr;
    bool replay = false, redo = false, barrier = false;
    void prepareRows(const std::vector<Row>& old, size_t removePrefix, const Row* appended) {
        from = removePrefix; to = 0; count = old.size() - removePrefix;
        rows.resize(count + (appended ? 1 : 0));
        if (appended) rows.back() = *appended;
    }
    bool prepareReplay(const std::vector<Row>& old, const Change& change, bool forward) {
        if (change.beforeSize > kDocumentConnectionLoadedEntries || change.removedPrefix.size() > change.beforeSize) return false;
        const size_t survivors = change.beforeSize - change.removedPrefix.size();
        if (forward) {
            if (old.size() != change.beforeSize) return false;
            for (size_t i = 0; i < change.removedPrefix.size(); ++i)
                if (!same(old[i], change.removedPrefix[i])) return false;
            prepareRows(old, change.removedPrefix.size(), change.appended ? &*change.appended : nullptr);
        } else {
            if (old.size() != survivors + (change.appended ? 1 : 0) ||
                (change.appended && !same(old.back(), *change.appended))) return false;
            rows.resize(change.beforeSize);
            for (size_t i = 0; i < change.removedPrefix.size(); ++i) rows[i] = change.removedPrefix[i];
            from = 0; to = change.removedPrefix.size(); count = survivors;
        }
        return true;
    }
    void publish(std::vector<Row>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<Row>);
        for (size_t i = 0; i < count; ++i) rows[to + i] = std::move(destination[from + i]);
        destination.swap(rows);
    }
};
PreparedDocumentConnections::PreparedDocumentConnections() = default;
PreparedDocumentConnections::~PreparedDocumentConnections() = default;
PreparedDocumentConnections::PreparedDocumentConnections(PreparedDocumentConnections&&) noexcept = default;
PreparedDocumentConnections& PreparedDocumentConnections::operator=(PreparedDocumentConnections&&) noexcept = default;

DocumentConnectionsDraft DocumentContext::beginConnectionsDraft() const noexcept {
    DocumentConnectionsDraft draft;
    if (open() && binary_.loaded()) { draft.ticket_ = editTicket(); draft.generation_ = connectionGeneration_; }
    return draft;
}
DocumentConnectionsDraft DocumentContext::retryConnectionsDraft(const DocumentConnectionsDraft& draft) const noexcept {
    const auto current = editTicket();
    if (!draft || draft.ticket_.document != current.document || draft.ticket_.imageGeneration != current.imageGeneration ||
        draft.ticket_.imageRevision != current.imageRevision || draft.generation_ != connectionGeneration_) return {};
    return beginConnectionsDraft();
}
bool DocumentContext::validConnectionsDraft(const DocumentConnectionsDraft& draft) const noexcept {
    return draft && draft.generation_ == connectionGeneration_ && validEditTicket(draft.ticket_);
}

PreparedDocumentConnections DocumentContext::prepareConnectionsEdit(const DocumentConnectionsDraft& draft,
    const DocumentConnectionsCommand& command, std::string label) {
    PreparedDocumentConnections prepared;
    try {
        if (!validConnectionsDraft(draft)) throw std::invalid_argument("The project or timeline changed. Review and retry this draft; start a new draft after an image or timeline replacement.");
        const auto& old = project_.connectionEvents;
        if (old.size() > kDocumentConnectionLoadedEntries) throw std::invalid_argument("The timeline exceeds the saved 8,192-event limit.");
        prepared.state_ = std::make_unique<PreparedDocumentConnections::State>();
        auto& state = *prepared.state_; state.ticket = draft.ticket_; state.generation = draft.generation_;
        std::optional<Row> appended;
        size_t removed = old.size();
        if (const auto* append = std::get_if<AppendDocumentConnection>(&command)) {
            if (textBytes(append->event, false) > project_codec::kMaxProjectSidecarBytes)
                throw std::invalid_argument("The event exceeds the 64 MiB project preparation budget.");
            std::string error;
            if (!ValidateConnectionEnvelope(append->event, &error)) throw std::invalid_argument(error);
            appended = append->event;
            json::Value payload;
            if (!json::Parse(appended->payloadJson.empty() ? "{}" : appended->payloadJson, payload) || !payload.isObj())
                throw std::invalid_argument("The event payload must remain a bounded JSON object.");
            appended->payloadJson = json::Dump(payload, false);
            removed = old.size() >= kDocumentConnectionAppendRetention ? old.size() + 1 - kDocumentConnectionAppendRetention : 0;
            if (!timelineFits(old, removed, *appended))
                throw std::invalid_argument("The retained timeline exceeds the project JSON text, depth or node budget.");
        } else if (old.empty()) { prepared.result_.status = DocumentEditStatus::Unchanged; return prepared; }
        state.prepareRows(old, removed, appended ? &*appended : nullptr);
        DocumentProjectEdit edit; edit.kind = DocumentEditKind::Connections; edit.connectionsTransaction = true;
        edit.label = std::move(label); edit.connectionChange.emplace();
        auto& delta = *edit.connectionChange; delta.beforeSize = old.size();
        // Preflight changed text before copying it; large supported clear/evict
        // still succeeds with an explicit barrier instead of a huge throwaway copy.
        size_t remaining = kDocumentHistoryBytes;
        state.barrier = !take(remaining, sizeof(edit) + 2 * sizeof(void*)) ||
            !take(remaining, edit.label.capacity() + 1) || !take(remaining, removed * sizeof(Row));
        for (size_t i = 0; i < removed && !state.barrier; ++i) state.barrier = !take(remaining, textBytes(old[i], false));
        if (appended && !state.barrier) state.barrier = !take(remaining, textBytes(*appended, false));
        if (!state.barrier) {
            delta.removedPrefix.assign(old.begin(), old.begin() + removed); delta.appended = std::move(appended);
            edit.retainedBytes = historyBytes(edit, true); state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
            if (!state.barrier) state.history.push_back(std::move(edit));
        }
        prepared.result_.status = DocumentEditStatus::Applied;
        prepared.result_.domains = DocumentConnections; prepared.result_.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare the complete timeline edit; saved events were kept."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
DocumentEditResult DocumentContext::commitConnectionsEdit(PreparedDocumentConnections&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto state = std::move(prepared.state_);
    const auto& source = state->redo ? projectRedo_ : projectUndo_;
    if (!validEditTicket(state->ticket) || state->generation != connectionGeneration_ ||
        (state->replay && (source.empty() || &source.back() != state->replayEntry || !source.back().connectionsTransaction))) {
        DocumentEditResult result; result.error = std::move(state->staleError); return result;
    }
    if (!prepared.result_.applied()) return std::move(prepared.result_);
    state->publish(project_.connectionEvents);
    if (state->replay) {
        auto& from = state->redo ? projectRedo_ : projectUndo_;
        auto& to = state->redo ? projectUndo_ : projectRedo_;
        to.splice(to.end(), from, std::prev(from.end()));
    } else if (state->barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state->history); projectRedo_.clear(); }
    markDirty(); if (!++connectionGeneration_) ++connectionGeneration_;
    trimProjectHistory(); return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editConnections(const DocumentConnectionsDraft& draft,
    const DocumentConnectionsCommand& command, std::string label) {
    return commitConnectionsEdit(prepareConnectionsEdit(draft, command, std::move(label)));
}
PreparedDocumentConnections DocumentContext::prepareConnectionsReplay(const DocumentEditTicket& ticket, bool redo) {
    PreparedDocumentConnections prepared;
    try {
        const auto& source = redo ? projectRedo_ : projectUndo_;
        if (!validEditTicket(ticket) || source.empty() || !source.back().connectionsTransaction || !source.back().connectionChange)
            throw std::invalid_argument("The selected timeline history no longer belongs to the current document.");
        prepared.state_ = std::make_unique<PreparedDocumentConnections::State>();
        auto& state = *prepared.state_; state.ticket = ticket; state.generation = connectionGeneration_;
        state.replay = true; state.redo = redo; state.replayEntry = &source.back();
        if (!state.prepareReplay(project_.connectionEvents, *source.back().connectionChange, redo))
            throw std::invalid_argument("Timeline history does not match the current saved events.");
        prepared.result_.status = DocumentEditStatus::Applied; prepared.result_.domains = DocumentConnections;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare timeline history; saved events were kept."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
} // namespace ds
