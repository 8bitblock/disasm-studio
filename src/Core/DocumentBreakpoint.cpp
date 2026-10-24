#include "DocumentContext.h"
#include "DocumentEditPreparation.h"
#include "Cond.h"
#include <stdexcept>

namespace ds {
using namespace document_edit_detail;
namespace {
using AddressSet = std::unordered_set<uint64_t>;
using EveryTable = std::unordered_map<uint64_t, uint32_t>;
constexpr size_t preparationTextBudget = 16u * 1024u * 1024u;
struct PreparedSet {
    AddressSet rows, replaced;
    bool changed = false;
    void change(const AddressSet& original, uint64_t address, bool present) {
        if (original.contains(address) == present) return;
        changed = true; replaced.insert(address);
        if (present) rows.insert(address);
    }
    bool finish(const AddressSet& original) {
        size_t count = original.size();
        for (uint64_t address : replaced) if (original.contains(address)) --count;
        count += rows.size();
        if (count > kDocumentBreakpointEntries) return false;
        if (changed) rows.reserve(count);
        return true;
    }
    void commit(AddressSet& destination) noexcept {
        if (!changed) return;
        for (auto it = destination.begin(); it != destination.end();) {
            auto at = it++;
            if (!replaced.contains(*at)) rows.insert(destination.extract(at));
        }
        destination.swap(rows);
    }
};
struct PreparedEvery {
    EveryTable rows;
    AddressSet replaced;
    bool changed = false;
    void change(const EveryTable& original, uint64_t address, uint32_t value) {
        const auto found = original.find(address);
        if ((found == original.end() && value <= 1) ||
            (found != original.end() && value > 1 && found->second == value)) return;
        changed = true; replaced.insert(address);
        if (value > 1) rows.emplace(address, value);
    }
    bool finish(const EveryTable& original) {
        size_t count = original.size();
        for (uint64_t address : replaced) if (original.contains(address)) --count;
        count += rows.size();
        if (count > kDocumentBreakpointEntries) return false;
        if (changed) rows.reserve(count);
        return true;
    }
    void commit(EveryTable& destination) noexcept {
        if (!changed) return;
        for (auto it = destination.begin(); it != destination.end();) {
            auto at = it++;
            if (!replaced.contains(at->first)) rows.insert(destination.extract(at));
        }
        destination.swap(rows);
    }
};
DocumentBreakpointIntent intentAt(uint64_t address, const AddressSet& disabled,
    const TextTable& conditions, const EveryTable& everyN) {
    DocumentBreakpointIntent row;
    row.enabled = !disabled.contains(address);
    if (const auto it = conditions.find(address); it != conditions.end()) row.condition = it->second;
    if (const auto it = everyN.find(address); it != everyN.end()) row.everyN = it->second > 1 ? it->second : 0;
    return row;
}
bool matches(uint64_t address, const DocumentBreakpointIntent& row,
    const AddressSet& disabled, const TextTable& conditions, const EveryTable& everyN) {
    const auto condition = conditions.find(address);
    const auto every = everyN.find(address);
    return row.enabled == !disabled.contains(address) &&
        row.condition == (condition == conditions.end() ? std::string_view{} : std::string_view{condition->second}) &&
        row.everyN == (every == everyN.end() || every->second <= 1 ? 0 : every->second);
}
struct PreparedTables {
    PreparedSet disabled;
    PreparedText conditions;
    PreparedEvery everyN;
    bool prepare(const AddressSet& originalDisabled, const TextTable& originalConditions,
        const EveryTable& originalEvery, const std::vector<DocumentBreakpointChange>& changes) {
        if (originalDisabled.size() > kDocumentBreakpointEntries || originalConditions.size() > kDocumentBreakpointEntries ||
            originalEvery.size() > kDocumentBreakpointEntries) return false;
        std::vector<DocumentTextChange> textChanges;
        textChanges.reserve(changes.size());
        for (const auto& change : changes) {
            const uint64_t address = change.address.value();
            if (change.before && !matches(address, *change.before, originalDisabled, originalConditions, originalEvery)) return false;
            disabled.change(originalDisabled, address, change.after && !change.after->enabled);
            everyN.change(originalEvery, address, change.after ? change.after->everyN : 0);
            const auto before = originalConditions.find(address);
            const std::string* after = change.after && !change.after->condition.empty() ? &change.after->condition : nullptr;
            if (before == originalConditions.end() && !after) continue;
            if (before != originalConditions.end() && after && before->second == *after) continue;
            textChanges.push_back({change.address, before == originalConditions.end() ? std::nullopt : std::optional(before->second),
                after ? std::optional(*after) : std::nullopt});
        }
        return disabled.finish(originalDisabled) && everyN.finish(originalEvery) &&
            conditions.prepare(originalConditions, textChanges, true, kDocumentBreakpointConditionBytes);
    }
    void commit(AddressSet& destinationDisabled, TextTable& destinationConditions, EveryTable& destinationEvery) noexcept {
        disabled.commit(destinationDisabled); conditions.commit(destinationConditions); everyN.commit(destinationEvery);
    }
};
bool validSavedIntent(const DocumentBreakpointIntent& row) {
    // Loaded invalid syntax remains visible, removable and replayable. Only a
    // new condition edit validates syntax; address validity belongs to arming.
    return row.condition.size() <= kDocumentBreakpointConditionBytes && row.everyN <= kDocumentBreakpointEveryN;
}
size_t historyBytes(const DocumentProjectEdit& edit) {
    size_t size = sizeof(edit) + 2 * sizeof(void*) + edit.label.capacity() + 1 +
        edit.breakpointChanges.capacity() * sizeof(DocumentBreakpointChange);
    for (const auto& change : edit.breakpointChanges) {
        if (change.before) size += change.before->condition.capacity() + 1;
        if (change.after) size += change.after->condition.capacity() + 1;
    }
    return size;
}
}

struct PreparedDocumentBreakpoint::State {
    DocumentEditTicket ticket;
    std::vector<uint64_t> addresses;
    PreparedTables tables;
    std::list<DocumentProjectEdit> history;
    std::string staleError = "The document, image or project changed before breakpoint intent publication.";
    bool replay = false, redo = false, barrier = false;
    bool prepare(const ProjectState& project, const std::vector<DocumentBreakpointChange>& changes) {
        if (project.breakpoints.size() > kDocumentBreakpointEntries || changes.size() > kDocumentBreakpointEntries) return false;
        if (changes.empty()) return true;
        size_t count = project.breakpoints.size(), remaining = preparationTextBudget;
        std::vector<bool> removed(count, false);
        AddressSet unique; unique.reserve(changes.size());
        for (const auto& change : changes) {
            if ((!change.before && !change.after) || !unique.insert(change.address.value()).second) return false;
            if (change.before) {
                if (change.beforeIndex >= project.breakpoints.size() || removed[change.beforeIndex] ||
                    project.breakpoints[change.beforeIndex] != change.address.value()) return false;
                removed[change.beforeIndex] = true; --count;
                if (change.before->condition.size() > remaining) return false;
                remaining -= change.before->condition.size();
            }
            if (change.after) {
                if (!validSavedIntent(*change.after) || change.after->condition.size() > remaining) return false;
                remaining -= change.after->condition.size(); ++count;
            }
        }
        if (count > kDocumentBreakpointEntries) return false;
        addresses.resize(count);
        std::vector<bool> filled(count, false);
        for (const auto& change : changes) if (change.after) {
            if (change.afterIndex >= count || filled[change.afterIndex]) return false;
            addresses[change.afterIndex] = change.address.value(); filled[change.afterIndex] = true;
        }
        size_t destination = 0;
        for (size_t i = 0; i < project.breakpoints.size(); ++i) if (!removed[i]) {
            while (destination < count && filled[destination]) ++destination;
            if (destination == count) return false;
            addresses[destination] = project.breakpoints[i]; filled[destination++] = true;
        }
        unique.clear(); unique.reserve(count);
        for (uint64_t address : addresses) if (!unique.insert(address).second) return false;
        return tables.prepare(project.bpDisabled, project.bpConditions, project.bpEveryN, changes);
    }
};
PreparedDocumentBreakpoint::PreparedDocumentBreakpoint() = default;
PreparedDocumentBreakpoint::~PreparedDocumentBreakpoint() = default;
PreparedDocumentBreakpoint::PreparedDocumentBreakpoint(PreparedDocumentBreakpoint&&) noexcept = default;
PreparedDocumentBreakpoint& PreparedDocumentBreakpoint::operator=(PreparedDocumentBreakpoint&&) noexcept = default;

PreparedDocumentBreakpoint DocumentContext::prepareBreakpointEdit(const DocumentEditTicket& ticket,
    const DocumentBreakpointCommand& command, std::string label) {
    PreparedDocumentBreakpoint prepared;
    try {
        if (!validEditTicket(ticket)) throw std::invalid_argument("The document, image or project changed; select the breakpoint again.");
        if (project_.breakpoints.size() > kDocumentBreakpointEntries) throw std::invalid_argument("Saved breakpoint intent exceeds the 65,536 entry limit.");
        prepared.state_ = std::make_unique<PreparedDocumentBreakpoint::State>();
        auto& state = *prepared.state_; state.ticket = ticket;
        DocumentProjectEdit edit; edit.kind = DocumentEditKind::Breakpoints; edit.breakpointTransaction = true; edit.label = std::move(label);
        std::unordered_map<uint64_t, size_t> indices; indices.reserve(project_.breakpoints.size());
        for (size_t i = 0; i < project_.breakpoints.size(); ++i)
            if (!indices.emplace(project_.breakpoints[i], i).second) throw std::invalid_argument("Saved breakpoint intent contains duplicate addresses.");
        const auto mapped = [&](uint64_t address) {
            uint64_t offset = 0;
            if (!binary_.vaToOffset(address, offset)) throw std::invalid_argument("A new FILE breakpoint must refer to mapped bytes in this image.");
        };
        const auto current = [&](uint64_t address) {
            return intentAt(address, project_.bpDisabled, project_.bpConditions, project_.bpEveryN);
        };
        std::visit([&](const auto& operation) {
            using T = std::decay_t<decltype(operation)>;
            if constexpr (std::is_same_v<T, AddDocumentBreakpoints>) {
                if (operation.addresses.size() > kDocumentBreakpointEntries) throw std::invalid_argument("Breakpoint selection exceeds the 65,536 operation limit.");
                size_t count = project_.breakpoints.size();
                for (ImageVA address : operation.addresses) {
                    if (indices.contains(address.value())) continue;
                    if (count == kDocumentBreakpointEntries) throw std::invalid_argument("The project already has the maximum 65,536 breakpoint intents.");
                    mapped(address.value());
                    indices.emplace(address.value(), count);
                    edit.breakpointChanges.push_back({address, 0, count++, {}, DocumentBreakpointIntent{}});
                }
            } else {
                const uint64_t address = operation.address.value();
                const auto found = indices.find(address);
                if constexpr (std::is_same_v<T, RemoveDocumentBreakpoint>) {
                    if (found == indices.end()) return;
                    edit.breakpointChanges.push_back({operation.address, found->second, 0, current(address), {}});
                } else {
                    if constexpr (std::is_same_v<T, SetDocumentBreakpointCondition>) {
                        std::string error;
                        if (operation.condition.size() > kDocumentBreakpointConditionBytes ||
                            !ValidateBreakpointCondition(operation.condition, &error))
                            throw std::invalid_argument(error.empty() ? "Breakpoint conditions are limited to 4,096 bytes." : error);
                        if (found == indices.end() && !operation.create) throw std::invalid_argument("The selected FILE breakpoint no longer exists.");
                    } else if (found == indices.end()) throw std::invalid_argument("The selected FILE breakpoint no longer exists.");
                    std::optional<DocumentBreakpointIntent> before;
                    DocumentBreakpointIntent after;
                    if (found != indices.end()) before = after = current(address);
                    else {
                        if (project_.breakpoints.size() == kDocumentBreakpointEntries) throw std::invalid_argument("The project already has the maximum 65,536 breakpoint intents.");
                        mapped(address);
                    }
                    if constexpr (std::is_same_v<T, SetDocumentBreakpointEnabled>) after.enabled = operation.enabled;
                    else if constexpr (std::is_same_v<T, SetDocumentBreakpointCondition>) after.condition = operation.condition;
                    else {
                        if (operation.everyN > kDocumentBreakpointEveryN) throw std::invalid_argument("Every N hits must be between 1 and 2,147,483,647 so it can be saved and restored.");
                        after.everyN = operation.everyN > 1 ? operation.everyN : 0;
                    }
                    if (before && *before == after) return;
                    const size_t index = found == indices.end() ? project_.breakpoints.size() : found->second;
                    edit.breakpointChanges.push_back({operation.address, index, index, std::move(before), std::move(after)});
                }
            }
        }, command);
        if (edit.breakpointChanges.empty()) { prepared.result_.status = DocumentEditStatus::Unchanged; return prepared; }
        if (!state.prepare(project_, edit.breakpointChanges)) throw std::invalid_argument("Breakpoint intent changed or exceeds the 16 MiB changed-condition preparation budget.");
        prepared.result_.breakpointChanges = edit.breakpointChanges;
        prepared.result_.domains = DocumentBreakpoints;
        prepared.result_.addresses.reserve(edit.breakpointChanges.size());
        for (const auto& change : edit.breakpointChanges) prepared.result_.addresses.push_back(change.address);
        edit.retainedBytes = historyBytes(edit); state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
        if (!state.barrier) state.history.push_back(std::move(edit));
        prepared.result_.status = DocumentEditStatus::Applied; prepared.result_.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare the complete breakpoint intent change."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}
DocumentEditResult DocumentContext::commitBreakpointEdit(PreparedDocumentBreakpoint&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket)) { DocumentEditResult result; result.error = std::move(state.staleError); return result; }
    if (!prepared.result_.applied()) return std::move(prepared.result_);
    project_.breakpoints.swap(state.addresses);
    state.tables.commit(project_.bpDisabled, project_.bpConditions, project_.bpEveryN);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& destination = state.redo ? projectUndo_ : projectRedo_;
        destination.splice(destination.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear(); }
    markDirty(); if (!++breakpointGeneration_) ++breakpointGeneration_;
    trimProjectHistory(); prepared.state_.reset(); return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editBreakpoints(const DocumentEditTicket& ticket,
    const DocumentBreakpointCommand& command, std::string label) {
    return commitBreakpointEdit(prepareBreakpointEdit(ticket, command, std::move(label)));
}
PreparedDocumentBreakpoint DocumentContext::prepareBreakpointReplay(const DocumentEditTicket& ticket, bool redo) {
    PreparedDocumentBreakpoint prepared;
    try {
        const auto& source = redo ? projectRedo_ : projectUndo_;
        if (!validEditTicket(ticket) || source.empty() || !source.back().breakpointTransaction)
            throw std::invalid_argument("The selected breakpoint history no longer belongs to the current document.");
        prepared.state_ = std::make_unique<PreparedDocumentBreakpoint::State>();
        auto& state = *prepared.state_; state.ticket = ticket; state.replay = true; state.redo = redo;
        prepared.result_.breakpointChanges = source.back().breakpointChanges;
        if (!redo) for (auto& change : prepared.result_.breakpointChanges) {
            std::swap(change.before, change.after); std::swap(change.beforeIndex, change.afterIndex);
        }
        if (!state.prepare(project_, prepared.result_.breakpointChanges)) throw std::invalid_argument("Breakpoint history does not match the current saved intent.");
        prepared.result_.domains = DocumentBreakpoints;
        prepared.result_.addresses.reserve(prepared.result_.breakpointChanges.size());
        for (const auto& change : prepared.result_.breakpointChanges) prepared.result_.addresses.push_back(change.address);
        prepared.result_.status = DocumentEditStatus::Applied;
    } catch (const std::bad_alloc&) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = "Insufficient memory to prepare breakpoint intent history."; }
    catch (const std::exception& error) { prepared.state_.reset(); prepared.result_ = {}; prepared.result_.error = error.what(); }
    return prepared;
}

struct PreparedDocumentBreakpointMirror::State { PreparedSet addresses; PreparedTables tables; };
PreparedDocumentBreakpointMirror::PreparedDocumentBreakpointMirror() = default;
PreparedDocumentBreakpointMirror::~PreparedDocumentBreakpointMirror() = default;
PreparedDocumentBreakpointMirror::PreparedDocumentBreakpointMirror(PreparedDocumentBreakpointMirror&&) noexcept = default;
PreparedDocumentBreakpointMirror& PreparedDocumentBreakpointMirror::operator=(PreparedDocumentBreakpointMirror&&) noexcept = default;
bool PreparedDocumentBreakpointMirror::prepare(const AddressSet& addresses, const AddressSet& disabled,
    const TextTable& conditions, const EveryTable& everyN, const std::vector<DocumentBreakpointChange>& changes) {
    state_.reset();
    auto staged = std::make_unique<State>();
    if (addresses.size() > kDocumentBreakpointEntries || changes.size() > kDocumentBreakpointEntries) return false;
    AddressSet unique; unique.reserve(changes.size());
    for (const auto& change : changes) {
        if (!unique.insert(change.address.value()).second ||
            addresses.contains(change.address.value()) != change.before.has_value()) return false;
        staged->addresses.change(addresses, change.address.value(), change.after.has_value());
    }
    if (!staged->addresses.finish(addresses) || !staged->tables.prepare(disabled, conditions, everyN, changes)) return false;
    state_ = std::move(staged); return true;
}
void PreparedDocumentBreakpointMirror::commit(AddressSet& addresses, AddressSet& disabled,
    TextTable& conditions, EveryTable& everyN) noexcept {
    if (!state_) return;
    state_->addresses.commit(addresses); state_->tables.commit(disabled, conditions, everyN); state_.reset();
}
} // namespace ds
