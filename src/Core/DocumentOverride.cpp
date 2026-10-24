#include "DocumentContext.h"
#include "DocumentEditPreparation.h"
#include <algorithm>
#include <cctype>
#include <limits>
#include <numeric>
#include <stdexcept>
#include <unordered_set>

namespace ds {
namespace {
using namespace document_edit_detail;
// Initial/final table preparation is bounded by rowLimit. Also bound repeated
// scans across a batch before doing any planning, including no-op commands.
constexpr size_t batchScanBudget = 1u << 20;
bool withinPlanningBudget(const ProjectState& project, const DocumentOverrideCommand& command) {
    size_t functions = project.functionOverrides.size(), data = project.dataOverrides.size();
    if (functions > rowLimit || data > rowLimit) return false;
    size_t remaining = batchScanBudget;
    const auto admit = [&](const auto& operation) {
        using T = std::decay_t<decltype(operation)>;
        constexpr bool dataOperation = std::is_same_v<T, SetDocumentDataOverride> ||
            std::is_same_v<T, ClearDocumentDataOverride>;
        auto& rows = dataOperation ? data : functions;
        const size_t cost = 2 * rows + 1; // search and erase, or overlap and erase
        if (cost > remaining) return false;
        remaining -= cost;
        // Conservatively allow each setter to append one row. Refusals stay
        // deterministic without simulating commands or trusting claimed no-ops.
        if constexpr (!std::is_same_v<T, ClearDocumentDataOverride>) rows = std::min(rowLimit, rows + 1);
        return true;
    };
    return std::visit([&](const auto& value) {
        if constexpr (std::is_same_v<std::decay_t<decltype(value)>, BatchDocumentOverrides>) {
            if (value.operations.size() > rowLimit) return false;
            for (const auto& operation : value.operations) if (!std::visit(admit, operation)) return false;
            return true;
        } else return admit(value);
    }, command);
}
} // namespace

struct PreparedDocumentOverride::State {
    DocumentEditTicket ticket;
    PreparedRows<PjFunctionOverride> functions;
    PreparedRows<PjDataOverride> data;
    std::list<DocumentProjectEdit> history;
    bool replay = false, redo = false, barrier = false;
    bool prepare(const ProjectState& project, const DocumentProjectEdit& edit, bool forward) {
        if (!functions.prepare(project.functionOverrides, edit.functionChanges, forward) ||
            !data.prepare(project.dataOverrides, edit.dataChanges, forward)) return false;
        if (functions.changed) {
            std::unordered_set<uint64_t> addresses;
            for (size_t i = 0; i < functions.rows.size(); ++i) {
                const auto& row = functions.get(i, project.functionOverrides);
                if (!valid(row) || !addresses.insert(row.address).second) return false;
            }
        }
        if (data.changed) {
            std::vector<size_t> order(data.rows.size()); std::iota(order.begin(), order.end(), 0);
            std::sort(order.begin(), order.end(), [&](size_t a, size_t b) {
                return data.get(a, project.dataOverrides).address < data.get(b, project.dataOverrides).address;
            });
            uint64_t end = 0; bool first = true;
            for (const size_t i : order) {
                const auto& row = data.get(i, project.dataOverrides);
                if (!valid(row) || (!first && row.address < end)) return false;
                end = row.address + row.size; first = false;
            }
        }
        return true;
    }
};
PreparedDocumentOverride::PreparedDocumentOverride() = default;
PreparedDocumentOverride::~PreparedDocumentOverride() = default;
PreparedDocumentOverride::PreparedDocumentOverride(PreparedDocumentOverride&&) noexcept = default;
PreparedDocumentOverride& PreparedDocumentOverride::operator=(PreparedDocumentOverride&&) noexcept = default;

PreparedDocumentOverride DocumentContext::prepareOverrideEdit(const DocumentEditTicket& ticket,
    const DocumentOverrideCommand& command, std::string label) {
    PreparedDocumentOverride prepared;
    if (!validEditTicket(ticket)) { prepared.result_.error = "The document or image changed before the override edit."; return prepared; }
    if (!withinPlanningBudget(project_, command)) {
        prepared.result_.error = "Override batch exceeds the preparation work limit; apply fewer operations at a time.";
        return prepared;
    }
    try {
        prepared.state_ = std::make_unique<PreparedDocumentOverride::State>();
        auto& state = *prepared.state_; state.ticket = ticket;
        auto functions = initial(project_.functionOverrides);
        auto data = initial(project_.dataOverrides);
        auto mapped = [&](uint64_t address, uint64_t size) {
            size_t available = 0;
            // The final byte VA is valid for an unbounded function decision.
            // Explicit half-open extents retain the codec's representable-end
            // requirement through valid(row).
            return size && size - 1 <= UINT64_MAX - address &&
                binary_.ptrFromVA(address, available) && size <= available;
        };
        const auto apply = [&](const auto& operation) {
            using T = std::decay_t<decltype(operation)>;
            const uint64_t address = operation.address.value();
            if constexpr (std::is_same_v<T, SetDocumentDataOverride>) {
                PjDataOverride row{address, operation.size, operation.kind, operation.type};
                if (!valid(row) || !mapped(address, row.size)) throw std::invalid_argument("Data span must be a supported, mapped non-zero range no larger than 1 GiB; type text is limited to 4096 bytes.");
                size_t overlapCount = 0; bool equal = false;
                for (const auto& item : data) if (overlaps(item.get(project_.dataOverrides), address, row.size)) {
                    ++overlapCount; equal = same(item.get(project_.dataOverrides), row);
                }
                if (overlapCount == 1 && equal) return;
                std::erase_if(data, [&](const auto& item) { return overlaps(item.get(project_.dataOverrides), address, row.size); });
                data.push_back({absent, std::move(row)});
            } else if constexpr (std::is_same_v<T, ClearDocumentDataOverride>) {
                std::erase_if(data, [&](const auto& item) { return contains(item.get(project_.dataOverrides), address); });
            } else {
                auto found = std::find_if(functions.begin(), functions.end(), [&](const auto& item) {
                    return item.get(project_.functionOverrides).address == address;
                });
                if constexpr (std::is_same_v<T, SetDocumentFunctionOverride>) {
                    if (!operation.value) {
                        std::erase_if(functions, [&](const auto& item) { return item.get(project_.functionOverrides).address == address; });
                        return;
                    }
                    const auto& row = *operation.value;
                    if (row.address != address || !valid(row) || !validPrototype(row) ||
                        !mapped(address, row.exactExtentValid ? row.exactSize : 1))
                        throw std::invalid_argument("Function override has an invalid extent, selector, prototype or calling convention; its complete extent must be mapped.");
                    if (found != functions.end() && same(found->get(project_.functionOverrides), row)) return;
                    std::erase_if(functions, [&](const auto& item) { return item.get(project_.functionOverrides).address == address; });
                    functions.push_back({absent, row});
                } else {
                    if (!mapped(address, 1)) throw std::invalid_argument("The function address is not mapped in this document.");
                    PjFunctionOverride row; row.address = address;
                    if constexpr (std::is_same_v<T, UndefineDocumentFunction>) row.action = PjFunctionAction::Undefine;
                    else if (found != functions.end() && found->get(project_.functionOverrides).action == PjFunctionAction::Define)
                        row = found->get(project_.functionOverrides);
                    if (found == functions.end()) functions.push_back({absent, std::move(row)});
                    else found->value = std::move(row);
                }
            }
            if (functions.size() > rowLimit || data.size() > rowLimit)
                throw std::invalid_argument("The project supports at most 65536 records per override table.");
        };
        std::visit([&](const auto& value) {
            if constexpr (std::is_same_v<std::decay_t<decltype(value)>, BatchDocumentOverrides>) {
                if (value.operations.size() > rowLimit) throw std::invalid_argument("The override batch is too large.");
                for (const auto& operation : value.operations) std::visit(apply, operation);
            } else apply(value);
        }, command);
        DocumentProjectEdit edit; edit.kind = DocumentEditKind::Overrides;
        edit.overrideTransaction = true; edit.label = std::move(label);
        changes(project_.functionOverrides, functions, edit.functionChanges);
        changes(project_.dataOverrides, data, edit.dataChanges);
        if (edit.functionChanges.empty() && edit.dataChanges.empty()) {
            prepared.result_.status = DocumentEditStatus::Unchanged; return prepared;
        }
        if (!state.prepare(project_, edit, true)) throw std::invalid_argument("Override records conflict or cannot survive a project round trip.");
        edit.retainedBytes = sizeof(edit) + 2 * sizeof(void*) + edit.label.capacity() + 1 +
            retainedBytes(edit.functionChanges) + retainedBytes(edit.dataChanges);
        state.barrier = edit.retainedBytes > kDocumentHistoryBytes;
        if (!state.barrier) state.history.push_back(std::move(edit));
        prepared.result_.status = DocumentEditStatus::Applied;
        prepared.result_.domains = DocumentOverrides;
        prepared.result_.historyBarrier = state.barrier;
    } catch (const std::bad_alloc&) {
        prepared.state_.reset(); prepared.result_.error = "Insufficient memory to prepare the complete override edit.";
    } catch (const std::exception& error) {
        prepared.state_.reset(); prepared.result_.error = error.what();
    }
    return prepared;
}

DocumentEditResult DocumentContext::commitOverrideEdit(PreparedDocumentOverride&& prepared) {
    if (!prepared.ready()) return std::move(prepared.result_);
    auto& state = *prepared.state_;
    if (!validEditTicket(state.ticket)) {
        DocumentEditResult result; result.error = "The document or image changed after override preparation."; return result;
    }
    if (prepared.result_.status == DocumentEditStatus::Unchanged) return std::move(prepared.result_);
    // Owned rows, history, result and every destination slot already exist.
    // Moving unchanged rows preserves their strings without a whole-table copy.
    retireWorkers(); cache_.clear();
    state.functions.commit(project_.functionOverrides); state.data.commit(project_.dataOverrides);
    if (state.replay) {
        auto& source = state.redo ? projectRedo_ : projectUndo_;
        auto& destination = state.redo ? projectUndo_ : projectRedo_;
        destination.splice(destination.end(), source, std::prev(source.end()));
    } else if (state.barrier) { projectUndo_.clear(); projectRedo_.clear(); }
    else { projectUndo_.splice(projectUndo_.end(), state.history); projectRedo_.clear(); }
    markDirty(); if (!++overrideGeneration_) ++overrideGeneration_;
    trimProjectHistory(); prepared.state_.reset();
    return std::move(prepared.result_);
}
DocumentEditResult DocumentContext::editOverrides(const DocumentEditTicket& ticket,
    const DocumentOverrideCommand& command, std::string label) {
    return commitOverrideEdit(prepareOverrideEdit(ticket, command, std::move(label)));
}
PreparedDocumentOverride DocumentContext::prepareOverrideReplay(bool redo) {
    PreparedDocumentOverride prepared;
    try {
        prepared.state_ = std::make_unique<PreparedDocumentOverride::State>();
        auto& state = *prepared.state_; state.ticket = editTicket(); state.replay = true; state.redo = redo;
        const auto& edit = (redo ? projectRedo_ : projectUndo_).back();
        if (!state.prepare(project_, edit, redo)) throw std::invalid_argument("Override history no longer matches the document.");
        prepared.result_.status = DocumentEditStatus::Applied; prepared.result_.domains = DocumentOverrides;
    } catch (const std::bad_alloc&) {
        prepared.state_.reset(); prepared.result_.error = "Insufficient memory to prepare override history.";
    } catch (const std::exception& error) {
        prepared.state_.reset(); prepared.result_.error = error.what();
    }
    return prepared;
}
} // namespace ds
