#pragma once
// Private preparation primitives shared by document-owned transactions.
#include "DocumentEdit.h"
#include "FunctionPrototype.h"
#include <algorithm>
#include <cctype>
#include <limits>
#include <numeric>
#include <map>
#include <unordered_set>

namespace ds::document_edit_detail {
inline constexpr size_t absent = std::numeric_limits<size_t>::max();
inline constexpr size_t rowLimit = 65'536;
inline bool same(const PjFunctionOverride& a, const PjFunctionOverride& b) {
    return a.address == b.address && a.action == b.action && a.exactExtentValid == b.exactExtentValid &&
        a.exactSize == b.exactSize && a.noreturn == b.noreturn && a.callingConvention == b.callingConvention &&
        a.prototype == b.prototype && a.mode == b.mode;
}
inline bool same(const PjDataOverride& a, const PjDataOverride& b) {
    return a.address == b.address && a.size == b.size && a.kind == b.kind && a.type == b.type;
}
inline size_t strings(const PjFunctionOverride& row) { return row.callingConvention.capacity() + row.prototype.capacity() + 2; }
inline size_t strings(const PjDataOverride& row) { return row.type.capacity() + 1; }
inline bool span(uint64_t address, uint64_t size) { return size && address <= UINT64_MAX - size; }
inline bool contains(const PjDataOverride& row, uint64_t address) {
    return span(row.address, row.size) && address >= row.address && address - row.address < row.size;
}
inline bool overlaps(const PjDataOverride& row, uint64_t address, uint64_t size) {
    return span(row.address, row.size) && row.address < address + size && address < row.address + row.size;
}
inline bool valid(const PjFunctionOverride& row) {
    if (row.action != PjFunctionAction::Define && row.action != PjFunctionAction::Undefine) return false;
    if (row.callingConvention.size() > 64 || row.prototype.size() > 4096 ||
        row.noreturn > PjOverrideBool::True || row.mode > PjFunctionMode::Thumb) return false;
    if (row.exactExtentValid && (!span(row.address, row.exactSize) || row.exactSize > UINT32_MAX)) return false;
    if (!row.exactExtentValid && row.exactSize) return false;
    return row.action != PjFunctionAction::Undefine || (!row.exactExtentValid &&
        row.noreturn == PjOverrideBool::Unspecified && row.mode == PjFunctionMode::Unspecified &&
        row.callingConvention.empty() && row.prototype.empty());
}
inline bool valid(const PjDataOverride& row) {
    return span(row.address, row.size) && row.size <= (uint64_t{1} << 30) &&
        row.kind <= PjDataKind::JumpTable && row.type.size() <= 4096;
}
inline std::string convention(std::string_view value) {
    std::string result;
    for (unsigned char c : value) if (std::isalnum(c)) result.push_back(static_cast<char>(std::tolower(c)));
    return result;
}
inline bool validPrototype(const PjFunctionOverride& row) {
    if (row.prototype.empty()) return true;
    FunctionPrototype parsed;
    return ParseFunctionPrototype(row.prototype, parsed) && (row.callingConvention.empty() ||
        parsed.callingConvention.empty() || convention(row.callingConvention) == convention(parsed.callingConvention));
}
inline bool same(const PjBookmark& a, const PjBookmark& b) { return a.address == b.address && a.label == b.label; }
inline bool valid(const PjBookmark& row) { return row.label.size() <= kDocumentBookmarkLabelBytes; }
inline size_t strings(const PjBookmark& row) { return row.label.capacity() + 1; }

template<class Row> struct PlannedRow {
    size_t source = absent;
    std::optional<Row> value;
    const Row& get(const std::vector<Row>& original) const { return value ? *value : original[source]; }
};
template<class Row> std::vector<PlannedRow<Row>> initial(const std::vector<Row>& original) {
    std::vector<PlannedRow<Row>> result; result.reserve(original.size());
    for (size_t i = 0; i < original.size(); ++i) result.push_back({i, {}});
    return result;
}
template<class Row> void changes(const std::vector<Row>& original,
    const std::vector<PlannedRow<Row>>& planned, std::vector<DocumentOverrideChange<Row>>& result) {
    if (original.size() == planned.size()) {
        bool equal = true;
        for (size_t i = 0; i < original.size(); ++i) equal &= same(original[i], planned[i].get(original));
        if (equal) return;
    }
    std::vector<bool> retained(original.size(), false);
    for (size_t i = 0; i < planned.size(); ++i) {
        const auto& row = planned[i];
        if (row.source != absent) retained[row.source] = true;
        if (row.source == absent) result.push_back({0, i, {}, row.value});
        else if (row.value && !same(original[row.source], *row.value))
            result.push_back({row.source, i, original[row.source], row.value});
    }
    for (size_t i = 0; i < original.size(); ++i)
        if (!retained[i]) result.push_back({i, 0, original[i], {}});
}
template<class Row> struct PreparedRows {
    bool changed = false;
    std::vector<Row> rows;
    std::vector<size_t> sources;
    bool prepare(const std::vector<Row>& original,
        const std::vector<DocumentOverrideChange<Row>>& delta, bool forward) {
        if (delta.empty()) return true;
        changed = true;
        size_t size = original.size();
        std::vector<bool> removed(original.size(), false);
        for (const auto& change : delta) {
            const auto& before = forward ? change.before : change.after;
            const auto& after = forward ? change.after : change.before;
            const size_t index = forward ? change.beforeIndex : change.afterIndex;
            if (!before && !after) return false;
            if (before) {
                if (index >= original.size() || removed[index] || !same(original[index], *before)) return false;
                removed[index] = true; --size;
            }
            if (after) ++size;
        }
        if (size > rowLimit) return false;
        rows.resize(size); sources.assign(size, absent);
        std::vector<bool> filled(size, false);
        for (const auto& change : delta) {
            const auto& after = forward ? change.after : change.before;
            if (!after) continue;
            const size_t index = forward ? change.afterIndex : change.beforeIndex;
            if (index >= size || filled[index] || !valid(*after)) return false;
            rows[index] = *after; filled[index] = true;
        }
        size_t destination = 0;
        for (size_t i = 0; i < original.size(); ++i) if (!removed[i]) {
            while (destination < size && filled[destination]) ++destination;
            if (destination == size) return false;
            sources[destination] = i; filled[destination++] = true;
        }
        return true;
    }
    const Row& get(size_t index, const std::vector<Row>& original) const {
        return sources[index] == absent ? rows[index] : original[sources[index]];
    }
    void commit(std::vector<Row>& destination) noexcept {
        static_assert(std::is_nothrow_move_assignable_v<Row>);
        if (!changed) return;
        for (size_t i = 0; i < rows.size(); ++i)
            if (sources[i] != absent) rows[i] = std::move(destination[sources[i]]);
        destination.swap(rows);
    }
};
template<class Row> size_t retainedBytes(const std::vector<DocumentOverrideChange<Row>>& changes) {
    size_t result = changes.capacity() * sizeof(DocumentOverrideChange<Row>);
    for (const auto& change : changes) {
        if (change.before) result += strings(*change.before);
        if (change.after) result += strings(*change.after);
    }
    return result;
}
using TextTable = std::unordered_map<uint64_t, std::string>;
inline size_t textBytes(const std::vector<DocumentTextChange>& delta) {
    size_t bytes = delta.capacity() * sizeof(DocumentTextChange);
    for (const auto& row : delta) bytes += (row.before ? row.before->capacity() + 1 : 0) +
        (row.after ? row.after->capacity() + 1 : 0);
    return bytes;
}
inline void textChanges(const TextTable& before, const std::map<uint64_t, std::string>& after,
    std::vector<DocumentTextChange>& delta) {
    for (const auto& [address, value] : after) {
        const auto old = before.find(address);
        if (old != before.end() && old->second == value) continue;
        delta.push_back({ImageVA{address}, old == before.end() ? std::nullopt : std::optional(old->second), value});
    }
}
struct PreparedText {
    bool changed = false;
    TextTable rows;
    std::unordered_set<uint64_t> replaced;
    bool prepare(const TextTable& original, const std::vector<DocumentTextChange>& delta,
        bool forward, size_t textLimit) {
        if (delta.empty()) return true;
        changed = true; size_t finalSize = original.size();
        replaced.reserve(delta.size());
        for (const auto& change : delta) {
            const auto& before = forward ? change.before : change.after;
            const auto& after = forward ? change.after : change.before;
            const auto found = original.find(change.address.value());
            if (!replaced.insert(change.address.value()).second ||
                (found != original.end()) != before.has_value() ||
                (before && found->second != *before) || (after && after->size() > textLimit)) return false;
            if (before) --finalSize;
            if (after) { ++finalSize; rows.emplace(change.address.value(), *after); }
        }
        if (finalSize > kDocumentAnnotationEntries) return false;
        // Prepare a complete bucket array without changing the live table.
        // Unchanged nodes transfer at commit, preserving their string storage.
        rows.reserve(finalSize);
        return true;
    }
    void commit(TextTable& destination) noexcept {
        if (!changed) return;
        for (auto at = destination.begin(); at != destination.end();) {
            auto current = at++;
            if (!replaced.contains(current->first)) rows.insert(destination.extract(current));
        }
        destination.swap(rows);
    }
};
} // namespace ds::document_edit_detail
