#include "AdaptiveUnpack.h"
#include <algorithm>
#include <cstring>
#include <optional>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {
template<class T> T scalar(const uint8_t* bytes) { T value{}; std::memcpy(&value, bytes, sizeof(value)); return value; }
struct ExportRow {
    uint64_t address = 0;
    uint32_t module = 0;
    uint32_t index = 0;
    uint16_t ordinal = 0;
    bool byOrdinal = false;
    std::string name;
};
// A forwarded EAT entry ("NTDLL.RtlAllocateHeap"). The forwarding identity is
// what an original import descriptor most often names; its loader-resolved
// slot value is the address of the final direct export.
struct ForwardRow {
    uint32_t module = 0;
    uint16_t ordinal = 0;
    bool byOrdinal = false;
    std::string name;
    std::string targetKey;
    std::string targetName;
    uint16_t targetOrdinal = 0;
    bool targetByOrdinal = false;
};
struct AliasRow { uint64_t address = 0; uint32_t forward = 0; };
struct Identity { uint32_t module = 0; const std::string* name = nullptr; uint16_t ordinal = 0; bool byOrdinal = false; bool alias = false; };

std::string foldedLeaf(std::string_view name) {
    const auto slash = name.find_last_of("/\\");
    if (slash != name.npos) name.remove_prefix(slash + 1);
    std::string result(name);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
}
bool apiSetKey(std::string_view key) {
    return key.rfind("api-ms-", 0) == 0 || key.rfind("ext-ms-", 0) == 0;
}
// "MODULE.Name" or "MODULE.#123"; function names never contain '.', so the
// last separator splits module and symbol.
bool parseForwarder(std::string_view text, ForwardRow& out) {
    const auto dot = text.find_last_of('.');
    if (dot == text.npos || !dot || dot + 1 >= text.size()) return false;
    std::string key = foldedLeaf(text.substr(0, dot));
    if (key.size() < 4 || key.compare(key.size() - 4, 4, ".dll") != 0) key += ".dll";
    out.targetKey = std::move(key);
    const auto symbol = text.substr(dot + 1);
    if (symbol[0] == '#') {
        uint32_t ordinal = 0;
        if (symbol.size() < 2 || symbol.size() > 6) return false;
        for (char c : symbol.substr(1)) {
            if (c < '0' || c > '9') return false;
            ordinal = ordinal * 10 + static_cast<uint32_t>(c - '0');
        }
        if (ordinal > UINT16_MAX) return false;
        out.targetOrdinal = static_cast<uint16_t>(ordinal);
        out.targetByOrdinal = true;
        return true;
    }
    out.targetName.assign(symbol);
    return true;
}
}

UnpackImportRecovery RecoverUnpackImports(const UnpackCapturedSource& source,
    const UnpackSparseCapture& capture, std::span<const UnpackModule> modules, bool originalLayout,
    DebugPauseIdentity pause, const UnpackNativeReader& reader, const UnpackLimits& limits,
    const std::shared_ptr<UnpackStorageLedger>& ledger, const std::atomic_bool& cancelled) {
    UnpackImportRecovery result;
    if (!source.identity.valid() || !source.file || !pause.valid() || !reader.pauseCurrent ||
        !reader.moduleCurrent || !reader.read || modules.size() > limits.modules) {
        result.complete = false; return result;
    }
    auto current = [&] {
        return !cancelled.load() && reader.pauseCurrent(pause) && reader.moduleCurrent(source.identity.module);
    };
    if (!current()) { result.retired = true; result.complete = false; return result; }
    std::vector<ExportRow> rows;
    std::vector<ForwardRow> forwards;
    std::vector<std::string> dllNames, dllKeys;
    result.charge = std::make_shared<UnpackStorageCharge>();
    // Import copies and known FILE slots remain charged after parser scratch is
    // gone and while the rebuild owns the returned vector.
    if (!result.charge->reserve(ledger, 0, 48u << 20)) { result.complete = false; result.overloaded = true; return result; }
    dllNames.reserve(modules.size()); dllKeys.reserve(modules.size());
    for (const auto& module : modules) {
        if (!OwnedModuleReadMatches(module.identity, module.identity) ||
            !DebugTargetIdentityMatches(module.identity.target, source.identity.module.target) || module.name.size() > 512) {
            result.complete = false; result.retired = true; return result;
        }
        dllNames.push_back(module.name); dllKeys.push_back(foldedLeaf(module.name));
    }
    // Small dense key ids preserve the folded-leaf grouping rule.
    std::vector<uint32_t> keyOf(modules.size());
    {
        std::unordered_map<std::string, uint32_t> ids;
        for (size_t i = 0; i < dllKeys.size(); ++i)
            keyOf[i] = ids.emplace(dllKeys[i], static_cast<uint32_t>(ids.size())).first->second;
    }
    UnpackStorageCharge charge;
    size_t strings = 0, moduleStorage = (dllNames.capacity() + dllKeys.capacity()) * sizeof(std::string) + keyOf.capacity() * 4;
    for (const auto& name : dllNames) moduleStorage += name.capacity() + 1;
    for (const auto& name : dllKeys) moduleStorage += name.capacity() + 1;
    // Name tables and EAT scratch are bounded independently to under 110 MiB:
    // 200k strings of <=511 bytes, three fixed-size tables and DOS/PE buffers,
    // plus one export-directory blob of at most 1 MiB for forwarder strings.
    constexpr size_t parserScratch = 111u << 20;
    constexpr size_t forwarderBlobCap = 1u << 20;
    auto chargeRows = [&](size_t capacity, size_t text) {
        if (capacity > limits.exports * 2 || text > limits.metadataBytes ||
            capacity > (SIZE_MAX - parserScratch - moduleStorage - text) / sizeof(ExportRow)) return false;
        return charge.reserve(ledger, 0, parserScratch + moduleStorage + text + capacity * sizeof(ExportRow));
    };
    // Forwarder rows, their indexes, aliases and stub/map scratch are charged
    // separately so the export-row accounting above is unchanged.
    UnpackStorageCharge forwardCharge;
    size_t forwardText = 0;
    // One queried map (<= limits.regions descriptors) and its executable-private
    // copy, the 16384-entry stub cache, and the by-name export index.
    const size_t auxiliaryScratch = limits.regions * (sizeof(UnpackMemoryRegion) + sizeof(UnpackMemoryRange)) +
                                    (2u << 20) + limits.exports * sizeof(uint32_t);
    auto chargeForwards = [&](size_t capacity, size_t text) {
        if (capacity > limits.forwarders * 2 || text > limits.metadataBytes) return false;
        const size_t perRow = sizeof(ForwardRow) + sizeof(AliasRow) + sizeof(uint32_t);
        return forwardCharge.reserve(ledger, 0, auxiliaryScratch + text + capacity * perRow);
    };
    if (!chargeRows(0, 0)) { result.complete = false; result.overloaded = true; return result; }
    if (!chargeForwards(0, 0)) { result.complete = false; result.overloaded = true; return result; }
    std::vector<uint8_t> exportBlob;
    for (size_t mi = 0; mi < modules.size(); ++mi) {
        const auto& module = modules[mi];
        if (!module.identity.size || module.identity.size > (512ull << 20)) { result.complete = false; continue; }
        bool retired = false;
        auto read = [&](uint64_t rva, std::span<uint8_t> buffer, bool required = true) -> size_t {
            if (rva >= module.identity.size || buffer.empty() || buffer.size() > module.identity.size - rva) {
                if (required) result.complete = false;
                return 0;
            }
            if (result.readAttempts >= limits.exportReadAttempts) {
                result.complete = false; result.overloaded = true; return 0;
            }
            if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return 0; }
            ++result.readAttempts;
            const size_t got = reader.read(module.identity.target, RuntimeVA{module.identity.base.value() + rva}, buffer, false);
            if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return 0; }
            if (got > buffer.size()) { retired = true; return 0; }
            if (got != buffer.size() && required) result.complete = false;
            return got;
        };
        auto parse = [&] {
            std::array<uint8_t, 64> dos{};
            if (read(0, dos) != dos.size() || dos[0] != 'M' || dos[1] != 'Z') return;
            const auto pe = scalar<uint32_t>(dos.data() + 60);
            if (pe > 0x100000) { result.complete = false; return; }
            std::array<uint8_t, 26> nt{};
            if (read(pe, nt) != nt.size() || scalar<uint32_t>(nt.data()) != 0x4550) return;
            const auto magic = scalar<uint16_t>(nt.data() + 24);
            if (magic != 0x10b && magic != 0x20b) return;
            const uint64_t directory = uint64_t{pe} + 24 + (magic == 0x20b ? 112 : 96);
            std::array<uint8_t, 8> entry{};
            if (read(directory, entry) != entry.size()) return;
            const auto rva = scalar<uint32_t>(entry.data()), size = scalar<uint32_t>(entry.data() + 4);
            if (!rva && !size) return; // actually read an absent export directory
            if (!rva || size < 40 || rva >= module.identity.size || size > module.identity.size - rva) {
                result.complete = false; return;
            }
            std::array<uint8_t, 40> exports{};
            if (read(rva, exports) != exports.size()) return;
            const auto base = scalar<uint32_t>(exports.data() + 16);
            const auto count = scalar<uint32_t>(exports.data() + 20), names = scalar<uint32_t>(exports.data() + 24);
            const auto eatRva = scalar<uint32_t>(exports.data() + 28), namesRva = scalar<uint32_t>(exports.data() + 32);
            const auto ordRva = scalar<uint32_t>(exports.data() + 36);
            if (!count) return;
            if (count > 200000 || names > 100000) { result.complete = false; result.overloaded = true; return; }
            std::vector<uint32_t> eat(count);
            if (read(eatRva, {reinterpret_cast<uint8_t*>(eat.data()), eat.size() * 4}) != eat.size() * 4) return;
            std::vector<std::string> byIndex(count);
            if (names) {
                std::vector<uint32_t> nameRvas(names);
                std::vector<uint16_t> ordinals(names);
                if (read(namesRva, {reinterpret_cast<uint8_t*>(nameRvas.data()), nameRvas.size() * 4}) == nameRvas.size() * 4 &&
                    read(ordRva, {reinterpret_cast<uint8_t*>(ordinals.data()), ordinals.size() * 2}) == ordinals.size() * 2) {
                    for (size_t i = 0; i < names; ++i) {
                        if (retired || result.overloaded) return;
                        if (ordinals[i] >= count || nameRvas[i] >= module.identity.size) { result.complete = false; continue; }
                        std::array<uint8_t, 512> name{};
                        const auto want = static_cast<size_t>((std::min)(uint64_t{511}, module.identity.size - nameRvas[i]));
                        const auto got = read(nameRvas[i], {name.data(), want});
                        const auto end = static_cast<const uint8_t*>(std::memchr(name.data(), 0, got));
                        if (!end) { ++result.unknownNames; result.complete = false; continue; }
                        if (end == name.data()) continue;
                        byIndex[ordinals[i]].assign(reinterpret_cast<const char*>(name.data()), end - name.data());
                    }
                }
            }
            bool blobRead = false, blobUsable = false;
            for (uint64_t i = 0; i < count; ++i) {
                if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return; }
                const auto value = eat[static_cast<size_t>(i)];
                if (!value || value >= module.identity.size) continue;
                const uint64_t ordinal = uint64_t{base} + i;
                const bool ordinalKnown = ordinal <= UINT32_MAX && ordinal <= UINT16_MAX;
                auto& name = byIndex[static_cast<size_t>(i)];
                if (value >= rva && uint64_t{value} - rva < size) {
                    // Forwarder string inside the export directory. Its loss is
                    // not import-coverage loss: direct identities still apply.
                    if (name.empty() && !ordinalKnown) { ++result.unresolvedForwarders; continue; }
                    if (!blobRead) {
                        blobRead = true;
                        if (size <= forwarderBlobCap) {
                            exportBlob.assign(size, 0);
                            blobUsable = read(rva, exportBlob, false) == size;
                        }
                    }
                    if (retired || result.overloaded) return;
                    if (!blobUsable || forwards.size() >= limits.forwarders) { ++result.unresolvedForwarders; continue; }
                    const size_t at = value - rva;
                    const auto* text = reinterpret_cast<const char*>(exportBlob.data() + at);
                    const size_t room = (std::min)(size_t{256}, exportBlob.size() - at);
                    const auto* end = static_cast<const char*>(std::memchr(text, 0, room));
                    ForwardRow row;
                    if (!end || !parseForwarder({text, static_cast<size_t>(end - text)}, row)) { ++result.unresolvedForwarders; continue; }
                    row.module = static_cast<uint32_t>(mi);
                    row.ordinal = ordinalKnown ? static_cast<uint16_t>(ordinal) : uint16_t{0};
                    row.byOrdinal = name.empty();
                    row.name = name;
                    const size_t text_ = forwardText + row.name.capacity() + row.targetKey.capacity() + row.targetName.capacity() + 3;
                    if (forwards.size() == forwards.capacity()) {
                        const auto wanted = (std::min)(limits.forwarders, (std::max)(size_t{64}, forwards.capacity() * 2));
                        if (!chargeForwards(wanted + forwards.capacity(), text_)) { ++result.unresolvedForwarders; continue; }
                        forwards.reserve(wanted);
                    }
                    if (!chargeForwards(forwards.capacity(), text_)) { ++result.unresolvedForwarders; continue; }
                    forwardText = text_;
                    forwards.push_back(std::move(row));
                    continue;
                }
                if (name.empty() && !ordinalKnown) { ++result.rejectedOrdinals; result.complete = false; continue; }
                if (rows.size() == limits.exports) { result.complete = false; result.overloaded = true; return; }
                const auto text = strings + name.capacity() + 1;
                if (rows.size() == rows.capacity()) {
                    const auto wanted = (std::min)(limits.exports, (std::max)(size_t{64}, rows.capacity() * 2));
                    if (!chargeRows(wanted + rows.capacity(), text)) { result.complete = false; result.overloaded = true; return; }
                    rows.reserve(wanted);
                }
                if (!chargeRows(rows.capacity(), text)) { result.complete = false; result.overloaded = true; return; }
                rows.push_back({module.identity.base.value() + value, static_cast<uint32_t>(mi), static_cast<uint32_t>(i),
                    ordinalKnown ? static_cast<uint16_t>(ordinal) : uint16_t{0}, name.empty(), std::move(name)});
                strings = text;
            }
        };
        parse();
        if (retired) { result.retired = true; result.complete = false; result.imports.clear(); return result; }
        if (result.overloaded) break;
    }
    exportBlob = {};
    // Explicit tie breakers preserve first-module/first-EAT precedence without
    // stable_sort's additional table-sized allocation. Lookups take the first
    // row at an address, exactly the row a uniqueness pass would have kept.
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
        if (a.address != b.address) return a.address < b.address;
        return a.module != b.module ? a.module < b.module : a.index < b.index;
    });

    // ---- Forwarded-export aliases ----
    std::vector<AliasRow> aliases;
    if (!forwards.empty() && !rows.empty()) {
        std::vector<uint32_t> byName, forwardByName;
        byName.reserve(rows.size());
        for (size_t i = 0; i < rows.size(); ++i) if (!rows[i].byOrdinal && !rows[i].name.empty()) byName.push_back(static_cast<uint32_t>(i));
        std::sort(byName.begin(), byName.end(), [&](uint32_t a, uint32_t b) {
            if (rows[a].name != rows[b].name) return rows[a].name < rows[b].name;
            return a < b;
        });
        forwardByName.reserve(forwards.size());
        for (size_t i = 0; i < forwards.size(); ++i) if (!forwards[i].byOrdinal) forwardByName.push_back(static_cast<uint32_t>(i));
        std::sort(forwardByName.begin(), forwardByName.end(), [&](uint32_t a, uint32_t b) {
            const auto& ka = dllKeys[forwards[a].module]; const auto& kb = dllKeys[forwards[b].module];
            if (ka != kb) return ka < kb;
            if (forwards[a].name != forwards[b].name) return forwards[a].name < forwards[b].name;
            return a < b;
        });
        auto namedRange = [&](const std::string& name) {
            return std::equal_range(byName.begin(), byName.end(), name, [&](const auto& left, const auto& right) {
                if constexpr (std::is_same_v<std::decay_t<decltype(left)>, uint32_t>) return rows[left].name < right;
                else return left < rows[right].name;
            });
        };
        size_t ordinalScans = 0;
        // Returns the final direct export address; apiSet reports a resolution
        // that relied on the unique-name rule rather than an exact module.
        std::function<std::optional<uint64_t>(const ForwardRow&, int, bool&)> resolve =
            [&](const ForwardRow& row, int depth, bool& apiSet) -> std::optional<uint64_t> {
            if (depth > 4) return std::nullopt;
            if (apiSetKey(row.targetKey)) {
                if (row.targetByOrdinal) return std::nullopt;
                const auto [first, last] = namedRange(row.targetName);
                std::optional<uint64_t> found;
                for (auto it = first; it != last; ++it) {
                    const auto& direct = rows[*it];
                    if (direct.module == row.module || apiSetKey(dllKeys[direct.module])) continue;
                    if (found && *found != direct.address) return std::nullopt; // ambiguous host
                    found = direct.address;
                }
                if (found) apiSet = true;
                return found;
            }
            if (row.targetByOrdinal) {
                if (++ordinalScans > 256) return std::nullopt;
                for (const auto& direct : rows)
                    if (direct.ordinal == row.targetOrdinal && dllKeys[direct.module] == row.targetKey) return direct.address;
                return std::nullopt;
            }
            const auto [first, last] = namedRange(row.targetName);
            for (auto it = first; it != last; ++it)
                if (dllKeys[rows[*it].module] == row.targetKey) return rows[*it].address;
            // Chained forwarder in the target module.
            const auto chain = std::lower_bound(forwardByName.begin(), forwardByName.end(), 0u, [&](uint32_t index, uint32_t) {
                const auto& key = dllKeys[forwards[index].module];
                if (key != row.targetKey) return key < row.targetKey;
                return forwards[index].name < row.targetName;
            });
            if (chain != forwardByName.end() && dllKeys[forwards[*chain].module] == row.targetKey &&
                forwards[*chain].name == row.targetName && &forwards[*chain] != &row)
                return resolve(forwards[*chain], depth + 1, apiSet);
            return std::nullopt;
        };
        aliases.reserve(forwards.size());
        for (size_t i = 0; i < forwards.size(); ++i) {
            if ((i & 255u) == 0 && !current()) { result.retired = true; result.complete = false; result.imports.clear(); return result; }
            bool apiSet = false;
            const auto address = resolve(forwards[i], 0, apiSet);
            if (!address) { ++result.unresolvedForwarders; continue; }
            aliases.push_back({*address, static_cast<uint32_t>(i)});
            ++result.forwarderAliases;
            if (apiSet) ++result.apiSetAliases;
        }
        std::sort(aliases.begin(), aliases.end(), [](const auto& a, const auto& b) {
            return a.address != b.address ? a.address < b.address : a.forward < b.forward;
        });
    }
    auto identities = [&](uint64_t address, std::vector<Identity>& out) {
        out.clear();
        const auto row = std::lower_bound(rows.begin(), rows.end(), address,
            [](const auto& value, uint64_t at) { return value.address < at; });
        if (row == rows.end() || row->address != address) return false;
        out.push_back({row->module, &row->name, row->ordinal, row->byOrdinal, false});
        auto alias = std::lower_bound(aliases.begin(), aliases.end(), address,
            [](const auto& value, uint64_t at) { return value.address < at; });
        for (; alias != aliases.end() && alias->address == address; ++alias) {
            const auto& forward = forwards[alias->forward];
            const bool duplicateKey = std::any_of(out.begin(), out.end(), [&](const Identity& id) {
                return keyOf[id.module] == keyOf[forward.module];
            });
            if (!duplicateKey) out.push_back({forward.module, &forward.name, forward.ordinal, forward.byOrdinal, true});
        }
        return true;
    };

    // ---- API-redirection stubs in private executable memory ----
    std::vector<std::pair<uint64_t, uint64_t>> moduleRanges; // [base, end)
    for (const auto& module : modules) {
        const uint64_t begin = module.identity.base.value();
        moduleRanges.push_back({begin, module.identity.size > UINT64_MAX - begin ? UINT64_MAX : begin + module.identity.size});
    }
    std::sort(moduleRanges.begin(), moduleRanges.end());
    auto inModule = [&](uint64_t address) {
        auto it = std::upper_bound(moduleRanges.begin(), moduleRanges.end(), std::make_pair(address, UINT64_MAX));
        if (it == moduleRanges.begin()) return false;
        --it;
        return address >= it->first && address < it->second;
    };
    const bool is32 = source.is32;
    bool stubEnabled = !rows.empty() && bool(reader.query), mapQueried = false;
    std::vector<UnpackMemoryRange> executablePrivate;
    std::unordered_map<uint64_t, std::optional<uint64_t>> stubCache;
    auto inExecutablePrivate = [&](uint64_t address) {
        auto it = std::upper_bound(executablePrivate.begin(), executablePrivate.end(), address,
            [](uint64_t at, const UnpackMemoryRange& range) { return at < range.base.value(); });
        if (it == executablePrivate.begin()) return false;
        --it;
        return it->contains(RuntimeVA{address});
    };
    auto stubRead = [&](uint64_t address, std::span<uint8_t> buffer) -> size_t {
        if (result.stubReads >= limits.stubReads) { result.stubBudgetExhausted = true; stubEnabled = false; return 0; }
        if (!current()) { result.retired = true; return 0; }
        ++result.stubReads;
        const size_t got = reader.read(source.identity.module.target, RuntimeVA{address}, buffer, true);
        if (!current() || got > buffer.size()) { result.retired = true; return 0; }
        return got;
    };
    auto exportAt = [&](uint64_t address) {
        const auto row = std::lower_bound(rows.begin(), rows.end(), address,
            [](const auto& value, uint64_t at) { return value.address < at; });
        return row != rows.end() && row->address == address;
    };
    auto followStub = [&](uint64_t start) -> std::optional<uint64_t> {
        if (!stubEnabled || inModule(start) || capture.range.contains(RuntimeVA{start})) return std::nullopt;
        if (!mapQueried) {
            mapQueried = true;
            auto map = reader.query(source.identity.module.target);
            if (!current()) { result.retired = true; return std::nullopt; }
            if (!map.current || map.regions.size() > limits.regions) { result.stubMapUnavailable = true; stubEnabled = false; return std::nullopt; }
            for (const auto& region : map.regions)
                if (region.executable && region.readable && !region.imageBacked && region.range.valid())
                    executablePrivate.push_back(region.range);
            std::sort(executablePrivate.begin(), executablePrivate.end(),
                [](const auto& a, const auto& b) { return a.base < b.base; });
        }
        if (!inExecutablePrivate(start)) return std::nullopt;
        if (const auto cached = stubCache.find(start); cached != stubCache.end()) return cached->second;
        std::optional<uint64_t> resolved;
        uint64_t at = start;
        for (int depth = 0; depth < 4 && stubEnabled && !result.retired; ++depth) {
            std::array<uint8_t, 24> code{};
            const size_t got = stubRead(at, code);
            if (got < 6) break;
            // Skip bounded NOP / CET ENDBR prologues before recognizing the transfer.
            size_t base = 0;
            while (base + 6 <= got && base < 8) {
                if (code[base] == 0x90) { ++base; continue; }
                if (base + 4 <= got && code[base] == 0xF3 && code[base + 1] == 0x0F &&
                    code[base + 2] == 0x1E && (code[base + 3] == 0xFA || code[base + 3] == 0xFB)) {
                    base += 4;
                    continue;
                }
                break;
            }
            if (base + 6 > got) break;
            const uint8_t* insn = code.data() + base;
            const size_t avail = got - base;
            const uint64_t insnVA = at + base;
            std::optional<uint64_t> next;
            const auto u32 = [&](size_t offset) { return scalar<uint32_t>(insn + offset); };
            const auto i32 = [&](size_t offset) { return static_cast<int64_t>(static_cast<int32_t>(u32(offset))); };
            const auto wrap = [&](uint64_t value) { return is32 ? (value & 0xFFFFFFFFull) : value; };
            if (insn[0] == 0xE9) next = wrap(insnVA + 5 + static_cast<uint64_t>(i32(1)));
            else if (insn[0] == 0xEB) next = wrap(insnVA + 2 + static_cast<uint64_t>(static_cast<int64_t>(static_cast<int8_t>(insn[1]))));
            else if (insn[0] == 0xFF && insn[1] == 0x25) {
                const uint64_t slot = is32 ? u32(2) : wrap(insnVA + 6 + static_cast<uint64_t>(i32(2)));
                std::array<uint8_t, 8> pointer{};
                const size_t width = is32 ? 4 : 8;
                if (stubRead(slot, {pointer.data(), width}) != width) break;
                next = is32 ? uint64_t{scalar<uint32_t>(pointer.data())} : scalar<uint64_t>(pointer.data());
            } else if (!is32 && avail >= 7 && insn[0] == 0x48 && insn[1] == 0xFF && insn[2] == 0x25) {
                const uint64_t slot = insnVA + 7 + static_cast<uint64_t>(i32(3));
                std::array<uint8_t, 8> pointer{};
                if (stubRead(slot, pointer) != 8) break;
                next = scalar<uint64_t>(pointer.data());
            } else if (is32 && insn[0] == 0x68 && insn[5] == 0xC3) next = u32(1);
            else if (is32 && avail >= 7 && insn[0] >= 0xB8 && insn[0] <= 0xBF && (insn[0] & 7u) != 4u) {
                const uint8_t reg = insn[0] & 7u;
                if ((insn[5] == 0xFF && insn[6] == (0xE0u | reg)) ||
                    (insn[5] == (0x50u | reg) && insn[6] == 0xC3))
                    next = u32(1);
            } else if (!is32 && avail >= 14 && insn[0] == 0x68 && insn[5] == 0xC7 && insn[6] == 0x44 && insn[7] == 0x24 && insn[8] == 0x04 && insn[13] == 0xC3)
                next = (uint64_t{u32(9)} << 32) | u32(1);
            else if (!is32 && avail >= 12 && insn[0] == 0x48 && insn[1] >= 0xB8 && insn[1] <= 0xBF && (insn[1] & 7u) != 4u) {
                const uint8_t reg = insn[1] & 7u;
                if ((insn[10] == 0xFF && insn[11] == (0xE0u | reg)) ||
                    (insn[10] == (0x50u | reg) && insn[11] == 0xC3))
                    next = scalar<uint64_t>(insn + 2);
            } else if (!is32 && avail >= 13 && insn[0] == 0x49 && insn[1] >= 0xB8 && insn[1] <= 0xBF) {
                const uint8_t reg = insn[1] & 7u;
                if ((insn[10] == 0x41 && insn[11] == 0xFF && insn[12] == (0xE0u | reg)) ||
                    (insn[10] == 0x41 && insn[11] == (0x50u | reg) && insn[12] == 0xC3))
                    next = scalar<uint64_t>(insn + 2);
            }
            if (!next) break;
            if (exportAt(*next)) { resolved = *next; break; }
            if (inModule(*next) || !inExecutablePrivate(*next)) break;
            at = *next;
        }
        if (stubCache.size() < 16384) stubCache.emplace(start, resolved);
        return resolved;
    };

    std::vector<size_t> knownSlots;
    if (originalLayout) for (const auto rva : source.file->knownIatRvas())
        if (rva < capture.bytes.size()) knownSlots.push_back(static_cast<size_t>(rva));
    std::sort(knownSlots.begin(), knownSlots.end());
    const size_t pointer = source.is32 ? 4 : 8;
    size_t scanned = 0;
    struct Pending { uint64_t slotVA = 0, address = 0; std::vector<Identity> ids; bool redirected = false; };
    auto scan = [&](size_t begin, size_t end) {
        begin = (begin + pointer - 1) & ~(pointer - 1);
        std::vector<Pending> run;
        std::vector<uint32_t> runKeys;
        std::vector<Identity> ids;
        auto flush = [&] {
            if (run.size() >= 2 || (run.size() == 1 && std::binary_search(knownSlots.begin(), knownSlots.end(),
                static_cast<size_t>(run.front().slotVA - capture.range.base.value())))) {
                // Prefer a forwarding module common to every slot (the module an
                // original descriptor names), then the earliest loaded module.
                uint32_t chosen = runKeys.front();
                bool chosenAlias = false;
                uint32_t chosenModule = UINT32_MAX;
                for (const auto key : runKeys) {
                    bool alias = false; uint32_t firstModule = UINT32_MAX;
                    for (const auto& pending : run) for (const auto& id : pending.ids) if (keyOf[id.module] == key) {
                        alias |= id.alias; firstModule = (std::min)(firstModule, id.module); break;
                    }
                    if ((alias && !chosenAlias) || (alias == chosenAlias && firstModule < chosenModule)) {
                        chosen = key; chosenAlias = alias; chosenModule = firstModule;
                    }
                }
                for (auto& pending : run) {
                    const auto id = std::find_if(pending.ids.begin(), pending.ids.end(), [&](const Identity& value) { return keyOf[value.module] == chosen; });
                    if (id == pending.ids.end()) continue; // unreachable: chosen is common to the run
                    result.imports.push_back({pending.slotVA, dllNames[id->module], *id->name, id->ordinal, id->byOrdinal, pending.address});
                    if (pending.redirected) ++result.redirectedSlots;
                }
            }
            run.clear(); runKeys.clear();
        };
        for (size_t offset = begin; offset <= end && pointer <= end - offset; offset += pointer) {
            if (scanned >= limits.importScanBytes || result.imports.size() + run.size() >= limits.imports) {
                result.complete = false; result.overloaded = true; break;
            }
            if ((scanned & 4095) == 0 && !current()) {
                result.retired = true; result.complete = false; return;
            }
            scanned += pointer;
            if (!capture.covers(offset, pointer)) { flush(); result.complete = false; continue; }
            const auto value = pointer == 8 ? scalar<uint64_t>(capture.bytes.data() + offset)
                                           : scalar<uint32_t>(capture.bytes.data() + offset);
            uint64_t address = value;
            bool redirected = false;
            if (!identities(address, ids)) {
                const auto target = value ? followStub(value) : std::nullopt;
                if (result.retired) { result.complete = false; return; }
                if (!target || !identities(*target, ids)) { flush(); continue; }
                address = *target; redirected = true;
            }
            std::vector<uint32_t> keys;
            for (const auto& id : ids) keys.push_back(keyOf[id.module]);
            if (!run.empty()) {
                std::vector<uint32_t> common;
                for (const auto key : runKeys) if (std::find(keys.begin(), keys.end(), key) != keys.end()) common.push_back(key);
                if (common.empty()) flush();
                else runKeys = std::move(common);
            }
            if (run.empty()) runKeys = std::move(keys);
            run.push_back({capture.range.base.value() + offset, address, ids, redirected});
        }
        flush();
    };
    if (originalLayout) for (const auto& section : source.file->sections()) {
        if (section.rva >= capture.bytes.size()) continue;
        const auto begin = static_cast<size_t>(section.rva);
        const auto span = (std::min)(uint64_t{capture.bytes.size() - begin}, (std::max)(section.virtualSize, section.rawSize));
        scan(begin, begin + static_cast<size_t>(span));
        // A limit reached exactly at a section end still needs to visit the
        // next eligible section's admission check; otherwise omitted sections
        // would incorrectly leave complete=true.
        if (result.overloaded || result.retired) break;
    } else scan(0, capture.bytes.size());
    if (result.retired) { result.complete = false; result.imports.clear(); return result; }
    std::sort(result.imports.begin(), result.imports.end(), [](const auto& a, const auto& b) { return a.slotVA < b.slotVA; });
    result.imports.erase(std::unique(result.imports.begin(), result.imports.end(),
        [](const auto& a, const auto& b) { return a.slotVA == b.slotVA; }), result.imports.end());
    if (!current()) { result.retired = true; result.complete = false; result.imports.clear(); }
    for (const auto& module : modules) if (!reader.moduleCurrent(module.identity)) {
        result.retired = true; result.complete = false; result.imports.clear(); break;
    }
    return result;
}
} // namespace ds
