#include "AdaptiveUnpack.h"
#include <algorithm>
#include <cstring>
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
std::string foldedLeaf(std::string_view name) {
    const auto slash = name.find_last_of("/\\");
    if (slash != name.npos) name.remove_prefix(slash + 1);
    std::string result(name);
    for (auto& c : result) if (c >= 'A' && c <= 'Z') c += 'a' - 'A';
    return result;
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
    UnpackStorageCharge charge;
    size_t strings = 0, moduleStorage = (dllNames.capacity() + dllKeys.capacity()) * sizeof(std::string);
    for (const auto& name : dllNames) moduleStorage += name.capacity() + 1;
    for (const auto& name : dllKeys) moduleStorage += name.capacity() + 1;
    // Name tables and EAT scratch are bounded independently to under 110 MiB:
    // 200k strings of <=511 bytes, three fixed-size tables and DOS/PE buffers.
    // Reserve that peak before parsing, along with retained rows/strings.
    constexpr size_t parserScratch = 110u << 20;
    auto chargeRows = [&](size_t capacity, size_t text) {
        if (capacity > limits.exports * 2 || text > limits.metadataBytes ||
            capacity > (SIZE_MAX - parserScratch - moduleStorage - text) / sizeof(ExportRow)) return false;
        return charge.reserve(ledger, 0, parserScratch + moduleStorage + text + capacity * sizeof(ExportRow));
    };
    if (!chargeRows(0, 0)) { result.complete = false; result.overloaded = true; return result; }
    for (size_t mi = 0; mi < modules.size(); ++mi) {
        const auto& module = modules[mi];
        if (!module.identity.size || module.identity.size > (512ull << 20)) { result.complete = false; continue; }
        bool retired = false;
        auto read = [&](uint64_t rva, std::span<uint8_t> buffer) -> size_t {
            if (rva >= module.identity.size || buffer.empty() || buffer.size() > module.identity.size - rva) {
                result.complete = false; return 0;
            }
            if (result.readAttempts >= limits.exportReadAttempts) {
                result.complete = false; result.overloaded = true; return 0;
            }
            if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return 0; }
            ++result.readAttempts;
            const size_t got = reader.read(module.identity.target, RuntimeVA{module.identity.base.value() + rva}, buffer, false);
            if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return 0; }
            if (got > buffer.size()) { retired = true; return 0; }
            if (got != buffer.size()) result.complete = false;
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
            for (uint64_t i = 0; i < count; ++i) {
                if (!current() || !reader.moduleCurrent(module.identity)) { retired = true; return; }
                const auto value = eat[static_cast<size_t>(i)];
                if (!value || value >= module.identity.size || (value >= rva && uint64_t{value} - rva < size)) continue;
                const uint64_t ordinal = uint64_t{base} + i;
                const bool ordinalKnown = ordinal <= UINT32_MAX && ordinal <= UINT16_MAX;
                auto& name = byIndex[static_cast<size_t>(i)];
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
    // Explicit tie breakers preserve first-module/first-EAT precedence without
    // stable_sort's additional table-sized allocation.
    std::sort(rows.begin(), rows.end(), [](const auto& a, const auto& b) {
        if (a.address != b.address) return a.address < b.address;
        return a.module != b.module ? a.module < b.module : a.index < b.index;
    });
    rows.erase(std::unique(rows.begin(), rows.end(), [](const auto& a, const auto& b) { return a.address == b.address; }), rows.end());
    std::vector<size_t> knownSlots;
    if (originalLayout) for (const auto rva : source.file->knownIatRvas())
        if (rva < capture.bytes.size()) knownSlots.push_back(static_cast<size_t>(rva));
    std::sort(knownSlots.begin(), knownSlots.end());
    const size_t pointer = source.is32 ? 4 : 8;
    size_t scanned = 0;
    auto scan = [&](size_t begin, size_t end) {
        begin = (begin + pointer - 1) & ~(pointer - 1);
        std::vector<PeUnpackImport> run;
        size_t runModule = SIZE_MAX;
        auto flush = [&] {
            if (run.size() >= 2 || (run.size() == 1 && std::binary_search(knownSlots.begin(), knownSlots.end(),
                static_cast<size_t>(run.front().slotVA - capture.range.base.value()))))
                for (auto& value : run) result.imports.push_back(std::move(value));
            run.clear();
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
            const auto address = pointer == 8 ? scalar<uint64_t>(capture.bytes.data() + offset)
                                             : scalar<uint32_t>(capture.bytes.data() + offset);
            const auto row = std::lower_bound(rows.begin(), rows.end(), address,
                [](const auto& value, uint64_t at) { return value.address < at; });
            if (row == rows.end() || row->address != address) { flush(); continue; }
            const auto& dll = dllNames[row->module];
            if (!run.empty() && dllKeys[runModule] != dllKeys[row->module]) flush();
            runModule = row->module;
            run.push_back({capture.range.base.value() + offset, dll, row->name, row->ordinal, row->byOrdinal, address});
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
