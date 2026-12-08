#include "BinaryFormatBuilder.h"
#include <algorithm>
#include <cstdio>
#include <functional>
#include <limits>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds {
namespace {
class PeFormatParser final : private detail::BinaryFormatBuilder {
public:
    PeFormatParser(const std::vector<uint8_t>& bytes, bool mapped, uint64_t base) : BinaryFormatBuilder(bytes) { mappedImage_ = mapped; mappedBase_ = base; }
    ParsedBinaryImage run() { return finish(parse(), BinaryLoadError::MalformedPE); }
private:
    bool parse();
    void parseExports();
    void parseResources();
    void parseImports();
    void parseDelayImports();
    void parseDebugDirectory();
    void parseTlsDirectory();
    void parseLoadConfig();
    void parseRuntimeFunctions();
    void parseRelocs();
};

using detail::rd;
using detail::rdOrder;

bool PeFormatParser::parse() {
    // This parser is independently callable; format dispatch is not its guard.
    if (data_.size() < 0x40 || data_[0] != 'M' || data_[1] != 'Z') return false;
    const uint32_t e_lfanew = rd<uint32_t>(data_, 0x3C);
    // Widen before the add so a hostile e_lfanew near UINT32_MAX cannot wrap the
    // bound check and let the memcmp below read far past the buffer.
    if (static_cast<uint64_t>(e_lfanew) + 4 > data_.size()) return false;
    if (std::memcmp(data_.data() + e_lfanew, "PE\0\0", 4) != 0) return false;

    const size_t coff = static_cast<size_t>(e_lfanew) + 4;
    switch (rd<uint16_t>(data_, coff + 0)) {     // COFF Machine field
        case 0x014C: machine_ = MachineArch::X86;   break;
        case 0x8664: machine_ = MachineArch::X64;   break;
        case 0x01C0: machine_ = MachineArch::ARM; break;
        case 0x01C2: case 0x01C4: machine_ = MachineArch::THUMB; break; // Thumb / ARMNT (Thumb-2)
        case 0xAA64: machine_ = MachineArch::ARM64; break;
        case 0x0166: case 0x0266: case 0x0366: case 0x0466: machine_ = MachineArch::MIPS; break; // R4000/MIPS variants
        case 0x01F0: case 0x01F1: machine_ = MachineArch::PPC; break;   // PowerPC / PowerPCFP
        case 0x5032: machine_ = MachineArch::RISCV;   break;            // RISC-V 32
        case 0x5064: machine_ = MachineArch::RISCV64; break;            // RISC-V 64
        default:     machine_ = MachineArch::Unknown; break;
    }
    // A structured image may only grant a decoder architecture represented by
    // this build. The explicit Raw workflow remains the escape hatch for an
    // unsupported machine value.
    if (machine_ == MachineArch::Unknown) {
        loadError_ = BinaryLoadError::UnsupportedMachine;
        return false;
    }
    const uint16_t numSections = rd<uint16_t>(data_, coff + 2);
    const uint16_t optSize     = rd<uint16_t>(data_, coff + 16);
    fileCharacteristics_       = rd<uint16_t>(data_, coff + 18);
    const size_t opt = coff + 20;
    if (opt > data_.size() || optSize > data_.size() - opt || optSize < 64) return false;
    const uint16_t magic = rd<uint16_t>(data_, opt);
    size_t dataDirRel = 0; // optional-header-relative data-directory array offset

    if (magic == 0x20B) {        // PE32+
        format_   = BinFormat::PE32Plus;
        is64_     = true;
        entryRVA_ = rd<uint32_t>(data_, opt + 16);
        imageBase_= rd<uint64_t>(data_, opt + 24);
        dataDirRel= 112;
    } else if (magic == 0x10B) { // PE32
        format_   = BinFormat::PE32;
        is64_     = false;
        entryRVA_ = rd<uint32_t>(data_, opt + 16);
        imageBase_= rd<uint32_t>(data_, opt + 28);
        dataDirRel= 96;
    } else {
        return false;
    }
    const bool machineRequires64 = machine_ == MachineArch::X64 ||
                                   machine_ == MachineArch::ARM64 ||
                                   machine_ == MachineArch::RISCV64;
    const bool machineRequires32 = machine_ == MachineArch::X86 ||
                                   machine_ == MachineArch::ARM ||
                                   machine_ == MachineArch::THUMB ||
                                   machine_ == MachineArch::MIPS ||
                                   machine_ == MachineArch::PPC ||
                                   machine_ == MachineArch::RISCV;
    if ((machineRequires64 && !is64_) || (machineRequires32 && is64_))
        return false; // contradictory COFF machine / optional-header width
    // PE defines AddressOfEntryPoint == 0 as "no entry point".
    entryPointPresent_ = entryRVA_ != 0;

    // For a live process mapping the header's preferred ImageBase is irrelevant under
    // ASLR — the module is actually at mappedBase_. Override before parseImports/Relocs
    // so every resolved VA (IAT slots, reloc targets) is a real runtime address.
    if (mappedImage_) imageBase_ = mappedBase_;

    // SizeOfHeaders is at the same offset in PE32 and PE32+. The optional
    // header bound above makes this a declared, file-backed field rather than
    // bytes borrowed from the section table of a truncated header.
    sizeOfHeaders_ = rd<uint32_t>(data_, opt + 60);

    // Data directory: [0] export, [1] import, [5] base relocations. Only read a
    // directory slot the header actually declares (NumberOfRvaAndSizes sits in
    // the 4 bytes immediately before the array); out-of-range slots stay 0 so
    // parseImports/parseRelocs no-op rather than aliasing the section table.
    const uint32_t numDirs = dataDirRel <= optSize
                           ? rd<uint32_t>(data_, opt + dataDirRel - 4) : 0u;
    auto dir = [&](uint32_t i, uint32_t fieldOffset) -> uint32_t {
        const uint64_t rel = static_cast<uint64_t>(dataDirRel) +
                             static_cast<uint64_t>(i) * 8 + fieldOffset;
        if (i >= numDirs || rel + sizeof(uint32_t) > optSize) return 0u;
        return rd<uint32_t>(data_, opt + static_cast<size_t>(rel));
    };
    exportRVA_  = dir(0, 0);  exportSize_ = dir(0, 4);
    importRVA_  = dir(1, 0);  importSize_ = dir(1, 4);
    resourceRVA_= dir(2, 0);  resourceSize_ = dir(2, 4); // [2] resource directory (.rsrc)
    exceptRVA_  = dir(3, 0);  exceptSize_ = dir(3, 4);  // [3] exception (.pdata RUNTIME_FUNCTIONs)
    securityOff_= dir(4, 0);  securitySize_ = dir(4, 4); // [4] security: FILE OFFSET, not RVA
    relocRVA_   = dir(5, 0);  relocSize_  = dir(5, 4);
    debugRVA_   = dir(6, 0);  debugSize_  = dir(6, 4);  // [6] IMAGE_DEBUG_DIRECTORY array
    tlsRVA_     = dir(9, 0);  tlsSize_    = dir(9, 4);  // [9] IMAGE_TLS_DIRECTORY32/64
    loadConfigRVA_ = dir(10, 0); loadConfigSize_ = dir(10, 4); // [10] load configuration
    delayImportRVA_ = dir(13, 0); delayImportSize_ = dir(13, 4); // [13] delay-load imports
    clrRva_     = dir(14, 0); clrSize_ = dir(14, 4);  // [14] CLR/COM descriptor (.NET)

    size_t sec = opt + optSize;
    // The declared table is atomic format authority. Accepting only the prefix
    // would publish incomplete mappings and let all downstream analyses reason
    // about a different image from the PE header's claim.
    if (numSections > (data_.size() - sec) / 40u) return false;
    for (uint16_t i = 0; i < numSections; ++i, sec += 40) {
        Section s;
        char name[9] = {0};
        std::memcpy(name, data_.data() + sec, 8);
        s.name            = name;
        s.virtualSize     = rd<uint32_t>(data_, sec + 8);
        s.virtualAddress  = rd<uint32_t>(data_, sec + 12);
        if (mappedImage_) {
            // In a process mapping the raw data lives at the section's RVA (and the
            // whole virtual extent is present, zero-filled), so address it by RVA.
            s.rawOffset = s.virtualAddress;
            s.rawSize   = s.virtualSize ? s.virtualSize : rd<uint32_t>(data_, sec + 16);
        } else {
            s.rawSize   = rd<uint32_t>(data_, sec + 16);
            s.rawOffset = rd<uint32_t>(data_, sec + 20);
        }
        s.characteristics = rd<uint32_t>(data_, sec + 36);
        s.executable      = (s.characteristics & 0x20000000u) != 0; // IMAGE_SCN_MEM_EXECUTE
        sections_.push_back(s);
    }

    // A malformed SizeOfHeaders may extend over the first section's file bytes.
    // Header RVA mapping must remain one-to-one, so stop it at the earliest
    // file-backed section offset as well as at EOF. Offset zero is included:
    // the mapping routines treat a section with rawSize > 0 / rawOffset == 0
    // as owning those bytes, so retaining a simultaneous header mapping would
    // break VA<->offset inversion. For mapped images
    // rawOffset is the section RVA, giving the equivalent in-memory boundary.
    uint64_t effectiveHeaders = std::min<uint64_t>(sizeOfHeaders_, data_.size());
    for (const Section& s : sections_) {
        if (!s.rawSize) continue;
        effectiveHeaders = std::min(effectiveHeaders, s.rawOffset);
    }
    sizeOfHeaders_ = static_cast<uint32_t>(effectiveHeaders);

    // PE overlay: anything in the file past the end of all section raw data (and
    // past the headers, so a sectionless PE doesn't claim the whole file). Only
    // meaningful for an on-disk load — a live mapping repurposes rawOffset as the
    // RVA above, so end-of-raw-data math would be nonsense there. Each section's
    // end is clamped to the file size so a hostile rawOffset/rawSize can't wrap
    // 64-bit math or push `end` past EOF and invent a negative-sized overlay.
    if (!mappedImage_) {
        uint64_t end = static_cast<uint64_t>(sec);   // end of the section table
        if (end > data_.size()) end = data_.size();
        for (const Section& s : sections_) {
            uint64_t e = (s.rawOffset <= data_.size() && s.rawSize <= data_.size() - s.rawOffset)
                             ? s.rawOffset + s.rawSize
                             : static_cast<uint64_t>(data_.size());
            if (e > end) end = e;
        }
        if (data_.size() > end) {
            overlayOffset_ = end;
            overlaySize_   = data_.size() - end;
        }
    }

    parseExports();   // needs sections_ for RVA translation / code classification
    parseImports();
    parseDelayImports();
    parseResources(); // needs sections_ + imageBase_ for RVA/offset translation
    parseRelocs();
    parseDebugDirectory();
    parseTlsDirectory();
    parseLoadConfig();
    parseRuntimeFunctions();
    return true;
}

// IMAGE_EXPORT_DIRECTORY + EAT/name/ordinal tables. The export model retains
// ordinal-only entries, multiple names for one ordinal (aliases), forwarded
// exports, and non-code/data exports. Every table and string walk is bounded by
// mapped bytes plus a hard row cap so hostile counts cannot allocate or spin
// without limit. Name bytes remain views into data_ until the final bounded
// rows are materialized, so repeated pointers cannot multiply 4 KiB strings
// into gigabytes of temporary and result storage.
void PeFormatParser::parseExports() {
    exports_.clear();
    if (!exportRVA_) return;

    size_t dirAvail = 0;
    const uint8_t* dir = ptrFromRVA(exportRVA_, dirAvail);
    if (!dir || dirAvail < 40) return;

    uint32_t ordinalBase = 0, numberOfFunctions = 0, numberOfNames = 0;
    uint32_t functionsRVA = 0, namesRVA = 0, ordinalsRVA = 0;
    std::memcpy(&ordinalBase,       dir + 16, 4);
    std::memcpy(&numberOfFunctions, dir + 20, 4);
    std::memcpy(&numberOfNames,     dir + 24, 4);
    std::memcpy(&functionsRVA,      dir + 28, 4);
    std::memcpy(&namesRVA,          dir + 32, 4);
    std::memcpy(&ordinalsRVA,       dir + 36, 4);
    if (!numberOfFunctions || !functionsRVA) return;

    constexpr size_t kMaxExportRows       = 200000;
    constexpr size_t kMaxString           = 4096;
    constexpr size_t kMaxStoredStringBytes= 8 * 1024 * 1024;
    constexpr size_t kMaxStringScanBytes  = 16 * 1024 * 1024;

    size_t eatAvail = 0;
    const uint8_t* eatBytes = ptrFromRVA(functionsRVA, eatAvail);
    if (!eatBytes) return;
    const size_t functionCount = std::min<size_t>(
        static_cast<size_t>(std::min<uint64_t>(numberOfFunctions, kMaxExportRows)),
        eatAvail / sizeof(uint32_t));
    if (!functionCount) return;

    std::vector<uint32_t> eat(functionCount);
    std::memcpy(eat.data(), eatBytes, functionCount * sizeof(uint32_t));
    std::vector<std::vector<std::string_view>> aliases(functionCount);

    // Require a terminator within mapped data and the cap. Malformed names are
    // ignored instead of leaking an arbitrary section tail into the UI.
    size_t scannedStringBytes = 0;
    auto stringAt = [&](uint32_t rva, size_t extraLimit) -> std::string_view {
        size_t avail = 0;
        const uint8_t* p = ptrFromRVA(rva, avail);
        if (!p) return {};
        if (scannedStringBytes >= kMaxStringScanBytes) return {};
        const size_t remainingWork = kMaxStringScanBytes - scannedStringBytes;
        const size_t limit = std::min({avail, extraLimit, remainingWork});
        size_t n = 0;
        while (n < limit) {
            ++scannedStringBytes; // charge every inspected byte, including NUL
            if (!p[n]) return std::string_view(reinterpret_cast<const char*>(p), n);
            ++n;
        }
        return {};
    };

    // A hostile table often repeats one long name RVA for every row. Cache the
    // bounded scan, then dedupe aliases by (ordinal, text), including identical
    // strings stored at different RVAs. string_views are safe because data_ is
    // immutable for the duration of this parse.
    std::unordered_map<uint32_t, std::string_view> nameCache;
    nameCache.reserve(std::min<size_t>(numberOfNames, kMaxExportRows));
    auto cachedNameAt = [&](uint32_t rva) -> std::string_view {
        auto [it, inserted] = nameCache.try_emplace(rva);
        if (inserted) it->second = stringAt(rva, kMaxString);
        return it->second;
    };
    struct AliasKey {
        uint32_t ordinalIndex;
        std::string_view name;
        bool operator==(const AliasKey&) const = default;
    };
    struct AliasKeyHash {
        size_t operator()(const AliasKey& key) const noexcept {
            const size_t h1 = std::hash<uint32_t>{}(key.ordinalIndex);
            const size_t h2 = std::hash<std::string_view>{}(key.name);
            return h1 ^ (h2 + static_cast<size_t>(0x9e3779b9u) + (h1 << 6) + (h1 >> 2));
        }
    };
    std::unordered_set<AliasKey, AliasKeyHash> seenAliases;
    seenAliases.reserve(std::min<size_t>(numberOfNames, kMaxExportRows));
    std::unordered_set<uint64_t> seenAliasPointers;
    seenAliasPointers.reserve(std::min<size_t>(numberOfNames, kMaxExportRows));

    size_t namesAvail = 0, ordinalsAvail = 0;
    const uint8_t* nameTable = namesRVA ? ptrFromRVA(namesRVA, namesAvail) : nullptr;
    const uint8_t* ordinalTable = ordinalsRVA ? ptrFromRVA(ordinalsRVA, ordinalsAvail) : nullptr;
    if (nameTable && ordinalTable) {
        const size_t nameCount = std::min<size_t>({
            static_cast<size_t>(std::min<uint64_t>(numberOfNames, kMaxExportRows)),
            namesAvail / sizeof(uint32_t), ordinalsAvail / sizeof(uint16_t)
        });
        for (size_t i = 0; i < nameCount; ++i) {
            uint32_t nameRVA = 0;
            uint16_t ordinalIndex = 0;
            std::memcpy(&nameRVA, nameTable + i * 4, 4);
            std::memcpy(&ordinalIndex, ordinalTable + i * 2, 2);
            if (ordinalIndex >= functionCount || !eat[ordinalIndex]) continue;
            const uint64_t pointerKey = (static_cast<uint64_t>(ordinalIndex) << 32) | nameRVA;
            if (!seenAliasPointers.insert(pointerKey).second) continue;
            const std::string_view name = cachedNameAt(nameRVA);
            if (!name.empty() && seenAliases.insert({ordinalIndex, name}).second)
                aliases[ordinalIndex].push_back(name);
        }
    }

    const uint64_t exportEnd = static_cast<uint64_t>(exportRVA_) + exportSize_;
    auto targetIsCode = [&](uint32_t rva) {
        for (const Section& section : sections_) {
            if (!section.executable || rva < section.virtualAddress) continue;
            const uint64_t span = std::max(section.virtualSize, section.rawSize);
            if (static_cast<uint64_t>(rva) - section.virtualAddress < span) return true;
        }
        return false;
    };

    exports_.reserve(std::min(kMaxExportRows, functionCount + seenAliases.size()));
    size_t storedStringBytes = 0;
    for (size_t i = 0; i < functionCount; ++i) {
        if (exports_.size() >= kMaxExportRows) break;
        const uint32_t rva = eat[i];
        if (!rva) continue;                         // an unassigned ordinal gap

        const bool forwarded = exportSize_ && rva >= exportRVA_ &&
                               static_cast<uint64_t>(rva) < exportEnd;
        std::string_view forwarder;
        if (forwarded) {
            const size_t inDirectory = static_cast<size_t>(exportEnd - rva);
            forwarder = stringAt(rva, std::min(kMaxString, inDirectory));
        }
        const uint64_t va = imageBase_ <= std::numeric_limits<uint64_t>::max() - rva
                          ? imageBase_ + rva : 0;
        size_t targetAvail = 0;
        const bool mapped = !forwarded && va != 0 && ptrFromRVA(rva, targetAvail) != nullptr;
        const bool isCode = mapped && targetIsCode(rva);
        auto append = [&](std::string_view name, bool includeForwarder = true) -> bool {
            if (exports_.size() >= kMaxExportRows) return false;
            const std::string_view storedForwarder = includeForwarder ? forwarder : std::string_view{};
            const size_t rowStringBytes = name.size() + storedForwarder.size();
            if (rowStringBytes > kMaxStoredStringBytes - storedStringBytes) return false;
            Export ex;
            ex.ordinal   = static_cast<uint64_t>(ordinalBase) + i;
            ex.rva       = rva;
            ex.va        = va;
            if (!name.empty()) ex.name.assign(name.data(), name.size());
            if (!storedForwarder.empty())
                ex.forwarder.assign(storedForwarder.data(), storedForwarder.size());
            ex.forwarded = forwarded;
            ex.mapped    = mapped;
            ex.isCode    = isCode;
            exports_.push_back(std::move(ex));
            storedStringBytes += rowStringBytes;
            return true;
        };
        if (aliases[i].empty()) {
            if (!append({})) append({}, false); // metadata-only row after string-budget exhaustion
        }
        else {
            bool emittedAlias = false;
            for (const std::string_view alias : aliases[i]) {
                if (!append(alias)) break;
                emittedAlias = true;
            }
            // Preserve the exported ordinal/target even when a hostile alias
            // set exhausts the aggregate string budget.
            if (!emittedAlias && !append({})) append({}, false);
        }
    }
}

// IMAGE_RESOURCE_DIRECTORY walk (data directory [2]). The resource directory is
// a three-level tree Type -> Name/ID -> Language whose internal offsets are all
// relative to the directory's own base RVA; only the leaf IMAGE_RESOURCE_DATA_
// ENTRY carries an absolute RVA. Every directory/string/data read is bounded by
// mapped bytes, and a visited-entry cap plus a depth cap keep a hostile tree
// (self-referential subdirectory offsets, absurd entry counts) from spinning or
// allocating without limit. Name/ID strings decode from UTF-16LE to UTF-8.
void PeFormatParser::parseResources() {
    resources_.clear();
    if (!resourceRVA_) return;
    const uint32_t base = resourceRVA_;

    constexpr size_t kMaxResources = 100000;   // leaf rows retained
    constexpr size_t kMaxVisited   = 500000;   // directory entries inspected
    constexpr size_t kMaxNameChars = 260;      // UTF-16 code units per directory string
    constexpr int    kMaxDepth     = 8;        // legitimate trees are 3 deep

    auto rd16 = [](const uint8_t* p) -> uint16_t {
        return static_cast<uint16_t>(p[0] | (p[1] << 8));
    };
    auto rd32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0] | (p[1] << 8) | (p[2] << 16) |
                                     (static_cast<uint32_t>(p[3]) << 24));
    };
    auto appendUtf8 = [](std::string& out, uint32_t cp) {
        if (cp <= 0x7F) out.push_back(static_cast<char>(cp));
        else if (cp <= 0x7FF) {
            out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp <= 0xFFFF) {
            out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
            out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
            out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
    };
    // IMAGE_RESOURCE_DIR_STRING_U: a 2-byte length (in UTF-16 code units) then
    // that many UTF-16LE units, at `o` relative to the resource base.
    auto readDirString = [&](uint32_t o) -> std::string {
        std::string s;
        size_t avail = 0;
        const uint8_t* p = ptrFromRVA(static_cast<uint64_t>(base) + o, avail);
        if (!p || avail < 2) return s;
        size_t units = std::min<size_t>(rd16(p), kMaxNameChars);
        units = std::min(units, (avail - 2) / 2);
        for (size_t i = 0; i < units;) {
            const uint16_t w = rd16(p + 2 + i * 2);
            if (w >= 0xD800 && w <= 0xDBFF && i + 1 < units) {
                const uint16_t lo = rd16(p + 2 + (i + 1) * 2);
                if (lo >= 0xDC00 && lo <= 0xDFFF) {
                    appendUtf8(s, 0x10000u + ((w - 0xD800u) << 10) + (lo - 0xDC00u));
                    i += 2;
                    continue;
                }
            }
            appendUtf8(s, w);
            ++i;
        }
        return s;
    };

    size_t visited = 0;
    std::function<void(uint32_t, int, const Resource&)> walk =
        [&](uint32_t dirOffset, int level, const Resource& acc) {
        if (level > kMaxDepth) return;
        if (resources_.size() >= kMaxResources || visited >= kMaxVisited) return;
        size_t avail = 0;
        const uint8_t* d = ptrFromRVA(static_cast<uint64_t>(base) + dirOffset, avail);
        if (!d || avail < 16) return;
        size_t total = static_cast<size_t>(rd16(d + 12)) + rd16(d + 14); // named + id
        total = std::min(total, (avail - 16) / 8);
        for (size_t i = 0; i < total; ++i) {
            if (resources_.size() >= kMaxResources || visited >= kMaxVisited) break;
            ++visited;
            const uint8_t* e = d + 16 + i * 8;
            const uint32_t nameField = rd32(e);
            const uint32_t offField  = rd32(e + 4);
            const bool     isNamed   = (nameField & 0x80000000u) != 0;
            const uint32_t nameVal   = nameField & 0x7FFFFFFFu;

            Resource child = acc;
            if (level == 0) {
                child.typeNamed = isNamed;
                if (isNamed) child.typeName = readDirString(nameVal);
                else         child.typeId   = nameVal;
            } else if (level == 1) {
                child.nameNamed = isNamed;
                if (isNamed) child.name   = readDirString(nameVal);
                else         child.nameId = nameVal;
            } else {
                child.langId = nameVal; // language ids are numeric in practice
            }

            if (offField & 0x80000000u) {          // subdirectory
                walk(offField & 0x7FFFFFFFu, level + 1, child);
            } else {                                // IMAGE_RESOURCE_DATA_ENTRY
                size_t dav = 0;
                const uint8_t* de = ptrFromRVA(static_cast<uint64_t>(base) + offField, dav);
                if (!de || dav < 16) continue;
                child.dataRVA  = rd32(de);
                child.dataSize = rd32(de + 4);
                child.codePage = rd32(de + 8);
                child.va = (imageBase_ <= std::numeric_limits<uint64_t>::max() - child.dataRVA)
                               ? imageBase_ + child.dataRVA : 0;
                size_t tav = 0;
                child.mapped = child.dataSize && ptrFromRVA(child.dataRVA, tav) != nullptr && tav > 0;
                uint64_t off = 0;
                child.fileOffset = (child.mapped && child.va && vaToOffset(child.va, off)) ? off : 0;
                resources_.push_back(std::move(child));
            }
        }
    };
    walk(0, 0, Resource{});
}

// IMAGE_IMPORT_DESCRIPTOR walk: resolve each IAT slot to "DLL.function".
void PeFormatParser::parseImports() {
    if (!importRVA_) return;
    const bool pe64    = (format_ == BinFormat::PE32Plus);
    const uint32_t pSz = pe64 ? 8u : 4u;
    const uint64_t ord = pe64 ? 0x8000000000000000ull : 0x80000000ull;

    for (uint32_t desc = 0; desc < 0x10000; desc += 20) {
        size_t av = 0;
        const uint8_t* d = ptrFromRVA((uint64_t)importRVA_ + desc, av);
        if (!d || av < 20) break;
        uint32_t oft, nameRVA, iatRVA;
        std::memcpy(&oft, d + 0, 4); std::memcpy(&nameRVA, d + 12, 4); std::memcpy(&iatRVA, d + 16, 4);
        if (!oft && !nameRVA && !iatRVA) break;   // null terminator descriptor

        std::string dll;
        if (size_t na = 0; const uint8_t* np = ptrFromRVA(nameRVA, na))
            for (size_t k = 0; k < na && k < 128 && np[k]; ++k) dll.push_back((char)np[k]);

        uint32_t ilt = oft ? oft : iatRVA;        // bound imports: OFT may be 0
        for (uint32_t k = 0; k < 50000; ++k) {
            const uint64_t slotDelta = static_cast<uint64_t>(k) * pSz;
            uint64_t iltSlot = 0;
            if (!CheckedAddressAdd(ilt, slotDelta, iltSlot)) break;
            size_t ta = 0;
            const uint8_t* tp = ptrFromRVA(iltSlot, ta);
            if (!tp || ta < pSz) break;
            uint64_t thunk = 0; std::memcpy(&thunk, tp, pSz);
            if (!thunk) break;                    // end of this DLL's thunk array
            uint64_t iatSlot = 0, iatVA = 0;
            if (!CheckedAddressAdd(iatRVA, slotDelta, iatSlot) ||
                !CheckedAddressAdd(imageBase_, iatSlot, iatVA))
                break;                            // malformed range crosses UINT64_MAX
            std::string fn;
            if (thunk & ord) { char b[24]; std::snprintf(b, sizeof(b), "#%u", (unsigned)(thunk & 0xFFFF)); fn = b; }
            else {
                uint32_t hn = (uint32_t)(thunk & 0x7FFFFFFF);
                if (size_t ha = 0; const uint8_t* hp = ptrFromRVA(hn, ha))
                    for (size_t z = 2; z < ha && z < 130 && hp[z]; ++z) fn.push_back((char)hp[z]);
            }
            if (!fn.empty()) imports_.push_back({ iatVA, dll, fn });
            if (imports_.size() > 100000) return;
        }
    }
}

// IMAGE_DELAYLOAD_DESCRIPTOR walk. Descriptor fields are RVAs when dlattrRva
// (bit zero) is set and legacy VAs otherwise. Both representations are resolved
// without narrowing, every string is explicitly bounded, and descriptor/thunk/
// aggregate-row caps prevent hostile tables from monopolising load time.
void PeFormatParser::parseDelayImports() {
    delayImports_.clear();
    if (!delayImportRVA_ || delayImportSize_ < 32) return;

    constexpr size_t kMaxDescriptors = 4096;
    constexpr size_t kMaxSymbolsPerDescriptor = 50000;
    constexpr size_t kMaxSymbolsTotal = 100000;
    constexpr size_t kMaxNameBytes = 512;

    size_t directoryAvail = 0;
    const uint8_t* directory = ptrFromRVA(delayImportRVA_, directoryAvail);
    if (!directory) return;
    const size_t descriptorCount = std::min<size_t>({
        static_cast<size_t>(delayImportSize_ / 32), directoryAvail / 32,
        kMaxDescriptors
    });
    const uint32_t pointerSize = is64_ ? 8u : 4u;
    const uint64_t ordinalMask = is64_ ? 0x8000000000000000ull : 0x80000000ull;
    size_t totalSymbols = 0;

    auto read32 = [](const uint8_t* p) {
        uint32_t v = 0;
        std::memcpy(&v, p, sizeof(v));
        return v;
    };
    auto readPointer = [&](const uint8_t* p) {
        uint64_t v = 0;
        std::memcpy(&v, p, pointerSize);
        return v;
    };
    auto fieldToVA = [&](uint32_t field, bool isRva, uint64_t& out) {
        if (!field) { out = 0; return true; }
        if (!isRva) { out = field; return true; }
        return CheckedAddressAdd(imageBase_, field, out);
    };
    auto readCStringVA = [&](uint64_t va, size_t skip, std::string& out,
                             bool& terminated) {
        out.clear();
        terminated = false;
        size_t avail = 0;
        const uint8_t* p = ptrFromVA(va, avail);
        if (!p || skip > avail) return false;
        p += skip;
        avail -= skip;
        const size_t bounded = std::min(avail, kMaxNameBytes);
        size_t count = 0;
        while (count < bounded && p[count] != 0) ++count;
        terminated = count < bounded;
        if (!terminated) return false;
        out.assign(reinterpret_cast<const char*>(p), count);
        return !out.empty();
    };

    for (size_t index = 0; index < descriptorCount; ++index) {
        const uint8_t* raw = directory + index * 32;
        uint32_t fields[8]{};
        for (size_t i = 0; i < 8; ++i) fields[i] = read32(raw + i * 4);
        bool allZero = true;
        for (uint32_t field : fields) allZero &= field == 0;
        if (allZero) break;

        PeDelayImportDescriptor descriptor;
        const uint64_t descriptorOffset = static_cast<uint64_t>(index) * 32;
        const bool descriptorRvaValid =
            descriptorOffset <= std::numeric_limits<uint32_t>::max() - delayImportRVA_;
        if (descriptorRvaValid)
            descriptor.descriptorRVA = delayImportRVA_ + static_cast<uint32_t>(descriptorOffset);
        descriptor.attributes = fields[0];
        descriptor.fieldsAreRVA = (fields[0] & 1u) != 0;
        descriptor.timestamp = fields[7];

        uint64_t dllNameVA = 0;
        const bool addressesRepresentable =
            fieldToVA(fields[1], descriptor.fieldsAreRVA, dllNameVA) &&
            fieldToVA(fields[2], descriptor.fieldsAreRVA, descriptor.moduleHandleVA) &&
            fieldToVA(fields[3], descriptor.fieldsAreRVA, descriptor.iatVA) &&
            fieldToVA(fields[4], descriptor.fieldsAreRVA, descriptor.importNameTableVA) &&
            fieldToVA(fields[5], descriptor.fieldsAreRVA, descriptor.boundIatVA) &&
            fieldToVA(fields[6], descriptor.fieldsAreRVA, descriptor.unloadIatVA);

        const bool dllValid = dllNameVA &&
            readCStringVA(dllNameVA, 0, descriptor.dll, descriptor.dllNameTerminated);
        size_t intAvail = 0, iatAvail = 0;
        const uint8_t* intTable = descriptor.importNameTableVA
                                ? ptrFromVA(descriptor.importNameTableVA, intAvail) : nullptr;
        const uint8_t* iatTable = descriptor.iatVA
                                ? ptrFromVA(descriptor.iatVA, iatAvail) : nullptr;
        descriptor.descriptorValid = descriptorRvaValid && addressesRepresentable &&
                                     dllValid && intTable && iatTable &&
                                     intAvail >= pointerSize && iatAvail >= pointerSize;

        if (descriptor.descriptorValid) {
            const size_t availableSlots = std::min(intAvail, iatAvail) / pointerSize;
            const size_t boundedSlots = std::min<size_t>({
                availableSlots, kMaxSymbolsPerDescriptor,
                kMaxSymbolsTotal - totalSymbols
            });
            descriptor.symbols.reserve(std::min<size_t>(boundedSlots, 1024));
            for (size_t slot = 0; slot < boundedSlots; ++slot) {
                const uint64_t thunk = readPointer(intTable + slot * pointerSize);
                if (!thunk) {
                    descriptor.symbolsTerminated = true;
                    break;
                }
                uint64_t slotDelta = static_cast<uint64_t>(slot) * pointerSize;
                uint64_t iatSlotVA = 0;
                if (!CheckedAddressAdd(descriptor.iatVA, slotDelta, iatSlotVA)) {
                    descriptor.symbolsTruncated = true;
                    break;
                }

                PeDelayImportSymbol symbol;
                symbol.iatVA = iatSlotVA;
                if (thunk & ordinalMask) {
                    symbol.byOrdinal = true;
                    symbol.ordinal = static_cast<uint16_t>(thunk & 0xFFFFu);
                    char ordinalName[24]{};
                    std::snprintf(ordinalName, sizeof(ordinalName), "#%u",
                                  static_cast<unsigned>(symbol.ordinal));
                    symbol.name = ordinalName;
                } else {
                    uint64_t importByNameVA = thunk;
                    if (descriptor.fieldsAreRVA &&
                        !CheckedAddressAdd(imageBase_, thunk, importByNameVA)) {
                        descriptor.symbolsTruncated = true;
                        break;
                    }
                    bool nameTerminated = false;
                    if (!readCStringVA(importByNameVA, 2, symbol.name, nameTerminated)) {
                        descriptor.symbolsTruncated = true;
                        break;
                    }
                }

                Import normalized;
                normalized.iatVA = symbol.iatVA;
                normalized.dll = descriptor.dll;
                normalized.name = symbol.name;
                normalized.delayed = true;
                imports_.push_back(std::move(normalized));
                descriptor.symbols.push_back(std::move(symbol));
                ++totalSymbols;
            }
            if (!descriptor.symbolsTerminated &&
                (boundedSlots == availableSlots || boundedSlots == kMaxSymbolsPerDescriptor ||
                 totalSymbols == kMaxSymbolsTotal))
                descriptor.symbolsTruncated = true;
        }
        delayImports_.push_back(std::move(descriptor));
        if (totalSymbols == kMaxSymbolsTotal) break;
    }
}

// IMAGE_DEBUG_DIRECTORY array with bounded CodeView/RSDS decoding. Some linkers
// leave only PointerToRawData usable in an on-disk file, so the payload resolver
// accepts either an exactly-backed RVA or an exactly-backed raw file span. A
// mapped process image deliberately uses the RVA representation only.
void PeFormatParser::parseDebugDirectory() {
    peDebugEntries_.clear();
    if (!debugRVA_ || debugSize_ < 28) return;

    constexpr size_t kMaxEntries = 4096;
    constexpr size_t kMaxPdbPathBytes = 4096;
    size_t directoryAvail = 0;
    const uint8_t* directory = ptrFromRVA(debugRVA_, directoryAvail);
    if (!directory) return;
    const size_t count = std::min<size_t>({
        static_cast<size_t>(debugSize_ / 28), directoryAvail / 28, kMaxEntries
    });

    auto read16 = [](const uint8_t* p) {
        uint16_t v = 0; std::memcpy(&v, p, sizeof(v)); return v;
    };
    auto read32 = [](const uint8_t* p) {
        uint32_t v = 0; std::memcpy(&v, p, sizeof(v)); return v;
    };
    auto formatGuid = [](const std::array<uint8_t, 16>& g) {
        const uint32_t d1 = static_cast<uint32_t>(g[0]) |
                            (static_cast<uint32_t>(g[1]) << 8) |
                            (static_cast<uint32_t>(g[2]) << 16) |
                            (static_cast<uint32_t>(g[3]) << 24);
        const uint16_t d2 = static_cast<uint16_t>(g[4] | (g[5] << 8));
        const uint16_t d3 = static_cast<uint16_t>(g[6] | (g[7] << 8));
        char text[37]{};
        std::snprintf(text, sizeof(text),
                      "%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
                      static_cast<unsigned>(d1), static_cast<unsigned>(d2),
                      static_cast<unsigned>(d3), static_cast<unsigned>(g[8]),
                      static_cast<unsigned>(g[9]), static_cast<unsigned>(g[10]),
                      static_cast<unsigned>(g[11]), static_cast<unsigned>(g[12]),
                      static_cast<unsigned>(g[13]), static_cast<unsigned>(g[14]),
                      static_cast<unsigned>(g[15]));
        return std::string(text);
    };

    peDebugEntries_.reserve(count);
    for (size_t index = 0; index < count; ++index) {
        const uint8_t* raw = directory + index * 28;
        PeDebugEntry entry;
        entry.characteristics = read32(raw + 0);
        entry.timestamp = read32(raw + 4);
        entry.majorVersion = read16(raw + 8);
        entry.minorVersion = read16(raw + 10);
        entry.type = read32(raw + 12);
        entry.dataSize = read32(raw + 16);
        entry.dataRVA = read32(raw + 20);
        entry.dataFileOffset = read32(raw + 24);

        if (entry.dataSize != 0 && entry.dataFileOffset != 0 &&
            entry.dataFileOffset <= data_.size() &&
            entry.dataSize <= data_.size() - entry.dataFileOffset)
            entry.payloadFileOffsetValid = true;

        const uint8_t* payload = nullptr;
        size_t payloadAvail = 0;
        if (entry.dataRVA) {
            const uint8_t* mapped = ptrFromRVA(entry.dataRVA, payloadAvail);
            if (mapped && entry.dataSize <= payloadAvail) payload = mapped;
        }
        if (!payload && !mappedImage_ && entry.payloadFileOffsetValid) {
            payload = data_.data() + entry.dataFileOffset;
            payloadAvail = entry.dataSize;
        }
        entry.payloadAvailable = payload != nullptr;

        if (entry.type == 2 && payload && entry.dataSize >= 24 &&
            std::memcmp(payload, "RSDS", 4) == 0) {
            entry.codeViewRsds = true;
            std::memcpy(entry.codeViewGuidBytes.data(), payload + 4, 16);
            entry.codeViewGuid = formatGuid(entry.codeViewGuidBytes);
            entry.codeViewAge = read32(payload + 20);

            const size_t declaredPathBytes = static_cast<size_t>(entry.dataSize) - 24;
            const size_t scanned = std::min(declaredPathBytes, kMaxPdbPathBytes);
            const uint8_t* path = payload + 24;
            size_t length = 0;
            while (length < scanned && path[length] != 0) ++length;
            entry.pdbPathTerminated = length < scanned;
            // When a hostile oversized path has no terminator inside the cap,
            // expose no misleading partial pathname. A completely bounded
            // unterminated record is retained verbatim and flagged as such.
            if (entry.pdbPathTerminated || declaredPathBytes <= kMaxPdbPathBytes)
                entry.pdbPath.assign(reinterpret_cast<const char*>(path), length);
        }
        peDebugEntries_.push_back(std::move(entry));
    }
}

// IMAGE_TLS_DIRECTORY32/64. Pointer members are image VAs in both formats.
void PeFormatParser::parseTlsDirectory() {
    peTls_ = {};
    if (!tlsRVA_) return;
    peTls_.present = true;
    peTls_.directoryRVA = tlsRVA_;
    peTls_.directorySize = tlsSize_;

    const size_t required = is64_ ? 40u : 24u;
    size_t avail = 0;
    const uint8_t* raw = ptrFromRVA(tlsRVA_, avail);
    if (!raw || tlsSize_ < required || avail < required) return;
    peTls_.directoryValid = true;

    auto readPointer = [&](size_t offset) {
        uint64_t value = 0;
        std::memcpy(&value, raw + offset, is64_ ? 8u : 4u);
        return value;
    };
    const size_t pointerSize = is64_ ? 8u : 4u;
    peTls_.rawDataStartVA = readPointer(0);
    peTls_.rawDataEndVA = readPointer(pointerSize);
    peTls_.indexVA = readPointer(pointerSize * 2);
    peTls_.callbackTableVA = readPointer(pointerSize * 3);
    std::memcpy(&peTls_.zeroFillSize, raw + pointerSize * 4, 4);
    std::memcpy(&peTls_.characteristics, raw + pointerSize * 4 + 4, 4);
    peTls_.rawDataRangeValid = peTls_.rawDataEndVA >= peTls_.rawDataStartVA &&
                              (peTls_.rawDataStartVA != 0 || peTls_.rawDataEndVA == 0);

    if (!peTls_.callbackTableVA) return;
    constexpr size_t kMaxCallbacks = 4096;
    size_t tableAvail = 0;
    const uint8_t* table = ptrFromVA(peTls_.callbackTableVA, tableAvail);
    if (!table || tableAvail < pointerSize) return;
    peTls_.callbackTableMapped = true;
    const size_t availableSlots = tableAvail / pointerSize;
    const size_t boundedSlots = std::min(availableSlots, kMaxCallbacks);
    peTls_.callbacks.reserve(std::min<size_t>(boundedSlots, 64));
    for (size_t index = 0; index < boundedSlots; ++index) {
        uint64_t callback = 0;
        std::memcpy(&callback, table + index * pointerSize, pointerSize);
        if (!callback) {
            peTls_.callbacksTerminated = true;
            break;
        }
        size_t callbackAvail = 0;
        if (!ptrFromVA(callback, callbackAvail) || callbackAvail == 0) {
            peTls_.callbacksTruncated = true;
            break;
        }
        peTls_.callbacks.push_back(callback);
    }
    if (!peTls_.callbacksTerminated && boundedSlots == availableSlots)
        peTls_.callbacksTruncated = true;
    if (!peTls_.callbacksTerminated && boundedSlots == kMaxCallbacks)
        peTls_.callbacksTruncated = true;
}

// Parse only the security-relevant, stable prefix of the 32/64-bit load-config
// structure. `Size` is authoritative: bytes beyond the smaller of Size,
// directory size, and the actual mapped span are never borrowed from a section.
void PeFormatParser::parseLoadConfig() {
    peLoadConfig_ = {};
    if (!loadConfigRVA_) return;
    peLoadConfig_.present = true;
    peLoadConfig_.directoryRVA = loadConfigRVA_;
    peLoadConfig_.directorySize = loadConfigSize_;

    size_t avail = 0;
    const uint8_t* raw = ptrFromRVA(loadConfigRVA_, avail);
    if (!raw || loadConfigSize_ < 4 || avail < 4) return;
    std::memcpy(&peLoadConfig_.declaredSize, raw, 4);
    const size_t effective = std::min<size_t>({
        peLoadConfig_.declaredSize, loadConfigSize_, avail
    });
    if (effective < 12) return;
    peLoadConfig_.headerValid = true;
    std::memcpy(&peLoadConfig_.timestamp, raw + 4, 4);
    std::memcpy(&peLoadConfig_.majorVersion, raw + 8, 2);
    std::memcpy(&peLoadConfig_.minorVersion, raw + 10, 2);

    auto has = [&](size_t offset, size_t size) {
        return offset <= effective && size <= effective - offset;
    };
    auto read16 = [&](size_t offset) {
        uint16_t value = 0; if (has(offset, 2)) std::memcpy(&value, raw + offset, 2); return value;
    };
    auto read32 = [&](size_t offset) {
        uint32_t value = 0; if (has(offset, 4)) std::memcpy(&value, raw + offset, 4); return value;
    };
    auto readPointer = [&](size_t offset) {
        uint64_t value = 0;
        const size_t pointerSize = is64_ ? 8u : 4u;
        if (has(offset, pointerSize)) std::memcpy(&value, raw + offset, pointerSize);
        return value;
    };
    auto isMappedVA = [&](uint64_t va) {
        size_t mappedAvail = 0;
        return va != 0 && ptrFromVA(va, mappedAvail) != nullptr && mappedAvail != 0;
    };

    const size_t dependentFlagsOffset = is64_ ? 78u : 54u;
    if (has(dependentFlagsOffset, 2)) {
        peLoadConfig_.dependentLoadFlagsPresent = true;
        peLoadConfig_.dependentLoadFlags = read16(dependentFlagsOffset);
    }

    const size_t securityCookieOffset = is64_ ? 88u : 60u;
    const size_t seHandlerTableOffset = is64_ ? 96u : 64u;
    const size_t seHandlerCountOffset = is64_ ? 104u : 68u;
    const size_t guardCheckOffset = is64_ ? 112u : 72u;
    const size_t guardDispatchOffset = is64_ ? 120u : 76u;
    const size_t guardTableOffset = is64_ ? 128u : 80u;
    const size_t guardCountOffset = is64_ ? 136u : 84u;
    const size_t guardFlagsOffset = is64_ ? 144u : 88u;
    const size_t pointerSize = is64_ ? 8u : 4u;

    if (has(securityCookieOffset, pointerSize)) {
        peLoadConfig_.securityCookiePresent = true;
        peLoadConfig_.securityCookieVA = readPointer(securityCookieOffset);
        peLoadConfig_.securityCookieMapped = isMappedVA(peLoadConfig_.securityCookieVA);
    }
    if (has(seHandlerTableOffset, pointerSize) && has(seHandlerCountOffset, pointerSize)) {
        peLoadConfig_.seHandlerTablePresent = true;
        peLoadConfig_.seHandlerTableVA = readPointer(seHandlerTableOffset);
        peLoadConfig_.seHandlerCount = readPointer(seHandlerCountOffset);
        peLoadConfig_.seHandlerTableMapped = isMappedVA(peLoadConfig_.seHandlerTableVA);
    }
    if (has(guardCheckOffset, pointerSize)) {
        peLoadConfig_.guardCfCheckPresent = true;
        peLoadConfig_.guardCfCheckFunctionVA = readPointer(guardCheckOffset);
        peLoadConfig_.guardCfCheckMapped = isMappedVA(peLoadConfig_.guardCfCheckFunctionVA);
    }
    if (has(guardDispatchOffset, pointerSize)) {
        peLoadConfig_.guardCfDispatchPresent = true;
        peLoadConfig_.guardCfDispatchFunctionVA = readPointer(guardDispatchOffset);
        peLoadConfig_.guardCfDispatchMapped = isMappedVA(peLoadConfig_.guardCfDispatchFunctionVA);
    }
    if (has(guardTableOffset, pointerSize) && has(guardCountOffset, pointerSize)) {
        peLoadConfig_.guardCfTablePresent = true;
        peLoadConfig_.guardCfFunctionTableVA = readPointer(guardTableOffset);
        peLoadConfig_.guardCfFunctionCount = readPointer(guardCountOffset);
        peLoadConfig_.guardCfTableMapped = isMappedVA(peLoadConfig_.guardCfFunctionTableVA);
    }
    if (has(guardFlagsOffset, 4)) {
        peLoadConfig_.guardFlagsPresent = true;
        peLoadConfig_.guardFlags = read32(guardFlagsOffset);
    }
}

// x64 IMAGE_RUNTIME_FUNCTION_ENTRY + UNWIND_INFO. The exception directory and
// every secondary unwind/handler/chain read are independently mapped and
// bounded. A global raw-code-slot budget prevents a maximal hostile .pdata
// table from turning 255-byte declarations into unbounded retained vectors.
void PeFormatParser::parseRuntimeFunctions() {
    runtimeFunctions_.clear();
    if (!exceptRVA_ || exceptSize_ < 12 || format_ != BinFormat::PE32Plus ||
        machine_ != MachineArch::X64)
        return;

    constexpr size_t kMaxRuntimeFunctions = 200000;
    constexpr size_t kMaxRetainedCodeSlots = 1000000;
    size_t directoryAvail = 0;
    const uint8_t* directory = ptrFromRVA(exceptRVA_, directoryAvail);
    if (!directory) return;
    const size_t count = std::min<size_t>({
        static_cast<size_t>(exceptSize_ / 12), directoryAvail / 12,
        kMaxRuntimeFunctions
    });
    runtimeFunctions_.reserve(std::min<size_t>(count, 4096));
    size_t retainedSlots = 0;

    auto read32 = [](const uint8_t* p) {
        uint32_t value = 0; std::memcpy(&value, p, 4); return value;
    };
    auto setChain = [&](PeRuntimeFunction& function, const uint8_t* raw) {
        function.chainedInfoPresent = true;
        function.chainedBeginRVA = read32(raw);
        function.chainedEndRVA = read32(raw + 4);
        function.chainedUnwindDataRVA = read32(raw + 8);
        function.chainedInfoValid = function.chainedBeginRVA != 0 &&
                                    function.chainedEndRVA > function.chainedBeginRVA;
    };

    for (size_t index = 0; index < count; ++index) {
        const uint8_t* raw = directory + index * 12;
        PeRuntimeFunction function;
        function.beginRVA = read32(raw);
        function.endRVA = read32(raw + 4);
        function.unwindDataRVA = read32(raw + 8);
        function.rangeValid = function.beginRVA != 0 && function.endRVA > function.beginRVA &&
            CheckedAddressAdd(imageBase_, function.beginRVA, function.beginVA) &&
            CheckedAddressAdd(imageBase_, function.endRVA, function.endVA);
        function.indirectEntry = (function.unwindDataRVA & 1u) != 0;

        if (function.indirectEntry) {
            function.chainedInfoPresent = true;
            size_t chainAvail = 0;
            if (const uint8_t* chain = ptrFromRVA(function.unwindDataRVA & ~1u, chainAvail);
                chain && chainAvail >= 12)
                setChain(function, chain);
            runtimeFunctions_.push_back(std::move(function));
            continue;
        }

        size_t unwindAvail = 0;
        const uint8_t* unwind = function.unwindDataRVA
                              ? ptrFromRVA(function.unwindDataRVA, unwindAvail) : nullptr;
        if (!unwind || unwindAvail < 4) {
            runtimeFunctions_.push_back(std::move(function));
            continue;
        }
        function.unwindVersion = unwind[0] & 0x7u;
        function.unwindFlags = unwind[0] >> 3;
        function.prologSize = unwind[1];
        function.unwindCodeCount = unwind[2];
        function.frameRegister = unwind[3] & 0x0Fu;
        function.frameOffset = unwind[3] >> 4;

        const size_t codeBytes = static_cast<size_t>(function.unwindCodeCount) * 2;
        const bool codeSpanValid = codeBytes <= unwindAvail - 4;
        function.unwindInfoValid = codeSpanValid;
        if (codeSpanValid) {
            const size_t retain = std::min<size_t>(function.unwindCodeCount,
                                                   kMaxRetainedCodeSlots - retainedSlots);
            function.unwindCodeSlots.resize(retain);
            if (retain)
                std::memcpy(function.unwindCodeSlots.data(), unwind + 4, retain * 2);
            retainedSlots += retain;
            function.unwindCodesComplete = retain == function.unwindCodeCount;

            const size_t paddedSlots = (static_cast<size_t>(function.unwindCodeCount) + 1u) & ~size_t{1};
            const size_t tailOffset = 4 + paddedSlots * 2;
            if ((function.unwindFlags & 0x4u) != 0) {
                function.chainedInfoPresent = true;
                if (tailOffset <= unwindAvail && 12 <= unwindAvail - tailOffset)
                    setChain(function, unwind + tailOffset);
            } else if ((function.unwindFlags & 0x3u) != 0) {
                function.exceptionHandlerPresent = true;
                if (tailOffset <= unwindAvail && 4 <= unwindAvail - tailOffset) {
                    function.exceptionHandlerRVA = read32(unwind + tailOffset);
                    if (CheckedAddressAdd(imageBase_, function.exceptionHandlerRVA,
                                          function.exceptionHandlerVA)) {
                        size_t handlerAvail = 0;
                        function.exceptionHandlerMapped = function.exceptionHandlerRVA != 0 &&
                            ptrFromRVA(function.exceptionHandlerRVA, handlerAvail) != nullptr &&
                            handlerAvail != 0;
                    }
                }
            }
        }
        runtimeFunctions_.push_back(std::move(function));
    }
}

// IMAGE_BASE_RELOCATION blocks -> (VA, type) pairs.
void PeFormatParser::parseRelocs() {
    if (!relocRVA_) return;
    for (uint32_t off = 0;
         off <= relocSize_ && relocSize_ - off >= 8 && relocs_.size() < 200000; ) {
        size_t av = 0;
        const uint8_t* b = ptrFromRVA((uint64_t)relocRVA_ + off, av);
        if (!b || av < 8) break;
        uint32_t pageRVA, blockSize;
        std::memcpy(&pageRVA, b, 4); std::memcpy(&blockSize, b + 4, 4);
        const uint32_t remaining = relocSize_ - off;
        if (blockSize < 8 || blockSize > remaining || blockSize > av) break;
        uint32_t entries = (blockSize - 8) / 2;
        for (uint32_t e = 0; e < entries; ++e) {
            uint16_t v; std::memcpy(&v, b + 8 + e * 2, 2);
            int type = v >> 12;
            // A dangling HIGHADJ row is malformed and must not publish a mask
            // without its required adjustment slot.
            if (type == 4 && e + 1 >= entries) break;
            if (type != 0) {                       // skip ABSOLUTE padding
                uint64_t relocRVA = 0, relocVA = 0;
                if (CheckedAddressAdd(pageRVA, v & 0xFFFu, relocRVA) &&
                    CheckedAddressAdd(imageBase_, relocRVA, relocVA))
                    relocs_.emplace_back(relocVA, type);
            }
            // IMAGE_REL_BASED_HIGHADJ occupies two 16-bit slots. The second
            // slot is a signed adjustment value, not another relocation row.
            if (type == 4) ++e;
        }
        off += blockSize;
    }
}

} // namespace

ParsedBinaryImage ParsePeImage(const std::vector<uint8_t>& bytes, bool mapped, uint64_t base) {
    return PeFormatParser(bytes, mapped, base).run();
}

bool IsPeSafeForDbgHelp(
    uint64_t fileSize,
    const std::function<bool(uint64_t offset, void* dst, size_t len)>& readBytes) {
    if (!readBytes || fileSize < 0x40) return true;
    auto hasRange = [&](uint64_t off, uint64_t len) noexcept -> bool {
        return off <= fileSize && len <= fileSize - off;
    };
    auto readU16 = [&](uint64_t off, uint16_t& out) -> bool {
        uint8_t b[2]{};
        if (!hasRange(off, 2) || !readBytes(off, b, 2)) return false;
        out = static_cast<uint16_t>(b[0]) | (static_cast<uint16_t>(b[1]) << 8);
        return true;
    };
    auto readU32 = [&](uint64_t off, uint32_t& out) -> bool {
        uint8_t b[4]{};
        if (!hasRange(off, 4) || !readBytes(off, b, 4)) return false;
        out = static_cast<uint32_t>(b[0]) |
              (static_cast<uint32_t>(b[1]) << 8) |
              (static_cast<uint32_t>(b[2]) << 16) |
              (static_cast<uint32_t>(b[3]) << 24);
        return true;
    };

    uint8_t mz[2]{};
    if (!readBytes(0, mz, 2)) return false;
    if (mz[0] != 'M' || mz[1] != 'Z') return true; // non-PE file

    uint32_t peOff = 0;
    if (!readU32(0x3C, peOff)) return false;
    if (!hasRange(peOff, 24)) return true; // DOS-only / non-PE stub
    uint8_t sig[4]{};
    if (!readBytes(peOff, sig, 4)) return false;
    if (sig[0] != 'P' || sig[1] != 'E' || sig[2] != 0 || sig[3] != 0)
        return true; // NE/LE/LX or raw MZ, not PE

    uint16_t numSections = 0, optSize = 0;
    uint32_t symTabOff = 0, numSyms = 0;
    if (!readU16(peOff + 6, numSections) ||
        !readU32(peOff + 12, symTabOff) ||
        !readU32(peOff + 16, numSyms) ||
        !readU16(peOff + 20, optSize))
        return false;
    if (numSections > 96 || optSize < 24) return false;

    const uint64_t optOff = static_cast<uint64_t>(peOff) + 24u;
    const uint64_t secTableOff = optOff + optSize;
    if (!hasRange(secTableOff, static_cast<uint64_t>(numSections) * 40u))
        return false;

    uint16_t magic = 0;
    if (!readU16(optOff, magic)) return false;
    if (magic != 0x10Bu && magic != 0x20Bu) return false;
    const bool is64 = (magic == 0x20Bu);
    const uint64_t minOptForDirs = is64 ? 112u : 96u;
    if (optSize < minOptForDirs) return false;

    // 1. Validate COFF symbol table and trailing 4-byte string-table size when present.
    if (symTabOff != 0 || numSyms != 0) {
        if (symTabOff == 0) return false;
        const uint64_t symBytes = static_cast<uint64_t>(numSyms) * 18u;
        if (!hasRange(symTabOff, symBytes) || !hasRange(symTabOff + symBytes, 4))
            return false;
        uint32_t strTabSize = 0;
        if (!readU32(symTabOff + symBytes, strTabSize) || strTabSize < 4 ||
            !hasRange(symTabOff + symBytes, strTabSize))
            return false;
    }

    struct RawSec {
        uint32_t vaddr = 0;
        uint32_t vsize = 0;
        uint32_t rawSize = 0;
        uint32_t rawPtr = 0;
    };
    std::vector<RawSec> secs(numSections);
    for (uint16_t i = 0; i < numSections; ++i) {
        const uint64_t sh = secTableOff + static_cast<uint64_t>(i) * 40u;
        if (!readU32(sh + 8, secs[i].vsize) ||
            !readU32(sh + 12, secs[i].vaddr) ||
            !readU32(sh + 16, secs[i].rawSize) ||
            !readU32(sh + 20, secs[i].rawPtr))
            return false;
        // A section claiming non-zero raw data outside the on-disk file will fault
        // when DbgHelp memory-maps the image from disk with size=0.
        if (secs[i].rawSize != 0 && secs[i].rawPtr != 0 &&
            !hasRange(secs[i].rawPtr, secs[i].rawSize))
            return false;
    }

    uint32_t sizeOfHeaders = 0;
    if (!readU32(optOff + 60u, sizeOfHeaders)) return false;

    auto rvaToRawSpan = [&](uint32_t rva, uint64_t len, uint64_t& rawOut) -> bool {
        if (rva == 0) return false;
        for (const RawSec& s : secs) {
            const uint64_t vspan = std::max<uint64_t>(s.vsize, s.rawSize);
            if (vspan == 0) continue;
            if (rva >= s.vaddr && static_cast<uint64_t>(rva) - s.vaddr < vspan) {
                const uint64_t delta = static_cast<uint64_t>(rva) - s.vaddr;
                if (s.rawPtr == 0 || delta >= s.rawSize || len > s.rawSize - delta)
                    return false;
                const uint64_t fileOff = static_cast<uint64_t>(s.rawPtr) + delta;
                if (!hasRange(fileOff, len)) return false;
                rawOut = fileOff;
                return true;
            }
        }
        if (rva < sizeOfHeaders && len <= sizeOfHeaders - rva && hasRange(rva, len)) {
            rawOut = rva;
            return true;
        }
        return false;
    };

    uint32_t numRvaAndSizes = 0;
    if (!readU32(optOff + (is64 ? 108u : 92u), numRvaAndSizes)) return false;
    const uint64_t dirBase = optOff + minOptForDirs;
    const uint64_t availDirs = (optSize - minOptForDirs) / 8u;
    const uint64_t dirCount = std::min<uint64_t>(std::min<uint64_t>(numRvaAndSizes, availDirs), 16u);
    auto readDir = [&](uint32_t idx, uint32_t& rva, uint32_t& sz) -> bool {
        rva = 0; sz = 0;
        if (idx >= dirCount) return true;
        return readU32(dirBase + idx * 8u, rva) && readU32(dirBase + idx * 8u + 4u, sz);
    };

    // 2. Validate IMAGE_DIRECTORY_ENTRY_EXPORT (0) when present.
    uint32_t expRva = 0, expSize = 0;
    if (!readDir(0, expRva, expSize)) return false;
    if (expRva != 0 && expSize != 0) {
        uint64_t expRaw = 0;
        if (expSize < 40u || !rvaToRawSpan(expRva, 40u, expRaw)) return false;
        uint32_t numFuncs = 0, numNames = 0, funcsRva = 0, namesRva = 0, ordsRva = 0;
        if (!readU32(expRaw + 20u, numFuncs) ||
            !readU32(expRaw + 24u, numNames) ||
            !readU32(expRaw + 28u, funcsRva) ||
            !readU32(expRaw + 32u, namesRva) ||
            !readU32(expRaw + 36u, ordsRva))
            return false;
        if (numFuncs > 262144u || numNames > 262144u) return false;
        uint64_t tmpRaw = 0;
        if (numFuncs > 0 && (funcsRva == 0 || !rvaToRawSpan(funcsRva, static_cast<uint64_t>(numFuncs) * 4u, tmpRaw)))
            return false;
        if (numNames > 0) {
            if (namesRva == 0 || ordsRva == 0) return false;
            if (!rvaToRawSpan(namesRva, static_cast<uint64_t>(numNames) * 4u, tmpRaw)) return false;
            if (!rvaToRawSpan(ordsRva, static_cast<uint64_t>(numNames) * 2u, tmpRaw)) return false;
        }
    }

    // 3. Validate IMAGE_DIRECTORY_ENTRY_EXCEPTION (3, .pdata) raw backing when present on x64.
    uint32_t excRva = 0, excSize = 0;
    if (!readDir(3, excRva, excSize)) return false;
    if (is64 && excRva != 0 && excSize >= 12u) {
        uint64_t excRaw = 0;
        const uint64_t checkBytes = std::min<uint64_t>(excSize, 12u);
        if (!rvaToRawSpan(excRva, checkBytes, excRaw)) return false;
    }

    // 4. Validate IMAGE_DIRECTORY_ENTRY_DEBUG (6) and every IMAGE_DEBUG_DIRECTORY entry.
    uint32_t dbgRva = 0, dbgSize = 0;
    if (!readDir(6, dbgRva, dbgSize)) return false;
    if (dbgRva != 0 || dbgSize != 0) {
        if (dbgRva == 0 || dbgSize < 28u || (dbgSize % 28u) != 0 || dbgSize > 64u * 28u)
            return false;
        uint64_t dbgRaw = 0;
        if (!rvaToRawSpan(dbgRva, dbgSize, dbgRaw)) return false;
        const uint32_t entryCount = dbgSize / 28u;
        for (uint32_t i = 0; i < entryCount; ++i) {
            const uint64_t eOff = dbgRaw + static_cast<uint64_t>(i) * 28u;
            uint32_t dbgType = 0, sizeOfData = 0, addrOfRaw = 0, ptrToRaw = 0;
            if (!readU32(eOff + 12u, dbgType) ||
                !readU32(eOff + 16u, sizeOfData) ||
                !readU32(eOff + 20u, addrOfRaw) ||
                !readU32(eOff + 24u, ptrToRaw))
                return false;
            if (sizeOfData == 0) continue;
            if (sizeOfData > fileSize || sizeOfData > 64u * 1024u * 1024u) return false;
            if (ptrToRaw == 0 || !hasRange(ptrToRaw, sizeOfData)) return false;
            if (addrOfRaw != 0) {
                uint64_t mappedRaw = 0;
                // Section repacking during unpacking shifts raw offsets without
                // updating IMAGE_DEBUG_DIRECTORY.PointerToRawData, causing
                // PointerToRawData and AddressOfRawData to disagree.
                if (!rvaToRawSpan(addrOfRaw, sizeOfData, mappedRaw) || mappedRaw != ptrToRaw)
                    return false;
            }
            if (dbgType == 2u) { // IMAGE_DEBUG_TYPE_CODEVIEW
                if (sizeOfData < 16u || sizeOfData > 16384u) return false;
                std::vector<uint8_t> cv(sizeOfData);
                if (!readBytes(ptrToRaw, cv.data(), cv.size())) return false;
                if (std::memcmp(cv.data(), "RSDS", 4) == 0) {
                    if (sizeOfData < 25u) return false;
                    if (std::memchr(cv.data() + 24, 0, sizeOfData - 24) == nullptr)
                        return false;
                } else if (std::memcmp(cv.data(), "NB10", 4) == 0) {
                    if (sizeOfData < 17u) return false;
                    if (std::memchr(cv.data() + 16, 0, sizeOfData - 16) == nullptr)
                        return false;
                }
            }
        }
    }

    return true;
}

bool IsPeSafeForDbgHelp(const uint8_t* data, size_t size) {
    if (!data && size != 0) return false;
    return IsPeSafeForDbgHelp(
        static_cast<uint64_t>(size),
        [data, size](uint64_t offset, void* dst, size_t len) -> bool {
            if (offset > size || len > size - offset) return false;
            if (len != 0) std::memcpy(dst, data + static_cast<size_t>(offset), len);
            return true;
        });
}

} // namespace ds
