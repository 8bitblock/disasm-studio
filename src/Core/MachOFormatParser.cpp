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
class MachOFormatParser final : private detail::BinaryFormatBuilder {
public:
    MachOFormatParser(const std::vector<uint8_t>& bytes) : BinaryFormatBuilder(bytes) {  }
    ParsedBinaryImage run() { return finish(parse(), BinaryLoadError::MalformedMachO); }
private:
    bool parse();

};

using detail::rd;
using detail::rdOrder;

// ------------------------------------------------------------------ Mach-O --
// Thin and universal Mach-O (32/64, either byte order). Like ELF, imageBase_
// stays zero and sections carry absolute VM addresses. All link-edit walks are
// capped and remain inside the selected slice; section raw offsets are rebased
// to the outer file so the existing VA<->offset helpers also work for fat files.
bool MachOFormatParser::parse() {
    constexpr size_t   kMaxFatSlices = 256;
    constexpr uint32_t kMaxLoadCommands = 4096;
    constexpr size_t   kMaxSections = 65536;
    constexpr uint64_t kMaxSymbolEntries = 262144;
    constexpr size_t   kMaxStoredSymbols = 65536;
    constexpr size_t   kMaxString = 4096;
    constexpr size_t   kMaxStoredStringBytes = 8u * 1024u * 1024u;
    constexpr size_t   kMaxBindings = 65536;
    constexpr uint64_t kMaxBindOperations = 1u << 20;
    constexpr size_t   kMaxTrieNodes = 65536;
    constexpr size_t   kMaxTrieDepth = 256;
    constexpr size_t   kMaxTrieExports = 65536;
    constexpr size_t   kMaxFunctionStarts = 1u << 20;
    constexpr size_t   kMaxInitializers = 65536;

    constexpr uint32_t LC_SEGMENT = 0x01;
    constexpr uint32_t LC_SYMTAB = 0x02;
    constexpr uint32_t LC_LOAD_DYLIB = 0x0c;
    constexpr uint32_t LC_ROUTINES = 0x11;
    constexpr uint32_t LC_SEGMENT_64 = 0x19;
    constexpr uint32_t LC_ROUTINES_64 = 0x1a;
    constexpr uint32_t LC_LAZY_LOAD_DYLIB = 0x20;
    constexpr uint32_t LC_LOAD_WEAK_DYLIB = 0x80000018u;
    constexpr uint32_t LC_REEXPORT_DYLIB = 0x8000001fu;
    constexpr uint32_t LC_DYLD_INFO = 0x22;
    constexpr uint32_t LC_DYLD_INFO_ONLY = 0x80000022u;
    constexpr uint32_t LC_LOAD_UPWARD_DYLIB = 0x80000023u;
    constexpr uint32_t LC_FUNCTION_STARTS = 0x26;
    constexpr uint32_t LC_MAIN = 0x80000028u;
    constexpr uint32_t LC_DYLD_EXPORTS_TRIE = 0x80000033u;

    if (data_.size() < 8) return false;
    machO_ = {};

    auto inFile = [&](uint64_t off, uint64_t size) {
        return off <= data_.size() && size <= static_cast<uint64_t>(data_.size()) - off;
    };
    auto u16 = [&](uint64_t off, bool big) -> uint16_t {
        if (!inFile(off, 2)) return 0;
        const uint8_t* p = data_.data() + static_cast<size_t>(off);
        return big ? static_cast<uint16_t>((uint16_t(p[0]) << 8) | p[1])
                   : static_cast<uint16_t>((uint16_t(p[1]) << 8) | p[0]);
    };
    auto u32 = [&](uint64_t off, bool big) -> uint32_t {
        if (!inFile(off, 4)) return 0;
        const uint8_t* p = data_.data() + static_cast<size_t>(off);
        if (big) return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) |
                        (uint32_t(p[2]) << 8) | uint32_t(p[3]);
        return (uint32_t(p[3]) << 24) | (uint32_t(p[2]) << 16) |
               (uint32_t(p[1]) << 8) | uint32_t(p[0]);
    };
    auto u64 = [&](uint64_t off, bool big) -> uint64_t {
        if (!inFile(off, 8)) return 0;
        if (big) return (uint64_t(u32(off, true)) << 32) | u32(off + 4, true);
        return (uint64_t(u32(off + 4, false)) << 32) | u32(off, false);
    };
    auto thinMagic = [&](uint32_t raw, bool& out64, bool& outBig) {
        switch (raw) {
            case 0xFEEDFACEu: out64 = false; outBig = false; return true;
            case 0xFEEDFACFu: out64 = true;  outBig = false; return true;
            case 0xCEFAEDFEu: out64 = false; outBig = true;  return true;
            case 0xCFFAEDFEu: out64 = true;  outBig = true;  return true;
            default: return false;
        }
    };
    auto machineForCpu = [](uint32_t cpu) {
        switch (cpu) {
            case 0x00000007u: return MachineArch::X86;
            case 0x01000007u: return MachineArch::X64;
            case 0x0000000cu: return MachineArch::ARM;
            case 0x0100000cu: return MachineArch::ARM64;
            case 0x00000012u: return MachineArch::PPC;
            case 0x01000012u: return MachineArch::PPC64;
            default: return MachineArch::Unknown;
        }
    };
    auto cpuRank = [](uint32_t cpu) {
        switch (cpu) {
            case 0x01000007u: return 0; // fixed, host-independent preference
            case 0x0100000cu: return 1;
            case 0x00000007u: return 2;
            case 0x0000000cu: return 3;
            case 0x01000012u: return 4;
            case 0x00000012u: return 5;
            default: return 100;
        }
    };
    auto cpuWidthMatches = [](uint32_t cpu, bool is64) {
        const bool cpu64 = (cpu & 0x01000000u) != 0;
        return cpu64 == is64;
    };

    const uint32_t outerMagic = rd<uint32_t>(data_, 0);
    bool selected64 = false, selectedBig = false;
    uint64_t sliceBase = 0, sliceSize = data_.size();
    uint32_t selectedCpu = 0, selectedSubtype = 0;
    const bool fat = outerMagic == 0xBEBAFECAu || outerMagic == 0xBFBAFECAu ||
                     outerMagic == 0xCAFEBABEu || outerMagic == 0xCAFEBABFu;

    if (fat) {
        const bool fatBig = outerMagic == 0xBEBAFECAu || outerMagic == 0xBFBAFECAu;
        const bool fat64 = outerMagic == 0xBFBAFECAu || outerMagic == 0xCAFEBABFu;
        machO_.universal = true;
        machO_.fat64 = fat64;
        machO_.containerBigEndian = fatBig;
        const uint32_t declared = u32(4, fatBig);
        if (!declared) return false;
        const uint64_t stride = fat64 ? 32u : 20u;
        const uint32_t inspect = static_cast<uint32_t>(std::min<size_t>(declared, kMaxFatSlices));
        if (declared > kMaxFatSlices) machO_.slicesTruncated = true;
        int bestRank = 100;
        int32_t best = -1;
        for (uint32_t i = 0; i < inspect; ++i) {
            const uint64_t row = 8u + uint64_t(i) * stride;
            if (!inFile(row, stride)) { machO_.slicesTruncated = true; break; }
            MachOSlice slice;
            slice.cpuType = u32(row, fatBig);
            slice.cpuSubtype = u32(row + 4, fatBig);
            slice.fileOffset = fat64 ? u64(row + 8, fatBig) : u32(row + 8, fatBig);
            slice.fileSize = fat64 ? u64(row + 16, fatBig) : u32(row + 12, fatBig);
            slice.alignExponent = fat64 ? u32(row + 24, fatBig) : u32(row + 16, fatBig);
            bool inner64 = false, innerBig = false;
            const bool aligned = slice.alignExponent < 64 &&
                ((slice.fileOffset & ((uint64_t{1} << slice.alignExponent) - 1u)) == 0);
            const uint32_t innerMagic = inFile(slice.fileOffset, 4)
                                      ? rd<uint32_t>(data_, static_cast<size_t>(slice.fileOffset)) : 0;
            const bool magicOk = thinMagic(innerMagic, inner64, innerBig);
            const uint64_t minHeader = inner64 ? 32u : 28u;
            slice.structurallyValid = aligned && magicOk && slice.fileSize >= minHeader &&
                                      inFile(slice.fileOffset, slice.fileSize) &&
                                      u32(slice.fileOffset + 4, innerBig) == slice.cpuType &&
                                      cpuWidthMatches(slice.cpuType, inner64);
            slice.is64Bit = inner64;
            slice.bigEndian = innerBig;
            slice.supported = slice.structurallyValid && cpuRank(slice.cpuType) < 100;
            const int rank = cpuRank(slice.cpuType);
            machO_.slices.push_back(slice);
            if (slice.supported && rank < bestRank) {
                bestRank = rank;
                best = static_cast<int32_t>(machO_.slices.size() - 1);
            }
        }
        if (best < 0) return false;
        machO_.selectedSlice = best;
        MachOSlice& selected = machO_.slices[static_cast<size_t>(best)];
        selected.selected = true;
        sliceBase = selected.fileOffset;
        sliceSize = selected.fileSize;
        selected64 = selected.is64Bit;
        selectedBig = selected.bigEndian;
        selectedCpu = selected.cpuType;
        selectedSubtype = selected.cpuSubtype;
    } else {
        if (!thinMagic(outerMagic, selected64, selectedBig)) return false;
        const uint64_t minHeader = selected64 ? 32u : 28u;
        if (data_.size() < minHeader) return false;
        selectedCpu = u32(4, selectedBig);
        selectedSubtype = u32(8, selectedBig);
        MachOSlice slice;
        slice.cpuType = selectedCpu;
        slice.cpuSubtype = selectedSubtype;
        slice.fileSize = data_.size();
        slice.is64Bit = selected64;
        slice.bigEndian = selectedBig;
        slice.structurallyValid = cpuWidthMatches(selectedCpu, selected64);
        slice.supported = slice.structurallyValid && cpuRank(selectedCpu) < 100;
        // Fat images already select only supported slices. Apply the same rule
        // to thin files instead of silently treating any unknown 32/64-bit CPU
        // as x86/x64 and producing authoritative-looking wrong disassembly.
        if (!slice.supported) return false;
        slice.selected = true;
        machO_.slices.push_back(slice);
        machO_.selectedSlice = 0;
    }

    if (!inFile(sliceBase, sliceSize)) return false;
    const uint64_t sliceEnd = sliceBase + sliceSize;
    const uint64_t headerSize = selected64 ? 32u : 28u;
    if (sliceSize < headerSize) return false;

    is64_ = selected64;
    bigEndian_ = selectedBig;
    format_ = BinFormat::MachO;
    imageBase_ = 0;
    machine_ = machineForCpu(selectedCpu);
    if (machine_ == MachineArch::Unknown) {
        loadError_ = BinaryLoadError::UnsupportedMachine;
        return false;
    }
    sections_.clear();
    exports_.clear();
    imports_.clear();

    auto inSlice = [&](uint64_t off, uint64_t size) {
        return off >= sliceBase && off <= sliceEnd && size <= sliceEnd - off;
    };
    auto relativeRange = [&](uint64_t rel, uint64_t size, uint64_t& absolute) {
        if (rel > sliceSize || size > sliceSize - rel) return false;
        absolute = sliceBase + rel;
        return true;
    };
    auto readCString = [&](uint64_t at, uint64_t end, std::string& out) {
        out.clear();
        if (at >= end || !inFile(at, 1)) return false;
        const uint64_t available = end - at;
        const size_t inspect = static_cast<size_t>(std::min<uint64_t>(available, kMaxString + 1u));
        size_t len = 0;
        while (len < inspect && data_[static_cast<size_t>(at) + len] != 0) ++len;
        if (len == inspect || len > kMaxString) return false;
        out.assign(reinterpret_cast<const char*>(data_.data() + static_cast<size_t>(at)), len);
        return true;
    };
    auto readULEB = [&](uint64_t& pos, uint64_t end, uint64_t& value) {
        value = 0;
        for (unsigned i = 0, shift = 0; i < 10; ++i, shift += 7) {
            if (pos >= end) return false;
            const uint8_t byte = data_[static_cast<size_t>(pos++)];
            const uint64_t payload = byte & 0x7fu;
            if (i == 9 && payload > 1) return false;
            value |= payload << shift;
            if ((byte & 0x80u) == 0) return true;
        }
        return false;
    };
    auto readSLEB = [&](uint64_t& pos, uint64_t end, int64_t& value) {
        uint64_t result = 0;
        unsigned shift = 0;
        for (unsigned i = 0; i < 10; ++i, shift += 7) {
            if (pos >= end) return false;
            const uint8_t byte = data_[static_cast<size_t>(pos++)];
            const uint64_t payload = byte & 0x7fu;
            if (i == 9 && payload != 0 && payload != 0x7f) return false;
            result |= payload << shift;
            if ((byte & 0x80u) == 0) {
                const unsigned used = shift + 7;
                if (used < 64 && (byte & 0x40u)) result |= (~uint64_t{0}) << used;
                value = static_cast<int64_t>(result);
                return true;
            }
        }
        return false;
    };

    struct SegmentMeta {
        std::string name;
        uint64_t vmaddr = 0, vmsize = 0, fileoff = 0, filesize = 0;
        uint32_t initprot = 0;
    };
    struct SectionMeta {
        std::string name;
        uint64_t addr = 0, size = 0, rawOffset = 0, rawBacked = 0;
        uint32_t flags = 0;
        bool executable = false;
    };
    struct BlobRange { uint64_t offset = 0, size = 0; bool valid = false; bool weak = false; bool lazy = false; };
    struct ModInitRange { SectionMeta section; };
    struct RoutineInit { uint64_t address = 0; bool valid = false; };
    std::vector<SegmentMeta> segments;
    std::vector<SectionMeta> sectionOrdinals;
    std::vector<ModInitRange> modInitRanges;
    std::vector<RoutineInit> routineInits;
    std::vector<std::string> dylibs;
    std::vector<BlobRange> bindRanges;
    BlobRange symbolTable, stringTable, exportTrie, functionStarts;
    uint64_t symbolCount = 0;
    bool sawSymtab = false, sawDyldInfo = false, sawExportTrie = false, sawFunctionStarts = false;
    uint64_t textVmaddr = 0, textFileoff = 0;
    bool haveText = false;
    uint64_t preferredBase = 0;
    bool havePreferredBase = false;
    uint64_t entryFileoff = 0;
    bool haveMain = false;

    const uint32_t ncmds = u32(sliceBase + 16, selectedBig);
    const uint32_t sizeofcmds = u32(sliceBase + 20, selectedBig);
    uint64_t lc = sliceBase + headerSize;
    uint64_t commandEnd = sliceEnd;
    bool commandsValid = true;
    bool mappingCommandsValid = true;
    if (sizeofcmds > sliceEnd - lc) {
        commandsValid = false;
        mappingCommandsValid = false;
        machO_.loadCommandsTruncated = true;
    } else {
        commandEnd = lc + sizeofcmds;
    }
    const uint32_t commandLimit = std::min<uint32_t>(ncmds, kMaxLoadCommands);
    if (ncmds > kMaxLoadCommands) {
        commandsValid = false;
        mappingCommandsValid = false;
        machO_.loadCommandsTruncated = true;
    }

    uint32_t parsedCommands = 0;
    for (; parsedCommands < commandLimit; ++parsedCommands) {
        if (!inSlice(lc, 8) || lc + 8 > commandEnd) {
            commandsValid = false;
            mappingCommandsValid = false;
            machO_.loadCommandsTruncated = true;
            break;
        }
        const uint32_t cmd = u32(lc, selectedBig);
        const uint32_t cmdsize = u32(lc + 4, selectedBig);
        if (cmdsize < 8 || (cmdsize & 3u) != 0 || cmdsize > commandEnd - lc) {
            commandsValid = false;
            mappingCommandsValid = false;
            machO_.loadCommandsTruncated = true;
            break;
        }
        const uint64_t lcEnd = lc + cmdsize;

        if (cmd == LC_SEGMENT || cmd == LC_SEGMENT_64) {
            const bool seg64 = cmd == LC_SEGMENT_64;
            const uint64_t segHeader = seg64 ? 72u : 56u;
            if (cmdsize < segHeader) {
                commandsValid = false;
                mappingCommandsValid = false;
            } else {
                char segName[17]{};
                std::memcpy(segName, data_.data() + static_cast<size_t>(lc + 8), 16);
                SegmentMeta segment;
                segment.name = segName;
                segment.vmaddr = seg64 ? u64(lc + 24, selectedBig) : u32(lc + 24, selectedBig);
                segment.vmsize = seg64 ? u64(lc + 32, selectedBig) : u32(lc + 28, selectedBig);
                segment.fileoff = seg64 ? u64(lc + 40, selectedBig) : u32(lc + 32, selectedBig);
                segment.filesize = seg64 ? u64(lc + 48, selectedBig) : u32(lc + 36, selectedBig);
                segment.initprot = seg64 ? u32(lc + 60, selectedBig) : u32(lc + 44, selectedBig);
                const uint32_t nsects = seg64 ? u32(lc + 64, selectedBig) : u32(lc + 48, selectedBig);
                if (segment.fileoff > sliceSize ||
                    segment.filesize > sliceSize - segment.fileoff)
                    mappingCommandsValid = false;
                if (!havePreferredBase && segment.fileoff == 0) {
                    preferredBase = segment.vmaddr;
                    havePreferredBase = true;
                }
                if (!haveText && segment.name == "__TEXT") {
                    textVmaddr = segment.vmaddr;
                    textFileoff = segment.fileoff;
                    haveText = true;
                    preferredBase = segment.vmaddr;
                    havePreferredBase = true;
                }
                segments.push_back(segment);

                const uint64_t stride = seg64 ? 80u : 68u;
                uint64_t sectionAt = lc + segHeader;
                const uint64_t availableRows = sectionAt <= lcEnd ? (lcEnd - sectionAt) / stride : 0;
                uint64_t rows = std::min<uint64_t>(nsects, availableRows);
                if (rows != nsects) {
                    commandsValid = false;
                    mappingCommandsValid = false;
                    machO_.loadCommandsTruncated = true;
                }
                if (sectionOrdinals.size() + rows > kMaxSections) {
                    rows = kMaxSections - sectionOrdinals.size();
                    commandsValid = false;
                    mappingCommandsValid = false;
                    machO_.loadCommandsTruncated = true;
                }
                for (uint64_t i = 0; i < rows; ++i, sectionAt += stride) {
                    char sectName[17]{};
                    char ownerName[17]{};
                    std::memcpy(sectName, data_.data() + static_cast<size_t>(sectionAt), 16);
                    std::memcpy(ownerName, data_.data() + static_cast<size_t>(sectionAt + 16), 16);
                    SectionMeta meta;
                    meta.name = sectName;
                    meta.addr = seg64 ? u64(sectionAt + 32, selectedBig) : u32(sectionAt + 32, selectedBig);
                    meta.size = seg64 ? u64(sectionAt + 40, selectedBig) : u32(sectionAt + 36, selectedBig);
                    const uint64_t fileoff = seg64 ? u32(sectionAt + 48, selectedBig) : u32(sectionAt + 40, selectedBig);
                    meta.flags = seg64 ? u32(sectionAt + 64, selectedBig) : u32(sectionAt + 56, selectedBig);
                    const uint32_t sectionType = meta.flags & 0xffu;
                    const bool zeroFill = sectionType == 1 || sectionType == 0x0c || sectionType == 0x12;
                    const bool virtualInSegment = meta.addr >= segment.vmaddr &&
                        meta.addr - segment.vmaddr <= segment.vmsize &&
                        meta.size <= segment.vmsize - (meta.addr - segment.vmaddr);
                    if (!virtualInSegment) mappingCommandsValid = false;
                    meta.executable = (segment.initprot & 0x4u) != 0 ||
                                      (meta.flags & 0x80000000u) != 0 ||
                                      (meta.flags & 0x400u) != 0 || meta.name == "__text";
                    if (!zeroFill && !(fileoff == 0 && std::strcmp(ownerName, "__TEXT") != 0) && fileoff <= sliceSize) {
                        meta.rawOffset = sliceBase + fileoff;
                        meta.rawBacked = std::min<uint64_t>(meta.size, sliceSize - fileoff);
                        if (meta.rawBacked != meta.size) {
                            mappingCommandsValid = false;
                            machO_.loadCommandsTruncated = true;
                        }
                    } else if (!zeroFill) {
                        mappingCommandsValid = false;
                    }
                    Section section;
                    section.name = meta.name;
                    section.virtualAddress = meta.addr;
                    section.virtualSize = meta.size;
                    section.rawOffset = meta.rawOffset;
                    section.rawSize = meta.rawBacked;
                    section.characteristics = meta.flags;
                    section.executable = meta.executable;
                    sections_.push_back(std::move(section));
                    sectionOrdinals.push_back(meta);
                    if (sectionType == 0x09) modInitRanges.push_back({meta});
                }
            }
        } else if (cmd == LC_MAIN) {
            if (cmdsize < 24) commandsValid = false;
            else { entryFileoff = u64(lc + 8, selectedBig); haveMain = true; }
        } else if (cmd == LC_SYMTAB) {
            if (cmdsize < 24 || sawSymtab) {
                commandsValid = false;
            } else {
                sawSymtab = true;
                symbolCount = u32(lc + 12, selectedBig);
                symbolTable.valid = relativeRange(u32(lc + 8, selectedBig), 0, symbolTable.offset);
                stringTable.size = u32(lc + 20, selectedBig);
                stringTable.valid = relativeRange(u32(lc + 16, selectedBig), stringTable.size, stringTable.offset);
            }
        } else if (cmd == LC_DYLD_INFO || cmd == LC_DYLD_INFO_ONLY) {
            sawDyldInfo = true;
            if (cmdsize < 48) {
                commandsValid = false;
            } else {
                auto addBindRange = [&](uint32_t offRel, uint32_t size, bool weak, bool lazy) {
                    BlobRange b;
                    b.size = size; b.weak = weak; b.lazy = lazy;
                    b.valid = relativeRange(offRel, size, b.offset);
                    if (size) bindRanges.push_back(b);
                };
                addBindRange(u32(lc + 16, selectedBig), u32(lc + 20, selectedBig), false, false);
                addBindRange(u32(lc + 24, selectedBig), u32(lc + 28, selectedBig), true, false);
                addBindRange(u32(lc + 32, selectedBig), u32(lc + 36, selectedBig), false, true);
                if (!sawExportTrie) {
                    exportTrie.size = u32(lc + 44, selectedBig);
                    exportTrie.valid = relativeRange(u32(lc + 40, selectedBig), exportTrie.size, exportTrie.offset);
                    if (exportTrie.size) sawExportTrie = true;
                }
            }
        } else if (cmd == LC_DYLD_EXPORTS_TRIE || cmd == LC_FUNCTION_STARTS) {
            if (cmdsize < 16) {
                commandsValid = false;
            } else {
                BlobRange b;
                b.size = u32(lc + 12, selectedBig);
                b.valid = relativeRange(u32(lc + 8, selectedBig), b.size, b.offset);
                if (cmd == LC_DYLD_EXPORTS_TRIE) {
                    exportTrie = b;
                    sawExportTrie = true;
                } else {
                    functionStarts = b;
                    sawFunctionStarts = true;
                }
            }
        } else if (cmd == LC_ROUTINES || cmd == LC_ROUTINES_64) {
            const bool r64 = cmd == LC_ROUTINES_64;
            const uint64_t need = r64 ? 72u : 40u;
            if (cmdsize < need) commandsValid = false;
            else routineInits.push_back({r64 ? u64(lc + 8, selectedBig) : u32(lc + 8, selectedBig), true});
        } else if (cmd == LC_LOAD_DYLIB || cmd == LC_LOAD_WEAK_DYLIB ||
                   cmd == LC_LAZY_LOAD_DYLIB ||
                   cmd == LC_REEXPORT_DYLIB || cmd == LC_LOAD_UPWARD_DYLIB) {
            std::string name;
            const uint32_t nameOffset = cmdsize >= 24 ? u32(lc + 8, selectedBig) : cmdsize;
            if (nameOffset >= cmdsize || !readCString(lc + nameOffset, lcEnd, name)) commandsValid = false;
            dylibs.push_back(std::move(name)); // retain ordinal even when its spelling is malformed
        }
        lc = lcEnd;
    }
    if (parsedCommands != ncmds || lc != commandEnd) {
        commandsValid = false;
        mappingCommandsValid = false;
        machO_.loadCommandsTruncated = true;
    }
    machO_.loadCommandsValid = commandsValid && mappingCommandsValid;
    // Segment/section declarations are the VA mapping authority for every
    // downstream disassembly and patch operation. An incomplete command frame
    // or section table cannot be accepted as a useful prefix.
    if (!mappingCommandsValid) return false;

    entryRVA_ = 0;
    bool entryValid = false;
    if (haveMain && haveText && entryFileoff >= textFileoff) {
        const uint64_t delta = entryFileoff - textFileoff;
        if (delta <= std::numeric_limits<uint64_t>::max() - textVmaddr) {
            const uint64_t candidate = textVmaddr + delta;
            uint64_t expectedOffset = 0, mappedOffset = 0;
            size_t available = 0;
            bool executable = false;
            for (const Section& section : sections_) {
                if (section.executable && candidate >= section.virtualAddress &&
                    candidate - section.virtualAddress < section.virtualSize) {
                    executable = true;
                    break;
                }
            }
            // LC_MAIN entryoff is a slice-relative file offset. Require it to
            // round-trip to a real, file-backed executable byte; a merely
            // arithmetic __TEXT projection is not loader entry authority.
            if (executable && relativeRange(entryFileoff, 1, expectedOffset) &&
                ptrFromVA(candidate, available) && available &&
                vaToOffset(candidate, mappedOffset) && mappedOffset == expectedOffset) {
                entryRVA_ = candidate;
                entryValid = true;
            }
        }
    }
    entryPointPresent_ = entryValid;

    auto classifyAddress = [&](uint64_t va, bool& mapped, bool& code) {
        mapped = false; code = false;
        size_t available = 0;
        mapped = ptrFromVA(va, available) != nullptr && available != 0;
        for (const Section& section : sections_) {
            if (va >= section.virtualAddress && va - section.virtualAddress < section.virtualSize) {
                code = section.executable;
                break;
            }
        }
    };
    auto libraryName = [&](int32_t ordinal) -> std::string {
        if (ordinal > 0 && static_cast<size_t>(ordinal) <= dylibs.size())
            return dylibs[static_cast<size_t>(ordinal - 1)];
        switch (ordinal) {
            case 0: return "(self)";
            case -1: return "(main executable)";
            case -2: return "(flat lookup)";
            case -3: return "(weak lookup)";
            default: return "(ordinal " + std::to_string(ordinal) + ")";
        }
    };
    std::unordered_set<std::string> normalizedImportKeys;
    std::unordered_set<std::string> normalizedExportKeys;
    auto appendKeyPart = [](std::string& key, const std::string& part) {
        const uint64_t length = part.size();
        key.append(reinterpret_cast<const char*>(&length), sizeof(length));
        key.append(part);
    };
    auto appendImport = [&](uint64_t address, bool addressKnown, const std::string& dll,
                            const std::string& name) {
        if (name.empty()) return;
        std::string key(reinterpret_cast<const char*>(&address), sizeof(address));
        key.push_back(addressKnown ? '\1' : '\0');
        appendKeyPart(key, dll);
        appendKeyPart(key, name);
        if (!normalizedImportKeys.insert(std::move(key)).second) return;
        Import value;
        value.iatVA = address;
        value.addressKnown = addressKnown;
        value.dll = dll;
        value.name = name;
        value.dynamicSymbol = true;
        value.machoSymbol = true;
        imports_.push_back(std::move(value));
    };
    auto appendExport = [&](const std::string& name, uint64_t va, bool mapped, bool code) {
        if (name.empty()) return;
        std::string key(reinterpret_cast<const char*>(&va), sizeof(va));
        appendKeyPart(key, name);
        if (!normalizedExportKeys.insert(std::move(key)).second) return;
        Export value;
        value.ordinal = exports_.size();
        value.rva = va;
        value.va = va;
        value.name = name;
        value.mapped = mapped;
        value.isCode = code;
        value.kind = code ? SymbolKind::Function : SymbolKind::Object;
        value.machoSymbol = true;
        exports_.push_back(std::move(value));
    };

    // LC_SYMTAB / nlist(_64) plus its bounded string table.
    machO_.symbolTablePresent = sawSymtab;
    if (sawSymtab) {
        const uint64_t stride = selected64 ? 16u : 12u;
        uint64_t bytesNeeded = 0;
        const bool countFits = symbolCount <= std::numeric_limits<uint64_t>::max() / stride;
        if (countFits) bytesNeeded = symbolCount * stride;
        symbolTable.size = bytesNeeded;
        symbolTable.valid = symbolTable.valid && countFits && inSlice(symbolTable.offset, bytesNeeded);
        machO_.symbolTableValid = symbolTable.valid && stringTable.valid;
        uint64_t inspect = std::min<uint64_t>(symbolCount, kMaxSymbolEntries);
        if (inspect != symbolCount) machO_.symbolsTruncated = true;
        size_t storedBytes = 0;
        for (uint64_t i = 0; i < inspect && symbolTable.valid && stringTable.valid; ++i) {
            const uint64_t at = symbolTable.offset + i * stride;
            if (!inSlice(at, stride)) {
                machO_.symbolTableValid = false;
                machO_.symbolsTruncated = true;
                break;
            }
            const uint32_t strx = u32(at, selectedBig);
            const uint8_t type = data_[static_cast<size_t>(at + 4)];
            const uint8_t sect = data_[static_cast<size_t>(at + 5)];
            const uint16_t desc = u16(at + 6, selectedBig);
            const uint64_t value = selected64 ? u64(at + 8, selectedBig) : u32(at + 8, selectedBig);
            std::string name;
            if (strx >= stringTable.size ||
                !readCString(stringTable.offset + strx, stringTable.offset + stringTable.size, name)) {
                machO_.symbolTableValid = false;
                continue;
            }
            if (machO_.symbols.size() >= kMaxStoredSymbols ||
                name.size() > kMaxStoredStringBytes - std::min(storedBytes, kMaxStoredStringBytes)) {
                machO_.symbolsTruncated = true;
                continue;
            }
            MachOSymbol symbol;
            symbol.tableIndex = static_cast<uint32_t>(i);
            symbol.value = value;
            symbol.name = name;
            symbol.type = type;
            symbol.sectionIndex = sect;
            symbol.description = desc;
            symbol.external = (type & 0x01u) != 0;
            symbol.debug = (type & 0xe0u) != 0;
            symbol.undefined = !symbol.debug && (type & 0x0eu) == 0;
            if (!symbol.debug && (type & 0x0eu) == 0x0eu &&
                (sect == 0 || sect > sectionOrdinals.size()))
                machO_.symbolTableValid = false;
            classifyAddress(value, symbol.mapped, symbol.isCode);
            machO_.symbols.push_back(symbol);
            storedBytes += name.size();
            if (symbol.debug || name.empty()) continue;
            if (symbol.undefined) {
                const uint8_t ordinal = static_cast<uint8_t>(desc >> 8);
                const int32_t signedOrdinal = ordinal >= 0xfeu
                                            ? static_cast<int8_t>(ordinal)
                                            : static_cast<int32_t>(ordinal);
                appendImport(0, false, libraryName(signedOrdinal), name);
            } else if ((type & 0x0eu) == 0x0eu) {
                appendExport(name, value, symbol.mapped, symbol.isCode);
            }
        }
        if (!symbolTable.valid || !stringTable.valid) {
            machO_.symbolTableValid = false;
            machO_.symbolsTruncated = symbolCount != 0;
        }
    }

    // Classic dyld bind bytecode. Chained fixups use a different load command;
    // an unsupported threaded opcode is surfaced as invalid instead of guessed.
    machO_.bindingsPresent = sawDyldInfo;
    machO_.bindingsValid = sawDyldInfo;
    size_t bindingStoredBytes = 0;
    for (const BlobRange& stream : bindRanges) {
        if (!stream.valid || !inSlice(stream.offset, stream.size)) {
            machO_.bindingsValid = false;
            machO_.bindingsTruncated = true;
            continue;
        }
        uint64_t pos = stream.offset, end = stream.offset + stream.size;
        uint64_t segmentOffset = 0;
        uint32_t segmentIndex = 0;
        int32_t ordinal = 0;
        int64_t addend = 0;
        uint8_t bindType = 1, symbolFlags = 0;
        std::string symbol;
        uint64_t operations = 0;
        bool stopped = false;
        bool cleanStop = false;
        auto advance = [&](uint64_t amount) {
            if (amount > std::numeric_limits<uint64_t>::max() - segmentOffset) return false;
            segmentOffset += amount;
            return true;
        };
        auto emit = [&]() {
            if (machO_.bindings.size() >= kMaxBindings) {
                machO_.bindingsTruncated = true;
                return false;
            }
            MachOBinding binding;
            binding.segmentIndex = segmentIndex;
            binding.segmentOffset = segmentOffset;
            binding.libraryOrdinal = ordinal;
            binding.addend = addend;
            binding.type = bindType;
            binding.symbolFlags = symbolFlags;
            binding.library = libraryName(ordinal);
            binding.symbol = symbol;
            const size_t stringBytes = binding.library.size() + binding.symbol.size();
            if (stringBytes > kMaxStoredStringBytes -
                              std::min(bindingStoredBytes, kMaxStoredStringBytes)) {
                machO_.bindingsTruncated = true;
                return false;
            }
            binding.weak = stream.weak;
            binding.lazy = stream.lazy;
            if (segmentIndex < segments.size() && segmentOffset < segments[segmentIndex].vmsize &&
                segmentOffset <= std::numeric_limits<uint64_t>::max() - segments[segmentIndex].vmaddr) {
                binding.address = segments[segmentIndex].vmaddr + segmentOffset;
                binding.addressValid = true;
                bool code = false;
                classifyAddress(binding.address, binding.mapped, code);
            }
            machO_.bindings.push_back(binding);
            bindingStoredBytes += stringBytes;
            appendImport(binding.address, binding.addressValid, binding.library, binding.symbol);
            return true;
        };
        while (pos < end && operations++ < kMaxBindOperations && !stopped) {
            const uint8_t byte = data_[static_cast<size_t>(pos++)];
            const uint8_t opcode = byte & 0xf0u;
            const uint8_t imm = byte & 0x0fu;
            uint64_t value = 0;
            switch (opcode) {
                case 0x00: // DONE; lazy streams contain multiple DONE-delimited records
                    if (!stream.lazy) { stopped = true; cleanStop = true; }
                    else { symbol.clear(); symbolFlags = 0; addend = 0; ordinal = 0; bindType = 1; }
                    break;
                case 0x10: ordinal = imm; break;
                case 0x20:
                    if (!readULEB(pos, end, value) || value > INT32_MAX) stopped = true;
                    else ordinal = static_cast<int32_t>(value);
                    break;
                case 0x30:
                    ordinal = imm == 0 ? 0 : static_cast<int32_t>(imm | 0xfffffff0u);
                    break;
                case 0x40: {
                    symbolFlags = imm;
                    const uint64_t start = pos;
                    if (!readCString(start, end, symbol)) { stopped = true; break; }
                    pos = start + symbol.size() + 1;
                    break;
                }
                case 0x50: bindType = imm; break;
                case 0x60:
                    if (!readSLEB(pos, end, addend)) stopped = true;
                    break;
                case 0x70:
                    segmentIndex = imm;
                    if (!readULEB(pos, end, segmentOffset)) stopped = true;
                    break;
                case 0x80:
                    if (!readULEB(pos, end, value) || !advance(value)) stopped = true;
                    break;
                case 0x90:
                    if (!emit() || !advance(selected64 ? 8u : 4u)) stopped = true;
                    break;
                case 0xa0:
                    if (!emit() || !readULEB(pos, end, value) ||
                        value > std::numeric_limits<uint64_t>::max() - (selected64 ? 8u : 4u) ||
                        !advance(value + (selected64 ? 8u : 4u))) stopped = true;
                    break;
                case 0xb0: {
                    const uint64_t pointerSize = selected64 ? 8u : 4u;
                    const uint64_t delta = pointerSize * (uint64_t(imm) + 1u);
                    if (!emit() || !advance(delta)) stopped = true;
                    break;
                }
                case 0xc0: {
                    uint64_t count = 0, skip = 0;
                    if (!readULEB(pos, end, count) || !readULEB(pos, end, skip) ||
                        count > kMaxBindOperations - std::min<uint64_t>(operations, kMaxBindOperations)) {
                        stopped = true;
                        break;
                    }
                    const uint64_t pointerSize = selected64 ? 8u : 4u;
                    for (uint64_t i = 0; i < count; ++i) {
                        ++operations;
                        if (!emit() || skip > std::numeric_limits<uint64_t>::max() - pointerSize ||
                            !advance(skip + pointerSize)) { stopped = true; break; }
                    }
                    break;
                }
                default: // includes BIND_OPCODE_THREADED, intentionally not guessed
                    stopped = true;
                    break;
            }
        }
        if ((stopped && (!cleanStop || pos < end)) || operations >= kMaxBindOperations) {
            machO_.bindingsValid = false;
            machO_.bindingsTruncated = true;
        }
    }

    // Export trie (LC_DYLD_EXPORTS_TRIE or the older LC_DYLD_INFO range).
    machO_.exportTriePresent = sawExportTrie;
    machO_.exportTrieValid = sawExportTrie;
    if (sawExportTrie && exportTrie.size) {
        if (!exportTrie.valid || !inSlice(exportTrie.offset, exportTrie.size)) {
            machO_.exportTrieValid = false;
            machO_.exportTrieTruncated = true;
        } else {
            const uint64_t trieBegin = exportTrie.offset;
            const uint64_t trieEnd = exportTrie.offset + exportTrie.size;
            std::unordered_set<uint64_t> visited;
            size_t storedNames = 0;
            std::function<void(uint64_t, const std::string&, size_t)> walk;
            walk = [&](uint64_t nodeOffset, const std::string& prefix, size_t depth) {
                if (!machO_.exportTrieValid || depth > kMaxTrieDepth ||
                    visited.size() >= kMaxTrieNodes || nodeOffset >= exportTrie.size ||
                    !visited.insert(nodeOffset).second) {
                    machO_.exportTrieValid = false;
                    machO_.exportTrieTruncated = true;
                    return;
                }
                uint64_t pos = trieBegin + nodeOffset;
                uint64_t terminalSize = 0;
                if (!readULEB(pos, trieEnd, terminalSize) || terminalSize > trieEnd - pos) {
                    machO_.exportTrieValid = false;
                    machO_.exportTrieTruncated = true;
                    return;
                }
                const uint64_t terminalEnd = pos + terminalSize;
                if (terminalSize) {
                    MachOTrieExport value;
                    value.name = prefix;
                    uint64_t flags = 0;
                    if (!readULEB(pos, terminalEnd, flags)) {
                        machO_.exportTrieValid = false;
                    } else {
                        value.flags = flags;
                        value.reexport = (flags & 0x08u) != 0;
                        value.stubAndResolver = (flags & 0x10u) != 0;
                        if (value.reexport) {
                            uint64_t ordinalValue = 0;
                            if (!readULEB(pos, terminalEnd, ordinalValue) || ordinalValue > INT32_MAX ||
                                !readCString(pos, terminalEnd, value.importName)) {
                                machO_.exportTrieValid = false;
                            } else {
                                value.libraryOrdinal = static_cast<int32_t>(ordinalValue);
                            }
                        } else {
                            uint64_t addressOffset = 0;
                            if (!readULEB(pos, terminalEnd, addressOffset)) {
                                machO_.exportTrieValid = false;
                            } else if (havePreferredBase &&
                                       addressOffset <= std::numeric_limits<uint64_t>::max() - preferredBase) {
                                value.address = preferredBase + addressOffset;
                                value.addressValid = true;
                                bool code = false;
                                classifyAddress(value.address, value.mapped, code);
                                if (value.stubAndResolver && !readULEB(pos, terminalEnd, value.other))
                                    machO_.exportTrieValid = false;
                            } else {
                                machO_.exportTrieValid = false;
                            }
                        }
                    }
                    const size_t outputBytes = prefix.size() + value.importName.size();
                    if (machO_.trieExports.size() >= kMaxTrieExports ||
                        outputBytes > kMaxStoredStringBytes -
                                      std::min(storedNames, kMaxStoredStringBytes)) {
                        machO_.exportTrieTruncated = true;
                    } else {
                        storedNames += outputBytes;
                        machO_.trieExports.push_back(value);
                        if (!value.reexport && value.addressValid) {
                            bool mapped = false, code = false;
                            classifyAddress(value.address, mapped, code);
                            appendExport(value.name, value.address, mapped, code);
                        }
                    }
                }
                pos = terminalEnd;
                if (pos >= trieEnd) {
                    machO_.exportTrieValid = false;
                    machO_.exportTrieTruncated = true;
                    return;
                }
                const uint8_t childCount = data_[static_cast<size_t>(pos++)];
                for (uint8_t child = 0; child < childCount; ++child) {
                    std::string edge;
                    const uint64_t edgeAt = pos;
                    if (!readCString(edgeAt, trieEnd, edge)) {
                        machO_.exportTrieValid = false;
                        machO_.exportTrieTruncated = true;
                        return;
                    }
                    pos = edgeAt + edge.size() + 1;
                    uint64_t childOffset = 0;
                    if (!readULEB(pos, trieEnd, childOffset) || prefix.size() + edge.size() > kMaxString) {
                        machO_.exportTrieValid = false;
                        machO_.exportTrieTruncated = true;
                        return;
                    }
                    walk(childOffset, prefix + edge, depth + 1);
                    if (!machO_.exportTrieValid) return;
                }
            };
            walk(0, {}, 0);
        }
    }

    // LC_FUNCTION_STARTS is a ULEB delta stream relative to the image base.
    machO_.functionStartsPresent = sawFunctionStarts;
    machO_.functionStartsValid = sawFunctionStarts;
    if (sawFunctionStarts && functionStarts.size) {
        if (!functionStarts.valid || !inSlice(functionStarts.offset, functionStarts.size) || !havePreferredBase) {
            machO_.functionStartsValid = false;
            machO_.functionStartsTruncated = true;
        } else {
            uint64_t pos = functionStarts.offset;
            const uint64_t end = pos + functionStarts.size;
            uint64_t address = preferredBase;
            bool terminated = false;
            while (pos < end) {
                uint64_t delta = 0;
                if (!readULEB(pos, end, delta)) {
                    machO_.functionStartsValid = false;
                    machO_.functionStartsTruncated = true;
                    break;
                }
                if (!delta) { terminated = true; break; }
                if (delta > std::numeric_limits<uint64_t>::max() - address) {
                    machO_.functionStartsValid = false;
                    break;
                }
                address += delta;
                if (machO_.functionStarts.size() >= kMaxFunctionStarts) {
                    machO_.functionStartsTruncated = true;
                    break;
                }
                machO_.functionStarts.push_back(address);
            }
            if (!terminated && !machO_.functionStartsTruncated) {
                machO_.functionStartsValid = false;
                machO_.functionStartsTruncated = true;
            }
        }
    }

    // Initializer entry points from LC_ROUTINES(_64) and pointer arrays in
    // S_MOD_INIT_FUNC_POINTERS sections. Pointer value zero remains explicit.
    machO_.initializersPresent = !routineInits.empty() || !modInitRanges.empty();
    machO_.initializersValid = machO_.initializersPresent;
    for (const RoutineInit& routine : routineInits) {
        if (machO_.initializers.size() >= kMaxInitializers) {
            machO_.initializersTruncated = true;
            break;
        }
        MachOInitializer init;
        init.kind = MachOInitializerKind::RoutinesCommand;
        init.targetVA = routine.address;
        init.targetValid = routine.valid;
        classifyAddress(init.targetVA, init.targetMapped, init.targetIsCode);
        machO_.initializers.push_back(std::move(init));
    }
    const uint64_t pointerSize = selected64 ? 8u : 4u;
    for (const ModInitRange& range : modInitRanges) {
        const SectionMeta& section = range.section;
        if ((section.size % pointerSize) != 0) machO_.initializersValid = false;
        const uint64_t declaredCount = section.size / pointerSize;
        uint64_t count = declaredCount;
        if (count > kMaxInitializers - std::min(machO_.initializers.size(), kMaxInitializers)) {
            count = kMaxInitializers - machO_.initializers.size();
            machO_.initializersTruncated = true;
        }
        for (uint64_t i = 0; i < count; ++i) {
            if (i > (std::numeric_limits<uint64_t>::max() - section.rawOffset) / pointerSize ||
                (i + 1) * pointerSize > section.rawBacked) {
                machO_.initializersValid = false;
                machO_.initializersTruncated = true;
                break;
            }
            const uint64_t fileAt = section.rawOffset + i * pointerSize;
            MachOInitializer init;
            init.kind = MachOInitializerKind::ModInitSection;
            init.sectionName = section.name;
            init.targetVA = selected64 ? u64(fileAt, selectedBig) : u32(fileAt, selectedBig);
            init.targetValid = true;
            if (i <= (std::numeric_limits<uint64_t>::max() - section.addr) / pointerSize) {
                init.slotVA = section.addr + i * pointerSize;
                init.slotValid = true;
            }
            classifyAddress(init.targetVA, init.targetMapped, init.targetIsCode);
            machO_.initializers.push_back(std::move(init));
        }
        if (declaredCount > count) machO_.initializersTruncated = true;
    }

    return !sections_.empty() || entryValid || !machO_.symbols.empty() ||
           !machO_.trieExports.empty() || !machO_.functionStarts.empty();
}

} // namespace

ParsedBinaryImage ParseMachOImage(const std::vector<uint8_t>& bytes) {
    return MachOFormatParser(bytes).run();
}

} // namespace ds
