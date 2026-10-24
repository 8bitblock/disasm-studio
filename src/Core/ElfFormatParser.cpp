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
class ElfFormatParser final : private detail::BinaryFormatBuilder {
public:
    ElfFormatParser(const std::vector<uint8_t>& bytes) : BinaryFormatBuilder(bytes) {  }
    ParsedBinaryImage run() { return finish(parse(), BinaryLoadError::MalformedELF); }
private:
    bool parse();

};

using detail::rd;
using detail::rdOrder;

// --------------------------------------------------------------------- ELF --
// ELF32/ELF64 in either declared byte order. imageBase_ stays zero and allocated sections carry
// absolute sh_addr values. Non-allocated symbol/string sections are deliberately
// retained in a private header model long enough to parse .dynsym/.symtab, but
// never added to the mapped Section list.
bool ElfFormatParser::parse() {
    constexpr uint32_t SHT_SYMTAB       = 2;
    constexpr uint32_t SHT_STRTAB       = 3;
    constexpr uint32_t SHT_RELA         = 4;
    constexpr uint32_t SHT_DYNAMIC      = 6;
    constexpr uint32_t SHT_NOBITS       = 8;
    constexpr uint32_t SHT_REL          = 9;
    constexpr uint32_t SHT_DYNSYM       = 11;
    constexpr uint32_t SHT_INIT_ARRAY   = 14;
    constexpr uint32_t SHT_FINI_ARRAY   = 15;
    constexpr uint32_t SHT_PREINIT_ARRAY= 16;
    constexpr uint32_t SHT_SYMTAB_SHNDX = 18;
    constexpr uint32_t SHT_GNU_VERDEF   = 0x6ffffffdu;
    constexpr uint32_t SHT_GNU_VERNEED  = 0x6ffffffeu;
    constexpr uint32_t SHT_GNU_VERSYM   = 0x6fffffffu;
    constexpr uint16_t SHN_UNDEF        = 0;
    constexpr uint16_t SHN_XINDEX       = 0xFFFF;
    constexpr uint16_t SHN_LORESERVE    = 0xFF00;
    constexpr uint64_t SHF_ALLOC        = 0x2;
    constexpr uint64_t SHF_EXECINSTR    = 0x4;

    if (data_.size() < 16 || std::memcmp(data_.data(), "\x7F" "ELF", 4) != 0)
        return false;
    const uint8_t eiClass = data_[4]; // ELFCLASS32 / ELFCLASS64
    const uint8_t eiData  = data_[5]; // ELFDATA2LSB / ELFDATA2MSB
    if ((eiClass != 1 && eiClass != 2) || (eiData != 1 && eiData != 2)) return false;
    const bool elf64 = eiClass == 2;
    const size_t headerSize = elf64 ? 64u : 52u;
    if (data_.size() < headerSize) return false;

    is64_      = elf64;
    bigEndian_ = eiData == 2;
    format_    = BinFormat::ELF;
    imageBase_ = 0;
    const uint16_t elfType = rdOrder<uint16_t>(data_, 16, bigEndian_);
    const uint16_t elfMachine = rdOrder<uint16_t>(data_, 18, bigEndian_);
    const uint32_t elfFlags = rdOrder<uint32_t>(data_, elf64 ? 48u : 36u,
                                                bigEndian_);
    constexpr uint32_t EF_RISCV_RVC = 0x00000001u;
    constexpr uint32_t EF_MIPS_MICROMIPS = 0x02000000u;
    elfDecoderMetadata_.present = true;
    elfDecoderMetadata_.flags = elfFlags;
    elfDecoderMetadata_.riscvCompressed = elfMachine == 0xF3 &&
                                          (elfFlags & EF_RISCV_RVC) != 0;
    elfDecoderMetadata_.mipsMicro = elfMachine == 0x08 &&
                                    (elfFlags & EF_MIPS_MICROMIPS) != 0;
    switch (elfMachine) { // e_machine
        case 0x03: machine_ = MachineArch::X86;   break;
        case 0x3E: machine_ = MachineArch::X64;   break;
        case 0x28: machine_ = MachineArch::ARM;   break;
        case 0xB7: machine_ = MachineArch::ARM64; break;
        case 0x08: machine_ = elf64 ? MachineArch::MIPS64 : MachineArch::MIPS; break;
        case 0x14: machine_ = MachineArch::PPC;   break;
        case 0x15: machine_ = MachineArch::PPC64; break;
        case 0xF3: machine_ = elf64 ? MachineArch::RISCV64 : MachineArch::RISCV; break;
        default:   machine_ = MachineArch::Unknown; break;
    }
    // Normal structured loading must never retain an arbitrary caller decoder
    // for an unsupported ELF machine. Users can still opt into loadRaw() and
    // choose the architecture/mapping explicitly.
    if (machine_ == MachineArch::Unknown) {
        loadError_ = BinaryLoadError::UnsupportedMachine;
        return false;
    }
    const bool elfMachineRequires64 = machine_ == MachineArch::X64 ||
                                      machine_ == MachineArch::ARM64 ||
                                      machine_ == MachineArch::PPC64 ||
                                      machine_ == MachineArch::MIPS64 ||
                                      machine_ == MachineArch::RISCV64;
    const bool elfMachineRequires32 = machine_ == MachineArch::X86 ||
                                      machine_ == MachineArch::ARM ||
                                      machine_ == MachineArch::PPC ||
                                      machine_ == MachineArch::MIPS ||
                                      machine_ == MachineArch::RISCV;
    if ((elfMachineRequires64 && !elf64) || (elfMachineRequires32 && elf64))
        return false; // contradictory EI_CLASS / e_machine

    uint64_t ePhOff = 0, eShOff = 0;
    uint16_t ePhEntSize = 0, ePhNum = 0, eShEntSize = 0, declaredShNum = 0;
    uint16_t declaredShStrNdx = 0;
    if (elf64) {
        entryRVA_       = rdOrder<uint64_t>(data_, 24, bigEndian_);
        ePhOff          = rdOrder<uint64_t>(data_, 32, bigEndian_);
        eShOff          = rdOrder<uint64_t>(data_, 40, bigEndian_);
        ePhEntSize      = rdOrder<uint16_t>(data_, 54, bigEndian_);
        ePhNum          = rdOrder<uint16_t>(data_, 56, bigEndian_);
        eShEntSize      = rdOrder<uint16_t>(data_, 58, bigEndian_);
        declaredShNum   = rdOrder<uint16_t>(data_, 60, bigEndian_);
        declaredShStrNdx= rdOrder<uint16_t>(data_, 62, bigEndian_);
    } else {
        entryRVA_       = rdOrder<uint32_t>(data_, 24, bigEndian_);
        ePhOff          = rdOrder<uint32_t>(data_, 28, bigEndian_);
        eShOff          = rdOrder<uint32_t>(data_, 32, bigEndian_);
        ePhEntSize      = rdOrder<uint16_t>(data_, 42, bigEndian_);
        ePhNum          = rdOrder<uint16_t>(data_, 44, bigEndian_);
        eShEntSize      = rdOrder<uint16_t>(data_, 46, bigEndian_);
        declaredShNum   = rdOrder<uint16_t>(data_, 48, bigEndian_);
        declaredShStrNdx= rdOrder<uint16_t>(data_, 50, bigEndian_);
    }
    entryPointPresent_ = elfType != 1 /*ET_REL*/ && entryRVA_ != 0;
    if (elfType == 1 /*ET_REL*/) entryRVA_ = 0; // relocatable objects have no process entry point
    // The 32-bit ARM ELF ABI uses bit zero of e_entry as Thumb-state metadata,
    // not as part of the mapped address. Select the Thumb decoder up front and
    // publish the canonical even entry so every address consumer sees the same
    // executable VA. Symbol values remain byte-for-byte linker metadata and are
    // canonicalized by the analysis layer according to its selected mode.
    if (elfType != 1 /*ET_REL*/ && elfMachine == 0x28 /*EM_ARM*/ && (entryRVA_ & 1u)) {
        machine_ = MachineArch::THUMB;
        entryRVA_ &= ~uint64_t{1};
    }

    // A declared program-header table is authoritative. Reject it as a whole
    // when even one declared entry lies outside the file; accepting only the
    // prefix would silently omit load mappings and analyze a different image.
    const size_t programHeaderNeed = elf64 ? 56u : 32u;
    bool programHeaderTableValid = true;
    if (ePhNum != 0) {
        if (!ePhOff || ePhNum > 4096 || ePhEntSize < programHeaderNeed ||
            ePhOff > data_.size()) {
            programHeaderTableValid = false;
        } else {
            const uint64_t fit = (data_.size() - ePhOff) / ePhEntSize;
            programHeaderTableValid = static_cast<uint64_t>(ePhNum) <= fit;
        }
    }

    // Parse every declared PT_LOAD before looking at section mappings. For
    // executable/shared images the program headers describe the runtime image
    // and are therefore authoritative even when a section table is present.
    // Section headers remain available below for symbols/linkage metadata; ET_REL
    // keeps its synthetic SHF_ALLOC mapping because it has no process image.
    std::vector<Section> loadSegments;
    bool loadSegmentsValid = programHeaderTableValid;
    if (loadSegmentsValid && ePhNum != 0) {
        const size_t count = static_cast<size_t>(ePhNum);
        for (size_t i = 0; i < count; ++i) {
            const size_t base = static_cast<size_t>(ePhOff + i * ePhEntSize);
            if (rdOrder<uint32_t>(data_, base, bigEndian_) != 1 /*PT_LOAD*/) continue;
            uint64_t pOffset = 0, pVaddr = 0, pFileSize = 0, pMemSize = 0;
            uint32_t pFlags = 0;
            if (elf64) {
                pFlags    = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
                pOffset   = rdOrder<uint64_t>(data_, base + 8, bigEndian_);
                pVaddr    = rdOrder<uint64_t>(data_, base + 16, bigEndian_);
                pFileSize = rdOrder<uint64_t>(data_, base + 32, bigEndian_);
                pMemSize  = rdOrder<uint64_t>(data_, base + 40, bigEndian_);
            } else {
                pOffset   = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
                pVaddr    = rdOrder<uint32_t>(data_, base + 8, bigEndian_);
                pFileSize = rdOrder<uint32_t>(data_, base + 16, bigEndian_);
                pMemSize  = rdOrder<uint32_t>(data_, base + 20, bigEndian_);
                pFlags    = rdOrder<uint32_t>(data_, base + 24, bigEndian_);
            }
            // ELF requires p_filesz <= p_memsz. A file-backed prefix must be
            // wholly inside the input, and the virtual half-open range must not
            // wrap. A malformed declared load segment invalidates the complete
            // runtime mapping: silently omitting just that segment would analyze
            // a different image from the one described by the ELF header.
            if (pFileSize > pMemSize) {
                loadSegmentsValid = false;
                break;
            }
            // A zero-sized PT_LOAD contributes no runtime mapping and is legal
            // to ignore. It cannot by itself satisfy the real-mapping gate below.
            if (!pMemSize) continue;
            if (pVaddr > std::numeric_limits<uint64_t>::max() - pMemSize ||
                (!elf64 && pMemSize - 1 >
                    std::numeric_limits<uint32_t>::max() - pVaddr) ||
                (pFileSize && (pOffset > data_.size() ||
                               pFileSize > data_.size() - pOffset)))
            {
                loadSegmentsValid = false;
                break;
            }
            Section section;
            section.name            = "PT_LOAD" + std::to_string(i);
            section.virtualAddress = pVaddr;
            section.virtualSize    = pMemSize;
            section.rawOffset      = pOffset;
            section.rawSize        = pFileSize;
            section.executable     = (pFlags & 1u) != 0;
            section.characteristics = pFlags;
            loadSegments.push_back(std::move(section));
        }
    }
    if (!loadSegmentsValid) return false;

    const bool programMappingsAuthoritative = elfType != 1 /*ET_REL*/ && ePhNum != 0;
    if (programMappingsAuthoritative) {
        // A declared process mapping with no usable PT_LOAD is not a loadable
        // image, even if decorative SHF_ALLOC section headers exist.
        if (loadSegments.empty()) return false;
        sections_ = std::move(loadSegments);
    }

    auto acceptMappedElf = [&]() {
        if (!programHeaderTableValid || sections_.empty()) return false;
        bool hasFileMapping = false;
        for (const Section& section : sections_) {
            if (!SectionFileBackedExtent(section)) continue;
            size_t available = 0;
            if (ptrFromVA(section.virtualAddress, available) && available) {
                hasFileMapping = true;
                break;
            }
        }
        if (!hasFileMapping) return false;
        // A zero entry is normal for shared objects and ET_REL. A declared
        // non-zero process entry must point at an executable, file-backed byte;
        // otherwise a header-only or BSS-only claim must not masquerade as a
        // loadable program image.
        if (!entryPointPresent_) return true;
        for (const Section& section : sections_) {
            if (!section.executable) continue;
            const uint64_t backed = SectionFileBackedExtent(section);
            if (entryRVA_ >= section.virtualAddress &&
                entryRVA_ - section.virtualAddress < backed) {
                size_t available = 0;
                if (ptrFromVA(entryRVA_, available) != nullptr && available != 0)
                    return true;
            }
        }
        return false;
    };

    struct ElfSectionHeader {
        uint32_t name = 0;
        uint32_t type = 0;
        uint64_t flags = 0;
        uint64_t address = 0;
        uint64_t offset = 0;
        uint64_t size = 0;
        uint32_t link = 0;
        uint32_t info = 0;
        uint64_t alignment = 1;
        uint64_t entrySize = 0;
    };

    const size_t expectedShEntSize = elf64 ? 64u : 40u;
    if (!eShOff || eShEntSize < expectedShEntSize || eShOff > data_.size()) {
        return acceptMappedElf();
    }

    // ELF extended numbering stores e_shnum and/or e_shstrndx in section zero.
    // Read only one already-bounded entry before trusting those values.
    if (eShEntSize > data_.size() - eShOff) {
        return acceptMappedElf();
    }
    const size_t sh0 = static_cast<size_t>(eShOff);
    const uint64_t extendedCount = elf64
        ? rdOrder<uint64_t>(data_, sh0 + 32, bigEndian_)
        : rdOrder<uint32_t>(data_, sh0 + 20, bigEndian_);
    const uint32_t extendedStrNdx = elf64
        ? rdOrder<uint32_t>(data_, sh0 + 40, bigEndian_)
        : rdOrder<uint32_t>(data_, sh0 + 24, bigEndian_);
    uint64_t sectionCount = declaredShNum ? declaredShNum : extendedCount;
    uint64_t sectionNameIndex = declaredShStrNdx == SHN_XINDEX
                              ? extendedStrNdx : declaredShStrNdx;
    constexpr uint64_t kMaxElfSections = 4096;
    if (!sectionCount || sectionCount > kMaxElfSections) {
        return acceptMappedElf();
    }
    const uint64_t fitSections = (data_.size() - eShOff) / eShEntSize;
    if (sectionCount > fitSections) {
        return acceptMappedElf();
    }

    std::vector<ElfSectionHeader> headers(static_cast<size_t>(sectionCount));
    for (size_t i = 0; i < headers.size(); ++i) {
        const size_t base = static_cast<size_t>(eShOff + i * eShEntSize);
        ElfSectionHeader& sh = headers[i];
        sh.name = rdOrder<uint32_t>(data_, base, bigEndian_);
        sh.type = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
        if (elf64) {
            sh.flags     = rdOrder<uint64_t>(data_, base + 8, bigEndian_);
            sh.address   = rdOrder<uint64_t>(data_, base + 16, bigEndian_);
            sh.offset    = rdOrder<uint64_t>(data_, base + 24, bigEndian_);
            sh.size      = rdOrder<uint64_t>(data_, base + 32, bigEndian_);
            sh.link      = rdOrder<uint32_t>(data_, base + 40, bigEndian_);
            sh.info      = rdOrder<uint32_t>(data_, base + 44, bigEndian_);
            sh.alignment = rdOrder<uint64_t>(data_, base + 48, bigEndian_);
            sh.entrySize = rdOrder<uint64_t>(data_, base + 56, bigEndian_);
        } else {
            sh.flags     = rdOrder<uint32_t>(data_, base + 8, bigEndian_);
            sh.address   = rdOrder<uint32_t>(data_, base + 12, bigEndian_);
            sh.offset    = rdOrder<uint32_t>(data_, base + 16, bigEndian_);
            sh.size      = rdOrder<uint32_t>(data_, base + 20, bigEndian_);
            sh.link      = rdOrder<uint32_t>(data_, base + 24, bigEndian_);
            sh.info      = rdOrder<uint32_t>(data_, base + 28, bigEndian_);
            sh.alignment = rdOrder<uint32_t>(data_, base + 32, bigEndian_);
            sh.entrySize = rdOrder<uint32_t>(data_, base + 36, bigEndian_);
        }
    }

    auto fileBacked = [&](const ElfSectionHeader& sh) {
        return sh.offset <= data_.size() && sh.size <= data_.size() - sh.offset;
    };
    auto tableString = [&](const ElfSectionHeader& strings, uint32_t offset,
                           size_t maxLength) -> std::string_view {
        if (strings.type != SHT_STRTAB || !fileBacked(strings) || offset >= strings.size)
            return {};
        const size_t start = static_cast<size_t>(strings.offset + offset);
        const size_t remain = static_cast<size_t>(strings.size - offset);
        const size_t limit = std::min(remain, maxLength);
        const char* text = reinterpret_cast<const char*>(data_.data() + start);
        const void* end = std::memchr(text, 0, limit);
        if (!end) return {};
        return std::string_view(text, static_cast<const char*>(end) - text);
    };

    const ElfSectionHeader* sectionNames = sectionNameIndex < headers.size()
                                        ? &headers[static_cast<size_t>(sectionNameIndex)] : nullptr;
    auto sectionName = [&](size_t index) -> std::string_view {
        if (!sectionNames || index >= headers.size()) return {};
        return tableString(*sectionNames, headers[index].name, 256);
    };

    // Relocatable objects normally give every allocated section sh_addr == 0
    // and define st_value relative to its owning section. Assign a stable,
    // disjoint synthetic analysis range to each SHF_ALLOC section so two COMDAT
    // / .text.* sections with the same st_value do not alias. The allocator is
    // deliberately checked: malformed alignment/extent values cause that one
    // section (and its symbols) to be skipped rather than wrapped.
    std::vector<uint64_t> analysisAddress(headers.size(), 0);
    std::vector<uint8_t> analysisAddressValid(headers.size(), 0);
    if (elfType == 1 /*ET_REL*/) {
        constexpr uint64_t kRelocatableAnalysisBase = 0x10000000ull;
        uint64_t cursor = kRelocatableAnalysisBase;
        for (size_t i = 0; i < headers.size(); ++i) {
            const ElfSectionHeader& sh = headers[i];
            if (!(sh.flags & SHF_ALLOC)) continue;
            const uint64_t alignment = sh.alignment ? sh.alignment : 1;
            if ((alignment & (alignment - 1)) != 0) continue; // ELF requires a power of two
            const uint64_t mask = alignment - 1;
            if (cursor > std::numeric_limits<uint64_t>::max() - mask) continue;
            const uint64_t aligned = (cursor + mask) & ~mask;
            const uint64_t span = sh.size ? sh.size : 1; // keep zero-sized allocated sections distinct
            if (span > std::numeric_limits<uint64_t>::max() - aligned) continue;
            analysisAddress[i] = aligned;
            analysisAddressValid[i] = 1;
            cursor = aligned + span;
        }
    } else {
        for (size_t i = 0; i < headers.size(); ++i) {
            analysisAddress[i] = headers[i].address;
            analysisAddressValid[i] = 1;
        }
    }

    for (size_t i = 0; i < headers.size(); ++i) {
        const ElfSectionHeader& sh = headers[i];
        if (!(sh.flags & SHF_ALLOC) || !analysisAddressValid[i]) continue;
        if (!sh.size || analysisAddress[i] > std::numeric_limits<uint64_t>::max() - sh.size)
            continue;
        if (sh.type != SHT_NOBITS && !fileBacked(sh)) continue;
        Section section;
        if (sectionNames) {
            const std::string_view name = tableString(*sectionNames, sh.name, 256);
            if (!name.empty()) section.name.assign(name.data(), name.size());
        }
        section.virtualAddress  = analysisAddress[i];
        section.virtualSize     = sh.size;
        section.rawOffset       = sh.offset;
        section.rawSize         = sh.type == SHT_NOBITS ? 0 : sh.size;
        section.executable      = (sh.flags & SHF_EXECINSTR) != 0;
        section.characteristics = static_cast<uint32_t>(sh.flags);
        if (!programMappingsAuthoritative)
            sections_.push_back(std::move(section));
    }

    // SHT_SYMTAB_SHNDX supplies the real section index for symbols whose
    // 16-bit st_shndx is SHN_XINDEX. Associate each companion with its symtab.
    std::vector<int32_t> extendedIndexSection(headers.size(), -1);
    for (size_t i = 0; i < headers.size(); ++i)
        if (headers[i].type == SHT_SYMTAB_SHNDX && headers[i].link < headers.size())
            extendedIndexSection[headers[i].link] = static_cast<int32_t>(i);

    constexpr size_t kMaxSymbolEntries      = 500000;
    constexpr size_t kMaxSymbolRows         = 300000;
    constexpr size_t kMaxSymbolName         = 4096;
    constexpr size_t kMaxStoredSymbolBytes  = 32 * 1024 * 1024;
    constexpr size_t kMaxNameScanBytes      = 64 * 1024 * 1024;
    size_t parsedEntries = 0, storedBytes = 0, scannedNameBytes = 0;

    struct CachedNameKey {
        uint32_t table = 0;
        uint32_t offset = 0;
        bool operator==(const CachedNameKey&) const = default;
    };
    struct CachedNameHash {
        size_t operator()(const CachedNameKey& key) const noexcept {
            return (static_cast<size_t>(key.table) << 32) ^ key.offset;
        }
    };
    std::unordered_map<CachedNameKey, std::string_view, CachedNameHash> nameCache;
    auto symbolName = [&](uint32_t stringTable, uint32_t offset) -> std::string_view {
        const CachedNameKey key{stringTable, offset};
        if (auto it = nameCache.find(key); it != nameCache.end()) return it->second;
        std::string_view value;
        if (stringTable < headers.size() && scannedNameBytes < kMaxNameScanBytes) {
            const ElfSectionHeader& strings = headers[stringTable];
            if (strings.type == SHT_STRTAB && fileBacked(strings) && offset < strings.size) {
                const size_t remain = static_cast<size_t>(strings.size - offset);
                const size_t work = std::min({remain, kMaxSymbolName,
                                              kMaxNameScanBytes - scannedNameBytes});
                const char* text = reinterpret_cast<const char*>(
                    data_.data() + static_cast<size_t>(strings.offset + offset));
                size_t n = 0;
                while (n < work) {
                    ++scannedNameBytes;
                    if (!text[n]) { value = std::string_view(text, n); break; }
                    ++n;
                }
            }
        }
        nameCache.emplace(key, value);
        return value;
    };

    auto toKind = [](uint8_t type) {
        switch (type) {
            case 1:  return SymbolKind::Object;           // STT_OBJECT
            case 2:  return SymbolKind::Function;         // STT_FUNC
            case 6:  return SymbolKind::ThreadLocal;      // STT_TLS
            case 10: return SymbolKind::IndirectFunction; // STT_GNU_IFUNC
            default: return SymbolKind::Unknown;
        }
    };
    auto toBinding = [](uint8_t binding) {
        switch (binding) {
            case 0:  return SymbolBinding::Local;
            case 1:  return SymbolBinding::Global;
            case 2:  return SymbolBinding::Weak;
            case 10: return SymbolBinding::Unique;
            default: return SymbolBinding::Unknown;
        }
    };
    auto toVisibility = [](uint8_t visibility) {
        switch (visibility & 3u) {
            case 0: return SymbolVisibility::Default;
            case 1: return SymbolVisibility::Internal;
            case 2: return SymbolVisibility::Hidden;
            case 3: return SymbolVisibility::Protected;
        }
        return SymbolVisibility::Unknown;
    };

    // Section-relative reads are checked against both the declared section
    // extent and the bytes actually present in the file. They intentionally
    // permit a valid offset/value of zero.
    auto sectionData = [&](const ElfSectionHeader& sh, uint64_t relative,
                           size_t need) -> const uint8_t* {
        if (relative > sh.size || need > sh.size - relative) return nullptr;
        if (sh.offset > data_.size() || relative > data_.size() - sh.offset)
            return nullptr;
        const uint64_t absolute = sh.offset + relative;
        if (absolute > data_.size() || need > data_.size() - absolute) return nullptr;
        return data_.data() + static_cast<size_t>(absolute);
    };

    struct DynamicArraySpec {
        ElfInitializerKind kind = ElfInitializerKind::InitArray;
        uint64_t address = 0;
        uint64_t size = 0;
        bool addressPresent = false;
        bool sizePresent = false;
    };
    DynamicArraySpec dynamicPreinit{ElfInitializerKind::PreinitArray};
    DynamicArraySpec dynamicInit{ElfInitializerKind::InitArray};
    DynamicArraySpec dynamicFini{ElfInitializerKind::FiniArray};

    // SHT_DYNAMIC: retain DT_NEEDED in declaration order and the initialization
    // tags needed below. Multiple dynamic sections are legal; aggregate status
    // becomes invalid/truncated if any declared table is structurally unsafe.
    constexpr uint64_t kMaxDynamicEntries = 100000;
    constexpr size_t kMaxDependencies = 16384;
    constexpr size_t kMaxDynamicStringBytes = 4 * 1024 * 1024;
    uint64_t dynamicEntriesSeen = 0;
    size_t dynamicStringBytes = 0;
    for (size_t tableIndex = 0; tableIndex < headers.size(); ++tableIndex) {
        const ElfSectionHeader& table = headers[tableIndex];
        if (table.type != SHT_DYNAMIC) continue;
        elfDynamic_.present = true;
        bool tableValid = table.link < headers.size() &&
                          headers[table.link].type == SHT_STRTAB &&
                          fileBacked(headers[table.link]);
        const uint64_t exactEntrySize = elf64 ? 16u : 8u;
        tableValid = tableValid && table.entrySize >= exactEntrySize &&
                     table.offset <= data_.size();
        if (!tableValid) {
            elfDynamic_.valid = false;
            elfDynamic_.terminated = false;
            elfDynamic_.truncated = true;
            continue;
        }
        const uint64_t declared = table.size / table.entrySize;
        const uint64_t fileFit = (data_.size() - table.offset) / table.entrySize;
        const uint64_t budget = dynamicEntriesSeen < kMaxDynamicEntries
                              ? kMaxDynamicEntries - dynamicEntriesSeen : 0;
        const uint64_t count = std::min({declared, fileFit, budget});
        bool terminated = false;
        for (uint64_t i = 0; i < count; ++i) {
            ++dynamicEntriesSeen;
            const uint8_t* raw = sectionData(table, i * table.entrySize,
                                             static_cast<size_t>(exactEntrySize));
            if (!raw) break;
            const size_t rawOffset = static_cast<size_t>(raw - data_.data());
            const int64_t tag = elf64
                ? static_cast<int64_t>(rdOrder<uint64_t>(data_, rawOffset, bigEndian_))
                : static_cast<int32_t>(rdOrder<uint32_t>(data_, rawOffset, bigEndian_));
            const uint64_t value = elf64
                ? rdOrder<uint64_t>(data_, rawOffset + 8, bigEndian_)
                : rdOrder<uint32_t>(data_, rawOffset + 4, bigEndian_);
            if (tag == 0 /*DT_NULL*/) { terminated = true; break; }
            if (tag == 1 /*DT_NEEDED*/) {
                if (elfDynamic_.dependencies.size() >= kMaxDependencies) {
                    elfDynamic_.truncated = true;
                    continue;
                }
                ElfDynamicDependency dependency;
                dependency.dynamicSectionIndex = static_cast<uint32_t>(tableIndex);
                dependency.stringOffset = value;
                std::string_view name;
                if (value <= std::numeric_limits<uint32_t>::max())
                    name = symbolName(table.link, static_cast<uint32_t>(value));
                if (!name.empty() && name.size() <= kMaxDynamicStringBytes - dynamicStringBytes) {
                    dependency.name.assign(name.data(), name.size());
                    dependency.stringValid = true;
                    dynamicStringBytes += name.size();
                } else if (!name.empty()) {
                    elfDynamic_.truncated = true;
                }
                if (!dependency.stringValid) elfDynamic_.valid = false;
                elfDynamic_.dependencies.push_back(std::move(dependency));
            } else if (tag == 12 /*DT_INIT*/ || tag == 13 /*DT_FINI*/) {
                if (elfInitializers_.entries.size() >= 65536) {
                    elfInitializers_.truncated = true;
                    continue;
                }
                ElfInitializer initializer;
                initializer.kind = tag == 12 ? ElfInitializerKind::Init
                                              : ElfInitializerKind::Fini;
                initializer.address = value;
                initializer.addressValid = true; // zero is a representable ELF VA
                size_t avail = 0;
                initializer.addressMapped = ptrFromVA(value, avail) != nullptr && avail != 0;
                initializer.fromDynamic = true;
                elfInitializers_.entries.push_back(std::move(initializer));
            } else {
                DynamicArraySpec* spec = nullptr;
                bool isSize = false;
                switch (tag) {
                    case 32: spec = &dynamicPreinit; break; // DT_PREINIT_ARRAY
                    case 33: spec = &dynamicPreinit; isSize = true; break;
                    case 25: spec = &dynamicInit; break;    // DT_INIT_ARRAY
                    case 27: spec = &dynamicInit; isSize = true; break;
                    case 26: spec = &dynamicFini; break;    // DT_FINI_ARRAY
                    case 28: spec = &dynamicFini; isSize = true; break;
                    default: break;
                }
                if (spec) {
                    if (isSize) { spec->size = value; spec->sizePresent = true; }
                    else { spec->address = value; spec->addressPresent = true; }
                }
            }
        }
        const bool completeBytes = table.size % table.entrySize == 0 && declared <= fileFit;
        if (!terminated || !completeBytes || count < declared) elfDynamic_.truncated = true;
        elfDynamic_.terminated = elfDynamic_.terminated && terminated;
    }

    // GNU symbol-version definition/requirement chains use section-relative
    // next/aux offsets. Track visited offsets and cap both records and retained
    // strings so malformed self-loops cannot spin or allocate without bound.
    constexpr size_t kMaxVersionRows = 65536;
    constexpr size_t kMaxVersionAssociations = 500000;
    constexpr size_t kMaxVersionStringBytes = 8 * 1024 * 1024;
    size_t versionStringBytes = 0;
    size_t versionNeedHeaders = 0;
    auto retainVersionString = [&](uint32_t stringTable, uint32_t offset,
                                   std::string& destination) {
        const std::string_view value = symbolName(stringTable, offset);
        if (value.empty() || value.size() > kMaxVersionStringBytes - versionStringBytes)
            return false;
        destination.assign(value.data(), value.size());
        versionStringBytes += value.size();
        return true;
    };

    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const ElfSectionHeader& table = headers[sectionIndex];
        if (table.type != SHT_GNU_VERDEF) continue;
        if (table.link >= headers.size() || headers[table.link].type != SHT_STRTAB) {
            elfVersions_.definitionsTruncated = true;
            continue;
        }
        std::unordered_set<uint64_t> visited;
        uint64_t offset = 0;
        for (;;) {
            if (elfVersions_.definitions.size() >= kMaxVersionRows ||
                !visited.insert(offset).second) {
                elfVersions_.definitionsTruncated = true;
                break;
            }
            const uint8_t* raw = sectionData(table, offset, 20);
            if (!raw) { elfVersions_.definitionsTruncated = true; break; }
            const size_t base = static_cast<size_t>(raw - data_.data());
            ElfVersionDefinition definition;
            definition.flags = rdOrder<uint16_t>(data_, base + 2, bigEndian_);
            definition.index = rdOrder<uint16_t>(data_, base + 4, bigEndian_) & 0x7fffu;
            const uint16_t count = rdOrder<uint16_t>(data_, base + 6, bigEndian_);
            definition.hash = rdOrder<uint32_t>(data_, base + 8, bigEndian_);
            const uint32_t auxDelta = rdOrder<uint32_t>(data_, base + 12, bigEndian_);
            const uint32_t nextDelta = rdOrder<uint32_t>(data_, base + 16, bigEndian_);
            definition.sectionIndex = static_cast<uint32_t>(sectionIndex);
            uint64_t auxOffset = 0;
            if (auxDelta <= std::numeric_limits<uint64_t>::max() - offset)
                auxOffset = offset + auxDelta;
            const uint8_t* aux = auxDelta ? sectionData(table, auxOffset, 8) : nullptr;
            definition.valid = rdOrder<uint16_t>(data_, base, bigEndian_) == 1 && count != 0 &&
                               definition.index != 0 && aux != nullptr;
            if (aux) {
                const uint32_t nameOffset = rdOrder<uint32_t>(data_,
                    static_cast<size_t>(aux - data_.data()), bigEndian_);
                definition.valid = retainVersionString(table.link, nameOffset,
                                                       definition.name) && definition.valid;
            }
            elfVersions_.definitions.push_back(std::move(definition));
            if (!nextDelta) break;
            if (nextDelta > table.size - std::min(offset, table.size)) {
                elfVersions_.definitionsTruncated = true;
                break;
            }
            offset += nextDelta;
        }
    }

    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const ElfSectionHeader& table = headers[sectionIndex];
        if (table.type != SHT_GNU_VERNEED) continue;
        if (table.link >= headers.size() || headers[table.link].type != SHT_STRTAB) {
            elfVersions_.requirementsTruncated = true;
            continue;
        }
        std::unordered_set<uint64_t> visited;
        uint64_t offset = 0;
        for (;;) {
            if (versionNeedHeaders >= kMaxVersionRows || !visited.insert(offset).second) {
                elfVersions_.requirementsTruncated = true;
                break;
            }
            ++versionNeedHeaders;
            const uint8_t* raw = sectionData(table, offset, 16);
            if (!raw) { elfVersions_.requirementsTruncated = true; break; }
            const size_t base = static_cast<size_t>(raw - data_.data());
            const bool headerValid = rdOrder<uint16_t>(data_, base, bigEndian_) == 1;
            const uint16_t auxCount = rdOrder<uint16_t>(data_, base + 2, bigEndian_);
            const uint32_t fileOffset = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
            const uint32_t auxDelta = rdOrder<uint32_t>(data_, base + 8, bigEndian_);
            const uint32_t nextDelta = rdOrder<uint32_t>(data_, base + 12, bigEndian_);
            std::string file;
            const bool fileValid = retainVersionString(table.link, fileOffset, file);
            if (!headerValid || auxCount == 0) elfVersions_.requirementsTruncated = true;
            uint64_t auxOffset = 0;
            bool auxChainValid = auxDelta != 0 && auxDelta <=
                                 std::numeric_limits<uint64_t>::max() - offset;
            if (auxChainValid) auxOffset = offset + auxDelta;
            for (uint16_t auxIndex = 0; auxIndex < auxCount; ++auxIndex) {
                if (elfVersions_.requirements.size() >= kMaxVersionRows) {
                    elfVersions_.requirementsTruncated = true;
                    auxChainValid = false;
                    break;
                }
                const uint8_t* aux = auxChainValid ? sectionData(table, auxOffset, 16) : nullptr;
                if (!aux) {
                    elfVersions_.requirementsTruncated = true;
                    auxChainValid = false;
                    break;
                }
                const size_t auxBase = static_cast<size_t>(aux - data_.data());
                ElfVersionRequirement requirement;
                requirement.hash = rdOrder<uint32_t>(data_, auxBase, bigEndian_);
                requirement.flags = rdOrder<uint16_t>(data_, auxBase + 4, bigEndian_);
                requirement.index = rdOrder<uint16_t>(data_, auxBase + 6, bigEndian_) & 0x7fffu;
                requirement.sectionIndex = static_cast<uint32_t>(sectionIndex);
                const uint32_t nameOffset = rdOrder<uint32_t>(data_, auxBase + 8, bigEndian_);
                const bool fileCopyValid = file.size() <=
                                           kMaxVersionStringBytes - versionStringBytes;
                if (fileCopyValid) {
                    requirement.file = file;
                    versionStringBytes += file.size();
                } else {
                    elfVersions_.requirementsTruncated = true;
                }
                requirement.valid = headerValid && fileValid && fileCopyValid &&
                                    requirement.index > 1 &&
                                    retainVersionString(table.link, nameOffset, requirement.name);
                elfVersions_.requirements.push_back(std::move(requirement));
                const uint32_t auxNext = rdOrder<uint32_t>(data_, auxBase + 12, bigEndian_);
                if (auxIndex + 1 < auxCount) {
                    if (!auxNext || auxNext > table.size - std::min(auxOffset, table.size)) {
                        elfVersions_.requirementsTruncated = true;
                        auxChainValid = false;
                        break;
                    }
                    auxOffset += auxNext;
                }
            }
            if (!nextDelta) break;
            if (nextDelta > table.size - std::min(offset, table.size)) {
                elfVersions_.requirementsTruncated = true;
                break;
            }
            offset += nextDelta;
        }
    }

    std::unordered_map<uint16_t, const ElfVersionDefinition*> versionDefinitions;
    std::unordered_map<uint16_t, const ElfVersionRequirement*> versionRequirements;
    for (const auto& definition : elfVersions_.definitions)
        if (definition.valid) versionDefinitions.try_emplace(definition.index, &definition);
    for (const auto& requirement : elfVersions_.requirements)
        if (requirement.valid) versionRequirements.try_emplace(requirement.index, &requirement);

    std::unordered_map<uint64_t, size_t> versionAssociation;
    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const ElfSectionHeader& table = headers[sectionIndex];
        if (table.type != SHT_GNU_VERSYM) continue;
        if (table.link >= headers.size() || headers[table.link].type != SHT_DYNSYM ||
            table.offset > data_.size()) {
            elfVersions_.symbolsTruncated = true;
            continue;
        }
        const uint64_t stride = table.entrySize >= 2 ? table.entrySize : 2;
        const uint64_t declared = table.size / stride;
        const uint64_t fileFit = (data_.size() - table.offset) / stride;
        const uint64_t budget = elfVersions_.symbols.size() < kMaxVersionAssociations
                              ? kMaxVersionAssociations - elfVersions_.symbols.size() : 0;
        const uint64_t count = std::min({declared, fileFit, budget});
        for (uint64_t symbolIndex = 0; symbolIndex < count; ++symbolIndex) {
            const uint8_t* raw = sectionData(table, symbolIndex * stride, 2);
            if (!raw) break;
            const uint16_t encoded = rdOrder<uint16_t>(data_,
                static_cast<size_t>(raw - data_.data()), bigEndian_);
            ElfSymbolVersion association;
            association.symbolTableSectionIndex = table.link;
            association.symbolIndex = static_cast<uint32_t>(symbolIndex);
            association.index = encoded & 0x7fffu;
            association.hidden = (encoded & 0x8000u) != 0;
            if (auto it = versionDefinitions.find(association.index);
                it != versionDefinitions.end()) {
                association.definition = true;
                association.valid = true;
                if (it->second->name.size() <= kMaxVersionStringBytes - versionStringBytes) {
                    association.name = it->second->name;
                    versionStringBytes += association.name.size();
                } else {
                    elfVersions_.symbolsTruncated = true;
                }
            } else if (auto it = versionRequirements.find(association.index);
                       it != versionRequirements.end()) {
                association.requirement = true;
                association.valid = true;
                const size_t required = it->second->name.size() + it->second->file.size();
                if (required <= kMaxVersionStringBytes - versionStringBytes) {
                    association.name = it->second->name;
                    association.file = it->second->file;
                    versionStringBytes += required;
                } else {
                    elfVersions_.symbolsTruncated = true;
                }
            } else {
                association.valid = association.index <= 1;
            }
            const uint64_t key = (static_cast<uint64_t>(table.link) << 32) |
                                 static_cast<uint32_t>(symbolIndex);
            versionAssociation.try_emplace(key, elfVersions_.symbols.size());
            elfVersions_.symbols.push_back(std::move(association));
        }
        if (table.size % stride != 0 || count < declared)
            elfVersions_.symbolsTruncated = true;
    }

    struct DefinedKey {
        uint64_t va = 0;
        uint32_t section = 0;
        std::string_view name;
        bool operator==(const DefinedKey&) const = default;
    };
    struct DefinedKeyHash {
        size_t operator()(const DefinedKey& key) const noexcept {
            size_t h = std::hash<uint64_t>{}(key.va);
            h ^= std::hash<uint32_t>{}(key.section) + static_cast<size_t>(0x9e3779b9u) + (h << 6) + (h >> 2);
            h ^= std::hash<std::string_view>{}(key.name) + static_cast<size_t>(0x9e3779b9u) + (h << 6) + (h >> 2);
            return h;
        }
    };
    std::unordered_map<DefinedKey, size_t, DefinedKeyHash> definedRows;
    std::unordered_map<std::string_view, size_t> undefinedRows;

    // Dynamic symbols are parsed first so their public spelling/metadata wins
    // when .symtab repeats the same symbol. True aliases (different names at the
    // same address) remain separate rows.
    for (uint32_t wantedType : {SHT_DYNSYM, SHT_SYMTAB}) {
        for (size_t tableIndex = 0; tableIndex < headers.size(); ++tableIndex) {
            const ElfSectionHeader& table = headers[tableIndex];
            if (table.type != wantedType || table.link >= headers.size()) continue;
            const ElfSectionHeader& strings = headers[table.link];
            const size_t exactEntrySize = elf64 ? 24u : 16u;
            if (table.entrySize < exactEntrySize || !fileBacked(table) ||
                strings.type != SHT_STRTAB || !fileBacked(strings)) continue;
            const uint64_t fileFit = (data_.size() - table.offset) / table.entrySize;
            uint64_t count = std::min(table.size / table.entrySize, fileFit);
            count = std::min<uint64_t>(count, kMaxSymbolEntries - parsedEntries);
            const bool dynamic = wantedType == SHT_DYNSYM;

            for (uint64_t symbolIndex = 0; symbolIndex < count; ++symbolIndex) {
                ++parsedEntries;
                const size_t base = static_cast<size_t>(table.offset + symbolIndex * table.entrySize);
                const uint32_t nameOffset = rdOrder<uint32_t>(data_, base, bigEndian_);
                uint64_t value = 0, symbolSize = 0;
                uint8_t info = 0, other = 0;
                uint16_t section16 = 0;
                if (elf64) {
                    info      = rdOrder<uint8_t>(data_, base + 4, bigEndian_);
                    other     = rdOrder<uint8_t>(data_, base + 5, bigEndian_);
                    section16 = rdOrder<uint16_t>(data_, base + 6, bigEndian_);
                    value     = rdOrder<uint64_t>(data_, base + 8, bigEndian_);
                    symbolSize= rdOrder<uint64_t>(data_, base + 16, bigEndian_);
                } else {
                    value     = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
                    symbolSize= rdOrder<uint32_t>(data_, base + 8, bigEndian_);
                    info      = rdOrder<uint8_t>(data_, base + 12, bigEndian_);
                    other     = rdOrder<uint8_t>(data_, base + 13, bigEndian_);
                    section16 = rdOrder<uint16_t>(data_, base + 14, bigEndian_);
                }
                uint32_t sectionIndex = section16;
                if (section16 == SHN_XINDEX && extendedIndexSection[tableIndex] < 0)
                    continue; // malformed extended-index symbol
                if (section16 == SHN_XINDEX) {
                    const ElfSectionHeader& ext = headers[static_cast<size_t>(extendedIndexSection[tableIndex])];
                    const uint64_t extOffset = symbolIndex * sizeof(uint32_t);
                    if (!fileBacked(ext) || extOffset > ext.size || sizeof(uint32_t) > ext.size - extOffset)
                        continue;
                    sectionIndex = rdOrder<uint32_t>(data_,
                        static_cast<size_t>(ext.offset + extOffset), bigEndian_);
                }

                const std::string_view name = symbolName(table.link, nameOffset);
                if (name.empty()) continue;
                const uint8_t rawType = info & 0x0Fu;
                const uint8_t rawBinding = info >> 4;
                const SymbolKind kind = toKind(rawType);
                const SymbolBinding binding = toBinding(rawBinding);
                const SymbolVisibility visibility = toVisibility(other);
                const bool local = binding == SymbolBinding::Local;
                const ElfSymbolVersion* symbolVersion = nullptr;
                const uint64_t versionKey = (static_cast<uint64_t>(tableIndex) << 32) |
                                            static_cast<uint32_t>(symbolIndex);
                if (auto versionIt = versionAssociation.find(versionKey);
                    versionIt != versionAssociation.end())
                    symbolVersion = &elfVersions_.symbols[versionIt->second];

                if (sectionIndex == SHN_UNDEF) {
                    // DYNSYM undefined rows describe runtime imports; ET_REL
                    // objects commonly carry their externals only in SYMTAB.
                    // Keep non-local global/weak/unique rows from either table,
                    // while file/section bookkeeping is never an API. DYNSYM is
                    // visited first, so its metadata/provider label wins dedup.
                    const bool externallyBound = binding == SymbolBinding::Global ||
                                                 binding == SymbolBinding::Weak ||
                                                 binding == SymbolBinding::Unique;
                    if (local || !externallyBound || rawType == 3 || rawType == 4) continue;
                    auto [it, inserted] = undefinedRows.try_emplace(name, imports_.size());
                    if (!inserted) continue;
                    if (imports_.size() >= kMaxSymbolRows ||
                        name.size() > kMaxStoredSymbolBytes - storedBytes) continue;
                    Import import;
                    import.dll = dynamic ? "(dynamic)" : "(undefined)";
                    import.name.assign(name.data(), name.size());
                    import.addressKnown = false;
                    import.kind = kind;
                    import.binding = binding;
                    import.visibility = visibility;
                    import.dynamicSymbol = dynamic;
                    if (symbolVersion) {
                        import.elfVersionIndex = symbolVersion->index;
                        import.elfVersionHidden = symbolVersion->hidden;
                        if (symbolVersion->name.size() <=
                            kMaxStoredSymbolBytes - storedBytes - name.size()) {
                            import.elfVersion = symbolVersion->name;
                            storedBytes += import.elfVersion.size();
                        }
                    }
                    imports_.push_back(std::move(import));
                    storedBytes += name.size();
                    continue;
                }
                if (sectionIndex < SHN_LORESERVE && sectionIndex >= headers.size())
                    continue; // ordinary section indices must name a real header

                // Ignore table bookkeeping. Keep typed local symbols, and keep
                // untyped symbols only when externally visible/dynamic.
                if (rawType == 3 || rawType == 4) continue; // STT_SECTION / STT_FILE
                if (kind == SymbolKind::Unknown && local && !dynamic) continue;

                const bool regularSection = sectionIndex < headers.size() && sectionIndex < SHN_LORESERVE;
                const ElfSectionHeader* owner = regularSection ? &headers[sectionIndex] : nullptr;
                const bool ownerAddressValid = regularSection && analysisAddressValid[sectionIndex] &&
                                               (headers[sectionIndex].flags & SHF_ALLOC) != 0;
                const uint64_t ownerAddress = ownerAddressValid ? analysisAddress[sectionIndex] : 0;
                uint64_t va = value;
                // ET_REL st_value is section-relative; ET_EXEC/ET_DYN values are
                // already virtual addresses. A regular ET_REL section whose
                // synthetic range was rejected cannot safely contribute symbols.
                if (elfType == 1 /*ET_REL*/ && owner) {
                    if (!ownerAddressValid || ownerAddress > std::numeric_limits<uint64_t>::max() - value)
                        continue;
                    va = ownerAddress + value;
                }
                bool mapped = false, code = false;
                if (owner && ownerAddressValid && va >= ownerAddress) {
                    const uint64_t delta = va - ownerAddress;
                    const bool inSection = delta < owner->size || (owner->size == 0 && delta == 0);
                    if (inSection && owner->type != SHT_NOBITS && fileBacked(*owner) && delta < owner->size)
                        mapped = delta < owner->size && delta < data_.size() - owner->offset;
                    const bool executableStorage = mapped && (owner->flags & SHF_EXECINSTR) != 0;
                    code = executableStorage && kind != SymbolKind::Object &&
                           kind != SymbolKind::ThreadLocal;
                }

                const DefinedKey key{va, sectionIndex, name};
                auto existingIt = definedRows.find(key);
                if (existingIt != definedRows.end()) {
                    Export& existing = exports_[existingIt->second];
                    existing.dynamicSymbol = existing.dynamicSymbol || dynamic;
                    existing.size = std::max(existing.size, symbolSize);
                    existing.mapped = existing.mapped || mapped;
                    existing.isCode = existing.isCode || code;
                    if (existing.kind == SymbolKind::Unknown) existing.kind = kind;
                    if (existing.binding == SymbolBinding::Local && binding != SymbolBinding::Local)
                        existing.binding = binding;
                    if (symbolVersion && existing.elfVersion.empty()) {
                        existing.elfVersionIndex = symbolVersion->index;
                        existing.elfVersionHidden = symbolVersion->hidden;
                        existing.elfVersionDefined = symbolVersion->definition;
                        if (symbolVersion->name.size() <= kMaxStoredSymbolBytes - storedBytes) {
                            existing.elfVersion = symbolVersion->name;
                            storedBytes += existing.elfVersion.size();
                        }
                    }
                    continue;
                }
                if (exports_.size() >= kMaxSymbolRows ||
                    name.size() > kMaxStoredSymbolBytes - storedBytes) continue;
                Export symbol;
                symbol.ordinal = symbolIndex;
                symbol.rva = va;
                symbol.va = va;
                symbol.size = symbolSize;
                symbol.name.assign(name.data(), name.size());
                symbol.mapped = mapped;
                symbol.isCode = code;
                symbol.kind = kind;
                symbol.binding = binding;
                symbol.visibility = visibility;
                symbol.elfSymbol = true;
                symbol.dynamicSymbol = dynamic;
                if (symbolVersion) {
                    symbol.elfVersionIndex = symbolVersion->index;
                    symbol.elfVersionHidden = symbolVersion->hidden;
                    symbol.elfVersionDefined = symbolVersion->definition;
                    if (symbolVersion->name.size() <=
                        kMaxStoredSymbolBytes - storedBytes - name.size()) {
                        symbol.elfVersion = symbolVersion->name;
                        storedBytes += symbol.elfVersion.size();
                    }
                }
                exports_.push_back(std::move(symbol));
                definedRows.emplace(key, exports_.size() - 1);
                storedBytes += name.size();
            }
            if (parsedEntries >= kMaxSymbolEntries) break;
        }
        if (parsedEntries >= kMaxSymbolEntries) break;
    }

    struct RelocationSymbolInfo {
        uint64_t value = 0;
        std::string_view name;
        bool defined = false;
    };
    auto relocationSymbol = [&](uint32_t tableIndex, uint32_t symbolIndex,
                                RelocationSymbolInfo& out) {
        if (tableIndex >= headers.size()) return false;
        const ElfSectionHeader& table = headers[tableIndex];
        if ((table.type != SHT_SYMTAB && table.type != SHT_DYNSYM) ||
            table.link >= headers.size()) return false;
        const uint64_t exactEntrySize = elf64 ? 24u : 16u;
        if (table.entrySize < exactEntrySize || table.offset > data_.size()) return false;
        const uint64_t count = std::min(table.size / table.entrySize,
                                        (data_.size() - table.offset) / table.entrySize);
        if (symbolIndex >= count) return false;
        const uint8_t* raw = sectionData(table,
            static_cast<uint64_t>(symbolIndex) * table.entrySize,
            static_cast<size_t>(exactEntrySize));
        if (!raw) return false;
        const size_t base = static_cast<size_t>(raw - data_.data());
        const uint32_t nameOffset = rdOrder<uint32_t>(data_, base, bigEndian_);
        uint64_t value = 0;
        uint16_t section16 = 0;
        if (elf64) {
            section16 = rdOrder<uint16_t>(data_, base + 6, bigEndian_);
            value = rdOrder<uint64_t>(data_, base + 8, bigEndian_);
        } else {
            value = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
            section16 = rdOrder<uint16_t>(data_, base + 14, bigEndian_);
        }
        uint32_t ownerIndex = section16;
        if (section16 == SHN_XINDEX) {
            if (extendedIndexSection[tableIndex] < 0) return false;
            const ElfSectionHeader& ext = headers[static_cast<size_t>(extendedIndexSection[tableIndex])];
            const uint64_t extOffset = static_cast<uint64_t>(symbolIndex) * sizeof(uint32_t);
            const uint8_t* extRaw = sectionData(ext, extOffset, sizeof(uint32_t));
            if (!extRaw) return false;
            ownerIndex = rdOrder<uint32_t>(data_,
                static_cast<size_t>(extRaw - data_.data()), bigEndian_);
        }
        out.name = symbolName(table.link, nameOffset);
        out.defined = ownerIndex != SHN_UNDEF;
        out.value = value;
        if (out.defined && elfType == 1 /*ET_REL*/ && ownerIndex < headers.size()) {
            if (!analysisAddressValid[ownerIndex] ||
                value > std::numeric_limits<uint64_t>::max() - analysisAddress[ownerIndex])
                return false;
            out.value = analysisAddress[ownerIndex] + value;
        }
        return true;
    };

    auto classifyTargetVA = [&](uint64_t va, bool& mapped) {
        mapped = false;
        for (size_t i = 0; i < headers.size(); ++i) {
            const ElfSectionHeader& owner = headers[i];
            if (!(owner.flags & SHF_ALLOC) || !analysisAddressValid[i] ||
                va < analysisAddress[i]) continue;
            const uint64_t delta = va - analysisAddress[i];
            if (delta >= owner.size) continue;
            mapped = owner.type != SHT_NOBITS && fileBacked(owner) &&
                     delta < data_.size() - owner.offset;
            return true;
        }
        return false;
    };

    constexpr size_t kMaxRelocationTables = 4096;
    constexpr size_t kMaxRelocationEntries = 500000;
    constexpr size_t kMaxRelocationNameBytes = 16 * 1024 * 1024;
    size_t relocationEntries = 0;
    size_t relocationNameBytes = 0;
    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const ElfSectionHeader& table = headers[sectionIndex];
        if (table.type != SHT_REL && table.type != SHT_RELA) continue;
        if (elfRelocationTables_.size() >= kMaxRelocationTables) {
            elfRelocationsTruncated_ = true;
            break;
        }
        ElfRelocationTable result;
        result.sectionIndex = static_cast<uint32_t>(sectionIndex);
        result.targetSectionIndex = table.info;
        result.symbolTableSectionIndex = table.link;
        result.hasAddends = table.type == SHT_RELA;
        const std::string_view tableName = sectionName(sectionIndex);
        result.name.assign(tableName.data(), tableName.size());
        const uint64_t exactEntrySize = elf64
            ? (result.hasAddends ? 24u : 16u)
            : (result.hasAddends ? 12u : 8u);
        const bool symbolTableValid = table.link < headers.size() &&
            (headers[table.link].type == SHT_SYMTAB || headers[table.link].type == SHT_DYNSYM);
        const bool targetSectionValid = elfType != 1 /*ET_REL*/ ||
            (table.info < headers.size() && analysisAddressValid[table.info] &&
             (headers[table.info].flags & SHF_ALLOC) != 0);
        result.valid = symbolTableValid && targetSectionValid &&
                       table.entrySize >= exactEntrySize && table.offset <= data_.size();
        if (!result.valid) {
            result.truncated = true;
            result.complete = false;
            elfRelocationsTruncated_ = true;
            elfRelocationTables_.push_back(std::move(result));
            continue;
        }
        result.declaredEntries = table.size / table.entrySize;
        const uint64_t fileFit = (data_.size() - table.offset) / table.entrySize;
        const uint64_t budget = relocationEntries < kMaxRelocationEntries
                              ? kMaxRelocationEntries - relocationEntries : 0;
        const uint64_t count = std::min({result.declaredEntries, fileFit, budget});
        result.entries.reserve(static_cast<size_t>(std::min<uint64_t>(count, 65536)));
        for (uint64_t index = 0; index < count; ++index) {
            const uint8_t* raw = sectionData(table, index * table.entrySize,
                                             static_cast<size_t>(exactEntrySize));
            if (!raw) break;
            ++relocationEntries;
            const size_t base = static_cast<size_t>(raw - data_.data());
            ElfRelocation relocation;
            uint64_t info = 0;
            if (elf64) {
                relocation.offset = rdOrder<uint64_t>(data_, base, bigEndian_);
                info = rdOrder<uint64_t>(data_, base + 8, bigEndian_);
                if (result.hasAddends)
                    relocation.addend = static_cast<int64_t>(
                        rdOrder<uint64_t>(data_, base + 16, bigEndian_));
                relocation.symbolIndex = static_cast<uint32_t>(info >> 32);
                relocation.type = static_cast<uint32_t>(info);
            } else {
                relocation.offset = rdOrder<uint32_t>(data_, base, bigEndian_);
                info = rdOrder<uint32_t>(data_, base + 4, bigEndian_);
                if (result.hasAddends)
                    relocation.addend = static_cast<int32_t>(
                        rdOrder<uint32_t>(data_, base + 8, bigEndian_));
                relocation.symbolIndex = static_cast<uint32_t>(info >> 8);
                relocation.type = static_cast<uint32_t>(info & 0xffu);
            }
            relocation.hasAddend = result.hasAddends;
            if (elfType == 1 /*ET_REL*/) {
                const ElfSectionHeader& owner = headers[table.info];
                if (relocation.offset < owner.size && relocation.offset <=
                    std::numeric_limits<uint64_t>::max() - analysisAddress[table.info]) {
                    relocation.targetVA = analysisAddress[table.info] + relocation.offset;
                    relocation.targetValid = true;
                    relocation.targetMapped = owner.type != SHT_NOBITS && fileBacked(owner) &&
                                              relocation.offset < data_.size() - owner.offset;
                }
            } else {
                relocation.targetVA = relocation.offset;
                relocation.targetValid = classifyTargetVA(relocation.targetVA,
                                                          relocation.targetMapped);
            }
            RelocationSymbolInfo symbol;
            if (relocationSymbol(table.link, relocation.symbolIndex, symbol)) {
                relocation.symbolValid = true;
                relocation.symbolDefined = symbol.defined;
                relocation.symbolValue = symbol.value;
                if (!symbol.name.empty() &&
                    symbol.name.size() <= kMaxRelocationNameBytes - relocationNameBytes) {
                    relocation.symbolName.assign(symbol.name.data(), symbol.name.size());
                    relocationNameBytes += symbol.name.size();
                } else if (!symbol.name.empty()) {
                    elfRelocationsTruncated_ = true;
                }
            }
            relocation.pltRelated = result.name.find(".plt") != std::string::npos;
            result.entries.push_back(std::move(relocation));
        }
        result.parsedEntries = result.entries.size();
        result.complete = table.size % table.entrySize == 0 &&
                          result.parsedEntries == result.declaredEntries &&
                          result.declaredEntries <= fileFit;
        result.truncated = !result.complete;
        elfRelocationsTruncated_ = elfRelocationsTruncated_ || result.truncated;
        elfRelocationTables_.push_back(std::move(result));
    }

    // Identify conventional PLT/GOT sections by their ABI names. GOT slot size
    // is inferable from ELF class when sh_entsize is absent; a PLT with no
    // sh_entsize is retained as a section but not guessed into arbitrary slots.
    constexpr size_t kMaxLinkageSections = 128;
    constexpr size_t kMaxLinkageSlots = 200000;
    size_t linkageSlotCount = 0;
    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const std::string_view name = sectionName(sectionIndex);
        bool recognized = false;
        ElfLinkageKind kind = ElfLinkageKind::Plt;
        if (name == ".got.plt") { recognized = true; kind = ElfLinkageKind::GotPlt; }
        else if (name == ".got") { recognized = true; kind = ElfLinkageKind::Got; }
        else if (name == ".plt" || name == ".plt.sec" || name == ".plt.got" ||
                 name == ".iplt") { recognized = true; kind = ElfLinkageKind::Plt; }
        if (!recognized) continue;
        if (elfLinkageSections_.size() >= kMaxLinkageSections) {
            elfLinkageTruncated_ = true;
            break;
        }
        const ElfSectionHeader& sh = headers[sectionIndex];
        ElfLinkageSection linkage;
        linkage.sectionIndex = static_cast<uint32_t>(sectionIndex);
        linkage.name.assign(name.data(), name.size());
        linkage.kind = kind;
        linkage.size = sh.size;
        linkage.addressValid = analysisAddressValid[sectionIndex] && (sh.flags & SHF_ALLOC) != 0;
        if (linkage.addressValid) linkage.address = analysisAddress[sectionIndex];
        linkage.mapped = sh.type != SHT_NOBITS && fileBacked(sh);
        linkage.entrySize = sh.entrySize;
        if (!linkage.entrySize && kind != ElfLinkageKind::Plt)
            linkage.entrySize = elf64 ? 8u : 4u;
        if (linkage.entrySize) {
            const uint64_t declared = sh.size / linkage.entrySize;
            const uint64_t budget = linkageSlotCount < kMaxLinkageSlots
                                  ? kMaxLinkageSlots - linkageSlotCount : 0;
            const uint64_t count = std::min(declared, budget);
            for (uint64_t index = 0; index < count; ++index) {
                ElfLinkageSlot slot;
                const uint64_t delta = index * linkage.entrySize;
                slot.addressValid = linkage.addressValid &&
                    delta <= std::numeric_limits<uint64_t>::max() - linkage.address;
                if (slot.addressValid) slot.address = linkage.address + delta;
                slot.mapped = slot.addressValid && linkage.mapped && delta < sh.size &&
                              delta < data_.size() - sh.offset;
                linkage.slots.push_back(std::move(slot));
                ++linkageSlotCount;
            }
            linkage.complete = sh.size % linkage.entrySize == 0 && count == declared;
            linkage.truncated = !linkage.complete;
            elfLinkageTruncated_ = elfLinkageTruncated_ || linkage.truncated;
        }
        elfLinkageSections_.push_back(std::move(linkage));
    }

    // Exact relocation targets associate naturally with GOT slots. PLT slots do
    // not contain the relocation target, but a .rel[a].plt table has a stable
    // one-to-one ABI order when the slot counts match (optionally after one
    // reserved PLT entry), which is the only ordinal inference made here.
    std::unordered_map<uint64_t, std::pair<uint32_t, uint32_t>> relocationAt;
    for (uint32_t tableIndex = 0; tableIndex < elfRelocationTables_.size(); ++tableIndex) {
        auto& table = elfRelocationTables_[tableIndex];
        for (uint32_t entryIndex = 0; entryIndex < table.entries.size(); ++entryIndex) {
            auto& relocation = table.entries[entryIndex];
            if (relocation.targetValid)
                relocationAt.try_emplace(relocation.targetVA,
                                         std::make_pair(tableIndex, entryIndex));
        }
    }
    for (auto& linkage : elfLinkageSections_) {
        for (auto& slot : linkage.slots) {
            if (!slot.addressValid) continue;
            if (auto it = relocationAt.find(slot.address); it != relocationAt.end()) {
                slot.relocationValid = true;
                slot.relocationTableIndex = it->second.first;
                slot.relocationEntryIndex = it->second.second;
                if (linkage.kind != ElfLinkageKind::Plt)
                    elfRelocationTables_[it->second.first].entries[it->second.second].gotRelated = true;
            }
        }
        if (linkage.kind != ElfLinkageKind::Plt || linkage.slots.empty()) continue;
        for (uint32_t tableIndex = 0; tableIndex < elfRelocationTables_.size(); ++tableIndex) {
            auto& table = elfRelocationTables_[tableIndex];
            if (!table.valid || !table.complete ||
                table.name.find(".plt") == std::string::npos || table.entries.empty()) continue;
            size_t firstSlot = 0;
            if (linkage.slots.size() == table.entries.size() + 1) firstSlot = 1;
            else if (linkage.slots.size() != table.entries.size()) continue;
            for (size_t i = 0; i < table.entries.size(); ++i) {
                auto& slot = linkage.slots[firstSlot + i];
                if (!slot.relocationValid) {
                    slot.relocationValid = true;
                    slot.relocationTableIndex = tableIndex;
                    slot.relocationEntryIndex = static_cast<uint32_t>(i);
                }
                table.entries[i].pltRelated = true;
            }
            break;
        }
    }

    constexpr size_t kMaxInitializerEntries = 65536;
    const uint64_t pointerSize = elf64 ? 8u : 4u;
    struct InitializerSlotKey {
        ElfInitializerKind kind = ElfInitializerKind::Init;
        uint64_t slot = 0;
        bool operator==(const InitializerSlotKey&) const = default;
    };
    struct InitializerSlotHash {
        size_t operator()(const InitializerSlotKey& key) const noexcept {
            size_t hash = std::hash<uint64_t>{}(key.slot);
            hash ^= static_cast<size_t>(key.kind) + static_cast<size_t>(0x9e3779b9u) +
                    (hash << 6) + (hash >> 2);
            return hash;
        }
    };
    std::unordered_set<InitializerSlotKey, InitializerSlotHash> initializerSlots;
    std::unordered_set<InitializerSlotKey, InitializerSlotHash> initializerTargets;
    for (const auto& initializer : elfInitializers_.entries)
        if (initializer.addressValid)
            initializerTargets.insert(InitializerSlotKey{initializer.kind, initializer.address});
    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const std::string_view name = sectionName(sectionIndex);
        ElfInitializerKind kind{};
        if (name == ".init") kind = ElfInitializerKind::Init;
        else if (name == ".fini") kind = ElfInitializerKind::Fini;
        else continue;
        const ElfSectionHeader& section = headers[sectionIndex];
        const bool addressValid = analysisAddressValid[sectionIndex] &&
                                  (section.flags & SHF_ALLOC) != 0;
        const uint64_t address = addressValid ? analysisAddress[sectionIndex] : 0;
        if (addressValid && initializerTargets.contains(InitializerSlotKey{kind, address}))
            continue;
        if (elfInitializers_.entries.size() >= kMaxInitializerEntries) {
            elfInitializers_.truncated = true;
            break;
        }
        ElfInitializer initializer;
        initializer.kind = kind;
        initializer.address = address;
        initializer.addressValid = addressValid;
        initializer.addressMapped = addressValid && section.type != SHT_NOBITS &&
                                    fileBacked(section) && section.size != 0;
        initializer.sectionIndex = static_cast<uint32_t>(sectionIndex);
        initializer.requiresRelocation = false;
        elfInitializers_.entries.push_back(std::move(initializer));
    }
    for (size_t sectionIndex = 0; sectionIndex < headers.size(); ++sectionIndex) {
        const ElfSectionHeader& table = headers[sectionIndex];
        ElfInitializerKind kind{};
        if (table.type == SHT_PREINIT_ARRAY) kind = ElfInitializerKind::PreinitArray;
        else if (table.type == SHT_INIT_ARRAY) kind = ElfInitializerKind::InitArray;
        else if (table.type == SHT_FINI_ARRAY) kind = ElfInitializerKind::FiniArray;
        else continue;
        const uint64_t stride = table.entrySize ? table.entrySize : pointerSize;
        if (stride < pointerSize || table.offset > data_.size()) {
            elfInitializers_.truncated = true;
            continue;
        }
        const uint64_t declared = table.size / stride;
        const uint64_t fileFit = (data_.size() - table.offset) / stride;
        const uint64_t budget = elfInitializers_.entries.size() < kMaxInitializerEntries
                              ? kMaxInitializerEntries - elfInitializers_.entries.size() : 0;
        const uint64_t count = std::min({declared, fileFit, budget});
        for (uint64_t index = 0; index < count; ++index) {
            const uint8_t* raw = sectionData(table, index * stride,
                                             static_cast<size_t>(pointerSize));
            if (!raw) break;
            const size_t base = static_cast<size_t>(raw - data_.data());
            const uint64_t address = elf64
                ? rdOrder<uint64_t>(data_, base, bigEndian_)
                : rdOrder<uint32_t>(data_, base, bigEndian_);
            ElfInitializer initializer;
            initializer.kind = kind;
            initializer.address = address;
            initializer.addressValid = true;
            size_t addressAvail = 0;
            initializer.addressMapped = initializer.addressValid &&
                ptrFromVA(address, addressAvail) != nullptr && addressAvail != 0;
            initializer.sectionIndex = static_cast<uint32_t>(sectionIndex);
            initializer.requiresRelocation = elfType == 1 /*ET_REL*/;
            const uint64_t delta = index * stride;
            initializer.slotValid = analysisAddressValid[sectionIndex] &&
                delta <= std::numeric_limits<uint64_t>::max() - analysisAddress[sectionIndex];
            if (initializer.slotValid) initializer.slotVA = analysisAddress[sectionIndex] + delta;
            initializer.slotMapped = initializer.slotValid && fileBacked(table) &&
                                     delta < data_.size() - table.offset;
            if (initializer.slotValid)
                initializerSlots.insert(InitializerSlotKey{kind, initializer.slotVA});
            elfInitializers_.entries.push_back(std::move(initializer));
        }
        if (table.size % stride != 0 || count < declared)
            elfInitializers_.truncated = true;
    }

    auto parseDynamicArray = [&](const DynamicArraySpec& spec) {
        if (!spec.addressPresent) return;
        if (!spec.sizePresent || spec.size % pointerSize != 0) {
            elfInitializers_.truncated = true;
            return;
        }
        size_t available = 0;
        const uint8_t* bytes = ptrFromVA(spec.address, available);
        if (!bytes && spec.size) {
            elfInitializers_.truncated = true;
            return;
        }
        const uint64_t declared = spec.size / pointerSize;
        const uint64_t fileFit = std::min<uint64_t>(declared, available / pointerSize);
        const uint64_t budget = elfInitializers_.entries.size() < kMaxInitializerEntries
                              ? kMaxInitializerEntries - elfInitializers_.entries.size() : 0;
        const uint64_t count = std::min(fileFit, budget);
        for (uint64_t index = 0; index < count; ++index) {
            uint64_t slotVA = 0;
            const uint64_t delta = index * pointerSize;
            if (delta > std::numeric_limits<uint64_t>::max() - spec.address) {
                elfInitializers_.truncated = true;
                break;
            }
            slotVA = spec.address + delta;
            if (initializerSlots.contains(InitializerSlotKey{spec.kind, slotVA})) continue;
            const size_t fileOffset = static_cast<size_t>(bytes - data_.data()) +
                                      static_cast<size_t>(delta);
            const uint64_t address = elf64
                ? rdOrder<uint64_t>(data_, fileOffset, bigEndian_)
                : rdOrder<uint32_t>(data_, fileOffset, bigEndian_);
            ElfInitializer initializer;
            initializer.kind = spec.kind;
            initializer.address = address;
            initializer.addressValid = true;
            size_t addressAvail = 0;
            initializer.addressMapped = initializer.addressValid &&
                ptrFromVA(address, addressAvail) != nullptr && addressAvail != 0;
            initializer.slotVA = slotVA;
            initializer.slotValid = true;
            initializer.slotMapped = true;
            initializer.fromDynamic = true;
            elfInitializers_.entries.push_back(std::move(initializer));
        }
        if (count < declared) elfInitializers_.truncated = true;
    };
    parseDynamicArray(dynamicPreinit);
    parseDynamicArray(dynamicInit);
    parseDynamicArray(dynamicFini);

    return acceptMappedElf();
}

} // namespace

ParsedBinaryImage ParseElfImage(const std::vector<uint8_t>& bytes) {
    return ElfFormatParser(bytes).run();
}

} // namespace ds
