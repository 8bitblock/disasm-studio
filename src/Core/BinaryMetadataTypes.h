#pragma once
// Value-only format models shared by parsers and immutable image metadata.
#include "AddressSpan.h"
#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace ds {

struct JvmClassFile;
struct GameMakerArchive;
struct Instruction;
struct DecoderConfig;

struct Section {
    std::string name;
    uint64_t    virtualAddress = 0; // RVA
    uint64_t    virtualSize    = 0;
    uint64_t    rawOffset      = 0; // file offset of raw data
    uint64_t    rawSize        = 0;
    uint32_t    characteristics = 0;
    bool        executable      = false;
};

// An authoritative analysis root recovered outside the normal executable
// headers (for example a firmware reset vector, SEC/PEI entry, or option-ROM
// initialization entry).  The loader keeps these with the mapped image so the
// background FunctionAnalyzer can seed and name them without borrowing UI state.
struct AnalysisLandmark {
    uint64_t    address = 0;       // mapped VA, including valid VA 0
    std::string name;              // stable symbol spelling
    std::string evidence;          // concise detector evidence for UI/tooltips
};

enum class BinFormat { Unknown, PE32, PE32Plus, ELF, MachO, Raw, JavaClass, GameMakerArchive };

// Stable failure categories let the shell distinguish an unreadable path from
// a recognized-but-invalid format and offer Open as Raw only when that is an
// informed analyst decision. `loadErrorText()` carries a concise diagnostic.
enum class BinaryLoadError : uint8_t {
    None = 0,
    OpenFailed,
    EmptyFile,
    FileTooLarge,
    ReadFailed,
    AllocationFailed,
    Cancelled,
    UnsupportedMachine,
    MalformedPE,
    MalformedELF,
    MalformedMachO,
    MalformedJavaClass,
    InvalidRawMapping,
    MalformedGameMakerArchive,
};

// Normal structured loading intentionally admits a finite in-memory image.
// DisasmStudio currently owns the complete file plus derived analysis state, so
// accepting an arbitrarily large allocation would make a hostile header a
// process-wide availability bug. The shell can also provide a cancellation
// predicate; the reader checks it between bounded chunks.
// Optional platform reader used when std::ifstream cannot open a running or
// delete-shared file, or when a 0-byte Windows AppExecLink reparse stub names
// a real target binary. Kept Win32-free in Foundation via callback injection.
using BinarySharedFileReader = std::function<bool(
    const std::string& utf8Path,
    uint64_t maxBytes,
    size_t readChunkBytes,
    const std::function<bool()>& cancelled,
    std::vector<uint8_t>& bytesOut,
    std::string& resolvedUtf8PathOut,
    BinaryLoadError& errorOut,
    std::string& errorTextOut)>;

struct BinaryLoadOptions {
    static constexpr uint64_t kDefaultMaxBytes = 1ull * 1024ull * 1024ull * 1024ull;
    uint64_t maxBytes = kDefaultMaxBytes;
    size_t readChunkBytes = 4ull * 1024ull * 1024ull;
    std::function<bool()> cancelled;
    BinarySharedFileReader sharedFileFallback;
};

// The CPU the image targets, recovered from the format header so the UI can
// auto-pick the right disassembler arch (and so ELF/Mach-O ARM images route to
// Capstone rather than defaulting to x86/x64 off the 32/64-bit class alone).
enum class MachineArch { Unknown, X86, X64, ARM, THUMB, ARM64, MIPS, MIPS64, PPC, PPC64, RISCV, RISCV64, JVM, GML };

enum class SymbolKind : uint8_t {
    Unknown,
    Function,
    Object,
    ThreadLocal,
    IndirectFunction,
};

enum class SymbolBinding : uint8_t { Unknown, Local, Global, Weak, Unique };

enum class SymbolVisibility : uint8_t { Default, Internal, Hidden, Protected, Unknown };

struct ElfDecoderMetadata {
    bool     present = false;
    uint32_t flags = 0;
    bool     riscvCompressed = false; // EF_RISCV_RVC
    bool     mipsMicro = false;        // EF_MIPS_MICROMIPS
};

struct Export {
    uint64_t    ordinal  = 0;
    uint64_t    rva      = 0; // PE RVA; ELF/Mach-O absolute value (image base is zero)
    uint64_t    va       = 0;
    uint64_t    size     = 0; // exact ELF st_size when present
    std::string name;
    std::string forwarder;
    bool        forwarded = false;
    bool        mapped    = false;
    bool        isCode    = false;
    SymbolKind       kind       = SymbolKind::Unknown;
    SymbolBinding    binding    = SymbolBinding::Unknown;
    SymbolVisibility visibility = SymbolVisibility::Unknown;
    bool        elfSymbol      = false;
    bool        machoSymbol    = false;
    bool        dynamicSymbol  = false; // originated in SHT_DYNSYM
    uint16_t    elfVersionIndex = 0;
    std::string elfVersion;
    bool        elfVersionHidden = false;
    bool        elfVersionDefined = false;
};

struct Resource {
    uint32_t    typeId    = 0;   // RT_* when < 0x1000 and not typeNamed
    uint32_t    nameId    = 0;
    uint32_t    langId    = 0;   // LANGID
    std::string typeName;        // decoded string type (when typeNamed)
    std::string name;            // decoded string name (when nameNamed)
    uint32_t    dataRVA   = 0;
    uint32_t    dataSize  = 0;
    uint32_t    codePage  = 0;
    uint64_t    va        = 0;   // imageBase + dataRVA (0 if it would overflow)
    uint64_t    fileOffset= 0;   // index into bytes() when mapped
    bool        mapped    = false;
    bool        typeNamed = false;
    bool        nameNamed = false;
};

struct PeTlsInfo {
    bool        present = false;
    bool        directoryValid = false;
    uint32_t    directoryRVA = 0;
    uint32_t    directorySize = 0;
    uint64_t    rawDataStartVA = 0;
    uint64_t    rawDataEndVA = 0;
    uint64_t    indexVA = 0;
    uint64_t    callbackTableVA = 0;
    uint32_t    zeroFillSize = 0;
    uint32_t    characteristics = 0;
    bool        rawDataRangeValid = false;
    bool        callbackTableMapped = false;
    bool        callbacksTerminated = false;
    bool        callbacksTruncated = false;
    std::vector<uint64_t> callbacks;
};

struct PeDelayImportSymbol {
    uint64_t    iatVA = 0;
    std::string name;
    uint16_t    ordinal = 0;
    bool        byOrdinal = false;
};

struct PeDelayImportDescriptor {
    uint32_t    descriptorRVA = 0;
    uint32_t    attributes = 0;
    uint32_t    timestamp = 0;
    std::string dll;
    uint64_t    moduleHandleVA = 0;
    uint64_t    iatVA = 0;
    uint64_t    importNameTableVA = 0;
    uint64_t    boundIatVA = 0;
    uint64_t    unloadIatVA = 0;
    bool        fieldsAreRVA = false;
    bool        dllNameTerminated = false;
    bool        descriptorValid = false;
    bool        symbolsTerminated = false;
    bool        symbolsTruncated = false;
    std::vector<PeDelayImportSymbol> symbols;
};

struct PeDebugEntry {
    uint32_t characteristics = 0;
    uint32_t timestamp = 0;
    uint16_t majorVersion = 0;
    uint16_t minorVersion = 0;
    uint32_t type = 0;
    uint32_t dataSize = 0;
    uint32_t dataRVA = 0;
    uint32_t dataFileOffset = 0;
    bool     payloadAvailable = false;
    bool     payloadFileOffsetValid = false;
    bool     codeViewRsds = false;
    std::array<uint8_t, 16> codeViewGuidBytes{};
    std::string codeViewGuid;
    uint32_t codeViewAge = 0;
    std::string pdbPath;
    bool     pdbPathTerminated = false;
};

struct PeLoadConfig {
    bool     present = false;
    bool     headerValid = false;
    uint32_t directoryRVA = 0;
    uint32_t directorySize = 0;
    uint32_t declaredSize = 0;
    uint32_t timestamp = 0;
    uint16_t majorVersion = 0;
    uint16_t minorVersion = 0;
    uint16_t dependentLoadFlags = 0;
    bool     dependentLoadFlagsPresent = false;
    uint64_t securityCookieVA = 0;
    bool     securityCookiePresent = false;
    bool     securityCookieMapped = false;
    uint64_t seHandlerTableVA = 0;
    uint64_t seHandlerCount = 0;
    bool     seHandlerTablePresent = false;
    bool     seHandlerTableMapped = false;
    uint64_t guardCfCheckFunctionVA = 0;
    uint64_t guardCfDispatchFunctionVA = 0;
    uint64_t guardCfFunctionTableVA = 0;
    uint64_t guardCfFunctionCount = 0;
    uint32_t guardFlags = 0;
    bool     guardCfCheckPresent = false;
    bool     guardCfDispatchPresent = false;
    bool     guardCfTablePresent = false;
    bool     guardFlagsPresent = false;
    bool     guardCfCheckMapped = false;
    bool     guardCfDispatchMapped = false;
    bool     guardCfTableMapped = false;
};

struct PeRuntimeFunction {
    uint32_t beginRVA = 0;
    uint32_t endRVA = 0;
    uint32_t unwindDataRVA = 0;
    uint64_t beginVA = 0;
    uint64_t endVA = 0;
    bool     rangeValid = false;
    bool     indirectEntry = false;
    bool     unwindInfoValid = false;
    uint8_t  unwindVersion = 0;
    uint8_t  unwindFlags = 0;
    uint8_t  prologSize = 0;
    uint8_t  unwindCodeCount = 0;
    uint8_t  frameRegister = 0;
    uint8_t  frameOffset = 0;
    std::vector<uint16_t> unwindCodeSlots;
    bool     unwindCodesComplete = false;
    uint32_t exceptionHandlerRVA = 0;
    uint64_t exceptionHandlerVA = 0;
    bool     exceptionHandlerPresent = false;
    bool     exceptionHandlerMapped = false;
    bool     chainedInfoPresent = false;
    bool     chainedInfoValid = false;
    uint32_t chainedBeginRVA = 0;
    uint32_t chainedEndRVA = 0;
    uint32_t chainedUnwindDataRVA = 0;
};

struct Import {
    uint64_t iatVA = 0;
    std::string dll, name;
    bool addressKnown = true;
    SymbolKind       kind       = SymbolKind::Unknown;
    SymbolBinding    binding    = SymbolBinding::Unknown;
    SymbolVisibility visibility = SymbolVisibility::Unknown;
    bool dynamicSymbol = false;
    bool delayed = false;
    bool machoSymbol = false;
    uint16_t elfVersionIndex = 0;
    std::string elfVersion;
    bool elfVersionHidden = false;
};

struct ElfRelocation {
    uint64_t offset = 0;
    uint64_t targetVA = 0;
    uint64_t symbolValue = 0;
    int64_t  addend = 0;
    uint32_t type = 0;
    uint32_t symbolIndex = 0;
    std::string symbolName;
    bool hasAddend = false;
    bool targetValid = false;
    bool targetMapped = false;
    bool symbolValid = false;
    bool symbolDefined = false;
    bool pltRelated = false;
    bool gotRelated = false;
};

struct ElfRelocationTable {
    uint32_t sectionIndex = 0;
    uint32_t targetSectionIndex = 0;
    uint32_t symbolTableSectionIndex = 0;
    std::string name;
    uint64_t declaredEntries = 0;
    uint64_t parsedEntries = 0;
    bool hasAddends = false;
    bool valid = false;
    bool complete = false;
    bool truncated = false;
    std::vector<ElfRelocation> entries;
};

enum class ElfLinkageKind : uint8_t { Plt, Got, GotPlt };

struct ElfLinkageSlot {
    uint64_t address = 0;
    bool addressValid = false;
    bool mapped = false;
    bool relocationValid = false;
    uint32_t relocationTableIndex = 0;
    uint32_t relocationEntryIndex = 0;
};

struct ElfLinkageSection {
    uint32_t sectionIndex = 0;
    std::string name;
    ElfLinkageKind kind = ElfLinkageKind::Plt;
    uint64_t address = 0;
    uint64_t size = 0;
    uint64_t entrySize = 0;
    bool addressValid = false;
    bool mapped = false;
    bool complete = true;
    bool truncated = false;
    std::vector<ElfLinkageSlot> slots;
};

struct ElfDynamicDependency {
    std::string name;
    uint32_t dynamicSectionIndex = 0;
    uint64_t stringOffset = 0;
    bool stringValid = false;
};

struct ElfDynamicMetadata {
    bool present = false;
    bool valid = true;
    bool terminated = true;
    bool truncated = false;
    std::vector<ElfDynamicDependency> dependencies;
};

struct ElfVersionDefinition {
    uint16_t index = 0;
    uint16_t flags = 0;
    uint32_t hash = 0;
    std::string name;
    uint32_t sectionIndex = 0;
    bool valid = false;
};

struct ElfVersionRequirement {
    uint16_t index = 0;
    uint16_t flags = 0;
    uint32_t hash = 0;
    std::string name;
    std::string file;
    uint32_t sectionIndex = 0;
    bool valid = false;
};

struct ElfSymbolVersion {
    uint32_t symbolTableSectionIndex = 0;
    uint32_t symbolIndex = 0;
    uint16_t index = 0;
    std::string name;
    std::string file;
    bool hidden = false;
    bool definition = false;
    bool requirement = false;
    bool valid = false;
};

struct ElfVersionMetadata {
    bool definitionsTruncated = false;
    bool requirementsTruncated = false;
    bool symbolsTruncated = false;
    std::vector<ElfVersionDefinition> definitions;
    std::vector<ElfVersionRequirement> requirements;
    std::vector<ElfSymbolVersion> symbols;
};

enum class ElfInitializerKind : uint8_t { Init, Fini, PreinitArray, InitArray, FiniArray };

struct ElfInitializer {
    ElfInitializerKind kind = ElfInitializerKind::Init;
    uint64_t address = 0;
    uint64_t slotVA = 0;
    uint32_t sectionIndex = 0;
    bool addressValid = false;
    bool addressMapped = false;
    bool slotValid = false;
    bool slotMapped = false;
    bool fromDynamic = false;
    bool requiresRelocation = false;
};

struct ElfInitializationMetadata {
    bool truncated = false;
    std::vector<ElfInitializer> entries;
};

struct MachOSlice {
    uint32_t cpuType = 0;
    uint32_t cpuSubtype = 0;
    uint64_t fileOffset = 0;
    uint64_t fileSize = 0;
    uint32_t alignExponent = 0;
    bool is64Bit = false;
    bool bigEndian = false;
    bool structurallyValid = false;
    bool supported = false;
    bool selected = false;
};

struct MachOSymbol {
    uint32_t tableIndex = 0;
    uint64_t value = 0;
    std::string name;
    uint8_t type = 0;
    uint8_t sectionIndex = 0;
    uint16_t description = 0;
    bool external = false;
    bool debug = false;
    bool undefined = false;
    bool mapped = false;
    bool isCode = false;
};

struct MachOBinding {
    uint64_t address = 0;
    uint64_t segmentOffset = 0;
    int64_t addend = 0;
    int32_t libraryOrdinal = 0;
    uint32_t segmentIndex = 0;
    uint8_t type = 0;
    uint8_t symbolFlags = 0;
    std::string library;
    std::string symbol;
    bool addressValid = false;
    bool mapped = false;
    bool weak = false;
    bool lazy = false;
};

struct MachOTrieExport {
    std::string name;
    std::string importName;
    uint64_t address = 0;
    uint64_t flags = 0;
    uint64_t other = 0;
    int32_t libraryOrdinal = 0;
    bool addressValid = false;
    bool mapped = false;
    bool reexport = false;
    bool stubAndResolver = false;
};

enum class MachOInitializerKind : uint8_t { ModInitSection, RoutinesCommand };

struct MachOInitializer {
    MachOInitializerKind kind = MachOInitializerKind::ModInitSection;
    uint64_t slotVA = 0;
    uint64_t targetVA = 0;
    std::string sectionName;
    bool slotValid = false;
    bool targetValid = false;
    bool targetMapped = false;
    bool targetIsCode = false;
};

struct MachOMetadata {
    bool universal = false;
    bool fat64 = false;
    bool containerBigEndian = false;
    bool slicesTruncated = false;
    int32_t selectedSlice = -1;
    bool loadCommandsValid = false;
    bool loadCommandsTruncated = false;
    bool symbolTablePresent = false;
    bool symbolTableValid = false;
    bool symbolsTruncated = false;
    bool bindingsPresent = false;
    bool bindingsValid = false;
    bool bindingsTruncated = false;
    bool exportTriePresent = false;
    bool exportTrieValid = false;
    bool exportTrieTruncated = false;
    bool functionStartsPresent = false;
    bool functionStartsValid = false;
    bool functionStartsTruncated = false;
    bool initializersPresent = false;
    bool initializersValid = false;
    bool initializersTruncated = false;
    std::vector<MachOSlice> slices;
    std::vector<MachOSymbol> symbols;
    std::vector<MachOBinding> bindings;
    std::vector<MachOTrieExport> trieExports;
    std::vector<uint64_t> functionStarts;
    std::vector<MachOInitializer> initializers;
};

} // namespace ds
