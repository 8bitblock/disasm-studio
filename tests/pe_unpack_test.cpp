#include "Core/PeUnpack.h"

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <limits>
#include <string>
#include <utility>
#include <vector>

using namespace ds;

static int g_failures = 0;

#define CHECK(expr) do { if (!(expr)) { \
    std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #expr); \
    ++g_failures; \
} } while (0)

template <class T>
static void put(std::vector<uint8_t>& bytes, size_t offset, T value) {
    if (offset + sizeof(T) <= bytes.size())
        std::memcpy(bytes.data() + offset, &value, sizeof(T));
}

template <class T>
static T get(const std::vector<uint8_t>& bytes, size_t offset) {
    T value{};
    if (offset + sizeof(T) <= bytes.size())
        std::memcpy(&value, bytes.data() + offset, sizeof(T));
    return value;
}

static void putString(std::vector<uint8_t>& bytes, size_t offset,
                      const char* text, size_t capacity) {
    if (offset + capacity > bytes.size()) return;
    std::memset(bytes.data() + offset, 0, capacity);
    std::memcpy(bytes.data() + offset, text,
                std::min(capacity - 1, std::strlen(text)));
}

struct Fixture {
    std::vector<uint8_t> mapped;
    uint64_t preferredBase = 0x140000000ull;
    uint64_t runtimeBase = 0x180000000ull;
    uint32_t pe = 0x80;
    uint32_t opt = 0x98;
    uint32_t sectionTable = 0x188;
};

static void setDirectory(Fixture& fixture, uint32_t index,
                         uint32_t rva, uint32_t size) {
    const size_t directory = fixture.opt + 112 + index * 8ull;
    put<uint32_t>(fixture.mapped, directory, rva);
    put<uint32_t>(fixture.mapped, directory + 4, size);
}

static void setSection(Fixture& fixture, uint32_t index, const char* name,
                       uint32_t rva, uint32_t size, uint32_t characteristics) {
    const size_t section = fixture.sectionTable + index * 40ull;
    putString(fixture.mapped, section, name, 8);
    put<uint32_t>(fixture.mapped, section + 8, size);  // VirtualSize
    put<uint32_t>(fixture.mapped, section + 12, rva);
    put<uint32_t>(fixture.mapped, section + 16, size); // stale mapped RawSize
    put<uint32_t>(fixture.mapped, section + 20, rva);  // stale mapped RawOffset
    put<uint32_t>(fixture.mapped, section + 36, characteristics);
}

static Fixture buildMappedPe64() {
    Fixture fixture;
    fixture.mapped.assign(0x5000, 0);
    auto& b = fixture.mapped;

    put<uint16_t>(b, 0, 0x5a4d);
    put<uint32_t>(b, 0x3c, fixture.pe);
    put<uint32_t>(b, fixture.pe, 0x00004550);
    const uint32_t coff = fixture.pe + 4;
    put<uint16_t>(b, coff + 0, 0x8664); // AMD64
    put<uint16_t>(b, coff + 2, 4);
    put<uint32_t>(b, coff + 8, 0x4e00); // stale COFF symbol-table file offset
    put<uint32_t>(b, coff + 12, 7);
    put<uint16_t>(b, coff + 16, 0xf0);
    put<uint16_t>(b, coff + 18, 0x0022);

    const uint32_t opt = fixture.opt;
    put<uint16_t>(b, opt + 0, 0x20b);
    put<uint32_t>(b, opt + 16, 0x1000);
    put<uint64_t>(b, opt + 24, fixture.preferredBase);
    put<uint32_t>(b, opt + 32, 0x1000); // SectionAlignment
    put<uint32_t>(b, opt + 36, 0x200);  // FileAlignment
    put<uint32_t>(b, opt + 56, 0x5000); // SizeOfImage
    put<uint32_t>(b, opt + 60, 0x400);  // SizeOfHeaders, room for .dsimp header
    put<uint32_t>(b, opt + 64, 0x12345678); // stale checksum
    put<uint16_t>(b, opt + 68, 3);
    put<uint16_t>(b, opt + 70, 0x4040); // DYNAMIC_BASE | GUARD_CF
    put<uint32_t>(b, opt + 108, 16);

    setSection(fixture, 0, ".text",  0x1000, 0x600, 0x60000020u);
    setSection(fixture, 1, ".rdata", 0x2000, 0x800, 0x40000040u);
    setSection(fixture, 2, ".reloc", 0x3000, 0x200, 0x42000040u);
    setSection(fixture, 3, ".data",  0x4000, 0x200, 0xc0000040u);

    // Executable bytes and a loader-relocated DIR64 pointer.
    b[0x1000] = 0x55;
    b[0x1001] = 0x48;
    b[0x1002] = 0x89;
    b[0x1003] = 0xe5;
    b[0x1050] = 0xc3;
    put<uint64_t>(b, 0x1100, fixture.runtimeBase + 0x1234);

    // One intact original import. Its IAT currently contains a resolved address;
    // restoration must copy the original ILT name thunk back into it.
    setDirectory(fixture, 1, 0x2100, 40);
    put<uint32_t>(b, 0x2100 + 0, 0x2200); // OriginalFirstThunk
    put<uint32_t>(b, 0x2100 + 12, 0x2180);
    put<uint32_t>(b, 0x2100 + 16, 0x2220); // FirstThunk
    putString(b, 0x2180, "KERNEL32.dll", 32);
    put<uint64_t>(b, 0x2200, 0x2250);
    put<uint64_t>(b, 0x2208, 0);
    put<uint16_t>(b, 0x2250, 0);
    putString(b, 0x2252, "ExitProcess", 32);
    put<uint64_t>(b, 0x2220, 0x7fff12345678ull);
    put<uint64_t>(b, 0x2228, 0);

    // Security/bound-import directories are stale in a reconstructed image.
    setDirectory(fixture, 4, 0x4f00, 0x40);
    setDirectory(fixture, 11, 0x2600, 0x20);
    setDirectory(fixture, 6, 0x2500, 28);
    put<uint32_t>(b, 0x2500 + 20, 0x2500); // AddressOfRawData
    put<uint32_t>(b, 0x2500 + 24, 0x444);  // stale PointerToRawData

    // One relocation block: DIR64 at RVA 0x1100 plus ABSOLUTE padding.
    setDirectory(fixture, 5, 0x3000, 12);
    put<uint32_t>(b, 0x3000, 0x1000);
    put<uint32_t>(b, 0x3004, 12);
    put<uint16_t>(b, 0x3008, static_cast<uint16_t>((10u << 12) | 0x100));
    put<uint16_t>(b, 0x300a, 0);

    // IMAGE_LOAD_CONFIG_DIRECTORY64. Three image pointers are repairable and
    // one Guard CF pointer is hostile, forcing conservative CFG clearing.
    setDirectory(fixture, 10, 0x2400, 0xa0);
    put<uint32_t>(b, 0x2400, 0xa0);
    put<uint64_t>(b, 0x2400 + 0x58, fixture.runtimeBase + 0x2600); // cookie
    put<uint64_t>(b, 0x2400 + 0x70, fixture.runtimeBase + 0x2700); // check
    put<uint64_t>(b, 0x2400 + 0x78, 0xdeadbeefcafebabeull);        // invalid dispatch
    put<uint64_t>(b, 0x2400 + 0x80, fixture.runtimeBase + 0x2800); // function table
    put<uint64_t>(b, 0x2400 + 0x88, 7);                           // function count
    put<uint32_t>(b, 0x2400 + 0x90, 0x500);                       // guard flags

    // Observed-IAT slots live in the writable section.
    put<uint64_t>(b, 0x4100, 0x7fff11111111ull);
    put<uint64_t>(b, 0x4108, 0x7fff22222222ull);
    put<uint64_t>(b, 0x4110, 0x7fff33333333ull);
    return fixture;
}

struct DiskPe {
    const std::vector<uint8_t>& bytes;
    uint32_t pe = 0;
    uint32_t coff = 0;
    uint32_t opt = 0;
    uint32_t sections = 0;
    uint16_t sectionCount = 0;

    explicit DiskPe(const std::vector<uint8_t>& image) : bytes(image) {
        pe = get<uint32_t>(bytes, 0x3c);
        coff = pe + 4;
        opt = coff + 20;
        sectionCount = get<uint16_t>(bytes, coff + 2);
        sections = opt + get<uint16_t>(bytes, coff + 16);
    }

    size_t rvaToOffset(uint32_t rva) const {
        const uint32_t headers = get<uint32_t>(bytes, opt + 60);
        if (rva < headers && rva < bytes.size()) return rva;
        for (uint16_t i = 0; i < sectionCount; ++i) {
            const size_t section = sections + i * 40ull;
            const uint32_t va = get<uint32_t>(bytes, section + 12);
            const uint32_t virtualSize = get<uint32_t>(bytes, section + 8);
            const uint32_t rawSize = get<uint32_t>(bytes, section + 16);
            const uint32_t raw = get<uint32_t>(bytes, section + 20);
            const uint64_t span = std::max<uint32_t>(virtualSize, rawSize);
            if (rva >= va && static_cast<uint64_t>(rva - va) < span &&
                rva - va < rawSize && raw <= bytes.size() &&
                rva - va <= bytes.size() - raw)
                return static_cast<size_t>(raw + (rva - va));
        }
        return static_cast<size_t>(-1);
    }

    size_t section(const char* name) const {
        for (uint16_t i = 0; i < sectionCount; ++i) {
            const size_t offset = sections + i * 40ull;
            char actual[9]{};
            if (offset + 8 <= bytes.size())
                std::memcpy(actual, bytes.data() + offset, 8);
            if (std::string(actual) == name) return offset;
        }
        return static_cast<size_t>(-1);
    }

    uint32_t directoryRva(uint32_t index) const {
        return get<uint32_t>(bytes, opt + 112 + index * 8ull);
    }

    uint32_t directorySize(uint32_t index) const {
        return get<uint32_t>(bytes, opt + 112 + index * 8ull + 4);
    }

    std::string rvaString(uint32_t rva) const {
        const size_t offset = rvaToOffset(rva);
        std::string value;
        if (offset == static_cast<size_t>(-1)) return value;
        for (size_t i = offset; i < bytes.size() && bytes[i] && value.size() < 512; ++i)
            value.push_back(static_cast<char>(bytes[i]));
        return value;
    }
};

static bool hasIssue(const PeUnpackResult& result, const char* code) {
    for (const auto& issue : result.issues)
        if (issue.code == code) return true;
    return false;
}

#include "pe_unpack_layout_fixture.inc"
#include "pe_unpack_tls_fixture.inc"
#include "pe_unpack_relocation_fixture.inc"

static void testLoadConfigRelocationProvenance() {
    for (const bool is64 : {false, true}) {
        for (const bool positiveDelta : {false, true}) {
            Fixture fixture = buildMappedPe64();
            if (!is64) {
                // Convert the authored header to PE32; the fixture's section
                // RVAs stay unchanged while its directory/header offsets move.
                std::memmove(fixture.mapped.data() + fixture.opt + 96,
                             fixture.mapped.data() + fixture.opt + 112, 16 * 8);
                std::memmove(fixture.mapped.data() + 0x178,
                             fixture.mapped.data() + fixture.sectionTable, 4 * 40);
                fixture.sectionTable = 0x178;
                put<uint16_t>(fixture.mapped, fixture.pe + 4, 0x14c);
                put<uint16_t>(fixture.mapped, fixture.pe + 20, 0xe0);
                put<uint16_t>(fixture.mapped, fixture.opt, 0x10b);
                put<uint32_t>(fixture.mapped, fixture.opt + 24, 0x10000);
                put<uint32_t>(fixture.mapped, fixture.opt + 92, 16);
            }
            fixture.preferredBase = is64 ? 0x140000000ull : 0x400000ull;
            fixture.runtimeBase = positiveDelta ? fixture.preferredBase + 0x10000
                                                : fixture.preferredBase - 0x10000;
            fixture.mapped.resize(0x30000, 0);
            put<uint32_t>(fixture.mapped, fixture.opt + 56, 0x30000);
            if (is64) put<uint64_t>(fixture.mapped, fixture.opt + 24, fixture.preferredBase);
            else put<uint32_t>(fixture.mapped, fixture.opt + 28, static_cast<uint32_t>(fixture.preferredBase));
            setSection(fixture, 3, ".data", 0x10000, 0x20000, 0xc0000040u);
            auto directory = [&](uint32_t index, uint32_t rva, uint32_t size) {
                const size_t at = fixture.opt + (is64 ? 112 : 96) + index * 8;
                put<uint32_t>(fixture.mapped, at, rva);
                put<uint32_t>(fixture.mapped, at + 4, size);
            };
            auto pointer = [&](uint32_t at, uint64_t value) {
                if (is64) put<uint64_t>(fixture.mapped, at, value);
                else put<uint32_t>(fixture.mapped, at, static_cast<uint32_t>(value));
            };
            const uint32_t offsets64[] = {0x58, 0x70, 0x78, 0x80};
            const uint32_t offsets32[] = {0x3c, 0x48, 0x4c, 0x50};
            const uint32_t* offsets = is64 ? offsets64 : offsets32;
            const uint32_t normalizedRva = positiveDelta ? 0x21000 : 0x11000;
            const uint32_t runtimeRva = positiveDelta ? 0x11020 : 0x21020;
            const uint32_t targets[] = {normalizedRva, normalizedRva + 0x10,
                                        runtimeRva, normalizedRva + 0x30};
            const uint32_t loadConfigSize = is64 ? 0x94 : 0x5c;
            directory(10, 0x2400, loadConfigSize);
            std::fill(fixture.mapped.begin() + 0x2400, fixture.mapped.begin() + 0x24a0, 0);
            put<uint32_t>(fixture.mapped, 0x2400, loadConfigSize);
            for (size_t i = 0; i < 4; ++i)
                pointer(0x2400 + offsets[i], fixture.runtimeBase + targets[i]);
            pointer(0x2400 + (is64 ? 0x88 : 0x54), 7);
            put<uint32_t>(fixture.mapped, 0x2400 + (is64 ? 0x90 : 0x58), 0x500);
            pointer(0x1100, fixture.runtimeBase + 0x1234);

            // Three load-config pointers participate in relocation. The fourth
            // remains a runtime VA which also falls in the preferred image's
            // overlapping range; preferring one address range cannot fix both.
            const uint16_t type = is64 ? 10u : 3u;
            directory(5, 0x3000, 28);
            put<uint32_t>(fixture.mapped, 0x3000, 0x1000);
            put<uint32_t>(fixture.mapped, 0x3004, 12);
            put<uint16_t>(fixture.mapped, 0x3008, static_cast<uint16_t>((type << 12) | 0x100));
            put<uint16_t>(fixture.mapped, 0x300a, 0);
            put<uint32_t>(fixture.mapped, 0x300c, 0x2000);
            put<uint32_t>(fixture.mapped, 0x3010, 16);
            put<uint16_t>(fixture.mapped, 0x3014, static_cast<uint16_t>((type << 12) | (0x400 + offsets[0])));
            put<uint16_t>(fixture.mapped, 0x3016, static_cast<uint16_t>((type << 12) | (0x400 + offsets[1])));
            put<uint16_t>(fixture.mapped, 0x3018, static_cast<uint16_t>((type << 12) | (0x400 + offsets[3])));
            put<uint16_t>(fixture.mapped, 0x301a, 0);

            PeUnpackOptions options;
            options.runtimeImageBase = fixture.runtimeBase;
            options.restoreIntactImports = false;
            options.rebuildObservedImports = false;
            auto checkPointers = [&](const PeUnpackResult& rebuilt, uint64_t expectedBase) {
                CHECK(rebuilt.success);
                CHECK(rebuilt.outputImageBase == expectedBase);
                if (!rebuilt.success) return;
                const DiskPe disk(rebuilt.image);
                const size_t config = disk.rvaToOffset(0x2400);
                const size_t codePointer = disk.rvaToOffset(0x1100);
                CHECK(config != static_cast<size_t>(-1));
                CHECK(codePointer != static_cast<size_t>(-1));
                if (config != static_cast<size_t>(-1)) {
                    for (size_t i = 0; i < 4; ++i) {
                        const uint64_t value = is64 ? get<uint64_t>(rebuilt.image, config + offsets[i])
                                                   : get<uint32_t>(rebuilt.image, config + offsets[i]);
                        CHECK(value == expectedBase + targets[i]);
                    }
                    CHECK(get<uint32_t>(rebuilt.image, config + (is64 ? 0x90 : 0x58)) == 0x500);
                }
                if (codePointer != static_cast<size_t>(-1)) {
                    const uint64_t value = is64 ? get<uint64_t>(rebuilt.image, codePointer)
                                               : get<uint32_t>(rebuilt.image, codePointer);
                    CHECK(value == expectedBase + 0x1234);
                }
            };
            const auto pristine = fixture.mapped;
            const auto rebuilt = RebuildMappedPe(fixture.mapped, options);
            checkPointers(rebuilt, fixture.preferredBase);
            CHECK(rebuilt.repairs.relocationEntriesNormalized == 4);
            CHECK(rebuilt.repairs.loadConfigPointersRepaired == 1);
            CHECK(rebuilt.repairs.loadConfigPointersCleared == 0);
            CHECK(fixture.mapped == pristine);

            // A later bad block rolls back both relocation bytes and their
            // provenance. The runtime-base fallback must preserve every field.
            directory(5, 0x3000, 36);
            put<uint32_t>(fixture.mapped, 0x301c, 0x4000);
            put<uint32_t>(fixture.mapped, 0x3020, 7);
            const auto malformed = RebuildMappedPe(fixture.mapped, options);
            checkPointers(malformed, fixture.runtimeBase);
            CHECK(hasIssue(malformed, "relocs-malformed"));
            CHECK(malformed.repairs.relocationEntriesNormalized == 0);
            CHECK(malformed.repairs.loadConfigPointersRepaired == 0);

            // Repeated or partial-width overlapping relocation writes cannot
            // justify treating one of these pointer fields as normalized once.
            directory(5, 0x3000, 28);
            for (const uint32_t overlap : {0u, is64 ? 4u : 2u}) {
                put<uint16_t>(fixture.mapped, 0x301a,
                    static_cast<uint16_t>((type << 12) | (0x400 + offsets[0] + overlap)));
                const auto duplicate = RebuildMappedPe(fixture.mapped, options);
                checkPointers(duplicate, fixture.runtimeBase);
                CHECK(hasIssue(duplicate, "relocs-load-config-overlap"));
                CHECK(duplicate.repairs.relocationEntriesNormalized == 0);
                CHECK(duplicate.repairs.loadConfigPointersRepaired == 0);
            }
            // Relocations of the directory RVA/size or its declared structure
            // size would invalidate the field-to-provenance binding. Reject
            // them transactionally instead of trusting a mask for new fields.
            put<uint16_t>(fixture.mapped, 0x301a, 0);
            directory(5, 0x3000, 40);
            const uint32_t loadConfigDirectory = fixture.opt + (is64 ? 112 : 96) + 10 * 8;
            for (const uint32_t metadata : {loadConfigDirectory, loadConfigDirectory + 4, 0x2400u}) {
                put<uint32_t>(fixture.mapped, 0x301c, metadata & ~0xfffu);
                put<uint32_t>(fixture.mapped, 0x3020, 12);
                put<uint16_t>(fixture.mapped, 0x3024,
                    static_cast<uint16_t>((type << 12) | (metadata & 0xfffu)));
                put<uint16_t>(fixture.mapped, 0x3026, 0);
                const auto invalidMetadata = RebuildMappedPe(fixture.mapped, options);
                checkPointers(invalidMetadata, fixture.runtimeBase);
                CHECK(hasIssue(invalidMetadata, "relocs-load-config-metadata"));
                CHECK(invalidMetadata.repairs.relocationEntriesNormalized == 0);
                CHECK(invalidMetadata.repairs.loadConfigPointersRepaired == 0);
            }
            // Metadata protection also applies when the original structure is
            // invalid. A negative delta could turn size0x20 into size0x10020,
            // making it look valid only after its untracked fields relocated.
            put<uint32_t>(fixture.mapped, 0x2400, 0x20);
            const auto initiallyInvalid = RebuildMappedPe(fixture.mapped, options);
            checkPointers(initiallyInvalid, fixture.runtimeBase);
            CHECK(hasIssue(initiallyInvalid, "relocs-load-config-metadata"));
            CHECK(hasIssue(initiallyInvalid, "load-config-invalid"));
            CHECK(initiallyInvalid.repairs.relocationEntriesNormalized == 0);
            CHECK(initiallyInvalid.repairs.loadConfigPointersRepaired == 0);
        }
    }
}

static void testObservedImportIdentities() {
    Fixture fixture = buildMappedPe64();
    // Isolate a single observation from unrelated nonzero captured pointers.
    put<uint64_t>(fixture.mapped, 0x4108, 0);
    put<uint64_t>(fixture.mapped, 0x4110, 0);
    const auto pristine = fixture.mapped;
    PeUnpackOptions options;
    options.runtimeImageBase = fixture.runtimeBase;
    const auto baseline = RebuildMappedPe(fixture.mapped, options);
    CHECK(baseline.success);
    const PeUnpackImport legacy{fixture.runtimeBase + 0x4100,
        "KERNEL32.dll", "GetProcAddress", 0, false, 0x7fff11111111ull};
    const PeUnpackImportAlternative named{"KERNEL32.dll", "GetProcAddress", 0, false};
    const PeUnpackImportAlternative alias{"KERNEL32.dll", "GetProcAddressAlias", 0, false};
    const PeUnpackImportAlternative ordinal{"KERNEL32.dll", "", 7, true};
    auto fromAlternatives = [&](std::vector<PeUnpackImportAlternative> alternatives) {
        PeUnpackImport observation;
        observation.slotVA = legacy.slotVA;
        observation.resolvedVA = legacy.resolvedVA;
        observation.alternatives = std::move(alternatives);
        return observation;
    };
    auto rejected = [&](std::vector<PeUnpackImport> observations, const char* diagnostic) {
        options.observedImports = std::move(observations);
        const auto rebuilt = RebuildMappedPe(fixture.mapped, options);
        CHECK(rebuilt.success);
        CHECK(hasIssue(rebuilt, diagnostic));
        CHECK(rebuilt.repairs.importsRebuilt == 0);
        CHECK(rebuilt.repairs.importRunsRebuilt == 0);
        CHECK(rebuilt.repairs.importSlotsRestored == baseline.repairs.importSlotsRestored);
        // No guessed name, terminator write, synthetic section, or directory
        // mutation may survive a rejected identity.
        CHECK(rebuilt.image == baseline.image);
        CHECK(fixture.mapped == pristine);
    };
    auto accepted = [&](std::vector<PeUnpackImport> observations,
                        const char* expectedName, uint16_t expectedOrdinal = 0) {
        options.observedImports = std::move(observations);
        const auto rebuilt = RebuildMappedPe(fixture.mapped, options);
        CHECK(rebuilt.success);
        CHECK(rebuilt.repairs.importsRebuilt == 1);
        CHECK(rebuilt.repairs.importRunsRebuilt == 1);
        CHECK(!hasIssue(rebuilt, "import-ambiguous"));
        CHECK(!hasIssue(rebuilt, "import-incomplete"));
        CHECK(!hasIssue(rebuilt, "import-conflict"));
        CHECK(fixture.mapped == pristine);
        if (!rebuilt.success) return;
        const DiskPe disk(rebuilt.image);
        CHECK(disk.directorySize(1) == 60); // original, new, terminator
        const size_t iat = disk.rvaToOffset(0x4100);
        CHECK(iat != static_cast<size_t>(-1));
        if (iat == static_cast<size_t>(-1)) return;
        const uint64_t thunk = get<uint64_t>(rebuilt.image, iat);
        if (expectedName) {
            CHECK((thunk & 0x8000000000000000ull) == 0);
            CHECK(disk.rvaString(static_cast<uint32_t>(thunk) + 2) == expectedName);
        } else {
            CHECK(thunk == (0x8000000000000000ull | expectedOrdinal));
        }
        CHECK(get<uint64_t>(rebuilt.image, iat + 8) == 0);
    };

    // Address equality is insufficient to choose among distinct export names,
    // even when the legacy scalar fields happen to select one of the aliases.
    rejected({fromAlternatives({named, alias})}, "import-ambiguous");
    auto selectedAlias = legacy;
    selectedAlias.alternatives = {named, alias};
    rejected({selectedAlias}, "import-ambiguous");

    // A single result is not unique when enumeration was incomplete. Empty
    // incomplete evidence also cannot fall back to an apparently unique scalar.
    auto incomplete = fromAlternatives({named});
    incomplete.alternativesComplete = false;
    rejected({incomplete}, "import-incomplete");
    auto incompleteLegacy = legacy;
    incompleteLegacy.alternativesComplete = false;
    rejected({incompleteLegacy}, "import-incomplete");
    auto overCap = fromAlternatives(std::vector<PeUnpackImportAlternative>(33, named));
    rejected({overCap}, "import-incomplete");

    // A complete unique alternative must agree with any supplied scalar
    // identity. Named and ordinal imports are different loader contracts.
    auto scalarConflict = legacy;
    scalarConflict.alternatives = {alias};
    rejected({scalarConflict}, "import-conflict");
    auto scalarOrdinalConflict = legacy;
    scalarOrdinalConflict.alternatives = {ordinal};
    rejected({scalarOrdinalConflict}, "import-conflict");
    rejected({fromAlternatives({named, ordinal})}, "import-ambiguous");
    auto otherOrdinal = ordinal;
    otherOrdinal.ordinal = 8;
    rejected({fromAlternatives({ordinal, otherOrdinal})}, "import-ambiguous");
    auto otherDll = named;
    otherDll.dll = "OTHER.dll";
    rejected({fromAlternatives({named, otherDll})}, "import-ambiguous");
    auto differentlyCasedExport = named;
    differentlyCasedExport.name = "getprocaddress";
    rejected({fromAlternatives({named, differentlyCasedExport})}, "import-ambiguous");

    // Exact duplicate candidates and observations collapse to one loader
    // identity. DLL comparison is case-insensitive; export names are not.
    auto lowerDll = named;
    lowerDll.dll = "kernel32.DLL";
    accepted({legacy}, "GetProcAddress");
    accepted({fromAlternatives({named})}, "GetProcAddress");
    accepted({fromAlternatives({named, lowerDll, named})}, "GetProcAddress");
    accepted({fromAlternatives(std::vector<PeUnpackImportAlternative>(32, named))}, "GetProcAddress");
    accepted({legacy, legacy}, "GetProcAddress");
    accepted(std::vector<PeUnpackImport>(16384, legacy), "GetProcAddress");
    auto equivalent = legacy;
    equivalent.dll = "kernel32.DLL";
    equivalent.alternatives = {lowerDll, named};
    accepted({legacy, equivalent}, "GetProcAddress");
    accepted({fromAlternatives({ordinal, ordinal})}, nullptr, 7);
    auto legacyOrdinal = legacy;
    legacyOrdinal.name.clear();
    legacyOrdinal.ordinal = 7;
    legacyOrdinal.byOrdinal = true;
    accepted({legacyOrdinal}, nullptr, 7);
    // Named import ordinals are metadata, while names attached to ordinal
    // imports are descriptive metadata. Neither changes the loader identity.
    auto namedWithHint = named;
    namedWithHint.ordinal = 19;
    accepted({fromAlternatives({named, namedWithHint})}, "GetProcAddress");
    auto ordinalWithName = ordinal;
    ordinalWithName.name = "DescriptiveExportName";
    accepted({fromAlternatives({ordinal, ordinalWithName})}, nullptr, 7);
    auto scalarOrdinalWithName = legacyOrdinal;
    scalarOrdinalWithName.name = "AnotherDescriptiveName";
    scalarOrdinalWithName.alternatives = {ordinalWithName};
    accepted({scalarOrdinalWithName}, nullptr, 7);

    // A unique alternative must not bypass scalar text bounds or validation,
    // including metadata that is irrelevant to ordinal identity comparison.
    auto invalidScalarName = legacyOrdinal;
    invalidScalarName.name = std::string("bad\0name", 8);
    invalidScalarName.alternatives = {ordinal};
    rejected({invalidScalarName}, "import-rejected");
    rejected({legacyOrdinal, invalidScalarName}, "import-rejected");
    rejected({invalidScalarName, legacyOrdinal}, "import-rejected");
    invalidScalarName.name.assign(513, 'x');
    rejected({invalidScalarName}, "import-rejected");
    auto invalidScalarDll = legacy;
    invalidScalarDll.dll.assign(513, 'x');
    invalidScalarDll.alternatives = {named};
    rejected({invalidScalarDll}, "import-rejected");
    invalidScalarDll.dll = std::string("KERNEL32.dll\0suffix", 19);
    rejected({invalidScalarDll}, "import-rejected");
    auto invalidAlternative = ordinalWithName;
    invalidAlternative.name = "bad\nname";
    const auto invalidAlternatives = fromAlternatives({invalidAlternative});
    rejected({invalidAlternatives, legacyOrdinal}, "import-rejected");
    rejected({legacyOrdinal, invalidAlternatives}, "import-rejected");

    // Conflicts cannot be hidden by input order or by keeping the first
    // observation for an IAT slot.
    auto differentName = legacy;
    differentName.name = alias.name;
    rejected({legacy, differentName}, "import-conflict");
    rejected({differentName, legacy}, "import-conflict");
    rejected({legacy, legacyOrdinal}, "import-conflict");
    auto differentAddress = legacy;
    differentAddress.resolvedVA += 0x100;
    rejected({legacy, differentAddress}, "import-conflict");
    rejected({differentAddress, legacy}, "import-conflict");
    auto missingAddress = legacy;
    missingAddress.resolvedVA = 0;
    accepted({missingAddress, legacy}, "GetProcAddress");
    accepted({legacy, missingAddress}, "GetProcAddress");
    accepted({missingAddress, missingAddress, legacy}, "GetProcAddress");
    // Missing address evidence is compatible with a known address, but cannot
    // reset it and hide a later conflicting nonzero address in any ordering.
    rejected({missingAddress, legacy, differentAddress}, "import-conflict");
    rejected({missingAddress, differentAddress, legacy}, "import-conflict");
    rejected({legacy, missingAddress, differentAddress}, "import-conflict");
    rejected({legacy, differentAddress, missingAddress}, "import-conflict");
    rejected({differentAddress, missingAddress, legacy}, "import-conflict");
    rejected({differentAddress, legacy, missingAddress}, "import-conflict");
    rejected({legacy, incomplete}, "import-incomplete");
    rejected({incomplete, legacy}, "import-incomplete");
    rejected({legacy, selectedAlias}, "import-ambiguous");
    rejected({selectedAlias, legacy}, "import-ambiguous");
    // An uninspected observation tail could contradict an otherwise valid
    // prefix, so exceeding the list cap cannot authorize a prefix-only repair.
    auto overObservationCap = std::vector<PeUnpackImport>(16385, legacy);
    overObservationCap.back().name = alias.name;
    rejected(std::move(overObservationCap), "import-incomplete");

    // An unrelated unique import can still be reconstructed, but must not
    // replace or zero an adjacent rejected observation's captured slot.
    {
        Fixture mixed = fixture;
        const uint64_t ambiguousAddress = 0x7fff55555555ull;
        put<uint64_t>(mixed.mapped, 0x4108, ambiguousAddress);
        const auto before = mixed.mapped;
        auto adjacentAlias = fromAlternatives({named, alias});
        adjacentAlias.slotVA = mixed.runtimeBase + 0x4108;
        adjacentAlias.resolvedVA = ambiguousAddress;
        options.observedImports = {legacy, adjacentAlias};
        const auto rebuilt = RebuildMappedPe(mixed.mapped, options);
        CHECK(rebuilt.success && rebuilt.repairs.importsRebuilt == 1);
        CHECK(hasIssue(rebuilt, "import-ambiguous"));
        CHECK(mixed.mapped == before);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            const size_t iat = disk.rvaToOffset(0x4100);
            CHECK(iat != static_cast<size_t>(-1));
            if (iat != static_cast<size_t>(-1)) {
                const uint64_t thunk = get<uint64_t>(rebuilt.image, iat);
                CHECK(disk.rvaString(static_cast<uint32_t>(thunk) + 2) == "GetProcAddress");
                CHECK(get<uint64_t>(rebuilt.image, iat + 8) == ambiguousAddress);
            }
        }
    }

    // The original intact ILT supplies a real loader identity. Neither an
    // ambiguous address observation nor a contradictory scalar replaces it.
    // Also keep this descriptor reachable when another slot is reconstructed.
    auto coveredAlias = selectedAlias;
    coveredAlias.slotVA = fixture.runtimeBase + 0x2220;
    auto coveredIncomplete = incompleteLegacy;
    coveredIncomplete.slotVA = coveredAlias.slotVA;
    auto coveredConflict = scalarConflict;
    coveredConflict.slotVA = coveredAlias.slotVA;
    for (const bool withNewImport : {false, true}) {
        options.observedImports = {coveredAlias, coveredIncomplete, coveredConflict};
        if (withNewImport) options.observedImports.push_back(legacy);
        const auto rebuilt = RebuildMappedPe(fixture.mapped, options);
        CHECK(rebuilt.success);
        CHECK(rebuilt.repairs.importSlotsRestored == 1);
        CHECK(rebuilt.repairs.importsRebuilt == (withNewImport ? 1u : 0u));
        CHECK(!hasIssue(rebuilt, "import-ambiguous"));
        CHECK(!hasIssue(rebuilt, "import-incomplete"));
        CHECK(!hasIssue(rebuilt, "import-conflict"));
        CHECK(fixture.mapped == pristine);
        if (!withNewImport) CHECK(rebuilt.image == baseline.image);
        if (!rebuilt.success) continue;
        const DiskPe disk(rebuilt.image);
        const size_t descriptors = disk.rvaToOffset(disk.directoryRva(1));
        CHECK(descriptors != static_cast<size_t>(-1));
        if (descriptors != static_cast<size_t>(-1)) {
            CHECK(get<uint32_t>(rebuilt.image, descriptors) == 0x2200);
            CHECK(get<uint32_t>(rebuilt.image, descriptors + 16) == 0x2220);
            CHECK(disk.rvaString(get<uint32_t>(rebuilt.image, descriptors + 12)) == "KERNEL32.dll");
        }
        const size_t iat = disk.rvaToOffset(0x2220);
        CHECK(iat != static_cast<size_t>(-1));
        if (iat != static_cast<size_t>(-1)) {
            CHECK(get<uint64_t>(rebuilt.image, iat) == 0x2250);
            CHECK(get<uint64_t>(rebuilt.image, iat + 8) == 0);
        }
        CHECK(disk.rvaString(0x2252) == "ExitProcess");
    }
}

// Loader stubs rewrite their own in-memory headers (UPX clears the write bit
// after unpacking) and their relocation tables can describe only the stub.
static void testFileSectionDeclarationsAndLoaderOnlyRelocations() {
    const uint32_t dataHeader = 0x188 + 3 * 40 + 36;
    {
        auto fixture = buildMappedPe64();
        put<uint32_t>(fixture.mapped, dataHeader, 0x40000040u); // runtime cleared .data write
        PeUnpackOptions options;
        options.runtimeImageBase = fixture.runtimeBase;
        options.hasOep = true;
        options.oepVA = fixture.runtimeBase + 0x1050;
        options.fileSections = { {0x1000, 0x600, 0x60000020u}, {0x2000, 0x800, 0x40000040u},
                                 {0x3000, 0x200, 0x42000040u}, {0x4000, 0x200, 0xc0000040u} };
        auto result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && result.repairs.sectionWriteRestored == 1 && hasIssue(result, "section-write-restored"));
        CHECK(result.success && (get<uint32_t>(result.image, dataHeader) & 0x80000000u));
        CHECK(result.report.find("write bits restored: 1") != std::string::npos);
        options.fileSections[3].rva = 0x4800; // a different layout is never adopted
        result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && result.repairs.sectionWriteRestored == 0 && hasIssue(result, "file-sections-differ"));
        options.fileSections[3] = {0x4000, 0x200, 0xe0000040u}; // more than the write bit differs
        result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && result.repairs.sectionWriteRestored == 0);
    }
    {
        auto fixture = buildMappedPe64();
        PeUnpackOptions options;
        options.runtimeImageBase = fixture.runtimeBase;
        options.hasOep = true;
        options.oepVA = fixture.runtimeBase + 0x1050;
        options.entryRelocationCoverageRequired = true;
        auto result = RebuildMappedPe(fixture.mapped, options);
        // The DIR64 at .text+0x100 covers the entry section: normal behavior.
        CHECK(result.success && !result.repairs.relocationsStripped);
        CHECK(result.outputImageBase == fixture.preferredBase && result.repairs.relocationEntriesNormalized == 1);
        // Move the only relocation into .data: the table now describes none of
        // the runtime-written entry section.
        put<uint32_t>(fixture.mapped, 0x3000, 0x4000);
        put<uint16_t>(fixture.mapped, 0x3008, static_cast<uint16_t>((10u << 12) | 0x180));
        put<uint64_t>(fixture.mapped, 0x4180, fixture.runtimeBase + 0x4000);
        result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && result.repairs.relocationsStripped && hasIssue(result, "relocs-loader-only"));
        CHECK(result.outputImageBase == fixture.runtimeBase && result.repairs.relocationEntriesNormalized == 0);
        CHECK(get<uint32_t>(result.image, fixture.opt + 112 + 5 * 8) == 0 &&
              get<uint32_t>(result.image, fixture.opt + 112 + 5 * 8 + 4) == 0);
        CHECK(get<uint16_t>(result.image, fixture.pe + 4 + 18) & 0x0001u);   // RELOCS_STRIPPED
        CHECK(!(get<uint16_t>(result.image, fixture.opt + 70) & 0x0040u));  // no DYNAMIC_BASE
        CHECK(get<uint64_t>(result.image, fixture.opt + 24) == fixture.runtimeBase);
        // Without the requirement the historical normalization is unchanged.
        options.entryRelocationCoverageRequired = false;
        result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && !result.repairs.relocationsStripped && result.outputImageBase == fixture.preferredBase);
    }
}

int main() {
    testFileSectionDeclarationsAndLoaderOnlyRelocations();
    // Runtime base zero is explicit captured address evidence, not an absent
    // value. Normal PE shape/coverage/architecture checks still apply.
    {
        auto fixture = buildMappedPe64();
        PeUnpackOptions options;
        options.runtimeImageBase = 0;
        options.normalizeRelocations = false;
        options.hasOep = true;
        options.oepVA = 0x1000;
        const auto result = RebuildMappedPe(fixture.mapped, options);
        CHECK(result.success && result.outputImageBase == 0 && result.entryRVA == 0x1000);
    }
    testZeroTailLayoutPreservesMappedExtent();
    testRetainedTlsDiagnostics();
    testRelocationIntegrity();
    testLoadConfigRelocationProvenance();
    testObservedImportIdentities();
    const Fixture fixture = buildMappedPe64();
    const auto pristine = fixture.mapped;

    PeUnpackOptions options;
    options.runtimeImageBase = fixture.runtimeBase;
    options.hasOep = true;
    options.oepVA = fixture.runtimeBase + 0x1050;
    options.observedImports = {
        {fixture.runtimeBase + 0x4100, "KERNEL32.dll", "GetProcAddress", 0, false, 0x7fff11111111ull},
        {fixture.runtimeBase + 0x4108, "KERNEL32.dll", "", 7, true, 0x7fff22222222ull},
        {fixture.runtimeBase + 0x4110, "USER32.dll", "MessageBoxA", 0, false, 0x7fff33333333ull},
        // Already covered by the validated intact descriptor and must not be
        // duplicated in the synthetic import section.
        {fixture.runtimeBase + 0x2220, "KERNEL32.dll", "ExitProcess", 0, false, 0x7fff12345678ull},
        {fixture.runtimeBase + 0x6000, "BAD.dll", "OutsideImage", 0, false, 0}
    };

    const PeUnpackResult result = RebuildMappedPe(fixture.mapped, options);
    CHECK(fixture.mapped == pristine); // input is immutable
    CHECK(result.success);
    CHECK(!result.repairs.failureArtifactOnly);
    CHECK(result.rawMappedImage == pristine);
    CHECK(result.is64);
    CHECK(result.preferredImageBase == fixture.preferredBase);
    CHECK(result.outputImageBase == fixture.preferredBase);
    CHECK(result.entryRVA == 0x1050);
    CHECK(result.repairs.entryPointChanged);
    CHECK(result.repairs.sectionsRebuilt == 5);
    CHECK(result.repairs.relocationEntriesNormalized == 1);
    CHECK(result.repairs.importSlotsRestored == 1);
    CHECK(result.repairs.importsRebuilt == 3);
    CHECK(result.repairs.importRunsRebuilt == 2);
    CHECK(result.repairs.loadConfigPointersRepaired == 3);
    CHECK(result.repairs.loadConfigPointersCleared == 1);
    CHECK(result.repairs.securityDirectoryCleared);
    CHECK(result.repairs.checksumCleared);
    CHECK(hasIssue(result, "import-rejected"));
    CHECK(hasIssue(result, "cfg-cleared"));
    CHECK(hasIssue(result, "signature-cleared"));
    CHECK(hasIssue(result, "debug-cleared"));
    CHECK(hasIssue(result, "coff-symbols-cleared"));
    CHECK(result.report.find("result: reconstructed") != std::string::npos);
    CHECK(result.report.find("runtime startup: UNVERIFIED") != std::string::npos);

    if (result.success) {
        const DiskPe disk(result.image);
        CHECK(get<uint16_t>(result.image, 0) == 0x5a4d);
        CHECK(get<uint32_t>(result.image, disk.pe) == 0x00004550);
        CHECK(disk.sectionCount == 5);
        CHECK(get<uint32_t>(result.image, disk.opt + 16) == 0x1050);
        CHECK(get<uint64_t>(result.image, disk.opt + 24) == fixture.preferredBase);
        CHECK(get<uint32_t>(result.image, disk.opt + 64) == 0);
        CHECK((get<uint16_t>(result.image, disk.opt + 70) & 0x4000u) == 0);
        CHECK(disk.directoryRva(4) == 0 && disk.directorySize(4) == 0);
        CHECK(disk.directoryRva(6) == 0 && disk.directorySize(6) == 0);
        CHECK(disk.directoryRva(11) == 0 && disk.directorySize(11) == 0);
        CHECK(disk.directoryRva(1) != 0 && disk.directorySize(1) == 80);
        CHECK(disk.directoryRva(12) == 0x2220 && disk.directorySize(12) == 0x10);
        CHECK(get<uint32_t>(result.image, disk.coff + 8) == 0);
        CHECK(get<uint32_t>(result.image, disk.coff + 12) == 0);
        CHECK(get<uint32_t>(result.image, disk.opt + 56) == 0x6000);

        // Every materialized section has a normal aligned disk layout.
        for (uint16_t i = 0; i < disk.sectionCount; ++i) {
            const size_t section = disk.sections + i * 40ull;
            const uint32_t rva = get<uint32_t>(result.image, section + 12);
            const uint32_t rawSize = get<uint32_t>(result.image, section + 16);
            const uint32_t raw = get<uint32_t>(result.image, section + 20);
            CHECK((rva & 0xfffu) == 0);
            if (rawSize) {
                CHECK((rawSize & 0x1ffu) == 0);
                CHECK((raw & 0x1ffu) == 0);
                CHECK(raw <= result.image.size() && rawSize <= result.image.size() - raw);
            }
        }

        const size_t textPointer = disk.rvaToOffset(0x1100);
        CHECK(textPointer != static_cast<size_t>(-1));
        if (textPointer != static_cast<size_t>(-1))
            CHECK(get<uint64_t>(result.image, textPointer) == fixture.preferredBase + 0x1234);

        // The original resolved IAT was restored from its intact ILT and its
        // validated descriptor remains reachable alongside observed imports.
        const size_t oldIat = disk.rvaToOffset(0x2220);
        CHECK(oldIat != static_cast<size_t>(-1));
        if (oldIat != static_cast<size_t>(-1)) {
            CHECK(get<uint64_t>(result.image, oldIat) == 0x2250);
            CHECK(get<uint64_t>(result.image, oldIat + 8) == 0);
        }

        const size_t loadConfig = disk.rvaToOffset(0x2400);
        CHECK(loadConfig != static_cast<size_t>(-1));
        if (loadConfig != static_cast<size_t>(-1)) {
            CHECK(get<uint64_t>(result.image, loadConfig + 0x58) == fixture.preferredBase + 0x2600);
            CHECK(get<uint64_t>(result.image, loadConfig + 0x70) == fixture.preferredBase + 0x2700);
            CHECK(get<uint64_t>(result.image, loadConfig + 0x78) == 0);
            CHECK(get<uint64_t>(result.image, loadConfig + 0x80) == fixture.preferredBase + 0x2800);
            CHECK(get<uint64_t>(result.image, loadConfig + 0x88) == 0);
            CHECK(get<uint32_t>(result.image, loadConfig + 0x90) == 0);
        }

        // Parse the rebuilt descriptors/ILT/IAT directly from their RVAs.
        const uint32_t importRva = disk.directoryRva(1);
        const size_t descriptors = disk.rvaToOffset(importRva);
        CHECK(descriptors != static_cast<size_t>(-1));
        if (descriptors != static_cast<size_t>(-1)) {
            const uint32_t intactIlt = get<uint32_t>(result.image, descriptors + 0);
            const uint32_t intactName = get<uint32_t>(result.image, descriptors + 12);
            const uint32_t intactIat = get<uint32_t>(result.image, descriptors + 16);
            const uint32_t firstIlt = get<uint32_t>(result.image, descriptors + 20);
            const uint32_t firstName = get<uint32_t>(result.image, descriptors + 32);
            const uint32_t firstIat = get<uint32_t>(result.image, descriptors + 36);
            const uint32_t secondIlt = get<uint32_t>(result.image, descriptors + 40);
            const uint32_t secondName = get<uint32_t>(result.image, descriptors + 52);
            const uint32_t secondIat = get<uint32_t>(result.image, descriptors + 56);
            CHECK(disk.rvaString(intactName) == "KERNEL32.dll");
            CHECK(intactIlt == 0x2200);
            CHECK(intactIat == 0x2220);
            CHECK(disk.rvaString(firstName) == "KERNEL32.dll");
            CHECK(disk.rvaString(secondName) == "USER32.dll");
            CHECK(firstIat == 0x4100);
            CHECK(secondIat == 0x4110);

            const size_t firstThunk = disk.rvaToOffset(firstIlt);
            const size_t secondThunk = disk.rvaToOffset(secondIlt);
            CHECK(firstThunk != static_cast<size_t>(-1));
            CHECK(secondThunk != static_cast<size_t>(-1));
            if (firstThunk != static_cast<size_t>(-1)) {
                const uint64_t named = get<uint64_t>(result.image, firstThunk);
                const uint64_t ordinal = get<uint64_t>(result.image, firstThunk + 8);
                CHECK((named & 0x8000000000000000ull) == 0);
                CHECK(disk.rvaString(static_cast<uint32_t>(named) + 2) == "GetProcAddress");
                CHECK(ordinal == (0x8000000000000000ull | 7ull));
                CHECK(get<uint64_t>(result.image, firstThunk + 16) == 0);
                const size_t rebuiltIat = disk.rvaToOffset(firstIat);
                CHECK(rebuiltIat != static_cast<size_t>(-1));
                if (rebuiltIat != static_cast<size_t>(-1)) {
                    CHECK(get<uint64_t>(result.image, rebuiltIat) == named);
                    CHECK(get<uint64_t>(result.image, rebuiltIat + 8) == ordinal);
                }
            }
            if (secondThunk != static_cast<size_t>(-1)) {
                const uint64_t named = get<uint64_t>(result.image, secondThunk);
                CHECK(disk.rvaString(static_cast<uint32_t>(named) + 2) == "MessageBoxA");
                CHECK(get<uint64_t>(result.image, secondThunk + 8) == 0);
            }
        }

        const size_t dsimp = disk.section(".dsimp");
        CHECK(dsimp != static_cast<size_t>(-1));
        if (dsimp != static_cast<size_t>(-1))
            CHECK(get<uint32_t>(result.image, dsimp + 36) == 0xc0000040u);
    }

    // Reconstruction is deterministic down to diagnostics, and never mutates input.
    {
        const PeUnpackResult again = RebuildMappedPe(fixture.mapped, options);
        CHECK(again.success);
        CHECK(again.image == result.image);
        CHECK(again.report == result.report);
        CHECK(again.issues.size() == result.issues.size());
        CHECK(fixture.mapped == pristine);
    }

    // A malformed relocation table is transactional: an early valid block may
    // not leave a half-normalized image when the runtime-base fallback is chosen.
    {
        Fixture malformed = buildMappedPe64();
        setDirectory(malformed, 5, 0x3000, 20);
        put<uint32_t>(malformed.mapped, 0x300c, 0x2000);
        put<uint32_t>(malformed.mapped, 0x3010, 7); // invalid block size after valid block
        PeUnpackOptions fallback;
        fallback.runtimeImageBase = malformed.runtimeBase;
        fallback.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(malformed.mapped, fallback);
        CHECK(rebuilt.success);
        CHECK(rebuilt.outputImageBase == malformed.runtimeBase);
        CHECK(rebuilt.repairs.relocationEntriesNormalized == 0);
        CHECK(hasIssue(rebuilt, "relocs-malformed"));
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            const size_t pointer = disk.rvaToOffset(0x1100);
            CHECK(pointer != static_cast<size_t>(-1));
            if (pointer != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(rebuilt.image, pointer) == malformed.runtimeBase + 0x1234);
            CHECK(get<uint64_t>(rebuilt.image, disk.opt + 24) == malformed.runtimeBase);
            CHECK((get<uint16_t>(rebuilt.image, disk.opt + 70) & 0x40u) == 0);
        }
    }

    // Descriptor walking is bounded by the import directory's declared size.
    // A valid-looking descriptor immediately after that range must never cause
    // its IAT to be rewritten.
    {
        Fixture bounded = buildMappedPe64();
        setDirectory(bounded, 1, 0x2100, 20); // exactly one descriptor
        put<uint32_t>(bounded.mapped, 0x2114 + 0, 0x2260);
        put<uint32_t>(bounded.mapped, 0x2114 + 12, 0x2180);
        put<uint32_t>(bounded.mapped, 0x2114 + 16, 0x2240);
        put<uint64_t>(bounded.mapped, 0x2260, 0x2250);
        put<uint64_t>(bounded.mapped, 0x2268, 0);
        put<uint64_t>(bounded.mapped, 0x2240, 0x7fff88888888ull);
        put<uint64_t>(bounded.mapped, 0x2248, 0);
        PeUnpackOptions opts;
        opts.runtimeImageBase = bounded.runtimeBase;
        opts.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(bounded.mapped, opts);
        CHECK(rebuilt.success);
        CHECK(rebuilt.repairs.importSlotsRestored == 1);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            const size_t firstIat = disk.rvaToOffset(0x2220);
            const size_t outsideIat = disk.rvaToOffset(0x2240);
            CHECK(firstIat != static_cast<size_t>(-1));
            CHECK(outsideIat != static_cast<size_t>(-1));
            if (firstIat != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(rebuilt.image, firstIat) == 0x2250);
            if (outsideIat != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(rebuilt.image, outsideIat) == 0x7fff88888888ull);
            CHECK(disk.directoryRva(11) == 0 && disk.directorySize(11) == 0);
        }
    }

    // ILT restoration is all-or-nothing: an unterminated source or a
    // destination whose terminating slot is not section-backed leaves the IAT
    // byte-identical.
    {
        Fixture unterminated = buildMappedPe64();
        put<uint32_t>(unterminated.mapped, 0x2100, 0x4ff8);
        put<uint64_t>(unterminated.mapped, 0x4ff8, 0x2250);
        PeUnpackOptions opts;
        opts.runtimeImageBase = unterminated.runtimeBase;
        opts.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(unterminated.mapped, opts);
        CHECK(rebuilt.success);
        CHECK(rebuilt.repairs.importSlotsRestored == 0);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            const size_t iat = disk.rvaToOffset(0x2220);
            CHECK(iat != static_cast<size_t>(-1));
            if (iat != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(rebuilt.image, iat) == 0x7fff12345678ull);
        }

        Fixture shortDestination = buildMappedPe64();
        put<uint32_t>(shortDestination.mapped, 0x2100 + 16, 0x41f8);
        put<uint64_t>(shortDestination.mapped, 0x41f8, 0x7fff99999999ull);
        opts.runtimeImageBase = shortDestination.runtimeBase;
        const auto shortRebuilt = RebuildMappedPe(shortDestination.mapped, opts);
        CHECK(shortRebuilt.success);
        CHECK(shortRebuilt.repairs.importSlotsRestored == 0);
        if (shortRebuilt.success) {
            const DiskPe disk(shortRebuilt.image);
            const size_t iat = disk.rvaToOffset(0x41f8);
            CHECK(iat != static_cast<size_t>(-1));
            if (iat != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(shortRebuilt.image, iat) == 0x7fff99999999ull);
        }
    }

    // The loader protects the whole IAT-directory range at once. Keep writable
    // observed slots outside a narrow original IAT so intervening data/code
    // do not become read-only/non-executable during import initialization.
    {
        Fixture narrow = buildMappedPe64();
        setDirectory(narrow, 12, 0x2220, 0x10);
        setSection(narrow, 2, ".middle", 0x3000, 0x200, 0x60000020u);
        PeUnpackOptions opts = options;
        opts.normalizeRelocations = false;
        const auto before = narrow.mapped;
        const auto rebuilt = RebuildMappedPe(narrow.mapped, opts);
        CHECK(narrow.mapped == before);
        CHECK(rebuilt.success && rebuilt.repairs.importsRebuilt == 3);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(disk.directoryRva(12) == 0x2220 && disk.directorySize(12) == 0x10);
            CHECK(get<uint32_t>(rebuilt.image, disk.section(".middle") + 36) == 0x60000020u);
            CHECK(get<uint32_t>(rebuilt.image, disk.section(".data") + 36) == 0xc0000040u);
        }
        // Repair an already broad directory by deriving just the required
        // non-writable thunk range, never retaining a mixed-section span.
        setDirectory(narrow, 12, 0x2220, 0x1f00);
        const auto shrunk = RebuildMappedPe(narrow.mapped, opts);
        CHECK(shrunk.success && shrunk.repairs.importsRebuilt == 3);
        if (shrunk.success) {
            const DiskPe disk(shrunk.image);
            CHECK(disk.directoryRva(12) == 0x2220 && disk.directorySize(12) == 0x10);
        }
    }
    // Expansion within one captured read-only section is safe, including both
    // descriptor terminators. No executable/writable section flags are changed.
    {
        Fixture sameSection = buildMappedPe64();
        setDirectory(sameSection, 12, 0x2220, 0x10);
        put<uint64_t>(sameSection.mapped, 0x2620, 0x7fff11111111ull);
        PeUnpackOptions opts;
        opts.runtimeImageBase = sameSection.runtimeBase;
        opts.observedImports = {{sameSection.runtimeBase + 0x2620, "KERNEL32.dll", "GetProcAddress"}};
        const auto rebuilt = RebuildMappedPe(sameSection.mapped, opts);
        CHECK(rebuilt.success && rebuilt.repairs.importsRebuilt == 1);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(disk.directoryRva(12) == 0x2220 && disk.directorySize(12) == 0x410);
            CHECK(get<uint32_t>(rebuilt.image, disk.section(".rdata") + 36) == 0x40000040u);
        }
    }
    auto rejectedImportLayout = [&](Fixture fixture, PeUnpackOptions opts, const char* why, uint32_t slot) {
        const auto before = fixture.mapped;
        const auto rebuilt = RebuildMappedPe(fixture.mapped, opts);
        CHECK(fixture.mapped == before);
        CHECK(rebuilt.success);
        CHECK(rebuilt.repairs.importsRebuilt == 0 && rebuilt.repairs.importRunsRebuilt == 0);
        CHECK(hasIssue(rebuilt, why) && hasIssue(rebuilt, "imports-partial"));
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(disk.sectionCount == 4);
            CHECK(disk.section(".dsimp") == static_cast<size_t>(-1));
            const size_t offset = disk.rvaToOffset(slot);
            CHECK(offset != static_cast<size_t>(-1));
            if (offset != static_cast<size_t>(-1))
                CHECK(get<uint64_t>(rebuilt.image, offset) == get<uint64_t>(before, slot));
        }
    };
    {
        Fixture separateReadOnly = buildMappedPe64();
        setDirectory(separateReadOnly, 12, 0x2220, 0x10);
        setSection(separateReadOnly, 3, ".data", 0x4000, 0x200, 0x40000040u);
        PeUnpackOptions opts = options;
        rejectedImportLayout(separateReadOnly, opts, "import-iat-protection", 0x4100);

        Fixture executable = buildMappedPe64();
        setDirectory(executable, 1, 0, 0);
        opts.normalizeRelocations = false;
        opts.observedImports = {{executable.runtimeBase + 0x1100, "KERNEL32.dll", "GetProcAddress"}};
        rejectedImportLayout(executable, opts, "import-iat-protection", 0x1100);

        Fixture missingTerminator = buildMappedPe64();
        put<uint64_t>(missingTerminator.mapped, 0x41f8, 0x7fff99999999ull);
        opts.observedImports = {{missingTerminator.runtimeBase + 0x41f8, "KERNEL32.dll", "GetProcAddress"}};
        rejectedImportLayout(missingTerminator, opts, "import-iat-backing", 0x41f8);

        Fixture sharedPage = buildMappedPe64();
        put<uint32_t>(sharedPage.mapped, sharedPage.opt + 32, 0x200);
        setSection(sharedPage, 2, ".middle", 0x2800, 0x200, 0x60000020u);
        setDirectory(sharedPage, 12, 0x2220, 0x10);
        opts.observedImports = {{sharedPage.runtimeBase + 0x4100, "KERNEL32.dll", "GetProcAddress"}};
        rejectedImportLayout(sharedPage, opts, "import-iat-backing", 0x4100);

        Fixture sharedWritablePage = buildMappedPe64();
        put<uint32_t>(sharedWritablePage.mapped, sharedWritablePage.opt + 32, 0x200);
        setSection(sharedWritablePage, 2, ".middle", 0x4200, 0x200, 0x60000020u);
        setDirectory(sharedWritablePage, 12, 0x2220, 0x10);
        opts.observedImports = {{sharedWritablePage.runtimeBase + 0x4100, "KERNEL32.dll", "GetProcAddress"}};
        rejectedImportLayout(sharedWritablePage, opts, "import-iat-backing", 0x4100);
    }
    // When all retained/new thunks are writable, the optional IAT range is not
    // required. The loader can populate each descriptor's own FirstThunk.
    {
        Fixture writable = buildMappedPe64();
        setSection(writable, 1, ".rdata", 0x2000, 0x800, 0xc0000040u);
        const auto rebuilt = RebuildMappedPe(writable.mapped, options);
        CHECK(rebuilt.success && rebuilt.repairs.importsRebuilt == 3);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(disk.directoryRva(12) == 0 && disk.directorySize(12) == 0);
        }
    }

    // A partial relocation-directory tail is malformed, even after a complete
    // valid block, and therefore selects the transactional runtime-base path.
    {
        Fixture trailing = buildMappedPe64();
        setDirectory(trailing, 5, 0x3000, 13);
        PeUnpackOptions opts;
        opts.runtimeImageBase = trailing.runtimeBase;
        opts.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(trailing.mapped, opts);
        CHECK(rebuilt.success);
        CHECK(rebuilt.outputImageBase == trailing.runtimeBase);
        CHECK(rebuilt.repairs.relocationEntriesNormalized == 0);
        CHECK(hasIssue(rebuilt, "relocs-malformed"));
    }

    // A low NumberOfRvaAndSizes does not make the writer scribble over the
    // section table: the physically present import slot is enabled explicitly.
    {
        Fixture lowDirs = buildMappedPe64();
        put<uint32_t>(lowDirs.mapped, lowDirs.opt + 108, 1);
        PeUnpackOptions low = options;
        const auto rebuilt = RebuildMappedPe(lowDirs.mapped, low);
        CHECK(rebuilt.success);
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(get<uint32_t>(rebuilt.image, disk.opt + 108) == 13);
            CHECK(disk.directoryRva(1) != 0 && disk.directorySize(1) == 80);
            CHECK(disk.directoryRva(12) == 0x2220 && disk.directorySize(12) == 0x10);
            CHECK(disk.sectionCount == 5);
            CHECK(disk.section(".text") != static_cast<size_t>(-1));
            CHECK(disk.section(".dsimp") != static_cast<size_t>(-1));
        }
    }

    // A hostile directory count is clamped to the optional-header capacity and
    // the repaired value is persisted into the output header.
    {
        Fixture tooManyDirs = buildMappedPe64();
        put<uint32_t>(tooManyDirs.mapped, tooManyDirs.opt + 108, 99);
        PeUnpackOptions opts;
        opts.runtimeImageBase = tooManyDirs.runtimeBase;
        opts.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(tooManyDirs.mapped, opts);
        CHECK(rebuilt.success);
        CHECK(hasIssue(rebuilt, "directory-count"));
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(get<uint32_t>(rebuilt.image, disk.opt + 108) == 16);
        }
    }

    // Clearing a structurally invalid load-config directory also clears the
    // image-level Guard CF promise.
    {
        Fixture invalidLoadConfig = buildMappedPe64();
        setDirectory(invalidLoadConfig, 10, 0x2400, 4);
        put<uint32_t>(invalidLoadConfig.mapped, 0x2400, 4);
        PeUnpackOptions opts;
        opts.runtimeImageBase = invalidLoadConfig.runtimeBase;
        opts.rebuildObservedImports = false;
        const auto rebuilt = RebuildMappedPe(invalidLoadConfig.mapped, opts);
        CHECK(rebuilt.success);
        CHECK(hasIssue(rebuilt, "load-config-invalid"));
        if (rebuilt.success) {
            const DiskPe disk(rebuilt.image);
            CHECK(disk.directoryRva(10) == 0 && disk.directorySize(10) == 0);
            CHECK((get<uint16_t>(rebuilt.image, disk.opt + 70) & 0x4000u) == 0);
        }
    }

    // Existing entry points receive the same strict captured-section check as
    // analyst-selected OEPs, and malformed section layouts fail atomically.
    {
        Fixture entryHole = buildMappedPe64();
        put<uint32_t>(entryHole.mapped, entryHole.opt + 16, 0x3800);
        PeUnpackOptions opts;
        opts.runtimeImageBase = entryHole.runtimeBase;
        const auto failedEntry = RebuildMappedPe(entryHole.mapped, opts);
        CHECK(!failedEntry.success);
        CHECK(hasIssue(failedEntry, "entry-section"));
        CHECK(failedEntry.rawMappedImage == entryHole.mapped);

        Fixture overlap = buildMappedPe64();
        put<uint32_t>(overlap.mapped, overlap.sectionTable + 40 + 12, 0x1000);
        const auto failedOverlap = RebuildMappedPe(overlap.mapped, opts);
        CHECK(!failedOverlap.success);
        CHECK(hasIssue(failedOverlap, "section-overlap"));

        Fixture badAlignment = buildMappedPe64();
        put<uint32_t>(badAlignment.mapped, badAlignment.opt + 36, 0x100);
        const auto failedAlignment = RebuildMappedPe(badAlignment.mapped, opts);
        CHECK(!failedAlignment.success);
        CHECK(hasIssue(failedAlignment, "alignment"));
    }

    // OEP bounds are strict and failure still returns the captured mapping.
    {
        PeUnpackOptions badOep;
        badOep.runtimeImageBase = fixture.runtimeBase;
        badOep.hasOep = true;
        badOep.oepVA = fixture.runtimeBase + 0x5000;
        const auto failed = RebuildMappedPe(fixture.mapped, badOep);
        CHECK(!failed.success);
        CHECK(failed.image.empty());
        CHECK(failed.rawMappedImage == fixture.mapped);
        CHECK(failed.repairs.failureArtifactOnly);
        CHECK(hasIssue(failed, "oep-range"));
        CHECK(failed.report.find("failure artifact only") != std::string::npos);
    }

    // Structurally hostile captures fail atomically with bounded diagnostics and
    // preserve the raw bytes for an analyst-directed failure dump.
    {
        std::vector<uint8_t> malformed(0x80, 0);
        put<uint16_t>(malformed, 0, 0x5a4d);
        put<uint32_t>(malformed, 0x3c, 0xfffffff0u);
        PeUnpackOptions opts;
        opts.runtimeImageBase = fixture.runtimeBase;
        const auto failed = RebuildMappedPe(malformed, opts);
        CHECK(!failed.success);
        CHECK(failed.image.empty());
        CHECK(failed.rawMappedImage == malformed);
        CHECK(failed.repairs.failureArtifactOnly);
        CHECK(hasIssue(failed, "bad-pe-offset"));
        CHECK(failed.issues.size() <= 256);
        CHECK(failed.report.find("failure artifact only") != std::string::npos);
    }

    if (g_failures == 0)
        std::printf("pe_unpack_test: all checks passed\n");
    else
        std::printf("pe_unpack_test: %d check(s) failed\n", g_failures);
    return g_failures ? 1 : 0;
}
