// Authored relocation-integrity regressions. No captured target bytes or target
// processes are used; loader relocation arithmetic is modeled on byte vectors.

static Fixture buildRelocationIntegrityFixture(bool is64, bool positiveDelta) {
    Fixture f = buildMappedPe64();
    if (!is64) {
        std::memmove(f.mapped.data() + f.opt + 96,
                     f.mapped.data() + f.opt + 112, 16 * 8);
        std::memmove(f.mapped.data() + 0x178,
                     f.mapped.data() + f.sectionTable, 4 * 40);
        f.sectionTable = 0x178;
        put<uint16_t>(f.mapped, f.pe + 4, 0x14c);
        put<uint16_t>(f.mapped, f.pe + 20, 0xe0);
        put<uint16_t>(f.mapped, f.opt, 0x10b);
        put<uint32_t>(f.mapped, f.opt + 24, 0x2000);
        put<uint32_t>(f.mapped, f.opt + 92, 16);
    }
    f.preferredBase = is64 ? 0x140000000ull : 0x400000ull;
    const uint64_t magnitude = is64 ? 0x40000000ull : 0x10000ull;
    f.runtimeBase = positiveDelta ? f.preferredBase + magnitude : f.preferredBase - magnitude;
    if (is64) put<uint64_t>(f.mapped, f.opt + 24, f.preferredBase);
    else put<uint32_t>(f.mapped, f.opt + 28, static_cast<uint32_t>(f.preferredBase));
    // Keep these cases independent of import and load-config repair policy.
    for (const uint32_t index : {1u, 10u}) {
        const size_t at = f.opt + (is64 ? 112u : 96u) + index * 8u;
        put<uint32_t>(f.mapped, at, 0);
        put<uint32_t>(f.mapped, at + 4, 0);
    }
    return f;
}

static void setIntegrityRelocations(Fixture& f, bool is64,
                                    uint32_t first, uint32_t second, bool splitBlocks) {
    const uint32_t rva = 0x3000;
    const uint32_t size = splitBlocks ? 24u : 12u;
    const size_t dd = f.opt + (is64 ? 112u : 96u) + 5 * 8u;
    put<uint32_t>(f.mapped, dd, rva);
    put<uint32_t>(f.mapped, dd + 4, size);
    std::fill(f.mapped.begin() + rva, f.mapped.begin() + rva + 24, uint8_t{0});
    const uint16_t type = is64 ? 10u : 3u;
    const uint32_t firstPage = first & ~0xfffu;
    put<uint32_t>(f.mapped, rva, firstPage);
    put<uint32_t>(f.mapped, rva + 4, 12);
    put<uint16_t>(f.mapped, rva + 8, static_cast<uint16_t>((type << 12) | (first & 0xfff)));
    if (splitBlocks) {
        put<uint32_t>(f.mapped, rva + 12, second & ~0xfffu);
        put<uint32_t>(f.mapped, rva + 16, 12);
        put<uint16_t>(f.mapped, rva + 20, static_cast<uint16_t>((type << 12) | (second & 0xfff)));
    } else {
        CHECK((second & ~0xfffu) == firstPage);
        put<uint16_t>(f.mapped, rva + 10, static_cast<uint16_t>((type << 12) | (second & 0xfff)));
    }
}

static PeUnpackOptions integrityOptions(const Fixture& f) {
    PeUnpackOptions o;
    o.runtimeImageBase = f.runtimeBase;
    o.restoreIntactImports = false;
    o.rebuildObservedImports = false;
    o.repairLoadConfig = false;
    o.trimZeroTails = false;
    return o;
}

static void checkIntegrityFallback(const Fixture& f, const PeUnpackResult& result,
                                   const char* code, uint32_t preservedRva, uint32_t bytes) {
    CHECK(result.success);
    CHECK(result.outputImageBase == f.runtimeBase);
    CHECK(result.repairs.relocationEntriesNormalized == 0);
    CHECK(hasIssue(result, code));
    if (!result.success) return;
    const DiskPe disk(result.image);
    CHECK(get<uint32_t>(result.image, disk.opt + 16) == 0x1000);
    const size_t at = disk.rvaToOffset(preservedRva);
    CHECK(at != static_cast<size_t>(-1));
    if (at != static_cast<size_t>(-1) && at + bytes <= result.image.size())
        CHECK(std::equal(f.mapped.begin() + preservedRva,
                         f.mapped.begin() + preservedRva + bytes,
                         result.image.begin() + at));
}

static void testRelocationIntegrity() {
    for (const bool is64 : {false, true}) {
        for (const bool positiveDelta : {false, true}) {
            for (const bool splitBlocks : {false, true}) {
                Fixture f = buildRelocationIntegrityFixture(is64, positiveDelta);
                const uint32_t width = is64 ? 8u : 4u;
                const uint32_t overlapOffset = is64 ? 4u : 1u;
                const uint32_t first = 0x1100, second = first + overlapOffset;
                std::fill(f.mapped.begin() + first, f.mapped.begin() + second + width, uint8_t{0});
                if (positiveDelta)
                    std::fill_n(f.mapped.begin() + first, width, uint8_t{0xff});
                const std::vector<uint8_t> preferred(f.mapped.begin() + first,
                                                      f.mapped.begin() + second + width);
                const uint64_t delta = f.runtimeBase - f.preferredBase;
                // Create the capture by applying each authored relocation in
                // loader order. Partial overlaps make inverse order material.
                for (const uint32_t at : {first, second}) {
                    if (is64) put<uint64_t>(f.mapped, at, get<uint64_t>(f.mapped, at) + delta);
                    else put<uint32_t>(f.mapped, at, get<uint32_t>(f.mapped, at) + static_cast<uint32_t>(delta));
                }
                auto incorrectUndo = f.mapped;
                for (const uint32_t at : {first, second}) {
                    if (is64) put<uint64_t>(incorrectUndo, at, get<uint64_t>(incorrectUndo, at) - delta);
                    else put<uint32_t>(incorrectUndo, at, get<uint32_t>(incorrectUndo, at) - static_cast<uint32_t>(delta));
                }
                CHECK(!std::equal(preferred.begin(), preferred.end(), incorrectUndo.begin() + first));
                setIntegrityRelocations(f, is64, first, second, splitBlocks);
                checkIntegrityFallback(f, RebuildMappedPe(f.mapped, integrityOptions(f)),
                                       "relocs-target-overlap", first, width + overlapOffset);

                Fixture duplicate = buildRelocationIntegrityFixture(is64, positiveDelta);
                if (is64) put<uint64_t>(duplicate.mapped, first, duplicate.runtimeBase + 0x1234);
                else put<uint32_t>(duplicate.mapped, first, static_cast<uint32_t>(duplicate.runtimeBase + 0x1234));
                setIntegrityRelocations(duplicate, is64, first, first, splitBlocks);
                checkIntegrityFallback(duplicate,
                                       RebuildMappedPe(duplicate.mapped, integrityOptions(duplicate)),
                                       "relocs-target-overlap", first, width);

                // Adjacent, nonoverlapping targets remain valid, including
                // different blocks and either base-delta direction.
                Fixture adjacent = buildRelocationIntegrityFixture(is64, positiveDelta);
                const uint64_t expected[] = {adjacent.preferredBase + 0x1500,
                                             adjacent.preferredBase + 0x1510};
                for (uint32_t i = 0; i < 2; ++i) {
                    if (is64) put<uint64_t>(adjacent.mapped, first + i * width,
                                            expected[i] + adjacent.runtimeBase - adjacent.preferredBase);
                    else put<uint32_t>(adjacent.mapped, first + i * width,
                                        static_cast<uint32_t>(expected[i] + adjacent.runtimeBase - adjacent.preferredBase));
                }
                setIntegrityRelocations(adjacent, is64, first, first + width, splitBlocks);
                const auto rebuilt = RebuildMappedPe(adjacent.mapped, integrityOptions(adjacent));
                CHECK(rebuilt.success);
                CHECK(rebuilt.outputImageBase == adjacent.preferredBase);
                CHECK(rebuilt.repairs.relocationEntriesNormalized == 2);
                if (rebuilt.success) {
                    const DiskPe disk(rebuilt.image);
                    for (uint32_t i = 0; i < 2; ++i) {
                        const size_t at = disk.rvaToOffset(first + i * width);
                        CHECK(at != static_cast<size_t>(-1));
                        if (at != static_cast<size_t>(-1))
                            CHECK((is64 ? get<uint64_t>(rebuilt.image, at) : get<uint32_t>(rebuilt.image, at)) == expected[i]);
                    }
                }
            }
        }

        // Every case starts with a valid body relocation so fallback must also
        // retire earlier work. Mutating already-read relocation headers or the
        // cached PE layout must never produce a partially normalized output.
        for (const uint32_t target : {0x3000u, 0x3008u, 0x3cu, 0xa8u, 0x188u}) {
            Fixture f = buildRelocationIntegrityFixture(is64, true);
            const uint32_t width = is64 ? 8u : 4u;
            if (is64) put<uint64_t>(f.mapped, 0x1100, f.runtimeBase + 0x1234);
            else put<uint32_t>(f.mapped, 0x1100, static_cast<uint32_t>(f.runtimeBase + 0x1234));
            setIntegrityRelocations(f, is64, 0x1100, target, true);
            checkIntegrityFallback(f, RebuildMappedPe(f.mapped, integrityOptions(f)),
                                   "relocs-metadata-overlap", 0x1100, width);
        }

        // Extra captured bytes do not grant image ownership. A relocation
        // directory or target beyond SizeOfImage cannot normalize the image.
        Fixture extra = buildRelocationIntegrityFixture(is64, true);
        extra.mapped.resize(0x6000, 0);
        const uint32_t width = is64 ? 8u : 4u;
        if (is64) {
            put<uint64_t>(extra.mapped, 0x1100, extra.runtimeBase + 0x1234);
            put<uint64_t>(extra.mapped, 0x5100, extra.runtimeBase + 0x1510);
        } else {
            put<uint32_t>(extra.mapped, 0x1100, static_cast<uint32_t>(extra.runtimeBase + 0x1234));
            put<uint32_t>(extra.mapped, 0x5100, static_cast<uint32_t>(extra.runtimeBase + 0x1510));
        }
        setIntegrityRelocations(extra, is64, 0x1100, 0x5100, true);
        checkIntegrityFallback(extra, RebuildMappedPe(extra.mapped, integrityOptions(extra)),
                               "relocs-unsupported", 0x1100, width);
        const size_t dd = extra.opt + (is64 ? 112u : 96u) + 5 * 8u;
        put<uint32_t>(extra.mapped, dd, 0x5000);
        put<uint32_t>(extra.mapped, dd + 4, 12);
        std::copy_n(extra.mapped.begin() + 0x3000, 12, extra.mapped.begin() + 0x5000);
        checkIntegrityFallback(extra, RebuildMappedPe(extra.mapped, integrityOptions(extra)),
                               "relocs-missing", 0x1100, width);

        // Header slack can hold legitimate relocated data. The structural
        // metadata guard must not blanket-refuse all of SizeOfHeaders.
        Fixture slack = buildRelocationIntegrityFixture(is64, true);
        for (const uint32_t at : {0x1100u, 0x300u}) {
            if (is64) put<uint64_t>(slack.mapped, at, slack.runtimeBase + 0x1234);
            else put<uint32_t>(slack.mapped, at, static_cast<uint32_t>(slack.runtimeBase + 0x1234));
        }
        setIntegrityRelocations(slack, is64, 0x1100, 0x300, true);
        const auto validSlack = RebuildMappedPe(slack.mapped, integrityOptions(slack));
        CHECK(validSlack.success);
        CHECK(validSlack.outputImageBase == slack.preferredBase);
        CHECK(validSlack.repairs.relocationEntriesNormalized == 2);
        if (validSlack.success)
            CHECK((is64 ? get<uint64_t>(validSlack.image, 0x300) : get<uint32_t>(validSlack.image, 0x300)) ==
                  slack.preferredBase + 0x1234);
    }

    // ABSOLUTE padding contributes to the scan bound as well as active entries;
    // an attacker-controlled zero-filled table must not bypass the work budget.
    Fixture large = buildRelocationIntegrityFixture(true, true);
    constexpr uint32_t words = (1u << 20) + 1u;
    constexpr uint32_t directoryBytes = 8u + words * 2u;
    const uint32_t sectionBytes = (directoryBytes + 0xfffu) & ~0xfffu;
    large.mapped.resize(0x3000u + sectionBytes, 0);
    put<uint16_t>(large.mapped, large.pe + 6, 3);
    put<uint32_t>(large.mapped, large.opt + 56, static_cast<uint32_t>(large.mapped.size()));
    setSection(large, 2, ".reloc", 0x3000, sectionBytes, 0x42000040);
    setDirectory(large, 5, 0x3000, directoryBytes);
    std::fill(large.mapped.begin() + 0x3000, large.mapped.end(), uint8_t{0});
    put<uint32_t>(large.mapped, 0x3000, 0x1000);
    put<uint32_t>(large.mapped, 0x3004, directoryBytes);
    put<uint16_t>(large.mapped, 0x3008, 0xa100);
    put<uint64_t>(large.mapped, 0x1100, large.runtimeBase + 0x1234);
    checkIntegrityFallback(large, RebuildMappedPe(large.mapped, integrityOptions(large)),
                           "relocs-entry-cap", 0x1100, 8);
}
