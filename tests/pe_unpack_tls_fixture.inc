// Authored TLS metadata only: no callbacks or reconstructed images are executed.
static Fixture buildTlsDiagnosticFixture(bool is64) {
    Fixture f = buildMappedPe64();
    if (!is64) {
        std::memmove(f.mapped.data() + 0x178, f.mapped.data() + f.sectionTable, 4 * 40);
        f.sectionTable = 0x178;
        put<uint16_t>(f.mapped, f.pe + 4, 0x14c);
        put<uint16_t>(f.mapped, f.pe + 20, 0xe0);
        put<uint16_t>(f.mapped, f.opt, 0x10b);
        put<uint32_t>(f.mapped, f.opt + 92, 16);
        f.preferredBase = 0x400000;
        put<uint32_t>(f.mapped, f.opt + 28, static_cast<uint32_t>(f.preferredBase));
    }
    f.runtimeBase = f.preferredBase;
    const size_t directories = f.opt + (is64 ? 112 : 96);
    std::fill_n(f.mapped.begin() + directories, 16 * 8, uint8_t{0});
    put<uint32_t>(f.mapped, directories + 9 * 8, 0x2500);
    put<uint32_t>(f.mapped, directories + 9 * 8 + 4, is64 ? 40 : 24);
    std::fill_n(f.mapped.begin() + 0x2500, 0x300, uint8_t{0});
    std::fill(f.mapped.begin() + 0x4000, f.mapped.end(), uint8_t{0});
    setSection(f, 3, ".data", 0x4000, 0x1000, 0xc0000040u);
    const uint32_t width = is64 ? 8 : 4;
    auto pointer = [&](uint32_t at, uint64_t value) {
        if (is64) put<uint64_t>(f.mapped, at, value);
        else put<uint32_t>(f.mapped, at, static_cast<uint32_t>(value));
    };
    pointer(0x2500, f.preferredBase + 0x4f00);
    pointer(0x2500 + width, f.preferredBase + 0x4f10);
    pointer(0x2500 + 2 * width, f.preferredBase + 0x4ff8);
    pointer(0x2500 + 3 * width, f.preferredBase + 0x2600);
    pointer(0x2600, f.preferredBase + 0x1050);
    return f;
}

static void testRetainedTlsDiagnostics() {
    for (const bool is64 : {false, true}) {
        const Fixture baseline = buildTlsDiagnosticFixture(is64);
        const uint32_t width = is64 ? 8 : 4;
        const uint32_t structureSize = is64 ? 40 : 24;
        const size_t directory = baseline.opt + (is64 ? 112 : 96) + 9 * 8;
        auto pointer = [&](Fixture& f, uint32_t at, uint64_t value) {
            if (is64) put<uint64_t>(f.mapped, at, value);
            else put<uint32_t>(f.mapped, at, static_cast<uint32_t>(value));
        };
        auto check = [&](const Fixture& f, const char* expected = nullptr) {
            const auto source = f.mapped;
            PeUnpackOptions options;
            options.runtimeImageBase = f.runtimeBase;
            options.normalizeRelocations = false;
            options.restoreIntactImports = false;
            options.rebuildObservedImports = false;
            options.repairLoadConfig = false;
            const auto result = RebuildMappedPe(f.mapped, options);
            CHECK(result.success && !result.repairs.failureArtifactOnly);
            CHECK(f.mapped == source);
            CHECK(result.report.find("runtime startup: UNVERIFIED") != std::string::npos);
            if (expected) CHECK(hasIssue(result, expected));
            else for (const auto& item : result.issues) CHECK(item.code.rfind("tls-", 0) != 0);
            if (result.success) {
                CHECK(get<uint32_t>(result.image, directory) == get<uint32_t>(source, directory));
                CHECK(get<uint32_t>(result.image, directory + 4) == get<uint32_t>(source, directory + 4));
                const DiskPe disk(result.image);
                const size_t metadata = disk.rvaToOffset(0x2500);
                CHECK(metadata != static_cast<size_t>(-1));
                if (metadata != static_cast<size_t>(-1))
                    CHECK(std::equal(source.begin() + 0x2500, source.begin() + 0x2500 + structureSize,
                                     result.image.begin() + metadata));
            }
            return result;
        };
        check(baseline); // template/index remain valid in fully trimmed zero data
        Fixture f = baseline;
        // Low-alignment files map captured gaps as part of their flat image.
        // Keep TLS directory/template/index/list there without false warnings.
        put<uint32_t>(f.mapped, f.opt + 32, 0x200);
        put<uint32_t>(f.mapped, f.opt + 36, 0x200);
        put<uint32_t>(f.mapped, directory, 0x2800);
        std::fill(f.mapped.begin() + 0x2800, f.mapped.begin() + 0x3000, uint8_t{0});
        pointer(f, 0x2800, f.preferredBase + 0x2a00);
        pointer(f, 0x2800 + width, f.preferredBase + 0x2a10);
        pointer(f, 0x2800 + 2 * width, f.preferredBase + 0x2b00);
        pointer(f, 0x2800 + 3 * width, f.preferredBase + 0x2c00);
        pointer(f, 0x2c00, f.preferredBase + 0x1050);
        f.mapped[0x2a00] = 0x6b;
        const auto flat = check(f);
        CHECK(flat.image.size() == f.mapped.size());
        if (flat.image.size() >= 0x3000)
            CHECK(std::equal(f.mapped.begin() + 0x2800, f.mapped.begin() + 0x3000,
                             flat.image.begin() + 0x2800));
#ifdef _WIN32
        if (flat.success) checkLowAlignmentImageMapping(flat.image, f.mapped);
#endif

        f = baseline;
        pointer(f, 0x2500, 0);
        pointer(f, 0x2500 + width, 0);
        pointer(f, 0x2500 + 3 * width, 0);
        check(f); // empty template and absent callback list are valid

        f = baseline;
        pointer(f, 0x2500 + 3 * width, f.preferredBase + 0x4f80);
        f.mapped.resize(0x4300);
        check(f); // emitted virtual zeros supply the template/index/null list
        put<uint32_t>(f.mapped, directory, 0x4600);
        check(f, "tls-directory-invalid"); // the structure itself was not captured

        f = baseline;
        put<uint32_t>(f.mapped, directory, 0x6000);
        check(f, "tls-directory-invalid");
        f = baseline;
        put<uint32_t>(f.mapped, directory + 4, structureSize - 1);
        check(f, "tls-directory-invalid");
        f = baseline;
        put<uint32_t>(f.mapped, directory + 4, 0x400);
        check(f, "tls-directory-invalid"); // declared directory crosses a section gap

        for (int variant = 0; variant < 3; ++variant) {
            f = baseline;
            if (variant == 0) pointer(f, 0x2500 + width, f.preferredBase + 0x4eff);
            if (variant == 1) pointer(f, 0x2500, 0);
            if (variant == 2) {
                pointer(f, 0x2500, f.preferredBase + 0x6000);
                pointer(f, 0x2500 + width, f.preferredBase + 0x6010);
            }
            check(f, "tls-template-invalid");
        }
        f = baseline;
        pointer(f, 0x2500 + 2 * width, f.preferredBase + 0x4ffe);
        check(f, "tls-index-invalid"); // DWORD straddles emitted image end
        f = baseline;
        pointer(f, 0x2500 + 3 * width, f.preferredBase + 0x6000);
        check(f, "tls-callbacks-invalid");
        f = baseline;
        pointer(f, 0x2600, f.preferredBase + 0x6000);
        check(f, "tls-callback-target-invalid");
        f = baseline;
        pointer(f, 0x2500 + 3 * width, f.preferredBase + 0x2800 - width);
        pointer(f, 0x2800 - width, f.preferredBase + 0x1050);
        check(f, "tls-callbacks-invalid"); // no terminator before the mapping gap

        f = baseline;
        pointer(f, 0x2500 + 3 * width, f.preferredBase + 0x4000);
        for (uint32_t i = 0; i < 255; ++i) pointer(f, 0x4000 + i * width, f.preferredBase + 0x1050);
        check(f); // terminator in the last admitted slot
        pointer(f, 0x4000 + 255 * width, f.preferredBase + 0x1050);
        check(f, "tls-callback-cap");

        // Output-base ownership, not membership in the old runtime range, is
        // authoritative after normalization. Missing TLS fixups remain visible.
        f = baseline;
        f.runtimeBase = f.preferredBase + 0x100000;
        pointer(f, 0x2500 + 2 * width, f.runtimeBase + 0x4ff8);
        PeUnpackOptions options;
        options.runtimeImageBase = f.runtimeBase;
        // No relocation directory: fallback keeps the runtime base, so the old
        // preferred-base template and callbacks are now out of the output range.
        const auto fallback = RebuildMappedPe(f.mapped, options);
        CHECK(fallback.success && fallback.outputImageBase == f.runtimeBase);
        CHECK(hasIssue(fallback, "tls-template-invalid"));
        CHECK(hasIssue(fallback, "tls-callbacks-invalid"));
        CHECK(!hasIssue(fallback, "tls-index-invalid"));

        // A partial captured relocation inventory can normalize other bytes
        // while leaving TLS VAs at the old runtime base. Diagnose, do not guess.
        f = baseline;
        f.runtimeBase = f.preferredBase + 0x100000;
        pointer(f, 0x2500, f.runtimeBase + 0x4f00);
        pointer(f, 0x2500 + width, f.runtimeBase + 0x4f10);
        pointer(f, 0x2500 + 2 * width, f.runtimeBase + 0x4ff8);
        pointer(f, 0x2500 + 3 * width, f.runtimeBase + 0x2600);
        const size_t relocationDirectory = f.opt + (is64 ? 112 : 96) + 5 * 8;
        put<uint32_t>(f.mapped, relocationDirectory, 0x3000);
        put<uint32_t>(f.mapped, relocationDirectory + 4, 12);
        put<uint32_t>(f.mapped, 0x3000, 0x1000);
        put<uint32_t>(f.mapped, 0x3004, 12);
        put<uint16_t>(f.mapped, 0x3008, static_cast<uint16_t>(((is64 ? 10 : 3) << 12) | 0x100));
        put<uint16_t>(f.mapped, 0x300a, 0);
        pointer(f, 0x1100, f.runtimeBase + 0x1050);
        options.runtimeImageBase = f.runtimeBase;
        const auto normalized = RebuildMappedPe(f.mapped, options);
        CHECK(normalized.success && normalized.outputImageBase == f.preferredBase);
        CHECK(normalized.repairs.relocationEntriesNormalized == 1);
        CHECK(hasIssue(normalized, "tls-template-invalid"));
        CHECK(hasIssue(normalized, "tls-index-invalid"));
        CHECK(hasIssue(normalized, "tls-callbacks-invalid"));
        const DiskPe disk(normalized.image);
        const size_t metadata = disk.rvaToOffset(0x2500);
        CHECK(metadata != static_cast<size_t>(-1));
        if (metadata != static_cast<size_t>(-1))
            CHECK(std::equal(f.mapped.begin() + 0x2500, f.mapped.begin() + 0x2500 + structureSize,
                             normalized.image.begin() + metadata));
    }
}
