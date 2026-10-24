// Authored PE layout regression. This fixture contains no captured target bytes.
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

static Fixture buildZeroTailLayoutFixture(uint32_t virtualSize, bool firstByte) {
    Fixture f;
    f.runtimeBase = f.preferredBase;
    f.mapped.assign(0x5000, 0);
    auto& b = f.mapped;
    put<uint16_t>(b, 0, 0x5a4d);
    put<uint32_t>(b, 0x3c, f.pe);
    put<uint32_t>(b, f.pe, 0x4550);
    put<uint16_t>(b, f.pe + 4, 0x8664);
    put<uint16_t>(b, f.pe + 6, 3);
    put<uint16_t>(b, f.pe + 20, 0xf0);
    put<uint16_t>(b, f.pe + 22, 0x23);
    put<uint16_t>(b, f.opt, 0x20b);
    put<uint32_t>(b, f.opt + 4, 0x200);
    put<uint32_t>(b, f.opt + 8, 0x2200);
    put<uint32_t>(b, f.opt + 16, 0x1000);
    put<uint32_t>(b, f.opt + 20, 0x1000);
    put<uint64_t>(b, f.opt + 24, f.preferredBase);
    put<uint32_t>(b, f.opt + 32, 0x1000);
    put<uint32_t>(b, f.opt + 36, 0x200);
    put<uint16_t>(b, f.opt + 40, 6);
    put<uint16_t>(b, f.opt + 48, 6);
    put<uint32_t>(b, f.opt + 56, 0x5000);
    put<uint32_t>(b, f.opt + 60, 0x400);
    put<uint16_t>(b, f.opt + 68, 3);
    put<uint64_t>(b, f.opt + 72, 0x100000);
    put<uint64_t>(b, f.opt + 80, 0x1000);
    put<uint64_t>(b, f.opt + 88, 0x100000);
    put<uint64_t>(b, f.opt + 96, 0x1000);
    put<uint32_t>(b, f.opt + 108, 16);
    setSection(f, 0, ".text", 0x1000, 0x200, 0x60000020);
    setSection(f, 1, ".data", 0x2000, 0x2000, 0xc0000040);
    setSection(f, 2, ".next", 0x4000, 0x200, 0xc0000040);
    put<uint32_t>(b, f.sectionTable + 40 + 8, virtualSize);
    b[0x1000] = 0xc3;
    b[0x2000] = firstByte ? 0xa7 : 0;
    b[0x4000] = 0x5b;
    // TLS template and index are zero-initialized loader data in the final
    // page of the original raw extent. No callback exists or is executed.
    setDirectory(f, 9, 0x1100, 40);
    put<uint64_t>(b, 0x1100, f.preferredBase + 0x3800);
    put<uint64_t>(b, 0x1108, f.preferredBase + 0x3810);
    put<uint64_t>(b, 0x1110, f.preferredBase + 0x3f00);
    return f;
}

#ifdef _WIN32
static void checkZeroTailImageMapping(const std::vector<uint8_t>& image, bool firstByte) {
    wchar_t temporaryDirectory[MAX_PATH + 1]{}, temporaryFile[MAX_PATH + 1]{};
    DWORD length = GetTempPathW(MAX_PATH, temporaryDirectory);
    CHECK(length && length < MAX_PATH);
    if (!length || length >= MAX_PATH) return;
    const UINT created = GetTempFileNameW(temporaryDirectory, L"dsu", 0, temporaryFile);
    CHECK(created != 0);
    if (!created) return;
    HANDLE file = CreateFileW(temporaryFile, GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, CREATE_ALWAYS,
                             FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file == INVALID_HANDLE_VALUE) { DeleteFileW(temporaryFile); return; }
    DWORD written = 0;
    const bool saved = WriteFile(file, image.data(), static_cast<DWORD>(image.size()), &written, nullptr) &&
                       written == image.size() && FlushFileBuffers(file);
    CHECK(saved);
    HANDLE mapping = saved ? CreateFileMappingW(file, nullptr, PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr) : nullptr;
    if (saved && !mapping)
        std::printf("Authored zero-tail SEC_IMAGE_NO_EXECUTE mapping failed: Windows error %lu\n", GetLastError());
    CHECK(mapping != nullptr);
    auto* view = mapping ? static_cast<const uint8_t*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0)) : nullptr;
    CHECK(view != nullptr);
    if (view) {
        // SEC_IMAGE_NO_EXECUTE maps section pages only. It starts no process, resolves no
        // imports, and does not call an entry point or TLS callback.
        for (const uint32_t rva : { 0x2000u, 0x3800u, 0x3f00u, 0x3fffu, 0x4000u }) {
            MEMORY_BASIC_INFORMATION region{};
            const bool queried = VirtualQuery(view + rva, &region, sizeof(region)) == sizeof(region);
            const bool readable = queried && region.State == MEM_COMMIT &&
                                  !(region.Protect & (PAGE_NOACCESS | PAGE_GUARD));
            CHECK(readable);
            if (!readable) continue;
            const uint8_t expected = rva == 0x2000 ? (firstByte ? 0xa7 : 0) : (rva == 0x4000 ? 0x5b : 0);
            CHECK(view[rva] == expected);
        }
        UnmapViewOfFile(view);
    }
    if (mapping) CloseHandle(mapping);
    CloseHandle(file); // FILE_FLAG_DELETE_ON_CLOSE removes only this owned file.
}
#endif

static Fixture buildLowAlignmentFixture(uint32_t alignment, bool zeroFinal, bool reverseHeaders) {
    Fixture f = buildZeroTailLayoutFixture(0x200, true);
    f.mapped.resize(0x3000 + alignment, 0);
    put<uint16_t>(f.mapped, f.pe + 6, 2);
    std::fill_n(f.mapped.begin() + f.sectionTable + 2 * 40, 40, uint8_t{0});
    std::fill_n(f.mapped.begin() + f.opt + 112, 16 * 8, uint8_t{0});
    std::fill(f.mapped.begin() + 0x1000, f.mapped.end(), uint8_t{0});
    put<uint32_t>(f.mapped, f.opt + 4, alignment);
    put<uint32_t>(f.mapped, f.opt + 8, alignment);
    put<uint32_t>(f.mapped, f.opt + 32, alignment);
    put<uint32_t>(f.mapped, f.opt + 36, alignment);
    put<uint32_t>(f.mapped, f.opt + 56, static_cast<uint32_t>(f.mapped.size()));
    put<uint32_t>(f.mapped, f.opt + 60, std::max(0x400u, alignment));
    setSection(f, 0, ".text", 0x1000, alignment, 0x60000020);
    setSection(f, 1, ".data", 0x3000, alignment, 0xc0000040);
    f.mapped[0x1000] = 0xc3;
    f.mapped[0x1000 + alignment - 1] = 0x90;
    f.mapped[0x2000] = 0x6d; // Low-alignment flat mappings include file gaps.
    if (!zeroFinal) {
        f.mapped[0x3000] = 0x5a;
        f.mapped[0x3000 + alignment - 1] = 0xa5;
    }
    if (reverseHeaders)
        for (size_t i = 0; i < 40; ++i)
            std::swap(f.mapped[f.sectionTable + i], f.mapped[f.sectionTable + 40 + i]);
    return f;
}

#ifdef _WIN32
static void checkLowAlignmentImageMapping(const std::vector<uint8_t>& image,
                                         const std::vector<uint8_t>& expected) {
    wchar_t directory[MAX_PATH + 1]{}, path[MAX_PATH + 1]{};
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    CHECK(length && length < MAX_PATH);
    if (!length || length >= MAX_PATH) return;
    const UINT created = GetTempFileNameW(directory, L"dsa", 0, path);
    CHECK(created != 0);
    if (!created) return;
    HANDLE file = CreateFileW(path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, CREATE_ALWAYS,
        FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, nullptr);
    CHECK(file != INVALID_HANDLE_VALUE);
    if (file == INVALID_HANDLE_VALUE) { DeleteFileW(path); return; }
    DWORD written = 0;
    const bool saved = WriteFile(file, image.data(), static_cast<DWORD>(image.size()), &written, nullptr) &&
        written == image.size() && FlushFileBuffers(file);
    CHECK(saved);
    HANDLE mapping = saved ? CreateFileMappingW(file, nullptr,
        PAGE_READONLY | SEC_IMAGE_NO_EXECUTE, 0, 0, nullptr) : nullptr;
    if (saved && !mapping)
        std::printf("Authored low-alignment SEC_IMAGE_NO_EXECUTE mapping failed: Windows error %lu\n", GetLastError());
    CHECK(mapping != nullptr);
    const auto* view = mapping ? static_cast<const uint8_t*>(MapViewOfFile(mapping, FILE_MAP_READ, 0, 0, 0)) : nullptr;
    CHECK(view != nullptr);
    if (view) {
        bool readable = true;
        for (size_t rva = 0x1000; rva < expected.size(); rva += 0x1000) {
            MEMORY_BASIC_INFORMATION region{};
            readable &= VirtualQuery(view + rva, &region, sizeof(region)) == sizeof(region) &&
                        region.State == MEM_COMMIT && !(region.Protect & (PAGE_NOACCESS | PAGE_GUARD));
        }
        CHECK(readable);
        if (readable)
            CHECK(std::memcmp(view + 0x1000, expected.data() + 0x1000, expected.size() - 0x1000) == 0);
        UnmapViewOfFile(view);
    }
    if (mapping) CloseHandle(mapping);
    CloseHandle(file);
}
#endif

static void testLowAlignmentImageLayout() {
    for (const uint32_t alignment : {0x200u, 0x800u}) {
        for (const bool zeroFinal : {false, true}) {
            for (const bool reverseHeaders : {false, true}) {
                const Fixture fixture = buildLowAlignmentFixture(alignment, zeroFinal, reverseHeaders);
                const auto pristine = fixture.mapped;
#ifdef _WIN32
                checkLowAlignmentImageMapping(pristine, pristine);
#endif
                for (const bool trim : {false, true}) {
                    PeUnpackOptions options;
                    options.runtimeImageBase = fixture.runtimeBase;
                    options.trimZeroTails = trim;
                    options.normalizeRelocations = false;
                    options.restoreIntactImports = false;
                    options.rebuildObservedImports = false;
                    options.repairLoadConfig = false;
                    const auto result = RebuildMappedPe(fixture.mapped, options);
                    CHECK(result.success && fixture.mapped == pristine);
                    if (!result.success) continue;
                    CHECK(hasIssue(result, "low-alignment-layout"));
                    CHECK(result.image.size() == pristine.size());
                    const DiskPe disk(result.image);
                    CHECK(get<uint32_t>(result.image, disk.opt + 56) == pristine.size());
                    for (const char* name : {".text", ".data"}) {
                        const size_t section = disk.section(name);
                        CHECK(section != static_cast<size_t>(-1));
                        if (section == static_cast<size_t>(-1)) continue;
                        CHECK(get<uint32_t>(result.image, section + 20) == get<uint32_t>(result.image, section + 12));
                        CHECK(get<uint32_t>(result.image, section + 16) == alignment);
                    }
                    if (result.image.size() >= pristine.size())
                        CHECK(std::equal(pristine.begin() + 0x1000, pristine.end(), result.image.begin() + 0x1000));
#ifdef _WIN32
                    checkLowAlignmentImageMapping(result.image, pristine);
#endif
                }
            }
        }
    }
    // A flat image can retain mapped file bytes after the final section, up
    // to its original SizeOfImage. They must not vanish when sections repack.
    Fixture trailing = buildLowAlignmentFixture(0x200, false, false);
    trailing.mapped.resize(0x4000, 0);
    put<uint32_t>(trailing.mapped, trailing.opt + 56, 0x4000);
    trailing.mapped[0x3e00] = 0x7b;
#ifdef _WIN32
    checkLowAlignmentImageMapping(trailing.mapped, trailing.mapped);
#endif
    for (const bool shortCapture : {false, true}) {
        auto captured = trailing.mapped;
        auto expected = trailing.mapped;
        if (shortCapture) {
            captured.resize(0x3100);
            std::fill(expected.begin() + 0x3100, expected.end(), uint8_t{0});
        }
        PeUnpackOptions options;
        options.runtimeImageBase = trailing.runtimeBase;
        options.normalizeRelocations = false;
        options.restoreIntactImports = false;
        options.rebuildObservedImports = false;
        options.repairLoadConfig = false;
        const auto result = RebuildMappedPe(captured, options);
        CHECK(result.success);
        CHECK(result.image.size() == expected.size());
        CHECK(hasIssue(result, "short-capture") == shortCapture);
        if (!result.success) continue;
        const DiskPe disk(result.image);
        CHECK(get<uint32_t>(result.image, disk.opt + 56) == expected.size());
        if (result.image.size() >= expected.size())
            CHECK(std::equal(expected.begin() + 0x1000, expected.end(), result.image.begin() + 0x1000));
#ifdef _WIN32
        checkLowAlignmentImageMapping(result.image, expected);
#endif
    }
    // A sparse claimed layout must not make the low-alignment writer allocate
    // beyond its 512 MiB output budget. This fixture itself stays only 0x3200 bytes.
    Fixture capped = buildLowAlignmentFixture(0x200, false, false);
    put<uint32_t>(capped.mapped, capped.opt + 56, 0x20000200);
    put<uint32_t>(capped.mapped, capped.sectionTable + 40 + 12, 0x20000000);
    PeUnpackOptions options;
    options.runtimeImageBase = capped.runtimeBase;
    options.normalizeRelocations = false;
    options.restoreIntactImports = false;
    options.rebuildObservedImports = false;
    options.repairLoadConfig = false;
    const auto result = RebuildMappedPe(capped.mapped, options);
    CHECK(!result.success && result.image.empty() && result.repairs.failureArtifactOnly);
    CHECK(result.rawMappedImage == capped.mapped);
    CHECK(hasIssue(result, "disk-layout"));
}

static void testZeroTailLayoutPreservesMappedExtent() {
    testLowAlignmentImageLayout();
    for (const uint32_t originalVirtualSize : { 0u, 0x100u, 0x1000u }) {
        for (const bool firstByte : { false, true }) {
            const Fixture f = buildZeroTailLayoutFixture(originalVirtualSize, firstByte);
            const auto original = f.mapped;
            for (const bool trim : { false, true }) {
                PeUnpackOptions options;
                options.runtimeImageBase = f.runtimeBase;
                options.trimZeroTails = trim;
                options.normalizeRelocations = false;
                options.restoreIntactImports = false;
                options.rebuildObservedImports = false;
                options.repairLoadConfig = false;
                const auto result = RebuildMappedPe(f.mapped, options);
                CHECK(result.success);
                CHECK(f.mapped == original);
                if (!result.success) continue;
                const DiskPe disk(result.image);
                const size_t data = disk.section(".data");
                const size_t next = disk.section(".next");
                CHECK(data != static_cast<size_t>(-1) && next != static_cast<size_t>(-1));
                if (data == static_cast<size_t>(-1) || next == static_cast<size_t>(-1)) continue;
                const uint32_t virtualSize = get<uint32_t>(result.image, data + 8);
                const uint32_t rawSize = get<uint32_t>(result.image, data + 16);
                const uint32_t rawOffset = get<uint32_t>(result.image, data + 20);
                const uint32_t mappedSize = std::max(virtualSize, rawSize);
                CHECK(mappedSize >= std::max(originalVirtualSize, 0x2000u));
                CHECK(get<uint32_t>(result.image, data + 12) == 0x2000);
                CHECK(get<uint32_t>(result.image, next + 12) == 0x4000);
                CHECK(get<uint32_t>(result.image, disk.opt + 56) == 0x5000);
                const size_t entryOffset = disk.rvaToOffset(0x1000);
                const size_t nextOffset = disk.rvaToOffset(0x4000);
                CHECK(entryOffset < result.image.size() && result.image[entryOffset] == 0xc3);
                CHECK(nextOffset < result.image.size() && result.image[nextOffset] == 0x5b);
                if (!trim) CHECK(virtualSize == originalVirtualSize && rawSize == 0x2000);
                else CHECK(rawSize < 0x2000);
                CHECK(rawOffset <= result.image.size() && rawSize <= result.image.size() - rawOffset);
                if (mappedSize >= 0x2000 && rawOffset <= result.image.size() && rawSize <= result.image.size() - rawOffset) {
                    bool same = true;
                    for (uint32_t offset = 0; offset < 0x2000; ++offset) {
                        const uint8_t value = offset < rawSize ? result.image[rawOffset + offset] : 0;
                        same &= value == original[0x2000 + offset];
                    }
                    CHECK(same); // retained raw bytes plus new virtual zero tail
                }
                CHECK(disk.directoryRva(9) == 0x1100 && disk.directorySize(9) == 40);
                const size_t tls = disk.rvaToOffset(0x1100);
                CHECK(tls != static_cast<size_t>(-1));
                if (tls != static_cast<size_t>(-1)) {
                    CHECK(get<uint64_t>(result.image, tls) == f.preferredBase + 0x3800);
                    CHECK(get<uint64_t>(result.image, tls + 8) == f.preferredBase + 0x3810);
                    CHECK(get<uint64_t>(result.image, tls + 16) == f.preferredBase + 0x3f00);
                    CHECK(mappedSize >= 0x1f04); // complete DWORD TLS index stays mapped
                }
#ifdef _WIN32
                if (originalVirtualSize == 0) checkZeroTailImageMapping(result.image, firstByte);
#endif
            }
        }
    }

    // When the trimmed section is last, losing its raw extent also contracts
    // SizeOfImage. No later section is present to hide that second regression.
    for (const bool firstByte : { false, true }) {
        Fixture f = buildZeroTailLayoutFixture(0, firstByte);
        put<uint16_t>(f.mapped, f.pe + 6, 2);
        put<uint32_t>(f.mapped, f.opt + 56, 0x4000);
        std::fill_n(f.mapped.begin() + f.sectionTable + 2 * 40, 40, uint8_t{0});
        f.mapped.resize(0x4000);
        PeUnpackOptions options;
        options.runtimeImageBase = f.runtimeBase;
        options.trimZeroTails = true;
        options.normalizeRelocations = false;
        options.restoreIntactImports = false;
        options.rebuildObservedImports = false;
        options.repairLoadConfig = false;
        const auto result = RebuildMappedPe(f.mapped, options);
        CHECK(result.success);
        if (!result.success) continue;
        const DiskPe disk(result.image);
        CHECK(disk.sectionCount == 2);
        const size_t data = disk.section(".data");
        CHECK(data != static_cast<size_t>(-1));
        if (data == static_cast<size_t>(-1)) continue;
        const uint32_t virtualSize = get<uint32_t>(result.image, data + 8);
        const uint32_t rawSize = get<uint32_t>(result.image, data + 16);
        CHECK(std::max(virtualSize, rawSize) == 0x2000);
        CHECK(rawSize < 0x2000);
        CHECK(get<uint32_t>(result.image, disk.opt + 56) == 0x4000);
    }
}
