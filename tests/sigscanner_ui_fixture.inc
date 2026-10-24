#include "Core/AnalysisJobs.h"

// The FILE worker searches every saved byte, including bytes that have no VA.
// Authored data only: this fixture never executes or attaches to an image.
static void checkSigScannerFileOnlyWorker(const std::string& rawPath) { ds::SignatureUiFixtureAccess::checkSigScannerFileOnlyWorker(rawPath); }

void ds::SignatureUiFixtureAccess::checkSigScannerFileOnlyWorker(const std::string& rawPath) {
    const std::string path = rawPath + ".overlay.exe";
    constexpr size_t chunk = 4u << 20;
    constexpr size_t sectionSize = 1u << 20;
    constexpr size_t overlay = 0x200 + sectionSize;
    std::vector<uint8_t> bytes(chunk + 64, 0);
    IMAGE_DOS_HEADER dos{};
    dos.e_magic = IMAGE_DOS_SIGNATURE;
    dos.e_lfanew = 0x80;
    std::memcpy(bytes.data(), &dos, sizeof(dos));
    IMAGE_NT_HEADERS64 nt{};
    nt.Signature = IMAGE_NT_SIGNATURE;
    nt.FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt.FileHeader.NumberOfSections = 1;
    nt.FileHeader.SizeOfOptionalHeader = sizeof(nt.OptionalHeader);
    nt.FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;
    nt.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt.OptionalHeader.ImageBase = 0x140000000;
    nt.OptionalHeader.AddressOfEntryPoint = 0x1000;
    nt.OptionalHeader.BaseOfCode = 0x1000;
    nt.OptionalHeader.SectionAlignment = 0x1000;
    nt.OptionalHeader.FileAlignment = 0x200;
    nt.OptionalHeader.SizeOfHeaders = 0x200;
    nt.OptionalHeader.SizeOfImage = 0x1000 + sectionSize;
    nt.OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    std::memcpy(bytes.data() + 0x80, &nt, sizeof(nt));
    IMAGE_SECTION_HEADER section{};
    std::memcpy(section.Name, ".text", 5);
    section.Misc.VirtualSize = section.SizeOfRawData = sectionSize;
    section.VirtualAddress = 0x1000;
    section.PointerToRawData = 0x200;
    section.Characteristics = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ;
    std::memcpy(bytes.data() + 0x80 + sizeof(nt), &section, sizeof(section));
    bytes[0x200] = 0xc3;
    const uint8_t pattern[] = {0xde, 0xad, 0xbe, 0xef};
    const std::vector<size_t> offsets = {0x220, overlay, chunk - 1, bytes.size() - sizeof(pattern)};
    for (const size_t offset : offsets)
        std::memcpy(bytes.data() + offset, pattern, sizeof(pattern));
    const uint8_t cappedPattern[] = {0xf1, 0xe2, 0xd3, 0xc4};
    for (size_t i = 0; i < 4097; ++i)
        std::memcpy(bytes.data() + overlay + 0x100 + i * sizeof(cappedPattern), cappedPattern, sizeof(cappedPattern));
    constexpr char afterPrefix[] = "unique-after-preview";
    constexpr size_t prefixOffset = 0x280;
    constexpr size_t prefixBytes = 700;
    std::fill_n(bytes.begin() + prefixOffset, prefixBytes, uint8_t{'x'});
    std::memcpy(bytes.data() + prefixOffset + prefixBytes, afterPrefix, sizeof(afterPrefix));
    constexpr size_t inventoryOffset = 0x1000;
    for (size_t i = 0; i < kDefaultStringScanCap + 1; ++i)
        std::memcpy(bytes.data() + inventoryOffset + i * 5, "item", 5);
    constexpr char afterInventory[] = "unique-after-inventory";
    constexpr size_t afterInventoryOffset = inventoryOffset + (kDefaultStringScanCap + 1) * 5;
    std::memcpy(bytes.data() + afterInventoryOffset, afterInventory, sizeof(afterInventory));
    {
        std::ofstream output(path, std::ios::binary);
        output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        CHECK(output.good());
    }
    AppContext ctx;
    CHECK(ctx.beginBinaryLoadPath(path));
    bool loaded = false;
    for (int i = 0; i < 1000; ++i) {
        const auto outcome = ctx.pollBinaryLoad();
        if (outcome.completed) { loaded = outcome.success; break; }
        Sleep(2);
    }
    CHECK(loaded);
    CHECK(ctx.applyPendingDocumentCommand().success);
    ctx.staticAnalysis().cancelAndWaitIdle();
    bool inventoryTruncated = false;
    const auto strings = ScanStringsImage(ctx.staticBinary(), kDefaultStringScanCap,
        nullptr, &inventoryTruncated);
    CHECK(inventoryTruncated && strings.size() == kDefaultStringScanCap);
    CHECK(std::none_of(strings.begin(), strings.end(), [&](const StrResult& value) {
        return value.text.find(afterPrefix) != std::string::npos ||
               value.text.find(afterInventory) != std::string::npos;
    }));
    CHECK(std::any_of(strings.begin(), strings.end(), [](const StrResult& value) {
        return value.address == 0x140001080 && value.textTruncated && value.text.size() == 512;
    }));
    const auto owner = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
        ctx.staticBinary().loaded(), ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    auto scan = [&](const char* query) {
        std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "%s", query);
        tab.scan(ctx);
        for (int i = 0; i < 1000 && tab.workerPending_; ++i) {
            tab.pollWorker(ctx, owner, ctx.debug.snapshot());
            Sleep(2);
        }
        CHECK(!tab.workerPending_ && tab.workerStatus_.empty());
    };
    scan("DE AD BE EF");
    CHECK(tab.scanCompleted_ && tab.results_.size() == 4 && !tab.truncated_);
    CHECK(!tab.results_.empty() && tab.results_.front().address == 0x140001020);
    if (tab.results_.size() == offsets.size()) {
        for (size_t i = 0; i < offsets.size(); ++i) {
            CHECK(tab.results_[i].hasFileOffset && tab.results_[i].fileOffset == offsets[i]);
            CHECK(!tab.results_[i].live && tab.results_[i].hasVA == (i == 0));
        }
    }
    for (const auto& literal : {std::pair{afterPrefix, prefixOffset + prefixBytes},
                               std::pair{afterInventory, afterInventoryOffset}}) {
        std::string query;
        for (const unsigned char value : std::string_view(literal.first)) {
            char byte[4]; std::snprintf(byte, sizeof(byte), "%02X ", value);
            query += byte;
        }
        scan(query.c_str());
        CHECK(tab.results_.size() == 1 && !tab.truncated_);
        if (tab.results_.size() == 1) {
            CHECK(tab.results_.front().hasVA && tab.results_.front().hasFileOffset);
            CHECK(tab.results_.front().fileOffset == literal.second);
            CHECK(tab.results_.front().address == 0x140000000 + 0x1000 + literal.second - 0x200);
        }
    }
    scan("F1 E2 D3 C4");
    CHECK(tab.scanCompleted_ && tab.results_.size() == 4096 && tab.truncated_ && tab.scanPartial_);
    CHECK(tab.scanCoverageStatus_.find("additional FILE matches may exist") != std::string::npos);
    if (tab.results_.size() == 4096) {
        CHECK(!tab.results_.front().hasVA && !tab.results_.back().hasVA);
        CHECK(tab.results_.front().fileOffset == overlay + 0x100);
        CHECK(tab.results_.back().fileOffset == overlay + 0x100 + 4095 * sizeof(cappedPattern));
    }

}

static void checkSigScannerLivePatternCore() { ds::SignatureUiFixtureAccess::checkSigScannerLivePatternCore(); }

void ds::SignatureUiFixtureAccess::checkSigScannerLivePatternCore() {
    // Inclusive spans: the final representable VA owns one byte, never two.
    {
        SigPattern pattern;
        CHECK(ParseSignature("00", pattern));
        SigScannerTab::WorkerResult result;
        int reads = 0;
        auto reader = [&](uint64_t address, void* output, size_t count) {
            ++reads;
            CHECK(address == UINT64_MAX && count == 1);
            static_cast<uint8_t*>(output)[0] = 0;
            return size_t{1};
        };
        CHECK(SigScannerTab::scanLivePatternRanges(
            {{UINT64_MAX, 1, "final byte"}}, pattern, "00", reader,
            [] { return true; }, {}, {}, result, 16, 4));
        CHECK(reads == 1 && result.error.empty() && result.results.size() == 1);
        CHECK(!result.results.empty() && result.results.front().address == UINT64_MAX && result.results.front().live);
        CHECK(result.scopeBytes == 1 && result.attemptedBytes == 1 && result.scannedBytes == 1);
        CHECK(result.partialChunks == 0 && result.unreadableChunks == 0);
        reads = 0;
        CHECK(SigScannerTab::scanLivePatternRanges(
            {{UINT64_MAX, 2, "overflow"}}, pattern, "00", reader,
            [] { return true; }, {}, {}, result, 16, 4));
        CHECK(reads == 0 && result.results.empty());
        CHECK(result.error.find("overflows") != std::string::npos);
    }

    constexpr uint64_t base = 0x10000000ull;
    SigPattern boundaryPattern;
    CHECK(ParseSignature("DE AD ? EF", boundaryPattern));
    {
        std::vector<uint8_t> memory(20, 0x11);
        memory[6] = 0xDE;
        memory[7] = 0xAD;
        memory[8] = 0x7C;
        memory[9] = 0xEF;
        SigScannerTab::WorkerResult result;
        uint64_t progressDone = 0;
        uint64_t progressTotal = 0;
        size_t reads = 0;
        const bool completed = SigScannerTab::scanLivePatternRanges(
            {{base, memory.size(), "fixture [rw-]"}}, boundaryPattern,
            "DE AD ? EF",
            [&](uint64_t address, void* output, size_t wanted) {
                ++reads;
                if (address < base || address - base >= memory.size()) return size_t{0};
                const size_t offset = static_cast<size_t>(address - base);
                const size_t got = (std::min)(wanted, memory.size() - offset);
                std::memcpy(output, memory.data() + offset, got);
                return got;
            },
            [] { return true; },
            [&](uint64_t done, uint64_t total) {
                progressDone = done;
                progressTotal = total;
            },
            std::stop_token{}, result, 4096, 8);
        CHECK(completed && result.error.empty());
        CHECK(reads == 3);
        CHECK(result.results.size() == 1);
        CHECK(result.results.front().address == base + 6);
        CHECK(result.results.front().sig == "DE AD ? EF");
        CHECK(result.results.front().module == "fixture [rw-]" &&
              result.results.front().live);
        CHECK(result.scopeBytes == memory.size() &&
              result.attemptedBytes == memory.size() &&
              result.scannedBytes == memory.size());
        CHECK(result.partialChunks == 0 && result.unreadableChunks == 0 &&
              !result.truncated);
        CHECK(progressDone == memory.size() && progressTotal == memory.size());
        bool partial = true;
        const std::string coverage = SigScannerTab::formatLiveCoverage(result, partial);
        CHECK(!partial && coverage.find("complete") != std::string::npos);
    }

    // The former 512 MiB budget is exercised without allocating a process-sized
    // fixture: each bounded read exposes only its first byte, and the sole match
    // lives in the first chunk beyond that old cutoff.
    {
        SigPattern bytePattern;
        CHECK(ParseSignature("AB", bytePattern));
        constexpr uint64_t oldLimit = 512ull << 20;
        constexpr uint64_t chunk = 1ull << 20;
        constexpr uint64_t rangeSize = oldLimit + chunk;
        constexpr uint64_t largeBase = 0x100000000ull;
        SigScannerTab::WorkerResult result;
        size_t reads = 0;
        const bool completed = SigScannerTab::scanLivePatternRanges(
            {{largeBase, rangeSize, "large fixture"}}, bytePattern, "AB",
            [&](uint64_t address, void* output, size_t wanted) {
                ++reads;
                if (!wanted) return size_t{0};
                static_cast<uint8_t*>(output)[0] =
                    address == largeBase + oldLimit ? 0xAB : 0;
                return size_t{1};
            },
            [] { return true; }, {}, std::stop_token{}, result, 4096,
            static_cast<size_t>(chunk));
        CHECK(completed && result.error.empty() && !result.truncated);
        CHECK(reads == 513);
        CHECK(result.scopeBytes == rangeSize && result.attemptedBytes == rangeSize);
        CHECK(result.scannedBytes == 513 && result.partialChunks == 513);
        CHECK(result.results.size() == 1 &&
              result.results.front().address == largeBase + oldLimit);
    }

    {
        SigPattern repeatedPattern;
        CHECK(ParseSignature("AA", repeatedPattern));
        std::vector<uint8_t> memory(5000, 0xAA);
        SigScannerTab::WorkerResult result;
        const bool completed = SigScannerTab::scanLivePatternRanges(
            {{base, memory.size(), "cap fixture"}}, repeatedPattern, "AA",
            [&](uint64_t address, void* output, size_t wanted) {
                const size_t offset = static_cast<size_t>(address - base);
                const size_t got = (std::min)(wanted, memory.size() - offset);
                std::memcpy(output, memory.data() + offset, got);
                return got;
            },
            [] { return true; }, {}, std::stop_token{}, result, 4096, 128);
        CHECK(completed && result.error.empty());
        CHECK(result.truncated && result.results.size() == 4096);
        CHECK(result.results.back().address == base + 4095);
        CHECK(result.attemptedBytes < result.scopeBytes);
    }

    {
        SigPattern gapPattern;
        CHECK(ParseSignature("AA BB", gapPattern));
        SigScannerTab::WorkerResult result;
        const uint64_t second = base + 0x1000;
        const bool completed = SigScannerTab::scanLivePatternRanges(
            {{base, 8, "short fixture"}, {second, 8, "zero fixture"}},
            gapPattern, "AA BB",
            [&](uint64_t address, void* output, size_t) {
                if (address == second) return size_t{0};
                const uint8_t bytes[] = {0xAA, 0xBB, 0, 0};
                std::memcpy(output, bytes, sizeof(bytes));
                return sizeof(bytes);
            },
            [] { return true; }, {}, std::stop_token{}, result, 4096, 8);
        CHECK(completed && result.error.empty() && !result.truncated);
        CHECK(result.results.size() == 1 && result.results.front().address == base);
        CHECK(result.scopeBytes == 16 && result.attemptedBytes == 16 &&
              result.scannedBytes == 4);
        CHECK(result.partialChunks == 1 && result.unreadableChunks == 1);
        result.memoryMapComplete = false;
        result.memoryMapWarning = "fixture query stopped";
        bool partial = false;
        const std::string coverage = SigScannerTab::formatLiveCoverage(result, partial);
        CHECK(partial);
        CHECK(coverage.find("4 B read from 16 B") != std::string::npos);
        CHECK(coverage.find("1 short read") != std::string::npos);
        CHECK(coverage.find("1 unreadable chunk") != std::string::npos);
        CHECK(coverage.find("memory map incomplete: fixture query stopped") !=
              std::string::npos);
    }

    {
        SigPattern bytePattern;
        CHECK(ParseSignature("AA", bytePattern));
        SigScannerTab::WorkerResult result;
        int ownershipChecks = 0;
        int reads = 0;
        const bool completed = SigScannerTab::scanLivePatternRanges(
            {{base, 1, "ownership fixture"}}, bytePattern, "AA",
            [&](uint64_t, void* output, size_t) {
                ++reads;
                static_cast<uint8_t*>(output)[0] = 0xAA;
                return size_t{1};
            },
            [&] { return ++ownershipChecks < 3; }, {}, std::stop_token{},
            result, 4096, 8);
        CHECK(completed && reads == 1 && result.results.empty());
        CHECK(result.error.find("target changed during") != std::string::npos);

        std::stop_source cancelled;
        cancelled.request_stop();
        result = {};
        reads = 0;
        CHECK(!SigScannerTab::scanLivePatternRanges(
            {{base, 1, "cancel fixture"}}, bytePattern, "AA",
            [&](uint64_t, void*, size_t) { ++reads; return size_t{1}; },
            [] { return true; }, {}, cancelled.get_token(), result, 4096, 8));
        CHECK(reads == 0 && result.results.empty());
    }
}

// Actual signature-tab rendering, immutable scan details, cached search and
// FILE handoffs. Library I/O is disabled; the one scan owns authored raw bytes.
static void checkSigScannerProductionUi(const std::string& path) { ds::SignatureUiFixtureAccess::checkSigScannerProductionUi(path); }

void ds::SignatureUiFixtureAccess::checkSigScannerProductionUi(const std::string& path) {
    checkSigScannerFileOnlyWorker(path);
    checkSigScannerLivePatternCore();
    checkSigScannerOwnedImage();
    checkSigScannerValidationFailure();
    ImGui::ClosePopupsOverWindow(nullptr, false);
    ImGui::ClearActiveID();
    ImGui::GetIO().ClearInputKeys();
    ImGui::GetIO().ClearInputMouse();
    AppContext ctx;
    featureLoadRaw(ctx, path);
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    const auto owner = MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
        ctx.staticBinary().loaded(), ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    ImVec2 size(1200, 800);
    std::string text;
    auto paint = [&] {
        featureFrame([&] {
            ImGui::LogToBuffer();
            tab.render(ctx);
            text = GImGui->LogBuffer.c_str();
            ImGui::LogFinish();
        }, size);
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
    };
    auto settle = [&] { paint(); paint(); paint(); };
    auto activeWindow = [&](const char* fragment) -> ImGuiWindow* {
        for (ImGuiWindow* window : GImGui->Windows)
            if (window->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(window->Name, fragment)) return window;
        return nullptr;
    };
    tab.requestedSub_ = 0;
    settle();
    CHECK(text.find("Find a byte pattern") != std::string::npos);
    CHECK(text.find("0 of 0 matches") != std::string::npos);

    // Publication retains read/map incompleteness independently of the 4,096
    // match cap, so a zero-result LIVE scan cannot silently look complete.
    SigScannerTab::WorkerResult liveCoverage;
    liveCoverage.request = tab.requestSerial_.load();
    liveCoverage.kind = SigScannerTab::WorkerKind::LiveScan;
    liveCoverage.livePid = 77;
    liveCoverage.liveGeneration = 88;
    liveCoverage.memoryMapComplete = false;
    liveCoverage.memoryMapWarning = "fixture map prefix only";
    liveCoverage.scopeBytes = 32;
    liveCoverage.attemptedBytes = 32;
    liveCoverage.scannedBytes = 24;
    liveCoverage.partialChunks = 1;
    tab.ready_ = std::move(liveCoverage);
    DbgSnapshot liveSnapshot;
    liveSnapshot.state = DbgState::Running;
    liveSnapshot.pid = 77;
    liveSnapshot.sessionGeneration = 88;
    tab.pollWorker(ctx, owner, liveSnapshot);
    CHECK(tab.scanCompleted_ && tab.resultsLive_ && !tab.truncated_ &&
          tab.scanPartial_);
    CHECK(tab.scanCoverageStatus_.find("24 B read from 32 B") !=
          std::string::npos);
    CHECK(tab.scanCoverageStatus_.find("memory map incomplete: fixture map prefix only") !=
          std::string::npos);
    tab.results_.clear();
    tab.resultsFilterDirty_ = true;
    tab.selectedResult_ = -1;
    tab.scanCompleted_ = false;
    tab.resultsLive_ = false;
    tab.resultsLivePid_ = 0;
    tab.resultsLiveGeneration_ = 0;
    tab.truncated_ = false;
    tab.scanPartial_ = false;
    tab.scanCoverageStatus_.clear();
    tab.progress_ = 0.0f;

    // Empty results still have visible guidance; populated rows retain VA zero,
    // full-width addresses and complete source strings for search/copy.
    tab.results_ = {{0, "48 89 ?? 24", "MODULE-A", false},
                    {16, "48 89 ?? 24", "MODULE-A skip", false},
                    {UINT64_MAX, "AA BB", "MODULE-B", false}};
    tab.staticResultsOwner_ = owner;
    tab.staticResultsDecoder_ = ctx.staticDecoderConfig();
    tab.resultsFilterDirty_ = true;
    tab.scanCompleted_ = true;
    std::snprintf(tab.resultFilter_, sizeof(tab.resultFilter_), "module-a -SKIP");
    settle();
    CHECK(tab.visibleResults_ == std::vector<int>{0});
    CHECK(text.find("1 of 3 matches") != std::string::npos);
    const int* retainedResults = tab.visibleResults_.data();
    paint();
    CHECK(tab.visibleResults_.data() == retainedResults);

    ImGuiWindow* resultWindow = activeWindow("/res_");
    CHECK(resultWindow != nullptr);
    if (resultWindow) {
        ImGuiTable* resultTable = nullptr;
        for (int i = 0; i < GImGui->Tables.GetMapSize(); ++i) {
            ImGuiTable* table = GImGui->Tables.TryGetMapData(i);
            if (table && table->LastFrameActive == ImGui::GetFrameCount() && table->InnerWindow == resultWindow)
                resultTable = table;
        }
        CHECK(resultTable != nullptr);
        if (resultTable) {
            // BeginTable pushes its instance ID, then this row pushes integer
            // zero. EndTable already popped that scope from the child window,
            // so the window's post-render GetID(0) is a different widget ID.
            const int row = 0;
            const ImGuiID rowScope = ImHashData(&row, sizeof(row),
                ImGui::TableGetInstanceID(resultTable, resultTable->InstanceCurrent));
            ImGui::FocusWindow(resultWindow);
            ImGui::ActivateItemByID(ImHashStr("0x0", 0, rowScope));
            paint();
            CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == 0 && !(ctx.requestedGoto.addressSpace() == DocumentAddressSpace::Live));
            CHECK(ctx.requestedTab == "Binary View");
        }
    }
    std::snprintf(tab.resultFilter_, sizeof(tab.resultFilter_), "0xffffffffffffffff");
    paint();
    CHECK(tab.visibleResults_ == std::vector<int>{2});
    std::snprintf(tab.resultFilter_, sizeof(tab.resultFilter_), "not-present");
    settle();
    CHECK(tab.visibleResults_.empty());
    CHECK(text.find("No matches in this filter") != std::string::npos);
    CHECK(activeWindow("/res_") == nullptr);

    // A replaced publication with the same row count must invalidate search.
    tab.results_[0].module = "Replacement";
    tab.resultsFilterDirty_ = true;
    std::snprintf(tab.resultFilter_, sizeof(tab.resultFilter_), "replacement");
    paint();
    CHECK(tab.visibleResults_ == std::vector<int>{0});
    ++tab.staticResultsOwner_.imageRevision;
    paint();
    CHECK(tab.results_.empty() && tab.visibleResults_.empty() && !tab.scanCompleted_);

    // File-only rows display and dispatch their offset, including valid zero.
    // The real PE worker above establishes this result shape for overlay bytes.
    tab.results_ = {{0, "DE AD BE EF", "File-only zero", false, 0, true, false},
                    {0, "DE AD BE EF", "File-only nonzero", false, 0x80, true, false}};
    tab.staticResultsOwner_ = owner;
    tab.resultsFilterDirty_ = true;
    tab.scanCompleted_ = true;
    tab.resultFilter_[0] = '\0';
    settle();
    CHECK(text.find("File +0x0") != std::string::npos && text.find("File +0x80") != std::string::npos);
    auto activateFileOnlyRow = [&](int row, const char* label, uint64_t offset) {
        ImGuiWindow* window = activeWindow("/res_");
        CHECK(window != nullptr);
        if (!window) return;
        ImGuiTable* table = nullptr;
        for (int i = 0; i < GImGui->Tables.GetMapSize(); ++i) {
            ImGuiTable* candidate = GImGui->Tables.TryGetMapData(i);
            if (candidate && candidate->LastFrameActive == ImGui::GetFrameCount() &&
                candidate->InnerWindow == window) table = candidate;
        }
        CHECK(table != nullptr);
        if (!table) return;
        const ImGuiID rowScope = ImHashData(&row, sizeof(row),
            ImGui::TableGetInstanceID(table, table->InstanceCurrent));
        ctx.requestedGoto = {};
        ctx.requestedGoto = {};
        ImGui::FocusWindow(window);
        ImGui::ActivateItemByID(ImHashStr(label, 0, rowScope));
        paint();
        CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.addressSpace() == DocumentAddressSpace::FileOffset && ctx.requestedGoto.va() == offset);
        CHECK(SameDocumentResultImage(ctx.requestedFileOffsetOwner, owner));
        CHECK(ctx.requestedGoto.addressSpace() == DocumentAddressSpace::FileOffset && ctx.requestedTab == "Binary View");
    };
    activateFileOnlyRow(0, "File +0x0", 0);
    std::snprintf(tab.resultFilter_, sizeof(tab.resultFilter_), "0x80");
    settle();
    CHECK(tab.visibleResults_ == std::vector<int>{1});
    activateFileOnlyRow(1, "File +0x80", 0x80);
    ctx.requestedGoto = {};

    // The immutable worker input survives changes to the editor during a scan.
    tab.resultFilter_[0] = '\0';
    std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "C3");
    tab.scan(ctx);
    std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "AA BB");
    for (int i = 0; i < 1000 && tab.workerPending_; ++i) {
        tab.pollWorker(ctx, owner, ctx.debug.snapshot());
        Sleep(2);
    }
    CHECK(!tab.workerPending_ && tab.workerStatus_.empty());
    CHECK(tab.scanCompleted_ && tab.results_.size() == ctx.staticBinary().bytes().size());
    CHECK(tab.scanPattern_ == "C3" && !tab.results_.empty() && tab.results_.front().sig == "C3");
    tab.requestedSub_ = 1;
    settle();
    CHECK(text.find("Captured byte pattern") != std::string::npos);
    CHECK(text.find("C3") != std::string::npos);
    CHECK(text.find("4096 matches") != std::string::npos);
    // StatePill draws its label directly into the draw list; ImGui's text log
    // cannot contain COMPLETE. Its underlying completion state is asserted.
    CHECK(tab.scanCompleted_ && !tab.truncated_);
    CHECK(tab.scanTarget_ == path);

    // A completed zero-match scan has a different explanation from never run.
    tab.results_.clear();
    tab.resultsFilterDirty_ = true;
    tab.requestedSub_ = 0;
    settle();
    CHECK(text.find("No byte-pattern matches") != std::string::npos);
    CHECK(activeWindow("/res_") == nullptr);

    SigScannerTab::WorkerResult functions;
    functions.request = tab.requestSerial_.load();
    functions.kind = SigScannerTab::WorkerKind::Functions;
    functions.owner = owner;
    functions.decoder = ctx.staticDecoderConfig();
    functions.functions = {{0, "Entry", 8}, {16, "ReadFile", 8}, {32, "ReadThunk", 8}};
    tab.ready_ = std::move(functions);
    tab.requestedSub_ = 3;
    std::snprintf(tab.fnFilter_, sizeof(tab.fnFilter_), "READ -thunk");
    settle();
    CHECK(tab.visibleFunctions_ == std::vector<int>{1});
    CHECK(text.find("1 of 3 functions") != std::string::npos);
    const int* retainedFunctions = tab.visibleFunctions_.data();
    paint();
    CHECK(tab.visibleFunctions_.data() == retainedFunctions);
    std::snprintf(tab.fnFilter_, sizeof(tab.fnFilter_), "0x0");
    paint();
    CHECK(tab.visibleFunctions_ == std::vector<int>{0});
    std::snprintf(tab.fnFilter_, sizeof(tab.fnFilter_), "missing");
    settle();
    CHECK(text.find("No functions match this filter") != std::string::npos);
    CHECK(activeWindow("/fns_") == nullptr);

    // Actual tab ownership: replacing or cancelling held work never joins the
    // render thread. The retained pending request owns its own pattern/progress.
    {
        SigScannerTab owned; owned.libraryStarted_=owned.libraryReady_=true;
        test::OwnedTaskGate gate;
        detail::OwnedTaskTestAccess::hooks(owned.scanner_.task_,gate.hooks());
        std::snprintf(owned.patternInput_,sizeof(owned.patternInput_),"C3");
        owned.scan(ctx); CHECK(gate.waitEntered()&&owned.workerPending_);
        const auto first=owned.requestSerial_.load();
        owned.cancelWorker(); CHECK(!owned.workerPending_&&owned.scanner_.working());
        std::snprintf(owned.patternInput_,sizeof(owned.patternInput_),"AA");
        owned.scan(ctx); CHECK(owned.workerPending_&&owned.scanner_.pending_);
        std::snprintf(owned.patternInput_,sizeof(owned.patternInput_),"C3");
        owned.scan(ctx); CHECK(owned.workerPending_&&owned.requestSerial_.load()>first);
        CHECK(owned.scanner_.pending_&&owned.scanner_.progress().first==0);
        gate.release();
        for(int i=0;i<1000&&owned.workerPending_;++i) {
            owned.pollWorker(ctx,owner,ctx.debug.snapshot()); Sleep(2);
        }
        CHECK(!owned.workerPending_&&owned.scanCompleted_&&owned.workerStatus_.empty());
        CHECK(owned.results_.size()==ctx.staticBinary().bytes().size()&&owned.scanPattern_=="C3");
        // A refused thread launch produces a terminal UI failure, never an
        // indefinitely busy progress bar or an empty successful publication.
        test::OwnedTaskGate refused; refused.failLaunch=1;
        detail::OwnedTaskTestAccess::hooks(owned.scanner_.task_,refused.hooks(false));
        owned.scan(ctx); owned.pollWorker(ctx,owner,ctx.debug.snapshot());
        CHECK(!owned.workerPending_&&!owned.scanCompleted_&&owned.workerFailure_);
        CHECK(owned.workerStatus_.find("could not start")!=std::string::npos);
    }

    // Offline library access is intentional: no image or debugger is needed
    // to inspect, copy, import, export or name a saved signature.
    AppContext offline;
    SigScannerTab library;
    library.libraryStarted_ = library.libraryReady_ = true;
    SigScannerTab::Sig signature;
    signature.id = 1;
    signature.name = "Portable example";
    signature.pattern = "48 89 ?? 24";
    library.sigs_.push_back(std::move(signature));
    library.requestedSub_ = 2;
    for (int i = 0; i < 3; ++i) featureFrame([&] {
        ImGui::LogToBuffer();
        library.render(offline);
        text = GImGui->LogBuffer.c_str();
        ImGui::LogFinish();
    });
    CHECK(text.find("Portable example") != std::string::npos);
    CHECK(text.find("1 saved signatures") != std::string::npos);
    CHECK(text.find("Import library") != std::string::npos);

    // Both palettes and narrow/large-scale geometry retain the result guidance
    // and all workbench controls without a horizontal shell scrollbar.
    for (const auto palette : {theme::ThemeId::Midnight, theme::ThemeId::Light, theme::ThemeId::Axiom}) {
        for (float scale : {1.0f, 1.5f, 2.0f}) {
            theme::SetUiScale(scale);
            theme::ApplyTheme(palette);
            size = ImVec2(520 * scale, 800 * scale);
            tab.requestedSub_ = 0;
            settle();
            CHECK(text.find("No byte-pattern matches") != std::string::npos);
            ImGuiWindow* host = ImGui::FindWindowByName("Feature UI integration");
            CHECK(host && host->ScrollMax.x <= 1.0f);
        }
    }
    theme::SetUiScale(1.0f);
    theme::ApplyTheme(theme::ThemeId::Midnight);
    ctx.staticAnalysis().cancelAndWaitIdle();

}


void ds::SignatureUiFixtureAccess::checkSigScannerOwnedImage() {
    AppContext ctx;
    std::vector<uint8_t> native(64, 0);
    const OwnedModuleReadIdentity module{{GetCurrentProcessId(), 71},
        RuntimeVA{reinterpret_cast<uint64_t>(native.data())}, native.size(), 13};
    setScannerFixtureTarget(ctx.debug, module);
    struct Reset {
        Debugger& debugger;
        ~Reset() { setScannerFixtureTarget(debugger, std::nullopt); }
    } reset{ctx.debug};
    auto& document = AppContextFixtureAccess::active(ctx);
    auto install = [&] {
        BinaryFile binary;
        CHECK(binary.loadFromMemory(native, module.base.value(), "scanner-owned-fixture"));
        CHECK(document.replaceImage(std::move(binary), ProjectState{},
            ctx.staticDecoderConfig(), DocumentInstallPersistence::Ephemeral));
    };
    install();
    const auto identity = [&] {
        return MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
            true, ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    };
    auto record = [&](const OwnedModuleReadIdentity& value) {
        DocumentRuntimeMetadata::LiveImageIdentity live;
        live.valid = true; live.pid = value.target.pid; live.sessionGeneration = value.target.sessionGeneration;
        live.moduleBase = value.base.value(); live.moduleSize = value.size;
        live.moduleLoadGeneration = value.loadGeneration;
        ctx.setStaticDebugImageIdentity(std::move(live));
    };
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "00");
    // Previously a mapped FILE image without native provenance silently captured
    // the current session. It must refuse before starting any read worker.
    tab.scan(ctx);
    CHECK(!tab.workerPending_ && !tab.scanner_.working() && tab.results_.empty());
    CHECK(tab.workerStatus_.find("captured module incarnation") != std::string::npos);
    auto stale = module; ++stale.loadGeneration; record(stale);
    tab.scan(ctx);
    CHECK(!tab.workerPending_ && !tab.scanner_.working());
    auto unknown = module; unknown.size = 0; record(unknown);
    tab.scan(ctx);
    CHECK(!tab.workerPending_ && !tab.scanner_.working());
    record(module);
    CHECK(SigScannerTab::staticSourceCurrent(ctx, identity(), ctx.staticDecoderConfig(), module));
    tab.scan(ctx);
    for (int i = 0; i != 1000 && tab.workerPending_; ++i) {
        tab.pollWorker(ctx, identity(), ctx.debug.snapshot()); Sleep(2);
    }
    CHECK(!tab.workerPending_ && tab.workerStatus_.empty() && tab.scanCompleted_);
    CHECK(tab.results_.size() == native.size() && tab.results_.front().address == module.base.value());
    CHECK(tab.resultsMappedOwner_ && OwnedModuleReadMatches(*tab.resultsMappedOwner_, module));
    const auto publication = tab.resultsPublication_;
    CHECK(tab.navigateResult(ctx, 0, publication));
    CHECK(ctx.requestedGoto.valid() && ctx.requestedGoto.va() == module.base.value());
    CHECK(!tab.navigateResult(ctx, 0, publication + 1));
    // Same-base, same bytes, same PID/session, newer module incarnation: neither
    // pending adoption nor an already-retained action may borrow the new mapping.
    setScannerFixtureTarget(ctx.debug, stale);
    CHECK(!tab.navigateResult(ctx, 0, publication));
    auto ready = [&] {
        SigScannerTab::WorkerResult result;
        result.request = tab.requestSerial_.load(); result.kind = SigScannerTab::WorkerKind::StaticScan;
        result.owner = identity(); result.decoder = ctx.staticDecoderConfig(); result.mappedOwner = module;
        result.results.push_back({module.base.value(), "00", "captured", false});
        return result;
    };
    const auto request = tab.requestSerial_.load();
    tab.ready_ = ready(); tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.requestSerial_.load() != request && tab.workerStatus_.find("discarded") != std::string::npos);
    featureFrame([&] { tab.render(ctx); });
    CHECK(tab.results_.empty() && !tab.scanCompleted_);
    setScannerFixtureTarget(ctx.debug, module);
    // Exact decoder features (not just engine/architecture), image revision,
    // document/image replacement and request retirement all refuse publication.
    auto old = ready(); old.decoder.features.armV8 = !old.decoder.features.armV8;
    tab.ready_ = std::move(old); tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.results_.empty());
    old = ready(); ++old.owner.imageRevision;
    tab.ready_ = std::move(old); tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.results_.empty());
    old = ready(); --old.request;
    tab.ready_ = std::move(old); tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.results_.empty());
    old = ready(); install(); record(module);
    tab.ready_ = std::move(old); tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.results_.empty());
    auto cancelled = ready();
    tab.cancelWorker(); tab.ready_ = std::move(cancelled);
    tab.pollWorker(ctx, identity(), ctx.debug.snapshot());
    CHECK(tab.results_.empty());
    // Full decoder and native witness also gate the function navigation path.
    tab.functionsOwner_ = identity(); tab.functionsDecoder_ = ctx.staticDecoderConfig();
    tab.functionsMappedOwner_ = module; tab.functionsPublication_ = 19;
    tab.functions_.push_back({module.base.value(), "owned function", 1});
    CHECK(tab.navigateFunction(ctx, 0, 19));
    CHECK(!tab.navigateFunction(ctx, 0, 18));
    setScannerFixtureTarget(ctx.debug, stale);
    CHECK(!tab.navigateFunction(ctx, 0, 19));
    featureFrame([&] { tab.render(ctx); });
    CHECK(tab.functions_.empty());
}

void ds::SignatureUiFixtureAccess::checkSigScannerValidationFailure() {
    AppContext ctx;
    std::vector<uint8_t> native(64, 0);
    const OwnedModuleReadIdentity module{{GetCurrentProcessId(), 72},
        RuntimeVA{reinterpret_cast<uint64_t>(native.data())}, native.size(), 21};
    setScannerFixtureTarget(ctx.debug, module);
    struct Reset {
        Debugger& debugger;
        ~Reset() { setScannerFixtureTarget(debugger, std::nullopt); }
    } reset{ctx.debug};
    BinaryFile binary;
    CHECK(binary.loadFromMemory(native, module.base.value(), "scanner-validation-fixture"));
    CHECK(AppContextFixtureAccess::active(ctx).replaceImage(std::move(binary), ProjectState{},
        ctx.staticDecoderConfig(), DocumentInstallPersistence::Ephemeral));
    DocumentRuntimeMetadata::LiveImageIdentity live;
    live.valid = true; live.pid = module.target.pid; live.sessionGeneration = module.target.sessionGeneration;
    live.moduleBase = module.base.value(); live.moduleSize = module.size;
    live.moduleLoadGeneration = module.loadGeneration;
    ctx.setStaticDebugImageIdentity(std::move(live));
    const auto identity = [&] {
        return MakeDocumentResultIdentity(ctx.staticDocumentId(), ctx.staticImageGeneration(),
            true, ctx.staticBinary().contentHash(), ctx.staticBinary().imageRevision());
    };
    SigScannerTab tab;
    tab.libraryStarted_ = tab.libraryReady_ = true;
    auto finish = [&] {
        for (int i = 0; i != 1000 && tab.workerPending_; ++i) {
            tab.pollWorker(ctx, identity(), ctx.debug.snapshot()); Sleep(2);
        }
        CHECK(!tab.workerPending_);
    };
    auto warm = [&](const char* pattern = "00") {
        std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "%s", pattern);
        tab.scan(ctx); finish();
        CHECK(tab.scanCompleted_ && !tab.moduleValidationUnavailable_);
    };
    auto ancillary = [&] {
        tab.functionsOwner_ = identity(); tab.functionsDecoder_ = ctx.staticDecoderConfig();
        tab.functionsMappedOwner_ = module; tab.functionsPublication_ = 29;
        tab.functions_.push_back({module.base.value(), "owned function", 1});
        tab.healthOwner_ = identity(); tab.healthDecoder_ = ctx.staticDecoderConfig();
        tab.healthMappedOwner_ = module;
        tab.sigs_.resize(1); tab.sigs_[0].count = 64; tab.sigs_[0].health = "known";
    };
    auto retired = [&] {
        CHECK(tab.moduleValidationUnavailable_ && !tab.scanCompleted_ && tab.results_.empty());
        CHECK(!tab.staticResultsOwner_ && !tab.resultsMappedOwner_ && tab.resultsPublication_ == 0);
        CHECK(tab.functions_.empty() && !tab.functionsOwner_ && !tab.functionsMappedOwner_);
        CHECK(!tab.healthOwner_ && !tab.healthMappedOwner_ && tab.sigs_[0].count == -1);
        CHECK(!ctx.requestedGoto.valid());
    };
    warm(); CHECK(tab.results_.size() == 64); ancillary();
    ctx.requestedGoto = {};
    const auto faults = scannerModuleCopyFaults;
    scannerModuleCopyFailure = 0;
    CHECK(!tab.navigateResult(ctx, 0, tab.resultsPublication_));
    CHECK(scannerModuleCopyFaults == faults + 1 && scannerModuleCopyFailure == -1);
    retired();
    // The other retained action must revoke the same cached authority.
    warm(); ancillary(); scannerModuleCopyFailure = 0;
    CHECK(!tab.navigateFunction(ctx, 0, 29));
    CHECK(scannerModuleCopyFaults == faults + 2); retired();
    // Actual warm render: its ordinary snapshot copies the module once, then
    // the validating modulesForSession copy fails. No exception escapes render.
    warm(); ancillary();
    featureFrame([&] { scannerModuleCopyFailure = 1; tab.render(ctx); });
    CHECK(scannerModuleCopyFaults == faults + 3 && scannerModuleCopyFailure == -1);
    retired();
    // A successful empty scan is a known result; failed validation is not empty.
    warm("FF"); CHECK(tab.results_.empty() && tab.scanCompleted_);
    ancillary(); scannerModuleCopyFailure = 0;
    CHECK(!tab.validateStaticSource(ctx, tab.staticResultsOwner_, tab.staticResultsDecoder_, tab.resultsMappedOwner_));
    CHECK(scannerModuleCopyFaults == faults + 4); retired();
    // The native read worker's first exact module-copy allocation fails after
    // synchronous admission succeeds. Inspect its real prepared result before
    // owner consumption: no bytes/matches or fabricated empty success publish.
    std::snprintf(tab.patternInput_, sizeof(tab.patternInput_), "00");
    scannerModuleFaultIssuer = GetCurrentThreadId();
    scannerWorkerModuleCopyFailure.store(true, std::memory_order_release);
    tab.scan(ctx);
    CHECK(tab.workerPending_);
    bool ready = false;
    for (int i = 0; i != 1000 && !ready; ++i) {
        { tab.stageWorkerResult(); ready = tab.ready_.has_value(); }
        if (!ready) Sleep(2);
    }
    scannerWorkerModuleCopyFailure.store(false, std::memory_order_release);
    CHECK(ready && scannerWorkerModuleCopyFaults.load() == 1);
    {
        CHECK(tab.ready_ && tab.ready_->moduleValidationUnavailable && tab.ready_->error.empty());
        CHECK(tab.ready_ && tab.ready_->results.empty() && tab.ready_->scannedBytes == 0);
    }
    finish();
    CHECK(tab.moduleValidationUnavailable_ && !tab.scanCompleted_ && tab.results_.empty());
    // Explicit retry remains available and uses the same genuine known-zero bytes.
    warm(); CHECK(tab.results_.size() == 64);
    // Activate the actual table widgets, not just their navigation helpers.
    // Retirement destroys each borrowed row; no later column/clip iteration may
    // touch it, and every native ImGui scope must still balance.
    for (bool functionTable : {false, true}) for (bool contextMenu : {false, true}) {
        ImGui::ClosePopupsOverWindow(nullptr, false);
        ImGui::ClearActiveID();
        ImGui::GetIO().ClearInputKeys(); ImGui::GetIO().ClearInputMouse();
        warm();
        if (functionTable) {
            tab.functionsOwner_ = identity(); tab.functionsDecoder_ = ctx.staticDecoderConfig();
            tab.functionsMappedOwner_ = module; tab.functionsPublication_ = 39;
            for (size_t i = 0; i != 64; ++i)
                tab.functions_.push_back({module.base.value() + i, std::string(128, 'F'), 1});
            tab.functionsFilterDirty_ = true;
        }
        tab.requestedSub_ = functionTable ? 3 : 0;
        auto paint = [&] { featureFrame([&] { tab.render(ctx); }); };
        paint(); paint(); paint();
        ImGuiTable* table = nullptr;
        for (int i = 0; i < GImGui->Tables.GetMapSize(); ++i) {
            auto* candidate = GImGui->Tables.TryGetMapData(i);
            if (candidate && candidate->InnerWindow && candidate->LastFrameActive == ImGui::GetFrameCount() &&
                std::strstr(candidate->InnerWindow->Name, functionTable ? "/fns_" : "/res_")) table = candidate;
        }
        CHECK(table && table->InnerWindow && table->CurrentRow > 1);
        if (!table || !table->InnerWindow) continue;
        auto* rowWindow = table->InnerWindow;
        // BeginTable pushes its instance ID over the child window's ID seed.
        const ImGuiID tableSeed = ImGui::TableGetInstanceID(table, table->InstanceCurrent);
        const int resultIndex = 0;
        const auto functionAddress = static_cast<uintptr_t>(module.base.value());
        const ImGuiID rowSeed = functionTable ? ImHashData(&functionAddress, sizeof(functionAddress), tableSeed)
                                             : ImHashData(&resultIndex, sizeof(resultIndex), tableSeed);
        char address[24]; std::snprintf(address, sizeof(address), "0x%llX", static_cast<unsigned long long>(module.base.value()));
        ImGuiID action = ImHashStr(address, 0, rowSeed);
        ImGuiWindow* actionWindow = rowWindow;
        if (contextMenu) {
            char label[64]; std::snprintf(label, sizeof(label), functionTable ? "##function_actions_%llu" : "##result_actions_%llu",
                static_cast<unsigned long long>(functionTable ? tab.functionsPublication_ : tab.resultsPublication_));
            const ImGuiID popupId = ImHashStr(label, 0, rowSeed);
            featureFrame([&] { ImGui::OpenPopupEx(popupId, ImGuiPopupFlags_None); tab.render(ctx); });
            paint();
            actionWindow = nullptr;
            for (const auto& popup : GImGui->OpenPopupStack)
                if (popup.PopupId == popupId) actionWindow = popup.Window;
            CHECK(actionWindow && actionWindow->Active);
            if (!actionWindow) continue;
            action = actionWindow->GetID("Open in Binary View");
        }
        ctx.requestedGoto = {};
        const auto beforeFault = scannerModuleCopyFaults;
        ImGui::FocusWindow(actionWindow);
        ImGui::ActivateItemByID(action);
        featureFrame([&] {
            // Ordinary snapshot + each warm owner succeeds; the action's fresh
            // module inventory copy is the allocation that must fail.
            scannerModuleCopyFailure = functionTable ? 3 : 2;
            tab.render(ctx);
        });
        CHECK(scannerModuleCopyFaults == beforeFault + 1 && scannerModuleCopyFailure == -1);
        CHECK(tab.moduleValidationUnavailable_ && !ctx.requestedGoto.valid());
        CHECK(tab.results_.empty() && tab.functions_.empty() && tab.visibleResults_.empty() && tab.visibleFunctions_.empty());
        CHECK(table->CurrentRow == 1); // the first row ended traversal immediately
        CHECK(GImGui->CurrentTable == nullptr && GImGui->BeginPopupStack.empty());
        CHECK(GImGui->ErrorCountCurrentFrame == 0);
        std::printf("scanner retired %s %s traversal: %s\n", functionTable ? "function" : "result",
            contextMenu ? "context action" : "selectable", scannerModuleCopyFaults == beforeFault + 1 ? "checked" : "NOT ACTIVATED");
        ImGui::ClosePopupsOverWindow(nullptr, false); ImGui::ClearActiveID();
        scannerModuleCopyFailure = -1;
        paint(); // also exercise the next frame after all rows were retired
    }
    std::printf("scanner module validation allocation refusals: %u UI, %u worker\n",
        scannerModuleCopyFaults - faults, scannerWorkerModuleCopyFaults.load());
}
