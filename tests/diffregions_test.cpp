//
// diffregions_test.cpp
// Off-target unit test for the PURE diff-region coalescing helper
// (src/Core/DiffRegions.h) that backs the Binary Diff view's Prev/Next
// navigation and the side-by-side ASM panel.
//
// Build & run (Windows, from project root, in a VS dev shell):
//   cl /std:c++20 /EHsc /I src tests\diffregions_test.cpp
//   .\diffregions_test.exe
//
#include "Core/DiffRegions.h"
#include "Core/SectionDiff.h"

#include <cstdint>
#include <cstdio>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { \
    std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); ++g_fail; } } while (0)

static std::vector<ByteDiffRegion> run(const std::vector<uint8_t>& a, const std::vector<uint8_t>& b,
                                       uint64_t gap = 16, size_t maxR = 50000) {
    std::vector<ByteDiffRegion> out;
    CoalesceDiffRegions(a.data(), a.size(), b.data(), b.size(), gap, maxR, out);
    return out;
}

int main() {
    // ---- identical -> no regions ------------------------------------------
    {
        std::vector<uint8_t> a(64, 0xAA), b(64, 0xAA);
        CHECK(run(a, b).empty());
    }

    // ---- single differing byte -> one 1-byte region -----------------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        b[10] = 1;
        auto r = run(a, b);
        CHECK(r.size() == 1);
        CHECK(r[0].start == 10 && r[0].end == 11);
    }

    // ---- adjacent differing bytes merge -----------------------------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        b[10] = b[11] = b[12] = 1;
        auto r = run(a, b);
        CHECK(r.size() == 1);
        CHECK(r[0].start == 10 && r[0].end == 13);
    }

    // ---- two diffs within the gap coalesce into one -----------------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        b[10] = 1; b[20] = 1;            // 9 equal bytes between (<= gap 16)
        auto r = run(a, b, /*gap=*/16);
        CHECK(r.size() == 1);
        CHECK(r[0].start == 10 && r[0].end == 21);
    }

    // ---- two diffs beyond the gap stay separate ---------------------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        b[10] = 1; b[40] = 1;            // 29 equal bytes between (> gap 16)
        auto r = run(a, b, /*gap=*/16);
        CHECK(r.size() == 2);
        CHECK(r[0].start == 10 && r[0].end == 11);
        CHECK(r[1].start == 40 && r[1].end == 41);
    }

    // ---- a tighter gap splits what a wider gap would merge ----------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        b[10] = 1; b[20] = 1;
        CHECK(run(a, b, /*gap=*/4).size() == 2);   // 9-byte gap > 4 -> split
        CHECK(run(a, b, /*gap=*/16).size() == 1);  // 9-byte gap <= 16 -> merge
    }

    // ---- trailing length mismatch becomes a final region ------------------
    {
        std::vector<uint8_t> a(20, 0), b(64, 0);   // b is longer; [20,64) all "different"
        auto r = run(a, b);
        CHECK(r.size() == 1);
        CHECK(r[0].start == 20 && r[0].end == 64);
    }

    // ---- a diff in the overlap plus a trailing-size region ----------------
    {
        std::vector<uint8_t> a(20, 0), b(64, 0);
        b[2] = 1;                         // far from the tail (gap 16)
        auto r = run(a, b);
        CHECK(r.size() == 2);
        CHECK(r[0].start == 2  && r[0].end == 3);
        CHECK(r[1].start == 20 && r[1].end == 64);
    }

    // ---- a near-tail diff merges into the trailing region -----------------
    {
        std::vector<uint8_t> a(20, 0), b(64, 0);
        b[18] = 1;                        // within gap 16 of offset 20
        auto r = run(a, b);
        CHECK(r.size() == 1);
        CHECK(r[0].start == 18 && r[0].end == 64);
    }

    // ---- maxRegions cap -----------------------------------------------------
    {
        std::vector<uint8_t> a(64, 0), b(64, 0);
        for (int i = 0; i < 64; i += 2) b[i] = 1;   // many isolated diffs (gap 1 splits them)
        auto r = run(a, b, /*gap=*/0, /*maxR=*/3);
        CHECK(r.size() == 3);
    }

    // ---- worker scan counts all differences despite bounded samples -------
    {
        std::vector<uint8_t> a(128, 0), b(128, 1);
        ByteDiffScanResult scan;
        CHECK(ScanByteDifferences(a.data(), a.size(), b.data(), b.size(),
                                  16, /*maxSamples=*/3, /*maxRegions=*/8, scan));
        CHECK(!scan.cancelled);
        CHECK(scan.totalDiff == 128);
        CHECK(scan.samples.size() == 3);
        CHECK(scan.regions.size() == 1);
        CHECK(scan.regions[0].start == 0 && scan.regions[0].end == 128);
    }

    // ---- one-pass scan preserves trailing-length behavior -----------------
    {
        std::vector<uint8_t> a(20, 0), b(64, 0);
        b[2] = 1;
        ByteDiffScanResult scan;
        CHECK(ScanByteDifferences(a.data(), a.size(), b.data(), b.size(),
                                  16, 5000, 50000, scan));
        CHECK(scan.totalDiff == 45); // one overlap byte + 44 right-only bytes
        CHECK(scan.samples.size() == 1);
        CHECK(scan.regions.size() == 2);
        CHECK(scan.regions[0].start == 2 && scan.regions[0].end == 3);
        CHECK(scan.regions[1].start == 20 && scan.regions[1].end == 64);
    }

    // ---- cancellation is checked at a bounded interval --------------------
    {
        std::vector<uint8_t> a(200000, 0), b(200000, 1);
        ByteDiffScanResult scan;
        int cancelPolls = 0;
        uint64_t lastProgress = 0;
        const bool complete = ScanByteDifferences(
            a.data(), a.size(), b.data(), b.size(), 16, 5000, 50000, scan,
            [&] { return ++cancelPolls >= 2; },
            [&](uint64_t current, uint64_t) { lastProgress = current; });
        CHECK(!complete);
        CHECK(scan.cancelled);
        CHECK(cancelPolls == 2);
        CHECK(lastProgress == 0); // cancelled before the second progress publish
        CHECK(scan.totalDiff == 65536);
    }

    // ---- successful scans publish exact completion ------------------------
    {
        std::vector<uint8_t> a(70000, 0), b(70000, 0);
        ByteDiffScanResult scan;
        uint64_t current = 0, total = 0;
        CHECK(ScanByteDifferences(
            a.data(), a.size(), b.data(), b.size(), 16, 5000, 50000, scan, {},
            [&](uint64_t c, uint64_t t) { current = c; total = t; }));
        CHECK(current == 70000 && total == 70000);
    }

    // Relinking changes raw offsets without changing a section's contents.
    // Selected-region offsets must stay relative so each pane can use its own
    // origin; an inserted candidate section remains visible and counted.
    {
        std::vector<uint8_t> a(32, 0), b(64, 0);
        a[5] = b[37] = 0xAA;
        b[39] = 0xBB;
        const std::vector<DiffSectionInput> left{{".text", 0x1000, 4, 8}};
        const std::vector<DiffSectionInput> right{{".text", 0x2000, 36, 8}, {".patch", 0x3000, 48, 4}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(a, b, left, right, result));
        CHECK(result.sections.size() == 2 && result.unmatched == 1 && result.totalDiff == 5);
        CHECK(result.sections[0].leftOffset == 4 && result.sections[0].rightOffset == 36);
        CHECK(result.sections[0].bytes.regions.size() == 1);
        CHECK(result.sections[0].bytes.regions[0].start == 3);
        CHECK(result.sections[0].bytes.regions[0].end == 4);
        CHECK(!result.sections[1].leftPresent && result.sections[1].rightPresent);
        CHECK(result.sections[1].bytes.totalDiff == 4);
    }

    // Repeated section names require exact address disambiguation, including
    // reordered candidate descriptors; a candidate cannot be reused.
    {
        const std::vector<uint8_t> bytes{1, 2, 3, 4};
        const std::vector<DiffSectionInput> left{{".text", 0x1000, 0, 2}, {".text", 0x2000, 2, 2}};
        const std::vector<DiffSectionInput> right{{".text", 0x2000, 2, 2}, {".text", 0x1000, 0, 2}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(bytes, bytes, left, right, result));
        CHECK(result.sections.size() == 2 && result.unmatched == 0 && result.totalDiff == 0);
        CHECK(result.sections[0].rightOffset == 0 && result.sections[1].rightOffset == 2);
    }

    // Indistinguishable duplicate identities must stay unmatched. Counting each
    // side separately is deliberate; no invented pairing can hide a patch.
    {
        const std::vector<uint8_t> bytes{1, 2, 3, 4};
        const std::vector<DiffSectionInput> left{{".text", 0, 0, 2}, {".text", 0, 2, 2}};
        const std::vector<DiffSectionInput> right{{".text", 0, 0, 2}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(bytes, bytes, left, right, result));
        CHECK(result.sections.size() == 3 && result.unmatched == 3 && result.totalDiff == 6);
        CHECK(!result.sections[0].rightPresent && !result.sections[1].rightPresent);
        CHECK(!result.sections[2].leftPresent);
    }

    // A unique address fallback preserves renamed sections, including address
    // zero. Growth/shrinkage is counted independently of equal overlap bytes.
    {
        const std::vector<uint8_t> bytes{1, 2, 3, 4};
        const std::vector<DiffSectionInput> left{{"old", 0, 0, 2}, {"removed", 8, 2, 2}};
        const std::vector<DiffSectionInput> right{{"new", 0, 0, 3}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(bytes, bytes, left, right, result));
        CHECK(result.sections.size() == 2 && result.unmatched == 1 && result.totalDiff == 3);
        CHECK(result.sections[0].leftPresent && result.sections[0].rightPresent);
        CHECK(result.sections[0].bytes.regions[0].start == 2 && result.sections[0].bytes.regions[0].end == 3);
        CHECK(result.sections[1].leftPresent && !result.sections[1].rightPresent);
    }

    // Invalid/overflowing file ranges never dereference unbacked data and
    // cannot be reported as an entirely identical section.
    {
        const std::vector<uint8_t> bytes{1, 2, 3, 4};
        const std::vector<DiffSectionInput> left{{".text", 0, UINT64_MAX, UINT64_MAX}};
        const std::vector<DiffSectionInput> right{{".text", 0, 1, UINT64_MAX}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(bytes, bytes, left, right, result));
        CHECK(result.sections.size() == 1 && result.totalDiff == 3);
        CHECK(result.sections[0].leftSize == 0 && result.sections[0].rightSize == 3);
        CHECK(result.sections[0].backingTruncated);
    }

    // Region storage is capped across every section, while counts remain exact
    // and a visible truncation flag distinguishes zero retained rows from equality.
    {
        const std::vector<uint8_t> a(64, 0), b(64, 1);
        const std::vector<DiffSectionInput> sections{{"one", 0, 0, 32}, {"two", 32, 32, 32}};
        SectionDiffResult result;
        CHECK(CompareSectionBytes(a, b, sections, sections, result, {}, {}, 1));
        CHECK(result.totalDiff == 64);
        CHECK(result.sections[0].bytes.regions.size() == 1);
        CHECK(!result.sections[0].bytes.regionsTruncated);
        CHECK(result.sections[1].bytes.regions.empty() && result.sections[1].bytes.regionsTruncated);
    }

    // Cancellation interrupts the actual section scan at a 64-KiB boundary.
    {
        const std::vector<uint8_t> a(200000, 0), b(200000, 1);
        const std::vector<DiffSectionInput> sections{{".text", 0, 0, a.size()}};
        SectionDiffResult result;
        bool cancel = false;
        CHECK(!CompareSectionBytes(a, b, sections, sections, result, [&] { return cancel; },
            [&](uint64_t current, uint64_t) { if (current >= 65536) cancel = true; }));
        CHECK(result.cancelled && result.sections.empty());
        CHECK(!CompareSectionBytes(a, b, sections, sections, result, [] { return true; }));
        CHECK(result.cancelled && result.sections.empty());
    }

    if (g_fail == 0) std::printf("ALL DIFFREGIONS TESTS PASSED\n");
    else             std::printf("%d CHECK(S) FAILED\n", g_fail);
    return g_fail ? 1 : 0;
}
