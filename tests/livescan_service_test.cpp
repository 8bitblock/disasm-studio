//
// livescan_service_test.cpp
// Unit-tests LiveScanService: worker-pool mechanics plus Strings, Pattern, Xref,
// and ReadImage jobs driven by a STUB memory reader and a STUB decoder, so
// none of Windows / a real Debugger / Zydis is needed.
//
// Compile + run (MSVC dev shell), from the repo root:
//   cl /nologo /std:c++20 /EHsc /D_CRT_SECURE_NO_WARNINGS /I src ^
//      tests\livescan_service_test.cpp src\Core\LiveScanService.cpp src\Core\AnalysisJobs.cpp ^
//      src\Core\XrefIndex.cpp src\Core\BinaryFile.cpp src\Core\FunctionAnalyzer.cpp ^
//      src\Core\FunctionNamer.cpp src\Core\AlgoScan.cpp src\Core\SigMatch.cpp
//
#include "Core/LiveScanService.h"
#include "Core/SigMatch.h"
#include "Disasm/IDisassembler.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <functional>
#include <memory>
#include <stdexcept>
#include <thread>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(cond, msg) do { if (!(cond)) { std::printf("FAIL: %s\n", msg); ++g_fail; } } while (0)

// Decoder stub: 0xE8 => a 5-byte "call" with a FIXED branchTarget; anything else a
// 1-byte nop. Lets us plant a known cross-reference for the Xref job.
static const uint64_t kCallTarget = 0xCAFEBABEull;
struct StubDisasm : IDisassembler {
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "stub"; }
    bool decodeOne(const uint8_t* data, size_t size, uint64_t va, Instruction& out) override {
        if (!data || size == 0) return false;
        out = Instruction{};
        out.address = va;
        if (data[0] == 0xE8 && size >= 5) {
            out.length = 5; out.mnemonic = "call"; out.isBranch = out.isCall = true;
            out.branchTarget = kCallTarget; out.branchTargetValid = true;
        } else if (data[0] == 0xC3) {
            out.length = 1; out.mnemonic = "ret"; out.isBranch = out.isRet = true;
        } else {
            out.length = 1; out.mnemonic = "nop";
        }
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};

struct FailedDisasm final : StubDisasm {
    bool ready() const override { return false; }
    std::string_view errorMessage() const override { return "configured decoder unavailable"; }
};

int main() {
    const uint64_t imgBase = 0x140000000ull;
    // Fake debuggee image: nops, an ASCII string at +0x10, a 0xE8 "call" at +0x40.
    std::vector<uint8_t> mem(0x100, 0x90);
    const char* str = "HelloLiveWorld";
    std::memcpy(mem.data() + 0x10, str, std::strlen(str));
    mem[0x10 + (int)std::strlen(str)] = 0x00;     // terminate the run
    mem[0x40] = 0xE8; mem[0x41] = mem[0x42] = mem[0x43] = mem[0x44] = 0x00;
    const char* str2 = "SecondLiveString";
    std::memcpy(mem.data() + 0x70, str2, std::strlen(str2));
    mem[0x70 + (int)std::strlen(str2)] = 0x00;
    mem[0x91] = 0xC3; // finite nop;ret fixture for live decompilation

    // Stub MemReader over the fake image.
    MemReader reader = [imgBase, &mem](uint64_t va, void* out, size_t n) -> size_t {
        if (va < imgBase) return 0;
        size_t off = (size_t)(va - imgBase);
        if (off >= mem.size()) return 0;
        size_t k = std::min(n, mem.size() - off);
        std::memcpy(out, mem.data() + off, k);
        return k;
    };

    DecoderConfig observedConfig;
    LiveScanService svc([&](const DecoderConfig& config) -> std::unique_ptr<IDisassembler> {
        observedConfig = config;
        if (config.features.armV8) return std::make_unique<FailedDisasm>();
        return std::make_unique<StubDisasm>();
    });

    auto collect = [&](int ms, uint64_t token, LiveScanResult& got) -> bool {
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < deadline) {
            LiveScanResult tmp;
            while (svc.tryTake(tmp)) {
                if (tmp.token == token && tmp.epoch == svc.epoch()) { got = std::move(tmp); return true; }
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return false;
    };

    // ---- Strings ----
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        uint64_t tok = svc.requestStrings(ranges, reader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "strings job produced a result");
        bool found = false;
        for (auto& s : got.strings) if (s.text == "HelloLiveWorld" && s.address == imgBase + 0x10) found = true;
        CHECK(found, "live string scan found the planted ASCII string at the right VA");
    }

    // Exactly filling the cap is complete, while a real omitted result is surfaced.
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        uint64_t tok = svc.requestStrings(ranges, reader, svc.epoch(), 2);
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "exact-cap strings job produced a result");
        CHECK(got.strings.size() == 2 && !got.truncated,
              "exactly filling the live string cap is not falsely marked truncated");

        tok = svc.requestStrings(ranges, reader, svc.epoch(), 1);
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "over-cap strings job produced a result");
        CHECK(got.strings.size() == 1 && got.truncated,
              "live string result reports a genuinely omitted match");

        tok = svc.requestStrings(ranges, reader, svc.epoch(), 100, 0x60);
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "byte-capped strings job produced a result");
        CHECK(got.truncated, "a partial final range reports byte-cap truncation");
    }

    // A failed/short module-sized read cannot hide readable pages after a hole.
    // Readers expose only authored vector storage; no process API is involved.
    for (bool returnPrefix : {false, true}) {
        constexpr size_t page = 4096;
        const uint64_t base = imgBase + 0x900000;
        std::vector<uint8_t> bytes(3 * page, 0);
        const char first[] = "FirstReadablePage";
        const char last[] = "LastReadablePage";
        std::memcpy(bytes.data() + 16, first, sizeof(first));
        std::memcpy(bytes.data() + 2 * page + 16, last, sizeof(last));
        MemReader hole = [&, base, returnPrefix](uint64_t va, void* out, size_t n) -> size_t {
            if (va < base || va - base >= bytes.size()) return 0;
            const size_t offset = static_cast<size_t>(va - base);
            const size_t count = std::min(n, bytes.size() - offset);
            if (offset >= page && offset < 2 * page) return 0;
            if (offset < page && count > page - offset) {
                if (!returnPrefix) return 0;
                std::memcpy(out, bytes.data() + offset, page - offset);
                return page - offset;
            }
            std::memcpy(out, bytes.data() + offset, count);
            return count;
        };
        const auto token = svc.requestStrings({{base, bytes.size()}}, hole, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, token, got), "page-hole string job completed");
        CHECK(got.strings.size() == 2 && got.strings[0].text == first &&
              got.strings[1].text == last && got.strings[1].address == base + 2 * page + 16,
              "strings beyond both zero and short bulk reads remain discoverable");
        CHECK(got.complete && !got.truncated && !got.coverageComplete() &&
              got.attemptedBytes == bytes.size() && got.scannedBytes == 2 * page &&
              got.unreadableChunks != 0,
              "unreadable page is explicit partial coverage, not cap truncation");
        CHECK(got.requestedBytes == bytes.size() && got.requestedRanges == 1 &&
              got.completedRanges == 1 && got.readAttempts >= 3,
              "string coverage retains full scope and fallback reads without double-counting bytes");
        CHECK(FormatLiveStringsStatus(got).find("unreadable byte(s)") != std::string::npos &&
              FormatLiveStringsStatus(got).find("Missing strings remain unknown") != std::string::npos &&
              FormatLiveStringsStatus(got).find("scan limit") == std::string::npos,
              "string status distinguishes unreadable bytes from a scan budget");
    }

    // The chunked extraction must exactly match the shared whole-buffer scanner,
    // including UTF-8 units and odd-aligned UTF-16 pairs crossing read boundaries,
    // and long runs whose bounded preview must not turn into extra suffix rows.
    {
        constexpr size_t chunk = 64 * 1024;
        const uint64_t base = imgBase + 0xA00000;
        std::vector<uint8_t> bytes(10 * chunk + 64, 0);
        const char ascii[] = "ChunkBoundaryAscii";
        std::memcpy(bytes.data() + chunk - 3, ascii, sizeof(ascii));
        const char utf8[] = "AB\xE2\x82\xAC" "UnicodeBoundary";
        std::memcpy(bytes.data() + 2 * chunk - 3, utf8, sizeof(utf8));
        const char wide[] = "WideBoundaryText";
        for (size_t i = 0; i < sizeof(wide) - 1; ++i)
            bytes[3 * chunk - 3 + 2 * i] = static_cast<uint8_t>(wide[i]);
        std::fill_n(bytes.begin() + 4 * chunk + 100, 2 * chunk + 50, 'L');
        for (size_t i = 0; i < chunk / 2 + 100; ++i) bytes[7 * chunk + 1 + 2 * i] = 'W';
        const char malformed[] = "Prefix!\xE0\x80\x80" "Suffix\0"
            "Before\xF4\xBF\xBF\xBF" "After\0"
            "Incomplete\xE2\x82\0" "Control\xC2\x80" "Tail\0"
            "Surrogate\xED\xA0\x80" "Suffix\0";
        std::memcpy(bytes.data() + 9 * chunk - 8, malformed, sizeof(malformed));
        std::vector<StrResult> expected;
        ScanStringsBuffer(bytes.data(), bytes.size(), base, expected);
        std::atomic<size_t> largestRead{0};
        MemReader bounded = [&](uint64_t va, void* out, size_t n) -> size_t {
            largestRead.store(std::max(largestRead.load(), n));
            if (va < base || va - base >= bytes.size()) return 0;
            const size_t offset = static_cast<size_t>(va - base);
            const size_t count = std::min(n, bytes.size() - offset);
            std::memcpy(out, bytes.data() + offset, count);
            return count;
        };
        const auto token = svc.requestStrings({{base, bytes.size()}}, bounded, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, token, got), "cross-chunk string job completed");
        const bool same = got.strings.size() == expected.size() &&
            std::equal(got.strings.begin(), got.strings.end(), expected.begin(),
                [](const StrResult& a, const StrResult& b) {
                    return a.address == b.address && a.text == b.text && a.wide == b.wide &&
                        a.textTruncated == b.textTruncated;
                });
        CHECK(same, "streamed strings retain whole-buffer text, encoding, true start and preview truncation");
        CHECK(largestRead.load() <= chunk, "string reads have a bounded 64KiB scratch extent");
        CHECK(got.coverageComplete() && got.scannedBytes == bytes.size() &&
              got.attemptedBytes == bytes.size(), "complete string bytes have explicit coverage");
    }

    // A large read refusal may be fully recovered by bounded page reads. Keep
    // raw reader outcomes visible, but do not claim bytes remain missing then.
    {
        constexpr size_t page = 4096;
        const uint64_t base = imgBase + 0xB00000;
        std::vector<uint8_t> bytes(3 * page, 0);
        const char bridge[] = "AcrossPageFallback";
        std::memcpy(bytes.data() + page - 3, bridge, sizeof(bridge));
        MemReader pageOnly = [&, base](uint64_t va, void* out, size_t n) -> size_t {
            if (n > page || va < base || va - base >= bytes.size()) return 0;
            const size_t offset = static_cast<size_t>(va - base);
            const size_t count = std::min(n, bytes.size() - offset);
            std::memcpy(out, bytes.data() + offset, count);
            return count;
        };
        auto token = svc.requestStrings({{base, bytes.size()}}, pageOnly, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, token, got), "page-recovered string job completed");
        CHECK(got.strings.size() == 1 && got.strings[0].text == bridge &&
              got.strings[0].address == base + page - 3,
              "readable adjacent fallback pages preserve one original string");
        CHECK(got.coverageComplete() && got.requestedBytes == bytes.size() &&
              got.attemptedBytes == bytes.size() && got.scannedBytes == bytes.size() &&
              got.unreadableChunks == 1 && got.readAttempts == 4,
              "fully recovered bulk refusal is complete byte coverage with honest attempt counts");
        CHECK(FormatLiveStringsStatus(got).find("partial coverage") == std::string::npos &&
              FormatLiveStringsStatus(got).find("Missing strings") == std::string::npos,
              "successful fallback is not mislabeled incomplete");

        token = svc.requestStrings({{base, bytes.size()}, {base, bytes.size()}}, pageOnly,
                                   svc.epoch(), 1);
        CHECK(collect(3000, token, got), "overlapping string ranges completed");
        CHECK(got.strings.size() == 1 && got.coverageComplete() &&
              got.requestedRanges == 2 && got.completedRanges == 2,
              "duplicate range addresses do not consume the string result budget");
    }

    // Gaps break continuity; a readable suffix must not be joined to a prefix
    // across unknown bytes. Short final page reads report their missing tail.
    {
        const uint64_t base = imgBase + 0xC00000;
        MemReader pieces = [base](uint64_t va, void* out, size_t n) -> size_t {
            if (n > 4096) return 0;
            const char* text = va == base ? "LEFT" : va == base + 8192 ? "RIGHT" : nullptr;
            if (!text) return 0;
            const size_t count = std::min(n, std::strlen(text));
            std::memcpy(out, text, count);
            return count;
        };
        const auto token = svc.requestStrings({{base, 12288}}, pieces, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, token, got), "gapped string job completed");
        CHECK(got.strings.size() == 2 && got.strings[0].text == "LEFT" &&
              got.strings[1].text == "RIGHT" && got.strings[1].address == base + 8192,
              "unknown page tails never manufacture a joined string");
        CHECK(!got.coverageComplete() && !got.truncated && got.scannedBytes == 9 &&
              got.partialChunks == 2 && got.readAttempts == 4,
              "short fallback pages retain exact bytes and a bounded number of read attempts");
    }

    // Budget boundary, zero budget and an address ending at UINT64_MAX remain
    // distinguishable from an overflowing address inventory. Invalid ranges
    // must fail before invoking even the first supplied reader.
    {
        LiveScanResult got;
        auto token = svc.requestStrings({{imgBase, mem.size()}}, reader, svc.epoch(), 100, mem.size());
        CHECK(collect(3000, token, got) && got.coverageComplete(), "exact string byte budget is complete");
        token = svc.requestStrings({{imgBase, mem.size()}, {imgBase + 0x1000, 1}}, reader,
                                   svc.epoch(), 100, mem.size());
        CHECK(collect(3000, token, got) && got.truncated && !got.coverageComplete() &&
              got.requestedBytes == mem.size() + 1 && got.completedRanges == 1,
              "omitted range after an exact byte budget remains visible");
        token = svc.requestStrings({{imgBase, mem.size()}}, reader, svc.epoch(), 100, 0);
        CHECK(collect(3000, token, got) && got.truncated && !got.readAttempts &&
              !got.scannedBytes, "zero string byte budget preserves bounded no-read semantics");
        std::atomic<size_t> calls{0};
        MemReader top = [&](uint64_t, void* out, size_t n) {
            ++calls; std::memset(out, 'T', n); return n;
        };
        token = svc.requestStrings({{UINT64_MAX - 3, 4}}, top, svc.epoch());
        CHECK(collect(3000, token, got) && got.coverageComplete() && got.strings.size() == 1 &&
              got.strings[0].address == UINT64_MAX - 3, "last address byte remains a valid string extent");
        calls = 0;
        token = svc.requestStrings({{imgBase, 4}, {UINT64_MAX - 3, 5}}, top, svc.epoch());
        CHECK(collect(3000, token, got) && !got.complete && !got.error.empty() && calls == 0,
              "overflowing string range fails before any memory read");
        token = svc.requestStrings({{imgBase, 0}}, top, svc.epoch());
        CHECK(collect(3000, token, got) && got.coverageComplete() && !got.requestedRanges &&
              !got.requestedBytes && !got.readAttempts && calls == 0,
              "empty supplied scope is explicit and never invokes the reader");
        token = svc.requestStrings({{imgBase, mem.size()}}, reader, svc.epoch(), 0);
        CHECK(collect(3000, token, got) && got.strings.empty() && got.truncated,
              "zero string row cap reports a genuinely omitted candidate");
        MemReader adjacent = [imgBase](uint64_t va, void* out, size_t n) {
            const char* text = va == imgBase ? "AB" : "CD";
            const size_t count = std::min<size_t>(2, n);
            std::memcpy(out, text, count); return count;
        };
        token = svc.requestStrings({{imgBase, 2}, {imgBase + 2, 2}}, adjacent, svc.epoch());
        CHECK(collect(3000, token, got) && got.coverageComplete() && got.strings.empty() &&
              got.completedRanges == 2 && got.scannedBytes == 4,
              "separate adjacent supplied ranges never manufacture a combined four-character string");
    }

    // The read owner can be superseded while a memory call is blocked. No page
    // retries or stale result may escape after that callback returns.
    {
        std::atomic<bool> entered{false}, release{false};
        std::atomic<size_t> calls{0};
        MemReader held = [&](uint64_t, void*, size_t) -> size_t {
            ++calls; entered = true;
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            while (!release && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
            return 0;
        };
        const auto token = svc.requestStrings({{imgBase, 128 * 1024}}, held, svc.epoch());
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!entered && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
        CHECK(entered, "held string reader reached its cancellation boundary");
        svc.bumpEpoch(); release = true;
        while (svc.busy() && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
        CHECK(!svc.busy() && calls == 1, "superseded string job performs no fallback read");
        LiveScanResult stale;
        bool published = false;
        while (svc.tryTake(stale)) if (stale.token == token) published = true;
        CHECK(!published, "superseded string result cannot publish into a replacement session");
    }

    // ---- Masked byte patterns ----
    // Exercise the live worker rather than SigMatch in isolation: the match
    // crosses the worker's read boundary and its wildcard byte is deliberately
    // different from the pattern's placeholder value.  Overlap bytes must make
    // the match visible exactly once, never once per adjacent read.
    {
        constexpr size_t kReadBoundary = 1u << 20;
        const uint64_t patternBase = imgBase + 0x200000;
        std::vector<uint8_t> patternMemory(kReadBoundary + 64, 0x31);
        const size_t matchOffset = kReadBoundary - 2;
        patternMemory[matchOffset + 0] = 0xDE;
        patternMemory[matchOffset + 1] = 0xAD;
        patternMemory[matchOffset + 2] = 0x7F;
        patternMemory[matchOffset + 3] = 0xEF;
        std::atomic<size_t> reads{0};
        MemReader patternReader = [patternBase, &patternMemory, &reads](
                                      uint64_t va, void* out, size_t n) -> size_t {
            ++reads;
            if (va < patternBase) return 0;
            const uint64_t relative = va - patternBase;
            if (relative >= patternMemory.size()) return 0;
            const size_t offset = static_cast<size_t>(relative);
            const size_t count = std::min(n, patternMemory.size() - offset);
            std::memcpy(out, patternMemory.data() + offset, count);
            return count;
        };
        SigPattern pattern;
        CHECK(ParseSignature("DE AD ?? EF", pattern),
              "masked live pattern parses through the shared signature grammar");
        const uint64_t tok = svc.requestPattern(
            {{patternBase, patternMemory.size()}}, pattern, patternReader,
            svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "masked pattern job produced a result");
        CHECK(got.complete && got.error.empty(),
              "masked pattern job completed normally");
        CHECK(got.hits == std::vector<uint64_t>{patternBase + matchOffset},
              "wildcard match crossing a read boundary is returned exactly once");
        CHECK(reads.load() > 1,
              "boundary fixture was split across more than one target-memory read");
        CHECK(!got.truncated &&
              got.scannedBytes == patternMemory.size() &&
              got.attemptedBytes == patternMemory.size() &&
              got.unreadableChunks == 0 && got.partialChunks == 0,
              "an uncapped complete pattern search is not marked truncated");
    }

    // Pattern completions are token-addressable because several Binary View
    // documents share this one service. A document asking for another token
    // must not consume the result, and the generic live-scan drain must be able
    // to take a later non-pattern result without stealing the queued pattern.
    {
        SigPattern pattern;
        CHECK(ParseSignature("E8", pattern), "routed live pattern parses");
        const uint64_t patternToken = svc.requestPattern(
            {{imgBase, mem.size()}}, pattern, reader, svc.epoch());
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(3);
        while (svc.busy() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!svc.busy(), "routed pattern result reached the completed queue");

        LiveScanResult got;
        CHECK(!svc.tryTakePattern(patternToken + 1000000, got),
              "wrong document token cannot consume a pattern result");

        const uint64_t stringToken = svc.requestStrings(
            {{imgBase, mem.size()}}, reader, svc.epoch());
        deadline = std::chrono::steady_clock::now() +
                   std::chrono::seconds(3);
        while (svc.busy() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!svc.busy(), "non-pattern result reached the completed queue");
        CHECK(svc.tryTakeNonPattern(got) &&
              got.kind == LiveKind::Strings && got.token == stringToken,
              "non-pattern drain skips a queued document-owned pattern result");

        got = LiveScanResult{};
        CHECK(svc.tryTakePattern(patternToken, got) &&
              got.kind == LiveKind::Pattern && got.token == patternToken &&
              got.hits == std::vector<uint64_t>{imgBase + 0x40},
              "matching document token receives its retained pattern result");
    }

    // Pattern results are retained for their exact token owner even if enough
    // ordinary shared completions arrive to exercise the 256-result eviction
    // bound. The ordinary queue remains bounded independently.
    {
        LiveScanService retentionSvc([](Engine, Arch)
                                     -> std::unique_ptr<IDisassembler> {
            return std::make_unique<StubDisasm>();
        });
        SigPattern pattern;
        CHECK(ParseSignature("90", pattern),
              "retained live pattern parses");
        const uint64_t patternToken = retentionSvc.requestPattern(
            {{imgBase, 1}}, pattern, reader, retentionSvc.epoch());
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(3);
        while (retentionSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!retentionSvc.busy(),
              "retained Pattern completion reached the result queue");

        DecoderConfig decompileConfig;
        decompileConfig.engine = Engine::Zydis;
        decompileConfig.arch = Arch::X64;
        LiveDecompileIdentity retainedIdentity;
        retainedIdentity.pid = 41;
        retainedIdentity.sessionGeneration = 2;
        retainedIdentity.stopEpoch = 3;
        retainedIdentity.requestGeneration = 4;
        retainedIdentity.functionVA = imgBase;
        const uint64_t decompileToken = retentionSvc.requestDecompile(
            imgBase, 1, true, decompileConfig, reader, retentionSvc.epoch(),
            retainedIdentity);
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (retentionSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!retentionSvc.busy(),
              "retained Decompile completion reached the result queue");

        constexpr size_t kOrdinaryCompletions = 300;
        for (size_t index = 0; index < kOrdinaryCompletions; ++index) {
            retentionSvc.requestStrings(
                {{imgBase, 1}}, reader, retentionSvc.epoch());
        }
        deadline = std::chrono::steady_clock::now() +
                   std::chrono::seconds(3);
        while (retentionSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!retentionSvc.busy(),
              "ordinary completion pressure returned to idle");

        LiveScanResult got;
        CHECK(retentionSvc.tryTakePattern(patternToken, got) && got.complete &&
              got.hits == std::vector<uint64_t>{imgBase},
              "ordinary result eviction cannot discard a token-owned Pattern completion");
        CHECK(retentionSvc.tryTakeDecompile(decompileToken, got) && got.complete,
              "ordinary result eviction cannot discard token-owned live pseudocode");
        size_t ordinaryRetained = 0;
        while (retentionSvc.tryTakeNonPattern(got)) ++ordinaryRetained;
        CHECK(ordinaryRetained == 256,
              "ordinary result retention remains independently capped at 256");
    }

    // Per-token cancellation removes queued and already-completed work without
    // advancing the shared epoch or disturbing another document's Pattern job.
    {
        LiveScanService cancelSvc(LiveScanService::DecoderFactory{});
        SigPattern pattern;
        CHECK(ParseSignature("90", pattern), "cancelable live pattern parses");

        // Eight held jobs saturate the service's bounded 1..8 worker pool. The
        // following target is therefore guaranteed to remain queued until it is
        // canceled, regardless of hardware_concurrency().
        std::atomic<bool> releaseBlockers{false};
        MemReader blocker = [&releaseBlockers](uint64_t, void* out,
                                                size_t n) -> size_t {
            while (!releaseBlockers.load(std::memory_order_acquire))
                std::this_thread::yield();
            if (n) static_cast<uint8_t*>(out)[0] = 0x90;
            return std::min<size_t>(n, 1);
        };
        std::vector<uint64_t> blockerTokens;
        for (size_t index = 0; index < 8; ++index)
            blockerTokens.push_back(cancelSvc.requestPattern(
                {{imgBase + index, 1}}, pattern, blocker, cancelSvc.epoch()));
        const uint64_t queuedToken = cancelSvc.requestPattern(
            {{imgBase + 0x80, 1}}, pattern, reader, cancelSvc.epoch());
        cancelSvc.cancelPattern(queuedToken);
        releaseBlockers.store(true, std::memory_order_release);
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(3);
        while (cancelSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!cancelSvc.busy(), "queued-cancel fixture returned to idle");
        LiveScanResult got;
        CHECK(!cancelSvc.tryTakePattern(queuedToken, got),
              "canceling a queued Pattern prevents its publication");
        size_t blockerResults = 0;
        for (const uint64_t token : blockerTokens) {
            got = LiveScanResult{};
            if (cancelSvc.tryTakePattern(token, got) && got.complete)
                ++blockerResults;
        }
        CHECK(blockerResults == blockerTokens.size(),
              "queued cancellation leaves preceding sibling Pattern jobs intact");

        // Once a result is already queued for adoption, cancelPattern removes
        // only that token and retains a completed sibling result.
        const uint64_t completedToken = cancelSvc.requestPattern(
            {{imgBase, mem.size()}}, pattern, reader, cancelSvc.epoch());
        const uint64_t completedSibling = cancelSvc.requestPattern(
            {{imgBase, mem.size()}}, pattern, reader, cancelSvc.epoch());
        deadline = std::chrono::steady_clock::now() +
                   std::chrono::seconds(3);
        while (cancelSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!cancelSvc.busy(), "completed-cancel fixture reached idle");
        cancelSvc.cancelPattern(completedToken);
        CHECK(!cancelSvc.tryTakePattern(completedToken, got),
              "canceling a completed Pattern removes its queued result");
        got = LiveScanResult{};
        CHECK(cancelSvc.tryTakePattern(completedSibling, got) && got.complete,
              "completed cancellation retains a sibling Pattern result");
    }

    // Cancellation observed while the target reader is in flight suppresses
    // publication after that reader returns. A sibling request remains eligible
    // and completes under the unchanged service epoch.
    {
        LiveScanService cancelSvc(LiveScanService::DecoderFactory{});
        SigPattern canceledPattern;
        SigPattern siblingPattern;
        CHECK(ParseSignature("90", canceledPattern),
              "in-flight canceled pattern parses");
        CHECK(ParseSignature("E8", siblingPattern),
              "in-flight sibling pattern parses");
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
        MemReader heldReader = [&entered, &release](uint64_t, void* out,
                                                    size_t n) -> size_t {
            entered.store(true, std::memory_order_release);
            while (!release.load(std::memory_order_acquire))
                std::this_thread::yield();
            if (n) static_cast<uint8_t*>(out)[0] = 0x90;
            return std::min<size_t>(n, 1);
        };
        const uint64_t canceledToken = cancelSvc.requestPattern(
            {{imgBase, 1}}, canceledPattern, heldReader, cancelSvc.epoch());
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(3);
        while (!entered.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(entered.load(std::memory_order_acquire),
              "canceled Pattern reached its held target-memory reader");

        const uint64_t siblingToken = cancelSvc.requestPattern(
            {{imgBase, mem.size()}}, siblingPattern, reader,
            cancelSvc.epoch());
        cancelSvc.cancelPattern(canceledToken);
        release.store(true, std::memory_order_release);
        deadline = std::chrono::steady_clock::now() +
                   std::chrono::seconds(3);
        while (cancelSvc.busy() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!cancelSvc.busy(), "in-flight cancellation fixture returned to idle");

        LiveScanResult got;
        CHECK(!cancelSvc.tryTakePattern(canceledToken, got),
              "in-flight canceled Pattern publishes no result");
        CHECK(cancelSvc.tryTakePattern(siblingToken, got) && got.complete &&
              got.hits == std::vector<uint64_t>{imgBase + 0x40},
              "in-flight cancellation leaves sibling Pattern completion intact");
    }

    // Destruction cancels already-running uncapped Pattern work rather than
    // waiting for the remainder of its address range. Saturate every possible
    // worker with a held first read and keep a marker job queued; destruction
    // releases that marker before join, proving its cancellation state is set
    // before the held reads return.
    {
        auto shutdownSvc = std::make_unique<LiveScanService>(
            LiveScanService::DecoderFactory{});
        SigPattern pattern;
        CHECK(ParseSignature("90", pattern),
              "shutdown-cancel live pattern parses");

        unsigned workerCount = std::thread::hardware_concurrency();
        workerCount = workerCount > 3 ? workerCount - 2 : 1;
        workerCount = (std::min)(workerCount, 8u);
        std::atomic<unsigned> reads{0};
        std::atomic<bool> releaseReads{false};
        MemReader heldReader = [&reads, &releaseReads](
                                   uint64_t, void* out, size_t n) -> size_t {
            reads.fetch_add(1, std::memory_order_acq_rel);
            while (!releaseReads.load(std::memory_order_acquire))
                std::this_thread::yield();
            if (n) static_cast<uint8_t*>(out)[0] = 0x90;
            return (std::min)(n, size_t{1});
        };
        constexpr unsigned kMaxWorkers = 8;
        for (unsigned index = 0; index < kMaxWorkers; ++index) {
            shutdownSvc->requestPattern(
                {{imgBase + index * 0x10, 2}}, pattern, heldReader,
                shutdownSvc->epoch(), 0, 0, 1);
        }
        auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::seconds(3);
        while (reads.load(std::memory_order_acquire) < workerCount &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(reads.load(std::memory_order_acquire) == workerCount,
              "shutdown fixture held every live-scan worker in its first read");

        auto queuedMarker = std::make_shared<int>(1);
        std::weak_ptr<int> queuedMarkerLifetime = queuedMarker;
        MemReader queuedReader = [queuedMarker](uint64_t, void* out,
                                                size_t n) -> size_t {
            if (n) static_cast<uint8_t*>(out)[0] = 0x90;
            return (std::min)(n, size_t{1});
        };
        shutdownSvc->requestPattern(
            {{imgBase + 0x1000, 1}}, pattern, std::move(queuedReader),
            shutdownSvc->epoch(), 0, 0, 1);
        queuedReader = {};
        queuedMarker.reset();
        CHECK(!queuedMarkerLifetime.expired(),
              "shutdown marker remains owned by a queued Pattern job");

        std::atomic<bool> destroyed{false};
        std::thread destroyer(
            [service = std::move(shutdownSvc), &destroyed]() mutable {
                service.reset();
                destroyed.store(true, std::memory_order_release);
            });
        deadline = std::chrono::steady_clock::now() +
                   std::chrono::seconds(1);
        while (!queuedMarkerLifetime.expired() &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(queuedMarkerLifetime.expired(),
              "destruction drops queued Pattern jobs before waiting for workers");

        const unsigned readsAtCancellation =
            reads.load(std::memory_order_acquire);
        releaseReads.store(true, std::memory_order_release);
        destroyer.join();
        CHECK(destroyed.load(std::memory_order_acquire),
              "LiveScanService destruction completed after the held read returned");
        CHECK(reads.load(std::memory_order_acquire) == readsAtCancellation,
              "shutdown cancellation prevents another uncapped Pattern chunk read");
    }

    // A result cap reports real omission, while byteCap == 0 means uncapped.
    // The explicit byte cap is measured over unique target bytes, not overlap
    // reads, and therefore excludes the second planted match predictably.
    {
        const uint64_t patternBase = imgBase + 0x400000;
        const std::vector<uint8_t> patternMemory = {
            0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00,
            0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x00,
        };
        MemReader patternReader = [patternBase, &patternMemory](
                                      uint64_t va, void* out, size_t n) -> size_t {
            if (va < patternBase) return 0;
            const uint64_t relative = va - patternBase;
            if (relative >= patternMemory.size()) return 0;
            const size_t offset = static_cast<size_t>(relative);
            const size_t count = std::min(n, patternMemory.size() - offset);
            std::memcpy(out, patternMemory.data() + offset, count);
            return count;
        };
        SigPattern pattern;
        CHECK(ParseSignature("AA BB CC DD", pattern),
              "concrete live pattern parses");

        uint64_t tok = svc.requestPattern(
            {{patternBase, patternMemory.size()}}, pattern, patternReader,
            svc.epoch(), 1, 0);
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "hit-capped pattern job produced a result");
        CHECK(got.hits == std::vector<uint64_t>{patternBase + 2} && got.truncated,
              "pattern hit cap retains the first hit and reports omitted hits");

        tok = svc.requestPattern(
            {{patternBase, patternMemory.size()}}, pattern, patternReader,
            svc.epoch(), 16, 8);
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "byte-capped pattern job produced a result");
        CHECK(got.hits == std::vector<uint64_t>{patternBase + 2} &&
              got.truncated && got.scannedBytes == 8 && got.attemptedBytes == 8,
              "explicit byte cap keeps in-budget matches and reports a partial scan");

        tok = svc.requestPattern(
            {{patternBase, patternMemory.size()}}, pattern, patternReader,
            svc.epoch(), 16, 0);
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "uncapped pattern job produced a result");
        CHECK((got.hits == std::vector<uint64_t>{patternBase + 2,
                                                 patternBase + 10} &&
               !got.truncated &&
               got.scannedBytes == patternMemory.size() &&
               got.attemptedBytes == patternMemory.size()),
              "zero byte cap scans the complete range without the legacy cutoff");
    }

    // Short and zero target-memory reads are successful partial scans: bytes
    // actually returned can still match, but the result must not claim complete
    // coverage of the requested address range.
    {
        const uint64_t patternBase = imgBase + 0x500000;
        const std::vector<uint8_t> patternMemory = {
            0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40,
        };
        SigPattern pattern;
        CHECK(ParseSignature("DE AD BE EF", pattern),
              "partial-read live pattern parses");
        MemReader shortReader = [patternBase, &patternMemory](
                                    uint64_t va, void* out, size_t n) -> size_t {
            if (va != patternBase || !n) return 0;
            const size_t count = std::min<size_t>({n, patternMemory.size(), 4});
            std::memcpy(out, patternMemory.data(), count);
            return count;
        };
        uint64_t tok = svc.requestPattern(
            {{patternBase, 32}}, pattern, shortReader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "short-read pattern job produced a result");
        CHECK(got.hits == std::vector<uint64_t>{patternBase},
              "bytes returned by a short read are still searched");
        CHECK(got.complete && !got.truncated &&
              got.scannedBytes == 4 && got.attemptedBytes == 32 &&
              got.partialChunks == 1 && got.unreadableChunks == 0,
              "short read is a completed scan with explicit partial coverage");

        MemReader zeroReader = [](uint64_t, void*, size_t) -> size_t { return 0; };
        tok = svc.requestPattern(
            {{patternBase, 32}}, pattern, zeroReader, svc.epoch());
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "zero-read pattern job produced a result");
        CHECK(got.complete && got.hits.empty() && !got.truncated &&
              got.scannedBytes == 0 && got.attemptedBytes == 32 &&
              got.partialChunks == 0 && got.unreadableChunks == 1,
              "unreadable live range has explicit zero-read coverage diagnostics");
    }

    // Pattern results carry the same epoch ownership as the other live jobs.
    // Hold the reader until the caller supersedes the request so this cannot
    // pass merely because a tiny job happened to finish before bumpEpoch().
    {
        SigPattern pattern;
        CHECK(ParseSignature("90", pattern), "epoch-gated live pattern parses");
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
        MemReader heldReader = [&entered, &release](uint64_t, void* out,
                                                    size_t n) -> size_t {
            entered.store(true, std::memory_order_release);
            while (!release.load(std::memory_order_acquire))
                std::this_thread::yield();
            if (n) static_cast<uint8_t*>(out)[0] = 0x90;
            return std::min<size_t>(n, 1);
        };
        const uint64_t oldEpoch = svc.epoch();
        const uint64_t tok = svc.requestPattern(
            {{imgBase, 1}}, pattern, heldReader, oldEpoch);
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::seconds(3);
        while (!entered.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(entered.load(std::memory_order_acquire),
              "held pattern job reached the identity-bound reader");
        svc.bumpEpoch();
        release.store(true, std::memory_order_release);
        const auto idleDeadline = std::chrono::steady_clock::now() +
                                  std::chrono::seconds(3);
        while (svc.busy() && std::chrono::steady_clock::now() < idleDeadline)
            std::this_thread::yield();
        CHECK(!svc.busy(), "superseded pattern job returned from its reader");
        LiveScanResult stale;
        bool published = false;
        while (svc.tryTake(stale))
            if (stale.token == tok) published = true;
        CHECK(!published,
              "superseded pattern result is not published for a new live owner");
    }

    // ---- Xref ----
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        uint64_t tok = svc.requestXref(ranges, kCallTarget, Engine::Zydis, Arch::X64, reader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "xref job produced a result");
        bool hit = false;
        for (uint64_t a : got.hits) if (a == imgBase + 0x40) hit = true;
        CHECK(hit, "live xref found the call referencing the target at +0x40");
        CHECK(got.target == kCallTarget, "xref result echoes the target");
        CHECK(got.complete && got.error.empty(), "successful xref is explicitly complete");
        CHECK(got.coverageComplete() && got.scannedBytes == mem.size() &&
              got.attemptedBytes == mem.size(), "xref reports complete byte coverage separately from job completion");
        CHECK(FormatLiveXrefStatus(got).find("partial") == std::string::npos,
              "complete xref scope does not show a partial warning");
    }

    // ---- Live decompilation ----
    // The worker owns the target-memory read, byte hash, CFG, and decompiler.
    // Its result is routed by token and retains the exact session/stop/request
    // identity supplied by the UI. An unknown-size window is explicitly partial.
    {
        DecoderConfig config;
        config.engine = Engine::Zydis;
        config.arch = Arch::X64;
        LiveDecompileIdentity identity;
        identity.pid = 77;
        identity.sessionGeneration = 9;
        identity.stopEpoch = 11;
        identity.requestGeneration = 13;
        identity.functionVA = imgBase + 0x90;
        auto liveNames = std::make_shared<DecompileNameMap>();
        (*liveNames)[identity.functionVA] = "renamed_live";
        const uint64_t token = svc.requestDecompile(
            identity.functionVA, 2, false, config, reader, svc.epoch(), identity,
            liveNames, "void analyst_root(void)");
        auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (svc.busy() && std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!svc.busy(), "live decompile reached the completed queue");

        LiveScanResult got;
        CHECK(!svc.tryTakeDecompile(token + 1, got),
              "wrong token cannot consume a live decompile result");
        CHECK(!svc.tryTakeNonPattern(got),
              "shared result drain cannot steal token-owned live pseudocode");
        CHECK(svc.tryTakeDecompile(token, got),
              "matching token receives the live decompile result");
        CHECK(got.complete && got.error.empty() && !got.decompile.text.empty(),
              "live decompile completed on the worker");
        CHECK(got.decompile.text.find("void renamed_live(void)") != std::string::npos &&
              got.decompile.text.find("analyst_rootrenamed_live") == std::string::npos,
              "live worker structurally normalizes a complete persisted prototype");
        CHECK(got.decompileIdentity.pid == identity.pid &&
              got.decompileIdentity.sessionGeneration == identity.sessionGeneration &&
              got.decompileIdentity.stopEpoch == identity.stopEpoch &&
              got.decompileIdentity.requestGeneration == identity.requestGeneration &&
              got.decompileIdentity.functionVA == identity.functionVA,
              "live decompile echoes exact session, stop, request, and VA identity");
        CHECK(got.decompileByteHash != 0 && got.decompileBytesRead == 2,
              "live decompile hashes the exact bytes read by its worker");
        CHECK(!got.decompile.complete && std::any_of(
                  got.decompile.diagnostics.begin(), got.decompile.diagnostics.end(),
                  [](const DecompileDiagnostic& diagnostic) {
                      return diagnostic.kind == DecompileDiagnosticKind::ClippedInput;
                  }),
              "unknown live extent remains explicitly incomplete");

        const uint64_t firstHash = got.decompileByteHash;
        const auto firstCapture = got.decompileCapture;
        ++identity.requestGeneration;
        const uint64_t unchangedToken = svc.requestDecompile(
            identity.functionVA, 2, false, config, reader, svc.epoch(), identity,
            liveNames, "void analyst_root(void)", false, firstHash, firstCapture->compatibilityPrototype, firstCapture);
        got = {};
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!svc.tryTakeDecompile(unchangedToken, got) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(got.complete && got.decompileBytesUnchanged &&
              got.decompileByteHash == firstHash && got.decompile.text.empty(),
              "live byte revalidation skips decompilation when the hash is unchanged");

        mem[0x90] = 0xCC;
        ++identity.requestGeneration;
        const uint64_t changedToken = svc.requestDecompile(
            identity.functionVA, 2, true, config, reader, svc.epoch(), identity,
            {}, {}, true, firstHash);
        got = {};
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!svc.tryTakeDecompile(changedToken, got) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(got.decompileByteHash != 0 && got.decompileByteHash != firstHash,
              "same live VA with changed bytes receives a distinct byte identity");
        // The stub may independently retain unknown machine effects. Only the
        // extent diagnostic distinguishes a known clipped function from an
        // unknown-size window; do not erase unrelated honest uncertainty.
        const bool knownExtentDiagnostic = std::any_of(
            got.decompile.diagnostics.begin(),got.decompile.diagnostics.end(),
            [](const DecompileDiagnostic& diagnostic) {
                return diagnostic.kind == DecompileDiagnosticKind::ClippedInput &&
                    diagnostic.message == "known live function extent exceeds the 16 KiB decompilation cap";
            });
        const bool unknownExtentDiagnostic = std::any_of(
            got.decompile.diagnostics.begin(),got.decompile.diagnostics.end(),
            [](const DecompileDiagnostic& diagnostic) {
                return diagnostic.kind == DecompileDiagnosticKind::ClippedInput &&
                    diagnostic.message.find("live function extent is unknown") != std::string::npos;
            });
        CHECK(!got.decompileBytesUnchanged && !got.decompile.text.empty() &&
              !got.decompile.complete && knownExtentDiagnostic && !unknownExtentDiagnostic,
              "changed or clipped known extents rerun decompilation with an exact limitation");
        mem[0x90] = 0x90;

        MemReader throwingDecompileReader = [](uint64_t, void*, size_t) -> size_t {
            throw std::runtime_error("decompile read failure");
        };
        ++identity.requestGeneration;
        const uint64_t failedToken = svc.requestDecompile(
            identity.functionVA, 2, true, config, throwingDecompileReader,
            svc.epoch(), identity);
        got = {};
        deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
        while (!svc.tryTakeDecompile(failedToken, got) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::yield();
        CHECK(!got.complete && got.error.find("decompile read failure") != std::string::npos &&
              got.decompileIdentity.requestGeneration == identity.requestGeneration &&
              got.decompileIdentity.functionVA == identity.functionVA,
              "live decompile worker exceptions retain token identity for terminal UI handling");
    }

    // Keep the complete range inventory until the worker applies its byte
    // budget. Exactly filling the budget is only partial if a real tail exists.
    {
        uint64_t tok = svc.requestXref({{imgBase, mem.size()}}, kCallTarget,
            Engine::Zydis, Arch::X64, reader, svc.epoch(), 3000, mem.size());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "exact-byte-budget xref produced a result");
        CHECK(got.coverageComplete(), "exact-byte-budget xref has no omitted scope");

        tok = svc.requestXref({{imgBase, mem.size()}, {imgBase + mem.size(), 32}},
            kCallTarget, Engine::Zydis, Arch::X64, reader, svc.epoch(), 3000, mem.size());
        CHECK(collect(3000, tok, got), "range-tail-capped xref produced a result");
        CHECK(got.complete && got.truncated && !got.coverageComplete() &&
              got.scannedBytes == mem.size() && got.attemptedBytes == mem.size() &&
              got.hits == std::vector<uint64_t>{imgBase + 0x40},
              "omitted next range is partial without discarding useful references");
        CHECK(FormatLiveXrefStatus(got).find("scan limit reached") != std::string::npos &&
              FormatLiveXrefStatus(got).find("Missing references remain unknown") != std::string::npos,
              "range-tail omission remains explicit in displayed xref status");

        tok = svc.requestXref({{imgBase, mem.size()}}, kCallTarget,
            Engine::Zydis, Arch::X64, reader, svc.epoch(), 3000, 0x60);
        CHECK(collect(3000, tok, got), "within-range-capped xref produced a result");
        CHECK(got.truncated && !got.coverageComplete() &&
              got.attemptedBytes == 0x60 && got.scannedBytes == 0x60,
              "omitted final range bytes are also partial scope");
    }

    // A successful worker can still have missing bytes. Preserve the read prefix
    // and later ranges, but never turn an empty/partial read into no references.
    {
        uint64_t tok = svc.requestXref({{imgBase, mem.size() + 32},
                                       {imgBase + 0x2000, 64}}, kCallTarget,
            Engine::Zydis, Arch::X64, reader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "short-and-unreadable xref produced a result");
        CHECK(got.complete && !got.truncated && !got.coverageComplete() &&
              got.partialChunks == 1 && got.unreadableChunks == 1 &&
              got.attemptedBytes == mem.size() + 96 && got.scannedBytes == mem.size() &&
              got.hits == std::vector<uint64_t>{imgBase + 0x40},
              "short and failed xref reads retain hits with exact missing-byte counts");
        const std::string status = FormatLiveXrefStatus(got);
        CHECK(status.find("1 short read(s), 1 unreadable range(s)") != std::string::npos &&
              status.find("scan limit") == std::string::npos,
              "read failures are not mislabeled as a hit/byte cap");

        tok = svc.requestXref({{imgBase + 0x2000, 64}}, kCallTarget,
            Engine::Zydis, Arch::X64, reader, svc.epoch());
        CHECK(collect(3000, tok, got), "empty unreadable xref produced a result");
        CHECK(got.hits.empty() && !got.coverageComplete() &&
              FormatLiveXrefStatus(got).find("Missing references remain unknown") != std::string::npos,
              "an unreadable zero-hit scan cannot imply the target is unused");

        tok = svc.requestXref({{imgBase, mem.size()}}, kCallTarget,
            Engine::Zydis, Arch::X64, reader, svc.epoch(), 3000, mem.size(),
            "Region query stopped before the end of the address space.");
        CHECK(collect(3000, tok, got), "partial-map xref produced a result");
        CHECK(got.complete && !got.coverageComplete() && !got.truncated &&
              FormatLiveXrefStatus(got).find("memory map partial: Region query stopped") != std::string::npos,
              "caller memory-map provenance survives successful range reads");
    }

    // Full decoder configuration reaches the private worker decoder, and a
    // decoder initialization failure is a result rather than an empty success.
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        DecoderConfig config;
        config.engine = Engine::Capstone;
        config.arch = Arch::PPC64;
        config.byteOrder = ByteOrder::Big;
        config.features.riscvCompressed = false;
        uint64_t tok = svc.requestXref(ranges, kCallTarget, config, reader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "configured xref job produced a result");
        CHECK(observedConfig == config, "live xref preserved byte order and feature bits");
        CHECK(got.complete && got.error.empty(), "configured decoder completed normally");

        config.features.armV8 = true; // fixture's explicit failure switch
        tok = svc.requestXref(ranges, kCallTarget, config, reader, svc.epoch());
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "failed-decoder xref published a result");
        CHECK(!got.complete && !got.error.empty() && got.hits.empty(),
              "failed decoder is not reported as an empty successful xref");
        CHECK(got.error.find("configured decoder unavailable") != std::string::npos,
              "failed decoder reason is preserved");
        CHECK(!got.coverageComplete() &&
              FormatLiveXrefStatus(got).find("failed: configured decoder unavailable") != std::string::npos,
              "UI xref status retains decoder failures rather than displaying zero references");
    }

    // ---- ReadImage ----
    {
        uint64_t tok = svc.requestReadImage(imgBase, 0x80, /*moduleBase=*/imgBase, reader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "read-image job produced a result");
        CHECK(got.image.size() == 0x80, "read-image returned the requested span");
        CHECK(got.moduleBase == imgBase, "read-image echoes the module base");
        CHECK(!got.image.empty() && got.image[0x10] == (uint8_t)'H', "read-image bytes match the source");
    }

    // An exception from a target-memory reader is reported as a failed job and
    // does not escape the worker thread or poison the pool.
    {
        MemReader throwingReader = [](uint64_t, void*, size_t) -> size_t {
            throw std::runtime_error("fixture read failure");
        };
        uint64_t tok = svc.requestReadImage(imgBase, 0x20, imgBase,
                                            throwingReader, svc.epoch());
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "throwing reader produced a failure result");
        CHECK(!got.complete && got.error.find("fixture read failure") != std::string::npos,
              "worker exception text is preserved");

        tok = svc.requestReadImage(imgBase, 0x20, imgBase, reader, svc.epoch());
        got = LiveScanResult{};
        CHECK(collect(3000, tok, got), "pool accepted a job after worker exception");
        CHECK(got.complete && got.image.size() == 0x20,
              "post-exception worker result completed normally");
    }

    // ---- Epoch gating: a bumped epoch means no result is accepted as current ----
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        svc.requestStrings(ranges, reader, svc.epoch());
        svc.bumpEpoch();
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(400);
        while (std::chrono::steady_clock::now() < deadline) {
            LiveScanResult got;
            if (svc.tryTake(got)) CHECK(got.epoch != svc.epoch(), "superseded live result not current-epoch");
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }

    // ---- cancelAndWaitIdle leaves the pool idle ----
    {
        std::vector<LiveRange> ranges = { { imgBase, mem.size() } };
        svc.requestStrings(ranges, reader, svc.epoch());
        svc.cancelAndWaitIdle();
        CHECK(!svc.busy(), "not busy after cancelAndWaitIdle");
    }

    // ---- Prioritized live string ranges (.rdata + MEM_PRIVATE before .text + .vmp0) ----
    {
        const uint64_t packedBase = 0x7FF600000000ull;
        const size_t packedSize = 0x30000;
        std::vector<uint8_t> packedImg(packedSize, 0);
        // Minimal PE64 header with 3 sections: .text (+0x1000..+0x10000), .rdata (+0x10000..+0x20000), .vmp0 (+0x20000..+0x30000)
        packedImg[0] = 'M'; packedImg[1] = 'Z';
        const uint32_t lfanew = 0x80;
        std::memcpy(packedImg.data() + 0x3C, &lfanew, 4);
        packedImg[lfanew + 0] = 'P'; packedImg[lfanew + 1] = 'E';
        const uint16_t numSec = 3;
        const uint16_t optSize = 0xF0;
        std::memcpy(packedImg.data() + lfanew + 6, &numSec, 2);
        std::memcpy(packedImg.data() + lfanew + 20, &optSize, 2);
        auto writeSec = [&](size_t idx, const char* name, uint32_t rva, uint32_t vsz, uint32_t chars) {
            uint8_t* s = packedImg.data() + lfanew + 24 + optSize + idx * 40;
            std::memcpy(s, name, std::min<size_t>(8, std::strlen(name)));
            std::memcpy(s + 8, &vsz, 4);
            std::memcpy(s + 12, &rva, 4);
            std::memcpy(s + 16, &vsz, 4);
            std::memcpy(s + 36, &chars, 4);
        };
        writeSec(0, ".text",  0x01000, 0x0F000, 0x60000020u);
        writeSec(1, ".rdata", 0x10000, 0x10000, 0x40000040u);
        writeSec(2, ".vmp0",  0x20000, 0x10000, 0x40000040u);

        // Fill .text and .vmp0 with dozens of 6-char ASCII opcode/stub noise runs.
        for (size_t i = 0; i < 60; ++i) {
            char noise[16]{};
            std::snprintf(noise, sizeof(noise), "OPNO%02zu", i);
            std::memcpy(packedImg.data() + 0x1000 + i * 16, noise, std::strlen(noise));
            std::snprintf(noise, sizeof(noise), "VMNO%02zu", i);
            std::memcpy(packedImg.data() + 0x20000 + i * 16, noise, std::strlen(noise));
        }
        const char* rdataStr = "RealUnpackedRdataString";
        std::memcpy(packedImg.data() + 0x10040, rdataStr, std::strlen(rdataStr));

        const uint64_t heapBase = 0x22000000000ull;
        std::vector<uint8_t> heapMem(0x1000, 0);
        const char* heapStr = "DynamicHeapPayloadString";
        std::memcpy(heapMem.data() + 0x80, heapStr, std::strlen(heapStr));

        const uint64_t sysBase = 0x7FFE00000000ull;
        std::vector<uint8_t> sysMem(0x2000, 0);
        const char* sysStr = "SystemDllNoiseString";
        std::memcpy(sysMem.data() + 0x40, sysStr, std::strlen(sysStr));

        MemReader packedReader = [&](uint64_t va, void* out, size_t n) -> size_t {
            if (va >= packedBase && va - packedBase < packedImg.size()) {
                const size_t off = static_cast<size_t>(va - packedBase);
                const size_t k = std::min(n, packedImg.size() - off);
                std::memcpy(out, packedImg.data() + off, k);
                return k;
            }
            if (va >= heapBase && va - heapBase < heapMem.size()) {
                const size_t off = static_cast<size_t>(va - heapBase);
                const size_t k = std::min(n, heapMem.size() - off);
                std::memcpy(out, heapMem.data() + off, k);
                return k;
            }
            if (va >= sysBase && va - sysBase < sysMem.size()) {
                const size_t off = static_cast<size_t>(va - sysBase);
                const size_t k = std::min(n, sysMem.size() - off);
                std::memcpy(out, sysMem.data() + off, k);
                return k;
            }
            return 0;
        };

        std::vector<LiveModuleSpan> mods = {
            { packedBase, packedSize, false },
            { sysBase, sysMem.size(), true }
        };
        // Even if a packer mapped the entire main image as one RWX region, PE section
        // splitting still isolates .rdata ahead of .text and .vmp0.
        std::vector<LiveMemoryRegion> regs = {
            { heapBase, heapMem.size(), 0x1000u, 0x04u, 0x20000u, true, false },
            { packedBase, packedSize,   0x1000u, 0x40u, 0x1000000u, true, true },
            { sysBase, sysMem.size(),   0x1000u, 0x02u, 0x1000000u, true, false }
        };

        const auto prioritized = BuildPrioritizedLiveStringRanges(
            packedBase, packedSize, mods, regs, packedReader);
        CHECK(!prioritized.empty() && prioritized.front().base == packedBase + 0x10000,
              "main .rdata section is placed first in live string scan priority");

        // Tight cap = 3: must still capture both .rdata and MEM_PRIVATE strings before .text/.vmp0 noise!
        const uint64_t tok = svc.requestStrings(prioritized, packedReader, svc.epoch(), 3);
        LiveScanResult got;
        CHECK(collect(3000, tok, got), "prioritized packed-image string scan completed");
        bool sawRdata = false, sawHeap = false, sawSys = false;
        for (const auto& s : got.strings) {
            if (s.text == rdataStr && s.address == packedBase + 0x10040) sawRdata = true;
            if (s.text == heapStr && s.address == heapBase + 0x80) sawHeap = true;
            if (s.text == sysStr) sawSys = true;
        }
        CHECK(sawRdata && sawHeap, "unpacked .rdata and MEM_PRIVATE heap strings survive .text/.vmp0 opcode noise");
        CHECK(!sawSys, "Windows system DLL strings are excluded by default");
    }

    // The historical two-argument factory remains source compatible.
    {
        LiveScanService legacy([](Engine, Arch) -> std::unique_ptr<IDisassembler> {
            return std::make_unique<StubDisasm>();
        });
        legacy.cancelAndWaitIdle();
    }

    if (g_fail == 0) std::printf("livescan_service_test: all checks passed\n");
    else             std::printf("livescan_service_test: %d FAILED\n", g_fail);
    return g_fail ? 1 : 0;
}
