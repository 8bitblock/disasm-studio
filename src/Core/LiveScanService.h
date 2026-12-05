#pragma once
//
// LiveScanService.h
// A background WORKER POOL for scans that read LIVE DEBUGGEE MEMORY, so they no longer
// block the ImGui render thread:
//   * Strings   — extract printable strings from a set of memory ranges.
//   * Xref      — decode-sweep executable ranges for instructions referencing a target.
//   * ReadImage — copy one module's mapped image out of the process (backs the parallel
//                 "analyze all modules": the UI then loadFromMemory's it + hands the
//                 BinaryFile to AnalysisService).
//   * Pattern   — masked AOB/value matching over readable regions in bounded chunks.
//
// This is the sibling of AnalysisService. The crucial difference: AnalysisService must
// NEVER touch the Debugger, so it can't do these. A LiveScanService job instead carries
// a `reader` closure bound to Debugger::readMemoryMasked (which is thread-safe), and the
// worker only ever calls that closure + its own private decoder — never ImGui, never the
// Debugger directly, never a shared decoder. Results are delivered through a polled queue
// the render thread drains each frame; an epoch drops results a detach/reload superseded,
// and a per-request token matches "the latest request of this kind".
//
// Lifetime: declare a LiveScanService AFTER the Debugger it reads, so its dtor (which
// joins the workers) runs BEFORE the Debugger is destroyed — no worker can call a freed
// reader. The ranges to scan are captured on the UI thread (so the worker never calls
// Debugger::regions()/ProcessManager); the reader is the only debuggee touch-point.
//
// ImGui-free / Win32-free, so the mechanics are unit-testable with a stub reader +
// stub disassembler (see tests/livescan_service_test.cpp).
//
#include "LiveDecompileStorage.h"
#include "LiveListingBuild.h"
#include "AnalysisJobs.h"                // StrResult, ScanStringsBuffer
#include "SigMatch.h"                    // SigPattern, masked byte search
#include "../Disasm/IDisassembler.h"     // Engine, Arch, IDisassembler

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

namespace ds {

enum class LiveKind : uint32_t { Strings, Xref, ReadImage, Pattern, Decompile, Listing };

// One [base, base+size) span of debuggee memory to scan/read.
struct LiveRange { uint64_t base = 0; uint64_t size = 0; };

using MemReader = std::function<size_t(uint64_t va, void* out, size_t n)>;

struct LiveModuleSpan {
    uint64_t base = 0;
    uint64_t size = 0;
    bool isSystemModule = false;
};

struct LiveMemoryRegion {
    uint64_t base = 0;
    uint64_t size = 0;
    uint32_t state = 0;
    uint32_t protect = 0;
    uint32_t type = 0;
    bool readable = false;
    bool executable = false;
};

struct LiveStringScanOptions {
    bool includePrivateMemory = true;
    bool includeSystemModules = false;
    uint64_t maxPrivateRegionBytes = 32ull * 1024 * 1024;
    uint64_t maxTotalPrivateBytes  = 192ull * 1024 * 1024;
};

inline constexpr size_t kDefaultLiveStringScanCap = 300000;
inline constexpr size_t kDefaultLiveStringByteCap = 512ull * 1024 * 1024;

// Partition live memory into string-scan priority tiers so large .text code
// sections or high-entropy packer stubs (.vmp*, .themida, .upx*) cannot
// exhaust strCap before unpacked .rdata/.data and private heap strings are read.
std::vector<LiveRange> BuildPrioritizedLiveStringRanges(
    uint64_t mainBase, uint64_t mainSize,
    std::span<const LiveModuleSpan> modules,
    std::span<const LiveMemoryRegion> regions,
    const MemReader& headerReader = {},
    const LiveStringScanOptions& options = {});

struct OwnedLiveDecompileRequest {
    std::shared_ptr<const LiveDecompileTicket> ticket;
    uint64_t epoch=0;
    MemReader reader;
    std::function<LiveCodeObservationState(const LiveCodeReadOwner&)> current;
    std::shared_ptr<const LiveDecompileCapture> previous;
};

// Exact provenance for live pseudocode. `stopEpoch` is supplied by the UI's
// paused-context generation/key; `requestGeneration` advances for Refresh and
// scope changes. The worker fills byteHash from the bytes it actually read, so a
// result is never cached as merely "the function at this VA".
struct LiveDecompileIdentity {
    uint32_t pid = 0;
    uint64_t sessionGeneration = 0;
    uint64_t stopEpoch = 0;
    uint64_t requestGeneration = 0;
    uint64_t functionVA = 0;

    bool valid() const {
        return pid != 0 && sessionGeneration != 0 && stopEpoch != 0 &&
               requestGeneration != 0;
    }
};

struct LiveScanResult {
    LiveKind kind  = LiveKind::Strings;
    uint64_t epoch = 0;
    uint64_t token = 0;          // matches the request that produced it
    uint64_t target = 0;         // Xref: the searched address (echoed back)
    uint64_t moduleBase = 0;     // ReadImage: which module (echoed back)
    std::vector<StrResult> strings;   // Strings
    std::vector<uint64_t>  hits;      // Xref instruction addresses / Pattern match addresses
    std::vector<uint8_t>   image;     // ReadImage (the module's mapped bytes)
    uint64_t attemptedBytes = 0;      // Strings/Pattern/Xref: bytes requested within the budget; excludes retry/overlap
    uint64_t scannedBytes = 0;        // Strings/Pattern/Xref: bytes actually read; excludes retry/overlap
    size_t unreadableChunks = 0;      // reads which returned no bytes (Strings includes fallback attempts)
    size_t partialChunks = 0;         // nonempty short reads (Strings includes fallback attempts)
    bool truncated = false;           // hit a cap (strings/hits/bytes)
    bool complete = false;            // false means error describes a failed job
    std::string error;
    std::string scopeWarning;         // Xref: incomplete source memory-region inventory
    LiveDecompileIdentity decompileIdentity;
    uint64_t decompileByteHash = 0;
    size_t decompileBytesRead = 0;
    // Exact scope/read-validity/byte equality can skip CFG/decompiler work.
    // A hash alone is never evidence that displayed text remains current.
    bool decompileBytesUnchanged = false;
    DecompResult decompile; // compatibility requests only; product uses the immutable observation
    std::shared_ptr<LiveDecompileLease> decompileLease;
    std::shared_ptr<const LiveDecompileTicket> decompileTicket;
    std::shared_ptr<const LiveDecompileCapture> decompileCapture;
    std::shared_ptr<const LiveDecompileObservation> decompileObservation;
    std::optional<LiveListingDelivery> listing;
    uint64_t requestedBytes = 0;      // Strings: full supplied range inventory, before budgets
    size_t requestedRanges = 0;       // Strings: nonempty supplied ranges
    size_t completedRanges = 0;       // Strings: ranges fully walked, including unreadable gaps
    size_t readAttempts = 0;          // Strings: reader calls, including page fallback

    // Job completion does not prove an exhaustive search. Partial results stay
    // useful, but omitted ranges or unreadable bytes cannot prove absence.
    bool coverageComplete() const {
        if (kind == LiveKind::Strings)
            return complete && error.empty() && !truncated && scopeWarning.empty() &&
                scannedBytes == requestedBytes && completedRanges == requestedRanges;
        return (kind == LiveKind::Pattern || kind == LiveKind::Xref) &&
            complete && !truncated && !unreadableChunks && !partialChunks && scopeWarning.empty();
    }
};

// Preserve successful partial hits while distinguishing absence from unknown
// coverage. Shared with the UI so worker regressions verify the actual wording.
std::string FormatLiveXrefStatus(const LiveScanResult& result);
std::string FormatLiveStringsStatus(const LiveScanResult& result);

// Lightweight progress for the status-bar bar (lock-free atomic reads).
struct LiveProgress {
    LiveKind kind    = LiveKind::Strings;
    bool     active  = false;
    uint32_t current = 0;   // ranges processed; Pattern reports bounded chunks
    uint32_t total   = 0;   // ranges total; Pattern reports bounded chunks
};

class LiveScanService {
public:
    using DecoderFactory =
        std::function<std::unique_ptr<IDisassembler>(const DecoderConfig&)>;
    using LegacyDecoderFactory =
        std::function<std::unique_ptr<IDisassembler>(Engine, Arch)>;

    explicit LiveScanService(DecoderFactory factory, LiveDecompileLimits limits = {}, LiveListingLimits listingLimits = {});
    explicit LiveScanService(LegacyDecoderFactory factory);
    ~LiveScanService();

    LiveScanService(const LiveScanService&)            = delete;
    LiveScanService& operator=(const LiveScanService&) = delete;

    uint64_t epoch() const { return epoch_.load(std::memory_order_acquire); }
    uint64_t bumpEpoch()   { return epoch_.fetch_add(1, std::memory_order_acq_rel) + 1; }

    // Queue a job; returns a token to match its result with. `reader` must stay valid
    // until the job runs (it captures the Debugger, which outlives this service).
    // Strings read at most 64KiB at once, with one retry per remaining 4KiB page
    // segment. Missing bytes and separate ranges break string continuity. A zero
    // byteCap retains the existing no-read semantics (Pattern's zero is uncapped).
    uint64_t requestStrings(std::vector<LiveRange> ranges, MemReader reader, uint64_t epoch,
                            size_t strCap = kDefaultStringScanCap,
                            size_t byteCap = 256ull * 1024 * 1024);
    uint64_t requestXref(std::vector<LiveRange> ranges, uint64_t target, Engine engine, Arch arch,
                         MemReader reader, uint64_t epoch,
                         size_t hitCap = 3000, size_t byteCap = 64ull * 1024 * 1024,
                         std::string scopeWarning = {});
    // Pass every executable range, without pre-truncating the list: the worker
    // applies byteCap and records any omitted scope in the result.
    uint64_t requestXref(std::vector<LiveRange> ranges, uint64_t target,
                         const DecoderConfig& decoder, MemReader reader, uint64_t epoch,
                         size_t hitCap = 3000, size_t byteCap = 64ull * 1024 * 1024,
                         std::string scopeWarning = {});
    uint64_t requestReadImage(uint64_t base, uint64_t size, uint64_t moduleBase,
                              MemReader reader, uint64_t epoch);
    // Scan readable ranges for a masked byte pattern in bounded chunks. A zero
    // byteCap means there is no artificial coverage cap; hitCap==0 retains all
    // matches. Each chunk reads pattern.size()-1 bytes of lookahead and owns only
    // its non-overlap prefix, so boundary matches are found exactly once.
    uint64_t requestPattern(std::vector<LiveRange> ranges, SigPattern pattern,
                            MemReader reader, uint64_t epoch,
                            size_t hitCap = 4096, uint64_t byteCap = 0,
                            size_t chunkBytes = 1u << 20);
    // Read, hash, build a CFG, and decompile one live-memory function entirely
    // on the worker. `extentKnown` distinguishes a proven function extent from
    // the capped 4 KiB fallback, which must remain visibly incomplete.
    uint64_t requestDecompile(uint64_t functionVA, size_t bytes,
                              bool extentKnown, const DecoderConfig& decoder,
                              MemReader reader, uint64_t epoch,
                              LiveDecompileIdentity identity,
                              std::shared_ptr<const DecompileNameMap> names = {},
                              std::string signature = {},
                              bool extentClipped = false,
                              uint64_t knownByteHash = 0,
                              std::shared_ptr<const FunctionPrototype> prototype = {},
                              std::shared_ptr<const LiveDecompileCapture> previous = {});
    LiveDecompileAdmission requestOwnedDecompile(OwnedLiveDecompileRequest request) noexcept;
    LiveListingAdmission requestOwnedListing(OwnedLiveListingRequest) noexcept;
    bool tryTakeListing(uint64_t token, LiveListingDelivery& out);
    void cancelListing(uint64_t token) noexcept;
    size_t retainedListingBytes() const noexcept { return listingBudget_->bytes.load(); }
    size_t retainedListingJobs() const noexcept { return listingBudget_->jobs.load(); }
    size_t retainedDecompileBytes() const noexcept { return decompileBudget_->bytes.load(); }
    size_t retainedDecompileJobs() const noexcept { return decompileBudget_->jobs.load(); }

    // Non-blocking: move the next finished result out, if any (drain in a loop; still
    // check out.epoch == epoch() before applying).
    bool tryTake(LiveScanResult& out);
    // Pattern results are document-owned UI requests. Select them by token so an
    // active sibling document cannot consume another document's completion.
    bool tryTakePattern(uint64_t token, LiveScanResult& out);
    bool tryTakeDecompile(uint64_t token, LiveScanResult& out);
    // Drain ordinary shared live work without removing retained Pattern results.
    bool tryTakeNonPattern(LiveScanResult& out);
    // Retire one queued/running/completed Pattern request without advancing the
    // global live epoch or canceling another document's work.
    void cancelPattern(uint64_t token);
    void cancelDecompile(uint64_t token) noexcept;

    bool         busy() const { return pending_.load(std::memory_order_acquire); }
    LiveProgress progress() const;

    // Announce a batch of `total` ReadImage jobs ("analyze all modules") for the count.
    void beginBatch(uint32_t total) { batchTotal_.store(total, std::memory_order_relaxed);
                                      batchDone_.store(0, std::memory_order_relaxed); }
    uint32_t batchTotal() const { return batchTotal_.load(std::memory_order_relaxed); }
    uint32_t batchDone()  const { return batchDone_.load(std::memory_order_relaxed); }

    void cancelAndWaitIdle();   // blocking: drain + wait for workers idle (before teardown)
    void cancelPending();       // non-blocking: drop queued/unpicked + supersede running

private:
    struct Job {
        LiveKind  kind  = LiveKind::Strings;
        std::vector<LiveRange> ranges;
        uint64_t  target = 0;
        uint64_t  moduleBase = 0;
        DecoderConfig decoder;
        size_t    strCap = kDefaultStringScanCap;
        size_t    hitCap = 3000;
        size_t    byteCap = 256ull * 1024 * 1024;
        size_t    chunkBytes = 1u << 20;
        uint64_t  epoch = 0;
        uint64_t  token = 0;
        MemReader reader;
        SigPattern pattern;
        std::string scopeWarning;
        bool extentKnown = false;
        bool extentClipped = false;
        uint64_t knownByteHash = 0;
        LiveDecompileIdentity decompileIdentity;
        std::shared_ptr<const DecompileNameMap> decompileNames;
        std::string decompileSignature;
        std::shared_ptr<const FunctionPrototype> decompilePrototype;
        std::shared_ptr<const LiveDecompileTicket> decompileTicket;
        std::shared_ptr<LiveDecompileLease> decompileLease;
        std::shared_ptr<const LiveDecompileCapture> previousCapture;
        std::function<LiveCodeObservationState(const LiveCodeReadOwner&)> decompileCurrent;
        std::optional<OwnedLiveListingRequest> listingRequest;
        std::shared_ptr<LiveListingLease> listingLease;
    };

    struct ListingSlot { uint64_t token=0; std::weak_ptr<LiveListingLease> lease; };
    std::array<ListingSlot,16> listingSlots_{};
    std::shared_ptr<LiveListingBudget> listingBudget_;
    void runOwnedListing(const Job&);
    uint64_t enqueue(Job&& j);
    LiveDecompileAdmission enqueueDecompile(Job&& j) noexcept;
    void reapCancelledDecompilesLocked() noexcept;
    struct DecompileSlot { uint64_t token=0; std::weak_ptr<LiveDecompileLease> lease; };
    std::array<DecompileSlot,16> decompileSlots_{};
    std::shared_ptr<LiveDecompileBudget> decompileBudget_;
    // Caller holds mtx_. Pattern/decompile completions are retained until their
    // exact token owner consumes/cancels them; only ordinary shared results
    // take part in the bounded eviction policy.
    void     publishResultLocked(LiveScanResult&& result);
    void     threadMain();
    void     runJob(const Job& j);

    DecoderFactory             factory_;
    std::vector<std::thread>   threads_;
    mutable std::mutex         mtx_;
    std::condition_variable    cv_;
    std::condition_variable    cvIdle_;
    std::deque<Job>            queue_;
    std::deque<LiveScanResult> results_;
    size_t                     nonPatternResultCount_ = 0;
    std::unordered_set<uint64_t> inFlightPatternTokens_;
    std::unordered_set<uint64_t> canceledTokens_;
    int                        inFlight_ = 0;
    uint64_t                   nextToken_ = 1;
    std::atomic<bool>          quit_{false};
    std::atomic<bool>          pending_{false};
    std::atomic<uint64_t>      epoch_{1};
    // Progress (published by whichever worker is running).
    std::atomic<uint32_t>      progKind_{0};
    std::atomic<uint32_t>      progActive_{0};
    std::atomic<uint32_t>      progCur_{0};
    std::atomic<uint32_t>      progTotal_{0};
    std::atomic<uint32_t>      batchTotal_{0};
    std::atomic<uint32_t>      batchDone_{0};
};

} // namespace ds
