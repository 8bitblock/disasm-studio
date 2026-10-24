#pragma once
//
// AnalysisService.h
// A background WORKER POOL that runs the heavy, image-reading analysis passes
// (string scan + function discovery/naming + listing index + xref sweep) off the
// ImGui render thread, so loading a large binary never freezes the UI and many
// modules can be analyzed in parallel. Results are handed back through a
// mutex-guarded queue the render thread drains each frame; an epoch counter drops
// results that a newer binary load or patch has superseded.
//
// Three responsiveness properties matter:
//   * INTERACTION FIRST — selected-function and visible-listing requests use a
//     separate priority lane; bulk passes yield at their cancellation checkpoints
//     and resume using immutable cached pass results. Admission is bounded.
//   * PARALLELISM — N worker threads (≈ cores-2) so a "analyze every module"
//     batch fans out across cores while the single render thread stays free.
//   * INCREMENTAL DELIVERY — each pass (strings, then functions, then listing,
//     then xref) is pushed as a separate result the moment it finishes, so the
//     cheap functions/strings appear immediately and the heavier listing/xref
//     sweeps never delay them.
//
// Mirrors the existing Debugger idiom (own threads + lock-guarded snapshot consumed
// by the UI thread). ImGui-free and Win32-free, so the mechanics are unit-testable
// with a stub disassembler (see tests/analysis_service_test.cpp).
//
// Threading contract:
//   * A worker NEVER touches ImGui, the Debugger, or a shared decoder — it builds
//     its own IDisassembler via the injected factory.
//   * Submit from the image owner's thread, serialized with image mutations.
//     Submission captures immutable bytes AND loader/mapping metadata; workers
//     never borrow the supplied BinaryFile. It may change or die after submission.
//   * Owners still cancel superseded work to retire its publication epoch, but
//     cancelPending() suffices before image mutation. Joining is only required
//     when the service itself must be destroyed or synchronously drained.
//
#include "AnalysisRequests.h"
#include "AnalysisOutputs.h"
#include "AnalysisExecutor.h"
#include "AnalysisCache.h"
#include "XrefIndex.h"
#include "AlgoScan.h"                   // AlgoMatch (K_Intent results)
#include "Synthesis.h"                  // SynthResult (K_Synthesis results)
#include "PathExplore.h"                // PathTree (K_PathExplore results)
#include "ValueOrigin.h"
#include "StringActionTrace.h"
#include "BehaviorEvidence.h"
#include "CrackmeTriage.h"              // CrackmeTriageReport (offline network trail)
#include "../Disasm/IDisassembler.h"   // Engine, Arch, IDisassembler

#include <atomic>
#include <array>
#include <cstddef>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

namespace ds {

struct ProjectAnalysisOverrides;

class BinaryFile;

// Which passes a bulk request should run (OR together). K_Synthesis (F1) and
// K_PathExplore (F3, static/structural) target a single region [regionLo,regionHi)
// passed to requestBulk with regionValid=true; the explicit flag keeps VA 0 usable.
// The live-debugger-seeded F3 explore runs on its own thread.
// Coarse "what is the pool doing right now" indicator for the progress bar.


// Lock-free snapshot of pool progress (plain atomic loads; never blocks the UI).
struct ProgressSnapshot {
    AnalysisPhase phase        = AnalysisPhase::Idle;
    uint32_t      current      = 0;   // units depend on phase (bytes / instructions)
    uint32_t      total        = 0;   // 0 => indeterminate
    uint32_t      modulesDone  = 0;   // for a multi-module "analyze all" batch
    uint32_t      modulesTotal = 0;   // 0 => not a batch
    uint64_t      moduleBase   = 0;   // module currently being worked (0 = single binary)
    uint64_t      jobsFailed   = 0;   // worker exceptions converted into failure results
    uint64_t      resultsDropped = 0; // completed results evicted by the bounded queue
    uint64_t      requestsCoalesced = 0; // pending requests merged before execution
    uint64_t      requestsRejected = 0; // bounded admission failures (also delivered as results)
    uint64_t      jobsYielded = 0;   // bulk attempts paused for queued interaction
    uint32_t      queuedJobs = 0;
    uint32_t      runningJobs = 0;
    uint64_t      cacheHits = 0;      // worker-side immutable derived-result reuse
    uint64_t      cacheMisses = 0;    // cacheable passes which required recomputation
};

class AnalysisService {
public:
    using DecoderFactory = std::function<std::unique_ptr<IDisassembler>(const DecoderConfig&)>;
    using LegacyDecoderFactory = std::function<std::unique_ptr<IDisassembler>(Engine, Arch)>;
    static constexpr unsigned kAutomaticWorkerCount = 0;
    static constexpr unsigned kMaxWorkerCount = 8;
    static constexpr size_t kMaxOutstandingJobs = 128;

    // `workerCount == 0` preserves the historical automatic policy
    // (approximately hardware_concurrency()-2, clamped to [1, 8]).  Owners
    // which create several independent services may request a smaller explicit
    // pool so aggregate concurrency remains bounded.
    explicit AnalysisService(DecoderFactory factory,
                             unsigned workerCount = kAutomaticWorkerCount);
    explicit AnalysisService(LegacyDecoderFactory factory,
                             unsigned workerCount = kAutomaticWorkerCount);
    ~AnalysisService();

    AnalysisService(const AnalysisService&)            = delete;
    AnalysisService& operator=(const AnalysisService&) = delete;

    unsigned workerCount() const {
        return static_cast<unsigned>(threads_.size());
    }

    // A process-wide admission arbiter bounds executing analysis across all
    // services. Interaction runs first, then active-document bulk, then other
    // documents. Owners should update this after committing a document switch.
    // A queued request whose owner's workers are busy does not strand another
    // owner's available global slot; same-owner interaction still preempts bulk.
    // Per-owner threads remain; every admitted job owns its immutable image.
    void setActiveDocument(bool active);
    static unsigned globalWorkerLimit();
    // Named, pass-specific entry points. Legacy positional requests below are
    // adapters for callers/tests not yet migrated to the typed submission API.
    void requestDecompile(DecompileAnalysisRequest request);
    void requestImageAnalysis(ImageAnalysisRequest request);

    void requestValueOrigin(const BinaryFile* bin, const DecoderConfig& decoder,
                            uint64_t epoch, std::shared_ptr<const ValueOriginRequest> request);
    void requestStringActionTrace(const BinaryFile* bin, const DecoderConfig& decoder,
        uint64_t epoch, std::shared_ptr<const StringActionTraceRequest> request,
        std::shared_ptr<const std::vector<FuncResult>> functions);
    void requestBehaviorTrace(const BinaryFile* bin, const DecoderConfig& decoder,
        uint64_t epoch, std::shared_ptr<const BehaviorTraceRequest> request,
        std::shared_ptr<const std::vector<FuncResult>> functions);
    void requestBehaviorSearch(const BinaryFile* bin, const DecoderConfig& decoder,
        uint64_t epoch, std::shared_ptr<const BehaviorSearchRequest> request,
        std::shared_ptr<const std::vector<FuncResult>> functions,
        std::shared_ptr<const std::vector<StrResult>> strings);

    // Monotone cancellation token. A result is accepted by the consumer only when
    // result.epoch == epoch(); bumpEpoch() invalidates everything older.
    uint64_t epoch() const { return epoch_.load(std::memory_order_acquire); }
    uint64_t bumpEpoch()   { return epoch_.fetch_add(1, std::memory_order_acq_rel) + 1; }

    // Named pass composition, with immutable source capture and validated
    // target-family admission. Computation and publication masks remain distinct.
    void requestAnalysis(AnalysisRequest request);

    // Non-blocking: move the next finished result out, if any. The pool delivers one
    // result PER PASS, so the caller should drain in a loop each frame and still
    // check out.epoch == epoch() before applying each one.
    bool tryTakeBulk(AnalysisResult& out);

    // True while any request is queued or running (drives the UI's "analyzing…" hint).
    bool     bulkPending()  const { return pending_.load(std::memory_order_acquire); }
    uint32_t pendingKinds() const { return pendingKinds_.load(std::memory_order_acquire); }

    // Lock-free progress snapshot for a progress bar.
    ProgressSnapshot progress() const;

    // Announce that `total` module jobs are about to be enqueued, so progress() can
    // report "N / total modules". Each completed module job increments the count;
    // the batch auto-resets when done reaches total (or on cancelAndWaitIdle).
    void beginModuleBatch(uint32_t total) {
        progModDone_.store(0, std::memory_order_relaxed);
        progModTotal_.store(total, std::memory_order_relaxed);
    }

    // Supersede all queued/running jobs and block until every worker is idle.
    // Image edits only need cancelPending(); retained snapshots remain safe.
    void cancelAndWaitIdle();

    // Non-blocking cancel for a UI "Cancel" button: drop queued jobs + unpicked
    // results and supersede running ones (they bail at the next checkpoint). Safe to
    // call from the render thread — unlike cancelAndWaitIdle it never blocks.
    void cancelPending();

private:
    friend struct AnalysisServiceResultTestAccess;
    struct SharedScheduler;
    static SharedScheduler& scheduler();
    struct BulkJob : AnalysisExecutionRequest {
        uint32_t publishedKinds = 0;
        bool publishedInitialListing = false;
        bool yielded = false;
    };

    void submit(BulkJob job, const BinaryFile* source);
    static void setRequestSource(BulkJob& job, const AnalysisRequestSource& source);
    void threadMain(unsigned workerIndex);
    void runJob(BulkJob& job);
    void refreshPendingLocked();
    void finishModuleLocked(const BulkJob& job);
    static bool interactive(const BulkJob& job);
    bool captureImage(BulkJob& job, const BinaryFile* source);
    bool currentImageDigest(const BinaryFile& image, const std::function<bool()>& cancelled,
                            uint64_t& digest);
    void enqueueLocked(BulkJob job, std::vector<BulkJob>& rejected);
    void publishResult(AnalysisResult&& result);
    void publishFailure(const BulkJob& job, const char* message) noexcept;
    void setPhase(AnalysisPhase p, uint32_t total, uint64_t modBase);

    DecoderFactory               factory_;
    AnalysisCache                cache_;
    // Weak allocation ownership prevents stale pointer reuse without retaining
    // image bytes outside jobs. Revision also guards later in-place writes once
    // no worker snapshot owns the allocation. Semantic keys use the byte digest.
    struct ImageDigestMemo {
        std::weak_ptr<const std::vector<uint8_t>> bytes;
        uint64_t revision = 0, digest = 0;
    };
    std::mutex                  imageDigestMutex_;
    std::deque<ImageDigestMemo>  imageDigests_;
    std::vector<std::thread>     threads_;
    mutable std::mutex           mtx_;
    std::condition_variable      cv_;       // wakes a worker (new job / quit)
    std::condition_variable      cvIdle_;   // wakes cancelAndWaitIdle when fully idle
    std::deque<BulkJob>          queue_;     // pending (unstarted) jobs
    std::deque<AnalysisResult>   results_;   // finished results awaiting pickup
    int                          inFlight_ = 0;  // jobs currently executing
    std::array<uint32_t, kMaxWorkerCount> inFlightKinds_{};
    std::atomic<uint32_t>        queuedInteractive_{0};
    std::atomic<uint32_t>        queuedJobs_{0};
    std::atomic<uint32_t>        runningJobs_{0};
    std::atomic<bool>            activeDocument_{true};
    std::atomic<bool>            quit_{false};
    std::atomic<bool>            pending_{false};
    std::atomic<uint32_t>        pendingKinds_{0};
    std::atomic<uint64_t>        epoch_{1};
    std::atomic<uint64_t>        behaviorSearchGeneration_{0};
    std::atomic<uint64_t>        failedJobs_{0};
    std::atomic<uint64_t>        droppedResults_{0};
    std::atomic<uint64_t>        coalescedRequests_{0};
    std::atomic<uint64_t>        rejectedRequests_{0};
    std::atomic<uint64_t>        yieldedJobs_{0};
    std::atomic<uint64_t>        cacheHits_{0};
    std::atomic<uint64_t>        cacheMisses_{0};

    // Progress channel (published by whichever worker is running; during a batch the
    // module counters are the meaningful aggregate, the per-pass counters cosmetic).
    std::atomic<uint32_t>        progPhase_{0};
    std::atomic<uint32_t>        progCur_{0};
    std::atomic<uint32_t>        progTotal_{0};
    std::atomic<uint32_t>        progModDone_{0};
    std::atomic<uint32_t>        progModTotal_{0};
    std::atomic<uint64_t>        progModBase_{0};
};

} // namespace ds
