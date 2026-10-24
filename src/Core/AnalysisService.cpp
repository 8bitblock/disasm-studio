//
// AnalysisService.cpp — see AnalysisService.h.
//
#include "AnalysisService.h"
#include "AnalysisDigest.h"
#include "ApiDatabase.h"
#include "BinaryFile.h"
#include "CodeByteSignatureBuilder.h"
#include "Project.h"
#include "JumpTableResolver.h"
#include "FuncAnnotate.h"
#include "AuthorizationPatchAdvisor.h"
#include "AuthorizationFieldAlias.h"
#include "MachineIdentityApiCatalog.h"
#include "PersistentStateCatalog.h"
#include "ValidationApiCatalog.h"
#include "VerificationApiCatalog.h"
#include "SynthesisJob.h"     // K_Synthesis (F1)
#include "PathExploreJob.h"   // K_PathExplore (F3, static)
#include "../Disasm/JvmDisassembler.h"   // AttachJvmClass (JavaClass symbolication)
#include "../Disasm/GmlDisassembler.h"
#include "InstructionReference.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <limits>
#include <set>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace ds {
// Central admission keeps existing document-owned queues/lifetimes intact while
// preventing eight documents from each consuming a full eight-worker CPU pool.
// No scheduler lock is held while decoding or while acquiring an owner mutex.
struct AnalysisService::SharedScheduler {
    struct Owner {
        AnalysisService* service = nullptr;
        unsigned capacity = 0;
        unsigned admitted = 0; // includes the interval before the queue is claimed
    };
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<Owner> owners;
    unsigned running = 0;
    // Only owners with an available local worker can consume shared admission.
    std::atomic<unsigned> bestRunnablePriority{3}; // interaction / active / background / idle

    static unsigned priority(const AnalysisService& service) {
        if (service.quit_.load(std::memory_order_acquire) ||
            !service.queuedJobs_.load(std::memory_order_acquire)) return 3;
        if (service.queuedInteractive_.load(std::memory_order_acquire)) return 0;
        return service.activeDocument_.load(std::memory_order_acquire) ? 1u : 2u;
    }
    void refreshLocked() {
        unsigned best = 3;
        for (const Owner& owner : owners)
            if (owner.admitted < owner.capacity)
                best = (std::min)(best, priority(*owner.service));
        bestRunnablePriority.store(best, std::memory_order_release);
    }
    void add(AnalysisService* service, unsigned capacity) {
        std::lock_guard<std::mutex> lock(mutex);
        owners.push_back({service, capacity, 0});
        refreshLocked();
    }
    void remove(AnalysisService* service) {
        std::lock_guard<std::mutex> lock(mutex);
        owners.erase(std::remove_if(owners.begin(), owners.end(),
            [service](const Owner& owner) { return owner.service == service; }), owners.end());
        refreshLocked();
        changed.notify_all();
    }
    void notify() {
        std::lock_guard<std::mutex> lock(mutex);
        refreshLocked();
        changed.notify_all();
    }
    bool acquire(AnalysisService& service) {
        std::unique_lock<std::mutex> lock(mutex);
        // Re-find after each wait: another service may register or unregister
        // while changed.wait releases the scheduler mutex.
        auto owner = [&]() -> Owner& {
            return *std::find_if(owners.begin(), owners.end(),
                [&service](const Owner& item) { return item.service == &service; });
        };
        changed.wait(lock, [&] {
            return service.quit_.load(std::memory_order_acquire) ||
                priority(service) == 3 ||
                (running < AnalysisService::globalWorkerLimit() &&
                 owner().admitted < owner().capacity &&
                 priority(service) <= bestRunnablePriority.load(std::memory_order_acquire));
        });
        if (service.quit_.load(std::memory_order_acquire) || priority(service) == 3)
            return false;
        ++owner().admitted;
        ++running;
        refreshLocked();
        return true;
    }
    void release(AnalysisService& service) {
        std::lock_guard<std::mutex> lock(mutex);
        auto owner = std::find_if(owners.begin(), owners.end(),
            [&service](const Owner& item) { return item.service == &service; });
        --owner->admitted;
        --running;
        refreshLocked();
        changed.notify_all();
    }
};

AnalysisService::SharedScheduler& AnalysisService::scheduler() {
    static SharedScheduler shared;
    return shared;
}

unsigned AnalysisService::globalWorkerLimit() {
    static const unsigned limit = [] {
        const unsigned cores = std::thread::hardware_concurrency();
        return (std::min)(cores > 3 ? cores - 2 : 1u, kMaxWorkerCount);
    }();
    return limit;
}

void AnalysisService::setActiveDocument(bool active) {
    activeDocument_.store(active, std::memory_order_release);
    scheduler().notify();
}

AnalysisService::AnalysisService(DecoderFactory factory, unsigned workerCount)
    : factory_(std::move(factory)) {
    unsigned n = workerCount;
    if (n == kAutomaticWorkerCount) {
        // ≈ cores-2 workers (leave one core for the render thread and one for
        // the OS). This remains the default for the app-global legacy owner.
        const unsigned hc = std::thread::hardware_concurrency();
        n = hc > 3 ? hc - 2 : 1;
    }
    n = (std::max)(1u, (std::min)(n, kMaxWorkerCount));
    threads_.reserve(n);
    scheduler().add(this, n);
    try {
        for (unsigned i = 0; i < n; ++i)
            threads_.emplace_back([this, i] { threadMain(i); });
    } catch (...) {
        // A partially constructed vector of joinable std::threads would invoke
        // std::terminate during unwinding. Stop and join every thread which did
        // start before propagating the resource/construction failure.
        quit_.store(true, std::memory_order_release);
        cv_.notify_all();
        scheduler().notify();
        for (auto& thread : threads_)
            if (thread.joinable()) thread.join();
        scheduler().remove(this);
        throw;
    }
}

AnalysisService::AnalysisService(LegacyDecoderFactory factory, unsigned workerCount)
    : AnalysisService(DecoderFactory(
          [legacy = std::move(factory)](const DecoderConfig& config) {
              return legacy && LegacyDecoderFactoryCanRepresent(config)
                   ? legacy(config.engine, config.arch) : nullptr;
          }), workerCount) {}

AnalysisService::~AnalysisService() {
    {
        std::lock_guard<std::mutex> lk(mtx_);
        quit_.store(true);
    }
    cv_.notify_all();
    scheduler().notify();
    for (auto& t : threads_) if (t.joinable()) t.join();
    scheduler().remove(this);
}

void AnalysisService::requestAnalysis(AnalysisRequest request) {
    BulkJob job;
    setRequestSource(job, request.source);
    job.kinds = request.passes;
    job.regionLo = request.region.begin; job.regionHi = request.region.end;
    job.regionValid = request.region.valid;
    job.listing = std::move(request.listing);
    job.target = std::move(request.target);
    submit(std::move(job), request.source.binary);
}

void AnalysisService::setRequestSource(BulkJob& job, const AnalysisRequestSource& source) {
    job.decoder = source.binary ? DecoderConfigForImage(*source.binary, source.decoder) : source.decoder;
    job.epoch = source.epoch;
    job.modBase = source.moduleBase;
    job.guess = source.guessNames;
    job.analysisOverrides = source.authority;
    job.orderedPatchDigest = source.orderedPatchDigest;
    job.noreturnTargets = source.noreturnTargets;
}

void AnalysisService::requestDecompile(DecompileAnalysisRequest request) {
    BulkJob job;
    setRequestSource(job, request.source);
    job.kinds = K_Decompile;
    job.regionLo = request.region.begin;
    job.regionHi = request.region.end;
    job.regionValid = request.region.valid;
    job.target = std::move(request.inputs);
    submit(std::move(job), request.source.binary);
}

void AnalysisService::requestImageAnalysis(ImageAnalysisRequest request) {
    BulkJob job;
    setRequestSource(job, request.source);
    job.kinds = request.passes;
    job.listing = std::move(request.listing);
    if (job.kinds & kTargetedAnalysisWork) {
        rejectedRequests_.fetch_add(1, std::memory_order_relaxed);
        publishFailure(job, "an image analysis request cannot carry targeted-view passes");
        return;
    }
    submit(std::move(job), request.source.binary);
}

void AnalysisService::submit(BulkJob job, const BinaryFile* source) {
    uint32_t knownKinds = 0;
    for (const auto& pass : kAnalysisPasses) knownKinds |= pass.kind;
    const uint32_t targets = job.kinds & kTargetedAnalysisWork;
    const unsigned families = ((targets & kFunctionWork) != 0) +
        ((targets & K_ListingPrefix) != 0) + ((targets & K_ValueOrigin) != 0) +
        ((targets & K_StringActionTrace) != 0) + ((targets & K_Behavior) != 0) +
        ((targets & K_BehaviorSearch) != 0);
    const bool missingInputs =
        ((targets & K_Decompile) && !std::holds_alternative<DecompileAnalysisInputs>(job.target)) ||
        ((targets & K_ListingPrefix) && !std::holds_alternative<ListingPrefixAnalysisInputs>(job.target)) ||
        ((targets & K_ValueOrigin) && !job.targetInputs<ValueOriginAnalysisInputs>().request) ||
        ((targets & K_StringActionTrace) && !job.targetInputs<StringActionAnalysisInputs>().request) ||
        ((targets & K_Behavior) && !job.targetInputs<BehaviorAnalysisInputs>().request) ||
        ((targets & K_BehaviorSearch) && (!job.targetInputs<BehaviorSearchAnalysisInputs>().request ||
            !job.targetInputs<BehaviorSearchAnalysisInputs>().functions ||
            !job.targetInputs<BehaviorSearchAnalysisInputs>().strings));
    const bool incompatibleInputs = std::visit([&](const auto& input) {
        using T = std::decay_t<decltype(input)>;
        if constexpr (std::is_same_v<T, std::monostate>) return false;
        else if constexpr (std::is_same_v<T, DecompileAnalysisInputs>) return !(targets & K_Decompile);
        else if constexpr (std::is_same_v<T, ListingPrefixAnalysisInputs>) return !(targets & K_ListingPrefix);
        else if constexpr (std::is_same_v<T, ValueOriginAnalysisInputs>) return !(targets & K_ValueOrigin);
        else if constexpr (std::is_same_v<T, StringActionAnalysisInputs>) return !(targets & K_StringActionTrace);
        else if constexpr (std::is_same_v<T, SynthesisAnalysisInputs>) return !(targets & K_Synthesis);
        else if constexpr (std::is_same_v<T, BehaviorSearchAnalysisInputs>) return !(targets & K_BehaviorSearch);
        else return !(targets & K_Behavior);
    }, job.target);
    if ((job.kinds & ~knownKinds) || families > 1 || missingInputs || incompatibleInputs) {
        rejectedRequests_.fetch_add(1, std::memory_order_relaxed);
        publishFailure(job, (job.kinds & ~knownKinds) ? "analysis request contains an unknown pass" : families > 1 || incompatibleInputs
            ? "analysis request combines incompatible targeted-view inputs"
            : "analysis request is missing its targeted-view inputs");
        return;
    }
    // Computation-only prerequisites stay private; the triage contract also
    // publishes its prerequisite passes. The policy lives in AnalysisPass.h.
    job.kinds = AnalysisDependencies(job.kinds, true);
    if (!captureImage(job, source)) return;
    const uint32_t kinds = job.kinds;
    std::vector<BulkJob> rejected;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (job.epoch != epoch_.load(std::memory_order_acquire) || quit_.load()) return;
        constexpr uint32_t kTargeted = kTargetedAnalysisWork;
        // Do not let whole-image dependencies delay a requested function even
        // when a caller supplied both kinds in one request.
        if ((kinds & kTargeted) && (kinds & ~kTargeted)) {
            BulkJob bulk = job;
            bulk.kinds &= ~kTargeted;
            bulk.regionLo = bulk.regionHi = 0;
            bulk.regionValid = false;
            bulk.target = std::monostate{};
            job.kinds &= kTargeted;
            enqueueLocked(std::move(job), rejected);
            enqueueLocked(std::move(bulk), rejected);
        } else if (kinds) {
            enqueueLocked(std::move(job), rejected);
        }
        for (const BulkJob& refused : rejected) finishModuleLocked(refused);
        refreshPendingLocked();
    }
    // Reporting takes mtx_ itself. Preserve exact prefix/failure identities so
    // the consumer can retire pending ownership and retry after overload.
    for (const BulkJob& refused : rejected)
        publishFailure(refused, "analysis scheduler capacity reached; retry the request");
    cv_.notify_all();
}

void AnalysisService::requestValueOrigin(const BinaryFile* bin, const DecoderConfig& decoder,
                                        uint64_t epoch, std::shared_ptr<const ValueOriginRequest> request) {
    if (!request) return;
    BulkJob job;
    job.decoder = bin ? DecoderConfigForImage(*bin, decoder) : decoder;
    job.epoch = epoch;
    job.kinds = K_ValueOrigin;
    job.regionLo = request->functionVA;
    job.regionHi = request->instructionVA;
    job.regionValid = true;
    job.target = ValueOriginAnalysisInputs{std::move(request)};
    if (!captureImage(job, bin)) return;
    std::vector<BulkJob> rejected;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (epoch != epoch_.load(std::memory_order_acquire) || quit_.load()) return;
        enqueueLocked(std::move(job), rejected);
        for (const auto& refused : rejected) finishModuleLocked(refused);
        refreshPendingLocked();
    }
    for (const auto& refused : rejected)
        publishFailure(refused, "analysis scheduler capacity reached; retry the request");
    cv_.notify_all();
}

bool AnalysisService::interactive(const BulkJob& job) {
    constexpr uint32_t kTargeted = kTargetedAnalysisWork;
    return (job.kinds & kTargeted) != 0 || job.kinds == K_Listing;
}

void AnalysisService::requestStringActionTrace(const BinaryFile* bin, const DecoderConfig& decoder,
    uint64_t epoch, std::shared_ptr<const StringActionTraceRequest> request,
    std::shared_ptr<const std::vector<FuncResult>> functions) {
    if (!request || !functions) return;
    BulkJob job;
    job.decoder = bin ? DecoderConfigForImage(*bin, decoder) : decoder;
    job.epoch = epoch;
    job.kinds = K_StringActionTrace;
    job.regionLo = request->stringVA;
    job.regionValid = true;
    job.target = StringActionAnalysisInputs{std::move(request), std::move(functions)};
    if (!captureImage(job, bin)) return;
    std::vector<BulkJob> rejected;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (epoch != epoch_.load(std::memory_order_acquire) || quit_.load()) return;
        enqueueLocked(std::move(job), rejected);
        for (const auto& refused : rejected) finishModuleLocked(refused);
        refreshPendingLocked();
    }
    for (const auto& refused : rejected)
        publishFailure(refused, "analysis scheduler capacity reached; retry the request");
    cv_.notify_all();
}

void AnalysisService::requestBehaviorTrace(const BinaryFile* bin, const DecoderConfig& decoder,
    uint64_t epoch, std::shared_ptr<const BehaviorTraceRequest> request,
    std::shared_ptr<const std::vector<FuncResult>> functions) {
    if (!bin || !request || !functions) return;
    BulkJob job;
    job.decoder = DecoderConfigForImage(*bin, decoder);
    job.epoch = epoch;
    job.kinds = K_Behavior;
    job.regionLo = request->functionVA;
    job.regionValid = request->functionVAValid;
    job.target = BehaviorAnalysisInputs{std::move(request), std::move(functions)};
    if (!captureImage(job, bin)) return;
    std::vector<BulkJob> rejected;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (epoch != epoch_.load(std::memory_order_acquire) || quit_.load()) return;
        enqueueLocked(std::move(job), rejected);
        for (const auto& refused : rejected) finishModuleLocked(refused);
        refreshPendingLocked();
    }
    for (const auto& refused : rejected)
        publishFailure(refused, "analysis scheduler capacity reached; retry the request");
    cv_.notify_all();
}

bool AnalysisService::captureImage(BulkJob& job, const BinaryFile* source) {
    if (job.epoch != epoch_.load(std::memory_order_acquire) || quit_.load()) return false;
    try {
        job.bin = source ? source->snapshot() : nullptr;
        return true;
    } catch (const std::exception& error) {
        publishFailure(job, error.what());
    } catch (...) {
        publishFailure(job, "could not capture the immutable analysis image");
    }
    return false;
}

void AnalysisService::requestBehaviorSearch(const BinaryFile* bin, const DecoderConfig& decoder,
    uint64_t epoch, std::shared_ptr<const BehaviorSearchRequest> request,
    std::shared_ptr<const std::vector<FuncResult>> functions,
    std::shared_ptr<const std::vector<StrResult>> strings) {
    if (!bin || !request || !functions || !strings) return;
    AnalysisRequest submitted;
    submitted.source.binary = bin;
    submitted.source.decoder = decoder;
    submitted.source.epoch = epoch;
    submitted.passes = K_BehaviorSearch;
    const uint64_t generation = behaviorSearchGeneration_.fetch_add(1, std::memory_order_acq_rel) + 1;
    submitted.target = BehaviorSearchAnalysisInputs{std::move(request), std::move(functions), std::move(strings), generation};
    requestAnalysis(std::move(submitted));
}

void AnalysisService::enqueueLocked(BulkJob job, std::vector<BulkJob>& rejected) {
    constexpr uint32_t kTargeted = kTargetedAnalysisWork;
    for (BulkJob& queued : queue_) {
        if (queued.bin != job.bin || queued.modBase != job.modBase ||
            queued.epoch != job.epoch || queued.decoder != job.decoder ||
            queued.guess != job.guess || queued.orderedPatchDigest != job.orderedPatchDigest ||
            interactive(queued) != interactive(job) ||
            (queued.kinds & kTargeted) != (job.kinds & kTargeted)) continue;
        if ((job.kinds & K_ListingPrefix) && queued.regionHi != job.regionHi) continue;
        // New snapshots win, including explicitly empty override definitions.
        // A request without project state must preserve the pending snapshot.
        if (!job.analysisOverrides) job.analysisOverrides = queued.analysisOverrides;
        constexpr uint32_t kNoreturnConsumers = K_CallGraph | K_CrackmeTriage |
                                               K_Decompile | K_Synthesis | K_PathExplore;
        // A string/listing/xref refresh says nothing about another pass's CFG
        // inputs. Only a newer consuming request may replace (or clear) them.
        if (!(job.kinds & kNoreturnConsumers))
            job.noreturnTargets = queued.noreturnTargets;
        if (!(job.kinds & K_Listing) && (queued.kinds & K_Listing)) {
            job.listing.layout = std::move(queued.listing.layout);
            job.listing.revision = queued.listing.revision;
            job.listing.strings = std::move(queued.listing.strings);
            job.listing.codeData = std::move(queued.listing.codeData);
        }
        job.kinds |= queued.kinds;
        queued = std::move(job);
        coalescedRequests_.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (queue_.size() + static_cast<size_t>(inFlight_) >= kMaxOutstandingJobs) {
        auto displaced = queue_.end();
        if (interactive(job)) {
            // The newest bulk request has made the least progress. Do not evict
            // a resumed pass whose already-published dependency state is useful.
            for (auto it = queue_.begin(); it != queue_.end(); ++it)
                if (!interactive(*it) && !it->publishedKinds) displaced = it;
        }
        rejectedRequests_.fetch_add(1, std::memory_order_relaxed);
        if (displaced == queue_.end()) {
            rejected.push_back(std::move(job));
            return;
        }
        rejected.push_back(std::move(*displaced));
        queue_.erase(displaced);
    }
    queue_.push_back(std::move(job));
}

void AnalysisService::refreshPendingLocked() {
    uint32_t kinds = 0, interactions = 0;
    for (const BulkJob& job : queue_) {
        kinds |= job.kinds;
        interactions += interactive(job) ? 1u : 0u;
    }
    for (uint32_t running : inFlightKinds_) kinds |= running;
    queuedInteractive_.store(interactions, std::memory_order_release);
    queuedJobs_.store(static_cast<uint32_t>(queue_.size()), std::memory_order_relaxed);
    runningJobs_.store(static_cast<uint32_t>(inFlight_), std::memory_order_relaxed);
    pendingKinds_.store(kinds, std::memory_order_release);
    pending_.store(!queue_.empty() || inFlight_ != 0, std::memory_order_release);
    scheduler().notify();
}

void AnalysisService::finishModuleLocked(const BulkJob& job) {
    const uint32_t total = progModTotal_.load(std::memory_order_relaxed);
    if (job.modBase == 0 || total == 0) return;
    const uint32_t done = progModDone_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (done >= total) {
        progModTotal_.store(0, std::memory_order_relaxed);
        progModDone_.store(0, std::memory_order_relaxed);
    }
}

bool AnalysisService::tryTakeBulk(AnalysisResult& out) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (results_.empty()) return false;
    out = std::move(results_.front());
    results_.pop_front();
    return true;
}

ProgressSnapshot AnalysisService::progress() const {
    ProgressSnapshot s;
    s.phase        = (AnalysisPhase)progPhase_.load(std::memory_order_acquire);
    s.current      = progCur_.load(std::memory_order_relaxed);
    s.total        = progTotal_.load(std::memory_order_relaxed);
    s.modulesDone  = progModDone_.load(std::memory_order_relaxed);
    s.modulesTotal = progModTotal_.load(std::memory_order_relaxed);
    s.moduleBase   = progModBase_.load(std::memory_order_relaxed);
    s.jobsFailed   = failedJobs_.load(std::memory_order_relaxed);
    s.resultsDropped = droppedResults_.load(std::memory_order_relaxed);
    s.requestsCoalesced = coalescedRequests_.load(std::memory_order_relaxed);
    s.requestsRejected = rejectedRequests_.load(std::memory_order_relaxed);
    s.jobsYielded = yieldedJobs_.load(std::memory_order_relaxed);
    s.queuedJobs = queuedJobs_.load(std::memory_order_relaxed);
    s.runningJobs = runningJobs_.load(std::memory_order_relaxed);
    s.cacheHits = cacheHits_.load(std::memory_order_relaxed);
    s.cacheMisses = cacheMisses_.load(std::memory_order_relaxed);
    return s;
}

void AnalysisService::cancelAndWaitIdle() {
    std::unique_lock<std::mutex> lk(mtx_);
    queue_.clear();                                  // drop all queued requests
    results_.clear();                                // and any finished-but-unpicked results
    epoch_.fetch_add(1, std::memory_order_acq_rel);  // supersede everything running
    refreshPendingLocked();
    progModTotal_.store(0, std::memory_order_relaxed);
    progModDone_.store(0, std::memory_order_relaxed);
    progPhase_.store((uint32_t)AnalysisPhase::Idle, std::memory_order_relaxed);
    cvIdle_.wait(lk, [this] { return inFlight_ == 0; });  // block until workers yield
}

void AnalysisService::cancelPending() {
    std::lock_guard<std::mutex> lk(mtx_);
    queue_.clear();                                  // drop all queued requests
    results_.clear();                                // and any finished-but-unpicked results
    epoch_.fetch_add(1, std::memory_order_acq_rel);  // supersede everything running (bails at a checkpoint)
    refreshPendingLocked();
    progModTotal_.store(0, std::memory_order_relaxed);
    progModDone_.store(0, std::memory_order_relaxed);
}

void AnalysisService::setPhase(AnalysisPhase p, uint32_t total, uint64_t modBase) {
    progPhase_.store((uint32_t)p, std::memory_order_release);
    progTotal_.store(total, std::memory_order_relaxed);
    progCur_.store(0, std::memory_order_relaxed);
    progModBase_.store(modBase, std::memory_order_relaxed);
}

void AnalysisService::publishResult(AnalysisResult&& result) {
    std::lock_guard<std::mutex> lk(mtx_);
    // Cancellation clears and advances under this same mutex. A worker which
    // passed its last checkpoint before retirement cannot repopulate the queue.
    if (quit_.load(std::memory_order_acquire) || result.epoch != epoch()) return;
    results_.push_back(std::move(result));
    if (results_.size() > 512) {
        results_.pop_front();
        droppedResults_.fetch_add(1, std::memory_order_relaxed);
    }
}

void AnalysisService::publishFailure(const BulkJob& job, const char* message) noexcept {
    failedJobs_.fetch_add(1, std::memory_order_relaxed);
    try {
        AnalysisResult failure; failure.set<AnalysisFailure>();
        failure.epoch = job.epoch;
        failure.decoderSignature = AnalysisIsaSignature(job.decoder);
        failure.overrideDigest = DigestAnalysisOverrides(job.analysisOverrides.get());
        failure.imageRevision = job.bin ? job.bin->imageRevision() : 0;
        failure.kinds = job.kinds;
        failure.moduleBase = job.modBase;
        failure.regionLo = job.regionLo;
        failure.regionHi = job.regionHi;
        failure.regionValid = job.regionValid;
        if (job.targetInputs<ValueOriginAnalysisInputs>().request) failure.requestId = job.targetInputs<ValueOriginAnalysisInputs>().request->requestId;
        if (job.targetInputs<StringActionAnalysisInputs>().request) failure.requestId = job.targetInputs<StringActionAnalysisInputs>().request->requestId;
        if (job.targetInputs<BehaviorAnalysisInputs>().request) failure.requestId = job.targetInputs<BehaviorAnalysisInputs>().request->requestId;
        if (job.targetInputs<BehaviorSearchAnalysisInputs>().request) failure.requestId = job.targetInputs<BehaviorSearchAnalysisInputs>().request->requestId;
        failure.listingRevision = job.listing.revision;
        failure.listingTopologyGeneration = job.targetInputs<ListingPrefixAnalysisInputs>().topologyGeneration;
        if (job.kinds & K_ListingPrefix) failure.requestId = job.targetInputs<ListingPrefixAnalysisInputs>().requestId;
        if (job.kinds & K_Synthesis) failure.requestId = job.targetInputs<SynthesisAnalysisInputs>().requestId;
        if (job.kinds & K_Decompile) failure.requestId = job.targetInputs<DecompileAnalysisInputs>().context;

        failure.as<AnalysisFailure>().failure = message && *message ? message : "unknown analysis worker error";
        publishResult(std::move(failure));
    } catch (...) {
        // Reporting must not let a second allocation failure escape the worker.
        droppedResults_.fetch_add(1, std::memory_order_relaxed);
    }
}

void AnalysisService::threadMain(unsigned workerIndex) {
    for (;;) {
        BulkJob job;
        {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk, [this] { return quit_.load() || !queue_.empty(); });
            if (quit_.load()) return;
        }
        // Wait for shared CPU admission before claiming a job. A selected-view
        // request can therefore overtake bulk work even while this worker waits.
        if (!scheduler().acquire(*this)) continue;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            if (quit_.load() || queue_.empty()) {
                scheduler().release(*this);
                if (quit_.load()) return;
                continue;
            }
            auto next = std::find_if(queue_.begin(), queue_.end(), interactive);
            if (next == queue_.end()) next = queue_.begin();
            job = std::move(*next);
            queue_.erase(next);
            job.yielded = false;
            ++inFlight_;
            inFlightKinds_[workerIndex] = job.kinds;
            refreshPendingLocked();
        }

        try {
            runJob(job);
        } catch (const std::exception& e) {
            job.yielded = false;
            publishFailure(job, e.what());
        } catch (...) {
            job.yielded = false;
            publishFailure(job, "unknown analysis worker exception");
        }

        {
            std::lock_guard<std::mutex> lk(mtx_);
            --inFlight_;
            inFlightKinds_[workerIndex] = 0;
            const bool resume = job.yielded && !quit_.load() && job.epoch == epoch();
            if (resume) {
                // Keep original dependency kinds so their immutable cached facts
                // are restored on restart, but do not deliver completed passes twice.
                yieldedJobs_.fetch_add(1, std::memory_order_relaxed);
                queue_.push_front(std::move(job));
            }
            // Count a completed module-batch job (even when superseded, so a cancelled
            // batch still converges and resets its counters).
            if (!resume) finishModuleLocked(job);
            refreshPendingLocked();
            bool idle = queue_.empty() && inFlight_ == 0;
            if (idle) {
                progPhase_.store((uint32_t)AnalysisPhase::Idle, std::memory_order_relaxed);
            }
        }
        scheduler().release(*this);
        cv_.notify_all();
        cvIdle_.notify_all();
    }
}

bool AnalysisService::currentImageDigest(const BinaryFile& image,
    const std::function<bool()>& cancelled, uint64_t& digest) {
    const auto bytes = image.ownedBytes();
    {
        std::lock_guard lock(imageDigestMutex_);
        for (auto it = imageDigests_.begin(); it != imageDigests_.end();) {
            const auto retained = it->bytes.lock();
            if (!retained) { it = imageDigests_.erase(it); continue; }
            if (retained == bytes && it->revision == image.imageRevision()) {
                digest = it->digest;
                return !cancelled();
            }
            ++it;
        }
    }
    PassDigest hash;
    const size_t size = bytes ? bytes->size() : 0;
    hash.u64(size);
    for (size_t offset = 0; offset < size;) {
        if (cancelled()) return false;
        const size_t end = offset + std::min<size_t>(size - offset, 64 * 1024);
        while (offset < end) hash.u8((*bytes)[offset++]);
    }
    if (cancelled()) return false;
    digest = hash.finish();
    if (bytes) {
        std::lock_guard lock(imageDigestMutex_);
        if (imageDigests_.size() == 8) imageDigests_.pop_front();
        imageDigests_.push_back({bytes, image.imageRevision(), digest});
    }
    return true;
}

void AnalysisService::runJob(BulkJob& job) {
    auto superseded = [this, &job] {
        if (quit_.load(std::memory_order_acquire) ||
            epoch_.load(std::memory_order_acquire) != job.epoch) return true;
        if (job.targetInputs<BehaviorSearchAnalysisInputs>().request &&
            behaviorSearchGeneration_.load(std::memory_order_acquire) !=
            job.targetInputs<BehaviorSearchAnalysisInputs>().generation) return true;
        const unsigned priority = interactive(job) ? 0u :
            (activeDocument_.load(std::memory_order_acquire) ? 1u : 2u);
        // An interaction queued behind this owner's busy workers needs one of
        // those workers to yield. Other owners only yield to runnable work;
        // a full local pool cannot consume their free global slots yet.
        if ((!interactive(job) && queuedInteractive_.load(std::memory_order_acquire)) ||
            scheduler().bestRunnablePriority.load(std::memory_order_acquire) < priority)
            job.yielded = true;
        return job.yielded;
    };
    // Drop a job superseded by a newer epoch before spending work on its safely
    // retained (but no longer current) image.
    if (superseded() || !job.bin) return;
    auto publish = [&](AnalysisResult&& result) {
        if (superseded()) return;
        const uint32_t pass = result.pass();
        const bool initialListing = result.has<ListingAnalysisOutput>() && result.as<ListingAnalysisOutput>().initial;
        if (!(job.kinds & pass) || (job.publishedKinds & pass) ||
            (initialListing && job.publishedInitialListing)) return;
        result.epoch = job.epoch; result.decoderSignature = AnalysisIsaSignature(job.decoder);
        result.overrideDigest = DigestAnalysisOverrides(job.analysisOverrides.get());
        result.kinds = job.kinds; result.moduleBase = job.modBase;
        result.imageRevision = job.bin->imageRevision();
        result.regionLo = job.regionLo; result.regionHi = job.regionHi; result.regionValid = job.regionValid;
        result.listingRevision = job.listing.revision;
        result.listingTopologyGeneration = job.targetInputs<ListingPrefixAnalysisInputs>().topologyGeneration;
        if (job.kinds & K_ListingPrefix) result.requestId = job.targetInputs<ListingPrefixAnalysisInputs>().requestId;
        if (pass == K_Synthesis) result.requestId = job.targetInputs<SynthesisAnalysisInputs>().requestId;
        if (pass == K_Decompile) result.requestId = job.targetInputs<DecompileAnalysisInputs>().context;
        publishResult(std::move(result));
        if (initialListing) job.publishedInitialListing = true;
        else job.publishedKinds |= pass;
    };
    AnalysisExecutionContext context{factory_, cache_, superseded,
        [this](const BinaryFile& image, const std::function<bool()>& cancelled, uint64_t& digest) {
            return currentImageDigest(image, cancelled, digest);
        },
        [this, &job](uint32_t phase, uint32_t total) { setPhase(static_cast<AnalysisPhase>(phase), total, job.modBase); },
        publish, [this, &job](const char* failure) { publishFailure(job, failure); },
        progCur_, cacheHits_, cacheMisses_};
    ExecuteAnalysisPasses(job, context);
}
} // namespace ds
