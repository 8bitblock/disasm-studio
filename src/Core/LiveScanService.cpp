//
// LiveScanService.cpp — see LiveScanService.h.
//
#include "LiveScanService.h"
#include "CFG.h"
#include "FunctionPrototype.h"
#include "XrefIndex.h"     // FindRefsInBuffer

#include <algorithm>
#include <chrono>
#include <exception>
#include <limits>

namespace ds {

namespace {
bool TokenOwnedLiveKind(LiveKind kind) {
    return kind == LiveKind::Pattern || kind == LiveKind::Decompile || kind == LiveKind::Listing;
}

uint64_t HashLiveBytes(const uint8_t* bytes, size_t size) {
    uint64_t hash = 1469598103934665603ull;
    for (size_t i = 0; i < size; ++i) hash = (hash ^ bytes[i]) * 1099511628211ull;
    hash = (hash ^ static_cast<uint64_t>(size)) * 1099511628211ull;
    return hash ? hash : 1;
}
} // namespace


namespace {

// Match ScanStringsBuffer's printable UTF-8 / ASCII-only UTF-16LE discovery,
// retaining only its 512-byte preview. State, not overlapping suffix scans,
// preserves the original address of arbitrarily long runs across chunk reads.
class StreamingLiveStrings {
public:
    explicit StreamingLiveStrings(std::function<void(StrResult&&)> emit)
        : emit_(std::move(emit)) {}

    void append(const uint8_t* bytes, size_t size, uint64_t base) {
        for (size_t i = 0; i < size; ++i) {
            narrowByte(bytes[i], base + i);
            wideByte(bytes[i], base + i);
        }
    }
    void finishSpan() {
        finish(narrow_, false);
        finish(wide_, true);
        pendingCount_ = pendingSize_ = 0;
        wideLowValid_ = false;
    }

private:
    struct Run {
        uint64_t start = 0;
        size_t characters = 0;
        std::string text;
        bool truncated = false;
    } narrow_, wide_;
    std::function<void(StrResult&&)> emit_;
    uint8_t pending_[4]{};
    size_t pendingCount_ = 0, pendingSize_ = 0;
    uint64_t pendingAddress_ = 0, wideLowAddress_ = 0;
    uint8_t wideLow_ = 0;
    bool wideLowValid_ = false;

    static bool ascii(uint8_t byte) {
        return (byte >= 0x20 && byte < 0x7f) || byte == '\t';
    }
    void finish(Run& run, bool wide) {
        if (run.characters >= 4)
            emit_({run.start, std::move(run.text), wide, run.truncated});
        run = {};
    }
    static void unit(Run& run, uint64_t address, const uint8_t* bytes, size_t size) {
        if (!run.characters) run.start = address;
        ++run.characters;
        if (!run.truncated && run.text.size() + size <= 512)
            run.text.append(reinterpret_cast<const char*>(bytes), size);
        else run.truncated = true;
    }
    void narrowByte(uint8_t byte, uint64_t address) {
        if (pendingCount_) {
            if ((byte & 0xc0) == 0x80) {
                pending_[pendingCount_++] = byte;
                if (pendingCount_ != pendingSize_) return;
                uint32_t cp = pending_[0] & (pendingSize_ == 2 ? 0x1f : pendingSize_ == 3 ? 0x0f : 0x07);
                for (size_t i = 1; i < pendingSize_; ++i) cp = (cp << 6) | (pending_[i] & 0x3f);
                const bool valid = cp >= (pendingSize_ == 2 ? 0x80u : pendingSize_ == 3 ? 0x800u : 0x10000u) &&
                    cp >= 0xa0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff);
                if (valid) unit(narrow_, pendingAddress_, pending_, pendingSize_);
                else finish(narrow_, false);
                pendingCount_ = pendingSize_ = 0;
                return;
            }
            // The incomplete unit is a separator; reconsider this byte so an
            // ASCII character after an invalid lead can begin the next run.
            pendingCount_ = pendingSize_ = 0;
            finish(narrow_, false);
        }
        if (ascii(byte)) unit(narrow_, address, &byte, 1);
        else if (byte >= 0xc2 && byte <= 0xf4) {
            pending_[0] = byte; pendingCount_ = 1; pendingAddress_ = address;
            pendingSize_ = byte <= 0xdf ? 2 : byte <= 0xef ? 3 : 4;
        } else finish(narrow_, false);
    }
    void wideByte(uint8_t byte, uint64_t address) {
        if (wideLowValid_) {
            wideLowValid_ = false;
            if (!byte) { unit(wide_, wideLowAddress_, &wideLow_, 1); return; }
            finish(wide_, true);
        }
        if (ascii(byte)) {
            wideLow_ = byte; wideLowAddress_ = address; wideLowValid_ = true;
        } else finish(wide_, true);
    }
};

} // namespace

std::string FormatLiveStringsStatus(const LiveScanResult& result) {
    if (!result.complete)
        return result.error.empty() ? "Live string scan did not complete."
            : "Live string scan failed: " + result.error;
    std::string status = std::to_string(result.strings.size()) + " string(s); " +
        std::to_string(result.scannedBytes) + " of " + std::to_string(result.requestedBytes) +
        " requested byte(s) read; " + std::to_string(result.completedRanges) + " of " +
        std::to_string(result.requestedRanges) + " range(s) processed; " +
        std::to_string(result.readAttempts) + " read attempt(s)";
    if (result.truncated) status += "; partial coverage: scan limit reached";
    if (result.scannedBytes < result.attemptedBytes)
        status += "; partial coverage: " + std::to_string(result.attemptedBytes - result.scannedBytes) +
            " unreadable byte(s)";
    if (result.partialChunks || result.unreadableChunks)
        status += "; " + std::to_string(result.partialChunks) + " short read(s), " +
            std::to_string(result.unreadableChunks) + " zero-byte read(s), including retries";
    if (!result.scopeWarning.empty()) status += "; " + result.scopeWarning;
    if (!result.coverageComplete()) status += ". Missing strings remain unknown.";
    return status;
}

std::string FormatLiveXrefStatus(const LiveScanResult& result) {
    if (!result.complete)
        return result.error.empty() ? "Live reference search failed. Refresh to retry."
                                    : "Live reference search failed: " + result.error;
    std::string status = std::to_string(result.hits.size()) + " reference(s); " +
        std::to_string(result.scannedBytes) + " of " +
        std::to_string(result.attemptedBytes) + " requested byte(s) read";
    if (result.truncated) status += "; partial coverage: scan limit reached";
    if (result.partialChunks || result.unreadableChunks)
        status += "; partial coverage: " + std::to_string(result.partialChunks) +
            " short read(s), " + std::to_string(result.unreadableChunks) + " unreadable range(s)";
    if (!result.scopeWarning.empty()) status += "; memory map partial: " + result.scopeWarning;
    if (!result.coverageComplete()) status += ". Missing references remain unknown.";
    return status;
}

LiveScanService::LiveScanService(DecoderFactory factory, LiveDecompileLimits limits, LiveListingLimits listingLimits)
    : listingBudget_(std::make_shared<LiveListingBudget>(listingLimits)), decompileBudget_(std::make_shared<LiveDecompileBudget>(limits)), factory_(std::move(factory)) {
    decompileBudget_->limits.jobs=(std::min)(limits.jobs,decompileSlots_.size());
    listingBudget_->limits.jobs=(std::min)(listingLimits.jobs,listingSlots_.size());
    listingBudget_->limits.windowBytes=(std::min<size_t>)(listingLimits.windowBytes,4u<<20);
    listingBudget_->limits.retainedBytes=(std::min<size_t>)(listingLimits.retainedBytes,64u<<20);
    unsigned hc = std::thread::hardware_concurrency();
    unsigned n  = hc > 3 ? hc - 2 : 1;
    if (n > 8) n = 8;
    threads_.reserve(n);
    try {
        for (unsigned i = 0; i < n; ++i) threads_.emplace_back([this] { threadMain(); });
    } catch (...) {
        // A partially-constructed vector of joinable std::threads would call
        // std::terminate while unwinding the constructor. Stop and join every
        // worker that was created before propagating the startup failure.
        quit_.store(true, std::memory_order_release);
        cv_.notify_all();
        for (auto& thread : threads_) if (thread.joinable()) thread.join();
        throw;
    }
}

LiveScanService::LiveScanService(LegacyDecoderFactory factory)
    : LiveScanService(factory
        ? DecoderFactory([factory = std::move(factory)](const DecoderConfig& config) {
              return LegacyDecoderFactoryCanRepresent(config)
                   ? factory(config.engine, config.arch) : nullptr;
          })
        : DecoderFactory{}) {}

LiveScanService::~LiveScanService() {
    {
        std::lock_guard<std::mutex> lk(mtx_);
        // Destruction is cancellation, not a request to finish potentially
        // uncapped target-memory work. Supersede in-flight jobs and release
        // queued readers before joining the workers.
        quit_.store(true, std::memory_order_release);
        queue_.clear();
        results_.clear();
        nonPatternResultCount_ = 0;
        epoch_.fetch_add(1, std::memory_order_acq_rel);
        pending_.store(false, std::memory_order_release);
        progActive_.store(0, std::memory_order_relaxed);
    }
    cv_.notify_all();
    for (auto& t : threads_) if (t.joinable()) t.join();
}

uint64_t LiveScanService::enqueue(Job&& j) {
    if(j.kind==LiveKind::Decompile)return enqueueDecompile(std::move(j)).token;
    uint64_t token;
    {
        std::lock_guard<std::mutex> lk(mtx_);
        token = j.token = nextToken_++;
        queue_.push_back(std::move(j));
        pending_.store(true);
    }
    cv_.notify_one();
    return token;
}

void LiveScanService::publishResultLocked(LiveScanResult&& result) {
    const bool nonPattern = !TokenOwnedLiveKind(result.kind);
    results_.push_back(std::move(result));
    if (!nonPattern) return;

    ++nonPatternResultCount_;
    constexpr size_t kMaxSharedResults = 256;
    if (nonPatternResultCount_ <= kMaxSharedResults) return;

    // A token-owned completion belongs to one exact UI request and must not vanish
    // merely because unrelated shared work completed later. Evict only the
    // oldest ordinary result, keeping its historical bound independent of
    // retained Pattern completions.
    const auto oldestShared = std::find_if(
        results_.begin(), results_.end(), [](const LiveScanResult& candidate) {
            return !TokenOwnedLiveKind(candidate.kind);
        });
    if (oldestShared != results_.end()) {
        results_.erase(oldestShared);
        --nonPatternResultCount_;
    }
}

void LiveScanService::reapCancelledDecompilesLocked() noexcept {
    std::erase_if(queue_,[](const Job& j){return (j.decompileLease&&j.decompileLease->cancelled.load()) || (j.listingLease&&j.listingLease->cancelled.load());});
    std::erase_if(results_,[](const LiveScanResult& r){return (r.decompileLease&&r.decompileLease->cancelled.load()) || (r.listing&&r.listing->lease&&r.listing->lease->cancelled.load());});
}

LiveDecompileAdmission LiveScanService::enqueueDecompile(Job&& job) noexcept {
    try {
        const auto limits=decompileBudget_->limits;
        const size_t metadata=MeasureLiveDecompileMetadata(job.decompileNames.get(),job.decompilePrototype.get(),limits);
        const size_t overhead=sizeof(Job)+sizeof(LiveDecompileTicket)+sizeof(LiveDecompileLease)+1024;
        if(metadata>limits.metadataBytes||metadata>SIZE_MAX-overhead||
            job.decompileSignature.capacity()>limits.metadataBytes-metadata)
            return {0,{},LiveDecompileStatus::Overloaded};
        auto lease=std::make_shared<LiveDecompileLease>(decompileBudget_);
        std::lock_guard lock(mtx_);
        reapCancelledDecompilesLocked();
        auto slot=std::find_if(decompileSlots_.begin(),decompileSlots_.end(),[](const auto& value){return value.lease.expired();});
        if(slot==decompileSlots_.end()||!nextToken_||nextToken_==UINT64_MAX||
            !lease->admit(metadata+overhead+job.decompileSignature.capacity()))
            return {0,{},LiveDecompileStatus::Overloaded};
        const uint64_t token=nextToken_;
        job.token=token;job.decompileLease=lease;
        queue_.push_back(std::move(job));
        ++nextToken_;*slot={token,lease};pending_.store(true);
        cv_.notify_one();
        return {token,std::move(lease),LiveDecompileStatus::Pending};
    } catch(...) {return {0,{},LiveDecompileStatus::Failed};}
}

LiveDecompileAdmission LiveScanService::requestOwnedDecompile(OwnedLiveDecompileRequest request) noexcept {
    try {
        if(!request.ticket||!request.ticket->requestId||!request.ticket->scope.valid()||
            !request.ticket->metadata||!request.reader||!request.current||!request.epoch)
            return {0,{},LiveDecompileStatus::Failed};
        Job job;job.kind=LiveKind::Decompile;
        const auto& scope=request.ticket->scope;
        job.ranges={{scope.read.address.value(),scope.read.bytes}};job.decoder=scope.decoder;
        job.epoch=request.epoch;job.reader=std::move(request.reader);job.decompileCurrent=std::move(request.current);
        job.extentKnown=scope.extentKnown;job.extentClipped=scope.extentClipped;
        job.decompileNames=request.ticket->metadata->names;job.decompilePrototype=request.ticket->metadata->prototype;
        job.decompileIdentity={scope.read.stop.session.target.pid,scope.read.stop.session.target.sessionGeneration,
            scope.read.stop.generation,request.ticket->requestId,scope.read.address.value()};
        job.decompileTicket=std::move(request.ticket);job.previousCapture=std::move(request.previous);
        return enqueueDecompile(std::move(job));
    }catch(...){return {0,{},LiveDecompileStatus::Failed};}
}

uint64_t LiveScanService::requestStrings(std::vector<LiveRange> ranges, MemReader reader,
                                         uint64_t epoch, size_t strCap, size_t byteCap) {
    Job j; j.kind = LiveKind::Strings; j.ranges = std::move(ranges); j.reader = std::move(reader);
    j.epoch = epoch; j.strCap = strCap; j.byteCap = byteCap;
    return enqueue(std::move(j));
}

uint64_t LiveScanService::requestXref(std::vector<LiveRange> ranges, uint64_t target,
                                      Engine engine, Arch arch, MemReader reader, uint64_t epoch,
                                      size_t hitCap, size_t byteCap, std::string scopeWarning) {
    DecoderConfig decoder;
    decoder.engine = engine;
    decoder.arch = arch;
    return requestXref(std::move(ranges), target, decoder, std::move(reader), epoch,
                       hitCap, byteCap, std::move(scopeWarning));
}

uint64_t LiveScanService::requestXref(std::vector<LiveRange> ranges, uint64_t target,
                                      const DecoderConfig& decoder, MemReader reader,
                                      uint64_t epoch, size_t hitCap, size_t byteCap,
                                      std::string scopeWarning) {
    Job j; j.kind = LiveKind::Xref; j.ranges = std::move(ranges); j.target = target;
    j.decoder = decoder; j.reader = std::move(reader);
    j.epoch = epoch; j.hitCap = hitCap; j.byteCap = byteCap;
    j.scopeWarning = std::move(scopeWarning);
    return enqueue(std::move(j));
}

uint64_t LiveScanService::requestReadImage(uint64_t base, uint64_t size, uint64_t moduleBase,
                                           MemReader reader, uint64_t epoch) {
    Job j; j.kind = LiveKind::ReadImage; j.ranges = { { base, size } }; j.moduleBase = moduleBase;
    j.reader = std::move(reader); j.epoch = epoch;
    return enqueue(std::move(j));
}

uint64_t LiveScanService::requestPattern(std::vector<LiveRange> ranges,
                                         SigPattern pattern, MemReader reader,
                                         uint64_t epoch, size_t hitCap,
                                         uint64_t byteCap, size_t chunkBytes) {
    Job j;
    j.kind = LiveKind::Pattern;
    j.ranges = std::move(ranges);
    j.pattern = std::move(pattern);
    j.reader = std::move(reader);
    j.epoch = epoch;
    j.hitCap = hitCap;
    j.byteCap = byteCap > (std::numeric_limits<size_t>::max)()
        ? (std::numeric_limits<size_t>::max)()
        : static_cast<size_t>(byteCap);
    constexpr size_t kMaxPatternChunk = 64u << 20;
    j.chunkBytes = (std::clamp)(chunkBytes, size_t{1}, kMaxPatternChunk);
    return enqueue(std::move(j));
}

uint64_t LiveScanService::requestDecompile(
    uint64_t functionVA, size_t bytes, bool extentKnown,
    const DecoderConfig& decoder, MemReader reader, uint64_t epoch,
    LiveDecompileIdentity identity,
    std::shared_ptr<const DecompileNameMap> names, std::string signature,
    bool extentClipped, uint64_t knownByteHash,
    std::shared_ptr<const FunctionPrototype> prototype,
    std::shared_ptr<const LiveDecompileCapture> previous) {
    Job j;
    j.previousCapture=std::move(previous);
    j.kind = LiveKind::Decompile;
    j.ranges = {{functionVA, static_cast<uint64_t>(bytes)}};
    j.decoder = decoder;
    j.reader = std::move(reader);
    j.epoch = epoch;
    j.extentKnown = extentKnown;
    j.extentClipped = extentClipped;
    j.knownByteHash = knownByteHash;
    identity.functionVA = functionVA;
    j.decompileIdentity = identity;
    j.decompileNames = std::move(names);
    if (!prototype && !signature.empty()) {
        FunctionPrototype parsed;
        if (ParseFunctionPrototype(signature, parsed))
            prototype = std::make_shared<const FunctionPrototype>(std::move(parsed));
    }
    j.decompilePrototype = std::move(prototype);
    if (!j.decompilePrototype) j.decompileSignature = std::move(signature);
    return enqueue(std::move(j));
}

bool LiveScanService::tryTake(LiveScanResult& out) {
    std::lock_guard<std::mutex> lk(mtx_);
    reapCancelledDecompilesLocked();
    if (results_.empty()) return false;
    if (!TokenOwnedLiveKind(results_.front().kind))
        --nonPatternResultCount_;
    out = std::move(results_.front());
    results_.pop_front();
    return true;
}

bool LiveScanService::tryTakePattern(uint64_t token, LiveScanResult& out) {
    if (!token) return false;
    std::lock_guard<std::mutex> lk(mtx_);
    const auto found = std::find_if(results_.begin(), results_.end(),
        [token](const LiveScanResult& result) {
            return result.kind == LiveKind::Pattern && result.token == token;
        });
    if (found == results_.end()) return false;
    out = std::move(*found);
    results_.erase(found);
    return true;
}

bool LiveScanService::tryTakeDecompile(uint64_t token, LiveScanResult& out) {
    std::lock_guard<std::mutex> lk(mtx_);
    reapCancelledDecompilesLocked();
    const auto found = std::find_if(results_.begin(), results_.end(),
        [token](const LiveScanResult& result) {
            return result.kind == LiveKind::Decompile && result.token == token;
        });
    if (found == results_.end()) return false;
    out = std::move(*found);
    results_.erase(found);
    return true;
}

bool LiveScanService::tryTakeNonPattern(LiveScanResult& out) {
    std::lock_guard<std::mutex> lk(mtx_);
    reapCancelledDecompilesLocked();
    const auto found = std::find_if(results_.begin(), results_.end(),
        [](const LiveScanResult& result) {
            return !TokenOwnedLiveKind(result.kind);
        });
    if (found == results_.end()) return false;
    --nonPatternResultCount_;
    out = std::move(*found);
    results_.erase(found);
    return true;
}

void LiveScanService::cancelPattern(uint64_t token) {
    if (!token) return;
    std::lock_guard<std::mutex> lk(mtx_);
    std::erase_if(queue_, [token](const Job& job) {
        return job.kind == LiveKind::Pattern && job.token == token;
    });
    std::erase_if(results_, [token](const LiveScanResult& result) {
        return result.kind == LiveKind::Pattern && result.token == token;
    });
    if (inFlightPatternTokens_.contains(token))
        canceledTokens_.insert(token);
    const bool idle = queue_.empty() && inFlight_ == 0;
    pending_.store(!idle, std::memory_order_release);
    if (idle) progActive_.store(0, std::memory_order_relaxed);
}

void LiveScanService::cancelDecompile(uint64_t token) noexcept {
    if (!token) return;
    std::lock_guard<std::mutex> lk(mtx_);
    std::erase_if(queue_, [token](const Job& job) {
        return job.kind == LiveKind::Decompile && job.token == token;
    });
    std::erase_if(results_, [token](const LiveScanResult& result) {
        return result.kind == LiveKind::Decompile && result.token == token;
    });
    for(auto& slot:decompileSlots_)if(slot.token==token)
        if(auto lease=slot.lease.lock())lease->cancel();
    const bool idle = queue_.empty() && inFlight_ == 0;
    pending_.store(!idle, std::memory_order_release);
    if (idle) progActive_.store(0, std::memory_order_relaxed);
}

LiveProgress LiveScanService::progress() const {
    LiveProgress p;
    p.kind    = (LiveKind)progKind_.load(std::memory_order_relaxed);
    p.active  = progActive_.load(std::memory_order_acquire) != 0;
    p.current = progCur_.load(std::memory_order_relaxed);
    p.total   = progTotal_.load(std::memory_order_relaxed);
    return p;
}

void LiveScanService::cancelAndWaitIdle() {
    std::unique_lock<std::mutex> lk(mtx_);
    queue_.clear();
    results_.clear();
    nonPatternResultCount_ = 0;
    epoch_.fetch_add(1, std::memory_order_acq_rel);
    pending_.store(false);
    progActive_.store(0, std::memory_order_relaxed);
    batchTotal_.store(0, std::memory_order_relaxed);
    batchDone_.store(0, std::memory_order_relaxed);
    cvIdle_.wait(lk, [this] { return inFlight_ == 0; });
}

void LiveScanService::cancelPending() {
    std::lock_guard<std::mutex> lk(mtx_);
    queue_.clear();
    results_.clear();
    nonPatternResultCount_ = 0;
    epoch_.fetch_add(1, std::memory_order_acq_rel);
    pending_.store(inFlight_ > 0);
    batchTotal_.store(0, std::memory_order_relaxed);
    batchDone_.store(0, std::memory_order_relaxed);
}

void LiveScanService::threadMain() {
    for (;;) {
        Job job;
        {
            std::unique_lock<std::mutex> lk(mtx_);
            cv_.wait(lk, [this] { return quit_.load() || !queue_.empty(); });
            if (quit_.load()) return;
            job = std::move(queue_.front());
            queue_.pop_front();
            ++inFlight_;
            if (job.kind==LiveKind::Pattern)
                inFlightPatternTokens_.insert(job.token);
            pending_.store(true);
        }

        try {
            runJob(job);
        } catch (const std::exception& exception) {
            if(job.decompileLease)job.decompileLease->status.store(LiveDecompileStatus::Failed);
            if(job.listingLease)job.listingLease->status.store(LiveListingStatus::Failed);
            try {
                // Listing failures are already delivered through the bounded lease status.
                // A generic token result has no listing owner and could never be drained.
                if(job.listingLease)throw std::bad_alloc{};
                LiveScanResult failure;
                failure.kind = job.kind;
                failure.epoch = job.epoch;
                failure.token = job.token;
                failure.target = job.target;
                failure.moduleBase = job.moduleBase;
                failure.decompileIdentity = job.decompileIdentity;
                failure.decompileLease=job.decompileLease;failure.decompileTicket=job.decompileTicket;
                failure.error = "live scan worker failed: ";
                if(job.decompileLease) failure.error.append(exception.what(),strnlen(exception.what(),512));
                else failure.error += exception.what();
                if(job.decompileLease&&!job.decompileLease->charge(sizeof(LiveScanResult)+256+failure.error.capacity()+1))
                    throw std::bad_alloc{};
                std::lock_guard<std::mutex> lk(mtx_);
                if (epoch_.load(std::memory_order_acquire) == job.epoch &&
                    !(job.decompileLease&&job.decompileLease->cancelled.load()) &&
                    !(TokenOwnedLiveKind(job.kind) &&
                      canceledTokens_.contains(job.token))) {
                    publishResultLocked(std::move(failure));
                }
            } catch (...) {
                // Even reporting an allocation failure must not escape a
                // std::thread entry point and terminate the application.
            }
        } catch (...) {
            if(job.decompileLease)job.decompileLease->status.store(LiveDecompileStatus::Failed);
            if(job.listingLease)job.listingLease->status.store(LiveListingStatus::Failed);
            try {
                // Listing failures are already delivered through the bounded lease status.
                // A generic token result has no listing owner and could never be drained.
                if(job.listingLease)throw std::bad_alloc{};
                LiveScanResult failure;
                failure.kind = job.kind;
                failure.epoch = job.epoch;
                failure.token = job.token;
                failure.target = job.target;
                failure.moduleBase = job.moduleBase;
                failure.decompileIdentity = job.decompileIdentity;
                failure.decompileLease=job.decompileLease;failure.decompileTicket=job.decompileTicket;
                failure.error = "live scan worker failed: unknown exception";
                if(job.decompileLease&&!job.decompileLease->charge(sizeof(LiveScanResult)+256+failure.error.capacity()+1))
                    throw std::bad_alloc{};
                std::lock_guard<std::mutex> lk(mtx_);
                if (epoch_.load(std::memory_order_acquire) == job.epoch &&
                    !(job.decompileLease&&job.decompileLease->cancelled.load()) &&
                    !(TokenOwnedLiveKind(job.kind) &&
                      canceledTokens_.contains(job.token))) {
                    publishResultLocked(std::move(failure));
                }
            } catch (...) {
            }
        }

        {
            std::lock_guard<std::mutex> lk(mtx_);
            --inFlight_;
            if(job.listingLease && job.listingLease->status.load()==LiveListingStatus::Pending)
                job.listingLease->status.store(job.listingLease->cancelled.load()?LiveListingStatus::Cancelled:
                    epoch_.load()!=job.epoch?LiveListingStatus::Retired:LiveListingStatus::Failed);
            if(job.decompileLease && job.decompileLease->status.load()==LiveDecompileStatus::Pending)
                job.decompileLease->status.store(job.decompileLease->cancelled.load()?LiveDecompileStatus::Cancelled:
                    epoch_.load()!=job.epoch?LiveDecompileStatus::Retired:LiveDecompileStatus::Failed);
            if (job.kind==LiveKind::Pattern) {
                inFlightPatternTokens_.erase(job.token);
                canceledTokens_.erase(job.token);
            }
            if (job.kind == LiveKind::ReadImage && batchTotal_.load(std::memory_order_relaxed) > 0) {
                uint32_t done = batchDone_.fetch_add(1, std::memory_order_relaxed) + 1;
                if (done >= batchTotal_.load(std::memory_order_relaxed)) {
                    batchTotal_.store(0, std::memory_order_relaxed);
                    batchDone_.store(0, std::memory_order_relaxed);
                }
            }
            bool idle = queue_.empty() && inFlight_ == 0;
            pending_.store(!idle);
            if (idle) progActive_.store(0, std::memory_order_relaxed);
        }
        cvIdle_.notify_all();
    }
}

void LiveScanService::runJob(const Job& job) {
    if(job.kind==LiveKind::Listing){runOwnedListing(job);return;}
    auto superseded = [this, e = job.epoch, token = job.token,
                       kind = job.kind, lease=job.decompileLease] {
        if(lease&&lease->cancelled.load(std::memory_order_acquire))return true;
        if (quit_.load(std::memory_order_acquire)) return true;
        if (epoch_.load(std::memory_order_acquire) != e) return true;
        if (kind!=LiveKind::Pattern) return false;
        std::lock_guard<std::mutex> lk(mtx_);
        return canceledTokens_.contains(token);
    };
    if (superseded() || !job.reader) return;

    progKind_.store((uint32_t)job.kind, std::memory_order_relaxed);
    progTotal_.store((uint32_t)job.ranges.size(), std::memory_order_relaxed);
    progCur_.store(0, std::memory_order_relaxed);
    progActive_.store(1, std::memory_order_release);

    LiveScanResult res;
    res.kind = job.kind; res.epoch = job.epoch; res.token = job.token;
    res.target = job.target; res.moduleBase = job.moduleBase;
    res.scopeWarning = job.scopeWarning;
    res.decompileIdentity = job.decompileIdentity;
    res.decompileLease=job.decompileLease;res.decompileTicket=job.decompileTicket;

    auto publish = [&](LiveScanResult&& value) {
        if(superseded())return;
        if(job.decompileLease){
            size_t bytes=sizeof(LiveScanResult)+256;
            auto add=[&](size_t n){if(n>SIZE_MAX-bytes)return false;bytes+=n;return true;};
            bool measured=add(value.error.capacity()+1);
            if(value.decompileCapture)measured=measured&&add(sizeof(LiveDecompileCapture)+128)&&add(value.decompileCapture->bytes.capacity())&&
                add(value.decompileCapture->compatibilitySignature.capacity()+1);
            if(value.decompileObservation){
                const auto& output=*value.decompileObservation;
                measured=measured&&add(sizeof(LiveDecompileObservation)+128)&&add(EstimateDecompileResultBytes(output.result))&&
                    output.lines.capacity()<=SIZE_MAX/sizeof(std::string)&&add(output.lines.capacity()*sizeof(std::string));
                for(const auto& line:output.lines)measured=measured&&add(line.capacity()+1);
            }else if(!value.decompileBytesUnchanged)measured=measured&&add(EstimateDecompileResultBytes(value.decompile));
            if(!measured||bytes>decompileBudget_->limits.singleResultBytes||!job.decompileLease->charge(bytes)){
                job.decompileLease->status.store(LiveDecompileStatus::Overloaded);return;
            }
        }
        if (epoch_.load(std::memory_order_acquire) != job.epoch) return;
        std::lock_guard<std::mutex> lk(mtx_);
        if (epoch_.load(std::memory_order_acquire) != job.epoch ||
            (TokenOwnedLiveKind(job.kind) &&
             canceledTokens_.contains(job.token)))
            return;
        if(job.decompileLease&&job.decompileLease->cancelled.load())return;
        const bool success=value.complete;
        publishResultLocked(std::move(value));
        if(job.decompileLease)job.decompileLease->status.store(success?LiveDecompileStatus::Ready:LiveDecompileStatus::Failed);
    };

    std::vector<uint8_t> buf;
    size_t scanned = 0;

    if (job.kind == LiveKind::Strings) {
        constexpr size_t chunkBytes = 64 * 1024;
        constexpr size_t pageBytes = 4096;
        for (const LiveRange& range : job.ranges) {
            if (!range.size) continue;
            if (range.size - 1 > UINT64_MAX - range.base ||
                range.size > UINT64_MAX - res.requestedBytes) {
                res.error = "live string scan range inventory overflows the address space";
                publish(std::move(res));
                return;
            }
            ++res.requestedRanges;
            res.requestedBytes += range.size;
        }
        buf.resize(chunkBytes);
        std::unordered_set<uint64_t> stringAddresses;
        StreamingLiveStrings strings([&](StrResult&& value) {
            if (stringAddresses.contains(value.address)) return;
            // Only an additional distinct candidate proves an omitted result.
            // Retain caller range priority (the UI supplies its main image first).
            if (res.strings.size() == job.strCap) { res.truncated = true; return; }
            stringAddresses.insert(value.address);
            res.strings.push_back(std::move(value));
        });
        auto read = [&](uint64_t address, uint8_t* destination, size_t wanted) {
            ++res.readAttempts;
            const size_t got = (std::min)(job.reader(address, destination, wanted), wanted);
            if (!got) ++res.unreadableChunks;
            else if (got < wanted) ++res.partialChunks;
            return got;
        };
        for (size_t r = 0; r < job.ranges.size(); ++r) {
            if (superseded()) return;
            const LiveRange& range = job.ranges[r];
            if (!range.size) continue;
            uint64_t offset = 0;
            while (offset < range.size && res.attemptedBytes < job.byteCap) {
                if (superseded()) return;
                const size_t wanted = static_cast<size_t>((std::min<uint64_t>)({
                    chunkBytes, range.size - offset, job.byteCap - res.attemptedBytes}));
                const uint64_t address = range.base + offset;
                res.attemptedBytes += wanted;
                size_t got = read(address, buf.data(), wanted);
                if (superseded()) return;
                if (got) strings.append(buf.data(), got, address);
                res.scannedBytes += got;
                size_t covered = got;
                // A bulk read may return zero across a single inaccessible page.
                // Retry each remaining page segment once, then explicitly break
                // text continuity across any still-missing bytes.
                while (covered < wanted) {
                    if (superseded()) return;
                    const uint64_t at = address + covered;
                    const size_t piece = (std::min)(wanted - covered,
                        pageBytes - static_cast<size_t>(at & (pageBytes - 1)));
                    got = read(at, buf.data(), piece);
                    if (superseded()) return;
                    if (got) strings.append(buf.data(), got, at);
                    res.scannedBytes += got;
                    if (got < piece) strings.finishSpan();
                    covered += piece;
                }
                offset += wanted;
                if (res.truncated) break;
            }
            strings.finishSpan(); // distinct supplied ranges never invent one string
            if (offset == range.size) ++res.completedRanges;
            progCur_.store(static_cast<uint32_t>((std::min<size_t>)(r + 1, UINT32_MAX)),
                std::memory_order_relaxed);
            if (res.truncated || res.attemptedBytes >= job.byteCap) break;
        }
        if (superseded()) return;
        if (res.attemptedBytes < res.requestedBytes) res.truncated = true;
        std::sort(res.strings.begin(), res.strings.end(), [](const StrResult& a, const StrResult& b) {
            return a.address != b.address ? a.address < b.address : a.wide < b.wide;
        });
        res.complete = true;
        publish(std::move(res));
        return;
    }

    if (job.kind == LiveKind::Pattern) {
        if (job.pattern.empty() || job.pattern.mask.size() != job.pattern.size()) {
            res.error = "live pattern scan received an invalid or empty pattern";
            publish(std::move(res));
            return;
        }

        const uint64_t byteCap = static_cast<uint64_t>(job.byteCap);
        const bool capped = byteCap != 0;
        const size_t lookaheadMax = job.pattern.size() - 1;
        uint64_t plannedChunks = 0;
        uint64_t plannedBudget = capped ? byteCap : UINT64_MAX;
        for (const LiveRange& range : job.ranges) {
            if (!plannedBudget) break;
            if (!range.size || range.base > UINT64_MAX - range.size) continue;
            const uint64_t bytes = capped
                ? (std::min)(range.size, plannedBudget) : range.size;
            const uint64_t chunks = bytes / job.chunkBytes +
                                    (bytes % job.chunkBytes != 0);
            plannedChunks = plannedChunks > UINT64_MAX - chunks
                ? UINT64_MAX : plannedChunks + chunks;
            if (capped) plannedBudget -= bytes;
        }
        progTotal_.store(static_cast<uint32_t>((std::min<uint64_t>)(
                             plannedChunks, UINT32_MAX)),
                         std::memory_order_relaxed);
        uint64_t completedChunks = 0;
        for (size_t r = 0; r < job.ranges.size(); ++r) {
            if (superseded()) return;
            const LiveRange& range = job.ranges[r];
            if (!range.size || range.base > UINT64_MAX - range.size) {
                if (range.size) {
                    res.error = "live pattern scan range overflows the address space";
                    publish(std::move(res));
                    return;
                }
                continue;
            }

            for (uint64_t offset = 0; offset < range.size;) {
                if (superseded()) return;
                if (capped && res.attemptedBytes >= byteCap) {
                    res.truncated = true;
                    break;
                }

                const uint64_t remaining = range.size - offset;
                uint64_t owned64 = (std::min<uint64_t>)(remaining, job.chunkBytes);
                if (capped)
                    owned64 = (std::min)(owned64, byteCap - res.attemptedBytes);
                if (!owned64) {
                    res.truncated = remaining != 0;
                    break;
                }
                const uint64_t lookahead64 = (std::min<uint64_t>)(
                    lookaheadMax, remaining - owned64);
                const size_t owned = static_cast<size_t>(owned64);
                if (lookahead64 > (std::numeric_limits<size_t>::max)() - owned) {
                    res.error = "live pattern scan buffer size overflows the host";
                    publish(std::move(res));
                    return;
                }
                const size_t wanted = owned + static_cast<size_t>(lookahead64);
                buf.assign(wanted, 0);

                const uint64_t address = range.base + offset;
                size_t got = job.reader(address, buf.data(), wanted);
                if (got > wanted) got = wanted;
                res.attemptedBytes += owned64;
                res.scannedBytes += (std::min<size_t>)(got, owned);
                if (!got) ++res.unreadableChunks;
                else if (got < wanted) ++res.partialChunks;

                if (got >= job.pattern.size()) {
                    size_t room = 0;
                    if (job.hitCap) {
                        room = res.hits.size() >= job.hitCap
                            ? 1 : job.hitCap - res.hits.size() + 1;
                    }
                    const auto localHits = FindAllMaskedAccepted(
                        buf.data(), got, job.pattern, room,
                        [owned](size_t local) { return local < owned; });
                    for (size_t local : localHits) {
                        res.hits.push_back(address + local);
                        if (job.hitCap && res.hits.size() > job.hitCap) {
                            res.hits.resize(job.hitCap);
                            res.truncated = true;
                            break;
                        }
                    }
                }
                offset += owned64;
                ++completedChunks;
                progCur_.store(static_cast<uint32_t>((std::min<uint64_t>)(
                                   completedChunks, UINT32_MAX)),
                               std::memory_order_relaxed);
                if (job.hitCap && res.truncated && res.hits.size() >= job.hitCap)
                    break;
            }
            if (res.truncated &&
                ((job.hitCap && res.hits.size() >= job.hitCap) ||
                 (capped && res.attemptedBytes >= byteCap)))
                break;
        }
        res.complete = true;
        publish(std::move(res));
        return;
    }

    std::unique_ptr<IDisassembler> dis;
    if (job.kind == LiveKind::Xref) {
        try {
            dis = factory_ ? factory_(job.decoder) : nullptr;
        } catch (const std::exception& exception) {
            res.error = std::string(job.kind == LiveKind::Decompile
                ? "live decompile decoder initialization failed: "
                : "live xref decoder initialization failed: ") + exception.what();
        } catch (...) {
            res.error = job.kind == LiveKind::Decompile
                ? "live decompile decoder initialization failed: unknown exception"
                : "live xref decoder initialization failed: unknown exception";
        }
        if (res.error.empty() && !dis)
            res.error = job.kind == LiveKind::Decompile
                ? "live decompile decoder factory returned null"
                : "live xref decoder factory returned null";
        if (res.error.empty() && !dis->ready()) {
            res.error = job.kind == LiveKind::Decompile
                ? "live decompile decoder initialization failed"
                : "live xref decoder initialization failed";
            if (!dis->errorMessage().empty()) {
                res.error += ": ";
                res.error.append(dis->errorMessage());
            }
        }
        if (!res.error.empty()) {
            publish(std::move(res));
            return;
        }
    }

    if (job.kind == LiveKind::Decompile) {
        if (!job.decompileIdentity.valid() || job.ranges.size() != 1 ||
            !job.ranges[0].size || job.ranges[0].size > 16384 || job.ranges[0].size-1>UINT64_MAX-job.ranges[0].base) {
            res.error = "live decompile received an invalid identity or extent";
            publish(std::move(res));
            return;
        }
        const LiveRange range = job.ranges[0];
        const size_t wanted = static_cast<size_t>(range.size);
        auto capture=std::make_shared<LiveDecompileCapture>();capture->lease=job.decompileLease;
        capture->owner=job.decompileTicket?job.decompileTicket->scope.read:LiveCodeReadOwner{};
        if(job.decompileTicket)capture->scope=job.decompileTicket->scope;
        capture->decoder=job.decoder;capture->metadata=job.decompileTicket?job.decompileTicket->metadata:nullptr;
        capture->extentKnown=job.extentKnown;capture->extentClipped=job.extentClipped;
        if(!job.decompileTicket){
            capture->compatibilityOwner={job.decompileIdentity.pid,job.decompileIdentity.sessionGeneration,
                job.decompileIdentity.stopEpoch,job.decompileIdentity.functionVA};
            capture->compatibilityNames=job.decompileNames;capture->compatibilityPrototype=job.decompilePrototype;
            capture->compatibilitySignature=job.decompileSignature;
        }
        capture->owner.address=RuntimeVA{range.base};capture->owner.bytes=static_cast<uint32_t>(wanted);
        bool ownershipBusy=false;
        auto current=[&] {
            ownershipBusy=false;
            if(!job.decompileTicket)return true;
            // Only the worker retries contention. Bound attempts and time,
            // poll cancellation, and never read bytes with unknown ownership.
            const auto deadline=std::chrono::steady_clock::now()+std::chrono::milliseconds(100);
            for(unsigned attempt=0;attempt<64;++attempt) {
                if(superseded())return false;
                const auto state=job.decompileCurrent(capture->owner);
                if(state!=LiveCodeObservationState::Busy)return state==LiveCodeObservationState::Current;
                if(std::chrono::steady_clock::now()>=deadline)break;
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
            ownershipBusy=true;return false;
        };
        if(!current()){res.error=ownershipBusy?"live function ownership check stayed busy":"live function observation retired";publish(std::move(res));return;}
        capture->bytes.resize(wanted);
        size_t got=0;
        while(got<wanted){
            if(superseded())return;
            if(!current()){res.error=ownershipBusy?"live function ownership check stayed busy":"live function observation retired";publish(std::move(res));return;}
            const uint64_t address=range.base+got;
            const size_t piece=(std::min)(wanted-got,size_t(4096-(address&4095)));
            const size_t read=job.reader(address,capture->bytes.data()+got,piece);
            if(read>piece){res.error="live function reader returned an invalid count";publish(std::move(res));return;}
            if(!current()){res.error=ownershipBusy?"live function ownership check stayed busy":"live function observation retired";publish(std::move(res));return;}
            got+=read;if(read!=piece)break;
        }
        res.attemptedBytes=wanted;res.scannedBytes=got;res.decompileBytesRead=got;
        if(!got){res.unreadableChunks=1;res.error="could not read live function memory";publish(std::move(res));return;}
        capture->bytes.resize(got);
        capture->status=got==wanted?LiveCodeReadStatus::Complete:LiveCodeReadStatus::Partial;
        if(got<wanted)res.partialChunks=1;
        res.decompileByteHash=HashLiveBytes(capture->bytes.data(),got);
        res.decompileCapture=capture;
        // A digest can accelerate equality, never establish it. Exact scope,
        // read status and bytes distinguish equal prefixes and hash collisions.
        if(job.previousCapture&&job.previousCapture->owner==capture->owner&&
            job.previousCapture->scope==capture->scope&&
            job.previousCapture->decoder==capture->decoder&&job.previousCapture->metadata==capture->metadata&&
            job.previousCapture->extentKnown==capture->extentKnown&&job.previousCapture->extentClipped==capture->extentClipped&&
            job.previousCapture->compatibilityOwner==capture->compatibilityOwner&&
            job.previousCapture->compatibilityNames==capture->compatibilityNames&&
            job.previousCapture->compatibilityPrototype==capture->compatibilityPrototype&&
            job.previousCapture->compatibilitySignature==capture->compatibilitySignature&&
            job.previousCapture->status==capture->status&&job.previousCapture->bytes==capture->bytes){
            res.decompileBytesUnchanged=true;res.complete=true;publish(std::move(res));return;
        }
        if(superseded())return;
        dis=factory_?factory_(job.decoder):nullptr;
        if(!dis||!dis->ready()) {res.error="live decompile decoder initialization failed";publish(std::move(res));return;}
        buf=std::move(capture->bytes);
        ControlFlowGraph graph = BuildCFG(buf.data(), got, range.base, *dis, 2000);
        if(superseded())return;
        DecompileOptions options;
        // Semantic/dataflow/output cancellation polls only the prepared lease
        // and service atomics; native ownership stays at observation boundaries.
        options.cancelled=superseded;
        options.representation = DecompileRepresentationLevel::High;
        options.target = {job.decoder.arch,
            job.decoder.arch == Arch::X86 ? DecompileABI::X86Cdecl
                                          : DecompileABI::Win64};
        std::string prototypeName;
        options.prototype = job.decompilePrototype;
        if (options.prototype)
            prototypeName = options.prototype->declaratorName;
        else
            options.signature = job.decompileSignature;
        const auto names = job.decompileNames;
        options.nameFor = [names, functionVA = range.base,
                           prototypeName = std::move(prototypeName)](
                              uint64_t address) -> std::string {
            if (names) {
                const auto found = names->find(address);
                if (found != names->end() && !found->second.empty()) return found->second;
            }
            return address == functionVA ? prototypeName : std::string();
        };
        res.decompile = DecompileWithMap(graph, options);
        if(superseded())return;
        if (!job.extentKnown) {
            AddDecompileDiagnostic(
                res.decompile, DecompileDiagnosticKind::ClippedInput,
                "live function extent is unknown; output is based on a capped 4 KiB window");
        }
        if (job.extentClipped) {
            AddDecompileDiagnostic(
                res.decompile, DecompileDiagnosticKind::ClippedInput,
                "known live function extent exceeds the 16 KiB decompilation cap");
        }
        if (got < wanted) {
            AddDecompileDiagnostic(
                res.decompile, DecompileDiagnosticKind::ClippedInput,
                "live function memory was only partially readable");
        }
        PrependDecompileWarning(res.decompile);
        capture->bytes=std::move(buf);
        if(!current()){res.error=ownershipBusy?"live function ownership check stayed busy":"live function observation retired";publish(std::move(res));return;}
        if(job.decompileTicket){
            auto observation=std::make_shared<LiveDecompileObservation>();
            observation->lease=job.decompileLease;observation->scope=job.decompileTicket->scope;
            observation->requestId=job.decompileTicket->requestId;observation->token=job.token;observation->epoch=job.epoch;
            observation->metadata=job.decompileTicket->metadata;observation->capture=std::move(capture);
            observation->result=std::move(res.decompile);
            const auto& text=observation->result.text;
            for(size_t begin=0;begin<text.size();){
                const size_t end=text.find('\n',begin);
                observation->lines.push_back(text.substr(begin,end==std::string::npos?end:end-begin));
                if(end==std::string::npos)break;
                begin=end+1;
            }
            res.decompileObservation=std::move(observation);
        }
        res.complete = true;
        publish(std::move(res));
        return;
    }

    for (size_t r = 0; r < job.ranges.size(); ++r) {
        if (superseded()) return;                       // dropped by a newer epoch
        const LiveRange& rg = job.ranges[r];
        if (rg.size == 0) { progCur_.store((uint32_t)(r + 1), std::memory_order_relaxed); continue; }

        size_t sz = static_cast<size_t>((std::min)(rg.size,
            static_cast<uint64_t>((std::numeric_limits<size_t>::max)())));
        if (job.kind != LiveKind::ReadImage) {          // honour the overall byte cap
            if (scanned >= job.byteCap) { res.truncated = true; break; }
            if (rg.size > job.byteCap - scanned) {
                sz = job.byteCap - scanned;
                res.truncated = true; // the tail of this range will not be scanned
            }
        }
        buf.resize(sz);
        const size_t got = (std::min)(job.reader(rg.base, buf.data(), sz), sz);
        scanned += sz;
        if (job.kind == LiveKind::Xref) {
            res.attemptedBytes += sz;
            res.scannedBytes += got;
            if (!got) ++res.unreadableChunks;
            else if (got < sz) ++res.partialChunks;
        }

        if (got) {
            switch (job.kind) {
                case LiveKind::Strings:
                {
                    bool bufferTruncated = false;
                    ScanStringsBuffer(buf.data(), got, rg.base, res.strings,
                                      job.strCap, &bufferTruncated);
                    if (bufferTruncated) res.truncated = true;
                    break;
                }
                case LiveKind::Xref:
                    if (dis && !FindRefsInBuffer(buf.data(), got, rg.base, job.target, *dis, res.hits, job.hitCap)) {
                        res.truncated = true;
                        progCur_.store((uint32_t)(r + 1), std::memory_order_relaxed);
                        r = job.ranges.size();          // hit the cap: stop scanning
                    }
                    break;
                case LiveKind::ReadImage:
                    buf.resize(got);
                    res.image = std::move(buf);
                    buf = std::vector<uint8_t>();       // moved-from: re-init scratch
                    break;
                case LiveKind::Pattern:
                    break; // handled by the bounded chunk path above
                case LiveKind::Decompile:
                    break; // handled by the identity-bound path above
            }
        }
        progCur_.store((uint32_t)(r + 1), std::memory_order_relaxed);
        // Exactly hitting the cap is not proof that data was omitted. Continue to
        // the next range with zero room; its first candidate will set truncated.
        if (job.kind == LiveKind::Strings && res.truncated
            && res.strings.size() >= job.strCap) break;
    }

    if (job.kind == LiveKind::Strings) {
        std::sort(res.strings.begin(), res.strings.end(),
                  [](const StrResult& a, const StrResult& b) { return a.address < b.address; });
        res.strings.erase(std::unique(res.strings.begin(), res.strings.end(),
                          [](const StrResult& a, const StrResult& b) { return a.address == b.address; }),
                          res.strings.end());
    }

    res.complete = true;
    publish(std::move(res)); // don't deliver a result a detach/reload superseded
}

namespace {

enum class PeSecKind : uint8_t { Data, TableNoise, Code, Packer };

struct PeSecSpan {
    uint64_t start = 0;
    uint64_t end = 0;
    PeSecKind kind = PeSecKind::Data;
};

uint16_t readLe16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t readLe32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

bool isPackerSectionName(std::string_view lower) noexcept {
    static constexpr std::string_view kPrefixes[] = {
        ".vmp", "vmp0", "vmp1", "vmp2", ".themida", ".winlice",
        ".enigma", ".upx", "upx0", "upx1", ".nsp", ".packed",
        ".petite", ".aspack", ".mpress", ".vm"
    };
    for (std::string_view pfx : kPrefixes) {
        if (lower.size() >= pfx.size() && lower.substr(0, pfx.size()) == pfx)
            return true;
    }
    return false;
}

std::vector<PeSecSpan> parseLivePeSections(uint64_t modBase, uint64_t modSize,
                                           const MemReader& reader) {
    std::vector<PeSecSpan> out;
    if (!reader || !modBase) return out;
    uint8_t dos[64]{};
    if (reader(modBase, dos, sizeof(dos)) != sizeof(dos)) return out;
    if (readLe16(dos) != 0x5A4Du) return out;
    const uint32_t lfanew = readLe32(dos + 0x3C);
    if (lfanew < 0x40u || lfanew > 0x100000u) return out;
    if (modSize && static_cast<uint64_t>(lfanew) + 24u > modSize) return out;
    if (modBase > UINT64_MAX - lfanew - 24u) return out;

    uint8_t nt[24]{};
    if (reader(modBase + lfanew, nt, sizeof(nt)) != sizeof(nt)) return out;
    if (readLe32(nt) != 0x00004550u) return out;
    const uint16_t numSec = readLe16(nt + 6);
    const uint16_t optSize = readLe16(nt + 20);
    if (numSec == 0 || numSec > 96u || optSize > 4096u) return out;

    const uint64_t secOff = static_cast<uint64_t>(lfanew) + 24u + optSize;
    const size_t secBytes = static_cast<size_t>(numSec) * 40u;
    if (modSize && secOff + secBytes > modSize) return out;
    if (modBase > UINT64_MAX - secOff - secBytes) return out;

    std::vector<uint8_t> secBuf(secBytes);
    if (reader(modBase + secOff, secBuf.data(), secBytes) != secBytes) return out;

    out.reserve(numSec);
    for (uint16_t i = 0; i < numSec; ++i) {
        const uint8_t* s = secBuf.data() + static_cast<size_t>(i) * 40u;
        std::string name;
        name.reserve(8);
        for (size_t c = 0; c < 8 && s[c] != 0; ++c) {
            unsigned char ch = s[c];
            if (ch >= 'A' && ch <= 'Z') ch = static_cast<unsigned char>(ch - 'A' + 'a');
            name.push_back(static_cast<char>(ch));
        }
        while (!name.empty() && name.back() == ' ') name.pop_back();

        const uint32_t vsize = readLe32(s + 8);
        const uint32_t rva   = readLe32(s + 12);
        const uint32_t rsize = readLe32(s + 16);
        const uint32_t chars = readLe32(s + 36);
        uint64_t len = vsize ? vsize : rsize;
        if (!len || (modSize && rva >= modSize) || modBase > UINT64_MAX - rva) continue;
        if (modSize && len > modSize - rva) len = modSize - rva;
        const uint64_t start = modBase + rva;
        if (start > UINT64_MAX - len) continue;

        PeSecKind kind = PeSecKind::Data;
        if (isPackerSectionName(name)) {
            kind = PeSecKind::Packer;
        } else if (name == ".pdata" || name == ".reloc") {
            kind = PeSecKind::TableNoise;
        } else if ((chars & 0x20000000u) != 0 || name == ".text" || name == "code") {
            kind = PeSecKind::Code;
        }
        out.push_back({start, start + len, kind});
    }

    std::sort(out.begin(), out.end(), [](const PeSecSpan& a, const PeSecSpan& b) {
        return a.start != b.start ? a.start < b.start : a.end < b.end;
    });
    // Normalize overlapping section spans so interval splitting stays strictly monotonic.
    std::vector<PeSecSpan> disjoint;
    disjoint.reserve(out.size());
    uint64_t covered = 0;
    for (PeSecSpan sp : out) {
        if (sp.end <= covered) continue;
        if (sp.start < covered) sp.start = covered;
        if (sp.start < sp.end) {
            covered = sp.end;
            disjoint.push_back(sp);
        }
    }
    return disjoint;
}

void appendCoalesced(std::vector<LiveRange>& dst, uint64_t base, uint64_t size) {
    if (!size || base > UINT64_MAX - size) return;
    if (!dst.empty() && dst.back().base <= UINT64_MAX - dst.back().size &&
        dst.back().base + dst.back().size == base) {
        dst.back().size += size;
    } else {
        dst.push_back({base, size});
    }
}

void routeModuleSubspan(uint64_t segStart, uint64_t segEnd, uint64_t modBase,
                        const std::vector<PeSecSpan>& sections, bool regionExec,
                        std::vector<LiveRange>& dataBucket,
                        std::vector<LiveRange>& codeBucket,
                        std::vector<LiveRange>& packerBucket) {
    if (segStart >= segEnd) return;
    if (sections.empty()) {
        appendCoalesced(regionExec ? codeBucket : dataBucket, segStart, segEnd - segStart);
        return;
    }
    const uint64_t firstSecStart = sections.front().start;
    uint64_t cur = segStart;
    for (const PeSecSpan& sec : sections) {
        if (sec.end <= cur) continue;
        if (sec.start >= segEnd) break;
        if (cur < sec.start) {
            const uint64_t gapEnd = (std::min)(segEnd, sec.start);
            const bool isPeHeaderGap = (cur >= modBase && gapEnd <= firstSecStart);
            appendCoalesced((isPeHeaderGap || regionExec) ? codeBucket : dataBucket,
                            cur, gapEnd - cur);
            cur = gapEnd;
        }
        const uint64_t ovEnd = (std::min)(segEnd, sec.end);
        if (cur < ovEnd) {
            std::vector<LiveRange>& target =
                sec.kind == PeSecKind::Packer ? packerBucket :
                (sec.kind == PeSecKind::Code || sec.kind == PeSecKind::TableNoise) ? codeBucket :
                dataBucket;
            appendCoalesced(target, cur, ovEnd - cur);
            cur = ovEnd;
        }
    }
    if (cur < segEnd) {
        const bool isPeHeaderGap = (cur >= modBase && segEnd <= firstSecStart);
        appendCoalesced((isPeHeaderGap || regionExec) ? codeBucket : dataBucket,
                        cur, segEnd - cur);
    }
}

} // namespace

std::vector<LiveRange> BuildPrioritizedLiveStringRanges(
    uint64_t mainBase, uint64_t mainSize,
    std::span<const LiveModuleSpan> modules,
    std::span<const LiveMemoryRegion> regions,
    const MemReader& headerReader,
    const LiveStringScanOptions& options) {
    struct ModEntry {
        uint64_t base = 0;
        uint64_t end = 0;
        bool isMain = false;
        bool isSystem = false;
        bool sectionsParsed = false;
        std::vector<PeSecSpan> sections;
    };

    std::vector<ModEntry> mods;
    mods.reserve(modules.size() + 1);
    bool sawMain = false;
    for (const LiveModuleSpan& m : modules) {
        if (!m.base || !m.size || m.base > UINT64_MAX - m.size) continue;
        const bool isMain = (mainBase != 0 && m.base == mainBase);
        if (isMain) {
            sawMain = true;
            if (!mainSize) mainSize = m.size;
        }
        mods.push_back({m.base, m.base + m.size, isMain, isMain ? false : m.isSystemModule, false, {}});
    }
    if (!sawMain && mainBase && mainSize && mainBase <= UINT64_MAX - mainSize) {
        mods.push_back({mainBase, mainBase + mainSize, true, false, false, {}});
    }
    std::sort(mods.begin(), mods.end(), [](const ModEntry& a, const ModEntry& b) {
        return a.base != b.base ? a.base < b.base : a.end < b.end;
    });
    // Deduplicate identical module bases.
    mods.erase(std::unique(mods.begin(), mods.end(), [](const ModEntry& a, const ModEntry& b) {
        return a.base == b.base;
    }), mods.end());

    auto ensureSections = [&](ModEntry& m) -> const std::vector<PeSecSpan>& {
        if (!m.sectionsParsed) {
            m.sectionsParsed = true;
            m.sections = parseLivePeSections(m.base, m.end - m.base, headerReader);
        }
        return m.sections;
    };

    std::vector<LiveRange> tier1MainData;
    std::vector<LiveRange> tier2AppData;
    std::vector<LiveRange> tier3PrivateData;
    std::vector<LiveRange> tier4MainCode;
    std::vector<LiveRange> tier4AppCode;
    std::vector<LiveRange> tier5SysData;
    std::vector<LiveRange> tier5SysCode;
    std::vector<LiveRange> tier5Packer;

    uint64_t privateBytes = 0;
    constexpr uint32_t kMemCommit = 0x1000u;
    constexpr uint32_t kMemPrivate = 0x20000u;
    constexpr uint32_t kNoAccessOrGuard = 0x101u;

    for (const LiveMemoryRegion& rg : regions) {
        if (!rg.size || rg.base > UINT64_MAX - rg.size) continue;
        if (rg.state != kMemCommit || !rg.readable || (rg.protect & kNoAccessOrGuard) != 0)
            continue;
        const uint64_t rgEnd = rg.base + rg.size;
        uint64_t cur = rg.base;

        for (ModEntry& m : mods) {
            if (m.end <= cur) continue;
            if (m.base >= rgEnd) break;
            if (cur < m.base) {
                const uint64_t gapEnd = (std::min)(rgEnd, m.base);
                const uint64_t gapLen = gapEnd - cur;
                if (options.includePrivateMemory && rg.type == kMemPrivate && !rg.executable &&
                    gapLen <= options.maxPrivateRegionBytes &&
                    gapLen <= options.maxTotalPrivateBytes - privateBytes) {
                    privateBytes += gapLen;
                    appendCoalesced(tier3PrivateData, cur, gapLen);
                }
                cur = gapEnd;
            }
            const uint64_t ovEnd = (std::min)(rgEnd, m.end);
            if (cur < ovEnd) {
                if (m.isMain) {
                    routeModuleSubspan(cur, ovEnd, m.base, ensureSections(m), rg.executable,
                                       tier1MainData, tier4MainCode, tier5Packer);
                } else if (!m.isSystem) {
                    routeModuleSubspan(cur, ovEnd, m.base, ensureSections(m), rg.executable,
                                       tier2AppData, tier4AppCode, tier5Packer);
                } else if (options.includeSystemModules) {
                    appendCoalesced(rg.executable ? tier5SysCode : tier5SysData, cur, ovEnd - cur);
                }
                cur = ovEnd;
            }
        }
        if (cur < rgEnd) {
            const uint64_t tailLen = rgEnd - cur;
            if (options.includePrivateMemory && rg.type == kMemPrivate && !rg.executable &&
                tailLen <= options.maxPrivateRegionBytes &&
                tailLen <= options.maxTotalPrivateBytes - privateBytes) {
                privateBytes += tailLen;
                appendCoalesced(tier3PrivateData, cur, tailLen);
            }
        }
    }

    const bool anyFromRegions =
        !tier1MainData.empty() || !tier2AppData.empty() || !tier3PrivateData.empty() ||
        !tier4MainCode.empty() || !tier4AppCode.empty() ||
        !tier5SysData.empty() || !tier5SysCode.empty() || !tier5Packer.empty();

    if (!anyFromRegions && !mods.empty()) {
        for (ModEntry& m : mods) {
            if (m.isMain) {
                routeModuleSubspan(m.base, m.end, m.base, ensureSections(m), false,
                                   tier1MainData, tier4MainCode, tier5Packer);
            } else if (!m.isSystem) {
                routeModuleSubspan(m.base, m.end, m.base, ensureSections(m), false,
                                   tier2AppData, tier4AppCode, tier5Packer);
            } else if (options.includeSystemModules) {
                appendCoalesced(tier5SysData, m.base, m.end - m.base);
            }
        }
    }

    std::vector<LiveRange> ordered;
    ordered.reserve(tier1MainData.size() + tier2AppData.size() + tier3PrivateData.size() +
                    tier4MainCode.size() + tier4AppCode.size() +
                    tier5SysData.size() + tier5SysCode.size() + tier5Packer.size());
    auto appendAll = [&](const std::vector<LiveRange>& src) {
        ordered.insert(ordered.end(), src.begin(), src.end());
    };
    appendAll(tier1MainData);
    appendAll(tier2AppData);
    appendAll(tier3PrivateData);
    appendAll(tier4MainCode);
    appendAll(tier4AppCode);
    appendAll(tier5SysData);
    appendAll(tier5SysCode);
    appendAll(tier5Packer);
    return ordered;
}

} // namespace ds
