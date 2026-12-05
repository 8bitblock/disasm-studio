#include "AdaptiveUnpack.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <sstream>

namespace ds {
namespace {
bool usable(UnpackWorkStatus status) noexcept { return status == UnpackWorkStatus::Ready || status == UnpackWorkStatus::Partial; }
double entropy(const UnpackSparseCapture& capture) {
    std::array<uint64_t, 256> counts{};
    const size_t step = (std::max)(size_t{1}, capture.bytes.size() / (4u << 20));
    uint64_t total = 0;
    // A readable prefix is evidence even when it does not fill a whole page.
    // Sampling each disjoint observed interval never includes zero-filled holes
    // and costs at most the original stride budget plus one per interval.
    for (const auto interval : capture.observed)
        for (size_t i = interval.offset; i < interval.offset + interval.size; i += step) {
            ++counts[capture.bytes[i]]; ++total;
        }
    if (!total) return 0;
    double value = 0;
    for (auto count : counts) if (count) { const double p = double(count) / total; value -= p * std::log2(p); }
    return value;
}
void regionFor(UnpackObservation& observation, const UnpackSparseCapture& capture) {
    for (const auto& region : capture.regions) if (region.range.contains(RuntimeVA{observation.rip})) {
        // The scoring engine retains its half-open range restriction. A final
        // address observation remains readable but cannot fabricate that range.
        if (region.range.size <= UINT64_MAX - region.range.base.value())
            observation.executionRegion = {region.range.base.value(), region.range.size};
        observation.regionExecutable = region.executable;
        observation.regionPrivate = region.privateMemory;
        observation.regionImageBacked = region.imageBacked;
        break;
    }
}
size_t reportBytes(const UnpackReport& report) {
    size_t n = sizeof(report) + report.status.message.capacity() + 1 + report.samples.capacity() * sizeof(UnpackObservation) +
        report.candidates.capacity() * sizeof(OepCandidate) + report.vmTrace.hotRips.capacity() * sizeof(VmHotRip) +
        report.vmTrace.handlers.capacity() * sizeof(VmHandler) + report.vmTrace.loops.capacity() * sizeof(VmLoopEdge) +
        report.vmTrace.evidence.capacity() * sizeof(std::string);
    for (const auto& candidate : report.candidates) {
        n += candidate.evidence.capacity() * sizeof(OepEvidence);
        for (const auto& evidence : candidate.evidence) n += evidence.detail.capacity() + 1;
    }
    for (const auto& evidence : report.vmTrace.evidence) n += evidence.capacity() + 1;
    return n;
}
template<class T> bool field(const UnpackSparseCapture& capture, size_t offset, T& value) {
    if (!capture.covers(offset, sizeof(value))) return false;
    std::memcpy(&value, capture.bytes.data() + offset, sizeof(value)); return true;
}
bool peCoverage(const UnpackSparseCapture& capture, std::string& reason) {
    if (!capture.mapComplete || !capture.mappingConsistent) { reason = "memory-map coverage was incomplete"; return false; }
    uint16_t mz = 0, sections = 0, optional = 0;
    uint32_t pe = 0, signature = 0, headers = 0;
    if (!field(capture, 0, mz) || mz != 0x5a4d || !field(capture, 60, pe) ||
        !field(capture, pe, signature) || signature != 0x4550 ||
        !field(capture, size_t{pe} + 6, sections) || !field(capture, size_t{pe} + 20, optional) ||
        !field(capture, size_t{pe} + 24 + 60, headers) || !headers || !capture.covers(0, headers)) {
        reason = "PE headers were not fully observed"; return false;
    }
    const size_t table = size_t{pe} + 24 + optional;
    if (sections > 96 || !capture.covers(table, size_t{sections} * 40)) { reason = "section metadata was not fully observed"; return false; }
    for (size_t i = 0; i < sections; ++i) {
        uint32_t virtualSize = 0, rawSize = 0, rva = 0;
        if (!field(capture, table + i * 40 + 8, virtualSize) || !field(capture, table + i * 40 + 12, rva) ||
            !field(capture, table + i * 40 + 16, rawSize) || !capture.covers(rva, (std::max)(virtualSize, rawSize))) {
            reason = "one or more reconstructed section spans were unreadable"; return false;
        }
    }
    return true;
}
std::string artifactReport(const UnpackArtifact& artifact, const UnpackReport& telemetry,
                           const UnpackImportRecovery& imports) {
    std::ostringstream out;
    out << artifact.rebuilt.report << "\nsource path: " << artifact.source->path
        << "\nsource document/image/revision: " << artifact.source->identity.document.value << "/"
        << artifact.source->identity.imageGeneration << "/" << artifact.source->identity.imageRevision
        << "\nobserved bytes: " << artifact.capture->observedBytes << "/" << artifact.capture->bytes.size()
        << "\nmap complete: " << (artifact.capture->mapComplete ? "yes" : "no")
        << "\nread attempts/failures: " << artifact.capture->readAttempts << "/" << artifact.capture->failedReads
        << "\nimport coverage complete: " << (imports.complete ? "yes" : "no")
        << "\nimport budget exhausted: " << (imports.overloaded ? "yes" : "no")
        << "\nimport read attempts: " << imports.readAttempts
        << "\nunknown export names/rejected ordinals: " << imports.unknownNames << "/" << imports.rejectedOrdinals
        << "\nforwarded-export aliases (API-set by unique name)/unresolved forwarders: " << imports.forwarderAliases
        << " (" << imports.apiSetAliases << ")/" << imports.unresolvedForwarders
        << "\nredirected import slots via stubs: " << imports.redirectedSlots << " (stub reads " << imports.stubReads
        << (imports.stubBudgetExhausted ? ", budget exhausted" : "") << (imports.stubMapUnavailable ? ", memory map unavailable" : "") << ")"
        << "\ntelemetry samples: " << telemetry.status.totalSamples
        << "\nretained/dropped/rejected samples: " << telemetry.status.retainedSamples << "/" << telemetry.status.droppedSamples << "/" << telemetry.status.rejectedSamples
        << "\nOEP candidates: " << telemetry.candidates.size()
        << "\nentropy settled: " << (telemetry.entropy.settled ? "yes" : "no")
        << "\nVM-like trace: " << (telemetry.vmTrace.vmLike ? "yes" : "no") << " (score " << telemetry.vmTrace.score << ")\n"
        << "entropy is sampled only from observed bytes; partial coverage remains partial\n"
        << "entropy window: " << telemetry.entropy.windowStartMs << ".." << telemetry.entropy.windowEndMs
        << " ms, spread " << telemetry.entropy.spread << ", changed bytes/pages " << telemetry.entropy.changedBytes << "/" << telemetry.entropy.changedPages << "\n";
    out << "observed byte intervals (capture-relative offset, length):\n";
    for (const auto interval : artifact.capture->observed) out << "  " << interval.offset << ", " << interval.size << "\n";
    for (const auto& candidate : telemetry.candidates) {
        out << "OEP 0x" << std::hex << candidate.va << std::dec << ": score " << candidate.score << " ("
            << UnpackConfidenceName(candidate.confidence) << "), observations " << candidate.observations << "\n";
        for (const auto& evidence : candidate.evidence) out << "  +" << evidence.score << " " << OepEvidenceName(evidence.kind)
            << " x" << evidence.occurrences << ": " << evidence.detail << "\n";
    }
    for (const auto& evidence : telemetry.vmTrace.evidence) out << "VM evidence: " << evidence << "\n";
    for (const auto& rip : telemetry.vmTrace.hotRips) out << "hot RIP 0x" << std::hex << rip.rip << std::dec << ": " << rip.hits << " hit(s)\n";
    for (const auto& handler : telemetry.vmTrace.handlers) out << "handler 0x" << std::hex << handler.rip << std::dec << ": " << handler.hits << " hit(s), fan-in " << handler.fanIn << "\n";
    for (const auto& loop : telemetry.vmTrace.loops) out << "loop 0x" << std::hex << loop.from << " -> 0x" << loop.to << std::dec << ": " << loop.hits << " hit(s)\n";
    return out.str();
}
}

struct AdaptiveUnpackService::Session {
    UnpackStorageCharge charge;
    std::shared_ptr<const UnpackCapturedSource> source;
    UnpackNativeReader native;
    UnpackEngine engine;
    std::shared_ptr<const UnpackObservationResult> prior;
    bool initialized = false;
};
AdaptiveUnpackService::AdaptiveUnpackService(UnpackLimits limits) : limits_(limits), ledger_(MakeUnpackStorageLedger(limits)) {}
AdaptiveUnpackService::~AdaptiveUnpackService() { close(); }
std::shared_ptr<const UnpackFileMetadata> AdaptiveUnpackService::captureFile(const BinaryFile& image) {
    if (image.sections().size() > 96 || image.imports().size() > 1000000 || image.path().size() > 32768) return {};
    auto file = std::shared_ptr<UnpackFileMetadata>(new UnpackFileMetadata);
    const size_t reserve = sizeof(*file) + 2 * (image.path().size() + 1 + image.sections().size() * sizeof(UnpackFileSection) +
        image.imports().size() * sizeof(uint64_t));
    if (!file->charge_.reserve(ledger_,0,reserve)) return {};
    file->path_ = image.path(); file->base_ = image.imageBase(); file->revision_ = image.imageRevision();
    file->machine_ = image.machine(); file->is64_ = image.is64Bit();
    file->sections_.reserve(image.sections().size()); file->iatRvas_.reserve(image.imports().size());
    for (const auto& section : image.sections()) file->sections_.push_back({section.virtualAddress,section.virtualSize,section.rawSize,section.characteristics});
    for (const auto& item : image.imports()) if (item.addressKnown && item.iatVA >= image.imageBase())
        file->iatRvas_.push_back(item.iatVA - image.imageBase());
    // The worker builds its sorted lookup. Capture performs only the bounded
    // linear owner-thread copy, without sorting a large import collection here.
    if (!file->charge_.reserve(ledger_,0,sizeof(*file) + file->path_.capacity() + 1 +
        file->sections_.capacity() * sizeof(UnpackFileSection) + file->iatRvas_.capacity() * sizeof(uint64_t))) return {};
    return file;
}
std::shared_ptr<const UnpackCapturedSource> AdaptiveUnpackService::source() const noexcept {
    return session_ ? session_->source : nullptr;
}
bool AdaptiveUnpackService::begin(std::shared_ptr<const UnpackCapturedSource> source, UnpackNativeReader native) {
    if (task_.valid()) return false;
    if (!source || !source->identity.valid() || !source->file || !source->file->charge_.chargedTo(ledger_) || !source->imageRange.valid() ||
        source->imageRange.size > limits_.captureBytes || source->imageRange.size > UINT64_MAX - source->imageRange.base.value() ||
        source->path.size() > 32768 || source->path != source->file->path() || source->identity.imageRevision != source->file->imageRevision() ||
        !native.moduleCurrent || !native.pauseCurrent || !native.query || !native.read || !native.samples) {
        status_ = UnpackWorkStatus::InvalidRequest; return false;
    }
    try {
        if (!native.moduleCurrent(source->identity.module)) { status_ = UnpackWorkStatus::Retired; return false; }
        auto session = std::make_shared<Session>();
        // Fixed engine maxima plus immutable source descriptors. The minimal
        // FILE projection is already charged, without pinning the FILE bytes.
        if (!session->charge.reserve(ledger_, 0, (16u << 20) + source->path.capacity() + 1)) {
            status_ = UnpackWorkStatus::Overloaded; return false;
        }
        auto cancel = std::make_shared<std::atomic_bool>(false);
        // Copy the small source record into a const allocation. A caller's
        // mutable shared_ptr alias cannot change worker evidence after admission.
        session->source = std::make_shared<const UnpackCapturedSource>(*source); session->native = std::move(native);
        session_.swap(session); cancel_.swap(cancel);
        observation_.reset(); artifact_.reset(); retired_ = false; ++generation_;
        status_ = UnpackWorkStatus::Ready; return true;
    } catch (...) { status_ = UnpackWorkStatus::Failed; return false; }
}
void AdaptiveUnpackService::retire() noexcept {
    if (cancel_) cancel_->store(true);
    if (!retired_) { retired_ = true; ++generation_; }
    status_ = UnpackWorkStatus::Retired;
}
void AdaptiveUnpackService::close() {
    if (cancel_) cancel_->store(true);
    task_.join();
    if (task_.valid()) { try { (void)task_.get(); } catch (...) { status_ = UnpackWorkStatus::Failed; } }
    session_.reset(); cancel_.reset(); retired_ = true;
}
bool AdaptiveUnpackService::observe(uint64_t timestampMs, bool runFreeStop) {
    if (!active() || task_.valid()) return false;
    const auto session = session_; const auto cancel = cancel_; const auto ledger = ledger_;
    const auto limits = limits_; const auto generation = generation_;
    try {
        return task_.start([session, cancel, ledger, limits, generation, timestampMs, runFreeStop] {
            Completion completion; completion.generation = generation;
            auto result = std::make_shared<UnpackObservationResult>();
            // Reserve report/counter preparation before any engine mutation.
            if (!result->charge.reserve(ledger, 0, 32u << 20)) { completion.status = UnpackWorkStatus::Overloaded; return completion; }
            result->source = session->source;
            const auto& source = *session->source;
            if (cancel->load() || !session->native.moduleCurrent(source.identity.module)) { completion.status = UnpackWorkStatus::Retired; return completion; }
            auto samples = session->native.samples(source.identity.module.target);
            if (!samples.current || samples.count > samples.rows.size() || samples.is32 != source.is32 ||
                cancel->load() || !session->native.moduleCurrent(source.identity.module)) { completion.status = UnpackWorkStatus::Retired; return completion; }
            result->sampledThreads = samples.count; result->threadLimitReached = samples.limited;
            for (size_t i = 0; i < samples.count; ++i) {
                if (!samples.rows[i].valid) ++result->invalidThreads;
                result->suspensionRetained |= samples.rows[i].suspensionRetained;
            }
            const UnpackThreadSample* primary = nullptr;
            for (size_t i = 0; i < samples.count; ++i) if (samples.rows[i].valid) {
                if (!samples.rows[i].thread.valid() || !DebugTargetIdentityMatches(samples.rows[i].thread.target,source.identity.module.target)) {
                    completion.status = UnpackWorkStatus::Retired; return completion;
                }
                if (!primary) primary = &samples.rows[i];
            }
            if (!primary) { completion.status = UnpackWorkStatus::NoContext; return completion; }
            UnpackCaptureRequest request{source.identity, {source.imageRange.base, (std::min)(source.imageRange.size, limits.probeBytes)}};
            result->capture = CaptureUnpackMemory(request, session->native, limits, ledger, *cancel);
            completion.status = result->capture->status;
            if (!usable(completion.status)) return completion;
            if (result->invalidThreads || result->threadLimitReached || result->suspensionRetained) completion.status = UnpackWorkStatus::Partial;
            const auto& capture = *result->capture;
            const auto prior = session->prior;
            result->initialRsp = prior ? prior->initialRsp : primary->registers.rsp;
            result->writtenPages = prior ? prior->writtenPages : std::vector<uint8_t>(capture.validPages.size());
            if (result->writtenPages.size() != capture.validPages.size()) result->writtenPages.assign(capture.validPages.size(), 0);
            uint64_t changed = 0; uint32_t changedPages = 0;
            if (prior && prior->capture) for (size_t page = 0; page < capture.validPages.size(); ++page) {
                if (!capture.validPages[page] || page >= prior->capture->validPages.size() || !prior->capture->validPages[page]) continue;
                bool dirty = false;
                const auto begin = page * 4096, end = (std::min)(capture.bytes.size(), begin + 4096);
                for (size_t i = begin; i < end; ++i) if (i >= prior->capture->bytes.size() || capture.bytes[i] != prior->capture->bytes[i]) { ++changed; dirty = true; }
                if (dirty) { ++changedPages; result->writtenPages[page] = 1; }
            }
            if (!session->initialized) session->engine.begin(source.strategy, {source.imageRange.base.value(), source.imageRange.size}, result->initialRsp);
            bool first = true;
            const double imageEntropy = entropy(capture);
            for (size_t i = 0; i < samples.count; ++i) {
                const auto& sample = samples.rows[i];
                if (!sample.valid) continue;
                UnpackObservation observation;
                observation.timestampMs = timestampMs; observation.rip = sample.registers.rip;
                observation.rsp = first ? sample.registers.rsp : 0;
                observation.imageEntropy = imageEntropy;
                observation.changedBytes = first ? changed : 0; observation.changedPages = first ? changedPages : 0;
                regionFor(observation, capture);
                const auto at = RuntimeVA{observation.rip};
                if (capture.range.contains(at)) {
                    const size_t page = static_cast<size_t>((at.value() - capture.range.base.value()) / 4096);
                    observation.pageWasWritten = result->writtenPages[page] != 0;
                    observation.protectionBecameExecutable = capture.executablePages[page] && prior && prior->capture &&
                        (page >= prior->capture->executablePages.size() || !prior->capture->executablePages[page]);
                }
                if (first) {
                    const auto distance = observation.rsp >= result->initialRsp ? observation.rsp - result->initialRsp : result->initialRsp - observation.rsp;
                    observation.stackNearBaseline = distance <= 4096;
                    observation.controlTransfer = prior && prior->hasPreviousRip && (prior->previousRip >> 12) != (observation.rip >> 12);
                    observation.returnedToOriginalImage = (prior && prior->hasPreviousRip &&
                        !source.imageRange.contains(RuntimeVA{prior->previousRip}) && source.imageRange.contains(at)) ||
                        (observation.stackNearBaseline && observation.controlTransfer && observation.pageWasWritten);
                    observation.runFreeStop = runFreeStop;
                }
                // Periodic contexts are not exact branch edges or handler entries.
                session->engine.observe(observation); first = false;
            }
            result->report = session->engine.report();
            UnpackArtifact retainedProbe;
            retainedProbe.source = session->source; retainedProbe.capture = result->capture;
            retainedProbe.rebuilt.report = "Adaptive unpack probe\nresult: raw observation artifact only\n";
            UnpackImportRecovery noImports; noImports.complete = false;
            result->reportText = artifactReport(retainedProbe, result->report, noImports);
            result->reportText += "thread rows/invalid: " + std::to_string(result->sampledThreads) + "/" + std::to_string(result->invalidThreads) +
                "\nthread sampling limited: " + (result->threadLimitReached ? "yes" : "no") +
                "\nretained native suspend repair: " + (result->suspensionRetained ? "yes\n" : "no\n");
            result->previousRip = primary->registers.rip; result->hasPreviousRip = result->initialized = true;
            result->status = completion.status;
            if (!result->charge.reserve(ledger, 0, sizeof(*result) + result->writtenPages.capacity() + result->reportText.capacity() + 1 + reportBytes(result->report))) {
                completion.status = UnpackWorkStatus::Overloaded; return completion;
            }
            if (cancel->load() || !session->native.moduleCurrent(source.identity.module)) { completion.status = UnpackWorkStatus::Retired; return completion; }
            session->prior = result; session->initialized = true;
            completion.observation = std::move(result); return completion;
        });
    } catch (...) { status_ = UnpackWorkStatus::Failed; return false; }
}
void AdaptiveUnpackService::pump(const UnpackSourceIdentity* current) {
    if (active() && (!current || !UnpackSourceMatches(session_->source->identity, *current))) retire();
    if (!task_.ready()) return;
    try {
        auto completion = task_.get();
        if (retired_ || completion.generation != generation_ || !session_ || !current ||
            !UnpackSourceMatches(session_->source->identity, *current) ||
            !session_->native.moduleCurrent(session_->source->identity.module) ||
            (completion.rebuildPause.valid() && !session_->native.pauseCurrent(completion.rebuildPause))) { retire(); return; }
        status_ = completion.status;
        if (completion.observation) observation_ = std::move(completion.observation);
        if (completion.artifact) artifact_ = std::move(completion.artifact);
        if (status_ == UnpackWorkStatus::Retired || status_ == UnpackWorkStatus::Failed || status_ == UnpackWorkStatus::Overloaded) {
            if (cancel_) cancel_->store(true);
            retired_ = true; ++generation_;
        }
    } catch (...) {
        // A partly mutated scoring engine is never resumed after a worker error.
        if (cancel_) cancel_->store(true);
        retired_ = true; ++generation_; status_ = UnpackWorkStatus::Failed;
    }
}

bool AdaptiveUnpackService::rebuild(DebugPauseIdentity pause, RuntimeVA oep, bool hasOep,
    std::vector<UnpackModule> modules, uint64_t timestampMs) {
    if (!active() || task_.valid() || !pause.valid() || !session_->initialized) return false;
    const auto session = session_; const auto cancel = cancel_; const auto ledger = ledger_;
    const auto limits = limits_; const auto generation = generation_;
    try {
        if (!DebugTargetIdentityMatches(pause.target, session->source->identity.module.target) ||
            !session->native.pauseCurrent(pause) || modules.size() > limits.modules || modules.capacity() > limits.modules * 2) {
            status_ = UnpackWorkStatus::Retired; return false;
        }
        size_t moduleBytes = modules.capacity() * sizeof(UnpackModule);
        for (const auto& module : modules) {
            if (module.name.size() > 512 || module.name.capacity() > 1024) { status_ = UnpackWorkStatus::Overloaded; return false; }
            moduleBytes += module.name.capacity() + 1;
        }
        auto inputCharge = std::make_shared<UnpackStorageCharge>();
        if (!inputCharge->reserve(ledger, 0, moduleBytes)) { status_ = UnpackWorkStatus::Overloaded; return false; }
        return task_.start([session, cancel, ledger, limits, generation, pause, oep, hasOep,
                            timestampMs, inputCharge, modules = std::move(modules)] {
            Completion completion; completion.generation = generation; completion.rebuildPause = pause;
            const auto& source = *session->source;
            const bool external = hasOep && !source.imageRange.contains(oep);
            UnpackCaptureRequest request{source.identity, source.imageRange, pause, external, oep};
            auto capture = CaptureUnpackMemory(request, session->native, limits, ledger, *cancel);
            completion.status = capture->status;
            if (!usable(completion.status)) return completion;
            // The pure engine can grow an import section toward its fixed
            // 512 MiB cap even from a tiny capture. Reserve the conservative
            // four-image workspace by that cap, never by current input length.
            constexpr size_t engineImageCap = 512u << 20;
            if (limits.rebuildWorkspaceBytes < 4 * engineImageCap) { completion.status = UnpackWorkStatus::Overloaded; return completion; }
            auto artifact = std::make_shared<UnpackArtifact>();
            if (!artifact->charge.reserve(ledger, engineImageCap, 32u << 20)) { completion.status = UnpackWorkStatus::Overloaded; return completion; }
            artifact->source = session->source; artifact->capture = capture;
            auto imports = RecoverUnpackImports(source, *capture, modules, !external, pause, session->native, limits, ledger, *cancel);
            if (imports.retired || cancel->load() || !session->native.pauseCurrent(pause)) { completion.status = UnpackWorkStatus::Retired; return completion; }
            PeUnpackOptions options;
            options.runtimeImageBase = capture->range.base.value(); options.oepVA = oep.value(); options.hasOep = hasOep;
            options.retainRawMappedImage = false; options.observedImports = std::move(imports.imports);
            // The FILE header is authoritative for an original-layout dump; a
            // stub may clear write bits on its own section headers after unpacking.
            if (!external) for (const auto& section : source.file->sections())
                if (section.rva <= UINT32_MAX && section.virtualSize <= UINT32_MAX)
                    options.fileSections.push_back({static_cast<uint32_t>(section.rva),
                        static_cast<uint32_t>(section.virtualSize), section.characteristics});
            // An OEP inside a section with no FILE bytes runs code the stub wrote
            // and relocated itself; require relocation evidence for that section.
            if (!external && hasOep && oep.value() >= capture->range.base.value()) {
                const uint64_t oepRva = oep.value() - capture->range.base.value();
                for (const auto& section : source.file->sections())
                    if (oepRva >= section.rva && oepRva - section.rva < (std::max)(section.virtualSize, section.rawSize) &&
                        section.rawSize == 0) options.entryRelocationCoverageRequired = true;
            }
            artifact->rebuilt = RebuildMappedPe(capture->bytes, options);
            artifact->importCoverageComplete = imports.complete;
            std::string reason;
            if (artifact->rebuilt.success && !peCoverage(*capture, reason)) {
                artifact->rebuilt.success = false; artifact->rebuilt.repairs.failureArtifactOnly = true;
                artifact->rebuilt.issues.push_back({PeUnpackSeverity::Error, "partial-capture", reason + "; refusing to label the rebuilt file runnable."});
            }
            if (artifact->rebuilt.success && hasOep && (!capture->range.contains(oep) ||
                !capture->validPages[static_cast<size_t>((oep.value() - capture->range.base.value()) / 4096)])) {
                artifact->rebuilt.success = false; artifact->rebuilt.repairs.failureArtifactOnly = true;
                artifact->rebuilt.issues.push_back({PeUnpackSeverity::Error, "unreadable-oep", "The selected OEP page was not fully observed."});
            }
            if (!imports.complete) artifact->rebuilt.issues.push_back({PeUnpackSeverity::Warning, "partial-import-evidence",
                "Live export/import recovery was incomplete; only observed names or representable EAT ordinals were used."});
            if (cancel->load() || !session->native.pauseCurrent(pause) || !session->native.moduleCurrent(source.identity.module)) {
                completion.status = UnpackWorkStatus::Retired; return completion;
            }
            if (artifact->rebuilt.success) {
                if (hasOep && external) session->engine.selectValidatedExternalOep(oep.value(), {capture->range.base.value(), capture->range.size}, timestampMs,
                    "Analyst-approved OEP in a fully captured and reconstructed private image");
                else if (hasOep) session->engine.selectManualOep(oep.value(), timestampMs, "Analyst-approved dump entry");
                session->engine.complete(oep.value(), hasOep);
            }
            artifact->report = artifactReport(*artifact, session->engine.report(), imports);
            size_t metadata = sizeof(*artifact) + artifact->report.capacity() + artifact->rebuilt.report.capacity() +
                artifact->rebuilt.issues.capacity() * sizeof(PeUnpackIssue);
            for (const auto& issue : artifact->rebuilt.issues) metadata += issue.code.capacity() + issue.message.capacity() + 2;
            if (!artifact->charge.reserve(ledger, artifact->rebuilt.image.capacity(), metadata)) { completion.status = UnpackWorkStatus::Overloaded; return completion; }
            if (cancel->load() || !session->native.pauseCurrent(pause) || !session->native.moduleCurrent(source.identity.module)) {
                completion.status = UnpackWorkStatus::Retired; return completion;
            }
            artifact->status = imports.complete ? capture->status : UnpackWorkStatus::Partial;
            completion.status = artifact->status; completion.artifact = std::move(artifact); return completion;
        });
    } catch (...) { status_ = UnpackWorkStatus::Failed; return false; }
}
} // namespace ds
