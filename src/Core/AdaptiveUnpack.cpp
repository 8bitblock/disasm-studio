#include "AdaptiveUnpack.h"
#include <algorithm>
#include <cmath>
#include <cstring>
#include <limits>
#include <map>
#include <sstream>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace ds {
struct UnpackStorageLedger {
    std::atomic_size_t images{0}, metadata{0};
    size_t imageLimit = 0, metadataLimit = 0;
};
namespace {
bool add(size_t& total, size_t n) noexcept {
    if (n > SIZE_MAX - total) return false;
    total += n; return true;
}
bool acquire(std::atomic_size_t& value, size_t amount, size_t limit) noexcept {
    auto old = value.load();
    do { if (old > limit || amount > limit - old) return false; }
    while (!value.compare_exchange_weak(old, old + amount));
    return true;
}
bool intersects(UnpackMemoryRange a, UnpackMemoryRange b) noexcept {
    if (!a.valid() || !b.valid()) return false;
    return a.base <= b.base ? b.base.value() - a.base.value() < a.size
                           : a.base.value() - b.base.value() < b.size;
}
bool current(const UnpackCaptureRequest& request, const UnpackNativeReader& reader,
             const std::atomic_bool& cancel) {
    return !cancel.load() && reader.moduleCurrent && reader.moduleCurrent(request.source.module) &&
        (!request.pause.valid() || (reader.pauseCurrent && reader.pauseCurrent(request.pause)));
}
std::vector<UnpackMemoryRegion> relevant(const UnpackMemoryMap& map, UnpackMemoryRange range) {
    std::vector<UnpackMemoryRegion> result;
    for (const auto& region : map.regions) if (intersects(region.range, range)) result.push_back(region);
    return result;
}
bool appendInterval(std::vector<UnpackObservedInterval>& intervals, size_t offset, size_t size) {
    if (!size) return true;
    if (!intervals.empty() && offset <= intervals.back().offset + intervals.back().size) {
        auto& last = intervals.back();
        last.size = (std::max)(last.offset + last.size, offset + size) - last.offset;
    } else intervals.push_back({offset, size});
    return true;
}
bool covered(const std::vector<UnpackObservedInterval>& intervals, size_t offset, size_t size) noexcept {
    if (!size) return true;
    auto at = std::upper_bound(intervals.begin(), intervals.end(), offset,
        [](size_t value, const auto& interval) { return value < interval.offset; });
    if (at == intervals.begin()) return false;
    --at;
    return offset >= at->offset && offset - at->offset <= at->size && size <= at->size - (offset - at->offset);
}
bool externalRange(const UnpackMemoryMap& map, RuntimeVA selected, UnpackMemoryRange& range) {
    const UnpackMemoryRegion* anchor = nullptr;
    for (const auto& region : map.regions)
        if (region.readable && !region.imageBacked && region.allocationBaseKnown && region.range.contains(selected)) {
            anchor = &region; break;
        }
    if (!anchor) return false;
    const auto base = anchor->allocationBase;
    uint64_t size = 0;
    for (const auto& region : map.regions) {
        if (!region.allocationBaseKnown || region.allocationBase != base || !region.range.valid()) continue;
        if (region.range.base < base) return false;
        const auto offset = region.range.base.value() - base.value();
        if (region.range.size > UINT64_MAX - offset) return false;
        size = (std::max)(size, offset + region.range.size);
    }
    range = {base, size};
    return range.valid() && range.contains(selected);
}
}

bool UnpackSourceMatches(const UnpackSourceIdentity& a, const UnpackSourceIdentity& b) noexcept {
    return a.valid() && b.valid() && a.document == b.document && a.imageGeneration == b.imageGeneration &&
        a.imageRevision == b.imageRevision && a.request == b.request && a.decoder == b.decoder &&
        OwnedModuleReadMatches(a.module, b.module);
}
const char* UnpackWorkStatusText(UnpackWorkStatus status) noexcept {
    switch (status) {
    case UnpackWorkStatus::Ready: return "Capture complete; running memory is an observation, not an atomic snapshot.";
    case UnpackWorkStatus::Partial: return "Capture or import evidence is partial; unread bytes remain unknown.";
    case UnpackWorkStatus::NoContext: return "No valid execution context was observed; unknown registers were not treated as zero.";
    case UnpackWorkStatus::NoBytes: return "No bytes were observed; previous evidence was retained.";
    case UnpackWorkStatus::Retired: return "The captured document, decoder, target, pause or mapping changed; start a new observation.";
    case UnpackWorkStatus::Cancelled: return "Unpack work was cancelled; retained artifacts keep their original source.";
    case UnpackWorkStatus::InvalidRequest: return "The requested unpack range or owner is invalid.";
    case UnpackWorkStatus::Overloaded: return "Unpack work exceeds its bounded memory or read budget; no automatic retry was scheduled.";
    default: return "Unpack work failed; prior artifacts remain available. Start a new observation to retry.";
    }
}
std::shared_ptr<UnpackStorageLedger> MakeUnpackStorageLedger(const UnpackLimits& limits) {
    auto result = std::make_shared<UnpackStorageLedger>();
    result->imageLimit = limits.retainedImageBytes; result->metadataLimit = limits.metadataBytes;
    return result;
}
size_t UnpackRetainedImageBytes(const std::shared_ptr<UnpackStorageLedger>& p) noexcept { return p ? p->images.load() : 0; }
size_t UnpackRetainedMetadataBytes(const std::shared_ptr<UnpackStorageLedger>& p) noexcept { return p ? p->metadata.load() : 0; }
UnpackStorageCharge::~UnpackStorageCharge() {
    if (ledger_) { ledger_->images.fetch_sub(image_); ledger_->metadata.fetch_sub(metadata_); }
}
bool UnpackStorageCharge::reserve(std::shared_ptr<UnpackStorageLedger> ledger, size_t image, size_t metadata) noexcept {
    if (!ledger || (ledger_ && ledger_ != ledger)) return false;
    const auto extraImage = image > image_ ? image - image_ : 0;
    const auto extraMetadata = metadata > metadata_ ? metadata - metadata_ : 0;
    if (!acquire(ledger->images, extraImage, ledger->imageLimit)) return false;
    if (!acquire(ledger->metadata, extraMetadata, ledger->metadataLimit)) { ledger->images.fetch_sub(extraImage); return false; }
    if (image < image_) ledger->images.fetch_sub(image_ - image);
    if (metadata < metadata_) ledger->metadata.fetch_sub(metadata_ - metadata);
    ledger_ = std::move(ledger); image_ = image; metadata_ = metadata; return true;
}
bool UnpackSparseCapture::covers(size_t offset, size_t size) const noexcept {
    return offset <= bytes.size() && size <= bytes.size() - offset && covered(observed, offset, size);
}

std::shared_ptr<const UnpackSparseCapture> CaptureUnpackMemory(
    const UnpackCaptureRequest& request, const UnpackNativeReader& reader, const UnpackLimits& limits,
    const std::shared_ptr<UnpackStorageLedger>& ledger, const std::atomic_bool& cancelled) {
    auto out = std::make_shared<UnpackSparseCapture>();
    auto refuse = [&](UnpackWorkStatus status) -> std::shared_ptr<const UnpackSparseCapture> { out->status = status; return out; };
    if (!request.source.valid() || !reader.query || !reader.read ||
        (request.externalAllocation && !request.pause.valid())) return out;
    if (!request.externalAllocation) {
        const OwnedModuleReadRequest span{request.source.module, request.range.base, request.range.size,
                                         request.source.module.size == 0};
        if (!request.range.valid() || request.range.size > limits.captureBytes || request.range.size > SIZE_MAX || !span.valid()) return out;
    }
    if (!current(request, reader, cancelled)) return refuse(cancelled ? UnpackWorkStatus::Cancelled : UnpackWorkStatus::Retired);
    // Two bounded map snapshots, relevant descriptors and span planning may
    // coexist. Reserve their peak before any provider can allocate a map.
    UnpackStorageCharge planning;
    if (!planning.reserve(ledger, 0, 64u << 20)) return refuse(UnpackWorkStatus::Overloaded);
    auto map = reader.query(request.source.module.target);
    if (!map.current || !current(request, reader, cancelled)) return refuse(UnpackWorkStatus::Retired);
    if (map.regions.size() > limits.regions || map.regions.capacity() > limits.regions * 2)
        return refuse(UnpackWorkStatus::Overloaded);
    out->range = request.range;
    if (request.externalAllocation && !externalRange(map, request.selectedOep, out->range)) return out;
    if (!out->range.valid() || out->range.size > limits.captureBytes || out->range.size > SIZE_MAX) return out;
    if (!request.externalAllocation) {
        const OwnedModuleReadRequest span{request.source.module, out->range.base, out->range.size,
                                         request.source.module.size == 0};
        if (!span.valid()) return out;
    }
    const auto mappingRange = out->range;
    if (request.externalAllocation) {
        // Preserve the existing manual-mapped PE preference: a fully observed
        // SizeOfImage may narrow the bounded allocation, but never enlarge it.
        bool invalidCount = false;
        auto header = [&](size_t offset, std::span<uint8_t> bytes) {
            if (offset > out->range.size || bytes.size() > out->range.size - offset ||
                out->readAttempts >= limits.readAttempts || !current(request,reader,cancelled)) return false;
            ++out->readAttempts;
            const auto got = reader.read(request.source.module.target,RuntimeVA{out->range.base.value()+offset},bytes,false);
            if (got > bytes.size()) invalidCount = true;
            if (got != bytes.size()) ++out->failedReads;
            return got == bytes.size() && current(request,reader,cancelled);
        };
        std::array<uint8_t,64> dos{};
        if (header(0,dos) && dos[0]=='M' && dos[1]=='Z') {
            uint32_t pe=0; std::memcpy(&pe,dos.data()+60,4);
            std::array<uint8_t,84> nt{};
            if (pe < 0x100000 && header(pe,nt)) {
                uint32_t signature=0,size=0;
                std::memcpy(&signature,nt.data(),4);std::memcpy(&size,nt.data()+80,4);
                if (signature==0x4550 && size && size<=out->range.size) out->range.size=size;
            }
        }
        if (invalidCount) return refuse(UnpackWorkStatus::Failed);
        if (!current(request,reader,cancelled)) return refuse(cancelled?UnpackWorkStatus::Cancelled:UnpackWorkStatus::Retired);
    }
    // Keep bounded execution-region evidence outside the image as well. Worker
    // RIPs in private mappings must retain the prior VM/OEP classification.
    out->regions = map.regions;
    // Union readable requests before issuing reads: overlapping map descriptors
    // neither multiply observed coverage nor overwrite previously known prefixes.
    std::vector<UnpackObservedInterval> spans;
    for (const auto& region : out->regions) {
        if (!region.readable || !intersects(region.range, out->range)) continue;
        const auto low = (std::max)(region.range.base.value(), out->range.base.value());
        const size_t offset = static_cast<size_t>(low - out->range.base.value());
        const size_t length = static_cast<size_t>((std::min)(
            region.range.size - (low - region.range.base.value()), out->range.size - offset));
        spans.push_back({offset, length});
    }
    std::sort(spans.begin(), spans.end(), [](auto a, auto b) { return a.offset < b.offset; });
    size_t merged = 0;
    for (auto span : spans) {
        if (merged && span.offset <= spans[merged-1].offset + spans[merged-1].size) {
            auto& prior = spans[merged-1];
            prior.size = (std::max)(prior.offset + prior.size, span.offset + span.size) - prior.offset;
        } else spans[merged++] = span;
    }
    spans.resize(merged);
    const size_t imageSize = static_cast<size_t>(out->range.size), pages = (imageSize + 4095) / 4096;
    size_t attempts = 0;
    for (const auto span : spans) if (!add(attempts, (span.size + (1u << 20) - 1) / (1u << 20))) return refuse(UnpackWorkStatus::Overloaded);
    if (out->readAttempts > limits.readAttempts || attempts > limits.readAttempts-out->readAttempts) return refuse(UnpackWorkStatus::Overloaded);
    // Preflight before the image allocation. Actual vector capacities are checked
    // again before retained publication; worker scratch is independently bounded.
    size_t metadata = sizeof(UnpackSparseCapture) + pages * 2;
    if (!add(metadata, out->regions.capacity() * sizeof(UnpackMemoryRegion)) ||
        !add(metadata, attempts * sizeof(UnpackObservedInterval)) || metadata > limits.metadataBytes ||
        imageSize > limits.retainedImageBytes) return refuse(UnpackWorkStatus::Overloaded);
    if (imageSize > SIZE_MAX / 2 || metadata > SIZE_MAX / 2 ||
        !out->charge.reserve(ledger, imageSize * 2, metadata * 2)) return refuse(UnpackWorkStatus::Overloaded);
    out->bytes.resize(imageSize); out->validPages.resize(pages); out->executablePages.resize(pages);
    out->observed.reserve(attempts);
    metadata = sizeof(UnpackSparseCapture) + out->validPages.capacity() + out->executablePages.capacity() +
        out->regions.capacity() * sizeof(UnpackMemoryRegion) + out->observed.capacity() * sizeof(UnpackObservedInterval);
    if (!out->charge.reserve(ledger, out->bytes.capacity(), metadata)) return refuse(UnpackWorkStatus::Overloaded);
    for (const auto span : spans) for (size_t offset = span.offset; offset < span.offset + span.size;) {
        if (!current(request, reader, cancelled)) {
            out->observed.clear(); out->bytes.clear();
            return refuse(cancelled ? UnpackWorkStatus::Cancelled : UnpackWorkStatus::Retired);
        }
        const size_t want = (std::min)(size_t{1u << 20}, span.offset + span.size - offset);
        ++out->readAttempts; // zero-byte failures consume the same finite budget
        const auto got = reader.read(request.source.module.target, RuntimeVA{out->range.base.value() + offset},
                                    {out->bytes.data() + offset, want}, true);
        if (got > want) { out->bytes.clear(); out->observed.clear(); return refuse(UnpackWorkStatus::Failed); }
        if (!current(request, reader, cancelled)) {
            out->bytes.clear(); out->observed.clear();
            return refuse(cancelled ? UnpackWorkStatus::Cancelled : UnpackWorkStatus::Retired);
        }
        if (got) appendInterval(out->observed, offset, got);
        if (got != want) ++out->failedReads;
        offset += want;
    }
    auto finalMap = reader.query(request.source.module.target);
    if (!finalMap.current || !current(request, reader, cancelled)) {
        out->bytes.clear(); out->observed.clear(); return refuse(UnpackWorkStatus::Retired);
    }
    if (finalMap.regions.size() > limits.regions || finalMap.regions.capacity() > limits.regions * 2)
        return refuse(UnpackWorkStatus::Overloaded);
    out->mappingConsistent = relevant(map, mappingRange) == relevant(finalMap, mappingRange);
    if (!out->mappingConsistent) { out->bytes.clear(); out->observed.clear(); return refuse(UnpackWorkStatus::Retired); }
    out->mapComplete = map.complete && finalMap.complete && !map.limited && !finalMap.limited;
    for (auto interval : out->observed) out->observedBytes += interval.size;
    for (size_t page = 0; page < pages; ++page)
        out->validPages[page] = out->covers(page * 4096, (std::min)(size_t{4096}, imageSize - page * 4096));
    for (const auto& region : out->regions) if (region.executable && intersects(region.range, out->range)) {
        const auto low = (std::max)(region.range.base.value(), out->range.base.value());
        const auto offset = static_cast<size_t>(low - out->range.base.value());
        const auto length = static_cast<size_t>((std::min)(region.range.size - (low - region.range.base.value()), out->range.size - offset));
        for (size_t page = offset / 4096; page <= (offset + length - 1) / 4096; ++page) out->executablePages[page] = 1;
    }
    out->status = !out->observedBytes ? UnpackWorkStatus::NoBytes :
        out->mapComplete && out->observedBytes == imageSize ? UnpackWorkStatus::Ready : UnpackWorkStatus::Partial;
    return out;
}
} // namespace ds
