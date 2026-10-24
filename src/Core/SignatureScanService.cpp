#include "SignatureScanService.h"
#include "FunctionAnalyzer.h"
#include <algorithm>
#include <array>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <limits>

namespace ds {
namespace {
constexpr size_t kResultCap=4096, kHealthCountCap=100000, kScanChunk=4u<<20;
static bool parsePattern(const std::string& in,SigPattern& pat) { return ParseSignature(in,pat); }
static std::string healthFromCount(int count) {
    return count<0 ? "malformed" : count==0 ? "none" : count==1 ? "unique" : "multiple";
}
static bool librarySourceCurrent(const BinaryFile& binary, std::stop_token stop,
                                 std::string& error) {
    // Learning writes durable analyst metadata. Check the pristine disk identity
    // on the worker, then decode the owned snapshot (including its active patches).
    const std::u8string sourcePath(binary.path().begin(), binary.path().end());
    std::ifstream input(std::filesystem::path(sourcePath), std::ios::binary);
    if (!input) {
        error = "the source file could not be reopened before learning";
        return false;
    }
    uint64_t hash = 1469598103934665603ull;
    size_t total = 0;
    std::array<char, 64u * 1024u> chunk{};
    while (!stop.stop_requested()) {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        const auto count = static_cast<size_t>(input.gcount());
        if (count > binary.bytes().size() - total) {
            error = "the source file changed while the learning request was queued";
            return false;
        }
        for (size_t i = 0; i < count; ++i) {
            hash ^= static_cast<uint8_t>(chunk[i]);
            hash *= 1099511628211ull;
        }
        total += count;
        if (input.eof()) break;
        if (!input) {
            error = "the source file could not be read completely before learning";
            return false;
        }
    }
    if (stop.stop_requested()) return false;
    hash ^= total;
    hash *= 1099511628211ull;
    if (total != binary.bytes().size() || hash != binary.contentHash()) {
        error = "the source file changed while the learning request was queued";
        return false;
    }
    return true;
}
static bool loadWorkerImage(const SignatureScanService::Image& spec,
    const SignatureScanService::Reader& reader, BinaryFile& mapped,
    const BinaryFile*& image, std::stop_token stop,
    const std::function<void(uint64_t,uint64_t)>& progress,
    std::string& error, bool& unavailable) {
    if (stop.stop_requested()) return false;
    if (!spec.mapped) {
        image = spec.snapshot.get();
        if (!image || !image->loaded() || image->contentHash()!=spec.owner.contentHash ||
            image->imageRevision()!=spec.owner.imageRevision) {
            error = "the captured FILE snapshot is invalid";
            return false;
        }
        return true;
    }
    if (!spec.mappedOwner || !reader.moduleCurrent || !reader.read) {
        error = "the mapped image has no captured module reader";
        return false;
    }
    auto observed = ReadOwnedModulePrefix(
        {*spec.mappedOwner, RuntimeVA{spec.base}, spec.mappedSize},
        [&](const OwnedModuleReadIdentity& owner) { return reader.moduleCurrent(owner, &unavailable); },
        reader.read, [&] { return stop.stop_requested(); }, progress);
    if (unavailable) return false;
    if (!observed.hasPrefix()) {
        if (observed.status == OwnedModuleReadStatus::Cancelled) return false;
        error = observed.status == OwnedModuleReadStatus::Retired
            ? "the captured debugger target or module changed while the image was being read"
            : observed.status == OwnedModuleReadStatus::Unavailable
            ? "could not read the captured live image"
            : "the captured mapped image read was invalid";
        return false;
    }
    if (!mapped.loadFromMemory(std::move(observed.bytes), spec.base, spec.label)) {
        error = mapped.loadErrorText().empty() ? "could not reload the source image" : mapped.loadErrorText();
        return false;
    }
    if (mapped.contentHash() != spec.owner.contentHash) {
        error = "the live image changed; reload it before scanning";
        return false;
    }
    for (const auto& patch : spec.patches) {
        if (stop.stop_requested()) return false;
        if (!patch.bytes.empty() && mapped.writeImage(patch.address,patch.bytes.data(),patch.bytes.size())!=patch.bytes.size()) {
            error = "a saved patch no longer maps to the source image";
            return false;
        }
    }
    if (!reader.moduleCurrent(*spec.mappedOwner,&unavailable)) {
        if (!unavailable) error = "the captured debugger target or module changed while preparing the image";
        return false;
    }
    image = &mapped;
    return !stop.stop_requested();
}
// Scan in bounded windows so cancellation is checked at least once per 4 MiB.
// The extra pattern tail lets matches cross a window boundary; only starts in
// the primary window are accepted, preventing duplicates in the next window.
template <typename Hit>
static bool scanMaskedChunks(const std::vector<uint8_t>& bytes,
                             const SigPattern& pattern, size_t hitLimit,
                             const std::stop_token& stop,
                             const std::function<void(uint64_t, uint64_t)>& progress,
                             Hit&& onHit, bool& hitLimitReached,
                             const std::function<bool(size_t)>& admit = {}) {
    hitLimitReached = false;
    if (pattern.empty() || bytes.size() < pattern.size()) {
        progress(bytes.size(), bytes.size());
        return !stop.stop_requested();
    }
    size_t accepted = 0;
    for (size_t base = 0; base < bytes.size();) {
        if (stop.stop_requested()) return false;
        const size_t primary = std::min(kScanChunk, bytes.size() - base);
        const size_t tail = std::min(pattern.size() - 1, bytes.size() - base - primary);
        const size_t window = primary + tail;
        const size_t room = hitLimit ? hitLimit - std::min(hitLimit, accepted) : 0;
        const size_t localLimit = hitLimit ? room : 0;
        const auto hits = FindAllMaskedAccepted(
            bytes.data() + base, window, pattern, localLimit,
            [&](size_t local) {
                return local < primary && (!admit || admit(base + local));
            });
        for (const size_t local : hits) {
            if (local >= primary) break;
            if (!onHit(base + local)) return false;
            ++accepted;
            if (hitLimit && accepted >= hitLimit) {
                hitLimitReached = true;
                return true;
            }
        }
        base += primary;
        progress(base, bytes.size());
    }
    return !stop.stop_requested();
}

static uint64_t saturatingMultiply(uint64_t left, uint64_t right) {
    if (!left || !right) return 0;
    if (left > std::numeric_limits<uint64_t>::max() / right)
        return std::numeric_limits<uint64_t>::max();
    return left * right;
}

static std::string formatScanBytes(uint64_t bytes) {
    constexpr const char* units[] = { "B", "KiB", "MiB", "GiB", "TiB" };
    if (bytes < 1024) return std::to_string(bytes) + " B";
    double value = static_cast<double>(bytes);
    size_t unit = 0;
    while (value >= 1024.0 && unit + 1 < std::size(units)) {
        value /= 1024.0;
        ++unit;
    }
    char text[48]{};
    std::snprintf(text, sizeof(text), "%.1f %s", value, units[unit]);
    return text;
}

} // namespace
bool SignatureScanService::scanLivePatternRanges(
    const std::vector<LivePatternRange>& ranges,
    const SigPattern& pattern, std::string_view patternText,
    const LivePatternReader& reader,
    const LivePatternSourceCurrent& sourceCurrent,
    const LivePatternProgress& progress, const std::stop_token& stop,
    WorkerResult& result, size_t hitCap, size_t chunkBytes) {
    result.results.clear();
    result.truncated = false;
    result.scopeBytes = 0;
    result.attemptedBytes = 0;
    result.scannedBytes = 0;
    result.partialChunks = 0;
    result.unreadableChunks = 0;
    result.error.clear();

    if (pattern.empty() || pattern.mask.size() != pattern.size()) {
        result.error = "live signature scan received an invalid or empty pattern";
        return true;
    }
    if (!reader) {
        result.error = "live signature scan has no target-memory reader";
        return true;
    }
    if (sourceCurrent && !sourceCurrent()) {
        result.error = "the debugger target changed before the live scan started";
        return true;
    }

    for (const LivePatternRange& range : ranges) {
        if (range.size && range.base > UINT64_MAX - (range.size - 1)) {
            result.error = "live signature scan range overflows the address space";
            return true;
        }
        result.scopeBytes = result.scopeBytes > UINT64_MAX - range.size
            ? UINT64_MAX : result.scopeBytes + range.size;
    }
    if (progress) progress(0, result.scopeBytes);

    chunkBytes = (std::max<size_t>)(1, chunkBytes);
    const size_t lookaheadMax = pattern.size() - 1;
    if (chunkBytes > (std::numeric_limits<size_t>::max)() - lookaheadMax)
        chunkBytes = (std::numeric_limits<size_t>::max)() - lookaheadMax;
    if (!chunkBytes) chunkBytes = 1;

    std::vector<uint8_t> buffer;
    for (const LivePatternRange& range : ranges) {
        for (uint64_t offset = 0; offset < range.size;) {
            if (stop.stop_requested()) return false;
            if (sourceCurrent && !sourceCurrent()) {
                result.error = "the debugger target changed during the live scan";
                return true;
            }

            const uint64_t remaining = range.size - offset;
            const size_t owned = static_cast<size_t>((std::min<uint64_t>)(
                remaining, static_cast<uint64_t>(chunkBytes)));
            const size_t lookahead = static_cast<size_t>((std::min<uint64_t>)(
                lookaheadMax, remaining - owned));
            const size_t wanted = owned + lookahead;
            buffer.resize(wanted);

            size_t got = reader(range.base + offset, buffer.data(), wanted);
            if (got > wanted) got = wanted;
            if (stop.stop_requested()) return false;
            if (sourceCurrent && !sourceCurrent()) {
                result.error = "the debugger target changed during the live scan";
                return true;
            }

            result.attemptedBytes = result.attemptedBytes > UINT64_MAX - owned
                ? UINT64_MAX : result.attemptedBytes + owned;
            const size_t ownedRead = (std::min)(got, owned);
            result.scannedBytes = result.scannedBytes > UINT64_MAX - ownedRead
                ? UINT64_MAX : result.scannedBytes + ownedRead;
            if (!got) ++result.unreadableChunks;
            else if (got < wanted) ++result.partialChunks;

            if (got >= pattern.size()) {
                size_t localLimit = 0;
                if (hitCap) {
                    localLimit = result.results.size() >= hitCap
                        ? 1 : hitCap - result.results.size() + 1;
                }
                const auto hits = FindAllMaskedAccepted(
                    buffer.data(), got, pattern, localLimit,
                    [owned](size_t local) { return local < owned; });
                for (const size_t local : hits) {
                    result.results.push_back({
                        range.base + offset + local,
                        std::string(patternText), range.source, true });
                    if (hitCap && result.results.size() > hitCap) {
                        result.results.resize(hitCap);
                        result.truncated = true;
                        if (progress)
                            progress(result.attemptedBytes, result.scopeBytes);
                        return true;
                    }
                }
            }

            offset += owned;
            if (progress) progress(result.attemptedBytes, result.scopeBytes);
        }
    }
    return true;
}

std::string SignatureScanService::formatLiveCoverage(const WorkerResult& result,
                                              bool& partial) {
    const bool missingReadBytes = result.scannedBytes < result.attemptedBytes;
    const bool unattemptedBytes = result.attemptedBytes < result.scopeBytes;
    partial = result.truncated || !result.memoryMapComplete ||
              result.partialChunks != 0 || result.unreadableChunks != 0 ||
              missingReadBytes || unattemptedBytes;

    std::string status = "LIVE coverage: " + formatScanBytes(result.scannedBytes) +
        " read from " + formatScanBytes(result.scopeBytes) +
        " enumerated readable committed memory";
    if (!partial) return status + "; complete.";

    status += "; partial";
    if (result.truncated)
        status += " (4,096-match cap reached; remaining memory may contain more matches)";
    if (unattemptedBytes && !result.truncated)
        status += "; not all enumerated memory was attempted";
    if (result.partialChunks) {
        status += "; " + std::to_string(result.partialChunks) + " short read";
        if (result.partialChunks != 1) status += 's';
    }
    if (result.unreadableChunks) {
        status += "; " + std::to_string(result.unreadableChunks) +
            " unreadable chunk";
        if (result.unreadableChunks != 1) status += 's';
    }
    if (missingReadBytes) {
        status += "; " + formatScanBytes(result.attemptedBytes - result.scannedBytes) +
            " of attempted memory was not returned";
    }
    if (!result.memoryMapComplete) {
        status += "; memory map incomplete";
        if (!result.memoryMapWarning.empty())
            status += ": " + result.memoryMapWarning;
    }
    status += '.';
    return status;
}

SignatureScanService::WorkerResult SignatureScanService::execute(
    Request input, const std::shared_ptr<State>& state) {
    auto result = state->fallback;
    const auto stop = state->stop.get_token();
    const auto& spec = input.image;
    const auto& reader = input.reader;
    const auto& pattern = input.pattern;
    const auto& patternText = input.patternText;
    const auto& patterns = input.patterns;
    if (stop.stop_requested()) return result;
    switch (input.kind) {
    case WorkerKind::LiveScan: {
        if (!reader.sessionCurrent || !reader.collect || !reader.read || !reader.sessionCurrent(input.target)) {
            result.error = "the debugger target changed before the live scan started";
            break;
        }
        auto map = reader.collect(input.target);
        if (stop.stop_requested()) return result;
        if (!reader.sessionCurrent(input.target)) {
            result.error = "the debugger target changed while memory regions were collected";
            break;
        }
        result.memoryMapComplete = map.complete;
        result.memoryMapWarning = std::move(map.warning);
        scanLivePatternRanges(map.ranges, pattern, patternText,
            [&](uint64_t address,void* output,size_t size) {
                return reader.read(input.target,RuntimeVA{address},{static_cast<uint8_t*>(output),size});
            }, [&] { return reader.sessionCurrent(input.target); },
            [state](uint64_t done,uint64_t total) {
                state->total.store(std::max<uint64_t>(1,total),std::memory_order_release);
                state->done.store(done,std::memory_order_release);
            }, stop,result,kResultCap,1u<<20);
        break;
    }
    case WorkerKind::StaticScan: {
        BinaryFile mapped;
        const BinaryFile* captured = nullptr;
        auto progress = [state](uint64_t done, uint64_t total) {
            state->total.store(std::max<uint64_t>(1, total), std::memory_order_release);
            state->done.store(done, std::memory_order_release);
        };
        if (loadWorkerImage(spec, reader, mapped, captured, stop, progress, result.error, result.moduleValidationUnavailable)) {
            const BinaryFile& binary = *captured;
            state->done.store(0, std::memory_order_release);
            state->total.store(std::max<uint64_t>(1, binary.bytes().size()),
                               std::memory_order_release);
            bool limitReached = false;
            scanMaskedChunks(binary.bytes(), pattern, kResultCap + 1, stop,
                progress,
                [&](size_t offset) {
                    uint64_t address = 0;
                    const bool hasVA = binary.offsetToVA(offset, address);
                    result.results.push_back({ address, patternText,
                        binary.path(), false, offset, true, hasVA });
                    return !stop.stop_requested() &&
                           result.results.size() <= kResultCap;
                }, limitReached);
            if (stop.stop_requested()) return result;
            result.truncated = result.results.size() > kResultCap || limitReached;
            if (result.results.size() > kResultCap)
                result.results.resize(kResultCap);
            result.scannedBytes = state->done.load(std::memory_order_acquire);
        }

        break;
    }
    case WorkerKind::Health: {
        BinaryFile mapped;
        const BinaryFile* captured = nullptr;
        auto loadProgress = [state](uint64_t done, uint64_t total) {
            state->total.store(std::max<uint64_t>(1, total), std::memory_order_release);
            state->done.store(done, std::memory_order_release);
        };
        if (loadWorkerImage(spec, reader, mapped, captured, stop, loadProgress, result.error, result.moduleValidationUnavailable)) {
            const BinaryFile& binary = *captured;
            const uint64_t bytesPerPattern = binary.bytes().size();
            state->done.store(0, std::memory_order_release);
            state->total.store(std::max<uint64_t>(1,
                saturatingMultiply(bytesPerPattern, patterns.size())),
                std::memory_order_release);
            result.health.reserve(patterns.size());
            uint64_t completedBase = 0;
            for (const std::string& text : patterns) {
                if (stop.stop_requested()) return result;
                SigPattern pattern;
                HealthResult health;
                if (!parsePattern(text, pattern)) {
                    health.count = -1;
                    health.health = "malformed";
                } else {
                    size_t count = 0;
                    bool limitReached = false;
                    scanMaskedChunks(binary.bytes(), pattern,
                        kHealthCountCap + 1, stop,
                        [state, completedBase](uint64_t done, uint64_t) {
                            state->done.store(completedBase + done,
                                              std::memory_order_release);
                        },
                        [&](size_t) {
                            ++count;
                            return !stop.stop_requested();
                        }, limitReached);
                    if (stop.stop_requested()) return result;
                    health.capped = count > kHealthCountCap || limitReached;
                    health.count = (int)std::min(count, kHealthCountCap);
                    health.health = healthFromCount(health.count);
                }
                result.health.push_back(std::move(health));
                completedBase = std::min<uint64_t>(
                    std::numeric_limits<uint64_t>::max(),
                    completedBase + bytesPerPattern);
                state->done.store(completedBase, std::memory_order_release);
            }
        }

        break;
    }
    case WorkerKind::Functions: {
        BinaryFile mapped;
        const BinaryFile* captured = nullptr;
        auto loadProgress = [](uint64_t, uint64_t) {};
        if (loadWorkerImage(spec, reader, mapped, captured, stop, loadProgress, result.error, result.moduleValidationUnavailable)) {
            const BinaryFile& binary = *captured;
            state->done.store(1, std::memory_order_release);
            std::unique_ptr<IDisassembler> disassembler = reader.decoder ? reader.decoder(spec.decoder) : nullptr;
            if (!disassembler) {
                result.error = "the function-analysis decoder could not be created";
            } else if (!disassembler->ready()) {
                result.error = "the function-analysis decoder is unavailable";
                if (!disassembler->errorMessage().empty())
                    result.error += ": " + std::string(disassembler->errorMessage());
            } else {
                state->done.store(2, std::memory_order_release);
                FunctionAnalyzer analyzer;
                const auto cancelled = [&] { return stop.stop_requested(); };
                auto discovered = analyzer.analyze(
                    binary, *disassembler, spec.decoder.arch,
                    50000, 4000, cancelled);
                if (stop.stop_requested()) return result;
                result.functions.reserve(discovered.size());
                for (const DiscoveredFunction& function : discovered) {
                    const bool complete = !function.ownershipTruncated && function.chunks.size() == 1 &&
                        function.chunks.front().address == function.address &&
                        function.chunks.front().size == function.size;
                    result.functions.push_back(
                        { function.address, function.name, function.size, complete });
                }
                result.summary = analyzer.lastSummary();
                result.truncated = result.summary.find("truncated") != std::string::npos;
                state->done.store(3, std::memory_order_release);
            }
        }

        break;
    }
    case WorkerKind::LibraryCapture: {
        if (spec.mapped || !spec.snapshot) {
            result.error = "Learning requires an owned disk-backed FILE image.";
            break;
        }
        BinaryFile mapped;
        const BinaryFile* captured = nullptr;
        const auto progress = [](uint64_t, uint64_t) {};
        if (loadWorkerImage(spec, reader, mapped, captured, stop, progress, result.error, result.moduleValidationUnavailable)) {
            const auto& binary = *captured;
            if (!librarySourceCurrent(binary, stop, result.error)) break;
            const uint64_t address = input.codeAddress;
            const uint32_t size = input.codeSize;
            size_t available = 0;
            const uint8_t* bytes = binary.ptrFromVA(address, available);
            bool executable = false;
            for (const auto& section : binary.sections()) {
                if (!section.executable || section.virtualAddress > UINT64_MAX - binary.imageBase()) continue;
                const uint64_t base = binary.imageBase() + section.virtualAddress;
                const uint64_t backed = std::min(section.rawSize, section.virtualSize);
                if (address >= base && address - base < backed && size <= backed - (address - base)) {
                    executable = true;
                    break;
                }
            }
            auto decoder = reader.decoder ? reader.decoder(spec.decoder) : nullptr;
            if (!size || size > LibraryCodeMaxBodyBytes || !bytes || available < size || !executable) {
                result.error = "Learning requires one fully FILE-backed executable function of at most 4096 bytes.";
            } else if (!decoder || !decoder->ready()) {
                result.error = "The captured FILE decoder is unavailable.";
            } else {
                std::vector<Instruction> instructions;
                size_t offset = 0;
                while (offset < size && !stop.stop_requested()) {
                    Instruction instruction;
                    if (!decoder->decodeOne(bytes + offset, size - offset, address + offset, instruction) ||
                        !instruction.length || instruction.length > size - offset) break;
                    offset += instruction.length;
                    instructions.push_back(std::move(instruction));
                }
                if (stop.stop_requested()) return result;
                if (ValidateLibraryCodeCapture(spec.decoder.arch, address, size, instructions, result.error)) {
                    input.codeSignature.bytes.assign(bytes, bytes + size);
                    result.error = ValidateLibraryCodeSignature(input.codeSignature);
                    if (result.error.empty()) result.learnedCode = std::move(input.codeSignature);
                }
            }
        }
        state->done.store(1, std::memory_order_release);
        break;
    }
    case WorkerKind::None: result.failure = WorkerResult::Failure::Invalid; break;
    }
    return result;
}
bool SignatureScanService::inputFits(const Request& input) const noexcept {
    // Two retained request slots at most. Charge real vector/string capacities,
    // including empty-but-reserved containers. Snapshot byte storage is a
    // separate cap; the immutable loader model is shared, never copied here.
    size_t charged=0;
    const auto add=[&](size_t count,size_t unit=1) {
        if (count>(limits_.requestMetadataBytes-charged)/unit) return false;
        charged+=count*unit; return true;
    };
    if (!add(sizeof(Request)+sizeof(State)) || !add(input.pattern.bytes.capacity()) ||
        !add(input.pattern.mask.capacity()/8+(input.pattern.mask.capacity()%8!=0)) ||
        !add(input.patternText.capacity()) || !add(1) ||
        !add(input.image.label.capacity()) || !add(1) ||
        !add(input.patterns.capacity(),sizeof(std::string)) ||
        !add(input.image.patches.capacity(),sizeof(PjPatch))) return false;
    const auto& code = input.codeSignature;
    if (!add(code.functionName.capacity()) || !add(code.library.capacity()) ||
        !add(code.variant.capacity()) || !add(code.abi.capacity()) ||
        !add(code.provenance.capacity()) || !add(code.sourceHash.capacity()) ||
        !add(code.bytes.capacity()) || !add(code.mask.capacity())) return false;
    for (const auto& text:input.patterns) if(!add(text.capacity())||!add(1))return false;
    for (const auto& patch:input.image.patches)
        if(!add(patch.orig.capacity())||!add(patch.bytes.capacity()))return false;
    return input.image.snapshot
        ? input.image.snapshot->bytes().capacity()<=limits_.snapshotBytes
        : input.image.mappedSize<=limits_.snapshotBytes;
}
bool SignatureScanService::submit(Request input) noexcept {
    admission_=Admission::Invalid;
    try {
        static_assert(std::is_nothrow_move_constructible_v<Request>);
        static_assert(std::is_nothrow_move_constructible_v<WorkerResult>);
        if (!input.request || input.kind<WorkerKind::StaticScan || input.kind>WorkerKind::LibraryCapture) return false;
        if (input.kind == WorkerKind::LibraryCapture &&
            (!input.codeSize || input.codeSize > LibraryCodeMaxBodyBytes || input.image.mapped ||
             input.codeSignature.arch != input.image.decoder.arch)) return false;
        if (input.patternText.size()>32767 || input.patterns.size()>1024) return false;
        size_t patternBytes=0;
        for (const auto& text : input.patterns) {
            if (text.size()>32767 || patternBytes>4u*1024u*1024u-text.size()) return false;
            patternBytes+=text.size();
        }
        if (input.pattern.size()>32767 || input.pattern.mask.size()!=input.pattern.size()) return false;
        if (!inputFits(input)) { admission_=Admission::Budget; return false; }
        auto state=std::make_shared<State>();
        auto& owner=state->fallback;
        owner.request=input.request; owner.kind=input.kind;
        owner.owner=input.image.owner; owner.decoder=input.image.decoder;
        owner.mappedOwner=input.image.mappedOwner;
        owner.livePid=input.target.pid; owner.liveGeneration=input.target.sessionGeneration;
        uint64_t total=input.kind==WorkerKind::Functions ? 3 : input.image.mappedSize;
        if (input.kind == WorkerKind::LibraryCapture) total = 1;
        if (input.kind==WorkerKind::Health) total=saturatingMultiply(total,input.patterns.size());
        state->total.store(std::max<uint64_t>(1,total));
        Prepared next{std::move(input),state};
        // All fallible admission preparation precedes cancellation of old work.
        cancel();
        current_=owner.request; displayed_=state;
        if (task_.valid()) pending_.emplace(std::move(next));
        else start(std::move(next));
        admission_=Admission::Accepted; return true;
    } catch (...) { admission_=Admission::Unavailable; return false; }
}
void SignatureScanService::start(Prepared next) noexcept {
    active_=next.state;
    try {
        if (task_.start([input=std::move(next.input),state=next.state]() mutable {
            return execute(std::move(input),state);
        })) return;
    } catch (...) {}
    // No formatting/allocation is required to make launch failure observable.
    auto failed=std::move(active_->fallback);
    failed.failure=WorkerResult::Failure::Launch;
    terminal_.emplace(std::move(failed)); active_.reset();
}
std::optional<SignatureScanService::WorkerResult> SignatureScanService::poll() noexcept {
    std::optional<WorkerResult> result;
    if (task_.ready()) {
        const bool publish=active_==displayed_ && current_!=0;
        try { result.emplace(task_.get()); }
        catch (...) {
            result.emplace(std::move(active_->fallback));
            result->failure=WorkerResult::Failure::Exception;
        }
        active_.reset();
        if (!publish || !result || result->request!=current_) result.reset();
        if (pending_) {
            auto next=std::move(*pending_); pending_.reset(); start(std::move(next));
        }
    }
    if (terminal_) { result=std::move(terminal_); terminal_.reset(); }
    if (result && result->request!=current_) result.reset();
    return result;
}
void SignatureScanService::cancel() noexcept {
    current_=0;
    if (active_) active_->stop.request_stop();
    pending_.reset(); terminal_.reset(); displayed_.reset();
}
void SignatureScanService::close() {
    cancel(); task_.join();
    if (task_.valid()) { try { (void)task_.get(); } catch (...) {} }
    active_.reset();
}
std::pair<uint64_t,uint64_t> SignatureScanService::progress() const noexcept {
    return displayed_ ? std::pair{displayed_->done.load(std::memory_order_acquire),
                                  displayed_->total.load(std::memory_order_acquire)}
                      : std::pair<uint64_t,uint64_t>{0,1};
}
} // namespace ds
