#pragma once
#include "BinaryFile.h"
#include "DebuggerCommand.h"
#include "DebuggerThreadCommands.h"
#include "DocumentNavigation.h"
#include "OwnedModuleRead.h"
#include "OwnedTask.h"
#include "PeUnpack.h"
#include "RegisterState.h"
#include "UnpackEngine.h"
#include "../Disasm/IDisassembler.h"
#include <array>
#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <span>

namespace ds {
struct AdaptiveUnpackTestAccess;

struct UnpackSourceIdentity {
    DocumentId document;
    uint64_t imageGeneration = 0, imageRevision = 0, request = 0;
    DecoderConfig decoder;
    OwnedModuleReadIdentity module;
    bool valid() const noexcept { return bool(document) && imageGeneration && request && module.valid(); }
};
bool UnpackSourceMatches(const UnpackSourceIdentity&, const UnpackSourceIdentity&) noexcept;

// Lengths, rather than exclusive ends, preserve the final address and VA zero.
struct UnpackMemoryRange {
    RuntimeVA base{};
    uint64_t size = 0;
    bool valid() const noexcept { return size && size - 1 <= UINT64_MAX - base.value(); }
    bool contains(RuntimeVA at) const noexcept { return valid() && at >= base && at.value() - base.value() < size; }
    bool operator==(const UnpackMemoryRange&) const = default;
};
struct UnpackMemoryRegion {
    UnpackMemoryRange range;
    RuntimeVA allocationBase{};
    bool allocationBaseKnown = false;
    uint32_t protect = 0, state = 0, type = 0;
    bool readable = false, executable = false, privateMemory = false, imageBacked = false;
    bool operator==(const UnpackMemoryRegion&) const = default;
};
struct UnpackMemoryMap {
    std::vector<UnpackMemoryRegion> regions;
    bool current = false, complete = false, limited = false;
};
struct UnpackModule {
    OwnedModuleReadIdentity identity;
    std::string name;
};
struct UnpackThreadSample {
    DebugThreadIdentity thread;
    Registers registers;
    bool valid = false, suspensionRetained = false;
};
struct UnpackThreadSamples {
    std::array<UnpackThreadSample, 32> rows{};
    size_t count = 0;
    bool current = false, is32 = false, limited = false;
};

// Query/read/sampling callbacks execute only on the worker. Exact module/pause
// predicates also guard owner-thread publication and must remain bounded. The
// borrowed native owner outlives the service; close joins before destroying it.
struct UnpackNativeReader {
    std::function<bool(const OwnedModuleReadIdentity&)> moduleCurrent;
    std::function<bool(DebugPauseIdentity)> pauseCurrent;
    std::function<UnpackMemoryMap(DebugTargetIdentity)> query;
    std::function<size_t(DebugTargetIdentity, RuntimeVA, std::span<uint8_t>, bool masked)> read;
    std::function<UnpackThreadSamples(DebugTargetIdentity)> samples;
};
struct UnpackLimits {
    uint64_t probeBytes = 64ull << 20, captureBytes = 512ull << 20;
    // Shared across live results, ready completions and externally pinned data.
    size_t metadataBytes = 256ull << 20, retainedImageBytes = 1536ull << 20;
    // RebuildMappedPe's capture/work/relocation/output peak is separately bounded.
    size_t rebuildWorkspaceBytes = 2048ull << 20;
    size_t regions = 100000, modules = 2048, readAttempts = 131072;
    size_t exports = 1000000, exportReadAttempts = 262144;
    size_t importScanBytes = 32ull << 20, imports = 16384;
    // Forwarded-export aliases retained for IAT run grouping, and bounded reads
    // used to follow simple API-redirection stubs in private executable memory.
    size_t forwarders = 65536, stubReads = 8192;
};
enum class UnpackWorkStatus : uint8_t {
    Ready, Partial, NoBytes, NoContext, Retired, Cancelled, InvalidRequest, Overloaded, Failed
};
const char* UnpackWorkStatusText(UnpackWorkStatus) noexcept;

struct UnpackObservedInterval { size_t offset = 0, size = 0; };
struct UnpackStorageLedger;
class UnpackStorageCharge {
public:
    UnpackStorageCharge() = default;
    ~UnpackStorageCharge();
    UnpackStorageCharge(const UnpackStorageCharge&) = delete;
    UnpackStorageCharge& operator=(const UnpackStorageCharge&) = delete;
    bool reserve(std::shared_ptr<UnpackStorageLedger>, size_t image, size_t metadata) noexcept;
    bool chargedTo(const std::shared_ptr<UnpackStorageLedger>& ledger) const noexcept { return ledger_ == ledger; }
private:
    std::shared_ptr<UnpackStorageLedger> ledger_;
    size_t image_ = 0, metadata_ = 0;
};

struct UnpackFileSection { uint64_t rva = 0, virtualSize = 0, rawSize = 0; uint32_t characteristics = 0; };
class UnpackFileMetadata {
public:
    const std::string& path() const noexcept { return path_; }
    uint64_t imageBase() const noexcept { return base_; }
    uint64_t imageRevision() const noexcept { return revision_; }
    MachineArch machine() const noexcept { return machine_; }
    bool is64Bit() const noexcept { return is64_; }
    std::span<const UnpackFileSection> sections() const noexcept { return sections_; }
    std::span<const uint64_t> knownIatRvas() const noexcept { return iatRvas_; }
private:
    UnpackFileMetadata() = default;
    UnpackStorageCharge charge_;
    std::string path_;
    uint64_t base_ = 0, revision_ = 0;
    MachineArch machine_ = MachineArch::Unknown;
    bool is64_ = false;
    std::vector<UnpackFileSection> sections_;
    std::vector<uint64_t> iatRvas_;
    friend class AdaptiveUnpackService;
};
struct UnpackSparseCapture {
    UnpackStorageCharge charge;
    UnpackMemoryRange range;
    std::vector<uint8_t> bytes, validPages, executablePages;
    std::vector<UnpackObservedInterval> observed; // disjoint, sorted union
    std::vector<UnpackMemoryRegion> regions;
    size_t observedBytes = 0, readAttempts = 0, failedReads = 0;
    bool mapComplete = false, mappingConsistent = false;
    UnpackWorkStatus status = UnpackWorkStatus::InvalidRequest;
    bool covers(size_t offset, size_t size) const noexcept;
};

struct UnpackCapturedSource {
    UnpackSourceIdentity identity;
    std::shared_ptr<const UnpackFileMetadata> file;
    std::string path;
    UnpackStrategy strategy = UnpackStrategy::Hybrid;
    UnpackMemoryRange imageRange;
    bool is32 = false;
};
struct UnpackObservationResult {
    UnpackStorageCharge charge;
    std::shared_ptr<const UnpackCapturedSource> source;
    std::shared_ptr<const UnpackSparseCapture> capture;
    UnpackReport report;
    std::string reportText;
    std::vector<uint8_t> writtenPages;
    uint64_t previousRip = 0, initialRsp = 0;
    bool hasPreviousRip = false, initialized = false;
    size_t sampledThreads = 0, invalidThreads = 0;
    bool threadLimitReached = false, suspensionRetained = false;
    UnpackWorkStatus status = UnpackWorkStatus::InvalidRequest;
};
struct UnpackArtifact {
    UnpackStorageCharge charge;
    std::shared_ptr<const UnpackCapturedSource> source;
    std::shared_ptr<const UnpackSparseCapture> capture;
    PeUnpackResult rebuilt;
    std::string report;
    bool importCoverageComplete = false;
    UnpackWorkStatus status = UnpackWorkStatus::InvalidRequest;
};
struct UnpackCaptureRequest {
    UnpackSourceIdentity source;
    UnpackMemoryRange range;
    DebugPauseIdentity pause; // required for final capture, absent for observations
    bool externalAllocation = false;
    RuntimeVA selectedOep{};
};

// Pure, synchronous provider seams. Zero-filled backing is never read as evidence
// unless the interval union says those exact bytes were observed.
std::shared_ptr<const UnpackSparseCapture> CaptureUnpackMemory(
    const UnpackCaptureRequest&, const UnpackNativeReader&, const UnpackLimits&,
    const std::shared_ptr<UnpackStorageLedger>&, const std::atomic_bool& cancelled);
std::shared_ptr<UnpackStorageLedger> MakeUnpackStorageLedger(const UnpackLimits&);
size_t UnpackRetainedImageBytes(const std::shared_ptr<UnpackStorageLedger>&) noexcept;
size_t UnpackRetainedMetadataBytes(const std::shared_ptr<UnpackStorageLedger>&) noexcept;

struct UnpackImportRecovery {
    std::shared_ptr<UnpackStorageCharge> charge;
    std::vector<PeUnpackImport> imports;
    bool complete = true, retired = false, overloaded = false;
    size_t readAttempts = 0, unknownNames = 0, rejectedOrdinals = 0;
    // Forwarded exports resolved to a direct export address (e.g.
    // KERNEL32!HeapAlloc -> NTDLL!RtlAllocateHeap). An IAT slot holding that
    // address may then be attributed to the forwarding module so one original
    // descriptor run is not split. API-set targets resolve only through a
    // unique direct export of the same name among the captured modules.
    size_t forwarderAliases = 0, apiSetAliases = 0, unresolvedForwarders = 0;
    // Slots that held a pointer to a recognized jmp/push-ret/mov-jmp stub in
    // private executable memory outside every module, followed to an export.
    size_t redirectedSlots = 0, stubReads = 0;
    bool stubBudgetExhausted = false, stubMapUnavailable = false;
};
UnpackImportRecovery RecoverUnpackImports(const UnpackCapturedSource&,
    const UnpackSparseCapture&, std::span<const UnpackModule>, bool originalLayout,
    DebugPauseIdentity, const UnpackNativeReader&, const UnpackLimits&,
    const std::shared_ptr<UnpackStorageLedger>&, const std::atomic_bool& cancelled);

// One job, including a ready unconsumed result. Retirement never replaces or
// joins an unfinished task. Explicit new observation waits for retired work to
// become ready; destruction joins before the native provider can disappear.
class AdaptiveUnpackService {
public:
    explicit AdaptiveUnpackService(UnpackLimits limits = {});
    ~AdaptiveUnpackService();
    // Capture only the FILE fields used by unpacking on its serialized owner.
    // No worker retains mutable BinaryFile metadata or unrelated image bytes.
    std::shared_ptr<const UnpackFileMetadata> captureFile(const BinaryFile&);
    bool begin(std::shared_ptr<const UnpackCapturedSource>, UnpackNativeReader);
    bool observe(uint64_t timestampMs, bool runFreeStop);
    bool rebuild(DebugPauseIdentity, RuntimeVA oep, bool hasOep,
                 std::vector<UnpackModule> capturedModules, uint64_t timestampMs);
    void retire() noexcept;
    void close();
    void pump(const UnpackSourceIdentity* current);
    bool busy() const noexcept { return task_.valid(); }
    bool active() const noexcept { return bool(session_) && !retired_; }
    UnpackWorkStatus status() const noexcept { return status_; }
    const char* diagnostic() const noexcept { return UnpackWorkStatusText(status_); }
    std::shared_ptr<const UnpackObservationResult> observation() const noexcept { return observation_; }
    std::shared_ptr<const UnpackArtifact> artifact() const noexcept { return artifact_; }
    std::shared_ptr<const UnpackCapturedSource> source() const noexcept;
private:
    struct Session;
    struct Completion {
        uint64_t generation = 0;
        DebugPauseIdentity rebuildPause{};
        UnpackWorkStatus status = UnpackWorkStatus::Failed;
        std::shared_ptr<const UnpackObservationResult> observation;
        std::shared_ptr<const UnpackArtifact> artifact;
    };
    UnpackLimits limits_;
    std::shared_ptr<UnpackStorageLedger> ledger_;
    std::shared_ptr<Session> session_;
    std::shared_ptr<std::atomic_bool> cancel_;
    detail::OwnedTask<Completion> task_;
    std::shared_ptr<const UnpackObservationResult> observation_;
    std::shared_ptr<const UnpackArtifact> artifact_;
    uint64_t generation_ = 1;
    bool retired_ = false;
    UnpackWorkStatus status_ = UnpackWorkStatus::Ready;
    friend struct AdaptiveUnpackTestAccess;
};
} // namespace ds
