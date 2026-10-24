#pragma once
#include "DocumentNavigation.h"
#include "OwnedModuleRead.h"
#include "OwnedTask.h"
#include "../Disasm/IDisassembler.h"
#include <array>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>

namespace ds {
struct LiveExportScope {
    DocumentId document;
    uint64_t imageGeneration = 0, imageRevision = 0, memoryRevision = 0;
    DecoderConfig decoder;
    DebugTargetIdentity target;
    bool valid() const noexcept { return bool(document) && imageGeneration && target.valid() && memoryRevision; }
    bool operator==(const LiveExportScope& other) const noexcept {
        return document==other.document && imageGeneration==other.imageGeneration &&
            imageRevision==other.imageRevision && memoryRevision==other.memoryRevision &&
            decoder==other.decoder && target.pid==other.target.pid &&
            target.sessionGeneration==other.target.sessionGeneration;
    }
};
struct LiveExportRequest {
    LiveExportScope scope;
    OwnedModuleReadIdentity module;
    std::string moduleName;
    uint64_t request = 0;
    bool valid() const noexcept {
        return scope.valid() && module.valid() && module.size &&
            DebugTargetIdentityMatches(scope.target, module.target) && moduleName.size() <= 4096;
    }
};
inline bool SameLiveExportSource(const LiveExportRequest& a, const LiveExportRequest& b) noexcept {
    return a.scope == b.scope && OwnedModuleReadMatches(a.module, b.module) && a.moduleName == b.moduleName;
}
enum class LiveExportStatus : uint8_t {
    Missing, Queued, Reading, Complete, Empty, Partial, Unavailable, Invalid,
    Retired, Cancelled, Budget, Failed, Busy
};
const char* LiveExportStatusText(LiveExportStatus) noexcept;
struct LiveExportEntry {
    RuntimeVA address;
    std::string rawName;
    std::string name;   // qualified demangled display; prepared on the worker
    std::string lower;
    bool completeName = true;
};
struct LiveExportCatalog {
    LiveExportRequest owner;
    LiveExportStatus status = LiveExportStatus::Invalid;
    std::vector<LiveExportEntry> entries;
    size_t retainedBytes = 0, readAttempts = 0;
    uint64_t attemptedBytes = 0, observedBytes = 0;
    size_t unavailableNames = 0, incompleteNames = 0, invalidRows = 0;
    std::array<char, 160> diagnostic{};
};
struct LiveExportLimits {
    size_t pageSlots = 64, readAttempts = 8192;
    uint64_t readBytes = 32u * 1024u * 1024u;
    size_t namedEntries = 100000, functionEntries = 200000;
    size_t catalogBytes = 64u * 1024u * 1024u;
    size_t cacheSlots = 64, cacheBytes = 64u * 1024u * 1024u, queuedRequests = 16;
};
struct LiveExportReader {
    std::function<bool(const OwnedModuleReadIdentity&)> current;
    std::function<size_t(DebugTargetIdentity, RuntimeVA, std::span<uint8_t>)> read;
};
// Synchronous pure worker boundary; no UI/native globals. Callback and allocation
// exceptions are propagated to the owned task, never mistaken for empty exports.
std::shared_ptr<const LiveExportCatalog> ReadLiveExportCatalog(
    LiveExportRequest request, const LiveExportReader&, std::stop_token,
    LiveExportLimits limits = {});

struct LiveExportObservation {
    LiveExportStatus status = LiveExportStatus::Missing;
    std::shared_ptr<const LiveExportCatalog> catalog;
    uint64_t request = 0;
};
// Owner-thread scheduling and publication. A retained immutable catalog counts
// against the service budget while any consumer holds it, even after retirement.
// Cancellation never joins. Poll joins only a completed task; destruction closes.
class LiveExportService {
public:
    explicit LiveExportService(LiveExportLimits limits = {});
    ~LiveExportService();
    LiveExportService(const LiveExportService&) = delete;
    LiveExportService& operator=(const LiveExportService&) = delete;
    void bind(const LiveExportScope&) noexcept;
    LiveExportObservation request(LiveExportRequest, const LiveExportReader&);
    LiveExportObservation find(const LiveExportRequest&) noexcept;
    bool owns(const LiveExportRequest&) const noexcept;
    void poll(const std::function<bool(const LiveExportRequest&)>& stillCurrent) noexcept;
    void retry(const LiveExportRequest&) noexcept;
    void retire() noexcept;
    void close(); // explicit owner close; ordinary retirement never waits
    uint64_t revision() const noexcept { return revision_; }
    bool boundTo(const LiveExportScope& scope) const noexcept { return scope_ == scope; }
    bool working() const noexcept { return task_.valid() || queueSize_; }
    size_t retainedBytes() const noexcept;
    uint64_t failedWorkers() const noexcept { return failedWorkers_; }
private:
    struct Slot {
        std::optional<LiveExportRequest> owner;
        LiveExportStatus status = LiveExportStatus::Missing;
        std::shared_ptr<const LiveExportCatalog> catalog;
        uint64_t used = 0;
        bool retired = false;
    };
    struct Job { LiveExportRequest request; LiveExportReader reader; };
    void sweep() noexcept;
    void startNext() noexcept;
    Slot* slot(const LiveExportRequest&) noexcept;
    LiveExportLimits limits_;
    LiveExportScope scope_;
    std::array<Slot, 64> cache_;
    std::array<std::optional<Job>, 16> queue_;
    size_t queueSize_ = 0;
    uint64_t nextRequest_ = 0, revision_ = 0, use_ = 0;
    uint64_t failedWorkers_ = 0; // includes exceptional completion during explicit close
    std::optional<LiveExportRequest> active_;
    std::stop_source cancellation_;
    detail::OwnedTask<std::shared_ptr<const LiveExportCatalog>> task_;
};
} // namespace ds
