#pragma once
#include "BinaryFile.h"
#include "DocumentResultIdentity.h"
#include "OwnedModuleRead.h"
#include "OwnedTask.h"
#include "Project.h"
#include "SigMatch.h"
#include "LibraryCodeDatabase.h"
#include <functional>
#include <stop_token>
#include <string_view>

namespace ds {
class Debugger;
// Internal worker owner. All methods except callbacks execute on the submitting
// owner thread. Callbacks own their captures; borrowed native readers outlive close.
class SignatureScanService {
    friend struct SignatureScanTestAccess;
    friend struct SignatureUiFixtureAccess;
public:
    enum class WorkerKind : uint8_t { None, StaticScan, LiveScan, Health, Functions, LibraryCapture };
    struct Result   {
        uint64_t address;
        std::string sig;
        std::string module;
        bool live = false; // result ownership is immutable; the toolbar may change later
        uint64_t fileOffset = 0;
        bool hasFileOffset = false;
        bool hasVA = true;
    };
    struct Function { uint64_t address; std::string name; uint32_t size; bool completeBody = false; };

    struct HealthResult {
        int count = -1;
        std::string health;
        bool capped = false;
    };

    struct WorkerResult {
        uint64_t request = 0;
        WorkerKind kind = WorkerKind::None;
        DocumentResultIdentity owner;
        DecoderConfig decoder;
        std::optional<OwnedModuleReadIdentity> mappedOwner;
        uint32_t livePid = 0;
        uint64_t liveGeneration = 0;
        std::vector<Result> results;
        std::vector<HealthResult> health;
        std::vector<Function> functions;
        std::optional<LibraryCodeSignature> learnedCode;
        std::string summary;
        std::string error;
        enum class Failure { None, Launch, Exception, Invalid };
        Failure failure = Failure::None;
        bool moduleValidationUnavailable = false;
        bool truncated = false;
        bool memoryMapComplete = true;
        std::string memoryMapWarning;
        uint64_t scopeBytes = 0;
        uint64_t attemptedBytes = 0;
        uint64_t scannedBytes = 0;
        size_t partialChunks = 0;
        size_t unreadableChunks = 0;
    };

    struct LivePatternRange {
        uint64_t base = 0;
        uint64_t size = 0;
        std::string source;
    };
    using LivePatternReader =
        std::function<size_t(uint64_t address, void* output, size_t size)>;
    using LivePatternSourceCurrent = std::function<bool()>;
    using LivePatternProgress =
        std::function<void(uint64_t completed, uint64_t total)>;

    // Native-independent scan core used by the owned worker. Each bounded read owns a
    // non-overlap prefix and includes only enough lookahead for boundary starts.
    // False means cooperative cancellation; target/session failures are returned
    // as a publishable WorkerResult error.
    static bool scanLivePatternRanges(
        const std::vector<LivePatternRange>& ranges,
        const SigPattern& pattern, std::string_view patternText,
        const LivePatternReader& reader,
        const LivePatternSourceCurrent& sourceCurrent,
        const LivePatternProgress& progress, const std::stop_token& stop,
        WorkerResult& result, size_t hitCap, size_t chunkBytes);
    static std::string formatLiveCoverage(const WorkerResult& result,
                                          bool& partial);


    struct LiveMap {
        std::vector<LivePatternRange> ranges;
        bool complete = true;
        std::string warning;
    };
    struct Reader {
        std::function<bool(DebugTargetIdentity)> sessionCurrent;
        std::function<bool(const OwnedModuleReadIdentity&, bool*)> moduleCurrent;
        std::function<size_t(DebugTargetIdentity, RuntimeVA, std::span<uint8_t>)> read;
        std::function<LiveMap(DebugTargetIdentity)> collect;
        std::function<std::unique_ptr<IDisassembler>(const DecoderConfig&)> decoder;
    };
    struct Image {
        DocumentResultIdentity owner;
        std::shared_ptr<const BinaryFile> snapshot;
        std::string label;
        bool mapped = false;
        uint64_t base = 0, mappedSize = 0;
        std::vector<PjPatch> patches; // mapped fresh-read overlay only
        DecoderConfig decoder;
        std::optional<OwnedModuleReadIdentity> mappedOwner;
    };
    struct Request {
        uint64_t request = 0;
        WorkerKind kind = WorkerKind::None;
        Image image;
        Reader reader;
        DebugTargetIdentity target;
        SigPattern pattern;
        std::string patternText;
        std::vector<std::string> patterns;
        LibraryCodeSignature codeSignature;
        uint64_t codeAddress = 0;
        uint32_t codeSize = 0;
    };
    struct Limits {
        size_t requestMetadataBytes = 64u*1024u*1024u;
        uint64_t snapshotBytes = BinaryLoadOptions::kDefaultMaxBytes;
    };
    enum class Admission { Accepted, Invalid, Budget, Unavailable };
    SignatureScanService() = default;
    explicit SignatureScanService(Limits limits) : limits_(limits) {}
    Admission admission() const noexcept { return admission_; }
    ~SignatureScanService() { close(); }
    bool submit(Request) noexcept; // refused preparation preserves current work
    std::optional<WorkerResult> poll() noexcept;
    void cancel() noexcept;        // retires publication; never joins
    void close();                 // reader owners must still be alive
    bool working() const noexcept { return task_.valid() || pending_.has_value(); }
    std::pair<uint64_t,uint64_t> progress() const noexcept;
private:
    struct State {
        std::stop_source stop;
        std::atomic<uint64_t> done{0}, total{1};
        WorkerResult fallback;
    };
    struct Prepared { Request input; std::shared_ptr<State> state; };
    static WorkerResult execute(Request, const std::shared_ptr<State>&);
    void start(Prepared) noexcept;
    bool inputFits(const Request&) const noexcept;
    Limits limits_;
    Admission admission_ = Admission::Invalid;
    uint64_t current_ = 0;
    std::shared_ptr<State> active_, displayed_;
    std::optional<Prepared> pending_;
    std::optional<WorkerResult> terminal_;
    detail::OwnedTask<WorkerResult> task_; // destroyed/joined before reader inputs
};

bool SignatureScanModuleCurrent(Debugger*, const OwnedModuleReadIdentity&, bool* unavailable = nullptr) noexcept;
SignatureScanService::Reader MakeSignatureScanReader(Debugger&);
} // namespace ds
