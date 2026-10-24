#pragma once
#include "ITab.h"
#include "../Core/DocumentResultIdentity.h"
#include "../Core/SignatureScanService.h"
#include "../Core/OwnedModuleRead.h"
#include "../Core/SignatureLibrary.h"
#include "../Core/LibraryCodeDatabase.h"
#include <atomic>
#include <functional>
#include <future>
#include "../Core/OwnedTask.h"
#include <optional>
#include <stop_token>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

// Signature scanner: define byte-pattern signatures, scan the loaded image,
// and review results, current-scan progress, signature health, and the
// all-functions list.
class SigScannerTab final : public ITab {
    friend struct SignatureUiFixtureAccess;
    friend struct AnalysisCaptureUiFixtureAccess;
public:
    const char* name() const override { return "Sig Scanner"; }
    void render(AppContext& ctx) override;

private:
    using WorkerKind = SignatureScanService::WorkerKind;
    void startWorker(SignatureScanService::Request);
    void stageWorkerResult();
    void reportWorkerFailure(const char*) noexcept;

    void scan(AppContext& ctx);
    void refreshHealth(AppContext& ctx);   // queue a rescore against a private image
    void analyzeFunctions(AppContext& ctx);
    void pollWorker(AppContext& ctx, const DocumentResultIdentity& currentIdentity,
                    const DbgSnapshot& snapshot);
    void cancelWorker(const char* status = "Scan cancelled.");
    static bool staticSourceCurrent(AppContext& ctx, const DocumentResultIdentity& owner,
        const DecoderConfig& decoder, const std::optional<OwnedModuleReadIdentity>& mapped,
        bool* validationUnavailable = nullptr);
    bool validateStaticSource(AppContext& ctx, const DocumentResultIdentity& owner,
        const DecoderConfig& decoder, const std::optional<OwnedModuleReadIdentity>& mapped);
    void retireMappedEvidence() noexcept;
    bool navigateResult(AppContext& ctx, size_t index, uint64_t publication);
    bool navigateFunction(AppContext& ctx, size_t index, uint64_t publication);
    SignatureLibrary librarySnapshot() const;
    void adoptLibrary(const SignatureLibrary& library);
    void pollLibrary(AppContext& ctx);
    void saveLibrary(SignatureLibrary candidate, std::string success);
    void importLibrary();
    void exportLibrary();
    void startLibraryImport(const std::filesystem::path& path);
    void startLibraryExport(const std::filesystem::path& path);
    void pollCodeDatabase(AppContext& ctx);
    void saveCodeDatabase(LibraryCodeDatabase candidate, std::string success);
    void importCodeDatabase();
    void exportCodeDatabase();
    void captureLibraryCode(AppContext& ctx);
    void renderCodeDatabase(AppContext& ctx);

    struct Sig : LibrarySignature {
        std::string health = "n/a";
        int count = -1;
        bool countCapped = false;
    };
    using Result = SignatureScanService::Result;
    using Function = SignatureScanService::Function;
    using HealthResult = SignatureScanService::HealthResult;
    using WorkerResult = SignatureScanService::WorkerResult;
    using LivePatternRange = SignatureScanService::LivePatternRange;
    using LivePatternReader = SignatureScanService::LivePatternReader;
    using LivePatternSourceCurrent = SignatureScanService::LivePatternSourceCurrent;
    using LivePatternProgress = SignatureScanService::LivePatternProgress;
    static constexpr auto scanLivePatternRanges = SignatureScanService::scanLivePatternRanges;
    static constexpr auto formatLiveCoverage = SignatureScanService::formatLiveCoverage;

    // Big enough to hold the largest signature buildSignature can hand off
    // (its 512-instruction x 16-byte cap -> ~24.5k chars of "XX " tokens), so a
    // multi-instruction "Create signature from selection" is never silently clipped.
    char patternInput_[32768] = "48 89 5C 24 ?? 57 48 83 EC 20";
    char sigName_[kMaxLibraryNameBytes + 1] = "fn_init";
    bool live_              = false;   // scan the attached process's memory instead of the file
    bool patternClipped_   = false;   // a handed-off signature was longer than patternInput_ (defensive; shows a warning)
    // Definitions survive restart; health and result ownership remain ephemeral.
    std::vector<Sig> sigs_;
    uint64_t libraryLastId_ = 0;
    uint64_t selectedSignatureId_ = 0;
    bool libraryStarted_ = false;
    bool libraryReady_ = false;
    bool libraryFailed_ = false;
    std::string libraryStatus_;
    std::optional<SignatureLibrary> libraryRetry_;
    struct LibraryIoResult {
        bool publish = false;
        bool failed = false;
        SignatureLibrary library;
        std::optional<SignatureLibrary> retry;
        std::string status;
    };
    // One bounded I/O operation at a time; it owns its complete input and never
    // accesses the UI or BinaryFile. Destruction joins before member storage dies.
    detail::OwnedTask<LibraryIoResult> libraryIo_;
    std::optional<LibraryIoResult> libraryReadyResult_;
    bool libraryBusy() const { return libraryIo_.valid() || libraryReadyResult_.has_value(); }
    bool libraryAdmissionAvailable();
    LibraryCodeDatabase codeDatabase_;
    bool codeDatabaseStarted_ = false;
    bool codeDatabaseReady_ = false;
    bool codeDatabaseFailed_ = false;
    std::string codeDatabaseStatus_;
    std::optional<LibraryCodeDatabase> codeDatabaseRetry_;
    struct CodeDatabaseIoResult {
        bool publish = false;
        bool refresh = false;
        bool failed = false;
        LibraryCodeDatabase database;
        std::optional<LibraryCodeDatabase> retry;
        std::string status;
    };
    std::future<CodeDatabaseIoResult> codeDatabaseIo_;
    bool codeFunctionSelected_ = false;
    uint64_t codeFunctionAddress_ = 0;
    uint32_t codeFunctionSize_ = 0;
    bool codeFunctionComplete_ = false;
    char codeFunctionName_[256] = "";
    char codeLibraryName_[256] = "My library";
    char codeAbi_[128] = "unspecified";
    std::vector<Result>   results_;
    bool                  resultsLive_ = false;
    uint32_t              resultsLivePid_ = 0;
    uint64_t              resultsLiveGeneration_ = 0;
    DocumentResultIdentity staticResultsOwner_;
    DecoderConfig         staticResultsDecoder_{};
    std::optional<OwnedModuleReadIdentity> resultsMappedOwner_;
    uint64_t              resultsPublication_ = 0;
    bool                  truncated_ = false;   // results hit the display cap (4096)
    bool                  scanPartial_ = false; // LIVE map/read gaps or the result cap
    std::string           scanCoverageStatus_; // retained, truthful LIVE coverage summary
    std::vector<Function> functions_;
    DocumentResultIdentity functionsOwner_;
    DecoderConfig         functionsDecoder_{};
    std::optional<OwnedModuleReadIdentity> functionsMappedOwner_;
    uint64_t              functionsPublication_ = 0;
    DocumentResultIdentity healthOwner_;
    DecoderConfig         healthDecoder_{};
    std::optional<OwnedModuleReadIdentity> healthMappedOwner_;
    std::string           analyzeSummary_;
    std::string           workerStatus_;
    bool                  workerFailure_ = false;
    bool                  moduleValidationUnavailable_ = false;
    // Search indexes rebuild only when their publication or query changes.
    char                  resultFilter_[128] = "";
    char                  fnFilter_[128] = "";
    std::string           cachedResultFilter_;
    std::string           cachedFnFilter_;
    std::vector<int>      visibleResults_;
    std::vector<int>      visibleFunctions_;
    bool                  resultsFilterDirty_ = true;
    bool                  functionsFilterDirty_ = true;
    int                   selectedResult_ = -1;
    std::string           scanPattern_;
    std::string           scanTarget_;
    bool                  scanCompleted_ = false;
    int  requestedSub_ = -1;
    float progress_ = 0.0f;

    bool                  workerPending_ = false;
    WorkerKind            activeWorkerKind_ = WorkerKind::None;
    DocumentResultIdentity activeWorkerOwner_;
    uint32_t              activeLivePid_ = 0;
    uint64_t              activeLiveGeneration_ = 0;
    DecoderConfig         activeFunctionsDecoder_{};
    std::optional<OwnedModuleReadIdentity> activeMappedOwner_;

    std::atomic<uint64_t> requestSerial_{0};
    std::optional<WorkerResult> ready_; // staged owner-thread adoption only
    SignatureScanService scanner_; // close joins before the tab loses reader owners

};

} // namespace ds
