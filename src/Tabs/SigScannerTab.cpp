#include "SigScannerTab.h"
#include "../Core/BinaryFile.h"
#include "../Core/FunctionAnalyzer.h"
#include "../Core/FunctionFilter.h"
#include "../Core/PatchSet.h"
#include "../Core/ProcessManager.h"
#include "../Core/Project.h"
#include "../Core/SigMatch.h"
#include "../Disasm/DisassemblerFactory.h"
#include "../Ui/Icons.h"
#include "../Ui/Fonts.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <exception>
#include <limits>
#include <memory>
#include <utility>
#include <chrono>
#include <windows.h>
#include <commdlg.h>

namespace ds {

namespace {
bool signatureLibraryDialog(bool save, std::filesystem::path& path, std::string& error, bool codeCatalog = false) {
    std::vector<wchar_t> file(32768, L'\0');
    if (save) wcscpy_s(file.data(), file.size(), codeCatalog ? L"library-code.dslib.json" : L"signatures.dssig.json");
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = GetActiveWindow();
    dialog.lpstrFilter = codeCatalog
        ? L"DisasmStudio library-code catalog\0*.dslib.json;*.json\0All files\0*.*\0"
        : L"DisasmStudio signature library\0*.dssig.json;*.json\0All files\0*.*\0";
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrDefExt = L"json";
    dialog.Flags = OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | (save ? OFN_OVERWRITEPROMPT : OFN_FILEMUSTEXIST);
    if (!(save ? GetSaveFileNameW(&dialog) : GetOpenFileNameW(&dialog))) {
        if (const DWORD code = CommDlgExtendedError()) error = "Signature file dialog failed (" + std::to_string(code) + ").";
        return false;
    }
    path = std::filesystem::path(file.data());
    return true;
}
} // namespace

SignatureLibrary SigScannerTab::librarySnapshot() const {
    SignatureLibrary library;
    library.lastId = libraryLastId_;
    for (const auto& signature : sigs_) library.entries.push_back(signature);
    return library;
}

void SigScannerTab::adoptLibrary(const SignatureLibrary& library) {
    std::vector<Sig> prepared;
    prepared.reserve(library.entries.size());
    for (const auto& entry : library.entries) {
        Sig signature;
        static_cast<LibrarySignature&>(signature) = entry;
        prepared.push_back(std::move(signature));
    }
    if (workerPending_ && activeWorkerKind_ == WorkerKind::Health)
        cancelWorker("Signature library changed; recompute health for the new definitions.");
    libraryLastId_ = library.lastId;
    sigs_.swap(prepared);
    healthOwner_ = {};
    if (std::none_of(sigs_.begin(), sigs_.end(), [&](const auto& entry) { return entry.id == selectedSignatureId_; }))
        selectedSignatureId_ = 0;
}

void SigScannerTab::pollLibrary(AppContext& ctx) {
    if (!libraryStarted_) {
        try {
            std::string nextStatus = "Loading signature library...";
            const bool launched = libraryIo_.start([] {
                LibraryIoResult result;
                const auto path = DefaultSignatureLibraryPath();
                const auto loaded = LoadSignatureLibraryFile(path, result.library);
                if (loaded.source != atomic_file::ReadSource::None) {
                    result.publish = true;
                    result.status = loaded.source == atomic_file::ReadSource::Backup
                        ? "Recovered the signature library from its backup."
                        : "Signature library loaded.";
                } else if (loaded.missing) {
                    result.library = StarterSignatureLibrary();
                    result.retry = result.library;
                    std::string success = "Created a persistent library with three example signatures.";
                    result.publish = true;
                    result.failed = !SaveSignatureLibraryFile(path, result.library, result.status);
                    if (!result.failed) { result.retry.reset(); result.status.swap(success); }
                } else {
                    result.failed = true;
                    result.status = loaded.error + " Import a valid library or save a new signature to recover.";
                }
                return result;
            });
            if (launched) { libraryStarted_ = true; libraryStatus_.swap(nextStatus); }
        } catch (const std::exception& error) {
            libraryStarted_ = true;
            libraryFailed_ = true; libraryReady_ = true;
            try { libraryStatus_ = std::string("Could not start library loading: ") + error.what(); }
            catch (...) { libraryStatus_.clear(); }
        }
    }
    if (libraryIo_.valid()) {
        ctx.wantContinuousRedraw = true;
        if (!libraryIo_.ready()) return;
        try { libraryReadyResult_.emplace(libraryIo_.get()); }
        catch (const std::exception& error) {
            libraryFailed_ = true; libraryReady_ = true;
            try { libraryStatus_ = std::string("Signature library operation failed: ") + error.what(); }
            catch (...) { libraryStatus_.clear(); }
        } catch (...) {
            libraryFailed_ = true; libraryReady_ = true;
            try { libraryStatus_ = "Signature library operation failed with an unknown exception."; }
            catch (...) { libraryStatus_.clear(); }
        }
    }
    if (!libraryReadyResult_) return;
    try {
        auto& result = *libraryReadyResult_;
        if (result.publish) adoptLibrary(result.library);
        libraryFailed_ = result.failed;
        libraryStatus_ = std::move(result.status);
        if (result.publish || result.retry) libraryRetry_ = std::move(result.retry);
        libraryReadyResult_.reset();
    } catch (...) {
        // The durable result remains owned for a later allocation-successful
        // refresh. Never rerun the write or lose an already saved candidate.
        libraryFailed_ = true;
        try { libraryStatus_ = "Library I/O completed; refreshing the retained result will retry."; }
        catch (...) { libraryStatus_.clear(); }
        ctx.wantContinuousRedraw = true;
    }
    libraryReady_ = true;
}

bool SigScannerTab::libraryAdmissionAvailable() {
    if (!libraryBusy()) return true;
    try { libraryStatus_ = "Another signature library operation is still pending; wait for its result."; }
    catch (...) { libraryStatus_.clear(); }
    return false;
}

void SigScannerTab::saveLibrary(SignatureLibrary candidate, std::string success) {
    if (!libraryAdmissionAvailable()) return;
    std::optional<SignatureLibrary> retry;
    try {
        retry.emplace(candidate);
        std::string nextStatus = "Saving signature library...";
        const bool launched = libraryIo_.start([candidate = std::move(candidate), success = std::move(success)]() mutable {
            LibraryIoResult result;
            result.failed = !SaveSignatureLibraryFile(DefaultSignatureLibraryPath(), candidate, result.status);
            if (result.failed) result.retry = std::move(candidate);
            else {
                result.publish = true;
                result.library = std::move(candidate);
                result.status = std::move(success);
            }
            return result;
        });
        if (!launched) return;
        libraryRetry_ = std::move(retry);
        libraryStatus_.swap(nextStatus);
        libraryFailed_ = false;
    } catch (const std::exception& error) {
        if (retry) libraryRetry_ = std::move(retry);
        libraryFailed_ = true;
        try { libraryStatus_ = std::string("Could not start library saving: ") + error.what(); }
        catch (...) { libraryStatus_.clear(); }
    }
}

void SigScannerTab::importLibrary() {
    if (!libraryAdmissionAvailable()) return;
    std::filesystem::path path;
    std::string error;
    if (!signatureLibraryDialog(false, path, error)) {
        if (!error.empty()) { libraryStatus_ = error; libraryFailed_ = true; }
        return;
    }
    startLibraryImport(path);
}

void SigScannerTab::startLibraryImport(const std::filesystem::path& path) {
    if (!libraryAdmissionAvailable()) return;
    try {
        const auto current = librarySnapshot();
        std::string nextStatus = "Importing and saving signature library...";
        const bool launched = libraryIo_.start([path, current] {
            LibraryIoResult result;
            std::string text;
            SignatureLibrary imported;
            result.failed = true;
            if (!atomic_file::Read(path, text, kMaxSignatureLibraryBytes)) {
                result.status = "Cannot read the import file, or it exceeds 4 MiB.";
                return result;
            }
            if (!ParseSignatureLibrary(text, imported, result.status) ||
                !MergeSignatureLibrary(current, imported, result.library, result.status)) return result;
            result.retry = result.library;
            std::string success = "Imported " + std::to_string(result.library.entries.size() - current.entries.size()) +
                " new signatures. Existing definitions were preserved; duplicates were skipped.";
            if (!SaveSignatureLibraryFile(DefaultSignatureLibraryPath(), result.library, result.status)) {
                return result;
            }
            result.failed = false; result.publish = true;
            result.retry.reset(); result.status.swap(success);
            return result;
        });
        if (!launched) return;
        libraryStatus_.swap(nextStatus);
        libraryFailed_ = false;
        libraryRetry_.reset();
    } catch (const std::exception& exception) {
        libraryFailed_ = true;
        try { libraryStatus_ = std::string("Could not start library import: ") + exception.what(); }
        catch (...) { libraryStatus_.clear(); }
    }
}

void SigScannerTab::exportLibrary() {
    if (!libraryAdmissionAvailable()) return;
    std::filesystem::path path;
    std::string error;
    if (!signatureLibraryDialog(true, path, error)) {
        if (!error.empty()) { libraryStatus_ = error; libraryFailed_ = true; }
        return;
    }
    startLibraryExport(path);
}

void SigScannerTab::startLibraryExport(const std::filesystem::path& path) {
    if (!libraryAdmissionAvailable()) return;
    try {
        const auto current = librarySnapshot();
        std::string nextStatus = "Exporting signature library...";
        const bool launched = libraryIo_.start([path, current] {
            LibraryIoResult result;
            std::string success = "Signature library exported. Match counts and live addresses are excluded.";
            result.failed = !SaveSignatureLibraryFile(path, current, result.status);
            if (!result.failed) result.status.swap(success);
            return result;
        });
        if (!launched) return;
        libraryStatus_.swap(nextStatus);
        libraryFailed_ = false;
    } catch (const std::exception& exception) {
        libraryFailed_ = true;
        try { libraryStatus_ = std::string("Could not start library export: ") + exception.what(); }
        catch (...) { libraryStatus_.clear(); }
    }
}

void SigScannerTab::pollCodeDatabase(AppContext& ctx) {
    if (!codeDatabaseStarted_) {
        codeDatabaseStarted_ = true;
        codeDatabaseStatus_ = "Loading library-code catalog...";
        try {
            codeDatabaseIo_ = std::async(std::launch::async, [] {
                CodeDatabaseIoResult result;
                const auto loaded = LoadLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), result.database);
                if (loaded.source != atomic_file::ReadSource::None) {
                    result.publish = true;
                    result.status = loaded.source == atomic_file::ReadSource::Backup
                        ? "Recovered the library-code catalog from its backup." : "Library-code catalog loaded.";
                } else if (loaded.missing) {
                    result.publish = true;
                    result.status = "No custom library-code signatures yet. Built-in signatures remain available.";
                } else {
                    result.failed = true;
                    result.status = loaded.error + " Import a valid catalog to recover.";
                }
                return result;
            });
        } catch (const std::exception& error) {
            codeDatabaseReady_ = true; codeDatabaseFailed_ = true;
            codeDatabaseStatus_ = std::string("Could not load library-code catalog: ") + error.what();
        }
    }
    if (!codeDatabaseIo_.valid()) return;
    ctx.wantContinuousRedraw = true;
    if (codeDatabaseIo_.wait_for(std::chrono::milliseconds(0)) != std::future_status::ready) return;
    try {
        auto result = codeDatabaseIo_.get();
        if (result.publish) codeDatabase_ = std::move(result.database);
        if (result.refresh) ctx.libraryCodeRefreshRequested = true;
        codeDatabaseFailed_ = result.failed;
        codeDatabaseStatus_ = std::move(result.status);
        if (result.publish || result.retry) codeDatabaseRetry_ = std::move(result.retry);
    } catch (const std::exception& error) {
        codeDatabaseFailed_ = true;
        codeDatabaseStatus_ = std::string("Library-code catalog operation failed: ") + error.what();
    }
    codeDatabaseReady_ = true;
}

void SigScannerTab::saveCodeDatabase(LibraryCodeDatabase candidate, std::string success) {
    if (codeDatabaseIo_.valid()) return;
    codeDatabaseRetry_ = candidate;
    codeDatabaseStatus_ = "Saving library-code catalog...";
    codeDatabaseFailed_ = false;
    try {
        codeDatabaseIo_ = std::async(std::launch::async, [candidate = std::move(candidate), success = std::move(success)]() mutable {
            CodeDatabaseIoResult result;
            result.failed = !SaveLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), candidate, result.status);
            if (result.failed) result.retry = std::move(candidate);
            else {
                result.publish = true; result.refresh = true;
                result.database = std::move(candidate); result.status = std::move(success);
            }
            return result;
        });
    } catch (const std::exception& error) {
        codeDatabaseFailed_ = true;
        codeDatabaseStatus_ = std::string("Could not start library-code saving: ") + error.what();
    }
}

void SigScannerTab::importCodeDatabase() {
    std::filesystem::path path;
    std::string error;
    if (!signatureLibraryDialog(false, path, error, true)) {
        if (!error.empty()) { codeDatabaseStatus_ = error; codeDatabaseFailed_ = true; }
        return;
    }
    const auto current = codeDatabase_;
    codeDatabaseStatus_ = "Importing library-code signatures...";
    codeDatabaseFailed_ = false;
    codeDatabaseRetry_.reset();
    try {
        codeDatabaseIo_ = std::async(std::launch::async, [path, current] {
            CodeDatabaseIoResult result;
            result.failed = true;
            std::string text;
            LibraryCodeDatabase imported;
            if (!atomic_file::Read(path, text, kMaxLibraryCodeDatabaseBytes)) {
                result.status = "Cannot read the selected catalog, or it exceeds 16 MiB.";
                return result;
            }
            if (!ParseLibraryCodeDatabase(text, imported, result.status) ||
                !MergeLibraryCodeDatabase(current, imported, result.database, result.status)) return result;
            if (!SaveLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), result.database, result.status)) {
                result.retry = result.database;
                return result;
            }
            result.failed = false; result.publish = true; result.refresh = true;
            result.status = "Imported " + std::to_string(result.database.entries.size() - current.entries.size()) +
                " library-code signatures. Existing definitions were preserved.";
            return result;
        });
    } catch (const std::exception& error) {
        codeDatabaseFailed_ = true;
        codeDatabaseStatus_ = std::string("Could not start catalog import: ") + error.what();
    }
}

void SigScannerTab::exportCodeDatabase() {
    std::filesystem::path path;
    std::string error;
    if (!signatureLibraryDialog(true, path, error, true)) {
        if (!error.empty()) { codeDatabaseStatus_ = error; codeDatabaseFailed_ = true; }
        return;
    }
    const auto current = codeDatabase_;
    codeDatabaseStatus_ = "Exporting library-code signatures...";
    codeDatabaseFailed_ = false;
    try {
        codeDatabaseIo_ = std::async(std::launch::async, [path, current] {
            CodeDatabaseIoResult result;
            result.failed = !SaveLibraryCodeDatabaseFile(path, current, result.status);
            if (!result.failed) result.status = "Library-code catalog exported with byte definitions and provenance.";
            return result;
        });
    } catch (const std::exception& error) {
        codeDatabaseFailed_ = true;
        codeDatabaseStatus_ = std::string("Could not start catalog export: ") + error.what();
    }
}

// Parse "48 89 ?? 24" into a SigPattern (bytes + wildcard mask) via the shared
// masked matcher's parser, which keeps identical semantics (single/double '?'
// wildcards, hex pairs, spaces ignored). Returns false if malformed.
static bool parsePattern(const std::string& in, SigPattern& pat) {
    return ParseSignature(in, pat);
}

namespace {
using WorkerImageSpec = SignatureScanService::Image;

// The document records the module that produced its mapped image. No current
// PID, path or same-base module can substitute for a missing/retired witness.
static std::optional<OwnedModuleReadIdentity> documentMappedOwner(const AppContext& ctx) {
    const auto& live = ctx.staticRuntimeMetadata().liveImage;
    if (!live.valid) return std::nullopt;
    OwnedModuleReadIdentity owner{{live.pid, live.sessionGeneration},
        RuntimeVA{live.moduleBase}, live.moduleSize, live.moduleLoadGeneration};
    return owner.valid() ? std::optional{owner} : std::nullopt;
}

static bool captureWorkerImage(AppContext& ctx,
                               const DocumentResultIdentity& owner,
                               WorkerImageSpec& spec,
                               std::string& error, bool& validationUnavailable) {
    const BinaryFile& binary = ctx.staticBinary();
    spec = {};
    spec.owner = owner;
    spec.label = binary.path();
    spec.mapped = binary.isMappedImage();
    spec.base = binary.imageBase();
    spec.mappedSize = binary.bytes().size();
    const PjPatchSetPlan patchPlan = SnapshotActivePatchRecords(
        ctx.staticProject().patches, ctx.staticProject().patchSets,
        spec.patches);
    if (!patchPlan.success) {
        error = std::string("invalid active patch selection (") +
                PjPatchSetPlanErrorText(patchPlan.error) + ")";
        spec = {};
        return false;
    }
    spec.decoder = ctx.staticDecoderConfig();
    if (spec.mapped) {
        spec.mappedOwner = documentMappedOwner(ctx);
        if (!spec.mappedOwner ||
            !OwnedModuleReadRequest{*spec.mappedOwner, RuntimeVA{spec.base}, spec.mappedSize}.valid() ||
            !SignatureScanModuleCurrent(&ctx.debug, *spec.mappedOwner, &validationUnavailable)) {
            if (validationUnavailable) return false;
            error = "the mapped image has no current captured module incarnation; reload it before scanning";
            spec = {};
            return false;
        }
    }
    if (!spec.mapped) {
        spec.snapshot = binary.snapshot();
        std::vector<PjPatch>{}.swap(spec.patches); // snapshot already owns the ordered patches; release captured capacity
    }
    return true;
}

} // namespace

static bool sameLiveSession(Debugger* debugger,uint32_t pid,uint64_t generation) {
    if (!debugger || !pid || !generation) return false;
    const auto snapshot=debugger->snapshot();
    return (snapshot.state==DbgState::Running || snapshot.state==DbgState::Paused) &&
        snapshot.pid==pid && snapshot.sessionGeneration==generation;
}

static DocumentResultIdentity currentStaticIdentity(const AppContext& ctx) {
    const BinaryFile& binary = ctx.staticBinary();
    return MakeDocumentResultIdentity(
        ctx.staticDocumentId(), ctx.staticImageGeneration(), binary.loaded(),
        binary.loaded() ? binary.contentHash() : 0,
        binary.loaded() ? binary.imageRevision() : 0);
}

bool SigScannerTab::staticSourceCurrent(AppContext& ctx, const DocumentResultIdentity& owner,
    const DecoderConfig& decoder, const std::optional<OwnedModuleReadIdentity>& mapped,
    bool* validationUnavailable) {
    if (!SameDocumentResultImage(owner, currentStaticIdentity(ctx)) ||
        decoder != ctx.staticDecoderConfig() || mapped.has_value() != ctx.staticBinary().isMappedImage())
        return false;
    if (!mapped) return true;
    const auto recorded = documentMappedOwner(ctx);
    return recorded && OwnedModuleReadMatches(*mapped, *recorded) &&
           SignatureScanModuleCurrent(&ctx.debug, *mapped, validationUnavailable);
}

// Revoke ownership before optional formatting/UI work, even under allocation pressure.
void SigScannerTab::retireMappedEvidence() noexcept {
    moduleValidationUnavailable_ = true;
    if (activeMappedOwner_) {
        requestSerial_.fetch_add(1, std::memory_order_acq_rel);
        scanner_.cancel();
        workerPending_ = false;
        activeWorkerKind_ = WorkerKind::None;
        activeWorkerOwner_ = {};
        activeMappedOwner_.reset();
        activeFunctionsDecoder_ = {};
        activeLivePid_ = 0;
        activeLiveGeneration_ = 0;
    }
    if (resultsMappedOwner_) {
        staticResultsOwner_ = {};
        resultsMappedOwner_.reset();
        resultsPublication_ = 0;
        results_.clear();
        visibleResults_.clear();
        resultsFilterDirty_ = true;
        selectedResult_ = -1;
        scanCompleted_ = false;
        resultsLive_ = false;
        resultsLivePid_ = 0;
        resultsLiveGeneration_ = 0;
        scanPattern_.clear();
        scanTarget_.clear();
        scanCoverageStatus_.clear();
        truncated_ = scanPartial_ = false;
        progress_ = 0;
    }
    if (functionsMappedOwner_) {
        functionsOwner_ = {};
        functionsMappedOwner_.reset();
        functionsPublication_ = 0;
        functions_.clear();
        visibleFunctions_.clear();
        functionsFilterDirty_ = true;
        analyzeSummary_.clear();
    }
    if (healthMappedOwner_) {
        healthOwner_ = {};
        healthMappedOwner_.reset();
        for (auto& signature : sigs_) {
            signature.count = -1;
            signature.countCapped = false;
            signature.health.clear();
        }
    }
}

bool SigScannerTab::validateStaticSource(AppContext& ctx, const DocumentResultIdentity& owner,
    const DecoderConfig& decoder, const std::optional<OwnedModuleReadIdentity>& mapped) {
    bool unavailable = false;
    const bool current = staticSourceCurrent(ctx, owner, decoder, mapped, &unavailable);
    if (unavailable) retireMappedEvidence();
    return current;
}

bool SigScannerTab::navigateResult(AppContext& ctx, size_t index, uint64_t publication) {
    if (publication != resultsPublication_ || index >= results_.size()) return false;
    const auto& result = results_[index];
    if (result.live) {
        if (!resultsLive_ || !sameLiveSession(&ctx.debug, resultsLivePid_, resultsLiveGeneration_)) return false;
        ctx.gotoAddressLive(RuntimeVA{result.address}, {resultsLivePid_, resultsLiveGeneration_});
    } else {
        if (!validateStaticSource(ctx, staticResultsOwner_, staticResultsDecoder_, resultsMappedOwner_)) return false;
        if (result.hasVA) ctx.gotoAddress(ImageVA{result.address});
        else if (result.hasFileOffset && result.fileOffset < ctx.staticBinary().bytes().size())
            ctx.gotoFileOffset(FileOffset{result.fileOffset});
        else return false;
    }
    selectedResult_ = static_cast<int>(index);
    return true;
}

bool SigScannerTab::navigateFunction(AppContext& ctx, size_t index, uint64_t publication) {
    if (publication != functionsPublication_ || index >= functions_.size() ||
        !validateStaticSource(ctx, functionsOwner_, functionsDecoder_, functionsMappedOwner_)) return false;
    ctx.gotoAddress(ImageVA{functions_[index].address});
    return true;
}

void SigScannerTab::cancelWorker(const char* status) {
    requestSerial_.fetch_add(1, std::memory_order_acq_rel);
    scanner_.cancel();
    workerPending_ = false;
    activeWorkerKind_ = WorkerKind::None;
    activeWorkerOwner_ = {};
    activeMappedOwner_.reset();
    activeLivePid_ = 0;
    activeLiveGeneration_ = 0;
    activeFunctionsDecoder_ = {};
    workerFailure_=false;
    workerStatus_ = status ? status : "Scan cancelled.";
}

void SigScannerTab::reportWorkerFailure(const char* message) noexcept {
    workerFailure_=true;
    try { workerStatus_=message; } catch (...) { workerStatus_.clear(); }
}

void SigScannerTab::startWorker(SignatureScanService::Request input) {
    const auto kind=input.kind;
    const auto owner=input.image.owner;
    const auto decoder=input.image.decoder;
    const auto mapped=input.image.mappedOwner;
    const auto target=input.target;
    input.request=requestSerial_.load(std::memory_order_acquire)+1;
    if (!input.request || !scanner_.submit(std::move(input))) {
        reportWorkerFailure(scanner_.admission()==SignatureScanService::Admission::Budget
            ? "The signature request exceeds its input storage limit. Reduce the image or signature-library scope."
            : "The signature worker could not prepare the request; retry when resources are available.");
        return;
    }
    requestSerial_.fetch_add(1,std::memory_order_acq_rel);
    ready_.reset();
    workerPending_=true;
    activeWorkerKind_=kind; activeWorkerOwner_=owner; activeFunctionsDecoder_=decoder;
    activeMappedOwner_=mapped; activeLivePid_=target.pid; activeLiveGeneration_=target.sessionGeneration;
    moduleValidationUnavailable_=false; workerFailure_=false; workerStatus_.clear(); progress_=0;
}

void SigScannerTab::stageWorkerResult() {
    if (auto result=scanner_.poll()) ready_=std::move(result);
}

void SigScannerTab::scan(AppContext& ctx) {
    try {
        SignatureScanService::Request input;
        input.patternText=patternInput_;
        if (patternClipped_ || !parsePattern(input.patternText,input.pattern)) {
            workerStatus_=patternClipped_ ? "The signature was truncated. Edit or replace it before scanning."
                : "Use hex byte pairs and ? or ?? wildcard bytes, for example: 48 89 ?? 24.";
            ui::Toast(ui::ToastKind::Error,workerStatus_); return;
        }
        input.reader=MakeSignatureScanReader(ctx.debug);
        std::string targetLabel;
        if (live_) {
            const auto snapshot=ctx.debug.snapshot();
            if (!snapshot.attached()) { workerStatus_="No live debugger target is attached."; return; }
            input.kind=WorkerKind::LiveScan;
            input.target={snapshot.pid,snapshot.sessionGeneration};
            targetLabel="LIVE process "+std::to_string(snapshot.pid);
        } else {
            if (!ctx.staticBinary().loaded()) { workerStatus_="No static image is loaded."; return; }
            input.kind=WorkerKind::StaticScan;
            std::string error; bool unavailable=false;
            if (!captureWorkerImage(ctx,currentStaticIdentity(ctx),input.image,error,unavailable)) {
                if (unavailable) { retireMappedEvidence(); return; }
                workerStatus_="Static signature scan refused: "+error+"."; return;
            }
            targetLabel=ctx.staticBinary().path();
        }
        auto patternText=input.patternText;
        const auto target=input.target;
        const auto prior=requestSerial_.load(std::memory_order_acquire);
        startWorker(std::move(input));
        if (requestSerial_.load(std::memory_order_acquire)==prior) return;
        requestedSub_=0;
        results_.clear(); resultsFilterDirty_=true; selectedResult_=-1;
        scanPattern_=std::move(patternText); scanTarget_=std::move(targetLabel);
        scanCompleted_=false; staticResultsOwner_={}; resultsMappedOwner_.reset();
        resultsLive_=live_; resultsLivePid_=target.pid; resultsLiveGeneration_=target.sessionGeneration;
        truncated_=false; scanPartial_=false; scanCoverageStatus_.clear();
    } catch (...) {
        reportWorkerFailure("The signature scan could not prepare its input; retry when resources are available.");
    }
}

void SigScannerTab::refreshHealth(AppContext& ctx) {
    if (!ctx.staticBinary().loaded()) return;
    try {
        SignatureScanService::Request input;
        input.kind=WorkerKind::Health; input.reader=MakeSignatureScanReader(ctx.debug);
        std::string error; bool unavailable=false;
        if (!captureWorkerImage(ctx,currentStaticIdentity(ctx),input.image,error,unavailable)) {
            if (unavailable) { retireMappedEvidence(); return; }
            workerStatus_="Signature health scan refused: "+error+"."; return;
        }
        input.patterns.reserve(sigs_.size());
        for (const auto& signature : sigs_) input.patterns.push_back(signature.pattern);
        const auto prior=requestSerial_.load(std::memory_order_acquire);
        startWorker(std::move(input));
        if (requestSerial_.load(std::memory_order_acquire)==prior) return;
        healthOwner_={};
        for (auto& signature : sigs_) { signature.count=-1; signature.countCapped=false; signature.health="pending"; }
    } catch (...) { reportWorkerFailure("The signature health request could not prepare its input; retry when resources are available."); }
}

void SigScannerTab::analyzeFunctions(AppContext& ctx) {
    if (!ctx.staticBinary().loaded() || !ctx.staticDisassembler()) return;
    try {
        SignatureScanService::Request input;
        input.kind=WorkerKind::Functions; input.reader=MakeSignatureScanReader(ctx.debug);
        std::string error; bool unavailable=false;
        if (!captureWorkerImage(ctx,currentStaticIdentity(ctx),input.image,error,unavailable)) {
            if (unavailable) { retireMappedEvidence(); return; }
            workerStatus_="Function analysis refused: "+error+"."; return;
        }
        const auto prior=requestSerial_.load(std::memory_order_acquire);
        startWorker(std::move(input));
        if (requestSerial_.load(std::memory_order_acquire)==prior) return;
        functions_.clear(); codeFunctionSelected_=false; functionsFilterDirty_=true; functionsOwner_={}; analyzeSummary_.clear();
    } catch (...) { reportWorkerFailure("The function analysis request could not prepare its input; retry when resources are available."); }
}

void SigScannerTab::captureLibraryCode(AppContext& ctx) {
    if (workerPending_ || codeDatabaseIo_.valid() || !codeDatabaseReady_ || !codeFunctionSelected_ ||
        !codeFunctionComplete_ || live_ || ctx.staticBinary().isMappedImage() ||
        ctx.staticProject().patchRecoveryPending ||
        !validateStaticSource(ctx, functionsOwner_, functionsDecoder_, functionsMappedOwner_)) return;
    try {
        SignatureScanService::Request input;
        input.kind = WorkerKind::LibraryCapture;
        input.reader = MakeSignatureScanReader(ctx.debug);
        std::string error;
        bool unavailable = false;
        if (!captureWorkerImage(ctx, functionsOwner_, input.image, error, unavailable)) {
            if (unavailable) retireMappedEvidence();
            codeDatabaseFailed_ = true;
            codeDatabaseStatus_ = "Library-code capture refused: " + error;
            return;
        }
        auto& signature = input.codeSignature;
        signature.arch = input.image.decoder.arch;
        signature.functionName = codeFunctionName_;
        signature.library = codeLibraryName_;
        signature.abi = codeAbi_;
        signature.variant = "learned exact body";
        signature.provenance = "Analyst asserted identity; complete FILE body, including active patches";
        char hash[17]{};
        std::snprintf(hash, sizeof(hash), "%016llX", static_cast<unsigned long long>(input.image.owner.contentHash));
        signature.sourceHash = hash;
        input.codeAddress = codeFunctionAddress_;
        input.codeSize = codeFunctionSize_;
        startWorker(std::move(input));
    } catch (...) {
        reportWorkerFailure("The library-code capture request could not prepare its input; retry when resources are available.");
    }
}

void SigScannerTab::pollWorker(AppContext& ctx,
                               const DocumentResultIdentity& currentIdentity,
                               const DbgSnapshot& snapshot) {
    if (workerPending_) {
        const bool staleStatic = activeWorkerOwner_ &&
            !SameDocumentResultImage(activeWorkerOwner_, currentIdentity);
        const bool staleLive = activeWorkerKind_ == WorkerKind::LiveScan &&
            (!snapshot.attached() || snapshot.pid != activeLivePid_ ||
             snapshot.sessionGeneration != activeLiveGeneration_);
        const bool staleDecoder = activeWorkerOwner_ && activeFunctionsDecoder_ != ctx.staticDecoderConfig();
        const bool staleMapped = activeWorkerOwner_ && !staleStatic && !staleDecoder &&
            !validateStaticSource(ctx, activeWorkerOwner_, activeFunctionsDecoder_, activeMappedOwner_);
        if (workerPending_ && (staleStatic || staleLive || staleDecoder || staleMapped)) {
            cancelWorker(staleMapped ? "Captured live module changed; scan cancelled."
                                   : staleLive ? "Live target changed; scan cancelled."
                                   : staleDecoder ? "Decoder changed; scan cancelled."
                                                  : "Document changed; scan cancelled.");
        }
    }

    stageWorkerResult();
    std::optional<WorkerResult> ready;
    if (ready_) ready.swap(ready_);
    if (!ready) return;
    if (ready->request != requestSerial_.load(std::memory_order_acquire)) return;
    if (ready->kind == WorkerKind::LiveScan) {
        if (!snapshot.attached() || snapshot.pid != ready->livePid ||
            snapshot.sessionGeneration != ready->liveGeneration) return;
    } else if (!validateStaticSource(ctx, ready->owner, ready->decoder, ready->mappedOwner)) {
        if (moduleValidationUnavailable_) return;
        cancelWorker("The captured document, decoder or live module changed; result discarded.");
        return;
    }

    if (ready->moduleValidationUnavailable) {
        retireMappedEvidence();
        return;
    }
    workerPending_ = false;
    activeWorkerKind_ = WorkerKind::None;
    activeWorkerOwner_ = {};
    activeMappedOwner_.reset();
    activeLivePid_ = 0;
    activeLiveGeneration_ = 0;
    activeFunctionsDecoder_ = {};
    progress_ = 1.0f;
    workerFailure_=false;
    if (ready->failure != WorkerResult::Failure::None) {
        reportWorkerFailure(ready->failure == WorkerResult::Failure::Launch
            ? "The signature worker could not start; retry when resources are available."
            : "The signature worker failed before completion; retry when resources are available.");
        return;
    }
    if (!ready->error.empty()) {
        workerStatus_ = std::move(ready->error);
        ui::Toast(ui::ToastKind::Error, workerStatus_);
        return;
    }
    workerStatus_.clear();
    switch (ready->kind) {
        case WorkerKind::StaticScan:
        case WorkerKind::LiveScan: {
            results_ = std::move(ready->results);
            resultsFilterDirty_ = true;
            selectedResult_ = -1;
            scanCompleted_ = true;
            resultsLive_ = ready->kind == WorkerKind::LiveScan;
            resultsLivePid_ = resultsLive_ ? ready->livePid : 0;
            resultsLiveGeneration_ = resultsLive_ ? ready->liveGeneration : 0;
            staticResultsOwner_ = resultsLive_ ? DocumentResultIdentity{} : ready->owner;
            staticResultsDecoder_ = ready->decoder;
            resultsMappedOwner_ = ready->mappedOwner;
            resultsPublication_ = ready->request;
            truncated_ = ready->truncated;
            if (resultsLive_) {
                scanCoverageStatus_ = formatLiveCoverage(*ready, scanPartial_);
            } else {
                scanPartial_ = truncated_;
                scanCoverageStatus_ = truncated_
                    ? "Partial results: the 4,096-match cap was reached. Refine the pattern; additional FILE matches may exist."
                    : std::string{};
            }
            const std::string message = std::string(resultsLive_ ? "Live" : "File") +
                " scan: " + std::to_string(results_.size()) + " match(es)" +
                (scanPartial_ ? " (partial)." : ".");
            ui::Toast(scanPartial_ ? ui::ToastKind::Warn : ui::ToastKind::Info,
                      message);
            break;
        }
        case WorkerKind::Health:
            if (ready->health.size() != sigs_.size()) {
                workerStatus_ = "Signature list changed while health results were pending.";
                break;
            }
            for (size_t i = 0; i < sigs_.size(); ++i) {
                sigs_[i].count = ready->health[i].count;
                sigs_[i].health = std::move(ready->health[i].health);
                sigs_[i].countCapped = ready->health[i].capped;
            }
            healthOwner_ = ready->owner;
            healthDecoder_ = ready->decoder;
            healthMappedOwner_ = ready->mappedOwner;
            ui::Toast(ui::ToastKind::Info, "Signature health recomputed.");
            break;
        case WorkerKind::Functions:
            functions_ = std::move(ready->functions);
            functionsFilterDirty_ = true;
            analyzeSummary_ = std::move(ready->summary);
            functionsOwner_ = ready->owner;
            functionsDecoder_ = ready->decoder;
            functionsMappedOwner_ = ready->mappedOwner;
            functionsPublication_ = ready->request;
            if (ready->truncated && analyzeSummary_.find("truncated") == std::string::npos)
                analyzeSummary_ += "; bounded result truncated";
            ui::Toast(ready->truncated ? ui::ToastKind::Warn : ui::ToastKind::Info,
                      "Function analysis completed.");
            break;
        case WorkerKind::LibraryCapture:
            if (ready->learnedCode) {
                LibraryCodeDatabase incoming;
                incoming.lastId = 1;
                incoming.entries.push_back({1, std::move(*ready->learnedCode)});
                LibraryCodeDatabase candidate;
                if (MergeLibraryCodeDatabase(codeDatabase_, incoming, candidate, codeDatabaseStatus_))
                    saveCodeDatabase(std::move(candidate), "Saved the complete library-code signature. Active FILE analysis will refresh.");
                else codeDatabaseFailed_ = true;
            }
            break;
        case WorkerKind::None:
            break;
    }
}

void SigScannerTab::renderCodeDatabase(AppContext& ctx) {
    const float s = theme::UiScale();
    const bool busy = codeDatabaseIo_.valid();
    ImGui::TextWrapped("Recognize complete library function bodies during FILE analysis. Built-in signatures cover a small set of canonical C routines; add exact bodies from known code to identify your own library builds.");
    ImGui::TextDisabled("%zu built-in / %zu custom signatures", BuiltinLibraryCodeCatalog().signatures().size(), codeDatabase_.entries.size());
    ImGui::BeginDisabled(!codeDatabaseReady_ || busy || workerPending_);
    if (ImGui::Button("Import code catalog")) importCodeDatabase();
    ui::SameLineIfFits(170.0f * s);
    if (ImGui::Button("Export code catalog")) exportCodeDatabase();
    ImGui::EndDisabled();
    ui::SameLineIfFits(185.0f * s);
    ImGui::BeginDisabled(!ctx.staticBinary().loaded() || ctx.staticBinary().isMappedImage() || busy || workerPending_);
    if (ImGui::Button("Identify library code")) {
        ctx.libraryCodeRefreshRequested = true;
        codeDatabaseStatus_ = "Requested library identification for the active FILE image.";
        codeDatabaseFailed_ = false;
    }
    ImGui::EndDisabled();
    ImGui::TextWrapped("Saved changes refresh the active FILE analysis. For other open files, activate each file and choose Identify library code. Matches retain their evidence; analyst names remain authoritative.");
    if (!codeDatabaseStatus_.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, codeDatabaseFailed_ ? theme::col::bad() : theme::col::muted());
        ImGui::TextWrapped("%s", codeDatabaseStatus_.c_str());
        ImGui::PopStyleColor();
    }
    if (codeDatabaseRetry_ && !busy) {
        if (ImGui::Button("Retry code catalog save")) saveCodeDatabase(*codeDatabaseRetry_, "Library-code catalog saved; active FILE analysis will refresh.");
        ui::SameLineIfFits(220.0f * s);
        if (ImGui::Button("Discard pending catalog change")) {
            codeDatabaseRetry_.reset(); codeDatabaseFailed_ = false;
            codeDatabaseStatus_ = "Pending catalog change discarded; saved definitions were kept.";
        }
    }
    ImGui::Separator();
    if (codeFunctionSelected_) {
        ImGui::Text("Learn FILE function at 0x%llX (%u bytes)", static_cast<unsigned long long>(codeFunctionAddress_), codeFunctionSize_);
        ImGui::SetNextItemWidth(std::min(310.0f * s, ImGui::GetContentRegionAvail().x));
        ImGui::InputTextWithHint("##code_function", "Known function name", codeFunctionName_, sizeof(codeFunctionName_));
        ImGui::SetNextItemWidth(std::min(310.0f * s, ImGui::GetContentRegionAvail().x));
        ImGui::InputTextWithHint("##code_library", "Library / build identity", codeLibraryName_, sizeof(codeLibraryName_));
        ImGui::SetNextItemWidth(std::min(310.0f * s, ImGui::GetContentRegionAvail().x));
        ImGui::InputTextWithHint("##code_abi", "ABI (or unspecified)", codeAbi_, sizeof(codeAbi_));
        const bool validOwner = validateStaticSource(ctx, functionsOwner_, functionsDecoder_, functionsMappedOwner_);
        const bool canLearn = codeDatabaseReady_ && !busy && !workerPending_ && !live_ &&
            !ctx.staticBinary().isMappedImage() && !ctx.staticProject().patchRecoveryPending &&
            validOwner && codeFunctionComplete_ && codeFunctionSize_ >= 8 && codeFunctionSize_ <= LibraryCodeMaxBodyBytes &&
            (functionsDecoder_.arch == Arch::X86 || functionsDecoder_.arch == Arch::X64) &&
            codeFunctionName_[0] && codeLibraryName_[0] && codeAbi_[0];
        ImGui::BeginDisabled(!canLearn);
        if (ui::AccentButton("Learn complete function", theme::col::accent())) captureLibraryCode(ctx);
        ImGui::EndDisabled();
        if (!codeFunctionComplete_) ImGui::TextColored(theme::col::warn(), "Learning requires a complete function with one contiguous owned body.");
        else if (live_ || ctx.staticBinary().isMappedImage()) ImGui::TextColored(theme::col::warn(), "Select FILE and an on-disk image to learn a function.");
        else if (codeFunctionSize_ < 8 || codeFunctionSize_ > LibraryCodeMaxBodyBytes)
            ImGui::TextColored(theme::col::warn(), "Learning supports complete function bodies from 8 to 4096 bytes.");
        ImGui::TextWrapped("The name and library are your assertion. Learning copies the complete decoded body through its return; calls, indirect jumps and image-relative/absolute memory operands are refused. A match establishes body compatibility with the recorded build, not proof of behavior or vendor identity.");
    } else {
        ImGui::TextWrapped("To learn a known routine, choose Analyze Functions in All Functions, then right-click its row and choose Learn library signature. Assign the known name and library before saving.");
        if (ImGui::Button("Choose a FILE function")) requestedSub_ = 3;
    }
    ImGui::Separator();
    uint64_t removeId = 0;
    if (!codeDatabase_.entries.empty() && ui::BeginDataTable("library_code_catalog", 5,
        ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
        ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX, ImVec2(0, ImGui::GetContentRegionAvail().y))) {
        ImGui::TableSetupColumn("Function");
        ImGui::TableSetupColumn("Library / build");
        ImGui::TableSetupColumn("Arch / ABI");
        ImGui::TableSetupColumn("Bytes", ImGuiTableColumnFlags_WidthFixed, 55.0f * s);
        ImGui::TableSetupColumn("Action", ImGuiTableColumnFlags_WidthFixed, 75.0f * s);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();
        ImGuiListClipper clip;
        clip.Begin(static_cast<int>(codeDatabase_.entries.size()));
        while (clip.Step()) for (int i = clip.DisplayStart; i < clip.DisplayEnd; ++i) {
            const auto& entry = codeDatabase_.entries[static_cast<size_t>(i)];
            const auto& signature = entry.signature;
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0); ImGui::TextUnformatted(signature.functionName.c_str());
            if (ImGui::IsItemHovered()) {
                ImGui::BeginTooltip();
                ImGui::Text("%s", signature.variant.c_str());
                ImGui::TextWrapped("%s", signature.provenance.c_str());
                if (!signature.sourceHash.empty()) ImGui::Text("Source FILE hash: %s", signature.sourceHash.c_str());
                ImGui::TextUnformatted(signature.mask.empty() ? "Exact complete body" : "Masked complete body from imported catalog");
                ImGui::EndTooltip();
            }
            ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(signature.library.c_str());
            ImGui::TableSetColumnIndex(2); ImGui::Text("%s / %s", ArchName(signature.arch), signature.abi.c_str());
            ImGui::TableSetColumnIndex(3); ImGui::Text("%zu", signature.bytes.size());
            ImGui::TableSetColumnIndex(4);
            ImGui::BeginDisabled(busy || workerPending_);
            if (ImGui::SmallButton("Remove")) removeId = entry.id;
            ImGui::EndDisabled();
            ImGui::PopID();
        }
        ui::EndDataTable();
    }
    if (removeId) {
        auto candidate = codeDatabase_;
        std::erase_if(candidate.entries, [&](const auto& entry) { return entry.id == removeId; });
        saveCodeDatabase(std::move(candidate), "Library-code signature removed; active FILE analysis will refresh.");
    }
}

void SigScannerTab::render(AppContext& ctx) {
    pollLibrary(ctx);
    pollCodeDatabase(ctx);
    const DocumentResultIdentity currentIdentity = currentStaticIdentity(ctx);
    const DbgSnapshot snap = ctx.debug.snapshot();
    pollWorker(ctx, currentIdentity, snap);
    if (scanner_.working()) ctx.wantContinuousRedraw = true;
    if (workerPending_) {
        ctx.wantContinuousRedraw = true;
        const auto [done,total] = scanner_.progress();
        progress_ = total ? (float)std::min<double>(1.0, (double)done / (double)total) : 0.0f;
    }
    if (staticResultsOwner_ &&
        !validateStaticSource(ctx, staticResultsOwner_, staticResultsDecoder_, resultsMappedOwner_)) {
        results_.clear();
        resultsFilterDirty_ = true;
        selectedResult_ = -1;
        scanPattern_.clear();
        scanTarget_.clear();
        scanCompleted_ = false;
        staticResultsOwner_ = {};
        resultsLive_ = false;
        resultsLivePid_ = 0;
        resultsLiveGeneration_ = 0;
        truncated_ = false;
        scanPartial_ = false;
        scanCoverageStatus_.clear();
        progress_ = 0.0f;
    }
    if (resultsLive_ &&
        (!snap.attached() || snap.pid != resultsLivePid_ ||
         snap.sessionGeneration != resultsLiveGeneration_)) {
        results_.clear();
        resultsFilterDirty_ = true;
        selectedResult_ = -1;
        scanPattern_.clear();
        scanTarget_.clear();
        scanCompleted_ = false;
        resultsLive_ = false;
        resultsLivePid_ = 0;
        resultsLiveGeneration_ = 0;
        truncated_ = false;
        scanPartial_ = false;
        scanCoverageStatus_.clear();
        progress_ = 0.0f;
    }
    if (functionsOwner_ &&
        !validateStaticSource(ctx, functionsOwner_, functionsDecoder_, functionsMappedOwner_)) {
        functions_.clear();
        codeFunctionSelected_ = false;
        functionsFilterDirty_ = true;
        functionsOwner_ = {};
        analyzeSummary_.clear();
    }
    if (healthOwner_ && !validateStaticSource(ctx, healthOwner_, healthDecoder_, healthMappedOwner_)) {
        for (auto& signature : sigs_) {
            signature.count = -1;
            signature.health = "n/a";
            signature.countCapped = false;
        }
        healthOwner_ = {};
    }

    // A signature created from the Binary View's right-click menu arrives here:
    // load it into the pattern box, jump to Results, and scan immediately.
    if (!ctx.pendingSignature.empty()) {
        // Scan in the mode the signature was built in: a signature captured from the live
        // listing carries runtime bytes that won't match the on-disk image, so it must be
        // scanned against process memory, not the file.
        const bool pendingLive = ctx.pendingSignatureLive;
        if (pendingLive && (!snap.attached() || !DebugTargetIdentityMatches(
                {snap.pid, snap.sessionGeneration}, ctx.pendingSignatureTarget))) {
            ctx.clearPendingSignature();
            ui::Toast(ui::ToastKind::Warn,
                      "Discarded a signature from an older debugger session.");
        } else if (!pendingLive &&
            !SameDocumentResultImage(ctx.pendingSignatureOwner,
                                     currentIdentity)) {
            ctx.clearPendingSignature();
            ui::Toast(ui::ToastKind::Warn,
                      "Discarded a signature from an older static document image.");
        } else {
            selectedSignatureId_ = 0;
            std::string signature = std::move(ctx.pendingSignature);
            ctx.clearPendingSignature();
            live_ = pendingLive;
            patternClipped_ = signature.size() >= sizeof(patternInput_);   // defensive: buffer holds the worst case
            std::snprintf(patternInput_, sizeof(patternInput_), "%s", signature.c_str());
            scan(ctx);   // populate Results (the default sub-tab) right away
        }
    }
    ui::PanelHeader("Signature Scanner", "Byte patterns, uniqueness and functions");
    if (moduleValidationUnavailable_)
        ImGui::TextWrapped("Module ownership could not be checked. Mapped results were retired; retry the operation.");

    if (!ctx.staticBinary().loaded() && !snap.attached()) {
        if (ui::AccentButton("Open Binary...", theme::col::accent())) ctx.openBinaryDialog();
        ui::SameLineIfFits(ImGui::CalcTextSize("Your saved signature library is available below.").x);
        ImGui::PushTextWrapPos();
        ImGui::TextDisabled("Your saved signature library is available below.");
        ImGui::PopTextWrapPos();
    }

    // Source is chosen before computing availability, so mode changes cannot
    // leave the Scan button enabled against the previous source for one frame.
    const float s = theme::UiScale();
    const auto buttonWidth = [](const char* label) {
        return ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2.0f;
    };
    const bool previousLive = live_;
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Scan target");
    ui::SameLineIfFits(buttonWidth("FILE") + ImGui::GetFrameHeight());
    if (ImGui::RadioButton("FILE", !live_)) live_ = false;
    ui::SameLineIfFits(buttonWidth("LIVE") + ImGui::GetFrameHeight());
    if (ImGui::RadioButton("LIVE", live_)) live_ = true;
    ui::ItemTooltip("Scan readable committed memory in the attached debugger session, paused or running.");
    if (previousLive != live_) {
        if (workerPending_) cancelWorker("Scan mode changed; scan cancelled.");
        results_.clear();
        resultsFilterDirty_ = true;
        selectedResult_ = -1;
        scanPattern_.clear();
        scanTarget_.clear();
        scanCompleted_ = false;
        staticResultsOwner_ = {};
        resultsLive_ = live_;
        resultsLivePid_ = 0;
        resultsLiveGeneration_ = 0;
        truncated_ = false;
        scanPartial_ = false;
        scanCoverageStatus_.clear();
        progress_ = 0.0f;
    }
    const bool canScan = live_ ? snap.attached() : ctx.staticBinary().loaded();
    ui::SameLineIfFits(270.0f * s);
    ImGui::PushTextWrapPos();
    if (canScan && live_) ImGui::TextDisabled("Attached process %lu", static_cast<unsigned long>(snap.pid));
    else if (canScan) ImGui::TextDisabled("Current image, including active patches");
    else ImGui::TextDisabled(live_ ? "Attach a process in Communications."
                                  : "Open a binary to scan file bytes.");
    ImGui::PopTextWrapPos();
    ui::SameLineIfFits(100.0f * s);
    ui::StatePill(workerPending_ ? "RUNNING" : scanCompleted_ ? (scanPartial_ ? "PARTIAL" : "COMPLETE") : "IDLE",
        workerPending_ ? theme::col::accent() : scanCompleted_ ? (scanPartial_ ? theme::col::warn() : theme::col::good())
                                                              : theme::col::muted());

    const float scanWidth = buttonWidth("Scan");
    const float inputWidth = ImGui::GetContentRegionAvail().x;
    const bool scanFits = inputWidth >= 360.0f * s + scanWidth;
    ImGui::SetNextItemWidth(std::max(1.0f, inputWidth -
        (scanFits ? scanWidth + ImGui::GetStyle().ItemSpacing.x : 0.0f)));
    ImGui::PushStyleColor(ImGuiCol_FrameBg, theme::col::code());
    ui::PushMono();
    const bool enterScan = ImGui::InputTextWithHint("##pattern", "Byte pattern: 48 89 ?? 24", patternInput_,
        sizeof(patternInput_), ImGuiInputTextFlags_EnterReturnsTrue);
    ui::PopMono();
    ImGui::PopStyleColor();
    if (ImGui::IsItemEdited()) patternClipped_ = false;
    ui::ItemTooltip("Hex byte pairs, with ? or ?? for any byte. Spaces are optional. Press Enter to scan.");
    SigPattern savePattern;
    const bool validPattern = !patternClipped_ && parsePattern(patternInput_, savePattern);
    if (enterScan && canScan && validPattern && !workerPending_) scan(ctx);
    if (scanFits) ImGui::SameLine();
    ImGui::BeginDisabled(!canScan || !validPattern || workerPending_);
    if (ui::AccentButton("Scan###tbib_Scan", theme::col::accent(), !canScan ? "Choose an available FILE or LIVE target."
            : !validPattern ? "Enter valid hex byte pairs and optional ? or ?? wildcards."
            : workerPending_ ? "Wait for the current work or cancel it first."
            : live_ ? "Scan every readable committed region in the captured debugger session."
                    : "Scan the current file image, including enabled patches.")) scan(ctx);
    ImGui::EndDisabled();
    ImGui::PushTextWrapPos();
    if (patternClipped_) ImGui::TextColored(theme::col::warn(), "Pattern was truncated. Edit or replace it before scanning.");
    else if (patternInput_[0] && !validPattern)
        ImGui::TextColored(theme::col::warn(), "Use complete hex byte pairs and ? or ?? wildcard bytes.");
    else if (validPattern) {
        const size_t fixed = static_cast<size_t>(std::count(savePattern.mask.begin(), savePattern.mask.end(), true));
        ImGui::TextDisabled("%zu bytes  /  %zu fixed  /  %zu wildcards", savePattern.size(), fixed, savePattern.size() - fixed);
        if (!fixed) {
            ui::SameLineIfFits(250.0f * s);
            ImGui::TextColored(theme::col::warn(), "All wildcards: every offset can match.");
        }
    }
    ImGui::PopTextWrapPos();

    ImGui::Separator();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Library");
    ui::SameLineIfFits(190.0f * s);
    ImGui::SetNextItemWidth(std::min(190.0f * s, ImGui::GetContentRegionAvail().x));
    ImGui::InputTextWithHint("##signame", "signature name", sigName_, sizeof(sigName_));
    ui::SameLineIfFits(buttonWidth(selectedSignatureId_ ? "Update Sig" : "Save Sig") + ImGui::GetFrameHeight());
    ImGui::BeginDisabled(workerPending_ || libraryBusy() || !libraryReady_ || !validPattern || !sigName_[0]);
    if (ui::ToolbarIconButton(DS_ICON_SAVE, selectedSignatureId_ ? "Update Sig" : "Save Sig",
        "Save this named pattern in your persistent signature library")) {
        auto candidate = librarySnapshot();
        auto existing = std::find_if(candidate.entries.begin(), candidate.entries.end(),
            [&](const auto& entry) { return entry.id == selectedSignatureId_; });
        const bool creating = existing == candidate.entries.end();
        if (creating && (candidate.lastId == UINT64_MAX || candidate.entries.size() >= kMaxLibrarySignatures)) {
            libraryFailed_ = true;
            libraryStatus_ = "The signature library is full or its identities are exhausted.";
        } else {
            LibrarySignature signature;
            if (!creating) signature = *existing;
            else signature.id = ++candidate.lastId;
            signature.name = sigName_; signature.pattern = patternInput_;
            // A changed pattern has new provenance. Retaining just its name
            // preserves the original source instead of relabeling it on reuse.
            if (creating || existing->pattern != signature.pattern) {
                signature.architecture.clear(); signature.sourceHash.clear();
                if (!live_ && ctx.staticBinary().loaded()) {
                    signature.architecture = ArchName(ctx.staticArch());
                    char hash[17]{};
                    std::snprintf(hash, sizeof(hash), "%016llX", static_cast<unsigned long long>(ctx.staticBinary().contentHash()));
                    signature.sourceHash = hash;
                }
            }
            if (creating) candidate.entries.push_back(std::move(signature));
            else *existing = std::move(signature);
            saveLibrary(std::move(candidate), "Signature saved to the library. Recompute health for the current FILE image.");
            requestedSub_ = 2;
        }
    }
    ImGui::EndDisabled();
    if (selectedSignatureId_) {
        ui::SameLineIfFits(buttonWidth("New / save copy"));
        if (ImGui::Button("New / save copy")) selectedSignatureId_ = 0;
    }
    ui::SameLineIfFits(buttonWidth("Import library"));
    ImGui::BeginDisabled(!libraryReady_ || libraryBusy() || workerPending_);
    if (ImGui::Button("Import library")) importLibrary();
    ImGui::EndDisabled();
    ui::SameLineIfFits(buttonWidth("Export library"));
    ImGui::BeginDisabled(!libraryReady_ || libraryBusy());
    if (ImGui::Button("Export library")) exportLibrary();
    ImGui::EndDisabled();
    if (!libraryStatus_.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, libraryFailed_ ? theme::col::bad() : theme::col::muted());
        ImGui::TextWrapped("%s", libraryStatus_.c_str());
        ImGui::PopStyleColor();
    }
    if (libraryRetry_ && !libraryBusy()) {
        if (ImGui::Button("Retry library save")) saveLibrary(*libraryRetry_, "Signature library saved.");
        ui::SameLineIfFits(200.0f * s);
        if (ImGui::Button("Discard pending library change")) {
            libraryRetry_.reset(); libraryFailed_ = false;
            libraryStatus_ = "Pending library change discarded; displayed definitions were kept.";
        }
    }
    if (workerPending_) {
        ui::SameLineIfFits(140.0f * s);
        ImGui::ProgressBar(progress_, ImVec2(140.0f * s, 0));
        ui::SameLineIfFits(80.0f * s);
        if (ImGui::SmallButton("Cancel##sigworker")) cancelWorker();
    }
    if (workerFailure_ && workerStatus_.empty()) {
        ImGui::TextWrapped("Signature work failed or could not be prepared. Retry when resources are available.");
    }
    if (!workerStatus_.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
        ImGui::TextWrapped("%s", workerStatus_.c_str());
        ImGui::PopStyleColor();
    } else if (workerPending_) {
        ui::SameLineIfFits(240.0f * s);
        const char* activity = activeWorkerKind_ == WorkerKind::Health ? "scoring signatures..."
                             : activeWorkerKind_ == WorkerKind::Functions ? "analyzing functions..."
                             : activeWorkerKind_ == WorkerKind::LibraryCapture ? "validating the complete FILE function..."
                             : activeWorkerKind_ == WorkerKind::LiveScan ? "scanning live memory..."
                             : "scanning file...";
        ImGui::TextDisabled("%s", activity);
    }

    if (ImGui::BeginTabBar("sigsub")) {
        const int selectSub = std::exchange(requestedSub_, -1);
        if (ui::BeginCountTabItem("Results", results_.size(), selectSub == 0 ? ImGuiTabItemFlags_SetSelected : 0)) {
            ui::SearchBox("##resultfilter", "Filter location, module or pattern...", resultFilter_,
                          sizeof(resultFilter_), std::min(310.0f * s, ImGui::GetContentRegionAvail().x));
            if (resultsFilterDirty_ || cachedResultFilter_ != resultFilter_) {
                const FunctionFilter filter(resultFilter_);
                visibleResults_.clear();
                visibleResults_.reserve(results_.size());
                for (size_t i = 0; i < results_.size(); ++i) {
                    const auto& result = results_[i];
                    if (filter.matches(result.module, result.sig,
                            result.hasVA ? result.address : result.fileOffset))
                        visibleResults_.push_back(static_cast<int>(i));
                }
                cachedResultFilter_ = resultFilter_;
                resultsFilterDirty_ = false;
            }
            ui::SameLineIfFits(225.0f * s);
            ImGui::TextDisabled("%zu of %zu matches  /  %s", visibleResults_.size(), results_.size(),
                                resultsLive_ ? "LIVE memory" : "FILE image");
            if (!scanCoverageStatus_.empty()) {
                ImGui::PushStyleColor(ImGuiCol_Text,
                    scanPartial_ ? theme::col::warn() : theme::col::muted());
                ImGui::TextWrapped("%s", scanCoverageStatus_.c_str());
                ImGui::PopStyleColor();
            }
            if (!visibleResults_.empty()) {
                ImGui::PushTextWrapPos();
                ImGui::TextDisabled("Select a match to open its location. File-only matches open in Hex. Right-click for copy actions.");
                ImGui::PopTextWrapPos();
            } else if (!results_.empty()) {
                if (ui::EmptyState(DS_ICON_SEARCH, "No matches in this filter",
                        "Try a location, module name or a shorter search. Escape clears the search field.", "Clear filter"))
                    resultFilter_[0] = '\0';
            } else if (workerPending_ && (activeWorkerKind_ == WorkerKind::StaticScan || activeWorkerKind_ == WorkerKind::LiveScan)) {
                ui::EmptyState(DS_ICON_SEARCH, "Scanning for matches",
                    "Results appear when the scan finishes. You can cancel above.");
            } else if (scanCompleted_) {
                ui::EmptyState(DS_ICON_SEARCH, "No byte-pattern matches",
                    scanPartial_ ? "This scan was partial. Review its coverage status before treating zero matches as absence."
                                 : "Check the selected target, shorten the pattern or use ?? for bytes that can change.");
            } else {
                ui::EmptyState(DS_ICON_SEARCH, "Find a byte pattern",
                    "Enter hex bytes above and choose Scan, or select a saved pattern in Sig Health.");
            }
            if (!visibleResults_.empty() && ui::BeginDataTable("res", 3,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
                    ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX,
                    ImVec2(0, ImGui::GetContentRegionAvail().y))) {
                ImGui::TableSetupColumn("Address / file offset", ImGuiTableColumnFlags_WidthFixed, 180.0f * s);
                ImGui::TableSetupColumn("Module / source", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("Pattern", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableHeadersRow();
                ImGuiListClipper clip;   // up to 4096 rows -> only build widgets for the visible ones
                clip.Begin((int)visibleResults_.size());
                const uint64_t publication = resultsPublication_;
                bool retired = false;
                while (!retired && clip.Step())
                    for (int vi = clip.DisplayStart; vi < clip.DisplayEnd; ++vi) {
                        const int i = visibleResults_[static_cast<size_t>(vi)];
                        auto& r = results_[(size_t)i];
                        ImGui::TableNextRow();
                        ImGui::PushID(i);
                        ImGui::TableSetColumnIndex(0);
                        char al[32];
                        std::snprintf(al, sizeof(al), r.hasVA ? "0x%llX" : "File +0x%llX",
                            (unsigned long long)(r.hasVA ? r.address : r.fileOffset));
                        // Live hits are runtime VAs. A file-only match must keep
                        // its offset identity instead of inventing a VA zero.
                        const auto navigate = [&] {
                            navigateResult(ctx, static_cast<size_t>(i), publication);
                        };
                        if (ImGui::Selectable(al, selectedResult_ == i, ImGuiSelectableFlags_SpanAllColumns)) navigate();
                        if (resultsPublication_ != publication) {
                            ImGui::PopID(); retired = true; break;
                        }
                        char popup[64];
                        std::snprintf(popup, sizeof(popup), "##result_actions_%llu", (unsigned long long)publication);
                        if (ImGui::BeginPopupContextItem(popup)) {
                            if (ImGui::MenuItem(r.live ? "Open in Live Assembly" : r.hasVA ? "Open in Binary View" : "Open file offset in Hex")) navigate();
                            if (resultsPublication_ != publication) {
                                ImGui::EndPopup(); ImGui::PopID(); retired = true; break;
                            }
                            ImGui::Separator();
                            if (r.hasVA && ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(al);
                            if (r.hasFileOffset && ImGui::MenuItem("Copy file offset")) {
                                char offset[24];
                                std::snprintf(offset, sizeof(offset), "0x%llX", (unsigned long long)r.fileOffset);
                                ImGui::SetClipboardText(offset);
                            }
                            if (ImGui::MenuItem("Copy pattern")) ImGui::SetClipboardText(r.sig.c_str());
                            if (ImGui::MenuItem("Copy module / source")) ImGui::SetClipboardText(r.module.c_str());
                            ImGui::EndPopup();
                        }
                        ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(r.module.c_str());
                        ui::ItemTooltip(r.module.c_str());
                        ImGui::TableSetColumnIndex(2); ImGui::TextDisabled("%s", r.sig.c_str());
                        // Signatures can be large; the table keeps one clipped row,
                        // and copy preserves the complete pattern without a huge tooltip.
                        ImGui::PopID();
                    }
                clip.End();
                ui::EndDataTable();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Current Scan", nullptr, selectSub == 1 ? ImGuiTabItemFlags_SetSelected : 0)) {
            // The editor stays available while work runs. Display the captured
            // request here, never its subsequently edited name/pattern/target.
            if (workerPending_) {
                const char* activity = activeWorkerKind_ == WorkerKind::Health ? "Checking signature health"
                                     : activeWorkerKind_ == WorkerKind::Functions ? "Analyzing functions"
                                     : activeWorkerKind_ == WorkerKind::LiveScan ? "Scanning LIVE memory"
                                     : "Scanning FILE image";
                ImGui::TextUnformatted(activity);
                ImGui::ProgressBar(progress_, ImVec2(-1, 0));
                const auto [done,total] = scanner_.progress();
                ImGui::TextDisabled("Progress: %llu / %llu work units",
                                    (unsigned long long)done,
                                    (unsigned long long)total);
                if (ImGui::Button("Cancel current work")) cancelWorker();
            } else if (!workerStatus_.empty()) {
                ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
                ImGui::TextWrapped("%s", workerStatus_.c_str());
                ImGui::PopStyleColor();
            } else if (scanCompleted_) {
                ui::StatePill(scanPartial_ ? "PARTIAL" : "COMPLETE",
                              scanPartial_ ? theme::col::warn() : theme::col::good());
                ImGui::Text("%zu matches", results_.size());
                if (!scanCoverageStatus_.empty()) {
                    ImGui::PushStyleColor(ImGuiCol_Text,
                        scanPartial_ ? theme::col::warn() : theme::col::muted());
                    ImGui::TextWrapped("%s", scanCoverageStatus_.c_str());
                    ImGui::PopStyleColor();
                }
            } else {
                ui::EmptyState(DS_ICON_SEARCH, "No scan in progress",
                    "Choose FILE or LIVE, enter a byte pattern and select Scan. Completed work keeps its captured target and pattern here.");
            }
            if (!scanPattern_.empty() && (!workerPending_ || activeWorkerKind_ == WorkerKind::StaticScan || activeWorkerKind_ == WorkerKind::LiveScan)) {
                ImGui::Separator();
                ImGui::TextDisabled("Captured scan target");
                ImGui::TextWrapped("%s", scanTarget_.c_str());
                ImGui::TextDisabled("Captured byte pattern");
                if (ImGui::SmallButton("Copy scanned pattern")) ImGui::SetClipboardText(scanPattern_.c_str());
                ImGui::BeginChild("##captured_pattern", ImVec2(0, std::max(ImGui::GetFrameHeight(),
                                  std::min(130.0f * s, ImGui::GetContentRegionAvail().y))),
                                  ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar);
                ImGui::TextUnformatted(scanPattern_.c_str());
                ImGui::EndChild();
            }
            ImGui::EndTabItem();
        }
        if (ui::BeginCountTabItem("Sig Health", sigs_.size(), selectSub == 2 ? ImGuiTabItemFlags_SetSelected : 0)) {
            ImGui::BeginDisabled(!ctx.staticBinary().loaded() || workerPending_ || !libraryReady_ || libraryBusy());
            if (ui::AccentButton("Recompute health", theme::col::accent())) refreshHealth(ctx);
            ImGui::EndDisabled();
            ui::ItemTooltip("Count each saved pattern against the current FILE image, including active patches. A unique match is a useful signature candidate.");
            ui::SameLineIfFits(300.0f * s);
            ImGui::TextDisabled("%zu saved signatures  /  %s", sigs_.size(), ctx.staticBinary().loaded()
                ? "FILE match counts" : "Open a binary to check uniqueness");
            ImGui::PushTextWrapPos();
            ImGui::TextDisabled("Saved library: select to edit, double-click to scan, right-click to remove. Counts belong to the current FILE image.");
            ImGui::PopTextWrapPos();
            uint64_t removeSignature = 0;
            if (sigs_.empty()) {
                ui::EmptyState(DS_ICON_SEARCH, libraryReady_ ? "Your signature library is empty" : "Loading signature library",
                    libraryReady_ ? "Name and save a pattern above, or import an existing signature library."
                                  : "Saved definitions will appear here when loading finishes.");
            }
            if (!sigs_.empty() && ui::BeginDataTable("health", 4,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
                    ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX,
                    ImVec2(0, ImGui::GetContentRegionAvail().y))) {
                ImGui::TableSetupColumn("Name", ImGuiTableColumnFlags_WidthFixed, 140.0f * s);
                ImGui::TableSetupColumn("Pattern");
                ImGui::TableSetupColumn("Matches", ImGuiTableColumnFlags_WidthFixed, 70.0f * s);
                ImGui::TableSetupColumn("Health", ImGuiTableColumnFlags_WidthFixed, 90.0f * s);
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableHeadersRow();
                ImGuiListClipper clip;
                clip.Begin(static_cast<int>(sigs_.size()));
                while (clip.Step()) for (int index = clip.DisplayStart; index < clip.DisplayEnd; ++index) {
                    auto& s = sigs_[index];
                    ImGui::PushID(index);
                    ImGui::TableNextRow();
                    ImGui::TableSetColumnIndex(0);
                    if (ImGui::Selectable(s.name.empty() ? "(unnamed)" : s.name.c_str(), s.id == selectedSignatureId_,
                            ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowDoubleClick)) {
                        selectedSignatureId_ = s.id;
                        std::snprintf(patternInput_, sizeof(patternInput_), "%s", s.pattern.c_str());
                        std::snprintf(sigName_, sizeof(sigName_), "%s", s.name.c_str());
                        patternClipped_ = s.pattern.size() >= sizeof(patternInput_);
                        if (ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) && canScan && !workerPending_)
                            scan(ctx);
                    }
                    if (ImGui::IsItemHovered() && (!s.architecture.empty() || !s.sourceHash.empty())) {
                        ImGui::SetTooltip("Source architecture: %s\nSource FILE hash: %s\nProvenance is descriptive; scanning uses the selected FILE / Live target.",
                            s.architecture.empty() ? "unspecified" : s.architecture.c_str(),
                            s.sourceHash.empty() ? "unspecified" : s.sourceHash.c_str());
                    }
                    if (ImGui::BeginPopupContextItem("##signature_actions")) {
                        if (ImGui::MenuItem("Scan this pattern", nullptr, false, canScan && !workerPending_)) {
                            selectedSignatureId_ = s.id;
                            std::snprintf(patternInput_, sizeof(patternInput_), "%s", s.pattern.c_str());
                            std::snprintf(sigName_, sizeof(sigName_), "%s", s.name.c_str());
                            patternClipped_ = s.pattern.size() >= sizeof(patternInput_);
                            scan(ctx);
                        }
                        if (ImGui::MenuItem("Copy pattern")) ImGui::SetClipboardText(s.pattern.c_str());
                        ImGui::Separator();
                        if (ImGui::MenuItem("Remove from library", nullptr, false, !libraryBusy() && !workerPending_))
                            removeSignature = s.id;
                        ImGui::EndPopup();
                    }
                    ImGui::TableSetColumnIndex(1); ImGui::TextDisabled("%s", s.pattern.c_str());
                    ImGui::TableSetColumnIndex(2);
                    if (s.count < 0) ImGui::TextDisabled("-");
                    else if (s.countCapped) ImGui::Text("%d+", s.count);
                    else                     ImGui::Text("%d", s.count);
                    ImGui::TableSetColumnIndex(3);
                    ImVec4 col = s.health == "unique"   ? theme::col::good()
                               : s.health == "multiple" ? theme::col::warn()
                               : s.health == "none" || s.health == "malformed" ? theme::col::bad()
                               : theme::col::muted();
                    ImGui::TextColored(col, "%s", s.health.c_str());
                    ImGui::PopID();
                }
                ui::EndDataTable();
            }
            if (removeSignature) {
                auto candidate = librarySnapshot();
                std::erase_if(candidate.entries, [&](const auto& entry) { return entry.id == removeSignature; });
                saveLibrary(std::move(candidate), "Signature removed from the saved library.");
            }
            ImGui::EndTabItem();
        }
        if (ui::BeginCountTabItem("All Functions", functions_.size(), selectSub == 3 ? ImGuiTabItemFlags_SetSelected : 0)) {
            ImGui::BeginDisabled(!ctx.staticBinary().loaded() ||
                                 !ctx.staticDisassembler() || workerPending_);
            if (ui::AccentButton("Analyze Functions", theme::col::accent())) {
                analyzeFunctions(ctx);
            }
            ImGui::EndDisabled();
            ui::SameLineIfFits(290.0f * s);
            ui::SearchBox("##fnfilter", "Filter function name or address...", fnFilter_, sizeof(fnFilter_),
                          std::min(290.0f * s, ImGui::GetContentRegionAvail().x));
            ui::ItemTooltip("Search names and hex addresses, ignoring case. Space-separated terms are combined; use -term to exclude and quotes for phrases. Escape clears the search.");
            if (functionsFilterDirty_ || cachedFnFilter_ != fnFilter_) {
                const FunctionFilter filter(fnFilter_);
                visibleFunctions_.clear();
                visibleFunctions_.reserve(functions_.size());
                for (size_t i = 0; i < functions_.size(); ++i) {
                    const auto& function = functions_[i];
                    if (filter.matches(function.name, {}, function.address))
                        visibleFunctions_.push_back(static_cast<int>(i));
                }
                cachedFnFilter_ = fnFilter_;
                functionsFilterDirty_ = false;
            }
            ui::SameLineIfFits(190.0f * s);
            ImGui::TextDisabled("%zu of %zu functions", visibleFunctions_.size(), functions_.size());
            ImGui::PushTextWrapPos();
            if (!analyzeSummary_.empty()) ImGui::TextDisabled("%s", analyzeSummary_.c_str());
            else ImGui::TextDisabled("Discover function candidates in the current FILE image, then select an address to inspect it.");
            ImGui::PopTextWrapPos();

            if (visibleFunctions_.empty()) {
                if (!functions_.empty()) {
                    if (ui::EmptyState(DS_ICON_SEARCH, "No functions match this filter",
                            "Try a shorter name or a hex address. Escape clears the search field.", "Clear filter"))
                        fnFilter_[0] = '\0';
                } else if (workerPending_ && activeWorkerKind_ == WorkerKind::Functions) {
                    ui::EmptyState(DS_ICON_SEARCH, "Discovering functions", "The analysis runs in the background. You can cancel above.");
                } else {
                    ui::EmptyState(DS_ICON_SEARCH, functionsOwner_ ? "No function candidates found" : "Explore the file's functions",
                        !ctx.staticBinary().loaded() ? "Open a binary, then choose Analyze Functions."
                        : functionsOwner_ ? "Check the selected architecture and the file's executable mappings."
                                          : "Choose Analyze Functions to build the list for this FILE image.");
                }
            }
            if (!visibleFunctions_.empty() && ui::BeginDataTable("fns", 3,
                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_ScrollY |
                    ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollX,
                    ImVec2(0, ImGui::GetContentRegionAvail().y))) {
                ImGui::TableSetupColumn("Address", ImGuiTableColumnFlags_WidthFixed, 160.0f * s);
                ImGui::TableSetupColumn("Name");
                ImGui::TableSetupColumn("Size", ImGuiTableColumnFlags_WidthFixed, 70.0f * s);
                ImGui::TableSetupScrollFreeze(0, 1);
                ImGui::TableHeadersRow();
                ImGuiListClipper clip;
                clip.Begin((int)visibleFunctions_.size());
                const uint64_t publication = functionsPublication_;
                bool retired = false;
                while (!retired && clip.Step())
                    for (int vi = clip.DisplayStart; vi < clip.DisplayEnd; ++vi) {
                        const size_t functionIndex = (size_t)visibleFunctions_[(size_t)vi];
                        auto& f = functions_[functionIndex];
                        ImGui::TableNextRow();
                        ImGui::PushID((void*)(uintptr_t)f.address);
                        ImGui::TableSetColumnIndex(0);
                        char al[24]; std::snprintf(al, sizeof(al), "0x%llX", (unsigned long long)f.address);
                        if (ImGui::Selectable(al, false, ImGuiSelectableFlags_SpanAllColumns)) navigateFunction(ctx, functionIndex, publication);
                        if (functionsPublication_ != publication) {
                            ImGui::PopID(); retired = true; break;
                        }
                        char popup[64];
                        std::snprintf(popup, sizeof(popup), "##function_actions_%llu", (unsigned long long)publication);
                        if (ImGui::BeginPopupContextItem(popup)) {
                            if (ImGui::MenuItem("Open in Binary View")) navigateFunction(ctx, functionIndex, publication);
                            if (functionsPublication_ != publication) {
                                ImGui::EndPopup(); ImGui::PopID(); retired = true; break;
                            }
                            if (ImGui::MenuItem("Learn library signature")) {
                                codeFunctionSelected_ = true;
                                codeFunctionAddress_ = f.address;
                                codeFunctionSize_ = f.size;
                                codeFunctionComplete_ = f.completeBody;
                                std::snprintf(codeFunctionName_, sizeof(codeFunctionName_), "%s", f.name.c_str());
                                requestedSub_ = 4;
                            }
                            ImGui::Separator();
                            if (ImGui::MenuItem("Copy address")) ImGui::SetClipboardText(al);
                            if (ImGui::MenuItem("Copy function name")) ImGui::SetClipboardText(f.name.c_str());
                            ImGui::EndPopup();
                        }
                        ImGui::TableSetColumnIndex(1); ImGui::TextUnformatted(f.name.c_str());
                        ui::ItemTooltip(f.name.c_str());
                        ImGui::TableSetColumnIndex(2); ImGui::Text("%u", f.size);
                        ImGui::PopID();
                    }
                clip.End();
                ui::EndDataTable();
            }
            ImGui::EndTabItem();
        }
        if (ui::BeginCountTabItem("Library Code", codeDatabase_.entries.size(), selectSub == 4 ? ImGuiTabItemFlags_SetSelected : 0)) {
            renderCodeDatabase(ctx);
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
}

} // namespace ds
