#include "BinaryViewTab.h"
#include "../Core/AddressSpan.h"
#include "../Core/PatchSet.h"
#include "../Disasm/DisassemblerFactory.h"
#include "../Core/StartupRequirements.h"
#include "../Ui/Theme.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Widgets.h"
#include "imgui.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <thread>
#include <unordered_set>

namespace ds {

namespace {

constexpr uint32_t kPrereqJobOverview            = 1u << 0;
constexpr uint32_t kPrereqJobCrackmeHelper       = 1u << 1;
constexpr uint32_t kPrereqJobStateGraphAndBranch = 1u << 2;
constexpr uint32_t kPrereqJobTargetTrace         = 1u << 3;
constexpr uint32_t kPrereqJobPatchVerify         = 1u << 4;

std::vector<uint8_t> reconstructPristineBytesFromPatches(
    const BinaryFile& bin,
    const std::vector<PjPatch>& patches) {
    // Avoid copying 80+ MB binary buffers when no patches exist:
    // analyzers treat an empty pristineBytes span as pristine.
    if (bin.isMappedImage() || patches.empty()) return {};
    std::vector<uint8_t> pristine = bin.bytes();
    for (auto it = patches.rbegin(); it != patches.rend(); ++it) {
        const auto& p = *it;
        if (p.orig.empty()) continue;
        uint64_t off = 0;
        if (bin.vaToOffset(p.address, off) && off <= pristine.size() &&
            p.orig.size() <= pristine.size() - static_cast<size_t>(off)) {
            std::memcpy(pristine.data() + static_cast<size_t>(off), p.orig.data(), p.orig.size());
        }
    }
    return pristine;
}

bool isPrereqPatchSetEnabled(const ProjectState& project, uint64_t setId) {
    if (project.patchRecoveryPending) return false;
    if (setId == kUngroupedPatchSetId) return true;
    const PjPatchSet* set = FindPatchSet(project.patchSets, setId);
    return set && set->enabled;
}

std::string prereqPatchSetName(const ProjectState& project, uint64_t setId) {
    if (setId == kUngroupedPatchSetId) return "Ungrouped";
    const PjPatchSet* set = FindPatchSet(project.patchSets, setId);
    return set && !set->name.empty() ? set->name : ("Set #" + std::to_string(setId));
}

std::string formatPrereqPatchDeliveryNotice(
    const AppContext& ctx,
    const DbgSnapshot* frameSnap,
    uint64_t patchSetId,
    bool liveRequested,
    bool livePending,
    bool& outOk) {
    if (!isPrereqPatchSetEnabled(ctx.staticProject(), patchSetId)) {
        outOk = false;
        return " [WARNING: Recorded into a DISABLED patch set — enable that patch set in the Patches tab or this patch will NOT modify bytes!]";
    }
    if (liveRequested && livePending) {
        return " [Queued for FILE + LIVE paused process memory — awaiting live write verification.]";
    }
    if (frameSnap && frameSnap->attached()) {
        uint64_t rtBase = 0, rtSize = 0;
        const bool exactMatch = ctx.debuggerRuntimeImage(*frameSnap, rtBase, rtSize);
        if (!exactMatch) {
            return " [Staged in static/unpacked FILE memory only (attached live process untouched) — use Save Patched Binary As, Repack & Continue Testing, or Export Patch Launcher (.cmd) to test.]";
        }
        if (frameSnap->state != DbgState::Paused) {
            return " [Staged in static FILE memory only — attached process is RUNNING (pause debugger to patch live memory, or Save Patched Binary As / Export Launcher to run the patched executable).]";
        }
    }
    return " [Staged in memory only (original .exe on disk is untouched) — click 'Save Patched Binary As...' or 'Export Patch Launcher (.cmd)...' to run the patched executable.]";
}

std::string formatBytesHexShort(std::span<const uint8_t> bytes) {
    std::string out;
    out.reserve(bytes.size() * 3);
    char b[8];
    for (size_t i = 0; i < bytes.size(); ++i) {
        if (i > 0) out.push_back(' ');
        std::snprintf(b, sizeof(b), "%02X", static_cast<unsigned>(bytes[i]));
        out += b;
    }
    return out;
}

const SwBreakpointInfo* findLiveBreakpoint(const DbgSnapshot& snap, uint64_t va) {
    const auto it = std::find_if(snap.breakpoints.begin(), snap.breakpoints.end(),
                                 [va](const SwBreakpointInfo& bp) { return bp.address == va; });
    return it != snap.breakpoints.end() ? &(*it) : nullptr;
}

} // namespace

struct BinaryViewTab::PrereqAsyncService {
    struct Request {
        uint64_t token = 0;
        uint32_t jobMask = 0;
        DocumentResultIdentity owner;
        uint64_t imageRevision = 0;
        uint64_t functionsGen = 0;
        std::shared_ptr<const BinaryFile> binarySnap;
        DecoderConfig decoderConfig;
        PackerReport packer;
        std::vector<PjPatch> patches;
        std::vector<StartupFunctionSpan> funcSpans;
        std::vector<StartupFunctionSpan> overviewFuncSpans;
        std::vector<StartupStringRef> strRefs;
        std::vector<StartupStringRef> overviewStrRefs;
        std::vector<uint64_t> seedKnownRefs;
        uint64_t seedVA = 0;
        std::string seedLabel;
        std::string keywordQuery;
        BranchSteeringGoal goal = BranchSteeringGoal::AvoidTarget;
        bool exactCaseOnly = false;
        CrackmeLoginHashHelperRequest crackmeReq;
        std::vector<PatchVerificationInputRecord> verifyPatchRecords;
        bool autoEnableOverlay = false;
        uint64_t autoSelectGateVA = 0;
    };

    struct Result {
        uint64_t token = 0;
        DocumentResultIdentity owner;
        uint64_t imageRevision = 0;
        uint64_t functionsGen = 0;
        uint64_t seedVA = 0;
        std::string seedLabel;
        BranchSteeringGoal goal = BranchSteeringGoal::AvoidTarget;
        bool hasOverview = false;
        StartupRequirementsReport prereqReport;
        bool hasCrackmeHelper = false;
        CrackmeLoginHashHelperReport crackmeReport;
        bool hasStateGraphAndBranch = false;
        StartupStateDependencyGraph stateGraph;
        MultiBranchPathReport branchDecision;
        DisasmBranchOverlay disasmBranchOverlay;
        std::vector<KeywordFunctionCandidate> keywordCandidates;
        bool hasTargetTrace = false;
        StartupDependencyTrace customTrace;
        StagePrerequisiteDiagnosis stageDiag;
        std::vector<StringGateRoute> stringGates;
        bool hasPatchVerify = false;
        size_t patchVerifyPatchCount = 0;
        PatchVerificationReport patchVerifyReport;
        bool autoEnableOverlay = false;
        uint64_t autoSelectGateVA = 0;
        double elapsedMs = 0.0;
    };

    std::mutex mutex;
    std::condition_variable cv;
    std::atomic<uint64_t> latestToken{0};
    bool stop = false;
    bool hasPending = false;
    Request pending;
    bool hasCompleted = false;
    Result completed;
    std::thread worker;

    PrereqAsyncService() {
        worker = std::thread([this]() { runLoop(); });
    }

    ~PrereqAsyncService() {
        {
            std::lock_guard<std::mutex> lock(mutex);
            stop = true;
            hasPending = false;
            latestToken.fetch_add(1, std::memory_order_release);
        }
        cv.notify_all();
        if (worker.joinable()) worker.join();
    }

    uint64_t submit(Request req) {
        const uint64_t tok = latestToken.fetch_add(1, std::memory_order_acq_rel) + 1;
        req.token = tok;
        {
            std::lock_guard<std::mutex> lock(mutex);
            pending = std::move(req);
            hasPending = true;
            hasCompleted = false;
        }
        cv.notify_one();
        return tok;
    }

    void retire() {
        latestToken.fetch_add(1, std::memory_order_acq_rel);
        std::lock_guard<std::mutex> lock(mutex);
        hasPending = false;
        hasCompleted = false;
    }

    bool takeCompleted(Result& out) {
        std::lock_guard<std::mutex> lock(mutex);
        if (!hasCompleted) return false;
        out = std::move(completed);
        hasCompleted = false;
        return true;
    }

    void runLoop() {
        for (;;) {
            Request job;
            {
                std::unique_lock<std::mutex> lock(mutex);
                cv.wait(lock, [this]() { return stop || hasPending; });
                if (stop) return;
                job = std::move(pending);
                hasPending = false;
            }
            if (!job.binarySnap || !job.binarySnap->loaded()) continue;
            if (latestToken.load(std::memory_order_acquire) != job.token) continue;

            const auto t0 = std::chrono::steady_clock::now();
            const BinaryFile& bin = *job.binarySnap;
            std::unique_ptr<IDisassembler> disasm = MakeDisassembler(job.decoderConfig);
            const std::vector<uint8_t> pristine = reconstructPristineBytesFromPatches(bin, job.patches);

            // If Strings sidebar was in LIVE mode, harvest bounded static strings inside the worker
            // thread so auto-discovery still works without ever scanning on the UI thread.
            if (job.strRefs.empty() && ((job.jobMask & (kPrereqJobStateGraphAndBranch | kPrereqJobTargetTrace | kPrereqJobPatchVerify)) != 0)) {
                for (const auto& sec : bin.sections()) {
                    if (sec.executable) continue;
                    uint64_t secVA = 0;
                    if (!CheckedAddressAdd(bin.imageBase(), sec.virtualAddress, secVA)) continue;
                    size_t avail = 0;
                    const uint8_t* ptr = bin.ptrFromVA(secVA, avail);
                    if (!ptr || avail < 8) continue;
                    const size_t scanLen = (std::min)(avail, size_t{2u * 1024u * 1024u});
                    size_t i = 0;
                    while (i < scanLen && job.strRefs.size() < 4096) {
                        if (ptr[i] >= 0x20u && ptr[i] <= 0x7Eu) {
                            const size_t start = i;
                            while (i < scanLen && ptr[i] >= 0x20u && ptr[i] <= 0x7Eu && (i - start) < 200)
                                ++i;
                            if (i - start >= 8 && (i >= scanLen || ptr[i] == 0)) {
                                job.strRefs.push_back({ secVA + start, std::string(reinterpret_cast<const char*>(ptr + start), i - start) });
                            }
                        } else {
                            ++i;
                        }
                    }
                }
            }

            Result res;
            res.token = job.token;
            res.owner = job.owner;
            res.imageRevision = job.imageRevision;
            res.functionsGen = job.functionsGen;
            res.seedVA = job.seedVA;
            res.seedLabel = job.seedLabel;
            res.goal = job.goal;
            res.autoEnableOverlay = job.autoEnableOverlay;
            res.autoSelectGateVA = job.autoSelectGateVA;

            auto isSuperseded = [&]() -> bool {
                return latestToken.load(std::memory_order_acquire) != job.token;
            };

            try {
                if ((job.jobMask & kPrereqJobOverview) != 0 && !isSuperseded()) {
                    res.prereqReport = AnalyzeStartupRequirements(
                        bin, disasm.get(), job.packer, pristine, job.overviewFuncSpans, job.overviewStrRefs);
                    res.hasOverview = true;
                }

                if ((job.jobMask & kPrereqJobCrackmeHelper) != 0 && !isSuperseded()) {
                    res.crackmeReport = AnalyzeAndBuildCrackmeLoginHashPlan(
                        bin, disasm.get(), pristine, job.funcSpans, job.overviewStrRefs, job.crackmeReq);
                    res.hasCrackmeHelper = true;
                }

                if ((job.jobMask & kPrereqJobTargetTrace) != 0 && job.seedVA != 0 && !isSuperseded()) {
                    res.customTrace = TracePrerequisiteStateDependency(
                        bin, disasm.get(), job.seedVA, job.funcSpans, job.strRefs, job.seedLabel);
                    if (!isSuperseded()) {
                        res.stageDiag = DiagnoseUnstartedFunctionPrerequisites(
                            bin, disasm.get(), job.seedVA, pristine, job.funcSpans, job.strRefs, job.seedKnownRefs);
                    }
                    if (!isSuperseded()) {
                        res.stringGates = FindGatesRoutingToString(
                            bin, disasm.get(), job.seedVA, job.funcSpans, job.seedKnownRefs, job.seedLabel, pristine);
                        res.hasTargetTrace = true;
                    }
                }

                if ((job.jobMask & kPrereqJobStateGraphAndBranch) != 0 && !isSuperseded()) {
                    res.stateGraph = BuildStartupStateDependencyGraph(
                        bin, disasm.get(), pristine, job.funcSpans, job.strRefs,
                        job.seedVA, job.seedLabel, 12, job.seedKnownRefs);
                    if (!isSuperseded()) {
                        res.branchDecision = AnalyzeMultiBranchStringPaths(
                            bin, disasm.get(), pristine, job.funcSpans, job.strRefs,
                            job.seedVA, job.seedLabel, job.seedKnownRefs, job.goal, job.exactCaseOnly);
                        res.disasmBranchOverlay = BuildDisasmBranchOverlay(bin, res.branchDecision);
                        res.keywordCandidates = FindKeywordRelatedFunctions(job.keywordQuery, job.funcSpans, 12);
                        res.hasStateGraphAndBranch = true;
                    }
                }

                if ((job.jobMask & kPrereqJobPatchVerify) != 0 && !isSuperseded()) {
                    res.patchVerifyReport = VerifyAppliedPatchesAndCrashRisks(
                        bin, disasm.get(), pristine, job.verifyPatchRecords, job.funcSpans, job.strRefs);
                    res.patchVerifyPatchCount = job.verifyPatchRecords.size();
                    res.hasPatchVerify = true;
                }
            } catch (...) {
                // Publish an empty completion for this token so UI clears busy state without terminating the process.
            }

            const auto t1 = std::chrono::steady_clock::now();
            res.elapsedMs = std::chrono::duration<double, std::milli>(t1 - t0).count();

            if (!isSuperseded()) {
                std::lock_guard<std::mutex> lock(mutex);
                if (latestToken.load(std::memory_order_acquire) == job.token) {
                    completed = std::move(res);
                    hasCompleted = true;
                }
            }
        }
    }
};

BinaryViewTab::BinaryViewTab(DocumentId documentId) : documentId_(documentId) {}
BinaryViewTab::~BinaryViewTab() = default;

void BinaryViewTab::retirePrereqAsyncWork() {
    if (prereqAsync_) prereqAsync_->retire();
    prereqAsyncBusy_ = false;
    prereqAsyncStage_.clear();
    prereqOverviewReqOwner_ = {};
    prereqOverviewReqRev_ = ~0ull;
    prereqCrackmeReqOwner_ = {};
    prereqCrackmeReqRev_ = ~0ull;
    prereqGraphReqOwner_ = {};
    prereqGraphReqRev_ = ~0ull;
    prereqVerifyReqOwner_ = {};
    prereqVerifyReqRev_ = ~0ull;
    prereqVerifyReqCount_ = ~size_t{0};
}

void BinaryViewTab::closePrereqAsyncWork() {
    retirePrereqAsyncWork();
    prereqAsync_.reset();
}

void BinaryViewTab::pollPrereqAsyncResults(AppContext& ctx) {
    if (!prereqAsync_) return;
    if (prereqAsyncBusy_) {
        ctx.wantContinuousRedraw = true;
    }
    PrereqAsyncService::Result res;
    if (!prereqAsync_->takeCompleted(res)) return;

    if (res.token != prereqAsyncToken_) return;
    prereqAsyncBusy_ = false;
    prereqAsyncStage_.clear();
    prereqLastElapsedMs_ = res.elapsedMs;

    const BinaryFile& bin = ctx.staticBinary();
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    if (!bin.loaded() ||
        !SameDocumentResultImage(res.owner, curOwner) ||
        res.imageRevision != bin.imageRevision()) {
        return;
    }

    if (res.hasOverview) {
        prereqReport_ = std::move(res.prereqReport);
        prereqOwner_ = res.owner;
        prereqFunctionsGen_ = res.functionsGen;
        prereqImageRevision_ = res.imageRevision;
        prereqValidationDirty_ = true;
        prereqSmoke_ = {};
    }

    if (res.hasCrackmeHelper) {
        crackmeHelperReport_ = std::move(res.crackmeReport);
        crackmeHelperOwner_ = res.owner;
        crackmeHelperImageRev_ = res.imageRevision;
        crackmeHelperDirty_ = false;
        crackmeStepSelected_.resize(crackmeHelperReport_.patchSteps.size(), 1);
        for (size_t i = 0; i < crackmeHelperReport_.patchSteps.size(); ++i) {
            crackmeStepSelected_[i] = crackmeHelperReport_.patchSteps[i].safeDefault ? 1 : 0;
        }
    }

    if (res.hasTargetTrace) {
        prereqCustomTrace_ = std::move(res.customTrace);
        prereqStageDiag_ = std::move(res.stageDiag);
        prereqStringGates_ = std::move(res.stringGates);
        if (!prereqCustomTrace_.valid && !prereqStageDiag_.valid && prereqStringGates_.empty() &&
            (!res.hasStateGraphAndBranch || !res.stateGraph.valid)) {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = "No global state flag check, stage starter, or controlling gate found for the supplied target.";
        }
    }

    if (res.hasStateGraphAndBranch) {
        stateGraph_ = std::move(res.stateGraph);
        stateGraphOwner_ = res.owner;
        stateGraphImageRev_ = res.imageRevision;
        stateGraphSeedVA_ = res.seedVA;
        stateGraphSeedLabel_ = res.seedLabel;
        stateGraphSelectedNode_ = stateGraph_.nodes.empty() ? -1 : 0;
        stateGraphNeedFit_ = true;
        stateGraphAutoBuilt_ = true;

        branchDecision_ = std::move(res.branchDecision);
        branchDecisionOwner_ = res.owner;
        branchDecisionImageRev_ = res.imageRevision;
        branchDecisionSelected_ = branchDecision_.bestPathIndex >= 0
            ? branchDecision_.bestPathIndex
            : (branchDecision_.paths.empty() ? -1 : 0);

        disasmBranchOverlay_ = std::move(res.disasmBranchOverlay);
        disasmBranchOverlaySelected_ = disasmBranchOverlay_.valid
            ? (branchDecisionSelected_ >= 0 && branchDecisionSelected_ < static_cast<int>(disasmBranchOverlay_.tracks.size())
                ? branchDecisionSelected_ : 0)
            : -1;
        disasmBranchWaypointCursor_ = 0;
        if (res.autoEnableOverlay && disasmBranchOverlay_.valid) {
            disasmBranchOverlayEnabled_ = true;
            if (res.autoSelectGateVA != 0) {
                for (int ti = 0; ti < static_cast<int>(disasmBranchOverlay_.tracks.size()); ++ti) {
                    if (disasmBranchOverlay_.tracks[static_cast<size_t>(ti)].gateVA == res.autoSelectGateVA) {
                        disasmBranchOverlaySelected_ = ti;
                        branchDecisionSelected_ = ti;
                        break;
                    }
                }
            }
        }
        prereqKeywordCandidates_ = std::move(res.keywordCandidates);
    }

    if (res.hasPatchVerify) {
        patchVerifyReport_ = std::move(res.patchVerifyReport);
        patchVerifyOwner_ = res.owner;
        patchVerifyImageRev_ = res.imageRevision;
        patchVerifyPatchCount_ = res.patchVerifyPatchCount;
        patchVerifyDirty_ = false;
        if (patchVerifySelected_ < 0 ||
            patchVerifySelected_ >= static_cast<int>(patchVerifyReport_.entries.size())) {
            patchVerifySelected_ = -1;
            for (int i = 0; i < static_cast<int>(patchVerifyReport_.entries.size()); ++i) {
                const auto sev = patchVerifyReport_.entries[static_cast<size_t>(i)].severity;
                if (sev == PatchVerifySeverity::Error || sev == PatchVerifySeverity::CrashRisk) {
                    patchVerifySelected_ = i;
                    break;
                }
            }
            if (patchVerifySelected_ < 0 && !patchVerifyReport_.entries.empty()) {
                patchVerifySelected_ = 0;
            }
        }
    }
}

void BinaryViewTab::schedulePrereqWork(
    AppContext& ctx,
    uint32_t jobMask,
    uint64_t seedVA,
    const std::string& seedLabel,
    bool autoEnableOverlay,
    uint64_t autoSelectGateVA) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || jobMask == 0) return;
    if (!prereqAsync_) prereqAsync_ = std::make_unique<PrereqAsyncService>();

    PrereqAsyncService::Request req;
    req.jobMask = jobMask;
    req.owner = ctx.staticResultIdentity();
    req.imageRevision = bin.imageRevision();
    req.functionsGen = functionsGen_;
    req.binarySnap = bin.snapshot(); // O(1) copy-on-write snapshot; zero buffer copy on UI thread!
    req.decoderConfig = ctx.staticDecoderConfig();
    req.packer = ctx.staticRuntimeMetadata().packer;
    req.patches = ctx.staticProject().patches;
    req.seedVA = seedVA;
    req.seedLabel = seedLabel;
    req.goal = branchSteeringGoal_;
    req.autoEnableOverlay = autoEnableOverlay;
    req.autoSelectGateVA = autoSelectGateVA;
    req.keywordQuery = !seedLabel.empty() ? seedLabel : std::string(prereqTraceTarget_);

    // Capture lightweight function metadata on UI thread
    req.funcSpans.reserve(functions_.size());
    for (const auto& f : functions_) {
        const std::string custom = annName(ctx, f.address);
        req.funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
    }

    // Prioritize up to 256 high-signal functions when Overview is requested
    if ((jobMask & kPrereqJobOverview) != 0) {
        constexpr size_t kMaxPrerequisiteFunctions = 256;
        const uint64_t entryVa = bin.hasEntryPoint() ? bin.entryPointVA() : 0;
        auto scoreFunctionForPrereq = [&](const StartupFunctionSpan& f) -> int {
            int score = 0;
            if (entryVa && f.address == entryVa) score += 1000;
            std::string ln = f.name;
            for (char& ch : ln) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            const bool isCrt =
                ln.rfind("__scrt", 0) == 0 || ln.rfind("__security", 0) == 0 ||
                ln.rfind("_crt", 0) == 0 || ln.rfind("crt_", 0) == 0 ||
                ln.rfind("___", 0) == 0 || ln.find("unwind") != std::string::npos;
            if (!isCrt) score += 40;
            if (ln.rfind("sub_", 0) != 0 && !ln.empty()) score += 80;
            static const char* const kHighValueKeywords[] = {
                "login", "auth", "hash", "user", "pass", "key", "licen", "serial",
                "check", "verify", "valid", "init", "start", "stage", "page", "dialog",
                "wndproc", "worker", "thread", "timer", "crypto", "crc", "unlock", "gate"
            };
            for (const char* kw : kHighValueKeywords) {
                if (ln.find(kw) != std::string::npos) {
                    score += 220;
                    break;
                }
            }
            if (f.size >= 24 && f.size <= 8192) score += 20;
            return score;
        };
        std::vector<std::pair<int, size_t>> scored;
        scored.reserve(req.funcSpans.size());
        for (size_t i = 0; i < req.funcSpans.size(); ++i) {
            scored.emplace_back(scoreFunctionForPrereq(req.funcSpans[i]), i);
        }
        if (scored.size() > kMaxPrerequisiteFunctions) {
            std::partial_sort(scored.begin(), scored.begin() + kMaxPrerequisiteFunctions, scored.end(),
                              [&](const auto& a, const auto& b) {
                                  if (a.first != b.first) return a.first > b.first;
                                  return req.funcSpans[a.second].address < req.funcSpans[b.second].address;
                              });
            scored.resize(kMaxPrerequisiteFunctions);
        }
        req.overviewFuncSpans.reserve(scored.size());
        for (const auto& s : scored) req.overviewFuncSpans.push_back(req.funcSpans[s.second]);

        prereqOverviewReqOwner_ = req.owner;
        prereqOverviewReqRev_ = req.imageRevision;
        prereqOverviewReqFnGen_ = req.functionsGen;
    }

    // Capture strings (cap to 16384 for tracer, 2048 for overview/helper), but ALWAYS include
    // seedVA and any strings matching seedLabel / prereqTraceTarget_ across the entire table first
    // so large binaries (>16k strings) never silently drop case variants or the requested target string.
    req.exactCaseOnly = branchSteeringExactCase_;
    if (!stringsLive_ && !strings_.empty()) {
        constexpr size_t kMaxTracerStrings = 16384;
        req.strRefs.reserve((std::min)(strings_.size(), kMaxTracerStrings));
        std::unordered_set<uint64_t> addedStrVAs;
        auto toLowerStr = [](std::string s) {
            for (char& ch : s) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            return s;
        };
        const std::string lowSeedLbl = toLowerStr(seedLabel);
        const std::string lowQueryTxt = toLowerStr(prereqTraceTarget_);
        if (seedVA != 0 || !lowSeedLbl.empty() || !lowQueryTxt.empty()) {
            for (const auto& s : strings_) {
                if (req.strRefs.size() >= kMaxTracerStrings) break;
                const bool hitVA = (seedVA != 0 && s.address == seedVA);
                bool hitTxt = false;
                if (!hitVA && (!lowSeedLbl.empty() || !lowQueryTxt.empty())) {
                    const std::string ls = toLowerStr(s.text);
                    if (!lowSeedLbl.empty() && ls.find(lowSeedLbl) != std::string::npos) hitTxt = true;
                    else if (!lowQueryTxt.empty() && ls.find(lowQueryTxt) != std::string::npos) hitTxt = true;
                }
                if ((hitVA || hitTxt) && addedStrVAs.insert(s.address).second) {
                    req.strRefs.push_back({ s.address, s.text });
                }
            }
        }
        for (const auto& s : strings_) {
            if (req.strRefs.size() >= kMaxTracerStrings) break;
            if (addedStrVAs.insert(s.address).second) {
                req.strRefs.push_back({ s.address, s.text });
            }
        }
    }
    if ((jobMask & (kPrereqJobOverview | kPrereqJobCrackmeHelper)) != 0) {
        const size_t ovCap = (std::min)(req.strRefs.size(), size_t{2048});
        req.overviewStrRefs.assign(req.strRefs.begin(), req.strRefs.begin() + static_cast<ptrdiff_t>(ovCap));
    }

    if ((jobMask & kPrereqJobCrackmeHelper) != 0) {
        auto resolveHintTextToVA = [&](const char* text) -> uint64_t {
            if (!text || text[0] == '\0') return 0;
            const std::string q(text);
            char* endPtr = nullptr;
            const uint64_t parsed = std::strtoull(q.c_str(), &endPtr, 16);
            if (endPtr && endPtr != q.c_str() && *endPtr == '\0' && parsed != 0) return parsed;
            std::string lq = q;
            for (char& ch : lq) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            for (const auto& f : req.funcSpans) {
                std::string lf = f.name;
                for (char& ch : lf) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (lf.find(lq) != std::string::npos) return f.address;
            }
            for (const auto& s : req.overviewStrRefs) {
                std::string ls = s.text;
                for (char& ch : ls) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (ls.find(lq) != std::string::npos) return s.address;
            }
            return 0;
        };
        req.crackmeReq.loginHintVA = resolveHintTextToVA(crackmeLoginHint_);
        req.crackmeReq.hashStageHintVA = resolveHintTextToVA(crackmeHashHint_);
        req.crackmeReq.compareGateHintVA = resolveHintTextToVA(crackmeCompareHint_);
        req.crackmeReq.passStringHint = crackmePassStrHint_;
        req.crackmeReq.failStringHint = crackmeFailStrHint_;
        prereqCrackmeReqOwner_ = req.owner;
        prereqCrackmeReqRev_ = req.imageRevision;
    }

    if (seedVA != 0) {
        if (const std::vector<uint64_t>* refs = xrefIndex_.sources(seedVA); refs && !refs->empty()) {
            req.seedKnownRefs = *refs;
        }
    }
    if ((jobMask & kPrereqJobStateGraphAndBranch) != 0) {
        prereqGraphReqOwner_ = req.owner;
        prereqGraphReqRev_ = req.imageRevision;
        prereqGraphReqSeedVA_ = seedVA;
        prereqGraphReqGoal_ = branchSteeringGoal_;
        prereqGraphReqExactCase_ = branchSteeringExactCase_;
        stateGraphSeedVA_ = seedVA;
        stateGraphSeedLabel_ = seedLabel;
    }

    if ((jobMask & kPrereqJobPatchVerify) != 0) {
        const auto& proj = ctx.staticProject();
        req.verifyPatchRecords.reserve(proj.patches.size());
        for (size_t pi = 0; pi < proj.patches.size(); ++pi) {
            const auto& p = proj.patches[pi];
            PatchVerificationInputRecord rec;
            rec.patchIndex = pi;
            rec.address = p.address;
            rec.patchSetId = p.patchSetId;
            rec.patchSetName = prereqPatchSetName(proj, p.patchSetId);
            rec.setEnabled = isPrereqPatchSetEnabled(proj, p.patchSetId);
            rec.orig = p.orig;
            rec.bytes = p.bytes;
            req.verifyPatchRecords.push_back(std::move(rec));
        }
        prereqVerifyReqOwner_ = req.owner;
        prereqVerifyReqRev_ = req.imageRevision;
        prereqVerifyReqCount_ = proj.patches.size();
    }

    prereqAsyncStage_ =
        (jobMask & kPrereqJobPatchVerify) ? "Verifying applied patches & crash risks..."
      : (jobMask & kPrereqJobTargetTrace) ? "Tracing target & steering paths..."
      : (jobMask & kPrereqJobStateGraphAndBranch) ? "Updating branch paths & state graph..."
      : (jobMask & kPrereqJobCrackmeHelper) ? "Building multi-stage patch plan..."
      : "Scanning startup prerequisites...";
    prereqAsyncToken_ = prereqAsync_->submit(std::move(req));
    prereqAsyncBusy_ = true;
    ctx.wantContinuousRedraw = true;
}

const StartupRequirementsReport& BinaryViewTab::ensureStartupRequirements(AppContext& ctx) {
    pollPrereqAsyncResults(ctx);
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        prereqReport_ = {};
        prereqOwner_ = {};
        retirePrereqAsyncWork();
        return prereqReport_;
    }
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    if (SameDocumentResultImage(prereqOwner_, curOwner) &&
        prereqFunctionsGen_ == functionsGen_ &&
        prereqImageRevision_ == bin.imageRevision()) {
        return prereqReport_;
    }
    // Non-blocking: schedule overview analysis on background worker instead of stalling UI thread.
    const bool alreadyRequested =
        SameDocumentResultImage(prereqOverviewReqOwner_, curOwner) &&
        prereqOverviewReqRev_ == bin.imageRevision() &&
        prereqOverviewReqFnGen_ == functionsGen_;
    if (!alreadyRequested) {
        schedulePrereqWork(ctx, kPrereqJobOverview, stateGraphSeedVA_, stateGraphSeedLabel_);
    }
    return prereqReport_;
}

void BinaryViewTab::rebuildStartupStateGraph(
    AppContext& ctx,
    uint64_t seedVA,
    const std::string& seedLabel) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        stateGraph_ = {};
        stateGraphOwner_ = {};
        stateGraphSelectedNode_ = -1;
        branchDecision_ = {};
        branchDecisionOwner_ = {};
        branchDecisionSelected_ = -1;
        disasmBranchOverlay_ = {};
        disasmBranchOverlaySelected_ = -1;
        disasmBranchOverlayEnabled_ = false;
        retirePrereqAsyncWork();
        return;
    }
    schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, seedVA, seedLabel);
}

void BinaryViewTab::rebuildBranchDecision(
    AppContext& ctx,
    uint64_t seedVA,
    const std::string& seedLabel) {
    rebuildStartupStateGraph(ctx, seedVA, seedLabel);
}

void BinaryViewTab::renderBranchDecisionAdvisor(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    const float scale = theme::UiScale();

    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    const bool imageChanged = (branchDecisionImageRev_ != bin.imageRevision());
    const bool needsBuild =
        !stateGraphAutoBuilt_ ||
        !SameDocumentResultImage(branchDecisionOwner_, curOwner) ||
        imageChanged ||
        branchDecision_.goal != branchSteeringGoal_ ||
        branchDecision_.exactCaseOnly != branchSteeringExactCase_;
    if (needsBuild) {
        const bool alreadyQueued =
            prereqAsyncBusy_ &&
            SameDocumentResultImage(prereqGraphReqOwner_, curOwner) &&
            prereqGraphReqRev_ == bin.imageRevision() &&
            prereqGraphReqSeedVA_ == stateGraphSeedVA_ &&
            prereqGraphReqGoal_ == branchSteeringGoal_ &&
            prereqGraphReqExactCase_ == branchSteeringExactCase_;
        if (!alreadyQueued) {
            // When the image revision changed (e.g. undo/revert in Patches tab), also refresh
            // target trace & stage diagnosis so they never stay stuck on pre-undo bytes.
            const uint32_t mask = kPrereqJobStateGraphAndBranch |
                ((imageChanged && stateGraphSeedVA_ != 0) ? kPrereqJobTargetTrace : 0u);
            schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    }

    auto verdictColor = [this](BranchPathVerdict v) -> ImVec4 {
        switch (v) {
        case BranchPathVerdict::RecommendedUpstreamInit: return theme::col::good();
        case BranchPathVerdict::SafeDirectBypass:
            return branchSteeringGoal_ == BranchSteeringGoal::ReachTarget ? theme::col::good() : theme::col::accent();
        case BranchPathVerdict::ObserveAtRuntime:        return theme::col::warn();
        case BranchPathVerdict::CautionSideEffects:      return theme::col::warn();
        case BranchPathVerdict::AvoidNullDerefOrCrash:   return theme::col::bad();
        case BranchPathVerdict::AlreadyPatched:          return theme::col::muted();
        }
        return theme::col::muted();
    };

    auto applyPathPatch = [&](const BranchPathAssessment& targetPath) {
        PatchApplyOutcome outcome{};
        if (applyPatchBytes(ctx, PatchTarget{ImageVA{targetPath.recommendedPatchVA}},
                            targetPath.recommendedPatchedBytes,
                            static_cast<uint32_t>(targetPath.recommendedOrigBytes.size()),
                            false, &outcome)) {
            bool ok = true;
            std::string msg = targetPath.recommendedPatchSummary.empty()
                ? "Committed recommended steering patch."
                : targetPath.recommendedPatchSummary;
            if (branchDecision_.completePatchPathIndices.size() > 1) {
                msg += " Note: " + std::to_string(branchDecision_.completePatchPathIndices.size() - 1) +
                       " other active gate(s) still remain in this chain — use 'Apply All Gates (Complete Plan)' to cover all paths.";
            }
            msg += formatPrereqPatchDeliveryNotice(
                ctx, frameSnap_, patchDestinationSetId_, outcome.liveRequested, outcome.pending, ok);
            prereqPatchStatusOk_ = ok;
            prereqPatchStatus_ = std::move(msg);
            prereqOwner_ = {};
            prereqValidationDirty_ = true;
            crackmeHelperDirty_ = true;
            patchVerifyDirty_ = true;
            stateGraphAutoBuilt_ = false;
            if (!outcome.pending) {
                // Refresh ONLY Stage & String Tracer in the background (0 ms UI freeze!)
                const uint32_t mask = kPrereqJobStateGraphAndBranch |
                    (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u);
                schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        } else {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = patchStatus_.empty()
                ? "Failed to commit steering patch (bytes may have changed)."
                : patchStatus_;
        }
    };

    auto applyCompletePathPlan = [&]() {
        size_t appliedCount = 0;
        size_t failedCount = 0;
        size_t deferredLiveCount = 0;
        bool anyLiveRequested = false;
        bool anyPending = false;
        for (size_t idx = 0; idx < branchDecision_.completePatchPathIndices.size(); ++idx) {
            const int pi = branchDecision_.completePatchPathIndices[idx];
            if (pi < 0 || pi >= static_cast<int>(branchDecision_.paths.size())) continue;
            const auto& p = branchDecision_.paths[static_cast<size_t>(pi)];
            if (p.alreadyPatched || p.recommendedPatchVA == 0 || p.recommendedPatchedBytes.empty() ||
                p.recommendedOrigBytes.size() != p.recommendedPatchedBytes.size()) {
                continue;
            }
            if (anyPending) {
                ++deferredLiveCount;
                continue;
            }
            PatchApplyOutcome outcome{};
            if (applyPatchBytes(ctx, PatchTarget{ImageVA{p.recommendedPatchVA}},
                                p.recommendedPatchedBytes,
                                static_cast<uint32_t>(p.recommendedOrigBytes.size()),
                                false, &outcome)) {
                ++appliedCount;
                anyLiveRequested = anyLiveRequested || outcome.liveRequested;
                anyPending = anyPending || outcome.pending;
            } else {
                ++failedCount;
            }
        }
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        prereqSmoke_ = {};
        crackmeHelperDirty_ = true;
        patchVerifyDirty_ = true;
        stateGraphAutoBuilt_ = false;
        if (!anyPending && appliedCount > 0) {
            const uint32_t mask = kPrereqJobStateGraphAndBranch |
                (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u);
            schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
        if (appliedCount > 0 && failedCount == 0 && deferredLiveCount == 0) {
            bool ok = true;
            prereqPatchStatus_ = "Applied complete steering plan (" + std::to_string(appliedCount) +
                                 " controlling gate" + (appliedCount == 1 ? "" : "s") + " patched)." +
                                 formatPrereqPatchDeliveryNotice(
                                     ctx, frameSnap_, patchDestinationSetId_, anyLiveRequested, anyPending, ok);
            prereqPatchStatusOk_ = ok;
            ui::Toast(ok ? ui::ToastKind::Success : ui::ToastKind::Warn, prereqPatchStatus_);
        } else if (appliedCount > 0 && deferredLiveCount > 0) {
            prereqPatchStatusOk_ = true;
            prereqPatchStatus_ = "Queued gate #1 for LIVE + FILE memory verification. Wait a moment for the live write to settle, then click 'Apply All Gates' again for the remaining " +
                                 std::to_string(deferredLiveCount) + " gate(s) (or apply while detached to stage all at once).";
            ui::Toast(ui::ToastKind::Info, prereqPatchStatus_);
        } else {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = "Applied " + std::to_string(appliedCount) + " gate(s), " +
                                 std::to_string(failedCount) + " failed" +
                                 (patchStatus_.empty() ? "." : (": " + patchStatus_));
            ui::Toast(ui::ToastKind::Warn, prereqPatchStatus_);
        }
    };

    ImGui::Spacing();
    const ImVec4 hdrCol = branchDecision_.allStaticPathsSatisfied ? theme::col::good()
                        : branchDecision_.goal == BranchSteeringGoal::ReachTarget ? theme::col::good()
                        : branchDecision_.upstreamInitCount > 0 ? theme::col::good()
                        : branchDecision_.avoidCrashCount > 0 ? theme::col::warn()
                        : theme::col::accent();
    ui::PaneHeading("Path Steering & Multi-Branch Decision Advisor",
                    "Choose whether to AVOID an area (e.g. \"wrong crack me input\") or FORCE REACH an area, then apply the verified patch",
                    static_cast<int>(branchDecision_.paths.size()), &hdrCol);

    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
    ImGui::PushStyleColor(ImGuiCol_Border, hdrCol);
    if (ImGui::BeginChild("##branch_decision_card", ImVec2(0, 0),
                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
        // Steering Goal Selector Bar (Avoid Area vs Force Reach Area)
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("Steering Goal:");
        ImGui::SameLine();
        const bool isAvoid = (branchSteeringGoal_ == BranchSteeringGoal::AvoidTarget);
        if (ui::AccentButton("Avoid Area (Don't Hit)##goal_avoid",
                             isAvoid ? theme::col::warn() : theme::col::muted(),
                             "Recommend patches that steer execution AWAY from this string or function (e.g. never hit \"wrong crack me input\").",
                             isAvoid)) {
            if (!isAvoid) {
                branchSteeringGoal_ = BranchSteeringGoal::AvoidTarget;
                schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        }
        ImGui::SameLine(0, 6.0f * scale);
        if (ui::AccentButton("Force Reach Area (Must Hit)##goal_reach",
                             !isAvoid ? theme::col::good() : theme::col::muted(),
                             "Recommend patches that steer execution INTO this string or function (e.g. always reach \"Access Granted\" or a target stage).",
                             !isAvoid)) {
            if (isAvoid) {
                branchSteeringGoal_ = BranchSteeringGoal::ReachTarget;
                schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        }
        ImGui::SameLine(0, 8.0f * scale);
        if (ui::AccentButton(branchSteeringExactCase_ ? "Exact Case Only: ON##goal_exact_case"
                                                      : "Exact Case Only: OFF##goal_exact_case",
                             branchSteeringExactCase_ ? theme::col::accent() : theme::col::muted(),
                             "When ON, analyze ONLY the exact capitalization you selected (e.g. \"platform manager not initialized\" without merging \"Platform Manager not initialized\").",
                             branchSteeringExactCase_)) {
            branchSteeringExactCase_ = !branchSteeringExactCase_;
            schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, stateGraphSeedVA_, stateGraphSeedLabel_);
        }

        // Complete multi-gate apply or single top recommended patch button right in the advisor header bar
        if (branchDecision_.allStaticPathsSatisfied) {
            ui::SameLineIfFits(220.0f * scale);
            ui::Badge("ALL STATIC PATHS SATISFIED", theme::col::good());
        } else if (!bin.isMappedImage() && branchDecision_.completePatchPathIndices.size() > 1) {
            ui::SameLineIfFits(280.0f * scale);
            char allBtnLbl[96];
            std::snprintf(allBtnLbl, sizeof(allBtnLbl),
                          "Apply All %zu Gates (Complete Plan)##bd_apply_all",
                          branchDecision_.completePatchPathIndices.size());
            if (ui::AccentButton(allBtnLbl, theme::col::good(),
                                 branchDecision_.completePatchSummary.empty()
                                     ? "Apply every CFG-verified controlling gate required to satisfy this steering goal."
                                     : branchDecision_.completePatchSummary.c_str(),
                                 true)) {
                applyCompletePathPlan();
            }
        } else if (branchDecision_.bestPathIndex >= 0 &&
                   branchDecision_.bestPathIndex < static_cast<int>(branchDecision_.paths.size())) {
            const auto& best = branchDecision_.paths[static_cast<size_t>(branchDecision_.bestPathIndex)];
            const bool canApplyBest =
                !bin.isMappedImage() &&
                !best.alreadyPatched &&
                best.verdict != BranchPathVerdict::AvoidNullDerefOrCrash &&
                best.recommendedPatchVA != 0 &&
                !best.recommendedPatchedBytes.empty() &&
                best.recommendedOrigBytes.size() == best.recommendedPatchedBytes.size();
            if (canApplyBest) {
                ui::SameLineIfFits(250.0f * scale);
                const char* quickLbl =
                    branchDecision_.goal == BranchSteeringGoal::ReachTarget
                        ? "Apply Recommended Reach Patch##bd_quick"
                        : (best.verdict == BranchPathVerdict::RecommendedUpstreamInit
                            ? "Apply Recommended Init Patch##bd_quick"
                            : "Apply Recommended Avoid Patch##bd_quick");
                if (ui::AccentButton(quickLbl, theme::col::good(),
                                     best.recommendedPatchSummary.c_str(), true)) {
                    applyPathPatch(best);
                }
            }
        }

        if (prereqAsyncBusy_) {
            ui::SameLineIfFits(210.0f * scale);
            ui::Badge(prereqAsyncStage_.empty() ? "ANALYZING..." : prereqAsyncStage_.c_str(), theme::col::accent());
        } else if (prereqLastElapsedMs_ > 0.0) {
            ui::SameLineIfFits(110.0f * scale);
            ImGui::TextDisabled("(%.0f ms)", prereqLastElapsedMs_);
        }

        if (!branchDecision_.valid && branchDecision_.paths.empty()) {
            ImGui::Spacing();
            ImGui::TextDisabled("%s", prereqAsyncBusy_
                ? "Analyzing controlling branches in the background..."
                : (branchDecision_.decisionSummary.empty()
                    ? "Enter a string (e.g. \"wrong crack me input\") or function above and click Trace & Diagnose to steer paths."
                    : branchDecision_.decisionSummary.c_str()));
            ImGui::EndChild();
            ImGui::PopStyleColor(2);
            return;
        }

        ImGui::Spacing();
        ImGui::TextColored(hdrCol, "%s", branchDecision_.decisionSummary.c_str());

        if (branchDecision_.completePatchPathIndices.size() > 1 &&
            !branchDecision_.completePatchSummary.empty()) {
            ImGui::TextColored(theme::col::warn(), "Multi-gate chain: %s",
                               branchDecision_.completePatchSummary.c_str());
        }

        if (branchDecision_.exactSeedHadZeroStaticRefs && !branchDecision_.exactSeedDiagnostic.empty()) {
            ImGui::Spacing();
            ImGui::TextColored(theme::col::warn(), "Exact-case notice:");
            ImGui::SameLine();
            ImGui::TextWrapped("%s", branchDecision_.exactSeedDiagnostic.c_str());
        }

        // Case-variant sibling string strip (e.g. "platform manager not initialized" + "Platform Manager not initialized")
        if (branchDecision_.matchedStrings.size() > 1) {
            ImGui::Spacing();
            ImGui::TextDisabled("Grouped case-variant strings (%zu):", branchDecision_.matchedStrings.size());
            for (size_t si = 0; si < branchDecision_.matchedStrings.size(); ++si) {
                const auto& ms = branchDecision_.matchedStrings[si];
                if (si > 0) ui::SameLineIfFits(220.0f * scale);
                ImGui::PushID(static_cast<int>(si) + 7000);
                std::string shortText = ms.text;
                if (shortText.size() > 38) { shortText.resize(35); shortText += "..."; }
                char btnLbl[128];
                std::snprintf(btnLbl, sizeof(btnLbl), "\"%s\" @ 0x%llX",
                              shortText.c_str(), static_cast<unsigned long long>(ms.address));
                if (ImGui::SmallButton(btnLbl)) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{ms.address});
                }
                ui::ItemTooltip("Jump to this case-variant string in the binary listing. All case variants are compared together below.");
                ImGui::PopID();
            }
        }

        ImGui::Spacing();
        if (ui::BeginDataTable("##branch_decision_tbl", 5,
                ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Branch", ImGuiTableColumnFlags_WidthFixed, 68.0f * scale);
            ImGui::TableSetupColumn("Verdict", ImGuiTableColumnFlags_WidthFixed, 175.0f * scale);
            ImGui::TableSetupColumn("Live Proof", ImGuiTableColumnFlags_WidthFixed, 125.0f * scale);
            ImGui::TableSetupColumn("When It Triggers", ImGuiTableColumnFlags_WidthStretch, 1.55f);
            ImGui::TableSetupColumn("Recommended Patch", ImGuiTableColumnFlags_WidthStretch, 1.15f);
            ImGui::TableHeadersRow();

            for (int pi = 0; pi < static_cast<int>(branchDecision_.paths.size()); ++pi) {
                const auto& p = branchDecision_.paths[static_cast<size_t>(pi)];
                const bool isSel = (pi == branchDecisionSelected_);
                ImGui::TableNextRow();
                ImGui::PushID(pi);

                // Col 0: Branch # selectable
                ImGui::TableSetColumnIndex(0);
                char rankLbl[32];
                std::snprintf(rankLbl, sizeof(rankLbl), "#%u%s",
                              p.pathIndex, (pi == branchDecision_.bestPathIndex) ? " *" : "");
                if (ImGui::Selectable(rankLbl, isSel,
                                      ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                    branchDecisionSelected_ = pi;
                }

                // Col 1: Goal-aware Verdict badge
                ImGui::TableSetColumnIndex(1);
                ui::Badge(BranchPathGoalVerdictName(branchDecision_.goal, p.verdict), verdictColor(p.verdict));

                // Col 2: Live debugger observation status (strictly distinct from static heuristic!)
                ImGui::TableSetColumnIndex(2);
                std::string liveText = "Static only";
                ImVec4 liveCol = theme::col::muted();
                const uint64_t bpStaticVA = p.gateVA;
                if (frameSnap_ && frameSnap_->attached()) {
                    uint64_t rtGateVA = 0;
                    const bool mapped = bpStaticVA != 0 && staticBreakpointRuntimeVA(ctx, bpStaticVA, rtGateVA);
                    if (mapped && frameSnap_->state == DbgState::Paused &&
                        frameSnap_->registersValid && frameSnap_->regs.rip == rtGateVA) {
                        liveText = "PAUSED HERE (RIP)";
                        liveCol = theme::col::good();
                    } else if (const SwBreakpointInfo* bp = mapped ? findLiveBreakpoint(*frameSnap_, rtGateVA) : nullptr) {
                        if (bp->hits > 0) {
                            liveText = "HIT x" + std::to_string(bp->hits);
                            liveCol = theme::col::good();
                        } else if (bp->enabled && bp->armed) {
                            liveText = "BP ARMED";
                            liveCol = theme::col::accent();
                        } else {
                            liveText = "BP PAUSED";
                            liveCol = theme::col::muted();
                        }
                    } else if (breakpoints_.count(bpStaticVA) != 0) {
                        liveText = "BP SAVED";
                        liveCol = theme::col::muted();
                    } else {
                        liveText = "Unobserved";
                        liveCol = theme::col::muted();
                    }
                } else if (breakpoints_.count(bpStaticVA) != 0) {
                    liveText = "BP SET";
                    liveCol = theme::col::accent();
                }
                ImGui::TextColored(liveCol, "%s", liveText.c_str());

                // Col 3: When it triggers
                ImGui::TableSetColumnIndex(3);
                ui::PushMono();
                ImGui::Text("%s @ 0x%llX", p.functionName.c_str(),
                            static_cast<unsigned long long>(p.gateVA));
                ui::PopMono();
                if (!p.conditionInsn.empty()) {
                    ImGui::TextDisabled("%s | %s", p.conditionInsn.c_str(), p.gateInsn.c_str());
                } else {
                    ImGui::TextDisabled("%s", p.gateInsn.c_str());
                }
                if (!p.callerNames.empty()) {
                    std::string callers;
                    for (size_t ci = 0; ci < p.callerNames.size() && ci < 2; ++ci) {
                        if (ci > 0) callers += ", ";
                        callers += p.callerNames[ci];
                    }
                    ImGui::TextDisabled("Called by: %s", callers.c_str());
                }

                // Col 4: Recommended target & patch action
                ImGui::TableSetColumnIndex(4);
                if (p.verdict == BranchPathVerdict::RecommendedUpstreamInit && p.upstreamGateVA != 0) {
                    ui::PushMono();
                    ImGui::TextColored(theme::col::good(), "Upstream 0x%llX",
                                       static_cast<unsigned long long>(p.upstreamGateVA));
                    ui::PopMono();
                    ImGui::TextDisabled("Lets %s run", p.upstreamInitFnName.c_str());
                } else if (p.verdict == BranchPathVerdict::AvoidNullDerefOrCrash) {
                    ImGui::TextColored(theme::col::bad(), "Do NOT bypass directly");
                    ImGui::TextDisabled("Dereferences null pointer");
                } else if (p.alreadyPatched) {
                    ImGui::TextDisabled("Already patched");
                } else if (p.recommendedPatchVA != 0) {
                    const bool wantJump = (branchDecision_.goal == BranchSteeringGoal::ReachTarget)
                        ? p.gateJumpsToError
                        : !p.gateJumpsToError;
                    ui::PushMono();
                    ImGui::TextColored(verdictColor(p.verdict), "Gate 0x%llX",
                                       static_cast<unsigned long long>(p.recommendedPatchVA));
                    ui::PopMono();
                    if (branchDecision_.goal == BranchSteeringGoal::ReachTarget) {
                        ImGui::TextDisabled("%s", wantJump ? "Force JMP into target" : "NOP skip -> fall into target");
                    } else {
                        ImGui::TextDisabled("%s", wantJump ? "Force JMP past target" : "NOP jump to target");
                    }
                } else {
                    ImGui::TextDisabled("Set BP to verify live");
                }

                ImGui::PopID();
            }
            ui::EndDataTable();
        }

        // Selected Branch Detail & Explicit Action Bar
        if (branchDecisionSelected_ >= 0 &&
            branchDecisionSelected_ < static_cast<int>(branchDecision_.paths.size())) {
            const auto& sel = branchDecision_.paths[static_cast<size_t>(branchDecisionSelected_)];
            ImGui::Spacing();
            ImGui::Separator();
            ImGui::Spacing();

            ui::Badge(BranchPathGoalVerdictName(branchDecision_.goal, sel.verdict), verdictColor(sel.verdict));
            if (sel.cfgVerified && sel.patchEffectVerified) {
                ImGui::SameLine();
                ui::Badge("CFG PROVEN", theme::col::good());
            } else if (sel.cfgVerified) {
                ImGui::SameLine();
                ui::Badge("CFG VERIFIED", theme::col::accent());
            }
            ImGui::SameLine();
            ui::PushMono();
            ImGui::Text("Branch #%u: %s @ 0x%llX", sel.pathIndex, sel.functionName.c_str(),
                        static_cast<unsigned long long>(sel.gateVA));
            ui::PopMono();
            if (!sel.stringText.empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled("-> \"%s\" (0x%llX)", sel.stringText.c_str(),
                                    static_cast<unsigned long long>(sel.stringVA));
            }
            if (sel.isPartOfMultiGateChain && sel.siblingActiveGatesInFn > 0) {
                ImGui::TextColored(theme::col::warn(),
                    "Multi-gate chain: %u other active controlling gate(s) in this function also affect this target.",
                    sel.siblingActiveGatesInFn);
            }

            ImGui::TextColored(theme::col::accent(), "When it triggers:");
            ImGui::SameLine();
            ImGui::TextWrapped("%s", sel.whenItTriggers.c_str());

            ImGui::TextColored(verdictColor(sel.verdict), "Recommendation:");
            ImGui::SameLine();
            ImGui::TextWrapped("%s", sel.whyVerdict.c_str());

            if (!sel.recommendedOrigBytes.empty() && !sel.recommendedPatchedBytes.empty() &&
                sel.recommendedPatchVA != 0 && sel.verdict != BranchPathVerdict::AvoidNullDerefOrCrash) {
                const std::string origHex = formatBytesHexShort(sel.recommendedOrigBytes);
                const std::string patchHex = formatBytesHexShort(sel.recommendedPatchedBytes);
                ui::PushMono();
                ImGui::TextColored(theme::col::good(), "Patch @ 0x%llX:  %s  ->  %s",
                                   static_cast<unsigned long long>(sel.recommendedPatchVA),
                                   origHex.c_str(), patchHex.c_str());
                ui::PopMono();
            }

            if (sel.hasUpstreamInit && sel.upstreamInitFnVA != 0) {
                ImGui::TextColored(theme::col::good(), "Upstream Initializer: %s @ 0x%llX%s",
                                   sel.upstreamInitFnName.c_str(),
                                   static_cast<unsigned long long>(sel.upstreamInitFnVA),
                                   sel.upstreamGateVA ? " (controlling gate found)" : " (no caller gate in 3 hops)");
            }

            if (sel.hasActivePatchConflict && sel.conflictPatchVA != 0) {
                ImGui::Spacing();
                ImGui::TextColored(theme::col::bad(),
                    "Active Patch Conflict @ 0x%llX: An active patch inside the upstream initializer chain may be preventing this singleton/state from initializing!",
                    static_cast<unsigned long long>(sel.conflictPatchVA));
                if (ImGui::SmallButton("Jump to Conflicting Patch##bd_jcp")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{sel.conflictPatchVA});
                }
                ImGui::SameLine();
                if (ui::AccentButton("Revert Conflicting Patch##bd_rcp", theme::col::bad(),
                                     "Restore pristine original bytes at this conflicting upstream patch and re-analyze.",
                                     true)) {
                    revertPatchAt(ctx, sel.conflictPatchVA);
                    prereqOwner_ = {};
                    prereqValidationDirty_ = true;
                    crackmeHelperDirty_ = true;
                    stateGraphAutoBuilt_ = false;
                    const uint32_t mask = kPrereqJobStateGraphAndBranch |
                        (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u);
                    schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
                }
            }

            if (sel.verdict == BranchPathVerdict::AvoidNullDerefOrCrash) {
                ImGui::Spacing();
                ImGui::TextColored(theme::col::bad(),
                    "Crash Warning: Bypassing this branch leaves the checked pointer NULL, so the next dereference crashes immediately.");
                ImGui::TextDisabled(
                    "Recovery: Fix why the initializer never ran (check upstream init below, inspect earlier patches, or check if an earlier patched run saved config/cache files that skipped initialization).");
            }

            ImGui::Spacing();
            const bool canApplyRecommended =
                !bin.isMappedImage() &&
                !sel.alreadyPatched &&
                sel.verdict != BranchPathVerdict::AvoidNullDerefOrCrash &&
                sel.recommendedPatchVA != 0 &&
                !sel.recommendedPatchedBytes.empty() &&
                sel.recommendedOrigBytes.size() == sel.recommendedPatchedBytes.size();

            if (canApplyRecommended) {
                const char* patchBtnLbl =
                    branchDecision_.goal == BranchSteeringGoal::ReachTarget
                        ? "Apply Force-Reach Patch##bd_apply"
                        : (sel.verdict == BranchPathVerdict::RecommendedUpstreamInit
                            ? "Apply Upstream Init Patch##bd_apply"
                            : "Apply Avoid Patch (Don't Hit)##bd_apply");
                if (ui::AccentButton(patchBtnLbl, verdictColor(sel.verdict),
                                     sel.recommendedPatchSummary.empty()
                                         ? "Stage the verified byte patch for this branch."
                                         : sel.recommendedPatchSummary.c_str(),
                                     true)) {
                    applyPathPatch(sel);
                }
                ImGui::SameLine();
            }

            if (sel.verdict == BranchPathVerdict::AvoidNullDerefOrCrash) {
                if (sel.upstreamInitFnVA != 0) {
                    if (ui::AccentButton("Trace Upstream Initializer##bd_trace_init", theme::col::good(),
                                         "Switch Path Steering to FORCE REACH the function that initializes this pointer so it stops being NULL.",
                                         true)) {
                        traceStringOrFunctionInPrerequisites(
                            ctx, sel.upstreamInitFnVA, sel.upstreamInitFnName, BranchSteeringGoal::ReachTarget);
                    }
                    ImGui::SameLine();
                }
                if (sel.getterFnVA != 0) {
                    if (ImGui::SmallButton("Inspect Singleton Getter##bd_getter")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{sel.getterFnVA});
                    }
                    ImGui::SameLine();
                }
                if (sel.testedStateVarVA != 0 && sel.upstreamInitFnVA == 0) {
                    char traceVarLbl[72];
                    std::snprintf(traceVarLbl, sizeof(traceVarLbl), "Trace Writers of 0x%llX##bd_trace_var",
                                  static_cast<unsigned long long>(sel.testedStateVarVA));
                    if (ui::AccentButton(traceVarLbl, theme::col::warn(),
                                         "Trace all code locations referencing this global singleton pointer.",
                                         true)) {
                        traceStringOrFunctionInPrerequisites(
                            ctx, sel.testedStateVarVA, "", BranchSteeringGoal::AvoidTarget);
                    }
                    ImGui::SameLine();
                }
            }

            if (sel.gateVA != 0) {
                if (ui::AccentButton("Highlight Paths in Disasm##bd_viz", theme::col::accent(),
                                     "Open the disassembly view with all precursor branch paths highlighted side-by-side and jump to this gate.",
                                     true)) {
                    disasmBranchOverlayEnabled_ = disasmBranchOverlay_.valid;
                    disasmBranchOverlaySelected_ = branchDecisionSelected_;
                    prerequisitesOpen_ = false;
                    behaviorGuideOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{sel.gateVA});
                }
                ImGui::SameLine();
                if (ImGui::SmallButton("Jump to Gate##bd_jg")) {
                    disasmBranchOverlayEnabled_ = disasmBranchOverlay_.valid;
                    disasmBranchOverlaySelected_ = branchDecisionSelected_;
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{sel.gateVA});
                }
                ImGui::SameLine();
                const bool hasBp = (breakpoints_.count(sel.gateVA) != 0);
                if (ImGui::SmallButton(hasBp ? "Remove Breakpoint##bd_bp" : "Set Breakpoint (Prove Live)##bd_bp")) {
                    const int prevView = mainView_;
                    mainView_ = 0;
                    toggleBreakpoint(ctx, sel.gateVA);
                    mainView_ = prevView;
                }
                ui::ItemTooltip("Explicitly toggle a breakpoint on this selected branch gate so you can run the app (including paired live attach from an unpacked PE) and prove which branch fires.");
            }

            if (sel.upstreamGateVA != 0 || sel.upstreamInitFnVA != 0) {
                ImGui::SameLine();
                const uint64_t upVA = sel.upstreamGateVA ? sel.upstreamGateVA : sel.upstreamInitFnVA;
                if (ImGui::SmallButton("Jump to Upstream Init##bd_ju")) {
                    disasmBranchOverlayEnabled_ = disasmBranchOverlay_.valid;
                    disasmBranchOverlaySelected_ = branchDecisionSelected_;
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{upVA});
                }
            }

            if (!stateGraph_.nodes.empty()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Highlight in Graph##bd_hg")) {
                    stateGraphExpanded_ = true;
                    const uint64_t targets[4] = { sel.upstreamGateVA, sel.gateVA, sel.upstreamInitFnVA, sel.stringVA };
                    for (uint64_t t : targets) {
                        if (t == 0) continue;
                        bool found = false;
                        for (int ni = 0; ni < static_cast<int>(stateGraph_.nodes.size()); ++ni) {
                            const auto& n = stateGraph_.nodes[static_cast<size_t>(ni)];
                            if (n.address == t || n.gateVA == t) {
                                stateGraphSelectedNode_ = ni;
                                found = true;
                                break;
                            }
                        }
                        if (found) break;
                    }
                }
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
}

bool BinaryViewTab::resolveLiveStringToStaticVA(
    AppContext& ctx,
    uint64_t liveVA,
    const std::string& text,
    uint64_t& staticVAOut,
    std::string& matchDetailOut) const {
    staticVAOut = 0;
    matchDetailOut.clear();
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) return false;

    // 1. Exact FILE<->LIVE mapping (matching on-disk or captured live module)
    if (exactLiveToStaticVA(ctx, liveVA, staticVAOut)) {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "Exact live-to-static RVA mapping -> 0x%llX",
                      static_cast<unsigned long long>(staticVAOut));
        matchDetailOut = buf;
        return true;
    }

    // 2. Paired unpacked-document <-> real running process RVA mapping
    if (frameSnap_) {
        uint64_t rtBase = 0, rtSize = 0;
        if (ctx.debuggerPairedUnpackedImage(*frameSnap_, rtBase, rtSize) &&
            liveVA >= rtBase && (liveVA - rtBase) < rtSize) {
            const uint64_t rva = liveVA - rtBase;
            uint64_t candVA = 0;
            if (CheckedAddressAdd(bin.imageBase(), rva, candVA)) {
                size_t avail = 0;
                if (bin.ptrFromVA(candVA, avail) && avail > 0) {
                    staticVAOut = candVA;
                    char buf[160];
                    std::snprintf(buf, sizeof(buf),
                                  "Paired unpacked image RVA +0x%llX -> 0x%llX",
                                  static_cast<unsigned long long>(rva),
                                  static_cast<unsigned long long>(staticVAOut));
                    matchDetailOut = buf;
                    return true;
                }
            }
        }
    }

    // 3. Dynamic / heap string text correlation against the loaded unpacked image
    if (text.size() >= 4) {
        const std::string needle = text.size() > 96 ? text.substr(0, 96) : text;
        // Build UTF-16LE variant for wide string literals
        std::vector<uint8_t> utf16Needle;
        utf16Needle.reserve(needle.size() * 2);
        for (unsigned char c : needle) {
            utf16Needle.push_back(c);
            utf16Needle.push_back(0);
        }

        for (const auto& sec : bin.sections()) {
            if (sec.executable) continue;
            uint64_t secVA = 0;
            if (!CheckedAddressAdd(bin.imageBase(), sec.virtualAddress, secVA)) continue;
            size_t avail = 0;
            const uint8_t* ptr = bin.ptrFromVA(secVA, avail);
            if (!ptr || avail < needle.size()) continue;
            const size_t scanLen = (std::min)(avail, size_t{16u * 1024u * 1024u});

            // Exact ASCII/UTF-8 search
            const auto itAscii = std::search(
                ptr, ptr + scanLen,
                reinterpret_cast<const uint8_t*>(needle.data()),
                reinterpret_cast<const uint8_t*>(needle.data()) + needle.size());
            if (itAscii != ptr + scanLen) {
                staticVAOut = secVA + static_cast<uint64_t>(itAscii - ptr);
                char buf[160];
                std::snprintf(buf, sizeof(buf),
                              "Matched dynamic/heap string in unpacked %s @ 0x%llX",
                              sec.name.empty() ? "data" : sec.name.c_str(),
                              static_cast<unsigned long long>(staticVAOut));
                matchDetailOut = buf;
                return true;
            }
            // Exact UTF-16LE search
            if (scanLen >= utf16Needle.size()) {
                const auto itWide = std::search(
                    ptr, ptr + scanLen, utf16Needle.begin(), utf16Needle.end());
                if (itWide != ptr + scanLen) {
                    staticVAOut = secVA + static_cast<uint64_t>(itWide - ptr);
                    char buf[160];
                    std::snprintf(buf, sizeof(buf),
                                  "Matched dynamic/heap UTF-16 string in unpacked %s @ 0x%llX",
                                  sec.name.empty() ? "data" : sec.name.c_str(),
                                  static_cast<unsigned long long>(staticVAOut));
                    matchDetailOut = buf;
                    return true;
                }
            }
        }
    }
    return false;
}

void BinaryViewTab::renderStartupStateGraphCanvas(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    const float scale = theme::UiScale();

    // Auto-build once per image revision in background (deduplicated; never blocks UI thread)
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    if (!stateGraphAutoBuilt_ ||
        !SameDocumentResultImage(stateGraphOwner_, curOwner) ||
        stateGraphImageRev_ != bin.imageRevision()) {
        const bool alreadyQueued =
            prereqAsyncBusy_ &&
            SameDocumentResultImage(prereqGraphReqOwner_, curOwner) &&
            prereqGraphReqRev_ == bin.imageRevision() &&
            prereqGraphReqSeedVA_ == stateGraphSeedVA_ &&
            prereqGraphReqGoal_ == branchSteeringGoal_;
        if (!alreadyQueued) {
            schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    }

    ImGui::Spacing();
    const ImVec4 graphCountCol = stateGraph_.conflictCount > 0 ? theme::col::bad()
                               : stateGraph_.gateCount > 0 ? theme::col::accent()
                               : theme::col::muted();
    ui::PaneHeading("Automated Startup State Dependency Graph",
                    "Inspects uninitialized strings -> checked state vars -> initializers -> caller prerequisite gates",
                    static_cast<int>(stateGraph_.nodes.size()), &graphCountCol);

    // Graph controls toolbar
    if (ui::AccentButton("Auto-Scan Uninitialized Strings", theme::col::accent(),
                         "Automatically scan all 'not initialized' / 'hasn't started' / 'not ready' strings and trace every upstream initializer and caller gate.",
                         true)) {
        rebuildStartupStateGraph(ctx, 0, {});
    }

    if (!stateGraph_.discoveredStrings.empty()) {
        ui::SameLineIfFits(240.0f * scale);
        ImGui::SetNextItemWidth(230.0f * scale);
        std::string previewLbl = stateGraphSeedVA_ == 0
            ? ("All Uninitialized (" + std::to_string(stateGraph_.discoveredStrings.size()) + ")")
            : (stateGraphSeedLabel_.empty() ? "Focused Target" : stateGraphSeedLabel_);
        if (previewLbl.size() > 30) { previewLbl.resize(27); previewLbl += "..."; }
        if (ImGui::BeginCombo("##sg_focus_str", previewLbl.c_str())) {
            if (ImGui::Selectable("All Discovered Uninitialized Strings", stateGraphSeedVA_ == 0)) {
                rebuildStartupStateGraph(ctx, 0, {});
            }
            for (const auto& dsStr : stateGraph_.discoveredStrings) {
                std::string lbl = dsStr.text;
                if (lbl.size() > 54) { lbl.resize(51); lbl += "..."; }
                const bool sel = (stateGraphSeedVA_ == dsStr.address);
                if (ImGui::Selectable(lbl.c_str(), sel)) {
                    rebuildStartupStateGraph(ctx, dsStr.address, dsStr.text);
                }
            }
            ImGui::EndCombo();
        }
    }

    ui::SameLineIfFits(150.0f * scale);
    if (ImGui::SmallButton("-##sg_zm")) stateGraphZoom_ = std::clamp(stateGraphZoom_ - 0.15f, 0.40f, 1.85f);
    ImGui::SameLine(0, 3.0f * scale);
    char zmBuf[24];
    std::snprintf(zmBuf, sizeof(zmBuf), "%.0f%%", stateGraphZoom_ * 100.0f);
    if (ImGui::SmallButton(zmBuf)) { stateGraphZoom_ = 1.0f; stateGraphNeedFit_ = true; }
    ImGui::SameLine(0, 3.0f * scale);
    if (ImGui::SmallButton("+##sg_zp")) stateGraphZoom_ = std::clamp(stateGraphZoom_ + 0.15f, 0.40f, 1.85f);
    ImGui::SameLine(0, 4.0f * scale);
    if (ImGui::SmallButton("Fit##sg_fit")) stateGraphNeedFit_ = true;
    ui::SameLineIfFits(90.0f * scale);
    if (ImGui::SmallButton(stateGraphExpanded_ ? "Hide Graph" : "Show Graph")) {
        stateGraphExpanded_ = !stateGraphExpanded_;
    }

    ImGui::TextColored(stateGraph_.valid ? theme::col::accent() : theme::col::muted(),
                       "%s", stateGraph_.summary.c_str());

    if (!stateGraphExpanded_ || !stateGraph_.valid || stateGraph_.nodes.empty()) {
        return;
    }

    auto nodeAccentColor = [](StartupStateGraphNodeKind kind) -> ImVec4 {
        switch (kind) {
        case StartupStateGraphNodeKind::PrerequisiteGate:    return theme::col::accent();
        case StartupStateGraphNodeKind::CallerFunction:      return theme::col::jump();
        case StartupStateGraphNodeKind::InitFunction:        return theme::col::good();
        case StartupStateGraphNodeKind::StateVariable:       return theme::col::warn();
        case StartupStateGraphNodeKind::StringCheckSite:     return theme::col::muted();
        case StartupStateGraphNodeKind::UninitializedString: return theme::col::bad();
        case StartupStateGraphNodeKind::PatchConflict:       return theme::col::bad();
        }
        return theme::col::accent();
    };

    const float canvasH = 330.0f * scale;
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panel());
    ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
    if (ImGui::BeginChild("##startup_state_graph_canvas", ImVec2(0, canvasH),
                          ImGuiChildFlags_Borders,
                          ImGuiWindowFlags_NoScrollbar | ImGuiWindowFlags_NoScrollWithMouse)) {
        const ImVec2 origin = ImGui::GetCursorScreenPos();
        const ImVec2 avail = ImGui::GetContentRegionAvail();
        const float cw = (std::max)(avail.x, 120.0f);
        const float ch = (std::max)(avail.y, 120.0f);

        if (stateGraphNeedFit_ && stateGraph_.boundsWidth > 1.0f && stateGraph_.boundsHeight > 1.0f) {
            const float zx = (cw - 24.0f) / stateGraph_.boundsWidth;
            const float zy = (ch - 24.0f) / stateGraph_.boundsHeight;
            stateGraphZoom_ = std::clamp((std::min)(zx, zy), 0.45f, 1.15f);
            stateGraphPan_.x = (cw - stateGraph_.boundsWidth * stateGraphZoom_) * 0.5f;
            stateGraphPan_.y = (ch - stateGraph_.boundsHeight * stateGraphZoom_) * 0.5f;
            stateGraphNeedFit_ = false;
        }

        ImGui::InvisibleButton("##sg_canvas_hit", ImVec2(cw, ch),
                               ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight |
                               ImGuiButtonFlags_MouseButtonMiddle);
        const bool canvasHovered = ImGui::IsItemHovered();
        const bool canvasActive = ImGui::IsItemActive();
        const ImGuiIO& io = ImGui::GetIO();

        // Zoom toward mouse cursor
        if (canvasHovered && std::fabs(io.MouseWheel) > 0.001f) {
            const float oldZ = stateGraphZoom_;
            const float newZ = std::clamp(oldZ * (io.MouseWheel > 0 ? 1.12f : 0.89f), 0.40f, 1.85f);
            const float mx = io.MousePos.x - origin.x;
            const float my = io.MousePos.y - origin.y;
            stateGraphPan_.x = mx - (mx - stateGraphPan_.x) * (newZ / oldZ);
            stateGraphPan_.y = my - (my - stateGraphPan_.y) * (newZ / oldZ);
            stateGraphZoom_ = newZ;
        }

        auto toScreen = [&](float gx, float gy) -> ImVec2 {
            return ImVec2(origin.x + stateGraphPan_.x + gx * stateGraphZoom_,
                          origin.y + stateGraphPan_.y + gy * stateGraphZoom_);
        };

        // Hit-test nodes
        int hoveredNode = -1;
        if (canvasHovered) {
            for (int i = static_cast<int>(stateGraph_.nodes.size()) - 1; i >= 0; --i) {
                const auto& n = stateGraph_.nodes[static_cast<size_t>(i)];
                const ImVec2 p0 = toScreen(n.x, n.y);
                const ImVec2 p1 = toScreen(n.x + n.width, n.y + n.height);
                if (io.MousePos.x >= p0.x && io.MousePos.x <= p1.x &&
                    io.MousePos.y >= p0.y && io.MousePos.y <= p1.y) {
                    hoveredNode = i;
                    break;
                }
            }
        }

        // Pan on drag (middle/right anywhere, or left-drag when not clicking a node)
        if (canvasActive &&
            (ImGui::IsMouseDragging(ImGuiMouseButton_Middle, 1.0f) ||
             ImGui::IsMouseDragging(ImGuiMouseButton_Right, 1.0f) ||
             (ImGui::IsMouseDragging(ImGuiMouseButton_Left, 3.0f)))) {
            stateGraphPan_.x += io.MouseDelta.x;
            stateGraphPan_.y += io.MouseDelta.y;
        }

        // Click / double-click node selection & navigation
        if (hoveredNode >= 0 && ImGui::IsMouseClicked(ImGuiMouseButton_Left)) {
            stateGraphSelectedNode_ = hoveredNode;
        }
        if (hoveredNode >= 0 && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left)) {
            const auto& n = stateGraph_.nodes[static_cast<size_t>(hoveredNode)];
            if (n.address != 0) {
                prerequisitesOpen_ = false;
                mainView_ = 0;
                navigateTo(ImageVA{n.address});
            }
        }

        ImDrawList* dl = ImGui::GetWindowDrawList();
        dl->PushClipRect(origin, ImVec2(origin.x + cw, origin.y + ch), true);

        // Subtle grid backdrop
        const float gridStep = 32.0f * stateGraphZoom_;
        if (gridStep >= 10.0f) {
            ImVec4 gridCol = theme::col::lineSoft();
            gridCol.w = 0.22f;
            const ImU32 gridU32 = ImGui::GetColorU32(gridCol);
            const float ox = std::fmod(stateGraphPan_.x, gridStep);
            const float oy = std::fmod(stateGraphPan_.y, gridStep);
            for (float gx = ox; gx < cw; gx += gridStep)
                dl->AddLine(ImVec2(origin.x + gx, origin.y), ImVec2(origin.x + gx, origin.y + ch), gridU32, 1.0f);
            for (float gy = oy; gy < ch; gy += gridStep)
                dl->AddLine(ImVec2(origin.x, origin.y + gy), ImVec2(origin.x + cw, origin.y + gy), gridU32, 1.0f);
        }

        // Draw curved directed edges
        for (const auto& e : stateGraph_.edges) {
            if (e.fromId >= stateGraph_.nodes.size() || e.toId >= stateGraph_.nodes.size()) continue;
            const auto& src = stateGraph_.nodes[e.fromId];
            const auto& dst = stateGraph_.nodes[e.toId];
            const ImVec2 p0 = toScreen(src.x + src.width, src.y + src.height * 0.5f);
            const ImVec2 p3 = toScreen(dst.x, dst.y + dst.height * 0.5f);
            const float dx = (std::max)(36.0f * stateGraphZoom_, std::fabs(p3.x - p0.x) * 0.45f);
            const ImVec2 p1(p0.x + dx, p0.y);
            const ImVec2 p2(p3.x - dx, p3.y);

            const bool hi = (static_cast<int>(e.fromId) == stateGraphSelectedNode_ ||
                             static_cast<int>(e.toId) == stateGraphSelectedNode_ ||
                             static_cast<int>(e.fromId) == hoveredNode ||
                             static_cast<int>(e.toId) == hoveredNode);
            ImVec4 col = e.kind == StartupStateGraphEdgeKind::BlocksByPatch ? theme::col::bad()
                       : e.kind == StartupStateGraphEdgeKind::ControlsCaller ? theme::col::accent()
                       : e.kind == StartupStateGraphEdgeKind::WritesState ? theme::col::good()
                       : e.kind == StartupStateGraphEdgeKind::TriggersString ? theme::col::warn()
                       : theme::col::muted();
            col.w = hi ? 0.95f : 0.58f;
            const ImU32 ucol = ImGui::GetColorU32(col);
            dl->AddBezierCubic(p0, p1, p2, p3, ucol, hi ? 2.4f : 1.5f);

            // Arrowhead at p3
            const float ah = 6.0f * stateGraphZoom_;
            dl->AddTriangleFilled(
                p3,
                ImVec2(p3.x - ah * 1.4f, p3.y - ah * 0.65f),
                ImVec2(p3.x - ah * 1.4f, p3.y + ah * 0.65f),
                ucol);

            if (!e.label.empty() && stateGraphZoom_ >= 0.65f) {
                const ImVec2 mid((p0.x + p3.x) * 0.5f, (p0.y + p3.y) * 0.5f - 8.0f * stateGraphZoom_);
                const ImVec2 tsz = ImGui::CalcTextSize(e.label.c_str());
                dl->AddText(ImVec2(mid.x - tsz.x * 0.5f, mid.y - tsz.y * 0.5f), ucol, e.label.c_str());
            }
        }

        // Draw nodes
        const BranchPathAssessment* activeBranch =
            (branchDecisionSelected_ >= 0 &&
             branchDecisionSelected_ < static_cast<int>(branchDecision_.paths.size()))
            ? &branchDecision_.paths[static_cast<size_t>(branchDecisionSelected_)]
            : nullptr;

        for (int i = 0; i < static_cast<int>(stateGraph_.nodes.size()); ++i) {
            const auto& n = stateGraph_.nodes[static_cast<size_t>(i)];
            const ImVec2 p0 = toScreen(n.x, n.y);
            const ImVec2 p1 = toScreen(n.x + n.width, n.y + n.height);
            const ImVec4 acc = nodeAccentColor(n.kind);
            const bool selected = (i == stateGraphSelectedNode_);
            const bool hovered = (i == hoveredNode);
            const bool onActiveBranch = activeBranch != nullptr && (
                (activeBranch->gateVA != 0 && (n.address == activeBranch->gateVA || n.gateVA == activeBranch->gateVA)) ||
                (activeBranch->refCodeVA != 0 && n.address == activeBranch->refCodeVA) ||
                (activeBranch->stringVA != 0 && n.address == activeBranch->stringVA) ||
                (activeBranch->testedStateVarVA != 0 && n.address == activeBranch->testedStateVarVA) ||
                (activeBranch->upstreamInitFnVA != 0 && (n.address == activeBranch->upstreamInitFnVA || n.functionVA == activeBranch->upstreamInitFnVA)) ||
                (activeBranch->upstreamGateVA != 0 && (n.address == activeBranch->upstreamGateVA || n.gateVA == activeBranch->upstreamGateVA)));

            ImVec4 bg = theme::col::chrome();
            if (selected || onActiveBranch) {
                bg.x = (std::min)(1.0f, bg.x + (selected ? 0.06f : 0.03f));
                bg.y = (std::min)(1.0f, bg.y + (selected ? 0.06f : 0.03f));
                bg.z = (std::min)(1.0f, bg.z + (selected ? 0.08f : 0.04f));
            }
            const float rad = 5.0f * stateGraphZoom_;
            dl->AddRectFilled(p0, p1, ImGui::GetColorU32(bg), rad);
            // Top accent header bar
            const float hdrH = 20.0f * stateGraphZoom_;
            ImVec4 hdrCol = acc;
            hdrCol.w = selected ? 0.34f : (onActiveBranch ? 0.28f : 0.22f);
            dl->AddRectFilled(p0, ImVec2(p1.x, p0.y + hdrH), ImGui::GetColorU32(hdrCol), rad, ImDrawFlags_RoundCornersTop);
            ImVec4 borderCol = selected || hovered ? acc : theme::col::paneLine();
            float borderThick = selected ? 2.2f : (hovered ? 1.7f : 1.1f);
            if (onActiveBranch && !selected) {
                borderCol = (activeBranch->verdict == BranchPathVerdict::AvoidNullDerefOrCrash)
                    ? theme::col::bad()
                    : (activeBranch->verdict == BranchPathVerdict::RecommendedUpstreamInit
                        ? theme::col::good()
                        : theme::col::accent());
                borderThick = 2.0f;
            }
            dl->AddRect(p0, p1, ImGui::GetColorU32(borderCol), rad, 0, borderThick);

            const float pad = 7.0f * stateGraphZoom_;
            if (stateGraphZoom_ >= 0.52f) {
                const char* badge = StartupStateGraphNodeKindName(n.kind);
                dl->PushClipRect(ImVec2(p0.x + 2.0f, p0.y + 1.0f), ImVec2(p1.x - 2.0f, p1.y - 2.0f), true);
                dl->AddText(ImVec2(p0.x + pad, p0.y + 3.0f * stateGraphZoom_), ImGui::GetColorU32(acc), badge);
                if (n.hasBypassGate) {
                    const char* tag = "BYPASS";
                    const float tw = ImGui::CalcTextSize(tag).x;
                    dl->AddText(ImVec2(p1.x - tw - pad, p0.y + 3.0f * stateGraphZoom_),
                                ImGui::GetColorU32(theme::col::good()), tag);
                } else if (onActiveBranch) {
                    char bTag[20];
                    std::snprintf(bTag, sizeof(bTag), "PATH #%u", activeBranch->pathIndex);
                    const float tw = ImGui::CalcTextSize(bTag).x;
                    dl->AddText(ImVec2(p1.x - tw - pad, p0.y + 3.0f * stateGraphZoom_),
                                ImGui::GetColorU32(borderCol), bTag);
                }
                dl->AddText(ImVec2(p0.x + pad, p0.y + hdrH + 5.0f * stateGraphZoom_),
                            ImGui::GetColorU32(ImGuiCol_Text), n.label.c_str());
                dl->AddText(ImVec2(p0.x + pad, p0.y + hdrH + 25.0f * stateGraphZoom_),
                            ImGui::GetColorU32(theme::col::muted()), n.subtitle.c_str());
                dl->PopClipRect();
            }
        }

        // Subtle legend in bottom-left corner of canvas
        dl->AddText(ImVec2(origin.x + 8.0f, origin.y + ch - 18.0f),
                    ImGui::GetColorU32(theme::col::muted()),
                    "Flow: Left -> Right (Prerequisites -> Initializers -> State Vars -> Uninitialized Strings) | Drag: Pan | Wheel: Zoom | Double-click: Jump");

        dl->PopClipRect();

        if (hoveredNode >= 0) {
            const auto& n = stateGraph_.nodes[static_cast<size_t>(hoveredNode)];
            ImGui::BeginTooltip();
            ImGui::PushTextWrapPos(380.0f * scale);
            ImGui::TextColored(nodeAccentColor(n.kind), "[%s] %s",
                               StartupStateGraphNodeKindName(n.kind), n.label.c_str());
            if (!n.subtitle.empty()) ImGui::TextDisabled("%s", n.subtitle.c_str());
            if (!n.detail.empty()) ImGui::TextWrapped("%s", n.detail.c_str());
            ImGui::TextDisabled("Click to inspect | Double-click to jump to 0x%llX",
                                static_cast<unsigned long long>(n.address));
            ImGui::PopTextWrapPos();
            ImGui::EndTooltip();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);

    // Selected Node Inspector Card directly below the canvas
    if (stateGraphSelectedNode_ >= 0 &&
        stateGraphSelectedNode_ < static_cast<int>(stateGraph_.nodes.size())) {
        const auto& n = stateGraph_.nodes[static_cast<size_t>(stateGraphSelectedNode_)];
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        ImGui::PushStyleColor(ImGuiCol_Border, nodeAccentColor(n.kind));
        if (ImGui::BeginChild("##sg_node_inspector", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ui::Badge(StartupStateGraphNodeKindName(n.kind), nodeAccentColor(n.kind));
            ImGui::SameLine();
            ui::PushMono();
            ImGui::Text("%s  (0x%llX)", n.label.c_str(), static_cast<unsigned long long>(n.address));
            ui::PopMono();
            if (!n.subtitle.empty()) {
                ImGui::SameLine();
                ImGui::TextDisabled("| %s", n.subtitle.c_str());
            }
            if (!n.detail.empty()) {
                ImGui::TextWrapped("%s", n.detail.c_str());
            }

            if (n.address != 0) {
                if (ImGui::SmallButton("Jump Assembly##sg_j")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{n.address});
                }
                if (ArchSupportsDecompiler(ctx.staticArch()) &&
                    n.kind != StartupStateGraphNodeKind::UninitializedString &&
                    n.kind != StartupStateGraphNodeKind::StateVariable) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Jump Pseudocode##sg_p")) {
                        prerequisitesOpen_ = false;
                        navigateToStaticView(ImageVA{n.address}, DocumentView::Pseudocode);
                    }
                }
                const uint64_t upTarget = n.functionVA ? n.functionVA : n.address;
                if (upTarget != 0 && n.kind != StartupStateGraphNodeKind::UninitializedString) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Trace Higher Upstream##sg_up")) {
                        rebuildStartupStateGraph(ctx, upTarget, n.label);
                    }
                    ui::ItemTooltip("Re-root the dependency graph at this function to trace one level higher up the call chain.");
                }
                if (n.kind == StartupStateGraphNodeKind::UninitializedString) {
                    if (frameSnap_ && frameSnap_->attached()) {
                        uint64_t runtimeStrVA = 0;
                        bool canWatch = staticBreakpointRuntimeVA(ctx, n.address, runtimeStrVA);
                        if (!canWatch) {
                            uint64_t rtBase = 0, rtSize = 0;
                            if (ctx.debuggerPairedUnpackedImage(*frameSnap_, rtBase, rtSize) &&
                                n.address >= bin.imageBase()) {
                                const uint64_t rva = n.address - bin.imageBase();
                                if (rva < rtSize) {
                                    runtimeStrVA = rtBase + rva;
                                    canWatch = true;
                                }
                            }
                        }
                        const HwBreakpointInfo* existingHw = nullptr;
                        if (canWatch) {
                            for (const auto& h : frameSnap_->hwBreakpoints) {
                                if (h.address == runtimeStrVA) { existingHw = &h; break; }
                            }
                        }
                        ImGui::SameLine();
                        ImGui::BeginDisabled(!canWatch);
                        if (ImGui::SmallButton(existingHw ? "Remove HW Watchpoint##sg_hw" : "HW Read Watchpoint##sg_hw")) {
                            submitHardwareBreakpointEdit(ctx, *frameSnap_, existingHw,
                                                         RuntimeVA{runtimeStrVA}, HwKind::ReadWrite, 1,
                                                         existingHw != nullptr);
                        }
                        ImGui::EndDisabled();
                        ui::ItemTooltip("Arm a Hardware Read/Write watchpoint (DR0-DR3) on this string to pause the exact runtime instruction that reads it.");
                    } else {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Attach Real Process...##sg_att")) {
                            ctx.requestedAttachRealProcessForUnpacked = true;
                        }
                        ui::ItemTooltip("Attach to the running process (keeping this unpacked PE open) so you can watch runtime reads of this string.");
                    }
                }
                if (!bin.isMappedImage() && n.hasBypassGate && n.gateVA != 0) {
                    ImGui::SameLine();
                    if (ui::AccentButton("Auto-Bypass Prerequisite Gate##sg_bp", theme::col::good(),
                                         "Bypass this upstream prerequisite gate so the real initializer runs naturally (without touching the error string's jump).",
                                         true)) {
                        StartupRequirement synth;
                        synth.id = "state_graph_prereq_gate";
                        synth.kind = StartupReqKind::StateGate;
                        synth.hasGateVA = true;
                        synth.gateVA = n.gateVA;
                        synth.gateJumpsToAccept = n.gateJumpsToAccept;
                        const StartupRequirementPatchPlan plan = BuildStartupRequirementPatchPlan(
                            bin, ctx.staticDisassembler(), synth, "", StartupPatchStrategy::SmartBypassGate);
                        if (!plan.ok) {
                            prereqPatchStatusOk_ = false;
                            prereqPatchStatus_ = plan.error;
                        } else {
                            PatchApplyOutcome outcome{};
                            if (applyPatchBytes(ctx, PatchTarget{ImageVA{plan.targetVA}},
                                                plan.patchedBytes,
                                                static_cast<uint32_t>(plan.origBytes.size()),
                                                false, &outcome)) {
                                bool ok = true;
                                prereqPatchStatus_ = plan.summary +
                                    formatPrereqPatchDeliveryNotice(
                                        ctx, frameSnap_, patchDestinationSetId_, outcome.liveRequested, outcome.pending, ok);
                                prereqPatchStatusOk_ = ok;
                                prereqOwner_ = {};
                                prereqValidationDirty_ = true;
                                crackmeHelperDirty_ = true;
                                patchVerifyDirty_ = true;
                                stateGraphAutoBuilt_ = false;
                                if (!outcome.pending) {
                                    const uint32_t mask = kPrereqJobStateGraphAndBranch |
                                        (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u);
                                    schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
                                }
                            } else {
                                prereqPatchStatusOk_ = false;
                                prereqPatchStatus_ = patchStatus_.empty()
                                    ? "Failed to commit prerequisite gate patch."
                                    : patchStatus_;
                            }
                        }
                    }
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }
}

void BinaryViewTab::traceStringOrFunctionInPrerequisites(
    AppContext& ctx,
    uint64_t targetVA,
    const std::string& label,
    BranchSteeringGoal goal) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || (targetVA == 0 && label.empty())) return;

    branchSteeringGoal_ = goal;
    if (!label.empty()) {
        std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "%s", label.c_str());
    } else {
        std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "0x%llX",
                      static_cast<unsigned long long>(targetVA));
    }

    const uint32_t mask = kPrereqJobStateGraphAndBranch | (targetVA != 0 ? kPrereqJobTargetTrace : 0u);
    schedulePrereqWork(ctx, mask, targetVA, label);

    prereqSubTab_ = 2;
    prerequisitesOpen_ = true;
    behaviorGuideOpen_ = false;
    mainView_ = 0;
}

void BinaryViewTab::jumpToStringControllingGate(
    AppContext& ctx,
    uint64_t stringVA,
    const std::string& stringText,
    bool cycleNext) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || stringVA == 0) return;

    const uint64_t curRev = bin.imageRevision();
    const bool sameTarget = (stringGateNavVA_ == stringVA && stringGateNavImageRev_ == curRev && !stringGateNavRoutes_.empty());
    if (!sameTarget) {
        std::vector<StartupFunctionSpan> funcSpans;
        funcSpans.reserve(functions_.size());
        for (const auto& f : functions_) {
            const std::string custom = annName(ctx, f.address);
            funcSpans.push_back({ f.address, f.size, custom.empty() ? f.name : custom });
        }
        std::span<const uint64_t> knownRefs;
        if (const std::vector<uint64_t>* refs = xrefIndex_.sources(stringVA); refs && !refs->empty()) {
            knownRefs = *refs;
        }
        const std::vector<uint8_t> pristine =
            reconstructPristineBytesFromPatches(bin, ctx.staticProject().patches);
        stringGateNavRoutes_ = FindGatesRoutingToString(
            bin, ctx.staticDisassembler(), stringVA, funcSpans, knownRefs, stringText, pristine);
        stringGateNavVA_ = stringVA;
        stringGateNavImageRev_ = curRev;
        stringGateNavIndex_ = 0;
    } else if (cycleNext && !stringGateNavRoutes_.empty()) {
        stringGateNavIndex_ = (stringGateNavIndex_ + 1u) % stringGateNavRoutes_.size();
    }

    if (!stringGateNavRoutes_.empty()) {
        const auto& rt = stringGateNavRoutes_[stringGateNavIndex_ % stringGateNavRoutes_.size()];
        // Build the multi-branch precursor overlay asynchronously so Go-to-Gate jumps instantaneously!
        if (!sameTarget || !disasmBranchOverlay_.valid) {
            schedulePrereqWork(ctx, kPrereqJobStateGraphAndBranch, stringVA, stringText, true, rt.gateVA);
        } else if (disasmBranchOverlay_.valid) {
            disasmBranchOverlayEnabled_ = true;
            for (int ti = 0; ti < static_cast<int>(disasmBranchOverlay_.tracks.size()); ++ti) {
                if (disasmBranchOverlay_.tracks[static_cast<size_t>(ti)].gateVA == rt.gateVA) {
                    disasmBranchOverlaySelected_ = ti;
                    branchDecisionSelected_ = ti;
                    break;
                }
            }
        }
        prerequisitesOpen_ = false;
        behaviorGuideOpen_ = false;
        mainView_ = 0;
        gotoStatic(ctx, ds::ImageVA{rt.gateVA});
        char msg[280];
        if (!rt.compareInsn.empty()) {
            std::snprintf(msg, sizeof(msg),
                          "Gate %zu/%zu @ 0x%llX (%s | %s, %d hop%s in %s).",
                          (stringGateNavIndex_ % stringGateNavRoutes_.size()) + 1u,
                          stringGateNavRoutes_.size(),
                          static_cast<unsigned long long>(rt.gateVA),
                          rt.gateInsn.c_str(),
                          rt.compareInsn.c_str(),
                          rt.callerHops, rt.callerHops == 1 ? "" : "s",
                          rt.gateFunctionName.c_str());
        } else {
            std::snprintf(msg, sizeof(msg),
                          "Gate %zu/%zu @ 0x%llX (%s, %d hop%s in %s).",
                          (stringGateNavIndex_ % stringGateNavRoutes_.size()) + 1u,
                          stringGateNavRoutes_.size(),
                          static_cast<unsigned long long>(rt.gateVA),
                          rt.gateInsn.c_str(),
                          rt.callerHops, rt.callerHops == 1 ? "" : "s",
                          rt.gateFunctionName.c_str());
        }
        ui::Toast(ui::ToastKind::Success, msg);
        return;
    }

    // Graceful fallback: jump to the first direct code xref if no conditional branch gate precedes it.
    if (const std::vector<uint64_t>* refs = xrefIndex_.sources(stringVA); refs && !refs->empty()) {
        prerequisitesOpen_ = false;
        behaviorGuideOpen_ = false;
        mainView_ = 0;
        gotoStatic(ctx, ds::ImageVA{refs->front()});
        char msg[240];
        std::snprintf(msg, sizeof(msg),
                      "No conditional gate found above 0x%llX — jumped to string reference (%zu xref%s). Try Trace Gate.",
                      static_cast<unsigned long long>(refs->front()),
                      refs->size(), refs->size() == 1 ? "" : "s");
        ui::Toast(ui::ToastKind::Warn, msg);
    } else {
        ui::Toast(ui::ToastKind::Warn,
                  "No static controlling gate or code reference found for this string (try Trace Gate & Prerequisites).");
    }
}

void BinaryViewTab::openCrackmeLoginHashHelperWithHint(
    AppContext& ctx,
    uint64_t targetVA,
    const std::string& label) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded() || targetVA == 0) return;

    std::string low = label;
    for (char& ch : low) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    char vaBuf[32];
    std::snprintf(vaBuf, sizeof(vaBuf), "0x%llX", static_cast<unsigned long long>(targetVA));

    const bool looksUnstarted =
        low.find("started") != std::string::npos ||
        low.find("not init") != std::string::npos ||
        low.find("uninit") != std::string::npos ||
        low.find("not ready") != std::string::npos;
    const bool looksPassFail =
        low.find("pass") != std::string::npos ||
        low.find("grant") != std::string::npos ||
        low.find("valid") != std::string::npos ||
        low.find("correct") != std::string::npos ||
        low.find("wrong") != std::string::npos ||
        low.find("denied") != std::string::npos ||
        low.find("congrat") != std::string::npos ||
        low.find("success") != std::string::npos ||
        low.find("fail") != std::string::npos ||
        low.find("reject") != std::string::npos ||
        low.find("accept") != std::string::npos ||
        low.find("unlock") != std::string::npos;
    const bool looksStage2 =
        looksUnstarted ||
        low.find("hash") != std::string::npos ||
        low.find("user") != std::string::npos ||
        low.find("digest") != std::string::npos ||
        low.find("crc") != std::string::npos ||
        low.find("worker") != std::string::npos ||
        low.find("engine") != std::string::npos ||
        low.find("decrypt") != std::string::npos ||
        low.find("decode") != std::string::npos ||
        low.find("derive") != std::string::npos ||
        low.find("compute") != std::string::npos ||
        low.find("process") != std::string::npos ||
        low.find("pipeline") != std::string::npos ||
        low.find("handler") != std::string::npos ||
        low.find("stage2") != std::string::npos ||
        low.find("page2") != std::string::npos ||
        low.find("step2") != std::string::npos;
    const bool looksStage1 =
        low.find("login") != std::string::npos ||
        low.find("signin") != std::string::npos ||
        low.find("password") != std::string::npos ||
        low.find("auth") != std::string::npos ||
        low.find("init") != std::string::npos ||
        low.find("setup") != std::string::npos ||
        low.find("bootstrap") != std::string::npos ||
        low.find("activate") != std::string::npos ||
        low.find("license") != std::string::npos ||
        low.find("stage1") != std::string::npos ||
        low.find("page1") != std::string::npos ||
        low.find("step1") != std::string::npos;

    if (looksPassFail && !looksUnstarted) {
        std::snprintf(crackmeCompareHint_, sizeof(crackmeCompareHint_), "%s", vaBuf);
    } else if (looksStage1 && !looksStage2) {
        std::snprintf(crackmeLoginHint_, sizeof(crackmeLoginHint_), "%s", vaBuf);
    } else {
        std::snprintf(crackmeHashHint_, sizeof(crackmeHashHint_), "%s", vaBuf);
    }

    crackmeHelperDirty_ = true;
    refreshCrackmeLoginHashHelper(ctx);
    prereqSubTab_ = 0;
    crackmeHintsExpanded_ = true;
    prerequisitesOpen_ = true;
    behaviorGuideOpen_ = false;
    mainView_ = 0;
}

void BinaryViewTab::refreshCrackmeLoginHashHelper(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        crackmeHelperReport_ = {};
        crackmeHelperOwner_ = {};
        crackmeStepSelected_.clear();
        crackmeHelperDirty_ = false;
        return;
    }
    schedulePrereqWork(ctx, kPrereqJobCrackmeHelper, stateGraphSeedVA_, stateGraphSeedLabel_);
}

void BinaryViewTab::openPatchVerificationConsole(AppContext& ctx) {
    prerequisitesOpen_ = true;
    behaviorGuideOpen_ = false;
    prereqSubTab_ = 4;
    patchVerifyDirty_ = true;
    if (ctx.staticBinary().loaded()) {
        schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
    }
}

void BinaryViewTab::renderPatchVerificationConsole(AppContext& ctx) {
    const BinaryFile& bin = ctx.staticBinary();
    const float scale = theme::UiScale();
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();
    const size_t curPatchCount = ctx.staticProject().patches.size();
    const bool validPe = !bin.isMappedImage() &&
        (bin.format() == BinFormat::PE32 || bin.format() == BinFormat::PE32Plus);

    const bool stale =
        patchVerifyDirty_ ||
        !SameDocumentResultImage(patchVerifyOwner_, curOwner) ||
        patchVerifyImageRev_ != bin.imageRevision() ||
        patchVerifyPatchCount_ != curPatchCount;
    if (stale) {
        const bool alreadyReq =
            prereqAsyncBusy_ &&
            SameDocumentResultImage(prereqVerifyReqOwner_, curOwner) &&
            prereqVerifyReqRev_ == bin.imageRevision() &&
            prereqVerifyReqCount_ == curPatchCount;
        if (!alreadyReq) {
            schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    }

    auto sevColor = [](PatchVerifySeverity sev) -> ImVec4 {
        switch (sev) {
        case PatchVerifySeverity::Ok:        return theme::col::good();
        case PatchVerifySeverity::Info:      return theme::col::muted();
        case PatchVerifySeverity::Warning:   return theme::col::warn();
        case PatchVerifySeverity::CrashRisk: return theme::col::bad();
        case PatchVerifySeverity::Error:     return theme::col::bad();
        }
        return theme::col::muted();
    };

    auto formatHexPreview = [](const std::vector<uint8_t>& bs, size_t maxBytes = 12) -> std::string {
        if (bs.empty()) return "(empty)";
        std::string out;
        char tmp[8];
        for (size_t i = 0; i < bs.size() && i < maxBytes; ++i) {
            if (i) out.push_back(' ');
            std::snprintf(tmp, sizeof(tmp), "%02X", static_cast<unsigned>(bs[i]));
            out += tmp;
        }
        if (bs.size() > maxBytes) out += " ...";
        return out;
    };

    const PatchVerificationReport& vr = patchVerifyReport_;

    const ImVec4 headerCol =
        !vr.valid ? theme::col::accent()
      : (vr.errorCount > 0 || vr.crashRiskCount > 0) ? theme::col::bad()
      : (vr.warningCount > 0) ? theme::col::warn()
      : theme::col::good();

    ui::PaneHeading("Patch Verification & Diagnostic Console",
                    "Inspects every applied patch, VA/RVA/file offset, section bounds, byte sync, instruction alignment, branch targets, and nullptr crash risks before execution",
                    static_cast<int>(vr.totalPatches), &headerCol);

    // Pre-flight readiness summary card + action toolbar
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
    ImGui::PushStyleColor(ImGuiCol_Border, headerCol);
    if (ImGui::BeginChild("##pv_readiness_card", ImVec2(0, 0),
                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
        const char* statusBadge =
            !vr.valid ? "VERIFYING..."
          : (vr.errorCount > 0 || vr.crashRiskCount > 0) ? "BLOCKERS DETECTED"
          : (vr.warningCount > 0) ? "WARNINGS"
          : "SAFE TO RUN";
        ui::Badge(statusBadge, headerCol);
        ImGui::SameLine();
        ImGui::TextColored(headerCol, "%s",
                           !vr.headline.empty()
                               ? vr.headline.c_str()
                               : "Running patch integrity & nullptr crash verification in the background...");

        ImGui::Spacing();
        char kpiBuf[48];
        std::snprintf(kpiBuf, sizeof(kpiBuf), "%zu total (%zu active)", vr.totalPatches, vr.activePatches);
        ui::StatePill("Patches", vr.totalPatches > 0 ? theme::col::accent() : theme::col::muted(), kpiBuf);
        ui::SameLineIfFits(155.0f * scale);
        std::snprintf(kpiBuf, sizeof(kpiBuf), "%zu", vr.okCount);
        ui::StatePill("Verified OK", vr.okCount > 0 ? theme::col::good() : theme::col::muted(), kpiBuf);
        ui::SameLineIfFits(145.0f * scale);
        std::snprintf(kpiBuf, sizeof(kpiBuf), "%zu", vr.warningCount);
        ui::StatePill("Warnings", vr.warningCount > 0 ? theme::col::warn() : theme::col::muted(), kpiBuf);
        ui::SameLineIfFits(155.0f * scale);
        std::snprintf(kpiBuf, sizeof(kpiBuf), "%zu", vr.crashRiskCount);
        ui::StatePill("Crash Risks", vr.crashRiskCount > 0 ? theme::col::bad() : theme::col::muted(), kpiBuf);
        ui::SameLineIfFits(130.0f * scale);
        std::snprintf(kpiBuf, sizeof(kpiBuf), "%zu", vr.errorCount);
        ui::StatePill("Errors", vr.errorCount > 0 ? theme::col::bad() : theme::col::muted(), kpiBuf);

        ImGui::Spacing();
        if (ui::AccentButton("Re-Verify Now##pv_rerun", theme::col::accent(),
                             "Re-run full patch offset, byte sync, instruction boundary, branch target, and nullptr crash audit.", true)) {
            patchVerifyDirty_ = true;
            schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
        bool triggerRevertAllCrash = false;
        if (!bin.isMappedImage() && vr.crashRiskCount > 0) {
            ui::SameLineIfFits(210.0f * scale);
            char revAllLbl[64];
            std::snprintf(revAllLbl, sizeof(revAllLbl), "Revert All %zu Crash Risk%s##pv_rev_crash",
                          vr.crashRiskCount, vr.crashRiskCount == 1 ? "" : "s");
            if (ui::AccentButton(revAllLbl, theme::col::bad(),
                                 "Revert every active patch flagged with Crash Risk (e.g. mid-instruction splits, broken jump targets, or nullptr guard bypasses) in reverse order.",
                                 true)) {
                triggerRevertAllCrash = true;
            }
        }
        ui::SameLineIfFits(175.0f * scale);
        if (ImGui::SmallButton("Copy Console Log##pv_copy")) {
            std::string clip;
            clip += "=== DisasmStudio Patch Verification & Diagnostic Console ===\n";
            if (!vr.headline.empty()) clip += vr.headline + "\n";
            for (const auto& ln : vr.consoleLines) {
                char prefix[96];
                if (ln.va != 0) {
                    std::snprintf(prefix, sizeof(prefix), "[%s] [%s] 0x%llX (off 0x%llX): ",
                                  PatchVerifySeverityName(ln.severity), ln.tag.c_str(),
                                  static_cast<unsigned long long>(ln.va),
                                  static_cast<unsigned long long>(ln.fileOffset));
                } else {
                    std::snprintf(prefix, sizeof(prefix), "[%s] [%s] ",
                                  PatchVerifySeverityName(ln.severity), ln.tag.c_str());
                }
                clip += prefix;
                clip += ln.message;
                clip.push_back('\n');
            }
            ImGui::SetClipboardText(clip.c_str());
            ui::Toast(ui::ToastKind::Success, "Copied patch diagnostic console log to clipboard.");
        }
        if (!bin.isMappedImage() && !ctx.staticProject().patches.empty()) {
            ui::SameLineIfFits(200.0f * scale);
            if (ui::AccentButton("Save Patched Binary As...##pv_save",
                                 vr.safeToRun ? theme::col::good() : theme::col::warn(),
                                 vr.safeToRun
                                     ? "All verified patches are clean — save a runnable patched copy of this executable to disk."
                                     : "Warning: blockers/crash risks were flagged below. Review or revert them before running the saved binary.",
                                 vr.safeToRun)) {
                ctx.requestedSaveBinaryAs = true;
            }
        }
        if (validPe && !ctx.staticProject().patches.empty()) {
            ui::SameLineIfFits(225.0f * scale);
            if (ImGui::SmallButton("Export Patch Launcher (.cmd)...##pv_cmd")) {
                ctx.requestedSavePatchLauncher = true;
            }
        }

        if (triggerRevertAllCrash) {
            std::vector<std::pair<size_t, uint64_t>> toRevert;
            for (const auto& e : vr.entries) {
                if (e.setEnabled && e.severity == PatchVerifySeverity::CrashRisk) {
                    toRevert.emplace_back(e.patchIndex, e.va);
                }
            }
            std::sort(toRevert.begin(), toRevert.end(),
                      [](const auto& a, const auto& b) { return a.first > b.first; });
            size_t reverted = 0;
            for (const auto& [idx, va] : toRevert) {
                if (idx < ctx.staticProject().patches.size()) {
                    revertPatchAt(ctx, va, idx);
                    ++reverted;
                }
            }
            if (reverted > 0) {
                prereqOwner_ = {};
                prereqValidationDirty_ = true;
                crackmeHelperDirty_ = true;
                patchVerifyDirty_ = true;
                stateGraphAutoBuilt_ = false;
                prereqPatchStatusOk_ = true;
                prereqPatchStatus_ = "Reverted " + std::to_string(reverted) +
                                     " crash-risk patch(es). Re-verifying image...";
                schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);

    // Filter strip for Applied Patch Audit Table
    ImGui::Spacing();
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Filter patches:");
    static const char* const kFilterLabels[4] = {
        "All", "Blockers (Errors & Crash)", "Warnings+", "Verified OK"
    };
    for (int f = 0; f < 4; ++f) {
        ImGui::SameLine();
        const bool active = (patchVerifyFilterMode_ == f);
        ImVec4 fCol = (f == 1) ? theme::col::bad()
                    : (f == 2) ? theme::col::warn()
                    : (f == 3) ? theme::col::good()
                    : theme::col::accent();
        char btnId[64];
        std::snprintf(btnId, sizeof(btnId), "%s##pv_flt_%d", kFilterLabels[f], f);
        if (ui::AccentButton(btnId, active ? fCol : theme::col::muted(), nullptr, active)) {
            patchVerifyFilterMode_ = f;
        }
    }

    // Build filtered index list for clipper-rendered audit table
    std::vector<int> filteredIdx;
    filteredIdx.reserve(vr.entries.size());
    for (int i = 0; i < static_cast<int>(vr.entries.size()); ++i) {
        const auto sev = vr.entries[static_cast<size_t>(i)].severity;
        bool keep = true;
        if (patchVerifyFilterMode_ == 1) {
            keep = (sev == PatchVerifySeverity::Error || sev == PatchVerifySeverity::CrashRisk);
        } else if (patchVerifyFilterMode_ == 2) {
            keep = (sev == PatchVerifySeverity::Error || sev == PatchVerifySeverity::CrashRisk ||
                    sev == PatchVerifySeverity::Warning);
        } else if (patchVerifyFilterMode_ == 3) {
            keep = (sev == PatchVerifySeverity::Ok);
        }
        if (keep) filteredIdx.push_back(i);
    }

    // Deferred actions from table/inspector buttons (avoids mutating patches mid-iteration)
    size_t pendingRevertIdx = ~size_t{0};
    uint64_t pendingRevertVA = 0;
    int pendingAutoFixEntryIdx = -1;
    int pendingNullFindingApplyIdx = -1;
    uint64_t pendingNullFindingRevertVA = 0;

    ImGui::Spacing();
    if (vr.entries.empty()) {
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        if (ImGui::BeginChild("##pv_no_patches", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::TextDisabled("No patches recorded yet. Apply patches from Disassembly, Hex View, Stage Gate Helper, or Stage & String Tracer to audit offsets, bytes, and crash risks here.");
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    } else if (filteredIdx.empty()) {
        ImGui::TextDisabled("No patches match the active filter (%s).", kFilterLabels[patchVerifyFilterMode_]);
    } else {
        const float tblH = std::clamp(
            static_cast<float>(filteredIdx.size() + 1) * 34.0f * scale + 18.0f * scale,
            120.0f * scale, 290.0f * scale);
        if (ui::BeginDataTable("##pv_patch_tbl", 6,
                ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                ImGuiTableFlags_Resizable | ImGuiTableFlags_ScrollY |
                ImGuiTableFlags_SizingStretchProp,
                ImVec2(0, tblH))) {
            ImGui::TableSetupScrollFreeze(0, 1);
            ImGui::TableSetupColumn("#", ImGuiTableColumnFlags_WidthFixed, 42.0f * scale);
            ImGui::TableSetupColumn("Status", ImGuiTableColumnFlags_WidthFixed, 138.0f * scale);
            ImGui::TableSetupColumn("VA / RVA / File Offset", ImGuiTableColumnFlags_WidthFixed, 200.0f * scale);
            ImGui::TableSetupColumn("Section & Function", ImGuiTableColumnFlags_WidthStretch, 1.15f);
            ImGui::TableSetupColumn("Orig -> Patched", ImGuiTableColumnFlags_WidthStretch, 1.55f);
            ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 185.0f * scale);
            ImGui::TableHeadersRow();

            ImGuiListClipper clipper;
            clipper.Begin(static_cast<int>(filteredIdx.size()));
            while (clipper.Step()) {
                for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
                    const int ei = filteredIdx[static_cast<size_t>(row)];
                    const auto& e = vr.entries[static_cast<size_t>(ei)];
                    const bool isSel = (ei == patchVerifySelected_);
                    ImGui::TableNextRow();
                    ImGui::PushID(ei);

                    ImGui::TableSetColumnIndex(0);
                    char rowLbl[24];
                    std::snprintf(rowLbl, sizeof(rowLbl), "#%zu", e.patchIndex + 1u);
                    if (ImGui::Selectable(rowLbl, isSel, ImGuiSelectableFlags_SpanAllColumns | ImGuiSelectableFlags_AllowOverlap)) {
                        patchVerifySelected_ = ei;
                    }

                    ImGui::TableSetColumnIndex(1);
                    ui::Badge(e.statusLabel.empty() ? PatchVerifySeverityName(e.severity) : e.statusLabel.c_str(),
                              sevColor(e.severity));
                    if (!e.patchSetName.empty() && e.patchSetId != kUngroupedPatchSetId) {
                        ImGui::TextDisabled("%s%s", e.patchSetName.c_str(), e.setEnabled ? "" : " (off)");
                    }

                    ImGui::TableSetColumnIndex(2);
                    ui::PushMono();
                    ImGui::Text("0x%llX", static_cast<unsigned long long>(e.va));
                    if (e.hasFileOffset) {
                        ImGui::TextDisabled("RVA +0x%llX | Off 0x%llX",
                                            static_cast<unsigned long long>(e.rva),
                                            static_cast<unsigned long long>(e.fileOffset));
                    } else {
                        ImGui::TextColored(theme::col::bad(), "UNMAPPED FILE OFFSET");
                    }
                    ui::PopMono();

                    ImGui::TableSetColumnIndex(3);
                    if (!e.sectionName.empty()) {
                        ImGui::Text("%s (%s%s)", e.sectionName.c_str(),
                                    e.sectionExecutable ? "RX" : "R",
                                    e.sectionWritable ? "W" : "");
                    } else {
                        ImGui::TextColored(theme::col::bad(), "(no section)");
                    }
                    if (!e.functionName.empty()) {
                        ui::PushMono();
                        ImGui::TextDisabled("%s+0x%llX", e.functionName.c_str(),
                                            static_cast<unsigned long long>(e.functionOffset));
                        ui::PopMono();
                    }

                    ImGui::TableSetColumnIndex(4);
                    ui::PushMono();
                    if (!e.origDisasm.empty() || !e.patchedDisasm.empty()) {
                        ImGui::TextDisabled("%s", e.origDisasm.c_str());
                        ImGui::TextColored(e.severity == PatchVerifySeverity::Ok ? theme::col::good() : sevColor(e.severity),
                                           "-> %s", e.patchedDisasm.c_str());
                    } else {
                        ImGui::TextDisabled("[%s] -> [%s]",
                                            formatHexPreview(e.origBytes, 8).c_str(),
                                            formatHexPreview(e.patchedBytes, 8).c_str());
                    }
                    ui::PopMono();

                    ImGui::TableSetColumnIndex(5);
                    if (ImGui::SmallButton("Jump")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{e.va});
                    }
                    if (!bin.isMappedImage()) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Revert")) {
                            pendingRevertIdx = e.patchIndex;
                            pendingRevertVA = e.va;
                        }
                        if (e.hasAutoFix) {
                            ImGui::SameLine();
                            if (ui::AccentButton("Fix##pv_fix", theme::col::good(),
                                                 e.autoFixLabel.empty() ? "Apply verified auto-fix." : e.autoFixLabel.c_str(),
                                                 true)) {
                                pendingAutoFixEntryIdx = ei;
                            }
                        }
                    }

                    ImGui::PopID();
                }
            }
            ui::EndDataTable();
        }
    }

    // Selected Patch Deep Inspector Card
    if (patchVerifySelected_ >= 0 &&
        patchVerifySelected_ < static_cast<int>(vr.entries.size())) {
        const auto& sel = vr.entries[static_cast<size_t>(patchVerifySelected_)];
        ImGui::Spacing();
        const ImVec4 selCol = sevColor(sel.severity);
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        ImGui::PushStyleColor(ImGuiCol_Border, selCol);
        if (ImGui::BeginChild("##pv_selected_card", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ui::Badge(PatchVerifySeverityName(sel.severity), selCol);
            ImGui::SameLine();
            ui::PushMono();
            ImGui::Text("Patch #%zu @ VA 0x%llX  |  RVA +0x%llX  |  File Offset %s",
                        sel.patchIndex + 1u,
                        static_cast<unsigned long long>(sel.va),
                        static_cast<unsigned long long>(sel.rva),
                        sel.hasFileOffset
                            ? ([](uint64_t o) { char b[32]; std::snprintf(b, sizeof(b), "0x%llX", static_cast<unsigned long long>(o)); return std::string(b); })(sel.fileOffset).c_str()
                            : "UNMAPPED");
            ui::PopMono();

            if (!sel.issueCodes.empty()) {
                for (size_t ic = 0; ic < sel.issueCodes.size(); ++ic) {
                    if (ic > 0) ui::SameLineIfFits(150.0f * scale);
                    ui::Badge(PatchIssueCodeName(sel.issueCodes[ic]), selCol);
                }
            }

            ImGui::Separator();
            ui::PushMono();
            ImGui::Text("Section: %s (%s%s)   |   Function: %s%s   |   Patch Set: %s (%s)",
                        sel.sectionName.empty() ? "<unmapped>" : sel.sectionName.c_str(),
                        sel.sectionExecutable ? "RX" : "R",
                        sel.sectionWritable ? "W" : "",
                        sel.functionName.empty() ? "<outside known func>" : sel.functionName.c_str(),
                        sel.functionName.empty() ? ""
                            : ([](uint64_t o) { char b[32]; std::snprintf(b, sizeof(b), "+0x%llX", static_cast<unsigned long long>(o)); return std::string(b); })(sel.functionOffset).c_str(),
                        sel.patchSetName.empty() ? "Ungrouped" : sel.patchSetName.c_str(),
                        sel.setEnabled ? "enabled" : "DISABLED");
            ImGui::TextDisabled("Original (%zu B): %s", sel.origBytes.size(), formatHexPreview(sel.origBytes, 20).c_str());
            ImGui::TextColored(theme::col::accent(), "Patched  (%zu B): %s", sel.patchedBytes.size(), formatHexPreview(sel.patchedBytes, 20).c_str());
            if (!sel.currentImageBytes.empty()) {
                const bool syncOk = (sel.setEnabled ? (sel.currentImageBytes == sel.patchedBytes)
                                                    : (sel.currentImageBytes == sel.origBytes));
                ImGui::TextColored(syncOk ? theme::col::good() : theme::col::bad(),
                                   "Image    (%zu B): %s%s",
                                   sel.currentImageBytes.size(),
                                   formatHexPreview(sel.currentImageBytes, 20).c_str(),
                                   syncOk ? "  [IN SYNC]" : "  [MISMATCH]");
            }
            if (!sel.origDisasm.empty() || !sel.patchedDisasm.empty()) {
                ImGui::Text("Disasm:  %s   ->   %s", sel.origDisasm.c_str(), sel.patchedDisasm.c_str());
            }
            ui::PopMono();

            if (!sel.diagnosticSummary.empty()) {
                ImGui::Spacing();
                ImGui::TextColored(selCol, "Diagnosis:");
                ImGui::SameLine();
                ImGui::TextWrapped("%s", sel.diagnosticSummary.c_str());
            }
            if (!sel.remediationHint.empty()) {
                ImGui::TextColored(theme::col::accent(), "Remediation:");
                ImGui::SameLine();
                ImGui::TextWrapped("%s", sel.remediationHint.c_str());
            }

            ImGui::Spacing();
            if (ImGui::SmallButton("Jump to Patch VA##pv_sel_jmp")) {
                prerequisitesOpen_ = false;
                mainView_ = 0;
                navigateTo(ImageVA{sel.va});
            }
            if (!bin.isMappedImage()) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Revert This Patch##pv_sel_rev")) {
                    pendingRevertIdx = sel.patchIndex;
                    pendingRevertVA = sel.va;
                }
                if (sel.hasAutoFix) {
                    ImGui::SameLine();
                    const char* fixLbl = sel.autoFixLabel.empty()
                        ? "Apply Verified Fix##pv_sel_fix"
                        : sel.autoFixLabel.c_str();
                    if (ui::AccentButton(fixLbl, theme::col::good(),
                                         "Reverts the problematic patch and/or commits the verified upstream initializer gate fix.",
                                         true)) {
                        pendingAutoFixEntryIdx = patchVerifySelected_;
                    }
                }
            }
            if (sel.relatedInitFnVA != 0) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Trace Upstream Initializer##pv_sel_init")) {
                    traceStringOrFunctionInPrerequisites(ctx, sel.relatedInitFnVA, sel.relatedInitFnName,
                                                         BranchSteeringGoal::ReachTarget);
                }
            }
            if (sel.relatedGetterFnVA != 0) {
                ImGui::SameLine();
                if (ImGui::SmallButton("Inspect Singleton Getter##pv_sel_get")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{sel.relatedGetterFnVA});
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }

    // Binary-wide Null-Pointer Crash Risks & Upstream Fixes card
    if (!vr.nullptrFindings.empty()) {
        ImGui::Spacing();
        size_t activeHazardCount = 0;
        for (const auto& nf : vr.nullptrFindings) {
            if (nf.bypassAlreadyPatched || nf.hasActivePatchConflict) ++activeHazardCount;
        }
        const ImVec4 nfCol = activeHazardCount > 0 ? theme::col::bad() : theme::col::warn();
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        ImGui::PushStyleColor(ImGuiCol_Border, nfCol);
        if (ImGui::BeginChild("##pv_nullptr_card", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ui::Badge(activeHazardCount > 0 ? "NULLPTR CRASH HAZARD" : "NULLPTR GUARDS", nfCol);
            ImGui::SameLine();
            ImGui::TextColored(nfCol, "Detected %zu Null-Pointer Guard%s (%zu active crash hazard%s)",
                               vr.nullptrFindings.size(), vr.nullptrFindings.size() == 1 ? "" : "s",
                               activeHazardCount, activeHazardCount == 1 ? "" : "s");
            ImGui::SameLine();
            if (ImGui::SmallButton("Open Stage Gate Helper (Mass Patch)##pv_to_mass")) {
                prereqSubTab_ = 0;
                crackmeHelperDirty_ = true;
                schedulePrereqWork(ctx, kPrereqJobCrackmeHelper, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
            ui::ItemTooltip("Switch to Stage Gate Helper where safe upstream initializer fixes (NULLPTR FIX) are bundled directly into the mass-patching plan.");

            for (size_t ni = 0; ni < vr.nullptrFindings.size() && ni < 12; ++ni) {
                const auto& nf = vr.nullptrFindings[ni];
                ImGui::Separator();
                ImGui::PushID(static_cast<int>(ni) + 8400);
                ui::Badge(nf.bypassAlreadyPatched ? "BYPASSED (CRASHES!)"
                          : nf.hasActivePatchConflict ? "INIT SKIPPED"
                          : nf.hasUpstreamInit ? "UPSTREAM FIX READY" : "GUARD DETECTED",
                          (nf.bypassAlreadyPatched || nf.hasActivePatchConflict) ? theme::col::bad()
                          : nf.hasUpstreamInit ? theme::col::good() : theme::col::warn());
                ImGui::SameLine();
                ui::PushMono();
                ImGui::Text("0x%llX (%s)", static_cast<unsigned long long>(nf.checkGateVA),
                            nf.functionName.empty() ? "unknown" : nf.functionName.c_str());
                if (nf.testedPointerVA != 0) {
                    ImGui::SameLine();
                    ImGui::TextDisabled("ptr 0x%llX", static_cast<unsigned long long>(nf.testedPointerVA));
                }
                ui::PopMono();
                if (!nf.stringText.empty()) {
                    ImGui::TextDisabled("Error string: \"%s\"", nf.stringText.c_str());
                }
                if (!nf.diagnosis.empty()) {
                    ImGui::TextWrapped("%s", nf.diagnosis.c_str());
                }
                if (!nf.remediation.empty()) {
                    ImGui::TextColored(theme::col::accent(), "Fix: %s", nf.remediation.c_str());
                }
                if (ImGui::SmallButton("Jump Guard")) {
                    prerequisitesOpen_ = false;
                    mainView_ = 0;
                    navigateTo(ImageVA{nf.checkGateVA});
                }
                if (!bin.isMappedImage() && nf.bypassAlreadyPatched) {
                    ImGui::SameLine();
                    if (ui::AccentButton("Revert Crashing Bypass", theme::col::bad(),
                                         "Restore original null-pointer guard bytes before execution crashes.", true)) {
                        pendingNullFindingRevertVA = nf.checkGateVA;
                    }
                }
                if (!bin.isMappedImage() && nf.hasUpstreamInit && nf.upstreamGateVA != 0 &&
                    !nf.upstreamPatchedBytes.empty() &&
                    nf.upstreamOrigBytes.size() == nf.upstreamPatchedBytes.size()) {
                    ImGui::SameLine();
                    if (ui::AccentButton("Apply Upstream Init Fix", theme::col::good(),
                                         nf.upstreamFixSummary.empty()
                                             ? "Patch the upstream initializer gate so the pointer is legitimately initialized."
                                             : nf.upstreamFixSummary.c_str(),
                                         true)) {
                        pendingNullFindingApplyIdx = static_cast<int>(ni);
                    }
                }
                if (nf.upstreamInitFnVA != 0) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Trace Initializer")) {
                        traceStringOrFunctionInPrerequisites(ctx, nf.upstreamInitFnVA, nf.upstreamInitFnName,
                                                             BranchSteeringGoal::ReachTarget);
                    }
                }
                if (nf.getterFnVA != 0) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Inspect Getter")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{nf.getterFnVA});
                    }
                }
                ImGui::PopID();
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }

    // Execute deferred revert / auto-fix / upstream-init mutations cleanly outside loops
    if (pendingRevertIdx != ~size_t{0} && pendingRevertIdx < ctx.staticProject().patches.size()) {
        revertPatchAt(ctx, pendingRevertVA, pendingRevertIdx);
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        crackmeHelperDirty_ = true;
        patchVerifyDirty_ = true;
        stateGraphAutoBuilt_ = false;
        prereqPatchStatusOk_ = true;
        prereqPatchStatus_ = "Reverted patch #" + std::to_string(pendingRevertIdx + 1u) +
                             ". Re-verifying image...";
        schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
    } else if (pendingAutoFixEntryIdx >= 0 &&
               pendingAutoFixEntryIdx < static_cast<int>(vr.entries.size())) {
        const auto fixEntry = vr.entries[static_cast<size_t>(pendingAutoFixEntryIdx)];
        bool reverted = false;
        if (fixEntry.autoFixRevertsThisPatch && fixEntry.patchIndex < ctx.staticProject().patches.size()) {
            revertPatchAt(ctx, fixEntry.va, fixEntry.patchIndex);
            reverted = true;
        }
        bool appliedUpstream = false;
        bool liveReq = false;
        bool livePend = false;
        if (fixEntry.autoFixTargetVA != 0 && !fixEntry.autoFixPatchedBytes.empty() &&
            fixEntry.autoFixOrigBytes.size() == fixEntry.autoFixPatchedBytes.size()) {
            PatchApplyOutcome outcome{};
            appliedUpstream = applyPatchBytes(
                ctx, PatchTarget{ImageVA{fixEntry.autoFixTargetVA}},
                fixEntry.autoFixPatchedBytes,
                static_cast<uint32_t>(fixEntry.autoFixOrigBytes.size()),
                false, &outcome);
            liveReq = outcome.liveRequested;
            livePend = outcome.pending;
        }
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        crackmeHelperDirty_ = true;
        patchVerifyDirty_ = true;
        stateGraphAutoBuilt_ = false;
        bool ok = true;
        if (reverted && appliedUpstream) {
            prereqPatchStatus_ = "Reverted crashing bypass and applied safe upstream initializer fix." +
                formatPrereqPatchDeliveryNotice(ctx, frameSnap_, patchDestinationSetId_, liveReq, livePend, ok);
        } else if (reverted) {
            prereqPatchStatus_ = "Reverted problematic patch #" + std::to_string(fixEntry.patchIndex + 1u) + ".";
        } else if (appliedUpstream) {
            prereqPatchStatus_ = "Applied safe upstream initializer fix." +
                formatPrereqPatchDeliveryNotice(ctx, frameSnap_, patchDestinationSetId_, liveReq, livePend, ok);
        } else {
            ok = false;
            prereqPatchStatus_ = patchStatus_.empty() ? "Auto-fix could not be applied." : patchStatus_;
        }
        prereqPatchStatusOk_ = ok;
        if (!livePend) {
            schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    } else if (pendingNullFindingRevertVA != 0) {
        for (size_t pi = ctx.staticProject().patches.size(); pi-- > 0;) {
            if (ctx.staticProject().patches[pi].address == pendingNullFindingRevertVA) {
                revertPatchAt(ctx, pendingNullFindingRevertVA, pi);
                break;
            }
        }
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        crackmeHelperDirty_ = true;
        patchVerifyDirty_ = true;
        stateGraphAutoBuilt_ = false;
        prereqPatchStatusOk_ = true;
        prereqPatchStatus_ = "Reverted crashing null-pointer guard bypass. Re-verifying image...";
        schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
    } else if (pendingNullFindingApplyIdx >= 0 &&
               pendingNullFindingApplyIdx < static_cast<int>(vr.nullptrFindings.size())) {
        const auto nf = vr.nullptrFindings[static_cast<size_t>(pendingNullFindingApplyIdx)];
        if (nf.bypassAlreadyPatched) {
            for (size_t pi = ctx.staticProject().patches.size(); pi-- > 0;) {
                if (ctx.staticProject().patches[pi].address == nf.checkGateVA) {
                    revertPatchAt(ctx, nf.checkGateVA, pi);
                    break;
                }
            }
        }
        PatchApplyOutcome outcome{};
        if (applyPatchBytes(ctx, PatchTarget{ImageVA{nf.upstreamGateVA}},
                            nf.upstreamPatchedBytes,
                            static_cast<uint32_t>(nf.upstreamOrigBytes.size()),
                            false, &outcome)) {
            bool ok = true;
            prereqPatchStatus_ = (nf.upstreamFixSummary.empty()
                ? "Applied upstream initializer gate fix for null-pointer guard."
                : nf.upstreamFixSummary) +
                formatPrereqPatchDeliveryNotice(ctx, frameSnap_, patchDestinationSetId_,
                                                outcome.liveRequested, outcome.pending, ok);
            prereqPatchStatusOk_ = ok;
            prereqOwner_ = {};
            prereqValidationDirty_ = true;
            crackmeHelperDirty_ = true;
            patchVerifyDirty_ = true;
            stateGraphAutoBuilt_ = false;
            if (!outcome.pending) {
                schedulePrereqWork(ctx, kPrereqJobPatchVerify, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        } else {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = patchStatus_.empty() ? "Failed to apply upstream initializer gate fix." : patchStatus_;
        }
    }

    // Diagnostic Console Log panel
    ImGui::Spacing();
    ui::PaneHeading("Diagnostic Console Log",
                    "Timestamped verification trace of every address check, byte comparison, alignment check, and crash risk",
                    static_cast<int>(vr.consoleLines.size()));
    ImGui::AlignTextToFramePadding();
    ImGui::TextDisabled("Console level:");
    static const char* const kConsoleSevLabels[3] = { "All", "Errors & Crash", "Warnings+" };
    for (int s = 0; s < 3; ++s) {
        ImGui::SameLine();
        const bool active = (patchConsoleFilterSev_ == s);
        ImVec4 cCol = (s == 1) ? theme::col::bad()
                    : (s == 2) ? theme::col::warn()
                    : theme::col::accent();
        char sId[48];
        std::snprintf(sId, sizeof(sId), "%s##pv_csev_%d", kConsoleSevLabels[s], s);
        if (ui::AccentButton(sId, active ? cCol : theme::col::muted(), nullptr, active)) {
            patchConsoleFilterSev_ = s;
        }
    }

    std::vector<int> filteredLog;
    filteredLog.reserve(vr.consoleLines.size());
    for (int i = 0; i < static_cast<int>(vr.consoleLines.size()); ++i) {
        const auto sev = vr.consoleLines[static_cast<size_t>(i)].severity;
        bool keep = true;
        if (patchConsoleFilterSev_ == 1) {
            keep = (sev == PatchVerifySeverity::Error || sev == PatchVerifySeverity::CrashRisk);
        } else if (patchConsoleFilterSev_ == 2) {
            keep = (sev == PatchVerifySeverity::Error || sev == PatchVerifySeverity::CrashRisk ||
                    sev == PatchVerifySeverity::Warning);
        }
        if (keep) filteredLog.push_back(i);
    }

    ImGui::Spacing();
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
    ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
    if (ImGui::BeginChild("##pv_console_log", ImVec2(0, 210.0f * scale),
                          ImGuiChildFlags_Borders, ImGuiWindowFlags_HorizontalScrollbar)) {
        if (filteredLog.empty()) {
            ImGui::TextDisabled("No diagnostic console entries match the selected severity filter.");
        } else {
            ui::PushMono();
            ImGuiListClipper logClipper;
            logClipper.Begin(static_cast<int>(filteredLog.size()));
            while (logClipper.Step()) {
                for (int row = logClipper.DisplayStart; row < logClipper.DisplayEnd; ++row) {
                    const auto& ln = vr.consoleLines[static_cast<size_t>(filteredLog[static_cast<size_t>(row)])];
                    ImGui::PushID(row + 9200);
                    ImGui::TextColored(sevColor(ln.severity), "[%-10s]", PatchVerifySeverityName(ln.severity));
                    ImGui::SameLine(0, 4.0f * scale);
                    ImGui::TextDisabled("[%-14s]", ln.tag.c_str());
                    if (ln.va != 0) {
                        ImGui::SameLine(0, 6.0f * scale);
                        char vaBtn[32];
                        std::snprintf(vaBtn, sizeof(vaBtn), "0x%llX", static_cast<unsigned long long>(ln.va));
                        if (ImGui::SmallButton(vaBtn)) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{ln.va});
                        }
                    }
                    ImGui::SameLine(0, 6.0f * scale);
                    ImGui::TextUnformatted(ln.message.c_str());
                    ImGui::PopID();
                }
            }
            ui::PopMono();
        }
    }
    ImGui::EndChild();
    ImGui::PopStyleColor(2);
}

void BinaryViewTab::renderPrerequisites(AppContext& ctx) {
    pollPrereqAsyncResults(ctx);
    const BinaryFile& bin = ctx.staticBinary();
    if (!bin.loaded()) {
        ui::EmptyState(DS_ICON_SEARCH, "No binary loaded",
                       "Open an executable to analyze startup prerequisites, gates, and input constraints.");
        return;
    }

    const float scale = theme::UiScale();
    prereqSubTab_ = std::clamp(prereqSubTab_, 0, 4);
    const auto& meta = ctx.staticRuntimeMetadata();
    const auto& packer = meta.packer;
    const bool validPe = !bin.isMappedImage() &&
        (bin.format() == BinFormat::PE32 || bin.format() == BinFormat::PE32Plus);
    const DocumentResultIdentity curOwner = ctx.staticResultIdentity();

    // Lazy, non-blocking background scheduling per active sub-tab:
    // Patching in Tab 2 (Stage & String Tracer) or Tab 4 (Patch Verify & Console)
    // NEVER triggers redundant Overview / CrackmeHelper scans until the user visits those tabs!
    const bool overviewStale =
        !SameDocumentResultImage(prereqOwner_, curOwner) ||
        prereqFunctionsGen_ != functionsGen_ ||
        prereqImageRevision_ != bin.imageRevision();
    if (overviewStale && prereqSubTab_ != 2 && prereqSubTab_ != 4) {
        const bool alreadyReq =
            SameDocumentResultImage(prereqOverviewReqOwner_, curOwner) &&
            prereqOverviewReqRev_ == bin.imageRevision() &&
            prereqOverviewReqFnGen_ == functionsGen_;
        if (!alreadyReq) {
            uint32_t mask = kPrereqJobOverview;
            if (prereqSubTab_ == 0 && packer.verdict != PackerVerdict::Packed) {
                mask |= kPrereqJobCrackmeHelper;
            }
            schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    } else if (prereqSubTab_ == 0 && packer.verdict != PackerVerdict::Packed &&
               (crackmeHelperDirty_ ||
                !SameDocumentResultImage(crackmeHelperOwner_, curOwner) ||
                crackmeHelperImageRev_ != bin.imageRevision())) {
        const bool alreadyReq =
            prereqAsyncBusy_ &&
            SameDocumentResultImage(prereqCrackmeReqOwner_, curOwner) &&
            prereqCrackmeReqRev_ == bin.imageRevision();
        if (!alreadyReq) {
            schedulePrereqWork(ctx, kPrereqJobCrackmeHelper, stateGraphSeedVA_, stateGraphSeedLabel_);
        }
    }

    const StartupRequirementsReport& report = prereqReport_;
    const auto& cm = crackmeHelperReport_;

    // Aggregate KPI metrics for the header status strip
    size_t enforcedGates = 0;
    size_t bypassedGates = 0;
    for (const auto& g : report.gates) {
        if (g.mode == StartupGateMode::BypassedByPatch) ++bypassedGates;
        else if (g.mode == StartupGateMode::Enforced) ++enforcedGates;
    }
    size_t lockRiskCount = 0;
    for (const auto& fr : report.functionReadiness) {
        if (fr.mayLockProcess) ++lockRiskCount;
    }
    size_t pendingCrackmeSteps = 0;
    for (const auto& st : cm.patchSteps) {
        if (!st.alreadySatisfied && !st.patchedBytes.empty()) ++pendingCrackmeSteps;
    }

    ImGui::PushStyleVar(ImGuiStyleVar_ItemSpacing, ImVec2(8.0f * scale, 5.0f * scale));
    ImGui::PushTextWrapPos(0.0f);

    // Header + compact action toolbar
    const char* headerSub = !report.summary.empty() ? report.summary.c_str()
                          : (prereqAsyncBusy_ ? "Analyzing in background (UI stays responsive)..."
                                              : "Startup prerequisites, path steering, and multi-stage gate workbench");
    ui::PanelHeader("Triage Prerequisites & Gate Workbench", headerSub);
    if (prerequisitesOpen_) {
        if (ImGui::SmallButton("Back to Code View")) prerequisitesOpen_ = false;
        ui::ToolbarDivider();
    }
    if (ImGui::SmallButton("Refresh Analysis")) {
        retirePrereqAsyncWork();
        prereqOwner_ = {};
        prereqValidationDirty_ = true;
        prereqSmoke_ = {};
        crackmeHelperDirty_ = true;
        patchVerifyDirty_ = true;
        stateGraphAutoBuilt_ = false;
        uint32_t mask = (prereqSubTab_ == 4)
            ? kPrereqJobPatchVerify
            : (prereqSubTab_ == 2)
                ? (kPrereqJobStateGraphAndBranch | (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u))
                : (prereqSubTab_ == 0 ? (kPrereqJobOverview | kPrereqJobCrackmeHelper) : kPrereqJobOverview);
        schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
    }
    ui::ItemTooltip("Re-scan the active workbench view in the background without freezing the UI.");
    if (validPe) {
        ui::SameLineIfFits(165.0f * scale);
        if (ImGui::SmallButton("Import .dspatch...")) ctx.requestedImportPatchCheckpoint = true;
        ui::ItemTooltip("Import a previously exported .dspatch / .patch.json manifest as a checkpoint patch set to continue from a working state.");
        if (!frameSnap_ || !frameSnap_->attached()) {
            ui::SameLineIfFits(165.0f * scale);
            if (ImGui::SmallButton("Attach Real Process...")) ctx.requestedAttachRealProcessForUnpacked = true;
            ui::ItemTooltip("Attach protector-safe to the real running process while keeping this unpacked analysis document loaded for live dynamic string traceback.");
        }
        ui::SameLineIfFits(165.0f * scale);
        if (ImGui::SmallButton("Repack & Continue Testing...")) ctx.requestedRepackPopup = true;
        if (!ctx.staticProject().patches.empty()) {
            if (!bin.isMappedImage()) {
                ui::SameLineIfFits(185.0f * scale);
                if (ui::AccentButton("Save Patched Binary As...", theme::col::good(),
                                     "Write a standalone patched copy of this executable to disk so you can run and test your patches immediately.",
                                     true)) {
                    ctx.requestedSaveBinaryAs = true;
                }
            }
            ui::SameLineIfFits(195.0f * scale);
            if (ui::AccentButton("Export Patch Launcher (.cmd)...", theme::col::accent(),
                                 "Export a safe .cmd + .dspatch launcher that keeps the original executable untouched on disk.",
                                 true)) {
                ctx.requestedSavePatchLauncher = true;
            }
        }
    }

    // Compact KPI status strip (wraps cleanly on narrow layouts)
    {
        ImGui::Spacing();
        char kpiReq[48];
        std::snprintf(kpiReq, sizeof(kpiReq), "%zu detected", report.requirements.size());
        ui::StatePill("Prerequisites",
                      report.requirements.empty() ? theme::col::muted() : theme::col::accent(),
                      kpiReq);

        char kpiGates[64];
        std::snprintf(kpiGates, sizeof(kpiGates), "%zu active / %zu bypassed", enforcedGates, bypassedGates);
        ui::SameLineIfFits(210.0f * scale);
        ui::StatePill("Gates",
                      bypassedGates > 0 ? theme::col::good()
                    : enforcedGates > 0 ? theme::col::accent() : theme::col::muted(),
                      kpiGates);

        if (lockRiskCount > 0) {
            char kpiLock[48];
            std::snprintf(kpiLock, sizeof(kpiLock), "%zu function%s",
                          lockRiskCount, lockRiskCount == 1 ? "" : "s");
            ui::SameLineIfFits(165.0f * scale);
            ui::StatePill("Lock Risk", theme::col::bad(), kpiLock);
        }

        if (cm.valid) {
            char kpiPlan[56];
            if (cm.patchSteps.empty()) {
                std::snprintf(kpiPlan, sizeof(kpiPlan), "stages mapped");
            } else if (pendingCrackmeSteps == 0) {
                std::snprintf(kpiPlan, sizeof(kpiPlan), "all %zu satisfied", cm.patchSteps.size());
            } else {
                std::snprintf(kpiPlan, sizeof(kpiPlan), "%zu/%zu pending",
                              pendingCrackmeSteps, cm.patchSteps.size());
            }
            ui::SameLineIfFits(195.0f * scale);
            ui::StatePill("Stage Plan",
                          cm.hashStageDiagnosis.hasActivePatchConflict ? theme::col::bad()
                        : (pendingCrackmeSteps == 0 && !cm.patchSteps.empty()) ? theme::col::good()
                        : theme::col::warn(),
                          kpiPlan);
        }

        const size_t patchCount = ctx.staticProject().patches.size();
        if (patchCount > 0) {
            char kpiPatch[40];
            std::snprintf(kpiPatch, sizeof(kpiPatch), "%zu active", patchCount);
            ui::SameLineIfFits(145.0f * scale);
            ui::StatePill("Patches", theme::col::good(), kpiPatch);
        }
    }

    // Dismissible action status banner
    if (!prereqPatchStatus_.empty()) {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        ImGui::PushStyleColor(ImGuiCol_Border,
                              prereqPatchStatusOk_ ? theme::col::good() : theme::col::warn());
        if (ImGui::BeginChild("##prereq_status_banner", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ui::Badge(prereqPatchStatusOk_ ? "APPLIED" : "NOTICE",
                      prereqPatchStatusOk_ ? theme::col::good() : theme::col::warn());
            ImGui::SameLine();
            ImGui::TextWrapped("%s", prereqPatchStatus_.c_str());
            if (prereqPatchStatusOk_ && !ctx.staticProject().patches.empty() && !bin.isMappedImage()) {
                if (ui::AccentButton("Save Patched Binary As...##prereq_st_save", theme::col::good(),
                                     "Save a runnable patched copy of the executable to disk.", true)) {
                    ctx.requestedSaveBinaryAs = true;
                }
                if (validPe) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Export Patch Launcher (.cmd)...##prereq_st_cmd")) {
                        ctx.requestedSavePatchLauncher = true;
                    }
                }
                ImGui::SameLine();
            } else {
                ImGui::SameLine();
            }
            if (ImGui::SmallButton("Dismiss##prereq_st")) prereqPatchStatus_.clear();
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }

    // Packed warning banner (visible across all sub-tabs)
    if (packer.applicable && packer.verdict == PackerVerdict::Packed) {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::panelHeader());
        ImGui::PushStyleColor(ImGuiCol_Border, theme::col::warn());
        if (ImGui::BeginChild("##prereq_packed_banner", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ui::Badge("PACKED", theme::col::warn());
            ImGui::SameLine();
            ImGui::TextColored(theme::col::warn(), "Packed Executable Detected: %s", packer.summary.c_str());
            ImGui::TextWrapped("%s", packer.routeAdvice.c_str());
            if (validPe) {
                if (ui::AccentButton("Static Packed-PE Recovery...", theme::col::warn(), nullptr, true))
                    ctx.requestedAutoUnpack = true;
                if (ctx.binaryLaunchable()) {
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Adaptive Unpack..."))
                        ctx.requestedAdaptiveUnpack = true;
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);
    }

    // Provenance strip (unpack / repack lineage)
    if (meta.unpackProvenance.present || meta.repackProvenance.present) {
        ImGui::Spacing();
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        if (ImGui::BeginChild("##prereq_prov_strip", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            if (meta.unpackProvenance.present) {
                ui::Badge("UNPACKED", theme::col::good());
                ImGui::SameLine();
                ImGui::TextWrapped("Recovered from %s (%s)",
                                   meta.unpackProvenance.sourcePath.c_str(),
                                   meta.unpackProvenance.method.c_str());
                if (meta.unpackProvenance.reconstructedOepVA) {
                    char oepBtn[48];
                    std::snprintf(oepBtn, sizeof(oepBtn), "Jump to OEP 0x%llX",
                                  static_cast<unsigned long long>(meta.unpackProvenance.reconstructedOepVA));
                    if (ImGui::SmallButton(oepBtn)) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{meta.unpackProvenance.reconstructedOepVA});
                    }
                }
            }
            if (meta.repackProvenance.present) {
                ui::Badge("REPACKED", meta.repackProvenance.warnings.empty() ? theme::col::accent() : theme::col::warn());
                ImGui::SameLine();
                ImGui::TextWrapped("Parent: %s | Stub RVA 0x%08X -> OEP RVA 0x%08X | Patched bytes: %zu | Round-trip: %s",
                                   meta.repackProvenance.parentUnpackedPath.c_str(),
                                   meta.repackProvenance.stubEntryRva,
                                   meta.repackProvenance.originalEntryRva,
                                   meta.repackProvenance.appliedPatchBytes,
                                   meta.repackProvenance.roundTripVerified ? "VERIFIED" : "unverified");
                for (const auto& w : meta.repackProvenance.warnings) {
                    ImGui::PushStyleColor(ImGuiCol_Text, theme::col::warn());
                    ImGui::Bullet();
                    ImGui::TextWrapped("%s", w.c_str());
                    ImGui::PopStyleColor();
                }
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor();
    }

    ImGui::Spacing();
    static const char* const kSubTabLabels[5] = {
        "Stage Gate Helper",
        "Prerequisites & Gates",
        "Stage & String Tracer",
        "Validator & Emulator",
        "Patch Verify & Console"
    };
    prereqSubTab_ = ui::TabStrip("##prereq_subtabs", kSubTabLabels, 5, prereqSubTab_);
    ImGui::Spacing();

    auto isUserEditableKind = [](StartupReqKind k) noexcept {
        return k == StartupReqKind::LoginName ||
               k == StartupReqKind::LoginDate ||
               k == StartupReqKind::LicenseKey ||
               k == StartupReqKind::CommandLineArg ||
               k == StartupReqKind::InputLength ||
               k == StartupReqKind::HashChecksum;
    };

    auto applyExampleToDraft = [&](const StartupRequirement& r) {
        if (r.validExample.empty()) return;
        if (r.kind == StartupReqKind::LoginDate) {
            std::snprintf(prereqLoginDate_, sizeof(prereqLoginDate_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::LicenseKey || r.kind == StartupReqKind::HashChecksum) {
            std::snprintf(prereqLicenseKey_, sizeof(prereqLicenseKey_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::CommandLineArg) {
            std::snprintf(prereqCmdArgs_, sizeof(prereqCmdArgs_), "%s", r.validExample.c_str());
        } else if (r.kind == StartupReqKind::LoginName || r.kind == StartupReqKind::InputLength) {
            std::snprintf(prereqLoginName_, sizeof(prereqLoginName_), "%s", r.validExample.c_str());
        }
    };

    auto candidateForRequirement = [&](const StartupRequirement& r) -> std::string {
        switch (r.kind) {
        case StartupReqKind::LoginName:
        case StartupReqKind::InputLength:
            return prereqLoginName_[0] ? std::string(prereqLoginName_) : r.validExample;
        case StartupReqKind::LoginDate:
            return prereqLoginDate_[0] ? std::string(prereqLoginDate_) : r.validExample;
        case StartupReqKind::LicenseKey:
        case StartupReqKind::HashChecksum:
            if (prereqLicenseKey_[0]) return std::string(prereqLicenseKey_);
            if (prereqLoginName_[0]) return std::string(prereqLoginName_);
            return r.validExample;
        case StartupReqKind::CommandLineArg:
            return prereqCmdArgs_[0] ? std::string(prereqCmdArgs_) : r.validExample;
        default:
            return r.validExample;
        }
    };

    auto applyRequirementPlan = [&](const StartupRequirement& r, StartupPatchStrategy strategy) {
        const std::string candVal = candidateForRequirement(r);
        const StartupRequirementPatchPlan plan = BuildStartupRequirementPatchPlan(
            bin, ctx.staticDisassembler(), r, candVal, strategy);
        if (!plan.ok) {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = plan.error;
            return;
        }
        PatchApplyOutcome outcome{};
        if (applyPatchBytes(ctx, PatchTarget{ImageVA{plan.targetVA}}, plan.patchedBytes,
                            static_cast<uint32_t>(plan.origBytes.size()), false, &outcome)) {
            bool ok = true;
            prereqPatchStatus_ = plan.summary +
                formatPrereqPatchDeliveryNotice(
                    ctx, frameSnap_, patchDestinationSetId_, outcome.liveRequested, outcome.pending, ok);
            prereqPatchStatusOk_ = ok;
            prereqOwner_ = {};
            prereqValidationDirty_ = true;
            prereqSmoke_ = {};
            crackmeHelperDirty_ = true;
            patchVerifyDirty_ = true;
            stateGraphAutoBuilt_ = false;
            if (!outcome.pending) {
                const uint32_t mask = (prereqSubTab_ == 4)
                    ? kPrereqJobPatchVerify
                    : (prereqSubTab_ == 2)
                        ? (kPrereqJobStateGraphAndBranch | (stateGraphSeedVA_ != 0 ? kPrereqJobTargetTrace : 0u))
                        : (prereqSubTab_ == 0 ? (kPrereqJobOverview | kPrereqJobCrackmeHelper) : kPrereqJobOverview);
                schedulePrereqWork(ctx, mask, stateGraphSeedVA_, stateGraphSeedLabel_);
            }
        } else {
            prereqPatchStatusOk_ = false;
            prereqPatchStatus_ = patchStatus_.empty()
                ? ("Failed to commit FILE patch at 0x" +
                    ([](uint64_t v) { char b[32]; std::snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(v)); return std::string(b); })(plan.targetVA) + ".")
                : patchStatus_;
        }
    };

    // =========================================================================
    // TAB 0: Multi-Stage Gate & Prerequisite Patch Planner
    // =========================================================================
    if (prereqSubTab_ == 0) {
        if (report.packedHidden) {
            ui::EmptyState(DS_ICON_WARNING, "Binary is packed",
                           "Recover or unpack the executable above so upstream gates, required stages, and final decision checks can be analyzed.");
        } else {
            const ImVec4 planCountCol =
                cm.hashStageDiagnosis.hasActivePatchConflict ? theme::col::bad()
              : (pendingCrackmeSteps == 0 && !cm.patchSteps.empty()) ? theme::col::good()
              : theme::col::accent();
            ui::PaneHeading("Multi-Stage Gate & Prerequisite Patch Planner",
                            "Maps upstream gate -> required stage/function -> final decision gate and builds an ordered setup-preserving patch plan",
                            static_cast<int>(cm.patchSteps.size()), &planCountCol);

            // Count active manual hints
            int activeHintCount = 0;
            if (crackmeLoginHint_[0]) ++activeHintCount;
            if (crackmeHashHint_[0]) ++activeHintCount;
            if (crackmeCompareHint_[0]) ++activeHintCount;
            if (crackmePassStrHint_[0]) ++activeHintCount;
            if (crackmeFailStrHint_[0]) ++activeHintCount;

            bool rerunHelper = false;
            if (ui::AccentButton("Auto-Detect & Build Patch Plan", theme::col::accent(),
                                 "Scan the binary for upstream setup gates, required downstream functions, and final decision gates to build an ordered patch bundle.",
                                 true)) {
                rerunHelper = true;
            }
            ui::SameLineIfFits(185.0f * scale);
            char hintToggleLbl[64];
            if (activeHintCount > 0) {
                std::snprintf(hintToggleLbl, sizeof(hintToggleLbl), "%s Target Hints (%d)",
                              crackmeHintsExpanded_ ? "Hide" : "Show", activeHintCount);
            } else {
                std::snprintf(hintToggleLbl, sizeof(hintToggleLbl), "%s Target Hints & Overrides",
                              crackmeHintsExpanded_ ? "Hide" : "Show");
            }
            if (ImGui::SmallButton(hintToggleLbl)) {
                crackmeHintsExpanded_ = !crackmeHintsExpanded_;
            }
            if (activeHintCount > 0) {
                ui::SameLineIfFits(95.0f * scale);
                if (ImGui::SmallButton("Clear Hints")) {
                    crackmeLoginHint_[0] = '\0';
                    crackmeHashHint_[0] = '\0';
                    crackmeCompareHint_[0] = '\0';
                    crackmePassStrHint_[0] = '\0';
                    crackmeFailStrHint_[0] = '\0';
                    rerunHelper = true;
                }
            }

            // Collapsible Target Hints & Overrides card (auto-shown when no stages detected yet)
            const bool showHintsCard = crackmeHintsExpanded_ || !cm.valid;
            if (showHintsCard) {
                ImGui::Spacing();
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
                if (ImGui::BeginChild("##cm_hints_card", ImVec2(0, 0),
                                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                    ImGui::TextDisabled("Optional overrides: supply a hex VA, function name, or substring for any stage (e.g. login/init, worker/hasher, final check).");

                    ImGui::SetNextItemWidth(175.0f * scale);
                    rerunHelper |= ImGui::InputTextWithHint("##cm_login_hint", "Stage 1: Upstream gate VA / fn",
                                                            crackmeLoginHint_, sizeof(crackmeLoginHint_),
                                                            ImGuiInputTextFlags_EnterReturnsTrue);
                    if (staticCursorValid_ && !cursorLive_) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Cursor##cm_l")) {
                            std::snprintf(crackmeLoginHint_, sizeof(crackmeLoginHint_), "0x%llX",
                                          static_cast<unsigned long long>(staticCursorVA_));
                            rerunHelper = true;
                        }
                    }

                    ui::SameLineIfFits(235.0f * scale);
                    ImGui::SetNextItemWidth(175.0f * scale);
                    rerunHelper |= ImGui::InputTextWithHint("##cm_hash_hint", "Stage 2: Required fn / stage VA",
                                                            crackmeHashHint_, sizeof(crackmeHashHint_),
                                                            ImGuiInputTextFlags_EnterReturnsTrue);
                    if (staticCursorValid_ && !cursorLive_) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Cursor##cm_h")) {
                            std::snprintf(crackmeHashHint_, sizeof(crackmeHashHint_), "0x%llX",
                                          static_cast<unsigned long long>(staticCursorVA_));
                            rerunHelper = true;
                        }
                    }

                    ui::SameLineIfFits(235.0f * scale);
                    ImGui::SetNextItemWidth(175.0f * scale);
                    rerunHelper |= ImGui::InputTextWithHint("##cm_cmp_hint", "Stage 3: Final gate VA / string",
                                                            crackmeCompareHint_, sizeof(crackmeCompareHint_),
                                                            ImGuiInputTextFlags_EnterReturnsTrue);
                    if (staticCursorValid_ && !cursorLive_) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Cursor##cm_c")) {
                            std::snprintf(crackmeCompareHint_, sizeof(crackmeCompareHint_), "0x%llX",
                                          static_cast<unsigned long long>(staticCursorVA_));
                            rerunHelper = true;
                        }
                    }

                    ImGui::SetNextItemWidth(210.0f * scale);
                    rerunHelper |= ImGui::InputTextWithHint("##cm_pass_hint", "Pass string hint (e.g. Access Granted)",
                                                            crackmePassStrHint_, sizeof(crackmePassStrHint_),
                                                            ImGuiInputTextFlags_EnterReturnsTrue);
                    ui::SameLineIfFits(225.0f * scale);
                    ImGui::SetNextItemWidth(210.0f * scale);
                    rerunHelper |= ImGui::InputTextWithHint("##cm_fail_hint", "Fail string hint (e.g. Invalid / Failed)",
                                                            crackmeFailStrHint_, sizeof(crackmeFailStrHint_),
                                                            ImGuiInputTextFlags_EnterReturnsTrue);
                }
                ImGui::EndChild();
                ImGui::PopStyleColor(2);
            }

            if (rerunHelper) {
                refreshCrackmeLoginHashHelper(ctx);
            }

            ImGui::Spacing();
            ImGui::TextColored(cm.valid ? theme::col::accent() : theme::col::muted(), "%s", cm.summary.c_str());

            if (!cm.warnings.empty()) {
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                ImGui::PushStyleColor(ImGuiCol_Border, theme::col::bad());
                if (ImGui::BeginChild("##cm_warnings", ImVec2(0, 0),
                                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                    ui::Badge("ATTENTION", theme::col::bad());
                    for (const auto& w : cm.warnings) {
                        ImGui::Bullet();
                        ImGui::TextColored(theme::col::bad(), "%s", w.c_str());
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleColor(2);
            }

            if (cm.valid) {
                ImGui::Spacing();
                // 3-Stage Pipeline Cards (clean bordered panels)
                if (ImGui::BeginTable("##cm_pipeline_cards", 3,
                                      ImGuiTableFlags_SizingStretchSame | ImGuiTableFlags_NoPadOuterX)) {
                    ImGui::TableNextRow();

                    // Stage 1: Upstream Gate
                    ImGui::TableSetColumnIndex(0);
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                    ImGui::PushStyleColor(ImGuiCol_Border,
                                          cm.loginGate.found ? theme::col::accent() : theme::col::paneLine());
                    if (ImGui::BeginChild("##cm_stage1_card", ImVec2(0, 0),
                                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                        ui::Badge("STAGE 1", theme::col::accent());
                        ImGui::SameLine();
                        ImGui::TextUnformatted("Upstream Gate");
                        if (cm.loginGate.found) {
                            if (cm.loginGate.hasStatefulSideEffects) {
                                ImGui::SameLine();
                                ui::Badge("PRESERVES SETUP", theme::col::good());
                            }
                            ImGui::Separator();
                            ui::PushMono();
                            ImGui::Text("%s", cm.loginGate.functionName.c_str());
                            ImGui::TextDisabled("Fn 0x%llX", static_cast<unsigned long long>(cm.loginGate.functionVA));
                            if (cm.loginGate.gateVA) {
                                ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                                   static_cast<unsigned long long>(cm.loginGate.gateVA),
                                                   cm.loginGate.gateInsn.c_str());
                            }
                            ui::PopMono();
                            if (!cm.loginGate.matchedEvidence.empty())
                                ImGui::TextDisabled("%s", cm.loginGate.matchedEvidence.c_str());
                            ImGui::Spacing();
                            if (ImGui::SmallButton("Jump Upstream Gate##cm")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{cm.loginGate.gateVA ? cm.loginGate.gateVA : cm.loginGate.functionVA});
                            }
                        } else {
                            ImGui::Separator();
                            ImGui::TextDisabled("Not detected. Optional: expand Target Hints above and set Stage 1 VA/fn.");
                        }
                    }
                    ImGui::EndChild();
                    ImGui::PopStyleColor(2);

                    // Stage 2: Required Stage / Function
                    ImGui::TableSetColumnIndex(1);
                    const ImVec4 stage2Border =
                        !cm.hashStage.found ? theme::col::paneLine()
                      : cm.hashStageDiagnosis.hasActivePatchConflict ? theme::col::bad()
                      : (!cm.hashStageDiagnosis.stateDependencies.empty() || !cm.hashStageDiagnosis.callerStartGates.empty()) ? theme::col::warn()
                      : theme::col::good();
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                    ImGui::PushStyleColor(ImGuiCol_Border, stage2Border);
                    if (ImGui::BeginChild("##cm_stage2_card", ImVec2(0, 0),
                                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                        ui::Badge("STAGE 2", theme::col::warn());
                        ImGui::SameLine();
                        ImGui::TextUnformatted("Required Stage / Function");
                        if (cm.hashStage.found) {
                            ImGui::SameLine();
                            if (cm.hashStageDiagnosis.hasActivePatchConflict) {
                                ui::Badge("PATCH CONFLICT", theme::col::bad());
                            } else if (!cm.hashStageDiagnosis.stateDependencies.empty() || !cm.hashStageDiagnosis.callerStartGates.empty()) {
                                ui::Badge("PREREQS TRACED", theme::col::warn());
                            } else {
                                ui::Badge("LOCATED", theme::col::good());
                            }
                            ImGui::Separator();
                            ui::PushMono();
                            ImGui::Text("%s", cm.hashStage.functionName.c_str());
                            ImGui::TextDisabled("Fn 0x%llX", static_cast<unsigned long long>(cm.hashStage.functionVA));
                            ui::PopMono();
                            ImGui::TextDisabled("%zu state dep(s) | %zu caller/starter(s)",
                                                cm.hashStageDiagnosis.stateDependencies.size(),
                                                cm.hashStageDiagnosis.callerStartGates.size());
                            if (!cm.hashStage.matchedEvidence.empty())
                                ImGui::TextDisabled("%s", cm.hashStage.matchedEvidence.c_str());
                            ImGui::Spacing();
                            if (ImGui::SmallButton("Jump Required Fn##cm")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{cm.hashStage.functionVA});
                            }
                            ui::SameLineIfFits(140.0f * scale);
                            if (ImGui::SmallButton("Full Stage Diagnosis##cm")) {
                                traceStringOrFunctionInPrerequisites(ctx, cm.hashStage.functionVA, cm.hashStage.functionName);
                            }
                        } else {
                            ImGui::Separator();
                            ImGui::TextDisabled("Not detected. Expand Target Hints above and set Stage 2 function VA or string.");
                        }
                    }
                    ImGui::EndChild();
                    ImGui::PopStyleColor(2);

                    // Stage 3: Final Decision Gate
                    ImGui::TableSetColumnIndex(2);
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                    ImGui::PushStyleColor(ImGuiCol_Border,
                                          cm.compareGate.found ? theme::col::good() : theme::col::paneLine());
                    if (ImGui::BeginChild("##cm_stage3_card", ImVec2(0, 0),
                                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                        ui::Badge("STAGE 3", theme::col::good());
                        ImGui::SameLine();
                        ImGui::TextUnformatted("Final Decision Gate");
                        if (cm.compareGate.found) {
                            ImGui::Separator();
                            ui::PushMono();
                            ImGui::Text("%s", cm.compareGate.functionName.c_str());
                            ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                               static_cast<unsigned long long>(cm.compareGate.gateVA),
                                               cm.compareGate.gateInsn.c_str());
                            if (!cm.compareGate.compareInsn.empty())
                                ImGui::TextDisabled("Cmp: %s", cm.compareGate.compareInsn.c_str());
                            if (cm.compareGate.passTargetVA || cm.compareGate.failTargetVA) {
                                ImGui::TextDisabled("Pass -> 0x%llX | Fail -> 0x%llX",
                                                    static_cast<unsigned long long>(cm.compareGate.passTargetVA),
                                                    static_cast<unsigned long long>(cm.compareGate.failTargetVA));
                            }
                            ui::PopMono();
                            if (!cm.compareGate.matchedEvidence.empty())
                                ImGui::TextDisabled("%s", cm.compareGate.matchedEvidence.c_str());
                            ImGui::Spacing();
                            if (ImGui::SmallButton("Jump Final Gate##cm")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{cm.compareGate.gateVA});
                            }
                        } else {
                            ImGui::Separator();
                            ImGui::TextDisabled("Not detected. Expand Target Hints above and set Stage 3 gate VA or pass/fail string.");
                        }
                    }
                    ImGui::EndChild();
                    ImGui::PopStyleColor(2);

                    ImGui::EndTable();
                }

                // Null-Pointer Crash Risks & Upstream Fixes (integrated right above the Mass-Patching Plan)
                if (!cm.nullptrFindings.empty()) {
                    ImGui::Spacing();
                    size_t activeHazards = 0;
                    size_t fixableCount = 0;
                    for (const auto& nf : cm.nullptrFindings) {
                        if (nf.bypassAlreadyPatched || nf.hasActivePatchConflict) ++activeHazards;
                        if (nf.hasUpstreamInit && nf.upstreamGateVA != 0 && !nf.upstreamPatchedBytes.empty()) ++fixableCount;
                    }
                    const ImVec4 nfBorder = activeHazards > 0 ? theme::col::bad()
                                          : fixableCount > 0 ? theme::col::good()
                                          : theme::col::warn();
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                    ImGui::PushStyleColor(ImGuiCol_Border, nfBorder);
                    if (ImGui::BeginChild("##cm_nullptr_fixes", ImVec2(0, 0),
                                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                        ui::Badge(activeHazards > 0 ? "NULLPTR CRASH RISK" : "NULLPTR GUARDS", nfBorder);
                        ImGui::SameLine();
                        ImGui::TextColored(nfBorder,
                                           "Null-Pointer Crash Risks & Upstream Fixes (%zu guard%s, %zu active hazard%s, %zu mass-patch fix%s queued)",
                                           cm.nullptrFindings.size(), cm.nullptrFindings.size() == 1 ? "" : "s",
                                           activeHazards, activeHazards == 1 ? "" : "s",
                                           fixableCount, fixableCount == 1 ? "" : "es");
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Open Patch Verify & Console##cm_to_pv")) {
                            openPatchVerificationConsole(ctx);
                        }
                        ImGui::TextDisabled("Safe upstream initializer fixes (NULLPTR FIX) and reverts for crashing bypasses (REVERT CONFLICT) are automatically included in the Ordered Patch Plan mass-patching bundle below.");

                        for (size_t ni = 0; ni < cm.nullptrFindings.size() && ni < 8; ++ni) {
                            const auto& nf = cm.nullptrFindings[ni];
                            ImGui::Separator();
                            ImGui::PushID(static_cast<int>(ni) + 6400);
                            ui::Badge(nf.bypassAlreadyPatched ? "CRASH HAZARD"
                                      : nf.hasActivePatchConflict ? "INIT SKIPPED"
                                      : nf.hasUpstreamInit ? "AUTO-FIX IN BUNDLE"
                                      : "TRACE INITIALIZER",
                                      (nf.bypassAlreadyPatched || nf.hasActivePatchConflict) ? theme::col::bad()
                                      : nf.hasUpstreamInit ? theme::col::good() : theme::col::warn());
                            ImGui::SameLine();
                            ui::PushMono();
                            ImGui::Text("0x%llX (%s)", static_cast<unsigned long long>(nf.checkGateVA),
                                        nf.functionName.empty() ? "unknown" : nf.functionName.c_str());
                            if (nf.testedPointerVA != 0) {
                                ImGui::SameLine();
                                ImGui::TextDisabled("ptr 0x%llX", static_cast<unsigned long long>(nf.testedPointerVA));
                            }
                            ui::PopMono();
                            if (!nf.stringText.empty()) {
                                ImGui::SameLine();
                                ImGui::TextDisabled("\"%s\"", nf.stringText.c_str());
                            }
                            if (!nf.diagnosis.empty()) {
                                ImGui::TextWrapped("%s", nf.diagnosis.c_str());
                            }
                            if (!nf.remediation.empty()) {
                                ImGui::TextColored(theme::col::accent(), "Fix: %s", nf.remediation.c_str());
                            }
                            if (ImGui::SmallButton("Jump Guard")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{nf.checkGateVA});
                            }
                            if (nf.upstreamInitFnVA != 0) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Trace Initializer")) {
                                    traceStringOrFunctionInPrerequisites(ctx, nf.upstreamInitFnVA, nf.upstreamInitFnName,
                                                                         BranchSteeringGoal::ReachTarget);
                                }
                            }
                            if (nf.getterFnVA != 0) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Inspect Getter")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{nf.getterFnVA});
                                }
                            }
                            ImGui::PopID();
                        }
                    }
                    ImGui::EndChild();
                    ImGui::PopStyleColor(2);
                }

                // Ordered Patch Plan Generator Table
                if (!cm.patchSteps.empty()) {
                    ImGui::Spacing();
                    ui::PaneHeading("Ordered Patch Plan",
                                    "Applied in dependency order: revert crashing bypasses -> preserve upstream setup -> fix nullptr initializers -> enable required stage -> pass final gate",
                                    static_cast<int>(cm.patchSteps.size()), &planCountCol);

                    if (crackmeStepSelected_.size() != cm.patchSteps.size()) {
                        crackmeStepSelected_.assign(cm.patchSteps.size(), 1);
                        for (size_t i = 0; i < cm.patchSteps.size(); ++i)
                            crackmeStepSelected_[i] = cm.patchSteps[i].safeDefault ? 1 : 0;
                    }

                    auto formatHexBytes = [](const std::vector<uint8_t>& bs) -> std::string {
                        std::string out;
                        char tmp[8];
                        for (size_t i = 0; i < bs.size() && i < 12; ++i) {
                            if (i) out.push_back(' ');
                            std::snprintf(tmp, sizeof(tmp), "%02X", bs[i]);
                            out += tmp;
                        }
                        if (bs.size() > 12) out += " ...";
                        return out;
                    };

                    if (ui::BeginDataTable("##cm_patch_plan", 5,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                            ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Step", ImGuiTableColumnFlags_WidthFixed, 142.0f * scale);
                        ImGui::TableSetupColumn("Target", ImGuiTableColumnFlags_WidthFixed, 155.0f * scale);
                        ImGui::TableSetupColumn("Original -> Patched", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                        ImGui::TableSetupColumn("Why This Step Is Required", ImGuiTableColumnFlags_WidthStretch, 1.85f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 155.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                            const auto& st = cm.patchSteps[si];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(si));

                            ImGui::TableSetColumnIndex(0);
                            bool sel = crackmeStepSelected_[si] != 0;
                            if (st.alreadySatisfied) ImGui::BeginDisabled();
                            if (ImGui::Checkbox("##sel", &sel)) {
                                crackmeStepSelected_[si] = sel ? 1 : 0;
                            }
                            if (st.alreadySatisfied) ImGui::EndDisabled();
                            ImGui::SameLine();
                            const ImVec4 roleCol =
                                st.role == CrackmePatchStepRole::RevertConflictingPatch ? theme::col::bad()
                              : st.role == CrackmePatchStepRole::FixNullDerefUpstreamInit ? theme::col::good()
                              : st.role == CrackmePatchStepRole::PreserveLoginAndBypassGate ? theme::col::accent()
                              : st.role == CrackmePatchStepRole::EnableHashStageStart ? theme::col::warn()
                              : theme::col::good();
                            ui::Badge(CrackmePatchStepRoleName(st.role), roleCol);
                            if (st.alreadySatisfied) {
                                ImGui::TextColored(theme::col::good(), "SATISFIED");
                            }

                            ImGui::TableSetColumnIndex(1);
                            ui::PushMono();
                            ImGui::Text("0x%llX", static_cast<unsigned long long>(st.targetVA));
                            ui::PopMono();
                            ImGui::TextDisabled("%s", st.functionName.c_str());

                            ImGui::TableSetColumnIndex(2);
                            ui::PushMono();
                            ImGui::TextDisabled("%s", st.originalInsn.c_str());
                            ImGui::TextColored(theme::col::good(), "-> %s", st.patchedInsn.c_str());
                            ImGui::TextDisabled("[%s] -> [%s]",
                                                formatHexBytes(st.origBytes).c_str(),
                                                formatHexBytes(st.patchedBytes).c_str());
                            ui::PopMono();

                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextUnformatted(st.title.c_str());
                            ImGui::TextWrapped("%s", st.rationale.c_str());
                            for (const auto& pe : st.preservedSideEffects) {
                                ImGui::TextColored(theme::col::good(), "  + %s", pe.c_str());
                            }

                            ImGui::TableSetColumnIndex(4);
                            if (ImGui::SmallButton("Jump")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{st.targetVA});
                            }
                            if (!bin.isMappedImage() && !st.alreadySatisfied && !st.patchedBytes.empty()) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Apply Step")) {
                                    PatchApplyOutcome outcome{};
                                    if (applyPatchBytes(ctx, PatchTarget{ImageVA{st.targetVA}},
                                                        st.patchedBytes,
                                                        static_cast<uint32_t>(st.origBytes.size()),
                                                        false, &outcome)) {
                                        bool ok = true;
                                        prereqPatchStatus_ = "Applied stage patch step #" + std::to_string(st.order) +
                                                             ": " + st.title +
                                                             formatPrereqPatchDeliveryNotice(
                                                                 ctx, frameSnap_, patchDestinationSetId_,
                                                                 outcome.liveRequested, outcome.pending, ok);
                                        prereqPatchStatusOk_ = ok;
                                        prereqOwner_ = {};
                                        prereqValidationDirty_ = true;
                                        crackmeHelperDirty_ = true;
                                        patchVerifyDirty_ = true;
                                        if (!outcome.pending) {
                                            schedulePrereqWork(ctx, kPrereqJobOverview | kPrereqJobCrackmeHelper,
                                                               stateGraphSeedVA_, stateGraphSeedLabel_);
                                        }
                                    } else {
                                        prereqPatchStatusOk_ = false;
                                        prereqPatchStatus_ = patchStatus_.empty()
                                            ? ("Failed to apply stage patch step at 0x" +
                                                ([](uint64_t v) { char b[32]; std::snprintf(b, sizeof(b), "%llX", static_cast<unsigned long long>(v)); return std::string(b); })(st.targetVA))
                                            : patchStatus_;
                                    }
                                }
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }

                    // Batch Apply & Export footer bar
                    ImGui::Spacing();
                    size_t pendingSelected = 0;
                    for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                        if (crackmeStepSelected_[si] && !cm.patchSteps[si].alreadySatisfied &&
                            !cm.patchSteps[si].patchedBytes.empty()) {
                            ++pendingSelected;
                        }
                    }
                    if (!bin.isMappedImage()) {
                        char applyBundleBtn[80];
                        std::snprintf(applyBundleBtn, sizeof(applyBundleBtn),
                                      "Apply Selected Patch Bundle (%zu step%s)",
                                      pendingSelected, pendingSelected == 1 ? "" : "s");
                        if (pendingSelected == 0) ImGui::BeginDisabled();
                        if (ui::AccentButton(applyBundleBtn, theme::col::good(),
                                             "Commit every selected pending step in dependency order.")) {
                            size_t appliedCount = 0;
                            size_t failedCount = 0;
                            size_t deferredLiveCount = 0;
                            bool anyLiveRequested = false;
                            bool anyPending = false;
                            for (size_t si = 0; si < cm.patchSteps.size(); ++si) {
                                const auto& st = cm.patchSteps[si];
                                if (!crackmeStepSelected_[si] || st.alreadySatisfied || st.patchedBytes.empty())
                                    continue;
                                if (anyPending) {
                                    ++deferredLiveCount;
                                    continue;
                                }
                                PatchApplyOutcome outcome{};
                                if (applyPatchBytes(ctx, PatchTarget{ImageVA{st.targetVA}},
                                                    st.patchedBytes,
                                                    static_cast<uint32_t>(st.origBytes.size()),
                                                    false, &outcome)) {
                                    ++appliedCount;
                                    anyLiveRequested = anyLiveRequested || outcome.liveRequested;
                                    anyPending = anyPending || outcome.pending;
                                } else {
                                    ++failedCount;
                                }
                            }
                            prereqOwner_ = {};
                            prereqValidationDirty_ = true;
                            prereqSmoke_ = {};
                            crackmeHelperDirty_ = true;
                            patchVerifyDirty_ = true;
                            if (!anyPending && appliedCount > 0) {
                                schedulePrereqWork(ctx, kPrereqJobOverview | kPrereqJobCrackmeHelper,
                                                   stateGraphSeedVA_, stateGraphSeedLabel_);
                            }
                            if (failedCount == 0 && appliedCount > 0 && deferredLiveCount == 0) {
                                bool ok = true;
                                prereqPatchStatus_ = "Applied " + std::to_string(appliedCount) +
                                                     " ordered stage patch step(s) cleanly (upstream setup preserved, nullptr initializers fixed, required stage enabled, final gate patched)." +
                                                     formatPrereqPatchDeliveryNotice(
                                                         ctx, frameSnap_, patchDestinationSetId_,
                                                         anyLiveRequested, anyPending, ok);
                                prereqPatchStatusOk_ = ok;
                                ui::Toast(ok ? ui::ToastKind::Success : ui::ToastKind::Warn, prereqPatchStatus_);
                            } else if (appliedCount > 0 && deferredLiveCount > 0) {
                                prereqPatchStatusOk_ = true;
                                prereqPatchStatus_ = "Queued step #1 for LIVE + FILE verification. Click 'Apply Selected Patch Bundle' again once the live write completes for the remaining " +
                                                     std::to_string(deferredLiveCount) + " step(s) (or detach to stage all at once).";
                                ui::Toast(ui::ToastKind::Info, prereqPatchStatus_);
                            } else {
                                prereqPatchStatusOk_ = false;
                                prereqPatchStatus_ = "Applied " + std::to_string(appliedCount) +
                                                     " step(s), " + std::to_string(failedCount) + " failed" +
                                                     (patchStatus_.empty() ? "." : (": " + patchStatus_));
                                ui::Toast(ui::ToastKind::Warn, prereqPatchStatus_);
                            }
                        }
                        if (pendingSelected == 0) ImGui::EndDisabled();
                        if (!ctx.staticProject().patches.empty()) {
                            ui::SameLineIfFits(210.0f * scale);
                            if (ui::AccentButton("Verify Patches & Console##cm_pv", theme::col::accent(),
                                                 "Inspect every applied patch, VA/RVA/file offset, byte sync, and nullptr crash risk before running.",
                                                 true)) {
                                openPatchVerificationConsole(ctx);
                            }
                            ui::SameLineIfFits(210.0f * scale);
                            if (ui::AccentButton("Save Patched Binary As...##cm_save", theme::col::good(),
                                                 "Write a standalone patched executable to disk so you can test it immediately.",
                                                 true)) {
                                ctx.requestedSaveBinaryAs = true;
                            }
                        }
                        if (validPe && !ctx.staticProject().patches.empty()) {
                            ui::SameLineIfFits(245.0f * scale);
                            if (ui::AccentButton("Export Safe Patch Launcher (.cmd)...", theme::col::accent(),
                                                 "Export a runnable .cmd + .dspatch launcher keeping the original executable unmodified on disk.")) {
                                ctx.requestedSavePatchLauncher = true;
                            }
                        }
                    }
                }

                // Runtime verification checklist
                if (!cm.verificationSteps.empty()) {
                    ImGui::Spacing();
                    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                    if (ImGui::BeginChild("##cm_verify_checklist", ImVec2(0, 0),
                                          ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                        ui::Badge("VERIFY", theme::col::accent());
                        ImGui::SameLine();
                        ImGui::TextUnformatted("Runtime Verification Checklist");
                        for (const auto& step : cm.verificationSteps) {
                            ImGui::Bullet();
                            ImGui::TextWrapped("%s", step.c_str());
                        }
                    }
                    ImGui::EndChild();
                    ImGui::PopStyleColor();
                }
            }
        }
    }

    // =========================================================================
    // TAB 1: Discovered Startup Prerequisites, Function Readiness & Gate State
    // =========================================================================
    else if (prereqSubTab_ == 1) {
        // 1. Discovered Startup Requirements table
        ui::PaneHeading("Discovered Startup Prerequisites",
                        "What each check verifies & safe bypass options",
                        static_cast<int>(report.requirements.size()));
        if (report.requirements.empty()) {
            ImGui::TextDisabled("No explicit startup length, hash/checksum, credential, date, license, or external environment checks detected.");
        } else if (ui::BeginDataTable("##startup_reqs", 6,
                                      ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                      ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn("Check Type", ImGuiTableColumnFlags_WidthFixed, 134.0f * scale);
            ImGui::TableSetupColumn("What This Prerequisite Does", ImGuiTableColumnFlags_WidthStretch, 2.2f);
            ImGui::TableSetupColumn("Checked Rules & Pass/Fail", ImGuiTableColumnFlags_WidthStretch, 1.5f);
            ImGui::TableSetupColumn("Valid Example & Auto-Patch", ImGuiTableColumnFlags_WidthFixed, 196.0f * scale);
            ImGui::TableSetupColumn("Gate State", ImGuiTableColumnFlags_WidthFixed, 130.0f * scale);
            ImGui::TableSetupColumn("Navigate & Bypass", ImGuiTableColumnFlags_WidthFixed, 210.0f * scale);
            ImGui::TableHeadersRow();

            for (size_t i = 0; i < report.requirements.size(); ++i) {
                const auto& r = report.requirements[i];
                ImGui::TableNextRow();
                ImGui::PushID(static_cast<int>(i));

                ImGui::TableSetColumnIndex(0);
                const char* badgeText = !r.checkCategoryLabel.empty()
                    ? r.checkCategoryLabel.c_str()
                    : StartupReqKindName(r.kind);
                ui::Badge(badgeText,
                          r.kind == StartupReqKind::PackedHidden ? theme::col::warn()
                        : r.proven ? theme::col::good() : theme::col::accent());
                ImGui::TextDisabled("%s (%.0f%%)", r.proven ? "Proven" : "Candidate", r.confidence * 100.0f);

                ImGui::TableSetColumnIndex(1);
                ImGui::TextUnformatted(r.title.c_str());
                if (!r.parameterLocation.empty())
                    ImGui::TextDisabled("Inspected Input: %s", r.parameterLocation.c_str());
                const std::string& plainText = !r.whatItChecks.empty() ? r.whatItChecks : r.plainSummary;
                ImGui::TextWrapped("%s", plainText.c_str());
                if (!r.decodedConditionInsn.empty()) {
                    ui::PushMono();
                    ImGui::TextColored(theme::col::accent(), "Branch: %s", r.decodedConditionInsn.c_str());
                    ui::PopMono();
                }
                if (r.hasBranchTargets) {
                    ui::PushMono();
                    ImGui::TextDisabled("Pass -> 0x%llX  |  Fail -> 0x%llX",
                                        static_cast<unsigned long long>(r.branchPassVA),
                                        static_cast<unsigned long long>(r.branchFailVA));
                    ui::PopMono();
                }
                if (!r.callers.empty()) {
                    std::string callerLine = "Called by: ";
                    for (size_t ci = 0; ci < r.callers.size() && ci < 4; ++ci) {
                        if (ci) callerLine += ", ";
                        callerLine += r.callers[ci];
                    }
                    ImGui::TextDisabled("%s", callerLine.c_str());
                }
                if (!r.referencedApis.empty()) {
                    std::string apiLine = "OS APIs: ";
                    for (size_t ai = 0; ai < r.referencedApis.size() && ai < 5; ++ai) {
                        if (ai) apiLine += ", ";
                        apiLine += r.referencedApis[ai];
                    }
                    ImGui::TextDisabled("%s", apiLine.c_str());
                }
                if (!r.downstreamImpact.empty()) {
                    ImGui::TextColored(theme::col::warn(), "Downstream impact: %s", r.downstreamImpact.c_str());
                }
                if (ImGui::IsItemHovered() && !r.evidence.empty()) {
                    ImGui::BeginTooltip();
                    ImGui::TextDisabled("Instruction & Symbol Evidence:");
                    for (const auto& ev : r.evidence) ImGui::BulletText("%s", ev.c_str());
                    ImGui::EndTooltip();
                }

                ImGui::TableSetColumnIndex(2);
                if (!r.plainRuleSteps.empty()) {
                    for (const auto& step : r.plainRuleSteps) {
                        ImGui::Bullet();
                        ImGui::TextWrapped("%s", step.c_str());
                    }
                } else {
                    ImGui::TextWrapped("%s", r.expectedFormat.c_str());
                }
                if (!r.onPassOutcome.empty()) {
                    ImGui::TextColored(theme::col::good(), "Pass: %s", r.onPassOutcome.c_str());
                }
                if (!r.onFailOutcome.empty()) {
                    ImGui::TextColored(theme::col::warn(), "Fail: %s", r.onFailOutcome.c_str());
                }

                ImGui::TableSetColumnIndex(3);
                if (!r.validExample.empty()) {
                    ui::PushMono();
                    ImGui::TextUnformatted(r.validExample.c_str());
                    ui::PopMono();
                    if (isUserEditableKind(r.kind)) {
                        if (ImGui::SmallButton("Use Example")) {
                            applyExampleToDraft(r);
                            prereqValidationDirty_ = true;
                            prereqSubTab_ = 3;
                        }
                        ui::ItemTooltip("Copy this valid example into the Validator & Emulator sub-tab to test length, format, and hash rules.");
                    }
                    if (!bin.isMappedImage() && r.kind != StartupReqKind::PackedHidden) {
                        if (isUserEditableKind(r.kind)) ImGui::SameLine();
                        if (ImGui::SmallButton("Patch Example")) {
                            applyRequirementPlan(r, StartupPatchStrategy::PatchValidExample);
                        }
                        ui::ItemTooltip("Write the valid example (0x00-padded) directly into the binary's string/immediate slot.");
                    }
                } else {
                    ImGui::TextDisabled("-");
                }

                ImGui::TableSetColumnIndex(4);
                const ImVec4 gcol = r.gateMode == StartupGateMode::BypassedByPatch ? theme::col::good()
                                  : r.gateMode == StartupGateMode::InvertedByPatch || r.gateMode == StartupGateMode::ModifiedByPatch ? theme::col::warn()
                                  : r.gateMode == StartupGateMode::Enforced ? theme::col::accent()
                                  : theme::col::muted();
                ui::Badge(StartupGateModeName(r.gateMode), gcol);
                if (r.hasGateVA) {
                    ImGui::TextDisabled(r.gateJumpsToAccept ? "Polarity: jumps-on-pass" : "Polarity: jumps-on-fail");
                }

                ImGui::TableSetColumnIndex(5);
                if (r.hasCheckVA) {
                    if (ImGui::SmallButton("Check")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{r.checkVA});
                    }
                }
                if (r.hasGateVA) {
                    if (r.hasCheckVA) ImGui::SameLine();
                    if (ImGui::SmallButton("Gate")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{r.gateVA});
                    }
                }
                if (r.hasGateVA || r.hasCheckVA) {
                    ImGui::SameLine();
                    const uint64_t bmVa = r.hasGateVA ? r.gateVA : r.checkVA;
                    const bool bookmarked = hasBookmarkAt(bmVa);
                    if (ImGui::SmallButton(bookmarked ? "Bookmarked" : "Bookmark")) {
                        addOrToggleBookmark(ctx, bmVa, r.title, true);
                    }
                }
                if (!bin.isMappedImage() && r.kind != StartupReqKind::PackedHidden) {
                    if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) {
                        if (ImGui::SmallButton("Auto-Bypass Gate")) {
                            applyRequirementPlan(r, StartupPatchStrategy::SmartBypassGate);
                        }
                        if (ImGui::IsItemHovered()) {
                            ImGui::SetTooltip("%s",
                                r.gateJumpsToAccept
                                    ? "Rewrites this conditional branch into an unconditional JMP so execution always jumps to the passing path without needing the prerequisite."
                                    : "NOPs out this conditional failure jump so execution always falls through to the passing path without needing the prerequisite.");
                        }
                    }
                    bool checkInExec = false;
                    uint64_t checkFileOff = 0;
                    if (r.hasCheckVA && bin.vaToOffset(r.checkVA, checkFileOff)) {
                        for (const auto& sec : bin.sections()) {
                            if (sec.executable &&
                                checkFileOff >= sec.rawOffset &&
                                checkFileOff - sec.rawOffset < sec.rawSize) {
                                checkInExec = true;
                                break;
                            }
                        }
                    }
                    const bool canForceFnReturn =
                        checkInExec &&
                        !r.mayLockProcessIfSkipped &&
                        r.kind != StartupReqKind::StateGate &&
                        r.kind != StartupReqKind::ProcessLock &&
                        r.kind != StartupReqKind::MutexLock &&
                        r.kind != StartupReqKind::IntegrityCheck &&
                        r.kind != StartupReqKind::ConfigFile &&
                        r.kind != StartupReqKind::RegistryState &&
                        r.kind != StartupReqKind::NetworkEndpoint &&
                        r.gateMode != StartupGateMode::BypassedByPatch;
                    if (canForceFnReturn) {
                        if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) ImGui::SameLine();
                        if (ImGui::SmallButton("Force Return 1")) {
                            applyRequirementPlan(r, StartupPatchStrategy::ForceValidatorReturnTrue);
                        }
                        if (ImGui::IsItemHovered()) {
                            ImGui::SetTooltip("Patches pure validator entry at 0x%llX with `mov eax, 1; ret` (B8 01 00 00 00 C3).",
                                              static_cast<unsigned long long>(r.checkVA));
                        }
                    } else if (r.mayLockProcessIfSkipped) {
                        if (r.hasGateVA && r.gateMode == StartupGateMode::Enforced) ImGui::SameLine();
                        ui::Badge("LOCK GUARD", theme::col::warn());
                        if (ImGui::IsItemHovered() && !r.lockRiskReason.empty()) {
                            ImGui::SetTooltip("%s", r.lockRiskReason.c_str());
                        }
                    }
                }
                ImGui::PopID();
            }
            ui::EndDataTable();
        }

        // 1b. Inter-Procedural Function Start Readiness & Process-Lock Audit
        if (!report.functionReadiness.empty()) {
            ImGui::Spacing();
            const ImVec4 lockCol = lockRiskCount > 0 ? theme::col::warn() : theme::col::accent();
            ui::PaneHeading("Function Start Readiness & Process-Lock Audit",
                            "Upstream start gates, global state writes, and lock impact if skipped",
                            static_cast<int>(report.functionReadiness.size()), &lockCol);
            if (ui::BeginDataTable("##func_readiness", 4,
                                   ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                   ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Function & Callers", ImGuiTableColumnFlags_WidthStretch, 1.15f);
                ImGui::TableSetupColumn("Start Condition & Gate", ImGuiTableColumnFlags_WidthStretch, 1.45f);
                ImGui::TableSetupColumn("State & Lock Impact If Not Started", ImGuiTableColumnFlags_WidthStretch, 1.65f);
                ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 235.0f * scale);
                ImGui::TableHeadersRow();

                const size_t maxRows = std::min<size_t>(report.functionReadiness.size(), 16u);
                for (size_t fi = 0; fi < maxRows; ++fi) {
                    const auto& fr = report.functionReadiness[fi];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(fi));

                    ImGui::TableSetColumnIndex(0);
                    ui::PushMono();
                    ImGui::Text("%s", fr.functionName.c_str());
                    ImGui::TextDisabled("0x%llX", static_cast<unsigned long long>(fr.functionVA));
                    ui::PopMono();
                    if (fr.mayLockProcess) {
                        ImGui::SameLine();
                        ui::Badge("LOCK RISK", theme::col::bad());
                    }
                    if (!fr.callers.empty()) {
                        std::string cLine = "Callers: ";
                        for (size_t ci = 0; ci < fr.callers.size() && ci < 3; ++ci) {
                            if (ci) cLine += ", ";
                            cLine += fr.callers[ci];
                        }
                        ImGui::TextDisabled("%s", cLine.c_str());
                    } else {
                        ImGui::TextDisabled("No direct static callers");
                    }

                    ImGui::TableSetColumnIndex(1);
                    ImGui::TextWrapped("%s", fr.startConditionSummary.c_str());
                    if (fr.hasPrimaryGate) {
                        ui::PushMono();
                        ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                           static_cast<unsigned long long>(fr.primaryGateVA),
                                           fr.primaryGateInsn.c_str());
                        ui::PopMono();
                    }

                    ImGui::TableSetColumnIndex(2);
                    if (fr.mayLockProcess) {
                        ImGui::TextColored(theme::col::warn(), "%s", fr.ifNotStartedImpact.c_str());
                    } else {
                        ImGui::TextWrapped("%s", fr.ifNotStartedImpact.c_str());
                    }
                    if (!fr.downstreamDependents.empty()) {
                        std::string depLine = "Dependents: ";
                        for (size_t di = 0; di < fr.downstreamDependents.size() && di < 3; ++di) {
                            if (di) depLine += ", ";
                            depLine += fr.downstreamDependents[di].functionName;
                        }
                        ImGui::TextDisabled("%s", depLine.c_str());
                    }
                    if (!fr.blockingPrimitives.empty()) {
                        std::string blkLine = "Blocking APIs: ";
                        for (size_t bi = 0; bi < fr.blockingPrimitives.size() && bi < 3; ++bi) {
                            if (bi) blkLine += ", ";
                            blkLine += fr.blockingPrimitives[bi];
                        }
                        ImGui::TextColored(theme::col::bad(), "%s", blkLine.c_str());
                    }

                    ImGui::TableSetColumnIndex(3);
                    if (ImGui::SmallButton("Jump")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{fr.functionVA});
                    }
                    if (fr.hasPrimaryGate) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Gate")) {
                            prerequisitesOpen_ = false;
                            mainView_ = 0;
                            navigateTo(ImageVA{fr.primaryGateVA});
                        }
                    }
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Trace Start")) {
                        traceStringOrFunctionInPrerequisites(ctx, fr.functionVA, fr.functionName);
                    }
                    if (!bin.isMappedImage() && fr.hasPrimaryGate) {
                        if (ImGui::SmallButton("Auto-Bypass Gate")) {
                            StartupRequirement synth;
                            synth.id = "func_readiness_gate_patch";
                            synth.kind = StartupReqKind::StateGate;
                            synth.hasGateVA = true;
                            synth.gateVA = fr.primaryGateVA;
                            synth.gateJumpsToAccept = fr.primaryGateJumpsToAccept;
                            applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                        }
                    }
                    ImGui::PopID();
                }
                ui::EndDataTable();
            }
        }

        // 2. Executable Gate State Inspector (pristine vs active patched bytes)
        if (!report.gates.empty()) {
            ImGui::Spacing();
            ui::PaneHeading("Executable Gate State Inspector",
                            "Pristine vs active patched instruction bytes",
                            static_cast<int>(report.gates.size()));
            if (ui::BeginDataTable("##startup_gates", 5,
                                   ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                   ImGuiTableFlags_Resizable | ImGuiTableFlags_SizingStretchProp)) {
                ImGui::TableSetupColumn("Gate VA", ImGuiTableColumnFlags_WidthFixed, 115.0f * scale);
                ImGui::TableSetupColumn("Original Instruction", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("Active Instruction", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                ImGui::TableSetupColumn("State", ImGuiTableColumnFlags_WidthFixed, 125.0f * scale);
                ImGui::TableSetupColumn("Inspect", ImGuiTableColumnFlags_WidthFixed, 145.0f * scale);
                ImGui::TableHeadersRow();

                for (size_t i = 0; i < report.gates.size(); ++i) {
                    const auto& g = report.gates[i];
                    ImGui::TableNextRow();
                    ImGui::PushID(static_cast<int>(i));

                    ImGui::TableSetColumnIndex(0);
                    ui::PushMono();
                    ImGui::Text("0x%llX", static_cast<unsigned long long>(g.gateVA));
                    ui::PopMono();

                    ImGui::TableSetColumnIndex(1);
                    ui::PushMono();
                    ImGui::TextUnformatted(g.originalInsn.c_str());
                    ui::PopMono();

                    ImGui::TableSetColumnIndex(2);
                    ui::PushMono();
                    ImGui::TextColored(g.mode == StartupGateMode::Enforced ? theme::col::instructionText() : theme::col::warn(),
                                       "%s", g.currentInsn.c_str());
                    ui::PopMono();

                    ImGui::TableSetColumnIndex(3);
                    ui::Badge(StartupGateModeName(g.mode),
                              g.mode == StartupGateMode::BypassedByPatch ? theme::col::good()
                            : g.mode == StartupGateMode::Enforced ? theme::col::accent()
                            : theme::col::warn());
                    if (ImGui::IsItemHovered() && !g.plainImpact.empty())
                        ImGui::SetTooltip("%s", g.plainImpact.c_str());

                    ImGui::TableSetColumnIndex(4);
                    if (ImGui::SmallButton("Assembly")) {
                        prerequisitesOpen_ = false;
                        mainView_ = 0;
                        navigateTo(ImageVA{g.gateVA});
                    }
                    if (ArchSupportsDecompiler(ctx.staticArch())) {
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Pseudo")) {
                            prerequisitesOpen_ = false;
                            navigateToStaticView(ImageVA{g.gateVA}, DocumentView::Pseudocode);
                        }
                    }
                    ImGui::PopID();
                }
                ui::EndDataTable();
            }
        }
    }

    // =========================================================================
    // TAB 2: Backward State-Gate Tracer, Stage Diagnosis & String -> Gate Routes
    // =========================================================================
    else if (prereqSubTab_ == 2) {
        if (report.packedHidden) {
            ui::EmptyState(DS_ICON_WARNING, "Binary is packed",
                           "Unpack or recover the executable first to trace upstream state producers and string gates.");
        } else {
            ui::PaneHeading("Stage Prerequisite & String-to-Gate Tracer",
                            "Trace backward from an error string, function, or state flag to every upstream initializer and controlling branch");

            ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
            ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
            bool runTrace = false;
            if (ImGui::BeginChild("##prereq_trace_bar", ImVec2(0, 0),
                                  ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                ImGui::SetNextItemWidth(300.0f * scale);
                const bool enterTrace = ImGui::InputTextWithHint(
                    "##prereq_trace_input",
                    "Hex VA, function name, or string (e.g. hasn't started / hash)",
                    prereqTraceTarget_, sizeof(prereqTraceTarget_),
                    ImGuiInputTextFlags_EnterReturnsTrue);
                ui::SameLineIfFits(140.0f * scale);
                runTrace = ui::AccentButton("Trace & Diagnose", theme::col::accent(),
                                            "Resolve controlling gates, upstream state writers, and active patch conflicts for this target.",
                                            true) || enterTrace;
                if (staticCursorValid_ && !cursorLive_) {
                    ui::SameLineIfFits(115.0f * scale);
                    if (ImGui::SmallButton("Use Cursor VA")) {
                        std::snprintf(prereqTraceTarget_, sizeof(prereqTraceTarget_), "0x%llX",
                                      static_cast<unsigned long long>(staticCursorVA_));
                    }
                    ui::SameLineIfFits(185.0f * scale);
                    if (ImGui::SmallButton("Diagnose Cursor Function")) {
                        const Func* fn = funcContaining(staticCursorVA_);
                        const uint64_t targetVa = fn ? fn->address : staticCursorVA_;
                        const std::string lbl = fn ? (annName(ctx, fn->address).empty() ? fn->name : annName(ctx, fn->address)) : "";
                        traceStringOrFunctionInPrerequisites(ctx, targetVa, lbl);
                    }
                }
                if (frameSnap_ && frameSnap_->attached() &&
                    frameSnap_->state == DbgState::Paused &&
                    frameSnap_->registersValid && frameSnap_->regs.rip != 0) {
                    ui::SameLineIfFits(200.0f * scale);
                    if (ui::AccentButton("Trace Paused Function (RIP)", theme::col::good(),
                                         "Map the live paused RIP back to the static/unpacked function (e.g. right after a Hardware Read Watchpoint hits) and trace all upstream gates and initializers.",
                                         true)) {
                        uint64_t staticRipVA = 0;
                        std::string detail;
                        if (resolveLiveStringToStaticVA(ctx, frameSnap_->regs.rip, {}, staticRipVA, detail)) {
                            const Func* fn = funcContaining(staticRipVA);
                            const uint64_t targetVa = fn ? fn->address : staticRipVA;
                            const std::string lbl = fn ? (annName(ctx, fn->address).empty() ? fn->name : annName(ctx, fn->address)) : "";
                            traceStringOrFunctionInPrerequisites(ctx, targetVa, lbl);
                            prereqPatchStatusOk_ = true;
                            prereqPatchStatus_ = "Traced live paused RIP via " + detail;
                        } else {
                            prereqPatchStatusOk_ = false;
                            prereqPatchStatus_ = "Paused RIP is outside the loaded static/unpacked image (step out of system DLLs first).";
                        }
                    }
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor(2);

            if (runTrace && prereqTraceTarget_[0] != '\0') {
                uint64_t resolvedVA = 0;
                std::string matchedHint;
                const std::string query(prereqTraceTarget_);
                char* endPtr = nullptr;
                const uint64_t parsed = std::strtoull(query.c_str(), &endPtr, 16);
                if (endPtr && endPtr != query.c_str() && *endPtr == '\0' && parsed != 0) {
                    resolvedVA = parsed;
                } else {
                    std::string lq = query;
                    for (char& ch : lq) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                    // Search ALL static strings (no 16,384 cap!) with strict 4-tier priority so an exact-case
                    // string (e.g. "platform manager not initialized") is NEVER silently overwritten by a
                    // differently-capitalized sibling ("Platform Manager not initialized") that appeared earlier.
                    int bestTier = 99;
                    bool bestHasXr = false;
                    if (!stringsLive_) {
                        for (const auto& s : strings_) {
                            int tier = 99;
                            if (s.text == query) {
                                tier = 0; // Exact-case full match
                            } else if (s.text.find(query) != std::string::npos) {
                                tier = 1; // Exact-case substring match
                            } else {
                                std::string ls = s.text;
                                for (char& ch : ls) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                                if (ls == lq) tier = 2; // Case-insensitive full match
                                else if (ls.find(lq) != std::string::npos) tier = 3; // Case-insensitive substring
                            }
                            if (tier == 99) continue;
                            const auto* xr = xrefIndex_.sources(s.address);
                            const bool hasXr = (xr && !xr->empty());
                            if (tier < bestTier || (tier == bestTier && hasXr && !bestHasXr)) {
                                bestTier = tier;
                                bestHasXr = hasXr;
                                resolvedVA = s.address;
                                matchedHint = s.text;
                                if (bestTier == 0 && bestHasXr) break;
                            }
                        }
                    }
                    if (resolvedVA == 0) {
                        for (const auto& f : functions_) {
                            const std::string custom = annName(ctx, f.address);
                            const std::string& fname = custom.empty() ? f.name : custom;
                            std::string lf = fname;
                            for (char& ch : lf) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                            if (lf.find(lq) != std::string::npos) {
                                resolvedVA = f.address;
                                matchedHint = fname;
                                break;
                            }
                        }
                    }
                }
                if (resolvedVA != 0) {
                    schedulePrereqWork(ctx, kPrereqJobTargetTrace | kPrereqJobStateGraphAndBranch,
                                       resolvedVA, matchedHint);
                } else {
                    prereqCustomTrace_ = {};
                    prereqStageDiag_ = {};
                    prereqStringGates_.clear();
                    prereqPatchStatusOk_ = false;
                    prereqPatchStatus_ = "Could not match \"" + query + "\" to a valid hex VA, function name, or binary string.";
                }
            }

            // Multi-Branch Path Decision Advisor + Interactive Startup State Dependency Graph
            renderBranchDecisionAdvisor(ctx);
            renderStartupStateGraphCanvas(ctx);

            auto renderTraceCard = [&](const StartupDependencyTrace& tr, const char* cardId) {
                if (!tr.valid) return;
                ImGui::Spacing();
                ImGui::PushID(cardId);
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
                if (ImGui::BeginChild("##dep_trace_card", ImVec2(0, 0),
                                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                    if (tr.isFunctionStartTrace && !tr.targetFunctionName.empty()) {
                        ui::Badge("FUNCTION START", theme::col::accent());
                        ImGui::SameLine();
                        ImGui::TextColored(theme::col::accent(), "%s @ 0x%llX",
                                           tr.targetFunctionName.c_str(),
                                           static_cast<unsigned long long>(tr.targetFunctionVA));
                    }
                    if (!tr.errorString.empty())
                        ImGui::TextColored(theme::col::warn(), "Downstream Error: \"%s\"", tr.errorString.c_str());
                    ImGui::TextColored(theme::col::warn(), tr.isFunctionStartTrace
                        ? "Why this function may not start / lock the process:"
                        : "Why flipping the error branch alone fails:");
                    ImGui::TextWrapped("%s", tr.whyNaivePatchFails.c_str());
                    if (!tr.lockImpactSummary.empty() && tr.lockImpactSummary != tr.whyNaivePatchFails) {
                        ImGui::TextColored(theme::col::bad(), "Process Lock Impact: %s", tr.lockImpactSummary.c_str());
                    }

                    if (tr.hasCheckedVarVA) {
                        ImGui::Text("Checked State Variable: ");
                        ImGui::SameLine();
                        ui::PushMono();
                        ImGui::TextColored(theme::col::accent(), "0x%llX (%s)",
                                           static_cast<unsigned long long>(tr.checkedVarVA),
                                           tr.checkedVarLabel.c_str());
                        ui::PopMono();
                        ImGui::SameLine();
                        if (ImGui::SmallButton("Bookmark Flag")) {
                            addOrToggleBookmark(ctx, tr.checkedVarVA, tr.checkedVarLabel, false);
                        }
                    }
                    for (const auto& step : tr.stepByStepGuide) {
                        ImGui::Bullet();
                        ImGui::TextWrapped("%s", step.c_str());
                    }

                    if (!tr.writers.empty() && ui::BeginDataTable("##dep_writers", 4,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Upstream Writer", ImGuiTableColumnFlags_WidthStretch, 1.3f);
                        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.4f);
                        ImGui::TableSetupColumn("Controlling Enabler Gate", ImGuiTableColumnFlags_WidthStretch, 1.5f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 290.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t wi = 0; wi < tr.writers.size(); ++wi) {
                            const auto& w = tr.writers[wi];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(wi));

                            ImGui::TableSetColumnIndex(0);
                            ui::PushMono();
                            ImGui::Text("0x%llX", static_cast<unsigned long long>(w.writeVA));
                            ui::PopMono();
                            ImGui::TextDisabled("%s (%s)", w.functionName.c_str(),
                                                w.isEnablingWrite ? "Starts stage" : "Resets flag");

                            ImGui::TableSetColumnIndex(1);
                            ui::PushMono();
                            ImGui::TextWrapped("%s", w.instructionText.c_str());
                            ui::PopMono();

                            ImGui::TableSetColumnIndex(2);
                            if (w.hasEnablerGate) {
                                ui::PushMono();
                                ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                                   static_cast<unsigned long long>(w.enablerGateVA),
                                                   w.enablerGateInsn.c_str());
                                ui::PopMono();
                                ImGui::TextWrapped("%s", w.enablerSummary.c_str());
                            } else {
                                ImGui::TextDisabled("Unconditional write inside %s (inspect callers)", w.functionName.c_str());
                            }

                            ImGui::TableSetColumnIndex(3);
                            if (ImGui::SmallButton("Jump Writer")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{w.writeVA});
                            }
                            ImGui::SameLine();
                            if (ImGui::SmallButton("BM Writer")) {
                                addOrToggleBookmark(ctx, w.writeVA, "Writer: " + w.functionName, false);
                            }
                            if (w.hasEnablerGate) {
                                if (ImGui::SmallButton("Jump Gate")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{w.enablerGateVA});
                                }
                                ImGui::SameLine();
                                if (ImGui::SmallButton("BM Gate")) {
                                    addOrToggleBookmark(ctx, w.enablerGateVA, "Enabler Gate: " + w.functionName, false);
                                }
                                if (!bin.isMappedImage() && w.isEnablingWrite) {
                                    ImGui::SameLine();
                                    if (ImGui::SmallButton("Auto-Bypass Gate")) {
                                        StartupRequirement synth;
                                        synth.id = "enabler_gate_patch";
                                        synth.kind = StartupReqKind::StateGate;
                                        synth.hasGateVA = true;
                                        synth.gateVA = w.enablerGateVA;
                                        synth.gateJumpsToAccept = w.enablerGateJumpsToAccept;
                                        applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                    }
                                }
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleColor(2);
                ImGui::PopID();
            };

            if (prereqStageDiag_.valid) {
                ImGui::Spacing();
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                ImGui::PushStyleColor(ImGuiCol_Border,
                                      prereqStageDiag_.hasActivePatchConflict ? theme::col::bad() : theme::col::accent());
                if (ImGui::BeginChild("##stage_diag_card", ImVec2(0, 0),
                                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                    ui::Badge("STAGE DIAGNOSIS",
                              prereqStageDiag_.hasActivePatchConflict ? theme::col::bad() : theme::col::accent());
                    ImGui::SameLine();
                    ImGui::TextColored(theme::col::accent(), "%s @ 0x%llX",
                                       prereqStageDiag_.targetFunctionName.c_str(),
                                       static_cast<unsigned long long>(prereqStageDiag_.targetFunctionVA));
                    ImGui::TextWrapped("%s", prereqStageDiag_.summary.c_str());

                    if (!prereqStageDiag_.refResolutionNote.empty()) {
                        ImGui::TextColored(theme::col::good(), "Reference Resolution: %s",
                                           prereqStageDiag_.refResolutionNote.c_str());
                    }

                    if (!prereqStageDiag_.resolvedStaticCodeRef) {
                        ImGui::Spacing();
                        ImGui::Separator();
                        ImGui::Spacing();
                        ui::Badge("DYNAMIC / UNREFERENCED STRING RECOVERY", theme::col::warn());
                        ImGui::SameLine();
                        ImGui::TextDisabled("Find who reads this string at runtime or pivot by related function names — all inside Stage & String Tracer:");

                        const uint64_t targetStrVA = prereqStageDiag_.targetFunctionVA;
                        if (frameSnap_ && frameSnap_->attached()) {
                            uint64_t runtimeStrVA = 0;
                            bool canWatch = targetStrVA != 0 && staticBreakpointRuntimeVA(ctx, targetStrVA, runtimeStrVA);
                            if (!canWatch && targetStrVA != 0) {
                                uint64_t rtBase = 0, rtSize = 0;
                                if (ctx.debuggerPairedUnpackedImage(*frameSnap_, rtBase, rtSize) &&
                                    targetStrVA >= bin.imageBase()) {
                                    const uint64_t rva = targetStrVA - bin.imageBase();
                                    if (rva < rtSize) {
                                        runtimeStrVA = rtBase + rva;
                                        canWatch = true;
                                    }
                                }
                            }
                            const HwBreakpointInfo* existingHw = nullptr;
                            if (canWatch) {
                                for (const auto& h : frameSnap_->hwBreakpoints) {
                                    if (h.address == runtimeStrVA) { existingHw = &h; break; }
                                }
                            }
                            ImGui::BeginDisabled(!canWatch);
                            if (ui::AccentButton(
                                    existingHw ? "Remove HW Read Watchpoint##sd_hw"
                                               : "1. Arm HW Read Watchpoint (Find Runtime Reader)##sd_hw",
                                    existingHw ? theme::col::warn() : theme::col::accent(),
                                    "Sets a byte-clean Hardware Read/Write watchpoint (DR0-DR3) on this string's runtime address. Trigger the error in the app to pause directly on the reading instruction.",
                                    true)) {
                                submitHardwareBreakpointEdit(ctx, *frameSnap_, existingHw,
                                                             RuntimeVA{runtimeStrVA}, HwKind::ReadWrite, 1,
                                                             existingHw != nullptr);
                            }
                            ImGui::EndDisabled();
                            if (canWatch) {
                                ImGui::SameLine();
                                ImGui::TextDisabled("Live VA: 0x%llX", static_cast<unsigned long long>(runtimeStrVA));
                            }

                            const bool isPaused = (frameSnap_->state == DbgState::Paused &&
                                                   frameSnap_->registersValid && frameSnap_->regs.rip != 0);
                            ImGui::SameLine();
                            ImGui::BeginDisabled(!isPaused);
                            if (ui::AccentButton("2. Trace Paused Function (RIP)##sd_rip", theme::col::good(),
                                                 "Once the watchpoint pauses the process, click here to map RIP back into this binary and automatically trace all upstream gates and initializers.",
                                                 true)) {
                                uint64_t staticRipVA = 0;
                                std::string detail;
                                if (resolveLiveStringToStaticVA(ctx, frameSnap_->regs.rip, {}, staticRipVA, detail)) {
                                    const Func* fn = funcContaining(staticRipVA);
                                    const uint64_t fnVA = fn ? fn->address : staticRipVA;
                                    const std::string lbl = fn ? (annName(ctx, fn->address).empty() ? fn->name : annName(ctx, fn->address)) : "";
                                    traceStringOrFunctionInPrerequisites(ctx, fnVA, lbl);
                                    prereqPatchStatusOk_ = true;
                                    prereqPatchStatus_ = "Traced live watchpoint reader via " + detail;
                                } else {
                                    prereqPatchStatusOk_ = false;
                                    prereqPatchStatus_ = "Current RIP is outside this image (step out of runtime/system DLL into app code, then click Trace Paused Function).";
                                }
                            }
                            ImGui::EndDisabled();
                        } else {
                            if (ui::AccentButton("Attach Real Process (Keep Unpacked) to Watch Runtime Reads...##sd_att",
                                                 theme::col::accent(),
                                                 "Attach to the running process while keeping this unpacked PE loaded, then arm a Hardware Read Watchpoint on this string.",
                                                 true)) {
                                ctx.requestedAttachRealProcessForUnpacked = true;
                            }
                        }

                        if (!prereqKeywordCandidates_.empty()) {
                            ImGui::Spacing();
                            ImGui::TextColored(theme::col::accent(),
                                               "Related Functions Matching String Keywords (%zu) — click Trace & Diagnose to inspect upstream gates directly:",
                                               prereqKeywordCandidates_.size());
                            if (ui::BeginDataTable("##kw_func_pivots", 3,
                                    ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                                ImGui::TableSetupColumn("Candidate Function", ImGuiTableColumnFlags_WidthStretch, 1.55f);
                                ImGui::TableSetupColumn("Matched Keywords", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                                ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 190.0f * scale);
                                ImGui::TableHeadersRow();
                                for (size_t ki = 0; ki < prereqKeywordCandidates_.size(); ++ki) {
                                    const auto& cand = prereqKeywordCandidates_[ki];
                                    ImGui::TableNextRow();
                                    ImGui::PushID(static_cast<int>(ki) + 9100);

                                    ImGui::TableSetColumnIndex(0);
                                    ui::PushMono();
                                    ImGui::Text("%s @ 0x%llX", cand.functionName.c_str(),
                                                static_cast<unsigned long long>(cand.functionVA));
                                    ui::PopMono();

                                    ImGui::TableSetColumnIndex(1);
                                    std::string toks;
                                    for (size_t ti = 0; ti < cand.matchedTokens.size(); ++ti) {
                                        if (ti > 0) toks += ", ";
                                        toks += cand.matchedTokens[ti];
                                    }
                                    ImGui::TextDisabled("%s", toks.c_str());

                                    ImGui::TableSetColumnIndex(2);
                                    if (ImGui::SmallButton("Trace & Diagnose")) {
                                        traceStringOrFunctionInPrerequisites(ctx, cand.functionVA, cand.functionName);
                                    }
                                    ImGui::SameLine();
                                    if (ImGui::SmallButton("Jump")) {
                                        prerequisitesOpen_ = false;
                                        mainView_ = 0;
                                        navigateTo(ImageVA{cand.functionVA});
                                    }
                                    ImGui::PopID();
                                }
                                ui::EndDataTable();
                            }
                        }
                    }

                    if (prereqStageDiag_.hasActivePatchConflict) {
                        ImGui::Spacing();
                        ui::Badge("ACTIVE PATCH CONFLICT", theme::col::bad());
                        for (const auto& conflict : prereqStageDiag_.activePatchConflicts) {
                            ImGui::TextColored(theme::col::bad(), "  %s", conflict.c_str());
                        }
                    }

                    if (!prereqStageDiag_.orderedFixPlan.empty()) {
                        ImGui::Spacing();
                        ImGui::TextColored(theme::col::good(), "Ordered Recovery Checklist:");
                        for (const auto& step : prereqStageDiag_.orderedFixPlan) {
                            ImGui::Bullet();
                            ImGui::TextWrapped("%s", step.c_str());
                        }
                    }

                    if (!prereqStageDiag_.stateDependencies.empty() && ui::BeginDataTable("##stage_deps", 4,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Required State Var", ImGuiTableColumnFlags_WidthStretch, 1.15f);
                        ImGui::TableSetupColumn("Checked By", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                        ImGui::TableSetupColumn("Primary Upstream Initializer & Gate", ImGuiTableColumnFlags_WidthStretch, 1.65f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 275.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t di = 0; di < prereqStageDiag_.stateDependencies.size(); ++di) {
                            const auto& dep = prereqStageDiag_.stateDependencies[di];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(di));

                            ImGui::TableSetColumnIndex(0);
                            ui::PushMono();
                            ImGui::TextColored(theme::col::accent(), "0x%llX", static_cast<unsigned long long>(dep.stateVarVA));
                            ui::PopMono();
                            if (dep.bypassedByActivePatch) {
                                ImGui::SameLine();
                                ui::Badge("SKIPPED BY PATCH", theme::col::bad());
                            } else if (dep.guardedEarlyExit) {
                                ImGui::SameLine();
                                ui::Badge("GUARDED", theme::col::warn());
                            }

                            ImGui::TableSetColumnIndex(1);
                            ui::PushMono();
                            ImGui::Text("%s @ 0x%llX", dep.checkFunctionName.c_str(),
                                        static_cast<unsigned long long>(dep.checkSiteVA));
                            ImGui::TextDisabled("%s", dep.checkInsn.c_str());
                            ui::PopMono();

                            ImGui::TableSetColumnIndex(2);
                            if (!dep.writers.empty()) {
                                const auto& w = dep.writers.front();
                                ui::PushMono();
                                ImGui::Text("%s @ 0x%llX: %s", w.functionName.c_str(),
                                            static_cast<unsigned long long>(w.writeVA),
                                            w.instructionText.c_str());
                                if (w.hasEnablerGate) {
                                    ImGui::TextColored(theme::col::accent(), "Gate 0x%llX: %s",
                                                       static_cast<unsigned long long>(w.enablerGateVA),
                                                       w.enablerGateInsn.c_str());
                                }
                                ui::PopMono();
                            } else {
                                ImGui::TextDisabled("No direct static writer found (check pointer/heap setup)");
                            }
                            if (dep.bypassedByActivePatch && !dep.conflictDetail.empty()) {
                                ImGui::TextColored(theme::col::bad(), "%s", dep.conflictDetail.c_str());
                            }

                            ImGui::TableSetColumnIndex(3);
                            if (ImGui::SmallButton("Jump Check")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{dep.checkSiteVA});
                            }
                            if (dep.bypassedByActivePatch && dep.conflictingPatchVA != 0) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Jump Patch")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{dep.conflictingPatchVA});
                                }
                            }
                            if (!dep.writers.empty()) {
                                const auto& w = dep.writers.front();
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Jump Writer")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{w.writeVA});
                                }
                                if (w.hasEnablerGate) {
                                    if (ImGui::SmallButton("Jump Gate")) {
                                        prerequisitesOpen_ = false;
                                        mainView_ = 0;
                                        navigateTo(ImageVA{w.enablerGateVA});
                                    }
                                    if (!bin.isMappedImage() && w.isEnablingWrite) {
                                        ImGui::SameLine();
                                        if (ImGui::SmallButton("Auto-Bypass Gate")) {
                                            StartupRequirement synth;
                                            synth.id = "stage_dep_gate_patch";
                                            synth.kind = StartupReqKind::StateGate;
                                            synth.hasGateVA = true;
                                            synth.gateVA = w.enablerGateVA;
                                            synth.gateJumpsToAccept = w.enablerGateJumpsToAccept;
                                            applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                        }
                                    }
                                }
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }

                    if (!prereqStageDiag_.callerStartGates.empty() && ui::BeginDataTable("##stage_starters", 3,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Caller / Callback Registration", ImGuiTableColumnFlags_WidthStretch, 1.45f);
                        ImGui::TableSetupColumn("Controlling Start Gate", ImGuiTableColumnFlags_WidthStretch, 1.45f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 250.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t si = 0; si < prereqStageDiag_.callerStartGates.size(); ++si) {
                            const auto& cg = prereqStageDiag_.callerStartGates[si];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(si));

                            ImGui::TableSetColumnIndex(0);
                            ui::PushMono();
                            ImGui::Text("%s @ 0x%llX", cg.functionName.c_str(), static_cast<unsigned long long>(cg.writeVA));
                            ui::PopMono();
                            ImGui::TextDisabled("%s", cg.instructionText.c_str());

                            ImGui::TableSetColumnIndex(1);
                            if (cg.hasEnablerGate) {
                                ui::PushMono();
                                ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                                   static_cast<unsigned long long>(cg.enablerGateVA),
                                                   cg.enablerGateInsn.c_str());
                                ui::PopMono();
                            } else {
                                ImGui::TextDisabled("Unconditional inside %s", cg.functionName.c_str());
                            }

                            ImGui::TableSetColumnIndex(2);
                            if (ImGui::SmallButton("Jump Starter")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{cg.writeVA});
                            }
                            if (cg.hasEnablerGate) {
                                ImGui::SameLine();
                                if (ImGui::SmallButton("Jump Gate")) {
                                    prerequisitesOpen_ = false;
                                    mainView_ = 0;
                                    navigateTo(ImageVA{cg.enablerGateVA});
                                }
                                if (!bin.isMappedImage()) {
                                    ImGui::SameLine();
                                    if (ImGui::SmallButton("Auto-Bypass")) {
                                        StartupRequirement synth;
                                        synth.id = "stage_starter_gate_patch";
                                        synth.kind = StartupReqKind::StateGate;
                                        synth.hasGateVA = true;
                                        synth.gateVA = cg.enablerGateVA;
                                        synth.gateJumpsToAccept = cg.enablerGateJumpsToAccept;
                                        applyRequirementPlan(synth, StartupPatchStrategy::SmartBypassGate);
                                    }
                                }
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleColor(2);
            }

            if (!prereqStringGates_.empty()) {
                ImGui::Spacing();
                ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
                ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
                if (ImGui::BeginChild("##string_gate_routes", ImVec2(0, 0),
                                      ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                    ui::PaneHeading("String -> Controlling Gate Routes",
                                    "Conditional branches and caller gates leading to the target string",
                                    static_cast<int>(prereqStringGates_.size()));
                    if (ui::BeginDataTable("##str_gates_tbl", 4,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("Controlling Gate", ImGuiTableColumnFlags_WidthStretch, 1.35f);
                        ImGui::TableSetupColumn("Compare / Path", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                        ImGui::TableSetupColumn("String Reference", ImGuiTableColumnFlags_WidthStretch, 1.35f);
                        ImGui::TableSetupColumn("Actions", ImGuiTableColumnFlags_WidthFixed, 230.0f * scale);
                        ImGui::TableHeadersRow();

                        for (size_t gi = 0; gi < prereqStringGates_.size(); ++gi) {
                            const auto& rt = prereqStringGates_[gi];
                            ImGui::TableNextRow();
                            ImGui::PushID(static_cast<int>(gi));

                            ImGui::TableSetColumnIndex(0);
                            ui::PushMono();
                            ImGui::TextColored(theme::col::accent(), "0x%llX: %s",
                                               static_cast<unsigned long long>(rt.gateVA),
                                               rt.gateInsn.c_str());
                            ui::PopMono();
                            ImGui::TextDisabled("%s (%d hop%s)", rt.gateFunctionName.c_str(),
                                                rt.callerHops, rt.callerHops == 1 ? "" : "s");

                            ImGui::TableSetColumnIndex(1);
                            if (!rt.compareInsn.empty()) {
                                ui::PushMono();
                                ImGui::TextUnformatted(rt.compareInsn.c_str());
                                ui::PopMono();
                            }
                            ImGui::TextDisabled("%s", rt.gateJumpsToString ? "Branch taken -> string" : "Fall-through -> string");

                            ImGui::TableSetColumnIndex(2);
                            ui::PushMono();
                            ImGui::Text("Ref 0x%llX (%s)", static_cast<unsigned long long>(rt.refCodeVA),
                                        rt.refFunctionName.c_str());
                            ui::PopMono();
                            if (!rt.stringText.empty())
                                ImGui::TextDisabled("\"%s\"", rt.stringText.c_str());

                            ImGui::TableSetColumnIndex(3);
                            if (ImGui::SmallButton("Jump Gate")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{rt.gateVA});
                            }
                            ImGui::SameLine();
                            if (ImGui::SmallButton("Jump Ref")) {
                                prerequisitesOpen_ = false;
                                mainView_ = 0;
                                navigateTo(ImageVA{rt.refCodeVA});
                            }
                            ImGui::SameLine();
                            if (ImGui::SmallButton("BM")) {
                                addOrToggleBookmark(ctx, rt.gateVA, "Gate -> " + rt.stringText, true);
                            }
                            ImGui::PopID();
                        }
                        ui::EndDataTable();
                    }
                }
                ImGui::EndChild();
                ImGui::PopStyleColor(2);
            }

            int autoCount = 0;
            for (size_t ri = 0; ri < report.requirements.size(); ++ri) {
                if (report.requirements[ri].dependencyTrace.valid) {
                    char cid[32];
                    std::snprintf(cid, sizeof(cid), "auto_trace_%zu", ri);
                    renderTraceCard(report.requirements[ri].dependencyTrace, cid);
                    ++autoCount;
                }
            }
            if (prereqCustomTrace_.valid) {
                renderTraceCard(prereqCustomTrace_, "custom_trace");
            } else if (autoCount == 0 && !prereqStageDiag_.valid && prereqStringGates_.empty()) {
                ImGui::Spacing();
                ui::EmptyState(DS_ICON_SEARCH, "No stage trace active",
                               "Enter an error string, function name, or hex VA above (or click Trace Gate on any string in the Strings sidebar) to map upstream initializers and controlling gates.");
            }
        }
    }

    // =========================================================================
    // TAB 3: Interactive Candidate Input Validator & Sandboxed Snippet Emulator
    // =========================================================================
    else if (prereqSubTab_ == 3) {
        // 3. Interactive Candidate Input Validator & Static Gate Smoke Test
        ui::PaneHeading("Interactive Candidate Input Validator",
                        "Live length, format, date, and hash diagnostics against discovered startup prerequisites");
        ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
        ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
        bool edited = false;
        bool runSmoke = false;
        if (ImGui::BeginChild("##prereq_validator_card", ImVec2(0, 0),
                              ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
            ImGui::SetNextItemWidth(175.0f * scale);
            edited |= ImGui::InputText("Login / Input##pr_in", prereqLoginName_, sizeof(prereqLoginName_));
            ui::SameLineIfFits(240.0f * scale);
            ImGui::SetNextItemWidth(135.0f * scale);
            edited |= ImGui::InputText("Login Date##pr_in", prereqLoginDate_, sizeof(prereqLoginDate_));
            ui::SameLineIfFits(270.0f * scale);
            ImGui::SetNextItemWidth(165.0f * scale);
            edited |= ImGui::InputText("License / Hash Token##pr_in", prereqLicenseKey_, sizeof(prereqLicenseKey_));

            ImGui::SetNextItemWidth(320.0f * scale);
            edited |= ImGui::InputText("Command-Line Args##pr_in", prereqCmdArgs_, sizeof(prereqCmdArgs_));
            ui::SameLineIfFits(150.0f * scale);
            if (ImGui::SmallButton("Fill Valid Examples")) {
                for (const auto& r : report.requirements) {
                    applyExampleToDraft(r);
                }
                edited = true;
            }
            ui::SameLineIfFits(195.0f * scale);
            runSmoke = ui::AccentButton("Run Static Gate Smoke Test", theme::col::accent(),
                                        "Simulate startup gate evaluation against the active bytes and candidate inputs.",
                                        true);

            StartupCandidateInput cand;
            cand.loginName = prereqLoginName_;
            cand.loginDate = prereqLoginDate_;
            cand.licenseKey = prereqLicenseKey_;
            cand.commandLineArgs = prereqCmdArgs_;
            if (edited || prereqValidationDirty_) {
                prereqValidation_ = ValidateStartupCandidate(report, cand);
                prereqValidationDirty_ = false;
            }
            if (runSmoke) {
                std::vector<StartupFunctionSpan> funcSpans;
                funcSpans.reserve(functions_.size());
                for (const auto& f : functions_) funcSpans.push_back({ f.address, f.size, f.name });
                std::vector<StartupStringRef> strRefs;
                strRefs.reserve(std::min<size_t>(strings_.size(), 2048));
                for (size_t i = 0; i < strings_.size() && i < 2048; ++i)
                    strRefs.push_back({ strings_[i].address, strings_[i].text });
                const std::vector<uint8_t> pristine = reconstructPristineBytesFromPatches(bin, ctx.staticProject().patches);
                prereqSmoke_ = SimulateStartupGateSmokeTest(
                    bin, ctx.staticDisassembler(), packer, pristine, cand, funcSpans, strRefs);
            }

            ImGui::Separator();
            ui::Badge(prereqValidation_.packedBlocked ? "PACKED"
                    : prereqValidation_.allPassed ? "PASS" : "FAIL",
                      prereqValidation_.packedBlocked ? theme::col::warn()
                    : prereqValidation_.allPassed ? theme::col::good() : theme::col::bad());
            ImGui::SameLine();
            ImGui::TextColored(prereqValidation_.packedBlocked ? theme::col::warn()
                             : prereqValidation_.allPassed ? theme::col::good() : theme::col::bad(),
                               "%s", prereqValidation_.summary.c_str());
            for (const auto& chk : prereqValidation_.checks) {
                ImGui::Bullet();
                ImGui::TextColored(chk.passed ? theme::col::good() : theme::col::bad(),
                                   "[%s] %s: %s",
                                   chk.bypassedByPatch ? "BYPASSED" : (chk.passed ? "PASS" : "FAIL"),
                                   chk.title.c_str(), chk.detail.c_str());
            }
            if (prereqSmoke_.ran) {
                ImGui::Spacing();
                ImGui::Separator();
                ui::Badge(prereqSmoke_.startupAllowed ? "ALLOWED" : "BLOCKED",
                          prereqSmoke_.startupAllowed ? theme::col::good() : theme::col::warn());
                ImGui::SameLine();
                ImGui::TextColored(prereqSmoke_.startupAllowed ? theme::col::good() : theme::col::warn(),
                                   "%s", prereqSmoke_.headline.c_str());
                for (const auto& step : prereqSmoke_.traceSteps)
                    ImGui::TextDisabled("  %s", step.c_str());
            }
        }
        ImGui::EndChild();
        ImGui::PopStyleColor(2);

        // 4. Deterministic Sandboxed Snippet Emulator
        if (ctx.staticDisassembler() && !report.packedHidden) {
            ImGui::Spacing();
            ui::PaneHeading("Sandboxed Snippet Emulator (x86/x64)",
                            "Deterministic single-function execution seeded with candidate inputs above");
            ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::chrome());
            ImGui::PushStyleColor(ImGuiCol_Border, theme::col::paneLine());
            if (ImGui::BeginChild("##prereq_emu_card", ImVec2(0, 0),
                                  ImGuiChildFlags_Borders | ImGuiChildFlags_AutoResizeY)) {
                uint64_t emuStartVA = bin.hasEntryPoint() ? bin.entryPointVA() : 0;
                for (const auto& r : report.requirements) {
                    if (r.hasCheckVA && r.kind != StartupReqKind::ConfigFile &&
                        r.kind != StartupReqKind::RegistryState && r.kind != StartupReqKind::NetworkEndpoint) {
                        emuStartVA = r.checkVA;
                        break;
                    }
                }
                if (staticCursorValid_ && !cursorLive_) {
                    if (const Func* fn = funcContaining(staticCursorVA_))
                        emuStartVA = fn->address;
                }
                ImGui::SetNextItemWidth(100.0f * scale);
                ImGui::InputInt("Max Steps##pr_emu_steps", &prereqSnippetMaxSteps_, 16, 64);
                prereqSnippetMaxSteps_ = std::clamp(prereqSnippetMaxSteps_, 8, 512);
                ui::SameLineIfFits(185.0f * scale);
                ImGui::Checkbox("Follow Internal Calls##pr_emu_calls", &prereqSnippetFollowCalls_);
                ui::SameLineIfFits(245.0f * scale);
                char emuBtn[64];
                std::snprintf(emuBtn, sizeof(emuBtn), "Emulate Snippet @ 0x%llX",
                              static_cast<unsigned long long>(emuStartVA));
                if (emuStartVA != 0 && ui::AccentButton(emuBtn, theme::col::good(), nullptr, true)) {
                    SnippetEmulatorRequest emuReq;
                    emuReq.startVA = emuStartVA;
                    emuReq.maxSteps = static_cast<uint32_t>(prereqSnippetMaxSteps_);
                    emuReq.followInternalCalls = prereqSnippetFollowCalls_;
                    const bool win64 = bin.is64Bit() &&
                        (bin.format() == BinFormat::PE32Plus || bin.format() == BinFormat::PE32);
                    if (prereqLoginName_[0])
                        emuReq.stringSeeds.push_back({ win64 ? "rcx" : "rdi", prereqLoginName_ });
                    if (prereqLoginDate_[0])
                        emuReq.stringSeeds.push_back({ win64 ? "rdx" : "rsi", prereqLoginDate_ });
                    if (prereqLicenseKey_[0])
                        emuReq.stringSeeds.push_back({ win64 ? "r8" : "rdx", prereqLicenseKey_ });
                    prereqSnippetResult_ = EmulateBinarySnippet(bin, ctx.staticDisassembler(), emuReq);
                }
                if (prereqSnippetResult_.ok) {
                    ImGui::Separator();
                    ui::PushMono();
                    ImGui::Text("Steps: %u  |  Stop: %s  |  Final RIP: 0x%llX  |  RAX: 0x%llX",
                                prereqSnippetResult_.stepsExecuted,
                                SnippetStopReasonName(prereqSnippetResult_.stopReason),
                                static_cast<unsigned long long>(prereqSnippetResult_.finalVA),
                                static_cast<unsigned long long>(prereqSnippetResult_.finalRegisters.rax));
                    ui::PopMono();
                    if (!prereqSnippetResult_.trace.empty() && ui::BeginDataTable("##pr_emu_trace", 4,
                            ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("# / VA", ImGuiTableColumnFlags_WidthFixed, 155.0f * scale);
                        ImGui::TableSetupColumn("Instruction", ImGuiTableColumnFlags_WidthStretch, 1.25f);
                        ImGui::TableSetupColumn("Register Delta", ImGuiTableColumnFlags_WidthStretch, 1.35f);
                        ImGui::TableSetupColumn("Note", ImGuiTableColumnFlags_WidthStretch, 1.0f);
                        ImGui::TableHeadersRow();
                        const size_t previewRows = std::min<size_t>(prereqSnippetResult_.trace.size(), 24u);
                        for (size_t s = 0; s < previewRows; ++s) {
                            const auto& tr = prereqSnippetResult_.trace[s];
                            ImGui::TableNextRow();
                            ImGui::TableSetColumnIndex(0);
                            ui::PushMono();
                            ImGui::TextDisabled("#%02u 0x%llX", tr.step, static_cast<unsigned long long>(tr.va));
                            ui::PopMono();
                            ImGui::TableSetColumnIndex(1);
                            ui::PushMono();
                            ImGui::TextUnformatted(tr.instructionText.c_str());
                            ui::PopMono();
                            ImGui::TableSetColumnIndex(2);
                            ui::PushMono();
                            ImGui::TextDisabled("%s", tr.regDeltaSummary.c_str());
                            ui::PopMono();
                            ImGui::TableSetColumnIndex(3);
                            ImGui::TextDisabled("%s", tr.note.c_str());
                        }
                        ui::EndDataTable();
                    }
                }
            }
            ImGui::EndChild();
            ImGui::PopStyleColor(2);
        }
    }
    // =========================================================================
    // TAB 4: Patch Verification & Diagnostic Console
    // =========================================================================
    else if (prereqSubTab_ == 4) {
        renderPatchVerificationConsole(ctx);
    }

    ImGui::PopTextWrapPos();
    ImGui::PopStyleVar();
}

void BinaryViewTab::renderBpGutterPopup(AppContext& ctx) {
    if (!ImGui::BeginPopup("bp_gutter_ctx")) return;
    const DbgSnapshot& snap = *frameSnap_;
    const uint64_t va = bpGutterPopupVa_;
    const bool live = bpGutterPopupLive_;
    const bool hasBp = live
        ? (findLiveBreakpoint(snap, va) != nullptr)
        : (breakpoints_.count(va) != 0);
    const bool disabled = !live && disabledBreakpoints_.count(va) != 0;

    char hdr[64];
    std::snprintf(hdr, sizeof(hdr), "%s Breakpoint @ 0x%llX",
                  live ? "LIVE" : "FILE", static_cast<unsigned long long>(va));
    ImGui::TextDisabled("%s", hdr);
    ImGui::Separator();

    if (!live) {
        if (ImGui::MenuItem(hasBp ? "Remove breakpoint" : "Set breakpoint")) {
            toggleBreakpoint(ctx, va);
            ImGui::CloseCurrentPopup();
        }
        if (hasBp) {
            if (ImGui::MenuItem(disabled ? "Enable (arm) breakpoint" : "Pause (disable) breakpoint")) {
                setBreakpointEnabled(ctx, va, true, va, disabled);
                ImGui::CloseCurrentPopup();
            }
            uint64_t runtimeVa = 0;
            const bool canHw = staticBreakpointRuntimeVA(ctx, va, runtimeVa);
            const HwBreakpointInfo* hw = nullptr;
            if (canHw) {
                for (const auto& h : snap.hwBreakpoints)
                    if (h.address == runtimeVa) { hw = &h; break; }
            }
            if (ImGui::MenuItem(hw ? "Remove Hardware Execute BP (DR)" : "Arm Hardware Execute BP (DR0-DR3)",
                                nullptr, hw != nullptr, canHw)) {
                if (hw || acceptListingInstructionBoundary(ctx, va))
                    submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{runtimeVa}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
            ImGui::Separator();
            ImGui::SetNextItemWidth(220.0f * theme::UiScale());
            const bool enter = ImGui::InputTextWithHint("##bp_gutter_cond", "Condition (e.g. rax==0)",
                                                        bpCondDraft_, sizeof(bpCondDraft_),
                                                        ImGuiInputTextFlags_EnterReturnsTrue);
            ImGui::SetNextItemWidth(100.0f * theme::UiScale());
            ImGui::InputInt("Every N hits##bp_gutter_n", &bpEveryNDraft_, 1, 10);
            bpEveryNDraft_ = std::clamp(bpEveryNDraft_, 1, 1000000);
            if (ImGui::Button("Apply condition / hit rule") || enter) {
                std::string err;
                if (setFileBreakpointCondition(ctx, va, bpCondDraft_, false, nullptr, &err)) {
                    (void)applyFileBreakpointEdit(ctx, SetDocumentBreakpointEveryN{ImageVA{va}, static_cast<uint32_t>(bpEveryNDraft_)},
                                                  "breakpoint hit interval", nullptr, &err);
                    bpGutterError_.clear();
                    ImGui::CloseCurrentPopup();
                } else {
                    bpGutterError_ = err;
                }
            }
            if (!bpGutterError_.empty())
                ImGui::TextColored(theme::col::bad(), "%s", bpGutterError_.c_str());
        }
    } else {
        const SwBreakpointInfo* info = findLiveBreakpoint(snap, va);
        const HwBreakpointInfo* hw = nullptr;
        for (const auto& h : snap.hwBreakpoints) if (h.address == va && !h.mappingRetired) { hw = &h; break; }
        const bool preserveIntegrity = ctx.debug.antiDebugPolicy().preserveCodeIntegrity;
        if (preserveIntegrity && !info) {
            if (ImGui::MenuItem(hw ? "Remove live breakpoint (Stealth HW DR)" : "Set live breakpoint (Stealth HW DR)")) {
                submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{va}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
        } else {
            if (ImGui::MenuItem(info ? "Remove live breakpoint" : "Set live breakpoint")) {
                if (info)
                    submitSoftwareBreakpointEdit(ctx, snap, DebugSoftwareBreakpointRemove{info->id});
                else
                    createSoftwareBreakpoint(ctx, snap, RuntimeVA{va});
                ImGui::CloseCurrentPopup();
            }
            if (info) {
                if (ImGui::MenuItem(info->enabled ? "Pause live breakpoint" : "Enable live breakpoint")) {
                    submitSoftwareBreakpointEdit(ctx, snap, DebugSoftwareBreakpointEnabled{info->id, !info->enabled});
                    ImGui::CloseCurrentPopup();
                }
            }
            if (ImGui::MenuItem(hw ? "Remove Hardware Execute BP (DR)" : "Arm Hardware Execute BP (DR0-DR3)",
                                nullptr, hw != nullptr, snap.attached())) {
                submitHardwareBreakpointEdit(ctx, snap, hw, RuntimeVA{va}, HwKind::Execute, 1, hw != nullptr);
                ImGui::CloseCurrentPopup();
            }
        }
    }
    ImGui::EndPopup();
}

void BinaryViewTab::renderFunctionAbiGuideSection(AppContext& ctx) {
    if (cursorLive_ || !staticCursorValid_ || !ctx.staticBinary().loaded()) return;
    const Func* fn = funcContaining(staticCursorVA_);
    if (!fn) return;
    const StartupRequirementsReport& reqRep = ensureStartupRequirements(ctx);
    const std::string customName = annName(ctx, fn->address);
    const PlainFunctionGuide guide = BuildPlainFunctionGuide(
        ctx.staticBinary(), ctx.staticDisassembler(), fn->address, fn->size,
        customName.empty() ? fn->name : customName,
        customName.empty() && fn->guessed, &reqRep);

    ImGui::Spacing();
    ui::PaneHeading("Function ABI & Job Guide", guide.abiConvention.c_str());
    ImGui::TextWrapped("%s", guide.jobSummary.c_str());
    for (const auto& p : guide.parameters)
        ImGui::BulletText("%s", p.c_str());
    ImGui::TextDisabled("Return: %s", guide.returnContract.c_str());
    for (const auto& c : guide.callerExpectations)
        ImGui::TextColored(theme::col::accent(), "%s", c.c_str());
    if (ImGui::SmallButton("Open Startup Prerequisites & Validator"))
        prerequisitesOpen_ = true;
}

} // namespace ds
