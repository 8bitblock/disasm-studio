#pragma once
#include "ITab.h"
#include "../Core/BinaryFile.h"
#include "../Core/DocumentResultIdentity.h"
#include "../Core/SemanticDiff.h"
#include "../Core/DocumentSemanticTransfer.h"
#include "../Core/SectionDiff.h"
#include "../Disasm/IDisassembler.h"
#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace ds {

// Binary diff: load two binaries and review byte/section differences.
class BinaryDiffTab final : public ITab {
    friend struct ComparisonUiFixtureAccess;
    friend struct AnalysisCaptureUiFixtureAccess;
public:
    BinaryDiffTab();
    ~BinaryDiffTab() override;

    const char* name() const override { return "Binary Diff"; }
    void render(AppContext& ctx) override;

private:
    struct FileIdentity {
        uint64_t size = 0;
        uint64_t writeTime = 0;
        uint64_t fileIndex = 0;
        uint32_t volumeSerial = 0;
        bool valid = false;
    };

    void openInto(bool leftSide); // file dialog + identity only; worker owns loading
    void computeDiff(const AppContext* ctx = nullptr); // enqueue/replaces a background comparison request
    void cancelDiff();
    void invalidateComparison(); // retire visible results/proposals when inputs change
    void pumpDiffResult();       // apply an owned result on the render thread
    void workerLoop(std::stop_token stop);
    static bool queryFileIdentity(const std::string& path, FileIdentity& out);
    static bool sameIdentity(const FileIdentity& a, const FileIdentity& b);
    void gotoRegion(int idx);    // select region idx and scroll both panes to it
    void selectSection(int idx); // -1 returns to whole-file byte comparison
    const SectionByteDiff* selectedSection() const;
    const std::vector<ByteDiffRegion>& visibleRegions() const;
    void ensureDecoders();       // (re)build a per-binary decoder when its arch changes
    void renderDiffAsm();        // side-by-side disassembly of the selected region
    void renderLoadZone(AppContext& ctx);
    void renderSemantic(AppContext& ctx);
    void applySelectedSemanticTransfers(AppContext& ctx);
    void renderPane(const char* id, const BinaryFile& self, const BinaryFile& other,
                    int rows, bool master, float& scrollOut, bool& hoveredOut, bool forceScroll,
                    bool leftSide);

    struct DiffRow { uint64_t offset; uint8_t a; uint8_t b; };

    // A run of differing file offsets, coalesced across small gaps so one changed
    // instruction is a single navigable unit. Used by Prev/Next and the ASM panel.
    using DiffRegion = ByteDiffRegion;

    // One aligned section pair, or an explicitly unmatched side, with bounded
    // file backing and section-relative navigation regions.
    using SecDiff = SectionByteDiff;

    enum class DiffPhase : uint8_t {
        Idle,
        LoadingLeft,
        LoadingRight,
        ComparingBytes,
        ComparingSections,
        BuildingSemanticLeft,
        BuildingSemanticRight,
        MatchingSemantics,
        Complete,
        Cancelled,
        Failed,
    };
    static const char* phaseName(DiffPhase phase);

    struct DiffJob {
        struct MetadataSnapshot {
            uint64_t hash = 0;
            std::vector<std::pair<uint64_t, std::string>> names;
            std::vector<std::pair<uint64_t, std::string>> comments;
            std::vector<std::pair<uint64_t, std::string>> prototypes;
            std::vector<uint64_t> bookmarks;
        } activeMetadata;
        SemanticTransferImageSnapshot activeImage;
        int transferTargetSide = 0; // 0: disk review, 1: left, 2: right
        uint64_t epoch = 0;
        std::string leftPath;
        std::string rightPath;
        std::shared_ptr<const BinaryFile> rightMemoryImage;
        FileIdentity leftIdentity;
        FileIdentity rightIdentity;
        bool sectionAware = false;
        bool semantic = false;
    };

    struct DiffResult {
        uint64_t epoch = 0;
        FileIdentity leftIdentity;
        FileIdentity rightIdentity;
        std::vector<DiffRow> diffs;
        std::vector<DiffRegion> regions;
        std::vector<SecDiff> sections;
        uint64_t totalDiff = 0;
        bool regionsTruncated = false;
        uint64_t sectionTotalDiff = 0;
        size_t sectionUnmatched = 0;
        BinaryFile leftBinary;
        BinaryFile rightBinary;
        std::optional<SemanticImage> semanticLeft;
        std::optional<SemanticImage> semanticRight;
        SemanticTransferImageSnapshot leftImage, rightImage;
        SemanticDiffResult semanticDiff;
        bool semanticRequested = false;
        std::string semanticError;
        std::string semanticWarning;
        std::string error;
    };

    BinaryFile           left_;
    BinaryFile           right_;
    std::string          selectedLeftPath_;
    std::string          selectedRightPath_;
    std::shared_ptr<const BinaryFile> selectedRightMemoryImage_;
    FileIdentity         leftIdentity_;
    FileIdentity         rightIdentity_;
    std::vector<DiffRow> diffs_;
    bool                 computed_ = false;
    size_t               totalDiff_ = 0;
    bool                 regionsTruncated_ = false;
    char                 jump_[32] = "";

    // Section-aware alignment: when on, diffs are computed per matching section
    // (by name, falling back to RVA) instead of by flat file offset, so an
    // inserted/removed byte early in the file doesn't cascade every later
    // section into a false "all-different".
    bool                    sectionAware_ = false;
    bool                    semanticMode_ = false;
    int                     semanticTransferTargetSide_ = 0;
    std::vector<SecDiff>    secDiffs_;
    size_t                  secTotalDiff_ = 0;
    size_t                  secUnmatched_ = 0;   // sections present on only one side
    int                     selectedSection_ = -1;

    // Synchronized side-by-side scrolling: the hovered pane drives the shared
    // scroll position; the other pane follows.
    float                scrollY_    = 0.0f;
    bool                 leftMaster_ = true;

    // Navigable difference regions + the currently selected one. `applyScroll_`
    // forces both panes to the selected region for one frame (overriding the
    // hover-driven sync).
    std::vector<DiffRegion> regions_;
    int                     curRegion_   = -1;
    bool                    applyScroll_ = false;

    // Lazily-built per-binary decoders for the ASM panel, rebuilt when a file's
    // architecture changes (the two binaries may differ in arch).
    std::unique_ptr<IDisassembler> leftDis_, rightDis_;
    MachineArch                    leftDisArch_  = MachineArch::Unknown;
    MachineArch                    rightDisArch_ = MachineArch::Unknown;
    std::string                    leftDisError_, rightDisError_;

    std::shared_ptr<const SemanticImage> semanticLeft_, semanticRight_;
    SemanticTransferSource         semanticTransferSource_;
    SemanticTransferTicket         semanticTransferSourceTicket_;
    DocumentEditTicket             semanticTransferEditTicket_;
    SemanticDiffResult             semanticDiff_;
    bool                           semanticComputed_ = false;
    std::string                    semanticError_;
    std::string                    semanticWarning_;
    int                            semanticSelectedMatch_ = -1;
    int                            semanticSelectedHunk_ = -1;
    std::vector<bool>              semanticProposalSelected_;
    size_t                         semanticProposalSelectionCount_ = 0;
    DocumentResultIdentity         semanticTransferTarget_;
    std::string                    semanticTransferStatus_;
    char                           semanticFilter_[128] = "";
    std::string                    appliedSemanticFilter_;
    bool                           semanticChangesOnly_ = false;
    bool                           semanticFilterDirty_ = true;
    std::vector<size_t>             semanticVisibleMatches_;
    std::vector<size_t>             semanticVisibleAdded_;
    std::vector<size_t>             semanticVisibleRemoved_;

    // A persistent worker consumes only paths/identities and reloads files into
    // worker-owned BinaryFile instances. It never borrows the render thread's
    // byte buffers. New requests replace pending work; epochs reject stale work.
    std::mutex                     workerMutex_;
    std::condition_variable        workerCv_;
    std::optional<DiffJob>         pendingJob_;
    std::optional<DiffResult>      readyResult_;
    std::atomic<uint64_t>          desiredEpoch_{0};
    std::atomic<bool>              diffRunning_{false};
    std::atomic<DiffPhase>         diffPhase_{DiffPhase::Idle};
    std::atomic<uint64_t>          diffProgress_{0};
    std::atomic<uint64_t>          diffProgressTotal_{0};
    std::string                    diffError_;
    std::jthread                    worker_; // last: all synchronization state exists before launch
};

} // namespace ds
