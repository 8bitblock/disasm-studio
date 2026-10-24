#pragma once
#include "ListingInstruction.h"
#include "CodeDataClassifier.h"
#include <atomic>
#include <functional>

namespace ds {
class BinaryFile;
// Optional non-instruction rows carried by the same clipper-friendly index as
// ordinary instruction/function/string rows. RegionHeader is the modeled PE
// header or one loader section; DataDirective is a bounded 1..16-byte `db` row;
// DataTruncated makes the byte cap explicit rather than silently omitting a tail.
enum class ListingRowType : uint8_t {
    Normal = 0,
    RegionHeader,
    DataDirective,
    DataTruncated,
    CodePage,       // fixed-size executable span; decoded only when visible/requested
    LocationLabel   // materialized UI-only loc_ target row
};
inline constexpr uint32_t kListingPeHeaderIndex = 0xFFFFFFFFu;
inline constexpr size_t   kDefaultListingDataByteCap = 4u * 1024u * 1024u;
inline constexpr size_t   kListingDataBytesPerRegion = 1u * 1024u * 1024u;
inline constexpr size_t   kListingCodePageBytes = 4u * 1024u;

// One row of the full-program listing index (parallels BinaryViewTab::ListRow).
// The original four fields intentionally stay first so existing aggregate
// initializers for instruction/divider/string rows remain source-compatible.
struct ListRowR {
    uint64_t       addr = 0;
    bool           divider = false;
    bool           strData = false;
    int            strIdx = -1;
    ListingRowType type = ListingRowType::Normal;
    uint32_t       sectionIndex = kListingPeHeaderIndex; // original BinaryFile::sections() index
    uint16_t       dataSize = 0;                         // DataDirective byte count
    bool           folded = false;                      // RegionHeader snapshot
    uint64_t       aux = 0;                             // region mapped size / omitted byte count
    CodeDataKind   dataKind = CodeDataKind::Data;       // typed executable-data directive
    uint8_t        dataWidth = 1;                       // directive element width (1/2/4/8)
    uint32_t       codeRegion = 0;                      // contiguous CodePage run identity
};

// Immutable listing-layout snapshot. Section identity is (RVA,name), never its
// vector index, so a persisted choice survives parser reordering. Defaults keep
// executable sections visible/unfolded and optional data sections hidden/folded.
struct ListingSectionState {
    uint64_t    rva = 0;
    std::string name;
    bool        visible = false;
    bool        folded = true;
};
struct ListingLayout {
    bool                             peHeaderVisible = false;
    bool                             peHeaderFolded = true;
    std::vector<ListingSectionState> sections;
};
struct ListingRegionPlan {
    uint32_t    sectionIndex = kListingPeHeaderIndex;
    bool        peHeader = false;
    bool        executable = false;
    bool        folded = false;
    std::string name;
    uint64_t    address = 0;
    uint64_t    mappedSize = 0;
    uint64_t    virtualSize = 0;
};

ListingLayout MakeDefaultListingLayout(const BinaryFile& bin);
void          ReconcileListingLayout(const BinaryFile& bin, ListingLayout& layout);
std::vector<ListingRegionPlan> PlanListingRegions(const BinaryFile& bin,
                                                   const ListingLayout* layout = nullptr);

// Normalize lazy code descriptors around authoritative instruction roots. Adjacent,
// byte-contiguous CodePages from the same codeRegion are first treated as one run;
// each root inside that run then starts an independent subrun, and every subrun is
// repaginated from its own start. This is deliberately separate from prefixSkip:
// a page prefix describes bytes owned by one crossing instruction, while an
// interior function/entry root must not make all preceding bytes disappear.
// Non-code rows retain their original order and contents. Every emitted code
// subrun receives a distinct non-zero codeRegion.
std::vector<ListRowR> NormalizeListingCodePagesAtRoots(
    const std::vector<ListRowR>& rows,
    const std::vector<uint64_t>& authoritativeRoots);

// Return the largest suffix length in [0, requested] accepted by `readable`.
// Readability of [target-N,target) is monotone with N, so a failed full
// lookback can be narrowed in logarithmic probes instead of discarding useful
// context at a mapped-section or process-page boundary. On a nonzero result the
// accepted length is probed once more, allowing a caller's predicate to leave
// the corresponding bytes in its scratch buffer.
size_t LongestReadableLookback(size_t requested,
                               const std::function<bool(size_t)>& readable);

// Decode a bounded stream from `from` and report whether instruction boundaries
// land exactly on `target`. Malformed bytes advance by invalidDecodeWidth(), the
// same recovery contract used by the listing's emitted `db` rows, so alignment
// cannot invent a navigation wall at undecodable data.
bool ListingDecodeReaches(const uint8_t* bytes, size_t available,
                          uint64_t from, uint64_t target,
                          IDisassembler& dis, size_t maxSteps = 256);

// Bounded primitive used by Binary View to materialize one CodePage. `available`
// may include lookahead bytes beyond `pageBytes`; instructions whose start belongs
// to this page are retained even when they end in the next page. `prefixSkip`
// suppresses bytes already owned by the preceding page's crossing instruction and
// `nextPrefixSkip` propagates the continuation checkpoint forward.
struct DecodedListingPage {
    std::vector<Instruction> instructions;
    uint32_t nextPrefixSkip = 0;
    bool storageLimitReached = false;
};
DecodedListingPage DecodeListingCodePage(const uint8_t* bytes, size_t available,
                                         uint64_t address, size_t pageBytes,
                                         uint32_t prefixSkip, size_t lookaheadBytes,
                                         IDisassembler& dis,
                                         size_t storageLimit = 16u * 1024u * 1024u);

// Exact boundary predicate shared by lazy navigation/trace planning. A mapped
// byte is not a safe software-breakpoint site merely because it belongs to a
// CodePage; it must equal the start of an instruction decoded for that page.
bool ListingInstructionsHaveStart(const std::vector<Instruction>& instructions, uint64_t address);

struct ListingPrefixCheckpoint {
    uint64_t address = 0;   // CodePage start
    uint32_t prefixSkip = 0;
};
struct ListingPrefixResult {
    bool complete = false;
    uint64_t bytesScanned = 0;
    std::vector<ListingPrefixCheckpoint> checkpoints;
};

// Exact checkpoint preparation is deliberately capped. A random jump hundreds
// of megabytes into a variable-width stream must never trigger a linear decode
// from the section front merely to paint the viewport.
constexpr uint64_t kListingPrefixExactByteCap = 64ull * 1024ull;

// A far page can still be shown immediately. For x86-family streams, inspect at
// most the architectural 15-byte instruction window before the page and vote
// across every locally plausible decode path. This is an honest estimate (never
// breakpoint authority); the counters make the constant-work contract testable.
struct ListingPrefixEstimate {
    uint32_t prefixSkip = 0;
    uint32_t decodeCalls = 0;
    uint32_t candidates = 0;
    uint32_t bytesExamined = 0;
};
bool   ListingArchNeedsPagePrefix(Arch arch);
size_t ListingArchMaxInstructionBytes(Arch arch);
size_t ListingArchInstructionAlignment(Arch arch);
ListingPrefixEstimate EstimateListingPagePrefix(
    const uint8_t* bytes, size_t available, uint64_t windowAddress,
    uint64_t pageAddress, size_t maxInstructionBytes, IDisassembler& dis,
    size_t candidateAlignment = 1);

// Starting at a trustworthy section/function instruction boundary, derive exact
// continuation checkpoints through `targetPage`. This is designed for an on-demand
// background job: it is cancellable, reports byte progress, and records every 4 KiB
// page boundary crossed. Requests beyond kListingPrefixExactByteCap fail before
// decoding; callers should use EstimateListingPagePrefix for immediate far views.
ListingPrefixResult BuildListingPrefixCheckpoints(
    const uint8_t* bytes, size_t available, uint64_t startAddress,
    uint64_t sectionPageBase, uint64_t targetPage, size_t lookaheadBytes,
    IDisassembler& dis, const std::function<bool()>& cancelled = {},
    std::atomic<uint32_t>* progress = nullptr);


} // namespace ds
