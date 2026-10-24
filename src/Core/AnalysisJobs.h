#pragma once
//
// AnalysisJobs.h
// Pure (ImGui-free, Win32-free) analysis passes extracted from BinaryViewTab so the
// expensive load-time work can run on a background worker (AnalysisService) and be
// unit-tested in isolation. Each function reads a BinaryFile (and, where it must
// decode, an injected IDisassembler) and returns plain result data — it never
// touches UI state, the debugger, or a shared decoder.
//
// These mirror BinaryViewTab::scanStrings (file mode), analyzeFunctions +
// guessFunctionNames, and buildFullListing respectively; keep them in lock-step
// with those if the originals change.
//
#include "ListingInstruction.h"
#include "ListingPage.h"
#include "Decompiler.h"   // DecompResult (DecompileRegion's text + per-line VA map)
#include "CodeDataClassifier.h"
#include "FunctionAnalyzer.h"
#include "FunctionNamer.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ds {

class BinaryFile;
class IDisassembler;
enum class Arch;
struct XrefIndex;
struct AlgoMatch;
struct PjDataOverride;

// A corrupt/resource-heavy image can contain millions of tiny runs. Keep scans
// bounded at a high, explicit limit which the clipper-rendered UI can handle.
inline constexpr size_t kDefaultStringScanCap = 100000;

// One extracted printable string (parallels BinaryViewTab::Strng). A pathological
// individual run is retained as a bounded prefix; textTruncated makes that honest.
struct StrResult {
    uint64_t    address       = 0;
    std::string text;
    bool        wide          = false;
    bool        textTruncated = false;
};

// One discovered + optionally heuristically-named function
// (parallels BinaryViewTab::Func plus its guessReason_ entry).
struct FuncResult {
    uint64_t    address = 0;
    uint32_t    size    = 0;
    std::string name;
    bool        guessed = false;
    std::string reason;   // basis for a guessed name (tooltip); "" when not guessed
    bool        isExport = false; // authoritative loader/PDB-style name; never replace
    bool        analystDefined = false;
    bool        noreturnValid = false;
    bool        noreturn = false;
    uint8_t     analystMode = 0; // 0 unspecified, 1 ARM, 2 Thumb
    std::string callingConvention;
    std::string prototype;
    std::vector<FunctionChunk> chunks;
    bool ownershipTruncated = false;
    FunctionSeedKind seedKind = FunctionSeedKind::Prologue;
    FunctionBoundaryConfidence boundaryConfidence = FunctionBoundaryConfidence::Heuristic;
    NameEvidenceReport nameEvidence; // bounded observations, including unnamed functions
    bool libraryMatched = false; // exact complete-body library signature attribution
};

// Code/data decisions are shared by the ordinary worker and Cortex. The digest
// excludes transient image generations and display-only evidence text.
uint64_t DigestCodeDataScope(const CodeDataMap* map);
std::shared_ptr<const CodeDataMap> ApplyCodeDataOverrides(
    const BinaryFile& bin, const std::vector<PjDataOverride>& overrides,
    std::shared_ptr<const CodeDataMap> input);
struct XrefCodeRange { uint64_t address = 0, size = 0; uint32_t sectionIndex = 0; };
struct XrefRangePlan {
    std::vector<XrefCodeRange> ranges;
    uint64_t decodeBytes = 0, classifiedDataBytes = 0, scopeDigest = 0;
    bool classificationApplied = false, classificationTruncated = false, cancelled = false;
};
// Covers every file-backed executable section regardless of listing visibility.
// Only positive data spans split decoding; adjacent code/unknown spans merge.
XrefRangePlan PlanXrefRanges(const BinaryFile& bin, const CodeDataMap* classification,
                              const std::function<bool()>& cancelled = {});

// One directed call edge between two discovered functions (caller -> callee). The
// UI folds these into its callees_/callers_ adjacency maps.
struct CallEdgeR { uint64_t from = 0, to = 0; };

struct AnalyzeOut {
    std::vector<FuncResult> functions;   // sorted by address (FunctionAnalyzer order)
    std::string             summary;
    CodeDataMap             codeData;    // complete executable-range partition
    bool                    codeDataValid = false;
};

// Immutable address->display-name snapshot supplied to an off-thread decompile.
// The UI builds this from discovered/guessed functions plus analyst renames, so
// the worker never reaches into mutable tab/project state.
using DecompileNameMap = std::unordered_map<uint64_t, std::string>;

// Shared completeness helpers for worker and render-thread/live decompilation.
// Warning insertion keeps text, legacy lineVA, and validity-bearing origins in
// lockstep by adding one explicitly synthetic source row.
void AddDecompileDiagnostic(DecompResult& result,
                            DecompileDiagnosticKind kind,
                            std::string message);

// Extract ASCII/UTF-8 + UTF-16LE printable runs (>= 4 characters) from the file
// image, mapping offsets through offsetToVA. Returned sorted by address and capped.
// `truncated`, when non-null, reports that additional results existed past the cap.
// This is the FILE-mode scan; live/debuggee buffers use ScanStringsBuffer on the
// LiveScanService worker.
// `progress`, when non-null, is set to the number of image bytes scanned so far
// (a background worker publishes it for a progress bar; never read by this fn).
// `cancelled`, when supplied, is polled at bounded byte intervals in both encoding
// passes. A cancelled scan returns no partial result and does not report full
// progress, allowing an AnalysisService worker to yield promptly after an epoch
// change.
std::vector<StrResult> ScanStringsImage(const BinaryFile& bin,
                                        size_t cap = kDefaultStringScanCap,
                                        std::atomic<uint32_t>* progress = nullptr,
                                        bool* truncated = nullptr,
                                        const std::function<bool()>& cancelled = {});

// Append ASCII/UTF-8 + UTF-16LE printable runs (>= 4 chars) found in the raw buffer
// [d, d+n) to `out`, mapping a buffer offset k to the virtual address (base + k).
// Stops once `out` reaches `cap`. `truncated`, when non-null, reports that this
// buffer contained an additional result which did not fit. This is the primitive
// behind the live (debuggee-memory) scan on the LiveScanService worker. The caller
// sorts/de-dups across buffers. Pure (no UI/Win32).
void ScanStringsBuffer(const uint8_t* d, size_t n, uint64_t base,
                       std::vector<StrResult>& out,
                       size_t cap = kDefaultStringScanCap,
                       bool* truncated = nullptr);

class LibraryCodeCatalog;
// Apply full-body library signatures only to anonymous FILE function entries.
// Bounds include the executable section, owned entry chunk and next function.
// Does not mutate bytes, symbols or project metadata. Cancellation publishes no names.
void ApplyLibraryCodeNames(AnalyzeOut& out, const BinaryFile& bin, Arch arch,
                           const LibraryCodeCatalog& catalog,
                           const std::function<bool()>& cancelled = {});

// Discover functions (FunctionAnalyzer), identify library bodies, and, when `guessNames`, apply the heuristic
// namer (FunctionNamer) using the binary's imports + the provided strings. `strings`
// must be sorted by address (as ScanStringsImage returns) so the string-reference
// lookup can binary-search. This convenience form accepts only a structured image
// with a loader-authoritative machine; Raw/Unknown images must use an exact decoder
// overload below.
AnalyzeOut AnalyzeFunctionsNamed(const BinaryFile& bin, IDisassembler& dis,
                                 const std::vector<StrResult>& strings, bool guessNames);

// Exact decoder form used by AnalysisService. This matters for raw blobs: their
// bytes carry neither a machine nor byte-order/ISA-feature metadata, so every
// analyst-selected field must reach classification and recursive discovery.
AnalyzeOut AnalyzeFunctionsNamed(const BinaryFile& bin, IDisassembler& dis,
                                 const std::vector<StrResult>& strings, bool guessNames,
                                 const DecoderConfig& decoder,
                                 const std::function<bool()>& cancelled = {},
                                 const std::vector<uint64_t>& analystSeeds = {},
                                 const FunctionNoreturnDecisionResolver& noreturnDecision = {},
                                 const LibraryCodeCatalog* libraryCatalog = nullptr);

// Backward-compatible little-endian/default-feature shorthand. New production
// callers must use DecoderConfig so Raw byte order and RVC/microMIPS cannot be
// silently discarded.
AnalyzeOut AnalyzeFunctionsNamed(const BinaryFile& bin, IDisassembler& dis,
                                 const std::vector<StrResult>& strings, bool guessNames,
                                 Arch arch,
                                 const std::function<bool()>& cancelled = {},
                                 const std::vector<uint64_t>& analystSeeds = {},
                                 const FunctionNoreturnDecisionResolver& noreturnDecision = {},
                                 const LibraryCodeCatalog* libraryCatalog = nullptr);

// Build the virtual listing descriptor index from an immutable layout snapshot.
// Visible regions receive a RegionHeader row. Each unfolded executable section is
// represented by fixed-size CodePage descriptors; this function performs ZERO
// instruction decoding. The UI decodes only visible/on-demand pages. Unfolded data
// sections / the PE header retain bounded 16-byte directives and exact string rows.
// `strings` must be sorted by address; strIdx indexes into it. `progress`, when
// non-null, reports mapped bytes described (not decoded instructions).
std::vector<ListRowR> BuildListingRows(const BinaryFile& bin,
                                       const std::vector<StrResult>& strings,
                                       const std::function<bool()>& cancelled = {},
                                       std::atomic<uint32_t>* progress = nullptr,
                                       const ListingLayout* layout = nullptr,
                                       size_t maxDataBytes = kDefaultListingDataByteCap,
                                       const CodeDataMap* codeData = nullptr);

// Build the directed call graph between discovered functions: sweep each function
// body once and emit a (from, to) edge for every direct CALL whose target is another
// discovered function. De-duplicated per caller. Pure (no UI); parallels the old
// BinaryViewTab::buildCallGraph, now run on the worker.
std::vector<CallEdgeR> BuildCallEdges(const BinaryFile& bin, IDisassembler& dis,
                                      const std::vector<FuncResult>& functions,
                                      const JumpTableResolver& resolveTable = {},
                                      const NoreturnCallResolver& resolveNoreturnCall = {},
                                      const DirectTargetResolver& resolveDirectTarget = {},
                                      const std::function<bool()>& cancelled = {});

// Recognize known algorithms / crypto constants (AlgoScan) and map each constant hit to
// its referencing function. `xref` (from K_Xref) and `functions` (from K_Funcs) drive the
// extent mapping; pass a null xref / empty functions to skip it. Pure forward to
// ScanAlgorithms — kept here so the background worker invokes it like the other passes.
std::vector<AlgoMatch> ScanAlgorithmsJob(const BinaryFile& bin, const XrefIndex* xref,
                                         const std::vector<FuncResult>& functions,
                                         const std::function<bool()>& cancelled = {});

// Decompile the function in [lo, hi) to structured pseudo-C off the UI thread (the
// K_Decompile pass). Mirrors BinaryViewTab::decompileFunctionText's pipeline (BuildCFG
// then Decompile). Base import/string resolution is always available; an optional
// immutable name snapshot adds user, discovered, and guessed names without sharing
// mutable UI state. `prototype` is the preferred immutable structural contract.
// `signature` remains a compatibility seam for historical name-free inferred
// headers (`int (a1)`) and complete declarations (`void analyst_root(void)`),
// and is parsed once at this boundary when no prototype was supplied. The exact decoder
// descriptor is mandatory so x86-32 can never silently enter the x64 ABI model.
// [lo,hi) is an exact exclusive interval and is never read past.
// Production entry point: exact decoder target/byte order, format-derived ABI,
// and optional noncontiguous ownership chunks. Raw images use Unknown unless a
// recognized analyst calling-convention override supplies the ABI.
DecompileTarget DecompileTargetForBinary(const BinaryFile& bin, Arch arch,
                                         std::string_view analystCallingConvention = {});
DecompResult DecompileRegion(const BinaryFile& bin, IDisassembler& dis,
                             const DecoderConfig& decoder,
                             uint64_t lo, uint64_t hi,
                             const DecompileNameMap* names = nullptr,
                             std::string_view signature = {},
                             const NoreturnCallResolver& isNoreturnCall = {},
                             const std::vector<FunctionChunk>* chunks = nullptr,
                             bool ownershipTruncated = false,
                             std::string_view analystCallingConvention = {},
                             DecompileRepresentationLevel representation =
                                 DecompileRepresentationLevel::High,
                             std::shared_ptr<const FunctionPrototype> prototype = {},
                             std::shared_ptr<const DecompileBindingContext> bindings = {},
                             const std::function<bool()>& cancelled = {},
                             const TypeRegistry* types = nullptr);

} // namespace ds
