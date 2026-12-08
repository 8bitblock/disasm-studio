#pragma once
//
// CodeExport.h
// Whole-program / per-function assembly and pseudocode/C export. The generator
// and public service contract are ImGui- and platform-neutral: callers pass
// immutable function/name/comment snapshots and the worker builds its own
// decoder through an injected factory. The service implementation uses the
// native atomic file-replacement primitive only for final installation.
//
// Submit from the image owner's thread, serialized with mutations. The service
// captures bytes and loader/mapping metadata before returning; the source image
// may then change or be destroyed. expectedImageRevision validates the requested
// revision at submission. Direct GenerateCodeExport calls remain synchronous and
// require their supplied BinaryFile to stay unchanged for the duration.

#include "AnalysisJobs.h"              // DecompileNameMap
#include "Report.h"                    // ReportInput
#include "TypeSystem.h"
#include "../Disasm/IDisassembler.h"   // Engine, Arch, IDisassembler

#include <cstdint>
#include <functional>
#include <iosfwd>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace ds {

class BinaryFile;

enum class CodeExportFormat : uint8_t {
    Asm = 0,
    Assembly = Asm, // readable alias for call sites
    C,
    Pseudocode = C, // C-like/Python-style readable source, or compilable C
    MarkdownReport,
    HtmlReport
};

enum class CodeExportScope : uint8_t {
    WholeProgram = 0,
    Function,
    CurrentFunction = Function
};

enum class CodeExportCStyle : uint8_t {
    Readable = 0,   // the decompiler's display pseudo-C, unchanged
    Compilable = 1, // normalized, self-contained portable C11 translation unit
    Python = 2      // readable source-oriented Python pseudocode
};

struct CodeExportFunction {
    uint64_t    address = 0;
    uint32_t    size = 0;
    std::string name;
    std::string signature;
    // Immutable parsed prototype shared with decompile/report generation. The
    // raw string remains only for older callers/tests and is parsed once at the
    // worker boundary when `prototype` is absent.
    std::shared_ptr<const FunctionPrototype> prototype;
    std::string callingConvention; // analyst ABI override for Raw images
    std::vector<FunctionChunk> chunks;
    bool ownershipTruncated = false;
    FunctionSeedKind seedKind = FunctionSeedKind::Prologue;
    FunctionBoundaryConfidence boundaryConfidence = FunctionBoundaryConfidence::Heuristic;
    bool noreturnValid = false;
    bool noreturn = false;
};

using CodeExportCommentMap = std::unordered_map<uint64_t, std::string>;

struct CodeExportRequest {
    const BinaryFile* binary = nullptr;
    Engine            engine = Engine::Zydis;
    Arch              arch = Arch::X64;
    ByteOrder         byteOrder = ByteOrder::Little;
    DecoderFeatures   decoderFeatures;
    std::string       outputPath; // UTF-8 destination (service only)
    std::string       sourceName; // optional display name; binary->path() is fallback

    CodeExportFormat format = CodeExportFormat::Asm;
    CodeExportScope  scope = CodeExportScope::WholeProgram;
    CodeExportCStyle cStyle = CodeExportCStyle::Readable;

    // Used only for Function scope.  VA zero is valid: scope, rather than a zero
    // sentinel, says whether this member is active.
    uint64_t functionVA = 0;

    // Immutable UI snapshots.  `functions` is sorted/de-duplicated again by the
    // generator defensively.  `names` should include imports, discovered/guessed
    // functions, then analyst renames (last writer wins).
    std::vector<CodeExportFunction> functions;
    DecompileNameMap                names;
    CodeExportCommentMap            comments;
    TypeRegistry                    typeRegistry; // immutable analyst snapshot for readable output

    // Immutable non-code analysis snapshot for Markdown/HTML report exports.
    // The worker replaces `functions` with pseudocode generated from the exact
    // CodeExportFunction snapshots above, so UI-owned data is never revisited.
    ReportInput report;

    // Zero means "capture binary->imageRevision() when the service accepts the
    // request". A non-zero mismatch fails against the captured revision. Exports
    // describe that immutable revision even if the source is subsequently edited.
    uint64_t expectedImageRevision = 0;

    // When true (Stealth Mode), omit DisasmStudio tool-identifying header banners.
    bool hideToolSignatures = false;
};

enum class CodeExportPhase : uint8_t {
    Idle = 0,
    Preparing,
    Assembly,
    Decompiling,
    Finalizing
};

const char* CodeExportPhaseName(CodeExportPhase phase);

struct CodeExportProgress {
    CodeExportPhase phase = CodeExportPhase::Idle;
    uint64_t current = 0;       // bytes for Assembly, functions for Decompiling
    uint64_t total = 0;
    uint64_t functionVA = 0;    // current function during C export (zero may be real)
    uint64_t bytesWritten = 0;
};

struct CodeExportResult {
    bool        success = false;
    bool        cancelled = false;
    bool        imageInvalidated = false;
    std::string path;
    std::string message;
    uint64_t    bytesWritten = 0;
};

using CodeExportCancelFn = std::function<bool()>;
using CodeExportProgressFn = std::function<void(const CodeExportProgress&)>;

// Stream an export through `out`.  This is the pure generator used by the
// background service and by focused tests.  It never opens request.outputPath.
// The returned byte count is the number written to `out`.
CodeExportResult GenerateCodeExport(const CodeExportRequest& request,
                                    IDisassembler& decoder,
                                    std::ostream& out,
                                    const CodeExportCancelFn& cancelled = {},
                                    const CodeExportProgressFn& progress = {});

#ifdef DS_CODE_EXPORT_TEST_HOOKS
// Focused lexer/normalization hooks. They are absent from production builds and
// let the standalone test exercise source fragments that the normal decompiler
// does not currently emit (notably cross-line block comments).
std::vector<std::string> NormalizeCodeExportCallsForTest(
    const std::vector<std::string>& lines,
    const std::string& calleeName,
    const FunctionPrototype& prototype);
std::vector<std::string> NormalizeCodeExportFunctionForTest(
    const std::string& pseudocode,
    const std::string& functionName,
    const FunctionPrototype& prototype);
#endif

class CodeExportService {
public:
    using DecoderFactory = std::function<std::unique_ptr<IDisassembler>(const DecoderConfig&)>;
    using LegacyDecoderFactory = std::function<std::unique_ptr<IDisassembler>(Engine, Arch)>;

    explicit CodeExportService(DecoderFactory factory);
    explicit CodeExportService(LegacyDecoderFactory factory);
    ~CodeExportService();

    CodeExportService(const CodeExportService&) = delete;
    CodeExportService& operator=(const CodeExportService&) = delete;

    // Accept one export at a time.  Returns false while another request is queued
    // or running, while its completed result is still unpicked, or when the
    // request is structurally invalid. Draining the result releases the service
    // for another request without allowing UI metadata to be misattributed.
    bool request(CodeExportRequest request);

    bool pending() const;
    CodeExportProgress progress() const;
    bool tryTakeResult(CodeExportResult& out);

    // Non-blocking cancel: queued work is dropped and active generation stops at
    // its next checkpoint. Active cancellation still yields a cancelled result.
    // Once progress reaches Finalizing, the same-volume atomic installation is a
    // deliberately non-cancellable single operation and its result is reported.
    void cancel();

    // Retire document-owned work without blocking: discard queued/unpicked
    // results and suppress any later completion from the old request. A commit
    // already in Finalizing still finishes atomically from its captured image.
    void cancelPending();

    // Supersede queued/running work, remove unpicked results, and wait until the
    // worker is idle. Image mutation only needs non-blocking cancellation when
    // the owner wants to retire the export, since its image is already immutable.
    void cancelAndWaitIdle();

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ds
