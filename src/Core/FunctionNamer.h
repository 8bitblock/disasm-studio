#pragma once
//
// FunctionNamer.h
// Heuristic function-name inference. Discovery (FunctionAnalyzer) only ever
// gives a function a real name when it is an export or has a PDB symbol;
// everything else is "sub_<addr>". This module *guesses* a meaningful name for
// those anonymous functions the way a human reverse-engineer does on a first
// pass:
//   - thunks/wrappers that tail-jump to one import      -> j_<API>
//   - the image entry point / selected raw base         -> start
//   - empty / return-only stubs                         -> nullsub / ret_zero
//   - imported calls and exact terminal API transfers   -> a semantic verb
//                                                          (read_file, net_send,
//                                                           inject_thread, ...)
//   - exact HTTP stages / JSON library operations       -> send_http_request,
//                                                          parse_json, ...
//   - co-occurring JSON + HTTP payload operations        -> explicitly tentative
//                                                          *_candidate names
//   - strong subject text + a complete operation         -> a contextual intent
//                                                          (licenseHashing,
//                                                           configDecryption, ...)
//   - proved strto* end-pointer/whitespace/NUL predicate -> is_number
//   - a single notable API call                         -> <api>_wrapper
//   - a distinctive identifier-like referenced string   -> that string
//
//   - a complete typed scalar leaf operation             -> read_field_1c,
//                                                           is_field_1c_one, ...
//
// Two layers, so the interesting part is unit-testable without a disassembler:
//   GuessFromEvidence()  - PURE: FuncEvidence -> a name + human-readable reason.
//   FunctionNamer::name() - collects FuncEvidence per function by disassembling
//                           its body, then calls GuessFromEvidence and de-dups.
//
// Guesses are best-effort and always flagged (GuessedName::guessed) so the UI
// can show them in a distinct colour with the reason as a tooltip. They never
// override an export, a PDB symbol, or a user rename (the caller only feeds in
// anonymous sub_ functions and resolves real names at a higher priority).
//
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ds {

class BinaryFile;
class IDisassembler;

// One anonymous function to consider naming.
struct NamerInput {
    uint64_t address = 0;
    uint32_t size    = 0;     // estimated body size in bytes (0 => scan a window)
    bool     isExport = false; // already named: kept as-is, only seeds de-dup
    std::string name;          // current name (export name, or sub_<addr>)
    bool ownershipIncomplete = false; // scattered/truncated chunks are outside this body window
};

// Confidence describes the inference, not runtime execution or a probability.
enum class NameConfidence { None, Low, Medium, High };
inline const char* NameConfidenceLabel(NameConfidence confidence) {
    switch (confidence) {
    case NameConfidence::Low: return "low";
    case NameConfidence::Medium: return "medium";
    case NameConfidence::High: return "high";
    default: return "unknown";
    }
}

enum class NameEvidenceKind {
    AnalysisRoot, ImportCall, TailCall, StringReference,
    ResultCheck, ResultReturn, StoredOperation, ReturnShape, ScalarOperation,
    SourceLocation
};
inline const char* NameEvidenceKindLabel(NameEvidenceKind kind) {
    switch (kind) {
    case NameEvidenceKind::AnalysisRoot: return "analysis root";
    case NameEvidenceKind::ImportCall: return "import call";
    case NameEvidenceKind::TailCall: return "tail call";
    case NameEvidenceKind::StringReference: return "string reference";
    case NameEvidenceKind::ResultCheck: return "result check";
    case NameEvidenceKind::ResultReturn: return "result return";
    case NameEvidenceKind::StoredOperation: return "stored operation";
    case NameEvidenceKind::ReturnShape: return "return shape";
    case NameEvidenceKind::ScalarOperation: return "scalar operation";
    case NameEvidenceKind::SourceLocation: return "source location";
    }
    return "observation";
}

struct NameEvidenceObservation {
    NameEvidenceKind kind = NameEvidenceKind::ImportCall;
    NameConfidence confidence = NameConfidence::High;
    uint64_t instructionVA = 0;
    bool instructionVAValid = false; // address zero is a valid instruction
    uint64_t relatedVA = 0;
    bool relatedVAValid = false; // call target, literal, or producing call
    std::string text;
};

// The bounded entry-reachable body supplies observations, not proof of the
// function's intent, argument identity, complete program coverage, or execution.
// No addresses are invented when GuessFromEvidence receives only pure inputs.
struct NameEvidenceReport {
    NameConfidence confidence = NameConfidence::None;
    std::vector<NameEvidenceObservation> observations; // at most 32, text <= 192 bytes
    bool bodySampled = false;
    bool evidenceTruncated = false;
    uint32_t sampledInstructionCount = 0;
};

// The result for one function (parallel to the NamerInput list).
struct GuessedName {
    std::string name;          // guessed name, or the original sub_ when no guess
    std::string reason;        // human-readable basis ("calls CreateFileW, ReadFile")
    bool        guessed = false;
    NameEvidenceReport evidence;
};

// Bounded first-use evidence for one imported API return value.  The collector
// records only immediate accumulator flows it can prove locally; absence is not
// proof that a result was ignored.  Keeping the API name lets synthesis decide
// whether a checked status means comparison, verification, connectivity, etc.
struct ApiResultUseEvidence {
    std::string api;
    bool checked = false;  // feeds an equality/zero branch
    bool returned = false; // direct/canonically-normalized result reaches RET
    bool normalizedReturned = false; // SETcc + full-width normalization reaches RET
};

// Per-call proof for a numeric-text predicate.  Keeping these facts together
// prevents synthesis from combining an end-pointer check from one conversion
// with an unrelated whitespace test or Boolean result elsewhere in the body.
// The collector currently emits complete records only for conservative Win64
// strto* shapes; other ABIs remain unnamed rather than guessed from API names.
struct NumericTextPredicateEvidence {
    std::string parserApi;
    std::string whitespaceApi;
    bool rejectsNoConversion = false;          // proves endptr != input
    bool whitespaceConsumesParsedTail = false; // classifier consumes *endptr
    bool advancesParsedTail = false;           // accepted whitespace advances endptr
    bool validatesTerminator = false;           // success requires *endptr == NUL
    bool materializesBooleanResult = false;     // decision arms form a C++ bool-shaped 0/1 value
    bool complete = false;                      // all facts belong to this parser call
};

// A decoder-typed stored operation and one exact string reference in the same
// short basic block. Merely having both somewhere in a function is insufficient.
struct StringActionNameEvidence {
    std::string text;
    uint64_t instructionVA = 0;
    uint64_t stringRefVA = 0;
    bool storedAddition = false;
    bool storedSubtraction = false;
    bool sameBlock = false;
};
struct BehaviorNameEvidence {
    std::string name;
    std::string reason;
    bool exactOperation = false;
    bool complete = false;
};

// An exact scalar operation from a short, completely inspected x86/x64 leaf.
// Field offsets and register names describe the observed storage, not an
// inferred class, Boolean declaration, or application meaning.
enum class ScalarFunctionKind : uint8_t {
    None, Getter, SetZero, SetOne, IsZero, IsNonzero, IsOne, IsNotOne
};
struct ScalarFunctionEvidence {
    ScalarFunctionKind kind = ScalarFunctionKind::None;
    std::string sourceIdentifier; // field_1c, global_401000, ecx
    std::string sourceDescription; // exact typed storage, e.g. [rcx+0x1c]
    uint16_t widthBits = 0;
    uint64_t instructionVA = 0;
    bool complete = false; // every reachable path and full return width checked
};

enum class StartupLandmarkKind : uint8_t {
    None,
    SecurityInitCookie,
    ScrtCommonMainSeh,
    NativeMain,
    RustMain,
    RustLangStart,
    TlsCallback,
};

struct SourceLocationEvidence {
    std::string file;
    uint32_t line = 0;
    uint32_t column = 0;
    uint64_t instructionVA = 0;
    uint64_t descriptorVA = 0;
};

// Evidence gathered about one function body. Kept deliberately small and free of
// engine types so the synthesis below is pure and testable.
struct FuncEvidence {
    int  instrCount = 0;
    int  callCount  = 0;                // direct/indirect calls + resolved import tail transfers
    std::vector<std::string> apis;      // bare imported-API names called (in order, de-duped)
    std::vector<std::string> apiCallSequence; // bounded imported calls in body order (duplicates kept)
    std::vector<std::string> strings;   // referenced string literals (raw text)
    std::vector<ApiResultUseEvidence> apiResultUses; // ordered, de-duped by exact API key
    std::vector<NumericTextPredicateEvidence> numericTextPredicates; // bounded per parser call
    std::vector<StringActionNameEvidence> stringActions; // bounded string + stored-operation evidence
    std::vector<BehaviorNameEvidence> behaviors; // separately grounded entity + exact field behavior
    ScalarFunctionEvidence scalarFunction;
    StartupLandmarkKind startupLandmark = StartupLandmarkKind::None;
    std::vector<SourceLocationEvidence> sourceLocations; // bounded source-location descriptors/slices
    bool isThunk      = false;          // body is essentially one jmp to a single target
    std::string thunkApi;               // API a thunk tail-jumps to ("" if its target isn't an API)
    bool selfRecursive = false;
    bool isEntry      = false;          // this is the image entry point
    bool isRawStart   = false;          // analyst-selected base of a raw mapping
    bool retOnly      = false;          // body is just ret / leave;ret / nop*;ret  (no calls)
    bool retZero      = false;          // sets eax/rax=0 then returns, no calls
    bool retOne       = false;          // sets eax/rax=1 then returns, no calls
    bool bodySampled  = false;          // bounded window omitted reachable/remaining body bytes
    // Exact algorithmic constant/loop evidence (e.g. "fnv1a_32", "crc32", "sha256", "djb2",
    // "tea_xtea", "xor_loop", "strlen_loop") collected directly from decoded machine code.
    std::string detectedAlgorithm;
    // Resolved single internal callee name for compact wrapper/thunk propagation.
    std::string singleCalleeName;
    bool singleCalleeIsTailJump = false;
    // Strong connectivity predicates are named only when their Boolean result
    // has an observable predicate-shaped use.  These are deliberately separate
    // from generic API-set evidence so socket/HTTP workers never become checks.
    bool connectivityResultChecked  = false; // predicate result feeds an equality/zero branch
    bool connectivityResultReturned = false; // direct or canonically normalized result reaches RET
    std::vector<NameEvidenceObservation> observations; // bounded decoder-backed provenance
    bool evidenceTruncated = false;
};

// PURE: synthesize a name + reason from evidence. Returns guessed=false (empty
// name) when no confident guess can be made. Exposed for unit testing.
GuessedName GuessFromEvidence(const FuncEvidence& e);

// Convert an API/identifier (CamelCase or with A/W suffix) to a valid snake_case
// identifier, e.g. "CreateFileW" -> "create_file", "GetTickCount" ->
// "get_tick_count". Import/stdcall decoration is removed. Returns empty when
// the input carries no usable name (for example an ordinal import).
std::string ToSnakeIdentifier(const std::string& api);

class FunctionNamer {
public:
    // Guess names for every input function (result is parallel to `funcs`).
    // Decoded bodies are streamed one function at a time. Optional cancellation
    // is polled between bounded decode/evidence windows; cancellation returns
    // no partial names and resets guessedCount() to zero.
    //   entryVA       - image entry point VA (function there is named "start").
    //   importNameFor - va -> imported API ("dll.func" or bare name) for an IAT
    //                   slot / import target; "" if the address isn't an import.
    //   stringRefFor  - va -> string literal text at a data address; "" if none.
    std::vector<GuessedName>
    name(const BinaryFile& bin, IDisassembler& dis,
         const std::vector<NamerInput>& funcs, uint64_t entryVA,
         const std::function<std::string(uint64_t)>& importNameFor,
         const std::function<std::string(uint64_t)>& stringRefFor,
         const std::function<bool()>& cancelled = {});

    // Explicit-validity form for analysis roots whose address may legitimately
    // be zero. `rawAnalysisStart` changes only the evidence wording: the result
    // is still `start`, but it never claims the blob had a header entry point.
    std::vector<GuessedName>
    name(const BinaryFile& bin, IDisassembler& dis,
         const std::vector<NamerInput>& funcs, uint64_t startVA,
         bool startValid, bool rawAnalysisStart,
         const std::function<std::string(uint64_t)>& importNameFor,
         const std::function<std::string(uint64_t)>& stringRefFor,
         const std::function<bool()>& cancelled = {});

    int guessedCount() const { return guessed_; }

private:
    int guessed_ = 0;
};

} // namespace ds
