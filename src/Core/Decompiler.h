#pragma once
//
// Decompiler.h
// A lightweight in-house structuring pass: turns a function's control-flow
// graph (basic blocks from CFG.h) into structured pseudo-C. It recovers
// if/else and while/do-while using dominator + immediate-post-dominator
// analysis and natural-loop detection, lifts each instruction to a C-like
// statement, and falls back to labelled gotos for irreducible flow (exactly as
// production decompilers do). A bounded data-flow pre-pass adds inferred types
// and expression propagation; unsupported semantics remain explicit.
//
#include "CFG.h"
#include "FunctionPrototype.h"
#include "InstructionSemantics.h"
#include "DataFlow.h"
#include "ValueAnnotation.h"
#include "SymbolResolver.h"
#include "TypeSystem.h"
#include "BehaviorFacts.h"
#include "DecompileCallContract.h"
#include "SubstitutionEvidence.h"
#include <algorithm>
#include <functional>
#include <memory>
#include <string>
#include <string_view>

namespace ds {

struct DecompilePresentation;
struct DataFlowGeneralPresentation;
struct DecompilePresentationBindings;
enum class DecompileLanguage : uint8_t { C, Python };

struct DecompileTarget {
    Arch         architecture = Arch::X64;
    DecompileABI abi = DecompileABI::Unknown;
};

// Selects how much interpretation is applied to the recovered control flow.
// LegacyOptions preserves the historical option switches below so existing
// callers remain source- and behaviour-compatible. New callers should choose
// an explicit level when the output itself is an analyst-facing contract.
enum class DecompileRepresentationLevel : uint8_t {
    LegacyOptions,
    Low,   // conservative architectural-register lift; no data-flow rewriting
    Mid,   // typed data flow, without presentation-only readability rewrites
    High,  // typed data flow plus the current readability presentation
};

const char* DecompileRepresentationLevelName(DecompileRepresentationLevel level);

struct DecompileBindingContext {
    std::vector<ValueAnnotation> annotations;
    std::vector<SymbolLocal> knownLocals;
    std::shared_ptr<const TypeRegistry> types;
    uint64_t revision = 0;
};
uint64_t DecompileBindingContextDigest(const DecompileBindingContext& bindings);

struct DecompileOptions {
    // An explicit Low/Mid/High level is authoritative over deepDataFlow and the
    // three readability switches. LegacyOptions keeps those switches active.
    // The defaults therefore still produce the byte-identical historical High
    // output while callers that only set deepDataFlow/readability keep working.
    DecompileRepresentationLevel representation =
        DecompileRepresentationLevel::LegacyOptions;

    const TypeRegistry* typeRegistry = nullptr; // caller-owned immutable analysis snapshot
    bool splitValueLifetimes = false; // production enables conservative local live-range names
    // Resolve a call/jump target VA to a display name (e.g. "kernel32.CreateFileW"
    // or a user rename). Return "" to fall back to sub_<addr>.
    std::function<std::string(uint64_t)> nameFor;

    // Resolve a constant DATA address to a display token: a quoted C string
    // literal (e.g. "\"hello\""), an import/global name, etc. Used to inline
    // string/data references (lea / mov-imm / [const] loads). "" => no annotation.
    std::function<std::string(uint64_t)> dataRefFor;
    DecompileCallResolver callContractFor; // exact imported API contracts, never guessed function names

    // Parsed analyst/symbol prototype shared by UI, workers, and exporters.  It
    // is authoritative when present: no downstream layer reparses or splices
    // the persisted declaration text.  `signature` remains a compatibility seam
    // for older/tests callers and is parsed exactly once by the structurer.
    std::shared_ptr<const FunctionPrototype> prototype;

    // Legacy inferred signature in "<rettype> (args)" form (for example
    // "__int64 (a1, a2)"). New production callers should pass `prototype`.
    std::string signature;

    // Run the data-flow pre-pass (named locals, constant/copy propagation, dead-
    // assignment elimination, type inference) instead of the raw per-instruction
    // string lift. A global kill switch / A-B fallback: with it off, output is the
    // legacy register-level lift.
    bool deepDataFlow = true;

    // Exact architecture + ABI contract. Production derives this from the loaded
    // format (PE Win64, ELF/Mach-O SysV, Raw Unknown). Tests that do not care about
    // a platform ABI retain an explicit x64/Auto default. Deep data flow is enabled
    // only for Arch::X86 and Arch::X64.
    DecompileTarget target{ Arch::X64, DecompileABI::Auto };

    // Readability post-passes that run on the emitted line/VA vectors AFTER
    // structuring + for-reconstruction and BEFORE the result is returned (deep
    // data-flow path only — the legacy register lift is left byte-identical).
    // Each preserves the per-line VA map in lockstep. Conservative by design:
    //   prettyNames  — rename obvious loop-counter temporaries (v<N> bound in a
    //                  reconstructed `for` header) to i / j / k. Never renames a
    //                  detected argument (a<N>) or a stack local (local_<N>).
    //   foldTemps    — collapse `v<N> = a OP b;` immediately followed by the sole
    //                  use of v<N> in the same block into the use site (the dead
    //                  def line and its lineVA entry are removed together).
    //   conditionGloss — append a short heuristic `/* ... */` comment to simple
    //                  relational `if (...)` conditions (e.g. "x below 16"). The
    //                  condition expression itself is unchanged; DecompileToPython
    //                  turns the gloss into a Python `#` comment.
    bool prettyNames     = true;
    bool foldTemps       = true;
    bool conditionGloss  = true;

    // Recover and inline each call's arguments (deep data-flow path only). Win64
    // integer args are read from the propagated values left in rcx/rdx/r8/r9 at
    // the call site (a contiguous run from rcx); 32-bit cdecl/stdcall args are
    // taken from the `push` chain immediately preceding the call. The arguments
    // are rendered inside the call — `printf("hello", a1)` instead of `printf()` —
    // and counted as reads so a string/value marshalled into an argument register
    // survives dead-code elimination and folds into the call site (this is what
    // makes string literals appear at the point they are passed). Heuristic by
    // nature (no callee prototypes); a clean kill switch for the legacy `f()` form.
    bool callArgs        = true;
    std::shared_ptr<const DecompileBindingContext> bindings;
    std::function<bool()> cancelled;
    size_t guidanceBudget = 200000;
};

// Return the effective named level for UI/cache keys and diagnostics. In
// LegacyOptions mode, arbitrary partial readability configurations still keep
// their individual switches; this helper classifies them as High unless every
// presentation rewrite is disabled.
DecompileRepresentationLevel EffectiveDecompileRepresentationLevel(
    const DecompileOptions& options);

// Conservative lexer-aware eligibility check used by temporary-expression
// folding. It succeeds only when `identifier` occurs exactly once as a value,
// never as an assignment/update target or address-taken lvalue.
bool DecompilerCanInlineIdentifierUse(std::string_view line,
                                      std::string_view identifier);

enum class SourceOriginGranularity : uint8_t {
    Synthetic,
    Instruction,
    BasicBlock
};

enum SourceTransformation : uint32_t {
    SourceDataFlow = 1u << 0,
    SourceLoopReconstruction = 1u << 1,
    SourceTemporaryFold = 1u << 2,
    SourceCounterRename = 1u << 3,
    SourceConditionGloss = 1u << 4,
    SourcePythonDisplay = 1u << 5,
};

struct SourceLoopSubstitutions;
struct SourceOrigin {
    uint64_t va = 0;
    bool     valid = false;
    SourceOriginGranularity granularity = SourceOriginGranularity::Synthetic;
    uint64_t byteSize = 0; // exact contiguous decoded extent; zero means unavailable
    uint32_t transformations = 0; // recorded when the worker applies a pass to this line
    std::vector<uint64_t> supportingVAs; // bounded additional locations retained by line merges
    bool supportingLocationsClipped = false;
    std::string inferredDeclarations; // actual declarations used on this line; bounded, display only
    std::shared_ptr<const SubstitutionReport> substitutionReport; // one immutable table per function
    SubstitutionTrace substitutions; // actual substitutions used in this expression
    std::shared_ptr<const SourceLoopSubstitutions> loopSubstitutions;
    std::shared_ptr<const ConditionalSubstitutionTrace> conditionalSubstitutions;
};

// Stable, typed decompiler IR. Value id zero is always invalid. The model is
// deliberately expression-text-free: consumers inspect machine operations,
// register slices, merge inputs, condition dependencies, and memory/flag
// versions before deciding whether a rewrite is safe.
using DecompileIRValueId = uint32_t;

enum class DecompileIRValueKind : uint8_t {
    Undefined,
    Constant,
    InstructionResult,
    Phi,
    Predicated,
    MemoryVersion,
    FlagVersion,
};

struct DecompileIRPhiInput {
    size_t blockIndex = 0;
    bool externalEntry = false;
    DecompileIRValueId value = 0;
};

struct DecompileIRValue {
    DecompileIRValueId id = 0;
    DecompileIRValueKind kind = DecompileIRValueKind::Undefined;
    uint16_t widthBits = 0;
    IntermediateSignedness signedness = IntermediateSignedness::Unspecified;
    SourceOrigin origin;
    RegisterSlice location;
    bool hasRegisterLocation = false;
    bool memoryState = false;
    bool flagState = false;
    uint64_t constant = 0;
    bool constantValid = false;
    // Instruction/predicated results list their reaching values here. Phi
    // values additionally retain predecessor identity in `phiInputs`.
    std::vector<DecompileIRValueId> inputs;
    std::vector<DecompileIRPhiInput> phiInputs;
};

struct DecompileIRRegisterBinding {
    RegisterSlice slice;
    DecompileIRValueId input = 0;
    DecompileIRValueId output = 0;
    bool reads = false;
    bool writes = false;
    // A partial or predicated write consumes the old full-storage value.
    bool preservesUnwrittenBits = false;
};

// Logical ABI observations are separate from the decoder's raw ISA reads.
// Calls retain their unknown-effect barrier and Undefined clobber outputs.
struct DecompileIRCallInput {
    RegisterSlice slice;
    DecompileIRValueId before = 0, after = 0;
    bool argument = false, preservedByABI = false;
};

struct DecompileIROperation {
    size_t blockIndex = 0;
    size_t instructionIndex = 0;
    IntermediateOperation machine;
    std::vector<DecompileIRRegisterBinding> registers;
    std::vector<DecompileIRValueId> inputs;
    std::vector<DecompileIRValueId> outputs;
    DecompileIRValueId memoryInput = 0;
    DecompileIRValueId memoryOutput = 0;
    DecompileIRValueId flagsInput = 0;
    DecompileIRValueId flagsOutput = 0;
    DecompileIRValueId predicate = 0;
    uint64_t directCallee = 0;
    bool directCalleeValid = false;
    bool noReturnCall = false;
    std::vector<DecompileIRCallInput> callInputs;
    // Unknown machine effects are an explicit optimization barrier. Consumers
    // must not propagate state across it merely because printable text exists.
    bool optimizationBarrier = false;
};

// Exact CFG transport retained before any presentation or source-text rewrite.
// Unknown/partial transfers remain data; a missing target is never VA zero.
struct DecompileIRSwitchCase {
    int64_t value = 0;
    uint64_t target = 0;
    bool targetValid = false;
    bool operator==(const DecompileIRSwitchCase&) const = default;
};
struct DecompileIRControlSource {
    bool captured = false;
    uint64_t end = 0;
    size_t transferIndex = SIZE_MAX;
    FlowKind flow = FlowKind::None;
    uint8_t delaySlots = 0;
    uint64_t directTarget = 0, fallthroughTarget = 0, switchDefaultTarget = 0;
    bool directTargetValid = false, fallthroughTargetValid = false, switchDefaultTargetValid = false;
    bool isReturn = false, isNoReturnCall = false, isUncond = false, isSwitch = false;
    bool root = false, retainedIsland = false;
    std::vector<uint64_t> legacyCaseTargets;
    std::vector<DecompileIRSwitchCase> switchCases;
};
struct DecompileIRBlock {
    uint64_t start = 0;
    std::vector<size_t> predecessors;
    std::vector<size_t> successors;
    std::vector<DecompileIRValueId> entryPhis;
    std::vector<DecompileIROperation> operations;
    DecompileIRControlSource control;
};

struct DecompileIRFunction {
    Arch architecture = Arch::X64;
    DecompileABI abi = DecompileABI::Unknown;
    uint64_t entry = 0;
    bool complete = true;
    std::string incompleteReason;
    std::vector<DecompileIRValue> values;
    std::vector<DecompileIRBlock> blocks;
    std::vector<uint64_t> roots;
    std::vector<CFGDiagnostic> diagnostics;
    size_t decodedBytes = 0, decodedInstructions = 0;
};

// Build the normalized IR directly from decoded CFG instructions. It is
// available independently of C/Python rendering and never relies on textual
// temporary names or presentation rewrites.
DecompileIRFunction BuildNormalizedDecompilerIR(
    const ControlFlowGraph& graph, const DecompileTarget& target = {},
    const std::function<bool()>& cancelled = {});

enum class DecompileTokenKind : uint8_t {
    Identifier,
    Keyword,
    Literal,
    Operator,
    Comment,
    Label,
    Callee,
};

struct DecompileTokenValueBinding {
    uint32_t valueId = 0;
    bool reads = false, writes = false;
    // Exact machine value supplied by the typed writer. Zero is unresolved;
    // valueId remains the annotation group, not an IR identity.
    DecompileIRValueId irValue = 0;
    uint32_t temporary = 0; // synthetic output storage; never an analyst value ID
};

struct DecompileValueInfo {
    uint32_t id = 0;
    ValueAnnotationAnchor anchor;
    std::string displayName, suggestedName, suggestionReason, typeName;
    RegisterSlice storage;
    std::vector<SourceOrigin> definitions, uses;
    std::vector<uint32_t> inputValues;
    std::vector<SourceOrigin> inputOrigins;
    bool aliasEligible = false, analystNamed = false;
    bool knownNamed = false;
    std::string namingEvidence;
    // Original generated identifiers may name several disjoint lifetimes.
    // Exact token bindings, rather than this spelling, authorize a rename.
    std::string generatedName;
    std::vector<DecompileIRValueId> irValues;
};

struct DecompileTokenRange {
    size_t byteOffset = 0;
    size_t byteLength = 0;
    size_t line = 0;
    size_t column = 0;
    DecompileTokenKind kind = DecompileTokenKind::Identifier;
    // A range can be produced by several instructions after safe IR/text
    // combination. Synthetic ranges intentionally have an empty origin list.
    std::vector<SourceOrigin> origins;
    std::vector<DecompileTokenValueBinding> values;
};

struct DecompileCalleeLink {
    size_t byteOffset = 0;
    size_t byteLength = 0;
    uint64_t target = 0;
    bool targetValid = false;
    SourceOrigin callSite;
    // Exact spelling linked in the current rendering.  It lets display-side
    // rewrites reattach a direct target by lexical identity even when several
    // calls share a merged line and therefore the same multi-origin set.
    std::string displayName;
};
// A reconstructed C for header combines two expressions. Retain their original
// evidence so Python's while/step lowering does not attribute each to the other.
struct SourceLoopSubstitutions {
    SourceOrigin condition;
    SourceOrigin step;
};

inline void MergeSourceEvidence(SourceOrigin& destination, const SourceOrigin& source) {
    destination.transformations |= source.transformations;
    destination.supportingLocationsClipped |= source.supportingLocationsClipped;
    auto add = [&](uint64_t va) {
        if ((destination.valid && va == destination.va) ||
            std::find(destination.supportingVAs.begin(), destination.supportingVAs.end(), va) != destination.supportingVAs.end()) return;
        if (destination.supportingVAs.size() < 8) destination.supportingVAs.push_back(va);
        else destination.supportingLocationsClipped = true;
    };
    if (source.valid) add(source.va);
    for (uint64_t va : source.supportingVAs) add(va);
    if (!destination.substitutionReport) destination.substitutionReport = source.substitutionReport;
    if (destination.substitutionReport == source.substitutionReport)
        MergeSubstitutionTrace(destination.substitutions, source.substitutions);
    else if (!source.substitutions.roots.empty() || source.substitutions.truncated)
        destination.substitutions.truncated = true; // IDs cannot cross function tables
}

inline bool SourceOriginContains(const SourceOrigin& origin, uint64_t va) {
    return origin.valid && (va == origin.va ||
        (origin.granularity == SourceOriginGranularity::BasicBlock && origin.byteSize &&
         va >= origin.va && va - origin.va < origin.byteSize) ||
        std::find(origin.supportingVAs.begin(), origin.supportingVAs.end(), va) != origin.supportingVAs.end());
}

enum class DecompileDiagnosticKind : uint8_t {
    ClippedInput,
    InstructionLimit,
    DecodeFailure,
    InvalidInstruction,
    MissingDelaySlot,
    JumpTableLimit,
    MissingTarget,
    ExternalTarget,
    MissingChunk,
    OverlappingChunk,
    TruncatedOwnership,
    AddressOverflow,
    Other,
};

struct DecompileDiagnostic {
    DecompileDiagnosticKind kind = DecompileDiagnosticKind::Other;
    std::string message;
    // Exact instruction/target/chunk address when the CFG producer supplied
    // one.  Keep validity separate so VA zero remains representable.
    uint64_t address = 0;
    bool addressValid = false;
};

// Decompilation result with a per-line source map. `lineVA[i]` is retained for
// compatibility; `lineOrigins[i]` is authoritative and can distinguish an
// instruction at VA zero from a synthetic line. An origin identifies the
// instruction that produced line i. Deep propagation/folding/DCE carries the
// surviving statement's instruction origin; structural labels/gotos may retain
// basic-block granularity, and generated scaffolding is explicitly synthetic.
// of `text`; legacy lineVA still uses 0 for both synthetic lines and real VA zero.
// Lines are `text` split on '\n'; the empty segment after the trailing '\n' is
// not counted, so lineVA.size() == the number of real lines.
struct DecompResult {
    std::string           text;
    std::vector<uint64_t> lineVA;
    std::vector<SourceOrigin> lineOrigins;
    bool                  complete = true;
    std::string           incompleteReason;
    // Structured display decoration, retained across direct language/alias
    // rendering. The warning row is synthetic and owns no machine values.
    bool                  incompleteWarningPresent = false;
    std::vector<DecompileDiagnostic> diagnostics;
    // Authoritative multi-origin and token-level provenance. The legacy
    // lineOrigins/lineVA vectors remain populated exactly as before.
    std::vector<std::vector<SourceOrigin>> lineOriginSets;
    std::vector<DecompileTokenRange> tokenRanges;
    std::vector<DecompileCalleeLink> calleeLinks;
    std::shared_ptr<const DecompileIRFunction> normalizedIR;
    // Strict scalar output and general Mid/High output retain immutable models
    // shared by C/Python. Unsupported metadata keeps whole-function fallback.
    std::shared_ptr<const DecompilePresentation> presentation;
    std::shared_ptr<const DataFlowGeneralPresentation> generalPresentation;
    std::shared_ptr<const DecompilePresentationBindings> presentationBindings;
    DecompileLanguage language = DecompileLanguage::C;
    // Semantic spans were emitted directly from the immutable output model.
    // A syntax/provenance rescan must never mint or repair their ownership.
    bool outputTokensOwned = false;
    std::string presentationFallbackReason;
    std::vector<BranchConditionExplanation> branchExplanations;
    std::vector<DecompileValueInfo> values;
    std::vector<Instruction> instructions;
    std::unordered_map<std::string, std::string> registerNames;
    // Immutable presentation before analyst aliases, allowing atomic reset
    // without reverse text substitution or losing parameter/symbol names.
    std::shared_ptr<const DecompResult> unannotated;
    std::vector<BehaviorFact> behaviors;
    // Explicit user type identifiers used by generated C declarations. The
    // Python transform consumes these as metadata, without guessing from text.
    std::vector<std::string> explicitTypeNames;
};

// Applies only validated annotations whose anchor and exact token/value
// bindings match this result. Returns true when displayed names changed.
bool ApplyDecompileValueAnnotations(DecompResult& result,
                                    const std::vector<ValueAnnotation>& annotations);
size_t EstimateDecompileResultBytes(const DecompResult& result);

// Adds the structured incomplete warning once, with synthetic source ownership
// and exact token/callee offset shifts. Direct rerenders restore this decoration.
void PrependDecompileWarning(DecompResult& result);

// Rebuild token/range metadata after a display-side text transform. Supplying
// the CFG adds exact direct-call targets; without it, existing callee links are
// reattached through their call-site origins (used by the Python transform).
void RebuildDecompileProvenance(DecompResult& result,
                                const ControlFlowGraph* graph = nullptr,
                                const std::function<std::string(uint64_t)>&
                                    calleeNameFor = {});

// Produce structured pseudo-C for the function described by `g`, with the
// per-line VA map (backs pseudocode <-> assembly navigation in the UI).
DecompResult DecompileWithMap(const ControlFlowGraph& g, const DecompileOptions& opt = {});

DecompResult DecompileWithMap(const std::vector<CFGCodeChunk>& chunks,
                              IDisassembler& dis,
                              const DecompileOptions& opt = {},
                              size_t maxInsns = 2000,
                              const JumpTableResolver& resolveTable = {},
                              const NoreturnCallResolver& isNoreturnCall = {},
                              const DirectTargetResolver& resolveDirectTarget = {});

// Produce structured pseudo-C for the function described by `g`.
// Exactly DecompileWithMap(g, opt).text.
std::string Decompile(const ControlFlowGraph& g, const DecompileOptions& opt = {});

std::string Decompile(const std::vector<CFGCodeChunk>& chunks,
                      IDisassembler& dis,
                      const DecompileOptions& opt = {},
                      size_t maxInsns = 2000,
                      const JumpTableResolver& resolveTable = {},
                      const NoreturnCallResolver& isNoreturnCall = {},
                      const DirectTargetResolver& resolveDirectTarget = {});

// Translate a pseudo-C DecompResult (from DecompileWithMap) into source-oriented
// Python pseudocode: def/if/elif/else/while True and `match` for switches whose
// arms do not flow into one another, with indentation, `range` for conservatively
// proven induction loops, first-iteration guards for recovered do/while loops,
// Python Boolean/None identity,
// `#` comments, `and`/`or`/`not`, fixed-width sN/uN integer conversions,
// `mem[...]` for native dereferences, x += 1 for x++, and tuple assignment for
// swaps. Native TEST/CMP zero comparisons stay explicit (`x == 0` / `x != 0`)
// so branch intent remains visible. Partial-register writes become full-variable
// mask/shift assignments.
// Typed C/C++ locals (including qualified/template types and auto) become plain
// assignments. Literal-only standard string construction becomes a string
// value; other constructors remain explicit calls. Declaration-only locals do
// not acquire invented values. Trailing comments and string contents survive.
// Unstructurable direct flow keeps a `goto_label("loc_X")` placeholder (the
// target label is a `# loc_X:` marker); computed flow uses
// `indirect_jump(expression)`. Switches with case-to-case flow deliberately use
// an if/elif dispatch plus the same goto placeholders because Python `match`
// cannot represent fallthrough. These forms remain valid Python syntax without
// pretending that Python has native goto semantics.
// Strict scalar and general Mid/High functions render directly from the same
// immutable typed presentation as C. Legacy and unsupported metadata results
// use the compatibility C-text transform. Both
// paths preserve validity-bearing line origins and multi-origin provenance;
// each result owns its parallel lineVA map (braces and scaffolding differ).
struct DecompilePythonOptions {
    bool explainEvidence = false;
    bool emitTypeHints = false;
    bool emitIrSummary = false;
};
DecompResult DecompileToPython(const DecompResult& c,
                              const DecompilePythonOptions& options = {});

// Render a concise human-readable SSA/CFG block summary from a normalized decompiler IR graph.
std::string FormatNormalizedDecompilerIRSummary(const DecompileIRFunction& ir);

} // namespace ds
