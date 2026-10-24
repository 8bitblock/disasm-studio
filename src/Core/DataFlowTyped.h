#pragma once
#include "DataFlow.h"
#include "DecompileOutput.h"
#include "DecompileOutputWriter.h"
#include <memory>
#include <array>

namespace ds {
// A producer expression identity is local to this arena. It is never an IR
// value ID, annotation group or a name recovered from rendered source.
using DataFlowExpressionId = uint32_t;
enum class DataFlowLeafKind : uint8_t {
    Register,
    Constant,
    SymbolAddress,
    LiteralAddress,
    UnresolvedSymbol
};
enum class DataFlowPendingKind : uint8_t {
    Memory,
    Pair,
    Call,
    Predicate,
    Control,
    Unknown,
    Binding
};
// A stack coordinate is captured at the original memory producer before any
// register/stack mutation. It is not inferred from a printed local name.
struct DataFlowStackCoordinate {
    uint64_t root = 0, generation = 0;
    int64_t offset = 0;
    uint32_t bytes = 0;
    bool valid = false;
};
struct DataFlowMemoryPlace {
    DataFlowExpressionId address = 0;
    size_t operand = 0;
    uint16_t widthBits = 0, addressBits = 0;
    DecompileIRValueId before = 0, after = 0;
    DataFlowStackCoordinate stack;
    bool reads = false, writes = false;
};
enum class DataFlowPairKind : uint8_t { UnsignedMultiply, SignedMultiply, UnsignedDivide, SignedDivide };
struct DataFlowTypedExpression {
    enum class Kind : uint8_t { Leaf, Operation, Insert, MemoryLoad, PairLow, PairHigh } kind = Kind::Leaf;
    DataFlowLeafKind leaf = DataFlowLeafKind::Constant;
    IntermediateOpcode opcode = IntermediateOpcode::Copy;
    DataFlowExpressionId left = 0, right = 0, third = 0;
    DataFlowMemoryPlace memory;
    DataFlowPairKind pair = DataFlowPairKind::UnsignedMultiply;
    uint64_t constant = 0;
    uint16_t widthBits = 0, offsetBits = 0;
    DecompileIRValueId value = 0;
    // Provider payload is captured before C quoting/formatting. Numeric address
    // semantics remain separate; a free-form name never becomes executable code.
    std::string display;
    size_t operation = 0;
};
struct DataFlowTypedEffect {
    enum class Kind : uint8_t { Register, Memory } kind = Kind::Register;
    DataFlowExpressionId expression = 0;
    DecompileIRValueId output = 0;
    RegisterSlice destination;
    DataFlowMemoryPlace memory;
};
struct DataFlowMemoryDisplay {
    size_t operand = 0;
    std::string text;
    bool typedName = false;
};
// Snapshot IDs and expression/IR IDs are distinct namespaces. A use never
// re-evaluates the source expression against a later machine state.
using DataFlowSnapshotId = uint32_t;
struct DataFlowStoreWitness {
    size_t block = 0, instruction = 0;
    DataFlowStackCoordinate stack;
};
struct DataFlowPredecessorWitness {
    size_t predecessor = 0;
    DataFlowStackCoordinate stack;
    std::vector<DataFlowStoreWitness> stores;
};
struct DataFlowSnapshotUse {
    enum class Kind : uint8_t { Register, Expression, Stack, Unknown } kind = Kind::Unknown;
    size_t operation = 0;
    DataFlowExpressionId expression = 0;
    DecompileIRValueId value = 0, memory = 0;
    RegisterSlice reg;
    uint16_t widthBits = 0;
    DataFlowStackCoordinate stack;
    std::vector<DataFlowStoreWitness> stores;
    std::vector<DataFlowPredecessorWitness> predecessors;
    // Documented API role only; identity remains the snapshot ID.
    std::string role;
};
std::string DataFlowSnapshotName(const DataFlowSnapshotUse&, size_t id);
enum class DataFlowCallTargetKind : uint8_t { Direct, ImportSlot, Indirect, Unknown };
struct DataFlowCallEvent {
    DataFlowCallTargetKind kind = DataFlowCallTargetKind::Unknown;
    uint64_t target = 0;
    bool targetValid = false;
    DataFlowExpressionId indirect = 0;
    // Raw producer payload, never interpreted as executable code.
    std::string provider;
    DecompileABI abi = DecompileABI::Unknown;
    bool recoverArguments = false, noReturn = false, resultRetained = false;
    bool lightweight = false, contradictoryTarget = false;
    uint64_t observedLegacyTarget = 0;
    std::optional<uint64_t> observedImportSlot;
    std::vector<DataFlowSnapshotId> arguments;
    std::vector<uint16_t> argumentWidths;
    std::string callableRole, resultRole;
    uint16_t resultRoleBits = 0;
    DecompileIRValueId result = 0, memoryBefore = 0, memoryAfter = 0,
        flagsBefore = 0, flagsAfter = 0;
    uint16_t returnBits = 0;
};
enum class DataFlowCondition : uint8_t { Unknown, E, NE, A, AE, B, BE, G, GE, L, LE, S, NS, O, NO, P, NP };
DataFlowCondition DecodeDataFlowCondition(const std::string&);
uint8_t DataFlowConditionFlags(DataFlowCondition);
struct DataFlowFlagProducer {
    size_t operation = 0;
    CmpKind kind = CmpKind::None;
    DataFlowExpressionId left = 0, right = 0, result = 0;
    uint16_t widthBits = 0;
    uint8_t mask = 0;
    bool widthKnown = false;
    std::vector<std::string> dependencies;
};
using DataFlowFlagId = uint32_t;
using DataFlowFlagSlots = std::array<DataFlowFlagId, static_cast<size_t>(X86Flag::Count)>;
struct DataFlowPredicate {
    DataFlowCondition condition = DataFlowCondition::Unknown;
    DataFlowFlagSlots flags{};
    uint8_t required = 0;
    bool negate = false;
};
struct DataFlowPredicateConsumer {
    enum class Kind : uint8_t { Branch, Set, Move } kind = Kind::Branch;
    DataFlowPredicate predicate;
    RegisterSlice destination;
    DecompileIRValueId output = 0, oldValue = 0;
    DataFlowExpressionId selected = 0;
    DataFlowMemoryPlace memory;
    bool bindingKnown = false;
};
struct DataFlowTypedOperation {
    enum class Payload : uint8_t { Scalar, Call, Flags, Consumer, Snapshot } payload = Payload::Scalar;
    size_t block = 0, instruction = 0;
    SourceOrigin origin;
    // One canonical prepared effect list: scalar assignment/store has one,
    // pair/exchange at most two. All expression inputs are pre-state snapshots.
    std::array<DataFlowTypedEffect, 2> effects;
    uint8_t effectCount = 0;
    std::vector<DataFlowMemoryDisplay> memoryDisplay;
    std::optional<DataFlowCallEvent> call;
    std::optional<DataFlowPredicateConsumer> consumer;
    // Every operation records independent flag lifetime transitions, including
    // invalidations by unknown effects and printable dependency changes.
    DataFlowFlagSlots flagsBefore{}, flagsAfter{};
    uint64_t stackMemoryBefore = 0, stackMemoryAfter = 0;
    bool stackStateCaptured = false;
    DataFlowPendingKind pending = DataFlowPendingKind::Unknown;
    // Converted describes producer coverage, not a proof upgrade. Recovered
    // operations retain every unknown effect/barrier in the immutable IR.
    bool converted = false, retained = false, machineEffectsKnown = false,
         recoveredExpression = false;
};
struct DataFlowTypedModel {
    std::shared_ptr<const DecompileIRFunction> ir;
    std::vector<DataFlowTypedExpression> expressions; // id = index + 1
    std::vector<DataFlowTypedOperation> operations;
    std::vector<DataFlowSnapshotUse> snapshots; // id = index + 1
    std::vector<DataFlowFlagProducer> flagProducers; // id = index + 1
    // Empty blocks also transport the converged physical stack generation.
    struct StackBlockState { uint64_t before = 0, after = 0; bool captured = false; };
    std::vector<StackBlockState> stackBlocks;
    uint16_t storageBits = 0;
};
struct DataFlowTypedLimits {
    size_t operations = 65536, expressions = 512 * 1024;
    size_t retainedBytes = 64 * 1024 * 1024, work = 16 * 1024 * 1024;
};
struct DataFlowTypedControl {
    DataFlowTypedLimits limits;
    std::function<bool()> cancelled;
};
struct DataFlowTypedResult {
    DataFlowResult reference;
    std::shared_ptr<const DataFlowTypedModel> model;
};
// Typed producer entrypoint. Eligible explicit Mid/High product routes retain
// this model; legacy AnalyzeDataFlow remains the compatibility entrypoint.
// Failure preserves result, including its previously owned reference/model.
bool TryAnalyzeDataFlowTyped(
    const ControlFlowGraph &, const DecompileTarget &, DataFlowTypedResult &result,
    DecompileOutputStatus &status, const DataFlowTypedControl &control = {},
    const std::function<std::string(uint64_t)> &nameFor = {},
    const std::function<std::string(uint64_t)> &dataRefFor = {}, bool recoverCallArgs = true,
    const FunctionPrototype *prototype = nullptr,
    const std::function<std::string(uint64_t, uint16_t)> &typedDataNameFor = {},
    const DecompileCallResolver& callContractFor = {}, bool splitValueLifetimes = false);

// Flat arena means teardown, evaluation and rendering do not recurse through
// arbitrarily long propagated expressions. A supplied input denotes a complete
// full-storage value; callers with only partial validity must return nullopt.
// Unknown input stays unknown, including upper bits of a narrow ABI formal.
bool EvaluateDataFlowTyped(const DataFlowTypedModel &, size_t operation,
                           const std::function<std::optional<uint64_t>(DecompileIRValueId)> &input,
                           uint64_t &result, const DataFlowTypedControl &control = {});
bool TryRenderDataFlowTyped(const DataFlowTypedModel &, bool python, DecompResult &result,
                            DecompileOutputStatus &status,
                            const DataFlowTypedControl &control = {});
// Shadow memory helper ABI: loadN(version, address, addressBits) and
// storeN(before, after, address, value, addressBits). Helpers must reject unknown
// address width and complete-byte-span overflow before observing/applying memory.

// The existing lightweight XCHG producer is separate from DataFlow's raw path.
// This shadow seam invokes that actual producer and captures its direct hook.
bool TryCaptureLightweightExchange(const Instruction &, const DecompileTarget &,
    DataFlowTypedResult &, DecompileOutputStatus &, const DataFlowTypedControl & = {});
bool TryCaptureLightweightProducers(const ControlFlowGraph&, const DecompileTarget&,
    DataFlowTypedResult&, DecompileOutputStatus&, const DataFlowTypedControl& = {},
    const std::function<std::string(uint64_t)>& nameFor = {});

enum class DataFlowEvaluationStatus : uint8_t { Ready, Unknown, Trap, Refused };
struct DataFlowEvaluatedCall {
    DataFlowCallTargetKind kind = DataFlowCallTargetKind::Unknown;
    uint64_t target = 0;
    std::vector<uint64_t> arguments;
    bool noReturn = false;
};
// Read already captured snapshots. These APIs never invoke a target or rerun a
// producer load; the caller owns each observed snapshot's lifetime/path.
DataFlowEvaluationStatus EvaluateDataFlowCall(const DataFlowTypedModel&, size_t operation,
    const std::function<std::optional<uint64_t>(DataFlowSnapshotId)>& snapshots,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    DataFlowEvaluatedCall&, const DataFlowTypedControl& = {});
DataFlowEvaluationStatus EvaluateDataFlowPredicate(const DataFlowTypedModel&, size_t operation,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    bool& result, const DataFlowTypedControl& = {});
struct DataFlowEvaluatedEffect {
    DataFlowTypedEffect::Kind kind = DataFlowTypedEffect::Kind::Register;
    DecompileIRValueId output = 0;
    uint64_t address = 0, value = 0;
    uint16_t widthBits = 0;
};
struct DataFlowTypedEvaluation {
    std::array<DataFlowEvaluatedEffect, 2> effects;
    uint8_t count = 0;
};
// Consumer oracle reads captured producer values, including an eager CMOV
// source observation, separately from the old full destination storage.
DataFlowEvaluationStatus EvaluateDataFlowConsumer(const DataFlowTypedModel&, size_t operation,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)>& registers,
    DataFlowTypedEvaluation&, const DataFlowTypedControl& = {});
// Shadow oracle only. Reads are explicit versioned observations; the caller
// applies returned effects. Unknown/trap/refusal never publishes partial writes.
DataFlowEvaluationStatus EvaluateDataFlowTypedEffects(
    const DataFlowTypedModel &, size_t operation,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)> &registerInput,
    const std::function<std::optional<uint64_t>(DecompileIRValueId, uint64_t, uint16_t)> &memoryInput,
    DataFlowTypedEvaluation &result, const DataFlowTypedControl &control = {});

size_t EstimateDataFlowTypedRetainedBytes(const DataFlowTypedModel&) noexcept;

namespace detail {
// Reusable bounded validation for immutable control consumers; throws the same
// typed refusal as the producer/writers before any external callback is used.
size_t ValidateDataFlowTypedModel(const DataFlowTypedModel&, const DataFlowTypedControl&, size_t* work = nullptr);
struct DataFlowOperationOutput {
    DecompResult output;
    std::vector<size_t> lineOperations;
    std::vector<DataFlowExpressionId> materializedExpressions;
    std::vector<uint8_t> materializedFlags;
    // Captured, pure same-block comparisons; empty entries retain the sampled
    // predicate temporary. These fragments own value IDs before any formatting.
    std::vector<DecompileOutputFragment> predicateExpressions;
};
struct DataFlowRenderOptions {
    // Generated storage is declared by the enclosing structured writer; this
    // changes syntax only and never changes expression/value identity.
    bool hoistDeclarations=false;
    bool foldTemps=false;
    bool conditionGloss=false;
    bool forwardValues=false;
    const std::vector<std::string>* valueNames=nullptr;
};
// Ownership is captured while each typed producer emits. Control writers may
// reindent these rows, but never parse their text to recover semantics.
bool TryRenderDataFlowOperations(const DataFlowTypedModel&, bool python,
    DataFlowOperationOutput&, DecompileOutputStatus&, const DataFlowTypedControl&,
    const DataFlowRenderOptions* = nullptr);
inline bool DataFlowFlatMemorySegment(const TypedOperand &operand, Arch architecture) {
    // Only the established x64 DS/SS flat-base contract is admitted here.
    // FS/GS and explicit x86 segments require an unavailable segment-base input.
    return operand.segmentRegister.empty() || (architecture == Arch::X64 &&
        (operand.segmentRegister == "ds" || operand.segmentRegister == "ss"));
}
std::string LiftStatementWithExchangeProducer(const Instruction &, const std::function<void()> &);
struct LightweightProducerHooks {
    std::function<void(uint64_t, bool, const std::string&)> call;
    std::function<void(DataFlowPredicateConsumer::Kind, const std::string&, const FlagState&)> consumer;
};
std::string LiftStatementWithProducers(const Instruction&, FlagState&,
    const std::function<std::string(uint64_t)>&, const LightweightProducerHooks&);
std::shared_ptr<const DecompileIRFunction> PrepareDataFlowTypedIR(const ControlFlowGraph&,
    const DecompileTarget&, const DataFlowTypedControl&, const std::function<bool()>&,
    std::shared_ptr<const DecompileIRFunction> prepared = {});
// Internal reuse seam: prepared IR must have been normalized from this exact
// graph and target in the same invocation. Source budgets still run before reuse.
bool TryAnalyzeDataFlowTypedPrepared(const ControlFlowGraph&, const DecompileTarget&,
    std::shared_ptr<const DecompileIRFunction>, DataFlowTypedResult&, DecompileOutputStatus&,
    const DataFlowTypedControl&, const std::function<std::string(uint64_t)>&,
    const std::function<std::string(uint64_t)>&, bool, const FunctionPrototype*,
    const std::function<std::string(uint64_t,uint16_t)>& = {},
    const DecompileCallResolver& = {}, bool splitValueLifetimes = false);

struct DataFlowTypedRefusal {
    DecompileOutputStatus status;
};
class DataFlowTypedBuilder {
  public:
    DataFlowTypedModel model;
    explicit DataFlowTypedBuilder(std::shared_ptr<const DecompileIRFunction>,
                                  const DataFlowTypedControl &);
    void charge(size_t count = 1);
    void begin(size_t block, size_t instruction);
    void pending(DataFlowPendingKind);
    DataFlowExpressionId constant(uint64_t, uint16_t);
    DataFlowExpressionId address(uint64_t, const std::string &, bool literal);
    DataFlowExpressionId symbol(const std::string &);
    DataFlowExpressionId read(const RegisterSlice &);
    DataFlowExpressionId operand(size_t);
    DataFlowMemoryPlace operandMemory(size_t, bool reads, bool writes);
    DataFlowExpressionId operation(IntermediateOpcode, DataFlowExpressionId, DataFlowExpressionId,
                                   uint16_t);
    void assign(const RegisterSlice &, DataFlowExpressionId);
    DataFlowMemoryPlace memory(size_t operand, DataFlowExpressionId address, uint16_t widthBits,
                               uint16_t addressBits, bool reads, bool writes,
                               DataFlowStackCoordinate stack = {});
    DataFlowExpressionId load(const DataFlowMemoryPlace &);
    void store(const DataFlowMemoryPlace &, DataFlowExpressionId);
    void pair(DataFlowPairKind, DataFlowExpressionId low, DataFlowExpressionId high,
              DataFlowExpressionId source, uint16_t widthBits);
    void exchange(const RegisterSlice &, DataFlowExpressionId,
                  const RegisterSlice &, DataFlowExpressionId);
    void exchange(const RegisterSlice &, DataFlowExpressionId,
                  const DataFlowMemoryPlace &, DataFlowExpressionId);
    void exchangeOperands();
    void memoryDisplay(size_t operand, const std::string &, bool typedName);
    DataFlowSnapshotId snapshot(DataFlowSnapshotUse);
    DataFlowSnapshotId registerArgument(const RegisterSlice &, uint16_t, const std::string& role = {});
    void call(DataFlowCallEvent);
    void callResultRetained(size_t, bool);
    void flagsBefore(const FlagState&);
    void flagsAfter(FlagState&, DataFlowExpressionId left, DataFlowExpressionId right,
                    DataFlowExpressionId result);
    void consume(DataFlowPredicateConsumer::Kind, const std::string&, const FlagState&,
                 const RegisterSlice& destination = {}, DataFlowExpressionId selected = 0,
                 const DataFlowMemoryPlace& memory = {});
    void retained(size_t index);
    size_t current() const { return current_; }
    void finish();

  private:
    const DataFlowTypedControl &control_;
    size_t work_ = 0, current_ = static_cast<size_t>(-1), bytes_ = 0;
    const DecompileIROperation *machine_ = nullptr;
    bool multi_ = false;
    std::array<DataFlowExpressionId, 64> loads_{};
    DataFlowExpressionId append(DataFlowTypedExpression);
    void retain(size_t bytes);
    const DecompileIRRegisterBinding *binding(const RegisterSlice &, bool write) const;
};
} // namespace detail
} // namespace ds
