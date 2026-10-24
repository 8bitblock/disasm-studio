#pragma once

#include "Decompiler.h"
#include <optional>
#include <array>

namespace ds {

// A bounded, expression-text-free presentation of supported machine semantics.
// Both emitters consume this structure; neither reads the other language's text.
struct DecompilePresentationOperand {
    std::string storage;
    uint64_t constant = 0;
    uint16_t widthBits = 0;
    bool immediate = false;
    DecompileIRValueId value = 0;
    // Exact decoder slice within the full-storage IR value.
    uint16_t offsetBits = 0;
    // A proved Mid join reads its own fresh temporary. Architectural storage
    // and exact IR identity stay separate from this generated spelling.
    std::string mergeName;
    // Synthetic edge-copy storage has its own output identity, never a
    // guessed machine IR value or an identity inferred from its spelling.
    uint32_t temporary = 0;
};

struct DecompilePresentationAddress {
    DecompilePresentationOperand base, index;
    uint64_t displacement = 0; // modulo addressWidthBits, never signed arithmetic
    uint16_t addressWidthBits = 0;
    uint8_t scale = 1;
};

enum class DecompilePresentationRelation : uint8_t {
    Equal, NotEqual, Below, BelowEqual, Above, AboveEqual,
    Less, LessEqual, Greater, GreaterEqual
};

struct DecompilePresentationPredicate {
    DecompilePresentationOperand left, right;
    uint16_t widthBits = 0;
    DecompilePresentationRelation relation = DecompilePresentationRelation::Equal;
    bool test = false;
    DecompileIRValueId flags = 0;
    SourceOrigin origin;
};

// Exactly two pure local comparisons with observed short-circuit order.
// The branch origins are separate from the comparison/flag producer origins.
struct DecompilePresentationCompoundCondition {
    DecompilePresentationPredicate first, second;
    SourceOrigin firstBranch, secondBranch;
    bool conjunction = false;
    bool invertSecond = false;
};

struct DecompilePresentationExpression {
    IntermediateOpcode opcode = IntermediateOpcode::Copy;
    DecompilePresentationOperand left, right;
    uint16_t widthBits = 0;
    std::optional<DecompilePresentationAddress> address;
    // Select: left is the true source, right the incoming destination. Both
    // arms have the instruction's width before any full-storage publication.
    std::optional<DecompilePresentationPredicate> predicate;
};

struct DecompilePresentationStatement {
    enum class Kind : uint8_t { Assign, If, Return, Loop } kind = Kind::Assign;
    std::string destination;
    DecompileIRValueId destinationValue = 0;
    // Nonzero only for an explicitly proved Mid decision's exact flag version.
    DecompileIRValueId conditionFlags = 0;
    DecompilePresentationExpression expression;
    // A partial write inserts expression.widthBits at destinationOffsetBits
    // into this exact prior full-storage value. Empty for a full/zeroing write.
    DecompilePresentationOperand preservedStorage;
    uint16_t destinationOffsetBits = 0;
    DecompilePresentationRelation relation = DecompilePresentationRelation::Equal;
    bool test = false;
    SourceOrigin origin;
    std::vector<SourceOrigin> origins;
    std::vector<DecompilePresentationStatement> whenTrue, whenFalse;
    // Loop's whenTrue is its one repeated body. Copies execute only on the
    // proved backedge, after any post-test, and never on the exit edge.
    bool postTest = false, continueWhenTrue = true;
    std::vector<DecompilePresentationStatement> backedge;
    std::optional<DecompilePresentationCompoundCondition> compound;
    uint32_t destinationTemporary = 0;
};

struct DecompilePresentationParameter {
    std::string name, type, storage;
    // The prototype proves these low input bits, not the upper register bits.
    uint16_t widthBits = 0;
    uint16_t ordinal = 0;
    // Exact external entry value; zero means the formal is unused by the IR.
    DecompileIRValueId value = 0;
};

struct DecompilePresentationMergeInput {
    size_t predecessor = 0;
    DecompilePresentationOperand value;
};
struct DecompilePresentationMerge {
    size_t block = 0;
    DecompileIRValueId value = 0;
    std::string storage, name;
    // Present only for cyclic merges: all edge inputs are captured before any
    // header Phi is overwritten, including mutually dependent carried values.
    std::string temporary;
    uint16_t knownBits = 0;
    std::array<DecompilePresentationMergeInput, 2> inputs;
    uint32_t temporaryId = 0;
};

// Prepared acyclic region proof, indexed in the immutable normalized CFG.
// Incoming edges remain actual block IDs, never source-address guesses.
struct DecompilePresentationRegion {
    size_t branch=0, join=0;
    std::array<size_t,2> predecessors{};
    uint8_t depth=0;
};

struct DecompilePresentationLoop {
    size_t preheader=0, header=0, latch=0, exit=0, condition=0;
    bool postTest=false;
    std::vector<size_t> blocks;
};

struct DecompilePresentationShortCircuit {
    size_t first=0, second=0, shared=0, alternate=0, join=0;
    std::array<size_t,2> armPredecessors{}; // shared, alternate
};

struct DecompilePresentation {
    std::string name, returnType;
    SourceOrigin origin;
    uint16_t storageWidth = 0, returnWidth = 0;
    bool signedReturn = false, voidReturn = false;
    std::vector<DecompilePresentationParameter> parameters;
    std::vector<std::string> registers;
    std::vector<DecompilePresentationMerge> merges;
    std::vector<DecompilePresentationRegion> regions;
    std::optional<DecompilePresentationLoop> loop;
    std::optional<DecompilePresentationShortCircuit> shortCircuit;
    std::vector<DecompilePresentationStatement> statements;
};

// Value identities are semantic; names are a small immutable display overlay.
// Index zero is invalid in both maps. Unresolved merges keep architectural
// storage spellings and cannot acquire an analyst alias.
struct DecompilePresentationBindings {
    std::shared_ptr<const std::vector<uint32_t>> valueGroups;
    std::vector<std::string> aliases;
};

// Rendering has one immutable semantic model: the fields above are shared
// with the proved builder. General legacy producers are not migrated yet.
enum class DecompileOutputStatus : uint8_t {
    Ready, Cancelled, ModelLimit, OutputLimit, InvalidBinding, AllocationFailure, Failed
};
struct DecompileOutputLimits {
    size_t modelBytes = 64 * 1024 * 1024;
    size_t textBytes = 16 * 1024 * 1024;
    size_t tokens = 1024 * 1024;
    size_t originEntries = 4 * 1024 * 1024;
    size_t work = 16 * 1024 * 1024;
    size_t retainedBytes = 256 * 1024 * 1024;
    size_t statements = 65536;
    size_t depth = 64;
};
struct DecompileOutputControl {
    DecompileOutputLimits limits;
    std::function<bool()> cancelled;
};

// Prepares the whole output before assigning result. All refusal paths,
// including allocation failure, leave the caller's old result untouched.
bool TryRenderDecompilePresentation(const DecompilePresentation& program, bool python,
    const DecompilePresentationBindings* bindings, const DecompileIRFunction* ir,
    DecompResult& result, DecompileOutputStatus& status,
    const DecompileOutputControl& control = {}) noexcept;
DecompResult RenderDecompilePresentation(const DecompilePresentation& program, bool python,
    const DecompilePresentationBindings* bindings = nullptr,
    const DecompileIRFunction* ir = nullptr,
    const DecompileOutputControl& control = {});
size_t EstimateDecompilePresentationBytes(const DecompilePresentation& program) noexcept;

} // namespace ds
