#pragma once
// Decoder-derived behavior evidence. Names describe candidates, never recovered
// source identifiers. Runtime element identities are intentionally not stored here.
#include "FunctionAnalyzer.h"
#include "XrefIndex.h"
#include <atomic>
#include <functional>
#include <memory>

namespace ds {
enum class BehaviorOperationKind : uint8_t { Read, Set, Adjust, Increment, Decrement };
const char* BehaviorOperationName(BehaviorOperationKind kind);
// Cheap text-only gate for the optional load-time local evidence pass.
bool BehaviorEntityText(const std::string& text);

struct BehaviorAffineTerm {
    std::string value; // canonical incoming value or exact field-load expression
    int64_t scale = 1;
    bool operator==(const BehaviorAffineTerm&) const = default;
};
struct BehaviorFieldIdentity {
    // Function-scoped until an exact direct-call argument binding proves aliasing.
    uint64_t rootFunctionVA = 0;
    std::string root;
    int64_t displacement = 0;
    uint16_t widthBits = 0;
    std::vector<BehaviorAffineTerm> indices;
    bool global = false;
    bool valid = false;
    bool operator==(const BehaviorFieldIdentity&) const = default;
};
std::string BehaviorFieldText(const BehaviorFieldIdentity& field);
struct BehaviorEvidenceStep { uint64_t va = 0, functionVA = 0; std::string label; };
struct BehaviorOperation {
    uint64_t functionVA = 0, instructionVA = 0;
    BehaviorFieldIdentity field;
    BehaviorOperationKind kind = BehaviorOperationKind::Read;
    bool exact = false, constantDeltaValid = false;
    int64_t constantDelta = 0;
    std::string instruction, evidence;
};
struct BehaviorSubjectEvidence {
    BehaviorFieldIdentity field;
    std::string entity;
    uint64_t functionVA = 0, instructionVA = 0, stringVA = 0;
    bool stringVAValid = false, analystSupplied = false;
    std::string evidence;
    std::vector<BehaviorEvidenceStep> path;
    bool symbolSupplied = false;
};
struct FunctionNameCandidate {
    uint64_t functionVA = 0, instructionVA = 0;
    std::string suggestedName, entity, evidence;
    BehaviorOperationKind operation = BehaviorOperationKind::Read;
    BehaviorFieldIdentity field;
    float confidence = 0.0f;
    bool complete = false, exactOperation = false;
    std::vector<BehaviorEvidenceStep> path;
};
enum class BehaviorTraceSiteKind : uint8_t { Entry, Call, Return };
struct BehaviorTraceSite {
    uint64_t functionVA = 0, instructionVA = 0;
    BehaviorTraceSiteKind kind = BehaviorTraceSiteKind::Entry;
};
struct BehaviorReport {
    bool valid = false, complete = false, cancelled = false;
    std::string status;
    std::vector<std::string> limitations;
    std::vector<BehaviorOperation> operations;
    std::vector<BehaviorSubjectEvidence> subjects;
    std::vector<FunctionNameCandidate> candidates;
    std::vector<BehaviorTraceSite> traceSites;
};
struct BehaviorLimits {
    size_t maxFunctions = 48, maxInstructionsPerFunction = 4096;
    size_t maxTotalInstructions = 32768, maxOperations = 16384;
    size_t maxSubjects = 512, maxCandidates = 1024, maxDepth = 2;
    size_t maxDataFlowSteps = 32768;
};
struct BehaviorFunction { ControlFlowGraph graph; };
struct BehaviorAnalysisOptions {
    BehaviorLimits limits;
    std::function<std::string(uint64_t)> stringFor;
    // Exact pointer-table reader, checked against FILE backing by the adapter.
    std::function<bool(uint64_t, uint16_t, uint64_t&)> pointerFor;
    std::vector<BehaviorSubjectEvidence> namedFields;
    std::function<bool()> cancelled;
};
BehaviorReport AnalyzeBehaviorEvidence(const std::vector<BehaviorFunction>& functions,
    Arch arch, const BehaviorAnalysisOptions& options = {});

struct BehaviorTraceRequest {
    uint64_t requestId = 0;
    bool sessionBound = false; // live-derived labels/results never enter reusable FILE caches
    uint64_t functionVA = 0;
    bool functionVAValid = false;
    std::string entity; // search/selection only; never grants field meaning
    std::vector<DiscoveredFunction> functions;
    std::shared_ptr<const XrefIndex> xrefs;
    std::vector<BehaviorSubjectEvidence> namedFields;
    BehaviorLimits limits;
    std::shared_ptr<std::atomic<bool>> cancellation;
};
class BinaryFile;
// Worker-only, under the existing borrowed-image mutation barrier.
BehaviorReport BuildBehaviorEvidence(const BinaryFile& bin, IDisassembler& decoder,
    Arch arch, const BehaviorTraceRequest& request,
    const std::function<bool()>& cancelled = {});
} // namespace ds
