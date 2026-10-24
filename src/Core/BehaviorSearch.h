#pragma once
// Worker-only, bounded query -> string evidence -> decoded operations. Names in
// a query are context, never proof that a stored value has that domain meaning.
#include "FunctionAnalyzer.h"
#include "XrefIndex.h"
#include <atomic>
#include <memory>

namespace ds {
class BinaryFile;
struct BehaviorSearchString {
    uint64_t va = 0;
    std::string text;
};
enum class BehaviorSearchAction : uint8_t { Add, Subtract, Write, Check };
enum class BehaviorSearchEvidenceKind : uint8_t { TextPath, NamedRegistryWrite };
const char* BehaviorSearchActionName(BehaviorSearchAction action);
// Case, whitespace and identifier separators are ignored: "extra life" finds
// "ExtraLife" and "extra_life" without an application-specific alias table.
std::string NormalizeBehaviorSearchText(const std::string& text);
bool BehaviorSearchTextMatches(const std::string& query, const std::string& text);
struct BehaviorSearchStep {
    uint64_t va = 0;
    std::string label;
};
struct BehaviorSearchCandidate {
    uint64_t instructionVA = 0;
    bool instructionVAValid = false;
    uint64_t functionVA = 0;
    bool functionVAValid = false;
    uint64_t stringVA = 0;
    uint64_t stringRefVA = 0;
    BehaviorSearchAction action = BehaviorSearchAction::Write;
    BehaviorSearchEvidenceKind evidenceKind = BehaviorSearchEvidenceKind::TextPath;
    std::string apiName;
    uint16_t widthBits = 0;
    int rank = 0;
    std::string matchedText;
    std::string instruction;
    std::string explanation;
    std::string targetExpression;
    std::string valueExpression;
    // A small machine-faithful explanation, not recovered original source.
    // Explicit memory width/address and unproved context remain visible.
    std::string pythonPreview;
    std::vector<BehaviorSearchStep> path;
};
const char* BehaviorSearchCandidateName(const BehaviorSearchCandidate& candidate);
struct BehaviorSearchLimits {
    size_t maxInputStrings = 250000;
    size_t maxInputFunctions = 100000;
    size_t maxMatchedStrings = 32;
    size_t maxReferences = 128;
    size_t maxInstructions = 65536;
    size_t maxOriginInstructions = 4096;
    size_t maxPathInstructions = 768;
    size_t maxCandidates = 128;
};
struct BehaviorSearchRequest {
    uint64_t requestId = 0;
    std::string query;
    std::vector<BehaviorSearchString> strings;
    std::vector<DiscoveredFunction> functions;
    std::shared_ptr<const XrefIndex> xrefs;
    std::shared_ptr<std::atomic<bool>> cancellation;
    BehaviorSearchLimits limits;
};
struct BehaviorSearchResult {
    std::string query;
    bool complete = false;
    bool cancelled = false;
    size_t matchedStrings = 0;
    size_t verifiedReferences = 0;
    size_t decodedInstructions = 0;
    std::string status;
    std::vector<std::string> limitations;
    std::vector<BehaviorSearchCandidate> candidates;
};
BehaviorSearchResult BuildBehaviorSearch(const BinaryFile& bin, IDisassembler& decoder,
    Arch arch, const BehaviorSearchRequest& request,
    const std::function<bool()>& cancelled = {});
} // namespace ds
