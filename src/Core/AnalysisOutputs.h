#pragma once
#include "AnalysisRequests.h"
#include "XrefIndex.h"
#include "AlgoScan.h"
#include "Synthesis.h"
#include "PathExplore.h"
#include "ValueOrigin.h"
#include "StringActionTrace.h"
#include "BehaviorEvidence.h"
#include "BehaviorSearch.h"
#include "GameKnowledge.h"
#include "CrackmeTriage.h"
#include <variant>

namespace ds {
struct StringsAnalysisOutput { static constexpr uint32_t kind = K_Strings;
    std::vector<StrResult> strings; bool stringsTruncated = false; };
struct FunctionsAnalysisOutput { static constexpr uint32_t kind = K_Funcs;
    std::vector<FuncResult> functions; std::string summary;
    std::shared_ptr<const CodeDataMap> codeData; };
struct ListingAnalysisOutput { static constexpr uint32_t kind = K_Listing;
    std::vector<ListRowR> listRows;
    uint64_t listingCodeBytes = 0, listingCodePages = 0;
    bool initial = false; };
struct ListingPrefixAnalysisOutput { static constexpr uint32_t kind = K_ListingPrefix;
    std::vector<ListingPrefixCheckpoint> listingPrefixCheckpoints;
    bool listingPrefixValid = false;
    uint64_t listingPrefixTarget = 0; };
struct XrefAnalysisOutput { static constexpr uint32_t kind = K_Xref;
    std::shared_ptr<const XrefIndex> xref;
    std::shared_ptr<const CodeDataMap> codeData;
    uint64_t xrefImageRevision = 0, xrefDecoderSignature = 0, xrefOverrideDigest = 0; };
struct IntentAnalysisOutput { static constexpr uint32_t kind = K_Intent;
    std::vector<AlgoMatch> algos; };
struct TriageAnalysisOutput { static constexpr uint32_t kind = K_CrackmeTriage;
    CrackmeTriageReport crackmeTriage; };
struct CallGraphAnalysisOutput { static constexpr uint32_t kind = K_CallGraph;
    std::vector<CallEdgeR> callEdges; };
struct SynthesisAnalysisOutput { static constexpr uint32_t kind = K_Synthesis;
    SynthResult synth; };
struct PathAnalysisOutput { static constexpr uint32_t kind = K_PathExplore;
    PathTree pathTree; };
struct DecompileAnalysisOutput { static constexpr uint32_t kind = K_Decompile;
    DecompResult decomp;
    uint64_t decompVA = 0, decompContext = 0;
    DecompileRepresentationLevel decompRepresentation = DecompileRepresentationLevel::High; };
struct ValueOriginAnalysisOutput { static constexpr uint32_t kind = K_ValueOrigin;
    std::shared_ptr<const ValueOriginResult> valueOrigin; };
struct StringActionAnalysisOutput { static constexpr uint32_t kind = K_StringActionTrace;
    std::shared_ptr<const StringActionTraceResult> stringActionTrace; };
struct BehaviorAnalysisOutput { static constexpr uint32_t kind = K_Behavior;
    std::shared_ptr<const BehaviorReport> behavior; };
struct GameKnowledgeAnalysisOutput { static constexpr uint32_t kind = K_GameKnowledge;
    std::shared_ptr<const GameKnowledgeReport> gameKnowledge; };
struct BehaviorSearchAnalysisOutput { static constexpr uint32_t kind = K_BehaviorSearch;
    std::shared_ptr<const BehaviorSearchResult> behaviorSearch; };
struct AnalysisFailure { static constexpr uint32_t kind = 0;
    std::string failure; };

// Exactly one completed pass or one terminal failure. Values belong exclusively
// to this delivery; shared children are immutable. Cache/dependency owners cannot
// be drained by a consumer moving its delivery into the view model.
using AnalysisPayload = std::variant<std::monostate, AnalysisFailure,
    StringsAnalysisOutput, FunctionsAnalysisOutput, ListingAnalysisOutput,
    ListingPrefixAnalysisOutput, XrefAnalysisOutput, IntentAnalysisOutput,
    TriageAnalysisOutput, CallGraphAnalysisOutput, SynthesisAnalysisOutput,
    PathAnalysisOutput, DecompileAnalysisOutput, ValueOriginAnalysisOutput,
    StringActionAnalysisOutput, BehaviorAnalysisOutput,
    GameKnowledgeAnalysisOutput, BehaviorSearchAnalysisOutput>;
struct AnalysisResult {
    uint64_t epoch = 0, decoderSignature = 0, overrideDigest = 0;
    uint32_t kinds = 0; // explicitly published request contract
    uint64_t moduleBase = 0, imageRevision = 0;
    uint64_t regionLo = 0, regionHi = 0;
    bool regionValid = false;
    uint64_t listingRevision = 0, listingTopologyGeneration = 0;
    uint64_t requestId = 0; // explicit trace request, including failures
    AnalysisPayload payload;
    template<class T> bool has() const { return std::holds_alternative<T>(payload); }
    template<class T> const T& as() const { return std::get<T>(payload); }
    template<class T> T& as() { return std::get<T>(payload); }
    template<class T> T& set(T value = {}) { return payload.emplace<T>(std::move(value)); }
    uint32_t pass() const {
        return std::visit([](const auto& value) -> uint32_t {
            using T = std::decay_t<decltype(value)>;
            if constexpr (std::is_same_v<T, std::monostate>) return 0;
            else return T::kind;
        }, payload);
    }
    std::shared_ptr<const CodeDataMap> classification() const {
        if (has<FunctionsAnalysisOutput>()) return as<FunctionsAnalysisOutput>().codeData;
        if (has<XrefAnalysisOutput>()) return as<XrefAnalysisOutput>().codeData;
        return {};
    }
};
size_t EstimateAnalysisResultBytes(const AnalysisResult& result);
size_t EstimateAnalysisOutputBytes(const StringsAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const FunctionsAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const ListingAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const ListingPrefixAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const XrefAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const IntentAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const TriageAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const CallGraphAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const SynthesisAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const PathAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const DecompileAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const ValueOriginAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const StringActionAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const BehaviorAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const GameKnowledgeAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const BehaviorSearchAnalysisOutput& output);
size_t EstimateAnalysisOutputBytes(const AnalysisFailure& output);
} // namespace ds
