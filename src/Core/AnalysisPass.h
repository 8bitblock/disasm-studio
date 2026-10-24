#pragma once
#include <cstdint>

namespace ds {

enum class AnalysisPhase : uint32_t {
    Idle = 0, Strings, Functions, Listing, ListingPrefix, Xref, CrackmeTriage
};

enum BulkKind : uint32_t {
    K_Funcs = 1, K_Strings = 2, K_Listing = 4, K_Xref = 8, K_Intent = 16, K_CallGraph = 32,
    K_Synthesis = 64, K_PathExplore = 128, K_Decompile = 256, K_ListingPrefix = 512,
    K_CrackmeTriage = 1024, K_ValueOrigin = 2048, K_StringActionTrace = 4096,
    K_Behavior = 8192, K_GameKnowledge = 16384, K_BehaviorSearch = 32768
};

enum class AnalysisInputDomain : uint32_t {
    Image = 1, Decoder = 2, AnalystAuthority = 4, NameGuesses = 8,
    ListingPresentation = 16, FunctionPresentation = 32, ExplicitTrace = 64
};

constexpr uint32_t AnalysisDomain(AnalysisInputDomain domain) {
    return static_cast<uint32_t>(domain);
}

struct AnalysisPassDescriptor {
    uint32_t kind;
    uint32_t prerequisites; // computation dependencies, reusable without UI publication
    uint32_t publishedPrerequisites; // dependencies explicitly included in this request's UI contract
    uint32_t inputDomains;
};

inline constexpr uint32_t kImageInputs = AnalysisDomain(AnalysisInputDomain::Image);
inline constexpr uint32_t kMachineInputs = kImageInputs | AnalysisDomain(AnalysisInputDomain::Decoder);
inline constexpr uint32_t kAuthorityInputs = kMachineInputs | AnalysisDomain(AnalysisInputDomain::AnalystAuthority);
inline constexpr uint32_t kNamedInputs = kAuthorityInputs | AnalysisDomain(AnalysisInputDomain::NameGuesses);
inline constexpr uint32_t kFunctionWork = K_Decompile | K_Synthesis | K_PathExplore;
inline constexpr uint32_t kTargetedAnalysisWork = kFunctionWork | K_ListingPrefix |
    K_ValueOrigin | K_StringActionTrace | K_Behavior | K_BehaviorSearch;

// Optional caller-supplied listing/string/classification and intent/xref facts
// are hashed by their consumers; they are not automatic whole-image rescans.
inline constexpr AnalysisPassDescriptor kAnalysisPasses[] = {
    {K_Strings, 0, 0, kImageInputs},
    {K_Funcs, K_Strings, 0, kNamedInputs},
    {K_Listing, 0, 0, kAuthorityInputs | AnalysisDomain(AnalysisInputDomain::ListingPresentation)},
    {K_ListingPrefix, 0, 0, kMachineInputs},
    {K_CallGraph, K_Funcs, 0, kNamedInputs},
    {K_Xref, K_Funcs, 0, kNamedInputs},
    {K_Intent, 0, 0, kNamedInputs},
    {K_CrackmeTriage, K_Strings | K_Funcs | K_Xref | K_CallGraph | K_Intent,
                    K_Strings | K_Funcs | K_Xref | K_CallGraph | K_Intent, kNamedInputs},
    {K_Decompile, 0, 0, kAuthorityInputs | AnalysisDomain(AnalysisInputDomain::FunctionPresentation)},
    {K_Synthesis, 0, 0, kAuthorityInputs},
    {K_PathExplore, 0, 0, kAuthorityInputs},
    {K_ValueOrigin, 0, 0, kMachineInputs | AnalysisDomain(AnalysisInputDomain::ExplicitTrace)},
    {K_StringActionTrace, 0, 0, kMachineInputs | AnalysisDomain(AnalysisInputDomain::ExplicitTrace)},
    {K_Behavior, 0, 0, kMachineInputs | AnalysisDomain(AnalysisInputDomain::ExplicitTrace)},
    {K_GameKnowledge, K_Funcs, 0, kNamedInputs},
    {K_BehaviorSearch, 0, 0, kMachineInputs | AnalysisDomain(AnalysisInputDomain::ExplicitTrace)},
};

constexpr uint32_t AnalysisDependencies(uint32_t kinds, bool publishedOnly = false) {
    uint32_t closure = kinds;
    for (;;) {
        const uint32_t previous = closure;
        for (const auto& pass : kAnalysisPasses)
            if (closure & pass.kind)
                closure |= publishedOnly ? pass.publishedPrerequisites : pass.prerequisites;
        if (previous == closure) return closure;
    }
}

constexpr bool AnalysisUsesInput(uint32_t kind, AnalysisInputDomain domain) {
    for (const auto& pass : kAnalysisPasses)
        if ((pass.kind & kind) && (pass.inputDomains & AnalysisDomain(domain))) return true;
    return false;
}

} // namespace ds
