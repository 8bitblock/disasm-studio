// Per-field retention invariant: reserving an otherwise empty dynamic field
// must increase the estimate by at least the additional backing allocation.
// The independent field inventory is derived from the public output models;
// this does not reproduce the estimator's traversal or sum its own result.
#include <type_traits>
#include "Core/AnalysisRetainedSize.h"

static void CheckTriageRetainedAccounting() {
    constexpr size_t maximum = (std::numeric_limits<size_t>::max)();
    static_assert(detail::AddAnalysisRetainedBytes(0, 0) == 0);
    static_assert(detail::AddAnalysisRetainedBytes(maximum - 1, 1) == maximum);
    static_assert(detail::AddAnalysisRetainedBytes(maximum - 1, 2) == maximum);
    static_assert(detail::AddAnalysisRetainedBytes(maximum, maximum) == maximum);
    static_assert(detail::MultiplyAnalysisRetainedBytes(0, maximum) == 0);
    static_assert(detail::MultiplyAnalysisRetainedBytes(maximum, 0) == 0);
    static_assert(detail::MultiplyAnalysisRetainedBytes(maximum, 1) == maximum);
    static_assert(detail::MultiplyAnalysisRetainedBytes(maximum / 8, 8) == maximum - 7);
    static_assert(detail::MultiplyAnalysisRetainedBytes(maximum / 8 + 1, 8) == maximum);
    static_assert(detail::AddAnalysisRetainedBytes(sizeof(AnalysisResult),
        detail::MultiplyAnalysisRetainedBytes(maximum / 8 + 1, 8)) == maximum);

    size_t examined = 0;
    auto retained = [&](const char* name, auto select) {
        TriageAnalysisOutput out;
        auto& field = select(out);
        using Storage = std::remove_reference_t<decltype(field)>;
        using Element = typename Storage::value_type;
        const size_t oldCapacity = field.capacity();
        const size_t before = EstimateAnalysisOutputBytes(out);
        field.reserve(1024);
        const size_t extra = (field.capacity() - oldCapacity) * sizeof(Element);
        const size_t after = EstimateAnalysisOutputBytes(out);
        if (after < before || after - before < extra) {
            std::printf("FAIL: retained allocation not charged: %s (growth %zu, expected >= %zu)\n",
                        name, after >= before ? after-before : 0, extra);
            ++g_fail;
        }
        CHECK(field.empty(), "capacity-only probe retains no logical elements");
        ++examined;
    };
    retained("crackmeTriage.endpoints", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.endpoints;
    });
    retained("crackmeTriage.endpoints[].display", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].display;
    });
    retained("crackmeTriage.endpoints[].host", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].host;
    });
    retained("crackmeTriage.endpoints[].scheme", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].scheme;
    });
    retained("crackmeTriage.endpoints[].paths", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].paths;
    });
    retained("crackmeTriage.endpoints[].paths[]", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); out.crackmeTriage.endpoints[0].paths.resize(1); return out.crackmeTriage.endpoints[0].paths[0];
    });
    retained("crackmeTriage.endpoints[].sources", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].sources;
    });
    retained("crackmeTriage.endpoints[].sources[].literal", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); out.crackmeTriage.endpoints[0].sources.resize(1); return out.crackmeTriage.endpoints[0].sources[0].literal;
    });
    retained("crackmeTriage.endpoints[].correlationIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].correlationIndices;
    });
    retained("crackmeTriage.endpoints[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].confidenceLabel;
    });
    retained("crackmeTriage.endpoints[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.endpoints.resize(1); return out.crackmeTriage.endpoints[0].honestyLabel;
    });
    retained("crackmeTriage.routes", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.routes;
    });
    retained("crackmeTriage.routes[].path", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.routes.resize(1); return out.crackmeTriage.routes[0].path;
    });
    retained("crackmeTriage.routes[].sources", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.routes.resize(1); return out.crackmeTriage.routes[0].sources;
    });
    retained("crackmeTriage.routes[].sources[].literal", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.routes.resize(1); out.crackmeTriage.routes[0].sources.resize(1); return out.crackmeTriage.routes[0].sources[0].literal;
    });
    retained("crackmeTriage.artifacts", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.artifacts;
    });
    retained("crackmeTriage.artifacts[].value", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); return out.crackmeTriage.artifacts[0].value;
    });
    retained("crackmeTriage.artifacts[].sources", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); return out.crackmeTriage.artifacts[0].sources;
    });
    retained("crackmeTriage.artifacts[].sources[].literal", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); out.crackmeTriage.artifacts[0].sources.resize(1); return out.crackmeTriage.artifacts[0].sources[0].literal;
    });
    retained("crackmeTriage.artifacts[].functionAddresses", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); return out.crackmeTriage.artifacts[0].functionAddresses;
    });
    retained("crackmeTriage.artifacts[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); return out.crackmeTriage.artifacts[0].confidenceLabel;
    });
    retained("crackmeTriage.artifacts[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.artifacts.resize(1); return out.crackmeTriage.artifacts[0].honestyLabel;
    });
    retained("crackmeTriage.apis", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.apis;
    });
    retained("crackmeTriage.apis[].dll", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.apis.resize(1); return out.crackmeTriage.apis[0].dll;
    });
    retained("crackmeTriage.apis[].importName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.apis.resize(1); return out.crackmeTriage.apis[0].importName;
    });
    retained("crackmeTriage.apis[].canonicalName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.apis.resize(1); return out.crackmeTriage.apis[0].canonicalName;
    });
    retained("crackmeTriage.apis[].callsites", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.apis.resize(1); return out.crackmeTriage.apis[0].callsites;
    });
    retained("crackmeTriage.correlations", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.correlations;
    });
    retained("crackmeTriage.correlations[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.correlations.resize(1); return out.crackmeTriage.correlations[0].functionName;
    });
    retained("crackmeTriage.correlations[].endpointFunctionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.correlations.resize(1); return out.crackmeTriage.correlations[0].endpointFunctionName;
    });
    retained("crackmeTriage.correlations[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.correlations.resize(1); return out.crackmeTriage.correlations[0].confidenceLabel;
    });
    retained("crackmeTriage.correlations[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.correlations.resize(1); return out.crackmeTriage.correlations[0].honestyLabel;
    });
    retained("crackmeTriage.returnFlows", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.returnFlows;
    });
    retained("crackmeTriage.returnFlows[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].functionName;
    });
    retained("crackmeTriage.returnFlows[].useInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].useInstruction;
    });
    retained("crackmeTriage.returnFlows[].useSummary", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].useSummary;
    });
    retained("crackmeTriage.returnFlows[].decisionInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].decisionInstruction;
    });
    retained("crackmeTriage.returnFlows[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].evidence;
    });
    retained("crackmeTriage.returnFlows[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].confidenceLabel;
    });
    retained("crackmeTriage.returnFlows[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].honestyLabel;
    });
    retained("crackmeTriage.returnFlows[].lineageIncompleteReason", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].lineageIncompleteReason;
    });
    retained("crackmeTriage.returnFlows[].decisions", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); return out.crackmeTriage.returnFlows[0].decisions;
    });
    retained("crackmeTriage.returnFlows[].decisions[].comparisonInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].comparisonInstruction;
    });
    retained("crackmeTriage.returnFlows[].decisions[].predicate", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].predicate;
    });
    retained("crackmeTriage.returnFlows[].decisions[].expectedValue", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].expectedValue;
    });
    retained("crackmeTriage.returnFlows[].decisions[].decisionInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].decisionInstruction;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); out.crackmeTriage.returnFlows[0].decisions[0].hops.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops[0].functionName;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops[].instruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); out.crackmeTriage.returnFlows[0].decisions[0].hops.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops[0].instruction;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops[].fromExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); out.crackmeTriage.returnFlows[0].decisions[0].hops.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops[0].fromExpression;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops[].toExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); out.crackmeTriage.returnFlows[0].decisions[0].hops.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops[0].toExpression;
    });
    retained("crackmeTriage.returnFlows[].decisions[].hops[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); out.crackmeTriage.returnFlows[0].decisions[0].hops.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].hops[0].evidence;
    });
    retained("crackmeTriage.returnFlows[].decisions[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.returnFlows.resize(1); out.crackmeTriage.returnFlows[0].decisions.resize(1); return out.crackmeTriage.returnFlows[0].decisions[0].evidence;
    });
    retained("crackmeTriage.replyDecisionFlows", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.replyDecisionFlows;
    });
    retained("crackmeTriage.replyDecisionFlows[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].functionName;
    });
    retained("crackmeTriage.replyDecisionFlows[].outputRole", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].outputRole;
    });
    retained("crackmeTriage.replyDecisionFlows[].outputExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].outputExpression;
    });
    retained("crackmeTriage.replyDecisionFlows[].comparisonInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].comparisonInstruction;
    });
    retained("crackmeTriage.replyDecisionFlows[].comparisonSummary", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].comparisonSummary;
    });
    retained("crackmeTriage.replyDecisionFlows[].expectedValue", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].expectedValue;
    });
    retained("crackmeTriage.replyDecisionFlows[].decisionInstruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].decisionInstruction;
    });
    retained("crackmeTriage.replyDecisionFlows[].takenPathSummary", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].takenPathSummary;
    });
    retained("crackmeTriage.replyDecisionFlows[].fallthroughPathSummary", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].fallthroughPathSummary;
    });
    retained("crackmeTriage.replyDecisionFlows[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].evidence;
    });
    retained("crackmeTriage.replyDecisionFlows[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].confidenceLabel;
    });
    retained("crackmeTriage.replyDecisionFlows[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.replyDecisionFlows.resize(1); return out.crackmeTriage.replyDecisionFlows[0].honestyLabel;
    });
    retained("crackmeTriage.trails", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.trails;
    });
    retained("crackmeTriage.trails[].artifactIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].artifactIndices;
    });
    retained("crackmeTriage.trails[].correlationIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].correlationIndices;
    });
    retained("crackmeTriage.trails[].returnFlowIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].returnFlowIndices;
    });
    retained("crackmeTriage.trails[].replyDecisionFlowIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].replyDecisionFlowIndices;
    });
    retained("crackmeTriage.trails[].stages[0].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].stages[0].confidenceLabel;
    });
    retained("crackmeTriage.trails[].stages[0].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].stages[0].honestyLabel;
    });
    retained("crackmeTriage.trails[].label", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].label;
    });
    retained("crackmeTriage.trails[].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].confidenceLabel;
    });
    retained("crackmeTriage.trails[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.trails.resize(1); return out.crackmeTriage.trails[0].honestyLabel;
    });
    retained("crackmeTriage.stages[0].confidenceLabel", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.stages[0].confidenceLabel;
    });
    retained("crackmeTriage.stages[0].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.stages[0].honestyLabel;
    });
    retained("crackmeTriage.authorization.stateOperations", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorization.stateOperations;
    });
    retained("crackmeTriage.authorization.stateOperations[].identity.canonicalScope", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].identity.canonicalScope;
    });
    retained("crackmeTriage.authorization.stateOperations[].identity.canonicalKey", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].identity.canonicalKey;
    });
    retained("crackmeTriage.authorization.stateOperations[].identity.canonicalValue", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].identity.canonicalValue;
    });
    retained("crackmeTriage.authorization.stateOperations[].identity.display", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].identity.display;
    });
    retained("crackmeTriage.authorization.stateOperations[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].location.functionName;
    });
    retained("crackmeTriage.authorization.stateOperations[].apiDll", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].apiDll;
    });
    retained("crackmeTriage.authorization.stateOperations[].apiName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].apiName;
    });
    retained("crackmeTriage.authorization.stateOperations[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].evidence;
    });
    retained("crackmeTriage.authorization.stateOperations[].outputExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.stateOperations.resize(1); return out.crackmeTriage.authorization.stateOperations[0].outputExpression;
    });
    retained("crackmeTriage.authorization.flows", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorization.flows;
    });
    retained("crackmeTriage.authorization.flows[].id", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].id;
    });
    retained("crackmeTriage.authorization.flows[].inputLocation.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].inputLocation.functionName;
    });
    retained("crackmeTriage.authorization.flows[].comparisonLocation.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].comparisonLocation.functionName;
    });
    retained("crackmeTriage.authorization.flows[].decisionLocation.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].decisionLocation.functionName;
    });
    retained("crackmeTriage.authorization.flows[].takenPath.entry.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].takenPath.entry.functionName;
    });
    retained("crackmeTriage.authorization.flows[].takenPath.evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].takenPath.evidence;
    });
    retained("crackmeTriage.authorization.flows[].takenPath.evidence[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].takenPath.evidence.resize(1); return out.crackmeTriage.authorization.flows[0].takenPath.evidence[0].location.functionName;
    });
    retained("crackmeTriage.authorization.flows[].takenPath.evidence[].text", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].takenPath.evidence.resize(1); return out.crackmeTriage.authorization.flows[0].takenPath.evidence[0].text;
    });
    retained("crackmeTriage.authorization.flows[].takenPath.honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].takenPath.honestyLabel;
    });
    retained("crackmeTriage.authorization.flows[].fallthroughPath.entry.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].fallthroughPath.entry.functionName;
    });
    retained("crackmeTriage.authorization.flows[].fallthroughPath.evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].fallthroughPath.evidence;
    });
    retained("crackmeTriage.authorization.flows[].fallthroughPath.evidence[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].fallthroughPath.evidence.resize(1); return out.crackmeTriage.authorization.flows[0].fallthroughPath.evidence[0].location.functionName;
    });
    retained("crackmeTriage.authorization.flows[].fallthroughPath.evidence[].text", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].fallthroughPath.evidence.resize(1); return out.crackmeTriage.authorization.flows[0].fallthroughPath.evidence[0].text;
    });
    retained("crackmeTriage.authorization.flows[].fallthroughPath.honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].fallthroughPath.honestyLabel;
    });
    retained("crackmeTriage.authorization.flows[].stages", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].stages;
    });
    retained("crackmeTriage.authorization.flows[].stages[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].stages.resize(1); return out.crackmeTriage.authorization.flows[0].stages[0].location.functionName;
    });
    retained("crackmeTriage.authorization.flows[].stages[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].stages.resize(1); return out.crackmeTriage.authorization.flows[0].stages[0].evidence;
    });
    retained("crackmeTriage.authorization.flows[].linkedStateWriteIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].linkedStateWriteIndices;
    });
    retained("crackmeTriage.authorization.flows[].linkedStartupReadIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].linkedStartupReadIndices;
    });
    retained("crackmeTriage.authorization.flows[].linkedStartupFlowIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].linkedStartupFlowIndices;
    });
    retained("crackmeTriage.authorization.flows[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].honestyLabel;
    });
    retained("crackmeTriage.authorization.flows[].entitlementLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].entitlementLabel;
    });
    retained("crackmeTriage.authorization.flows[].originExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].originExpression;
    });
    retained("crackmeTriage.authorization.flows[].expectedValue", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].expectedValue;
    });
    retained("crackmeTriage.authorization.flows[].provenance", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].provenance;
    });
    retained("crackmeTriage.authorization.flows[].provenance[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].provenance.resize(1); return out.crackmeTriage.authorization.flows[0].provenance[0].functionName;
    });
    retained("crackmeTriage.authorization.flows[].provenance[].instruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].provenance.resize(1); return out.crackmeTriage.authorization.flows[0].provenance[0].instruction;
    });
    retained("crackmeTriage.authorization.flows[].provenance[].fromExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].provenance.resize(1); return out.crackmeTriage.authorization.flows[0].provenance[0].fromExpression;
    });
    retained("crackmeTriage.authorization.flows[].provenance[].toExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].provenance.resize(1); return out.crackmeTriage.authorization.flows[0].provenance[0].toExpression;
    });
    retained("crackmeTriage.authorization.flows[].provenance[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); out.crackmeTriage.authorization.flows[0].provenance.resize(1); return out.crackmeTriage.authorization.flows[0].provenance[0].evidence;
    });
    retained("crackmeTriage.authorization.flows[].provenanceIncompleteReason", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorization.flows.resize(1); return out.crackmeTriage.authorization.flows[0].provenanceIncompleteReason;
    });
    retained("crackmeTriage.authorization.unlinkedOperationIndices", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorization.unlinkedOperationIndices;
    });
    retained("crackmeTriage.authorization.completeness.reason", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorization.completeness.reason;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.stringAnchors;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].label", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].label;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].literal", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].literal;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].source.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].source.functionName;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].references", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].references;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].references[].reference.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); out.crackmeTriage.authorizationTrail.stringAnchors[0].references.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].references[0].reference.functionName;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].references[].containingFunction.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); out.crackmeTriage.authorizationTrail.stringAnchors[0].references.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].references[0].containingFunction.functionName;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].references[].nearbyBranch.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); out.crackmeTriage.authorizationTrail.stringAnchors[0].references.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].references[0].nearbyBranch.functionName;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].references[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); out.crackmeTriage.authorizationTrail.stringAnchors[0].references.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].references[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.stringAnchors[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stringAnchors.resize(1); return out.crackmeTriage.authorizationTrail.stringAnchors[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.predicateUses;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].callsite.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].callsite.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].continuation.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].continuation.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].caller.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].caller.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].comparison.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].comparison.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].branch.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].branch.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].trueDestination.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].trueDestination.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].falseDestination.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].falseDestination.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicateUses[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicateUses.resize(1); return out.crackmeTriage.authorizationTrail.predicateUses[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.operations", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.operations;
    });
    retained("crackmeTriage.authorizationTrail.operations[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.operations.resize(1); return out.crackmeTriage.authorizationTrail.operations[0].location.functionName;
    });
    retained("crackmeTriage.authorizationTrail.operations[].feature", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.operations.resize(1); return out.crackmeTriage.authorizationTrail.operations[0].feature;
    });
    retained("crackmeTriage.authorizationTrail.operations[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.operations.resize(1); return out.crackmeTriage.authorizationTrail.operations[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.fieldLineages;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].field.display", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].field.display;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].location.functionName;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance[0].functionName;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance[].instruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance[0].instruction;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance[].fromExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance[0].fromExpression;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance[].toExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance[0].toExpression;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].provenance[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].provenance[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].writes[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].writes.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].writes[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].location.functionName;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance[].functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance[0].functionName;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance[].instruction", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance[0].instruction;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance[].fromExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance[0].fromExpression;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance[].toExpression", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance[0].toExpression;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].provenance[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].provenance[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].reads[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); out.crackmeTriage.authorizationTrail.fieldLineages[0].reads.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].reads[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].predicateInputIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].predicateInputIndices;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].sourceLinkedPredicateInputIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].sourceLinkedPredicateInputIndices;
    });
    retained("crackmeTriage.authorizationTrail.fieldLineages[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.fieldLineages.resize(1); return out.crackmeTriage.authorizationTrail.fieldLineages[0].honestyLabel;
    });
    retained("crackmeTriage.authorizationTrail.predicates", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.predicates;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].function.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].function.functionName;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].useIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].useIndices;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].guardedOperationIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].guardedOperationIndices;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].fieldLineageIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].fieldLineageIndices;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.predicates[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.predicates.resize(1); return out.crackmeTriage.authorizationTrail.predicates[0].honestyLabel;
    });
    retained("crackmeTriage.authorizationTrail.stages", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.stages;
    });
    retained("crackmeTriage.authorizationTrail.stages[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stages.resize(1); return out.crackmeTriage.authorizationTrail.stages[0].location.functionName;
    });
    retained("crackmeTriage.authorizationTrail.stages[].label", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stages.resize(1); return out.crackmeTriage.authorizationTrail.stages[0].label;
    });
    retained("crackmeTriage.authorizationTrail.stages[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stages.resize(1); return out.crackmeTriage.authorizationTrail.stages[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.stages[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.stages.resize(1); return out.crackmeTriage.authorizationTrail.stages[0].honestyLabel;
    });
    retained("crackmeTriage.authorizationTrail.conclusions", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.conclusions;
    });
    retained("crackmeTriage.authorizationTrail.conclusions[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.conclusions.resize(1); return out.crackmeTriage.authorizationTrail.conclusions[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.conclusions[].evidence[].location.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.conclusions.resize(1); out.crackmeTriage.authorizationTrail.conclusions[0].evidence.resize(1); return out.crackmeTriage.authorizationTrail.conclusions[0].evidence[0].location.functionName;
    });
    retained("crackmeTriage.authorizationTrail.conclusions[].evidence[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.conclusions.resize(1); out.crackmeTriage.authorizationTrail.conclusions[0].evidence.resize(1); return out.crackmeTriage.authorizationTrail.conclusions[0].evidence[0].evidence;
    });
    retained("crackmeTriage.authorizationTrail.conclusions[].honestyLabel", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.conclusions.resize(1); return out.crackmeTriage.authorizationTrail.conclusions[0].honestyLabel;
    });
    retained("crackmeTriage.authorizationTrail.warnings", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.warnings;
    });
    retained("crackmeTriage.authorizationTrail.warnings[].secondaryPredicateIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.warnings.resize(1); return out.crackmeTriage.authorizationTrail.warnings[0].secondaryPredicateIndices;
    });
    retained("crackmeTriage.authorizationTrail.warnings[].operationIndices", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.warnings.resize(1); return out.crackmeTriage.authorizationTrail.warnings[0].operationIndices;
    });
    retained("crackmeTriage.authorizationTrail.warnings[].text", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationTrail.warnings.resize(1); return out.crackmeTriage.authorizationTrail.warnings[0].text;
    });
    retained("crackmeTriage.authorizationTrail.completeness.reason", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationTrail.completeness.reason;
    });
    retained("crackmeTriage.authorizationPatchAdvice", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.authorizationPatchAdvice;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].function.functionName", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].function.functionName;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].advice.suggestions", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].advice.suggestions[].originalBytes", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions[0].originalBytes;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].advice.suggestions[].replacementBytes", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions[0].replacementBytes;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].advice.suggestions[].evidence", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].advice.suggestions[0].evidence;
    });
    retained("crackmeTriage.authorizationPatchAdvice[].advice.refusals", [](TriageAnalysisOutput& out) -> auto& {
        out.crackmeTriage.authorizationPatchAdvice.resize(1); return out.crackmeTriage.authorizationPatchAdvice[0].advice.refusals;
    });
    retained("crackmeTriage.label", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.label;
    });
    retained("crackmeTriage.completeness.reason", [](TriageAnalysisOutput& out) -> auto& {
         return out.crackmeTriage.completeness.reason;
    });

    const auto key = MakeAnalysisCacheKey(0xA11, 0, Arch::X64, Engine::Zydis,
        false, 0, AnalysisCachePass::CrackmeTriage, 0xE57);
    auto oversized = std::make_shared<TriageAnalysisOutput>();
    oversized->crackmeTriage.authorizationTrail.predicates.resize(1);
    auto& predicate = oversized->crackmeTriage.authorizationTrail.predicates.front();
    predicate.evidence.reserve(128 * 1024);
    predicate.evidence = "retained partial provenance";
    predicate.complete = false;
    predicate.function.address = 0;
    predicate.function.addressValid = true;
    const size_t oversizedBytes = EstimateAnalysisOutputBytes(*oversized);
    AnalysisCache refused(2, 64 * 1024);
    CHECK(!refused.canStore(oversizedBytes), "nested triage payload refuses cache admission before copy");
    refused.put<TriageAnalysisOutput>(key, oversized, oversizedBytes);
    CHECK(!refused.find<TriageAnalysisOutput>(key) && refused.stats().entries == 0 &&
          refused.stats().bytes == 0, "oversized nested triage payload cannot enter the real cache");

    auto first = std::make_shared<TriageAnalysisOutput>();
    first->crackmeTriage.authorizationTrail.warnings.resize(1);
    first->crackmeTriage.authorizationTrail.warnings.front().text.reserve(4096);
    first->crackmeTriage.authorizationTrail.warnings.front().text = "first warning";
    auto second = std::make_shared<TriageAnalysisOutput>();
    second->crackmeTriage.authorizationPatchAdvice.resize(1);
    second->crackmeTriage.authorizationPatchAdvice.front().advice.suggestions.resize(1);
    auto& plan = second->crackmeTriage.authorizationPatchAdvice.front().advice.suggestions.front();
    plan.replacementBytes.reserve(4096);
    plan.replacementBytes = {0x31, 0xC0, 0xC3};
    plan.evidence = "inert retained plan";
    const size_t firstBytes = EstimateAnalysisOutputBytes(*first);
    const size_t secondBytes = EstimateAnalysisOutputBytes(*second);
    AnalysisCache exact(2, secondBytes);
    exact.put<TriageAnalysisOutput>(key, second, secondBytes);
    CHECK(exact.find<TriageAnalysisOutput>(key).get() == second.get() &&
          exact.stats().bytes == secondBytes, "complete nested estimate admits at the exact byte boundary");
    const size_t saturated = detail::AddAnalysisRetainedBytes(sizeof(AnalysisResult),
        detail::MultiplyAnalysisRetainedBytes(maximum / 8 + 1, 8));
    CHECK(!exact.canStore(saturated), "saturated retained-storage estimate refuses admission");
    exact.put<TriageAnalysisOutput>(key, oversized, saturated);
    CHECK(exact.find<TriageAnalysisOutput>(key).get() == second.get() &&
          exact.stats().entries == 1 && exact.stats().bytes == secondBytes &&
          exact.stats().inserts == 1 && exact.stats().evictions == 0,
          "saturated replacement cannot evict or relabel an existing cached result");
    AnalysisCache below(2, secondBytes - 1);
    below.put<TriageAnalysisOutput>(key, second, secondBytes);
    CHECK(!below.find<TriageAnalysisOutput>(key), "one-byte-short cache refuses exact nested payload");
    AnalysisCache eviction(8, firstBytes + secondBytes - 1);
    AnalysisCacheKey secondKey = key; ++secondKey.pristineHash;
    eviction.put<TriageAnalysisOutput>(key, first, firstBytes);
    auto retainedSnapshot = eviction.find<TriageAnalysisOutput>(key);
    eviction.put<TriageAnalysisOutput>(secondKey, second, secondBytes);
    CHECK(!eviction.find<TriageAnalysisOutput>(key) &&
          eviction.find<TriageAnalysisOutput>(secondKey).get() == second.get() &&
          eviction.stats().bytes == secondBytes && eviction.stats().evictions == 1,
          "complete nested charges drive actual byte-budget eviction");
    CHECK(retainedSnapshot && retainedSnapshot->crackmeTriage.authorizationTrail.warnings.front().text == "first warning",
          "cache eviction preserves externally retained immutable evidence");
    CHECK(!predicate.complete && predicate.function.addressValid && predicate.function.address == 0 &&
          predicate.evidence == "retained partial provenance" && plan.replacementBytes == std::vector<uint8_t>({0x31,0xC0,0xC3}),
          "accounting and cache operations preserve uncertainty, valid zero and inert bytes");

    AnalysisResult delivery;
    auto& delivered = delivery.set<TriageAnalysisOutput>();
    // Distinct later siblings prove the estimate walks every row, including
    // nested provenance and advice, rather than sampling the first element.
    delivered.crackmeTriage.authorizationTrail.fieldLineages.resize(2);
    auto& access = delivered.crackmeTriage.authorizationTrail.fieldLineages.back().reads.emplace_back();
    access.provenance.resize(2);
    auto& hop = access.provenance.back();
    delivered.crackmeTriage.authorizationPatchAdvice.resize(2);
    auto& laterPlan = delivered.crackmeTriage.authorizationPatchAdvice.back().advice.suggestions.emplace_back();
    const size_t beforeDelivery = EstimateAnalysisResultBytes(delivery);
    const size_t oldEvidenceCapacity = hop.evidence.capacity();
    const size_t oldBytesCapacity = laterPlan.originalBytes.capacity();
    hop.evidence.reserve(8192);
    laterPlan.originalBytes.reserve(8192);
    const size_t afterDelivery = EstimateAnalysisResultBytes(delivery);
    CHECK(afterDelivery >= beforeDelivery && afterDelivery - beforeDelivery >=
          hop.evidence.capacity() - oldEvidenceCapacity + laterPlan.originalBytes.capacity() - oldBytesCapacity,
          "result envelope charges later siblings and nested retained allocations");
    CHECK(afterDelivery == detail::AddAnalysisRetainedBytes(sizeof(AnalysisResult),
          EstimateAnalysisOutputBytes(delivered)), "result envelope composes the complete payload estimate");
    std::printf("triage retained accounting: %zu independent dynamic-field probes\n", examined);
}
