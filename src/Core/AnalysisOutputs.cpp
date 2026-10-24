#include "AnalysisOutputs.h"
#include "AnalysisRetainedSize.h"
namespace ds {
namespace {
using detail::AddAnalysisRetainedBytes;
using detail::MultiplyAnalysisRetainedBytes;

constexpr auto addBytes = AddAnalysisRetainedBytes;
constexpr auto multiplyBytes = MultiplyAnalysisRetainedBytes;

template<class T> size_t outputBytes(const T& result) {
    size_t bytes = sizeof(T);
    if constexpr (requires { result.behavior; }) {
    if (result.behavior) {
        const auto& report = *result.behavior;
        bytes = addBytes(bytes, sizeof(BehaviorReport) + report.status.size());
        bytes = addBytes(bytes, report.traceSites.size() * sizeof(BehaviorTraceSite));
        bytes = addBytes(bytes, report.limitations.size() * sizeof(std::string));
        for (const auto& limitation : report.limitations) bytes = addBytes(bytes, limitation.size());
        auto fieldBytes = [&](const BehaviorFieldIdentity& field) {
            bytes = addBytes(bytes, field.root.size() + field.indices.size() * sizeof(BehaviorAffineTerm));
            for (const auto& index : field.indices) bytes = addBytes(bytes, index.value.size());
        };
        auto pathBytes = [&](const std::vector<BehaviorEvidenceStep>& path) {
            bytes = addBytes(bytes, path.size() * sizeof(BehaviorEvidenceStep));
            for (const auto& step : path) bytes = addBytes(bytes, step.label.size());
        };
        bytes = addBytes(bytes, report.operations.size() * sizeof(BehaviorOperation));
        for (const auto& operation : report.operations) {
            fieldBytes(operation.field);
            bytes = addBytes(bytes, operation.instruction.size() + operation.evidence.size());
        }
        bytes = addBytes(bytes, report.subjects.size() * sizeof(BehaviorSubjectEvidence));
        for (const auto& subject : report.subjects) {
            fieldBytes(subject.field); pathBytes(subject.path);
            bytes = addBytes(bytes, subject.entity.size() + subject.evidence.size());
        }
        bytes = addBytes(bytes, report.candidates.size() * sizeof(FunctionNameCandidate));
        for (const auto& candidate : report.candidates) {
            fieldBytes(candidate.field); pathBytes(candidate.path);
            bytes = addBytes(bytes, candidate.suggestedName.size() + candidate.entity.size() + candidate.evidence.size());
        }
    }
    }
    if constexpr (requires { result.behaviorSearch; }) {
        if (result.behaviorSearch) {
            const auto& report = *result.behaviorSearch;
            bytes = addBytes(bytes, sizeof(report) + report.query.capacity() + report.status.capacity());
            for (const auto& value : report.limitations) bytes = addBytes(bytes, sizeof(value) + value.capacity());
            for (const auto& candidate : report.candidates) {
                bytes = addBytes(bytes, sizeof(candidate) + candidate.apiName.capacity() + candidate.matchedText.capacity() +
                    candidate.instruction.capacity() + candidate.explanation.capacity() + candidate.targetExpression.capacity() +
                    candidate.valueExpression.capacity() + candidate.pythonPreview.capacity());
                for (const auto& step : candidate.path) bytes = addBytes(bytes, sizeof(step) + step.label.capacity());
            }
        }
    }
    if constexpr (requires { result.gameKnowledge; }) {
        if (result.gameKnowledge) {
            const auto& report = *result.gameKnowledge;
            bytes = addBytes(bytes, sizeof(report) + report.title.capacity() + report.status.capacity());
            for (const auto& value : report.evidence) bytes = addBytes(bytes, sizeof(value) + value.capacity());
            // Recognizer output is bounded by TypeRegistry limits. Account every
            // retained field/name in addition to the fixed vectors.
            for (const auto& type : report.proposedTypes.types) {
                bytes = addBytes(bytes, sizeof(type) + type.name.capacity() + type.callingConvention.capacity());
                for (const auto& field : type.fields) bytes = addBytes(bytes, sizeof(field) + field.name.capacity());
                for (const auto& field : type.parameters) bytes = addBytes(bytes, sizeof(field) + field.name.capacity());
                for (const auto& value : type.enumValues) bytes = addBytes(bytes, sizeof(value) + value.name.capacity());
            }
            for (const auto& value : report.proposedTypes.applications) bytes = addBytes(bytes, sizeof(value) + value.name.capacity());
            for (const auto& value : report.proposedTypes.bindings) bytes = addBytes(bytes, sizeof(value) + value.name.capacity() + value.location.capacity());
            bytes = addBytes(bytes, report.proposedTypes.functions.capacity() * sizeof(TypeFunctionApplication));
            for (const auto& value : report.proposedTypes.variables) bytes = addBytes(bytes, sizeof(value) + value.name.capacity() + value.registerName.capacity());
        }
    }
    if constexpr (requires { result.strings; }) {
    bytes = addBytes(bytes, result.strings.size() * sizeof(StrResult));
    for (const StrResult& item : result.strings) bytes = addBytes(bytes, item.text.size());
    }
    if constexpr (requires { result.functions; }) {
    bytes = addBytes(bytes, result.functions.size() * sizeof(FuncResult));
    for (const FuncResult& item : result.functions) {
        bytes = addBytes(bytes, item.name.size());
        bytes = addBytes(bytes, item.reason.size());
        bytes = addBytes(bytes, item.callingConvention.size());
        bytes = addBytes(bytes, item.prototype.size());
        bytes = addBytes(bytes, item.chunks.size() * sizeof(FunctionChunk));
        bytes = addBytes(bytes, multiplyBytes(item.nameEvidence.observations.capacity(), sizeof(NameEvidenceObservation)));
        for (const auto& observation : item.nameEvidence.observations) bytes = addBytes(bytes, observation.text.capacity() + 1);
    }
    }
    if constexpr (requires { result.summary; }) {
    bytes = addBytes(bytes, result.summary.size());
    }
    if constexpr (requires { result.listRows; }) {
    bytes = addBytes(bytes, result.listRows.size() * sizeof(ListRowR));
    }
    if constexpr (requires { result.listingPrefixCheckpoints; }) {
    bytes = addBytes(bytes, result.listingPrefixCheckpoints.size() *
                            sizeof(ListingPrefixCheckpoint));
    }
    if constexpr (requires { result.callEdges; }) {
    bytes = addBytes(bytes, result.callEdges.size() * sizeof(CallEdgeR));
    }
    if constexpr (requires { result.valueOrigin; }) {
        if (result.valueOrigin) {
            const auto& origin = *result.valueOrigin;
            bytes = addBytes(bytes, sizeof(origin));
            auto originText = [&](const std::string& text) { bytes = addBytes(bytes, addBytes(text.capacity(), size_t{1})); };
            originText(origin.registerName); originText(origin.status);
            bytes = addBytes(bytes, multiplyBytes(origin.sources.capacity(), sizeof(ValueOriginSource)));
            for (const auto& source : origin.sources) { originText(source.instruction); originText(source.reason); }
            bytes = addBytes(bytes, multiplyBytes(origin.dependencies.capacity(), sizeof(ValueOriginDependency)));
            for (const auto& dependency : origin.dependencies) originText(dependency.registerName);
            bytes = addBytes(bytes, multiplyBytes(origin.boundaries.capacity(), sizeof(ValueOriginBoundary)));
            for (const auto& boundary : origin.boundaries) originText(boundary.message);
        }
    }
    if constexpr (requires { result.decomp; }) {
    bytes = addBytes(bytes, EstimateDecompileResultBytes(result.decomp));
    }
    if constexpr (requires { result.codeData; }) {
    if (result.codeData) {
        bytes = addBytes(bytes, sizeof(CodeDataMap));
        bytes = addBytes(bytes, result.codeData->spans.size() * sizeof(CodeDataSpan));
        for (const CodeDataSpan& span : result.codeData->spans)
            bytes = addBytes(bytes, span.evidence.size());
        bytes = addBytes(bytes, result.codeData->functionSeeds.size() *
                                sizeof(CodeDataFunctionSeed));
        for (const CodeDataFunctionSeed& seed : result.codeData->functionSeeds)
            bytes = addBytes(bytes, seed.evidence.size());
    }
    }
    if constexpr (requires { result.xref; }) {
    if (result.xref) {
        bytes = addBytes(bytes, sizeof(XrefIndex));
        bytes = addBytes(bytes, result.xref->toTarget.size() *
                                (sizeof(uint64_t) + sizeof(std::vector<uint64_t>) + 32));
        bytes = addBytes(bytes, result.xref->edgeCount() * sizeof(uint64_t));
        bytes = addBytes(bytes, result.xref->accessOf.size() *
                                (sizeof(uint64_t) + sizeof(uint8_t) + 24));
    }
    }
    if constexpr (requires { result.algos; }) {
    for (const AlgoMatch& match : result.algos) {
        bytes = addBytes(bytes, sizeof(AlgoMatch) + match.name.size() +
                                match.category.size() + match.section.size() +
                                match.detail.size() + match.alphabet.size() +
                                match.substitutionNote.size());
        bytes = addBytes(bytes, match.dataVAs.size() * sizeof(uint64_t));
        bytes = addBytes(bytes, match.referencedBy.size() * sizeof(AlgoXref));
        for (const AlgoXref& ref : match.referencedBy)
            bytes = addBytes(bytes, ref.funcName.size());
    }
    }
    if constexpr (requires { result.crackmeTriage; }) {
    if (true) {
        const CrackmeTriageReport& report = result.crackmeTriage;
        auto addString = [&](const std::string& text) {
            // Counting capacity is conservative for the cache's resident bytes.
            // The string object itself is already included in its owning row.
            bytes = addBytes(bytes, addBytes(text.capacity(), size_t{1}));
        };
        auto addLiteralSource = [&](const CrackmeTriageLiteralSource& source) {
            addString(source.literal);
        };

        addString(report.label);
        bytes = addBytes(bytes, multiplyBytes(report.endpoints.capacity(),
                                               sizeof(CrackmeTriageEndpoint)));
        for (const auto& endpoint : report.endpoints) {
            addString(endpoint.display);
            addString(endpoint.host);
            addString(endpoint.scheme);
            addString(endpoint.confidenceLabel);
            addString(endpoint.honestyLabel);
            bytes = addBytes(bytes, multiplyBytes(endpoint.paths.capacity(),
                                                   sizeof(std::string)));
            for (const auto& path : endpoint.paths) addString(path);
            bytes = addBytes(bytes, multiplyBytes(endpoint.sources.capacity(),
                                                   sizeof(CrackmeTriageLiteralSource)));
            for (const auto& source : endpoint.sources) addLiteralSource(source);
            bytes = addBytes(bytes, multiplyBytes(endpoint.correlationIndices.capacity(),
                                                   sizeof(size_t)));
        }

        bytes = addBytes(bytes, multiplyBytes(report.routes.capacity(),
                                               sizeof(CrackmeTriageRoute)));
        for (const auto& route : report.routes) {
            addString(route.path);
            bytes = addBytes(bytes, multiplyBytes(route.sources.capacity(),
                                                   sizeof(CrackmeTriageLiteralSource)));
            for (const auto& source : route.sources) addLiteralSource(source);
        }

        bytes = addBytes(bytes, multiplyBytes(report.apis.capacity(),
                                               sizeof(CrackmeTriageApiEvidence)));
        for (const auto& api : report.apis) {
            addString(api.dll);
            addString(api.importName);
            addString(api.canonicalName);
            bytes = addBytes(bytes, multiplyBytes(api.callsites.capacity(),
                                                   sizeof(uint64_t)));
        }

        bytes = addBytes(bytes, multiplyBytes(report.correlations.capacity(),
                                               sizeof(CrackmeTriageCorrelation)));
        for (const auto& correlation : report.correlations) {
            addString(correlation.functionName);
            addString(correlation.endpointFunctionName);
            addString(correlation.confidenceLabel);
            addString(correlation.honestyLabel);
        }

        bytes = addBytes(bytes, multiplyBytes(report.returnFlows.capacity(),
                                               sizeof(NetworkReturnFlow)));
        auto addProvenanceHop = [&](const ValueProvenanceHop& hop) {
            addString(hop.functionName);
            addString(hop.instruction);
            addString(hop.fromExpression);
            addString(hop.toExpression);
            addString(hop.evidence);
        };
        for (const auto& flow : report.returnFlows) {
            addString(flow.functionName);
            addString(flow.useInstruction);
            addString(flow.useSummary);
            addString(flow.decisionInstruction);
            addString(flow.evidence);
            addString(flow.confidenceLabel);
            addString(flow.honestyLabel);
            addString(flow.lineageIncompleteReason);
            bytes = addBytes(bytes, multiplyBytes(flow.decisions.capacity(),
                sizeof(CrackmeTriageReturnDecisionInput)));
            for (const auto& decision : flow.decisions) {
                addString(decision.comparisonInstruction);
                addString(decision.predicate);
                addString(decision.expectedValue);
                addString(decision.decisionInstruction);
                addString(decision.evidence);
                bytes = addBytes(bytes, multiplyBytes(decision.hops.capacity(),
                                                       sizeof(ValueProvenanceHop)));
                for (const ValueProvenanceHop& hop : decision.hops)
                    addProvenanceHop(hop);
            }
        }

        bytes = addBytes(bytes, multiplyBytes(report.replyDecisionFlows.capacity(),
                                               sizeof(NetworkReplyDecisionFlow)));
        for (const auto& flow : report.replyDecisionFlows) {
            addString(flow.functionName);
            addString(flow.outputRole);
            addString(flow.outputExpression);
            addString(flow.comparisonInstruction);
            addString(flow.comparisonSummary);
            addString(flow.expectedValue);
            addString(flow.decisionInstruction);
            addString(flow.takenPathSummary);
            addString(flow.fallthroughPathSummary);
            addString(flow.evidence);
            addString(flow.confidenceLabel);
            addString(flow.honestyLabel);
        }

        const AuthorizationAnalysisReport& authorization = report.authorization;
        auto addAuthorizationLocation = [&](const AuthorizationLocation& location) {
            addString(location.functionName);
        };
        auto addAuthorizationEvidence = [&](const AuthorizationEvidence& evidence) {
            addAuthorizationLocation(evidence.location);
            addString(evidence.text);
        };
        auto addAuthorizationPath = [&](const AuthorizationPath& path) {
            addAuthorizationLocation(path.entry);
            addString(path.honestyLabel);
            bytes = addBytes(bytes, multiplyBytes(path.evidence.capacity(),
                                                   sizeof(AuthorizationEvidence)));
            for (const AuthorizationEvidence& evidence : path.evidence)
                addAuthorizationEvidence(evidence);
        };
        bytes = addBytes(bytes, multiplyBytes(authorization.stateOperations.capacity(),
                                               sizeof(PersistentStateOperation)));
        for (const PersistentStateOperation& operation : authorization.stateOperations) {
            addString(operation.identity.canonicalScope);
            addString(operation.identity.canonicalKey);
            addString(operation.identity.canonicalValue);
            addString(operation.identity.display);
            addAuthorizationLocation(operation.location);
            addString(operation.apiDll);
            addString(operation.apiName);
            addString(operation.evidence);
            addString(operation.outputExpression);
        }
        bytes = addBytes(bytes, multiplyBytes(authorization.flows.capacity(),
                                               sizeof(AuthorizationFlow)));
        for (const AuthorizationFlow& flow : authorization.flows) {
            addString(flow.id);
            addAuthorizationLocation(flow.inputLocation);
            addAuthorizationLocation(flow.comparisonLocation);
            addAuthorizationLocation(flow.decisionLocation);
            addAuthorizationPath(flow.takenPath);
            addAuthorizationPath(flow.fallthroughPath);
            bytes = addBytes(bytes, multiplyBytes(flow.stages.capacity(),
                                                   sizeof(AuthorizationStageRecord)));
            for (const AuthorizationStageRecord& stage : flow.stages) {
                addAuthorizationLocation(stage.location);
                addString(stage.evidence);
            }
            bytes = addBytes(bytes, multiplyBytes(flow.linkedStateWriteIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(flow.linkedStartupReadIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(flow.linkedStartupFlowIndices.capacity(),
                                                   sizeof(size_t)));
            addString(flow.honestyLabel);
            addString(flow.entitlementLabel);
            addString(flow.originExpression);
            addString(flow.expectedValue);
            addString(flow.provenanceIncompleteReason);
            bytes = addBytes(bytes, multiplyBytes(flow.provenance.capacity(),
                                                   sizeof(ValueProvenanceHop)));
            for (const ValueProvenanceHop& hop : flow.provenance)
                addProvenanceHop(hop);
        }
        bytes = addBytes(bytes, multiplyBytes(authorization.unlinkedOperationIndices.capacity(),
                                               sizeof(size_t)));
        addString(authorization.completeness.reason);

        const AuthorizationTrailReport& authorizationTrail =
            report.authorizationTrail;
        bytes = addBytes(bytes, multiplyBytes(
            authorizationTrail.stringAnchors.capacity(),
            sizeof(AuthorizationTrailStringAnchor)));
        for (const AuthorizationTrailStringAnchor& anchor :
             authorizationTrail.stringAnchors) {
            addString(anchor.label);
            addString(anchor.literal);
            addString(anchor.evidence);
            addAuthorizationLocation(anchor.source);
            bytes = addBytes(bytes, multiplyBytes(
                anchor.references.capacity(),
                sizeof(AuthorizationTrailStringReference)));
            for (const AuthorizationTrailStringReference& reference :
                 anchor.references) {
                addAuthorizationLocation(reference.reference);
                addAuthorizationLocation(reference.containingFunction);
                addAuthorizationLocation(reference.nearbyBranch);
                addString(reference.evidence);
            }
        }

        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.predicateUses.capacity(),
                                               sizeof(AuthorizationTrailPredicateUse)));
        for (const auto& use : authorizationTrail.predicateUses) {
            addAuthorizationLocation(use.callsite);
            addAuthorizationLocation(use.continuation);
            addAuthorizationLocation(use.caller);
            addAuthorizationLocation(use.comparison);
            addAuthorizationLocation(use.branch);
            addAuthorizationLocation(use.trueDestination);
            addAuthorizationLocation(use.falseDestination);
            addString(use.evidence);
        }
        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.operations.capacity(),
                                               sizeof(AuthorizationTrailFeatureOperation)));
        for (const auto& operation : authorizationTrail.operations) {
            addAuthorizationLocation(operation.location);
            addString(operation.feature);
            addString(operation.evidence);
        }

        auto addFieldAccess = [&](const AuthorizationTrailFieldAccess& access) {
            addAuthorizationLocation(access.location);
            bytes = addBytes(bytes, multiplyBytes(access.provenance.capacity(),
                                                   sizeof(ValueProvenanceHop)));
            for (const auto& hop : access.provenance) addProvenanceHop(hop);
            addString(access.evidence);
        };
        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.fieldLineages.capacity(),
                                               sizeof(AuthorizationTrailFieldLineage)));
        for (const auto& lineage : authorizationTrail.fieldLineages) {
            addString(lineage.field.display);
            bytes = addBytes(bytes, multiplyBytes(lineage.writes.capacity(),
                                                   sizeof(AuthorizationTrailFieldAccess)));
            for (const auto& access : lineage.writes) addFieldAccess(access);
            bytes = addBytes(bytes, multiplyBytes(lineage.reads.capacity(),
                                                   sizeof(AuthorizationTrailFieldAccess)));
            for (const auto& access : lineage.reads) addFieldAccess(access);
            bytes = addBytes(bytes, multiplyBytes(lineage.predicateInputIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(lineage.sourceLinkedPredicateInputIndices.capacity(),
                                                   sizeof(size_t)));
            addString(lineage.honestyLabel);
        }

        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.predicates.capacity(),
                                               sizeof(AuthorizationTrailPredicate)));
        for (const auto& predicate : authorizationTrail.predicates) {
            addAuthorizationLocation(predicate.function);
            bytes = addBytes(bytes, multiplyBytes(predicate.useIndices.capacity(), sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(predicate.guardedOperationIndices.capacity(), sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(predicate.fieldLineageIndices.capacity(), sizeof(size_t)));
            addString(predicate.evidence);
            addString(predicate.honestyLabel);
        }
        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.stages.capacity(),
                                               sizeof(AuthorizationTrailStage)));
        for (const auto& stage : authorizationTrail.stages) {
            addAuthorizationLocation(stage.location);
            addString(stage.label);
            addString(stage.evidence);
            addString(stage.honestyLabel);
        }
        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.conclusions.capacity(),
                                               sizeof(AuthorizationTrailConclusion)));
        for (const auto& conclusion : authorizationTrail.conclusions) {
            bytes = addBytes(bytes, multiplyBytes(conclusion.evidence.capacity(),
                                                   sizeof(AuthorizationTrailConclusionEvidence)));
            for (const auto& evidence : conclusion.evidence) {
                addAuthorizationLocation(evidence.location);
                addString(evidence.evidence);
            }
            addString(conclusion.honestyLabel);
        }
        bytes = addBytes(bytes, multiplyBytes(authorizationTrail.warnings.capacity(),
                                               sizeof(AuthorizationTrailWarning)));
        for (const auto& warning : authorizationTrail.warnings) {
            bytes = addBytes(bytes, multiplyBytes(warning.secondaryPredicateIndices.capacity(), sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(warning.operationIndices.capacity(), sizeof(size_t)));
            addString(warning.text);
        }
        addString(authorizationTrail.completeness.reason);

        bytes = addBytes(bytes, multiplyBytes(report.authorizationPatchAdvice.capacity(),
                                               sizeof(AuthorizationPredicatePatchAdvice)));
        for (const auto& predicateAdvice : report.authorizationPatchAdvice) {
            addAuthorizationLocation(predicateAdvice.function);
            const auto& advice = predicateAdvice.advice;
            bytes = addBytes(bytes, multiplyBytes(advice.suggestions.capacity(),
                                                   sizeof(AuthorizationPatchBytePlan)));
            for (const auto& suggestion : advice.suggestions) {
                bytes = addBytes(bytes, multiplyBytes(suggestion.originalBytes.capacity(), sizeof(uint8_t)));
                bytes = addBytes(bytes, multiplyBytes(suggestion.replacementBytes.capacity(), sizeof(uint8_t)));
                addString(suggestion.evidence);
            }
            bytes = addBytes(bytes, multiplyBytes(advice.refusals.capacity(),
                                                   sizeof(AuthorizationPatchRefusal)));
        }

        bytes = addBytes(bytes, multiplyBytes(report.artifacts.capacity(),
                                               sizeof(NetworkArtifact)));
        for (const auto& artifact : report.artifacts) {
            addString(artifact.value);
            bytes = addBytes(bytes, multiplyBytes(artifact.sources.capacity(),
                                                   sizeof(CrackmeTriageLiteralSource)));
            for (const auto& source : artifact.sources) addLiteralSource(source);
            bytes = addBytes(bytes, multiplyBytes(artifact.functionAddresses.capacity(),
                                                   sizeof(uint64_t)));
            addString(artifact.confidenceLabel);
            addString(artifact.honestyLabel);
        }

        bytes = addBytes(bytes, multiplyBytes(report.trails.capacity(), sizeof(CrackmeTrail)));
        for (const auto& trail : report.trails) {
            bytes = addBytes(bytes, multiplyBytes(trail.artifactIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(trail.correlationIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(trail.returnFlowIndices.capacity(),
                                                   sizeof(size_t)));
            bytes = addBytes(bytes, multiplyBytes(trail.replyDecisionFlowIndices.capacity(),
                                                   sizeof(size_t)));
            addString(trail.label);
            addString(trail.confidenceLabel);
            addString(trail.honestyLabel);
            for (const auto& stage : trail.stages) {
                addString(stage.confidenceLabel);
                addString(stage.honestyLabel);
            }
        }
        for (const auto& stage : report.stages) {
            addString(stage.confidenceLabel);
            addString(stage.honestyLabel);
        }
        addString(report.completeness.reason);
    }
    }
    return bytes;
}
}
size_t EstimateAnalysisOutputBytes(const StringsAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const FunctionsAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const ListingAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const ListingPrefixAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const XrefAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const IntentAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const TriageAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const CallGraphAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const SynthesisAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const PathAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const DecompileAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const ValueOriginAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const StringActionAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const BehaviorAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const GameKnowledgeAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const BehaviorSearchAnalysisOutput& value) { return outputBytes(value); }
size_t EstimateAnalysisOutputBytes(const AnalysisFailure& value) { return outputBytes(value); }
size_t EstimateAnalysisResultBytes(const AnalysisResult& result) {
    return addBytes(sizeof(AnalysisResult), std::visit([](const auto& value) -> size_t {
        using T = std::decay_t<decltype(value)>;
        if constexpr (std::is_same_v<T, std::monostate>) return 0;
        else return EstimateAnalysisOutputBytes(value);
    }, result.payload));
}
} // namespace ds
