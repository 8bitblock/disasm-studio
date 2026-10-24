#include "TriageEvidenceStorage.h"
//
// AnalysisService.cpp — see AnalysisService.h.
//
#include "AnalysisTriagePass.h"
#include "TriageFunctionEvidence.h"
#include "ApiDatabase.h"
#include "BinaryFile.h"
#include "CodeByteSignatureBuilder.h"
#include "Project.h"
#include "JumpTableResolver.h"
#include "FuncAnnotate.h"
#include "AuthorizationPatchAdvisor.h"
#include "AuthorizationFieldAlias.h"
#include "MachineIdentityApiCatalog.h"
#include "PersistentStateCatalog.h"
#include "ValidationApiCatalog.h"
#include "VerificationApiCatalog.h"
#include "SynthesisJob.h"     // K_Synthesis (F1)
#include "PathExploreJob.h"   // K_PathExplore (F3, static)
#include "../Disasm/JvmDisassembler.h"   // AttachJvmClass (JavaClass symbolication)
#include "../Disasm/GmlDisassembler.h"
#include "InstructionReference.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <limits>
#include <set>
#include <stdexcept>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

#include "TriageAuthorizationEvidence.h"
#include "TriagePathEvidence.h"
namespace ds::detail {

std::shared_ptr<const TriageTrailEvidence> BuildTriageTrailEvidence(
    const TriageSourceOwner& runSource,std::shared_ptr<const TriagePredicateEvidence> predicates,
    const std::function<bool()>& superseded,TriageReducerLimits budget) {
    if(!predicates) throw std::invalid_argument("missing predicate prerequisite");
    const auto& basis=predicates->basis;

    RequireTriageReportEvidence(runSource,basis);
    TriageReducerWork work(superseded,budget);auto& poll=work.poll();poll.checkpoint();
    const auto& passInputs=runSource->inputs();
    const auto& funcs=passInputs.functions->functions;
    const auto& strings=passInputs.strings->strings;
    const bool stringsTruncatedState=passInputs.strings->stringsTruncated;
    const auto& xrefIdx=passInputs.xrefs->xref;
    const auto& image=*basis->lineage->local->functions->image;
    const auto& authorizationSummaries=basis->lineage->local->functions->functions;
    const auto& namesByVA=image.namesByVA;
    const auto& stringsByVA=image.stringsByVA;
    const auto& fanoutCallers=image.fanoutCallers;
    const bool candidateFunctionsTruncated=image.candidateFunctionsTruncated;
    const bool predicateCandidateDiscoveryTruncated=image.predicateCandidateDiscoveryTruncated;
    const auto& report=basis->report;
    const auto& triage=*basis;
    const auto& authorizationImports=basis->imports;
    const auto& summaryByFunction=basis->lineage->summaryByFunction;
    using AuthorizationFunctionSummary=TriageFunctionFacts;
    const auto authorizationOwner=[&](uint64_t address,uint64_t& owner,std::string& name) {
        return image.ownerOf(runSource,address,owner,name);
    };
    const auto summaryForTarget=[&](uint64_t target,size_t& summaryIndex) {
        return basis->lineage->summaryForTarget(runSource,target,summaryIndex);
    };
    const auto resolveCallOwner=[&](const ApiCallObservation& call,uint64_t& owner) {
        owner=0;if(!call.targetVAValid)return false;std::string ignored;
        return authorizationOwner(call.targetVA,owner,ignored);
    };
    const auto verificationFor=[&](const ApiCallObservation& call){return TriageVerificationFor(authorizationImports,call);};
    const auto machineIdentityFor=[&](const ApiCallObservation& call){return TriageMachineIdentityFor(authorizationImports,call);};
    const auto loaderVerificationFor=[&](const ApiCallObservation& call){return TriageLoaderVerificationFor(authorizationImports,call);};
    const auto networkFor=[&](const ApiCallObservation& call){return TriageNetworkFor(authorizationImports,call);};
    const auto provenAllowPathContains=[&](const TriageFunctionFacts& summary,uint64_t address,bool valid,bool& complete,const AuthorizationFlow** matched=nullptr) {
        return TriageProvenAllowPathContains(report.authorization,summary,address,valid,complete,matched,&poll);
    };
    const auto exactProtectedImport=[&](uint64_t target,std::string& label){return TriageExactProtectedImport(authorizationImports,target,label,&poll);};

    auto evidence=std::make_shared<TriageTrailEvidence>();evidence->predicates=std::move(predicates);
    evidence->limits=evidence->predicates->limits;evidence->completeness=evidence->predicates->completeness;
    auto& trail=*evidence;
    auto appendStage = [&trail](
            AuthorizationTrailStageKind stage,
            AuthorizationTrailEvidenceKind kind,
            const AuthorizationLocation& location,
            std::string label, std::string evidence,
            float confidence, bool complete,
            uint32_t order = 0) {
        // Retain one overflow sentinel so the pure trail layer
        // can publish an explicit truncation bit without the
        // adapter materializing an attacker-controlled number
        // of per-occurrence stage rows.
        if (trail.stageEvidence.size() >
            trail.limits.maxStageEvidence) {
            trail.completeness.stageEvidenceComplete = false;
            return;
        }
        AuthorizationTrailStageEvidenceInput input;
        input.stage = stage;
        input.kind = kind;
        input.location = location;
        input.label = std::move(label);
        input.evidence = std::move(evidence);
        input.confidence = confidence;
        input.complete = complete;
        input.orderWithinStage = order;
        trail.stageEvidence.push_back(std::move(input));
        if (!complete)
            trail.completeness.stageEvidenceComplete = false;
    };
    auto appendConclusion = [&trail](
            AuthorizationTrailConclusionKind conclusion,
            AuthorizationTrailEvidenceKind kind,
            const AuthorizationLocation& location,
            std::string evidence, float confidence,
            bool complete) {
        if(trail.conclusionEvidence.size()>trail.limits.maxConclusionEvidence) {
            trail.completeness.conclusionEvidenceComplete=false;return;
        }
        AuthorizationTrailConclusionEvidenceInput input;
        input.conclusion = conclusion;
        input.kind = kind;
        input.location = location;
        input.evidence = std::move(evidence);
        input.confidence = confidence;
        input.complete = complete;
        trail.conclusionEvidence.push_back(std::move(input));
        if (!complete)
            trail.completeness.conclusionEvidenceComplete = false;
    };
    auto literalLocation = [&](
            const CrackmeTriageLiteralSource& source) {
        AuthorizationLocation location;
        location.address = source.literalAddressValid
            ? source.literalAddress : source.address;
        location.addressValid = source.literalAddressValid ||
            source.addressValid;
        location.fileOffset = source.literalFileOffset;
        location.fileOffsetValid = source.fileOffsetValid;
        if (location.addressValid) {
            uint64_t owner = 0;
            std::string name;
            if (authorizationOwner(location.address, owner, name)) {
                location.functionAddress = owner;
                location.functionAddressValid = true;
                location.functionName = std::move(name);
            }
        }
        return location;
    };

    // Cache each retained CFG's instructions in exact code
    // order. A literal xref can then expose the closest branch
    // in a small window without rerunning a decoder or claiming
    // that proximity is data-flow proof.
    std::vector<std::vector<const Instruction*>>
        authorizationInstructions(authorizationSummaries.size());
    std::vector<bool> authorizationInstructionsBuilt(
        authorizationSummaries.size(), false);
    auto orderedInstructionsFor = [&](size_t summaryIndex)
        -> const std::vector<const Instruction*>& {
        std::vector<const Instruction*>& ordered =
            authorizationInstructions[summaryIndex];
        if (authorizationInstructionsBuilt[summaryIndex])
            return ordered;
        authorizationInstructionsBuilt[summaryIndex] = true;
        for (const BasicBlock& block :
             authorizationSummaries[summaryIndex].graph.blocks)
            { poll.tick(); for (const Instruction& instruction : block.insns)
                { poll.tick(); ordered.push_back(&instruction); } }
        std::sort(ordered.begin(), ordered.end(),
            [&](const Instruction* left,
               const Instruction* right) {
                return left->address < right->address;
            });
        ordered.erase(std::unique(ordered.begin(), ordered.end(),
            [&](const Instruction* left,
               const Instruction* right) {
                return left->address == right->address;
            }), ordered.end());
        return ordered;
    };
    auto isConditionalBranch = [&](const Instruction& instruction) {
        if (instruction.flow.kind != FlowKind::None)
            return instruction.flow.kind ==
                FlowKind::ConditionalBranch;
        return instruction.isBranch && !instruction.isCall &&
            !instruction.isRet && !instruction.mnemonic.empty() &&
            instruction.mnemonic != "jmp" &&
            instruction.mnemonic.front() == 'j';
    };
    constexpr size_t kStringBranchInstructionWindow = 12;
    constexpr uint64_t kStringBranchByteWindow = 256;
    size_t generatedStringReferences = 0;
    auto appendStringAnchor = [&] (
            AuthorizationTrailStringAnchorKind kind,
            const std::string& label,
            const CrackmeTriageLiteralSource& source,
            const std::string& evidence) {
        // Retain one overflow sentinel. RunAuthorizationTrail
        // applies its configured and hard caps deterministically.
        if (trail.stringAnchors.size() >
            trail.limits.maxStringAnchors) {
            trail.completeness.stringAnchorsComplete = false;
            return;
        }
        AuthorizationTrailStringAnchorInput anchor;
        anchor.kind = kind;
        anchor.label = label;
        anchor.literal = source.literal;
        anchor.source = literalLocation(source);
        anchor.xrefScopeComplete = xrefIdx && xrefIdx->complete;
        anchor.complete = anchor.source.addressValid ||
                          anchor.source.fileOffsetValid;
        anchor.complete = anchor.complete &&
                          !source.textTruncated;
        anchor.evidence = evidence;
        if (source.textTruncated) {
            trail.completeness.stringAnchorsComplete = false;
            anchor.evidence += anchor.evidence.empty() ? "" : "; ";
            anchor.evidence +=
                "the extracted containing string was truncated";
        }
        if (!anchor.xrefScopeComplete) {
            anchor.complete = false;
            trail.completeness.stringAnchorsComplete = false;
            anchor.evidence += anchor.evidence.empty() ? "" : "; ";
            anchor.evidence += xrefIdx
                ? std::string("whole-image xref index is partial: ") +
                      xrefIdx->incompleteReason()
                : "whole-image xref index is unavailable";
        }

        std::array<uint64_t, 2> targets{};
        size_t targetCount = 0;
        auto addTarget = [&](uint64_t address, bool valid) {
            if (!valid) return;
            for (size_t i = 0; i < targetCount; ++i)
                { poll.tick(); if (targets[i] == address) return; }
            targets[targetCount++] = address;
        };
        // Code commonly takes the address of the containing
        // URL/string rather than the parsed host/path substring,
        // so query both exact validity-bearing coordinates.
        addTarget(source.literalAddress,
                  source.literalAddressValid);
        addTarget(source.address, source.addressValid);
        if (!targetCount) {
            anchor.xrefScopeComplete = false;
            anchor.complete = false;
            trail.completeness.stringAnchorsComplete = false;
            anchor.evidence += anchor.evidence.empty() ? "" : "; ";
            anchor.evidence +=
                "this file-only literal has no mapped address, so code xrefs cannot be queried";
        }

        std::unordered_set<uint64_t> seenReferences;
        bool referenceCapReached = false;
        for (size_t targetIndex = 0;
             targetIndex < targetCount &&
                 !referenceCapReached;
             ++targetIndex) { poll.tick(); 
            if (!xrefIdx) break;
            const std::vector<uint64_t>* references =
                xrefIdx->sources(targets[targetIndex]);
            if (!references) continue;
            for (uint64_t referenceAddress : *references) { poll.tick(); 
                if (!seenReferences.insert(referenceAddress).second)
                    continue;
                if (anchor.references.size() >
                        trail.limits.maxStringReferencesPerAnchor ||
                    generatedStringReferences >
                        trail.limits.maxStringReferences) {
                    anchor.referencesTruncated = true;
                    anchor.complete = false;
                    trail.completeness.stringAnchorsComplete = false;
                    referenceCapReached = true;
                    break;
                }

                AuthorizationTrailStringReferenceInput reference;
                uint64_t owner = 0;
                std::string ownerName;
                const bool owned = authorizationOwner(
                    referenceAddress, owner, ownerName);
                reference.reference = authorizationLocation(
                    *passInputs.bin, referenceAddress, true,
                    owner, owned, ownerName,&poll);
                if (owned) {
                    reference.containingFunction =
                        authorizationLocation(
                            *passInputs.bin, owner, true, owner,
                            true, ownerName,&poll);
                    reference.containingFunctionExact = true;
                } else {
                    reference.branchSearchComplete = false;
                    trail.completeness.stringAnchorsComplete = false;
                }

                const auto summaryFound = owned
                    ? summaryByFunction.find(owner)
                    : summaryByFunction.end();
                if (summaryFound == summaryByFunction.end() ||
                    summaryFound->second >=
                        authorizationSummaries.size()) {
                    reference.branchSearchComplete = false;
                    reference.evidence = owned
                        ? "exact owner was retained, but no bounded CFG summary was available for nearby-branch search"
                        : "the retained whole-image xref has no exact containing function in the bounded ownership scope";
                } else {
                    const size_t summaryIndex =
                        summaryFound->second;
                    const AuthorizationFunctionSummary& summary =
                        authorizationSummaries[summaryIndex];
                    const std::vector<const Instruction*>& ordered =
                        orderedInstructionsFor(summaryIndex);
                    auto position = std::lower_bound(
                        ordered.begin(), ordered.end(),
                        referenceAddress,
                        [&](const Instruction* instruction,
                           uint64_t address) {
                            return instruction->address < address;
                        });
                    if (position == ordered.end() ||
                        (*position)->address != referenceAddress) {
                        reference.branchSearchComplete = false;
                        reference.evidence =
                            "xref owner is exact, but the referencing instruction was absent from the bounded CFG summary";
                    } else {
                        const size_t origin = static_cast<size_t>(
                            position - ordered.begin());
                        const Instruction* nearest = nullptr;
                        size_t nearestDistance = 0;
                        bool nearestAfter = false;
                        for (size_t distance = 0;
                             distance <=
                                 kStringBranchInstructionWindow &&
                             !nearest;
                             ++distance) { poll.tick(); 
                            auto admit = [&](size_t candidate,
                                             bool after) {
                                if (candidate >= ordered.size() ||
                                    !isConditionalBranch(
                                        *ordered[candidate]))
                                    return;
                                const uint64_t candidateAddress =
                                    ordered[candidate]->address;
                                const uint64_t byteDistance =
                                    candidateAddress >=
                                            referenceAddress
                                        ? candidateAddress -
                                              referenceAddress
                                        : referenceAddress -
                                              candidateAddress;
                                if (byteDistance >
                                    kStringBranchByteWindow)
                                    return;
                                nearest = ordered[candidate];
                                nearestDistance = distance;
                                nearestAfter = after;
                            };
                            // A tie favors the forward branch,
                            // matching the usual load/compare/jcc
                            // layout while remaining explicit.
                            if (origin <=
                                (std::numeric_limits<size_t>::max)() -
                                    distance)
                                admit(origin + distance, true);
                            if (!nearest && distance <= origin)
                                admit(origin - distance, false);
                        }
                        reference.branchSearchComplete =
                            summary.graph.complete;
                        if (nearest) {
                            reference.nearbyBranch =
                                authorizationLocation(
                                    *passInputs.bin, nearest->address,
                                    true, owner, true,
                                    ownerName,&poll);
                            reference.instructionDistance =
                                static_cast<uint32_t>(
                                    nearestDistance);
                            reference.nearbyBranchAfterReference =
                                nearestAfter;
                            reference.nearbyByCodeOrder = true;
                            reference.evidence =
                                "nearest conditional branch within the bounded 12-instruction/256-byte code-order window; proximity is a navigation lead, not proof that the literal reaches the branch condition";
                        } else {
                            reference.evidence =
                                "no conditional branch was retained within the bounded 12-instruction/256-byte code-order window; this is not proof that the literal is decision-irrelevant";
                        }
                        if (!summary.graph.complete) {
                            trail.completeness.stringAnchorsComplete =
                                false;
                            reference.evidence +=
                                "; the containing CFG is partial";
                        }
                    }
                }
                anchor.references.push_back(
                    std::move(reference));
                ++generatedStringReferences;
            }
        }
        if (!anchor.complete || anchor.referencesTruncated)
            trail.completeness.stringAnchorsComplete = false;
        trail.stringAnchors.push_back(std::move(anchor));
    };

    // Local input remains separate from format acceptance. A
    // comparison alone is shown as a candidate format stage;
    // only an exact recovered constraint is allowed to support
    // the LocalFormatValid conclusion below.
    uint32_t inputOrder = 0;
    for (const AuthorizationFlow& flow :
         report.authorization.flows) { poll.tick(); 
        if (!flow.localInputFlow) continue;
        appendStage(
            AuthorizationTrailStageKind::Input,
            AuthorizationTrailEvidenceKind::InputRead,
            flow.inputLocation,
            flow.inputLocation.functionName.empty()
                ? "local credential/key input"
                : "input in " +
                      flow.inputLocation.functionName,
            flow.honestyLabel, flow.confidence,
            flow.provenanceComplete, inputOrder++);
        const AuthorizationLocation comparison =
            flow.comparisonLocation.addressValid ||
                    flow.comparisonLocation.fileOffsetValid
                ? flow.comparisonLocation
                : flow.decisionLocation;
        std::string detail = "input reaches local comparison";
        if (!flow.expectedValue.empty())
            detail += " against " + flow.expectedValue;
        appendStage(
            AuthorizationTrailStageKind::FormatValidation,
            AuthorizationTrailEvidenceKind::Generic,
            comparison, "local comparison", std::move(detail),
            flow.confidence, flow.provenanceComplete, inputOrder);
    }

    auto normalizedImportedCall = [&](
            const ApiCallObservation& call,
            std::string& dll, std::string& name) {
        dll.clear();
        name.clear();
        if (!call.targetVAValid) return false;
        const auto imported = authorizationImports.find(
            call.targetVA);
        if (imported == authorizationImports.end()) return false;
        dll = authorizationLower(imported->second.dll,&poll);
        const size_t slash = dll.find_last_of("/\\");
        if (slash != std::string::npos) dll.erase(0, slash + 1);
        if (dll.size() > 4 &&
            dll.compare(dll.size() - 4, 4, ".dll") == 0)
            dll.resize(dll.size() - 4);
        name = authorizationLower(imported->second.name,&poll);
        while (!name.empty() &&
               (name.front() == '_' || name.front() == '@'))
            { poll.tick(); name.erase(name.begin()); }
        const size_t decoration = name.find_last_of('@');
        if (decoration != std::string::npos &&
            decoration + 1 < name.size() &&
            std::all_of(name.begin() +
                    static_cast<std::ptrdiff_t>(decoration + 1),
                name.end(), [&](unsigned char c) {
                    return std::isdigit(c) != 0;
                }))
            name.resize(decoration);
        return !dll.empty() && !name.empty();
    };
    auto knownCrt = [&](const std::string& dll) {
        return dll == "msvcrt" || dll == "ucrtbase" ||
               dll == "kernel32" ||
               dll.rfind("api-ms-win-crt-string-", 0) == 0 ||
               dll.rfind("api-ms-win-crt-runtime-", 0) == 0;
    };
    auto sameInputLineage = [&](
            const AuthorizationFunctionSummary& summary,
            const AuthorizationFlow& flow,
            const ApiCallObservation& call,
            const ApiArgumentObservation& argument) {
        if (!flow.inputLocation.addressValid ||
            !call.callVAValid || flow.originExpression.empty())
            return false;
        const std::string destination =
            argument.sourceExpression.empty()
                ? argument.renderedValue
                : argument.sourceExpression;
        return !destination.empty() &&
            authorizationExpressionsShareLineage(
                summary.graph, flow.inputLocation.address,
                flow.originExpression, call.callVA,
                destination,64,&poll);
    };
    auto comparesLength32 = [&](
            const AuthorizationFunctionSummary& summary,
            const ApiCallObservation& call) {
        if (!call.resultInfluencesDecision ||
            !call.returnUseVAValid ||
            !call.decisionVAValid)
            return false;
        const Instruction* comparison = authorizationInstructionAt(
            summary.graph, call.returnUseVA,&poll);
        if (!comparison ||
            authorizationLower(comparison->mnemonic,&poll) != "cmp")
            return false;
        const std::vector<std::string> operands =
            authorizationSplitOperands(comparison->operands,&poll);
        if (operands.size() != 2) return false;
        for (const std::string& operand : operands) { poll.tick(); 
            AuthorizationIntegerLiteral literal;
            if (authorizationParseInteger(operand, literal,&poll) &&
                literal.bits == 32)
                return true;
        }
        return false;
    };
    for (const AuthorizationFlow& flow :
         report.authorization.flows) { poll.tick(); 
        if (!flow.localInputFlow ||
            !flow.decisionLocation.functionAddressValid)
            continue;
        const auto found = summaryByFunction.find(
            flow.decisionLocation.functionAddress);
        if (found == summaryByFunction.end()) continue;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[found->second];
        const ApiCallObservation* lengthCall = nullptr;
        const ApiCallObservation* hexCall = nullptr;
        for (const ApiCallObservation& call :
             summary.annotations.apiCalls) { poll.tick(); 
            std::string dll, name;
            if (!normalizedImportedCall(call, dll, name) ||
                !knownCrt(dll) || call.arguments.empty())
                continue;
            if ((name == "strlen" || name == "wcslen" ||
                 name == "lstrlena" || name == "lstrlenw") &&
                comparesLength32(summary, call) &&
                sameInputLineage(summary, flow, call,
                                 call.arguments.front()))
                lengthCall = &call;
            if ((name == "isxdigit" || name == "iswxdigit") &&
                sameInputLineage(summary, flow, call,
                                 call.arguments.front()))
                hexCall = &call;
        }
        if (!lengthCall) continue;
        const AuthorizationLocation location =
            authorizationLocation(
                *passInputs.bin, lengthCall->returnUseVA,
                lengthCall->returnUseVAValid,
                summary.address, true, summary.name,&poll);
        const bool hasHexPredicate = hexCall != nullptr;
        const std::string label = hasHexPredicate
            ? "candidate key format: 32 hexadecimal characters"
            : "candidate key length: 32 characters";
        const std::string evidence = hasHexPredicate
            ? "the exact local-input lineage reaches a length == 32 branch and an exact CRT hex-digit predicate; bounded analysis did not prove that the predicate dominates every one of the 32 characters"
            : "the exact local-input lineage reaches a length == 32 branch; a complete per-character hexadecimal constraint was not proved";
        appendStage(
            AuthorizationTrailStageKind::FormatValidation,
            AuthorizationTrailEvidenceKind::FormatConstraint,
            location, label, evidence,
            hasHexPredicate ? 0.84f : 0.72f,
            false, 0);
        appendConclusion(
            AuthorizationTrailConclusionKind::LocalFormatValid,
            AuthorizationTrailEvidenceKind::FormatConstraint,
            location, evidence,
            hasHexPredicate ? 0.84f : 0.72f,
            false);
    }

    // Endpoint/request evidence describes transport only. It is
    // deliberately also the weakest ServerAccepted evidence so
    // the conclusion card cannot confuse a request with reply
    // acceptance.
    uint32_t requestOrder = 0;
    bool emittedTransportConclusion = false;
    for (const CrackmeTriageEndpoint& endpoint :
         report.endpoints) { poll.tick(); 
        std::string label = endpoint.display;
        if (!endpoint.paths.empty()) label += endpoint.paths.front();
        const std::string evidence =
            endpoint.honestyLabel.empty()
                ? "endpoint/request literal is correlated with exact networking APIs"
                : endpoint.honestyLabel;
        const float endpointConfidence =
            endpoint.confidence == CrackmeTriageConfidence::High
                ? 0.9f
                : endpoint.confidence ==
                      CrackmeTriageConfidence::Medium
                    ? 0.7f : 0.5f;
        AuthorizationLocation conclusionLocation;
        if (endpoint.sources.empty()) {
            appendStage(
                AuthorizationTrailStageKind::RemoteRequest,
                AuthorizationTrailEvidenceKind::TransportOperation,
                {}, label, evidence, endpointConfidence, false,
                requestOrder++);
        } else {
            for (const CrackmeTriageLiteralSource& source :
                 endpoint.sources) { poll.tick(); 
                const AuthorizationLocation location =
                    literalLocation(source);
                if (!conclusionLocation.addressValid &&
                    !conclusionLocation.fileOffsetValid)
                    conclusionLocation = location;
                appendStringAnchor(
                    AuthorizationTrailStringAnchorKind::Endpoint,
                    label, source,
                    "retained endpoint literal occurrence; every retained whole-image xref is listed independently");
                appendStage(
                    AuthorizationTrailStageKind::RemoteRequest,
                    AuthorizationTrailEvidenceKind::TransportOperation,
                    location, label, evidence,
                    endpointConfidence,
                    !source.textTruncated,
                    requestOrder++);
            }
        }
        if (!emittedTransportConclusion) {
            appendConclusion(
                AuthorizationTrailConclusionKind::ServerAccepted,
                AuthorizationTrailEvidenceKind::TransportOperation,
                conclusionLocation,
                "a remote request path exists; this is not evidence that the server accepted the supplied key",
                0.45f, true);
            emittedTransportConclusion = true;
        }
    }
    for (const CrackmeTriageRoute& route : report.routes) { poll.tick(); 
        if (route.sources.empty()) {
            appendStage(
                AuthorizationTrailStageKind::RemoteRequest,
                AuthorizationTrailEvidenceKind::TransportOperation,
                {}, route.path,
                "request route literal correlated with the network trail",
                0.8f, false, requestOrder++);
            continue;
        }
        for (const CrackmeTriageLiteralSource& source :
             route.sources) { poll.tick(); 
            const AuthorizationLocation location =
                literalLocation(source);
            appendStringAnchor(
                AuthorizationTrailStringAnchorKind::Route,
                route.path, source,
                "retained request-route literal occurrence; every retained whole-image xref is listed independently");
            appendStage(
                AuthorizationTrailStageKind::RemoteRequest,
                AuthorizationTrailEvidenceKind::TransportOperation,
                location, route.path,
                "request route literal correlated with the network trail",
                0.8f, !source.textTruncated,
                requestOrder++);
        }
    }

    for (const NetworkArtifact& artifact : report.artifacts) { poll.tick(); 
        if (artifact.kind != NetworkArtifactKind::License &&
            artifact.kind != NetworkArtifactKind::Validation &&
            artifact.kind != NetworkArtifactKind::Authentication &&
            artifact.kind != NetworkArtifactKind::Success &&
            artifact.kind != NetworkArtifactKind::Failure &&
            artifact.kind != NetworkArtifactKind::ReplyMarker)
            continue;
        AuthorizationTrailStringAnchorKind anchorKind =
            AuthorizationTrailStringAnchorKind::ValidationArtifact;
        if (artifact.kind == NetworkArtifactKind::License)
            anchorKind =
                AuthorizationTrailStringAnchorKind::LicenseArtifact;
        else if (artifact.kind ==
                 NetworkArtifactKind::Authentication)
            anchorKind = AuthorizationTrailStringAnchorKind::AuthenticationArtifact;
        else if (artifact.kind == NetworkArtifactKind::Success)
            anchorKind =
                AuthorizationTrailStringAnchorKind::SuccessArtifact;
        else if (artifact.kind == NetworkArtifactKind::Failure)
            anchorKind =
                AuthorizationTrailStringAnchorKind::FailureArtifact;
        else if (artifact.kind ==
                 NetworkArtifactKind::ReplyMarker)
            anchorKind = AuthorizationTrailStringAnchorKind::ReplyMarkerArtifact;
        const std::string evidence =
            artifact.honestyLabel.empty()
                ? "authorization-related literal; parsing/data flow is not yet proved"
                : artifact.honestyLabel;
        const float artifactConfidence =
            artifact.confidence == CrackmeTriageConfidence::High
                ? 0.85f : 0.6f;
        if (artifact.sources.empty()) {
            appendStage(
                AuthorizationTrailStageKind::EntitlementParsing,
                AuthorizationTrailEvidenceKind::Generic,
                {}, artifact.value, evidence,
                artifactConfidence, false, 0);
            continue;
        }
        for (const CrackmeTriageLiteralSource& source :
             artifact.sources) { poll.tick(); 
            const AuthorizationLocation location =
                literalLocation(source);
            appendStringAnchor(
                anchorKind, artifact.value, source,
                "retained authorization-artifact literal occurrence; every retained whole-image xref is listed independently");
            appendStage(
                AuthorizationTrailStageKind::EntitlementParsing,
                AuthorizationTrailEvidenceKind::Generic,
                location, artifact.value, evidence,
                artifactConfidence,
                !source.textTruncated, 0);
        }
    }

    for (const AuthorizationFlow& flow :
         report.authorization.flows) { poll.tick(); 
        if (!flow.networkReplyFlowIndexValid) continue;
        const bool asymmetric =
            (flow.takenPath.outcome ==
                 AuthorizationOutcome::LikelyAllow &&
             flow.fallthroughPath.outcome ==
                 AuthorizationOutcome::LikelyDeny) ||
            (flow.fallthroughPath.outcome ==
                 AuthorizationOutcome::LikelyAllow &&
             flow.takenPath.outcome ==
                 AuthorizationOutcome::LikelyDeny);
        const bool complete = asymmetric &&
            flow.provenanceComplete &&
            flow.takenPath.complete &&
            flow.fallthroughPath.complete;
        const AuthorizationLocation location =
            flow.comparisonLocation.addressValid
                ? flow.comparisonLocation
                : flow.decisionLocation;
        if (complete) {
            appendStage(
                AuthorizationTrailStageKind::EntitlementParsing,
                AuthorizationTrailEvidenceKind::ReplyContentAcceptance,
                location, "reply-content authorization decision",
                flow.honestyLabel, flow.confidence, true, 1);
            appendConclusion(
                AuthorizationTrailConclusionKind::ServerAccepted,
                AuthorizationTrailEvidenceKind::ReplyContentAcceptance,
                location,
                "network reply contents reach an asymmetric likely-allow/likely-deny application branch",
                flow.confidence, true);
        }
    }

    std::unordered_set<size_t> linkedStateOperations;
    for (const AuthorizationFlow& flow :
         report.authorization.flows) { poll.tick(); 
        for (size_t index : flow.linkedStateWriteIndices)
            { poll.tick(); linkedStateOperations.insert(index); }
        for (size_t index : flow.linkedStartupReadIndices)
            { poll.tick(); linkedStateOperations.insert(index); }
    }
    for (size_t index = 0;
         index < report.authorization.stateOperations.size();
         ++index) { poll.tick(); 
        const PersistentStateOperation& operation =
            report.authorization.stateOperations[index];
        const bool exactLinked = operation.operationComplete &&
            operation.identity.exact &&
            linkedStateOperations.count(index) != 0;
        appendStage(
            AuthorizationTrailStageKind::StatePersistence,
            exactLinked
                ? AuthorizationTrailEvidenceKind::PersistentState
                : AuthorizationTrailEvidenceKind::Generic,
            operation.location,
            operation.identity.display.empty()
                ? std::string(PersistentStateAccessText(
                      operation.access)) +
                      " persistent-state candidate"
                : operation.identity.display,
            operation.evidence, exactLinked ? 0.92f : 0.55f,
            operation.operationComplete, 0);
    }

    // Exact machine-identity APIs are capability evidence at
    // the callsite, never proof of a machine-bound license by
    // themselves. Supported evidence is deliberately narrow:
    // an exact loader-backed API must write a fixed-size direct
    // output through a decoder-proved address, its exact ABI
    // success arm must exclusively reach a loader-backed direct
    // signature verifier, and the unchanged address plus exact
    // extent must reach that verifier's message argument. The
    // verifier's documented success arm must then exclusively
    // reach an exact protected operation while already on a
    // strong authorization allow path. Any missing CFG,
    // ownership, annotation, or bounded-lineage scope prevents
    // MachineIdentityFlow from being published.
    auto observedArgument = [&](
            const ApiCallObservation& call,
            uint8_t index) -> const ApiArgumentObservation* {
        const auto found = std::find_if(
            call.arguments.begin(), call.arguments.end(),
            [&](const ApiArgumentObservation& argument) {
                return argument.index == index;
            });
        return found == call.arguments.end() ? nullptr : &*found;
    };
    auto directRequestPayloadArgument = [&](
            const NetworkApiMatch& network)
            -> std::optional<uint8_t> {
        // Composite WSABUF/INTERNET_BUFFERS and file-handle
        // transports are deliberately omitted: the current
        // expression model cannot prove their nested payload.
        if (network.normalizedName == "send" ||
            network.normalizedName == "sendto" ||
            network.normalizedName == "winhttpwritedata" ||
            network.normalizedName == "internetwritefile")
            return 1;
        if (network.normalizedName == "winhttpsendrequest")
            return 3; // lpOptional; argument 4 is its byte count
        if (network.normalizedName == "httpsendrequest")
            return 3;
        return std::nullopt;
    };
    struct MachineAddressIdentity {
        std::string baseRegister;
        int64_t displacement = 0;
        bool valid = false;
    };
    struct MachineArmOwnership {
        AuthorizationBooleanBranchDestinations branch;
        size_t decisionBlock =
            (std::numeric_limits<size_t>::max)();
        bool proved = false;
        bool scopeComplete = true;
    };
    struct MachineLineageResult {
        bool proved = false;
        bool scopeComplete = true;
    };
    struct MachineAuthorizationSink {
        const Instruction* operation = nullptr;
        std::string operationLabel;
        bool proved = false;
        bool scopeComplete = true;
    };
    auto stableMachineAddressBase = [&](std::string value) {
        value = authorizationExpressionKey(std::move(value),&poll);
        static constexpr std::string_view stable[] = {
            "rsp", "rbp", "rbx", "rsi", "rdi",
            "r12", "r13", "r14", "r15"
        };
        return std::find(std::begin(stable), std::end(stable),
                         value) != std::end(stable);
    };
    auto instructionWritesRegister = [&] (
            const Instruction& instruction,
            std::string_view wanted) {
        for (const std::string& name :
             instruction.registersWritten)
            { poll.tick(); if (authorizationExpressionKey(name,&poll) == wanted)
                return true; }
        for (const TypedOperand& operand :
             instruction.typedOperands)
            { poll.tick(); if (operand.kind == OperandKind::Register &&
                OperandWrites(operand.access) &&
                authorizationExpressionKey(
                    operand.registerName,&poll) == wanted)
                return true; }
        const std::vector<std::string> operands =
            authorizationSplitOperands(instruction.operands,&poll);
        if (operands.empty() || operands.front() != wanted)
            return false;
        const std::string mnemonic =
            authorizationLower(instruction.mnemonic,&poll);
        return mnemonic == "mov" || mnemonic == "movzx" ||
            mnemonic == "movsx" || mnemonic == "movsxd" ||
            mnemonic == "lea" || mnemonic == "xor" ||
            mnemonic == "sub" || mnemonic == "add" ||
            mnemonic == "and" || mnemonic == "or" ||
            mnemonic == "pop";
    };
    auto exactAddressArgument = [&] (
            const AuthorizationFunctionSummary& summary,
            const ApiCallObservation& call,
            const ApiArgumentObservation* argument) {
        MachineAddressIdentity result;
        if (passInputs.decoder.arch != Arch::X64 || !argument ||
            !argument->sourceIsAddress ||
            argument->abiLocation.empty() || !call.callVAValid)
            return result;
        const std::string argumentRegister =
            authorizationExpressionKey(argument->abiLocation,&poll);
        if (authorizationRegisterWidthBits(argumentRegister,&poll) !=
            64)
            return result;
        const BasicBlock* block = authorizationBlockForAddress(
            summary.graph, call.callVA,&poll);
        if (!block) return result;
        size_t callIndex = block->insns.size();
        for (size_t i = 0; i < block->insns.size(); ++i)
            { poll.tick(); if (block->insns[i].address == call.callVA) {
                callIndex = i;
                break;
            } }
        if (callIndex >= block->insns.size()) return result;
        for (size_t cursor = callIndex; cursor-- > 0;) { poll.tick(); 
            const Instruction& producer = block->insns[cursor];
            if (!instructionWritesRegister(
                    producer, argumentRegister))
                continue;
            if (authorizationLower(producer.mnemonic,&poll) != "lea" ||
                producer.typedOperands.size() < 2)
                return result;
            const TypedOperand& destination =
                producer.typedOperands[0];
            const TypedOperand& source = producer.typedOperands[1];
            if (destination.kind != OperandKind::Register ||
                authorizationExpressionKey(
                    destination.registerName,&poll) !=
                    argumentRegister ||
                source.kind != OperandKind::Memory ||
                !source.segmentRegister.empty() ||
                !source.indexRegister.empty() ||
                source.pcRelative ||
                !source.displacementValid ||
                !stableMachineAddressBase(source.baseRegister))
                return result;
            const std::string observed =
                authorizationExpressionKey(
                    argument->sourceExpression.empty()
                        ? argument->renderedValue
                        : argument->sourceExpression,&poll);
            const std::string decoded =
                authorizationExpressionKey(
                    authorizationRawOperand(
                        producer.operands, 1,&poll),&poll);
            if (observed.empty() || decoded.empty() ||
                observed != decoded)
                return result;
            result.baseRegister = authorizationExpressionKey(
                source.baseRegister,&poll);
            result.displacement = source.displacement;
            result.valid = true;
            return result;
        }
        return result;
    };
    auto exactMachineOutputBytes = [&](
            const MachineIdentityApiOutput& output)
            -> std::optional<size_t> {
        // The catalog currently has one fixed-width directly
        // written scalar: a DWORD volume serial. Text buffers
        // require a post-call count proof, structure members
        // require member/length lineage, and firmware bytes use
        // a return count. Those intentionally remain Candidate.
        if (output.extent ==
                MachineIdentityOutputExtent::FixedWidthScalar &&
            output.encoding ==
                MachineIdentityDataEncoding::Unsigned32)
            return 4;
        return std::nullopt;
    };
    auto machineSuccessOwns = [&] (
            const AuthorizationFunctionSummary& summary,
            const ApiCallObservation& source,
            const MachineIdentityApiMatch& machine,
            uint64_t sinkAddress) {
        MachineArmOwnership result;
        if (!summary.graph.complete ||
            !summary.annotations.complete ||
            summary.annotations.ownershipTruncated) {
            result.scopeComplete = false;
            return result;
        }
        if (!source.callVAValid || sinkAddress <= source.callVA ||
            !source.resultInfluencesDecision ||
            !source.returnUseVAValid ||
            !source.decisionVAValid ||
            !(source.callVA < source.returnUseVA &&
              source.returnUseVA < source.decisionVA &&
              source.decisionVA < sinkAddress))
            return result;
        AuthorizationTrailBooleanContract contract =
            AuthorizationTrailBooleanContract::Unknown;
        switch (machine.returnRule) {
        case MachineIdentityReturnRule::NonzeroBoolIsSuccess:
            contract = AuthorizationTrailBooleanContract::NonzeroIsTrue;
            break;
        case MachineIdentityReturnRule::ZeroErrorCodeIsSuccess:
            contract = AuthorizationTrailBooleanContract::ZeroIsTrue;
            break;
        case MachineIdentityReturnRule::ByteCountOrRequiredSize:
            // A positive firmware-table result can be only the
            // required-size query.  No supported output flow is
            // formed without a runtime buffer/capacity proof.
            return result;
        }
        result.branch =
            authorizationBooleanDestinations(
                summary.graph, source, contract,&poll);
        // Every catalogued Win32 machine API returns a 32-bit
        // BOOL, DWORD, or LONG status even under the x64 ABI.
        if (!result.branch.complete ||
            !result.branch.trueDestinationValid ||
            !result.branch.falseDestinationValid ||
            result.branch.comparedWidthBits != 32)
            return result;
        const BasicBlock* sink = authorizationBlockForAddress(
            summary.graph, sinkAddress,&poll);
        const BasicBlock* decision =
            authorizationBlockForAddress(
                summary.graph, source.decisionVA,&poll);
        if (!sink || !decision) {
            result.scopeComplete = false;
            return result;
        }
        const size_t sinkBlock = static_cast<size_t>(
            sink - summary.graph.blocks.data());
        result.decisionBlock = static_cast<size_t>(
            decision - summary.graph.blocks.data());
        constexpr size_t kMachineReachabilityBlocks = 128;
        const AuthorizationReachability success =
            authorizationReachableBlocks(
                summary.graph, result.branch.trueDestination,
                true, result.decisionBlock,
                kMachineReachabilityBlocks,&poll);
        const AuthorizationReachability failure =
            authorizationReachableBlocks(
                summary.graph, result.branch.falseDestination,
                true, result.decisionBlock,
                kMachineReachabilityBlocks,&poll);
        result.scopeComplete = success.complete && failure.complete;
        result.proved = result.scopeComplete &&
            success.blocks.count(sinkBlock) != 0 &&
            failure.blocks.count(sinkBlock) == 0;
        return result;
    };
    auto exactMemoryWritePreserves = [&] (
            const Instruction& instruction,
            const MachineAddressIdentity& storage,
            size_t storageBytes) {
        bool sawTypedMemoryWrite = false;
        for (const TypedOperand& operand :
             instruction.typedOperands) { poll.tick(); 
            if (operand.kind != OperandKind::Memory ||
                !OperandWrites(operand.access))
                continue;
            sawTypedMemoryWrite = true;
            if (!operand.segmentRegister.empty() ||
                !operand.indexRegister.empty() ||
                operand.pcRelative ||
                !operand.displacementValid ||
                !operand.widthBits ||
                (operand.widthBits % 8) != 0 ||
                authorizationExpressionKey(
                    operand.baseRegister,&poll) !=
                    storage.baseRegister)
                return false;
            const uint64_t bytes = operand.widthBits / 8;
            if (!bytes || bytes >
                    static_cast<uint64_t>(INT64_MAX) ||
                operand.displacement >
                    INT64_MAX - static_cast<int64_t>(bytes) ||
                storage.displacement >
                    INT64_MAX -
                        static_cast<int64_t>(storageBytes))
                return false;
            const int64_t writeEnd = operand.displacement +
                static_cast<int64_t>(bytes);
            const int64_t storageEnd = storage.displacement +
                static_cast<int64_t>(storageBytes);
            if (operand.displacement < storageEnd &&
                storage.displacement < writeEnd)
                return false;
        }
        if (sawTypedMemoryWrite) return true;
        if (instruction.isRepString) return false;
        const std::vector<std::string> operands =
            authorizationSplitOperands(instruction.operands,&poll);
        const std::string mnemonic =
            authorizationLower(instruction.mnemonic,&poll);
        if (!operands.empty() &&
            operands.front().find('[') != std::string::npos &&
            mnemonic != "cmp" && mnemonic != "test" &&
            mnemonic != "lea")
            return false;
        return true;
    };
    auto machineAddressMustReach = [&] (
            const AuthorizationFunctionSummary& summary,
            const MachineArmOwnership& ownership,
            const MachineAddressIdentity& storage,
            size_t storageBytes, uint64_t sinkAddress) {
        MachineLineageResult result;
        if (!ownership.proved || !ownership.scopeComplete ||
            !storage.valid || !storageBytes ||
            !summary.graph.complete ||
            ownership.decisionBlock >=
                summary.graph.blocks.size()) {
            result.scopeComplete = ownership.scopeComplete &&
                summary.graph.complete;
            return result;
        }
        const BasicBlock* first = authorizationBlockForAddress(
            summary.graph, ownership.branch.trueDestination,&poll);
        if (!first) {
            result.scopeComplete = false;
            return result;
        }
        struct State { size_t block = 0; bool dirty = false; };
        std::deque<State> queue;
        queue.push_back({static_cast<size_t>(
            first - summary.graph.blocks.data()), false});
        std::unordered_set<size_t> visited;
        bool cleanReached = false;
        bool dirtyReached = false;
        constexpr size_t kMachineLineageStates = 128;
        size_t states = 0;
        while (!queue.empty()) { poll.tick(); 
            if (states++ >= kMachineLineageStates) {
                result.scopeComplete = false;
                break;
            }
            State state = queue.front();
            queue.pop_front();
            if (state.block >= summary.graph.blocks.size()) {
                result.scopeComplete = false;
                continue;
            }
            const size_t key = state.block * 2u +
                static_cast<size_t>(state.dirty);
            if (!visited.insert(key).second) continue;
            if (state.block == ownership.decisionBlock) continue;
            const BasicBlock& block =
                summary.graph.blocks[state.block];
            bool reachedSink = false;
            for (const Instruction& instruction : block.insns) { poll.tick(); 
                if (state.block == static_cast<size_t>(
                        first - summary.graph.blocks.data()) &&
                    instruction.address <
                        ownership.branch.trueDestination)
                    continue;
                if (instruction.address == sinkAddress) {
                    reachedSink = true;
                    if (state.dirty) dirtyReached = true;
                    else cleanReached = true;
                    break;
                }
                if (instruction.address > sinkAddress &&
                    block.start <= sinkAddress &&
                    sinkAddress < block.end)
                    break;
                if (instruction.isCall ||
                    instructionWritesRegister(
                        instruction, storage.baseRegister) ||
                    !exactMemoryWritePreserves(
                        instruction, storage, storageBytes))
                    state.dirty = true;
            }
            if (reachedSink) continue;
            for (size_t successor : block.succ) { poll.tick(); 
                if (successor >= summary.graph.blocks.size()) {
                    result.scopeComplete = false;
                    continue;
                }
                queue.push_back({successor, state.dirty});
            }
        }
        result.proved = result.scopeComplete && cleanReached &&
            !dirtyReached;
        return result;
    };
    auto persistentStateCallsite = [&] (uint64_t address) {
        return std::any_of(
            report.authorization.stateOperations.begin(),
            report.authorization.stateOperations.end(),
            [&](const PersistentStateOperation& operation) {
                return operation.location.addressValid &&
                    operation.location.address == address;
            });
    };
    auto verifierAuthorizationSink = [&] (
            const AuthorizationFunctionSummary& summary,
            const ApiCallObservation& verifierCall,
            const VerificationApiMatch& verifier) {
        MachineAuthorizationSink result;
        if (!summary.graph.complete ||
            !summary.annotations.complete ||
            summary.annotations.ownershipTruncated) {
            result.scopeComplete = false;
            return result;
        }
        if (!verifier.directSignatureVerdict ||
            !verifierCall.callVAValid ||
            !verifierCall.resultInfluencesDecision ||
            !verifierCall.returnUseVAValid ||
            !verifierCall.decisionVAValid ||
            !(verifierCall.callVA <
                  verifierCall.returnUseVA &&
              verifierCall.returnUseVA <
                  verifierCall.decisionVA))
            return result;
        bool allowScopeComplete = true;
        if (!provenAllowPathContains(
                summary, verifierCall.callVA, true,
                allowScopeComplete)) {
            result.scopeComplete = allowScopeComplete;
            return result;
        }
        AuthorizationTrailBooleanContract contract =
            AuthorizationTrailBooleanContract::Unknown;
        switch (verifier.returnRule) {
        case VerificationReturnRule::ZeroIsVerified:
            contract =
                AuthorizationTrailBooleanContract::ZeroIsTrue;
            break;
        case VerificationReturnRule::NonzeroIsVerified:
            contract =
                AuthorizationTrailBooleanContract::NonzeroIsTrue;
            break;
        case VerificationReturnRule::OneIsVerified:
            contract =
                AuthorizationTrailBooleanContract::OneIsTrue;
            break;
        }
        const AuthorizationBooleanBranchDestinations branch =
            authorizationBooleanDestinations(
                summary.graph, verifierCall, contract,&poll);
        // These verifier catalogs return int/NTSTATUS/LONG;
        // using AL or comparing an x64 pointer-width value is
        // not an exact observation of that ABI contract.
        if (!branch.complete ||
            !branch.trueDestinationValid ||
            !branch.falseDestinationValid ||
            branch.comparedWidthBits != 32)
            return result;
        const BasicBlock* decision =
            authorizationBlockForAddress(
                summary.graph, verifierCall.decisionVA,&poll);
        if (!decision) {
            result.scopeComplete = false;
            return result;
        }
        const size_t forbidden = static_cast<size_t>(
            decision - summary.graph.blocks.data());
        constexpr size_t kVerifierReachabilityBlocks = 128;
        const AuthorizationReachability verified =
            authorizationReachableBlocks(
                summary.graph, branch.trueDestination, true,
                forbidden, kVerifierReachabilityBlocks,&poll);
        const AuthorizationReachability rejected =
            authorizationReachableBlocks(
                summary.graph, branch.falseDestination, true,
                forbidden, kVerifierReachabilityBlocks,&poll);
        result.scopeComplete = allowScopeComplete &&
            verified.complete && rejected.complete;
        if (!result.scopeComplete) return result;
        for (size_t blockIndex : verified.blocks) { poll.tick(); 
            if (rejected.blocks.count(blockIndex) ||
                blockIndex >= summary.graph.blocks.size())
                continue;
            for (const Instruction& instruction :
                 summary.graph.blocks[blockIndex].insns) { poll.tick(); 
                if (!instruction.isCall ||
                    instruction.address <=
                        verifierCall.decisionVA)
                    continue;
                uint64_t target = 0;
                std::string label;
                if (!TryGetDirectTarget(instruction, target) ||
                    !exactProtectedImport(target, label) ||
                    persistentStateCallsite(
                        instruction.address))
                    continue;
                if (!result.operation ||
                    instruction.address <
                        result.operation->address) {
                    result.operation = &instruction;
                    result.operationLabel = std::move(label);
                }
            }
        }
        result.proved = result.operation != nullptr;
        return result;
    };
    struct PendingMachineFlow {
        AuthorizationLocation location;
        std::string evidence;
    };
    struct MachineSource {
        size_t summaryIndex = 0;
        const ApiCallObservation* call = nullptr;
        MachineIdentityApiMatch api;
        MachineIdentityApiOutput output;
        MachineAddressIdentity storage;
        size_t outputBytes = 0;
        std::string qualified;
    };
    constexpr size_t kMachineLineageComparisonLimit = 4096;
    size_t machineLineageComparisons = 0;
    bool machineApiObserved = false;
    bool machineProofScopeComplete =
        !candidateFunctionsTruncated &&
        triage.functionOwnershipComplete &&
        triage.callEdgesComplete &&
        report.authorization.completeness.complete;
    std::vector<MachineSource> machineSources;
    std::vector<PendingMachineFlow> pendingMachineFlows;
    for (size_t summaryIndex = 0;
         summaryIndex < authorizationSummaries.size();
         ++summaryIndex) { poll.tick(); 
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryIndex];
        for (const ApiCallObservation& source :
             summary.annotations.apiCalls) { poll.tick(); 
            const auto machine = machineIdentityFor(source);
            if (!machine) continue;
            machineApiObserved = true;
            const bool summaryComplete =
                summary.graph.complete &&
                summary.annotations.complete &&
                !summary.annotations.ownershipTruncated;
            machineProofScopeComplete &= summaryComplete;
            const AuthorizationLocation sourceLocation =
                authorizationLocation(
                    *passInputs.bin, source.callVA,
                    source.callVAValid, summary.address, true,
                    summary.name,&poll);
            const std::string qualified = machine->dll + "!" +
                machine->canonicalName;
            appendConclusion(
                AuthorizationTrailConclusionKind::MachineBound,
                AuthorizationTrailEvidenceKind::MachineIdentityCapability,
                sourceLocation,
                qualified + " can produce " +
                    (machine->outputs.empty()
                         ? std::string("machine-identity material")
                         : std::string(MachineIdentityOutputKindText(
                               machine->outputs.front().kind))) +
                    "; catalog caveat: " + machine->meaning +
                    "; exact call presence is capability only and does not prove successful output or authorization use",
                0.68f, source.callVAValid && summaryComplete);

            for (const MachineIdentityApiOutput& output :
                 machine->outputs) { poll.tick(); 
                const auto outputBytes =
                    exactMachineOutputBytes(output);
                if (!outputBytes) continue;
                const ApiArgumentObservation* outputArgument =
                    observedArgument(source,
                                     output.argumentIndex);
                const MachineAddressIdentity storage =
                    exactAddressArgument(
                        summary, source, outputArgument);
                if (!storage.valid) continue;
                if(machineSources.size()>=kMachineLineageComparisonLimit) {
                    machineProofScopeComplete=false;continue;
                }
                machineSources.push_back({
                    summaryIndex, &source, *machine, output,
                    storage, *outputBytes, qualified
                });
            }
        }
    }

    for (const MachineSource& machineSource : machineSources) { poll.tick(); 
        if (!machineProofScopeComplete) break;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[
                machineSource.summaryIndex];
        const ApiCallObservation& source =
            *machineSource.call;
        for (const ApiCallObservation& sink :
             summary.annotations.apiCalls) { poll.tick(); 
            if (!sink.callVAValid ||
                sink.callVA <= source.callVA)
                continue;
            if (machineLineageComparisons++ >=
                kMachineLineageComparisonLimit) {
                machineProofScopeComplete = false;
                break;
            }
            const MachineArmOwnership ownership =
                machineSuccessOwns(
                    summary, source, machineSource.api,
                    sink.callVA);
            machineProofScopeComplete &=
                ownership.scopeComplete;
            if (!ownership.proved) continue;

                    const auto network = networkFor(sink);
                    if (network &&
                        network->stage == NetworkStage::Write) {
                        const auto payloadIndex =
                            directRequestPayloadArgument(*network);
                        const ApiArgumentObservation* payload =
                            payloadIndex
                                ? observedArgument(sink,
                                                   *payloadIndex)
                                : nullptr;
                        const MachineAddressIdentity payloadStorage =
                            exactAddressArgument(
                                summary, sink, payload);
                        const MachineLineageResult lineage =
                            payloadStorage.valid &&
                                    payloadStorage.baseRegister ==
                                        machineSource.storage.baseRegister &&
                                    payloadStorage.displacement ==
                                        machineSource.storage.displacement
                                ? machineAddressMustReach(
                                      summary, ownership,
                                      machineSource.storage,
                                      machineSource.outputBytes,
                                      sink.callVA)
                                : MachineLineageResult{};
                        machineProofScopeComplete &=
                            lineage.scopeComplete;
                        if (payload && lineage.proved) {
                            appendConclusion(
                                AuthorizationTrailConclusionKind::MachineBound,
                                AuthorizationTrailEvidenceKind::MachineIdentityCapability,
                                authorizationLocation(
                                    *passInputs.bin, sink.callVA, true,
                                    summary.address, true,
                                    summary.name,&poll),
                                std::string(MachineIdentityOutputKindText(
                                    machineSource.output.kind)) +
                                    " from " + machineSource.qualified +
                                    " reaches the direct payload argument of " +
                                    network->dll + "!" +
                                    network->canonicalName +
                                    " as an unchanged " +
                                    std::to_string(
                                        machineSource.outputBytes) +
                                    "-byte direct output only on the exact API-success arm; catalog caveat: " +
                                    machineSource.api.meaning +
                                    "; request inclusion alone does not prove the server signed or enforced that identity",
                                0.82f,
                                machineProofScopeComplete);
                        }
                    }

                    const auto verifier =
                        loaderVerificationFor(sink);
                    if (!verifier ||
                        !verifier->directSignatureVerdict ||
                        !sink.resultInfluencesDecision ||
                        !sink.decisionVAValid)
                        continue;
                    const ApiArgumentObservation* message = nullptr;
                    const ApiArgumentObservation* messageLength =
                        nullptr;
                    for (const VerificationApiArgument& role :
                         verifier->arguments) { poll.tick(); 
                        if (role.role ==
                            VerificationArgumentRole::DigestOrMessage)
                            message = observedArgument(
                                sink, role.index);
                        else if (role.role ==
                            VerificationArgumentRole::DigestOrMessageLength)
                            messageLength = observedArgument(
                                sink, role.index);
                    }
                    if (!message || !messageLength ||
                        !messageLength->immediateValid ||
                        messageLength->immediate !=
                            machineSource.outputBytes)
                        continue;
                    const MachineAddressIdentity messageStorage =
                        exactAddressArgument(
                            summary, sink, message);
                    if (!messageStorage.valid ||
                        messageStorage.baseRegister !=
                            machineSource.storage.baseRegister ||
                        messageStorage.displacement !=
                            machineSource.storage.displacement)
                        continue;
                    const MachineLineageResult lineage =
                        machineAddressMustReach(
                            summary, ownership,
                            machineSource.storage,
                            machineSource.outputBytes,
                            sink.callVA);
                    machineProofScopeComplete &=
                        lineage.scopeComplete;
                    if (!lineage.proved) continue;
                    const MachineAuthorizationSink authSink =
                        verifierAuthorizationSink(
                            summary, sink, *verifier);
                    machineProofScopeComplete &=
                        authSink.scopeComplete;
                    if (!authSink.proved) continue;
                    if(pendingMachineFlows.size()>=trail.limits.maxConclusionEvidence) {
                        machineProofScopeComplete=false;continue;
                    }
                    pendingMachineFlows.push_back({
                        authorizationLocation(
                            *passInputs.bin, sink.callVA, true,
                            summary.address, true,
                            summary.name,&poll),
                        std::string(MachineIdentityOutputKindText(
                            machineSource.output.kind)) +
                            " from " + machineSource.qualified +
                            " is a decoder-proved direct " +
                            std::to_string(
                                machineSource.outputBytes) +
                            "-byte output; the exact 32-bit API-success arm preserves its address and bytes without an intervening overwrite or unknown call into the exact message/digest argument and compatible length of " +
                            verifier->dll + "!" +
                            verifier->canonicalName +
                            "; that verifier's exact documented 32-bit success arm alone reaches " +
                            authSink.operationLabel +
                            " on a strong authorization allow path; catalog caveat: " +
                            machineSource.api.meaning
                    });
        }
    }
    if (machineProofScopeComplete) {
        for (const PendingMachineFlow& flow :
             pendingMachineFlows) { poll.tick(); 
            appendConclusion(
                AuthorizationTrailConclusionKind::MachineBound,
                AuthorizationTrailEvidenceKind::MachineIdentityFlow,
                flow.location, flow.evidence, 0.98f, true);
        }
    } else if (machineApiObserved) {
        trail.completeness.conclusionEvidenceComplete = false;
    }

    // Exact verifier contracts distinguish cryptographic API
    // presence from a verifier return which actually controls
    // an authorization branch. A supported result additionally
    // requires reply-buffer lineage into the verifier's message
    // or signature argument.
    for (const AuthorizationFunctionSummary& summary :
         authorizationSummaries) { poll.tick(); 
        for (const ApiCallObservation& call :
             summary.annotations.apiCalls) { poll.tick(); 
            const auto verifier = verificationFor(call);
            if (!verifier) continue;
            const AuthorizationLocation location =
                authorizationLocation(
                    *passInputs.bin, call.callVA,
                    call.callVAValid, summary.address, true,
                    summary.name,&poll);
            const std::string qualified = verifier->dll + "!" +
                verifier->canonicalName;
            appendStage(
                AuthorizationTrailStageKind::CryptoVerification,
                AuthorizationTrailEvidenceKind::CryptoPrimitivePresence,
                location, qualified,
                verifier->meaning +
                    "; import/call presence alone is not an entitlement verdict",
                0.72f, call.callVAValid, 0);
            appendConclusion(
                AuthorizationTrailConclusionKind::SignatureVerified,
                AuthorizationTrailEvidenceKind::CryptoPrimitivePresence,
                location,
                qualified +
                    " is called, but static presence alone does not prove which data was verified or the runtime result",
                0.6f, true);

            if (!verifier->directSignatureVerdict ||
                !call.callVAValid ||
                !call.resultInfluencesDecision ||
                !call.decisionVAValid)
                continue;
            bool replyArgumentLinked = false;
            for (const NetworkReplyDecisionFlow& reply :
                 report.replyDecisionFlows) { poll.tick(); 
                if (!reply.functionAddressValid ||
                    reply.functionAddress != summary.address ||
                    !reply.callsiteValid ||
                    reply.outputExpression.empty() ||
                    reply.callsite >= call.callVA)
                    continue;
                for (const VerificationApiArgument& role :
                     verifier->arguments) { poll.tick(); 
                    if (role.role !=
                            VerificationArgumentRole::DigestOrMessage &&
                        role.role !=
                            VerificationArgumentRole::Signature)
                        continue;
                    const auto argument = std::find_if(
                        call.arguments.begin(),
                        call.arguments.end(),
                        [&](const ApiArgumentObservation& value) {
                            return value.index == role.index;
                        });
                    if (argument == call.arguments.end()) continue;
                    std::string expression =
                        argument->sourceExpression.empty()
                            ? argument->renderedValue
                            : argument->sourceExpression;
                    if (authorizationExpressionsShareLineage(
                            summary.graph, reply.callsite,
                            reply.outputExpression, call.callVA,
                            std::move(expression),64,&poll)) {
                        replyArgumentLinked = true;
                        break;
                    }
                }
                if (replyArgumentLinked) break;
            }
            if (!replyArgumentLinked) continue;
            AuthorizationTrailBooleanContract contract =
                AuthorizationTrailBooleanContract::Unknown;
            switch (verifier->returnRule) {
            case VerificationReturnRule::ZeroIsVerified:
                contract =
                    AuthorizationTrailBooleanContract::ZeroIsTrue;
                break;
            case VerificationReturnRule::NonzeroIsVerified:
                contract =
                    AuthorizationTrailBooleanContract::NonzeroIsTrue;
                break;
            case VerificationReturnRule::OneIsVerified:
                contract =
                    AuthorizationTrailBooleanContract::OneIsTrue;
                break;
            }
            const AuthorizationBooleanBranchDestinations result =
                authorizationBooleanDestinations(
                    summary.graph, call, contract,&poll);
            if (!result.trueDestinationValid ||
                !result.falseDestinationValid)
                continue;
            appendStage(
                AuthorizationTrailStageKind::CryptoVerification,
                AuthorizationTrailEvidenceKind::SignatureVerificationResult,
                location, qualified + " result",
                "an exact reply-buffer value reaches the verifier message/signature argument and the documented verifier result controls a boolean branch",
                0.95f, result.complete, 1);
            appendConclusion(
                AuthorizationTrailConclusionKind::SignatureVerified,
                AuthorizationTrailEvidenceKind::SignatureVerificationResult,
                location,
                "reply data reaches an exact direct-signature verifier and its documented success result controls the static path",
                0.95f, result.complete);
        }
    }

    // Look for an exact 32-hex expected literal only when it is
    // an argument to an exact equality comparator alongside the
    // recovered local input expression. Random hashes elsewhere
    // in the image are intentionally ignored.
    bool embeddedExpectedKey = false;
    for (const AuthorizationFlow& flow :
         report.authorization.flows) { poll.tick(); 
        if (!flow.localInputFlow ||
            !flow.decisionLocation.functionAddressValid)
            continue;
        const auto summaryFound = summaryByFunction.find(
            flow.decisionLocation.functionAddress);
        if (summaryFound == summaryByFunction.end()) continue;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryFound->second];
        const std::string inputExpression =
            authorizationExpressionKey(flow.originExpression,&poll);
        for (const ApiCallObservation& call :
             summary.annotations.apiCalls) { poll.tick(); 
            if (!authorizationEqualityHelper(*passInputs.bin, call,&poll))
                continue;
            bool hasInput = false;
            const ApiArgumentObservation* expected = nullptr;
            for (const ApiArgumentObservation& argument :
                 call.arguments) { poll.tick(); 
                const std::string source =
                    authorizationExpressionKey(
                        argument.sourceExpression.empty()
                            ? argument.renderedValue
                            : argument.sourceExpression,&poll);
                hasInput |= !inputExpression.empty() &&
                    (source == inputExpression ||
                     authorizationTokenContains(
                         source, inputExpression,&poll));
                if (authorizationIsHexToken32(
                        argument.stringLiteral,&poll))
                    expected = &argument;
            }
            if (!hasInput || !expected) continue;
            const AuthorizationLocation location =
                authorizationLocation(
                    *passInputs.bin,
                    expected->referencedAddressValid
                        ? expected->referencedAddress
                        : call.callVA,
                    expected->referencedAddressValid ||
                        call.callVAValid,
                    summary.address, true, summary.name,&poll);
            appendConclusion(
                AuthorizationTrailConclusionKind::EmbeddedExpectedKey,
                AuthorizationTrailEvidenceKind::ExpectedKeyLiteral,
                location,
                "an exact equality comparator receives both the local input and a literal containing 32 hexadecimal digits",
                0.98f, true);
            embeddedExpectedKey = true;
        }
    }
    trail.completeness.expectedKeySearchComplete =
        !report.completeness.bytesTruncated &&
        !report.completeness.stringsTruncated &&
        report.authorization.completeness.decisionsComplete &&
        trail.completeness.predicateCandidatesComplete;
    if (!embeddedExpectedKey) {
        appendConclusion(
            AuthorizationTrailConclusionKind::EmbeddedExpectedKey,
            AuthorizationTrailEvidenceKind::ExpectedKeySearchNegative,
            {},
            "no 32-hex literal was found as the expected-value argument of an exact local-input equality comparator in the complete retained authorization scope",
            0.9f,
            trail.completeness.expectedKeySearchComplete);
    }

    bool privateKeyMarker = false;
    for (const StrResult& text : strings) { poll.tick(); 
        const std::string lower =
            authorizationLower(text.text,&poll);
        if (lower.find("-----begin private key-----") !=
                std::string::npos ||
            lower.find("-----begin rsa private key-----") !=
                std::string::npos ||
            lower.find("-----begin ec private key-----") !=
                std::string::npos) {
            privateKeyMarker = true;
            break;
        }
    }
    // This is explicitly a textual-marker scope, not a claim
    // that every possible encoded or obfuscated key was parsed.
    trail.completeness.privateMaterialSearchComplete =
        !report.completeness.bytesTruncated &&
        !report.completeness.stringsTruncated;
    if (!privateKeyMarker) {
        appendConclusion(
            AuthorizationTrailConclusionKind::PrivateSigningMaterial,
            AuthorizationTrailEvidenceKind::PrivateMaterialSearchNegative,
            {},
            "no visible PEM private-key marker was found in the complete extracted-string scope; therefore static analysis cannot manufacture a real server-signed entitlement",
            0.8f,
            trail.completeness.privateMaterialSearchComplete);
    }
    poll.checkpoint();evidence->usage=work.finish(TriageRetainedStorage(*evidence,&poll));return evidence;
}
} // namespace ds::detail
