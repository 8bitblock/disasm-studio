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

#include "TriageLocalEvidence.h"
#include "TriagePathEvidence.h"
namespace ds::detail {
namespace {
template<class Id,class Values>
const typename Values::value_type& checkedLocal(const TriageLocalEvidence& owner,
    const TriageSourceOwner& expected,const Id& id,const Values& values) {
    RequireTriageSource(owner.source,expected);
    if(id.owner.get()!=&owner || id.index>=values.size())
        throw std::invalid_argument("triage local evidence ID belongs to another owner or is out of bounds");
    return values[id.index];
}
}
const CrackmeTriageApiCallInput& TriageLocalEvidence::get(const TriageSourceOwner& expected,const TriageApiEvidenceId& id) const {
    return checkedLocal(*this,expected,id,apiCalls);
}
const PersistentStateOperationInput& TriageLocalEvidence::get(const TriageSourceOwner& expected,const TriageStateOperationId& id) const {
    return checkedLocal(*this,expected,id,stateOperations);
}
const AuthorizationDecisionInput& TriageLocalEvidence::get(const TriageSourceOwner& expected,const TriageLocalDecisionId& id) const {
    return checkedLocal(*this,expected,id,decisions);
}
std::shared_ptr<const TriageLocalEvidence> BuildTriageLocalEvidence(
    const TriageSourceOwner& source,std::shared_ptr<const TriageFunctionEvidence> functionFacts,
    IDisassembler& decoder,const std::function<bool()>& cancelled,TriageLocalLimits limits,TriageReducerLimits budget) {
    if(!functionFacts || !functionFacts->image) throw std::invalid_argument("missing triage function facts");
    RequireTriageSource(functionFacts->source,source);
    RequireTriageSource(functionFacts->image->source,source);
    if(decoder.engine()!=EffectiveDisasmEngine(source->inputs().decoder.engine,source->inputs().decoder.arch)) throw std::invalid_argument("triage decoder mismatch");
    TriageReducerWork work(cancelled,budget);auto& poll=work.poll();poll.checkpoint();
    limits.calls.maxTypedCalls=(std::min)(limits.calls.maxTypedCalls,size_t{512});
    limits.authorization.maxOperations=(std::min)(limits.authorization.maxOperations,size_t{2048});
    limits.authorization.maxDecisions=(std::min)(limits.authorization.maxDecisions,size_t{1024});
    auto result=std::make_shared<TriageLocalEvidence>();
    result->source=source;result->functions=std::move(functionFacts);result->limits=limits;
    result->apiCallsComplete=limits.apiCallsComplete;
    result->decisionsComplete=limits.decisionsComplete;
    result->stateOperationsComplete=limits.stateOperationsComplete;
    const auto& passInputs=source->inputs();
    const auto& funcs=passInputs.functions->functions;
    const auto& authorizationSummaries=result->functions->functions;
    const auto& image=*result->functions->image;
    const auto& namesByVA=image.namesByVA;
    const auto& stringsByVA=image.stringsByVA;
    const auto& stringEncodingByVA=image.stringEncodingByVA;
    const auto& stringTruncatedByVA=image.stringTruncatedByVA;
    auto* dis=&decoder;
    CodeByteSignatureBuilder codeSignatures(*passInputs.bin);
    for (const auto& functionFact : authorizationSummaries) { poll.tick(); 
        poll.checkpoint();
        if(functionFact.sourceIndex>=funcs.size()) throw std::invalid_argument("triage function source index out of bounds");
        const auto& function=funcs[functionFact.sourceIndex];
        const auto& graph=functionFact.graph;
        const auto& annotations=functionFact.annotations;
        if (!annotations.complete) result->decisionsComplete=false;
        const bool functionStateComplete=annotations.complete && !annotations.ownershipTruncated;
        if (!functionStateComplete) result->stateOperationsComplete=false;
        std::vector<const ApiCallObservation*> orderedApiCalls;
        orderedApiCalls.reserve(functionFact.orderedCalls.size());
        for(size_t index:functionFact.orderedCalls)
            { poll.tick(); if(index>=annotations.apiCalls.size()) throw std::invalid_argument("triage ordered call index out of bounds");
            orderedApiCalls.push_back(&annotations.apiCalls[index]); }
        std::unordered_map<std::string, PersistentStateIdentity>
            registryHandleLineage;
        std::unordered_map<std::string, PersistentStateIdentity>
            fileHandleLineage;
        std::unordered_map<uint64_t, size_t> stateOperationByCallsite;
        std::unordered_set<uint64_t> stateWriteCallsites;
        struct StateBufferRecord {
            size_t operationIndex = 0;
            uint64_t callsite = 0;
            PersistentStateAccess access = PersistentStateAccess::Unknown;
            PersistentStateKind kind = PersistentStateKind::Unknown;
            std::string inputExpression;
            std::string outputExpression;
        };
        std::vector<StateBufferRecord> stateBufferRecords;
        for (const ApiCallObservation* observationPointer : orderedApiCalls) { poll.tick(); 
            const ApiCallObservation& observation = *observationPointer;
            CrackmeTriageApiCallInput typed;
            typed.name = observation.resolvedName;
            typed.callsite = observation.callVA;
            typed.callsiteValid = observation.callVAValid;
            typed.functionAddress = function.address;
            typed.functionAddressValid = true;
            typed.functionName = function.name;
            if (observation.callVAValid) {
                for (const BasicBlock& callBlock : graph.blocks) { poll.tick(); 
                    const auto callInstruction = std::find_if(
                        callBlock.insns.begin(), callBlock.insns.end(),
                        [&](const Instruction& instruction) {
                            return instruction.address ==
                                observation.callVA;
                        });
                    if (callInstruction == callBlock.insns.end() ||
                        !callInstruction->length ||
                        callInstruction->address > UINT64_MAX -
                            callInstruction->length)
                        continue;
                    typed.continuationAddress =
                        callInstruction->address +
                        callInstruction->length;
                    typed.continuationAddressValid = true;
                    typed.continuationSignature =
                        codeSignatures.capture(
                            *dis, typed.continuationAddress);
                    typed.continuationFileOffsetValid =
                        passInputs.bin->vaToOffset(
                            typed.continuationAddress,
                            typed.continuationFileOffset);
                    break;
                }
            }
            typed.returnValueUsed = observation.returnValueUsed;
            typed.returnValueUseKnown = observation.returnValueUseKnown;
            switch (observation.returnUseKind) {
            case ApiReturnUseKind::Ignored:    typed.returnUseKind = NetworkReturnUseKind::Ignored; break;
            case ApiReturnUseKind::Compared:   typed.returnUseKind = NetworkReturnUseKind::Compared; break;
            case ApiReturnUseKind::Branched:   typed.returnUseKind = NetworkReturnUseKind::Branched; break;
            case ApiReturnUseKind::Stored:     typed.returnUseKind = NetworkReturnUseKind::Stored; break;
            case ApiReturnUseKind::Propagated: typed.returnUseKind = NetworkReturnUseKind::Propagated; break;
            case ApiReturnUseKind::Consumed:   typed.returnUseKind = NetworkReturnUseKind::Consumed; break;
            case ApiReturnUseKind::Returned:   typed.returnUseKind = NetworkReturnUseKind::Returned; break;
            case ApiReturnUseKind::Unknown:    typed.returnUseKind = NetworkReturnUseKind::Unknown; break;
            }
            typed.returnUseAddress = observation.returnUseVA;
            typed.returnUseAddressValid = observation.returnUseVAValid;
            typed.returnUseInstruction = observation.returnUseInstruction;
            typed.returnUseSummary = observation.returnUseSummary;
            typed.resultInfluencesDecision = observation.resultInfluencesDecision;
            typed.decisionAddress = observation.decisionVA;
            typed.decisionAddressValid = observation.decisionVAValid;
            typed.decisionTarget = observation.decisionTarget;
            typed.decisionTargetValid = observation.decisionTargetValid;
            typed.decisionInstruction = observation.decisionInstruction;
            typed.returnUseEvidence = observation.returnUseEvidence;
            typed.returnUseConfidence = observation.returnUseConfidence;
            typed.replyDecisionAnalysisAttempted =
                observation.replyDecisionAnalysisAttempted;
            typed.replyDecisionsComplete = observation.replyDecisionsComplete;
            typed.replyDecisionIncompleteReason =
                observation.replyDecisionIncompleteReason;
            typed.replyDecisions.reserve(observation.replyDecisions.size());
            for (const ApiReplyDecisionObservation& reply :
                 observation.replyDecisions) { poll.tick(); 
                if (reply.kind == ApiReplyDecisionKind::ComparisonCall) {
                    const auto comparator = std::find_if(
                        annotations.apiCalls.begin(),
                        annotations.apiCalls.end(),
                        [&](const ApiCallObservation& candidate) {
                            return reply.comparisonVAValid &&
                                candidate.callVAValid &&
                                candidate.callVA == reply.comparisonVA;
                        });
                    if (comparator == annotations.apiCalls.end() ||
                        !authorizationEqualityHelper(
                            *passInputs.bin, *comparator,&poll))
                        continue;
                }
                CrackmeTriageReplyDecisionInput converted;
                converted.kind = reply.kind == ApiReplyDecisionKind::ComparisonCall
                    ? NetworkReplyDecisionKind::ComparisonCall
                    : NetworkReplyDecisionKind::DirectComparison;
                converted.outputArgumentIndex = reply.outputArgumentIndex;
                converted.outputRole = reply.outputRole;
                converted.outputExpression = reply.outputExpression;
                converted.comparisonAddress = reply.comparisonVA;
                converted.comparisonAddressValid = reply.comparisonVAValid;
                converted.comparisonInstruction = reply.comparisonInstruction;
                if (reply.comparisonVAValid)
                    converted.comparisonSignature =
                        codeSignatures.capture(*dis, reply.comparisonVA);
                converted.comparisonSummary = reply.comparisonSummary;
                converted.expectedValue = reply.expectedValue;
                converted.decisionAddress = reply.decisionVA;
                converted.decisionAddressValid = reply.decisionVAValid;
                converted.decisionTarget = reply.decisionTarget;
                converted.decisionTargetValid = reply.decisionTargetValid;
                converted.fallthroughAddress = reply.fallthroughVA;
                converted.fallthroughAddressValid = reply.fallthroughVAValid;
                converted.decisionInstruction = reply.decisionInstruction;
                if (reply.decisionVAValid)
                    converted.decisionSignature =
                        codeSignatures.capture(*dis, reply.decisionVA);
                converted.takenPathSummary = reply.takenPathSummary;
                converted.fallthroughPathSummary = reply.fallthroughPathSummary;
                converted.matchAddress = reply.matchVA;
                converted.matchAddressValid = reply.matchVAValid;
                converted.mismatchAddress = reply.mismatchVA;
                converted.mismatchAddressValid = reply.mismatchVAValid;
                converted.evidence = reply.evidence;
                converted.confidence = reply.confidence;
                typed.replyDecisions.push_back(std::move(converted));
            }

            if (observation.targetVAValid) {
                for (const auto& imported : passInputs.bin->imports()) { poll.tick(); 
                    if (imported.addressKnown && imported.iatVA == observation.targetVA) {
                        typed.dll = imported.dll;
                        typed.name = imported.name;
                        break;
                    }
                }
            }
            if (typed.dll.empty()) {
                const size_t bang = typed.name.find('!');
                if (bang != std::string::npos) {
                    typed.dll = typed.name.substr(0, bang);
                    typed.name.erase(0, bang + 1);
                }
            }
            const bool networkCall = LookupNetworkApi(typed.dll, typed.name).has_value();
            for (const ApiArgumentObservation& argument : observation.arguments) { poll.tick(); 
                CrackmeTriageApiArgumentInput converted;
                converted.ordinal = argument.index;
                converted.name = argument.parameter;
                converted.literal = argument.stringLiteral;
                converted.literalTruncated = argument.stringLiteralTruncated;
                converted.address = argument.referencedAddress;
                converted.addressValid = argument.referencedAddressValid;
                converted.immediate = argument.immediate;
                converted.immediateValid = argument.immediateValid;
                if (networkCall) {
                    // Annotation strings are short display previews. Recover
                    // evidence only from the same image's exact string start;
                    // an interior/missing address or a mismatched prefix must
                    // not acquire a different literal's contents.
                    if (converted.addressValid && !converted.literal.empty()) {
                        const auto full = stringsByVA.find(converted.address);
                        if (full != stringsByVA.end() &&
                            full->second.starts_with(argument.stringLiteral)) {
                            const size_t kept = (std::min)(full->second.size(),
                                limits.calls.maxStringBytes);
                            converted.literal.assign(full->second.data(), kept);
                            const auto truncated = stringTruncatedByVA.find(
                                converted.address);
                            converted.literalTruncated = kept != full->second.size() ||
                                (truncated != stringTruncatedByVA.end()
                                    ? truncated->second
                                    : true);
                        }
                    }
                    if (converted.literal.size() > limits.calls.maxStringBytes) {
                        converted.literal.resize(limits.calls.maxStringBytes);
                        converted.literalTruncated = true;
                    }
                    if (converted.literalTruncated)
                        result->apiCallsComplete = false;
                }
                if (converted.addressValid) {
                    converted.fileOffsetValid = passInputs.bin->vaToOffset(
                        converted.address, converted.fileOffset);
                    const auto encoding = stringEncodingByVA.find(
                        converted.address);
                    if (encoding != stringEncodingByVA.end()) {
                        converted.encoding = encoding->second;
                        converted.encodingValid = true;
                    }
                }
                if (!converted.literal.empty() || converted.immediateValid)
                    typed.arguments.push_back(std::move(converted));
            }
            const auto stateApi =
                LookupPersistentStateApi(typed.dll, typed.name);
            if (stateApi) {
                auto argumentAt = [&](size_t index)
                    -> const ApiArgumentObservation* {
                    for (const ApiArgumentObservation& argument : observation.arguments)
                        { poll.tick(); if (argument.index == index) return &argument; }
                    return nullptr;
                };
                auto roleArgument = [&](PersistentStateArgumentRole role)
                    -> const ApiArgumentObservation* {
                    for (const PersistentStateApiArgument& argument : stateApi->arguments)
                        { poll.tick(); if (argument.role == role)
                            return argumentAt(argument.argumentIndex); }
                    return nullptr;
                };
                auto literal = [&](const ApiArgumentObservation* argument) {
                    return argument ? argument->stringLiteral : std::string();
                };
                auto expression = [&](const ApiArgumentObservation* argument) {
                    if (!argument) return std::string();
                    if (!argument->sourceExpression.empty())
                        return authorizationExpressionKey(argument->sourceExpression,&poll);
                    return authorizationExpressionKey(argument->renderedValue,&poll);
                };
                struct IdentityTextValue {
                    std::string text;
                    bool present = false;
                    bool exact = false;
                    bool explicitNull = false;
                    bool sourceTruncated = false;
                };
                auto catalogHasRole = [&](PersistentStateArgumentRole role) {
                    return std::any_of(stateApi->arguments.begin(),
                        stateApi->arguments.end(),
                        [&](const PersistentStateApiArgument& argument) {
                            return argument.role == role;
                        });
                };
                auto nullMeansEmptyIdentity = [&](PersistentStateArgumentRole role) {
                    const std::string& api = stateApi->normalizedName;
                    if (role == PersistentStateArgumentRole::Subkey)
                        return api == "regopenkeyex" ||
                               api == "reggetvalue" ||
                               api == "regsetkeyvalue";
                    if (role == PersistentStateArgumentRole::ValueName)
                        return api == "regqueryvalueex" ||
                               api == "reggetvalue" ||
                               api == "regsetvalueex" ||
                               api == "regsetkeyvalue";
                    return false;
                };
                auto identityText = [&](PersistentStateArgumentRole role) {
                    IdentityTextValue value;
                    const ApiArgumentObservation* argument = roleArgument(role);
                    if (!argument) return value;
                    if (argument->immediateValid && argument->immediate == 0) {
                        value.present = true;
                        value.explicitNull = true;
                        value.exact = nullMeansEmptyIdentity(role);
                        return value;
                    }
                    if (argument->referencedAddressValid) {
                        const auto full = stringsByVA.find(
                            argument->referencedAddress);
                        if (full != stringsByVA.end()) {
                            value.text = full->second;
                            value.present = true;
                            const auto truncated = stringTruncatedByVA.find(
                                argument->referencedAddress);
                            value.sourceTruncated =
                                truncated != stringTruncatedByVA.end() &&
                                truncated->second;
                            value.exact = !value.sourceTruncated;
                            return value;
                        }
                    }
                    if (!argument->stringLiteral.empty()) {
                        value.text = argument->stringLiteral;
                        value.present = true;
                        value.sourceTruncated =
                            argument->stringLiteralTruncated;
                        value.exact = !value.sourceTruncated;
                    }
                    return value;
                };
                auto hive = [&](const ApiArgumentObservation* argument) {
                    if (!argument || !argument->immediateValid) return std::string();
                    switch (static_cast<uint32_t>(argument->immediate)) {
                    case 0x80000000u: return std::string("HKEY_CLASSES_ROOT");
                    case 0x80000001u: return std::string("HKEY_CURRENT_USER");
                    case 0x80000002u: return std::string("HKEY_LOCAL_MACHINE");
                    case 0x80000003u: return std::string("HKEY_USERS");
                    case 0x80000005u: return std::string("HKEY_CURRENT_CONFIG");
                    default: return std::string();
                    }
                };
                PersistentStateOperationInput operation;
                operation.access = stateApi->access;
                operation.apiDll = typed.dll;
                operation.apiName = stateApi->canonicalName;
                operation.location = authorizationLocation(
                    *passInputs.bin, observation.callVA, observation.callVAValid,
                    function.address, true, function.name,&poll);
                operation.operationComplete = functionStateComplete;
                bool identitySourceTruncated = false;
                std::string identityLimitation;
                auto addIdentityLimitation = [&](std::string text) {
                    if (text.empty()) return;
                    if (!identityLimitation.empty())
                        identityLimitation += "; ";
                    identityLimitation += std::move(text);
                };
                if (!functionStateComplete) {
                    identityLimitation = annotations.incompleteReason.empty()
                        ? "function CFG or ownership was incomplete"
                        : annotations.incompleteReason;
                }
                const std::string dataBufferExpression = expression(
                    roleArgument(PersistentStateArgumentRole::DataBuffer));
                const ApiArgumentObservation* outputBufferArgument =
                    roleArgument(PersistentStateArgumentRole::OutputBuffer);
                const std::string outputBufferExpression =
                    authorizationOutputStorageExpression(
                        outputBufferArgument,&poll);
                if (!outputBufferExpression.empty()) {
                    operation.outputExpression = outputBufferExpression;
                    for (const PersistentStateApiArgument& argument :
                         stateApi->arguments) { poll.tick(); 
                        if (argument.role !=
                            PersistentStateArgumentRole::OutputBuffer)
                            continue;
                        operation.outputArgumentIndex =
                            argument.argumentIndex;
                        operation.outputArgumentIndexValid = true;
                        break;
                    }
                }

                if (stateApi->kind == PersistentStateKind::Registry) {
                    const ApiArgumentObservation* root =
                        roleArgument(PersistentStateArgumentRole::RootHandle);
                    const ApiArgumentObservation* handle =
                        roleArgument(PersistentStateArgumentRole::ResourceHandle);
                    const bool hasSubkey = catalogHasRole(
                        PersistentStateArgumentRole::Subkey);
                    const bool hasValue = catalogHasRole(
                        PersistentStateArgumentRole::ValueName);
                    const IdentityTextValue subkey = identityText(
                        PersistentStateArgumentRole::Subkey);
                    const IdentityTextValue value = identityText(
                        PersistentStateArgumentRole::ValueName);
                    identitySourceTruncated =
                        subkey.sourceTruncated || value.sourceTruncated;

                    auto registryBase = [&](const ApiArgumentObservation* argument) {
                        PersistentStateIdentity base;
                        const std::string handleKey = expression(argument);
                        if (!handleKey.empty()) {
                            const auto found =
                                registryHandleLineage.find(handleKey);
                            if (found != registryHandleLineage.end())
                                return found->second;
                        }
                        const std::string rootName = hive(argument);
                        if (!rootName.empty())
                            return CanonicalizeRegistryIdentity(
                                rootName, std::string_view{},
                                std::string_view{});
                        return base;
                    };
                    PersistentStateIdentity base = registryBase(root);
                    if (!base.valid) base = registryBase(handle);
                    if (base.valid) {
                        std::string combinedSubkey =
                            base.canonicalKey;
                        if (hasSubkey && !subkey.text.empty()) {
                            if (!combinedSubkey.empty())
                                combinedSubkey += "\\";
                            combinedSubkey += subkey.text;
                        }
                        operation.identity = CanonicalizeRegistryIdentity(
                            base.canonicalScope, combinedSubkey,
                            hasValue ? value.text : std::string());
                        const bool componentsExact =
                            (!hasSubkey || (subkey.present && subkey.exact)) &&
                            (!hasValue || (value.present && value.exact));
                        operation.identity.exact =
                            operation.identity.valid && base.exact &&
                            componentsExact;
                        if (hasSubkey &&
                            !(subkey.present && subkey.exact))
                            operation.identity.display +=
                                " [subkey not exact]";
                        if (hasValue &&
                            !(value.present && value.exact))
                            operation.identity.display +=
                                " [value name not exact]";
                    }
                    if (!base.valid)
                        addIdentityLimitation(
                            "registry base handle/hive was not recovered");
                    if (hasSubkey && !subkey.present)
                        addIdentityLimitation(
                            "registry subkey argument was not recovered");
                    else if (hasSubkey && subkey.explicitNull &&
                             !subkey.exact)
                        addIdentityLimitation(
                            "NULL is not an exact subkey for this API");
                    if (hasValue && !value.present)
                        addIdentityLimitation(
                            "registry value-name argument was not recovered");
                    else if (hasValue && value.explicitNull &&
                             !value.exact)
                        addIdentityLimitation(
                            "NULL is not an exact value name for this API");
                    if (identitySourceTruncated)
                        addIdentityLimitation(
                            "registry identity source exceeded the bounded full-string cap");
                    if (stateApi->establishesHandleLineage) {
                        const std::string outputKey = expression(
                            roleArgument(PersistentStateArgumentRole::OutputHandle));
                        if (!outputKey.empty() && operation.identity.valid)
                            registryHandleLineage[outputKey] = operation.identity;
                    }
                } else if (stateApi->kind == PersistentStateKind::File) {
                    const IdentityTextValue path = identityText(
                        PersistentStateArgumentRole::ResourcePath);
                    identitySourceTruncated = path.sourceTruncated;
                    const std::string handleKey = expression(
                        roleArgument(PersistentStateArgumentRole::ResourceHandle));
                    if (!path.text.empty()) {
                        operation.identity =
                            CanonicalizeFileIdentity(path.text);
                        operation.identity.exact =
                            operation.identity.exact && path.exact;
                    }
                    else if (!handleKey.empty()) {
                        const auto base = fileHandleLineage.find(handleKey);
                        if (base != fileHandleLineage.end())
                            operation.identity = base->second;
                    }
                    if (catalogHasRole(
                            PersistentStateArgumentRole::ResourcePath) &&
                        !path.present)
                        addIdentityLimitation(
                            "file path argument was not recovered");
                    if (path.explicitNull)
                        addIdentityLimitation(
                            "NULL is not an exact file path");
                    if (identitySourceTruncated)
                        addIdentityLimitation(
                            "file path exceeded the bounded full-string cap");
                    const std::string normalized = stateApi->normalizedName;
                    if (stateApi->access == PersistentStateAccess::Open) {
                        const std::string mode = authorizationLower(literal(
                            roleArgument(PersistentStateArgumentRole::Mode)),&poll);
                        if (!mode.empty()) {
                            if (mode.find('w') != std::string::npos ||
                                mode.find('a') != std::string::npos ||
                                mode.find('+') != std::string::npos)
                                operation.access = PersistentStateAccess::Write;
                            else if (mode.find('r') != std::string::npos)
                                operation.access = PersistentStateAccess::Read;
                        } else if (normalized == "createfile") {
                            const ApiArgumentObservation* desired = argumentAt(1);
                            const ApiArgumentObservation* disposition = argumentAt(4);
                            if (desired && desired->immediateValid &&
                                (desired->immediate & 0x40000000ull))
                                operation.access = PersistentStateAccess::Write;
                            else if (disposition && disposition->immediateValid &&
                                     disposition->immediate != 3)
                                operation.access = PersistentStateAccess::Write;
                            else if (desired && desired->immediateValid &&
                                     (desired->immediate & 0x80000000ull))
                                operation.access = PersistentStateAccess::Read;
                        }
                        // Secure CRT open functions return errno_t
                        // and write FILE* through argument one. Other
                        // open APIs return the handle directly; both
                        // Stored and Propagated first uses retain a
                        // simple destination expression.
                        const std::string outputHandle = expression(
                            roleArgument(PersistentStateArgumentRole::OutputHandle));
                        if (!outputHandle.empty() && operation.identity.valid)
                            fileHandleLineage[outputHandle] = operation.identity;
                        if (outputHandle.empty() && operation.identity.valid) {
                            for (const std::string& destination :
                                 authorizationReturnDestinations(observation,&poll))
                                { poll.tick(); fileHandleLineage[destination] = operation.identity; }
                        }
                    }
                } else if (stateApi->kind == PersistentStateKind::Ini) {
                    const IdentityTextValue path = identityText(
                        PersistentStateArgumentRole::ResourcePath);
                    const IdentityTextValue section = identityText(
                        PersistentStateArgumentRole::IniSection);
                    const IdentityTextValue key = identityText(
                        PersistentStateArgumentRole::IniKey);
                    identitySourceTruncated = path.sourceTruncated ||
                        section.sourceTruncated || key.sourceTruncated;
                    operation.identity = CanonicalizeIniIdentity(
                        path.text, section.text, key.text);
                    operation.identity.exact = operation.identity.exact &&
                        path.present && path.exact &&
                        section.present && section.exact &&
                        key.present && key.exact;
                    if (!path.present || !section.present || !key.present)
                        addIdentityLimitation(
                            "INI path, section, or key argument was not recovered");
                    if (path.explicitNull || section.explicitNull ||
                        key.explicitNull)
                        addIdentityLimitation(
                            "NULL INI arguments are enumeration/deletion semantics, not an exact field identity");
                    if (identitySourceTruncated)
                        addIdentityLimitation(
                            "INI identity source exceeded the bounded full-string cap");
                } else if (stateApi->kind == PersistentStateKind::Credential) {
                    const ApiArgumentObservation* type =
                        roleArgument(PersistentStateArgumentRole::CredentialType);
                    std::string typeText;
                    if (type && type->immediateValid)
                        typeText = std::to_string(type->immediate);
                    const IdentityTextValue target = identityText(
                        PersistentStateArgumentRole::CredentialTarget);
                    identitySourceTruncated = target.sourceTruncated;
                    operation.identity = CanonicalizeCredentialIdentity(
                        target.text, typeText);
                    operation.identity.exact = operation.identity.exact &&
                        target.present && target.exact;
                    if (catalogHasRole(
                            PersistentStateArgumentRole::CredentialTarget) &&
                        !target.present)
                        addIdentityLimitation(
                            "credential target argument was not recovered");
                    if (target.explicitNull)
                        addIdentityLimitation(
                            "NULL is not an exact credential target");
                    if (identitySourceTruncated)
                        addIdentityLimitation(
                            "credential target exceeded the bounded full-string cap");
                    // CredWrite receives one CREDENTIALA/W pointer.
                    // Recover only the fixed Type and TargetName
                    // fields from a statically addressable mapped
                    // structure; all other layouts remain unlinked.
                    const ApiArgumentObservation* record =
                        roleArgument(
                            PersistentStateArgumentRole::CredentialRecord);
                    if (!operation.identity.valid && record &&
                        record->referencedAddressValid) {
                        size_t available = 0;
                        const uint8_t* bytes = passInputs.bin->ptrFromVA(
                            record->referencedAddress, available);
                        const size_t pointerBytes =
                            passInputs.decoder.arch == Arch::X64 ? 8u : 4u;
                        if (bytes && available >= 8 + pointerBytes) {
                            uint32_t credentialType = 0;
                            uint64_t targetAddress = 0;
                            std::memcpy(&credentialType, bytes + 4,
                                        sizeof(credentialType));
                            std::memcpy(&targetAddress, bytes + 8,
                                        pointerBytes);
                            const auto target =
                                stringsByVA.find(targetAddress);
                            if (credentialType != 0 &&
                                target != stringsByVA.end() &&
                                !target->second.empty()) {
                                operation.identity =
                                    CanonicalizeCredentialIdentity(
                                        target->second,
                                        std::to_string(credentialType));
                                const auto truncated =
                                    stringTruncatedByVA.find(targetAddress);
                                if (truncated !=
                                        stringTruncatedByVA.end() &&
                                    truncated->second) {
                                    operation.identity.exact = false;
                                    identitySourceTruncated = true;
                                    addIdentityLimitation(
                                        "embedded credential target exceeded the bounded full-string cap");
                                    operation.evidence =
                                        "bounded mapped CREDENTIAL structure exposes Type and a truncated TargetName prefix";
                                } else {
                                    operation.evidence =
                                        "bounded mapped CREDENTIAL structure exposes exact Type and TargetName";
                                }
                            }
                        }
                    }
                    if (!operation.identity.valid) {
                        operation.identity.kind = PersistentStateKind::Credential;
                        operation.identity.display =
                            "Credential Manager record with unresolved embedded target";
                    }
                } else if (stateApi->kind ==
                           PersistentStateKind::DpapiTransform) {
                    operation.identity = MakeDpapiTransformIdentity(
                        stateApi->canonicalName);
                }
                if (identitySourceTruncated) {
                    operation.operationComplete = false;
                    result->stateOperationsComplete = false;
                }
                if (!operation.identity.valid) {
                    operation.identity.kind = stateApi->kind;
                    if (operation.identity.display.empty())
                        operation.identity.display =
                            std::string(PersistentStateKindText(stateApi->kind)) +
                            " operation with unresolved identity";
                }
                const std::string recoveredIdentityEvidence =
                    operation.evidence;
                operation.evidence = stateApi->dll + "!" +
                    stateApi->canonicalName + " is an exact cataloged " +
                    PersistentStateAccessText(operation.access) + " operation";
                if (operation.identity.valid) {
                    operation.evidence += " for " + operation.identity.display;
                    if (!operation.identity.exact)
                        operation.evidence +=
                            "; identity is non-exact and cannot form a remembered-access link";
                } else {
                    operation.evidence +=
                        "; resource identity could not be proven and remains unlinked";
                }
                if (!recoveredIdentityEvidence.empty())
                    operation.evidence += "; " + recoveredIdentityEvidence;
                if (!identityLimitation.empty())
                    operation.evidence += "; " + identityLimitation;
                if (result->stateOperations.size() <
                    limits.authorization.maxOperations) {
                    const size_t operationIndex =
                        result->stateOperations.size();
                    result->stateOperations.push_back(std::move(operation));
                    if (observation.callVAValid)
                        stateOperationByCallsite[observation.callVA] = operationIndex;
                    const PersistentStateOperationInput& retained =
                        result->stateOperations.back();
                    if (retained.access == PersistentStateAccess::Write &&
                        retained.location.addressValid)
                        stateWriteCallsites.insert(retained.location.address);

                    // A DPAPI row is attached only when the exact
                    // recovered buffer expression reaches the
                    // surrounding store through simple bounded
                    // register/stack lineage. Merely appearing in
                    // the same function is insufficient.
                    if (observation.callVAValid) {
                        if (retained.access == PersistentStateAccess::Write &&
                            retained.identity.kind !=
                                PersistentStateKind::DpapiTransform &&
                            !dataBufferExpression.empty()) {
                            for (auto it = stateBufferRecords.rbegin();
                                 it != stateBufferRecords.rend(); ++it) { poll.tick(); 
                                if (it->kind != PersistentStateKind::DpapiTransform ||
                                    it->access != PersistentStateAccess::Protect ||
                                    it->outputExpression.empty()) continue;
                                if (!authorizationExpressionsShareLineage(
                                        graph, it->callsite,
                                        it->outputExpression,
                                        observation.callVA,
                                        dataBufferExpression,64,&poll)) continue;
                                result->stateOperations[operationIndex]
                                    .transformOperationIndex = it->operationIndex;
                                result->stateOperations[operationIndex]
                                    .transformOperationIndexValid = true;
                                break;
                            }
                        } else if (retained.identity.kind ==
                                       PersistentStateKind::DpapiTransform &&
                                   retained.access ==
                                       PersistentStateAccess::Unprotect &&
                                   !dataBufferExpression.empty()) {
                            for (auto it = stateBufferRecords.rbegin();
                                 it != stateBufferRecords.rend(); ++it) { poll.tick(); 
                                if ((it->access != PersistentStateAccess::Read &&
                                     it->access != PersistentStateAccess::Open) ||
                                    it->kind ==
                                        PersistentStateKind::DpapiTransform ||
                                    it->outputExpression.empty()) continue;
                                if (!authorizationExpressionsShareLineage(
                                        graph, it->callsite,
                                        it->outputExpression,
                                        observation.callVA,
                                        dataBufferExpression,64,&poll)) continue;
                                result->stateOperations[it->operationIndex]
                                    .transformOperationIndex = operationIndex;
                                result->stateOperations[it->operationIndex]
                                    .transformOperationIndexValid = true;
                                break;
                            }
                        }
                        stateBufferRecords.push_back({
                            operationIndex, observation.callVA,
                            retained.access, retained.identity.kind,
                            dataBufferExpression, outputBufferExpression});
                    }
                } else {
                    result->stateOperationsComplete = false;
                }
            } else {
                const PersistentStateAccess hint =
                    authorizationCustomPersistenceHint(typed.name,&poll);
                if (hint != PersistentStateAccess::Unknown) {
                    if (result->stateOperations.size() >=
                        limits.authorization.maxOperations) {
                        result->stateOperationsComplete = false;
                    } else {
                        PersistentStateOperationInput operation;
                        // The name is only a candidate hint, so do
                        // not promote it to a typed Read/Write that
                        // could influence outcome or correlation.
                        operation.access = PersistentStateAccess::Unknown;
                        operation.identity.kind = PersistentStateKind::Unknown;
                        operation.identity.display =
                            "custom persistence candidate " + typed.name;
                        operation.apiDll = typed.dll;
                        operation.apiName = typed.name;
                        operation.location = authorizationLocation(
                            *passInputs.bin, observation.callVA,
                            observation.callVAValid, function.address,
                            true, function.name,&poll);
                        operation.evidence = "heuristic function name suggests " +
                            std::string(PersistentStateAccessText(hint)) +
                            " persistence; no exact API contract or resource identity was proven";
                        result->stateOperations.push_back(
                            std::move(operation));
                    }
                }
            }
            if (networkCall) {
                if (result->apiCalls.size() < limits.calls.maxTypedCalls)
                    result->apiCalls.push_back(std::move(typed));
                else
                    result->apiCallsComplete = false;
            }
        }

        // Build authorization decisions only after every state call
        // in this function has been cataloged, so a durable write on
        // either successor can participate in outcome scoring.
        for (const ApiCallObservation* observationPointer : orderedApiCalls) { poll.tick(); 
            const ApiCallObservation& observation = *observationPointer;
            auto retainDecision = [&](AuthorizationDecisionInput decision,
                                      bool networkDecision,
                                      uint64_t networkCallsite,
                                      uint64_t comparisonAddress) {
                if (result->decisions.size() >=
                    limits.authorization.maxDecisions) {
                    result->decisionsComplete = false;
                    return static_cast<size_t>(-1);
                }
                const size_t decisionIndex = result->decisions.size();
                result->decisions.push_back(std::move(decision));
                if (networkDecision) result->replyKeys.push_back({
                    decisionIndex, networkCallsite, comparisonAddress,
                    result->decisions.back().location.address,
                    function.address});
                return decisionIndex;
            };
            auto pathsFor = [&](uint64_t decision,
                                bool decisionValid,
                                uint64_t taken,
                                bool takenValid,
                                uint64_t fallthrough,
                                bool fallthroughValid) {
                return scanAuthorizationPathPair(
                    *passInputs.bin, graph, decision, decisionValid,
                    taken, takenValid, fallthrough,
                    fallthroughValid, function.address,
                    function.name, namesByVA, stringsByVA,
                    stateWriteCallsites,64,&poll);
            };
            auto assignControlledWrites = [&](
                size_t decisionIndex,
                const AuthorizationPathScan& taken,
                const AuthorizationPathScan& fallthrough) {
                if (decisionIndex == static_cast<size_t>(-1) ||
                    !taken.path.complete ||
                    !fallthrough.path.complete) return;
                for (PersistentStateOperationInput& operation :
                     result->stateOperations) { poll.tick(); 
                    if (operation.access != PersistentStateAccess::Write ||
                        !operation.location.addressValid ||
                        !operation.location.functionAddressValid ||
                        operation.location.functionAddress != function.address)
                        continue;
                    const BasicBlock* owner = authorizationBlockForAddress(
                        graph, operation.location.address,&poll);
                    if (!owner) continue;
                    const bool inTaken = taken.blockStarts.count(owner->start) != 0;
                    const bool inFallthrough =
                        fallthrough.blockStarts.count(owner->start) != 0;
                    if (inTaken == inFallthrough) continue;
                    operation.controllingDecisionIndex = decisionIndex;
                    operation.controllingDecisionIndexValid = true;
                    operation.controllingBranch = inTaken
                        ? AuthorizationBranch::Taken
                        : AuthorizationBranch::Fallthrough;
                }
            };

            for (const ApiReplyDecisionObservation& reply :
                 observation.replyDecisions) { poll.tick(); 
                if (!reply.decisionVAValid) continue;
                AuthorizationPathPairScan paths = pathsFor(
                    reply.decisionVA, true,
                    reply.decisionTarget, reply.decisionTargetValid,
                    reply.fallthroughVA, reply.fallthroughVAValid);
                AuthorizationDecisionInput decision;
                decision.location = authorizationLocation(
                    *passInputs.bin, reply.decisionVA, true,
                    function.address, true, function.name,&poll);
                decision.comparison = reply.comparisonSummary.empty()
                    ? reply.comparisonInstruction : reply.comparisonSummary;
                decision.takenPath = std::move(paths.taken.path);
                decision.fallthroughPath =
                    std::move(paths.fallthrough.path);
                decision.evidence = reply.evidence;
                const size_t decisionIndex = retainDecision(
                    std::move(decision), true,
                    observation.callVAValid ? observation.callVA : 0,
                    reply.comparisonVAValid ? reply.comparisonVA : 0);
                assignControlledWrites(decisionIndex, paths.taken,
                                       paths.fallthrough);
            }

            if (observation.localInputDecisionAnalysisAttempted &&
                !observation.localInputDecisionsComplete)
                result->decisionsComplete = false;
            for (const ApiLocalInputDecisionObservation& local :
                 observation.localInputDecisions) { poll.tick(); 
                if (!local.decisionVAValid) continue;
                AuthorizationPathPairScan paths = pathsFor(
                    local.decisionVA, true,
                    local.decisionTarget, local.decisionTargetValid,
                    local.fallthroughVA, local.fallthroughVAValid);
                AuthorizationDecisionInput decision;
                decision.localInputFlow = true;
                decision.gateSource = AuthorizationGateSource::LocalInput;
                const AuthorizationLocation inputCallLocation =
                    authorizationLocation(
                    *passInputs.bin, observation.callVA,
                    observation.callVAValid, function.address,
                    true, function.name,&poll);
                uint64_t inputReadyAddress = 0;
                bool inputReadyAddressValid = false;
                if (observation.callVAValid) {
                    for (const BasicBlock& block : graph.blocks) { poll.tick(); 
                        const auto call = std::find_if(
                            block.insns.begin(), block.insns.end(),
                            [&](const Instruction& instruction) {
                                return instruction.address ==
                                       observation.callVA;
                            });
                        if (call == block.insns.end()) continue;
                        inputReadyAddressValid = call->length != 0 &&
                            call->address <= UINT64_MAX - call->length;
                        if (inputReadyAddressValid)
                            inputReadyAddress = call->address +
                                                call->length;
                        break;
                    }
                }
                // The guided watch stops after the producer returns,
                // when its output buffer is ready to inspect. The
                // exact producer call remains the Origin provenance
                // hop below, so neither coordinate is lost.
                decision.inputLocation = authorizationLocation(
                    *passInputs.bin, inputReadyAddress,
                    inputReadyAddressValid, function.address,
                    true, function.name,&poll);
                decision.comparisonLocation = authorizationLocation(
                    *passInputs.bin, local.comparisonVA,
                    local.comparisonVAValid, function.address,
                    true, function.name,&poll);
                decision.location = authorizationLocation(
                    *passInputs.bin, local.decisionVA, true,
                    function.address, true, function.name,&poll);
                decision.comparison = local.comparisonSummary.empty()
                    ? local.comparisonInstruction
                    : local.comparisonSummary;
                decision.inputEvidence = observation.resolvedName +
                    " has returned; fixed output argument " +
                    std::to_string(local.outputArgumentIndex + 1) +
                    " is ready to inspect";
                decision.evidence = local.evidence;
                if (!local.takenPathSummary.empty() ||
                    !local.fallthroughPathSummary.empty()) {
                    decision.evidence += "; taken: " +
                        (local.takenPathSummary.empty()
                            ? std::string("unclassified")
                            : local.takenPathSummary) +
                        "; fallthrough: " +
                        (local.fallthroughPathSummary.empty()
                            ? std::string("unclassified")
                            : local.fallthroughPathSummary);
                }
                decision.originExpression = local.outputExpression;
                decision.expectedValue = local.expectedValue;
                decision.takenPath = std::move(paths.taken.path);
                decision.fallthroughPath =
                    std::move(paths.fallthrough.path);
                decision.provenanceComplete =
                    observation.localInputDecisionsComplete;
                decision.provenanceIncompleteReason =
                    observation.localInputDecisionIncompleteReason;

                auto appendLocalHop = [&decision](
                        ValueProvenanceHopKind kind,
                        const AuthorizationLocation& location,
                        std::string instruction,
                        std::string from,
                        std::string to,
                        std::string evidence,
                        float confidence) {
                    ValueProvenanceHop hop;
                    hop.kind = kind;
                    hop.address = location.address;
                    hop.addressValid = location.addressValid;
                    hop.functionAddress = location.functionAddress;
                    hop.functionAddressValid =
                        location.functionAddressValid;
                    hop.functionName = location.functionName;
                    hop.instruction = std::move(instruction);
                    hop.fromExpression = std::move(from);
                    hop.toExpression = std::move(to);
                    hop.evidence = std::move(evidence);
                    hop.confidence = confidence;
                    decision.provenance.push_back(std::move(hop));
                };
                appendLocalHop(
                    ValueProvenanceHopKind::Origin,
                    inputCallLocation,
                    "call " + observation.resolvedName,
                    {}, local.outputExpression,
                    "exact cataloged input API writes this fixed output argument",
                    local.confidence);
                appendLocalHop(
                    ValueProvenanceHopKind::Compare,
                    decision.comparisonLocation,
                    local.comparisonInstruction,
                    local.outputExpression, local.expectedValue,
                    local.comparisonSummary,
                    local.confidence);
                appendLocalHop(
                    ValueProvenanceHopKind::Branch,
                    decision.location,
                    local.decisionInstruction,
                    local.outputExpression, "control flow",
                    "conditional branch consumes the local comparison result",
                    local.confidence);

                const size_t decisionIndex = retainDecision(
                    std::move(decision), false, 0, 0);
                assignControlledWrites(decisionIndex, paths.taken,
                                       paths.fallthrough);
            }

            const auto stateOperation = observation.callVAValid
                ? stateOperationByCallsite.find(observation.callVA)
                : stateOperationByCallsite.end();
            if (stateOperation == stateOperationByCallsite.end() ||
                stateOperation->second >= result->stateOperations.size() ||
                !observation.resultInfluencesDecision ||
                !observation.decisionVAValid) continue;
            const PersistentStateOperationInput& operation =
                result->stateOperations[stateOperation->second];
            if (operation.access != PersistentStateAccess::Read &&
                operation.access != PersistentStateAccess::Open) continue;
            bool fallthroughValid = false;
            const uint64_t fallthroughAddress = authorizationFallthrough(
                graph, observation.decisionVA,
                observation.decisionTarget, fallthroughValid,&poll);
            AuthorizationPathPairScan paths = pathsFor(
                observation.decisionVA, true,
                observation.decisionTarget,
                observation.decisionTargetValid,
                fallthroughAddress, fallthroughValid);
            AuthorizationDecisionInput decision;
            decision.location = authorizationLocation(
                *passInputs.bin, observation.decisionVA, true,
                function.address, true, function.name,&poll);
            decision.comparison = observation.returnUseSummary;
            decision.takenPath = std::move(paths.taken.path);
            decision.fallthroughPath =
                std::move(paths.fallthrough.path);
            decision.stateReadOperationIndex = stateOperation->second;
            decision.stateReadOperationIndexValid = true;
            decision.gateSource = AuthorizationGateSource::ApiReturn;
            decision.originExpression = "rax";
            decision.entitlementKind = authorizationEntitlementKind({
                operation.identity.canonicalKey,
                operation.identity.canonicalValue,
                operation.identity.display},&poll);
            if (decision.entitlementKind !=
                AuthorizationEntitlementKind::Unknown)
                decision.entitlementLabel =
                    AuthorizationEntitlementKindText(
                        decision.entitlementKind);
            decision.evidence = operation.apiDll + "!" + operation.apiName +
                " result controls this startup branch; only downstream effects determine allow/deny";
            if (decision.entitlementKind !=
                AuthorizationEntitlementKind::Unknown)
                decision.evidence +=
                    "; exact persistent identity tokens label the checked entitlement as " +
                    decision.entitlementLabel +
                    ", while this branch still represents API status/presence rather than output-content acceptance";
            retainDecision(std::move(decision), false, 0, 0);
        }
    }
    poll.checkpoint();result->usage=work.finish(TriageRetainedStorage(*result,&poll));return result;
}
} // namespace ds::detail
