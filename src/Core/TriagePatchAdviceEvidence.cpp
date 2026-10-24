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

TriagePatchAdviceEvidence BuildTriagePatchAdviceEvidence(const TriageSourceOwner& runSource,
    std::shared_ptr<const TriageRankedTrailEvidence> predicates,const std::function<bool()>& superseded,TriageReducerLimits budget) {
    if(!predicates || !predicates->facts || !predicates->facts->predicates) throw std::invalid_argument("missing ranked predicates");
    const auto& basis=predicates->facts->predicates->basis;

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

    TriagePatchAdviceEvidence evidence;evidence.predicates=predicates;
    evidence.advice.clear();
    evidence.advice.reserve(
        predicates->report.predicates.size());
    for (const AuthorizationTrailPredicate& predicate :
         predicates->report.predicates) { poll.tick(); 
        if (!predicate.function.functionAddressValid &&
            !predicate.function.addressValid)
            continue;
        const uint64_t functionAddress =
            predicate.function.functionAddressValid
                ? predicate.function.functionAddress
                : predicate.function.address;
        const auto summaryFound =
            summaryByFunction.find(functionAddress);
        if (summaryFound == summaryByFunction.end() ||
            summaryFound->second >=
                authorizationSummaries.size())
            continue;
        const AuthorizationFunctionSummary& summary =
            authorizationSummaries[summaryFound->second];
        const FunctionReturnObservation& returned =
            summary.annotations.returnObservation;
        const auto analyzedFunction = std::find_if(
            funcs.begin(), funcs.end(),
            [functionAddress](const FuncResult& function) {
                return function.address == functionAddress;
            });
        if (analyzedFunction == funcs.end()) continue;
        std::vector<FunctionChunk> ownedChunks =
            analyzedFunction->chunks;
        if (ownedChunks.empty() && analyzedFunction->size)
            ownedChunks.push_back({ functionAddress,
                                    analyzedFunction->size });
        auto ownedAddress = [&](uint64_t address) {
            for (const FunctionChunk& chunk : ownedChunks)
                { poll.tick(); if (chunk.size && address >= chunk.address &&
                    address - chunk.address < chunk.size)
                    return true; }
            return false;
        };
        auto ownedSpan = [&](uint64_t address,
                             uint64_t size) {
            if (!size) return false;
            for (const FunctionChunk& chunk : ownedChunks) { poll.tick(); 
                if (!chunk.size || address < chunk.address)
                    continue;
                const uint64_t offset = address - chunk.address;
                if (offset <= chunk.size &&
                    size <= static_cast<uint64_t>(chunk.size) -
                                offset)
                    return true;
            }
            return false;
        };

        AuthorizationPatchAdvisorInput adviceInput;
        if (passInputs.decoder.arch == Arch::X86)
            adviceInput.architecture =
                AuthorizationPatchArchitecture::X86;
        else if (passInputs.decoder.arch == Arch::X64)
            adviceInput.architecture =
                AuthorizationPatchArchitecture::X64;
        adviceInput.functionAddress = functionAddress;
        adviceInput.functionAddressValid = true;

        // Decode ownership, not adjacent file availability,
        // bounds the replacement bytes.  In particular, an
        // entry block containing `xor eax,eax; ret` owns only
        // those three bytes even when another function follows
        // immediately in the same executable section.
        uint64_t contiguousEntryBytes = 0;
        bool entryBlockExact = false;
        for (const BasicBlock& block : summary.graph.blocks) { poll.tick(); 
            if (block.start != functionAddress ||
                block.insns.empty())
                continue;
            uint64_t cursor = functionAddress;
            bool contiguous = true;
            for (const Instruction& instruction : block.insns) { poll.tick(); 
                if (!instruction.length ||
                    instruction.address != cursor ||
                    instruction.length > UINT64_MAX - cursor) {
                    contiguous = false;
                    break;
                }
                cursor += instruction.length;
            }
            if (contiguous && cursor == block.end &&
                cursor > functionAddress) {
                contiguousEntryBytes =
                    cursor - functionAddress;
                entryBlockExact = ownedSpan(
                    functionAddress, contiguousEntryBytes);
            }
            break;
        }
        adviceInput.contiguousEntryOwnedBytes =
            contiguousEntryBytes;
        adviceInput.replacementExtentOwned =
            entryBlockExact && summary.graph.complete &&
            !analyzedFunction->ownershipTruncated &&
            analyzedFunction->boundaryConfidence !=
                FunctionBoundaryConfidence::Heuristic;

        size_t entryAvailable = 0;
        if (const uint8_t* entry = passInputs.bin->ptrFromVA(
                functionAddress, entryAvailable)) {
            const size_t captured =
                (std::min<size_t>)(entryAvailable, 8);
            adviceInput.functionBytes.assign(entry,
                entry + captured);
        }

        for (const Section& section : passInputs.bin->sections()) { poll.tick(); 
            if (section.virtualAddress >
                UINT64_MAX - passInputs.bin->imageBase())
                continue;
            const uint64_t sectionAddress =
                passInputs.bin->imageBase() +
                section.virtualAddress;
            const uint64_t sectionSize = (std::max)(
                section.virtualSize, section.rawSize);
            if (!sectionSize || functionAddress < sectionAddress)
                continue;
            const uint64_t displacement =
                functionAddress - sectionAddress;
            if (displacement >= sectionSize) continue;
            adviceInput.sectionExecutionKnown = true;
            adviceInput.sectionExecutable = section.executable;
            break;
        }
        adviceInput.replacementExtentOwned &=
            adviceInput.sectionExecutionKnown &&
            adviceInput.sectionExecutable;

        adviceInput.returnAnalysisComplete = returned.complete;
        switch (predicate.returnContract) {
        case AuthorizationTrailBooleanContract::CanonicalZeroOrOne:
            adviceInput.booleanContract =
                AuthorizationPatchBooleanContract::CanonicalZeroOrOne;
            break;
        case AuthorizationTrailBooleanContract::NonzeroIsTrue:
            adviceInput.booleanContract =
                AuthorizationPatchBooleanContract::NonzeroIsTrue;
            break;
        case AuthorizationTrailBooleanContract::ZeroIsTrue:
            adviceInput.booleanContract =
                AuthorizationPatchBooleanContract::ZeroIsTrue;
            break;
        case AuthorizationTrailBooleanContract::OneIsTrue:
            adviceInput.booleanContract =
                AuthorizationPatchBooleanContract::OneIsTrue;
            break;
        case AuthorizationTrailBooleanContract::Unknown:
            adviceInput.booleanContract =
                AuthorizationPatchBooleanContract::Unknown;
            break;
        }
        if (returned.validWidthKnown &&
            returned.validWidthBits <= 255)
            adviceInput.returnWidthBits =
                static_cast<uint8_t>(returned.validWidthBits);
        adviceInput.authorizationStateLinked =
            predicate.authorizationSourceLinked;
        adviceInput.centralizedPredicate =
            predicate.role !=
                AuthorizationTrailPredicateRole::Candidate &&
            predicate.uniqueCallerCount >= 2;

        // Entry coverage is a bounded static claim over every
        // retained exact source, not merely direct calls. Check
        // overlapping discovered function roots (loader
        // symbols, exports, unwind entries, callbacks, pointer
        // tables/classifier roots), explicit landmarks, and the
        // complete whole-image xref index. An external branch,
        // tail transfer, or any address-taken data reference to
        // an interior byte is an alternate entry/refusal.
        adviceInput.entryCoverageComplete =
            triage.callEdgesComplete && xrefIdx &&
            xrefIdx->complete &&
            triage.functionOwnershipComplete &&
            !candidateFunctionsTruncated &&
            summary.graph.complete &&
            summary.annotations.complete &&
            !summary.annotations.ownershipTruncated &&
            !analyzedFunction->ownershipTruncated &&
            summary.annotations.boundaryConfidence !=
                FunctionBoundaryConfidence::Heuristic &&
            !ownedChunks.empty();

        for (const FuncResult& possibleEntry : funcs) { poll.tick(); 
            if (possibleEntry.address != functionAddress &&
                ownedAddress(possibleEntry.address)) {
                adviceInput.alternateEntryPresent = true;
                break;
            }
        }
        if (!adviceInput.alternateEntryPresent) {
            for (const BinaryFile::Export& exported :
                 passInputs.bin->exports()) { poll.tick(); 
                if (exported.mapped &&
                    exported.va != functionAddress &&
                    ownedAddress(exported.va)) {
                    adviceInput.alternateEntryPresent = true;
                    break;
                }
            }
        }
        if (!adviceInput.alternateEntryPresent) {
            for (const BinaryFile::PeRuntimeFunction& unwind :
                 passInputs.bin->runtimeFunctions()) { poll.tick(); 
                if (unwind.rangeValid &&
                    unwind.beginVA != functionAddress &&
                    ownedAddress(unwind.beginVA)) {
                    adviceInput.alternateEntryPresent = true;
                    break;
                }
            }
        }
        if (!adviceInput.alternateEntryPresent) {
            for (const AnalysisLandmark& landmark :
                 passInputs.bin->analysisLandmarks()) { poll.tick(); 
                if (landmark.address != functionAddress &&
                    ownedAddress(landmark.address)) {
                    adviceInput.alternateEntryPresent = true;
                    break;
                }
            }
        }
        if (!adviceInput.alternateEntryPresent && xrefIdx) {
            for (const auto& [target, sources] :
                 xrefIdx->toTarget) { poll.tick(); 
                if (target == functionAddress ||
                    !ownedAddress(target))
                    continue;
                for (uint64_t source : sources) { poll.tick(); 
                    const bool dataReference =
                        xrefIdx->accessOf.find(source) !=
                        xrefIdx->accessOf.end();
                    if (!ownedAddress(source) || dataReference) {
                        adviceInput.alternateEntryPresent = true;
                        break;
                    }
                }
                if (adviceInput.alternateEntryPresent) break;
            }
        }

        bool returnStyleComplete = returned.complete &&
            !returned.exits.empty();
        bool returnStyleSet = false;
        AuthorizationPatchReturnStyle commonStyle =
            AuthorizationPatchReturnStyle::Unknown;
        uint16_t commonPop = 0;
        for (const FunctionReturnExitObservation& exit :
             returned.exits) { poll.tick(); 
            if (!exit.returnVAValid) {
                returnStyleComplete = false;
                continue;
            }
            const Instruction* instruction =
                authorizationInstructionAt(summary.graph,
                                           exit.returnVA,&poll);
            if (!instruction ||
                (authorizationLower(instruction->mnemonic,&poll) !=
                     "ret" &&
                 authorizationLower(instruction->mnemonic,&poll) !=
                     "retn")) {
                returnStyleComplete = false;
                continue;
            }
            bool popValid = false;
            uint64_t popValue = 0;
            for (const TypedOperand& operand :
                 instruction->typedOperands) { poll.tick(); 
                if (operand.kind != OperandKind::Immediate)
                    continue;
                if (popValid || operand.immediate > 0xffffu) {
                    returnStyleComplete = false;
                    break;
                }
                popValid = true;
                popValue = operand.immediate;
            }
            if (!popValid && !instruction->operands.empty()) {
                AuthorizationIntegerLiteral parsed;
                if (!authorizationParseInteger(
                        instruction->operands, parsed,&poll) ||
                    parsed.bits > 0xffffu) {
                    returnStyleComplete = false;
                    continue;
                }
                popValid = true;
                popValue = parsed.bits;
            }
            const AuthorizationPatchReturnStyle style =
                popValid
                    ? AuthorizationPatchReturnStyle::NearReturnPop
                    : AuthorizationPatchReturnStyle::NearReturn;
            const uint16_t pop =
                static_cast<uint16_t>(popValue);
            if (!returnStyleSet) {
                commonStyle = style;
                commonPop = pop;
                returnStyleSet = true;
            } else if (commonStyle != style ||
                       commonPop != pop) {
                returnStyleComplete = false;
            }
        }
        adviceInput.returnStyleAnalysisComplete =
            returnStyleComplete && returnStyleSet;
        adviceInput.returnStyle = commonStyle;
        adviceInput.stackPopBytes = commonPop;

        bool sawCall = false;
        bool callsOnlyTransport = true;
        auto normalizedCallName = [&](std::string value) {
            value = authorizationLower(std::move(value),&poll);
            if (const size_t bang = value.rfind('!');
                bang != std::string::npos)
                value.erase(0, bang + 1);
            while (!value.empty() &&
                   (value.front() == '_' ||
                    value.front() == '@'))
                { poll.tick(); value.erase(value.begin()); }
            if (const size_t suffix = value.rfind('@');
                suffix != std::string::npos &&
                suffix + 1 < value.size() &&
                std::all_of(value.begin() + suffix + 1,
                            value.end(), [&](unsigned char c) {
                                return std::isdigit(c) != 0;
                            }))
                value.erase(suffix);
            return value;
        };
        static constexpr std::string_view kCleanupCalls[] = {
            "free", "cfree", "heapfree", "localfree",
            "globalfree", "closehandle", "closesocket",
            "regclosekey", "winhttpclosehandle",
            "internetclosehandle", "deletedcriticalsection"
        };
        static constexpr std::string_view kSecurityCalls[] = {
            "security_check_cookie", "report_gsfailure",
            "fastfail", "failfast"
        };
        for (const ApiCallObservation& call :
             summary.annotations.apiCalls) { poll.tick(); 
            sawCall = true;
            bool exactNetwork = false;
            if (call.targetVAValid) {
                const auto imported =
                    authorizationImports.find(call.targetVA);
                if (imported != authorizationImports.end())
                    exactNetwork = LookupNetworkApi(
                        imported->second.dll,
                        imported->second.name).has_value();
            }
            callsOnlyTransport &= exactNetwork;
            const std::string normalized =
                normalizedCallName(call.resolvedName);
            for (std::string_view cleanup : kCleanupCalls)
                { poll.tick(); if (normalized == cleanup) {
                    adviceInput.stringOrHeapCleanupPresent = true;
                    break;
                } }
            for (std::string_view security : kSecurityCalls)
                { poll.tick(); if (normalized.find(security) !=
                    std::string::npos) {
                    adviceInput.stackCookieOrSecurityEpiloguePresent =
                        true;
                    break;
                } }
        }
        adviceInput.sideEffectAnalysisComplete =
            summary.graph.complete &&
            summary.annotations.complete;
        const bool sideEffectLight =
            authorizationPredicateSideEffectLight(
                summary.graph, summary.annotations,&poll);
        adviceInput.otherSideEffectsPresent =
            !sideEffectLight;
        adviceInput.transportBehaviorOnly =
            sawCall && callsOnlyTransport;

        adviceInput.proofConfidence = predicate.confidence;
        adviceInput.evidence = predicate.evidence;
        if (!adviceInput.evidence.empty())
            adviceInput.evidence += "; ";
        adviceInput.evidence +=
            std::to_string(predicate.uniqueCallerCount) +
            " unique caller(s), " +
            std::to_string(predicate.guardedOperationCount) +
            " guarded operation(s); bounded entry and return safety checks applied";

        AuthorizationPredicatePatchAdvice retained;
        retained.function = predicate.function;
        retained.advice =
            AdviseAuthorizationPredicatePatch(adviceInput);
        evidence.advice.push_back(
            std::move(retained));
    }
    poll.checkpoint();evidence.usage=work.finish(TriageRetainedStorage(evidence,&poll));return evidence;
}
} // namespace ds::detail
