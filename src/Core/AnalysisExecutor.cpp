//
// AnalysisService.cpp — see AnalysisService.h.
//
#include "AnalysisExecutor.h"
#include "PersistentAnalysisCache.h"
#include "LibraryCodeDatabase.h"
#include "AnalysisDependencies.h"
#include "AnalysisDigest.h"
#include "AnalysisTriagePass.h"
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

namespace ds {
namespace {
static bool mappedSpan(const BinaryFile& bin, uint64_t address, uint64_t size) {
    if (!size || address > UINT64_MAX - size) return false;
    size_t available = 0;
    return bin.ptrFromVA(address, available) && size <= static_cast<uint64_t>(available);
}

static NoreturnCallResolver
noreturnResolver(const BinaryFile* bin,
                 std::shared_ptr<const ProjectAnalysisOverrides> overrides,
                 std::shared_ptr<const std::vector<uint64_t>> inferredTargets = {},
                 const std::vector<FuncResult>* inferredFunctions = nullptr) {
    auto targets = std::make_shared<std::vector<uint64_t>>();
    auto forcedReturning = std::make_shared<std::vector<uint64_t>>();
    if (inferredTargets) *targets = *inferredTargets;
    if (inferredFunctions)
        for (const FuncResult& function : *inferredFunctions)
            if (function.noreturnValid && function.noreturn)
                targets->push_back(function.address);
    if (bin) {
        for (const BinaryFile::Import& item : bin->imports())
            if (item.addressKnown && IsKnownNoreturnApi(item.name))
                targets->push_back(item.iatVA);
    }
    if (overrides) {
        targets->reserve(targets->size() + overrides->functions.size());
        forcedReturning->reserve(overrides->functions.size());
        for (const PjFunctionOverride& item : overrides->functions) {
            if (item.action != PjFunctionAction::Define) continue;
            if (item.noreturn == PjOverrideBool::True) targets->push_back(item.address);
            else if (item.noreturn == PjOverrideBool::False)
                forcedReturning->push_back(item.address);
        }
    }
    auto normalize = [](std::vector<uint64_t>& values) {
        std::sort(values.begin(), values.end());
        values.erase(std::unique(values.begin(), values.end()), values.end());
    };
    normalize(*targets);
    normalize(*forcedReturning);
    if (targets->empty()) return {};
    return [targets = std::move(targets), forcedReturning = std::move(forcedReturning)](
               uint64_t target) {
        if (std::binary_search(forcedReturning->begin(), forcedReturning->end(), target))
            return false;
        return std::binary_search(targets->begin(), targets->end(), target);
    };
}

static std::string_view analystCallingConvention(
    const std::shared_ptr<const ProjectAnalysisOverrides>& overrides,
    uint64_t functionAddress) {
    if (!overrides) return {};
    for (const PjFunctionOverride& item : overrides->functions)
        if (item.address == functionAddress &&
            item.action == PjFunctionAction::Define)
            return item.callingConvention;
    return {};
}

static std::vector<uint64_t>
analystFunctionSeeds(const BinaryFile& bin,
                     const std::shared_ptr<const ProjectAnalysisOverrides>& overrides) {
    std::vector<uint64_t> seeds;
    if (!overrides) return seeds;
    seeds.reserve(overrides->functions.size());
    for (const PjFunctionOverride& item : overrides->functions) {
        size_t ignored = 0;
        if (item.action == PjFunctionAction::Define &&
            bin.ptrFromVA(item.address, ignored))
            seeds.push_back(item.address);
    }
    std::sort(seeds.begin(), seeds.end());
    seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
    return seeds;
}

static FunctionNoreturnDecisionResolver analystNoreturnDecisions(
    const std::shared_ptr<const ProjectAnalysisOverrides>& overrides) {
    if (!overrides) return {};
    auto decisions = std::make_shared<std::vector<std::pair<uint64_t, bool>>>();
    decisions->reserve(overrides->functions.size());
    for (const PjFunctionOverride& item : overrides->functions) {
        if (item.action != PjFunctionAction::Define ||
            item.noreturn == PjOverrideBool::Unspecified)
            continue;
        decisions->push_back({item.address, item.noreturn == PjOverrideBool::True});
    }
    std::stable_sort(decisions->begin(), decisions->end(),
                     [](const auto& a, const auto& b) { return a.first < b.first; });
    decisions->erase(std::unique(decisions->begin(), decisions->end(),
                                 [](const auto& a, const auto& b) {
                                     return a.first == b.first;
                                 }), decisions->end());
    if (decisions->empty()) return {};
    return [decisions = std::move(decisions)](uint64_t target) -> std::optional<bool> {
        auto it = std::lower_bound(decisions->begin(), decisions->end(), target,
                                   [](const auto& item, uint64_t address) {
                                       return item.first < address;
                                   });
        if (it == decisions->end() || it->first != target) return std::nullopt;
        return it->second;
    };
}

static void applyFunctionOverrides(const BinaryFile& bin,
                                   const ProjectAnalysisOverrides& overrides,
                                   std::vector<FuncResult>& functions) {
    if (overrides.functions.empty()) return;
    for (const PjFunctionOverride& decision : overrides.functions) {
        auto it = std::find_if(functions.begin(), functions.end(), [&](const FuncResult& fn) {
            return fn.address == decision.address;
        });
        if (decision.action == PjFunctionAction::Undefine) {
            if (it != functions.end()) functions.erase(it);
            continue;
        }

        // A stale project coordinate must not manufacture an unmapped function.
        size_t ignored = 0;
        if (!bin.ptrFromVA(decision.address, ignored)) continue;
        if (it == functions.end()) {
            char name[32];
            std::snprintf(name, sizeof(name), "sub_%llX",
                          static_cast<unsigned long long>(decision.address));
            functions.push_back({ decision.address, 0, name, false,
                                  "authoritative analyst definition", false });
            it = std::prev(functions.end());
        }
        it->guessed = false;
        it->libraryMatched = false;
        it->nameEvidence = {};
        it->reason = "authoritative analyst definition";
        it->analystDefined = true;
        it->seedKind = FunctionSeedKind::Analyst;
        it->boundaryConfidence = FunctionBoundaryConfidence::Authoritative;
        it->noreturnValid = decision.noreturn != PjOverrideBool::Unspecified;
        it->noreturn = decision.noreturn == PjOverrideBool::True;
        it->analystMode = decision.mode == PjFunctionMode::ARM ? 1
                          : decision.mode == PjFunctionMode::Thumb ? 2 : 0;
        it->callingConvention = decision.callingConvention;
        it->prototype = decision.prototype;
        if (decision.exactExtentValid && mappedSpan(bin, decision.address, decision.exactSize))
            it->size = static_cast<uint32_t>(decision.exactSize);
        if (decision.exactExtentValid && mappedSpan(bin, decision.address, decision.exactSize))
            it->chunks = {{decision.address, static_cast<uint32_t>(decision.exactSize)}};
    }
    std::sort(functions.begin(), functions.end(), [](const FuncResult& a, const FuncResult& b) {
        return a.address < b.address;
    });
}

// Pass-input digests are produced on a worker from immutable request snapshots.
// They are deliberately framed and deterministic even for unordered maps.
// contentHash() intentionally identifies pristine file bytes only.  Every
// cached static pass also carries VAs, so reopening identical Raw bytes at a
// different base/entry/landmark set (or changing a loader's section mapping)
// must form a distinct service-cache identity.
static constexpr uint32_t cachePassKind(AnalysisCachePass pass) {
    switch (pass) {
    case AnalysisCachePass::Strings: return K_Strings;
    case AnalysisCachePass::Functions: return K_Funcs;
    case AnalysisCachePass::Listing: return K_Listing;
    case AnalysisCachePass::ListingPrefix: return K_ListingPrefix;
    case AnalysisCachePass::Xref: return K_Xref;
    case AnalysisCachePass::Intent: return K_Intent;
    case AnalysisCachePass::CallGraph: return K_CallGraph;
    case AnalysisCachePass::CrackmeTriage: return K_CrackmeTriage;
    case AnalysisCachePass::Decompile: return K_Decompile;
    case AnalysisCachePass::Behavior: return K_Behavior;
    }
    return 0;
}

static uint64_t binaryMappingInputsDigest(const BinaryFile& binary) {
    PassDigest digest;
    digest.u8(static_cast<uint8_t>(binary.format()));
    digest.u8(binary.isMappedImage() ? 1u : 0u);
    digest.u64(binary.imageBase());
    digest.u8(binary.hasEntryPoint() ? 1u : 0u);
    digest.u64(binary.entryPoint());
    digest.u64(binary.hasEntryPoint() ? binary.entryPointVA() : 0);
    digest.u8(binary.rawEntryExplicit() ? 1u : 0u);
    digest.u64(binary.overlayOffset());
    digest.u64(binary.overlaySize());

    digest.u64(static_cast<uint64_t>(binary.sections().size()));
    for (const Section& section : binary.sections()) {
        digest.text(section.name);
        digest.u64(section.virtualAddress);
        digest.u64(section.virtualSize);
        digest.u64(section.rawOffset);
        digest.u64(section.rawSize);
        digest.u32(section.characteristics);
        digest.u8(section.executable ? 1u : 0u);
    }

    digest.u64(static_cast<uint64_t>(binary.analysisLandmarks().size()));
    for (const AnalysisLandmark& landmark : binary.analysisLandmarks()) {
        digest.u64(landmark.address);
        digest.text(landmark.name);
        digest.text(landmark.evidence);
    }
    return digest.finish();
}

static uint64_t listingInputsDigest(const ListingLayout* layout,
                                    const std::vector<StrResult>& strings,
                                    const CodeDataMap* codeData) {
    PassDigest digest;
    digest.u8(layout ? 1u : 0u);
    if (layout) {
        digest.u8(layout->peHeaderVisible ? 1u : 0u);
        digest.u8(layout->peHeaderFolded ? 1u : 0u);
        digest.u64(static_cast<uint64_t>(layout->sections.size()));
        for (const ListingSectionState& section : layout->sections) {
            digest.u64(section.rva);
            digest.text(section.name);
            digest.u8(section.visible ? 1u : 0u);
            digest.u8(section.folded ? 1u : 0u);
        }
    }
    digest.u64(static_cast<uint64_t>(strings.size()));
    for (const StrResult& string : strings) {
        digest.u64(string.address);
        digest.text(string.text);
        digest.u8(string.wide ? 1u : 0u);
        digest.u8(string.textTruncated ? 1u : 0u);
    }
    digest.u8(codeData ? 1u : 0u);
    if (codeData) {
        // imageRevision is a transient object generation, not semantic input.
        digest.u64(static_cast<uint64_t>(codeData->spans.size()));
        for (const CodeDataSpan& span : codeData->spans) {
            digest.u64(span.address);
            digest.u64(span.size);
            digest.u8(static_cast<uint8_t>(span.kind));
            digest.u8(span.elementWidth);
            digest.u8(static_cast<uint8_t>(span.confidence));
            digest.text(span.evidence);
        }
    }
    digest.u64(kDefaultListingDataByteCap);
    return digest.finish();
}

static uint64_t listingPrefixInputsDigest(uint64_t startVA, uint64_t pageBase,
                                          uint64_t targetPage, uint64_t readBytes) {
    PassDigest digest;
    digest.u64(startVA);
    digest.u64(pageBase);
    digest.u64(targetPage);
    digest.u64(readBytes);
    digest.u64(kListingPrefixExactByteCap);
    return digest.finish();
}

static uint64_t functionInputsDigest(const std::vector<FuncResult>& functions) {
    PassDigest digest;
    digest.u64(static_cast<uint64_t>(functions.size()));
    for (const FuncResult& function : functions) {
        digest.u64(function.address);
        digest.u32(function.size);
        digest.text(function.name);
        digest.u8(function.guessed ? 1u : 0u);
        digest.u8(function.libraryMatched ? 1u : 0u);
        digest.u8(function.isExport ? 1u : 0u);
        digest.u8(function.analystDefined ? 1u : 0u);
        digest.u8(static_cast<uint8_t>(function.seedKind));
        digest.u8(static_cast<uint8_t>(function.boundaryConfidence));
        digest.u8(function.ownershipTruncated ? 1u : 0u);
        digest.u64(static_cast<uint64_t>(function.chunks.size()));
        for (const FunctionChunk& chunk : function.chunks) {
            digest.u64(chunk.address);
            digest.u32(chunk.size);
        }
    }
    return digest.finish();
}

static uint64_t xrefInputsDigest(const XrefIndex* xref) {
    PassDigest digest;
    digest.u8(xref ? 1u : 0u);
    if (!xref) return digest.finish();
    digest.u8(xref->complete ? 1u : 0u);
    digest.u8(static_cast<uint8_t>(xref->stopReason));
    digest.u64(xref->bytesSwept);
    digest.u64(xref->decodeAttempts);
    digest.u64(xref->acceptedEdges);
    digest.u8(xref->classificationApplied ? 1u : 0u);
    digest.u8(xref->classificationTruncated ? 1u : 0u);
    digest.u64(xref->classificationScopeDigest);
    digest.u64(xref->classificationDataBytes);
    std::vector<uint64_t> targets;
    targets.reserve(xref->toTarget.size());
    for (const auto& item : xref->toTarget) targets.push_back(item.first);
    std::sort(targets.begin(), targets.end());
    digest.u64(static_cast<uint64_t>(targets.size()));
    for (uint64_t target : targets) {
        digest.u64(target);
        const auto found = xref->toTarget.find(target);
        if (found == xref->toTarget.end()) { digest.u64(0); continue; }
        digest.u64(static_cast<uint64_t>(found->second.size()));
        for (uint64_t source : found->second) {
            digest.u64(source);
            digest.u8(xref->access(source));
        }
    }
    return digest.finish();
}

static uint64_t xrefPolicyDigest() {
    PassDigest digest;
    // Schema marker: v3 suppresses ambiguous bare-immediate zero while
    // preserving explicit VA-zero memory and direct-control-flow references.
    digest.u64(4); // classification-aware scope and authoritative static references
    digest.u64(kDefaultXrefByteBudget);
    digest.u64(kDefaultXrefDecodeBudget);
    digest.u64(static_cast<uint64_t>(kDefaultXrefEdgeBudget));
    digest.u64(static_cast<uint64_t>(kDefaultXrefTargetBudget));
    return digest.finish();
}

static uint64_t noreturnInputsDigest(const std::vector<uint64_t>* targets) {
    PassDigest digest;
    // The resolver treats this snapshot as a set. Equivalent discovery order
    // and duplicate entries must retain the same derived-result identity.
    std::vector<uint64_t> ordered;
    if (targets) ordered = *targets;
    std::sort(ordered.begin(), ordered.end());
    ordered.erase(std::unique(ordered.begin(), ordered.end()), ordered.end());
    digest.u64(static_cast<uint64_t>(ordered.size()));
    for (uint64_t target : ordered) digest.u64(target);
    return digest.finish();
}

static uint64_t decompileInputsDigest(uint64_t lo, uint64_t hi,
                                      const DecompileNameMap* names,
                                      std::string_view signature,
                                      const FunctionPrototype* prototype,
                                      const std::vector<FunctionChunk>* chunks,
                                      bool ownershipTruncated,
                                      const std::vector<uint64_t>* noreturnTargets,
                                      DecompileRepresentationLevel representation,
                                      const DecompileBindingContext* bindings, const TypeRegistry* types) {
    PassDigest digest;
    digest.u64(bindings ? DecompileBindingContextDigest(*bindings) : 0);
    digest.u64(types ? TypeRegistryDigest(*types) : 0);
    digest.u64(lo);
    digest.u64(hi);
    digest.u8(static_cast<uint8_t>(representation));
    const std::string canonicalPrototype = prototype
        ? FormatFunctionPrototype(*prototype) : std::string{};
    digest.text(prototype ? std::string_view(canonicalPrototype) : signature);
    digest.u8(ownershipTruncated ? 1 : 0);
    digest.u64(chunks ? static_cast<uint64_t>(chunks->size()) : 0);
    if (chunks) for (const FunctionChunk& chunk : *chunks) {
        digest.u64(chunk.address);
        digest.u64(chunk.size);
    }
    digest.u64(noreturnInputsDigest(noreturnTargets));
    std::vector<std::pair<uint64_t, std::string_view>> ordered;
    if (names) {
        ordered.reserve(names->size());
        for (const auto& name : *names) ordered.emplace_back(name.first, name.second);
        std::sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            return a.second < b.second;
        });
    }
    digest.u64(static_cast<uint64_t>(ordered.size()));
    for (const auto& name : ordered) {
        digest.u64(name.first);
        digest.text(name.second);
    }
    return digest.finish();
}

}
void ExecuteAnalysisPasses(const AnalysisExecutionRequest& job, AnalysisExecutionContext& context) {
    const auto& superseded = context.cancelled;
    const auto& emit = context.publish;
    auto setPhase = [&](AnalysisPhase phase, uint32_t total, uint64_t) {
        context.phase(static_cast<uint32_t>(phase), total);
    };
    if (superseded() || !job.bin) return;
    std::unique_ptr<IDisassembler> dis;
    auto workerDecoder = [&]() -> IDisassembler& {
        if (dis) return *dis;
        auto candidate = context.decoderFactory ? context.decoderFactory(job.decoder) : nullptr;
        if (!candidate) throw std::runtime_error("decoder factory returned no decoder");
        if (job.decoder.arch == Arch::GML && job.bin->gameMakerArchive())
            AttachGameMakerArchive(*candidate, job.bin->gameMakerArchive());
        if (!candidate->ready()) {
            std::string message = "decoder initialization failed";
            if (!candidate->errorMessage().empty()) { message += ": "; message.append(candidate->errorMessage()); }
            throw std::runtime_error(message);
        }
        if (job.decoder.arch == Arch::JVM && job.bin->javaClass())
            AttachJvmClass(*candidate, job.bin->javaClass());
        dis = std::move(candidate);
        return *dis;
    };

    if ((job.kinds & K_ValueOrigin) && job.targetInputs<ValueOriginAnalysisInputs>().request) {
        const auto& request = *job.targetInputs<ValueOriginAnalysisInputs>().request;
        auto cancelled = [&] {
            return superseded() || (request.cancellation && request.cancellation->load(std::memory_order_acquire));
        };
        auto value = BuildValueOrigin(*job.bin, workerDecoder(), job.decoder.arch, request, cancelled);
        if (!cancelled() && !value.cancelled) {
            AnalysisResult result; result.set<ValueOriginAnalysisOutput>();
            result.as<ValueOriginAnalysisOutput>().valueOrigin = std::make_shared<const ValueOriginResult>(std::move(value));
            result.requestId = request.requestId;
            emit(std::move(result));
        }
        if (job.kinds == K_ValueOrigin) return;
    }

    if ((job.kinds & K_StringActionTrace) && job.targetInputs<StringActionAnalysisInputs>().request) {
        auto request = *job.targetInputs<StringActionAnalysisInputs>().request;
        auto cancelled = [&] {
            return superseded() || (request.cancellation && request.cancellation->load(std::memory_order_acquire));
        };
        constexpr size_t kMaxFunctions = 100000;
        const auto& functions = job.targetInputs<StringActionAnalysisInputs>().functions;
        if (functions) {
            request.functions.clear();
            request.functions.reserve(std::min(functions->size(), kMaxFunctions));
            for (size_t i = 0; i < std::min(functions->size(), kMaxFunctions); ++i) {
                if (cancelled()) return;
                const auto& f = (*functions)[i];
                DiscoveredFunction next;
                next.address = f.address; next.size = f.size; next.name = f.name;
                next.isExport = f.isExport; next.noreturn = f.noreturn;
                const size_t chunks = std::min<size_t>(f.chunks.size(), 256);
                next.chunks.assign(f.chunks.begin(), f.chunks.begin() + chunks);
                next.ownershipTruncated = f.ownershipTruncated || chunks != f.chunks.size();
                next.seedKind = f.seedKind; next.boundaryConfidence = f.boundaryConfidence;
                request.functions.push_back(std::move(next));
            }
        }
        auto trace = BuildStringActionTrace(*job.bin, workerDecoder(), job.decoder.arch, request, cancelled);
        if (functions && functions->size() > kMaxFunctions) {
            trace.complete = false;
            trace.limitations.push_back("Function inventory limited to 100,000 entries.");
        }
        if (!cancelled() && !trace.cancelled) {
            AnalysisResult result; result.set<StringActionAnalysisOutput>();
            result.as<StringActionAnalysisOutput>().stringActionTrace = std::make_shared<const StringActionTraceResult>(std::move(trace));
            result.requestId = request.requestId;
            emit(std::move(result));
        }
        if (job.kinds == K_StringActionTrace) return;
    }

    if ((job.kinds & K_BehaviorSearch) && job.targetInputs<BehaviorSearchAnalysisInputs>().request) {
        auto request = *job.targetInputs<BehaviorSearchAnalysisInputs>().request;
        auto cancelled = [&] {
            return superseded() || (request.cancellation && request.cancellation->load(std::memory_order_acquire));
        };
        // Convert immutable document snapshots on the worker. Neither string
        // inventories nor owned function chunks are copied by the render loop.
        const size_t functionLimit = (std::min)(request.limits.maxInputFunctions, size_t{100000});
        const size_t stringLimit = (std::min)(request.limits.maxInputStrings, size_t{250000});
        const auto& functions = *job.targetInputs<BehaviorSearchAnalysisInputs>().functions;
        const auto& strings = *job.targetInputs<BehaviorSearchAnalysisInputs>().strings;
        request.functions.clear(); request.strings.clear();
        request.functions.reserve((std::min)(functions.size(), functionLimit));
        request.strings.reserve((std::min)(strings.size(), stringLimit));
        bool chunksLimited = false, stringTextLimited = false;
        for (size_t i = 0; i < (std::min)(functions.size(), functionLimit); ++i) {
            if (cancelled()) return;
            const auto& f = functions[i];
            DiscoveredFunction next;
            next.address = f.address; next.size = f.size; next.name = f.name;
            next.isExport = f.isExport; next.noreturn = f.noreturn;
            const size_t chunks = (std::min)(f.chunks.size(), size_t{256});
            next.chunks.assign(f.chunks.begin(), f.chunks.begin() + chunks);
            next.ownershipTruncated = f.ownershipTruncated || chunks != f.chunks.size();
            chunksLimited |= chunks != f.chunks.size();
            next.seedKind = f.seedKind; next.boundaryConfidence = f.boundaryConfidence;
            request.functions.push_back(std::move(next));
        }
        for (size_t i = 0; i < (std::min)(strings.size(), stringLimit); ++i) {
            if (cancelled()) return;
            stringTextLimited |= strings[i].textTruncated;
            request.strings.push_back({strings[i].address, strings[i].text});
        }
        auto search = BuildBehaviorSearch(*job.bin, workerDecoder(), job.decoder.arch, request, cancelled);
        if (functions.size() > functionLimit || strings.size() > stringLimit || chunksLimited) {
            search.complete = false;
            search.limitations.push_back("Input inventory was bounded on the analysis worker; additional strings, functions or chunks may be omitted.");
        }
        if (stringTextLimited) {
            search.complete = false;
            search.limitations.push_back("Some scanned strings contain only a retained prefix; text beyond those prefixes was not searched.");
        }
        if (!cancelled() && !search.cancelled) {
            AnalysisResult result; result.set<BehaviorSearchAnalysisOutput>();
            result.as<BehaviorSearchAnalysisOutput>().behaviorSearch = std::make_shared<const BehaviorSearchResult>(std::move(search));
            result.requestId = request.requestId;
            emit(std::move(result));
        }
        if (job.kinds == K_BehaviorSearch) return;
    }

    // FILE's lazy descriptor layout needs neither scanned strings nor discovered
    // functions. Publish it before those potentially long passes so a newly
    // opened image remains browsable. ModuleRegistry jobs retain their existing
    // final-only contract, and consumers retain a richer on-screen layout when
    // refreshing an already populated document.
    if (!job.modBase && (job.kinds & K_Listing) &&
        (job.kinds & (K_Strings | K_Funcs)) &&
        !superseded()) {
        setPhase(AnalysisPhase::Listing, 0, job.modBase);
        std::shared_ptr<const CodeDataMap> initialData;
        if (job.analysisOverrides && !job.analysisOverrides->data.empty()) {
            // Apply only explicit analyst decisions. The Unknown base spans
            // supply no derived classification or function authority. Merge
            // overlapping section extents before the ordinary override adapter.
            auto unknown = std::make_shared<CodeDataMap>();
            unknown->imageRevision = job.bin->imageRevision();
            for (const auto& region : PlanListingRegions(*job.bin, job.listing.layout.get())) {
                if (superseded()) return;
                if (!region.executable || !region.mappedSize) continue;
                // CodeData spans use representable exclusive ends. A final byte
                // at UINT64_MAX remains Unknown in BuildListingRows itself.
                const uint64_t size = std::min(region.mappedSize, UINT64_MAX - region.address);
                if (!size) continue;
                if (!unknown->spans.empty()) {
                    CodeDataSpan& previous = unknown->spans.back();
                    const uint64_t delta = region.address - previous.address;
                    if (delta <= previous.size) {
                        previous.size = std::max(previous.size, delta + size);
                        continue;
                    }
                }
                CodeDataSpan span;
                span.address = region.address;
                span.size = size;
                unknown->spans.push_back(std::move(span));
            }
            initialData = ApplyCodeDataOverrides(*job.bin, job.analysisOverrides->data,
                                                std::move(unknown));
        }
        AnalysisResult initial; initial.set<ListingAnalysisOutput>();
        auto& output = initial.as<ListingAnalysisOutput>();
        output.listRows = BuildListingRows(*job.bin, {}, superseded, &context.progress,
            job.listing.layout.get(), kDefaultListingDataByteCap, initialData.get());
        if (superseded()) return;
        for (const auto& row : output.listRows) if (row.type == ListingRowType::CodePage) {
            ++output.listingCodePages;
            output.listingCodeBytes = row.aux > UINT64_MAX - output.listingCodeBytes
                ? UINT64_MAX : output.listingCodeBytes + row.aux;
        }
        output.initial = true;
        emit(std::move(initial)); // uncached: final pass retains its exact inputs/cache key
    }

    // Pristine project identity and caller patch history do not prove current
    // bytes: callers may writeImage directly. Uncached traces above need no
    // image digest. Cacheable work hashes cancellably on a worker, retaining
    // only a bounded weak memo between jobs.
    uint64_t imageBytesDigest = 0;
    const auto& behaviorRequest = job.targetInputs<BehaviorAnalysisInputs>().request;
    const auto hashCancelled = [&] {
        return superseded() || (behaviorRequest && behaviorRequest->cancellation &&
            behaviorRequest->cancellation->load(std::memory_order_acquire));
    };
    if (!(behaviorRequest && behaviorRequest->sessionBound) &&
        !context.imageDigest(*job.bin, hashCancelled, imageBytesDigest)) return;

    if ((job.kinds & K_Behavior) && job.targetInputs<BehaviorAnalysisInputs>().request) {
        auto request = *job.targetInputs<BehaviorAnalysisInputs>().request;
        auto cancelled = [&] {
            return superseded() || (request.cancellation &&
                request.cancellation->load(std::memory_order_acquire));
        };
        constexpr size_t kInventoryCap = 100000;
        const auto& functions = job.targetInputs<BehaviorAnalysisInputs>().functions;
        request.functions.clear();
        // Only object symbols with an exact scalar extent can name a value.
        // PE exports of unknown type/width and TLS locations are insufficient.
        for (const auto& symbol : job.bin->exports()) {
            if (cancelled()) return;
            if (request.namedFields.size() >= 512) break;
            if (!symbol.mapped || symbol.forwarded || symbol.isCode ||
                symbol.kind != BinaryFile::SymbolKind::Object || symbol.name.empty() ||
                symbol.va > INT64_MAX ||
                (symbol.size != 1 && symbol.size != 2 && symbol.size != 4 && symbol.size != 8)) continue;
            size_t available = 0;
            if (!job.bin->ptrFromVA(symbol.va, available) || available < symbol.size) continue;
            BehaviorSubjectEvidence subject;
            subject.field.valid = subject.field.global = true;
            subject.field.root = "global";
            subject.field.displacement = static_cast<int64_t>(symbol.va);
            subject.field.widthBits = static_cast<uint16_t>(symbol.size * 8);
            subject.entity = symbol.name;
            subject.symbolSupplied = true;
            subject.evidence = "Declared object symbol with an exact FILE-backed scalar address and width.";
            subject.path.push_back({symbol.va, 0, subject.evidence});
            request.namedFields.push_back(std::move(subject));
        }
        if (functions) {
            request.functions.reserve(std::min(functions->size(), kInventoryCap));
            for (size_t i = 0; i < std::min(functions->size(), kInventoryCap); ++i) {
                if (cancelled()) return;
                const auto& f = (*functions)[i];
                DiscoveredFunction next;
                next.address = f.address; next.size = f.size;
                // An inferred label is never new semantic evidence.
                next.name = f.guessed ? std::string() : f.name;
                next.isExport = f.isExport; next.noreturn = f.noreturn;
                const size_t chunks = std::min<size_t>(f.chunks.size(), 256);
                next.chunks.assign(f.chunks.begin(), f.chunks.begin() + chunks);
                next.ownershipTruncated = f.ownershipTruncated || chunks != f.chunks.size();
                next.seedKind = f.seedKind; next.boundaryConfidence = f.boundaryConfidence;
                request.functions.push_back(std::move(next));
            }
        }
        PassDigest inputs;
        inputs.u64(binaryMappingInputsDigest(*job.bin));
        inputs.u64(imageBytesDigest);
        inputs.u64(request.functionVA); inputs.u8(request.functionVAValid);
        inputs.text(request.entity);
        inputs.u64(functions ? functionInputsDigest(*functions) : 0);
        inputs.u64(xrefInputsDigest(request.xrefs.get()));
        const auto& limits = request.limits;
        for (size_t limit : {limits.maxFunctions, limits.maxInstructionsPerFunction,
            limits.maxTotalInstructions, limits.maxOperations, limits.maxSubjects,
            limits.maxCandidates, limits.maxDepth, limits.maxDataFlowSteps})
            inputs.u64(limit);
        inputs.u64(request.namedFields.size());
        for (const auto& subject : request.namedFields) {
            if (cancelled()) return;
            const auto& field = subject.field;
            inputs.u64(field.rootFunctionVA); inputs.text(field.root);
            inputs.u64(static_cast<uint64_t>(field.displacement));
            inputs.u32(field.widthBits); inputs.u8(field.global); inputs.u8(field.valid);
            inputs.u64(field.indices.size());
            for (const auto& index : field.indices) {
                inputs.text(index.value); inputs.u64(static_cast<uint64_t>(index.scale));
            }
            inputs.text(subject.entity); inputs.text(subject.evidence);
            inputs.u64(subject.functionVA); inputs.u64(subject.instructionVA);
            inputs.u64(subject.stringVA); inputs.u8(subject.stringVAValid);
            inputs.u8(subject.analystSupplied);
            inputs.u8(subject.symbolSupplied);
            inputs.u64(subject.path.size());
            for (const auto& step : subject.path) {
                inputs.u64(step.va); inputs.u64(step.functionVA); inputs.text(step.label);
            }
        }
        const auto key = MakeAnalysisCacheKey(job.bin->contentHash(), 0, job.decoder,
            false, 0, AnalysisCachePass::Behavior, inputs.finish());
        AnalysisResult result; result.set<BehaviorAnalysisOutput>();
        bool hit = false;
        if (!request.sessionBound && !cancelled()) {
            if (auto cached = context.cache.find<BehaviorAnalysisOutput>(key)) {
                result.set(*cached);
                hit = static_cast<bool>(result.as<BehaviorAnalysisOutput>().behavior);
                if (hit) context.cacheHits.fetch_add(1, std::memory_order_relaxed);
            }
        }
        if (!hit && !cancelled()) {
            context.cacheMisses.fetch_add(1, std::memory_order_relaxed);
            auto report = BuildBehaviorEvidence(*job.bin, workerDecoder(), job.decoder.arch, request, cancelled);
            if (functions && functions->size() > kInventoryCap) {
                report.complete = false;
                report.limitations.push_back("Function inventory limited to 100,000 entries.");
            }
            if (cancelled() || report.cancelled) return;
            result.as<BehaviorAnalysisOutput>().behavior = std::make_shared<const BehaviorReport>(std::move(report));
            if (!request.sessionBound) {
                try {
                    context.cache.put(key, std::make_shared<const BehaviorAnalysisOutput>(result.as<BehaviorAnalysisOutput>()),
                               EstimateAnalysisOutputBytes(result.as<BehaviorAnalysisOutput>()));
                } catch (...) { /* Retention is optional; publication is not. */ }
            }
        }
        if (!cancelled() && result.as<BehaviorAnalysisOutput>().behavior) {
            result.requestId = request.requestId;
            emit(std::move(result));
        }
        if (job.kinds == K_Behavior) return;
    }

    const uint64_t pristineHash = job.bin->contentHash();
    const uint64_t mappingInputs = binaryMappingInputsDigest(*job.bin);
    const uint64_t overrideDigest = DigestAnalysisOverrides(job.analysisOverrides.get());
    const uint64_t noreturnDigest = noreturnInputsDigest(job.noreturnTargets.get());
    auto cacheKey = [&](AnalysisCachePass pass, uint64_t passInputs = 0) {
        PassDigest framedInputs;
        framedInputs.u64(mappingInputs);
        framedInputs.u64(imageBytesDigest);
        framedInputs.u64(passInputs);
        const uint32_t kind = cachePassKind(pass);
        const DecoderConfig decoder = AnalysisUsesInput(kind, AnalysisInputDomain::Decoder)
                                    ? job.decoder : DecoderConfig{};
        const bool guess = AnalysisUsesInput(kind, AnalysisInputDomain::NameGuesses) && job.guess;
        const uint64_t authority = AnalysisUsesInput(kind, AnalysisInputDomain::AnalystAuthority)
                                 ? overrideDigest : 0;
        return MakeAnalysisCacheKey(pristineHash, job.orderedPatchDigest,
                                    decoder, guess, authority, pass, framedInputs.finish());
    };
    const bool allowDiskCache = !job.bin->isMappedImage() && pristineHash != 0;
    AnalysisDependenciesState dependencies;
    auto cacheLookup = [&](const AnalysisCacheKey& key, AnalysisResult& result) {
        bool hit = false;
        auto load = [&]<class T>() {
            std::shared_ptr<const T> cached = context.cache.find<T>(key);
            if (!cached && allowDiskCache) {
                if constexpr (std::is_same_v<T, StringsAnalysisOutput> ||
                              std::is_same_v<T, FunctionsAnalysisOutput> ||
                              std::is_same_v<T, XrefAnalysisOutput> ||
                              std::is_same_v<T, CallGraphAnalysisOutput> ||
                              std::is_same_v<T, IntentAnalysisOutput>) {
                    T diskVal;
                    if (LoadPersistentAnalysisCache(key, diskVal)) {
                        auto diskPtr = std::make_shared<const T>(std::move(diskVal));
                        const size_t diskBytes = EstimateAnalysisOutputBytes(*diskPtr);
                        try {
                            if (context.cache.canStore(diskBytes))
                                context.cache.put<T>(key, diskPtr, diskBytes);
                        } catch (...) { /* Optional RAM warm-up. */ }
                        cached = std::move(diskPtr);
                    }
                }
            }
            if (cached) {
                T value = *cached; // exclusive delivery clone on this worker
                if constexpr (requires { value.codeData; }) {
                    if (value.codeData && value.codeData->imageRevision != job.bin->imageRevision()) {
                        auto map = std::make_shared<CodeDataMap>(*value.codeData);
                        map->imageRevision = job.bin->imageRevision(); value.codeData = std::move(map);
                    }
                }
                if constexpr (std::is_same_v<T, XrefAnalysisOutput>)
                    value.xrefImageRevision = job.bin->imageRevision();
                // Only revision-bearing payloads need an adjusted owner.
                if constexpr (requires { value.codeData; }) {
                    auto retained = std::make_shared<const T>(value);
                    dependencies.retain<T>(retained);
                } else dependencies.retain<T>(cached);
                result.set(std::move(value)); hit = true;
            }
        };
        try {
            switch (key.pass) {
            case AnalysisCachePass::Strings: load.template operator()<StringsAnalysisOutput>(); break;
            case AnalysisCachePass::Functions: load.template operator()<FunctionsAnalysisOutput>(); break;
            case AnalysisCachePass::Listing: load.template operator()<ListingAnalysisOutput>(); break;
            case AnalysisCachePass::ListingPrefix: load.template operator()<ListingPrefixAnalysisOutput>(); break;
            case AnalysisCachePass::Xref: load.template operator()<XrefAnalysisOutput>(); break;
            case AnalysisCachePass::Intent: load.template operator()<IntentAnalysisOutput>(); break;
            case AnalysisCachePass::CallGraph: load.template operator()<CallGraphAnalysisOutput>(); break;
            case AnalysisCachePass::CrackmeTriage: load.template operator()<TriageAnalysisOutput>(); break;
            case AnalysisCachePass::Decompile: load.template operator()<DecompileAnalysisOutput>(); break;
            case AnalysisCachePass::Behavior: load.template operator()<BehaviorAnalysisOutput>(); break;
            }
        } catch (...) { hit = false; } // opportunistic cache allocation
        (hit ? context.cacheHits : context.cacheMisses).fetch_add(1, std::memory_order_relaxed);
        return hit;
    };
    auto cacheRemember = [&](const AnalysisCacheKey& key, const AnalysisResult& result) {
        std::visit([&](const auto& output) {
            using T = std::decay_t<decltype(output)>;
            if constexpr (!std::is_same_v<T, std::monostate> && !std::is_same_v<T, AnalysisFailure>) {
                // A dependent pass needs this owner even when the result exceeds
                // the optional cache budget. Allocation failure is then a real
                // execution failure, not permission to use empty dependencies.
                const size_t bytes = EstimateAnalysisOutputBytes(output);
                if constexpr (AnalysisDependenciesState::retained<T>) {
                    auto retained = std::make_shared<const T>(output);
                    dependencies.retain<T>(retained);
                    try { if (context.cache.canStore(bytes)) context.cache.put<T>(key, retained, bytes); }
                    catch (...) { /* Optional cache retention. */ }
                } else {
                    try { if (context.cache.canStore(bytes)) context.cache.put<T>(key, std::make_shared<const T>(output), bytes); }
                    catch (...) { /* Optional cache retention. */ }
                }
                if (allowDiskCache) {
                    if constexpr (std::is_same_v<T, StringsAnalysisOutput> ||
                                  std::is_same_v<T, FunctionsAnalysisOutput> ||
                                  std::is_same_v<T, XrefAnalysisOutput> ||
                                  std::is_same_v<T, CallGraphAnalysisOutput> ||
                                  std::is_same_v<T, IntentAnalysisOutput>) {
                        try { (void)SavePersistentAnalysisCache(key, output); }
                        catch (...) { /* Best-effort disk persistence. */ }
                    }
                }
            }
        }, result.payload);
    };
    const auto strings = [&]() -> const std::vector<StrResult>& {
        return dependencies.optional<StringsAnalysisOutput>().strings;
    };
    const auto funcs = [&]() -> const std::vector<FuncResult>& {
        return dependencies.optional<FunctionsAnalysisOutput>().functions;
    };
    const auto callEdges = [&]() -> const std::vector<CallEdgeR>& {
        return dependencies.optional<CallGraphAnalysisOutput>().callEdges;
    };
    const auto algos = [&]() -> const std::vector<AlgoMatch>& {
        return dependencies.optional<IntentAnalysisOutput>().algos;
    };
    const auto xref = [&]() { return dependencies.optional<XrefAnalysisOutput>().xref; };
    std::shared_ptr<const CodeDataMap> codeData = job.listing.codeData;
    if (!(job.kinds & K_Funcs) && job.analysisOverrides)
        codeData = ApplyCodeDataOverrides(*job.bin, job.analysisOverrides->data, std::move(codeData));

    auto ensureStrings = [&](bool publish) {
        if (dependencies.owner<StringsAnalysisOutput>()) return;
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::Strings,
                                               kDefaultStringScanCap);
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<StringsAnalysisOutput>()) {
            if (publish && !superseded()) emit(std::move(cached));
            return;
        }
        AnalysisResult result; auto& output = result.set<StringsAnalysisOutput>();
        output.strings = ScanStringsImage(*job.bin, kDefaultStringScanCap,
            publish ? &context.progress : nullptr, &output.stringsTruncated, superseded);
        if (superseded()) return;
        cacheRemember(key, result);
        if (publish) emit(std::move(result));
    };

    if ((job.kinds & K_Strings) && !superseded()) {
        const size_t imageBytes = job.bin->bytes().size();
        setPhase(AnalysisPhase::Strings,
                 (uint32_t)std::min(imageBytes, (size_t)std::numeric_limits<uint32_t>::max()),
                 job.modBase);
        ensureStrings(true);
    }

    auto ensureFunctionAnalysis = [&](bool publish) {
        if (dependencies.owner<FunctionsAnalysisOutput>() || superseded()) return;
        setPhase(AnalysisPhase::Functions, 0, job.modBase);
        // This worker owns I/O and the immutable catalog snapshot. The exact
        // database digest prevents cached names surviving a catalog edit.
        LibraryCodeDatabase database;
        const auto databaseLoad = LoadLibraryCodeDatabaseFile(DefaultLibraryCodeDatabasePath(), database);
        auto signatures = BuiltinLibraryCodeSignatures();
        for (const auto& entry : database.entries) signatures.push_back(entry.signature);
        const LibraryCodeCatalog libraryCatalog(std::move(signatures));
        PassDigest catalogInputs;
        catalogInputs.u64(LibraryCodeDatabaseDigest(database));
        catalogInputs.text(databaseLoad.error);
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::Functions, catalogInputs.finish());
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<FunctionsAnalysisOutput>()) {
            codeData = cached.classification();
            if (publish) emit(std::move(cached));
            // Combined function/listing requests historically include scanned
            // strings() even without K_Strings. Preserve that layout on a hit.
            if ((job.kinds & K_Listing) && !dependencies.owner<StringsAnalysisOutput>())
                ensureStrings(false);
        } else {
            // A cached Functions result already includes classification/naming.
            // Fetch strings() only when those passes actually need recomputation.
            if (!dependencies.owner<StringsAnalysisOutput>() && (AnalysisDependencies(K_Funcs) & K_Strings)) ensureStrings(false);
            if (superseded()) return;
            AnalyzeOut a = AnalyzeFunctionsNamed(*job.bin, workerDecoder(), strings(), job.guess, job.decoder,
                                                 superseded,
                                                 analystFunctionSeeds(*job.bin,
                                                                      job.analysisOverrides),
                                                 analystNoreturnDecisions(job.analysisOverrides), &libraryCatalog);
            if (!superseded()) {
                if (!databaseLoad.error.empty()) a.summary += "; user library catalog: " + databaseLoad.error;
                if (!libraryCatalog.errors().empty()) a.summary += "; library catalog rejected entries: " + std::to_string(libraryCatalog.errors().size());
                if (job.analysisOverrides)
                    applyFunctionOverrides(*job.bin, *job.analysisOverrides, a.functions);
                if (a.codeDataValid)
                    codeData = std::make_shared<CodeDataMap>(std::move(a.codeData));
                if (job.analysisOverrides)
                    codeData = ApplyCodeDataOverrides(*job.bin, job.analysisOverrides->data,
                                                  std::move(codeData));
                AnalysisResult result; result.set<FunctionsAnalysisOutput>();
                result.as<FunctionsAnalysisOutput>().functions = std::move(a.functions);
                result.as<FunctionsAnalysisOutput>().summary = std::move(a.summary);
                result.as<FunctionsAnalysisOutput>().codeData = codeData;
                
                cacheRemember(key, result);
                if (publish) emit(std::move(result));
            }
        }
    };
    auto preparePrerequisites = [&](uint32_t pass) {
        const uint32_t prerequisites = AnalysisDependencies(pass) & ~pass;
        if (prerequisites & K_Funcs) ensureFunctionAnalysis(false);
        else if (prerequisites & K_Strings) ensureStrings(false);
    };
    if ((job.kinds & K_Funcs) && !superseded()) ensureFunctionAnalysis(true);

    if ((job.kinds & K_GameKnowledge) && !superseded()) {
        ensureFunctionAnalysis(false);
        if (!superseded()) {
            AnalysisResult result; result.set<GameKnowledgeAnalysisOutput>();
            const TypeRegistry empty;
            const auto& types = job.analysisOverrides ? job.analysisOverrides->types : empty;
            if (job.decoder.arch == Arch::X86)
                result.as<GameKnowledgeAnalysisOutput>().gameKnowledge = std::make_shared<GameKnowledgeReport>(
                    RecognizeGameKnowledge(*job.bin, workerDecoder(), funcs(), types, superseded));
            else {
                auto report = std::make_shared<GameKnowledgeReport>();
                report->sourceRevision = job.bin->imageRevision();
                report->typeDigest = TypeRegistryDigest(types);
                report->status = "The available Peggle profile requires an x86 decoder.";
                result.as<GameKnowledgeAnalysisOutput>().gameKnowledge = std::move(report);
            }
            emit(std::move(result));
        }
    }

    if ((job.kinds & K_Listing) && !superseded()) {
        uint64_t codeBytes = 0;
        for (const ListingRegionPlan& region : PlanListingRegions(*job.bin, job.listing.layout.get()))
            if (region.executable && !region.folded) codeBytes += region.mappedSize;
        setPhase(AnalysisPhase::Listing,
                 (uint32_t)std::min<uint64_t>(codeBytes, std::numeric_limits<uint32_t>::max()),
                 job.modBase);
        // This pass only describes fixed-size executable pages and static data
        // rows. It deliberately performs no instruction decode or local function
        // discovery; visible/on-demand pages materialize in Binary View.
        if (!dependencies.owner<StringsAnalysisOutput>() && job.listing.strings) {
            dependencies.retain<StringsAnalysisOutput>(std::make_shared<const StringsAnalysisOutput>(StringsAnalysisOutput{*job.listing.strings, false}));
        }
        const AnalysisCacheKey key = cacheKey(
            AnalysisCachePass::Listing,
            listingInputsDigest(job.listing.layout.get(), strings(), codeData.get()));
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<ListingAnalysisOutput>()) {
            emit(std::move(cached));
        } else {
            // A listing-only fold/visibility rebuild stays proportional to the
            // number of descriptors. Without a caller snapshot, omit optional
            // string rows instead of silently rescanning the complete image.
            std::vector<ListRowR> rows = BuildListingRows(
                *job.bin, strings(), superseded, &context.progress, job.listing.layout.get(),
                kDefaultListingDataByteCap, codeData.get());
            if (!superseded()) {
                uint64_t pages = 0, bytes = 0;
                for (const auto& row : rows) if (row.type == ListingRowType::CodePage) {
                    ++pages; bytes += row.aux;
                }
                AnalysisResult result; result.set<ListingAnalysisOutput>(); result.as<ListingAnalysisOutput>().listRows = std::move(rows);
                result.as<ListingAnalysisOutput>().listingCodeBytes = bytes;
                result.as<ListingAnalysisOutput>().listingCodePages = pages;
                
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    if ((job.kinds & K_ListingPrefix) && !superseded()) {
        const uint64_t distance = job.regionHi >= job.regionLo ? job.regionHi - job.regionLo : 0;
        setPhase(AnalysisPhase::ListingPrefix,
                 (uint32_t)std::min<uint64_t>(distance, std::numeric_limits<uint32_t>::max()),
                 job.modBase);
        const AnalysisCacheKey key = cacheKey(
            AnalysisCachePass::ListingPrefix,
            listingPrefixInputsDigest(job.regionLo, job.targetInputs<ListingPrefixAnalysisInputs>().pageBase,
                                      job.regionHi, job.targetInputs<ListingPrefixAnalysisInputs>().readBytes));
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<ListingPrefixAnalysisOutput>()) {
            emit(std::move(cached));
        } else {
            size_t available = 0;
            const uint8_t* bytes = job.bin->ptrFromVA(job.regionLo, available);
            ListingPrefixResult prefix;
            if (bytes && job.regionHi >= job.regionLo) {
                const size_t lookahead = ListingArchMaxInstructionBytes(job.decoder.arch);
                // The owner captured the contiguous code-only read extent. A
                // worker must not read through a data island to prove a prefix.
                available = static_cast<size_t>(std::min<uint64_t>(available,
                    std::min<uint64_t>(job.targetInputs<ListingPrefixAnalysisInputs>().readBytes,
                                      kListingPrefixExactByteCap + lookahead)));
                prefix = BuildListingPrefixCheckpoints(
                    bytes, available, job.regionLo, job.targetInputs<ListingPrefixAnalysisInputs>().pageBase,
                    job.regionHi, lookahead, workerDecoder(), superseded, &context.progress);
            }
            if (!superseded()) {
                AnalysisResult result; result.set<ListingPrefixAnalysisOutput>();
                
                result.as<ListingPrefixAnalysisOutput>().listingPrefixValid = prefix.complete;
                result.as<ListingPrefixAnalysisOutput>().listingPrefixTarget = job.regionHi;
                result.as<ListingPrefixAnalysisOutput>().listingPrefixCheckpoints = std::move(prefix.checkpoints);
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    if ((job.kinds & K_CallGraph) && !superseded()) {
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::CallGraph, noreturnDigest);
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<CallGraphAnalysisOutput>()) {
            emit(std::move(cached));
        } else {
            // Reuse this job's discovered functions when K_Funcs ran; otherwise
            // discover them locally without emitting a funcs() result.
            preparePrerequisites(K_CallGraph);
            const std::vector<FuncResult>* fp = &funcs();
            JumpTableResolver jumpTables = [binary = job.bin, decoder = job.decoder,
                                            decoderInstance = &workerDecoder()](
                                               const Instruction& instruction) {
                JumpTableResolution table = ResolveJumpTable(
                    *binary, *decoderInstance, decoder.arch, decoder.byteOrder,
                    instruction);
                ResolvedJumpTable resolved;
                if (table.valid) resolved.targets = std::move(table.targets);
                resolved.truncated = table.truncated;
                resolved.evidence = std::move(table.evidence);
                return resolved;
            };
            std::vector<CallEdgeR> edges = BuildCallEdges(
                *job.bin, workerDecoder(), *fp, jumpTables,
                noreturnResolver(job.bin.get(), job.analysisOverrides,
                                 job.noreturnTargets, fp),
                [binary = job.bin](const Instruction& instruction, uint64_t& target) {
                    return binary->resolveInstructionTarget(instruction, target);
                }, superseded);
            if (!superseded()) {
                AnalysisResult result; result.set<CallGraphAnalysisOutput>();
                result.as<CallGraphAnalysisOutput>().callEdges = std::move(edges);
                
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    if ((job.kinds & K_Xref) && !superseded()) {
        // Classification and xrefs have one direction of dependency. An xref-only
        // request reuses the Functions cache rather than inventing a second scope.
        preparePrerequisites(K_Xref);
        if (superseded()) return;
        const XrefRangePlan plan = PlanXrefRanges(*job.bin, codeData.get(), superseded);
        if (plan.cancelled || superseded()) return;
        PassDigest xrefInputs;
        xrefInputs.u64(xrefPolicyDigest());
        xrefInputs.u64(plan.scopeDigest);
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::Xref, xrefInputs.finish());
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.as<XrefAnalysisOutput>().xref) {
            emit(std::move(cached));
        } else {
            setPhase(AnalysisPhase::Xref,
                     static_cast<uint32_t>(std::min<uint64_t>(plan.decodeBytes,
                         (std::numeric_limits<uint32_t>::max)())), job.modBase);
            auto builder = std::make_shared<XrefIndex>();
            builder->classificationApplied = plan.classificationApplied;
            builder->classificationScopeDigest = plan.scopeDigest;
            builder->classificationDataBytes = plan.classifiedDataBytes;
            builder->classificationTruncated = plan.classificationTruncated;
            XrefBuildLimits xrefLimits;
            xrefLimits.cancelled = superseded;
            xrefLimits.immediateTargetMapped = [binary = job.bin](uint64_t target) {
                size_t available = 0;
                return binary->ptrFromVA(target, available) != nullptr && available != 0;
            };
            for (const XrefCodeRange& range : plan.ranges) {
                if (superseded()) break;
                size_t available = 0;
                const uint8_t* bytes = job.bin->ptrFromVA(range.address, available);
                if (bytes && available &&
                    !BuildXrefInto(*builder, bytes, static_cast<size_t>(
                                      std::min<uint64_t>(available, range.size)),
                                   range.address, workerDecoder(), &context.progress,
                                   [binary = job.bin](const Instruction& instruction,
                                                      uint64_t& target) {
                                       return binary->resolveInstructionTarget(instruction, target);
                                   }, xrefLimits)) break;
            }
            FinalizeXrefIndex(*builder);
            if (!superseded()) {
                AnalysisResult result; result.set<XrefAnalysisOutput>();
                result.as<XrefAnalysisOutput>().xref = std::move(builder);
                result.as<XrefAnalysisOutput>().codeData = codeData;
                result.as<XrefAnalysisOutput>().xrefImageRevision = job.bin->imageRevision();
                result.as<XrefAnalysisOutput>().xrefDecoderSignature = AnalysisIsaSignature(job.decoder);
                result.as<XrefAnalysisOutput>().xrefOverrideDigest = overrideDigest;
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    // These immutable inputs are shared by both downstream cache keys. In
    // particular, sorting and hashing every xref target twice wastes load time.
    uint64_t downstreamFunctionsDigest = 0, downstreamXrefDigest = 0;
    if ((job.kinds & (K_Intent | K_CrackmeTriage)) && !superseded()) {
        downstreamFunctionsDigest = functionInputsDigest(funcs());
        downstreamXrefDigest = xrefInputsDigest(xref().get());
    }

    // Algorithm/crypto recognition (AlgoScan). Runs LAST so it can reuse this job's
    // function list (K_Funcs) and xref index (K_Xref) for extent mapping; either being
    // absent only drops the "referenced by" links, not the matches themselves.
    if ((job.kinds & K_Intent) && !superseded()) {
        PassDigest inputs;
        inputs.u64(downstreamFunctionsDigest);
        inputs.u64(downstreamXrefDigest);
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::Intent,
                                               inputs.finish());
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<IntentAnalysisOutput>()) {
            emit(std::move(cached));
        } else {
            auto matches = ScanAlgorithmsJob(*job.bin, xref().get(), funcs(), superseded);
            if (!superseded()) {
                AnalysisResult result; result.set<IntentAnalysisOutput>();
                result.as<IntentAnalysisOutput>().algos = std::move(matches);
                
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    if ((job.kinds & K_CrackmeTriage) && !superseded()) {
        setPhase(AnalysisPhase::CrackmeTriage,
                 static_cast<uint32_t>((std::min<uint64_t>)(
                     job.bin->bytes().size(), (std::numeric_limits<uint32_t>::max)())),
                 job.modBase);
        PassDigest inputs;
        // Local decision CFGs also consume this snapshot even when their
        // changed fallthrough does not alter the function-level call edges.
        inputs.u64(noreturnDigest);
        inputs.u64(downstreamFunctionsDigest);
        inputs.u64(downstreamXrefDigest);
        inputs.u64(static_cast<uint64_t>(callEdges().size()));
        for (const CallEdgeR& edge : callEdges()) {
            inputs.u64(edge.from);
            inputs.u64(edge.to);
        }
        inputs.u64(static_cast<uint64_t>(algos().size()));
        for (const AlgoMatch& match : algos()) {
            inputs.text(match.name);
            inputs.text(match.category);
            inputs.u64(match.address);
            inputs.u8(match.addressValid ? 1u : 0u);
        }
        const AnalysisCacheKey key = cacheKey(AnalysisCachePass::CrackmeTriage,
                                               inputs.finish());
        AnalysisResult cached;
        if (cacheLookup(key, cached) && cached.has<TriageAnalysisOutput>()) {
            emit(std::move(cached));
        } else {
            AnalysisTriageInputs inputs;
            inputs.bin = job.bin; inputs.decoder = job.decoder;
            inputs.strings = dependencies.owner<StringsAnalysisOutput>();
            inputs.functions = dependencies.owner<FunctionsAnalysisOutput>();
            inputs.xrefs = dependencies.owner<XrefAnalysisOutput>();
            inputs.calls = dependencies.owner<CallGraphAnalysisOutput>();
            inputs.intent = dependencies.owner<IntentAnalysisOutput>();
            inputs.noreturn = noreturnResolver(job.bin.get(), job.analysisOverrides, job.noreturnTargets, &funcs());
            auto report = ExecuteTriageAnalysis(inputs, workerDecoder(), superseded).crackmeTriage;
            if (!superseded()) {
                AnalysisResult result; result.set<TriageAnalysisOutput>();
                result.as<TriageAnalysisOutput>().crackmeTriage = std::move(report);
                
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }

    // F1 clean-room synthesis of the requested region (off the render thread). With the
    // stub engine the result is "engine unavailable"; with DS_HAVE_SYMENGINE it is real.
    if ((job.kinds & K_Synthesis) && !superseded() && job.regionValid &&
        job.regionHi > job.regionLo) {
        SynthResult sr;
        if (!ArchIsX86_32Or64(job.decoder.arch)) {
            // Reject at the service boundary as well as in SynthesizeJob.  A
            // future/non-UI caller must never feed ARM/Thumb/AArch64 bytes into
            // the x86 symbolic register model merely because it can enqueue F1.
            sr.regionStart = job.regionLo;
            sr.regionSize = static_cast<uint32_t>(std::min<uint64_t>(
                job.regionHi - job.regionLo, (std::numeric_limits<uint32_t>::max)()));
            sr.rejectedReason = std::string("synthesis is x86/x64-only; unsupported architecture: ") +
                                ArchName(job.decoder.arch);
        } else {
            SynthesisOptions opt; opt.samples = 256;
            sr = SynthesizeJob(*job.bin, workerDecoder(), job.decoder.arch, job.regionLo, job.regionHi, opt);
        }
        if (!superseded()) {
            AnalysisResult r; r.set<SynthesisAnalysisOutput>(); r.as<SynthesisAnalysisOutput>().synth = std::move(sr); 
            r.regionLo = job.regionLo; r.regionHi = job.regionHi;
            emit(std::move(r));
        }
    }

    // F3 STATIC path exploration from the region start (structural CFG look-ahead; the
    // live-debugger concolic explore is the own-thread follow-up).
    if ((job.kinds & K_PathExplore) && !superseded() && job.regionValid) {
        PathTree pt = PathExploreJob(*job.bin, workerDecoder(), job.decoder.arch, job.regionLo, {},
                                     noreturnResolver(job.bin.get(), job.analysisOverrides,
                                                      job.noreturnTargets, &funcs()));
        if (!superseded()) {
            AnalysisResult r; r.set<PathAnalysisOutput>(); r.as<PathAnalysisOutput>().pathTree = std::move(pt); 
            r.regionLo = job.regionLo; r.regionHi = job.regionHi;
            emit(std::move(r));
        }
    }

    // Structured pseudo-C for [regionLo, regionHi), off the render thread. The job
    // owns an immutable name/signature snapshot, including analyst renames and the
    // current discovered/guessed function names.
    if ((job.kinds & K_Decompile) && !superseded() && job.regionValid &&
        job.regionHi > job.regionLo) {
        const TypeRegistry* types = job.targetInputs<DecompileAnalysisInputs>().typeRegistry.get();
        if (!types && job.analysisOverrides) types = &job.analysisOverrides->types;
        const AnalysisCacheKey key = cacheKey(
            AnalysisCachePass::Decompile,
            decompileInputsDigest(job.regionLo, job.regionHi,
                                  job.targetInputs<DecompileAnalysisInputs>().names.get(), job.targetInputs<DecompileAnalysisInputs>().signature,
                                  job.targetInputs<DecompileAnalysisInputs>().prototype.get(),
                                  job.targetInputs<DecompileAnalysisInputs>().chunks.get(),
                                  job.targetInputs<DecompileAnalysisInputs>().ownershipTruncated,
                                  job.noreturnTargets.get(),
                                  job.targetInputs<DecompileAnalysisInputs>().representation, job.targetInputs<DecompileAnalysisInputs>().bindings.get(), types));
        AnalysisResult cached;
        if (!job.targetInputs<DecompileAnalysisInputs>().bypassCache && cacheLookup(key, cached) && cached.has<DecompileAnalysisOutput>()) {
            cached.as<DecompileAnalysisOutput>().decompContext = job.targetInputs<DecompileAnalysisInputs>().context;
            emit(std::move(cached));
        } else {
            DecompResult t = DecompileRegion(
                *job.bin, workerDecoder(), job.decoder, job.regionLo, job.regionHi,
                job.targetInputs<DecompileAnalysisInputs>().names.get(), job.targetInputs<DecompileAnalysisInputs>().signature,
                noreturnResolver(job.bin.get(), job.analysisOverrides, job.noreturnTargets, &funcs()),
                job.targetInputs<DecompileAnalysisInputs>().chunks.get(),
                job.targetInputs<DecompileAnalysisInputs>().ownershipTruncated,
                analystCallingConvention(job.analysisOverrides, job.regionLo),
                job.targetInputs<DecompileAnalysisInputs>().representation, job.targetInputs<DecompileAnalysisInputs>().prototype, job.targetInputs<DecompileAnalysisInputs>().bindings, superseded, types);
            if (!superseded()) {
                AnalysisResult result; result.set<DecompileAnalysisOutput>();
                result.as<DecompileAnalysisOutput>().decomp = std::move(t);
                
                result.as<DecompileAnalysisOutput>().decompVA = job.regionLo;
                result.as<DecompileAnalysisOutput>().decompContext = job.targetInputs<DecompileAnalysisInputs>().context;
                result.as<DecompileAnalysisOutput>().decompRepresentation = job.targetInputs<DecompileAnalysisInputs>().representation;
                result.regionLo = job.regionLo;
                result.regionHi = job.regionHi;
                cacheRemember(key, result);
                emit(std::move(result));
            }
        }
    }
}
} // namespace ds
