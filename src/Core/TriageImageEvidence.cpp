#include "TriageImageEvidence.h"
#include "BinaryFile.h"
#include "NetworkApiCatalog.h"
#include "PersistentStateCatalog.h"
#include "ValidationApiCatalog.h"
#include "VerificationApiCatalog.h"
#include "MachineIdentityApiCatalog.h"
#include <algorithm>
#include <deque>

namespace ds::detail {
TriageSourceOwner CaptureTriageSource(const AnalysisTriageInputs& inputs) {
    if (!inputs.bin || !inputs.strings || !inputs.functions || !inputs.xrefs || !inputs.calls || !inputs.intent)
        throw std::invalid_argument("triage requires all immutable typed prerequisite outputs");
    return TriageSourceOwner(new TriageFactSource(inputs));
}
void RequireTriageSource(const TriageSourceOwner& actual, const TriageSourceOwner& expected) {
    if (!actual || actual != expected || !actual->image() ||
        actual->image()->imageRevision() != actual->imageRevision())
        throw std::invalid_argument("triage fact owner/revision mismatch");
}
static AuthorizationLocation imageLocation(const BinaryFile& binary,
                                                    uint64_t address,
                                                    bool addressValid,
                                                    uint64_t functionAddress,
                                                    bool functionAddressValid,
                                                    const std::string& functionName) {
    AuthorizationLocation location;
    location.address = address;
    location.addressValid = addressValid;
    location.functionAddress = functionAddress;
    location.functionAddressValid = functionAddressValid;
    location.functionName = functionName;
    location.fileOffsetValid = addressValid &&
        binary.vaToOffset(address, location.fileOffset);
    return location;
}

bool TriageImageEvidence::ownerOf(const TriageSourceOwner& expected, uint64_t address,
    uint64_t& owner, std::string& name) const {
    RequireTriageSource(source,expected);
    const AuthorizationOwnershipRange* best = nullptr;
    auto it = std::upper_bound(ownership.begin(),
                               ownership.end(), address,
        [](uint64_t value, const AuthorizationOwnershipRange& range) {
            return value < range.lo;
        });
    size_t examined = 0;
    while (it != ownership.begin() && examined++ < 128) {
        --it;
        if (it->lo > address) continue;
        if (address >= it->hi) {
            if (best) break;
            continue;
        }
        if (!best || (it->hi - it->lo) < (best->hi - best->lo)) best = &*it;
    }
    if (!best) return false;
    owner = best->owner;
    name = best->name;
    return true;
}

TriageSeedInputs BuildTriageSeedInputs(const TriageSourceOwner& source,
    const std::function<bool()>& superseded, CrackmeTriageLimits limits) {
    RequireTriageSource(source,source);
    TriageFactPoll poll(superseded); poll.checkpoint();
    const auto& passInputs=source->inputs();
    const auto& funcs=passInputs.functions->functions;
    const auto& callEdges=passInputs.calls->callEdges;
    const auto& algos=passInputs.intent->algos;
    const auto& xrefIdx=passInputs.xrefs->xref;
    TriageSeedInputs seed; seed.source = source;
    auto& triage = seed.input; triage.limits = limits;
    const std::vector<uint8_t>& bytes = passInputs.bin->bytes();
    triage.bytes = bytes.data();
    triage.size = bytes.size();
    triage.offsetToVA = [binary = passInputs.bin](uint64_t offset, uint64_t& va) {
        return binary->offsetToVA(offset, va);
    };
    triage.overlayOffset = passInputs.bin->overlayOffset();
    triage.overlaySize = passInputs.bin->overlaySize();
    triage.xrefs = xrefIdx.get();
    triage.cancelled = superseded;

    triage.imports.reserve((std::min)(passInputs.bin->imports().size(),
                                      triage.limits.maxImports));
    for (const auto& imported : passInputs.bin->imports()) {
        poll.tick();
        if (triage.imports.size() >= triage.limits.maxImports) break;
        CrackmeTriageImportInput item;
        item.dll = imported.dll;
        item.name = imported.name;
        item.address = imported.iatVA;
        item.addressValid = imported.addressKnown;
        triage.imports.push_back(std::move(item));
    }
    triage.importsComplete =
        triage.imports.size() == passInputs.bin->imports().size();

    triage.functions.reserve((std::min)(funcs.size(),
                                         triage.limits.maxOwnershipFunctions));
    bool ownershipRangesComplete = true;
    auto& retainedOwnershipRanges = seed.retainedOwnershipRanges;
    for (const FuncResult& function : funcs) {
        poll.tick();
        if (triage.functions.size() >= triage.limits.maxOwnershipFunctions) break;
        if (retainedOwnershipRanges >= triage.limits.maxOwnershipRanges) {
            ownershipRangesComplete = false;
            break;
        }
        CrackmeTriageFunctionInput item;
        item.address = function.address;
        item.size = function.size;
        item.name = function.name;
        if (function.chunks.empty()) {
            ++retainedOwnershipRanges; // core will use address+size
        } else {
            size_t rangeCount = (std::min)(
                function.chunks.size(), triage.limits.maxRangesPerFunction);
            rangeCount = (std::min)(
                rangeCount,
                triage.limits.maxOwnershipRanges - retainedOwnershipRanges);
            if (rangeCount != function.chunks.size())
                ownershipRangesComplete = false;
            item.ranges.reserve(rangeCount);
            for (size_t rangeIndex = 0; rangeIndex < rangeCount; ++rangeIndex) {
                poll.tick();
                const FunctionChunk& chunk = function.chunks[rangeIndex];
                item.ranges.push_back({ chunk.address, chunk.size });
            }
            retainedOwnershipRanges += rangeCount;
        }
        triage.functions.push_back(std::move(item));
    }
    triage.functionOwnershipComplete =
        funcs.size() <= triage.limits.maxOwnershipFunctions &&
        triage.functions.size() == funcs.size() && ownershipRangesComplete;
    triage.callEdges.reserve((std::min)(callEdges.size(), triage.limits.maxCallEdges));
    for (const CallEdgeR& edge : callEdges) {
        poll.tick();
        if (triage.callEdges.size() >= triage.limits.maxCallEdges) break;
        triage.callEdges.push_back({ edge.from, edge.to });
    }
    triage.callEdgesComplete =
        triage.callEdges.size() == callEdges.size();
    bool algorithmInputsComplete = true;
    for (const AlgoMatch& match : algos) {
        poll.tick();
        if (triage.algorithms.size() >= triage.limits.maxAlgorithmInputs) {
            algorithmInputsComplete = false;
            break;
        }
        if (match.referencedBy.empty()) {
            CrackmeTriageAlgorithmInput item;
            item.address = match.address;
            item.addressValid = match.addressValid;
            item.name = match.name;
            item.category = match.category;
            item.evidence = match.detail;
            item.fileOffsetValid = match.addressValid &&
                passInputs.bin->vaToOffset(match.address, item.fileOffset);
            triage.algorithms.push_back(std::move(item));
            continue;
        }
        for (const AlgoXref& reference : match.referencedBy) {
            poll.tick();
            if (triage.algorithms.size() >= triage.limits.maxAlgorithmInputs) {
                algorithmInputsComplete = false;
                break;
            }
            CrackmeTriageAlgorithmInput item;
            item.address = match.address;
            item.addressValid = match.addressValid;
            item.functionAddress = reference.funcAddress;
            item.functionAddressValid = reference.funcAddressValid;
            item.name = match.name;
            item.category = match.category;
            item.evidence = match.detail;
            item.fileOffsetValid = match.addressValid &&
                passInputs.bin->vaToOffset(match.address, item.fileOffset);
            triage.algorithms.push_back(std::move(item));
        }
    }
    triage.algorithmsComplete = algorithmInputsComplete;

    poll.checkpoint();
    return seed;
}

TriageImageSetup BuildTriageImageEvidence(const TriageSourceOwner& source,
    const TriageSeedInputs& seed, const CrackmeTriageReport& report,
    const std::function<bool()>& superseded, AuthorizationAnalysisLimits limits) {
    RequireTriageSource(seed.source,source);
    TriageFactPoll poll(superseded); poll.checkpoint();
    const auto& passInputs=source->inputs();
    const auto& funcs=passInputs.functions->functions;
    const auto& strings=passInputs.strings->strings;
    const auto& xrefIdx=passInputs.xrefs->xref;
    const auto& triage=seed.input;
    TriageImageSetup setup;
    auto facts = std::make_shared<TriageImageEvidence>(); facts->source = source;
    facts->functionOwnershipComplete = triage.functionOwnershipComplete;
    setup.facts = facts;
    auto& authorization = setup.authorization; authorization.limits = limits;
    authorization.cancelled = superseded;
    authorization.functionsComplete = triage.functionOwnershipComplete;
    authorization.callEdgesComplete = triage.callEdgesComplete;
    authorization.decisionsComplete = true;
    authorization.stateOperationsComplete = true;
    authorization.functions.reserve((std::min)(
        triage.functions.size(), authorization.limits.maxFunctions));
    for (const CrackmeTriageFunctionInput& function : triage.functions) {
        poll.tick();
        if (authorization.functions.size() >= authorization.limits.maxFunctions) {
            authorization.functionsComplete = false;
            break;
        }
        authorization.functions.push_back(
            {function.address, true, function.name});
    }
    authorization.callEdges.reserve((std::min)(
        triage.callEdges.size(), authorization.limits.maxCallEdges));
    for (const CrackmeTriageCallEdgeInput& edge : triage.callEdges) {
        poll.tick();
        if (authorization.callEdges.size() >= authorization.limits.maxCallEdges) {
            authorization.callEdgesComplete = false;
            break;
        }
        authorization.callEdges.push_back(
            {edge.caller, true, edge.callee, true});
    }

    auto& authorizationOwnership = facts->ownership;
    authorizationOwnership.reserve((std::min)(
        triage.limits.maxOwnershipRanges, seed.retainedOwnershipRanges));
    for (const CrackmeTriageFunctionInput& function : triage.functions) {
        poll.tick();
        auto retainRange = [&](uint64_t lo, uint64_t size) {
            if (!size || lo > UINT64_MAX - size ||
                authorizationOwnership.size() >= triage.limits.maxOwnershipRanges)
                return;
            authorizationOwnership.push_back(
                {lo, lo + size, function.address, function.name});
        };
        if (function.ranges.empty()) retainRange(function.address, function.size);
        else for (const CrackmeTriageFunctionRange& range : function.ranges) {
            poll.tick();
            retainRange(range.address, range.size);
        }
    }
    std::sort(authorizationOwnership.begin(), authorizationOwnership.end(),
        [](const AuthorizationOwnershipRange& left,
           const AuthorizationOwnershipRange& right) {
            if (left.lo != right.lo) return left.lo < right.lo;
            if (left.hi != right.hi) return left.hi < right.hi;
            return left.owner < right.owner;
        });
    auto authorizationOwner = [&](uint64_t address, uint64_t& owner, std::string& name) {
        return facts->ownerOf(source, address, owner, name);
    };
    auto addStartupRoot = [&](uint64_t address, const char* fallbackName) {
        uint64_t owner = 0;
        std::string name;
        const bool owned = authorizationOwner(address, owner, name);
        AuthorizationLocation root = imageLocation(
            *passInputs.bin, address, true, owned ? owner : address, true,
            !name.empty() ? name : fallbackName);
        authorization.startupRoots.push_back(std::move(root));
        if (!owned) authorization.startupRootsComplete = false;
    };
    const BinFormat format = passInputs.bin->format();
    const bool pe = format == BinFormat::PE32 || format == BinFormat::PE32Plus;
    if (pe && passInputs.bin->hasEntryPoint())
        addStartupRoot(passInputs.bin->entryPointVA(), "PE entry point");
    if (pe) {
        for (uint64_t callback : passInputs.bin->peTls().callbacks) {
            poll.tick();
            addStartupRoot(callback, "PE TLS callback");
        }
        if (passInputs.bin->peTls().callbacksTruncated)
            authorization.startupRootsComplete = false;
    }
    auto& candidateFunctionsTruncated = facts->candidateFunctionsTruncated;
    auto& networkCandidateNeighborhoodTruncated = facts->networkCandidateNeighborhoodTruncated;
    auto& predicateCandidateDiscoveryTruncated = facts->predicateCandidateDiscoveryTruncated;
    auto& candidateFunctionsAvailable = facts->candidateFunctionsAvailable;

    // Authorization candidates combine the existing network evidence
    // with exact persistence-API owners and the PE entry/TLS reachable
    // call graph. This pass intentionally runs even when no endpoint was
    // discovered so a remembered-access launch gate remains visible.
    facts->eligible = pe && ArchIsX86_32Or64(passInputs.decoder.arch);
    if (facts->eligible) {
        const CrackmeTriageCandidateSelection selection =
            SelectCrackmeTriageAnnotationCandidates(
                report, triage.functions, triage.limits.maxFunctions,
                triage.limits.maxOwnershipFunctions,
                triage.limits.maxRangesPerFunction,
                triage.limits.maxOwnershipRanges);
        std::vector<uint64_t> candidatePriority;
        std::unordered_set<uint64_t> desiredCandidates;
        std::vector<uint64_t> exactNetworkOwners;
        constexpr size_t kMaxNetworkCandidateDepth = 4;
        constexpr size_t kMaxNetworkCandidateStates = 1024;
        auto addCandidate = [&](uint64_t address) {
            if (desiredCandidates.insert(address).second)
                candidatePriority.push_back(address);
        };

        // Direct owners of exact network, durable-state, and local
        // credential-input producer imports are placed before the cap.
        // Appending these owners after a full selection would silently
        // prevent reply or local input-buffer provenance.
        for (const auto& imported : passInputs.bin->imports()) {
            poll.tick();
            if (!imported.addressKnown) continue;
            const bool exactNetwork =
                LookupNetworkApi(imported.dll, imported.name).has_value();
            const bool exactState =
                LookupPersistentStateApi(imported.dll, imported.name)
                    .has_value();
            const bool exactValidationProducer =
                LookupValidationInputProducer(imported.dll,
                                              imported.name)
                    .has_value();
            const bool exactVerifier =
                LookupVerificationApi(imported.dll, imported.name)
                    .has_value();
            const bool exactMachineIdentity =
                LookupMachineIdentityApi(imported.dll, imported.name)
                    .has_value();
            if (!exactNetwork && !exactState &&
                !exactValidationProducer && !exactVerifier &&
                !exactMachineIdentity)
                continue;
            if (!xrefIdx) continue;
            const auto references = xrefIdx->toTarget.find(imported.iatVA);
            if (references == xrefIdx->toTarget.end()) continue;
            for (uint64_t source : references->second) {
                poll.tick();
                uint64_t owner = 0;
                std::string ignored;
                if (!authorizationOwner(source, owner, ignored)) continue;
                addCandidate(owner);
                if (exactNetwork &&
                    std::find(exactNetworkOwners.begin(),
                              exactNetworkOwners.end(), owner) ==
                        exactNetworkOwners.end()) {
                    if (exactNetworkOwners.size() <
                        kMaxNetworkCandidateStates)
                        exactNetworkOwners.push_back(owner);
                    else
                        networkCandidateNeighborhoodTruncated = true;
                }
            }
        }

        // The scalar pass can cross direct helper calls and helper
        // returns only when both endpoint functions have summaries.
        // Retain a deterministic, bounded four-hop neighborhood around
        // exact network owners before applying the global function cap:
        // reverse callers cover wrapper returns; forward callees cover
        // values passed into helpers.
        std::unordered_map<uint64_t, std::vector<uint64_t>>
            networkForward, networkReverse;
        for (const CrackmeTriageCallEdgeInput& edge : triage.callEdges) {
            poll.tick();
            uint64_t caller = 0, callee = 0;
            std::string ignored;
            if (!authorizationOwner(edge.caller, caller, ignored) ||
                !authorizationOwner(edge.callee, callee, ignored) ||
                caller == callee)
                continue;
            networkForward[caller].push_back(callee);
            networkReverse[callee].push_back(caller);
        }
        auto normalizeNeighbors = [&poll](auto& graph) {
            for (auto& [_, neighbors] : graph) {
                poll.tick();
                std::sort(neighbors.begin(), neighbors.end());
                neighbors.erase(std::unique(neighbors.begin(),
                                            neighbors.end()),
                                neighbors.end());
            }
        };
        normalizeNeighbors(networkForward);
        normalizeNeighbors(networkReverse);
        std::deque<std::pair<uint64_t, size_t>> networkQueue;
        std::unordered_set<uint64_t> networkSeen;
        for (uint64_t owner : exactNetworkOwners) {
            poll.tick();
            networkQueue.emplace_back(owner, 0);
            networkSeen.insert(owner);
        }
        size_t networkStates = 0;
        while (!networkQueue.empty() &&
               networkStates++ < kMaxNetworkCandidateStates) {
                   poll.tick();
            const auto [function, depth] = networkQueue.front();
            networkQueue.pop_front();
            if (depth >= kMaxNetworkCandidateDepth) continue;
            auto enqueue = [&](const auto& graph) {
                const auto found = graph.find(function);
                if (found == graph.end()) return;
                for (uint64_t neighbor : found->second) {
                    poll.tick();
                    if (networkSeen.find(neighbor) != networkSeen.end())
                        continue;
                    if (networkSeen.size() >=
                        kMaxNetworkCandidateStates) {
                        networkCandidateNeighborhoodTruncated = true;
                        continue;
                    }
                    networkSeen.insert(neighbor);
                    addCandidate(neighbor);
                    networkQueue.emplace_back(neighbor, depth + 1);
                }
            };
            enqueue(networkReverse);
            enqueue(networkForward);
        }
        if (!networkQueue.empty())
            networkCandidateNeighborhoodTruncated = true;

        // Predicate discovery has to happen before the annotation cap:
        // tiny, high-fan-out callees are the characteristic shape of a
        // shared IsPro()/feature gate even when they are far away from
        // networking and persistence owners.  The call graph supplies
        // the complete ranking key; CFG annotation below decides whether
        // the return is actually a conservative boolean.
        struct FanoutCandidate {
            uint64_t function = 0;
            uint64_t size = 0;
            std::vector<uint64_t> callers;
        };
        auto& fanoutCallers = facts->fanoutCallers;
        for (const CrackmeTriageCallEdgeInput& edge : triage.callEdges) {
            poll.tick();
            uint64_t caller = 0, callee = 0;
            std::string ignored;
            if (!authorizationOwner(edge.caller, caller, ignored) ||
                !authorizationOwner(edge.callee, callee, ignored) ||
                caller == callee)
                continue;
            fanoutCallers[callee].insert(caller);
        }
        std::vector<FanoutCandidate> fanoutCandidates;
        fanoutCandidates.reserve(fanoutCallers.size());
        for (const FuncResult& function : funcs) {
            poll.tick();
            const auto incoming = fanoutCallers.find(function.address);
            if (incoming == fanoutCallers.end() ||
                incoming->second.size() < 2 || !function.size ||
                function.size > 384)
                continue;
            FanoutCandidate candidate;
            candidate.function = function.address;
            candidate.size = function.size;
            candidate.callers.assign(incoming->second.begin(),
                                     incoming->second.end());
            std::sort(candidate.callers.begin(), candidate.callers.end());
            fanoutCandidates.push_back(std::move(candidate));
        }
        std::sort(fanoutCandidates.begin(), fanoutCandidates.end(),
            [](const FanoutCandidate& left, const FanoutCandidate& right) {
                if (left.callers.size() != right.callers.size())
                    return left.callers.size() > right.callers.size();
                if (left.size != right.size) return left.size < right.size;
                return left.function < right.function;
            });
        constexpr size_t kMaxFanoutPredicateCandidates = 64;
        if (fanoutCandidates.size() > kMaxFanoutPredicateCandidates) {
            fanoutCandidates.resize(kMaxFanoutPredicateCandidates);
            predicateCandidateDiscoveryTruncated = true;
        }
        for (const FanoutCandidate& candidate : fanoutCandidates) {
            poll.tick();
            addCandidate(candidate.function);
            for (uint64_t caller : candidate.callers) {
                poll.tick();
                addCandidate(caller);
            }
        }
        for (uint64_t candidate : selection.functionAddresses) {
            poll.tick();
            addCandidate(candidate);
        }

        std::unordered_map<uint64_t, std::vector<uint64_t>> startupCalls;
        for (const CrackmeTriageCallEdgeInput& edge : triage.callEdges) {
            poll.tick();
            startupCalls[edge.caller].push_back(edge.callee);
        }
        std::deque<std::pair<uint64_t, size_t>> startupQueue;
        std::unordered_set<uint64_t> startupSeen;
        bool startupCandidateTraversalTruncated = false;
        auto enqueueStartupCandidate = [&](uint64_t owner,
                                           size_t depth) {
                                               poll.tick();
            if (startupSeen.find(owner) != startupSeen.end())
                return true;
            if (startupSeen.size() >=
                authorization.limits.maxFunctions) {
                startupCandidateTraversalTruncated = true;
                return false;
            }
            startupSeen.insert(owner);
            addCandidate(owner);
            startupQueue.emplace_back(owner, depth);
            return true;
        };
        for (const AuthorizationLocation& root : authorization.startupRoots) {
            poll.tick();
            const uint64_t owner = root.functionAddressValid
                ? root.functionAddress : root.address;
            if (root.functionAddressValid || root.addressValid)
                enqueueStartupCandidate(owner, 0);
        }
        while (!startupQueue.empty()) {
            poll.tick();
            const auto [caller, depth] = startupQueue.front();
            startupQueue.pop_front();
            if (depth >= authorization.limits.maxStartupDepth) continue;
            const auto outgoing = startupCalls.find(caller);
            if (outgoing == startupCalls.end()) continue;
            for (uint64_t callee : outgoing->second) {
                poll.tick();
                uint64_t owner = 0;
                std::string ignored;
                if (!authorizationOwner(callee, owner, ignored)) continue;
                enqueueStartupCandidate(owner, depth + 1);
            }
        }

        candidateFunctionsAvailable = (std::max)(
            selection.availableFunctions, desiredCandidates.size());
        candidateFunctionsTruncated = selection.truncated ||
            candidatePriority.size() > triage.limits.maxFunctions ||
            networkCandidateNeighborhoodTruncated ||
            startupCandidateTraversalTruncated ||
            predicateCandidateDiscoveryTruncated;
        auto& candidateAddresses = facts->candidateAddresses;
        candidateAddresses.reserve((std::min)(candidatePriority.size(),
                                               triage.limits.maxFunctions));
        for (uint64_t candidate : candidatePriority) {
            poll.tick();
            if (candidateAddresses.size() >= triage.limits.maxFunctions) break;
            candidateAddresses.insert(candidate);
        }
        for (const FanoutCandidate& candidate : fanoutCandidates) {
            poll.tick();
            if (!candidateAddresses.count(candidate.function)) {
                predicateCandidateDiscoveryTruncated = true;
                continue;
            }
            for (uint64_t caller : candidate.callers) {
                poll.tick();
                if (!candidateAddresses.count(caller)) {
                    predicateCandidateDiscoveryTruncated = true;
                    break;
                }
            }
        }
        candidateFunctionsTruncated |=
            predicateCandidateDiscoveryTruncated;
        authorization.functions.clear();
        authorization.functionsComplete = triage.functionOwnershipComplete &&
            !candidateFunctionsTruncated;
        for (const FuncResult& function : funcs) {
            poll.tick();
            if (!candidateAddresses.count(function.address)) continue;
            authorization.functions.push_back(
                {function.address, true, function.name});
        }

        auto& namesByVA = facts->namesByVA;
        namesByVA.reserve(funcs.size() + passInputs.bin->imports().size());
        for (const FuncResult& function : funcs) {
            poll.tick();
            namesByVA[function.address] = function.name;
        }
        for (const auto& imported : passInputs.bin->imports()) {
            poll.tick();
            if (!imported.addressKnown) continue;
            namesByVA[imported.iatVA] = imported.dll.empty()
                ? imported.name : imported.dll + "!" + imported.name;
        }
        auto& stringsByVA = facts->stringsByVA;
        auto& stringEncodingByVA = facts->stringEncodingByVA;
        auto& stringTruncatedByVA = facts->stringTruncatedByVA;
        stringsByVA.reserve(strings.size());
        stringEncodingByVA.reserve(strings.size());
        stringTruncatedByVA.reserve(strings.size());
        for (const StrResult& text : strings) {
            poll.tick();
            stringsByVA[text.address] = text.text;
            stringEncodingByVA[text.address] = text.wide
                ? CrackmeLiteralEncoding::Utf16Le
                : CrackmeLiteralEncoding::Ascii;
            stringTruncatedByVA[text.address] = text.textTruncated;
        }

        auto& internalFunctionEntries = facts->internalFunctionEntries;
        internalFunctionEntries.reserve(funcs.size());
        for (const FuncResult& function : funcs) {
            poll.tick();
            internalFunctionEntries.insert(function.address);
        }

    }
    poll.checkpoint();
    return setup;
}
} // namespace ds::detail
