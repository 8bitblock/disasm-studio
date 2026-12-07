#include "CortexTab.h"
#include "../Core/ApiDatabase.h"
#include "../Core/Demangle.h"
#include "../Core/BinaryFile.h"
#include "../Core/CFG.h"
#include "../Core/FuncAnnotate.h"
#include "../Core/Decompiler.h"
#include "../Core/FunctionFilter.h"
#include "../Core/JumpTableResolver.h"
#include "../Disasm/DisassemblerFactory.h"
#include "../Disasm/IDisassembler.h"
#include "../Disasm/JvmDisassembler.h"
#include "../Disasm/GmlDisassembler.h"
#include "../Ui/Fonts.h"
#include "../Ui/Icons.h"
#include "../Ui/Theme.h"
#include "../Ui/Widgets.h"
#include "imgui.h"

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <exception>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>

namespace ds {

struct CortexTab::AsyncState {
    enum class Phase : int {
        Idle,
        Loading,
        Strings,
        Functions,
        Xrefs,
        Capabilities,
        Algorithms,
        Annotations,
        Triage,
        Report,
    };

    struct Key {
        DocumentResultIdentity image;
        uint64_t knowledge = 0;
        DecoderConfig decoder;
    };

    struct Request {
        Key key;
        BinaryFile image; // owns a COW snapshot of exact current FILE bytes and metadata
        std::vector<PjFunctionOverride> functionOverrides;
        std::vector<PjDataOverride> dataOverrides;
        TypeRegistry types;
        std::unordered_map<uint64_t, std::string> names;
        std::unordered_map<uint64_t, std::string> algorithmLabels;
        std::shared_ptr<const std::vector<StrResult>> strings;
        std::shared_ptr<const std::vector<FuncResult>> functions;
        std::shared_ptr<const CodeDataMap> codeData;
        std::shared_ptr<const XrefIndex> xrefs;
        std::shared_ptr<const CrackmeTriageReport> crackmeTriage;
        std::string provenanceSummary;
    };

    struct Completion {
        Key key;
        bool success = false;
        bool cancelled = false;
        std::string error;
        std::vector<Capability> caps;
        std::vector<AlgoMatch> algos;
        std::vector<FuncResult> funcs;
        std::vector<StrResult> strings;
        std::vector<CortexFuncInfo> funcInfo;
        XrefIndex xref;
        CrackmeTriageReport crackmeTriage;
        BehaviorFactReport behaviorFacts;
        StartupRequirementsReport startupRequirements;
        std::string provenanceSummary;
        CortexReport report;
    };

    std::thread worker;
    std::atomic<bool> running{false};
    std::atomic<bool> cancel{false};
    std::atomic<int> phase{static_cast<int>(Phase::Idle)};
    std::atomic<uint32_t> progress{0};
    std::atomic<uint32_t> total{0};
    Key activeKey;
    std::mutex completionMutex;
    Completion completion;
    bool completionReady = false;

    std::string notice;
    std::string error;

    static uint32_t boundedProgressTotal(uint64_t n) {
        return static_cast<uint32_t>(std::min<uint64_t>(
            n, std::numeric_limits<uint32_t>::max()));
    }

    void setPhase(Phase p, uint64_t phaseTotal = 0) {
        progress.store(0, std::memory_order_relaxed);
        total.store(boundedProgressTotal(phaseTotal), std::memory_order_relaxed);
        phase.store(static_cast<int>(p), std::memory_order_release);
    }

    bool cancelled() const { return cancel.load(std::memory_order_acquire); }

    void publish(Completion&& out) {
        {
            std::lock_guard<std::mutex> lk(completionMutex);
            completion = std::move(out);
            completionReady = true;
        }
        phase.store(static_cast<int>(Phase::Idle), std::memory_order_release);
        running.store(false, std::memory_order_release);
    }

    void start(Request&& request);
    void run(Request request);
};

namespace {

DocumentResultIdentity currentCortexIdentity(const AppContext& ctx) {
    const BinaryFile& binary = ctx.staticBinary();
    return MakeDocumentResultIdentity(
        ctx.staticDocumentId(), ctx.staticImageGeneration(), binary.loaded(),
        binary.loaded() ? binary.contentHash() : 0,
        binary.loaded() ? binary.imageRevision() : 0);
}

// Project maps do not expose a mutation generation. Build an order-independent
// fingerprint so a rename/confirmed label invalidates Cortex without allocating
// and sorting a copy of every annotation on each rendered frame.
uint64_t projectKnowledgeSignature(const ProjectState& project) {
    uint64_t xorAcc = 0, sumAcc = 0;
    auto commit = [&](uint64_t item) {
        item ^= item >> 33; item *= 0xff51afd7ed558ccdull;
        item ^= item >> 33; item *= 0xc4ceb9fe1a85ec53ull;
        item ^= item >> 33;
        xorAcc ^= item;
        sumAcc += item * 0x9E3779B97F4A7C15ull;
    };
    auto begin = [](uint8_t kind, uint64_t va) {
        uint64_t item = 1469598103934665603ull;
        auto mixByte = [&item](uint8_t b) { item = (item ^ b) * 1099511628211ull; };
        mixByte(kind);
        for (unsigned shift = 0; shift != 64; shift += 8) mixByte((uint8_t)(va >> shift));
        return item;
    };
    auto mixByte = [](uint64_t& item, uint8_t b) {
        item = (item ^ b) * 1099511628211ull;
    };
    auto mixU64 = [&](uint64_t& item, uint64_t value) {
        for (unsigned shift = 0; shift != 64; shift += 8)
            mixByte(item, static_cast<uint8_t>(value >> shift));
    };
    auto mixString = [&](uint64_t& item, const std::string& value) {
        mixU64(item, value.size());
        for (unsigned char c : value) mixByte(item, c);
    };
    auto add = [&](uint8_t kind, uint64_t va, const std::string& value) {
        uint64_t item = begin(kind, va);
        mixString(item, value);
        commit(item);
    };
    for (const auto& [va, name] : project.names) add(0, va, name);
    for (const auto& [va, label] : project.algorithmLabels) add(1, va, label);
    for (const PjFunctionOverride& function : project.functionOverrides) {
        uint64_t item = begin(2, function.address);
        mixByte(item, static_cast<uint8_t>(function.action));
        mixByte(item, function.exactExtentValid ? 1 : 0);
        mixU64(item, function.exactSize);
        mixByte(item, static_cast<uint8_t>(function.noreturn));
        mixByte(item, static_cast<uint8_t>(function.mode));
        mixString(item, function.callingConvention);
        mixString(item, function.prototype);
        commit(item);
    }
    for (size_t index = 0; index < project.dataOverrides.size(); ++index) {
        const PjDataOverride& span = project.dataOverrides[index];
        uint64_t item = begin(3, span.address);
        mixU64(item, index); // overlapping decisions retain their application order
        mixU64(item, span.size);
        mixByte(item, static_cast<uint8_t>(span.kind));
        mixString(item, span.type);
        commit(item);
    }
    commit(TypeRegistryDigest(project.typeRegistry));
    uint64_t h = xorAcc ^ (sumAcc + (project.names.size() * 0xD6E8FEB86659FD93ull)
                         + (project.algorithmLabels.size() * 0xA0761D6478BD642Full)
                         + (project.functionOverrides.size() * 0xE7037ED1A0B428DBull));
    h ^= h >> 29; h *= 0x165667919E3779F9ull; h ^= h >> 32;
    return h;
}

bool mappedSpan(const BinaryFile& bin, uint64_t address, uint64_t size) {
    if (!size || address > UINT64_MAX - size) return false;
    size_t available = 0;
    return bin.ptrFromVA(address, available) && size <= static_cast<uint64_t>(available);
}

std::vector<uint64_t> analystSeeds(const BinaryFile& bin,
                                   const std::vector<PjFunctionOverride>& overrides) {
    std::vector<uint64_t> seeds;
    seeds.reserve(overrides.size());
    for (const PjFunctionOverride& item : overrides) {
        size_t available = 0;
        if (item.action == PjFunctionAction::Define &&
            bin.ptrFromVA(item.address, available))
            seeds.push_back(item.address);
    }
    std::sort(seeds.begin(), seeds.end());
    seeds.erase(std::unique(seeds.begin(), seeds.end()), seeds.end());
    return seeds;
}

FunctionNoreturnDecisionResolver analystNoreturnDecisions(
    const std::vector<PjFunctionOverride>& overrides) {
    auto decisions = std::make_shared<std::vector<std::pair<uint64_t, bool>>>();
    decisions->reserve(overrides.size());
    for (const PjFunctionOverride& item : overrides) {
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
    return [decisions = std::move(decisions)](uint64_t address) -> std::optional<bool> {
        auto it = std::lower_bound(decisions->begin(), decisions->end(), address,
                                   [](const auto& item, uint64_t value) {
                                       return item.first < value;
                                   });
        return it == decisions->end() || it->first != address
             ? std::nullopt : std::optional<bool>(it->second);
    };
}

void applyFunctionOverrides(const BinaryFile& bin,
                            const std::vector<PjFunctionOverride>& overrides,
                            std::vector<FuncResult>& functions) {
    for (const PjFunctionOverride& decision : overrides) {
        auto it = std::find_if(functions.begin(), functions.end(), [&](const FuncResult& fn) {
            return fn.address == decision.address;
        });
        if (decision.action == PjFunctionAction::Undefine) {
            if (it != functions.end()) functions.erase(it);
            continue;
        }
        size_t available = 0;
        if (!bin.ptrFromVA(decision.address, available)) continue;
        if (it == functions.end()) {
            char name[32];
            std::snprintf(name, sizeof(name), "sub_%llX",
                          static_cast<unsigned long long>(decision.address));
            functions.push_back({decision.address, 0, name, false,
                                 "authoritative analyst definition", false});
            it = std::prev(functions.end());
        }
        it->guessed = false;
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
        if (decision.exactExtentValid &&
            decision.exactSize <= UINT32_MAX &&
            mappedSpan(bin, decision.address, decision.exactSize)) {
            it->size = static_cast<uint32_t>(decision.exactSize);
            it->chunks = {{decision.address, it->size}};
        }
    }
    std::sort(functions.begin(), functions.end(), [](const FuncResult& a, const FuncResult& b) {
        return a.address < b.address;
    });
}

NoreturnCallResolver makeNoreturnResolver(
    const BinaryFile& bin, const std::vector<PjFunctionOverride>& overrides,
    const std::vector<FuncResult>& functions) {
    auto targets = std::make_shared<std::vector<uint64_t>>();
    auto forcedReturning = std::make_shared<std::vector<uint64_t>>();
    for (const FuncResult& function : functions)
        if (function.noreturnValid && function.noreturn)
            targets->push_back(function.address);
    for (const BinaryFile::Import& item : bin.imports())
        if (item.addressKnown && IsKnownNoreturnApi(item.name))
            targets->push_back(item.iatVA);
    for (const PjFunctionOverride& item : overrides) {
        if (item.action != PjFunctionAction::Define) continue;
        if (item.noreturn == PjOverrideBool::True) targets->push_back(item.address);
        else if (item.noreturn == PjOverrideBool::False)
            forcedReturning->push_back(item.address);
    }
    auto normalize = [](std::vector<uint64_t>& values) {
        std::sort(values.begin(), values.end());
        values.erase(std::unique(values.begin(), values.end()), values.end());
    };
    normalize(*targets);
    normalize(*forcedReturning);
    if (targets->empty()) return {};
    return [targets = std::move(targets),
            forcedReturning = std::move(forcedReturning)](uint64_t target) {
        if (std::binary_search(forcedReturning->begin(), forcedReturning->end(), target))
            return false;
        return std::binary_search(targets->begin(), targets->end(), target);
    };
}

void drawVerticalSplitter(const char* id, const ImVec2& localPos,
                          float height, float thickness, float contentWidth,
                          float& ratio, float minRatio, float maxRatio) {
    ImGui::SetCursorPos(localPos);
    const ImVec2 screenPos = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton(id, ImVec2(thickness, std::max(1.0f, height)));
    const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
    if (hot) ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeEW);
    if (ImGui::IsItemActive() && contentWidth > 1.0f)
        ratio += ImGui::GetIO().MouseDelta.x / contentWidth;
    ratio = std::clamp(ratio, minRatio, maxRatio);
    const float x = screenPos.x + thickness * 0.5f;
    ImGui::GetWindowDrawList()->AddLine(
        ImVec2(x, screenPos.y), ImVec2(x, screenPos.y + height),
        ImGui::GetColorU32(hot ? theme::col::accent() : theme::col::lineSoft()),
        hot ? 2.0f : 1.0f);
}

void drawHorizontalSplitter(const char* id, const ImVec2& localPos,
                            float width, float thickness, float contentHeight,
                            float& lowerRatio, float minRatio, float maxRatio) {
    ImGui::SetCursorPos(localPos);
    const ImVec2 screenPos = ImGui::GetCursorScreenPos();
    ImGui::InvisibleButton(id, ImVec2(std::max(1.0f, width), thickness));
    const bool hot = ImGui::IsItemHovered() || ImGui::IsItemActive();
    if (hot) ImGui::SetMouseCursor(ImGuiMouseCursor_ResizeNS);
    if (ImGui::IsItemActive() && contentHeight > 1.0f)
        lowerRatio -= ImGui::GetIO().MouseDelta.y / contentHeight;
    lowerRatio = std::clamp(lowerRatio, minRatio, maxRatio);
    const float y = screenPos.y + thickness * 0.5f;
    ImGui::GetWindowDrawList()->AddLine(
        ImVec2(screenPos.x, y), ImVec2(screenPos.x + width, y),
        ImGui::GetColorU32(hot ? theme::col::accent() : theme::col::lineSoft()),
        hot ? 2.0f : 1.0f);
}

} // namespace

CortexTab::CortexTab() : async_(std::make_unique<AsyncState>()) {}

CortexTab::~CortexTab() {
    async_->cancel.store(true, std::memory_order_release);
    if (async_->worker.joinable()) async_->worker.join();
}

void CortexTab::AsyncState::start(Request&& request) {
    cancel.store(false, std::memory_order_release);
    error.clear();
    notice.clear();
    activeKey = request.key;
    setPhase(Phase::Loading);
    running.store(true, std::memory_order_release);
    try {
        worker = std::thread([this, request = std::move(request)]() mutable {
            run(std::move(request));
        });
    } catch (const std::exception& e) {
        running.store(false, std::memory_order_release);
        phase.store(static_cast<int>(Phase::Idle), std::memory_order_release);
        error = std::string("Unable to start Cortex analysis: ") + e.what();
    } catch (...) {
        running.store(false, std::memory_order_release);
        phase.store(static_cast<int>(Phase::Idle), std::memory_order_release);
        error = "Unable to start Cortex analysis.";
    }
}

void CortexTab::AsyncState::run(Request request) {
    Completion out;
    out.key = request.key;
    auto stopIfCancelled = [&]() {
        if (!cancelled()) return false;
        out.cancelled = true;
        publish(std::move(out));
        return true;
    };

    try {
        BinaryFile bin = std::move(request.image);
        if (!bin.loaded()) throw std::runtime_error("the analysis snapshot is not loaded");
        if (stopIfCancelled()) return;

        request.key.decoder = DecoderConfigForImage(bin, request.key.decoder);
        out.key = request.key;

        std::unique_ptr<IDisassembler> dis = MakeDisassembler(request.key.decoder);
        if (!dis || !dis->ready())
            throw std::runtime_error(dis && !dis->errorMessage().empty()
                ? std::string(dis->errorMessage()) : "the selected decoder is unavailable");
        if (request.key.decoder.arch == Arch::JVM && bin.javaClass())
            AttachJvmClass(*dis, bin.javaClass());
        if (request.key.decoder.arch == Arch::GML && bin.gameMakerArchive())
            AttachGameMakerArchive(*dis, bin.gameMakerArchive());

        setPhase(Phase::Strings, bin.bytes().size());
        out.strings = request.strings ? *request.strings
            : ScanStringsImage(bin, kDefaultStringScanCap, &progress);
        if (stopIfCancelled()) return;

        setPhase(Phase::Functions);
        std::shared_ptr<const CodeDataMap> codeData;
        if (request.functions && request.codeData) {
            // Functions and classification are a paired pass: classification
            // may recover additional roots, so an incomplete pair is rebuilt.
            out.funcs = *request.functions;
            codeData = request.codeData;
        } else {
            auto functionSeeds = analystSeeds(bin, request.functionOverrides);
            for (const auto& binding : request.types.bindings) {
                size_t available = 0;
                if (bin.ptrFromVA(binding.functionVA, available) && available)
                    functionSeeds.push_back(binding.functionVA);
            }
            std::sort(functionSeeds.begin(), functionSeeds.end());
            functionSeeds.erase(std::unique(functionSeeds.begin(), functionSeeds.end()), functionSeeds.end());
            const auto noreturnDecisions = analystNoreturnDecisions(request.functionOverrides);
            AnalyzeOut functionAnalysis = AnalyzeFunctionsNamed(
                bin, *dis, out.strings, true, request.key.decoder,
                [this] { return cancelled(); }, functionSeeds, noreturnDecisions);
            out.funcs = std::move(functionAnalysis.functions);
            if (functionAnalysis.codeDataValid)
                codeData = ApplyCodeDataOverrides(bin, request.dataOverrides,
                    std::make_shared<CodeDataMap>(std::move(functionAnalysis.codeData)));
        }
        if (stopIfCancelled()) return;
        applyFunctionOverrides(bin, request.functionOverrides, out.funcs);

        for (FuncResult& function : out.funcs) {
            auto it = request.names.find(function.address);
            if (it == request.names.end() || it->second.empty()) continue;
            function.name = it->second;
            function.guessed = false;
            function.reason.clear();
        }

        const XrefRangePlan xrefPlan = PlanXrefRanges(bin, codeData.get(),
            [this] { return cancelled(); });
        if (xrefPlan.cancelled || stopIfCancelled()) return;
        setPhase(Phase::Xrefs, xrefPlan.decodeBytes);
        if (request.xrefs &&
            request.xrefs->classificationApplied == xrefPlan.classificationApplied &&
            request.xrefs->classificationScopeDigest == xrefPlan.scopeDigest) {
            out.xref = *request.xrefs;
        } else {
            out.xref.classificationApplied = xrefPlan.classificationApplied;
            out.xref.classificationScopeDigest = xrefPlan.scopeDigest;
            out.xref.classificationDataBytes = xrefPlan.classifiedDataBytes;
            out.xref.classificationTruncated = xrefPlan.classificationTruncated;
            XrefBuildLimits xrefLimits;
            xrefLimits.cancelled = [this] { return cancelled(); };
            xrefLimits.immediateTargetMapped = [&bin](uint64_t target) {
                size_t available = 0;
                return bin.ptrFromVA(target, available) != nullptr && available != 0;
            };
            for (const XrefCodeRange& range : xrefPlan.ranges) {
                if (stopIfCancelled()) return;
                size_t available = 0;
                const uint8_t* bytes = bin.ptrFromVA(range.address, available);
                if (!bytes) continue;
                if (!BuildXrefInto(out.xref, bytes, static_cast<size_t>(
                                      std::min<uint64_t>(available, range.size)),
                                  range.address, *dis, &progress,
                                  [&bin](const Instruction& instruction, uint64_t& target) {
                                      return bin.resolveInstructionTarget(instruction, target);
                                  }, xrefLimits)) break;
            }
            FinalizeXrefIndex(out.xref);
        }
        if (stopIfCancelled()) return;

        setPhase(Phase::Capabilities);
        out.caps = ScanCapabilities(bin, [this] { return cancelled(); });
        if (stopIfCancelled()) return;

        setPhase(Phase::Algorithms);
        out.algos = ScanAlgorithms(bin, &out.xref, &out.funcs);
        if (stopIfCancelled()) return;

        std::unordered_map<uint64_t, std::string> functionNames;
        functionNames.reserve(out.funcs.size());
        for (const FuncResult& function : out.funcs)
            functionNames[function.address] = function.name;
        for (AlgoMatch& algorithm : out.algos) {
            auto label = algorithm.addressValid
                ? request.algorithmLabels.find(algorithm.address)
                : request.algorithmLabels.end();
            if (label == request.algorithmLabels.end()) {
                for (uint64_t va : algorithm.dataVAs) {
                    label = request.algorithmLabels.find(va);
                    if (label != request.algorithmLabels.end()) break;
                }
            }
            if (label != request.algorithmLabels.end() && !label->second.empty())
                algorithm.name = label->second;
            for (AlgoXref& ref : algorithm.referencedBy) {
                if (!ref.funcAddressValid) continue;
                auto name = functionNames.find(ref.funcAddress);
                if (name != functionNames.end()) ref.funcName = name->second;
            }
        }

        const NoreturnCallResolver noreturnCalls =
            makeNoreturnResolver(bin, request.functionOverrides, out.funcs);
        const std::vector<CallEdgeR> triageCallEdges = BuildCallEdges(
            bin, *dis, out.funcs, JumpTableResolver{}, noreturnCalls,
            [&bin](const Instruction& instruction, uint64_t& target) {
                return bin.resolveInstructionTarget(instruction, target);
            });
        if (stopIfCancelled()) return;

        CrackmeTriageInput triageInput;
        triageInput.bytes = bin.bytes().data();
        triageInput.size = bin.bytes().size();
        triageInput.offsetToVA = [&bin](uint64_t fileOffset, uint64_t& va) {
            return bin.offsetToVA(fileOffset, va);
        };
        triageInput.overlayOffset = bin.overlayOffset();
        triageInput.overlaySize = bin.overlaySize();
        triageInput.imports.reserve(bin.imports().size());
        for (const BinaryFile::Import& source : bin.imports()) {
            triageInput.imports.push_back({ source.dll, source.name, source.iatVA,
                                            source.addressKnown });
        }
        triageInput.functions.reserve(out.funcs.size());
        for (const FuncResult& source : out.funcs) {
            CrackmeTriageFunctionInput function;
            function.address = source.address;
            function.name = source.name;
            function.size = source.size;
            function.ranges.reserve(source.chunks.size());
            for (const FunctionChunk& chunk : source.chunks)
                if (chunk.size) function.ranges.push_back({ chunk.address, chunk.size });
            triageInput.functions.push_back(std::move(function));
        }
        triageInput.callEdges.reserve(triageCallEdges.size());
        for (const CallEdgeR& edge : triageCallEdges)
            triageInput.callEdges.push_back({ edge.from, edge.to });
        triageInput.algorithms.reserve(out.algos.size());
        for (const AlgoMatch& source : out.algos) {
            CrackmeTriageAlgorithmInput algorithm;
            algorithm.address = source.address;
            algorithm.addressValid = source.addressValid;
            algorithm.name = source.name;
            algorithm.category = source.category;
            algorithm.evidence = source.detail;
            if (!source.referencedBy.empty() && source.referencedBy.front().funcAddressValid) {
                algorithm.functionAddress = source.referencedBy.front().funcAddress;
                algorithm.functionAddressValid = true;
            }
            triageInput.algorithms.push_back(std::move(algorithm));
        }
        triageInput.xrefs = &out.xref;
        triageInput.cancelled = [this] { return cancelled(); };

        setPhase(Phase::Triage, bin.bytes().size());
        if (request.crackmeTriage)
            out.crackmeTriage = *request.crackmeTriage;
        else
            out.crackmeTriage = RunCrackmeTriage(triageInput);
        if (stopIfCancelled()) return;

        // Limit expensive CFG annotations to the exact network import/string
        // owners identified above, then expand their direct call neighborhood by
        // two levels. Input order remains the stable tie-break and the cap is the
        // same public bound used by CrackmeTriage.
        const size_t maxCandidates = CrackmeTriageLimits{}.maxFunctions;
        std::unordered_set<uint64_t> annotationCandidates;
        auto addCandidate = [&](uint64_t address) {
            if (annotationCandidates.size() < maxCandidates)
                annotationCandidates.insert(address);
        };
        auto ownerFor = [&](uint64_t address, uint64_t& owner) {
            for (const FuncResult& function : out.funcs) {
                if (!function.chunks.empty()) {
                    for (const FunctionChunk& chunk : function.chunks) {
                        if (chunk.size && address >= chunk.address &&
                            address - chunk.address < chunk.size) {
                            owner = function.address;
                            return true;
                        }
                    }
                } else if (function.size && address >= function.address &&
                           address - function.address < function.size) {
                    owner = function.address;
                    return true;
                }
            }
            return false;
        };
        auto addReferenceOwners = [&](uint64_t target, bool valid) {
            if (!valid) return;
            const std::vector<uint64_t>* sources = out.xref.sources(target);
            if (!sources) return;
            for (uint64_t source : *sources) {
                uint64_t owner = 0;
                if (ownerFor(source, owner)) addCandidate(owner);
            }
        };
        std::unordered_set<uint64_t> typedFunctions;
        for (const auto& binding : request.types.bindings) {
            typedFunctions.insert(binding.functionVA);
            addCandidate(binding.functionVA);
        }
        for (const auto& application : request.types.applications)
            addReferenceOwners(application.address, true);
        for (const CrackmeTriageCorrelation& correlation : out.crackmeTriage.correlations)
            if (correlation.functionAddressValid) addCandidate(correlation.functionAddress);
        for (const CrackmeTriageEndpoint& endpoint : out.crackmeTriage.endpoints)
            for (const CrackmeTriageLiteralSource& source : endpoint.sources) {
                if (source.literalAddressValid) addReferenceOwners(source.literalAddress, true);
                else addReferenceOwners(source.address, source.addressValid);
            }
        for (const BinaryFile::Import& imported : bin.imports())
            if (imported.addressKnown && LookupNetworkApi(imported.dll, imported.name))
                addReferenceOwners(imported.iatVA, true);

        std::unordered_set<uint64_t> frontier = annotationCandidates;
        for (unsigned depth = 0; depth < 2 && !frontier.empty() &&
                                 annotationCandidates.size() < maxCandidates; ++depth) {
            std::unordered_set<uint64_t> next;
            for (const CallEdgeR& edge : triageCallEdges) {
                if (frontier.count(edge.from) && !annotationCandidates.count(edge.to)) {
                    addCandidate(edge.to);
                    next.insert(edge.to);
                }
                if (frontier.count(edge.to) && !annotationCandidates.count(edge.from)) {
                    addCandidate(edge.from);
                    next.insert(edge.from);
                }
                if (annotationCandidates.size() >= maxCandidates) break;
            }
            frontier = std::move(next);
        }
        if (annotationCandidates.empty()) {
            for (const FuncResult& function : out.funcs) {
                addCandidate(function.address);
                if (annotationCandidates.size() >= std::min<size_t>(64, maxCandidates)) break;
            }
        }

        std::vector<CrackmeTriageApiCallInput> triageApiCalls;
        if (request.key.decoder.arch == Arch::X86 || request.key.decoder.arch == Arch::X64) {
            AnnotateOptions options;
            options.x64 = request.key.decoder.arch == Arch::X64;
            const JumpTableResolver jumpTables =
                [&bin, &dis, decoder = request.key.decoder](const Instruction& instruction) {
                    JumpTableResolution table = ResolveJumpTable(
                        bin, *dis, decoder.arch, decoder.byteOrder, instruction);
                    ResolvedJumpTable resolved;
                    if (table.valid) resolved.targets = std::move(table.targets);
                    resolved.truncated = table.truncated;
                    resolved.evidence = std::move(table.evidence);
                    return resolved;
                };
            std::unordered_map<uint64_t, std::string> namesByVA;
            namesByVA.reserve(out.funcs.size() + bin.imports().size());
            for (const FuncResult& function : out.funcs)
                namesByVA[function.address] = function.name;
            for (const auto& import : bin.imports()) {
                if (!import.addressKnown) continue;
                namesByVA[import.iatVA] = import.dll.empty()
                    ? DemangleForLabel(import.name)
                    : import.dll + "." + DemangleForLabel(import.name);
            }
            std::unordered_map<uint64_t, std::string> stringsByVA;
            stringsByVA.reserve(out.strings.size());
            for (const StrResult& string : out.strings)
                stringsByVA[string.address] = string.text;
            options.nameFor = [&namesByVA](uint64_t va) -> std::string {
                auto it = namesByVA.find(va);
                return it == namesByVA.end() ? std::string() : it->second;
            };
            options.stringFor = [&stringsByVA](uint64_t va) -> std::string {
                auto it = stringsByVA.find(va);
                return it == stringsByVA.end() ? std::string() : it->second;
            };
            options.looksLikeVtable = [](uint64_t) { return false; };

            setPhase(Phase::Annotations, annotationCandidates.size());
            // Prioritize explicit analyst-bound functions so unrelated network
            // candidates cannot consume the bounded field-effect budget first.
            std::vector<const FuncResult*> annotationWork;
            for (const auto& function : out.funcs)
                if (annotationCandidates.count(function.address)) annotationWork.push_back(&function);
            std::stable_sort(annotationWork.begin(), annotationWork.end(), [&](const auto* a, const auto* b) {
                return typedFunctions.count(a->address) > typedFunctions.count(b->address);
            });
            out.behaviorFacts.complete = true;
            out.behaviorFacts.scope = "Bounded static field analysis: up to 128 candidate functions, 2,000 instructions per function and 4,096 facts; no gameplay was executed.";
            if (typedFunctions.size() > maxCandidates) out.behaviorFacts.complete = false;
            uint32_t annotated = 0;
            for (const FuncResult* selectedFunction : annotationWork) {
                const FuncResult& function = *selectedFunction;
                if (annotated >= maxCandidates) break;
                if (stopIfCancelled()) return;
                if (function.size && function.size < 12 && request.types.empty()) continue;
                std::vector<FunctionChunk> owned = function.chunks;
                if (owned.empty()) {
                    uint64_t length = function.size ? function.size : 4096u;
                    const auto next = std::upper_bound(out.funcs.begin(), out.funcs.end(), function.address,
                        [](uint64_t va, const FuncResult& item) { return va < item.address; });
                    if (next != out.funcs.end()) length = std::min(length, next->address - function.address);
                    owned.push_back({function.address, static_cast<uint32_t>(length)});
                }
                std::stable_sort(owned.begin(), owned.end(),
                    [entry = function.address](const FunctionChunk& a, const FunctionChunk& b) {
                        const bool ae = a.size && entry >= a.address && entry - a.address < a.size;
                        const bool be = b.size && entry >= b.address && entry - b.address < b.size;
                        return ae != be ? ae : a.address < b.address;
                    });
                std::vector<CFGCodeChunk> chunks;
                chunks.reserve(owned.size());
                for (const FunctionChunk& chunk : owned) {
                    size_t available = 0;
                    const uint8_t* bytes = bin.ptrFromVA(chunk.address, available);
                    if (bytes && chunk.size)
                        chunks.push_back({bytes, std::min<size_t>(available, chunk.size),
                                          chunk.address});
                }
                options.chunks = function.chunks;
                options.ownershipTruncated = function.ownershipTruncated;
                options.seedKind = function.seedKind;
                options.boundaryConfidence = function.boundaryConfidence;
                ControlFlowGraph graph = BuildCFG(
                    chunks, *dis, 2000, jumpTables, noreturnCalls,
                    [&bin](const Instruction& instruction, uint64_t& target) {
                        return bin.resolveInstructionTarget(instruction, target);
                    });
                if (!request.types.empty()) {
                    if (out.behaviorFacts.analyzedFunctions < 128 &&
                        out.behaviorFacts.facts.size() < kMaxBehaviorReportFacts) {
                        DecompileOptions decompile;
                        decompile.typeRegistry = &request.types;
                        decompile.target = DecompileTargetForBinary(bin, request.key.decoder.arch, function.callingConvention);
                        decompile.nameFor = options.nameFor;
                        const auto decoded = DecompileWithMap(graph, decompile);
                        ++out.behaviorFacts.analyzedFunctions;
                        out.behaviorFacts.complete &= decoded.complete && !function.ownershipTruncated &&
                            decoded.behaviors.size() < kMaxBehaviorFactsPerFunction;
                        for (const auto& fact : decoded.behaviors) {
                            if (out.behaviorFacts.facts.size() == kMaxBehaviorReportFacts) {
                                out.behaviorFacts.complete = false; break;
                            }
                            out.behaviorFacts.facts.push_back(fact);
                        }
                    } else out.behaviorFacts.complete = false;
                }
                FuncAnnotations annotations = AnnotateFunction(graph, options);
                CortexFuncInfo info;
                info.address = function.address;
                info.summary = annotations.summary;
                info.convention = annotations.convention;
                for (const FnNote& note : annotations.notes)
                    if (note.kind == NoteKind::Pattern && !note.text.empty())
                        info.patterns.push_back(note.text);
                if (!info.summary.empty() || !info.patterns.empty() ||
                    !info.convention.empty())
                    out.funcInfo.push_back(std::move(info));
                for (const ApiCallObservation& observed : annotations.apiCalls) {
                    if (triageApiCalls.size() >= CrackmeTriageLimits{}.maxTypedCalls) break;
                    CrackmeTriageApiCallInput call;
                    const size_t separator = observed.resolvedName.find_last_of(".!");
                    if (separator != std::string::npos && separator + 1 < observed.resolvedName.size()) {
                        call.dll = observed.resolvedName.substr(0, separator);
                        call.name = observed.resolvedName.substr(separator + 1);
                    } else {
                        call.name = observed.resolvedName;
                    }
                    call.callsite = observed.callVA;
                    call.callsiteValid = observed.callVAValid;
                    call.functionAddress = function.address;
                    call.functionAddressValid = true;
                    call.functionName = function.name;
                    call.returnValueUsed = observed.returnValueUsed;
                    call.returnValueUseKnown = observed.returnValueUseKnown;
                    switch (observed.returnUseKind) {
                    case ApiReturnUseKind::Ignored:    call.returnUseKind = NetworkReturnUseKind::Ignored; break;
                    case ApiReturnUseKind::Compared:   call.returnUseKind = NetworkReturnUseKind::Compared; break;
                    case ApiReturnUseKind::Branched:   call.returnUseKind = NetworkReturnUseKind::Branched; break;
                    case ApiReturnUseKind::Stored:     call.returnUseKind = NetworkReturnUseKind::Stored; break;
                    case ApiReturnUseKind::Propagated: call.returnUseKind = NetworkReturnUseKind::Propagated; break;
                    case ApiReturnUseKind::Consumed:   call.returnUseKind = NetworkReturnUseKind::Consumed; break;
                    case ApiReturnUseKind::Returned:   call.returnUseKind = NetworkReturnUseKind::Returned; break;
                    case ApiReturnUseKind::Unknown:    call.returnUseKind = NetworkReturnUseKind::Unknown; break;
                    }
                    call.returnUseAddress = observed.returnUseVA;
                    call.returnUseAddressValid = observed.returnUseVAValid;
                    call.returnUseInstruction = observed.returnUseInstruction;
                    call.returnUseSummary = observed.returnUseSummary;
                    call.resultInfluencesDecision = observed.resultInfluencesDecision;
                    call.decisionAddress = observed.decisionVA;
                    call.decisionAddressValid = observed.decisionVAValid;
                    call.decisionTarget = observed.decisionTarget;
                    call.decisionTargetValid = observed.decisionTargetValid;
                    call.decisionInstruction = observed.decisionInstruction;
                    call.returnUseEvidence = observed.returnUseEvidence;
                    call.returnUseConfidence = observed.returnUseConfidence;
                    call.replyDecisionAnalysisAttempted =
                        observed.replyDecisionAnalysisAttempted;
                    call.replyDecisionsComplete = observed.replyDecisionsComplete;
                    call.replyDecisionIncompleteReason =
                        observed.replyDecisionIncompleteReason;
                    for (const ApiReplyDecisionObservation& reply :
                         observed.replyDecisions) {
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
                        converted.comparisonSummary = reply.comparisonSummary;
                        converted.expectedValue = reply.expectedValue;
                        converted.decisionAddress = reply.decisionVA;
                        converted.decisionAddressValid = reply.decisionVAValid;
                        converted.decisionTarget = reply.decisionTarget;
                        converted.decisionTargetValid = reply.decisionTargetValid;
                        converted.fallthroughAddress = reply.fallthroughVA;
                        converted.fallthroughAddressValid = reply.fallthroughVAValid;
                        converted.decisionInstruction = reply.decisionInstruction;
                        converted.takenPathSummary = reply.takenPathSummary;
                        converted.fallthroughPathSummary = reply.fallthroughPathSummary;
                        converted.matchAddress = reply.matchVA;
                        converted.matchAddressValid = reply.matchVAValid;
                        converted.mismatchAddress = reply.mismatchVA;
                        converted.mismatchAddressValid = reply.mismatchVAValid;
                        converted.evidence = reply.evidence;
                        converted.confidence = reply.confidence;
                        call.replyDecisions.push_back(std::move(converted));
                    }
                    for (const ApiArgumentObservation& source : observed.arguments) {
                        CrackmeTriageApiArgumentInput argument;
                        argument.ordinal = source.index;
                        argument.name = source.parameter.empty() ? source.abiLocation
                                                                 : source.parameter;
                        argument.literal = source.stringLiteral;
                        argument.address = source.referencedAddress;
                        argument.addressValid = source.referencedAddressValid;
                        call.arguments.push_back(std::move(argument));
                    }
                    triageApiCalls.push_back(std::move(call));
                }
                ++annotated;
                progress.store(annotated, std::memory_order_relaxed);
            }
        }
        if (out.behaviorFacts.scope.empty()) out.behaviorFacts.scope =
            "Named field effects currently require an x86/x64 function and explicit type metadata; no gameplay was executed.";
        if (stopIfCancelled()) return;

        if (!request.crackmeTriage) {
            setPhase(Phase::Triage, bin.bytes().size());
            triageInput.apiCalls = std::move(triageApiCalls);
            out.crackmeTriage = RunCrackmeTriage(triageInput);
        }
        if (stopIfCancelled()) return;

        setPhase(Phase::Report);
        {
            std::vector<StartupFunctionSpan> funcSpans;
            funcSpans.reserve(out.funcs.size());
            for (const auto& f : out.funcs) funcSpans.push_back({ f.address, f.size, f.name });
            std::vector<StartupStringRef> strRefs;
            strRefs.reserve(std::min<size_t>(out.strings.size(), 2048));
            for (size_t i = 0; i < out.strings.size() && i < 2048; ++i)
                strRefs.push_back({ out.strings[i].address, out.strings[i].text });
            PackerReport workerPacker = DetectPacker(bin, {}, [this] { return cancelled(); });
            if (!stopIfCancelled()) {
                out.startupRequirements = AnalyzeStartupRequirements(
                    bin, dis.get(), workerPacker, {}, funcSpans, strRefs);
            }
        }
        out.provenanceSummary = request.provenanceSummary;
        if (stopIfCancelled()) return;

        CortexInput input;
        input.bin = &bin;
        input.effectiveArchitecture = ArchName(request.key.decoder.arch);
        input.capabilities = &out.caps;
        input.algorithms = &out.algos;
        input.functions = &out.funcs;
        input.strings = &out.strings;
        input.funcInfo = &out.funcInfo;
        input.crackmeTriage = &out.crackmeTriage;
        input.behaviorFacts = &out.behaviorFacts;
        input.startupRequirements = &out.startupRequirements;
        input.provenanceSummary = out.provenanceSummary;
        out.report = BuildCortexReport(input);
        if (stopIfCancelled()) return;
        out.success = true;
    } catch (const std::exception& e) {
        out.error = std::string("Cortex analysis failed: ") + e.what();
    } catch (...) {
        out.error = "Cortex analysis failed at an unexpected worker boundary.";
    }
    publish(std::move(out));
}

CortexInput CortexTab::inputFor(AppContext& ctx) {
    CortexInput in;
    in.bin          = &ctx.staticBinary();
    in.effectiveArchitecture = ArchName(ctx.staticArch());
    in.capabilities = &caps_;
    in.algorithms   = &algos_;
    in.functions    = &funcs_;
    in.strings      = &strings_;
    in.funcInfo     = &funcInfo_;
    in.crackmeTriage = &crackmeTriage_;
    in.behaviorFacts = &behaviorFacts_;
    in.startupRequirements = &startupRequirements_;
    in.provenanceSummary = provenanceSummary_;
    return in;
}


void CortexTab::analyze(AppContext& ctx) {
    if (!ctx.staticBinary().loaded() || async_->running.load(std::memory_order_acquire)) return;
    // Adopt/join before assigning a replacement thread, including a completion
    // which races with the first running-state observation.
    pumpAnalysis(ctx);
    if (async_->running.load(std::memory_order_acquire)) return;
    pumpAnalysis(ctx);
    async_->error.clear(); async_->notice.clear();
    AsyncState::Request request;
    try {
        request.key.image = currentCortexIdentity(ctx);
        request.key.knowledge = projectKnowledgeSignature(ctx.staticProject());
        request.key.decoder = ctx.staticDecoderConfig();
        // BinaryFile's OwnedImage shares immutable bytes and detaches on writes.
        // This copy owns parser metadata and preserves current patches, mapping,
        // raw entry/landmarks and captured modules without reopening their path.
        request.image = ctx.staticBinary();
        request.names = ctx.staticProject().names;
        request.algorithmLabels = ctx.staticProject().algorithmLabels;
        request.functionOverrides = ctx.staticProject().functionOverrides;
        request.dataOverrides = ctx.staticProject().dataOverrides;
        request.types = ctx.staticProject().typeRegistry;
        {
            const auto& meta = ctx.staticRuntimeMetadata();
            if (meta.unpackProvenance.present)
                request.provenanceSummary = "Unpacked from " + meta.unpackProvenance.sourcePath + " (" + meta.unpackProvenance.method + ").";
            else if (meta.repackProvenance.present)
                request.provenanceSummary = "Repacked from " + meta.repackProvenance.parentUnpackedPath +
                    " (" + std::to_string(meta.repackProvenance.appliedPatchBytes) + " patched byte(s)).";
        }
        const auto& cache = ctx.staticAnalysisCache();
        const uint64_t decoder = AnalysisIsaSignature(request.key.decoder);
        const auto overrides = ctx.staticProject().analysisOverrides();
        const uint64_t overrideDigest = DigestAnalysisOverrides(&overrides);
        if (cache.matches(ctx.staticBinary(), ctx.staticAnalysis().epoch())) {
            request.strings = cache.strings; // byte-only scan, independent of the decoder
            if (cache.functionProvenance.matches(decoder, overrideDigest))
                request.functions = cache.functions;
            if (cache.codeData && cache.codeData->imageRevision == request.image.imageRevision() &&
                cache.codeDataProvenance.matches(decoder, overrideDigest))
                request.codeData = cache.codeData;
            if (cache.xrefs && cache.xrefProvenance.matches(decoder, overrideDigest) &&
                (!cache.xrefs->classificationApplied ||
                 (request.codeData && cache.xrefs->classificationScopeDigest == request.codeData->scopeDigest)))
                request.xrefs = cache.xrefs;
            if (cache.triageProvenance.matches(decoder, overrideDigest))
                request.crackmeTriage = cache.crackmeTriage;
        }
        if (request.functions && std::any_of(request.types.bindings.begin(), request.types.bindings.end(),
                [&](const TypeBinding& binding) {
                    return std::none_of(request.functions->begin(), request.functions->end(),
                        [&](const auto& function) { return function.address == binding.functionVA; });
                })) request.functions.reset();
    } catch (const std::exception& e) {
        async_->error = std::string("Unable to snapshot the current document for Cortex: ") + e.what();
        return;
    }
    async_->start(std::move(request));
}

void CortexTab::cancelAnalysis() {
    if (async_->running.load(std::memory_order_acquire)) {
        async_->cancel.store(true, std::memory_order_release);
        async_->notice = "Cancelling Cortex analysis...";
    }
}

bool CortexTab::analysisRunning() const {
    return async_->running.load(std::memory_order_acquire);
}

void CortexTab::pumpAnalysis(AppContext& ctx) {
    auto keyMatches = [&](const AsyncState::Key& key) {
        return SameDocumentResultImage(key.image, currentCortexIdentity(ctx)) &&
               projectKnowledgeSignature(ctx.staticProject()) == key.knowledge &&
               ctx.staticDecoderConfig() == key.decoder;
    };

    if (async_->running.load(std::memory_order_acquire)) {
        // A target/patch/knowledge change cannot invalidate worker memory (the
        // worker owns a clone), but it should stop work whose result is stale.
        // The request key itself is held by the eventual completion; cancellation
        // is also rechecked when that completion is adopted.
        if (!keyMatches(async_->activeKey)) {
            async_->cancel.store(true, std::memory_order_release);
            async_->notice = "Cancelling stale Cortex analysis...";
        }
        ctx.wantContinuousRedraw = true;
        return;
    }

    if (async_->worker.joinable()) async_->worker.join();

    AsyncState::Completion completion;
    {
        std::lock_guard<std::mutex> lk(async_->completionMutex);
        if (!async_->completionReady) return;
        completion = std::move(async_->completion);
        async_->completionReady = false;
    }

    // Cancellation and failure are results too. Reject them against the full
    // document identity before mutating the active document's status surface.
    if (!keyMatches(completion.key)) {
        async_->notice = "Discarded a stale Cortex result after the target changed.";
        async_->error.clear();
        return;
    }
    if (completion.cancelled) {
        async_->notice = "Cortex analysis cancelled.";
        async_->error.clear();
        return;
    }
    if (!completion.success) {
        async_->error = completion.error.empty()
            ? "Cortex analysis did not produce a result."
            : std::move(completion.error);
        async_->notice.clear();
        return;
    }
    caps_ = std::move(completion.caps);
    algos_ = std::move(completion.algos);
    funcs_ = std::move(completion.funcs);
    strings_ = std::move(completion.strings);
    funcInfo_ = std::move(completion.funcInfo);
    xref_ = std::move(completion.xref);
    crackmeTriage_ = std::move(completion.crackmeTriage);
    behaviorFacts_ = std::move(completion.behaviorFacts);
    startupRequirements_ = std::move(completion.startupRequirements);
    provenanceSummary_ = std::move(completion.provenanceSummary);
    rep_ = std::move(completion.report);
    analyzed_ = true;
    analyzedIdentity_ = completion.key.image;
    analyzedKnowledge_ = completion.key.knowledge;
    analyzedEngine_ = completion.key.decoder.engine;
    analyzedArch_ = completion.key.decoder.arch;
    analyzedDecoder_ = completion.key.decoder;
    behSel_ = rep_.behaviors.empty() ? -1 : 0;
    functionRowsDirty_ = true;
    chat_.clear();
    chatBehaviorLinks_.clear();
    async_->notice = "Cortex analysis complete.";
    async_->error.clear();
}

void CortexTab::ask(AppContext& ctx, const std::string& q) {
    const size_t first = q.find_first_not_of(" \t\r\n");
    if (first == std::string::npos || !analyzed_) return;
    const std::string question = q.substr(first, q.find_last_not_of(" \t\r\n") - first + 1);
    CortexQuestionContext context;
    if (SameDocumentResultImage(ctx.cortexContextOwner, currentCortexIdentity(ctx)) &&
        ctx.cortexContextDecoder == ctx.staticDecoderConfig())
        context = ctx.cortexContext;
    context.scope = questionScope_;
    CortexAnswer answer = AnswerCortex(rep_, inputFor(ctx), question, context);
    // Keep long sessions bounded without dropping the newest answer.
    chatBehaviorLinks_.resize(chat_.size());
    if (chat_.size() >= 64) { chat_.erase(chat_.begin()); chatBehaviorLinks_.erase(chatBehaviorLinks_.begin()); }
    chat_.push_back({question, answer.text, std::move(answer)});
    chatBehaviorLinks_.push_back(MatchCortexBehaviorQuestion(behaviorFacts_, question));
    scrollChat_ = true;
}

void CortexTab::renderBehaviors(AppContext& ctx) {
    const float scale = theme::UiScale();
    char behaviorCount[64]{};
    std::snprintf(behaviorCount, sizeof(behaviorCount), "%zu findings", rep_.behaviors.size());
    ui::PanelHeader("Behaviours", behaviorCount);
    if (rep_.behaviors.empty()) {
        ui::EmptyState(DS_ICON_CODE, "No notable behaviours",
            "The available static evidence did not identify a notable behaviour. Explore the function briefs or ask about imports and strings.");
        return;
    }

    bool selectionChanged = false;
    const float availableH = ImGui::GetContentRegionAvail().y;
    const float tableH = std::max(ImGui::GetFrameHeight() * 2.0f,
        availableH * 0.44f);
    if (ui::BeginDataTable("cx_behtbl", 2,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable,
            ImVec2(0.0f, tableH))) {
        ImGui::TableSetupColumn("Finding", ImGuiTableColumnFlags_WidthStretch);
        ImGui::TableSetupColumn("Evidence", ImGuiTableColumnFlags_WidthFixed, 100.0f * scale);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(rep_.behaviors.size()));
        while (clipper.Step()) for (int i = clipper.DisplayStart; i < clipper.DisplayEnd; ++i) {
            const CortexBehavior& behavior = rep_.behaviors[i];
            ImGui::PushID(i);
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const ImVec2 titlePos = ImGui::GetCursorPos();
            if (ImGui::Selectable("##cx_behavior_row", behSel_ == i,
                                  ImGuiSelectableFlags_SpanAllColumns)) {
                selectionChanged = behSel_ != i;
                behSel_ = i;
            }
            if (ImGui::IsItemHovered() && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left) &&
                !behavior.addresses.empty())
                ctx.gotoAddress(ds::ImageVA{behavior.addresses.front()});
            ui::ItemTooltip(behavior.explanation.c_str());
            ImGui::SetCursorPos(titlePos);
            ImGui::TextUnformatted(behavior.title.c_str());
            ImGui::TableSetColumnIndex(1);
            ImGui::TextColored(theme::col::muted(), "%s", CortexEvidenceStrength(behavior));
            ui::ItemTooltip(CortexEvidenceBasis(behavior).c_str());
            ImGui::PopID();
        }
        ui::EndDataTable();
    }

    if (behSel_ < 0 || static_cast<size_t>(behSel_) >= rep_.behaviors.size()) return;
    if (selectionChanged) ImGui::SetNextWindowScroll(ImVec2(0.0f, 0.0f));
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::code());
    ImGui::BeginChild("cx_evidence", ImVec2(0.0f, 0.0f), ImGuiChildFlags_None);
    ImGui::PopStyleColor();
    const CortexBehavior& selected = rep_.behaviors[behSel_];
    ui::PanelHeader("Selected evidence");
    ImGui::TextWrapped("%s", selected.title.c_str());
    if (!selected.explanation.empty()) ImGui::TextWrapped("%s", selected.explanation.c_str());
    ImGui::TextWrapped("Evidence strength: %s. %s", CortexEvidenceStrength(selected),
                       CortexEvidenceBasis(selected).c_str());
    if (!selected.specifics.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::accent());
        ImGui::PushTextWrapPos(0.0f);
        for (const std::string& specific : selected.specifics) ImGui::BulletText("%s", specific.c_str());
        ImGui::PopTextWrapPos();
        ImGui::PopStyleColor();
    }
    if (!selected.evidence.empty()) {
        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::muted());
        ImGui::TextWrapped("%s", selected.evidence.c_str());
        ImGui::PopStyleColor();
    }
    if (ImGui::SmallButton("Copy evidence")) {
        std::string evidence = selected.title + "\n" + selected.explanation;
        for (const std::string& specific : selected.specifics) evidence += "\n- " + specific;
        evidence += "\n" + selected.evidence;
        for (const uint64_t address : selected.addresses) {
            char location[40];
            std::snprintf(location, sizeof(location), "\nFILE:0x%llX", static_cast<unsigned long long>(address));
            evidence += location;
        }
        ImGui::SetClipboardText(evidence.c_str());
        ui::Toast(ui::ToastKind::Info, "Cortex evidence copied.");
    }
    if (selected.addresses.empty()) {
        ImGui::TextDisabled("No representative FILE address was recorded.");
    } else {
        ImGui::TextDisabled("Representative FILE locations");
        for (size_t i = 0; i < selected.addresses.size(); ++i) {
            char label[32];
            std::snprintf(label, sizeof(label), "0x%llX",
                          static_cast<unsigned long long>(selected.addresses[i]));
            if (i) ui::SameLineIfFits(ImGui::CalcTextSize(label).x + ImGui::GetStyle().FramePadding.x * 2.0f);
            ImGui::PushID(static_cast<int>(i));
            if (ImGui::SmallButton(label)) ctx.gotoAddress(ds::ImageVA{selected.addresses[i]});
            ui::ItemTooltip("Open this static FILE location in Binary View.");
            ImGui::PopID();
        }
    }
    ImGui::EndChild();
}

void CortexTab::renderFunctions(AppContext& ctx) {
    const float scale = theme::UiScale();
    ui::PanelHeader("Function briefs", "Static interpretation");
    ImGui::SetNextItemWidth(std::min(165.0f * scale, ImGui::GetContentRegionAvail().x));
    int scope = allFunctions_ ? 1 : 0;
    if (ImGui::Combo("##cx_function_scope", &scope, "Notable functions\0All functions\0")) {
        allFunctions_ = scope == 1;
        functionRowsDirty_ = true;
    }
    const auto& functions = allFunctions_ ? rep_.functions : rep_.highlights;
    ui::SameLineIfFits(230.0f * scale);
    ImGui::SetNextItemWidth(-1.0f);
    if (ui::SearchBox("##cx_function_filter", "Filter name, address or summary...",
                      functionFilter_, sizeof(functionFilter_)))
        functionRowsDirty_ = true;
    ui::ItemTooltip("Search terms are combined. Use quotes for a phrase and -term to exclude a match. Escape clears the filter.");

    if (functionRowsDirty_) {
        const FunctionFilter filter(functionFilter_);
        functionRows_.clear();
        functionRows_.reserve(functions.size());
        for (size_t i = 0; i < functions.size(); ++i)
            if (filter.matches(functions[i].name, functions[i].brief, functions[i].address))
                functionRows_.push_back(i);
        functionRowsDirty_ = false;
    }
    ImGui::TextDisabled("%zu of %zu  |  Click to open FILE location",
                        functionRows_.size(), functions.size());
    if (functionRows_.empty()) {
        if (functions.empty()) {
            ui::EmptyState(DS_ICON_CODE, allFunctions_ ? "No function briefs" : "No notable functions",
                allFunctions_ ? "No function briefs were produced for this image."
                              : "Switch to All functions to inspect every available brief.");
        } else if (ui::EmptyState(DS_ICON_SEARCH, "No matching functions",
                       "Try a shorter name, a hexadecimal address or a different summary term.", "Clear filter")) {
            functionFilter_[0] = '\0';
            functionRowsDirty_ = true;
        }
        return;
    }

    if (ui::BeginDataTable("cx_hitbl", 2,
            ImGuiTableFlags_RowBg | ImGuiTableFlags_ScrollY | ImGuiTableFlags_Resizable)) {
        ImGui::TableSetupColumn("Function", ImGuiTableColumnFlags_WidthStretch, 0.44f);
        ImGui::TableSetupColumn("Static interpretation", ImGuiTableColumnFlags_WidthStretch, 0.56f);
        ImGui::TableSetupScrollFreeze(0, 1);
        ImGui::TableHeadersRow();
        ImGuiListClipper clipper;
        clipper.Begin(static_cast<int>(std::min(functionRows_.size(), static_cast<size_t>(INT_MAX))));
        while (clipper.Step()) for (int row = clipper.DisplayStart; row < clipper.DisplayEnd; ++row) {
            const CortexFuncBrief& function = functions[functionRows_[row]];
            ImGui::PushID(row);
            ImGui::TableNextRow();
            ImGui::TableSetColumnIndex(0);
            const ImVec2 namePos = ImGui::GetCursorPos();
            if (ImGui::Selectable("##cx_function_row", false, ImGuiSelectableFlags_SpanAllColumns))
                ctx.gotoAddress(ds::ImageVA{function.address}); // FILE VA zero is valid.
            if (ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
                ImGui::BeginTooltip();
                ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + 420.0f * scale);
                ImGui::Text("FILE:0x%llX", static_cast<unsigned long long>(function.address));
                ImGui::TextUnformatted(function.name.c_str());
                if (function.guessed) ImGui::TextColored(theme::col::warn(), "Inferred name");
                ImGui::TextWrapped("%s", function.brief.c_str());
                if (!function.basis.empty()) ImGui::TextWrapped("Evidence: %s", function.basis.c_str());
                if (!function.convention.empty()) ImGui::TextWrapped("Convention: %s", function.convention.c_str());
                ImGui::PopTextWrapPos();
                ImGui::EndTooltip();
            }
            if (ImGui::BeginPopupContextItem("cx_function_actions")) {
                if (ImGui::MenuItem("Open FILE location")) ctx.gotoAddress(ds::ImageVA{function.address});
                if (ImGui::MenuItem("Copy FILE address")) {
                    char address[40];
                    std::snprintf(address, sizeof(address), "FILE:0x%llX",
                                  static_cast<unsigned long long>(function.address));
                    ImGui::SetClipboardText(address);
                }
                if (ImGui::MenuItem("Copy function brief")) {
                    const std::string brief = function.name + "\n" + function.brief + "\n" + function.basis;
                    ImGui::SetClipboardText(brief.c_str());
                }
                ImGui::EndPopup();
            }
            ImGui::SetCursorPos(namePos);
            ImGui::PushStyleColor(ImGuiCol_Text,
                function.guessed ? theme::col::warn() : ImGui::GetStyleColorVec4(ImGuiCol_Text));
            ImGui::TextUnformatted(function.name.c_str());
            ImGui::PopStyleColor();
            ImGui::TableSetColumnIndex(1);
            ImGui::TextDisabled("%s", function.brief.c_str());
            ui::ItemTooltip(function.brief.c_str());
            ImGui::PopID();
        }
        ui::EndDataTable();
    }
}

void CortexTab::renderQuestions(AppContext& ctx) {
    const float scale = theme::UiScale();
    ui::PanelHeader("Ask Cortex", "Answers from this static report");
    const float composerH = ImGui::GetFrameHeightWithSpacing() * 2.0f;
    const float historyH = std::max(ImGui::GetTextLineHeightWithSpacing(),
        ImGui::GetContentRegionAvail().y - composerH);
    ImGui::PushStyleColor(ImGuiCol_ChildBg, theme::col::code());
    ImGui::BeginChild("cx_chatlog", ImVec2(0.0f, historyH), ImGuiChildFlags_None);
    ImGui::PopStyleColor();
    ImGui::PushTextWrapPos(0.0f);
    std::string followupQuestion;
    if (chat_.empty()) {
        ImGui::TextWrapped("Explore this report with a question or choose a topic below.");
        ImGui::TextDisabled("Answers use the current static findings.");
    }
    for (size_t i = 0; i < chat_.size(); ++i) {
        const auto& qa = chat_[i];
        ImGui::PushID(static_cast<int>(i));
        ImGui::TextColored(theme::col::accent(), "%s", qa.first.c_str());
        if (!qa.detail.context.empty()) ImGui::TextDisabled("%s", qa.detail.context.c_str());
        ImGui::TextWrapped("%s", qa.second.c_str());
        if (ImGui::BeginPopupContextItem("cx_answer_actions")) {
            if (ImGui::MenuItem("Copy answer")) ImGui::SetClipboardText(qa.second.c_str());
            if (ImGui::MenuItem("Copy question and answer")) {
                const std::string text = qa.first + "\n\n" + qa.second;
                ImGui::SetClipboardText(text.c_str());
            }
            ImGui::EndPopup();
        }
        if (i < chatBehaviorLinks_.size()) for (const size_t index : chatBehaviorLinks_[i]) {
            if (index >= behaviorFacts_.facts.size()) continue;
            const auto& fact = behaviorFacts_.facts[index];
            ImGui::PushID(static_cast<int>(index));
            char target[64];
            std::snprintf(target, sizeof(target), "Show FILE:0x%llX", static_cast<unsigned long long>(fact.instructionVA));
            if (ImGui::SmallButton(target)) ctx.gotoAddress(ImageVA{fact.instructionVA});
            ui::ItemTooltip(BehaviorSummary(fact).c_str());
            ImGui::PopID();
        }
        for (size_t j = 0; j < qa.detail.evidence.size(); ++j) {
            const auto& link = qa.detail.evidence[j];
            ImGui::PushID(static_cast<int>(j));
            char label[64];
            std::snprintf(label, sizeof(label), "FILE:0x%llX", static_cast<unsigned long long>(link.address));
            if (ImGui::SmallButton(label)) ctx.gotoAddress(ImageVA{link.address});
            ui::ItemTooltip(link.label.c_str());
            ui::SameLineIfFits(120.0f * scale);
            ImGui::TextWrapped("%s", link.label.c_str());
            ImGui::PopID();
        }
        if (!qa.detail.followups.empty()) {
            // Menu items in a popup stay usable at compact widths.
            if (ImGui::SmallButton("Next steps")) ImGui::OpenPopup("cx_next_steps");
            if (ImGui::BeginPopup("cx_next_steps")) {
                for (const auto& next : qa.detail.followups) if (ImGui::MenuItem(next.label.c_str())) {
                    switch (next.kind) {
                    case CortexFollowupKind::Question: followupQuestion = next.question; break;
                    case CortexFollowupKind::NetworkTrail: ctx.openCrackmeTriage(TriageWorkspaceView::NetworkTrail); break;
                    case CortexFollowupKind::Authorization: ctx.openCrackmeTriage(TriageWorkspaceView::Authorization); break;
                    case CortexFollowupKind::Strings: ctx.openCrackmeTriage(TriageWorkspaceView::Strings); break;
                    case CortexFollowupKind::Functions: ctx.openCrackmeTriage(TriageWorkspaceView::Functions); break;
                    }
                }
                ImGui::EndPopup();
            }
        }
        ImGui::Spacing();
        if (i + 1 < chat_.size()) ImGui::Separator();
        ImGui::PopID();
    }
    if (scrollChat_) { ImGui::SetScrollHereY(1.0f); scrollChat_ = false; }
    ImGui::PopTextWrapPos();
    ImGui::EndChild();
    if (!followupQuestion.empty()) ask(ctx, followupQuestion);

    const float actionsW = ImGui::CalcTextSize("Quick questions").x + ImGui::CalcTextSize("Clear history").x +
        ImGui::GetStyle().FramePadding.x * 4.0f + ImGui::GetStyle().ItemSpacing.x;
    const bool clearFits = ImGui::GetContentRegionAvail().x >= actionsW;
    if (ImGui::Button("Quick questions")) ImGui::OpenPopup("cx_topics");
    if (ImGui::BeginPopup("cx_topics")) {
        const bool validContext = SameDocumentResultImage(ctx.cortexContextOwner, currentCortexIdentity(ctx)) &&
            ctx.cortexContextDecoder == ctx.staticDecoderConfig();
        ImGui::TextDisabled("Question context");
        if (ImGui::MenuItem("Binary", nullptr, questionScope_ == CortexScope::Binary)) questionScope_ = CortexScope::Binary;
        if (ImGui::MenuItem("Selected function", nullptr, questionScope_ == CortexScope::Function,
                            validContext && ctx.cortexContext.hasFunction)) questionScope_ = CortexScope::Function;
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Select a FILE function in Binary View and use Ask Cortex to capture its context.");
        if (ImGui::MenuItem("Selected instruction", nullptr, questionScope_ == CortexScope::Instruction,
                            validContext && ctx.cortexContext.hasAddress && !ctx.cortexContext.instructionExplanation.empty()))
            questionScope_ = CortexScope::Instruction;
        if (ImGui::IsItemHovered(ImGuiHoveredFlags_AllowWhenDisabled))
            ImGui::SetTooltip("Use Ask Cortex in the selected FILE instruction inspector to capture its explanation.");
        ImGui::Separator();
        struct Topic { const char* label; const char* question; };
        static constexpr Topic topics[] = {
            {"Overview", "what does it do?"},
            {"Startup prerequisites", "what are the startup prerequisites?"},
            {"Repack & provenance", "how do I repack and continue testing?"},
            {"Cryptography", "does it use crypto?"},
            {"Network APIs", "what network apis does it use?"},
            {"Authorization", "where is access accepted or denied?"},
            {"Persistent access", "how is valid user access remembered for the next launch?"},
            {"Packing", "is it packed?"},
            {"Notable strings", "show notable strings"},
            {"Named field changes", "show field changes"},
            {"Entry point", "where is the entry point?"},
        };
        for (const Topic& topic : topics)
            if (ImGui::MenuItem(topic.label)) { questionScope_ = CortexScope::Binary; ask(ctx, topic.question); }
        if (!chat_.empty() && !clearFits) {
            ImGui::Separator();
            if (ImGui::MenuItem("Clear history")) { chat_.clear(); chatBehaviorLinks_.clear(); scrollChat_ = false; }
        }
        ImGui::EndPopup();
    }
    if (!chat_.empty() && clearFits) {
        ImGui::SameLine();
        if (ImGui::Button("Clear history")) { chat_.clear(); chatBehaviorLinks_.clear(); scrollChat_ = false; }
        ui::ItemTooltip("Clear this report's question history. Cortex retains the most recent 64 questions.");
    }
    const float askW = std::max(56.0f * scale,
        ImGui::CalcTextSize("Ask").x + ImGui::GetStyle().FramePadding.x * 2.0f);
    ImGui::SetNextItemWidth(std::max(1.0f,
        ImGui::GetContentRegionAvail().x - askW - ImGui::GetStyle().ItemSpacing.x));
    if (focusQuestion_) { ImGui::SetKeyboardFocusHere(); focusQuestion_ = false; }
    const char* hint = questionScope_ == CortexScope::Instruction ? "Ask about this instruction..."
        : questionScope_ == CortexScope::Function ? "Ask about this function..." : "Ask about this binary...";
    const bool enter = ImGui::InputTextWithHint("##cx_ask", hint,
        input_, sizeof(input_), ImGuiInputTextFlags_EnterReturnsTrue);
    ImGui::SameLine();
    const bool hasQuestion = std::string_view(input_).find_first_not_of(" \t\r\n") != std::string_view::npos;
    ImGui::BeginDisabled(!hasQuestion);
    const bool send = ui::AccentButton("Ask", theme::col::accent());
    ImGui::EndDisabled();
    if ((enter || send) && hasQuestion) {
        ask(ctx, input_);
        input_[0] = '\0';
        focusQuestion_ = true;
        ctx.wantContinuousRedraw = true;
    }
}

void CortexTab::render(AppContext& ctx) {
    const float scale = theme::UiScale();
    ui::PanelHeader("Cortex", "Static findings and questions");
    const DocumentResultIdentity currentIdentity = currentCortexIdentity(ctx);
    const bool contextValid = SameDocumentResultImage(ctx.cortexContextOwner, currentIdentity) &&
        ctx.cortexContextDecoder == ctx.staticDecoderConfig();
    if (!contextValid) {
        ctx.cortexContext = {};
        ctx.cortexContextOwner = {};
        ctx.pendingCortexQuestion.clear();
        ctx.requestedCortexQuestion = false;
        questionScope_ = CortexScope::Binary;
    }
    if (observedIdentity_ != currentIdentity) {
        // Cortex is an app-wide tab today, so explicitly retire every cached
        // per-document view when the active image changes. The worker owns its
        // snapshot and pumpAnalysis() below will cancel/discard it by key.
        caps_.clear();
        algos_.clear();
        funcs_.clear();
        strings_.clear();
        funcInfo_.clear();
        xref_.clear();
        crackmeTriage_ = {};
        behaviorFacts_ = {};
        startupRequirements_ = {};
        provenanceSummary_.clear();
        rep_ = {};
        analyzed_ = false;
        analyzedIdentity_ = {};
        behSel_ = -1;
        chat_.clear();
        chatBehaviorLinks_.clear();
        input_[0] = '\0';
        functionFilter_[0] = '\0';
        functionRows_.clear();
        functionRowsDirty_ = true;
        scrollChat_ = false;
        focusQuestion_ = false;
        async_->notice.clear();
        async_->error.clear();
        observedIdentity_ = currentIdentity;
    }
    pumpAnalysis(ctx);
    if (!ctx.staticBinary().loaded()) {
        if (ui::EmptyState(DS_ICON_CODE, "No binary loaded",
                           "Open a binary and Cortex will read it: what it does, its behaviours, and a per-function brief you can chat with.",
                           "Open Binary..."))
            ctx.openBinaryDialog();
        return;
    }
    // The report is keyed to the binary's content — invalidate it if the binary changed.
    if (analyzed_ &&
        (!SameDocumentResultImage(analyzedIdentity_, currentIdentity) ||
         analyzedKnowledge_ != projectKnowledgeSignature(ctx.staticProject()) ||
         analyzedEngine_ != ctx.staticEngine() ||
         analyzedArch_ != ctx.staticArch() || analyzedDecoder_ != ctx.staticDecoderConfig()))
        analyzed_ = false;

    if (ctx.requestedCortexQuestion && contextValid) {
        questionScope_ = ctx.cortexContext.scope;
        compactPane_ = 2;
        if (analyzed_) {
            ask(ctx, ctx.pendingCortexQuestion);
            ctx.pendingCortexQuestion.clear();
            ctx.requestedCortexQuestion = false;
        } else if (!analysisRunning() &&
                   async_->error.empty()) {
            analyze(ctx);
        }
    }

    bool busy = analysisRunning();
    if (busy) {
        if (ui::ToolbarIconButton(DS_ICON_STOP, "Cancel", "Cancel Cortex analysis")) {
            cancelAnalysis();
            ctx.requestedCortexQuestion = false;
            ctx.pendingCortexQuestion.clear();
        }
    } else if (ui::AccentButton(
                   analyzed_ ? "Re-analyze###tbib_Re-analyze" : "Analyze###tbib_Analyze", theme::col::accent(),
                   "Read the binary on a background worker and reason over it")) {
        analyze(ctx);
        busy = analysisRunning();
    }
    if (analyzed_) {
        ui::SameLineIfFits(100.0f * scale);
        if (ui::ToolbarIconButton(DS_ICON_SAVE, "Export", "Save this Cortex report as Markdown / HTML")) {
            std::string md = RenderCortexMarkdown(rep_);
            std::string html = RenderCortexHtml(rep_);
            std::string msg;
            if (ctx.exportAnalysisFile("cortex-report", md, html, msg))
                ui::Toast(ui::ToastKind::Info, msg);
            else if (!msg.empty())
                ui::Toast(ui::ToastKind::Warn, msg);
        }
    }
    ui::SameLineIfFits(100.0f * scale);
    ui::StatePill(busy ? "RUNNING" : analyzed_ ? "COMPLETE" : "IDLE",
                  busy ? theme::col::accent() : analyzed_ ? theme::col::good() : theme::col::muted());
    ui::SameLineIfFits(240.0f * scale);
    if (busy) {
        const auto phase = static_cast<AsyncState::Phase>(
            async_->phase.load(std::memory_order_acquire));
        const char* phaseText = "working";
        switch (phase) {
            case AsyncState::Phase::Loading:      phaseText = "preparing current image"; break;
            case AsyncState::Phase::Strings:      phaseText = "scanning strings"; break;
            case AsyncState::Phase::Functions:    phaseText = "discovering functions"; break;
            case AsyncState::Phase::Xrefs:        phaseText = "building xrefs"; break;
            case AsyncState::Phase::Capabilities: phaseText = "detecting capabilities"; break;
            case AsyncState::Phase::Algorithms:   phaseText = "matching algorithms"; break;
            case AsyncState::Phase::Annotations:  phaseText = "annotating functions"; break;
            case AsyncState::Phase::Triage:       phaseText = "ranking static endpoint trails"; break;
            case AsyncState::Phase::Report:       phaseText = "building report"; break;
            case AsyncState::Phase::Idle:         break;
        }
        ImGui::TextDisabled("%s", phaseText);
    } else if (analyzed_) ImGui::TextDisabled("%d behaviour%s · %zu functions",
                                       (int)rep_.behaviors.size(), rep_.behaviors.size() == 1 ? "" : "s",
                                       rep_.functions.size());
    ImGui::Separator();

    if (busy) {
        const uint32_t current = async_->progress.load(std::memory_order_relaxed);
        const uint32_t total = async_->total.load(std::memory_order_relaxed);
        if (total) {
            const float fraction = std::min(1.0f, (float)current / (float)total);
            ImGui::ProgressBar(fraction, ImVec2(-1.0f, 0.0f));
        } else {
            ImGui::TextDisabled("Working...");
        }
        ImGui::PushStyleColor(ImGuiCol_Text, theme::col::muted());
        ImGui::TextWrapped("Cortex is analyzing the current binary. You can keep working in the other tabs.");
        ImGui::PopStyleColor();
        return;
    }
    if (!async_->error.empty()) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextColored(theme::col::bad(), "%s", async_->error.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Separator();
    } else if (!async_->notice.empty() && !analyzed_) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextDisabled("%s", async_->notice.c_str());
        ImGui::PopTextWrapPos();
        ImGui::Separator();
    }

    if (!analyzed_) {
        if (ui::EmptyState(DS_ICON_CODE, "Ready to analyze",
                           "Cortex aggregates capabilities, crypto/algorithm matches, and heuristic function names into a plain-English read of this binary.",
                           "Analyze"))
            analyze(ctx);
        return;
    }

    // The overview can be folded to give the work area back to the analyst.
    if (ImGui::CollapsingHeader("Overview", ImGuiTreeNodeFlags_DefaultOpen)) {
        ImGui::PushTextWrapPos(0.0f);
        ImGui::TextColored(theme::col::accent(), "%s", rep_.headline.c_str());
        ImGui::TextWrapped("%s", rep_.verdict.c_str());
        if (!rep_.coverage.empty()) ImGui::TextWrapped("Analysis coverage: %s", rep_.coverage.c_str());
        if (!rep_.facts.empty()) {
            std::string facts;
            for (const std::string& fact : rep_.facts) {
                if (!facts.empty()) facts += "   |   ";
                facts += fact;
            }
            ImGui::TextColored(theme::col::muted(), "%s", facts.c_str());
        }
        ImGui::PopTextWrapPos();
    }

    const ImVec2 avail = ImGui::GetContentRegionAvail();
    // A compact window gets one usable pane at a time. Keep the user's wide
    // split ratios untouched so returning to a larger window restores the layout.
    if (avail.x < 880.0f * scale || avail.y < 370.0f * scale) {
        const char* panes[] = {"Behaviours", "Functions", "Ask Cortex"};
        compactPane_ = ui::TabStrip("cx_compact_tabs", panes, 3, compactPane_);
        ImGui::BeginChild("cx_compact_content", ImVec2(0.0f, 0.0f), ImGuiChildFlags_None);
        switch (compactPane_) {
            case 0: renderBehaviors(ctx); break;
            case 1: renderFunctions(ctx); break;
            case 2: renderQuestions(ctx); break;
        }
        ImGui::EndChild();
        return;
    }

    const ImVec2 layoutStart = ImGui::GetCursorPos();
    const float split = 6.0f * scale;
    const float contentH = std::max(1.0f, avail.y - split);
    const float minUpper = 210.0f * scale;
    const float minChat = 150.0f * scale;
    const float minChatRatio = minChat / contentH;
    const float maxChatRatio = 1.0f - minUpper / contentH;
    const float appliedChatRatio = std::clamp(chatPaneRatio_, minChatRatio, maxChatRatio);
    const float upperH = contentH * (1.0f - appliedChatRatio);
    const float chatH = contentH - upperH;

    const float contentW = std::max(1.0f, avail.x - split);
    const float minColumnRatio = (330.0f * scale) / contentW;
    const float maxColumnRatio = 1.0f - minColumnRatio;
    const float appliedBehaviorRatio = std::clamp(behaviorPaneRatio_, minColumnRatio, maxColumnRatio);
    const float behaviorW = contentW * appliedBehaviorRatio;

    ImGui::SetCursorPos(layoutStart);
    ImGui::BeginChild("cx_beh", ImVec2(behaviorW, upperH), ImGuiChildFlags_Borders);
    renderBehaviors(ctx);
    ImGui::EndChild();

    float draggedBehaviorRatio = appliedBehaviorRatio;
    drawVerticalSplitter("##cx_report_split",
                         ImVec2(layoutStart.x + behaviorW, layoutStart.y),
                         upperH, split, contentW, draggedBehaviorRatio,
                         minColumnRatio, maxColumnRatio);
    if (ImGui::IsItemActive()) behaviorPaneRatio_ = draggedBehaviorRatio;

    ImGui::SetCursorPos(ImVec2(layoutStart.x + behaviorW + split, layoutStart.y));
    ImGui::BeginChild("cx_hi", ImVec2(contentW - behaviorW, upperH), ImGuiChildFlags_Borders);
    renderFunctions(ctx);
    ImGui::EndChild();

    float draggedChatRatio = appliedChatRatio;
    drawHorizontalSplitter("##cx_chat_split",
                           ImVec2(layoutStart.x, layoutStart.y + upperH),
                           avail.x, split, contentH, draggedChatRatio,
                           minChatRatio, maxChatRatio);
    if (ImGui::IsItemActive()) chatPaneRatio_ = draggedChatRatio;

    ImGui::SetCursorPos(ImVec2(layoutStart.x, layoutStart.y + upperH + split));
    ImGui::BeginChild("cx_chat", ImVec2(avail.x, chatH), ImGuiChildFlags_Borders);
    renderQuestions(ctx);
    ImGui::EndChild();
}

} // namespace ds
