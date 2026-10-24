#include "TriageFunctionEvidence.h"
#include "BinaryFile.h"
#include "JumpTableResolver.h"
#include <algorithm>
#include <numeric>

namespace ds::detail {
std::shared_ptr<const TriageFunctionEvidence> BuildTriageFunctionEvidence(
    const TriageSourceOwner& source, std::shared_ptr<const TriageImageEvidence> image,
    IDisassembler& decoder, const std::function<bool()>& superseded) {
    if(!image) throw std::invalid_argument("triage image facts are missing");
    RequireTriageSource(image->source,source);
    TriageFactPoll poll(superseded); poll.checkpoint();
    const auto& passInputs=source->inputs();
    if(decoder.engine()!=EffectiveDisasmEngine(passInputs.decoder.engine,passInputs.decoder.arch))
        throw std::invalid_argument("triage decoder engine does not match captured configuration");
    auto facts=std::make_shared<TriageFunctionEvidence>(); facts->source=source; facts->image=std::move(image);
    if(!facts->image->eligible) return facts;
    const auto& funcs=passInputs.functions->functions;
    const auto& candidateAddresses=facts->image->candidateAddresses;
    const auto& namesByVA=facts->image->namesByVA;
    const auto& stringsByVA=facts->image->stringsByVA;
    const auto& internalFunctionEntries=facts->image->internalFunctionEntries;
    auto* dis=&decoder;
    AnnotateOptions options;
    options.x64 = passInputs.decoder.arch == Arch::X64;
    options.nameFor = [&namesByVA](uint64_t va) {
        const auto found = namesByVA.find(va);
        return found == namesByVA.end() ? std::string() : found->second;
    };
    options.stringFor = [&stringsByVA](uint64_t va) {
        const auto found = stringsByVA.find(va);
        return found == stringsByVA.end() ? std::string() : found->second;
    };
    options.looksLikeVtable = [](uint64_t) { return false; };
    options.isInternalFunction = [&internalFunctionEntries](uint64_t va) {
        return internalFunctionEntries.count(va) != 0;
    };
    options.internalFunctionMembershipComplete =
        facts->image->functionOwnershipComplete;
    const JumpTableResolver jumpTables =
        [binary = passInputs.bin, decoder = passInputs.decoder, decoderInstance = dis](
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
    const NoreturnCallResolver noreturnCalls =
        passInputs.noreturn;


    facts->functions.reserve(candidateAddresses.size());
    for (const FuncResult& function : funcs) {
        poll.tick();
        if (!candidateAddresses.count(function.address)) continue;
        std::vector<FunctionChunk> owned = function.chunks;
        if (owned.empty() && function.size)
            owned.push_back({ function.address, function.size });
        std::vector<CFGCodeChunk> chunks;
        chunks.reserve(owned.size());
        for (const FunctionChunk& chunk : owned) {
            poll.tick();
            size_t available = 0;
            const uint8_t* data = passInputs.bin->ptrFromVA(chunk.address, available);
            if (data && chunk.size)
                chunks.push_back({ data, (std::min<size_t>)(available, chunk.size),
                                   chunk.address });
        }
        if (chunks.empty()) continue;
        options.chunks = function.chunks;
        options.ownershipTruncated = function.ownershipTruncated;
        options.seedKind = function.seedKind;
        options.boundaryConfidence = function.boundaryConfidence;
        poll.checkpoint();
        ControlFlowGraph graph = BuildCFG(
            chunks, *dis, 2000, jumpTables, noreturnCalls,
            [binary = passInputs.bin](const Instruction& instruction, uint64_t& target) {
                return binary->resolveInstructionTarget(instruction, target);
            });
        poll.checkpoint();
        FuncAnnotations annotations = AnnotateFunction(graph, options);
        poll.checkpoint();

        TriageFunctionFacts row;
        row.sourceIndex=static_cast<size_t>(&function-funcs.data());
        row.address=function.address; row.name=function.name;
        row.graph=std::move(graph); row.annotations=std::move(annotations);
        row.orderedCalls.resize(row.annotations.apiCalls.size());
        std::iota(row.orderedCalls.begin(),row.orderedCalls.end(),size_t{0});
        std::sort(row.orderedCalls.begin(),row.orderedCalls.end(),[&](size_t left,size_t right) {
            const auto& a=row.annotations.apiCalls[left]; const auto& b=row.annotations.apiCalls[right];
            if(a.callVAValid!=b.callVAValid) return a.callVAValid>b.callVAValid;
            return a.callVA<b.callVA;
        });
        facts->functions.push_back(std::move(row));
    }
    poll.checkpoint();
    return facts;
}
const TriageFunctionFacts& TriageFunctionEvidence::get(const TriageSourceOwner& expected,
    const TriageFunctionId& id) const {
    RequireTriageSource(source,expected);
    if(id.owner.get()!=this || id.index>=functions.size())
        throw std::invalid_argument("triage function ID belongs to another fact owner");
    return functions[id.index];
}
const ApiCallObservation& TriageFunctionEvidence::get(const TriageSourceOwner& expected,
    const TriageCallId& id) const {
    const auto& function=get(expected,id.function);
    if(id.index>=function.annotations.apiCalls.size())
        throw std::invalid_argument("triage call ID is out of range");
    return function.annotations.apiCalls[id.index];
}
} // namespace ds::detail
