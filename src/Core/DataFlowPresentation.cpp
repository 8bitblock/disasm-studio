#include "DataFlowPresentation.h"
#include "DecompilePresentation.h"
#include <algorithm>
#include <bit>
#include <cstdio>
#include <functional>
#include <numeric>

namespace ds {
namespace {
struct Budget {
    const DataFlowTypedControl &control;
    size_t work = 0, bytes = 0;
    void tick(size_t n = 1) {
        if (control.cancelled && control.cancelled())
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::Cancelled};
        if (n > control.limits.work - work)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        work += n;
    }
    void retainProduct(size_t n, size_t width) {
        if (n && width > SIZE_MAX / n)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        retain(n * width);
    }
    void retain(size_t n) {
        if (n > control.limits.retainedBytes - bytes)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        bytes += n;
    }
};
[[noreturn]] void invalid() {
    throw detail::DataFlowTypedRefusal{DecompileOutputStatus::InvalidBinding};
}
void reserveOptions(const DataFlowPresentationOptions &options, Budget &budget) {
    budget.tick();
    budget.retainProduct(options.name.size() + 1, 3);
    budget.tick(options.name.size());
    if (!options.prototype)
        return;
    const auto &prototype = *options.prototype;
    if (prototype.parameters.size() > UINT16_MAX)
        throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
    budget.retainProduct(prototype.parameters.size(),
                         sizeof(std::string) + sizeof(DecompilePresentationParameter) * 2);
    for (const auto *text : {&prototype.returnType, &prototype.callingConvention,
                             &prototype.declaratorName, &prototype.trailingQualifiers}) {
        budget.retainProduct(text->size() + 1, 4);
        budget.tick(text->size() + 1);
    }
    for (const auto &text : prototype.parameters) {
        budget.retainProduct(text.size() + 1, 8);
        budget.tick(text.size() + 1);
    }
}
// Iterative set intersection has an explicit word/work budget and a virtual
// multi-root entry. Graph order never supplies an executable edge.
std::vector<size_t> dominators(const std::vector<std::vector<size_t>> &successors, size_t entry,
                               Budget &budget) {
    const size_t n = successors.size(), words = (n + 63) / 64;
    if (n && words > budget.control.limits.retainedBytes / (n * sizeof(uint64_t)))
        throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
    budget.retain(n * words * sizeof(uint64_t) +
                  n * (sizeof(std::vector<size_t>) + sizeof(size_t) * 3 + 1));
    std::vector<std::vector<size_t>> predecessors(n);
    for (size_t i = 0; i < n; ++i)
        for (auto next : successors[i]) {
            budget.tick();
            if (next >= n)
                invalid();
            predecessors[next].push_back(i);
            budget.retain(sizeof(size_t) * 2);
        }
    std::vector<bool> reached(n);
    std::vector<size_t> pending{entry};
    reached[entry] = true;
    while (!pending.empty()) {
        budget.tick();
        auto at = pending.back();
        pending.pop_back();
        for (auto next : successors[at]) {
            budget.tick();
            if (!reached[next]) {
                reached[next] = true;
                pending.push_back(next);
            }
        }
    }
    std::vector<std::vector<uint64_t>> sets(n, std::vector<uint64_t>(words));
    for (size_t i = 0; i < n; ++i)
        if (reached[i]) {
            budget.tick(words);
            std::fill(sets[i].begin(), sets[i].end(), UINT64_MAX);
        }
    std::fill(sets[entry].begin(), sets[entry].end(), 0);
    sets[entry][entry / 64] |= uint64_t{1} << (entry % 64);
    bool changed = true;
    std::vector<uint64_t> joined(words);
    budget.retain(words * sizeof(uint64_t));
    while (changed) {
        changed = false;
        for (size_t i = 0; i < n; ++i)
            if (reached[i] && i != entry) {
                budget.tick(words);
                std::fill(joined.begin(), joined.end(), UINT64_MAX);
                for (auto previous : predecessors[i])
                    if (reached[previous])
                        for (size_t w = 0; w < words; ++w) {
                            budget.tick();
                            joined[w] &= sets[previous][w];
                        }
                joined[i / 64] |= uint64_t{1} << (i % 64);
                if (joined != sets[i]) {
                    sets[i] = joined;
                    changed = true;
                }
            }
    }
    std::vector<size_t> result(n, SIZE_MAX);
    result[entry] = entry;
    for (size_t i = 0; i < n; ++i)
        if (reached[i] && i != entry) {
            size_t best = SIZE_MAX, bestDepth = 0;
            for (size_t candidate = 0; candidate < n; ++candidate) {
                budget.tick();
                if (candidate == i ||
                    !(sets[i][candidate / 64] & (uint64_t{1} << (candidate % 64))))
                    continue;
                size_t depth = 0;
                for (size_t w = 0; w < words; ++w) {
                    budget.tick();
                    depth += std::popcount(sets[candidate][w]);
                }
                if (best == SIZE_MAX || depth > bestDepth) {
                    best = candidate;
                    bestDepth = depth;
                }
            }
            result[i] = best;
        }
    return result;
}
class Builder {
    Budget &budget;
    DataFlowGeneralPresentation result;
    const DataFlowControlModel &control;
    std::vector<std::vector<size_t>> successors, predecessors;
    std::vector<bool> emitted;
    std::vector<size_t> loopAt;
    std::vector<size_t> activeLoops;
    DataFlowDisplayNodeId node(DataFlowDisplayNode value) {
        budget.tick();
        budget.retain(sizeof(value) * 2 + 32);
        budget.retainProduct(value.body.capacity() + value.alternate.capacity(),
                             sizeof(DataFlowDisplayNodeId));
        budget.retainProduct(value.arms.capacity(), sizeof(DataFlowDisplayNode::Arm));
        for (const auto &arm : value.arms) {
            budget.tick();
            budget.retainProduct(arm.body.capacity(), sizeof(DataFlowDisplayNodeId));
        }
        if (result.nodes.size() == UINT32_MAX)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        result.nodes.push_back(std::move(value));
        return static_cast<DataFlowDisplayNodeId>(result.nodes.size());
    }
    bool dominates(size_t header, size_t block) {
        for (size_t steps = 0; steps < control.blocks.size(); ++steps) {
            budget.tick();
            if (block == header)
                return true;
            if (block >= result.immediateDominator.size())
                return false;
            auto next = result.immediateDominator[block];
            if (next == block)
                return false;
            block = next;
        }
        return false;
    }
    bool loopMember(size_t loop, size_t block) {
        const auto &blocks = result.loops[loop].blocks;
        budget.tick(blocks.size());
        return std::find(blocks.begin(), blocks.end(), block) != blocks.end();
    }
    bool activeBoundary(size_t block) {
        for (auto loop : activeLoops) {
            budget.tick();
            if (block == result.loops[loop].header || block == result.loops[loop].follow ||
                !loopMember(loop, block))
                return true;
        }
        return false;
    }
    std::vector<DataFlowDisplayNodeId> edge(size_t block, size_t edgeIndex, size_t stop,
                                            size_t depth) {
        budget.tick();
        if (edgeIndex >= control.blocks[block].edges.size())
            invalid();
        DataFlowDisplayNode transfer;
        transfer.kind = DataFlowDisplayNode::Kind::Transfer;
        transfer.block = block;
        transfer.edge = edgeIndex;
        std::vector<DataFlowDisplayNodeId> sequence{node(std::move(transfer))};
        const auto target = control.blocks[block].edges[edgeIndex].block;
        if (target != SIZE_MAX && target != stop && !emitted[target] && !activeBoundary(target)) {
            auto next = region(target, stop, depth + 1, false);
            sequence.insert(sequence.end(), next.begin(), next.end());
        }
        return sequence;
    }
    std::vector<DataFlowDisplayNodeId> region(size_t block, size_t stop, size_t depth,
                                              bool insideHeader) {
        budget.tick();
        if (depth > 64)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        std::vector<DataFlowDisplayNodeId> sequence;
        if (block == SIZE_MAX || block == stop || emitted[block])
            return sequence;
        if (loopAt[block] != SIZE_MAX && !insideHeader) {
            const auto loop = loopAt[block];
            DataFlowDisplayNode value;
            value.kind = DataFlowDisplayNode::Kind::Loop;
            value.block = block;
            value.header = block;
            value.follow = result.loops[loop].follow;
            activeLoops.push_back(loop);
            value.body = region(block, value.follow, depth + 1, true);
            activeLoops.pop_back();
            sequence.push_back(node(std::move(value)));
            const auto follow = result.loops[loop].follow;
            if (follow != SIZE_MAX && follow != stop && !emitted[follow] &&
                !activeBoundary(follow)) {
                auto next = region(follow, stop, depth + 1, false);
                sequence.insert(sequence.end(), next.begin(), next.end());
            }
            return sequence;
        }
        emitted[block] = true;
        DataFlowDisplayNode body;
        body.kind = DataFlowDisplayNode::Kind::Block;
        body.block = block;
        sequence.push_back(node(std::move(body)));
        const auto &source = control.blocks[block];
        DataFlowDisplayNode terminal;
        terminal.block = block;
        if (source.kind == DataFlowControlKind::Return) {
            terminal.kind = DataFlowDisplayNode::Kind::Return;
            sequence.push_back(node(std::move(terminal)));
        } else if (source.kind == DataFlowControlKind::NoReturnCall) {
            terminal.kind = DataFlowDisplayNode::Kind::NoReturn;
            sequence.push_back(node(std::move(terminal)));
        } else if (source.kind == DataFlowControlKind::Conditional && source.edges.size() == 2) {
            terminal.kind = DataFlowDisplayNode::Kind::Conditional;
            terminal.join = result.immediatePostDominator[block];
            if (terminal.join == block)
                terminal.join = SIZE_MAX;
            if (terminal.join != SIZE_MAX && activeBoundary(terminal.join))
                terminal.join = stop;
            size_t taken = SIZE_MAX, fall = SIZE_MAX;
            for (size_t i = 0; i < source.edges.size(); ++i) {
                if (source.edges[i].kind == DataFlowEdgeKind::Taken)
                    taken = i;
                if (source.edges[i].kind == DataFlowEdgeKind::Fallthrough)
                    fall = i;
            }
            if (taken == SIZE_MAX || fall == SIZE_MAX)
                invalid();
            terminal.body = edge(block, taken, terminal.join, depth);
            terminal.alternate = edge(block, fall, terminal.join, depth);
            const auto join = terminal.join;
            sequence.push_back(node(std::move(terminal)));
            if (join != SIZE_MAX && join != stop && !emitted[join] && !activeBoundary(join)) {
                auto next = region(join, stop, depth + 1, false);
                sequence.insert(sequence.end(), next.begin(), next.end());
            }
        } else if (source.kind == DataFlowControlKind::Switch) {
            terminal.kind = DataFlowDisplayNode::Kind::Switch;
            terminal.join = result.immediatePostDominator[block];
            if (terminal.join == block)
                terminal.join = SIZE_MAX;
            for (size_t i = 0; i < source.edges.size(); ++i) {
                DataFlowDisplayNode::Arm arm;
                arm.edge = i;
                arm.body = edge(block, i, terminal.join, depth);
                terminal.arms.push_back(std::move(arm));
            }
            const auto join = terminal.join;
            sequence.push_back(node(std::move(terminal)));
            if (join != SIZE_MAX && join != stop && !emitted[join] && !activeBoundary(join)) {
                auto next = region(join, stop, depth + 1, false);
                sequence.insert(sequence.end(), next.begin(), next.end());
            }
        } else if (source.edges.size() == 1) {
            auto next = edge(block, 0, stop, depth);
            sequence.insert(sequence.end(), next.begin(), next.end());
        } else {
            terminal.kind = DataFlowDisplayNode::Kind::Unknown;
            for (size_t i = 0; i < source.edges.size(); ++i)
                terminal.body.push_back(node({DataFlowDisplayNode::Kind::Transfer, block, i}));
            sequence.push_back(node(std::move(terminal)));
        }
        return sequence;
    }

  public:
    Builder(std::shared_ptr<const DataFlowControlModel> input, Budget &b,
            DataFlowPresentationOptions options = {})
        : budget(b), control(*input) {
        result.control = std::move(input);
        result.options = options;
    }
    DataFlowGeneralPresentation run() {
        const size_t n = control.blocks.size();
        // Graph scratch, region vector copies (recursion is capped at 64),
        // loop membership sets and container growth are reserved conservatively
        // before the first allocation. Refusal never publishes a partial tree.
        size_t edgeCount = 0;
        for (const auto &block : control.blocks) {
            budget.tick();
            if (block.edges.size() > SIZE_MAX - edgeCount)
                throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
            edgeCount += block.edges.size();
        }
        budget.retainProduct(n, sizeof(size_t) * 32 + sizeof(DataFlowDisplayNodeId) * 64 * 8 +
                                    sizeof(std::vector<size_t>) * 8);
        budget.retainProduct(edgeCount,
                             sizeof(size_t) * 16 + sizeof(DataFlowDisplayNodeId) * 64 * 4);
        successors.resize(n + 1);
        predecessors.resize(n);
        emitted.resize(n);
        loopAt.assign(n, SIZE_MAX);
        budget.retain(n * (sizeof(DataFlowDisplayNode) * 4 + sizeof(size_t) * 8 +
                           sizeof(std::vector<size_t>) * 3));
        for (size_t block = 0; block < n; ++block) {
            budget.tick();
            if (control.blocks[block].root)
                successors[n].push_back(block);
            for (const auto &edge : control.blocks[block].edges) {
                budget.tick();
                if (edge.block == SIZE_MAX)
                    continue;
                if (std::find(successors[block].begin(), successors[block].end(), edge.block) ==
                    successors[block].end()) {
                    successors[block].push_back(edge.block);
                    predecessors[edge.block].push_back(block);
                }
            }
        }
        result.immediateDominator = dominators(successors, n, budget);
        result.immediateDominator.resize(n);
        std::vector<std::vector<size_t>> reverse(n + 1);
        for (size_t block = 0; block < n; ++block) {
            bool exit = successors[block].empty();
            for (const auto &edge : control.blocks[block].edges)
                exit |= edge.block == SIZE_MAX;
            if (exit)
                reverse[n].push_back(block);
            for (auto next : successors[block])
                reverse[next].push_back(block);
        }
        result.immediatePostDominator = dominators(reverse, n, budget);
        result.immediatePostDominator.resize(n);
        for (auto &post : result.immediatePostDominator)
            if (post == n)
                post = SIZE_MAX;
        for (size_t from = 0; from < n; ++from)
            for (auto header : successors[from])
                if (dominates(header, from)) {
                    budget.tick();
                    if (loopAt[header] == SIZE_MAX) {
                        loopAt[header] = result.loops.size();
                        result.loops.push_back({header});
                    }
                    auto &loop = result.loops[loopAt[header]];
                    budget.retainProduct(n, sizeof(size_t) * 4 + 2);
                    std::vector<bool> member(n);
                    member[header] = member[from] = true;
                    std::vector<size_t> work{from};
                    while (!work.empty()) {
                        auto at = work.back();
                        work.pop_back();
                        budget.tick();
                        if (at == header)
                            continue;
                        for (auto previous : predecessors[at]) {
                            budget.tick();
                            if (!member[previous]) {
                                member[previous] = true;
                                work.push_back(previous);
                            }
                        }
                    }
                    for (size_t i = 0; i < n; ++i) {
                        budget.tick();
                        if (member[i] && std::find(loop.blocks.begin(), loop.blocks.end(), i) ==
                                             loop.blocks.end())
                            loop.blocks.push_back(i);
                    }
                }
        for (auto &loop : result.loops) {
            std::sort(loop.blocks.begin(), loop.blocks.end());
            size_t follow = SIZE_MAX;
            bool multiple = false;
            for (auto block : loop.blocks)
                for (auto next : successors[block]) {
                    budget.tick();
                    if (!std::binary_search(loop.blocks.begin(), loop.blocks.end(), next)) {
                        if (follow != SIZE_MAX && follow != next)
                            multiple = true;
                        follow = next;
                    }
                }
            loop.follow = multiple ? SIZE_MAX : follow;
        }
        for (size_t block = 0; block < n; ++block)
            if (control.blocks[block].root && !emitted[block])
                result.roots.push_back({block, region(block, SIZE_MAX, 0, false)});
        for (size_t block = 0; block < n; ++block)
            if (!emitted[block])
                result.roots.push_back({block, region(block, SIZE_MAX, 0, false)});
        const auto &producers = *control.producers;
        const auto &ir = *producers.ir;
        budget.retainProduct(ir.values.size() + 1, sizeof(std::string) + 64);
        result.valueNames.resize(ir.values.size() + 1);
        for (const auto &value : ir.values) {
            budget.tick();
            result.valueNames[value.id] =
                result.options.physicalNames && value.hasRegisterLocation && !value.memoryState &&
                        !value.flagState
                    ? value.location.storage + "_" + std::to_string(value.id)
                    : "v" + std::to_string(value.id);
            budget.retain(result.valueNames[value.id].capacity() + 1);
        }
        if (result.options.prettyNames) {
            for (const auto& operation : producers.operations) {
                budget.tick();
                if (operation.call && !operation.call->resultRole.empty() && operation.call->result) {
                    const auto& call=*operation.call;
                    auto role="v"+std::to_string(call.result)+"_"+call.resultRole;
                    budget.retain(role.capacity()+1);
                    result.valueNames[call.result]=std::move(role);
                }
            }
            std::vector<DecompileIRValueId> counterValues;
            std::vector<size_t> definition(ir.values.size() + 1, SIZE_MAX);
            budget.retain(definition.size() * sizeof(size_t));
            for (size_t i = 0; i < producers.operations.size(); ++i)
                for (size_t e = 0; e < producers.operations[i].effectCount; ++e) {
                    budget.tick();
                    const auto &effect = producers.operations[i].effects[e];
                    if (effect.kind == DataFlowTypedEffect::Kind::Register)
                        definition[effect.output] = i;
                }
            std::function<bool(DataFlowExpressionId, DecompileIRValueId, size_t)> counterUpdate =
                [&](auto id, auto value, size_t depth) {
                    budget.tick();
                    if (!id || id > producers.expressions.size() || depth > 64)
                        return false;
                    const auto &x = producers.expressions[id - 1];
                    if (x.kind == DataFlowTypedExpression::Kind::Operation &&
                        (x.opcode == IntermediateOpcode::Add ||
                         x.opcode == IntermediateOpcode::Subtract) &&
                        x.left && x.right) {
                        const auto &a = producers.expressions[x.left - 1];
                        const auto &b = producers.expressions[x.right - 1];
                        if (a.kind == DataFlowTypedExpression::Kind::Leaf &&
                            a.leaf == DataFlowLeafKind::Register && a.value == value &&
                            b.kind == DataFlowTypedExpression::Kind::Leaf &&
                            b.leaf == DataFlowLeafKind::Constant && b.constant == 1)
                            return true;
                    }
                    return x.kind == DataFlowTypedExpression::Kind::Operation &&
                                   (x.opcode == IntermediateOpcode::Copy ||
                                    x.opcode == IntermediateOpcode::ZeroExtend)
                               ? counterUpdate(x.left, value, depth + 1)
                               : false;
                };
            for (const auto &loop : result.loops)
                for (auto id : ir.blocks[loop.header].entryPhis) {
                    const auto &phi = ir.values[id - 1];
                    if (!phi.hasRegisterLocation || phi.memoryState || phi.flagState)
                        continue;
                    bool updated = false;
                    for (const auto &input : phi.phiInputs) {
                        budget.tick();
                        if (input.externalEntry ||
                            !std::binary_search(loop.blocks.begin(), loop.blocks.end(),
                                                input.blockIndex) ||
                            definition[input.value] == SIZE_MAX)
                            continue;
                        const auto &op = producers.operations[definition[input.value]];
                        if (op.effectCount != 1 || !op.converted)
                            continue;
                        updated |= counterUpdate(op.effects[0].expression, id, 0);
                    }
                    if (updated && counterValues.size() < 3 &&
                        std::none_of(counterValues.begin(), counterValues.end(), [&](auto old) {
                            return ir.values[old - 1].location.storage == phi.location.storage;
                        }))
                        counterValues.push_back(id);
                }
            for (size_t counter = 0; counter < counterValues.size(); ++counter) {
                const auto &storage = ir.values[counterValues[counter] - 1].location.storage;
                for (const auto &value : ir.values) {
                    budget.tick();
                    if (value.hasRegisterLocation && !value.memoryState && !value.flagState &&
                        value.location.storage == storage)
                        result.valueNames[value.id] =
                            std::string(1, static_cast<char>('i' + counter)) + "_" +
                            std::to_string(value.id);
                }
            }
        }
        if (result.options.inferParameters && !result.options.prototype &&
            ir.architecture == Arch::X64 &&
            (ir.abi == DecompileABI::Win64 || ir.abi == DecompileABI::SysV64)) {
            static const std::vector<std::string> win64 = {"rcx", "rdx", "r8", "r9"},
                                                  sysv64 = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
            const auto &registers = ir.abi == DecompileABI::SysV64 ? sysv64 : win64;
            size_t last = 0;
            std::vector<uint8_t> used(ir.values.size() + 1);
            budget.retainProduct(used.size(), sizeof(uint8_t) + sizeof(DecompileIRValueId) * 2);
            for (const auto &x : producers.expressions)
                if (x.kind == DataFlowTypedExpression::Kind::Leaf &&
                    x.leaf == DataFlowLeafKind::Register)
                    used[x.value] = 1;
            for (const auto &snapshot : producers.snapshots)
                if (snapshot.kind == DataFlowSnapshotUse::Kind::Register)
                    used[snapshot.value] = 1;
            // Propagate only through exact phi edges. A definition that reads an
            // argument already has its own typed leaf; overwritten entry values
            // do not become parameters merely because the register exists.
            bool changed = true;
            while (changed) {
                changed = false;
                for (const auto &value : ir.values) {
                    budget.tick();
                    if (used[value.id] && value.kind == DecompileIRValueKind::Phi)
                        for (const auto &input : value.phiInputs) {
                            budget.tick();
                            if (!used[input.value]) {
                                used[input.value] = 1;
                                changed = true;
                            }
                        }
                }
            }
            for (size_t i = 0; i < registers.size(); ++i)
                for (auto id : ir.blocks[control.entryBlock].entryPhis) {
                    const auto &phi = ir.values[id - 1];
                    budget.tick();
                    if (phi.hasRegisterLocation && phi.location.storage == registers[i])
                        for (const auto &input : phi.phiInputs)
                            if (input.externalEntry && input.blockIndex == control.entryBlock &&
                                used[input.value])
                                last = i + 1;
                }
            if (last) {
                FunctionPrototype prototype;
                prototype.returnType = "uint64_t";
                prototype.declaratorName = result.options.name;
                for (size_t i = 0; i < last; ++i)
                    prototype.parameters.push_back("uint64_t a" + std::to_string(i + 1));
                result.options.prototype =
                    std::make_shared<const FunctionPrototype>(std::move(prototype));
            }
        }
        if (!ValueAnnotationNameValid(result.options.name))
            invalid();
        if (result.options.prototype) {
            const auto &prototype = *result.options.prototype;
            budget.retainProduct(prototype.parameters.size(),
                                 sizeof(DecompilePresentationParameter) * 2 +
                                     sizeof(std::string) * 2);
            for (const auto &parameter : prototype.parameters)
                budget.retainProduct(parameter.size() + 1, 8);
            static const std::vector<std::string> win64 = {"rcx", "rdx", "r8", "r9"},
                                                  sysv64 = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
            const auto &registers = ir.abi == DecompileABI::SysV64 ? sysv64 : win64;
            bool classified = ir.architecture == Arch::X64 &&
                              (ir.abi == DecompileABI::Win64 || ir.abi == DecompileABI::SysV64);
            std::vector<std::string> names;
            for (size_t i = 0; i < prototype.parameters.size(); ++i) {
                budget.tick(prototype.parameters[i].size() + 1);
                const auto parameter =
                    DescribeFunctionParameter(prototype.parameters[i], producers.storageBits);
                auto name = parameter.name.empty() ? "a" + std::to_string(i + 1) : parameter.name;
                if (!ValueAnnotationNameValid(name) || name == result.options.name ||
                    std::find(names.begin(), names.end(), name) != names.end() ||
                    std::find(result.valueNames.begin(), result.valueNames.end(), name) !=
                        result.valueNames.end())
                    invalid();
                names.push_back(name);
                DecompilePresentationParameter output{name, parameter.type, "", parameter.widthBits,
                                                      static_cast<uint16_t>(i + 1)};
                classified &= parameter.integerClass && parameter.widthBits &&
                              parameter.widthBits <= producers.storageBits;
                // A missing external value for a supported register formal means
                // unused. Unsupported ABI/type/stack formals have no such proof.
                if (!classified || i >= registers.size())
                    invalid();
                if (classified && i < registers.size()) {
                    output.storage = registers[i];
                    for (auto phiId : ir.blocks[control.entryBlock].entryPhis) {
                        const auto &phi = ir.values[phiId - 1];
                        if (!phi.hasRegisterLocation || phi.memoryState || phi.flagState ||
                            phi.location.storage != output.storage)
                            continue;
                        for (const auto &input : phi.phiInputs)
                            if (input.externalEntry && input.blockIndex == control.entryBlock) {
                                if (output.value)
                                    invalid();
                                output.value = input.value;
                            }
                    }
                }
                if (output.value && output.widthBits == producers.storageBits) {
                    result.valueNames[output.value] = output.name;
                    for (auto id : ir.blocks[control.entryBlock].entryPhis) {
                        const auto &phi = ir.values[id - 1];
                        if (phi.phiInputs.size() == 1 && phi.phiInputs[0].externalEntry &&
                            phi.phiInputs[0].value == output.value)
                            result.valueNames[id] = output.name;
                    }
                }
                result.parameters.push_back(std::move(output));
            }
        }
        budget.tick();
        return std::move(result);
    }
};
void validateOwnership(const DataFlowGeneralPresentation &model, Budget &budget) {
    if (!model.control)
        invalid();
    const auto n = model.control->blocks.size();
    budget.retainProduct(n, sizeof(std::vector<unsigned>));
    std::vector<unsigned> blocks(n), visits(model.nodes.size());
    std::vector<std::vector<unsigned>> edges(n);
    budget.retain(n * sizeof(unsigned) + model.nodes.size() * sizeof(unsigned));
    for (size_t i = 0; i < n; ++i) {
        budget.retainProduct(model.control->blocks[i].edges.size(), sizeof(unsigned));
        edges[i].resize(model.control->blocks[i].edges.size());
    }
    std::function<void(const std::vector<DataFlowDisplayNodeId> &, size_t)> walk =
        [&](const auto &nodes, size_t depth) {
            if (depth > 64)
                throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
            for (auto id : nodes) {
                budget.tick();
                if (!id || id > model.nodes.size() || ++visits[id - 1] != 1)
                    invalid();
                const auto &node = model.nodes[id - 1];
                if (node.block >= n)
                    invalid();
                if (node.kind == DataFlowDisplayNode::Kind::Block)
                    ++blocks[node.block];
                if (node.kind == DataFlowDisplayNode::Kind::Transfer) {
                    if (node.edge >= edges[node.block].size())
                        invalid();
                    ++edges[node.block][node.edge];
                }
                walk(node.body, depth + 1);
                walk(node.alternate, depth + 1);
                for (const auto &arm : node.arms)
                    walk(arm.body, depth + 1);
            }
        };
    for (const auto &root : model.roots) {
        if (root.block >= n)
            invalid();
        walk(root.body, 0);
    }
    for (auto count : blocks)
        if (count != 1)
            invalid();
    for (auto count : visits)
        if (count != 1)
            invalid();
    for (const auto &block : edges)
        for (auto count : block)
            if (count != 1)
                invalid();
}
} // namespace
bool TryBuildDataFlowGeneralPresentation(std::shared_ptr<const DataFlowControlModel> input,
                                         std::shared_ptr<const DataFlowGeneralPresentation> &result,
                                         DecompileOutputStatus &status,
                                         const DataFlowTypedControl &control,
                                         const DataFlowPresentationOptions &options) {
    try {
        auto stage = control;
        stage.limits.work /= 2;
        stage.limits.retainedBytes /= 2;
        if (!input || !ValidateDataFlowControl(*input, status, stage))
            return false;
        Budget budget{stage};
        reserveOptions(options, budget);
        auto model = Builder(std::move(input), budget, options).run();
        validateOwnership(model, budget);
        if (EstimateDataFlowGeneralPresentationBytes(model) > control.limits.retainedBytes)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        auto prepared = std::make_shared<const DataFlowGeneralPresentation>(std::move(model));
        budget.tick();
        result = std::move(prepared);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const detail::DataFlowTypedRefusal &e) {
        status = e.status;
    } catch (const std::bad_alloc &) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
bool ValidateDataFlowGeneralPresentation(const DataFlowGeneralPresentation &model,
                                         DecompileOutputStatus &status,
                                         const DataFlowTypedControl &control) {
    try {
        auto stage = control;
        stage.limits.work /= 2;
        stage.limits.retainedBytes /= 2;
        if (EstimateDataFlowGeneralPresentationBytes(model) > stage.limits.retainedBytes)
            throw detail::DataFlowTypedRefusal{DecompileOutputStatus::ModelLimit};
        if (!model.control || !ValidateDataFlowControl(*model.control, status, stage))
            return false;
        Budget budget{stage};
        validateOwnership(model, budget);
        const auto expected = Builder(model.control, budget, model.options).run();
        if (expected.nodes != model.nodes || expected.roots != model.roots ||
            expected.loops != model.loops ||
            expected.immediateDominator != model.immediateDominator ||
            expected.immediatePostDominator != model.immediatePostDominator ||
            expected.valueNames != model.valueNames)
            invalid();
        if (expected.parameters.size() != model.parameters.size())
            invalid();
        for (size_t i = 0; i < expected.parameters.size(); ++i) {
            const auto &a = expected.parameters[i];
            const auto &b = model.parameters[i];
            if (a.name != b.name || a.type != b.type || a.storage != b.storage ||
                a.widthBits != b.widthBits || a.ordinal != b.ordinal || a.value != b.value)
                invalid();
        }
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const detail::DataFlowTypedRefusal &e) {
        status = e.status;
    } catch (const std::bad_alloc &) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
size_t EstimateDataFlowGeneralPresentationBytes(const DataFlowGeneralPresentation &model) noexcept {
    size_t bytes = sizeof(model);
    auto add = [&](size_t n) { bytes = n > SIZE_MAX - bytes ? SIZE_MAX : bytes + n; };
    auto vector = [&](const auto &value) {
        const auto width = sizeof(typename std::remove_reference_t<decltype(value)>::value_type);
        add(value.capacity() > SIZE_MAX / width ? SIZE_MAX : value.capacity() * width);
    };
    auto text = [&](const auto &value) { add(value.capacity() + 1); };
    if (model.control) {
        const auto &control = *model.control;
        add(sizeof(control));
        vector(control.blocks);
        vector(control.copies);
        for (const auto &block : control.blocks)
            vector(block.edges);
        for (const auto &plan : control.copies)
            vector(plan.copies);
        if (control.producers)
            add(EstimateDataFlowTypedRetainedBytes(*control.producers));
    }
    vector(model.nodes);
    for (const auto &node : model.nodes) {
        vector(node.body);
        vector(node.alternate);
        vector(node.arms);
        for (const auto &arm : node.arms)
            vector(arm.body);
    }
    vector(model.roots);
    for (const auto &root : model.roots)
        vector(root.body);
    vector(model.immediateDominator);
    vector(model.immediatePostDominator);
    vector(model.loops);
    for (const auto &loop : model.loops)
        vector(loop.blocks);
    vector(model.valueNames);
    for (const auto &name : model.valueNames)
        text(name);
    vector(model.parameters);
    for (const auto &parameter : model.parameters) {
        text(parameter.name);
        text(parameter.type);
        text(parameter.storage);
    }
    text(model.options.name);
    if (model.options.prototype) {
        const auto &prototype = *model.options.prototype;
        add(sizeof(prototype));
        text(prototype.returnType);
        text(prototype.callingConvention);
        text(prototype.declaratorName);
        text(prototype.trailingQualifiers);
        vector(prototype.parameters);
        for (const auto &parameter : prototype.parameters)
            text(parameter);
    }
    return bytes;
}
bool detail::TryPrepareGeneralDecompileIR(const ControlFlowGraph& graph,
    const DecompileOptions& options, std::shared_ptr<const DecompileIRFunction>& result,
    DecompileOutputStatus& status, const DataFlowTypedControl& control) {
    try {
        auto stage = control;
        stage.cancelled = [&] {
            return (options.cancelled && options.cancelled()) ||
                   (control.cancelled && control.cancelled());
        };
        stage.limits.work /= 8;
        stage.limits.retainedBytes /= 3;
        Budget budget{stage};
        auto cancelled = [&] { budget.tick(); return false; };
        auto prepared = detail::PrepareDataFlowTypedIR(graph, options.target, stage, cancelled);
        budget.tick();
        result = std::move(prepared);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const detail::DataFlowTypedRefusal& error) {
        status = error.status;
    } catch (const std::bad_alloc&) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
bool detail::TryDecompileGeneralWithMapPrepared(const ControlFlowGraph &graph,
                                const DecompileOptions &options,
                                std::shared_ptr<const DecompileIRFunction> normalizedIR,
                                DecompResult &result, DecompileOutputStatus &status,
                                const DataFlowTypedControl &control) {
    try {
        auto stage = control;
        stage.cancelled = [&]() {
            return (options.cancelled && options.cancelled()) ||
                   (control.cancelled && control.cancelled());
        };
        stage.limits.work /= 8;
        stage.limits.retainedBytes /= 3;
        Budget inputs{stage};
        inputs.tick();
        inputs.retainProduct(options.signature.size() + 1, 8);
        inputs.tick(options.signature.size() + 1);
        DataFlowPresentationOptions capturedOptions;
        capturedOptions.prototype = options.prototype;
        reserveOptions(capturedOptions, inputs);
        auto prototype = options.prototype;
        if (!prototype && !options.signature.empty()) {
            FunctionPrototype parsed;
            if (!ParseFunctionPrototype(options.signature, parsed)) {
                status = DecompileOutputStatus::InvalidBinding;
                return false;
            }
            prototype = std::make_shared<const FunctionPrototype>(std::move(parsed));
        }
        DataFlowTypedResult typed;
        if (!detail::TryAnalyzeDataFlowTypedPrepared(graph, options.target, std::move(normalizedIR),
                                     typed, status, stage, options.nameFor,
                                     options.dataRefFor, options.callArgs, prototype.get(), {},
                                     options.callContractFor, options.splitValueLifetimes))
            return false;
        std::shared_ptr<const DataFlowControlModel> flow;
        if (!TryBuildDataFlowControl(typed.model, flow, status, stage))
            return false;
        DataFlowPresentationOptions display;
        const auto level = EffectiveDecompileRepresentationLevel(options);
        display.physicalNames = level == DecompileRepresentationLevel::Low;
        const bool high = level == DecompileRepresentationLevel::High;
        display.prettyNames =
            high && (options.representation != DecompileRepresentationLevel::LegacyOptions ||
                     options.prettyNames);
        display.foldTemps =
            high && (options.representation != DecompileRepresentationLevel::LegacyOptions ||
                     options.foldTemps);
        display.conditionGloss =
            high && (options.representation != DecompileRepresentationLevel::LegacyOptions ||
                     options.conditionGloss);
        display.inferParameters = true;
        display.prototype = std::move(prototype);
        display.name = options.nameFor ? options.nameFor(graph.funcStart) : "";
        if (display.name.empty() && display.prototype)
            display.name = display.prototype->declaratorName;
        if (display.name.empty()) {
            char name[32];
            std::snprintf(name, sizeof(name), "sub_%llX",
                          static_cast<unsigned long long>(graph.funcStart));
            display.name = name;
        }
        std::shared_ptr<const DataFlowGeneralPresentation> presentation;
        if (!TryBuildDataFlowGeneralPresentation(flow, presentation, status, stage, display))
            return false;
        DecompResult prepared;
        if (!TryRenderDataFlowGeneralPresentation(*presentation, false, prepared, status, stage))
            return false;
        prepared.generalPresentation = std::move(presentation);
        prepared.normalizedIR = typed.model->ir;
        prepared.branchExplanations = typed.reference.branchExplanations;
        auto metadataOptions = options;
        metadataOptions.cancelled = stage.cancelled;
        metadataOptions.guidanceBudget =
            (std::min)(metadataOptions.guidanceBudget, stage.limits.work);
        detail::PrepareGeneralDecompileValues(prepared, graph, metadataOptions);
        prepared.presentationBindings =
            BuildDecompilePresentationBindings(*prepared.normalizedIR, prepared.values);
        DecompResult rendered;
        if (!TryRenderDataFlowGeneralPresentation(*prepared.generalPresentation, false, rendered,
                                                  status, stage,
                                                  prepared.presentationBindings.get()))
            return false;
        prepared.tokenRanges = std::move(rendered.tokenRanges);
        prepared.calleeLinks = std::move(rendered.calleeLinks);
        if (options.bindings)
            ApplyGeneralDecompileValueAnnotations(prepared, options.bindings->annotations, stage);
        if (EstimateDecompileResultBytes(prepared) > control.limits.retainedBytes) {
            status = DecompileOutputStatus::OutputLimit;
            return false;
        }
        if (stage.cancelled && stage.cancelled()) {
            status = DecompileOutputStatus::Cancelled;
            return false;
        }
        result = std::move(prepared);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const detail::DataFlowTypedRefusal &error) {
        status = error.status;
    } catch (const DecompileOutputRefusal &error) {
        status = error.status;
    } catch (const std::bad_alloc &) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
bool TryDecompileGeneralWithMap(const ControlFlowGraph &graph, const DecompileOptions &options,
                                DecompResult &result, DecompileOutputStatus &status,
                                const DataFlowTypedControl &control) {
    return detail::TryDecompileGeneralWithMapPrepared(graph, options, {}, result, status, control);
}
} // namespace ds
