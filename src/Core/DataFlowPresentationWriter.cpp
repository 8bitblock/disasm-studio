#include "DataFlowPresentation.h"
#include "DecompileOutputWriter.h"
#include <algorithm>
#include <unordered_set>

namespace ds {
namespace {
using Node = DataFlowDisplayNode;
using Fragment = DecompileOutputFragment;
class Writer {
    const DataFlowGeneralPresentation &program;
    const DataFlowControlModel &control;
    const DataFlowTypedModel &producers;
    const DecompileIRFunction &ir;
    bool python;
    const DecompilePresentationBindings *bindings;
    std::vector<std::string> names;
    const DataFlowTypedControl &limits;
    DecompileOutputControl outputControl;
    DecompileOutputWriter output;
    detail::DataFlowOperationOutput rows;
    struct Row {
        Fragment text;
        SourceOrigin origin;
        std::vector<SourceOrigin> origins;
    };
    std::vector<std::vector<Row>> operationRows;
    std::vector<bool> needed;
    std::vector<size_t> loopHeaders, loopFollows;
    size_t remaining;
    size_t scratchBytes = 0;
    size_t switchDepth = 0;
    void retain(size_t bytes) {
        if (bytes > limits.limits.retainedBytes / 4 - scratchBytes)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        scratchBytes += bytes;
    }
    bool complete;
    bool additionalUnknown = false;
    void retainUnknown() { complete = false; additionalUnknown = true; }
    static DecompileOutputControl outputLimits(const DataFlowTypedControl &input) {
        DecompileOutputControl out;
        out.cancelled = input.cancelled;
        out.limits.work = input.limits.work / 8;
        out.limits.retainedBytes = input.limits.retainedBytes / 4;
        return out;
    }
    [[noreturn]] static void invalid() {
        throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    }
    void tick(size_t count = 1) {
        if (limits.cancelled && limits.cancelled())
            throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
        if (count > remaining)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        remaining -= count;
    }
    std::string number(uint64_t value) const {
        return std::to_string(value) + (python ? "" : "ULL");
    }
    std::string mask(uint16_t bits) const {
        return number(bits == 64 ? UINT64_MAX : (uint64_t{1} << bits) - 1);
    }
    std::string term() const { return python ? "" : ";"; }
    Fragment variable(DecompileIRValueId id, bool write = false) {
        Fragment text(names.at(id));
        text.value(id, 0, !write, write);
        return text;
    }
    Fragment temporary(uint32_t id, bool write = false) {
        Fragment text("copy_" + std::to_string(id));
        text.value(0, 0, !write, write, id);
        return text;
    }
    void line(size_t depth, Fragment text, SourceOrigin origin = {},
              std::vector<SourceOrigin> origins = {}) {
        tick(text.text.size() + 1);
        if (bindings)
            for (auto &span : text.spans)
                if (span.value)
                    span.group = (*bindings->valueGroups)[span.value];
        if (origin.valid && origins.empty())
            origins.push_back(origin);
        output.line(Fragment(std::string(depth * 4, ' ')) + text, origin, std::move(origins));
    }
    SourceOrigin source(size_t block) const {
        const auto &value = control.blocks[block];
        return {value.sourceVA, value.sourceValid, SourceOriginGranularity::Instruction};
    }
    size_t firstBlock(const std::vector<DataFlowDisplayNodeId> &sequence) const {
        if (sequence.empty())
            return SIZE_MAX;
        const auto &node = program.nodes[sequence.front() - 1];
        if (node.kind == Node::Kind::Transfer) {
            const auto &edge = control.blocks[node.block].edges[node.edge];
            return edge.block;
        }
        return node.block;
    }
    enum class Transfer { Next, Continue, Break, Goto, External, Unknown };
    Transfer transferKind(const DataFlowControlEdge &edge, size_t continuation) const {
        if (!edge.targetValid)
            return Transfer::Unknown;
        if (edge.block == SIZE_MAX)
            return Transfer::External;
        if (!loopHeaders.empty()) {
            if (edge.block == loopHeaders.back())
                return Transfer::Continue;
            if (edge.block == loopFollows.back())
                return Transfer::Break;
        }
        if (edge.block == continuation)
            return Transfer::Next;
        return Transfer::Goto;
    }
    bool needsDispatch(const std::vector<DataFlowDisplayNodeId> &sequence, size_t continuation,
                       size_t depth) {
        if (depth > 64)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        bool needed = false;
        for (size_t i = 0; i < sequence.size(); ++i) {
            tick();
            const auto &node = program.nodes[sequence[i] - 1];
            const auto next =
                i + 1 < sequence.size() ? firstBlock({sequence[i + 1]}) : continuation;
            if (node.kind == Node::Kind::Transfer)
                needed |= transferKind(control.blocks[node.block].edges[node.edge], next) ==
                          Transfer::Goto;
            else if (node.kind == Node::Kind::Conditional) {
                needed |= needsDispatch(node.body, next, depth + 1);
                needed |= needsDispatch(node.alternate, next, depth + 1);
            } else if (node.kind == Node::Kind::Loop) {
                loopHeaders.push_back(node.header);
                loopFollows.push_back(node.follow);
                needed |= needsDispatch(node.body, node.header, depth + 1);
                loopHeaders.pop_back();
                loopFollows.pop_back();
            } else if (node.kind == Node::Kind::Switch)
                for (const auto &arm : node.arms)
                    needed |= needsDispatch(arm.body, next, depth + 1);
            else if (node.kind == Node::Kind::Unknown)
                needed = true;
        }
        return needed;
    }
    void prepareRows() {
        auto stage = limits;
        stage.limits.work /= 8;
        stage.limits.retainedBytes /= 4;
        detail::DataFlowRenderOptions options;
        options.hoistDeclarations = true;
        options.valueNames = &names;
        options.foldTemps = program.options.foldTemps;
        options.conditionGloss = program.options.conditionGloss;
        // User aliases may coalesce several machine versions into one visible
        // name. Keep captured temporaries whenever that destroys SSA spelling.
        options.forwardValues =
            !bindings || std::none_of(bindings->aliases.begin(), bindings->aliases.end(),
                                      [](const auto &name) { return !name.empty(); });
        DecompileOutputStatus status;
        if (!detail::TryRenderDataFlowOperations(producers, python, rows, status, stage, &options))
            throw DecompileOutputRefusal(status);
        const auto ownedBytes = EstimateDecompileOutputRetainedBytes(rows.output);
        if (ownedBytes > SIZE_MAX / 4)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        retain(ownedBytes * 4);
        retain(producers.operations.size() * sizeof(std::vector<Row>) +
               (ir.values.size() + 1) * sizeof(bool) +
               rows.lineOperations.size() * (sizeof(Row) * 2 + sizeof(size_t)));
        operationRows.resize(producers.operations.size());
        needed.resize(ir.values.size() + 1);
        size_t begin = 0, token = 0, callee = 0;
        for (size_t row = 0; row < rows.lineOperations.size(); ++row) {
            tick();
            const auto end = rows.output.text.find('\n', begin);
            if (end == std::string::npos)
                invalid();
            Fragment text(rows.output.text.substr(begin, end - begin));
            while (token < rows.output.tokenRanges.size() &&
                   rows.output.tokenRanges[token].line == row) {
                const auto &binding = rows.output.tokenRanges[token++];
                DecompileOutputSpan span;
                span.offset = binding.byteOffset - begin;
                span.length = binding.byteLength;
                span.kind = binding.kind;
                if (binding.values.size() > 1)
                    invalid();
                if (!binding.values.empty()) {
                    const auto &value = binding.values[0];
                    span.value = value.irValue;
                    span.group = value.valueId;
                    span.reads = value.reads;
                    span.writes = value.writes;
                    span.temporary = value.temporary;
                }
                if (span.kind == DecompileTokenKind::Callee) {
                    if (callee == rows.output.calleeLinks.size())
                        invalid();
                    const auto &link = rows.output.calleeLinks[callee++];
                    span.target = link.target;
                    span.targetValid = link.targetValid;
                    span.callSite = link.callSite;
                }
                text.spans.erase(
                    std::remove_if(text.spans.begin(), text.spans.end(),
                                   [&](const auto &existing) {
                                       return existing.offset < span.offset + span.length &&
                                              span.offset < existing.offset + existing.length;
                                   }),
                    text.spans.end());
                text.spans.push_back(span);
            }
            std::sort(text.spans.begin(), text.spans.end(),
                      [](const auto &a, const auto &b) { return a.offset < b.offset; });
            operationRows[rows.lineOperations[row]].push_back(
                {std::move(text), rows.output.lineOrigins[row], rows.output.lineOriginSets[row]});
            begin = end + 1;
        }
        if (begin != rows.output.text.size() || token != rows.output.tokenRanges.size() ||
            callee != rows.output.calleeLinks.size())
            invalid();
        for (const auto &x : producers.expressions) {
            tick();
            if (x.kind == DataFlowTypedExpression::Kind::MemoryLoad && !x.memory.addressBits)
                retainUnknown();
            if (x.kind == DataFlowTypedExpression::Kind::Leaf &&
                x.leaf == DataFlowLeafKind::Register)
                needed[x.value] = true;
        }
        for (const auto &snapshot : producers.snapshots) {
            tick();
            if (snapshot.kind == DataFlowSnapshotUse::Kind::Register)
                needed[snapshot.value] = true;
        }
        for (const auto &op : producers.operations) {
            tick();
            if (op.consumer) {
                needed[op.consumer->oldValue] = true;
                if (op.consumer->memory.writes && !op.consumer->memory.addressBits)
                    retainUnknown();
            }
            for (size_t i = 0; i < op.effectCount; ++i) {
                tick();
                if (op.effects[i].kind == DataFlowTypedEffect::Kind::Memory &&
                    !op.effects[i].memory.addressBits)
                    retainUnknown();
            }
        }
        for (const auto &plan : control.copies)
            for (const auto &copy : plan.copies) {
                tick();
                if (!copy.memory && !copy.flags && !copy.opaque)
                    needed[copy.source] = true;
            }
        for (const auto &block : control.blocks) {
            tick();
            needed[block.returnValue] = true;
        }
    }
    void copies(size_t from, size_t to, bool external, size_t depth) {
        for (const auto &plan : control.copies) {
            tick();
            if (plan.predecessor != from || plan.destination != to ||
                plan.externalEntry != external)
                continue;
            for (const auto &copy : plan.copies) {
                tick();
                if (!copy.memory && !copy.flags && !copy.opaque)
                    line(depth, temporary(copy.temporary, true) + " = " + variable(copy.source) +
                                    " & " + mask(copy.widthBits) + term());
            }
            for (const auto &copy : plan.copies) {
                tick();
                if (!copy.memory && !copy.flags && !copy.opaque)
                    line(depth, variable(copy.destination, true) + " = " +
                                    temporary(copy.temporary) + term());
            }
        }
    }
    void block(size_t index, size_t depth) {
        const auto &controlBlock = control.blocks[index];
        const auto &raw = ir.blocks[index];
        if (!python)
            line(depth ? depth - 1 : 0, "block_" + std::to_string(index) + ":;",
                 {raw.start, true, SourceOriginGranularity::BasicBlock});
        for (size_t i = controlBlock.operationBegin; i < controlBlock.operationEnd; ++i) {
            tick();
            const auto &op = producers.operations[i];
            const auto &machine = raw.operations[i - controlBlock.operationBegin];
            for (const auto &row : operationRows[i])
                line(depth, row.text, row.origin, row.origins);
            if (!op.converted && !op.call && !op.consumer &&
                machine.machine.opcode != IntermediateOpcode::Branch &&
                machine.machine.opcode != IntermediateOpcode::Return &&
                machine.machine.opcode != IntermediateOpcode::Compare &&
                machine.machine.opcode != IntermediateOpcode::Test &&
                machine.machine.opcode != IntermediateOpcode::NoOperation) {
                retainUnknown();
                line(depth, "unknown_effect(" + number(i) + ")" + term(), op.origin);
            }
            for (auto id : machine.outputs) {
                tick();
                const auto &value = ir.values[id - 1];
                if (!value.hasRegisterLocation || !value.widthBits || value.memoryState || value.flagState ||
                    !needed[id])
                    continue;
                bool defined = op.call && op.call->result == id;
                defined |= op.consumer && op.consumer->bindingKnown && op.consumer->output == id;
                for (size_t e = 0; e < op.effectCount; ++e)
                    defined |= op.converted &&
                               op.effects[e].kind == DataFlowTypedEffect::Kind::Register &&
                               op.effects[e].output == id;
                if (!defined) {
                    retainUnknown();
                    line(depth,
                         variable(id, true) + " = unknown_value(" + number(id) + ")" + term(),
                         op.origin);
                }
            }
            if ((op.recoveredExpression || !op.machineEffectsKnown) &&
                !detail::DataFlowReturnOwnsControlEffects(ir, op.block, op.instruction))
                retainUnknown();
        }
    }
    void transfer(const Node &node, size_t next, size_t depth) {
        const auto &edge = control.blocks[node.block].edges[node.edge];
        const auto kind = transferKind(edge, next);
        if (edge.block != SIZE_MAX)
            copies(node.block, edge.block, false, depth);
        if (kind == Transfer::Continue)
            line(depth, "continue" + term(), source(node.block));
        else if (kind == Transfer::Break) {
            // In C, break inside a switch exits the switch. A recovered edge
            // to the loop follow must instead target that block's exact label.
            if (!python && switchDepth)
                line(depth, "goto block_" + std::to_string(edge.block) + ";", source(node.block));
            else
                line(depth, "break" + term(), source(node.block));
        } else if (kind == Transfer::Goto) {
            if (python)
                invalid();
            line(depth, "goto block_" + std::to_string(edge.block) + ";", source(node.block));
        } else if (kind == Transfer::External) {
            retainUnknown();
            line(depth, "return external_exit(" + number(edge.target) + ")" + term(),
                 source(node.block));
        } else if (kind == Transfer::Unknown) {
            retainUnknown();
            line(depth, "return unknown_control(" + number(node.block) + ")" + term(),
                 source(node.block));
        } else if (python)
            line(depth, "pass");
    }
    void dispatchEdge(size_t from, const DataFlowControlEdge *edge, size_t depth) {
        if (!edge || !edge->targetValid) {
            retainUnknown();
            line(depth, "return unknown_control(" + number(from) + ")", source(from));
            return;
        }
        if (edge->block == SIZE_MAX) {
            retainUnknown();
            line(depth, "return external_exit(" + number(edge->target) + ")", source(from));
            return;
        }
        copies(from, edge->block, false, depth);
        line(depth, "pc = " + number(edge->block), source(from));
        line(depth, "continue");
    }
    void dispatcher() {
        line(1, "pc = entry_block(" + number(control.entryBlock) + ")");
        for (size_t i = 0; i < control.blocks.size(); ++i)
            if (control.blocks[i].root) {
                line(1, "if pc == " + number(i) + ":");
                copies(i, i, true, 2);
                line(2, "pass");
            }
        line(1, "while True:");
        for (size_t i = 0; i < control.blocks.size(); ++i) {
            const auto &value = control.blocks[i];
            line(2, "if pc == " + number(i) + ":");
            block(i, 3);
            auto find = [&](DataFlowEdgeKind kind) -> const DataFlowControlEdge * {
                for (const auto &edge : value.edges)
                    if (edge.kind == kind)
                        return &edge;
                return nullptr;
            };
            if (value.kind == DataFlowControlKind::Return) {
                if (value.returnValue)
                    line(3,
                         Fragment("return ") + variable(value.returnValue) + " & " +
                             mask(value.returnBits),
                         source(i));
                else {
                    retainUnknown();
                    line(3, "return unknown_return(" + number(i) + ")", source(i));
                }
            } else if (value.kind == DataFlowControlKind::NoReturnCall)
                line(3, "return noreturn_returned(" + number(i) + ")", source(i));
            else if (value.kind == DataFlowControlKind::Conditional) {
                const auto condition = value.predicate == SIZE_MAX
                                           ? "unknown_predicate(" + number(i) + ")"
                                           : "p" + std::to_string(value.predicate);
                line(3, "if " + condition + ":", source(i), conditionOrigins(i));
                dispatchEdge(i, find(DataFlowEdgeKind::Taken), 4);
                dispatchEdge(i, find(DataFlowEdgeKind::Fallthrough), 3);
            } else if (value.kind == DataFlowControlKind::Switch) {
                retainUnknown();
                line(3, "key_" + std::to_string(i) + " = switch_key(" + number(i) + ")", source(i));
                for (const auto &edge : value.edges)
                    if (edge.kind == DataFlowEdgeKind::Case) {
                        line(3,
                             "if key_" + std::to_string(i) +
                                 " == " + number(static_cast<uint64_t>(edge.caseValue)) + ":",
                             source(i));
                        dispatchEdge(i, &edge, 4);
                    }
                dispatchEdge(i, find(DataFlowEdgeKind::Default), 3);
            } else
                dispatchEdge(i,
                             find(value.kind == DataFlowControlKind::Fallthrough
                                      ? DataFlowEdgeKind::Fallthrough
                                      : DataFlowEdgeKind::Taken),
                             3);
        }
        line(2, "return unknown_control(pc)");
    }
    std::vector<SourceOrigin> conditionOrigins(size_t block) {
        std::vector<SourceOrigin> origins{source(block)};
        const auto predicate = control.blocks[block].predicate;
        if (predicate == SIZE_MAX || !producers.operations[predicate].consumer)
            return origins;
        const auto &captured = producers.operations[predicate].consumer->predicate;
        for (size_t bit = 0; bit < captured.flags.size(); ++bit) {
            tick();
            if (!(captured.required & (1u << bit)) || !captured.flags[bit])
                continue;
            const auto origin =
                producers.operations[producers.flagProducers[captured.flags[bit] - 1].operation]
                    .origin;
            if (std::none_of(origins.begin(), origins.end(), [&](const auto &old) {
                    return old.va == origin.va && old.valid == origin.valid &&
                           old.granularity == origin.granularity;
                }))
                origins.push_back(origin);
        }
        return origins;
    }
    Fragment condition(size_t block) {
        const auto &value = control.blocks[block];
        if (value.predicate == SIZE_MAX)
            return "unknown_predicate(" + number(block) + ")";
        // An instruction after the branch may be a delay slot. Its writes must
        // not change the already sampled predicate, so retain pN in that case.
        if (value.predicate + 1 == value.operationEnd &&
            !rows.predicateExpressions[value.predicate].empty())
            return rows.predicateExpressions[value.predicate];
        return "p" + std::to_string(value.predicate);
    }
    void sequence(const std::vector<DataFlowDisplayNodeId> &nodes, size_t continuation,
                  size_t depth) {
        for (size_t i = 0; i < nodes.size(); ++i) {
            tick();
            const auto &node = program.nodes[nodes[i] - 1];
            const auto next = i + 1 < nodes.size() ? firstBlock({nodes[i + 1]}) : continuation;
            const auto &controlBlock = control.blocks[node.block];
            if (node.kind == Node::Kind::Block)
                block(node.block, depth);
            else if (node.kind == Node::Kind::Transfer)
                transfer(node, next, depth);
            else if (node.kind == Node::Kind::Return) {
                if (controlBlock.returnValue)
                    line(depth,
                         Fragment("return ") + variable(controlBlock.returnValue) + " & " +
                             mask(controlBlock.returnBits) + term(),
                         source(node.block));
                else {
                    retainUnknown();
                    line(depth, "return unknown_return(" + number(node.block) + ")" + term(),
                         source(node.block));
                }
            } else if (node.kind == Node::Kind::NoReturn)
                line(depth, "return noreturn_returned(" + number(node.block) + ")" + term(),
                     source(node.block));
            else if (node.kind == Node::Kind::Conditional) {
                const auto predicate = condition(node.block);
                line(depth, "if (" + predicate + ")" + (python ? ":" : " {"), source(node.block),
                     conditionOrigins(node.block));
                sequence(node.body, next, depth + 1);
                if (!python)
                    line(depth, "}");
                line(depth, python ? "else:" : "else {", source(node.block));
                sequence(node.alternate, next, depth + 1);
                if (!python)
                    line(depth, "}");
            } else if (node.kind == Node::Kind::Loop) {
                line(depth, python ? "while True:" : "while (1) {",
                     {ir.blocks[node.header].start, true, SourceOriginGranularity::BasicBlock});
                loopHeaders.push_back(node.header);
                loopFollows.push_back(node.follow);
                sequence(node.body, node.header, depth + 1);
                loopHeaders.pop_back();
                loopFollows.pop_back();
                if (!python)
                    line(depth, "}");
            } else if (node.kind == Node::Kind::Switch) {
                retainUnknown();
                line(depth,
                     (python ? "match switch_key(" : "switch (switch_key(") + number(node.block) +
                         (python ? "):" : ")) {"),
                     source(node.block));
                for (const auto &arm : node.arms) {
                    const auto &edge = controlBlock.edges[arm.edge];
                    line(depth + 1,
                         edge.kind == DataFlowEdgeKind::Case
                             ? "case " + number(static_cast<uint64_t>(edge.caseValue)) + ":"
                         : python ? "case _:"
                                  : "default:",
                         source(node.block));
                    ++switchDepth;
                    sequence(arm.body, next, depth + 2);
                    --switchDepth;
                    if (!python)
                        line(depth + 2, "break;");
                }
                if (!python)
                    line(depth, "}");
            } else {
                retainUnknown();
                line(depth, "return unknown_control(" + number(node.block) + ")" + term(),
                     source(node.block));
            }
        }
    }

  public:
    Writer(const DataFlowGeneralPresentation &model, bool py, const DataFlowTypedControl &limit,
           const DecompilePresentationBindings *overlay)
        : program(model), control(*model.control), producers(*control.producers), ir(*producers.ir),
          python(py), bindings(overlay), names(model.valueNames), limits(limit),
          outputControl(outputLimits(limit)), output(&ir, outputControl, py, overlay),
          remaining(limit.limits.work / 8), complete(control.topologyComplete) {
        retain(names.capacity() * sizeof(std::string));
        for (const auto &name : names)
            retain(name.capacity() + 1);
        retain((control.blocks.size() + control.copies.size() + producers.expressions.size() +
                producers.snapshots.size() + producers.flagProducers.size() * 5 +
                producers.operations.size()) *
               128);
        if (bindings) {
            if (!bindings->valueGroups || bindings->valueGroups->size() != names.size())
                invalid();
            for (size_t id = 1; id < names.size(); ++id) {
                tick();
                const auto group = (*bindings->valueGroups)[id];
                if (group >= bindings->aliases.size())
                    invalid();
                if (group && !bindings->aliases[group].empty())
                    names[id] = bindings->aliases[group];
            }
        }
    }
    bool dispatchRequired() {
        if (python && program.roots.size() != 1)
            return true;
        for (const auto &root : program.roots)
            if (needsDispatch(root.body, SIZE_MAX, 0))
                return python;
        return false;
    }
    DecompResult run(bool dispatch) {
        prepareRows();
        Fragment header;
        auto formal = [&](const DecompilePresentationParameter& parameter) {
            Fragment name(parameter.name);
            if (parameter.value)
                name.value(parameter.value, 0, false, true);
            return name;
        };
        if (python) {
            header = "def " + program.options.name + "(";
            for (size_t i = 0; i < program.parameters.size(); ++i) {
                if (i)
                    header = header + ", ";
                header = header + formal(program.parameters[i]);
            }
            header = header + "):";
        } else if (program.options.prototype) {
            using namespace function_prototype_detail;
            const auto& prototype = *program.options.prototype;
            header = CollapseWhitespace(prototype.returnType);
            if (!prototype.callingConvention.empty())
                header = header + " " + CollapseWhitespace(prototype.callingConvention);
            header = header + " " + program.options.name + "(";
            if (prototype.explicitVoidParameters)
                header = header + "void";
            else for (size_t i = 0; i < program.parameters.size(); ++i) {
                if (i)
                    header = header + ", ";
                const auto& parameter = program.parameters[i];
                const auto declaration = TrimCopy(prototype.parameters[i]);
                if (parameter.value) {
                    // The model's ABI classifier already proved this simple
                    // named formal. Bind that declaration before concatenation;
                    // output lexing never infers a value from the spelling.
                    if (declaration.size() < parameter.name.size() ||
                        declaration.compare(declaration.size() - parameter.name.size(),
                                            parameter.name.size(), parameter.name) != 0)
                        invalid();
                    header = header + declaration.substr(0, declaration.size() - parameter.name.size()) +
                             formal(parameter);
                } else
                    header = header + declaration;
            }
            header = header + ")";
            if (!prototype.trailingQualifiers.empty())
                header = header + " " + CollapseWhitespace(prototype.trailingQualifiers);
            header = header + " {";
        } else
            header = "uint64_t " + program.options.name + "(void) {";
        line(0, header);
        std::unordered_set<std::string> declared;
        for (const auto &parameter : program.parameters)
            declared.insert(parameter.name);
        for (const auto &value : ir.values) {
            tick();
            if (!value.hasRegisterLocation || !value.widthBits || value.memoryState || value.flagState)
                continue;
            if (!python && declared.insert(names.at(value.id)).second)
                line(1, Fragment("uint64_t ") + variable(value.id, true) + ";");
            if (value.kind == DecompileIRValueKind::Undefined && !value.origin.valid) {
                const auto parameter =
                    std::find_if(program.parameters.begin(), program.parameters.end(),
                                 [&](const auto &p) { return p.value == value.id; });
                if (parameter == program.parameters.end())
                    line(1, variable(value.id, true) + " = input_value(" + number(value.id) +
                                ") & " + mask(producers.storageBits) + term());
                else if (names[value.id] != parameter->name ||
                         parameter->widthBits < producers.storageBits) {
                    Fragment formal(parameter->name);
                    formal.value(value.id, 0, true, false);
                    Fragment input = python ? formal : Fragment("(uint64_t)(uintptr_t)") + formal;
                    input = Fragment("(") + input + " & " + mask(parameter->widthBits) + ")";
                    if (parameter->widthBits < producers.storageBits)
                        input = input + " | (input_value(" + number(value.id) + ") & " +
                                number((~((uint64_t{1} << parameter->widthBits) - 1)) &
                                       (producers.storageBits == 64 ? UINT64_MAX : UINT32_MAX)) +
                                ")";
                    line(1, variable(value.id, true) + " = " + input + term());
                }
            }
            output.registerName(names.at(value.id), value.location.storage);
        }
        if (!python) {
            for (auto id : rows.materializedExpressions)
                line(1, "uint64_t e" + std::to_string(id) + ";");
            for (size_t i = 0; i < producers.snapshots.size(); ++i)
                line(1, "uint64_t " + DataFlowSnapshotName(producers.snapshots[i],i+1) + ";");
            for (size_t i = 0; i < producers.operations.size(); ++i)
                if (producers.operations[i].consumer)
                    line(1, "uint64_t p" + std::to_string(i) + ";");
            for (size_t i = 0; i < producers.flagProducers.size(); ++i)
                for (size_t bit = 0; bit < 5; ++bit)
                    if (rows.materializedFlags[i] & (1u << bit))
                        line(1, "uint64_t f" + std::to_string(i + 1) + "_" + std::to_string(bit) +
                                    ";");
            for (const auto &plan : control.copies)
                for (const auto &copy : plan.copies)
                    if (!copy.memory && !copy.flags && !copy.opaque)
                        line(1, Fragment("uint64_t ") + temporary(copy.temporary, true) + ";");
        }
        if (python) {
            if (dispatch)
                dispatcher();
            else {
                line(1, "if entry_block(" + number(control.entryBlock) +
                            ") != " + number(control.entryBlock) + ":");
                line(2, "return unknown_control(" + number(control.entryBlock) + ")");
                copies(control.entryBlock, control.entryBlock, true, 1);
                sequence(program.roots[0].body, SIZE_MAX, 1);
            }
        } else {
            line(1, "switch (entry_block(" + number(control.entryBlock) + ")) {");
            for (size_t i = 0; i < control.blocks.size(); ++i)
                if (control.blocks[i].root) {
                    line(2, "case " + number(i) + ":");
                    copies(i, i, true, 3);
                    line(3, "goto block_" + std::to_string(i) + ";");
                }
            line(2, "default: return unknown_control(" + number(control.entryBlock) + ");");
            line(1, "}");
            for (const auto &root : program.roots)
                sequence(root.body, SIZE_MAX, 1);
            line(0, "}");
        }
        auto result = output.finish();
        result.normalizedIR = producers.ir;
        result.complete = complete;
        if (EstimateDecompileOutputRetainedBytes(result) > limits.limits.retainedBytes / 4)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        result.incompleteReason = ir.incompleteReason;
        if (!complete && (additionalUnknown || result.incompleteReason.empty())) {
            if (!result.incompleteReason.empty())
                result.incompleteReason += "; ";
            result.incompleteReason +=
                "Typed general presentation retains unknown/recovered effects or control.";
        }
        for (const auto &diagnostic : ir.diagnostics) {
            tick(diagnostic.message.size() + 1);
            result.diagnostics.push_back({static_cast<DecompileDiagnosticKind>(diagnostic.kind),
                                          diagnostic.message, diagnostic.address,
                                          diagnostic.addressValid});
        }
        return result;
    }
};
} // namespace
bool TryRenderDataFlowGeneralPresentation(const DataFlowGeneralPresentation &model, bool python,
                                          DecompResult &result, DecompileOutputStatus &status,
                                          const DataFlowTypedControl &control,
                                          const DecompilePresentationBindings *bindings) {
    try {
        auto stage = control;
        stage.limits.work /= 8;
        stage.limits.retainedBytes /= 4;
        if (!ValidateDataFlowGeneralPresentation(model, status, stage))
            return false;
        Writer writer(model, python, control, bindings);
        const bool dispatch = writer.dispatchRequired();
        auto prepared = writer.run(dispatch);
        result = std::move(prepared);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const DecompileOutputRefusal &error) {
        status = error.status;
    } catch (const detail::DataFlowTypedRefusal &error) {
        status = error.status;
    } catch (const std::bad_alloc &) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
bool ApplyGeneralDecompileValueAnnotations(DecompResult &result,
                                           const std::vector<ValueAnnotation> &annotations,
                                           const DataFlowTypedControl& control) {
    size_t remaining = control.limits.work;
    size_t retained = EstimateDecompileResultBytes(result);
    auto tick = [&](size_t count = 1) {
        if (control.cancelled && control.cancelled())
            throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
        if (count > remaining)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        remaining -= count;
    };
    auto retain = [&](size_t count) {
        if (retained > control.limits.retainedBytes || count > control.limits.retainedBytes - retained)
            throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        retained += count;
    };
    tick();
    if (!result.generalPresentation || !result.presentationBindings ||
        annotations.size() > kMaxValueAnnotations)
        return false;
    for (const auto& annotation : annotations)
        tick(annotation.name.size() + 1);
    if (!ValidateValueAnnotations(annotations))
        return false;
    retain(0);
    const auto& oldAliases = result.presentationBindings->aliases;
    for (const auto& alias : oldAliases) { tick(alias.size() + 1); retain(alias.size() + sizeof(std::string)); }
    const auto &model = *result.generalPresentation;
    const auto &producers = *model.control->producers;
    auto bindings = std::make_shared<DecompilePresentationBindings>(*result.presentationBindings);
    std::fill(bindings->aliases.begin(), bindings->aliases.end(), std::string{});
    std::unordered_set<std::string> names;
    auto remember = [&](const std::string& name) {
        tick(name.size() + 1);
        retain(name.size() + sizeof(std::string) + 64);
        names.insert(name);
    };
    for (const auto& name : model.valueNames)
        remember(name);
    remember(model.options.name);
    remember("pc");
    for (const auto &parameter : model.parameters)
        remember(parameter.name);
    for (size_t i = 0; i < producers.expressions.size(); ++i)
        remember("e" + std::to_string(i + 1));
    for (size_t i = 0; i < producers.snapshots.size(); ++i)
        remember(DataFlowSnapshotName(producers.snapshots[i],i+1));
    for (size_t i = 0; i < producers.operations.size(); ++i) {
        remember("p" + std::to_string(i));
        remember("call_direct_" + std::to_string(i));
        remember("call_import_" + std::to_string(i));
        remember("call_indirect_" + std::to_string(i));
        remember("call_unknown_" + std::to_string(i));
    }
    for (size_t i = 0; i < producers.flagProducers.size(); ++i)
        for (size_t bit = 0; bit < 5; ++bit)
            remember("f" + std::to_string(i + 1) + "_" + std::to_string(bit));
    for (size_t i = 0; i < model.control->blocks.size(); ++i) {
        remember("key_" + std::to_string(i));
        remember("block_" + std::to_string(i));
    }
    for (const auto &plan : model.control->copies)
        for (const auto &copy : plan.copies)
            remember("copy_" + std::to_string(copy.temporary));
    for (const char *name :
         {"input_value", "entry_block", "switch_key", "unknown_control", "unknown_return",
          "unknown_value", "unknown_effect", "unknown_predicate", "unknown_flag", "external_exit",
          "noreturn_returned", "stack_snapshot", "unknown_snapshot"})
        remember(name);
    for (const auto &value : result.values) {
        tick();
        if (!value.aliasEligible || !value.id || value.id >= bindings->aliases.size() ||
            (value.anchor.kind != ValueAnchorKind::Definition &&
             value.anchor.kind != ValueAnchorKind::EntryParameter))
            continue;
        const auto found =
            std::find_if(annotations.begin(), annotations.end(),
                         [&](const auto &item) { tick(); return item.anchor == value.anchor; });
        if (found == annotations.end() || !ValueAnnotationNameValid(found->name) ||
            names.count(found->name))
            continue;
        remember(found->name);
        bindings->aliases[value.id] = found->name;
    }
    tick(bindings->aliases.size());
    if (bindings->aliases == result.presentationBindings->aliases)
        return false;
    DecompResult rendered;
    DecompileOutputStatus status;
    auto renderControl = control;
    renderControl.limits.work = remaining;
    if (!TryRenderDataFlowGeneralPresentation(model, result.language == DecompileLanguage::Python,
                                              rendered, status, renderControl, bindings.get()))
        throw DecompileOutputRefusal(status);
    tick();
    DecompResult updated = result;
    updated.presentationBindings = std::move(bindings);
    updated.text = std::move(rendered.text);
    updated.lineVA = std::move(rendered.lineVA);
    updated.lineOrigins = std::move(rendered.lineOrigins);
    updated.lineOriginSets = std::move(rendered.lineOriginSets);
    updated.tokenRanges = std::move(rendered.tokenRanges);
    updated.calleeLinks = std::move(rendered.calleeLinks);
    updated.outputTokensOwned = rendered.outputTokensOwned;
    updated.registerNames = std::move(rendered.registerNames);
    if (updated.incompleteWarningPresent) {
        updated.incompleteWarningPresent = false;
        PrependDecompileWarning(updated);
    }
    for (auto &value : updated.values) {
        tick();
        if (!value.id || value.id >= updated.presentationBindings->aliases.size())
            continue;
        const auto &alias = updated.presentationBindings->aliases[value.id];
        value.analystNamed = !alias.empty();
        value.displayName = alias.empty() ? value.generatedName : alias;
    }
    tick();
    if (EstimateDecompileResultBytes(updated) > control.limits.retainedBytes)
        throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    result = std::move(updated);
    return true;
}
} // namespace ds
