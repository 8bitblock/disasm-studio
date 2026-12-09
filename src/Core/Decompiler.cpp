#include "Decompiler.h"
#include "DataFlowPresentation.h"
#include "DecompilePresentation.h"
#include "DecompileOutputWriter.h"
#include "DataFlow.h"
#include "DataFlowTyped.h"
#include "FunctionPrototype.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <iterator>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ds {

namespace { void bindDecompileValueTokens(DecompResult& result, size_t budget = 200000); }

const char* DecompileRepresentationLevelName(DecompileRepresentationLevel level) {
    switch (level) {
        case DecompileRepresentationLevel::Low: return "Low";
        case DecompileRepresentationLevel::Mid: return "Mid";
        case DecompileRepresentationLevel::High: return "High";
        case DecompileRepresentationLevel::LegacyOptions: return "Legacy options";
    }
    return "Unknown";
}

DecompileRepresentationLevel EffectiveDecompileRepresentationLevel(
        const DecompileOptions& options) {
    if (options.representation != DecompileRepresentationLevel::LegacyOptions)
        return options.representation;
    if (!options.deepDataFlow) return DecompileRepresentationLevel::Low;
    if (!options.prettyNames && !options.foldTemps && !options.conditionGloss)
        return DecompileRepresentationLevel::Mid;
    return DecompileRepresentationLevel::High;
}

DecompileIRFunction BuildNormalizedDecompilerIR(
        const ControlFlowGraph& graph, const DecompileTarget& target,
        const std::function<bool()>& cancelled) {
    auto cancelledResult = [&]() {
        DecompileIRFunction stopped;
        stopped.architecture = target.architecture; stopped.abi = target.abi; stopped.entry = graph.funcStart;
        stopped.complete = false; stopped.incompleteReason = "decompilation cancelled";
        return stopped;
    };
    if (cancelled && cancelled()) return cancelledResult();
    DecompileIRFunction result;
    result.architecture = target.architecture;
    result.abi = target.abi;
    result.entry = graph.funcStart;
    result.complete = graph.complete;
    result.incompleteReason = graph.incompleteReason;
    result.roots = graph.roots;
    result.diagnostics = graph.diagnostics;
    result.decodedBytes = graph.decodedBytes;
    result.decodedInstructions = graph.decodedInstructions;
    result.blocks.resize(graph.blocks.size());
    if (graph.blocks.empty()) return result;
    if (cancelled && cancelled()) return cancelledResult();

    using ValueId = DecompileIRValueId;
    struct PlannedOperation {
        std::unordered_map<std::string, ValueId> definitions;
    };
    std::vector<std::vector<PlannedOperation>> plans(graph.blocks.size());
    std::vector<std::unordered_map<std::string, ValueId>> lastDefinitions(
        graph.blocks.size());
    std::unordered_map<std::string, RegisterSlice> locations;
    const std::string abiReturnRegister = target.abi != DecompileABI::Unknown &&
        (target.architecture == Arch::X86 || target.architecture == Arch::X64)
        ? (target.architecture == Arch::X64 ? "rax" : "eax") : "";

    const auto addUnique = [](std::vector<ValueId>& values, ValueId value) {
        if (value && std::find(values.begin(), values.end(), value) == values.end())
            values.push_back(value);
    };
    auto addLocation = [&](RegisterSlice slice) {
        if (slice.storage.empty() || slice.constantZero) return;
        RegisterSlice& known = locations[slice.storage];
        if (known.storage.empty()) {
            known = DescribeRegisterSlice(slice.storage, 0, target.architecture);
            if (known.storage.empty()) known.storage = slice.storage;
            if (known.name.empty()) known.name = slice.storage;
        }
        if (slice.widthBits > known.widthBits) known.widthBits = slice.widthBits;
    };
    const auto flagRegister = [](std::string name) {
        std::transform(name.begin(), name.end(), name.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return name == "flags" || name == "eflags" || name == "rflags" ||
               name == "cpsr" || name == "apsr" || name == "nzcv";
    };

    // First retain one normalized machine operation per instruction and collect
    // every canonical storage name before unknown-effect barriers are expanded.
    for (size_t blockIndex = 0; blockIndex < graph.blocks.size(); ++blockIndex) {
        if (cancelled && cancelled()) return cancelledResult();
        const BasicBlock& sourceBlock = graph.blocks[blockIndex];
        DecompileIRBlock& block = result.blocks[blockIndex];
        block.start = sourceBlock.start;
        auto& control = block.control;
        control.captured = true; control.end = sourceBlock.end;
        control.transferIndex = sourceBlock.transferIndex;
        control.isReturn = sourceBlock.isReturn; control.isNoReturnCall = sourceBlock.isNoReturnCall;
        control.isUncond = sourceBlock.isUncond; control.isSwitch = sourceBlock.isSwitch;
        control.fallthroughTarget = sourceBlock.fallthroughTarget;
        control.fallthroughTargetValid = sourceBlock.fallthroughTargetValid;
        control.switchDefaultTarget = sourceBlock.switchDefaultTarget;
        control.switchDefaultTargetValid = sourceBlock.switchDefaultTargetValid;
        control.legacyCaseTargets = sourceBlock.caseTargets;
        for (const auto& item : sourceBlock.switchCases)
            control.switchCases.push_back({item.value, item.target, item.targetValid});
        if (sourceBlock.transferIndex < sourceBlock.insns.size()) {
            const auto& transfer = sourceBlock.insns[sourceBlock.transferIndex];
            control.flow = transfer.flow.kind; control.delaySlots = transfer.flow.delaySlots;
            control.directTargetValid = TryGetDirectTarget(transfer, control.directTarget);
        }
        for (size_t successor : sourceBlock.succ) {
            if (successor >= graph.blocks.size()) continue;
            block.successors.push_back(successor);
            result.blocks[successor].predecessors.push_back(blockIndex);
        }
        block.operations.reserve(sourceBlock.insns.size());
        plans[blockIndex].resize(sourceBlock.insns.size());
        for (size_t instructionIndex = 0;
             instructionIndex < sourceBlock.insns.size(); ++instructionIndex) {
            const Instruction& instruction = sourceBlock.insns[instructionIndex];
            DecompileIROperation operation;
            operation.blockIndex = blockIndex;
            operation.instructionIndex = instructionIndex;
            operation.machine = LiftInstructionSemantics(
                instruction, target.architecture, target.abi);
            operation.optimizationBarrier =
                operation.machine.opcode == IntermediateOpcode::Unknown ||
                operation.machine.unknownRegisterEffects ||
                operation.machine.unknownMemoryEffects ||
                operation.machine.unknownFlagEffects;
            operation.directCalleeValid = InstructionIsCall(instruction) &&
                TryGetDirectTarget(instruction, operation.directCallee);
            operation.noReturnCall = sourceBlock.isNoReturnCall && instructionIndex == sourceBlock.transferIndex;
            if (operation.machine.opcode == IntermediateOpcode::Call &&
                (target.architecture == Arch::X86 || target.architecture == Arch::X64)) {
                addLocation(DescribeRegisterSlice(target.architecture == Arch::X86 ? "eax" : "rax", 0, target.architecture));
                if (target.architecture == Arch::X64 && target.abi != DecompileABI::Unknown)
                    for (const char* name : {"rcx", "rdx", "r8", "r9", "rsi", "rdi"})
                        addLocation(DescribeRegisterSlice(name, 0, target.architecture));
            }
            for (const IntermediateOperand& operand : operation.machine.operands) {
                if (operand.decoded.kind == OperandKind::Register) addLocation(operand.reg);
                else if (operand.decoded.kind == OperandKind::Memory) {
                    for (const std::string* name : {
                            &operand.decoded.segmentRegister,
                            &operand.decoded.baseRegister,
                            &operand.decoded.indexRegister }) {
                        if (!name->empty())
                            addLocation(DescribeRegisterSlice(*name, 0, target.architecture));
                    }
                }
            }
            for (const std::string& name : operation.machine.registersRead)
                if (!flagRegister(name))
                    addLocation(DescribeRegisterSlice(name, 0, target.architecture));
            for (const std::string& name : operation.machine.registersWritten)
                if (!flagRegister(name))
                    addLocation(DescribeRegisterSlice(name, 0, target.architecture));
            if (operation.machine.opcode == IntermediateOpcode::Return && !abiReturnRegister.empty())
                addLocation(DescribeRegisterSlice(abiReturnRegister, 0, target.architecture));
            block.operations.push_back(std::move(operation));
        }
    }

    auto sourceOrigin = [](const IntermediateOperation& operation) {
        return SourceOrigin{operation.sourceVA, true,
                            SourceOriginGranularity::Instruction};
    };
    auto createValue = [&](DecompileIRValue value) {
        value.id = static_cast<ValueId>(result.values.size() + 1);
        result.values.push_back(std::move(value));
        return static_cast<ValueId>(result.values.size());
    };
    auto valueAt = [&](ValueId id) -> DecompileIRValue& {
        return result.values[static_cast<size_t>(id - 1)];
    };
    auto fullLocation = [&](const std::string& storage) {
        auto found = locations.find(storage);
        if (found != locations.end()) return found->second;
        RegisterSlice slice = DescribeRegisterSlice(storage, 0, target.architecture);
        if (slice.name.empty()) slice.name = storage;
        if (slice.storage.empty()) slice.storage = storage;
        return slice;
    };

    constexpr const char* kMemory = "$memory";
    constexpr const char* kFlags = "$flags";
    auto definitionValue = [&](const std::string& state,
                               const IntermediateOperation& machine) {
        DecompileIRValue value;
        value.origin = sourceOrigin(machine);
        value.signedness = machine.signedness;
        value.widthBits = machine.widthBits;
        if (state == kMemory) {
            value.kind = DecompileIRValueKind::MemoryVersion;
            value.memoryState = true;
        } else if (state == kFlags) {
            value.kind = DecompileIRValueKind::FlagVersion;
            value.flagState = true;
        } else {
            value.kind = machine.unknownRegisterEffects
                       ? DecompileIRValueKind::Undefined
                       : (machine.predicated || machine.opcode == IntermediateOpcode::Select
                          ? DecompileIRValueKind::Predicated
                          : DecompileIRValueKind::InstructionResult);
            value.location = fullLocation(state);
            value.hasRegisterLocation = true;
            if (!value.widthBits) value.widthBits = value.location.widthBits;
        }
        return createValue(std::move(value));
    };

    // Preallocate definitions so loop/phi edges can refer to a stable value id
    // before operation inputs are filled.
    for (size_t blockIndex = 0; blockIndex < result.blocks.size(); ++blockIndex) {
        if (cancelled && cancelled()) return cancelledResult();
        DecompileIRBlock& block = result.blocks[blockIndex];
        for (size_t operationIndex = 0;
             operationIndex < block.operations.size(); ++operationIndex) {
            DecompileIROperation& operation = block.operations[operationIndex];
            PlannedOperation& plan = plans[blockIndex][operationIndex];
            std::vector<std::string> writes;
            for (const IntermediateOperand& operand : operation.machine.operands) {
                if (operand.decoded.kind != OperandKind::Register ||
                    !OperandWrites(operand.decoded.access) || operand.reg.discardWrites)
                    continue;
                if (std::find(writes.begin(), writes.end(), operand.reg.storage) == writes.end())
                    writes.push_back(operand.reg.storage);
            }
            for (const std::string& name : operation.machine.registersWritten) {
                if (flagRegister(name)) continue;
                const RegisterSlice slice = DescribeRegisterSlice(name, 0, target.architecture);
                if (slice.storage.empty() || slice.discardWrites) continue;
                if (std::find(writes.begin(), writes.end(), slice.storage) == writes.end())
                    writes.push_back(slice.storage);
            }
            if (operation.machine.unknownRegisterEffects) {
                for (const auto& location : locations)
                    if (std::find(writes.begin(), writes.end(), location.first) == writes.end())
                        writes.push_back(location.first);
            }
            for (const std::string& storage : writes) {
                const ValueId id = definitionValue(storage, operation.machine);
                plan.definitions.emplace(storage, id);
                lastDefinitions[blockIndex][storage] = id;
            }
            if (operation.machine.writesMemory || operation.machine.unknownMemoryEffects) {
                const ValueId id = definitionValue(kMemory, operation.machine);
                plan.definitions.emplace(kMemory, id);
                lastDefinitions[blockIndex][kMemory] = id;
            }
            if (operation.machine.flagsWritten || operation.machine.unknownFlagEffects) {
                const ValueId id = definitionValue(kFlags, operation.machine);
                plan.definitions.emplace(kFlags, id);
                lastDefinitions[blockIndex][kFlags] = id;
            }
        }
    }

    std::vector<char> roots(result.blocks.size(), 0), reachable(result.blocks.size(), 0);
    auto markRoot = [&](uint64_t address) {
        for (size_t i = 0; i < result.blocks.size(); ++i)
            if (result.blocks[i].start == address) roots[i] = 1;
    };
    markRoot(graph.funcStart);
    for (uint64_t root : graph.roots) markRoot(root);
    if (std::find(roots.begin(), roots.end(), 1) == roots.end()) roots[0] = 1;
    auto cover = [&](size_t root) {
        std::vector<size_t> work{root};
        while (!work.empty()) {
            const size_t block = work.back();
            work.pop_back();
            if (block >= reachable.size() || reachable[block]) continue;
            reachable[block] = 1;
            for (size_t successor : result.blocks[block].successors)
                if (!reachable[successor]) work.push_back(successor);
        }
    };
    for (size_t i = 0; i < roots.size(); ++i) if (roots[i]) {
        result.blocks[i].control.root = true; cover(i);
    }
    for (size_t i = 0; i < roots.size(); ++i) {
        if (reachable[i]) continue;
        roots[i] = 1;
        result.blocks[i].control.root = true;
        result.blocks[i].control.retainedIsland = true;
        cover(i);
    }

    std::unordered_map<std::string, ValueId> undefinedValues;
    std::unordered_map<std::string, ValueId> constantValues;
    auto undefinedFor = [&](const std::string& state) {
        const auto found = undefinedValues.find(state);
        if (found != undefinedValues.end()) return found->second;
        DecompileIRValue value;
        value.kind = DecompileIRValueKind::Undefined;
        if (state == kMemory) value.memoryState = true;
        else if (state == kFlags) value.flagState = true;
        else {
            value.location = fullLocation(state);
            value.hasRegisterLocation = true;
            value.widthBits = value.location.widthBits;
        }
        const ValueId id = createValue(std::move(value));
        undefinedValues.emplace(state, id);
        return id;
    };
    auto constantFor = [&](uint64_t constant, uint16_t width) {
        const std::string key = std::to_string(width) + ":" + std::to_string(constant);
        const auto found = constantValues.find(key);
        if (found != constantValues.end()) return found->second;
        DecompileIRValue value;
        value.kind = DecompileIRValueKind::Constant;
        value.widthBits = width;
        value.constant = constant;
        value.constantValid = true;
        const ValueId id = createValue(std::move(value));
        constantValues.emplace(key, id);
        return id;
    };

    std::vector<std::unordered_map<std::string, ValueId>> entryValues(
        result.blocks.size());
    std::vector<std::unordered_set<std::string>> resolving(result.blocks.size());
    auto makePhi = [&](size_t blockIndex, const std::string& state) {
        DecompileIRValue value;
        value.kind = DecompileIRValueKind::Phi;
        if (state == kMemory) value.memoryState = true;
        else if (state == kFlags) value.flagState = true;
        else {
            value.location = fullLocation(state);
            value.hasRegisterLocation = true;
            value.widthBits = value.location.widthBits;
        }
        const ValueId id = createValue(std::move(value));
        entryValues[blockIndex][state] = id;
        result.blocks[blockIndex].entryPhis.push_back(id);
        return id;
    };
    auto entryValue = [&](size_t rootBlock, const std::string& state) -> ValueId {
        if (const auto memo = entryValues[rootBlock].find(state);
            memo != entryValues[rootBlock].end())
            return memo->second;

        enum class FrameKind : uint8_t { EnterBlock, SinglePredResume, MultiPredStep };
        struct Frame {
            FrameKind kind = FrameKind::EnterBlock;
            size_t blockIndex = 0;
            size_t predBlock = 0;
            size_t nextPredIdx = 0;
            ValueId phi = 0;
            bool awaitingIncoming = false;
        };

        std::vector<Frame> stack;
        stack.push_back({FrameKind::EnterBlock, rootBlock, 0, 0, 0, false});
        ValueId retVal = 0;

        auto pushExitValue = [&](size_t blockIndex) {
            const auto definition = lastDefinitions[blockIndex].find(state);
            if (definition != lastDefinitions[blockIndex].end()) {
                retVal = definition->second;
                return;
            }
            stack.push_back({FrameKind::EnterBlock, blockIndex, 0, 0, 0, false});
        };

        while (!stack.empty()) {
            Frame& f = stack.back();
            if (f.kind == FrameKind::EnterBlock) {
                const size_t blockIndex = f.blockIndex;
                if (const auto memo = entryValues[blockIndex].find(state);
                    memo != entryValues[blockIndex].end()) {
                    retVal = memo->second;
                    stack.pop_back();
                    continue;
                }

                const bool external = roots[blockIndex] != 0;
                const auto& preds = result.blocks[blockIndex].predecessors;
                const size_t sourceCount = preds.size() + (external ? 1u : 0u);
                if (!sourceCount) {
                    const ValueId value = undefinedFor(state);
                    entryValues[blockIndex][state] = value;
                    retVal = value;
                    stack.pop_back();
                    continue;
                }
                if (sourceCount == 1 && !external) {
                    if (!resolving[blockIndex].insert(state).second) {
                        retVal = makePhi(blockIndex, state);
                        stack.pop_back();
                        continue;
                    }
                    const size_t pred = preds.front();
                    f.kind = FrameKind::SinglePredResume;
                    f.predBlock = pred;
                    pushExitValue(pred);
                    continue;
                }

                // Publish the phi before following back-edges so cyclic inputs resolve
                // to this exact merge value rather than relying on an iteration cap.
                const ValueId phi = makePhi(blockIndex, state);
                if (external) {
                    const ValueId incoming = undefinedFor(state);
                    valueAt(phi).phiInputs.push_back({blockIndex, true, incoming});
                    addUnique(valueAt(phi).inputs, incoming);
                }
                f.kind = FrameKind::MultiPredStep;
                f.phi = phi;
                f.nextPredIdx = 0;
                f.awaitingIncoming = false;
                continue;
            }

            if (f.kind == FrameKind::SinglePredResume) {
                const size_t blockIndex = f.blockIndex;
                const size_t pred = f.predBlock;
                const ValueId value = retVal;
                stack.pop_back();
                resolving[blockIndex].erase(state);
                // A back-edge may have published this single-predecessor Phi while
                // the predecessor was being resolved. Complete that exact identity;
                // replacing the memo leaves the loop's earlier references empty.
                if (const auto pending = entryValues[blockIndex].find(state);
                    pending != entryValues[blockIndex].end()) {
                    const ValueId phi = pending->second;
                    valueAt(phi).phiInputs.push_back({pred, false, value});
                    addUnique(valueAt(phi).inputs, value);
                    retVal = phi;
                } else {
                    entryValues[blockIndex][state] = value;
                    retVal = value;
                }
                continue;
            }

            // FrameKind::MultiPredStep
            const size_t blockIndex = f.blockIndex;
            const auto& preds = result.blocks[blockIndex].predecessors;
            if (f.awaitingIncoming) {
                const size_t prevPred = preds[f.nextPredIdx - 1];
                valueAt(f.phi).phiInputs.push_back({prevPred, false, retVal});
                addUnique(valueAt(f.phi).inputs, retVal);
                f.awaitingIncoming = false;
            }
            if (f.nextPredIdx < preds.size()) {
                const size_t pred = preds[f.nextPredIdx++];
                f.awaitingIncoming = true;
                pushExitValue(pred);
                continue;
            }
            retVal = f.phi;
            stack.pop_back();
        }
        return retVal;
    };

    auto sliceForName = [&](const std::string& name) {
        return DescribeRegisterSlice(name, 0, target.architecture);
    };
    auto isFullWrite = [&](const RegisterSlice& slice) {
        const RegisterSlice storage = fullLocation(slice.storage);
        return slice.zeroExtendsStorage ||
               (slice.offsetBits == 0 && slice.widthBits && storage.widthBits &&
                slice.widthBits >= storage.widthBits);
    };

    // Bind every operand/access to reaching value ids and populate definition
    // inputs. No expression text participates in this stage.
    for (size_t blockIndex = 0; blockIndex < result.blocks.size(); ++blockIndex) {
        if (cancelled && cancelled()) return cancelledResult();
        DecompileIRBlock& block = result.blocks[blockIndex];
        std::unordered_map<std::string, ValueId> current;
        auto state = [&](const std::string& key) {
            const auto found = current.find(key);
            if (found != current.end()) return found->second;
            const ValueId value = entryValue(blockIndex, key);
            current.emplace(key, value);
            return value;
        };
        for (size_t operationIndex = 0;
             operationIndex < block.operations.size(); ++operationIndex) {
            DecompileIROperation& operation = block.operations[operationIndex];
            PlannedOperation& plan = plans[blockIndex][operationIndex];
            std::unordered_map<std::string, ValueId> incomingRegisters;
            auto rememberIncoming = [&](const RegisterSlice& slice) {
                if (slice.storage.empty() || slice.constantZero || slice.discardWrites)
                    return;
                if (incomingRegisters.find(slice.storage) == incomingRegisters.end())
                    incomingRegisters.emplace(slice.storage, state(slice.storage));
            };
            const bool conditionalMove = operation.machine.opcode == IntermediateOpcode::Select &&
                operation.machine.x86SelectCondition != X86SelectCondition::Unknown;
            // Resolve all true reads before applying any destination write. This
            // matters for read/write operands and forms such as ldr x1, [x1],
            // where decoder operand order lists the destination first.
            for (const IntermediateOperand& operand : operation.machine.operands) {
                if (operand.decoded.kind == OperandKind::Register) {
                    if (OperandReads(operand.decoded.access) ||
                        (OperandWrites(operand.decoded.access) &&
                         (operation.machine.predicated || conditionalMove || !isFullWrite(operand.reg))))
                        rememberIncoming(operand.reg);
                } else if (operand.decoded.kind == OperandKind::Memory) {
                    rememberIncoming(sliceForName(operand.decoded.segmentRegister));
                    rememberIncoming(sliceForName(operand.decoded.baseRegister));
                    rememberIncoming(sliceForName(operand.decoded.indexRegister));
                }
            }
            for (const std::string& name : operation.machine.registersRead)
                if (!flagRegister(name)) rememberIncoming(sliceForName(name));
            std::unordered_map<std::string, size_t> bindingByName;
            auto bindingFor = [&](RegisterSlice slice) -> DecompileIRRegisterBinding& {
                const std::string key = slice.name + ":" +
                    std::to_string(slice.offsetBits) + ":" +
                    std::to_string(slice.widthBits);
                const auto found = bindingByName.find(key);
                if (found != bindingByName.end()) return operation.registers[found->second];
                const size_t index = operation.registers.size();
                operation.registers.push_back({std::move(slice)});
                bindingByName.emplace(key, index);
                return operation.registers.back();
            };
            auto bindRegister = [&](RegisterSlice slice, bool reads, bool writes) {
                if (slice.name.empty()) return;
                DecompileIRRegisterBinding& binding = bindingFor(slice);
                binding.reads |= reads;
                binding.writes |= writes && !slice.discardWrites;
                if (reads) {
                    ValueId input = slice.constantZero
                                  ? constantFor(0, slice.widthBits) : 0;
                    if (!input) {
                        const auto incoming = incomingRegisters.find(slice.storage);
                        input = incoming != incomingRegisters.end()
                              ? incoming->second : state(slice.storage);
                    }
                    if (!binding.input) binding.input = input;
                    addUnique(operation.inputs, input);
                }
                if (writes && !slice.discardWrites) {
                    const auto definition = plan.definitions.find(slice.storage);
                    if (definition == plan.definitions.end()) return;
                    binding.output = definition->second;
                    const bool preserve = operation.machine.predicated || conditionalMove || !isFullWrite(slice);
                    binding.preservesUnwrittenBits |= preserve;
                    if (preserve) {
                        const auto incoming = incomingRegisters.find(slice.storage);
                        const ValueId old = incoming != incomingRegisters.end()
                                          ? incoming->second : state(slice.storage);
                        if (!binding.input) binding.input = old;
                        addUnique(operation.inputs, old);
                        addUnique(valueAt(binding.output).inputs, old);
                    }
                    current[slice.storage] = binding.output;
                    addUnique(operation.outputs, binding.output);
                }
            };
            auto bindAddressRegister = [&](const std::string& name) {
                if (name.empty() || flagRegister(name)) return;
                bindRegister(sliceForName(name), true, false);
            };

            for (const IntermediateOperand& operand : operation.machine.operands) {
                if (operand.decoded.kind == OperandKind::Register) {
                    // A register CMOV selects its incoming destination on the
                    // false arm even when raw decoder access is Write-only.
                    // Keep that semantic use out of machine.registersRead.
                    bindRegister(operand.reg,
                                 OperandReads(operand.decoded.access) ||
                                     (conditionalMove && OperandWrites(operand.decoded.access)),
                                 OperandWrites(operand.decoded.access));
                } else if (operand.decoded.kind == OperandKind::Immediate) {
                    addUnique(operation.inputs,
                              constantFor(operand.decoded.immediate,
                                          operand.decoded.widthBits));
                } else if (operand.decoded.kind == OperandKind::Memory) {
                    bindAddressRegister(operand.decoded.segmentRegister);
                    bindAddressRegister(operand.decoded.baseRegister);
                    bindAddressRegister(operand.decoded.indexRegister);
                }
            }
            for (const std::string& name : operation.machine.registersRead)
                if (!flagRegister(name)) bindRegister(sliceForName(name), true, false);
            // RET does not read the return register in the ISA. The known
            // calling convention nevertheless consumes its value at function
            // exit, matching the rendered return expression. Keep this logical
            // ABI use out of machine.registersRead (the decoder's raw effects).
            if (operation.machine.opcode == IntermediateOpcode::Return && !abiReturnRegister.empty())
                bindRegister(sliceForName(abiReturnRegister), true, false);
            for (const std::string& name : operation.machine.registersWritten)
                if (!flagRegister(name)) bindRegister(sliceForName(name), false, true);
            if (operation.machine.opcode == IntermediateOpcode::Call) {
                // Capture before unknown clobbers update current. No raw ISA
                // read or optimization-barrier fact is changed by this list.
                for (const auto& location : locations) {
                    const auto& name = location.first;
                    const bool sysv = target.abi == DecompileABI::SysV64;
                    const bool known = target.abi != DecompileABI::Unknown;
                    const bool argument = known && target.architecture == Arch::X64 &&
                        (name == "rcx" || name == "rdx" || name == "r8" || name == "r9" ||
                         (sysv && (name == "rsi" || name == "rdi")));
                    const bool volatileGpr = name == "rax" || name == "eax" ||
                        name == "rcx" || name == "ecx" || name == "rdx" || name == "edx" ||
                        name == "r8" || name == "r9" || name == "r10" || name == "r11" ||
                        (sysv && (name == "rsi" || name == "rdi"));
                    const bool preserved = known && !volatileGpr;
                    if (!argument && !preserved) continue;
                    const auto definition = plan.definitions.find(name);
                    if (definition == plan.definitions.end()) continue;
                    operation.callInputs.push_back({location.second, state(name), definition->second,
                                                    argument, preserved});
                }
                std::sort(operation.callInputs.begin(), operation.callInputs.end(),
                    [](const auto& a, const auto& b) { return a.slice.storage < b.slice.storage; });
            }
            // Unknown register effects are explicit full-storage clobbers. The
            // preallocated Undefined values must become the reaching state even
            // when the decoder did not enumerate an ABI call-clobber set.
            if (operation.machine.unknownRegisterEffects) {
                for (const auto& location : locations) {
                    const auto definition = plan.definitions.find(location.first);
                    if (definition == plan.definitions.end()) continue;
                    const auto reaching = current.find(location.first);
                    if (reaching != current.end() && reaching->second == definition->second)
                        continue;
                    DecompileIRRegisterBinding& binding = bindingFor(location.second);
                    binding.writes = true;
                    binding.output = definition->second;
                    current[location.first] = definition->second;
                    addUnique(operation.outputs, definition->second);
                }
            }

            if (operation.machine.readsMemory || operation.machine.unknownMemoryEffects) {
                operation.memoryInput = state(kMemory);
                addUnique(operation.inputs, operation.memoryInput);
            }
            const auto memoryDefinition = plan.definitions.find(kMemory);
            if (memoryDefinition != plan.definitions.end()) {
                operation.memoryOutput = memoryDefinition->second;
                if (!operation.memoryInput) operation.memoryInput = state(kMemory);
                addUnique(operation.inputs, operation.memoryInput);
                addUnique(valueAt(operation.memoryOutput).inputs, operation.memoryInput);
                current[kMemory] = operation.memoryOutput;
                addUnique(operation.outputs, operation.memoryOutput);
            }

            if (operation.machine.flagsRead || operation.machine.conditionDependent ||
                operation.machine.unknownFlagEffects) {
                operation.flagsInput = state(kFlags);
                addUnique(operation.inputs, operation.flagsInput);
            }
            const auto flagsDefinition = plan.definitions.find(kFlags);
            if (flagsDefinition != plan.definitions.end()) {
                operation.flagsOutput = flagsDefinition->second;
                if (operation.flagsInput)
                    addUnique(valueAt(operation.flagsOutput).inputs, operation.flagsInput);
                current[kFlags] = operation.flagsOutput;
                addUnique(operation.outputs, operation.flagsOutput);
            }
            if (operation.machine.conditionDependent) {
                operation.predicate = operation.flagsInput ? operation.flagsInput : state(kFlags);
                addUnique(operation.inputs, operation.predicate);
            }

            for (ValueId output : operation.outputs) {
                DecompileIRValue& value = valueAt(output);
                for (ValueId input : operation.inputs) addUnique(value.inputs, input);
            }
        }
    }
    return result;
}

namespace {

// ----------------------------------------------------------- operand lift ---

static std::string trim(const std::string& x) {
    size_t s = x.find_first_not_of(" \t");
    size_t e = x.find_last_not_of(" \t");
    return s == std::string::npos ? std::string() : x.substr(s, e - s + 1);
}

static std::string stripOperandSize(const std::string& operand) {
    std::string value = trim(operand);
    std::string lowered = value;
    for (char& c : lowered) c = static_cast<char>(std::tolower((unsigned char)c));
    static const char* prefixes[] = {
        "zmmword ptr ", "ymmword ptr ", "xmmword ptr ", "tbyte ptr ",
        "qword ptr ", "dword ptr ", "word ptr ", "byte ptr ",
    };
    for (const char* prefix : prefixes) {
        const size_t length = std::strlen(prefix);
        if (lowered.compare(0, length, prefix) == 0)
            return trim(value.substr(length));
    }
    return value;
}

static uint16_t textualOperandWidth(const std::string& operand) {
    std::string value = trim(operand);
    for (char& c : value) c = static_cast<char>(std::tolower((unsigned char)c));
    if (value.rfind("qword ptr ", 0) == 0) return 64;
    if (value.rfind("dword ptr ", 0) == 0) return 32;
    if (value.rfind("word ptr ", 0) == 0) return 16;
    if (value.rfind("byte ptr ", 0) == 0) return 8;
    static const char* r8[] = { "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh",
                                "sil", "dil", "bpl", "spl" };
    static const char* r16[] = { "ax", "bx", "cx", "dx", "si", "di", "bp", "sp" };
    static const char* r32[] = { "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp" };
    for (const char* reg : r8) if (value == reg) return 8;
    for (const char* reg : r16) if (value == reg) return 16;
    for (const char* reg : r32) if (value == reg) return 32;
    if (value.size() > 2 && value[0] == 'r') {
        if (value.back() == 'b') return 8;
        if (value.back() == 'w') return 16;
        if (value.back() == 'd') return 32;
    }
    return 64;
}

// Turn [mem] into *(mem) so operands read like C. Decoder size qualifiers are
// type metadata, not expression text; leaving `byte ptr` in Python is invalid.
static std::string cOperand(const std::string& s) {
    const std::string value = stripOperandSize(s);
    std::string o;
    for (char c : value) { if (c == '[') o += "*("; else if (c == ']') o += ')'; else o += c; }
    return o;
}

// Canonical dependency key for the integer-register aliases used by the raw
// (non-data-flow) lifter. EAX/AX/AL/AH all name the same mutable storage for
// provenance purposes; keeping their formatted spellings separate can reuse a
// comparison expression after a partial-register write.
static std::string rawRegisterDependency(std::string token) {
    for (char& c : token) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    static const char* aliases[8][5] = {
        {"rax","eax","ax","al","ah"}, {"rcx","ecx","cx","cl","ch"},
        {"rdx","edx","dx","dl","dh"}, {"rbx","ebx","bx","bl","bh"},
        {"rsp","esp","sp","spl",nullptr}, {"rbp","ebp","bp","bpl",nullptr},
        {"rsi","esi","si","sil",nullptr}, {"rdi","edi","di","dil",nullptr}
    };
    for (int reg = 0; reg < 8; ++reg)
        for (int alias = 0; alias < 5 && aliases[reg][alias]; ++alias)
            if (token == aliases[reg][alias]) return "REG:" + std::to_string(reg);
    if (token.size() >= 2 && token[0] == 'r' && std::isdigit(static_cast<unsigned char>(token[1]))) {
        size_t end = 1;
        while (end < token.size() && std::isdigit(static_cast<unsigned char>(token[end]))) ++end;
        const int reg = std::atoi(token.substr(1, end - 1).c_str());
        const std::string suffix = token.substr(end);
        if (reg >= 8 && reg <= 15 && (suffix.empty() || suffix == "d" || suffix == "w" || suffix == "b"))
            return "REG:" + std::to_string(reg);
    }
    return {};
}

static std::vector<std::string> rawOperandDependencies(const std::string& operand) {
    std::vector<std::string> result;
    std::string token;
    auto flush = [&]() {
        if (token.empty()) return;
        std::string dependency = rawRegisterDependency(token);
        if (!dependency.empty() && std::find(result.begin(), result.end(), dependency) == result.end())
            result.push_back(std::move(dependency));
        token.clear();
    };
    for (size_t i = 0; i <= operand.size(); ++i) {
        const char c = i < operand.size() ? operand[i] : ' ';
        if (std::isalnum(static_cast<unsigned char>(c)) || c == '_') token.push_back(c);
        else flush();
    }
    return result;
}

// Split "a, b" at the first top-level comma (ignoring commas inside []/()).
static bool split2(const std::string& ops, std::string& a, std::string& b) {
    int depth = 0;
    for (size_t i = 0; i < ops.size(); ++i) {
        char c = ops[i];
        if (c == '[' || c == '(') ++depth;
        else if (c == ']' || c == ')') --depth;
        else if (c == ',' && depth == 0) { a = trim(ops.substr(0, i)); b = trim(ops.substr(i + 1)); return true; }
    }
    a = trim(ops);
    return false;
}

// CmpKind / FlagState are shared with the data-flow pass (DataFlow.h): they
// describe what an instruction did to the flags so a following Jcc reads as a
// real condition, and carry the (lhs,rhs) the condition compares.

// Defined further down; forward-declared so liftStmt can render setcc / cmovcc
// (which read the flags a preceding cmp/test set) as real conditions.
static std::string condString(const std::string& mnem, const FlagState& fl, bool negate);

static uint16_t conditionWidth(const Instruction& instruction) {
    for (const TypedOperand& operand : instruction.typedOperands)
        if (operand.widthBits) return operand.widthBits;
    return 0;
}

// Defined in the Python section below; forward-declared so the Structurer's
// condition-gloss post-pass can match an `if (...)` condition's parentheses.
static size_t pyMatchParen(const std::string& s, size_t open);

// Lift one instruction to a C-ish statement. Returns "" for instructions that
// produce no statement (nop, leave, the cmp/test that only set flags). Updates
// `fl` when the instruction sets flags a branch may test.
static std::string liftStmt(const Instruction& in, FlagState& fl,
                            const std::function<std::string(uint64_t)>& nameFor,
                            const std::function<void()>& exchangeProducer = {},
                            const detail::LightweightProducerHooks* producer = nullptr) {
    fl.setSource(in.address);
    // Prefixes carry ordering, repetition, or control-flow semantics that the
    // scalar statement lift does not implement. Preserve the decoded operation
    // in the lightweight path just as the deep data-flow path does.
    if (!in.prefixes.empty() || in.isRepString) {
        fl.clear();
        return "__asm { " + InstructionText(in) + " };";
    }
    const std::string& m = in.mnemonic;
    std::string a, b;
    bool two = split2(in.operands, a, b);
    std::string A = cOperand(a), B = cOperand(b);
    auto flagDependencies = [&]() {
        std::vector<std::string> dependencies;
        auto append = [&](const std::string& operand) {
            for (std::string dependency : rawOperandDependencies(operand))
                if (std::find(dependencies.begin(), dependencies.end(), dependency) == dependencies.end())
                    dependencies.push_back(std::move(dependency));
        };
        append(a); if (two) append(b);
        if (a.find('[') != std::string::npos || b.find('[') != std::string::npos)
            dependencies.push_back("MEM");
        return dependencies;
    };
    auto invalidateDestination = [&](const std::string& destination, bool memory) {
        if (memory) { fl.invalidateDependency("MEM"); return; }
        for (const std::string& dependency : rawOperandDependencies(destination))
            fl.invalidateDependency(dependency);
    };
    auto destinationAliasesSource = [&]() {
        if (!two || a.find('[') != std::string::npos || b.find('[') != std::string::npos)
            return false;
        const std::vector<std::string> left = rawOperandDependencies(a);
        const std::vector<std::string> right = rawOperandDependencies(b);
        return left.size() == 1 && right.size() == 1 && left.front() == right.front();
    };

    auto callName = [&](uint64_t t) -> std::string {
        const std::string n = nameFor ? nameFor(t) : std::string();
        if (producer && producer->call) producer->call(t, true, n);
        if (!n.empty()) return n;
        char c[32]; std::snprintf(c, sizeof(c), "sub_%llX", (unsigned long long)t); return c;
    };

    // The implicit accumulator:remainder pair for one-operand mul/imul/div/idiv,
    // picked from the operand's width (defaults to the 64-bit rdx:rax pair).
    auto accumulatorWidth = [&]() -> uint16_t {
        const uint16_t typed = conditionWidth(in);
        if (typed <= 8 && typed) return 8;
        if (typed <= 16 && typed) return 16;
        if (typed <= 32 && typed) return 32;
        if (typed) return 64;

        std::string t = a;
        for (char& c : t) c = (char)std::tolower((unsigned char)c);
        if (t.find("qword ptr") != std::string::npos) return 64;
        if (t.find("dword ptr") != std::string::npos) return 32;
        if (t.find("word ptr")  != std::string::npos) return 16;
        if (t.find("byte ptr")  != std::string::npos) return 8;
        const bool re = t.size() > 2 && t[0] == 'r';
        if (t=="eax"||t=="ebx"||t=="ecx"||t=="edx"||t=="esi"||t=="edi"||
            t=="ebp"||t=="esp"||(re && t.back()=='d')) return 32;
        if (t=="ax"||t=="bx"||t=="cx"||t=="dx"||t=="si"||t=="di"||
            t=="bp"||t=="sp"||(re && t.back()=='w')) return 16;
        if (t=="al"||t=="bl"||t=="cl"||t=="dl"||t=="ah"||t=="bh"||
            t=="ch"||t=="dh"||t=="sil"||t=="dil"||t=="bpl"||t=="spl"||
            (re && t.back()=='b')) return 8;
        return 64;
    };
    auto accPair = [&](std::string& lo, std::string& hi) {
        switch (accumulatorWidth()) {
            case 8:  lo = "al";  hi = "ah";  break;
            case 16: lo = "ax";  hi = "dx";  break;
            case 32: lo = "eax"; hi = "edx"; break;
            default: lo = "rax"; hi = "rdx"; break;
        }
    };

    if (m == "mov" || m == "movzx" || m == "movsx" || m == "movsxd" || m == "movabs" ||
        m == "movdqu" || m == "movdqa" || m == "movaps" || m == "movups" || m == "movq" || m == "movd") {
        invalidateDestination(A, a.find('[') != std::string::npos);
        if (!two) return {};
        std::string rhs = B;
        if (m == "movzx" || m == "movsx" || m == "movsxd") {
            uint16_t width = 0;
            if (in.typedOperands.size() > 1) width = in.typedOperands[1].widthBits;
            if (!width) width = m == "movsxd" ? 32 : textualOperandWidth(b);
            width = width <= 8 ? 8 : width <= 16 ? 16 : width <= 32 ? 32 : 64;
            const bool zeroExtend = m == "movzx";
            std::string cast;
            if (zeroExtend) cast = "(unsigned __int" + std::to_string(width) + ")";
            else if (width == 32) cast = "(int)";
            else cast = "(__int" + std::to_string(width) + ")";
            rhs = cast + rhs;
        }
        return A + " = " + rhs + ";";
    }
    if (m == "lea") {
        invalidateDestination(A, false);
        std::string rhs = cOperand(b);
        if (rhs.size() > 3 && rhs.rfind("*(", 0) == 0 && rhs.back() == ')') rhs = rhs.substr(2, rhs.size() - 3);
        return A + " = &(" + rhs + ");";
    }
    if (m == "add")  { fl.clear(); fl.write(destinationAliasesSource() ? static_cast<uint8_t>(kX86FlagZF | kX86FlagSF) : static_cast<uint8_t>(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF), CmpKind::AddResult, A, B, {}, conditionWidth(in), flagDependencies()); return A + " += " + B + ";"; }
    if (m == "sub")  { fl.clear(); fl.write(destinationAliasesSource() ? static_cast<uint8_t>(kX86FlagZF | kX86FlagSF) : static_cast<uint8_t>(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF), CmpKind::SubResult, A, B, {}, conditionWidth(in), flagDependencies()); return A + " -= " + B + ";"; }
    if (m == "and")  { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::LogicResult, A, B, {}, conditionWidth(in), flagDependencies()); return A + " &= " + B + ";"; }
    if (m == "or")   { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::LogicResult, A, B, {}, conditionWidth(in), flagDependencies()); return A + " |= " + B + ";"; }
    if (m == "xor")  { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::LogicResult, A, B, {}, conditionWidth(in), flagDependencies()); return (two && a == b) ? (A + " = 0;") : (A + " ^= " + B + ";"); }
    if (m == "shl" || m == "sal") { fl.clear(); return A + " <<= " + B + ";"; }
    if (m == "shr" || m == "sar") { fl.clear(); return A + " >>= " + B + ";"; }
    if (m == "rol" || m == "ror") {
        fl.clear(); // count-dependent CF/OF are not modeled yet
        std::string amt = two ? B : "1";   // single-operand form rotates by 1
        return A + " = " + (m == "rol" ? "_rotl(" : "_rotr(") + A + ", " + amt + ");";
    }
    if (m == "imul") {
        fl.clear(); // Only CF/OF are defined and need a product-width model.
        // 3-operand: imul dst, src, imm  ->  dst = src * imm;  2-operand: dst *= src.
        std::string s1, s2;
        if (two && split2(b, s1, s2)) return A + " = " + cOperand(s1) + " * " + cOperand(s2) + ";";
        if (two) return A + " *= " + B + ";";
        std::string lo, hi; accPair(lo, hi);                 // 1-operand: rdx:rax = rax * src
        return hi + ":" + lo + " = " + lo + " * " + A + ";";
    }
    if (m == "mul") { fl.clear(); std::string lo, hi; accPair(lo, hi); return hi + ":" + lo + " = " + lo + " * " + A + ";"; }
    if (m == "div" || m == "idiv") {                         // rdx:rax / src -> quotient rax, remainder rdx
        fl.clear();
        std::string lo, hi; accPair(lo, hi);
        const std::string width = std::to_string(accumulatorWidth());
        const std::string kind = m == "idiv" ? "s" : "u";
        char address[24];
        std::snprintf(address, sizeof(address), "%llX", (unsigned long long)in.address);
        const std::string suffix = "_" + std::string(address);
        const std::string highSnapshot = "local_div_hi" + suffix;
        const std::string lowSnapshot = "local_div_lo" + suffix;
        const std::string sourceSnapshot = "local_div_src" + suffix;
        const std::string args = highSnapshot + ", " + lowSnapshot + ", " + sourceSnapshot;
        // Snapshot every input before either architectural output changes. This
        // is essential for DIV AL/AH, whose outputs share AX, and when the
        // divisor aliases an accumulator register.
        return highSnapshot + " = " + hi + "; " + lowSnapshot + " = " + lo + "; " +
               sourceSnapshot + " = " + A + "; " +
               lo + " = " + kind + "div" + width + "(" + args + "); " +
               hi + " = " + kind + "rem" + width + "(" + args + ");";
    }
    if (m == "xchg" && two) { if (exchangeProducer) exchangeProducer(); invalidateDestination(A, a.find('[') != std::string::npos); invalidateDestination(B, b.find('[') != std::string::npos); return "swap(" + A + ", " + B + ");"; }
    if (m == "bswap")       { invalidateDestination(A, false); return A + " = bswap(" + A + ");"; }
    if (m == "inc")  { invalidateDestination(A, a.find('[') != std::string::npos); fl.clear(kX86FlagZF | kX86FlagSF | kX86FlagOF | kX86FlagPF); fl.write(kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::IncResult, A, "", {}, conditionWidth(in), flagDependencies()); return A + "++;"; }
    if (m == "dec")  { invalidateDestination(A, a.find('[') != std::string::npos); fl.clear(kX86FlagZF | kX86FlagSF | kX86FlagOF | kX86FlagPF); fl.write(kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::DecResult, A, "", {}, conditionWidth(in), flagDependencies()); return A + "--;"; }
    if (m == "neg")  { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::NegResult, A, "", {}, conditionWidth(in), flagDependencies()); return A + " = -" + A + ";"; }
    if (m == "not")  { invalidateDestination(A, a.find('[') != std::string::npos); return A + " = ~" + A + ";"; }
    if (m == "nop" || m == "endbr64" || m == "endbr32")
        return std::string();
    if (m == "cmp")  { fl.clear(); fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF, CmpKind::Cmp, A, B, {}, conditionWidth(in), flagDependencies()); return std::string(); }
    if (m == "test") {
        fl.clear();
        fl.write(kX86FlagCF | kX86FlagZF | kX86FlagSF | kX86FlagOF,
                 (two && a == b) ? CmpKind::TestZero : CmpKind::TestAnd,
                 A, (two && a == b) ? std::string() : B, {}, conditionWidth(in), flagDependencies());
        return std::string();
    }
    if (m == "call") {
        fl = {}; // x86 calls do not preserve condition flags
        uint64_t target = 0;
        if (TryGetDirectTarget(in, target)) return callName(target) + "();";
        if (producer && producer->call) producer->call(0, false, {});
        return "(*" + cOperand(in.operands) + ")();";
    }
    // Flag-consuming forms: render against the condition the preceding cmp/test set.
    if (m.size() > 3 && m.rfind("set", 0) == 0) {          // setcc:  dst = (condition)
        if (producer && producer->consumer) producer->consumer(DataFlowPredicateConsumer::Kind::Set, "j" + m.substr(3), fl);
        const std::string condition = condString("j" + m.substr(3), fl, false);
        invalidateDestination(A, a.find('[') != std::string::npos);
        return A + " = (" + condition + ");";
    }
    if (m.size() > 4 && two && m.rfind("cmov", 0) == 0) {  // cmovcc: if (cond) dst = src
        if (producer && producer->consumer) producer->consumer(DataFlowPredicateConsumer::Kind::Move, "j" + m.substr(4), fl);
        const std::string condition = condString("j" + m.substr(4), fl, false);
        invalidateDestination(A, a.find('[') != std::string::npos);
        return "if (" + condition + ") " + A + " = " + B + ";";
    }
    // Anything not modelled: keep it as an inline-asm comment so nothing is lost.
    fl = {}; // an unmodelled instruction may have overwritten flag provenance
    if (in.operands.empty()) return "__asm { " + m + " };";
    return "__asm { " + m + " " + in.operands + " };";
}

// Map a Jcc mnemonic to a C comparison operator (and its negation). Returns
// false for branches we don't model as a relational test.
// Render the condition under which block `m`'s conditional branch is TAKEN.
static std::string condString(const std::string& mnem, const FlagState& fl, bool negate) {
    return RenderX86Condition(mnem, fl, negate);
}

// ------------------------------------------------------------- dominators ---

// Cooper/Harvey/Kennedy iterative dominators. succ is the forward adjacency;
// returns idom[] (idom[entry]==entry, unreachable nodes == -1).
static std::vector<int> computeIdom(int n, const std::vector<std::vector<int>>& succ, int entry) {
    std::vector<int> order;          // postorder
    std::vector<int> postNum(n, -1);
    std::vector<char> seen(n, 0);
    // Iterative DFS for postorder.
    std::vector<std::pair<int, size_t>> stk;
    stk.push_back({ entry, 0 });
    seen[entry] = 1;
    while (!stk.empty()) {
        auto& [node, i] = stk.back();
        if (i < succ[node].size()) {
            int s = succ[node][i++];
            if (s >= 0 && s < n && !seen[s]) { seen[s] = 1; stk.push_back({ s, 0 }); }
        } else {
            postNum[node] = (int)order.size();
            order.push_back(node);
            stk.pop_back();
        }
    }
    std::vector<int> rpo(order.rbegin(), order.rend());

    std::vector<std::vector<int>> preds(n);
    for (int u = 0; u < n; ++u) for (int v : succ[u]) if (v >= 0 && v < n) preds[v].push_back(u);

    std::vector<int> idom(n, -1);
    idom[entry] = entry;
    auto intersect = [&](int a, int b) {
        // Defensive -1 guards: climbing idom[] normally converges at `entry`, but on
        // an irreducible / exit-less (post-)dominator graph a finger can step to a
        // node whose idom is still unset (-1). Bail to the other operand rather than
        // indexing postNum[-1] (out-of-bounds / UB). idom[] only ever holds reachable
        // nodes, so a finger leaves the reachable set solely by becoming exactly -1,
        // which these checks catch -- no infinite loop is introduced.
        while (a != b) {
            while (a >= 0 && postNum[a] < postNum[b]) a = idom[a];
            if (a < 0) return b;
            while (b >= 0 && postNum[b] < postNum[a]) b = idom[b];
            if (b < 0) return a;
        }
        return a;
    };
    bool changed = true;
    while (changed) {
        changed = false;
        for (int b : rpo) {
            if (b == entry) continue;
            int newIdom = -1;
            for (int p : preds[b]) {
                if (postNum[p] == -1) continue;       // unreachable
                if (idom[p] == -1) continue;
                newIdom = (newIdom == -1) ? p : intersect(p, newIdom);
            }
            if (newIdom != -1 && idom[b] != newIdom) { idom[b] = newIdom; changed = true; }
        }
    }
    return idom;
}

// Recover the index expression of a jump-table dispatch (`jmp [base+reg*N]`):
// the register scaled by 8/4/2 is the switch selector. Falls back to a generic
// name when no scaled index is present.
static std::string switchVar(const Instruction& in) {
    const std::string& o = in.operands;
    for (size_t star = o.find('*'); star != std::string::npos; star = o.find('*', star + 1)) {
        if (star + 1 >= o.size()) break;
        char sc = o[star + 1];
        if (sc != '8' && sc != '4' && sc != '2') continue;
        size_t e = star, s = star;
        while (s > 0 && (std::isalnum((unsigned char)o[s - 1]) || o[s - 1] == '_')) --s;
        if (s < e) return o.substr(s, e - s);
    }
    return "switch_index";
}

// Readability rewrites operate on emitted pseudo-C, but identifiers inside
// literals/comments or in syntactic name positions are not program variables.
// Keep a compact lexer here instead of treating every whole word as replaceable.
// The block-comment/raw-string state spans lines so analyst-authored data tokens
// cannot accidentally participate in a temporary's use count.
struct CCodeToken {
    size_t begin = 0;
    size_t end = 0;
    bool identifier = false;
};

static bool cIdentifierStart(char c) {
    return std::isalpha(static_cast<unsigned char>(c)) != 0 || c == '_';
}

static bool cIdentifierContinue(char c) {
    return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '_';
}

static std::vector<std::vector<CCodeToken>> lexCCode(const std::vector<std::string>& lines) {
    std::vector<std::vector<CCodeToken>> result(lines.size());
    bool blockComment = false;
    char quoted = 0;
    bool escaped = false;
    std::string rawEnd;

    for (size_t lineIndex = 0; lineIndex < lines.size(); ++lineIndex) {
        const std::string& line = lines[lineIndex];
        for (size_t i = 0; i < line.size();) {
            if (!rawEnd.empty()) {
                const size_t end = line.find(rawEnd, i);
                if (end == std::string::npos) break;
                i = end + rawEnd.size();
                rawEnd.clear();
                continue;
            }
            if (blockComment) {
                const size_t end = line.find("*/", i);
                if (end == std::string::npos) break;
                i = end + 2;
                blockComment = false;
                continue;
            }
            if (quoted) {
                for (; i < line.size(); ++i) {
                    const char c = line[i];
                    if (escaped) { escaped = false; continue; }
                    if (c == '\\') { escaped = true; continue; }
                    if (c == quoted) { quoted = 0; ++i; break; }
                }
                continue;
            }
            if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '/') break;
            if (i + 1 < line.size() && line[i] == '/' && line[i + 1] == '*') {
                blockComment = true;
                i += 2;
                continue;
            }

            // C/C++ raw strings: R"d(... )d" plus the ordinary encoding
            // prefixes. The generated decompiler text rarely needs them, but
            // accepting them makes the exclusion rule complete for supplied
            // symbols and literals.
            size_t rawQuote = std::string::npos;
            if (line.compare(i, 2, "R\"") == 0) rawQuote = i + 1;
            else if (line.compare(i, 4, "u8R\"") == 0) rawQuote = i + 3;
            else if (line.compare(i, 3, "uR\"") == 0 ||
                     line.compare(i, 3, "UR\"") == 0 ||
                     line.compare(i, 3, "LR\"") == 0) rawQuote = i + 2;
            if (rawQuote != std::string::npos) {
                const size_t open = line.find('(', rawQuote + 1);
                if (open != std::string::npos && open - rawQuote - 1 <= 16) {
                    rawEnd = ")" + line.substr(rawQuote + 1, open - rawQuote - 1) + "\"";
                    const size_t end = line.find(rawEnd, open + 1);
                    if (end == std::string::npos) break;
                    i = end + rawEnd.size();
                    rawEnd.clear();
                    continue;
                }
            }
            if (line[i] == '"' || line[i] == '\'') {
                quoted = line[i++];
                escaped = false;
                continue;
            }
            if (cIdentifierStart(line[i])) {
                size_t end = i + 1;
                while (end < line.size() && cIdentifierContinue(line[end])) ++end;
                result[lineIndex].push_back({i, end, true});
                i = end;
                continue;
            }
            if (!std::isspace(static_cast<unsigned char>(line[i])))
                result[lineIndex].push_back({i, i + 1, false});
            ++i;
        }
        // Physical newlines terminate ordinary quoted literals unless the
        // source itself used a continuation. Generated pseudocode never does;
        // recovering here also prevents one malformed token hiding later code.
        if (quoted && !escaped) quoted = 0;
        escaped = false;
    }
    return result;
}

static std::string_view cTokenText(const std::string& line, const CCodeToken& token) {
    return std::string_view(line).substr(token.begin, token.end - token.begin);
}

static bool rewriteableCIdentifier(const std::vector<std::string>& lines,
                                   const std::vector<std::vector<CCodeToken>>& tokens,
                                   size_t lineIndex, size_t tokenIndex) {
    const auto& row = tokens[lineIndex];
    if (tokenIndex >= row.size() || !row[tokenIndex].identifier) return false;
    const auto textAt = [&](size_t index) { return cTokenText(lines[lineIndex], row[index]); };

    if (tokenIndex > 0) {
        const std::string_view previous = textAt(tokenIndex - 1);
        if (row[tokenIndex - 1].identifier && previous == "goto") return false;
        if (previous == ".") return false;
        if (previous == ">" && tokenIndex > 1 && textAt(tokenIndex - 2) == "-") return false;
        if (previous == ":" && tokenIndex > 1 && textAt(tokenIndex - 2) == ":") return false;
    }
    if (tokenIndex + 1 < row.size()) {
        const std::string_view next = textAt(tokenIndex + 1);
        if (next == "(") return false; // callee / declarator symbol
        if (next == ":" && tokenIndex + 2 < row.size() && textAt(tokenIndex + 2) == ":")
            return false; // namespace/type qualifier
        if (next == ":") {
            const bool firstToken = tokenIndex == 0;
            const bool caseLabel = tokenIndex > 0 && row[tokenIndex - 1].identifier &&
                                   (textAt(tokenIndex - 1) == "case" ||
                                    textAt(tokenIndex - 1) == "default");
            if (firstToken || caseLabel) return false;
        }
    }
    return true;
}

static bool cIdentifierRequiresLvalue(
        const std::vector<std::string>& lines,
        const std::vector<std::vector<CCodeToken>>& tokens,
        size_t lineIndex, size_t tokenIndex) {
    if (!rewriteableCIdentifier(lines, tokens, lineIndex, tokenIndex)) return false;
    const auto& row = tokens[lineIndex];
    const auto textAt = [&](size_t index) { return cTokenText(lines[lineIndex], row[index]); };

    // Parentheses preserve lvalue-ness. Walk immediate balanced wrappers so
    // &(v1), ++(v1), (v1)++, and (v1) = ... are classified like bare v1.
    size_t left = tokenIndex, right = tokenIndex;
    while (left > 0 && right + 1 < row.size() &&
           textAt(left - 1) == "(" && textAt(right + 1) == ")") {
        --left;
        ++right;
    }

    // Prefix/postfix increment and decrement require a modifiable lvalue.
    if (left >= 2) {
        const std::string_view a = textAt(left - 2);
        const std::string_view b = textAt(left - 1);
        if ((a == "+" && b == "+") || (a == "-" && b == "-")) return true;
    }
    if (right + 2 < row.size()) {
        const std::string_view a = textAt(right + 1);
        const std::string_view b = textAt(right + 2);
        if ((a == "+" && b == "+") || (a == "-" && b == "-")) return true;
    }

    // Taking an address also requires storage. Conservatively treating every
    // adjacent '&' as unary may skip a harmless bitwise fold, but cannot emit
    // the invalid &(non_lvalue_expression) shape.
    if (left > 0 && textAt(left - 1) == "&") return true;

    if (right + 1 >= row.size()) return false;
    const std::string_view next = textAt(right + 1);
    if (next == "=" &&
        (right + 2 >= row.size() || textAt(right + 2) != "="))
        return true;
    if (next == "+" || next == "-" || next == "*" || next == "/" ||
        next == "%" || next == "&" || next == "|" || next == "^") {
        if (right + 2 < row.size() && textAt(right + 2) == "=")
            return true;
    }
    if (next == "<" || next == ">") {
        if (right + 3 < row.size() && textAt(right + 2) == next &&
            textAt(right + 3) == "=")
            return true;
    }

    // Generated partial-register helpers and aggregate/member expressions can
    // place the storage identifier inside a larger LHS (BYTE1(v1) = ..., for
    // example). Reject any later true assignment token on the same statement.
    for (size_t index = tokenIndex + 1; index < row.size(); ++index) {
        if (textAt(index) != "=") continue;
        const std::string_view previous = index ? textAt(index - 1) : std::string_view{};
        const std::string_view following = index + 1 < row.size()
                                             ? textAt(index + 1) : std::string_view{};
        if (previous == "=" || previous == "!" || previous == "<" || previous == ">" ||
            following == "=")
            continue;
        return true;
    }
    return false;
}

static size_t cIdentifierCountOnLine(const std::vector<std::string>& lines,
                                     const std::vector<std::vector<CCodeToken>>& tokens,
                                     size_t lineIndex, std::string_view identifier,
                                     bool rewriteableOnly = true) {
    size_t count = 0;
    for (size_t tokenIndex = 0; tokenIndex < tokens[lineIndex].size(); ++tokenIndex) {
        const CCodeToken& token = tokens[lineIndex][tokenIndex];
        if (!token.identifier || cTokenText(lines[lineIndex], token) != identifier) continue;
        if (!rewriteableOnly || rewriteableCIdentifier(lines, tokens, lineIndex, tokenIndex)) ++count;
    }
    return count;
}

static size_t cIdentifierCount(const std::string& text, std::string_view identifier) {
    const std::vector<std::string> lines{text};
    const auto tokens = lexCCode(lines);
    return cIdentifierCountOnLine(lines, tokens, 0, identifier);
}

static std::unordered_set<std::string> cCodeIdentifiers(const std::vector<std::string>& lines) {
    const auto tokens = lexCCode(lines);
    std::unordered_set<std::string> result;
    for (size_t lineIndex = 0; lineIndex < lines.size(); ++lineIndex)
        for (const CCodeToken& token : tokens[lineIndex])
            if (token.identifier)
                result.emplace(cTokenText(lines[lineIndex], token));
    return result;
}

static std::string rewrittenCIdentifierLine(
        const std::vector<std::string>& lines,
        const std::vector<std::vector<CCodeToken>>& tokens,
        size_t lineIndex, std::string_view from, std::string_view to) {
    const std::string& original = lines[lineIndex];
    // The first emitted line is the function declaration. Its declarator and
    // parameter identifiers come from analyst/symbol metadata, never from the
    // decompiler temporary namespace. Keep them byte-for-byte while allowing
    // a colliding generated v<N> in the body to receive a friendly name.
    if (lineIndex == 0) {
        const size_t first = original.find_first_not_of(" \t");
        const size_t last = original.find_last_not_of(" \t");
        if (first != std::string::npos && last != std::string::npos &&
            original[last] == ')' && original.find(';', first) == std::string::npos &&
            original.find('{', first) == std::string::npos &&
            original.find('(', first) != std::string::npos)
            return original;
    }
    std::string rewritten;
    rewritten.reserve(original.size() + to.size());
    size_t copied = 0;
    for (size_t tokenIndex = 0; tokenIndex < tokens[lineIndex].size(); ++tokenIndex) {
        const CCodeToken& token = tokens[lineIndex][tokenIndex];
        if (!token.identifier || cTokenText(original, token) != from ||
            !rewriteableCIdentifier(lines, tokens, lineIndex, tokenIndex))
            continue;
        rewritten.append(original, copied, token.begin - copied);
        rewritten.append(to);
        copied = token.end;
    }
    if (!copied) return original;
    rewritten.append(original, copied, std::string::npos);
    return rewritten;
}

static void rewriteCIdentifier(std::vector<std::string>& lines,
                               std::string_view from, std::string_view to) {
    const auto tokens = lexCCode(lines);
    std::vector<std::string> rewritten;
    rewritten.reserve(lines.size());
    for (size_t lineIndex = 0; lineIndex < lines.size(); ++lineIndex)
        rewritten.push_back(rewrittenCIdentifierLine(lines, tokens, lineIndex, from, to));
    lines.swap(rewritten);
}

static bool sameSourceOrigin(const SourceOrigin& left, const SourceOrigin& right) {
    return left.valid == right.valid && left.va == right.va &&
           left.granularity == right.granularity;
}

static void mergeSourceOrigin(std::vector<SourceOrigin>& destination,
                              const SourceOrigin& origin) {
    if (!origin.valid) return;
    if (std::none_of(destination.begin(), destination.end(),
        [&](const SourceOrigin& existing) {
            return sameSourceOrigin(existing, origin);
        }))
        destination.push_back(origin);
}

static void mergeSourceOrigins(std::vector<SourceOrigin>& destination,
                               const std::vector<SourceOrigin>& source) {
    for (const SourceOrigin& origin : source)
        mergeSourceOrigin(destination, origin);
}

// ---------------------------------------------------------- the structurer --

struct Term { enum Kind { Return, NoReturnCall, Uncond, Cond, Fall, External,
                          ExternalFallthrough, Indirect, Switch } kind = Fall; };
static size_t pyMatchParen(const std::string& s, size_t open);

struct Structurer {
    const ControlFlowGraph& g;
    const DecompileOptions& opt;

    int N;
    std::unordered_map<uint64_t, int> startToIdx;
    struct LiftedStatement {
        std::string text;
        uint64_t sourceVA = 0;
        SourceOriginGranularity granularity = SourceOriginGranularity::Synthetic;
        SubstitutionTrace substitutions;
        std::shared_ptr<const ConditionalSubstitutionTrace> conditionalSubstitutions;
    };
    // Propagation and DCE retain/eliminate the instruction origin with each
    // statement. This keeps deep pseudocode navigation exact, including VA 0.
    std::vector<std::vector<LiftedStatement>> stmts;
    std::vector<FlagState>  flag;                  // flag state feeding the terminator
    std::vector<std::string> condMnem;             // terminator Jcc mnemonic (cond blocks)
    std::vector<Term::Kind>  term;
    std::vector<int> trueIdx, falseIdx, uncondIdx, fallIdx;   // successor block indices (-1 = none/external)
    std::vector<uint64_t> extTarget;               // external branch VA when a target is out of range
    std::vector<uint64_t> fallTarget;              // exact architectural fallthrough VA
    std::vector<char> fallTargetValid;
    std::vector<std::vector<int>> caseIdx;         // switch blocks: case target block indices (-1 = external)
    std::vector<std::vector<int64_t>> caseValue;   // exact switch keys (sparse JVM keys included)
    std::vector<std::vector<uint64_t>> caseTarget; // exact target VAs, including external cases
    std::vector<std::vector<char>> caseTargetValid;
    std::vector<int> switchDefaultIdx;              // default target block, -1 when external/absent
    std::vector<uint64_t> switchDefaultTarget;
    std::vector<char> switchDefaultValid;
    std::vector<std::string>      switchExpr;      // switch blocks: recovered selector expression
    std::vector<std::string>      indirectExpr;    // unresolved indirect branch operand

    std::vector<std::vector<int>> succ;            // forward adjacency (block indices)
    std::vector<int> roots;                        // independently owned entry blocks
    std::vector<int> idom, ipdom;
    std::vector<char> isHeader;
    std::vector<int>  loopFollow;                  // per header
    std::vector<std::vector<char>> inLoop;         // per header: membership
    std::vector<int>  loopLatch;                   // unique post-test condition block, or -1
    std::vector<char> loopRepeatOnTrue;            // latch true arm returns to the header

    std::vector<char> visited;
    std::vector<char> needLabel;
    struct LoopCtx { int header, follow, conditionLatch; };
    std::vector<LoopCtx> loopStack;
    struct SwitchCtx {
        std::vector<char> entries;
        int current = -1;
        int naturalNext = -1;
    };
    std::vector<SwitchCtx> switchStack;

    // Output is collected as parallel line / source-VA vectors (one entry per
    // emitted line; va 0 = synthetic) and joined into the final text by run().
    std::vector<std::string> lines_;
    std::vector<uint64_t>    lineVAs_;
    std::vector<SourceOrigin> lineOrigins_;
    std::vector<std::vector<SourceOrigin>> lineOriginSets_;
    bool collecting = false;     // pass 1: discover labels; pass 2: emit
    int  emitted = 0;            // guard against pathological blow-up

    bool           deep_ = false;   // data-flow pass active
    DecompileRepresentationLevel representation_ =
        DecompileRepresentationLevel::High;
    bool           legacyRepresentationOptions_ = true;
    bool           rawUnsupported_ = false;
    DataFlowResult df_;             // per-block named/propagated statements + flags + decls
    bool           outputTruncated_ = false;
    std::shared_ptr<const FunctionPrototype> prototype_;
    std::vector<std::pair<std::string, std::string>> resolvedSymbolPlaceholders_;
    std::unordered_set<std::string> resolvedDataSymbolIdentifiers_;
    std::unordered_map<uint64_t, std::pair<std::string, uint16_t>> typedDataNames_;
    std::unordered_map<uint64_t, std::vector<SourceOrigin>> combinedConditions_;

    std::string protectResolvedDataSymbol(std::string value) {
        if (value.empty()) return value;
        const std::vector<std::string> source{value};
        const auto tokens = lexCCode(source);
        if (tokens.front().size() != 1 || !tokens.front().front().identifier)
            return value;
        const CCodeToken& token = tokens.front().front();
        const size_t first = value.find_first_not_of(" \t\r\n");
        const size_t last = value.find_last_not_of(" \t\r\n");
        if (first == std::string::npos || token.begin != first || token.end != last + 1)
            return value;
        const std::string symbol = value.substr(first, last - first + 1);
        resolvedDataSymbolIdentifiers_.insert(symbol);
        const std::string placeholder = "__ds_resolved_data_symbol_" +
            std::to_string(resolvedSymbolPlaceholders_.size());
        resolvedSymbolPlaceholders_.push_back({placeholder, symbol});
        return placeholder;
    }

    void restoreResolvedDataSymbols(std::vector<std::string>& lines) const {
        for (const auto& [placeholder, symbol] : resolvedSymbolPlaceholders_)
            rewriteCIdentifier(lines, placeholder, symbol);
    }

    Structurer(const ControlFlowGraph& cfg, const DecompileOptions& o) : g(cfg), opt(o) {
        N = (int)g.blocks.size();
        const Arch targetArch = o.target.architecture;
        const DecompileABI targetABI = o.target.abi;
        legacyRepresentationOptions_ =
            o.representation == DecompileRepresentationLevel::LegacyOptions;
        representation_ = EffectiveDecompileRepresentationLevel(o);
        const bool requestDeep = legacyRepresentationOptions_
                               ? o.deepDataFlow
                               : representation_ != DecompileRepresentationLevel::Low;
        deep_ = requestDeep && (targetArch == Arch::X86 || targetArch == Arch::X64);
        rawUnsupported_ = targetArch != Arch::X86 && targetArch != Arch::X64;
        prototype_ = o.prototype;
        if (!prototype_ && !o.signature.empty()) {
            FunctionPrototype parsed;
            if (ParseFunctionPrototype(o.signature, parsed))
                prototype_ = std::make_shared<const FunctionPrototype>(std::move(parsed));
        }
        if (deep_) {
            if (o.bindings && o.bindings->types) {
                const auto& registry = *o.bindings->types;
                std::unordered_map<TypeId, const TypeDefinition*> types;
                for (const auto& type : registry.types) types[type.id] = &type;
                std::unordered_set<uint64_t> ambiguous;
                auto remember = [&](uint64_t address, std::string name, uint64_t size) {
                    if (!size || size > 8) return;
                    if (ambiguous.count(address)) return;
                    auto [found, inserted] = typedDataNames_.emplace(address, std::make_pair(std::move(name), static_cast<uint16_t>(size * 8)));
                    if (!inserted) { typedDataNames_.erase(found); ambiguous.insert(address); }
                };
                for (const auto& application : registry.applications) {
                    if (!TypeIdentifierValid(application.name)) continue;
                    const auto found = types.find(application.typeId);
                    if (found == types.end()) continue;
                    const TypeDefinition& type = *found->second;
                    // An explicitly applied structure has exact direct fields.
                    // Union alternatives and recursive/nested layouts remain
                    // unresolved here; no field is invented from displacement.
                    if (type.kind == TypeKind::Structure) {
                        for (const auto& field : type.fields) {
                            const auto member = types.find(field.typeId);
                            if (!field.id || !TypeIdentifierValid(field.name) || member == types.end() ||
                                (member->second->kind != TypeKind::Integer && member->second->kind != TypeKind::Enum) ||
                                field.offsetBytes > UINT64_MAX - application.address) continue;
                            remember(application.address + field.offsetBytes, application.name + "." + field.name, member->second->sizeBytes);
                        }
                    } else if (type.kind == TypeKind::Integer || type.kind == TypeKind::Enum)
                        remember(application.address, application.name, type.sizeBytes);
                }
            }
            const auto protectedDataRefFor = [this](uint64_t address) {
                std::string value = opt.dataRefFor ? opt.dataRefFor(address) : std::string{};
                return protectResolvedDataSymbol(std::move(value));
            };
            const auto typedDataName = [this](uint64_t address, uint16_t bits) {
                const auto found = typedDataNames_.find(address);
                return found != typedDataNames_.end() && found->second.second == bits
                    ? protectResolvedDataSymbol(found->second.first) : std::string{};
            };
            df_ = AnalyzeDataFlow(cfg, o.nameFor, protectedDataRefFor, o.callArgs,
                                  targetArch, targetABI, prototype_.get(), o.cancelled, typedDataName,
                                  o.typeRegistry ? o.typeRegistry : (o.bindings && o.bindings->types ? o.bindings->types.get() : nullptr),
                                  o.splitValueLifetimes, o.callContractFor);
            if (!df_.ok) deep_ = false;
        }
        build();
    }

    int idxOf(uint64_t va) const { auto it = startToIdx.find(va); return it == startToIdx.end() ? -1 : it->second; }

    void build() {
        if (opt.cancelled && opt.cancelled()) return;
        stmts.resize(N); flag.resize(N); condMnem.resize(N); term.resize(N);
        trueIdx.assign(N, -1); falseIdx.assign(N, -1); uncondIdx.assign(N, -1); fallIdx.assign(N, -1);
        extTarget.assign(N, 0); fallTarget.assign(N, 0); fallTargetValid.assign(N, 0); succ.resize(N);
        caseIdx.resize(N); caseValue.resize(N); switchExpr.resize(N); indirectExpr.resize(N);
        caseTarget.resize(N); caseTargetValid.resize(N);
        switchDefaultIdx.assign(N, -1); switchDefaultTarget.assign(N, 0); switchDefaultValid.assign(N, 0);
        for (int i = 0; i < N; ++i) startToIdx[g.blocks[i].start] = i;
        auto addRoot = [&](uint64_t va) {
            const int index = idxOf(va);
            if (index >= 0 && std::find(roots.begin(), roots.end(), index) == roots.end())
                roots.push_back(index);
        };
        addRoot(g.funcStart);
        for (uint64_t va : g.roots) addRoot(va);
        if (roots.empty() && N) roots.push_back(0);

        for (int i = 0; i < N; ++i) {
            const BasicBlock& b = g.blocks[i];
            if (b.insns.empty()) { term[i] = Term::Fall; continue; }
            const Instruction& transfer = BlockTransferInstruction(b);
            // Body statements + terminator flag come from the data-flow pass (named,
            // propagated, dead-code-eliminated) when it ran; otherwise fall back to
            // the per-instruction string lift. The terminator (ret/jmp/jcc) is
            // handled by the structuring below in both cases.
            if (deep_) {
                stmts[i].reserve(df_.blockStmts[i].size());
                for (const DataFlowStatement& s : df_.blockStmts[i])
                    stmts[i].push_back({s.text, s.sourceValid ? s.sourceVA : b.start,
                                        s.sourceValid ? SourceOriginGranularity::Instruction
                                                      : SourceOriginGranularity::BasicBlock, s.substitutions,
                                        s.conditionalSubstitutions});
                flag[i]  = df_.termFlag[i];
            } else {
                FlagState fl;
                for (size_t k = 0; k < b.insns.size(); ++k) {
                    if (k == b.transferIndex && !b.isNoReturnCall) continue; // retain noreturn call + delay-slot work
                    std::string s = rawUnsupported_
                        ? "__asm { " + InstructionText(b.insns[k]) + " };"
                        : liftStmt(b.insns[k], fl, opt.nameFor);
                    if (!s.empty()) stmts[i].push_back({std::move(s), b.insns[k].address,
                                                        SourceOriginGranularity::Instruction});
                }
                flag[i] = fl;
            }

            uint64_t fallVA = b.end;
            int fall = idxOf(fallVA);
            // The CFG is authoritative about fallthrough. In particular, two
            // noncontiguous input chunks may be numerically adjacent but must not
            // acquire an edge unless the caller supplied an explicit transfer.
            if (fall >= 0 && std::find(b.succ.begin(), b.succ.end(), static_cast<size_t>(fall)) == b.succ.end())
                fall = -1;
            fallTarget[i] = b.fallthroughTarget;
            fallTargetValid[i] = b.fallthroughTargetValid;
            if (b.isSwitch) {
                term[i] = Term::Switch;
                if (!b.switchCases.empty()) {
                    for (const auto& c : b.switchCases) {
                        caseValue[i].push_back(c.value);
                        caseIdx[i].push_back(c.targetValid ? idxOf(c.target) : -1);
                        caseTarget[i].push_back(c.target);
                        caseTargetValid[i].push_back(c.targetValid);
                    }
                } else {
                    for (size_t c = 0; c < b.caseTargets.size(); ++c) {
                        caseValue[i].push_back(static_cast<int64_t>(c));
                        caseIdx[i].push_back(idxOf(b.caseTargets[c]));
                        caseTarget[i].push_back(b.caseTargets[c]);
                        caseTargetValid[i].push_back(1);
                    }
                }
                switchDefaultValid[i] = b.switchDefaultTargetValid;
                switchDefaultTarget[i] = b.switchDefaultTarget;
                if (b.switchDefaultTargetValid) switchDefaultIdx[i] = idxOf(b.switchDefaultTarget);
                switchExpr[i] = switchVar(transfer);
            } else if (b.isReturn) {
                term[i] = Term::Return;
            } else if (b.isNoReturnCall) {
                term[i] = Term::NoReturnCall;
            } else if (b.isUncond) {
                uint64_t directTarget = 0;
                if (!TryGetDirectTarget(transfer, directTarget)) {
                    term[i] = Term::Indirect;
                    indirectExpr[i] = cOperand(transfer.operands);
                } else {
                    int t = idxOf(directTarget);
                    if (t < 0) { term[i] = Term::External; extTarget[i] = directTarget; }
                    else       { term[i] = Term::Uncond;   uncondIdx[i] = t; }
                }
            } else if (InstructionEndsBlock(transfer)) {
                // Conditional jump.
                uint64_t directTarget = 0;
                if (TryGetDirectTarget(transfer, directTarget)) {
                    term[i] = Term::Cond;
                    condMnem[i] = transfer.mnemonic;
                    trueIdx[i]  = idxOf(directTarget);
                    falseIdx[i] = fall;
                    if (trueIdx[i] < 0) extTarget[i] = directTarget;
                } else {
                    term[i] = Term::Indirect; // unresolved indirect control transfer
                    indirectExpr[i] = cOperand(transfer.operands);
                }
            } else {
                // Straight-line (incl. ending in a call): fall through.
                fallIdx[i] = fall;
                term[i] = fall < 0 && b.fallthroughTargetValid
                        ? Term::ExternalFallthrough : Term::Fall;
            }

            // Build forward adjacency for dominator analysis.
            auto add = [&](int t) { if (t >= 0) succ[i].push_back(t); };
            switch (term[i]) {
                case Term::Cond:   add(trueIdx[i]); add(falseIdx[i]); break;
                case Term::Uncond: add(uncondIdx[i]); break;
                case Term::Fall:   add(fallIdx[i]); break;
                case Term::Switch:
                    for (int t : caseIdx[i]) add(t);
                    add(switchDefaultIdx[i]);
                    break;
                default: break;    // Return / External: no in-range successors
            }
        }

        if (N == 0) return;

        // Cover every independently owned component. Chunked CFGs can have
        // several authoritative hot/cold roots, and older/manual graphs may
        // contain retained islands without root metadata. A virtual root keeps
        // dominator analysis honest without manufacturing executable edges.
        std::vector<char> covered(N, 0);
        auto cover = [&](int root) {
            std::vector<int> work{root};
            while (!work.empty()) {
                const int u = work.back(); work.pop_back();
                if (u < 0 || u >= N || covered[u]) continue;
                covered[u] = 1;
                for (int v : succ[u]) if (v >= 0 && v < N && !covered[v]) work.push_back(v);
            }
        };
        for (int root : roots) cover(root);
        for (int i = 0; i < N; ++i) {
            if (covered[i]) continue;
            roots.push_back(i);
            cover(i);
        }
        std::vector<std::vector<int>> domSucc = succ;
        domSucc.emplace_back(roots.begin(), roots.end());
        idom = computeIdom(N + 1, domSucc, N);
        idom.resize(N);
        for (int i = 0; i < N; ++i)
            if (idom[i] == N) idom[i] = i;

        // Post-dominators: dominators on the reversed graph with a virtual exit
        // (index N) linking every return/exit/external block.
        std::vector<std::vector<int>> rsucc(N + 1);
        int exit = N;
        for (int u = 0; u < N; ++u) {
            bool isExit = (term[u] == Term::Return || term[u] == Term::NoReturnCall ||
                           term[u] == Term::External || term[u] == Term::ExternalFallthrough ||
                           term[u] == Term::Indirect || succ[u].empty());
            if (isExit) { rsucc[exit].push_back(u); rsucc[u].push_back(exit); }
            for (int v : succ[u]) rsucc[v].push_back(u);   // reverse edge
        }
        std::vector<int> pid = computeIdom(N + 1, rsucc, exit);
        ipdom.assign(N, -1);
        for (int i = 0; i < N; ++i) ipdom[i] = (pid[i] == exit ? -1 : pid[i]);

        detectLoops();
    }

    bool dominates(int a, int b) const {     // does a dominate b?
        if (a < 0 || b < 0) return false;
        int x = b;
        while (true) {
            if (x == a) return true;
            if (idom[x] == x || idom[x] < 0) break;   // reached entry / unreachable
            x = idom[x];
        }
        return false;
    }

    void detectLoops() {
        isHeader.assign(N, 0);
        loopFollow.assign(N, -1);
        inLoop.assign(N, {});
        loopLatch.assign(N, -1);
        loopRepeatOnTrue.assign(N, 0);
        // Predecessor adjacency depends only on succ[], so build it once here rather
        // than rebuilding it inside the back-edge loop (was O(back-edges * (N+E))).
        std::vector<std::vector<int>> preds(N);
        for (int a = 0; a < N; ++a) for (int s : succ[a]) if (s >= 0 && s < N) preds[s].push_back(a);
        for (int u = 0; u < N; ++u) {
            for (int v : succ[u]) {
                if (v >= 0 && v < N && dominates(v, u)) {   // back-edge u->v: v dominates u
                    // Natural loop for back-edge u->v.
                    isHeader[v] = 1;
                    std::vector<char> body(N, 0);
                    body[v] = 1;
                    std::vector<int> stk; stk.push_back(u);
                    if (!body[u]) { body[u] = 1; }
                    // Walk predecessors of u (in forward graph) back to v.
                    while (!stk.empty()) {
                        int m = stk.back(); stk.pop_back();
                        for (int p : preds[m]) if (!body[p]) { body[p] = 1; stk.push_back(p); }
                    }
                    // Merge with any existing body for this header (multiple latches).
                    if (inLoop[v].empty()) inLoop[v] = body;
                    else for (int i = 0; i < N; ++i) inLoop[v][i] = inLoop[v][i] || body[i];
                }
            }
        }
        // Loop follow: a target of an edge leaving the loop body (smallest addr).
        for (int h = 0; h < N; ++h) {
            if (!isHeader[h]) continue;
            int follow = -1; uint64_t best = ~0ull;
            for (int u = 0; u < N; ++u) {
                if (!inLoop[h][u]) continue;
                for (int v : succ[u]) {
                    if (v < 0 || v >= N || inLoop[h][v]) continue;
                    if (g.blocks[v].start < best) { best = g.blocks[v].start; follow = v; }
                }
            }
            loopFollow[h] = follow;

            // A post-tested loop has one in-loop predecessor of its header and
            // that predecessor is a conditional latch with exactly one arm
            // returning to the header.  Requiring a unique back-edge avoids
            // pretending that a multi-latch/irreducible loop has C do/while
            // semantics.  An external exit is recoverable only when its exact
            // target is validity-bearing in the CFG.
            std::vector<int> backSources;
            for (int u = 0; u < N; ++u) {
                if (!inLoop[h][u]) continue;
                if (std::find(succ[u].begin(), succ[u].end(), h) != succ[u].end())
                    backSources.push_back(u);
            }
            if (backSources.size() != 1) continue;
            const int latch = backSources.front();
            if (term[latch] != Term::Cond) continue;
            const int ct = trueIdx[latch], cf = falseIdx[latch];
            const bool trueRepeats = ct == h &&
                (cf >= 0 ? !inLoop[h][cf] : fallTargetValid[latch] != 0);
            const bool falseRepeats = cf == h &&
                (ct >= 0 ? !inLoop[h][ct] : true); // Term::Cond proves a valid direct target.
            if (trueRepeats == falseRepeats) continue;
            loopLatch[h] = latch;
            loopRepeatOnTrue[h] = trueRepeats ? 1 : 0;
            loopFollow[h] = trueRepeats ? cf : ct;
        }
    }

    // ---- emission ----

    std::string locLabel(int idx) const {
        char b[32]; std::snprintf(b, sizeof(b), "loc_%llX", (unsigned long long)g.blocks[idx].start); return b;
    }
    void line(int depth, const std::string& s) {
        if (collecting) return;
        std::string l((size_t)depth * 4, ' '); l += s;
        lines_.push_back(std::move(l)); lineVAs_.push_back(0);
        lineOrigins_.push_back({ 0, false, SourceOriginGranularity::Synthetic });
        lineOriginSets_.push_back({});
    }
    void line(int depth, const std::string& s, uint64_t va,
              SourceOriginGranularity granularity = SourceOriginGranularity::Instruction) {
        if (collecting) return;
        std::string l((size_t)depth * 4, ' '); l += s;
        lines_.push_back(std::move(l)); lineVAs_.push_back(va);
        lineOrigins_.push_back({ va, true, granularity });
        lineOriginSets_.push_back({{ va, true, granularity }});
        const auto combined = combinedConditions_.find(va);
        if (combined != combinedConditions_.end() &&
            (s.starts_with("if (") || s.starts_with("else if (")))
            mergeSourceOrigins(lineOriginSets_.back(), combined->second);
    }
    void rawline(const std::string& s) {
        if (collecting) return;
        lines_.push_back(s); lineVAs_.push_back(0);
        lineOrigins_.push_back({ 0, false, SourceOriginGranularity::Synthetic });
        lineOriginSets_.push_back({});
    }
    void expressionLine(int depth, const std::string& s, uint64_t va,
                        const SubstitutionTrace& substitutions,
                        SourceOriginGranularity granularity = SourceOriginGranularity::Instruction,
                        std::shared_ptr<const ConditionalSubstitutionTrace> conditionalSubstitutions = {}) {
        line(depth, s, va, granularity);
        if (!collecting && deep_) {
            lineOrigins_.back().substitutionReport = df_.substitutions;
            lineOrigins_.back().substitutions = substitutions;
            lineOrigins_.back().conditionalSubstitutions = std::move(conditionalSubstitutions);
        }
    }
    void conditionLine(int n, int depth, const std::string& s) {
        expressionLine(depth, s, termVA(n),
            n < static_cast<int>(df_.termSubstitutions.size()) ? df_.termSubstitutions[n] : SubstitutionTrace{});
    }
    void rawline(const std::string& s, uint64_t va,
                 SourceOriginGranularity granularity = SourceOriginGranularity::Instruction) {
        if (collecting) return;
        lines_.push_back(s); lineVAs_.push_back(va);
        lineOrigins_.push_back({ va, true, granularity });
        lineOriginSets_.push_back({{ va, true, granularity }});
    }
    // Source VA for block n's terminator lines (return/goto/if/switch/while):
    // its last instruction, or the block start for an empty block.
    uint64_t termVA(int n) const {
        if (n < 0 || n >= N) return 0;
        if (g.blocks[n].insns.empty()) return g.blocks[n].start;
        return BlockTransferInstruction(g.blocks[n]).address;
    }

    // A control transfer to block t from inside the current context: returns a
    // full statement (continue/break/goto) or "" meaning "emit t inline here".
    std::string goTo(int t) {
        if (t < 0) return "";
        // A case body may transfer into another case entry. Do not inline and
        // swallow that sibling body: retain a shared label and the exact edge.
        // Natural adjacency is handled by Term::Fall below so C can show a real
        // fallthrough instead of disguising it as an unconditional break.
        for (auto it = switchStack.rbegin(); it != switchStack.rend(); ++it) {
            const SwitchCtx& sw = *it;
            if (t != sw.current && t < static_cast<int>(sw.entries.size()) && sw.entries[t]) {
                needLabel[t] = 1;
                return "goto " + locLabel(t) + "; /* switch case edge */";
            }
        }
        // Scan the whole loop stack, innermost first. continue/break are C keywords that
        // bind to the INNERMOST loop only, so only loopStack.back() may use them; a
        // transfer to an ENCLOSING loop's header/follow becomes a labelled goto instead
        // of being inlined (inlining would duplicate the outer loop body / swallow its
        // follow into the inner loop).
        for (auto it = loopStack.rbegin(); it != loopStack.rend(); ++it) {
            const bool innermost = (it == loopStack.rbegin());
            if (t == it->header) {
                if (innermost) return "continue;";
                needLabel[t] = 1; return "goto " + locLabel(t) + "; /* continue outer */";
            }
            if (t == it->follow) {
                if (innermost) return "break;";
                needLabel[t] = 1; return "goto " + locLabel(t) + "; /* break outer */";
            }
        }
        if (visited[t]) { needLabel[t] = 1; return "goto " + locLabel(t) + ";"; }
        return "";
    }

    void emitStmts(int n, int depth) {
        for (const LiftedStatement& s : stmts[n])
            expressionLine(depth, s.text, s.sourceVA, s.substitutions, s.granularity, s.conditionalSubstitutions);
    }

    void emitFrom(int n, int stop, int depth) {
        while (n >= 0 && n != stop) {
            if (opt.cancelled && opt.cancelled()) { outputTruncated_ = true; return; }
            // A recovered do/while emits its conditional latch once, immediately
            // before the closing condition.  Nested structuring calls inherit
            // this boundary so an if/else arm cannot consume the latch early.
            if (!loopStack.empty() && loopStack.back().conditionLatch >= 0 &&
                n == loopStack.back().conditionLatch)
                return;
            if (visited[n]) { needLabel[n] = 1; line(depth, "goto " + locLabel(n) + ";", g.blocks[n].start,
                                                    SourceOriginGranularity::BasicBlock); return; }
            if (isHeader[n] && (loopStack.empty() || loopStack.back().header != n)) {
                emitLoop(n, depth);
                int f = loopFollow[n];
                if (f == n || f < 0) return;
                n = f;
                continue;
            }
            visited[n] = 1;
            if (++emitted > 100000) {
                outputTruncated_ = true;
                line(depth, "/* output truncated */");
                return;
            }
            if (needLabel[n]) rawline(locLabel(n) + ":", g.blocks[n].start, SourceOriginGranularity::BasicBlock);
            emitStmts(n, depth);
            n = emitTerminator(n, depth);
        }
    }

    bool switchHasCaseFlow(int owner, int join) const {
        std::vector<char> entries(N, 0);
        for (int target : caseIdx[owner]) if (target >= 0 && target < N) entries[target] = 1;
        const int defaultTarget = switchDefaultIdx[owner];
        if (defaultTarget >= 0 && defaultTarget < N) entries[defaultTarget] = 1;
        for (int root = 0; root < N; ++root) {
            if (!entries[root]) continue;
            std::vector<char> seen(N, 0);
            std::vector<int> work{root};
            seen[root] = 1;
            while (!work.empty()) {
                const int u = work.back(); work.pop_back();
                for (int v : succ[u]) {
                    if (v < 0 || v >= N) continue;
                    if (entries[v] && v != root) return true;
                    if (v == join || seen[v]) continue;
                    seen[v] = 1;
                    work.push_back(v);
                }
            }
        }
        return false;
    }

    bool caseBodyNeedsBreak(size_t firstLine) const {
        if (collecting) return true;
        for (size_t i = lines_.size(); i > firstLine; --i) {
            const std::string text = trim(lines_[i - 1]);
            if (text.empty()) continue;
            return text.rfind("return", 0) != 0 &&
                   text.rfind("goto ", 0) != 0 &&
                   text.rfind("break;", 0) != 0 &&
                   text.rfind("continue;", 0) != 0 &&
                   text.rfind("__builtin_unreachable", 0) != 0 &&
                   text.rfind("/* fall through to ", 0) != 0;
        }
        return true;
    }

    // Emit block n's terminator. Returns the next block to continue inline, or -1.
    int emitTerminator(int n, int depth) {
        const uint64_t tva = termVA(n);
        switch (term[n]) {
            case Term::Return:
                if (deep_ && n < (int)df_.retExpr.size() && !df_.retExpr[n].empty()) {
                    // retComment carries "/* = 0x.. */" when the inlined return
                    // expression folded to a constant (display-only suffix).
                    std::string cmt = (n < (int)df_.retComment.size()) ? df_.retComment[n] : std::string();
                    expressionLine(depth, "return " + df_.retExpr[n] + ";" + cmt, tva,
                        n < static_cast<int>(df_.returnSubstitutions.size()) ? df_.returnSubstitutions[n] : SubstitutionTrace{});
                } else
                    line(depth, "return;", tva);
                return -1;
            case Term::NoReturnCall:
                line(depth, "__builtin_unreachable(); /* noreturn */", tva);
                return -1;
            case Term::External: {
                char b[40]; std::snprintf(b, sizeof(b), "goto loc_%llX; /* tail */", (unsigned long long)extTarget[n]);
                line(depth, b, tva); return -1;
            }
            case Term::Indirect: {
                std::string operand = trim(indirectExpr[n]);
                if (operand.empty()) operand = "unknown_target";
                line(depth, "goto *(" + operand + "); /* unresolved indirect */", tva);
                return -1;
            }
            case Term::Uncond: {
                int t = uncondIdx[n];
                std::string a = goTo(t);
                if (a.empty()) return t;
                if (a == "continue;") return -1;   // natural loop-back; the while `}` re-loops
                line(depth, a, tva); return -1;
            }
            case Term::Switch: {
                // Recovered jump table -> switch/case. Cases retain their decoded
                // key (including sparse/negative JVM keys) and exact target VA.
                // Case-to-case edges are boundaries, never permission to swallow
                // a sibling body. Natural adjacency remains a visible C
                // fallthrough; other shared edges use a labelled goto.
                SwitchCtx context;
                context.entries.assign(N, 0);
                for (int target : caseIdx[n]) if (target >= 0 && target < N) context.entries[target] = 1;
                if (switchDefaultIdx[n] >= 0 && switchDefaultIdx[n] < N)
                    context.entries[switchDefaultIdx[n]] = 1;

                // A switch's immediate post-dominator can itself be a case
                // entry (the canonical A-falls-into-B shape).  Stopping every
                // case at that block invents a break for A and moves B's body
                // outside the switch.  Advance through case-entry post-dominators
                // until the join is genuinely outside the owned case set.
                int join = ipdom[n];
                std::vector<char> joinSeen(N, 0);
                while (join >= 0 && join < N && context.entries[join]) {
                    if (joinSeen[join]) { join = -1; break; }
                    joinSeen[join] = 1;
                    join = ipdom[join];
                }
                const bool hasCaseFlow = switchHasCaseFlow(n, join);
                line(depth, "switch (" + (switchExpr[n].empty() ? std::string("switch_index") : switchExpr[n]) +
                            ") {" + (hasCaseFlow ? " /* case-to-case flow */" : ""), tva);

                for (size_t c = 0; c < caseIdx[n].size();) {
                    size_t groupEnd = c + 1;
                    const bool valid = c < caseTargetValid[n].size() && caseTargetValid[n][c];
                    const uint64_t targetVA = c < caseTarget[n].size() ? caseTarget[n][c] : 0;
                    while (groupEnd < caseIdx[n].size()) {
                        const bool nextValid = groupEnd < caseTargetValid[n].size() && caseTargetValid[n][groupEnd];
                        const uint64_t nextVA = groupEnd < caseTarget[n].size() ? caseTarget[n][groupEnd] : 0;
                        if (!valid || !nextValid || targetVA != nextVA) break;
                        ++groupEnd;
                    }
                    for (size_t label = c; label < groupEnd; ++label) {
                        const int64_t value = label < caseValue[n].size()
                                            ? caseValue[n][label] : static_cast<int64_t>(label);
                        line(depth, "case " + std::to_string(value) + ":", tva);
                    }

                    const int t = caseIdx[n][c];
                    if (t < 0) {
                        if (valid) {
                            char target[32];
                            std::snprintf(target, sizeof(target), "%llX",
                                          static_cast<unsigned long long>(targetVA));
                            line(depth + 1, "goto loc_" + std::string(target) + "; /* external case */", tva);
                        } else {
                            line(depth + 1, "break; /* unresolved case target */", tva);
                        }
                        c = groupEnd;
                        continue;
                    }
                    std::string a = goTo(t);
                    if (!a.empty()) {
                        line(depth + 1, a, g.blocks[t].start, SourceOriginGranularity::BasicBlock);
                        c = groupEnd;
                        continue;
                    }
                    context.current = t;
                    context.naturalNext = -1;
                    for (size_t next = groupEnd; next < caseIdx[n].size(); ++next) {
                        if (caseIdx[n][next] >= 0 && caseIdx[n][next] != t) {
                            context.naturalNext = caseIdx[n][next];
                            break;
                        }
                    }
                    if (context.naturalNext < 0 && switchDefaultIdx[n] >= 0 && switchDefaultIdx[n] != t)
                        context.naturalNext = switchDefaultIdx[n];
                    const size_t firstLine = lines_.size();
                    switchStack.push_back(context);
                    emitFrom(t, join, depth + 1);
                    switchStack.pop_back();
                    if (caseBodyNeedsBreak(firstLine)) line(depth + 1, "break;", tva);
                    c = groupEnd;
                }
                if (switchDefaultValid[n]) {
                    line(depth, "default:", tva);
                    const int t = switchDefaultIdx[n];
                    if (t < 0) {
                        char target[32];
                        std::snprintf(target, sizeof(target), "goto loc_%llX; /* external default */",
                                      (unsigned long long)switchDefaultTarget[n]);
                        line(depth + 1, target, tva);
                    } else {
                        std::string a = goTo(t);
                        if (!a.empty()) line(depth + 1, a, g.blocks[t].start, SourceOriginGranularity::BasicBlock);
                        else {
                            context.current = t;
                            context.naturalNext = -1;
                            const size_t firstLine = lines_.size();
                            switchStack.push_back(context);
                            emitFrom(t, join, depth + 1);
                            switchStack.pop_back();
                            if (caseBodyNeedsBreak(firstLine)) line(depth + 1, "break;", tva);
                        }
                    }
                }
                line(depth, "}", tva);
                return join;
            }
            case Term::Fall: {
                int t = fallIdx[n];
                for (auto it = switchStack.rbegin(); it != switchStack.rend(); ++it) {
                    const SwitchCtx& sw = *it;
                    if (t >= 0 && t != sw.current && t < static_cast<int>(sw.entries.size()) && sw.entries[t] &&
                        t == sw.naturalNext) {
                        needLabel[t] = 1;
                        line(depth, "goto " + locLabel(t) + "; /* switch fallthrough */", tva);
                        return -1;
                    }
                }
                std::string a = goTo(t);
                if (a.empty()) return t;
                if (a == "continue;") return -1;
                line(depth, a, tva); return -1;
            }
            case Term::ExternalFallthrough: {
                char target[32];
                std::snprintf(target, sizeof(target), "%llX",
                              static_cast<unsigned long long>(fallTarget[n]));
                line(depth, "goto ext_" + std::string(target) + "; /* external fallthrough */", tva);
                return -1;
            }
            case Term::Cond: {
                int ct = trueIdx[n], cf = falseIdx[n];
                std::string cond = condString(condMnem[n], flag[n], false);
                std::string inverseCondition = condString(condMnem[n], flag[n], true);
                if (representation_ == DecompileRepresentationLevel::High && g.complete &&
                    ExplainX86Condition(condMnem[n], flag[n], tva).resolved) {
                    auto eligibleDecision = [&](int next) {
                        if (next < 0 || next >= N || next == n || visited[next] || isHeader[next] ||
                            needLabel[next] || term[next] != Term::Cond || !stmts[next].empty() ||
                            std::find(roots.begin(), roots.end(), next) != roots.end()) return false;
                        size_t incoming = 0;
                        for (const auto& edges : succ)
                            incoming += std::count(edges.begin(), edges.end(), next);
                        return incoming == 1 && ExplainX86Condition(condMnem[next], flag[next], termVA(next)).resolved;
                    };
                    int consumed = -1;
                    if (ct >= 0 && cf >= 0 && eligibleDecision(cf)) {
                        const int next = cf;
                        if (trueIdx[next] == ct && falseIdx[next] >= 0) {
                            cond = "(" + cond + ") || (" + condString(condMnem[next], flag[next], false) + ")";
                            inverseCondition = "(" + inverseCondition + ") && (" + condString(condMnem[next], flag[next], true) + ")";
                            cf = falseIdx[next]; consumed = next;
                        } else if (falseIdx[next] == ct && trueIdx[next] >= 0) {
                            cond = "(" + cond + ") || (" + condString(condMnem[next], flag[next], true) + ")";
                            inverseCondition = "(" + inverseCondition + ") && (" + condString(condMnem[next], flag[next], false) + ")";
                            cf = trueIdx[next]; consumed = next;
                        }
                    }
                    if (consumed < 0 && ct >= 0 && cf >= 0 && eligibleDecision(ct)) {
                        const int next = ct;
                        if (falseIdx[next] == cf && trueIdx[next] >= 0) {
                            cond = "(" + cond + ") && (" + condString(condMnem[next], flag[next], false) + ")";
                            inverseCondition = "(" + inverseCondition + ") || (" + condString(condMnem[next], flag[next], true) + ")";
                            ct = trueIdx[next]; consumed = next;
                        } else if (trueIdx[next] == cf && falseIdx[next] >= 0) {
                            cond = "(" + cond + ") && (" + condString(condMnem[next], flag[next], true) + ")";
                            inverseCondition = "(" + inverseCondition + ") || (" + condString(condMnem[next], flag[next], false) + ")";
                            ct = falseIdx[next]; consumed = next;
                        }
                    }
                    if (consumed >= 0) {
                        visited[consumed] = 1;
                        mergeSourceOrigin(combinedConditions_[tva],
                            {termVA(consumed), true, SourceOriginGranularity::Instruction});
                    }
                }
                // External taken target.
                if (ct < 0) {
                    char tgt[24]; std::snprintf(tgt, sizeof(tgt), "%llX", (unsigned long long)extTarget[n]);
                    // Keep both branch arms explicit.  The taken edge leaves the
                    // supplied function, so every in-function fallthrough block is
                    // controlled by the inverse condition and belongs inside the
                    // else arm.  A one-line guard followed by inline fallthrough is
                    // equivalent in C, but loses that relationship in source-oriented
                    // Python because goto_label() is only an explicit flow placeholder.
                    conditionLine(n, depth, "if (" + cond + ") {");
                    line(depth + 1, "goto loc_" + std::string(tgt) + ";", tva);
                    line(depth, "}", tva);
                    if (cf >= 0) {
                        line(depth, "else {", tva);
                        std::string af = goTo(cf);
                        if (af.empty()) emitFrom(cf, -1, depth + 1);
                        else line(depth + 1, af, tva);
                        line(depth, "}", tva);
                    } else if (fallTargetValid[n]) {
                        char fall[24];
                        std::snprintf(fall, sizeof(fall), "%llX",
                                      static_cast<unsigned long long>(fallTarget[n]));
                        line(depth, "else {", tva);
                        line(depth + 1, "goto ext_" + std::string(fall) +
                                        "; /* external fallthrough */", tva);
                        line(depth, "}", tva);
                    }
                    return -1;
                }
                if (cf < 0 && fallTargetValid[n]) {
                    char fall[24];
                    std::snprintf(fall, sizeof(fall), "%llX",
                                  static_cast<unsigned long long>(fallTarget[n]));
                    line(depth, "if (" + inverseCondition + ") {", tva);
                    line(depth + 1, "goto ext_" + std::string(fall) +
                                    "; /* external fallthrough */", tva);
                    line(depth, "}", tva);
                    line(depth, "else {", tva);
                    std::string at = goTo(ct);
                    if (at.empty()) emitFrom(ct, -1, depth + 1);
                    else line(depth + 1, at, tva);
                    line(depth, "}", tva);
                    return -1;
                }
                std::string at = goTo(ct), af = goTo(cf);
                if (!at.empty() && !af.empty()) {                 // both branches exit
                    conditionLine(n, depth, "if (" + cond + ") " + at);
                    line(depth, af, tva);
                    return -1;
                }
                if (!at.empty()) {                                 // taken exits; fall continues inline
                    conditionLine(n, depth, "if (" + cond + ") " + at);
                    return cf;
                }
                if (!af.empty()) {                                 // fallthrough exits; invert
                    conditionLine(n, depth, "if (" + inverseCondition + ") " + af);
                    return ct;
                }
                // Structured if / if-else with a post-dominator join.
                int f = ipdom[n];
                if (f < 0 && cf >= 0 && cf != ct) {
                    // No common join before exit (both arms independently reach a return).
                    // Bound the then-arm by the else's entry so it can't overrun and
                    // swallow the else / tail, then continue inline from cf. (-1 as the
                    // stop would never match a real block, so the then would run away.)
                    conditionLine(n, depth, "if (" + cond + ") {");
                    emitFrom(ct, cf, depth + 1);
                    line(depth, "}", tva);
                    return cf;
                }
                bool thenEmpty = (ct == f);
                bool elseEmpty = (cf == f);
                if (thenEmpty && elseEmpty) return f;          // condition has no body
                if (thenEmpty) {                               // invert so the body isn't an empty 'then'
                    conditionLine(n, depth, "if (" + inverseCondition + ") {");
                    emitFrom(cf, f, depth + 1);
                    line(depth, "}", tva);
                    return f;
                }
                conditionLine(n, depth, "if (" + cond + ") {");
                emitFrom(ct, f, depth + 1);
                line(depth, "}", tva);
                if (!elseEmpty) {
                    line(depth, "else {", tva);
                    emitFrom(cf, f, depth + 1);
                    line(depth, "}", tva);
                }
                return f;
            }
        }
        return -1;
    }

    void emitLoop(int h, int depth) {
        visited[h] = 1;
        if (needLabel[h]) rawline(locLabel(h) + ":", g.blocks[h].start, SourceOriginGranularity::BasicBlock);
        int follow = loopFollow[h];

        // Pre-tested if the header itself is the 2-way test with one arm leaving
        // the loop, and the header has no side-effecting statements.
        bool pretested = false, bodyIsTrue = false; int bodyEntry = -1;
        if (term[h] == Term::Cond && stmts[h].empty()) {
            int ct = trueIdx[h], cf = falseIdx[h];
            bool ctIn = ct >= 0 && ct < N && inLoop[h][ct];
            bool cfIn = cf >= 0 && cf < N && inLoop[h][cf];
            // The post-loop continuation / break target is the header's OWN exit
            // arm (the side not in the loop), not the loop-wide min-address follow,
            // which in a multi-exit loop can route to a different block and drop cf.
            if (ctIn && !cfIn) { pretested = true; bodyIsTrue = true;  bodyEntry = ct; follow = cf; }
            else if (cfIn && !ctIn) { pretested = true; bodyIsTrue = false; bodyEntry = cf; follow = ct; }
        }

        const int latch = h >= 0 && h < static_cast<int>(loopLatch.size()) ? loopLatch[h] : -1;
        const bool posttested = !pretested && latch >= 0;

        // Make emitFrom's post-loop continuation (loopFollow[h]) agree with the
        // break target so the header's real exit block isn't swallowed.
        if (pretested || posttested) loopFollow[h] = follow;
        loopStack.push_back({ h, follow, posttested ? latch : -1 });
        if (pretested) {
            std::string cond = condString(condMnem[h], flag[h], /*negate=*/!bodyIsTrue);
            conditionLine(h, depth, "while (" + cond + ") {");
            emitFrom(bodyEntry, h, depth + 1);
            line(depth, "}", termVA(h));
            // When the header's taken arm leaves the supplied function, loop
            // recovery consumes that Jcc while choosing the in-loop fallthrough
            // as the body.  Preserve the destination after the reconstructed
            // loop; otherwise a polling/retry loop silently loses its exit edge.
            // `trueIdx < 0` is the validity bit here (VA zero is a valid target).
            if (!bodyIsTrue && trueIdx[h] < 0) {
                char target[24];
                std::snprintf(target, sizeof(target), "%llX",
                              static_cast<unsigned long long>(extTarget[h]));
                line(depth, "goto loc_" + std::string(target) + ";", termVA(h));
            }
        } else if (posttested) {
            const uint64_t latchVA = termVA(latch);
            line(depth, "do {", g.blocks[h].start, SourceOriginGranularity::BasicBlock);
            emitStmts(h, depth + 1);
            if (latch != h) {
                const int next = emitTerminator(h, depth + 1);
                emitFrom(next, latch, depth + 1);
                // The active latch boundary above guarantees this block has not
                // been consumed by a nested arm.  Retain a requested label so
                // exact internal transfers to the condition remain navigable.
                if (!visited[latch]) {
                    visited[latch] = 1;
                    if (needLabel[latch])
                        rawline(locLabel(latch) + ":", g.blocks[latch].start,
                                SourceOriginGranularity::BasicBlock);
                    emitStmts(latch, depth + 1);
                }
            }
            const bool repeatOnTrue = loopRepeatOnTrue[h] != 0;
            const std::string cond = condString(condMnem[latch], flag[latch], !repeatOnTrue);
            line(depth, "} while (" + cond + ");", latchVA);

            // A clipped function can own the complete loop but not its exit
            // destination.  The do/while condition preserves the decision; this
            // explicit transfer preserves the exact destination after it fails.
            if (follow < 0) {
                char target[24];
                if (repeatOnTrue && fallTargetValid[latch]) {
                    std::snprintf(target, sizeof(target), "%llX",
                                  static_cast<unsigned long long>(fallTarget[latch]));
                    line(depth, "goto ext_" + std::string(target) +
                                "; /* external fallthrough */", latchVA);
                } else if (!repeatOnTrue) {
                    std::snprintf(target, sizeof(target), "%llX",
                                  static_cast<unsigned long long>(extTarget[latch]));
                    line(depth, "goto loc_" + std::string(target) + ";", latchVA);
                }
            }
        } else {
            line(depth, "while (1) {", g.blocks[h].start, SourceOriginGranularity::BasicBlock);
            emitStmts(h, depth + 1);
            int nxt = emitTerminator(h, depth + 1);
            emitFrom(nxt, h, depth + 1);
            line(depth, "}", g.blocks[h].start, SourceOriginGranularity::BasicBlock);
        }
        loopStack.pop_back();
    }

    // Stage 4: post-pass that turns a `while (COND) { ...; i++; }` whose induction
    // variable `i` (incremented/decremented as the last body statement and tested
    // in COND) into `for (; COND; i++) { ... }`. Purely textual and conservative:
    // any loop that doesn't match the exact shape is left as a while. Operates on
    // the line/VA vectors in place (the rewritten `for` keeps the while header's
    // VA; the hoisted step line's VA entry is erased with it).
    static void reconstructForLoops(std::vector<std::string>& L, std::vector<uint64_t>& V,
                                    std::vector<SourceOrigin>& O,
                                    std::vector<std::vector<SourceOrigin>>& S) {
        auto indentOf = [](const std::string& l) { size_t i = 0; while (i < l.size() && (l[i] == ' ' || l[i] == '\t')) ++i; return l.substr(0, i); };
        auto trimd = [](const std::string& l) { size_t a = l.find_first_not_of(" \t"); size_t b = l.find_last_not_of(" \t"); return a == std::string::npos ? std::string() : l.substr(a, b - a + 1); };
        auto isIdent = [](const std::string& s) {
            if (s.empty() || !(std::isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
            for (char c : s) if (!(std::isalnum((unsigned char)c) || c == '_')) return false; return true;
        };
        auto wordIn = [](const std::string& hay, const std::string& w) {
            for (size_t p = hay.find(w); p != std::string::npos; p = hay.find(w, p + 1)) {
                bool lok = p == 0 || !(std::isalnum((unsigned char)hay[p - 1]) || hay[p - 1] == '_');
                size_t e = p + w.size();
                bool rok = e >= hay.size() || !(std::isalnum((unsigned char)hay[e]) || hay[e] == '_');
                if (lok && rok) return true;
            }
            return false;
        };
        // Parse "i++" / "i--" / "i += k" / "i -= k", plus the
        // slice-correct form emitted for ECX-style counters such as
        // `i = (uint32_t)((uint32_t)(i) + 1)`.  Keep that complete assignment
        // in the for header: rewriting it as i++ would lose native truncation.
        auto parseStep = [&](const std::string& tin, std::string& id, std::string& step) -> bool {
            std::string t = tin;
            if (!t.empty() && t.back() == ';') t.pop_back();
            if (t.size() > 2) {
                std::string suf = t.substr(t.size() - 2);
                if (suf == "++" || suf == "--") { std::string i = t.substr(0, t.size() - 2); if (isIdent(i)) { id = i; step = t; return true; } }
            }
            for (const char* op : { " += ", " -= " }) {
                size_t o = t.find(op);
                if (o != std::string::npos) { std::string i = t.substr(0, o); if (isIdent(i) && t.find(' ', o + 4) == std::string::npos) { id = i; step = t; return true; } }
            }
            const size_t assign = t.find(" = ");
            if (assign != std::string::npos) {
                const std::string lhs = t.substr(0, assign);
                if (isIdent(lhs)) {
                    std::string compact = t.substr(assign + 3);
                    for (const char* cast : { "(uint8_t)", "(uint16_t)", "(uint32_t)", "(uint64_t)",
                                              "(int8_t)", "(int16_t)", "(int32_t)", "(int64_t)" })
                        for (size_t p = compact.find(cast); p != std::string::npos; p = compact.find(cast))
                            compact.erase(p, std::strlen(cast));
                    compact.erase(std::remove_if(compact.begin(), compact.end(), [](unsigned char c) {
                        return std::isspace(c) != 0 || c == '(' || c == ')';
                    }), compact.end());
                    if (compact == lhs + "+1" || compact == lhs + "-1") {
                        id = lhs;
                        step = t;
                        return true;
                    }
                }
            }
            return false;
        };
        for (size_t i = 0; i < L.size(); ++i) {
            std::string ind = indentOf(L[i]);
            std::string t = trimd(L[i]);
            if (t.rfind("while (", 0) != 0 || t.size() < 10 || t.substr(t.size() - 3) != ") {") continue;
            std::string cond = t.substr(7, t.size() - 10);  // between "while (" and ") {"
            if (cond == "1") continue;
            // Matching close brace at the same indent.
            size_t j = std::string::npos;
            for (size_t k = i + 1; k < L.size(); ++k)
                if (trimd(L[k]) == "}" && indentOf(L[k]) == ind) { j = k; break; }
            if (j == std::string::npos || j == 0) continue;
            // A `continue` (or a `goto` that bypasses the bottom step) skips the step
            // in a while but a for always runs it - so only convert loops whose body
            // has neither. (break/return exit the loop in both forms, so they're safe.)
            bool unsafeJump = false;
            for (size_t k = i + 1; k < j; ++k) {
                std::string tk = trimd(L[k]);
                if (tk == "continue;" || tk.rfind("goto ", 0) == 0) { unsafeJump = true; break; }
            }
            if (unsafeJump) continue;
            // Last non-blank body line is the candidate step; it must sit at the
            // loop's top level (one indent in), not inside a nested block.
            size_t s = j - 1; while (s > i && trimd(L[s]).empty()) --s;
            if (s <= i || indentOf(L[s]).size() != ind.size() + 4) continue;
            std::string id, step;
            if (!parseStep(trimd(L[s]), id, step)) continue;
            if (wordCount(cond, id) == 0) continue;
            L[i] = ind + "for (; " + cond + "; " + step + ") {";
            mergeSourceOrigins(S[i], S[s]);
            auto loopSubstitutions = std::make_shared<SourceLoopSubstitutions>();
            loopSubstitutions->condition = O[i];
            loopSubstitutions->step = O[s];
            loopSubstitutions->condition.loopSubstitutions.reset();
            loopSubstitutions->step.loopSubstitutions.reset();
            MergeSourceEvidence(O[i], O[s]);
            O[i].loopSubstitutions = std::move(loopSubstitutions);
            O[i].transformations |= SourceLoopReconstruction;
            L.erase(L.begin() + s);
            V.erase(V.begin() + s);
            O.erase(O.begin() + s);
            S.erase(S.begin() + s);
        }
    }

    // ---- readability post-passes (Stage 5) -----------------------------------
    // All three operate in place on the parallel line / VA vectors. They never
    // touch the legacy lift (run() gates them behind deep_) and each keeps
    // L.size() == V.size() so the per-line VA invariant holds.

    static std::string ind_of(const std::string& l) { size_t i = 0; while (i < l.size() && (l[i] == ' ' || l[i] == '\t')) ++i; return l.substr(0, i); }
    static std::string trim_(const std::string& l) { size_t a = l.find_first_not_of(" \t"); size_t b = l.find_last_not_of(" \t"); return a == std::string::npos ? std::string() : l.substr(a, b - a + 1); }
    static bool identCh(char c) { return std::isalnum((unsigned char)c) || c == '_'; }
    // Visit actual pseudo-C identifier tokens. Literal contents and comments
    // are evidence text, not variable uses; preserve them byte-for-byte even
    // when an escaped quote or comment delimiter appears inside a literal.
    static bool nextCodeIdentifier(const std::string& text, size_t& scan,
                                   size_t& begin, size_t& end) {
        while (scan < text.size()) {
            if (text[scan] == '\"' || text[scan] == '\'') {
                const char quote = text[scan++];
                while (scan < text.size()) {
                    if (text[scan] == '\\') { scan = std::min(text.size(), scan + 2); continue; }
                    if (text[scan++] == quote) break;
                }
            } else if (text.compare(scan, 2, "//") == 0) {
                scan = text.size();
            } else if (text.compare(scan, 2, "/*") == 0) {
                const size_t close = text.find("*/", scan + 2);
                scan = close == std::string::npos ? text.size() : close + 2;
            } else if (identCh(text[scan])) {
                begin = scan++;
                while (scan < text.size() && identCh(text[scan])) ++scan;
                end = scan;
                if (!std::isdigit(static_cast<unsigned char>(text[begin]))) return true;
            } else ++scan;
        }
        return false;
    }
    // Count only code-token uses; quoted/commented occurrences cannot block or
    // trigger a temporary fold or a friendly-counter rename.
    static int wordCount(const std::string& hay, const std::string& w) {
        int n = 0;
        size_t scan = 0, begin = 0, end = 0;
        while (nextCodeIdentifier(hay, scan, begin, end))
            if (end - begin == w.size() && hay.compare(begin, w.size(), w) == 0) ++n;
        return n;
    }
    // Replace code identifiers only; copy all other bytes from the original.
    static std::string wordReplace(const std::string& s, const std::string& from, const std::string& to) {
        std::string o; o.reserve(s.size());
        size_t scan = 0, begin = 0, end = 0, copied = 0;
        while (nextCodeIdentifier(s, scan, begin, end)) {
            if (end - begin != from.size() || s.compare(begin, from.size(), from) != 0) continue;
            o.append(s, copied, begin - copied);
            o += to;
            copied = end;
        }
        o.append(s, copied, s.size() - copied);
        return o;
    }
    // A "vN" temporary (decompiler-minted, safe to rename/fold): 'v' + digits.
    static bool isTempVar(const std::string& id) {
        if (id.size() < 2 || id[0] != 'v') return false;
        for (size_t i = 1; i < id.size(); ++i) if (!std::isdigit((unsigned char)id[i])) return false;
        return true;
    }

    // (A) Rename loop-counter temporaries (the `vN` driven by a reconstructed
    // `for (; COND; vN++/--/+=)` header) to i / j / k. The pseudo-C lexer limits
    // rewrites to variable identifiers; line count and VA maps are untouched.
    static void prettyNamesPass(
        std::vector<std::string>& L, std::vector<uint64_t>& V, std::vector<SourceOrigin>& O,
        const std::unordered_set<std::string>& reservedIdentifiers,
        const std::unordered_set<std::string>& preservedVariables,
        std::unordered_map<std::string, std::string>& registerNames) {
        (void)V;
        std::vector<std::string> counters;   // discovered order -> i, j, k, ...
        auto noteCounter = [&](const std::string& id) {
            if (!isTempVar(id) || preservedVariables.count(id)) return;
            for (auto& c : counters) if (c == id) return;
            counters.push_back(id);
        };
        for (const std::string& l : L) {
            std::string t = trim_(l);
            if (t.rfind("for (; ", 0) != 0) continue;
            size_t semi = t.rfind("; ");                       // step clause start
            if (semi == std::string::npos) continue;
            std::string step = t.substr(semi + 2);             // "vN++) {" / "vN += k) {"
            // identifier at the head of the step
            size_t e = 0; while (e < step.size() && identCh(step[e])) ++e;
            if (e == 0) continue;
            noteCounter(step.substr(0, e));
        }
        if (counters.empty()) return;
        static const char* kNames[] = { "i", "j", "k", "m", "n" };
        size_t nextName = 0;
        for (const std::string& counter : counters) {
            std::unordered_set<std::string> used = cCodeIdentifiers(L);
            while (nextName < std::size(kNames) &&
                   (used.count(kNames[nextName]) ||
                    reservedIdentifiers.count(kNames[nextName])))
                ++nextName;
            if (nextName >= std::size(kNames)) break;
            const std::string to = kNames[nextName++];
            const auto beforeNames = L;
            rewriteCIdentifier(L, counter, to);
            for (size_t i = 0; i < L.size(); ++i) if (L[i] != beforeNames[i]) O[i].transformations |= SourceCounterRename;
            auto named = registerNames.find(counter);
            if (named != registerNames.end()) {
                registerNames[to] = named->second; registerNames.erase(counter);
            }
        }
    }

    // (B) Expression folding. Two intra-block, conservative rewrites that each
    // erase one line and its matching VA entry (vectors stay equal length):
    //
    //   B1 coalesce  `vN = E;` + `vN OP= R;`  ->  `vN = (E) OP R;`   (the data-flow
    //                pass emits accumulators as an init + compound-assign chain;
    //                fusing them reads like real C). Only when the two lines are
    //                adjacent (same depth), R does not itself reference vN, and the
    //                init RHS has no side effect (no call).
    //   B2 inline    after B1, a `vN = EXPR;` whose vN is used EXACTLY once more in
    //                the whole function — on the very next statement at the same
    //                depth (a store / if / return / assignment) — folds into that
    //                use, deleting the dead def.
    //
    // Both refuse to cross a call/store-bearing RHS into a position that would
    // change evaluation order, and never touch args (a<N>) or stack locals.
    static void foldTempsPass(std::vector<std::string>& L, std::vector<uint64_t>& V,
                              std::vector<SourceOrigin>& O,
                              std::vector<std::vector<SourceOrigin>>& S,
                              const std::unordered_set<std::string>& reservedIdentifiers, SubstitutionReport& report) {
        size_t retainedText = 0, retainedParents = 0;
        for (const auto& event : report.events) {
            retainedText += event.location.size() + event.before.size() + event.replacement.size();
            retainedParents += event.parents.size();
        }
        auto recordFold = [&](SourceOrigin& consumer, const SourceOrigin& definition,
                              const std::string& before, const std::string& replacement) {
            SubstitutionTrace trace;
            trace.truncated = definition.substitutions.truncated;
            if (report.events.size() >= kSubstitutionEventLimit) {
                trace.truncated = report.truncated = true;
                if (report.reason.empty()) report.reason = "Substitution event budget exhausted";
            } else {
                SubstitutionEvent event;
                const bool identifier = !replacement.empty() &&
                    (std::isalpha(static_cast<unsigned char>(replacement[0])) || replacement[0] == '_') &&
                    std::all_of(replacement.begin(), replacement.end(), [](char c) { return identCh(c); });
                char* constantEnd = nullptr;
                std::strtoull(replacement.c_str(), &constantEnd, 0);
                const bool constant = constantEnd != replacement.c_str() && *constantEnd == '\0';
                event.kind = constant ? SubstitutionKind::Constant :
                    identifier ? SubstitutionKind::Copy : SubstitutionKind::Expression;
                event.definitionVA = definition.va;
                event.definitionValid = definition.valid &&
                    definition.granularity == SourceOriginGranularity::Instruction &&
                    definition.supportingVAs.empty() && !definition.supportingLocationsClipped;
                event.consumerVA = consumer.va;
                event.consumerValid = consumer.valid && consumer.granularity == SourceOriginGranularity::Instruction;
                event.truncated = trace.truncated;
                auto retainText = [&](const std::string& text) {
                    const size_t available = kSubstitutionTotalTextLimit - std::min(retainedText, kSubstitutionTotalTextLimit);
                    const size_t count = std::min({text.size(), kSubstitutionTextLimit, available});
                    event.truncated |= count != text.size();
                    retainedText += count;
                    return text.substr(0, count);
                };
                event.location = retainText(before);
                event.before = retainText(before);
                event.replacement = retainText(replacement);
                const size_t parentCount = std::min({definition.substitutions.roots.size(), kSubstitutionParentLimit,
                    kSubstitutionTotalParentLimit - std::min(retainedParents, kSubstitutionTotalParentLimit)});
                event.parents.assign(definition.substitutions.roots.begin(), definition.substitutions.roots.begin() + parentCount);
                retainedParents += parentCount;
                event.truncated |= parentCount != definition.substitutions.roots.size();
                if (event.truncated) {
                    trace.truncated = report.truncated = true;
                    if (report.reason.empty()) report.reason = "Substitution presentation evidence clipped";
                }
                report.events.push_back(std::move(event));
                trace.roots.push_back(static_cast<SubstitutionId>(report.events.size()));
            }
            MergeSubstitutionTrace(consumer.substitutions, trace);
        };
        auto rhsHasCall = [](const std::string& rhs) {
            for (size_t k = 0; k + 1 < rhs.size(); ++k)
                if (rhs[k] == '(' && k > 0 && identCh(rhs[k - 1])) return true;
            return false;
        };
        // Split "lhs OP= rhs;" / "lhs = rhs;" -> (lhs, op-or-empty, rhs) without ';'.
        // op is "" for a plain '=', otherwise the compound operator ("+","<<",...).
        auto parseAssign = [](const std::string& t, std::string& lhs, std::string& op, std::string& rhs) -> bool {
            if (t.empty() || t.back() != ';') return false;
            std::string body = t.substr(0, t.size() - 1);
            // find the assignment '=' that isn't '==', '!=', '<=', '>='.
            for (size_t p = 0; p + 1 < body.size(); ++p) {
                if (body[p] != '=' || body[p + 1] == '=') continue;
                if (p > 0 && (body[p - 1] == '!' || body[p - 1] == '<' || body[p - 1] == '>' || body[p - 1] == '=')) continue;
                // compound op chars sit just before " = "
                size_t ls = p;                       // points at '='
                // require " = " spacing
                if (p == 0 || body[p - 1] != ' ' || p + 1 >= body.size() || body[p + 1] != ' ') {
                    // compound form "lhs OP= rhs": op char immediately precedes '='
                    if (p == 0) return false;
                    // collect the (1-2 char) operator just before '='
                    size_t oe = p; size_t os = p; while (os > 0 && std::string("+-&|^<>*/%").find(body[os - 1]) != std::string::npos) --os;
                    if (os == p) return false;        // not a recognised compound
                    std::string left = body.substr(0, os);
                    while (!left.empty() && left.back() == ' ') left.pop_back();
                    lhs = left; op = body.substr(os, oe - os);
                    std::string r = body.substr(p + 1);
                    size_t rs = r.find_first_not_of(' '); rhs = (rs == std::string::npos) ? "" : r.substr(rs);
                    return !lhs.empty();
                }
                lhs = body.substr(0, ls); while (!lhs.empty() && lhs.back() == ' ') lhs.pop_back();
                op = "";
                std::string r = body.substr(p + 1);
                size_t rs = r.find_first_not_of(' '); rhs = (rs == std::string::npos) ? "" : r.substr(rs);
                return !lhs.empty();
            }
            return false;
        };

        // ---- B1: coalesce init + compound-assign chains ----
        for (size_t i = 0; i + 1 < L.size();) {
            std::string ind = ind_of(L[i]);
            std::string a = trim_(L[i]);
            std::string lhs1, op1, rhs1;
            if (parseAssign(a, lhs1, op1, rhs1) && op1.empty() && isTempVar(lhs1) && !reservedIdentifiers.count(lhs1) && !rhsHasCall(rhs1)) {
                size_t j = i + 1; while (j < L.size() && trim_(L[j]).empty()) ++j;
                if (j < L.size() && ind_of(L[j]) == ind) {
                    std::string lhs2, op2, rhs2;
                    if (parseAssign(trim_(L[j]), lhs2, op2, rhs2) && lhs2 == lhs1 && !op2.empty() &&
                        cIdentifierCount(rhs2, lhs1) == 0 && !rhsHasCall(rhs2)) {
                        // fuse into "vN = E OP R;" keeping the init line's VA. Wrap E
                        // in parens only when it's a compound expression (operator
                        // precedence safety); a bare identifier / number / *(...) /
                        // mem[...] needs none.
                        auto atomic = [&](const std::string& e) {
                            int depth = 0;
                            for (size_t k = 0; k < e.size(); ++k) {
                                char ch = e[k];
                                if (ch == '(' || ch == '[') ++depth;
                                else if (ch == ')' || ch == ']') --depth;
                                else if (depth == 0 && k > 0 && e[k] == ' ') return false;  // a top-level space = operator
                            }
                            return true;
                        };
                        std::string E = atomic(rhs1) ? rhs1 : ("(" + rhs1 + ")");
                        L[i] = ind + lhs1 + " = " + E + " " + op2 + " " + rhs2 + ";";
                        mergeSourceOrigins(S[i], S[j]);
                        recordFold(O[j], O[i], lhs1, rhs1);
                        MergeSourceEvidence(O[i], O[j]);
                        O[i].transformations |= SourceTemporaryFold;
                        L.erase(L.begin() + j);
                        V.erase(V.begin() + j);
                        O.erase(O.begin() + j);
                        S.erase(S.begin() + j);
                        continue;     // re-examine in case of a longer chain
                    }
                }
            }
            ++i;
        }

        // ---- B2: inline a single-use temp into the next statement ----
        for (size_t i = 0; i + 1 < L.size();) {
            std::string ind = ind_of(L[i]);
            std::string a = trim_(L[i]);
            std::string lhs, op, rhs;
            bool advanced = false;
            if (parseAssign(a, lhs, op, rhs) && op.empty() && isTempVar(lhs) && !reservedIdentifiers.count(lhs) && !rhsHasCall(rhs)) {
                size_t j = i + 1; while (j < L.size() && trim_(L[j]).empty()) ++j;
                if (j < L.size() && ind_of(L[j]) == ind) {
                    auto isDeclaration = [&](const std::string& l) {
                        const std::string t = trim_(l);
                        return t == "int " + lhs + ";" ||
                               t == "__int64 " + lhs + ";" ||
                               t == "void *" + lhs + ";";
                    };
                    const auto tokens = lexCCode(L);
                    size_t total = 0;
                    for (size_t k = 0; k < L.size(); ++k)
                        if (k != i && !isDeclaration(L[k]))
                            total += cIdentifierCountOnLine(L, tokens, k, lhs);
                    const size_t onJ = cIdentifierCountOnLine(L, tokens, j, lhs);
                    std::string ut = trim_(L[j]);
                    bool destOk = !ut.empty() && (ut.back() == ';' || ut.back() == '{');
                    bool lvalueUse = false;
                    for (size_t tokenIndex = 0; tokenIndex < tokens[j].size(); ++tokenIndex) {
                        const CCodeToken& token = tokens[j][tokenIndex];
                        if (token.identifier && cTokenText(L[j], token) == lhs &&
                            rewriteableCIdentifier(L, tokens, j, tokenIndex) &&
                            cIdentifierRequiresLvalue(L, tokens, j, tokenIndex)) {
                            lvalueUse = true;
                            break;
                        }
                    }
                    // Catch lvalue wrappers where '=' is not adjacent to the
                    // identifier: BYTE1(v1), members, and subscripts. Skipping
                    // an otherwise legal pointer-base fold is intentionally
                    // conservative; rewriting a definition is never legal B2.
                    std::string nextLhs, nextOp, nextRhs;
                    if (parseAssign(ut, nextLhs, nextOp, nextRhs) &&
                        cIdentifierCount(nextLhs, lhs) != 0)
                        lvalueUse = true;
                    if (total == 1 && onJ == 1 && destOk && !lvalueUse) {
                        if (O[j].loopSubstitutions) {
                            auto parts = std::make_shared<SourceLoopSubstitutions>(*O[j].loopSubstitutions);
                            const size_t stepSeparator = L[j].rfind(';');
                            SourceOrigin& part = stepSeparator != std::string::npos &&
                                wordCount(L[j].substr(stepSeparator + 1), lhs) ? parts->step : parts->condition;
                            recordFold(part, O[i], lhs, rhs);
                            MergeSourceEvidence(part, O[i]);
                            part.transformations |= SourceTemporaryFold;
                            // Copy the newly recorded root into the combined C header.
                            MergeSubstitutionTrace(O[j].substitutions, part.substitutions);
                            O[j].loopSubstitutions = std::move(parts);
                        } else if (O[j].conditionalSubstitutions) {
                            auto parts = std::make_shared<ConditionalSubstitutionTrace>(*O[j].conditionalSubstitutions);
                            const size_t close = pyMatchParen(L[j], L[j].find('('));
                            auto& trace = close != std::string::npos && wordCount(L[j].substr(close + 1), lhs) ?
                                parts->body : parts->condition;
                            SourceOrigin part = O[j]; part.substitutions = trace;
                            recordFold(part, O[i], lhs, rhs);
                            MergeSubstitutionTrace(part.substitutions, O[i].substitutions);
                            trace = part.substitutions;
                            MergeSubstitutionTrace(O[j].substitutions, trace);
                            O[j].conditionalSubstitutions = std::move(parts);
                        } else {
                            recordFold(O[j], O[i], lhs, rhs);
                            // A single-use ternary can move intact into a return
                            // or assignment; keep its distinct input partitions.
                            if (O[i].conditionalSubstitutions)
                                O[j].conditionalSubstitutions = O[i].conditionalSubstitutions;
                        }
                        L[j] = rewrittenCIdentifierLine(L, tokens, j, lhs, "(" + rhs + ")");
                        mergeSourceOrigins(S[j], S[i]);
                        MergeSourceEvidence(O[j], O[i]);
                        O[j].transformations |= SourceTemporaryFold;
                        L.erase(L.begin() + i);
                        V.erase(V.begin() + i);
                        O.erase(O.begin() + i);
                        S.erase(S.begin() + i);
                        // The folded temporary no longer exists; remove its now-
                        // stale declaration as well (and the matching source map).
                        for (size_t d = 0; d < L.size(); ++d) {
                            if (!isDeclaration(L[d])) continue;
                            L.erase(L.begin() + d);
                            V.erase(V.begin() + d);
                            O.erase(O.begin() + d);
                            S.erase(S.begin() + d);
                            break;
                        }
                        advanced = true;
                    }
                }
            }
            if (!advanced) ++i;
        }
    }

    // Recover only syntactically adjacent, sole nested decisions. The emitted
    // scopes prove no intervening statement executes; && retains short-circuit
    // order. An outer else forbids combining its two true conditions.
    void combineNestedConditions() {
        auto closeOf = [&](size_t opener) {
            int depth = 0;
            for (size_t i = opener; i < lines_.size(); ++i) {
                const auto text = trim_(lines_[i]);
                if (!text.empty() && text.back() == '{') ++depth;
                if (text == "}" && --depth == 0) return i;
            }
            return lines_.size();
        };
        auto eraseLine = [&](size_t i) {
            lines_.erase(lines_.begin() + i); lineVAs_.erase(lineVAs_.begin() + i);
            lineOrigins_.erase(lineOrigins_.begin() + i); lineOriginSets_.erase(lineOriginSets_.begin() + i);
        };
        size_t work = 0;
        for (size_t i = 0; i + 3 < lines_.size() && work++ < 4096; ++i) {
            if (opt.cancelled && opt.cancelled()) return;
            const std::string outer = trim_(lines_[i]), inner = trim_(lines_[i + 1]);
            const bool elseArm = outer == "else {";
            if ((!elseArm && (!outer.starts_with("if (") || !outer.ends_with(") {"))) ||
                !inner.starts_with("if (") || !inner.ends_with(") {")) continue;
            const size_t outerClose = closeOf(i), innerClose = closeOf(i + 1);
            if (outerClose >= lines_.size() || innerClose + 1 != outerClose) continue;
            if (!elseArm && outerClose + 1 < lines_.size() &&
                trim_(lines_[outerClose + 1]).starts_with("else") &&
                ind_of(lines_[outerClose + 1]) == ind_of(lines_[i])) continue;
            const std::string first = elseArm ? std::string{} : outer.substr(4, outer.size() - 7);
            const std::string second = inner.substr(4, inner.size() - 7);
            const std::string indentation = ind_of(lines_[i]);
            lines_[i] = indentation + (elseArm ? "else if (" + second : "if ((" + first + ") && (" + second + ")") + ") {";
            mergeSourceOrigins(lineOriginSets_[i], lineOriginSets_[i + 1]);
            if (elseArm) { lineOrigins_[i] = lineOrigins_[i + 1]; lineVAs_[i] = lineVAs_[i + 1]; }
            for (size_t row = i + 2; row <= innerClose; ++row)
                if (lines_[row].size() >= 4) lines_[row].erase(0, 4);
            eraseLine(outerClose);
            eraseLine(i + 1);
            if (i) --i;
        }
    }

    // Comments consume the same typed flag record as the emitted condition.
    // Unresolved or combined expressions remain available in the inspector;
    // textual resemblance never supplies missing comparison evidence.
    void conditionGlossPass(std::vector<std::string>& L, std::vector<uint64_t>& V) {
        for (size_t lineIndex = 0; lineIndex < L.size(); ++lineIndex) {
            std::string& l = L[lineIndex];
            if (l.find("/*") != std::string::npos) continue;          // already glossed
            std::string ind = ind_of(l), t = trim_(l);
            // locate "if (" ... ")" condition
            if (t.rfind("if (", 0) != 0) continue;
            size_t close = pyMatchParen(t, 3);
            if (close == std::string::npos) continue;
            std::string cond = t.substr(4, close - 4);
            // Use the same per-flag evidence as the condition itself, retaining
            // widths/casts and inversion. A text-only guessed gloss is not a
            // substitute for a resolved condition producer.
            if (lineIndex < V.size()) for (int block = 0; block < N; ++block) {
                if (term[block] != Term::Cond || termVA(block) != V[lineIndex]) continue;
                for (bool inverted : { false, true }) {
                    if (cond != condString(condMnem[block], flag[block], inverted)) continue;
                    auto evidence = ExplainX86Condition(condMnem[block], flag[block], V[lineIndex], inverted);
                    if (!evidence.resolved) break;
                    std::string gloss = evidence.summary;
                    const size_t otherwise = gloss.find("; otherwise");
                    if (otherwise != std::string::npos) gloss.resize(otherwise);
                    if (gloss.rfind("Jump when ", 0) == 0) gloss.erase(0, 10);
                    l += " /* " + gloss + " */";
                    break;
                }
                break;
            }

        }
    }

    DecompResult run(uint64_t funcStart) {
        // Production supplies one immutable parsed prototype. Legacy signature
        // text was parsed once in the constructor and shares the same path.
        const FunctionPrototype* prototype = prototype_.get();
        const std::string normalizedSignature = prototype
            ? FormatFunctionPrototype(*prototype, "") : opt.signature;

        // Header line with a resolved name when available.
        std::string fname;
        if (opt.nameFor) fname = opt.nameFor(funcStart);
        if (fname.empty() && prototype) fname = prototype->declaratorName;
        if (fname.empty()) { char b[32]; std::snprintf(b, sizeof(b), "sub_%llX", (unsigned long long)funcStart); fname = b; }

        if (N == 0) {
            DecompResult empty;
            empty.text = "// nothing decoded at this address\n";
            empty.lineVA = { 0 };
            empty.lineOrigins = { { 0, false } };
            empty.lineOriginSets = { {} };
            empty.complete = g.complete;
            empty.incompleteReason = g.incompleteReason;
            return empty;
        }

        // Pass 1: discover which blocks need labels (goto targets).
        needLabel.assign(N, 0);
        auto emitOwnedScope = [&]() {
            bool first = true;
            auto emitRoot = [&](int root) {
                if (root < 0 || root >= N || visited[root]) return;
                if (!first) needLabel[root] = 1;
                emitFrom(root, -1, 1);
                first = false;
            };
            for (int root : roots) emitRoot(root);
            // Defensive compatibility for hand-built graphs with incomplete
            // root metadata: no retained owned block may vanish from output.
            for (int i = 0; i < N; ++i) emitRoot(i);
        };
        visited.assign(N, 0);
        loopStack.clear(); switchStack.clear(); collecting = true; emitted = 0;
        lines_.clear(); lineVAs_.clear(); lineOrigins_.clear(); lineOriginSets_.clear();
        emitOwnedScope();

        // Pass 2: emit for real with labels in place.
        visited.assign(N, 0);
        loopStack.clear(); switchStack.clear(); collecting = false; emitted = 0;
        lines_.clear(); lineVAs_.clear(); lineOrigins_.clear(); lineOriginSets_.clear();
        // Header: when the data-flow pass detected parameters, list exactly those (the
        // body names them a1..aN, so the header matches the body) — this surfaces the
        // x86 cdecl/stdcall + Win64 register args. Keep guessSignature's inferred return
        // type when it gave one. Otherwise fall back to the inferred "<ret> (args)"
        // signature (name spliced in) or a plain nullary header (legacy path unchanged).
        std::string header;
        if (prototype) {
            header = FormatFunctionPrototype(*prototype, fname);
        } else if (deep_ && !df_.explicitSignature.empty()) {
            header = df_.explicitSignature;
            const size_t paren = header.find('(');
            if (paren != std::string::npos) header.insert(paren, fname);
        } else if (deep_ && !df_.args.empty()) {

            std::string ret = "__int64";
            if (!normalizedSignature.empty()) {
                size_t p = normalizedSignature.find('(');
                std::string r = (p == std::string::npos)
                              ? normalizedSignature : normalizedSignature.substr(0, p);
                while (!r.empty() && r.back() == ' ') r.pop_back();
                if (!r.empty()) ret = r;
            }
            header = ret + " " + fname + "(";
            for (size_t i = 0; i < df_.args.size(); ++i) { if (i) header += ", "; header += df_.args[i]; }
            header += ")";
        } else if (!normalizedSignature.empty()) {
            header = normalizedSignature;
            size_t paren = header.find('(');
            if (paren != std::string::npos) header.insert(paren, fname);
            else header += " " + fname + "()";
        } else {
            header = "__int64 " + fname + "()";
        }
        rawline(header);
        rawline("{");
        // Inferred local declarations (data-flow pass): one per assigned non-arg var.
        if (deep_ && !df_.decls.empty()) {
            for (const std::string& d : df_.decls) line(1, d);
            rawline("");
        }
        emitOwnedScope();
        rawline("}");
        if (deep_) {
            // Presentation folds append evidence after DataFlow has published its
            // immutable table. Copy once, retain IDs, then share the final table
            // among every expression in the returned function.
            auto substitutions = df_.substitutions ? std::make_shared<SubstitutionReport>(*df_.substitutions)
                                                  : std::make_shared<SubstitutionReport>();
            for (auto& origin : lineOrigins_) if (origin.substitutionReport)
                origin.substitutionReport = substitutions;
            for (auto& origin : lineOrigins_) if (origin.valid) origin.transformations |= SourceDataFlow;
            const std::unordered_set<std::string> preservedVariables(
                df_.preservedNames.begin(), df_.preservedNames.end());
            std::unordered_set<std::string> preserved = resolvedDataSymbolIdentifiers_;
            preserved.insert(df_.preservedNames.begin(), df_.preservedNames.end());
            reconstructForLoops(lines_, lineVAs_, lineOrigins_, lineOriginSets_);
            // Readability post-passes A -> B -> C (deep path only). Order matters:
            // rename counters first (so folding/gloss see the friendly names), then
            // fold single-use temps, then gloss the surviving conditions.
            const bool high = representation_ == DecompileRepresentationLevel::High;
            const bool prettyNames = legacyRepresentationOptions_ ? opt.prettyNames : high;
            const bool foldTemps = legacyRepresentationOptions_ ? opt.foldTemps : high;
            const bool conditionGloss = legacyRepresentationOptions_ ? opt.conditionGloss : high;
            if (prettyNames)
                prettyNamesPass(lines_, lineVAs_, lineOrigins_, preserved, preservedVariables, df_.registerNames);
            if (foldTemps)      foldTempsPass(lines_, lineVAs_, lineOrigins_, lineOriginSets_, preservedVariables, *substitutions);
            if (high) combineNestedConditions();
            if (conditionGloss) {
                const auto beforeGloss = lines_;
                conditionGlossPass(lines_, lineVAs_);
                for (size_t i = 0; i < lines_.size(); ++i) if (lines_[i] != beforeGloss[i]) lineOrigins_[i].transformations |= SourceConditionGloss;
            }
            // Generated storage names are internal to propagation/structuring.
            // Rename them only after those passes, using exact tokens while
            // preserving strings, authored member identities and every origin.
            if (!df_.displayNames.empty()) {
                const auto renameGenerated = [&](std::string& text) {
                    std::string output;
                    for (size_t i = 0; i < text.size();) {
                        if (text[i] == '\'' || text[i] == '"') {
                            const char quote = text[i]; output += text[i++];
                            while (i < text.size()) {
                                const char c = text[i++]; output += c;
                                if (c == '\\' && i < text.size()) output += text[i++];
                                else if (c == quote) break;
                            }
                        } else if (std::isalpha(static_cast<unsigned char>(text[i])) || text[i] == '_') {
                            const size_t start = i++;
                            while (i < text.size() && (std::isalnum(static_cast<unsigned char>(text[i])) || text[i] == '_')) ++i;
                            const auto token = text.substr(start, i - start);
                            const bool member = start && (text[start - 1] == '.' || text[start - 1] == ':' || text[start - 1] == '>');
                            const auto found = df_.displayNames.find(token);
                            output += !member && found != df_.displayNames.end() ? found->second : token;
                        } else output += text[i++];
                    }
                    text = std::move(output);
                };
                for (auto& text : lines_) renameGenerated(text);
                for (auto& fact : df_.behaviors) {
                    renameGenerated(fact.subject);
                    renameGenerated(fact.value);
                    renameGenerated(fact.condition);
                }
            }

            // Record declarations actually present in the final pseudo-C. A
            // token scan skips comments/literals, so quoted names are not type
            // evidence. Bound each line's display metadata independently.
            std::unordered_map<std::string, std::string> declarations;
            for (const auto& lineText : lines_) {
                const std::string declaration = trim_(lineText);
                for (const char* prefix : {"int ", "__int64 ", "void *"}) {
                    if (declaration.rfind(prefix, 0) != 0 || declaration.empty() || declaration.back() != ';') continue;
                    const std::string name = declaration.substr(std::strlen(prefix), declaration.size() - std::strlen(prefix) - 1);
                    if (!name.empty() && (std::isalpha(static_cast<unsigned char>(name[0])) || name[0] == '_') &&
                        std::all_of(name.begin(), name.end(), [](char c) { return identCh(c); }))
                        declarations.emplace(name, declaration);
                }
            }
            auto attachDeclarations = [&](SourceOrigin& origin, const std::string& text) {
                std::unordered_set<std::string> seen;
                for (size_t p = 0; p < text.size();) {
                    if (text[p] == '\"' || text[p] == '\'') {
                        const char quote = text[p++];
                        while (p < text.size()) {
                            if (text[p] == '\\') { p = std::min(text.size(), p + 2); continue; }
                            if (text[p++] == quote) break;
                        }
                    } else if (text.compare(p, 2, "//") == 0) break;
                    else if (text.compare(p, 2, "/*") == 0) {
                        const auto end = text.find("*/", p + 2);
                        p = end == std::string::npos ? text.size() : end + 2;
                    } else if (std::isalpha(static_cast<unsigned char>(text[p])) || text[p] == '_') {
                        const size_t begin = p++;
                        while (p < text.size() && identCh(text[p])) ++p;
                        const std::string name = text.substr(begin, p - begin);
                        const auto found = declarations.find(name);
                        if (found == declarations.end() || !seen.insert(name).second) continue;
                        auto& notes = origin.inferredDeclarations;
                        if (notes.size() + found->second.size() + 1 > 512) break;
                        if (!notes.empty()) notes += '\n';
                        notes += found->second;
                    } else ++p;
                }
            };
            for (size_t i = 0; i < lines_.size(); ++i) {
                attachDeclarations(lineOrigins_[i], lines_[i]);
                if (lineOrigins_[i].loopSubstitutions) {
                    auto parts = std::make_shared<SourceLoopSubstitutions>(*lineOrigins_[i].loopSubstitutions);
                    const size_t split = lines_[i].rfind(';');
                    if (split != std::string::npos) {
                        attachDeclarations(parts->condition, lines_[i].substr(0, split));
                        attachDeclarations(parts->step, lines_[i].substr(split + 1));
                    }
                    lineOrigins_[i].loopSubstitutions = std::move(parts);
                }
            }
        }
        restoreResolvedDataSymbols(lines_);

        // Join with '\n' + trailing '\n' — byte-identical to the legacy string
        // builder (every line() / rawline() appended its own '\n').
        DecompResult r;
        r.explicitTypeNames = std::move(df_.explicitTypeNames);
        r.behaviors = std::move(df_.behaviors);
        for (const std::string& l : lines_) { r.text += l; r.text += '\n'; }
        r.lineVA = std::move(lineVAs_);
        r.lineOrigins = std::move(lineOrigins_);
        r.lineOriginSets = std::move(lineOriginSets_);
        r.registerNames = std::move(df_.registerNames);
        r.branchExplanations = std::move(df_.branchExplanations);
        r.complete = g.complete && !outputTruncated_;
        r.incompleteReason = g.incompleteReason;
        if (outputTruncated_) {
            if (!r.incompleteReason.empty()) r.incompleteReason += "; ";
            r.incompleteReason += "decompiler output statement budget exhausted";
            r.diagnostics.push_back({DecompileDiagnosticKind::InstructionLimit,
                                     "decompiler output statement budget exhausted"});
        }
        return r;
    }
};

// ----------------------- C -> Python pseudocode (DecompileToPython) ---------
//
// A line-by-line text transform over the structurer's pseudo-C, driven by the
// (machine-generated, hence well-formed) brace/indent shape: "X {" openers turn
// into "X:" headers, "}" closers vanish, statements lose ';' and get operator /
// token rewrites. The C emitter stays byte-identical; only the display differs.

// Find the ')' matching the '(' at s[open] (quote-aware), or npos.
static size_t pyMatchParen(const std::string& s, size_t open) {
    int depth = 0; char quote = 0;
    for (size_t i = open; i < s.size(); ++i) {
        char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') quote = c;
        else if (c == '(') ++depth;
        else if (c == ')') { if (--depth == 0) return i; }
    }
    return std::string::npos;
}

static bool pyIdentChar(char c) { return std::isalnum((unsigned char)c) || c == '_'; }
static bool pyKeyword(const std::string& s);
static bool pyTypeWord(const std::string& s);
static std::string pyIdentifier(const std::string& raw, const char* fallback);

static bool pyDottedIdentifier(const std::string& s) {
    if (s.empty()) return false;
    size_t b = 0;
    while (b < s.size()) {
        size_t e = s.find('.', b);
        if (e == std::string::npos) e = s.size();
        std::string part = s.substr(b, e - b);
        if (part.empty() || !(std::isalpha((unsigned char)part[0]) || part[0] == '_') || pyKeyword(part))
            return false;
        for (char c : part) if (!pyIdentChar(c)) return false;
        b = e + 1;
    }
    return true;
}

// Remove syntax that is valid on C literals but not on Python literals. Native
// instruction operands commonly retain ULL/i64/f suffixes, and data references
// may be rendered as wide C strings. The value itself is unchanged.
static std::string pyLiteralSyntax(const std::string& s) {
    static const char* kSuffixes[] = {
        "ui64", "i64", "ull", "llu", "ul", "lu", "ll", "u", "l", "f",
    };
    std::string out;
    out.reserve(s.size());
    char quote = 0;
    for (size_t i = 0; i < s.size();) {
        const char c = s[i];
        if (quote) {
            out += c;
            if (c == '\\' && i + 1 < s.size()) {
                out += s[i + 1];
                i += 2;
                continue;
            }
            if (c == quote) quote = 0;
            ++i;
            continue;
        }
        if (c == '"' || c == '\'') {
            quote = c;
            out += c;
            ++i;
            continue;
        }

        // L"...", u8"...", U'...' -> ordinary Python str literals. Python's
        // `u` prefix would be legal, but dropping every C width prefix produces
        // one stable spelling and avoids the invalid `u8`/`L` variants.
        const bool boundary = i == 0 || !pyIdentChar(s[i - 1]);
        size_t prefix = 0;
        if (boundary && i + 2 < s.size() && s[i] == 'u' && s[i + 1] == '8' &&
            (s[i + 2] == '"' || s[i + 2] == '\''))
            prefix = 2;
        else if (boundary && i + 1 < s.size() &&
                 (s[i] == 'L' || s[i] == 'u' || s[i] == 'U') &&
                 (s[i + 1] == '"' || s[i + 1] == '\''))
            prefix = 1;
        if (prefix) {
            i += prefix;
            continue;
        }

        if (std::isdigit((unsigned char)c) && boundary) {
            size_t j = i;
            bool decimalFloat = false;
            if (j + 2 <= s.size() && s[j] == '0' && j + 1 < s.size() &&
                (s[j + 1] == 'x' || s[j + 1] == 'X')) {
                j += 2;
                while (j < s.size() && std::isxdigit((unsigned char)s[j])) ++j;
            } else if (j + 2 <= s.size() && s[j] == '0' && j + 1 < s.size() &&
                       (s[j + 1] == 'b' || s[j + 1] == 'B')) {
                j += 2;
                while (j < s.size() && (s[j] == '0' || s[j] == '1')) ++j;
            } else {
                while (j < s.size() && std::isdigit((unsigned char)s[j])) ++j;
                if (j < s.size() && s[j] == '.') {
                    decimalFloat = true;
                    ++j;
                    while (j < s.size() && std::isdigit((unsigned char)s[j])) ++j;
                }
                if (j < s.size() && (s[j] == 'e' || s[j] == 'E')) {
                    decimalFloat = true;
                    size_t exponent = j++;
                    if (j < s.size() && (s[j] == '+' || s[j] == '-')) ++j;
                    size_t digits = j;
                    while (j < s.size() && std::isdigit((unsigned char)s[j])) ++j;
                    if (digits == j) j = exponent; // malformed exponent: leave it alone
                }
            }

            size_t suffixLen = 0;
            for (const char* suffix : kSuffixes) {
                const size_t n = std::strlen(suffix);
                if (j + n > s.size()) continue;
                bool equal = true;
                for (size_t k = 0; k < n; ++k)
                    if (std::tolower((unsigned char)s[j + k]) != suffix[k]) { equal = false; break; }
                if (equal && (j + n == s.size() || !pyIdentChar(s[j + n]))) {
                    suffixLen = n;
                    break;
                }
            }
            bool legacyOctal = !decimalFloat && j > i + 1 && s[i] == '0';
            for (size_t k = i + 1; legacyOctal && k < j; ++k)
                if (s[k] < '0' || s[k] > '7') legacyOctal = false;
            if (legacyOctal) {
                out += "0o";
                out.append(s, i + 1, j - i - 1);
            } else {
                out.append(s, i, j - i);
            }
            i = j + suffixLen;
            continue;
        }

        out += c;
        ++i;
    }
    return out;
}

// nameFor deliberately accepts analyst-authored labels. When one is used as a
// call target, make only the callable token Python-safe; operands and qualified
// import spellings (`kernel32.CreateFileW`) remain otherwise untouched.
static std::string pyCallNames(std::string s) {
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c != '(') continue;

        size_t e = i;
        while (e > 0 && std::isspace((unsigned char)s[e - 1])) --e;
        size_t b = e;
        while (b > 0) {
            char x = s[b - 1];
            if (x == '=' || x == ',' || x == ';' || x == '[' || x == ']' ||
                x == '(' || x == ')' || x == '{' || x == '}' || x == '?' ||
                (x == ':' && (b < 2 || s[b - 2] != ':') &&
                 (b == s.size() || s[b] != ':'))) break;
            if (x == '!') {
                size_t pos = b - 1;
                bool left = pos > 0 && pyIdentChar(s[pos - 1]);
                bool right = pos + 1 < s.size() && pyIdentChar(s[pos + 1]);
                if (!left || !right) break;
            }
            // Include bitwise NOT: ~(value) is a unary expression, while a
            // tilde embedded in an analyst label still needs name sanitation.
            if (std::string("+-*/%&|^<>~").find(x) != std::string::npos) {
                size_t pos = b - 1;
                bool leftIdent = pos > 0 && pyIdentChar(s[pos - 1]);
                bool rightIdent = pos + 1 < s.size() && pyIdentChar(s[pos + 1]);
                bool arrow = (x == '-' && pos + 1 < s.size() && s[pos + 1] == '>') ||
                             (x == '>' && pos > 0 && s[pos - 1] == '-');
                if (!arrow && (!leftIdent || !rightIdent)) break; // unary/deref or a real operator boundary
                bool spaced = (pos > 0 && std::isspace((unsigned char)s[pos - 1])) ||
                              (pos + 1 < s.size() && std::isspace((unsigned char)s[pos + 1]));
                bool paired = (pos > 0 && ((x == '&' && s[pos - 1] == '&') ||
                                           (x == '|' && s[pos - 1] == '|') ||
                                           (x == '<' && (s[pos - 1] == '<' || s[pos - 1] == '=')) ||
                                           (x == '>' && (s[pos - 1] == '>' || s[pos - 1] == '=')))) ||
                              (pos + 1 < s.size() && ((x == '&' && s[pos + 1] == '&') ||
                                                     (x == '|' && s[pos + 1] == '|') ||
                                                     (x == '<' && (s[pos + 1] == '<' || s[pos + 1] == '=')) ||
                                                     (x == '>' && (s[pos + 1] == '>' || s[pos + 1] == '='))));
                if (spaced || paired) break;
            }
            --b;
        }
        while (b < e && std::isspace((unsigned char)s[b])) ++b;
        if (e <= b) continue;
        if (s.compare(b, 7, "return ") == 0) b += 7;
        while (b < e && std::isspace((unsigned char)s[b])) ++b;
        if (e <= b) continue;

        std::string raw = s.substr(b, e - b);
        std::string normalized;
        normalized.reserve(raw.size());
        for (size_t k = 0; k < raw.size();) {
            if (k + 1 < raw.size() && raw[k] == ':' && raw[k + 1] == ':') {
                normalized += '.'; k += 2;
            } else if (k + 1 < raw.size() && raw[k] == '-' && raw[k + 1] == '>') {
                normalized += '.'; k += 2;
            } else normalized += raw[k++];
        }
        std::string replacement = pyDottedIdentifier(normalized)
            ? normalized : pyIdentifier(normalized, "func");
        if (replacement == raw) continue;
        const size_t gap = i - e;
        s.replace(b, e - b, replacement);
        i = b + replacement.size() + gap;
    }
    return s;
}

static bool pyLooksLikeCast(const std::string& inside) {
    bool signal = false;
    bool token = false;
    for (size_t i = 0; i < inside.size();) {
        while (i < inside.size() && std::isspace((unsigned char)inside[i])) ++i;
        if (i == inside.size()) break;
        if (inside[i] == '*' || inside[i] == '&') {
            signal = true;
            ++i;
            continue;
        }
        if (!(std::isalpha((unsigned char)inside[i]) || inside[i] == '_')) return false;
        size_t b = i++;
        while (i < inside.size() && pyIdentChar(inside[i])) ++i;
        std::string word = inside.substr(b, i - b);
        token = true;
        const bool suffixType = word.size() > 2 && word.compare(word.size() - 2, 2, "_t") == 0;
        const bool namedType = std::isupper((unsigned char)word[0]) || word.rfind("__", 0) == 0;
        signal = signal || pyTypeWord(word) || suffixType || namedType;
        if (i + 1 < inside.size() && inside[i] == ':' && inside[i + 1] == ':') {
            signal = true;
            i += 2;
        }
    }
    return token && signal;
}

static bool pyCallableValue(const std::string& raw) {
    const std::string s = trim(raw);
    if (s.empty() || !(std::isalpha((unsigned char)s[0]) || s[0] == '_')) return false;
    size_t i = 1;
    while (i < s.size() && pyIdentChar(s[i])) ++i;
    while (i < s.size()) {
        if (s[i] == '.') {
            if (++i >= s.size() || !(std::isalpha((unsigned char)s[i]) || s[i] == '_')) return false;
            while (i < s.size() && pyIdentChar(s[i])) ++i;
            continue;
        }
        if (s[i] == '[') {
            int depth = 1;
            char quote = 0;
            for (++i; i < s.size() && depth; ++i) {
                const char c = s[i];
                if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
                if (c == '"' || c == '\'') quote = c;
                else if (c == '[') ++depth;
                else if (c == ']') --depth;
            }
            if (depth) return false;
            continue;
        }
        return false;
    }
    return true;
}

// `(*fp)(x)` becomes `(fp)(x)` during dereference lowering. Parenthesized
// callables are legal Python, but the native spelling is simply `fp(x)` (and
// likewise `mem[address](x)` for an indirect call through memory).
static std::string pyUnwrapCallableGroups(std::string s) {
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c != '(') continue;
        const size_t close = pyMatchParen(s, i);
        if (close == std::string::npos || close + 1 >= s.size() || s[close + 1] != '(' ||
            !pyCallableValue(s.substr(i + 1, close - i - 1)))
            continue;
        s.erase(close, 1);
        s.erase(i, 1);
        if (i) --i;
    }
    return s;
}

static bool pyNoneTokenAt(const std::string& s, size_t p) {
    return p + 4 <= s.size() && s.compare(p, 4, "None") == 0 &&
           (p == 0 || !pyIdentChar(s[p - 1])) &&
           (p + 4 == s.size() || !pyIdentChar(s[p + 4]));
}

// Equality against a null pointer is identity in source-level Python. Canonical
// spacing also repairs compact C forms such as `p!=NULL` after NULL -> None.
static std::string pyNoneComparisons(std::string s) {
    char quote = 0;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        const bool equal = s[i] == '=' && s[i + 1] == '=';
        const bool unequal = s[i] == '!' && s[i + 1] == '=';
        if (!equal && !unequal) continue;

        size_t leftEnd = i;
        while (leftEnd > 0 && std::isspace((unsigned char)s[leftEnd - 1])) --leftEnd;
        const bool leftNone = leftEnd >= 4 && pyNoneTokenAt(s, leftEnd - 4);
        size_t right = i + 2;
        while (right < s.size() && std::isspace((unsigned char)s[right])) ++right;
        const bool rightNone = pyNoneTokenAt(s, right);
        if (!leftNone && !rightNone) continue;

        size_t replaceBegin = i;
        while (replaceBegin > 0 && std::isspace((unsigned char)s[replaceBegin - 1])) --replaceBegin;
        size_t replaceEnd = i + 2;
        while (replaceEnd < s.size() && std::isspace((unsigned char)s[replaceEnd])) ++replaceEnd;
        const std::string replacement = unequal ? " is not " : " is ";
        s.replace(replaceBegin, replaceEnd - replaceBegin, replacement);
        i = replaceBegin + replacement.size() - 1;
    }
    return s;
}

static size_t pyUnaryOperandEnd(const std::string& s, size_t start) {
    for (;;) {
        while (start < s.size() && std::isspace((unsigned char)s[start])) ++start;
        if (start >= s.size()) return std::string::npos;
        if ((s[start] == '!' && start + 1 < s.size() && s[start + 1] != '=') ||
            s[start] == '~' || s[start] == '+' || s[start] == '-') {
            ++start;
            continue;
        }
        break;
    }
    if (s[start] == '(') {
        const size_t close = pyMatchParen(s, start);
        return close == std::string::npos ? close : close + 1;
    }
    if (s[start] == '*' && start + 1 < s.size() && s[start + 1] == '(') {
        const size_t close = pyMatchParen(s, start + 1);
        return close == std::string::npos ? close : close + 1;
    }
    if (!(std::isalpha((unsigned char)s[start]) || s[start] == '_' ||
          std::isdigit((unsigned char)s[start])))
        return start + 1;

    size_t end = start + 1;
    while (end < s.size() && (pyIdentChar(s[end]) || s[end] == '.')) ++end;
    for (;;) {
        if (end < s.size() && s[end] == '(') {
            const size_t close = pyMatchParen(s, end);
            if (close == std::string::npos) return close;
            end = close + 1;
            continue;
        }
        if (end < s.size() && s[end] == '[') {
            int depth = 1;
            char quote = 0;
            size_t i = end + 1;
            for (; i < s.size() && depth; ++i) {
                const char c = s[i];
                if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
                if (c == '"' || c == '\'') quote = c;
                else if (c == '[') ++depth;
                else if (c == ']') --depth;
            }
            if (depth) return std::string::npos;
            end = i;
            continue;
        }
        break;
    }
    return end;
}

struct PyIntegerCast {
    const char* spelling;
    const char* intrinsic;
};

// Python integers have unbounded precision, so dropping a native integer cast
// changes both truncation and sign interpretation. Rewrite every fixed-width C
// spelling the lift emits into an explicit pseudo-intrinsic. Work from right to
// left so nested casts retain their original order.
static constexpr PyIntegerCast kIntegerCasts[] = {
        { "(unsigned __int8)", "u8" },   { "(unsigned __int16)", "u16" },
        { "(unsigned __int32)", "u32" }, { "(unsigned __int64)", "u64" },
        { "(signed __int8)", "s8" },     { "(signed __int16)", "s16" },
        { "(signed __int32)", "s32" },   { "(signed __int64)", "s64" },
        { "(__int8)", "s8" },            { "(__int16)", "s16" },
        { "(__int32)", "s32" },          { "(__int64)", "s64" },
        { "(uint8_t)", "u8" },           { "(uint16_t)", "u16" },
        { "(uint32_t)", "u32" },         { "(uint64_t)", "u64" },
        { "(int8_t)", "s8" },            { "(int16_t)", "s16" },
        { "(int32_t)", "s32" },          { "(int64_t)", "s64" },
        { "(std::uint8_t)", "u8" },      { "(std::uint16_t)", "u16" },
        { "(std::uint32_t)", "u32" },    { "(std::uint64_t)", "u64" },
        { "(std::int8_t)", "s8" },       { "(std::int16_t)", "s16" },
        { "(std::int32_t)", "s32" },     { "(std::int64_t)", "s64" },
        { "(unsigned char)", "u8" },     { "(signed char)", "s8" },
        { "(char)", "s8" },              { "(unsigned short int)", "u16" },
        { "(signed short int)", "s16" }, { "(short int)", "s16" },
        { "(unsigned short)", "u16" },   { "(signed short)", "s16" },
        { "(short)", "s16" },            { "(unsigned int)", "u32" },
        { "(signed int)", "s32" },       { "(int)", "s32" },
        { "(unsigned)", "u32" },         { "(signed)", "s32" },
        { "(unsigned long long int)", "u64" },
        { "(signed long long int)", "s64" }, { "(long long int)", "s64" },
        { "(unsigned long long)", "u64" }, { "(signed long long)", "s64" },
        { "(long long)", "s64" },
        { "(BYTE)", "u8" },              { "(WORD)", "u16" },
        { "(DWORD)", "u32" },            { "(QWORD)", "u64" },
        { "(BOOL)", "s32" },             { "(WCHAR)", "u16" },
        { "(HRESULT)", "s32" },          { "(bool)", "bool" },
};

static std::string pyIntegerCasts(std::string s) {
    for (size_t pass = 0; pass <= s.size(); ++pass) {
        size_t found = std::string::npos;
        const PyIntegerCast* cast = nullptr;
        char quote = 0;
        for (size_t i = 0; i < s.size(); ++i) {
            const char c = s[i];
            if (quote) {
                if (c == '\\') ++i;
                else if (c == quote) quote = 0;
                continue;
            }
            if (c == '"' || c == '\'') { quote = c; continue; }
            if (c != '(') continue;
            for (const PyIntegerCast& candidate : kIntegerCasts) {
                const size_t n = std::strlen(candidate.spelling);
                if (s.compare(i, n, candidate.spelling) == 0) {
                    found = i;
                    cast = &candidate;
                    break;
                }
            }
        }
        if (!cast) break;

        size_t operand = found + std::strlen(cast->spelling);
        while (operand < s.size() && std::isspace((unsigned char)s[operand])) ++operand;
        const size_t end = pyUnaryOperandEnd(s, operand);
        if (end == std::string::npos || end <= operand) break;
        std::string value = trim(s.substr(operand, end - operand));
        while (value.size() >= 2 && value.front() == '(' &&
               pyMatchParen(value, 0) == value.size() - 1)
            value = trim(value.substr(1, value.size() - 2));
        const std::string replacement = std::string(cast->intrinsic) + "(" + value + ")";
        s.replace(found, end - found, replacement);
    }
    return s;
}

// Python's `not` binds less tightly than comparisons and arithmetic, while C's
// `!` is a unary operator. Parenthesize only when text follows the operand that
// would otherwise change the grouping (`!x == y` -> `(not x) == y`).
static std::string pyProtectLogicalNot(std::string s) {
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c != '!' || (i + 1 < s.size() && s[i + 1] == '=')) continue;
        size_t operand = i + 1;
        while (operand < s.size() && std::isspace((unsigned char)s[operand])) ++operand;
        const size_t end = pyUnaryOperandEnd(s, operand);
        if (end == std::string::npos) continue;
        size_t next = end;
        while (next < s.size() && std::isspace((unsigned char)s[next])) ++next;
        const bool logicalBoundary = next + 1 < s.size() &&
            (s.compare(next, 2, "&&") == 0 || s.compare(next, 2, "||") == 0);
        const bool safe = next == s.size() || logicalBoundary ||
            (next < s.size() && std::string(")],;").find(s[next]) != std::string::npos);
        if (safe) continue;
        const std::string replacement = "(not " + s.substr(operand, end - operand) + ")";
        s.replace(i, end - i, replacement);
        i += replacement.size() - 1;
    }
    return s;
}

// C logical operators produce integer 0/1; Python and/or return an operand.
// Keep their lazy evaluation, but normalize any logical expression used as a
// value. Delimiter frames handle arguments, indices, assignments, and grouped
// arithmetic without recursively parsing arbitrary expression nesting. A direct
// if/while condition needs only truthiness and can keep its shorter spelling.
static std::string pyLogicalValues(const std::string& s, bool topLevelValue) {
    struct Frame { size_t start; bool logical; };
    struct Event { size_t position; bool open; };
    std::vector<Frame> frames{{0, false}};
    std::vector<Event> events;
    auto finish = [&](size_t end) {
        Frame& frame = frames.back();
        if (frame.logical && (topLevelValue || frames.size() > 1)) {
            size_t begin = frame.start;
            while (begin < end && std::isspace((unsigned char)s[begin])) ++begin;
            while (end > begin && std::isspace((unsigned char)s[end - 1])) --end;
            if (begin < end) {
                events.push_back({begin, true});
                events.push_back({end, false});
            }
        }
        frame.logical = false;
    };
    char quote = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '(' || c == '[' || c == '{') {
            frames.push_back({i + 1, false});
            continue;
        }
        if (c == ')' || c == ']' || c == '}') {
            if (frames.size() > 1) {
                finish(i);
                frames.pop_back();
            }
            continue;
        }
        const bool assignment = c == '=' &&
            (i == 0 || std::string("=!<>").find(s[i - 1]) == std::string::npos) &&
            (i + 1 == s.size() || s[i + 1] != '=');
        if (c == ',' || assignment) {
            finish(i);
            frames.back().start = i + 1;
            continue;
        }
        if (std::isalpha((unsigned char)c) || c == '_') {
            size_t end = i + 1;
            while (end < s.size() && pyIdentChar(s[end])) ++end;
            if ((end - i == 3 && s.compare(i, 3, "and") == 0) ||
                (end - i == 2 && s.compare(i, 2, "or") == 0))
                frames.back().logical = true;
            i = end - 1;
        }
    }
    if (frames.size() != 1) return s; // Leave malformed expressions unchanged.
    finish(s.size());
    if (events.empty()) return s;
    std::sort(events.begin(), events.end(), [](const Event& a, const Event& b) {
        if (a.position != b.position) return a.position < b.position;
        return a.open < b.open; // Close a finished value before the next begins.
    });
    std::string out;
    out.reserve(s.size() + events.size() * 6);
    size_t copied = 0;
    for (const Event& event : events) {
        out.append(s, copied, event.position - copied);
        out += event.open ? "int(bool(" : "))";
        copied = event.position;
    }
    out.append(s, copied, s.size() - copied);
    return out;
}

// The native lifter emits grouped ternaries for predicated definitions:
// (condition) ? (selected) : (old). Rewrite from the innermost expression out
// after casts/calls have been normalized, so Python keywords cannot be mistaken
// for callable names. Quote-aware grouping also keeps literal '?' untouched.
static std::string pyConditionalValues(std::string s) {
    for (size_t pass = 0; pass < 128; ++pass) {
        std::vector<size_t> opens;
        size_t lastGroup = std::string::npos;
        size_t question = std::string::npos, condition = std::string::npos;
        char quote = 0;
        for (size_t i = 0; i < s.size(); ++i) {
            const char c = s[i];
            if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
            if (c == '"' || c == '\'') { quote = c; continue; }
            if (c == '(') opens.push_back(i);
            else if (c == ')' && !opens.empty()) {
                lastGroup = opens.back(); opens.pop_back();
            } else if (c == '?') {
                size_t before = i;
                while (before && std::isspace((unsigned char)s[before - 1])) --before;
                if (before && s[before - 1] == ')' && lastGroup != std::string::npos) {
                    question = i; condition = lastGroup;
                }
            }
        }
        if (question == std::string::npos) break;
        auto skipSpace = [&](size_t i) {
            while (i < s.size() && std::isspace((unsigned char)s[i])) ++i;
            return i;
        };
        const size_t selected = skipSpace(question + 1);
        if (selected >= s.size() || s[selected] != '(') break;
        const size_t selectedEnd = pyMatchParen(s, selected);
        if (selectedEnd == std::string::npos) break;
        const size_t colon = skipSpace(selectedEnd + 1);
        if (colon >= s.size() || s[colon] != ':') break;
        const size_t unselected = skipSpace(colon + 1);
        if (unselected >= s.size() || s[unselected] != '(') break;
        const size_t unselectedEnd = pyMatchParen(s, unselected);
        if (unselectedEnd == std::string::npos) break;
        const std::string replacement = "(" + s.substr(selected, selectedEnd - selected + 1) +
            " if " + trim(s.substr(condition, question - condition)) + " else " +
            s.substr(unselected, unselectedEnd - unselected + 1) + ")";
        s.replace(condition, unselectedEnd - condition + 1, replacement);
    }
    return s;
}

// Expression rewrite: fixed-width integer casts -> sN/uN, *(X) -> mem[X],
// &(X) -> addr(X), strip pointer/display casts, ! -> not, && / || -> and / or,
// hi:lo -> (hi, lo).
// Quote-aware so string literals inlined by dataRefFor pass through untouched.
static std::string pyExpr(std::string s, bool logicalValue = true) {
    s = pyLiteralSyntax(s);
    s = pyCallNames(std::move(s));
    s = pyProtectLogicalNot(std::move(s));
    s = pyIntegerCasts(std::move(s));
    // A C indirect call spells a callable value as `(*fp)(args)` (or
    // `(**(addr))(args)` for a pointer loaded from memory). Python calls the
    // value directly. Remove exactly the call-site dereference here; the normal
    // memory pass below still turns any remaining `*(addr)` into `mem[addr]`.
    char quote = 0;
    for (size_t i = 0; i + 2 < s.size(); ++i) {
        char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c != '(' || s[i + 1] != '*') continue;
        size_t close = pyMatchParen(s, i);
        if (close != std::string::npos && close + 1 < s.size() && s[close + 1] == '(')
            s.erase(i + 1, 1);   // (*fp)(...) -> (fp)(...)
    }

    // *(X) -> mem[X]. The C lift only ever emits the literal "*(" for a memory
    // dereference (multiplication always has spaces around '*').
    quote = 0;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
        char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '*' && s[i + 1] == '(') {
            size_t close = pyMatchParen(s, i + 1);
            if (close == std::string::npos) break;
            s = s.substr(0, i) + "mem[" + s.substr(i + 2, close - (i + 2)) + "]" + s.substr(close + 1);
            // continue scanning forward; inner derefs (now inside mem[...]) still match
        }
    }
    static const char* kCasts[] = {
        "(const void *)", "(const char *)", "(const wchar_t *)", "(unsigned char *)",
        "(void *)", "(char *)", "(wchar_t *)",
        "(size_t)", "(ssize_t)", "(intptr_t)", "(uintptr_t)",
        "(float)", "(double)", "(long)",
    };
    std::string o; o.reserve(s.size());
    quote = 0;
    for (size_t i = 0; i < s.size();) {
        char c = s[i];
        if (quote) {
            o += c;
            if (c == '\\' && i + 1 < s.size()) { o += s[i + 1]; i += 2; continue; }
            if (c == quote) quote = 0;
            ++i; continue;
        }
        if (c == '"' || c == '\'') { quote = c; o += c; ++i; continue; }
        // C constants -> Python literals, word-boundary safe (so a variable like
        // `truth` or `null_ptr` is never partially rewritten). Only fires at the
        // start of an identifier run whose previous output char isn't an ident char.
        if ((std::isalpha((unsigned char)c) || c == '_') && (o.empty() || !pyIdentChar(o.back()))) {
            static const std::pair<const char*, const char*> kConst[] = {
                { "true", "True" }, { "false", "False" }, { "nullptr", "None" }, { "NULL", "None" },
            };
            bool did = false;
            for (auto& kv : kConst) {
                size_t n = std::strlen(kv.first);
                if (s.compare(i, n, kv.first) == 0 && (i + n >= s.size() || !pyIdentChar(s[i + n]))) {
                    o += kv.second; i += n; did = true; break;
                }
            }
            if (did) continue;
        }
        if (c == '&' && i + 1 < s.size() && s[i + 1] == '&') {
            while (!o.empty() && std::isspace((unsigned char)o.back())) o.pop_back();
            o += " and "; i += 2;
            while (i < s.size() && std::isspace((unsigned char)s[i])) ++i;
            continue;
        }
        if (c == '|' && i + 1 < s.size() && s[i + 1] == '|') {
            while (!o.empty() && std::isspace((unsigned char)o.back())) o.pop_back();
            o += " or "; i += 2;
            while (i < s.size() && std::isspace((unsigned char)s[i])) ++i;
            continue;
        }
        if (c == '-' && i + 1 < s.size() && s[i + 1] == '>') { o += '.'; i += 2; continue; }
        if (c == ':' && i + 1 < s.size() && s[i + 1] == ':') { o += '.'; i += 2; continue; }
        if (c == '&' && i + 1 < s.size() && s[i + 1] == '(') { o += "addr"; ++i; continue; }   // lea: &(X) -> addr(X)
        if (c == '!' && (i + 1 >= s.size() || s[i + 1] != '=')) { o += "not "; ++i; continue; }
        if (c == '(') {   // strip C casts
            bool stripped = false;
            for (const char* cast : kCasts) {
                size_t n = std::strlen(cast);
                if (s.compare(i, n, cast) == 0) { i += n; stripped = true; break; }
            }
            if (!stripped) {
                const size_t close = pyMatchParen(s, i);
                size_t next = close == std::string::npos ? close : close + 1;
                while (next != std::string::npos && next < s.size() &&
                       std::isspace((unsigned char)s[next])) ++next;
                const bool spaced = close != std::string::npos && next > close + 1;
                const bool binaryAfterSpace = next < s.size() && spaced &&
                    std::string("+-*/%&|^<>=?").find(s[next]) != std::string::npos;
                // A cast must be followed by an operand. Closing delimiters
                // and separators instead mean this was a grouped value, e.g.
                // helper((MAGIC)) or table[(value_t)]. Uppercase/suffix-based
                // type guesses alone must not erase those expressions.
                const bool operandFollows = next < s.size() &&
                    (pyIdentChar(s[next]) ||
                     std::string("(\"'!~+-*&").find(s[next]) != std::string::npos ||
                     (s[next] == '.' && next + 1 < s.size() &&
                      std::isdigit((unsigned char)s[next + 1])));
                if (close != std::string::npos && operandFollows && !binaryAfterSpace &&
                    pyLooksLikeCast(s.substr(i + 1, close - i - 1))) {
                    i = close + 1;
                    stripped = true;
                }
            }
            if (stripped) continue;
        }
        if (c == ':' && !o.empty() && pyIdentChar(o.back())
            && i + 1 < s.size() && (std::isalpha((unsigned char)s[i + 1]) || s[i + 1] == '_')) {
            // hi:lo register pair (1-operand mul/div lift) -> a (hi, lo) tuple
            size_t bs = o.size(); while (bs > 0 && pyIdentChar(o[bs - 1])) --bs;
            std::string hi = o.substr(bs);
            size_t j = i + 1; while (j < s.size() && pyIdentChar(s[j])) ++j;
            std::string lo = s.substr(i + 1, j - (i + 1));
            o.resize(bs); o += "(" + hi + ", " + lo + ")";
            i = j; continue;
        }
        o += c; ++i;
    }
    return pyLogicalValues(pyConditionalValues(pyUnwrapCallableGroups(pyNoneComparisons(std::move(o)))),
                           logicalValue);
}

static std::string pyStripOuterParens(std::string s) {
    s = trim(s);
    while (s.size() >= 2 && s.front() == '(' && pyMatchParen(s, 0) == s.size() - 1)
        s = trim(s.substr(1, s.size() - 2));
    return s;
}

static bool pyTopLevelComparison(const std::string& input, std::string& lhs,
                                 std::string& op, std::string& rhs) {
    const std::string s = pyStripOuterParens(input);
    int paren = 0, bracket = 0;
    char quote = 0;
    size_t found = std::string::npos;
    size_t width = 0;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '(') { ++paren; continue; }
        if (c == ')') { --paren; continue; }
        if (c == '[') { ++bracket; continue; }
        if (c == ']') { --bracket; continue; }
        if (paren || bracket) continue;
        size_t n = 0;
        if (i + 1 < s.size() &&
            (s.compare(i, 2, "==") == 0 || s.compare(i, 2, "!=") == 0 ||
             s.compare(i, 2, "<=") == 0 || s.compare(i, 2, ">=") == 0))
            n = 2;
        else if (c == '<' || c == '>')
            n = 1;
        if (!n) continue;
        if (found != std::string::npos) return false;
        found = i;
        width = n;
        i += n - 1;
    }
    if (found == std::string::npos) return false;
    lhs = trim(s.substr(0, found));
    op = s.substr(found, width);
    rhs = trim(s.substr(found + width));
    return !lhs.empty() && !rhs.empty();
}

static uint16_t pyNativeRegisterWidth(std::string reg) {
    reg = trim(reg);
    for (char& c : reg) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    static constexpr const char* k8[] = {
        "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh",
        "sil", "dil", "bpl", "spl"
    };
    static constexpr const char* k16[] = {
        "ax", "bx", "cx", "dx", "si", "di", "bp", "sp"
    };
    static constexpr const char* k32[] = {
        "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"
    };
    static constexpr const char* k64[] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp"
    };
    for (const char* candidate : k8)  if (reg == candidate) return 8;
    for (const char* candidate : k16) if (reg == candidate) return 16;
    for (const char* candidate : k32) if (reg == candidate) return 32;
    for (const char* candidate : k64) if (reg == candidate) return 64;

    if (reg.size() >= 2 && reg[0] == 'r' && std::isdigit(static_cast<unsigned char>(reg[1]))) {
        size_t end = 1;
        while (end < reg.size() && std::isdigit(static_cast<unsigned char>(reg[end]))) ++end;
        const int number = std::atoi(reg.substr(1, end - 1).c_str());
        if (number < 8 || number > 15) return 0;
        const std::string suffix = reg.substr(end);
        if (suffix.empty()) return 64;
        if (suffix == "d") return 32;
        if (suffix == "w") return 16;
        if (suffix == "b") return 8;
    }
    return 0;
}

static bool pyRedundantRegisterWidthCast(const std::string& value, std::string& reg) {
    const std::string candidate = pyStripOuterParens(value);
    static constexpr struct { const char* prefix; uint16_t width; } kCasts[] = {
        { "u8(", 8 }, { "s8(", 8 }, { "u16(", 16 }, { "s16(", 16 },
        { "u32(", 32 }, { "s32(", 32 }, { "u64(", 64 }, { "s64(", 64 },
    };
    for (const auto& cast : kCasts) {
        const size_t prefixLength = std::strlen(cast.prefix);
        if (candidate.size() <= prefixLength || candidate.compare(0, prefixLength, cast.prefix) != 0 ||
            candidate.back() != ')' || pyMatchParen(candidate, prefixLength - 1) != candidate.size() - 1)
            continue;
        const std::string inner = pyStripOuterParens(
            candidate.substr(prefixLength, candidate.size() - prefixLength - 1));
        if (pyNativeRegisterWidth(inner) != cast.width) return false;
        reg = inner;
        return true;
    }
    return false;
}

// Preserve the comparison emitted from native flag provenance, including an
// explicit == 0 / != 0.  Python truthiness is shorter, but it hides the TEST/CMP
// relationship the pseudocode is meant to explain and can make a goto arm look
// less directly connected to its machine-code predicate.  A width conversion
// around the matching architectural register is redundant for equality with
// zero, so `test eax, eax` remains the more direct `eax != 0`.
static std::string pyCondition(const std::string& c) {
    const std::string expr = pyExpr(c, false);
    std::string lhs, op, rhs;
    if (!pyTopLevelComparison(expr, lhs, op, rhs) || (op != "==" && op != "!="))
        return expr;
    if (lhs == "0") std::swap(lhs, rhs);
    if (rhs != "0") return expr;
    std::string reg;
    return pyRedundantRegisterWidthCast(lhs, reg) ? reg + " " + op + " 0" : expr;
}

// LOBYTE/LOWORD/BYTE1 are readable C lvalues, but function-call syntax cannot
// appear on the left side of a Python assignment. Preserve the untouched bits
// of the full register variable and explicitly narrow the replacement value.
static bool pyPartialWrite(const std::string& input, std::string& output) {
    std::string t = trim(input);
    int delta = 0;
    if (t.rfind("++", 0) == 0 || t.rfind("--", 0) == 0) {
        delta = t[0] == '+' ? 1 : -1;
        t = trim(t.substr(2));
    }

    struct PartialSpec {
        const char* macro;
        const char* intrinsic;
        const char* mask;
        unsigned shift;
    };
    static constexpr PartialSpec kPartial[] = {
        { "LOBYTE", "u8",  "0xFF",   0 },
        { "LOWORD", "u16", "0xFFFF", 0 },
        { "BYTE1",  "u8",  "0xFF00", 8 },
    };

    const PartialSpec* spec = nullptr;
    for (const PartialSpec& candidate : kPartial) {
        const size_t n = std::strlen(candidate.macro);
        if (t.compare(0, n, candidate.macro) == 0 && t.size() > n && t[n] == '(') {
            spec = &candidate;
            break;
        }
    }
    if (!spec) return false;

    const size_t open = std::strlen(spec->macro);
    const size_t close = pyMatchParen(t, open);
    if (close == std::string::npos) return false;
    const std::string base = pyExpr(trim(t.substr(open + 1, close - open - 1)));
    if (base.empty()) return false;
    std::string tail = trim(t.substr(close + 1));

    if (!delta && (tail == "++" || tail == "--")) {
        delta = tail[0] == '+' ? 1 : -1;
        tail.clear();
    }

    std::string current = std::string(spec->intrinsic) + "(" + base;
    if (spec->shift) current += " >> " + std::to_string(spec->shift);
    current += ")";

    std::string narrowed;
    if (delta) {
        if (!tail.empty()) return false;
        narrowed = std::string(spec->intrinsic) + "(" + current +
                   (delta > 0 ? " + 1)" : " - 1)");
    } else {
        struct AssignmentOp { const char* spelling; const char* binary; };
        static constexpr AssignmentOp kOps[] = {
            { "<<=", "<<" }, { ">>=", ">>" }, { "+=", "+" }, { "-=", "-" },
            { "*=", "*" },   { "/=", "/" },  { "%=", "%" }, { "&=", "&" },
            { "|=", "|" },   { "^=", "^" },  { "=",  nullptr },
        };
        const AssignmentOp* assignment = nullptr;
        for (const AssignmentOp& candidate : kOps) {
            const size_t n = std::strlen(candidate.spelling);
            if (tail.compare(0, n, candidate.spelling) == 0) {
                assignment = &candidate;
                tail = trim(tail.substr(n));
                break;
            }
        }
        if (!assignment || tail.empty()) return false;
        const std::string rhs = pyExpr(tail);
        if (rhs.empty()) return false;
        narrowed = std::string(spec->intrinsic) + "(";
        if (assignment->binary)
            narrowed += current + " " + assignment->binary + " ";
        narrowed += rhs + ")";
    }

    output = base + " = (" + base + " & ~" + spec->mask + ") | ";
    if (spec->shift)
        output += "(" + narrowed + " << " + std::to_string(spec->shift) + ")";
    else
        output += narrowed;
    return true;
}

// One C statement (trailing ';' already removed) -> a Python statement.
static std::string pyStmt(const std::string& tin) {
    std::string t = tin;
    if (t.empty()) return "pass";
    // Keep inline assembly opaque. In particular, an instruction spelling can
    // itself contain `; `, which must not be mistaken for the div-lift's pair of
    // top-level C statements below.
    if (t.rfind("__asm { ", 0) == 0 && t.size() > 10 && t.compare(t.size() - 2, 2, " }") == 0) {
        std::string body = t.substr(8, t.size() - 10);
        std::string lit = "'";
        for (char c : body) { if (c == '\\' || c == '\'') lit += '\\'; lit += c; }
        lit += '\'';
        return "asm(" + lit + ")";
    }
    // The 1-operand div lift packs two statements into one line; translate both.
    {   // split on top-level "; "
        int depth = 0; char quote = 0;
        for (size_t i = 0; i + 1 < t.size(); ++i) {
            char c = t[i];
            if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
            if (c == '"' || c == '\'') quote = c;
            else if (c == '(' || c == '[') ++depth;
            else if (c == ')' || c == ']') --depth;
            else if (c == ';' && depth == 0 && t[i + 1] == ' ')
                return pyStmt(t.substr(0, i)) + "; " + pyStmt(t.substr(i + 2));
        }
    }
    std::string partial;
    if (pyPartialWrite(t, partial)) return partial;
    if (t == "return")               return "return";
    if (t.rfind("return ", 0) == 0)  return "return " + pyExpr(t.substr(7));
    if (t == "break" || t == "continue") return t;
    if (t.rfind("goto ", 0) == 0) {
        std::string target = trim(t.substr(5));
        if (!target.empty() && target[0] == '*') {
            std::string expression = trim(target.substr(1));
            if (expression.size() >= 2 && expression.front() == '(' &&
                pyMatchParen(expression, 0) == expression.size() - 1)
                expression = expression.substr(1, expression.size() - 2);
            return "indirect_jump(" + pyExpr(expression) + ")";
        }
        std::string quoted = "\"";
        for (char c : target) { if (c == '\\' || c == '"') quoted += '\\'; quoted += c; }
        return "goto_label(" + quoted + "\")"; // explicit placeholder for irreducible direct flow
    }
    if (t.rfind("swap(", 0) == 0 && t.back() == ')') {
        std::string inner = t.substr(5, t.size() - 6), a, b;
        if (split2(inner, a, b)) {
            std::string A = pyExpr(a), B = pyExpr(b);
            // Tuple RHS values are captured together, but Python assigns the
            // targets left-to-right. Store through the original address before
            // replacing a register which may participate in that address:
            // xchg rax, [rax] -> mem[rax], rax = rax, mem[rax].
            const bool simpleA = !A.empty() &&
                (std::isalpha((unsigned char)A.front()) || A.front() == '_') &&
                std::all_of(A.begin(), A.end(), pyIdentChar);
            if (simpleA && B.rfind("mem[", 0) == 0 && B.back() == ']')
                return B + ", " + A + " = " + A + ", " + B;
            return A + ", " + B + " = " + B + ", " + A;
        }
    }
    if (t.size() > 2 && t.compare(t.size() - 2, 2, "++") == 0) return pyExpr(t.substr(0, t.size() - 2)) + " += 1";
    if (t.size() > 2 && t.compare(t.size() - 2, 2, "--") == 0) return pyExpr(t.substr(0, t.size() - 2)) + " -= 1";
    return pyExpr(t);
}

static bool pyTypeWord(const std::string& s) {
    static const char* kWords[] = {
        "void", "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t",
        "short", "int", "long", "float", "double", "auto",
        "signed", "unsigned", "const", "volatile", "restrict", "struct", "class", "enum",
        "size_t", "ssize_t", "intptr_t", "uintptr_t",
        "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
        "__int8", "__int16", "__int32", "__int64",
        "BYTE", "WORD", "DWORD", "QWORD", "BOOL", "WCHAR", "HANDLE", "HWND", "HRESULT",
        "LPVOID", "LPCVOID", "LPSTR", "LPCSTR", "LPWSTR", "LPCWSTR",
    };
    for (const char* w : kWords) if (s == w) return true;
    return false;
}

static bool pyKeyword(const std::string& s) {
    static const char* kWords[] = {
        "False", "None", "True", "and", "as", "assert", "async", "await", "break",
        "class", "continue", "def", "del", "elif", "else", "except", "finally", "for",
        "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
        "pass", "raise", "return", "try", "while", "with", "yield",
    };
    for (const char* w : kWords) if (s == w) return true;
    return false;
}

// Symbols can contain module separators, C++ scopes, punctuation, or even spaces
// from a user rename. Preserve the information in a stable Python identifier
// instead of silently taking only the final identifier fragment.
static std::string pyIdentifier(const std::string& raw, const char* fallback) {
    std::string out; out.reserve(raw.size() + 1);
    for (char c : raw) {
        if (std::isalnum((unsigned char)c) || c == '_') out += c;
        else if (out.empty() || out.back() != '_') out += '_';
    }
    if (out.empty()) out = fallback;
    if (std::isdigit((unsigned char)out[0])) out.insert(out.begin(), '_');
    if (pyKeyword(out)) out += '_';
    return out;
}

static bool pyCallingConvention(const std::string& s) {
    static const char* kWords[] = {
        "__cdecl", "__fastcall", "__stdcall", "__thiscall", "__vectorcall",
        "cdecl", "fastcall", "stdcall", "thiscall", "WINAPI", "CALLBACK", "NTAPI",
    };
    for (const char* w : kWords) if (s == w) return true;
    return false;
}

static bool pyTypeQualifier(const std::string& s) {
    return s == "const" || s == "volatile" || s == "restrict" ||
           s == "__restrict" || s == "__restrict__" || s == "static" ||
           s == "extern" || s == "register" || s == "constexpr" || s == "constinit";
}

static void pySkipSpace(const std::string& s, size_t& p) {
    while (p < s.size() && std::isspace((unsigned char)s[p])) ++p;
}

static std::string pyReadIdentifier(const std::string& s, size_t& p) {
    const size_t b = p;
    if (p < s.size() && (std::isalpha((unsigned char)s[p]) || s[p] == '_')) {
        while (++p < s.size() && pyIdentChar(s[p])) {}
    }
    return s.substr(b, p - b);
}

// Read only a declaration's type prefix. Template punctuation belongs to that
// prefix, never to an initializer (where '<' and '>' may be comparisons). This
// is deliberately a small display grammar, not a C++ expression/type resolver.
struct PyTypePrefix {
    size_t end = 0;
    std::string name;
    bool scalar = false;
    bool string = false;
};

static bool pyReadType(const std::string& s, PyTypePrefix& type,
                       bool allowUnknown = false) {
    size_t p = 0;
    pySkipSpace(s, p);
    bool qualifiedByWord = false;
    std::string word;
    for (;;) {
        word = pyReadIdentifier(s, p);
        if (!pyTypeQualifier(word)) break;
        qualifiedByWord = true;
        pySkipSpace(s, p);
    }
    bool tag = word == "struct" || word == "class" || word == "enum";
    if (tag) {
        pySkipSpace(s, p);
        word = pyReadIdentifier(s, p);
        if (word == "class" || word == "struct") {
            pySkipSpace(s, p);
            word = pyReadIdentifier(s, p);
        }
    }
    if (word.empty() || pyKeyword(word)) return false;
    std::string name = word;
    const bool known = pyTypeWord(word);
    bool qualified = false, templated = false;
    for (;;) {
        pySkipSpace(s, p);
        if (p < s.size() && s[p] == '<') {
            const size_t begin = p++;
            int depth = 1;
            char quote = 0;
            for (; p < s.size() && depth; ++p) {
                const char ch = s[p];
                if (quote) { if (ch == '\\') ++p; else if (ch == quote) quote = 0; continue; }
                if (ch == '"' || ch == '\'') quote = ch;
                else if (ch == '<') ++depth;
                else if (ch == '>') --depth;
                else if (ch == ';' || ch == '{' || ch == '}') return false;
            }
            if (depth || quote || p > s.size()) return false;
            name += s.substr(begin, p - begin);
            templated = true;
            pySkipSpace(s, p);
        }
        if (s.compare(p, 2, "::") != 0) break;
        p += 2;
        pySkipSpace(s, p);
        word = pyReadIdentifier(s, p);
        if (word.empty()) return false;
        name += "::" + word;
        qualified = true;
    }
    const bool suffixType = name.size() > 2 && name.compare(name.size() - 2, 2, "_t") == 0;
    if (!known && !qualified && !tag && !qualifiedByWord && !suffixType &&
        !std::isupper((unsigned char)name[0]) && !allowUnknown) return false;

    // Multi-word scalar types, e.g. unsigned long long, plus trailing cv words.
    if (known && !qualified && !templated && !tag) {
        for (;;) {
            size_t next = p;
            const std::string more = pyReadIdentifier(s, next);
            if (more != "signed" && more != "unsigned" && more != "short" &&
                more != "long" && more != "int" && more != "char" && more != "double") break;
            name += " " + more;
            p = next;
            pySkipSpace(s, p);
        }
    }
    for (;;) {
        size_t next = p;
        if (!pyTypeQualifier(pyReadIdentifier(s, next))) break;
        p = next;
        pySkipSpace(s, p);
    }
    type.end = p;
    type.name = name;
    type.scalar = known && !qualified && !templated && !tag;
    type.string = name == "std::string" || name == "std::wstring" ||
                  name == "std::u8string" || name == "std::u16string" || name == "std::u32string";
    return true;
}

// Return the name portion before a function's opening parenthesis. The emitter
// always puts the return type/calling convention first, but the actual symbol can
// be a user-authored phrase or a qualified C++/module name.
static std::string pyFunctionName(const std::string& prefix) {
    PyTypePrefix parsed;
    if (pyReadType(prefix, parsed, true)) {
        size_t p = parsed.end;
        for (;;) {
            pySkipSpace(prefix, p);
            if (p < prefix.size() && (prefix[p] == '*' || prefix[p] == '&')) { ++p; continue; }
            size_t next = p;
            const std::string word = pyReadIdentifier(prefix, next);
            if (!pyCallingConvention(word) && !pyTypeQualifier(word)) break;
            p = next;
        }
        if (p < prefix.size()) return trim(prefix.substr(p));
    }
    size_t p = 0;
    bool sawType = false;
    bool firstWord = true;
    bool expectTag = false;
    while (p < prefix.size() && std::isspace((unsigned char)prefix[p])) ++p;
    while (p < prefix.size()) {
        while (p < prefix.size() && (std::isspace((unsigned char)prefix[p]) ||
                                     prefix[p] == '*' || prefix[p] == '&')) ++p;
        size_t b = p;
        while (p < prefix.size() && !std::isspace((unsigned char)prefix[p]) &&
               prefix[p] != '*' && prefix[p] != '&') ++p;
        if (b == p) break;
        std::string word = prefix.substr(b, p - b);
        bool suffixType = word.size() > 2 && word.compare(word.size() - 2, 2, "_t") == 0;
        bool upperType = word.size() > 1;
        for (char c : word) if (std::isalpha((unsigned char)c) && !std::isupper((unsigned char)c)) upperType = false;
        bool convention = pyCallingConvention(word);
        bool type = expectTag || pyTypeWord(word) || suffixType || (upperType && !sawType);
        // A user-defined return type (`Widget foo`) is indistinguishable from a
        // bare symbol until there is a following token. Function headers emitted
        // by this decompiler always have a return type, so consume that first word.
        if (firstWord && !type && !convention &&
            prefix.find_first_not_of(" \t*&", p) != std::string::npos)
            type = true;
        if (!type && !convention)
            return trim(prefix.substr(b));
        expectTag = word == "struct" || word == "class" || word == "enum";
        if (type) sawType = true;
        firstWord = false;
    }

    // Unknown/malformed return type: the final token is still a better function
    // name than emitting an empty or invalid `def` line.
    size_t e = prefix.find_last_not_of(" \t*&");
    if (e == std::string::npos) return std::string();
    size_t b = e + 1;
    while (b > 0 && !std::isspace((unsigned char)prefix[b - 1]) &&
           prefix[b - 1] != '*' && prefix[b - 1] != '&') --b;
    return prefix.substr(b, e - b + 1);
}

// Split a C parameter list without treating commas in function-pointer types as
// parameter separators.
static std::vector<std::string> pySplitParams(const std::string& s) {
    std::vector<std::string> out;
    int paren = 0, bracket = 0, brace = 0; char quote = 0; size_t begin = 0;
    PyTypePrefix type;
    size_t typeEnd = pyReadType(s, type) ? type.end : 0;
    for (size_t i = 0; i < s.size(); ++i) {
        if (i < typeEnd) { i = typeEnd - 1; continue; }
        char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') quote = c;
        else if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        else if (c == ',' && paren == 0 && bracket == 0 && brace == 0) {
            out.push_back(trim(s.substr(begin, i - begin)));
            begin = i + 1;
            typeEnd = pyReadType(s.substr(begin), type) ? begin + type.end : begin;
        }
    }
    out.push_back(trim(s.substr(begin)));
    return out;
}

// Extract a usable Python parameter name from a typed C declaration. Unnamed
// parameters get stable a<N> placeholders; a sole `void` means no parameters.
static std::string pyParamName(std::string a, size_t ordinal) {
    a = trim(a);
    if (a.empty() || a == "void") return std::string();
    if (a == "...") return "*args";

    PyTypePrefix type;
    if (pyReadType(a, type) &&
        (type.end < a.size() || type.name != a || pyTypeWord(type.name) ||
         type.name.find("::") != std::string::npos || type.name.find('<') != std::string::npos)) {
        // Default arguments are not part of the parameter name. In particular,
        // never take an identifier from a string literal or constructor call.
        a = a.substr(type.end);
        size_t eq = a.find('=');
        if (eq != std::string::npos) a.erase(eq);
        if (trim(a).empty()) return "a" + std::to_string(ordinal);
    }

    // Function-pointer declarator: `void (*callback)(int, int)` (also accepts
    // calling-convention words between '(' and '*').
    for (size_t star = a.find('*'); star != std::string::npos; star = a.find('*', star + 1)) {
        if (a.rfind('(', star) == std::string::npos) continue;
        size_t b = star + 1; while (b < a.size() && std::isspace((unsigned char)a[b])) ++b;
        if (b >= a.size() || !(std::isalpha((unsigned char)a[b]) || a[b] == '_')) continue;
        size_t e = b + 1; while (e < a.size() && pyIdentChar(a[e])) ++e;
        return a.substr(b, e - b);
    }

    // Drop trailing array extents so `const char *argv[]` ends at `argv`.
    for (;;) {
        size_t e = a.find_last_not_of(" \t");
        if (e == std::string::npos || a[e] != ']') break;
        int depth = 0; size_t b = e;
        for (;;) {
            char c = a[b];
            if (c == ']') ++depth;
            else if (c == '[' && --depth == 0) break;
            if (b == 0) { depth = -1; break; }
            --b;
        }
        if (depth != 0) break;
        a.erase(b);
    }

    // Last identifier is the declarator name. If it is only a C type word, the
    // signature omitted the name (`int`, `char **`) and needs a placeholder.
    for (size_t e = a.size(); e > 0;) {
        while (e > 0 && !pyIdentChar(a[e - 1])) --e;
        size_t b = e; while (b > 0 && pyIdentChar(a[b - 1])) --b;
        if (b == e) break;
        std::string id = a.substr(b, e - b);
        // An identifier before a later '*'/'&' is part of the type, not a name
        // (`Widget *` is an unnamed parameter; `Widget *value` ends at value).
        const bool beforePointer = a.find_first_of("*&", e) != std::string::npos;
        if ((std::isalpha((unsigned char)id[0]) || id[0] == '_') &&
            !pyTypeWord(id) && !beforePointer)
            return id;
        e = b;
    }
    return "a" + std::to_string(ordinal);
}

enum class PyDecl { NotDeclaration, Uninitialized, Initialized };

// Only ordinary literal-only string construction can lose its constructor.
// Count/character, pointer/length and arbitrary object constructors retain their
// calls. Embedded NUL escapes also require the native constructor's length rule.
static bool pyPlainStringLiteral(const std::string& s, bool allowLengthEscapes = false) {
    size_t p = 0;
    bool found = false;
    while (p < s.size()) {
        pySkipSpace(s, p);
        if (p == s.size()) break;
        if (s[p++] != '"') return false;
        found = true;
        bool closed = false;
        while (p < s.size()) {
            const char ch = s[p++];
            if (ch == '"') { closed = true; break; }
            if (ch == '\\') {
                if (p == s.size()) return false;
                if (!allowLengthEscapes &&
                    (s[p] == '0' || s[p] == 'x' || s[p] == 'u' || s[p] == 'U')) return false;
                ++p;
            }
        }
        if (!closed) return false;
    }
    return found;
}

static std::string pyInitializerList(const std::string& s) {
    std::string out = s;
    char quote = 0;
    for (size_t i = 0; i < out.size(); ++i) {
        const char ch = out[i];
        if (quote) { if (ch == '\\') ++i; else if (ch == quote) quote = 0; continue; }
        if (ch == '"' || ch == '\'') quote = ch;
        else if (ch == '{') out[i] = '[';
        else if (ch == '}') out[i] = ']';
    }
    return out;
}

// Translate typed locals without interpreting the type prefix as expression
// text. Validate every declarator before committing: calls, comparisons and
// assignments to type-looking identifiers must never disappear as declarations.
static PyDecl pyDeclaration(const std::string& t, std::string& statement,
                            const std::vector<std::string>& explicitTypes = {}) {
    if (t.empty() || t.back() != ';') return PyDecl::NotDeclaration;
    PyTypePrefix type;
    if (!pyReadType(t, type)) {
        size_t end = 0;
        while (end < t.size() && pyIdentChar(t[end])) ++end;
        const std::string name = t.substr(0, end);
        if (end == 0 || end == t.size() || !std::isspace(static_cast<unsigned char>(t[end])) ||
            std::find(explicitTypes.begin(), explicitTypes.end(), name) == explicitTypes.end())
            return PyDecl::NotDeclaration;
        type.end = end; pySkipSpace(t, type.end);
    }

    // Split comma-separated declarators at top level (`int x = 1, *p = f(a,b)`).
    // The entire type has already been consumed, including its template commas.
    std::string body = t.substr(type.end, t.size() - type.end - 1);
    std::vector<std::string> decls;
    int paren = 0, bracket = 0, brace = 0; char quote = 0; size_t begin = 0;
    for (size_t i = 0; i <= body.size(); ++i) {
        char c = i < body.size() ? body[i] : ',';
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') quote = c;
        else if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        else if (c == ',' && paren == 0 && bracket == 0 && brace == 0) {
            decls.push_back(trim(body.substr(begin, i - begin)));
            begin = i + 1;
        }
    }

    if (paren || bracket || brace || quote || decls.empty()) return PyDecl::NotDeclaration;
    std::string translated;
    for (const std::string& decl : decls) {
        size_t p = 0;
        bool indirect = false, array = false, functionPointer = false;
        if (p < decl.size() && decl[p] == '(') {
            ++p;
            pySkipSpace(decl, p);
            size_t next = p;
            if (pyCallingConvention(pyReadIdentifier(decl, next))) {
                p = next; pySkipSpace(decl, p);
            }
            if (p == decl.size() || decl[p] != '*') return PyDecl::NotDeclaration;
            functionPointer = true;
        }
        for (;;) {
            pySkipSpace(decl, p);
            if (p < decl.size() && (decl[p] == '*' || decl[p] == '&')) {
                indirect = true; ++p; continue;
            }
            size_t next = p;
            if (!pyTypeQualifier(pyReadIdentifier(decl, next))) break;
            p = next;
        }
        std::string name = pyReadIdentifier(decl, p);
        if (name.empty()) return PyDecl::NotDeclaration;
        name = pyIdentifier(name, "local");
        pySkipSpace(decl, p);
        if (functionPointer) {
            if (p == decl.size() || decl[p++] != ')') return PyDecl::NotDeclaration;
            pySkipSpace(decl, p);
            if (p == decl.size() || decl[p] != '(') return PyDecl::NotDeclaration;
            const size_t close = pyMatchParen(decl, p);
            if (close == std::string::npos) return PyDecl::NotDeclaration;
            p = close + 1; pySkipSpace(decl, p);
        }
        while (p < decl.size() && decl[p] == '[') {
            const size_t close = decl.find(']', p + 1);
            if (close == std::string::npos) return PyDecl::NotDeclaration;
            array = true; p = close + 1; pySkipSpace(decl, p);
        }
        if (p == decl.size()) continue; // no invented value for declaration-only locals

        bool direct = false, list = false;
        std::string rhs;
        if (decl[p] == '=' && (p + 1 == decl.size() || decl[p + 1] != '=')) {
            rhs = trim(decl.substr(p + 1));
        } else if (decl[p] == '(' && pyMatchParen(decl, p) == decl.size() - 1) {
            rhs = trim(decl.substr(p + 1, decl.size() - p - 2));
            if (rhs.empty()) continue; // T name() declares a function, not an object
            direct = true;
        } else if (decl[p] == '{' && decl.back() == '}') {
            rhs = decl.substr(p);
            direct = true;
        } else {
            return PyDecl::NotDeclaration;
        }
        if (rhs.empty()) return PyDecl::NotDeclaration;
        if (rhs.front() == '{' && rhs.back() == '}') {
            list = true;
            rhs = trim(rhs.substr(1, rhs.size() - 2));
        }
        if (list && (array || (type.name == "auto" && !direct))) {
            rhs = pyExpr(pyInitializerList("{" + rhs + "}"));
        } else if ((direct || list) && type.string && !indirect &&
                   (rhs.empty() || pyPlainStringLiteral(pyLiteralSyntax(rhs)))) {
            rhs = rhs.empty() ? "\"\"" : pyExpr(rhs);
        } else if (list && !type.scalar && !indirect) {
            // Braces can select an initializer_list overload. Do not rewrite
            // string{'a','b'} as string('a','b') (count/character construction),
            // or guess which constructor an analyst-provided class selects.
            std::string quotedType;
            for (char ch : type.name) {
                if (ch == '\\' || ch == '"') quotedType += '\\';
                quotedType += ch;
            }
            rhs = "list_init(\"" + quotedType + "\", " +
                  pyExpr(pyInitializerList("{" + rhs + "}")) + ")";
        } else if (((direct || list) && !type.scalar && !indirect) ||
                   (type.string && !indirect &&
                    pyPlainStringLiteral(pyLiteralSyntax(rhs), true) &&
                    !pyPlainStringLiteral(pyLiteralSyntax(rhs)))) {
            // Constructor identity/overload stays explicit unless the exact
            // standard-string literal case above proves a plain value display.
            rhs = pyExpr(type.name + "(" + rhs + ")");
        } else {
            if (list && rhs.empty()) rhs = indirect ? "nullptr" : type.name == "bool" ? "false" : "0";
            rhs = pyExpr(rhs);
        }
        if (!translated.empty()) translated += "; ";
        translated += name + " = " + rhs;
    }
    statement = std::move(translated);
    return statement.empty() ? PyDecl::Uninitialized : PyDecl::Initialized;
}

static bool pyIsLabel(const std::string& t) {
    if (t.size() < 2 || t.back() != ':' || t.rfind("loc_", 0) != 0) return false;
    for (size_t i = 4; i + 1 < t.size(); ++i) if (!std::isxdigit((unsigned char)t[i])) return false;
    return true;
}

// Text before a Python # comment, respecting the quoted string used by asm().
static std::string pyCodePart(const std::string& s) {
    bool sq = false, dq = false;
    for (size_t i = 0; i < s.size(); ++i) {
        char c = s[i];
        if ((sq || dq) && c == '\\') { ++i; continue; }
        if (!dq && c == '\'') { sq = !sq; continue; }
        if (!sq && c == '"') { dq = !dq; continue; }
        if (!sq && !dq && c == '#') return trim(s.substr(0, i));
    }
    return trim(s);
}

// Extract an actual trailing C comment, never a delimiter inside a string.
// Multiple trailing block comments (and a final // comment) share one Python
// comment. A literal /* inside comment prose is not another opening delimiter.
static std::string pyTakeTrailingComment(std::string& s) {
    size_t suffix = std::string::npos;
    std::string comment;
    char quote = 0;
    for (size_t i = 0; i < s.size();) {
        const char c = s[i];
        if (quote) {
            if (c == '\\' && i + 1 < s.size()) i += 2;
            else { if (c == quote) quote = 0; ++i; }
            continue;
        }
        if (c == '"' || c == '\'') {
            suffix = std::string::npos; comment.clear(); quote = c; ++i; continue;
        }
        if (c == '/' && i + 1 < s.size() && (s[i + 1] == '*' || s[i + 1] == '/')) {
            const bool lineComment = s[i + 1] == '/';
            const size_t end = lineComment ? s.size() : s.find("*/", i + 2);
            if (end == std::string::npos) break;
            if (suffix == std::string::npos) suffix = i;
            const std::string part = trim(s.substr(i + 2, end - i - 2));
            if (!part.empty()) {
                if (!comment.empty()) comment += "; ";
                comment += part;
            }
            i = lineComment ? s.size() : end + 2;
            continue;
        }
        if (!std::isspace(static_cast<unsigned char>(c))) {
            suffix = std::string::npos; comment.clear();
        }
        ++i;
    }
    if (suffix == std::string::npos) return {};
    s = trim(s.substr(0, suffix));
    return comment.empty() ? std::string() : "  # " + comment;
}

// Remove literals/comments before looking for the lifter's structural tokens.
// Keep character offsets stable so an assignment or memory subscript retains
// its relation to the original expression. This is a bounded display pass.
static std::string pyEvidenceCode(const std::string& input, bool python) {
    std::string result = input;
    char quote = 0;
    bool blockComment = false;
    for (size_t i = 0; i < input.size(); ++i) {
        const char c = input[i];
        if (blockComment) {
            result[i] = ' ';
            if (c == '*' && i + 1 < input.size() && input[i + 1] == '/') {
                result[++i] = ' '; blockComment = false;
            }
            continue;
        }
        if (quote) {
            result[i] = ' ';
            if (c == '\\' && i + 1 < input.size()) result[++i] = ' ';
            else if (c == quote) quote = 0;
            continue;
        }
        if (c == '"' || c == '\'') { result[i] = ' '; quote = c; continue; }
        if ((python && c == '#') || (!python && c == '/' &&
            i + 1 < input.size() && input[i + 1] == '/')) {
            result.resize(i); break;
        }
        if (!python && c == '/' && i + 1 < input.size() && input[i + 1] == '*') {
            result[i] = ' '; result[++i] = ' '; blockComment = true;
        }
    }
    return result;
}

static bool pyEvidenceToken(const std::string& code, const std::string& token) {
    for (size_t at = code.find(token); at != std::string::npos; at = code.find(token, at + 1))
        if (at == 0 || (!pyIdentChar(code[at - 1]) && code[at - 1] != '.')) return true;
    return false;
}

static std::string pyMemoryEvidence(const std::string& code) {
    size_t assignment = std::string::npos;
    int depth = 0;
    bool compound = false;
    for (size_t i = 0; i < code.size(); ++i) {
        const char c = code[i];
        if (c == '(' || c == '[' || c == '{') ++depth;
        else if (c == ')' || c == ']' || c == '}') --depth;
        else if (c == '=' && depth == 0 &&
                 (i + 1 == code.size() || code[i + 1] != '=') &&
                 (i == 0 || std::string("=!<>").find(code[i - 1]) == std::string::npos ||
                  (i > 1 && (code[i - 1] == '<' || code[i - 1] == '>') && code[i - 2] == code[i - 1]))) {
            assignment = i;
            compound = i > 0 && std::string("+-*/%&|^<>").find(code[i - 1]) != std::string::npos;
            break;
        }
    }
    bool reads = false, writes = false;
    depth = 0;
    for (size_t i = 0; i < code.size(); ++i) {
        if (code.compare(i, 4, "mem[") == 0 &&
            (i == 0 || (!pyIdentChar(code[i - 1]) && code[i - 1] != '.'))) {
            // An outer assignment target stores; an address expression such as
            // mem[mem[p]] also reads the nested pointer before that store.
            if (assignment != std::string::npos && i < assignment && depth == 0) {
                writes = true;
                reads = reads || compound;
            } else reads = true;
        }
        if (code[i] == '(' || code[i] == '[' || code[i] == '{') ++depth;
        else if (code[i] == ')' || code[i] == ']' || code[i] == '}') --depth;
    }
    if (reads && writes) return "reads and writes native memory";
    return writes ? "writes native memory" : "reads native memory";
}

static std::string pyEvidenceNote(const std::string& source, const std::string& output) {
    const std::string code = trim(pyEvidenceCode(output, true));
    if (code.empty() || code.rfind("def ", 0) == 0 || code.rfind("case ", 0) == 0) return {};
    const std::string native = trim(pyEvidenceCode(source, false));
    if (native.find("__asm {") != std::string::npos && code.rfind("asm(", 0) == 0)
        return "native instruction retained; high-level effects unresolved";
    if (native.find("goto ") != std::string::npos) {
        if (code.rfind("indirect_jump(", 0) == 0)
            return "computed branch; indirect_jump is a control-flow placeholder";
        if (code.rfind("goto_label(", 0) == 0)
            return "direct branch; goto_label is a control-flow placeholder";
    }
    std::string note;
    if (native.find("*(") != std::string::npos && pyEvidenceToken(code, "mem["))
        note = pyMemoryEvidence(code);
    // Require an actual native cast as well as the corresponding output token;
    // an imported function coincidentally named u8/s32 is not width evidence.
    bool hasWidth = false;
    for (const auto& conversion : kIntegerCasts) {
        if (conversion.intrinsic[0] != 's' && conversion.intrinsic[0] != 'u') continue;
        if (native.find(conversion.spelling) == std::string::npos) continue;
        if (pyEvidenceToken(code, std::string(conversion.intrinsic) + "(")) {
            hasWidth = true; break;
        }
    }
    if (hasWidth) {
        if (!note.empty()) note += "; ";
        note += "sN/uN preserve signed/unsigned N-bit conversion";
    }
    return note;
}

static size_t pyIndentOf(const std::string& s) {
    size_t n = 0;
    while (n < s.size() && (s[n] == ' ' || s[n] == '\t')) ++n;
    return n;
}

static std::vector<std::string> pySplitStatements(const std::string& s) {
    std::vector<std::string> out;
    int paren = 0, bracket = 0, brace = 0;
    char quote = 0;
    size_t begin = 0;
    for (size_t i = 0; i <= s.size(); ++i) {
        const char c = i < s.size() ? s[i] : ';';
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') quote = c;
        else if (c == '(') ++paren;
        else if (c == ')') --paren;
        else if (c == '[') ++bracket;
        else if (c == ']') --bracket;
        else if (c == '{') ++brace;
        else if (c == '}') --brace;
        else if (c == ';' && paren == 0 && bracket == 0 && brace == 0) {
            std::string part = trim(s.substr(begin, i - begin));
            if (!part.empty()) out.push_back(std::move(part));
            begin = i + 1;
        }
    }
    return out;
}

static bool pySimpleAssignment(const std::string& line, std::string& lhs, std::string& rhs) {
    const std::string s = pyCodePart(line);
    int paren = 0, bracket = 0;
    char quote = 0;
    size_t equal = std::string::npos;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '(') { ++paren; continue; }
        if (c == ')') { --paren; continue; }
        if (c == '[') { ++bracket; continue; }
        if (c == ']') { --bracket; continue; }
        if (c != '=' || paren || bracket) continue;
        const char prev = i ? s[i - 1] : 0;
        const char next = i + 1 < s.size() ? s[i + 1] : 0;
        if (next == '=' || std::string("=!<>+-*/%&|^").find(prev) != std::string::npos)
            continue;
        if (equal != std::string::npos) return false;
        equal = i;
    }
    if (equal == std::string::npos) return false;
    lhs = trim(s.substr(0, equal));
    rhs = trim(s.substr(equal + 1));
    if (lhs.empty() || rhs.empty() || !(std::isalpha((unsigned char)lhs[0]) || lhs[0] == '_'))
        return false;
    for (char c : lhs) if (!pyIdentChar(c)) return false;
    return true;
}

static bool pyCodeContainsWord(const std::string& line, const std::string& word) {
    char quote = 0;
    for (size_t i = 0; i < line.size();) {
        const char c = line[i];
        if (quote) {
            if (c == '\\' && i + 1 < line.size()) { i += 2; continue; }
            if (c == quote) quote = 0;
            ++i;
            continue;
        }
        if (c == '"' || c == '\'') { quote = c; ++i; continue; }
        if (c == '/' && i + 1 < line.size() && (line[i + 1] == '/' || line[i + 1] == '*')) break;
        if (i + word.size() <= line.size() && line.compare(i, word.size(), word) == 0 &&
            (i == 0 || !pyIdentChar(line[i - 1])) &&
            (i + word.size() == line.size() || !pyIdentChar(line[i + word.size()])))
            return true;
        ++i;
    }
    return false;
}

static bool pyCodeWritesWord(const std::string& line, const std::string& word) {
    if (!pyCodeContainsWord(line, word)) return false;
    if (line.find("swap(") != std::string::npos) return true;
    for (size_t p = line.find(word); p != std::string::npos; p = line.find(word, p + 1)) {
        if ((p && pyIdentChar(line[p - 1])) ||
            (p + word.size() < line.size() && pyIdentChar(line[p + word.size()])))
            continue;
        size_t left = p;
        while (left > 0 && std::isspace((unsigned char)line[left - 1])) --left;
        if (left >= 2 && (line.compare(left - 2, 2, "++") == 0 ||
                          line.compare(left - 2, 2, "--") == 0))
            return true;
        size_t right = p + word.size();
        while (right < line.size() && std::isspace((unsigned char)line[right])) ++right;
        if (right + 1 < line.size() && (line.compare(right, 2, "++") == 0 ||
                                        line.compare(right, 2, "--") == 0))
            return true;
        if (right < line.size() && line[right] == '=' &&
            (right + 1 == line.size() || line[right + 1] != '='))
            return true;
        if (right + 1 < line.size() && line[right + 1] == '=' &&
            std::string("+-*/%&|^<>").find(line[right]) != std::string::npos)
            return true;
    }
    return false;
}

static bool pyCodeTakesAddressOf(const std::string& line, const std::string& word) {
    for (size_t p = line.find(word); p != std::string::npos; p = line.find(word, p + 1)) {
        if ((p && pyIdentChar(line[p - 1])) ||
            (p + word.size() < line.size() && pyIdentChar(line[p + word.size()])))
            continue;
        size_t marker = p;
        while (marker > 0 && std::isspace((unsigned char)line[marker - 1])) --marker;
        if (marker > 0 && line[marker - 1] == '(') {
            --marker;
            while (marker > 0 && std::isspace((unsigned char)line[marker - 1])) --marker;
        }
        if (marker == 0 || line[marker - 1] != '&') continue;
        size_t before = marker - 1;
        while (before > 0 && std::isspace((unsigned char)line[before - 1])) --before;
        if (before == 0 || std::string("=(,[{!?:+-*/%&|^<>").find(line[before - 1]) != std::string::npos)
            return true;
    }
    return false;
}

static std::string pyCStructurePart(const std::string& line) {
    char quote = 0;
    for (size_t i = 0; i + 1 < line.size(); ++i) {
        const char c = line[i];
        if (quote) { if (c == '\\') ++i; else if (c == quote) quote = 0; continue; }
        if (c == '"' || c == '\'') { quote = c; continue; }
        if (c == '/' && (line[i + 1] == '/' || line[i + 1] == '*'))
            return trim(line.substr(0, i));
    }
    return trim(line);
}

static size_t pyMatchingBlockClose(const std::vector<std::string>& lines, size_t opener) {
    int depth = 0;
    for (size_t i = opener; i < lines.size(); ++i) {
        const std::string t = pyCStructurePart(lines[i]);
        if (t == "{" || (t.size() >= 2 && t.compare(t.size() - 2, 2, " {") == 0)) ++depth;
        if (t == "}" && --depth == 0) return i;
    }
    return std::string::npos;
}

struct PyRangeParts {
    std::string variable;
    std::string stop;
    std::string comparisonCast;
    long long step = 0;
    bool inclusive = false;
};

static bool pyPositiveInteger(const std::string& input, long long& value) {
    const std::string s = pyLiteralSyntax(trim(input));
    if (s.empty()) return false;
    char* end = nullptr;
    errno = 0;
    value = std::strtoll(s.c_str(), &end, 0);
    return end != s.c_str() && *end == '\0' && errno != ERANGE && value > 0;
}

static bool pyParseRangeParts(const std::string& condition, const std::string& stepText,
                              PyRangeParts& out) {
    const std::string step = trim(stepText);
    long long stride = 0;
    std::string variable;
    if (step.size() > 2 && (step.compare(step.size() - 2, 2, "++") == 0 ||
                            step.compare(step.size() - 2, 2, "--") == 0)) {
        variable = trim(step.substr(0, step.size() - 2));
        stride = step.back() == '+' ? 1 : -1;
    } else {
        size_t op = step.find(" += ");
        bool subtract = false;
        if (op == std::string::npos) { op = step.find(" -= "); subtract = true; }
        if (op == std::string::npos) return false;
        variable = trim(step.substr(0, op));
        long long magnitude = 0;
        if (!pyPositiveInteger(step.substr(op + 4), magnitude)) return false;
        stride = subtract ? -magnitude : magnitude;
    }
    if (variable.empty() || !(std::isalpha((unsigned char)variable[0]) || variable[0] == '_')) return false;
    for (char c : variable) if (!pyIdentChar(c)) return false;

    std::string lhs, op, rhs;
    if (!pyTopLevelComparison(pyExpr(condition), lhs, op, rhs)) return false;
    auto stripRedundantParens = [](std::string value) {
        value = trim(value);
        while (value.size() >= 2 && value.front() == '(' &&
               pyMatchParen(value, 0) == value.size() - 1)
            value = trim(value.substr(1, value.size() - 2));
        return value;
    };
    lhs = stripRedundantParens(lhs);
    rhs = stripRedundantParens(rhs);
    auto unwrapFixedCast = [&](const std::string& value, std::string& intrinsic,
                               std::string& inner) {
        const size_t open = value.find('(');
        if (open == std::string::npos || pyMatchParen(value, open) != value.size() - 1)
            return false;
        intrinsic = value.substr(0, open);
        if (intrinsic != "u8" && intrinsic != "u16" && intrinsic != "u32" &&
            intrinsic != "u64" && intrinsic != "s8" && intrinsic != "s16" &&
            intrinsic != "s32" && intrinsic != "s64")
            return false;
        inner = stripRedundantParens(value.substr(open + 1, value.size() - open - 2));
        return !inner.empty();
    };
    std::string lhsCast, rhsCast, lhsInner, rhsInner;
    if (unwrapFixedCast(lhs, lhsCast, lhsInner) &&
        unwrapFixedCast(rhs, rhsCast, rhsInner) && lhsCast == rhsCast) {
        // Keep the cast contract until the start, bound, and terminal step have
        // been proved in range. Otherwise range() would silently erase native
        // signedness or make a wrapping loop appear finite.
        out.comparisonCast = lhsCast;
        lhs = lhsInner;
        rhs = rhsInner;
    }
    if (rhs == variable) {
        std::swap(lhs, rhs);
        if (op == "<") op = ">";
        else if (op == ">") op = "<";
        else if (op == "<=") op = ">=";
        else if (op == ">=") op = "<=";
    }
    if (lhs != variable) return false;
    if (stride > 0 && op != "<" && op != "<=") return false;
    if (stride < 0 && op != ">" && op != ">=") return false;
    out.variable = variable;
    out.stop = rhs;
    out.step = stride;
    out.inclusive = op == "<=" || op == ">=";
    return true;
}

static std::string pyAdjustedRangeStop(const std::string& stop, int delta) {
    char* end = nullptr;
    errno = 0;
    const long long value = std::strtoll(stop.c_str(), &end, 0);
    if (end != stop.c_str() && *end == '\0' && errno != ERANGE &&
        !((delta > 0 && value == LLONG_MAX) || (delta < 0 && value == LLONG_MIN)))
        return std::to_string(value + delta);

    bool atomic = !stop.empty() && (std::isalnum((unsigned char)stop[0]) || stop[0] == '_');
    for (char c : stop) if (!(pyIdentChar(c) || c == '.')) { atomic = false; break; }
    const std::string base = atomic ? stop : "(" + stop + ")";
    return base + (delta > 0 ? " + 1" : " - 1");
}

static bool pyRangeSemanticsSafe(const std::vector<std::string>& lines, size_t opener,
                                 const PyRangeParts& range, const std::string& start,
                                 size_t& close) {
    if (!range.comparisonCast.empty()) {
        auto integer = [](const std::string& input, long long& value) {
            std::string text = pyLiteralSyntax(trim(input));
            while (text.size() >= 2 && text.front() == '(' &&
                   pyMatchParen(text, 0) == text.size() - 1)
                text = trim(text.substr(1, text.size() - 2));
            // pyLiteralSyntax spells C octal in Python's 0o form.
            const size_t prefix = !text.empty() && (text[0] == '-' || text[0] == '+') ? 1 : 0;
            if (text.compare(prefix, 2, "0o") == 0) text.erase(prefix + 1, 1);
            char* end = nullptr;
            errno = 0;
            value = std::strtoll(text.c_str(), &end, 0);
            return end != text.c_str() && *end == '\0' && errno != ERANGE;
        };
        long long first = 0, stop = 0;
        if (!integer(start, first) || !integer(range.stop, stop)) return false;
        const bool isSigned = range.comparisonCast[0] == 's';
        const unsigned bits = static_cast<unsigned>(std::strtoul(range.comparisonCast.c_str() + 1,
                                                               nullptr, 10));
        const long long minimum = !isSigned ? 0 : bits == 64 ? LLONG_MIN : -(1LL << (bits - 1));
        // Values beyond LLONG_MAX are intentionally unproved, including u64
        // bounds; retaining while is preferable to lossy range reconstruction.
        const long long maximum = bits == 64 ? LLONG_MAX :
            (1LL << (isSigned ? bits - 1 : bits)) - 1;
        if (first < minimum || first > maximum || stop < minimum || stop > maximum)
            return false;
        const bool enters = range.step > 0 ?
            (range.inclusive ? first <= stop : first < stop) :
            (range.inclusive ? first >= stop : first > stop);
        if (enters) {
            // Account for the step executed after the last body iteration. A
            // strict bound permits one less unit of overshoot than an inclusive
            // bound. These conservative limits avoid any signed host overflow.
            const long long magnitude = range.step > 0 ? range.step : -range.step;
            const long long overshoot = magnitude - (range.inclusive ? 0 : 1);
            if (range.step > 0 ? stop > maximum - overshoot : stop < minimum + overshoot)
                return false;
        }
    }
    close = pyMatchingBlockClose(lines, opener);
    if (close == std::string::npos) return false;
    for (size_t i = opener + 1; i < close; ++i) {
        if (pyCodeWritesWord(lines[i], range.variable) ||
            pyCodeTakesAddressOf(lines[i], range.variable) ||
            pyCodeContainsWord(lines[i], "goto"))
            return false;
    }

    // range() snapshots its stop once. Reject call/subscript bounds and any
    // simple bound variable that the loop body writes.
    if (range.stop.find('(') != std::string::npos || range.stop.find('[') != std::string::npos)
        return false;
    for (size_t p = 0; p < range.stop.size();) {
        if (!(std::isalpha((unsigned char)range.stop[p]) || range.stop[p] == '_')) { ++p; continue; }
        size_t e = p + 1;
        while (e < range.stop.size() && pyIdentChar(range.stop[e])) ++e;
        const std::string name = range.stop.substr(p, e - p);
        for (size_t i = opener + 1; i < close; ++i)
            if (pyCodeWritesWord(lines[i], name) || pyCodeTakesAddressOf(lines[i], name)) return false;
        p = e;
    }
    for (size_t i = close + 1; i < lines.size(); ++i)
        if (pyCodeContainsWord(lines[i], range.variable)) return false;
    return true;
}

static std::string pyRangeCall(const std::string& start, const PyRangeParts& range) {
    std::string stop = range.stop;
    if (range.inclusive) stop = pyAdjustedRangeStop(stop, range.step > 0 ? 1 : -1);
    if (range.step == 1 && start == "0") return "range(" + stop + ")";
    std::string call = "range(" + start + ", " + stop;
    if (range.step != 1) call += ", " + std::to_string(range.step);
    return call + ")";
}

// The C structurer represents an else-if as an `else` containing one nested
// `if`. Collapse only when that if/else chain is the outer else's sole executable
// child, so Python gets the natural `elif` spelling without changing semantics.
static void pyFoldElif(std::vector<std::string>& lines, std::vector<uint64_t>& vas,
                       std::vector<SourceOrigin>& origins,
                       std::vector<std::vector<SourceOrigin>>& originSets,
                       std::vector<const std::string*>& sources) {
    for (size_t i = 0; i + 1 < lines.size(); ++i) {
        if (trim(lines[i]) != "else:") continue; // keep a commented else untouched
        const size_t outerIndent = pyIndentOf(lines[i]);
        const size_t childIndent = outerIndent + 4;
        const size_t nested = i + 1;
        std::string nestedCode = pyCodePart(lines[nested]);
        if (pyIndentOf(lines[nested]) != childIndent || nestedCode.rfind("if ", 0) != 0 ||
            nestedCode.back() != ':') continue;

        // Find the outer else's end. Blank lines do not carry indentation, while
        // comments do and therefore correctly delimit an outdented suite.
        size_t end = lines.size();
        for (size_t k = nested + 1; k < lines.size(); ++k) {
            if (trim(lines[k]).empty()) continue;
            if (pyIndentOf(lines[k]) <= outerIndent) { end = k; break; }
        }

        bool soleChain = true;
        for (size_t k = nested + 1; k < end; ++k) {
            std::string code = pyCodePart(lines[k]);
            if (code.empty() || pyIndentOf(lines[k]) != childIndent) continue;
            if (code == "else:" || code.rfind("elif ", 0) == 0) continue;
            soleChain = false; break; // a sequential statement also belongs to the outer else
        }
        if (!soleChain) continue;

        // Retain any trailing comment from the nested if header.
        std::string nestedText = trim(lines[nested]);
        lines[i] = std::string(outerIndent, ' ') + "elif " + nestedText.substr(3);
        if (i < vas.size() && nested < vas.size()) vas[i] = vas[nested];
        if (i < origins.size() && nested < origins.size()) origins[i] = origins[nested];
        if (i < originSets.size() && nested < originSets.size())
            mergeSourceOrigins(originSets[i], originSets[nested]);
        sources[i] = sources[nested];
        lines.erase(lines.begin() + nested);
        if (nested < vas.size()) vas.erase(vas.begin() + nested);
        if (nested < origins.size()) origins.erase(origins.begin() + nested);
        if (nested < originSets.size()) originSets.erase(originSets.begin() + nested);
        sources.erase(sources.begin() + nested);
        --end;
        for (size_t k = i + 1; k < end; ++k) {
            size_t ind = pyIndentOf(lines[k]);
            if (ind >= childIndent) lines[k].erase(0, 4);
        }
    }
}

// Consecutive C case labels share one body. Python match has no fallthrough, so
// represent that exact shape as an OR-pattern instead of inventing an empty first
// case (`case 0 | 1:` is the source-level Python equivalent).
static void pyMergeEmptyCases(std::vector<std::string>& lines, std::vector<uint64_t>& vas,
                              std::vector<SourceOrigin>& origins,
                              std::vector<std::vector<SourceOrigin>>& originSets,
                       std::vector<const std::string*>& sources) {
    auto pattern = [](const std::string& line, std::string& value) {
        const std::string code = pyCodePart(line);
        if (trim(line) != code || code.rfind("case ", 0) != 0 || code.back() != ':') return false;
        value = trim(code.substr(5, code.size() - 6));
        return !value.empty() && value != "_";
    };
    for (size_t i = 0; i + 1 < lines.size();) {
        size_t next = i + 1;
        while (next < lines.size() && trim(lines[next]).empty()) ++next;
        std::string first, second;
        if (next == lines.size() || !pattern(lines[i], first) || !pattern(lines[next], second) ||
            pyIndentOf(lines[i]) != pyIndentOf(lines[next])) {
            ++i;
            continue;
        }
        lines[i] = std::string(pyIndentOf(lines[i]), ' ') + "case " + first + " | " + second + ":";
        if (i < originSets.size() && next < originSets.size())
            mergeSourceOrigins(originSets[i], originSets[next]);
        lines.erase(lines.begin() + next);
        if (next < vas.size()) vas.erase(vas.begin() + next);
        if (next < origins.size()) origins.erase(origins.begin() + next);
        if (next < originSets.size()) originSets.erase(originSets.begin() + next);
        sources.erase(sources.begin() + next);
    }
}

// Dropping C declarations/braces and match-ending breaks can expose genuinely
// empty Python suites (an empty spin loop and a break-only switch case are common
// binary shapes). Insert a mapped `pass`; an empty match needs a wildcard case
// because Python's match grammar does not accept a plain statement as its suite.
static void pyEnsureNonEmptySuites(std::vector<std::string>& lines, std::vector<uint64_t>& vas,
                                   std::vector<SourceOrigin>& origins,
                                   std::vector<std::vector<SourceOrigin>>& originSets,
                       std::vector<const std::string*>& sources) {
    const size_t n = lines.size();
    std::vector<size_t> nextCode(n + 1, n);
    for (size_t i = n; i-- > 0;)
        nextCode[i] = pyCodePart(lines[i]).empty() ? nextCode[i + 1] : i;

    std::vector<std::string> rebuilt;
    std::vector<uint64_t> rebuiltVA;
    std::vector<SourceOrigin> rebuiltOrigins;
    std::vector<std::vector<SourceOrigin>> rebuiltOriginSets;
    std::vector<const std::string*> rebuiltSources;
    rebuilt.reserve(n + n / 8 + 2);
    rebuiltVA.reserve(rebuilt.capacity());
    rebuiltOrigins.reserve(rebuilt.capacity());
    rebuiltOriginSets.reserve(rebuilt.capacity());
    rebuiltSources.reserve(rebuilt.capacity());
    for (size_t i = 0; i < lines.size(); ++i) {
        rebuilt.push_back(lines[i]);
        rebuiltVA.push_back(i < vas.size() ? vas[i] : 0);
        rebuiltOrigins.push_back(i < origins.size() ? origins[i] : SourceOrigin{});
        rebuiltOriginSets.push_back(i < originSets.size()
                                  ? originSets[i] : std::vector<SourceOrigin>{});
        rebuiltSources.push_back(sources[i]);
        std::string code = pyCodePart(lines[i]);
        if (code.empty() || code.back() != ':') continue;   // not a compound-statement header
        size_t ind = pyIndentOf(lines[i]);
        size_t j = nextCode[i + 1];
        if (j < lines.size() && pyIndentOf(lines[j]) > ind) continue;

        const uint64_t va = i < vas.size() ? vas[i] : 0;
        if (code.rfind("match ", 0) == 0) {
            rebuilt.push_back(std::string(ind + 4, ' ') + "case _:");
            rebuiltVA.push_back(va);
            rebuiltOrigins.push_back(SourceOrigin{});
            rebuiltOriginSets.push_back({});
            rebuiltSources.push_back(nullptr);
            rebuiltSources.push_back(nullptr);
            rebuiltSources.push_back(nullptr);
            rebuilt.push_back(std::string(ind + 8, ' ') + "pass");
            rebuiltVA.push_back(va);
            rebuiltOrigins.push_back(SourceOrigin{});
            rebuiltOriginSets.push_back({});
        } else {
            rebuilt.push_back(std::string(ind + 4, ' ') + "pass");
            rebuiltVA.push_back(va);
            rebuiltOrigins.push_back(SourceOrigin{});
            rebuiltOriginSets.push_back({});
        }
    }
    lines.swap(rebuilt);
    vas.swap(rebuiltVA);
    origins.swap(rebuiltOrigins);
    originSets.swap(rebuiltOriginSets);
    sources.swap(rebuiltSources);
}

} // namespace

std::string detail::LiftStatementWithExchangeProducer(const Instruction& instruction,
    const std::function<void()>& producer) {
    FlagState flags;
    return liftStmt(instruction, flags, {}, producer);
}
std::string detail::LiftStatementWithProducers(const Instruction& instruction, FlagState& flags,
    const std::function<std::string(uint64_t)>& nameFor, const LightweightProducerHooks& hooks) {
    return liftStmt(instruction, flags, nameFor, {}, &hooks);
}

bool DecompilerCanInlineIdentifierUse(std::string_view line,
                                      std::string_view identifier) {
    if (identifier.empty()) return false;
    const std::vector<std::string> lines{std::string(line)};
    const auto tokens = lexCCode(lines);
    size_t uses = 0;
    for (size_t tokenIndex = 0; tokenIndex < tokens[0].size(); ++tokenIndex) {
        const CCodeToken& token = tokens[0][tokenIndex];
        if (!token.identifier || cTokenText(lines[0], token) != identifier ||
            !rewriteableCIdentifier(lines, tokens, 0, tokenIndex))
            continue;
        ++uses;
        if (cIdentifierRequiresLvalue(lines, tokens, 0, tokenIndex)) return false;
    }
    return uses == 1;
}

static DecompileDiagnosticKind decompileDiagnosticKind(CFGDiagnosticKind kind) {
    switch (kind) {
        case CFGDiagnosticKind::ClippedInput:
            return DecompileDiagnosticKind::ClippedInput;
        case CFGDiagnosticKind::InstructionLimit:
            return DecompileDiagnosticKind::InstructionLimit;
        case CFGDiagnosticKind::DecodeFailure:
            return DecompileDiagnosticKind::DecodeFailure;
        case CFGDiagnosticKind::InvalidInstruction:
            return DecompileDiagnosticKind::InvalidInstruction;
        case CFGDiagnosticKind::MissingDelaySlot:
            return DecompileDiagnosticKind::MissingDelaySlot;
        case CFGDiagnosticKind::JumpTableLimit:
            return DecompileDiagnosticKind::JumpTableLimit;
        case CFGDiagnosticKind::MissingTarget:
            return DecompileDiagnosticKind::MissingTarget;
        case CFGDiagnosticKind::ExternalTarget:
            return DecompileDiagnosticKind::ExternalTarget;
        case CFGDiagnosticKind::MissingChunk:
            return DecompileDiagnosticKind::MissingChunk;
        case CFGDiagnosticKind::OverlappingChunk:
            return DecompileDiagnosticKind::OverlappingChunk;
        case CFGDiagnosticKind::TruncatedOwnership:
            return DecompileDiagnosticKind::TruncatedOwnership;
        case CFGDiagnosticKind::AddressOverflow:
            return DecompileDiagnosticKind::AddressOverflow;
        case CFGDiagnosticKind::Other:
            return DecompileDiagnosticKind::Other;
    }
    return DecompileDiagnosticKind::Other;
}

static void ensureCompletenessDiagnostic(DecompResult& result,
                                         const ControlFlowGraph& graph) {
    for (const CFGDiagnostic& source : graph.diagnostics) {
        DecompileDiagnostic diagnostic{decompileDiagnosticKind(source.kind),
                                       source.message,
                                       source.address,
                                       source.addressValid};
        const bool duplicate = std::any_of(
            result.diagnostics.begin(), result.diagnostics.end(),
            [&](const DecompileDiagnostic& existing) {
                return existing.kind == diagnostic.kind &&
                       existing.message == diagnostic.message &&
                       existing.address == diagnostic.address &&
                       existing.addressValid == diagnostic.addressValid;
            });
        if (!duplicate) result.diagnostics.push_back(std::move(diagnostic));
    }
    if (!result.complete && result.diagnostics.empty()) {
        const std::string message = result.incompleteReason.empty()
                                  ? "decompilation input was incomplete"
                                  : result.incompleteReason;
        // Compatibility graphs constructed by callers may predate typed CFG
        // diagnostics.  Preserve their message, but never infer a kind from its
        // wording: machine-checkable meaning comes only from structured data.
        result.diagnostics.push_back({DecompileDiagnosticKind::Other, message});
    }
}

void RebuildDecompileProvenance(DecompResult& result,
                                const ControlFlowGraph* graph,
                                const std::function<std::string(uint64_t)>& calleeNameFor) {
    if (result.outputTokensOwned) return;
    struct CallSite {
        SourceOrigin origin;
        uint64_t target = 0;
        bool targetValid = false;
        std::string displayName;
    };
    std::vector<CallSite> calls;
    if (graph) {
        for (const BasicBlock& block : graph->blocks) {
            for (const Instruction& instruction : block.insns) {
                uint64_t target = 0;
                if (!InstructionIsCall(instruction) ||
                    !TryGetDirectTarget(instruction, target))
                    continue;
                std::string displayName = calleeNameFor
                                        ? calleeNameFor(target) : std::string();
                if (displayName.empty()) {
                    char fallback[32];
                    std::snprintf(fallback, sizeof(fallback), "sub_%llX",
                                  static_cast<unsigned long long>(target));
                    displayName = fallback;
                }
                calls.push_back({{instruction.address, true,
                                  SourceOriginGranularity::Instruction},
                                 target, true, std::move(displayName)});
            }
        }
    } else {
        calls.reserve(result.calleeLinks.size());
        for (const DecompileCalleeLink& link : result.calleeLinks)
            calls.push_back({link.callSite, link.target, link.targetValid,
                             link.displayName});
    }
    const auto typedTokens = result.presentation ? result.tokenRanges : std::vector<DecompileTokenRange>{};
    result.calleeLinks.clear();
    result.tokenRanges.clear();

    size_t lineCount = 0;
    if (!result.text.empty()) {
        lineCount = static_cast<size_t>(std::count(
            result.text.begin(), result.text.end(), '\n'));
        if (result.text.back() != '\n') ++lineCount;
    }
    if (result.lineOriginSets.size() != lineCount) {
        result.lineOriginSets.assign(lineCount, {});
        for (size_t line = 0; line < lineCount && line < result.lineOrigins.size(); ++line)
            if (result.lineOrigins[line].valid)
                result.lineOriginSets[line].push_back(result.lineOrigins[line]);
    }
    for (std::vector<SourceOrigin>& origins : result.lineOriginSets) {
        std::vector<SourceOrigin> unique;
        for (const SourceOrigin& origin : origins) {
            if (!origin.valid) continue;
            if (std::none_of(unique.begin(), unique.end(),
                [&](const SourceOrigin& existing) {
                    return sameSourceOrigin(existing, origin);
                }))
                unique.push_back(origin);
        }
        origins.swap(unique);
    }
    // Enrich each emitted instruction line with the typed value origins that
    // feed its operation. This survives propagation/DCE even when the printable
    // statement itself belongs to a later store or branch. Memory ordering
    // versions are intentionally excluded: they sequence effects but are not a
    // claim that every previous store textually produced the current token.
    if (result.normalizedIR) {
        std::unordered_multimap<uint64_t, const DecompileIROperation*> byAddress;
        for (const DecompileIRBlock& block : result.normalizedIR->blocks)
            for (const DecompileIROperation& operation : block.operations)
                byAddress.emplace(operation.machine.sourceVA, &operation);
        for (std::vector<SourceOrigin>& origins : result.lineOriginSets) {
            const std::vector<SourceOrigin> emittedOrigins = origins;
            for (const SourceOrigin& emitted : emittedOrigins) {
                if (!emitted.valid ||
                    emitted.granularity != SourceOriginGranularity::Instruction)
                    continue;
                const auto range = byAddress.equal_range(emitted.va);
                for (auto found = range.first; found != range.second; ++found) {
                    const DecompileIROperation& operation = *found->second;
                    std::vector<DecompileIRValueId> work;
                    for (DecompileIRValueId input : operation.inputs) {
                        if (input == operation.memoryInput) continue;
                        if (input == operation.flagsInput &&
                            !operation.machine.flagsRead &&
                            !operation.machine.conditionDependent)
                            continue;
                        work.push_back(input);
                    }
                    std::vector<char> visited(result.normalizedIR->values.size(), 0);
                    while (!work.empty()) {
                        const DecompileIRValueId id = work.back();
                        work.pop_back();
                        if (!id || id > result.normalizedIR->values.size() ||
                            visited[id - 1])
                            continue;
                        visited[id - 1] = 1;
                        const DecompileIRValue& value = result.normalizedIR->values[id - 1];
                        if (value.memoryState) continue;
                        mergeSourceOrigin(origins, value.origin);
                        work.insert(work.end(), value.inputs.begin(), value.inputs.end());
                    }
                }
            }
        }
    }

    const auto keyword = [](std::string_view word) {
        static constexpr std::string_view words[] = {
            "break", "case", "continue", "def", "do", "elif", "else",
            "false", "for", "goto", "if", "in", "match", "none", "nullptr",
            "pass", "return", "sizeof", "switch", "true", "while"
        };
        std::string lowered(word);
        std::transform(lowered.begin(), lowered.end(), lowered.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return std::find(std::begin(words), std::end(words), lowered) != std::end(words);
    };
    const auto operatorChar = [](char c) {
        return std::string_view("+-*/%&|^~!=<>?:.,;()[]{}").find(c) !=
               std::string_view::npos;
    };
    size_t offset = 0, line = 0, column = 0;
    auto pushToken = [&](size_t begin, size_t length, size_t tokenLine,
                         size_t tokenColumn, DecompileTokenKind kind) {
        DecompileTokenRange token;
        token.byteOffset = begin;
        token.byteLength = length;
        token.line = tokenLine;
        token.column = tokenColumn;
        token.kind = kind;
        size_t originLine = tokenLine;
        if (originLine < result.lineOriginSets.size())
            mergeSourceOrigins(token.origins, result.lineOriginSets[originLine]);
        for (size_t byte = begin; byte < begin + length && byte < result.text.size(); ++byte) {
            if (result.text[byte] != '\n') continue;
            ++originLine;
            if (originLine < result.lineOriginSets.size())
                mergeSourceOrigins(token.origins, result.lineOriginSets[originLine]);
        }
        result.tokenRanges.push_back(std::move(token));
    };
    auto advancePosition = [&](size_t begin, size_t end) {
        for (size_t byte = begin; byte < end; ++byte) {
            if (result.text[byte] == '\n') {
                ++line;
                column = 0;
            } else {
                ++column;
            }
        }
    };
    while (offset < result.text.size()) {
        const char c = result.text[offset];
        if (c == '\n') { ++offset; ++line; column = 0; continue; }
        if (c == '\r' || c == ' ' || c == '\t') { ++offset; ++column; continue; }
        const size_t begin = offset, tokenLine = line, tokenColumn = column;
        if ((c == '/' && offset + 1 < result.text.size() &&
             (result.text[offset + 1] == '/' || result.text[offset + 1] == '*')) ||
            c == '#') {
            if (c == '/' && result.text[offset + 1] == '*') {
                offset += 2;
                while (offset + 1 < result.text.size() &&
                       !(result.text[offset] == '*' && result.text[offset + 1] == '/'))
                    ++offset;
                if (offset + 1 < result.text.size()) offset += 2;
            } else {
                while (offset < result.text.size() && result.text[offset] != '\n') ++offset;
            }
            pushToken(begin, offset - begin, tokenLine, tokenColumn,
                      DecompileTokenKind::Comment);
            advancePosition(begin, offset);
            continue;
        }
        if (c == '"' || c == '\'') {
            const char quote = c;
            bool escaped = false;
            ++offset;
            while (offset < result.text.size()) {
                const char current = result.text[offset++];
                if (escaped) { escaped = false; continue; }
                if (current == '\\') { escaped = true; continue; }
                if (current == quote) break;
            }
            pushToken(begin, offset - begin, tokenLine, tokenColumn,
                      DecompileTokenKind::Literal);
            advancePosition(begin, offset);
            continue;
        }
        if (cIdentifierStart(c)) {
            ++offset;
            while (offset < result.text.size() && cIdentifierContinue(result.text[offset]))
                ++offset;
            const std::string_view word(result.text.data() + begin, offset - begin);
            size_t next = offset;
            while (next < result.text.size() &&
                   (result.text[next] == ' ' || result.text[next] == '\t')) ++next;
            const bool label = next < result.text.size() && result.text[next] == ':' &&
                (next + 1 >= result.text.size() || result.text[next + 1] != ':');
            pushToken(begin, offset - begin, tokenLine, tokenColumn,
                      label ? DecompileTokenKind::Label
                            : keyword(word) ? DecompileTokenKind::Keyword
                                            : DecompileTokenKind::Identifier);
            column += offset - begin;
            continue;
        }
        if (std::isdigit(static_cast<unsigned char>(c))) {
            ++offset;
            while (offset < result.text.size()) {
                const char current = result.text[offset];
                if (!std::isalnum(static_cast<unsigned char>(current)) && current != '.' &&
                    current != '_') break;
                ++offset;
            }
            pushToken(begin, offset - begin, tokenLine, tokenColumn,
                      DecompileTokenKind::Literal);
            column += offset - begin;
            continue;
        }
        if (operatorChar(c)) {
            ++offset;
            if (offset < result.text.size()) {
                const std::string_view pair(result.text.data() + begin,
                                            (std::min)(size_t{2}, result.text.size() - begin));
                static constexpr std::string_view pairs[] = {
                    "->", "::", "==", "!=", "<=", ">=", "++", "--", "+=", "-=",
                    "*=", "/=", "%=", "&&", "||", "<<", ">>", "&=", "|=", "^="
                };
                if (pair.size() == 2 &&
                    std::find(std::begin(pairs), std::end(pairs), pair) != std::end(pairs))
                    ++offset;
            }
            pushToken(begin, offset - begin, tokenLine, tokenColumn,
                      DecompileTokenKind::Operator);
            column += offset - begin;
            continue;
        }
        ++offset;
        ++column;
    }

    auto tokenText = [&](const DecompileTokenRange& token) -> std::string_view {
        return std::string_view(result.text).substr(token.byteOffset, token.byteLength);
    };
    auto hasOrigin = [&](const DecompileTokenRange& token, const SourceOrigin& origin) {
        return std::any_of(token.origins.begin(), token.origins.end(),
            [&](const SourceOrigin& candidate) {
                return candidate.valid && origin.valid && candidate.va == origin.va;
            });
    };
    const auto callableSpan = [&](size_t tokenIndex) {
        size_t begin = result.tokenRanges[tokenIndex].byteOffset;
        size_t firstToken = tokenIndex;
        while (firstToken >= 2) {
            const DecompileTokenRange& separator = result.tokenRanges[firstToken - 1];
            const DecompileTokenRange& qualifier = result.tokenRanges[firstToken - 2];
            const std::string_view separatorText = tokenText(separator);
            if (separator.line != result.tokenRanges[tokenIndex].line ||
                qualifier.line != result.tokenRanges[tokenIndex].line ||
                qualifier.kind != DecompileTokenKind::Identifier ||
                (separatorText != "." && separatorText != "::" &&
                 separatorText != "->"))
                break;
            begin = qualifier.byteOffset;
            firstToken -= 2;
        }
        return std::pair<size_t, size_t>{
            begin,
            result.tokenRanges[tokenIndex].byteOffset +
                result.tokenRanges[tokenIndex].byteLength};
    };
    const auto normalizedCallable = [](std::string_view name) {
        std::string normalized;
        normalized.reserve(name.size());
        for (size_t i = 0; i < name.size();) {
            if (std::isspace(static_cast<unsigned char>(name[i]))) {
                ++i;
            } else if (i + 1 < name.size() &&
                       ((name[i] == ':' && name[i + 1] == ':') ||
                        (name[i] == '-' && name[i + 1] == '>'))) {
                normalized.push_back('.');
                i += 2;
            } else {
                normalized.push_back(name[i++]);
            }
        }
        return normalized;
    };
    const auto pythonCallable = [&](const std::string& name) {
        if (name.empty()) return std::string();
        std::string rewritten = pyCallNames(name + "()");
        if (rewritten.size() >= 2 &&
            rewritten.compare(rewritten.size() - 2, 2, "()") == 0)
            rewritten.resize(rewritten.size() - 2);
        return normalizedCallable(rewritten);
    };
    const auto displayHelper = [&](size_t tokenIndex) {
        std::string name(tokenText(result.tokenRanges[tokenIndex]));
        std::transform(name.begin(), name.end(), name.begin(),
            [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        static constexpr std::string_view helpers[] = {
            "addr", "bool", "byte1", "float", "int", "lobyte", "loword",
            "s8", "s16", "s32", "s64", "u8", "u16", "u32", "u64"
        };
        return std::find(std::begin(helpers), std::end(helpers), name) !=
               std::end(helpers);
    };
    std::unordered_set<size_t> linkedTokens;
    for (const CallSite& call : calls) {
        size_t selected = result.tokenRanges.size();
        size_t fallback = result.tokenRanges.size();
        const std::string expected = normalizedCallable(call.displayName);
        const std::string expectedPython = pythonCallable(call.displayName);
        for (size_t i = 0; i < result.tokenRanges.size(); ++i) {
            const DecompileTokenRange& token = result.tokenRanges[i];
            if (token.kind != DecompileTokenKind::Identifier ||
                !hasOrigin(token, call.origin) || linkedTokens.count(i)) continue;
            size_t next = token.byteOffset + token.byteLength;
            while (next < result.text.size() &&
                   (result.text[next] == ' ' || result.text[next] == '\t')) ++next;
            if (next >= result.text.size() || result.text[next] != '(') continue;
            const auto [begin, end] = callableSpan(i);
            const std::string actual = normalizedCallable(
                std::string_view(result.text).substr(begin, end - begin));
            if (!expected.empty() &&
                (actual == expected || actual == expectedPython)) {
                selected = i;
                break;
            }
            // Compatibility path for older caller-supplied links that predate
            // displayName. Prefer the first non-presentation helper rather than
            // accidentally linking u32/int/bool around a real nested call.
            if (fallback == result.tokenRanges.size() && !displayHelper(i))
                fallback = i;
        }
        if (selected == result.tokenRanges.size()) selected = fallback;
        if (selected == result.tokenRanges.size()) continue;
        linkedTokens.insert(selected);
        const auto [begin, end] = callableSpan(selected);
        result.tokenRanges[selected].kind = DecompileTokenKind::Callee;
        const std::string displayName = result.text.substr(begin, end - begin);
        result.calleeLinks.push_back({begin, end - begin, call.target,
                                      call.targetValid, call.origin, displayName});
    }
    if (result.presentation) {
        // The lexer supplies syntax categories only. Exact semantic references
        // were emitted with the typed operand/destination, never recovered from
        // the spelling or a neighbouring '=' character.
        size_t cursor = 0;
        for (auto& token : result.tokenRanges) {
            while (cursor < typedTokens.size() && typedTokens[cursor].byteOffset < token.byteOffset) ++cursor;
            if (cursor < typedTokens.size() && typedTokens[cursor].byteOffset == token.byteOffset &&
                typedTokens[cursor].byteLength == token.byteLength) {
                token.values = typedTokens[cursor].values;
                if (!token.values.empty()) token.origins = typedTokens[cursor].origins;
            }
        }
    } else bindDecompileValueTokens(result);
}

namespace {

struct GuidanceHash {
    uint64_t value = 1469598103934665603ull;
    void number(uint64_t n) {
        for (unsigned i = 0; i < 8; ++i) { value ^= static_cast<uint8_t>(n); value *= 1099511628211ull; n >>= 8; }
    }
    void text(std::string_view s) { number(s.size()); for (unsigned char c : s) { value ^= c; value *= 1099511628211ull; } }
};

uint64_t guidanceFingerprint(const DecompileIRFunction& ir, const std::vector<Instruction>& instructions) {
    GuidanceHash hash;
    hash.number(static_cast<uint64_t>(ir.architecture)); hash.number(static_cast<uint64_t>(ir.abi));
    hash.number(ir.entry); hash.number(ir.complete);
    for (const auto& instruction : instructions) { hash.number(instruction.address); hash.text(instruction.bytes); }
    for (const auto& block : ir.blocks) {
        hash.number(block.start);
        for (size_t successor : block.successors) hash.number(successor);
        for (const auto& operation : block.operations) {
            const auto& machine = operation.machine;
            hash.number(machine.sourceVA); hash.number(machine.sourceLength); hash.text(machine.instructionText);
            hash.number(static_cast<uint64_t>(machine.opcode)); hash.number(machine.widthBits);
            if (machine.x86SelectCondition != X86SelectCondition::Unknown)
                hash.number(static_cast<uint64_t>(machine.x86SelectCondition));
            hash.number(machine.flagsRead); hash.number(machine.flagsWritten);
            hash.number(machine.flow.directTargetValid); hash.number(machine.flow.directTarget);
            hash.number(static_cast<uint64_t>(machine.flow.kind));
            for (const auto& operand : machine.operands) {
                hash.number(static_cast<uint64_t>(operand.decoded.kind)); hash.number(static_cast<uint64_t>(operand.decoded.access));
                hash.number(operand.decoded.widthBits); hash.number(operand.decoded.immediate);
                hash.number(operand.decoded.displacement); hash.text(operand.decoded.baseRegister);
                hash.number(operand.decoded.displacementValid); hash.number(operand.decoded.pcRelative); hash.number(operand.decoded.scale);
                // Preserve existing scalar-only anchors. Address ownership adds
                // facts only to actual address operands, including unknown width.
                if (operand.decoded.kind == OperandKind::Memory) {
                    hash.number(operand.decoded.addressWidthBits); hash.text(operand.decoded.segmentRegister);
                }
                hash.text(operand.decoded.indexRegister); hash.text(operand.reg.storage);
                hash.number(operand.reg.offsetBits); hash.number(operand.reg.widthBits);
            }
        }
    }
    return hash.value ? hash.value : 1;
}

// Group only read/modify/write chains within the same architectural storage.
// New full definitions remain separate; partial writes, phis and unknown effects
// stay visible but cannot authorize a persistent alias.
void buildDecompileValues(DecompResult& result, const DecompileOptions& options) {
    if (!result.normalizedIR) return;
    const auto& ir = *result.normalizedIR;
    std::unordered_map<DecompileIRValueId, const DecompilePresentationParameter*> entryParameters;
    if (result.presentation) for (const auto& parameter : result.presentation->parameters)
        if (parameter.value) entryParameters.emplace(parameter.value, &parameter);
    if(result.generalPresentation)for(const auto& parameter:result.generalPresentation->parameters)if(parameter.value)entryParameters.emplace(parameter.value,&parameter);
    std::vector<uint32_t> parent(ir.values.size() + 1);
    for (size_t i = 0; i < parent.size(); ++i) parent[i] = static_cast<uint32_t>(i);
    auto root = [&](uint32_t id) {
        while (id && id < parent.size() && parent[id] != id) { parent[id] = parent[parent[id]]; id = parent[id]; }
        return id < parent.size() ? id : 0;
    };
    std::unordered_set<uint32_t> unsafe;
    std::unordered_set<uint32_t> entryMerges;
    for (const auto& value : ir.values) {
        if (value.kind != DecompileIRValueKind::Phi || value.phiInputs.size() != 1 ||
            !value.phiInputs.front().externalEntry ||
            value.phiInputs.front().blockIndex >= ir.blocks.size() ||
            ir.blocks[value.phiInputs.front().blockIndex].start != ir.entry) continue;
        const uint32_t incoming = value.phiInputs.front().value;
        if (!incoming || incoming > ir.values.size()) continue;
        const auto& input = ir.values[incoming - 1];
        if (input.kind != DecompileIRValueKind::Undefined || input.origin.valid) continue;
        parent[value.id] = incoming; entryMerges.insert(value.id);
    }
    size_t budget = options.guidanceBudget;
    for (const auto& block : ir.blocks) for (const auto& operation : block.operations) {
        if (!budget-- || (options.cancelled && options.cancelled())) return;
        for (const auto& binding : operation.registers) {
            if (!binding.writes || !binding.output) continue;
            if (operation.optimizationBarrier || binding.preservesUnwrittenBits || operation.machine.conditionDependent) {
                unsafe.insert(binding.output);
                if (binding.input) unsafe.insert(binding.input);
                continue;
            }
            if (binding.reads && binding.input && binding.input <= ir.values.size()) {
                const auto& input = ir.values[root(binding.input) - 1];
                bool parameterInput = entryParameters.count(input.id) != 0;
                if (!result.presentation && !result.generalPresentation && input.kind == DecompileIRValueKind::Undefined && !input.origin.valid)
                    for (const auto& [name, storage] : result.registerNames)
                        if (storage == input.location.storage && name.size() > 1 && name[0] == 'a' &&
                            std::all_of(name.begin() + 1, name.end(), [](unsigned char c) { return std::isdigit(c); })) parameterInput = true;
                if ((input.kind == DecompileIRValueKind::InstructionResult || parameterInput) &&
                    input.location.storage == binding.slice.storage)
                    parent[root(binding.output)] = root(binding.input);
                else {
                    // A compound update cannot be renamed independently of
                    // the unresolved value that supplies its old contents.
                    unsafe.insert(binding.output);
                    unsafe.insert(binding.input);
                }
            }
        }
    }
    // The renderer retains one mutable variable at unresolved joins. Naming
    // an incoming definition alone would leave the joined use reading the
    // old variable, so retire every same-storage contributor until phi
    // lowering can emit explicit assignments on each incoming edge.
    for (const auto& value : ir.values) {
        if (value.kind != DecompileIRValueKind::Phi || entryMerges.count(value.id)) continue;
        std::vector<uint32_t> work{value.id};
        std::unordered_set<uint32_t> seen;
        while (!work.empty()) {
            if (!budget-- || (options.cancelled && options.cancelled())) return;
            const uint32_t id = work.back(); work.pop_back();
            if (!id || id > ir.values.size() || !seen.insert(id).second) continue;
            const auto& input = ir.values[id - 1];
            if (!input.hasRegisterLocation || input.location.storage != value.location.storage) continue;
            unsafe.insert(id);
            work.insert(work.end(), input.inputs.begin(), input.inputs.end());
            for (const auto& edge : input.phiInputs) work.push_back(edge.value);
        }
    }
    const uint64_t fingerprint = guidanceFingerprint(ir, result.instructions);
    // Durable entry aliases include the ordered ABI/type contract. Prototype
    // display names do not change a value's identity; declared widths do.
    GuidanceHash entryFingerprint;
    entryFingerprint.number(fingerprint);
    entryFingerprint.text("typed-entry-parameters-v1");
    if (result.presentation) {
        entryFingerprint.number(result.presentation->parameters.size());
        for (const auto& parameter : result.presentation->parameters) {
            entryFingerprint.number(parameter.ordinal);
            entryFingerprint.number(parameter.widthBits);
            entryFingerprint.text(parameter.type);
            entryFingerprint.text(parameter.storage);
        }
    }
    if(result.generalPresentation){entryFingerprint.number(result.generalPresentation->parameters.size());for(const auto& parameter:result.generalPresentation->parameters){entryFingerprint.number(parameter.ordinal);entryFingerprint.number(parameter.widthBits);entryFingerprint.text(parameter.type);entryFingerprint.text(parameter.storage);}}
    std::unordered_map<uint32_t, size_t> groups;
    for (const auto& value : ir.values) {
        if (!value.hasRegisterLocation || value.location.storage.empty() || value.memoryState || value.flagState) continue;
        const uint32_t representative = root(value.id);
        auto [found, inserted] = groups.emplace(representative, result.values.size());
        if (inserted) {
            const auto& first = ir.values[representative - 1];
            DecompileValueInfo info;
            info.id = static_cast<uint32_t>(result.values.size() + 1);
            info.storage = first.location;
            info.anchor.functionVA = ir.entry;
            info.anchor.architecture = ir.architecture;
            info.anchor.definitionVA = first.origin.va;
            info.anchor.definitionValid = first.origin.valid;
            info.anchor.storage = first.location.storage;
            info.anchor.widthBits = first.widthBits ? first.widthBits : first.location.widthBits;
            info.anchor.offsetBits = first.location.offsetBits;
            info.anchor.fingerprint = fingerprint;
            info.typeName = ir.architecture == Arch::X64 ? "uint64_t" : "uint32_t";
            info.aliasEligible = ir.complete && first.origin.valid &&
                first.kind == DecompileIRValueKind::InstructionResult &&
                (ir.architecture == Arch::X86 || ir.architecture == Arch::X64) &&
                first.location.storage != "rsp" && first.location.storage != "esp" &&
                first.location.storage != "rbp" && first.location.storage != "ebp";
            for (const auto& [name, storage] : result.registerNames)
                if (storage == first.location.storage) { info.generatedName = name; info.displayName = name; break; }
            if(result.generalPresentation){info.generatedName=result.generalPresentation->valueNames.at(first.id);info.displayName=info.generatedName;}
            if (info.generatedName.empty()) {
                info.generatedName = first.location.name;
                info.displayName = first.location.name;
            }
            const auto entryParameter = entryParameters.find(first.id);
            if (entryParameter != entryParameters.end()) {
                const auto& parameter = *entryParameter->second;
                info.anchor.kind = ValueAnchorKind::EntryParameter;
                info.anchor.parameterOrdinal = parameter.ordinal;
                info.anchor.fingerprint = entryFingerprint.value ? entryFingerprint.value : 1;
                info.aliasEligible = ir.complete;
                info.displayName = parameter.name;
                info.typeName = parameter.type;
                info.knownNamed = true;
                info.namingEvidence = "Named parameter " + std::to_string(parameter.ordinal) +
                    " in the supplied function prototype, bound to its exact external entry IR value using the target ABI.";
            } else if (!result.presentation && !result.generalPresentation && first.kind == DecompileIRValueKind::Undefined && !first.origin.valid &&
                info.generatedName.size() > 1 && info.generatedName.front() == 'a' &&
                std::all_of(info.generatedName.begin() + 1, info.generatedName.end(), [](unsigned char c) { return std::isdigit(c); }) &&
                ir.abi != DecompileABI::Unknown) {
                const auto ordinal = static_cast<uint16_t>(std::strtoul(info.generatedName.c_str() + 1, nullptr, 10));
                info.anchor.kind = ValueAnchorKind::EntryParameter;
                info.anchor.parameterOrdinal = ordinal;
                info.aliasEligible = ir.complete;
                FunctionPrototype parsed;
                const FunctionPrototype* prototype = options.prototype.get();
                if (!prototype && !options.signature.empty() && ParseFunctionPrototype(options.signature, parsed)) prototype = &parsed;
                if (prototype && ordinal && ordinal <= prototype->parameters.size()) {
                    bool classified = true;
                    for (const auto& declaration : prototype->parameters) {
                        const auto parameter = DescribeFunctionParameter(declaration, ir.architecture == Arch::X86 ? 32 : 64);
                        if (!parameter.integerClass || (ir.architecture == Arch::X86 && parameter.widthBits > 32)) classified = false;
                    }
                    const auto parameter = DescribeFunctionParameter(prototype->parameters[ordinal - 1], ir.architecture == Arch::X86 ? 32 : 64);
                    if (classified && !parameter.name.empty()) {
                        info.displayName = parameter.name; info.typeName = parameter.type;
                        info.knownNamed = true;
                        info.namingEvidence = "Named parameter " + std::to_string(ordinal) + " in the supplied function prototype, bound to its entry value using the target ABI.";
                    }
                }
            }
            result.values.push_back(std::move(info));
        }
        auto& info = result.values[found->second];
        info.irValues.push_back(value.id);
        mergeSourceOrigin(info.definitions, value.origin);
        if (unsafe.count(value.id) || (value.kind == DecompileIRValueKind::Phi && !entryMerges.count(value.id)) ||
            value.kind == DecompileIRValueKind::Predicated) info.aliasEligible = false;
    }
    std::unordered_map<uint32_t, size_t> owner;
    for (size_t i = 0; i < result.values.size(); ++i)
        for (auto id : result.values[i].irValues) owner[id] = i;
    for (auto& info : result.values) for (uint32_t id : info.irValues) {
        if (!id || id > ir.values.size()) continue;
        for (uint32_t input : ir.values[id - 1].inputs) {
            const auto dependency = owner.find(input);
            if (dependency == owner.end() || result.values[dependency->second].id == info.id) continue;
            const auto& source = result.values[dependency->second];
            if (std::find(info.inputValues.begin(), info.inputValues.end(), source.id) == info.inputValues.end())
                info.inputValues.push_back(source.id);
            mergeSourceOrigins(info.inputOrigins, source.definitions);
        }
    }
    for (const auto& block : ir.blocks) for (const auto& operation : block.operations) {
        if (!budget-- || (options.cancelled && options.cancelled())) {
            for (auto& value : result.values) value.aliasEligible = false;
            return;
        }
        const SourceOrigin source{operation.machine.sourceVA, true, SourceOriginGranularity::Instruction};
        for (const auto& binding : operation.registers) {
            if (binding.reads && owner.count(binding.input)) {
                auto& info = result.values[owner[binding.input]];
                mergeSourceOrigin(info.uses, source);
                if (operation.machine.opcode == IntermediateOpcode::Compare || operation.machine.opcode == IntermediateOpcode::Test) {
                    if (info.suggestedName.empty()) { info.suggestedName = "tested_value"; info.suggestionReason = "This value is an operand of a decoded comparison or zero/bit test."; }
                }
            }
            if (binding.writes && owner.count(binding.output)) {
                auto& info = result.values[owner[binding.output]];
                if (operation.machine.opcode == IntermediateOpcode::Call &&
                    (binding.slice.storage == "rax" || binding.slice.storage == "eax")) {
                    info.suggestedName = "call_result";
                    info.suggestionReason = "The value is produced in the ABI accumulator by this call; its domain meaning is unknown.";
                } else if (operation.machine.opcode == IntermediateOpcode::Address) {
                    info.suggestedName = "address";
                    info.suggestionReason = "The defining instruction computes an address without reading the pointed-to memory.";
                }
            }
        }
    }
    if (options.bindings) {
        // CodeView register numbers are a provider namespace, not debugger ids.
        auto symbolRegister = [&](uint32_t id) {
            static constexpr const char* narrow[] = {"eax","ecx","edx","ebx","esp","ebp","esi","edi"};
            static constexpr const char* wide[] = {"rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp"};
            std::string name;
            if (id >= 17 && id <= 24) name = narrow[id - 17];
            else if (ir.architecture == Arch::X64 && id >= 328 && id <= 335) name = wide[id - 328];
            else if (ir.architecture == Arch::X64 && id >= 336 && id <= 343) name = "r" + std::to_string(id - 328);
            return DescribeRegisterSlice(name, 0, ir.architecture);
        };
        for (auto& info : result.values) {
            if (!info.aliasEligible || info.knownNamed) continue;
            const SymbolLocal* matching = nullptr;
            bool entire = false, conflict = false;
            for (const auto& local : options.bindings->knownLocals) {
                if (local.storage != SymbolLocalStorage::Register || !local.widthValid ||
                    !ValueAnnotationNameValid(local.name)) continue;
                const auto location = symbolRegister(local.registerId);
                if (location.storage != info.storage.storage || location.offsetBits != info.anchor.offsetBits ||
                    local.widthBits != info.anchor.widthBits) continue;
                bool any = false, all = true;
                for (const auto& origin : info.uses) { any |= SymbolLocalInScope(local, origin.va); all &= SymbolLocalInScope(local, origin.va); }
                for (const auto& origin : info.definitions) { any |= SymbolLocalInScope(local, origin.va); all &= SymbolLocalInScope(local, origin.va); }
                if (!any) continue;
                if (matching && matching->name != local.name) { conflict = true; break; }
                matching = &local;
                entire = all && local.scope == SymbolLocalScope::Range;
            }
            if (!matching || conflict) continue;
            if (entire) {
                info.displayName = matching->name; info.knownNamed = true;
                info.namingEvidence = "PDB register location and explicit scope cover every retained definition and use of this value.";
            } else {
                info.suggestedName = matching->name;
                info.suggestionReason = "PDB names this register value at a verified instruction; its complete source-variable lifetime is not provided.";
            }
        }
    }
}

// Bind lexical occurrences through the operation that emitted their line and
// the exact reaching IR values, never through an identifier-wide rename.
void bindDecompileValueTokens(DecompResult& result, size_t budget) {
    if (result.presentation||result.generalPresentation) return;
    if (!result.normalizedIR || result.values.empty()) return;
    const auto& ir = *result.normalizedIR;
    std::unordered_map<uint32_t, uint32_t> owner;
    std::unordered_map<uint64_t, const DecompileIROperation*> operations;
    for (const auto& info : result.values) for (uint32_t id : info.irValues) owner[id] = info.id;
    for (const auto& block : ir.blocks) for (const auto& operation : block.operations)
        operations[operation.machine.sourceVA] = &operation;
    for (auto& token : result.tokenRanges) {
        token.values.clear();
        if (token.kind != DecompileTokenKind::Identifier || token.byteOffset + token.byteLength > result.text.size()) continue;
        const std::string name = result.text.substr(token.byteOffset, token.byteLength);
        std::string storage;
        const auto generated = result.registerNames.find(name);
        if (generated != result.registerNames.end()) storage = generated->second;
        else {
            for (const auto& info : result.values)
                if (info.displayName == name && (info.analystNamed || info.knownNamed)) { storage = info.storage.storage; break; }
            if (storage.empty()) {
                const auto slice = DescribeRegisterSlice(name, 0, ir.architecture);
                for (const auto& info : result.values)
                    if (info.storage.storage == slice.storage && info.generatedName == name) { storage = slice.storage; break; }
            }
        }
        if (storage.empty()) continue;
        size_t after = token.byteOffset + token.byteLength;
        while (after < result.text.size() && (result.text[after] == ' ' || result.text[after] == '\t')) ++after;
        const std::string suffix = result.text.substr(after, 3);
        const bool assignment = (suffix.size() && suffix[0] == '=' && (suffix.size() < 2 || suffix[1] != '='));
        const bool update = suffix.starts_with("++") || suffix.starts_with("--") || suffix.starts_with("+=") ||
            suffix.starts_with("-=") || suffix.starts_with("*=") || suffix.starts_with("&=") || suffix.starts_with("|=") || suffix.starts_with("^=");
        const bool writes = assignment || update;
        std::vector<uint32_t> candidates;
        auto add = [&](uint32_t irId) {
            const auto found = owner.find(irId);
            if (found == owner.end()) return;
            const auto& info = result.values[found->second - 1];
            if (info.storage.storage != storage || (info.displayName != name && info.generatedName != name)) return;
            if (std::find(candidates.begin(), candidates.end(), info.id) == candidates.end()) candidates.push_back(info.id);
        };
        const SourceOrigin primary = token.line < result.lineOrigins.size() ? result.lineOrigins[token.line] : SourceOrigin{};
        const auto op = primary.valid ? operations.find(primary.va) : operations.end();
        if (op != operations.end() && primary.granularity == SourceOriginGranularity::Instruction) {
            if (writes) {
                for (const auto& binding : op->second->registers)
                    if (binding.writes && binding.slice.storage == storage) add(binding.output);
                // A folded assignment can retain a later store's origin. Its
                // earlier explicit definition must then be uniquely evidenced.
                if (candidates.empty()) for (const auto& origin : token.origins) {
                    const auto earlier = operations.find(origin.va);
                    if (!origin.valid || earlier == operations.end()) continue;
                    for (const auto& binding : earlier->second->registers)
                        if (binding.writes && binding.slice.storage == storage) add(binding.output);
                }
            } else {
                std::vector<uint32_t> work = op->second->inputs;
                if (op->second->machine.opcode == IntermediateOpcode::Branch)
                    for (const auto& origin : token.origins) {
                        const auto additional = operations.find(origin.va);
                        if (origin.valid && additional != operations.end() && additional->second != op->second &&
                            additional->second->machine.opcode == IntermediateOpcode::Branch)
                            work.insert(work.end(), additional->second->inputs.begin(), additional->second->inputs.end());
                    }
                std::vector<char> seen(ir.values.size() + 1, 0);
                while (!work.empty()) {
                    if (!budget--) {
                        for (auto& value : result.values) value.aliasEligible = false;
                        return;
                    }
                    const auto id = work.back(); work.pop_back();
                    if (!id || id > ir.values.size() || seen[id]) continue;
                    seen[id] = 1;
                    const auto& value = ir.values[id - 1];
                    if (value.memoryState) continue;
                    if (value.hasRegisterLocation && value.location.storage == storage) {
                        add(id);
                        // Stop at the nearest reaching value for this storage;
                        // earlier unrelated definitions are not this occurrence.
                        continue;
                    }
                    work.insert(work.end(), value.inputs.begin(), value.inputs.end());
                }
            }
        } else if (!primary.valid) {
            // A synthetic declaration may bind only one visible lifetime.
            for (const auto& info : result.values)
                if (info.storage.storage == storage &&
                    ((info.generatedName == name && !info.definitions.empty()) ||
                     (info.anchor.kind == ValueAnchorKind::EntryParameter && info.displayName == name))) candidates.push_back(info.id);
        }
        if (candidates.size() == 1) token.values.push_back({candidates.front(), !assignment, writes});
        else if (primary.valid) {
            for (uint32_t id : candidates) result.values[id - 1].aliasEligible = false;
            if (candidates.empty()) for (auto& value : result.values)
                if (value.storage.storage == storage && (value.generatedName == name || value.displayName == name))
                    value.aliasEligible = false;
        }
    }
    std::unordered_set<uint32_t> represented;
    for (const auto& token : result.tokenRanges)
        if (token.line < result.lineOrigins.size() && result.lineOrigins[token.line].valid)
            for (const auto& binding : token.values) represented.insert(binding.valueId);
    for (auto& value : result.values)
        value.aliasEligible &= represented.count(value.id) != 0 && ValueAnnotationAnchorValid(value.anchor);
}

void applyKnownValueNames(DecompResult& result) {
    struct Edit { size_t offset, length; std::string text; };
    std::vector<Edit> edits;
    std::vector<std::string> declarations;
    std::unordered_set<std::string> accepted;
    std::unordered_map<uint32_t, std::string> pointerParameters;
    std::unordered_set<std::string> identifiers;
    for (const auto& token : result.tokenRanges)
        if (token.kind == DecompileTokenKind::Identifier || token.kind == DecompileTokenKind::Callee)
            identifiers.insert(result.text.substr(token.byteOffset, token.byteLength));
    for (auto& value : result.values) {
        if (!value.knownNamed || value.anchor.kind != ValueAnchorKind::EntryParameter || value.typeName.find('*') == std::string::npos) continue;
        // Machine effective addresses use byte offsets. A typed T* name in
        // arithmetic would scale those offsets by sizeof(T), so retain the
        // actual typed parameter and explicitly name its integer address bits.
        const std::string parameterName = value.displayName;
        std::string addressName = parameterName + "_address";
        for (size_t suffix = 2; identifiers.count(addressName); ++suffix)
            addressName = parameterName + "_address" + std::to_string(suffix);
        identifiers.insert(addressName);
        pointerParameters[value.id] = parameterName;
        value.displayName = addressName; value.typeName = "uintptr_t";
        value.namingEvidence += " The body uses the integer address bits of " + parameterName + " so machine offsets remain byte offsets.";
    }
    for (auto& value : result.values) {
        if (!value.knownNamed || value.displayName == value.generatedName) continue;
        bool collision = !value.aliasEligible || !accepted.insert(value.displayName).second;
        for (const auto& other : result.values)
            if (other.id != value.id && other.generatedName == value.displayName) collision = true;
        for (const auto& token : result.tokenRanges) {
            if (token.kind != DecompileTokenKind::Identifier && token.kind != DecompileTokenKind::Callee) continue;
            if (result.text.substr(token.byteOffset, token.byteLength) != value.displayName) continue;
            if (token.values.size() != 1 || token.values.front().valueId != value.id) collision = true;
        }
        if (collision) {
            value.suggestedName = value.displayName;
            value.suggestionReason = value.namingEvidence + " This name cannot safely replace the retained mutable variable or collides with another identifier.";
            value.displayName = value.generatedName; value.knownNamed = false; value.namingEvidence.clear();
            continue;
        }
        bool declared = false, represented = false;
        for (const auto& token : result.tokenRanges) if (token.values.size() == 1 && token.values.front().valueId == value.id) {
            represented = true;
            if (token.line < result.lineOrigins.size() && !result.lineOrigins[token.line].valid) declared = true;
        }
        const auto pointer = pointerParameters.find(value.id);
        if (represented && pointer != pointerParameters.end())
            declarations.push_back("    uintptr_t " + value.displayName + " = (uintptr_t)" + pointer->second + ";");
        else if (represented && !declared) declarations.push_back("    " + value.typeName + " " + value.displayName + ";");
    }
    for (const auto& token : result.tokenRanges) {
        if (token.values.size() != 1) continue;
        const auto& value = result.values[token.values.front().valueId - 1];
        if (!value.knownNamed || value.displayName == value.generatedName) continue;
        if (result.text.substr(token.byteOffset, token.byteLength) != value.generatedName) continue;
        edits.push_back({token.byteOffset, token.byteLength, value.displayName});
    }
    std::sort(edits.begin(), edits.end(), [](const auto& left, const auto& right) { return left.offset > right.offset; });
    for (const auto& edit : edits) result.text.replace(edit.offset, edit.length, edit.text);
    if (!declarations.empty() && result.text.find("\n{\n") != std::string::npos) {
        const size_t offset = result.text.find("\n{\n") + 3;
        const size_t line = static_cast<size_t>(std::count(result.text.begin(), result.text.begin() + offset, '\n'));
        std::string inserted;
        for (const auto& declaration : declarations) inserted += declaration + "\n";
        result.text.insert(offset, inserted);
        result.lineVA.insert(result.lineVA.begin() + line, declarations.size(), 0);
        result.lineOrigins.insert(result.lineOrigins.begin() + line, declarations.size(), SourceOrigin{});
        result.lineOriginSets.insert(result.lineOriginSets.begin() + line, declarations.size(), {});
    }
    if (!edits.empty()) { RebuildDecompileProvenance(result); bindDecompileValueTokens(result); }
}

} // namespace

uint64_t DecompileBindingContextDigest(const DecompileBindingContext& context) {
    GuidanceHash hash;
    hash.number(context.revision);
    std::vector<const ValueAnnotation*> aliases;
    for (const auto& annotation : context.annotations) aliases.push_back(&annotation);
    std::sort(aliases.begin(), aliases.end(), [](const auto* left, const auto* right) {
        return ValueAnnotationAnchorLess(left->anchor, right->anchor);
    });
    for (const auto* alias : aliases) {
        const auto& a = alias->anchor;
        hash.number(a.functionVA); hash.number(a.definitionVA); hash.number(a.definitionValid);
        hash.number(static_cast<uint64_t>(a.architecture)); hash.number(static_cast<uint64_t>(a.kind));
        hash.text(a.storage); hash.number(a.widthBits); hash.number(a.offsetBits);
        hash.number(a.parameterOrdinal); hash.number(a.fingerprint); hash.text(alias->name);
    }
    for (const auto& local : context.knownLocals) {
        hash.text(local.name); hash.text(local.type); hash.number(local.parameter);
        hash.number(static_cast<uint64_t>(local.storage)); hash.number(local.registerId);
        hash.number(local.displacement); hash.number(local.address); hash.number(local.constantValue);
        hash.number(local.widthBits); hash.number(local.widthValid); hash.number(static_cast<uint64_t>(local.scope));
        hash.number(local.scopeStart); hash.number(local.scopeEnd);
    }
    if (context.types) {
        for (const auto& type : context.types->types) {
            hash.number(type.id); hash.text(type.name); hash.number(static_cast<uint64_t>(type.kind));
            hash.number(type.sizeBytes); hash.number(type.signedValue); hash.number(type.targetType); hash.number(type.count);
            for (const auto& field : type.fields) { hash.number(field.id); hash.text(field.name); hash.number(field.typeId); hash.number(field.offsetBytes); }
            for (const auto& value : type.enumValues) { hash.text(value.name); hash.number(value.value); }
            for (const auto& parameter : type.parameters) { hash.number(parameter.id); hash.text(parameter.name); hash.number(parameter.typeId); hash.number(parameter.offsetBytes); }
            hash.number(type.returnType); hash.text(type.callingConvention);
        }
        for (const auto& application : context.types->applications) { hash.number(application.address); hash.number(application.typeId); hash.text(application.name); }
    }
    return hash.value ? hash.value : 1;
}

bool ApplyDecompileValueAnnotations(DecompResult& result, const std::vector<ValueAnnotation>& annotations) {
    if(result.generalPresentation)return ApplyGeneralDecompileValueAnnotations(result,annotations);
    if (result.presentation) return ApplyTypedDecompileValueAnnotations(result, annotations);
    if (annotations.size() > kMaxValueAnnotations) return false;
    const bool wasAnnotated = result.unannotated != nullptr;
    auto original = result.unannotated;
    if (original) result = *original;
    if (annotations.empty()) return wasAnnotated;
    if (!original) original = std::make_shared<const DecompResult>(result);
    struct Edit { size_t offset, length; std::string text; };
    std::vector<Edit> edits;
    std::vector<std::string> declarations;
    std::unordered_set<std::string> identifiers;
    for (const auto& token : result.tokenRanges)
        if (token.kind == DecompileTokenKind::Identifier || token.kind == DecompileTokenKind::Callee)
            identifiers.insert(result.text.substr(token.byteOffset, token.byteLength));
    for (auto& value : result.values) {
        if (!value.aliasEligible) continue;
        const auto annotation = std::find_if(annotations.begin(), annotations.end(), [&](const auto& item) { return item.anchor == value.anchor; });
        if (annotation == annotations.end() || !ValueAnnotationNameValid(annotation->name) ||
            (annotation->name != value.displayName && identifiers.count(annotation->name))) continue;
        bool matched = false;
        bool declared = false;
        for (const auto& token : result.tokenRanges) {
            if (token.values.size() != 1 || token.values.front().valueId != value.id) continue;
            const std::string old = result.text.substr(token.byteOffset, token.byteLength);
            if (old != value.displayName && old != value.generatedName) continue;
            edits.push_back({token.byteOffset, token.byteLength, annotation->name}); matched = true;
            if (token.line < result.lineOrigins.size() && !result.lineOrigins[token.line].valid) declared = true;
        }
        if (matched) {
            identifiers.insert(annotation->name);
            value.displayName = annotation->name; value.analystNamed = true;
            if (!declared) declarations.push_back("    " + value.typeName + " " + annotation->name + ";");
        }
    }
    if (edits.empty()) return wasAnnotated;
    // Text-only aliases are not part of the immutable typed presentation yet.
    // Retire it before rewriting, so Python cannot silently restore old names.
    result.presentation.reset();
    result.presentationFallbackReason = "value aliases require the legacy presentation";
    std::sort(edits.begin(), edits.end(), [](const auto& a, const auto& b) { return a.offset > b.offset; });
    for (const auto& edit : edits) result.text.replace(edit.offset, edit.length, edit.text);
    if (!declarations.empty() && result.text.find("\n{\n") != std::string::npos) {
        const size_t offset = result.text.find("\n{\n") + 3;
        const size_t line = static_cast<size_t>(std::count(result.text.begin(), result.text.begin() + offset, '\n'));
        std::string inserted;
        for (const auto& declaration : declarations) inserted += declaration + "\n";
        result.text.insert(offset, inserted);
        result.lineVA.insert(result.lineVA.begin() + line, declarations.size(), 0);
        result.lineOrigins.insert(result.lineOrigins.begin() + line, declarations.size(), SourceOrigin{});
        result.lineOriginSets.insert(result.lineOriginSets.begin() + line, declarations.size(), {});
    }
    result.unannotated = std::move(original);
    RebuildDecompileProvenance(result);
    bindDecompileValueTokens(result);
    return true;
}

static void distinguishRegisterLifetimes(DecompResult& result) {
    std::unordered_map<std::string, size_t> counts, ordinal;
    std::unordered_set<std::string> used;
    for (const auto& token : result.tokenRanges)
        if (token.kind == DecompileTokenKind::Identifier || token.kind == DecompileTokenKind::Callee)
            used.insert(result.text.substr(token.byteOffset, token.byteLength));
    for (const auto& value : result.values) ++counts[value.generatedName];
    std::vector<ValueAnnotation> names;
    for (const auto& value : result.values) {
        const size_t sequence = ++ordinal[value.generatedName];
        if (!value.aliasEligible || value.knownNamed || counts[value.generatedName] < 2 || sequence == 1) continue;
        std::string name = value.generatedName + "_" + std::to_string(sequence);
        for (size_t suffix = sequence; used.count(name); ++suffix)
            name = value.generatedName + "_" + std::to_string(suffix + 1);
        if (!ValueAnnotationNameValid(name)) continue;
        used.insert(name); names.push_back({value.anchor, std::move(name)});
    }
    if (!ApplyDecompileValueAnnotations(result, names)) return;
    for (auto& value : result.values) if (value.analystNamed) {
        value.analystNamed = false;
        value.generatedName = value.displayName;
        result.registerNames[value.generatedName] = value.storage.storage;
    }
    result.unannotated.reset();
    bindDecompileValueTokens(result);
}

size_t EstimateDecompileResultBytes(const DecompResult& result) {
    constexpr size_t limit = (std::numeric_limits<size_t>::max)();
    constexpr size_t allocationOverhead = 4 * sizeof(void*);
    size_t bytes = 0;
    auto add = [&](size_t value) { bytes = value > limit - bytes ? limit : bytes + value; };
    auto multiply = [](size_t count, size_t width) {
        return count && width > limit / count ? limit : count * width;
    };
    auto storage = [&](const auto& values) {
        add(multiply(values.capacity(), sizeof(values[0])));
        if (values.capacity()) add(allocationOverhead);
    };
    auto text = [&](const std::string& value) {
        add(value.capacity()); add(1); add(allocationOverhead);
    };
    auto strings = [&](const std::vector<std::string>& values) {
        storage(values);
        for (const auto& value : values) text(value);
    };
    auto slice = [&](const RegisterSlice& value) { text(value.name); text(value.storage); };
    auto operand = [&](const TypedOperand& value) {
        text(value.registerName); text(value.segmentRegister);
        text(value.baseRegister); text(value.indexRegister);
    };
    // Capacities include retained spare storage. Small strings and shared IR
    // may be counted twice deliberately, keeping cache admission conservative.
    // Internal baselines are acyclic; malformed external chains fail closed.
    std::unordered_set<const SubstitutionReport*> substitutionReports;
    std::unordered_set<const SourceLoopSubstitutions*> loopEvidence;
    std::unordered_set<const ConditionalSubstitutionTrace*> conditionalEvidence;
    auto sourceEvidence = [&](const SourceOrigin& source) {
        std::vector<const SourceOrigin*> pending{&source};
        while (!pending.empty()) {
            const auto& origin = *pending.back(); pending.pop_back();
            storage(origin.supportingVAs); text(origin.inferredDeclarations);
            storage(origin.substitutions.roots);
            if (origin.substitutionReport && substitutionReports.insert(origin.substitutionReport.get()).second) {
                const auto& report = *origin.substitutionReport;
                add(sizeof(report)); add(allocationOverhead); text(report.reason); storage(report.events);
                for (const auto& event : report.events) {
                    text(event.location); text(event.before); text(event.replacement); storage(event.parents);
                }
            }
            if (origin.loopSubstitutions && loopEvidence.insert(origin.loopSubstitutions.get()).second) {
                add(sizeof(SourceLoopSubstitutions)); add(allocationOverhead);
                pending.push_back(&origin.loopSubstitutions->condition);
                pending.push_back(&origin.loopSubstitutions->step);
            }
            if (origin.conditionalSubstitutions && conditionalEvidence.insert(origin.conditionalSubstitutions.get()).second) {
                add(sizeof(ConditionalSubstitutionTrace)); add(allocationOverhead);
                storage(origin.conditionalSubstitutions->condition.roots);
                storage(origin.conditionalSubstitutions->body.roots);
            }
        }
    };
    std::unordered_set<const DecompResult*> visited;
    for (const DecompResult* current = &result; current; current = current->unannotated.get()) {
        if (!visited.insert(current).second) return limit;
        const auto& item = *current;
        add(sizeof(item));
        if (current != &result) add(allocationOverhead);
        text(item.text); text(item.incompleteReason);
        storage(item.lineVA); storage(item.lineOrigins); storage(item.lineOriginSets);
        for (const auto& origin : item.lineOrigins) sourceEvidence(origin);
        for (const auto& origins : item.lineOriginSets) { storage(origins); for (const auto& origin : origins) sourceEvidence(origin); }
        storage(item.tokenRanges);
        for (const auto& token : item.tokenRanges) { storage(token.origins); storage(token.values); for (const auto& origin : token.origins) sourceEvidence(origin); }
        storage(item.values);
        for (const auto& value : item.values) {
            text(value.anchor.storage); slice(value.storage);
            text(value.displayName); text(value.generatedName); text(value.suggestedName);
            text(value.suggestionReason); text(value.namingEvidence); text(value.typeName);
            storage(value.definitions); storage(value.uses); storage(value.irValues);
            storage(value.inputValues); storage(value.inputOrigins);
        }
        strings(item.explicitTypeNames);
        storage(item.behaviors);
        for (const auto& fact : item.behaviors) {
            text(fact.subject); text(fact.value); text(fact.condition); text(fact.evidence);
            storage(fact.contributingVAs);
        }
        storage(item.branchExplanations);
        for (const auto& branch : item.branchExplanations) {
            text(branch.condition); text(branch.summary); storage(branch.contributingSources);
        }
        storage(item.calleeLinks);
        for (const auto& link : item.calleeLinks) { text(link.displayName); sourceEvidence(link.callSite); }
        storage(item.diagnostics);
        for (const auto& diagnostic : item.diagnostics) text(diagnostic.message);
        add(multiply(item.registerNames.bucket_count(), 2 * sizeof(void*)));
        add(multiply(item.registerNames.size(), sizeof(decltype(item.registerNames)::value_type) + allocationOverhead));
        for (const auto& [name, value] : item.registerNames) { text(name); text(value); }
        storage(item.instructions);
        for (const auto& instruction : item.instructions) {
            text(instruction.bytes); text(instruction.mnemonic); text(instruction.operands); text(instruction.comment);
            storage(instruction.prefixes); storage(instruction.typedOperands);
            for (const auto& value : instruction.typedOperands) operand(value);
            strings(instruction.registersRead); strings(instruction.registersWritten);
            storage(instruction.extraTargets); storage(instruction.switchInfo.cases);
        }
        text(item.presentationFallbackReason);
        if (item.presentation) add(EstimateDecompilePresentationBytes(*item.presentation));
        if (item.generalPresentation) {
            add(EstimateDataFlowGeneralPresentationBytes(*item.generalPresentation));
            add(allocationOverhead);
        }
        if (item.presentationBindings) {
            add(sizeof(DecompilePresentationBindings)); add(allocationOverhead);
            if (item.presentationBindings->valueGroups) {
                add(sizeof(std::vector<uint32_t>)); add(allocationOverhead);
                storage(*item.presentationBindings->valueGroups);
            }
            strings(item.presentationBindings->aliases);
        }
        if (!item.normalizedIR) continue;
        const auto& ir = *item.normalizedIR;
        add(sizeof(ir)); add(allocationOverhead); text(ir.incompleteReason);
        storage(ir.roots); storage(ir.diagnostics);
        for (const auto& diagnostic : ir.diagnostics) text(diagnostic.message);
        storage(ir.values);
        for (const auto& value : ir.values) {
            slice(value.location); storage(value.inputs); storage(value.phiInputs);
        }
        storage(ir.blocks);
        for (const auto& block : ir.blocks) {
            storage(block.predecessors); storage(block.successors); storage(block.entryPhis);
            storage(block.control.legacyCaseTargets); storage(block.control.switchCases);
            storage(block.operations);
            for (const auto& operation : block.operations) {
                const auto& machine = operation.machine;
                text(machine.instructionText); storage(machine.operands);
                for (const auto& value : machine.operands) { operand(value.decoded); slice(value.reg); }
                strings(machine.registersRead); strings(machine.registersWritten);
                storage(operation.registers);
                for (const auto& binding : operation.registers) slice(binding.slice);
                storage(operation.callInputs);
                for (const auto& input : operation.callInputs) slice(input.slice);
                storage(operation.inputs); storage(operation.outputs);
            }
        }
    }
    return bytes;
}

void PrependDecompileWarning(DecompResult& result) {
    if (result.complete || result.incompleteWarningPresent) return;
    const std::string reason = result.incompleteReason.empty()
                             ? "input was only partially analyzed"
                             : result.incompleteReason;
    size_t priorLineCount = 0;
    if (!result.text.empty()) {
        priorLineCount = static_cast<size_t>(std::count(
            result.text.begin(), result.text.end(), '\n'));
        if (result.text.back() != '\n') ++priorLineCount;
    }
    if (result.lineOriginSets.size() != priorLineCount) {
        result.lineOriginSets.assign(priorLineCount, {});
        for (size_t line = 0;
             line < priorLineCount && line < result.lineOrigins.size(); ++line) {
            if (result.lineOrigins[line].valid)
                result.lineOriginSets[line].push_back(result.lineOrigins[line]);
        }
    }
    const std::string warning =
        (result.language == DecompileLanguage::Python ? "# WARNING: incomplete decompilation: "
                                                      : "// WARNING: incomplete decompilation: ") +
        reason + "\n";
    result.text.insert(0, warning);
    result.incompleteWarningPresent = true;
    result.lineVA.insert(result.lineVA.begin(), 0);
    result.lineOrigins.insert(result.lineOrigins.begin(), SourceOrigin{});
    result.lineOriginSets.insert(result.lineOriginSets.begin(), std::vector<SourceOrigin>{});
    // Adding a synthetic line changes offsets, not semantics. Preserve exact
    // value/read/write bindings instead of rediscovering them from printed text.
    for (auto& token : result.tokenRanges) { token.byteOffset += warning.size(); ++token.line; }
    for (auto& callee : result.calleeLinks) callee.byteOffset += warning.size();
    if (result.unannotated) {
        auto original = std::make_shared<DecompResult>(*result.unannotated);
        original->complete = result.complete;
        original->incompleteReason = result.incompleteReason;
        original->diagnostics = result.diagnostics;
        PrependDecompileWarning(*original);
        result.unannotated = std::move(original);
    }
}

void detail::PrepareGeneralDecompileValues(DecompResult& result,const ControlFlowGraph& graph,const DecompileOptions& options){
    for(const auto& block:graph.blocks)for(const auto& instruction:block.insns){
        if(options.cancelled&&options.cancelled())throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
        result.instructions.push_back(instruction);
    }
    std::sort(result.instructions.begin(),result.instructions.end(),[&](const auto& a,const auto& b){
        if(options.cancelled&&options.cancelled())throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
        return a.address<b.address;
    });
    result.instructions.erase(std::unique(result.instructions.begin(),result.instructions.end(),[](const auto& a,const auto& b){return a.address==b.address;}),result.instructions.end());
    buildDecompileValues(result,options);
}
DecompResult DecompileWithMap(const ControlFlowGraph& g, const DecompileOptions& opt) {
    auto stopped = [&]() {
        DecompResult result;
        result.text = "// decompilation cancelled\n";
        result.lineVA = {0}; result.lineOrigins = {SourceOrigin{}}; result.lineOriginSets = {{}};
        result.complete = false; result.incompleteReason = "decompilation cancelled";
        result.diagnostics.push_back({DecompileDiagnosticKind::Other, result.incompleteReason});
        return result;
    };
    if (opt.cancelled && opt.cancelled()) return stopped();
    if (g.blocks.empty()) {
        DecompResult r;
        r.text = "// no code\n";
        r.lineVA = { 0 };
        r.lineOrigins = { { 0, false } };
        r.complete = g.complete;
        r.incompleteReason = g.incompleteReason;
        ensureCompletenessDiagnostic(r, g);
        r.normalizedIR = std::make_shared<const DecompileIRFunction>(
            BuildNormalizedDecompilerIR(g, opt.target));
        RebuildDecompileProvenance(r, &g, opt.nameFor);
        return r;
    }
    const bool generalLevel = opt.representation == DecompileRepresentationLevel::Mid ||
                              opt.representation == DecompileRepresentationLevel::High;
    const bool legacyBindings = (opt.typeRegistry && !opt.typeRegistry->empty()) ||
        (opt.bindings && (!opt.bindings->knownLocals.empty() ||
         (opt.bindings->types && !opt.bindings->types->empty())));
    const bool generalEligible = generalLevel &&
        ArchIsX86_32Or64(opt.target.architecture) && !legacyBindings;
    std::shared_ptr<const DecompileIRFunction> normalizedIR;
    if (generalEligible) {
        DecompileOutputStatus status;
        if (!detail::TryPrepareGeneralDecompileIR(g, opt, normalizedIR, status)) {
            if (status == DecompileOutputStatus::Cancelled) return stopped();
            throw DecompileOutputRefusal(status);
        }
    } else {
        normalizedIR = std::make_shared<const DecompileIRFunction>(
            BuildNormalizedDecompilerIR(g, opt.target, opt.cancelled));
    }
    if (opt.cancelled && opt.cancelled()) return stopped();
    std::string fallbackReason;
    auto presentation = BuildDecompilePresentation(g, *normalizedIR, opt, fallbackReason);
    DecompResult result;
    if (presentation) {
        for (const auto& storage : presentation->registers) result.registerNames[storage] = storage;
    }
    else {
        if (generalEligible) {
            DecompileOutputStatus status;
            if (detail::TryDecompileGeneralWithMapPrepared(g, opt, normalizedIR, result, status)) {
                // This result already owns its value/source spans. A lexical
                // compatibility pass must not mint replacement ownership.
                ensureCompletenessDiagnostic(result, g);
                if (opt.cancelled && opt.cancelled()) return stopped();
                return result;
            }
            if (status == DecompileOutputStatus::Cancelled) return stopped();
            if (status != DecompileOutputStatus::InvalidBinding)
                throw DecompileOutputRefusal(status);
            fallbackReason += "; general typed presentation cannot represent these bindings";
        }
        Structurer s(g, opt);
        if (opt.cancelled && opt.cancelled()) return stopped();
        result = s.run(g.funcStart);
    }
    if (opt.cancelled && opt.cancelled()) return stopped();
    ensureCompletenessDiagnostic(result, g);
    result.normalizedIR = std::move(normalizedIR);
    result.presentation = std::move(presentation);
    result.presentationFallbackReason = std::move(fallbackReason);
    for (const auto& block : g.blocks)
        for (const auto& instruction : block.insns) result.instructions.push_back(instruction);
    std::sort(result.instructions.begin(), result.instructions.end(), [](const auto& left, const auto& right) { return left.address < right.address; });
    result.instructions.erase(std::unique(result.instructions.begin(), result.instructions.end(), [](const auto& left, const auto& right) { return left.address == right.address; }), result.instructions.end());
    buildDecompileValues(result, opt);
    if (result.presentation) {
        result.presentationBindings = BuildDecompilePresentationBindings(*result.normalizedIR, result.values);
        DecompileOutputControl outputControl;
        outputControl.cancelled = opt.cancelled;
        DecompResult rendered;
        try {
            rendered = RenderDecompilePresentation(*result.presentation, false, result.presentationBindings.get(), result.normalizedIR.get(), outputControl);
        } catch (const DecompileOutputRefusal& refusal) {
            if (refusal.status == DecompileOutputStatus::Cancelled) return stopped();
            throw;
        }
        result.text = std::move(rendered.text);
        result.lineVA = std::move(rendered.lineVA);
        result.lineOrigins = std::move(rendered.lineOrigins);
        result.lineOriginSets = std::move(rendered.lineOriginSets);
        result.tokenRanges = std::move(rendered.tokenRanges);
        result.calleeLinks = std::move(rendered.calleeLinks);
        result.outputTokensOwned = rendered.outputTokensOwned;
    }
    RebuildDecompileProvenance(result, &g, opt.nameFor);
    bindDecompileValueTokens(result, opt.guidanceBudget);
    if (!result.presentation) {
        applyKnownValueNames(result);
        distinguishRegisterLifetimes(result);
    }
    if (opt.bindings) ApplyDecompileValueAnnotations(result, opt.bindings->annotations);
    if (opt.cancelled && opt.cancelled()) return stopped();
    // Preserve actual worker-decoded block extents through display transforms.
    // The renderer must not guess a block from the next emitted source line:
    // propagation and dead-code removal may omit many intervening instructions.
    std::unordered_map<uint64_t, uint64_t> blockSizes, instructionSizes;
    for (const auto& block : g.blocks) {
        uint64_t end = block.start;
        bool contiguous = !block.insns.empty();
        for (const auto& instruction : block.insns) {
            const auto [it, unique] = instructionSizes.emplace(instruction.address, instruction.length);
            if (!unique) it->second = 0;
            if (!instruction.length || instruction.address != end ||
                UINT64_MAX - end < instruction.length) contiguous = false;
            if (contiguous) end += instruction.length;
        }
        const auto [it, unique] = blockSizes.emplace(block.start, contiguous ? end - block.start : 0);
        if (!unique) it->second = 0;
    }
    auto setExtent = [&](SourceOrigin& origin) {
        if (!origin.valid) return;
        const auto& sizes = origin.granularity == SourceOriginGranularity::BasicBlock ? blockSizes : instructionSizes;
        const auto found = sizes.find(origin.va);
        if (found != sizes.end()) origin.byteSize = found->second;
    };
    for (auto& origin : result.lineOrigins) {
        setExtent(origin);
        if (origin.loopSubstitutions) {
            auto parts = std::make_shared<SourceLoopSubstitutions>(*origin.loopSubstitutions);
            setExtent(parts->condition);
            setExtent(parts->step);
            origin.loopSubstitutions = std::move(parts);
        }
    }
    return result;
}

DecompResult DecompileWithMap(const std::vector<CFGCodeChunk>& chunks,
                              IDisassembler& dis,
                              const DecompileOptions& opt,
                              size_t maxInsns,
                              const JumpTableResolver& resolveTable,
                              const NoreturnCallResolver& isNoreturnCall,
                              const DirectTargetResolver& resolveDirectTarget) {
    return DecompileWithMap(BuildCFG(chunks, dis, maxInsns, resolveTable,
                                     isNoreturnCall, resolveDirectTarget), opt);
}

std::string Decompile(const ControlFlowGraph& g, const DecompileOptions& opt) {
    return DecompileWithMap(g, opt).text;
}

std::string Decompile(const std::vector<CFGCodeChunk>& chunks,
                      IDisassembler& dis,
                      const DecompileOptions& opt,
                      size_t maxInsns,
                      const JumpTableResolver& resolveTable,
                      const NoreturnCallResolver& isNoreturnCall,
                      const DirectTargetResolver& resolveDirectTarget) {
    return DecompileWithMap(chunks, dis, opt, maxInsns, resolveTable,
                            isNoreturnCall, resolveDirectTarget).text;
}

DecompResult DecompileToPython(const DecompResult& c, const DecompilePythonOptions& opt) {
    if (c.generalPresentation) {
        DecompResult rendered;
        DecompileOutputStatus status;
        if (!TryRenderDataFlowGeneralPresentation(*c.generalPresentation, true, rendered,
                status, {}, c.presentationBindings.get()))
            throw DecompileOutputRefusal(status);
        DecompResult result = c;
        result.text = std::move(rendered.text);
        result.lineVA = std::move(rendered.lineVA);
        result.lineOrigins = std::move(rendered.lineOrigins);
        result.lineOriginSets = std::move(rendered.lineOriginSets);
        result.tokenRanges = std::move(rendered.tokenRanges);
        result.calleeLinks = std::move(rendered.calleeLinks);
        result.registerNames = std::move(rendered.registerNames);
        result.outputTokensOwned = true;
        result.language = DecompileLanguage::Python;
        if (c.incompleteWarningPresent) {
            result.incompleteWarningPresent = false;
            PrependDecompileWarning(result);
        }
        return result;
    }
    if (c.presentation) {
        DecompResult result = c;
        auto rendered = RenderDecompilePresentation(*c.presentation, true, c.presentationBindings.get(), c.normalizedIR.get());
        result.text = std::move(rendered.text);
        result.lineVA = std::move(rendered.lineVA);
        result.lineOrigins = std::move(rendered.lineOrigins);
        result.lineOriginSets = std::move(rendered.lineOriginSets);
        result.tokenRanges = std::move(rendered.tokenRanges);
        result.calleeLinks = std::move(rendered.calleeLinks);
        result.outputTokensOwned = rendered.outputTokensOwned;
        result.language = DecompileLanguage::Python;
        if (c.incompleteWarningPresent) {
            result.incompleteWarningPresent = false;
            PrependDecompileWarning(result);
        }
        RebuildDecompileProvenance(result);
        bindDecompileValueTokens(result);
        return result;
    }
    // Split into lines (DecompResult convention: no entry for the empty segment
    // after the trailing '\n').
    std::vector<std::string> L; std::vector<uint64_t> V; std::vector<SourceOrigin> O;
    std::vector<std::vector<SourceOrigin>> S;
    for (size_t s = 0, i = 0; i <= c.text.size(); ++i)
        if (i == c.text.size() || c.text[i] == '\n') {
            if (i == c.text.size() && s == i) break;
            L.push_back(c.text.substr(s, i - s));
            s = i + 1;
        }
    V = c.lineVA; V.resize(L.size(), 0);
    O = c.lineOrigins;
    if (O.size() != L.size()) {
        O.assign(L.size(), {});
        for (size_t i = 0; i < L.size(); ++i)
            O[i] = { V[i], V[i] != 0,
                     V[i] != 0 ? SourceOriginGranularity::Instruction
                               : SourceOriginGranularity::Synthetic };
    }
    S = c.lineOriginSets;
    if (S.size() != L.size()) {
        S.assign(L.size(), {});
    }
    for (size_t i = 0; i < L.size(); ++i)
        mergeSourceOrigin(S[i], O[i]);

    DecompResult r;
    r.language = DecompileLanguage::Python;
    r.behaviors = c.behaviors;
    r.explicitTypeNames = c.explicitTypeNames;
    std::unordered_set<std::string> syntheticNames = cCodeIdentifiers(L);
    size_t doGuardCounter = 0;
    auto nextDoGuard = [&]() {
        std::string candidate;
        do {
            candidate = "__ds_do_first_" + std::to_string(doGuardCounter++);
        } while (syntheticNames.count(candidate));
        syntheticNames.insert(candidate);
        return candidate;
    };
    std::vector<std::string> out; std::vector<uint64_t> outVA; std::vector<SourceOrigin> outOrigins;
    std::vector<std::vector<SourceOrigin>> outOriginSets;
    std::vector<const std::string*> outSources;
    struct Blk {
        size_t indent;
        int kind; // 0=other, 1=pre-test/for loop, 2=match-safe switch, 3=case-flow switch, 4=do loop
        std::string step;
        uint64_t stepVA;
        SourceOrigin stepOrigin;
        std::string selector;
        bool firstCase = true;
        std::vector<SourceOrigin> stepOrigins;
    };
    std::vector<Blk> stack;
    size_t caseFlowSwitches = 0;
    SourceOrigin activeOrigin;
    std::vector<SourceOrigin> activeOriginSet;
    const std::string* activeSource = nullptr;
    bool sawHeaderCandidate = false;
    auto switchDepth = [&]() { size_t n = 0; for (const Blk& b : stack) if (b.kind == 2) ++n; return n; };
    auto currentLoop = [&]() -> const Blk* {
        for (auto it = stack.rbegin(); it != stack.rend(); ++it)
            if (it->kind == 1 || it->kind == 4) return &*it;
        return nullptr;
    };
    auto currentCaseFlowSwitch = [&]() -> Blk* {
        for (auto it = stack.rbegin(); it != stack.rend(); ++it) {
            if (it->kind == 3) return &*it;
            if (it->kind == 2) return nullptr;
        }
        return nullptr;
    };
    auto emitAt = [&](size_t indent, const std::string& s, uint64_t va) {
        out.push_back(std::string(indent + 4 * switchDepth(), ' ') + s);
        outVA.push_back(va);
        outOrigins.push_back(activeOrigin);
        outOriginSets.push_back(activeOriginSet);
        outSources.push_back(activeSource);
        outOrigins.back().transformations |= SourcePythonDisplay;
        // Splitting a C expression may leave a declaration relevant to only one
        // Python line (notably conditional moves). Keep the actual referenced
        // names; quoted strings/comments do not establish type evidence.
        const std::string code = pyCodePart(s);
        auto& notes = outOrigins.back().inferredDeclarations;
        if (!code.empty() && !notes.empty()) {
            std::string retained;
            for (size_t begin = 0; begin < notes.size();) {
                const size_t end = notes.find('\n', begin);
                const std::string declaration = notes.substr(begin, end == std::string::npos ? end : end - begin);
                const size_t separator = declaration.find_last_of(" *");
                std::string name = declaration.substr(separator == std::string::npos ? 0 : separator + 1);
                if (!name.empty() && name.back() == ';') name.pop_back();
                if (!name.empty() && Structurer::wordCount(code, name)) {
                    if (!retained.empty()) retained += '\n';
                    retained += declaration;
                }
                if (end == std::string::npos) break;
                begin = end + 1;
            }
            notes = std::move(retained);
        }
    };
    auto emitStatementsAt = [&](size_t indent, const std::string& statements,
                                const std::string& comment, uint64_t va) {
        std::vector<std::string> parts = pySplitStatements(statements);
        if (parts.empty()) {
            if (!comment.empty()) emitAt(indent, comment.substr(2), va);
            return;
        }
        for (size_t part = 0; part < parts.size(); ++part)
            emitAt(indent, parts[part] + (part + 1 == parts.size() ? comment : std::string()), va);
    };

    for (size_t i = 0; i < L.size(); ++i) {
        const std::string& raw = L[i];
        activeSource = &raw;
        const uint64_t va = V[i];
        activeOrigin = O[i];
        activeOriginSet = S[i];
        size_t ind = 0; while (ind < raw.size() && raw[ind] == ' ') ++ind;
        std::string t = raw.substr(ind);
        while (!t.empty() && (t.back() == ' ' || t.back() == '\t')) t.pop_back();

        if (t.empty()) {
            out.push_back("");
            outVA.push_back(va);
            outOrigins.push_back(activeOrigin);
            outOriginSets.push_back(activeOriginSet);
            outSources.push_back(activeSource);
            continue;
        }

        const std::string cmt = pyTakeTrailingComment(t);
        if (t.empty()) { if (!cmt.empty()) emitAt(ind, cmt.substr(2), va); continue; } // comment-only /* */ line

        if (!sawHeaderCandidate) { // first non-comment line is the function header candidate
            sawHeaderCandidate = true;
            PyTypePrefix headerType;
            // A templated return type can contain its own function signature,
            // e.g. std::function<int(int)> factory(...).
            const size_t nameStart = pyReadType(t, headerType, true) ? headerType.end : 0;
            size_t p = t.find('(', nameStart);
            size_t close = (p == std::string::npos) ? std::string::npos : pyMatchParen(t, p);
            if (p != std::string::npos && close != std::string::npos) {
                std::string rawName = pyFunctionName(t.substr(0, p));
                std::string name = pyIdentifier(rawName, "func");
                // Keep argument names only. Typed signatures can contain arrays,
                // unnamed parameters, or nested commas in a function-pointer type.
                std::string args = t.substr(p + 1, close - p - 1), alist;
                std::vector<std::string> params = pySplitParams(args);
                std::vector<std::string> usedNames;
                for (size_t ai = 0; ai < params.size(); ++ai) {
                    std::string paramName = pyParamName(params[ai], ai + 1);
                    if (paramName.empty()) continue;   // empty list / sole C `void`
                    const bool variadic = paramName == "*args";
                    if (!variadic) paramName = pyIdentifier(paramName, "a");
                    std::string bare = variadic ? paramName.substr(1) : paramName;
                    std::string unique = bare;
                    int suffix = 2;
                    while (std::find(usedNames.begin(), usedNames.end(), unique) != usedNames.end())
                        unique = bare + "_" + std::to_string(suffix++);
                    usedNames.push_back(unique);
                    paramName = variadic ? "*" + unique : (opt.emitTypeHints ? (unique + ": int") : unique);
                    if (!alist.empty()) alist += ", ";
                    alist += paramName;
                }
                std::string nameComment;
                if (!rawName.empty() && rawName != name) nameComment = "  # symbol: " + rawName;
                const std::string retAnnot = opt.emitTypeHints ? ") -> int:" : "):";
                emitAt(ind, "def " + name + "(" + alist + retAnnot + cmt + nameComment, va);
                if (opt.emitIrSummary && c.normalizedIR) {
                    emitAt(ind + 4, "# " + FormatNormalizedDecompilerIRSummary(*c.normalizedIR), va);
                }
                continue;
            }
        }

        if (t.rfind("} while (", 0) == 0 && t.size() >= 12 &&
            t.compare(t.size() - 2, 2, ");") == 0) {
            if (!stack.empty() && stack.back().kind == 4) stack.pop_back();
            continue; // condition was lowered with the matching `do {` opener
        }
        if (t == "{") { stack.push_back({ ind, 0, "", 0, {} }); continue; }
        if (t == "}") {
            if (!stack.empty()) {
                Blk b = stack.back(); stack.pop_back();
                if (b.kind == 1 && !b.step.empty()) {
                    SourceOrigin saved = activeOrigin;
                    std::vector<SourceOrigin> savedSet = activeOriginSet;
                    activeOrigin = b.stepOrigin;
                    activeOriginSet = b.stepOrigins;
                    emitAt(b.indent + 4, b.step, b.stepVA);
                    activeOrigin = saved;
                    activeOriginSet = std::move(savedSet);
                }   // for-loop step
            }
            continue;
        }

        if (t.size() > 2 && t.compare(t.size() - 2, 2, " {") == 0) {   // block opener "X {"
            std::string head = t.substr(0, t.size() - 2);
            while (!head.empty() && head.back() == ' ') head.pop_back();
            if (head == "do") {
                size_t closeLine = std::string::npos;
                std::string condition;
                for (size_t k = i + 1; k < L.size(); ++k) {
                    size_t closeIndent = 0;
                    while (closeIndent < L[k].size() && L[k][closeIndent] == ' ') ++closeIndent;
                    if (closeIndent != ind) continue;
                    const std::string closing = trim(L[k]);
                    if (closing.rfind("} while (", 0) != 0 || closing.size() < 12 ||
                        closing.compare(closing.size() - 2, 2, ");") != 0)
                        continue;
                    condition = closing.substr(9, closing.size() - 11);
                    closeLine = k;
                    break;
                }
                if (closeLine != std::string::npos) {
                    const std::string guard = nextDoGuard();
                    emitAt(ind, guard + " = True" + cmt, va);
                    const SourceOrigin openerOrigin = activeOrigin;
                    const std::vector<SourceOrigin> openerOrigins = activeOriginSet;
                    activeOrigin = closeLine < O.size() ? O[closeLine] : SourceOrigin{};
                    activeOriginSet = closeLine < S.size()
                                    ? S[closeLine] : std::vector<SourceOrigin>{};
                    emitAt(ind, "while " + guard + " or (" + pyCondition(condition) + "):",
                           closeLine < V.size() ? V[closeLine] : 0);
                    activeOrigin = {};
                    activeOriginSet.clear();
                    emitAt(ind + 4, guard + " = False", 0);
                    activeOrigin = openerOrigin;
                    activeOriginSet = openerOrigins;
                    stack.push_back({ ind, 4, "", 0, {} });
                } else {
                    // Defensive source-oriented fallback for malformed supplied
                    // pseudo-C. Keep valid Python without inventing a condition.
                    emitAt(ind, "while True:" + cmt, va);
                    stack.push_back({ ind, 4, "", 0, {} });
                }
            }
            else if (head == "while (1)") { emitAt(ind, "while True:" + cmt, va); stack.push_back({ ind, 1, "", 0, {} }); }
            else if (head.rfind("for (; ", 0) == 0 && head.back() == ')') {
                std::string inner = head.substr(7, head.size() - 8);     // "COND; STEP"
                size_t semi = inner.rfind("; ");
                std::string cond = semi == std::string::npos ? inner : inner.substr(0, semi);
                std::string step = semi == std::string::npos ? std::string() : inner.substr(semi + 2);
                PyRangeParts range;
                size_t close = std::string::npos;
                size_t init = out.size();
                while (init > 0 && trim(out[init - 1]).empty()) --init;
                if (init > 0) --init; else init = std::string::npos;
                std::string initVar, start;
                const size_t renderedIndent = ind + 4 * switchDepth();
                const bool rangeReady = !step.empty() && pyParseRangeParts(cond, step, range) &&
                    init != std::string::npos && pyIndentOf(out[init]) == renderedIndent &&
                    trim(out[init]) == pyCodePart(out[init]) &&
                    pySimpleAssignment(out[init], initVar, start) && initVar == range.variable &&
                    pyRangeSemanticsSafe(L, i, range, start, close);
                if (rangeReady) {
                    const std::string initText = trim(out[init]);
                    const uint64_t initVA = init < outVA.size() ? outVA[init] : 0;
                    const SourceOrigin initOrigin = init < outOrigins.size() ? outOrigins[init] : SourceOrigin{};
                    const std::vector<SourceOrigin> initOrigins = init < outOriginSets.size()
                                                               ? outOriginSets[init]
                                                               : std::vector<SourceOrigin>{};
                    out.erase(out.begin() + init);
                    if (init < outVA.size()) outVA.erase(outVA.begin() + init);
                    if (init < outOrigins.size()) outOrigins.erase(outOrigins.begin() + init);
                    if (init < outOriginSets.size()) outOriginSets.erase(outOriginSets.begin() + init);
                    outSources.erase(outSources.begin() + init);
                    // range() absorbs the initializer syntactically, but its
                    // instruction is still independently navigable in the source
                    // map. Retain it as a mapped source-oriented comment.
                    const SourceOrigin headerOrigin = activeOrigin;
                    const std::vector<SourceOrigin> headerOrigins = activeOriginSet;
                    activeOrigin = initOrigin;
                    activeOriginSet = initOrigins;
                    emitAt(ind, "# init: " + initText, initVA);
                    activeOrigin = headerOrigin;
                    activeOriginSet = headerOrigins;
                    MergeSourceEvidence(activeOrigin, initOrigin);
                    activeOrigin.loopSubstitutions.reset(); // range now owns all three expressions
                    emitAt(ind, "for " + range.variable + " in " + pyRangeCall(start, range) + ":" + cmt, va);
                    stack.push_back({ ind, 1, "", 0, {} });
                } else {
                    SourceOrigin stepOrigin = activeOrigin;
                    uint64_t stepVA = va;
                    if (activeOrigin.loopSubstitutions) {
                        const auto parts = activeOrigin.loopSubstitutions;
                        const uint32_t transformations = activeOrigin.transformations;
                        activeOrigin = parts->condition;
                        activeOrigin.transformations |= transformations;
                        stepOrigin = parts->step;
                        stepOrigin.transformations |= transformations;
                        stepVA = stepOrigin.va;
                    }
                    emitAt(ind, "while " + pyCondition(cond) + ":" + cmt, va);
                    stack.push_back({ ind, 1, step.empty() ? std::string() : pyStmt(step), stepVA, stepOrigin });
                    stack.back().stepOrigins = activeOriginSet;
                }
            }
            else if (head.rfind("while (", 0) == 0 && head.back() == ')') {
                emitAt(ind, "while " + pyCondition(head.substr(7, head.size() - 8)) + ":" + cmt, va);
                stack.push_back({ ind, 1, "", 0, {} });
            }
            else if (head == "else") { emitAt(ind, "else:" + cmt, va); stack.push_back({ ind, 0, "", 0, {} }); }
            else if (head.rfind("else if (", 0) == 0 && head.back() == ')') {
                emitAt(ind, "elif " + pyCondition(head.substr(9, head.size() - 10)) + ":" + cmt, va);
                stack.push_back({ ind, 0, "", 0, {} });
            }
            else if (head.rfind("if (", 0) == 0 && head.back() == ')') {
                emitAt(ind, "if " + pyCondition(head.substr(4, head.size() - 5)) + ":" + cmt, va);
                stack.push_back({ ind, 0, "", 0, {} });
            }
            else if (head.rfind("switch (", 0) == 0 && head.back() == ')') {
                const std::string selector = pyExpr(head.substr(8, head.size() - 9));
                if (cmt.find("case-to-case flow") != std::string::npos) {
                    const std::string temporary = "_switch_value_" + std::to_string(caseFlowSwitches++);
                    emitAt(ind, temporary + " = " + selector + cmt, va);
                    stack.push_back({ ind, 3, "", 0, {}, temporary, true });
                } else {
                    emitAt(ind, "match " + selector + ":" + cmt, va);
                    stack.push_back({ ind, 2, "", 0, {} });   // push AFTER emit: the match line sits outside
                }
            }
            else { emitAt(ind, head + ":" + cmt, va); stack.push_back({ ind, 0, "", 0, {} }); }
            continue;
        }

        if (pyIsLabel(t)) { emitAt(ind, "# " + t, va); continue; }       // goto target marker
        if (t.rfind("case ", 0) == 0 && t.back() == ':') {
            if (Blk* sw = currentCaseFlowSwitch()) {
                const std::string value = pyExpr(t.substr(5, t.size() - 6));
                size_t previous = out.size();
                while (previous > 0 && pyCodePart(out[previous - 1]).empty()) --previous;
                bool merged = false;
                if (previous > 0) {
                    std::string code = pyCodePart(out[previous - 1]);
                    const size_t renderedIndent = ind + 4 * switchDepth();
                    const bool header = (code.rfind("if " + sw->selector + " == ", 0) == 0 ||
                                         code.rfind("elif " + sw->selector + " == ", 0) == 0) &&
                                        !code.empty() && code.back() == ':';
                    if (header && pyIndentOf(out[previous - 1]) == renderedIndent) {
                        out[previous - 1].insert(out[previous - 1].size() - 1,
                                                 " or " + sw->selector + " == " + value);
                        if (previous - 1 < outOriginSets.size())
                            mergeSourceOrigins(outOriginSets[previous - 1], activeOriginSet);
                        merged = true;
                    }
                }
                if (!merged) {
                    emitAt(ind, std::string(sw->firstCase ? "if " : "elif ") +
                                sw->selector + " == " + value + ":" + cmt, va);
                }
                sw->firstCase = false;
            } else {
                emitAt(ind, "case " + pyExpr(t.substr(5, t.size() - 6)) + ":" + cmt, va);
            }
            continue;
        }
        if (t == "default:") {
            if (Blk* sw = currentCaseFlowSwitch()) {
                emitAt(ind, std::string(sw->firstCase ? "if True:" : "else:") + cmt, va);
                sw->firstCase = false;
            } else {
                emitAt(ind, "case _:" + cmt, va);
            }
            continue;
        }

        if (!t.empty() && t.back() == ';') {                             // plain statement
            std::string declStatement;
            PyDecl decl = pyDeclaration(t, declStatement, c.explicitTypeNames);
            if (decl == PyDecl::Uninitialized) {
                if (!cmt.empty()) emitAt(ind, cmt.substr(2), va);
                continue;
            }
            if (decl == PyDecl::Initialized) {
                emitStatementsAt(ind, declStatement, cmt, va);
                continue;
            }
            std::string stmt = t.substr(0, t.size() - 1);
            while (!stmt.empty() && stmt.back() == ' ') stmt.pop_back();
            if (stmt.rfind("if (", 0) == 0) {                            // one-liner "if (C) S;"
                size_t close = pyMatchParen(stmt, 3);
                if (close != std::string::npos) {
                    std::string cond = stmt.substr(4, close - 4);
                    std::string rest = close + 1 < stmt.size() ? stmt.substr(close + 1) : std::string();
                    size_t rs = rest.find_first_not_of(' ');
                    rest = rs == std::string::npos ? std::string() : rest.substr(rs);
                    if (rest == "continue") {
                        const Blk* loop = currentLoop();
                        if (loop && !loop->step.empty()) {
                            emitAt(ind, "if " + pyCondition(cond) + ":", va);
                            const SourceOrigin saved = activeOrigin;
                            const std::vector<SourceOrigin> savedSet = activeOriginSet;
                            activeOrigin = loop->stepOrigin;
                            activeOriginSet = loop->stepOrigins;
                            emitAt(ind + 4, loop->step, loop->stepVA);
                            activeOrigin = saved;
                            activeOriginSet = savedSet;
                            activeOrigin.substitutions = {};
                            activeOrigin.substitutionReport.reset();
                            activeOrigin.loopSubstitutions.reset();
                            emitAt(ind + 4, "continue" + cmt, va);
                            continue;
                        }
                    }
                    const auto conditionalParts = activeOrigin.conditionalSubstitutions;
                    if (conditionalParts) {
                        activeOrigin.substitutions = conditionalParts->condition;
                        activeOrigin.conditionalSubstitutions.reset();
                    }
                    emitAt(ind, "if " + pyCondition(cond) + ":", va);
                    if (conditionalParts) activeOrigin.substitutions = conditionalParts->body;
                    // A conditional transfer's child does not repeat the condition.
                    if (rest == "continue" || rest == "break" || rest.rfind("goto ", 0) == 0) {
                        activeOrigin.substitutions = {};
                        activeOrigin.substitutionReport.reset();
                        activeOrigin.loopSubstitutions.reset();
                        activeOrigin.conditionalSubstitutions.reset();
                    }
                    emitStatementsAt(ind + 4, pyStmt(rest), cmt, va);
                    continue;
                }
            }
            if (stmt == "break") {   // match-case needs no break; loop break stays
                bool inSwitch = false;
                for (auto it = stack.rbegin(); it != stack.rend(); ++it)
                    if (it->kind == 1 || it->kind == 4) break;
                    else if (it->kind == 2 || it->kind == 3) { inSwitch = true; break; }
                if (inSwitch) {
                    if (!cmt.empty()) emitAt(ind, "pass" + cmt, va);
                    else {
                        size_t previous = out.size();
                        while (previous > 0 && pyCodePart(out[previous - 1]).empty()) --previous;
                        if (previous > 0) {
                            const size_t header = previous - 1;
                            const std::string code = pyCodePart(out[header]);
                            const bool switchArm = code.rfind("case ", 0) == 0 ||
                                                   code.rfind("if _switch_value_", 0) == 0 ||
                                                   code.rfind("elif _switch_value_", 0) == 0 ||
                                                   code == "else:";
                            if (switchArm && code.back() == ':' &&
                                pyIndentOf(out[header]) + 4 == ind + 4 * switchDepth()) {
                                // This empty arm exits the switch. Keep an
                                // explicit synthetic body before label merging
                                // can confuse it with source fallthrough.
                                const SourceOrigin saved = activeOrigin;
                                const std::vector<SourceOrigin> savedSet = activeOriginSet;
                                activeOrigin = {};
                                activeOriginSet.clear();
                                emitAt(ind, "pass", outVA[header]);
                                activeOrigin = saved;
                                activeOriginSet = savedSet;
                            }
                        }
                    }
                    continue;
                }
            }
            if (stmt == "continue") {
                const Blk* loop = currentLoop();
                if (loop && !loop->step.empty()) {
                    const SourceOrigin saved = activeOrigin;
                    const std::vector<SourceOrigin> savedSet = activeOriginSet;
                    activeOrigin = loop->stepOrigin;
                    activeOriginSet = loop->stepOrigins;
                    emitAt(ind, loop->step, loop->stepVA);
                    activeOrigin = saved;
                    activeOriginSet = savedSet;
                }
            }
            emitStatementsAt(ind, pyStmt(stmt), cmt, va);
            continue;
        }

        emitAt(ind, pyExpr(t) + cmt, va);   // anything else: best-effort expression rewrite
    }

    pyMergeEmptyCases(out, outVA, outOrigins, outOriginSets, outSources);
    pyFoldElif(out, outVA, outOrigins, outOriginSets, outSources);
    pyEnsureNonEmptySuites(out, outVA, outOrigins, outOriginSets, outSources);
    for (size_t i = 0; i < out.size(); ++i) {
        const std::string& line = out[i];
        r.text += line;
        if (opt.explainEvidence && outSources[i]) {
            const std::string note = pyEvidenceNote(*outSources[i], line);
            if (!note.empty()) {
                r.text += pyCodePart(line) == trim(line) ? "  # evidence: " : "; evidence: ";
                r.text += note;
            }
        }
        r.text += '\n';
    }
    r.lineVA = std::move(outVA);
    r.lineOrigins = std::move(outOrigins);
    r.lineOriginSets = std::move(outOriginSets);
    r.complete = c.complete;
    r.incompleteReason = c.incompleteReason;
    r.incompleteWarningPresent = c.incompleteWarningPresent;
    r.diagnostics = c.diagnostics;
    r.calleeLinks = c.calleeLinks;
    r.normalizedIR = c.normalizedIR;
    r.presentationFallbackReason = c.presentationFallbackReason;
    r.values = c.values;
    r.branchExplanations = c.branchExplanations;
    r.instructions = c.instructions;
    r.registerNames = c.registerNames;
    if (c.unannotated) r.unannotated = std::make_shared<const DecompResult>(DecompileToPython(*c.unannotated, opt));
    RebuildDecompileProvenance(r);
    bindDecompileValueTokens(r);
    return r;
}

std::string FormatNormalizedDecompilerIRSummary(const DecompileIRFunction& ir) {
    size_t phiCount = 0;
    size_t opCount = 0;
    for (const auto& blk : ir.blocks) {
        phiCount += blk.entryPhis.size();
        opCount += blk.operations.size();
    }
    return "IR summary: " + std::to_string(ir.blocks.size()) + " blocks, " +
           std::to_string(ir.values.size()) + " SSA values, " +
           std::to_string(opCount) + " ops, " +
           std::to_string(phiCount) + " phis";
}

} // namespace ds
