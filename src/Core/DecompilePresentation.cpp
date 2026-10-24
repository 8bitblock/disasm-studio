#include "DecompilePresentation.h"

#include <algorithm>
#include <bitset>
#include <cstdio>
#include <limits>
#include <set>
#include <unordered_map>

namespace ds {
namespace {

using Statement = DecompilePresentationStatement;
using Operand = DecompilePresentationOperand;
using Expression = DecompilePresentationExpression;
using Relation = DecompilePresentationRelation;
using DefinedBits = std::unordered_map<std::string, unsigned>;
using ReachingValues = std::unordered_map<std::string, DecompileIRValueId>;

bool identifier(const std::string& name) {
    if (name.empty() || !(std::isalpha(static_cast<unsigned char>(name[0])) || name[0] == '_')) return false;
    if (!std::all_of(name.begin(), name.end(), [](unsigned char c) { return std::isalnum(c) || c == '_'; })) return false;
    // A shared spelling must be an identifier in both output languages.
    static const std::set<std::string> reserved = {"and", "as", "assert", "async", "await", "auto", "bool", "break", "case", "catch", "char", "class", "const", "continue", "def", "default", "del", "do", "double", "elif", "else", "enum", "except", "extern", "False", "finally", "float", "for", "from", "global", "goto", "if", "import", "in", "inline", "int", "is", "lambda", "long", "match", "None", "nonlocal", "not", "or", "pass", "raise", "register", "return", "short", "signed", "sizeof", "static", "struct", "switch", "True", "try", "typedef", "union", "unsigned", "void", "volatile", "while", "with", "yield"};
    static const std::set<std::string> c11 = {"restrict", "_Atomic", "_Alignas", "_Alignof", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local"};
    static const std::set<std::string> types = {"int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "intptr_t", "uintptr_t", "intmax_t", "uintmax_t"};
    const bool integerTypedef = name.rfind("int_least", 0) == 0 || name.rfind("uint_least", 0) == 0 ||
        name.rfind("int_fast", 0) == 0 || name.rfind("uint_fast", 0) == 0;
    return !reserved.count(name) && !c11.count(name) && !types.count(name) && !integerTypedef;
}

bool generalRegister(const std::string& storage, Arch architecture) {
    static const std::set<std::string> x64 = {"rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"};
    static const std::set<std::string> x86 = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"};
    return architecture == Arch::X64 ? x64.count(storage) != 0 : x86.count(storage) != 0;
}

bool volatileRegister(const std::string& storage, const DecompileTarget& target) {
    if (target.architecture == Arch::X86) return storage == "eax" || storage == "ecx" || storage == "edx";
    static const std::set<std::string> common = {"rax", "rcx", "rdx", "r8", "r9", "r10", "r11"};
    return common.count(storage) || (target.abi == DecompileABI::SysV64 && (storage == "rdi" || storage == "rsi"));
}

uint64_t maskFor(unsigned width) { return width == 64 ? UINT64_MAX : (uint64_t{1} << width) - 1; }

// Types are deliberately restricted to exact-width integer scalars. ABI-sized
// long, pointers, qualifiers and aggregate declarations need a richer model.
bool scalarType(const std::string& type, unsigned storageWidth, unsigned& width, bool& isSigned) {
    const auto described = DescribeFunctionParameter(type + " value", static_cast<uint16_t>(storageWidth));
    if (!described.integerClass || described.pointer || (described.widthBits != 32 && described.widthBits != 64)) return false;
    if (type.find("const") != std::string::npos || type.find("volatile") != std::string::npos) return false;
    width = described.widthBits;
    isSigned = type.find("unsigned") == std::string::npos && type.rfind("uint", 0) != 0 && type != "size_t";
    return true;
}

class Builder {
    const ControlFlowGraph& graph;
    const DecompileIRFunction& ir;
    const DecompileOptions& options;
    std::string& reason;
    DecompilePresentation program;
    std::unordered_map<uint64_t, size_t> blockAt;
    std::set<size_t> reached;
    std::set<std::string> registers;
    std::unordered_map<uint64_t, bool> dataAnnotations;
    size_t remaining = 8192;
    const DecompileIROperation* activeOperation = nullptr;
    bool mid = false, high = false;
    struct Region {
        size_t branch=0, join=0;
        std::array<std::bitset<128>,2> arms;
        std::array<size_t,2> predecessors{};
        unsigned depth=1;
    };
    std::vector<Region> regions;
    std::vector<std::optional<size_t>> regionAt;
    struct MidExit { DefinedBits bits; ReachingValues values; size_t predecessor = 0; bool reached = false; };
    struct LoopTestExit {
        Statement condition;
        MidExit state;
        size_t target=0, fallthrough=0;
        bool reached=false;
        size_t block=(std::numeric_limits<size_t>::max)();
    };
    std::unordered_map<DecompileIRValueId, std::string> mergeNames;
    void nameMerge(Operand& operand) const {
        const auto found = mergeNames.find(operand.value);
        if (found != mergeNames.end()) operand.mergeName = found->second;
    }
    DecompileIRValueId entryIdentity(DecompileIRValueId id) const {
        if (!id || id > ir.values.size()) return 0;
        const auto& value = ir.values[id - 1];
        if (value.id != id) return 0;
        if (value.kind == DecompileIRValueKind::Phi && value.phiInputs.size() == 1 &&
            value.phiInputs.front().externalEntry && value.phiInputs.front().blockIndex < ir.blocks.size() &&
            ir.blocks[value.phiInputs.front().blockIndex].start == ir.entry)
            return value.phiInputs.front().value;
        return id;
    }
    bool midInputs(const DecompileIROperation& operation, const ReachingValues& values, bool selfZero) {
        if (!mid || selfZero) return true;
        for (const auto& binding : operation.registers) {
            if (!binding.reads && !binding.preservesUnwrittenBits) continue;
            const auto found = values.find(binding.slice.storage);
            if (found == values.end() || !entryIdentity(binding.input) ||
                entryIdentity(binding.input) != entryIdentity(found->second))
                return fail("Mid read lacks its exact reaching register value");
        }
        return true;
    }

    DecompileIRValueId registerValue(const std::string& storage, bool write) const {
        if (!activeOperation) return 0;
        DecompileIRValueId result = 0;
        for (const auto& binding : activeOperation->registers) {
            if (binding.slice.storage != storage || (write ? !binding.writes : !binding.reads)) continue;
            const auto id = write ? binding.output : binding.input;
            if (!id || (result && result != id)) return 0;
            result = id;
        }
        return result;
    }

    bool fail(const char* message) { if (reason.empty()) reason = message; return false; }
    bool stopped() { return options.cancelled && options.cancelled(); }

    bool effectFreeNop(const Instruction& instruction, const DecompileIROperation& operation) {
        const auto& machine = operation.machine;
        if (instruction.mnemonic != "nop" || instruction.flow.kind != FlowKind::None ||
            instruction.flow.directTargetValid || instruction.flow.delaySlots ||
            instruction.isBranch || instruction.isCall || instruction.isRet ||
            instruction.flagsRead || instruction.flagsWritten || !instruction.registersWritten.empty() ||
            machine.flow.kind != FlowKind::None || machine.flow.directTargetValid ||
            machine.flagsRead || machine.flagsWritten || machine.readsMemory || machine.writesMemory ||
            !machine.registersWritten.empty() || operation.flagsInput || operation.flagsOutput ||
            operation.predicate || operation.memoryInput || operation.memoryOutput || !operation.outputs.empty() ||
            instruction.typedOperands.size() > 2 || machine.operands.size() != instruction.typedOperands.size())
            return fail("NOP metadata contains observable effects");
        const auto representedRead = [&](const std::string& name) {
            for (const auto& source : instruction.typedOperands) {
                if (source.kind == OperandKind::Register && source.registerName == name) return true;
                if (source.kind == OperandKind::Memory &&
                    (source.baseRegister == name || source.indexRegister == name || source.segmentRegister == name)) return true;
            }
            return false;
        };
        for (const auto* reads : {&instruction.registersRead, &machine.registersRead})
            for (const auto& name : *reads)
                if (name.empty() || !representedRead(name)) return fail("NOP contains an unmodeled register read");
        for (size_t i = 0; i < machine.operands.size(); ++i) {
            const auto& raw = instruction.typedOperands[i];
            const auto& lifted = machine.operands[i];
            const auto& normalized = lifted.decoded;
            if ((raw.kind != OperandKind::Register && raw.kind != OperandKind::Memory) || raw.access != OperandAccess::Read ||
                normalized.kind != raw.kind || normalized.access != raw.access || normalized.widthBits != raw.widthBits ||
                normalized.registerName != raw.registerName || normalized.baseRegister != raw.baseRegister ||
                normalized.indexRegister != raw.indexRegister || normalized.segmentRegister != raw.segmentRegister ||
                normalized.addressWidthBits != raw.addressWidthBits || normalized.scale != raw.scale ||
                normalized.displacement != raw.displacement || normalized.displacementValid != raw.displacementValid ||
                normalized.pcRelative != raw.pcRelative ||
                (raw.kind == OperandKind::Memory && !lifted.addressOnly))
                return fail("NOP address encoding lacks exact decoder ownership");
        }
        return true;
    }

    bool exactSlice(const RegisterSlice& slice) const {
        const auto canonical = DescribeRegisterSlice(slice.name, 0, options.target.architecture);
        return generalRegister(slice.storage, options.target.architecture) &&
            slice.storage == canonical.storage && slice.widthBits == canonical.widthBits &&
            slice.offsetBits == canonical.offsetBits && slice.zeroExtendsStorage == canonical.zeroExtendsStorage &&
            !slice.constantZero && !slice.discardWrites && slice.widthBits &&
            unsigned(slice.offsetBits) + slice.widthBits <= program.storageWidth;
    }

    bool preserveStorage(const RegisterSlice& destination, const DefinedBits& defined, Operand& out) {
        const auto known = defined.find(destination.storage);
        if (known == defined.end() || known->second != program.storageWidth)
            return fail("partial write requires fully defined preserved storage");
        DecompileIRValueId input = 0;
        for (const auto& binding : activeOperation->registers) {
            if (!binding.writes || binding.slice.storage != destination.storage ||
                binding.slice.offsetBits != destination.offsetBits || binding.slice.widthBits != destination.widthBits) continue;
            if (!binding.preservesUnwrittenBits || !binding.input || (input && input != binding.input))
                return fail("partial write lacks an exact preserved IR input");
            input = binding.input;
        }
        if (!input || input > ir.values.size()) return fail("partial write lacks a preserved value");
        const auto& value = ir.values[input - 1];
        if (value.id != input || !value.hasRegisterLocation || value.location.storage != destination.storage ||
            value.location.offsetBits || value.location.widthBits != program.storageWidth)
            return fail("partial write preserved value has mismatched storage");
        out.storage = destination.storage; out.value = input; out.widthBits = program.storageWidth; nameMerge(out);
        return true;
    }

    bool bindEntryParameters(size_t entry) {
        for (auto& parameter : program.parameters) {
            for (const auto phiId : ir.blocks[entry].entryPhis) {
                if (!phiId || phiId > ir.values.size()) return fail("invalid parameter entry value");
                const auto& phi = ir.values[phiId - 1];
                if (!phi.hasRegisterLocation || phi.location.storage != parameter.storage) continue;
                if (parameter.value || phi.id != phiId || phi.kind != DecompileIRValueKind::Phi ||
                    phi.memoryState || phi.flagState || phi.location.offsetBits ||
                    phi.widthBits != program.storageWidth || phi.location.widthBits != program.storageWidth ||
                    phi.phiInputs.size() != 1 || !phi.phiInputs.front().externalEntry ||
                    phi.phiInputs.front().blockIndex != entry)
                    return fail("parameter requires a unique external entry binding");
                const auto incoming = phi.phiInputs.front().value;
                if (!incoming || incoming > ir.values.size()) return fail("invalid parameter input value");
                const auto& value = ir.values[incoming - 1];
                if (value.id != incoming || value.kind != DecompileIRValueKind::Undefined || value.origin.valid ||
                    !value.hasRegisterLocation || value.memoryState || value.flagState ||
                    value.location.storage != parameter.storage || value.location.offsetBits ||
                    value.widthBits != program.storageWidth || value.location.widthBits != program.storageWidth ||
                    !value.inputs.empty() || !value.phiInputs.empty())
                    return fail("parameter input lacks exact architectural ownership");
                parameter.value = incoming;
            }
        }
        return true;
    }

    bool operand(const IntermediateOperand& source, unsigned width,
                 const DefinedBits& defined, Operand& out, bool count = false, bool conditionalDestination = false) {
        out.widthBits = static_cast<uint16_t>(width);
        if (source.decoded.kind == OperandKind::Immediate && !source.decoded.pcRelative) {
            if (!source.decoded.widthBits || source.decoded.widthBits > 64) return fail("immediate width is unresolved");
            uint64_t value = source.decoded.immediate;
            const unsigned encodedWidth = source.decoded.widthBits;
            if (source.decoded.immediateSigned && encodedWidth < 64 && (value & (uint64_t{1} << (encodedWidth - 1))))
                value |= ~maskFor(encodedWidth);
            if (options.dataRefFor) {
                const auto [found, inserted] = dataAnnotations.emplace(value, false);
                if (inserted) found->second = !options.dataRefFor(value).empty();
                if (found->second) return fail("annotated immediate requires the legacy presentation");
            }
            out.immediate = true; out.constant = value & maskFor(width); return true;
        }
        const auto& reg = source.reg;
        if (source.decoded.kind != OperandKind::Register ||
            (!OperandReads(source.decoded.access) && !(conditionalDestination && OperandWrites(source.decoded.access))) || !exactSlice(reg) ||
            (!count && reg.widthBits != width) || (count && reg.name != "cl")) return fail("unsupported register read or operand");
        const auto known = defined.find(reg.storage);
        if (known == defined.end() || known->second < reg.offsetBits + (count ? 8 : width)) return fail("register input lacks a complete scalar binding");
        out.storage = reg.storage;
        out.offsetBits = reg.offsetBits;
        out.value = registerValue(reg.storage, false);
        if (!out.value) return fail("register read lacks an exact IR value");
        nameMerge(out);
        if (count) out.widthBits = 8;
        registers.insert(reg.storage);
        return true;
    }

    bool multiplyInput(const IntermediateOperand& source, unsigned width,
                       const DefinedBits& defined, Operand& out) {
        if (!operand(source, width, defined, out)) return false;
        if (out.immediate) return true;
        if (out.value > ir.values.size() ||
            std::find(activeOperation->inputs.begin(), activeOperation->inputs.end(), out.value) == activeOperation->inputs.end() ||
            std::find(activeOperation->outputs.begin(), activeOperation->outputs.end(), out.value) != activeOperation->outputs.end())
            return fail("multiply read lacks an owned incoming value");
        const auto& value = ir.values[out.value - 1];
        if (value.id != out.value || !value.hasRegisterLocation || value.memoryState || value.flagState ||
            value.location.storage != out.storage || value.location.offsetBits || value.location.widthBits != program.storageWidth ||
            (value.kind == DecompileIRValueKind::Phi && value.phiInputs.size() != 1 && !mergeNames.count(value.id)))
            return fail("multiply input has mismatched or unresolved ownership");
        return true;
    }

    bool ownedSelectInput(Operand& operand, const IntermediateOperand& source,
                          const DecompileIROperation& operation) {
        if (operand.immediate) {
            for (const auto id : operation.inputs) {
                if (!id || id > ir.values.size()) return fail("invalid select comparison input");
                const auto& value = ir.values[id - 1];
                if (value.id == id && value.kind == DecompileIRValueKind::Constant && value.constantValid &&
                    value.constant == source.decoded.immediate && value.widthBits == source.decoded.widthBits) {
                    if (operand.value && operand.value != id) return fail("ambiguous select comparison constant");
                    operand.value = id;
                }
            }
        }
        const auto id = operand.value;
        if (!id || id > ir.values.size() ||
            std::find(operation.inputs.begin(), operation.inputs.end(), id) == operation.inputs.end() ||
            std::find(operation.outputs.begin(), operation.outputs.end(), id) != operation.outputs.end())
            return fail("select read lacks an owned incoming value");
        const auto& value = ir.values[id - 1];
        if (value.id != id || value.memoryState || value.flagState ||
            (!operand.immediate && (!value.hasRegisterLocation || value.location.storage != operand.storage ||
                value.location.offsetBits || value.location.widthBits != program.storageWidth ||
                (value.kind == DecompileIRValueKind::Phi && value.phiInputs.size() != 1 && !mergeNames.count(value.id)))))
            return fail("select input has mismatched or unresolved ownership");
        return true;
    }

    bool selectExpression(const Instruction& instruction, const DecompileIROperation* producer,
                          const Instruction* producerInstruction, const Expression& comparison,
                          bool comparisonAvailable, bool test, const DefinedBits& defined, Expression& expression) {
        const auto& operation = *activeOperation;
        const auto& machine = operation.machine;
        const auto condition = machine.x86SelectCondition;
        const auto required = X86SelectFlags(condition);
        constexpr uint64_t arithmeticFlags = SemanticFlagBit(SemanticFlag::Carry) | SemanticFlagBit(SemanticFlag::Parity) |
            SemanticFlagBit(SemanticFlag::AuxCarry) | SemanticFlagBit(SemanticFlag::Zero) |
            SemanticFlagBit(SemanticFlag::Sign) | SemanticFlagBit(SemanticFlag::Overflow);
        if (!comparisonAvailable || !producer || !producerInstruction || !required ||
            !IsX86RegisterConditionalMove(instruction, options.target.architecture) ||
            condition != X86ConditionalMoveCondition(instruction.mnemonic) || !machine.conditionDependent ||
            machine.flagsRead != required || instruction.flagsRead != required ||
            machine.flagsWritten || instruction.flagsWritten || operation.flagsOutput ||
            operation.memoryInput || operation.memoryOutput ||
            producer->blockIndex != operation.blockIndex || producer->instructionIndex >= operation.instructionIndex ||
            producer->machine.flagsWritten != arithmeticFlags || producerInstruction->flagsWritten != arithmeticFlags ||
            producer->machine.flagsRead || producerInstruction->flagsRead || producer->flagsInput ||
            (producerInstruction->mnemonic != (test ? "test" : "cmp")) ||
            (test && condition != X86SelectCondition::Equal && condition != X86SelectCondition::NotEqual))
            return fail("select requires exact local comparison and decoder flag effects");
        const auto flagRegister = [](const std::string& name) { return name == "rflags" || name == "eflags" || name == "flags"; };
        const auto readsRepresented = [&](const auto& reads, const auto& operands, bool allowFlags) {
            for (const auto& name : reads) {
                bool represented = allowFlags && flagRegister(name);
                for (const auto& operand : operands)
                    represented |= operand.decoded.kind == OperandKind::Register &&
                        OperandReads(operand.decoded.access) && operand.decoded.registerName == name;
                if (!represented) return false;
            }
            return true;
        };
        if (!readsRepresented(machine.registersRead, machine.operands, true) ||
            !readsRepresented(instruction.registersRead, machine.operands, true) ||
            !readsRepresented(producer->machine.registersRead, producer->machine.operands, false) ||
            !readsRepresented(producerInstruction->registersRead, producer->machine.operands, false))
            return fail("select has unmodeled register reads");
        for (const auto& name : machine.registersWritten)
            if (name != machine.operands[0].decoded.registerName) return fail("select has unmodeled register writes");
        for (const auto& name : instruction.registersWritten)
            if (name != machine.operands[0].decoded.registerName) return fail("select decoder has unmodeled writes");
        for (size_t i = 0; i < 2; ++i) {
            const auto& decoded = machine.operands[i].decoded;
            const auto& original = instruction.typedOperands[i];
            if (decoded.kind != original.kind || decoded.access != original.access ||
                decoded.widthBits != original.widthBits || decoded.registerName != original.registerName)
                return fail("select operands disagree with decoder ownership");
        }
        if (producer->machine.operands.size() != 2 || producerInstruction->typedOperands.size() != 2)
            return fail("select comparison operands are incomplete");
        for (size_t i = 0; i < 2; ++i) {
            const auto& decoded = producer->machine.operands[i].decoded;
            const auto& original = producerInstruction->typedOperands[i];
            if (decoded.kind != original.kind || decoded.access != original.access || decoded.widthBits != original.widthBits ||
                decoded.registerName != original.registerName || decoded.immediate != original.immediate ||
                decoded.immediateSigned != original.immediateSigned || decoded.pcRelative != original.pcRelative)
                return fail("select comparison disagrees with decoder operands");
        }
        for (const auto& name : producerInstruction->registersWritten)
            if (!flagRegister(name)) return fail("select comparison decoder has unmodeled writes");
        const auto flags = producer->flagsOutput;
        if (!flags || flags > ir.values.size() || operation.flagsInput != flags || operation.predicate != flags ||
            (producer->outputs.size() != 1 || producer->outputs.front() != flags))
            return fail("select predicate does not own the comparison flag value");
        const auto& flagValue = ir.values[flags - 1];
        if (flagValue.id != flags || !flagValue.flagState || flagValue.kind != DecompileIRValueKind::FlagVersion ||
            !flagValue.origin.valid || flagValue.origin.va != producer->machine.sourceVA ||
            flagValue.origin.granularity != SourceOriginGranularity::Instruction)
            return fail("select predicate flag provenance is invalid");
        DecompilePresentationPredicate predicate;
        predicate.left = comparison.left; predicate.right = comparison.right;
        predicate.widthBits = comparison.widthBits; predicate.test = test;
        predicate.flags = flags; predicate.origin = flagValue.origin;
        switch (condition) {
            case X86SelectCondition::Equal: predicate.relation = Relation::Equal; break;
            case X86SelectCondition::NotEqual: predicate.relation = Relation::NotEqual; break;
            case X86SelectCondition::Below: predicate.relation = Relation::Below; break;
            case X86SelectCondition::BelowEqual: predicate.relation = Relation::BelowEqual; break;
            case X86SelectCondition::Above: predicate.relation = Relation::Above; break;
            case X86SelectCondition::AboveEqual: predicate.relation = Relation::AboveEqual; break;
            case X86SelectCondition::Less: predicate.relation = Relation::Less; break;
            case X86SelectCondition::LessEqual: predicate.relation = Relation::LessEqual; break;
            case X86SelectCondition::Greater: predicate.relation = Relation::Greater; break;
            case X86SelectCondition::GreaterEqual: predicate.relation = Relation::GreaterEqual; break;
            default: return fail("unsupported select predicate");
        }
        if (!ownedSelectInput(predicate.left, producer->machine.operands[0], *producer) ||
            !ownedSelectInput(predicate.right, producer->machine.operands[1], *producer)) return false;
        for (const auto id : producer->inputs)
            if (id != predicate.left.value && id != predicate.right.value) return fail("comparison has unmodeled inputs");
        for (const auto id : flagValue.inputs)
            if (id != predicate.left.value && id != predicate.right.value) return fail("flag value has unmodeled inputs");
        for (const auto id : {predicate.left.value, predicate.right.value})
            if (std::find(flagValue.inputs.begin(), flagValue.inputs.end(), id) == flagValue.inputs.end())
                return fail("flag value lost its exact comparison input");
        if (!operand(machine.operands[1], machine.widthBits, defined, expression.left) ||
            !operand(machine.operands[0], machine.widthBits, defined, expression.right, false, true) ||
            !ownedSelectInput(expression.left, machine.operands[1], operation) ||
            !ownedSelectInput(expression.right, machine.operands[0], operation)) return false;
        for (const auto id : operation.inputs)
            if (id != flags && id != expression.left.value && id != expression.right.value)
                return fail("select has unmodeled value inputs");
        expression.predicate = std::move(predicate);
        return true;
    }

    bool addressRegister(const std::string& name, const DefinedBits& defined, Operand& out) {
        out.widthBits = program.storageWidth;
        if (name.empty()) { out.immediate = true; return true; } // absent term is known zero
        const auto slice = DescribeRegisterSlice(name, 0, options.target.architecture);
        const auto known = defined.find(slice.storage);
        if (!exactSlice(slice) || slice.offsetBits || slice.widthBits != program.storageWidth ||
            known == defined.end() || known->second != program.storageWidth)
            return fail("address input lacks complete native-width storage");
        DecompileIRValueId input = 0;
        for (const auto& binding : activeOperation->registers) {
            if (!binding.reads || binding.slice.storage != slice.storage) continue;
            if (!exactSlice(binding.slice) || binding.slice.offsetBits || binding.slice.widthBits != program.storageWidth ||
                !binding.input || (input && input != binding.input)) return fail("address read lacks an exact IR binding");
            input = binding.input;
        }
        if (!input || input > ir.values.size() ||
            std::find(activeOperation->inputs.begin(), activeOperation->inputs.end(), input) == activeOperation->inputs.end())
            return fail("address read lacks an owned input value");
        const auto& value = ir.values[input - 1];
        if (value.id != input || !value.hasRegisterLocation || value.memoryState || value.flagState ||
            value.location.storage != slice.storage || value.location.offsetBits || value.location.widthBits != program.storageWidth ||
            (value.kind == DecompileIRValueKind::Phi && value.phiInputs.size() != 1 && !mergeNames.count(value.id)))
            return fail("address input has mismatched or unresolved ownership");
        out.storage = slice.storage; out.value = input; nameMerge(out); registers.insert(slice.storage); return true;
    }

    bool address(const IntermediateOperand& source, const DefinedBits& defined, Expression& expression) {
        const auto& decoded = source.decoded;
        if (!source.addressOnly || decoded.kind != OperandKind::Memory || OperandWrites(decoded.access) || decoded.pcRelative ||
            decoded.addressWidthBits != program.storageWidth ||
            (decoded.baseRegister.empty() && decoded.indexRegister.empty()) ||
            (!decoded.segmentRegister.empty() && decoded.segmentRegister != "ds" && decoded.segmentRegister != "ss") ||
            (!decoded.displacementValid && decoded.displacement != 0) ||
            (decoded.indexRegister.empty() ? decoded.scale != 0 && decoded.scale != 1 :
                decoded.scale != 1 && decoded.scale != 2 && decoded.scale != 4 && decoded.scale != 8))
            return fail("unsupported or unresolved effective-address form");
        DecompilePresentationAddress result;
        result.addressWidthBits = decoded.addressWidthBits;
        result.scale = decoded.indexRegister.empty() ? 1 : static_cast<uint8_t>(decoded.scale);
        result.displacement = decoded.displacementValid ? static_cast<uint64_t>(decoded.displacement) & maskFor(result.addressWidthBits) : 0;
        if (!addressRegister(decoded.baseRegister, defined, result.base) ||
            !addressRegister(decoded.indexRegister, defined, result.index)) return false;
        expression.address = std::move(result); return true;
    }

    bool relation(const std::string& mnemonic, Relation& out) {
        static const std::unordered_map<std::string, Relation> relations = {
            {"je",Relation::Equal},{"jz",Relation::Equal},{"jne",Relation::NotEqual},{"jnz",Relation::NotEqual},
            {"jb",Relation::Below},{"jc",Relation::Below},{"jnae",Relation::Below},
            {"jbe",Relation::BelowEqual},{"jna",Relation::BelowEqual},{"ja",Relation::Above},{"jnbe",Relation::Above},
            {"jae",Relation::AboveEqual},{"jnb",Relation::AboveEqual},{"jnc",Relation::AboveEqual},
            {"jl",Relation::Less},{"jnge",Relation::Less},{"jle",Relation::LessEqual},{"jng",Relation::LessEqual},
            {"jg",Relation::Greater},{"jnle",Relation::Greater},{"jge",Relation::GreaterEqual},{"jnl",Relation::GreaterEqual}};
        const auto found = relations.find(mnemonic);
        if (found == relations.end()) return fail("unsupported branch predicate");
        out = found->second; return true;
    }

    bool prepareNaturalLoop(const std::vector<std::set<size_t>>& predecessors) {
        const auto count=graph.blocks.size(),entry=blockAt.at(graph.funcStart);
        std::bitset<128> all,reachable;
        for(size_t i=0;i<count;++i)all.set(i);
        std::vector<size_t> work{entry};
        while(!work.empty()) {
            if(stopped())return fail("decompilation cancelled");
            const auto node=work.back();work.pop_back();
            if(reachable.test(node))continue;
            reachable.set(node);
            for(auto next:graph.blocks[node].succ)work.push_back(next);
        }
        if(reachable!=all)return fail("Loop graph has unreachable ownership");
        std::vector<std::bitset<128>> dominators(count,all);
        dominators[entry].reset();dominators[entry].set(entry);
        bool changed=true;
        for(size_t round=0;changed&&round<count;++round) {
            changed=false;
            for(size_t node=0;node<count;++node)if(node!=entry) {
                if(stopped())return fail("decompilation cancelled");
                auto incoming=all;
                for(auto predecessor:predecessors[node])incoming&=dominators[predecessor];
                incoming.set(node);
                if(incoming!=dominators[node]){dominators[node]=incoming;changed=true;}
            }
        }
        if(changed)return fail("Loop dominance proof exceeded its graph bound");
        std::vector<std::pair<size_t,size_t>> backedges;
        for(size_t from=0;from<count;++from)for(auto to:graph.blocks[from].succ)
            if(dominators[from].test(to))backedges.emplace_back(from,to);
        if(backedges.size()!=1)return fail("Typed loop requires one natural backedge");
        DecompilePresentationLoop loop;
        loop.latch=backedges[0].first;loop.header=backedges[0].second;
        if(loop.header==entry || predecessors[loop.header].size()!=2)
            return fail("Typed loop requires an explicit unique preheader");
        for(auto incoming:predecessors[loop.header])if(incoming!=loop.latch)loop.preheader=incoming;
        if(graph.blocks[loop.preheader].succ!=std::vector<size_t>{loop.header})
            return fail("Loop preheader does not exclusively enter its header");
        std::bitset<128> body;body.set(loop.header);body.set(loop.latch);
        work={loop.latch};
        while(!work.empty()) {
            const auto node=work.back();work.pop_back();
            if(node==loop.header)continue;
            for(auto predecessor:predecessors[node])if(!body.test(predecessor)) {
                body.set(predecessor);work.push_back(predecessor);
            }
        }
        if(body.test(loop.preheader))return fail("Loop preheader belongs to its cyclic body");
        std::vector<std::pair<size_t,size_t>> exits;
        for(size_t node=0;node<count;++node) {
            if(stopped())return fail("decompilation cancelled");
            if(body.test(node)) {
                if(!dominators[node].test(loop.header))return fail("Loop body has a side entrance");
                loop.blocks.push_back(node);
                if(node!=loop.header && predecessors[node].size()!=1)
                    return fail("Loop body contains an unsupported join");
            } else if(node!=entry && predecessors[node].size()!=1)
                return fail("Loop prefix or continuation has ambiguous incoming ownership");
            for(auto next:graph.blocks[node].succ) {
                if(body.test(node)&&!body.test(next))exits.emplace_back(node,next);
                if(!body.test(node)&&body.test(next)&&(node!=loop.preheader||next!=loop.header))
                    return fail("Loop body has an additional entry edge");
            }
        }
        if(exits.size()!=1)return fail("Typed loop requires one exact exit edge");
        loop.condition=exits.front().first;loop.exit=exits.front().second;
        if(loop.condition==loop.header && loop.header!=loop.latch)loop.postTest=false;
        else if(loop.condition==loop.latch)loop.postTest=true;
        else return fail("Loop exit is neither its header nor latch test");
        for(size_t node=0;node<count;++node) {
            const auto& block=graph.blocks[node];
            if(node==loop.condition) {
                if(block.succ.size()!=2 || block.insns.back().flow.kind!=FlowKind::ConditionalBranch)
                    return fail("Loop test lacks an exact conditional transfer");
            } else if(block.succ.size()>1 || (body.test(node)&&block.succ.size()!=1))
                return fail("Nested decisions or additional exits require a separate loop proof");
        }
        if(!loop.postTest) {
            if(graph.blocks[loop.latch].succ!=std::vector<size_t>{loop.header} ||
                graph.blocks[loop.latch].insns.back().flow.kind!=FlowKind::UnconditionalBranch)
                return fail("Pre-tested loop lacks its exact unconditional latch");
            for(const auto& op:ir.blocks[loop.header].operations)
                if(op.machine.opcode!=IntermediateOpcode::Compare && op.machine.opcode!=IntermediateOpcode::Test &&
                    op.machine.opcode!=IntermediateOpcode::Branch && op.machine.opcode!=IntermediateOpcode::NoOperation)
                    return fail("Pre-tested loop header contains unsupported repeated effects");
        }
        // One natural backedge is insufficient proof if an irreducible cycle
        // exists elsewhere. Removing this edge must make the entire graph a DAG.
        std::vector<size_t> indegree(count),order;
        for(size_t node=0;node<count;++node)for(auto next:graph.blocks[node].succ)
            if(node!=loop.latch||next!=loop.header)++indegree[next];
        for(size_t node=0;node<count;++node)if(!indegree[node])order.push_back(node);
        for(size_t cursor=0;cursor<order.size();++cursor)for(auto next:graph.blocks[order[cursor]].succ)
            if(order[cursor]!=loop.latch||next!=loop.header)if(!--indegree[next])order.push_back(next);
        if(order.size()!=count)return fail("Loop contains an additional or irreducible cycle");
        program.loop=std::move(loop);return true;
    }

    bool prepareHighGraph(const std::vector<std::set<size_t>>& predecessors,
                          const std::vector<size_t>& decisions) {
        if(decisions.size()!=2)return fail("High requires exactly two short-circuit decisions");
        const size_t count=graph.blocks.size(),none=(std::numeric_limits<size_t>::max)();
        DecompilePresentationShortCircuit proof;size_t matches=0;
        for(size_t order=0;order<2;++order) {
            const auto first=decisions[order],second=decisions[1-order];
            const auto& edges=graph.blocks[first].succ;
            if(std::find(edges.begin(),edges.end(),second)==edges.end() ||
                predecessors[second]!=std::set<size_t>{first})continue;
            const size_t shared=edges[edges[0]==second?1:0];
            const auto& next=graph.blocks[second].succ;
            if(std::find(next.begin(),next.end(),shared)==next.end())continue;
            proof.first=first;proof.second=second;proof.shared=shared;
            proof.alternate=next[next[0]==shared?1:0];++matches;
        }
        if(matches!=1)return fail("High decisions do not own one short-circuit edge");
        // A pure second leaf may be skipped. No scalar, memory or hidden effect
        // can be hoisted into an eager compound condition.
        size_t comparisons=0;
        for(const auto& op:ir.blocks[proof.second].operations) {
            const auto code=op.machine.opcode;
            if(code==IntermediateOpcode::Compare || code==IntermediateOpcode::Test)++comparisons;
            else if(code!=IntermediateOpcode::NoOperation && code!=IntermediateOpcode::Branch)
                return fail("High second decision contains a non-predicate effect");
        }
        if(comparisons!=1)return fail("High second leaf lacks one exact comparison");
        std::bitset<128> sharedPath;
        for(size_t node=proof.shared;;) {
            if(stopped())return fail("decompilation cancelled");
            if(sharedPath.test(node))return fail("High arm is cyclic");
            sharedPath.set(node);const auto& edges=graph.blocks[node].succ;
            if(edges.empty())break;
            if(edges.size()!=1)return fail("High arm contains an additional decision");
            node=edges[0];
        }
        proof.join=none;
        for(size_t node=proof.alternate;;) {
            if(stopped())return fail("decompilation cancelled");
            if(sharedPath.test(node)){proof.join=node;break;}
            const auto& edges=graph.blocks[node].succ;
            if(edges.size()!=1)break;
            node=edges[0];
        }
        if(proof.join==none || proof.join==proof.shared || proof.join==proof.alternate)
            return fail("High scalar arms lack a distinct common continuation");
        std::bitset<128> seen;seen.set(proof.first);seen.set(proof.second);
        // The acyclic owner check above bounds every walk. Requiring exact
        // incoming sets closes side entrances and unrelated continuation paths.
        const auto walk=[&](size_t start,size_t stop,std::set<size_t> incoming,size_t& last) {
            size_t node=start;last=none;
            while(node!=stop) {
                if(stopped())return fail("decompilation cancelled");
                if(node>=count || seen.test(node) || predecessors[node]!=incoming)
                    return fail("High region has overlapping or foreign incoming edges");
                seen.set(node);last=node;const auto& edges=graph.blocks[node].succ;
                if(edges.empty())return (stop==none && graph.blocks[node].isReturn) ||
                    fail("High corridor exits before its owned continuation");
                if(edges.size()!=1)return fail("High region corridor is not linear");
                incoming={node};node=edges[0];
            }
            return true;
        };
        const size_t entry=blockAt.at(graph.funcStart);size_t prefix=none;
        if(!walk(entry,proof.first,{},prefix))return false;
        const std::set<size_t> firstIncoming=prefix==none?std::set<size_t>{}:std::set<size_t>{prefix};
        if(predecessors[proof.first]!=firstIncoming)return fail("High first decision has a foreign entry");
        if(!walk(proof.shared,proof.join,{proof.first,proof.second},proof.armPredecessors[0]) ||
           !walk(proof.alternate,proof.join,{proof.second},proof.armPredecessors[1]))return false;
        size_t terminal=none;
        if(!walk(proof.join,none,{proof.armPredecessors[0],proof.armPredecessors[1]},terminal) ||
            seen.count()!=count)return fail("High region does not own the complete function");
        program.shortCircuit=proof;return true;
    }

    bool prepareMidGraph() {
        const size_t count=graph.blocks.size();
        if (count>128) return fail("Mid control budget exceeds 128 blocks");
        std::vector<std::set<size_t>> predecessors(count);
        std::vector<size_t> decisions,order,indegree(count);
        std::set<uint64_t> instructionOrigins;
        size_t instructionCount=0;
        regionAt.resize(count);
        for(size_t i=0;i<count;++i) {
            if(stopped())return fail("decompilation cancelled");
            const auto& block=graph.blocks[i];
            if(block.insns.empty() || block.insns.front().address!=block.start)
                return fail("Mid block lacks its exact source entry");
            for(const auto& instruction:block.insns) {
                if(++instructionCount>8192)return fail("Mid instruction budget exceeds 8192 operations");
                if(!instructionOrigins.insert(instruction.address).second)
                    return fail("Mid instruction origins overlap across the owned graph");
            }
            const std::set<size_t> successors(block.succ.begin(),block.succ.end());
            if(successors.size()!=block.succ.size() || successors.size()>2 ||
                ir.blocks[i].successors.size()!=successors.size() ||
                successors!=std::set<size_t>(ir.blocks[i].successors.begin(),ir.blocks[i].successors.end()))
                return fail("Mid successor ownership is ambiguous");
            for(const auto next:successors) {
                if(next>=count)return fail("Mid successor leaves function ownership");
                predecessors[next].insert(i);
            }
            if(successors.empty()&&!block.isReturn)return fail("Mid terminal is not an owned return");
            if(successors.size()==2) {
                if(decisions.size()==8)return fail("Mid control budget exceeds eight decisions");
                if(block.insns.empty()||block.insns.back().flow.kind!=FlowKind::ConditionalBranch)
                    return fail("Mid decision lacks an exact conditional terminator");
                decisions.push_back(i);
            }
        }
        for(size_t i=0;i<count;++i) {
            const auto& incoming=ir.blocks[i].predecessors;
            if(incoming.size()!=predecessors[i].size() ||
                std::set<size_t>(incoming.begin(),incoming.end())!=predecessors[i])
                return fail("Mid predecessor ownership disagrees with the CFG");
            indegree[i]=predecessors[i].size();
            if(!indegree[i])order.push_back(i);
        }
        for(size_t cursor=0;cursor<order.size();++cursor) {
            if(stopped())return fail("decompilation cancelled");
            for(const auto next:graph.blocks[order[cursor]].succ)if(!--indegree[next])order.push_back(next);
        }
        if(order.size()!=count)return high?fail("High short-circuit regions must be acyclic"):prepareNaturalLoop(predecessors);
        if(high)return prepareHighGraph(predecessors,decisions);
        // In a DAG, the first common post-dominator in topological order is
        // the nearest owned join. Distinct terminal returns have no false join.
        std::vector<std::bitset<128>> postdominators(count);
        for(auto it=order.rbegin();it!=order.rend();++it) {
            const auto node=*it;const auto& successors=graph.blocks[node].succ;
            if(!successors.empty()) {
                postdominators[node]=postdominators[successors.front()];
                for(size_t i=1;i<successors.size();++i)postdominators[node]&=postdominators[successors[i]];
            }
            postdominators[node].set(node);
        }
        for(const auto branch:decisions) {
            if(stopped())return fail("decompilation cancelled");
            const auto& successors=graph.blocks[branch].succ;
            const auto common=postdominators[successors[0]]&postdominators[successors[1]];
            const auto found=std::find_if(order.begin(),order.end(),[&](size_t node){return common.test(node);});
            if(found==order.end())return fail("Mid arms do not share a closed continuation");
            Region region;region.branch=branch;region.join=*found;
            for(size_t arm=0;arm<2;++arm) {
                auto& nodes=region.arms[arm];std::vector<size_t> work{successors[arm]};
                std::set<size_t> exits;
                if(successors[arm]==region.join)exits.insert(branch);
                while(!work.empty()) {
                    if(stopped())return fail("decompilation cancelled");
                    const auto node=work.back();work.pop_back();
                    if(node==region.join||nodes.test(node))continue;
                    nodes.set(node);
                    for(const auto next:graph.blocks[node].succ) {
                        if(next==region.join)exits.insert(node);else work.push_back(next);
                    }
                }
                if(exits.size()!=1)return fail("Mid region arm requires one exact outgoing edge");
                region.predecessors[arm]=*exits.begin();
                for(size_t node=0;node<count;++node)if(nodes.test(node)) {
                    for(const auto incoming:predecessors[node])
                        if(!nodes.test(incoming) && !(node==successors[arm]&&incoming==branch))
                            return fail("Mid region arm has a side entrance");
                }
            }
            if((region.arms[0]&region.arms[1]).any() || region.predecessors[0]==region.predecessors[1] ||
                predecessors[region.join]!=std::set<size_t>{region.predecessors[0],region.predecessors[1]})
                return fail("Mid region join has overlapping or foreign incoming edges");
            regionAt[branch]=regions.size();regions.push_back(std::move(region));
        }
        for(auto& inner:regions) {
            auto body=inner.arms[0]|inner.arms[1];body.set(inner.branch);
            for(const auto& outer:regions) {
                if(inner.branch==outer.branch)continue;
                auto outerBody=outer.arms[0]|outer.arms[1];outerBody.set(outer.branch);
                if(outer.arms[0].test(inner.branch)||outer.arms[1].test(inner.branch)) {
                    const auto& arm=outer.arms[outer.arms[1].test(inner.branch)?1:0];
                    if((body&~arm).any()||!arm.test(inner.join))return fail("Mid nested region crosses its owner's boundary");
                    ++inner.depth;
                } else if((body&outerBody).any() && !body.test(outer.branch))
                    return fail("Mid regions overlap without exact nesting");
            }
            if(inner.depth>4)return fail("Mid control nesting exceeds four decisions");
            program.regions.push_back({inner.branch,inner.join,inner.predecessors,static_cast<uint8_t>(inner.depth)});
        }
        return true;
    }

    bool midControl(const Instruction& instruction, const DecompileIROperation& operation) {
        const auto& machine=operation.machine;
        const bool conditional=machine.flow.kind==FlowKind::ConditionalBranch;
        const std::string ip=program.storageWidth==64?"rip":"eip";
        const auto ipSlice=DescribeRegisterSlice(ip,0,options.target.architecture);
        if (instruction.flow.kind!=machine.flow.kind || !instruction.flow.directTargetValid ||
            instruction.flow.directTarget!=machine.flow.directTarget || instruction.flagsWritten || machine.flagsWritten ||
            operation.flagsOutput || operation.predicate || operation.memoryInput || operation.memoryOutput ||
            machine.readsMemory || machine.writesMemory || instruction.isCall || instruction.isRet ||
            instruction.typedOperands.size()!=1 || machine.operands.size()!=1 ||
            (!conditional && (instruction.flagsRead || machine.flagsRead || operation.flagsInput)))
            return fail("Mid control transfer has unmodeled effects");
        const auto& raw=instruction.typedOperands.front();const auto& decoded=machine.operands.front().decoded;
        if (raw.kind!=OperandKind::Immediate || raw.kind!=decoded.kind || raw.access!=decoded.access ||
            raw.widthBits!=decoded.widthBits || raw.immediate!=decoded.immediate ||
            raw.immediateSigned!=decoded.immediateSigned || raw.pcRelative!=decoded.pcRelative)
            return fail("Mid control operand disagrees with decoder ownership");
        const auto isIp=[&](const DecompileIRValue& value) {
            return value.hasRegisterLocation && value.location.storage==ip && !value.location.offsetBits &&
                value.location.widthBits==ipSlice.widthBits && !value.memoryState && !value.flagState;
        };
        for(const auto* writes:{&instruction.registersWritten,&machine.registersWritten})
            for(const auto& name:*writes)if(name!=ip)return fail("Mid branch contains an unmodeled register write");
        for(const auto* reads:{&instruction.registersRead,&machine.registersRead})
            for(const auto& name:*reads)if(name!=ip && !(conditional && (name=="flags"||name=="eflags"||name=="rflags")))
                return fail("Mid branch contains an unmodeled register read");
        // RIP/EIP's decoder-owned control effect may have unknown scalar width.
        // Keep that uncertainty: only the exact CFG target is used, never IP data.
        for(const auto id:operation.outputs) {
            if(!id||id>ir.values.size())return fail("Mid control output is outside the owned IR");
            const auto& value=ir.values[id-1];
            if(value.id!=id||!isIp(value)||value.kind!=DecompileIRValueKind::InstructionResult||
                !value.origin.valid||value.origin.va!=instruction.address)
                return fail("Mid branch output is not its exact instruction pointer effect");
        }
        for(const auto id:operation.inputs) {
            if(!id||id>ir.values.size()||ir.values[id-1].id!=id)return fail("Mid control input is outside the owned IR");
            const auto& value=ir.values[id-1];
            if(id==operation.flagsInput||isIp(value))continue;
            if(value.kind!=DecompileIRValueKind::Constant || !value.constantValid ||
                value.constant!=raw.immediate || value.widthBits!=raw.widthBits)
                return fail("Mid control transfer contains an unmodeled value input");
        }
        return true;
    }

    bool midPredicate(const Instruction& instruction, const DecompileIROperation& operation,
                      const Instruction* source, const DecompileIROperation* producer,
                      Expression& comparison, Relation relation, bool test) {
        const auto flag = [](SemanticFlag value){ return SemanticFlagBit(value); };
        uint64_t required = flag(SemanticFlag::Zero);
        switch (relation) {
            case Relation::Below: case Relation::AboveEqual: required = flag(SemanticFlag::Carry); break;
            case Relation::BelowEqual: case Relation::Above: required |= flag(SemanticFlag::Carry); break;
            case Relation::Less: case Relation::GreaterEqual: required = flag(SemanticFlag::Sign)|flag(SemanticFlag::Overflow); break;
            case Relation::LessEqual: case Relation::Greater: required |= flag(SemanticFlag::Sign)|flag(SemanticFlag::Overflow); break;
            default: break;
        }
        const uint64_t arithmetic = flag(SemanticFlag::Carry)|flag(SemanticFlag::Parity)|flag(SemanticFlag::AuxCarry)|
            flag(SemanticFlag::Zero)|flag(SemanticFlag::Sign)|flag(SemanticFlag::Overflow);
        if (!source || !producer || producer->blockIndex != operation.blockIndex ||
            producer->instructionIndex >= operation.instructionIndex || source->mnemonic != (test?"test":"cmp") ||
            source->flagsWritten != arithmetic || producer->machine.flagsWritten != arithmetic || source->flagsRead ||
            producer->machine.flagsRead || producer->flagsInput || producer->machine.operands.size() != 2 ||
            source->typedOperands.size() != 2 || instruction.flagsRead != required || operation.machine.flagsRead != required ||
            instruction.flagsWritten || operation.machine.flagsWritten || operation.flagsOutput ||
            !operation.flagsInput || operation.flagsInput != producer->flagsOutput ||
            operation.memoryInput || operation.memoryOutput ||
            instruction.flow.kind != FlowKind::ConditionalBranch || !instruction.flow.directTargetValid ||
            instruction.flow.directTarget != operation.machine.flow.directTarget)
            return fail("Mid branch requires exact local comparison flags and decoder effects");
        const auto flagsId = operation.flagsInput;
        if (flagsId > ir.values.size()) return fail("Mid branch flags are outside the owned IR");
        const auto& flags = ir.values[flagsId-1];
        if (flags.id != flagsId || flags.kind != DecompileIRValueKind::FlagVersion || !flags.flagState || flags.memoryState ||
            !flags.origin.valid || flags.origin.va != producer->machine.sourceVA ||
            flags.origin.granularity != SourceOriginGranularity::Instruction ||
            std::find(operation.inputs.begin(),operation.inputs.end(),flagsId) == operation.inputs.end() ||
            std::find(producer->outputs.begin(),producer->outputs.end(),flagsId) == producer->outputs.end())
            return fail("Mid branch flags lost their exact producer identity");
        for (size_t i=0;i<2;++i) {
            const auto& raw=source->typedOperands[i]; const auto& decoded=producer->machine.operands[i].decoded;
            if (raw.kind!=decoded.kind || raw.access!=decoded.access || raw.widthBits!=decoded.widthBits ||
                raw.registerName!=decoded.registerName || raw.immediate!=decoded.immediate ||
                raw.immediateSigned!=decoded.immediateSigned || raw.pcRelative!=decoded.pcRelative)
                return fail("Mid comparison disagrees with decoder operands");
        }
        for (const auto* reads : {&source->registersRead,&producer->machine.registersRead})
            for (const auto& read : *reads) {
                bool represented = false;
                for (const auto& operand : producer->machine.operands)
                    represented |= operand.decoded.kind == OperandKind::Register && OperandReads(operand.decoded.access) && operand.decoded.registerName == read;
                if (!represented) return fail("Mid comparison contains an unmodeled read");
            }
        for (const auto* writes : {&source->registersWritten,&producer->machine.registersWritten})
            for (const auto& write : *writes) if (write != "flags" && write != "eflags" && write != "rflags")
                return fail("Mid comparison contains an unmodeled write");
        if (!ownedSelectInput(comparison.left,producer->machine.operands[0],*producer) ||
            !ownedSelectInput(comparison.right,producer->machine.operands[1],*producer)) return false;
        const std::set<DecompileIRValueId> inputs{comparison.left.value,comparison.right.value};
        if (std::set<DecompileIRValueId>(producer->inputs.begin(),producer->inputs.end())!=inputs ||
            std::set<DecompileIRValueId>(flags.inputs.begin(),flags.inputs.end())!=inputs ||
            producer->outputs!=std::vector<DecompileIRValueId>{flagsId})
            return fail("Mid flags do not own exactly the comparison inputs");
        return true;
    }

    bool lowerMidJoin(size_t join, const MidExit& yes, const MidExit& no, Statement& branch,
                      DefinedBits& bits, ReachingValues& values) {
        if (!yes.reached || !no.reached || yes.predecessor == no.predecessor)
            return fail("Mid arm did not reach its owned join edge");
        const std::set<size_t> expected{yes.predecessor,no.predecessor};
        const auto& block = ir.blocks[join];
        if (std::set<size_t>(block.predecessors.begin(),block.predecessors.end()) != expected)
            return fail("Mid join has foreign predecessors");
        bits.clear(); values.clear();
        for (const auto& [storage,width] : yes.bits) {
            const auto other = no.bits.find(storage);
            if (other != no.bits.end()) bits.emplace(storage,(std::min)(width,other->second));
        }
        std::set<std::string> merged;
        for (const auto id : block.entryPhis) {
            if (!id || id > ir.values.size()) return fail("Mid join Phi is outside the owned IR");
            const auto& phi = ir.values[id-1];
            if (phi.id != id || phi.kind != DecompileIRValueKind::Phi || phi.origin.valid || phi.phiInputs.size() != 2 ||
                phi.phiInputs[0].externalEntry || phi.phiInputs[1].externalEntry ||
                std::set<size_t>{phi.phiInputs[0].blockIndex,phi.phiInputs[1].blockIndex} != expected)
                return fail("Mid join requires exact two-edge Phi ownership");
            std::set<DecompileIRValueId> incoming;
            for (const auto& edge : phi.phiInputs) {
                if (!edge.value || edge.value > ir.values.size() || ir.values[edge.value-1].id != edge.value)
                    return fail("Mid join has an invalid incoming value");
                incoming.insert(edge.value);
            }
            if (std::set<DecompileIRValueId>(phi.inputs.begin(),phi.inputs.end()) != incoming)
                return fail("Mid Phi input set disagrees with its predecessor bindings");
            if (!phi.hasRegisterLocation) {
                // Memory/flags cannot be consumed by admitted body operations
                // across this join. RET keeps its pre-existing ABI abstraction.
                if (phi.memoryState == phi.flagState) return fail("Mid join has an unknown state Phi");
                continue;
            }
            const auto& storage = phi.location.storage;
            if (storage == (program.storageWidth == 64 ? "rip" : "eip")) {
                bool controlOnly = true;
                for (const auto& node : ir.blocks) for (const auto& operation : node.operations)
                    if (std::find(operation.inputs.begin(),operation.inputs.end(),id) != operation.inputs.end() &&
                        operation.machine.opcode != IntermediateOpcode::Branch && operation.machine.opcode != IntermediateOpcode::Return)
                        controlOnly = false;
                if (controlOnly && !phi.memoryState && !phi.flagState && !phi.location.offsetBits &&
                    phi.location.widthBits == DescribeRegisterSlice(storage,0,options.target.architecture).widthBits)
                    continue; // Exact CFG control, never an invented scalar IP value.
            }
            if (storage == "rsp" || storage == "esp" || storage == "ss") {
                bool returnOnly = true;
                for (const auto& node : ir.blocks) for (const auto& operation : node.operations)
                    if (std::find(operation.inputs.begin(),operation.inputs.end(),id) != operation.inputs.end() &&
                        operation.machine.opcode != IntermediateOpcode::Return) returnOnly = false;
                // The typed function return already abstracts RET's stack pop;
                // this does not bind or expose unknown entry stack bytes/bits.
                const auto expectedWidth=DescribeRegisterSlice(storage,0,options.target.architecture).widthBits;
                if (returnOnly && !phi.memoryState && !phi.flagState && !phi.location.offsetBits &&
                    phi.widthBits==expectedWidth && phi.location.widthBits==expectedWidth) continue;
            }
            const auto known = bits.find(storage);
            if (phi.memoryState || phi.flagState || phi.location.offsetBits || phi.widthBits != program.storageWidth ||
                phi.location.widthBits != program.storageWidth || !generalRegister(storage,options.target.architecture) ||
                known == bits.end() || !known->second || !merged.insert(storage).second)
                return fail("Mid merge has unknown bits or contradictory register ownership");
            DecompilePresentationMerge merge; merge.block=join;merge.value=id;merge.storage=storage;
            merge.knownBits=static_cast<uint16_t>(known->second);merge.name="merge_"+std::to_string(id);
            const auto collision = [&](const std::string& name) {
                return name==program.name || registers.count(name) ||
                    std::any_of(program.parameters.begin(),program.parameters.end(),[&](const auto& p){return p.name==name;}); };
            while (collision(merge.name)) merge.name += "_";
            for (size_t arm=0;arm<2;++arm) {
                const auto& exit=arm?no:yes;
                const auto edge=std::find_if(phi.phiInputs.begin(),phi.phiInputs.end(),[&](const auto& input){return input.blockIndex==exit.predecessor;});
                const auto reaching=exit.values.find(storage);
                if (edge==phi.phiInputs.end() || reaching==exit.values.end() ||
                    !entryIdentity(edge->value) || entryIdentity(edge->value)!=entryIdentity(reaching->second))
                    return fail("Mid Phi edge does not own the exact outgoing value");
                const auto& incomingValue=ir.values[edge->value-1];
                if (!incomingValue.hasRegisterLocation || incomingValue.location.storage!=storage ||
                    incomingValue.location.offsetBits || incomingValue.location.widthBits!=program.storageWidth ||
                    incomingValue.memoryState || incomingValue.flagState)
                    return fail("Mid Phi edge value has mismatched architectural storage");
                Operand input{storage,0,merge.knownBits,false,edge->value};nameMerge(input);
                merge.inputs[arm]={exit.predecessor,input};
                Statement copy;copy.destination=merge.name;copy.destinationValue=id;
                copy.expression.opcode=IntermediateOpcode::Copy;copy.expression.widthBits=merge.knownBits;copy.expression.left=input;
                if (incomingValue.origin.valid) copy.origins.push_back(incomingValue.origin);
                const auto& predecessor=graph.blocks[exit.predecessor];
                if (!predecessor.insns.empty()) copy.origins.push_back({predecessor.insns.back().address,true,SourceOriginGranularity::Instruction});
                // The edge copy is synthetic, not an instruction at the join.
                (arm?branch.whenFalse:branch.whenTrue).push_back(std::move(copy));
            }
            values[storage]=id;mergeNames[id]=merge.name;program.merges.push_back(std::move(merge));
        }
        return true;
    }

    bool prepareLoopEntries(const MidExit& incoming, DefinedBits& bits, ReachingValues& values) {
        const auto& loop=*program.loop;
        if(!incoming.reached || incoming.predecessor!=loop.preheader)
            return fail("Loop entry did not reach its proved preheader edge");
        bits=incoming.bits;values=incoming.values;
        std::set<DecompileIRValueId> unique;
        std::set<std::string> locations,names=registers;
        names.insert(program.name);
        for(const auto& parameter:program.parameters)names.insert(parameter.name);
        const auto fresh=[&](std::string name){while(names.count(name))name+="_";names.insert(name);return name;};
        for(auto id:ir.blocks[loop.header].entryPhis) {
            if(!id||id>ir.values.size()||!unique.insert(id).second)return fail("Loop Phi identity is missing or duplicated");
            const auto& phi=ir.values[id-1];
            if(phi.id!=id || phi.kind!=DecompileIRValueKind::Phi || phi.origin.valid || phi.constantValid ||
                phi.phiInputs.size()!=2 || phi.phiInputs[0].externalEntry || phi.phiInputs[1].externalEntry ||
                std::set<size_t>{phi.phiInputs[0].blockIndex,phi.phiInputs[1].blockIndex}!=
                    std::set<size_t>{loop.preheader,loop.latch})return fail("Loop Phi lacks exact entry and backedge ownership");
            std::set<DecompileIRValueId> ids;
            for(const auto& edge:phi.phiInputs) {
                if(!edge.value || edge.value>ir.values.size() || ir.values[edge.value-1].id!=edge.value)
                    return fail("Loop Phi incoming value is outside the owned IR");
                ids.insert(edge.value);
            }
            if(phi.inputs.size()!=ids.size() || std::set<DecompileIRValueId>(phi.inputs.begin(),phi.inputs.end())!=ids)
                return fail("Loop Phi inputs disagree with their exact edge bindings");
            if(!phi.hasRegisterLocation) {
                if(phi.memoryState==phi.flagState)return fail("Loop has an unknown state Phi");
                continue; // Admitted operations cannot consume these across the header.
            }
            const auto& storage=phi.location.storage;
            const bool ip=storage==(program.storageWidth==64?"rip":"eip");
            const bool stack=storage=="rsp"||storage=="esp"||storage=="ss";
            if(ip||stack) {
                bool abstractOnly=true;
                for(const auto& block:ir.blocks)for(const auto& op:block.operations)
                    if(std::find(op.inputs.begin(),op.inputs.end(),id)!=op.inputs.end() &&
                        op.machine.opcode!=IntermediateOpcode::Return && !(ip&&op.machine.opcode==IntermediateOpcode::Branch))
                        abstractOnly=false;
                const auto width=DescribeRegisterSlice(storage,0,options.target.architecture).widthBits;
                if(abstractOnly&&!phi.memoryState&&!phi.flagState&&!phi.location.offsetBits&&
                    phi.widthBits==width&&phi.location.widthBits==width)continue;
            }
            const auto known=bits.find(storage),reaching=values.find(storage);
            if(phi.memoryState||phi.flagState||phi.location.offsetBits||phi.widthBits!=program.storageWidth||
                phi.location.widthBits!=program.storageWidth||!generalRegister(storage,options.target.architecture)||
                !locations.insert(storage).second||known==bits.end()||!known->second||reaching==values.end())
                return fail("Loop-carried storage lacks exact known entry bits");
            const auto edge=std::find_if(phi.phiInputs.begin(),phi.phiInputs.end(),[&](const auto& e){return e.blockIndex==loop.preheader;});
            if(!entryIdentity(edge->value)||entryIdentity(edge->value)!=entryIdentity(reaching->second))
                return fail("Loop Phi entry is not the preheader's actual outgoing value");
            DecompilePresentationMerge merge;
            merge.block=loop.header;merge.value=id;merge.storage=storage;merge.knownBits=static_cast<uint16_t>(known->second);
            merge.name=fresh("loop_"+std::to_string(id));merge.temporary=fresh("loop_next_"+std::to_string(id));
            merge.temporaryId=static_cast<uint32_t>(program.merges.size()+1);
            values[storage]=id;mergeNames[id]=merge.name;program.merges.push_back(std::move(merge));
        }
        return true;
    }

    bool loopEdgeCopies(const MidExit& edge, bool initial, std::vector<Statement>& output) {
        const auto& loop=*program.loop;const auto predecessor=initial?loop.preheader:loop.latch;
        if(!edge.reached||edge.predecessor!=predecessor)return fail("Loop copy lacks its proved outgoing edge");
        std::vector<Statement> publication;
        for(auto& merge:program.merges) {
            const auto& phi=ir.values[merge.value-1];
            const auto input=std::find_if(phi.phiInputs.begin(),phi.phiInputs.end(),[&](const auto& e){return e.blockIndex==predecessor;});
            const auto reaching=edge.values.find(merge.storage),known=edge.bits.find(merge.storage);
            if(input==phi.phiInputs.end()||reaching==edge.values.end()||known==edge.bits.end()||known->second<merge.knownBits||
                !entryIdentity(input->value)||entryIdentity(input->value)!=entryIdentity(reaching->second))
                return fail("Loop backedge lost its exact value or seeded known bits");
            const auto& value=ir.values[input->value-1];
            if(!value.hasRegisterLocation||value.location.storage!=merge.storage||value.location.offsetBits||
                value.location.widthBits!=program.storageWidth||value.memoryState||value.flagState)
                return fail("Loop copy input has contradictory architectural storage");
            Operand operand{merge.storage,0,merge.knownBits,false,input->value};nameMerge(operand);
            merge.inputs[initial?0:1]={predecessor,operand};
            Statement snapshot;snapshot.destination=merge.temporary;
            snapshot.destinationTemporary=merge.temporaryId;
            snapshot.expression.opcode=IntermediateOpcode::Copy;snapshot.expression.widthBits=merge.knownBits;
            snapshot.expression.left=operand;
            if(value.origin.valid)snapshot.origins.push_back(value.origin);
            snapshot.origins.push_back({graph.blocks[predecessor].insns.back().address,true,SourceOriginGranularity::Instruction});
            Statement publish;publish.destination=merge.name;publish.destinationValue=merge.value;
            publish.expression.opcode=IntermediateOpcode::Copy;publish.expression.widthBits=merge.knownBits;
            publish.expression.left={merge.temporary,0,merge.knownBits,false};publish.origins=snapshot.origins;
            publish.expression.left.temporary=merge.temporaryId;
            output.push_back(std::move(snapshot));publication.push_back(std::move(publish));
        }
        // Separate phases are essential for carried swaps and self inputs.
        for(auto& copy:publication)output.push_back(std::move(copy));
        return true;
    }

    bool emitHighRegion(size_t entry, DefinedBits defined, ReachingValues values) {
        const auto& proof=*program.shortCircuit;
        LoopTestExit first;first.block=proof.first;
        if(!emitBlock(entry,std::move(defined),{},program.statements,0,std::move(values),{},nullptr,0,&first) ||
            !first.reached || first.state.predecessor!=proof.first)
            return fail("High prefix did not reach its owned first decision");
        LoopTestExit second;second.block=proof.second;
        std::vector<Statement> effects;
        if(!emitBlock(proof.second,first.state.bits,{},effects,0,first.state.values,{},nullptr,proof.first,&second) ||
            !second.reached || second.state.predecessor!=proof.second || !effects.empty())
            return fail("High second leaf is not an exact pure comparison");
        if(first.state.bits!=second.state.bits || first.state.values!=second.state.values)
            return fail("High shared arm has differing scalar ownership");
        if(std::set<size_t>{first.target,first.fallthrough}!=std::set<size_t>{proof.second,proof.shared} ||
            std::set<size_t>{second.target,second.fallthrough}!=std::set<size_t>{proof.shared,proof.alternate})
            return fail("High emission lost its prepared predicate edges");
        // Shared-edge Phi values can be collapsed only with the same exact
        // scalar input. RET/control state remains subject to lowerMidJoin's
        // existing abstraction; neither memory nor flag consumers are admitted.
        std::set<DecompileIRValueId> seen;
        for(auto id:ir.blocks[proof.shared].entryPhis) {
            if(!id || id>ir.values.size() || !seen.insert(id).second)
                return fail("High shared Phi identity is missing or duplicated");
            const auto& phi=ir.values[id-1];
            const std::set<DecompileIRValueId> inputs(phi.inputs.begin(),phi.inputs.end());
            if(phi.kind!=DecompileIRValueKind::Phi || phi.constantValid || phi.origin.valid ||
                inputs.size()!=phi.inputs.size() || phi.phiInputs.size()!=2)
                return fail("High shared Phi has contradictory value metadata");
            if(phi.hasRegisterLocation && generalRegister(phi.location.storage,options.target.architecture) &&
                phi.phiInputs[0].value!=phi.phiInputs[1].value)
                return fail("High shared scalar Phi does not carry one exact value");
        }
        Statement copies;DefinedBits sharedBits;ReachingValues sharedValues;
        if(!lowerMidJoin(proof.shared,first.state,second.state,copies,sharedBits,sharedValues))return false;
        if(copies.whenTrue.size()!=copies.whenFalse.size())return fail("High shared copies disagree");
        for(size_t i=0;i<copies.whenTrue.size();++i) {
            auto& copy=copies.whenTrue[i];const auto& other=copies.whenFalse[i];
            if(copy.destinationValue!=other.destinationValue || copy.expression.left.value!=other.expression.left.value ||
                copy.expression.widthBits!=other.expression.widthBits)
                return fail("High shared copy lacks exact identical inputs");
            copy.origins.insert(copy.origins.end(),other.origins.begin(),other.origins.end());
        }
        const auto predicate=[](const Statement& statement) {
            DecompilePresentationPredicate leaf;
            leaf.left=statement.expression.left;leaf.right=statement.expression.right;
            leaf.widthBits=statement.expression.widthBits;leaf.relation=statement.relation;
            leaf.test=statement.test;leaf.flags=statement.conditionFlags;
            leaf.origin=statement.origins.front();return leaf;
        };
        DecompilePresentationCompoundCondition compound;
        compound.first=predicate(first.condition);compound.second=predicate(second.condition);
        compound.firstBranch=first.condition.origin;compound.secondBranch=second.condition.origin;
        compound.conjunction=first.target==proof.second;
        const auto trueSecond=compound.conjunction?proof.alternate:proof.shared;
        compound.invertSecond=second.target!=trueSecond;
        Statement branch=std::move(first.condition);branch.compound=std::move(compound);
        branch.origins.insert(branch.origins.end(),second.condition.origins.begin(),second.condition.origins.end());
        auto& sharedOutput=branch.compound->conjunction?branch.whenFalse:branch.whenTrue;
        auto& alternateOutput=branch.compound->conjunction?branch.whenTrue:branch.whenFalse;
        sharedOutput=std::move(copies.whenTrue);
        MidExit sharedEnd,alternateEnd;
        if(!emitBlock(proof.shared,std::move(sharedBits),{},sharedOutput,0,std::move(sharedValues),proof.join,&sharedEnd) ||
            !emitBlock(proof.alternate,second.state.bits,{},alternateOutput,0,second.state.values,proof.join,&alternateEnd) ||
            !sharedEnd.reached || !alternateEnd.reached ||
            sharedEnd.predecessor!=proof.armPredecessors[0] || alternateEnd.predecessor!=proof.armPredecessors[1])
            return fail("High arms did not reach their exact continuation edges");
        DefinedBits joined;ReachingValues joinedValues;
        if(!lowerMidJoin(proof.join,branch.compound->conjunction?alternateEnd:sharedEnd,
            branch.compound->conjunction?sharedEnd:alternateEnd,branch,joined,joinedValues))return false;
        program.statements.push_back(std::move(branch));
        return emitBlock(proof.join,std::move(joined),{},program.statements,0,std::move(joinedValues));
    }

    bool emitNaturalLoop(size_t entry, DefinedBits defined, ReachingValues values) {
        const auto& loop=*program.loop;
        MidExit incoming;
        if(!emitBlock(entry,std::move(defined),{},program.statements,0,std::move(values),loop.header,&incoming) ||
            !incoming.reached)return fail("Loop prefix did not reach its owned entry");
        DefinedBits headerBits;ReachingValues headerValues;
        if(!prepareLoopEntries(incoming,headerBits,headerValues) ||
            !loopEdgeCopies(incoming,true,program.statements))return false;
        LoopTestExit test;test.block=loop.condition;
        MidExit backedge;
        std::vector<Statement> body;
        if(loop.postTest) {
            if(!emitBlock(loop.header,headerBits,{},body,0,headerValues,{},nullptr,loop.preheader,&test))return false;
            backedge=test.state;
        } else {
            std::vector<Statement> headerEffects;
            if(!emitBlock(loop.header,headerBits,{},headerEffects,0,headerValues,{},nullptr,loop.preheader,&test) ||
                !headerEffects.empty())return fail("Loop header contains repeated scalar effects");
            const auto inside=test.target==loop.exit?test.fallthrough:test.target;
            if(!emitBlock(inside,test.state.bits,{},body,0,test.state.values,loop.header,&backedge,loop.header))return false;
        }
        if(!test.reached || test.state.predecessor!=loop.condition ||
            (test.target!=loop.exit && test.fallthrough!=loop.exit))return fail("Loop test lost its exact exit ownership");
        // An upward-exposed non-Phi read must remain invariant on the backedge.
        // Otherwise malformed IR could relabel a carried input as an entry value.
        for(const auto& [storage,id]:headerValues) {
            if(mergeNames.count(id))continue;
            bool read=false;
            for(auto node:loop.blocks)for(const auto& op:ir.blocks[node].operations)for(const auto& binding:op.registers)
                read|=(binding.reads||binding.preservesUnwrittenBits)&&binding.slice.storage==storage&&
                    entryIdentity(binding.input)==entryIdentity(id);
            if(read && (!backedge.values.count(storage)||entryIdentity(backedge.values.at(storage))!=entryIdentity(id)))
                return fail("Loop live-in changes without its owned header Phi");
        }
        Statement statement=std::move(test.condition);statement.kind=Statement::Kind::Loop;
        statement.postTest=loop.postTest;statement.continueWhenTrue=test.target!=loop.exit;
        statement.whenTrue=std::move(body);
        if(!loopEdgeCopies(backedge,false,statement.backedge))return false;
        program.statements.push_back(std::move(statement));
        return emitBlock(loop.exit,std::move(test.state.bits),{},program.statements,0,std::move(test.state.values));
    }

    bool emitBlock(size_t index, DefinedBits defined, std::set<size_t> path,
                   std::vector<Statement>& output, unsigned depth, ReachingValues values = {},
                   std::optional<size_t> stop = {}, MidExit* exit = nullptr, size_t predecessor = 0,
                   LoopTestExit* loopTest = nullptr) {
        // Linear continuations use this bounded work loop. Recursive frames are
        // reserved for branch arms, so a valid 128-block chain does not consume
        // one large expression-building frame per block on the native stack.
        for (;;) {
        if (mid && stop && index == *stop) {
            if (!exit) return fail("Mid continuation requires an owned exit record");
            *exit = {std::move(defined),std::move(values),predecessor,true}; return true;
        }
        if (stopped()) return fail("decompilation cancelled");
        if (depth > 128 || !remaining) return fail("typed presentation expansion budget exhausted");
        if (index >= graph.blocks.size() || !path.insert(index).second) return fail("cyclic or invalid control flow");
        if (!reached.insert(index).second && mid) return fail("Mid region attempted to emit a block twice");
        const auto& block = graph.blocks[index];
        const auto& normalized = ir.blocks[index];
        if (block.insns.empty() || normalized.start != block.start || normalized.operations.size() != block.insns.size() ||
            block.isSwitch || block.isNoReturnCall) return fail("unsupported block shape");
        Expression comparison;
        const DecompileIROperation* comparisonOperation = nullptr;
        const Instruction* comparisonInstruction = nullptr;
        SourceOrigin comparisonOrigin;
        bool hasComparison = false, test = false;
        bool continueAtNextBlock = false;
        for (size_t i = 0; i < normalized.operations.size(); ++i) {
            if (!remaining-- || stopped()) return fail("typed presentation expansion budget exhausted or cancelled");
            const auto& operation = normalized.operations[i];
            activeOperation = &operation;
            const auto& machine = operation.machine;
            const auto& instruction = block.insns[i];
            const bool select = machine.opcode == IntermediateOpcode::Select &&
                machine.x86SelectCondition != X86SelectCondition::Unknown;
            const SourceOrigin origin{machine.sourceVA, true, SourceOriginGranularity::Instruction};
            if ((mid && operation.blockIndex != index) || operation.instructionIndex != i || machine.sourceVA != instruction.address || machine.architecture != options.target.architecture ||
                machine.atomic || machine.repeated || machine.predicated || (machine.conditionDependent && !select) || machine.flow.delaySlots)
                return fail("unsupported prefixed or conditional machine effect");
            if (machine.unknownRegisterEffects || machine.unknownMemoryEffects || machine.unknownFlagEffects || operation.optimizationBarrier)
                return fail("unknown machine effects require the legacy presentation");
            if (machine.opcode == IntermediateOpcode::NoOperation) {
                if (!effectFreeNop(instruction, operation)) return false;
                continue;
            }
            const bool last = i + 1 == normalized.operations.size();
            if (machine.opcode == IntermediateOpcode::Return) {
                if (!last || !block.isReturn || !block.succ.empty() || !machine.operands.empty() || instruction.mnemonic != "ret")
                    return fail("unsupported return convention");
                Statement result; result.kind = Statement::Kind::Return; result.origin = origin; result.origins = {origin};
                if (!program.voidReturn) {
                    const std::string accumulator = options.target.architecture == Arch::X64 ? "rax" : "eax";
                    const auto known = defined.find(accumulator);
                    if (known == defined.end() || known->second < program.returnWidth) return fail("return value is unresolved");
                    registers.insert(accumulator);
                    result.expression.left = {accumulator, 0, program.returnWidth, false};
                    result.expression.left.value = registerValue(accumulator, false);
                    if (!result.expression.left.value) return fail("return lacks an exact IR value");
                    if (mid && (!values.count(accumulator) || entryIdentity(values.at(accumulator)) != entryIdentity(result.expression.left.value)))
                        return fail("Mid return does not own its reaching value");
                    nameMerge(result.expression.left);
                }
                output.push_back(std::move(result)); return true;
            }
            if (machine.opcode == IntermediateOpcode::Branch) {
                if (!last || !machine.flow.directTargetValid) return fail("indirect or interior control transfer");
                if (mid && !midControl(instruction,operation)) return false;
                const auto target = blockAt.find(machine.flow.directTarget);
                if (target == blockAt.end()) return fail("branch leaves complete function scope");
                if (machine.flow.kind == FlowKind::UnconditionalBranch) {
                    if (block.succ.size() != 1 || block.succ[0] != target->second) return fail("branch topology disagrees with decoder");
                    predecessor=index;index=target->second;++depth;continueAtNextBlock=true;break;
                }
                if (machine.flow.kind != FlowKind::ConditionalBranch || !hasComparison || !block.fallthroughTargetValid)
                    return fail("branch lacks a local exact comparison");
                const auto fallthrough = blockAt.find(block.fallthroughTarget);
                if (fallthrough == blockAt.end()) return fail("fallthrough leaves complete function scope");
                std::set<size_t> successors(block.succ.begin(), block.succ.end());
                if (successors != std::set<size_t>{target->second, fallthrough->second}) return fail("conditional topology disagrees with decoder");
                Statement branch; branch.kind = Statement::Kind::If; branch.expression = comparison;
                branch.origin = origin; branch.origins = {comparisonOrigin, origin}; branch.test = test;
                if (!relation(instruction.mnemonic, branch.relation)) return false;
                if (test && branch.relation != Relation::Equal && branch.relation != Relation::NotEqual)
                    return fail("TEST predicate requires unsupported flag interpretation");
                if(loopTest && index==loopTest->block) {
                    if(!midPredicate(instruction,operation,comparisonInstruction,comparisonOperation,branch.expression,branch.relation,test))
                        return fail("Captured decision does not own its local comparison flags");
                    branch.conditionFlags=operation.flagsInput;
                    loopTest->condition=std::move(branch);loopTest->state={std::move(defined),std::move(values),index,true};
                    loopTest->target=target->second;loopTest->fallthrough=fallthrough->second;loopTest->reached=true;return true;
                }
                if (mid) {
                    if (!regionAt[index] ||
                        !midPredicate(instruction,operation,comparisonInstruction,comparisonOperation,branch.expression,branch.relation,test))
                        return fail("Mid decision lacks a closed exact region");
                    const auto& region=regions[*regionAt[index]];
                    branch.conditionFlags = operation.flagsInput;
                    MidExit yes, no;
                    if (!emitBlock(target->second,defined,path,branch.whenTrue,depth+1,values,region.join,&yes,index) ||
                        !emitBlock(fallthrough->second,defined,path,branch.whenFalse,depth+1,values,region.join,&no,index)) return false;
                    if(std::set<size_t>{yes.predecessor,no.predecessor}!=
                        std::set<size_t>{region.predecessors[0],region.predecessors[1]})
                        return fail("Mid emission left its prepared region edges");
                    DefinedBits joined; ReachingValues joinedValues;
                    if (!lowerMidJoin(region.join,yes,no,branch,joined,joinedValues)) return false;
                    output.push_back(std::move(branch));
                    predecessor=index;index=region.join;++depth;
                    defined=std::move(joined);values=std::move(joinedValues);continueAtNextBlock=true;break;
                }
                if (!emitBlock(target->second, defined, path, branch.whenTrue, depth + 1) ||
                    !emitBlock(fallthrough->second, std::move(defined), std::move(path), branch.whenFalse, depth + 1)) return false;
                output.push_back(std::move(branch)); return true;
            }
            if (machine.flow.kind != FlowKind::None || machine.readsMemory || machine.writesMemory || machine.unknownRegisterEffects ||
                machine.unknownMemoryEffects || machine.unknownFlagEffects || (machine.flagsRead && !select) || operation.optimizationBarrier)
                return fail("unsupported memory, flag or unknown machine effect");
            const unsigned width = machine.widthBits;
            if (width != 8 && width != 16 && width != 32 && width != 64) return fail("unsupported scalar width");
            if (width > program.storageWidth) return fail("operand width exceeds architecture");
            const bool compare = machine.opcode == IntermediateOpcode::Compare || machine.opcode == IntermediateOpcode::Test;
            const bool unary = machine.opcode == IntermediateOpcode::Not || machine.opcode == IntermediateOpcode::Negate;
            const bool copy = machine.opcode == IntermediateOpcode::Copy;
            const bool effectiveAddress = machine.opcode == IntermediateOpcode::Address;
            const bool multiply = machine.opcode == IntermediateOpcode::Multiply;
            const bool extend = machine.opcode == IntermediateOpcode::ZeroExtend || machine.opcode == IntermediateOpcode::SignExtend;
            const bool shift = machine.opcode == IntermediateOpcode::ShiftLeft || machine.opcode == IntermediateOpcode::ShiftRight || machine.opcode == IntermediateOpcode::ArithmeticShiftRight;
            const bool binary = machine.opcode == IntermediateOpcode::Add || machine.opcode == IntermediateOpcode::Subtract ||
                machine.opcode == IntermediateOpcode::And || machine.opcode == IntermediateOpcode::Or || machine.opcode == IntermediateOpcode::Xor;
            if ((!compare && !unary && !copy && !extend && !shift && !binary && !effectiveAddress && !multiply && !select) ||
                (multiply ? !IsX86ExplicitRegisterMultiply(instruction, options.target.architecture)
                          : machine.operands.size() != (unary ? 1 : 2))) return fail("unsupported scalar operation");
            if (multiply && (instruction.mnemonic != "imul" || machine.operands.size() != instruction.typedOperands.size() ||
                machine.signedness != IntermediateSignedness::Signed)) return fail("unsupported multiply form");
            Expression expression; expression.opcode = machine.opcode; expression.widthBits = static_cast<uint16_t>(width);
            if (compare) {
                if (!midInputs(operation,values,false)) return false;
                for (const auto& written : machine.registersWritten)
                    if (written != "rflags" && written != "eflags" && written != "flags") return fail("comparison has unmodeled register effects");
                if (!operand(machine.operands[0], width, defined, expression.left) || !operand(machine.operands[1], width, defined, expression.right)) return false;
                comparison = std::move(expression); comparisonOrigin = origin; hasComparison = true;
                comparisonOperation = &operation; comparisonInstruction = &instruction;
                test = machine.opcode == IntermediateOpcode::Test;
                continue;
            }
            // Snapshot-free predicates may only use the immediately preceding
            // comparison (NOPs aside), so later writes cannot change operands.
            const auto& destination = machine.operands[0];
            if (destination.decoded.kind != OperandKind::Register || !OperandWrites(destination.decoded.access) ||
                !exactSlice(destination.reg) || destination.reg.widthBits != width) return fail("unsupported register destination");
            if (destination.reg.storage == "rsp" || destination.reg.storage == "esp") return fail("stack mutation requires the legacy presentation");
            if (!volatileRegister(destination.reg.storage, options.target)) return fail("nonvolatile register effects require the legacy presentation");
            // The explicit destination must cover every non-flag register write.
            for (const auto& written : machine.registersWritten) {
                const auto reg = DescribeRegisterSlice(written, 0, options.target.architecture);
                if (reg.storage != destination.reg.storage && written != "rflags" && written != "eflags" && written != "flags")
                    return fail("unmodeled implicit register write");
            }
            const bool selfZero = (machine.opcode == IntermediateOpcode::Xor || machine.opcode == IntermediateOpcode::Subtract) &&
                machine.operands[1].decoded.kind == OperandKind::Register && machine.operands[1].reg.name == destination.reg.name &&
                machine.operands[1].reg.widthBits == width;
            if (!midInputs(operation,values,selfZero)) return false;
            if (select) {
                if (!selectExpression(instruction, comparisonOperation, comparisonInstruction, comparison,
                                      hasComparison, test, defined, expression)) return false;
            } else if (effectiveAddress) {
                const auto flagRegister = [](const std::string& name) {
                    return name == "rflags" || name == "eflags" || name == "flags";
                };
                if (instruction.mnemonic != "lea" || (width != 32 && width != 64) || machine.flagsWritten ||
                    std::any_of(machine.registersRead.begin(), machine.registersRead.end(), flagRegister) ||
                    std::any_of(machine.registersWritten.begin(), machine.registersWritten.end(), flagRegister) ||
                    !address(machine.operands[1], defined, expression)) return fail("unsupported address operation");
            } else if (selfZero) {
                expression.opcode = IntermediateOpcode::Copy;
                expression.left = {{}, 0, static_cast<uint16_t>(width), true};
            } else if (extend) {
                const auto& source = machine.operands[1];
                const auto sourceWidth = source.reg.widthBits;
                if ((width != 32 && width != 64) || source.decoded.kind != OperandKind::Register ||
                    (sourceWidth != 8 && sourceWidth != 16 && sourceWidth != 32) || sourceWidth >= width ||
                    !operand(source, sourceWidth, defined, expression.left)) return fail("unsupported register extension");
            } else if (copy) {
                if (!operand(machine.operands[1], width, defined, expression.left)) return false;
            } else if (multiply) {
                const size_t first = machine.operands.size() == 3 ? 1 : 0;
                // Extra decoder-reported reads cannot disappear from the value
                // model (in particular, a flag alias is not an implicit input).
                for (const auto& read : machine.registersRead) {
                    bool represented = false;
                    for (size_t i = first; i < machine.operands.size(); ++i)
                        represented |= machine.operands[i].decoded.kind == OperandKind::Register &&
                            machine.operands[i].reg.name == read;
                    if (!represented) return fail("unmodeled multiply register read");
                }
                for (const auto& written : machine.registersWritten)
                    if (written != destination.reg.name && written != "rflags" && written != "eflags" && written != "flags")
                        return fail("multiply write disagrees with its explicit slice");
                if (!multiplyInput(machine.operands[first], width, defined, expression.left) ||
                    !multiplyInput(machine.operands[first + 1], width, defined, expression.right)) return false;
            } else {
                if (!operand(destination, width, defined, expression.left)) return false;
                if (!unary && !operand(machine.operands[1], width, defined, expression.right,
                                     shift && machine.operands[1].decoded.kind == OperandKind::Register)) return false;
            }
            hasComparison = false;
            Statement statement; statement.destination = destination.reg.storage; statement.expression = std::move(expression);
            if (width < program.storageWidth && !destination.reg.zeroExtendsStorage) {
                if (!preserveStorage(destination.reg, defined, statement.preservedStorage)) return false;
                statement.destinationOffsetBits = destination.reg.offsetBits;
            }
            defined[destination.reg.storage] = program.storageWidth; registers.insert(destination.reg.storage);
            statement.destinationValue = registerValue(destination.reg.storage, true);
            if (!statement.destinationValue) return fail("register definition lacks an exact IR value");
            if (mid) {
                const auto id=statement.destinationValue;
                if(id>ir.values.size() || std::find(operation.outputs.begin(),operation.outputs.end(),id)==operation.outputs.end())
                    return fail("Mid definition lacks its owned output value");
                const auto& value=ir.values[id-1];
                const auto expectedKind=select?DecompileIRValueKind::Predicated:DecompileIRValueKind::InstructionResult;
                if(value.id!=id || value.kind!=expectedKind || value.widthBits!=width || value.constantValid || !value.phiInputs.empty() ||
                    !value.hasRegisterLocation || value.location.storage!=statement.destination ||
                    value.location.offsetBits || value.location.widthBits!=program.storageWidth || value.memoryState || value.flagState ||
                    !value.origin.valid || value.origin.va!=origin.va || value.origin.granularity!=SourceOriginGranularity::Instruction)
                    return fail("Mid definition has mismatched source or storage ownership");
            }
            if (multiply && (statement.destinationValue > ir.values.size() ||
                std::find(operation.outputs.begin(), operation.outputs.end(), statement.destinationValue) == operation.outputs.end()))
                return fail("multiply definition lacks an owned output value");
            if (select) {
                const auto id = statement.destinationValue;
                if (id > ir.values.size() || (operation.outputs.size() != 1 || operation.outputs.front() != id))
                    return fail("select definition lacks an owned output value");
                const auto& value = ir.values[id - 1];
                if (value.id != id || value.kind != DecompileIRValueKind::Predicated || !value.hasRegisterLocation ||
                    value.location.storage != statement.destination || value.location.offsetBits ||
                    value.location.widthBits != program.storageWidth || value.flagState || value.memoryState ||
                    !value.origin.valid || value.origin.va != origin.va || value.origin.granularity != origin.granularity ||
                    value.widthBits != width)
                    return fail("select definition has mismatched ownership");
                for (const auto input : value.inputs)
                    if (std::find(operation.inputs.begin(), operation.inputs.end(), input) == operation.inputs.end())
                        return fail("select definition has unmodeled incoming values");
                for (const auto input : operation.inputs)
                    if (std::find(value.inputs.begin(), value.inputs.end(), input) == value.inputs.end())
                        return fail("select definition lost an incoming value");
            }
            if (mid) values[destination.reg.storage] = statement.destinationValue;
            statement.origin = origin;
            statement.origins = select ? std::vector<SourceOrigin>{comparisonOrigin, origin} : std::vector<SourceOrigin>{origin};
            output.push_back(std::move(statement));
        }
        if (continueAtNextBlock) continue;
        if (block.succ.size() != 1 || !block.fallthroughTargetValid || block.succ[0] >= graph.blocks.size() ||
            graph.blocks[block.succ[0]].start != block.fallthroughTarget) return fail("unterminated scalar function");
        predecessor=index;index=block.succ[0];++depth;
        }
    }

public:
    Builder(const ControlFlowGraph& g, const DecompileIRFunction& f, const DecompileOptions& o, std::string& why)
        : graph(g), ir(f), options(o), reason(why) {}

    std::shared_ptr<const DecompilePresentation> run() {
        high = options.representation == DecompileRepresentationLevel::High;
        mid = high || options.representation == DecompileRepresentationLevel::Mid;
        if (options.representation != DecompileRepresentationLevel::Low && !mid) { fail("typed presentation requires explicit Low or the bounded Mid scalar domain"); return {}; }
        if (!graph.complete || !ir.complete || graph.blocks.empty() || graph.blocks.size() > 1024 || ir.blocks.size() != graph.blocks.size()) { fail("incomplete or oversized function"); return {}; }
        if (!ArchIsX86_32Or64(options.target.architecture) || ir.architecture != options.target.architecture ||
            ir.abi != options.target.abi || ir.entry != graph.funcStart) { fail("unsupported or mismatched target ownership"); return {}; }
        if ((options.typeRegistry && !options.typeRegistry->empty()) ||
            (options.bindings && (!options.bindings->knownLocals.empty() ||
             (options.bindings->types && !options.bindings->types->empty())))) {
            fail("analyst bindings require the legacy presentation"); return {};
        }
        program.storageWidth = options.target.architecture == Arch::X64 ? 64 : 32;
        program.returnWidth = program.storageWidth; program.returnType = program.storageWidth == 64 ? "uint64_t" : "uint32_t";
        program.origin = {graph.funcStart, true, SourceOriginGranularity::BasicBlock};
        program.name = options.nameFor ? options.nameFor(graph.funcStart) : "";
        if (program.name.empty()) { char text[32]; std::snprintf(text, sizeof(text), "sub_%llX", static_cast<unsigned long long>(graph.funcStart)); program.name = text; }
        DefinedBits defined;
        std::set<std::string> names;
        FunctionPrototype parsed;
        const FunctionPrototype* prototype = options.prototype.get();
        if (!prototype && !options.signature.empty()) {
            if (!ParseFunctionPrototype(options.signature, parsed)) { fail("unsupported scalar prototype"); return {}; }
            prototype = &parsed;
        }
        if (prototype) {
            if (!prototype->trailingQualifiers.empty() || !prototype->callingConvention.empty()) { fail("prototype qualifier or calling convention needs legacy presentation"); return {}; }
            unsigned width = program.returnWidth; bool sign = false;
            program.voidReturn = prototype->returnType == "void";
            if (!program.voidReturn && !scalarType(prototype->returnType, program.storageWidth, width, sign)) { fail("unsupported return type"); return {}; }
            if (width > program.storageWidth) { fail("wide return requires multiple architectural registers"); return {}; }
            program.returnWidth = static_cast<uint16_t>(width); program.signedReturn = sign;
            program.returnType = program.voidReturn ? "void" : (sign ? "int" : "uint") + std::to_string(width) + "_t";
            if (!prototype->declaratorName.empty()) program.name = prototype->declaratorName;
            static const std::vector<std::string> win64 = {"rcx", "rdx", "r8", "r9"};
            static const std::vector<std::string> sysv64 = {"rdi", "rsi", "rdx", "rcx", "r8", "r9"};
            const auto& argumentRegisters = options.target.abi == DecompileABI::SysV64 ? sysv64 : win64;
            if (!prototype->parameters.empty() && (options.target.architecture != Arch::X64 ||
                (options.target.abi != DecompileABI::Win64 && options.target.abi != DecompileABI::SysV64) || prototype->parameters.size() > argumentRegisters.size())) { fail("unsupported parameter ABI"); return {}; }
            for (size_t i = 0; i < prototype->parameters.size(); ++i) {
                const auto parameter = DescribeFunctionParameter(prototype->parameters[i], program.storageWidth);
                if (!identifier(parameter.name) || !names.insert(parameter.name).second || !scalarType(parameter.type, program.storageWidth, width, sign)) { fail("unsupported scalar parameter"); return {}; }
                // A narrow ABI argument proves only its low bits. Reads of
                // upper storage remain inadmissible until a full definition.
                program.parameters.push_back({parameter.name, (sign ? "int" : "uint") + std::to_string(width) + "_t", argumentRegisters[i], static_cast<uint16_t>(width), static_cast<uint16_t>(i + 1)});
                defined[argumentRegisters[i]] = width; registers.insert(argumentRegisters[i]);
            }
        }
        if (!identifier(program.name)) { fail("function name is not a shared language identifier"); return {}; }
        for (size_t i = 0; i < graph.blocks.size(); ++i) if (!blockAt.emplace(graph.blocks[i].start, i).second) { fail("duplicate block start"); return {}; }
        const auto entry = blockAt.find(graph.funcStart);
        if (entry == blockAt.end() || std::any_of(graph.roots.begin(), graph.roots.end(), [&](uint64_t root) { return root != graph.funcStart; })) { fail("multiple or missing entry roots"); return {}; }
        if (!bindEntryParameters(entry->second)) return {};
        if (mid && !prepareMidGraph()) return {};
        ReachingValues entryValues;
        if (mid) for (const auto& parameter : program.parameters) if (parameter.value) entryValues[parameter.storage]=parameter.value;
        if(program.shortCircuit) {
            if(!emitHighRegion(entry->second,std::move(defined),std::move(entryValues)))return {};
        } else if(program.loop) {
            if(!emitNaturalLoop(entry->second,std::move(defined),std::move(entryValues)))return {};
        } else if (!emitBlock(entry->second, std::move(defined), {}, program.statements, 0,std::move(entryValues))) return {};
        if (reached.size() != graph.blocks.size()) { fail("unreachable blocks require separate presentation"); return {}; }
        for (const auto& parameter : program.parameters) if (registers.count(parameter.name)) { fail("parameter name collides with register storage"); return {}; }
        program.registers.assign(registers.begin(), registers.end());
        return std::make_shared<const DecompilePresentation>(std::move(program));
    }
};


} // namespace

std::shared_ptr<const DecompilePresentation> BuildDecompilePresentation(
        const ControlFlowGraph& graph, const DecompileIRFunction& ir,
        const DecompileOptions& options, std::string& fallbackReason) {
    fallbackReason.clear();
    return Builder(graph, ir, options, fallbackReason).run();
}

std::shared_ptr<const DecompilePresentationBindings> BuildDecompilePresentationBindings(
    const DecompileIRFunction& ir, const std::vector<DecompileValueInfo>& values) {
    auto bindings = std::make_shared<DecompilePresentationBindings>();
    auto groups = std::make_shared<std::vector<uint32_t>>(ir.values.size() + 1);
    bindings->aliases.resize(values.size() + 1);
    for (const auto& value : values) {
        if (!value.id || value.id >= bindings->aliases.size()) continue;
        for (auto id : value.irValues)
            if (id && id < groups->size()) (*groups)[id] = value.id;
    }
    bindings->valueGroups = std::move(groups);
    return bindings;
}

namespace {
uint32_t valueGroup(const DecompilePresentationBindings* bindings, DecompileIRValueId value) {
    return bindings && bindings->valueGroups && value < bindings->valueGroups->size()
        ? (*bindings->valueGroups)[value] : 0;
}
}

bool ApplyTypedDecompileValueAnnotations(DecompResult& result,
    const std::vector<ValueAnnotation>& annotations) {
    if (!result.presentation || !result.presentationBindings ||
        !ValidateValueAnnotations(annotations)) return false;
    auto bindings = std::make_shared<DecompilePresentationBindings>(*result.presentationBindings);
    std::fill(bindings->aliases.begin(), bindings->aliases.end(), std::string{});
    const auto& program = *result.presentation;
    std::set<std::string> names(program.registers.begin(), program.registers.end());
    names.insert(program.name);
    for (const auto& parameter : program.parameters) names.insert(parameter.name);
    for (const auto& merge : program.merges) { names.insert(merge.name); if(!merge.temporary.empty())names.insert(merge.temporary); }
    for (const auto& value : result.values) {
        if (!value.aliasEligible ||
            (value.anchor.kind != ValueAnchorKind::Definition && value.anchor.kind != ValueAnchorKind::EntryParameter) ||
            !value.id || value.id >= bindings->aliases.size()) continue;
        const auto annotation = std::find_if(annotations.begin(), annotations.end(),
            [&](const auto& item) { return item.anchor == value.anchor; });
        if (annotation == annotations.end() || annotation->name == value.generatedName ||
            !identifier(annotation->name) || names.count(annotation->name)) continue;
        names.insert(annotation->name);
        bindings->aliases[value.id] = annotation->name;
    }
    if (bindings->aliases == result.presentationBindings->aliases) return false;
    // Prepare the whole presentation before publication. Shared cached models,
    // name overlays and copies of this result retain their original state.
    auto rendered = RenderDecompilePresentation(program,
        result.language == DecompileLanguage::Python, bindings.get(), result.normalizedIR.get());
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
    for (auto& value : updated.values) {
        if (!value.id || value.id >= updated.presentationBindings->aliases.size()) continue;
        const auto& alias = updated.presentationBindings->aliases[value.id];
        value.analystNamed = !alias.empty();
        value.displayName = alias.empty() ? value.generatedName : alias;
        if (alias.empty() && value.anchor.kind == ValueAnchorKind::EntryParameter) {
            const auto parameter = std::find_if(program.parameters.begin(), program.parameters.end(),
                [&](const auto& item) { return valueGroup(updated.presentationBindings.get(), item.value) == value.id; });
            if (parameter != program.parameters.end()) value.displayName = parameter->name;
        }
        if (!alias.empty()) updated.registerNames[alias] = value.storage.storage;
    }
    if (result.incompleteWarningPresent) {
        updated.incompleteWarningPresent = false;
        PrependDecompileWarning(updated);
    }
    RebuildDecompileProvenance(updated);
    result = std::move(updated);
    return true;
}


} // namespace ds
