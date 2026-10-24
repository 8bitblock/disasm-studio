#include "DataFlowTyped.h"
#include <algorithm>
#include <cctype>
#include <limits>
#include <new>
#include <unordered_set>
#include <unordered_map>
#include "DecompileOutputWriter.h"

namespace ds {
std::string DataFlowSnapshotName(const DataFlowSnapshotUse& snapshot, size_t id) {
    return "s" + std::to_string(id) + (snapshot.role.empty() ? "" : "_" + snapshot.role);
}
uint8_t DataFlowConditionFlags(DataFlowCondition condition) {
    using C = DataFlowCondition;
    switch (condition) {
    case C::E: case C::NE: return kX86FlagZF;
    case C::A: case C::BE: return kX86FlagCF | kX86FlagZF;
    case C::AE: case C::B: return kX86FlagCF;
    case C::G: case C::LE: return kX86FlagZF | kX86FlagSF | kX86FlagOF;
    case C::GE: case C::L: return kX86FlagSF | kX86FlagOF;
    case C::S: case C::NS: return kX86FlagSF;
    case C::O: case C::NO: return kX86FlagOF;
    case C::P: case C::NP: return kX86FlagPF;
    default: return 0;
    }
}
namespace {
using Refusal = detail::DataFlowTypedRefusal;
[[noreturn]] void refuse(DecompileOutputStatus s) { throw Refusal{s}; }
uint64_t mask(uint16_t n) { return n == 64 ? UINT64_MAX : (uint64_t{1} << n) - 1; }
bool width(uint16_t n) { return n == 8 || n == 16 || n == 32 || n == 64; }
uint64_t extend(uint64_t v, uint16_t n) {
    v &= mask(n);
    return (v ^ (uint64_t{1} << (n - 1))) - (uint64_t{1} << (n - 1));
}
size_t plus(size_t a, size_t b) { return b > SIZE_MAX - a ? SIZE_MAX : a + b; }
size_t times(size_t a, size_t b) { return a && b > SIZE_MAX / a ? SIZE_MAX : a * b; }
size_t textBytes(const std::string &s) { return plus(s.capacity(), 1 + 4 * sizeof(void *)); }
size_t sliceBytes(const RegisterSlice &s) { return plus(textBytes(s.name), textBytes(s.storage)); }
bool roleValid(const std::string& role) {
    if (role.empty() || role.size() > 256) return false;
    for (size_t i=0;i<role.size();++i) {
        const auto c=static_cast<unsigned char>(role[i]);
        if (!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||c=='_'||(i&&c>='0'&&c<='9'))) return false;
    }
    return true;
}
struct Budget {
    const DataFlowTypedControl &c;
    size_t work = 0;
    void charge(size_t n = 1) {
        if (c.cancelled && c.cancelled())
            refuse(DecompileOutputStatus::Cancelled);
        if (n > c.limits.work - work)
            refuse(DecompileOutputStatus::ModelLimit);
        work += n;
    }
    void bytes(size_t n) {
        if (n > c.limits.retainedBytes)
            refuse(DecompileOutputStatus::ModelLimit);
    }
};
size_t measureModel(const DataFlowTypedModel &m, Budget &b) {
    size_t n = sizeof(m);
    auto add = [&](size_t x) {
        n = plus(n, x);
        b.bytes(n);
    };
    add(times(m.expressions.capacity(), sizeof(DataFlowTypedExpression)));
    add(times(m.operations.capacity(), sizeof(DataFlowTypedOperation)));
    add(times(m.snapshots.capacity(), sizeof(DataFlowSnapshotUse)));
    add(times(m.flagProducers.capacity(), sizeof(DataFlowFlagProducer)));
    add(times(m.stackBlocks.capacity(), sizeof(DataFlowTypedModel::StackBlockState)));
    for (const auto& snapshot : m.snapshots) {
        b.charge(); add(sliceBytes(snapshot.reg)); add(textBytes(snapshot.role));
        add(times(snapshot.stores.capacity(), sizeof(DataFlowStoreWitness)));
        add(times(snapshot.predecessors.capacity(), sizeof(DataFlowPredecessorWitness)));
        for (const auto& predecessor : snapshot.predecessors) {
            b.charge(); add(times(predecessor.stores.capacity(), sizeof(DataFlowStoreWitness)));
        }
    }
    for (const auto& flags : m.flagProducers) {
        add(times(flags.dependencies.capacity(), sizeof(std::string)));
        for (const auto& dependency : flags.dependencies) { b.charge(); add(textBytes(dependency)); }
    }
    for (const auto &x : m.expressions) {
        b.charge();
        add(textBytes(x.display));
    }
    for (const auto &x : m.operations) {
        b.charge();
        for (const auto &effect : x.effects) add(sliceBytes(effect.destination));
        add(times(x.memoryDisplay.capacity(), sizeof(DataFlowMemoryDisplay)));
        for (const auto &display : x.memoryDisplay) { b.charge(); add(textBytes(display.text)); }
        if (x.call) {
            add(textBytes(x.call->provider)); add(times(x.call->arguments.capacity(), sizeof(DataFlowSnapshotId)));
            add(textBytes(x.call->callableRole));add(textBytes(x.call->resultRole));
            add(times(x.call->argumentWidths.capacity(),sizeof(uint16_t)));
        }
        if (x.consumer) add(sliceBytes(x.consumer->destination));
    }
    if (!m.ir)
        refuse(DecompileOutputStatus::InvalidBinding);
    const auto &ir = *m.ir;
    add(sizeof(ir) + 4 * sizeof(void *));
    add(textBytes(ir.incompleteReason));
    add(times(ir.roots.capacity(), sizeof(uint64_t)));
    add(times(ir.diagnostics.capacity(), sizeof(CFGDiagnostic)));
    for (const auto& diagnostic : ir.diagnostics) { b.charge(); add(textBytes(diagnostic.message)); }
    add(times(ir.values.capacity(), sizeof(DecompileIRValue)));
    add(times(ir.blocks.capacity(), sizeof(DecompileIRBlock)));
    for (const auto &v : ir.values) {
        b.charge();
        add(sliceBytes(v.location));
        add(times(v.inputs.capacity(), sizeof(DecompileIRValueId)));
        add(times(v.phiInputs.capacity(), sizeof(DecompileIRPhiInput)));
    }
    for (const auto &block : ir.blocks) {
        b.charge();
        add(times(block.predecessors.capacity() + block.successors.capacity(), sizeof(size_t)));
        add(times(block.entryPhis.capacity(), sizeof(DecompileIRValueId)));
        add(times(block.control.legacyCaseTargets.capacity(), sizeof(uint64_t)));
        add(times(block.control.switchCases.capacity(), sizeof(DecompileIRSwitchCase)));
        add(times(block.operations.capacity(), sizeof(DecompileIROperation)));
        for (const auto &op : block.operations) {
            b.charge();
            add(times(op.inputs.capacity() + op.outputs.capacity(), sizeof(DecompileIRValueId)));
            add(times(op.registers.capacity(), sizeof(DecompileIRRegisterBinding)));
            add(times(op.callInputs.capacity(), sizeof(DecompileIRCallInput)));
            for (const auto& input : op.callInputs) { b.charge(); add(sliceBytes(input.slice)); }
            for (const auto &r : op.registers) {
                b.charge();
                add(sliceBytes(r.slice));
            }
            const auto &x = op.machine;
            add(textBytes(x.instructionText));
            add(times(x.operands.capacity(), sizeof(IntermediateOperand)));
            for (const auto &o : x.operands) {
                b.charge();
                add(sliceBytes(o.reg));
                add(textBytes(o.decoded.registerName));
                add(textBytes(o.decoded.baseRegister));
                add(textBytes(o.decoded.indexRegister));
                add(textBytes(o.decoded.segmentRegister));
            }
            add(times(x.registersRead.capacity() + x.registersWritten.capacity(),
                      sizeof(std::string)));
            for (const auto &s : x.registersRead) {
                b.charge();
                add(textBytes(s));
            }
            for (const auto &s : x.registersWritten) {
                b.charge();
                add(textBytes(s));
            }
        }
    }
    return n;
}
const DecompileIROperation &source(const DataFlowTypedModel &m, const DataFlowTypedOperation &op) {
    if (!m.ir || op.block >= m.ir->blocks.size() ||
        op.instruction >= m.ir->blocks[op.block].operations.size())
        refuse(DecompileOutputStatus::InvalidBinding);
    const auto &s = m.ir->blocks[op.block].operations[op.instruction];
    if (s.blockIndex != op.block || s.instructionIndex != op.instruction || !op.origin.valid ||
        s.machine.sourceVA != op.origin.va)
        refuse(DecompileOutputStatus::InvalidBinding);
    return s;
}
bool emptyMemory(const DataFlowMemoryPlace &p) {
    return !p.address && !p.operand && !p.widthBits && !p.addressBits && !p.before && !p.after &&
        !p.reads && !p.writes && !p.stack.valid && !p.stack.root && !p.stack.generation && !p.stack.offset && !p.stack.bytes;
}
bool sameSlice(const RegisterSlice &a, const RegisterSlice &b) {
    return a.storage == b.storage && a.widthBits == b.widthBits && a.offsetBits == b.offsetBits &&
           a.zeroExtendsStorage == b.zeroExtendsStorage;
}
// Public models may be copied/modified independently of the builder. Validate
// the complete discriminated shape before evaluation or rendering can consume
// any operand, and never infer a missing operand from its zero identity.
void validateExpressionShape(const DataFlowTypedExpression &x, uint16_t storage) {
    using Kind = DataFlowTypedExpression::Kind;
    if (x.kind != Kind::MemoryLoad && !emptyMemory(x.memory))
        refuse(DecompileOutputStatus::InvalidBinding);
    if (x.kind != Kind::PairLow && x.kind != Kind::PairHigh && (x.third || x.pair != DataFlowPairKind::UnsignedMultiply))
        refuse(DecompileOutputStatus::InvalidBinding);
    switch (x.kind) {
    case Kind::MemoryLoad:
        if (!x.left || x.right || x.value || x.offsetBits || x.opcode != IntermediateOpcode::Load ||
            x.memory.address != x.left || x.memory.widthBits != x.widthBits || !x.memory.reads ||
            x.leaf != DataFlowLeafKind::Constant || x.constant || !x.display.empty())
            refuse(DecompileOutputStatus::InvalidBinding);
        return;
    case Kind::PairLow:
    case Kind::PairHigh:
        if (!x.left || !x.right || x.offsetBits || x.opcode != IntermediateOpcode::Copy ||
            x.pair > DataFlowPairKind::SignedDivide ||
            ((x.pair == DataFlowPairKind::UnsignedDivide || x.pair == DataFlowPairKind::SignedDivide) != (x.third != 0)))
            refuse(DecompileOutputStatus::InvalidBinding);
        break;
    case Kind::Leaf:
        if (x.left || x.right || x.opcode != IntermediateOpcode::Copy)
            refuse(DecompileOutputStatus::InvalidBinding);
        switch (x.leaf) {
        case DataFlowLeafKind::Register:
            if (!x.value || x.constant || !x.display.empty() || x.offsetBits >= storage ||
                x.widthBits > storage - x.offsetBits)
                refuse(DecompileOutputStatus::InvalidBinding);
            return;
        case DataFlowLeafKind::Constant:
        case DataFlowLeafKind::SymbolAddress:
        case DataFlowLeafKind::LiteralAddress:
        case DataFlowLeafKind::UnresolvedSymbol:
            if (x.value || x.offsetBits)
                refuse(DecompileOutputStatus::InvalidBinding);
            return;
        default:
            refuse(DecompileOutputStatus::InvalidBinding);
        }
    case Kind::Insert:
        if (x.opcode != IntermediateOpcode::Copy || !x.left || !x.right ||
            x.offsetBits >= storage || x.widthBits > storage - x.offsetBits)
            refuse(DecompileOutputStatus::InvalidBinding);
        break;
    case Kind::Operation: {
        if (!x.left || x.offsetBits)
            refuse(DecompileOutputStatus::InvalidBinding);
        bool binary = false;
        switch (x.opcode) {
        case IntermediateOpcode::Copy:
        case IntermediateOpcode::ZeroExtend:
        case IntermediateOpcode::SignExtend:
        case IntermediateOpcode::Negate:
        case IntermediateOpcode::Not:
            break;
        case IntermediateOpcode::Add:
        case IntermediateOpcode::Subtract:
        case IntermediateOpcode::Multiply:
        case IntermediateOpcode::And:
        case IntermediateOpcode::Or:
        case IntermediateOpcode::Xor:
        case IntermediateOpcode::ShiftLeft:
        case IntermediateOpcode::ShiftRight:
        case IntermediateOpcode::ArithmeticShiftRight:
            binary = true;
            break;
        default:
            refuse(DecompileOutputStatus::InvalidBinding);
        }
        if (binary != (x.right != 0))
            refuse(DecompileOutputStatus::InvalidBinding);
        break;
    }
    default:
        refuse(DecompileOutputStatus::InvalidBinding);
    }
    // These payloads belong only to leaves. Silently ignoring them would hide
    // contradictory ownership in an otherwise renderable operation/insert.
    if (x.leaf != DataFlowLeafKind::Constant || x.value || x.constant || !x.display.empty())
        refuse(DecompileOutputStatus::InvalidBinding);
}
void validateMemory(const DataFlowTypedModel &m, const DataFlowMemoryPlace &p,
                    size_t operation, Budget &b) {
    b.charge();
    const auto &s = source(m, m.operations[operation]);
    if (!p.address || p.address > m.expressions.size() ||
        m.expressions[p.address - 1].operation != operation || !width(p.widthBits) ||
        (!p.reads && !p.writes) || p.operand >= s.machine.operands.size() || p.operand >= 64)
        refuse(DecompileOutputStatus::InvalidBinding);
    const auto &operand = s.machine.operands[p.operand];
    const auto &decoded = operand.decoded;
    if (decoded.kind != OperandKind::Memory || operand.addressOnly ||
        !detail::DataFlowFlatMemorySegment(decoded, m.ir->architecture) ||
        decoded.widthBits != p.widthBits || decoded.addressWidthBits != p.addressBits ||
        (p.addressBits && p.addressBits != 16 && p.addressBits != 32 && p.addressBits != 64) ||
        (p.reads && (!OperandReads(decoded.access) || !s.machine.readsMemory)) ||
        (p.writes && (!OperandWrites(decoded.access) || !s.machine.writesMemory)))
        refuse(DecompileOutputStatus::InvalidBinding);
    auto memoryValue = [&](DecompileIRValueId value) {
        return value && value <= m.ir->values.size() && m.ir->values[value - 1].id == value &&
            m.ir->values[value - 1].memoryState && !m.ir->values[value - 1].flagState;
    };
    if (p.before != s.memoryInput || !memoryValue(p.before) ||
        (p.writes ? p.after != s.memoryOutput || !memoryValue(p.after) : p.after != 0))
        refuse(DecompileOutputStatus::InvalidBinding);
    b.charge(s.inputs.size() + s.outputs.size());
    if (std::find(s.inputs.begin(), s.inputs.end(), p.before) == s.inputs.end() ||
        (p.writes && std::find(s.outputs.begin(), s.outputs.end(), p.after) == s.outputs.end()))
        refuse(DecompileOutputStatus::InvalidBinding);
    if (p.stack.valid && (p.stack.bytes != p.widthBits / 8 ||
        p.stack.offset > INT64_MAX - static_cast<int64_t>(p.stack.bytes)))
        refuse(DecompileOutputStatus::InvalidBinding);
}
void validate(const DataFlowTypedModel &m, Budget &b) {
    b.charge();
    if (!m.ir || (m.ir->architecture != Arch::X86 && m.ir->architecture != Arch::X64) ||
        m.storageBits != (m.ir->architecture == Arch::X86 ? 32 : 64))
        refuse(DecompileOutputStatus::InvalidBinding);
    if (m.operations.size() > b.c.limits.operations ||
        m.expressions.size() > b.c.limits.expressions)
        refuse(DecompileOutputStatus::ModelLimit);
    measureModel(m, b);
    size_t expectedOperation = 0;
    for (size_t block = 0; block < m.ir->blocks.size(); ++block)
        for (size_t instruction = 0; instruction < m.ir->blocks[block].operations.size(); ++instruction) {
            b.charge();
            if (expectedOperation >= m.operations.size() || m.operations[expectedOperation].block != block ||
                m.operations[expectedOperation].instruction != instruction) refuse(DecompileOutputStatus::InvalidBinding);
            ++expectedOperation;
        }
    if (expectedOperation != m.operations.size()) refuse(DecompileOutputStatus::InvalidBinding);
    if (m.stackBlocks.size() != m.ir->blocks.size()) refuse(DecompileOutputStatus::InvalidBinding);
    // Exact operation offsets support witness validation without rescanning all
    // operations for every argument/predecessor/store.
    std::vector<size_t> operationOffsets;
    if(!m.snapshots.empty()) {
        b.bytes(plus(measureModel(m,b),times(m.ir->blocks.size()+1,sizeof(size_t))));
        operationOffsets.resize(m.ir->blocks.size()+1);
        for(size_t block=0;block<m.ir->blocks.size();++block)
            operationOffsets[block+1]=operationOffsets[block]+m.ir->blocks[block].operations.size();
    }
    for (size_t i = 0; i < m.flagProducers.size(); ++i) {
        const auto& flag = m.flagProducers[i]; b.charge();
        if (flag.operation >= m.operations.size() || flag.kind <= CmpKind::None || flag.kind > CmpKind::NegResult ||
            !flag.mask || (flag.mask & ~kX86TrackedFlags) || (flag.widthKnown && !width(flag.widthBits)))
            refuse(DecompileOutputStatus::InvalidBinding);
        const auto& original = source(m, m.operations[flag.operation]);
        auto spelling = original.machine.instructionText.substr(0,original.machine.instructionText.find(' '));
        std::transform(spelling.begin(),spelling.end(),spelling.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
        auto mnemonic = [&](const char* name) {
            const auto length = std::char_traits<char>::length(name);
            return spelling.size()==length && spelling.compare(0,length,name)==0;
        };
        const bool kindMatches = flag.kind == CmpKind::Cmp ? mnemonic("cmp") :
            flag.kind == CmpKind::TestZero || flag.kind == CmpKind::TestAnd ? mnemonic("test") :
            flag.kind == CmpKind::LogicResult ? mnemonic("and") || mnemonic("or") || mnemonic("xor") :
            flag.kind == CmpKind::AddResult ? mnemonic("add") : flag.kind == CmpKind::SubResult ? mnemonic("sub") :
            flag.kind == CmpKind::IncResult ? mnemonic("inc") : flag.kind == CmpKind::DecResult ? mnemonic("dec") : mnemonic("neg");
        if (!kindMatches || (flag.mask & kX86FlagPF)) refuse(DecompileOutputStatus::InvalidBinding);
        if (flag.widthKnown && (original.machine.operands.empty() || original.machine.operands[0].decoded.widthBits != flag.widthBits))
            refuse(DecompileOutputStatus::InvalidBinding);
        for (auto expression : {flag.left, flag.right, flag.result})
            if (expression && (expression > m.expressions.size() || m.expressions[expression - 1].operation != flag.operation))
                refuse(DecompileOutputStatus::InvalidBinding);
        if (i && m.flagProducers[i - 1].operation >= flag.operation) refuse(DecompileOutputStatus::InvalidBinding);
    }
    for (const auto& snapshot : m.snapshots) {
        b.charge(snapshot.role.size());
        if (!snapshot.role.empty() && !roleValid(snapshot.role)) refuse(DecompileOutputStatus::InvalidBinding);
        b.charge();
        if (snapshot.operation >= m.operations.size() || !width(snapshot.widthBits) ||
            snapshot.kind > DataFlowSnapshotUse::Kind::Unknown)
            refuse(DecompileOutputStatus::InvalidBinding);
        const auto& owner = m.operations[snapshot.operation];
        const auto& original = source(m, owner);
        if (snapshot.kind == DataFlowSnapshotUse::Kind::Register) {
            bool found = false;
            for (const auto& input : original.callInputs) {
                b.charge();
                found |= input.argument && snapshot.value == input.before &&
                    sameSlice(snapshot.reg, input.slice);
            }
            if (!found || snapshot.expression || snapshot.memory || snapshot.stack.valid ||
                !snapshot.value || snapshot.value > m.ir->values.size() ||
                !snapshot.stores.empty() || !snapshot.predecessors.empty())
                refuse(DecompileOutputStatus::InvalidBinding);
        } else if (snapshot.kind == DataFlowSnapshotUse::Kind::Expression) {
            if (!snapshot.expression || snapshot.expression > m.expressions.size() ||
                m.expressions[snapshot.expression - 1].operation != snapshot.operation ||
                snapshot.value || snapshot.memory || snapshot.stack.valid ||
                !snapshot.stores.empty() || !snapshot.predecessors.empty())
                refuse(DecompileOutputStatus::InvalidBinding);
        } else if (snapshot.kind == DataFlowSnapshotUse::Kind::Stack) {
            if (!snapshot.stack.valid || snapshot.stack.bytes != snapshot.widthBits / 8 ||
                !owner.stackStateCaptured || snapshot.stack.generation != owner.stackMemoryBefore ||
                !snapshot.memory || snapshot.memory != original.memoryInput ||
                snapshot.expression || snapshot.value || snapshot.stores.empty() ||
                snapshot.stack.offset > INT64_MAX - snapshot.stack.bytes)
                refuse(DecompileOutputStatus::InvalidBinding);
            auto store = [&](const DataFlowStoreWitness& w) {
                b.charge();
                if (!w.stack.valid || w.block >= m.ir->blocks.size() ||
                    w.instruction >= m.ir->blocks[w.block].operations.size() ||
                    w.stack.root != snapshot.stack.root || w.stack.offset != snapshot.stack.offset ||
                    w.stack.bytes != snapshot.stack.bytes)
                    refuse(DecompileOutputStatus::InvalidBinding);
                const auto& producer = m.ir->blocks[w.block].operations[w.instruction];
                const auto& capture = m.operations[operationOffsets[w.block]+w.instruction];
                if(!capture.stackStateCaptured || w.stack.generation != capture.stackMemoryAfter)
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (!producer.machine.writesMemory || !producer.memoryOutput)
                    refuse(DecompileOutputStatus::InvalidBinding);
            };
            for (const auto& witness : snapshot.stores) store(witness);
            // Each path must encounter a listed reaching definition before an
            // entry or an invalidating memory barrier. A store from a sibling
            // predecessor is not evidence for this path. Traversal is bounded
            // by the existing model/work budgets, including empty blocks.
            auto reaching = [&](size_t block, size_t before, const std::vector<DataFlowStoreWitness>& definitions) {
                const size_t scratch = plus(times(m.ir->blocks.size(),sizeof(uint8_t)+sizeof(size_t)),
                    times(definitions.size(),sizeof(uint8_t)));
                b.bytes(plus(measureModel(m,b),scratch));
                std::vector<uint8_t> visited(m.ir->blocks.size()),seen(definitions.size());
                std::vector<size_t> pending; pending.reserve(m.ir->blocks.size());
                auto scan = [&](size_t at, size_t end) {
                    for (size_t instruction=end;instruction>0;--instruction) {
                        b.charge();
                        for(size_t d=0;d<definitions.size();++d) {
                            b.charge();
                            if(definitions[d].block==at && definitions[d].instruction==instruction-1) {seen[d]=1;return;}
                        }
                        const auto& machine=m.ir->blocks[at].operations[instruction-1].machine;
                        const auto& observed=m.operations[operationOffsets[at]+instruction-1];
                        if(machine.unknownMemoryEffects) refuse(DecompileOutputStatus::InvalidBinding);
                        for(size_t e=0;e<observed.effectCount;++e) {
                            const auto& effect=observed.effects[e];
                            if(effect.kind!=DataFlowTypedEffect::Kind::Memory)continue;
                            const auto& write=effect.memory.stack;
                            if(write.offset>INT64_MAX-write.bytes)refuse(DecompileOutputStatus::InvalidBinding);
                            if(!write.valid || (write.root==snapshot.stack.root &&
                                write.offset<snapshot.stack.offset+snapshot.stack.bytes &&
                                snapshot.stack.offset<write.offset+write.bytes)) refuse(DecompileOutputStatus::InvalidBinding);
                        }
                    }
                    const auto& predecessors=m.ir->blocks[at].predecessors;
                    if(predecessors.empty())refuse(DecompileOutputStatus::InvalidBinding);
                    for(auto predecessor:predecessors) {
                        b.charge();if(predecessor>=visited.size())refuse(DecompileOutputStatus::InvalidBinding);
                        if(!visited[predecessor]){visited[predecessor]=1;pending.push_back(predecessor);}
                    }
                };
                scan(block,before);
                for(size_t cursor=0;cursor<pending.size();++cursor) {
                    const auto at=pending[cursor];scan(at,m.ir->blocks[at].operations.size());
                }
                if(std::find(seen.begin(),seen.end(),uint8_t{0})!=seen.end())refuse(DecompileOutputStatus::InvalidBinding);
            };
            reaching(owner.block,owner.instruction,snapshot.stores);
            if (!snapshot.predecessors.empty()) {
                const auto& expected = m.ir->blocks[owner.block].predecessors;
                if (snapshot.predecessors.size() != expected.size()) refuse(DecompileOutputStatus::InvalidBinding);
                for (size_t p = 0; p < snapshot.predecessors.size(); ++p) {
                    const auto& witness = snapshot.predecessors[p];
                    b.charge();
                    if (witness.predecessor != expected[p] || !witness.stack.valid || witness.stores.empty() ||
                        witness.stack.root != snapshot.stack.root || witness.stack.offset != snapshot.stack.offset ||
                        witness.stack.bytes != snapshot.stack.bytes)
                        refuse(DecompileOutputStatus::InvalidBinding);
                    if(witness.predecessor >= m.stackBlocks.size() || !m.stackBlocks[witness.predecessor].captured ||
                        witness.stack.generation != m.stackBlocks[witness.predecessor].after)
                        refuse(DecompileOutputStatus::InvalidBinding);
                    for (const auto& definition : witness.stores) store(definition);
                    reaching(witness.predecessor,m.ir->blocks[witness.predecessor].operations.size(),witness.stores);
                }
            }
        } else if (snapshot.expression || snapshot.value || snapshot.memory || snapshot.stack.valid ||
                   !snapshot.stores.empty() || !snapshot.predecessors.empty())
            refuse(DecompileOutputStatus::InvalidBinding);
    }
    for (size_t i = 0; i < m.expressions.size(); ++i) {
        b.charge();
        const auto &x = m.expressions[i];
        if (!width(x.widthBits) || x.operation >= m.operations.size())
            refuse(DecompileOutputStatus::InvalidBinding);
        validateExpressionShape(x, m.storageBits);
        if (i && x.operation < m.expressions[i - 1].operation)
            refuse(DecompileOutputStatus::InvalidBinding);
        const auto &op = source(m, m.operations[x.operation]);
        if (x.kind == DataFlowTypedExpression::Kind::Leaf) {
            if (x.leaf == DataFlowLeafKind::Register) {
                b.charge(op.inputs.size());
                if (std::find(op.inputs.begin(), op.inputs.end(), x.value) == op.inputs.end())
                    refuse(DecompileOutputStatus::InvalidBinding);
                bool found = false;
                for (const auto &r : op.registers) {
                    b.charge();
                    found |= r.input == x.value && r.input != 0 &&
                             (r.reads || r.preservesUnwrittenBits) &&
                             r.slice.offsetBits <= x.offsetBits &&
                             x.offsetBits + x.widthBits <= r.slice.offsetBits + r.slice.widthBits;
                }
                // A preserved full storage read can use the partial destination binding.
                if (!found && x.widthBits == m.storageBits && x.offsetBits == 0)
                    for (const auto &r : op.registers) {
                        b.charge();
                        found |= r.input == x.value && r.input != 0 && r.preservesUnwrittenBits;
                    }
                if (!found || x.value > m.ir->values.size() ||
                    m.ir->values[x.value - 1].id != x.value ||
                    !m.ir->values[x.value - 1].hasRegisterLocation ||
                    m.ir->values[x.value - 1].memoryState || m.ir->values[x.value - 1].flagState)
                    refuse(DecompileOutputStatus::InvalidBinding);
            } else if (x.value)
                refuse(DecompileOutputStatus::InvalidBinding);
        } else {
            if (!x.left || x.left > i || x.right > i || x.third > i ||
                m.expressions[x.left - 1].operation != x.operation ||
                (x.right && m.expressions[x.right - 1].operation != x.operation) ||
                (x.third && m.expressions[x.third - 1].operation != x.operation))
                refuse(DecompileOutputStatus::InvalidBinding);
        }
        if (x.kind == DataFlowTypedExpression::Kind::MemoryLoad)
            validateMemory(m, x.memory, x.operation, b);
    }
    size_t expressionIndex = 0, producerIndex = 0;
    for (const auto &x : m.operations) {
        b.charge();
        const auto &s = source(m, x);
        const size_t operationIndex = static_cast<size_t>(&x - m.operations.data());
        if (x.stackStateCaptured && (!m.stackBlocks[x.block].captured ||
            (!x.instruction && x.stackMemoryBefore != m.stackBlocks[x.block].before) ||
            (x.instruction + 1 == m.ir->blocks[x.block].operations.size() && x.stackMemoryAfter != m.stackBlocks[x.block].after)))
            refuse(DecompileOutputStatus::InvalidBinding);
        if(x.stackStateCaptured && operationIndex && m.operations[operationIndex-1].block==x.block &&
            (!m.operations[operationIndex-1].stackStateCaptured || x.stackMemoryBefore!=m.operations[operationIndex-1].stackMemoryAfter))
            refuse(DecompileOutputStatus::InvalidBinding);
        const bool ownsFlags = producerIndex < m.flagProducers.size() && m.flagProducers[producerIndex].operation == operationIndex;
        if (ownsFlags) {
            for (size_t bit=0;bit<5;++bit)
                if ((m.flagProducers[producerIndex].mask & (1u<<bit)) && x.flagsAfter[bit] != producerIndex+1)
                    refuse(DecompileOutputStatus::InvalidBinding);
            ++producerIndex;
        }
        DataFlowFlagSlots expectedBefore{};
        if (operationIndex && m.operations[operationIndex - 1].block == x.block)
            expectedBefore = m.operations[operationIndex - 1].flagsAfter;
        if (x.flagsBefore != expectedBefore) refuse(DecompileOutputStatus::InvalidBinding);
        for (size_t flag = 0; flag < x.flagsAfter.size(); ++flag) {
            const auto id = x.flagsAfter[flag];
            if (!id) continue;
            if (id > m.flagProducers.size() || !(m.flagProducers[id - 1].mask & (1u << flag)) ||
                m.flagProducers[id - 1].operation > operationIndex ||
                (id != x.flagsBefore[flag] && m.flagProducers[id - 1].operation != operationIndex))
                refuse(DecompileOutputStatus::InvalidBinding);
        }
        uint64_t memoryReads = 0;
        while (expressionIndex < m.expressions.size() && m.expressions[expressionIndex].operation == static_cast<size_t>(&x - m.operations.data())) {
            b.charge();
            const auto &e = m.expressions[expressionIndex++];
            if (e.kind == DataFlowTypedExpression::Kind::MemoryLoad) {
                const auto bit = uint64_t{1} << e.memory.operand;
                // A machine operand has one pre-state observation, even if
                // several expressions use it. Duplicate nodes repeat callbacks.
                if (memoryReads & bit) refuse(DecompileOutputStatus::InvalidBinding);
                memoryReads |= bit;
            }
        }
        if (x.pending > DataFlowPendingKind::Binding) refuse(DecompileOutputStatus::InvalidBinding);
        if (x.recoveredExpression != (!s.machine.typedOperandsAvailable || s.optimizationBarrier))
            refuse(DecompileOutputStatus::InvalidBinding);
        if (x.payload > DataFlowTypedOperation::Payload::Snapshot ||
            x.effectCount > x.effects.size() ||
            (x.payload == DataFlowTypedOperation::Payload::Scalar && x.converted != (x.effectCount != 0)) ||
            (x.payload != DataFlowTypedOperation::Payload::Scalar && (!x.converted || x.effectCount)))
            refuse(DecompileOutputStatus::InvalidBinding);
        if ((x.payload == DataFlowTypedOperation::Payload::Call) != x.call.has_value() ||
            (x.payload == DataFlowTypedOperation::Payload::Consumer) != x.consumer.has_value())
            refuse(DecompileOutputStatus::InvalidBinding);
        for (const auto &display : x.memoryDisplay) {
            b.charge();
            if (display.operand >= s.machine.operands.size() ||
                s.machine.operands[display.operand].decoded.kind != OperandKind::Memory)
                refuse(DecompileOutputStatus::InvalidBinding);
        }
        if (!x.converted) continue;
        if (x.payload == DataFlowTypedOperation::Payload::Call) {
            const auto& call = *x.call;
            b.charge(call.callableRole.size()+call.resultRole.size()+call.argumentWidths.size());
            const bool documented = !call.callableRole.empty();
            if (documented) {
                if (!roleValid(call.callableRole) || !roleValid(call.resultRole) ||
                    call.abi != DecompileABI::Win64 || m.storageBits != 64 ||
                    (call.resultRoleBits != 32 && call.resultRoleBits != 64) ||
                    call.argumentWidths.size() != call.arguments.size() || call.arguments.size()>16)
                    refuse(DecompileOutputStatus::InvalidBinding);
            } else if (!call.argumentWidths.empty() || !call.resultRole.empty() || call.resultRoleBits)
                refuse(DecompileOutputStatus::InvalidBinding);
            if (s.machine.opcode != IntermediateOpcode::Call || !s.optimizationBarrier ||
                !s.machine.unknownRegisterEffects || !s.machine.unknownMemoryEffects || !s.machine.unknownFlagEffects ||
                call.abi != m.ir->abi || call.returnBits != m.storageBits ||
                call.noReturn != s.noReturnCall ||
                call.memoryBefore != s.memoryInput || call.memoryAfter != s.memoryOutput ||
                call.flagsBefore != s.flagsInput || call.flagsAfter != s.flagsOutput ||
                call.kind > DataFlowCallTargetKind::Unknown ||
                call.arguments.size() > (m.storageBits == 32 ? 8 : m.ir->abi == DecompileABI::SysV64 ? 22 : 20) ||
                ((!call.recoverArguments || m.ir->abi == DecompileABI::Unknown || call.lightweight) && !call.arguments.empty()) ||
                !call.result || call.result > m.ir->values.size())
                refuse(DecompileOutputStatus::InvalidBinding);
            const auto& value = m.ir->values[call.result - 1];
            if (x.machineEffectsKnown ||
                (call.contradictoryTarget && (!call.lightweight || call.kind != DataFlowCallTargetKind::Unknown ||
                    !s.directCalleeValid || s.directCallee == call.observedLegacyTarget)) ||
                (!call.lightweight && (call.contradictoryTarget || call.observedLegacyTarget)))
                refuse(DecompileOutputStatus::InvalidBinding);
            if (value.id != call.result || value.kind != DecompileIRValueKind::Undefined ||
                !value.origin.valid || value.origin.va != x.origin.va || !value.hasRegisterLocation ||
                value.location.storage != (m.storageBits == 32 ? "eax" : "rax") ||
                std::find(s.outputs.begin(), s.outputs.end(), call.result) == s.outputs.end())
                refuse(DecompileOutputStatus::InvalidBinding);
            if (call.kind == DataFlowCallTargetKind::Direct) {
                if (!call.targetValid || !s.directCalleeValid || call.target != s.directCallee ||
                    call.indirect || call.contradictoryTarget)
                    refuse(DecompileOutputStatus::InvalidBinding);
            } else if (call.kind == DataFlowCallTargetKind::ImportSlot) {
                if (!call.targetValid || s.directCalleeValid || call.provider.empty() || call.indirect)
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (s.machine.operands.empty()) refuse(DecompileOutputStatus::InvalidBinding);
                const auto& memory = s.machine.operands[0].decoded;
                if (memory.kind != OperandKind::Memory || !memory.displacementValid || !memory.indexRegister.empty())
                    refuse(DecompileOutputStatus::InvalidBinding);
                uint64_t address = static_cast<uint64_t>(memory.displacement);
                if (memory.pcRelative || memory.baseRegister == "rip" || memory.baseRegister == "eip") {
                    if (s.machine.sourceVA > UINT64_MAX - s.machine.sourceLength) refuse(DecompileOutputStatus::InvalidBinding);
                    const auto next = s.machine.sourceVA + s.machine.sourceLength;
                    const auto magnitude = memory.displacement < 0 ? uint64_t(-(memory.displacement + 1)) + 1 : uint64_t(memory.displacement);
                    if (memory.displacement < 0 ? next < magnitude : next > UINT64_MAX - magnitude) refuse(DecompileOutputStatus::InvalidBinding);
                    address = memory.displacement < 0 ? next - magnitude : next + magnitude;
                } else if (!memory.baseRegister.empty()) refuse(DecompileOutputStatus::InvalidBinding);
                if (call.target != address) refuse(DecompileOutputStatus::InvalidBinding);
            } else if (call.kind == DataFlowCallTargetKind::Indirect) {
                if (call.targetValid || s.directCalleeValid || !call.indirect || call.indirect > m.expressions.size() ||
                    m.expressions[call.indirect - 1].operation != static_cast<size_t>(&x - m.operations.data()))
                    refuse(DecompileOutputStatus::InvalidBinding);
            } else if (call.targetValid || call.indirect) refuse(DecompileOutputStatus::InvalidBinding);
            const char* win[] = {"rcx","rdx","r8","r9"};
            const char* sysv[] = {"rdi","rsi","rdx","rcx","r8","r9"};
            const size_t registerCount = call.abi == DecompileABI::SysV64 ? 6 : 4;
            size_t previousPush = operationIndex;
            const DataFlowStackCoordinate* previousStack = nullptr;
            size_t previousStackArgument = 0;
            for (size_t argument = 0; argument < call.arguments.size(); ++argument) {
                const auto id = call.arguments[argument];
                b.charge();
                if (!id || id > m.snapshots.size() || m.snapshots[id - 1].operation > static_cast<size_t>(&x - m.operations.data()))
                    refuse(DecompileOutputStatus::InvalidBinding);
                const auto& use = m.snapshots[id - 1];
                if (documented && (!roleValid(use.role) || !width(call.argumentWidths[argument]) ||
                    call.argumentWidths[argument]>use.widthBits))
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (m.storageBits == 64) {
                    if (use.operation != operationIndex) refuse(DecompileOutputStatus::InvalidBinding);
                    if (argument < registerCount) {
                        if (use.kind != DataFlowSnapshotUse::Kind::Register || use.reg.storage !=
                            (call.abi == DecompileABI::SysV64 ? sysv[argument] : win[argument]))
                            refuse(DecompileOutputStatus::InvalidBinding);
                    } else if (use.kind != DataFlowSnapshotUse::Kind::Unknown) {
                        if (use.kind != DataFlowSnapshotUse::Kind::Stack ||
                            (previousStack && (use.stack.root != previousStack->root ||
                            use.stack.generation != previousStack->generation ||
                            previousStack->offset > INT64_MAX-static_cast<int64_t>(8*(argument-previousStackArgument)) ||
                            use.stack.offset != previousStack->offset+static_cast<int64_t>(8*(argument-previousStackArgument)))))
                            refuse(DecompileOutputStatus::InvalidBinding);
                        previousStack = &use.stack;
                        previousStackArgument = argument;
                    }
                } else {
                    const auto& producer = m.operations[use.operation];
                    if (producer.block != x.block || use.operation >= previousPush ||
                        source(m,producer).machine.instructionText.rfind("push",0) != 0 ||
                        (use.kind != DataFlowSnapshotUse::Kind::Expression && use.kind != DataFlowSnapshotUse::Kind::Unknown))
                        refuse(DecompileOutputStatus::InvalidBinding);
                    previousPush = use.operation;
                }
            }
            continue;
        }
        if (x.payload == DataFlowTypedOperation::Payload::Consumer) {
            const auto& consumer = *x.consumer;
            const auto& predicate = consumer.predicate;
            auto mnemonic = s.machine.instructionText.substr(0,s.machine.instructionText.find(' '));
            std::transform(mnemonic.begin(),mnemonic.end(),mnemonic.begin(),[](unsigned char c){return static_cast<char>(std::tolower(c));});
            if (consumer.kind == DataFlowPredicateConsumer::Kind::Set) {
                if (mnemonic.rfind("set",0)!=0) refuse(DecompileOutputStatus::InvalidBinding);
                mnemonic = "j" + mnemonic.substr(3);
            } else if (consumer.kind == DataFlowPredicateConsumer::Kind::Move) {
                if (mnemonic.rfind("cmov",0)!=0) refuse(DecompileOutputStatus::InvalidBinding);
                mnemonic = "j" + mnemonic.substr(4);
            }
            if (consumer.kind > DataFlowPredicateConsumer::Kind::Move || predicate.condition > DataFlowCondition::NP ||
                predicate.condition != DecodeDataFlowCondition(mnemonic) ||
                predicate.required != DataFlowConditionFlags(predicate.condition) || predicate.flags != x.flagsBefore)
                refuse(DecompileOutputStatus::InvalidBinding);
            if (!consumer.bindingKnown) {
                if (consumer.kind == DataFlowPredicateConsumer::Kind::Branch || consumer.output || consumer.oldValue ||
                    consumer.selected || !consumer.destination.storage.empty() || !emptyMemory(consumer.memory) ||
                    !x.recoveredExpression) refuse(DecompileOutputStatus::InvalidBinding);
            } else if (consumer.kind == DataFlowPredicateConsumer::Kind::Branch) {
                if (s.machine.opcode != IntermediateOpcode::Branch || consumer.output || consumer.oldValue || consumer.selected ||
                    !consumer.destination.storage.empty() || !emptyMemory(consumer.memory))
                    refuse(DecompileOutputStatus::InvalidBinding);
            } else if (consumer.memory.writes) {
                if (consumer.kind != DataFlowPredicateConsumer::Kind::Set || consumer.output || consumer.oldValue || consumer.selected ||
                    !consumer.destination.storage.empty()) refuse(DecompileOutputStatus::InvalidBinding);
                validateMemory(m, consumer.memory, operationIndex, b);
            } else {
                bool bound = false;
                for (const auto& binding : s.registers) {
                    b.charge();
                    bound |= binding.writes && binding.output == consumer.output && sameSlice(binding.slice, consumer.destination) &&
                        binding.input == consumer.oldValue;
                }
                if (!bound || !consumer.output || consumer.output > m.ir->values.size() || !emptyMemory(consumer.memory))
                    refuse(DecompileOutputStatus::InvalidBinding);
                const auto& value = m.ir->values[consumer.output - 1];
                if (value.kind != (consumer.kind == DataFlowPredicateConsumer::Kind::Move ? DecompileIRValueKind::Predicated : DecompileIRValueKind::InstructionResult))
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (consumer.kind == DataFlowPredicateConsumer::Kind::Move && !consumer.oldValue)
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (consumer.selected && (consumer.selected > m.expressions.size() || m.expressions[consumer.selected - 1].operation != operationIndex))
                    refuse(DecompileOutputStatus::InvalidBinding);
                if (consumer.kind == DataFlowPredicateConsumer::Kind::Set && consumer.selected)
                    refuse(DecompileOutputStatus::InvalidBinding);
            }
            continue;
        }
        if (x.payload == DataFlowTypedOperation::Payload::Flags) {
            if (!ownsFlags)
                refuse(DecompileOutputStatus::InvalidBinding);
            continue;
        }
        if (x.payload == DataFlowTypedOperation::Payload::Snapshot) {
            if (s.machine.instructionText.rfind("push", 0) != 0 || !s.machine.writesMemory)
                refuse(DecompileOutputStatus::InvalidBinding);
            continue;
        }
        if (x.machineEffectsKnown == s.optimizationBarrier)
            refuse(DecompileOutputStatus::InvalidBinding);
        for (const auto &r : s.registers) {
            b.charge();
            if (!r.writes) continue;
            bool represented = false;
            for (size_t e = 0; e < x.effectCount; ++e)
                represented |= x.effects[e].kind == DataFlowTypedEffect::Kind::Register && x.effects[e].output == r.output;
            if (!represented) refuse(DecompileOutputStatus::InvalidBinding);
        }
        for (size_t operand = 0; operand < s.machine.operands.size(); ++operand) {
            b.charge();
            const auto &d = s.machine.operands[operand];
            if (d.decoded.kind != OperandKind::Memory || d.addressOnly) continue;
            if (OperandReads(d.decoded.access) && (operand >= 64 || !(memoryReads & (uint64_t{1} << operand))))
                refuse(DecompileOutputStatus::InvalidBinding);
            if (OperandWrites(d.decoded.access)) {
                bool represented = false;
                for (size_t e = 0; e < x.effectCount; ++e)
                    represented |= x.effects[e].kind == DataFlowTypedEffect::Kind::Memory && x.effects[e].memory.operand == operand;
                if (!represented) refuse(DecompileOutputStatus::InvalidBinding);
            }
        }
        uint64_t memoryWrites = 0;
        for (size_t effectIndex = 0; effectIndex < x.effectCount; ++effectIndex) {
            b.charge();
            const auto &effect = x.effects[effectIndex];
            if (!effect.expression || effect.expression > m.expressions.size() ||
                m.expressions[effect.expression - 1].operation != static_cast<size_t>(&x - m.operations.data()))
                refuse(DecompileOutputStatus::InvalidBinding);
            if (effect.kind == DataFlowTypedEffect::Kind::Memory) {
                if (effect.output || !effect.memory.writes ||
                    !effect.destination.name.empty() || !effect.destination.storage.empty() ||
                    effect.destination.widthBits || effect.destination.offsetBits ||
                    effect.destination.zeroExtendsStorage || effect.destination.constantZero ||
                    effect.destination.discardWrites)
                    refuse(DecompileOutputStatus::InvalidBinding);
                validateMemory(m, effect.memory, static_cast<size_t>(&x - m.operations.data()), b);
                const auto bit = uint64_t{1} << effect.memory.operand;
                if (memoryWrites & bit) refuse(DecompileOutputStatus::InvalidBinding);
                memoryWrites |= bit;
                continue;
            }
            if (effect.kind != DataFlowTypedEffect::Kind::Register || !emptyMemory(effect.memory) ||
                !width(effect.destination.widthBits) || effect.destination.offsetBits >= m.storageBits ||
                effect.destination.widthBits > m.storageBits - effect.destination.offsetBits ||
                !effect.output || effect.output > m.ir->values.size())
                refuse(DecompileOutputStatus::InvalidBinding);
            b.charge(s.outputs.size());
            if (std::find(s.outputs.begin(), s.outputs.end(), effect.output) == s.outputs.end())
                refuse(DecompileOutputStatus::InvalidBinding);
            const auto &v = m.ir->values[effect.output - 1];
            if (v.id != effect.output || v.kind != DecompileIRValueKind::InstructionResult ||
                !v.origin.valid || v.origin.va != x.origin.va || !v.hasRegisterLocation ||
                v.location.storage != effect.destination.storage)
                refuse(DecompileOutputStatus::InvalidBinding);
            bool found = false;
            for (const auto &r : s.registers) {
                b.charge();
                found |= r.writes && r.output == effect.output && sameSlice(r.slice, effect.destination);
            }
            if (!found || (effectIndex && effect.output == x.effects[0].output))
                refuse(DecompileOutputStatus::InvalidBinding);
        }
    }
}
uint64_t calculate(const DataFlowTypedExpression &x, uint64_t a, uint64_t c, uint16_t storage) {
    const auto w = x.widthBits;
    const auto m = mask(w);
    uint64_t v = 0;
    if (x.kind == DataFlowTypedExpression::Kind::Insert) {
        const uint64_t field = m << x.offsetBits;
        return ((a & ~field) | ((c & m) << x.offsetBits)) & mask(storage);
    }
    switch (x.opcode) {
    case IntermediateOpcode::Copy:
    case IntermediateOpcode::ZeroExtend:
        v = a;
        break;
    case IntermediateOpcode::SignExtend:
        v = extend(a, w);
        return v;
    case IntermediateOpcode::Add:
        v = a + c;
        break;
    case IntermediateOpcode::Subtract:
        v = a - c;
        break;
    case IntermediateOpcode::Multiply:
        v = a * c;
        break;
    case IntermediateOpcode::And:
        v = a & c;
        break;
    case IntermediateOpcode::Or:
        v = a | c;
        break;
    case IntermediateOpcode::Xor:
        v = a ^ c;
        break;
    case IntermediateOpcode::Not:
        v = ~a;
        break;
    case IntermediateOpcode::Negate:
        v = 0 - a;
        break;
    case IntermediateOpcode::ShiftLeft:
        v = (a & m) << (c & (w == 64 ? 63 : 31));
        break;
    case IntermediateOpcode::ShiftRight:
        v = (a & m) >> (c & (w == 64 ? 63 : 31));
        break;
    case IntermediateOpcode::ArithmeticShiftRight: {
        const auto n = c & (w == 64 ? 63 : 31);
        const auto signedBits = extend(a, w);
        v = signedBits >> n;
        if (n && (signedBits >> 63))
            v |= UINT64_MAX << (64 - n);
        break;
    }
    default:
        refuse(DecompileOutputStatus::InvalidBinding);
    }
    return v & m;
}

std::optional<bool> flagValue(const DataFlowFlagProducer& producer, X86Flag flag,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& read) {
    if (!producer.widthKnown || !width(producer.widthBits) || flag == X86Flag::Parity ||
        !(producer.mask & X86FlagBit(flag))) return std::nullopt;
    const auto bits = mask(producer.widthBits), sign = uint64_t{1} << (producer.widthBits - 1);
    auto get = [&](DataFlowExpressionId id) -> std::optional<uint64_t> {
        const auto value = id && read ? read(id) : std::nullopt;
        return value ? std::optional<uint64_t>(*value & bits) : std::nullopt;
    };
    auto a = get(producer.left), b = get(producer.right), r = get(producer.result);
    switch (producer.kind) {
    case CmpKind::Cmp: if (a && b) r = (*a - *b) & bits; break;
    case CmpKind::TestZero: r = a; break;
    case CmpKind::TestAnd: if (a && b) r = *a & *b; break;
    default: break;
    }
    if (!r) return std::nullopt;
    if (flag == X86Flag::Zero) return *r == 0;
    if (flag == X86Flag::Sign) return (*r & sign) != 0;
    if (producer.kind == CmpKind::TestZero || producer.kind == CmpKind::TestAnd || producer.kind == CmpKind::LogicResult)
        return false;
    if (!a) return std::nullopt;
    if (flag == X86Flag::Carry) {
        if (producer.kind == CmpKind::Cmp || producer.kind == CmpKind::SubResult) return b ? std::optional<bool>(*a < *b) : std::nullopt;
        if (producer.kind == CmpKind::AddResult) return *r < *a;
        if (producer.kind == CmpKind::NegResult) return *a != 0;
        return std::nullopt;
    }
    if (producer.kind == CmpKind::IncResult) return *a == sign - 1;
    if (producer.kind == CmpKind::DecResult) return *a == sign;
    if (producer.kind == CmpKind::NegResult) return *a == sign;
    if (!b) return std::nullopt;
    if (producer.kind == CmpKind::AddResult) return ((~(*a ^ *b) & (*a ^ *r)) & sign) != 0;
    if (producer.kind == CmpKind::Cmp || producer.kind == CmpKind::SubResult) return (((*a ^ *b) & (*a ^ *r)) & sign) != 0;
    return std::nullopt;
}
bool conditionValue(DataFlowCondition code, const std::array<bool,5>& f) {
    using C = DataFlowCondition;
    const bool cf=f[0], zf=f[1], sf=f[2], of=f[3], pf=f[4];
    switch (code) {
    case C::E:return zf; case C::NE:return !zf; case C::A:return !cf && !zf; case C::AE:return !cf;
    case C::B:return cf; case C::BE:return cf || zf; case C::G:return !zf && sf == of;
    case C::GE:return sf == of; case C::L:return sf != of; case C::LE:return zf || sf != of;
    case C::S:return sf; case C::NS:return !sf; case C::O:return of; case C::NO:return !of;
    case C::P:return pf; case C::NP:return !pf; default:return false;
    }
}
struct PairValue { uint64_t low = 0, high = 0; bool trap = false; };
PairValue pairValue(DataFlowPairKind kind, uint16_t bits, uint64_t low,
                    uint64_t high, uint64_t source, Budget &budget) {
    const uint64_t m = mask(bits);
    low &= m; high &= m; source &= m;
    const bool divide = kind == DataFlowPairKind::UnsignedDivide || kind == DataFlowPairKind::SignedDivide;
    const bool signedValue = kind == DataFlowPairKind::SignedMultiply || kind == DataFlowPairKind::SignedDivide;
    if (!divide) {
        PairValue value;
        if (bits < 64) {
            const uint64_t product = low * source;
            value.low = product & m; value.high = (product >> bits) & m;
        } else {
            // Portable bounded double-width multiplication, never signed UB.
            for (unsigned bit = 0; bit < 64; ++bit) {
                budget.charge();
                if (!(source & (uint64_t{1} << bit))) continue;
                const uint64_t part = low << bit;
                const auto before = value.low; value.low += part;
                value.high += (bit ? low >> (64 - bit) : 0) + (value.low < before);
            }
        }
        if (signedValue) value.high = (value.high - ((low >> (bits - 1)) ? source : 0) -
                                                     ((source >> (bits - 1)) ? low : 0)) & m;
        return value;
    }
    if (!source) return {0, 0, true};
    const bool negativeDividend = signedValue && (high >> (bits - 1));
    const bool negativeDivisor = signedValue && (source >> (bits - 1));
    if (negativeDividend) { low = (uint64_t{0} - low) & m; high = (~high + (low == 0)) & m; }
    if (negativeDivisor) source = (uint64_t{0} - source) & m;
    // If the high half already reaches the divisor, even an unsigned quotient
    // exceeds one result register. Signed range is checked separately below.
    if (high >= source) return {0, 0, true};
    uint64_t quotient = 0, remainder = high;
    for (unsigned bit = bits; bit-- > 0;) {
        budget.charge();
        const bool carry = (remainder >> (bits - 1)) != 0;
        remainder = ((remainder << 1) | ((low >> bit) & 1)) & m;
        if (carry || remainder >= source) {
            remainder = (remainder - source) & m;
            quotient |= uint64_t{1} << bit;
        }
    }
    if (signedValue) {
        const bool negativeQuotient = negativeDividend != negativeDivisor;
        const uint64_t maximum = (uint64_t{1} << (bits - 1)) - (negativeQuotient ? 0 : 1);
        if (quotient > maximum) return {0, 0, true};
        if (negativeQuotient) quotient = (uint64_t{0} - quotient) & m;
        if (negativeDividend) remainder = (uint64_t{0} - remainder) & m;
    }
    return {quotient, remainder, false};
}
} // namespace
namespace detail {
size_t ValidateDataFlowTypedModel(const DataFlowTypedModel& model, const DataFlowTypedControl& control, size_t* work) {
    Budget budget{control}; validate(model, budget); const auto bytes=measureModel(model, budget);
    if(work)*work=budget.work;
    return bytes;
}
DataFlowTypedBuilder::DataFlowTypedBuilder(std::shared_ptr<const DecompileIRFunction> ir,
                                           const DataFlowTypedControl &c)
    : control_(c) {
    model.ir = std::move(ir);
    model.storageBits = model.ir->architecture == Arch::X86 ? 32 : 64;
    Budget b{control_};
    b.bytes(times(model.ir->blocks.size(), sizeof(DataFlowTypedModel::StackBlockState)));
    model.stackBlocks.resize(model.ir->blocks.size());
    bytes_ = measureModel(model, b);
    work_ = b.work;
}
void DataFlowTypedBuilder::charge(size_t n) {
    if (control_.cancelled && control_.cancelled())
        refuse(DecompileOutputStatus::Cancelled);
    if (n > control_.limits.work - work_)
        refuse(DecompileOutputStatus::ModelLimit);
    work_ += n;
}
void DataFlowTypedBuilder::begin(size_t block, size_t instruction) {
    charge();
    if (model.operations.size() >= control_.limits.operations)
        refuse(DecompileOutputStatus::ModelLimit);
    if (block >= model.ir->blocks.size() ||
        instruction >= model.ir->blocks[block].operations.size())
        refuse(DecompileOutputStatus::InvalidBinding);
    machine_ = &model.ir->blocks[block].operations[instruction];
    multi_ = false;
    loads_.fill(0);
    current_ = model.operations.size();
    DataFlowTypedOperation x;
    x.block = block;
    x.instruction = instruction;
    x.origin = {machine_->machine.sourceVA, true, SourceOriginGranularity::Instruction};
    x.recoveredExpression =
        !machine_->machine.typedOperandsAvailable || machine_->optimizationBarrier;
    if (model.operations.size() == model.operations.capacity()) {
        const auto cap = model.operations.capacity();
        const auto next =
            (std::min)(control_.limits.operations, (std::max)(size_t{8}, plus(cap, cap)));
        if (next <= cap || times(next - cap, sizeof(x)) > control_.limits.retainedBytes - bytes_)
            refuse(DecompileOutputStatus::ModelLimit);
        model.operations.reserve(next);
        bytes_ = plus(bytes_, times(model.operations.capacity() - cap, sizeof(x)));
        if (bytes_ > control_.limits.retainedBytes)
            refuse(DecompileOutputStatus::ModelLimit);
    }
    model.operations.push_back(std::move(x));
}
void DataFlowTypedBuilder::pending(DataFlowPendingKind p) {
    if (current_ < model.operations.size())
        model.operations[current_].pending = p;
}
DataFlowSnapshotId DataFlowTypedBuilder::snapshot(DataFlowSnapshotUse snapshot) {
    charge(snapshot.stores.size() + snapshot.predecessors.size() + snapshot.role.size() + 1);
    if (model.snapshots.size() >= control_.limits.expressions || model.snapshots.size() >= UINT32_MAX)
        refuse(DecompileOutputStatus::ModelLimit);
    snapshot.operation = current_;
    size_t retained = plus(sliceBytes(snapshot.reg), times(snapshot.stores.capacity(), sizeof(DataFlowStoreWitness)));
    retained=plus(retained,textBytes(snapshot.role));
    retained = plus(retained, times(snapshot.predecessors.capacity(), sizeof(DataFlowPredecessorWitness)));
    for (const auto& predecessor : snapshot.predecessors) {
        charge(predecessor.stores.size() + 1);
        retained = plus(retained, times(predecessor.stores.capacity(), sizeof(DataFlowStoreWitness)));
    }
    retain(retained);
    const auto capacity = model.snapshots.capacity();
    model.snapshots.push_back(std::move(snapshot));
    retain(times(model.snapshots.capacity() - capacity, sizeof(DataFlowSnapshotUse)));
    return static_cast<DataFlowSnapshotId>(model.snapshots.size());
}
DataFlowSnapshotId DataFlowTypedBuilder::registerArgument(const RegisterSlice& slice, uint16_t bits, const std::string& role) {
    DataFlowSnapshotUse use;
    use.role=role;
    use.widthBits = width(bits) ? bits : model.storageBits;
    for (const auto& input : machine_->callInputs) {
        charge();
        if (input.argument && sameSlice(input.slice, slice)) {
            use.kind = DataFlowSnapshotUse::Kind::Register;
            use.value = input.before; use.reg = input.slice;
            break;
        }
    }
    return snapshot(std::move(use));
}
void DataFlowTypedBuilder::call(DataFlowCallEvent call) {
    charge(call.arguments.size() + call.provider.size() + call.callableRole.size() + call.resultRole.size() + 1);
    auto& op = model.operations[current_];
    if (call.kind == DataFlowCallTargetKind::ImportSlot) {
        call.observedImportSlot = call.target;
        if (machine_->machine.operands.empty() || machine_->machine.operands[0].decoded.kind != OperandKind::Memory) {
            call.kind = DataFlowCallTargetKind::Unknown; call.targetValid = false; call.target = 0;
        }
    }
    call.abi = model.ir->abi;
    call.returnBits = model.storageBits;
    call.memoryBefore = machine_->memoryInput; call.memoryAfter = machine_->memoryOutput;
    call.flagsBefore = machine_->flagsInput; call.flagsAfter = machine_->flagsOutput;
    for (const auto& binding : machine_->registers)
        if (binding.writes && binding.slice.storage == (model.storageBits == 32 ? "eax" : "rax"))
            call.result = binding.output;
    retain(plus(textBytes(call.provider), times(call.arguments.capacity(), sizeof(DataFlowSnapshotId))));
    retain(plus(plus(textBytes(call.callableRole),textBytes(call.resultRole)),times(call.argumentWidths.capacity(),sizeof(uint16_t))));
    op.call = std::move(call); op.payload = DataFlowTypedOperation::Payload::Call;
    op.converted = true; op.machineEffectsKnown = false;
}
void DataFlowTypedBuilder::retain(size_t bytes) {
    if (bytes > control_.limits.retainedBytes - bytes_) refuse(DecompileOutputStatus::ModelLimit);
    bytes_ += bytes;
}
void DataFlowTypedBuilder::callResultRetained(size_t operation, bool retained) {
    if (operation < model.operations.size() && model.operations[operation].call)
        model.operations[operation].call->resultRetained = retained;
}
void DataFlowTypedBuilder::flagsBefore(const FlagState& state) {
    auto& operation = model.operations[current_];
    for (size_t i = 0; i < state.flags.size(); ++i)
        operation.flagsBefore[i] = state.flags[i].valid ? state.flags[i].typedProducer : 0;
    operation.flagsAfter = operation.flagsBefore;
}
void DataFlowTypedBuilder::flagsAfter(FlagState& state, DataFlowExpressionId left,
                                     DataFlowExpressionId right, DataFlowExpressionId result) {
    auto& operation = model.operations[current_];
    DataFlowFlagId newProducer = 0;
    for (size_t i = 0; i < state.flags.size(); ++i) {
        auto& flag = state.flags[i];
        if (flag.valid && !flag.typedProducer) {
            if (!newProducer) {
                charge(flag.dependencies.size() + 1);
                if (model.flagProducers.size() >= control_.limits.operations || model.flagProducers.size() >= UINT32_MAX)
                    refuse(DecompileOutputStatus::ModelLimit);
                DataFlowFlagProducer producer;
                producer.operation = current_; producer.kind = flag.kind;
                producer.left = left; producer.right = right; producer.result = result;
                producer.widthBits = flag.widthBits;
                producer.widthKnown = width(flag.widthBits) && !machine_->machine.operands.empty() &&
                    machine_->machine.operands[0].decoded.widthBits == flag.widthBits;
                producer.dependencies = flag.dependencies;
                retain(times(producer.dependencies.capacity(), sizeof(std::string)));
                for (const auto& dependency : producer.dependencies) { charge(dependency.size() + 1); retain(textBytes(dependency)); }
                const auto capacity = model.flagProducers.capacity();
                model.flagProducers.push_back(std::move(producer));
                retain(times(model.flagProducers.capacity() - capacity, sizeof(DataFlowFlagProducer)));
                newProducer = static_cast<DataFlowFlagId>(model.flagProducers.size());
            }
            flag.typedProducer = newProducer;
            model.flagProducers[newProducer - 1].mask |= static_cast<uint8_t>(1u << i);
        }
        operation.flagsAfter[i] = flag.valid ? flag.typedProducer : 0;
    }
    if (newProducer && !operation.converted) {
        operation.payload = DataFlowTypedOperation::Payload::Flags;
        operation.converted = true; operation.machineEffectsKnown = !machine_->optimizationBarrier;
    }
}
void DataFlowTypedBuilder::consume(DataFlowPredicateConsumer::Kind kind, const std::string& mnemonic,
    const FlagState& flags, const RegisterSlice& destination, DataFlowExpressionId selected,
    const DataFlowMemoryPlace& memory) {
    charge();
    auto& operation = model.operations[current_];
    DataFlowPredicateConsumer consumer;
    consumer.kind = kind; consumer.destination = destination; consumer.selected = selected; consumer.memory = memory;
    consumer.bindingKnown = kind == DataFlowPredicateConsumer::Kind::Branch || memory.writes;
    consumer.predicate.condition = DecodeDataFlowCondition(mnemonic);
    consumer.predicate.required = DataFlowConditionFlags(consumer.predicate.condition);
    for (size_t i = 0; i < flags.flags.size(); ++i)
        consumer.predicate.flags[i] = flags.flags[i].valid ? flags.flags[i].typedProducer : 0;
    if (kind != DataFlowPredicateConsumer::Kind::Branch && !destination.storage.empty()) {
        const auto* bound = binding(destination, true);
        const auto expected = kind == DataFlowPredicateConsumer::Kind::Move ?
            DecompileIRValueKind::Predicated : DecompileIRValueKind::InstructionResult;
        if (bound && bound->output && bound->output <= model.ir->values.size() &&
            model.ir->values[bound->output - 1].kind == expected) {
            consumer.output = bound->output; consumer.oldValue = bound->input; consumer.bindingKnown = true;
        }
    }
    if (!consumer.bindingKnown) { consumer.destination = {}; consumer.selected = 0; consumer.memory = {}; }
    operation.consumer = std::move(consumer);
    operation.payload = DataFlowTypedOperation::Payload::Consumer;
    operation.converted = true; operation.machineEffectsKnown = !machine_->optimizationBarrier;
}
DataFlowExpressionId DataFlowTypedBuilder::append(DataFlowTypedExpression x) {
    charge();
    if (model.expressions.size() >= control_.limits.expressions ||
        model.expressions.size() >= UINT32_MAX)
        refuse(DecompileOutputStatus::ModelLimit);
    if (textBytes(x.display) > control_.limits.retainedBytes - bytes_)
        refuse(DecompileOutputStatus::ModelLimit);
    if (model.expressions.size() == model.expressions.capacity()) {
        const auto cap = model.expressions.capacity();
        const auto next =
            (std::min)(control_.limits.expressions, (std::max)(size_t{16}, plus(cap, cap)));
        if (next <= cap || plus(times(next - cap, sizeof(x)), textBytes(x.display)) >
                               control_.limits.retainedBytes - bytes_)
            refuse(DecompileOutputStatus::ModelLimit);
        model.expressions.reserve(next);
        bytes_ = plus(bytes_, times(model.expressions.capacity() - cap, sizeof(x)));
        if (bytes_ > control_.limits.retainedBytes)
            refuse(DecompileOutputStatus::ModelLimit);
    }
    x.operation = current_;
    bytes_ = plus(bytes_, textBytes(x.display));
    model.expressions.push_back(std::move(x));
    return static_cast<uint32_t>(model.expressions.size());
}
const DecompileIRRegisterBinding *DataFlowTypedBuilder::binding(const RegisterSlice &s,
                                                                bool write) const {
    if (!machine_)
        return nullptr;
    for (const auto &r : machine_->registers)
        if (sameSlice(r.slice, s) && (write ? r.writes : r.reads))
            return &r;
    if (!write)
        for (const auto &r : machine_->registers)
            if (r.reads && r.slice.storage == s.storage && r.slice.offsetBits <= s.offsetBits &&
                s.offsetBits + s.widthBits <= r.slice.offsetBits + r.slice.widthBits)
                return &r;
    return nullptr;
}
DataFlowExpressionId DataFlowTypedBuilder::constant(uint64_t n, uint16_t w) {
    if (!width(w)) {
        pending(DataFlowPendingKind::Binding);
        return 0;
    }
    DataFlowTypedExpression x;
    x.constant = n & mask(w);
    x.widthBits = w;
    return append(std::move(x));
}
DataFlowExpressionId DataFlowTypedBuilder::address(uint64_t n, const std::string &display,
                                                   bool literal) {
    if (display.size() > control_.limits.retainedBytes - bytes_)
        refuse(DecompileOutputStatus::ModelLimit);
    DataFlowTypedExpression x;
    x.constant = n;
    x.widthBits = model.storageBits;
    x.display = display;
    x.leaf = literal ? DataFlowLeafKind::LiteralAddress : DataFlowLeafKind::SymbolAddress;
    return append(std::move(x));
}
DataFlowExpressionId DataFlowTypedBuilder::symbol(const std::string &display) {
    if (display.size() > control_.limits.retainedBytes - bytes_)
        refuse(DecompileOutputStatus::ModelLimit);
    DataFlowTypedExpression x;
    x.widthBits = model.storageBits;
    x.display = display;
    x.leaf = DataFlowLeafKind::UnresolvedSymbol;
    return append(std::move(x));
}
DataFlowExpressionId DataFlowTypedBuilder::read(const RegisterSlice &s) {
    charge();
    const auto *r = binding(s, false);
    if (!r || !r->input || !width(s.widthBits) || s.offsetBits >= model.storageBits ||
        s.widthBits > model.storageBits - s.offsetBits) {
        pending(DataFlowPendingKind::Binding);
        return 0;
    }
    DataFlowTypedExpression x;
    x.leaf = DataFlowLeafKind::Register;
    x.value = r->input;
    x.widthBits = s.widthBits;
    x.offsetBits = s.offsetBits;
    return append(std::move(x));
}
DataFlowMemoryPlace DataFlowTypedBuilder::operandMemory(size_t index, bool reads, bool writes) {
    if (!machine_ || index >= machine_->machine.operands.size()) return {};
    const auto& d = machine_->machine.operands[index].decoded;
    if (d.kind != OperandKind::Memory || !DataFlowFlatMemorySegment(d, model.ir->architecture) || !width(d.widthBits)) return {};
    const auto bits = d.addressWidthBits ? d.addressWidthBits : model.storageBits;
    if (bits != 16 && bits != 32 && bits != 64) return {};
    auto address = constant(static_cast<uint64_t>(d.displacement), bits);
    if (d.pcRelative || d.baseRegister == "rip" || d.baseRegister == "eip") {
        if (!d.displacementValid || !d.indexRegister.empty() || machine_->machine.sourceVA > UINT64_MAX - machine_->machine.sourceLength) return {};
        const auto next = machine_->machine.sourceVA + machine_->machine.sourceLength;
        const auto magnitude = d.displacement < 0 ? uint64_t(-(d.displacement + 1)) + 1 : uint64_t(d.displacement);
        if (d.displacement < 0 ? next < magnitude : next > UINT64_MAX - magnitude) return {};
        address = constant(d.displacement < 0 ? next - magnitude : next + magnitude, bits);
    } else if (!d.baseRegister.empty()) {
        const auto base = read(DescribeRegisterSlice(d.baseRegister, 0, model.ir->architecture));
        if (!base) return {};
        address = operation(IntermediateOpcode::Add, address, base, bits);
    }
    if (!d.indexRegister.empty()) {
        if (d.scale != 1 && d.scale != 2 && d.scale != 4 && d.scale != 8) return {};
        const auto indexValue = read(DescribeRegisterSlice(d.indexRegister, 0, model.ir->architecture));
        if (!indexValue) return {};
        address = operation(IntermediateOpcode::Add, address,
            operation(IntermediateOpcode::Multiply, indexValue, constant(d.scale, bits), bits), bits);
    }
    return memory(index, address, d.widthBits, d.addressWidthBits, reads, writes);
}
DataFlowExpressionId DataFlowTypedBuilder::operand(size_t index) {
    if (!machine_ || index >= machine_->machine.operands.size()) return 0;
    const auto& source = machine_->machine.operands[index];
    if (source.decoded.kind == OperandKind::Register) return read(source.reg);
    if (source.decoded.kind == OperandKind::Memory) return load(operandMemory(index, true, false));
    if (source.decoded.kind == OperandKind::Immediate) {
        auto value = source.decoded.immediate;
        if (source.decoded.immediateSigned && width(source.decoded.widthBits)) value = extend(value, source.decoded.widthBits);
        return constant(value, model.storageBits);
    }
    return 0;
}
DataFlowExpressionId DataFlowTypedBuilder::operation(IntermediateOpcode code,
                                                     DataFlowExpressionId a, DataFlowExpressionId b,
                                                     uint16_t w) {
    if (!a || !width(w))
        return 0;
    DataFlowTypedExpression x;
    x.kind = DataFlowTypedExpression::Kind::Operation;
    x.opcode = code;
    x.left = a;
    x.right = b;
    x.widthBits = w;
    return append(std::move(x));
}
void DataFlowTypedBuilder::assign(const RegisterSlice &s, DataFlowExpressionId rhs) {
    charge();
    auto &out = model.operations[current_];
    const auto *r = binding(s, true);
    if (!rhs || !r || !r->output) {
        pending(rhs ? DataFlowPendingKind::Binding : out.pending);
        return;
    }
    if (!width(s.widthBits) || s.offsetBits >= model.storageBits ||
        s.widthBits > model.storageBits - s.offsetBits) {
        pending(DataFlowPendingKind::Binding);
        return;
    }
    size_t previous = out.effectCount;
    for (size_t i = 0; i < out.effectCount; ++i)
        if (out.effects[i].kind == DataFlowTypedEffect::Kind::Register && out.effects[i].output == r->output)
            previous = i;
    auto expression = operation(IntermediateOpcode::Copy, rhs, 0, s.widthBits);
    if (r->preservesUnwrittenBits) {
        if (!r->input) {
            pending(DataFlowPendingKind::Binding);
            return;
        }
        DataFlowTypedExpression old;
        old.leaf = DataFlowLeafKind::Register;
        old.value = r->input;
        old.widthBits = model.storageBits;
        const auto before = previous < out.effectCount ? out.effects[previous].expression : append(std::move(old));
        DataFlowTypedExpression insert;
        insert.kind = DataFlowTypedExpression::Kind::Insert;
        insert.left = before;
        insert.right = expression;
        insert.widthBits = s.widthBits;
        insert.offsetBits = s.offsetBits;
        expression = append(std::move(insert));
    }
    for (const auto &other : machine_->registers) {
        charge();
        if (!multi_ && other.writes && other.output != r->output) {
            pending(DataFlowPendingKind::Binding);
            return;
        }
    }
    if (sliceBytes(s) > control_.limits.retainedBytes - bytes_ || (previous == out.effectCount && out.effectCount >= out.effects.size()))
        refuse(DecompileOutputStatus::ModelLimit);
    auto &effect = previous < out.effectCount ? out.effects[previous] : out.effects[out.effectCount++];
    effect.destination = s;
    bytes_ = plus(bytes_, sliceBytes(effect.destination));
    if (bytes_ > control_.limits.retainedBytes) refuse(DecompileOutputStatus::ModelLimit);
    effect.expression = expression;
    effect.output = r->output;
    out.converted = true;
    out.machineEffectsKnown = !machine_->optimizationBarrier;
}
DataFlowMemoryPlace DataFlowTypedBuilder::memory(size_t operand, DataFlowExpressionId address,
    uint16_t bits, uint16_t addressBits, bool reads, bool writes, DataFlowStackCoordinate stack) {
    charge();
    DataFlowMemoryPlace place;
    if (!address || !machine_ || operand >= machine_->machine.operands.size() ||
        !width(bits) || !machine_->memoryInput || (writes && !machine_->memoryOutput)) {
        pending(DataFlowPendingKind::Binding); return place;
    }
    const auto &decoded = machine_->machine.operands[operand];
    if (decoded.decoded.kind != OperandKind::Memory || decoded.addressOnly ||
        decoded.decoded.widthBits != bits || decoded.decoded.addressWidthBits != addressBits ||
        (reads && !OperandReads(decoded.decoded.access)) ||
        (writes && !OperandWrites(decoded.decoded.access))) {
        pending(DataFlowPendingKind::Binding); return place;
    }
    place.address = address; place.operand = operand;
    place.widthBits = bits; place.addressBits = addressBits;
    place.before = machine_->memoryInput;
    place.after = writes ? machine_->memoryOutput : 0;
    place.reads = reads; place.writes = writes; place.stack = stack;
    return place;
}
DataFlowExpressionId DataFlowTypedBuilder::load(const DataFlowMemoryPlace &place) {
    charge();
    if (!place.address || !place.reads || place.operand >= loads_.size()) {
        pending(DataFlowPendingKind::Binding); return 0;
    }
    if (loads_[place.operand]) return loads_[place.operand];
    DataFlowTypedExpression x;
    x.kind = DataFlowTypedExpression::Kind::MemoryLoad;
    x.opcode = IntermediateOpcode::Load;
    x.left = place.address; x.memory = place; x.widthBits = place.widthBits;
    const auto id = append(std::move(x)); loads_[place.operand] = id; return id;
}
void DataFlowTypedBuilder::store(const DataFlowMemoryPlace &place, DataFlowExpressionId expression) {
    charge();
    auto &out = model.operations[current_];
    if (!place.address || !place.writes || !expression) {
        pending(DataFlowPendingKind::Binding); return;
    }
    if (out.effectCount >= out.effects.size()) refuse(DecompileOutputStatus::ModelLimit);
    if (!multi_) for (const auto &r : machine_->registers) {
        charge();
        if (r.writes) { pending(DataFlowPendingKind::Binding); return; }
    }
    if (OperandReads(machine_->machine.operands[place.operand].decoded.access) && !loads_[place.operand]) {
        auto readPlace = place; readPlace.reads = true; readPlace.writes = false; readPlace.after = 0;
        if (!load(readPlace)) return;
    }
    auto &effect = out.effects[out.effectCount++];
    effect.kind = DataFlowTypedEffect::Kind::Memory;
    effect.memory = place; effect.expression = expression;
    out.converted = true; out.machineEffectsKnown = !machine_->optimizationBarrier;
}
void DataFlowTypedBuilder::pair(DataFlowPairKind kind, DataFlowExpressionId low,
    DataFlowExpressionId high, DataFlowExpressionId source, uint16_t bits) {
    charge();
    const bool division = kind == DataFlowPairKind::UnsignedDivide || kind == DataFlowPairKind::SignedDivide;
    if (!low || !source || (division && !high) || !width(bits) || bits > model.storageBits) {
        pending(DataFlowPendingKind::Binding); return;
    }
    const auto arch = model.ir->architecture;
    const auto lo = DescribeRegisterSlice(bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax", bits, arch);
    const auto hi = DescribeRegisterSlice(bits == 8 ? "ah" : bits == 16 ? "dx" : bits == 32 ? "edx" : "rdx", bits, arch);
    const auto ax = DescribeRegisterSlice("ax", 16, arch);
    const bool joined = bits == 8 && binding(ax, true);
    const auto *l = binding(joined ? ax : lo, true), *h = joined ? l : binding(hi, true);
    if (!l || !h || !l->output || !h->output ||
        (l->preservesUnwrittenBits && !l->input) || (h->preservesUnwrittenBits && !h->input)) { pending(DataFlowPendingKind::Binding); return; }
    for (const auto &r : machine_->registers) {
        charge();
        if (r.writes && r.output != l->output && r.output != h->output) {
            pending(DataFlowPendingKind::Binding); return;
        }
    }
    DataFlowTypedExpression x;
    x.kind = DataFlowTypedExpression::Kind::PairLow; x.left = low; x.right = source;
    x.third = division ? high : 0; x.widthBits = bits; x.pair = kind;
    const auto lowResult = append(x);
    x.kind = DataFlowTypedExpression::Kind::PairHigh;
    const auto highResult = append(std::move(x));
    multi_ = true;
    if (joined) {
        const auto shifted = operation(IntermediateOpcode::ShiftLeft, highResult, constant(8, 16), 16);
        assign(ax, operation(IntermediateOpcode::Or, lowResult, shifted, 16));
    } else {
        assign(hi, highResult); assign(lo, lowResult);
    }
    multi_ = false;
}
void DataFlowTypedBuilder::exchange(const RegisterSlice &a, DataFlowExpressionId av,
    const RegisterSlice &z, DataFlowExpressionId zv) {
    charge();
    const auto *ar = binding(a, true), *zr = binding(z, true);
    if (!av || !zv || !ar || !zr || !ar->output || !zr->output ||
        (ar->preservesUnwrittenBits && !ar->input) || (zr->preservesUnwrittenBits && !zr->input) || a.widthBits != z.widthBits) { pending(DataFlowPendingKind::Binding); return; }
    for (const auto &r : machine_->registers) {
        charge();
        if (r.writes && r.output != ar->output && r.output != zr->output) { pending(DataFlowPendingKind::Binding); return; }
    }
    multi_ = true; assign(a, zv); assign(z, av); multi_ = false;
}
void DataFlowTypedBuilder::exchange(const RegisterSlice &reg, DataFlowExpressionId rv,
    const DataFlowMemoryPlace &place, DataFlowExpressionId loaded) {
    charge();
    if (!rv || !loaded || !place.reads || !place.writes || !binding(reg, true) ||
        reg.widthBits != place.widthBits) { pending(DataFlowPendingKind::Binding); return; }
    // The address and both input expressions were captured before either effect.
    // Store first preserves the existing lightweight swap's observable order.
    const auto *r = binding(reg, true);
    if (!r->output || (r->preservesUnwrittenBits && !r->input)) { pending(DataFlowPendingKind::Binding); return; }
    for (const auto &other : machine_->registers) {
        charge();
        if (other.writes && other.output != r->output) { pending(DataFlowPendingKind::Binding); return; }
    }
    multi_ = true; store(place, rv); assign(reg, loaded); multi_ = false;
}
void DataFlowTypedBuilder::memoryDisplay(size_t operand, const std::string &text, bool typedName) {
    charge();
    if (text.empty()) return;
    if (operand >= machine_->machine.operands.size() || machine_->machine.operands[operand].decoded.kind != OperandKind::Memory)
        return; // recovered text without a decoded place never creates memory authority
    auto &displays = model.operations[current_].memoryDisplay;
    for (const auto &display : displays) { charge(); if (display.operand == operand && display.typedName == typedName) return; }
    if (displays.size() >= 64 || plus(times(displays.size()+1, sizeof(DataFlowMemoryDisplay)), text.size()+1) > control_.limits.retainedBytes-bytes_)
        refuse(DecompileOutputStatus::ModelLimit);
    const auto old = displays.capacity();
    displays.reserve(displays.size()+1);
    bytes_ = plus(bytes_, times(displays.capacity()-old, sizeof(DataFlowMemoryDisplay)));
    DataFlowMemoryDisplay display{operand, text, typedName};
    bytes_ = plus(bytes_, textBytes(display.text));
    if (bytes_ > control_.limits.retainedBytes) refuse(DecompileOutputStatus::ModelLimit);
    displays.push_back(std::move(display));
}
void DataFlowTypedBuilder::exchangeOperands() {
    charge();
    if (!machine_ || machine_->machine.operands.size() != 2) { pending(DataFlowPendingKind::Binding); return; }
    const auto &a = machine_->machine.operands[0], &z = machine_->machine.operands[1];
    if (a.decoded.kind == OperandKind::Register && z.decoded.kind == OperandKind::Register) {
        const auto av = read(a.reg), zv = read(z.reg); exchange(a.reg, av, z.reg, zv); return;
    }
    const size_t mi = a.decoded.kind == OperandKind::Memory ? 0 : 1;
    const auto &mem = machine_->machine.operands[mi], &reg = machine_->machine.operands[1-mi];
    if (mem.decoded.kind != OperandKind::Memory || reg.decoded.kind != OperandKind::Register ||
        !DataFlowFlatMemorySegment(mem.decoded, model.ir->architecture) ||
        !width(mem.decoded.widthBits)) { pending(DataFlowPendingKind::Binding); return; }
    const auto &d = mem.decoded;
    const auto aw = d.addressWidthBits ? d.addressWidthBits : model.storageBits;
    if (aw != 16 && aw != 32 && aw != 64) { pending(DataFlowPendingKind::Binding); return; }
    auto address = constant(static_cast<uint64_t>(d.displacement), aw);
    const bool relative = d.pcRelative || d.baseRegister == "rip" || d.baseRegister == "eip";
    if (relative) {
        if (!d.displacementValid || !d.indexRegister.empty() || machine_->machine.sourceVA > UINT64_MAX-machine_->machine.sourceLength) {
            pending(DataFlowPendingKind::Binding); return;
        }
        const auto next = machine_->machine.sourceVA + machine_->machine.sourceLength;
        const auto magnitude = d.displacement < 0 ? uint64_t(-(d.displacement+1))+1 : uint64_t(d.displacement);
        if (d.displacement < 0 ? next < magnitude : next > UINT64_MAX-magnitude) { pending(DataFlowPendingKind::Binding); return; }
        address = constant(d.displacement < 0 ? next-magnitude : next+magnitude, aw);
    } else if (!d.baseRegister.empty()) {
        const auto base = read(DescribeRegisterSlice(d.baseRegister, 0, model.ir->architecture));
        if (!base) return;
        address = operation(IntermediateOpcode::Add, address, base, aw);
    }
    if (!d.indexRegister.empty()) {
        if (d.scale != 1 && d.scale != 2 && d.scale != 4 && d.scale != 8) { pending(DataFlowPendingKind::Binding); return; }
        const auto index = read(DescribeRegisterSlice(d.indexRegister, 0, model.ir->architecture));
        if (!index) return;
        address = operation(IntermediateOpcode::Add, address,
            operation(IntermediateOpcode::Multiply, index, constant(d.scale, aw), aw), aw);
    }
    const auto place = memory(mi, address, d.widthBits, d.addressWidthBits, true, true);
    const auto rv = read(reg.reg), loaded = load(place);
    exchange(reg.reg, rv, place, loaded);
}
void DataFlowTypedBuilder::retained(size_t index) {
    charge();
    if (index >= model.operations.size())
        refuse(DecompileOutputStatus::InvalidBinding);
    model.operations[index].retained = true;
}
void DataFlowTypedBuilder::finish() {
    Budget b{control_, work_};
    validate(model, b);
    work_ = b.work;
}
} // namespace detail
DataFlowEvaluationStatus EvaluateDataFlowCall(const DataFlowTypedModel& model, size_t operation,
    const std::function<std::optional<uint64_t>(DataFlowSnapshotId)>& snapshots,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    DataFlowEvaluatedCall& result, const DataFlowTypedControl& control) {
    try {
        Budget budget{control}; validate(model, budget);
        if (operation >= model.operations.size() || !model.operations[operation].call) return DataFlowEvaluationStatus::Unknown;
        const auto& call = *model.operations[operation].call;
        if (call.kind == DataFlowCallTargetKind::Unknown) return DataFlowEvaluationStatus::Unknown;
        DataFlowEvaluatedCall ready; ready.kind = call.kind; ready.target = call.target; ready.noReturn = call.noReturn;
        if (call.kind == DataFlowCallTargetKind::Indirect) {
            const auto target = expressions ? expressions(call.indirect) : std::nullopt;
            if (!target) return DataFlowEvaluationStatus::Unknown;
            ready.target = *target;
        }
        std::array<std::pair<DataFlowSnapshotId,uint64_t>,22> observed{}; size_t count = 0;
        for (size_t argument=0;argument<call.arguments.size();++argument) {
            const auto id=call.arguments[argument];
            budget.charge(); std::optional<uint64_t> value;
            for (size_t i = 0; i < count; ++i) if (observed[i].first == id) value = observed[i].second;
            if (!value) {
                value = snapshots ? snapshots(id) : std::nullopt;
                if (!value) return DataFlowEvaluationStatus::Unknown;
                observed[count++] = {id, *value};
            }
            const auto bits=call.argumentWidths.empty() ? model.snapshots[id - 1].widthBits :
                call.argumentWidths[argument];
            ready.arguments.push_back(*value & mask(bits));
        }
        budget.charge(); result = std::move(ready); return DataFlowEvaluationStatus::Ready;
    } catch (...) { return DataFlowEvaluationStatus::Refused; }
}
DataFlowEvaluationStatus EvaluateDataFlowPredicate(const DataFlowTypedModel& model, size_t operation,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    bool& result, const DataFlowTypedControl& control) {
    try {
        Budget budget{control}; validate(model, budget);
        if (operation >= model.operations.size() || !model.operations[operation].consumer) return DataFlowEvaluationStatus::Unknown;
        const auto& predicate = model.operations[operation].consumer->predicate;
        if (!predicate.required || (predicate.required & kX86FlagPF)) return DataFlowEvaluationStatus::Unknown;
        std::array<std::pair<DataFlowExpressionId,std::optional<uint64_t>>,15> observed{}; size_t count = 0;
        auto read = [&](DataFlowExpressionId id) -> std::optional<uint64_t> {
            for (size_t i = 0; i < count; ++i) if (observed[i].first == id) return observed[i].second;
            budget.charge();
            if (count == observed.size()) refuse(DecompileOutputStatus::InvalidBinding);
            const auto value = expressions ? expressions(id) : std::nullopt;
            observed[count++] = {id,value}; return value;
        };
        std::array<bool,5> flags{};
        for (size_t i = 0; i < flags.size(); ++i) {
            if (!(predicate.required & (1u << i))) continue;
            const auto id = predicate.flags[i];
            if (!id) return DataFlowEvaluationStatus::Unknown;
            const auto value = flagValue(model.flagProducers[id - 1], static_cast<X86Flag>(i), read);
            if (!value) return DataFlowEvaluationStatus::Unknown;
            flags[i] = *value;
        }
        const auto value = conditionValue(predicate.condition, flags) != predicate.negate;
        budget.charge(); result = value; return DataFlowEvaluationStatus::Ready;
    } catch (...) { return DataFlowEvaluationStatus::Refused; }
}
DataFlowEvaluationStatus EvaluateDataFlowConsumer(const DataFlowTypedModel& model, size_t index,
    const std::function<std::optional<uint64_t>(DataFlowExpressionId)>& expressions,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)>& registers,
    DataFlowTypedEvaluation& result, const DataFlowTypedControl& control) {
    try {
        Budget budget{control}; validate(model,budget);
        if (index >= model.operations.size() || !model.operations[index].consumer)
            return DataFlowEvaluationStatus::Unknown;
        const auto& consumer = *model.operations[index].consumer;
        if (!consumer.bindingKnown) return DataFlowEvaluationStatus::Unknown;
        // This source observation precedes selection, including the false arm.
        std::optional<uint64_t> selected;
        if (consumer.kind == DataFlowPredicateConsumer::Kind::Move) {
            budget.charge();
            selected = expressions && consumer.selected ? expressions(consumer.selected) : std::nullopt;
            if (!selected) return DataFlowEvaluationStatus::Unknown;
        }
        bool predicate = false;
        const auto state = EvaluateDataFlowPredicate(model,index,expressions,predicate,control);
        if (state != DataFlowEvaluationStatus::Ready) return state;
        DataFlowTypedEvaluation prepared;
        if (consumer.kind != DataFlowPredicateConsumer::Kind::Branch) {
            auto& effect = prepared.effects[prepared.count++];
            if (consumer.memory.writes) {
                const auto& place = consumer.memory;
                budget.charge();
                const auto address = expressions ? expressions(place.address) : std::nullopt;
                if (!address || !place.addressBits) return DataFlowEvaluationStatus::Unknown;
                effect.kind = DataFlowTypedEffect::Kind::Memory;
                effect.address = *address & mask(place.addressBits);
                effect.widthBits = place.widthBits;
                if (effect.widthBits / 8 - 1 > mask(place.addressBits) - effect.address)
                    return DataFlowEvaluationStatus::Unknown;
                effect.value = predicate;
            } else {
                const auto& destination = consumer.destination;
                std::optional<uint64_t> old = uint64_t{0};
                if (consumer.kind == DataFlowPredicateConsumer::Kind::Move ||
                    (!destination.zeroExtendsStorage && destination.widthBits < model.storageBits)) {
                    budget.charge(); old = registers ? registers(consumer.oldValue) : std::nullopt;
                    if (!old) return DataFlowEvaluationStatus::Unknown;
                }
                uint64_t value = consumer.kind == DataFlowPredicateConsumer::Kind::Set ? uint64_t(predicate) : *selected;
                value &= mask(destination.widthBits);
                if (!destination.zeroExtendsStorage && destination.widthBits < model.storageBits) {
                    const auto field = mask(destination.widthBits) << destination.offsetBits;
                    value = (*old & ~field) | ((value << destination.offsetBits) & field);
                }
                if (consumer.kind == DataFlowPredicateConsumer::Kind::Move && !predicate)
                    value = destination.zeroExtendsStorage ? *old & mask(destination.widthBits) : *old;
                effect.output = consumer.output; effect.value = value & mask(model.storageBits);
                effect.widthBits = model.storageBits;
            }
        }
        budget.charge(); result = prepared; return DataFlowEvaluationStatus::Ready;
    } catch (...) { return DataFlowEvaluationStatus::Refused; }
}
bool TryCaptureLightweightExchange(const Instruction &instruction, const DecompileTarget &target,
    DataFlowTypedResult &result, DecompileOutputStatus &status, const DataFlowTypedControl &control) {
    try {
        Budget admission{control}; admission.charge();
        if (!control.limits.operations || instruction.typedOperands.size() > 64 || instruction.registersRead.size() > 64 ||
            instruction.registersWritten.size() > 64 || instruction.prefixes.size() > 16)
            refuse(DecompileOutputStatus::ModelLimit);
        size_t bytes = plus(sizeof(instruction), plus(textBytes(instruction.mnemonic), textBytes(instruction.operands)));
        auto add = [&](size_t n) { admission.charge(); bytes = plus(bytes, n); admission.bytes(bytes); };
        add(times(instruction.typedOperands.capacity(), sizeof(TypedOperand)));
        for (const auto &o : instruction.typedOperands) { add(textBytes(o.registerName)); add(textBytes(o.baseRegister)); add(textBytes(o.indexRegister)); add(textBytes(o.segmentRegister)); }
        add(times(instruction.registersRead.capacity()+instruction.registersWritten.capacity(), sizeof(std::string)));
        for (const auto &name : instruction.registersRead) add(textBytes(name));
        for (const auto &name : instruction.registersWritten) add(textBytes(name));
        add(times(instruction.prefixes.capacity(), sizeof(InstructionPrefix)));
        // Reuse the exact bounded input/IR admission of the general shadow path.
        ControlFlowGraph graph; graph.complete = true; graph.funcStart = instruction.address;
        BasicBlock block; block.start = instruction.address; block.transferIndex = SIZE_MAX;
        block.insns.push_back(instruction); graph.blocks.push_back(std::move(block));
        DataFlowTypedResult prepared;
        if (!TryAnalyzeDataFlowTyped(graph, target, prepared, status, control)) return false;
        detail::DataFlowTypedBuilder builder(prepared.model->ir, control); builder.begin(0, 0);
        const auto text = detail::LiftStatementWithExchangeProducer(instruction, [&] { builder.exchangeOperands(); });
        builder.finish(); builder.charge();
        prepared.reference.blockStmts = {{{text, instruction.address, true}}};
        prepared.model = std::make_shared<const DataFlowTypedModel>(std::move(builder.model));
        if (control.cancelled && control.cancelled()) throw detail::DataFlowTypedRefusal{DecompileOutputStatus::Cancelled};
        result = std::move(prepared); status = DecompileOutputStatus::Ready; return true;
    } catch (const detail::DataFlowTypedRefusal &e) { status = e.status; }
      catch (const std::bad_alloc &) { status = DecompileOutputStatus::AllocationFailure; }
      catch (...) { status = DecompileOutputStatus::Failed; }
    return false;
}
bool TryCaptureLightweightProducers(const ControlFlowGraph& graph, const DecompileTarget& target,
    DataFlowTypedResult& result, DecompileOutputStatus& status, const DataFlowTypedControl& control,
    const std::function<std::string(uint64_t)>& nameFor) {
    try {
        Budget budget{control};
        auto cancelled = [&] { budget.charge(); return false; };
        auto ir = detail::PrepareDataFlowTypedIR(graph, target, control, cancelled);
        detail::DataFlowTypedBuilder builder(ir, control);
        DataFlowTypedResult prepared;
        prepared.reference.blockStmts.resize(graph.blocks.size());
        prepared.reference.termFlag.resize(graph.blocks.size());
        for (size_t block = 0; block < graph.blocks.size(); ++block) {
            FlagState flags;
            const auto& sourceBlock = graph.blocks[block];
            for (size_t index = 0; index < sourceBlock.insns.size(); ++index) {
                budget.charge(); builder.begin(block, index); builder.flagsBefore(flags);
                const auto& instruction = sourceBlock.insns[index];
                const auto& original = ir->blocks[block].operations[index];
                if (index == sourceBlock.transferIndex && !sourceBlock.isNoReturnCall) {
                    if (original.machine.opcode == IntermediateOpcode::Branch)
                        builder.consume(DataFlowPredicateConsumer::Kind::Branch, instruction.mnemonic, flags);
                    continue;
                }
                DataFlowExpressionId left = 0, right = 0, produced = 0;
                const auto& mnemonic = instruction.mnemonic;
                const bool flagOperation = mnemonic == "cmp" || mnemonic == "test" || mnemonic == "add" || mnemonic == "sub" ||
                    mnemonic == "and" || mnemonic == "or" || mnemonic == "xor" || mnemonic == "inc" || mnemonic == "dec" || mnemonic == "neg";
                if (flagOperation && instruction.prefixes.empty() && !instruction.isRepString) {
                    left = builder.operand(0); right = builder.operand(1);
                    uint16_t bits = original.machine.operands.empty() ? 0 : original.machine.operands[0].decoded.widthBits;
                    if (mnemonic == "inc" || mnemonic == "dec") right = builder.constant(1, bits);
                    if (mnemonic != "cmp" && mnemonic != "test") {
                        const auto code = mnemonic == "inc" ? IntermediateOpcode::Add : mnemonic == "dec" ? IntermediateOpcode::Subtract :
                            mnemonic == "neg" ? IntermediateOpcode::Negate : original.machine.opcode;
                        produced = builder.operation(code, left, right, bits);
                        if (!original.machine.operands.empty()) {
                            const auto& destination = original.machine.operands[0];
                            if (destination.decoded.kind == OperandKind::Register) builder.assign(destination.reg, produced);
                            else if (destination.decoded.kind == OperandKind::Memory) builder.store(builder.operandMemory(0, false, true), produced);
                        }
                    }
                }
                detail::LightweightProducerHooks hooks;
                hooks.call = [&](uint64_t observed, bool direct, const std::string& provider) {
                    DataFlowCallEvent event; event.lightweight = true; event.provider = provider;
                    event.observedLegacyTarget = observed;
                    event.noReturn = sourceBlock.isNoReturnCall && index == sourceBlock.transferIndex;
                    event.contradictoryTarget = direct && (!original.directCalleeValid || original.directCallee != observed);
                    if (direct && !event.contradictoryTarget) {
                        event.kind = DataFlowCallTargetKind::Direct; event.target = observed; event.targetValid = true;
                    } else if (!direct) {
                        event.indirect = builder.operand(0);
                        event.kind = event.indirect ? DataFlowCallTargetKind::Indirect : DataFlowCallTargetKind::Unknown;
                    }
                    builder.call(std::move(event));
                };
                hooks.consumer = [&](DataFlowPredicateConsumer::Kind kind, const std::string& condition, const FlagState& state) {
                    const auto& operands = original.machine.operands;
                    const auto destination = !operands.empty() && operands[0].decoded.kind == OperandKind::Register ? operands[0].reg : RegisterSlice{};
                    builder.consume(kind, condition, state, destination,
                        kind == DataFlowPredicateConsumer::Kind::Move ? builder.operand(1) : 0,
                        !operands.empty() && operands[0].decoded.kind == OperandKind::Memory ? builder.operandMemory(0, false, true) : DataFlowMemoryPlace{});
                };
                auto text = detail::LiftStatementWithProducers(instruction, flags, nameFor, hooks);
                builder.flagsAfter(flags, left, right, produced);
                if (!text.empty()) {
                    builder.retained(builder.current());
                    prepared.reference.blockStmts[block].push_back({std::move(text), instruction.address, true});
                }
            }
            prepared.reference.termFlag[block] = std::move(flags);
        }
        builder.finish(); budget.charge();
        prepared.reference.ok = true;
        prepared.model = std::make_shared<const DataFlowTypedModel>(std::move(builder.model));
        budget.charge(); result = std::move(prepared); status = DecompileOutputStatus::Ready; return true;
    } catch (const Refusal& refusal) { status = refusal.status; }
      catch (const std::bad_alloc&) { status = DecompileOutputStatus::AllocationFailure; }
      catch (...) { status = DecompileOutputStatus::Failed; }
    return false;
}
DataFlowEvaluationStatus EvaluateDataFlowTypedEffects(const DataFlowTypedModel &m, size_t index,
    const std::function<std::optional<uint64_t>(DecompileIRValueId)> &input,
    const std::function<std::optional<uint64_t>(DecompileIRValueId, uint64_t, uint16_t)> &memory,
    DataFlowTypedEvaluation &result, const DataFlowTypedControl &c) {
    try {
        Budget b{c}; validate(m, b);
        if (index >= m.operations.size() || !m.operations[index].converted)
            return DataFlowEvaluationStatus::Unknown;
        const auto &operation = m.operations[index];
        const auto &machine = source(m, operation);
        const auto modelBytes = measureModel(m, b);
        using Input = std::pair<DecompileIRValueId, std::optional<uint64_t>>;
        b.bytes(plus(modelBytes, plus(times(m.expressions.size() + 1, sizeof(std::optional<uint64_t>)),
                                     times(machine.inputs.size(), sizeof(Input)))));
        std::vector<std::optional<uint64_t>> values(m.expressions.size() + 1);
        std::vector<Input> inputs; inputs.reserve(machine.inputs.size());
        b.bytes(plus(modelBytes, plus(times(values.capacity(), sizeof(values[0])), times(inputs.capacity(), sizeof(Input)))));
        auto registerValue = [&](DecompileIRValueId id) -> std::optional<uint64_t> {
            for (const auto &found : inputs) { b.charge(); if (found.first == id) return found.second; }
            if (inputs.size() >= machine.inputs.size()) refuse(DecompileOutputStatus::InvalidBinding);
            auto value = input ? input(id) : std::nullopt; inputs.emplace_back(id, value); return value;
        };
        for (size_t i = 0; i < m.expressions.size(); ++i) {
            b.charge(); const auto &x = m.expressions[i]; if (x.operation != index) continue;
            if (x.kind == DataFlowTypedExpression::Kind::Leaf) {
                if (x.leaf == DataFlowLeafKind::Register) {
                    const auto value = registerValue(x.value);
                    if (value) values[i + 1] = (*value >> x.offsetBits) & mask(x.widthBits);
                } else if (x.leaf != DataFlowLeafKind::UnresolvedSymbol) values[i + 1] = x.constant;
            } else if (x.kind == DataFlowTypedExpression::Kind::MemoryLoad) {
                if (values[x.left] && x.memory.addressBits && memory) {
                    const auto address = *values[x.left] & mask(x.memory.addressBits);
                    if (x.widthBits / 8 - 1 <= mask(x.memory.addressBits) - address) {
                        const auto value = memory(x.memory.before, address, x.widthBits);
                        if (value) values[i + 1] = *value & mask(x.widthBits);
                    }
                }
                if (!values[i + 1]) return DataFlowEvaluationStatus::Unknown;
            } else if (values[x.left] && (!x.right || values[x.right]) && (!x.third || values[x.third])) {
                if (x.kind == DataFlowTypedExpression::Kind::PairLow || x.kind == DataFlowTypedExpression::Kind::PairHigh) {
                    const auto pair = pairValue(x.pair, x.widthBits, *values[x.left],
                        x.third ? *values[x.third] : 0, *values[x.right], b);
                    if (pair.trap) return DataFlowEvaluationStatus::Trap;
                    values[i + 1] = x.kind == DataFlowTypedExpression::Kind::PairLow ? pair.low : pair.high;
                } else values[i + 1] = calculate(x, *values[x.left], x.right ? *values[x.right] : 0, m.storageBits);
            }
        }
        DataFlowTypedEvaluation prepared;
        for (size_t i = 0; i < operation.effectCount; ++i) {
            b.charge(); const auto &effect = operation.effects[i]; const auto value = values[effect.expression];
            if (!value) return DataFlowEvaluationStatus::Unknown;
            auto &out = prepared.effects[prepared.count++]; out.kind = effect.kind; out.output = effect.output;
            out.value = *value;
            if (effect.kind == DataFlowTypedEffect::Kind::Memory) {
                if (!effect.memory.addressBits || !values[effect.memory.address]) return DataFlowEvaluationStatus::Unknown;
                out.address = *values[effect.memory.address] & mask(effect.memory.addressBits);
                out.widthBits = effect.memory.widthBits;
                if (out.widthBits / 8 - 1 > mask(effect.memory.addressBits) - out.address)
                    return DataFlowEvaluationStatus::Unknown;
                out.value &= mask(out.widthBits);
            } else out.widthBits = m.storageBits;
        }
        b.charge(); result = prepared; return DataFlowEvaluationStatus::Ready;
    } catch (...) { return DataFlowEvaluationStatus::Refused; }
}
bool EvaluateDataFlowTyped(const DataFlowTypedModel &m, size_t index,
                           const std::function<std::optional<uint64_t>(DecompileIRValueId)> &input,
                           uint64_t &result, const DataFlowTypedControl &c) {
    DataFlowTypedEvaluation evaluated;
    if (EvaluateDataFlowTypedEffects(m, index, input, {}, evaluated, c) != DataFlowEvaluationStatus::Ready ||
        evaluated.count != 1 || evaluated.effects[0].kind != DataFlowTypedEffect::Kind::Register) return false;
    result = evaluated.effects[0].value; return true;
}

static bool renderDataFlowTyped(const DataFlowTypedModel &m, bool python, DecompResult &result,
                            DecompileOutputStatus &status, const DataFlowTypedControl &c,
                            std::vector<size_t>* lineOperations, const detail::DataFlowRenderOptions* options = nullptr,detail::DataFlowOperationOutput* metadata=nullptr) {
    try {
        Budget b{c};
        validate(m, b);
        const bool hoist=options&&options->hoistDeclarations;
        const auto* names=options?options->valueNames:nullptr;
        if(names) {
            if(names->size()!=m.ir->values.size()+1)refuse(DecompileOutputStatus::InvalidBinding);
            size_t bytes=times(names->capacity(),sizeof(std::string));
            std::unordered_map<std::string,DecompileIRValueId> unique;
            for(size_t i=1;i<names->size();++i) {
                b.charge((*names)[i].size()+1);bytes=plus(bytes,textBytes((*names)[i]));b.bytes(bytes);
                const auto& name=(*names)[i];
                if(name.empty()||!(std::isalpha(static_cast<unsigned char>(name[0]))||name[0]=='_')||
                    !std::all_of(name.begin(),name.end(),[](unsigned char c){return std::isalnum(c)||c=='_';}))refuse(DecompileOutputStatus::InvalidBinding);
                const auto [found,inserted]=unique.emplace(name,static_cast<DecompileIRValueId>(i));
                if(!inserted){const auto& previous=m.ir->values[found->second-1];const auto& current=m.ir->values[i-1];
                    if(!previous.hasRegisterLocation||!current.hasRegisterLocation||previous.memoryState||current.memoryState||previous.flagState||current.flagState||previous.location.storage!=current.location.storage)
                        refuse(DecompileOutputStatus::InvalidBinding);
                }
            }
        }
        auto valueName=[&](DecompileIRValueId id){return names?names->at(id):"v"+std::to_string(id);};
        const std::string declaration=python||hoist?"":"uint64_t ";
        DecompResult out;
        std::vector<size_t> ownership;
        out.outputTokensOwned = true;
        out.normalizedIR = m.ir;
        out.language = python ? DecompileLanguage::Python : DecompileLanguage::C;
        out.complete = false;
        out.incompleteReason =
            "Producer fragment; general control and remaining producer families are not migrated.";
        size_t retainedBytes =
            plus(measureModel(m, b), plus(sizeof(out), out.incompleteReason.capacity()));
        auto grow = [&](auto &vector, size_t count) {
            using T = typename std::remove_reference_t<decltype(vector)>::value_type;
            if (count <= vector.capacity())
                return;
            const auto cap = vector.capacity();
            const auto next = (std::max)(count, plus(cap, cap));
            b.bytes(plus(retainedBytes, times(next - cap, sizeof(T))));
            vector.reserve(next);
            retainedBytes = plus(retainedBytes, times(vector.capacity() - cap, sizeof(T)));
            b.bytes(retainedBytes);
        };
        auto addToken = [&](DecompileTokenRange token) {
            b.charge();
            grow(out.tokenRanges, out.tokenRanges.size() + 1);
            const auto bytes =
                plus(times(token.origins.capacity(), sizeof(SourceOrigin)),
                     times(token.values.capacity(), sizeof(DecompileTokenValueBinding)));
            b.bytes(plus(retainedBytes, bytes));
            out.tokenRanges.push_back(std::move(token));
            retainedBytes = plus(retainedBytes, bytes);
        };
        auto line = [&](const std::string &text, const DataFlowTypedOperation &op,
                        DecompileIRValueId value, bool writes) {
            b.charge(text.size() + 1);
            b.bytes(
                plus(retainedBytes, plus(text.capacity(), 1024))); // bounded local writer scratch
            const auto required = plus(out.text.size(), text.size() + 1);
            if (required > out.text.capacity()) {
                const auto before = out.text.capacity();
                const auto next = (std::max)(required, plus(before, before));
                b.bytes(plus(retainedBytes, next - before));
                out.text.reserve(next);
                retainedBytes = plus(retainedBytes, out.text.capacity() - before);
                b.bytes(retainedBytes);
            }
            if(lineOperations) {
                grow(ownership,ownership.size()+1);
                ownership.push_back(static_cast<size_t>(&op-m.operations.data()));
            }
            grow(out.lineVA, out.lineVA.size() + 1);
            grow(out.lineOrigins, out.lineOrigins.size() + 1);
            grow(out.lineOriginSets, out.lineOriginSets.size() + 1);
            b.bytes(plus(retainedBytes, sizeof(SourceOrigin)));
            std::vector<SourceOrigin> origins{op.origin};
            retainedBytes = plus(retainedBytes, times(origins.capacity(), sizeof(SourceOrigin)));
            b.bytes(retainedBytes);
            const auto begin = out.text.size();
            out.text += text;
            out.text += '\n';
            out.lineVA.push_back(op.origin.va);
            out.lineOrigins.push_back(op.origin);
            out.lineOriginSets.push_back(std::move(origins));
            if (value) {
                DecompileTokenRange t;
                t.byteOffset = begin + (writes ? declaration.size() : 0);
                t.byteLength = valueName(value).size();
                t.line = out.lineVA.size() - 1;
                t.origins = {op.origin};
                t.values.push_back({0, !writes, writes, value, 0});
                addToken(std::move(t));
            }
        };
        auto num = [&](uint64_t n) { return std::to_string(n) + (python ? "" : "ULL"); };
        auto narrow = [&](std::string x, uint16_t w) {
            return "((" + x + ") & " + num(mask(w)) + ")";
        };
        auto sign = [&](std::string x, uint16_t w) {
            const auto bit = num(uint64_t{1} << (w - 1));
            return "(((" + narrow(x, w) + ") ^ " + bit + ") - " + bit + ")";
        };
        std::vector<uint8_t> usedFlags(m.flagProducers.size(),0);
        retainedBytes=plus(retainedBytes,usedFlags.capacity());b.bytes(retainedBytes);
        for(const auto& op:m.operations)if(op.consumer)for(size_t bit=0;bit<5;++bit){b.charge();const auto id=op.consumer->predicate.flags[bit];if(id&&(op.consumer->predicate.required&(1u<<bit)))usedFlags[id-1]|=uint8_t(1u<<bit);}
        const bool compact=options&&options->foldTemps;
        if(metadata){grow(metadata->materializedFlags,m.flagProducers.size());metadata->materializedFlags.resize(m.flagProducers.size());}
        auto flagText = [&](const DataFlowFlagProducer& flag, X86Flag bit) -> std::string {
            if (!flagValue(flag, bit, [](auto) { return std::optional<uint64_t>{0}; }).has_value()) return {};
            const auto a = narrow("e" + std::to_string(flag.left), flag.widthBits);
            const auto z = narrow("e" + std::to_string(flag.right), flag.widthBits);
            auto r = narrow("e" + std::to_string(flag.result), flag.widthBits);
            if (flag.kind == CmpKind::Cmp) r = narrow(a + " - " + z, flag.widthBits);
            else if (flag.kind == CmpKind::TestZero) r = a;
            else if (flag.kind == CmpKind::TestAnd) r = "(" + a + " & " + z + ")";
            const auto high = num(uint64_t{1} << (flag.widthBits - 1));
            if (bit == X86Flag::Zero) return "(" + r + " == 0)";
            if (bit == X86Flag::Sign) return "((" + r + " & " + high + ") != 0)";
            if (flag.kind == CmpKind::TestZero || flag.kind == CmpKind::TestAnd || flag.kind == CmpKind::LogicResult)
                return python ? "False" : "0";
            if (bit == X86Flag::Carry) {
                if (flag.kind == CmpKind::Cmp || flag.kind == CmpKind::SubResult) return "(" + a + " < " + z + ")";
                if (flag.kind == CmpKind::AddResult) return "(" + r + " < " + a + ")";
                if (flag.kind == CmpKind::NegResult) return "(" + a + " != 0)";
            }
            if (flag.kind == CmpKind::IncResult) return "(" + a + " == " + num((uint64_t{1} << (flag.widthBits - 1)) - 1) + ")";
            if (flag.kind == CmpKind::DecResult || flag.kind == CmpKind::NegResult) return "(" + a + " == " + high + ")";
            const auto first = "(" + a + " ^ " + z + ")";
            return std::string("(((") + (flag.kind == CmpKind::AddResult ? "~" : "") + first + " & (" + a + " ^ " + r + ")) & " + high + ") != 0)";
        };
        auto flagPredicateText = [&](const DataFlowPredicate& predicate, size_t owner) -> std::string {
            std::array<std::string,5> f;
            for (size_t i = 0; i < f.size(); ++i) {
                if (!(predicate.required & (1u << i))) continue;
                const auto id = predicate.flags[i];
                if (!id || flagText(m.flagProducers[id - 1], static_cast<X86Flag>(i)).empty())
                    return "unknown_predicate(" + num(owner) + ")";
                f[i] = "f" + std::to_string(id) + "_" + std::to_string(i);
            }
            const auto no = [&](const std::string& v) { return std::string(python ? "(not " : "(!") + v + ")"; };
            const std::string andOp = python ? " and " : " && ", orOp = python ? " or " : " || ";
            using C = DataFlowCondition; std::string expression;
            switch (predicate.condition) {
            case C::E:expression=f[1];break; case C::NE:expression=no(f[1]);break;
            case C::A:expression=no(f[0])+andOp+no(f[1]);break; case C::AE:expression=no(f[0]);break;
            case C::B:expression=f[0];break; case C::BE:expression=f[0]+orOp+f[1];break;
            case C::G:expression=no(f[1])+andOp+"("+f[2]+" == "+f[3]+")";break;
            case C::GE:expression=f[2]+" == "+f[3];break; case C::L:expression=f[2]+" != "+f[3];break;
            case C::LE:expression=f[1]+orOp+"("+f[2]+" != "+f[3]+")";break;
            case C::S:expression=f[2];break;case C::NS:expression=no(f[2]);break;
            case C::O:expression=f[3];break;case C::NO:expression=no(f[3]);break;
            case C::P:expression=f[4];break;case C::NP:expression=no(f[4]);break;
            default:return "unknown_predicate(" + num(owner) + ")";
            }
            expression = "(" + expression + ")";
            return predicate.negate ? no(expression) : expression;
        };
        // Folding is an expression-arena operation. A pure node is moved only
        // into its one same-instruction expression user. Memory/pair helpers,
        // snapshots, flag inputs, predicates and effect roots stay materialized.
        using Fragment=DecompileOutputFragment;
        std::vector<size_t> uses(m.expressions.size()+1), user(m.expressions.size()+1,SIZE_MAX);
        std::vector<bool> inlineExpression(m.expressions.size()+1);
        std::vector<Fragment> folded(m.expressions.size()+1);
        const bool forward=compact&&options->forwardValues;
        const bool readable=options&&(options->conditionGloss||forward);
        std::vector<Fragment> expanded(readable?m.expressions.size()+1:0), forwarded(forward?m.ir->values.size()+1:0);
        std::vector<size_t> forwardBlock(forward?m.ir->values.size()+1:0,SIZE_MAX);
        std::vector<bool> pure(readable?m.expressions.size()+1:0);
        retainedBytes=plus(retainedBytes,plus(times(expanded.size()+forwarded.size(),sizeof(Fragment)),
            plus(times(forwardBlock.size(),sizeof(size_t)),pure.size())));b.bytes(retainedBytes);
        if(metadata){grow(metadata->predicateExpressions,m.operations.size());metadata->predicateExpressions.resize(m.operations.size());}
        auto keepFragment=[&](Fragment& target,const Fragment& value){
            const auto bytes=plus(value.text.capacity()+1,times(value.spans.capacity(),sizeof(DecompileOutputSpan)));
            b.charge(value.text.size()+value.spans.size());b.bytes(plus(retainedBytes,bytes));
            target=value;retainedBytes=plus(retainedBytes,bytes);b.bytes(retainedBytes);
        };
        const auto foldBytes=times(m.expressions.size()+1,sizeof(size_t)*2+sizeof(Fragment)+1);
        retainedBytes=plus(retainedBytes,foldBytes);b.bytes(retainedBytes);
        auto reference=[&](DataFlowExpressionId id,size_t use=SIZE_MAX){b.charge();if(id){++uses.at(id);user.at(id)=use;}};
        if(options&&options->foldTemps){
            for(size_t i=0;i<m.expressions.size();++i){const auto& x=m.expressions[i];reference(x.left,i);reference(x.right,i);reference(x.third,i);}
            for(const auto& op:m.operations){for(size_t e=0;e<op.effectCount;++e){reference(op.effects[e].expression);reference(op.effects[e].memory.address);}
                if(op.call)reference(op.call->indirect);if(op.consumer){reference(op.consumer->selected);reference(op.consumer->memory.address);}}
            for(size_t i=0;i<m.flagProducers.size();++i)if(!compact||usedFlags[i]){const auto& flag=m.flagProducers[i];reference(flag.left);reference(flag.right);reference(flag.result);}
            for(const auto& snapshot:m.snapshots)reference(snapshot.expression);
            for(size_t i=0;i<m.expressions.size();++i){b.charge();const auto& x=m.expressions[i];
                inlineExpression[i+1]=uses[i+1]==1&&user[i+1]!=SIZE_MAX&&m.expressions[user[i+1]].operation==x.operation&&
                    (x.kind==DataFlowTypedExpression::Kind::Leaf||x.kind==DataFlowTypedExpression::Kind::Operation||x.kind==DataFlowTypedExpression::Kind::Insert)&&x.leaf!=DataFlowLeafKind::UnresolvedSymbol;}
        }
        if(compact)for(const auto& op:m.operations)if(op.converted&&op.effectCount==1&&op.effects[0].kind==DataFlowTypedEffect::Kind::Register){
            const auto id=op.effects[0].expression;const auto& x=m.expressions[id-1];b.charge();
            if(uses[id]==1&&(x.kind==DataFlowTypedExpression::Kind::Leaf||x.kind==DataFlowTypedExpression::Kind::Operation||x.kind==DataFlowTypedExpression::Kind::Insert)&&x.leaf!=DataFlowLeafKind::UnresolvedSymbol)inlineExpression[id]=true;
        }
        auto expression=[&](DataFlowExpressionId id)->Fragment{return id&&inlineExpression[id]?folded[id]:Fragment("e"+std::to_string(id));};
        auto narrowExpression=[&](Fragment x,uint16_t w){
            if(compact&&!python&&w==64)return Fragment("(")+x+")";
            return Fragment("((")+x+") & "+num(mask(w))+")";
        };
        auto signExpression=[&](Fragment x,uint16_t w){const auto bit=num(uint64_t{1}<<(w-1));return Fragment("(((")+narrowExpression(x,w)+") ^ "+bit+") - "+bit+")";};
        auto directPredicate=[&](const DataFlowPredicate& predicate,size_t owner)->Fragment {
            if(!options||!options->conditionGloss||!options->forwardValues)return {};
            DataFlowFlagId producer=0;
            for(size_t bit=0;bit<5;++bit)if(predicate.required&(1u<<bit)){
                b.charge();const auto id=predicate.flags[bit];if(!id||(producer&&producer!=id))return {};producer=id;
            }
            if(!producer)return {};const auto& flag=m.flagProducers[producer-1];
            if(!flag.widthKnown||flag.operation>=owner||m.operations[flag.operation].block!=m.operations[owner].block)return {};
            if(!flag.left||expanded[flag.left].empty()||!pure[flag.left])return {};
            Fragment left=expanded[flag.left],right;
            if(flag.right){if(expanded[flag.right].empty()||!pure[flag.right])return {};right=expanded[flag.right];}
            using C=DataFlowCondition;const char* relation=nullptr;bool signedOrder=false;
            switch(predicate.condition){
            case C::E:relation="==";break;case C::NE:relation="!=";break;
            case C::B:relation="<";break;case C::BE:relation="<=";break;
            case C::A:relation=">";break;case C::AE:relation=">=";break;
            case C::L:relation="<";signedOrder=true;break;case C::LE:relation="<=";signedOrder=true;break;
            case C::G:relation=">";signedOrder=true;break;case C::GE:relation=">=";signedOrder=true;break;
            default:return {};
            }
            if(flag.kind==CmpKind::TestZero||flag.kind==CmpKind::TestAnd){
                if(predicate.condition!=C::E&&predicate.condition!=C::NE)return {};
                if(flag.kind==CmpKind::TestAnd)left=Fragment("(")+left+" & "+right+")";
                right="0";
            }else if(flag.kind!=CmpKind::Cmp||right.empty())return {};
            if(signedOrder){const auto high=num(uint64_t{1}<<(flag.widthBits-1));left=Fragment("(")+left+" ^ "+high+")";right=Fragment("(")+right+" ^ "+high+")";}
            auto rendered=Fragment("(")+left+" "+relation+" "+right+")";
            if(predicate.negate)rendered=Fragment(python?"(not ":"(!")+rendered+")";
            if(rendered.text.size()>4096)return {};return rendered;
        };
        size_t expressionIndex = 0, snapshotIndex = 0, flagIndex = 0;
        for (size_t operationIndex = 0; operationIndex < m.operations.size(); ++operationIndex) {
            const auto &op = m.operations[operationIndex];
            const bool ownsFlags = flagIndex < m.flagProducers.size() && m.flagProducers[flagIndex].operation == operationIndex;
            for (const auto &display : op.memoryDisplay) {
                b.charge(display.text.size());
                b.bytes(plus(retainedBytes, times(display.text.size(), 4) + 128));
                std::string escaped;
                static constexpr char hex[] = "0123456789ABCDEF";
                for (unsigned char c : display.text) {
                    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == ' ')
                        escaped += static_cast<char>(c);
                    else { escaped += "\\x"; escaped += hex[c >> 4]; escaped += hex[c & 15]; }
                }
                line(std::string(python ? "# " : "// ") + (display.typedName ? "memory type name: " : "memory reference: ") + escaped, op, 0, false);
            }
            for (; expressionIndex < m.expressions.size() &&
                   m.expressions[expressionIndex].operation == operationIndex;
                 ++expressionIndex) {
                const size_t i = expressionIndex;
                b.charge();
                const auto &x = m.expressions[i];
                if (names && x.kind == DataFlowTypedExpression::Kind::Leaf &&
                    (x.leaf == DataFlowLeafKind::SymbolAddress ||
                     x.leaf == DataFlowLeafKind::LiteralAddress) && !x.display.empty()) {
                    b.charge(x.display.size());
                    b.bytes(plus(retainedBytes, times(x.display.size(), 4) + 128));
                    std::string escaped;
                    static constexpr char digits[] = "0123456789ABCDEF";
                    for (unsigned char c : x.display) {
                        // Keep readable captured spelling, but no newline,
                        // control byte or C line-splicing backslash may escape
                        // the comment. The expression remains its numeric VA.
                        if (c >= 0x20 && c < 0x7F && c != '\\')
                            escaped += static_cast<char>(c);
                        else { escaped += "\\x"; escaped += digits[c >> 4]; escaped += digits[c & 15]; }
                    }
                    line(std::string(python ? "# " : "// ") +
                         (x.leaf == DataFlowLeafKind::LiteralAddress ? "literal reference: " : "symbol reference: ") +
                         escaped, op, 0, false);
                }
                if (!op.converted && !ownsFlags)
                    continue;
                const auto a = expression(x.left), z = expression(x.right);
                Fragment rhs;
                if (x.kind == DataFlowTypedExpression::Kind::Leaf) {
                    if (x.leaf == DataFlowLeafKind::Register) {
                        Fragment input(valueName(x.value));input.value(x.value,0,true,false);
                        if(forward&&forwardBlock[x.value]==op.block&&!forwarded[x.value].empty())input=forwarded[x.value];
                        if(compact&&!x.offsetBits&&x.widthBits==m.storageBits)rhs=std::move(input);
                        else rhs=narrowExpression(input+" >> "+std::to_string(x.offsetBits),x.widthBits);
                    }
                    else if (x.leaf == DataFlowLeafKind::UnresolvedSymbol)
                        rhs = "unresolved_symbol_" + std::to_string(i + 1);
                    else
                        rhs = num(x.constant);
                } else if (x.kind == DataFlowTypedExpression::Kind::MemoryLoad)
                    rhs = (x.memory.addressBits ? "load" : "unknown_load") + std::to_string(x.widthBits) + "(" + num(x.memory.before) + ", " + a + ", " + num(x.memory.addressBits) + ")";
                else if (x.kind == DataFlowTypedExpression::Kind::PairLow || x.kind == DataFlowTypedExpression::Kind::PairHigh) {
                    const bool division = x.pair == DataFlowPairKind::UnsignedDivide || x.pair == DataFlowPairKind::SignedDivide;
                    const bool signedPair = x.pair == DataFlowPairKind::SignedMultiply || x.pair == DataFlowPairKind::SignedDivide;
                    rhs = std::string(signedPair ? "s" : "u") + (division ?
                        (x.kind == DataFlowTypedExpression::Kind::PairHigh ? "rem" : "div") :
                        (x.kind == DataFlowTypedExpression::Kind::PairHigh ? "mulhi" : "mullo")) +
                        std::to_string(x.widthBits) + "(" + (division ? expression(x.third) + ", " : Fragment("")) + a + ", " + z + ")";
                } else if (x.kind == DataFlowTypedExpression::Kind::Insert)
                    rhs = narrowExpression("(" + a + " & " + num(~(mask(x.widthBits) << x.offsetBits)) +
                                     ") | ((" + narrowExpression(z, x.widthBits) + ") << " +
                                     std::to_string(x.offsetBits) + ")",
                                 m.storageBits);
                else {
                    const auto w = x.widthBits;
                    const char *symbol = nullptr;
                    switch (x.opcode) {
                    case IntermediateOpcode::Copy:
                    case IntermediateOpcode::ZeroExtend:
                        rhs = compact&&x.left&&m.expressions[x.left-1].widthBits<=w?a:narrowExpression(a,w);
                        break;
                    case IntermediateOpcode::SignExtend:
                        rhs = signExpression(a, w);
                        break;
                    case IntermediateOpcode::Add:
                        symbol = "+";
                        break;
                    case IntermediateOpcode::Subtract:
                        symbol = "-";
                        break;
                    case IntermediateOpcode::Multiply:
                        symbol = "*";
                        break;
                    case IntermediateOpcode::And:
                        symbol = "&";
                        break;
                    case IntermediateOpcode::Or:
                        symbol = "|";
                        break;
                    case IntermediateOpcode::Xor:
                        symbol = "^";
                        break;
                    case IntermediateOpcode::Negate:
                        rhs = narrowExpression("0" + (python ? std::string() : "ULL") + " - " + a, w);
                        break;
                    case IntermediateOpcode::Not:
                        rhs = narrowExpression("~" + a, w);
                        break;
                    case IntermediateOpcode::ShiftLeft:
                    case IntermediateOpcode::ShiftRight:
                        rhs = narrowExpression(
                            narrowExpression(a, w) +
                                (x.opcode == IntermediateOpcode::ShiftLeft ? " << " : " >> ") +
                                "(" + z + " & " + num(w == 64 ? 63 : 31) + ")",
                            w);
                        break;
                    case IntermediateOpcode::ArithmeticShiftRight: {
                        const auto count = "(" + z + " & " + num(w == 64 ? 63 : 31) + ")";
                        const auto signedValue = signExpression(a, w);
                        if (python)
                            rhs = narrowExpression(signedValue + " >> " + count, w);
                        else
                            rhs =
                                narrowExpression("(" + signedValue + " >> " + count + ") | ((" + count +
                                           " && (" + signedValue + " >> 63)) ? (~0ULL << ((64 - " +
                                           count + ") & 63)) : 0ULL)",
                                       w);
                        break;
                    }
                    default:
                        refuse(DecompileOutputStatus::InvalidBinding);
                    }
                    if (symbol)
                        rhs = narrowExpression(a + " " + symbol + " " + z, w);
                }
                if(readable)pure[i+1]=(x.kind==DataFlowTypedExpression::Kind::Leaf&&x.leaf!=DataFlowLeafKind::UnresolvedSymbol)||
                    ((x.kind==DataFlowTypedExpression::Kind::Operation||x.kind==DataFlowTypedExpression::Kind::Insert)&&
                     (!x.left||pure[x.left])&&(!x.right||pure[x.right])&&(!x.third||pure[x.third]));
                if(readable&&pure[i+1]&&rhs.text.size()<=4096)keepFragment(expanded[i+1],rhs);
                const auto prefix =
                    declaration + std::string("e") + std::to_string(i + 1) + " = ";
                b.charge(rhs.text.size()+rhs.spans.size());
                b.bytes(plus(retainedBytes,plus(rhs.text.capacity()+1,times(rhs.spans.capacity(),sizeof(DecompileOutputSpan)))));
                // Expansion remains bounded even for repeated C shift fragments.
                if(inlineExpression[i+1]&&rhs.text.size()>4096)inlineExpression[i+1]=false;
                if(inlineExpression[i+1]){
                    retainedBytes=plus(retainedBytes,plus(rhs.text.capacity()+1,times(rhs.spans.capacity(),sizeof(DecompileOutputSpan))));
                    folded[i+1]=std::move(rhs);continue;
                }
                const auto begin=out.text.size()+prefix.size();
                if(metadata){grow(metadata->materializedExpressions,metadata->materializedExpressions.size()+1);metadata->materializedExpressions.push_back(static_cast<DataFlowExpressionId>(i+1));}
                line(prefix + rhs.text + (python ? "" : ";"), op, 0, false);
                for(const auto& span:rhs.spans)if(span.value){
                    DecompileTokenRange token;token.byteOffset=begin+span.offset;token.byteLength=span.length;
                    token.line=out.lineVA.size()-1;token.origins={op.origin};token.values.push_back({0,true,false,span.value,0});addToken(std::move(token));
                }
            }
            b.charge();
            for (; flagIndex < m.flagProducers.size() && m.flagProducers[flagIndex].operation == operationIndex; ++flagIndex) {
                const auto& flags = m.flagProducers[flagIndex];
                for (size_t bit = 0; bit < 5; ++bit) {
                    if (!(flags.mask & (1u << bit))||(compact&&!(usedFlags[flagIndex]&(1u<<bit)))) continue;
                    if(metadata)metadata->materializedFlags[flagIndex]|=uint8_t(1u<<bit);
                    auto rhs = flagText(flags, static_cast<X86Flag>(bit));
                    if (rhs.empty()) rhs = "unknown_flag(" + num(flagIndex + 1) + ", " + num(bit) + ")";
                    line(declaration + std::string("f") + std::to_string(flagIndex + 1) + "_" + std::to_string(bit) + " = " + rhs + (python ? "" : ";"), op, 0, false);
                }
            }
            for (; snapshotIndex < m.snapshots.size() && m.snapshots[snapshotIndex].operation == operationIndex; ++snapshotIndex) {
                const auto& snapshot = m.snapshots[snapshotIndex];
                b.charge(snapshot.stores.size() + snapshot.predecessors.size() + 1);
                std::string rhs;
                if (snapshot.kind == DataFlowSnapshotUse::Kind::Register) rhs = narrow(valueName(snapshot.value), snapshot.widthBits);
                else if (snapshot.kind == DataFlowSnapshotUse::Kind::Expression) rhs = narrow("e" + std::to_string(snapshot.expression), snapshot.widthBits);
                else if (snapshot.kind == DataFlowSnapshotUse::Kind::Stack)
                    rhs = "stack_snapshot(" + num(snapshotIndex + 1) + ", " + num(snapshot.memory) + ", " +
                        num(snapshot.stack.root) + ", " + num(snapshot.stack.generation) + ", " +
                        num(static_cast<uint64_t>(snapshot.stack.offset)) + ", " + num(snapshot.widthBits) + ")";
                else rhs = "unknown_snapshot(" + num(snapshotIndex + 1) + ")";
                line(declaration + DataFlowSnapshotName(snapshot,snapshotIndex+1) + " = " + rhs + (python ? "" : ";"), op, 0, false);
            }
            if (op.call) {
                const auto& call = *op.call;
                if (!call.callableRole.empty()) {
                    const auto detail = "Documented API roles for " + call.callableRole +
                        "; result " + call.resultRole + " is " + std::to_string(call.resultRoleBits) +
                        " bits." + (call.resultRoleBits < m.storageBits ? " Upper bits remain unknown." : "") +
                        " Generated names, not recovered source names.";
                    line(std::string(python ? "# " : "// ") + detail,op,0,false);
                }
                if (!call.provider.empty()) {
                    b.charge(call.provider.size()); b.bytes(plus(retainedBytes, times(call.provider.size(),4)+128));
                    std::string escaped; static constexpr char digits[]="0123456789ABCDEF";
                    for (unsigned char c : call.provider) {
                        if ((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='_'||c==' ') escaped+=static_cast<char>(c);
                        else { escaped+="\\x";escaped+=digits[c>>4];escaped+=digits[c&15]; }
                    }
                    const std::string commentPrefix = python ? "# call name: " : "// call name: ";
                    const auto commentOffset = out.text.size() + commentPrefix.size();
                    line(commentPrefix + escaped,op,0,false);
                    if (names && call.kind == DataFlowCallTargetKind::Direct) {
                        DecompileTokenRange token; token.kind = DecompileTokenKind::Callee;
                        token.byteOffset = commentOffset; token.byteLength = escaped.size();
                        token.line = out.lineVA.size() - 1; token.origins = {op.origin};
                        addToken(std::move(token));
                        grow(out.calleeLinks, out.calleeLinks.size() + 1);
                        out.calleeLinks.push_back({commentOffset, escaped.size(), call.target, true,
                                                  op.origin, escaped});
                        retainedBytes = plus(retainedBytes, textBytes(out.calleeLinks.back().displayName));
                        b.bytes(retainedBytes);
                    }
                }
                const auto name = std::string(call.kind == DataFlowCallTargetKind::Direct ? "call_direct_" :
                    call.kind == DataFlowCallTargetKind::ImportSlot ? "call_import_" :
                    call.kind == DataFlowCallTargetKind::Indirect ? "call_indirect_" : "call_unknown_") + std::to_string(operationIndex);
                std::string args;
                if (call.indirect) args = "e" + std::to_string(call.indirect);
                for (size_t i=0;i<call.arguments.size();++i) {
                    const auto argument=call.arguments[i];
                    if (!args.empty()) args += ", ";
                    const auto snapshot=DataFlowSnapshotName(m.snapshots[argument-1],argument);
                    args += call.argumentWidths.empty() ? snapshot : narrow(snapshot,call.argumentWidths[i]);
                }
                const bool retainResult=call.result&&(call.resultRetained||lineOperations);
                const auto prefix = retainResult ? declaration + valueName(call.result) + " = " : "";
                const auto offset = out.text.size() + prefix.size();
                line(prefix + name + "(" + args + ")" + (python ? "" : ";"), op, retainResult ? call.result : 0, true);
                if (call.kind == DataFlowCallTargetKind::Direct) {
                    DecompileTokenRange token; token.kind = DecompileTokenKind::Callee;
                    token.byteOffset = offset; token.byteLength = name.size(); token.line = out.lineVA.size() - 1;
                    token.origins = {op.origin}; addToken(std::move(token));
                    grow(out.calleeLinks, out.calleeLinks.size() + 1);
                    out.calleeLinks.push_back({offset, name.size(), call.target, true, op.origin, name});
                    retainedBytes = plus(retainedBytes, textBytes(out.calleeLinks.back().displayName)); b.bytes(retainedBytes);
                }
            }
            const auto& controlSource=m.ir->blocks[op.block].control;
            const bool controlOnlyJump=lineOperations&&op.consumer&&op.consumer->kind==DataFlowPredicateConsumer::Kind::Branch&&
                (controlSource.isUncond||controlSource.flow==FlowKind::UnconditionalBranch||controlSource.flow==FlowKind::IndirectBranch);
            if (op.consumer&&!controlOnlyJump) {
                const auto& consumer = *op.consumer;
                const auto predicate = "p" + std::to_string(operationIndex);
                const auto gloss=directPredicate(consumer.predicate,operationIndex);
                const auto rendered=gloss.empty()?Fragment(flagPredicateText(consumer.predicate,operationIndex)):gloss;
                const auto prefix=declaration+predicate+" = ";const auto begin=out.text.size()+prefix.size();
                line(prefix+rendered.text+(python?"":";"),op,0,false);
                for(const auto& span:rendered.spans)if(span.value){DecompileTokenRange token;token.byteOffset=begin+span.offset;token.byteLength=span.length;token.line=out.lineVA.size()-1;token.origins={op.origin};token.values.push_back({0,true,false,span.value,0});addToken(std::move(token));}
                if(metadata&&!gloss.empty())keepFragment(metadata->predicateExpressions[operationIndex],gloss);
                auto& origins = out.lineOriginSets.back();
                for (size_t bit = 0; bit < 5; ++bit) {
                    if (!(consumer.predicate.required & (1u << bit)) || !consumer.predicate.flags[bit]) continue;
                    const auto origin = m.operations[m.flagProducers[consumer.predicate.flags[bit] - 1].operation].origin;
                    if (std::none_of(origins.begin(), origins.end(), [&](const auto& x) { return x.va == origin.va && x.valid == origin.valid; })) {
                        const auto capacity = origins.capacity(); origins.push_back(origin);
                        retainedBytes = plus(retainedBytes, times(origins.capacity() - capacity, sizeof(SourceOrigin))); b.bytes(retainedBytes);
                    }
                }
                if (consumer.kind != DataFlowPredicateConsumer::Kind::Branch && consumer.bindingKnown) {
                    const auto& destination = consumer.destination;
                    if (consumer.memory.writes) {
                        const auto& memory = consumer.memory;
                        line((memory.addressBits ? "store" : "unknown_store") + std::to_string(memory.widthBits) + "(" + num(memory.before) + ", " + num(memory.after) + ", e" + std::to_string(memory.address) + ", " + predicate + ", " + num(memory.addressBits) + ")" + (python ? "" : ";"), op, 0, false);
                    } else {
                        const auto old = valueName(consumer.oldValue);
                        const auto replacement = consumer.kind == DataFlowPredicateConsumer::Kind::Set ? predicate :
                            consumer.selected ? "e" + std::to_string(consumer.selected) : "unknown_snapshot(" + num(operationIndex) + ")";
                        auto selected = narrow(replacement, destination.widthBits);
                        if (!destination.zeroExtendsStorage && destination.widthBits < m.storageBits) {
                            const auto field = mask(destination.widthBits) << destination.offsetBits;
                            selected = "((" + old + " & " + num(~field & mask(m.storageBits)) + ") | ((" + selected + " << " + num(destination.offsetBits) + ") & " + num(field) + "))";
                        }
                        auto value = selected;
                        if (consumer.kind == DataFlowPredicateConsumer::Kind::Move) {
                            const auto unselected = destination.zeroExtendsStorage ? narrow(old, destination.widthBits) : old;
                            value = python ? "(" + selected + " if " + predicate + " else " + unselected + ")" :
                                "(" + predicate + " ? " + selected + " : " + unselected + ")";
                        }
                        line(declaration + valueName(consumer.output) + " = " + value + (python ? "" : ";"), op, consumer.output, true);
                    }
                }
            }
            if (op.converted) {
                for (size_t effectIndex = 0; effectIndex < op.effectCount; ++effectIndex) {
                    const auto &effect = op.effects[effectIndex];
                    if (effect.kind == DataFlowTypedEffect::Kind::Register){
                        const auto rhs=expression(effect.expression);const auto prefix=declaration+valueName(effect.output)+" = ";const auto begin=out.text.size()+prefix.size();
                        line(prefix+rhs.text+(python?"":";"),op,effect.output,true);
                        if(forward&&pure[effect.expression]&&!expanded[effect.expression].empty()){
                            keepFragment(forwarded[effect.output],expanded[effect.expression]);forwardBlock[effect.output]=op.block;
                        }
                        for(const auto& span:rhs.spans)if(span.value){DecompileTokenRange token;token.byteOffset=begin+span.offset;token.byteLength=span.length;token.line=out.lineVA.size()-1;token.origins={op.origin};token.values.push_back({0,true,false,span.value,0});addToken(std::move(token));}
                    }else
                        line((effect.memory.addressBits ? "store" : "unknown_store") + std::to_string(effect.memory.widthBits) + "(" + num(effect.memory.before) + ", " + num(effect.memory.after) + ", e" +
                             std::to_string(effect.memory.address) + ", e" +
                             std::to_string(effect.expression) + ", " + num(effect.memory.addressBits) + ")" + (python ? "" : ";"), op, 0, false);
                }
            } else
                line((python ? "# pending producer " : "// pending producer ") +
                         std::to_string(static_cast<int>(op.pending)),
                     op, 0, false);
        }
        b.charge();
        if(lineOperations)*lineOperations=std::move(ownership);
        result = std::move(out);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const Refusal &e) {
        status = e.status;
    } catch (const std::bad_alloc &) {
        status = DecompileOutputStatus::AllocationFailure;
    } catch (...) {
        status = DecompileOutputStatus::Failed;
    }
    return false;
}
size_t EstimateDataFlowTypedRetainedBytes(const DataFlowTypedModel& model) noexcept {
    try {DataFlowTypedControl control;control.limits.work=SIZE_MAX;control.limits.retainedBytes=SIZE_MAX;Budget budget{control};return measureModel(model,budget);}catch(...){return SIZE_MAX;}
}
bool TryRenderDataFlowTyped(const DataFlowTypedModel& model,bool python,DecompResult& result,
    DecompileOutputStatus& status,const DataFlowTypedControl& control) {
    return renderDataFlowTyped(model,python,result,status,control,nullptr);
}
bool detail::TryRenderDataFlowOperations(const DataFlowTypedModel& model,bool python,
    DataFlowOperationOutput& result,DecompileOutputStatus& status,const DataFlowTypedControl& control,
    const DataFlowRenderOptions* options) {
    DataFlowOperationOutput prepared;
    if(!renderDataFlowTyped(model,python,prepared.output,status,control,&prepared.lineOperations,options,&prepared))return false;
    result=std::move(prepared);return true;
}
} // namespace ds
