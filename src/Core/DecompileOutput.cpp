#include "DecompileOutputWriter.h"
#include <algorithm>
#include <array>
#include <limits>
#include <set>

namespace ds {
namespace {
using Operand=DecompilePresentationOperand;
using Expression=DecompilePresentationExpression;
using Statement=DecompilePresentationStatement;
using Relation=DecompilePresentationRelation;
using BoundText=DecompileOutputFragment;
uint64_t maskFor(unsigned width) { return width == 64 ? UINT64_MAX : (uint64_t{1} << width) - 1; }
uint32_t valueGroup(const DecompilePresentationBindings* bindings, DecompileIRValueId value) {
    return bindings && bindings->valueGroups && value < bindings->valueGroups->size()
        ? (*bindings->valueGroups)[value] : 0;
}
BoundText variable(const std::string& storage, DecompileIRValueId value,
                   const DecompilePresentationBindings* bindings, bool reads = true, bool writes = false, uint32_t temporary = 0) {
    const auto group = valueGroup(bindings, value);
    const std::string* alias = bindings && group && group < bindings->aliases.size()
        && !bindings->aliases[group].empty() ? &bindings->aliases[group] : nullptr;
    BoundText result(alias ? *alias : storage);
    result.value(value, group, reads, writes, temporary);
    return result;
}

BoundText formalParameter(const DecompilePresentationParameter& parameter,
                         const DecompilePresentationBindings* bindings, bool reads) {
    BoundText result(parameter.name);
    result.value(parameter.value, valueGroup(bindings, parameter.value), reads, false);
    return result;
}

std::string number(uint64_t value, bool python) { return std::to_string(value) + (python ? "" : "ULL"); }
BoundText wrap(const BoundText& expression, unsigned width, bool python) {
    return "(" + expression + " & " + number(maskFor(width), python) + ")";
}
BoundText renderOperand(const Operand& value, bool python, const DecompilePresentationBindings* bindings) {
    if (value.immediate) return number(value.constant, python);
    auto storage = variable(value.mergeName.empty() ? value.storage : value.mergeName, value.value, bindings, true, false, value.temporary);
    if (value.offsetBits) storage = "(" + storage + " >> " + std::to_string(value.offsetBits) + ")";
    return wrap(storage, value.widthBits, python);
}
BoundText renderCondition(const Statement& statement, bool python, const DecompilePresentationBindings* bindings);
BoundText renderExpression(const Expression& value, bool python, const DecompilePresentationBindings* bindings) {
    if (value.opcode == IntermediateOpcode::Select && value.predicate) {
        const auto& predicate = *value.predicate;
        Statement condition;
        condition.expression.left = predicate.left; condition.expression.right = predicate.right;
        condition.expression.widthBits = predicate.widthBits;
        condition.relation = predicate.relation; condition.test = predicate.test;
        const auto test = renderCondition(condition, python, bindings);
        const auto yes = renderOperand(value.left, python, bindings), no = renderOperand(value.right, python, bindings);
        return python ? "(" + yes + " if " + test + " else " + no + ")"
                      : "(" + test + " ? " + yes + " : " + no + ")";
    }
    if (value.opcode == IntermediateOpcode::Address && value.address) {
        const auto& address = *value.address;
        const auto sum = renderOperand(address.base, python, bindings) + " + (" +
            renderOperand(address.index, python, bindings) + " * " + number(address.scale, python) + ") + " +
            number(address.displacement, python);
        return wrap(wrap(sum, address.addressWidthBits, python), value.widthBits, python);
    }
    const BoundText left = renderOperand(value.left, python, bindings);
    if (value.opcode == IntermediateOpcode::Copy) return left;
    if (value.opcode == IntermediateOpcode::ZeroExtend) return left;
    if (value.opcode == IntermediateOpcode::SignExtend) {
        const auto sign = number(uint64_t{1} << (value.left.widthBits - 1), python);
        return wrap("((" + left + " ^ " + sign + ") - " + sign + ")", value.widthBits, python);
    }
    if (value.opcode == IntermediateOpcode::Not) return wrap("~" + left, value.widthBits, python);
    if (value.opcode == IntermediateOpcode::Negate) return wrap(number(0, python) + " - " + left, value.widthBits, python);
    const BoundText right = renderOperand(value.right, python, bindings);
    const BoundText count = "(" + right + " & " + std::to_string(value.widthBits == 64 ? 63 : 31) + ")";
    const char* op = nullptr;
    switch (value.opcode) {
        case IntermediateOpcode::Add: op = "+"; break;
        case IntermediateOpcode::Subtract: op = "-"; break;
        // Operands are unsigned and width-masked: the low product is identical
        // for signed IMUL, with defined C wraparound and Python truncation.
        case IntermediateOpcode::Multiply: op = "*"; break;
        case IntermediateOpcode::And: op = "&"; break;
        case IntermediateOpcode::Or: op = "|"; break;
        case IntermediateOpcode::Xor: op = "^"; break;
        case IntermediateOpcode::ShiftLeft: return wrap(left + " << " + count, value.widthBits, python);
        case IntermediateOpcode::ShiftRight: return wrap(left + " >> " + count, value.widthBits, python);
        case IntermediateOpcode::ArithmeticShiftRight: {
            const std::string sign = number(uint64_t{1} << (value.widthBits - 1), python);
            if (python) return wrap("((" + left + " ^ " + sign + ") - " + sign + ") >> " + count, value.widthBits, true);
            const std::string mask = number(maskFor(value.widthBits), false);
            return "((" + left + " >> " + count + ") | ((" + left + " & " + sign + ") ? (" + mask + " ^ (" + mask + " >> " + count + ")) : 0ULL))";
        }
        default: break;
    }
    return op ? wrap(left + " " + op + " " + right, value.widthBits, python) : left;
}

BoundText renderCondition(const Statement& statement, bool python, const DecompilePresentationBindings* bindings) {
    if(statement.compound) {
        const auto leaf=[&](const DecompilePresentationPredicate& predicate) {
            Statement local;local.expression.left=predicate.left;local.expression.right=predicate.right;
            local.expression.widthBits=predicate.widthBits;local.relation=predicate.relation;local.test=predicate.test;
            return renderCondition(local,python,bindings);
        };
        const auto& compound=*statement.compound;
        const auto first=leaf(compound.first),second=leaf(compound.second);
        const auto right=compound.invertSecond?(python?"not (":"!(")+second+")":"("+second+")";
        return "("+first+")"+(compound.conjunction?(python?" and ":" && "):(python?" or ":" || "))+right;
    }
    BoundText left = renderOperand(statement.expression.left, python, bindings), right = renderOperand(statement.expression.right, python, bindings);
    if (statement.test) { left = "(" + left + " & " + right + ")"; right = "0"; }
    const bool signedComparison = statement.relation >= Relation::Less;
    if (signedComparison) {
        const std::string sign = number(uint64_t{1} << (statement.expression.widthBits - 1), python);
        left = "(" + left + " ^ " + sign + ")"; right = "(" + right + " ^ " + sign + ")";
    }
    const char* op = "==";
    switch (statement.relation) {
        case Relation::NotEqual: op = "!="; break;
        case Relation::Below: case Relation::Less: op = "<"; break;
        case Relation::BelowEqual: case Relation::LessEqual: op = "<="; break;
        case Relation::Above: case Relation::Greater: op = ">"; break;
        case Relation::AboveEqual: case Relation::GreaterEqual: op = ">="; break;
        default: break;
    }
    return left + " " + op + " " + right;
}

} // namespace

namespace {
DecompResult renderPrepared(const DecompilePresentation& program, bool python,
    const DecompilePresentationBindings* bindings, const DecompileIRFunction* ir,
    const DecompileOutputControl& control) {
    ValidateDecompileOutputModel(program, bindings, control);
    DecompileOutputWriter writer(ir, control, python, bindings);
    auto line = [&](const BoundText& text, SourceOrigin origin = {}, std::vector<SourceOrigin> origins = {}) {
        writer.line(text, origin, std::move(origins));
    };
    BoundText parameters;
    for (const auto& parameter : program.parameters) {
        if (!parameters.empty()) parameters = parameters + ", ";
        parameters = parameters + (python ? "" : parameter.type + " ") + formalParameter(parameter, bindings, false);
    }
    if (!python && parameters.empty()) parameters = "void";
    line((python ? "def " : program.returnType + " ") + program.name + "(" + parameters + ")" + (python ? ":" : ""), program.origin, {program.origin});
    if (!python) line("{");
    std::set<uint32_t> entryGroups;
    for (const auto& storage : program.registers) {
        writer.registerName(storage, storage);
        const auto parameter = std::find_if(program.parameters.begin(), program.parameters.end(), [&](const auto& value) { return value.storage == storage; });
        const std::string type = program.storageWidth == 64 ? "uint64_t " : "uint32_t ";
        if (parameter == program.parameters.end()) {
            if (!python) line("    " + type + storage + ";");
            continue;
        }
        const auto group = valueGroup(bindings, parameter->value);
        if (group) entryGroups.insert(group);
        const BoundText destination = variable(storage, parameter->value, bindings, false, true);
        writer.registerName(destination.text, storage);
        // An entry alias owns full architectural storage, not the narrower or
        // signed formal. Later independent definitions still need the register.
        if (!python && destination.text != storage) line("    " + type + storage + ";");
        const BoundText source = formalParameter(*parameter, bindings, true);
        const BoundText initial = wrap(python ? source : "(uint64_t)" + source, parameter->widthBits, python);
        line("    " + (python ? "" : type) + destination + " = " + initial + (python ? "" : ";"));
    }
    for (const auto& merge : program.merges) {
        writer.registerName(merge.name, merge.storage);
        if (!python) line("    " + std::string(program.storageWidth == 64 ? "uint64_t " : "uint32_t ") +
            variable(merge.name,merge.value,bindings,false,false) + ";");
        if(!merge.temporary.empty()) {
            writer.registerName(merge.temporary, merge.storage);
            if(!python)line("    "+std::string(program.storageWidth==64?"uint64_t ":"uint32_t ")+variable(merge.temporary,0,bindings,false,false,merge.temporaryId)+";");
        }
    }
    if (bindings && !python) for (size_t group = 1; group < bindings->aliases.size(); ++group) {
        if (bindings->aliases[group].empty() || entryGroups.count(static_cast<uint32_t>(group))) continue;
        BoundText name(bindings->aliases[group]);
        name.value(0, static_cast<uint32_t>(group), false, false);
        line("    " + std::string(program.storageWidth == 64 ? "uint64_t " : "uint32_t ") + name + ";");
    }
    std::function<void(const std::vector<Statement>&, size_t)> emit = [&](const auto& statements, size_t depth) {
        const std::string indent(depth * 4, ' ');
        for (const auto& statement : statements) {
            if (statement.kind == Statement::Kind::Assign) {
                auto expression = renderExpression(statement.expression, python, bindings);
                if (statement.preservedStorage.value) {
                    const uint64_t inserted = maskFor(statement.expression.widthBits) << statement.destinationOffsetBits;
                    const uint64_t retained = maskFor(program.storageWidth) & ~inserted;
                    const auto prior = renderOperand(statement.preservedStorage, python, bindings);
                    expression = "((" + prior + " & " + number(retained, python) + ") | (" + expression + " << " + std::to_string(statement.destinationOffsetBits) + "))";
                }
                line(indent + variable(statement.destination, statement.destinationValue, bindings, false, true, statement.destinationTemporary) + " = " + expression + (python ? "" : ";"), statement.origin, statement.origins);
            } else if(statement.kind==Statement::Kind::Loop) {
                auto condition=renderCondition(statement,python,bindings);
                if(!statement.continueWhenTrue)condition=(python?"not (":"!(")+condition+")";
                if(statement.postTest) {
                    line(indent+(python?"while True:":"do {"));
                    emit(statement.whenTrue,depth+1);
                    const auto stop=(python?"not (":"!(")+condition+")";
                    line(indent+"    "+(python?"if "+stop+":":"if ("+stop+") {"),statement.origin,statement.origins);
                    line(indent+"        "+(python?"break":"break;"));
                    if(!python)line(indent+"    }");
                    emit(statement.backedge,depth+1);
                    if(!python)line(indent+"} while (1);");
                } else {
                    line(indent+(python?"while "+condition+":":"while ("+condition+") {"),statement.origin,statement.origins);
                    emit(statement.whenTrue,depth+1);emit(statement.backedge,depth+1);
                    if(python&&statement.whenTrue.empty()&&statement.backedge.empty())line(indent+"    pass");
                    if(!python)line(indent+"}");
                }
            } else if (statement.kind == Statement::Kind::Return) {
                BoundText value;
                if (!program.voidReturn) {
                    value = renderOperand(statement.expression.left, python, bindings);
                    if (program.signedReturn) {
                        const std::string sign = number(uint64_t{1} << (program.returnWidth - 1), python);
                        if (python) value = "((" + value + " ^ " + sign + ") - " + sign + ")";
                        else value = "((" + value + " & " + sign + ") ? (-1 - (" + program.returnType + ")" + wrap("~" + value, program.returnWidth, false) + ") : (" + program.returnType + ")" + value + ")";
                    }
                }
                line(indent + "return" + (value.empty() ? "" : " " + value) + (python ? "" : ";"), statement.origin, statement.origins);
            } else {
                const auto condition = renderCondition(statement, python, bindings);
                line(indent + (python ? "if " + condition + ":" : "if (" + condition + ") {"), statement.origin, statement.origins);
                emit(statement.whenTrue, depth + 1);
                line(indent + (python ? "else:" : "} else {"));
                emit(statement.whenFalse, depth + 1);
                if (!python) line(indent + "}");
            }
        }
    };
    emit(program.statements, 1);
    if (!python) line("}");
    return writer.finish();
}
} // namespace

bool TryRenderDecompilePresentation(const DecompilePresentation& program, bool python,
    const DecompilePresentationBindings* bindings, const DecompileIRFunction* ir,
    DecompResult& result, DecompileOutputStatus& status, const DecompileOutputControl& control) noexcept {
    try {
        auto prepared = renderPrepared(program, python, bindings, ir, control);
        result = std::move(prepared);
        status = DecompileOutputStatus::Ready;
        return true;
    } catch (const DecompileOutputRefusal& refusal) { status = refusal.status; }
      catch (const std::bad_alloc&) { status = DecompileOutputStatus::AllocationFailure; }
      catch (...) { status = DecompileOutputStatus::Failed; }
    return false;
}
DecompResult RenderDecompilePresentation(const DecompilePresentation& program, bool python,
    const DecompilePresentationBindings* bindings, const DecompileIRFunction* ir,
    const DecompileOutputControl& control) {
    DecompResult result;
    DecompileOutputStatus status;
    if (!TryRenderDecompilePresentation(program, python, bindings, ir, result, status, control)) {
        if (status == DecompileOutputStatus::AllocationFailure) throw std::bad_alloc{};
        throw DecompileOutputRefusal(status);
    }
    return result;
}

static size_t measurePresentation(const DecompilePresentation& program,
    const DecompileOutputControl* control, size_t* remaining) {
    size_t bytes = sizeof(program);
    auto add = [&](size_t amount) {
        if (control) {
            if (control->cancelled && control->cancelled()) throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
            if (!*remaining) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
            --*remaining;
        }
        const size_t max = (std::numeric_limits<size_t>::max)();
        bytes = amount > max - bytes ? max : bytes + amount;
        if (control && bytes > control->limits.modelBytes) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
    };
    auto text = [&](const std::string& value) { add(value.capacity()); add(1 + 4 * sizeof(void*)); };
    auto array = [&](size_t capacity, size_t item) { const size_t max = (std::numeric_limits<size_t>::max)(); add(capacity && item > max / capacity ? max : capacity * item); };
    text(program.name); text(program.returnType);
    array(program.regions.capacity(), sizeof(DecompilePresentationRegion));
    if(program.loop)array(program.loop->blocks.capacity(),sizeof(size_t));
    array(program.merges.capacity(), sizeof(DecompilePresentationMerge));
    for (const auto& merge : program.merges) {
        text(merge.storage); text(merge.name); text(merge.temporary);
        for (const auto& input : merge.inputs) { text(input.value.storage); text(input.value.mergeName); }
    }
    array(program.parameters.capacity(), sizeof(DecompilePresentationParameter));
    for (const auto& value : program.parameters) { text(value.name); text(value.type); text(value.storage); }
    array(program.registers.capacity(), sizeof(std::string));
    for (const auto& value : program.registers) text(value);
    struct Frame { const std::vector<Statement>* nodes; size_t index = 0; };
    std::array<Frame,64> stack{}; size_t depth=1;
    stack[0]={&program.statements,0}; array(program.statements.capacity(),sizeof(Statement));
    while(depth) {
        auto& frame=stack[depth-1];
        if(frame.index==frame.nodes->size()){--depth;continue;}
        const auto& value=(*frame.nodes)[frame.index++];
            text(value.destination); text(value.expression.left.storage); text(value.expression.right.storage); text(value.preservedStorage.storage);
            text(value.expression.left.mergeName); text(value.expression.right.mergeName); text(value.preservedStorage.mergeName);
            if (value.expression.address) {
                text(value.expression.address->base.storage); text(value.expression.address->index.storage);
                text(value.expression.address->base.mergeName); text(value.expression.address->index.mergeName);
            }
            if (value.expression.predicate) {
                text(value.expression.predicate->left.storage); text(value.expression.predicate->right.storage);
                text(value.expression.predicate->left.mergeName); text(value.expression.predicate->right.mergeName);
            }
            if(value.compound) for(const auto* leaf:{&value.compound->first,&value.compound->second}) {
                text(leaf->left.storage);text(leaf->right.storage);
                text(leaf->left.mergeName);text(leaf->right.mergeName);
            }
            array(value.origins.capacity(), sizeof(SourceOrigin));
            for(const auto* children:{&value.backedge,&value.whenFalse,&value.whenTrue}) {
                array(children->capacity(),sizeof(Statement));
                if(children->empty())continue;
                if(depth==stack.size())return (std::numeric_limits<size_t>::max)();
                stack[depth++]={children,0};
            }
    }
    return bytes;
}
size_t EstimateDecompilePresentationBytes(const DecompilePresentation& program) noexcept {
    return measurePresentation(program, nullptr, nullptr);
}
size_t MeasureDecompileOutputModel(const DecompilePresentation& program,
    const DecompileOutputControl& control, size_t& remaining) {
    return measurePresentation(program, &control, &remaining);
}

} // namespace ds
