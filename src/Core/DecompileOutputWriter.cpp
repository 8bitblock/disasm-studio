#include "DecompileOutputWriter.h"
#include <algorithm>
#include <array>
#include <cctype>
#include <limits>

namespace ds {
namespace {
constexpr size_t maxSize = (std::numeric_limits<size_t>::max)();
constexpr size_t fragmentBytes = 1024 * 1024, fragmentTokens = 65536;
size_t add(size_t a, size_t b) { return b > maxSize - a ? maxSize : a + b; }
size_t multiply(size_t a, size_t b) { return a && b > maxSize / a ? maxSize : a * b; }
size_t stringBytes(const std::string& s) { return add(s.capacity(), 1); }
template<class T> size_t vectorBytes(const std::vector<T>& v) { return multiply(v.capacity(), sizeof(T)); }
bool sameOrigin(const SourceOrigin& a, const SourceOrigin& b) {
    return a.va == b.va && a.valid == b.valid && a.granularity == b.granularity;
}
bool keyword(std::string_view text) {
    static constexpr std::string_view words[] = {"break","case","continue","def","do","elif","else",
        "false","for","goto","if","in","match","none","nullptr","pass","return","sizeof","switch","true","while"};
    for (auto word : words) {
        if (word.size() != text.size()) continue;
        bool equal = true;
        for (size_t i = 0; i < text.size(); ++i)
            equal &= std::tolower(static_cast<unsigned char>(text[i])) == word[i];
        if (equal) return true;
    }
    return false;
}
}

const char* DecompileOutputRefusal::what() const noexcept {
    switch (status) {
    case DecompileOutputStatus::Cancelled: return "decompiler output cancelled";
    case DecompileOutputStatus::ModelLimit: return "decompiler output model exceeds bounded storage or depth";
    case DecompileOutputStatus::OutputLimit: return "decompiler output exceeds bounded storage or work";
    case DecompileOutputStatus::InvalidBinding: return "decompiler output contains invalid owned binding";
    case DecompileOutputStatus::AllocationFailure: return "decompiler output allocation failed";
    case DecompileOutputStatus::Failed: return "decompiler output callback failed";
    default: return "decompiler output unavailable";
    }
}

DecompileOutputFragment::DecompileOutputFragment(std::string value) : text(std::move(value)) {
    if (text.size() > fragmentBytes) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    // Literal-piece syntax only. No expression, call, value, or access inference.
    for (size_t i = 0; i < text.size();) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if (std::isspace(c)) { ++i; continue; }
        const size_t begin = i++;
        auto kind = DecompileTokenKind::Operator;
        if (std::isalpha(c) || c == '_') {
            while (i < text.size() && (std::isalnum(static_cast<unsigned char>(text[i])) || text[i] == '_')) ++i;
            kind = keyword(std::string_view(text).substr(begin, i - begin)) ? DecompileTokenKind::Keyword : DecompileTokenKind::Identifier;
        } else if (std::isdigit(c)) {
            while (i < text.size() && (std::isalnum(static_cast<unsigned char>(text[i])) || text[i] == '.' || text[i] == '_')) ++i;
            kind = DecompileTokenKind::Literal;
        } else if (i < text.size()) {
            const auto pair = std::string_view(text).substr(begin, 2);
            static constexpr std::string_view pairs[] = {"->","::","==","!=","<=",">=","++","--","+=","-=","*=","/=","%=","&&","||","<<",">>","&=","|=","^="};
            if (std::find(std::begin(pairs), std::end(pairs), pair) != std::end(pairs)) ++i;
        }
        if (spans.size() == fragmentTokens) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        spans.push_back({begin, i - begin, kind});
    }
}
void DecompileOutputFragment::value(DecompileIRValueId id, uint32_t group, bool reads, bool writes, uint32_t temporary) {
    if (!id && !group && !temporary) return;
    spans.clear();
    spans.push_back({0, text.size(), DecompileTokenKind::Identifier, group, id, reads, writes});
    spans.back().temporary = temporary;
}
void DecompileOutputFragment::callee(uint64_t target, bool valid, SourceOrigin callSite) {
    spans.clear();
    DecompileOutputSpan span{0, text.size(), DecompileTokenKind::Callee};
    span.target = target; span.targetValid = valid; span.callSite = callSite;
    spans.push_back(span);
}
DecompileOutputFragment operator+(DecompileOutputFragment left, const DecompileOutputFragment& right) {
    if (right.text.size() > fragmentBytes - (std::min)(left.text.size(), fragmentBytes) ||
        right.spans.size() > fragmentTokens - (std::min)(left.spans.size(), fragmentTokens))
        throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    const size_t offset = left.text.size();
    left.text += right.text;
    for (auto token : right.spans) { token.offset += offset; left.spans.push_back(token); }
    return left;
}

DecompileOutputWriter::DecompileOutputWriter(const DecompileIRFunction* ir,
    const DecompileOutputControl& control, bool python, const DecompilePresentationBindings* bindings)
    : ir_(ir), bindings_(bindings), control_(control), remaining_(control.limits.work) {
    result_.language = python ? DecompileLanguage::Python : DecompileLanguage::C;
    result_.outputTokensOwned = true;
    checkWork();
    if (!ir_) return;
    if (bindings_ && (!bindings_->valueGroups || bindings_->valueGroups->size() != ir_->values.size() + 1))
        throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    if (ir_->values.size() > control.limits.work || ir_->blocks.size() > control.limits.statements)
        throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
    size_t count = 0;
    for (const auto& block : ir_->blocks) { checkWork(); count = add(count, block.operations.size()); }
    if (count > control.limits.statements) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
    operations_.reserve(count);
    for (const auto& block : ir_->blocks) for (const auto& operation : block.operations) {
        checkWork();
        operations_.push_back({operation.machine.sourceVA, &operation});
    }
    std::stable_sort(operations_.begin(), operations_.end(), [&](const auto& a, const auto& b) { checkWork(); return a.address < b.address; });
    visited_.resize(ir_->values.size());
    checkStorage();
}
void DecompileOutputWriter::checkWork(size_t count) {
    if (control_.cancelled && control_.cancelled()) throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
    if (count > remaining_) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    remaining_ -= count;
}
void DecompileOutputWriter::checkStorage() {
    size_t bytes = add(sizeof(result_), stringBytes(result_.text));
    bytes = add(bytes, vectorBytes(result_.lineVA)); bytes = add(bytes, vectorBytes(result_.lineOrigins));
    bytes = add(bytes, vectorBytes(result_.lineOriginSets)); bytes = add(bytes, vectorBytes(result_.tokenRanges));
    bytes = add(bytes, vectorBytes(result_.calleeLinks));
    bytes = add(bytes, multiply(result_.registerNames.bucket_count(), sizeof(void*)));
    bytes = add(bytes, nestedBytes_);
    bytes = add(bytes, vectorBytes(operations_)); bytes = add(bytes, vectorBytes(visited_)); bytes = add(bytes, vectorBytes(work_));
    if (bytes > control_.limits.retainedBytes) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
}
void DecompileOutputWriter::mergeOrigin(std::vector<SourceOrigin>& origins, SourceOrigin origin) {
    if (!origin.valid) return;
    for (const auto& retained : origins) { checkWork(); if (sameOrigin(retained, origin)) return; }
    if (origins.size() == control_.limits.originEntries) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    origins.push_back(origin);
}
void DecompileOutputWriter::enrich(std::vector<SourceOrigin>& origins) {
    if (origins.size() > control_.limits.originEntries) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    std::vector<SourceOrigin> unique;
    unique.reserve(origins.size());
    for (auto origin : origins) { checkWork(); mergeOrigin(unique, origin); }
    origins.swap(unique);
    if (!ir_) return;
    const size_t emittedCount = origins.size();
    for (size_t i = 0; i < emittedCount; ++i) {
        const auto emitted = origins[i];
        if (emitted.granularity == SourceOriginGranularity::BasicBlock) {
            if (std::none_of(ir_->blocks.begin(),ir_->blocks.end(),[&](const auto& block){return block.start==emitted.va;}))
                throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            continue;
        }
        if (emitted.granularity != SourceOriginGranularity::Instruction)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        auto op = std::lower_bound(operations_.begin(), operations_.end(), emitted.va,
            [](const auto& a, uint64_t address) { return a.address < address; });
        if (op == operations_.end() || op->address != emitted.va)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        for (; op != operations_.end() && op->address == emitted.va; ++op) {
            work_.clear();
            if (op->value->inputs.size() > remaining_)
                throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
            for (auto input : op->value->inputs) {
                checkWork();
                if (input == op->value->memoryInput || (input == op->value->flagsInput &&
                    !op->value->machine.flagsRead && !op->value->machine.conditionDependent)) continue;
                work_.push_back(input);
            }
            if (++visit_ == 0) { std::fill(visited_.begin(), visited_.end(), 0); ++visit_; }
            while (!work_.empty()) {
                checkWork();
                const auto id = work_.back(); work_.pop_back();
                if (!id || id > ir_->values.size()) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
                if (visited_[id - 1] == visit_) continue;
                visited_[id - 1] = visit_;
                const auto& value = ir_->values[id - 1];
                if (value.id != id) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
                if (value.memoryState) continue;
                if (origins.size() >= control_.limits.originEntries) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
                mergeOrigin(origins, value.origin);
                if (value.inputs.size() > remaining_ || work_.size() > remaining_ - value.inputs.size())
                    throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
                work_.insert(work_.end(), value.inputs.begin(), value.inputs.end());
            }
        }
    }
}
void DecompileOutputWriter::line(const DecompileOutputFragment& text, SourceOrigin origin,
    std::vector<SourceOrigin> origins) {
    checkWork();
    if (ir_ && origin.valid) {
        const bool valid = origin.granularity == SourceOriginGranularity::BasicBlock
            ? std::any_of(ir_->blocks.begin(), ir_->blocks.end(), [&](const auto& block) { return block.start == origin.va; })
            : origin.granularity == SourceOriginGranularity::Instruction &&
              std::any_of(operations_.begin(), operations_.end(), [&](const auto& operation) { return operation.address == origin.va; });
        if (!valid) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    }
    if (text.text.find('\n') != std::string::npos || text.text.find('\r') != std::string::npos)
        throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    if (add(add(result_.text.size(), text.text.size()), 1) > control_.limits.textBytes ||
        add(result_.tokenRanges.size(), text.spans.size()) > control_.limits.tokens)
        throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    const auto ownedOrigins = origins;
    enrich(origins);
    size_t requiredOrigins = origins.size();
    for (const auto& span : text.spans) requiredOrigins = add(requiredOrigins,
        (span.value || span.group || span.temporary) ? ownedOrigins.size() : origins.size());
    if (add(origins_, requiredOrigins) > control_.limits.originEntries)
        throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
    const size_t offset = result_.text.size(), row = result_.lineVA.size();
    size_t end = 0;
    for (const auto& span : text.spans) {
        checkWork();
        if (!span.length || span.offset < end || span.offset > text.text.size() || span.length > text.text.size() - span.offset)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        end = span.offset + span.length;
        if (ir_ && span.value) {
            if (span.value > ir_->values.size()) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            const auto& value = ir_->values[span.value - 1];
            if (value.id != span.value || value.memoryState || value.flagState || !value.hasRegisterLocation ||
                value.kind == DecompileIRValueKind::MemoryVersion || value.kind == DecompileIRValueKind::FlagVersion ||
                value.kind == DecompileIRValueKind::Constant)
                throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        }
        if (bindings_ && (span.group >= bindings_->aliases.size() ||
            (span.value && (!bindings_->valueGroups || span.value >= bindings_->valueGroups->size() ||
                (*bindings_->valueGroups)[span.value] != span.group))))
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        if (span.kind == DecompileTokenKind::Callee) {
            if (!ir_ || !span.callSite.valid || span.callSite.granularity != SourceOriginGranularity::Instruction)
                throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            const auto match = std::find_if(operations_.begin(), operations_.end(), [&](const auto& operation) {
                return operation.address == span.callSite.va && operation.value->machine.opcode == IntermediateOpcode::Call &&
                    operation.value->directCalleeValid == span.targetValid && (!span.targetValid || operation.value->directCallee == span.target);
            });
            if (match == operations_.end()) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            result_.calleeLinks.push_back({offset + span.offset, span.length, span.target, span.targetValid,
                span.callSite, text.text.substr(span.offset, span.length)});
            nestedBytes_ = add(nestedBytes_, stringBytes(result_.calleeLinks.back().displayName));
        }
        DecompileTokenRange token;
        token.byteOffset = offset + span.offset; token.byteLength = span.length;
        token.line = row; token.column = span.offset; token.kind = span.kind;
        if (span.temporary && (span.value || span.group)) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        token.origins = (span.value || span.group || span.temporary) ? ownedOrigins : origins;
        if (span.value || span.group || span.temporary) token.values.push_back({span.group, span.reads, span.writes, span.value, span.temporary});
        nestedBytes_ = add(nestedBytes_, vectorBytes(token.origins));
        nestedBytes_ = add(nestedBytes_, vectorBytes(token.values));
        result_.tokenRanges.push_back(std::move(token));
    }
    result_.text += text.text; result_.text += '\n';
    result_.lineVA.push_back(origin.valid ? origin.va : 0);
    result_.lineOrigins.push_back(origin);
    nestedBytes_ = add(nestedBytes_, vectorBytes(origins));
    result_.lineOriginSets.push_back(std::move(origins));
    origins_ += requiredOrigins;
    checkStorage();
}
void DecompileOutputWriter::registerName(const std::string& name, const std::string& storage) {
    checkWork();
    auto [entry, inserted] = result_.registerNames.try_emplace(name, storage);
    if (inserted) {
        nestedBytes_ = add(nestedBytes_, sizeof(std::pair<const std::string,std::string>) + 4 * sizeof(void*));
        nestedBytes_ = add(nestedBytes_, stringBytes(entry->first));
        nestedBytes_ = add(nestedBytes_, stringBytes(entry->second));
    } else {
        const auto before = entry->second.capacity(); entry->second = storage;
        if (entry->second.capacity() > before) nestedBytes_ = add(nestedBytes_, entry->second.capacity() - before);
    }
    checkStorage();
}
DecompResult DecompileOutputWriter::finish() { checkWork(); checkStorage(); return std::move(result_); }

size_t EstimateDecompileOutputRetainedBytes(const DecompResult& r) noexcept {
    size_t bytes = add(sizeof(r), stringBytes(r.text));
    bytes = add(bytes, vectorBytes(r.lineVA)); bytes = add(bytes, vectorBytes(r.lineOrigins));
    bytes = add(bytes, vectorBytes(r.lineOriginSets)); bytes = add(bytes, vectorBytes(r.tokenRanges));
    bytes = add(bytes, vectorBytes(r.calleeLinks));
    for (const auto& origins : r.lineOriginSets) bytes = add(bytes, vectorBytes(origins));
    for (const auto& token : r.tokenRanges) { bytes = add(bytes, vectorBytes(token.origins)); bytes = add(bytes, vectorBytes(token.values)); }
    for (const auto& link : r.calleeLinks) bytes = add(bytes, stringBytes(link.displayName));
    bytes = add(bytes, multiply(r.registerNames.bucket_count(), sizeof(void*)));
    for (const auto& [name, storage] : r.registerNames) {
        bytes = add(bytes, sizeof(std::pair<const std::string,std::string>) + 4 * sizeof(void*));
        bytes = add(bytes, stringBytes(name)); bytes = add(bytes, stringBytes(storage));
    }
    return bytes;
}

void ValidateDecompileOutputModel(const DecompilePresentation& program,
    const DecompilePresentationBindings* bindings, const DecompileOutputControl& control) {
    size_t remaining = control.limits.work;
    const auto charge = [&] {
        if (control.cancelled && control.cancelled()) throw DecompileOutputRefusal(DecompileOutputStatus::Cancelled);
        if (!remaining) throw DecompileOutputRefusal(DecompileOutputStatus::OutputLimit);
        --remaining;
    };
    charge();
    // Retained capacities are checked before potentially large semantic scans.
    // Measurement itself is cancellable and consumes the same preflight budget.
    size_t bytes = MeasureDecompileOutputModel(program, control, remaining);
    if (bindings) {
        bytes = add(bytes, sizeof(*bindings)); bytes = add(bytes, vectorBytes(bindings->aliases));
        if (bindings->valueGroups) bytes = add(bytes, add(sizeof(*bindings->valueGroups), vectorBytes(*bindings->valueGroups)));
        if (bytes > control.limits.modelBytes) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
        for (const auto& name : bindings->aliases) {
            charge(); bytes = add(bytes, stringBytes(name));
            if (bytes > control.limits.modelBytes) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
        }
    }
    if (bytes > control.limits.modelBytes) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
    const auto width = [](uint16_t value) { return value == 8 || value == 16 || value == 32 || value == 64; };
    const auto temporary = [&](uint32_t id, const std::string& name, unsigned bits) {
        const auto found=std::find_if(program.merges.begin(),program.merges.end(),[&](const auto& merge){charge();return merge.temporaryId==id;});
        if (!id || found==program.merges.end() || found->temporary!=name || found->knownBits!=bits)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    };
    const auto operand = [&](const DecompilePresentationOperand& value) {
        charge();
        if (!width(value.widthBits) || value.offsetBits > 64 - value.widthBits ||
            (!value.immediate && ((!value.value && !value.temporary) || value.storage.empty())) ||
            (value.temporary && (value.value || value.immediate || value.offsetBits)))
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        if(value.temporary)temporary(value.temporary,value.storage,value.widthBits);
    };
    const auto predicate = [&](const DecompilePresentationPredicate& value) {
        operand(value.left); operand(value.right);
        if (!width(value.widthBits) || value.relation > DecompilePresentationRelation::GreaterEqual)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    };
    if ((program.storageWidth != 32 && program.storageWidth != 64) ||
        (!program.voidReturn && !width(program.returnWidth)))
        throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
    for (const auto& parameter : program.parameters) { charge(); if (!width(parameter.widthBits))
        throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding); }
    for(size_t i=0;i<program.merges.size();++i) {
        charge();
        const auto& merge=program.merges[i];
        if(merge.temporary.empty()!=!merge.temporaryId)throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        if(merge.temporaryId)for(size_t j=0;j<i;++j) { charge(); if(program.merges[j].temporaryId==merge.temporaryId)
            throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding); }
    }
    if (bindings && bindings->valueGroups) for (auto group : *bindings->valueGroups) { charge();
        if (group >= bindings->aliases.size()) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding); }
    struct Frame { const std::vector<DecompilePresentationStatement>* nodes; size_t index = 0; };
    std::array<Frame,64> stack{};
    size_t depth = 1, count = 0; stack[0].nodes = &program.statements;
    while (depth) {
        auto& frame = stack[depth - 1];
        if (frame.index == frame.nodes->size()) { --depth; continue; }
        const auto& node = (*frame.nodes)[frame.index++];
        charge();
        using Kind = DecompilePresentationStatement::Kind;
        if (node.kind == Kind::Assign) {
            if (node.destination.empty() || (!node.destinationValue && !node.destinationTemporary) || !width(node.expression.widthBits))
                throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            if(node.destinationTemporary) {
                temporary(node.destinationTemporary,node.destination,node.expression.widthBits);
                if(node.destinationValue)throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            }
            const auto& expression = node.expression;
            switch (expression.opcode) {
            case IntermediateOpcode::Address:
                if (!expression.address || !width(expression.address->addressWidthBits))
                    throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
                operand(expression.address->base); operand(expression.address->index); break;
            case IntermediateOpcode::Select:
                if (!expression.predicate) throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
                predicate(*expression.predicate); operand(expression.left); operand(expression.right); break;
            case IntermediateOpcode::Copy: case IntermediateOpcode::ZeroExtend: case IntermediateOpcode::SignExtend:
            case IntermediateOpcode::Not: case IntermediateOpcode::Negate:
                operand(expression.left); break;
            case IntermediateOpcode::Add: case IntermediateOpcode::Subtract: case IntermediateOpcode::Multiply:
            case IntermediateOpcode::And: case IntermediateOpcode::Or: case IntermediateOpcode::Xor:
            case IntermediateOpcode::ShiftLeft: case IntermediateOpcode::ShiftRight: case IntermediateOpcode::ArithmeticShiftRight:
                operand(expression.left); operand(expression.right); break;
            default: throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            }
            if (node.preservedStorage.value) {
                operand(node.preservedStorage);
                if (node.destinationOffsetBits > program.storageWidth ||
                    expression.widthBits > program.storageWidth - node.destinationOffsetBits)
                    throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            }
        } else if (node.kind == Kind::Return) {
            if (!program.voidReturn) operand(node.expression.left);
        } else if (node.kind == Kind::If || node.kind == Kind::Loop) {
            if (node.compound) { predicate(node.compound->first); predicate(node.compound->second); }
            else {
                operand(node.expression.left); operand(node.expression.right);
                if (!width(node.expression.widthBits) || node.relation > DecompilePresentationRelation::GreaterEqual)
                    throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
            }
        } else throw DecompileOutputRefusal(DecompileOutputStatus::InvalidBinding);
        if (++count > control.limits.statements || depth > control.limits.depth)
            throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
        // Schedule siblings as frames too. This remains allocation-free and
        // bounds adversarial trees before the renderer's recursive traversal.
        for (const auto* children : {&node.backedge, &node.whenFalse, &node.whenTrue}) if (!children->empty()) {
            if (depth == stack.size()) throw DecompileOutputRefusal(DecompileOutputStatus::ModelLimit);
            stack[depth++] = {children, 0};
        }
    }
}

} // namespace ds
