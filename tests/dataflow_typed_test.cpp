#include "Core/DataFlowTyped.h"
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <new>
#include <random>
using namespace ds;
static long fault = -1;
void *operator new(size_t n) {
    if (fault == 0)
        throw std::bad_alloc();
    if (fault > 0)
        --fault;
    if (auto p = std::malloc(n ? n : 1))
        return p;
    throw std::bad_alloc();
}
void *operator new[](size_t n) { return ::operator new(n); }
void operator delete(void *p) noexcept { std::free(p); }
void operator delete[](void *p) noexcept { std::free(p); }
void operator delete(void *p, size_t) noexcept { std::free(p); }
void operator delete[](void *p, size_t) noexcept { std::free(p); }
static unsigned failures = 0;
#define CHECK(x)                                                                                   \
    do {                                                                                           \
        if (!(x)) {                                                                                \
            std::printf("FAIL %d %s\n", __LINE__, #x);                                             \
            ++failures;                                                                            \
        }                                                                                          \
    } while (0)
TypedOperand reg(const char *name, unsigned bits, OperandAccess access = OperandAccess::Read) {
    TypedOperand o;
    o.kind = OperandKind::Register;
    o.registerName = name;
    o.widthBits = static_cast<uint16_t>(bits);
    o.access = access;
    return o;
}
TypedOperand imm(uint64_t n, unsigned bits = 64, bool sign = false) {
    TypedOperand o;
    o.kind = OperandKind::Immediate;
    o.immediate = n;
    o.widthBits = static_cast<uint16_t>(bits);
    o.immediateSigned = sign;
    o.access = OperandAccess::Read;
    return o;
}
Instruction in(const char *name, std::vector<TypedOperand> operands) {
    Instruction i;
    i.mnemonic = name;
    i.typedOperands = std::move(operands);
    i.length = 4;
    return i;
}
ControlFlowGraph graph(std::vector<Instruction> instructions) {
    ControlFlowGraph g;
    g.funcStart = 0;
    g.complete = true;
    BasicBlock b;
    b.start = 0;
    for (size_t i = 0; i < instructions.size(); ++i)
        instructions[i].address = i * 4;
    b.insns = std::move(instructions);
    b.transferIndex = static_cast<size_t>(-1);
    g.blocks.push_back(std::move(b));
    return g;
}
DataFlowTypedResult capture(const ControlFlowGraph &g) {
    DataFlowTypedResult r;
    DecompileOutputStatus s;
    bool okay = TryAnalyzeDataFlowTyped(g, {Arch::X64, DecompileABI::Win64}, r, s);
    if (!okay)
        std::printf("capture refused %u\n", unsigned(s));
    CHECK(okay);
    return r;
}
uint64_t limit(unsigned width) { return width == 64 ? ~uint64_t{} : (uint64_t{1} << width) - 1; }
uint64_t reference(const std::string &name, uint64_t a, uint64_t b, unsigned bits) {
    const auto m = limit(bits);
    a &= m;
    b &= m;
    uint64_t x = 0;
    if (name == "mov")
        x = b;
    else if (name == "add" || name == "inc")
        x = a + (name == "inc" ? 1 : b);
    else if (name == "sub" || name == "dec")
        x = a - (name == "dec" ? 1 : b);
    else if (name == "and")
        x = a & b;
    else if (name == "or")
        x = a | b;
    else if (name == "xor")
        x = a ^ b;
    else if (name == "not")
        x = ~a;
    else if (name == "neg")
        x = -a;
    else if (name == "imul")
        x = a * b;
    else {
        unsigned n = unsigned(b) & (bits == 64 ? 63 : 31);
        if (name == "shl")
            x = a << n;
        else if (name == "shr")
            x = a >> n;
        else {
            x = a >> n;
            if (a & (uint64_t{1} << (bits - 1))) {
                if (n >= bits)
                    x = m;
                else if (n)
                    x |= m ^ (m >> n);
            }
        }
    }
    return x & m;
}
struct Case {
    std::string name;
    unsigned bits, offset;
    DataFlowTypedResult result;
    unsigned form = 0, sourceBits = 0;
    uint64_t immediate = 0;
};
std::vector<Case> cases() {
    std::vector<Case> all;
    for (unsigned bits : {8, 16, 32, 64})
        for (const char *name : {"mov", "add", "sub", "and", "or", "xor", "inc", "dec", "neg",
                                 "not", "shl", "shr", "sar", "imul"}) {
            const char *dst = bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax";
            const char *src = bits == 8 ? "cl" : bits == 16 ? "cx" : bits == 32 ? "ecx" : "rcx";
            std::vector<TypedOperand> operands = {
                reg(dst, bits,
                    std::string(name) == "mov" ? OperandAccess::Write : OperandAccess::ReadWrite)};
            if (std::string(name) != "inc" && std::string(name) != "dec" &&
                std::string(name) != "not" && std::string(name) != "neg")
                operands.push_back(reg(src, bits));
            auto g = graph({in(name, std::move(operands))});
            auto r = capture(g);
            if (r.model) {
                CHECK(r.model->operations.size() == 1);
                if (!r.model->operations[0].converted)
                    std::printf("pending %s %u reason%u\n", name, bits,
                                unsigned(r.model->operations[0].pending));
                CHECK(r.model->operations[0].converted);
            }
            all.push_back({name, bits, 0, std::move(r)});
        }
    auto g = graph({in("add", {reg("ah", 8, OperandAccess::ReadWrite), reg("cl", 8)})});
    all.push_back({"add", 8, 8, capture(g)});
    for (unsigned sourceBits : {8, 16, 32})
        for (bool signedValue : {false, true}) {
            const char *name = signedValue ? (sourceBits == 32 ? "movsxd" : "movsx") : "movzx";
            auto converted = capture(graph(
                {in(name, {reg("rax", 64, OperandAccess::Write), reg(sourceBits == 8    ? "cl"
                                                                     : sourceBits == 16 ? "cx"
                                                                                        : "ecx",
                                                                     sourceBits)})}));
            all.push_back({name, 64, 0, std::move(converted), signedValue ? 2u : 1u, sourceBits});
        }
    for (const char *name : {"cdqe", "cdq", "cqo"}) {
        auto i = in(name, {});
        i.registersRead = {std::string(name) == "cqo" ? "rax" : "eax"};
        i.registersWritten = {std::string(name) == "cdqe"  ? "rax"
                              : std::string(name) == "cdq" ? "edx"
                                                           : "rdx"};
        all.push_back({name, std::string(name) == "cdq" ? 32u : 64u, 0, capture(graph({i})),
                       std::string(name) == "cdqe" ? 3u : 4u,
                       std::string(name) == "cqo" ? 64u : 32u});
    }
    for (unsigned bits : {16, 32, 64}) {
        const char *dst = bits == 16 ? "ax" : bits == 32 ? "eax" : "rax";
        const char *src = bits == 16 ? "cx" : bits == 32 ? "ecx" : "rcx";
        for (uint64_t immediate : {0ULL, 1ULL, 7ULL, 0xfffffffffffffff9ULL}) {
            auto result =
                capture(graph({in("imul", {reg(dst, bits, OperandAccess::Write), reg(src, bits),
                                           imm(immediate & 255, 8, true)})}));
            all.push_back({"imul3", bits, 0, std::move(result), 5, 0, immediate});
        }
    }
    for (unsigned bits : {8, 16, 32, 64}) {
        const char *dst = bits == 8 ? "al" : bits == 16 ? "ax" : bits == 32 ? "eax" : "rax";
        all.push_back({"xor_self", bits, 0,
                       capture(graph({in(
                           "xor", {reg(dst, bits, OperandAccess::ReadWrite), reg(dst, bits)})})),
                       6});
        all.push_back({"zero_shift", bits, 0,
                       capture(graph({in("shl", {reg(dst, bits, OperandAccess::ReadWrite),
                                                 imm(bits == 64 ? 64 : 32)})})),
                       7});
        all.push_back({"negative_add", bits, 0,
                       capture(graph({in("add", {reg(dst, bits, OperandAccess::ReadWrite),
                                                 imm(0xfb, 8, true)})})),
                       8});
    }
    return all;
}
uint64_t expectedCase(const Case &c, uint64_t a, uint64_t b) {
    uint64_t result = 0;
    switch (c.form) {
    case 0:
        result = reference(c.name, a >> c.offset, b, c.bits);
        break;
    case 1:
        result = b & limit(c.sourceBits);
        break;
    case 2:
        result = b & limit(c.sourceBits);
        if (result & (uint64_t{1} << (c.sourceBits - 1)))
            result |= ~limit(c.sourceBits);
        break;
    case 3:
        result = a & 0xffffffffULL;
        if (result & 0x80000000ULL)
            result |= 0xffffffff00000000ULL;
        break;
    case 4:
        result = a & (uint64_t{1} << (c.sourceBits - 1)) ? limit(c.bits) : 0;
        break;
    case 5:
        result = (b * c.immediate) & limit(c.bits);
        break;
    case 6:
        result = 0;
        break;
    case 7:
        result = a & limit(c.bits);
        break;
    case 8:
        result = (a - 5) & limit(c.bits);
        break;
    default:
        CHECK(false);
    }
    if (c.bits < 32) {
        const auto field = limit(c.bits) << c.offset;
        result = (a & ~field) | (result << c.offset);
    }
    return result;
}
void scalar(std::vector<Case> &all) {
    std::mt19937_64 random(0x313a);
    size_t n = 0;
    for (auto &c : all) {
        if (!c.result.model)
            continue;
        const auto &m = *c.result.model;
        for (size_t j = 0; j < 256; ++j) {
            uint64_t a = j < 4 ? std::array<uint64_t, 4>{0, UINT64_MAX, 0x8000000000000000ULL,
                                                         0xaaaaaaaa55555555ULL}[j]
                               : random();
            uint64_t b = j < 8 ? std::array<uint64_t, 8>{0, 1, 7, 8, 15, 16, 31, 63}[j] : random();
            auto input = [&](DecompileIRValueId id) -> std::optional<uint64_t> {
                const auto &v = m.ir->values.at(id - 1);
                return v.location.storage == "rax"   ? a
                       : v.location.storage == "rcx" ? b
                                                     : std::optional<uint64_t>{};
            };
            uint64_t actual = 0;
            bool okay = EvaluateDataFlowTyped(m, 0, input, actual);
            CHECK(okay);
            uint64_t expected = expectedCase(c, a, b);
            if (okay && actual != expected) {
                std::printf("bad %s/%u/%u %llx %llx got%llx want%llx\n", c.name.c_str(), c.bits,
                            c.offset, a, b, actual, expected);
                CHECK(false);
                break;
            }
            ++n;
        }
        DecompResult ctext, python;
        DecompileOutputStatus status;
        CHECK(TryRenderDataFlowTyped(m, false, ctext, status));
        CHECK(TryRenderDataFlowTyped(m, true, python, status));
        CHECK(ctext.outputTokensOwned && python.outputTokensOwned);
        CHECK(!ctext.complete && !python.complete && python.language == DecompileLanguage::Python);
        for (const auto &output : {ctext, python})
            for (const auto &token : output.tokenRanges) {
                CHECK(token.byteOffset + token.byteLength <= output.text.size());
                CHECK(token.values.size() == 1 && token.values[0].irValue);
                CHECK(output.text.substr(token.byteOffset, token.byteLength) ==
                      "v" + std::to_string(token.values[0].irValue));
                CHECK(token.origins.size() == 1 && token.origins[0].valid &&
                      token.origins[0].va == 0);
            }
        c.result.reference.blockStmts = {{{"POISON_NOT_AN_EXPRESSION", 0, false}}};
        DecompResult poisoned;
        CHECK(TryRenderDataFlowTyped(m, false, poisoned, status));
        CHECK(poisoned.text == ctext.text);
    }
    std::printf("Scalar oracles %zu\n", n);
}
void ownership() {
    auto g = graph({in("mov", {reg("rax", 64, OperandAccess::Write), reg("rcx", 64)}),
                    in("mov", {reg("rcx", 64, OperandAccess::Write), imm(9)}),
                    in("add", {reg("rax", 64, OperandAccess::ReadWrite), reg("rcx", 64)})});
    auto r = capture(g);
    if (!r.model)
        return;
    CHECK(r.model->operations[0].effects[0].output != r.model->operations[2].effects[0].output);
    CHECK(r.model->operations[0].origin.valid && r.model->operations[0].origin.va == 0);
    auto original =
        AnalyzeDataFlow(g, {}, {}, true, Arch::X64, DecompileABI::Win64, nullptr, {}, {});
    CHECK(original.blockStmts.size() == r.reference.blockStmts.size());
    for (size_t i = 0; i < original.blockStmts.size(); ++i) {
        CHECK(original.blockStmts[i].size() == r.reference.blockStmts[i].size());
        for (size_t j = 0; j < original.blockStmts[i].size(); ++j) {
            const auto &a = original.blockStmts[i][j];
            const auto &b = r.reference.blockStmts[i][j];
            CHECK(a.text == b.text && a.sourceVA == b.sourceVA && a.sourceValid == b.sourceValid);
        }
    }
    CHECK(original.decls == r.reference.decls);
    CHECK(original.retExpr == r.reference.retExpr);
    auto malformed = *r.model;
    malformed.operations[0].effects[0].output = malformed.operations[1].effects[0].output;
    DecompResult old;
    old.text = "keep";
    DecompileOutputStatus status;
    CHECK(!TryRenderDataFlowTyped(malformed, false, old, status));
    CHECK(old.text == "keep" && status == DecompileOutputStatus::InvalidBinding);
    malformed = *r.model;
    malformed.expressions[0].value = malformed.operations[2].effects[0].output;
    CHECK(!TryRenderDataFlowTyped(malformed, false, old, status));
    CHECK(old.text == "keep");
    uint64_t untouched = 99;
    CHECK(!EvaluateDataFlowTyped(
        *r.model, 0, [](auto) -> std::optional<uint64_t> { return {}; }, untouched));
    CHECK(untouched == 99);
    for (size_t budget : {0u, 1u, 8u}) {
        DataFlowTypedControl c;
        c.limits.work = budget;
        auto before = r.model;
        CHECK(!TryAnalyzeDataFlowTyped(g, {Arch::X64, DecompileABI::Win64}, r, status, c));
        CHECK(r.model == before);
    }
    DataFlowTypedControl c;
    c.cancelled = [] { return true; };
    auto before = r.model;
    CHECK(!TryAnalyzeDataFlowTyped(g, {Arch::X64, DecompileABI::Win64}, r, status, c));
    CHECK(status == DecompileOutputStatus::Cancelled && r.model == before);
    c = {};
    c.limits.retainedBytes = 64;
    CHECK(!TryAnalyzeDataFlowTyped(g, {Arch::X64, DecompileABI::Win64}, r, status, c));
    CHECK(status == DecompileOutputStatus::ModelLimit && r.model == before);
    unsigned allocations = 0;
    for (long i = 0; i < 5000; ++i) {
        fault = i;
        bool okay = TryAnalyzeDataFlowTyped(g, {Arch::X64, DecompileABI::Win64}, r, status);
        fault = -1;
        if (okay) {
            break;
        }
        CHECK(r.model == before && status == DecompileOutputStatus::AllocationFailure);
        ++allocations;
    }
    CHECK(allocations > 0 && allocations < 5000);
    std::printf("Allocation refusal sweep %u\n", allocations);
}

void leavesAndConversions() {
    for (const auto &item : std::vector<std::pair<const char *, unsigned>>{
             {"movzx", 8}, {"movzx", 16}, {"movsx", 8}, {"movsx", 16}, {"movsxd", 32}}) {
        auto g = graph(
            {in(item.first, {reg("rax", 64, OperandAccess::Write), reg(item.second == 8    ? "cl"
                                                                       : item.second == 16 ? "cx"
                                                                                           : "ecx",
                                                                       item.second)})});
        auto r = capture(g);
        if (!r.model)
            continue;
        CHECK(r.model->operations[0].converted);
        for (uint64_t v : {0ULL, 1ULL, 0x80ULL, 0x8000ULL, 0x80000000ULL, UINT64_MAX}) {
            uint64_t actual = 77;
            CHECK(EvaluateDataFlowTyped(
                *r.model, 0, [&](auto) -> std::optional<uint64_t> { return v; }, actual));
            auto expected = v & limit(item.second);
            if (std::string(item.first) != "movzx" &&
                (expected & (uint64_t{1} << (item.second - 1))))
                expected |= ~limit(item.second);
            CHECK(actual == expected);
        }
    }
    for (const char *mnemonic : {"cdqe", "cdq", "cqo"}) {
        auto i = in(mnemonic, {});
        i.registersRead = {std::string(mnemonic) == "cqo" ? "rax" : "eax"};
        i.registersWritten = {std::string(mnemonic) == "cdqe"  ? "rax"
                              : std::string(mnemonic) == "cdq" ? "edx"
                                                               : "rdx"};
        auto r = capture(graph({i}));
        if (!r.model)
            continue;
        CHECK(r.model->operations[0].converted);
        for (uint64_t v : {0ULL, 1ULL, 0x80000000ULL, 0x8000000000000000ULL, UINT64_MAX}) {
            uint64_t actual = 77;
            CHECK(EvaluateDataFlowTyped(
                *r.model, 0, [&](auto) -> std::optional<uint64_t> { return v; }, actual));
            const unsigned bits = std::string(mnemonic) == "cqo" ? 64 : 32;
            uint64_t expected;
            if (std::string(mnemonic) == "cdqe")
                expected = (v & 0xffffffff) | (v & 0x80000000 ? 0xffffffff00000000ULL : 0);
            else
                expected = v & (uint64_t{1} << (bits - 1)) ? limit(bits) : 0;
            CHECK(actual == expected);
        }
    }
    auto g = graph({in("mov", {reg("rax", 64, OperandAccess::Write), imm(0)}),
                    in("mov", {reg("rax", 64, OperandAccess::Write), imm(0x80, 8, true)})});
    auto r = capture(g);
    if (r.model) {
        uint64_t actual = 0;
        CHECK(EvaluateDataFlowTyped(
            *r.model, 1, [](auto) -> std::optional<uint64_t> { return {}; }, actual));
        CHECK(actual == 0xffffffffffffff80ULL);
    }
    // The callback is evaluated only where the original analyzer evaluated it,
    // with raw payload captured before any C quoting. No callback in either writer.
    unsigned oldCalls = 0, newCalls = 0;
    const auto name = std::string("name-with punctuation (not_code())");
    auto single = graph({in("mov", {reg("rax", 64, OperandAccess::Write), imm(0)})});
    auto old = AnalyzeDataFlow(single, {},
                               [&](auto) {
                                   ++oldCalls;
                                   return name;
                               },
                               true, Arch::X64, DecompileABI::Win64, nullptr, {}, {});
    DataFlowTypedResult named;
    DecompileOutputStatus status;
    CHECK(TryAnalyzeDataFlowTyped(single, {Arch::X64, DecompileABI::Win64}, named, status, {}, {},
                                  [&](auto) {
                                      ++newCalls;
                                      return name;
                                  }));
    CHECK(oldCalls == newCalls && newCalls > 0);
    if (named.model) {
        bool saw = false;
        for (const auto &x : named.model->expressions)
            if (x.leaf == DataFlowLeafKind::SymbolAddress) {
                saw = true;
                CHECK(x.display == name && x.constant == 0);
            }
        CHECK(saw);
        DecompResult output;
        CHECK(TryRenderDataFlowTyped(*named.model, false, output, status));
        CHECK(output.text.find("not_code") == std::string::npos);
        CHECK(newCalls == oldCalls);
    }
    // Missing/contradictory identity never gets recovered by matching its spelling.
    auto missing = single;
    missing.blocks[0].insns[0].typedOperands.clear();
    missing.blocks[0].insns[0].operands = "rax, 9";
    auto recovered = capture(missing);
    if (recovered.model)
        CHECK(!recovered.model->operations[0].converted);
    auto contradictory = single;
    contradictory.blocks[0].insns[0].registersWritten.push_back("rbx");
    auto contradiction = capture(contradictory);
    if (contradiction.model)
        CHECK(!contradiction.model->operations[0].converted);
    TypedOperand memory;
    memory.kind = OperandKind::Memory;
    memory.widthBits = 64;
    memory.baseRegister = "rcx";
    memory.access = OperandAccess::Read;
    auto pending = capture(graph({in("mov", {reg("rax", 64, OperandAccess::Write), memory})}));
    if (pending.model) {
        CHECK(pending.model->operations[0].converted);
        CHECK(pending.model->operations[0].pending == DataFlowPendingKind::Memory);
        // 3B captures the existing load, but absent address-size evidence never
        // becomes an executable memory observation or a fabricated zero.
        DataFlowTypedEvaluation unchanged; unchanged.count = 2;
        unsigned reads = 0;
        CHECK(EvaluateDataFlowTypedEffects(*pending.model, 0,
            [](auto) -> std::optional<uint64_t> { return 0; },
            [&](auto, auto, auto) -> std::optional<uint64_t> { ++reads; return 0; }, unchanged) ==
            DataFlowEvaluationStatus::Unknown);
        CHECK(reads == 0 && unchanged.count == 2);
    }
    auto recoveredInc = capture(graph({in("inc", {reg("rax", 64, OperandAccess::ReadWrite)})}));
    if (recoveredInc.model) {
        CHECK(recoveredInc.model->operations[0].converted);
        CHECK(!recoveredInc.model->operations[0].machineEffectsKnown);
        CHECK(recoveredInc.model->ir->blocks[0].operations[0].optimizationBarrier);
    }
}
void writerRefusals(const DataFlowTypedModel &model) {
    DecompResult old;
    old.text = "prior";
    DecompileOutputStatus status;
    DataFlowTypedControl c;
    c.limits.retainedBytes = 256;
    CHECK(!TryRenderDataFlowTyped(model, false, old, status, c));
    CHECK(old.text == "prior" && status == DecompileOutputStatus::ModelLimit);
    c = {};
    size_t calls = 0;
    c.cancelled = [&] { return ++calls == 15; };
    CHECK(!TryRenderDataFlowTyped(model, false, old, status, c));
    CHECK(old.text == "prior" && status == DecompileOutputStatus::Cancelled);
    unsigned failuresSeen = 0;
    for (long f = 0; f < 1000; ++f) {
        fault = f;
        bool okay = TryRenderDataFlowTyped(model, false, old, status);
        fault = -1;
        if (okay)
            break;
        CHECK(old.text == "prior" && status == DecompileOutputStatus::AllocationFailure);
        ++failuresSeen;
    }
    CHECK(failuresSeen > 0 && failuresSeen < 1000);
    std::printf("Writer allocation refusal sweep %u\n", failuresSeen);
}
bool emitCorpus(const std::vector<Case> &all, const char *path, bool python) {
    std::ofstream out(path);
    if (!out)
        return false;
    if (!python)
        out << "#include <stdint.h>\n#include <stdio.h>\n";
    size_t function = 0;
    for (const auto &c : all) {
        if (!c.result.model)
            return false;
        const auto &m = *c.result.model;
        DecompResult text;
        DecompileOutputStatus status;
        if (!TryRenderDataFlowTyped(m, python, text, status))
            return false;
        if (python)
            out << "def f" << function << "(a,b):\n";
        else
            out << "static uint64_t f" << function << "(uint64_t a,uint64_t b){\n";
        std::vector<DecompileIRValueId> inputs;
        for (const auto &x : m.expressions)
            if (x.leaf == DataFlowLeafKind::Register && x.value &&
                std::find(inputs.begin(), inputs.end(), x.value) == inputs.end())
                inputs.push_back(x.value);
        for (auto id : inputs)
            out << "    " << (python ? "" : "uint64_t ") << "v" << id << " = "
                << (m.ir->values[id - 1].location.storage == "rax" ? "a" : "b")
                << (python ? "\n" : ";\n");
        size_t offset = 0;
        while (offset < text.text.size()) {
            const auto end = text.text.find('\n', offset);
            out << "    " << text.text.substr(offset, end - offset) << "\n";
            offset = end + 1;
        }
        out << "    return v" << m.operations[0].effects[0].output << (python ? "\n\n" : ";\n}\n");
        ++function;
    }
    if (!python)
        out << "typedef uint64_t (*Fn)(uint64_t,uint64_t);\nstatic Fn functions[]={";
    else
        out << "functions=[";
    for (size_t i = 0; i < all.size(); ++i)
        out << (i ? "," : "") << "f" << i;
    out << (python ? "]\n" : "};\n");
    std::mt19937_64 random(0x3adeadbeef);
    if (python)
        out << "cases=[\n";
    else
        out << "struct Case {uint32_t f;uint64_t a,b,e;};\nstatic const struct Case cases[]={\n";
    size_t count = 0;
    for (size_t i = 0; i < all.size(); ++i)
        for (size_t j = 0; j < 512; ++j) {
            const auto &c = all[i];
            const uint64_t a = j < 4 ? std::array<uint64_t, 4>{0, UINT64_MAX, 0x8000000000000000ULL,
                                                               0xaaaaaaaa55555555ULL}[j]
                                     : random();
            const uint64_t b =
                j < 8 ? std::array<uint64_t, 8>{0, 1, 7, 8, 15, 16, 31, 63}[j] : random();
            auto e = expectedCase(c, a, b);
            out << (python ? "(" : "{") << i << "," << a << (python ? "," : "ULL,") << b
                << (python ? "," : "ULL,") << e << (python ? "),\n" : "ULL},\n");
            ++count;
        }
    if (python)
        out << "]\nfor f,a,b,e in cases:\n    assert "
               "functions[f](a,b)==e,(f,a,b,e,functions[f](a,b))\nprint('PASS "
            << count << "')\n";
    else
        out << "};\nint main(){for(size_t i=0;i<sizeof(cases)/sizeof(cases[0]);++i){const struct "
               "Case* c=&cases[i];if(functions[c->f](c->a,c->b)!=c->e){printf(\"FAIL "
               "%zu\\n\",i);return 1;}}puts(\"PASS "
            << count << "\");return 0;}\n";
    return true;
}
void dceOwnership() {
    auto g = graph({in("mov", {reg("rbx", 64, OperandAccess::Write), imm(1)}),
                    in("mov", {reg("rax", 64, OperandAccess::Write), reg("rcx", 64)}),
                    in("add", {reg("rax", 64, OperandAccess::ReadWrite), reg("rdx", 64)})});
    g.blocks[0].isReturn = true;
    // Two instruction positions may share a source VA in malformed/merged
    // display inputs. Position/IR identity still owns the DCE disposition.
    g.blocks[0].insns[0].address = g.blocks[0].insns[1].address;
    auto r = capture(g);
    if (!r.model)
        return;
    CHECK(r.model->operations.size() == 3);
    CHECK(!r.model->operations[0].retained);
    CHECK(r.model->operations[2].retained);
    CHECK(r.model->operations[0].effects[0].output != r.model->operations[1].effects[0].output);
    size_t kept = 0;
    for (const auto &op : r.model->operations)
        kept += op.retained;
    CHECK(kept == r.reference.blockStmts[0].size());
    CHECK(r.model->operations[0].origin.va == r.model->operations[1].origin.va);
}
void widthsSymbolsAndLimits() {
    for (unsigned bits : {8, 16, 32})
        for (const char *mnemonic : {"mov", "add", "sar"}) {
            const char *dst = bits == 8 ? "ah" : bits == 16 ? "ax" : "eax";
            const char *src = bits == 8 ? "cl" : bits == 16 ? "cx" : "ecx";
            auto g =
                graph({in(mnemonic, {reg(dst, bits,
                                         std::string(mnemonic) == "mov" ? OperandAccess::Write
                                                                        : OperandAccess::ReadWrite),
                                     reg(src, bits)})});
            DataFlowTypedResult r;
            DecompileOutputStatus status;
            CHECK(TryAnalyzeDataFlowTyped(g, {Arch::X86, DecompileABI::X86Cdecl}, r, status));
            if (!r.model)
                continue;
            CHECK(r.model->storageBits == 32 && r.model->operations[0].converted);
            for (uint64_t a : {0ULL, 0xffffffffULL, 0xaaaa8055ULL})
                for (uint64_t b : {0ULL, 1ULL, 31ULL, 0xffffffffULL}) {
                    uint64_t actual = 0;
                    CHECK(EvaluateDataFlowTyped(
                        *r.model, 0,
                        [&](auto id) -> std::optional<uint64_t> {
                            return r.model->ir->values[id - 1].location.storage == "eax" ? a : b;
                        },
                        actual));
                    const unsigned offset = bits == 8 ? 8 : 0;
                    auto expected = reference(mnemonic, a >> offset, b, bits);
                    if (bits < 32) {
                        const auto field = limit(bits) << offset;
                        expected = (a & ~field) | (expected << offset);
                    }
                    CHECK(actual == (expected & 0xffffffffULL));
                }
        }
    auto i = in("mov", {});
    i.operands = "rax, unresolved_symbol";
    i.registersWritten = {"rax"};
    auto unresolved = capture(graph({i}));
    if (unresolved.model) {
        CHECK(unresolved.model->operations[0].converted &&
              unresolved.model->operations[0].recoveredExpression);
        bool found = false;
        for (const auto &x : unresolved.model->expressions)
            if (x.leaf == DataFlowLeafKind::UnresolvedSymbol) {
                found = true;
                CHECK(x.display == "unresolved_symbol" && x.value == 0);
            }
        CHECK(found);
        uint64_t value = 91;
        CHECK(!EvaluateDataFlowTyped(
            *unresolved.model, 0, [](auto) -> std::optional<uint64_t> { return {}; }, value));
        CHECK(value == 91);
    }
    TypedOperand address;
    address.kind = OperandKind::Memory;
    address.widthBits = 64;
    address.displacementValid = true;
    address.displacement = 0;
    address.addressWidthBits = 64;
    auto lea = capture(graph({in("lea", {reg("rax", 64, OperandAccess::Write), address})}));
    if (lea.model) {
        CHECK(lea.model->operations[0].converted);
        uint64_t value = 91;
        CHECK(EvaluateDataFlowTyped(
            *lea.model, 0, [](auto) -> std::optional<uint64_t> { return {}; }, value));
        CHECK(value == 0);
    }
    auto original =
        capture(graph({in("mov", {reg("rax", 64, OperandAccess::Write), reg("rcx", 64)})}));
    if (!original.model)
        return;
    DecompileOutputStatus status;
    DecompResult old;
    old.text = "retained";
    auto malformed = *original.model;
    auto ir = std::make_shared<DecompileIRFunction>(*malformed.ir);
    ir->blocks[0].operations[0].inputs.clear();
    malformed.ir = ir;
    CHECK(!TryRenderDataFlowTyped(malformed, false, old, status));
    CHECK(old.text == "retained" && status == DecompileOutputStatus::InvalidBinding);
    malformed = *original.model;
    ir = std::make_shared<DecompileIRFunction>(*malformed.ir);
    ir->values[malformed.operations[0].effects[0].output - 1].kind = DecompileIRValueKind::Phi;
    malformed.ir = ir;
    CHECK(!TryRenderDataFlowTyped(malformed, false, old, status));
    CHECK(old.text == "retained");
    malformed = *original.model;
    malformed.expressions.reserve(4096);
    DataFlowTypedControl small;
    small.limits.retainedBytes = 65536;
    CHECK(!TryRenderDataFlowTyped(malformed, false, old, status, small));
    CHECK(old.text == "retained" && status == DecompileOutputStatus::ModelLimit);
    for (size_t stop : {5u, 20u, 40u, 80u, 150u}) {
        size_t calls = 0;
        DataFlowTypedControl control;
        control.cancelled = [&] { return ++calls == stop; };
        auto result = original;
        const auto before = result.model;
        bool okay = TryAnalyzeDataFlowTyped(
            graph({in("add", {reg("rax", 64, OperandAccess::ReadWrite), reg("rcx", 64)})}),
            {Arch::X64, DecompileABI::Win64}, result, status, control);
        if (calls >= stop) {
            CHECK(!okay && status == DecompileOutputStatus::Cancelled && result.model == before);
        } else
            CHECK(okay);
    }
    auto oversized = graph({in("mov", {reg("rax", 64, OperandAccess::Write), imm(1)})});
    oversized.blocks[0].insns[0].typedOperands.resize(65);
    auto result = original;
    CHECK(!TryAnalyzeDataFlowTyped(oversized, {Arch::X64, DecompileABI::Win64}, result, status));
    CHECK(status == DecompileOutputStatus::ModelLimit && result.model == original.model);
}
void malformedPublicModels(bool evaluate) {
    unsigned cases = 0;
    const auto original = capture(graph({in("add", {reg("rax", 64, OperandAccess::ReadWrite),
                                                   reg("rcx", 64)})}));
    if (!original.model) return;
    const auto &base = *original.model;
    auto refuses = [&](const DataFlowTypedModel &m) {
        ++cases;
        for (bool python : {false, true}) {
            DecompResult old;
            old.text = "retained malformed refusal";
            old.complete = true;
            old.outputTokensOwned = true;
            old.normalizedIR = base.ir;
            old.lineVA = {123};
            DecompileOutputStatus status = DecompileOutputStatus::Ready;
            CHECK(!TryRenderDataFlowTyped(m, python, old, status));
            CHECK(status == DecompileOutputStatus::InvalidBinding);
            CHECK(old.text == "retained malformed refusal" && old.complete && old.outputTokensOwned &&
                  old.normalizedIR == base.ir && old.lineVA == std::vector<uint64_t>{123});
        }
        if (evaluate) {
            uint64_t value = 0xABCDEF;
            unsigned inputCalls = 0;
            CHECK(!EvaluateDataFlowTyped(m, 0, [&](auto) -> std::optional<uint64_t> {
                ++inputCalls; return UINT64_MAX;
            }, value));
            CHECK(value == 0xABCDEF && inputCalls == 0);
        }
    };
    size_t leaf = 0, binary = 0, unary = 0;
    for (size_t i = 0; i < base.expressions.size(); ++i) {
        const auto &x = base.expressions[i];
        if (x.kind == DataFlowTypedExpression::Kind::Leaf && x.leaf == DataFlowLeafKind::Register) leaf = i;
        if (x.kind == DataFlowTypedExpression::Kind::Operation && x.opcode == IntermediateOpcode::Add) binary = i;
        if (x.kind == DataFlowTypedExpression::Kind::Operation && x.opcode == IntermediateOpcode::Copy) unary = i;
    }
    CHECK(base.expressions[leaf].value && base.expressions[binary].right && base.expressions[unary].left);
    // Mutate both the public model and matching IR: matching metadata alone must
    // never authorize a shift outside the underlying register storage.
    for (const auto [offset, bits] : {std::pair{64u, 64u}, {255u, 8u}, {63u, 8u}, {32u, 64u}}) {
        auto m = base;
        auto ir = std::make_shared<DecompileIRFunction>(*m.ir);
        auto &x = m.expressions[leaf]; x.offsetBits = uint16_t(offset); x.widthBits = uint16_t(bits);
        for (auto &r : ir->blocks[0].operations[0].registers)
            if (r.input == x.value) { r.slice.offsetBits = x.offsetBits; r.slice.widthBits = x.widthBits; }
        m.ir = ir; refuses(m);
    }
    // Every arithmetic opcode has an exact arity; zero never means a missing
    // binary operand may be synthesized, nor may unary operands be discarded.
    for (auto code : {IntermediateOpcode::Add, IntermediateOpcode::Subtract, IntermediateOpcode::Multiply,
                      IntermediateOpcode::And, IntermediateOpcode::Or, IntermediateOpcode::Xor,
                      IntermediateOpcode::ShiftLeft, IntermediateOpcode::ShiftRight,
                      IntermediateOpcode::ArithmeticShiftRight}) {
        auto m = base; auto &x = m.expressions[binary]; x.opcode = code; x.right = 0; refuses(m);
        m = base; m.expressions[binary].opcode = code; m.expressions[binary].left = 0; refuses(m);
    }
    for (auto code : {IntermediateOpcode::Copy, IntermediateOpcode::ZeroExtend,
                      IntermediateOpcode::SignExtend, IntermediateOpcode::Negate, IntermediateOpcode::Not}) {
        auto m = base; auto &x = m.expressions[binary]; x.opcode = code; refuses(m);
        m = base; m.expressions[unary].opcode = code; m.expressions[unary].left = 0; refuses(m);
    }
    for (auto kind : {uint8_t{3}, uint8_t{255}}) {
        auto m = base; m.expressions[unary].kind = static_cast<DataFlowTypedExpression::Kind>(kind); refuses(m);
        m = base; m.expressions[leaf].leaf = static_cast<DataFlowLeafKind>(kind + (kind == 3 ? 2 : 0));
        m.expressions[leaf].value = 0; refuses(m);
    }
    { auto m = base; m.expressions[unary].opcode = static_cast<IntermediateOpcode>(255); refuses(m); }
    { auto m = base; m.expressions[leaf].opcode = IntermediateOpcode::Add; refuses(m); }
    { auto m = base; m.expressions[binary].offsetBits = 64; refuses(m); }
    { auto m = base; m.expressions[binary].value = m.expressions[leaf].value; refuses(m); }
    { auto m = base; m.expressions[binary].kind = DataFlowTypedExpression::Kind::Insert;
      m.expressions[binary].opcode = IntermediateOpcode::Copy;
      m.expressions[binary].widthBits = 8; m.expressions[binary].offsetBits = 64; refuses(m); }
    { auto m = base; m.expressions[binary].kind = DataFlowTypedExpression::Kind::Insert;
      m.expressions[binary].widthBits = 8; refuses(m); }
    std::printf("Malformed public model refusals %u (evaluation %s)\n", cases, evaluate ? "checked" : "not executed");
}
void malformedTargetModels(bool evaluate) {
    unsigned cases = 0;
    const auto original = capture(graph({in("mov", {reg("eax", 32, OperandAccess::Write), imm(9, 32)})}));
    if (!original.model) return;
    const auto &base = *original.model;
    auto refuses = [&](const DataFlowTypedModel &m) {
        ++cases;
        for (bool python : {false, true}) {
            DecompResult old; old.text = "retained target"; old.normalizedIR = base.ir;
            DecompileOutputStatus status = DecompileOutputStatus::Ready;
            CHECK(!TryRenderDataFlowTyped(m, python, old, status));
            CHECK(status == DecompileOutputStatus::InvalidBinding && old.text == "retained target" &&
                  old.normalizedIR == base.ir);
        }
        if (evaluate) {
            uint64_t value = 91; unsigned calls = 0;
            CHECK(!EvaluateDataFlowTyped(m, 0, [&](auto) -> std::optional<uint64_t> {
                ++calls; return UINT64_MAX;
            }, value));
            CHECK(value == 91 && calls == 0);
        }
    };
    // Constant leaves contain no register read that could incidentally reject
    // the wrong machine storage. The target relation must be checked directly.
    for (uint16_t bits : {8, 16, 32}) { auto m = base; m.storageBits = bits; refuses(m); }
    for (Arch arch : {Arch::X86_16, Arch::X86, Arch::ARM64, Arch::JVM, static_cast<Arch>(255)}) {
        auto m = base; auto ir = std::make_shared<DecompileIRFunction>(*m.ir);
        ir->architecture = arch; m.ir = ir; refuses(m);
    }
    for (const auto [offset, bits] : {std::pair{64u, 32u}, {255u, 8u}, {48u, 32u}, {8u, 64u}, {0u, 0u}, {0u, 7u}}) {
        auto m = base; auto ir = std::make_shared<DecompileIRFunction>(*m.ir);
        auto &destination = m.operations[0].effects[0].destination;
        destination.offsetBits = uint16_t(offset); destination.widthBits = uint16_t(bits);
        for (auto &r : ir->blocks[0].operations[0].registers)
            if (r.output == m.operations[0].effects[0].output) r.slice = destination;
        m.ir = ir; refuses(m);
    }
    DataFlowTypedResult x86; DecompileOutputStatus status;
    CHECK(TryAnalyzeDataFlowTyped(graph({in("mov", {reg("ah", 8, OperandAccess::Write), imm(0x5A, 8)})}),
          {Arch::X86, DecompileABI::X86Cdecl}, x86, status));
    if (x86.model) {
        CHECK(x86.model->storageBits == 32 && x86.model->operations[0].converted);
        uint64_t value = 0;
        CHECK(EvaluateDataFlowTyped(*x86.model, 0, [](auto) -> std::optional<uint64_t> {
            return 0x123456789ABCDEF0ULL;
        }, value));
        CHECK(value == 0x9ABC5AF0ULL);
        auto m = *x86.model; m.storageBits = 64;
        for (auto &x : m.expressions)
            if (x.kind == DataFlowTypedExpression::Kind::Leaf && x.leaf == DataFlowLeafKind::Register)
                x.widthBits = 64;
        refuses(m); // would wrongly preserve the supplied upper 32 bits
        m = *x86.model; auto ir = std::make_shared<DecompileIRFunction>(*m.ir);
        ir->architecture = Arch::X64; m.ir = ir; refuses(m);
    }
    std::printf("Malformed target/slice refusals %u (evaluation %s)\n", cases, evaluate ? "checked" : "not executed");
}
int main(int argc, char **argv) {
    if (argc == 2 && std::string(argv[1]) == "--malformed-target-writer-only") {
        malformedTargetModels(false);
        return failures ? 1 : 0;
    }
    if (argc == 2 && std::string(argv[1]) == "--malformed-writer-only") {
        malformedPublicModels(false);
        return failures ? 1 : 0;
    }
    auto all = cases();
    if (argc == 3)
        return emitCorpus(all, argv[2], std::string(argv[1]) == "--emit-python") && !failures ? 0
                                                                                              : 1;
    malformedTargetModels(true);
    malformedPublicModels(true);
    scalar(all);
    ownership();
    leavesAndConversions();
    widthsSymbolsAndLimits();
    dceOwnership();
    if (all[0].result.model)
        writerRefusals(*all[0].result.model);
    std::printf("dataflow_typed_test: %u failures\n", failures);
    return failures ? 1 : 0;
}
