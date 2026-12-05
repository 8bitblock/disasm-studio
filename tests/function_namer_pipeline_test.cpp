// End-to-end regression coverage for FunctionNamer's evidence collector and
// name allocator.  Uses a scripted disassembler over a raw BinaryFile so no
// Zydis/Capstone or UI dependency is needed.
//
// MSVC dev shell:
//   cl /nologo /std:c++20 /EHsc /I src tests\function_namer_pipeline_test.cpp ^
//      src\Core\FunctionNamer.cpp src\Core\BinaryFile.cpp src\Core\JvmClass.cpp

#include "Core/BinaryFile.h"
#include "Core/FunctionNamer.h"
#include "Disasm/IDisassembler.h"

#include <chrono>
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <string>
#include <unordered_map>
#include <vector>

using namespace ds;

static int g_fail = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_fail; } } while (0)
#define CHECK_EQ(a,b) do { const std::string _a=(a), _b=(b); if (_a != _b) { \
    std::printf("FAIL %s:%d  got \"%s\" want \"%s\"\n", __FILE__, __LINE__, _a.c_str(), _b.c_str()); ++g_fail; } } while (0)

struct ScriptDisasm final : IDisassembler {
    std::unordered_map<uint64_t, std::vector<Instruction>> bodies;

    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "script"; }

    bool decodeOne(const uint8_t*, size_t, uint64_t va, Instruction& out) override {
        auto it = bodies.find(va);
        if (it != bodies.end() && !it->second.empty()) {
            out = it->second.front();
            return true;
        }
        // Prefix probes advance through padding without disassembling the
        // whole body. Model decodeOne at interior instruction boundaries too.
        for (const auto& [address, body] : bodies)
            for (const Instruction& instruction : body)
                if (instruction.address == va) { out = instruction; return true; }
        return false;
    }

    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t va,
                                         size_t maxInstructions) override {
        auto it = bodies.find(va);
        if (it == bodies.end()) return {};
        std::vector<Instruction> out = it->second;
        if (maxInstructions && out.size() > maxInstructions) out.resize(maxInstructions);
        return out;
    }
};

static Instruction op(uint64_t va, const char* mnemonic, const std::string& operands = {}) {
    Instruction in;
    in.address = va; in.length = 1; in.mnemonic = mnemonic; in.operands = operands;
    return in;
}

static Instruction callMem(uint64_t va, uint64_t slot) {
    char b[40]; std::snprintf(b, sizeof(b), "[0x%llX]", (unsigned long long)slot);
    Instruction in = op(va, "call", b);
    in.isCall = true; in.isBranch = true;
    return in;
}

static Instruction dataRef(uint64_t va, uint64_t target) {
    char b[64]; std::snprintf(b, sizeof(b), "rcx, [0x%llX]", (unsigned long long)target);
    return op(va, "lea", b);
}

static Instruction jumpMem(uint64_t va, uint64_t slot) {
    char b[40]; std::snprintf(b, sizeof(b), "[0x%llX]", (unsigned long long)slot);
    Instruction in = op(va, "jmp", b);
    in.isBranch = true;
    return in;
}

static Instruction jumpTo(uint64_t va, uint64_t target) {
    Instruction in = op(va, "jmp");
    in.isBranch = true; in.branchTarget = target;
    return in;
}

static Instruction jumpIf(uint64_t va, const char* mnemonic, uint64_t target) {
    Instruction in = op(va, mnemonic);
    in.isBranch = true; in.branchTarget = target;
    return in;
}

static Instruction ret(uint64_t va) {
    Instruction in = op(va, "ret");
    in.isRet = true; in.isBranch = true;
    return in;
}

static TypedOperand scalarReg(const char* name, uint16_t bits, OperandAccess access = OperandAccess::Read) {
    TypedOperand operand; operand.kind = OperandKind::Register;
    operand.registerName = name; operand.widthBits = bits; operand.access = access;
    return operand;
}

static TypedOperand scalarImm(uint64_t value) {
    TypedOperand operand; operand.kind = OperandKind::Immediate;
    operand.immediate = value; operand.widthBits = 8; operand.access = OperandAccess::Read;
    return operand;
}

static TypedOperand scalarMem(const char* base, int64_t displacement, uint16_t bits = 32,
                              OperandAccess access = OperandAccess::Read) {
    TypedOperand operand; operand.kind = OperandKind::Memory;
    operand.baseRegister = base; operand.widthBits = bits; operand.access = access;
    operand.displacement = displacement; operand.displacementValid = true;
    return operand;
}

static Instruction scalarOp(uint64_t va, const char* mnemonic,
                             std::initializer_list<TypedOperand> operands) {
    Instruction instruction = op(va, mnemonic);
    instruction.typedOperands = operands;
    return instruction;
}

static void checkScalarLeafNames(const BinaryFile& bin, uint64_t base) {
    const uint64_t address = base + 0xB00;
    ScriptDisasm dis;
    const auto eax = scalarReg("eax", 32, OperandAccess::Write);
    const auto al = scalarReg("al", 8, OperandAccess::Write);
    const auto ecx = scalarReg("ecx", 32);
    const auto field = scalarMem("rcx", 0x1c);
    const auto normalize = [&](uint64_t va) {
        return scalarOp(va, "movzx", {eax, scalarReg("al", 8)});
    };
    const auto check = [&](std::vector<Instruction> body, const char* name) {
        dis.bodies[address] = std::move(body);
        FunctionNamer namer;
        auto result = namer.name(bin, dis, {{address, 32, false, "sub_100B00"}}, 0, {}, {});
        CHECK(result.size() == 1);
        CHECK_EQ(result[0].name, name ? name : "sub_100B00");
        CHECK(result[0].guessed == (name != nullptr));
        return result[0];
    };
    const auto predicate = [&](const char* set, uint64_t constant) {
        return std::vector<Instruction>{scalarOp(address, "cmp", {field, scalarImm(constant)}),
            scalarOp(address + 1, set, {al}), normalize(address + 2), ret(address + 3)};
    };
    auto exact = check(predicate("sete", 1), "is_field_1c_one");
    CHECK(exact.reason.find("32-bit [rcx+0x1c] == 1") != std::string::npos);
    CHECK(exact.evidence.observations.size() == 1);
    if (!exact.evidence.observations.empty()) {
        const auto& observation = exact.evidence.observations.front();
        CHECK(observation.kind == NameEvidenceKind::ScalarOperation);
        CHECK(observation.instructionVAValid && observation.instructionVA == address);
        CHECK(observation.text.find("32-bit [rcx+0x1c]") != std::string::npos);
    }
    check(predicate("setne", 1), "is_field_1c_not_one");
    check(predicate("setne", 0), "is_field_1c_nonzero");
    check(predicate("sete", 0), "is_field_1c_zero");
    check({scalarOp(address, "mov", {eax, field}), ret(address + 1)}, "read_field_1c");
    auto byteField = field; byteField.widthBits = 8;
    auto byteRead = check({scalarOp(address, "movzx", {eax, byteField}), ret(address + 1)}, "read_field_1c");
    CHECK(byteRead.reason.find("8-bit") != std::string::npos);
    auto store = field; store.access = OperandAccess::Write;
    check({scalarOp(address, "mov", {store, scalarImm(1)}), ret(address + 1)}, "write_field_1c_one");
    check({scalarOp(address, "mov", {store, scalarImm(0)}), ret(address + 1)}, "write_field_1c_zero");
    auto zeroReturn = scalarOp(address + 1, "xor", {eax, scalarReg("eax", 32)});
    zeroReturn.operands = "eax, eax";
    check({scalarOp(address, "mov", {store, scalarImm(1)}), zeroReturn, ret(address + 2)}, "write_field_1c_one");

    // Follow a loaded scalar through a temporary register, preserving its field
    // provenance and the actual compared width instead of naming the register.
    check({scalarOp(address, "mov", {scalarReg("edx", 32, OperandAccess::Write), field}),
           scalarOp(address + 1, "test", {scalarReg("edx", 32), scalarReg("edx", 32)}),
           scalarOp(address + 2, "setne", {al}), normalize(address + 3), ret(address + 4)}, "is_field_1c_nonzero");
    check({scalarOp(address, "cmp", {ecx, scalarImm(1)}),
           scalarOp(address + 1, "sete", {al}), normalize(address + 2), ret(address + 3)}, "is_ecx_one");

    // Zeroing EAX before the comparison establishes a full-width SETcc result.
    // Doing it after CMP destroys the flags; returning AL alone leaves EAX stale.
    check({scalarOp(address, "xor", {eax, scalarReg("eax", 32)}),
           scalarOp(address + 1, "cmp", {field, scalarImm(1)}),
           scalarOp(address + 2, "sete", {al}), ret(address + 3)}, "is_field_1c_one");
    check({scalarOp(address, "cmp", {field, scalarImm(1)}),
           scalarOp(address + 1, "xor", {eax, scalarReg("eax", 32)}),
           scalarOp(address + 2, "sete", {al}), normalize(address + 3), ret(address + 4)}, nullptr);
    check({scalarOp(address, "cmp", {field, scalarImm(1)}),
           scalarOp(address + 1, "sete", {al}), ret(address + 2)}, nullptr);

    // Both return paths must agree on one exact predicate; reversed polarity
    // reverses the name. Shared epilogues via direct JMP are supported too.
    auto split = std::vector<Instruction>{scalarOp(address, "cmp", {field, scalarImm(1)}),
        jumpIf(address + 1, "jne", address + 4),
        scalarOp(address + 2, "mov", {eax, scalarImm(1)}), ret(address + 3),
        scalarOp(address + 4, "mov", {eax, scalarImm(0)}), ret(address + 5)};
    check(split, "is_field_1c_one");
    split[1].mnemonic = "je";
    check(split, "is_field_1c_not_one");
    split[3] = jumpTo(address + 3, address + 5);
    check(split, "is_field_1c_not_one");
    split[4].typedOperands[1].immediate = 2;
    check(split, nullptr);

    // Absolute globals retain their actual address, including VA zero.
    auto global = scalarMem("", 0);
    check({scalarOp(address, "mov", {eax, global}), ret(address + 1)}, "read_global_0");
    global.baseRegister = "rip"; global.pcRelative = true; global.displacement = 0x20;
    auto rip = check({scalarOp(address, "mov", {eax, global}), ret(address + 1)}, "read_global_100b21");
    CHECK(rip.reason.find("[0x100b21]") != std::string::npos);
    auto negativeField = field; negativeField.displacement = -8;
    check({scalarOp(address, "mov", {eax, negativeField}), ret(address + 1)}, "read_field_minus_8");

    auto bad = predicate("sete", 1);
    bad[0].typedOperands.clear(); check(bad, nullptr); // display text is never substituted for decoder proof
    bad = predicate("sete", 1); bad[0].typedOperands[0].widthBits = 0; check(bad, nullptr);
    bad = predicate("setg", 1); check(bad, nullptr); // unsupported signed relation
    bad = predicate("sete", 2); check(bad, nullptr); // arbitrary enums need a separate model
    bad = predicate("sete", 1); bad[0].typedOperands[0].baseRegister = "rsp"; check(bad, nullptr);
    bad[0].typedOperands[0].baseRegister = "rbp"; check(bad, nullptr);
    bad = predicate("sete", 1); bad[0].typedOperands[0].segmentRegister = "fs"; check(bad, nullptr);
    bad = predicate("sete", 1); bad[0].typedOperands[0].indexRegister = "rdx"; check(bad, nullptr);
    bad = predicate("sete", 1); bad[0].prefixes = {InstructionPrefix::Lock}; check(bad, nullptr);
    bad = predicate("sete", 1); bad.pop_back(); check(bad, nullptr); // incomplete reachable path
    bad = predicate("sete", 1); bad[3] = jumpTo(address + 3, address); check(bad, nullptr); // loop
    bad = predicate("sete", 1); bad[3] = callMem(address + 3, base + 0xFF0);
    bad.push_back(ret(address + 4)); check(bad, nullptr); // unknown call
    check({scalarOp(address, "mov", {eax, field}),
           scalarOp(address + 1, "cmp", {scalarReg("al", 8), scalarImm(1)}),
           scalarOp(address + 2, "sete", {al}), normalize(address + 3), ret(address + 4)}, nullptr);
    check({scalarOp(address, "mov", {eax, field}),
           scalarOp(address + 1, "mov", {store, scalarImm(1)}), ret(address + 2)}, nullptr); // mixed read/write
    check({scalarOp(address, "mov", {eax, field}),
           scalarOp(address + 1, "mov", {eax, scalarMem("rdx", 0x20)}), ret(address + 2)}, nullptr); // unrelated extra read
    check({scalarOp(address, "mov", {scalarReg("ecx", 32, OperandAccess::Write), scalarImm(1)}),
           scalarOp(address + 1, "mov", {eax, field}), ret(address + 2)}, nullptr); // changed object root

    // Only canonical balanced frame mechanics are omitted from leaf semantics.
    check({op(address, "push", "rbp"), op(address + 1, "mov", "rbp, rsp"),
           scalarOp(address + 2, "mov", {eax, field}), op(address + 3, "pop", "rbp"), ret(address + 4)}, "read_field_1c");
    check({op(address, "push", "rbp"), scalarOp(address + 1, "mov", {eax, field}), ret(address + 2)}, nullptr);
}

// Observe the actual decode/evidence schedule, without timing or allocator
// assumptions. Full-body decoding must never run ahead of evidence processing;
// previously all function bodies were materialized before the first callback.
struct StreamingDisasm final : IDisassembler {
    uint64_t base = 0, stringVA = 0;
    size_t prefixCalls = 0, fullWindows = 0, evidenceWindows = 0, maxWindowsAhead = 0;
    bool inFullWindow = false;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "streaming"; }
    bool decodeOne(const uint8_t* data, size_t size, uint64_t va, Instruction& out) override {
        if (!data || !size) return false;
        if (!inFullWindow) ++prefixCalls;
        out = (va - base) % 512 == 0 ? dataRef(va, stringVA) : op(va, "mov", "eax, ecx");
        return true;
    }
    std::vector<Instruction> disassemble(const uint8_t* data, size_t size,
                                         uint64_t va, size_t cap) override {
        ++fullWindows;
        maxWindowsAhead = std::max(maxWindowsAhead, fullWindows - evidenceWindows);
        inFullWindow = true;
        std::vector<Instruction> out;
        for (size_t i = 0; i < size && (!cap || i < cap); ++i) {
            Instruction instruction;
            if (!decodeOne(data + i, size - i, va + i, instruction)) break;
            out.push_back(std::move(instruction));
        }
        inFullWindow = false;
        return out;
    }
};

static void checkStreamingAndCancellation(const BinaryFile& bin, uint64_t base) {
    std::vector<NamerInput> funcs;
    for (size_t i = 0; i < 6; ++i) {
        char name[40];
        std::snprintf(name, sizeof(name), "sub_%llX", static_cast<unsigned long long>(base + i * 512));
        funcs.push_back({base + i * 512, 512, false, name});
    }
    funcs.push_back({base + 6 * 512, 512, true, "authoritative_export"});
    StreamingDisasm dis;
    dis.base = base;
    dis.stringVA = base + 0xF00;
    const auto stringAt = [&](uint64_t va) -> std::string {
        if (va != dis.stringVA) return {};
        ++dis.evidenceWindows;
        return "streaming_worker";
    };
    FunctionNamer namer;
    auto results = namer.name(bin, dis, funcs, 0, false, false, {}, stringAt);
    CHECK(results.size() == funcs.size());
    CHECK(dis.prefixCalls == funcs.size());
    CHECK(dis.fullWindows == 6); // named exports only need a thunk prefix
    CHECK(dis.evidenceWindows == 6);
    CHECK(dis.maxWindowsAhead == 1);
    CHECK_EQ(results.back().name, "authoritative_export");

    dis.prefixCalls = dis.fullWindows = dis.evidenceWindows = dis.maxWindowsAhead = 0;
    results = namer.name(bin, dis, funcs, 0, false, false, {}, stringAt,
                        [&] { return dis.prefixCalls >= 3; });
    CHECK(results.empty());
    CHECK(namer.guessedCount() == 0);
    CHECK(dis.prefixCalls == 3);
    CHECK(dis.fullWindows == 0);

    dis.prefixCalls = dis.fullWindows = dis.evidenceWindows = dis.maxWindowsAhead = 0;
    results = namer.name(bin, dis, funcs, 0, false, false, {}, stringAt,
                        [&] { return dis.fullWindows >= 2; });
    CHECK(results.empty());
    CHECK(namer.guessedCount() == 0);
    CHECK(dis.fullWindows == 2);
    CHECK(dis.evidenceWindows == 1);

    // CET/padding can precede the actual import thunk. Streaming the prefix
    // must preserve that inference even after a longer run of padding.
    ScriptDisasm padded;
    for (size_t i = 0; i < 64; ++i)
        padded.bodies[base].push_back(op(base + i, i ? "nop" : "endbr64"));
    padded.bodies[base].push_back(jumpMem(base + 64, base + 0xF00));
    const auto imported = [&](uint64_t va) -> std::string {
        return va == base + 0xF00 ? "KERNEL32.CreateFileW" : "";
    };
    results = namer.name(bin, padded, {{base, 96, false, "sub_100000"}},
                        0, false, false, imported, {});
    CHECK(results.size() == 1);
    CHECK_EQ(results.front().name, "j_CreateFileW");
}

// Large batches exercise allocation after reserved-name holes and long thunk
// chains without depending on a particular unordered-map traversal order. The
// optional benchmark reports wall time; correctness never uses timing limits.
static void checkLargeNamingBatches(size_t count, bool reportTime) {
    const uint64_t base = 0x200000, iat = base + count + 16;
    const std::string path = "ds_function_namer_scale_tmp.bin";
    {
        std::ofstream f(path, std::ios::binary);
        const std::vector<char> bytes(count + 32, 0);
        f.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    }
    BinaryFile bin;
    CHECK(bin.loadRaw(path, base));

    ScriptDisasm dis;
    std::vector<NamerInput> funcs;
    for (size_t i = 0; i < count; ++i) {
        const uint64_t address = base + i;
        char name[40];
        std::snprintf(name, sizeof(name), "sub_%llX", static_cast<unsigned long long>(address));
        funcs.push_back({address, 1, false, name});
        dis.bodies[address] = {ret(address)};
    }
    funcs.push_back({base + count, 1, true, "NULLSUB"});
    funcs.push_back({base + count + 1, 1, true, "NullSub_2"});
    funcs.push_back({base + count + 2, 1, true, "nullsub_4"});
    FunctionNamer namer;
    auto begin = std::chrono::steady_clock::now();
    auto results = namer.name(bin, dis, funcs, 0, false, false, {}, {});
    const double repeatedMs = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - begin).count();
    size_t suffix = 1;
    for (size_t i = 0; i < count; ++i) {
        while (suffix == 2 || suffix == 4) ++suffix;
        const std::string expected = "nullsub_" + std::to_string(suffix++);
        CHECK(results[i].guessed);
        CHECK_EQ(results[i].name, expected);
        CHECK_EQ(results[i].reason, "empty stub (returns immediately); name \"nullsub\" already existed, shown as \"" + expected + "\"");
    }
    CHECK(namer.guessedCount() == static_cast<int>(count));
    for (size_t i = count; i < funcs.size(); ++i) {
        CHECK(!results[i].guessed);
        CHECK_EQ(results[i].name, funcs[i].name);
    }

    // Named thunks still donate API evidence to the first anonymous thunk.
    // Giving the rest authoritative names isolates chain-resolution cost from
    // duplicate guessed-name allocation and protects those names at the same time.
    funcs.resize(count);
    for (size_t i = 0; i < count; ++i) {
        const uint64_t address = base + i;
        dis.bodies[address] = {i + 1 < count ? jumpTo(address, address + 1) : jumpMem(address, iat)};
        if (i) { funcs[i].isExport = true; funcs[i].name = "export_" + std::to_string(i); }
    }
    const auto importName = [iat](uint64_t address) -> std::string {
        return address == iat ? "KERNEL32.CreateFileW" : "";
    };
    begin = std::chrono::steady_clock::now();
    results = namer.name(bin, dis, funcs, 0, false, false, importName, {});
    const double chainMs = std::chrono::duration<double, std::milli>(
        std::chrono::steady_clock::now() - begin).count();
    CHECK_EQ(results.front().name, "j_CreateFileW");
    CHECK_EQ(results.front().reason, "tail-jumps to CreateFileW");
    CHECK(namer.guessedCount() == 1);
    for (size_t i = 1; i < count; ++i) {
        CHECK(!results[i].guessed);
        CHECK_EQ(results[i].name, funcs[i].name);
    }
    if (reportTime)
        std::printf("function_namer benchmark: %zu functions, duplicate names %.3f ms, thunk chain %.3f ms\n",
                    count, repeatedMs, chainMs);
    std::remove(path.c_str());
}

static void checkImportedTailNaming(const BinaryFile& bin, uint64_t base) {
    const uint64_t at = base + 0xB00, iatRead = base + 0xF80;
    const uint64_t iatTick = base + 0xF88, iatOrdinal = base + 0xF90;
    ScriptDisasm dis;
    FunctionNamer namer;
    const auto imported = [&](uint64_t va) -> std::string {
        if (va == iatRead) return "KERNEL32.ReadFile";
        if (va == iatTick) return "KERNEL32.GetTickCount";
        if (va == iatOrdinal) return "KERNEL32.#12";
        return {};
    };
    const auto nameBody = [&](std::vector<Instruction> body) {
        dis.bodies.clear();
        dis.bodies[at] = std::move(body);
        return namer.name(bin, dis, {{at, 16, false, "sub_100B00"}},
                          0, false, false, imported, {}).front();
    };

    // Argument setup plus an IAT jump is an optimized API wrapper. Bytes after
    // the terminal transfer do not donate unrelated imported operations.
    auto guessed = nameBody({op(at, "mov", "rcx, rdx"), jumpMem(at + 1, iatRead),
                             callMem(at + 2, iatTick), ret(at + 3)});
    CHECK_EQ(guessed.name, "read_file");
    CHECK(guessed.reason.find("bounded body sample") == std::string::npos);
    guessed = nameBody({op(at, "mov", "rcx, rdx"), jumpMem(at + 1, iatTick)});
    CHECK_EQ(guessed.name, "get_tick_count");
    CHECK(guessed.reason.find("wrapper around GetTickCount") != std::string::npos);
    CHECK(!nameBody({op(at, "mov", "rcx, rdx"), jumpMem(at + 1, iatOrdinal)}).guessed);
    CHECK(!nameBody({op(at, "mov", "rcx, rdx"), op(at + 1, "jmp", "rax")}).guessed);
    CHECK_EQ(nameBody({ret(at), jumpMem(at + 1, iatRead)}).name, "nullsub");

    // Typed native tail transfers share the exact thunk path. Display spelling
    // and stale compatibility fields cannot override the decoder's destination.
    for (const char* mnemonic : {"b", "b.w", "j", "jal"}) {
        Instruction tail = op(at, mnemonic);
        tail.flow.kind = FlowKind::UnconditionalBranch;
        tail.flow.directTargetValid = true;
        tail.flow.directTarget = iatRead;
        tail.branchTarget = iatTick;
        CHECK_EQ(nameBody({tail}).name, "j_ReadFile");
    }

    // A conditional/switch transfer must not become a thunk merely because
    // the mnemonic or an incidental memory operand resembles JMP [import].
    for (const FlowKind kind : {FlowKind::ConditionalBranch, FlowKind::Switch}) {
        Instruction branch = jumpMem(at, iatRead);
        branch.flow.kind = kind;
        CHECK(!nameBody({branch, ret(at + 1)}).guessed);
    }
    Instruction delayed = jumpMem(at, iatRead);
    delayed.flow.kind = FlowKind::IndirectBranch;
    delayed.flow.delaySlots = 1;
    CHECK(!nameBody({delayed, op(at + 1, "nop")}).guessed);

    // Resolve prepared tails through a local thunk chain without overriding a
    // real name on an intermediate function or borrowing its body as a caller.
    const uint64_t first = at + 0x40, second = at + 0x80;
    dis.bodies.clear();
    dis.bodies[at] = {op(at, "mov", "rcx, rdx"), jumpTo(at + 1, first)};
    dis.bodies[first] = {jumpTo(first, second)};
    dis.bodies[second] = {jumpMem(second, iatRead)};
    const auto names = namer.name(bin, dis, {
        {at, 8, false, "sub_100B00"},
        {first, 8, false, "sub_100B40"},
        {second, 8, true, "AuthoritativeReadThunk"}},
        0, false, false, imported, {});
    CHECK_EQ(names[0].name, "read_file");
    CHECK_EQ(names[1].name, "j_ReadFile");
    CHECK_EQ(names[2].name, "AuthoritativeReadThunk");
    CHECK(!names[2].guessed);
}

int main(int argc, char** argv) {
    const uint64_t base = 0x100000;
    const uint64_t iatCreate = base + 0xE00;
    const uint64_t iatOrdinal = base + 0xE10;
    const uint64_t iatRead = base + 0xE20;
    const uint64_t iatSub = base + 0xE30;
    const uint64_t iatConnectivity = base + 0xE40;
    const uint64_t iatSend = base + 0xE50;
    const uint64_t iatCryptCreateHash = base + 0xE60;
    const uint64_t iatCryptHashData = base + 0xE70;
    const uint64_t iatCryptGetHashParam = base + 0xE80;
    const uint64_t iatMemcmp = base + 0xE90;
    const uint64_t iatStrtod = base + 0xEA0;
    const uint64_t iatIsspace = base + 0xEB0;
    const uint64_t stringVA = base + 0xF00;
    const uint64_t licenseKeyVA = base + 0xF20;

    const std::string path = "ds_function_namer_tmp.bin";
    {
        std::ofstream f(path, std::ios::binary);
        std::vector<char> bytes(0x1000, 0);
        f.write(bytes.data(), (std::streamsize)bytes.size());
    }
    BinaryFile bin;
    CHECK(bin.loadRaw(path, base));

    checkStreamingAndCancellation(bin, base);
    checkImportedTailNaming(bin, base);
    checkScalarLeafNames(bin, base);
    ScriptDisasm dis;
    auto importNameFor = [&](uint64_t va) -> std::string {
        if (va == iatCreate)  return "KERNEL32.CreateFileW";
        if (va == iatOrdinal) return "KERNEL32.#12";
        if (va == iatRead)    return "KERNEL32.ReadFile";
        if (va == iatSub)     return "odd.sub_100210";
        if (va == iatConnectivity) return "WININET.InternetGetConnectedState";
        if (va == iatSend)    return "WS2_32.send";
        if (va == iatCryptCreateHash) return "ADVAPI32.CryptCreateHash";
        if (va == iatCryptHashData) return "ADVAPI32.CryptHashData";
        if (va == iatCryptGetHashParam) return "ADVAPI32.CryptGetHashParam";
        if (va == iatMemcmp) return "MSVCRT.memcmp";
        if (va == iatStrtod) return "UCRT.strtod";
        if (va == iatIsspace) return "UCRT.isspace";
        return {};
    };
    auto stringRefFor = [&](uint64_t va) -> std::string {
        if (va == stringVA) return "OpenConfig";
        if (va == licenseKeyVA) return "license key";
        return {};
    };

    // Provenance keeps the decoded call site, target, literal, branch and return
    // distinct. The function entry is not a substitute for the actual evidence.
    {
        const uint64_t at = base + 0xB00;
        FunctionNamer n;
        dis.bodies[at] = {dataRef(at, licenseKeyVA), callMem(at + 1, iatMemcmp),
            op(at + 2, "test", "eax, eax"), jumpIf(at + 3, "jne", at + 5),
            ret(at + 4), ret(at + 5)};
        const std::vector<NamerInput> funcs = {{at, 8, false, "sub_100B00"}};
        auto result = n.name(bin, dis, funcs, 0, importNameFor, stringRefFor).front();
        CHECK_EQ(result.name, "licenseValidation");
        CHECK(result.evidence.confidence == NameConfidence::Medium);
        CHECK(!result.evidence.bodySampled);
        CHECK(result.evidence.sampledInstructionCount == 6);
        const auto observation = [&](NameEvidenceKind kind) -> const NameEvidenceObservation* {
            for (const auto& item : result.evidence.observations)
                if (item.kind == kind) return &item;
            return nullptr;
        };
        const auto* reference = observation(NameEvidenceKind::StringReference);
        CHECK(reference && reference->instructionVAValid && reference->instructionVA == at);
        CHECK(reference && reference->relatedVAValid && reference->relatedVA == licenseKeyVA);
        const auto* call = observation(NameEvidenceKind::ImportCall);
        CHECK(call && call->instructionVAValid && call->instructionVA == at + 1);
        CHECK(call && call->relatedVAValid && call->relatedVA == iatMemcmp);
        CHECK(call && call->text == "MSVCRT.memcmp");
        const auto* decision = observation(NameEvidenceKind::ResultCheck);
        CHECK(decision && decision->instructionVAValid && decision->instructionVA == at + 3);
        CHECK(decision && decision->relatedVAValid && decision->relatedVA == at + 1);

        auto scattered = funcs; scattered[0].ownershipIncomplete = true;
        result = n.name(bin, dis, scattered, 0, importNameFor, stringRefFor).front();
        CHECK_EQ(result.name, "compare_buffer");
        CHECK(result.evidence.bodySampled);
        CHECK(result.evidence.confidence == NameConfidence::Low);

        dis.bodies[at] = {callMem(at, iatRead), op(at + 1, "mov", "ecx, eax"),
                         callMem(at + 2, iatRead), ret(at + 3)};
        result = n.name(bin, dis, funcs, 0, importNameFor, stringRefFor).front();
        const auto* returned = observation(NameEvidenceKind::ResultReturn);
        CHECK(returned && returned->instructionVA == at + 3 && returned->instructionVAValid);
        CHECK(returned && returned->relatedVA == at + 2 && returned->relatedVAValid);

        dis.bodies[at] = {ret(at), callMem(at + 1, iatRead), dataRef(at + 2, licenseKeyVA)};
        result = n.name(bin, dis, funcs, 0, importNameFor, stringRefFor).front();
        CHECK(result.evidence.sampledInstructionCount == 1);
        CHECK(!observation(NameEvidenceKind::ImportCall));
        CHECK(!observation(NameEvidenceKind::StringReference));

        dis.bodies[at] = {dataRef(at, licenseKeyVA), ret(at + 1)};
        result = n.name(bin, dis, funcs, 0, importNameFor, stringRefFor).front();
        CHECK(!result.guessed);
        CHECK(result.evidence.confidence == NameConfidence::None);
        CHECK(observation(NameEvidenceKind::StringReference));
        auto named = funcs; named[0].name = "AnalystName";
        result = n.name(bin, dis, named, 0, importNameFor, stringRefFor).front();
        CHECK_EQ(result.name, "AnalystName");
        CHECK(result.evidence.observations.empty());
        CHECK(result.evidence.sampledInstructionCount == 0);
    }

    // VA zero is navigable, including a producing call at zero. A long body
    // clips its displayed evidence independently from analyzed body coverage.
    {
        BinaryFile zeroBin;
        CHECK(zeroBin.loadRaw(path, 0));
        ScriptDisasm zeroDis;
        zeroDis.bodies[0] = {callMem(0, 0xE20), ret(1)};
        FunctionNamer n;
        const auto importAtZero = [](uint64_t va) -> std::string {
            return va == 0xE20 ? "KERNEL32.ReadFile" : "";
        };
        auto result = n.name(zeroBin, zeroDis, {{0, 2, false, "sub_0"}},
                             0, false, false, importAtZero, {}).front();
        CHECK(result.evidence.observations.size() == 2);
        CHECK(result.evidence.observations[0].instructionVA == 0);
        CHECK(result.evidence.observations[0].instructionVAValid);
        CHECK(result.evidence.observations[1].relatedVA == 0);
        CHECK(result.evidence.observations[1].relatedVAValid);
        zeroDis.bodies[0].clear();
        for (uint64_t va = 0; va < 40; ++va) zeroDis.bodies[0].push_back(callMem(va, 0xE20));
        zeroDis.bodies[0].push_back(ret(40));
        result = n.name(zeroBin, zeroDis, {{0, 41, false, "sub_0"}},
                        0, false, false, importAtZero, {}).front();
        CHECK(result.evidence.observations.size() == 32);
        CHECK(result.evidence.evidenceTruncated);
        CHECK(!result.evidence.bodySampled);
        CHECK(result.evidence.sampledInstructionCount == 41);
    }

    // Only instructions reachable from this function's entry may donate names.
    // Decoders can materialize dead bytes and the next function in a window;
    // ScriptDisasm intentionally ignores the byte limit to test our own bounds.
    {
        const uint64_t at = base + 0xA00;
        FunctionNamer n;
        const auto nameBody = [&](std::vector<Instruction> body, uint32_t size = 32) {
            dis.bodies[at] = std::move(body);
            return n.name(bin, dis, {{at, size, false, "sub_100A00"}},
                          0, importNameFor, stringRefFor).front();
        };
        CHECK_EQ(nameBody({ret(at), callMem(at + 1, iatRead), ret(at + 2)}).name, "nullsub");
        CHECK(!nameBody({op(at, "mov", "ecx, edx"), jumpTo(at + 1, at + 4),
                        callMem(at + 2, iatRead), ret(at + 3),
                        op(at + 4, "mov", "eax, ecx"), ret(at + 5)}).guessed);

        // MIPS-style delay slots execute on the transfer path. A referenced
        // identifier in the slot remains evidence; dead fallthrough calls do not.
        Instruction delayed = op(at, "b");
        delayed.flow.kind = FlowKind::UnconditionalBranch;
        delayed.flow.directTargetValid = true; delayed.flow.directTarget = at + 4;
        delayed.flow.delaySlots = 1;
        CHECK_EQ(nameBody({delayed, dataRef(at + 1, stringVA), callMem(at + 2, iatRead),
                           ret(at + 3), ret(at + 4)}).name, "OpenConfig");

        // The call's result cannot cross a merge with an alternate predecessor
        // that never executed the call, even when the instructions are adjacent.
        auto merged = nameBody({jumpIf(at, "jnz", at + 3), callMem(at + 1, iatConnectivity),
                                op(at + 2, "nop"), ret(at + 3)});
        CHECK_EQ(merged.name, "internet_get_connected_state");

        // Testing AL loses high return bits and is not a zero test of the
        // documented int/BOOL result. The generic operation remains useful.
        auto lowByte = nameBody({dataRef(at, licenseKeyVA), callMem(at + 1, iatMemcmp),
                                 op(at + 2, "test", "al, al"), jumpIf(at + 3, "jne", at + 5),
                                 ret(at + 4), ret(at + 5)});
        CHECK_EQ(lowByte.name, "compare_buffer");
        CHECK(nameBody({callMem(at, iatConnectivity), op(at + 1, "test", "al, al"),
                        jumpIf(at + 2, "jne", at + 4), ret(at + 3), ret(at + 4)}).name != "WifiCheck");
        CHECK(nameBody({callMem(at, iatConnectivity), op(at + 1, "pop", "r0"),
                        ret(at + 2)}).name != "WifiCheck");

        // Accumulator writes are authoritative regardless of operand position
        // or mnemonic spelling; xchg/xadd update their second register too.
        CHECK(nameBody({op(at, "xor", "eax, eax"), op(at + 1, "xchg", "ecx, eax"),
                        ret(at + 2)}).name != "ret_zero");
        CHECK(nameBody({op(at, "xor", "eax, eax"), op(at + 1, "xadd", "ecx, eax"),
                        ret(at + 2)}).name != "ret_zero");
        Instruction typedClobber = op(at + 1, "opaque_op", "ecx");
        TypedOperand written;
        written.kind = OperandKind::Register; written.registerName = "eax";
        written.access = OperandAccess::Write;
        typedClobber.typedOperands.push_back(written);
        CHECK(nameBody({op(at, "xor", "eax, eax"), typedClobber, ret(at + 2)}).name != "ret_zero");

        // Missing control-flow successors and decode gaps make the bounded
        // sample incomplete; absence of network work is then not established.
        CHECK(!nameBody({callMem(at, iatConnectivity), op(at + 1, "test", "eax, eax"),
                         jumpIf(at + 2, "jne", at + 100), ret(at + 3)}, 0).guessed);
        CHECK(!nameBody({callMem(at, iatConnectivity), ret(at + 2)}, 0).guessed);
        Instruction partialSwitch = op(at + 3, "switch");
        partialSwitch.flow.kind = FlowKind::Switch;
        partialSwitch.switchInfo.defaultTargetValid = true;
        partialSwitch.switchInfo.defaultTarget = at + 4;
        partialSwitch.switchInfo.cases.push_back({0, 0, false});
        CHECK(!nameBody({callMem(at, iatConnectivity), op(at + 1, "test", "eax, eax"),
                         jumpIf(at + 2, "jne", at + 3), partialSwitch, ret(at + 4)}).guessed);
        auto sampledRead = nameBody({callMem(at, iatRead)}, 0);
        CHECK_EQ(sampledRead.name, "read_file");
        CHECK(sampledRead.reason.find("bounded body sample") != std::string::npos);

        // A long-instruction window can hit its byte cap with fewer than 512
        // instructions. It must still be partial, even for unknown body sizes.
        Instruction longCall = callMem(at, iatConnectivity); longCall.length = 16;
        std::vector<Instruction> longBody{longCall};
        for (size_t offset = 16; offset < 2048; offset += 16) {
            Instruction padding = op(at + offset, "nop"); padding.length = 16;
            longBody.push_back(std::move(padding));
        }
        CHECK(!nameBody(std::move(longBody), 0).guessed);

        // Modern FlowInfo targets win over stale legacy targets, both for
        // imported calls and local thunk chains.
        Instruction direct = op(at, "call");
        direct.isCall = true; direct.isBranch = true;
        direct.flow.kind = FlowKind::DirectCall;
        direct.flow.directTargetValid = true; direct.flow.directTarget = iatRead;
        direct.branchTarget = iatConnectivity;
        CHECK_EQ(nameBody({direct, ret(at + 1)}).name, "read_file");
        Instruction jump = jumpTo(at, iatConnectivity);
        jump.flow.kind = FlowKind::UnconditionalBranch;
        jump.flow.directTargetValid = true; jump.flow.directTarget = iatRead;
        CHECK_EQ(nameBody({jump}).name, "j_ReadFile");

        const uint64_t neighbor = at + 1;
        dis.bodies[at] = {op(at, "mov", "eax, ecx"), callMem(neighbor, iatRead), ret(at + 2)};
        dis.bodies[neighbor] = {callMem(neighbor, iatRead), ret(at + 2)};
        auto bounded = n.name(bin, dis,
            {{neighbor, 2, false, "sub_100A01"}, {at, 0, false, "sub_100A00"}},
            0, importNameFor, stringRefFor);
        CHECK_EQ(bounded[0].name, "read_file");
        CHECK_EQ(bounded[1].name, "sub_100A00"); CHECK(!bounded[1].guessed);
    }

    // An authoritative export is protected even when its real name happens to
    // have FunctionAnalyzer's anonymous sub_<hex> shape.
    {
        const uint64_t a = base + 0x10, b = base + 0x20;
        dis.bodies[a] = { ret(a) };
        dis.bodies[b] = { ret(b) };
        std::vector<NamerInput> f = {
            { a, 8, true,  "sub_ABCD" },
            { b, 8, false, "sub_100020" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(!r[0].guessed); CHECK_EQ(r[0].name, "sub_ABCD");
        CHECK(r[1].guessed);  CHECK_EQ(r[1].name, "nullsub");
    }

    // Allocation is case-insensitive, accounts for real names, and reports a
    // suffix in the reason rather than silently changing the evidence name.
    {
        const uint64_t real = base + 0x100, a = base + 0x110, b = base + 0x120;
        dis.bodies[real] = { ret(real) };
        dis.bodies[a] = { callMem(a, iatRead), ret(a + 1) };
        dis.bodies[b] = { callMem(b, iatRead), ret(b + 1) };
        std::vector<NamerInput> f = {
            { real, 8, true,  "Read_File" },
            { a,    8, false, "sub_100110" },
            { b,    8, false, "sub_100120" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK_EQ(r[1].name, "read_file_1");
        CHECK_EQ(r[2].name, "read_file_2");
        CHECK(r[1].reason.find("shown as \"read_file_1\"") != std::string::npos);
    }

    // Future unresolved sub_ names are reserved too; the allocator must not
    // create a duplicate before discovering that the future function stays put.
    {
        const uint64_t a = base + 0x200, b = base + 0x210;
        dis.bodies[a] = { callMem(a, iatSub), ret(a + 1) };
        dis.bodies[b] = {};
        std::vector<NamerInput> f = {
            { a, 8, false, "sub_100200" },
            { b, 8, false, "sub_100210" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK_EQ(r[0].name, "sub_100210_1");
        CHECK_EQ(r[1].name, "sub_100210"); CHECK(!r[1].guessed);
    }

    // Chained local thunks inherit the final IAT target; ordinal thunks remain
    // anonymous instead of producing invalid j_#12 identifiers.
    {
        const uint64_t outer = base + 0x300, inner = base + 0x310, ordinal = base + 0x320;
        dis.bodies[outer] = { jumpTo(outer, inner) };
        dis.bodies[inner] = { jumpMem(inner, iatCreate) };
        dis.bodies[ordinal] = { jumpMem(ordinal, iatOrdinal) };
        std::vector<NamerInput> f = {
            { outer,   8, false, "sub_100300" },
            { inner,   8, false, "sub_100310" },
            { ordinal, 8, false, "sub_100320" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK_EQ(r[0].name, "j_CreateFileW");
        CHECK_EQ(r[1].name, "j_CreateFileW_1");
        CHECK(!r[2].guessed); CHECK_EQ(r[2].name, "sub_100320");
    }

    // x86 immediate string pointers now feed identifier evidence (previously
    // only bracketed/RIP-relative references were considered).
    {
        const uint64_t a = base + 0x400;
        char imm[40]; std::snprintf(imm, sizeof(imm), "eax, 0x%llX", (unsigned long long)stringVA);
        dis.bodies[a] = { op(a, "mov", imm), ret(a + 1) };
        std::vector<NamerInput> f = { { a, 8, false, "sub_100400" } };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed); CHECK_EQ(r[0].name, "OpenConfig");
    }

    // Cycles, self-loops, and chains ending outside the known functions cannot
    // inherit an unrelated resolved import.
    {
        const uint64_t a = base + 0x900, b = base + 0x910, lead = base + 0x920;
        const uint64_t self = base + 0x930, unknown = base + 0x940, good = base + 0x950;
        dis.bodies[a] = {jumpTo(a, b)};
        dis.bodies[b] = {jumpTo(b, a)};
        dis.bodies[lead] = {jumpTo(lead, a)};
        dis.bodies[self] = {jumpTo(self, self)};
        dis.bodies[unknown] = {jumpTo(unknown, base + 0xDDD)};
        dis.bodies[good] = {jumpMem(good, iatCreate)};
        std::vector<NamerInput> f;
        for (uint64_t address : {a, b, lead, self, unknown, good}) {
            char name[40];
            std::snprintf(name, sizeof(name), "sub_%llX", static_cast<unsigned long long>(address));
            f.push_back({address, 1, false, name});
        }
        FunctionNamer n;
        const auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        for (size_t i = 0; i + 1 < r.size(); ++i) {
            CHECK(!r[i].guessed);
            CHECK_EQ(r[i].name, f[i].name);
        }
        CHECK_EQ(r.back().name, "j_CreateFileW");
    }

    // A thin wrapper that returns the predicate's BOOL directly also qualifies.
    {
        const uint64_t direct = base + 0x5F0;
        dis.bodies[direct] = {
            callMem(direct, iatConnectivity),
            ret(direct + 1),
        };
        std::vector<NamerInput> f = {
            { direct, 8, false, "sub_1005F0" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed); CHECK_EQ(r[0].name, "WifiCheck");
        CHECK(r[0].reason.find("returns InternetGetConnectedState") != std::string::npos);
    }

    // A strong connectivity predicate must have immediate result-flow evidence:
    // here its EAX result directly feeds TEST/JNZ. The same shape is vetoed when
    // the function also performs transport work, which is a network routine rather
    // than a bounded online-state wrapper.
    {
        const uint64_t checked = base + 0x600, transports = base + 0x620;
        dis.bodies[checked] = {
            callMem(checked, iatConnectivity),
            op(checked + 1, "test", "eax, eax"),
            jumpIf(checked + 2, "jnz", checked + 4),
            ret(checked + 3),
            ret(checked + 4),
        };
        dis.bodies[transports] = {
            callMem(transports, iatConnectivity),
            op(transports + 1, "cmp", "eax, 0"),
            jumpIf(transports + 2, "je", transports + 5),
            callMem(transports + 3, iatSend),
            ret(transports + 4),
            ret(transports + 5),
        };
        std::vector<NamerInput> f = {
            { checked,    8, false, "sub_100600" },
            { transports, 8, false, "sub_100620" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed); CHECK_EQ(r[0].name, "WifiCheck");
        CHECK(r[0].reason.find("InternetGetConnectedState") != std::string::npos);
        CHECK(r[0].reason.find("connectivity result") != std::string::npos);
        CHECK(r[1].name != "WifiCheck");
        CHECK_EQ(r[1].name, "net_send");
    }

    // TEST establishes several flags, but only a zero/equality Jcc is evidence
    // that the connectivity BOOL controls a decision. JO observes OF (which TEST
    // clears), so this shape must remain an ordinary API wrapper rather than a
    // high-confidence online-state predicate.
    {
        const uint64_t overflowBranch = base + 0x650;
        dis.bodies[overflowBranch] = {
            callMem(overflowBranch, iatConnectivity),
            op(overflowBranch + 1, "test", "eax, eax"),
            jumpIf(overflowBranch + 2, "jo", overflowBranch + 5),
            op(overflowBranch + 3, "xor", "eax, eax"),
            ret(overflowBranch + 4),
            ret(overflowBranch + 5),
        };
        std::vector<NamerInput> f = {
            { overflowBranch, 8, false, "sub_100650" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed);
        CHECK(r[0].name != "WifiCheck");
        CHECK_EQ(r[0].name, "internet_get_connected_state");
    }

    // MSVC commonly normalizes a tested Win32 BOOL with SETNE AL followed by
    // MOVZX EAX, AL before returning. The full-width MOVZX makes this a valid
    // predicate result; SETNE alone updates only AL and must not promote the
    // partially stale EAX value to WifiCheck evidence.
    {
        const uint64_t normalized = base + 0x660;
        const uint64_t partial = base + 0x670;
        dis.bodies[normalized] = {
            callMem(normalized, iatConnectivity),
            op(normalized + 1, "test", "eax, eax"),
            op(normalized + 2, "setne", "al"),
            op(normalized + 3, "movzx", "eax, al"),
            ret(normalized + 4),
        };
        dis.bodies[partial] = {
            callMem(partial, iatConnectivity),
            op(partial + 1, "test", "eax, eax"),
            op(partial + 2, "setne", "al"),
            ret(partial + 3),
        };

        std::vector<NamerInput> positive = {
            { normalized, 8, false, "sub_100660" },
        };
        FunctionNamer positiveNamer;
        auto normalizedResult = positiveNamer.name(
            bin, dis, positive, 0, importNameFor, stringRefFor);
        CHECK(normalizedResult[0].guessed);
        CHECK_EQ(normalizedResult[0].name, "WifiCheck");
        CHECK(normalizedResult[0].reason.find("returns InternetGetConnectedState") !=
              std::string::npos);

        std::vector<NamerInput> negative = {
            { partial, 8, false, "sub_100670" },
        };
        FunctionNamer negativeNamer;
        auto partialResult = negativeNamer.name(
            bin, dis, negative, 0, importNameFor, stringRefFor);
        CHECK(partialResult[0].guessed);
        CHECK(partialResult[0].name != "WifiCheck");
        CHECK_EQ(partialResult[0].name, "internet_get_connected_state");
    }

    // ARM/AArch64 CB(N)Z combines the accumulator zero test and branch in one
    // instruction. W0 is the ABI return register, so a strong connectivity call
    // followed by CBNZ w0 is the same predicate evidence as x86 TEST/JNZ.
    {
        const uint64_t armChecked = base + 0x680;
        Instruction cbnz = jumpIf(armChecked + 1, "cbnz", armChecked + 3);
        cbnz.operands = "w0, loc_online";
        cbnz.flow.kind = FlowKind::ConditionalBranch;
        dis.bodies[armChecked] = {
            callMem(armChecked, iatConnectivity),
            cbnz,
            ret(armChecked + 2),
            ret(armChecked + 3),
        };
        std::vector<NamerInput> f = {
            { armChecked, 8, false, "sub_100680" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed);
        CHECK_EQ(r[0].name, "WifiCheck");
        CHECK(r[0].reason.find("InternetGetConnectedState") != std::string::npos);
    }

    // Numeric-validator recognition is grounded in one parser call's end-pointer
    // flow rather than the imported names alone. These two bodies mirror the
    // tester sample's optimized and Debug MSVC shapes. In particular, the
    // optimized form retains the isspace decision across a flag-neutral MOV,
    // while the Debug form materializes bool through paired stack 1/0 stores.
    {
        const uint64_t release = base + 0xB00;
        dis.bodies[release] = {
            op(release,      "mov",   "rbx, rcx"),
            op(release + 1,  "lea",   "rdx, [rsp+20h]"),
            op(release + 2,  "mov",   "rcx, rbx"),
            callMem(release + 3, iatStrtod),
            op(release + 4,  "mov",   "rax, qword ptr [rsp+20h]"),
            op(release + 5,  "movsd", "qword ptr [rdi], xmm0"),
            op(release + 6,  "cmp",   "rax, rbx"),
            jumpIf(release + 7, "jne", release + 10),
            op(release + 8,  "xor",   "al, al"),
            jumpTo(release + 9, release + 26),
            op(release + 10, "movzx", "ecx, byte ptr [rax]"),
            op(release + 11, "test",  "cl, cl"),
            jumpIf(release + 12, "je", release + 24),
            op(release + 13, "nop"),
            op(release + 14, "movzx", "ecx, cl"),
            callMem(release + 15, iatIsspace),
            op(release + 16, "test",  "eax, eax"),
            op(release + 17, "mov",   "rax, qword ptr [rsp+20h]"),
            jumpIf(release + 18, "je", release + 24),
            op(release + 19, "inc",   "rax"),
            op(release + 20, "mov",   "qword ptr [rsp+20h], rax"),
            op(release + 21, "movzx", "ecx, byte ptr [rax]"),
            op(release + 22, "test",  "cl, cl"),
            jumpIf(release + 23, "jne", release + 14),
            op(release + 24, "cmp",   "byte ptr [rax], 0"),
            op(release + 25, "sete",  "al"),
            ret(release + 26),
        };
        FunctionNamer namer;
        const auto names = namer.name(bin, dis,
            {{release, 0x40, false, "sub_100B00"}}, 0,
            importNameFor, stringRefFor);
        CHECK(names.size() == 1);
        CHECK(names[0].guessed);
        CHECK_EQ(names[0].name, "is_number");
        CHECK(names[0].reason.find("strtod") != std::string::npos);
        CHECK(names[0].reason.find("isspace") != std::string::npos);

        // Backward Win64 argument recovery stops at the nearest write. An
        // earlier plausible LEA/MOV must not survive a later RDX/RCX clobber.
        const auto validBody = dis.bodies[release];
        auto clobbered = validBody;
        clobbered[0] = op(release, "mov", "rcx, rbx");
        clobbered[2] = op(release + 2, "xor", "edx, edx");
        dis.bodies[release] = clobbered;
        FunctionNamer rdxClobberNamer;
        auto rejected = rdxClobberNamer.name(bin, dis,
            {{release, 0x40, false, "sub_100B00"}}, 0,
            importNameFor, stringRefFor);
        CHECK(rejected.size() == 1);
        CHECK(rejected[0].name != "is_number");

        clobbered = validBody;
        clobbered[0] = op(release, "mov", "rcx, rbx");
        clobbered[2] = op(release + 2, "xor", "ecx, ecx");
        dis.bodies[release] = clobbered;
        FunctionNamer rcxClobberNamer;
        rejected = rcxClobberNamer.name(bin, dis,
            {{release, 0x40, false, "sub_100B00"}}, 0,
            importNameFor, stringRefFor);
        CHECK(rejected.size() == 1);
        CHECK(rejected[0].name != "is_number");

        // The classifier must consume the byte loaded through this parser's
        // end pointer, and its false arm must join the same final NUL block as
        // the loop's initial empty-tail check.
        clobbered = validBody;
        clobbered[14] = op(release + 14, "mov", "ecx, edx");
        dis.bodies[release] = clobbered;
        FunctionNamer unrelatedClassifierNamer;
        rejected = unrelatedClassifierNamer.name(bin, dis,
            {{release, 0x40, false, "sub_100B00"}}, 0,
            importNameFor, stringRefFor);
        CHECK(rejected.size() == 1);
        CHECK(rejected[0].name != "is_number");

        clobbered = validBody;
        clobbered[18] = jumpIf(release + 18, "je", release + 25);
        dis.bodies[release] = clobbered;
        FunctionNamer splitTerminatorNamer;
        rejected = splitTerminatorNamer.name(bin, dis,
            {{release, 0x40, false, "sub_100B00"}}, 0,
            importNameFor, stringRefFor);
        CHECK(rejected.size() == 1);
        CHECK(rejected[0].name != "is_number");
        dis.bodies[release] = validBody;
    }
    {
        const uint64_t debug = base + 0xB40;
        dis.bodies[debug] = {
            op(debug,      "mov",   "qword ptr [rbp+8], rcx"),
            op(debug + 1,  "mov",   "qword ptr [rbp+28h], 0"),
            op(debug + 2,  "lea",   "rdx, [rbp+28h]"),
            op(debug + 3,  "mov",   "rcx, qword ptr [rbp+8]"),
            callMem(debug + 4, iatStrtod),
            op(debug + 5,  "mov",   "rax, qword ptr [rbp+8]"),
            op(debug + 6,  "cmp",   "qword ptr [rbp+28h], rax"),
            jumpIf(debug + 7, "jne", debug + 10),
            op(debug + 8,  "xor",   "al, al"),
            jumpTo(debug + 9, debug + 32),
            op(debug + 10, "mov",   "rax, qword ptr [rbp+28h]"),
            op(debug + 11, "movsx", "eax, byte ptr [rax]"),
            op(debug + 12, "test",  "eax, eax"),
            jumpIf(debug + 13, "je", debug + 24),
            op(debug + 14, "mov",   "rax, qword ptr [rbp+28h]"),
            op(debug + 15, "movzx", "eax, byte ptr [rax]"),
            op(debug + 16, "mov",   "ecx, eax"),
            callMem(debug + 17, iatIsspace),
            op(debug + 18, "test",  "eax, eax"),
            jumpIf(debug + 19, "je", debug + 24),
            op(debug + 20, "mov",   "rax, qword ptr [rbp+28h]"),
            op(debug + 21, "inc",   "rax"),
            op(debug + 22, "mov",   "qword ptr [rbp+28h], rax"),
            jumpTo(debug + 23, debug + 10),
            op(debug + 24, "mov",   "rax, qword ptr [rbp+28h]"),
            op(debug + 25, "movsx", "eax, byte ptr [rax]"),
            op(debug + 26, "test",  "eax, eax"),
            jumpIf(debug + 27, "jne", debug + 30),
            op(debug + 28, "mov",   "dword ptr [rbp+0F4h], 1"),
            jumpTo(debug + 29, debug + 31),
            op(debug + 30, "mov",   "dword ptr [rbp+0F4h], 0"),
            op(debug + 31, "movzx", "eax, byte ptr [rbp+0F4h]"),
            ret(debug + 32),
        };
        FunctionNamer namer;
        const auto names = namer.name(bin, dis,
            {{debug, 0x40, false, "sub_100B40"}}, 0,
            importNameFor, stringRefFor);
        CHECK(names.size() == 1);
        CHECK(names[0].guessed);
        CHECK_EQ(names[0].name, "is_number");
    }
    {
        // Similar imports and end-pointer loop, but success never verifies that
        // the remaining byte is NUL. This is parsing work, not an is_number proof.
        const uint64_t incomplete = base + 0xB80;
        dis.bodies[incomplete] = {
            op(incomplete,      "mov",   "rbx, rcx"),
            op(incomplete + 1,  "lea",   "rdx, [rsp+20h]"),
            callMem(incomplete + 2, iatStrtod),
            op(incomplete + 3,  "mov",   "rax, qword ptr [rsp+20h]"),
            op(incomplete + 4,  "cmp",   "rax, rbx"),
            jumpIf(incomplete + 5, "jne", incomplete + 8),
            op(incomplete + 6,  "xor",   "al, al"),
            jumpTo(incomplete + 7, incomplete + 19),
            op(incomplete + 8,  "movzx", "ecx, byte ptr [rax]"),
            callMem(incomplete + 9, iatIsspace),
            op(incomplete + 10, "test",  "eax, eax"),
            jumpIf(incomplete + 11, "je", incomplete + 18),
            op(incomplete + 12, "mov",   "rax, qword ptr [rsp+20h]"),
            op(incomplete + 13, "inc",   "rax"),
            op(incomplete + 14, "mov",   "qword ptr [rsp+20h], rax"),
            op(incomplete + 15, "movzx", "ecx, byte ptr [rax]"),
            op(incomplete + 16, "test",  "cl, cl"),
            jumpIf(incomplete + 17, "jne", incomplete + 8),
            op(incomplete + 18, "mov",   "al, 1"),
            ret(incomplete + 19),
        };
        FunctionNamer namer;
        const auto names = namer.name(bin, dis,
            {{incomplete, 0x30, false, "sub_100B80"}}, 0,
            importNameFor, stringRefFor);
        CHECK(names.size() == 1);
        CHECK(names[0].name != "is_number");
    }

    // Contextual names require two independent kinds of evidence.  This
    // function references a strong subject phrase and performs a complete
    // CryptoAPI create/update/final hash pipeline, so the generic hash_data
    // fallback can be refined honestly to licenseHashing.
    {
        const uint64_t hashing = base + 0x700;
        dis.bodies[hashing] = {
            dataRef(hashing, licenseKeyVA),
            callMem(hashing + 1, iatCryptCreateHash),
            callMem(hashing + 2, iatCryptHashData),
            callMem(hashing + 3, iatCryptGetHashParam),
            ret(hashing + 4),
        };
        std::vector<NamerInput> f = {
            { hashing, 16, false, "sub_100700" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed);
        CHECK_EQ(r[0].name, "licenseHashing");
        CHECK(r[0].reason.find("license key") != std::string::npos);
        CHECK(r[0].reason.find("CryptHashData") != std::string::npos);
    }

    // The same hash pipeline becomes validation only when a comparison result
    // demonstrably controls an equality decision.  TEST/JNZ is the canonical
    // x86 shape for consuming memcmp's zero/non-zero result.
    {
        const uint64_t validation = base + 0x740;
        dis.bodies[validation] = {
            dataRef(validation, licenseKeyVA),
            callMem(validation + 1, iatCryptCreateHash),
            callMem(validation + 2, iatCryptHashData),
            callMem(validation + 3, iatCryptGetHashParam),
            callMem(validation + 4, iatMemcmp),
            op(validation + 5, "test", "eax, eax"),
            jumpIf(validation + 6, "jnz", validation + 8),
            ret(validation + 7),
            ret(validation + 8),
        };
        std::vector<NamerInput> f = {
            { validation, 24, false, "sub_100740" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].guessed);
        CHECK_EQ(r[0].name, "licenseValidation");
        CHECK(r[0].reason.find("license key") != std::string::npos);
        CHECK(r[0].reason.find("memcmp") != std::string::npos);
    }

    // Result-use refinement follows each supported native ABI's return register.
    // These scripted bodies share the same imported workflow but consume the
    // comparator on AArch64, MIPS, PowerPC, and RISC-V respectively.
    {
        const uint64_t a64 = base + 0x800, mips = base + 0x820;
        const uint64_t ppc = base + 0x840, riscv = base + 0x860;
        auto prefix = [&](uint64_t at) {
            return std::vector<Instruction>{
                dataRef(at, licenseKeyVA),
                callMem(at + 1, iatCryptCreateHash),
                callMem(at + 2, iatCryptHashData),
                callMem(at + 3, iatCryptGetHashParam),
                callMem(at + 4, iatMemcmp),
            };
        };

        dis.bodies[a64] = prefix(a64);
        dis.bodies[a64].push_back(op(a64 + 5, "cmp", "w0, #0"));
        dis.bodies[a64].push_back(op(a64 + 6, "cset", "w0, eq"));
        dis.bodies[a64].push_back(ret(a64 + 7));

        dis.bodies[mips] = prefix(mips);
        dis.bodies[mips].push_back(op(mips + 5, "bne", "v0, $zero, loc_bad"));
        dis.bodies[mips].back().isBranch = true;
        dis.bodies[mips].back().branchTarget = mips + 7;
        dis.bodies[mips].push_back(ret(mips + 6));
        dis.bodies[mips].push_back(ret(mips + 7));

        dis.bodies[ppc] = prefix(ppc);
        dis.bodies[ppc].push_back(op(ppc + 5, "cmpwi", "r3, 0"));
        dis.bodies[ppc].push_back(jumpIf(ppc + 6, "bne", ppc + 8));
        dis.bodies[ppc].push_back(ret(ppc + 7));
        dis.bodies[ppc].push_back(ret(ppc + 8));

        dis.bodies[riscv] = prefix(riscv);
        dis.bodies[riscv].push_back(op(riscv + 5, "bne", "a0, zero, loc_bad"));
        dis.bodies[riscv].back().isBranch = true;
        dis.bodies[riscv].back().branchTarget = riscv + 7;
        dis.bodies[riscv].push_back(ret(riscv + 6));
        dis.bodies[riscv].push_back(ret(riscv + 7));

        std::vector<NamerInput> f = {
            { a64,   24, false, "sub_100800" },
            { mips,  24, false, "sub_100820" },
            { ppc,   24, false, "sub_100840" },
            { riscv, 24, false, "sub_100860" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        for (const auto& named : r) {
            CHECK(named.guessed);
            CHECK(named.name.rfind("licenseValidation", 0) == 0);
        }
    }

    // Evidence is function-local.  A neighboring routine that merely refers
    // to the licensing phrase must not donate that subject to a generic hash
    // worker in the same naming batch.
    {
        const uint64_t subjectOnly = base + 0x780;
        const uint64_t hashOnly = base + 0x7A0;
        dis.bodies[subjectOnly] = {
            dataRef(subjectOnly, licenseKeyVA),
            ret(subjectOnly + 1),
        };
        dis.bodies[hashOnly] = {
            callMem(hashOnly, iatCryptCreateHash),
            callMem(hashOnly + 1, iatCryptHashData),
            callMem(hashOnly + 2, iatCryptGetHashParam),
            ret(hashOnly + 3),
        };
        std::vector<NamerInput> f = {
            { subjectOnly, 8, false, "sub_100780" },
            { hashOnly,   16, false, "sub_1007A0" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(r[0].name != "licenseHashing");
        CHECK(r[0].name != "licenseValidation");
        CHECK(r[1].guessed);
        CHECK_EQ(r[1].name, "hash_data");
    }

    // ret_zero requires the accumulator still to be zero at RET.  Arbitrary
    // push/pop and a leading INT3 are not empty nullsub bodies.
    {
        const uint64_t changed = base + 0x500, stack = base + 0x510;
        const uint64_t zero = base + 0x520, trap = base + 0x530, framed = base + 0x540;
        dis.bodies[changed] = { op(changed, "xor", "eax, eax"),
                                op(changed + 1, "mov", "eax, 5"), ret(changed + 2) };
        dis.bodies[stack] = { op(stack, "push", "1"), op(stack + 1, "pop", "eax"), ret(stack + 2) };
        dis.bodies[zero] = { op(zero, "mov", "eax, 0x0"), ret(zero + 1) };
        dis.bodies[trap] = { op(trap, "int3"), ret(trap + 1) };
        dis.bodies[framed] = { op(framed, "push", "rbp"), op(framed + 1, "mov", "rbp, rsp"),
                               op(framed + 2, "pop", "rbp"), ret(framed + 3) };
        std::vector<NamerInput> f = {
            { changed, 8, false, "sub_100500" }, { stack, 8, false, "sub_100510" },
            { zero, 8, false, "sub_100520" }, { trap, 8, false, "sub_100530" },
            { framed, 8, false, "sub_100540" },
        };
        FunctionNamer n;
        auto r = n.name(bin, dis, f, 0, importNameFor, stringRefFor);
        CHECK(!r[0].guessed); CHECK(!r[1].guessed); CHECK(!r[3].guessed);
        CHECK_EQ(r[2].name, "ret_zero");
        CHECK_EQ(r[4].name, "nullsub");
    }

    // The actual collector preserves exact string-reference and memory-write
    // locations, while untyped arithmetic and separate branches stay unknown.
    {
        const uint64_t worker = base + 0x900, phrase = base + 0xf80;
        auto mutation = op(worker, "add", "dword ptr [rbx+0x17c], 1");
        TypedOperand memory; memory.kind = OperandKind::Memory;
        memory.access = OperandAccess::ReadWrite; memory.widthBits = 32;
        memory.baseRegister = "rbx"; memory.displacement = 0x17c; memory.displacementValid = true;
        TypedOperand one; one.kind = OperandKind::Immediate;
        one.access = OperandAccess::Read; one.widthBits = 32; one.immediate = 1;
        mutation.typedOperands = {memory, one};
        const auto phraseAt = [&](uint64_t va) { return va == phrase ? std::string("points added!") : std::string(); };
        dis.bodies[worker] = {mutation, dataRef(worker + 1, phrase), ret(worker + 2)};
        const std::vector<NamerInput> funcs = {{worker, 8, false, "sub_100900"}};
        FunctionNamer namer;
        auto names = namer.name(bin, dis, funcs, 0, {}, phraseAt);
        CHECK_EQ(names[0].name, "add_points_candidate"); CHECK(names[0].guessed);
        auto userNamed = funcs; userNamed[0].name = "MyPointsWorker";
        names = namer.name(bin, dis, userNamed, 0, {}, phraseAt);
        CHECK_EQ(names[0].name, "MyPointsWorker"); CHECK(!names[0].guessed);
        dis.bodies[worker][0].typedOperands.clear();
        names = namer.name(bin, dis, funcs, 0, {}, phraseAt);
        CHECK(!names[0].guessed);
        dis.bodies[worker] = {mutation, jumpIf(worker + 1, "jz", worker + 4),
                             dataRef(worker + 2, phrase), ret(worker + 3), ret(worker + 4)};
        names = namer.name(bin, dis, funcs, 0, {}, phraseAt);
        CHECK(!names[0].guessed);
        mutation.typedOperands[0].baseRegister = "rsp";
        dis.bodies[worker] = {mutation, dataRef(worker + 1, phrase), ret(worker + 2)};
        names = namer.name(bin, dis, funcs, 0, {}, phraseAt);
        CHECK(!names[0].guessed);
    }

    // HTTP/JSON naming consumes the actual bounded collector, with source
    // observations retained. Unreachable imports and adjacent functions must
    // not donate a JSON operation to an HTTP worker.
    {
        const uint64_t worker = base + 0xc00;
        const uint64_t readSlot = base + 0xe00, parseSlot = base + 0xe08;
        const uint64_t sendSlot = base + 0xe10, printSlot = base + 0xe18;
        const auto protocolImport = [&](uint64_t address) -> std::string {
            if (address == readSlot) return "winhttp.dll!__imp__WinHttpReadData@16";
            if (address == parseSlot) return "cjson.dll!__imp__cJSON_Parse@4";
            if (address == sendSlot) return "WINHTTP.WinHttpSendRequest";
            if (address == printSlot) return "cJSON.cJSON_PrintUnformatted";
            return {};
        };
        dis.bodies[worker] = {callMem(worker, readSlot), callMem(worker + 1, parseSlot), ret(worker + 2)};
        std::vector<NamerInput> inputs = {{worker, 8, false, "sub_100C00"}};
        FunctionNamer namer;
        auto names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "parse_json_http_response_candidate");
        CHECK(names[0].evidence.confidence == NameConfidence::Low);
        CHECK(names[0].evidence.observations.size() >= 2);
        if (names[0].evidence.observations.size() >= 2) {
            CHECK(names[0].evidence.observations[0].instructionVAValid);
            CHECK(names[0].evidence.observations[0].instructionVA == worker);
            CHECK(names[0].evidence.observations[1].instructionVA == worker + 1);
        }
        inputs[0].ownershipIncomplete = true;
        names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "read_http_response");
        CHECK(names[0].evidence.bodySampled);
        inputs[0].ownershipIncomplete = false;
        inputs[0].name = "AnalystReplyParser";
        names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "AnalystReplyParser"); CHECK(!names[0].guessed);
        inputs[0].name = "sub_100C00";

        dis.bodies[worker] = {callMem(worker, readSlot), ret(worker + 1),
                             callMem(worker + 2, parseSlot), ret(worker + 3)};
        names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "read_http_response");

        dis.bodies[worker] = {callMem(worker, readSlot), callMem(worker + 1, parseSlot), ret(worker + 2)};
        dis.bodies[worker + 1] = {callMem(worker + 1, parseSlot), ret(worker + 2)};
        inputs.push_back({worker + 1, 4, false, "sub_100C01"});
        names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "read_http_response");
        CHECK(names[0].evidence.bodySampled);
        CHECK_EQ(names[1].name, "parse_json");
        inputs.resize(1);

        dis.bodies[worker] = {callMem(worker, printSlot), callMem(worker + 1, sendSlot), ret(worker + 2)};
        names = namer.name(bin, dis, inputs, 0, protocolImport, {});
        CHECK_EQ(names[0].name, "send_json_http_request_candidate");
        // This classifier is evidence-only: cancellation never publishes the
        // partly collected protocol name into a replacement analysis owner.
        names = namer.name(bin, dis, inputs, 0, protocolImport, {}, [] { return true; });
        CHECK(names.empty()); CHECK(namer.guessedCount() == 0);
    }

    // Source-location descriptors in non-executable data, paired slice-length
    // clamping on concatenated Rust strings, and binary-wide specificity ranking
    // (rare workspace site beats repeatedly inlined helper location).
    {
        std::vector<uint8_t> peBytes(0x3000, 0);
        auto put16 = [&](size_t off, uint16_t v) { std::memcpy(peBytes.data() + off, &v, 2); };
        auto put32 = [&](size_t off, uint32_t v) { std::memcpy(peBytes.data() + off, &v, 4); };
        auto put64 = [&](size_t off, uint64_t v) { std::memcpy(peBytes.data() + off, &v, 8); };
        put16(0, 0x5A4D);
        put32(0x3C, 0x80);
        put32(0x80, 0x00004550u);
        put16(0x84, 0x8664u);
        put16(0x86, 2);
        put16(0x94, 0xF0);
        put16(0x96, 0x22);
        put16(0x98, 0x20Bu);
        put32(0x98 + 16, 0x1000u);
        put64(0x98 + 24, 0x140000000ull);
        put32(0x98 + 32, 0x1000u);
        put32(0x98 + 36, 0x200u);
        put32(0x98 + 56, 0x3000u);
        put32(0x98 + 60, 0x400u);
        put32(0x98 + 108, 16u);
        std::memcpy(peBytes.data() + 0x188, ".text", 5);
        put32(0x188 + 8, 0x1000u); put32(0x188 + 12, 0x1000u);
        put32(0x188 + 16, 0x1000u); put32(0x188 + 20, 0x1000u);
        put32(0x188 + 36, 0x60000020u);
        std::memcpy(peBytes.data() + 0x188 + 40, ".rdata", 6);
        put32(0x188 + 40 + 8, 0x1000u); put32(0x188 + 40 + 12, 0x2000u);
        put32(0x188 + 40 + 16, 0x1000u); put32(0x188 + 40 + 20, 0x2000u);
        put32(0x188 + 40 + 36, 0x40000040u);

        const std::string commonPath = "crates/ui/gui/src/page.rs";
        const std::string specificPath = "crates/ui/gui/src/router.rs";
        const std::string concatBlob = "cheatgear::pages::unreal::target_pickercrates/ui/gui/src/page.rs";
        std::memcpy(peBytes.data() + 0x2000, commonPath.data(), commonPath.size());
        std::memcpy(peBytes.data() + 0x2040, specificPath.data(), specificPath.size());
        std::memcpy(peBytes.data() + 0x2080, concatBlob.data(), concatBlob.size());
        // Location 1 at 0x140002100 -> page.rs:48:9
        put64(0x2100, 0x140002000ull); put64(0x2108, commonPath.size());
        put32(0x2110, 48u); put32(0x2114, 9u);
        // Location 2 at 0x140002120 -> router.rs:157:13
        put64(0x2120, 0x140002040ull); put64(0x2128, specificPath.size());
        put32(0x2130, 157u); put32(0x2134, 13u);

        BinaryFile rustPe;
        CHECK(rustPe.loadFromMemory(peBytes, 0x140000000ull, "rust_loc_fixture.exe"));
        ScriptDisasm rdis;
        const uint64_t fnA = 0x140001020ull, fnB = 0x140001060ull, fnC = 0x1400010A0ull, fnD = 0x1400010E0ull;
        rdis.bodies[fnA] = {dataRef(fnA, 0x140002100ull), ret(fnA + 1)};
        rdis.bodies[fnB] = {dataRef(fnB, 0x140002100ull), ret(fnB + 1)};
        // fnC references both the common inlined page.rs:48 location AND router.rs:157.
        rdis.bodies[fnC] = {dataRef(fnC, 0x140002100ull), dataRef(fnC + 1, 0x140002120ull), ret(fnC + 2)};
        // fnD loads concatenated &str at 0x140002080 paired with immediate slice len 39.
        Instruction movLen = op(fnD + 1, "mov", "edx, 39");
        TypedOperand dstReg{}; dstReg.kind = OperandKind::Register; dstReg.registerName = "edx"; dstReg.access = OperandAccess::Write; dstReg.widthBits = 32;
        TypedOperand srcImm{}; srcImm.kind = OperandKind::Immediate; srcImm.immediate = 39; srcImm.access = OperandAccess::Read; srcImm.widthBits = 32;
        movLen.typedOperands = {dstReg, srcImm};
        rdis.bodies[fnD] = {dataRef(fnD, 0x140002080ull), movLen, ret(fnD + 2)};

        std::vector<NamerInput> rfuncs = {
            {fnA, 16, false, "sub_140001020"},
            {fnB, 16, false, "sub_140001060"},
            {fnC, 16, false, "sub_1400010A0"},
            {fnD, 16, false, "sub_1400010E0"},
        };
        FunctionNamer rnamer;
        const auto rnames = rnamer.name(rustPe, rdis, rfuncs, 0, false, false, {},
            [&](uint64_t va) -> std::string {
                return va == 0x140002080ull ? concatBlob : std::string();
            });
        CHECK(rnames.size() == 4);
        if (rnames.size() == 4) {
            CHECK_EQ(rnames[0].name, "gui_page_L48");
            CHECK_EQ(rnames[1].name, "gui_page_L48_1");
            CHECK_EQ(rnames[2].name, "gui_router_L157");
            CHECK_EQ(rnames[3].name, "cheatgear_unreal_target_picker");
        }
    }

    const bool benchmark = argc > 1 && std::string(argv[1]) == "--benchmark";
    checkLargeNamingBatches(benchmark ? 16384 : 1024, benchmark);

    std::remove(path.c_str());
    if (!g_fail) std::printf("function_namer_pipeline_test: ALL PASS\n");
    else std::printf("function_namer_pipeline_test: %d FAIL\n", g_fail);
    return g_fail ? 1 : 0;
}
