#include "Core/BehaviorSearchNamedWrites.h"
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static TypedOperand reg(const char* name, OperandAccess access, uint16_t bits = 64) {
    TypedOperand o; o.kind = OperandKind::Register; o.registerName = name; o.access = access; o.widthBits = bits; return o;
}
static TypedOperand mem(const char* base, int64_t offset, OperandAccess access = OperandAccess::Read, uint16_t bits = 64) {
    TypedOperand o; o.kind = OperandKind::Memory; o.baseRegister = base; o.displacement = offset; o.displacementValid = true; o.access = access; o.widthBits = bits; return o;
}
static TypedOperand imm(uint64_t value, uint16_t bits = 64) { TypedOperand o; o.kind = OperandKind::Immediate; o.access = OperandAccess::Read; o.immediate = value; o.widthBits = bits; return o; }
static Instruction op(uint64_t va, const char* name, std::vector<TypedOperand> operands = {}) {
    Instruction i; i.address = va; i.length = 1; i.mnemonic = name; i.typedOperands = std::move(operands); return i;
}
static Instruction jump(uint64_t va, uint64_t target, FlowKind kind = FlowKind::DirectCall) {
    auto i = op(va, kind == FlowKind::DirectCall ? "call" : "jmp"); i.flow = {kind, true, target, 0}; return i;
}
static Instruction ret(uint64_t va) { auto i = op(va, "ret"); i.flow.kind = FlowKind::Return; return i; }
static Instruction api(uint64_t va, uint64_t slot = 0x401850) { auto i = op(va, "call", {mem("", slot)}); i.flow.kind = FlowKind::IndirectCall; return i; }
struct Decoder final : IDisassembler {
    std::map<uint64_t, Instruction> script;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "script"; }
    bool decodeOne(const uint8_t*, size_t n, uint64_t va, Instruction& out) override { const auto i = script.find(va); if (!n || i == script.end()) return false; out = i->second; return true; }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
template<typename T> static void put(std::vector<uint8_t>& bytes, size_t at, T value) { std::memcpy(bytes.data() + at, &value, sizeof(value)); }
static std::vector<uint8_t> fixture(const std::string& dll = "ADVAPI32.dll", const std::string& name = "RegSetValueExW", bool wide = true) {
    std::vector<uint8_t> b(0x1200, 0);
    const auto text = [&](size_t at, const std::string& v) { std::memcpy(b.data() + at, v.c_str(), v.size() + 1); };
    b[0] = 'M'; b[1] = 'Z'; put<uint32_t>(b, 0x3c, 0x80); put<uint32_t>(b, 0x80, 0x4550);
    constexpr size_t coff = 0x84, opt = 0x98, sec = 0x188;
    put<uint16_t>(b, coff, 0x8664); put<uint16_t>(b, coff + 2, 1); put<uint16_t>(b, coff + 16, 0xF0); put<uint16_t>(b, coff + 18, 0x22);
    put<uint16_t>(b, opt, 0x20b); put<uint32_t>(b, opt + 16, 0x1000); put<uint64_t>(b, opt + 24, 0x400000);
    put<uint32_t>(b, opt + 32, 0x1000); put<uint32_t>(b, opt + 36, 0x200); put<uint32_t>(b, opt + 56, 0x2000); put<uint32_t>(b, opt + 60, 0x200);
    put<uint32_t>(b, opt + 108, 16); put<uint32_t>(b, opt + 120, 0x1800); put<uint32_t>(b, opt + 124, 40);
    text(sec, ".text"); put<uint32_t>(b, sec + 8, 0x1000); put<uint32_t>(b, sec + 12, 0x1000); put<uint32_t>(b, sec + 16, 0x1000); put<uint32_t>(b, sec + 20, 0x200); put<uint32_t>(b, sec + 36, 0x60000020);
    put<uint32_t>(b, 0xa00, 0x1840); put<uint32_t>(b, 0xa0c, 0x1870); put<uint32_t>(b, 0xa10, 0x1850);
    put<uint64_t>(b, 0xa40, 0x18a0); put<uint64_t>(b, 0xa50, 0x18a0); text(0xa70, dll); text(0xaa2, name);
    for (const auto& pair : {std::pair<size_t, std::string>{0xb00, "EnableBackups"}, {0xb40, "EnablePreview"}}) {
        if (wide) for (size_t n = 0; n < pair.second.size(); ++n) put<uint16_t>(b, pair.first + n * 2, pair.second[n]);
        else text(pair.first, pair.second);
    }
    return b;
}
int main() {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    const auto file = std::filesystem::temp_directory_path() / ("ds_named_write_" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()) + ".exe");
    BinaryFile bin;
    const auto load = [&](std::vector<uint8_t> bytes) { { std::ofstream out(file, std::ios::binary); out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); } CHECK(bin.load(file.string())); };
    load(fixture()); CHECK(bin.format() == BinFormat::PE32Plus && bin.imports().size() == 1);
    Decoder decoder;
    const auto W = OperandAccess::Write, R = OperandAccess::Read;
    decoder.script = {
        {0x401000, op(0x401000, "mov", {reg("dl", W, 8), mem("rcx", 4, R, 8)})},
        {0x401001, op(0x401001, "lea", {reg("rcx", W), mem("", 0x401900, OperandAccess::None)})},
        {0x401002, jump(0x401002, 0x401100)}, {0x401003, ret(0x401003)},
        {0x401100, op(0x401100, "sub", {reg("rsp", OperandAccess::ReadWrite), imm(0x40)})},
        {0x401101, op(0x401101, "mov", {reg("rdi", W), reg("rcx", R)})},
        {0x401102, op(0x401102, "mov", {reg("bl", W, 8), reg("dl", R, 8)})},
        {0x401103, op(0x401103, "mov", {reg("rcx", W), imm(5)})},
        {0x401104, jump(0x401104, 0x401700)}, // opaque ABI-respecting helper
        {0x401105, op(0x401105, "mov", {reg("rdx", W), reg("rdi", R)})},
        {0x401106, op(0x401106, "mov", {reg("r8b", W, 8), reg("bl", R, 8)})},
        {0x401107, jump(0x401107, 0x401200)}, {0x401108, ret(0x401108)},
        {0x401200, op(0x401200, "mov", {reg("al", W, 8), reg("r8b", R, 8)})},
        {0x401201, op(0x401201, "xor", {reg("r8d", OperandAccess::ReadWrite, 32), reg("r8d", R, 32)})},
        {0x401202, op(0x401202, "cmp", {reg("al", R, 8), reg("r8b", R, 8)})},
        {0x401203, op(0x401203, "setnz", {reg("r8b", W, 8)})},
        {0x401204, jump(0x401204, 0x401300, FlowKind::UnconditionalBranch)},
        {0x401300, op(0x401300, "mov", {mem("rsp", 0x18, W, 32), reg("r8d", R, 32)})},
        {0x401301, op(0x401301, "sub", {reg("rsp", OperandAccess::ReadWrite), imm(0x38)})},
        {0x401302, op(0x401302, "lea", {reg("rax", W), mem("rsp", 0x50, OperandAccess::None)})},
        {0x401303, op(0x401303, "mov", {reg("r9d", W, 32), imm(4, 32)})},
        {0x401304, op(0x401304, "mov", {mem("rsp", 0x28, W, 32), reg("r9d", R, 32)})},
        {0x401305, op(0x401305, "xor", {reg("r8d", OperandAccess::ReadWrite, 32), reg("r8d", R, 32)})},
        {0x401306, op(0x401306, "mov", {mem("rsp", 0x20, W), reg("rax", R)})},
        {0x401307, api(0x401307)}, {0x401308, ret(0x401308)}
    };
    BehaviorSearchRequest request; request.query = "enable backups"; request.strings = {{0x401900, "EnableBackups"}};
    request.functions = {{0x401000, 4, "MisleadingLabel", false}, {0x401100, 9, "helper", false}, {0x401200, 5, "normalize", false}, {0x401300, 9, "write", false}};
    auto xrefs = std::make_shared<XrefIndex>(); xrefs->toTarget[0x401900] = {0x401001}; request.xrefs = xrefs;
    const auto run = [&] { return BuildBehaviorSearch(bin, decoder, Arch::X64, request); };
    const auto named = [](const BehaviorSearchResult& result) { std::vector<BehaviorSearchCandidate> out; for (const auto& c : result.candidates) if (c.evidenceKind == BehaviorSearchEvidenceKind::NamedRegistryWrite) out.push_back(c); return out; };
    auto result = run(); auto found = named(result);
    CHECK(found.size() == 1);
    if (!found.empty()) {
        const auto& c = found.front(); CHECK(c.instructionVA == 0x401307 && c.action == BehaviorSearchAction::Write && c.widthBits == 32);
        CHECK(c.apiName == "RegSetValueExW" && c.rank > 1000 && c.path.size() >= 5);
        CHECK(c.pythonPreview.find("setting_name = \"EnableBackups\"") != std::string::npos);
        CHECK(c.pythonPreview.find("new_value =") != std::string::npos && c.pythonPreview.find("int(") != std::string::npos);
        CHECK(c.pythonPreview.find("read_u8(") != std::string::npos && c.pythonPreview.find("caller_rcx") != std::string::npos);
        CHECK(c.pythonPreview.find("input_value_1 =") != std::string::npos && c.pythonPreview.find("input_at_") == std::string::npos);
        CHECK(c.explanation.find("success") != std::string::npos && c.explanation.find("convention") != std::string::npos);
        CHECK(c.pythonPreview.find("MisleadingLabel") == std::string::npos);
    }
    // Earlier settings can load values along the same path. Only the reads
    // contributing to this saved value should appear in its explanation.
    const auto beforeExtraReads = decoder.script;
    for (uint64_t va = 0x401000; va <= 0x401003; ++va) {
        auto instruction = beforeExtraReads.at(va); instruction.address += 2; decoder.script[instruction.address] = instruction;
    }
    request.functions[0].size = 6; xrefs->toTarget[0x401900] = {0x401003};
    decoder.script[0x401000] = op(0x401000, "mov", {reg("rax", W), mem("rsi", 8)});
    decoder.script[0x401001] = op(0x401001, "mov", {reg("al", W, 8), mem("rax", 4, R, 8)});
    found = named(run()); CHECK(found.size() == 1);
    if (!found.empty()) {
        CHECK(found[0].pythonPreview.find("0x401000") == std::string::npos && found[0].pythonPreview.find("0x401001") == std::string::npos);
        CHECK(found[0].pythonPreview.find("0x401002") != std::string::npos);
    }
    request.functions[0].size = 4; xrefs->toTarget[0x401900] = {0x401001}; decoder.script = beforeExtraReads;
    {
        using behavior_named_write_detail::readableInputs;
        const auto inputs = readableInputs(
            "input_at_1 = read_u64(caller_rcx)  # at 0x10\n"
            "input_at_10 = read_u8(input_at_1 + 4)  # at 0x20\n"
            "input_at_100 = read_u8(caller_rdx)  # at 0x30\n",
            "int(input_at_10 != 0) + input_at_100_helper(0)");
        CHECK(inputs.first == "input_value_1 = read_u64(caller_rcx)  # at 0x10\ninput_value_2 = read_u8(input_value_1 + 4)  # at 0x20\n");
        CHECK(inputs.second == "int(input_value_2 != 0) + input_at_100_helper(0)");
    }
    // A shared setter remains a distinct explanation for each matched name.
    request.query = "enable"; request.strings.push_back({0x401940, "EnablePreview"});
    decoder.script[0x401010] = op(0x401010, "lea", {reg("rcx", W), mem("", 0x401940, OperandAccess::None)});
    decoder.script[0x401011] = jump(0x401011, 0x401100); decoder.script[0x401012] = ret(0x401012);
    request.functions.push_back({0x401010, 3, "other", false}); xrefs->toTarget[0x401940] = {0x401010};
    found = named(run()); CHECK(found.size() == 2);
    request.query = "enable backups";
    // Exact API contracts separate loading from saving and reject similarly named DLLs.
    load(fixture("ADVAPI32.dll", "RegQueryValueExW")); CHECK(named(run()).empty());
    load(fixture("untrusted.dll")); CHECK(named(run()).empty());
    load(fixture("ADVAPI32.dll", "RegSetValueExA")); CHECK(named(run()).empty());
    load(fixture("ADVAPI32.dll", "RegSetValueExA", false)); CHECK(named(run()).size() == 1);
    load(fixture());
    request.strings[0].text = "EnableBack"; request.query = "EnableBack"; CHECK(named(run()).empty());
    request.strings[0].text = "EnableBackups"; request.query = "enable backups";
    // A pointer overwrite, including a low-byte write, retires the string identity.
    const auto original = decoder.script[0x401106];
    decoder.script[0x401106] = op(0x401106, "mov", {reg("dl", W, 8), imm(0, 8)}); CHECK(named(run()).empty());
    decoder.script[0x401106] = op(0x401106, "mov", {reg("rdx", W), imm(0x401940)}); CHECK(named(run()).empty());
    decoder.script[0x401106] = original;
    // A stack spill of the complete name survives, while overlapping stores retire it.
    const auto savedMove = decoder.script[0x401105];
    decoder.script[0x401105] = op(0x401105, "mov", {mem("rsp", 0x30, W), reg("rdi", R)});
    decoder.script[0x401106] = op(0x401106, "mov", {reg("rdx", W), mem("rsp", 0x30)});
    CHECK(named(run()).size() == 1);
    decoder.script[0x401105] = savedMove; decoder.script[0x401106] = original;
    request.functions.push_back({0x401700, 1, "does_not_return", false}); request.functions.back().noreturn = true;
    CHECK(named(run()).empty()); request.functions.pop_back();
    // Unsupported stack operations cannot retain stale spilled name pointers.
    {
        using namespace behavior_named_write_detail;
        State state = initial(0); storeStack(state, 0x20, 64, number(0x401900));
        update(state, op(0, "pop", {mem("rsp", 0x20, W)}));
        CHECK(!matched(stackValue(state, 0x20, 64), 0x401900));
        state = initial(0); storeStack(state, 0, 64, number(0x401900));
        update(state, op(0, "pop", {reg("rsp", W)})); CHECK(!regValue(state, "rsp", 64).stack);
        state = initial(0); update(state, op(0, "push", {reg("ax", R, 16)})); CHECK(!regValue(state, "rsp", 64).stack);
        state = initial(0); storeStack(state, 0x20, 64, number(0x401900));
        storeStack(state, 0x21, 8, number(0, 8)); CHECK(!matched(stackValue(state, 0x20, 64), 0x401900));
    }
    request.cancellation = std::make_shared<std::atomic<bool>>(true); result = run(); CHECK(result.cancelled && result.candidates.empty()); request.cancellation.reset();
    auto savedLimit = request.limits.maxInstructions; request.limits.maxInstructions = 5; result = run(); CHECK(!result.complete && named(result).empty()); request.limits.maxInstructions = savedLimit;
    CHECK(named(BuildBehaviorSearch(bin, decoder, Arch::X86, request)).empty());
    std::error_code ignored; std::filesystem::remove(file, ignored);
    std::printf("behavior_search_named_writes_test: %s\n", failures ? "FAIL" : "PASS"); return failures ? 1 : 0;
}
