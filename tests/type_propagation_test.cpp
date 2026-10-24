#include "Core/CFG.h"
#include "Core/Decompiler.h"
#include "Core/DataFlow.h"
#include "Core/TypeSystem.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <string>
#include <unordered_map>

using namespace ds;
static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL %d: %s\n", __LINE__, #x); ++failures; } } while (0)
static bool has(const std::string& text, const std::string& part) { return text.find(part) != std::string::npos; }
struct Decoder : IDisassembler {
    std::unordered_map<uint64_t, Instruction> instructions;
    Engine engine() const override { return Engine::Zydis; }
    const char* engineName() const override { return "fixture"; }
    bool decodeOne(const uint8_t*, size_t, uint64_t va, Instruction& out) override {
        auto found = instructions.find(va); if (found == instructions.end()) return false;
        out = found->second; return true;
    }
    std::vector<Instruction> disassemble(const uint8_t*, size_t, uint64_t, size_t) override { return {}; }
};
static Instruction ins(uint64_t va, const char* mnemonic, const char* operands = "", uint64_t target = 0) {
    Instruction result; result.address = va; result.length = 1; result.mnemonic = mnemonic; result.operands = operands;
    result.isRet = result.mnemonic == "ret"; result.isCall = result.mnemonic == "call";
    result.isBranch = result.isCall || result.isRet || result.mnemonic[0] == 'j';
    result.branchTarget = target;
    if (result.isCall || result.mnemonic[0] == 'j') {
        result.flow.kind = result.isCall ? FlowKind::DirectCall : result.mnemonic == "jmp" ?
            FlowKind::UnconditionalBranch : FlowKind::ConditionalBranch;
        result.flow.directTarget = target; result.flow.directTargetValid = true;
    } else if (result.isRet) result.flow.kind = FlowKind::Return;
    return result;
}
static ControlFlowGraph graph(std::vector<Instruction> instructions) {
    Decoder decoder; for (const auto& instruction : instructions) decoder.instructions[instruction.address] = instruction;
    const uint64_t base = instructions.front().address;
    std::vector<uint8_t> bytes(static_cast<size_t>(instructions.back().address + 1 - base));
    return BuildCFG(bytes.data(), bytes.size(), base, decoder);
}
static DecompResult render(TypeRegistry& registry, std::vector<Instruction> instructions,
                           Arch arch = Arch::X64, DecompileABI abi = DecompileABI::Win64) {
    DecompileOptions options; options.typeRegistry = &registry; options.target = {arch, abi};
    options.nameFor = [](uint64_t va) { return va == 0x500 ? "acquire_player" : "get_health"; };
    return DecompileWithMap(graph(std::move(instructions)), options);
}
static TypeRegistry registry() {
    TypeRegistry result;
    TypeDefinition integer; integer.id = 1; integer.name = "health_value"; integer.sizeBytes = 4;
    TypeDefinition object; object.id = 2; object.name = "Player"; object.kind = TypeKind::Structure; object.sizeBytes = 32;
    object.fields = {{1, "health", 1, 24}};
    TypeDefinition pointer; pointer.id = 3; pointer.name = "PlayerPtr"; pointer.kind = TypeKind::Pointer;
    pointer.sizeBytes = 8; pointer.targetType = 2;
    TypeDefinition signature; signature.id = 4; signature.name = "ReadHealth"; signature.kind = TypeKind::Function;
    signature.sizeBytes = 0; signature.returnType = 1; signature.parameters = {{2, "player", 3, 0}};
    signature.callingConvention = "win64";
    TypeDefinition factory; factory.id = 5; factory.name = "PlayerFactory"; factory.kind = TypeKind::Function;
    factory.sizeBytes = 0; factory.returnType = 3; factory.callingConvention = "win64";
    result.types = {integer, object, pointer, signature, factory};
    result.functions = {{0, 4}, {0x100, 4}, {0x500, 5}};
    CHECK(ValidateTypeRegistry(result)); return result;
}
int main() {
    // Shared type IDs and parameter names resolve afresh across multiple functions.
    auto types = registry();
    auto first = render(types, {ins(0, "mov", "rax, rcx"), ins(1, "mov", "eax, dword ptr [rax+0x18]"), ins(2, "ret")});
    CHECK(has(first.text, "health_value get_health(PlayerPtr player)"));
    CHECK(has(first.text, "return (uint32_t)(player->health);"));
    CHECK(first.lineOrigins.size() == first.lineVA.size());
    CHECK(std::count(first.text.begin(), first.text.end(), '\n') == first.lineOrigins.size());
    // A scalar function can use the narrow typed presenter, but a persistent
    // signature still owns its declared arguments and return type in every view.
    auto constant=ins(0,"mov","eax, 7");
    TypedOperand destination; destination.kind=OperandKind::Register;
    destination.registerName="eax"; destination.widthBits=32; destination.access=OperandAccess::Write;
    TypedOperand immediate; immediate.kind=OperandKind::Immediate;
    immediate.immediate=7; immediate.widthBits=32; immediate.access=OperandAccess::Read;
    constant.typedOperands={destination,immediate};
    for (const auto level : {DecompileRepresentationLevel::Mid, DecompileRepresentationLevel::High}) {
        DecompileOptions options; options.typeRegistry=&types; options.target={Arch::X64,DecompileABI::Win64};
        options.representation=level; options.nameFor=[](uint64_t){return "get_health";};
        const auto scalar=DecompileWithMap(graph({constant,ins(1,"ret")}),options);
        CHECK(has(scalar.text,"health_value get_health(PlayerPtr player)"));
        CHECK(has(DecompileToPython(scalar).text,"def get_health(player):"));
        CHECK(!scalar.presentationFallbackReason.empty());
    }
    auto second = render(types, {ins(0x100, "mov", "eax, dword ptr [rcx+0x18]"), ins(0x101, "ret")});
    CHECK(has(second.text, "player->health"));
    FindType(types, 2)->fields[0].name = "hit_points";
    FindType(types, 4)->parameters[0].name = "actor";
    auto edited = render(types, {ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "ret")});
    CHECK(has(edited.text, "actor->hit_points")); CHECK(!has(edited.text, "player->health"));

    // An explicit pointer binding survives copies, but not partial writes,
    // arithmetic, unknown instructions, wrong-width fields or volatile calls.
    types = registry();
    for (const auto& mutation : std::vector<Instruction>{ins(1, "mov", "al, 0"), ins(1, "add", "rax, 8"),
            ins(1, "xor", "eax, eax"), ins(1, "mystery", "rax")}) {
        auto out = render(types, {ins(0, "mov", "rax, rcx"), mutation, ins(2, "mov", "eax, dword ptr [rax+0x18]"), ins(3, "ret")});
        CHECK(!has(out.text, "->health"));
    }
    CHECK(!has(render(types, {ins(0, "mov", "rax, qword ptr [rcx+0x18]"), ins(1, "ret")}).text, "->health"));
    CHECK(!has(render(types, {ins(0, "call", "callee", 0x700), ins(1, "mov", "eax, dword ptr [rcx+0x18]"), ins(2, "ret")}).text, "->health"));
    auto preserved = render(types, {ins(0, "mov", "rbx, rcx"), ins(1, "call", "callee", 0x700),
        ins(2, "mov", "eax, dword ptr [rbx+0x18]"), ins(3, "ret")});
    CHECK(has(preserved.text, "->health")); CHECK(has(preserved.text, "= player;"));

    // Complete field reads and writes use the same resolver, including globals,
    // nested structures and fixed array indexes. Union identities remain unknown.
    types.applications = {{0x1000, 3, "current_player"}, {0x2000, 2, "main_player"}};
    auto global = render(types, {ins(0x300, "mov", "rax, qword ptr [0x1000]"),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")});
    CHECK(has(global.text, "current_player->health"));
    auto direct = render(types, {ins(0x300, "mov", "dword ptr [0x2018], 9"),
        ins(0x301, "mov", "eax, dword ptr [0x2018]"), ins(0x302, "ret")});
    CHECK(has(direct.text, "main_player.health = 9;")); CHECK(has(direct.text, "return (uint32_t)(main_player.health);"));
    auto address = render(types, {ins(0x300, "lea", "rax, [0x2000]"),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")});
    CHECK(has(address.text, "->health"));
    TypeDefinition wrapper; wrapper.id = 6; wrapper.name = "Wrapper"; wrapper.kind = TypeKind::Structure;
    wrapper.sizeBytes = 40; wrapper.fields = {{3, "actor", 2, 8}}; types.types.push_back(wrapper);
    types.applications.push_back({0x3000, 6, "world"});
    CHECK(has(render(types, {ins(0x300, "mov", "eax, dword ptr [0x3020]"), ins(0x301, "ret")}).text, "world.actor.health"));
    FindType(types, 6)->kind = TypeKind::Union; FindType(types, 6)->fields[0].offsetBytes = 0;
    CHECK(!has(render(types, {ins(0x300, "mov", "eax, dword ptr [0x3018]"), ins(0x301, "ret")}).text, "world.actor.health"));

    // A declared direct-call return carries pointer type and keeps the call as
    // the definition; a name-only callee or incompatible ABI grants no type.
    types = registry();
    auto returned = render(types, {ins(0x300, "call", "acquire_player", 0x500),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")});
    CHECK(has(returned.text, "acquire_player()")); CHECK(has(returned.text, "->health"));
    FindType(types, 5)->callingConvention = "sysv64";
    CHECK(!has(render(types, {ins(0x300, "call", "acquire_player", 0x500),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")}).text, "->health"));

    // One predecessor overwrites the pointer: the merged block must not acquire
    // a field identity from the other predecessor's stronger information.
    types = registry();
    auto joined = render(types, {ins(0, "test", "edx, edx"), ins(1, "je", "4", 4),
        ins(2, "mov", "rcx, 0"), ins(3, "jmp", "5", 5), ins(4, "nop"),
        ins(5, "mov", "eax, dword ptr [rcx+0x18]"), ins(6, "ret")});
    CHECK(!has(joined.text, "->health"));
    auto agree = render(types, {ins(0, "test", "edx, edx"), ins(1, "je", "4", 4),
        ins(2, "nop"), ins(3, "jmp", "5", 5), ins(4, "nop"),
        ins(5, "mov", "eax, dword ptr [rcx+0x18]"), ins(6, "ret")});
    CHECK(has(agree.text, "player->health"));
    auto entryLoop = render(types, {ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "test", "edx, edx"),
        ins(2, "je", "5", 5), ins(3, "mov", "rcx, 0"), ins(4, "jmp", "0", 0), ins(5, "ret")});
    CHECK(!has(entryLoop.text, "player->health"));
    CHECK(has(entryLoop.text, "PlayerPtr player"));
    auto incomplete = graph({ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "ret")});
    incomplete.complete = false;
    DecompileOptions incompleteOptions; incompleteOptions.typeRegistry = &types;
    incompleteOptions.target = {Arch::X64, DecompileABI::Win64};
    CHECK(!has(DecompileWithMap(incomplete, incompleteOptions).text, "player->health"));

    // Scoped entry-register and local annotations do not leak to other functions.
    types = registry(); types.variables.push_back({0x300, TypeVariableKind::EntryRegister, "rdi", 0, 3, "subject"});
    CHECK(has(render(types, {ins(0x300, "mov", "eax, dword ptr [rdi+0x18]"), ins(0x301, "ret")}).text, "subject->health"));
    CHECK(!has(render(types, {ins(0x400, "mov", "eax, dword ptr [rdi+0x18]"), ins(0x401, "ret")}).text, "subject->health"));
    types.variables.push_back({0x300, TypeVariableKind::FrameRelative, "", -32, 2, "local_player"});
    auto frame = render(types, {ins(0x300, "push", "rbp"), ins(0x301, "mov", "rbp, rsp"),
        ins(0x302, "sub", "rsp, 32"), ins(0x303, "mov", "eax, dword ptr [rbp-8]"), ins(0x304, "ret")});
    CHECK(has(frame.text, "Player local_player;")); CHECK(has(frame.text, "local_player.health"));
    auto alteredFrame = render(types, {ins(0x300, "mov", "rbp, rsp"), ins(0x301, "add", "rbp, 8"),
        ins(0x302, "mov", "eax, dword ptr [rbp-8]"), ins(0x303, "ret")});
    CHECK(!has(alteredFrame.text, "local_player.health"));
    types.variables.push_back({0x300, TypeVariableKind::StackRelative, "", 8, 3, "stack_player"});
    CHECK(has(render(types, {ins(0x300, "mov", "rax, qword ptr [rsp+8]"),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")}).text, "stack_player->health"));
    CHECK(!has(render(types, {ins(0x300, "sub", "rsp, 8"), ins(0x301, "mov", "rax, qword ptr [rsp+8]"),
        ins(0x302, "mov", "eax, dword ptr [rax+0x18]"), ins(0x303, "ret")}).text, "stack_player->health"));

    // Python translation accepts arbitrary alias names, preserves field names,
    // and drops declaration-only lines with the corresponding map entries.
    auto python = DecompileToPython(frame);
    CHECK(has(python.text, "local_player.health")); CHECK(!has(python.text, "Player local_player"));
    CHECK(python.lineOrigins.size() == python.lineVA.size());
    CHECK(std::count(python.text.begin(), python.text.end(), '\n') == python.lineOrigins.size());
    python = DecompileToPython(first);
    CHECK(has(python.text, "def get_health(player):")); CHECK(has(python.text, "player.health"));
    CHECK(std::any_of(python.lineOrigins.begin(), python.lineOrigins.end(), [](const SourceOrigin& origin) {
        return origin.valid && origin.va == 2;
    }));

    // Explicit ABI signature enables raw targets, while unknown ABI without
    // an explicit convention never guesses register bindings.
    types = registry();
    CHECK(has(render(types, {ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "ret")},
        Arch::X64, DecompileABI::Unknown).text, "player->health"));
    FindType(types, 4)->callingConvention.clear();
    CHECK(!has(render(types, {ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "ret")},
        Arch::X64, DecompileABI::Unknown).text, "player->health"));

    // cdecl/stdcall stack parameters bind at entry SP or a proved ordinary
    // EBP prologue. Merely copying an unrelated SP into EBP is not sufficient.
    types = registry(); FindType(types, 3)->sizeBytes = 4; FindType(types, 4)->callingConvention = "cdecl";
    auto x86 = render(types, {ins(0, "push", "ebp"), ins(1, "mov", "ebp, esp"),
        ins(2, "sub", "esp, 16"), ins(3, "mov", "eax, dword ptr [ebp+8]"),
        ins(4, "mov", "eax, dword ptr [eax+0x18]"), ins(5, "ret")}, Arch::X86, DecompileABI::X86Cdecl);
    CHECK(has(x86.text, "player->health"));
    CHECK(has(render(types, {ins(0, "mov", "eax, dword ptr [esp+4]"),
        ins(1, "mov", "eax, dword ptr [eax+0x18]"), ins(2, "ret")},
        Arch::X86, DecompileABI::X86Cdecl).text, "player->health"));
    CHECK(!has(render(types, {ins(0, "sub", "esp, 4"), ins(1, "mov", "ebp, esp"),
        ins(2, "mov", "eax, dword ptr [ebp+8]"), ins(3, "mov", "eax, dword ptr [eax+0x18]"), ins(4, "ret")},
        Arch::X86, DecompileABI::X86Cdecl).text, "player->health"));

    // Existing metadata can use language keywords. Escape those identities for
    // presentation without losing either the symbol or Python return statements.
    types = registry(); FindType(types, 1)->name = "return";
    FindType(types, 2)->fields[0].name = "class"; FindType(types, 4)->parameters[0].name = "from";
    CHECK(ValidateTypeRegistry(types));
    auto keywords = render(types, {ins(0, "mov", "eax, dword ptr [rcx+0x18]"), ins(1, "ret")});
    CHECK(has(keywords.text, "return (uint32_t)(" + RenderTypeIdentifier("from") + "->" + RenderTypeIdentifier("class")));
    CHECK(has(DecompileToPython(keywords).text, RenderTypeIdentifier("from") + "." + RenderTypeIdentifier("class")));
    CHECK(RenderTypeIdentifier("_ds_636C617373") != RenderTypeIdentifier("class"));

    // Root-level rename precedence also covers typed global offsets and LEA.
    types = registry(); types.applications = {{0x1000, 3, "old_player"}, {0x2000, 2, "old_object"}};
    DecompileOptions renamedOptions; renamedOptions.typeRegistry = &types;
    renamedOptions.target = {Arch::X64, DecompileABI::Win64};
    renamedOptions.dataRefFor = [](uint64_t address) { return address == 0x1000 ? "hero" : address == 0x2000 ? "object_hero" : ""; };
    auto renamedGlobal = DecompileWithMap(graph({ins(0x300, "mov", "rax, qword ptr [0x1000]"),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")}), renamedOptions);
    CHECK(has(renamedGlobal.text, "hero->health")); CHECK(!has(renamedGlobal.text, "old_player"));
    auto renamedAddress = DecompileWithMap(graph({ins(0x300, "lea", "rax, [0x2000]"),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")}), renamedOptions);
    CHECK(has(renamedAddress.text, "object_hero")); CHECK(!has(renamedAddress.text, "old_object"));
    types.applications[0].name = "player";
    auto shadowed = render(types, {ins(0, "mov", "rax, qword ptr [0x1000]"),
        ins(1, "mov", "eax, dword ptr [rax+0x18]"), ins(2, "ret")});
    CHECK(has(shadowed.text, "global_ref(\"player\")"));
    types.applications[0].name = "v1";
    auto collision = render(types, {ins(0x300, "call", "acquire_player", 0x500),
        ins(0x301, "mov", "eax, dword ptr [rax+0x18]"), ins(0x302, "ret")});
    CHECK(!has(collision.text, "v1 = acquire_player"));

    // Analyst names that resemble generated temporaries remain exact through
    // loop prettification, folding and declaration translation.
    types = registry();
    types.variables.push_back({0x300, TypeVariableKind::EntryRegister, "edi", 0, 1, "v1"});
    auto namedLoop = render(types, {ins(0x300, "nop"), ins(0x301, "cmp", "edi, 3"),
        ins(0x302, "jge", "0x306", 0x306), ins(0x303, "inc", "edi"),
        ins(0x304, "jmp", "0x301", 0x301), ins(0x305, "nop"), ins(0x306, "ret")});
    CHECK(has(namedLoop.text, "v1 = (uint32_t)((uint32_t)(v1) + 1)")); CHECK(!has(namedLoop.text, "i++"));
    CHECK(has(namedLoop.text, "health_value v1;"));
    CHECK(!has(DecompileToPython(namedLoop).text, "health_value v1"));

    // A shared definition updates hundreds of independently decoded consumers.
    // Bound work by the fixture size, and report time without a flaky time gate.
    types = registry(); types.functions.clear();
    constexpr size_t consumers = 256;
    for (size_t i = 0; i < consumers; ++i) types.functions.push_back({0x10000 + i * 16, 4});
    const auto started = std::chrono::steady_clock::now();
    for (unsigned revision = 0; revision < 2; ++revision) {
        const std::string field = revision ? "current_health" : "health";
        FindType(types, 2)->fields[0].name = field;
        size_t updated = 0;
        for (size_t i = 0; i < consumers; ++i) {
            const uint64_t va = 0x10000 + i * 16;
            auto output = render(types, {ins(va, "mov", "rax, rcx"),
                ins(va + 1, "mov", "eax, dword ptr [rax+0x18]"), ins(va + 2, "ret")});
            updated += has(output.text, "return (uint32_t)(player->" + field + ");");
            if (revision) CHECK(!has(output.text, "player->health"));
        }
        CHECK(updated == consumers);
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count();
    std::printf("shared definition: %zu consumers, two revisions, %lld ms\n", consumers, static_cast<long long>(elapsed));

    std::printf("type_propagation_test: %s (%d failures)\n", failures ? "FAIL" : "PASS", failures);
    return failures ? 1 : 0;
}
