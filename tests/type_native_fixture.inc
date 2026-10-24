// Real decoder + production worker + durable sidecar integration. The raw image
// and APPDATA are owned by the existing isolated production-object runner.
#include "Core/AnalysisJobs.h"
#include <chrono>

static void checkNativePersistentTypes(const std::string& path) { ds::DecompilerUiFixtureAccess::checkNativePersistentTypes(path); }

void ds::DecompilerUiFixtureAccess::checkNativePersistentTypes(const std::string& path) {
    const std::string nativePath = path + ".native-types.raw";
    std::vector<uint8_t> bytes(128 * 4096);
    for (size_t i = 0; i < bytes.size(); i += 2) { bytes[i] = 0xFF; bytes[i + 1] = 0xC0; }
    const uint8_t reader[] = {0x48, 0x8B, 0xC1, 0x8B, 0x40, 0x18, 0xC3};
    std::copy(std::begin(reader), std::end(reader), bytes.begin());
    std::copy(std::begin(reader), std::end(reader), bytes.begin() + 16);
    const uint8_t caller[] = {0xE8, 0xDB, 0xFF, 0xFF, 0xFF, 0xC3}; // call VA zero; ret
    std::copy(std::begin(caller), std::end(caller), bytes.begin() + 32);
    const uint8_t globalReader[] = {0x48, 0x8B, 0x05, 0xB9, 0x0F, 0x00, 0x00, 0x8B, 0x40, 0x18, 0xC3};
    std::copy(std::begin(globalReader), std::end(globalReader), bytes.begin() + 64); // [rip+0xFB9] => 0x1000
    const uint64_t objectVA = 0x2000;
    std::memcpy(bytes.data() + 0x1000, &objectVA, sizeof(objectVA));
    { std::ofstream output(nativePath, std::ios::binary); output.write(reinterpret_cast<const char*>(bytes.data()), bytes.size()); CHECK(output.good()); }

    Fixture f(nativePath);
    CHECK(f.ctx.staticDisassembler() && f.ctx.staticDisassembler()->engine() == Engine::Zydis);
    CHECK(f.ctx.staticArch() == Arch::X64);
    if (!f.ctx.staticDisassembler()) return;

    // Confirm this route supplies the real decoder's typed width/address/flow
    // metadata; no compatibility-text disassembler is involved in this fixture.
    size_t available = 0;
    const auto* code = f.ctx.staticBinary().ptrFromVA(0, available);
    CHECK(code && available >= sizeof(reader));
    if (!code || available < sizeof(reader)) return;
    const auto decoded = f.ctx.staticDisassembler()->disassemble(code, sizeof(reader), 0, 8);
    CHECK(decoded.size() == 3);
    if (decoded.size() == 3) {
        CHECK(decoded.front().typedOperands.size() >= 2);
        CHECK(std::any_of(decoded[1].typedOperands.begin(), decoded[1].typedOperands.end(), [](const TypedOperand& operand) {
            return operand.kind == OperandKind::Memory && operand.widthBits == 32 &&
                operand.baseRegister == "rax" && operand.displacementValid && operand.displacement == 24;
        }));
        CHECK(InstructionIsReturn(decoded.back()));
    }
    code = f.ctx.staticBinary().ptrFromVA(32, available);
    Instruction call;
    CHECK(code && f.ctx.staticDisassembler()->decodeOne(code, sizeof(caller), 32, call));
    CHECK(call.flow.directTargetValid && call.flow.directTarget == 0 && InstructionIsCall(call));

    ProjectState saved;
    saved.hash = f.ctx.staticBinary().contentHash(); saved.binaryPath = nativePath;
    saved.arch = "x64"; saved.engine = "Zydis"; saved.name = "Native persistent type fixture";
    saved.rawMappingSaved = true; saved.rawEntryExplicit = true;
    TypeDefinition scalar; scalar.id = 1; scalar.name = "NativeHealth"; scalar.sizeBytes = 4;
    TypeDefinition player; player.id = 2; player.name = "NativePlayer";
    player.kind = TypeKind::Structure; player.sizeBytes = 32; player.fields = {{1, "health", 1, 24}};
    TypeDefinition pointer; pointer.id = 3; pointer.name = "NativePlayerPtr";
    pointer.kind = TypeKind::Pointer; pointer.sizeBytes = 8; pointer.targetType = 2;
    TypeDefinition signature; signature.id = 4; signature.name = "NativeReadHealth";
    signature.kind = TypeKind::Function; signature.sizeBytes = 0; signature.returnType = 1;
    signature.callingConvention = "win64"; signature.parameters = {{2, "native_player", 3, 0}};
    saved.typeRegistry.types = {scalar, player, pointer, signature};
    saved.typeRegistry.functions = {{0, 4}, {16, 4}};
    saved.typeRegistry.applications = {{0x1000, 3, "original_player"}};
    saved.names = {{0, "original_reader"}, {16, "original_second_reader"},
        {32, "native_caller"}, {64, "native_global_reader"}, {0x1000, "original_player"}};
    CHECK(ValidateTypeRegistry(saved.typeRegistry));
    auto decompile = [&](const ProjectState& project, uint64_t va, uint32_t size) {
        const DecompileNameMap names(project.names.begin(), project.names.end());
        return DecompileRegion(f.ctx.staticBinary(), *f.ctx.staticDisassembler(), f.ctx.staticDecoderConfig(),
            va, va + size, &names, {}, {}, nullptr, false, {}, DecompileRepresentationLevel::High, {}, {}, {}, &project.typeRegistry);
    };
    for (uint64_t va : {uint64_t{0}, uint64_t{16}}) {
        const auto initial = decompile(saved, va, sizeof(reader));
        CHECK(initial.complete && initial.text.find("native_player->health") != std::string::npos);
    }
    CHECK(decompile(saved, 32, sizeof(caller)).text.find("original_reader(") != std::string::npos);

    // Persist one shared-field edit and independent user function/global renames.
    // Reopen from disk, not from a serialize/deserialize-only round trip.
    FindType(saved.typeRegistry, 2)->fields.front().name = "hitpoints";
    saved.names[0] = "restored_reader"; saved.names[16] = "restored_second_reader";
    saved.names[0x1000] = "restored_player";
    const auto durable = SaveProjectDetailed(saved);
    CHECK(durable.saved && durable.sidecarWritten);
    ProjectState reopened;
    const auto loaded = LoadProjectDetailed(saved.hash, reopened);
    CHECK(loaded.loaded && loaded.source == ProjectLoadSource::Primary);
    CHECK(TypeRegistryDigest(reopened.typeRegistry) == TypeRegistryDigest(saved.typeRegistry));
    CHECK(reopened.names == saved.names && reopened.rawEntryExplicit && reopened.rawEntry == 0);
    for (uint64_t va : {uint64_t{0}, uint64_t{16}}) {
        const auto restored = decompile(reopened, va, sizeof(reader));
        CHECK(restored.complete && restored.text.find("native_player->hitpoints") != std::string::npos);
        CHECK(restored.text.find(reopened.names.at(va) + "(NativePlayerPtr native_player)") != std::string::npos);
        CHECK(restored.text.find("native_player->health") == std::string::npos);
        const auto python = DecompileToPython(restored);
        CHECK(python.text.find("native_player.hitpoints") != std::string::npos);
        CHECK(python.lineOrigins.size() == python.lineVA.size());
    }
    const auto renamedCall = decompile(reopened, 32, sizeof(caller));
    CHECK(renamedCall.text.find("restored_reader(") != std::string::npos);
    CHECK(renamedCall.text.find("original_reader(") == std::string::npos);
    const auto renamedGlobal = decompile(reopened, 64, sizeof(globalReader));
    CHECK(renamedGlobal.complete && renamedGlobal.text.find("restored_player->hitpoints") != std::string::npos);
    CHECK(renamedGlobal.text.find("original_player") == std::string::npos);

    // Exercise the production Binary View snapshot -> worker request path with
    // the restored metadata. This proves that direct entry-point success also
    // reaches the async path used by the actual Pseudocode page.
    CHECK(f.ctx.editStaticTypes(f.ctx.staticDocumentEditTicket(), ReplaceDocumentTypeMetadata{reopened.typeRegistry}, "restored types").applied());
    for (const auto& [va, name] : reopened.names) CHECK(f.ctx.editStaticAnnotations(f.ctx.staticDocumentEditTicket(), SetDocumentName{ImageVA{va}, name}, "restored name").applied());
    StaticDecompileUiFixtureAccess::ownership(*f.tab, f.ctx, true);
    f.tab->names_ = reopened.names; ++f.tab->namesGen_;
    f.tab->functions_ = {{0, "discovered_reader", 7}, {16, "discovered_second_reader", 7},
        {32, "native_caller", 6}, {64, "native_global_reader", 11}};
    ++f.tab->functionsGen_; f.tab->funcIndexDirty_ = true;
    f.tab->refreshTypeAnnotations(f.ctx, true);
    CHECK(f.tab->decompTypesSnapshot_ &&
        TypeRegistryDigest(*f.tab->decompTypesSnapshot_) == TypeRegistryDigest(reopened.typeRegistry));
    auto request = [&](uint64_t va, uint32_t size) {
        f.tab->requestFunctionDecompile(f.ctx, va, size, size, false);
        AnalysisResult found;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
        while (std::chrono::steady_clock::now() < deadline && !found.has<DecompileAnalysisOutput>()) {
            AnalysisResult result;
            while (f.ctx.staticAnalysis().tryTakeBulk(result))
                if (result.has<DecompileAnalysisOutput>() && result.as<DecompileAnalysisOutput>().decompVA == va) found = std::move(result);
            if (!found.has<DecompileAnalysisOutput>()) Sleep(2);
        }
        CHECK(found.has<DecompileAnalysisOutput>() && found.requestId != 0);
        return found;
    };
    const auto asyncFirst = request(0, 7);
    const auto asyncSecond = request(16, 7);
    const auto asyncGlobal = request(64, 11);
    const auto asyncCall = request(32, 6);
    CHECK(asyncFirst.as<DecompileAnalysisOutput>().decomp.text.find("restored_reader(NativePlayerPtr native_player)") != std::string::npos);
    CHECK(asyncFirst.as<DecompileAnalysisOutput>().decomp.text.find("native_player->hitpoints") != std::string::npos);
    CHECK(asyncSecond.as<DecompileAnalysisOutput>().decomp.text.find("native_player->hitpoints") != std::string::npos);
    CHECK(asyncGlobal.as<DecompileAnalysisOutput>().decomp.text.find("restored_player->hitpoints") != std::string::npos);
    CHECK(asyncCall.as<DecompileAnalysisOutput>().decomp.text.find("restored_reader(") != std::string::npos);
    std::printf("Native persistent types: real Zydis operands, disk reload, two shared consumers, global/call renames and Binary View worker checked\n");
}
