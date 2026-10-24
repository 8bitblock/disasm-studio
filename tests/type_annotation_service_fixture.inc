// Immutable annotation transport and cache reuse are independent of UI state.
{
    struct TypedDisasm : StubDisasm {
        bool decodeOne(const uint8_t* data, size_t size, uint64_t va, Instruction& out) override {
            if (!data || !size) return false;
            out = {}; out.address = va; out.length = 1;
            if (*data == 1) { out.mnemonic = "mov"; out.operands = "rax, rcx"; }
            else if (*data == 2) { out.mnemonic = "mov"; out.operands = "eax, dword ptr [rax + 0x18]"; }
            else { out.mnemonic = "ret"; out.isRet = out.isBranch = true; }
            return true;
        }
    };
    const std::string typedPath = "ds_type_annotation_service.bin";
    const uint8_t bytes[] = {1, 2, 3, 1, 2, 3};
    { std::ofstream f(typedPath, std::ios::binary); f.write((const char*)bytes, sizeof(bytes)); }
    BinaryFile typedBinary;
    CHECK(typedBinary.loadRaw(typedPath, 0), "load typed worker fixture at VA zero");
    TypeRegistry registry;
    TypeDefinition integer; integer.id = 1; integer.name = "Health"; integer.sizeBytes = 4;
    TypeDefinition player; player.id = 2; player.name = "Player";
    player.kind = TypeKind::Structure; player.sizeBytes = 32;
    player.fields.push_back({1, "health", 1, 24});
    TypeDefinition pointer; pointer.id = 3; pointer.name = "PlayerPtr";
    pointer.kind = TypeKind::Pointer; pointer.sizeBytes = 8; pointer.targetType = 2;
    TypeDefinition signature; signature.id = 4; signature.name = "ReadHealth";
    signature.kind = TypeKind::Function; signature.sizeBytes = 0; signature.returnType = 1;
    signature.callingConvention = "win64"; signature.parameters.push_back({2, "player", 3, 0});
    registry.types = {integer, player, pointer, signature};
    registry.functions = {{0, 4}, {3, 4}};
    CHECK(ValidateTypeRegistry(registry), "worker annotation fixture is valid");
    AnalysisService typedService([](Engine, Arch) { return std::make_unique<TypedDisasm>(); }, 1);
    auto names = std::make_shared<DecompileNameMap>();
    (*names)[0] = "read_health"; (*names)[3] = "read_other_health";
    auto requestTyped = [&](uint64_t va, const TypeRegistry& types, uint64_t context) {
        typedService.requestDecompile({
            .source = {.binary = &typedBinary, .decoder = {Engine::Zydis, Arch::X64}, .epoch = typedService.epoch()},
            .region = {va, va + 3, true},
            .inputs = {.names = names, .typeRegistry = std::make_shared<const TypeRegistry>(types), .context = context}});
        AnalysisResult found;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
        while (std::chrono::steady_clock::now() < deadline && !found.has<DecompileAnalysisOutput>()) {
            AnalysisResult result;
            while (typedService.tryTakeBulk(result))
                if (result.has<DecompileAnalysisOutput>()) found = std::move(result);
            if (!found.has<DecompileAnalysisOutput>()) std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
        return found;
    };
    auto first = requestTyped(0, registry, 101);
    CHECK(first.has<DecompileAnalysisOutput>() && first.requestId == 101 &&
          first.as<DecompileAnalysisOutput>().decomp.text.find("player->health") != std::string::npos,
          "worker propagates explicit argument through register copy at VA zero");
    CHECK(!first.as<DecompileAnalysisOutput>().decomp.explicitTypeNames.empty(),
          "worker retains custom type names required by Python presentation");
    const auto beforeHit = typedService.progress();
    auto repeated = requestTyped(0, registry, 102);
    CHECK(repeated.as<DecompileAnalysisOutput>().decomp.text == first.as<DecompileAnalysisOutput>().decomp.text && repeated.requestId == 102 &&
          repeated.as<DecompileAnalysisOutput>().decomp.explicitTypeNames == first.as<DecompileAnalysisOutput>().decomp.explicitTypeNames &&
          typedService.progress().cacheHits > beforeHit.cacheHits,
          "identical annotations reuse cache with current publication context");
    registry.types[1].fields[0].name = "hitpoints";
    auto edited = requestTyped(0, registry, 103);
    auto other = requestTyped(3, registry, 104);
    CHECK(edited.as<DecompileAnalysisOutput>().decomp.text.find("player->hitpoints") != std::string::npos &&
          edited.as<DecompileAnalysisOutput>().decomp.text.find("player->health") == std::string::npos &&
          other.as<DecompileAnalysisOutput>().decomp.text.find("player->hitpoints") != std::string::npos,
          "one field edit updates both functions and prevents stale cache reuse");
    (*names)[0] = "renamed_reader";
    auto renamed = requestTyped(0, registry, 105);
    CHECK(renamed.as<DecompileAnalysisOutput>().decomp.text.find("renamed_reader(") != std::string::npos,
          "function rename and persistent annotations coexist in worker output");
    auto cleared = requestTyped(0, TypeRegistry{}, 106);
    CHECK(cleared.as<DecompileAnalysisOutput>().decomp.text.find("->hitpoints") == std::string::npos,
          "removing annotations cannot reuse typed cached output");
    typedService.cancelAndWaitIdle();
    std::remove(typedPath.c_str());
}
