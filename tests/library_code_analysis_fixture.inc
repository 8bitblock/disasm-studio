// Production Zydis discovery/classification/naming at a real FILE entry, with
// heuristic names disabled. Includes both authored and installed CRT bodies;
// the latter contain multiple returns and internal alignment gaps.
static void checkLibraryCodeAnalysisProductionUi(const std::string& rootPath) {
    const auto signatures = BuiltinLibraryCodeSignatures();
    size_t recognized = 0;
    for (size_t index = 0; index < signatures.size(); ++index) {
        const auto& signature = signatures[index];
        const std::string path = rootPath + ".library.analysis." + std::to_string(index) + ".raw";
        { std::ofstream file(path, std::ios::binary);
          file.write(reinterpret_cast<const char*>(signature.bytes.data()), signature.bytes.size()); }
        AppContext ctx;
        featureLoadRaw(ctx, path);
        if (signature.arch != ctx.staticArch())
            CHECK(ctx.setStaticDecoderConfiguration(Engine::Zydis, signature.arch));
        ctx.staticAnalysis().cancelAndWaitIdle();
        auto analyze = [&] {
            return AnalyzeFunctionsNamed(ctx.staticBinary(), *ctx.staticDisassembler(), {}, false,
                ctx.staticDecoderConfig());
        };
        auto result = analyze();
        auto entry = std::find_if(result.functions.begin(), result.functions.end(),
            [](const FuncResult& function) { return function.address == 0; });
        const bool matched = entry != result.functions.end() && entry->libraryMatched &&
            entry->name == signature.functionName;
        if (!matched) {
            std::printf("Library production miss: %s / %s: %s\n", signature.functionName.c_str(),
                signature.variant.c_str(), result.summary.c_str());
            if (entry != result.functions.end()) {
                std::printf("  entry size=%u truncated=%d chunks=%zu name=%s\n", entry->size,
                    entry->ownershipTruncated ? 1 : 0, entry->chunks.size(), entry->name.c_str());
                for (const auto& chunk : entry->chunks)
                    std::printf("  chunk 0x%llX+%u\n", static_cast<unsigned long long>(chunk.address), chunk.size);
            }
        }
        CHECK(matched);
        if (matched) {
            ++recognized;
            CHECK(entry->guessed); // visibly attributed, not an authoritative loader symbol
            CHECK(!entry->isExport);
            CHECK(entry->reason.find("FILE body signature") != std::string::npos);
            CHECK(entry->reason.find(signature.abi) != std::string::npos);
        }

        // Whole-function attribution retires after a real FILE mutation even
        // when the function's entry and selected architecture stay unchanged.
        if (index == 0 || !signature.sourceHash.empty()) {
            const uint8_t changed = uint8_t(signature.bytes.front() ^ 1);
            CHECK(ctx.writeStaticImage(0, &changed, 1) == 1);
            auto patched = analyze();
            auto patchedEntry = std::find_if(patched.functions.begin(), patched.functions.end(),
                [](const FuncResult& function) { return function.address == 0; });
            CHECK(patchedEntry == patched.functions.end() || !patchedEntry->libraryMatched);
            CHECK(ctx.writeStaticImage(0, signature.bytes.data(), 1) == 1);
            auto restored = analyze();
            auto restoredEntry = std::find_if(restored.functions.begin(), restored.functions.end(),
                [](const FuncResult& function) { return function.address == 0; });
            CHECK(restoredEntry != restored.functions.end() && restoredEntry->libraryMatched &&
                restoredEntry->name == signature.functionName);
        }
        ctx.staticAnalysis().cancelAndWaitIdle();
        std::remove(path.c_str());
    }
    CHECK(recognized == signatures.size());
    std::printf("Library code production analysis: %zu/%zu complete bodies recognized with Guess off\n",
        recognized, signatures.size());

    // File/section backing is independently authoritative: a candidate missing
    // its final return cannot borrow bytes beyond the end of its raw section.
    const auto& signature = signatures.front();
    const std::string shortPath = rootPath + ".library.analysis.truncated.raw";
    { std::ofstream file(shortPath, std::ios::binary);
      file.write(reinterpret_cast<const char*>(signature.bytes.data()), signature.bytes.size() - 1); }
    AppContext truncatedCtx;
    featureLoadRaw(truncatedCtx, shortPath);
    CHECK(truncatedCtx.setStaticDecoderConfiguration(Engine::Zydis, signature.arch));
    truncatedCtx.staticAnalysis().cancelAndWaitIdle();
    auto truncated = AnalyzeFunctionsNamed(truncatedCtx.staticBinary(), *truncatedCtx.staticDisassembler(), {},
        false, truncatedCtx.staticDecoderConfig());
    CHECK(std::none_of(truncated.functions.begin(), truncated.functions.end(),
        [](const FuncResult& function) { return function.libraryMatched; }));
    truncatedCtx.staticAnalysis().cancelAndWaitIdle();
    std::remove(shortPath.c_str());
}
