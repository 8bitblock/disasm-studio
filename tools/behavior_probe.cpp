// Read-only diagnostic for the production behavior analyzer. No game-specific
// addresses, field names, signatures, or executable-name recognition.
#include "Core/BehaviorEvidence.h"
#include "Core/BinaryFile.h"
#include "Core/FunctionAnalyzer.h"
#include "Core/XrefIndex.h"
#include "Core/Decompiler.h"
#include "Disasm/ZydisDisassembler.h"
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <limits>

int main(int argc, char** argv) {
    using namespace ds;
    if (argc < 3) {
        std::puts("usage: behavior_probe <native image> <entity query> [function VA in hex]");
        return 2;
    }
    BinaryFile image;
    if (!image.load(argv[1])) {
        std::fprintf(stderr, "load: %s\n", image.loadErrorText().c_str());
        return 1;
    }
    if (image.machine() != MachineArch::X86 && image.machine() != MachineArch::X64) {
        std::fputs("Behavior tracing currently supports x86/x64 images.\n", stderr);
        return 2;
    }
    const Arch arch = image.machine() == MachineArch::X86 ? Arch::X86 : Arch::X64;
    ZydisDisassembler decoder(arch);
    if (!decoder.ready()) return 1;
    const auto started = std::chrono::steady_clock::now();
    FunctionAnalyzer analyzer;
    BehaviorTraceRequest request;
    request.entity = argv[2];
    request.functions = analyzer.analyze(image, decoder, arch);
    auto xrefs = std::make_shared<XrefIndex>();
    XrefBuildLimits limits;
    limits.immediateTargetMapped = [&](uint64_t va) {
        size_t available = 0;
        return image.ptrFromVA(va, available) && available;
    };
    for (const auto& section : image.sections()) {
        if (!section.executable || section.virtualAddress > UINT64_MAX - image.imageBase()) continue;
        const uint64_t va = image.imageBase() + section.virtualAddress;
        size_t available = 0;
        const auto* data = image.ptrFromVA(va, available);
        if (!data) continue;
        const auto length = static_cast<size_t>(std::min<uint64_t>(available, section.rawSize));
        if (!BuildXrefInto(*xrefs, data, length, va, decoder, nullptr, {}, limits)) break;
    }
    FinalizeXrefIndex(*xrefs);
    request.xrefs = xrefs;
    // Diagnostic evidence only: show actual matching string references before
    // invoking the analyzer, without supplying any additional semantic facts.
    for (const auto& [target, sources] : xrefs->toTarget) {
        size_t available = 0;
        const auto* bytes = image.ptrFromVA(target, available);
        if (!bytes) continue;
        std::string text;
        for (size_t i = 0; i < std::min<size_t>(available, 64) && bytes[i] >= 32 && bytes[i] <= 126; ++i)
            text += static_cast<char>(bytes[i]);
        if (text.find(request.entity) == std::string::npos) continue;
        std::printf("string %llX %s refs=%zu", static_cast<unsigned long long>(target), text.c_str(), sources.size());
        for (size_t i = 0; i < std::min<size_t>(sources.size(), 8); ++i)
            std::printf(" %llX", static_cast<unsigned long long>(sources[i]));
        std::putchar('\n');
        if (std::getenv("DS_BEHAVIOR_DIAGNOSTIC")) for (uint64_t source : sources) {
            for (const auto& function : request.functions) {
                bool owns = source >= function.address && source - function.address < function.size;
                for (const auto& chunk : function.chunks) owns |= source >= chunk.address && source - chunk.address < chunk.size;
                if (!owns) continue;
                size_t count = 0; const auto* body = image.ptrFromVA(function.address, count);
                std::printf("owner %llX size=%u chunks=%zu\n", static_cast<unsigned long long>(function.address), function.size, function.chunks.size());
                const auto graph = BuildCFG(body, std::min<size_t>(count, function.size), function.address, decoder, 4096);
                const auto ir = BuildNormalizedDecompilerIR(graph, {arch, arch == Arch::X86 ? DecompileABI::X86Cdecl : DecompileABI::Win64});
                for (const auto& block : ir.blocks) for (const auto& operation : block.operations) {
                    if (operation.machine.sourceVA > source + 10) continue;
                    std::printf("  %llX %s ops=%zu unknownReg=%d memory=%u\n", static_cast<unsigned long long>(operation.machine.sourceVA), operation.machine.instructionText.c_str(), operation.machine.operands.size(), operation.machine.unknownRegisterEffects, operation.memoryInput);
                    for (const auto& binding : operation.registers)
                        std::printf("    %s %u:%u in=%u out=%u partial=%d\n", binding.slice.storage.c_str(), binding.slice.offsetBits, binding.slice.widthBits, binding.input, binding.output, binding.preservesUnwrittenBits);
                }
                break;
            }
        }
    }
    if (argc > 3) {
        char* end = nullptr;
        request.functionVA = std::strtoull(argv[3], &end, 16);
        if (!end || *end) return 2;
        request.functionVAValid = true;
    }
    auto report = BuildBehaviorEvidence(image, decoder, arch, request);
    std::printf("functions=%zu xrefs=%zu valid=%d complete=%d operations=%zu subjects=%zu candidates=%zu\n%s\n",
        request.functions.size(), xrefs->edgeCount(), report.valid, report.complete,
        report.operations.size(), report.subjects.size(), report.candidates.size(), report.status.c_str());
    for (const auto& subject : report.subjects)
        std::printf("subject %llX: %s -> %s; %s\n", static_cast<unsigned long long>(subject.instructionVA),
            subject.entity.c_str(), BehaviorFieldText(subject.field).c_str(), subject.evidence.c_str());
    for (const auto& candidate : report.candidates)
        std::printf("candidate %llX: %s exact=%d complete=%d; %s\n",
            static_cast<unsigned long long>(candidate.functionVA), candidate.suggestedName.c_str(),
            candidate.exactOperation, candidate.complete, candidate.evidence.c_str());
    for (const auto& limitation : report.limitations) std::printf("scope: %s\n", limitation.c_str());
    const auto elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
    std::printf("elapsed=%.3fs\n", elapsed);
    return report.valid && !report.cancelled ? 0 : 1;
}
