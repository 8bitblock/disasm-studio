#include "GameKnowledge.h"
#include "AnalysisJobs.h"
#include "BinaryFile.h"
#include "SigMatch.h"
#include "../Disasm/IDisassembler.h"
#include <array>
#include <cstring>
#include <limits>

namespace ds {
namespace {
constexpr std::array<const char*, 3> kPatterns{
    "A1 ?? ?? ?? ?? 8B 80 B8 07 00 00 C3",
    "8B 87 B8 07 00 00 3B C3 74 ?? 8B 80 54 01 00 00 83 78 04 05",
    "8B 96 28 01 00 00 88 86 A9 00 00 00 39 9C 96 0C 02 00 00 0F 8E ?? ?? ?? ?? 6A 0A 8B CE E8 ?? ?? ?? ??"
};
bool readWord(const BinaryFile& binary, uint64_t va, uint32_t& word) {
    size_t available = 0;
    const auto* data = binary.ptrFromVA(va, available);
    if (!data || available < 4) return false;
    std::memcpy(&word, data, 4);
    return true;
}
std::string uniqueName(const TypeRegistry& registry, const std::string& base) {
    std::string name = base;
    for (size_t suffix = 2; suffix <= kMaxTypeDefinitions + 2; ++suffix) {
        bool found = false;
        for (const auto& type : registry.types) if (type.name == name) { found = true; break; }
        if (!found) return name;
        name = base + "_" + std::to_string(suffix);
    }
    return {};
}
}

GameKnowledgeReport RecognizeGameKnowledge(const BinaryFile& binary,
    IDisassembler& decoder, const std::vector<FuncResult>& functions,
    const TypeRegistry& types, const std::function<bool()>& cancelled) {
    GameKnowledgeReport report;
    report.sourceRevision = binary.imageRevision();
    report.typeDigest = TypeRegistryDigest(types);
    report.title = "Peggle Zen charge fields";
    report.status = "No supported game layout matched the checked executable signatures.";
    if (binary.machine() != MachineArch::X86 || binary.format() != BinFormat::PE32) return report;
    std::array<SigPattern, 3> patterns;
    for (size_t i = 0; i < patterns.size(); ++i) ParseSignature(kPatterns[i], patterns[i]);
    std::array<std::vector<uint64_t>, 3> matches;
    constexpr size_t byteLimit = 64u * 1024u * 1024u;
    constexpr size_t chunkSize = 64u * 1024u;
    size_t total = 0;
    for (const auto& section : binary.sections()) {
        if (!section.executable) continue;
        if (section.virtualAddress > UINT64_MAX - binary.imageBase()) {
            report.complete = false; break;
        }
        const uint64_t base = binary.imageBase() + section.virtualAddress;
        size_t available = 0;
        const auto* bytes = binary.ptrFromVA(base, available);
        const uint64_t expected = (std::min)(section.rawSize, section.virtualSize ? section.virtualSize : section.rawSize);
        if (expected && (!bytes || available < expected)) {
            report.complete = false;
            report.status = "Executable backing is incomplete; signature uniqueness is not established.";
            return report;
        }
        const size_t length = static_cast<size_t>((std::min<uint64_t>)(available,
            expected));
        if (!bytes || !length) continue;
        if (length > byteLimit - total) { report.complete = false; break; }
        total += length;
        for (size_t offset = 0; offset < length; offset += chunkSize) {
            if (cancelled && cancelled()) {
                report.complete = false; report.status = "Game-field recognition cancelled."; return report;
            }
            const size_t owned = (std::min)(chunkSize, length - offset);
            for (size_t p = 0; p < patterns.size(); ++p) {
                if (matches[p].size() > 1) continue;
                const size_t scan = (std::min)(length - offset, owned + patterns[p].size() - 1);
                const auto hits = FindAllMasked(bytes + offset, scan, patterns[p], 3);
                for (size_t hit : hits) if (hit < owned) {
                    const uint64_t va = base + offset + hit;
                    if (std::find(matches[p].begin(), matches[p].end(), va) == matches[p].end())
                        matches[p].push_back(va);
                }
            }
        }
    }
    if (!report.complete) {
        report.status = "Executable scan exceeded its 64 MiB bound; uniqueness is not established.";
        return report;
    }
    for (const auto& sites : matches) if (sites.size() != 1) return report;
    uint32_t global = 0, board1 = 0, board2 = 0, logic = 0, player = 0, charges = 0;
    if (!readWord(binary, matches[0][0] + 1, global) ||
        !readWord(binary, matches[0][0] + 7, board1) ||
        !readWord(binary, matches[1][0] + 2, board2) ||
        !readWord(binary, matches[1][0] + 12, logic) ||
        !readWord(binary, matches[2][0] + 2, player) ||
        !readWord(binary, matches[2][0] + 15, charges) ||
        board1 != 0x7b8 || board2 != board1 || logic != 0x154 || player != 0x128 || charges != 0x20c)
        return report;
    size_t globalAvailable = 0;
    if (!binary.ptrFromVA(global, globalAvailable) || globalAvailable < 4) return report;
    const uint64_t site = matches[2][0];
    const FuncResult* owner = nullptr;
    uint64_t chunkStart = 0;
    for (const auto& function : functions) {
        if (function.ownershipTruncated) continue;
        auto check = [&](uint64_t start, uint64_t size) {
            if (site < start || site - start >= size || patterns[2].size() > size - (site - start)) return true;
            if (owner && owner != &function) return false;
            owner = &function; chunkStart = start; return true;
        };
        if (function.chunks.empty()) { if (!check(function.address, function.size)) return report; }
        else for (const auto& chunk : function.chunks) if (!check(chunk.address, chunk.size)) return report;
    }
    if (!owner || site - chunkStart > 65536) {
        report.status = "Signatures match, but an exact owned function is needed before applying field names.";
        return report;
    }
    // Prove the signature starts at a decoder boundary from this owned chunk.
    uint64_t cursor = chunkStart;
    while (cursor <= site) {
        if (cancelled && cancelled()) { report.complete = false; report.status = "Recognition cancelled."; return report; }
        size_t available = 0;
        const auto* data = binary.ptrFromVA(cursor, available);
        Instruction instruction;
        if (!data || !decoder.decodeOne(data, (std::min<size_t>)(available, 15), cursor, instruction) ||
            !instruction.length || instruction.length > UINT64_MAX - cursor) return report;
        if (cursor == site) {
            if (instruction.mnemonic != "mov" || instruction.length != 6) return report;
            break;
        }
        cursor += instruction.length;
    }
    if (cursor != site) return report;
    report.proposedTypes = types;
    auto& proposed = report.proposedTypes;
    TypeDefinition scalar; scalar.id = NextTypeId(proposed); scalar.name = uniqueName(proposed, "PeggleInt32");
    scalar.kind = TypeKind::Integer; scalar.sizeBytes = 4; scalar.signedValue = true;
    proposed.types.push_back(scalar);
    TypeDefinition array; array.id = NextTypeId(proposed); array.name = uniqueName(proposed, "PegglePlayerCharges");
    array.kind = TypeKind::Array; array.targetType = scalar.id; array.count = 2; array.sizeBytes = 8;
    proposed.types.push_back(array);
    TypeDefinition object; object.id = NextTypeId(proposed); object.name = uniqueName(proposed, "PeggleLogic");
    object.kind = TypeKind::Structure; object.sizeBytes = 0x214;
    FieldId field = NextFieldId(proposed);
    if (!field || field == UINT64_MAX) return report;
    object.fields = {{field, "current_player", scalar.id, player}, {field + 1, "zen_charges", array.id, charges}};
    proposed.types.push_back(object);
    TypeDefinition pointer; pointer.id = NextTypeId(proposed); pointer.name = uniqueName(proposed, "PeggleLogicPtr");
    pointer.kind = TypeKind::Pointer; pointer.targetType = object.id; pointer.sizeBytes = 4;
    proposed.types.push_back(pointer);
    TypeBinding binding; binding.id = NextTypeBindingId(proposed); binding.functionVA = owner->address;
    binding.kind = TypeBindingKind::RegisterValue; binding.location = "esi"; binding.typeId = pointer.id;
    binding.name = "logic"; binding.definitionVA = site; binding.definitionValid = true;
    for (const auto& existing : types.bindings) {
        if (existing.functionVA == binding.functionVA && existing.kind == binding.kind &&
            existing.location == binding.location && existing.definitionValid == binding.definitionValid &&
            existing.definitionVA == binding.definitionVA) {
            report.proposedTypes = {};
            report.status = "This site already has a register binding. Existing analyst metadata is preserved.";
            return report;
        }
    }
    proposed.bindings.push_back(binding);
    std::string error;
    if (!ValidateTypeRegistry(proposed, &error)) {
        report.proposedTypes = {}; report.status = "Cannot add recognized fields: " + error; return report;
    }
    report.consumerVA = site; report.functionVA = owner->address; report.matched = true;
    report.status = "Three independent signatures match the inspected Peggle layout. Review and apply the field names.";
    report.evidence = {
        "Unique executable Board getter, object-layout path, and Zen consumer signatures agree.",
        "The supported layout reads current_player at Logic + 0x128 and a 32-bit per-player zen_charges array at Logic + 0x20C.",
        "The logic pointer binding starts at the matched ESI consumer instruction and follows only proved value lineage.",
        "Field meanings come from the inspected Peggle helper profile; this scan does not observe gameplay or prove a shot activated."
    };
    return report;
}
} // namespace ds
