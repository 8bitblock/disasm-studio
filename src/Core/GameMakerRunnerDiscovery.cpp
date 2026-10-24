#include "GameMakerRunnerDiscovery.h"
#include "SigMatch.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <optional>

namespace ds {
namespace {
using Field = GmlRunnerField;
using Kind = GmlRunnerCaptureKind;
using Status = GmlRunnerDiscoveryStatus;

constexpr size_t kFieldCount = static_cast<size_t>(Field::Count);
constexpr uint32_t kSectionExecute = 0x20000000;
constexpr uint32_t kMaximumSections = 96;

constexpr GmlRunnerCapture site(Field field, uint16_t offset, uint16_t end) {
    return {Kind::HookSite, field, offset, end, 0};
}
constexpr GmlRunnerCapture rip(Field field, uint16_t offset, uint16_t end, int32_t addend = 0) {
    return {Kind::RipTarget, field, offset, end, addend};
}
constexpr GmlRunnerCapture call(Field field, uint16_t offset, uint16_t end) {
    return {Kind::CallTarget, field, offset, end, 0};
}

// Each comment names the unique match RVA in the Nubby build 25109973 runner.
constexpr GmlRunnerSignature kNubbyDerived[] {
    // 0x285c60 normal interpreter entry. The prolog (seven pushes, sub rsp,0x450)
    // stays concrete: it is the native frame kNubbyDispatchRelayUnwind describes.
    {"interpreter entry",
     "48 89 54 24 10 48 89 4C 24 08 53 56 57 41 54 41 55 41 56 41 57 48 81 EC 50 04 00 00 "
     "48 8B D9 4C 8B E9 48 89 4C 24 28 FF 05 ?? ?? ?? ?? 48 8B 79 58",
     {site(Field::InterpreterEntry, 0, 5)}, 1},
    // 0x285e03: loads the context PC (+0x8c), then stores it (+0x9c) at the hook site.
    {"instruction dispatch",
     "41 8B 8D 8C 00 00 00 4C 8B 5C 24 20 4C 8D 0D ?? ?? ?? ?? 89 8B 9C 00 00 00 4C 63 C1 "
     "4C 03 43 50 45 8B 10 49 83 C0 04 B8 04 00 00 00 41 0F BA E2 1E 73 11",
     {site(Field::InstructionDispatch, 19, 25)}, 1},
    // 0xeccd0 shared CInstance constructor.
    {"instance constructor",
     "48 89 5C 24 10 48 89 74 24 18 48 89 4C 24 08 57 48 83 EC 40 0F 29 74 24 30 0F 29 7C 24 20 "
     "41 8B D9 0F 28 FA 0F 28 F1 48 8B F9 8B 15 ?? ?? ?? ?? 33 F6 48 89 71 10 48 89 71 18 "
     "48 89 71 20 48 C7 81 80 00 00 00 FF FF FF 00",
     {site(Field::InstanceConstructor, 0, 5)}, 1},
    // 0xed0a0 CInstance destructor; it first restores the CInstance vtable.
    {"instance destructor",
     "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 48 8B D9 48 8D 05 ?? ?? ?? ?? 48 89 01 "
     "E8 ?? ?? ?? ?? 48 8B BB 98 00 00 00 33 F6 48 85 FF",
     {site(Field::InstanceDestructor, 0, 5), rip(Field::InstanceVtable, 21, 25)}, 2},
    // 0x285af1 context constructor: a null IDE debugger object selects the normal
    // interpreter, so that call target cross-checks the entry signature.
    {"interpreter selection",
     "49 8B D5 48 8D 4C 24 30 48 83 3D ?? ?? ?? ?? 00 75 07 E8 ?? ?? ?? ?? EB 09 45 33 C0 "
     "E8 ?? ?? ?? ??",
     {rip(Field::DebuggerObject, 11, 16), call(Field::InterpreterEntry, 19, 23)}, 2},
    // 0x1260a0 name-table append: count (+0), static extent (+4), names (+8).
    {"variable name table",
     "40 53 48 83 EC 20 8B 05 ?? ?? ?? ?? 48 8B DA 44 8B 05 ?? ?? ?? ?? 44 3B C0 75 20 "
     "8D 04 40 83 C0 02 48 8D 0D ?? ?? ?? ?? 99 2B C2 D1 F8 8B D0 E8 ?? ?? ?? ?? "
     "44 8B 05 ?? ?? ?? ?? 48 8B 05 ?? ?? ?? ?? 49 63 C8 48 89 1C C8",
     {rip(Field::VariableNameCount, 8, 12), rip(Field::VariableNameCount, 18, 22, 4),
      rip(Field::VariableNameCount, 36, 40), rip(Field::VariableNames, 62, 66)}, 4},
    // 0x273a10: 0x186a0 is 100000, the first static runtime variable id.
    {"modern name flag",
     "48 83 EC 08 81 FA A0 86 01 00 0F 8C ?? ?? ?? ?? 80 3D ?? ?? ?? ?? 00",
     {rip(Field::ModernNamesFlag, 18, 23)}, 1},
    // 0xeb890 YYObject destructor: restores the vtable, then tests the variable map (+0x48).
    {"object destructor",
     "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 41 56 41 57 48 83 EC 20 4C 8B F1 "
     "48 8D 05 ?? ?? ?? ?? 48 89 01 45 33 FF 4C 39 79 48 0F 84",
     {rip(Field::ObjectVtable, 30, 34)}, 1},
    // 0x26c80 raw-ID lookup: ID & mask (+8) selects a bucket (+0); node ID +0x10, next +8.
    {"instance registry lookup",
     "85 C9 78 2E 48 63 15 ?? ?? ?? ?? 48 63 C1 48 23 D0 48 8B 05 ?? ?? ?? ?? 48 03 D2 "
     "48 8B 04 D0 48 85 C0 74 0E 39 48 10 74 0C 48 8B 40 08 48 85 C0 75 F2 33 C0",
     {rip(Field::InstanceRegistry, 7, 11, 8), rip(Field::InstanceRegistry, 20, 24)}, 2},
    // 0x286b8c: loads the global object and tests its variable map (+0x48).
    {"global object map test",
     "84 DB 0F 84 ?? ?? ?? ?? 4C 8B 0D ?? ?? ?? ?? 4D 85 C9 0F 84 ?? ?? ?? ?? 49 39 69 48 0F 84",
     {rip(Field::GlobalObject, 11, 15)}, 1},
    // 0x272a5f CCode constructor: installs the vtable, then clears the blob (+0x68),
    // stores the index (+0x88) and clears the compiled-code (+0x90) and entry (+0x9c) fields.
    {"code constructor",
     "48 8B D9 33 ED 48 89 70 18 48 8D 05 ?? ?? ?? ?? C6 81 98 00 00 00 00 48 89 01 8B F2 8B C2 "
     "48 89 69 68 0F BA F0 1F 48 89 69 70 40 38 2D ?? ?? ?? ?? 89 81 88 00 00 00 "
     "48 89 A9 90 00 00 00 48 89 A9 B0 00 00 00 48 89 A9 9C 00 00 00",
     {rip(Field::CodeVtable, 12, 16)}, 1},
};

constexpr std::string_view kFieldNames[kFieldCount] {
    "interpreter entry", "instruction dispatch", "instance constructor", "instance destructor",
    "debugger object", "global object", "variable names", "variable name count",
    "modern names flag", "instance vtable", "object vtable", "instance registry", "code vtable"
};
// Bytes a reader consumes at a data field's RVA under the adapter's layout.
uint32_t dataWidth(Field field, const GmlRunnerLayout& layout) noexcept {
    switch (field) {
    case Field::ModernNamesFlag: return 1;
    case Field::VariableNameCount: return (std::max)(layout.names.count, layout.names.extent) + 4u;
    case Field::InstanceRegistry: return layout.registry.bytes;
    default: return 8;
    }
}

bool isSite(Field field) noexcept { return field <= Field::InstanceDestructor; }

const GmlRunnerHookSite* adapterSite(const GmlRunnerProfile& profile, Field field) noexcept {
    switch (field) {
    case Field::InterpreterEntry: return &profile.interpreterEntry;
    case Field::InstructionDispatch: return &profile.instructionDispatch;
    case Field::InstanceConstructor: return &profile.instanceConstructor;
    case Field::InstanceDestructor: return &profile.instanceDestructor;
    default: return nullptr;
    }
}
GmlRunnerHookSite* candidateSite(GmlRunnerProfile& profile, Field field) noexcept {
    return const_cast<GmlRunnerHookSite*>(adapterSite(profile, field));
}
uint32_t* dataField(GmlRunnerProfile& profile, Field field) noexcept {
    switch (field) {
    case Field::DebuggerObject: return &profile.debuggerObjectRva;
    case Field::GlobalObject: return &profile.globalObjectRva;
    case Field::VariableNames: return &profile.variableNamesRva;
    case Field::VariableNameCount: return &profile.variableNameCountRva;
    case Field::ModernNamesFlag: return &profile.modernNamesFlagRva;
    case Field::InstanceVtable: return &profile.instanceVtableRva;
    case Field::ObjectVtable: return &profile.objectVtableRva;
    case Field::InstanceRegistry: return &profile.instanceRegistryRva;
    case Field::CodeVtable: return &profile.codeVtableRva;
    default: return nullptr;
    }
}

template<class T> T readAt(std::span<const uint8_t> bytes, size_t offset) noexcept {
    T value{};
    std::memcpy(&value, bytes.data() + offset, sizeof(value));
    return value;
}
std::string hex(uint64_t value) {
    char text[24];
    std::snprintf(text, sizeof(text), "0x%llx", static_cast<unsigned long long>(value));
    return text;
}

struct Section {
    uint32_t rva = 0, virtualSpan = 0, rawOffset = 0, searchable = 0;
    bool executable = false;
};
struct Image {
    uint32_t imageSize = 0;
    std::vector<Section> sections;
    const Section* containing(uint64_t rva, uint64_t width) const noexcept {
        for (const auto& section : sections)
            if (rva >= section.rva && width <= section.virtualSpan && rva - section.rva <= section.virtualSpan - width)
                return &section;
        return nullptr;
    }
};

bool parseImage(std::span<const uint8_t> file, Image& image, std::string& error) {
    if (file.size() < 0x40 || readAt<uint16_t>(file, 0) != 0x5a4d) { error = "The file is not a PE image."; return false; }
    const uint32_t nt = readAt<uint32_t>(file, 0x3c);
    if (nt < 0x40 || nt > 1024 * 1024 || file.size() < size_t(nt) + 24 || readAt<uint32_t>(file, nt) != 0x4550) {
        error = "The PE header is missing or out of bounds."; return false;
    }
    if (readAt<uint16_t>(file, nt + 4) != 0x8664) { error = "The runner is not an x64 image."; return false; }
    const uint32_t sectionCount = readAt<uint16_t>(file, nt + 6);
    const uint32_t optionalSize = readAt<uint16_t>(file, nt + 20);
    const size_t optional = size_t(nt) + 24;
    if (optionalSize < 60 || file.size() < optional + optionalSize || readAt<uint16_t>(file, optional) != 0x20b) {
        error = "The runner optional header is not PE32+."; return false;
    }
    image.imageSize = readAt<uint32_t>(file, optional + 56);
    const size_t table = optional + optionalSize;
    if (!sectionCount || sectionCount > kMaximumSections || file.size() < table + size_t(sectionCount) * 40) {
        error = "The runner section table is empty, oversized or truncated."; return false;
    }
    for (uint32_t i = 0; i < sectionCount; ++i) {
        const size_t header = table + size_t(i) * 40;
        const uint32_t virtualSize = readAt<uint32_t>(file, header + 8);
        const uint32_t rva = readAt<uint32_t>(file, header + 12);
        const uint32_t rawSize = readAt<uint32_t>(file, header + 16);
        const uint32_t rawOffset = readAt<uint32_t>(file, header + 20);
        const uint32_t characteristics = readAt<uint32_t>(file, header + 36);
        Section section;
        section.rva = rva;
        section.virtualSpan = virtualSize ? virtualSize : rawSize;
        section.rawOffset = rawOffset;
        section.searchable = (std::min)(rawSize, section.virtualSpan);
        section.executable = (characteristics & kSectionExecute) != 0;
        if (uint64_t(rva) + section.virtualSpan > image.imageSize ||
            (rawSize && uint64_t(rawOffset) + rawSize > file.size())) {
            error = "A runner section lies outside the image or the file."; return false;
        }
        // Ascending, non-overlapping sections make every RVA's owner unambiguous.
        if (!image.sections.empty() &&
            uint64_t(image.sections.back().rva) + image.sections.back().virtualSpan > rva) {
            error = "Runner sections overlap or are out of order."; return false;
        }
        image.sections.push_back(section);
    }
    return true;
}

struct ParsedSignature {
    const GmlRunnerSignature* definition = nullptr;
    SigPattern pattern;
};
bool parseSignature(const GmlRunnerSignature& definition, ParsedSignature& output, std::string& error) {
    const auto invalid = [&](const char* reason) {
        error = "Signature '" + std::string(definition.name) + "' is invalid: " + reason;
        return false;
    };
    output.definition = &definition;
    if (definition.name.empty() || !ParseSignature(std::string(definition.pattern), output.pattern) || output.pattern.empty())
        return invalid("the pattern does not parse.");
    if (!definition.captureCount || definition.captureCount > kGmlMaxSignatureCaptures)
        return invalid("it has no captures or too many.");
    for (uint8_t i = 0; i < definition.captureCount; ++i) {
        const auto& capture = definition.captures[i];
        if (capture.field >= Field::Count || capture.offset >= capture.end || capture.end > output.pattern.size())
            return invalid("a capture lies outside the pattern.");
        if (capture.kind == Kind::HookSite) {
            const uint32_t length = capture.end - capture.offset;
            if (!isSite(capture.field) || length < 5 || length > 16)
                return invalid("a hook-site capture has the wrong field or length.");
            // A wildcard must never stand in for a displaced instruction.
            for (uint32_t b = capture.offset; b < capture.end; ++b)
                if (!output.pattern.mask[b]) return invalid("a hook-site capture covers wildcard bytes.");
        } else if (capture.kind == Kind::RipTarget || capture.kind == Kind::CallTarget) {
            if (capture.end - capture.offset < 4 || isSite(capture.field) != (capture.kind == Kind::CallTarget))
                return invalid("a reference capture has the wrong field or width.");
        } else {
            return invalid("a capture has an unknown kind.");
        }
    }
    return true;
}
} // namespace

std::string_view GmlRunnerFieldName(GmlRunnerField field) noexcept {
    return field < Field::Count ? kFieldNames[static_cast<size_t>(field)] : std::string_view("unknown field");
}
std::span<const GmlRunnerSignature> NubbyDerivedRunnerSignatures() noexcept { return kNubbyDerived; }

GmlRunnerDiscovery DiscoverGmlRunnerProfile(std::span<const uint8_t> file,
    const GmlRunnerProfile& adapter, std::span<const GmlRunnerSignature> signatures) {
    GmlRunnerDiscovery result;
    const auto finish = [&](Status status, std::string error) {
        result.status = status;
        result.error = std::move(error);
        result.profile = {};
        return std::move(result);
    };
    if (!ValidateGmlRunnerProfile(adapter) || !GmlRunnerProfilePinned(adapter))
        return finish(Status::InvalidAdapter, "Discovery requires a valid, hash-pinned compiled adapter.");
    Image image;
    std::string error;
    if (!parseImage(file, image, error)) return finish(Status::InvalidImage, error);
    if (signatures.empty()) return finish(Status::InvalidSignature, "No runner signatures were supplied.");
    std::vector<ParsedSignature> parsed(signatures.size());
    for (size_t i = 0; i < signatures.size(); ++i)
        if (!parseSignature(signatures[i], parsed[i], error)) return finish(Status::InvalidSignature, error);

    GmlRunnerProfile candidate;
    std::array<std::optional<uint32_t>, kFieldCount> values{};
    std::array<std::string_view, kFieldCount> sources{};
    struct CallCheck { Field field; uint32_t target; std::string_view signature; };
    std::vector<CallCheck> calls;
    Status failure = Status::Discovered;
    const auto reject = [&](Status status, std::string message) {
        if (failure == Status::Discovered) { failure = status; error = std::move(message); }
    };
    const auto vote = [&](Field field, uint32_t value, std::string_view signature) {
        auto& slot = values[static_cast<size_t>(field)];
        if (!slot) { slot = value; sources[static_cast<size_t>(field)] = signature; return; }
        if (*slot != value)
            reject(Status::Conflict, "Signature '" + std::string(signature) + "' places the " +
                std::string(GmlRunnerFieldName(field)) + " at " + hex(value) + ", but '" +
                std::string(sources[static_cast<size_t>(field)]) + "' placed it at " + hex(*slot) + ".");
    };

    result.signatures.reserve(parsed.size());
    for (const auto& signature : parsed) {
        const auto& definition = *signature.definition;
        GmlRunnerSignatureMatch match{definition.name};
        size_t matchRaw = 0;
        for (const auto& section : image.sections) {
            if (!section.executable || !section.searchable || match.matches >= 2) continue;
            const auto hits = FindAllMasked(file.data() + section.rawOffset, section.searchable, signature.pattern, 2);
            for (size_t hit : hits) {
                if (match.matches++ == 0) { match.rva = section.rva + uint32_t(hit); matchRaw = section.rawOffset + hit; }
                if (match.matches >= 2) break;
            }
        }
        result.signatures.push_back(match);
        if (match.matches != 1) {
            reject(match.matches ? Status::Ambiguous : Status::Missing,
                "Signature '" + std::string(definition.name) + (match.matches ?
                    "' matched more than one location; discovery requires exactly one." :
                    "' was not found in any executable section."));
            continue;
        }
        for (uint8_t c = 0; c < definition.captureCount; ++c) {
            const auto& capture = definition.captures[c];
            const std::string where = "Signature '" + std::string(definition.name) + "' ";
            if (capture.kind == Kind::HookSite) {
                const uint32_t length = capture.end - capture.offset;
                const auto& expected = *adapterSite(adapter, capture.field);
                auto& site = *candidateSite(candidate, capture.field);
                site.rva = match.rva + capture.offset;
                site.byteCount = length;
                std::memcpy(site.original.data(), file.data() + matchRaw + capture.offset, length);
                if (length != expected.byteCount || std::memcmp(site.original.data(), expected.original.data(), length))
                    reject(Status::IncompatibleSite, where + "found a " + std::string(GmlRunnerFieldName(capture.field)) +
                        " whose displaced instruction differs from the one the helper gates replay.");
                vote(capture.field, site.rva, definition.name);
                continue;
            }
            const int32_t displacement = readAt<int32_t>(file, matchRaw + capture.offset);
            const int64_t target = int64_t(match.rva) + capture.end + displacement - capture.addend;
            if (capture.kind == Kind::CallTarget) {
                const auto* section = target >= 0 ? image.containing(uint64_t(target), 1) : nullptr;
                if (!section || !section->executable) {
                    reject(Status::OutOfRange, where + "calls outside executable code (" + hex(uint64_t(target)) + ").");
                    continue;
                }
                calls.push_back({capture.field, uint32_t(target), definition.name});
                continue;
            }
            const uint32_t width = dataWidth(capture.field, adapter.layout);
            const auto* section = target > 0 ? image.containing(uint64_t(target), width) : nullptr;
            if (!section || section->executable) {
                reject(Status::OutOfRange, where + "places the " + std::string(GmlRunnerFieldName(capture.field)) +
                    " outside a non-executable section (" + hex(uint64_t(target)) + ").");
                continue;
            }
            vote(capture.field, uint32_t(target), definition.name);
        }
    }
    if (failure != Status::Discovered) return finish(failure, error);
    for (size_t f = 0; f < kFieldCount; ++f)
        if (!values[f])
            return finish(Status::Incomplete, "No signature captures the " +
                std::string(GmlRunnerFieldName(static_cast<Field>(f))) + ".");
    for (const auto& check : calls) {
        const uint32_t expected = *values[static_cast<size_t>(check.field)];
        if (check.target != expected)
            return finish(Status::Conflict, "Signature '" + std::string(check.signature) + "' calls " +
                hex(check.target) + ", but the " + std::string(GmlRunnerFieldName(check.field)) +
                " was found at " + hex(expected) + ".");
    }
    for (size_t f = 0; f < kFieldCount; ++f)
        if (auto* data = dataField(candidate, static_cast<Field>(f))) *data = *values[f];
    candidate.adapterId = adapter.adapterId;
    candidate.name = "Signature-discovered GameMaker x64 VM (unverified)";
    candidate.sha256 = {};
    candidate.imageSize = image.imageSize;
    candidate.capabilityMask = 0;
    candidate.layout = adapter.layout;
    const char* invalid = nullptr;
    if (!ValidateGmlRunnerProfile(candidate, &invalid))
        return finish(Status::OutOfRange, std::string("The discovered profile is inconsistent: ") + invalid + ".");
    result.profile = candidate;
    result.status = Status::Discovered;
    return result;
}

} // namespace ds
