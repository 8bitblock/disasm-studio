#include "GameMakerRunner.h"
#include <algorithm>
#include <cstring>
#include <initializer_list>

namespace ds {
namespace {
constexpr GmlRunnerLayout kNubbyLayout {
    .context = {.bytes = 0xb0, .nativeParent = 0x08, .operandBuffer = 0x10, .localObject = 0x20,
                .self = 0x28, .other = 0x30, .code = 0x38, .arguments = 0x40, .argumentCount = 0x48,
                .bytecodeBase = 0x50, .anchor = 0x58, .blob = 0x60, .operandCapacity = 0x88,
                .pc = 0x8c, .logicalDepth = 0x94, .bytecodeLength = 0x98},
    .code = {.bytes = 0xb8, .kind = 0x10, .blob = 0x68, .name = 0x80, .index = 0x88,
             .compiledCode = 0x90, .entryOffset = 0x9c, .localsCount = 0xa0, .argumentsCount = 0xa4,
             .kindMin = 1, .kindMax = 2},
    .blob = {.bytes = 0x30, .length = 0x08, .bytecode = 0x18},
    .callRecord = {.bytes = 0x78, .magic = 0x00, .returnPc = 0x04, .argumentCount = 0x0c,
                   .previousAnchorDistance = 0x10, .argumentsDistance = 0x18, .self = 0x20,
                   .other = 0x28, .code = 0x30, .blob = 0x38, .localObject = 0x60,
                   .magicValue = 0xaabbccdd},
    .object = {.bytes = 0x88, .directValues = 0x08, .variableMap = 0x48, .variableCapacity = 0x5c,
               .type = 0x7c, .instanceNumber = 0xbc, .objectIndex = 0xc0, .instanceType = 1},
    .variableMap = {.bytes = 0x18, .capacity = 0x00, .count = 0x04, .mask = 0x08, .entries = 0x10,
                    .entryBytes = 0x10, .entryValue = 0x00, .entryId = 0x08, .entryHash = 0x0c},
    .registry = {.bytes = 0x10, .buckets = 0x00, .mask = 0x08, .count = 0x0c, .bucketBytes = 0x10,
                 .bucketHead = 0x00, .bucketTail = 0x08, .nodeBytes = 0x20, .nodePrevious = 0x00,
                 .nodeNext = 0x08, .nodeId = 0x10, .nodeObject = 0x18},
    .names = {.count = 0x00, .extent = 0x04, .firstStaticId = 100000},
    .values = {.realTag = 0, .int32Tag = 7, .int64Tag = 10, .booleanTag = 13,
               .booleanEncoding = GmlBooleanEncoding::Float64},
};
// Append new adapters; never reorder. MatchGameMakerRunner returns a pointer into
// this table, and a live session retains it for the life of the process.
constexpr GmlRunnerProfile kProfiles[] { {
    .adapterId = 1,
    .name = "Nubby's Number Factory x64 VM (Steam build 25109973)",
    .sha256 = "5664918ea125b0d1d763d51fe84ce10ef974dab8ded1014026ffda69fb433f1e",
    .imageSize = 0x00a6f000,
    .interpreterEntry = {0x285c60, 5, {0x48, 0x89, 0x54, 0x24, 0x10}},
    .instructionDispatch = {0x285e16, 6, {0x89, 0x8b, 0x9c, 0x00, 0x00, 0x00}},
    .debuggerObjectRva = 0x749768,
    .globalObjectRva = 0x76ca40,
    .variableNamesRva = 0xa1d970,
    .variableNameCountRva = 0xa1d968,
    .modernNamesFlagRva = 0x75981b,
    .instanceVtableRva = 0x5e32f0,
    .objectVtableRva = 0x5e3340,
    .codeVtableRva = 0x633800,
    .instanceRegistryRva = 0x73dad0,
    .instanceConstructor = {0xeccd0, 5, {0x48, 0x89, 0x5c, 0x24, 0x10}},
    .instanceDestructor = {0xed0a0, 5, {0x48, 0x89, 0x5c, 0x24, 0x08}},
    .capabilityMask =
        GmlCapabilityBit(GmlRunnerCapability::InstructionStops)|GmlCapabilityBit(GmlRunnerCapability::CallAwareSteps)|
        GmlCapabilityBit(GmlRunnerCapability::Frames)|GmlCapabilityBit(GmlRunnerCapability::Globals)|
        GmlCapabilityBit(GmlRunnerCapability::Instances)|GmlCapabilityBit(GmlRunnerCapability::Locals)|
        GmlCapabilityBit(GmlRunnerCapability::NumericEdits),
    .layout = kNubbyLayout,
    .dispatchRelayUnwindBytes = kGmlRunnerRelayUnwindBytes,
    .dispatchRelayUnwind = kNubbyDispatchRelayUnwind,
} };
constexpr const GmlRunnerProfile& kNubby = kProfiles[0];
constexpr uint32_t kKnownCapabilities = GmlCapabilityBit(GmlRunnerCapability::ComplexEdits) * 2 - 1;
constexpr uint64_t kMaxUserAddress = 0x00007fffffffffffULL;
bool range(uint64_t address, size_t size) noexcept {
    return address >= 0x10000 && address <= kMaxUserAddress &&
        size && size <= kMaxUserAddress - address + 1;
}
template<class T> T field(const uint8_t* bytes, size_t offset) noexcept {
    T value{};
    std::memcpy(&value, bytes + offset, sizeof(value));
    return value;
}
bool spanIn(uint64_t address, size_t size, uint64_t begin, uint64_t end) noexcept {
    return address >= begin && address <= end && size <= end - address;
}
bool fail(const char** error, const char* text) noexcept {
    if (error) *error = text;
    return false;
}
struct Span { uint32_t offset, width; };
bool fits(uint32_t bytes, std::initializer_list<Span> spans) noexcept {
    if (!bytes || bytes > kGmlRunnerMaxRecordBytes) return false;
    for (const auto& span : spans)
        if (span.width > bytes || span.offset > bytes - span.width) return false;
    return true;
}
// Two separately placed 4-byte fields, read with one copy of their covering span.
struct PairSpan { uint32_t low = 0, bytes = 0; };
PairSpan pairSpan(uint32_t a, uint32_t b) noexcept {
    const uint32_t low = (std::min)(a, b);
    return {low, (std::max)(a, b) + 4 - low};
}
bool readPair(const GmlRunnerReader& reader, uint64_t address, uint32_t a, uint32_t b,
              uint32_t& first, uint32_t& second) noexcept {
    const auto span = pairSpan(a, b);
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if (span.bytes > sizeof(raw) || !reader.copy(address + span.low, raw, span.bytes)) return false;
    first = field<uint32_t>(raw, a - span.low);
    second = field<uint32_t>(raw, b - span.low);
    return true;
}
}

bool GmlRunnerReader::copy(uint64_t address, void* output, size_t size) const noexcept {
    return read && output && range(address, size) && read(owner, address, output, size);
}
std::span<const GmlRunnerProfile> GmlRunnerProfiles() noexcept { return kProfiles; }
const GmlRunnerProfile& NubbyGameMakerRunner() noexcept { return kNubby; }
const GmlRunnerProfile* MatchGameMakerRunner(std::string_view sha256) noexcept {
    for (const auto& profile : kProfiles) {
        if (!GmlRunnerProfilePinned(profile) || sha256.size() != profile.sha256.size()) continue;
        bool equal = true;
        for (size_t i = 0; equal && i < sha256.size(); ++i) {
            char c = sha256[i];
            if (c >= 'A' && c <= 'F') c = static_cast<char>(c + ('a' - 'A'));
            equal = c == profile.sha256[i];
        }
        if (equal) return &profile;
    }
    return nullptr;
}
const GmlRunnerProfile* FindGmlRunnerProfile(uint32_t adapterId) noexcept {
    if (!adapterId) return nullptr;
    for (const auto& profile : kProfiles)
        if (profile.adapterId == adapterId) return &profile;
    return nullptr;
}
bool ValidateGmlRunnerLayout(const GmlRunnerLayout& layout, const char** error) noexcept {
    if (error) *error = nullptr;
    const auto& c = layout.context;
    if (!fits(c.bytes, {{c.nativeParent, 8}, {c.operandBuffer, 8}, {c.localObject, 8}, {c.self, 8},
            {c.other, 8}, {c.code, 8}, {c.arguments, 8}, {c.argumentCount, 4}, {c.bytecodeBase, 8},
            {c.anchor, 8}, {c.blob, 8}, {c.operandCapacity, 4}, {c.pc, 4}, {c.logicalDepth, 4},
            {c.bytecodeLength, 4}}))
        return fail(error, "Runner layout VM context fields exceed its record");
    const auto& code = layout.code;
    if (!fits(code.bytes, {{0, 8}, {code.kind, 4}, {code.blob, 8}, {code.name, 8}, {code.index, 4},
            {code.compiledCode, 8}, {code.entryOffset, 4}, {code.localsCount, 4}, {code.argumentsCount, 4}}) ||
        code.kindMin > code.kindMax)
        return fail(error, "Runner layout code fields exceed its record or its kinds are empty");
    if (!fits(layout.blob.bytes, {{layout.blob.length, 4}, {layout.blob.bytecode, 8}}))
        return fail(error, "Runner layout bytecode blob fields exceed its record");
    const auto& call = layout.callRecord;
    if (!fits(call.bytes, {{call.magic, 4}, {call.returnPc, 4}, {call.argumentCount, 4},
            {call.previousAnchorDistance, 4}, {call.argumentsDistance, 4}, {call.self, 8}, {call.other, 8},
            {call.code, 8}, {call.blob, 8}, {call.localObject, 8}}) || !call.magicValue)
        return fail(error, "Runner layout call record fields exceed its record or it has no magic");
    const auto& object = layout.object;
    if (!fits(object.bytes, {{0, 8}, {object.directValues, 8}, {object.variableMap, 8},
            {object.variableCapacity, 4}, {object.type, 4}}) ||
        pairSpan(object.instanceNumber, object.objectIndex).bytes > kGmlRunnerMaxRecordBytes ||
        (std::max)(object.instanceNumber, object.objectIndex) - (std::min)(object.instanceNumber, object.objectIndex) < 4)
        return fail(error, "Runner layout object fields exceed their records or overlap");
    const auto& map = layout.variableMap;
    if (!fits(map.bytes, {{map.capacity, 4}, {map.count, 4}, {map.mask, 4}, {map.entries, 8}}) ||
        !fits(map.entryBytes, {{map.entryValue, 8}, {map.entryId, 4}, {map.entryHash, 4}}))
        return fail(error, "Runner layout variable map fields exceed their records");
    const auto& registry = layout.registry;
    if (!fits(registry.bytes, {{registry.buckets, 8}, {registry.mask, 4}, {registry.count, 4}}) ||
        !fits(registry.bucketBytes, {{registry.bucketHead, 8}, {registry.bucketTail, 8}}) ||
        !fits(registry.nodeBytes, {{registry.nodePrevious, 8}, {registry.nodeNext, 8},
            {registry.nodeId, 4}, {registry.nodeObject, 8}}))
        return fail(error, "Runner layout instance registry fields exceed their records");
    const auto& names = layout.names;
    if (!names.firstStaticId || names.count == names.extent ||
        (std::max)(names.count, names.extent) - (std::min)(names.count, names.extent) < 4 ||
        pairSpan(names.count, names.extent).bytes > 64)
        return fail(error, "Runner layout variable name table fields are invalid");
    const auto& values = layout.values;
    const uint32_t tags[] { values.realTag, values.int32Tag, values.int64Tag, values.booleanTag };
    for (size_t i = 0; i < std::size(tags); ++i)
        for (size_t j = 0; j < i; ++j)
            if (tags[i] == tags[j]) return fail(error, "Runner layout value tags are not distinct");
    if (values.booleanEncoding != GmlBooleanEncoding::Float64 && values.booleanEncoding != GmlBooleanEncoding::Int32 &&
        values.booleanEncoding != GmlBooleanEncoding::Int64)
        return fail(error, "Runner layout boolean encoding is unknown");
    if (layout.reserved) return fail(error, "Runner layout reserved field is not zero");
    return true;
}
GmlNumericKind GmlRunnerValueKind(const GmlRunnerLayout& layout, uint32_t tag) noexcept {
    const auto& values = layout.values;
    if (tag == values.realTag) return GmlNumericKind::Real;
    if (tag == values.int32Tag) return GmlNumericKind::Int32;
    if (tag == values.int64Tag) return GmlNumericKind::Int64;
    if (tag == values.booleanTag) return GmlNumericKind::Boolean;
    return GmlNumericKind::None;
}
bool ValidateGmlRunnerProfile(const GmlRunnerProfile& profile, const char** error) noexcept {
    if (error) *error = nullptr;
    if (!profile.adapterId || profile.name.empty())
        return fail(error, "Runner profile has no adapter identity");
    if (!profile.sha256.empty()) {
        if (profile.sha256.size() != 64) return fail(error, "Runner profile hash is not a SHA-256 digest");
        for (char c : profile.sha256)
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return fail(error, "Runner profile hash is not lowercase hexadecimal");
    }
    // The lower bound also keeps every in-image width check below from wrapping.
    if (profile.imageSize < 0x1000 || profile.imageSize > 0x80000000u)
        return fail(error, "Runner profile image size is out of range");
    if (!ValidateGmlRunnerLayout(profile.layout, error)) return false;
    const GmlRunnerHookSite* const sites[] { &profile.interpreterEntry, &profile.instructionDispatch,
                                             &profile.instanceConstructor, &profile.instanceDestructor };
    for (size_t i = 0; i < std::size(sites); ++i) {
        const auto& site = *sites[i];
        // The installer displaces at least a five-byte rel32 jump.
        if (site.byteCount < 5 || site.byteCount > site.original.size() || !site.rva ||
            site.rva > profile.imageSize - site.byteCount)
            return fail(error, "Runner profile hook site is outside the image or cannot hold a detour");
        for (size_t j = 0; j < i; ++j)
            if (site.rva < sites[j]->rva + sites[j]->byteCount && sites[j]->rva < site.rva + site.byteCount)
                return fail(error, "Runner profile hook sites overlap");
    }
    const auto& names = profile.layout.names;
    struct DataField { uint32_t rva, width; };
    const DataField fields[] {
        {profile.debuggerObjectRva, 8}, {profile.globalObjectRva, 8}, {profile.variableNamesRva, 8},
        {profile.variableNameCountRva, (std::max)(names.count, names.extent) + 4u},
        {profile.modernNamesFlagRva, 1}, {profile.instanceVtableRva, 8}, {profile.objectVtableRva, 8},
        {profile.codeVtableRva, 8}, {profile.instanceRegistryRva, profile.layout.registry.bytes}
    };
    for (const auto& data : fields)
        if (!data.rva || data.rva > profile.imageSize - data.width)
            return fail(error, "Runner profile data field is outside the image");
    if (profile.instanceVtableRva == profile.objectVtableRva || profile.codeVtableRva == profile.objectVtableRva ||
        profile.codeVtableRva == profile.instanceVtableRva)
        return fail(error, "Runner profile vtables are not distinct");
    if (profile.capabilityMask & ~kKnownCapabilities)
        return fail(error, "Runner profile declares an unknown capability");
    return true;
}
GmlRunnerBinding MakeGmlRunnerBinding(const GmlRunnerProfile& p) noexcept {
    GmlRunnerBinding b;
    b.adapterId = p.adapterId;
    b.pinned = GmlRunnerProfilePinned(p) ? 1u : 0u;
    b.imageSize = p.imageSize;
    b.capabilityMask = p.capabilityMask;
    b.debuggerObjectRva = p.debuggerObjectRva;
    b.globalObjectRva = p.globalObjectRva;
    b.variableNamesRva = p.variableNamesRva;
    b.variableNameCountRva = p.variableNameCountRva;
    b.modernNamesFlagRva = p.modernNamesFlagRva;
    b.instanceVtableRva = p.instanceVtableRva;
    b.objectVtableRva = p.objectVtableRva;
    b.codeVtableRva = p.codeVtableRva;
    b.instanceRegistryRva = p.instanceRegistryRva;
    b.interpreterEntry = p.interpreterEntry;
    b.instructionDispatch = p.instructionDispatch;
    b.instanceConstructor = p.instanceConstructor;
    b.instanceDestructor = p.instanceDestructor;
    b.layout = p.layout;
    b.dispatchUnwindBytes = p.dispatchRelayUnwindBytes;
    b.dispatchUnwind = p.dispatchRelayUnwind;
    return b;
}
GmlRunnerProfile GmlRunnerProfileFromBinding(const GmlRunnerBinding& b) noexcept {
    GmlRunnerProfile p;
    p.adapterId = b.adapterId;
    p.name = "Bound GameMaker x64 VM adapter"; // reconstructed: identity stays host-side
    p.sha256 = {};                             // no hash: pinning reflects the binding flag only
    p.imageSize = b.imageSize;
    p.interpreterEntry = b.interpreterEntry;
    p.instructionDispatch = b.instructionDispatch;
    p.debuggerObjectRva = b.debuggerObjectRva;
    p.globalObjectRva = b.globalObjectRva;
    p.variableNamesRva = b.variableNamesRva;
    p.variableNameCountRva = b.variableNameCountRva;
    p.modernNamesFlagRva = b.modernNamesFlagRva;
    p.instanceVtableRva = b.instanceVtableRva;
    p.objectVtableRva = b.objectVtableRva;
    p.codeVtableRva = b.codeVtableRva;
    p.instanceRegistryRva = b.instanceRegistryRva;
    p.instanceConstructor = b.instanceConstructor;
    p.instanceDestructor = b.instanceDestructor;
    p.capabilityMask = b.capabilityMask;
    p.layout = b.layout;
    p.dispatchRelayUnwindBytes = b.dispatchUnwindBytes;
    p.dispatchRelayUnwind = b.dispatchUnwind;
    return p;
}
bool ValidateGmlRunnerBinding(const GmlRunnerBinding& binding, const char** error) noexcept {
    if (error) *error = nullptr;
    if (binding.reserved || binding.reserved2) return fail(error, "Runner binding reserved field is not zero");
    if (binding.dispatchUnwindBytes != 0 && binding.dispatchUnwindBytes != kGmlRunnerRelayUnwindBytes)
        return fail(error, "Runner binding relay unwind length is invalid");
    // A binding claiming an exact executable must carry the proven relay unwind
    // and the capabilities a compiled adapter advertises.
    if (binding.pinned && (binding.dispatchUnwindBytes != kGmlRunnerRelayUnwindBytes || !binding.capabilityMask))
        return fail(error, "A pinned runner binding must carry its relay unwind and capabilities");
    // A discovered (unpinned) binding proves no capability and no frame unwind.
    if (!binding.pinned && (binding.capabilityMask || binding.dispatchUnwindBytes))
        return fail(error, "An unverified runner binding cannot claim capabilities or a proven relay unwind");
    return ValidateGmlRunnerProfile(GmlRunnerProfileFromBinding(binding), error);
}
GmlAdapterDecision DecideGmlAdapter(const GmlRunnerProfile& profile, bool userAuthorized) noexcept {
    GmlAdapterDecision decision;
    const char* why = nullptr;
    if (!ValidateGmlRunnerProfile(profile, &why)) { decision.reason = why; return decision; }
    if (GmlRunnerProfilePinned(profile)) { decision.trust = GmlAdapterTrust::Verified; return decision; }
    if (!userAuthorized) {
        decision.reason = "This runner has no verified adapter; authorize the unverified adapter to instrument it.";
        return decision;
    }
    decision.trust = GmlAdapterTrust::Unverified;
    return decision;
}
bool ValidateGmlRunnerImage(const GmlRunnerReader& reader, uint64_t base,
                          const GmlRunnerProfile& profile, const char** error) noexcept {
    if (!ValidateGmlRunnerProfile(profile, error)) return false;
    if (!range(base, profile.imageSize))
        return fail(error, "Runner image range is invalid");
    uint8_t dos[64]{}, nt[88]{};
    if (!reader.copy(base, dos, sizeof(dos)) || field<uint16_t>(dos, 0) != 0x5a4d)
        return fail(error, "Runner DOS header is unreadable or changed");
    uint32_t ntOffset = field<uint32_t>(dos, 0x3c);
    if (ntOffset < 64 || ntOffset > 1024 * 1024 ||
        !reader.copy(base + ntOffset, nt, sizeof(nt)) ||
        field<uint32_t>(nt, 0) != 0x4550 || field<uint16_t>(nt, 4) != 0x8664 ||
        field<uint16_t>(nt, 24) != 0x20b || field<uint32_t>(nt, 24 + 56) != profile.imageSize)
        return fail(error, "Runner x64 image header disagrees with the exact adapter");
    for (const auto* site : {&profile.interpreterEntry, &profile.instructionDispatch,
                             &profile.instanceConstructor, &profile.instanceDestructor}) {
        uint8_t bytes[16]{};
        if (!reader.copy(base + site->rva, bytes, site->byteCount) ||
            std::memcmp(bytes, site->original.data(), site->byteCount) != 0)
            return fail(error, "Runner instrumentation bytes were changed or are already owned");
    }
    uint64_t ideDebugger = 0;
    if (!reader.copy(base + profile.debuggerObjectRva, &ideDebugger, sizeof(ideDebugger)) || ideDebugger)
        return fail(error, "GameMaker's IDE debugger path is active or unreadable");
    uint8_t modernNames = 0;
    if (!reader.copy(base + profile.modernNamesFlagRva, &modernNames, 1) || modernNames != 1)
        return fail(error, "Expected initialized modern runner variable table is unavailable");
    return true;
}

// Records with virtual functions keep their vtable pointer at offset 0 (MSVC x64 ABI).
bool ReadGmlRunnerCode(const GmlRunnerReader& reader, uint64_t base, const GmlRunnerProfile& profile,
                      uint64_t address, GmlRunnerCodeView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.code;
    const auto& blobLayout = profile.layout.blob;
    uint8_t code[kGmlRunnerMaxRecordBytes]{}, blob[kGmlRunnerMaxRecordBytes]{};
    if ((address & 7) || !reader.copy(address, code, layout.bytes) ||
        field<uint64_t>(code, 0) != base + profile.codeVtableRva) return false;
    const uint32_t codeKind = field<uint32_t>(code, layout.kind);
    if (codeKind < layout.kindMin || codeKind > layout.kindMax ||
        field<uint64_t>(code, layout.compiledCode) != 0) return false;
    const uint64_t blobAddress = field<uint64_t>(code, layout.blob);
    if (!reader.copy(blobAddress, blob, blobLayout.bytes)) return false;
    GmlRunnerCodeView value;
    value.address = address;
    value.blob = blobAddress;
    value.bytecodeBase = field<uint64_t>(blob, blobLayout.bytecode);
    value.bytecodeLength = field<uint32_t>(blob, blobLayout.length);
    value.nameAddress = field<uint64_t>(code, layout.name);
    value.codeIndex = field<uint32_t>(code, layout.index);
    value.entryOffset = field<uint32_t>(code, layout.entryOffset);
    value.localsCount = field<uint32_t>(code, layout.localsCount);
    value.argumentsCount = field<uint32_t>(code, layout.argumentsCount);
    if (!value.bytecodeLength || value.bytecodeLength > kGmlRunnerMaxCodeBytes ||
        (value.bytecodeLength & 3) || (value.entryOffset & 3) ||
        value.entryOffset >= value.bytecodeLength || value.codeIndex >= 262144 ||
        value.localsCount > kGmlRunnerMaxObjectSlots || value.argumentsCount > 65535 ||
        !range(value.bytecodeBase, value.bytecodeLength) || !range(value.nameAddress, 1)) return false;
    output = value;
    return true;
}

bool ReadGmlRunnerContext(const GmlRunnerReader& reader, uint64_t base, const GmlRunnerProfile& profile,
    uint64_t address, uint32_t pc, uint64_t stackTop, GmlRunnerContextView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.context;
    const auto& call = profile.layout.callRecord;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if ((address & 7) || !reader.copy(address, raw, layout.bytes)) return false;
    GmlRunnerContextView value;
    value.address = address;
    value.nativeParent = field<uint64_t>(raw, layout.nativeParent);
    value.operandBuffer = field<uint64_t>(raw, layout.operandBuffer);
    value.localObject = field<uint64_t>(raw, layout.localObject);
    value.self = field<uint64_t>(raw, layout.self);
    value.other = field<uint64_t>(raw, layout.other);
    value.arguments = field<uint64_t>(raw, layout.arguments);
    value.argumentCount = field<uint32_t>(raw, layout.argumentCount);
    value.anchor = field<uint64_t>(raw, layout.anchor);
    value.operandCapacity = field<uint32_t>(raw, layout.operandCapacity);
    value.logicalDepth = field<uint32_t>(raw, layout.logicalDepth);
    value.operandStackTop = stackTop;
    value.byteOffset = pc;
    if (value.nativeParent == address || value.logicalDepth > 4096 ||
        value.operandCapacity < 0x1000 || value.operandCapacity > kGmlRunnerMaxOperandCapacity ||
        !range(value.operandBuffer, value.operandCapacity) || value.argumentCount > 4096 ||
        !ReadGmlRunnerCode(reader, base, profile, field<uint64_t>(raw, layout.code), value.code)) return false;
    value.operandBufferEnd = value.operandBuffer + value.operandCapacity;
    if (field<uint64_t>(raw, layout.bytecodeBase) != value.code.bytecodeBase ||
        field<uint64_t>(raw, layout.blob) != value.code.blob ||
        field<uint32_t>(raw, layout.bytecodeLength) != value.code.bytecodeLength ||
        field<uint32_t>(raw, layout.pc) != pc || (pc & 3) || pc < value.code.entryOffset ||
        pc > value.code.bytecodeLength || (stackTop && pc == value.code.bytecodeLength) ||
        !spanIn(value.anchor, call.bytes, value.operandBuffer, value.operandBufferEnd) ||
        !spanIn(value.arguments, size_t(value.argumentCount) * sizeof(GmlRValue), value.operandBuffer, value.operandBufferEnd) ||
        (stackTop && !spanIn(stackTop, 0, value.operandBuffer, value.anchor))) return false;
    uint32_t magic = 0;
    if (!reader.copy(value.anchor + call.magic, &magic, sizeof(magic)) || magic != call.magicValue) return false;
    output = value;
    return true;
}

bool ReadGmlRunnerSavedFrame(const GmlRunnerReader& reader, uint64_t base, const GmlRunnerProfile& profile,
    const GmlRunnerContextView& context, uint64_t anchor, GmlRunnerSavedFrameView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.callRecord;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if (!spanIn(anchor, layout.bytes, context.operandBuffer, context.operandBufferEnd) ||
        !reader.copy(anchor, raw, layout.bytes) || field<uint32_t>(raw, layout.magic) != layout.magicValue) return false;
    const int32_t previousDistance = field<int32_t>(raw, layout.previousAnchorDistance);
    const int32_t argumentDistance = field<int32_t>(raw, layout.argumentsDistance);
    if (previousDistance < 0 || argumentDistance < 0 ||
        uint32_t(previousDistance) > context.operandCapacity ||
        uint32_t(argumentDistance) > context.operandCapacity) return false;
    GmlRunnerSavedFrameView value;
    value.anchor = anchor;
    value.previousAnchor = context.operandBufferEnd - previousDistance;
    value.arguments = context.operandBufferEnd - argumentDistance;
    value.argumentCount = field<uint32_t>(raw, layout.argumentCount);
    value.returnOffset = field<uint32_t>(raw, layout.returnPc);
    value.self = field<uint64_t>(raw, layout.self);
    value.other = field<uint64_t>(raw, layout.other);
    value.localObject = field<uint64_t>(raw, layout.localObject);
    if (value.previousAnchor <= anchor ||
        !spanIn(value.previousAnchor, layout.bytes, context.operandBuffer, context.operandBufferEnd) ||
        value.argumentCount > 4096 ||
        !spanIn(value.arguments, size_t(value.argumentCount) * sizeof(GmlRValue), context.operandBuffer, context.operandBufferEnd) ||
        !ReadGmlRunnerCode(reader, base, profile, field<uint64_t>(raw, layout.code), value.code) ||
        field<uint64_t>(raw, layout.blob) != value.code.blob || (value.returnOffset & 3) ||
        value.returnOffset < value.code.entryOffset || value.returnOffset > value.code.bytecodeLength) return false;
    output = value;
    return true;
}

bool ReadGmlRunnerObject(const GmlRunnerReader& reader, uint64_t base, const GmlRunnerProfile& profile,
    uint64_t address, GmlRunnerObjectView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.object;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if ((address & 7) || !reader.copy(address, raw, layout.bytes)) return false;
    const uint64_t vtable = field<uint64_t>(raw, 0);
    if (vtable != base + profile.objectVtableRva && vtable != base + profile.instanceVtableRva) return false;
    GmlRunnerObjectView value;
    value.address = address;
    value.directValues = field<uint64_t>(raw, layout.directValues);
    value.variableMap = field<uint64_t>(raw, layout.variableMap);
    value.variableCapacity = field<uint32_t>(raw, layout.variableCapacity);
    value.type = field<uint32_t>(raw, layout.type);
    if (value.variableCapacity > kGmlRunnerMaxObjectSlots) return false;
    value.isInstance = value.type == layout.instanceType && vtable == base + profile.instanceVtableRva;
    if (value.isInstance &&
        !readPair(reader, address, layout.instanceNumber, layout.objectIndex, value.instanceNumber, value.objectIndex))
        return false;
    output = value;
    return true;
}
bool ReadGmlRunnerInstanceRegistry(const GmlRunnerReader& reader, uint64_t base,
    const GmlRunnerProfile& profile, GmlRunnerInstanceRegistryView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.registry;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    const uint64_t address = base + profile.instanceRegistryRva;
    if (!reader.copy(address, raw, layout.bytes)) return false;
    GmlRunnerInstanceRegistryView value;
    value.address = address;
    value.buckets = field<uint64_t>(raw, layout.buckets);
    value.mask = field<uint32_t>(raw, layout.mask);
    value.count = field<uint32_t>(raw, layout.count);
    if (value.mask >= kGmlRunnerMaxInstanceBuckets ||
        ((value.mask + 1) & value.mask) || value.count > kGmlRunnerMaxInstances ||
        (value.buckets & 7) || !range(value.buckets, size_t(value.mask + 1) * layout.bucketBytes)) return false;
    output = value;
    return true;
}
bool EnumerateGmlRunnerInstances(const GmlRunnerReader& reader, uint64_t base,
    const GmlRunnerProfile& profile, uint32_t maxRecords, GmlRunnerInstanceVisitor visitor, void* owner,
    GmlRunnerInstanceEnumeration& output) noexcept {
    output = {};
    const auto& layout = profile.layout.registry;
    GmlRunnerInstanceRegistryView registry;
    if (!visitor || maxRecords > kGmlRunnerMaxInstances ||
        !ReadGmlRunnerInstanceRegistry(reader, base, profile, registry)) return false;
    output.registryCount = registry.count;
    for (uint32_t bucket = 0; bucket <= registry.mask; ++bucket) {
        uint8_t ends[kGmlRunnerMaxRecordBytes]{};
        if (!reader.copy(registry.buckets + uint64_t(bucket) * layout.bucketBytes, ends, layout.bucketBytes)) return false;
        const uint64_t head = field<uint64_t>(ends, layout.bucketHead);
        const uint64_t tail = field<uint64_t>(ends, layout.bucketTail);
        if ((!head) != (!tail)) return false;
        uint64_t node = head, previous = 0;
        while (node) {
            // A count bound plus exact backwards links excludes cycles without
            // allocating a visited set inside the target process.
            if (output.visited >= registry.count) return false;
            if (output.visited >= maxRecords) {
                output.truncated = true;
                return true;
            }
            uint8_t raw[kGmlRunnerMaxRecordBytes]{};
            if ((node & 7) || !reader.copy(node, raw, layout.nodeBytes) ||
                field<uint64_t>(raw, layout.nodePrevious) != previous) return false;
            const uint32_t id = field<uint32_t>(raw, layout.nodeId);
            const uint64_t next = field<uint64_t>(raw, layout.nodeNext);
            GmlRunnerInstanceRecord record;
            record.nodeAddress = node;
            if ((id & registry.mask) != bucket ||
                !ReadGmlRunnerObject(reader, base, profile, field<uint64_t>(raw, layout.nodeObject), record.object) ||
                !record.object.isInstance || record.object.instanceNumber != id ||
                (next == 0 && node != tail) || (next != 0 && node == tail)) return false;
            ++output.visited;
            if (!visitor(owner, record)) {
                output.truncated = true;
                return true;
            }
            previous = node;
            node = next;
        }
    }
    GmlRunnerInstanceRegistryView after;
    if (output.visited != registry.count ||
        !ReadGmlRunnerInstanceRegistry(reader, base, profile, after) ||
        after.buckets != registry.buckets || after.mask != registry.mask ||
        after.count != registry.count) return false;
    output.complete = true;
    return true;
}
bool ReadGmlRunnerVariableMap(const GmlRunnerReader& reader, const GmlRunnerProfile& profile, uint64_t address,
    GmlRunnerVariableMapView& output) noexcept {
    output = {};
    const auto& layout = profile.layout.variableMap;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if (!reader.copy(address, raw, layout.bytes)) return false;
    GmlRunnerVariableMapView value;
    value.address = address;
    value.capacity = field<uint32_t>(raw, layout.capacity);
    value.count = field<uint32_t>(raw, layout.count);
    value.mask = field<uint32_t>(raw, layout.mask);
    value.entries = field<uint64_t>(raw, layout.entries);
    if (!value.capacity || value.capacity > kGmlRunnerMaxObjectSlots ||
        (value.capacity & (value.capacity - 1)) || value.count > value.capacity ||
        value.mask != value.capacity - 1 || !range(value.entries, size_t(value.capacity) * layout.entryBytes)) return false;
    output = value;
    return true;
}
bool ReadGmlRunnerVariableEntry(const GmlRunnerReader& reader, const GmlRunnerProfile& profile,
    const GmlRunnerVariableMapView& map, uint32_t slot, GmlRunnerVariableEntry& output) noexcept {
    output = {};
    const auto& layout = profile.layout.variableMap;
    uint8_t raw[kGmlRunnerMaxRecordBytes]{};
    if (!map.capacity || map.capacity > kGmlRunnerMaxObjectSlots || slot >= map.capacity ||
        !reader.copy(map.entries + uint64_t(slot) * layout.entryBytes, raw, layout.entryBytes)) return false;
    const int32_t hash = field<int32_t>(raw, layout.entryHash);
    if (hash <= 0) return true;
    const uint32_t id = field<uint32_t>(raw, layout.entryId);
    const uint64_t value = field<uint64_t>(raw, layout.entryValue);
    if (uint32_t(hash) != ((id + 1) & 0x7fffffff) || !range(value, sizeof(GmlRValue)) || (value & 7)) return false;
    output = {value, id};
    return true;
}
bool ReadGmlRunnerString(const GmlRunnerReader& reader, uint64_t address,
    char* output, size_t capacity) noexcept {
    if (!output || capacity < 2 || capacity > 4096) return false;
    output[0] = 0;
    for (size_t i = 0; i < capacity; ++i) {
        char c = 0;
        if (!reader.copy(address + i, &c, 1)) { output[0] = 0; return false; }
        output[i] = c;
        if (!c) return true;
    }
    output[0] = 0;
    return false;
}
bool ReadGmlRunnerVariableName(const GmlRunnerReader& reader, uint64_t base,
    const GmlRunnerProfile& profile, uint32_t runtimeId, char* output, size_t capacity) noexcept {
    if (output && capacity) output[0] = 0;
    const auto& layout = profile.layout.names;
    if (runtimeId < layout.firstStaticId) return false;
    uint32_t count = 0, extent = 0;
    uint64_t names = 0;
    uint8_t modern = 0;
    if (!reader.copy(base + profile.modernNamesFlagRva, &modern, 1) || modern != 1 ||
        !readPair(reader, base + profile.variableNameCountRva, layout.count, layout.extent, count, extent) ||
        !reader.copy(base + profile.variableNamesRva, &names, sizeof(names)) ||
        count > 262144 || extent > count || runtimeId - layout.firstStaticId >= extent) return false;
    uint64_t string = 0;
    if (!reader.copy(names + uint64_t(runtimeId - layout.firstStaticId) * sizeof(uint64_t), &string, sizeof(string)))
        return false;
    return ReadGmlRunnerString(reader, string, output, capacity);
}
} // namespace ds
