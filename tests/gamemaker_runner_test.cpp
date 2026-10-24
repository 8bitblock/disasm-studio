#include "../src/Core/GameMakerRunner.h"
#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>

namespace {
constexpr uint64_t base = 0x140000000, heap = 0x10000000;
struct Memory {
    std::vector<uint8_t> image = std::vector<uint8_t>(0xa6f000);
    std::vector<uint8_t> data = std::vector<uint8_t>(0x40000);
    uint8_t* pointer(uint64_t at, size_t n) {
        if (at >= base && at - base <= image.size() && n <= image.size() - size_t(at - base))
            return image.data() + size_t(at - base);
        if (at >= heap && at - heap <= data.size() && n <= data.size() - size_t(at - heap))
            return data.data() + size_t(at - heap);
        return nullptr;
    }
    template<class T> void put(uint64_t at, T value) { auto p = pointer(at, sizeof(T)); assert(p); std::memcpy(p, &value, sizeof(T)); }
    void bytes(uint64_t at, const void* source, size_t n) { auto p = pointer(at, n); assert(p); std::memcpy(p, source, n); }
    static bool read(void* owner, uint64_t at, void* output, size_t n) {
        auto p = static_cast<Memory*>(owner)->pointer(at, n);
        if (!p) return false;
        std::memcpy(output, p, n);
        return true;
    }
};
}

int main() {
    using namespace ds;
    Memory m;
    GmlRunnerReader reader{&m, Memory::read};
    const auto& profile = NubbyGameMakerRunner();
    assert(MatchGameMakerRunner(profile.sha256) == &profile);
    assert(!MatchGameMakerRunner("5664918e"));
    GmlRunnerCapabilities capabilities;
    capabilities.supported=profile.capabilityMask;
    assert(!capabilities.supports(GmlRunnerCapability::InstructionStops));
    capabilities.runtimeVerified=true;
    assert(capabilities.supports(GmlRunnerCapability::InstructionStops));
    assert(capabilities.supports(GmlRunnerCapability::CallAwareSteps));
    assert(capabilities.supports(GmlRunnerCapability::NumericEdits));
    assert(!capabilities.supports(GmlRunnerCapability::OperandStackValues));
    assert(!capabilities.supports(GmlRunnerCapability::ComplexEdits));
    m.put<uint16_t>(base, 0x5a4d);
    m.put<uint32_t>(base + 0x3c, 0x80);
    m.put<uint32_t>(base + 0x80, 0x4550);
    m.put<uint16_t>(base + 0x84, 0x8664);
    m.put<uint16_t>(base + 0x98, 0x20b);
    m.put<uint32_t>(base + 0xd0, profile.imageSize);
    m.bytes(base + profile.interpreterEntry.rva, profile.interpreterEntry.original.data(), profile.interpreterEntry.byteCount);
    m.bytes(base + profile.instructionDispatch.rva, profile.instructionDispatch.original.data(), profile.instructionDispatch.byteCount);
    m.bytes(base + profile.instanceConstructor.rva, profile.instanceConstructor.original.data(), profile.instanceConstructor.byteCount);
    m.bytes(base + profile.instanceDestructor.rva, profile.instanceDestructor.original.data(), profile.instanceDestructor.byteCount);
    m.put<uint8_t>(base + profile.modernNamesFlagRva, 1);
    assert(ValidateGmlRunnerImage(reader, base, profile));
    m.put<uint8_t>(base + profile.instructionDispatch.rva, 0xcc);
    assert(!ValidateGmlRunnerImage(reader, base, profile));
    m.put<uint8_t>(base + profile.instructionDispatch.rva, 0x89);
    m.put<uint64_t>(base + profile.debuggerObjectRva, heap);
    assert(!ValidateGmlRunnerImage(reader, base, profile));
    m.put<uint64_t>(base + profile.debuggerObjectRva, 0);

    // The adapter table: unique ids, pinned entries, and image validation that
    // depends on a profile's contents rather than its address in the table.
    const auto profiles = GmlRunnerProfiles();
    assert(!profiles.empty() && &profiles[0] == &profile);
    for (size_t i = 0; i < profiles.size(); ++i) {
        assert(ValidateGmlRunnerProfile(profiles[i]) && GmlRunnerProfilePinned(profiles[i]));
        assert(FindGmlRunnerProfile(profiles[i].adapterId) == &profiles[i]);
        for (size_t j = 0; j < i; ++j) assert(profiles[j].adapterId != profiles[i].adapterId);
    }
    assert(!FindGmlRunnerProfile(0) && !FindGmlRunnerProfile(0x7fffffff));
    assert(MatchGameMakerRunner("5664918EA125B0D1D763D51FE84CE10EF974DAB8DED1014026FFDA69FB433F1E") == &profile);
    const GmlRunnerProfile copy = profile;
    assert(ValidateGmlRunnerImage(reader, base, copy));
    const auto rejected = [&](const GmlRunnerProfile& bad) {
        const char* why = nullptr;
        return !ValidateGmlRunnerProfile(bad, &why) && why && !ValidateGmlRunnerImage(reader, base, bad);
    };
    { auto bad = profile; bad.adapterId = 0; assert(rejected(bad)); }
    { auto bad = profile; bad.name = {}; assert(rejected(bad)); }
    { auto bad = profile; bad.sha256 = "5664918e"; assert(rejected(bad)); }
    { auto bad = profile; bad.sha256 = "5664918EA125B0D1D763D51FE84CE10EF974DAB8DED1014026FFDA69FB433F1E"; assert(rejected(bad)); }
    { auto bad = profile; bad.imageSize = 0x800; assert(rejected(bad)); }
    { auto bad = profile; bad.instructionDispatch.byteCount = 4; assert(rejected(bad)); }
    { auto bad = profile; bad.instructionDispatch.byteCount = 17; assert(rejected(bad)); }
    { auto bad = profile; bad.interpreterEntry.rva = profile.imageSize - 2; assert(rejected(bad)); }
    { auto bad = profile; bad.instanceDestructor.rva = profile.instanceConstructor.rva + 2; assert(rejected(bad)); }
    { auto bad = profile; bad.globalObjectRva = 0; assert(rejected(bad)); }
    { auto bad = profile; bad.instanceRegistryRva = profile.imageSize - 8; assert(rejected(bad)); }
    { auto bad = profile; bad.objectVtableRva = profile.instanceVtableRva; assert(rejected(bad)); }
    { auto bad = profile; bad.codeVtableRva = profile.objectVtableRva; assert(rejected(bad)); }
    { auto bad = profile; bad.codeVtableRva = 0; assert(rejected(bad)); }
    { auto bad = profile; bad.layout = {}; assert(rejected(bad)); } // an omitted layout never defaults
    { auto bad = profile; bad.capabilityMask |= 1u << 9; assert(rejected(bad)); }
    {
        auto unpinned = profile; unpinned.sha256 = {};
        assert(ValidateGmlRunnerProfile(unpinned) && !GmlRunnerProfilePinned(unpinned));
        assert(!MatchGameMakerRunner(""));
    }

    constexpr uint64_t code = heap + 0x1000, caller = heap + 0x1200;
    constexpr uint64_t blob = heap + 0x2000, bytecode = heap + 0x3000, context = heap + 0x4000;
    constexpr uint64_t object = heap + 0x5000, mapAddress = heap + 0x6000, entries = heap + 0x7000;
    constexpr uint64_t value = heap + 0x8000, name = heap + 0x9000, names = heap + 0xa000;
    constexpr uint64_t buffer = heap + 0x10000, end = buffer + 0x8000;
    constexpr uint64_t anchor = end - 0x100, parentAnchor = end - 0x88, arguments = end - 0x10;
    for (uint64_t c : {code, caller}) {
        m.put<uint64_t>(c, base + profile.codeVtableRva);
        m.put<uint32_t>(c + 0x10, 1);
        m.put<uint64_t>(c + 0x68, blob);
        m.put<uint64_t>(c + 0x80, name);
    }
    m.put<uint32_t>(code + 0x88, 1);
    m.put<uint32_t>(code + 0x9c, 4);
    m.put<uint32_t>(blob + 8, 64);
    m.put<uint64_t>(blob + 0x18, bytecode);
    m.bytes(name, "_size", 6);
    GmlRunnerCodeView codeView;
    assert(ReadGmlRunnerCode(reader, base, profile, code, codeView) && codeView.codeIndex == 1 && codeView.entryOffset == 4);
    m.put<uint64_t>(code + 0x90, heap);
    assert(!ReadGmlRunnerCode(reader, base, profile, code, codeView)); // YYC descriptor
    m.put<uint64_t>(code + 0x90, 0);
    m.put<uint32_t>(blob + 8, UINT32_MAX);
    assert(!ReadGmlRunnerCode(reader, base, profile, code, codeView));
    m.put<uint32_t>(blob + 8, 64);

    m.put<uint64_t>(context + 0x10, buffer);
    m.put<uint64_t>(context + 0x20, object);
    m.put<uint64_t>(context + 0x28, object);
    m.put<uint64_t>(context + 0x38, code);
    m.put<uint64_t>(context + 0x40, arguments);
    m.put<uint32_t>(context + 0x48, 1);
    m.put<uint64_t>(context + 0x50, bytecode);
    m.put<uint64_t>(context + 0x58, anchor);
    m.put<uint64_t>(context + 0x60, blob);
    m.put<uint32_t>(context + 0x88, 0x8000);
    m.put<uint32_t>(context + 0x8c, 4);
    m.put<uint32_t>(context + 0x94, 1);
    m.put<uint32_t>(context + 0x98, 64);
    m.put<uint32_t>(anchor, profile.layout.callRecord.magicValue);
    m.put<uint32_t>(anchor + 4, 16);
    m.put<uint32_t>(anchor + 0x0c, 1);
    m.put<uint32_t>(anchor + 0x10, 0x88);
    m.put<uint32_t>(anchor + 0x18, 0x10);
    m.put<uint64_t>(anchor + 0x30, caller);
    m.put<uint64_t>(anchor + 0x38, blob);
    m.put<uint32_t>(parentAnchor, profile.layout.callRecord.magicValue);
    GmlRunnerContextView contextView;
    assert(ReadGmlRunnerContext(reader, base, profile, context, 4, anchor - 4, contextView));
    assert(!ReadGmlRunnerContext(reader, base, profile, context, 8, anchor, contextView)); // stale PC
    assert(!ReadGmlRunnerContext(reader, base, profile, context, 4, buffer - 4, contextView));
    assert(ReadGmlRunnerContext(reader, base, profile, context, 4, anchor - 4, contextView));
    GmlRunnerSavedFrameView saved;
    assert(ReadGmlRunnerSavedFrame(reader, base, profile, contextView, anchor, saved));
    assert(saved.previousAnchor == parentAnchor && saved.returnOffset == 16 && saved.arguments == arguments);
    m.put<uint32_t>(anchor + 0x10, 0x100);
    assert(!ReadGmlRunnerSavedFrame(reader, base, profile, contextView, anchor, saved)); // cyclic anchor
    m.put<uint32_t>(anchor + 0x10, UINT32_MAX);
    assert(!ReadGmlRunnerSavedFrame(reader, base, profile, contextView, anchor, saved)); // root sentinel

    m.put<uint64_t>(object, base + profile.instanceVtableRva);
    m.put<uint32_t>(object + 0x7c, 1);
    m.put<uint32_t>(object + 0xbc, 100001);
    m.put<uint32_t>(object + 0xc0, 203);
    m.put<uint64_t>(object + 0x48, mapAddress);
    GmlRunnerObjectView objectView;
    assert(ReadGmlRunnerObject(reader, base, profile, object, objectView) && objectView.isInstance && objectView.objectIndex == 203);
    m.put<uint64_t>(object, base + profile.objectVtableRva);
    m.put<uint32_t>(object + 0x7c, 0);
    assert(ReadGmlRunnerObject(reader, base, profile, object, objectView) && !objectView.isInstance && objectView.objectIndex == UINT32_MAX);
    m.put<uint32_t>(mapAddress, 8);
    m.put<uint32_t>(mapAddress + 4, 1);
    m.put<uint32_t>(mapAddress + 8, 7);
    m.put<uint64_t>(mapAddress + 0x10, entries);
    m.put<uint64_t>(entries, value);
    m.put<uint32_t>(entries + 8, 100001);
    m.put<uint32_t>(entries + 12, 100002);
    GmlRunnerVariableMapView map;
    GmlRunnerVariableEntry entry;
    assert(ReadGmlRunnerVariableMap(reader, profile, mapAddress, map));
    assert(ReadGmlRunnerVariableEntry(reader, profile, map, 0, entry) && entry.valueAddress == value);
    assert(ReadGmlRunnerVariableEntry(reader, profile, map, 1, entry) && !entry.valueAddress);
    assert(!ReadGmlRunnerVariableEntry(reader, profile, map, 8, entry));
    m.put<uint32_t>(entries + 12, 123);
    assert(!ReadGmlRunnerVariableEntry(reader, profile, map, 0, entry));
    m.put<uint32_t>(mapAddress + 8, 15);
    assert(!ReadGmlRunnerVariableMap(reader, profile, mapAddress, map));

    m.put<uint32_t>(base + profile.variableNameCountRva, 3);
    m.put<uint32_t>(base + profile.variableNameCountRva + 4, 2);
    m.put<uint64_t>(base + profile.variableNamesRva, names);
    m.put<uint64_t>(names + 8, name);
    char text[16];
    assert(ReadGmlRunnerVariableName(reader, base, profile, 100001, text, sizeof(text)) && std::strcmp(text, "_size") == 0);
    assert(!ReadGmlRunnerVariableName(reader, base, profile, 100002, text, sizeof(text))); // dynamic extent
    assert(!ReadGmlRunnerString(reader, name, text, 4)); // truncated, never fabricated
    assert(!reader.copy(UINT64_MAX, text, 4));

    // Real registry shape: colliding IDs in a doubly linked bucket, plus a
    // separate bucket. Fixtures stress completeness rather than only samples.
    constexpr uint64_t buckets = heap + 0x20000, node0 = heap + 0x21000;
    constexpr uint64_t node1 = node0 + 0x40, node2 = node0 + 0x80;
    constexpr uint64_t instance0 = heap + 0x22000, instance1 = instance0 + 0x300;
    constexpr uint64_t instance2 = instance0 + 0x600;
    const uint64_t registry = base + profile.instanceRegistryRva;
    m.put<uint64_t>(registry, buckets);
    m.put<uint32_t>(registry + 8, 3);
    m.put<uint32_t>(registry + 12, 3);
    m.put<uint64_t>(buckets + 16, node0);
    m.put<uint64_t>(buckets + 24, node1);
    m.put<uint64_t>(buckets + 32, node2);
    m.put<uint64_t>(buckets + 40, node2);
    const uint64_t nodes[] = {node0, node1, node2};
    const uint64_t instances[] = {instance0, instance1, instance2};
    const uint32_t ids[] = {100001, 100005, 100002};
    for (int i = 0; i < 3; ++i) {
        m.put<uint64_t>(nodes[i] + 0x18, instances[i]);
        m.put<uint32_t>(nodes[i] + 0x10, ids[i]);
        m.put<uint64_t>(instances[i], base + profile.instanceVtableRva);
        m.put<uint32_t>(instances[i] + 0x7c, 1);
        m.put<uint32_t>(instances[i] + 0xbc, ids[i]);
        m.put<uint32_t>(instances[i] + 0xc0, 203 + i);
    }
    m.put<uint64_t>(node0 + 8, node1);
    m.put<uint64_t>(node1, node0);
    std::vector<GmlRunnerInstanceRecord> records;
    auto collect = [](void* owner, const GmlRunnerInstanceRecord& record) {
        static_cast<std::vector<GmlRunnerInstanceRecord>*>(owner)->push_back(record);
        return true;
    };
    GmlRunnerInstanceEnumeration enumeration;
    assert(EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    assert(enumeration.complete && !enumeration.truncated && enumeration.visited == 3 && records.size() == 3);
    assert(records[1].object.address == instance1 && records[2].object.objectIndex == 205);
    records.clear();
    assert(EnumerateGmlRunnerInstances(reader, base, profile, 1, collect, &records, enumeration));
    assert(!enumeration.complete && enumeration.truncated && enumeration.visited == 1);
    m.put<uint64_t>(node1, 0); // broken backwards link
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    m.put<uint64_t>(node1, node0);
    m.put<uint64_t>(node1 + 8, node0); // cycle, including false tail
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    m.put<uint64_t>(node1 + 8, 0);
    m.put<uint32_t>(registry + 12, 4); // inflated count cannot claim completeness
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    m.put<uint32_t>(registry + 12, 3);
    m.put<uint32_t>(instance1 + 0xbc, 123); // stale/reused instance address
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    m.put<uint32_t>(instance1 + 0xbc, ids[1]);
    m.put<uint64_t>(buckets + 24, node0); // advertised tail disagrees
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));
    m.put<uint64_t>(buckets + 24, node1);
    m.put<uint32_t>(registry + 8, UINT32_MAX); // no unbounded traversal
    assert(!EnumerateGmlRunnerInstances(reader, base, profile, 16, collect, &records, enumeration));

    // Layout validation: every record prefix contains its fields; tags stay distinct.
    const auto& nubbyLayout = profile.layout;
    assert(ValidateGmlRunnerLayout(nubbyLayout) && !ValidateGmlRunnerLayout(GmlRunnerLayout{}));
    const auto layoutRejected = [](const GmlRunnerLayout& bad) { const char* why = nullptr; return !ValidateGmlRunnerLayout(bad, &why) && why; };
    { auto bad = nubbyLayout; bad.context.pc = bad.context.bytes - 2; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.context.bytes = kGmlRunnerMaxRecordBytes + 1; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.code.bytes = 0x20; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.code.kindMin = 3; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.callRecord.magicValue = 0; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.object.objectIndex = bad.object.instanceNumber + 2; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.variableMap.entryHash = bad.variableMap.entryBytes; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.registry.nodeObject = bad.registry.nodeBytes - 4; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.names.extent = bad.names.count; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.names.firstStaticId = 0; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.values.booleanTag = bad.values.realTag; assert(layoutRejected(bad)); }
    { auto bad = nubbyLayout; bad.values.booleanEncoding = GmlBooleanEncoding::Unknown; assert(layoutRejected(bad)); }
    assert(GmlRunnerValueKind(nubbyLayout, 0) == GmlNumericKind::Real && GmlRunnerValueKind(nubbyLayout, 7) == GmlNumericKind::Int32 &&
           GmlRunnerValueKind(nubbyLayout, 10) == GmlNumericKind::Int64 && GmlRunnerValueKind(nubbyLayout, 13) == GmlNumericKind::Boolean &&
           GmlRunnerValueKind(nubbyLayout, 1) == GmlNumericKind::None);

    // Readers follow the profile's layout, not fixed offsets: the same records
    // written at other offsets read only through the matching layout.
    GmlRunnerProfile shifted = profile;
    auto& sc = shifted.layout.context;
    for (uint16_t* offset : {&sc.nativeParent, &sc.operandBuffer, &sc.localObject, &sc.self, &sc.other, &sc.code,
                             &sc.arguments, &sc.argumentCount, &sc.bytecodeBase, &sc.anchor, &sc.blob,
                             &sc.operandCapacity, &sc.pc, &sc.logicalDepth, &sc.bytecodeLength}) *offset += 0x40;
    sc.bytes += 0x40;
    auto& sk = shifted.layout.code;
    for (uint16_t* offset : {&sk.kind, &sk.blob, &sk.name, &sk.index, &sk.compiledCode, &sk.entryOffset,
                             &sk.localsCount, &sk.argumentsCount}) *offset += 0x20;
    sk.bytes += 0x20;
    shifted.layout.variableMap = {.bytes = 0x20, .capacity = 0x08, .count = 0x0c, .mask = 0x10, .entries = 0x18,
                                  .entryBytes = 0x18, .entryValue = 0x08, .entryId = 0x00, .entryHash = 0x04};
    shifted.layout.object.instanceNumber = 0xd0;
    shifted.layout.object.objectIndex = 0xc4; // reversed and separated
    shifted.layout.values = {.realTag = 3, .int32Tag = 4, .int64Tag = 5, .booleanTag = 6,
                             .booleanEncoding = GmlBooleanEncoding::Int32};
    assert(ValidateGmlRunnerProfile(shifted));
    constexpr uint64_t shiftedCode = heap + 0x30000, shiftedContext = heap + 0x31000;
    constexpr uint64_t shiftedMap = heap + 0x32000, shiftedEntries = heap + 0x33000, shiftedObject = heap + 0x34000;
    m.put<uint32_t>(anchor + 0x10, 0x88);
    m.put<uint64_t>(shiftedCode, base + profile.codeVtableRva);
    m.put<uint32_t>(shiftedCode + sk.kind, 1);
    m.put<uint64_t>(shiftedCode + sk.blob, blob);
    m.put<uint64_t>(shiftedCode + sk.name, name);
    m.put<uint32_t>(shiftedCode + sk.index, 1);
    m.put<uint32_t>(shiftedCode + sk.entryOffset, 4);
    assert(ReadGmlRunnerCode(reader, base, shifted, shiftedCode, codeView) && codeView.entryOffset == 4);
    assert(!ReadGmlRunnerCode(reader, base, profile, shiftedCode, codeView));
    assert(!ReadGmlRunnerCode(reader, base, shifted, code, codeView));
    m.put<uint64_t>(shiftedContext + sc.operandBuffer, buffer);
    m.put<uint64_t>(shiftedContext + sc.localObject, object);
    m.put<uint64_t>(shiftedContext + sc.self, object);
    m.put<uint64_t>(shiftedContext + sc.code, shiftedCode);
    m.put<uint64_t>(shiftedContext + sc.arguments, arguments);
    m.put<uint32_t>(shiftedContext + sc.argumentCount, 1);
    m.put<uint64_t>(shiftedContext + sc.bytecodeBase, bytecode);
    m.put<uint64_t>(shiftedContext + sc.anchor, anchor);
    m.put<uint64_t>(shiftedContext + sc.blob, blob);
    m.put<uint32_t>(shiftedContext + sc.operandCapacity, 0x8000);
    m.put<uint32_t>(shiftedContext + sc.pc, 4);
    m.put<uint32_t>(shiftedContext + sc.logicalDepth, 1);
    m.put<uint32_t>(shiftedContext + sc.bytecodeLength, 64);
    assert(ReadGmlRunnerContext(reader, base, shifted, shiftedContext, 4, anchor - 4, contextView) &&
           contextView.code.address == shiftedCode && contextView.logicalDepth == 1 && contextView.operandCapacity == 0x8000);
    assert(!ReadGmlRunnerContext(reader, base, profile, shiftedContext, 4, anchor - 4, contextView));
    m.put<uint32_t>(shiftedMap + 0x08, 8);
    m.put<uint32_t>(shiftedMap + 0x0c, 1);
    m.put<uint32_t>(shiftedMap + 0x10, 7);
    m.put<uint64_t>(shiftedMap + 0x18, shiftedEntries);
    m.put<uint32_t>(shiftedEntries, 100001);
    m.put<uint32_t>(shiftedEntries + 4, 100002);
    m.put<uint64_t>(shiftedEntries + 8, value);
    assert(ReadGmlRunnerVariableMap(reader, shifted, shiftedMap, map) && map.entries == shiftedEntries);
    assert(ReadGmlRunnerVariableEntry(reader, shifted, map, 0, entry) && entry.valueAddress == value && entry.runtimeId == 100001);
    assert(!ReadGmlRunnerVariableMap(reader, profile, shiftedMap, map));
    m.put<uint64_t>(shiftedObject, base + profile.instanceVtableRva);
    m.put<uint32_t>(shiftedObject + 0x7c, 1);
    m.put<uint32_t>(shiftedObject + 0xd0, 100001);
    m.put<uint32_t>(shiftedObject + 0xc4, 207);
    assert(ReadGmlRunnerObject(reader, base, shifted, shiftedObject, objectView) &&
           objectView.instanceNumber == 100001 && objectView.objectIndex == 207);
    assert(GmlRunnerValueKind(shifted.layout, 6) == GmlNumericKind::Boolean && GmlRunnerValueKind(shifted.layout, 13) == GmlNumericKind::None);
    std::cout << "GameMaker runner adapter tests passed\n";
}
