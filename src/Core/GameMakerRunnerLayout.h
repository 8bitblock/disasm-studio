#pragma once

// Record layout a runner adapter reads. Offsets are bytes from the start of each
// record; `bytes` is the prefix a reader copies and must contain every field it
// names. An all-zero layout is invalid, so a profile that omits its layout fails
// validation instead of inheriting another runner's offsets. Register roles and
// displaced-instruction replay are not described here: the compiled gates own
// them, and hook-site byte identity pins them. Trivially copyable: this record
// also crosses the host/helper boundary in GmlHelperInitConfig.
#include <array>
#include <cstdint>
#include <type_traits>

namespace ds {

enum class GmlBooleanEncoding : uint32_t { Unknown = 0, Float64, Int32, Int64 };
inline constexpr uint32_t kGmlRunnerMaxRecordBytes = 0x100; // bounds stack copies in the helper

// One instrumentation site: the exact bytes displaced by its rel32 detour. The
// asm gates replay these, so live-image bytes and this array must match exactly.
struct GmlRunnerHookSite {
    uint32_t rva = 0, byteCount = 0;
    std::array<uint8_t, 16> original{};
    bool operator==(const GmlRunnerHookSite&) const = default;
};
inline constexpr uint32_t kGmlRunnerRelayUnwindBytes = 24;

struct GmlRunnerLayout {
    struct Context { // VM execution context, addressed by the dispatch register
        uint16_t bytes = 0;
        uint16_t nativeParent = 0, operandBuffer = 0, localObject = 0, self = 0, other = 0, code = 0;
        uint16_t arguments = 0, argumentCount = 0, bytecodeBase = 0, anchor = 0, blob = 0;
        uint16_t operandCapacity = 0, pc = 0, logicalDepth = 0, bytecodeLength = 0;
        bool operator==(const Context&) const = default;
    } context;
    struct Code { // CCode
        uint16_t bytes = 0;
        uint16_t kind = 0, blob = 0, name = 0, index = 0, compiledCode = 0;
        uint16_t entryOffset = 0, localsCount = 0, argumentsCount = 0;
        uint32_t kindMin = 0, kindMax = 0; // accepted interpreted-code kinds
        bool operator==(const Code&) const = default;
    } code;
    struct Blob { // shared bytecode body
        uint16_t bytes = 0, length = 0, bytecode = 0;
        bool operator==(const Blob&) const = default;
    } blob;
    struct CallRecord { // caller state saved on the operand stack by a script call
        uint16_t bytes = 0;
        uint16_t magic = 0, returnPc = 0, argumentCount = 0, previousAnchorDistance = 0, argumentsDistance = 0;
        uint16_t self = 0, other = 0, code = 0, blob = 0, localObject = 0;
        uint32_t magicValue = 0;
        bool operator==(const CallRecord&) const = default;
    } callRecord;
    struct Object { // YYObject, and CInstance fields read outside the prefix
        uint16_t bytes = 0;
        uint16_t directValues = 0, variableMap = 0, variableCapacity = 0, type = 0;
        uint16_t instanceNumber = 0, objectIndex = 0;
        uint32_t instanceType = 0;
        bool operator==(const Object&) const = default;
    } object;
    struct VariableMap { // header, then fixed-size entries
        uint16_t bytes = 0, capacity = 0, count = 0, mask = 0, entries = 0;
        uint16_t entryBytes = 0, entryValue = 0, entryId = 0, entryHash = 0;
        bool operator==(const VariableMap&) const = default;
    } variableMap;
    struct Registry { // raw-ID instance registry header at instanceRegistryRva
        uint16_t bytes = 0, buckets = 0, mask = 0, count = 0;
        uint16_t bucketBytes = 0, bucketHead = 0, bucketTail = 0;
        uint16_t nodeBytes = 0, nodePrevious = 0, nodeNext = 0, nodeId = 0, nodeObject = 0;
        bool operator==(const Registry&) const = default;
    } registry;
    struct Names { // static runtime-variable names
        uint16_t count = 0, extent = 0; // offsets from variableNameCountRva
        uint32_t firstStaticId = 0;
        bool operator==(const Names&) const = default;
    } names;
    struct Values { // canonical 16-byte RValue type tags
        uint32_t realTag = 0, int32Tag = 0, int64Tag = 0, booleanTag = 0;
        GmlBooleanEncoding booleanEncoding = GmlBooleanEncoding::Unknown;
        bool operator==(const Values&) const = default;
    } values;
    uint32_t reserved = 0; // keeps the record 8-byte aligned inside GmlHelperInitConfig
    bool operator==(const GmlRunnerLayout&) const = default;
};
static_assert(std::is_trivially_copyable_v<GmlRunnerLayout> && std::is_standard_layout_v<GmlRunnerLayout>);
static_assert(sizeof(GmlRunnerLayout) == 192);

// The POD projection of a runner adapter that crosses the host/helper boundary.
// It is everything the helper needs to validate the live image and read its
// records; the profile's non-POD name/sha256 stay host-side. A discovered
// (unpinned) profile sends the same binding with pinned=0 and, when its native
// interpreter frame is unproven, an empty dispatch relay unwind. The helper
// reconstructs a profile from this and never trusts its own compiled table for
// an authorized unverified adapter.
struct GmlRunnerBinding {
    uint32_t adapterId = 0;
    uint32_t pinned = 0;       // 1 iff the host matched an exact executable SHA-256
    uint32_t imageSize = 0;
    uint32_t capabilityMask = 0;
    uint32_t debuggerObjectRva = 0, globalObjectRva = 0, variableNamesRva = 0, variableNameCountRva = 0;
    uint32_t modernNamesFlagRva = 0, instanceVtableRva = 0, objectVtableRva = 0, codeVtableRva = 0;
    uint32_t instanceRegistryRva = 0;
    uint32_t dispatchUnwindBytes = 0; // 0 => no body-state relay unwind is proven for this build
    GmlRunnerHookSite interpreterEntry, instructionDispatch, instanceConstructor, instanceDestructor;
    GmlRunnerLayout layout;
    std::array<uint8_t, kGmlRunnerRelayUnwindBytes> dispatchUnwind{};
    uint32_t reserved = 0, reserved2 = 0; // zero; also keeps the record 8-byte sized
    bool operator==(const GmlRunnerBinding&) const = default;
};
static_assert(std::is_trivially_copyable_v<GmlRunnerBinding> && std::is_standard_layout_v<GmlRunnerBinding>);
static_assert(sizeof(GmlRunnerBinding) % 8 == 0); // keeps GmlHelperInitConfig's prefix/codes offsets aligned

} // namespace ds
