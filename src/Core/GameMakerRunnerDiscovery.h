#pragma once

// Signature discovery of runner hook sites and data fields in an on-disk x64 PE.
// A discovered profile is a candidate, not an adapter: it names no executable
// hash, claims no capabilities, and is never accepted for live instrumentation.
// Its record layout is the target adapter's: signatures pin only the offsets
// their concrete bytes contain, so the rest is an assumption about the build.
// Patterns wildcard only rel32 and RIP-relative displacements. Displaced
// instructions and struct offsets stay concrete, so a runner whose layout
// differs fails to match instead of matching with the wrong layout.
#include "GameMakerRunner.h"
#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

enum class GmlRunnerField : uint8_t {
    InterpreterEntry, InstructionDispatch, InstanceConstructor, InstanceDestructor,
    DebuggerObject, GlobalObject, VariableNames, VariableNameCount, ModernNamesFlag,
    InstanceVtable, ObjectVtable, InstanceRegistry, CodeVtable,
    Count
};
std::string_view GmlRunnerFieldName(GmlRunnerField field) noexcept;

// Capture spans are pattern-relative [offset, end).
enum class GmlRunnerCaptureKind : uint8_t {
    HookSite,   // displaced original instruction bytes of a hook-site field
    RipTarget,  // disp32 at offset, relative to end; field RVA = target - addend
    CallTarget, // rel32 at offset, relative to end; must equal a field captured elsewhere
};
struct GmlRunnerCapture {
    GmlRunnerCaptureKind kind = GmlRunnerCaptureKind::HookSite;
    GmlRunnerField field = GmlRunnerField::Count;
    uint16_t offset = 0, end = 0;
    int32_t addend = 0;
};
inline constexpr size_t kGmlMaxSignatureCaptures = 4;
struct GmlRunnerSignature {
    std::string_view name;
    std::string_view pattern; // ParseSignature syntax
    std::array<GmlRunnerCapture, kGmlMaxSignatureCaptures> captures{};
    uint8_t captureCount = 0;
};
// Derived from the Nubby build 25109973 runner (docs/GAMEMAKER_RUNNER.md). Each
// pattern matches exactly once in that executable; other runtime builds are unverified.
std::span<const GmlRunnerSignature> NubbyDerivedRunnerSignatures() noexcept;

enum class GmlRunnerDiscoveryStatus : uint8_t {
    Discovered, InvalidAdapter, InvalidImage, InvalidSignature, Missing, Ambiguous,
    OutOfRange, Conflict, IncompatibleSite, Incomplete
};
struct GmlRunnerSignatureMatch {
    std::string_view name;
    uint32_t matches = 0; // capped at 2: discovery distinguishes only none, unique and ambiguous
    uint32_t rva = 0;     // first match
};
struct GmlRunnerDiscovery {
    GmlRunnerDiscoveryStatus status = GmlRunnerDiscoveryStatus::InvalidImage;
    std::string error;        // first failure; empty on success
    GmlRunnerProfile profile; // candidate, meaningful only when ok()
    std::vector<GmlRunnerSignatureMatch> signatures;
    bool ok() const noexcept { return status == GmlRunnerDiscoveryStatus::Discovered; }
};
// Searches only executable sections of `file`. Every signature must match exactly
// once, every field must be captured, and all captures of a field must agree.
// Hook-site bytes must equal `adapter`'s displaced instructions, which its compiled
// helper gates replay; data fields must lie in non-executable sections. The
// candidate takes `adapter`'s id and layout, names no hash and claims no capabilities.
GmlRunnerDiscovery DiscoverGmlRunnerProfile(std::span<const uint8_t> file,
    const GmlRunnerProfile& adapter = NubbyGameMakerRunner(),
    std::span<const GmlRunnerSignature> signatures = NubbyDerivedRunnerSignatures());

} // namespace ds
