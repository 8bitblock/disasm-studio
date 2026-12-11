#pragma once
//
// PeRepack.h
// Pure Foundation PE32/PE32+ UPX-style container repacker and UPX1 stream
// unpacker. Packages active (patched) or pristine PE executables into a
// Windows-runnable UPX0/UPX1 container with a real x86/x64 decompression,
// section-mapping, relocation, and IAT-resolution loader stub ending in a
// standard UPX tail jump, verified by immediate byte-for-byte + Adler-32
// round-trip recovery.
//
// Pure C++20: no Win32, filesystem, or UI dependencies.
//
#include "AntiDebug.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace ds {

enum class PeRepackSourceMode : uint8_t {
    ActivePatched = 0,
    PristineBaseline,
};

enum class PeRepackStrategy : uint8_t {
    Auto = 0,               // InPlaceChecksumRepair for protector/.NET/DLL/overlay PEs, else UpxContainer
    UpxContainer,           // Standalone UPX0/UPX1 container (.repacked.exe) with stamped PE CheckSum
    InPlaceChecksumRepair,  // Direct byte-patched PE with recalculated OptionalHeader.CheckSum & cleaned cert header
};

struct PeRepackPatchSpan {
    uint32_t rva = 0;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
};

struct PeRepackContextItem {
    uint64_t va = 0;
    std::string text;
};

struct PeRepackEmbeddedContext {
    std::string sourceName;
    uint64_t sourceHash = 0;
    std::vector<PeRepackContextItem> names;
    std::vector<PeRepackContextItem> comments;
    std::vector<PeRepackContextItem> bookmarks;
    std::string notes;

    bool empty() const noexcept {
        return sourceName.empty() && sourceHash == 0 && names.empty() &&
               comments.empty() && bookmarks.empty() && notes.empty();
    }
};

struct PeRepackOptions {
    PeRepackSourceMode mode = PeRepackSourceMode::ActivePatched;
    PeRepackStrategy strategy = PeRepackStrategy::Auto;
    std::optional<std::span<const uint8_t>> parentPackedPe;
    PeRepackEmbeddedContext context;
    bool embedContext = true;
    bool sourceAlreadyPacked = false;
    bool sourceHasResidualProtector = false;
    bool sourceEntryUnverified = false;
    std::string sourcePackerSummary;
    bool stripInvalidatedAuthenticode = true;
};

struct PeRepackResult {
    bool ok = false;
    bool is64 = false;
    bool roundTripVerified = false;
    PeRepackStrategy strategyUsed = PeRepackStrategy::UpxContainer;
    uint64_t imageBase = 0;
    uint32_t originalEntryRva = 0;
    uint32_t stubEntryRva = 0;
    uint32_t tailJumpRva = 0;
    uint32_t payloadSize = 0;
    uint32_t payloadAdler32 = 0;
    uint32_t peCheckSum = 0;
    size_t packedSize = 0;
    size_t appliedPatchByteCount = 0;
    std::vector<PeRepackPatchSpan> mappedPatchSpans;
    std::vector<uint8_t> packedPe;
    std::vector<std::string> warnings;
    std::vector<std::string> notes;
    std::string error;
};

// Compute the standard Windows PE OptionalHeader.CheckSum (16-bit folding ones'-complement
// sum skipping the 4-byte CheckSum field, plus total file byte length). Returns 0 if `peBytes`
// does not have a valid PE32/PE32+ optional header CheckSum field.
uint32_t ComputePeFileCheckSum(std::span<const uint8_t> peBytes, size_t* checkSumOffsetOut = nullptr);

struct PeInPlaceIntegrityRepairResult {
    bool isPe = false;
    bool modified = false;
    bool checkSumUpdated = false;
    bool authenticodeCleared = false;
    bool forceIntegrityCleared = false;
    uint32_t oldCheckSum = 0;
    uint32_t newCheckSum = 0;
    uint32_t clearedCertBytes = 0;
};

// Repair PE32/PE32+ header integrity fields in-place after byte patches have been applied:
// clears invalidated Authenticode DataDirectory[4] + trailing EOF WIN_CERTIFICATE bytes and
// IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY when `stripInvalidatedAuthenticode` is true, and
// recalculates OptionalHeader.CheckSum whenever a non-zero CheckSum or signature was present.
PeInPlaceIntegrityRepairResult RepairPatchedPeIntegrityHeadersInPlace(
    std::vector<uint8_t>& peBytes,
    bool binaryWasPatched,
    bool stripInvalidatedAuthenticode = true);

struct PatchSessionBaselineSpan {
    uint64_t fileOffset = 0;
    std::vector<uint8_t> pristineBytes;
};

struct PatchLauncherManifest {
    std::string targetFileName;
    std::string targetFallbackPath;
    bool targetIs64 = true;
    bool immediateDebugLaunch = false;
    bool useMemoryWriteFallback = false;
    bool preferUnpackedTarget = false; // explicit opt-in only; default false targets the real normal .exe
    bool isUnpackedTarget = false;     // true when patches were authored against an unpacked analysis file
    bool hasSelfIntegrityCheck = false;
    uint64_t sourceImageBase = 0;      // static ImageBase of analysis image for ASLR pointer rebasing
    uint32_t sourceSizeOfImage = 0;    // static SizeOfImage of analysis image for ASLR pointer rebasing
    uint32_t settleDelayMs = 0;        // 0 ms default so startup checks do not run before patches apply
    uint32_t timeoutMs = 20000;
    std::vector<uint64_t> pinnedRvas;
    std::vector<VirtualPatchRule> virtualRules;
    std::vector<PeRepackPatchSpan> memoryWriteSpans;
    std::vector<PatchSessionBaselineSpan> baselineSpans;
};

enum class PatchSpanLiveMatchStatus : uint8_t {
    Mismatch = 0,
    MatchedOriginal = 1,
    AlreadyPatched = 2,
};

// Matches `liveBytes` at `liveModuleBase + span.rva` against `span.origBytes` or `span.patchedBytes`,
// accounting for 64KB-aligned ASLR pointer relocations when `liveModuleBase != sourceImageBase`.
PatchSpanLiveMatchStatus MatchAndRebasePatchSpanForLiveBase(
    const PeRepackPatchSpan& span,
    std::span<const uint8_t> liveBytes,
    bool is64Bit,
    uint64_t sourceImageBase,
    uint32_t sourceSizeOfImage,
    uint64_t liveModuleBase,
    std::vector<uint8_t>& rebasedPatchedOut);

// Strip unpacked/recovered artifact suffixes (e.g. `.unpacked.exe`, `.static-unpacked.exe`,
// `.static-recovered-analysis.exe`, `.passive-reconstructed.exe`, `_unpacked.exe`, `.repacked.exe`)
// to obtain the real normal executable leaf name (e.g. `MyApp.exe`).
std::string ResolveRealNormalExecutableName(std::string_view fileNameOrPath,
                                            bool* wasUnpackedNameOut = nullptr);

// Same as ResolveRealNormalExecutableName, preserving any leading directory path.
std::string ResolveRealNormalExecutablePath(std::string_view fullPath,
                                            bool* wasUnpackedNameOut = nullptr);

// Return explicit opt-in unpacked candidate leaf filenames for `--unpacked` / `--prefer-unpacked`.
std::vector<std::string> BuildOrderedUnpackedCandidateNames(std::string_view primaryOrPackedName);

// Serialize/deserialize a `.dspatch` binary manifest (v1/v2) or `.patch.json` manifest.
bool SerializePatchLauncherManifest(const PatchLauncherManifest& manifest,
                                    std::vector<uint8_t>& bytesOut,
                                    std::string* errorOut = nullptr);

bool ParseJsonPatchLauncherManifest(std::string_view jsonText,
                                    PatchLauncherManifest& manifestOut,
                                    std::string* errorOut = nullptr);

bool ParsePatchLauncherManifest(std::span<const uint8_t> bytes,
                                PatchLauncherManifest& manifestOut,
                                std::string* errorOut = nullptr);

// Apply manifest spans to an on-disk PE byte buffer (for `--copy` and `--in-place` CLI modes)
// and update OptionalHeader.CheckSum headers when modified.
bool ApplyPatchManifestOfflineToPeBytes(const PatchLauncherManifest& manifest,
                                        std::vector<uint8_t>& peBytesInOut,
                                        bool allowUnpackedArtifactWrite = false,
                                        size_t* appliedSpanCountOut = nullptr,
                                        std::string* errorOut = nullptr);

enum class PatchCheckpointSpanStatus : uint8_t {
    Ready = 0,              // Pristine & active bytes match manifest original bytes -> clean apply
    AlreadyApplied,         // Active bytes already equal manifest patched bytes
    OverlapsExistingPatch,  // Pristine matches original, active already modified -> supersedes cleanly
    OrigMismatch,           // Pristine bytes differ from manifest original bytes -> skipped unless forced
    OutOfBounds,            // RVA is not backed by raw PE section bytes in the loaded binary
};

struct PatchCheckpointEntry {
    uint32_t rva = 0;
    uint64_t va = 0;
    std::vector<uint8_t> origBytes;
    std::vector<uint8_t> patchedBytes;
    PatchCheckpointSpanStatus status = PatchCheckpointSpanStatus::Ready;
    std::string note;
};

struct PatchCheckpointImportPlan {
    bool ok = false;
    std::string error;
    std::string targetFileName;
    bool manifestIs64 = true;
    bool isUnpackedTarget = false;
    std::vector<std::string> warnings;
    std::vector<PatchCheckpointEntry> entries;
    size_t readyCount = 0;
    size_t alreadyAppliedCount = 0;
    size_t overlapCount = 0;
    size_t mismatchCount = 0;
    size_t outOfBoundsCount = 0;
};

// Inspect a parsed `.dspatch` / `.patch.json` manifest against the currently loaded
// PE32/PE32+ image (`activePeBytes` + `pristinePeBytes`) and produce a verified
// checkpoint import plan so an analyst can restore a working patch set and continue.
PatchCheckpointImportPlan BuildPatchCheckpointImportPlan(
    std::span<const uint8_t> activePeBytes,
    std::span<const uint8_t> pristinePeBytes,
    const PatchLauncherManifest& manifest,
    bool includeMismatches = false);

// Build a companion `.cmd` launcher script that invokes `DisasmStudio.exe --run-patch-manifest`
// targeting the real normal executable by default (or an unpacked copy only if explicitly opted in).
std::string BuildPatchLauncherBatchScript(const std::string& hostDisasmStudioExePath,
                                          const std::string& manifestFileName,
                                          bool preferUnpackedTarget = false);

std::string BuildPatchLauncherBatchScript(const std::string& hostDisasmStudioExePath,
                                          const std::string& manifestFileName,
                                          const PatchLauncherManifest& manifest);

// Build a runnable UPX0/UPX1 PE32 or PE32+ container from `sourcePe` (or
// `pristinePe` when options.mode == PristineBaseline) and immediately verify
// exact byte-for-byte round-trip recovery.
PeRepackResult BuildRepackedUpxPe(std::span<const uint8_t> sourcePe,
                                  std::span<const uint8_t> pristinePe,
                                  const PeRepackOptions& options = {});

// Probe whether `file` carries a validated 0x55505831 ('UPX1') stream header
// inside its UPX1 section.
bool ProbeDsUpx1Stream(std::span<const uint8_t> file,
                       uint32_t& payloadLenOut,
                       uint32_t& adlerOut,
                       size_t& streamFileOffsetOut,
                       std::string* reason = nullptr);

// Decode and structurally validate a 0x55505831 ('UPX1') stream container,
// restoring the exact inner disk-layout PE and any embedded analyst context.
bool UnpackDsUpx1Stream(std::span<const uint8_t> file,
                        std::vector<uint8_t>& restoredPeOut,
                        PeRepackEmbeddedContext* contextOut = nullptr,
                        std::string* error = nullptr);

} // namespace ds
