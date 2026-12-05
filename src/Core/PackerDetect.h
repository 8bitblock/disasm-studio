#pragma once
//
// PackerDetect.h
// Bounded, evidence-bearing packer/protector triage for PE images. Combines
// entry-point stub signatures, known section names and header markers with
// generic structural anomalies (entry placement, virtual-only executable
// sections, W+X code, per-section entropy, loader-only import shapes) and
// recognizes static tail jumps that hand control to a runtime-filled section.
//
// Every output is a scored hypothesis with its evidence. A family name, a
// "packed" verdict or a tail-jump OEP hint never proves the image is packed or
// that execution reaches the hinted address; unknown remains unknown. Pure
// logic over BinaryFile: no process access, no filesystem I/O, no UI.

#include "UnpackEngine.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ds {

class BinaryFile;

enum class PackerClass : uint8_t {
    Unknown = 0,
    Compressor,        // restores original code then transfers to the OEP
    Protector,         // anti-debug, import redirection, often encryption
    Virtualizer,       // code may execute inside a VM; OEP can be virtualized
    Installer,         // archive/container; extract rather than unpack
    ManagedObfuscator, // .NET metadata/IL obfuscation; native unpacking N/A
};

enum class PackerVerdict : uint8_t {
    NotIndicated = 0,  // no bounded indicator reached the suspicious threshold
    Suspicious,        // generic indicators only
    Packed,            // a family signature or strong combined evidence
};

// Workbench route the evidence suggests. Advice only: it never starts a
// workflow, selects an OEP or grants execution authority.
enum class PackerRoute : uint8_t {
    None = 0,
    StaticPackedPeRecovery, // PACKER_INFO / LZMA static recovery first
    AdaptiveUnpack,         // live observation with suggestedStrategy
    PassiveDump,            // query/read-only snapshot after settling
    ExtractContainer,       // installer/overlay payload extraction
    ManagedDeobfuscation,   // outside the native unpack workflows
};

struct PackerEvidence {
    std::string code;     // stable identifier, e.g. "ep-signature", "virtual-only-code"
    std::string detail;   // human-readable bounded evidence text
    float weight = 0.0f;  // contribution to the generic packed score, [0, 1]
    uint64_t va = 0;      // VA zero is valid when vaValid
    bool vaValid = false;
    uint64_t fileOffset = 0;
    bool fileOffsetValid = false;
};

struct PackerIdentification {
    std::string family;   // "UPX", "VMProtect", ...
    std::string version;  // only when read from an explicit marker; else empty
    PackerClass cls = PackerClass::Unknown;
    float confidence = 0.0f;
    std::vector<PackerEvidence> evidence;
};

// A static control transfer from the stub into a section whose bytes are not
// present in the file image (or are all zero there). Hypothesis only.
struct PackerOepHint {
    uint64_t targetVA = 0;      // candidate OEP
    uint64_t sourceVA = 0;      // the transfer instruction
    std::string targetSection;
    std::string pattern;        // recognized transfer/stack-restore shape
    float confidence = 0.0f;
};

struct PackerSectionStat {
    std::string name;
    uint64_t rva = 0, virtualSize = 0, rawSize = 0;
    uint32_t characteristics = 0;
    bool executable = false, writable = false, containsEntry = false;
    bool entropyKnown = false;   // false when no bytes were available
    double entropy = 0.0;        // bits/byte over the available bytes
};

struct PackerDetectOptions {
    size_t maxEntropyBytesPerSection = 64u << 20;
    size_t maxTailScanBytes = 4u << 20;
    size_t maxManagedMarkerScanBytes = 64u << 20;
    size_t maxOepHints = 4;
};

struct PackerReport {
    bool applicable = false;   // PE image with a mapped entry point
    bool cancelled = false;
    bool partial = false;      // a bounded scan reached its cap
    PackerVerdict verdict = PackerVerdict::NotIndicated;
    float score = 0.0f;        // generic packed score (noisy-or of weights), [0, 1]
    std::vector<PackerIdentification> families; // best first
    std::vector<PackerEvidence> evidence;       // generic structural evidence
    std::vector<PackerOepHint> oepHints;        // best first
    std::vector<PackerSectionStat> sections;
    PackerRoute route = PackerRoute::None;
    UnpackStrategy suggestedStrategy = UnpackStrategy::Hybrid;
    std::string routeAdvice;
    std::string summary;
};

PackerReport DetectPacker(const BinaryFile& binary,
                          const PackerDetectOptions& options = {},
                          const std::function<bool()>& cancelled = {});

const char* PackerClassName(PackerClass cls) noexcept;
const char* PackerVerdictName(PackerVerdict verdict) noexcept;
const char* PackerRouteName(PackerRoute route) noexcept;

} // namespace ds
