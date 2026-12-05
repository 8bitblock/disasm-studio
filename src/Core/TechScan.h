#pragma once
//
// TechScan.h
// Real capability/technique detection over a loaded binary: imported-API
// grouping (anti-debug / network / crypto / injection / dynamic-API / spawn),
// packer section-name signatures, and distinctive byte patterns (direct syscall
// stub, AES S-box, SHA-256 constants). Pure logic over BinaryFile so it is
// unit-testable; the Binary Tech tab renders the result.
//
#include "PackerDetect.h"
#include "PayloadCarve.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace ds {

class BinaryFile;

struct Capability {
    std::string name;
    std::string category;   // crypto / anti-debug / network / packer / injection / dynamic / spawn / evasion
    float       confidence = 0.0f;  // 0..1
    uint64_t    address    = 0;     // representative VA (VA 0 is valid)
    std::string detail;             // human-readable evidence (APIs / section / pattern)
    std::string analyzer;           // source analyzer name (additions.md: findings carry provenance)
    // For byte-pattern capabilities: every *mapped* VA the pattern was found at,
    // bounded by an internal cap. File-only/overlay hits remain evidence but are
    // deliberately not fabricated into navigable VAs. hitCount is the number of
    // pattern occurrences observed (and can therefore exceed addresses.size()).
    // Empty for import/section evidence. address == addresses.front() when valid.
    std::vector<uint64_t> addresses;
    size_t                hitCount = 0;
    bool                  addressValid = false;
    // Category "payload": the validated decode descriptor, so the payload can
    // be re-decoded from the same image bytes and saved for analysis.
    std::shared_ptr<const EmbeddedPayload> payload;
};

// Convert a packer triage report into Binary Tech capabilities: identified
// families ("UPX packer"), an unidentified packed/suspicious verdict, and each
// static tail-jump OEP hint (category "unpack", addressed at the jump site).
std::vector<Capability> PackerCapabilities(const PackerReport& packer);

// Convert carved embedded-PE payloads (category "payload"). File-only hits
// (overlay) keep addressValid false rather than inventing a VA.
std::vector<Capability> PayloadCapabilities(const BinaryFile& bin, const PayloadScanResult& payloads);

// Detect capabilities in the loaded image. Returns an empty list for a clean /
// trivial binary (no fabricated results). Sorted by descending confidence.
std::vector<Capability> ScanCapabilities(
    const BinaryFile& bin,
    const std::function<bool()>& cancelled = {});

} // namespace ds
