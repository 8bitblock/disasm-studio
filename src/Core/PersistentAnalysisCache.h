#pragma once
//
// PersistentAnalysisCache.h
// Disk-backed persistent serialization and cache for deterministic static-analysis
// discoveries so function analyses, guessed function names, cross-references,
// call graphs, crypto/algorithm signatures, packer/runtime/firmware discovery,
// and Binary Tech capabilities do not need to be recomputed on every startup.
//
// Stored under `<ProjectsDir>/cache/<pristineHash>_v<schema>_<slug>_<keyHash>.dscache`
// using atomic replacement (`atomic_file::Write`) and strict header/key +
// FNV-1a64 payload checksum verification. Any patch, analyst override, decoder
// change, library catalog update, or schema bump cleanly invalidates the entry.
//
// Lives in WindowsServices (uses ProjectsDir + AtomicFile; no ImGui/UI/Win32).
//

#include "AnalysisCache.h"
#include "AnalysisOutputs.h"
#include "FirmwareSniffer.h"
#include "JavaScan.h"
#include "PackerDetect.h"
#include "RuntimeScan.h"
#include "TechScan.h"

#include <cstdint>
#include <filesystem>
#include <vector>

namespace ds {

inline constexpr uint32_t kPersistentAnalysisCacheFormatVersion = 2;
inline constexpr size_t   kPersistentAnalysisCacheMaxBytes = 48u * 1024u * 1024u;

struct PersistentStaticDiscoveryKey {
    uint64_t pristineHash = 0;
    uint64_t orderedPatchDigest = 0;
    uint64_t mappingDigest = 0;
    uint32_t schemaVersion = kAnalysisSchemaVersion;

    bool operator==(const PersistentStaticDiscoveryKey& other) const noexcept = default;
};

struct PersistentStaticDiscoverySnapshot {
    JavaScanResult java;
    RuntimeScanResult runtime;
    PackerReport packer;
    FirmwareDetection firmware;
};

struct PersistentCacheSummary {
    size_t fileCount = 0;
    uint64_t totalBytes = 0;
};

// Directory where persistent discovery cache files live (respects DS_PROJECTS_DIR).
std::filesystem::path PersistentAnalysisCacheDir();

// Deterministic cache file path for a given AnalysisCacheKey (empty if pristineHash == 0
// or pass is not one of the disk-persisted passes).
std::filesystem::path PersistentAnalysisCachePath(const AnalysisCacheKey& key);

// Deterministic cache file path for static application discovery or capabilities.
std::filesystem::path PersistentStaticDiscoveryPath(const PersistentStaticDiscoveryKey& key,
                                                    const char* slug);

// Save / load deterministic pass results. Any I/O error, truncation, checksum
// mismatch, or key mismatch returns false without modifying `out`.
bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const StringsAnalysisOutput& out);
bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 StringsAnalysisOutput& out);

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const FunctionsAnalysisOutput& out);
bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 FunctionsAnalysisOutput& out);

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const XrefAnalysisOutput& out);
bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 XrefAnalysisOutput& out);

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const CallGraphAnalysisOutput& out);
bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 CallGraphAnalysisOutput& out);

bool SavePersistentAnalysisCache(const AnalysisCacheKey& key,
                                 const IntentAnalysisOutput& out);
bool LoadPersistentAnalysisCache(const AnalysisCacheKey& key,
                                 IntentAnalysisOutput& out);

// Save / load static application discovery metadata (Java/Runtime/Packer/Firmware).
bool SavePersistentStaticDiscovery(const PersistentStaticDiscoveryKey& key,
                                   const PersistentStaticDiscoverySnapshot& out);
bool LoadPersistentStaticDiscovery(const PersistentStaticDiscoveryKey& key,
                                   PersistentStaticDiscoverySnapshot& out);

// Save / load discovered Binary Tech capabilities and signatures (ScanCapabilities +
// ScanAlgorithms + PackerCapabilities + PayloadCapabilities).
bool SavePersistentCapabilities(const PersistentStaticDiscoveryKey& key,
                                const std::vector<Capability>& caps);
bool LoadPersistentCapabilities(const PersistentStaticDiscoveryKey& key,
                                std::vector<Capability>& capsOut);

// Cache inspection and binary-scoped invalidation helpers.
PersistentCacheSummary InspectPersistentAnalysisCache();
size_t PurgePersistentAnalysisCacheForBinary(uint64_t pristineHash);

} // namespace ds
