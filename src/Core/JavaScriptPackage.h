#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ds {

enum class SourcePackageKind { Standalone, Directory, Asar };
enum class SourceEntryKind { JavaScript, TypeScript, Json, Html, Css, Other };

struct SourceEntry {
    std::string path; // UTF-8, package-relative, forward slashes.
    uint64_t size = 0;
    uint64_t offset = 0; // Absolute archive offset; zero for ordinary files.
    SourceEntryKind kind = SourceEntryKind::Other;
    bool unpacked = false;
    bool link = false;
    bool readable = false;
    std::string limitation;
    uint64_t fileStamp = 0;
    uint64_t fileIdentity = 0;
};

struct SourcePackage {
    std::string path; // Canonical UTF-8 archive, standalone file or directory.
    std::string rootPath;
    std::string name;
    std::string entryPath;
    SourcePackageKind kind = SourcePackageKind::Standalone;
    std::vector<SourceEntry> entries;
    std::vector<std::string> warnings;
    std::string error;
    bool cancelled = false;
    uint64_t fileSize = 0;
    uint64_t fileStamp = 0;
    uint64_t fileIdentity = 0;
    bool ok() const { return error.empty() && !cancelled; }
};

struct SourceEntryRead {
    std::string text;
    std::string error;
    bool cancelled = false;
    bool ok() const { return error.empty() && !cancelled; }
};

using SourceCancel = std::function<bool()>;
inline constexpr uint64_t kSourceTextLimit = 16ull * 1024 * 1024;

// Cheap extension check only: does not inspect files or treat EXEs as source.
bool IsSourcePackagePath(const std::string& path);
const char* SourceEntryKindName(SourceEntryKind kind);

// Bounded, read-only inspection. Never executes code, extracts archives, follows
// archive links or reads unpacked sidecars. Cancellation is checked between reads.
SourcePackage LoadSourcePackage(const std::string& path, const SourceCancel& cancel = {});
SourceEntryRead ReadSourceEntry(const SourcePackage& package, size_t index,
                                const SourceCancel& cancel = {});

} // namespace ds
