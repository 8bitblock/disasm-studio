#include "Project.h"
#include "AtomicFile.h"
#include "ProjectCodecCommon.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <mutex>
#include <new>
#include <stdexcept>
#include <unordered_set>

namespace ds {

namespace fs = std::filesystem;
using json::Value;
using namespace project_codec;

// Autosave may commit a sidecar while the Projects tab reads or removes a
// recent entry. Serialize compound read-modify-write transactions so two
// individually atomic replacements cannot still lose a logical update.
static std::recursive_mutex gProjectStoreMutex;

std::string SerializeProject(const ProjectState& st) {
    Value root = Value::Obj();
    root.set("version", Value::Int(static_cast<int>(kCurrentSchema)));
    WriteIdentity(root, st);
    WriteInvestigations(root, st);
    WriteTypedAnnotations(root, st);
    WriteRawMapping(root, st);
    WriteSymbolAnnotations(root, st);
    WriteListingLayout(root, st);
    WriteLabels(root, st);
    WriteConnection(root, st);
    WriteBookmarks(root, st);
    WriteNativeBreakpoints(root, st);
    WritePatches(root, st);
    WriteWatches(root, st);
    WriteGmlDebug(root, st);
    WriteDerivedSources(root, st);
    return json::Dump(root, true);
}

static bool DeserializeProjectImpl(const std::string& text, ProjectState& out) {
    Value root;
    if (!json::Parse(text, root, kProjectJsonLimits) || !root.isObj()) return false;
    SchemaVersion sourceVersion;
    if (!MigrateToCurrentSchema(root, sourceVersion)) return false;
    ProjectState staging;
    if (!ReadTypedAnnotations(root, staging)) return false;
    if (!ReadIdentity(root, staging)) return false;
    if (!ReadInvestigations(root, staging)) return false;
    if (!ReadRawMapping(root, staging)) return false;
    if (!ReadSymbolAnnotations(root, staging)) return false;
    if (!ReadListingLayout(root, staging)) return false;
    if (!ReadLabels(root, staging)) return false;
    if (!ReadConnection(root, staging)) return false;
    if (!ReadBookmarks(root, staging)) return false;
    if (!ReadNativeBreakpoints(root, staging)) return false;
    if (!ReadGmlDebug(root, staging)) return false;
    if (!ReadPatches(root, staging)) return false;
    if (!ReadWatches(root, staging)) return false;
    if (!ReadDerivedSources(root, staging)) return false;
    out = std::move(staging);
    return true;
}

bool DeserializeProject(const std::string& text, ProjectState& out) {
    try {
        return DeserializeProjectImpl(text, out);
    } catch (const std::bad_alloc&) {
        return false;
    } catch (const std::length_error&) {
        return false;
    }
}

// ------------------------------------------------------------ filesystem ----

std::string ProjectsDir() {
    if (const char* over = std::getenv("DS_PROJECTS_DIR"); over && *over) return over;
    std::string base;
#ifdef _WIN32
    if (const char* appdata = std::getenv("APPDATA"); appdata && *appdata) base = std::string(appdata) + "\\DisasmStudio\\projects";
    else base = "DisasmStudio_projects";
#else
    if (const char* home = std::getenv("HOME"); home && *home) base = std::string(home) + "/.disasmstudio/projects";
    else base = "disasmstudio_projects";
#endif
    return base;
}

std::string ProjectPathForHash(uint64_t hash) {
    std::error_code ec;
    fs::create_directories(ProjectsDir(), ec);
    char name[32]; std::snprintf(name, sizeof(name), "%016llX.json", (unsigned long long)hash);
    return (fs::path(ProjectsDir()) / name).string();
}

static std::string recentsPath() {
    return (fs::path(ProjectsDir()) / "index.json").string();
}

ProjectLoadResult LoadProjectDetailed(uint64_t hash, ProjectState& out) {
    std::lock_guard<std::recursive_mutex> lock(gProjectStoreMutex);
    ProjectLoadResult result;
    try {
    if (!hash) {
        result.error = "project hash is zero";
        return result;
    }
    const fs::path path = ProjectPathForHash(hash);
    auto loadCandidate = [&](const fs::path& candidatePath, ProjectLoadAttempt& outcome,
                             ProjectState& candidate) {
        std::error_code existenceError;
        const bool exists = fs::exists(candidatePath, existenceError);
        if (existenceError) {
            outcome = ProjectLoadAttempt::Unavailable;
            return;
        }
        if (!exists) {
            outcome = ProjectLoadAttempt::Missing;
            return;
        }
        std::string text;
        if (!atomic_file::Read(candidatePath, text, kMaxProjectSidecarBytes)) {
            outcome = ProjectLoadAttempt::Unavailable;
            return;
        }
        if (!DeserializeProject(text, candidate)) {
            outcome = ProjectLoadAttempt::Malformed;
            return;
        }
        if (candidate.hash != hash) {
            outcome = ProjectLoadAttempt::IdentityMismatch;
            return;
        }
        outcome = ProjectLoadAttempt::Loaded;
    };

    ProjectState candidate;
    loadCandidate(path, result.primary, candidate);
    if (result.primary == ProjectLoadAttempt::Loaded) {
        out = std::move(candidate);
        result.loaded = true;
        result.source = ProjectLoadSource::Primary;
        return result;
    }

    candidate = {};
    loadCandidate(atomic_file::BackupPath(path), result.backup, candidate);
    if (result.backup == ProjectLoadAttempt::Loaded) {
        out = std::move(candidate);
        result.loaded = true;
        result.source = ProjectLoadSource::Backup;
        result.error = result.primary == ProjectLoadAttempt::Malformed
                     ? "primary project sidecar was malformed; recovered the backup"
                     : result.primary == ProjectLoadAttempt::IdentityMismatch
                     ? "primary project sidecar had the wrong content hash; recovered the backup"
                     : "primary project sidecar was unavailable; recovered the backup";
        return result;
    }

    auto attemptName = [](ProjectLoadAttempt attempt) {
        switch (attempt) {
            case ProjectLoadAttempt::Missing: return "missing";
            case ProjectLoadAttempt::Unavailable: return "unavailable";
            case ProjectLoadAttempt::Malformed: return "malformed";
            case ProjectLoadAttempt::IdentityMismatch: return "content-hash mismatch";
            case ProjectLoadAttempt::Loaded: return "loaded";
            default: return "not tried";
        }
    };
    result.error = std::string("project sidecar is ") + attemptName(result.primary) +
                   "; backup is " + attemptName(result.backup);
    return result;
    } catch (const std::bad_alloc&) {
        // Preserve `out` and collapse resource exhaustion into the same normal,
        // structured unavailable outcome as a bounded read failure. Do not try
        // to allocate a diagnostic string while the allocator is exhausted.
        if (result.primary == ProjectLoadAttempt::NotTried)
            result.primary = ProjectLoadAttempt::Unavailable;
        else if (result.backup == ProjectLoadAttempt::NotTried)
            result.backup = ProjectLoadAttempt::Unavailable;
        else if (!ProjectLoadAttemptRequiresWarning(result.primary) &&
                 !ProjectLoadAttemptRequiresWarning(result.backup))
            result.backup = ProjectLoadAttempt::Unavailable;
        result.loaded = false;
        result.source = ProjectLoadSource::None;
        result.error.clear();
        return result;
    } catch (const std::length_error&) {
        if (result.primary == ProjectLoadAttempt::NotTried)
            result.primary = ProjectLoadAttempt::Unavailable;
        else if (result.backup == ProjectLoadAttempt::NotTried)
            result.backup = ProjectLoadAttempt::Unavailable;
        else if (!ProjectLoadAttemptRequiresWarning(result.primary) &&
                 !ProjectLoadAttemptRequiresWarning(result.backup))
            result.backup = ProjectLoadAttempt::Unavailable;
        result.loaded = false;
        result.source = ProjectLoadSource::None;
        result.error.clear();
        return result;
    }
}

bool LoadProject(uint64_t hash, ProjectState& out) {
    return LoadProjectDetailed(hash, out).loaded;
}

static bool parseRecents(const std::string& text, std::vector<RecentEntry>& recents) {
    static constexpr json::JsonParseLimits kRecentsJsonLimits{
        16, 4096, 4u * 1024u * 1024u, 256, 32u * 1024u, 128
    };
    try {
        Value root;
        if (!json::Parse(text, root, kRecentsJsonLimits)) return false;
        const Value* arr = root.isArr() ? &root : root.find("projects");
        if (!arr || !arr->isArr() || arr->arr.size() > 256) return false;
        std::vector<RecentEntry> parsed;
        parsed.reserve(arr->arr.size());
        std::unordered_set<uint64_t> seen;
        for (const auto& e : arr->arr) {
            if (!e.isObj()) return false;
            RecentEntry r;
            if (!optionalHexField(e, "hash", r.hash) || !e.find("hash") || !r.hash ||
                !optionalBoundedString(e, "path", r.path, 32u * 1024u) ||
                !optionalBoundedString(e, "name", r.name, 4096) ||
                !optionalBoundedString(e, "arch", r.arch, 64) ||
                !optionalBoundedString(e, "status", r.status, 64, "analyzed") ||
                !optionalInt64(e, "lastOpenedUnix", r.lastOpenedUnix) ||
                !seen.insert(r.hash).second)
                return false;
            parsed.push_back(std::move(r));
        }
        recents = std::move(parsed);
        return true;
    } catch (const std::bad_alloc&) {
        return false;
    } catch (const std::length_error&) {
        return false;
    }
}

std::vector<RecentEntry> LoadRecents() {
    std::lock_guard<std::recursive_mutex> lock(gProjectStoreMutex);
    std::vector<RecentEntry> recents;
    const fs::path path = recentsPath();
    std::string text;
    if (atomic_file::Read(path, text, kMaxRecentsBytes) &&
        parseRecents(text, recents))
        return recents;
    recents.clear();
    text.clear();
    if (atomic_file::Read(atomic_file::BackupPath(path), text,
                          kMaxRecentsBytes))
        parseRecents(text, recents);
    return recents;
}

static bool writeRecents(const std::vector<RecentEntry>& recents) {
    Value root = Value::Arr();
    for (const auto& r : recents) {
        Value e = Value::Obj();
        e.set("hash",           Value::Str(hexU64(r.hash)));
        e.set("path",           Value::Str(r.path));
        e.set("name",           Value::Str(r.name));
        e.set("arch",           Value::Str(r.arch));
        e.set("status",         Value::Str(r.status));
        e.set("lastOpenedUnix", Value::Int(r.lastOpenedUnix));
        root.push(std::move(e));
    }
    const std::string text = json::Dump(root, true);
    std::vector<RecentEntry> checked;
    if (text.size() > kMaxRecentsBytes || !parseRecents(text, checked)) return false;
    return atomic_file::Write(recentsPath(), text);
}

static bool upsertRecent(const ProjectState& st) {
    auto recents = LoadRecents();
    recents.erase(std::remove_if(recents.begin(), recents.end(),
                                 [&](const RecentEntry& r){ return r.hash == st.hash; }), recents.end());
    RecentEntry r;
    r.hash = st.hash; r.path = st.binaryPath; r.arch = st.arch; r.status = st.status;
    r.name = st.name.empty() ? st.binaryPath : st.name;
    r.lastOpenedUnix = st.lastOpenedUnix;
    recents.insert(recents.begin(), std::move(r));   // most-recent first
    if (recents.size() > 50) recents.resize(50);
    return writeRecents(recents);
}

static bool buildValidatedProjectSidecar(const ProjectState& st,
                                         std::string& text) {
    if (!PatchStateFitsPersistenceBudget(st.patches, st.patchSets)) return false;
    text = SerializeProject(st);
    if (text.size() > kMaxProjectSidecarBytes) return false;

    ProjectState checked;
    if (!DeserializeProject(text, checked) || checked.hash != st.hash) return false;
    // The serializer is deterministic.  Requiring a canonical fixed point makes
    // the validation a true read/write round trip and catches any future field
    // whose reader silently drops a writer representation.
    return SerializeProject(checked) == text;
}

static ProjectSaveResult saveProjectDetailed(const ProjectState& st, bool replace) {
    std::lock_guard<std::recursive_mutex> lock(gProjectStoreMutex);
    ProjectSaveResult result;
    if (!st.hash) {
        result.error = "project hash is zero";
        return result;
    }
    // Don't litter %APPDATA% with a sidecar that holds no analysis (just an
    // auto-stamped open time). Still record the open in the recents index so the
    // Projects tab tracks recently-opened binaries; a later save with real
    // annotations writes the sidecar. Existing projects must also persist an
    // empty state: leaving their old sidecar untouched would resurrect the last
    // annotation or patch after it was removed. Include backup-only projects so
    // recovery followed by clearing content obeys the same rule.
    try {
        const fs::path path = ProjectPathForHash(st.hash);
        if (!replace && (fs::exists(path) || fs::exists(atomic_file::BackupPath(path)))) {
            result.error = "the output already has saved analysis; its project was preserved";
            return result;
        }
        const bool writeSidecar = st.hasContent() || fs::exists(path) ||
                                  fs::exists(atomic_file::BackupPath(path));
        if (writeSidecar) {
            std::string text;
            if (!buildValidatedProjectSidecar(st, text)) {
                result.error = "project state exceeds persistence limits or does not round-trip";
                return result;
            }
            if (!atomic_file::Write(path, text, replace)) {
                result.error = "project sidecar commit failed";
                return result;
            }
            result.sidecarWritten = true;
        }
        result.saved = true;
    } catch (const std::bad_alloc&) {
        result.error = "project serialization exhausted memory";
        return result;
    } catch (const std::length_error&) {
        result.error = "project serialization exceeded container limits";
        return result;
    } catch (const std::exception&) {
        result.error = "project sidecar commit failed";
        return result;
    }

    result.recentsAttempted = true;
    try {
        result.recentsUpdated = upsertRecent(st);
    } catch (const std::bad_alloc&) {
        result.recentsUpdated = false;
    } catch (const std::length_error&) {
        result.recentsUpdated = false;
    } catch (...) {
        result.recentsUpdated = false;
    }
    if (!result.recentsUpdated)
        result.warning = "project was saved, but the recents index could not be updated";
    return result;
}

ProjectSaveResult SaveProjectDetailed(const ProjectState& st) {
    return saveProjectDetailed(st, true);
}

ProjectSaveResult SaveProjectIfAbsentDetailed(const ProjectState& st) {
    return saveProjectDetailed(st, false);
}

bool SaveProject(const ProjectState& st) {
    return SaveProjectDetailed(st).saved;
}

bool RemoveRecent(uint64_t hash) {
    std::lock_guard<std::recursive_mutex> lock(gProjectStoreMutex);
    auto recents = LoadRecents();
    size_t before = recents.size();
    recents.erase(std::remove_if(recents.begin(), recents.end(),
                                 [&](const RecentEntry& r){ return r.hash == hash; }), recents.end());
    if (recents.size() == before) return false;
    return writeRecents(recents);
}

} // namespace ds
