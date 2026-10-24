#pragma once
#include <cstdint>
#include <vector>

namespace ds {
struct ProjectState;
struct PjPatch;
struct PjPatchSet;
namespace json { struct Value; }
namespace project_codec {
// Wire versions are append-only. Migrations normalize a private parsed tree;
// domain readers accept only the current schema and never guess its version.
enum class SchemaVersion : uint8_t { V1 = 1, V2, V3, V4, V5, V6, V7 };
inline constexpr SchemaVersion kCurrentSchema = SchemaVersion::V7;
bool MigrateToCurrentSchema(json::Value& document, SchemaVersion& sourceVersion);

// Internal domain codecs. Decode into a fresh staging ProjectState and publish
// only after every reader succeeds. Each codec owns only its named domain.
void WriteTypedAnnotations(json::Value& root, const ProjectState& state);
bool ReadTypedAnnotations(const json::Value& root, ProjectState& state);
void WriteIdentity(json::Value& root, const ProjectState& state);
bool ReadIdentity(const json::Value& root, ProjectState& state);
void WriteInvestigations(json::Value& root, const ProjectState& state);
bool ReadInvestigations(const json::Value& root, ProjectState& state);
void WriteRawMapping(json::Value& root, const ProjectState& state);
bool ReadRawMapping(const json::Value& root, ProjectState& state);
void WriteSymbolAnnotations(json::Value& root, const ProjectState& state);
bool ReadSymbolAnnotations(const json::Value& root, ProjectState& state);
void WriteListingLayout(json::Value& root, const ProjectState& state);
bool ReadListingLayout(const json::Value& root, ProjectState& state);
void WriteLabels(json::Value& root, const ProjectState& state);
bool ReadLabels(const json::Value& root, ProjectState& state);
void WriteConnection(json::Value& root, const ProjectState& state);
bool ReadConnection(const json::Value& root, ProjectState& state);
void WriteBookmarks(json::Value& root, const ProjectState& state);
bool ReadBookmarks(const json::Value& root, ProjectState& state);
void WriteNativeBreakpoints(json::Value& root, const ProjectState& state);
bool ReadNativeBreakpoints(const json::Value& root, ProjectState& state);
void WritePatches(json::Value& root, const ProjectState& state);
bool ReadPatches(const json::Value& root, ProjectState& state);
void WriteWatches(json::Value& root, const ProjectState& state);
bool ReadWatches(const json::Value& root, ProjectState& state);
void WriteGmlDebug(json::Value& root, const ProjectState& state);
bool ReadGmlDebug(const json::Value& root, ProjectState& state);
void WriteDerivedSources(json::Value& root, const ProjectState& state);
bool ReadDerivedSources(const json::Value& root, ProjectState& state);
bool PatchStateFitsPersistenceBudget(const std::vector<PjPatch>& patches,
                                    const std::vector<PjPatchSet>& sets);
} // namespace project_codec
} // namespace ds
