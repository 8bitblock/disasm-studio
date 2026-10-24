#include "ProjectCodecCommon.h"

namespace ds::project_codec {
namespace {

bool readSourceVersion(const Value& root, SchemaVersion& version) {
    if (!root.isObj()) return false;
    unsigned number = 1; // pre-versioned development sidecars use v1
    if (const Value* value = root.find("version")) {
        if (!value->isNum() || !std::isfinite(value->num) ||
            value->num != std::floor(value->num) || value->num < 1 ||
            value->num > static_cast<unsigned>(kCurrentSchema))
            return false;
        number = static_cast<unsigned>(value->num);
    }
    version = static_cast<SchemaVersion>(number);
    // Check the original version before upgrading. A version tag must not grant
    // authority to records whose identities did not exist in that schema.
    struct IntroducedField { const char* name; SchemaVersion first; };
    constexpr IntroducedField introduced[] = {
        {"patchSets", SchemaVersion::V4},
        {"gmlBreakpoints", SchemaVersion::V5},
        {"gmlWatches", SchemaVersion::V5},
        {"valueAnnotations", SchemaVersion::V6},
        // Two local v6 writers introduced independent additive domains. Read
        // either form explicitly; v7 is the first combined writer.
        {"investigations", SchemaVersion::V6},
    };
    for (const auto& field : introduced)
        if (version < field.first && root.find(field.name)) return false;
    return true;
}

bool migrateCursorValidity(Value& root) {
    if (root.find("lastCursorValid")) return true;
    uint64_t cursor = 0;
    if (!optionalHexField(root, "lastCursor", cursor)) return false;
    // Legacy nonzero cursors were saved; VA zero needs an explicit valid flag.
    root.set("lastCursorValid", Value::Bool(cursor != 0));
    return true;
}

bool migrateUngroupedPatches(Value& root) {
    Value* patches = root.find("patches");
    if (!patches) return true;
    if (!patches->isArr() || patches->arr.size() > kMaxPatches) return false;
    for (Value& patch : patches->arr) {
        if (!patch.isObj()) return false;
        // v1-v3 ignored any unknown "set" field. Preserve that behavior rather
        // than accidentally turning an old extension into v4 patch authority.
        patch.set("set", Value::Str("0x0"));
    }
    return true;
}

bool normalizeRawDecoderFeatures(Value& root) {
    Value* raw = root.find("rawMapping");
    if (!raw) return true;
    if (!raw->isObj()) return false;
    const bool hasLegacyRvc = raw->find("riscvCompressed") != nullptr;
    const bool hasFeatureBits = raw->find("featureBits") != nullptr;
    bool legacyRvc = true;
    if (!optionalBool(*raw, "riscvCompressed", legacyRvc, true)) return false;
    uint32_t bits = legacyRvc ? kDecoderFeatureRiscvCompressed : 0u;
    if (hasFeatureBits && !optionalU32(*raw, "featureBits", bits,
                                      kDecoderFeatureRiscvCompressed)) return false;
    DecoderFeatures features;
    if (!DecoderFeaturesFromBits(bits, features) ||
        (hasFeatureBits && hasLegacyRvc && features.riscvCompressed != legacyRvc))
        return false;
    raw->set("featureBits", Value::Int(bits));
    raw->set("riscvCompressed", Value::Bool(features.riscvCompressed));
    return true;
}

} // namespace

bool MigrateToCurrentSchema(Value& root, SchemaVersion& sourceVersion) {
    if (!readSourceVersion(root, sourceVersion)) return false;
    // Ordered upgrades are separate from domain validation. Additive domains
    // deliberately stay absent: migration cannot invent analyst decisions.
    switch (sourceVersion) {
    case SchemaVersion::V1:
        if (!migrateCursorValidity(root)) return false;
        [[fallthrough]];
    case SchemaVersion::V2:
        // v3 raw mapping/function/data/type authority defaults to absent.
        [[fallthrough]];
    case SchemaVersion::V3:
        if (!migrateUngroupedPatches(root)) return false;
        [[fallthrough]];
    case SchemaVersion::V4:
        // v5 GML symbolic intent defaults to empty; no native-to-GML conversion.
        [[fallthrough]];
    case SchemaVersion::V5:
        // v6 scoped value aliases default to empty; no guessed anchor identities.
        [[fallthrough]];
    case SchemaVersion::V6:
        // v7 preserves both scoped value aliases and legacy v6 notebooks.
        [[fallthrough]];
    case SchemaVersion::V7:
        break;
    }
    // Sparse sidecars of every supported version historically accepted these
    // omissions. Normalize them once so domain readers have one interpretation.
    if (!migrateCursorValidity(root) || !normalizeRawDecoderFeatures(root)) return false;
    root.set("version", Value::Int(static_cast<unsigned>(kCurrentSchema)));
    return true;
}

} // namespace ds::project_codec
