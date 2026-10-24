#include "ProjectCodecCommon.h"
#include "PatchSet.h"

namespace ds::project_codec {
static constexpr size_t kMaxPatchBytes = 1u << 20;
static constexpr size_t kMaxTotalPatchBytes = 32u * 1024u * 1024u;
// bytesToHex emits "AA BB": 3*n-1 token bytes.  A persisted patch must fit the
// JSON parser's single-token budget even though its decoded byte span may be
// larger; large in-memory patches are losslessly split at this boundary.
static constexpr size_t kMaxPatchBytesPerHexToken =
    (kProjectJsonLimits.maxStringTokenBytes + 1u) / 3u;

static std::string bytesToHex(const std::vector<uint8_t>& b) {
    std::string s; s.reserve(b.size() * 3);
    for (size_t i = 0; i < b.size(); ++i) { char t[4]; std::snprintf(t, sizeof(t), i ? " %02X" : "%02X", b[i]); s += t; }
    return s;
}

static std::vector<PjPatch> patchesForPersistence(
    const std::vector<PjPatch>& patches) {
    std::vector<PjPatch> result;
    result.reserve(patches.size());

    auto append = [&](PjPatch&& patch) {
        // Consecutive forward-adjacent records commute and can be represented
        // as one record without changing later-wins behavior for any overlap.
        // Never exceed the JSON token budget while merging.
        if (!result.empty()) {
            PjPatch& before = result.back();
            const bool beforeValid = before.orig.size() == before.bytes.size() &&
                before.address <= UINT64_MAX - before.bytes.size();
            const bool patchValid = patch.orig.size() == patch.bytes.size();
            if (beforeValid && patchValid &&
                before.patchSetId == patch.patchSetId &&
                before.address + before.bytes.size() == patch.address &&
                patch.bytes.size() <=
                    kMaxPatchBytesPerHexToken -
                        (std::min)(before.bytes.size(), kMaxPatchBytesPerHexToken)) {
                before.orig.insert(before.orig.end(), patch.orig.begin(), patch.orig.end());
                before.bytes.insert(before.bytes.end(), patch.bytes.begin(), patch.bytes.end());
                return;
            }
        }
        result.push_back(std::move(patch));
    };

    for (const PjPatch& patch : patches) {
        // Leave malformed records intact so the mandatory reader round-trip
        // rejects them; do not silently repair authoritative patch state.
        if (patch.bytes.empty() || patch.orig.size() != patch.bytes.size() ||
            patch.address > UINT64_MAX - patch.bytes.size()) {
            result.push_back(patch);
            continue;
        }
        for (size_t offset = 0; offset < patch.bytes.size();) {
            const size_t count = (std::min)(kMaxPatchBytesPerHexToken,
                                            patch.bytes.size() - offset);
            PjPatch chunk;
            chunk.address = patch.address + offset;
            chunk.patchSetId = patch.patchSetId;
            chunk.orig.assign(patch.orig.begin() + offset,
                              patch.orig.begin() + offset + count);
            chunk.bytes.assign(patch.bytes.begin() + offset,
                               patch.bytes.begin() + offset + count);
            append(std::move(chunk));
            offset += count;
        }
    }
    return result;
}

bool PatchStateFitsPersistenceBudget(
    const std::vector<PjPatch>& patches,
    const std::vector<PjPatchSet>& patchSets) {
    if (!BuildPatchSetPlan(patches, patchSets).success) return false;
    size_t total = 0;
    for (const PjPatch& patch : patches) {
        if (patch.bytes.empty() || patch.orig.size() != patch.bytes.size() ||
            patch.address > UINT64_MAX - patch.bytes.size() ||
            patch.bytes.size() > kMaxTotalPatchBytes -
                (std::min)(total, kMaxTotalPatchBytes))
            return false;
        total += patch.bytes.size();
    }
    const auto persisted = patchesForPersistence(patches);
    return persisted.size() <= kMaxPatches &&
           std::all_of(persisted.begin(), persisted.end(), [](const PjPatch& patch) {
               const size_t encodedBytes = patch.bytes.empty()
                   ? 0 : patch.bytes.size() * 3u - 1u;
               const size_t encodedOrig = patch.orig.empty()
                   ? 0 : patch.orig.size() * 3u - 1u;
               return patch.bytes.size() <= kMaxPatchBytes &&
                      encodedBytes <= kProjectJsonLimits.maxStringTokenBytes &&
                      encodedOrig <= kProjectJsonLimits.maxStringTokenBytes;
           });
}
static bool hexToBytes(const std::string& s, std::vector<uint8_t>& out,
                       size_t maxBytes) {
    out.clear();
    out.reserve(std::min(maxBytes, s.size() / 2));
    for (size_t i = 0; i < s.size();) {
        if (std::isspace((unsigned char)s[i])) { ++i; continue; }
        // Require a full two-hex-digit byte; a lone trailing nibble ("4") is malformed,
        // not 0x04 — stop rather than fabricate a wrong patch byte.
        if (i + 1 >= s.size() || !std::isxdigit((unsigned char)s[i]) ||
            !std::isxdigit((unsigned char)s[i + 1]) || out.size() >= maxBytes)
            return false;
        char h[3] = { s[i], s[i + 1], 0 };
        unsigned v = 0; std::sscanf(h, "%x", &v);
        out.push_back((uint8_t)v); i += 2;
    }
    return true;
}


void WritePatches(Value& root, const ProjectState& st) {
    {
        // Version 4 named experiments. Vector order is presentation order;
        // stable ids, never indices or names, own patch membership.
        Value arr = Value::Arr();
        for (const PjPatchSet& set : st.patchSets) {
            Value e = Value::Obj();
            e.set("id", Value::Str(hexU64(set.id)));
            e.set("name", Value::Str(set.name));
            e.set("enabled", Value::Bool(set.enabled));
            arr.push(std::move(e));
        }
        root.set("patchSets", std::move(arr));
    }
    {
        Value arr = Value::Arr();
        // Patch order is application order, not presentation order. Overlapping
        // patches resolve later-wins in the in-memory image and Save Binary As;
        // serializing a sorted copy silently changes that result after reopening.
        for (const auto& p : patchesForPersistence(st.patches)) {
            Value e = Value::Obj();
            e.set("a",     Value::Str(hexU64(p.address)));
            e.set("orig",  Value::Str(bytesToHex(p.orig)));
            e.set("bytes", Value::Str(bytesToHex(p.bytes)));
            e.set("set",   Value::Str(hexU64(p.patchSetId)));
            arr.push(std::move(e));
        }
        root.set("patches", std::move(arr));
    }
}

bool ReadPatches(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("patchSets")) {
        if (!a->isArr() ||
            a->arr.size() > kMaxNamedPatchSets)
            return false;
        for (const Value& e : a->arr) {
            if (!e.isObj()) return false;
            PjPatchSet set;
            const Value* id = e.find("id");
            const Value* name = e.find("name");
            if (!id || !id->isStr() || !tryParseU64(id->str, set.id) ||
                !name || !name->isStr() ||
                name->str.size() > kMaxPatchSetNameBytes ||
                !optionalBool(e, "enabled", set.enabled, true))
                return false;
            set.name = name->str;
            st.patchSets.push_back(std::move(set));
        }
    }

    if (const Value* a = root.find("patches")) {
        if (!a->isArr() || a->arr.size() > kMaxPatches) return false;
        size_t totalPatchBytes = 0;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            PjPatch p;
            const Value* orig = e.find("orig");
            const Value* bytes = e.find("bytes");
            if (!optionalHexField(e, "a", p.address) || !e.find("a") ||
                !orig || !orig->isStr() || !bytes || !bytes->isStr() ||
                !hexToBytes(orig->str, p.orig, kMaxPatchBytes) ||
                !hexToBytes(bytes->str, p.bytes, kMaxPatchBytes))
                return false;
            if (!optionalHexField(e, "set", p.patchSetId) || !e.find("set"))
                return false;
            // Validate before the file splicer trusts these: non-empty, orig and patch
            // the same length, and a sane size cap (a corrupt sidecar mustn't drive a
            // huge / mismatched write into the binary).
            if (p.bytes.empty() || p.bytes.size() != p.orig.size() ||
                p.address > UINT64_MAX - p.bytes.size() ||
                p.bytes.size() > kMaxTotalPatchBytes -
                    std::min(totalPatchBytes, kMaxTotalPatchBytes))
                return false;
            totalPatchBytes += p.bytes.size();
            st.patches.push_back(std::move(p));
        }
    }
    if (!BuildPatchSetPlan(st.patches, st.patchSets).success) return false;
    return true;
}

} // namespace ds::project_codec
