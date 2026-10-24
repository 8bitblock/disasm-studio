#include "ProjectCodecCommon.h"
#include "PatchSet.h"

namespace ds::project_codec {

void WriteIdentity(Value& root, const ProjectState& st) {
    root.set("hash",           Value::Str(hexU64(st.hash)));
    root.set("binaryPath",     Value::Str(st.binaryPath));
    root.set("arch",           Value::Str(st.arch));
    root.set("engine",         Value::Str(st.engine));
    root.set("name",           Value::Str(st.name));
    root.set("status",         Value::Str(st.status));
    root.set("lastOpenedUnix", Value::Int(st.lastOpenedUnix));
    root.set("lastCursor",     Value::Str(hexU64(st.lastCursor)));
    root.set("lastCursorValid",Value::Bool(st.lastCursorValid));
    root.set("notes",          Value::Str(st.notes));
}

bool ReadIdentity(const Value& root, ProjectState& st) {
    if (!optionalHexField(root, "hash", st.hash) ||
        !optionalHexField(root, "lastCursor", st.lastCursor) ||
        !optionalBoundedString(root, "binaryPath", st.binaryPath, 32u * 1024u) ||
        !optionalBoundedString(root, "arch", st.arch, 64) ||
        !optionalBoundedString(root, "engine", st.engine, 64) ||
        !optionalBoundedString(root, "name", st.name, 4096) ||
        !optionalBoundedString(root, "status", st.status, 64, "analyzed") ||
        !optionalBoundedString(root, "notes", st.notes, kProjectJsonStringTokenBytes) ||
        !optionalInt64(root, "lastOpenedUnix", st.lastOpenedUnix))
        return false;
    // Schema normalization supplies the legacy default before domain decoding.
    if (!root.find("lastCursorValid") ||
        !optionalBool(root, "lastCursorValid", st.lastCursorValid, false))
        return false;
    return true;
}

void WriteListingLayout(Value& root, const ProjectState& st) {
    if (st.listingLayoutSaved) {
        // Linear-listing visibility/fold state. Section identity is the stable
        // (RVA,name) pair; sort it for deterministic, reviewable sidecars.
        Value layout = Value::Obj();
        layout.set("peHeaderVisible", Value::Bool(st.peHeaderVisible));
        layout.set("peHeaderFolded",  Value::Bool(st.peHeaderFolded));
        auto sections = st.listingSections;
        std::sort(sections.begin(), sections.end(), [](const PjSectionView& a, const PjSectionView& b) {
            if (a.rva != b.rva) return a.rva < b.rva;
            return a.name < b.name;
        });
        Value arr = Value::Arr();
        for (const auto& s : sections) {
            Value e = Value::Obj();
            e.set("rva",     Value::Str(hexU64(s.rva)));
            e.set("name",    Value::Str(s.name));
            e.set("visible", Value::Bool(s.visible));
            e.set("folded",  Value::Bool(s.folded));
            arr.push(std::move(e));
        }
        layout.set("sections", std::move(arr));
        root.set("listingLayout", std::move(layout));
    }
}

bool ReadListingLayout(const Value& root, ProjectState& st) {
    if (const Value* layout = root.find("listingLayout")) {
        if (!layout->isObj()) return false;
        st.listingLayoutSaved = true;
        if (!optionalBool(*layout, "peHeaderVisible", st.peHeaderVisible, false) ||
            !optionalBool(*layout, "peHeaderFolded", st.peHeaderFolded, true))
            return false;
        if (const Value* a = layout->find("sections")) {
            constexpr size_t kMaxPersistedSections = 4096;
            if (!a->isArr() || a->arr.size() > kMaxPersistedSections) return false;
            for (const auto& e : a->arr) {
                if (!e.isObj()) return false;
                PjSectionView v;
                if (!optionalHexField(e, "rva", v.rva) || !e.find("rva") ||
                    !optionalBoundedString(e, "name", v.name, 256) || !e.find("name"))
                    return false;
                if (!optionalBool(e, "visible", v.visible, false) ||
                    !optionalBool(e, "folded", v.folded, true))
                    return false;
                const bool duplicate = std::any_of(st.listingSections.begin(), st.listingSections.end(),
                    [&](const PjSectionView& old) { return old.rva == v.rva && old.name == v.name; });
                if (duplicate) return false;
                st.listingSections.push_back(std::move(v));
            }
        }
    }
    return true;
}

void WriteConnection(Value& root, const ProjectState& st) {
    {   // Local connection framework config + accepted event timeline.
        Value c = Value::Obj();
        c.set("enabled", Value::Bool(st.connection.enabled));
        c.set("localhostOnly", Value::Bool(st.connection.localhostOnly));
        c.set("authEnabled", Value::Bool(st.connection.authEnabled));
        c.set("accessToken", Value::Str(st.connection.accessToken));
        root.set("connection", std::move(c));

        Value arr = Value::Arr();
        for (const ConnectionEnvelope& e : st.connectionEvents)
            arr.push(ConnectionEnvelopeToJsonValue(e));
        root.set("connectionEvents", std::move(arr));
    }
}

bool ReadConnection(const Value& root, ProjectState& st) {
    if (const Value* c = root.find("connection")) {
        if (!c->isObj()) return false;
        if (!optionalBool(*c, "enabled", st.connection.enabled, false) ||
            !optionalBool(*c, "localhostOnly", st.connection.localhostOnly, true) ||
            !optionalBool(*c, "authEnabled", st.connection.authEnabled, false) ||
            !optionalBoundedString(*c, "accessToken", st.connection.accessToken, 256))
            return false;
        std::string ignored;
        if (!ValidateConnectionConfig(st.connection, &ignored)) return false;
    }
    if (const Value* a = root.find("connectionEvents")) {
        constexpr size_t kMaxConnectionEvents = 8192;
        if (!a->isArr() || a->arr.size() > kMaxConnectionEvents) return false;
        for (const auto& e : a->arr) {
            ConnectionEnvelope ev;
            std::string ignored;
            if (!ConnectionEnvelopeFromJsonValue(e, ev, &ignored)) return false;
            st.connectionEvents.push_back(std::move(ev));
        }
    }
    return true;
}

void WriteNativeBreakpoints(Value& root, const ProjectState& st) {
    {
        Value arr = Value::Arr();
        auto bps = st.breakpoints;
        std::sort(bps.begin(), bps.end());
        for (uint64_t a : bps) {
            Value e = Value::Obj();
            e.set("a", Value::Str(hexU64(a)));
            auto it = st.bpConditions.find(a);
            if (it != st.bpConditions.end() && !it->second.empty()) e.set("cond", Value::Str(it->second));
            auto en = st.bpEveryN.find(a);
            if (en != st.bpEveryN.end() && en->second > 1) e.set("everyN", Value::Int(en->second));
            if (st.bpDisabled.contains(a)) e.set("enabled", Value::Bool(false));
            arr.push(std::move(e));
        }
        root.set("breakpoints", std::move(arr));
    }
}

bool ReadNativeBreakpoints(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("breakpoints")) {
        constexpr size_t kMaxBreakpoints = 65'536;
        if (!a->isArr() || a->arr.size() > kMaxBreakpoints) return false;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            uint64_t addr = 0;
            std::string condition;
            bool enabled = true;
            if (!optionalHexField(e, "a", addr) || !e.find("a") ||
                !optionalBoundedString(e, "cond", condition, 4096) ||
                !optionalBool(e, "enabled", enabled, true))
                return false;
            // Keep the breakpoints vector and the bpConditions map 1:1 — a duplicate
            // address would otherwise break that implicit invariant.
            if (std::find(st.breakpoints.begin(), st.breakpoints.end(), addr) != st.breakpoints.end())
                return false;
            st.breakpoints.push_back(addr);
            if (!enabled) st.bpDisabled.insert(addr);
            if (!condition.empty()) st.bpConditions[addr] = std::move(condition);
            if (const Value* everyN = e.find("everyN")) {
                if (!everyN->isNum() || !std::isfinite(everyN->num) ||
                    everyN->num != std::floor(everyN->num) || everyN->num < 0 ||
                    everyN->num > 0x7FFFFFFF) return false;
                const uint32_t n = static_cast<uint32_t>(everyN->num);
                if (n > 1) st.bpEveryN[addr] = n;
            }
        }
    }
    return true;
}

void WriteWatches(Value& root, const ProjectState& st) {
    {
        Value arr = Value::Arr();
        for (auto& w : st.watches) { Value e = Value::Obj(); e.set("v", Value::Str(w)); arr.push(std::move(e)); }
        root.set("watches", std::move(arr));
    }
}

bool ReadWatches(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("watches")) {
        constexpr size_t kMaxWatches = 4096;
        if (!a->isArr() || a->arr.size() > kMaxWatches) return false;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            std::string watch;
            if (!optionalBoundedString(e, "v", watch, 4096) || !e.find("v")) return false;
            if (!watch.empty()) st.watches.push_back(std::move(watch));
        }
    }
    return true;
}

void WriteGmlDebug(Value& root, const ProjectState& st) {
    if (st.gmlBreakpoints.size() > kGmlMaxBreakpoints || st.gmlWatches.size() > kGmlMaxWatches)
        throw std::invalid_argument("GML project records exceed persistence limits");
    {
        Value arr = Value::Arr();
        for (const auto& breakpoint : st.gmlBreakpoints) {
            Value entry = Value::Obj();
            entry.set("archiveHash", Value::Str(hexU64(breakpoint.location.archiveHash)));
            entry.set("codeIndex", Value::Int(breakpoint.location.codeIndex));
            entry.set("byteOffset", Value::Int(breakpoint.location.byteOffset));
            entry.set("parentCodeIndex", Value::Int(breakpoint.location.parentCodeIndex));
            entry.set("reserved", Value::Int(breakpoint.location.reserved));
            entry.set("enabled", Value::Bool(breakpoint.enabled));
            arr.push(std::move(entry));
        }
        root.set("gmlBreakpoints", std::move(arr));
    }
    {
        Value arr = Value::Arr();
        for (const auto& watch : st.gmlWatches) {
            // An accidentally supplied transient watch must fail the mandatory
            // reader round trip, never silently serialize a runtime pointer/id.
            if (!GmlVariableTargetPersistent(watch.target))
                throw std::invalid_argument("GML watch is not a persistent symbolic target");
            Value entry = Value::Obj();
            entry.set("archiveHash", Value::Str(hexU64(watch.target.archiveHash)));
            entry.set("scope", Value::Str(watch.target.scope == GmlVariableScope::Global ? "global" : "unique_object"));
            entry.set("objectIndex", Value::Int(watch.target.objectIndex));
            entry.set("variable", Value::Str(watch.target.variableName));
            entry.set("label", Value::Str(watch.label));
            arr.push(std::move(entry));
        }
        root.set("gmlWatches", std::move(arr));
    }
}

bool ReadGmlDebug(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("gmlBreakpoints")) {
        if (!a->isArr() || a->arr.size() > kGmlMaxBreakpoints) return false;
        for (const auto& entry : a->arr) {
            if (!entry.isObj()) return false;
            GmlSavedBreakpoint breakpoint;
            if (!entry.find("archiveHash") || !entry.find("codeIndex") || !entry.find("byteOffset") ||
                !optionalHexField(entry, "archiveHash", breakpoint.location.archiveHash) ||
                !optionalU32(entry, "codeIndex", breakpoint.location.codeIndex) ||
                !optionalU32(entry, "byteOffset", breakpoint.location.byteOffset) ||
                !optionalU32(entry, "parentCodeIndex", breakpoint.location.parentCodeIndex, kGmlNoCodeIndex) ||
                !optionalU32(entry, "reserved", breakpoint.location.reserved) ||
                !optionalBool(entry, "enabled", breakpoint.enabled, true) ||
                !GmlLocationHasIdentity(breakpoint.location)) return false;
            for (const auto& previous : st.gmlBreakpoints)
                if (previous.location == breakpoint.location) return false;
            st.gmlBreakpoints.push_back(breakpoint);
        }
    }
    if (const Value* a = root.find("gmlWatches")) {
        if (!a->isArr() || a->arr.size() > kGmlMaxWatches) return false;
        for (const auto& entry : a->arr) {
            if (!entry.isObj()) return false;
            GmlSavedWatch watch;
            std::string scope;
            if (!entry.find("archiveHash") || !entry.find("scope") || !entry.find("variable") ||
                !optionalHexField(entry, "archiveHash", watch.target.archiveHash) ||
                !optionalBoundedString(entry, "scope", scope, 32) ||
                !optionalU32(entry, "objectIndex", watch.target.objectIndex, kGmlNoCodeIndex) ||
                !optionalBoundedString(entry, "variable", watch.target.variableName, kGmlMaxVariableNameBytes) ||
                !optionalBoundedString(entry, "label", watch.label, 4096)) return false;
            if (scope == "global") watch.target.scope = GmlVariableScope::Global;
            else if (scope == "unique_object") watch.target.scope = GmlVariableScope::UniqueObject;
            else return false;
            // Reject known transient authority even if another writer tried to
            // sneak it into an otherwise symbolic v5 watch.
            for (const char* forbidden : { "address", "instanceId", "frameId", "owner", "armed", "freezeActive" })
                if (entry.find(forbidden)) return false;
            if (!GmlVariableTargetPersistent(watch.target)) return false;
            st.gmlWatches.push_back(std::move(watch));
        }
    }
    return true;
}

} // namespace ds::project_codec
