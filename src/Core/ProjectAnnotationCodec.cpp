#include "ProjectCodecCommon.h"
#include "PatchSet.h"
#include <charconv>

namespace ds::project_codec {
static const char* functionActionName(PjFunctionAction action) {
    return action == PjFunctionAction::Undefine ? "undefine" : "define";
}
static const char* functionModeName(PjFunctionMode mode) {
    switch (mode) {
        case PjFunctionMode::ARM: return "arm";
        case PjFunctionMode::Thumb: return "thumb";
        case PjFunctionMode::Unspecified: break;
    }
    return "";
}
static const char* dataKindName(PjDataKind kind) {
    switch (kind) {
        case PjDataKind::Code: return "code";
        case PjDataKind::Data: return "data";
        case PjDataKind::String: return "string";
        case PjDataKind::PointerTable: return "pointer_table";
        case PjDataKind::JumpTable: return "jump_table";
    }
    return "data";
}

static bool parseFunctionAction(const std::string& text, PjFunctionAction& out) {
    if (text == "define") { out = PjFunctionAction::Define; return true; }
    if (text == "undefine") { out = PjFunctionAction::Undefine; return true; }
    return false;
}
static bool parseFunctionMode(const std::string& text, PjFunctionMode& out) {
    if (text.empty()) { out = PjFunctionMode::Unspecified; return true; }
    if (text == "arm") { out = PjFunctionMode::ARM; return true; }
    if (text == "thumb") { out = PjFunctionMode::Thumb; return true; }
    return false;
}
static bool parseDataKind(const std::string& text, PjDataKind& out) {
    if (text == "code") { out = PjDataKind::Code; return true; }
    if (text == "data") { out = PjDataKind::Data; return true; }
    if (text == "string") { out = PjDataKind::String; return true; }
    if (text == "pointer_table") { out = PjDataKind::PointerTable; return true; }
    if (text == "jump_table") { out = PjDataKind::JumpTable; return true; }
    return false;
}

// ------------------------------------------------------------ serialize -----

static Value serializeTypeRegistry(const TypeRegistry& registry) {
    Value result = Value::Obj();
    result.set("version", Value::Int(2));
    auto fields = [](const std::vector<TypeField>& source) {
        Value array = Value::Arr();
        for (const auto& field : source) {
            Value item = Value::Obj();
            item.set("id", Value::Str(hexU64(field.id)));
            item.set("name", Value::Str(field.name));
            item.set("typeId", Value::Str(hexU64(field.typeId)));
            item.set("offsetBytes", Value::Str(hexU64(field.offsetBytes)));
            array.push(std::move(item));
        }
        return array;
    };
    Value definitions = Value::Arr();
    for (const auto& type : registry.types) {
        Value item = Value::Obj();
        item.set("id", Value::Str(hexU64(type.id)));
        item.set("name", Value::Str(type.name));
        item.set("kind", Value::Str(TypeKindName(type.kind)));
        item.set("sizeBytes", Value::Str(hexU64(type.sizeBytes)));
        item.set("signedValue", Value::Bool(type.signedValue));
        item.set("targetType", Value::Str(hexU64(type.targetType)));
        item.set("count", Value::Str(hexU64(type.count)));
        item.set("fields", fields(type.fields));
        item.set("parameters", fields(type.parameters));
        item.set("returnType", Value::Str(hexU64(type.returnType)));
        item.set("callingConvention", Value::Str(type.callingConvention));
        Value enumerators = Value::Arr();
        for (const auto& value : type.enumValues) {
            Value enumerator = Value::Obj();
            enumerator.set("name", Value::Str(value.name));
            enumerator.set("value", Value::Str(std::to_string(value.value)));
            enumerators.push(std::move(enumerator));
        }
        item.set("enumValues", std::move(enumerators));
        definitions.push(std::move(item));
    }
    result.set("types", std::move(definitions));
    Value applications = Value::Arr();
    for (const auto& application : registry.applications) {
        Value item = Value::Obj();
        item.set("address", Value::Str(hexU64(application.address)));
        item.set("typeId", Value::Str(hexU64(application.typeId)));
        item.set("name", Value::Str(application.name));
        applications.push(std::move(item));
    }
    result.set("applications", std::move(applications));
    Value functions = Value::Arr();
    for (const auto& function : registry.functions) {
        Value item = Value::Obj();
        item.set("address", Value::Str(hexU64(function.address)));
        item.set("typeId", Value::Str(hexU64(function.typeId)));
        functions.push(std::move(item));
    }
    result.set("functions", std::move(functions));
    Value variables = Value::Arr();
    for (const auto& variable : registry.variables) {
        Value item = Value::Obj();
        item.set("functionAddress", Value::Str(hexU64(variable.functionAddress)));
        item.set("kind", Value::Str(TypeVariableKindName(variable.kind)));
        item.set("registerName", Value::Str(variable.registerName));
        item.set("offset", Value::Str(std::to_string(variable.offset)));
        item.set("typeId", Value::Str(hexU64(variable.typeId)));
        item.set("name", Value::Str(variable.name));
        variables.push(std::move(item));
    }
    result.set("variables", std::move(variables));
    Value bindings = Value::Arr();
    for (const auto& binding : registry.bindings) {
        Value item = Value::Obj();
        item.set("id", Value::Str(hexU64(binding.id)));
        item.set("functionVA", Value::Str(hexU64(binding.functionVA)));
        item.set("kind", Value::Int(static_cast<int>(binding.kind)));
        item.set("location", Value::Str(binding.location));
        item.set("typeId", Value::Str(hexU64(binding.typeId)));
        item.set("name", Value::Str(binding.name));
        item.set("definitionVA", Value::Str(hexU64(binding.definitionVA)));
        item.set("definitionValid", Value::Bool(binding.definitionValid));
        bindings.push(std::move(item));
    }
    result.set("bindings", std::move(bindings));
    return result;
}

static bool deserializeTypeRegistry(const Value& root, TypeRegistry& output) {
    const Value* version = root.find("version");
    const Value* definitions = root.find("types");
    const Value* applications = root.find("applications");
    const Value* functions = root.find("functions");
    const Value* variables = root.find("variables");
    if (!root.isObj() || !version || !version->isNum() || (version->num != 1 && version->num != 2) ||
        !definitions || !definitions->isArr() || definitions->arr.size() > kMaxTypeDefinitions ||
        !applications || !applications->isArr() || applications->arr.size() > kMaxTypeApplications) return false;
    if (version->num == 1) {
        // Older registries have no function/variable annotations. Do not accept
        // a version mismatch that would silently discard authored knowledge.
        if (functions || variables) return false;
    } else if (!functions || !functions->isArr() || functions->arr.size() > kMaxTypeFunctionApplications ||
               !variables || !variables->isArr() || variables->arr.size() > kMaxTypeVariableAnnotations) return false;
    auto hex = [](const Value& value, const char* key, uint64_t& output) {
        return value.find(key) && optionalHexField(value, key, output);
    };
    auto name = [](const Value& value, const char* key, std::string& output) {
        return value.find(key) && optionalBoundedString(value, key, output, 96);
    };
    auto signedNumber = [](const Value& value, const char* key, int64_t& output) {
        const Value* number = value.find(key);
        if (!number || !number->isStr() || number->str.empty() || number->str.size() > 20) return false;
        const auto parsed = std::from_chars(number->str.data(), number->str.data() + number->str.size(), output);
        return parsed.ec == std::errc{} && parsed.ptr == number->str.data() + number->str.size();
    };
    TypeRegistry registry;
    size_t totalMembers = 0;
    auto fields = [&](const Value& item, const char* key, std::vector<TypeField>& output) {
        const Value* array = item.find(key);
        if (!array || !array->isArr() || array->arr.size() > kMaxTypeMembers) return false;
        totalMembers += array->arr.size();
        if (totalMembers > kMaxTotalTypeMembers) return false;
        for (const auto& value : array->arr) {
            TypeField field;
            if (!value.isObj() || !hex(value, "id", field.id) || !name(value, "name", field.name) ||
                !hex(value, "typeId", field.typeId) || !hex(value, "offsetBytes", field.offsetBytes)) return false;
            output.push_back(std::move(field));
        }
        return true;
    };
    for (const auto& item : definitions->arr) {
        TypeDefinition type;
        std::string kind;
        if (!item.isObj() || !hex(item, "id", type.id) || !name(item, "name", type.name) || !name(item, "kind", kind) ||
            !hex(item, "sizeBytes", type.sizeBytes) || !item.find("signedValue") || !optionalBool(item, "signedValue", type.signedValue, false) ||
            !hex(item, "targetType", type.targetType) || !hex(item, "count", type.count) ||
            !fields(item, "fields", type.fields) || !fields(item, "parameters", type.parameters) ||
            !hex(item, "returnType", type.returnType) || !name(item, "callingConvention", type.callingConvention)) return false;
        bool kindFound = false;
        for (unsigned i = 0; i <= static_cast<unsigned>(TypeKind::Function); ++i)
            if (kind == TypeKindName(static_cast<TypeKind>(i))) { type.kind = static_cast<TypeKind>(i); kindFound = true; break; }
        if (!kindFound) return false;
        const Value* enumerators = item.find("enumValues");
        if (!enumerators || !enumerators->isArr() || enumerators->arr.size() > kMaxTypeMembers) return false;
        totalMembers += enumerators->arr.size();
        if (totalMembers > kMaxTotalTypeMembers) return false;
        for (const auto& value : enumerators->arr) {
            TypeEnumValue enumerator;
            const Value* number = value.find("value");
            if (!value.isObj() || !name(value, "name", enumerator.name) || !number || !number->isStr() ||
                number->str.empty() || number->str.size() > 20) return false;
            const auto parsed = std::from_chars(number->str.data(), number->str.data() + number->str.size(), enumerator.value);
            if (parsed.ec != std::errc{} || parsed.ptr != number->str.data() + number->str.size()) return false;
            type.enumValues.push_back(std::move(enumerator));
        }
        registry.types.push_back(std::move(type));
    }
    for (const auto& item : applications->arr) {
        TypeApplication application;
        if (!item.isObj() || !hex(item, "address", application.address) || !hex(item, "typeId", application.typeId) ||
            !name(item, "name", application.name)) return false;
        registry.applications.push_back(std::move(application));
    }
    if (functions) for (const auto& item : functions->arr) {
        TypeFunctionApplication function;
        if (!item.isObj() || !hex(item, "address", function.address) || !hex(item, "typeId", function.typeId)) return false;
        registry.functions.push_back(std::move(function));
    }
    if (variables) for (const auto& item : variables->arr) {
        TypeVariableAnnotation variable;
        std::string kind;
        if (!item.isObj() || !hex(item, "functionAddress", variable.functionAddress) || !name(item, "kind", kind) ||
            !name(item, "registerName", variable.registerName) || !signedNumber(item, "offset", variable.offset) ||
            !hex(item, "typeId", variable.typeId) || !name(item, "name", variable.name)) return false;
        bool kindFound = false;
        for (unsigned i = 0; i <= static_cast<unsigned>(TypeVariableKind::StackRelative); ++i)
            if (kind == TypeVariableKindName(static_cast<TypeVariableKind>(i))) {
                variable.kind = static_cast<TypeVariableKind>(i); kindFound = true; break;
            }
        if (!kindFound) return false;
        registry.variables.push_back(std::move(variable));
    }
    if (const Value* bindings = root.find("bindings")) {
        if (!bindings->isArr() || bindings->arr.size() > kMaxTypeBindings) return false;
        for (const auto& item : bindings->arr) {
            TypeBinding binding;
            const Value* kind = item.find("kind");
            if (!item.isObj() || !hex(item, "id", binding.id) || !hex(item, "functionVA", binding.functionVA) ||
                !kind || !kind->isNum() || kind->num < 0 || kind->num > 3 || kind->num != static_cast<int>(kind->num) ||
                !name(item, "location", binding.location) || !hex(item, "typeId", binding.typeId) ||
                !name(item, "name", binding.name) || !hex(item, "definitionVA", binding.definitionVA) ||
                !item.find("definitionValid") || !optionalBool(item, "definitionValid", binding.definitionValid, false)) return false;
            binding.kind = static_cast<TypeBindingKind>(static_cast<int>(kind->num));
            registry.bindings.push_back(std::move(binding));
        }
    }
    if (!ValidateTypeRegistry(registry)) return false;
    output = std::move(registry);
    return true;
}


void WriteTypedAnnotations(Value& root, const ProjectState& st) {
    if (!ValidateValueAnnotations(st.valueAnnotations))
        throw std::invalid_argument("Invalid scoped value annotations");
    std::string typeError;
    if (!ValidateTypeRegistry(st.typeRegistry, &typeError))
        throw std::invalid_argument("Invalid type workbench: " + typeError);
    if (!st.typeRegistry.empty()) root.set("typeRegistry", serializeTypeRegistry(st.typeRegistry));
    if (!st.valueAnnotations.empty()) {
        auto annotations = st.valueAnnotations;
        std::sort(annotations.begin(), annotations.end(), [](const auto& a, const auto& b) {
            return ValueAnnotationAnchorLess(a.anchor, b.anchor);
        });
        Value values = Value::Arr();
        for (const ValueAnnotation& annotation : annotations) {
            const ValueAnnotationAnchor& anchor = annotation.anchor;
            Value item = Value::Obj();
            item.set("function", Value::Str(hexU64(anchor.functionVA)));
            item.set("definition", Value::Str(hexU64(anchor.definitionVA)));
            item.set("definitionValid", Value::Bool(anchor.definitionValid));
            item.set("arch", Value::Str(anchor.architecture == Arch::X86 ? "x86" : "x64"));
            item.set("kind", Value::Str(anchor.kind == ValueAnchorKind::Definition
                                      ? "definition" : "entry_parameter"));
            item.set("storage", Value::Str(anchor.storage));
            item.set("width", Value::Int(anchor.widthBits));
            item.set("offset", Value::Int(anchor.offsetBits));
            item.set("parameter", Value::Int(anchor.parameterOrdinal));
            item.set("fingerprint", Value::Str(hexU64(anchor.fingerprint)));
            item.set("name", Value::Str(annotation.name));
            values.push(std::move(item));
        }
        root.set("valueAnnotations", std::move(values));
    }
}

bool ReadTypedAnnotations(const Value& root, ProjectState& st) {
    if (const Value* annotations = root.find("valueAnnotations")) {
        if (!annotations->isArr() ||
            annotations->arr.size() > kMaxValueAnnotations) return false;
        st.valueAnnotations.reserve(annotations->arr.size());
        for (const Value& item : annotations->arr) {
            if (!item.isObj()) return false;
            for (const char* field : {"function", "definition", "definitionValid", "arch",
                                      "kind", "storage", "width", "offset", "parameter",
                                      "fingerprint", "name"})
                if (!item.find(field)) return false;
            ValueAnnotation annotation;
            auto& anchor = annotation.anchor;
            std::string architecture, kind;
            uint32_t width = 0, offset = 0, parameter = 0;
            if (!optionalHexField(item, "function", anchor.functionVA) ||
                !optionalHexField(item, "definition", anchor.definitionVA) ||
                !optionalBool(item, "definitionValid", anchor.definitionValid, false) ||
                !optionalBoundedString(item, "arch", architecture, 3) ||
                !optionalBoundedString(item, "kind", kind, 16) ||
                !optionalBoundedString(item, "storage", anchor.storage, 32) ||
                !optionalU32(item, "width", width) || width > UINT16_MAX ||
                !optionalU32(item, "offset", offset) || offset > UINT16_MAX ||
                !optionalU32(item, "parameter", parameter) || parameter > UINT16_MAX ||
                !optionalHexField(item, "fingerprint", anchor.fingerprint) ||
                !optionalBoundedString(item, "name", annotation.name,
                                        kMaxValueAnnotationNameBytes)) return false;
            if (architecture == "x86") anchor.architecture = Arch::X86;
            else if (architecture == "x64") anchor.architecture = Arch::X64;
            else return false;
            if (kind == "definition") anchor.kind = ValueAnchorKind::Definition;
            else if (kind == "entry_parameter") anchor.kind = ValueAnchorKind::EntryParameter;
            else return false;
            anchor.widthBits = static_cast<uint16_t>(width);
            anchor.offsetBits = static_cast<uint16_t>(offset);
            anchor.parameterOrdinal = static_cast<uint16_t>(parameter);
            st.valueAnnotations.push_back(std::move(annotation));
        }
        if (!ValidateValueAnnotations(st.valueAnnotations)) return false;
    }
    if (const Value* types = root.find("typeRegistry"); types && !deserializeTypeRegistry(*types, st.typeRegistry)) return false;
    return true;
}

void WriteRawMapping(Value& root, const ProjectState& st) {
    if (st.rawMappingSaved) {
        Value raw = Value::Obj();
        raw.set("base",          Value::Str(hexU64(st.rawImageBase)));
        raw.set("entry",         Value::Str(hexU64(st.rawEntry)));
        raw.set("entryExplicit", Value::Bool(st.rawEntryExplicit));
        raw.set("bigEndian",      Value::Bool(st.rawBigEndian));
        // Preserve the legacy Boolean for older v1-v3 readers while also
        // recording every DecoderFeatures mode.  Honor legacy in-memory callers
        // which still set only rawRiscvCompressed, and always emit the pair
        // consistently.
        uint32_t featureBits = st.rawDecoderFeatureBits;
        if (st.rawRiscvCompressed)
            featureBits |= kDecoderFeatureRiscvCompressed;
        else
            featureBits &= ~kDecoderFeatureRiscvCompressed;
        raw.set("featureBits",     Value::Int(featureBits));
        raw.set("riscvCompressed",Value::Bool(
            (featureBits & kDecoderFeatureRiscvCompressed) != 0));
        auto landmarks = st.rawLandmarks;
        std::sort(landmarks.begin(), landmarks.end(), [](const PjRawLandmark& a,
                                                         const PjRawLandmark& b) {
            if (a.address != b.address) return a.address < b.address;
            return a.name < b.name;
        });
        Value arr = Value::Arr();
        for (const PjRawLandmark& landmark : landmarks) {
            Value e = Value::Obj();
            e.set("address",  Value::Str(hexU64(landmark.address)));
            e.set("name",     Value::Str(landmark.name));
            e.set("evidence", Value::Str(landmark.evidence));
            arr.push(std::move(e));
        }
        raw.set("landmarks", std::move(arr));
        root.set("rawMapping", std::move(raw));
    }
}

bool ReadRawMapping(const Value& root, ProjectState& st) {
    if (const Value* raw = root.find("rawMapping")) {
        if (!raw->isObj()) return false;
        // A raw mapping is the coordinate system for every persisted address.
        // Do not let malformed/overflowing/trailing-junk hex silently collapse
        // to a plausible VA 0 and shift annotations onto the fallback mapping.
        const Value* baseValue = raw->find("base");
        const Value* entryValue = raw->find("entry");
        if (!baseValue || !entryValue || !baseValue->isStr() || !entryValue->isStr() ||
            !tryParseU64(baseValue->str, st.rawImageBase) ||
            !tryParseU64(entryValue->str, st.rawEntry))
            return false;
        st.rawMappingSaved  = true;
        // Migrations reconcile legacy RVC flags with the append-only feature
        // mask. This reader validates one normalized representation only.
        if (!optionalBool(*raw, "entryExplicit", st.rawEntryExplicit, false) ||
            !optionalBool(*raw, "bigEndian", st.rawBigEndian, false) ||
            !raw->find("featureBits") || !raw->find("riscvCompressed") ||
            !optionalU32(*raw, "featureBits", st.rawDecoderFeatureBits) ||
            !optionalBool(*raw, "riscvCompressed", st.rawRiscvCompressed, true))
            return false;
        DecoderFeatures decodedFeatures;
        if (!DecoderFeaturesFromBits(st.rawDecoderFeatureBits, decodedFeatures) ||
            decodedFeatures.riscvCompressed != st.rawRiscvCompressed)
            return false;
        if (const Value* a = raw->find("landmarks"); a && !a->isArr()) return false;
        if (const Value* a = raw->find("landmarks"); a && a->isArr()) {
            constexpr size_t kMaxRawLandmarks = 4096; // matches BinaryFile::kMaxAnalysisLandmarks
            // Bound the persisted collection itself, not merely the number of
            // unique records retained below.  Otherwise a hostile array of
            // duplicate landmarks can evade the cap and repeatedly scan the
            // growing deduplication vector.
            if (a->arr.size() > kMaxRawLandmarks) return false;
            for (const Value& e : a->arr) {
                if (!e.isObj()) return false;
                PjRawLandmark landmark;
                const Value* addressValue = e.find("address");
                if (!addressValue || !addressValue->isStr() ||
                    !tryParseU64(addressValue->str, landmark.address))
                    return false;
                if (!optionalBoundedString(e, "name", landmark.name, 256) || !e.find("name") ||
                    !optionalBoundedString(e, "evidence", landmark.evidence, 4096))
                    return false;
                if (landmark.name.empty()) continue;
                const bool duplicate = std::any_of(st.rawLandmarks.begin(), st.rawLandmarks.end(),
                    [&](const PjRawLandmark& old) {
                        return old.address == landmark.address && old.name == landmark.name;
                    });
                if (!duplicate) st.rawLandmarks.push_back(std::move(landmark));
            }
        }
    }
    return true;
}

void WriteSymbolAnnotations(Value& root, const ProjectState& st) {
    // names / comments: arrays of {a, v} sorted by address for stable output.
    auto dumpMap = [](const std::unordered_map<uint64_t, std::string>& m) {
        std::vector<std::pair<uint64_t, std::string>> v(m.begin(), m.end());
        std::sort(v.begin(), v.end());
        Value arr = Value::Arr();
        for (auto& kv : v) { Value e = Value::Obj(); e.set("a", Value::Str(hexU64(kv.first))); e.set("v", Value::Str(kv.second)); arr.push(std::move(e)); }
        return arr;
    };
    root.set("names",    dumpMap(st.names));
    root.set("comments", dumpMap(st.comments));
    root.set("algorithmLabels", dumpMap(st.algorithmLabels));

    {   // Version 3: authoritative function decisions. Address order is stable,
        // unlike patches (whose vector order is semantic application order).
        auto overrides = st.functionOverrides;
        std::sort(overrides.begin(), overrides.end(), [](const auto& a, const auto& b) {
            return a.address < b.address;
        });
        Value arr = Value::Arr();
        for (const PjFunctionOverride& fn : overrides) {
            Value e = Value::Obj();
            e.set("a", Value::Str(hexU64(fn.address)));
            e.set("action", Value::Str(functionActionName(fn.action)));
            if (fn.action == PjFunctionAction::Define) {
                if (fn.exactExtentValid) e.set("size", Value::Str(hexU64(fn.exactSize)));
                if (fn.noreturn != PjOverrideBool::Unspecified)
                    e.set("noreturn", Value::Bool(fn.noreturn == PjOverrideBool::True));
                if (!fn.callingConvention.empty())
                    e.set("callingConvention", Value::Str(fn.callingConvention));
                if (!fn.prototype.empty()) e.set("prototype", Value::Str(fn.prototype));
                if (fn.mode != PjFunctionMode::Unspecified)
                    e.set("mode", Value::Str(functionModeName(fn.mode)));
            }
            arr.push(std::move(e));
        }
        root.set("functionOverrides", std::move(arr));
    }
    {   // Version 3: authoritative, non-overlapping code/data spans.
        auto overrides = st.dataOverrides;
        std::sort(overrides.begin(), overrides.end(), [](const auto& a, const auto& b) {
            return a.address < b.address;
        });
        Value arr = Value::Arr();
        for (const PjDataOverride& span : overrides) {
            Value e = Value::Obj();
            e.set("a", Value::Str(hexU64(span.address)));
            e.set("size", Value::Str(hexU64(span.size)));
            e.set("kind", Value::Str(dataKindName(span.kind)));
            if (!span.type.empty()) e.set("type", Value::Str(span.type));
            arr.push(std::move(e));
        }
        root.set("dataOverrides", std::move(arr));
    }
}

bool ReadSymbolAnnotations(const Value& root, ProjectState& st) {
    auto loadMap = [&](const char* key, std::unordered_map<uint64_t, std::string>& m,
                       size_t maxValueBytes) {
        constexpr size_t kMaxMapEntries = 65'536;
        const Value* a = root.find(key);
        if (!a) return true;
        if (!a->isArr() || a->arr.size() > kMaxMapEntries) return false;
        for (const Value& e : a->arr) {
            if (!e.isObj()) return false;
            uint64_t address = 0;
            std::string value;
            if (!optionalHexField(e, "a", address) || !e.find("a") ||
                !optionalBoundedString(e, "v", value, maxValueBytes) || !e.find("v") ||
                !m.emplace(address, std::move(value)).second)
                return false;
        }
        return true;
    };
    if (!loadMap("names", st.names, 4096) ||
        !loadMap("comments", st.comments, 64u * 1024u) ||
        !loadMap("algorithmLabels", st.algorithmLabels, 4096))
        return false;

    // Version-3 analyst overrides are optional so v1/v2 migrate to empty/default
    // vectors. When present, parse strictly: these values supersede heuristics and
    // therefore must never be silently repaired into a different analyst decision.
    if (const Value* a = root.find("functionOverrides")) {
        constexpr size_t kMaxFunctionOverrides = 65536;
        constexpr size_t kMaxConvention = 64;
        constexpr size_t kMaxPrototype = 4096;
        if (!a->isArr() || a->arr.size() > kMaxFunctionOverrides) return false;
        for (const Value& e : a->arr) {
            if (!e.isObj()) return false;
            const Value* av = e.find("a");
            const Value* action = e.find("action");
            PjFunctionOverride fn;
            if (!av || !av->isStr() || !tryParseU64(av->str, fn.address) ||
                !action || !action->isStr() || !parseFunctionAction(action->str, fn.action))
                return false;
            if (std::any_of(st.functionOverrides.begin(), st.functionOverrides.end(),
                            [&](const auto& old) { return old.address == fn.address; }))
                return false;

            if (const Value* size = e.find("size")) {
                if (fn.action != PjFunctionAction::Define || !size->isStr() ||
                    !tryParseU64(size->str, fn.exactSize) || !fn.exactSize ||
                    fn.exactSize > UINT32_MAX || fn.address > UINT64_MAX - fn.exactSize)
                    return false;
                fn.exactExtentValid = true;
            }
            if (const Value* noreturn = e.find("noreturn")) {
                if (fn.action != PjFunctionAction::Define ||
                    noreturn->type != json::Type::Bool) return false;
                fn.noreturn = noreturn->b ? PjOverrideBool::True : PjOverrideBool::False;
            }
            if (const Value* convention = e.find("callingConvention")) {
                if (fn.action != PjFunctionAction::Define || !convention->isStr() ||
                    convention->str.size() > kMaxConvention) return false;
                fn.callingConvention = convention->str;
            }
            if (const Value* prototype = e.find("prototype")) {
                if (fn.action != PjFunctionAction::Define || !prototype->isStr() ||
                    prototype->str.size() > kMaxPrototype) return false;
                fn.prototype = prototype->str;
            }
            if (const Value* mode = e.find("mode")) {
                if (fn.action != PjFunctionAction::Define || !mode->isStr() ||
                    !parseFunctionMode(mode->str, fn.mode) ||
                    fn.mode == PjFunctionMode::Unspecified) return false;
            }
            st.functionOverrides.push_back(std::move(fn));
        }
        std::sort(st.functionOverrides.begin(), st.functionOverrides.end(),
                  [](const auto& x, const auto& y) { return x.address < y.address; });
    }

    if (const Value* a = root.find("dataOverrides")) {
        constexpr size_t kMaxDataOverrides = 65536;
        constexpr uint64_t kMaxOverrideSpan = 1ull << 30; // one analyst record, 1 GiB
        constexpr size_t kMaxType = 4096;
        if (!a->isArr() || a->arr.size() > kMaxDataOverrides) return false;
        for (const Value& e : a->arr) {
            if (!e.isObj()) return false;
            const Value* av = e.find("a");
            const Value* size = e.find("size");
            const Value* kind = e.find("kind");
            PjDataOverride span;
            if (!av || !av->isStr() || !tryParseU64(av->str, span.address) ||
                !size || !size->isStr() || !tryParseU64(size->str, span.size) ||
                !span.size || span.size > kMaxOverrideSpan ||
                span.address > UINT64_MAX - span.size ||
                !kind || !kind->isStr() || !parseDataKind(kind->str, span.kind))
                return false;
            if (const Value* type = e.find("type")) {
                if (!type->isStr() || type->str.size() > kMaxType) return false;
                span.type = type->str;
            }
            st.dataOverrides.push_back(std::move(span));
        }
        std::sort(st.dataOverrides.begin(), st.dataOverrides.end(),
                  [](const auto& x, const auto& y) { return x.address < y.address; });
        for (size_t i = 1; i < st.dataOverrides.size(); ++i) {
            const PjDataOverride& before = st.dataOverrides[i - 1];
            if (st.dataOverrides[i].address < before.address + before.size) return false;
        }
    }
    return true;
}

void WriteLabels(Value& root, const ProjectState& st) {
    {   // Labels for non-address targets (Java classes/methods/fields/resources/events).
        Value arr = Value::Arr();
        auto labels = st.labels;
        std::sort(labels.begin(), labels.end(), [](const PjLabel& a, const PjLabel& b) {
            if (a.targetKind != b.targetKind) return a.targetKind < b.targetKind;
            if (a.target != b.target) return a.target < b.target;
            return a.label < b.label;
        });
        for (const auto& l : labels) {
            Value e = Value::Obj();
            e.set("kind", Value::Str(l.targetKind));
            e.set("target", Value::Str(l.target));
            e.set("label", Value::Str(l.label));
            e.set("confidence", Value::Num(l.confidence));
            e.set("note", Value::Str(l.note));
            arr.push(std::move(e));
        }
        root.set("labels", std::move(arr));
    }
}

bool ReadLabels(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("labels")) {
        constexpr size_t kMaxLabels = 65'536;
        if (!a->isArr() || a->arr.size() > kMaxLabels) return false;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            PjLabel l;
            if (!optionalBoundedString(e, "kind", l.targetKind, 64) ||
                !optionalBoundedString(e, "target", l.target, 4096) ||
                !optionalBoundedString(e, "label", l.label, 4096) ||
                !optionalBoundedString(e, "note", l.note, 64u * 1024u))
                return false;
            l.confidence = 1.0f;
            if (const Value* cv = e.find("confidence")) {
                if (!cv->isNum() || !std::isfinite(cv->num)) return false;
                l.confidence = static_cast<float>(cv->num);
            }
            if (!std::isfinite(l.confidence)) return false;
            if (l.confidence < 0.0f) l.confidence = 0.0f;
            if (l.confidence > 1.0f) l.confidence = 1.0f;
            if (!l.targetKind.empty() && !l.target.empty() && !l.label.empty())
                st.labels.push_back(std::move(l));
        }
    }
    return true;
}

void WriteBookmarks(Value& root, const ProjectState& st) {
    {
        Value arr = Value::Arr();
        auto bm = st.bookmarks;
        std::sort(bm.begin(), bm.end(), [](const PjBookmark& a, const PjBookmark& b){ return a.address < b.address; });
        for (auto& b : bm) { Value e = Value::Obj(); e.set("a", Value::Str(hexU64(b.address))); e.set("label", Value::Str(b.label)); arr.push(std::move(e)); }
        root.set("bookmarks", std::move(arr));
    }
}

bool ReadBookmarks(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("bookmarks")) {
        constexpr size_t kMaxBookmarks = 65'536;
        if (!a->isArr() || a->arr.size() > kMaxBookmarks) return false;
        for (const Value& e : a->arr) {
            if (!e.isObj()) return false;
            PjBookmark bookmark;
            if (!optionalHexField(e, "a", bookmark.address) || !e.find("a") ||
                !optionalBoundedString(e, "label", bookmark.label, 4096))
                return false;
            st.bookmarks.push_back(std::move(bookmark));
        }
    }
    return true;
}

void WriteDerivedSources(Value& root, const ProjectState& st) {
    {   // F1 synthesis results
        Value arr = Value::Arr();
        // Accepted results are ordered records; preserve duplicate addresses
        // and distinct evidence exactly through save/reload and history.
        for (const auto& s : st.syntheses) {
            Value e = Value::Obj();
            e.set("a",       Value::Str(hexU64(s.address)));
            e.set("size",    Value::Int(s.size));
            e.set("pseudoC", Value::Str(s.pseudoC));
            e.set("sp",      Value::Int(s.samplesPassed));
            e.set("st",      Value::Int(s.samplesTotal));
            e.set("z3",      Value::Bool(s.z3Equivalent));
            e.set("why",     Value::Str(s.reasoning));
            arr.push(std::move(e));
        }
        root.set("syntheses", std::move(arr));
    }
    {   // F2 inline hot-patch sources
        Value arr = Value::Arr();
        auto hv = st.hotPatches;
        std::sort(hv.begin(), hv.end(), [](const PjHotPatch& a, const PjHotPatch& b){ return a.address < b.address; });
        for (auto& h : hv) {
            Value e = Value::Obj();
            e.set("a",    Value::Str(hexU64(h.address)));
            e.set("lang", Value::Str(h.lang));
            e.set("src",  Value::Str(h.source));
            arr.push(std::move(e));
        }
        root.set("hotPatches", std::move(arr));
    }
}

bool ReadDerivedSources(const Value& root, ProjectState& st) {
    if (const Value* a = root.find("syntheses")) {
        constexpr size_t kMaxSyntheses = 4096;
        if (!a->isArr() || a->arr.size() > kMaxSyntheses) return false;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            PjSynthesis s;
            if (!optionalHexField(e, "a", s.address) || !e.find("a") ||
                !optionalBoundedString(e, "pseudoC", s.pseudoC, 1u << 20) ||
                !optionalBoundedString(e, "why", s.reasoning, 1u << 20))
                return false;
            if (!optionalU32(e, "size", s.size) ||
                !optionalU32(e, "sp", s.samplesPassed) ||
                !optionalU32(e, "st", s.samplesTotal))
                return false;
            if (!optionalBool(e, "z3", s.z3Equivalent, false)) return false;
            st.syntheses.push_back(std::move(s));
        }
    }

    if (const Value* a = root.find("hotPatches")) {
        constexpr size_t kMaxHotPatches = 4096;
        if (!a->isArr() || a->arr.size() > kMaxHotPatches) return false;
        for (const auto& e : a->arr) {
            if (!e.isObj()) return false;
            PjHotPatch h;
            if (!optionalHexField(e, "a", h.address) || !e.find("a") ||
                !optionalBoundedString(e, "lang", h.lang, 64) ||
                !optionalBoundedString(e, "src", h.source, 1u << 20) || !e.find("src"))
                return false;
            if (!h.source.empty()) st.hotPatches.push_back(std::move(h));
        }
    }
    return true;
}

static std::string notebookBytesToHex(const std::vector<uint8_t>& bytes) {
    std::string text;
    text.reserve(bytes.size() * 3);
    for (const auto value : bytes) {
        char encoded[4]; std::snprintf(encoded, sizeof(encoded), "%02X", value);
        if (!text.empty()) text += ' ';
        text += encoded;
    }
    return text;
}

static bool notebookHexToBytes(const std::string& text, std::vector<uint8_t>& bytes) {
    for (size_t i = 0; i < text.size();) {
        if (std::isspace(static_cast<unsigned char>(text[i]))) { ++i; continue; }
        if (i + 1 >= text.size() || bytes.size() >= kNotebookEvidenceBytes) return false;
        unsigned value = 0;
        const auto parsed = std::from_chars(text.data() + i, text.data() + i + 2, value, 16);
        if (parsed.ec != std::errc{} || parsed.ptr != text.data() + i + 2) return false;
        bytes.push_back(static_cast<uint8_t>(value));
        i += 2;
    }
    return true;
}

void WriteInvestigations(Value& root, const ProjectState& st) {
    if (!ValidateInvestigationNotebook(st.investigations, st.hash))
        throw std::invalid_argument("Invalid investigation notebook or evidence ownership");
    if (st.investigations.empty()) return;
    Value entries = Value::Arr();
    for (const auto& entry : st.investigations) {
        Value record = Value::Obj();
        record.set("id", Value::Str(hexU64(entry.id)));
        record.set("question", Value::Str(entry.question));
        record.set("hypothesis", Value::Str(entry.hypothesis));
        record.set("verification", Value::Str(entry.verification));
        record.set("verdict", Value::Int(static_cast<int>(entry.verdict)));
        Value evidence = Value::Arr();
        for (const auto& item : entry.evidence) {
            Value support = Value::Obj();
            support.set("hash", Value::Str(hexU64(item.projectHash)));
            support.set("address", Value::Str(hexU64(item.address)));
            support.set("label", Value::Str(item.label));
            support.set("bytes", Value::Str(notebookBytesToHex(item.bytes)));
            evidence.push(std::move(support));
        }
        record.set("evidence", std::move(evidence));
        entries.push(std::move(record));
    }
    root.set("investigations", std::move(entries));
}

bool ReadInvestigations(const Value& root, ProjectState& st) {
    const Value* entries = root.find("investigations");
    if (!entries) return true;
    if (!entries->isArr() || entries->arr.size() > kNotebookMaxEntries) return false;
    for (const auto& record : entries->arr) {
        NotebookEntry entry;
        uint32_t verdict = 0;
        if (!record.isObj() || !record.find("id") ||
            !optionalHexField(record, "id", entry.id) ||
            !optionalBoundedString(record, "question", entry.question, kNotebookQuestionBytes) ||
            !optionalBoundedString(record, "hypothesis", entry.hypothesis, kNotebookTextBytes) ||
            !optionalBoundedString(record, "verification", entry.verification, kNotebookTextBytes) ||
            !optionalU32(record, "verdict", verdict) ||
            verdict > static_cast<uint32_t>(NotebookVerdict::Inconclusive)) return false;
        entry.verdict = static_cast<NotebookVerdict>(verdict);
        const Value* evidence = record.find("evidence");
        if (!evidence || !evidence->isArr() || evidence->arr.size() > kNotebookMaxEvidence) return false;
        for (const auto& support : evidence->arr) {
            NotebookEvidence item;
            const Value* bytes = support.find("bytes");
            if (!support.isObj() || !support.find("hash") || !support.find("address") ||
                !optionalHexField(support, "hash", item.projectHash) ||
                !optionalHexField(support, "address", item.address) ||
                !optionalBoundedString(support, "label", item.label, kNotebookLabelBytes) ||
                !bytes || !bytes->isStr() || !notebookHexToBytes(bytes->str, item.bytes)) return false;
            entry.evidence.push_back(std::move(item));
        }
        st.investigations.push_back(std::move(entry));
    }
    return ValidateInvestigationNotebook(st.investigations, st.hash);
}

} // namespace ds::project_codec
