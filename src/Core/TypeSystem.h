#pragma once

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace ds {

using TypeId = uint64_t;
using FieldId = uint64_t;
enum class TypeKind : uint8_t { Integer, Float, Pointer, Array, Structure, Union, Enum, Function };
struct TypeField { FieldId id = 0; std::string name; TypeId typeId = 0; uint64_t offsetBytes = 0; bool operator==(const TypeField&) const = default; };
struct TypeEnumValue { std::string name; int64_t value = 0; bool operator==(const TypeEnumValue&) const = default; };
struct TypeDefinition {
    TypeId id = 0;
    std::string name;
    TypeKind kind = TypeKind::Integer;
    uint64_t sizeBytes = 4;
    bool signedValue = false;
    TypeId targetType = 0; // pointer/array element; zero is void for pointers only
    uint64_t count = 0; // array count
    std::vector<TypeField> fields;
    std::vector<TypeEnumValue> enumValues;
    std::vector<TypeField> parameters; // offsetBytes must be zero
    TypeId returnType = 0; // zero is void
    std::string callingConvention;
    bool operator==(const TypeDefinition&) const = default;
};
struct TypeApplication { uint64_t address = 0; TypeId typeId = 0; std::string name; bool operator==(const TypeApplication&) const = default; };
// Bindings are analyst assertions scoped to one function, never guesses based on
// equal displacements in unrelated objects. Register values can be scoped to an
// exact instruction BEFORE it executes; entry bindings apply only until that storage dies.
enum class TypeBindingKind : uint8_t { Argument, RegisterValue, StackLocal, Signature };
struct TypeBinding {
    uint64_t id = 0;
    uint64_t functionVA = 0;
    TypeBindingKind kind = TypeBindingKind::Argument;
    std::string location = "1"; // 1-based ABI argument, register, or rbp:-16 / rsp:32
    TypeId typeId = 0;
    std::string name;
    uint64_t definitionVA = 0;
    bool definitionValid = false;
    bool operator==(const TypeBinding&) const = default;
};
struct TypeFunctionApplication { uint64_t address = 0; TypeId typeId = 0; bool operator==(const TypeFunctionApplication&) const = default; };
enum class TypeVariableKind : uint8_t { EntryRegister, FrameRelative, StackRelative };
struct TypeVariableAnnotation {
    uint64_t functionAddress = 0;
    TypeVariableKind kind = TypeVariableKind::EntryRegister;
    // EntryRegister seeds this exact-width x86 register at function entry only.
    // FrameRelative uses an established RBP/EBP frame; StackRelative uses entry
    // RSP/ESP. A renderer must prove the relevant base survives before use.
    std::string registerName;
    int64_t offset = 0;
    TypeId typeId = 0;
    std::string name;
    bool operator==(const TypeVariableAnnotation&) const = default;
};
struct TypeRegistry {
    std::vector<TypeDefinition> types;
    std::vector<TypeApplication> applications;
    std::vector<TypeBinding> bindings;
    std::vector<TypeFunctionApplication> functions;
    std::vector<TypeVariableAnnotation> variables;
    bool empty() const { return types.empty() && applications.empty() && bindings.empty() && functions.empty() && variables.empty(); }
    bool operator==(const TypeRegistry&) const = default;
};
inline constexpr size_t kMaxTypeDefinitions = 4096;
inline constexpr size_t kMaxTypeMembers = 1024;
inline constexpr size_t kMaxTotalTypeMembers = 16384;
inline constexpr size_t kMaxTypeApplications = 16384;
inline constexpr size_t kMaxTypeFunctionApplications = 16384;
inline constexpr size_t kMaxTypeVariableAnnotations = 65536;
inline constexpr uint64_t kMaxTypeSizeBytes = uint64_t{1} << 30;
inline constexpr size_t kMaxTypeBindings = 16384;
inline uint64_t NextTypeBindingId(const TypeRegistry& registry) {
    uint64_t maximum = 0;
    for (const auto& binding : registry.bindings) maximum = (std::max)(maximum, binding.id);
    return maximum == UINT64_MAX ? 0 : maximum + 1;
}
inline std::string CanonicalTypeBindingLocation(const TypeBinding& binding) {
    if (binding.kind == TypeBindingKind::Signature) return "signature";
    if (binding.kind == TypeBindingKind::Argument) {
        unsigned index = 0; for (char c : binding.location) if (c >= '0' && c <= '9' && index <= 64) index = index * 10 + static_cast<unsigned>(c - '0'); else return {};
        return "argument:" + std::to_string(index);
    }
    auto registerKey = [](std::string name) {
        if (name.size() == 3 && name[0] == 'e') name[0] = 'r';
        if (name.size() >= 3 && name[0] == 'r' && name[1] >= '0' && name[1] <= '9' && name.back() == 'd') name.pop_back();
        return name;
    };
    if (binding.kind == TypeBindingKind::RegisterValue) return registerKey(binding.location);
    const size_t colon = binding.location.find(':');
    if (colon == std::string::npos) return {};
    std::string displacement = binding.location.substr(colon + 1);
    const bool negative = !displacement.empty() && displacement[0] == '-';
    if (negative) displacement.erase(displacement.begin());
    while (displacement.size() > 1 && displacement[0] == '0') displacement.erase(displacement.begin());
    if (negative && displacement != "0") displacement.insert(displacement.begin(), '-');
    return registerKey(binding.location.substr(0, colon)) + ":" + displacement;
}
inline const TypeDefinition* FindFunctionType(const TypeRegistry& registry, uint64_t functionVA) {
    for (const auto& binding : registry.bindings)
        if (binding.functionVA == functionVA && binding.kind == TypeBindingKind::Signature)
            for (const auto& type : registry.types) if (type.id == binding.typeId) return &type;
    for (const auto& function : registry.functions)
        if (function.address == functionVA)
            for (const auto& type : registry.types) if (type.id == function.typeId) return &type;
    return nullptr;
}

inline const char* TypeKindName(TypeKind kind) {
    switch (kind) {
        case TypeKind::Integer: return "Integer"; case TypeKind::Float: return "Float";
        case TypeKind::Pointer: return "Pointer"; case TypeKind::Array: return "Array";
        case TypeKind::Structure: return "Structure"; case TypeKind::Union: return "Union";
        case TypeKind::Enum: return "Enum"; case TypeKind::Function: return "Function";
    }
    return "Unknown";
}
inline const char* TypeVariableKindName(TypeVariableKind kind) {
    switch (kind) {
        case TypeVariableKind::EntryRegister: return "EntryRegister";
        case TypeVariableKind::FrameRelative: return "FrameRelative";
        case TypeVariableKind::StackRelative: return "StackRelative";
    }
    return "Unknown";
}
// A shared, deliberately closed vocabulary avoids accepting an arbitrary
// expression or treating two overlapping register aliases as distinct seeds.
inline constexpr const char* kTypeEntryRegisters[][5] = {
    {"rax", "eax", "ax", "al", "ah"}, {"rbx", "ebx", "bx", "bl", "bh"},
    {"rcx", "ecx", "cx", "cl", "ch"}, {"rdx", "edx", "dx", "dl", "dh"},
    {"rsi", "esi", "si", "sil", ""}, {"rdi", "edi", "di", "dil", ""},
    {"rbp", "ebp", "bp", "bpl", ""}, {"rsp", "esp", "sp", "spl", ""},
    {"r8", "r8d", "r8w", "r8b", ""}, {"r9", "r9d", "r9w", "r9b", ""},
    {"r10", "r10d", "r10w", "r10b", ""}, {"r11", "r11d", "r11w", "r11b", ""},
    {"r12", "r12d", "r12w", "r12b", ""}, {"r13", "r13d", "r13w", "r13b", ""},
    {"r14", "r14d", "r14w", "r14b", ""}, {"r15", "r15d", "r15w", "r15b", ""}
};
inline uint64_t TypeEntryRegisterWidth(const std::string& name) {
    if (name.empty()) return 0;
    for (const auto& family : kTypeEntryRegisters)
        for (size_t i = 0; i < 5; ++i) if (name == family[i]) return i == 0 ? 8 : i == 1 ? 4 : i == 2 ? 2 : 1;
    return 0;
}
inline const char* TypeEntryRegisterFamily(const std::string& name) {
    if (name.empty()) return nullptr;
    for (const auto& family : kTypeEntryRegisters)
        for (const auto* alias : family) if (name == alias) return family[0];
    return nullptr;
}
inline const TypeDefinition* FindType(const TypeRegistry& registry, TypeId id) {
    for (const auto& type : registry.types) if (type.id == id && id) return &type;
    return nullptr;
}
inline TypeDefinition* FindType(TypeRegistry& registry, TypeId id) {
    for (auto& type : registry.types) if (type.id == id && id) return &type;
    return nullptr;
}
inline const TypeField* FindField(const TypeRegistry& registry, FieldId id) {
    for (const auto& type : registry.types) {
        for (const auto& field : type.fields) if (field.id == id && id) return &field;
        for (const auto& field : type.parameters) if (field.id == id && id) return &field;
    }
    return nullptr;
}
inline TypeId NextTypeId(const TypeRegistry& registry) {
    TypeId maximum = 0;
    for (const auto& type : registry.types) maximum = (std::max)(maximum, type.id);
    return maximum == UINT64_MAX ? 0 : maximum + 1;
}
inline FieldId NextFieldId(const TypeRegistry& registry) {
    FieldId maximum = 0;
    for (const auto& type : registry.types) {
        for (const auto& field : type.fields) maximum = (std::max)(maximum, field.id);
        for (const auto& field : type.parameters) maximum = (std::max)(maximum, field.id);
    }
    return maximum == UINT64_MAX ? 0 : maximum + 1;
}
inline bool TypeIdentifierValid(const std::string& name) {
    if (name.empty() || name.size() > 96) return false;
    auto alpha = [](unsigned char c) { return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'; };
    if (!alpha(static_cast<unsigned char>(name[0]))) return false;
    return std::all_of(name.begin() + 1, name.end(), [&](unsigned char c) { return alpha(c) || (c >= '0' && c <= '9'); });
}
// Metadata may preserve historical names, but a code-facing spelling must also
// avoid both output languages' reserved words. Unsupported names keep raw
// machine expressions; they are never silently rebound to another identifier.
inline bool TypeCodeIdentifierValid(const std::string& name) {
    if (!TypeIdentifierValid(name)) return false;
    static const char* words[] = {"False", "None", "True", "and", "as", "assert", "async", "await", "break",
        "class", "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
        "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return", "try",
        "while", "with", "yield", "auto", "case", "char", "const", "default", "do", "double", "enum", "extern",
        "float", "goto", "int", "long", "register", "restrict", "short", "signed", "sizeof", "static", "struct",
        "switch", "typedef", "union", "unsigned", "void", "volatile", "bool", "true", "false", "nullptr",
        "_Alignas", "_Alignof", "_Atomic", "_Bool", "_Complex", "_Generic", "_Imaginary", "_Noreturn", "_Static_assert", "_Thread_local"};
    for (const char* word : words) if (name == word) return false;
    return true;
}

// Validate a complete prospective registry before replacing project metadata.
// Pointer edges break value cycles; a structure may therefore point to itself
// but cannot contain itself. IDs remain identities when definitions are edited.
inline bool ValidateTypeRegistry(const TypeRegistry& registry, std::string* error = nullptr) {
    auto fail = [&](const std::string& message) { if (error) *error = message; return false; };
    if (error) error->clear();
    if (registry.types.size() > kMaxTypeDefinitions || registry.applications.size() > kMaxTypeApplications || registry.bindings.size() > kMaxTypeBindings ||
        registry.functions.size() > kMaxTypeFunctionApplications || registry.variables.size() > kMaxTypeVariableAnnotations)
        return fail("Type or application limit exceeded");
    std::unordered_map<TypeId, const TypeDefinition*> types;
    std::unordered_set<std::string> names;
    std::unordered_set<FieldId> fieldIds;
    size_t members = 0;
    for (const auto& type : registry.types) {
        if (!type.id || !types.emplace(type.id, &type).second) return fail("Type IDs must be unique and nonzero");
        if (!TypeIdentifierValid(type.name) || !names.insert(type.name).second) return fail("Type names must be unique identifiers");
        if (type.kind > TypeKind::Function || type.sizeBytes > kMaxTypeSizeBytes) return fail("Invalid type kind or size");
        if (type.fields.size() > kMaxTypeMembers || type.parameters.size() > kMaxTypeMembers || type.enumValues.size() > kMaxTypeMembers)
            return fail("Type member limit exceeded");
        members += type.fields.size() + type.parameters.size() + type.enumValues.size();
        if (members > kMaxTotalTypeMembers) return fail("Total type member limit exceeded");
    }
    auto lookup = [&](TypeId id) -> const TypeDefinition* { const auto found = types.find(id); return found == types.end() ? nullptr : found->second; };
    auto scalarSize = [](uint64_t size) { return size == 1 || size == 2 || size == 4 || size == 8; };
    for (const auto& type : registry.types) {
        const bool aggregate = type.kind == TypeKind::Structure || type.kind == TypeKind::Union;
        if ((!aggregate && !type.fields.empty()) || (type.kind != TypeKind::Function && !type.parameters.empty()) ||
            (type.kind != TypeKind::Enum && !type.enumValues.empty())) return fail("Members do not match the type kind");
        if (type.kind != TypeKind::Pointer && type.kind != TypeKind::Array && type.targetType)
            return fail("Element type is only valid for pointers and arrays");
        if (type.kind != TypeKind::Array && type.count) return fail("Element count is only valid for arrays");
        if (type.kind != TypeKind::Function && (type.returnType || !type.callingConvention.empty()))
            return fail("Signature properties require a function type");
        if (type.kind != TypeKind::Integer && type.kind != TypeKind::Enum && type.signedValue)
            return fail("Signedness requires an integer or enum type");
        if (type.kind == TypeKind::Integer || type.kind == TypeKind::Enum) {
            if (!scalarSize(type.sizeBytes)) return fail("Integer and enum size must be 1, 2, 4, or 8 bytes");
        } else if (type.kind == TypeKind::Float) {
            if (type.sizeBytes != 4 && type.sizeBytes != 8) return fail("Float size must be 4 or 8 bytes");
        } else if (type.kind == TypeKind::Pointer) {
            if ((type.sizeBytes != 4 && type.sizeBytes != 8) || (type.targetType && !lookup(type.targetType)))
                return fail("Pointer requires a 4/8-byte width and a valid target or void");
        } else if (type.kind == TypeKind::Array) {
            const auto* element = lookup(type.targetType);
            if (!element || !element->sizeBytes || element->kind == TypeKind::Function || !type.count ||
                type.count > kMaxTypeSizeBytes / element->sizeBytes || type.sizeBytes != type.count * element->sizeBytes)
                return fail("Array count, element type, and byte size disagree");
        } else if (aggregate) {
            if (!type.sizeBytes) return fail("Structure and union size must be nonzero");
        } else if (type.kind == TypeKind::Function) {
            if (type.sizeBytes) return fail("Function signatures have no data size");
            if (!type.callingConvention.empty() && !TypeIdentifierValid(type.callingConvention))
                return fail("Calling convention must be an identifier");
            if (type.returnType && (!lookup(type.returnType) || lookup(type.returnType)->kind == TypeKind::Function))
                return fail("Invalid function return type");
        }
        std::unordered_set<std::string> localNames;
        std::vector<std::pair<uint64_t, uint64_t>> spans;
        auto validateField = [&](const TypeField& field, bool parameter) {
            if (!field.id || !fieldIds.insert(field.id).second || !TypeIdentifierValid(field.name) || !localNames.insert(field.name).second)
                return fail("Field and parameter IDs must be unique; names must be distinct identifiers");
            const auto* value = lookup(field.typeId);
            if (!value || value->kind == TypeKind::Function || !value->sizeBytes) return fail("Field or parameter has an invalid value type");
            if (parameter) { if (field.offsetBytes) return fail("Signature parameter offsets must be zero"); }
            else {
                if (field.offsetBytes > type.sizeBytes || value->sizeBytes > type.sizeBytes - field.offsetBytes)
                    return fail("Field " + type.name + "." + field.name + " extends past its containing type; enlarge the parent layout first");
                if (type.kind == TypeKind::Union && field.offsetBytes) return fail("Union fields must start at zero");
                spans.emplace_back(field.offsetBytes, field.offsetBytes + value->sizeBytes);
            }
            return true;
        };
        for (const auto& field : type.fields) if (!validateField(field, false)) return false;
        for (const auto& field : type.parameters) if (!validateField(field, true)) return false;
        if (type.kind == TypeKind::Structure) {
            std::sort(spans.begin(), spans.end());
            for (size_t i = 1; i < spans.size(); ++i)
                if (spans[i].first < spans[i-1].second) return fail("Structure fields overlap; use a union for overlapping members");
        }
        for (const auto& item : type.enumValues) {
            if (!TypeIdentifierValid(item.name) || !localNames.insert(item.name).second) return fail("Enum names must be distinct identifiers");
            const unsigned bits = static_cast<unsigned>(type.sizeBytes * 8);
            if (type.signedValue) {
                if (bits < 64 && (item.value < -(int64_t{1} << (bits-1)) || item.value > (int64_t{1} << (bits-1))-1))
                    return fail("Enum value does not fit its signed width");
            } else if (item.value < 0 || (bits < 64 && static_cast<uint64_t>(item.value) >= (uint64_t{1} << bits)))
                return fail("Enum value does not fit its unsigned width");
        }
    }
    std::unordered_map<TypeId, uint8_t> state;
    std::function<bool(TypeId, unsigned)> visit = [&](TypeId id, unsigned depth) {
        if (!id) return true;
        if (depth > 256) return fail("Type dependency depth exceeds 256");
        if (state[id] == 1) return fail("Type contains a value cycle; use a pointer for recursive data");
        if (state[id] == 2) return true;
        state[id] = 1;
        const auto* type = lookup(id);
        if (!type) return fail("Type reference does not exist");
        if (type->kind == TypeKind::Array && !visit(type->targetType, depth+1)) return false;
        for (const auto& field : type->fields) if (!visit(field.typeId, depth+1)) return false;
        for (const auto& parameter : type->parameters) if (!visit(parameter.typeId, depth+1)) return false;
        if (type->kind == TypeKind::Function && !visit(type->returnType, depth+1)) return false;
        state[id] = 2;
        return true;
    };
    for (const auto& type : registry.types) if (!visit(type.id, 0)) return false;
    names.clear();
    std::vector<std::pair<uint64_t, uint64_t>> appliedSpans;
    for (const auto& application : registry.applications) {
        const auto* type = lookup(application.typeId);
        if (!type || !type->sizeBytes || type->kind == TypeKind::Function ||
            application.address > UINT64_MAX - (type->sizeBytes - 1)) return fail("Global type application has invalid type or address extent");
        if (!TypeIdentifierValid(application.name) || !names.insert(application.name).second)
            return fail("Global names must be unique identifiers");
        appliedSpans.emplace_back(application.address, application.address + type->sizeBytes - 1);
    }
    std::sort(appliedSpans.begin(), appliedSpans.end());
    for (size_t i = 1; i < appliedSpans.size(); ++i)
        if (appliedSpans[i].first <= appliedSpans[i-1].second) return fail("Global type applications overlap");
    std::unordered_set<uint64_t> bindingIds;
    std::unordered_set<std::string> bindingKeys;
    std::unordered_set<std::string> bindingNames;
    for (const auto& binding : registry.bindings) {
        const auto* type = lookup(binding.typeId);
        if (!binding.id || !bindingIds.insert(binding.id).second || !type ||
            binding.kind > TypeBindingKind::Signature || !TypeCodeIdentifierValid(binding.name))
            return fail("Function bindings require unique identities, a valid type and an identifier name");
        if ((binding.kind == TypeBindingKind::Signature) != (type->kind == TypeKind::Function))
            return fail("Signature bindings require function types; value bindings require data types");
        if (binding.kind == TypeBindingKind::RegisterValue && type->kind != TypeKind::Pointer &&
            type->kind != TypeKind::Integer && type->kind != TypeKind::Enum)
            return fail("A register value needs a scalar or pointer type; use a pointer to name an object root");
        if (!bindingNames.insert(std::to_string(binding.functionVA) + ":" + binding.name).second)
            return fail("Function binding names must be distinct; unrelated lifetimes cannot share one display name");
        if (binding.location.empty() || binding.location.size() > 48)
            return fail("A function binding needs a bounded storage location");
        if (binding.definitionValid && binding.kind != TypeBindingKind::RegisterValue && binding.kind != TypeBindingKind::StackLocal)
            return fail("Only local value bindings may name a defining instruction");
        if (binding.kind == TypeBindingKind::Argument) {
            unsigned index = 0;
            for (char c : binding.location) {
                if (c < '0' || c > '9' || index > 64) return fail("Argument index must be 1 through 64");
                index = index * 10 + static_cast<unsigned>(c - '0');
            }
            if (!index || index > 64) return fail("Argument index must be 1 through 64");
        }
        if (binding.kind == TypeBindingKind::RegisterValue) {
            static const char* registers[] = {"eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
                "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"};
            bool known = false; for (const char* reg : registers) known |= binding.location == reg;
            if (!known) return fail("Register bindings require a lowercase 32/64-bit general register name");
        }
        if (binding.kind == TypeBindingKind::StackLocal) {
            const size_t colon = binding.location.find(':');
            if (colon != 3 || (binding.location.substr(0, 3) != "rbp" && binding.location.substr(0, 3) != "rsp" &&
                              binding.location.substr(0, 3) != "ebp" && binding.location.substr(0, 3) != "esp"))
                return fail("Stack storage must use rbp:-16 or rsp:32 with a decimal displacement");
            size_t start = colon + 1;
            if (start < binding.location.size() && binding.location[start] == '-') ++start;
            if (start == binding.location.size() || binding.location.size() - start > 10)
                return fail("Stack displacement is missing or exceeds the bounded signed 32-bit range");
            uint64_t magnitude = 0;
            for (; start < binding.location.size(); ++start) {
                const char c = binding.location[start];
                if (c < '0' || c > '9') return fail("Stack displacement must be decimal");
                magnitude = magnitude * 10 + static_cast<unsigned>(c - '0');
            }
            if (magnitude > 0x7fffffffull) return fail("Stack displacement exceeds signed 32-bit range");
        }
        const std::string key = std::to_string(binding.functionVA) + ":" +
            std::to_string(static_cast<unsigned>(binding.kind)) + ":" +
            CanonicalTypeBindingLocation(binding) + ":" +
            (binding.definitionValid ? std::to_string(binding.definitionVA) : "entry");
        if (!bindingKeys.insert(key).second) return fail("Two bindings claim the same function storage and lifetime");
    }
    std::unordered_map<uint64_t, TypeId> functionSignatures;
    std::unordered_map<TypeId, std::unordered_set<std::string>> parameterNames;
    for (const auto& function : registry.functions) {
        const auto* type = lookup(function.typeId);
        if (!type || type->kind != TypeKind::Function) return fail("Function application requires a function signature type");
        if (!functionSignatures.emplace(function.address, function.typeId).second) return fail("A function may have only one signature application");
        const auto [namesForType, inserted] = parameterNames.try_emplace(type->id);
        if (inserted) for (const auto& parameter : type->parameters) namesForType->second.insert(parameter.name);
    }
    for (const auto& binding : registry.bindings) {
        if (binding.kind != TypeBindingKind::Signature) continue;
        const auto [found, inserted] = functionSignatures.emplace(binding.functionVA, binding.typeId);
        if (!inserted && found->second != binding.typeId)
            return fail("A function's signature application and binding must refer to the same signature");
        const auto* type = lookup(binding.typeId);
        const auto [namesForType, newType] = parameterNames.try_emplace(type->id);
        if (newType) for (const auto& parameter : type->parameters) namesForType->second.insert(parameter.name);
    }
    std::set<std::pair<uint64_t, std::string>> variableNames, registerSeeds;
    std::map<std::pair<uint64_t, TypeVariableKind>, std::vector<std::pair<int64_t, int64_t>>> variableSpans;
    for (const auto& variable : registry.variables) {
        const auto* type = lookup(variable.typeId);
        if (!type || !type->sizeBytes || type->kind == TypeKind::Function)
            return fail("Variable annotation requires a data type");
        if (!TypeIdentifierValid(variable.name) || !variableNames.emplace(variable.functionAddress, variable.name).second)
            return fail("Variable names must be distinct identifiers within a function");
        const auto signature = functionSignatures.find(variable.functionAddress);
        if (signature != functionSignatures.end() && parameterNames.at(signature->second).count(variable.name))
            return fail("Variable name duplicates an applied signature parameter; use the signature parameter or a distinct variable name");
        if (variable.kind == TypeVariableKind::EntryRegister) {
            const auto* family = TypeEntryRegisterFamily(variable.registerName);
            if (!family || TypeEntryRegisterWidth(variable.registerName) != type->sizeBytes || variable.offset)
                return fail("Entry register annotations require an exact-width lowercase x86 register and zero offset");
            if (!registerSeeds.emplace(variable.functionAddress, family).second)
                return fail("Entry register annotations overlap within a function");
        } else if (variable.kind == TypeVariableKind::FrameRelative || variable.kind == TypeVariableKind::StackRelative) {
            if (!variable.registerName.empty() || variable.offset > INT64_MAX - static_cast<int64_t>(type->sizeBytes - 1))
                return fail("Frame and stack annotations require an empty register and a valid signed extent");
            variableSpans[{variable.functionAddress, variable.kind}].emplace_back(
                variable.offset, variable.offset + static_cast<int64_t>(type->sizeBytes - 1));
        } else return fail("Unknown variable annotation location");
    }
    for (auto& entry : variableSpans) {
        auto& spans = entry.second;
        std::sort(spans.begin(), spans.end());
        for (size_t i = 1; i < spans.size(); ++i)
            if (spans[i].first <= spans[i-1].second) return fail("Variable annotation storage overlaps within a function");
    }
    return true;
}

// Content revision for immutable analysis/cache keys. Hash the actual metadata,
// including names: changing a shared field must invalidate every consumer even
// when the stable type/member identity is unchanged. No object padding or host
// byte order participates in this deterministic FNV-1a digest.
inline uint64_t TypeRegistryDigest(const TypeRegistry& registry) {
    uint64_t hash = 14695981039346656037ull;
    auto byte = [&](uint8_t value) { hash ^= value; hash *= 1099511628211ull; };
    auto number = [&](uint64_t value) { for (unsigned i = 0; i < 8; ++i) { byte(static_cast<uint8_t>(value)); value >>= 8; } };
    auto string = [&](const std::string& value) { number(value.size()); for (unsigned char c : value) byte(c); };
    auto fields = [&](const std::vector<TypeField>& values) {
        number(values.size());
        for (const auto& field : values) { number(field.id); string(field.name); number(field.typeId); number(field.offsetBytes); }
    };
    number(registry.types.size());
    for (const auto& type : registry.types) {
        number(type.id); string(type.name); byte(static_cast<uint8_t>(type.kind)); number(type.sizeBytes);
        byte(type.signedValue ? 1 : 0); number(type.targetType); number(type.count); fields(type.fields);
        number(type.enumValues.size());
        for (const auto& value : type.enumValues) { string(value.name); number(static_cast<uint64_t>(value.value)); }
        fields(type.parameters); number(type.returnType); string(type.callingConvention);
    }
    number(registry.applications.size());
    for (const auto& application : registry.applications) { number(application.address); number(application.typeId); string(application.name); }
    number(registry.functions.size());
    for (const auto& function : registry.functions) { number(function.address); number(function.typeId); }
    number(registry.variables.size());
    for (const auto& variable : registry.variables) {
        number(variable.functionAddress); byte(static_cast<uint8_t>(variable.kind)); string(variable.registerName);
        number(static_cast<uint64_t>(variable.offset)); number(variable.typeId); string(variable.name);
    }
    number(registry.bindings.size());
    for (const auto& value : registry.bindings) {
        number(value.id); number(value.functionVA); byte(static_cast<uint8_t>(value.kind)); string(value.location);
        number(value.typeId); string(value.name); number(value.definitionVA); byte(value.definitionValid ? 1 : 0);
    }
    return registry.empty() ? 0 : hash;
}

// Array byte sizes are derived from their element definitions. Recompute the
// complete dependency chain when an analyst edits an element size. A failed
// computation leaves every definition untouched; callers still validate the
// resulting registry's field layouts and application extents before publishing.
inline bool RecomputeTypeArraySizes(TypeRegistry& registry, std::string* error = nullptr) {
    auto fail = [&](const std::string& message) { if (error) *error = message; return false; };
    if (error) error->clear();
    if (registry.types.size() > kMaxTypeDefinitions) return fail("Type definition limit exceeded");
    std::unordered_map<TypeId, size_t> indices;
    std::vector<uint64_t> sizes;
    sizes.reserve(registry.types.size());
    for (size_t i = 0; i < registry.types.size(); ++i) {
        const auto& type = registry.types[i];
        if (!type.id || !indices.emplace(type.id, i).second) return fail("Type IDs must be unique and nonzero");
        sizes.push_back(type.sizeBytes);
    }
    std::vector<uint8_t> state(registry.types.size(), 0);
    std::function<bool(size_t, unsigned)> visit = [&](size_t index, unsigned depth) {
        const auto& type = registry.types[index];
        if (type.kind != TypeKind::Array) return true;
        if (depth > 256) return fail("Array dependency depth exceeds 256");
        if (state[index] == 1) return fail("Array element dependency is cyclic");
        if (state[index] == 2) return true;
        state[index] = 1;
        const auto found = indices.find(type.targetType);
        if (found == indices.end()) return fail("Array " + type.name + " has no valid element type");
        const size_t elementIndex = found->second;
        if (!visit(elementIndex, depth+1)) return false;
        const uint64_t elementSize = sizes[elementIndex];
        if (registry.types[elementIndex].kind == TypeKind::Function || !elementSize || !type.count ||
            elementSize > kMaxTypeSizeBytes || type.count > kMaxTypeSizeBytes / elementSize)
            return fail("Array " + type.name + " count or element size exceeds the byte-size limit");
        sizes[index] = elementSize * type.count;
        state[index] = 2;
        return true;
    };
    for (size_t i = 0; i < registry.types.size(); ++i) if (!visit(i, 0)) return false;
    for (size_t i = 0; i < registry.types.size(); ++i)
        if (registry.types[i].kind == TypeKind::Array) registry.types[i].sizeBytes = sizes[i];
    return true;
}

// Exact field slices only. A union with several matching fields is ambiguous;
// the analyst must select a member rather than getting an invented field name.
inline const TypeField* ResolveTypeFieldAt(const TypeRegistry& registry, TypeId id,
                                         uint64_t offsetBytes, uint64_t widthBytes) {
    const auto* type = FindType(registry, id);
    if (!type || !widthBytes) return nullptr;
    const TypeField* found = nullptr;
    for (const auto& field : type->fields) {
        const auto* fieldType = FindType(registry, field.typeId);
        if (field.offsetBytes == offsetBytes && fieldType && fieldType->sizeBytes == widthBytes) {
            if (found) return nullptr;
            found = &field;
        }
    }
    return found;
}


} // namespace ds
