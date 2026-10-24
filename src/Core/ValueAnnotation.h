#pragma once

// Durable analyst aliases describe one proved value lifetime, not a transient
// IR id or every future use of a physical register. The owning project supplies
// image identity; the resolver must additionally match this complete anchor.
#include "../Disasm/IDisassembler.h"

#include <algorithm>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace ds {

inline constexpr size_t kMaxValueAnnotations = 4096;
inline constexpr size_t kMaxValueAnnotationNameBytes = 64;

enum class ValueAnchorKind : uint8_t { Definition, EntryParameter };

struct ValueAnnotationAnchor {
    uint64_t functionVA = 0;
    uint64_t definitionVA = 0;
    bool definitionValid = false;
    Arch architecture = Arch::X64;
    ValueAnchorKind kind = ValueAnchorKind::Definition;
    std::string storage; // canonical architectural storage, e.g. rax
    uint16_t widthBits = 0;
    uint16_t offsetBits = 0;
    uint16_t parameterOrdinal = 0; // one-based only for EntryParameter
    // Stable fingerprint of exact decoded bytes/context supplied by the Core
    // resolver. Changed or ambiguous evidence leaves the saved alias inactive.
    uint64_t fingerprint = 0;

    bool operator==(const ValueAnnotationAnchor&) const = default;
};

inline bool ValueAnnotationAnchorLess(const ValueAnnotationAnchor& a,
                                      const ValueAnnotationAnchor& b) {
    return std::tie(a.functionVA, a.definitionVA, a.definitionValid,
                    a.architecture, a.kind, a.storage, a.widthBits, a.offsetBits,
                    a.parameterOrdinal, a.fingerprint) <
           std::tie(b.functionVA, b.definitionVA, b.definitionValid,
                    b.architecture, b.kind, b.storage, b.widthBits, b.offsetBits,
                    b.parameterOrdinal, b.fingerprint);
}

struct ValueAnnotation {
    ValueAnnotationAnchor anchor;
    std::string name;
    bool operator==(const ValueAnnotation&) const = default;
};

inline bool ValueAnnotationNameValid(std::string_view name) {
    if (name.empty() || name.size() > kMaxValueAnnotationNameBytes) return false;
    const auto letter = [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
    };
    if (!letter(static_cast<unsigned char>(name.front()))) return false;
    for (unsigned char c : name)
        if (!letter(c) && !(c >= '0' && c <= '9')) return false;
    // Shared C/C++/Python display identifiers must remain values in either
    // language. Reserve implementation identifiers and language literals too.
    if (name.starts_with("__") ||
        (name.size() > 1 && name[0] == '_' && name[1] >= 'A' && name[1] <= 'Z'))
        return false;
    constexpr std::string_view reserved[] = {
        "alignas", "alignof", "and", "and_eq", "as", "asm", "assert", "async", "await",
        "auto", "bitand", "bitor", "bool", "break", "case", "catch", "char", "char8_t",
        "char16_t", "char32_t", "class", "compl", "concept", "const", "consteval",
        "constexpr", "constinit", "const_cast", "continue", "co_await", "co_return",
        "co_yield", "decltype", "def", "default", "del", "delete", "do", "double",
        "dynamic_cast", "elif", "else", "enum", "except", "explicit", "export",
        "extern", "False", "false", "final", "finally", "float", "for", "friend",
        "from", "global", "goto", "if", "import", "in", "inline", "int", "is",
        "lambda", "long", "match", "mutable", "namespace", "new", "noexcept",
        "None", "nonlocal", "not", "not_eq", "nullptr", "operator", "or", "or_eq",
        "override", "pass", "private", "protected", "public", "raise", "register",
        "reinterpret_cast", "requires", "return", "short", "signed", "sizeof",
        "static", "static_assert", "static_cast", "struct", "switch", "template",
        "this", "thread_local", "throw", "True", "true", "try", "typedef",
        "typeid", "typename", "union", "unsigned", "using", "virtual", "void",
        "volatile", "wchar_t", "while", "with", "xor", "xor_eq", "yield"
    };
    return std::find(std::begin(reserved), std::end(reserved), name) == std::end(reserved);
}

inline bool ValueAnnotationAnchorValid(const ValueAnnotationAnchor& anchor) {
    if ((anchor.architecture != Arch::X86 && anchor.architecture != Arch::X64) ||
        !anchor.fingerprint || anchor.storage.empty() || anchor.storage.size() > 32 ||
        !anchor.widthBits || anchor.widthBits > 512 ||
        anchor.offsetBits > 512 - anchor.widthBits) return false;
    for (unsigned char c : anchor.storage)
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return false;
    if (anchor.kind == ValueAnchorKind::Definition)
        return anchor.definitionValid && anchor.parameterOrdinal == 0;
    if (anchor.kind == ValueAnchorKind::EntryParameter)
        return !anchor.definitionValid && anchor.definitionVA == 0 &&
               anchor.parameterOrdinal >= 1 && anchor.parameterOrdinal <= 64;
    return false;
}

inline bool ValidateValueAnnotations(const std::vector<ValueAnnotation>& values) {
    if (values.size() > kMaxValueAnnotations) return false;
    std::vector<const ValueAnnotationAnchor*> anchors;
    anchors.reserve(values.size());
    for (const ValueAnnotation& value : values) {
        if (!ValueAnnotationAnchorValid(value.anchor) || !ValueAnnotationNameValid(value.name))
            return false;
        anchors.push_back(&value.anchor);
    }
    std::sort(anchors.begin(), anchors.end(), [](const auto* a, const auto* b) {
        return ValueAnnotationAnchorLess(*a, *b);
    });
    for (size_t i = 1; i < anchors.size(); ++i)
        if (*anchors[i - 1] == *anchors[i]) return false;
    return true;
}

} // namespace ds
