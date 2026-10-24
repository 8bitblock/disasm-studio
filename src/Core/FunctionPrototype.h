#pragma once
//
// FunctionPrototype.h
// A small, dependency-free structural model for the C-like function
// prototypes stored in project metadata and supplied by symbol providers.
//
// The parser deliberately handles declarations, not arbitrary C/C++ source.
// Unsupported declarators fail closed so callers can retain the original text
// instead of silently producing a different or malformed prototype.

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ds {

struct FunctionPrototype {
    std::string returnType;
    std::string callingConvention;
    std::string declaratorName;
    std::vector<std::string> parameters;

    // In C, `(void)` is an explicit empty parameter list while `()` means that
    // the parameter types are unspecified. Keep that distinction even though
    // both forms have zero parameter records.
    bool explicitVoidParameters = false;

    // Retain suffixes such as `const`, `noexcept`, or an ABI attribute. They do
    // not affect the four primary fields, but dropping them during a round trip
    // would make the structural representation lossy.
    std::string trailingQualifiers;
};

struct FunctionParameterBinding {
    std::string name;
    std::string type;
    uint16_t widthBits = 0;
    bool pointer = false;
    bool integerClass = false;
};

namespace function_prototype_detail {

inline bool IdentStart(unsigned char c) {
    return std::isalpha(c) != 0 || c == '_';
}

inline bool IdentChar(unsigned char c) {
    return std::isalnum(c) != 0 || c == '_';
}

inline std::string_view TrimView(std::string_view value) {
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.front())))
        value.remove_prefix(1);
    while (!value.empty() && std::isspace(static_cast<unsigned char>(value.back())))
        value.remove_suffix(1);
    return value;
}

inline std::string TrimCopy(std::string_view value) {
    value = TrimView(value);
    return std::string(value.data(), value.size());
}

inline std::string Lower(std::string_view value) {
    std::string out;
    out.reserve(value.size());
    for (unsigned char c : value) out.push_back(static_cast<char>(std::tolower(c)));
    return out;
}

inline bool ConventionWord(std::string_view word) {
    const std::string normalized = Lower(word);
    static constexpr std::string_view words[] = {
        "__cdecl", "cdecl", "__stdcall", "stdcall", "__fastcall", "fastcall",
        "__thiscall", "thiscall", "__vectorcall", "vectorcall", "__regcall",
        "regcall", "__pascal", "pascal", "__clrcall", "__sysv_abi",
        "sysv", "sysv64", "win64", "msx64",
        "microsoftx64", "winapi", "winapiv", "callback", "ntapi", "apientry",
        "stdmethodcalltype"
    };
    for (std::string_view candidate : words)
        if (normalized == Lower(candidate)) return true;
    return false;
}

inline bool ParenthesizedIntroducer(std::string_view word) {
    const std::string normalized = Lower(word);
    return normalized == "__declspec" || normalized == "__attribute__" ||
           normalized == "__attribute" ||
           normalized == "alignas" || normalized == "decltype" ||
           normalized == "noexcept" || normalized == "sizeof" ||
           normalized == "requires" || normalized == "throw";
}

inline bool TypeWord(std::string_view word) {
    const std::string normalized = Lower(word);
    static constexpr std::string_view words[] = {
        "void", "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t",
        "short", "int", "long", "float", "double", "signed", "unsigned",
        "__int8", "__int16", "__int32", "__int64", "_bool", "auto"
    };
    for (std::string_view candidate : words)
        if (normalized == candidate) return true;
    return false;
}

inline bool QualifierWord(std::string_view word) {
    const std::string normalized = Lower(word);
    static constexpr std::string_view words[] = {
        "const", "volatile", "restrict", "__restrict", "__restrict__", "static",
        "extern", "inline", "constexpr", "consteval", "constinit", "register",
        "mutable", "typedef", "friend", "virtual", "explicit", "typename"
    };
    for (std::string_view candidate : words)
        if (normalized == candidate) return true;
    return false;
}

inline bool TagWord(std::string_view word) {
    const std::string normalized = Lower(word);
    return normalized == "struct" || normalized == "class" ||
           normalized == "union" || normalized == "enum";
}

inline std::string CollapseWhitespace(std::string_view value) {
    value = TrimView(value);
    std::string out;
    out.reserve(value.size());
    bool space = false;
    char quote = 0;
    for (size_t i = 0; i < value.size(); ++i) {
        const char c = value[i];
        if (quote) {
            out.push_back(c);
            if (c == '\\' && i + 1 < value.size()) out.push_back(value[++i]);
            else if (c == quote) quote = 0;
            continue;
        }
        if (c == '\'' || c == '"') {
            if (space && !out.empty()) out.push_back(' ');
            space = false;
            quote = c;
            out.push_back(c);
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            space = true;
        } else {
            if (space && !out.empty()) out.push_back(' ');
            space = false;
            out.push_back(c);
        }
    }
    return out;
}

struct ParenGroup { size_t open = 0, close = 0; };

inline bool TopLevelParenGroups(std::string_view text, std::vector<ParenGroup>& groups) {
    std::vector<size_t> stack;
    char quote = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (quote) {
            if (c == '\\' && i + 1 < text.size()) ++i;
            else if (c == quote) quote = 0;
            continue;
        }
        if (c == '\'' || c == '"') { quote = c; continue; }
        if (c == '(') stack.push_back(i);
        else if (c == ')') {
            if (stack.empty()) return false;
            const size_t open = stack.back();
            stack.pop_back();
            if (stack.empty()) groups.push_back({open, i});
        }
    }
    return !quote && stack.empty();
}

inline std::string_view WordBefore(std::string_view text, size_t position) {
    while (position && std::isspace(static_cast<unsigned char>(text[position - 1]))) --position;
    const size_t end = position;
    while (position && IdentChar(static_cast<unsigned char>(text[position - 1]))) --position;
    return text.substr(position, end - position);
}

inline bool RemoveCallingConventions(std::string_view prefix,
                                     std::string& withoutConvention,
                                     std::string& convention) {
    withoutConvention.assign(prefix.data(), prefix.size());
    for (size_t i = 0; i < prefix.size();) {
        if (!IdentStart(static_cast<unsigned char>(prefix[i]))) { ++i; continue; }
        size_t end = i + 1;
        while (end < prefix.size() && IdentChar(static_cast<unsigned char>(prefix[end]))) ++end;
        const std::string_view word = prefix.substr(i, end - i);
        if (ConventionWord(word)) {
            if (!convention.empty() && Lower(convention) != Lower(word)) return false;
            convention.assign(word.data(), word.size());
            std::fill(withoutConvention.begin() + static_cast<std::ptrdiff_t>(i),
                      withoutConvention.begin() + static_cast<std::ptrdiff_t>(end), ' ');
        }
        i = end;
    }
    withoutConvention = CollapseWhitespace(withoutConvention);
    return true;
}

inline std::vector<std::string_view> IdentifierWords(std::string_view text) {
    std::vector<std::string_view> words;
    for (size_t i = 0; i < text.size();) {
        if (!IdentStart(static_cast<unsigned char>(text[i]))) { ++i; continue; }
        size_t end = i + 1;
        while (end < text.size() && IdentChar(static_cast<unsigned char>(text[end]))) ++end;
        words.push_back(text.substr(i, end - i));
        i = end;
    }
    return words;
}

inline bool HasTypeBeforeName(std::string_view prefix) {
    const std::vector<std::string_view> words = IdentifierWords(prefix);
    bool waitingForTag = false;
    for (std::string_view word : words) {
        if (ParenthesizedIntroducer(word)) continue;
        if (TagWord(word)) { waitingForTag = true; continue; }
        if (QualifierWord(word)) continue;
        if (waitingForTag) return true; // the tag name completes `struct Foo`
        if (TypeWord(word)) return true;
        if (word.size() > 2 && word.substr(word.size() - 2) == "_t") return true;
        // A user type such as Widget/HRESULT is a complete type spelling here.
        return true;
    }
    return false;
}

inline bool ExtractNameAndReturnType(std::string_view prefix,
                                     std::string& returnType,
                                     std::string& name) {
    prefix = TrimView(prefix);
    if (prefix.empty()) return false;

    size_t end = prefix.size();
    while (end && std::isspace(static_cast<unsigned char>(prefix[end - 1]))) --end;
    size_t nameEnd = end;
    while (nameEnd && IdentChar(static_cast<unsigned char>(prefix[nameEnd - 1]))) --nameEnd;
    if (nameEnd == end) {
        // A trailing pointer/reference belongs to an unnamed return type. A
        // trailing ')' is an indirect/function-pointer declarator that this
        // ordinary-function model intentionally refuses to rewrite.
        if (prefix[end - 1] == ')') return false;
        returnType = CollapseWhitespace(prefix);
        return !returnType.empty();
    }

    size_t qualifiedBegin = nameEnd;
    while (qualifiedBegin >= 2 && prefix.substr(qualifiedBegin - 2, 2) == "::") {
        size_t componentEnd = qualifiedBegin - 2;
        size_t componentBegin = componentEnd;
        while (componentBegin && IdentChar(static_cast<unsigned char>(prefix[componentBegin - 1])))
            --componentBegin;
        if (componentBegin == componentEnd) break;
        qualifiedBegin = componentBegin;
    }
    const std::string_view candidate = prefix.substr(qualifiedBegin, end - qualifiedBegin);
    const std::string_view unqualified = prefix.substr(nameEnd, end - nameEnd);
    const std::string_view before = TrimView(prefix.substr(0, qualifiedBegin));

    // One token (or qualifiers plus one user type) is a nameless return type.
    // Known type words remain part of a multiword return type (`unsigned long`).
    if (before.empty() || TypeWord(unqualified) || !HasTypeBeforeName(before)) {
        returnType = CollapseWhitespace(prefix);
        return !returnType.empty();
    }

    returnType = CollapseWhitespace(before);
    name.assign(candidate.data(), candidate.size());
    return !returnType.empty();
}

inline bool SplitParameters(std::string_view text,
                            std::vector<std::string>& parameters,
                            bool& explicitVoid) {
    text = TrimView(text);
    if (text.empty()) return true;

    std::vector<std::string> parts;
    size_t begin = 0;
    unsigned paren = 0, square = 0, brace = 0, angle = 0;
    char quote = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        const char c = text[i];
        if (quote) {
            if (c == '\\' && i + 1 < text.size()) ++i;
            else if (c == quote) quote = 0;
            continue;
        }
        if (c == '\'' || c == '"') { quote = c; continue; }
        switch (c) {
        case '(': ++paren; break;
        case ')': if (!paren) return false; --paren; break;
        case '[': ++square; break;
        case ']': if (!square) return false; --square; break;
        case '{': ++brace; break;
        case '}': if (!brace) return false; --brace; break;
        case '<': ++angle; break;
        case '>': if (angle) --angle; break;
        case ',':
            if (!paren && !square && !brace && !angle) {
                const std::string part = TrimCopy(text.substr(begin, i - begin));
                if (part.empty()) return false;
                parts.push_back(part);
                begin = i + 1;
            }
            break;
        default: break;
        }
    }
    if (quote || paren || square || brace || angle) return false;
    const std::string last = TrimCopy(text.substr(begin));
    if (last.empty()) return false;
    parts.push_back(last);
    if (parts.size() > 256) return false;

    if (parts.size() == 1 && CollapseWhitespace(parts.front()) == "void") {
        explicitVoid = true;
        return true;
    }
    parameters = std::move(parts);
    return true;
}

} // namespace function_prototype_detail

// Parse a single ordinary C-like function declaration. Both persisted full
// declarations (`void analyst_root(void)`) and legacy name-free signatures
// (`__int64 (a1, a2)`) are accepted. `out` is cleared on every failure.
inline bool ParseFunctionPrototype(std::string_view text, FunctionPrototype& out) {
    using namespace function_prototype_detail;
    out = {};
    text = TrimView(text);
    if (text.empty() || text.size() > 4096) return false;
    if (text.back() == ';') text = TrimView(text.substr(0, text.size() - 1));
    if (text.empty()) return false;

    std::vector<ParenGroup> groups;
    if (!TopLevelParenGroups(text, groups) || groups.empty()) return false;

    // Trailing noexcept/attribute groups are not the parameter list. Work back
    // to the last top-level group that is not introduced by such a keyword.
    const ParenGroup* parameters = nullptr;
    for (auto it = groups.rbegin(); it != groups.rend(); ++it) {
        if (!ParenthesizedIntroducer(WordBefore(text, it->open))) {
            parameters = &*it;
            break;
        }
    }
    if (!parameters || parameters->open == 0) return false;

    std::string prefixWithoutConvention;
    if (!RemoveCallingConventions(text.substr(0, parameters->open),
                                  prefixWithoutConvention, out.callingConvention)) {
        out = {};
        return false;
    }
    if (!ExtractNameAndReturnType(prefixWithoutConvention,
                                  out.returnType, out.declaratorName) ||
        !SplitParameters(text.substr(parameters->open + 1,
                                     parameters->close - parameters->open - 1),
                         out.parameters, out.explicitVoidParameters)) {
        out = {};
        return false;
    }
    out.trailingQualifiers = CollapseWhitespace(text.substr(parameters->close + 1));
    return true;
}

// Render a parsed prototype with an explicit declarator name. Pass an empty
// name for the name-free form consumed by the decompiler. The model's parsed
// name is intentionally not used implicitly, preventing accidental duplication
// when an analyst rename is authoritative at the call site.
inline std::string FormatFunctionPrototype(const FunctionPrototype& prototype,
                                           std::string_view declaratorName) {
    using namespace function_prototype_detail;
    if (prototype.returnType.empty()) return {};
    std::string out = CollapseWhitespace(prototype.returnType);
    if (!prototype.callingConvention.empty()) {
        out.push_back(' ');
        out += CollapseWhitespace(prototype.callingConvention);
    }
    out.push_back(' ');
    if (!declaratorName.empty()) out.append(declaratorName.data(), declaratorName.size());
    out.push_back('(');
    if (prototype.explicitVoidParameters) out += "void";
    else {
        for (size_t i = 0; i < prototype.parameters.size(); ++i) {
            if (i) out += ", ";
            out += TrimCopy(prototype.parameters[i]);
        }
    }
    out.push_back(')');
    if (!prototype.trailingQualifiers.empty()) {
        out.push_back(' ');
        out += CollapseWhitespace(prototype.trailingQualifiers);
    }
    return out;
}

inline std::string FormatFunctionPrototype(const FunctionPrototype& prototype) {
    return FormatFunctionPrototype(prototype, prototype.declaratorName);
}

// Bind only simple, named integer/pointer parameters. Aggregate, floating-point,
// array and complex declarators need an ABI classifier and remain unbound.
inline FunctionParameterBinding DescribeFunctionParameter(std::string_view declaration,
                                                           uint16_t pointerBits) {
    using namespace function_prototype_detail;
    FunctionParameterBinding result;
    declaration = TrimView(declaration);
    if (declaration.empty() || declaration == "..." ||
        declaration.find_first_of("()[]=,&") != std::string_view::npos) return result;
    size_t end = declaration.size(), begin = end;
    while (begin && IdentChar(static_cast<unsigned char>(declaration[begin - 1]))) --begin;
    if (begin == end || !IdentStart(static_cast<unsigned char>(declaration[begin]))) return result;
    const auto name = declaration.substr(begin, end - begin);
    static constexpr std::string_view reserved[] = { "void", "bool", "char", "short", "int", "long",
        "signed", "unsigned", "float", "double", "const", "volatile", "struct", "class" };
    if (std::find(std::begin(reserved), std::end(reserved), name) != std::end(reserved)) return result;
    result.name = std::string(name);
    result.type = TrimCopy(declaration.substr(0, begin));
    if (result.type.empty()) {
        // Historical inferred signatures contain bare a1/a2 identifiers.
        if (name.size() > 1 && name.front() == 'a' &&
            std::all_of(name.begin() + 1, name.end(), [](unsigned char c) { return std::isdigit(c); })) {
            result.integerClass = true; result.widthBits = pointerBits;
        }
        return result;
    }
    result.pointer = result.type.find('*') != std::string::npos;
    if (result.pointer) { result.widthBits = pointerBits; result.integerClass = true; return result; }
    std::string type = result.type;
    for (const char* qualifier : { "const ", "volatile " }) {
        size_t at = 0;
        while ((at = type.find(qualifier)) != std::string::npos) type.erase(at, std::char_traits<char>::length(qualifier));
    }
    type = CollapseWhitespace(type);
    if (type == "bool" || type == "char" || type == "signed char" || type == "unsigned char" ||
        type == "int8_t" || type == "uint8_t") result.widthBits = 8;
    else if (type == "short" || type == "short int" || type == "unsigned short" ||
             type == "int16_t" || type == "uint16_t") result.widthBits = 16;
    else if (type == "int" || type == "unsigned" || type == "unsigned int" ||
             type == "signed" || type == "signed int" || type == "int32_t" || type == "uint32_t") result.widthBits = 32;
    else if (type == "long long" || type == "unsigned long long" || type == "__int64" ||
             type == "unsigned __int64" || type == "int64_t" || type == "uint64_t") result.widthBits = 64;
    else if (type == "size_t" || type == "uintptr_t" || type == "intptr_t") result.widthBits = pointerBits;
    result.integerClass = result.widthBits != 0;
    return result;
}

} // namespace ds
