#pragma once
//
// FunctionNamePresentation.h
// Pure, header-only presentation helpers for analyst-visible function names.
//
// These helpers use only the spelling of an already resolved/user/guessed
// symbol.  They do not infer behavior from instructions.  In particular, an
// intent is returned only for a small set of unmistakably predicate-shaped
// names; generated labels, imports and compiler artifacts remain silent.
//
#include <algorithm>
#include <cstddef>
#include <string>
#include <string_view>
#include <vector>

namespace ds {

struct FunctionNamePresentation {
    // Search-friendly spelling of the callable leaf.  For example, both
    // demo::isNumber() and is_number become "is_number".
    std::string searchAlias;

    // Concise, name-derived prose for a conservative predicate spelling.
    // Empty means that the name alone did not justify an intent hint.
    std::string intent;
};

namespace function_name_presentation_detail {

inline bool asciiSpace(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

inline bool asciiLower(char c) { return c >= 'a' && c <= 'z'; }
inline bool asciiUpper(char c) { return c >= 'A' && c <= 'Z'; }
inline bool asciiDigit(char c) { return c >= '0' && c <= '9'; }
inline bool asciiAlpha(char c) { return asciiLower(c) || asciiUpper(c); }
inline bool asciiAlnum(char c) { return asciiAlpha(c) || asciiDigit(c); }
inline bool asciiHex(char c) {
    return asciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}
inline char lowerAscii(char c) { return asciiUpper(c) ? static_cast<char>(c - 'A' + 'a') : c; }
inline char upperAscii(char c) { return asciiLower(c) ? static_cast<char>(c - 'a' + 'A') : c; }

inline std::string_view trim(std::string_view s) {
    while (!s.empty() && asciiSpace(s.front())) s.remove_prefix(1);
    while (!s.empty() && asciiSpace(s.back())) s.remove_suffix(1);
    return s;
}

inline std::string lowerCopy(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) out.push_back(lowerAscii(c));
    return out;
}

inline bool startsWith(std::string_view value, std::string_view prefix) {
    return value.size() >= prefix.size() && value.substr(0, prefix.size()) == prefix;
}

inline bool endsWith(std::string_view value, std::string_view suffix) {
    return value.size() >= suffix.size() &&
           value.substr(value.size() - suffix.size()) == suffix;
}

inline bool isNumericOffset(std::string_view suffix) {
    suffix = trim(suffix);
    if (suffix.size() > 2 && suffix[0] == '0' &&
        (suffix[1] == 'x' || suffix[1] == 'X')) {
        suffix.remove_prefix(2);
        if (suffix.empty()) return false;
        for (char c : suffix) if (!asciiHex(c)) return false;
        return true;
    }
    if (suffix.size() > 1 && (suffix.back() == 'h' || suffix.back() == 'H')) {
        suffix.remove_suffix(1);
        if (suffix.empty()) return false;
        for (char c : suffix) if (!asciiHex(c)) return false;
        return true;
    }
    if (suffix.empty()) return false;
    for (char c : suffix) if (!asciiDigit(c)) return false;
    return true;
}

inline std::string_view stripAddressOffset(std::string_view name) {
    name = trim(name);
    const size_t plus = name.rfind('+');
    if (plus != std::string_view::npos && isNumericOffset(name.substr(plus + 1)))
        name = trim(name.substr(0, plus));
    return name;
}

inline bool hasCppOperatorToken(std::string_view name) {
    constexpr std::string_view token = "operator";
    for (size_t pos = name.find(token); pos != std::string_view::npos;
         pos = name.find(token, pos + 1)) {
        const bool leftBoundary = pos == 0 || !asciiAlnum(name[pos - 1]) && name[pos - 1] != '_';
        const size_t after = pos + token.size();
        const bool rightBoundary = after == name.size() ||
                                   !asciiAlnum(name[after]) && name[after] != '_';
        if (leftBoundary && rightBoundary) return true;
    }
    return false;
}

inline size_t callableParen(std::string_view name) {
    size_t angleDepth = 0;
    for (size_t i = 0; i < name.size(); ++i) {
        if (name[i] == '<') {
            ++angleDepth;
        } else if (name[i] == '>') {
            if (angleDepth == 0) return std::string_view::npos;
            --angleDepth;
        } else if (name[i] == '(' && angleDepth == 0) {
            return i;
        }
    }
    return std::string_view::npos;
}

// Select the last whitespace-delimited token while respecting C++ template
// arguments.  This removes a demangler's return type/calling convention but
// preserves names such as Parser<unsigned int>::isNumber.
inline std::string_view callableToken(std::string_view name) {
    size_t angleDepth = 0;
    for (size_t i = name.size(); i > 0; --i) {
        const char c = name[i - 1];
        if (c == '>') {
            ++angleDepth;
        } else if (c == '<') {
            if (angleDepth == 0) return {};
            --angleDepth;
        } else if (asciiSpace(c) && angleDepth == 0) {
            return trim(name.substr(i));
        }
    }
    return angleDepth == 0 ? trim(name) : std::string_view{};
}

inline std::string_view stripTrailingTemplateArguments(std::string_view leaf) {
    leaf = trim(leaf);
    if (leaf.empty() || leaf.back() != '>') return leaf;
    size_t depth = 0;
    for (size_t i = leaf.size(); i > 0; --i) {
        const char c = leaf[i - 1];
        if (c == '>') {
            ++depth;
        } else if (c == '<') {
            if (depth == 0) return {};
            if (--depth == 0) return trim(leaf.substr(0, i - 1));
        }
    }
    return {};
}

inline bool isGeneratedOrImportLeaf(std::string_view leafLower) {
    static constexpr std::string_view prefixes[] = {
        "sub_", "loc_", "off_", "unk_", "byte_", "word_", "dword_",
        "qword_", "xmmword_", "ymmword_", "zmmword_", "stru_", "asc_",
        "algn_", "nullsub", "fun_", "func_", "lab_", "lbl_", "fn_",
        "j_", "thunk_", "stub_", "imp_", "__imp", "_imp", "ordinal",
        "operator_"
    };
    for (const std::string_view prefix : prefixes)
        if (startsWith(leafLower, prefix)) return true;
    return false;
}

inline bool isReservedNoiseLeaf(std::string_view leafLower) {
    static constexpr std::string_view words[] = {
        "auto", "bool", "char", "class", "const", "decltype", "double",
        "float", "int", "long", "noexcept", "private", "protected", "public",
        "short", "signed", "static", "struct", "unsigned", "virtual", "void",
        "volatile"
    };
    for (const std::string_view word : words)
        if (leafLower == word) return true;
    return false;
}

inline std::string cleanCallableLeaf(std::string_view rawName) {
    constexpr size_t kMaxNameLength = 512;
    rawName = trim(rawName);
    if (rawName.empty() || rawName.size() > kMaxNameLength) return {};

    const std::string rawLower = lowerCopy(rawName);
    if (hasCppOperatorToken(rawName) || rawName.find('`') != std::string_view::npos ||
        rawName.find('{') != std::string_view::npos || rawName.find('}') != std::string_view::npos ||
        startsWith(rawName, "??") || rawLower.find("anonymous namespace") != std::string::npos ||
        rawLower.find("dynamic initializer for") != std::string::npos ||
        rawLower.find("static initialization for") != std::string::npos ||
        rawLower.find("guard variable for") != std::string::npos)
        return {};

    std::string_view name = stripAddressOffset(rawName);
    if (name.empty() || name.find('+') != std::string_view::npos) return {};

    // A module-qualified local symbol (for example tester.exe!demo::isNumber)
    // is useful.  A DLL/.so/.dylib-qualified name is an imported-library
    // spelling and is deliberately not turned into an analyst intent.
    const size_t bang = name.rfind('!');
    if (bang != std::string_view::npos) {
        if (name.find('!') != bang) return {};
        const std::string module = lowerCopy(trim(name.substr(0, bang)));
        if (module.empty() || endsWith(module, ".dll") || endsWith(module, ".dylib") ||
            module.find(".so") != std::string::npos)
            return {};
        name = trim(name.substr(bang + 1));
    }
    if (name.empty()) return {};

    if (const size_t paren = callableParen(name); paren != std::string_view::npos)
        name = trim(name.substr(0, paren));
    name = callableToken(name);
    if (name.empty()) return {};

    const std::string qualifiedLower = lowerCopy(name);
    if (startsWith(qualifiedLower, "std::") || startsWith(qualifiedLower, "__gnu_cxx::") ||
        startsWith(qualifiedLower, "__cxxabiv1::"))
        return {};

    const size_t scope = name.rfind("::");
    std::string_view leaf = scope == std::string_view::npos ? name : name.substr(scope + 2);
    leaf = stripTrailingTemplateArguments(leaf);
    if (leaf.empty() || leaf.size() > 128 || leaf.front() == '_' || !asciiAlpha(leaf.front()))
        return {};
    for (char c : leaf)
        if (!asciiAlnum(c) && c != '_') return {};

    const std::string leafLower = lowerCopy(leaf);
    if (isGeneratedOrImportLeaf(leafLower) || isReservedNoiseLeaf(leafLower)) return {};
    return std::string(leaf);
}

inline std::string snakeCase(std::string_view leaf) {
    std::string out;
    out.reserve(leaf.size() + 4);
    for (size_t i = 0; i < leaf.size(); ++i) {
        const char c = leaf[i];
        if (c == '_') {
            if (!out.empty() && out.back() != '_') out.push_back('_');
            continue;
        }
        if (asciiUpper(c)) {
            const bool previousLowerOrDigit = i > 0 &&
                (asciiLower(leaf[i - 1]) || asciiDigit(leaf[i - 1]));
            const bool acronymBoundary = i > 0 && asciiUpper(leaf[i - 1]) &&
                i + 1 < leaf.size() && asciiLower(leaf[i + 1]);
            if (!out.empty() && out.back() != '_' && (previousLowerOrDigit || acronymBoundary))
                out.push_back('_');
            out.push_back(lowerAscii(c));
        } else {
            out.push_back(lowerAscii(c));
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    return out;
}

inline bool wordIn(std::string_view word, const std::string_view* begin,
                   const std::string_view* end) {
    for (const std::string_view* it = begin; it != end; ++it)
        if (word == *it) return true;
    return false;
}

inline std::string words(std::string_view snake) {
    std::string out;
    out.reserve(snake.size());
    for (char c : snake) out.push_back(c == '_' ? ' ' : c);
    return out;
}

inline std::string_view lastWord(std::string_view snake) {
    const size_t underscore = snake.rfind('_');
    return underscore == std::string_view::npos ? snake : snake.substr(underscore + 1);
}

inline bool takesIndefiniteArticle(std::string_view phrase) {
    static constexpr std::string_view nouns[] = {
        "buffer", "character", "class", "digit", "directory", "double", "file",
        "float", "function", "handle", "identifier", "integer", "letter", "list",
        "map", "method", "number", "object", "path", "pointer", "process", "set",
        "socket", "string", "thread", "token", "uri", "url", "user", "value"
    };
    const std::string_view tail = lastWord(phrase);
    return wordIn(tail, nouns, nouns + sizeof(nouns) / sizeof(nouns[0]));
}

inline std::string indefiniteArticle(std::string_view phrase) {
    // "user" and "url" conventionally begin with a consonant sound.
    if (startsWith(phrase, "user") || startsWith(phrase, "url") || startsWith(phrase, "uri"))
        return "a";
    if (!phrase.empty() && (phrase.front() == 'a' || phrase.front() == 'e' ||
                            phrase.front() == 'i' || phrase.front() == 'o' ||
                            phrase.front() == 'u'))
        return "an";
    return "a";
}

inline std::string objectPhrase(std::string_view snake) {
    if (snake.empty()) return {};
    if (startsWith(snake, "a_") || startsWith(snake, "an_") || startsWith(snake, "the_"))
        return words(snake);
    if (takesIndefiniteArticle(snake))
        return indefiniteArticle(snake) + " " + words(snake);
    return words(snake);
}

inline std::string copularPhrase(std::string_view snake) {
    if (startsWith(snake, "not_") && snake.size() > 4) {
        const std::string rest = objectPhrase(snake.substr(4));
        return rest.empty() ? std::string() : "not " + rest;
    }
    return objectPhrase(snake);
}

inline std::string predicateIntent(std::string_view alias) {
    const size_t firstBreak = alias.find('_');
    if (firstBreak == std::string_view::npos || firstBreak + 1 >= alias.size()) return {};
    const std::string_view prefix = alias.substr(0, firstBreak);
    const std::string_view rest = alias.substr(firstBreak + 1);

    if (prefix == "is") {
        const std::string phrase = copularPhrase(rest);
        return phrase.empty() ? std::string() : "checks whether input is " + phrase;
    }
    if (prefix == "has") {
        const std::string phrase = objectPhrase(rest);
        return phrase.empty() ? std::string() : "checks whether input has " + phrase;
    }
    if (prefix == "can" || prefix == "should" || prefix == "contains" ||
        prefix == "supports" || prefix == "equals" || prefix == "matches")
        return "checks whether input " + std::string(prefix) + " " + words(rest);

    if ((prefix == "starts" || prefix == "ends") && startsWith(rest, "with_") &&
        rest.size() > 5) {
        const std::string phrase = objectPhrase(rest.substr(5));
        return phrase.empty() ? std::string() :
               "checks whether input " + std::string(prefix) + " with " + phrase;
    }
    return {};
}

inline bool simpleSnakeIdentifier(std::string_view name) {
    constexpr size_t kMaxLookupLength = 128;
    constexpr size_t kMaxWords = 16;
    if (name.empty() || name.size() > kMaxLookupLength || !asciiLower(name.front()) ||
        name.back() == '_')
        return false;
    size_t wordsSeen = 1;
    bool previousUnderscore = false;
    for (char c : name) {
        if (c == '_') {
            if (previousUnderscore || ++wordsSeen > kMaxWords) return false;
            previousUnderscore = true;
        } else {
            if (!asciiLower(c) && !asciiDigit(c)) return false;
            previousUnderscore = false;
        }
    }
    const std::string lower(name);
    return !isGeneratedOrImportLeaf(lower) && !isReservedNoiseLeaf(lower);
}

} // namespace function_name_presentation_detail

inline FunctionNamePresentation PresentFunctionName(std::string_view resolvedName) {
    using namespace function_name_presentation_detail;
    FunctionNamePresentation result;
    const std::string leaf = cleanCallableLeaf(resolvedName);
    if (leaf.empty()) return result;
    result.searchAlias = snakeCase(leaf);
    // FunctionNamer appends _<n> when a guessed name collides. That suffix is
    // presentation identity, not predicate meaning: "is_number_1" must never
    // become the misleading prose "checks whether input is a number 1".
    const size_t suffix = result.searchAlias.rfind('_');
    const bool allocatorSuffix = suffix != std::string::npos &&
        suffix + 1 < result.searchAlias.size() &&
        std::all_of(result.searchAlias.begin() + static_cast<std::ptrdiff_t>(suffix + 1),
                    result.searchAlias.end(), [](char c) { return asciiDigit(c); });
    if (!allocatorSuffix) result.intent = predicateIntent(result.searchAlias);
    return result;
}

inline std::string FunctionNameSearchAlias(std::string_view resolvedName) {
    return PresentFunctionName(resolvedName).searchAlias;
}

inline std::string FunctionNameIntent(std::string_view resolvedName) {
    return PresentFunctionName(resolvedName).intent;
}

// Convert a short, simple lowercase snake_case query to one exact C++ symbol
// spelling.  This intentionally does not accept decorated or already-qualified
// names: callers can use the original query for those.
inline std::string CamelFunctionNameAlias(std::string_view simpleSnake,
                                          bool upperInitial = false) {
    using namespace function_name_presentation_detail;
    if (!simpleSnakeIdentifier(simpleSnake)) return {};
    std::string out;
    out.reserve(simpleSnake.size());
    bool capitalize = upperInitial;
    for (char c : simpleSnake) {
        if (c == '_') {
            capitalize = true;
        } else {
            out.push_back(capitalize ? upperAscii(c) : c);
            capitalize = false;
        }
    }
    return out;
}

// Bounded reverse-lookup candidates for an exact symbol service.  The original
// spelling is tried first, followed by unique lowerCamel and UpperCamel forms.
inline std::vector<std::string> FunctionNameLookupAliases(std::string_view simpleSnake) {
    using namespace function_name_presentation_detail;
    std::vector<std::string> aliases;
    if (!simpleSnakeIdentifier(simpleSnake)) return aliases;
    aliases.reserve(3);
    aliases.emplace_back(simpleSnake);
    const std::string lowerCamel = CamelFunctionNameAlias(simpleSnake, false);
    const std::string upperCamel = CamelFunctionNameAlias(simpleSnake, true);
    if (lowerCamel != aliases.front()) aliases.push_back(lowerCamel);
    bool upperSeen = false;
    for (const std::string& alias : aliases)
        if (alias == upperCamel) { upperSeen = true; break; }
    if (!upperSeen) aliases.push_back(upperCamel);
    return aliases;
}

} // namespace ds
