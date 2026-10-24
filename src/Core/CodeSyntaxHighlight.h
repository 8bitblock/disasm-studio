#pragma once

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <functional>
#include <limits>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace ds {

enum class CodeLanguage { Python, JavaScript, PseudoC };
enum class CodeTokenKind { Keyword, String, Number, Comment, Function, Operator };
struct CodeTokenSpan {
    uint32_t start = 0, length = 0;
    CodeTokenKind kind = CodeTokenKind::Keyword;
};
struct CodeSyntaxOptions {
    size_t maxBytes = 96 * 1024 * 1024; // Also covers the beautifier's expanded view.
    size_t maxSpans = 4000000;
    size_t maxNesting = 256;
    std::function<bool()> cancelled;
};
struct CodeSyntaxResult {
    // Sorted, nonoverlapping UTF-8 byte ranges in the unchanged input. Gaps use
    // ordinary text ink. A stopped scan keeps its valid prefix; draw the rest
    // normally. These are lexical presentation hints, not syntax validation.
    std::vector<CodeTokenSpan> spans;
    bool complete = true;
    bool cancelled = false;
};

namespace code_syntax_detail {
inline bool identifierStart(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 128;
}
inline bool identifierPart(unsigned char c) { return identifierStart(c) || (c >= '0' && c <= '9'); }
inline bool digit(unsigned char c) { return c >= '0' && c <= '9'; }
inline bool keyword(std::string_view word, CodeLanguage language) {
    static const std::unordered_set<std::string_view> python = {
        "False", "None", "True", "and", "as", "assert", "async", "await", "break", "case", "class", "continue",
        "def", "del", "elif", "else", "except", "finally", "for", "from", "global", "if", "import", "in", "is",
        "lambda", "match", "nonlocal", "not", "or", "pass", "raise", "return", "try", "while", "with", "yield"
    };
    static const std::unordered_set<std::string_view> javascript = {
        "as", "async", "await", "break", "case", "catch", "class", "const", "continue", "debugger", "default",
        "delete", "do", "else", "export", "extends", "false", "finally", "for", "from", "function", "get", "if",
        "import", "in", "instanceof", "let", "new", "null", "of", "return", "set", "static", "super", "switch",
        "this", "throw", "true", "try", "typeof", "undefined", "var", "void", "while", "with", "yield"
    };
    static const std::unordered_set<std::string_view> cpp = {
        "alignas", "alignof", "asm", "auto", "bool", "break", "case", "catch", "char", "class", "const",
        "constexpr", "continue", "decltype", "default", "delete", "do", "double", "else", "enum", "extern",
        "false", "float", "for", "goto", "if", "inline", "int", "long", "namespace", "new", "noexcept",
        "nullptr", "operator", "private", "protected", "public", "register", "reinterpret_cast", "return",
        "short", "signed", "sizeof", "static", "static_cast", "struct", "switch", "template", "this",
        "throw", "true", "try", "typedef", "typename", "union", "unsigned", "using", "virtual", "void",
        "volatile", "wchar_t", "while", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t",
        "int32_t", "int64_t", "size_t"
    };
    const auto& words = language == CodeLanguage::Python ? python : language == CodeLanguage::JavaScript ? javascript : cpp;
    return words.find(word) != words.end();
}

class Scanner {
public:
    Scanner(std::string_view text, CodeLanguage language, const CodeSyntaxOptions& options)
        : text_(text), language_(language), options_(options), limit_((std::min)({text.size(), options.maxBytes,
              static_cast<size_t>((std::numeric_limits<uint32_t>::max)())})) {
        while (limit_ && limit_ < text_.size() && (static_cast<unsigned char>(text_[limit_]) & 0xc0) == 0x80) --limit_;
    }
    CodeSyntaxResult run() {
        result_.complete = limit_ == text_.size();
        while (pos_ < limit_ && !stopped_) {
            if (!check()) break;
            if (!templates_.empty() && templates_.back().text) { templateText(); continue; }
            const size_t start = pos_;
            const unsigned char c = text_[pos_];
            if (const size_t white = whitespace(pos_)) { pos_ += white; continue; }
            if (language_ == CodeLanguage::Python && c == '#') { lineComment(); continue; }
            if (language_ != CodeLanguage::Python && c == '/' && at(pos_ + 1) == '/') { lineComment(); continue; }
            if (language_ != CodeLanguage::Python && c == '/' && at(pos_ + 1) == '*') { blockComment(); continue; }
            if (language_ == CodeLanguage::JavaScript && pos_ == 0 && c == '#' && at(pos_ + 1) == '!') { lineComment(); continue; }
            if (language_ == CodeLanguage::PseudoC && c == '#') { lineComment(); continue; }
            if (language_ == CodeLanguage::JavaScript && c == '`') {
                if (templates_.size() == options_.maxNesting) { stop(); break; }
                templates_.push_back({true, 0}); ++pos_;
                templateText(start); continue;
            }
            size_t prefix = 0;
            if (c == '\'' || c == '"' || stringPrefix(prefix)) { quoted(start, prefix); expressionExpected_ = false; continue; }
            if (language_ == CodeLanguage::JavaScript && c == '/' && expressionExpected_ && regex()) {
                expressionExpected_ = false; continue;
            }
            if (digit(c) || (c == '.' && digit(at(pos_ + 1)))) { number(); expressionExpected_ = false; continue; }
            if (identifierStart(c) || (language_ == CodeLanguage::JavaScript && c == '\\' && at(pos_ + 1) == 'u')) {
                identifier(); continue;
            }
            ++pos_;
            if (language_ == CodeLanguage::JavaScript) {
                if (c == '(') {
                    if (parentheses_.size() == options_.maxNesting) { stop(); break; }
                    parentheses_.push_back(controlParenthesis_); expressionExpected_ = true;
                } else if (c == ')') {
                    expressionExpected_ = !parentheses_.empty() && parentheses_.back();
                    if (!parentheses_.empty()) parentheses_.pop_back();
                } else if (c == '{') {
                    if (!templates_.empty()) ++templates_.back().depth;
                    expressionExpected_ = true;
                } else if (c == '}') {
                    if (!templates_.empty() && templates_.back().depth == 0) templates_.back().text = true;
                    else if (!templates_.empty()) --templates_.back().depth;
                    expressionExpected_ = false;
                } else if (c == ']') expressionExpected_ = false;
                else if (c != '.') expressionExpected_ = true;
                if ((c == '+' || c == '-') && at(pos_) == c) { ++pos_; expressionExpected_ = false; }
                controlParenthesis_ = false;
            }
            if (std::string_view("+-*/%=!<>&|^~?:.,;()[]{}@\\").find(char(c)) != std::string_view::npos)
                add(start, pos_, CodeTokenKind::Operator);
        }
        return std::move(result_);
    }
private:
    struct Template { bool text; size_t depth; };
    std::string_view text_;
    CodeLanguage language_;
    const CodeSyntaxOptions& options_;
    size_t limit_ = 0, pos_ = 0, nextCheck_ = 0;
    bool stopped_ = false, expressionExpected_ = true, controlParenthesis_ = false, definitionName_ = false;
    std::vector<Template> templates_;
    std::vector<bool> parentheses_;
    CodeSyntaxResult result_;
    unsigned char at(size_t p) const { return p < limit_ ? static_cast<unsigned char>(text_[p]) : 0; }
    void stop() { result_.complete = false; stopped_ = true; }
    bool check() {
        if (stopped_) return false;
        if (pos_ >= nextCheck_) {
            nextCheck_ = pos_ + 4096;
            if (options_.cancelled && options_.cancelled()) { result_.cancelled = true; stop(); }
        }
        return !stopped_;
    }
    size_t newline(size_t p) const {
        if (at(p) == '\r') return at(p + 1) == '\n' ? 2 : 1;
        if (at(p) == '\n') return 1;
        if (language_ == CodeLanguage::JavaScript && at(p) == 0xe2 && at(p + 1) == 0x80 &&
            (at(p + 2) == 0xa8 || at(p + 2) == 0xa9)) return 3;
        return 0;
    }
    size_t whitespace(size_t p) const {
        if (const auto n = newline(p)) return n;
        if (at(p) == ' ' || at(p) == '\t' || at(p) == '\v' || at(p) == '\f') return 1;
        if (language_ == CodeLanguage::JavaScript) {
            if (at(p) == 0xc2 && at(p + 1) == 0xa0) return 2;
            if (at(p) == 0xef && at(p + 1) == 0xbb && at(p + 2) == 0xbf) return 3;
        }
        return 0;
    }
    void add(size_t start, size_t end, CodeTokenKind kind) {
        if (end <= start || stopped_) return;
        if (!result_.spans.empty()) {
            auto& last = result_.spans.back();
            if (last.kind == kind && static_cast<size_t>(last.start) + last.length == start) {
                last.length += static_cast<uint32_t>(end - start); return;
            }
        }
        if (result_.spans.size() == options_.maxSpans) { stop(); return; }
        result_.spans.push_back({static_cast<uint32_t>(start), static_cast<uint32_t>(end - start), kind});
    }
    void lineComment() {
        const size_t start = pos_;
        while (pos_ < limit_ && !newline(pos_) && check()) ++pos_;
        add(start, pos_, CodeTokenKind::Comment);
    }
    void blockComment() {
        const size_t start = pos_; pos_ += 2;
        while (pos_ < limit_ && check()) {
            if (at(pos_) == '*' && at(pos_ + 1) == '/') { pos_ += 2; break; }
            ++pos_;
        }
        add(start, pos_, CodeTokenKind::Comment);
    }
    bool stringPrefix(size_t& count) const {
        if (language_ == CodeLanguage::JavaScript) return false;
        if (language_ == CodeLanguage::PseudoC) {
            if (at(pos_) == 'u' && at(pos_ + 1) == '8') count = 2;
            else if (at(pos_) == 'L' || at(pos_) == 'u' || at(pos_) == 'U') count = 1;
            if (at(pos_ + count) == 'R' && at(pos_ + count + 1) == '"') { ++count; return true; }
            return count && (at(pos_ + count) == '\'' || at(pos_ + count) == '"');
        }
        for (size_t i = 0; i < 3; ++i) {
            const unsigned char c = at(pos_ + i);
            if (std::string_view("rRbBuUfF").find(char(c)) == std::string_view::npos) break;
            if (at(pos_ + i + 1) == '\'' || at(pos_ + i + 1) == '"') { count = i + 1; return true; }
        }
        return false;
    }
    void quoted(size_t start, size_t prefix) {
        pos_ += prefix;
        const unsigned char quote = at(pos_++);
        if (language_ == CodeLanguage::PseudoC && prefix && at(start + prefix - 1) == 'R') {
            const size_t delimiter = pos_;
            while (pos_ < limit_ && pos_ - delimiter <= 16 && at(pos_) != '(' && !newline(pos_)) ++pos_;
            if (at(pos_) == '(' && pos_ - delimiter <= 16) {
                const std::string closing = ")" + std::string(text_.substr(delimiter, pos_ - delimiter)) + "\"";
                ++pos_;
                while (pos_ < limit_ && check()) {
                    if (text_.substr(pos_, closing.size()) == closing) { pos_ += closing.size(); break; }
                    ++pos_;
                }
                add(start, pos_, CodeTokenKind::String); return;
            }
            pos_ = delimiter;
        }
        const bool triple = language_ == CodeLanguage::Python && at(pos_) == quote && at(pos_ + 1) == quote;
        if (triple) pos_ += 2;
        while (pos_ < limit_ && check()) {
            if (at(pos_) == '\\') {
                ++pos_;
                if (pos_ < limit_) pos_ += newline(pos_) ? newline(pos_) : 1;
                continue;
            }
            if (at(pos_) == quote && (!triple || (at(pos_ + 1) == quote && at(pos_ + 2) == quote))) {
                pos_ += triple ? 3 : 1; break;
            }
            if (!triple && newline(pos_)) break;
            ++pos_;
        }
        add(start, pos_, CodeTokenKind::String);
    }
    void templateText(size_t start = (std::numeric_limits<size_t>::max)()) {
        if (start == (std::numeric_limits<size_t>::max)()) start = pos_;
        while (pos_ < limit_ && check()) {
            if (at(pos_) == '\\') { pos_ += (std::min)(size_t(2), limit_ - pos_); continue; }
            if (at(pos_) == '`') {
                ++pos_; add(start, pos_, CodeTokenKind::String);
                templates_.pop_back(); expressionExpected_ = false; return;
            }
            if (at(pos_) == '$' && at(pos_ + 1) == '{') {
                add(start, pos_, CodeTokenKind::String); add(pos_, pos_ + 2, CodeTokenKind::Operator);
                pos_ += 2; templates_.back().text = false; templates_.back().depth = 0;
                expressionExpected_ = true; return;
            }
            ++pos_;
        }
        add(start, pos_, CodeTokenKind::String);
    }
    bool regex() {
        const size_t start = pos_;
        size_t end = pos_ + 1;
        bool characterClass = false;
        while (end < limit_ && !newline(end)) {
            // Regex recognition is a lexical hint. Consume an expression-
            // context candidate once, even when incomplete, so malformed
            // escaped-slash input cannot trigger repeated suffix scans.
            if ((end & 4095) == 0 && options_.cancelled && options_.cancelled()) {
                result_.cancelled = true; stop(); return false;
            }
            if (at(end) == '\\') { end += (std::min)(size_t(2), limit_ - end); continue; }
            if (at(end) == '[') characterClass = true;
            else if (at(end) == ']') characterClass = false;
            else if (at(end) == '/' && !characterClass) {
                ++end;
                while (end < limit_ && identifierPart(at(end))) {
                    if ((end & 4095) == 0 && options_.cancelled && options_.cancelled()) {
                        result_.cancelled = true; stop(); return false;
                    }
                    ++end;
                }
                pos_ = end; add(start, pos_, CodeTokenKind::String); return true;
            }
            ++end;
        }
        pos_ = end; add(start, pos_, CodeTokenKind::String); return true;
    }
    void number() {
        const size_t start = pos_;
        unsigned base = 10;
        if (at(pos_) == '0') {
            if (at(pos_ + 1) == 'x' || at(pos_ + 1) == 'X') { base = 16; pos_ += 2; }
            else if (at(pos_ + 1) == 'b' || at(pos_ + 1) == 'B') { base = 2; pos_ += 2; }
            else if (at(pos_ + 1) == 'o' || at(pos_ + 1) == 'O') { base = 8; pos_ += 2; }
        }
        const auto digits = [&] {
            while (pos_ < limit_ && check()) {
                const unsigned char c = at(pos_);
                if (c == '_' || (digit(c) && static_cast<unsigned>(c - '0') < base) ||
                    (base == 16 && ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))) ++pos_;
                else break;
            }
        };
        digits();
        if ((base == 10 || (base == 16 && language_ == CodeLanguage::PseudoC)) && at(pos_) == '.' && at(pos_ + 1) != '.') {
            ++pos_; digits();
        }
        const unsigned char exponent = at(pos_);
        if ((base == 10 && (exponent == 'e' || exponent == 'E')) ||
            (base == 16 && language_ == CodeLanguage::PseudoC && (exponent == 'p' || exponent == 'P'))) {
            ++pos_; if (at(pos_) == '+' || at(pos_) == '-') ++pos_;
            while (pos_ < limit_ && (digit(at(pos_)) || at(pos_) == '_') && check()) ++pos_;
        }
        if (language_ == CodeLanguage::JavaScript && at(pos_) == 'n') ++pos_;
        else if (language_ == CodeLanguage::Python && (at(pos_) == 'j' || at(pos_) == 'J')) ++pos_;
        else if (language_ == CodeLanguage::PseudoC)
            while (pos_ < limit_ && std::string_view("uUlLfF").find(char(at(pos_))) != std::string_view::npos && check()) ++pos_;
        add(start, pos_, CodeTokenKind::Number);
    }
    void identifier() {
        const size_t start = pos_;
        while (pos_ < limit_ && check()) {
            if (whitespace(pos_)) break;
            if (identifierPart(at(pos_))) { ++pos_; continue; }
            if (language_ == CodeLanguage::JavaScript && at(pos_) == '\\' && at(pos_ + 1) == 'u') {
                pos_ += 2;
                if (at(pos_) == '{') { ++pos_; while (pos_ < limit_ && at(pos_) != '}' && check()) ++pos_; if (at(pos_) == '}') ++pos_; }
                else pos_ += (std::min)(size_t(4), limit_ - pos_);
                continue;
            }
            break;
        }
        const auto word = text_.substr(start, pos_ - start);
        size_t next = pos_;
        while (next < limit_ && next - pos_ < 256 && (at(next) == ' ' || at(next) == '\t')) ++next;
        if (keyword(word, language_)) add(start, pos_, CodeTokenKind::Keyword);
        else if (definitionName_ || at(next) == '(') add(start, pos_, CodeTokenKind::Function);
        definitionName_ = word == "def" || word == "class" || word == "function";
        controlParenthesis_ = word == "if" || word == "while" || word == "for" || word == "with" || word == "switch" || word == "catch";
        expressionExpected_ = word == "return" || word == "throw" || word == "case" || word == "delete" || word == "void" ||
            word == "typeof" || word == "yield" || word == "await" || word == "new" || word == "in" || word == "of" ||
            word == "else" || word == "do" || word == "instanceof";
    }
};
}

// Build/cache once with the text (normally on its worker). The full scan carries
// multiline comment/string/template state across visual row boundaries.
inline CodeSyntaxResult ScanCodeSyntax(std::string_view text, CodeLanguage language,
                                       const CodeSyntaxOptions& options = {}) {
    return code_syntax_detail::Scanner(text, language, options).run();
}

} // namespace ds
