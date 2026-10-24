#include "JavaScriptSource.h"
#include "JavaScriptAst.h"

#include <algorithm>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace ds {
namespace {

enum class Kind { Identifier, Number, String, Template, Regex, Symbol, End };
struct Token {
    Kind kind = Kind::End;
    std::string text;
    size_t begin = 0, end = 0;
    uint32_t line = 1, endLine = 1;
};
struct Failure { std::string message; };
struct Stop {};

bool identStart(unsigned char c) {
    return std::isalpha(c) || c == '_' || c == '$' || c >= 128;
}
bool identPart(unsigned char c) { return identStart(c) || std::isdigit(c); }
bool hexDigit(char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; }

std::string quoted(std::string_view text) {
    std::string result = "\"";
    for (unsigned char ch : text) {
        if (ch == '\\' || ch == '"') { result += '\\'; result += char(ch); }
        else if (ch == '\n') result += "\\n";
        else if (ch == '\r') result += "\\r";
        else if (ch == '\t') result += "\\t";
        else if (ch < 32 || ch == 127) {
            constexpr char hex[] = "0123456789abcdef";
            result += "\\x"; result += hex[ch >> 4]; result += hex[ch & 15];
        } else result += char(ch);
    }
    return result + "\"";
}

class Translation {
public:
    Translation(std::string_view source, const JavaScriptSourceOptions& options)
        : source_(source), options_(options) {}

    JavaScriptSourceResult run() {
        try {
        emit(0, "# Python-style pseudocode; original JavaScript remains authoritative.", 0);
        emit(0, "# js_* helpers preserve JavaScript runtime operations; this is not standalone Python.", 0);
        emit(0, "# Source-order view: JavaScript declaration hoisting and binding lifetimes are not emulated.", 0);
        const size_t sourceLimit = std::min<size_t>(options_.maxSourceBytes, 16 * 1024 * 1024);
        if (source_.size() > sourceLimit) {
            diagnostic(1, "Source exceeds the configured byte limit; translation was not attempted.");
            return std::move(result_);
        }
        result_.sourceLineCount = 1;
        for (size_t i = 0; i < source_.size(); ++i) {
            if ((i & 1023) == 0) checkCancel();
            if (source_[i] == '\n') ++result_.sourceLineCount;
            else if (source_[i] == '\r' && (i + 1 == source_.size() || source_[i + 1] != '\n'))
                ++result_.sourceLineCount;
        }
        lex();
        parseSequence(0, false);
        } catch (const Stop&) {
            // The exact bounded/cancelled reason was recorded at its origin.
        }
        return std::move(result_);
    }

private:
    std::string_view source_;
    const JavaScriptSourceOptions& options_;
    JavaScriptSourceResult result_;
    std::vector<Token> tokens_;
    size_t position_ = 0, lexerPosition_ = 0, nesting_ = 0;
    uint32_t lexerLine_ = 1;
    int functionDepth_ = 0;
    size_t outputBytes_ = 0;
    std::unordered_map<std::string, std::string> names_;
    std::unordered_set<std::string> usedNames_;
    struct Binding { std::string name, kind; int functionDepth = 0; };
    struct Scope { bool function = false; std::unordered_map<std::string, Binding> names; };
    std::vector<Scope> scopes_{{true, {}}};
    struct Loop { std::vector<std::string> step; uint32_t line = 0; };
    std::vector<Loop> loops_;

    void diagnostic(uint32_t line, const std::string& message) {
        result_.complete = false;
        if (result_.diagnostics.size() < 128) result_.diagnostics.push_back({line, message});
    }
    void checkCancel() {
        if (options_.cancelled && options_.cancelled()) {
            diagnostic(lexerLine_, "Translation cancelled; remaining source was not translated.");
            throw Stop{};
        }
    }
    void emit(size_t indent, const std::string& text, uint32_t line) {
        if (result_.lineSource.size() >= std::min<size_t>(options_.maxOutputLines, 250000) ||
            outputBytes_ + indent * 4 + text.size() + 1 > (std::min)(options_.maxOutputBytes, size_t(64 * 1024 * 1024))) {
            diagnostic(line, "Python display output limit reached; remaining source was not translated.");
            throw Stop{};
        }
        result_.pythonText.append(indent * 4, ' ');
        result_.pythonText += text;
        result_.pythonText += '\n';
        result_.lineSource.push_back(line);
        outputBytes_ = result_.pythonText.size();
    }
    void advanceChar() {
        if (lexerPosition_ >= source_.size()) return;
        char ch = source_[lexerPosition_++];
        if (ch == '\r') {
            if (lexerPosition_ < source_.size() && source_[lexerPosition_] == '\n') ++lexerPosition_;
            ++lexerLine_;
        } else if (ch == '\n') ++lexerLine_;
        if ((lexerPosition_ & 1023) == 0) checkCancel();
    }
    bool at(std::string_view text) const { return source_.substr(lexerPosition_, text.size()) == text; }
    size_t unicodeSpaceSize() const {
        if (at("\xc2\xa0")) return 2;
        if (at("\xef\xbb\xbf") || at("\xe1\x9a\x80") || at("\xe2\x80\xaf") ||
            at("\xe2\x81\x9f") || at("\xe3\x80\x80")) return 3;
        if (at("\xe2\x80") && lexerPosition_ + 2 < source_.size() &&
            static_cast<unsigned char>(source_[lexerPosition_ + 2]) >= 0x80 &&
            static_cast<unsigned char>(source_[lexerPosition_ + 2]) <= 0x8a) return 3;
        return 0;
    }
    void blockComment() {
        const uint32_t start = lexerLine_;
        lexerPosition_ += 2;
        while (lexerPosition_ < source_.size() && !at("*/")) advanceChar();
        if (lexerPosition_ == source_.size()) {
            diagnostic(start, "Unterminated block comment.");
            throw Stop{};
        }
        lexerPosition_ += 2;
    }
    // Scan templates as one opaque token when interpolation is present. Nested
    // templates, strings, comments, and balanced interpolation braces cannot
    // accidentally expose inner JavaScript as independent outer statements.
    bool scanQuoted(char delimiter, size_t depth = 0) {
        if (depth >= std::min<size_t>(options_.maxNesting, 128)) {
            diagnostic(lexerLine_, "Literal nesting limit reached."); throw Stop{};
        }
        const uint32_t start = lexerLine_;
        ++lexerPosition_;
        bool interpolated = false;
        while (lexerPosition_ < source_.size()) {
            char ch = source_[lexerPosition_];
            if (ch == '\\') { ++lexerPosition_; advanceChar(); continue; }
            if (ch == delimiter) { ++lexerPosition_; return interpolated; }
            if (delimiter != '`' && (ch == '\n' || ch == '\r')) {
                diagnostic(start, "Unescaped newline in JavaScript string literal."); throw Stop{};
            }
            if (delimiter == '`' && at("${")) {
                interpolated = true;
                lexerPosition_ += 2;
                size_t braces = 1;
                while (lexerPosition_ < source_.size() && braces) {
                    char inner = source_[lexerPosition_];
                    if (inner == '\'' || inner == '"' || inner == '`') scanQuoted(inner, depth + 1);
                    else if (at("/*")) blockComment();
                    else if (at("//")) {
                        while (lexerPosition_ < source_.size() && source_[lexerPosition_] != '\n' &&
                               source_[lexerPosition_] != '\r') advanceChar();
                    } else {
                        if (inner == '{') {
                            if (++braces + depth > std::min<size_t>(options_.maxNesting, 128)) {
                                diagnostic(start, "Template interpolation nesting limit reached."); throw Stop{};
                            }
                        } else if (inner == '}') --braces;
                        advanceChar();
                    }
                }
                if (braces) break;
            } else advanceChar();
        }
        diagnostic(start, "Unterminated JavaScript string or template literal.");
        throw Stop{};
    }
    void scanRegex() {
        const uint32_t start = lexerLine_;
        ++lexerPosition_;
        bool bracket = false;
        while (lexerPosition_ < source_.size()) {
            char ch = source_[lexerPosition_++];
            if (ch == '\\') {
                if (lexerPosition_ < source_.size()) ++lexerPosition_;
            } else if (ch == '[') bracket = true;
            else if (ch == ']') bracket = false;
            else if (ch == '/' && !bracket) {
                while (lexerPosition_ < source_.size() && identPart(source_[lexerPosition_])) ++lexerPosition_;
                return;
            } else if (ch == '\n' || ch == '\r') break;
        }
        diagnostic(start, "Unterminated or ambiguous regular-expression literal."); throw Stop{};
    }
    void lex() {
        checkCancel();
        if (source_.substr(0, 3) == "\xef\xbb\xbf") lexerPosition_ = 3;
        if (at("#!")) while (lexerPosition_ < source_.size() && source_[lexerPosition_] != '\n') advanceChar();
        bool canEnd = false, pendingControl = false;
        std::vector<bool> controlParens;
        while (lexerPosition_ < source_.size()) {
            checkCancel();
            if (const size_t width = unicodeSpaceSize()) { lexerPosition_ += width; continue; }
            if (at("\xe2\x80\xa8") || at("\xe2\x80\xa9")) {
                diagnostic(lexerLine_, "Unicode JavaScript line separators require the original source; physical-line navigation is preserved.");
                throw Stop{};
            }
            if (std::isspace(static_cast<unsigned char>(source_[lexerPosition_]))) { advanceChar(); continue; }
            if (at("//")) {
                while (lexerPosition_ < source_.size() && source_[lexerPosition_] != '\n' &&
                       source_[lexerPosition_] != '\r') advanceChar();
                continue;
            }
            if (at("/*")) { blockComment(); continue; }
            if (tokens_.size() >= std::min<size_t>(options_.maxTokens, 1000000)) {
                diagnostic(lexerLine_, "Token limit reached; source was not fully translated."); throw Stop{};
            }
            Token token;
            token.begin = lexerPosition_; token.line = lexerLine_;
            const unsigned char ch = source_[lexerPosition_];
            if (identStart(ch)) {
                token.kind = Kind::Identifier;
                do { ++lexerPosition_; } while (lexerPosition_ < source_.size() && identPart(source_[lexerPosition_]) &&
                                               !unicodeSpaceSize() && !at("\xe2\x80\xa8") && !at("\xe2\x80\xa9"));
            } else if (std::isdigit(ch) || (ch == '.' && lexerPosition_ + 1 < source_.size() &&
                                            std::isdigit(static_cast<unsigned char>(source_[lexerPosition_ + 1])))) {
                token.kind = Kind::Number;
                do {
                    char c = source_[lexerPosition_++];
                    if ((c == 'e' || c == 'E') && lexerPosition_ < source_.size() &&
                        (source_[lexerPosition_] == '+' || source_[lexerPosition_] == '-')) ++lexerPosition_;
                } while (lexerPosition_ < source_.size() &&
                         (std::isalnum(static_cast<unsigned char>(source_[lexerPosition_])) ||
                          source_[lexerPosition_] == '_' || source_[lexerPosition_] == '.'));
            } else if (ch == '\'' || ch == '"' || ch == '`') {
                const bool interpolated = scanQuoted(char(ch));
                token.kind = interpolated ? Kind::Template : Kind::String;
            } else if (ch == '/' && !canEnd && !at("/=")) {
                token.kind = Kind::Regex; scanRegex();
            } else {
                token.kind = Kind::Symbol;
                static const char* symbols[] = {
                    ">>>=", "===", "!==", "**=", "&&=", "||=", "??=", "<<=", ">>=", ">>>", "...",
                    "=>", "==", "!=", "<=", ">=", "++", "--", "+=", "-=", "*=", "/=", "%=",
                    "&&", "||", "??", "?.", "<<", ">>", "**", "&=", "|=", "^=",
                };
                bool found = false;
                for (const char* symbol : symbols) if (at(symbol)) {
                    lexerPosition_ += std::char_traits<char>::length(symbol); found = true; break;
                }
                if (!found) ++lexerPosition_;
            }
            token.end = lexerPosition_; token.endLine = lexerLine_;
            token.text = std::string(source_.substr(token.begin, token.end - token.begin));
            if (token.text == "(") { controlParens.push_back(pendingControl); pendingControl = false; canEnd = false; }
            else if (token.text == ")") {
                canEnd = controlParens.empty() || !controlParens.back();
                if (!controlParens.empty()) controlParens.pop_back();
            } else {
                pendingControl = token.text == "if" || token.text == "while" || token.text == "for" ||
                                 token.text == "switch" || token.text == "catch" || token.text == "with";
                canEnd = token.kind == Kind::String || token.kind == Kind::Template || token.kind == Kind::Regex ||
                         token.kind == Kind::Number || token.text == "]" || token.text == "++" || token.text == "--" ||
                         (token.kind == Kind::Identifier && token.text != "return" && token.text != "throw" &&
                          token.text != "case" && token.text != "new" && token.text != "typeof" &&
                          token.text != "void" && token.text != "delete" && !pendingControl);
            }
            tokens_.push_back(std::move(token));
        }
        tokens_.push_back({Kind::End, "", source_.size(), source_.size(), lexerLine_, lexerLine_});
    }

    const Token& current() const { return tokens_[std::min(position_, tokens_.size() - 1)]; }
    bool is(std::string_view text) const { return current().text == text; }
    Token take() { Token token = current(); if (current().kind != Kind::End) ++position_; return token; }
    bool accept(std::string_view text) { if (!is(text)) return false; take(); return true; }
    void expect(std::string_view text) {
        if (!accept(text)) throw Failure{"Expected '" + std::string(text) + "'."};
    }
    struct Nesting {
        Translation& owner;
        explicit Nesting(Translation& t) : owner(t) {
            if (++owner.nesting_ > std::min<size_t>(owner.options_.maxNesting, 128)) {
                --owner.nesting_;
                throw Failure{"Syntax nesting limit reached."};
            }
        }
        ~Nesting() { --owner.nesting_; }
    };
    std::string identifier(const std::string& original, bool fresh = false) {
        auto found = names_.find(original);
        if (!fresh && found != names_.end()) return found->second;
        std::string name;
        for (unsigned char ch : original) {
            if (ch == '$') name += "_dollar_";
            else if (ch < 128 && (std::isalnum(ch) || ch == '_')) name += char(ch);
            else {
                constexpr char hex[] = "0123456789abcdef";
                name += "_x"; name += hex[ch >> 4]; name += hex[ch & 15]; name += '_';
            }
        }
        static const std::unordered_set<std::string> reserved = {
            "False", "None", "True", "and", "as", "assert", "async", "await", "break", "class",
            "continue", "def", "del", "elif", "else", "except", "finally", "for", "from", "global",
            "if", "import", "in", "is", "lambda", "nonlocal", "not", "or", "pass", "raise", "return",
            "try", "while", "with", "yield", "match", "case",
        };
        if (reserved.count(name) || name.rfind("js_", 0) == 0) name += '_';
        if (name.empty()) name = "value";
        const std::string stem = name;
        size_t suffix = 2;
        while (usedNames_.count(name)) name = stem + "_" + std::to_string(suffix++);
        usedNames_.insert(name);
        if (!fresh) names_[original] = name;
        return name;
    }
    const Binding* findBinding(const std::string& original) const {
        for (auto scope = scopes_.rbegin(); scope != scopes_.rend(); ++scope) {
            auto found = scope->names.find(original);
            if (found != scope->names.end()) return &found->second;
        }
        return nullptr;
    }
    std::string declare(const std::string& original, const std::string& kind, bool* newlyDeclared = nullptr) {
        size_t scope = scopes_.size() - 1;
        if (kind == "var") while (scope && !scopes_[scope].function) --scope;
        auto found = scopes_[scope].names.find(original);
        if (found != scopes_[scope].names.end()) {
            if (kind != "var" || (found->second.kind != "var" && found->second.kind != "parameter" && found->second.kind != "function"))
                throw Failure{"Duplicate lexical binding or parameter: " + original};
            if (newlyDeclared) *newlyDeclared = false;
            return found->second.name;
        }
        std::string name = identifier(original, findBinding(original) != nullptr);
        scopes_[scope].names.emplace(original, Binding{name, kind, functionDepth_});
        if (newlyDeclared) *newlyDeclared = true;
        return name;
    }
    struct ScopeGuard {
        Translation& owner;
        size_t depth;
        ScopeGuard(Translation& translation, bool function = false) : owner(translation), depth(owner.scopes_.size()) {
            owner.scopes_.push_back({function, {}});
        }
        ~ScopeGuard() { owner.scopes_.resize(depth); }
    };
    std::string binding() {
        if (current().kind != Kind::Identifier || is("this") || is("true") || is("false") || is("null"))
            throw Failure{"Only simple named bindings are supported; destructuring requires the original source."};
        return take().text;
    }
    // Convert JavaScript string escapes to valid Python spelling without ever
    // running, interpolating, or globally replacing the literal's contents.
    std::string stringLiteral(const Token& token) {
        const std::string& raw = token.text;
        std::string out = "\"";
        for (size_t i = 1; i + 1 < raw.size(); ++i) {
            unsigned char ch = raw[i];
            if (ch != '\\') {
                if (ch == '"') out += "\\\"";
                else if (ch == '\n') out += "\\n";
                else if (ch == '\r') {
                    if (i + 2 < raw.size() && raw[i + 1] == '\n') ++i;
                    out += "\\n";
                } else if (ch < 32) {
                    const std::string escaped = quoted(std::string(1, char(ch)));
                    out += escaped.substr(1, escaped.size() - 2);
                }
                else out += char(ch);
                continue;
            }
            if (++i + 1 >= raw.size()) throw Failure{"Incomplete string escape."};
            ch = raw[i];
            if (ch == '\n') continue;
            if (ch == '\r') { if (i + 2 < raw.size() && raw[i + 1] == '\n') ++i; continue; }
            if (ch == '"' || ch == '\\') { out += '\\'; out += char(ch); }
            else if (ch == '\'' || ch == '`' || ch == '$') out += char(ch);
            else if (ch == 'n' || ch == 'r' || ch == 't' || ch == 'b' || ch == 'f' || ch == 'v') {
                out += '\\'; out += char(ch);
            } else if (ch == '0') {
                if (i + 2 < raw.size() && std::isdigit(static_cast<unsigned char>(raw[i + 1])))
                    throw Failure{"Legacy octal string escapes are not translated."};
                out += "\\x00";
            } else if (ch == 'x' || ch == 'u') {
                if (ch == 'u' && i + 1 < raw.size() && raw[i + 1] == '{') {
                    const size_t begin = i + 2;
                    size_t end = begin;
                    uint32_t value = 0;
                    while (end < raw.size() && hexDigit(raw[end]) && end - begin < 6) {
                        char digit = raw[end++];
                        value = value * 16 + (digit <= '9' ? digit - '0' : std::tolower(digit) - 'a' + 10);
                    }
                    if (end == begin || end >= raw.size() || raw[end] != '}' || value > 0x10ffff)
                        throw Failure{"Invalid Unicode code-point escape."};
                    out += "\\U" + std::string(8 - (end - begin), '0') + raw.substr(begin, end - begin);
                    i = end;
                } else {
                    size_t count = ch == 'x' ? 2 : 4;
                    if (i + count + 1 >= raw.size()) throw Failure{"Incomplete hexadecimal string escape."};
                    for (size_t j = 1; j <= count; ++j) if (!hexDigit(raw[i + j]))
                        throw Failure{"Invalid hexadecimal string escape."};
                    out += '\\'; out += char(ch); out += raw.substr(i + 1, count); i += count;
                }
            } else if (ch >= '1' && ch <= '9') throw Failure{"Legacy numeric string escapes are not translated."};
            else out += char(ch); // JavaScript identity escape, e.g. \q -> q.
        }
        return out + "\"";
    }

    struct Expr {
        std::string text;
        bool assignable = false;
        bool string = false;
        std::string object, key;
        bool boolean = false;
        int bindingDepth = -1;
        bool readonly = false;
    };
    static std::string truthy(const Expr& value) {
        return value.boolean ? value.text : "js_truthy(" + value.text + ")";
    }
    static bool validNumber(const std::string& token) {
        std::string number;
        for (size_t i = 0; i < token.size(); ++i) {
            if (token[i] == '_') {
                if (!i || i + 1 == token.size() || !hexDigit(token[i - 1]) || !hexDigit(token[i + 1])) return false;
            } else number += token[i];
        }
        const bool bigint = !number.empty() && number.back() == 'n';
        if (bigint) number.pop_back();
        if (number.empty()) return false;
        if (number.size() > 2 && number[0] == '0' &&
            (number[1] == 'x' || number[1] == 'X' || number[1] == 'b' || number[1] == 'B' || number[1] == 'o' || number[1] == 'O')) {
            const char radix = char(std::tolower(static_cast<unsigned char>(number[1])));
            for (size_t i = 2; i < number.size(); ++i)
                if (radix == 'x' ? !hexDigit(number[i]) : radix == 'b' ? number[i] != '0' && number[i] != '1' : number[i] < '0' || number[i] > '7')
                    return false;
            return true;
        }
        size_t p = 0, digits = 0;
        while (p < number.size() && std::isdigit(static_cast<unsigned char>(number[p]))) { ++p; ++digits; }
        if (bigint) return p == number.size() && digits && (number.size() == 1 || number.front() != '0');
        if (p < number.size() && number[p] == '.') {
            ++p;
            while (p < number.size() && std::isdigit(static_cast<unsigned char>(number[p]))) { ++p; ++digits; }
        }
        if (!digits) return false;
        if (p < number.size() && (number[p] == 'e' || number[p] == 'E')) {
            ++p;
            if (p < number.size() && (number[p] == '+' || number[p] == '-')) ++p;
            const size_t first = p;
            while (p < number.size() && std::isdigit(static_cast<unsigned char>(number[p]))) ++p;
            if (p == first) return false;
        }
        return p == number.size();
    }
    int precedence(const std::string& op) const {
        if (op == "??") return 1;
        if (op == "||") return 2;
        if (op == "&&") return 3;
        if (op == "|") return 4;
        if (op == "^") return 5;
        if (op == "&") return 6;
        if (op == "==" || op == "!=" || op == "===" || op == "!==") return 7;
        if (op == "<" || op == ">" || op == "<=" || op == ">=" || op == "in" || op == "instanceof") return 8;
        if (op == "<<" || op == ">>" || op == ">>>") return 9;
        if (op == "+" || op == "-") return 10;
        if (op == "*" || op == "/" || op == "%") return 11;
        if (op == "**") return 12;
        return 0;
    }
    Expr expression(int minimum = 1) {
        Nesting guard(*this);
        checkCancel();
        Expr left = unary();
        while (precedence(current().text) >= minimum) {
            const std::string op = take().text;
            const int level = precedence(op);
            Expr right = expression(level + (op == "**" ? 0 : 1));
            if (op == "+" && left.string && right.string)
                left = {"(" + left.text + " + " + right.text + ")", false, true};
            else if (op == "&&" || op == "||" || op == "??") {
                const char* helper = op == "&&" ? "js_and" : op == "||" ? "js_or" : "js_nullish";
                left = {std::string(helper) + "(lambda: " + left.text + ", lambda: " + right.text + ")"};
            } else {
                static const std::unordered_map<std::string, std::string> helpers = {
                    {"+", "add"}, {"-", "sub"}, {"*", "mul"}, {"/", "div"}, {"%", "remainder"},
                    {"**", "pow"}, {"==", "equal"}, {"!=", "equal"}, {"===", "strict_equal"}, {"!==", "strict_equal"},
                    {"<", "less"}, {">", "greater"}, {"<=", "less_equal"}, {">=", "greater_equal"},
                    {"&", "bit_and"}, {"|", "bit_or"}, {"^", "bit_xor"}, {"<<", "shift_left"},
                    {">>", "shift_right"}, {">>>", "unsigned_shift_right"}, {"in", "has_property"},
                    {"instanceof", "instanceof"},
                };
                const auto helper = helpers.find(op);
                if (helper == helpers.end()) throw Failure{"Unsupported binary operator: " + op};
                std::string text = "js_" + helper->second + "(" + left.text + ", " + right.text + ")";
                if (op == "!=" || op == "!==") text = "(not " + text + ")";
                left = {std::move(text)};
                left.boolean = level == 7 || level == 8;
            }
        }
        if (minimum == 1 && accept("?")) {
            Expr yes = expression(); expect(":"); Expr no = expression();
            left = {"(" + yes.text + " if " + truthy(left) + " else " + no.text + ")"};
            left.boolean = yes.boolean && no.boolean;
        }
        return left;
    }
    Expr unary() {
        Nesting guard(*this);
        if (is("!") || is("~") || is("+") || is("-")) {
            const std::string op = take().text;
            Expr operand = unary();
            if (op == "!") return {"(not " + truthy(operand) + ")", false, false, {}, {}, true};
            return {std::string(op == "~" ? "js_bit_not(" : op == "+" ? "js_number(" : "js_negate(") + operand.text + ")"};
        }
        if (accept("typeof")) {
            if (current().kind == Kind::Identifier && position_ + 1 < tokens_.size() &&
                tokens_[position_ + 1].text != "." && tokens_[position_ + 1].text != "[" &&
                tokens_[position_ + 1].text != "(")
                return {"js_typeof_name(" + quoted(take().text) + ")"};
            Expr operand = unary();
            return {"js_typeof(" + operand.text + ")"};
        }
        return postfix(primary());
    }
    Expr primary() {
        Token token = take();
        if (token.kind == Kind::String) return {stringLiteral(token), false, true};
        if (token.kind == Kind::Template) throw Failure{"Template interpolation is retained in original JavaScript; no guessed string formatting was emitted."};
        if (token.kind == Kind::Regex) throw Failure{"JavaScript regular-expression semantics are not translated."};
        if (token.kind == Kind::Number) {
            if (!validNumber(token.text)) throw Failure{"Unsupported or invalid JavaScript numeric literal: " + token.text};
            std::string number = token.text;
            number.erase(std::remove(number.begin(), number.end(), '_'), number.end());
            if (!number.empty() && number.back() == 'n') return {"js_bigint(" + quoted(number.substr(0, number.size() - 1)) + ")"};
            bool decimal = !number.empty() && (number.size() == 1 || number.front() != '0');
            uint64_t integer = 0;
            for (char digit : number) {
                if (digit < '0' || digit > '9' || integer > (9007199254740991ull - uint64_t(digit - '0')) / 10) {
                    decimal = false; break;
                }
                integer = integer * 10 + uint64_t(digit - '0');
            }
            if (decimal) return {number};
            // Retain exact JavaScript number spelling and parsing semantics,
            // including radix literals, legacy octal, rounding, and overflow.
            return {"js_number(" + quoted(number) + ")"};
        }
        if (token.text == "true") return {"True", false, false, {}, {}, true};
        if (token.text == "false") return {"False", false, false, {}, {}, true};
        if (token.text == "null") return {"None"};
        if (token.text == "undefined" && !findBinding(token.text)) return {"js_undefined"};
        if (token.text == "this") return {"js_this"};
        if (token.text == "(") { Expr value = expression(); expect(")"); value.text = "(" + value.text + ")"; return value; }
        if (token.text == "[") {
            std::string values;
            while (!is("]")) {
                if (is(",")) throw Failure{"Sparse array holes are not translated."};
                if (!values.empty()) values += ", ";
                values += expression().text;
                if (!accept(",")) break;
            }
            expect("]");
            return {"js_array([" + values + "])"};
        }
        if (token.text == "{") throw Failure{"Object literals and property descriptors require the original JavaScript."};
        if (token.kind == Kind::Identifier) {
            static const std::unordered_set<std::string> unsupported = {
                "function", "async", "await", "yield", "new", "delete", "void", "super", "class", "import", "export",
            };
            if (unsupported.count(token.text)) throw Failure{"Unsupported JavaScript expression: " + token.text};
            const Binding* named = findBinding(token.text);
            return {named ? named->name : identifier(token.text), true, false, {}, {}, false,
                    named ? named->functionDepth : -1, named && named->kind == "const"};
        }
        throw Failure{"Unsupported or incomplete JavaScript expression near '" + token.text + "'."};
    }
    Expr postfix(Expr value) {
        for (;;) {
            if (accept(".")) {
                if (current().kind != Kind::Identifier) throw Failure{"Expected a property name."};
                const std::string key = quoted(take().text);
                value = {"js_get(" + value.text + ", " + key + ")", true, false, value.text, key};
            } else if (accept("[")) {
                Expr key = expression(); expect("]");
                value = {"js_get(" + value.text + ", " + key.text + ")", true, false, value.text, key.text};
            } else if (accept("(")) {
                std::string args;
                while (!is(")")) {
                    if (!args.empty()) args += ", ";
                    args += expression().text;
                    if (!accept(",")) break;
                }
                expect(")");
                if (!value.object.empty())
                    value = {"js_call_method(" + value.object + ", " + value.key + ", lambda: [" + args + "])"};
                else value = {value.text + "(" + args + ")"};
            } else break;
        }
        return value;
    }
    void terminator() {
        if (accept(";") || is("}") || current().kind == Kind::End) return;
        if (position_ && current().line > tokens_[position_ - 1].endLine) return;
        throw Failure{"Unsupported statement tail near '" + current().text + "'."};
    }
    std::vector<std::string> declaration(bool consumeTerminator,
                                        std::vector<std::pair<std::string, std::string>>* exports = nullptr) {
        const std::string kind = take().text;
        std::vector<std::string> statements;
        do {
            bool newlyDeclared = false;
            const std::string original = binding();
            const std::string name = declare(original, kind, &newlyDeclared);
            if (exports) exports->emplace_back(original, name);
            if (accept("=")) statements.push_back(name + " = " + expression().text);
            else {
                if (kind == "const") throw Failure{"A const declaration requires an initializer."};
                if (newlyDeclared) statements.push_back(name + " = js_undefined");
            }
        } while (accept(","));
        if (consumeTerminator) terminator();
        return statements;
    }
    std::vector<std::string> simple(bool consumeTerminator) {
        if (is("let") || is("const") || is("var")) return declaration(consumeTerminator);
        bool prefixIncrement = is("++") || is("--");
        std::string increment;
        if (prefixIncrement) increment = take().text;
        Expr value = expression();
        std::vector<std::string> result;
        if (prefixIncrement || is("++") || is("--")) {
            if (!prefixIncrement) increment = take().text;
            if (!value.assignable || !value.object.empty())
                throw Failure{"Only a named update statement is translated; property/value updates remain in original JavaScript."};
            if (value.readonly) throw Failure{"Updating a const binding would throw in JavaScript; it was not emitted as a Python assignment."};
            if (value.bindingDepth >= 0 && value.bindingDepth < functionDepth_)
                throw Failure{"An update to an outer binding requires the original JavaScript closure semantics."};
            result.push_back(value.text + " = js_" + (increment == "++" ? "increment(" : "decrement(") + value.text + ")");
        } else if (is("=") || is("+=") || is("-=") || is("*=") || is("/=") || is("%=")) {
            const std::string op = take().text;
            if (!value.assignable) throw Failure{"Assignment target is not a supported binding or property."};
            if (value.object.empty() && value.readonly)
                throw Failure{"Assigning a const binding would throw in JavaScript; it was not emitted as a Python assignment."};
            if (value.object.empty() && value.bindingDepth >= 0 && value.bindingDepth < functionDepth_)
                throw Failure{"An assignment to an outer binding requires the original JavaScript closure semantics."};
            Expr right = expression();
            if (!value.object.empty()) {
                if (op == "=") result.push_back("js_set(" + value.object + ", " + value.key + ", lambda: " + right.text + ")");
                else result.push_back("js_update(" + value.object + ", " + value.key + ", " + quoted(op) + ", lambda: " + right.text + ")");
            } else if (op == "=") result.push_back(value.text + " = " + right.text);
            else {
                const char* helper = op == "+=" ? "add" : op == "-=" ? "sub" : op == "*=" ? "mul" : op == "/=" ? "div" : "remainder";
                result.push_back(value.text + " = js_" + helper + "(" + value.text + ", " + right.text + ")");
            }
        } else result.push_back(value.text);
        if (consumeTerminator) terminator();
        return result;
    }
    void emitStatements(size_t indent, const std::vector<std::string>& statements, uint32_t line) {
        for (const auto& statement : statements) emit(indent, statement, line);
    }
    void recover(size_t start) {
        position_ = start;
        const bool declarationStart = is("let") || is("const") || is("var") || is("import") || is("export");
        int paren = 0, bracket = 0, braces = 0;
        uint32_t previousLine = current().line;
        bool hadBrace = false;
        while (current().kind != Kind::End) {
            const Token& token = current();
            const bool nextStatement = token.text == "let" || token.text == "const" || token.text == "var" ||
                                       token.text == "function" || token.text == "export" || token.text == "import";
            if (position_ > start && !paren && !bracket && !braces && token.line > previousLine &&
                (!declarationStart || nextStatement)) return;
            if (token.text == "}" && braces == 0) return;
            if (token.text == "(") ++paren;
            else if (token.text == ")" && paren) --paren;
            else if (token.text == "[") ++bracket;
            else if (token.text == "]" && bracket) --bracket;
            else if (token.text == "{") { ++braces; hadBrace = true; }
            else if (token.text == "}" && braces) --braces;
            previousLine = token.endLine;
            const bool semicolon = token.text == ";";
            take();
            if (!paren && !bracket && !braces && (semicolon || (hadBrace && !declarationStart))) {
                accept(";"); return;
            }
        }
    }
    std::string snippet(size_t start, size_t end) const {
        if (start >= tokens_.size()) return {};
        size_t begin = tokens_[start].begin;
        size_t finish = end > start ? tokens_[std::min(end - 1, tokens_.size() - 1)].end : tokens_[start].end;
        size_t bytes = std::min<size_t>(finish - begin, 180);
        while (bytes && begin + bytes < source_.size() &&
               (static_cast<unsigned char>(source_[begin + bytes]) & 0xc0) == 0x80) --bytes;
        std::string text(source_.substr(begin, bytes));
        for (char& ch : text) if (ch == '\n' || ch == '\r' || ch == '\t' || static_cast<unsigned char>(ch) < 32) ch = ' ';
        if (finish - begin > 180) text += " ...";
        return text;
    }
    void parseSequence(size_t indent, bool closingBrace) {
        while (current().kind != Kind::End && !(closingBrace && is("}"))) {
            checkCancel();
            const size_t start = position_, outputStart = result_.pythonText.size();
            const size_t mapStart = result_.lineSource.size(), functionsStart = result_.functions.size();
            const uint32_t line = current().line;
            const auto loopsBefore = loops_;
            const int functionsBefore = functionDepth_;
            try {
                statement(indent);
            } catch (const Stop&) {
                result_.pythonText.resize(outputStart); result_.lineSource.resize(mapStart);
                result_.functions.resize(functionsStart); outputBytes_ = outputStart;
                loops_ = loopsBefore; functionDepth_ = functionsBefore;
                throw;
            } catch (const Failure& failure) {
                result_.pythonText.resize(outputStart); result_.lineSource.resize(mapStart);
                result_.functions.resize(functionsStart); outputBytes_ = outputStart;
                loops_ = loopsBefore; functionDepth_ = functionsBefore;
                diagnostic(line, failure.message);
                recover(start);
                if (position_ == start) take();
                emit(indent, "# Unsupported JavaScript: " + snippet(start, position_), line);
                emit(indent, "# " + failure.message, line);
            }
            if (position_ == start) { diagnostic(line, "Parser made no progress."); throw Stop{}; }
        }
        if (closingBrace) expect("}");
    }
    void body(size_t indent, uint32_t line) {
        ScopeGuard scope(*this);
        const size_t before = result_.pythonText.size();
        if (accept("{")) parseSequence(indent, true);
        else statement(indent);
        bool executable = false;
        size_t begin = before;
        while (begin < result_.pythonText.size()) {
            size_t end = result_.pythonText.find('\n', begin);
            size_t p = result_.pythonText.find_first_not_of(' ', begin);
            if (p < end && result_.pythonText[p] != '#') executable = true;
            begin = end + 1;
        }
        if (!executable) emit(indent, "pass", line);
    }
    Expr condition() { expect("("); Expr value = expression(); expect(")"); return value; }
    void statement(size_t indent) {
        Nesting guard(*this);
        const uint32_t line = current().line;
        const uint32_t statementByte = static_cast<uint32_t>(current().begin);
        if (accept(";")) return;
        if (accept("export")) {
            if (functionDepth_) throw Failure{"Module exports are supported only at source top level."};
            if (is("function") && position_ + 1 < tokens_.size() && tokens_[position_ + 1].kind == Kind::Identifier) {
                const std::string original = tokens_[position_ + 1].text;
                statement(indent);
                const Binding* exported = findBinding(original);
                if (exported) emit(indent, "js_export(" + quoted(original) + ", lambda: " + exported->name + ")", line);
                return;
            }
            if (is("const") || is("let") || is("var")) {
                std::vector<std::pair<std::string, std::string>> exports;
                emitStatements(indent, declaration(true, &exports), line);
                for (const auto& item : exports)
                    emit(indent, "js_export(" + quoted(item.first) + ", lambda: " + item.second + ")", line);
                return;
            }
            throw Failure{"Only directly named function and variable exports are translated; other module syntax remains in original JavaScript."};
        }
        if (accept("{")) { ScopeGuard scope(*this); parseSequence(indent, true); return; }
        if (accept("function")) {
            if (!loops_.empty()) throw Failure{"Functions declared inside loops require JavaScript per-iteration binding semantics."};
            if (accept("*")) throw Failure{"Generator functions are not translated."};
            const std::string original = current().text;
            const std::string name = declare(binding(), "function"); expect("(");
            ScopeGuard functionScope(*this, true);
            ++functionDepth_;
            std::string params;
            while (!is(")")) {
                if (!params.empty()) params += ", ";
                params += declare(binding(), "parameter");
                if (!accept(",")) break;
            }
            expect(")");
            if (!is("{")) throw Failure{"Expected a function body."};
            const uint32_t pythonLine = static_cast<uint32_t>(result_.lineSource.size() + 1);
            emit(indent, "def " + name + "(" + params + "):", line);
            const size_t function = result_.functions.size();
            result_.functions.push_back({original, line, line, statementByte, statementByte, pythonLine, pythonLine});
            const auto outerLoops = std::move(loops_); loops_.clear();
            body(indent + 1, line);
            const size_t lastLine = result_.pythonText.size() > 1 ? result_.pythonText.rfind('\n', result_.pythonText.size() - 2) : std::string::npos;
            const size_t lastBegin = lastLine == std::string::npos ? 0 : lastLine + 1;
            const std::string returnPrefix = std::string((indent + 1) * 4, ' ') + "return ";
            if (result_.pythonText.compare(lastBegin, returnPrefix.size(), returnPrefix) != 0)
                emit(indent + 1, "return js_undefined", position_ ? tokens_[position_ - 1].line : line);
            --functionDepth_; loops_ = outerLoops;
            result_.functions[function].endLine = position_ ? tokens_[position_ - 1].endLine : line;
            result_.functions[function].endByte = position_ ? static_cast<uint32_t>(tokens_[position_ - 1].end) : statementByte;
            result_.functions[function].pythonEndLine = static_cast<uint32_t>(result_.lineSource.size());
            return;
        }
        if (accept("if")) {
            Expr test = condition(); emit(indent, "if " + truthy(test) + ":", line);
            body(indent + 1, line);
            if (accept("else")) {
                const uint32_t otherwise = tokens_[position_ - 1].line;
                emit(indent, "else:", otherwise); body(indent + 1, otherwise);
            }
            return;
        }
        if (accept("while")) {
            Expr test = condition(); emit(indent, "while " + truthy(test) + ":", line);
            loops_.push_back({{}, line}); body(indent + 1, line); loops_.pop_back(); return;
        }
        if (accept("for")) {
            ScopeGuard scope(*this);
            expect("(");
            const size_t initial = position_;
            if (is("let") || is("const") || is("var")) {
                const std::string kind = take().text;
                if (current().kind == Kind::Identifier) {
                    const std::string name = binding();
                    if (accept("of")) {
                        const std::string local = declare(name, kind);
                        Expr iterable = expression(); expect(")");
                        emit(indent, "for " + local + " in js_iterable(" + iterable.text + "):", line);
                        loops_.push_back({{}, line}); body(indent + 1, line); loops_.pop_back(); return;
                    }
                }
            }
            position_ = initial;
            const uint32_t initLine = current().line;
            std::vector<std::string> init;
            if (!is(";")) init = simple(false);
            expect(";");
            Expr test{"True", false, false, {}, {}, true};
            if (!is(";")) test = expression();
            expect(";");
            const uint32_t stepLine = current().line;
            std::vector<std::string> step;
            if (!is(")")) step = simple(false);
            expect(")");
            emitStatements(indent, init, initLine);
            emit(indent, "while " + truthy(test) + ":", line);
            loops_.push_back({step, stepLine}); body(indent + 1, line);
            emitStatements(indent + 1, step, stepLine); loops_.pop_back(); return;
        }
        if (accept("return")) {
            if (!functionDepth_) throw Failure{"A top-level return is not valid standalone JavaScript source."};
            if (current().line > line || is(";") || is("}") || current().kind == Kind::End) {
                accept(";"); emit(indent, "return js_undefined", line);
            } else {
                Expr value = expression(); terminator(); emit(indent, "return " + value.text, line);
            }
            return;
        }
        if (is("break") || is("continue")) {
            const std::string word = take().text;
            if (loops_.empty()) throw Failure{"Loop control outside a supported loop."};
            terminator();
            if (word == "continue") emitStatements(indent, loops_.back().step, loops_.back().line);
            emit(indent, word, line); return;
        }
        static const std::unordered_set<std::string> unsupported = {
            "class", "switch", "try", "catch", "finally", "throw", "do", "with", "debugger", "import", "export", "async",
        };
        if (unsupported.count(current().text)) throw Failure{"Unsupported JavaScript statement: " + current().text};
        emitStatements(indent, simple(true), line);
    }
};

} // namespace

JavaScriptSourceResult TranslateJavaScriptToPython(std::string_view source, const JavaScriptSourceOptions& options) {
    try {
        if (options.pythonStyle == JavaScriptPythonStyle::Readable || source.size() > 256 * 1024 || source.find("\xe2\x80\xa8") != std::string_view::npos || source.find("\xe2\x80\xa9") != std::string_view::npos)
            return TranslateJavaScriptAst(source, options);
        auto result = Translation(source, options).run();
        if (!result.complete) return TranslateJavaScriptAst(source, options);
        std::vector<uint32_t> starts{0};
        for (size_t i = 0; i < source.size(); ++i) {
            if (source[i] == '\r') { if (i + 1 < source.size() && source[i + 1] == '\n') ++i; starts.push_back(static_cast<uint32_t>(i + 1)); }
            else if (source[i] == '\n') starts.push_back(static_cast<uint32_t>(i + 1));
        }
        result.lineSourceByte.reserve(result.lineSource.size());
        for (uint32_t origin : result.lineSource) result.lineSourceByte.push_back(origin && origin <= starts.size() ? starts[origin - 1] : 0);
        for (const auto& function : result.functions) if (function.pythonLine && function.pythonLine <= result.lineSourceByte.size()) result.lineSourceByte[function.pythonLine - 1] = function.startByte;
        return result;
    } catch (const Stop&) {
        // A zero output budget or cancellation before tokenization cannot
        // produce a useful partial view; keep that outcome explicit.
        JavaScriptSourceResult result;
        result.complete = false;
        result.diagnostics.push_back({0, "Translation cancelled or a configured output limit prevented translation."});
        return result;
    }
}

} // namespace ds
