#include "CodeBeautifier.h"
#include <algorithm>
#include <cctype>
#include <limits>
#include <stdexcept>
#include <utility>

namespace ds {
namespace {
enum class Kind { Word, String, Punct, Comment, Directive };
struct Token { size_t begin = 0, end = 0; uint32_t line = 1; Kind kind = Kind::Punct; };
struct Stop { std::string reason; };
void cancelled(const CodeFormatOptions& options) {
    try { if (options.cancelled && options.cancelled()) throw Stop{"Formatting cancelled."}; }
    catch (const Stop&) { throw; }
    catch (...) { throw Stop{"Formatting cancellation callback failed."}; }
}
bool word(unsigned char c) { return std::isalnum(c) || c == '_' || c >= 128; }
bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'; }
std::vector<Token> lex(std::string_view source, bool python, const CodeFormatOptions& options) {
    std::vector<Token> tokens;
    uint32_t line = 1;
    size_t checkAt = 0;
    for (size_t i = 0; i < source.size();) {
        if (i >= checkAt) { cancelled(options); checkAt = i + 4096; }
        if (space(source[i])) {
            if (source[i] == '\n' || (source[i] == '\r' && (i + 1 == source.size() || source[i + 1] != '\n'))) ++line;
            ++i; continue;
        }
        const size_t start = i;
        const uint32_t firstLine = line;
        Kind kind = Kind::Punct;
        auto advance = [&] {
            if (i >= checkAt) { cancelled(options); checkAt = i + 4096; }
            if (source[i] == '\n' || (source[i] == '\r' && (i + 1 == source.size() || source[i + 1] != '\n'))) ++line;
            ++i;
        };
        if ((python && source[i] == '#') || (!python && source.substr(i, 2) == "//") || (!python && source[i] == '#')) {
            kind = !python && source[i] == '#' ? Kind::Directive : Kind::Comment;
            while (i < source.size() && source[i] != '\n' && source[i] != '\r') advance();
            // A preprocessor continuation belongs to the same opaque directive.
            while (kind == Kind::Directive && i > start && source[i - 1] == '\\' && i < source.size()) {
                if (source[i] == '\r') advance();
                if (i < source.size() && source[i] == '\n') advance();
                while (i < source.size() && source[i] != '\n' && source[i] != '\r') advance();
            }
        } else if (!python && source.substr(i, 2) == "/*") {
            kind = Kind::Comment; advance(); advance();
            while (i < source.size() && source.substr(i, 2) != "*/") advance();
            if (i == source.size()) throw Stop{"Unterminated pseudocode comment."};
            advance(); advance();
        } else {
            size_t quoteAt = i;
            if (word(static_cast<unsigned char>(source[i]))) {
                while (quoteAt < source.size() && word(static_cast<unsigned char>(source[quoteAt]))) ++quoteAt;
                const auto prefix = source.substr(i, quoteAt - i);
                std::string lowerPrefix(prefix);
                std::transform(lowerPrefix.begin(), lowerPrefix.end(), lowerPrefix.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
                const bool stringPrefix = python
                    ? lowerPrefix == "r" || lowerPrefix == "u" || lowerPrefix == "b" || lowerPrefix == "f" ||
                      lowerPrefix == "fr" || lowerPrefix == "rf" || lowerPrefix == "br" || lowerPrefix == "rb"
                    : prefix == "L" || prefix == "u" || prefix == "U" || prefix == "u8" || prefix == "R" || prefix == "u8R" || prefix == "LR" || prefix == "uR" || prefix == "UR";
                if (!stringPrefix || quoteAt == source.size() || (source[quoteAt] != '\'' && source[quoteAt] != '"')) quoteAt = i;
            }
            if (source[quoteAt] == '\'' || source[quoteAt] == '"') {
                kind = Kind::String;
                const char quote = source[quoteAt];
                const bool rawC = !python && quoteAt > start && source[quoteAt - 1] == 'R' && quote == '"';
                if (rawC) {
                    const size_t open = source.find('(', quoteAt + 1);
                    if (open == std::string_view::npos || open - quoteAt > 17) throw Stop{"Invalid raw string delimiter."};
                    const std::string close = ")" + std::string(source.substr(quoteAt + 1, open - quoteAt - 1)) + "\"";
                    const size_t end = source.find(close, open + 1);
                    if (end == std::string_view::npos) throw Stop{"Unterminated raw string."};
                    while (i < end + close.size()) advance();
                } else {
                    const bool triple = python && source.substr(quoteAt, 3) == std::string(3, quote);
                    const bool interpolated = python && source.substr(start, quoteAt - start).find_first_of("fF") != std::string_view::npos;
                    size_t interpolationDepth = 0;
                    const size_t width = triple ? 3 : 1;
                    while (i < quoteAt + width) advance();
                    bool closed = false;
                    while (i < source.size()) {
                        if (source[i] == '\\') { advance(); if (i < source.size()) advance(); continue; }
                        // Python 3.12 permits same-quote literals inside an
                        // f-string expression. This whitespace formatter does
                        // not parse that expression grammar: decline the format
                        // rather than accidentally split/re-space literal bytes.
                        if (interpolated && interpolationDepth && (source[i] == '\'' || source[i] == '"'))
                            throw Stop{"Complex formatted-string expressions retain their original presentation."};
                        if (interpolated && (source[i] == '{' || source[i] == '}')) {
                            const char brace = source[i];
                            if (!interpolationDepth && i + 1 < source.size() && source[i + 1] == brace) { advance(); advance(); continue; }
                            if (brace == '{') ++interpolationDepth;
                            else if (interpolationDepth) --interpolationDepth;
                        }
                        if (source.substr(i, width) == std::string(width, quote)) {
                            for (size_t n = 0; n < width; ++n) advance();
                            closed = true; break;
                        }
                        if (!triple && (source[i] == '\n' || source[i] == '\r')) throw Stop{"Unterminated string literal."};
                        advance();
                    }
                    if (!closed) throw Stop{"Unterminated string literal."};
                }
            } else if (word(static_cast<unsigned char>(source[i]))) {
                kind = Kind::Word;
                const bool numeric = std::isdigit(static_cast<unsigned char>(source[i])) != 0;
                advance();
                while (i < source.size() && (word(static_cast<unsigned char>(source[i])) ||
                       (numeric && source[i] == '.' && i + 1 < source.size() && source[i + 1] != '.') ||
                       (numeric && (source[i] == '+' || source[i] == '-') && i > start && (source[i - 1] == 'e' || source[i - 1] == 'E')))) advance();
            } else {
                static constexpr std::string_view operators[] = {"<<=", ">>=", "**=", "//=", "...", "->*", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "**", "//", ":=", "->", "::", "++", "--", "&&", "||", ".*"};
                size_t count = 1;
                for (auto op : operators) if (source.substr(i, op.size()) == op) { count = op.size(); break; }
                for (size_t n = 0; n < count; ++n) advance();
            }
        }
        if (tokens.size() == 4000000) throw Stop{"Source exceeds the formatting token limit."};
        tokens.push_back({start, i, firstLine, kind});
    }
    return tokens;
}

class Writer {
public:
    Writer(std::string_view source, const CodeFormatOptions& options) : source_(source), options_(options) {}
    CodeFormatResult result;
    size_t column = 0;
    bool lineStart() const { return result.text.empty() || result.text.back() == '\n' || result.text.back() == '\r'; }
    void generated(std::string_view text) { append(text, 0, 0, false); }
    void indent(size_t count) {
        if (count > options_.maxOutputBytes - std::min(options_.maxOutputBytes, result.text.size())) throw Stop{"Formatted indentation exceeds its byte limit."};
        if (lineStart()) generated(std::string(count, ' '));
    }
    void newline(size_t count = 1) {
        size_t existing = 0;
        for (size_t i = result.text.size(); i;) {
            if (result.text[i - 1] == '\n') { --i; if (i && result.text[i - 1] == '\r') --i; ++existing; }
            else if (result.text[i - 1] == '\r') { --i; ++existing; }
            else break;
        }
        if (result.text.empty()) return;
        while (existing++ < count) generated("\n");
    }
    void copy(const Token& token) {
        result.spans.push_back({static_cast<uint32_t>(result.text.size()), static_cast<uint32_t>(token.begin), static_cast<uint32_t>(token.end - token.begin)});
        append(source_.substr(token.begin, token.end - token.begin), token.line, token.begin, true);
    }
    CodeFormatResult finish() {
        if (!result.text.empty() && lineStart()) { result.lineSource.pop_back(); result.lineSourceByte.pop_back(); }
        return std::move(result);
    }
private:
    std::string_view source_;
    const CodeFormatOptions& options_;
    void append(std::string_view text, uint32_t line, size_t byte, bool copied) {
        if (text.size() > options_.maxOutputBytes - std::min(options_.maxOutputBytes, result.text.size()) ||
            text.size() > UINT32_MAX - result.text.size()) throw Stop{"Formatted output exceeds its byte limit."};
        if (result.lineSource.empty() && !text.empty()) { result.lineSource.push_back(0); result.lineSourceByte.push_back(0); }
        for (size_t i = 0; i < text.size(); ++i) {
            if ((i & 4095) == 0) cancelled(options_);
            if (copied && result.lineSource.back() == 0) { result.lineSource.back() = line; result.lineSourceByte.back() = static_cast<uint32_t>(byte + i); }
            result.text += text[i];
            if (text[i] == '\n' || (text[i] == '\r' && (i + 1 == text.size() || text[i + 1] != '\n'))) {
                column = 0;
                result.lineSource.push_back(0); result.lineSourceByte.push_back(0);
                if (result.lineSource.size() - 1 > options_.maxOutputLines) throw Stop{"Formatted output exceeds its line limit."};
                ++line;
            } else {
                ++column;
                if (result.lineSource.size() > options_.maxOutputLines) throw Stop{"Formatted output exceeds its line limit."};
            }
        }
    }
};

std::string_view value(std::string_view source, const Token& token) { return source.substr(token.begin, token.end - token.begin); }
bool opening(std::string_view s) { return s == "(" || s == "[" || s == "{"; }
bool closing(std::string_view s) { return s == ")" || s == "]" || s == "}"; }
bool binary(std::string_view s) {
    return s == "=" || s == "+" || s == "-" || s == "*" || s == "/" || s == "//" || s == "%" || s == "**" ||
           s == "==" || s == "!=" || s == "<" || s == ">" || s == "<=" || s == ">=" || s == "&" || s == "|" || s == "^" ||
           s == "<<" || s == ">>" || s == "+=" || s == "-=" || s == "*=" || s == "/=" || s == "%=" || s == ":=" ||
           s == "&&" || s == "||" || s == "?" || s == "->";
}
bool spaced(std::string_view before, std::string_view current, bool previousUnary, bool python) {
    if (before.empty()) return false;
    if (before == "." || current == "." || before == "::" || current == "::" || (!python && (before == "->" || current == "->"))) return false;
    if (current == "," || current == ";" || current == ":" || closing(current)) return false;
    if (opening(before) || previousUnary) return false;
    if (current == "(") return before == "if" || before == "while" || before == "for" || before == "switch" || before == "catch" || before == "with" || before == "return" || before == "assert" ||
        (python && (before == "elif" || before == "and" || before == "or" || before == "not" || before == "in" || before == "is" || before == "yield" || before == "await" || before == "raise" || before == "del"));
    if (current == "[") return before == "return" || before == "in" || before == "not" || before == ":" || binary(before);
    if (current == "++" || current == "--") return before == ";" || before == ",";
    if (before == "++" || before == "--") return false;
    return true;
}
size_t indentation(std::string_view source, size_t at) {
    size_t begin = at;
    while (begin && source[begin - 1] != '\n' && source[begin - 1] != '\r') --begin;
    size_t columns = 0;
    for (size_t i = begin; i < at; ++i) {
        if (source[i] == ' ') ++columns;
        else if (source[i] == '\t') columns = (columns / 8 + 1) * 8;
        else return 0;
    }
    return columns;
}

CodeFormatResult pythonFormat(std::string_view source, const std::vector<Token>& tokens, const CodeFormatOptions& options) {
    Writer out(source, options);
    struct Group { size_t indent; bool wrap; char delimiter; };
    std::vector<Group> groups;
    std::vector<size_t> matches(tokens.size(), tokens.size()), parseStack;
    std::vector<bool> commas(tokens.size(), false);
    std::vector<bool> lambdaColons(tokens.size(), false);
    std::vector<size_t> lambdaDepths;
    std::vector<size_t> flatBytes(tokens.size() + 1, 0);
    for (size_t i = 0; i < tokens.size(); ++i) {
        if ((i & 1023) == 0) cancelled(options);
        const auto text = value(source, tokens[i]);
        flatBytes[i + 1] = flatBytes[i] + text.size() + 1;
        if (text == "lambda") lambdaDepths.push_back(parseStack.size());
        else if (text == ":" && !lambdaDepths.empty() && lambdaDepths.back() == parseStack.size()) {
            lambdaColons[i] = true; lambdaDepths.pop_back();
        }
        if (opening(text)) parseStack.push_back(i);
        else if (closing(text) && !parseStack.empty()) { matches[parseStack.back()] = i; parseStack.pop_back(); }
        else if (text == "," && !parseStack.empty()) commas[parseStack.back()] = true;
    }
    std::vector<size_t> indents{0};
    size_t baseIndent = 0;
    size_t logicalStart = 0;
    std::string_view previous;
    bool previousUnary = false;
    for (size_t i = 0; i < tokens.size(); ++i) {
        if ((i & 255) == 0) cancelled(options);
        const auto& token = tokens[i];
        const auto text = value(source, token);
        const size_t previousEnd = i ? tokens[i - 1].end : 0;
        const auto gap = source.substr(previousEnd, token.begin - previousEnd);
        const size_t newlines = static_cast<size_t>(std::count(gap.begin(), gap.end(), '\n'));
        const bool newInputLine = !i || gap.find_first_of("\r\n") != std::string_view::npos;
        if (newInputLine) {
            out.newline(newlines > 1 && groups.empty() ? 2 : 1);
            if (groups.empty() && previous != "\\") {
                logicalStart = i;
                const size_t originalIndent = indentation(source, token.begin);
                if (token.kind != Kind::Comment) {
                    while (indents.size() > 1 && originalIndent < indents.back()) indents.pop_back();
                    if (originalIndent > indents.back()) indents.push_back(originalIndent);
                    if (originalIndent != indents.back()) throw Stop{"Inconsistent Python indentation."};
                    baseIndent = (indents.size() - 1) * options.indentWidth;
                } else baseIndent = originalIndent;
                if (baseIndent == 0 && (text == "def" || text == "class" || (text == "async" && i + 1 < tokens.size() && value(source, tokens[i + 1]) == "def"))) out.newline(3);
            }
        }
        if (closing(text) && !groups.empty()) {
            const Group group = groups.back(); groups.pop_back();
            if (group.wrap) out.newline();
            if (out.lineStart()) out.indent(group.indent);
        } else if (out.lineStart()) {
            out.indent(groups.empty() ? baseIndent : groups.back().indent + options.indentWidth);
        } else if ((spaced(previous, text, previousUnary, true) ||
                    (text == "(" && i && lambdaColons[i - 1]) ||
                    (text == "(" && i && i - 1 == logicalStart && (previous == "match" || previous == "case") &&
                     matches[i] + 1 < tokens.size() && value(source, tokens[matches[i] + 1]) == ":")) &&
                   !(!groups.empty() && groups.back().delimiter == '(' && (previous == "=" || text == "="))) out.generated(" ");
        const bool unary = (text == "+" || text == "-" || text == "~") &&
            (previous.empty() || newInputLine || opening(previous) || binary(previous) || previous == "," || previous == ":" || previous == "return");
        if (opening(text)) {
            const size_t end = matches[i];
            const bool wrap = end < tokens.size() && commas[i] && token.kind == Kind::Punct &&
                out.column + flatBytes[end + 1] - flatBytes[i] > options.lineWidth;
            const size_t groupIndent = groups.empty() ? baseIndent : groups.back().indent + options.indentWidth;
            out.copy(token); groups.push_back({groupIndent, wrap, text[0]});
            if (wrap) out.newline();
        } else {
            out.copy(token);
            if (text == "," && !groups.empty() && groups.back().wrap) out.newline();
            if (token.kind == Kind::Comment) out.newline();
        }
        previous = text; previousUnary = unary;
    }
    if (!groups.empty()) throw Stop{"Unbalanced Python expression delimiters."};
    if (!source.empty() && (source.back() == '\n' || source.back() == '\r')) out.newline();
    return out.finish();
}

CodeFormatResult cFormat(std::string_view source, const std::vector<Token>& tokens, const CodeFormatOptions& options) {
    Writer out(source, options);
    size_t indent = 0, parens = 0;
    std::string_view previous;
    bool previousUnary = false;
    for (size_t i = 0; i < tokens.size(); ++i) {
        if ((i & 255) == 0) cancelled(options);
        const auto& token = tokens[i]; const auto text = value(source, token);
        const auto next = i + 1 < tokens.size() ? value(source, tokens[i + 1]) : std::string_view{};
        const size_t last = i ? tokens[i - 1].end : 0;
        if (source.substr(last, token.begin - last).find_first_of("\r\n") != std::string_view::npos) out.newline();
        if (text == "}") { if (indent) --indent; out.newline(); }
        if (token.kind == Kind::Directive) out.newline();
        if (out.lineStart()) out.indent(token.kind == Kind::Directive ? 0 : indent * options.indentWidth);
        else if (spaced(previous, text, previousUnary, false)) out.generated(" ");
        out.copy(token);
        const bool unary = (text == "+" || text == "-" || text == "!" || text == "~" || text == "*" || text == "&") &&
            (previous.empty() || opening(previous) || binary(previous) || previous == "," || previous == "return");
        if (text == "(" || text == "[") ++parens;
        else if ((text == ")" || text == "]") && parens) --parens;
        else if (text == "{") { ++indent; out.newline(); }
        else if (text == "}") {
            if (next != ";" && next != "," && next != ")" && next != "]" && next != "else" && next != "while" && next != "catch") out.newline();
        } else if (text == ";" && !parens) out.newline();
        else if (token.kind == Kind::Directive || (token.kind == Kind::Comment && text.substr(0, 2) == "//")) out.newline();
        previous = text; previousUnary = unary;
    }
    if (!source.empty() && (source.back() == '\n' || source.back() == '\r')) out.newline();
    return out.finish();
}
}

CodeFormatResult BeautifyPseudocode(std::string_view source, CodeFormatLanguage language, const CodeFormatOptions& options) {
    try {
        cancelled(options);
        if (source.size() > options.maxInputBytes || source.size() > UINT32_MAX) throw Stop{"Source exceeds the formatting byte limit."};
        if (!options.indentWidth || options.indentWidth > 16 || !options.lineWidth) throw Stop{"Invalid formatting width."};
        auto tokens = lex(source, language == CodeFormatLanguage::Python, options);
        auto result = language == CodeFormatLanguage::Python ? pythonFormat(source, tokens, options) : cFormat(source, tokens, options);
        cancelled(options);
        return result;
    } catch (const Stop& stopped) { CodeFormatResult result; result.complete = false; result.diagnostic = stopped.reason; return result; }
      catch (const std::exception&) { CodeFormatResult result; result.complete = false; result.diagnostic = "Formatting failed within its resource limits."; return result; }
}

size_t CodeFormatSourceOffset(const CodeFormatResult& result, size_t outputByte) {
    if (result.spans.empty()) return 0;
    const auto next = std::upper_bound(result.spans.begin(), result.spans.end(), outputByte,
        [](size_t offset, const CodeFormatSpan& span) { return offset < span.outputByte; });
    if (next == result.spans.begin()) return next->sourceByte;
    const auto& previous = *std::prev(next);
    if (outputByte < size_t(previous.outputByte) + previous.length) return previous.sourceByte + outputByte - previous.outputByte;
    if (next != result.spans.end()) return next->sourceByte;
    return size_t(previous.sourceByte) + previous.length;
}
size_t CodeFormatOutputOffset(const CodeFormatResult& result, size_t sourceByte) {
    if (result.spans.empty()) return 0;
    const auto next = std::upper_bound(result.spans.begin(), result.spans.end(), sourceByte,
        [](size_t offset, const CodeFormatSpan& span) { return offset < span.sourceByte; });
    if (next == result.spans.begin()) return next->outputByte;
    const auto& previous = *std::prev(next);
    if (sourceByte < size_t(previous.sourceByte) + previous.length) return previous.outputByte + sourceByte - previous.sourceByte;
    if (next != result.spans.end()) return next->outputByte;
    return size_t(previous.outputByte) + previous.length;
}
} // namespace ds
