#include "CodeBeautifier.h"
#include "JavaScriptSyntax.h"
#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <utility>

namespace ds {
namespace {
struct FormatStop {};
using Node = TSNode;
std::string_view nodeType(Node n) { return ts_node_is_null(n) ? "" : ts_node_type(n); }
size_t lineBreak(std::string_view text, size_t at) {
    if (text[at] == '\r') return at + 1 < text.size() && text[at + 1] == '\n' ? 2 : 1;
    if (text[at] == '\n') return 1;
    if (at + 2 < text.size() && static_cast<unsigned char>(text[at]) == 0xe2 &&
        static_cast<unsigned char>(text[at + 1]) == 0x80 &&
        (static_cast<unsigned char>(text[at + 2]) == 0xa8 || static_cast<unsigned char>(text[at + 2]) == 0xa9)) return 3;
    return 0;
}
size_t whitespace(std::string_view text, size_t at) {
    if (const size_t count = lineBreak(text, at)) return count;
    const auto a = static_cast<unsigned char>(text[at]);
    if (a == ' ' || a == '\t' || a == '\v' || a == '\f') return 1;
    if (at + 1 < text.size() && a == 0xc2 && static_cast<unsigned char>(text[at + 1]) == 0xa0) return 2;
    if (at + 2 >= text.size()) return 0;
    const auto b = static_cast<unsigned char>(text[at + 1]), c = static_cast<unsigned char>(text[at + 2]);
    if ((a == 0xef && b == 0xbb && c == 0xbf) || (a == 0xe1 && b == 0x9a && c == 0x80) ||
        (a == 0xe2 && b == 0x80 && (c >= 0x80 && c <= 0x8a || c == 0xaf)) ||
        (a == 0xe2 && b == 0x81 && c == 0x9f) || (a == 0xe3 && b == 0x80 && c == 0x80)) return 3;
    return 0;
}
bool atomic(std::string_view type) {
    return type == "string" || type == "template_string" || type == "regex" || type == "comment" ||
        type == "hash_bang_line" || type == "jsx_element" || type == "jsx_self_closing_element";
}
bool block(std::string_view type) {
    return type == "statement_block" || type == "class_body" || type == "switch_body";
}
bool expandable(std::string_view type) {
    return type == "object" || type == "object_pattern" || type == "array" || type == "array_pattern" ||
        type == "arguments" || type == "formal_parameters";
}
struct Token {
    uint32_t start = 0, end = 0;
    std::string_view kind, parent;
    bool multiline = false;
    bool expandable = false;
};
struct Group {
    char close = 0;
    bool multiline = false, isBlock = false, isSwitch = false, caseBody = false, forHeader = false;
};

class Formatter {
public:
    Formatter(std::string_view source, const CodeFormatOptions& options) : source_(source), options_(options) {}
    CodeFormatResult run() {
        try {
            checkCancel();
            if (source_.size() > (std::min)(options_.maxInputBytes, size_t(64 * 1024 * 1024)))
                fail("JavaScript formatting input exceeds its byte limit.");
            sourceStarts_.push_back(0);
            for (size_t at = 0, checked = 0; at < source_.size();) {
                if (at - checked >= 65536) { checkCancel(); checked = at; }
                if (const auto count = lineBreak(source_, at)) { at += count; sourceStarts_.push_back(static_cast<uint32_t>(at)); }
                else ++at;
            }
            auto syntax = ParseJavaScriptSyntax(source_, options_.cancelled,
                (std::min)(options_.maxInputBytes, size_t(64 * 1024 * 1024)), 4000000);
            if (!syntax.ok() || syntax.errorCount)
                fail(syntax.cancelled ? "JavaScript formatting cancelled." :
                    syntax.error.empty() ? "JavaScript formatting requires valid syntax." : syntax.error);
            collect(syntax.root());
            format();
            maps();
            checkCancel();
        } catch (const FormatStop&) {
        } catch (const std::exception&) {
            failure_ = "JavaScript formatting could not allocate or process the source.";
        } catch (...) {
            failure_ = "JavaScript formatting failed.";
        }
        if (!failure_.empty()) {
            result_ = {};
            result_.complete = false;
            result_.diagnostic = failure_;
        }
        return std::move(result_);
    }
private:
    std::string_view source_;
    const CodeFormatOptions& options_;
    CodeFormatResult result_;
    std::string failure_;
    std::vector<Token> tokens_;
    std::vector<Group> groups_;
    std::vector<uint32_t> sourceStarts_;
    size_t indentation_ = 0, emittedBreaks_ = 0, column_ = 0;
    bool atLineStart_ = true;
    [[noreturn]] void fail(std::string message) { failure_ = std::move(message); throw FormatStop{}; }
    void checkCancel() {
        bool stopped = false;
        try { stopped = options_.cancelled && options_.cancelled(); }
        catch (...) { fail("JavaScript formatting cancellation callback failed."); }
        if (stopped) fail("JavaScript formatting cancelled.");
    }
    std::string_view value(const Token& token) const { return source_.substr(token.start, token.end - token.start); }
    bool hasBreak(std::string_view text) const {
        const size_t start = static_cast<size_t>(text.data() - source_.data());
        const auto found = std::upper_bound(sourceStarts_.begin(), sourceStarts_.end(), start);
        return found != sourceStarts_.end() && *found <= start + text.size();
    }
    bool gapBreak(size_t begin, size_t end) {
        bool found = false;
        for (size_t at = begin, checked = begin; at < end;) {
            if (at - checked >= 65536) { checkCancel(); checked = at; }
            const size_t count = whitespace(source_, at);
            if (!count || at + count > end) fail("Native syntax left an unrecognized source segment.");
            found = found || lineBreak(source_, at) != 0;
            at += count;
        }
        return found;
    }
    void collect(Node root) {
        std::vector<Node> stack{root};
        size_t visited = 0;
        while (!stack.empty()) {
            if ((++visited & 1023) == 0) checkCancel();
            Node node = stack.back(); stack.pop_back();
            const auto kind = nodeType(node);
            const auto count = ts_node_child_count(node);
            if (!count || atomic(kind)) {
                if (kind == "program") continue;
                const auto start = ts_node_start_byte(node), end = ts_node_end_byte(node);
                if (start == end) continue;
                Node parent = ts_node_parent(node);
                const auto parentKind = nodeType(parent);
                if (!tokens_.empty() && start < tokens_.back().end) fail("Overlapping JavaScript source segments.");
                tokens_.push_back({start, end, kind, parentKind, block(parentKind), expandable(parentKind)});
            } else for (uint32_t i = count; i > 0; --i) stack.push_back(ts_node_child(node, i - 1));
        }
        // Make wrapping independent of existing horizontal whitespace. Child
        // expansion propagates upward so a second formatting pass is stable.
        struct Open { size_t index, width; bool childBreak; };
        std::vector<Open> opens;
        size_t width = 0;
        for (size_t i = 0; i < tokens_.size(); ++i) {
            if ((i & 1023) == 0) checkCancel();
            auto& token = tokens_[i];
            const auto text = value(token);
            if (text == "{" || text == "(" || text == "[") opens.push_back({i, width, false});
            width += text.size() + 1;
            if ((text == "}" || text == ")" || text == "]") && !opens.empty()) {
                const auto open = opens.back(); opens.pop_back();
                auto& first = tokens_[open.index];
                first.multiline = first.multiline || (first.expandable &&
                    (width - open.width > (std::max)(size_t(40), options_.lineWidth) || open.childBreak ||
                     hasBreak(source_.substr(first.start, token.end - first.start))));
                if (!opens.empty() && (first.multiline || open.childBreak)) opens.back().childBreak = true;
            }
        }
    }
    void append(std::string_view text) {
        const auto limit = (std::min)(options_.maxOutputBytes, size_t(96 * 1024 * 1024));
        if (text.size() > limit || result_.text.size() > limit - text.size()) fail("JavaScript formatting output exceeds its byte limit.");
        for (size_t i = 0; i < text.size();) {
            if (const size_t count = lineBreak(text, i)) {
                if (++emittedBreaks_ > (std::min)(options_.maxOutputLines, size_t(2000000)))
                    fail("JavaScript formatting output exceeds its line limit.");
                column_ = 0; atLineStart_ = true; i += count;
            } else { ++column_; atLineStart_ = false; ++i; }
        }
        result_.text.append(text);
    }
    void newline() { if (!result_.text.empty() && !atLineStart_) append("\n"); }
    void indent() {
        if (!atLineStart_) return;
        const size_t width = (std::min)(options_.indentWidth, size_t(16));
        if (indentation_ > 1024) fail("JavaScript formatting nesting exceeds its limit.");
        append(std::string(indentation_ * width, ' '));
    }
    bool needsSpace(const Token& previous, const Token& current) const {
        const auto a = value(previous), b = value(current);
        if (a == "(" || a == "[" || a == "." || a == "?.") return false;
        if (b == ":") return current.parent == "ternary_expression";
        if (b == ")" || b == "]" || b == "," || b == ";") return false;
        if (b == "." || b == "?.") return previous.kind == "number";
        if (b == "[") return previous.kind == "comment" || a == "return" || a == "yield" || a == "throw" || a == "=" || a == ":";
        if (b == "(") return a == "if" || a == "for" || a == "while" || a == "switch" || a == "catch" ||
            a == "with" || a == "return" || a == "throw" || a == "yield" || a == "typeof" ||
            a == "delete" || a == "void" || a == "function" || previous.kind == "comment";
        if (b == "++" || b == "--") return a == "+" || a == "-" || a == "++" || a == "--";
        if (a == "++" || a == "--") return b == "+" || b == "-" || b == "++" || b == "--";
        return true;
    }
    void format() {
        bool pendingBreak = false;
        size_t sourceEnd = 0;
        for (size_t i = 0; i < tokens_.size(); ++i) {
            if ((i & 1023) == 0) checkCancel();
            const auto& token = tokens_[i];
            const auto text = value(token);
            const bool originalBreak = gapBreak(sourceEnd, token.start);
            const bool closing = text == "}" || text == ")" || text == "]";
            Group closed;
            if (closing) {
                if (groups_.empty() || groups_.back().close != text[0]) fail("Unbalanced JavaScript formatting groups.");
                closed = groups_.back(); groups_.pop_back();
                if (closed.caseBody && indentation_) --indentation_;
                if (closed.multiline && indentation_) --indentation_;
                if (closed.multiline && i && value(tokens_[i - 1]) != "{" && value(tokens_[i - 1]) != "(" && value(tokens_[i - 1]) != "[") newline();
            }
            if ((text == "case" || text == "default") && !groups_.empty() && groups_.back().isSwitch) {
                if (groups_.back().caseBody && indentation_) --indentation_;
                groups_.back().caseBody = false;
                newline();
            }
            const bool continuation = text == ";" || text == "," || text == ")" || text == "]" ||
                text == "." || text == "?." || text == "(" || text == "else" || text == "catch" || text == "finally" || text == "while";
            if (originalBreak || (pendingBreak && !continuation)) newline();
            pendingBreak = false;
            if (atLineStart_) indent();
            else if (i && needsSpace(tokens_[i - 1], token)) append(" ");
            const uint32_t output = static_cast<uint32_t>(result_.text.size());
            append(text);
            result_.spans.push_back({output, token.start, token.end - token.start});
            sourceEnd = token.end;
            if (text == "{" || text == "(" || text == "[") {
                const char close = text == "{" ? '}' : text == "(" ? ')' : ']';
                const bool empty = i + 1 < tokens_.size() && value(tokens_[i + 1]).size() == 1 && value(tokens_[i + 1])[0] == close;
                const bool multiline = token.multiline && !empty;
                groups_.push_back({close, multiline, block(token.parent), token.parent == "switch_body", false,
                    text == "(" && token.parent == "for_statement"});
                if (multiline) { ++indentation_; newline(); }
            } else if (text == ";" && (groups_.empty() || !groups_.back().forHeader)) pendingBreak = true;
            else if (text == "," && !groups_.empty() && groups_.back().multiline) newline();
            else if (text == ":" && (token.parent == "switch_case" || token.parent == "switch_default")) {
                if (!groups_.empty() && groups_.back().isSwitch) { groups_.back().caseBody = true; ++indentation_; }
                newline();
            } else if (closing && closed.isBlock) pendingBreak = true;
            else if (token.kind == "hash_bang_line" || (token.kind == "comment" && text.substr(0, 2) == "//")) newline();
        }
        gapBreak(sourceEnd, source_.size());
        if (!groups_.empty()) fail("Unclosed JavaScript formatting group.");
        newline();
    }
    void maps() {
        size_t span = 0;
        auto map = [&](size_t output) {
            while (span + 1 < result_.spans.size() && result_.spans[span].outputByte + result_.spans[span].length <= output) ++span;
            size_t original = 0;
            if (!result_.spans.empty()) {
                const auto& selected = result_.spans[span];
                original = selected.sourceByte + (output >= selected.outputByte ? (std::min)(output - selected.outputByte, size_t(selected.length)) : 0);
            }
            result_.lineSourceByte.push_back(static_cast<uint32_t>(original));
            result_.lineSource.push_back(static_cast<uint32_t>(std::upper_bound(sourceStarts_.begin(), sourceStarts_.end(), original) - sourceStarts_.begin()));
        };
        if (!result_.text.empty()) map(0);
        for (size_t i = 0; i < result_.text.size();) {
            if ((i & 65535) == 0) checkCancel();
            if (const auto count = lineBreak(result_.text, i)) { i += count; if (i < result_.text.size()) map(i); }
            else ++i;
        }
        if (result_.lineSource.size() > (std::min)(options_.maxOutputLines, size_t(2000000)))
            fail("JavaScript formatting output exceeds its line limit.");
    }
};
}

CodeFormatResult BeautifyJavaScript(std::string_view source, const CodeFormatOptions& options) {
    return Formatter(source, options).run();
}
} // namespace ds
