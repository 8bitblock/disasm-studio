#include "../src/Core/CodeSyntaxHighlight.h"
#include <cstdio>
#include <optional>

using namespace ds;
static int failures = 0;
#define CHECK(value) do { if (!(value)) { std::printf("FAIL %d: %s\n", __LINE__, #value); ++failures; } } while (0)

static std::optional<CodeTokenKind> kindAt(const CodeSyntaxResult& result, size_t byte) {
    for (const auto& span : result.spans)
        if (byte >= span.start && byte < static_cast<size_t>(span.start) + span.length) return span.kind;
    return {};
}
static void valid(const std::string& source, const CodeSyntaxResult& result) {
    size_t end = 0;
    for (const auto& span : result.spans) {
        CHECK(span.length > 0 && span.start >= end);
        end = static_cast<size_t>(span.start) + span.length;
        CHECK(end <= source.size());
        CHECK(span.start == source.size() || (static_cast<unsigned char>(source[span.start]) & 0xc0) != 0x80);
        CHECK(end == source.size() || (static_cast<unsigned char>(source[end]) & 0xc0) != 0x80);
    }
}

int main() {
    {
        const std::string source = "def greeting(name):\n    text = r\"literal # not comment; \\\"quoted\\\"\"\n    block = '''first\nreturn 9 # still string\nlast'''\n    return text + 1.25e-3 # note 'not a string'\n";
        const auto result = ScanCodeSyntax(source, CodeLanguage::Python);
        CHECK(result.complete && !result.cancelled);
        CHECK(kindAt(result, source.find("def")) == CodeTokenKind::Keyword);
        CHECK(kindAt(result, source.find("greeting")) == CodeTokenKind::Function);
        CHECK(kindAt(result, source.find("# not")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("return 9")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("1.25e-3") + 6) == CodeTokenKind::Number);
        CHECK(kindAt(result, source.find("# note")) == CodeTokenKind::Comment);
        valid(source, result);
    }
    {
        const std::string source = "const re = /a[\\/]+b\\/c/gi; const ratio = value / 2; if (ready) /yes/.test(text);\n"
            "const title = `literal // # ${fn({value: `nested ${42}`})} done`;\n/* across\nreturn /not regex/\n*/ const end = '/* quoted */';";
        const auto copy = source;
        const auto result = ScanCodeSyntax(source, CodeLanguage::JavaScript);
        CHECK(source == copy && result.complete);
        CHECK(kindAt(result, source.find("/a[")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("/ 2")) == CodeTokenKind::Operator);
        CHECK(kindAt(result, source.find("/yes/")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("literal //")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("fn(")) == CodeTokenKind::Function);
        CHECK(kindAt(result, source.find("42")) == CodeTokenKind::Number);
        CHECK(kindAt(result, source.find("done")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("return /not")) == CodeTokenKind::Comment);
        CHECK(kindAt(result, source.find("/* quoted")) == CodeTokenKind::String);
        valid(source, result);
    }
    {
        const std::string source = "std::string text = R\"tag( // inside\n/* raw */ \"quoted\")tag\";\nuint64_t n = 0xFFull; // suffix\nreturn call(n);";
        const auto result = ScanCodeSyntax(source, CodeLanguage::PseudoC);
        CHECK(result.complete);
        CHECK(kindAt(result, source.find("// inside")) == CodeTokenKind::String);
        CHECK(kindAt(result, source.find("uint64_t")) == CodeTokenKind::Keyword);
        CHECK(kindAt(result, source.find("0xFFull") + 6) == CodeTokenKind::Number);
        CHECK(kindAt(result, source.find("// suffix")) == CodeTokenKind::Comment);
        CHECK(kindAt(result, source.find("call(")) == CodeTokenKind::Function);
        valid(source, result);
    }
    {
        const std::string source = "const\xc2\xa0name = '\xc3\xa9'; // comment\xe2\x80\xa8return /next/;";
        const auto result = ScanCodeSyntax(source, CodeLanguage::JavaScript);
        CHECK(result.complete);
        CHECK(kindAt(result, source.find("const")) == CodeTokenKind::Keyword);
        CHECK(kindAt(result, source.find("return")) == CodeTokenKind::Keyword);
        CHECK(kindAt(result, source.find("/next/")) == CodeTokenKind::String);
        valid(source, result);
        CodeSyntaxOptions options;
        options.maxBytes = source.find("\xc3\xa9") + 1;
        const auto bounded = ScanCodeSyntax(source, CodeLanguage::JavaScript, options);
        CHECK(!bounded.complete && !bounded.cancelled);
        valid(source, bounded);
    }
    {
        const std::string source = "const message = `unterminated ${1 + 2";
        const auto result = ScanCodeSyntax(source, CodeLanguage::JavaScript);
        // Coloring incomplete input is supported; this does not validate it.
        CHECK(result.complete && kindAt(result, source.find("1")) == CodeTokenKind::Number);
        valid(source, result);
        CodeSyntaxOptions options;
        options.maxSpans = 2;
        auto limited = ScanCodeSyntax(source, CodeLanguage::JavaScript, options);
        CHECK(!limited.complete && limited.spans.size() <= 2);
        valid(source, limited);
        options = {}; options.maxNesting = 1;
        limited = ScanCodeSyntax("`outer ${`nested`}`", CodeLanguage::JavaScript, options);
        CHECK(!limited.complete);
    }
    {
        const std::string source = "/*" + std::string(1024 * 1024, 'x') + "*/ const end = 4;";
        size_t checks = 0;
        CodeSyntaxOptions options;
        options.cancelled = [&] { return ++checks >= 3; };
        const auto result = ScanCodeSyntax(source, CodeLanguage::JavaScript, options);
        CHECK(result.cancelled && !result.complete && checks == 3);
        valid(source, result);
        options = {}; options.cancelled = [] { return true; };
        CHECK(ScanCodeSyntax("return 1", CodeLanguage::Python, options).cancelled);
    }
    {
        std::string source = "/";
        for (size_t i = 0; i < 100000; ++i) source += " \\/";
        size_t checks = 0;
        CodeSyntaxOptions options;
        options.cancelled = [&] { ++checks; return false; };
        const auto result = ScanCodeSyntax(source, CodeLanguage::JavaScript, options);
        CHECK(result.complete && result.spans.size() == 1);
        CHECK(checks < source.size() / 4096 + 3);
        CHECK(kindAt(result, source.size() - 1) == CodeTokenKind::String);
        valid(source, result);
    }
    {
        // More than 200,000 visual rows may share one multiline token. Carrying
        // lexical state across rows must not require one span per source line.
        std::string body;
        for (size_t i = 0; i < 220000; ++i) body += "x\n";
        const std::string source = "'''" + body + "'''\nreturn 7\n";
        const auto result = ScanCodeSyntax(source, CodeLanguage::Python);
        CHECK(result.complete && result.spans.size() == 3);
        CHECK(kindAt(result, source.size() - 2) == CodeTokenKind::Number);
        valid(source, result);
    }
    if (failures) { std::printf("code_syntax_highlight_test: %d failures\n", failures); return 1; }
    std::printf("code_syntax_highlight_test: all checks passed\n");
}
