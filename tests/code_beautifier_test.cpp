#include "Core/CodeBeautifier.h"
#include <cstdio>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

static int failures = 0;
#define CHECK(x) do { if (!(x)) { std::printf("FAIL line %d: %s\n", __LINE__, #x); ++failures; } } while (false)
static void mappings(const std::string& source, const ds::CodeFormatResult& result) {
    CHECK(result.complete);
    size_t inputEnd = 0, outputEnd = 0;
    for (const auto& span : result.spans) {
        CHECK(span.sourceByte >= inputEnd && span.outputByte >= outputEnd && span.length);
        CHECK(source.substr(span.sourceByte, span.length) == result.text.substr(span.outputByte, span.length));
        for (size_t i = 0; i < span.length; ++i) {
            CHECK(ds::CodeFormatSourceOffset(result, span.outputByte + i) == span.sourceByte + i);
            CHECK(ds::CodeFormatOutputOffset(result, span.sourceByte + i) == span.outputByte + i);
        }
        inputEnd = size_t(span.sourceByte) + span.length;
        outputEnd = size_t(span.outputByte) + span.length;
    }
    size_t lines = 0;
    for (char c : result.text) if (c == '\n') ++lines;
    if (!result.text.empty() && result.text.back() != '\n') ++lines;
    CHECK(result.lineSource.size() == lines && result.lineSourceByte.size() == lines);
}
int main(int argc, char** argv) {
    using ds::BeautifyPseudocode; using ds::CodeFormatLanguage;
    const std::string python = "def greet(name):\n  text=\" hello,  world \" # original  comment\n  if name:\n    return call(text,name,another_argument,long_argument_name)\n  return text\n";
    ds::CodeFormatOptions options; options.lineWidth = 40;
    auto py = BeautifyPseudocode(python, CodeFormatLanguage::Python, options);
    mappings(python, py);
    CHECK(py.text.find("    text = \" hello,  world \" # original  comment") != std::string::npos);
    CHECK(py.text.find("return call(\n") != std::string::npos);
    CHECK(BeautifyPseudocode(py.text, CodeFormatLanguage::Python, options).text == py.text);
    const std::string literals = "value='''first\n  unchanged  spaces\nlast'''\nraw=Fr'hello {value}'\n# tail  comment\n";
    const auto literal = BeautifyPseudocode(literals, CodeFormatLanguage::Python);
    mappings(literals, literal);
    CHECK(literal.text.find("'''first\n  unchanged  spaces\nlast'''") != std::string::npos);
    CHECK(literal.text.find("Fr'hello {value}'") != std::string::npos);
    const auto keyword = BeautifyPseudocode("def f(a=1):\n    return call(lambda:[a],value=a)\n", CodeFormatLanguage::Python);
    CHECK(keyword.text.find("a=1") != std::string::npos && keyword.text.find("value=a") != std::string::npos);
    CHECK(keyword.text.find("lambda: [a]") != std::string::npos);
    const std::string keywordParens =
        "def match(value):\n    return value\ndef case(value):\n    return value\n"
        "def choose(value,a,b):\n"
        "    match(value):\n        case(1):\n            return (a>b)or(a<b)\n"
        "        case(_):\n            return not(a)and(b in(a,b))and(a is(b))\n"
        "fn=lambda:(1)\nother=lambda x:(x)\n"
        "answer=match(1)\ncase(2)\n";
    const auto spacedKeywords = BeautifyPseudocode(keywordParens, CodeFormatLanguage::Python);
    mappings(keywordParens, spacedKeywords);
    CHECK(spacedKeywords.text.find("match (value):") != std::string::npos);
    CHECK(spacedKeywords.text.find("case (1):") != std::string::npos);
    CHECK(spacedKeywords.text.find("or (a < b)") != std::string::npos);
    CHECK(spacedKeywords.text.find("not (a) and (b in (a, b)) and (a is (b))") != std::string::npos);
    CHECK(spacedKeywords.text.find("lambda: (1)") != std::string::npos);
    CHECK(spacedKeywords.text.find("lambda x: (x)") != std::string::npos);
    CHECK(spacedKeywords.text.find("def match(value):") != std::string::npos);
    CHECK(spacedKeywords.text.find("def case(value):") != std::string::npos);
    CHECK(spacedKeywords.text.find("answer = match(1)") != std::string::npos);
    CHECK(spacedKeywords.text.find("\ncase(2)") != std::string::npos);
    CHECK(BeautifyPseudocode(spacedKeywords.text, CodeFormatLanguage::Python).text == spacedKeywords.text);
    const auto cr = BeautifyPseudocode("x='''one\rtwo'''\ry=2\r", CodeFormatLanguage::Python);
    CHECK(cr.complete && cr.lineSource.size() == 3 && cr.lineSource[2] == 3);
    CHECK(cr.text.find("'''one\rtwo'''") != std::string::npos);
    const std::string c = "int f(int x){for(int i=0;i<x;++i){call(\"a ; { b\",i);}return x;}// tail\n";
    auto formattedC = BeautifyPseudocode(c, CodeFormatLanguage::PseudoC);
    mappings(c, formattedC);
    CHECK(formattedC.text.find("for (int i = 0; i < x; ++i)") != std::string::npos);
    CHECK(formattedC.text.find("\"a ; { b\"") != std::string::npos);
    CHECK(BeautifyPseudocode(formattedC.text, CodeFormatLanguage::PseudoC).text == formattedC.text);
    const std::string opaque = "#define CAT(a,b) a##b\nvoid f(){x=R\"tag(a\n  b)tag\";/*  keep\n this */ mystery@token();}\n";
    mappings(opaque, BeautifyPseudocode(opaque, CodeFormatLanguage::PseudoC));
    CHECK(BeautifyPseudocode("", CodeFormatLanguage::Python).text.empty());
    options.maxInputBytes = 2;
    CHECK(!BeautifyPseudocode(python, CodeFormatLanguage::Python, options).complete);
    options = {}; options.maxOutputBytes = 4;
    const auto clipped = BeautifyPseudocode(python, CodeFormatLanguage::Python, options);
    CHECK(!clipped.complete && clipped.text.empty() && clipped.spans.empty());
    options = {}; options.maxOutputLines = 1;
    CHECK(!BeautifyPseudocode(python, CodeFormatLanguage::Python, options).complete);
    options = {}; options.cancelled = [] { return true; };
    CHECK(!BeautifyPseudocode(python, CodeFormatLanguage::Python, options).complete);
    options.cancelled = []() -> bool { throw std::runtime_error("cancel"); };
    CHECK(!BeautifyPseudocode(python, CodeFormatLanguage::Python, options).complete);
    CHECK(!BeautifyPseudocode("value = '''unterminated", CodeFormatLanguage::Python).complete);
    CHECK(!BeautifyPseudocode("/* unterminated", CodeFormatLanguage::PseudoC).complete);
    CHECK(!BeautifyPseudocode("value=f\"{record[\"name\"]}\"\n", CodeFormatLanguage::Python).complete);
    // Optional real-output input/output enables independent Python AST checks.
    if (argc == 3) {
        std::ifstream input(argv[1], std::ios::binary);
        const std::string text((std::istreambuf_iterator<char>(input)), std::istreambuf_iterator<char>());
        const auto result = BeautifyPseudocode(text, CodeFormatLanguage::Python);
        CHECK(bool(input) && result.complete);
        if (result.complete) { std::ofstream out(argv[2], std::ios::binary); out << result.text; }
    }
    std::printf("Code beautifier tests: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
